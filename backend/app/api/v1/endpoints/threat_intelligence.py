"""
AutoSOC API v1 - Read-Only Threat Intelligence Catalog Router (Week 8 Day 55 - UNMOUNTED)

Route-Mounting Gate:
- Canonical route family: `/api/v1/threat-intelligence/*` (NO `/api/v1/threat-intel/*`).
- Intentionally NOT imported or mounted in `backend/app/api/v1/router.py` pending
  explicit project-owner authorization. `main.py::app.openapi()` remains at `30` routes.
- Exposes bounded read-only endpoints only (`GET /sources`, `GET /iocs`,
  `GET /iocs/{ioc_id}`). No write, ingestion, or delete endpoints are provided.
"""

from __future__ import annotations

import re
from typing import Any, Callable, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status

from app.api.v1.endpoints._phase3_common import (
    map_service_exception_response,
    parse_bounded_query_str,
    parse_pagination_params,
    parse_strict_query_bool,
    reject_unknown_query_params,
    single_validation_error_response,
    validation_errors_json_response,
)
from app.auth.rbac import READ_ACCESS_ROLES, AuthenticatedPrincipal
from app.core.config import settings as app_settings
from app.core.rate_limit import require_rate_limited_roles
from app.events.query_contract import MAX_SEARCH_LENGTH, SortOrderEnum
from app.events.validation import has_unsafe_control_chars
from app.mitre.contracts import normalize_mitre_technique_id
from app.threat_intelligence.knowledge_contracts import (
    IOCDetailDTO,
    IOCListResponse,
    IOCTypeEnum,
    ObservableVerdictEnum,
)
from app.threat_intelligence.persistence import (
    ALLOWED_TI_IOC_SORT_FIELDS,
    ReadOnlyThreatIntelCatalogService,
    ThreatIntelSourcesListResponse,
)

TI_READ_ONLY_ROUTER_PREFIX = "/api/v1/threat-intelligence"

_SOURCE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._:-]{1,63}$")
_SAFE_IOC_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{2,127}$")

_ALLOWED_SOURCES_QUERY_KEYS = frozenset({"limit", "offset"})
_ALLOWED_IOC_QUERY_KEYS = frozenset(
    {
        "ioc_type",
        "source",
        "source_id",
        "verdict",
        "mitre_technique",
        "search",
        "exclude_expired",
        "exclude_revoked",
        "exclude_untrusted",
        "sort_by",
        "sort_order",
        "limit",
        "offset",
    }
)


def _normalize_source_filter(raw: str) -> str:
    cleaned = raw.strip().lower()
    if not _SOURCE_ID_RE.fullmatch(cleaned):
        raise ValueError("source must match ^[a-z0-9][a-z0-9._:-]{1,63}$")
    return cleaned


def _normalize_ioc_type(raw: str) -> IOCTypeEnum:
    cleaned = raw.strip().lower()
    if cleaned == "hash":
        cleaned = "file_hash"
    try:
        return IOCTypeEnum(cleaned)
    except ValueError as exc:
        raise ValueError(
            "Unsupported ioc_type; expected ip, domain, url, file_hash, cve, or email"
        ) from exc


def _normalize_verdict(raw: str) -> ObservableVerdictEnum:
    try:
        return ObservableVerdictEnum(raw.strip().lower())
    except ValueError as exc:
        raise ValueError(
            "Unsupported verdict; expected malicious, suspicious, benign, or unknown"
        ) from exc


def _normalize_sort_by(raw: str) -> str:
    cleaned = raw.strip().lower()
    if cleaned not in ALLOWED_TI_IOC_SORT_FIELDS:
        raise ValueError(
            f"Unsupported sort_by; expected one of {sorted(ALLOWED_TI_IOC_SORT_FIELDS)}"
        )
    return cleaned


def _normalize_sort_order(raw: str) -> SortOrderEnum:
    try:
        return SortOrderEnum(raw.strip().lower())
    except ValueError as exc:
        raise ValueError("Unsupported sort_order; expected asc or desc") from exc


def get_threat_intel_catalog_service() -> ReadOnlyThreatIntelCatalogService:
    """FastAPI dependency returning a settings-bound ReadOnlyThreatIntelCatalogService."""
    return ReadOnlyThreatIntelCatalogService(settings=app_settings)


def build_unmounted_threat_intelligence_router(
    *,
    service_provider: Optional[Callable[[], ReadOnlyThreatIntelCatalogService]] = None,
) -> APIRouter:
    """
    Construct the canonical `/api/v1/threat-intelligence/*` APIRouter
    with Bearer RBAC (`READ_ACCESS_ROLES`), rate limiting, and strict query allowlists.
    """
    router = APIRouter()
    dep_service = (
        service_provider if service_provider is not None else get_threat_intel_catalog_service
    )

    require_read_principal = require_rate_limited_roles(*READ_ACCESS_ROLES)

    @router.get(
        "/sources",
        status_code=status.HTTP_200_OK,
        response_model=ThreatIntelSourcesListResponse,
        summary="List Threat Intelligence Source Operational Status (Read-Only)",
    )
    async def list_threat_intel_sources(
        request: Request,
        _principal: AuthenticatedPrincipal = Depends(require_read_principal),
        service: ReadOnlyThreatIntelCatalogService = Depends(dep_service),
    ) -> Any:
        rejected = reject_unknown_query_params(request, _ALLOWED_SOURCES_QUERY_KEYS)
        if rejected is not None:
            return rejected
        limit_val, offset_val, errors = parse_pagination_params(request)
        if errors:
            return validation_errors_json_response(request, errors)
        try:
            return await service.list_sources(limit=limit_val, offset=offset_val)
        except Exception as exc:
            return map_service_exception_response(request, exc, context="ti.sources")

    @router.get(
        "/iocs",
        status_code=status.HTTP_200_OK,
        response_model=IOCListResponse,
        summary="List Validated Threat Intelligence IOCs (Read-Only, Gated)",
    )
    async def list_threat_intel_iocs(
        request: Request,
        _principal: AuthenticatedPrincipal = Depends(require_read_principal),
        service: ReadOnlyThreatIntelCatalogService = Depends(dep_service),
    ) -> Any:
        rejected = reject_unknown_query_params(request, _ALLOWED_IOC_QUERY_KEYS)
        if rejected is not None:
            return rejected

        errors: List[Dict[str, str]] = []
        limit_val, offset_val, page_errors = parse_pagination_params(request)
        errors.extend(page_errors)

        qp = request.query_params
        raw_ioc_type, err = parse_bounded_query_str(
            qp.get("ioc_type"), field="ioc_type", max_length=32
        )
        if err:
            errors.append(err)
        ioc_type_enum: Optional[IOCTypeEnum] = None
        if raw_ioc_type is not None:
            try:
                ioc_type_enum = _normalize_ioc_type(raw_ioc_type)
            except ValueError as exc:
                errors.append({"field": "query -> ioc_type", "message": str(exc), "type": "value_error"})

        raw_source_param = qp.get("source_id") if qp.get("source_id") is not None else qp.get("source")
        if qp.get("source_id") and qp.get("source") and qp.get("source_id") != qp.get("source"):
            errors.append(
                {
                    "field": "query -> source",
                    "message": "Conflicting source and source_id query values",
                    "type": "value_error",
                }
            )
        source_val, err = parse_bounded_query_str(
            raw_source_param,
            field="source",
            max_length=64,
            normalizer=_normalize_source_filter,
        )
        if err:
            errors.append(err)

        raw_verdict, err = parse_bounded_query_str(qp.get("verdict"), field="verdict", max_length=32)
        if err:
            errors.append(err)
        verdict_enum: Optional[ObservableVerdictEnum] = None
        if raw_verdict is not None:
            try:
                verdict_enum = _normalize_verdict(raw_verdict)
            except ValueError as exc:
                errors.append({"field": "query -> verdict", "message": str(exc), "type": "value_error"})

        tech_val, err = parse_bounded_query_str(
            qp.get("mitre_technique"),
            field="mitre_technique",
            max_length=16,
            normalizer=normalize_mitre_technique_id,
        )
        if err:
            errors.append(err)

        search_val, err = parse_bounded_query_str(
            qp.get("search"), field="search", max_length=MAX_SEARCH_LENGTH
        )
        if err:
            errors.append(err)

        ex_exp, err = parse_strict_query_bool(
            qp.get("exclude_expired"), field="exclude_expired", default=False
        )
        if err:
            errors.append(err)
        ex_rev, err = parse_strict_query_bool(
            qp.get("exclude_revoked"), field="exclude_revoked", default=False
        )
        if err:
            errors.append(err)
        ex_untrusted, err = parse_strict_query_bool(
            qp.get("exclude_untrusted"), field="exclude_untrusted", default=False
        )
        if err:
            errors.append(err)

        sort_by_val, err = parse_bounded_query_str(
            qp.get("sort_by"),
            field="sort_by",
            max_length=32,
            normalizer=_normalize_sort_by,
        )
        if err:
            errors.append(err)

        raw_sort_order, err = parse_bounded_query_str(
            qp.get("sort_order"), field="sort_order", max_length=8
        )
        if err:
            errors.append(err)
        sort_order_enum = SortOrderEnum.DESC
        if raw_sort_order is not None:
            try:
                sort_order_enum = _normalize_sort_order(raw_sort_order)
            except ValueError as exc:
                errors.append({"field": "query -> sort_order", "message": str(exc), "type": "value_error"})

        if errors:
            return validation_errors_json_response(request, errors)

        try:
            return await service.list_iocs(
                ioc_type=ioc_type_enum,
                source=source_val,
                verdict=verdict_enum,
                mitre_technique=tech_val,
                search=search_val,
                exclude_expired=bool(ex_exp),
                exclude_revoked=bool(ex_rev),
                exclude_untrusted=bool(ex_untrusted),
                sort_by=sort_by_val or "last_seen",
                sort_order=sort_order_enum,
                limit=limit_val,
                offset=offset_val,
            )
        except Exception as exc:
            return map_service_exception_response(request, exc, context="ti.iocs.list")

    @router.get(
        "/iocs/{ioc_id}",
        status_code=status.HTTP_200_OK,
        response_model=IOCDetailDTO,
        summary="Get Threat Intelligence IOC Detail by Canonical ID (Read-Only, Gated)",
    )
    async def get_threat_intel_ioc_detail(
        request: Request,
        ioc_id: str,
        _principal: AuthenticatedPrincipal = Depends(require_read_principal),
        service: ReadOnlyThreatIntelCatalogService = Depends(dep_service),
    ) -> Any:
        rejected = reject_unknown_query_params(request, frozenset())
        if rejected is not None:
            return rejected

        cleaned_id = ioc_id.strip()
        if (
            not cleaned_id
            or has_unsafe_control_chars(cleaned_id)
            or not _SAFE_IOC_ID_RE.fullmatch(cleaned_id)
        ):
            return single_validation_error_response(
                request,
                field="path -> ioc_id",
                message="ioc_id must be a valid canonical IOC identifier",
                error_type="identifier_parsing",
            )

        try:
            detail = await service.get_ioc_detail(cleaned_id)
        except Exception as exc:
            return map_service_exception_response(request, exc, context="ti.iocs.detail")

        if detail is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="IOC record not found",
            )
        return detail

    return router


router = build_unmounted_threat_intelligence_router()


__all__ = [
    "TI_READ_ONLY_ROUTER_PREFIX",
    "build_unmounted_threat_intelligence_router",
    "get_threat_intel_catalog_service",
    "router",
]
