"""
AutoSOC API v1 - Read-Only MITRE ATT&CK Knowledge Router (Week 8 Day 55 - UNMOUNTED)

Route-Mounting Gate:
- Canonical route family: `/api/v1/mitre/*`.
- Intentionally NOT imported or mounted in `backend/app/api/v1/router.py` pending
  explicit project-owner authorization. `main.py::app.openapi()` remains at `30` routes.
- Exposes bounded read-only endpoints only (`GET /tactics`, `GET /techniques`,
  `GET /techniques/{technique_id}`) with strict `REQ-OUTPUT-004` identifier checks.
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
from app.events.query_contract import MAX_SEARCH_LENGTH
from app.events.validation import has_unsafe_control_chars
from app.mitre.contracts import (
    MitreTechniqueDisplayDTO,
    normalize_mitre_tactic_id,
    normalize_mitre_technique_id,
)
from app.threat_intelligence.persistence import (
    MitreTacticsListResponse,
    MitreTechniquesListResponse,
    ReadOnlyThreatIntelCatalogService,
)

MITRE_READ_ONLY_ROUTER_PREFIX = "/api/v1/mitre"

_SEMVER_RE = re.compile(r"^[0-9A-Za-z][0-9A-Za-z._+-]{0,31}$")

_ALLOWED_TACTICS_QUERY_KEYS = frozenset({"source_version"})
_ALLOWED_TECHNIQUES_QUERY_KEYS = frozenset(
    {
        "tactic",
        "technique_id",
        "sub_technique_id",
        "subtechnique_id",
        "search",
        "include_subtechniques",
        "include_deprecated",
        "exclude_revoked",
        "source_version",
        "limit",
        "offset",
    }
)


def _normalize_source_version(raw: str) -> str:
    cleaned = raw.strip()
    if not _SEMVER_RE.fullmatch(cleaned):
        raise ValueError("Invalid source_version format")
    return cleaned


def _normalize_subtechnique_id(raw: str) -> str:
    norm = normalize_mitre_technique_id(raw)
    if "." not in norm:
        raise ValueError("subtechnique_id must match T####.### format")
    return norm


def get_mitre_catalog_service() -> ReadOnlyThreatIntelCatalogService:
    """FastAPI dependency returning a settings-bound ReadOnlyThreatIntelCatalogService for MITRE."""
    return ReadOnlyThreatIntelCatalogService(settings=app_settings)


def build_unmounted_mitre_router(
    *,
    service_provider: Optional[Callable[[], ReadOnlyThreatIntelCatalogService]] = None,
) -> APIRouter:
    """
    Construct the canonical `/api/v1/mitre/*` APIRouter with Bearer RBAC
    (`READ_ACCESS_ROLES`), rate limiting, and strict `REQ-OUTPUT-004` validation.
    """
    router = APIRouter()
    dep_service = service_provider if service_provider is not None else get_mitre_catalog_service

    require_read_principal = require_rate_limited_roles(*READ_ACCESS_ROLES)

    @router.get(
        "/tactics",
        status_code=status.HTTP_200_OK,
        response_model=MitreTacticsListResponse,
        summary="List MITRE ATT&CK Enterprise Tactics (Read-Only)",
    )
    async def list_mitre_tactics(
        request: Request,
        _principal: AuthenticatedPrincipal = Depends(require_read_principal),
        service: ReadOnlyThreatIntelCatalogService = Depends(dep_service),
    ) -> Any:
        rejected = reject_unknown_query_params(request, _ALLOWED_TACTICS_QUERY_KEYS)
        if rejected is not None:
            return rejected

        source_ver, err = parse_bounded_query_str(
            request.query_params.get("source_version"),
            field="source_version",
            max_length=32,
            normalizer=_normalize_source_version,
        )
        if err:
            return validation_errors_json_response(request, [err])
        try:
            return await service.list_mitre_tactics(source_version=source_ver)
        except Exception as exc:
            return map_service_exception_response(request, exc, context="mitre.tactics")

    @router.get(
        "/techniques",
        status_code=status.HTTP_200_OK,
        response_model=MitreTechniquesListResponse,
        summary="List MITRE ATT&CK Techniques & Sub-techniques (Read-Only)",
    )
    async def list_mitre_techniques(
        request: Request,
        _principal: AuthenticatedPrincipal = Depends(require_read_principal),
        service: ReadOnlyThreatIntelCatalogService = Depends(dep_service),
    ) -> Any:
        rejected = reject_unknown_query_params(request, _ALLOWED_TECHNIQUES_QUERY_KEYS)
        if rejected is not None:
            return rejected

        errors: List[Dict[str, str]] = []
        limit_val, offset_val, page_errors = parse_pagination_params(request)
        errors.extend(page_errors)

        qp = request.query_params
        tactic_val, err = parse_bounded_query_str(
            qp.get("tactic"),
            field="tactic",
            max_length=16,
            normalizer=normalize_mitre_tactic_id,
        )
        if err:
            errors.append(err)

        tech_val, err = parse_bounded_query_str(
            qp.get("technique_id"),
            field="technique_id",
            max_length=16,
            normalizer=normalize_mitre_technique_id,
        )
        if err:
            errors.append(err)

        raw_sub = qp.get("subtechnique_id") if qp.get("subtechnique_id") is not None else qp.get("sub_technique_id")
        if qp.get("subtechnique_id") and qp.get("sub_technique_id") and qp.get("subtechnique_id") != qp.get("sub_technique_id"):
            errors.append(
                {
                    "field": "query -> subtechnique_id",
                    "message": "Conflicting subtechnique_id and sub_technique_id values",
                    "type": "value_error",
                }
            )
        sub_val, err = parse_bounded_query_str(
            raw_sub,
            field="subtechnique_id",
            max_length=16,
            normalizer=_normalize_subtechnique_id,
        )
        if err:
            errors.append(err)

        search_val, err = parse_bounded_query_str(
            qp.get("search"), field="search", max_length=MAX_SEARCH_LENGTH
        )
        if err:
            errors.append(err)

        source_ver, err = parse_bounded_query_str(
            qp.get("source_version"),
            field="source_version",
            max_length=32,
            normalizer=_normalize_source_version,
        )
        if err:
            errors.append(err)

        inc_sub, err = parse_strict_query_bool(
            qp.get("include_subtechniques"), field="include_subtechniques", default=True
        )
        if err:
            errors.append(err)

        inc_dep, err = parse_strict_query_bool(
            qp.get("include_deprecated"), field="include_deprecated", default=False
        )
        if err:
            errors.append(err)

        ex_rev, err = parse_strict_query_bool(
            qp.get("exclude_revoked"), field="exclude_revoked", default=True
        )
        if err:
            errors.append(err)

        if errors:
            return validation_errors_json_response(request, errors)

        try:
            return await service.list_mitre_techniques(
                tactic=tactic_val,
                technique_id=tech_val,
                subtechnique_id=sub_val,
                search=search_val,
                include_subtechniques=bool(inc_sub),
                include_deprecated=bool(inc_dep),
                exclude_revoked=bool(ex_rev),
                source_version=source_ver,
                limit=limit_val,
                offset=offset_val,
            )
        except Exception as exc:
            return map_service_exception_response(request, exc, context="mitre.techniques.list")

    @router.get(
        "/techniques/{technique_id}",
        status_code=status.HTTP_200_OK,
        response_model=MitreTechniqueDisplayDTO,
        summary="Get MITRE ATT&CK Technique Detail by Verified ATT&CK ID (Read-Only)",
    )
    async def get_mitre_technique_detail(
        request: Request,
        technique_id: str,
        _principal: AuthenticatedPrincipal = Depends(require_read_principal),
        service: ReadOnlyThreatIntelCatalogService = Depends(dep_service),
    ) -> Any:
        rejected = reject_unknown_query_params(request, frozenset())
        if rejected is not None:
            return rejected

        if not technique_id or has_unsafe_control_chars(technique_id):
            return single_validation_error_response(
                request,
                field="path -> technique_id",
                message="technique_id must match T#### or T####.###",
                error_type="identifier_parsing",
            )
        try:
            canon_id = normalize_mitre_technique_id(technique_id)
        except ValueError as exc:
            return single_validation_error_response(
                request,
                field="path -> technique_id",
                message=str(exc),
                error_type="identifier_parsing",
            )

        try:
            detail = await service.get_mitre_technique(canon_id)
        except Exception as exc:
            return map_service_exception_response(request, exc, context="mitre.techniques.detail")

        if detail is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="MITRE ATT&CK technique not found",
            )
        return detail

    return router


router = build_unmounted_mitre_router()


__all__ = [
    "MITRE_READ_ONLY_ROUTER_PREFIX",
    "build_unmounted_mitre_router",
    "get_mitre_catalog_service",
    "router",
]
