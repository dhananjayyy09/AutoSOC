"""
AutoSOC API v1 - Read-Only Knowledge & Qdrant Diagnostics Router (Week 8 Day 55 - UNMOUNTED)

Route-Mounting Gate:
- Canonical route family: `/api/v1/knowledge/*`.
- Intentionally NOT imported or mounted in `backend/app/api/v1/router.py` pending
  explicit project-owner authorization. `main.py::app.openapi()` remains at `30` routes.
- Exposes bounded read-only endpoints only (`GET /status`, `GET /documents`,
  `GET /documents/{document_id}`, `POST /retrieve`). No write/ingestion endpoints.
"""

from __future__ import annotations

import inspect
import re
from typing import Any, Callable, Dict, List, Optional, Tuple
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import JSONResponse

from app.api.v1.endpoints._phase3_common import (
    correlation_headers,
    map_service_exception_response,
    parse_bounded_query_str,
    parse_pagination_params,
    parse_strict_query_bool,
    reject_unknown_query_params,
    single_validation_error_response,
    validation_errors_json_response,
)
from app.audit.logger import emit_audit_event, safe_emit_audit_event
from app.auth.rbac import (
    ANALYST_OR_HIGHER_ROLES,
    GLOBAL_TENANT_SCOPE_ROLES,
    READ_ACCESS_ROLES,
    AuthenticatedPrincipal,
)
from app.core.config import settings as app_settings
from app.core.logging import sanitize_log_text
from app.core.rate_limit import require_rate_limited_roles
from app.events.query_contract import MAX_SEARCH_LENGTH, SortOrderEnum
from app.events.validation import has_unsafe_control_chars
from app.knowledge.contracts import (
    KnowledgeCollectionsOverview,
    KnowledgeDomainEnum,
    RAGQueryRequest,
    RAGRetrievalResult,
    RAGRetrievalStatusEnum,
    validate_strict_tenant_id,
)
from app.knowledge.persistence import (
    ALLOWED_KNOWLEDGE_DOC_SORT_FIELDS,
    KnowledgeDocumentListResponse,
    KnowledgeDocumentReadDTO,
    ReadOnlyKnowledgeService,
)
from app.mitre.contracts import normalize_mitre_tactic_id, normalize_mitre_technique_id

KNOWLEDGE_READ_ONLY_ROUTER_PREFIX = "/api/v1/knowledge"

_COLLECTION_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{2,62}$")
_SOURCE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._:-]{1,63}$")

_ALLOWED_STATUS_QUERY_KEYS = frozenset({"collection_name", "probe_live"})
_ALLOWED_DOCUMENTS_QUERY_KEYS = frozenset(
    {
        "domain",
        "domains",
        "source_id",
        "tenant_id",
        "mitre_technique",
        "mitre_tactic",
        "ioc_ref",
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
_ALLOWED_DETAIL_QUERY_KEYS = frozenset({"tenant_id"})


def _forbid_missing_principal_tenant(
    request: Request,
    principal: AuthenticatedPrincipal,
) -> None:
    """Fail closed with HTTP 403 when a non-global principal lacks an assigned tenant_id."""
    cid = getattr(getattr(request, "state", None), "correlation_id", None)
    safe_emit_audit_event(
        emitter=emit_audit_event,
        event_type="authz.deny",
        actor=getattr(principal, "username", None),
        actor_role=principal.role.value if hasattr(getattr(principal, "role", None), "value") else None,
        resource_type="endpoint",
        resource_id=request.url.path,
        action=request.method,
        outcome="denied",
        correlation_id=cid,
        details={
            "reason": "missing_principal_tenant",
            "tenant_id": None,
        },
    )
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Authenticated principal lacks an assigned tenant boundary",
    )


def _parse_optional_query_tenant(
    request: Request,
    principal: AuthenticatedPrincipal,
) -> Tuple[Optional[str], Optional[Dict[str, str]]]:
    qp = request.query_params
    query_tenant: Optional[str] = None
    if "tenant_id" in qp:
        raw_t = qp.get("tenant_id")
        try:
            query_tenant = validate_strict_tenant_id(raw_t, allow_none=False)
        except Exception as exc:
            return None, {
                "field": "query -> tenant_id",
                "message": sanitize_log_text(str(exc), max_length=200),
                "type": "value_error",
            }
    raw_principal_tenant = getattr(principal, "tenant_id", None)
    principal_tenant: Optional[str] = None
    if raw_principal_tenant is not None:
        try:
            principal_tenant = validate_strict_tenant_id(raw_principal_tenant, allow_none=False)
        except Exception as exc:
            return None, {
                "field": "auth -> tenant_id",
                "message": sanitize_log_text(str(exc), max_length=200),
                "type": "value_error",
            }
    if principal_tenant is not None and query_tenant is not None and principal_tenant != query_tenant:
        return None, {
            "field": "query -> tenant_id",
            "message": "Query tenant_id conflicts with authenticated principal tenant boundary",
            "type": "value_error",
        }
    if principal_tenant is None and getattr(principal, "role", None) not in GLOBAL_TENANT_SCOPE_ROLES:
        _forbid_missing_principal_tenant(request, principal)
    return principal_tenant if principal_tenant is not None else query_tenant, None


def _normalize_collection_name(raw: str) -> str:
    cleaned = raw.strip().lower()
    if not _COLLECTION_NAME_RE.fullmatch(cleaned):
        raise ValueError("collection_name must match ^[a-z][a-z0-9_]{2,62}$")
    return cleaned


def _normalize_source_id(raw: str) -> str:
    cleaned = raw.strip().lower()
    if not _SOURCE_ID_RE.fullmatch(cleaned):
        raise ValueError("source_id must match ^[a-z0-9][a-z0-9._:-]{1,63}$")
    return cleaned


def _normalize_sort_by(raw: str) -> str:
    cleaned = raw.strip().lower()
    if cleaned not in ALLOWED_KNOWLEDGE_DOC_SORT_FIELDS:
        raise ValueError(
            f"Unsupported sort_by; expected one of {sorted(ALLOWED_KNOWLEDGE_DOC_SORT_FIELDS)}"
        )
    return cleaned


def get_knowledge_service() -> ReadOnlyKnowledgeService:
    """FastAPI dependency returning a settings-bound ReadOnlyKnowledgeService."""
    return ReadOnlyKnowledgeService(settings=app_settings)


def build_unmounted_knowledge_router(
    *,
    service_provider: Optional[Callable[[], ReadOnlyKnowledgeService]] = None,
) -> APIRouter:
    """
    Construct the canonical `/api/v1/knowledge/*` APIRouter with Bearer RBAC,
    rate limiting, Qdrant read-only diagnostics, and bounded RAG retrieval.
    """
    router = APIRouter()
    dep_service = service_provider if service_provider is not None else get_knowledge_service

    require_read_principal = require_rate_limited_roles(*READ_ACCESS_ROLES)
    require_analyst_principal = require_rate_limited_roles(*ANALYST_OR_HIGHER_ROLES)

    @router.get(
        "/status",
        status_code=status.HTTP_200_OK,
        response_model=KnowledgeCollectionsOverview,
        summary="Get Read-Only Qdrant & Knowledge Collection Diagnostics",
    )
    async def get_knowledge_status(
        request: Request,
        _principal: AuthenticatedPrincipal = Depends(require_read_principal),
        service: ReadOnlyKnowledgeService = Depends(dep_service),
    ) -> Any:
        rejected = reject_unknown_query_params(request, _ALLOWED_STATUS_QUERY_KEYS)
        if rejected is not None:
            return rejected

        errors: List[Dict[str, str]] = []
        collection_val, err = parse_bounded_query_str(
            request.query_params.get("collection_name"),
            field="collection_name",
            max_length=63,
            normalizer=_normalize_collection_name,
        )
        if err:
            errors.append(err)
        probe_live_val, probe_err = parse_strict_query_bool(
            request.query_params.get("probe_live"),
            field="probe_live",
            default=False,
        )
        if probe_err:
            errors.append(probe_err)
        if errors:
            return validation_errors_json_response(request, errors)

        try:
            sig = inspect.signature(service.get_status_overview)
            if probe_live_val and "probe_live" in sig.parameters:
                return await service.get_status_overview(
                    collection_name=collection_val,
                    # pyrefly: ignore[unexpected-keyword]
                    probe_live=True,
                )
            return await service.get_status_overview(collection_name=collection_val)
        except Exception as exc:
            return map_service_exception_response(request, exc, context="knowledge.status")

    @router.get(
        "/documents",
        status_code=status.HTTP_200_OK,
        response_model=KnowledgeDocumentListResponse,
        summary="List Sanitized Knowledge Documents (Read-Only, Gated)",
    )
    async def list_knowledge_documents(
        request: Request,
        _principal: AuthenticatedPrincipal = Depends(require_read_principal),
        service: ReadOnlyKnowledgeService = Depends(dep_service),
    ) -> Any:
        rejected = reject_unknown_query_params(request, _ALLOWED_DOCUMENTS_QUERY_KEYS)
        if rejected is not None:
            return rejected

        errors: List[Dict[str, str]] = []
        has_domain_error = False
        limit_val, offset_val, page_errors = parse_pagination_params(request)
        errors.extend(page_errors)

        qp = request.query_params
        has_domain_key = "domain" in qp
        has_domains_key = "domains" in qp

        raw_domain, err = parse_bounded_query_str(qp.get("domain"), field="domain", max_length=64)
        if err:
            errors.append(err)
            has_domain_error = True
        domain_enum: Optional[KnowledgeDomainEnum] = None
        if raw_domain is not None:
            try:
                domain_enum = KnowledgeDomainEnum(raw_domain.lower())
            except ValueError:
                has_domain_error = True
                errors.append(
                    {
                        "field": "query -> domain",
                        "message": "Unsupported knowledge domain",
                        "type": "value_error",
                    }
                )
        elif has_domain_key:
            has_domain_error = True
            errors.append(
                {
                    "field": "query -> domain",
                    "message": "domain query parameter must not be blank",
                    "type": "value_error",
                }
            )

        domains_list: Optional[List[KnowledgeDomainEnum]] = None
        if has_domains_key:
            raw_domains_entries = qp.getlist("domains")
            raw_tokens: List[str] = []
            blank_segment = False
            bad_char_segment = False
            for raw_entry in raw_domains_entries:
                if has_unsafe_control_chars(raw_entry):
                    bad_char_segment = True
                    break
                parts = raw_entry.split(",")
                for part in parts:
                    cleaned_part = part.strip().lower()
                    if not cleaned_part:
                        blank_segment = True
                    else:
                        raw_tokens.append(cleaned_part)
            if bad_char_segment:
                has_domain_error = True
                errors.append(
                    {
                        "field": "query -> domains",
                        "message": "domains contains disallowed control characters",
                        "type": "value_error",
                    }
                )
            elif blank_segment or not raw_tokens:
                has_domain_error = True
                errors.append(
                    {
                        "field": "query -> domains",
                        "message": "domains must not be empty or contain blank items",
                        "type": "value_error",
                    }
                )
            elif len(raw_tokens) > len(KnowledgeDomainEnum):
                has_domain_error = True
                errors.append(
                    {
                        "field": "query -> domains",
                        "message": f"domains cannot contain more than {len(KnowledgeDomainEnum)} items",
                        "type": "value_error",
                    }
                )
            else:
                parsed_domains: List[KnowledgeDomainEnum] = []
                seen_domains: set[KnowledgeDomainEnum] = set()
                for tok in raw_tokens:
                    if len(tok) > 64:
                        has_domain_error = True
                        errors.append(
                            {
                                "field": "query -> domains",
                                "message": "domains token exceeds maximum length",
                                "type": "value_error",
                            }
                        )
                        break
                    try:
                        d_enum = KnowledgeDomainEnum(tok)
                    except ValueError:
                        has_domain_error = True
                        errors.append(
                            {
                                "field": "query -> domains",
                                "message": f"Unsupported knowledge domain '{tok}' in domains",
                                "type": "value_error",
                            }
                        )
                        break
                    if d_enum in seen_domains:
                        has_domain_error = True
                        errors.append(
                            {
                                "field": "query -> domains",
                                "message": f"Duplicate knowledge domain '{d_enum.value}' in domains",
                                "type": "value_error",
                            }
                        )
                        break
                    seen_domains.add(d_enum)
                    parsed_domains.append(d_enum)
                if len(parsed_domains) == len(raw_tokens):
                    domains_list = sorted(parsed_domains, key=lambda d: d.value)

        if has_domain_key and has_domains_key:
            has_domain_error = True
            errors.append(
                {
                    "field": "query -> domains",
                    "message": "Specify either 'domain' or 'domains', not both",
                    "type": "value_error",
                }
            )

        source_val, err = parse_bounded_query_str(
            qp.get("source_id"),
            field="source_id",
            max_length=64,
            normalizer=_normalize_source_id,
        )
        if err:
            errors.append(err)

        tenant_val, err = _parse_optional_query_tenant(request, _principal)
        if err:
            errors.append(err)

        tech_val, err = parse_bounded_query_str(
            qp.get("mitre_technique"),
            field="mitre_technique",
            max_length=16,
            normalizer=normalize_mitre_technique_id,
        )
        if err:
            errors.append(err)

        tactic_val, err = parse_bounded_query_str(
            qp.get("mitre_tactic"),
            field="mitre_tactic",
            max_length=16,
            normalizer=normalize_mitre_tactic_id,
        )
        if err:
            errors.append(err)

        ioc_ref_val, err = parse_bounded_query_str(
            qp.get("ioc_ref"), field="ioc_ref", max_length=256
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
                sort_order_enum = SortOrderEnum(raw_sort_order.lower())
            except ValueError:
                errors.append(
                    {
                        "field": "query -> sort_order",
                        "message": "Unsupported sort_order; expected asc or desc",
                        "type": "value_error",
                    }
                )

        if errors:
            resp = validation_errors_json_response(request, errors)
            if has_domain_error:
                import json as _json

                payload_data = _json.loads(resp.body.decode("utf-8"))
                payload_data["error_code"] = "invalid_domain_filter"
                return JSONResponse(
                    status_code=resp.status_code,
                    content=payload_data,
                    headers=dict(resp.headers),
                )
            return resp

        try:
            list_kwargs: Dict[str, Any] = {
                "domain": domain_enum,
                "source_id": source_val,
                "tenant_id": tenant_val,
                "mitre_technique": tech_val,
                "mitre_tactic": tactic_val,
                "ioc_ref": ioc_ref_val,
                "search": search_val,
                "exclude_expired": bool(ex_exp),
                "exclude_revoked": bool(ex_rev),
                "exclude_untrusted": bool(ex_untrusted),
                "sort_by": sort_by_val or "collected_at",
                "sort_order": sort_order_enum,
                "limit": limit_val,
                "offset": offset_val,
            }
            if domains_list is not None:
                list_kwargs["domains"] = domains_list
            list_sig = inspect.signature(service.list_documents)
            if tenant_val is None and "allow_unscoped_global" in list_sig.parameters:
                list_kwargs["allow_unscoped_global"] = True
            return await service.list_documents(**list_kwargs)
        except Exception as exc:
            return map_service_exception_response(request, exc, context="knowledge.documents.list")

    @router.get(
        "/documents/{document_id}",
        status_code=status.HTTP_200_OK,
        response_model=KnowledgeDocumentReadDTO,
        summary="Get Sanitized Knowledge Document Metadata & Chunk Index (Read-Only, Gated)",
    )
    async def get_knowledge_document_detail(
        request: Request,
        document_id: str,
        _principal: AuthenticatedPrincipal = Depends(require_read_principal),
        service: ReadOnlyKnowledgeService = Depends(dep_service),
    ) -> Any:
        rejected = reject_unknown_query_params(request, _ALLOWED_DETAIL_QUERY_KEYS)
        if rejected is not None:
            return rejected

        tenant_val, tenant_err = _parse_optional_query_tenant(request, _principal)
        if tenant_err is not None:
            return validation_errors_json_response(request, [tenant_err])

        if not document_id or has_unsafe_control_chars(document_id):
            return single_validation_error_response(
                request,
                field="path -> document_id",
                message="document_id must be a valid UUID string",
                error_type="uuid_parsing",
            )
        try:
            canonical_doc_id = str(UUID(document_id.strip()))
        except ValueError:
            return single_validation_error_response(
                request,
                field="path -> document_id",
                message="document_id must be a valid UUID string",
                error_type="uuid_parsing",
            )

        try:
            detail_sig = inspect.signature(service.get_document_detail)
            detail_kwargs: Dict[str, Any] = {"tenant_id": tenant_val}
            if tenant_val is None and "allow_unscoped_global" in detail_sig.parameters:
                detail_kwargs["allow_unscoped_global"] = True
            detail = await service.get_document_detail(canonical_doc_id, **detail_kwargs)
        except Exception as exc:
            return map_service_exception_response(
                request, exc, context="knowledge.documents.detail"
            )

        if detail is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Knowledge document not found",
            )
        return detail

    @router.post(
        "/retrieve",
        status_code=status.HTTP_200_OK,
        response_model=RAGRetrievalResult,
        summary="Bounded Semantic Knowledge Retrieval (Read-Only Query, Analyst+ RBAC)",
    )
    async def retrieve_knowledge_chunks(
        request: Request,
        payload: RAGQueryRequest,
        _principal: AuthenticatedPrincipal = Depends(require_analyst_principal),
        service: ReadOnlyKnowledgeService = Depends(dep_service),
    ) -> Any:
        rejected = reject_unknown_query_params(request, frozenset())
        if rejected is not None:
            return rejected

        raw_principal_tenant = getattr(_principal, "tenant_id", None)
        principal_tenant: Optional[str] = None
        if raw_principal_tenant is not None:
            try:
                principal_tenant = validate_strict_tenant_id(raw_principal_tenant, allow_none=False)
            except Exception as exc:
                return single_validation_error_response(
                    request,
                    field="auth -> tenant_id",
                    message=str(exc),
                )

        if (
            principal_tenant is not None
            and payload.filters is not None
            and payload.filters.tenant_id is not None
            and payload.filters.tenant_id != principal_tenant
        ):
            return single_validation_error_response(
                request,
                field="body -> filters -> tenant_id",
                message="Filter tenant_id conflicts with authenticated principal tenant boundary",
            )

        if (
            principal_tenant is None
            and getattr(_principal, "role", None) not in GLOBAL_TENANT_SCOPE_ROLES
        ):
            _forbid_missing_principal_tenant(request, _principal)

        try:
            svc_sig = inspect.signature(service.retrieve_chunks)
            ret_kwargs: Dict[str, Any] = {"tenant_id": principal_tenant}
            if principal_tenant is None and "allow_unscoped_global" in svc_sig.parameters:
                ret_kwargs["allow_unscoped_global"] = True
            result = await service.retrieve_chunks(payload, **ret_kwargs)
        except Exception as exc:
            return map_service_exception_response(request, exc, context="knowledge.retrieve")

        headers = correlation_headers(request)
        if result.status == RAGRetrievalStatusEnum.INVALID_QUERY:
            return single_validation_error_response(
                request,
                field="body",
                message=result.error_message or "Invalid retrieval query",
            )
        if result.status == RAGRetrievalStatusEnum.TIMEOUT:
            return JSONResponse(
                status_code=status.HTTP_504_GATEWAY_TIMEOUT,
                content={
                    "detail": sanitize_log_text(result.error_message or "Knowledge retrieval timed out", max_length=200),
                    "error_code": result.diagnostic_code or "dependency_timeout",
                },
                headers=headers,
            )
        if result.status in (
            RAGRetrievalStatusEnum.DISABLED,
            RAGRetrievalStatusEnum.UNCONFIGURED,
            RAGRetrievalStatusEnum.UNAVAILABLE,
        ):
            return JSONResponse(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content={
                    "detail": sanitize_log_text(result.error_message or "Knowledge retrieval unavailable", max_length=200),
                    "error_code": result.diagnostic_code or "service_unavailable",
                },
                headers=headers,
            )
        if result.status == RAGRetrievalStatusEnum.ERROR:
            msg_lower = (result.error_message or "").lower()
            is_dim_mismatch = result.diagnostic_code == "embedding_dimension_mismatch" or (
                "dimension" in msg_lower
                and ("mismatch" in msg_lower or "does not match" in msg_lower)
            )
            if is_dim_mismatch:
                return JSONResponse(
                    status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                    content={
                        "detail": "Configured embedding dimension does not match target knowledge collection",
                        "error_code": "embedding_dimension_mismatch",
                    },
                    headers=headers,
                )
            return JSONResponse(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                content={
                    "detail": "Malformed or policy-rejected stored knowledge payload",
                    "error_code": result.diagnostic_code or "malformed_stored_data",
                },
                headers=headers,
            )
        return result

    return router


router = build_unmounted_knowledge_router()


__all__ = [
    "KNOWLEDGE_READ_ONLY_ROUTER_PREFIX",
    "build_unmounted_knowledge_router",
    "get_knowledge_service",
    "router",
]
