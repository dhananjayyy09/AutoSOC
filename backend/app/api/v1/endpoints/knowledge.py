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
from app.auth.rbac import (
    ANALYST_OR_HIGHER_ROLES,
    READ_ACCESS_ROLES,
    AuthenticatedPrincipal,
)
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

_ALLOWED_STATUS_QUERY_KEYS = frozenset({"collection_name"})
_ALLOWED_DOCUMENTS_QUERY_KEYS = frozenset(
    {
        "domain",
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


def build_unmounted_knowledge_router(
    *,
    service_provider: Optional[Callable[[], ReadOnlyKnowledgeService]] = None,
) -> APIRouter:
    """
    Construct the unmounted canonical `/api/v1/knowledge/*` APIRouter with Bearer RBAC,
    rate limiting, Qdrant read-only diagnostics, and bounded RAG retrieval.
    """
    router = APIRouter()
    default_service = ReadOnlyKnowledgeService()

    def _get_service() -> ReadOnlyKnowledgeService:
        return service_provider() if service_provider is not None else default_service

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
        service: ReadOnlyKnowledgeService = Depends(_get_service),
    ) -> Any:
        rejected = reject_unknown_query_params(request, _ALLOWED_STATUS_QUERY_KEYS)
        if rejected is not None:
            return rejected

        collection_val, err = parse_bounded_query_str(
            request.query_params.get("collection_name"),
            field="collection_name",
            max_length=63,
            normalizer=_normalize_collection_name,
        )
        if err:
            return validation_errors_json_response(request, [err])

        try:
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
        service: ReadOnlyKnowledgeService = Depends(_get_service),
    ) -> Any:
        rejected = reject_unknown_query_params(request, _ALLOWED_DOCUMENTS_QUERY_KEYS)
        if rejected is not None:
            return rejected

        errors: List[Dict[str, str]] = []
        limit_val, offset_val, page_errors = parse_pagination_params(request)
        errors.extend(page_errors)

        qp = request.query_params
        raw_domain, err = parse_bounded_query_str(qp.get("domain"), field="domain", max_length=64)
        if err:
            errors.append(err)
        domain_enum: Optional[KnowledgeDomainEnum] = None
        if raw_domain is not None:
            try:
                domain_enum = KnowledgeDomainEnum(raw_domain.lower())
            except ValueError:
                errors.append(
                    {
                        "field": "query -> domain",
                        "message": "Unsupported knowledge domain",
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
            return validation_errors_json_response(request, errors)

        try:
            return await service.list_documents(
                domain=domain_enum,
                source_id=source_val,
                tenant_id=tenant_val,
                mitre_technique=tech_val,
                mitre_tactic=tactic_val,
                ioc_ref=ioc_ref_val,
                search=search_val,
                exclude_expired=bool(ex_exp),
                exclude_revoked=bool(ex_rev),
                exclude_untrusted=bool(ex_untrusted),
                sort_by=sort_by_val or "collected_at",
                sort_order=sort_order_enum,
                limit=limit_val,
                offset=offset_val,
            )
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
        service: ReadOnlyKnowledgeService = Depends(_get_service),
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
            detail = await service.get_document_detail(canonical_doc_id, tenant_id=tenant_val)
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
        service: ReadOnlyKnowledgeService = Depends(_get_service),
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

        try:
            result = await service.retrieve_chunks(payload, tenant_id=principal_tenant)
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
                    "error_code": "dependency_timeout",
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
                    "error_code": "service_unavailable",
                },
                headers=headers,
            )
        if result.status == RAGRetrievalStatusEnum.ERROR:
            msg_lower = (result.error_message or "").lower()
            is_dim_mismatch = "dimension" in msg_lower and (
                "mismatch" in msg_lower or "does not match" in msg_lower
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
                    "error_code": "malformed_stored_data",
                },
                headers=headers,
            )
        return result

    return router


__all__ = [
    "KNOWLEDGE_READ_ONLY_ROUTER_PREFIX",
    "build_unmounted_knowledge_router",
]
