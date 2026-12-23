"""
AutoSOC API v1 - LLM Provider Status Endpoint & Approval-Gated Provisional Builders
(Day 12 / Phase 4 Days 78-91)

Mounted Contract:
  - Exposes ONLY `GET /api/v1/llm/status` on the mounted `router`.

Approval-Gated Provisional Builders (INTENTIONALLY UNMOUNTED):
  - `POST /api/v1/llm/context` and `POST /api/v1/llm/generate-structured` MUST remain
    unmounted (HTTP 404 on `main.app`, 44 OpenAPI paths preserved) until explicit Project
    Owner authorization is recorded.
  - `build_unmounted_provisional_llm_router()` mirrors the Phase 3 unmounted router
    pattern for isolated RBAC, rate-limit, tenant-scope, cancellation, and DTO tests.
"""

from __future__ import annotations

import asyncio
import inspect
import logging
import re
from typing import Any, Callable, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.api.v1.endpoints._phase3_common import (
    correlation_headers,
    map_service_exception_response,
    reject_unknown_query_params,
    single_validation_error_response,
)
from app.audit.logger import emit_audit_event, safe_emit_audit_event
from app.auth.rbac import (
    ANALYST_OR_HIGHER_ROLES,
    GLOBAL_TENANT_SCOPE_ROLES,
    AuthenticatedPrincipal,
)
from app.core.config import settings
from app.core.logging import sanitize_log_text
from app.core.rate_limit import require_rate_limited_roles
from app.events.validation import has_unsafe_control_chars
from app.knowledge.contracts import RAGRetrievalStatusEnum, validate_strict_tenant_id
from app.llm import (
    LLMAnalysisTaskEnum,
    LLMGenerationRequest,
    LLMMessage,
    LLMProviderStatusResponse,
    LLMRagContextBoundary,
    LLMRagContextBundle,
    LLMRagContextRequest,
    LLMRuntimeService,
    StructuredGenerationResult,
    StructuredOutputStatusEnum,
    scrub_llm_error_message,
)
from app.llm.boundary import _STATIC_TRUSTED_SYSTEM_INSTRUCTIONS
from app.llm.security_evaluation import (
    PromptInputChannelEnum,
    _neutralize_all_boundary_delimiters,
    assess_prompt_security,
)

logger = logging.getLogger("autosoc")

_UNSAFE_PROVISIONAL_CTRL_BIDI_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f"
    r"\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff"
    r"\ufe00-\ufe0f\U000e0001-\U000e007f\U000e0100-\U000e01ef]"
)
_PROVISIONAL_SECRET_RE = re.compile(
    r"(?:(?:api[_-]?key|secret[_-]?key|password|access_token)\s*[:=]\s*[^\s,;]+"
    r"|(?<![A-Za-z0-9])sk-[A-Za-z0-9_-]{8,}\b"
    r"|(?<![A-Za-z0-9])(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}\b"
    r"|(?<![A-Za-z0-9])github_pat_[A-Za-z0-9_]{20,}\b"
    r"|(?<![A-Za-z0-9])AKIA[0-9A-Z]{16}\b"
    r"|(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{35}\b"
    r"|(?<![A-Za-z0-9])xox[baprs]-[A-Za-z0-9-]{10,}\b"
    r"|(?<![A-Za-z0-9])glpat-[A-Za-z0-9_-]{12,}\b"
    r"|(?<![A-Za-z0-9])eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
    r"|\bBearer\s+[A-Za-z0-9._-]{8,}\b"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----)",
    re.IGNORECASE,
)
_ANALYST_PROMPT_DELIMITER_RE = re.compile(
    r"---\s*(?:BEGIN|END)\s+UNTRUSTED\s+ANALYST\s+PROMPT\s*---",
    re.IGNORECASE,
)


def _neutralize_provisional_analyst_prompt(prompt: str) -> str:
    """Iteratively neutralize embedded Phase 2/4 and provisional analyst delimiters."""
    out = _neutralize_all_boundary_delimiters(prompt)
    for _ in range(8):
        updated = _ANALYST_PROMPT_DELIMITER_RE.sub("[REDACTED_DELIMITER]", out)
        updated = _neutralize_all_boundary_delimiters(updated)
        if updated == out:
            break
        out = updated
    return out

router = APIRouter()
_default_llm_service = LLMRuntimeService()


def get_llm_service() -> LLMRuntimeService:
    """
    FastAPI dependency provider resolving the active LLMRuntimeService.
    Uses `_default_llm_service` cleanly when settings point at the runtime singleton
    or when tests override either `Depends(get_llm_service)` or `_default_llm_service`.
    """
    return _default_llm_service


def get_llm_rag_boundary() -> LLMRagContextBoundary:
    """FastAPI dependency provider for the RAG-to-LLM context isolation boundary."""
    return LLMRagContextBoundary(
        default_chars_per_token_estimate=float(
            getattr(settings, "LLM_CONTEXT_CHARS_PER_TOKEN_ESTIMATE", 3.5)
        ),
        default_context_window_tokens=getattr(settings, "LLM_OLLAMA_NUM_CTX", None),
        default_reserved_output_tokens=getattr(settings, "LLM_MAX_TOKENS", None),
    )


def should_mount_provisional_llm_routes(settings_obj: Any = settings) -> bool:
    """
    Fail-closed gate controlling staging-only mounting of provisional LLM routes
    (`POST /api/v1/llm/context`, `POST /api/v1/llm/generate-structured`).
    Returns False under default config (`LLM_PROVISIONAL_ROUTES_ENABLED=False`),
    in production (`APP_ENV == 'production'`), and when both LLM and RAG flags are off.
    """
    if not bool(getattr(settings_obj, "LLM_PROVISIONAL_ROUTES_ENABLED", False)):
        return False
    if str(getattr(settings_obj, "APP_ENV", "production")).strip().lower() == "production":
        return False
    return bool(getattr(settings_obj, "LLM_ENABLED", False)) or bool(
        getattr(settings_obj, "KNOWLEDGE_RAG_ENABLED", False)
    )


def _record_pre_inference_security_telemetry(
    request: Request,
    principal: AuthenticatedPrincipal,
    raw_prompt: str,
) -> Dict[str, Any]:
    """
    GAP-D92-02 remediation: non-blocking pre-inference heuristic security telemetry.
    Never logs raw prompt content or secrets, and never bypasses mandatory deterministic
    post-inference validation gates if telemetry assessment fails.
    """
    try:
        assessment = assess_prompt_security(
            raw_prompt,
            channel=PromptInputChannelEnum.USER_QUERY,
            markdown_mode=False,
            max_length=32_768,
        )
        categories = sorted({c.value for c in assessment.attack_categories})
        telemetry: Dict[str, Any] = {
            "channel": assessment.channel.value,
            "injection_detected": bool(assessment.injection_detected),
            "attack_categories": categories,
            "indicator_count": len(assessment.indicators),
            "secret_redacted": bool(assessment.secret_redacted),
            "control_or_bidi_stripped": bool(assessment.control_or_bidi_stripped),
            "prompt_length": len(raw_prompt),
            "heuristic_only": True,
            "can_guarantee_safety": False,
            "treat_as_untrusted_data": True,
        }
        cid = getattr(getattr(request, "state", None), "correlation_id", None)
        if assessment.injection_detected or assessment.secret_redacted or assessment.control_or_bidi_stripped:
            logger.info(
                "Pre-inference prompt security telemetry flagged input [categories=%s, indicators=%d, secret_redacted=%s, ctrl_bidi=%s, heuristic_only=True]",
                ",".join(categories) or "none",
                telemetry["indicator_count"],
                telemetry["secret_redacted"],
                telemetry["control_or_bidi_stripped"],
            )
        safe_emit_audit_event(
            emitter=emit_audit_event,
            event_type="llm.prompt_security_assessment",
            actor=getattr(principal, "username", None),
            actor_role=principal.role.value if hasattr(getattr(principal, "role", None), "value") else None,
            resource_type="endpoint",
            resource_id=request.url.path,
            action=request.method,
            outcome="flagged" if assessment.injection_detected else "observed",
            correlation_id=cid,
            details=telemetry,
        )
        return telemetry
    except Exception as exc:
        logger.warning(
            "Non-blocking pre-inference security telemetry failed cleanly [error_type=%s]",
            type(exc).__name__,
        )
        return {"telemetry_error": type(exc).__name__, "heuristic_only": True, "can_guarantee_safety": False}


class ProvisionalStructuredGenerateRequest(BaseModel):
    """
    Strict pre-mount request contract for future approval-gated
    `POST /api/v1/llm/generate-structured`, aligned with frontend DTOs.
    """

    model_config = ConfigDict(extra="forbid")

    task: LLMAnalysisTaskEnum
    prompt: str = Field(min_length=1, max_length=32_768)
    model: Optional[str] = Field(default=None, min_length=1, max_length=128)
    max_tokens: Optional[int] = Field(default=None, ge=1, le=32_768)
    temperature: Optional[float] = Field(default=None, ge=0.0, le=2.0)
    allowed_evidence_refs: List[str] = Field(default_factory=list, max_length=32)
    response_schema_name: Optional[str] = Field(default=None, min_length=1, max_length=64)
    tenant_id: Optional[str] = Field(default=None, max_length=64)
    context_truncated: bool = False
    retrieval_truncated: bool = False
    context_window_tokens: Optional[int] = Field(default=None, ge=1, le=131_072)

    @field_validator("max_tokens", "context_window_tokens", mode="before")
    @classmethod
    def _reject_bool_float_max_tokens(cls, value: Any, info: Any) -> Any:
        if value is None:
            return None
        if isinstance(value, (bool, float)) or not isinstance(value, int):
            raise ValueError(f"{info.field_name} must be a strict positive integer")
        return value

    @field_validator("context_truncated", "retrieval_truncated", mode="before")
    @classmethod
    def _strict_truncation_bools(cls, value: Any, info: Any) -> bool:
        if not isinstance(value, bool):
            raise ValueError(f"{info.field_name} must be an explicit boolean")
        return value

    @field_validator("temperature", mode="before")
    @classmethod
    def _reject_bool_nonfinite_temp(cls, value: Any) -> Any:
        if value is None:
            return None
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError("temperature must be a finite number in [0.0, 2.0]")
        import math

        fval = float(value)
        if not math.isfinite(fval):
            raise ValueError("temperature must be finite")
        return fval

    @field_validator("prompt")
    @classmethod
    def _validate_safe_prompt(cls, value: str) -> str:
        if not isinstance(value, str) or _UNSAFE_PROVISIONAL_CTRL_BIDI_RE.search(value):
            raise ValueError("prompt contains disallowed control or directional characters")
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("prompt must not be empty")
        if _PROVISIONAL_SECRET_RE.search(cleaned):
            raise ValueError("prompt appears to contain credential or secret material")
        return value

    @field_validator("model", "response_schema_name")
    @classmethod
    def _validate_optional_singleline(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        if has_unsafe_control_chars(value):
            raise ValueError("field contains disallowed control characters")
        cleaned = value.strip()
        return cleaned or None

    @field_validator("allowed_evidence_refs")
    @classmethod
    def _validate_evidence_refs(cls, value: List[str]) -> List[str]:
        cleaned_refs: List[str] = []
        for raw in value:
            if not isinstance(raw, str) or _UNSAFE_PROVISIONAL_CTRL_BIDI_RE.search(raw):
                raise ValueError("evidence reference contains disallowed control characters")
            trimmed = raw.strip()
            if not trimmed:
                continue
            if len(trimmed) > 256:
                raise ValueError("evidence reference exceeds 256 characters")
            if trimmed not in cleaned_refs:
                cleaned_refs.append(trimmed)
        return cleaned_refs

    @field_validator("tenant_id")
    @classmethod
    def _validate_optional_tenant(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        return validate_strict_tenant_id(value, allow_none=False)


def _forbid_missing_llm_tenant(request: Request, principal: AuthenticatedPrincipal) -> None:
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
        details={"reason": "missing_principal_tenant", "tenant_id": None},
    )
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Authenticated principal lacks an assigned tenant boundary",
    )


def _resolve_principal_tenant_or_error(
    request: Request,
    principal: AuthenticatedPrincipal,
    requested_tenant: Optional[str],
    *,
    requested_field: str,
) -> tuple[Optional[str], Optional[JSONResponse]]:
    raw_principal_tenant = getattr(principal, "tenant_id", None)
    principal_tenant: Optional[str] = None
    if raw_principal_tenant is not None:
        try:
            principal_tenant = validate_strict_tenant_id(raw_principal_tenant, allow_none=False)
        except Exception as exc:
            return None, single_validation_error_response(
                request,
                field="auth -> tenant_id",
                message=str(exc),
            )
    if (
        principal_tenant is not None
        and requested_tenant is not None
        and requested_tenant != principal_tenant
    ):
        return None, single_validation_error_response(
            request,
            field=requested_field,
            message="Requested tenant_id conflicts with authenticated principal tenant boundary",
        )
    if (
        principal_tenant is None
        and getattr(principal, "role", None) not in GLOBAL_TENANT_SCOPE_ROLES
    ):
        _forbid_missing_llm_tenant(request, principal)
    return principal_tenant, None


@router.get(
    "/status",
    status_code=status.HTTP_200_OK,
    response_model=LLMProviderStatusResponse,
    summary="Get Configured LLM Provider Operational Status",
)
async def get_llm_provider_status(
    service: LLMRuntimeService = Depends(get_llm_service),
) -> LLMProviderStatusResponse:
    """
    Return sanitized readiness and configuration state (disabled, unconfigured,
    ready, unavailable, or error) for the configured LLM provider.
    """
    if service is _default_llm_service and getattr(_default_llm_service, "_settings", None) is settings:
        return await _default_llm_service.get_status()
    return await service.get_status()


def build_unmounted_provisional_llm_router(
    *,
    llm_service_provider: Optional[Callable[[], LLMRuntimeService]] = None,
    rag_boundary_provider: Optional[Callable[[], LLMRagContextBoundary]] = None,
) -> APIRouter:
    """
    Build the approval-gated Phase 4 provisional router (`/api/v1/llm/context` and
    `/api/v1/llm/generate-structured`). INTENTIONALLY NOT mounted onto `router`
    pending explicit Project Owner activation authorization.
    """
    provisional_router = APIRouter()
    require_analyst_rate_limited = require_rate_limited_roles(*ANALYST_OR_HIGHER_ROLES)
    dep_llm = llm_service_provider if llm_service_provider is not None else get_llm_service
    dep_rag = rag_boundary_provider if rag_boundary_provider is not None else get_llm_rag_boundary

    @provisional_router.post(
        "/context",
        status_code=status.HTTP_200_OK,
        response_model=LLMRagContextBundle,
        summary="Bounded Untrusted RAG Context Assembly (Provisional / Unmounted, Analyst+ RBAC)",
    )
    async def retrieve_provisional_llm_context(
        request: Request,
        payload: LLMRagContextRequest,
        principal: AuthenticatedPrincipal = Depends(require_analyst_rate_limited),
        boundary: LLMRagContextBoundary = Depends(dep_rag),
    ) -> Any:
        rejected = reject_unknown_query_params(request, frozenset())
        if rejected is not None:
            return rejected

        filter_tenant = payload.filters.tenant_id if payload.filters is not None else None
        principal_tenant, tenant_err = _resolve_principal_tenant_or_error(
            request,
            principal,
            filter_tenant,
            requested_field="body -> filters -> tenant_id",
        )
        if tenant_err is not None:
            return tenant_err

        try:
            b_sig = inspect.signature(boundary.retrieve_context)
            kwargs: Dict[str, Any] = {"tenant_id": principal_tenant}
            if principal_tenant is None and "allow_unscoped_global" in b_sig.parameters:
                kwargs["allow_unscoped_global"] = True
            bundle = await boundary.retrieve_context(payload, **kwargs)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            return map_service_exception_response(request, exc, context="llm.context.provisional")

        headers = correlation_headers(request)
        if bundle.status == RAGRetrievalStatusEnum.INVALID_QUERY:
            return single_validation_error_response(
                request,
                field="body",
                message=bundle.error_message or "Invalid context retrieval query",
            )
        if bundle.status == RAGRetrievalStatusEnum.TIMEOUT:
            return JSONResponse(
                status_code=status.HTTP_504_GATEWAY_TIMEOUT,
                content={
                    "detail": sanitize_log_text(bundle.error_message or "LLM context retrieval timed out", max_length=200),
                    "error_code": bundle.diagnostic_code or "dependency_timeout",
                },
                headers=headers,
            )
        if bundle.status in (
            RAGRetrievalStatusEnum.DISABLED,
            RAGRetrievalStatusEnum.UNCONFIGURED,
            RAGRetrievalStatusEnum.UNAVAILABLE,
        ):
            return JSONResponse(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content={
                    "detail": sanitize_log_text(bundle.error_message or "LLM context retrieval unavailable", max_length=200),
                    "error_code": bundle.diagnostic_code or "service_unavailable",
                },
                headers=headers,
            )
        if bundle.status == RAGRetrievalStatusEnum.ERROR:
            return JSONResponse(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                content={
                    "detail": "Context retrieval rejected by policy or backend fault",
                    "error_code": bundle.diagnostic_code or "context_retrieval_error",
                },
                headers=headers,
            )
        return bundle

    @provisional_router.post(
        "/generate-structured",
        status_code=status.HTTP_200_OK,
        response_model=StructuredGenerationResult,
        summary="Bounded Structured Advisory Generation (Provisional / Unmounted, Analyst+ RBAC)",
    )
    async def generate_provisional_structured_output(
        request: Request,
        payload: ProvisionalStructuredGenerateRequest,
        principal: AuthenticatedPrincipal = Depends(require_analyst_rate_limited),
        service: LLMRuntimeService = Depends(dep_llm),
    ) -> Any:
        rejected = reject_unknown_query_params(request, frozenset())
        if rejected is not None:
            return rejected

        principal_tenant, tenant_err = _resolve_principal_tenant_or_error(
            request,
            principal,
            payload.tenant_id,
            requested_field="body -> tenant_id",
        )
        if tenant_err is not None:
            return tenant_err

        effective_tenant = principal_tenant if principal_tenant is not None else payload.tenant_id
        _record_pre_inference_security_telemetry(request, principal, payload.prompt)
        safe_prompt_body = _neutralize_provisional_analyst_prompt(payload.prompt)
        bounded_request = LLMGenerationRequest(
            messages=[
                LLMMessage(role="system", content=_STATIC_TRUSTED_SYSTEM_INSTRUCTIONS),
                LLMMessage(
                    role="user",
                    content=(
                        f"Task={payload.task.value}; "
                        f"AllowedEvidenceRefs={payload.allowed_evidence_refs}\n"
                        f"--- BEGIN UNTRUSTED ANALYST PROMPT ---\n{safe_prompt_body}\n--- END UNTRUSTED ANALYST PROMPT ---"
                    ),
                ),
            ],
            model=payload.model,
            max_tokens=payload.max_tokens,
            temperature=payload.temperature,
            requested_context_tokens=payload.context_window_tokens,
            json_mode=True,
            response_schema_name=payload.response_schema_name,
        )

        try:
            gen_kwargs: Dict[str, Any] = {
                "allowed_evidence_refs": list(payload.allowed_evidence_refs),
                "expected_tenant_id": effective_tenant,
                "has_non_rag_authoritative_evidence": bool(payload.allowed_evidence_refs),
            }
            gsa_params = inspect.signature(service.generate_security_analysis).parameters
            if "context_truncated" in gsa_params:
                gen_kwargs["context_truncated"] = bool(payload.context_truncated)
            if "retrieval_truncated" in gsa_params:
                gen_kwargs["retrieval_truncated"] = bool(payload.retrieval_truncated)
            gen_result = await service.generate_security_analysis(bounded_request, **gen_kwargs)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.error(
                "Unexpected internal failure in provisional generate-structured",
                extra={"error_type": type(exc).__name__},
            )
            return JSONResponse(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                content={
                    "detail": "Internal error executing structured generation",
                    "error_code": "internal_server_error",
                },
                headers=correlation_headers(request),
            )

        body = gen_result.model_dump(mode="json")
        if body.get("error") and isinstance(body["error"], dict):
            body["error"]["message"] = scrub_llm_error_message(body["error"].get("message"))
        if isinstance(body.get("validation_errors"), list):
            for issue in body["validation_errors"]:
                if isinstance(issue, dict):
                    if isinstance(issue.get("field"), str):
                        issue["field"] = scrub_llm_error_message(issue["field"])[:128]
                    if isinstance(issue.get("message"), str):
                        issue["message"] = scrub_llm_error_message(issue["message"])
        body["action_authorization_granted"] = False

        headers = correlation_headers(request)
        if gen_result.ok:
            return JSONResponse(status_code=status.HTTP_200_OK, content=body, headers=headers)

        # Never leak raw unvalidated or secret-bearing model text in rejected API responses.
        body["provider_response"] = None

        if gen_result.status == StructuredOutputStatusEnum.TIMEOUT:
            return JSONResponse(
                status_code=status.HTTP_504_GATEWAY_TIMEOUT,
                content=body,
                headers=headers,
            )
        if gen_result.status in (
            StructuredOutputStatusEnum.DISABLED,
            StructuredOutputStatusEnum.UNCONFIGURED,
            StructuredOutputStatusEnum.UNAVAILABLE,
            StructuredOutputStatusEnum.MODEL_NOT_FOUND,
            StructuredOutputStatusEnum.UNSUPPORTED_CAPABILITY,
            StructuredOutputStatusEnum.PROVIDER_ERROR,
        ):
            return JSONResponse(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content=body,
                headers=headers,
            )
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content=body,
            headers=headers,
        )

    return provisional_router
