"""
AutoSOC - LLM Runtime Service, Dependency Injection & Structured Dispatch (Day 12 / Phase 4 Days 78-81)

Resolves configured local LLM providers (`ollama` or `fixture`), enforces config/timeout/
size guardrails, supports normalized text + schema-constrained structured generation,
and exposes FastAPI dependency providers without vendor SDK lock-in or secret leaks.
"""

import asyncio
import inspect
from typing import Any, Callable, Optional, Tuple, Type, TypeVar

from pydantic import BaseModel as PydanticBaseModel

from app.core.config import settings
from app.llm.ollama_adapter import (
    DeterministicFixtureLLMProvider,
    OllamaLLMProvider,
)
from app.llm.provider_contract import LLMProviderProtocol, scrub_llm_error_message
from app.llm.schemas import (
    LLMErrorCategoryEnum,
    LLMErrorInfo,
    LLMGenerationRequest,
    LLMGenerationResponse,
    LLMProviderCapabilities,
    LLMProviderStatusEnum,
    LLMProviderStatusResponse,
    attach_status_context_telemetry,
    sanitize_base_url,
    utc_now_iso,
)
from app.llm.structured_output import (
    DEFAULT_MAX_STRUCTURED_JSON_BYTES,
    StructuredGenerationResult,
    StructuredOutputStatusEnum,
    build_structured_generation_failure,
    validate_structured_json_output,
)

SchemaT = TypeVar("SchemaT", bound=PydanticBaseModel)


def build_configured_llm_provider(app_settings: Any) -> Optional[LLMProviderProtocol]:
    """Instantiate the configured local LLM provider from validated Settings."""
    provider_name = str(getattr(app_settings, "LLM_PROVIDER", "ollama") or "ollama").strip().lower()
    timeout_seconds = float(getattr(app_settings, "LLM_TIMEOUT_SECONDS", 30.0))
    max_tokens = int(getattr(app_settings, "LLM_MAX_TOKENS", 512))
    temperature = float(getattr(app_settings, "LLM_TEMPERATURE", 0.1))
    max_response_bytes = int(
        getattr(app_settings, "LLM_MAX_RESPONSE_BYTES", DEFAULT_MAX_STRUCTURED_JSON_BYTES)
    )
    model = str(getattr(app_settings, "LLM_MODEL", "") or "").strip()
    base_url = getattr(app_settings, "LLM_BASE_URL", None)

    if provider_name == "ollama":
        return OllamaLLMProvider(
            base_url=base_url,
            model=model,
            timeout_seconds=timeout_seconds,
            max_tokens=max_tokens,
            temperature=temperature,
            max_response_bytes=max_response_bytes,
            keep_alive=getattr(app_settings, "LLM_OLLAMA_KEEP_ALIVE", None),
            num_ctx=getattr(app_settings, "LLM_OLLAMA_NUM_CTX", None),
        )
    if provider_name == "fixture":
        return DeterministicFixtureLLMProvider(
            model=model,
            timeout_seconds=timeout_seconds,
            max_tokens=max_tokens,
            temperature=temperature,
            max_response_bytes=max_response_bytes,
            supports_structured_output=bool(
                getattr(app_settings, "LLM_STRUCTURED_OUTPUT_ENABLED", True)
            ),
        )
    return None


class LLMRuntimeService:
    """
    Coordinates provider resolution, sanitized readiness status checks, bounded text
    generation, and schema-validated structured outputs without vendor SDK lock-in.
    """

    def __init__(
        self,
        *,
        settings_obj: Any = settings,
        provider: Optional[LLMProviderProtocol] = None,
    ) -> None:
        self._settings = settings_obj
        self._explicit_provider = provider

    @classmethod
    def from_settings(
        cls,
        settings_obj: Any = settings,
        *,
        provider: Optional[LLMProviderProtocol] = None,
    ) -> "LLMRuntimeService":
        """Construct an `LLMRuntimeService` bound explicitly to `settings_obj`."""
        return cls(settings_obj=settings_obj, provider=provider)

    @property
    def enabled(self) -> bool:
        return bool(getattr(self._settings, "LLM_ENABLED", False))

    @property
    def structured_output_enabled(self) -> bool:
        return bool(getattr(self._settings, "LLM_STRUCTURED_OUTPUT_ENABLED", True))

    @property
    def provider_name(self) -> str:
        if self._explicit_provider is not None:
            return self._explicit_provider.provider_id
        return str(getattr(self._settings, "LLM_PROVIDER", "ollama") or "ollama").strip().lower()

    @property
    def model_name(self) -> Optional[str]:
        if self._explicit_provider is not None:
            return self._explicit_provider.model_name or None
        raw = str(getattr(self._settings, "LLM_MODEL", "") or "").strip()
        return raw or None

    @property
    def timeout_seconds(self) -> float:
        return float(getattr(self._settings, "LLM_TIMEOUT_SECONDS", 30.0))

    @property
    def max_tokens(self) -> int:
        return int(getattr(self._settings, "LLM_MAX_TOKENS", 512))

    @property
    def temperature(self) -> float:
        return float(getattr(self._settings, "LLM_TEMPERATURE", 0.1))

    @property
    def max_response_bytes(self) -> int:
        return int(
            getattr(self._settings, "LLM_MAX_RESPONSE_BYTES", DEFAULT_MAX_STRUCTURED_JSON_BYTES)
        )

    @property
    def sanitized_base_url(self) -> Optional[str]:
        return sanitize_base_url(getattr(self._settings, "LLM_BASE_URL", None))

    def resolve_provider(self) -> Optional[LLMProviderProtocol]:
        if self._explicit_provider is not None:
            return self._explicit_provider
        return build_configured_llm_provider(self._settings)

    async def get_status(
        self,
        *,
        probe_metadata: bool = False,
        probe_inference: bool = False,
        requested_context_tokens: Optional[int] = None,
    ) -> LLMProviderStatusResponse:
        """
        Return sanitized LLM readiness state:
        disabled -> unconfigured -> ready | unavailable | error.
        Makes zero external calls when disabled or unconfigured.
        """
        provider = self.resolve_provider()
        now = utc_now_iso()
        caps = (
            provider.capabilities
            if provider is not None
            else LLMProviderCapabilities()
        )
        configured = provider.is_configured() if provider is not None else False
        reported_base = (
            getattr(provider, "base_url", None)
            if provider is not None
            else self.sanitized_base_url
        )
        raw_num_ctx = getattr(provider, "_num_ctx", None) if provider is not None else None
        if raw_num_ctx is None:
            raw_num_ctx = getattr(self._settings, "LLM_OLLAMA_NUM_CTX", None)
        configured_num_ctx: Optional[int] = (
            int(raw_num_ctx)
            if isinstance(raw_num_ctx, int) and not isinstance(raw_num_ctx, bool) and raw_num_ctx >= 1
            else None
        )

        def _finalize(status_obj: LLMProviderStatusResponse) -> LLMProviderStatusResponse:
            return attach_status_context_telemetry(
                status_obj,
                configured_num_ctx_override=configured_num_ctx,
                requested_context_tokens=requested_context_tokens,
                max_response_bytes=self.max_response_bytes,
            )

        if not self.enabled:
            return _finalize(
                LLMProviderStatusResponse(
                    enabled=False,
                    configured=configured,
                    provider=self.provider_name,
                    model=self.model_name,
                    base_url=reported_base,
                    status=LLMProviderStatusEnum.DISABLED,
                    available=False,
                    provider_available=None,
                    model_available=None,
                    inference_verified=False,
                    runtime_context_tokens=configured_num_ctx,
                    timeout_seconds=self.timeout_seconds,
                    max_tokens=self.max_tokens,
                    temperature=self.temperature,
                    capabilities=caps,
                    error=None,
                    checked_at=now,
                )
            )

        if provider is None:
            return _finalize(
                LLMProviderStatusResponse(
                    enabled=True,
                    configured=False,
                    provider=self.provider_name,
                    model=self.model_name,
                    base_url=self.sanitized_base_url,
                    status=LLMProviderStatusEnum.ERROR,
                    available=False,
                    provider_available=False,
                    model_available=False,
                    inference_verified=False,
                    runtime_context_tokens=configured_num_ctx,
                    timeout_seconds=self.timeout_seconds,
                    max_tokens=self.max_tokens,
                    temperature=self.temperature,
                    capabilities=caps,
                    error=LLMErrorInfo(
                        category=LLMErrorCategoryEnum.PROVIDER_ERROR,
                        message=scrub_llm_error_message(
                            f"Unsupported LLM provider '{self.provider_name}'"
                        ),
                        retryable=False,
                    ),
                    checked_at=now,
                )
            )

        if not configured:
            return _finalize(
                LLMProviderStatusResponse(
                    enabled=True,
                    configured=False,
                    provider=provider.provider_id,
                    model=provider.model_name or None,
                    base_url=reported_base,
                    status=LLMProviderStatusEnum.UNCONFIGURED,
                    available=False,
                    provider_available=None,
                    model_available=False,
                    inference_verified=False,
                    runtime_context_tokens=configured_num_ctx,
                    timeout_seconds=self.timeout_seconds,
                    max_tokens=self.max_tokens,
                    temperature=self.temperature,
                    capabilities=provider.capabilities,
                    error=LLMErrorInfo(
                        category=LLMErrorCategoryEnum.UNCONFIGURED,
                        message="LLM provider is enabled but missing model or base URL configuration",
                        retryable=False,
                    ),
                    checked_at=now,
                )
            )

        try:
            check_kwargs: dict[str, Any] = {"timeout_seconds": self.timeout_seconds}
            sig_params = inspect.signature(provider.check_readiness).parameters
            if "probe_metadata" in sig_params:
                check_kwargs["probe_metadata"] = probe_metadata
            if "probe_inference" in sig_params:
                check_kwargs["probe_inference"] = probe_inference
            if "requested_context_tokens" in sig_params:
                check_kwargs["requested_context_tokens"] = requested_context_tokens
            res = await asyncio.wait_for(
                provider.check_readiness(**check_kwargs),
                timeout=self.timeout_seconds,
            )
            if res.error is not None:
                scrubbed = scrub_llm_error_message(res.error.message)
                if scrubbed != res.error.message:
                    res = res.model_copy(
                        update={"error": res.error.model_copy(update={"message": scrubbed})}
                    )
            return _finalize(res) if res.context_telemetry is None else res
        except asyncio.CancelledError:
            raise
        except asyncio.TimeoutError:
            return _finalize(
                LLMProviderStatusResponse(
                    enabled=True,
                    configured=True,
                    provider=provider.provider_id,
                    model=provider.model_name or None,
                    base_url=reported_base,
                    status=LLMProviderStatusEnum.UNAVAILABLE,
                    available=False,
                    provider_available=False,
                    model_available=None,
                    inference_verified=False,
                    runtime_context_tokens=configured_num_ctx,
                    timeout_seconds=self.timeout_seconds,
                    max_tokens=self.max_tokens,
                    temperature=self.temperature,
                    capabilities=provider.capabilities,
                    error=LLMErrorInfo(
                        category=LLMErrorCategoryEnum.TIMEOUT,
                        message=f"LLM readiness check timed out after {self.timeout_seconds:.1f}s",
                        retryable=True,
                    ),
                    checked_at=now,
                )
            )
        except Exception as exc:
            return _finalize(
                LLMProviderStatusResponse(
                    enabled=True,
                    configured=True,
                    provider=provider.provider_id,
                    model=provider.model_name or None,
                    base_url=reported_base,
                    status=LLMProviderStatusEnum.ERROR,
                    available=False,
                    provider_available=False,
                    model_available=None,
                    inference_verified=False,
                    runtime_context_tokens=configured_num_ctx,
                    timeout_seconds=self.timeout_seconds,
                    max_tokens=self.max_tokens,
                    temperature=self.temperature,
                    capabilities=provider.capabilities,
                    error=LLMErrorInfo(
                        category=LLMErrorCategoryEnum.PROVIDER_ERROR,
                        message=scrub_llm_error_message(
                            f"LLM readiness check failed: {type(exc).__name__}"
                        ),
                        retryable=False,
                    ),
                    checked_at=now,
                )
            )

    async def generate(self, request: LLMGenerationRequest) -> LLMGenerationResponse:
        """Execute a bounded generation call enforcing enabled/configured guards and timeout."""
        model = (request.model or self.model_name or "").strip()
        structured_requested = bool(request.json_mode or request.response_schema is not None)
        if not self.enabled:
            return LLMGenerationResponse(
                provider=self.provider_name,
                model=model,
                ok=False,
                structured_output_requested=structured_requested,
                error=LLMErrorInfo(
                    category=LLMErrorCategoryEnum.DISABLED,
                    message="LLM runtime is disabled",
                    retryable=False,
                ),
            )

        provider = self.resolve_provider()
        if provider is None:
            return LLMGenerationResponse(
                provider=self.provider_name,
                model=model,
                ok=False,
                structured_output_requested=structured_requested,
                error=LLMErrorInfo(
                    category=LLMErrorCategoryEnum.PROVIDER_ERROR,
                    message=scrub_llm_error_message(
                        f"Unsupported LLM provider '{self.provider_name}'"
                    ),
                    retryable=False,
                ),
            )

        if not provider.is_configured():
            return LLMGenerationResponse(
                provider=provider.provider_id,
                model=model,
                ok=False,
                structured_output_requested=structured_requested,
                error=LLMErrorInfo(
                    category=LLMErrorCategoryEnum.UNCONFIGURED,
                    message="LLM provider is not configured",
                    retryable=False,
                ),
            )

        resolved_model = (request.model or provider.model_name or "").strip()
        same_model = (not request.model) or (
            resolved_model.lower() == (provider.model_name or "").strip().lower()
        )
        if same_model and not provider.capabilities.supports_chat:
            return LLMGenerationResponse(
                provider=provider.provider_id,
                model=resolved_model,
                ok=False,
                structured_output_requested=structured_requested,
                error=LLMErrorInfo(
                    category=LLMErrorCategoryEnum.UNSUPPORTED_CAPABILITY,
                    message=scrub_llm_error_message(
                        f"Provider '{provider.provider_id}' / model '{resolved_model}' does not support chat completion"
                    ),
                    retryable=False,
                ),
            )

        effective_timeout = (
            float(request.timeout_seconds)
            if request.timeout_seconds is not None
            else self.timeout_seconds
        )
        try:
            resp = await asyncio.wait_for(
                provider.generate(request),
                timeout=effective_timeout,
            )
            if not resp.ok and resp.error is not None:
                scrubbed = scrub_llm_error_message(resp.error.message)
                if scrubbed != resp.error.message:
                    resp = resp.model_copy(
                        update={"error": resp.error.model_copy(update={"message": scrubbed})}
                    )
            return resp
        except asyncio.CancelledError:
            raise
        except asyncio.TimeoutError:
            return LLMGenerationResponse(
                provider=provider.provider_id,
                model=model or provider.model_name,
                ok=False,
                structured_output_requested=structured_requested,
                error=LLMErrorInfo(
                    category=LLMErrorCategoryEnum.TIMEOUT,
                    message=f"LLM request timed out after {effective_timeout:.1f}s",
                    retryable=True,
                ),
            )
        except Exception as exc:
            return LLMGenerationResponse(
                provider=provider.provider_id,
                model=model or provider.model_name,
                ok=False,
                structured_output_requested=structured_requested,
                error=LLMErrorInfo(
                    category=LLMErrorCategoryEnum.PROVIDER_ERROR,
                    message=scrub_llm_error_message(
                        f"LLM provider error: {type(exc).__name__}"
                    ),
                    retryable=False,
                ),
            )

    async def generate_structured(
        self,
        request: LLMGenerationRequest,
        output_model: Type[SchemaT],
        *,
        reject_unexpected_fields: bool = True,
        pass_schema_to_provider: bool = True,
        semantic_validator: Optional[Callable[[SchemaT], Tuple[bool, Optional[str]]]] = None,
        context_truncated: bool = False,
        retrieval_truncated: bool = False,
        context_budget: Optional[dict[str, Any]] = None,
    ) -> StructuredGenerationResult:
        """
        Execute bounded generation and strictly parse + validate the JSON output against
        `output_model`, returning explicit normalized provider or schema failure states.
        """
        schema_name = output_model.__name__
        model_label = (request.model or self.model_name or "").strip()

        if not self.enabled:
            return StructuredGenerationResult(
                ok=False,
                status=StructuredOutputStatusEnum.DISABLED,
                provider=self.provider_name,
                model=model_label,
                schema_name=schema_name,
                error=LLMErrorInfo(
                    category=LLMErrorCategoryEnum.DISABLED,
                    message="LLM runtime is disabled",
                    retryable=False,
                ),
            )

        if not self.structured_output_enabled:
            return StructuredGenerationResult(
                ok=False,
                status=StructuredOutputStatusEnum.UNSUPPORTED_CAPABILITY,
                provider=self.provider_name,
                model=model_label,
                schema_name=schema_name,
                error=LLMErrorInfo(
                    category=LLMErrorCategoryEnum.UNSUPPORTED_CAPABILITY,
                    message="Structured output generation is disabled by LLM_STRUCTURED_OUTPUT_ENABLED",
                    retryable=False,
                ),
            )

        provider = self.resolve_provider()
        if provider is None:
            return StructuredGenerationResult(
                ok=False,
                status=StructuredOutputStatusEnum.PROVIDER_ERROR,
                provider=self.provider_name,
                model=model_label,
                schema_name=schema_name,
                error=LLMErrorInfo(
                    category=LLMErrorCategoryEnum.PROVIDER_ERROR,
                    message=scrub_llm_error_message(
                        f"Unsupported LLM provider '{self.provider_name}'"
                    ),
                    retryable=False,
                ),
            )

        if not provider.is_configured():
            return StructuredGenerationResult(
                ok=False,
                status=StructuredOutputStatusEnum.UNCONFIGURED,
                provider=provider.provider_id,
                model=model_label,
                schema_name=schema_name,
                error=LLMErrorInfo(
                    category=LLMErrorCategoryEnum.UNCONFIGURED,
                    message="LLM provider is not configured",
                    retryable=False,
                ),
            )

        caps = provider.capabilities
        if not caps.supports_json_mode and not caps.supports_structured_output:
            return StructuredGenerationResult(
                ok=False,
                status=StructuredOutputStatusEnum.UNSUPPORTED_CAPABILITY,
                provider=provider.provider_id,
                model=model_label or provider.model_name,
                schema_name=schema_name,
                error=LLMErrorInfo(
                    category=LLMErrorCategoryEnum.UNSUPPORTED_CAPABILITY,
                    message=f"Provider '{provider.provider_id}' does not support JSON or structured output",
                    retryable=False,
                ),
            )

        updates: dict[str, Any] = {"json_mode": True}
        if (
            pass_schema_to_provider
            and caps.supports_structured_output
            and request.response_schema is None
        ):
            updates["response_schema"] = output_model.model_json_schema()
            updates["response_schema_name"] = schema_name
        bounded_req = request.model_copy(update=updates)

        raw_resp = await self.generate(bounded_req)
        trunc_flag = bool(
            context_truncated
            or (raw_resp.metadata or {}).get("truncated_by_finish_reason")
            or raw_resp.finish_reason == "length"
        )
        safe_budget = dict(context_budget) if isinstance(context_budget, dict) else None
        if not raw_resp.ok:
            fail_res = build_structured_generation_failure(
                raw_resp, schema_name=schema_name
            )
            return fail_res.model_copy(
                update={
                    "context_truncated": trunc_flag,
                    "retrieval_truncated": bool(retrieval_truncated),
                    "context_budget": safe_budget,
                }
            )

        max_json_bytes = (
            min(int(bounded_req.max_response_bytes), self.max_response_bytes)
            if bounded_req.max_response_bytes is not None
            else self.max_response_bytes
        )
        val_res = validate_structured_json_output(
            raw_resp.content,
            output_model,
            reject_unexpected_fields=reject_unexpected_fields,
            max_bytes=max_json_bytes,
            semantic_validator=semantic_validator,
        )
        return StructuredGenerationResult(
            ok=val_res.ok,
            status=val_res.status,
            provider=raw_resp.provider,
            model=raw_resp.model,
            schema_name=schema_name,
            syntactically_valid_json=val_res.syntactically_valid_json,
            schema_valid=val_res.schema_valid,
            semantically_verified=val_res.semantically_verified,
            validated_output=val_res.validated_output,
            missing_fields=val_res.missing_fields,
            unexpected_fields=val_res.unexpected_fields,
            validation_errors=val_res.validation_errors,
            usage=raw_resp.usage,
            finish_reason=raw_resp.finish_reason,
            latency_ms=raw_resp.latency_ms,
            response_bytes=raw_resp.response_bytes,
            context_truncated=trunc_flag,
            retrieval_truncated=bool(retrieval_truncated),
            context_budget=safe_budget,
            provider_response=raw_resp,
            error=val_res.error,
        )

    async def generate_security_analysis(
        self,
        request: LLMGenerationRequest,
        *,
        allowed_evidence_refs: Optional[list[str]] = None,
        retrieved_contexts: Any = (),
        expected_tenant_id: Optional[str] = None,
        deterministic_severity: Optional[int] = None,
        candidate_iocs: Any = (),
        require_uncertainty_when_insufficient: bool = True,
        has_non_rag_authoritative_evidence: bool = False,
        scan_text_for_hallucinated_mitre: bool = True,
        mitre_kb: Any = None,
        context_truncated: bool = False,
        retrieval_truncated: bool = False,
        context_budget: Optional[dict[str, Any]] = None,
    ) -> StructuredGenerationResult:
        """
        Generate `LLMSecurityAnalysisOutput` and verify it fail-closed against
        `validate_untrusted_llm_output_security` before returning success.
        """
        from app.llm.contracts import LLMSecurityAnalysisOutput
        from app.llm.structured_output import build_security_analysis_semantic_validator

        return await self.generate_structured(
            request,
            LLMSecurityAnalysisOutput,
            reject_unexpected_fields=True,
            pass_schema_to_provider=True,
            context_truncated=context_truncated,
            retrieval_truncated=retrieval_truncated,
            context_budget=context_budget,
            semantic_validator=build_security_analysis_semantic_validator(
                allowed_evidence_refs=allowed_evidence_refs,
                retrieved_contexts=retrieved_contexts,
                expected_tenant_id=expected_tenant_id,
                deterministic_severity=deterministic_severity,
                candidate_iocs=candidate_iocs,
                require_uncertainty_when_insufficient=require_uncertainty_when_insufficient,
                has_non_rag_authoritative_evidence=has_non_rag_authoritative_evidence,
                scan_text_for_hallucinated_mitre=scan_text_for_hallucinated_mitre,
                mitre_kb=mitre_kb,
            ),
        )


def get_llm_service() -> LLMRuntimeService:
    """FastAPI dependency factory resolving an `LLMRuntimeService` from active settings."""
    return LLMRuntimeService.from_settings(settings)


def get_llm_rag_boundary_service():
    """FastAPI dependency factory resolving the RAG-to-LLM context boundary."""
    from app.llm.rag_boundary import LLMRagContextBoundary

    return LLMRagContextBoundary()
