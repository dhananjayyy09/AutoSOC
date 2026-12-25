"""
AutoSOC - Ollama & Fixture LLM Provider Adapters (Day 12 / Phase 4 Days 78-81)

Implements `OllamaLLMProvider` targeting local Ollama REST endpoints (`/api/tags`,
`/api/show`, `/api/chat`) over `httpx.AsyncClient` with strict timeout bounds,
response byte limits, malformed payload rejection, model capability inspection,
and secret/prompt/trace scrubbing. Also includes `DeterministicFixtureLLMProvider`.
"""

import asyncio
import logging
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

import httpx

from app.llm.provider_contract import scrub_llm_error_message
from app.llm.schemas import (
    LLMErrorCategoryEnum,
    LLMErrorInfo,
    LLMGenerationRequest,
    LLMGenerationResponse,
    LLMMessage,
    LLMModelMetadata,
    LLMProviderCapabilities,
    LLMProviderStatusEnum,
    LLMProviderStatusResponse,
    LLMTokenUsage,
    attach_status_context_telemetry,
    sanitize_base_url,
    utc_now_iso,
)

logger = logging.getLogger("autosoc")

_DEFAULT_MAX_RESPONSE_BYTES = 262_144
_MAX_CONNECT_TIMEOUT_SECONDS = 5.0


def _build_ollama_timeout(effective_timeout: float) -> httpx.Timeout:
    """
    Build split connect/read/write/pool timeouts (`PROVIDER-TIMEOUT-01`) so unreachable
    endpoints fail fast and classify cleanly as UNAVAILABLE (503) instead of hanging or
    being conflated with post-connect inference ReadTimeout (504).
    """
    total = max(0.1, float(effective_timeout))
    connect_s = min(total, _MAX_CONNECT_TIMEOUT_SECONDS)
    return httpx.Timeout(connect=connect_s, read=total, write=total, pool=connect_s)

_KNOWN_EMBEDDING_ONLY_MODEL_TOKENS: Tuple[str, ...] = (
    "all-minilm",
    "nomic-embed",
    "mxbai-embed",
    "snowflake-arctic-embed",
    "bge-small",
    "bge-base",
    "bge-large",
    "bge-m3",
    "paraphrase-multilingual",
    "text-embedding-",
)


def _is_known_embedding_only_model(model_name: str) -> bool:
    norm = (model_name or "").strip().lower()
    if not norm:
        return False
    base = norm.split(":", 1)[0]
    return any(
        tok in base or base.endswith("-embed") or base.endswith("-embedding")
        for tok in _KNOWN_EMBEDDING_ONLY_MODEL_TOKENS
    )


def _classify_ollama_error_detail(
    status_code: int, raw_text: Optional[str], *, fallback_msg: str
) -> Tuple[LLMErrorCategoryEnum, str]:
    detail_lower = (raw_text or "").strip().lower()
    if status_code == 404 or "not found" in detail_lower:
        return LLMErrorCategoryEnum.MODEL_NOT_FOUND, scrub_llm_error_message(raw_text or fallback_msg)
    if (
        "does not support chat" in detail_lower
        or "does not support generate" in detail_lower
        or "does not support completion" in detail_lower
        or "embedding model" in detail_lower
        or "embeddings only" in detail_lower
    ):
        return LLMErrorCategoryEnum.UNSUPPORTED_CAPABILITY, scrub_llm_error_message(
            raw_text or fallback_msg
        )
    return LLMErrorCategoryEnum.PROVIDER_ERROR, scrub_llm_error_message(fallback_msg)


def _match_ollama_model(configured_model: str, raw_models: Sequence[Any]) -> bool:
    """Return True if configured_model matches an installed Ollama model entry."""
    target = configured_model.strip().lower()
    if not target:
        return False
    target_with_latest = target if ":" in target else f"{target}:latest"
    for item in raw_models:
        if not isinstance(item, dict):
            continue
        for key in ("name", "model"):
            candidate = item.get(key)
            if isinstance(candidate, str):
                norm = candidate.strip().lower()
                if norm == target or norm == target_with_latest:
                    return True
    return False


def _safe_positive_int(value: Any) -> Optional[int]:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        return None
    return value


def _ns_to_ms(value: Any) -> Optional[float]:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return round(float(value) / 1_000_000.0, 2)


def _parse_ollama_show_metadata(model_name: str, payload: Dict[str, Any]) -> LLMModelMetadata:
    details = payload.get("details") if isinstance(payload.get("details"), dict) else {}
    model_info = payload.get("model_info") if isinstance(payload.get("model_info"), dict) else {}

    family_raw = details.get("family")
    family = str(family_raw).strip()[:64] if isinstance(family_raw, str) and family_raw.strip() else None

    fmt_raw = details.get("format")
    fmt = str(fmt_raw).strip()[:32] if isinstance(fmt_raw, str) and fmt_raw.strip() else None

    param_raw = details.get("parameter_size")
    parameter_size = str(param_raw).strip()[:32] if isinstance(param_raw, str) and param_raw.strip() else None

    quant_raw = details.get("quantization_level")
    quantization_level = str(quant_raw).strip()[:32] if isinstance(quant_raw, str) and quant_raw.strip() else None

    context_length = _safe_positive_int(details.get("context_length"))
    embedding_length = _safe_positive_int(details.get("embedding_length"))

    for key, val in model_info.items():
        if not isinstance(key, str):
            continue
        if context_length is None and key.endswith(".context_length"):
            context_length = _safe_positive_int(val)
        elif embedding_length is None and key.endswith(".embedding_length"):
            embedding_length = _safe_positive_int(val)

    raw_caps = payload.get("capabilities")
    caps: List[str] = []
    if isinstance(raw_caps, list):
        for item in raw_caps[:16]:
            if isinstance(item, str) and item.strip():
                caps.append(item.strip().lower()[:32])

    supports_completion: Optional[bool] = None
    is_embedding_only = False
    if caps:
        supports_completion = "completion" in caps
        is_embedding_only = "embedding" in caps and "completion" not in caps

    return LLMModelMetadata(
        model_name=model_name[:128],
        family=family,
        format=fmt,
        parameter_size=parameter_size,
        quantization_level=quantization_level,
        context_length=context_length,
        embedding_length=embedding_length,
        capabilities=caps,
        supports_completion=supports_completion,
        is_embedding_only=is_embedding_only,
    )


class OllamaLLMProvider:
    """
    Provider-neutral adapter for a local Ollama server.
    Makes no network calls until `check_readiness()`, `inspect_model_metadata()`,
    `verify_inference()`, or `generate()` is invoked.
    """

    def __init__(
        self,
        *,
        base_url: Optional[str] = None,
        model: Optional[str] = None,
        timeout_seconds: float = 30.0,
        max_tokens: int = 512,
        temperature: float = 0.1,
        max_response_bytes: int = _DEFAULT_MAX_RESPONSE_BYTES,
        keep_alive: Optional[str] = None,
        num_ctx: Optional[int] = None,
    ) -> None:
        self._raw_base_url = base_url
        self._base_url = sanitize_base_url(base_url)
        self._model = (model or "").strip()
        self._timeout_seconds = max(0.1, min(300.0, float(timeout_seconds)))
        self._max_tokens = max(1, min(32768, int(max_tokens)))
        self._temperature = max(0.0, min(2.0, float(temperature)))
        self._max_response_bytes = max(1024, min(4_194_304, int(max_response_bytes)))
        self._keep_alive = keep_alive.strip() if isinstance(keep_alive, str) and keep_alive.strip() else None
        self._num_ctx = _safe_positive_int(num_ctx)
        self._metadata_cache: Dict[str, LLMModelMetadata] = {}
        self._capabilities = LLMProviderCapabilities(
            supports_chat=True,
            supports_json_mode=True,
            supports_structured_output=True,
            supports_streaming=False,
            supports_system_messages=True,
            supported_response_formats=["text", "json", "json_schema"],
            max_context_tokens=self._num_ctx,
        )

    @property
    def provider_id(self) -> str:
        return "ollama"

    @property
    def model_name(self) -> str:
        return self._model

    @property
    def base_url(self) -> Optional[str]:
        return self._base_url

    @property
    def max_response_bytes(self) -> int:
        return self._max_response_bytes

    def _capabilities_for_model(
        self,
        model_name: Optional[str] = None,
        *,
        meta: Optional[LLMModelMetadata] = None,
    ) -> LLMProviderCapabilities:
        target_model = (model_name or self._model).strip()
        effective_meta = meta if meta is not None else self._metadata_cache.get(target_model.lower())
        declared_ctx = effective_meta.context_length if effective_meta is not None else None
        max_ctx = (
            min(declared_ctx, self._num_ctx)
            if declared_ctx is not None and self._num_ctx is not None
            else (self._num_ctx or declared_ctx)
        )
        embedding_only = _is_known_embedding_only_model(target_model) or (
            effective_meta is not None
            and (effective_meta.is_embedding_only or effective_meta.supports_completion is False)
        )
        if embedding_only:
            return LLMProviderCapabilities(
                supports_chat=False,
                supports_json_mode=False,
                supports_structured_output=False,
                supports_streaming=False,
                supports_system_messages=False,
                supported_response_formats=[],
                max_context_tokens=max_ctx,
            )
        return self._capabilities.model_copy(update={"max_context_tokens": max_ctx})

    @property
    def capabilities(self) -> LLMProviderCapabilities:
        return self._capabilities_for_model(self._model)

    def is_configured(self) -> bool:
        return bool(self._base_url and self._model)

    async def inspect_model_metadata(
        self,
        *,
        model: Optional[str] = None,
        timeout_seconds: Optional[float] = None,
    ) -> Tuple[Optional[LLMModelMetadata], Optional[LLMErrorInfo]]:
        """Query Ollama `/api/show` cleanly without mutating or pulling models."""
        target_model = (model or self._model).strip()
        effective_timeout = (
            max(0.1, min(300.0, float(timeout_seconds)))
            if timeout_seconds is not None
            else self._timeout_seconds
        )
        if not self._base_url or not target_model:
            return None, LLMErrorInfo(
                category=LLMErrorCategoryEnum.UNCONFIGURED,
                message="Ollama base URL and model name must be configured",
                retryable=False,
            )

        timeout_cfg = _build_ollama_timeout(effective_timeout)
        try:
            async with httpx.AsyncClient(
                timeout=timeout_cfg, follow_redirects=False
            ) as client:
                resp = await client.post(
                    f"{self._base_url}/api/show",
                    json={"model": target_model},
                )
        except asyncio.CancelledError:
            raise
        except httpx.ConnectTimeout:
            return None, LLMErrorInfo(
                category=LLMErrorCategoryEnum.UNAVAILABLE,
                message=f"Ollama server connection timed out after {timeout_cfg.connect:.1f}s",
                retryable=True,
            )
        except httpx.TimeoutException:
            return None, LLMErrorInfo(
                category=LLMErrorCategoryEnum.TIMEOUT,
                message=f"Ollama /api/show timed out after {effective_timeout:.1f}s",
                retryable=True,
            )
        except (httpx.HTTPError, OSError) as exc:
            return None, LLMErrorInfo(
                category=LLMErrorCategoryEnum.UNAVAILABLE,
                message=scrub_llm_error_message(
                    f"Ollama server unreachable: {type(exc).__name__}"
                ),
                retryable=True,
            )

        if 300 <= resp.status_code < 400:
            return None, LLMErrorInfo(
                category=LLMErrorCategoryEnum.PROVIDER_ERROR,
                message=f"Ollama /api/show unexpected HTTP redirect ({resp.status_code})",
                retryable=False,
            )
        if resp.status_code == 404:
            return None, LLMErrorInfo(
                category=LLMErrorCategoryEnum.MODEL_NOT_FOUND,
                message=scrub_llm_error_message(
                    f"Model '{target_model}' not found on Ollama server"
                ),
                retryable=False,
            )
        if resp.status_code >= 500:
            return None, LLMErrorInfo(
                category=LLMErrorCategoryEnum.UNAVAILABLE,
                message=f"Ollama /api/show returned HTTP {resp.status_code}",
                retryable=True,
            )
        if resp.status_code >= 400:
            return None, LLMErrorInfo(
                category=LLMErrorCategoryEnum.PROVIDER_ERROR,
                message=f"Ollama /api/show failed with HTTP {resp.status_code}",
                retryable=False,
            )
        if len(resp.content) > self._max_response_bytes:
            return None, LLMErrorInfo(
                category=LLMErrorCategoryEnum.RESPONSE_TOO_LARGE,
                message=f"Ollama /api/show exceeded max response size ({self._max_response_bytes} bytes)",
                retryable=False,
            )
        try:
            payload = resp.json()
        except ValueError:
            payload = None
        if not isinstance(payload, dict):
            return None, LLMErrorInfo(
                category=LLMErrorCategoryEnum.MALFORMED_RESPONSE,
                message="Ollama /api/show returned malformed JSON payload",
                retryable=False,
            )
        meta = _parse_ollama_show_metadata(target_model, payload)
        self._metadata_cache[target_model.lower()] = meta
        return meta, None

    async def verify_inference(
        self,
        *,
        model: Optional[str] = None,
        timeout_seconds: Optional[float] = None,
    ) -> LLMGenerationResponse:
        """
        Explicit opt-in inference verification sending one minimal bounded request
        to distinguish daemon availability from live text generation capability.
        """
        probe_req = LLMGenerationRequest(
            messages=[
                LLMMessage(role="system", content="Respond only with valid JSON matching {\"ok\": true}."),
                LLMMessage(role="user", content="ping"),
            ],
            model=(model.strip() if model and model.strip() else None),
            max_tokens=16,
            temperature=0.0,
            timeout_seconds=timeout_seconds,
            json_mode=True,
        )
        return await self.generate(probe_req)

    async def check_readiness(
        self,
        *,
        timeout_seconds: Optional[float] = None,
        probe_metadata: bool = False,
        probe_inference: bool = False,
        requested_context_tokens: Optional[int] = None,
    ) -> LLMProviderStatusResponse:
        res = await self._check_readiness_impl(
            timeout_seconds=timeout_seconds,
            probe_metadata=probe_metadata,
            probe_inference=probe_inference,
        )
        return attach_status_context_telemetry(
            res,
            configured_num_ctx_override=self._num_ctx,
            requested_context_tokens=requested_context_tokens,
            max_response_bytes=self._max_response_bytes,
        )

    async def _check_readiness_impl(
        self,
        *,
        timeout_seconds: Optional[float] = None,
        probe_metadata: bool = False,
        probe_inference: bool = False,
    ) -> LLMProviderStatusResponse:
        effective_timeout = (
            max(0.1, min(300.0, float(timeout_seconds)))
            if timeout_seconds is not None
            else self._timeout_seconds
        )
        now = utc_now_iso()

        if not self.is_configured():
            missing = []
            if not self._base_url:
                missing.append("base URL")
            if not self._model:
                missing.append("model name")
            return LLMProviderStatusResponse(
                enabled=True,
                configured=False,
                provider=self.provider_id,
                model=self._model or None,
                base_url=self._base_url,
                status=LLMProviderStatusEnum.UNCONFIGURED,
                available=False,
                provider_available=False,
                model_available=False,
                inference_verified=False,
                timeout_seconds=effective_timeout,
                max_tokens=self._max_tokens,
                temperature=self._temperature,
                capabilities=self.capabilities,
                error=LLMErrorInfo(
                    category=LLMErrorCategoryEnum.UNCONFIGURED,
                    message=f"Ollama provider missing {', '.join(missing)}",
                    retryable=False,
                ),
                checked_at=now,
            )

        timeout_cfg = _build_ollama_timeout(effective_timeout)
        try:
            async with httpx.AsyncClient(
                timeout=timeout_cfg, follow_redirects=False
            ) as client:
                resp = await client.get(f"{self._base_url}/api/tags")
        except asyncio.CancelledError:
            raise
        except httpx.ConnectTimeout:
            return LLMProviderStatusResponse(
                enabled=True,
                configured=True,
                provider=self.provider_id,
                model=self._model,
                base_url=self._base_url,
                status=LLMProviderStatusEnum.UNAVAILABLE,
                available=False,
                provider_available=False,
                model_available=None,
                inference_verified=False,
                timeout_seconds=effective_timeout,
                max_tokens=self._max_tokens,
                temperature=self._temperature,
                capabilities=self._capabilities,
                error=LLMErrorInfo(
                    category=LLMErrorCategoryEnum.UNAVAILABLE,
                    message=f"Ollama server connection timed out after {timeout_cfg.connect:.1f}s",
                    retryable=True,
                ),
                checked_at=now,
            )
        except httpx.TimeoutException:
            return LLMProviderStatusResponse(
                enabled=True,
                configured=True,
                provider=self.provider_id,
                model=self._model,
                base_url=self._base_url,
                status=LLMProviderStatusEnum.UNAVAILABLE,
                available=False,
                provider_available=False,
                model_available=None,
                inference_verified=False,
                timeout_seconds=effective_timeout,
                max_tokens=self._max_tokens,
                temperature=self._temperature,
                capabilities=self._capabilities,
                error=LLMErrorInfo(
                    category=LLMErrorCategoryEnum.TIMEOUT,
                    message=f"Ollama readiness check timed out after {effective_timeout:.1f}s",
                    retryable=True,
                ),
                checked_at=now,
            )
        except (httpx.HTTPError, OSError) as exc:
            return LLMProviderStatusResponse(
                enabled=True,
                configured=True,
                provider=self.provider_id,
                model=self._model,
                base_url=self._base_url,
                status=LLMProviderStatusEnum.UNAVAILABLE,
                available=False,
                provider_available=False,
                model_available=None,
                inference_verified=False,
                timeout_seconds=effective_timeout,
                max_tokens=self._max_tokens,
                temperature=self._temperature,
                capabilities=self._capabilities,
                error=LLMErrorInfo(
                    category=LLMErrorCategoryEnum.UNAVAILABLE,
                    message=scrub_llm_error_message(
                        f"Ollama server unreachable: {type(exc).__name__}"
                    ),
                    retryable=True,
                ),
                checked_at=now,
            )

        if resp.status_code >= 500:
            return LLMProviderStatusResponse(
                enabled=True,
                configured=True,
                provider=self.provider_id,
                model=self._model,
                base_url=self._base_url,
                status=LLMProviderStatusEnum.UNAVAILABLE,
                available=False,
                provider_available=False,
                model_available=None,
                inference_verified=False,
                timeout_seconds=effective_timeout,
                max_tokens=self._max_tokens,
                temperature=self._temperature,
                capabilities=self._capabilities,
                error=LLMErrorInfo(
                    category=LLMErrorCategoryEnum.UNAVAILABLE,
                    message=f"Ollama returned HTTP {resp.status_code}",
                    retryable=True,
                ),
                checked_at=now,
            )

        if 300 <= resp.status_code < 400:
            return LLMProviderStatusResponse(
                enabled=True,
                configured=True,
                provider=self.provider_id,
                model=self._model,
                base_url=self._base_url,
                status=LLMProviderStatusEnum.ERROR,
                available=False,
                provider_available=False,
                model_available=None,
                inference_verified=False,
                timeout_seconds=effective_timeout,
                max_tokens=self._max_tokens,
                temperature=self._temperature,
                capabilities=self._capabilities,
                error=LLMErrorInfo(
                    category=LLMErrorCategoryEnum.PROVIDER_ERROR,
                    message=f"Ollama readiness check unexpected HTTP redirect ({resp.status_code})",
                    retryable=False,
                ),
                checked_at=now,
            )

        if resp.status_code >= 400:
            return LLMProviderStatusResponse(
                enabled=True,
                configured=True,
                provider=self.provider_id,
                model=self._model,
                base_url=self._base_url,
                status=LLMProviderStatusEnum.ERROR,
                available=False,
                provider_available=False,
                model_available=None,
                inference_verified=False,
                timeout_seconds=effective_timeout,
                max_tokens=self._max_tokens,
                temperature=self._temperature,
                capabilities=self._capabilities,
                error=LLMErrorInfo(
                    category=LLMErrorCategoryEnum.PROVIDER_ERROR,
                    message=f"Ollama readiness check failed with HTTP {resp.status_code}",
                    retryable=False,
                ),
                checked_at=now,
            )

        if len(resp.content) > self._max_response_bytes:
            return LLMProviderStatusResponse(
                enabled=True,
                configured=True,
                provider=self.provider_id,
                model=self._model,
                base_url=self._base_url,
                status=LLMProviderStatusEnum.ERROR,
                available=False,
                provider_available=True,
                model_available=None,
                inference_verified=False,
                timeout_seconds=effective_timeout,
                max_tokens=self._max_tokens,
                temperature=self._temperature,
                capabilities=self._capabilities,
                error=LLMErrorInfo(
                    category=LLMErrorCategoryEnum.RESPONSE_TOO_LARGE,
                    message="Ollama /api/tags exceeded max allowed response bytes",
                    retryable=False,
                ),
                checked_at=now,
            )

        try:
            payload = resp.json()
        except ValueError:
            payload = None

        if not isinstance(payload, dict) or not isinstance(payload.get("models"), list):
            return LLMProviderStatusResponse(
                enabled=True,
                configured=True,
                provider=self.provider_id,
                model=self._model,
                base_url=self._base_url,
                status=LLMProviderStatusEnum.ERROR,
                available=False,
                provider_available=True,
                model_available=None,
                inference_verified=False,
                timeout_seconds=effective_timeout,
                max_tokens=self._max_tokens,
                temperature=self._temperature,
                capabilities=self.capabilities,
                error=LLMErrorInfo(
                    category=LLMErrorCategoryEnum.MALFORMED_RESPONSE,
                    message="Ollama /api/tags returned malformed JSON payload",
                    retryable=False,
                ),
                checked_at=now,
            )

        if not _match_ollama_model(self._model, payload["models"]):
            return LLMProviderStatusResponse(
                enabled=True,
                configured=True,
                provider=self.provider_id,
                model=self._model,
                base_url=self._base_url,
                status=LLMProviderStatusEnum.ERROR,
                available=False,
                provider_available=True,
                model_available=False,
                inference_verified=False,
                timeout_seconds=effective_timeout,
                max_tokens=self._max_tokens,
                temperature=self._temperature,
                capabilities=self.capabilities,
                error=LLMErrorInfo(
                    category=LLMErrorCategoryEnum.MODEL_NOT_FOUND,
                    message=scrub_llm_error_message(
                        f"Configured model '{self._model}' is not available on Ollama"
                    ),
                    retryable=False,
                ),
                checked_at=now,
            )

        model_meta: Optional[LLMModelMetadata] = None
        cached_meta = self._metadata_cache.get(self._model.lower())
        declared_ctx: Optional[int] = cached_meta.context_length if cached_meta is not None else None
        model_supports_completion: Optional[bool] = (
            False
            if _is_known_embedding_only_model(self._model)
            else (cached_meta.supports_completion if cached_meta is not None else None)
        )
        effective_caps = self._capabilities_for_model(self._model, meta=cached_meta)

        if probe_metadata:
            model_meta, meta_err = await self.inspect_model_metadata(
                model=self._model, timeout_seconds=effective_timeout
            )
            if meta_err is not None:
                st_enum = (
                    LLMProviderStatusEnum.UNAVAILABLE
                    if meta_err.category in (LLMErrorCategoryEnum.TIMEOUT, LLMErrorCategoryEnum.UNAVAILABLE)
                    else LLMProviderStatusEnum.ERROR
                )
                return LLMProviderStatusResponse(
                    enabled=True,
                    configured=True,
                    provider=self.provider_id,
                    model=self._model,
                    base_url=self._base_url,
                    status=st_enum,
                    available=False,
                    provider_available=True,
                    model_available=False if meta_err.category == LLMErrorCategoryEnum.MODEL_NOT_FOUND else True,
                    model_supports_completion=model_supports_completion,
                    inference_verified=False,
                    runtime_context_tokens=self._num_ctx,
                    timeout_seconds=effective_timeout,
                    max_tokens=self._max_tokens,
                    temperature=self._temperature,
                    capabilities=effective_caps,
                    error=meta_err,
                    checked_at=now,
                )
            if model_meta is not None:
                declared_ctx = model_meta.context_length
                model_supports_completion = model_meta.supports_completion
                effective_caps = self._capabilities_for_model(self._model, meta=model_meta)
                if model_meta.is_embedding_only or model_meta.supports_completion is False:
                    return LLMProviderStatusResponse(
                        enabled=True,
                        configured=True,
                        provider=self.provider_id,
                        model=self._model,
                        base_url=self._base_url,
                        status=LLMProviderStatusEnum.ERROR,
                        available=False,
                        provider_available=True,
                        model_available=True,
                        model_supports_completion=False,
                        inference_verified=False,
                        runtime_context_tokens=self._num_ctx,
                        declared_context_tokens=declared_ctx,
                        model_metadata=model_meta,
                        timeout_seconds=effective_timeout,
                        max_tokens=self._max_tokens,
                        temperature=self._temperature,
                        capabilities=effective_caps,
                        error=LLMErrorInfo(
                            category=LLMErrorCategoryEnum.UNSUPPORTED_CAPABILITY,
                            message=scrub_llm_error_message(
                                f"Configured model '{self._model}' supports embeddings only and not chat completion"
                            ),
                            retryable=False,
                        ),
                        checked_at=now,
                    )
        elif _is_known_embedding_only_model(self._model) or (
            cached_meta is not None
            and (cached_meta.is_embedding_only or cached_meta.supports_completion is False)
        ):
            return LLMProviderStatusResponse(
                enabled=True,
                configured=True,
                provider=self.provider_id,
                model=self._model,
                base_url=self._base_url,
                status=LLMProviderStatusEnum.ERROR,
                available=False,
                provider_available=True,
                model_available=True,
                model_supports_completion=False,
                inference_verified=False,
                runtime_context_tokens=self._num_ctx,
                declared_context_tokens=declared_ctx,
                model_metadata=None,
                timeout_seconds=effective_timeout,
                max_tokens=self._max_tokens,
                temperature=self._temperature,
                capabilities=effective_caps,
                error=LLMErrorInfo(
                    category=LLMErrorCategoryEnum.UNSUPPORTED_CAPABILITY,
                    message=scrub_llm_error_message(
                        f"Configured model '{self._model}' supports embeddings only and not chat completion"
                    ),
                    retryable=False,
                ),
                checked_at=now,
            )

        inference_verified = False
        if probe_inference:
            inf_res = await self.verify_inference(
                model=self._model, timeout_seconds=effective_timeout
            )
            if not inf_res.ok:
                inf_err = inf_res.error or LLMErrorInfo(
                    category=LLMErrorCategoryEnum.PROVIDER_ERROR,
                    message="Ollama inference verification failed",
                    retryable=False,
                )
                st_enum = (
                    LLMProviderStatusEnum.UNAVAILABLE
                    if inf_err.category in (LLMErrorCategoryEnum.TIMEOUT, LLMErrorCategoryEnum.UNAVAILABLE)
                    else LLMProviderStatusEnum.ERROR
                )
                if inf_err.category == LLMErrorCategoryEnum.UNSUPPORTED_CAPABILITY:
                    model_supports_completion = False
                    effective_caps = effective_caps.model_copy(
                        update={
                            "supports_chat": False,
                            "supports_json_mode": False,
                            "supports_structured_output": False,
                            "supports_system_messages": False,
                            "supported_response_formats": [],
                        }
                    )
                return LLMProviderStatusResponse(
                    enabled=True,
                    configured=True,
                    provider=self.provider_id,
                    model=self._model,
                    base_url=self._base_url,
                    status=st_enum,
                    available=False,
                    provider_available=True,
                    model_available=True,
                    model_supports_completion=model_supports_completion,
                    inference_verified=False,
                    runtime_context_tokens=self._num_ctx,
                    declared_context_tokens=declared_ctx,
                    model_metadata=model_meta,
                    timeout_seconds=effective_timeout,
                    max_tokens=self._max_tokens,
                    temperature=self._temperature,
                    capabilities=effective_caps,
                    error=inf_err,
                    checked_at=now,
                )
            inference_verified = True

        return LLMProviderStatusResponse(
            enabled=True,
            configured=True,
            provider=self.provider_id,
            model=self._model,
            base_url=self._base_url,
            status=LLMProviderStatusEnum.READY,
            available=True,
            provider_available=True,
            model_available=True,
            model_supports_completion=model_supports_completion,
            inference_verified=inference_verified,
            runtime_context_tokens=self._num_ctx,
            declared_context_tokens=declared_ctx,
            model_metadata=model_meta,
            timeout_seconds=effective_timeout,
            max_tokens=self._max_tokens,
            temperature=self._temperature,
            capabilities=effective_caps,
            error=None,
            checked_at=now,
        )

    async def generate(self, request: LLMGenerationRequest) -> LLMGenerationResponse:
        target_model = (request.model or self._model).strip()
        effective_timeout = (
            float(request.timeout_seconds)
            if request.timeout_seconds is not None
            else self._timeout_seconds
        )
        effective_max_bytes = (
            min(int(request.max_response_bytes), self._max_response_bytes)
            if request.max_response_bytes is not None
            else self._max_response_bytes
        )
        structured_requested = bool(request.json_mode or request.response_schema is not None)

        if not self._base_url or not target_model:
            return LLMGenerationResponse(
                provider=self.provider_id,
                model=target_model,
                ok=False,
                structured_output_requested=structured_requested,
                error=LLMErrorInfo(
                    category=LLMErrorCategoryEnum.UNCONFIGURED,
                    message="Ollama base URL and model name must be configured",
                    retryable=False,
                ),
            )

        cached_meta = self._metadata_cache.get(target_model.lower())
        if (
            (cached_meta is not None and (cached_meta.is_embedding_only or cached_meta.supports_completion is False))
            or _is_known_embedding_only_model(target_model)
        ):
            return LLMGenerationResponse(
                provider=self.provider_id,
                model=target_model,
                ok=False,
                structured_output_requested=structured_requested,
                error=LLMErrorInfo(
                    category=LLMErrorCategoryEnum.UNSUPPORTED_CAPABILITY,
                    message=scrub_llm_error_message(
                        f"Model '{target_model}' is an embedding-only model and cannot be used for completion"
                    ),
                    retryable=False,
                ),
            )

        effective_max_tokens = (
            int(request.max_tokens)
            if request.max_tokens is not None
            else self._max_tokens
        )
        effective_temperature = (
            float(request.temperature)
            if request.temperature is not None
            else self._temperature
        )
        options: Dict[str, Any] = {
            "temperature": effective_temperature,
            "num_predict": effective_max_tokens,
        }
        if request.stop_sequences:
            options["stop"] = list(request.stop_sequences)
        if self._num_ctx is not None:
            options["num_ctx"] = self._num_ctx

        body: Dict[str, Any] = {
            "model": target_model,
            "stream": False,
            "messages": [{"role": m.role, "content": m.content} for m in request.messages],
            "options": options,
        }
        if self._keep_alive is not None:
            body["keep_alive"] = self._keep_alive
        if request.response_schema is not None:
            body["format"] = request.response_schema
        elif request.json_mode:
            body["format"] = "json"

        timeout_cfg = _build_ollama_timeout(effective_timeout)
        start = time.perf_counter()
        try:
            async with httpx.AsyncClient(
                timeout=timeout_cfg, follow_redirects=False
            ) as client:
                resp = await client.post(f"{self._base_url}/api/chat", json=body)
        except asyncio.CancelledError:
            raise
        except httpx.ConnectTimeout:
            elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
            logger.warning(
                "Ollama connect timeout provider=%s model=%s connect_timeout_s=%.1f",
                self.provider_id,
                scrub_llm_error_message(target_model),
                float(timeout_cfg.connect),
            )
            return LLMGenerationResponse(
                provider=self.provider_id,
                model=target_model,
                ok=False,
                latency_ms=elapsed_ms,
                structured_output_requested=structured_requested,
                error=LLMErrorInfo(
                    category=LLMErrorCategoryEnum.UNAVAILABLE,
                    message=f"Ollama server connection timed out after {timeout_cfg.connect:.1f}s",
                    retryable=True,
                ),
            )
        except httpx.TimeoutException:
            elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
            logger.warning(
                "Ollama generate timeout provider=%s model=%s timeout_s=%.1f",
                self.provider_id,
                scrub_llm_error_message(target_model),
                effective_timeout,
            )
            return LLMGenerationResponse(
                provider=self.provider_id,
                model=target_model,
                ok=False,
                latency_ms=elapsed_ms,
                structured_output_requested=structured_requested,
                error=LLMErrorInfo(
                    category=LLMErrorCategoryEnum.TIMEOUT,
                    message=f"Ollama request timed out after {effective_timeout:.1f}s",
                    retryable=True,
                ),
            )
        except (httpx.HTTPError, OSError) as exc:
            elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
            logger.warning(
                "Ollama generate unavailable provider=%s model=%s error_type=%s",
                self.provider_id,
                scrub_llm_error_message(target_model),
                type(exc).__name__,
            )
            return LLMGenerationResponse(
                provider=self.provider_id,
                model=target_model,
                ok=False,
                latency_ms=elapsed_ms,
                structured_output_requested=structured_requested,
                error=LLMErrorInfo(
                    category=LLMErrorCategoryEnum.UNAVAILABLE,
                    message=scrub_llm_error_message(
                        f"Ollama server unreachable: {type(exc).__name__}"
                    ),
                    retryable=True,
                ),
            )

        elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
        resp_bytes = len(resp.content) if isinstance(resp.content, (bytes, bytearray)) else None

        if 300 <= resp.status_code < 400:
            return LLMGenerationResponse(
                provider=self.provider_id,
                model=target_model,
                ok=False,
                latency_ms=elapsed_ms,
                response_bytes=resp_bytes,
                structured_output_requested=structured_requested,
                error=LLMErrorInfo(
                    category=LLMErrorCategoryEnum.PROVIDER_ERROR,
                    message=f"Ollama unexpected HTTP redirect ({resp.status_code})",
                    retryable=False,
                ),
            )

        if resp.status_code >= 500:
            return LLMGenerationResponse(
                provider=self.provider_id,
                model=target_model,
                ok=False,
                latency_ms=elapsed_ms,
                response_bytes=resp_bytes,
                structured_output_requested=structured_requested,
                error=LLMErrorInfo(
                    category=LLMErrorCategoryEnum.UNAVAILABLE,
                    message=f"Ollama server HTTP {resp.status_code}",
                    retryable=True,
                ),
            )

        if resp.status_code >= 400:
            if resp.status_code == 404:
                return LLMGenerationResponse(
                    provider=self.provider_id,
                    model=target_model,
                    ok=False,
                    latency_ms=elapsed_ms,
                    response_bytes=resp_bytes,
                    structured_output_requested=structured_requested,
                    error=LLMErrorInfo(
                        category=LLMErrorCategoryEnum.MODEL_NOT_FOUND,
                        message=scrub_llm_error_message(
                            f"Model '{target_model}' not found on Ollama server"
                        ),
                        retryable=False,
                    ),
                )
            err_detail: Optional[str] = None
            try:
                err_body = resp.json()
                if isinstance(err_body, dict) and isinstance(err_body.get("error"), str):
                    err_detail = err_body["error"]
            except ValueError:
                err_detail = None
            cat_4xx, msg_4xx = _classify_ollama_error_detail(
                resp.status_code,
                err_detail,
                fallback_msg=f"Ollama rejected request with HTTP {resp.status_code}",
            )
            return LLMGenerationResponse(
                provider=self.provider_id,
                model=target_model,
                ok=False,
                latency_ms=elapsed_ms,
                response_bytes=resp_bytes,
                structured_output_requested=structured_requested,
                error=LLMErrorInfo(
                    category=cat_4xx,
                    message=msg_4xx,
                    retryable=False,
                ),
            )

        if resp_bytes is not None and resp_bytes > effective_max_bytes:
            return LLMGenerationResponse(
                provider=self.provider_id,
                model=target_model,
                ok=False,
                latency_ms=elapsed_ms,
                response_bytes=resp_bytes,
                structured_output_requested=structured_requested,
                error=LLMErrorInfo(
                    category=LLMErrorCategoryEnum.RESPONSE_TOO_LARGE,
                    message=f"Ollama response exceeded {effective_max_bytes} byte limit",
                    retryable=False,
                ),
            )

        try:
            data = resp.json()
        except ValueError:
            data = None

        if not isinstance(data, dict):
            return LLMGenerationResponse(
                provider=self.provider_id,
                model=target_model,
                ok=False,
                latency_ms=elapsed_ms,
                response_bytes=resp_bytes,
                structured_output_requested=structured_requested,
                error=LLMErrorInfo(
                    category=LLMErrorCategoryEnum.MALFORMED_RESPONSE,
                    message="Ollama /api/chat returned non-object JSON payload",
                    retryable=False,
                ),
            )

        if isinstance(data.get("error"), str) and data["error"].strip():
            err_text = data["error"].strip()
            cat_err, msg_err = _classify_ollama_error_detail(200, err_text, fallback_msg=err_text)
            return LLMGenerationResponse(
                provider=self.provider_id,
                model=target_model,
                ok=False,
                latency_ms=elapsed_ms,
                response_bytes=resp_bytes,
                structured_output_requested=structured_requested,
                error=LLMErrorInfo(
                    category=cat_err,
                    message=msg_err,
                    retryable=False,
                ),
            )

        msg_obj = data.get("message")
        content = msg_obj.get("content") if isinstance(msg_obj, dict) else None
        if not isinstance(content, str) or not content.strip():
            return LLMGenerationResponse(
                provider=self.provider_id,
                model=target_model,
                ok=False,
                latency_ms=elapsed_ms,
                response_bytes=resp_bytes,
                structured_output_requested=structured_requested,
                error=LLMErrorInfo(
                    category=LLMErrorCategoryEnum.MALFORMED_RESPONSE,
                    message="Ollama response missing non-empty 'message.content'",
                    retryable=False,
                ),
            )

        raw_prompt_tokens = data.get("prompt_eval_count")
        raw_completion_tokens = data.get("eval_count")
        prompt_tokens = (
            int(raw_prompt_tokens)
            if isinstance(raw_prompt_tokens, int) and not isinstance(raw_prompt_tokens, bool) and raw_prompt_tokens >= 0
            else None
        )
        completion_tokens = (
            int(raw_completion_tokens)
            if isinstance(raw_completion_tokens, int) and not isinstance(raw_completion_tokens, bool) and raw_completion_tokens >= 0
            else None
        )
        usage: Optional[LLMTokenUsage] = None
        if prompt_tokens is not None or completion_tokens is not None:
            total = (prompt_tokens or 0) + (completion_tokens or 0)
            usage = LLMTokenUsage(
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                total_tokens=total,
            )

        done_reason = data.get("done_reason")
        finish_reason = (
            str(done_reason).strip()[:64]
            if isinstance(done_reason, str) and done_reason.strip()
            else ("stop" if data.get("done") is True else None)
        )
        reported_model = (
            str(data.get("model")).strip()[:128]
            if isinstance(data.get("model"), str) and str(data.get("model")).strip()
            else target_model
        )

        input_char_count = sum(len(m.content) for m in request.messages)
        input_byte_count = sum(len(m.content.encode("utf-8", errors="replace")) for m in request.messages)
        est_prompt_tokens = max(1, (max(input_char_count, input_byte_count) * 10 + 34) // 35)
        declared_ctx = cached_meta.context_length if cached_meta is not None else None
        req_ctx = request.requested_context_tokens
        ctx_bounds = [v for v in (self._num_ctx, declared_ctx, req_ctx) if v is not None]
        effective_ctx = min(ctx_bounds) if ctx_bounds else None

        meta: Dict[str, Any] = {
            "input_char_count": input_char_count,
            "input_byte_count": input_byte_count,
            "output_char_count": len(content),
            "requested_max_output_tokens": effective_max_tokens,
            "truncated_by_finish_reason": finish_reason == "length",
            "estimated_prompt_tokens": est_prompt_tokens,
            "actual_prompt_tokens": usage.prompt_tokens if usage is not None else None,
            "actual_completion_tokens": usage.completion_tokens if usage is not None else None,
            "actual_total_tokens": usage.total_tokens if usage is not None else None,
            "consumption_measurement_source": (
                "provider_reported_usage"
                if usage is not None and usage.prompt_tokens is not None
                else "estimated_char_heuristic"
            ),
            "context_consumption_verified": False,
        }
        if self._num_ctx is not None:
            meta["configured_num_ctx_tokens"] = self._num_ctx
        if declared_ctx is not None:
            meta["declared_model_context_tokens"] = declared_ctx
        if req_ctx is not None:
            meta["requested_context_tokens"] = req_ctx
        if effective_ctx is not None:
            meta["effective_context_window_tokens"] = effective_ctx
        for src_k, dst_k in (
            ("total_duration", "total_duration_ms"),
            ("load_duration", "load_duration_ms"),
            ("prompt_eval_duration", "prompt_eval_duration_ms"),
            ("eval_duration", "eval_duration_ms"),
        ):
            ms_val = _ns_to_ms(data.get(src_k))
            if ms_val is not None:
                meta[dst_k] = ms_val

        return LLMGenerationResponse(
            provider=self.provider_id,
            model=reported_model,
            ok=True,
            content=content,
            usage=usage,
            finish_reason=finish_reason,
            latency_ms=elapsed_ms,
            response_bytes=resp_bytes,
            structured_output_requested=structured_requested,
            metadata=meta,
            error=None,
        )


class DeterministicFixtureLLMProvider:
    """
    Network-free deterministic fixture provider implementing `LLMProviderProtocol`
    for contract verification without requiring a live Ollama runtime.
    """

    def __init__(
        self,
        *,
        model: str = "fixture-soc-model",
        ready: bool = True,
        fixed_response: str = '{"summary":"fixture deterministic output"}',
        error_category: Optional[LLMErrorCategoryEnum] = None,
        timeout_seconds: float = 10.0,
        max_tokens: int = 512,
        temperature: float = 0.0,
        max_response_bytes: int = _DEFAULT_MAX_RESPONSE_BYTES,
        supports_structured_output: bool = True,
        supports_chat: bool = True,
        supports_json_mode: bool = True,
    ) -> None:
        self._model = model.strip()
        self._ready = ready
        self._fixed_response = fixed_response
        self._error_category = error_category
        self._timeout_seconds = timeout_seconds
        self._max_tokens = max_tokens
        self._temperature = temperature
        self._max_response_bytes = max(1024, min(4_194_304, int(max_response_bytes)))
        self._supports_chat = bool(supports_chat) and not _is_known_embedding_only_model(self._model)
        effective_json = bool(supports_json_mode) and self._supports_chat
        effective_structured = bool(supports_structured_output) and effective_json
        formats: List[str] = []
        if self._supports_chat:
            formats.append("text")
            if effective_json:
                formats.append("json")
            if effective_structured:
                formats.append("json_schema")
        self._capabilities = LLMProviderCapabilities(
            supports_chat=self._supports_chat,
            supports_json_mode=effective_json,
            supports_structured_output=effective_structured,
            supports_streaming=False,
            supports_system_messages=self._supports_chat,
            supported_response_formats=formats,
            max_context_tokens=4096,
        )
        self.calls: List[LLMGenerationRequest] = []

    @property
    def provider_id(self) -> str:
        return "fixture"

    @property
    def model_name(self) -> str:
        return self._model

    @property
    def capabilities(self) -> LLMProviderCapabilities:
        return self._capabilities

    def is_configured(self) -> bool:
        return bool(self._model)

    async def inspect_model_metadata(
        self,
        *,
        model: Optional[str] = None,
        timeout_seconds: Optional[float] = None,
    ) -> Tuple[Optional[LLMModelMetadata], Optional[LLMErrorInfo]]:
        _ = timeout_seconds
        target_model = (model or self._model).strip()
        if not target_model:
            return None, LLMErrorInfo(
                category=LLMErrorCategoryEnum.UNCONFIGURED,
                message="Fixture LLM provider model is empty",
                retryable=False,
            )
        embedding_only = _is_known_embedding_only_model(target_model) or (
            target_model.lower() == self._model.lower() and not self._supports_chat
        )
        return (
            LLMModelMetadata(
                model_name=target_model,
                family="fixture",
                format="synthetic",
                context_length=4096,
                capabilities=["embedding"] if embedding_only else ["completion"],
                supports_completion=not embedding_only,
                is_embedding_only=embedding_only,
            ),
            None,
        )

    async def verify_inference(
        self,
        *,
        model: Optional[str] = None,
        timeout_seconds: Optional[float] = None,
    ) -> LLMGenerationResponse:
        return await self.generate(
            LLMGenerationRequest(
                messages=[LLMMessage(role="user", content="ping")],
                model=(model.strip() if model and model.strip() else None),
                max_tokens=16,
                temperature=0.0,
                timeout_seconds=timeout_seconds,
                json_mode=True,
            )
        )

    async def check_readiness(
        self,
        *,
        timeout_seconds: Optional[float] = None,
        probe_metadata: bool = False,
        probe_inference: bool = False,
        requested_context_tokens: Optional[int] = None,
    ) -> LLMProviderStatusResponse:
        res = await self._check_fixture_readiness_impl(
            timeout_seconds=timeout_seconds,
            probe_metadata=probe_metadata,
            probe_inference=probe_inference,
        )
        return attach_status_context_telemetry(
            res,
            configured_num_ctx_override=4096,
            requested_context_tokens=requested_context_tokens,
            max_response_bytes=self._max_response_bytes,
        )

    async def _check_fixture_readiness_impl(
        self,
        *,
        timeout_seconds: Optional[float] = None,
        probe_metadata: bool = False,
        probe_inference: bool = False,
    ) -> LLMProviderStatusResponse:
        effective_timeout = (
            float(timeout_seconds) if timeout_seconds is not None else self._timeout_seconds
        )
        if not self.is_configured():
            return LLMProviderStatusResponse(
                enabled=True,
                configured=False,
                provider=self.provider_id,
                model=None,
                base_url=None,
                status=LLMProviderStatusEnum.UNCONFIGURED,
                available=False,
                provider_available=False,
                model_available=False,
                inference_verified=False,
                timeout_seconds=effective_timeout,
                max_tokens=self._max_tokens,
                temperature=self._temperature,
                capabilities=self.capabilities,
                error=LLMErrorInfo(
                    category=LLMErrorCategoryEnum.UNCONFIGURED,
                    message="Fixture LLM provider model is empty",
                    retryable=False,
                ),
            )
        if not self._ready or self._error_category is not None:
            cat = self._error_category or LLMErrorCategoryEnum.UNAVAILABLE
            st = (
                LLMProviderStatusEnum.UNAVAILABLE
                if cat in (LLMErrorCategoryEnum.UNAVAILABLE, LLMErrorCategoryEnum.TIMEOUT)
                else LLMProviderStatusEnum.ERROR
            )
            return LLMProviderStatusResponse(
                enabled=True,
                configured=True,
                provider=self.provider_id,
                model=self._model,
                base_url=None,
                status=st,
                available=False,
                provider_available=cat not in (LLMErrorCategoryEnum.UNAVAILABLE, LLMErrorCategoryEnum.TIMEOUT),
                model_available=cat != LLMErrorCategoryEnum.MODEL_NOT_FOUND,
                model_supports_completion=(
                    False if cat == LLMErrorCategoryEnum.UNSUPPORTED_CAPABILITY else None
                ),
                inference_verified=False,
                timeout_seconds=effective_timeout,
                max_tokens=self._max_tokens,
                temperature=self._temperature,
                capabilities=self._capabilities,
                error=LLMErrorInfo(
                    category=cat,
                    message=f"Fixture LLM provider unavailable ({cat.value})",
                    retryable=cat in (LLMErrorCategoryEnum.UNAVAILABLE, LLMErrorCategoryEnum.TIMEOUT),
                ),
            )
        model_meta: Optional[LLMModelMetadata] = None
        if not self._supports_chat or _is_known_embedding_only_model(self._model):
            if probe_metadata:
                model_meta, _ = await self.inspect_model_metadata(model=self._model)
            return LLMProviderStatusResponse(
                enabled=True,
                configured=True,
                provider=self.provider_id,
                model=self._model,
                base_url=None,
                status=LLMProviderStatusEnum.ERROR,
                available=False,
                provider_available=True,
                model_available=True,
                model_supports_completion=False,
                inference_verified=False,
                runtime_context_tokens=4096,
                declared_context_tokens=4096 if model_meta is not None else None,
                model_metadata=model_meta,
                timeout_seconds=effective_timeout,
                max_tokens=self._max_tokens,
                temperature=self._temperature,
                capabilities=self._capabilities,
                error=LLMErrorInfo(
                    category=LLMErrorCategoryEnum.UNSUPPORTED_CAPABILITY,
                    message=scrub_llm_error_message(
                        f"Configured model '{self._model}' supports embeddings only and not chat completion"
                    ),
                    retryable=False,
                ),
            )
        if probe_metadata:
            model_meta, _ = await self.inspect_model_metadata(model=self._model)
        inference_verified = False
        if probe_inference:
            inf_res = await self.verify_inference(model=self._model, timeout_seconds=effective_timeout)
            if not inf_res.ok:
                inf_err = inf_res.error or LLMErrorInfo(
                    category=LLMErrorCategoryEnum.PROVIDER_ERROR,
                    message="Fixture inference verification failed",
                    retryable=False,
                )
                return LLMProviderStatusResponse(
                    enabled=True,
                    configured=True,
                    provider=self.provider_id,
                    model=self._model,
                    base_url=None,
                    status=(
                        LLMProviderStatusEnum.UNAVAILABLE
                        if inf_err.category in (LLMErrorCategoryEnum.TIMEOUT, LLMErrorCategoryEnum.UNAVAILABLE)
                        else LLMProviderStatusEnum.ERROR
                    ),
                    available=False,
                    provider_available=True,
                    model_available=True,
                    model_supports_completion=True,
                    inference_verified=False,
                    runtime_context_tokens=4096,
                    declared_context_tokens=4096 if model_meta is not None else None,
                    model_metadata=model_meta,
                    timeout_seconds=effective_timeout,
                    max_tokens=self._max_tokens,
                    temperature=self._temperature,
                    capabilities=self._capabilities,
                    error=inf_err,
                )
            inference_verified = True
        return LLMProviderStatusResponse(
            enabled=True,
            configured=True,
            provider=self.provider_id,
            model=self._model,
            base_url=None,
            status=LLMProviderStatusEnum.READY,
            available=True,
            provider_available=True,
            model_available=True,
            model_supports_completion=True,
            inference_verified=inference_verified,
            runtime_context_tokens=4096,
            declared_context_tokens=4096 if model_meta is not None else None,
            model_metadata=model_meta,
            timeout_seconds=effective_timeout,
            max_tokens=self._max_tokens,
            temperature=self._temperature,
            capabilities=self._capabilities,
            error=None,
        )

    async def generate(self, request: LLMGenerationRequest) -> LLMGenerationResponse:
        self.calls.append(request)
        structured_requested = bool(request.json_mode or request.response_schema is not None)
        if not self.is_configured():
            return LLMGenerationResponse(
                provider=self.provider_id,
                model=self._model,
                ok=False,
                structured_output_requested=structured_requested,
                error=LLMErrorInfo(
                    category=LLMErrorCategoryEnum.UNCONFIGURED,
                    message="Fixture LLM provider model is empty",
                    retryable=False,
                ),
            )
        if not self._ready or self._error_category is not None:
            cat = self._error_category or LLMErrorCategoryEnum.UNAVAILABLE
            return LLMGenerationResponse(
                provider=self.provider_id,
                model=self._model,
                ok=False,
                structured_output_requested=structured_requested,
                error=LLMErrorInfo(
                    category=cat,
                    message=f"Fixture LLM simulated failure ({cat.value})",
                    retryable=cat in (LLMErrorCategoryEnum.UNAVAILABLE, LLMErrorCategoryEnum.TIMEOUT),
                ),
            )
        target_model = (request.model or self._model).strip()
        if (
            not self._supports_chat
            or _is_known_embedding_only_model(target_model)
        ):
            return LLMGenerationResponse(
                provider=self.provider_id,
                model=target_model,
                ok=False,
                structured_output_requested=structured_requested,
                error=LLMErrorInfo(
                    category=LLMErrorCategoryEnum.UNSUPPORTED_CAPABILITY,
                    message=scrub_llm_error_message(
                        f"Model '{target_model}' does not support chat completion"
                    ),
                    retryable=False,
                ),
            )
        if not isinstance(self._fixed_response, str) or not self._fixed_response.strip():
            return LLMGenerationResponse(
                provider=self.provider_id,
                model=target_model,
                ok=False,
                structured_output_requested=structured_requested,
                error=LLMErrorInfo(
                    category=LLMErrorCategoryEnum.MALFORMED_RESPONSE,
                    message="Fixture provider response missing non-empty content",
                    retryable=False,
                ),
            )
        effective_max_bytes = (
            min(int(request.max_response_bytes), self._max_response_bytes)
            if request.max_response_bytes is not None
            else self._max_response_bytes
        )
        encoded = self._fixed_response.encode("utf-8", errors="replace")
        if len(encoded) > effective_max_bytes:
            return LLMGenerationResponse(
                provider=self.provider_id,
                model=request.model or self._model,
                ok=False,
                response_bytes=len(encoded),
                structured_output_requested=structured_requested,
                error=LLMErrorInfo(
                    category=LLMErrorCategoryEnum.RESPONSE_TOO_LARGE,
                    message=f"Fixture response exceeded {effective_max_bytes} byte limit",
                    retryable=False,
                ),
            )
        in_chars = sum(len(m.content) for m in request.messages)
        in_bytes = sum(len(m.content.encode("utf-8", errors="replace")) for m in request.messages)
        est_prompt = max(1, (max(in_chars, in_bytes) * 10 + 34) // 35)
        ctx_bounds = [v for v in (4096, request.requested_context_tokens) if v is not None]
        fix_meta: Dict[str, Any] = {
            "configured_num_ctx_tokens": 4096,
            "declared_model_context_tokens": 4096,
            "effective_context_window_tokens": min(ctx_bounds),
            "requested_max_output_tokens": int(request.max_tokens or self._max_tokens),
            "input_char_count": in_chars,
            "input_byte_count": in_bytes,
            "output_char_count": len(self._fixed_response),
            "estimated_prompt_tokens": est_prompt,
            "actual_prompt_tokens": 12,
            "actual_completion_tokens": 8,
            "actual_total_tokens": 20,
            "consumption_measurement_source": "provider_reported_usage",
            "context_consumption_verified": False,
            "truncated_by_finish_reason": False,
        }
        if request.requested_context_tokens is not None:
            fix_meta["requested_context_tokens"] = request.requested_context_tokens

        return LLMGenerationResponse(
            provider=self.provider_id,
            model=request.model or self._model,
            ok=True,
            content=self._fixed_response,
            usage=LLMTokenUsage(prompt_tokens=12, completion_tokens=8, total_tokens=20),
            finish_reason="stop",
            latency_ms=1.0,
            response_bytes=len(encoded),
            structured_output_requested=structured_requested,
            metadata=fix_meta,
            error=None,
        )
