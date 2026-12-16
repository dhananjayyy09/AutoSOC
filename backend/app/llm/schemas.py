"""
AutoSOC - Canonical LLM Provider Contract Schemas (Day 12)

Defines strictly typed, provider-neutral request, response, token usage,
capability, normalized error, and operational status contracts for local LLM runtime.
"""

from datetime import datetime, timezone
from enum import Enum
import json
import math
import re
from typing import Any, Dict, List, Literal, Optional
from urllib.parse import urlsplit

from pydantic import ConfigDict, Field, field_validator, model_validator

from app.events.schemas import BaseModel

_MAX_RESPONSE_SCHEMA_BYTES = 65_536
_MAX_SCHEMA_NESTING_DEPTH = 32
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_FORBIDDEN_SCHEMA_KEYS = frozenset(
    {
        "raw_event",
        "raw_payload",
        "raw_envelope",
        "api_key",
        "apikey",
        "secret",
        "secret_key",
        "token",
        "access_token",
        "refresh_token",
        "authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "password",
        "credentials",
        "private_key",
    }
)


def _reject_nonfinite_float(value: Any, *, field_name: str, allow_none: bool = True) -> Optional[float]:
    if value is None:
        if allow_none:
            return None
        raise ValueError(f"{field_name} must not be None")
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{field_name} must be numeric")
    fval = float(value)
    if math.isnan(fval) or math.isinf(fval):
        raise ValueError(f"{field_name} must be finite")
    return fval


def _reject_bool_or_float_int(value: Any, *, field_name: str, allow_none: bool = True) -> Optional[int]:
    if value is None:
        if allow_none:
            return None
        raise ValueError(f"{field_name} must not be None")
    if isinstance(value, (bool, float)) or not isinstance(value, int):
        raise ValueError(f"{field_name} must be an integer")
    return int(value)


def _contains_forbidden_keys(obj: Any, *, max_depth: int = _MAX_SCHEMA_NESTING_DEPTH) -> bool:
    stack: list[tuple[Any, int]] = [(obj, 0)]
    seen_ids: set[int] = set()
    while stack:
        current, depth = stack.pop()
        if depth > max_depth:
            return True
        if isinstance(current, dict):
            obj_id = id(current)
            if obj_id in seen_ids:
                return True
            seen_ids.add(obj_id)
            for k, v in current.items():
                if str(k).strip().lower() in _FORBIDDEN_SCHEMA_KEYS:
                    return True
                if isinstance(v, (dict, list)):
                    stack.append((v, depth + 1))
        elif isinstance(current, list):
            obj_id = id(current)
            if obj_id in seen_ids:
                return True
            seen_ids.add(obj_id)
            for item in current:
                if isinstance(item, (dict, list)):
                    stack.append((item, depth + 1))
    return False


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def sanitize_base_url(url: Optional[str]) -> Optional[str]:
    """Return scheme://host[:port][path] stripped of credentials, query, and fragments."""
    if not url or not isinstance(url, str):
        return None
    stripped = url.strip()
    if not stripped:
        return None
    try:
        parsed = urlsplit(stripped)
    except ValueError:
        return None
    if not parsed.scheme or not parsed.netloc:
        return None
    host = parsed.hostname or ""
    if not host:
        return None
    if ":" in host and not host.startswith("["):
        host_repr = f"[{host}]"
    else:
        host_repr = host
    try:
        port_part = f":{parsed.port}" if parsed.port else ""
    except ValueError:
        return None
    clean_path = (parsed.path or "").rstrip("/")
    return f"{parsed.scheme.lower()}://{host_repr}{port_part}{clean_path}"


class LLMProviderStatusEnum(str, Enum):
    """Sanitized operational readiness state for the configured LLM runtime."""

    DISABLED = "disabled"
    UNCONFIGURED = "unconfigured"
    READY = "ready"
    UNAVAILABLE = "unavailable"
    ERROR = "error"


class LLMErrorCategoryEnum(str, Enum):
    """Sanitized, bounded failure categories (never exposes stack traces or prompts)."""

    NONE = "none"
    DISABLED = "disabled"
    UNCONFIGURED = "unconfigured"
    TIMEOUT = "timeout"
    UNAVAILABLE = "unavailable"
    MODEL_NOT_FOUND = "model_not_found"
    MALFORMED_RESPONSE = "malformed_response"
    RESPONSE_TOO_LARGE = "response_too_large"
    INVALID_JSON = "invalid_json"
    SCHEMA_VALIDATION_FAILED = "schema_validation_failed"
    UNSUPPORTED_CAPABILITY = "unsupported_capability"
    VALIDATION_ERROR = "validation_error"
    PROVIDER_ERROR = "provider_error"


class LLMErrorInfo(BaseModel):
    """Normalized, secret-free error metadata returned by LLM adapters and runtime."""

    model_config = ConfigDict(extra="forbid")

    category: LLMErrorCategoryEnum
    message: str = Field(min_length=1, max_length=256)
    retryable: bool = False


class LLMModelMetadata(BaseModel):
    """Sanitized model capability and context metadata returned by local model inspection."""

    model_config = ConfigDict(extra="forbid", protected_namespaces=())

    model_name: str = Field(min_length=1, max_length=128)
    family: Optional[str] = Field(default=None, max_length=64)
    format: Optional[str] = Field(default=None, max_length=32)
    parameter_size: Optional[str] = Field(default=None, max_length=32)
    quantization_level: Optional[str] = Field(default=None, max_length=32)
    context_length: Optional[int] = Field(default=None, ge=1)
    embedding_length: Optional[int] = Field(default=None, ge=1)
    capabilities: List[str] = Field(default_factory=list, max_length=16)
    supports_completion: Optional[bool] = None
    is_embedding_only: bool = False


class LLMProviderCapabilities(BaseModel):
    """Declared capabilities supported by an LLM provider adapter."""

    model_config = ConfigDict(extra="forbid")

    supports_chat: bool = True
    supports_json_mode: bool = False
    supports_structured_output: bool = False
    supports_streaming: bool = False
    supports_system_messages: bool = True
    supported_response_formats: List[str] = Field(default_factory=lambda: ["text"])
    max_context_tokens: Optional[int] = Field(default=None, ge=1)


class LLMMessage(BaseModel):
    """Single structured chat turn passed to a provider adapter."""

    model_config = ConfigDict(extra="forbid")

    role: Literal["system", "user", "assistant"]
    content: str = Field(min_length=1, max_length=32768)


class LLMGenerationRequest(BaseModel):
    """
    Bounded, provider-neutral generation request.
    Extra keys (such as raw_event, raw_payload, credentials) are strictly rejected.
    """

    model_config = ConfigDict(extra="forbid")

    messages: List[LLMMessage] = Field(min_length=1, max_length=32)
    model: Optional[str] = Field(default=None, min_length=1, max_length=128)
    max_tokens: Optional[int] = Field(default=None, ge=1, le=32768)
    temperature: Optional[float] = Field(default=None, ge=0.0, le=2.0)
    timeout_seconds: Optional[float] = Field(default=None, gt=0.0, le=300.0)
    json_mode: bool = False
    stop_sequences: Optional[List[str]] = Field(default=None, max_length=16)
    response_schema: Optional[Dict[str, Any]] = None
    response_schema_name: Optional[str] = Field(default=None, min_length=1, max_length=64)
    max_response_bytes: Optional[int] = Field(default=None, ge=1024, le=4_194_304)

    @field_validator("max_tokens", "max_response_bytes", mode="before")
    @classmethod
    def _validate_request_ints(cls, value: Any, info: Any) -> Optional[int]:
        return _reject_bool_or_float_int(value, field_name=info.field_name, allow_none=True)

    @field_validator("temperature", "timeout_seconds", mode="before")
    @classmethod
    def _validate_request_floats(cls, value: Any, info: Any) -> Optional[float]:
        return _reject_nonfinite_float(value, field_name=info.field_name, allow_none=True)

    @field_validator("stop_sequences")
    @classmethod
    def _validate_stop_sequences(cls, value: Optional[List[str]]) -> Optional[List[str]]:
        if value is None:
            return None
        cleaned: List[str] = []
        for idx, seq in enumerate(value):
            if not isinstance(seq, str) or not seq or len(seq) > 128:
                raise ValueError(f"stop_sequences[{idx}] must be a non-empty string <= 128 chars")
            if _CONTROL_CHAR_RE.search(seq):
                raise ValueError(f"stop_sequences[{idx}] contains unsafe control characters")
            cleaned.append(seq)
        return cleaned

    @field_validator("response_schema")
    @classmethod
    def _validate_response_schema(cls, value: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        if value is None:
            return None
        if not isinstance(value, dict) or not value:
            raise ValueError("response_schema must be a non-empty JSON Schema object")
        if _contains_forbidden_keys(value):
            raise ValueError("response_schema contains forbidden credential or secret keys")
        encoded = json.dumps(value, ensure_ascii=True).encode("utf-8")
        if len(encoded) > _MAX_RESPONSE_SCHEMA_BYTES:
            raise ValueError(
                f"response_schema exceeds maximum serialized size of {_MAX_RESPONSE_SCHEMA_BYTES} bytes"
            )
        return value


class LLMTokenUsage(BaseModel):
    """Optional token accounting metadata reported by an LLM provider."""

    model_config = ConfigDict(extra="forbid")

    prompt_tokens: Optional[int] = Field(default=None, ge=0)
    completion_tokens: Optional[int] = Field(default=None, ge=0)
    total_tokens: Optional[int] = Field(default=None, ge=0)


class LLMGenerationResponse(BaseModel):
    """Normalized generation response returned by any LLMProviderProtocol adapter."""

    model_config = ConfigDict(extra="forbid")

    provider: str = Field(min_length=1, max_length=64)
    model: str = Field(max_length=128)
    ok: bool
    content: Optional[str] = None
    usage: Optional[LLMTokenUsage] = None
    finish_reason: Optional[str] = Field(default=None, max_length=64)
    latency_ms: Optional[float] = Field(default=None, ge=0.0)
    response_bytes: Optional[int] = Field(default=None, ge=0)
    structured_output_requested: bool = False
    metadata: Dict[str, Any] = Field(default_factory=dict)
    error: Optional[LLMErrorInfo] = None
    generated_at: str = Field(default_factory=utc_now_iso, min_length=1, max_length=64)

    @model_validator(mode="after")
    def validate_outcome_invariants(self) -> "LLMGenerationResponse":
        if self.ok:
            if not self.content or not self.content.strip():
                raise ValueError("Successful LLMGenerationResponse requires non-empty content")
            if self.error is not None:
                raise ValueError("Successful LLMGenerationResponse must not contain error")
        else:
            if self.error is None:
                raise ValueError("Failed LLMGenerationResponse requires structured error")
            if self.content is not None:
                raise ValueError("Failed LLMGenerationResponse must not carry content")
        return self


class LLMProviderStatusResponse(BaseModel):
    """
    Sanitized operational readiness snapshot exposed via API.
    Never exposes credentials, prompts, generated text, or stack traces.
    """

    model_config = ConfigDict(extra="forbid", protected_namespaces=())

    enabled: bool
    configured: bool
    provider: str = Field(min_length=1, max_length=64)
    model: Optional[str] = Field(default=None, max_length=128)
    base_url: Optional[str] = Field(default=None, max_length=256)
    status: LLMProviderStatusEnum
    available: bool
    provider_available: Optional[bool] = None
    model_available: Optional[bool] = None
    model_supports_completion: Optional[bool] = None
    inference_verified: Optional[bool] = None
    runtime_context_tokens: Optional[int] = Field(default=None, ge=1)
    declared_context_tokens: Optional[int] = Field(default=None, ge=1)
    model_metadata: Optional[LLMModelMetadata] = None
    timeout_seconds: float = Field(gt=0.0, le=300.0)
    max_tokens: int = Field(ge=1, le=32768)
    temperature: float = Field(ge=0.0, le=2.0)
    capabilities: LLMProviderCapabilities
    error: Optional[LLMErrorInfo] = None
    checked_at: str = Field(default_factory=utc_now_iso, min_length=1, max_length=64)

    @model_validator(mode="after")
    def validate_status_invariants(self) -> "LLMProviderStatusResponse":
        if self.available and self.status != LLMProviderStatusEnum.READY:
            raise ValueError("available=True is only valid when status=='ready'")
        if self.status == LLMProviderStatusEnum.READY and not self.available:
            raise ValueError("status=='ready' requires available=True")
        if self.inference_verified and not self.available:
            raise ValueError("inference_verified=True requires available=True")
        if self.available and self.model_supports_completion is False:
            raise ValueError("available=True is invalid when model_supports_completion is False")
        return self
