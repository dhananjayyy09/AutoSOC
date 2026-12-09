"""
AutoSOC — Phase 3 Week 8 Day 51 Provider-Neutral Embedding Adapters.

Enforces explicit vector dimensionality, finite float validation, bounded batches,
timeouts, and strict separation between deterministic offline test/fixture vectors
and local model inference (no OpenAI integration, no silent random vectors).
"""

from __future__ import annotations

import asyncio
from enum import Enum
import hashlib
import math
import re
import time
from typing import Any, Dict, List, Optional, Sequence

import httpx
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.core.config import settings
from app.knowledge.contracts import (
    DEFAULT_COLLECTION_VERSION,
    EmbeddingAdapterProtocol,
    EmbeddingConfigurationError,
    EmbeddingDimensionMismatchError,
    EmbeddingModelUnavailableError,
    EmbeddingRequest,
    EmbeddingResponse,
    EmbeddingTimeoutError,
    EmbeddingUnavailableError,
    QdrantCollectionConfig,
    _validate_strict_int,
    reconcile_context_window_bounds,
)
from app.core.threat_sanitization import sanitize_embedding_text
from app.llm.schemas import sanitize_base_url

# Documented reference target dimensions for optional local Ollama embedding models.
# IMPORTANT: Runtime ingestion NEVER infers vector dimension solely from model name;
# actual output dimensions must match QdrantCollectionConfig and pass validate_embedding_vectors().
KNOWN_OLLAMA_EMBEDDING_DIMENSIONS: Dict[str, int] = {
    "all-minilm": 384,
    "nomic-embed-text": 768,
}
DEFAULT_OLLAMA_EMBEDDING_MODEL = "all-minilm"
SUPPORTED_OLLAMA_API_MODES = frozenset({"embed", "embeddings"})


class EmbeddingCompatibilityStatusEnum(str, Enum):
    """Explicit readiness and dimension verification status for embedding configuration."""

    DISABLED = "disabled"
    UNCONFIGURED = "unconfigured"
    CONFIGURED_UNPROBED = "configured_unprobed"
    COMPATIBLE = "compatible"
    MODEL_UNAVAILABLE = "model_unavailable"
    DIMENSION_MISMATCH = "dimension_mismatch"
    TIMEOUT = "timeout"
    UNAVAILABLE = "unavailable"
    ERROR = "error"


class EmbeddingCompatibilityReport(BaseModel):
    """Evidence-based report summarizing configured vs verified embedding dimensions."""

    model_config = ConfigDict(extra="forbid", protected_namespaces=())

    status: EmbeddingCompatibilityStatusEnum
    diagnostic_code: Optional[str] = None
    rag_enabled: bool
    provider_id: str
    model_name: str
    api_mode: Optional[str] = None
    configured_dimension: int
    qdrant_expected_dimension: Optional[int] = None
    observed_dimension: Optional[int] = None
    documented_reference_dimension: Optional[int] = None
    model_available_in_runtime: Optional[bool] = None
    verified_via_live_probe: bool = False
    declared_context_window_tokens: Optional[int] = None
    model_context_window_tokens: Optional[int] = None
    runtime_num_ctx_tokens: Optional[int] = None
    configured_num_ctx_tokens: Optional[int] = None
    effective_context_window_tokens: Optional[int] = None
    message: str

    @field_validator("configured_dimension", mode="before")
    @classmethod
    def _validate_configured_dim(cls, value: Any) -> int:
        validated = _validate_strict_int(
            value,
            field_name="configured_dimension",
            min_value=1,
            max_value=4096,
            allow_none=False,
        )
        assert validated is not None
        return validated

    @field_validator(
        "qdrant_expected_dimension",
        "observed_dimension",
        "documented_reference_dimension",
        "declared_context_window_tokens",
        "model_context_window_tokens",
        "runtime_num_ctx_tokens",
        "configured_num_ctx_tokens",
        "effective_context_window_tokens",
        mode="before",
    )
    @classmethod
    def _validate_optional_report_dims(cls, value: Any, info: Any) -> Optional[int]:
        max_v = 1_000_000 if "ctx" in info.field_name or "context" in info.field_name else 4096
        return _validate_strict_int(
            value,
            field_name=info.field_name,
            min_value=1,
            max_value=max_v,
            allow_none=True,
        )

    @model_validator(mode="after")
    def _reconcile_context_bounds(self) -> "EmbeddingCompatibilityReport":
        declared_ctx, model_ctx, effective_ctx = reconcile_context_window_bounds(
            declared_context_window_tokens=self.declared_context_window_tokens,
            model_context_window_tokens=self.model_context_window_tokens,
            runtime_num_ctx_tokens=self.runtime_num_ctx_tokens,
            configured_num_ctx_tokens=self.configured_num_ctx_tokens,
            effective_context_window_tokens=self.effective_context_window_tokens,
        )
        self.declared_context_window_tokens = declared_ctx
        self.model_context_window_tokens = model_ctx
        self.effective_context_window_tokens = effective_ctx
        return self


class OllamaRuntimeStatusEnum(str, Enum):
    """Read-only reachability status of a local Ollama HTTP endpoint."""

    REACHABLE = "reachable"
    TIMEOUT = "timeout"
    UNAVAILABLE = "unavailable"
    INVALID_URL = "invalid_url"
    MALFORMED_RESPONSE = "malformed_response"


class OllamaRuntimeReport(BaseModel):
    """Sanitized read-only inventory report from probing local Ollama `/api/tags`."""

    model_config = ConfigDict(extra="forbid", protected_namespaces=())

    runtime_status: OllamaRuntimeStatusEnum
    reachable: bool
    base_url: Optional[str] = None
    configured_rag_enabled: bool
    configured_provider: str
    configured_model: str
    configured_dimension: int
    documented_reference_dimension: Optional[int] = None
    available_models: List[str] = Field(default_factory=list)
    configured_model_available: Optional[bool] = None
    documented_candidate_availability: Dict[str, bool] = Field(default_factory=dict)
    timeout_seconds: float
    message: str


def _extract_ollama_model_names(payload: Any) -> Optional[List[str]]:
    """Extract bounded, sanitized model names from an Ollama `/api/tags` JSON dict."""
    if not isinstance(payload, dict):
        return None
    raw_models = payload.get("models")
    if not isinstance(raw_models, list):
        return None
    names: List[str] = []
    seen = set()
    for entry in raw_models[:128]:
        if not isinstance(entry, dict):
            return None
        raw_name = entry.get("name") or entry.get("model")
        if not isinstance(raw_name, str):
            continue
        cleaned = sanitize_embedding_text(raw_name.strip())[:128]
        if not cleaned or any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
            continue
        lowered = cleaned.lower()
        if lowered not in seen:
            seen.add(lowered)
            names.append(cleaned)
    return names


async def probe_ollama_runtime(
    *,
    settings_obj: Optional[Any] = None,
    timeout_seconds: Optional[float] = None,
) -> OllamaRuntimeReport:
    """
    Perform a single read-only HTTP GET against `{LLM_BASE_URL}/api/tags` to inspect
    local Ollama reachability and available models without assuming any model is
    installed or approved, and without repeatedly retrying an unreachable service.
    """
    cfg = settings_obj if settings_obj is not None else settings
    rag_enabled = bool(getattr(cfg, "KNOWLEDGE_RAG_ENABLED", False))
    provider = str(
        getattr(cfg, "KNOWLEDGE_EMBEDDING_PROVIDER", "unconfigured") or "unconfigured"
    ).strip().lower()
    model = str(getattr(cfg, "KNOWLEDGE_EMBEDDING_MODEL", "") or "").strip()
    configured_dim = int(getattr(cfg, "KNOWLEDGE_EMBEDDING_DIMENSION", 384))
    doc_ref_dim = _lookup_documented_ollama_dimension(model)
    candidate_defaults = {k: False for k in sorted(KNOWN_OLLAMA_EMBEDDING_DIMENSIONS)}

    raw_timeout = (
        timeout_seconds
        if timeout_seconds is not None
        else min(
            float(getattr(cfg, "KNOWLEDGE_EMBEDDING_TIMEOUT_SECONDS", 10.0)),
            float(getattr(cfg, "INFRA_HEALTH_TIMEOUT_SECONDS", 2.0)),
        )
    )
    effective_timeout = max(0.1, min(30.0, float(raw_timeout)))

    explicit_embed_url = getattr(cfg, "KNOWLEDGE_EMBEDDING_BASE_URL", None)
    clean_url = sanitize_base_url(
        explicit_embed_url if explicit_embed_url is not None else getattr(cfg, "LLM_BASE_URL", None)
    )
    if not clean_url:
        return OllamaRuntimeReport(
            runtime_status=OllamaRuntimeStatusEnum.INVALID_URL,
            reachable=False,
            base_url=None,
            configured_rag_enabled=rag_enabled,
            configured_provider=provider,
            configured_model=model,
            configured_dimension=configured_dim,
            documented_reference_dimension=doc_ref_dim,
            configured_model_available=False if model else None,
            documented_candidate_availability=candidate_defaults,
            timeout_seconds=effective_timeout,
            message="Embedding/Ollama base URL is unset or invalid for runtime check",
        )

    try:
        async with httpx.AsyncClient(timeout=effective_timeout) as client:
            resp = await client.get(f"{clean_url}/api/tags")
    except (httpx.TimeoutException, asyncio.TimeoutError):
        return OllamaRuntimeReport(
            runtime_status=OllamaRuntimeStatusEnum.TIMEOUT,
            reachable=False,
            base_url=clean_url,
            configured_rag_enabled=rag_enabled,
            configured_provider=provider,
            configured_model=model,
            configured_dimension=configured_dim,
            documented_reference_dimension=doc_ref_dim,
            configured_model_available=False if model else None,
            documented_candidate_availability=candidate_defaults,
            timeout_seconds=effective_timeout,
            message=f"Ollama runtime timed out after {effective_timeout:.1f}s",
        )
    except (httpx.HTTPError, OSError) as exc:
        return OllamaRuntimeReport(
            runtime_status=OllamaRuntimeStatusEnum.UNAVAILABLE,
            reachable=False,
            base_url=clean_url,
            configured_rag_enabled=rag_enabled,
            configured_provider=provider,
            configured_model=model,
            configured_dimension=configured_dim,
            documented_reference_dimension=doc_ref_dim,
            configured_model_available=False if model else None,
            documented_candidate_availability=candidate_defaults,
            timeout_seconds=effective_timeout,
            message=sanitize_embedding_text(
                f"Ollama runtime unreachable ({type(exc).__name__})"
            )[:256],
        )

    if resp.status_code >= 400:
        return OllamaRuntimeReport(
            runtime_status=OllamaRuntimeStatusEnum.UNAVAILABLE,
            reachable=False,
            base_url=clean_url,
            configured_rag_enabled=rag_enabled,
            configured_provider=provider,
            configured_model=model,
            configured_dimension=configured_dim,
            documented_reference_dimension=doc_ref_dim,
            configured_model_available=False if model else None,
            documented_candidate_availability=candidate_defaults,
            timeout_seconds=effective_timeout,
            message=f"Ollama runtime returned HTTP {resp.status_code} from /api/tags",
        )

    try:
        payload = resp.json()
    except ValueError:
        payload = None
    model_names = _extract_ollama_model_names(payload)
    if model_names is None:
        return OllamaRuntimeReport(
            runtime_status=OllamaRuntimeStatusEnum.MALFORMED_RESPONSE,
            reachable=True,
            base_url=clean_url,
            configured_rag_enabled=rag_enabled,
            configured_provider=provider,
            configured_model=model,
            configured_dimension=configured_dim,
            documented_reference_dimension=doc_ref_dim,
            configured_model_available=False if model else None,
            documented_candidate_availability=candidate_defaults,
            timeout_seconds=effective_timeout,
            message="Malformed JSON response returned from Ollama /api/tags",
        )

    lowered_full = {m.lower() for m in model_names}
    lowered_base = {m.split(":", 1)[0].lower() for m in model_names}
    configured_avail: Optional[bool] = None
    if model:
        norm_model = model.lower()
        configured_avail = (
            norm_model in lowered_full
            or norm_model.split(":", 1)[0] in lowered_base
        )
    candidate_avail = {
        ref_name: (ref_name in lowered_base)
        for ref_name in sorted(KNOWN_OLLAMA_EMBEDDING_DIMENSIONS)
    }

    return OllamaRuntimeReport(
        runtime_status=OllamaRuntimeStatusEnum.REACHABLE,
        reachable=True,
        base_url=clean_url,
        configured_rag_enabled=rag_enabled,
        configured_provider=provider,
        configured_model=model,
        configured_dimension=configured_dim,
        documented_reference_dimension=doc_ref_dim,
        available_models=model_names,
        configured_model_available=configured_avail,
        documented_candidate_availability=candidate_avail,
        timeout_seconds=effective_timeout,
        message=f"Ollama reachable with {len(model_names)} local model(s) listed",
    )


def _verified_mismatched_vector_dimension(vec: Sequence[Any]) -> Optional[int]:
    """
    Return the verifiable vector dimension only when every element is finite numeric
    and length is within supported bounds [1, 4096]; otherwise return None.
    """
    dim = len(vec)
    if dim < 1 or dim > 4096:
        return None
    for item in vec:
        if isinstance(item, bool) or not isinstance(item, (int, float)):
            return None
        fval = float(item)
        if math.isnan(fval) or math.isinf(fval):
            return None
    return dim


def validate_embedding_vectors(
    vectors: Sequence[Sequence[float]],
    *,
    expected_count: int,
    expected_dimension: int,
) -> List[List[float]]:
    """Validate batch count, exact vector dimensionality, and finite float values."""
    safe_expected = _validate_strict_int(
        expected_dimension,
        field_name="expected_dimension",
        min_value=1,
        max_value=4096,
        allow_none=True,
    )
    if len(vectors) != expected_count:
        raise EmbeddingDimensionMismatchError(
            f"Expected {expected_count} embedding vectors, received {len(vectors)}",
            observed_dimension=None,
            expected_dimension=safe_expected,
        )
    validated: List[List[float]] = []
    for idx, vec in enumerate(vectors):
        if len(vec) != expected_dimension:
            observed_dim = _verified_mismatched_vector_dimension(vec)
            raise EmbeddingDimensionMismatchError(
                f"Embedding dimension mismatch at index {idx}: "
                f"expected {expected_dimension}, got {len(vec)}",
                observed_dimension=observed_dim,
                expected_dimension=safe_expected,
            )
        clean_vec: List[float] = []
        for j, raw_val in enumerate(vec):
            if isinstance(raw_val, bool) or not isinstance(raw_val, (int, float)):
                raise EmbeddingDimensionMismatchError(
                    f"Embedding component at [{idx}][{j}] must be numeric",
                    observed_dimension=None,
                    expected_dimension=safe_expected,
                )
            fval = float(raw_val)
            if math.isnan(fval) or math.isinf(fval):
                raise EmbeddingDimensionMismatchError(
                    f"Embedding component at [{idx}][{j}] must be finite",
                    observed_dimension=None,
                    expected_dimension=safe_expected,
                )
            clean_vec.append(fval)
        validated.append(clean_vec)
    return validated


class DeterministicFixtureEmbeddingAdapter:
    """
    Deterministic, network-free embedding adapter for offline unit/contract tests.

    Never auto-selected when `KNOWLEDGE_EMBEDDING_PROVIDER="unconfigured"`; must be
    explicitly constructed or configured (`fixture`) and advertises `is_deterministic_fixture=True`.
    """

    def __init__(
        self,
        *,
        vector_size: int = 384,
        model_name: str = "deterministic-fixture-v1",
        max_batch_size: int = 16,
    ) -> None:
        if isinstance(vector_size, bool) or not isinstance(vector_size, int) or vector_size < 1 or vector_size > 4096:
            raise EmbeddingConfigurationError("vector_size must be an integer between 1 and 4096")
        if isinstance(max_batch_size, bool) or not isinstance(max_batch_size, int) or max_batch_size < 1 or max_batch_size > 128:
            raise EmbeddingConfigurationError("max_batch_size must be an integer between 1 and 128")
        cleaned_model = str(model_name or "").strip()
        if not cleaned_model or len(cleaned_model) > 128:
            raise EmbeddingConfigurationError("model_name must be a non-empty string <= 128 chars")
        self._vector_size = vector_size
        self._model_name = cleaned_model
        self._max_batch_size = max_batch_size

    @property
    def provider_id(self) -> str:
        return "fixture"

    @property
    def model_name(self) -> str:
        return self._model_name

    @property
    def vector_size(self) -> int:
        return self._vector_size

    @property
    def is_deterministic_fixture(self) -> bool:
        return True

    @property
    def max_batch_size(self) -> int:
        return self._max_batch_size

    def _project_text_to_unit_vector(self, text: str) -> List[float]:
        """Deterministically project normalized UTF-8 tokens onto a unit-length dense vector."""
        dims = self._vector_size
        accum = [0.0] * dims
        tokens = text.lower().split()
        if not tokens:
            tokens = [text.lower()]
        for tok in tokens[:256]:
            digest = hashlib.sha256(tok.encode("utf-8")).digest()
            for slot in range(0, 32, 4):
                bucket = int.from_bytes(digest[slot : slot + 2], "big") % dims
                sign = 1.0 if (digest[slot + 2] & 1) == 0 else -1.0
                weight = 0.5 + (digest[slot + 3] / 255.0)
                accum[bucket] += sign * weight
        norm = math.sqrt(sum(v * v for v in accum))
        if norm <= 0.0:
            accum[0] = 1.0
            norm = 1.0
        return [round(v / norm, 8) for v in accum]

    async def embed_texts(
        self,
        texts: Sequence[str],
        *,
        timeout_seconds: Optional[float] = None,
    ) -> EmbeddingResponse:
        start = time.perf_counter()
        if len(texts) > self._max_batch_size:
            raise EmbeddingConfigurationError(
                f"Batch size {len(texts)} exceeds max_batch_size={self._max_batch_size}"
            )
        req = EmbeddingRequest(
            texts=list(texts),
            expected_dimension=self._vector_size,
            timeout_seconds=timeout_seconds,
        )
        safe_texts = [sanitize_embedding_text(t, preserve_multiline=True) for t in req.texts]
        raw_vecs = [self._project_text_to_unit_vector(t) for t in safe_texts]
        validated = validate_embedding_vectors(
            raw_vecs,
            expected_count=len(safe_texts),
            expected_dimension=self._vector_size,
        )
        return EmbeddingResponse(
            provider_id=self.provider_id,
            model_name=self.model_name,
            vector_size=self._vector_size,
            vectors=validated,
            is_deterministic_fixture=True,
            duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
        )


def _classify_ollama_http_error(resp: httpx.Response, *, model_name: str) -> EmbeddingUnavailableError:
    """Distinguish missing model errors (HTTP 404 / not-found) from general provider outages."""
    err_detail = ""
    try:
        body = resp.json()
        if isinstance(body, dict) and isinstance(body.get("error"), str):
            err_detail = sanitize_embedding_text(body["error"].strip())[:160]
    except Exception:
        err_detail = ""

    low_detail = err_detail.lower()
    is_missing_model = resp.status_code == 404 or (
        resp.status_code == 400 and "model" in low_detail and "not found" in low_detail
    )
    if is_missing_model:
        return EmbeddingModelUnavailableError(
            f"Ollama embedding model '{model_name}' is unavailable (HTTP {resp.status_code})"
        )
    return EmbeddingUnavailableError(
        f"Local embedding endpoint returned HTTP {resp.status_code}"
    )


_OLLAMA_NUM_CTX_RE = re.compile(r"^\s*num_ctx\s+(\d+)\s*$", re.IGNORECASE | re.MULTILINE)


async def probe_ollama_model_runtime_limits(
    base_url: Optional[str],
    model_name: str,
    *,
    timeout_seconds: float = 5.0,
) -> Dict[str, Optional[int]]:
    """
    Read-only Ollama `/api/show` query returning both declared `context_window_tokens`
    (`model_info['*.context_length']`) and Modelfile `runtime_num_ctx_tokens`
    (`parameters` `num_ctx`, when present). Never infers limits from model name.
    """
    limits: Dict[str, Optional[int]] = {
        "context_window_tokens": None,
        "runtime_num_ctx_tokens": None,
    }
    clean_url = sanitize_base_url(base_url)
    clean_model = str(model_name or "").strip()
    if not clean_url or not clean_model or len(clean_model) > 128:
        return limits
    eff_timeout = max(0.1, min(30.0, float(timeout_seconds)))
    try:
        async with httpx.AsyncClient(timeout=eff_timeout) as client:
            resp = await client.post(f"{clean_url}/api/show", json={"name": clean_model})
            if resp.status_code != 200:
                return limits
            payload = resp.json()
    except (httpx.HTTPError, asyncio.TimeoutError, OSError, ValueError):
        return limits
    if not isinstance(payload, dict):
        return limits
    model_info = payload.get("model_info")
    if isinstance(model_info, dict):
        for key, val in model_info.items():
            if isinstance(key, str) and key.endswith(".context_length"):
                if not isinstance(val, bool) and isinstance(val, int) and 1 <= val <= 1_000_000:
                    limits["context_window_tokens"] = val
                    break
    parameters_raw = payload.get("parameters")
    if isinstance(parameters_raw, str):
        parsed_num_ctx_values: List[int] = []
        malformed_num_ctx = False
        for line in parameters_raw.splitlines():
            tokens = line.strip().split()
            if not tokens or tokens[0].lower() != "num_ctx":
                continue
            if len(tokens) != 2 or not tokens[1].isdigit():
                malformed_num_ctx = True
                break
            parsed_num_ctx = int(tokens[1])
            if not (1 <= parsed_num_ctx <= 1_000_000):
                malformed_num_ctx = True
                break
            parsed_num_ctx_values.append(parsed_num_ctx)
        if not malformed_num_ctx and parsed_num_ctx_values and len(set(parsed_num_ctx_values)) == 1:
            limits["runtime_num_ctx_tokens"] = parsed_num_ctx_values[0]
    return limits


async def probe_ollama_model_context_window(
    base_url: Optional[str],
    model_name: str,
    *,
    timeout_seconds: float = 5.0,
) -> Optional[int]:
    """
    Read-only Ollama `/api/show` query returning a verified declared `context_length`
    integer if reported under `model_info`, or None if unavailable.
    """
    limits = await probe_ollama_model_runtime_limits(
        base_url,
        model_name,
        timeout_seconds=timeout_seconds,
    )
    return limits["context_window_tokens"]


class LocalOllamaEmbeddingAdapter:
    """
    Provider-neutral adapter for a local Ollama embedding runtime.
    Uses `/api/embed` (batch & single) by default (`api_mode="embed"`), or explicit
    legacy `/api/embeddings` when `api_mode="embeddings"` is explicitly configured.
    Never silently falls back across incompatible response formats or substitutes fixtures.
    """

    def __init__(
        self,
        *,
        base_url: Optional[str],
        model_name: str,
        vector_size: int,
        timeout_seconds: float = 10.0,
        max_batch_size: int = 16,
        api_mode: str = "embed",
        context_window_tokens: Optional[int] = None,
        runtime_num_ctx_tokens: Optional[int] = None,
        configured_num_ctx_tokens: Optional[int] = None,
    ) -> None:
        clean_url = sanitize_base_url(base_url)
        clean_model = str(model_name or "").strip()
        clean_mode = str(api_mode or "embed").strip().lower()
        if not clean_url:
            raise EmbeddingConfigurationError("Local Ollama embedding adapter requires a valid http(s) base_url")
        if not clean_model or len(clean_model) > 128:
            raise EmbeddingConfigurationError("Local Ollama embedding adapter requires a valid model_name")
        if clean_mode not in SUPPORTED_OLLAMA_API_MODES:
            raise EmbeddingConfigurationError(
                f"Unsupported Ollama api_mode {api_mode!r}; allowed: {sorted(SUPPORTED_OLLAMA_API_MODES)}"
            )
        if isinstance(vector_size, bool) or not isinstance(vector_size, int) or vector_size < 1 or vector_size > 4096:
            raise EmbeddingConfigurationError("vector_size must be an integer between 1 and 4096")
        if isinstance(max_batch_size, bool) or not isinstance(max_batch_size, int) or max_batch_size < 1 or max_batch_size > 128:
            raise EmbeddingConfigurationError("max_batch_size must be an integer between 1 and 128")
        try:
            clean_ctx = _validate_strict_int(
                context_window_tokens,
                field_name="context_window_tokens",
                min_value=1,
                max_value=1_000_000,
                allow_none=True,
            )
            clean_num_ctx = _validate_strict_int(
                runtime_num_ctx_tokens,
                field_name="runtime_num_ctx_tokens",
                min_value=1,
                max_value=1_000_000,
                allow_none=True,
            )
            clean_cfg_num_ctx = _validate_strict_int(
                configured_num_ctx_tokens,
                field_name="configured_num_ctx_tokens",
                min_value=1,
                max_value=1_000_000,
                allow_none=True,
            )
        except ValueError as exc:
            raise EmbeddingConfigurationError(str(exc)) from exc
        self._base_url = clean_url
        self._model_name = clean_model
        self._api_mode = clean_mode
        self._vector_size = vector_size
        self._timeout_seconds = max(0.1, min(120.0, float(timeout_seconds)))
        self._max_batch_size = max_batch_size
        self._context_window_tokens = clean_ctx
        self._runtime_num_ctx_tokens = clean_num_ctx
        self._configured_num_ctx_tokens = clean_cfg_num_ctx

    @property
    def provider_id(self) -> str:
        return "local_ollama"

    @property
    def model_name(self) -> str:
        return self._model_name

    @property
    def api_mode(self) -> str:
        return self._api_mode

    @property
    def vector_size(self) -> int:
        return self._vector_size

    @property
    def is_deterministic_fixture(self) -> bool:
        return False

    @property
    def max_batch_size(self) -> int:
        return self._max_batch_size

    @property
    def context_window_tokens(self) -> Optional[int]:
        return self._context_window_tokens

    @property
    def runtime_num_ctx_tokens(self) -> Optional[int]:
        return self._runtime_num_ctx_tokens

    async def check_health(
        self,
        *,
        probe_text: str = "autosoc embedding health verification",
        timeout_seconds: Optional[float] = None,
    ) -> EmbeddingCompatibilityReport:
        """Verify runtime `/api/tags` availability and live vector dimensionality once without retrying."""
        eff_timeout = (
            max(0.1, min(120.0, float(timeout_seconds)))
            if timeout_seconds is not None
            else self._timeout_seconds
        )
        runtime_ns = type(
            "_RuntimeCfg",
            (),
            {
                "KNOWLEDGE_RAG_ENABLED": True,
                "KNOWLEDGE_EMBEDDING_PROVIDER": self.provider_id,
                "KNOWLEDGE_EMBEDDING_MODEL": self.model_name,
                "KNOWLEDGE_EMBEDDING_DIMENSION": self.vector_size,
                "KNOWLEDGE_EMBEDDING_BASE_URL": self._base_url,
                "LLM_BASE_URL": self._base_url,
                "KNOWLEDGE_EMBEDDING_TIMEOUT_SECONDS": eff_timeout,
                "KNOWLEDGE_OLLAMA_API_MODE": self._api_mode,
                "KNOWLEDGE_OLLAMA_NUM_CTX": self._configured_num_ctx_tokens,
            },
        )()
        return await verify_embedding_lifecycle(
            settings_obj=runtime_ns,
            expected_collection_dimension=self._vector_size,
            check_runtime_tags=True,
            probe_inference=True,
            probe_text=probe_text,
            timeout_seconds=eff_timeout,
        )

    async def embed_texts(
        self,
        texts: Sequence[str],
        *,
        timeout_seconds: Optional[float] = None,
    ) -> EmbeddingResponse:
        start = time.perf_counter()
        if len(texts) > self._max_batch_size:
            raise EmbeddingConfigurationError(
                f"Batch size {len(texts)} exceeds max_batch_size={self._max_batch_size}"
            )
        req = EmbeddingRequest(
            texts=list(texts),
            expected_dimension=self._vector_size,
            timeout_seconds=timeout_seconds,
        )
        req = req.model_copy(
            update={
                "texts": [
                    sanitize_embedding_text(t, preserve_multiline=True)
                    for t in req.texts
                ]
            }
        )
        effective_timeout = (
            max(0.1, min(120.0, float(req.timeout_seconds)))
            if req.timeout_seconds is not None
            else self._timeout_seconds
        )
        vectors: List[List[float]] = []
        token_counts: Optional[List[Optional[int]]] = None
        aggregate_token_count: Optional[int] = None
        token_telemetry_scope = "unavailable"
        try:
            async with httpx.AsyncClient(timeout=effective_timeout) as client:
                if self._api_mode == "embed":
                    embed_body: Dict[str, Any] = {
                        "model": self._model_name,
                        "input": list(req.texts),
                    }
                    if self._configured_num_ctx_tokens is not None:
                        embed_body["options"] = {"num_ctx": self._configured_num_ctx_tokens}
                    resp = await client.post(
                        f"{self._base_url}/api/embed",
                        json=embed_body,
                    )
                    if resp.status_code >= 400:
                        raise _classify_ollama_http_error(resp, model_name=self._model_name)
                    payload = resp.json()
                    raw_vectors = payload.get("embeddings") if isinstance(payload, dict) else None
                    if not isinstance(raw_vectors, list) or any(
                        not isinstance(item, list) for item in raw_vectors
                    ):
                        raise EmbeddingUnavailableError(
                            "Malformed `/api/embed` payload: expected list under 'embeddings'"
                        )
                    vectors = raw_vectors
                    # Record exact prompt_eval_count only on single-input calls where Ollama reports
                    # one unambiguous token count; keep aggregate batch count strictly separate.
                    if isinstance(payload, dict):
                        raw_pec = payload.get("prompt_eval_count")
                        if (
                            not isinstance(raw_pec, bool)
                            and isinstance(raw_pec, int)
                            and 0 <= raw_pec <= 1_000_000
                        ):
                            aggregate_token_count = raw_pec
                            if len(req.texts) == 1 and len(vectors) == 1:
                                token_counts = [raw_pec]
                                token_telemetry_scope = "per_chunk"
                            else:
                                token_telemetry_scope = "aggregate_batch"
                else:
                    for text in req.texts:
                        legacy_body: Dict[str, Any] = {"model": self._model_name, "prompt": text}
                        if self._configured_num_ctx_tokens is not None:
                            legacy_body["options"] = {"num_ctx": self._configured_num_ctx_tokens}
                        resp = await client.post(
                            f"{self._base_url}/api/embeddings",
                            json=legacy_body,
                        )
                        if resp.status_code >= 400:
                            raise _classify_ollama_http_error(resp, model_name=self._model_name)
                        payload = resp.json()
                        raw_vec = payload.get("embedding") if isinstance(payload, dict) else None
                        if not isinstance(raw_vec, list):
                            raise EmbeddingUnavailableError(
                                "Malformed `/api/embeddings` payload: expected list under 'embedding'"
                            )
                        vectors.append(raw_vec)
        except (
            EmbeddingDimensionMismatchError,
            EmbeddingModelUnavailableError,
            EmbeddingUnavailableError,
            EmbeddingConfigurationError,
        ):
            raise
        except (httpx.TimeoutException, asyncio.TimeoutError) as exc:
            raise EmbeddingTimeoutError(
                f"Embedding request timed out after {effective_timeout:.1f}s"
            ) from exc
        except (httpx.HTTPError, OSError, ValueError) as exc:
            raise EmbeddingUnavailableError(
                f"Local embedding provider unavailable ({type(exc).__name__})"
            ) from exc

        validated = validate_embedding_vectors(
            vectors,
            expected_count=len(req.texts),
            expected_dimension=self._vector_size,
        )
        effective_runtime_ctx = (
            self._configured_num_ctx_tokens
            if self._configured_num_ctx_tokens is not None
            else self._runtime_num_ctx_tokens
        )
        return EmbeddingResponse(
            provider_id=self.provider_id,
            model_name=self.model_name,
            vector_size=self._vector_size,
            vectors=validated,
            is_deterministic_fixture=False,
            duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
            token_counts=token_counts,
            aggregate_token_count=aggregate_token_count,
            token_telemetry_scope=token_telemetry_scope,  # type: ignore[arg-type]
            context_window_tokens=self._context_window_tokens,
            runtime_num_ctx_tokens=effective_runtime_ctx,
        )


def build_embedding_adapter(
    settings_obj: Optional[Any] = None,
    *,
    require_enabled: bool = True,
) -> Optional[EmbeddingAdapterProtocol]:
    """
    Construct the configured EmbeddingAdapter strictly from validated Settings.
    Returns `None` when disabled or unconfigured (never guesses or fakes production embeddings).
    """
    cfg = settings_obj if settings_obj is not None else settings
    if require_enabled and not bool(getattr(cfg, "KNOWLEDGE_RAG_ENABLED", False)):
        return None
    provider = str(getattr(cfg, "KNOWLEDGE_EMBEDDING_PROVIDER", "unconfigured") or "unconfigured").strip().lower()
    if provider == "unconfigured":
        return None

    vector_size = int(getattr(cfg, "KNOWLEDGE_EMBEDDING_DIMENSION", 384))
    max_batch = int(getattr(cfg, "KNOWLEDGE_EMBED_BATCH_SIZE", 16))
    timeout = float(getattr(cfg, "KNOWLEDGE_EMBEDDING_TIMEOUT_SECONDS", 10.0))
    model = str(getattr(cfg, "KNOWLEDGE_EMBEDDING_MODEL", "") or "").strip()

    if provider == "fixture":
        return DeterministicFixtureEmbeddingAdapter(
            vector_size=vector_size,
            model_name=model or "deterministic-fixture-v1",
            max_batch_size=max_batch,
        )
    if provider == "local_ollama":
        explicit_embed_url = getattr(cfg, "KNOWLEDGE_EMBEDDING_BASE_URL", None)
        ollama_base = (
            explicit_embed_url
            if explicit_embed_url is not None
            else getattr(cfg, "LLM_BASE_URL", None)
        )
        api_mode = str(getattr(cfg, "KNOWLEDGE_OLLAMA_API_MODE", "embed") or "embed").strip().lower()
        raw_cfg_num_ctx = getattr(cfg, "KNOWLEDGE_OLLAMA_NUM_CTX", None)
        cfg_num_ctx = (
            raw_cfg_num_ctx
            if (not isinstance(raw_cfg_num_ctx, bool) and isinstance(raw_cfg_num_ctx, int))
            else None
        )
        return LocalOllamaEmbeddingAdapter(
            base_url=ollama_base,
            model_name=model,
            vector_size=vector_size,
            timeout_seconds=timeout,
            max_batch_size=max_batch,
            api_mode=api_mode,
            configured_num_ctx_tokens=cfg_num_ctx,
        )
    raise EmbeddingConfigurationError(f"Unsupported embedding provider: {provider!r}")


def _lookup_documented_ollama_dimension(model_name: str) -> Optional[int]:
    cleaned = str(model_name or "").strip().lower()
    if not cleaned:
        return None
    base_name = cleaned.split(":", 1)[0]
    return KNOWN_OLLAMA_EMBEDDING_DIMENSIONS.get(base_name)


async def inspect_embedding_compatibility(
    *,
    settings_obj: Optional[Any] = None,
    probe_live: bool = False,
    probe_text: str = "autosoc embedding dimension verification",
) -> EmbeddingCompatibilityReport:
    """
    Inspect configured embedding provider compatibility without assuming vector dimensions
    solely from model name. Preserves disabled/unconfigured states with zero network calls.
    """
    return await verify_embedding_lifecycle(
        settings_obj=settings_obj,
        check_runtime_tags=False,
        probe_inference=probe_live,
        probe_text=probe_text,
    )


async def verify_embedding_lifecycle(
    *,
    settings_obj: Optional[Any] = None,
    expected_collection_dimension: Optional[int] = None,
    collection_config: Optional[QdrantCollectionConfig] = None,
    check_runtime_tags: bool = True,
    probe_inference: bool = False,
    probe_text: str = "autosoc embedding dimension verification",
    timeout_seconds: Optional[float] = None,
    pre_checked_runtime: Optional[OllamaRuntimeReport] = None,
) -> EmbeddingCompatibilityReport:
    """
    Validate embedding provider readiness, runtime model presence (`/api/tags`),
    Qdrant vector dimension compatibility, and optional live inference without
    silently substituting fixture embeddings or masking upstream failures.
    """
    cfg = settings_obj if settings_obj is not None else settings
    rag_enabled = bool(getattr(cfg, "KNOWLEDGE_RAG_ENABLED", False))
    provider = str(getattr(cfg, "KNOWLEDGE_EMBEDDING_PROVIDER", "unconfigured") or "unconfigured").strip().lower()
    model = str(getattr(cfg, "KNOWLEDGE_EMBEDDING_MODEL", "") or "").strip()
    configured_dim = int(getattr(cfg, "KNOWLEDGE_EMBEDDING_DIMENSION", 384))
    api_mode = str(getattr(cfg, "KNOWLEDGE_OLLAMA_API_MODE", "embed") or "embed").strip().lower() if provider == "local_ollama" else None
    qdrant_dim = (
        collection_config.vector_size
        if collection_config is not None
        else expected_collection_dimension
    )
    doc_ref_dim = _lookup_documented_ollama_dimension(model) if provider == "local_ollama" else None

    if not rag_enabled:
        return EmbeddingCompatibilityReport(
            status=EmbeddingCompatibilityStatusEnum.DISABLED,
            diagnostic_code="rag_disabled",
            rag_enabled=False,
            provider_id=provider,
            model_name=model,
            api_mode=api_mode,
            configured_dimension=configured_dim,
            qdrant_expected_dimension=qdrant_dim,
            documented_reference_dimension=doc_ref_dim,
            verified_via_live_probe=False,
            message="Knowledge RAG is disabled (KNOWLEDGE_RAG_ENABLED=False); no embedding calls permitted",
        )

    if provider == "unconfigured":
        return EmbeddingCompatibilityReport(
            status=EmbeddingCompatibilityStatusEnum.UNCONFIGURED,
            diagnostic_code="embedding_unconfigured",
            rag_enabled=True,
            provider_id="unconfigured",
            model_name=model,
            api_mode=None,
            configured_dimension=configured_dim,
            qdrant_expected_dimension=qdrant_dim,
            documented_reference_dimension=None,
            verified_via_live_probe=False,
            message="Embedding provider is unconfigured (KNOWLEDGE_EMBEDDING_PROVIDER='unconfigured')",
        )

    try:
        adapter = build_embedding_adapter(cfg, require_enabled=True)
    except EmbeddingConfigurationError as exc:
        return EmbeddingCompatibilityReport(
            status=EmbeddingCompatibilityStatusEnum.ERROR,
            diagnostic_code="embedding_configuration_error",
            rag_enabled=True,
            provider_id=provider,
            model_name=model,
            api_mode=api_mode,
            configured_dimension=configured_dim,
            qdrant_expected_dimension=qdrant_dim,
            documented_reference_dimension=doc_ref_dim,
            verified_via_live_probe=False,
            message=sanitize_embedding_text(str(exc))[:256],
        )

    if adapter is None:
        return EmbeddingCompatibilityReport(
            status=EmbeddingCompatibilityStatusEnum.UNCONFIGURED,
            diagnostic_code="embedding_unconfigured",
            rag_enabled=True,
            provider_id=provider,
            model_name=model,
            api_mode=api_mode,
            configured_dimension=configured_dim,
            qdrant_expected_dimension=qdrant_dim,
            documented_reference_dimension=doc_ref_dim,
            verified_via_live_probe=False,
            message="No embedding adapter could be built for current settings",
        )

    if qdrant_dim is not None and configured_dim != qdrant_dim:
        return EmbeddingCompatibilityReport(
            status=EmbeddingCompatibilityStatusEnum.DIMENSION_MISMATCH,
            diagnostic_code="embedding_dimension_mismatch",
            rag_enabled=True,
            provider_id=adapter.provider_id,
            model_name=adapter.model_name,
            api_mode=api_mode,
            configured_dimension=configured_dim,
            qdrant_expected_dimension=qdrant_dim,
            documented_reference_dimension=doc_ref_dim,
            verified_via_live_probe=False,
            message=(
                f"Configured embedding dimension {configured_dim} does not match "
                f"target Qdrant collection dimension {qdrant_dim}"
            ),
        )

    model_in_runtime: Optional[bool] = None
    if provider == "local_ollama" and (check_runtime_tags or pre_checked_runtime is not None):
        runtime = (
            pre_checked_runtime
            if pre_checked_runtime is not None
            else await probe_ollama_runtime(
                settings_obj=cfg,
                timeout_seconds=timeout_seconds,
            )
        )
        if runtime.runtime_status == OllamaRuntimeStatusEnum.TIMEOUT:
            return EmbeddingCompatibilityReport(
                status=EmbeddingCompatibilityStatusEnum.TIMEOUT,
                diagnostic_code="ollama_timeout",
                rag_enabled=True,
                provider_id=adapter.provider_id,
                model_name=adapter.model_name,
                api_mode=api_mode,
                configured_dimension=configured_dim,
                qdrant_expected_dimension=qdrant_dim,
                documented_reference_dimension=doc_ref_dim,
                model_available_in_runtime=None,
                verified_via_live_probe=False,
                message=runtime.message,
            )
        if runtime.runtime_status != OllamaRuntimeStatusEnum.REACHABLE:
            return EmbeddingCompatibilityReport(
                status=EmbeddingCompatibilityStatusEnum.UNAVAILABLE,
                diagnostic_code="ollama_unavailable",
                rag_enabled=True,
                provider_id=adapter.provider_id,
                model_name=adapter.model_name,
                api_mode=api_mode,
                configured_dimension=configured_dim,
                qdrant_expected_dimension=qdrant_dim,
                documented_reference_dimension=doc_ref_dim,
                model_available_in_runtime=False,
                verified_via_live_probe=False,
                message=runtime.message,
            )
        model_in_runtime = runtime.configured_model_available
        if runtime.configured_model_available is False:
            return EmbeddingCompatibilityReport(
                status=EmbeddingCompatibilityStatusEnum.MODEL_UNAVAILABLE,
                diagnostic_code="embedding_model_unavailable",
                rag_enabled=True,
                provider_id=adapter.provider_id,
                model_name=adapter.model_name,
                api_mode=api_mode,
                configured_dimension=configured_dim,
                qdrant_expected_dimension=qdrant_dim,
                documented_reference_dimension=doc_ref_dim,
                model_available_in_runtime=False,
                verified_via_live_probe=False,
                message=(
                    f"Ollama runtime is reachable, but embedding model '{adapter.model_name}' "
                    "is not installed"
                ),
            )

    configured_num_ctx = (
        getattr(adapter, "_configured_num_ctx_tokens", None)
        if provider == "local_ollama"
        else None
    )
    declared_ctx: Optional[int] = None
    runtime_num_ctx: Optional[int] = None
    if provider == "local_ollama" and (check_runtime_tags or probe_inference) and model_in_runtime is not False:
        raw_url = getattr(adapter, "_base_url", None)
        limits = await probe_ollama_model_runtime_limits(
            raw_url,
            adapter.model_name,
            timeout_seconds=float(timeout_seconds or getattr(cfg, "KNOWLEDGE_EMBEDDING_TIMEOUT_SECONDS", 5.0)),
        )
        declared_ctx = limits.get("context_window_tokens")
        runtime_num_ctx = limits.get("runtime_num_ctx_tokens")

    if not probe_inference:
        note = (
            f"Documented reference for '{model}': {doc_ref_dim}d; live probe not run (dimension never assumed from name alone)"
            if doc_ref_dim is not None
            else "Adapter configured; live provider dimension probe not yet executed"
        )
        return EmbeddingCompatibilityReport(
            status=EmbeddingCompatibilityStatusEnum.CONFIGURED_UNPROBED,
            diagnostic_code="embedding_configured_unprobed",
            rag_enabled=True,
            provider_id=adapter.provider_id,
            model_name=adapter.model_name,
            api_mode=api_mode,
            configured_dimension=configured_dim,
            qdrant_expected_dimension=qdrant_dim,
            documented_reference_dimension=doc_ref_dim,
            model_available_in_runtime=model_in_runtime,
            verified_via_live_probe=False,
            declared_context_window_tokens=declared_ctx,
            runtime_num_ctx_tokens=runtime_num_ctx,
            configured_num_ctx_tokens=configured_num_ctx,
            message=note,
        )

    try:
        resp = await adapter.embed_texts([probe_text], timeout_seconds=timeout_seconds)
    except EmbeddingDimensionMismatchError as exc:
        return EmbeddingCompatibilityReport(
            status=EmbeddingCompatibilityStatusEnum.DIMENSION_MISMATCH,
            diagnostic_code="embedding_dimension_mismatch",
            rag_enabled=True,
            provider_id=adapter.provider_id,
            model_name=adapter.model_name,
            api_mode=api_mode,
            configured_dimension=configured_dim,
            qdrant_expected_dimension=qdrant_dim,
            observed_dimension=getattr(exc, "observed_dimension", None),
            documented_reference_dimension=doc_ref_dim,
            model_available_in_runtime=model_in_runtime,
            verified_via_live_probe=True,
            declared_context_window_tokens=declared_ctx,
            runtime_num_ctx_tokens=runtime_num_ctx,
            configured_num_ctx_tokens=configured_num_ctx,
            message=sanitize_embedding_text(str(exc))[:256],
        )
    except EmbeddingModelUnavailableError as exc:
        return EmbeddingCompatibilityReport(
            status=EmbeddingCompatibilityStatusEnum.MODEL_UNAVAILABLE,
            diagnostic_code="embedding_model_unavailable",
            rag_enabled=True,
            provider_id=adapter.provider_id,
            model_name=adapter.model_name,
            api_mode=api_mode,
            configured_dimension=configured_dim,
            qdrant_expected_dimension=qdrant_dim,
            documented_reference_dimension=doc_ref_dim,
            model_available_in_runtime=False,
            verified_via_live_probe=True,
            message=sanitize_embedding_text(str(exc))[:256],
        )
    except EmbeddingTimeoutError as exc:
        return EmbeddingCompatibilityReport(
            status=EmbeddingCompatibilityStatusEnum.TIMEOUT,
            diagnostic_code="ollama_timeout" if provider == "local_ollama" else "embedding_timeout",
            rag_enabled=True,
            provider_id=adapter.provider_id,
            model_name=adapter.model_name,
            api_mode=api_mode,
            configured_dimension=configured_dim,
            qdrant_expected_dimension=qdrant_dim,
            documented_reference_dimension=doc_ref_dim,
            model_available_in_runtime=model_in_runtime,
            verified_via_live_probe=True,
            message=sanitize_embedding_text(str(exc))[:256],
        )
    except EmbeddingUnavailableError as exc:
        return EmbeddingCompatibilityReport(
            status=EmbeddingCompatibilityStatusEnum.UNAVAILABLE,
            diagnostic_code="ollama_unavailable" if provider == "local_ollama" else "embedding_unavailable",
            rag_enabled=True,
            provider_id=adapter.provider_id,
            model_name=adapter.model_name,
            api_mode=api_mode,
            configured_dimension=configured_dim,
            qdrant_expected_dimension=qdrant_dim,
            documented_reference_dimension=doc_ref_dim,
            model_available_in_runtime=model_in_runtime,
            verified_via_live_probe=True,
            message=sanitize_embedding_text(str(exc))[:256],
        )

    observed = (
        len(resp.vectors[0]) if (resp.vectors and len(resp.vectors[0]) >= 1) else None
    )
    if qdrant_dim is not None and observed != qdrant_dim:
        return EmbeddingCompatibilityReport(
            status=EmbeddingCompatibilityStatusEnum.DIMENSION_MISMATCH,
            diagnostic_code="embedding_dimension_mismatch",
            rag_enabled=True,
            provider_id=resp.provider_id,
            model_name=resp.model_name,
            api_mode=api_mode,
            configured_dimension=configured_dim,
            qdrant_expected_dimension=qdrant_dim,
            observed_dimension=observed,
            documented_reference_dimension=doc_ref_dim,
            model_available_in_runtime=model_in_runtime,
            verified_via_live_probe=not resp.is_deterministic_fixture,
            message=f"Live embedding dimension {observed} does not match Qdrant collection dimension {qdrant_dim}",
        )
    return EmbeddingCompatibilityReport(
        status=EmbeddingCompatibilityStatusEnum.COMPATIBLE,
        diagnostic_code="ok",
        rag_enabled=True,
        provider_id=resp.provider_id,
        model_name=resp.model_name,
        api_mode=api_mode,
        configured_dimension=configured_dim,
        qdrant_expected_dimension=qdrant_dim,
        observed_dimension=observed,
        documented_reference_dimension=doc_ref_dim,
        model_available_in_runtime=model_in_runtime,
        verified_via_live_probe=not resp.is_deterministic_fixture,
        declared_context_window_tokens=declared_ctx,
        runtime_num_ctx_tokens=runtime_num_ctx,
        configured_num_ctx_tokens=configured_num_ctx,
        message=f"Verified embedding dimension {observed} matches configured dimension {configured_dim}",
    )
