"""
AutoSOC — Phase 3 Week 8 Day 51 Provider-Neutral Embedding Adapters.

Enforces explicit vector dimensionality, finite float validation, bounded batches,
timeouts, and strict separation between deterministic offline test/fixture vectors
and local model inference (no OpenAI integration, no silent random vectors).
"""

from __future__ import annotations

import asyncio
import hashlib
import math
import time
from typing import Any, List, Optional, Sequence

import httpx

from app.core.config import settings
from app.knowledge.contracts import (
    EmbeddingAdapterProtocol,
    EmbeddingConfigurationError,
    EmbeddingDimensionMismatchError,
    EmbeddingRequest,
    EmbeddingResponse,
    EmbeddingTimeoutError,
    EmbeddingUnavailableError,
)
from app.llm.schemas import sanitize_base_url


def validate_embedding_vectors(
    vectors: Sequence[Sequence[float]],
    *,
    expected_count: int,
    expected_dimension: int,
) -> List[List[float]]:
    """Validate batch count, exact vector dimensionality, and finite float values."""
    if len(vectors) != expected_count:
        raise EmbeddingDimensionMismatchError(
            f"Expected {expected_count} embedding vectors, received {len(vectors)}"
        )
    validated: List[List[float]] = []
    for idx, vec in enumerate(vectors):
        if len(vec) != expected_dimension:
            raise EmbeddingDimensionMismatchError(
                f"Embedding dimension mismatch at index {idx}: "
                f"expected {expected_dimension}, got {len(vec)}"
            )
        clean_vec: List[float] = []
        for j, raw_val in enumerate(vec):
            if isinstance(raw_val, bool) or not isinstance(raw_val, (int, float)):
                raise EmbeddingDimensionMismatchError(
                    f"Embedding component at [{idx}][{j}] must be numeric"
                )
            fval = float(raw_val)
            if math.isnan(fval) or math.isinf(fval):
                raise EmbeddingDimensionMismatchError(
                    f"Embedding component at [{idx}][{j}] must be finite"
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
        raw_vecs = [self._project_text_to_unit_vector(t) for t in req.texts]
        validated = validate_embedding_vectors(
            raw_vecs,
            expected_count=len(req.texts),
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


class LocalOllamaEmbeddingAdapter:
    """
    Provider-neutral adapter for a local Ollama `/api/embeddings` runtime.
    Validates configured URL/model, enforces bounded timeouts, and raises explicit
    dimension errors if returned embeddings do not match declared `vector_size`.
    """

    def __init__(
        self,
        *,
        base_url: Optional[str],
        model_name: str,
        vector_size: int,
        timeout_seconds: float = 10.0,
        max_batch_size: int = 16,
    ) -> None:
        clean_url = sanitize_base_url(base_url)
        clean_model = str(model_name or "").strip()
        if not clean_url:
            raise EmbeddingConfigurationError("Local Ollama embedding adapter requires a valid http(s) base_url")
        if not clean_model or len(clean_model) > 128:
            raise EmbeddingConfigurationError("Local Ollama embedding adapter requires a valid model_name")
        if isinstance(vector_size, bool) or not isinstance(vector_size, int) or vector_size < 1 or vector_size > 4096:
            raise EmbeddingConfigurationError("vector_size must be an integer between 1 and 4096")
        if isinstance(max_batch_size, bool) or not isinstance(max_batch_size, int) or max_batch_size < 1 or max_batch_size > 128:
            raise EmbeddingConfigurationError("max_batch_size must be an integer between 1 and 128")
        self._base_url = clean_url
        self._model_name = clean_model
        self._vector_size = vector_size
        self._timeout_seconds = max(0.1, min(120.0, float(timeout_seconds)))
        self._max_batch_size = max_batch_size

    @property
    def provider_id(self) -> str:
        return "local_ollama"

    @property
    def model_name(self) -> str:
        return self._model_name

    @property
    def vector_size(self) -> int:
        return self._vector_size

    @property
    def is_deterministic_fixture(self) -> bool:
        return False

    @property
    def max_batch_size(self) -> int:
        return self._max_batch_size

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
        effective_timeout = (
            max(0.1, min(120.0, float(req.timeout_seconds)))
            if req.timeout_seconds is not None
            else self._timeout_seconds
        )
        vectors: List[List[float]] = []
        try:
            async with httpx.AsyncClient(timeout=effective_timeout) as client:
                for text in req.texts:
                    resp = await client.post(
                        f"{self._base_url}/api/embeddings",
                        json={"model": self._model_name, "prompt": text},
                    )
                    if resp.status_code >= 400:
                        raise EmbeddingUnavailableError(
                            f"Local embedding endpoint returned HTTP {resp.status_code}"
                        )
                    payload = resp.json()
                    raw_vec = payload.get("embedding") if isinstance(payload, dict) else None
                    if not isinstance(raw_vec, list):
                        raise EmbeddingUnavailableError("Malformed embedding payload from local provider")
                    vectors.append(raw_vec)
        except (EmbeddingDimensionMismatchError, EmbeddingUnavailableError, EmbeddingConfigurationError):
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
        return EmbeddingResponse(
            provider_id=self.provider_id,
            model_name=self.model_name,
            vector_size=self._vector_size,
            vectors=validated,
            is_deterministic_fixture=False,
            duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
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
        return LocalOllamaEmbeddingAdapter(
            base_url=getattr(cfg, "LLM_BASE_URL", None),
            model_name=model,
            vector_size=vector_size,
            timeout_seconds=timeout,
            max_batch_size=max_batch,
        )
    raise EmbeddingConfigurationError(f"Unsupported embedding provider: {provider!r}")
