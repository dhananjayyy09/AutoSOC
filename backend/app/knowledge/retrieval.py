"""
AutoSOC — Phase 3 Week 8 Day 51 Bounded RAG Retrieval Foundation.

Retrieves top-K metadata-filtered knowledge evidence chunks from Qdrant with
strict source attribution, score validation, bounded timeouts, and empty-result
semantics — never generating natural-language conclusions or autonomous actions.
"""

from __future__ import annotations

import time
from typing import Any, Optional

from app.core.config import settings
from app.knowledge.contracts import (
    EmbeddingAdapterProtocol,
    EmbeddingDimensionMismatchError,
    EmbeddingTimeoutError,
    EmbeddingUnavailableError,
    KnowledgeStorageTimeoutError,
    KnowledgeStorageUnavailableError,
    KnowledgeValidationError,
    QdrantCollectionConfig,
    RAGQueryRequest,
    RAGRetrievalResult,
    RAGRetrievalStatusEnum,
)
from app.knowledge.embeddings import build_embedding_adapter
from app.knowledge.storage import QdrantKnowledgeStore
from app.threat_intelligence.provider_contract import _scrub_secret_text


class RAGRetrievalService:
    """Bounded, evidence-only semantic retrieval interface over Qdrant."""

    def __init__(
        self,
        *,
        store: Optional[QdrantKnowledgeStore] = None,
        embedding_adapter: Optional[EmbeddingAdapterProtocol] = None,
        collection_config: Optional[QdrantCollectionConfig] = None,
        settings_obj: Optional[Any] = None,
        enabled: Optional[bool] = None,
    ) -> None:
        cfg = settings_obj if settings_obj is not None else settings
        self._settings = cfg
        self._enabled_override = enabled
        self._store = store if store is not None else QdrantKnowledgeStore()
        self._explicit_adapter = embedding_adapter
        self._collection_config = collection_config or QdrantCollectionConfig(
            collection_name=str(getattr(cfg, "KNOWLEDGE_QDRANT_COLLECTION", "autosoc_knowledge_v1")),
            vector_size=int(getattr(cfg, "KNOWLEDGE_EMBEDDING_DIMENSION", 384)),
            collection_version=str(getattr(cfg, "KNOWLEDGE_COLLECTION_VERSION", "1.0.0")),
        )

    @property
    def enabled(self) -> bool:
        if self._enabled_override is not None:
            return bool(self._enabled_override)
        return bool(getattr(self._settings, "KNOWLEDGE_RAG_ENABLED", False))

    def resolve_embedding_adapter(self) -> Optional[EmbeddingAdapterProtocol]:
        if self._explicit_adapter is not None:
            return self._explicit_adapter
        return build_embedding_adapter(self._settings, require_enabled=False)

    async def retrieve(self, request: RAGQueryRequest) -> RAGRetrievalResult:
        """Execute one bounded RAG lookup returning attributed evidence chunks only."""
        start = time.perf_counter()
        top_k_max = int(getattr(self._settings, "KNOWLEDGE_RAG_TOP_K_MAX", 20))
        effective_top_k = min(request.top_k, top_k_max)

        if not self.enabled:
            return RAGRetrievalResult(
                status=RAGRetrievalStatusEnum.DISABLED,
                collection_name=self._collection_config.collection_name,
                query_length=len(request.query),
                top_k_requested=request.top_k,
                result_count=0,
                results=[],
                error_message="Knowledge RAG retrieval is disabled by configuration",
                duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
            )

        if request.top_k > top_k_max:
            return RAGRetrievalResult(
                status=RAGRetrievalStatusEnum.INVALID_QUERY,
                collection_name=self._collection_config.collection_name,
                query_length=len(request.query),
                top_k_requested=request.top_k,
                result_count=0,
                results=[],
                error_message=f"top_k={request.top_k} exceeds configured limit {top_k_max}",
                duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
            )

        adapter = self.resolve_embedding_adapter()
        if adapter is None:
            return RAGRetrievalResult(
                status=RAGRetrievalStatusEnum.UNCONFIGURED,
                collection_name=self._collection_config.collection_name,
                query_length=len(request.query),
                top_k_requested=effective_top_k,
                result_count=0,
                results=[],
                error_message="Embedding adapter is not configured",
                duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
            )

        if adapter.vector_size != self._collection_config.vector_size:
            return RAGRetrievalResult(
                status=RAGRetrievalStatusEnum.ERROR,
                collection_name=self._collection_config.collection_name,
                query_length=len(request.query),
                top_k_requested=effective_top_k,
                result_count=0,
                results=[],
                embedding_provider=adapter.provider_id,
                embedding_model=adapter.model_name,
                error_message=(
                    f"Embedding dimension {adapter.vector_size} does not match "
                    f"collection dimension {self._collection_config.vector_size}"
                ),
                duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
            )

        try:
            embed_resp = await adapter.embed_texts(
                [request.query],
                timeout_seconds=request.timeout_seconds,
            )
            chunks = await self._store.search_chunks(
                self._collection_config,
                embed_resp.vectors[0],
                top_k=effective_top_k,
                min_score=request.min_score,
                filters=request.filters,
                timeout_seconds=request.timeout_seconds,
            )
            status_val = (
                RAGRetrievalStatusEnum.SUCCESS
                if chunks
                else RAGRetrievalStatusEnum.EMPTY
            )
            return RAGRetrievalResult(
                status=status_val,
                collection_name=self._collection_config.collection_name,
                query_length=len(request.query),
                top_k_requested=effective_top_k,
                result_count=len(chunks),
                results=chunks,
                embedding_provider=adapter.provider_id,
                embedding_model=adapter.model_name,
                duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
            )
        except (EmbeddingTimeoutError, KnowledgeStorageTimeoutError) as exc:
            return RAGRetrievalResult(
                status=RAGRetrievalStatusEnum.TIMEOUT,
                collection_name=self._collection_config.collection_name,
                query_length=len(request.query),
                top_k_requested=effective_top_k,
                result_count=0,
                results=[],
                embedding_provider=adapter.provider_id,
                embedding_model=adapter.model_name,
                error_message=_scrub_secret_text(str(exc))[:256] or "Knowledge retrieval timed out",
                duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
            )
        except (EmbeddingUnavailableError, KnowledgeStorageUnavailableError) as exc:
            return RAGRetrievalResult(
                status=RAGRetrievalStatusEnum.UNAVAILABLE,
                collection_name=self._collection_config.collection_name,
                query_length=len(request.query),
                top_k_requested=effective_top_k,
                result_count=0,
                results=[],
                embedding_provider=adapter.provider_id,
                embedding_model=adapter.model_name,
                error_message=_scrub_secret_text(str(exc))[:256] or "Knowledge retrieval service unavailable",
                duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
            )
        except (EmbeddingDimensionMismatchError, KnowledgeValidationError) as exc:
            return RAGRetrievalResult(
                status=RAGRetrievalStatusEnum.ERROR,
                collection_name=self._collection_config.collection_name,
                query_length=len(request.query),
                top_k_requested=effective_top_k,
                result_count=0,
                results=[],
                embedding_provider=adapter.provider_id,
                embedding_model=adapter.model_name,
                error_message=_scrub_secret_text(str(exc))[:256] or type(exc).__name__,
                duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
            )
        except Exception as exc:
            return RAGRetrievalResult(
                status=RAGRetrievalStatusEnum.ERROR,
                collection_name=self._collection_config.collection_name,
                query_length=len(request.query),
                top_k_requested=effective_top_k,
                result_count=0,
                results=[],
                embedding_provider=adapter.provider_id,
                embedding_model=adapter.model_name,
                error_message=f"Knowledge retrieval failed ({type(exc).__name__})",
                duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
            )
