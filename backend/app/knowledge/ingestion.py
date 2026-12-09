"""
AutoSOC — Phase 3 Week 8 Day 51 Controlled Knowledge Ingestion Boundary.

Accepts validated untrusted documents -> verifies feature gating -> checks duplicate
content digests -> splits into deterministic chunks -> embeds in bounded batches ->
upserts into Qdrant with explicit vector dimension verification.
Never invokes LLMs or agents synchronously during event/knowledge ingestion.
"""

from __future__ import annotations

import time
from typing import Any, List, Optional, Set, Tuple

from app.core.config import settings
from app.knowledge.chunker import chunk_knowledge_document
from app.knowledge.contracts import (
    EmbeddingAdapterProtocol,
    KnowledgeCollectionMismatchError,
    KnowledgeDocumentInput,
    KnowledgeError,
    KnowledgeIngestResult,
    KnowledgeIngestStatusEnum,
    QdrantCollectionConfig,
    validate_strict_tenant_id,
)
from app.knowledge.embeddings import build_embedding_adapter
from app.knowledge.storage import QdrantKnowledgeStore
from app.threat_intelligence.provider_contract import _scrub_secret_text


class KnowledgeIngestionService:
    """Controlled, gated boundary converting validated documents into Qdrant vector chunks."""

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
        self._seen_doc_hashes: Set[Tuple[str, str]] = set()

    @property
    def enabled(self) -> bool:
        if self._enabled_override is not None:
            return bool(self._enabled_override)
        return bool(getattr(self._settings, "KNOWLEDGE_RAG_ENABLED", False))

    def resolve_embedding_adapter(self) -> Optional[EmbeddingAdapterProtocol]:
        if self._explicit_adapter is not None:
            return self._explicit_adapter
        return build_embedding_adapter(self._settings, require_enabled=False)

    async def ingest_document(
        self,
        document: KnowledgeDocumentInput,
        *,
        allow_duplicate: bool = False,
    ) -> KnowledgeIngestResult:
        """
        Ingest one validated knowledge document cleanly under configured size, batch,
        duplicate, embedding-dimension, and Qdrant timeout boundaries.
        """
        start = time.perf_counter()
        if not self.enabled:
            return KnowledgeIngestResult(
                status=KnowledgeIngestStatusEnum.SKIPPED_DISABLED,
                collection_name=self._collection_config.collection_name,
                warnings=["Knowledge RAG ingestion is disabled by configuration"],
                duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
            )

        max_doc_bytes = int(getattr(self._settings, "KNOWLEDGE_MAX_DOCUMENT_BYTES", 262_144))
        doc_bytes = len(document.content.encode("utf-8"))
        if doc_bytes > max_doc_bytes:
            return KnowledgeIngestResult(
                status=KnowledgeIngestStatusEnum.FAILED,
                collection_name=self._collection_config.collection_name,
                error_message=f"Document size {doc_bytes} bytes exceeds configured limit {max_doc_bytes}",
                duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
            )

        try:
            doc_tenant_id = validate_strict_tenant_id(document.metadata.tenant_id, allow_none=False)
            extra_meta = getattr(document, "extra_metadata", None) or {}
            if "tenant_id" in extra_meta:
                extra_tenant_id = validate_strict_tenant_id(
                    extra_meta.get("tenant_id"), allow_none=False
                )
                if extra_tenant_id != doc_tenant_id:
                    raise ValueError(
                        f"Conflicting tenant_id between document metadata ('{doc_tenant_id}') "
                        f"and extra_metadata ('{extra_tenant_id}')"
                    )
        except Exception as exc:
            return KnowledgeIngestResult(
                status=KnowledgeIngestStatusEnum.FAILED,
                collection_name=self._collection_config.collection_name,
                error_message=_scrub_secret_text(str(exc))[:256],
                duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
            )

        adapter = self.resolve_embedding_adapter()
        if adapter is None:
            return KnowledgeIngestResult(
                status=KnowledgeIngestStatusEnum.FAILED,
                collection_name=self._collection_config.collection_name,
                error_message="Embedding adapter is not configured",
                duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
            )

        if adapter.vector_size != self._collection_config.vector_size:
            return KnowledgeIngestResult(
                status=KnowledgeIngestStatusEnum.FAILED,
                collection_name=self._collection_config.collection_name,
                embedding_provider=adapter.provider_id,
                embedding_model=adapter.model_name,
                error_message=(
                    f"Embedding dimension {adapter.vector_size} does not match "
                    f"collection dimension {self._collection_config.vector_size}"
                ),
                duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
            )

        doc_id = document.document_id()
        content_sha = document.content_sha256()
        doc_key = (doc_id, content_sha)

        try:
            await self._store.ensure_collection(self._collection_config)

            if not allow_duplicate:
                already_present = doc_key in self._seen_doc_hashes
                if not already_present:
                    already_present = await self._store.has_document_with_sha(
                        self._collection_config,
                        document_id=doc_id,
                        content_sha256=content_sha,
                    )
                if already_present:
                    self._seen_doc_hashes.add(doc_key)
                    return KnowledgeIngestResult(
                        status=KnowledgeIngestStatusEnum.DEDUPLICATED,
                        document_id=doc_id,
                        content_sha256=content_sha,
                        collection_name=self._collection_config.collection_name,
                        deduplicated=True,
                        embedding_provider=adapter.provider_id,
                        embedding_model=adapter.model_name,
                        duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
                    )

            chunks = chunk_knowledge_document(
                document,
                chunk_size=int(getattr(self._settings, "KNOWLEDGE_CHUNK_SIZE_CHARS", 800)),
                chunk_overlap=int(getattr(self._settings, "KNOWLEDGE_CHUNK_OVERLAP_CHARS", 100)),
                max_chunks=int(getattr(self._settings, "KNOWLEDGE_MAX_CHUNKS_PER_DOCUMENT", 64)),
                collection_version=self._collection_config.collection_version,
            )

            batch_size = min(
                int(getattr(self._settings, "KNOWLEDGE_EMBED_BATCH_SIZE", 16)),
                adapter.max_batch_size,
            )
            all_vectors: List[List[float]] = []
            enriched_chunks: List[Any] = []
            batch_scopes: set[str] = set()
            single_chunk_tokens_total = 0
            single_chunk_measured = 0
            aggregate_batch_tokens_total = 0
            aggregate_batches_measured = 0
            for offset in range(0, len(chunks), batch_size):
                batch_chunks = chunks[offset : offset + batch_size]
                batch_texts = [c.text for c in batch_chunks]
                embed_resp = await adapter.embed_texts(batch_texts)
                all_vectors.extend(embed_resp.vectors)
                ctx_window = getattr(embed_resp, "context_window_tokens", None)
                runtime_num_ctx = getattr(embed_resp, "runtime_num_ctx_tokens", None)
                token_counts = getattr(embed_resp, "token_counts", None)
                agg_count = getattr(embed_resp, "aggregate_token_count", None)
                resp_scope = getattr(embed_resp, "token_telemetry_scope", "unavailable")
                if isinstance(resp_scope, str):
                    batch_scopes.add(resp_scope)
                if resp_scope == "per_chunk" and isinstance(token_counts, list) and len(token_counts) == 1 and token_counts[0] is not None:
                    single_chunk_tokens_total += int(token_counts[0])
                    single_chunk_measured += 1
                elif resp_scope == "aggregate_batch" and isinstance(agg_count, int):
                    aggregate_batch_tokens_total += agg_count
                    aggregate_batches_measured += 1
                for b_idx, ch in enumerate(batch_chunks):
                    meta_updates: dict[str, Any] = {}
                    if (
                        isinstance(token_counts, list)
                        and b_idx < len(token_counts)
                        and token_counts[b_idx] is not None
                    ):
                        meta_updates["measured_token_count"] = token_counts[b_idx]
                    if ctx_window is not None:
                        meta_updates["model_context_window_tokens"] = ctx_window
                    if runtime_num_ctx is not None:
                        meta_updates["runtime_num_ctx_tokens"] = runtime_num_ctx
                    if meta_updates:
                        ch = ch.model_copy(
                            update={"metadata": ch.metadata.model_copy(update=meta_updates)}
                        )
                    enriched_chunks.append(ch)
            chunks = enriched_chunks

            upserted = await self._store.upsert_chunks(
                self._collection_config,
                chunks,
                all_vectors,
                max_batch_size=batch_size,
            )
            self._seen_doc_hashes.add(doc_key)

            effective_scopes = {s for s in batch_scopes if s != "unavailable"}
            if not effective_scopes:
                ingest_scope = "unavailable"
            elif len(effective_scopes) > 1 or (single_chunk_measured > 0 and aggregate_batches_measured > 0):
                ingest_scope = "mixed"
            else:
                ingest_scope = next(iter(effective_scopes))

            return KnowledgeIngestResult(
                status=KnowledgeIngestStatusEnum.INGESTED,
                document_id=doc_id,
                content_sha256=content_sha,
                collection_name=self._collection_config.collection_name,
                chunk_count=len(chunks),
                chunks_upserted=upserted,
                deduplicated=False,
                embedding_provider=adapter.provider_id,
                embedding_model=adapter.model_name,
                token_telemetry_scope=ingest_scope,  # type: ignore[arg-type]
                measured_single_chunk_tokens=(
                    single_chunk_tokens_total
                    if len(chunks) == 1 and single_chunk_measured == 1
                    else None
                ),
                aggregate_batch_tokens=(
                    aggregate_batch_tokens_total if aggregate_batches_measured > 0 else None
                ),
                duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
            )
        except (KnowledgeCollectionMismatchError, KnowledgeError) as exc:
            return KnowledgeIngestResult(
                status=KnowledgeIngestStatusEnum.FAILED,
                document_id=doc_id,
                content_sha256=content_sha,
                collection_name=self._collection_config.collection_name,
                embedding_provider=adapter.provider_id,
                embedding_model=adapter.model_name,
                error_message=_scrub_secret_text(str(exc))[:256] or type(exc).__name__,
                duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
            )
        except Exception as exc:
            return KnowledgeIngestResult(
                status=KnowledgeIngestStatusEnum.FAILED,
                document_id=doc_id,
                content_sha256=content_sha,
                collection_name=self._collection_config.collection_name,
                embedding_provider=adapter.provider_id,
                embedding_model=adapter.model_name,
                error_message=f"Knowledge ingestion failed ({type(exc).__name__})",
                duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
            )
