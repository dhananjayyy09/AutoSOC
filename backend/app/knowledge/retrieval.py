"""
AutoSOC — Phase 3 Week 8 Day 51 Bounded RAG Retrieval Foundation.

Retrieves top-K metadata-filtered knowledge evidence chunks from Qdrant with
strict source attribution, score validation, bounded timeouts, and empty-result
semantics — never generating natural-language conclusions or autonomous actions.
"""

from __future__ import annotations

import logging
import time
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

from app.core.config import DEFAULT_KNOWLEDGE_DOMAIN_MIN_SCORES, settings
from app.knowledge.contracts import (
    EmbeddingAdapterProtocol,
    EmbeddingConfigurationError,
    EmbeddingDimensionMismatchError,
    EmbeddingModelUnavailableError,
    EmbeddingTimeoutError,
    EmbeddingUnavailableError,
    KnowledgeStorageTimeoutError,
    KnowledgeStorageUnavailableError,
    KnowledgeValidationError,
    QdrantCollectionConfig,
    RAGMetadataFilter,
    RAGPerDomainDiagnostic,
    RAGQueryRequest,
    RAGRetrievalResult,
    RAGRetrievalStatusEnum,
    RAGRetrievedChunk,
    RetrievalChunkContextMetadata,
    validate_strict_tenant_id,
)
from app.knowledge.embeddings import build_embedding_adapter
from app.knowledge.storage import QdrantKnowledgeStore
from app.threat_intelligence.provider_contract import _scrub_secret_text


def _safe_optional_int(value: Any, *, min_value: int, max_value: int) -> Optional[int]:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    if value < min_value or value > max_value:
        return None
    return value


def _attach_retrieval_chunk_context(
    chunk: RAGRetrievedChunk,
    *,
    default_chunk_size_chars: Optional[int],
    default_chunk_overlap_chars: Optional[int],
    adapter_context_window_tokens: Optional[int],
    adapter_runtime_num_ctx_tokens: Optional[int],
    retrieval_result_truncated: bool,
) -> RAGRetrievedChunk:
    """Attach or enrich typed context metadata without guessing token counts."""
    existing = chunk.context_metadata
    cfg_size = (
        existing.configured_chunk_size_chars
        if (existing is not None and existing.configured_chunk_size_chars is not None)
        else default_chunk_size_chars
    )
    cfg_overlap = (
        existing.configured_chunk_overlap_chars
        if (existing is not None and existing.configured_chunk_overlap_chars is not None)
        else default_chunk_overlap_chars
    )
    if (
        cfg_overlap is not None
        and cfg_size is not None
        and cfg_overlap >= cfg_size
    ):
        cfg_overlap = None
    ctx_window = (
        existing.model_context_window_tokens
        if (existing is not None and existing.model_context_window_tokens is not None)
        else adapter_context_window_tokens
    )
    runtime_num_ctx = (
        existing.runtime_num_ctx_tokens
        if (existing is not None and existing.runtime_num_ctx_tokens is not None)
        else adapter_runtime_num_ctx_tokens
    )
    updated_meta = RetrievalChunkContextMetadata(
        source_id=chunk.source_id,
        document_id=chunk.document_id,
        chunk_id=chunk.chunk_id,
        chunk_index=chunk.chunk_index,
        total_chunks=chunk.total_chunks,
        configured_chunk_size_chars=cfg_size,
        configured_chunk_overlap_chars=cfg_overlap,
        actual_chunk_chars=(
            existing.actual_chunk_chars if existing is not None else len(chunk.text)
        ),
        char_start=existing.char_start if existing is not None else None,
        char_end=existing.char_end if existing is not None else None,
        measured_token_count=(
            existing.measured_token_count if existing is not None else None
        ),
        model_context_window_tokens=ctx_window,
        runtime_num_ctx_tokens=runtime_num_ctx,
        document_chunked=chunk.total_chunks > 1,
        retrieval_result_truncated=retrieval_result_truncated,
        ui_display_truncated=(
            existing.ui_display_truncated if existing is not None else None
        ),
    )
    return chunk.model_copy(update={"context_metadata": updated_meta})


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
        tenant_id: Optional[str] = None,
        require_tenant_scope: bool = True,
    ) -> None:
        cfg = settings_obj if settings_obj is not None else settings
        self._settings = cfg
        self._enabled_override = enabled
        self._tenant_id = validate_strict_tenant_id(tenant_id, allow_none=True)
        self._require_tenant_scope = bool(require_tenant_scope)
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

    @property
    def tenant_id(self) -> Optional[str]:
        return self._tenant_id

    def resolve_embedding_adapter(self) -> Optional[EmbeddingAdapterProtocol]:
        if self._explicit_adapter is not None:
            return self._explicit_adapter
        return build_embedding_adapter(self._settings, require_enabled=False)

    async def retrieve(
        self,
        request: RAGQueryRequest,
        *,
        tenant_id: Optional[str] = None,
        require_tenant_scope: Optional[bool] = None,
        allow_unscoped_global: bool = False,
    ) -> RAGRetrievalResult:
        """Execute one bounded RAG lookup returning attributed evidence chunks only."""
        start = time.perf_counter()
        top_k_max = int(getattr(self._settings, "KNOWLEDGE_RAG_TOP_K_MAX", 20))
        effective_top_k = min(request.top_k, top_k_max)
        requested_domains = (
            list(request.filters.effective_domains())
            if request.filters is not None
            else []
        )

        def _domain_diags(
            status_val: RAGRetrievalStatusEnum,
            diag_code: str,
            *,
            counts: Optional[Dict[str, int]] = None,
            message: Optional[str] = None,
        ) -> List[RAGPerDomainDiagnostic]:
            if not requested_domains:
                return []
            out: List[RAGPerDomainDiagnostic] = []
            for d_enum in requested_domains:
                cnt = int((counts or {}).get(d_enum.value, 0))
                if status_val == RAGRetrievalStatusEnum.SUCCESS and cnt == 0:
                    d_status = RAGRetrievalStatusEnum.EMPTY
                    d_code = "empty_retrieval"
                    d_msg = f"No matching chunks found for domain '{d_enum.value}'"
                elif status_val == RAGRetrievalStatusEnum.SUCCESS:
                    d_status = RAGRetrievalStatusEnum.SUCCESS
                    d_code = "ok"
                    d_msg = f"Returned {cnt} chunk(s) for domain '{d_enum.value}'"
                else:
                    d_status = status_val
                    d_code = diag_code
                    d_msg = message
                out.append(
                    RAGPerDomainDiagnostic(
                        domain=d_enum,
                        status=d_status,
                        result_count=cnt,
                        diagnostic_code=d_code,
                        message=d_msg,
                        truncated=False,
                        collection_name=self._collection_config.collection_name,
                        collection_version=self._collection_config.collection_version,
                    )
                )
            return out

        if not self.enabled:
            return RAGRetrievalResult(
                status=RAGRetrievalStatusEnum.DISABLED,
                diagnostic_code="rag_disabled",
                collection_name=self._collection_config.collection_name,
                query_length=len(request.query),
                top_k_requested=request.top_k,
                result_count=0,
                results=[],
                requested_domains=requested_domains,
                per_domain_diagnostics=_domain_diags(
                    RAGRetrievalStatusEnum.DISABLED,
                    "rag_disabled",
                    message="Knowledge RAG retrieval is disabled by configuration",
                ),
                error_message="Knowledge RAG retrieval is disabled by configuration",
                duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
            )

        if request.top_k > top_k_max:
            msg = f"top_k={request.top_k} exceeds configured limit {top_k_max}"
            return RAGRetrievalResult(
                status=RAGRetrievalStatusEnum.INVALID_QUERY,
                diagnostic_code="invalid_query",
                collection_name=self._collection_config.collection_name,
                query_length=len(request.query),
                top_k_requested=request.top_k,
                result_count=0,
                results=[],
                requested_domains=requested_domains,
                per_domain_diagnostics=_domain_diags(
                    RAGRetrievalStatusEnum.INVALID_QUERY,
                    "invalid_query",
                    message=msg,
                ),
                error_message=msg,
                duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
            )

        try:
            scoped_arg = validate_strict_tenant_id(tenant_id, allow_none=True)
        except KnowledgeValidationError as exc:
            msg = _scrub_secret_text(str(exc))[:256]
            return RAGRetrievalResult(
                status=RAGRetrievalStatusEnum.INVALID_QUERY,
                diagnostic_code="invalid_query",
                collection_name=self._collection_config.collection_name,
                query_length=len(request.query),
                top_k_requested=effective_top_k,
                result_count=0,
                results=[],
                requested_domains=requested_domains,
                per_domain_diagnostics=_domain_diags(
                    RAGRetrievalStatusEnum.INVALID_QUERY,
                    "invalid_query",
                    message=msg,
                ),
                error_message=msg,
                duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
            )

        if self._tenant_id is not None and scoped_arg is not None and self._tenant_id != scoped_arg:
            msg = "Conflicting tenant_id scope supplied to RAGRetrievalService.retrieve"
            return RAGRetrievalResult(
                status=RAGRetrievalStatusEnum.INVALID_QUERY,
                diagnostic_code="invalid_query",
                collection_name=self._collection_config.collection_name,
                query_length=len(request.query),
                top_k_requested=effective_top_k,
                result_count=0,
                results=[],
                requested_domains=requested_domains,
                per_domain_diagnostics=_domain_diags(
                    RAGRetrievalStatusEnum.INVALID_QUERY,
                    "invalid_query",
                    message=msg,
                ),
                error_message=msg,
                duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
            )

        effective_tenant = scoped_arg if scoped_arg is not None else self._tenant_id
        enforce_tenant_scope = (
            self._require_tenant_scope
            if require_tenant_scope is None
            else bool(require_tenant_scope)
        )
        if enforce_tenant_scope and not allow_unscoped_global and effective_tenant is None:
            msg = "Tenant isolation scope is required for strict RAG retrieval"
            return RAGRetrievalResult(
                status=RAGRetrievalStatusEnum.INVALID_QUERY,
                diagnostic_code="tenant_scope_required",
                collection_name=self._collection_config.collection_name,
                query_length=len(request.query),
                top_k_requested=effective_top_k,
                result_count=0,
                results=[],
                requested_domains=requested_domains,
                per_domain_diagnostics=_domain_diags(
                    RAGRetrievalStatusEnum.INVALID_QUERY,
                    "tenant_scope_required",
                    message=msg,
                ),
                error_message=msg,
                duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
            )
        if effective_tenant is None and (not enforce_tenant_scope or allow_unscoped_global):
            logger.warning(
                "Executing explicitly permitted unscoped global RAG retrieval "
                "(require_tenant_scope=%s, allow_unscoped_global=%s)",
                enforce_tenant_scope,
                allow_unscoped_global,
            )
        filter_tenant = request.filters.tenant_id if request.filters is not None else None
        if effective_tenant is not None and filter_tenant is not None and filter_tenant != effective_tenant:
            msg = "Filter tenant_id conflicts with enforced tenant isolation scope"
            return RAGRetrievalResult(
                status=RAGRetrievalStatusEnum.INVALID_QUERY,
                diagnostic_code="invalid_query",
                collection_name=self._collection_config.collection_name,
                query_length=len(request.query),
                top_k_requested=effective_top_k,
                result_count=0,
                results=[],
                requested_domains=requested_domains,
                per_domain_diagnostics=_domain_diags(
                    RAGRetrievalStatusEnum.INVALID_QUERY,
                    "invalid_query",
                    message=msg,
                ),
                error_message=msg,
                duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
            )

        effective_filters = request.filters
        if effective_tenant is not None:
            if effective_filters is None:
                effective_filters = RAGMetadataFilter(tenant_id=effective_tenant)
            elif effective_filters.tenant_id is None:
                effective_filters = effective_filters.model_copy(update={"tenant_id": effective_tenant})

        resolved_tenant = effective_tenant or (
            effective_filters.tenant_id if effective_filters is not None else None
        )

        try:
            adapter = self.resolve_embedding_adapter()
        except EmbeddingConfigurationError as exc:
            msg = _scrub_secret_text(str(exc))[:256]
            return RAGRetrievalResult(
                status=RAGRetrievalStatusEnum.UNCONFIGURED,
                diagnostic_code="embedding_configuration_error",
                collection_name=self._collection_config.collection_name,
                query_length=len(request.query),
                top_k_requested=effective_top_k,
                result_count=0,
                results=[],
                requested_domains=requested_domains,
                per_domain_diagnostics=_domain_diags(
                    RAGRetrievalStatusEnum.UNCONFIGURED,
                    "embedding_configuration_error",
                    message=msg,
                ),
                error_message=msg,
                duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
            )

        if adapter is None:
            msg = "Embedding adapter is not configured"
            return RAGRetrievalResult(
                status=RAGRetrievalStatusEnum.UNCONFIGURED,
                diagnostic_code="embedding_unconfigured",
                collection_name=self._collection_config.collection_name,
                query_length=len(request.query),
                top_k_requested=effective_top_k,
                result_count=0,
                results=[],
                requested_domains=requested_domains,
                per_domain_diagnostics=_domain_diags(
                    RAGRetrievalStatusEnum.UNCONFIGURED,
                    "embedding_unconfigured",
                    message=msg,
                ),
                error_message=msg,
                duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
            )

        if adapter.vector_size != self._collection_config.vector_size:
            msg = (
                f"Embedding dimension {adapter.vector_size} does not match "
                f"collection dimension {self._collection_config.vector_size}"
            )
            return RAGRetrievalResult(
                status=RAGRetrievalStatusEnum.ERROR,
                diagnostic_code="embedding_dimension_mismatch",
                collection_name=self._collection_config.collection_name,
                query_length=len(request.query),
                top_k_requested=effective_top_k,
                result_count=0,
                results=[],
                embedding_provider=adapter.provider_id,
                embedding_model=adapter.model_name,
                requested_domains=requested_domains,
                per_domain_diagnostics=_domain_diags(
                    RAGRetrievalStatusEnum.ERROR,
                    "embedding_dimension_mismatch",
                    message=msg,
                ),
                error_message=msg,
                duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
            )

        is_ollama = adapter.provider_id == "local_ollama"
        is_fixture_provider = getattr(adapter, "provider_id", "") in (
            "deterministic_fixture",
            "fixture",
        )
        use_domain_thresholds = (
            request.min_score is None
            and bool(getattr(self._settings, "KNOWLEDGE_DOMAIN_MIN_SCORES_ENABLED", True))
            and not is_fixture_provider
        )
        domain_min_scores: Dict[str, float] = {}
        if use_domain_thresholds:
            raw_map = getattr(
                self._settings,
                "KNOWLEDGE_DOMAIN_MIN_SCORES",
                DEFAULT_KNOWLEDGE_DOMAIN_MIN_SCORES,
            )
            if isinstance(raw_map, dict):
                domain_min_scores = {
                    str(k).strip().lower(): float(v)
                    for k, v in raw_map.items()
                    if isinstance(k, str)
                }
            if not domain_min_scores:
                domain_min_scores = dict(DEFAULT_KNOWLEDGE_DOMAIN_MIN_SCORES)
        fetch_top_k = (
            min(top_k_max, max(effective_top_k, effective_top_k * 2))
            if use_domain_thresholds
            else effective_top_k
        )
        try:
            embed_resp = await adapter.embed_texts(
                [request.query],
                timeout_seconds=request.timeout_seconds,
            )
            raw_chunks = await self._store.search_chunks(
                self._collection_config,
                embed_resp.vectors[0],
                top_k=fetch_top_k,
                min_score=request.min_score,
                filters=effective_filters,
                timeout_seconds=request.timeout_seconds,
            )
            deduped_chunks: List[RAGRetrievedChunk] = []
            seen_chunk_ids: set[str] = set()
            default_chunk_size = _safe_optional_int(
                getattr(self._settings, "KNOWLEDGE_CHUNK_SIZE_CHARS", None),
                min_value=100,
                max_value=4000,
            )
            default_chunk_overlap = _safe_optional_int(
                getattr(self._settings, "KNOWLEDGE_CHUNK_OVERLAP_CHARS", None),
                min_value=0,
                max_value=1000,
            )
            adapter_ctx_window = _safe_optional_int(
                getattr(embed_resp, "context_window_tokens", None)
                if getattr(embed_resp, "context_window_tokens", None) is not None
                else getattr(adapter, "context_window_tokens", None),
                min_value=1,
                max_value=1_000_000,
            )
            adapter_runtime_num_ctx = _safe_optional_int(
                getattr(embed_resp, "runtime_num_ctx_tokens", None)
                if getattr(embed_resp, "runtime_num_ctx_tokens", None) is not None
                else getattr(adapter, "runtime_num_ctx_tokens", None),
                min_value=1,
                max_value=1_000_000,
            )
            for chunk in raw_chunks:
                if resolved_tenant is not None and chunk.tenant_id != resolved_tenant:
                    raise KnowledgeValidationError(
                        "Retrieved chunk violated tenant isolation boundary"
                    )
                if chunk.chunk_id in seen_chunk_ids:
                    continue
                if use_domain_thresholds:
                    dom_cutoff = domain_min_scores.get(chunk.domain.value)
                    if dom_cutoff is not None and chunk.score < dom_cutoff:
                        continue
                seen_chunk_ids.add(chunk.chunk_id)
                deduped_chunks.append(
                    _attach_retrieval_chunk_context(
                        chunk,
                        default_chunk_size_chars=default_chunk_size,
                        default_chunk_overlap_chars=default_chunk_overlap,
                        adapter_context_window_tokens=adapter_ctx_window,
                        adapter_runtime_num_ctx_tokens=adapter_runtime_num_ctx,
                        retrieval_result_truncated=False,
                    )
                )
                if len(deduped_chunks) >= effective_top_k:
                    break

            domain_counts: Dict[str, int] = {}
            for chunk in deduped_chunks:
                d_val = chunk.domain.value
                domain_counts[d_val] = domain_counts.get(d_val, 0) + 1

            status_val = (
                RAGRetrievalStatusEnum.SUCCESS
                if deduped_chunks
                else RAGRetrievalStatusEnum.EMPTY
            )
            diag_code = "ok" if deduped_chunks else "empty_retrieval"
            return RAGRetrievalResult(
                status=status_val,
                diagnostic_code=diag_code,
                collection_name=self._collection_config.collection_name,
                query_length=len(request.query),
                top_k_requested=effective_top_k,
                result_count=len(deduped_chunks),
                results=deduped_chunks,
                embedding_provider=adapter.provider_id,
                embedding_model=adapter.model_name,
                requested_domains=requested_domains,
                domain_counts=domain_counts,
                per_domain_diagnostics=_domain_diags(
                    status_val,
                    diag_code,
                    counts=domain_counts,
                    message=(
                        "No matching chunks returned"
                        if status_val == RAGRetrievalStatusEnum.EMPTY
                        else None
                    ),
                ),
                duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
            )
        except EmbeddingTimeoutError as exc:
            code = "ollama_timeout" if is_ollama else "embedding_timeout"
            msg = _scrub_secret_text(str(exc))[:256] or "Embedding generation timed out"
            return RAGRetrievalResult(
                status=RAGRetrievalStatusEnum.TIMEOUT,
                diagnostic_code=code,
                collection_name=self._collection_config.collection_name,
                query_length=len(request.query),
                top_k_requested=effective_top_k,
                result_count=0,
                results=[],
                embedding_provider=adapter.provider_id,
                embedding_model=adapter.model_name,
                requested_domains=requested_domains,
                per_domain_diagnostics=_domain_diags(RAGRetrievalStatusEnum.TIMEOUT, code, message=msg),
                error_message=msg,
                duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
            )
        except KnowledgeStorageTimeoutError as exc:
            msg = _scrub_secret_text(str(exc))[:256] or "Qdrant retrieval timed out"
            return RAGRetrievalResult(
                status=RAGRetrievalStatusEnum.TIMEOUT,
                diagnostic_code="qdrant_timeout",
                collection_name=self._collection_config.collection_name,
                query_length=len(request.query),
                top_k_requested=effective_top_k,
                result_count=0,
                results=[],
                embedding_provider=adapter.provider_id,
                embedding_model=adapter.model_name,
                requested_domains=requested_domains,
                per_domain_diagnostics=_domain_diags(
                    RAGRetrievalStatusEnum.TIMEOUT, "qdrant_timeout", message=msg
                ),
                error_message=msg,
                duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
            )
        except EmbeddingModelUnavailableError as exc:
            msg = _scrub_secret_text(str(exc))[:256] or "Configured embedding model unavailable"
            return RAGRetrievalResult(
                status=RAGRetrievalStatusEnum.UNAVAILABLE,
                diagnostic_code="embedding_model_unavailable",
                collection_name=self._collection_config.collection_name,
                query_length=len(request.query),
                top_k_requested=effective_top_k,
                result_count=0,
                results=[],
                embedding_provider=adapter.provider_id,
                embedding_model=adapter.model_name,
                requested_domains=requested_domains,
                per_domain_diagnostics=_domain_diags(
                    RAGRetrievalStatusEnum.UNAVAILABLE, "embedding_model_unavailable", message=msg
                ),
                error_message=msg,
                duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
            )
        except EmbeddingUnavailableError as exc:
            code = "ollama_unavailable" if is_ollama else "embedding_unavailable"
            msg = _scrub_secret_text(str(exc))[:256] or "Embedding provider unavailable"
            return RAGRetrievalResult(
                status=RAGRetrievalStatusEnum.UNAVAILABLE,
                diagnostic_code=code,
                collection_name=self._collection_config.collection_name,
                query_length=len(request.query),
                top_k_requested=effective_top_k,
                result_count=0,
                results=[],
                embedding_provider=adapter.provider_id,
                embedding_model=adapter.model_name,
                requested_domains=requested_domains,
                per_domain_diagnostics=_domain_diags(
                    RAGRetrievalStatusEnum.UNAVAILABLE, code, message=msg
                ),
                error_message=msg,
                duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
            )
        except KnowledgeStorageUnavailableError as exc:
            msg = _scrub_secret_text(str(exc))[:256] or "Qdrant service unavailable"
            return RAGRetrievalResult(
                status=RAGRetrievalStatusEnum.UNAVAILABLE,
                diagnostic_code="qdrant_unavailable",
                collection_name=self._collection_config.collection_name,
                query_length=len(request.query),
                top_k_requested=effective_top_k,
                result_count=0,
                results=[],
                embedding_provider=adapter.provider_id,
                embedding_model=adapter.model_name,
                requested_domains=requested_domains,
                per_domain_diagnostics=_domain_diags(
                    RAGRetrievalStatusEnum.UNAVAILABLE, "qdrant_unavailable", message=msg
                ),
                error_message=msg,
                duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
            )
        except EmbeddingDimensionMismatchError as exc:
            msg = _scrub_secret_text(str(exc))[:256] or type(exc).__name__
            return RAGRetrievalResult(
                status=RAGRetrievalStatusEnum.ERROR,
                diagnostic_code="embedding_dimension_mismatch",
                collection_name=self._collection_config.collection_name,
                query_length=len(request.query),
                top_k_requested=effective_top_k,
                result_count=0,
                results=[],
                embedding_provider=adapter.provider_id,
                embedding_model=adapter.model_name,
                requested_domains=requested_domains,
                per_domain_diagnostics=_domain_diags(
                    RAGRetrievalStatusEnum.ERROR, "embedding_dimension_mismatch", message=msg
                ),
                error_message=msg,
                duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
            )
        except KnowledgeValidationError as exc:
            msg = _scrub_secret_text(str(exc))[:256] or type(exc).__name__
            return RAGRetrievalResult(
                status=RAGRetrievalStatusEnum.ERROR,
                diagnostic_code="malformed_stored_data",
                collection_name=self._collection_config.collection_name,
                query_length=len(request.query),
                top_k_requested=effective_top_k,
                result_count=0,
                results=[],
                embedding_provider=adapter.provider_id,
                embedding_model=adapter.model_name,
                requested_domains=requested_domains,
                per_domain_diagnostics=_domain_diags(
                    RAGRetrievalStatusEnum.ERROR, "malformed_stored_data", message=msg
                ),
                error_message=msg,
                duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
            )
        except Exception as exc:
            msg = f"Knowledge retrieval failed ({type(exc).__name__})"
            return RAGRetrievalResult(
                status=RAGRetrievalStatusEnum.ERROR,
                diagnostic_code="internal_server_error",
                collection_name=self._collection_config.collection_name,
                query_length=len(request.query),
                top_k_requested=effective_top_k,
                result_count=0,
                results=[],
                embedding_provider=adapter.provider_id,
                embedding_model=adapter.model_name,
                requested_domains=requested_domains,
                per_domain_diagnostics=_domain_diags(
                    RAGRetrievalStatusEnum.ERROR, "internal_server_error", message=msg
                ),
                error_message=msg,
                duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
            )
