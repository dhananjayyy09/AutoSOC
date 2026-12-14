"""
AutoSOC — Phase 3 Week 10 Days 65–66 Tests for DJ Deliverables.

Covers:
  1. Bounded Qdrant concurrency & operational timeout verification:
     - Concurrent live isolated Qdrant operations & tenant isolation + cleanup
     - Operational timeout vs connection timeout vs health-check timeout separation
     - Wrapped httpx/httpcore ReadTimeout classification without REST fallback retries
     - asyncio.CancelledError propagation without masking into health failure
     - Mixed successful & timed-out operations never reporting partial retrieval as success
  2. Approved numeric `observed_dimension` compatibility enrichment:
     - Exact match (`384d` / `768d`), known mismatch (`768d` on `384d`), empty/invalid
       vectors (`None`), timeout/unavailable (`None`), secret redaction, strict non-bool/finite
       int validation, and `actual_dimension` + `observed_dimension` compatibility.
  3. Retrieval chunk-context DTO (`RetrievalChunkContextMetadata`):
     - Non-conflation of document chunking, model context truncation, retrieval truncation,
       and UI display clipping
     - Honest `"verified"` vs `"partial"` vs `"unavailable"` status without estimating tokens
       from character counts or claiming truncation solely from character length
     - Provenance parity with `RAGRetrievedChunk`, forbidden-key rejection, and live Ollama
       `/api/show` + single-chunk `/api/embed` `prompt_eval_count` end-to-end check.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import json
import math
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, Optional
from unittest.mock import patch
import uuid

import httpx
import pytest
from qdrant_client.http.exceptions import ResponseHandlingException

import main as app_main
from app.core.config import Settings
from app.core.diagnostics import ErrorCategory, classify_exception
from app.knowledge import (
    DeterministicFixtureEmbeddingAdapter,
    EmbeddingCompatibilityDiagnosticsSummary,
    EmbeddingCompatibilityReport,
    EmbeddingCompatibilityStatusEnum,
    EmbeddingDimensionMismatchError,
    KnowledgeDiagnosticsStateEnum,
    KnowledgeDocumentInput,
    KnowledgeDocumentMetadata,
    KnowledgeDomainEnum,
    KnowledgeIngestionService,
    KnowledgeIngestStatusEnum,
    KnowledgeStorageTimeoutError,
    LocalOllamaEmbeddingAdapter,
    OllamaRuntimeStatusEnum,
    QdrantCollectionConfig,
    QdrantKnowledgeStore,
    RAGMetadataFilter,
    RAGQueryRequest,
    RAGRetrievalResult,
    RAGRetrievalService,
    RAGRetrievalStatusEnum,
    RAGRetrievedChunk,
    ReadOnlyKnowledgeService,
    RetrievalChunkContextMetadata,
    chunk_knowledge_document,
    inspect_embedding_compatibility,
    probe_ollama_model_context_window,
    probe_ollama_runtime,
    validate_embedding_vectors,
    verify_embedding_lifecycle,
)
from app.knowledge.contracts import compute_content_sha256
from app.knowledge.persistence import InMemoryKnowledgePersistenceRepository
import app.services.qdrant_client as qdrant_client_mod
from app.services.qdrant_client import QdrantService


def _patch_httpx_mock_transport(handler: Any) -> Any:
    transport = httpx.MockTransport(handler)
    real_async_client = httpx.AsyncClient

    def _factory(*args: Any, **kwargs: Any) -> httpx.AsyncClient:
        kwargs["transport"] = transport
        return real_async_client(*args, **kwargs)

    return patch("httpx.AsyncClient", side_effect=_factory)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _make_doc(
    *,
    title: str,
    content: str,
    tenant_id: str = "tenant-alpha",
    domain: KnowledgeDomainEnum = KnowledgeDomainEnum.MITRE_ATTACK,
    source_id: str = "curated_mitre",
    external_id: str = "T1059.001",
) -> KnowledgeDocumentInput:
    return KnowledgeDocumentInput(
        content=content,
        metadata=KnowledgeDocumentMetadata(
            source_id=source_id,
            external_id=external_id,
            title=title,
            domain=domain,
            tenant_id=tenant_id,
            collected_at=_now_iso(),
            is_expired=False,
            revoked=False,
            is_untrusted_data=False,
            mitre_techniques=["T1059.001"],
            mitre_tactics=["TA0002"],
        ),
    )


def test_day65_qdrant_bounded_concurrency_timeouts_cancel_and_mixed_outcomes() -> None:
    """
    Exercise controlled concurrent Qdrant paths covering:
      1. Normal concurrent retrieval + tenant isolation on live isolated Qdrant (if online)
      2. Operational timeout vs connect timeout vs health timeout without retries or REST fallback
      3. asyncio.CancelledError propagation without converting into degraded dependency failure
      4. Mixed successful and timed-out concurrent ops never marking timed-out results healthy
    """

    async def _run_controlled() -> None:
        secret_dsn = "https://user:TOP_SECRET_CRED@qdrant.internal:6333"
        cfg_col = QdrantCollectionConfig(collection_name="autosoc_d65_ctrl", vector_size=4)
        doc_a = _make_doc(title="PowerShell Defense", content="Analyze encoded powershell commands safely.", tenant_id="tenant-alpha")
        chunk_a = chunk_knowledge_document(doc_a, chunk_size=400, chunk_overlap=40)[0]
        vec_a = [0.5, 0.5, 0.5, 0.5]

        # 1. Connect timeout vs Health timeout vs Operation timeout separation + CancelledError
        captured_client_timeouts: List[float] = []
        connect_attempts = 0
        health_attempts = 0

        class _LifecycleFakeClient:
            def __init__(self, *, host: str, port: int, timeout: float) -> None:
                captured_client_timeouts.append(timeout)

            async def get_collections(self) -> Any:
                nonlocal connect_attempts
                connect_attempts += 1
                await asyncio.sleep(0.4)
                return SimpleNamespace(collections=[])

            async def close(self) -> None:
                return None

        cfg_timeouts = Settings(
            _env_file=None,
            QDRANT_HOST="localhost",
            QDRANT_PORT=6333,
            INFRA_CONNECT_TIMEOUT_SECONDS=0.08,
            INFRA_HEALTH_TIMEOUT_SECONDS=0.06,
            QDRANT_OPERATION_TIMEOUT_SECONDS=15.0,
            KNOWLEDGE_QDRANT_TIMEOUT_SECONDS=7.0,
        )
        with (
            patch.object(qdrant_client_mod, "settings", cfg_timeouts),
            patch.object(qdrant_client_mod, "AsyncQdrantClient", _LifecycleFakeClient),
        ):
            svc_conn_to = QdrantService()
            await svc_conn_to.connect()
            assert captured_client_timeouts == [15.0]
            assert connect_attempts == 1
            assert svc_conn_to.client is None
            assert svc_conn_to.diagnostics["last_error_category"] == ErrorCategory.DEPENDENCY_TIMEOUT.value

        class _HealthAndCancelClient:
            def __init__(self, *, host: str, port: int, timeout: float) -> None:
                self._phase = "connect"

            async def get_collections(self) -> Any:
                nonlocal health_attempts
                if self._phase == "connect":
                    self._phase = "ready"
                    return SimpleNamespace(collections=[])
                health_attempts += 1
                await asyncio.sleep(0.5)
                return SimpleNamespace(collections=[])

            async def close(self) -> None:
                return None

        with (
            patch.object(qdrant_client_mod, "settings", cfg_timeouts),
            patch.object(qdrant_client_mod, "AsyncQdrantClient", _HealthAndCancelClient),
        ):
            svc_health = QdrantService()
            await svc_health.connect()
            assert await svc_health.check_health() is False
            assert health_attempts == 1
            assert svc_health.diagnostics["last_error_category"] == ErrorCategory.DEPENDENCY_TIMEOUT.value

            # Cancelled health task propagates CancelledError and does not corrupt failure count
            prev_failures = svc_health.diagnostics["total_failures"]
            task_h = asyncio.create_task(svc_health.check_health())
            await asyncio.sleep(0.01)
            task_h.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task_h
            assert svc_health.diagnostics["total_failures"] == prev_failures
            await svc_health.close()

        # Cancelled connect task propagates cleanly and cleans up
        class _CancellableConnectClient:
            def __init__(self, *, host: str, port: int, timeout: float) -> None:
                pass

            async def get_collections(self) -> Any:
                await asyncio.sleep(2.0)
                return SimpleNamespace(collections=[])

            async def close(self) -> None:
                return None

        with (
            patch.object(qdrant_client_mod, "settings", cfg_timeouts),
            patch.object(qdrant_client_mod, "AsyncQdrantClient", _CancellableConnectClient),
        ):
            svc_cancel = QdrantService()
            t_conn = asyncio.create_task(svc_cancel.connect())
            await asyncio.sleep(0.01)
            t_conn.cancel()
            with pytest.raises(asyncio.CancelledError):
                await t_conn
            assert svc_cancel.client is None

        # 2. Mixed concurrent retrieval: fast domain succeeds, slow/wrapped timeout fails without retry or leak
        rest_fallback_calls = 0

        def _reject_rest_fallback(_req: httpx.Request) -> httpx.Response:
            nonlocal rest_fallback_calls
            rest_fallback_calls += 1
            return httpx.Response(500, json={})

        class _MixedConcurrentQdrantClient:
            def __init__(self) -> None:
                self.search_calls = 0
                self.get_collection_calls = 0
                self.upsert_calls = 0
                self._client = SimpleNamespace(rest_uri="http://127.0.0.1:6333")

            async def get_collections(self) -> Any:
                return SimpleNamespace(
                    collections=[
                        SimpleNamespace(name="autosoc_d65_fast"),
                        SimpleNamespace(name="autosoc_d65_slow"),
                    ]
                )

            async def get_collection(self, collection_name: str) -> Any:
                self.get_collection_calls += 1
                if collection_name == "autosoc_d65_slow":
                    raise ResponseHandlingException(
                        httpx.ReadTimeout(f"read timeout against {secret_dsn}")
                    )
                return SimpleNamespace(
                    result=SimpleNamespace(
                        points_count=1,
                        config=SimpleNamespace(
                            params=SimpleNamespace(vectors=SimpleNamespace(size=4, distance="Cosine"))
                        ),
                    )
                )

            async def search(self, *, query_filter: Any = None, **_kwargs: Any) -> Any:
                self.search_calls += 1
                raw_json = json.dumps(query_filter.model_dump() if query_filter else {})
                if "threat_playbook" in raw_json:
                    await asyncio.sleep(0.4)
                payload = chunk_a.to_qdrant_payload()
                return [SimpleNamespace(id=chunk_a.chunk_id, score=0.91, payload=payload)]

            async def upsert(self, **_kwargs: Any) -> Any:
                self.upsert_calls += 1
                if self.upsert_calls == 2:
                    raise ResponseHandlingException(httpx.ReadTimeout("batch 2 read timeout"))
                return SimpleNamespace(status="completed")

        mixed_client = _MixedConcurrentQdrantClient()
        store = QdrantKnowledgeStore(qdrant_svc=SimpleNamespace(client=mixed_client), timeout_seconds=0.1)
        adapter = DeterministicFixtureEmbeddingAdapter(vector_size=4)
        rag = RAGRetrievalService(
            store=store,
            embedding_adapter=adapter,
            collection_config=cfg_col,
            enabled=True,
            tenant_id="tenant-alpha",
        )

        with _patch_httpx_mock_transport(_reject_rest_fallback):
            res_ok, res_to = await asyncio.gather(
                rag.retrieve(
                    RAGQueryRequest(
                        query="powershell detection",
                        top_k=3,
                        filters=RAGMetadataFilter(domain=KnowledgeDomainEnum.MITRE_ATTACK),
                        timeout_seconds=0.5,
                    )
                ),
                rag.retrieve(
                    RAGQueryRequest(
                        query="containment playbook",
                        top_k=3,
                        filters=RAGMetadataFilter(domain=KnowledgeDomainEnum.THREAT_PLAYBOOK),
                        timeout_seconds=0.1,
                    )
                ),
            )
            assert res_ok.status == RAGRetrievalStatusEnum.SUCCESS
            assert res_ok.result_count == 1
            assert res_to.status == RAGRetrievalStatusEnum.TIMEOUT
            assert res_to.diagnostic_code == "qdrant_timeout"
            assert res_to.result_count == 0
            assert res_to.results == []
            assert mixed_client.search_calls == 2  # 1 per request, zero retries
            assert "TOP_SECRET_CRED" not in (res_to.error_message or "")

            # Expected collection overview mixing healthy + wrapped ReadTimeout MUST report TIMEOUT overall
            overview = await store.list_knowledge_collections(
                expected_configs=(
                    QdrantCollectionConfig(collection_name="autosoc_d65_fast", vector_size=4),
                    QdrantCollectionConfig(collection_name="autosoc_d65_slow", vector_size=4),
                ),
                enabled=True,
                timeout_seconds=0.2,
            )
            assert overview.state == KnowledgeDiagnosticsStateEnum.TIMEOUT
            assert overview.diagnostic_code == "qdrant_timeout"
            assert rest_fallback_calls == 0  # genuine timeout did NOT fall back to REST GET
            assert "TOP_SECRET_CRED" not in json.dumps(overview.model_dump())

            # Partial batch 2 upsert timeout MUST raise KnowledgeStorageTimeoutError (never return partial count)
            doc_b = _make_doc(title="Second Doc", content="Second doc content for batch timeout check.")
            chunk_b = chunk_knowledge_document(doc_b, chunk_size=400, chunk_overlap=40)[0]
            with pytest.raises(KnowledgeStorageTimeoutError):
                await store.upsert_chunks(cfg_col, [chunk_a, chunk_b], [vec_a, vec_a], max_batch_size=1)
            assert mixed_client.upsert_calls == 2

        # Concurrent search cancellation propagates cleanly
        async def _slow_cancel_search(**_kwargs: Any) -> Any:
            await asyncio.sleep(1.0)
            return []

        mixed_client.search = _slow_cancel_search  # type: ignore[method-assign]
        t_search = asyncio.create_task(
            rag.retrieve(RAGQueryRequest(query="cancel retrieval check", top_k=3))
        )
        await asyncio.sleep(0.01)
        t_search.cancel()
        with pytest.raises(asyncio.CancelledError):
            await t_search

    asyncio.run(_run_controlled())

    # 3. Live isolated Qdrant concurrent retrieval + tenant isolation + strict cleanup
    async def _run_live() -> None:
        qsvc = QdrantService()
        await qsvc.connect()
        if qsvc.client is None:
            pytest.skip("Live Qdrant unavailable at localhost:6333")

        temp_col = f"autosoc_d65_conc_{uuid.uuid4().hex[:10]}"
        col_cfg = QdrantCollectionConfig(collection_name=temp_col, vector_size=16)
        store = QdrantKnowledgeStore(qdrant_svc=qsvc, timeout_seconds=15.0)
        adapter = DeterministicFixtureEmbeddingAdapter(vector_size=16)
        rag_alpha = RAGRetrievalService(
            store=store,
            embedding_adapter=adapter,
            collection_config=col_cfg,
            enabled=True,
            tenant_id="tenant-alpha",
        )
        rag_beta = RAGRetrievalService(
            store=store,
            embedding_adapter=adapter,
            collection_config=col_cfg,
            enabled=True,
            tenant_id="tenant-beta",
        )
        before_names = {c.name for c in (await qsvc.client.get_collections()).collections}

        try:
            await store.ensure_collection(col_cfg)
            docs = [
                _make_doc(title="Alpha Sysmon Rule", content="Alpha tenant credential access process rule.", tenant_id="tenant-alpha", external_id="ALPHA-1"),
                _make_doc(title="Alpha Network Advisory", content="Alpha tenant DNS beaconing hunt guidance.", tenant_id="tenant-alpha", external_id="ALPHA-2", domain=KnowledgeDomainEnum.DETECTION_GUIDANCE),
                _make_doc(title="Beta Confidential Secret", content="Beta tenant isolated incident playbook.", tenant_id="tenant-beta", external_id="BETA-1"),
            ]
            chunks = [chunk_knowledge_document(d, chunk_size=400, chunk_overlap=40)[0] for d in docs]
            vecs = (await adapter.embed_texts([c.text for c in chunks])).vectors
            assert await store.upsert_chunks(col_cfg, chunks, vecs) == 3

            results = await asyncio.gather(
                rag_alpha.retrieve(RAGQueryRequest(query="credential access rule", top_k=5)),
                rag_alpha.retrieve(RAGQueryRequest(query="dns beaconing guidance", top_k=5)),
                rag_beta.retrieve(RAGQueryRequest(query="isolated incident playbook", top_k=5)),
                store.get_collection_status(col_cfg, enabled=True),
                store.scroll_document_metadata_by_filters(
                    col_cfg, filters=RAGMetadataFilter(tenant_id="tenant-alpha")
                ),
            )
            r_a1, r_a2, r_b1, diag, scroll_res = results
            assert r_a1.status == RAGRetrievalStatusEnum.SUCCESS
            assert all(c.tenant_id == "tenant-alpha" for c in r_a1.results)
            assert all(c.tenant_id == "tenant-alpha" for c in r_a2.results)
            assert r_b1.status == RAGRetrievalStatusEnum.SUCCESS
            assert all(c.tenant_id == "tenant-beta" for c in r_b1.results)
            assert diag.state == KnowledgeDiagnosticsStateEnum.HEALTHY
            assert diag.points_count == 3
            assert all(t == "tenant-alpha" for t in scroll_res.doc_tenants.values())
        finally:
            try:
                await qsvc.client.delete_collection(collection_name=temp_col)
            except Exception:
                pass
            after_names = {c.name for c in (await qsvc.client.get_collections()).collections}
            await qsvc.close()

        assert temp_col not in after_names
        assert before_names == after_names

    asyncio.run(_run_live())


def test_day65_66_observed_dimension_enrichment_validation_and_regression() -> None:
    """
    Verify approved Day 65-66 `observed_dimension` compatibility enrichment:
      - Exact match vs mismatch populates verified integer `observed_dimension`
      - Empty/corrupt/bool/NaN/Inf/out-of-range provider returns keep `observed_dimension=None`
      - Diagnostics summary keeps `actual_dimension` and `observed_dimension` aligned
      - Secrets/URLs scrubbed cleanly; live Ollama tested when available
    """
    # Legacy 1-arg constructor remains compatible
    legacy_err = EmbeddingDimensionMismatchError("expected 384, got 768")
    assert legacy_err.observed_dimension is None
    assert legacy_err.expected_dimension is None

    # Direct constructor rejects bool, negatives, non-int, NaN, Inf
    for bad_dim in (True, False, -1, 0, 1.5, float("nan"), float("inf"), 4097):
        with pytest.raises(ValueError):
            EmbeddingDimensionMismatchError("bad", observed_dimension=bad_dim)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            EmbeddingCompatibilityReport(
                status=EmbeddingCompatibilityStatusEnum.DIMENSION_MISMATCH,
                rag_enabled=True,
                provider_id="local_ollama",
                model_name="all-minilm",
                configured_dimension=384,
                observed_dimension=bad_dim,  # type: ignore[arg-type]
                message="bad",
            )
        with pytest.raises(ValueError):
            EmbeddingCompatibilityDiagnosticsSummary(
                status="dimension_mismatch",
                expected_dimension=384,
                observed_dimension=bad_dim,  # type: ignore[arg-type]
            )

    # Corrupt vectors in validate_embedding_vectors keep observed_dimension=None
    with pytest.raises(EmbeddingDimensionMismatchError) as exc_empty:
        validate_embedding_vectors([[]], expected_count=1, expected_dimension=384)
    assert exc_empty.value.observed_dimension is None

    with pytest.raises(EmbeddingDimensionMismatchError) as exc_bool:
        validate_embedding_vectors([[True] + [0.1] * 767], expected_count=1, expected_dimension=384)
    assert exc_bool.value.observed_dimension is None

    with pytest.raises(EmbeddingDimensionMismatchError) as exc_nan:
        validate_embedding_vectors([[float("nan")] + [0.1] * 767], expected_count=1, expected_dimension=384)
    assert exc_nan.value.observed_dimension is None

    with pytest.raises(EmbeddingDimensionMismatchError) as exc_huge:
        validate_embedding_vectors([[0.1] * 4097], expected_count=1, expected_dimension=384)
    assert exc_huge.value.observed_dimension is None

    # Verifiable wrong dimension sets observed_dimension strictly
    with pytest.raises(EmbeddingDimensionMismatchError) as exc_768:
        validate_embedding_vectors([[0.25] * 768], expected_count=1, expected_dimension=384)
    assert exc_768.value.observed_dimension == 768
    assert exc_768.value.expected_dimension == 384

    async def _run() -> None:
        cfg_384 = Settings(
            _env_file=None,
            KNOWLEDGE_RAG_ENABLED=True,
            KNOWLEDGE_EMBEDDING_PROVIDER="local_ollama",
            KNOWLEDGE_EMBEDDING_MODEL="all-minilm",
            KNOWLEDGE_EMBEDDING_DIMENSION=384,
            KNOWLEDGE_EMBEDDING_BASE_URL="http://127.0.0.1:11434",
            KNOWLEDGE_OLLAMA_API_MODE="embed",
        )

        # Mismatch 768 vs 384 propagates observed_dimension=768 cleanly
        with _patch_httpx_mock_transport(
            lambda req: (
                httpx.Response(200, json={"models": [{"name": "all-minilm:latest"}]})
                if req.url.path == "/api/tags"
                else httpx.Response(200, json={"embeddings": [[0.1] * 768]})
            )
        ):
            rep_mismatch = await verify_embedding_lifecycle(settings_obj=cfg_384, probe_inference=True)
        assert rep_mismatch.status == EmbeddingCompatibilityStatusEnum.DIMENSION_MISMATCH
        assert rep_mismatch.observed_dimension == 768
        assert rep_mismatch.configured_dimension == 384
        assert rep_mismatch.verified_via_live_probe is True

        # Empty embedding array -> DIMENSION_MISMATCH with observed_dimension=None
        with _patch_httpx_mock_transport(
            lambda req: (
                httpx.Response(200, json={"models": [{"name": "all-minilm:latest"}]})
                if req.url.path == "/api/tags"
                else httpx.Response(200, json={"embeddings": [[]]})
            )
        ):
            rep_no_dim = await verify_embedding_lifecycle(settings_obj=cfg_384, probe_inference=True)
        assert rep_no_dim.status == EmbeddingCompatibilityStatusEnum.DIMENSION_MISMATCH
        assert rep_no_dim.observed_dimension is None

        # Timeout preserves observed_dimension=None and scrubs embedded secrets
        cfg_secret_url = cfg_384.model_copy(
            update={"KNOWLEDGE_EMBEDDING_BASE_URL": "http://user:TOP_SECRET_TOK@127.0.0.1:11434"}
        )

        def _timeout_handler(_req: httpx.Request) -> httpx.Response:
            raise httpx.ReadTimeout("timeout calling http://user:TOP_SECRET_TOK@127.0.0.1:11434")

        with _patch_httpx_mock_transport(_timeout_handler):
            rep_to = await inspect_embedding_compatibility(settings_obj=cfg_secret_url, probe_live=True)
        assert rep_to.status == EmbeddingCompatibilityStatusEnum.TIMEOUT
        assert rep_to.observed_dimension is None
        assert "TOP_SECRET_TOK" not in rep_to.message

        # EmbeddingCompatibilityDiagnosticsSummary aligns actual_dimension & observed_dimension
        sum_both = EmbeddingCompatibilityDiagnosticsSummary(
            status="dimension_mismatch",
            expected_dimension=384,
            observed_dimension=768,
        )
        assert sum_both.actual_dimension == 768
        assert sum_both.observed_dimension == 768
        sum_legacy = EmbeddingCompatibilityDiagnosticsSummary(
            status="compatible",
            expected_dimension=384,
            actual_dimension=384,
        )
        assert sum_legacy.observed_dimension == 384

        # Live Ollama mismatch check when runtime & both models are installed
        runtime = await probe_ollama_runtime(settings_obj=cfg_384, timeout_seconds=5.0)
        if runtime.runtime_status == OllamaRuntimeStatusEnum.REACHABLE:
            if any(m.startswith("nomic-embed-text") for m in runtime.available_models):
                cfg_nomic_vs_384 = Settings(
                    _env_file=None,
                    KNOWLEDGE_RAG_ENABLED=True,
                    KNOWLEDGE_EMBEDDING_PROVIDER="local_ollama",
                    KNOWLEDGE_EMBEDDING_MODEL="nomic-embed-text",
                    KNOWLEDGE_EMBEDDING_DIMENSION=384,
                    KNOWLEDGE_EMBEDDING_BASE_URL="http://127.0.0.1:11434",
                    KNOWLEDGE_OLLAMA_API_MODE="embed",
                )
                rep_live_mismatch = await verify_embedding_lifecycle(
                    settings_obj=cfg_nomic_vs_384,
                    expected_collection_dimension=384,
                    probe_inference=True,
                    timeout_seconds=10.0,
                )
                assert rep_live_mismatch.status == EmbeddingCompatibilityStatusEnum.DIMENSION_MISMATCH
                assert rep_live_mismatch.observed_dimension == 768
                assert rep_live_mismatch.configured_dimension == 384
                assert rep_live_mismatch.verified_via_live_probe is True

    asyncio.run(_run())


def test_day65_66_chunk_context_dto_contract_and_live_ollama_metadata() -> None:
    """
    Validate RetrievalChunkContextMetadata:
      - Never estimates token counts from character length
      - Never claims model context truncation solely from character length
      - Distinguishes document_chunked, model_context_truncated, tail_outside_embedding_context,
        retrieval_result_truncated, and ui_display_truncated cleanly
      - Attaches verified Ollama /api/show + single-chunk /api/embed telemetry end-to-end
    """
    doc = _make_doc(
        title="Long Security Specification",
        content=("Section A guidance text. " * 25) + "\n\n" + ("Section B tail indicator. " * 25),
        tenant_id="tenant-alpha",
    )
    chunks = chunk_knowledge_document(doc, chunk_size=400, chunk_overlap=50)
    assert len(chunks) >= 2
    ch0 = chunks[0]
    assert ch0.metadata.configured_chunk_size_chars == 400
    assert ch0.metadata.configured_chunk_overlap_chars == 50

    # 1. Unavailable / fixture state: missing token & window MUST keep truncation flags None (never guess!)
    ctx_unavailable = RetrievalChunkContextMetadata(
        source_id=ch0.metadata.source_id,
        document_id=ch0.metadata.document_id,
        chunk_id=ch0.chunk_id,
        chunk_index=0,
        total_chunks=len(chunks),
        actual_chunk_chars=len(ch0.text),
    )
    assert ctx_unavailable.token_count_status == "unavailable"
    assert ctx_unavailable.context_window_status == "unavailable"
    assert ctx_unavailable.model_context_truncated is None
    assert ctx_unavailable.tail_outside_embedding_context is None
    assert ctx_unavailable.document_chunked is True
    assert ctx_unavailable.retrieval_result_truncated is False
    assert ctx_unavailable.ui_display_truncated is None
    assert ctx_unavailable.context_metadata_status == "unavailable"

    # Cannot fabricate model_context_truncated=True without verified token count + window
    with pytest.raises(ValueError):
        RetrievalChunkContextMetadata(
            source_id=ch0.metadata.source_id,
            document_id=ch0.metadata.document_id,
            chunk_id=ch0.chunk_id,
            chunk_index=0,
            total_chunks=len(chunks),
            actual_chunk_chars=len(ch0.text),
            model_context_truncated=True,
        )

    # 2. Verified within context window (`measured=128 <= window=512`)
    ctx_ok = RetrievalChunkContextMetadata(
        source_id=ch0.metadata.source_id,
        document_id=ch0.metadata.document_id,
        chunk_id=ch0.chunk_id,
        chunk_index=0,
        total_chunks=1,
        configured_chunk_size_chars=800,
        configured_chunk_overlap_chars=100,
        actual_chunk_chars=len(ch0.text),
        char_start=ch0.metadata.char_start,
        char_end=ch0.metadata.char_end,
        measured_token_count=128,
        model_context_window_tokens=512,
    )
    assert ctx_ok.token_count_status == "verified"
    assert ctx_ok.context_window_status == "verified"
    assert ctx_ok.model_context_truncated is False
    assert ctx_ok.tail_outside_embedding_context is False
    assert ctx_ok.document_chunked is False
    assert ctx_ok.context_metadata_status == "verified"

    # 3. Verified truncated context (`measured=640 > window=512`)
    ctx_trunc = RetrievalChunkContextMetadata(
        source_id=ch0.metadata.source_id,
        document_id=ch0.metadata.document_id,
        chunk_id=ch0.chunk_id,
        chunk_index=1,
        total_chunks=3,
        configured_chunk_size_chars=800,
        configured_chunk_overlap_chars=100,
        actual_chunk_chars=800,
        char_start=700,
        char_end=1500,
        measured_token_count=640,
        model_context_window_tokens=512,
        retrieval_result_truncated=False,
    )
    assert ctx_trunc.document_chunked is True
    assert ctx_trunc.model_context_truncated is True
    assert ctx_trunc.tail_outside_embedding_context is True
    assert ctx_trunc.retrieval_result_truncated is False
    assert ctx_trunc.ui_display_truncated is None
    assert ctx_trunc.context_metadata_status == "verified"

    # Provenance mismatch on parent RAGRetrievedChunk fails closed
    with pytest.raises(ValueError):
        RAGRetrievedChunk(
            chunk_id=ch0.chunk_id,
            document_id=ch0.metadata.document_id,
            score=0.9,
            text=ch0.text,
            source_id=ch0.metadata.source_id,
            title="Test",
            domain=KnowledgeDomainEnum.MITRE_ATTACK,
            tenant_id="tenant-alpha",
            chunk_index=0,
            total_chunks=len(chunks),
            collected_at=ch0.metadata.collected_at,
            context_metadata=ctx_ok.model_copy(update={"document_id": "different-doc-id"}),
        )

    # 4. Ingest -> Qdrant search -> RAGRetrievalService preserves honest verified vs unavailable metadata
    async def _run_pipeline() -> None:
        class _MemQdrantClient:
            def __init__(self) -> None:
                self._cols: Dict[str, int] = {}
                self._points: Dict[str, List[Any]] = {}

            async def get_collections(self) -> Any:
                return SimpleNamespace(
                    collections=[SimpleNamespace(name=n) for n in self._cols]
                )

            async def create_collection(self, collection_name: str, vectors_config: Any, **_kw: Any) -> None:
                self._cols[collection_name] = int(vectors_config.size)
                self._points[collection_name] = []

            async def get_collection(self, collection_name: str) -> Any:
                return SimpleNamespace(
                    result=SimpleNamespace(
                        points_count=len(self._points.get(collection_name, [])),
                        config=SimpleNamespace(
                            params=SimpleNamespace(
                                vectors=SimpleNamespace(size=self._cols[collection_name], distance="Cosine")
                            )
                        ),
                    )
                )

            async def scroll(self, collection_name: str, **_kw: Any) -> Any:
                return [], None

            async def upsert(self, collection_name: str, points: List[Any], **_kw: Any) -> Any:
                self._points.setdefault(collection_name, []).extend(points)
                return SimpleNamespace(status="completed")

            async def search(self, collection_name: str, **_kw: Any) -> Any:
                pts = self._points.get(collection_name, [])
                return [
                    SimpleNamespace(id=p.id, score=0.88, payload=p.payload)
                    for p in pts
                ]

        mem_q = _MemQdrantClient()
        store = QdrantKnowledgeStore(qdrant_svc=SimpleNamespace(client=mem_q))
        col_cfg = QdrantCollectionConfig(collection_name="autosoc_d65_ctx", vector_size=384)
        cfg = Settings(
            _env_file=None,
            KNOWLEDGE_RAG_ENABLED=True,
            KNOWLEDGE_EMBEDDING_PROVIDER="local_ollama",
            KNOWLEDGE_EMBEDDING_MODEL="all-minilm",
            KNOWLEDGE_EMBEDDING_DIMENSION=384,
            KNOWLEDGE_CHUNK_SIZE_CHARS=800,
            KNOWLEDGE_CHUNK_OVERLAP_CHARS=100,
        )
        single_doc = _make_doc(
            title="Short Single Chunk",
            content="Suspicious rundll32 invocation observed loading unsigned library.",
            tenant_id="tenant-alpha",
        )
        adapter_ollama = LocalOllamaEmbeddingAdapter(
            base_url="http://127.0.0.1:11434",
            model_name="all-minilm",
            vector_size=384,
            context_window_tokens=512,
        )

        def _mock_embed(req: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json={"embeddings": [[0.1] * 384], "prompt_eval_count": 14},
            )

        with _patch_httpx_mock_transport(_mock_embed):
            ing = KnowledgeIngestionService(
                store=store,
                embedding_adapter=adapter_ollama,
                collection_config=col_cfg,
                settings_obj=cfg,
                enabled=True,
            )
            ing_res = await ing.ingest_document(single_doc)
            assert ing_res.status == KnowledgeIngestStatusEnum.INGESTED

            rag = RAGRetrievalService(
                store=store,
                embedding_adapter=adapter_ollama,
                collection_config=col_cfg,
                settings_obj=cfg,
                enabled=True,
                tenant_id="tenant-alpha",
            )
            ret_res = await rag.retrieve(RAGQueryRequest(query="unsigned rundll32 execution", top_k=3))
            assert ret_res.status == RAGRetrievalStatusEnum.SUCCESS
            assert len(ret_res.results) == 1
            cm = ret_res.results[0].context_metadata
            assert cm is not None
            assert cm.measured_token_count == 14
            assert cm.token_count_status == "verified"
            assert cm.model_context_window_tokens == 512
            assert cm.context_window_status == "verified"
            assert cm.model_context_truncated is False
            assert cm.tail_outside_embedding_context is False
            assert cm.context_metadata_status == "verified"

        # Fixture adapter does NOT invent tokens -> unavailable token count + partial overall status
        col_fix = QdrantCollectionConfig(collection_name="autosoc_d65_fix", vector_size=16)
        fix_adapter = DeterministicFixtureEmbeddingAdapter(vector_size=16)
        ing_fix = KnowledgeIngestionService(
            store=store,
            embedding_adapter=fix_adapter,
            collection_config=col_fix,
            settings_obj=cfg,
            enabled=True,
        )
        await ing_fix.ingest_document(single_doc)
        rag_fix = RAGRetrievalService(
            store=store,
            embedding_adapter=fix_adapter,
            collection_config=col_fix,
            settings_obj=cfg,
            enabled=True,
            tenant_id="tenant-alpha",
        )
        ret_fix = await rag_fix.retrieve(RAGQueryRequest(query="unsigned rundll32 execution", top_k=3))
        assert ret_fix.status == RAGRetrievalStatusEnum.SUCCESS
        cm_fix = ret_fix.results[0].context_metadata
        assert cm_fix is not None
        assert cm_fix.measured_token_count is None
        assert cm_fix.token_count_status == "unavailable"
        assert cm_fix.model_context_window_tokens is None
        assert cm_fix.context_window_status == "unavailable"
        assert cm_fix.model_context_truncated is None
        assert cm_fix.tail_outside_embedding_context is None
        assert cm_fix.context_metadata_status == "partial"

        # 5. Live Ollama /api/show + single-chunk /api/embed prompt_eval_count verification
        rt = await probe_ollama_runtime(settings_obj=cfg, timeout_seconds=5.0)
        if rt.runtime_status == OllamaRuntimeStatusEnum.REACHABLE and rt.configured_model_available:
            ctx_len = await probe_ollama_model_context_window("http://127.0.0.1:11434", "all-minilm")
            assert ctx_len == 512
            live_adapter = LocalOllamaEmbeddingAdapter(
                base_url="http://127.0.0.1:11434",
                model_name="all-minilm",
                vector_size=384,
                context_window_tokens=ctx_len,
            )
            live_emb = await live_adapter.embed_texts(["Credential dumping detection via lsass.exe"])
            assert live_emb.context_window_tokens == 512
            assert live_emb.token_counts is not None and len(live_emb.token_counts) == 1
            assert isinstance(live_emb.token_counts[0], int) and live_emb.token_counts[0] >= 1

    asyncio.run(_run_pipeline())

    # Preserve mounted Phase 3 routes (44 OpenAPI paths) & 12 immutable migrations + approved SCH-71-01 014
    repo_root = Path(__file__).resolve().parents[2]
    sql_files = sorted((repo_root / "backend" / "app" / "db" / "migrations").glob("*.sql"))
    assert len([p for p in sql_files if p.name < "013_"]) == 12
    assert sql_files[-1].name == "014_add_sch71_01_native_tenant_id_columns.sql"
    assert len(app_main.app.openapi()["paths"]) == 44
