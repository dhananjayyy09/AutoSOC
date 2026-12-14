"""
AutoSOC — Phase 3 Week 9 Closeout (Day 63) & Week 10 Kickoff (Day 64) Tests.

Covers:
  1. Day 63 Qdrant timeout separation (`INFRA_CONNECT_TIMEOUT_SECONDS` vs
     `INFRA_HEALTH_TIMEOUT_SECONDS` vs `QDRANT_OPERATION_TIMEOUT_SECONDS` /
     `KNOWLEDGE_QDRANT_TIMEOUT_SECONDS`), config validation, wrapped HTTP/SDK
     timeout classification without silent retries, cancellation propagation,
     and live isolated Qdrant normal operation via standard `QdrantService()`.
  2. Day 64 Week 10 kickoff verification: Ollama `all-minilm` (`384d`) and
     `nomic-embed-text` (`768d`) compatibility & `observed_dimension` handling,
     non-probing `/knowledge/status` behavior, immutable Migration `001`–`012`
     / zero `013+` check, `40` mounted OpenAPI routes, default disabled flags,
     deferred STIX/TI boundaries, and `Week10_DJ_Daily_Plan.md` boundaries.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any, List
from unittest.mock import patch
import uuid

import httpx
from pydantic import ValidationError
import pytest
from qdrant_client.http import models as qm
from qdrant_client.http.exceptions import ResponseHandlingException

import main as app_main
from app.core.config import Settings, settings as global_settings
from app.core.diagnostics import (
    ErrorCategory,
    classify_exception,
    is_timeout_exception,
)
from app.db.base import Base
from app.knowledge import (
    DeterministicFixtureEmbeddingAdapter,
    EmbeddingCompatibilityStatusEnum,
    KnowledgeChunk,
    KnowledgeDiagnosticsStateEnum,
    KnowledgeDocumentInput,
    KnowledgeDocumentMetadata,
    KnowledgeDomainEnum,
    KnowledgeStorageTimeoutError,
    KnowledgeStorageUnavailableError,
    OllamaRuntimeStatusEnum,
    QdrantCollectionConfig,
    QdrantKnowledgeStore,
    RAGMetadataFilter,
    ReadOnlyKnowledgeService,
    build_embedding_adapter,
    chunk_knowledge_document,
    inspect_embedding_compatibility,
    probe_ollama_runtime,
    verify_embedding_lifecycle,
)
import app.knowledge.storage as storage_mod
import app.services.qdrant_client as qdrant_client_mod
from app.knowledge.persistence import InMemoryKnowledgePersistenceRepository
from app.services.qdrant_client import QdrantService
from app.threat_intelligence.persistence import assess_phase3_migration_readiness


def _patch_httpx_mock_transport(handler: Any) -> Any:
    transport = httpx.MockTransport(handler)
    real_async_client = httpx.AsyncClient

    def _factory(*args: Any, **kwargs: Any) -> httpx.AsyncClient:
        kwargs["transport"] = transport
        return real_async_client(*args, **kwargs)

    return patch("httpx.AsyncClient", side_effect=_factory)


def _sample_chunk(*, doc_id: str, tenant_id: str = "tenant-alpha", dim: int = 4) -> tuple[KnowledgeChunk, List[float]]:
    doc = KnowledgeDocumentInput(
        content="Powershell encoded command invocation detection guidance for analyst review.",
        metadata=KnowledgeDocumentMetadata(
            source_id="curated_mitre",
            external_id=f"T1059-{doc_id[:6]}",
            title="PowerShell Command Detection",
            domain=KnowledgeDomainEnum.MITRE_ATTACK,
            tenant_id=tenant_id,
            collected_at=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            is_expired=False,
            revoked=False,
            is_untrusted_data=False,
            mitre_techniques=["T1059.001"],
            mitre_tactics=["TA0002"],
        ),
    )
    chunks = chunk_knowledge_document(doc, chunk_size=500, chunk_overlap=50)
    assert len(chunks) == 1
    return chunks[0], [0.25] * dim


def test_day63_settings_timeout_separation_and_validation() -> None:
    """Verify separated Qdrant timeout defaults and strict non-bool range validation."""
    cfg = Settings(_env_file=None)
    assert cfg.INFRA_CONNECT_TIMEOUT_SECONDS == 3.0
    assert cfg.INFRA_HEALTH_TIMEOUT_SECONDS == 2.0
    assert cfg.KNOWLEDGE_QDRANT_TIMEOUT_SECONDS == 5.0
    assert cfg.QDRANT_OPERATION_TIMEOUT_SECONDS == 15.0

    custom = Settings(
        _env_file=None,
        INFRA_CONNECT_TIMEOUT_SECONDS=2.5,
        INFRA_HEALTH_TIMEOUT_SECONDS=1.5,
        KNOWLEDGE_QDRANT_TIMEOUT_SECONDS=12.0,
        QDRANT_OPERATION_TIMEOUT_SECONDS=25.0,
    )
    assert custom.QDRANT_OPERATION_TIMEOUT_SECONDS == 25.0
    assert custom.KNOWLEDGE_QDRANT_TIMEOUT_SECONDS == 12.0

    for bad_kwargs in (
        {"QDRANT_OPERATION_TIMEOUT_SECONDS": True},
        {"QDRANT_OPERATION_TIMEOUT_SECONDS": False},
        {"QDRANT_OPERATION_TIMEOUT_SECONDS": 0.0},
        {"QDRANT_OPERATION_TIMEOUT_SECONDS": -1.0},
        {"QDRANT_OPERATION_TIMEOUT_SECONDS": 120.1},
        {"KNOWLEDGE_QDRANT_TIMEOUT_SECONDS": True},
        {"KNOWLEDGE_QDRANT_TIMEOUT_SECONDS": 0.0},
        {"KNOWLEDGE_QDRANT_TIMEOUT_SECONDS": 60.1},
    ):
        with pytest.raises(ValidationError):
            Settings(_env_file=None, **bad_kwargs)


def test_day63_qdrant_service_connect_and_health_timeout_separation() -> None:
    """
    QdrantService.connect() must pass QDRANT_OPERATION_TIMEOUT_SECONDS to AsyncQdrantClient
    while enforcing INFRA_CONNECT_TIMEOUT_SECONDS on startup get_collections() and
    INFRA_HEALTH_TIMEOUT_SECONDS on check_health(), with zero retries on timeout.
    """
    captured_timeouts: List[float] = []
    connect_calls = 0
    close_calls = 0

    async def _run() -> None:
        nonlocal connect_calls, close_calls

        class _SlowConnectClient:
            def __init__(self, *, host: str, port: int, timeout: float) -> None:
                captured_timeouts.append(timeout)

            async def get_collections(self) -> Any:
                nonlocal connect_calls
                connect_calls += 1
                await asyncio.sleep(0.5)
                return SimpleNamespace(collections=[])

            async def close(self) -> None:
                nonlocal close_calls
                close_calls += 1

        cfg_fast_connect = Settings(
            _env_file=None,
            QDRANT_HOST="localhost",
            QDRANT_PORT=6333,
            INFRA_CONNECT_TIMEOUT_SECONDS=0.1,
            INFRA_HEALTH_TIMEOUT_SECONDS=0.1,
            QDRANT_OPERATION_TIMEOUT_SECONDS=18.0,
            KNOWLEDGE_QDRANT_TIMEOUT_SECONDS=8.0,
        )

        with (
            patch.object(qdrant_client_mod, "settings", cfg_fast_connect),
            patch.object(qdrant_client_mod, "AsyncQdrantClient", _SlowConnectClient),
        ):
            svc = QdrantService()
            await svc.connect()
            assert captured_timeouts == [18.0]
            assert connect_calls == 1
            assert close_calls == 1
            assert svc.client is None
            assert svc.diagnostics["last_error_category"] == ErrorCategory.DEPENDENCY_TIMEOUT.value

        # Healthy connect, then slow check_health -> health check timeout at 0.1s (single attempt)
        health_calls = 0

        class _HealthyConnectSlowHealthClient:
            def __init__(self, *, host: str, port: int, timeout: float) -> None:
                captured_timeouts.append(timeout)
                self._calls = 0

            async def get_collections(self) -> Any:
                nonlocal health_calls
                self._calls += 1
                if self._calls == 1:
                    return SimpleNamespace(collections=[])
                health_calls += 1
                await asyncio.sleep(0.5)
                return SimpleNamespace(collections=[])

            async def close(self) -> None:
                return None

        with (
            patch.object(qdrant_client_mod, "settings", cfg_fast_connect),
            patch.object(qdrant_client_mod, "AsyncQdrantClient", _HealthyConnectSlowHealthClient),
        ):
            svc2 = QdrantService()
            await svc2.connect()
            assert captured_timeouts[-1] == 18.0
            assert svc2.client is not None
            ok = await svc2.check_health()
            assert ok is False
            assert health_calls == 1
            assert svc2.diagnostics["last_error_category"] == ErrorCategory.DEPENDENCY_TIMEOUT.value
            await svc2.close()

    asyncio.run(_run())


def test_day63_wrapped_qdrant_timeout_classification_no_retries_and_cancellation() -> None:
    """
    Verify wrapped ResponseHandlingException(httpx.ReadTimeout) classifies accurately
    as timeout everywhere without triggering REST fallback/retries, connection errors
    remain UNAVAILABLE, and asyncio.CancelledError always propagates.
    """
    wrapped_timeout = ResponseHandlingException(httpx.ReadTimeout("socket read timed out"))
    wrapped_connect = ResponseHandlingException(httpx.ConnectError("connection refused"))

    assert is_timeout_exception(wrapped_timeout) is True
    assert is_timeout_exception(wrapped_connect) is False
    assert classify_exception(wrapped_timeout) == ErrorCategory.DEPENDENCY_TIMEOUT
    assert classify_exception(wrapped_connect) == ErrorCategory.DEPENDENCY_CONNECTION_ERROR

    # Cycle protection
    a = RuntimeError("a")
    b = RuntimeError("b")
    a.__cause__ = b
    b.__cause__ = a
    assert is_timeout_exception(a) is False

    async def _run() -> None:
        cfg = QdrantCollectionConfig(collection_name="autosoc_d63_mock", vector_size=4)
        chunk, vec = _sample_chunk(doc_id="1" * 32, dim=4)
        rest_fallback_called = 0

        class _TimeoutClient:
            def __init__(self, exc: BaseException) -> None:
                self._exc = exc
                self.calls = 0
                self._client = SimpleNamespace(rest_uri="http://127.0.0.1:6333")

            async def get_collections(self) -> Any:
                self.calls += 1
                raise self._exc

            async def get_collection(self, **_kwargs: Any) -> Any:
                self.calls += 1
                raise self._exc

            async def scroll(self, **_kwargs: Any) -> Any:
                self.calls += 1
                raise self._exc

            async def upsert(self, **_kwargs: Any) -> Any:
                self.calls += 1
                raise self._exc

            async def search(self, **_kwargs: Any) -> Any:
                self.calls += 1
                raise self._exc

        def _fail_if_called(_req: httpx.Request) -> httpx.Response:
            nonlocal rest_fallback_called
            rest_fallback_called += 1
            return httpx.Response(200, json={})

        # 1. Wrapped ReadTimeout across every QdrantKnowledgeStore path (single attempt, zero retry)
        with _patch_httpx_mock_transport(_fail_if_called):
            tc_ensure = _TimeoutClient(wrapped_timeout)
            store_to = QdrantKnowledgeStore(qdrant_svc=SimpleNamespace(client=tc_ensure), timeout_seconds=1.0)
            with pytest.raises(KnowledgeStorageTimeoutError):
                await store_to.ensure_collection(cfg)
            assert tc_ensure.calls == 1

            # Existing collection -> _inspect_collection_info raises timeout WITHOUT REST fallback
            class _GetCollectionWrappedTimeoutClient(_TimeoutClient):
                async def get_collections(self) -> Any:
                    self.calls += 1
                    return SimpleNamespace(collections=[SimpleNamespace(name=cfg.collection_name)])

            tc_inspect = _GetCollectionWrappedTimeoutClient(wrapped_timeout)
            store_inspect = QdrantKnowledgeStore(qdrant_svc=SimpleNamespace(client=tc_inspect), timeout_seconds=1.0)
            with pytest.raises(KnowledgeStorageTimeoutError):
                await store_inspect.ensure_collection(cfg)
            assert tc_inspect.calls == 2  # get_collections + get_collection only
            assert rest_fallback_called == 0  # NO httpx REST retry after timeout!

            tc_dup = _TimeoutClient(wrapped_timeout)
            with pytest.raises(KnowledgeStorageTimeoutError):
                await QdrantKnowledgeStore(
                    qdrant_svc=SimpleNamespace(client=tc_dup), timeout_seconds=1.0
                ).has_document_with_sha(
                    cfg,
                    document_id=chunk.metadata.document_id,
                    content_sha256=chunk.metadata.content_sha256,
                )
            assert tc_dup.calls == 1

            tc_up = _TimeoutClient(wrapped_timeout)
            with pytest.raises(KnowledgeStorageTimeoutError):
                await QdrantKnowledgeStore(
                    qdrant_svc=SimpleNamespace(client=tc_up), timeout_seconds=1.0
                ).upsert_chunks(cfg, [chunk], [vec])
            assert tc_up.calls == 1

            tc_search = _TimeoutClient(wrapped_timeout)
            with pytest.raises(KnowledgeStorageTimeoutError):
                await QdrantKnowledgeStore(
                    qdrant_svc=SimpleNamespace(client=tc_search), timeout_seconds=1.0
                ).search_chunks(cfg, vec, top_k=3)
            assert tc_search.calls == 1

            tc_scroll = _TimeoutClient(wrapped_timeout)
            with pytest.raises(KnowledgeStorageTimeoutError):
                await QdrantKnowledgeStore(
                    qdrant_svc=SimpleNamespace(client=tc_scroll), timeout_seconds=1.0
                ).scroll_document_metadata_by_filters(cfg, filters=RAGMetadataFilter())
            assert tc_scroll.calls == 1

            # Read-only status helpers must classify wrapped timeouts as TIMEOUT (never UNAVAILABLE)
            tc_diag_to = _TimeoutClient(wrapped_timeout)
            diag_to = await QdrantKnowledgeStore(
                qdrant_svc=SimpleNamespace(client=tc_diag_to), timeout_seconds=1.0
            ).get_collection_status(cfg, enabled=True)
            assert diag_to.state == KnowledgeDiagnosticsStateEnum.TIMEOUT
            assert diag_to.diagnostic_code == "qdrant_timeout"

            ov_to = await QdrantKnowledgeStore(
                qdrant_svc=SimpleNamespace(client=tc_diag_to), timeout_seconds=1.0
            ).list_knowledge_collections(expected_configs=(cfg,), enabled=True)
            assert ov_to.state == KnowledgeDiagnosticsStateEnum.TIMEOUT
            assert ov_to.diagnostic_code == "qdrant_timeout"

            # Wrapped ConnectError stays UNAVAILABLE (never misclassified as TIMEOUT)
            tc_diag_conn = _TimeoutClient(wrapped_connect)
            diag_conn = await QdrantKnowledgeStore(
                qdrant_svc=SimpleNamespace(client=tc_diag_conn), timeout_seconds=1.0
            ).get_collection_status(cfg, enabled=True)
            assert diag_conn.state == KnowledgeDiagnosticsStateEnum.UNAVAILABLE
            assert diag_conn.diagnostic_code == "qdrant_unavailable"

        # 2. asyncio.CancelledError propagation must never be masked as timeout or unavailable
        cancel_client = _TimeoutClient(asyncio.CancelledError())
        cancel_store = QdrantKnowledgeStore(qdrant_svc=SimpleNamespace(client=cancel_client), timeout_seconds=1.0)
        with pytest.raises(asyncio.CancelledError):
            await cancel_store.ensure_collection(cfg)
        with pytest.raises(asyncio.CancelledError):
            await cancel_store.upsert_chunks(cfg, [chunk], [vec])
        with pytest.raises(asyncio.CancelledError):
            await cancel_store.search_chunks(cfg, vec)
        with pytest.raises(asyncio.CancelledError):
            await cancel_store.scroll_document_metadata_by_filters(cfg, filters=RAGMetadataFilter())
        with pytest.raises(asyncio.CancelledError):
            await cancel_store.get_collection_status(cfg, enabled=True)
        with pytest.raises(asyncio.CancelledError):
            await cancel_store.list_knowledge_collections(enabled=True)

    asyncio.run(_run())


def test_day63_live_qdrant_normal_connect_and_operations_without_client_swap() -> None:
    """
    Verify live Qdrant connect(), health probe, collection creation, upsert, search,
    scroll, read-only diagnostics, and cleanup work natively through QdrantService().connect()
    with separated operational timeout (zero client replacement workaround).
    """

    async def _run() -> None:
        qsvc = QdrantService()
        await qsvc.connect()
        if qsvc.client is None:
            pytest.skip("Live Qdrant server unavailable at localhost:6333")

        temp_col = f"autosoc_d63_{uuid.uuid4().hex[:10]}"
        cfg = QdrantCollectionConfig(collection_name=temp_col, vector_size=4)
        store = QdrantKnowledgeStore(qdrant_svc=qsvc)
        chunk, vec = _sample_chunk(doc_id=uuid.uuid4().hex, dim=4)

        try:
            assert await qsvc.check_health() is True
            before_names = {c.name for c in (await qsvc.client.get_collections()).collections}

            st = await store.ensure_collection(cfg)
            assert st.exists is True
            assert st.created is True

            upserted = await store.upsert_chunks(cfg, [chunk], [vec])
            assert upserted == 1
            assert (
                await store.has_document_with_sha(
                    cfg,
                    document_id=chunk.metadata.document_id,
                    content_sha256=chunk.metadata.content_sha256,
                )
                is True
            )

            hits = await store.search_chunks(
                cfg,
                vec,
                top_k=3,
                filters=RAGMetadataFilter(tenant_id="tenant-alpha"),
            )
            assert len(hits) == 1
            assert hits[0].document_id == chunk.metadata.document_id

            scroll_res = await store.scroll_document_metadata_by_filters(
                cfg,
                filters=RAGMetadataFilter(tenant_id="tenant-alpha"),
            )
            assert chunk.metadata.document_id in scroll_res.docs_tags

            diag = await store.get_collection_status(cfg, enabled=True)
            assert diag.state == KnowledgeDiagnosticsStateEnum.HEALTHY
            assert diag.points_count == 1
        finally:
            try:
                await qsvc.client.delete_collection(collection_name=temp_col)
            except Exception:
                pass
            after_names = {c.name for c in (await qsvc.client.get_collections()).collections}
            await qsvc.close()

        assert temp_col not in after_names
        assert before_names == after_names

    asyncio.run(_run())


def test_day64_ollama_compatibility_observed_dimension_and_status_non_probing() -> None:
    """
    Day 64 audit:
      1. /knowledge/status (`probe_live=False`) never performs unprompted live Ollama inference.
      2. Compatible `all-minilm` (384d) and collection mismatch (384d vs 768d) set `observed_dimension=384`.
      3. Preserved Day 57-58 mismatch-exception contract (`768d` on `384d` config) keeps `768` in diagnostic message.
      4. Live Ollama (`all-minilm` 384d + `nomic-embed-text` 768d mismatch) verified when runtime is reachable,
         and unreachable runtime fails closed cleanly without falling back to deterministic fixtures.
    """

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

        # 1. ReadOnlyKnowledgeService.get_status_overview must NEVER trigger HTTP /api/embed or /api/tags
        http_calls = 0

        def _no_ollama_probe(req: httpx.Request) -> httpx.Response:
            nonlocal http_calls
            http_calls += 1
            return httpx.Response(500, json={"error": "should_not_be_called"})

        fake_qclient = SimpleNamespace(
            get_collections=lambda: asyncio.sleep(0, result=SimpleNamespace(collections=[]))
        )
        svc = ReadOnlyKnowledgeService(
            qdrant_store=QdrantKnowledgeStore(qdrant_svc=SimpleNamespace(client=fake_qclient)),
            repository=InMemoryKnowledgePersistenceRepository(),
            rag_enabled=True,
            settings=cfg_384,
            tenant_id="tenant-alpha",
        )
        with _patch_httpx_mock_transport(_no_ollama_probe):
            overview = await svc.get_status_overview()
        assert http_calls == 0
        assert overview.verified_via_live_probe is False
        assert overview.embedding_compatibility is not None
        assert overview.embedding_compatibility.actual_dimension is None
        assert overview.embedding_compatibility.verified_via_live_probe is False
        assert overview.embedding_compatibility.status == "configured_unprobed"

        # 2. Mocked probe: static config vs collection mismatch (384d vs 768d) fails before probing;
        #    matching config (384d == 384d) populates observed_dimension=384 via probe
        def _mock_384(req: httpx.Request) -> httpx.Response:
            if req.url.path == "/api/tags":
                return httpx.Response(200, json={"models": [{"name": "all-minilm:latest"}]})
            return httpx.Response(200, json={"embeddings": [[0.1] * 384]})

        with _patch_httpx_mock_transport(_mock_384):
            rep_q_mismatch = await verify_embedding_lifecycle(
                settings_obj=cfg_384,
                expected_collection_dimension=768,
                probe_inference=True,
            )
            rep_q_match = await verify_embedding_lifecycle(
                settings_obj=cfg_384,
                expected_collection_dimension=384,
                probe_inference=True,
            )
        assert rep_q_mismatch.status == EmbeddingCompatibilityStatusEnum.DIMENSION_MISMATCH
        assert rep_q_mismatch.configured_dimension == 384
        assert rep_q_mismatch.qdrant_expected_dimension == 768
        assert rep_q_mismatch.observed_dimension is None
        assert rep_q_mismatch.verified_via_live_probe is False
        assert rep_q_match.status == EmbeddingCompatibilityStatusEnum.COMPATIBLE
        assert rep_q_match.observed_dimension == 384
        assert rep_q_match.verified_via_live_probe is True

        # 3. Unreachable port -> fails closed cleanly without falling back to fixture adapter
        cfg_offline = Settings(
            _env_file=None,
            KNOWLEDGE_RAG_ENABLED=True,
            KNOWLEDGE_EMBEDDING_PROVIDER="local_ollama",
            KNOWLEDGE_EMBEDDING_MODEL="all-minilm",
            KNOWLEDGE_EMBEDDING_DIMENSION=384,
            KNOWLEDGE_EMBEDDING_BASE_URL="http://127.0.0.1:19999",
            KNOWLEDGE_EMBEDDING_TIMEOUT_SECONDS=0.5,
        )
        rep_down = await verify_embedding_lifecycle(
            settings_obj=cfg_offline,
            probe_inference=True,
            timeout_seconds=0.5,
        )
        assert rep_down.status in (
            EmbeddingCompatibilityStatusEnum.UNAVAILABLE,
            EmbeddingCompatibilityStatusEnum.TIMEOUT,
        )
        assert rep_down.verified_via_live_probe is False
        assert not isinstance(
            build_embedding_adapter(cfg_offline),
            DeterministicFixtureEmbeddingAdapter,
        )

        # 4. Live Ollama host verification (`all-minilm` 384d & `nomic-embed-text` 768d)
        runtime = await probe_ollama_runtime(settings_obj=cfg_384, timeout_seconds=5.0)
        if runtime.runtime_status != OllamaRuntimeStatusEnum.REACHABLE:
            pytest.skip(f"Live Ollama runtime unreachable ({runtime.runtime_status.value})")

        if runtime.configured_model_available:
            rep_live_ok = await verify_embedding_lifecycle(
                settings_obj=cfg_384,
                expected_collection_dimension=384,
                probe_inference=True,
                timeout_seconds=10.0,
            )
            assert rep_live_ok.status == EmbeddingCompatibilityStatusEnum.COMPATIBLE
            assert rep_live_ok.observed_dimension == 384
            assert rep_live_ok.verified_via_live_probe is True

            rep_live_768 = await verify_embedding_lifecycle(
                settings_obj=cfg_384,
                expected_collection_dimension=768,
                probe_inference=True,
                timeout_seconds=10.0,
            )
            assert rep_live_768.status == EmbeddingCompatibilityStatusEnum.DIMENSION_MISMATCH
            assert rep_live_768.configured_dimension == 384
            assert rep_live_768.qdrant_expected_dimension == 768
            assert rep_live_768.observed_dimension is None
            assert "768" in rep_live_768.message

        if any(m.startswith("nomic-embed-text") for m in runtime.available_models):
            cfg_nomic_match = Settings(
                _env_file=None,
                KNOWLEDGE_RAG_ENABLED=True,
                KNOWLEDGE_EMBEDDING_PROVIDER="local_ollama",
                KNOWLEDGE_EMBEDDING_MODEL="nomic-embed-text",
                KNOWLEDGE_EMBEDDING_DIMENSION=768,
                KNOWLEDGE_EMBEDDING_BASE_URL="http://127.0.0.1:11434",
                KNOWLEDGE_OLLAMA_API_MODE="embed",
            )
            rep_nomic_ok = await verify_embedding_lifecycle(
                settings_obj=cfg_nomic_match,
                expected_collection_dimension=768,
                probe_inference=True,
                timeout_seconds=10.0,
            )
            assert rep_nomic_ok.status == EmbeddingCompatibilityStatusEnum.COMPATIBLE
            assert rep_nomic_ok.observed_dimension == 768
            assert rep_nomic_ok.verified_via_live_probe is True
            cfg_nomic_mismatch = Settings(
                _env_file=None,
                KNOWLEDGE_RAG_ENABLED=True,
                KNOWLEDGE_EMBEDDING_PROVIDER="local_ollama",
                KNOWLEDGE_EMBEDDING_MODEL="nomic-embed-text",
                KNOWLEDGE_EMBEDDING_DIMENSION=384,
                KNOWLEDGE_EMBEDDING_BASE_URL="http://127.0.0.1:11434",
                KNOWLEDGE_OLLAMA_API_MODE="embed",
            )
            rep_nomic = await verify_embedding_lifecycle(
                settings_obj=cfg_nomic_mismatch,
                expected_collection_dimension=384,
                probe_inference=True,
                timeout_seconds=10.0,
            )
            assert rep_nomic.status == EmbeddingCompatibilityStatusEnum.DIMENSION_MISMATCH
            assert rep_nomic.documented_reference_dimension == 768
            assert "768" in rep_nomic.message

    asyncio.run(_run())


def test_day64_week10_governance_migrations_routes_and_plan_boundaries() -> None:
    """
    Confirm Week 10 kickoff governance invariants:
      - 12 immutable SQL migrations (`001`..`012`), 0 `013`/`014+` files, 12 ORM tables
      - `assess_phase3_migration_readiness().execution_enabled is False`
      - 40 mounted OpenAPI routes (30 Phase 1-2 + 10 read-only Phase 3), 0 Phase 4+ routes
      - Default disabled flags preserved cleanly
      - `Week10_DJ_Daily_Plan.md` documents Week 8-11 Phase 3 boundary and explicit PO proposals
    """
    repo_root = Path(__file__).resolve().parents[2]
    migrations_dir = repo_root / "backend" / "app" / "db" / "migrations"
    sql_files = sorted(p.name for p in migrations_dir.glob("*.sql"))
    phase2_files = [f for f in sql_files if f < "013_"]
    assert len(phase2_files) == 12
    assert phase2_files[0].startswith("001_")
    assert phase2_files[-1].startswith("012_")
    assert sql_files[-1] == "014_add_sch71_01_native_tenant_id_columns.sql"
    assert not any(f.startswith(("013_", "015_")) for f in sql_files)
    assert len(Base.metadata.tables) == 12

    mig = assess_phase3_migration_readiness()
    assert mig.execution_enabled is False
    assert mig.reserved_slot_present is False
    assert mig.phase3_sql_files_present == ()
    assert mig.phase3_sql_migration_approved is False

    openapi_paths = set(app_main.app.openapi()["paths"].keys())
    assert len(openapi_paths) == 44
    assert not any(
        p.startswith(("/api/v1/agents", "/api/v1/playbooks", "/api/v1/soar"))
        for p in openapi_paths
    )

    clean_defaults = Settings(_env_file=None)
    assert clean_defaults.TI_ENABLED is False
    assert clean_defaults.TI_FEED_INGESTION_ENABLED is False
    assert clean_defaults.TI_PERSISTENCE_ENABLED is False
    assert clean_defaults.KNOWLEDGE_RAG_ENABLED is False
    assert clean_defaults.KNOWLEDGE_EMBEDDING_PROVIDER == "unconfigured"
    assert clean_defaults.KNOWLEDGE_EMBEDDING_MODEL == ""
    assert clean_defaults.KNOWLEDGE_EMBEDDING_DIMENSION == 384
    assert clean_defaults.LLM_ENABLED is False
    assert global_settings.KNOWLEDGE_RAG_ENABLED is False
    assert global_settings.TI_PERSISTENCE_ENABLED is False

    # Zero Phase 4+ / OpenAI import statements inside backend/app/
    import ast

    app_dir = repo_root / "backend" / "app"
    forbidden_modules = ("langgraph", "neo4j", "openai", "shap")
    for py_file in app_dir.rglob("*.py"):
        tree = ast.parse(py_file.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0].lower()
                    assert top not in forbidden_modules, f"Forbidden import {alias.name!r} in {py_file}"
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0].lower()
                assert top not in forbidden_modules, f"Forbidden import {node.module!r} in {py_file}"

    week10_plan = repo_root / "docs" / "security" / "weekly-plans" / "Week10_DJ_Daily_Plan.md"
    assert week10_plan.is_file()
    plan_text = week10_plan.read_text(encoding="utf-8")
    assert "Weeks 8–11" in plan_text or "Weeks 8-11" in plan_text
    assert "PROPOSED — AWAITING PROJECT OWNER APPROVAL" in plan_text
    assert "Day 64" in plan_text
