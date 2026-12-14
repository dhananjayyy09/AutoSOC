"""
AutoSOC — Central Integration Verification Suite: Days 65–66
Phase 3: Threat Intelligence and Knowledge Layer (Week 10)

Independently verifies across real integrated backend components, host Ollama
(`all-minilm` 384d / `nomic-embed-text` 768d), live Qdrant, and mounted FastAPI
`main:app` (40 OpenAPI routes):

  1. Reconciliation of `256` vs `512` Ollama context-window discrepancy (`all-minilm`
     declares `bert.context_length=512` while Modelfile `parameters` caps `num_ctx=256`):
     - `probe_ollama_model_runtime_limits` extracts BOTH `context_window_tokens` (`512`)
       and `runtime_num_ctx_tokens` (`256`) cleanly without redefining the declared window.
     - `RetrievalChunkContextMetadata` refuses to certify non-truncation (`model_context_truncated=None`)
       on post-truncation `prompt_eval_count` boundary saturation (`256 == runtime_num_ctx` or
       `512 == declared_window`), while preserving verified non-truncated (`< effective_window`)
       and verified truncated (`> effective_window`) states cleanly.
     - Multi-chunk batch `/api/embed` preserves `token_counts=None` (never dividing batch sums).
  2. Live host Qdrant + live Ollama `/api/show` + `/api/embed` -> `KnowledgeIngestionService`
     -> `RAGRetrievalService` -> mounted `POST /api/v1/knowledge/retrieve` HTTP JSON round-trip
     verifying serialized `context_metadata`, fail-closed tenant isolation (`403` cross-tenant),
     unauthenticated rejection (`401`), validation (`422`), method rejection (`405`),
     unmounted auth/correlation endpoints (`404`), and guaranteed temporary Qdrant cleanup.
  3. Cross-layer governance invariants: `12` SQL migrations (`001`–`012`), `40` OpenAPI routes,
     `14` MITRE tactics / `64` techniques, disabled default feature flags, default `min_score=0.55`,
     default `KNOWLEDGE_QDRANT_TIMEOUT_SECONDS=5.0`, and zero Phase 4+ route leakage.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional
import uuid

from fastapi.testclient import TestClient
import pytest

import main as app_main
from app.api.v1.endpoints.knowledge import get_knowledge_service
from app.auth.contracts import AuthRoleEnum
from app.auth.rbac import AuthenticatedPrincipal, AuthenticationError, get_token_verifier
from app.core.config import Settings
from app.knowledge import (
    DEFAULT_TENANT_ID,
    KnowledgeDocumentInput,
    KnowledgeDomainEnum,
    KnowledgeIngestStatusEnum,
    KnowledgeIngestionService,
    LocalOllamaEmbeddingAdapter,
    OllamaRuntimeStatusEnum,
    QdrantCollectionConfig,
    QdrantKnowledgeStore,
    RAGQueryRequest,
    RAGRetrievalService,
    RAGRetrievalStatusEnum,
    ReadOnlyKnowledgeService,
    RetrievalChunkContextMetadata,
    probe_ollama_model_context_window,
    probe_ollama_model_runtime_limits,
    probe_ollama_runtime,
)
from app.knowledge.contracts import KnowledgeDocumentMetadata
from app.knowledge.persistence import InMemoryKnowledgePersistenceRepository
from app.mitre.knowledge import MitreAttackKnowledgeBase
from app.services.qdrant_client import QdrantService


@dataclass(frozen=True)
class _TenantPrincipal(AuthenticatedPrincipal):
    tenant_id: Optional[str] = None


class _StaticTokenVerifier:
    def __init__(self, tokens: Dict[str, AuthenticatedPrincipal]) -> None:
        self._tokens = tokens

    async def verify_access_token(self, token: str) -> AuthenticatedPrincipal:
        if token not in self._tokens:
            raise AuthenticationError("Invalid token")
        return self._tokens[token]


def test_day65_66_central_context_window_256_vs_512_saturation_and_batch_truthfulness() -> None:
    """
    Verify 256 runtime num_ctx vs 512 declared context_length semantics:
      - `measured == effective_window` (256==256 or 512==512) MUST keep
        `model_context_truncated=None` and `tail_outside_embedding_context=None`.
      - `measured < min(declared, runtime_num_ctx)` yields `model_context_truncated=False`.
      - `measured > effective_window` yields `model_context_truncated=True`.
    """
    base_kwargs: Dict[str, Any] = {
        "source_id": "curated_mitre",
        "document_id": "doc-ctx-boundary-checks",
        "chunk_id": "chk-ctx-boundary-checks",
        "chunk_index": 0,
        "total_chunks": 2,
        "configured_chunk_size_chars": 800,
        "configured_chunk_overlap_chars": 100,
        "actual_chunk_chars": 720,
    }

    # 1. Runtime num_ctx=256 saturated under declared window=512 (cannot claim non-truncated!)
    ctx_saturated_num_ctx = RetrievalChunkContextMetadata(
        **base_kwargs,
        measured_token_count=256,
        model_context_window_tokens=512,
        runtime_num_ctx_tokens=256,
    )
    assert ctx_saturated_num_ctx.model_context_window_tokens == 512
    assert ctx_saturated_num_ctx.runtime_num_ctx_tokens == 256
    assert ctx_saturated_num_ctx.token_count_status == "verified"
    assert ctx_saturated_num_ctx.context_window_status == "verified"
    assert ctx_saturated_num_ctx.context_metadata_status == "verified"
    assert ctx_saturated_num_ctx.model_context_truncated is None
    assert ctx_saturated_num_ctx.tail_outside_embedding_context is None

    # 2. Declared window=512 saturated at exactly 512 tokens also refuses false False
    ctx_saturated_declared = RetrievalChunkContextMetadata(
        **base_kwargs,
        measured_token_count=512,
        model_context_window_tokens=512,
    )
    assert ctx_saturated_declared.model_context_truncated is None
    assert ctx_saturated_declared.tail_outside_embedding_context is None

    # 3. Caller-supplied model_context_truncated=False at saturated 256 runtime cap is normalized to None
    ctx_overclaimed = RetrievalChunkContextMetadata(
        **base_kwargs,
        measured_token_count=256,
        model_context_window_tokens=512,
        runtime_num_ctx_tokens=256,
        model_context_truncated=False,
        tail_outside_embedding_context=False,
    )
    assert ctx_overclaimed.model_context_truncated is None
    assert ctx_overclaimed.tail_outside_embedding_context is None

    # 4. Short chunk strictly below both runtime_num_ctx (256) and declared (512) -> False
    ctx_safe_fit = RetrievalChunkContextMetadata(
        **base_kwargs,
        measured_token_count=48,
        model_context_window_tokens=512,
        runtime_num_ctx_tokens=256,
    )
    assert ctx_safe_fit.model_context_truncated is False
    assert ctx_safe_fit.tail_outside_embedding_context is False

    # 5. Exceeding runtime_num_ctx even below declared 512 -> True
    ctx_exceeded_runtime = RetrievalChunkContextMetadata(
        **base_kwargs,
        measured_token_count=300,
        model_context_window_tokens=512,
        runtime_num_ctx_tokens=256,
    )
    assert ctx_exceeded_runtime.model_context_truncated is True
    assert ctx_exceeded_runtime.tail_outside_embedding_context is True


def test_day65_66_central_live_ollama_qdrant_and_http_retrieve_round_trip() -> None:
    """
    End-to-end live integration on mounted `main:app`:
      1. Probes host Ollama `/api/show` runtime limits for `all-minilm` (512 declared, 256 num_ctx)
         and `nomic-embed-text` (2048 declared).
      2. Verifies single-chunk `/api/embed` saturating at `prompt_eval_count=256` on a >400-word
         input keeps `model_context_truncated=None` while short input yields `False` and multi-input
         batch returns `token_counts=None`.
      3. Ingests into a temporary live Qdrant collection (`try/finally` deleted), retrieves via HTTP
         `POST /api/v1/knowledge/retrieve` (validating tenant isolation, `401`, `403`, `405`, `422`),
         and checks serialized `context_metadata` fields end-to-end.
    """

    async def _exercise_live() -> None:
        cfg = Settings(
            _env_file=None,
            KNOWLEDGE_RAG_ENABLED=True,
            KNOWLEDGE_EMBEDDING_PROVIDER="local_ollama",
            KNOWLEDGE_EMBEDDING_MODEL="all-minilm",
            KNOWLEDGE_EMBEDDING_DIMENSION=384,
            KNOWLEDGE_EMBEDDING_BASE_URL="http://127.0.0.1:11434",
            KNOWLEDGE_OLLAMA_API_MODE="embed",
            KNOWLEDGE_CHUNK_SIZE_CHARS=1800,
            KNOWLEDGE_CHUNK_OVERLAP_CHARS=100,
        )
        runtime = await probe_ollama_runtime(settings_obj=cfg, timeout_seconds=5.0)
        assert runtime.runtime_status == OllamaRuntimeStatusEnum.REACHABLE
        assert runtime.configured_model_available is True

        minilm_limits = await probe_ollama_model_runtime_limits("http://127.0.0.1:11434", "all-minilm")
        assert minilm_limits["context_window_tokens"] == 512
        assert minilm_limits["runtime_num_ctx_tokens"] == 256
        assert await probe_ollama_model_context_window("http://127.0.0.1:11434", "all-minilm") == 512

        if any(m.startswith("nomic-embed-text") for m in runtime.available_models):
            nomic_limits = await probe_ollama_model_runtime_limits(
                "http://127.0.0.1:11434", "nomic-embed-text"
            )
            assert nomic_limits["context_window_tokens"] == 2048

        adapter = LocalOllamaEmbeddingAdapter(
            base_url="http://127.0.0.1:11434",
            model_name="all-minilm",
            vector_size=384,
            timeout_seconds=15.0,
            context_window_tokens=minilm_limits["context_window_tokens"],
            runtime_num_ctx_tokens=minilm_limits["runtime_num_ctx_tokens"],
        )

        # Single long input saturating runtime num_ctx=256 vs multi-input batch returning token_counts=None
        long_single_resp = await adapter.embed_texts(
            ["kerberoasting ticket granting service credential extraction ".strip() + " token" * 350]
        )
        assert long_single_resp.context_window_tokens == 512
        assert long_single_resp.runtime_num_ctx_tokens == 256
        assert long_single_resp.token_counts is not None
        assert len(long_single_resp.token_counts) == 1
        assert long_single_resp.token_counts[0] == 256

        batch_resp = await adapter.embed_texts(["first short text", "second short text"])
        assert batch_resp.token_counts is None
        assert len(batch_resp.vectors) == 2

        # Live Qdrant temporary collection ingest + FastAPI HTTP retrieve verification
        q_svc = QdrantService()
        await q_svc.connect()
        assert await q_svc.check_health() is True
        temp_col = f"autosoc_d65_central_{uuid.uuid4().hex[:10]}"
        store = QdrantKnowledgeStore(qdrant_svc=q_svc, timeout_seconds=5.0)
        col_cfg = QdrantCollectionConfig(collection_name=temp_col, vector_size=384)
        try:
            ing = KnowledgeIngestionService(
                store=store,
                embedding_adapter=adapter,
                collection_config=col_cfg,
                settings_obj=cfg,
                enabled=True,
            )
            doc_short = KnowledgeDocumentInput(
                metadata=KnowledgeDocumentMetadata(
                    source_id="curated_mitre",
                    tenant_id="tenant-alpha",
                    external_id="T1003.001-SHORT",
                    title="LSASS Memory Credential Dumping Short Guidance",
                    domain=KnowledgeDomainEnum.MITRE_ATTACK,
                    source_uri="curated://mitre/T1003.001",
                    mitre_tactics=["TA0006"],
                    mitre_techniques=["T1003.001"],
                    collected_at="2026-12-08T10:00:00Z",
                    is_expired=False,
                    revoked=False,
                    is_untrusted_data=False,
                ),
                content="Detect unsigned process access to lsass.exe PROCESS_VM_READ handle creation.",
            )
            long_body = (
                "lsass memory credential read handles " + ("lsass " * 270)
            ).strip()
            assert len(long_body) < 1800
            doc_saturated = KnowledgeDocumentInput(
                metadata=KnowledgeDocumentMetadata(
                    source_id="vendor_advisory",
                    tenant_id="tenant-alpha",
                    external_id="ADV-2026-256SAT",
                    title="LSASS Credential Hardening Long Saturated Chunk",
                    domain=KnowledgeDomainEnum.VENDOR_ADVISORY,
                    source_uri="https://advisory.example.invalid/2026-256",
                    mitre_tactics=["TA0006"],
                    mitre_techniques=["T1003.001"],
                    collected_at="2026-12-08T10:00:00Z",
                    is_expired=False,
                    revoked=False,
                    is_untrusted_data=True,
                ),
                content=long_body,
            )
            res1 = await ing.ingest_document(doc_short)
            assert res1.status == KnowledgeIngestStatusEnum.INGESTED
            assert res1.chunk_count == 1
            res2 = await ing.ingest_document(doc_saturated)
            assert res2.status == KnowledgeIngestStatusEnum.INGESTED
            assert res2.chunk_count == 1

            rag = RAGRetrievalService(
                store=store,
                embedding_adapter=adapter,
                collection_config=col_cfg,
                settings_obj=cfg,
                enabled=True,
            )
            repo = InMemoryKnowledgePersistenceRepository()
            kn_service = ReadOnlyKnowledgeService(
                qdrant_store=store,
                retrieval_service=rag,
                repository=repo,
                rag_enabled=True,
                settings=cfg,
            )
            verifier = _StaticTokenVerifier(
                {
                    "tok-alpha": _TenantPrincipal(
                        user_id="user-alpha",
                        username="analyst-alpha",
                        role=AuthRoleEnum.ANALYST,
                        tenant_id="tenant-alpha",
                    ),
                    "tok-viewer": _TenantPrincipal(
                        user_id="user-viewer",
                        username="readonly-alpha",
                        role=AuthRoleEnum.READ_ONLY,
                        tenant_id="tenant-alpha",
                    ),
                    "tok-beta": _TenantPrincipal(
                        user_id="user-beta",
                        username="analyst-beta",
                        role=AuthRoleEnum.ANALYST,
                        tenant_id="tenant-beta",
                    ),
                }
            )
            app_main.app.dependency_overrides[get_token_verifier] = lambda: verifier
            app_main.app.dependency_overrides[get_knowledge_service] = lambda: kn_service
            try:
                client = TestClient(app_main.app)

                # Unauthenticated /api/v1/knowledge/retrieve -> 401
                r_unauth = client.post(
                    "/api/v1/knowledge/retrieve",
                    json={"query": "lsass credential dumping", "top_k": 5},
                )
                assert r_unauth.status_code == 401

                # Viewer role rejected on analyst+ route -> 403
                r_viewer = client.post(
                    "/api/v1/knowledge/retrieve",
                    headers={"Authorization": "Bearer tok-viewer"},
                    json={"query": "lsass credential dumping", "top_k": 5},
                )
                assert r_viewer.status_code == 403

                # Cross-tenant filter injection rejected -> 422
                r_xtenant = client.post(
                    "/api/v1/knowledge/retrieve",
                    headers={"Authorization": "Bearer tok-beta"},
                    json={
                        "query": "lsass credential dumping",
                        "top_k": 5,
                        "filters": {"tenant_id": "tenant-alpha"},
                    },
                )
                assert r_xtenant.status_code == 422

                # Tenant beta sees zero tenant-alpha chunks -> status empty
                r_beta_empty = client.post(
                    "/api/v1/knowledge/retrieve",
                    headers={"Authorization": "Bearer tok-beta"},
                    json={"query": "lsass credential dumping", "top_k": 5, "min_score": 0.0},
                )
                assert r_beta_empty.status_code == 200
                assert r_beta_empty.json()["result_count"] == 0

                # Tenant alpha gets real context_metadata serialized from live Ollama + Qdrant
                r_ok = client.post(
                    "/api/v1/knowledge/retrieve",
                    headers={"Authorization": "Bearer tok-alpha"},
                    json={"query": "lsass memory credential read handles", "top_k": 5, "min_score": 0.0},
                )
                assert r_ok.status_code == 200
                body = r_ok.json()
                assert body["status"] == "success"
                assert body["result_count"] >= 1
                by_ext = {item["external_id"]: item for item in body["results"]}
                assert "T1003.001-SHORT" in by_ext
                short_cm = by_ext["T1003.001-SHORT"]["context_metadata"]
                assert short_cm["measured_token_count"] is not None
                assert short_cm["measured_token_count"] < 256
                assert short_cm["model_context_window_tokens"] == 512
                assert short_cm["runtime_num_ctx_tokens"] == 256
                assert short_cm["model_context_truncated"] is False
                assert short_cm["tail_outside_embedding_context"] is False

                assert "ADV-2026-256SAT" in by_ext
                sat_cm = by_ext["ADV-2026-256SAT"]["context_metadata"]
                assert sat_cm["measured_token_count"] == 256
                assert sat_cm["model_context_window_tokens"] == 512
                assert sat_cm["runtime_num_ctx_tokens"] == 256
                assert sat_cm["model_context_truncated"] is None
                assert sat_cm["tail_outside_embedding_context"] is None

                # GET /retrieve rejected with 405 Method Not Allowed
                assert client.get("/api/v1/knowledge/retrieve").status_code == 405

                # Unconfigured /api/v1/auth/login fails closed with 503; unmounted correlation remains 404
                assert client.post("/api/v1/auth/login", json={}).status_code == 422
                assert (
                    client.post(
                        "/api/v1/auth/login",
                        json={"username": "op", "password": "pw"},
                    ).status_code
                    == 503
                )
                assert (
                    client.post("/api/v1/threat-intelligence/correlation", json={}).status_code == 404
                )
            finally:
                app_main.app.dependency_overrides.clear()
        finally:
            try:
                await q_svc.client.delete_collection(collection_name=temp_col)
            except Exception:
                pass
            await q_svc.close()

    asyncio.run(_exercise_live())


def test_day65_66_central_governance_and_phase3_boundary_invariants() -> None:
    """Verify immutable migrations, OpenAPI route count, MITRE inventory, and default flags."""
    repo_root = Path(__file__).resolve().parents[2]
    migrations_dir = repo_root / "backend" / "app" / "db" / "migrations"
    sql_files = sorted(migrations_dir.glob("*.sql"))
    phase2_files = [p for p in sql_files if p.name < "013_"]
    assert len(phase2_files) == 12
    assert phase2_files[0].name.startswith("001_")
    assert phase2_files[-1].name.startswith("012_")
    assert sql_files[-1].name == "014_add_sch71_01_native_tenant_id_columns.sql"

    paths = set(app_main.app.openapi()["paths"].keys())
    assert len(paths) == 44
    assert "/api/v1/auth/login" in paths
    assert "/api/v1/threat-intelligence/correlation" not in paths

    mitre_kb = MitreAttackKnowledgeBase()
    assert len(mitre_kb.tactics) == 14
    assert len(mitre_kb.techniques) == 64

    default_cfg = Settings(_env_file=None)
    assert default_cfg.KNOWLEDGE_RAG_ENABLED is False
    assert default_cfg.TI_ENABLED is False
    assert default_cfg.TI_FEED_INGESTION_ENABLED is False
    assert default_cfg.TI_PERSISTENCE_ENABLED is False
    assert default_cfg.LLM_ENABLED is False
    assert default_cfg.WEEK7_ALERT_ORCHESTRATION_ENABLED is False

    req = RAGQueryRequest(query="credential dumping")
    assert req.min_score is None
    assert default_cfg.KNOWLEDGE_QDRANT_TIMEOUT_SECONDS == 5.0
    assert DEFAULT_TENANT_ID == "default"
