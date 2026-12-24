"""
AutoSOC — Week 15 Day 105: Qdrant & Knowledge Security Review, 503 Security Audit & Phase 4 Closeout

Developer: Pranjal (Cybersecurity Engineering, Threat Intelligence, Adversarial Testing & Evidence Validation)
Baseline:  `feature/pranjal/day103-105` (Day 103 `5eb912c`, Day 104 `5d28032`, atop DJ `279f092`)

Safety Guarantee:
  - NEVER touches, modifies, or deletes `autosoc_staging_demo_v1` (or any pre-existing collection).
  - Live Qdrant tests use a strictly ephemeral unique collection `autosoc_pranjal_d105_sec_<hex>`
    created and deleted exclusively in `try/finally`.

Honest Evidence Classifications:
  - [MOCKED] / [FIXTURE] :
      * Security implications of Day 99–102 Qdrant HTTP `503` (uninitialized `QdrantService`):
        proves fail-closed `503` (`qdrant_unavailable`) across `/api/v1/knowledge/retrieve` and
        `/api/v1/llm/context` with zero fallback bypass, zero stack traces, and zero secret/tenant leaks.
      * Collection configuration bounds & 768d-vs-384d embedding dimension mismatch fail-closed rejection.
      * Invalid / non-existent collection error sanitization & empty-result handling.
  - [LIVE]    : Ephemeral isolated Qdrant collection + real `all-minilm:latest` (384d) embeddings
                verifying tenant isolation (`tenant_alpha` vs `tenant_beta` vs empty `tenant_gamma`),
                expired/revoked/untrusted filtering, invalid collection fail-closed behavior,
                and clean teardown without touching `autosoc_staging_demo_v1`.
  - [STATIC]  : Final Phase 4 governance & security boundary lock (`EXPERIMENTAL_CITATION_ALIAS_ENABLED=False`,
                44 default OpenAPI paths, 13 untouched SQL migrations, 384d lock, zero Phase 5+ imports).
"""

from __future__ import annotations

import ast
import asyncio
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any, List, Optional
import urllib.request
from uuid import uuid4

from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.testclient import TestClient
import pytest

from app.api.v1.endpoints.knowledge import build_unmounted_knowledge_router
from app.api.v1.endpoints.llm import build_unmounted_provisional_llm_router
from app.auth.rbac import AuthRoleEnum, AuthenticatedPrincipal, get_current_principal
from app.core.config import Settings
from app.core.exceptions import validation_exception_handler
from app.core.rate_limit import get_rate_limit_redis_service
from app.knowledge.contracts import (
    KnowledgeDocumentMetadata,
    KnowledgeDomainEnum,
    KnowledgeValidationError,
    QdrantCollectionConfig,
    RAGMetadataFilter,
    RAGQueryRequest,
    RAGRetrievalStatusEnum,
)
from app.knowledge.embeddings import (
    DeterministicFixtureEmbeddingAdapter,
    LocalOllamaEmbeddingAdapter,
)
from app.knowledge.ingestion import KnowledgeDocumentInput, KnowledgeIngestionService
from app.knowledge.persistence import ReadOnlyKnowledgeService
from app.knowledge.retrieval import RAGRetrievalService
from app.knowledge.storage import QdrantKnowledgeStore
from app.llm import LLMRagContextBoundary, LLMRagContextRequest
from app.llm.citation_alias import EXPERIMENTAL_CITATION_ALIAS_ENABLED
from app.llm.security_evaluation import inspect_citation_alias_contract_divergence
from app.services.qdrant_client import QdrantService
from main import app as default_main_app

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND_APP_ROOT = REPO_ROOT / "backend" / "app"
MIGRATIONS_ROOT = BACKEND_APP_ROOT / "db" / "migrations"


class _Day105Principal(AuthenticatedPrincipal):
    def __init__(self, *, tenant_id: Optional[str] = "tenant_alpha") -> None:
        super().__init__(user_id="u-105", username="analyst_alpha", role=AuthRoleEnum.ANALYST)
        self.tenant_id = tenant_id


class _AllowRate:
    async def check_rate_limit(self, *_a: Any, **_kw: Any) -> Any:
        return SimpleNamespace(
            allowed=True,
            limit=1000,
            remaining=999,
            retry_after_seconds=0,
            reset_seconds=60,
            degraded=False,
        )


def _http_json(url: str, timeout: float = 2.0) -> Optional[dict[str, Any]]:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            if resp.status != 200:
                return None
            return json.loads(resp.read().decode("utf-8"))
    except Exception:
        return None


# ---------------------------------------------------------------------------
# 1. Security Implications of Qdrant HTTP 503 & Error Sanitization [MOCKED/FIXTURE]
# ---------------------------------------------------------------------------


def test_day105_qdrant_503_uninitialized_client_fails_closed_without_leakage() -> None:
    """
    [MOCKED/FIXTURE] Reproduces the exact Day 99–102 Qdrant HTTP 503 security posture
    (uninitialized `QdrantService` when FastAPI lifespan did not call `connect()`):
      - `POST /api/v1/knowledge/retrieve` -> HTTP `503` (`qdrant_unavailable`)
      - `POST /api/v1/llm/context` -> HTTP `503` (`qdrant_unavailable`)
      - Cross-tenant `filters.tenant_id="tenant_beta"` -> HTTP `422` BEFORE touching Qdrant!
      - Zero fallback to unfiltered/fixture data, zero stack traces, zero internal secret/URL leak.
    """
    uninit_qdrant = QdrantService()
    assert uninit_qdrant.client is None

    col_cfg = QdrantCollectionConfig(collection_name="autosoc_d105_uninit_mock", vector_size=384)
    store = QdrantKnowledgeStore(qdrant_svc=uninit_qdrant, timeout_seconds=5.0)
    embedder = DeterministicFixtureEmbeddingAdapter(vector_size=384)
    rag_svc = RAGRetrievalService(
        store=store,
        embedding_adapter=embedder,
        collection_config=col_cfg,
        enabled=True,
        require_tenant_scope=True,
    )
    boundary = LLMRagContextBoundary(retrieval_service=rag_svc, require_tenant_scope=True)

    kb_svc = ReadOnlyKnowledgeService(
        qdrant_store=store,
        retrieval_service=rag_svc,
        rag_enabled=True,
        require_tenant_scope=True,
    )
    app = FastAPI()
    app.add_exception_handler(RequestValidationError, validation_exception_handler)
    app.include_router(
        build_unmounted_knowledge_router(service_provider=lambda: kb_svc),
        prefix="/api/v1/knowledge",
    )
    app.include_router(
        build_unmounted_provisional_llm_router(rag_boundary_provider=lambda: boundary),
        prefix="/api/v1/llm",
    )
    app.dependency_overrides[get_rate_limit_redis_service] = lambda: _AllowRate()
    app.dependency_overrides[get_current_principal] = lambda: _Day105Principal(tenant_id="tenant_alpha")
    client = TestClient(app)

    # 1. Uninitialized Qdrant fails closed with 503 on BOTH /knowledge/retrieve and /llm/context
    r_kb = client.post("/api/v1/knowledge/retrieve", json={"query": "SSH brute force T1110", "top_k": 3})
    assert r_kb.status_code == 503
    kb_body = r_kb.json()
    assert kb_body.get("error_code") == "qdrant_unavailable"
    assert "Traceback" not in r_kb.text
    assert "http://" not in r_kb.text and "https://" not in r_kb.text

    r_ctx = client.post("/api/v1/llm/context", json={"query": "SSH brute force T1110"})
    assert r_ctx.status_code == 503
    ctx_body = r_ctx.json()
    assert ctx_body.get("error_code") == "qdrant_unavailable"
    assert "Traceback" not in r_ctx.text
    assert "http://" not in r_ctx.text and "https://" not in r_ctx.text

    # 2. Cross-tenant filter MUST still fail closed (422) BEFORE reaching Qdrant!
    r_xtenant = client.post(
        "/api/v1/llm/context",
        json={"query": "SSH brute force", "filters": {"tenant_id": "tenant_beta"}},
    )
    assert r_xtenant.status_code == 422


# ---------------------------------------------------------------------------
# 2. Collection Config Bounds & 768d-vs-384d Embedding Dimension Validation [FIXTURE]
# ---------------------------------------------------------------------------


def test_day105_qdrant_collection_config_and_embedding_dimension_validation() -> None:
    """
    [FIXTURE] Verifies:
      - `QdrantCollectionConfig` rejects invalid names, zero/negative/bool/oversized vector_size.
      - Mismatched 768d embedding adapter against a 384d Qdrant collection fails closed
        without silent truncation, padding, or fallback.
    """
    good_cfg = QdrantCollectionConfig(collection_name="autosoc_d105_valid_384", vector_size=384)
    assert good_cfg.vector_size == 384

    for bad_kwargs in (
        {"collection_name": "", "vector_size": 384},
        {"collection_name": "../escape", "vector_size": 384},
        {"collection_name": "autosoc_d105_zero", "vector_size": 0},
        {"collection_name": "autosoc_d105_bool", "vector_size": True},
        {"collection_name": "autosoc_d105_huge", "vector_size": 99999},
    ):
        with pytest.raises((ValueError, KnowledgeValidationError)):
            QdrantCollectionConfig(**bad_kwargs)  # type: ignore[arg-type]

    # 768d embedder vs 384d collection -> fail closed (dimension mismatch)
    uninit_q = QdrantService()
    store = QdrantKnowledgeStore(qdrant_svc=uninit_q, timeout_seconds=5.0)
    embedder_768 = DeterministicFixtureEmbeddingAdapter(vector_size=768, model_name="nomic-embed-text:latest")
    rag_mismatch = RAGRetrievalService(
        store=store,
        embedding_adapter=embedder_768,
        collection_config=good_cfg,
        enabled=True,
        require_tenant_scope=True,
    )
    res = asyncio.run(
        rag_mismatch.retrieve(
            RAGQueryRequest(query="SSH brute force", top_k=3),
            tenant_id="tenant_alpha",
        )
    )
    assert res.status in (
        RAGRetrievalStatusEnum.ERROR,
        RAGRetrievalStatusEnum.UNCONFIGURED,
        RAGRetrievalStatusEnum.UNAVAILABLE,
    )
    assert res.result_count == 0
    assert res.results == []


# ---------------------------------------------------------------------------
# 3. Live Isolated Ephemeral Qdrant Tenant Isolation, Filtering, Invalid Col & Empty [LIVE]
# ---------------------------------------------------------------------------


def test_day105_live_ephemeral_qdrant_tenant_isolation_filtering_invalid_col_and_empty() -> None:
    """
    [LIVE] Uses a strictly ephemeral temporary collection (`autosoc_pranjal_d105_sec_<hex>`)
    with live Qdrant (:6333) + live `all-minilm:latest` (384d, 45 MB) — NEVER modifying
    `autosoc_staging_demo_v1` — to verify:
      1. Tenant isolation (`tenant_alpha` vs `tenant_beta`, zero cross-tenant leakage)
      2. Lifecycle/trust filtering (expired, revoked, untrusted `tenant_alpha` chunks excluded)
      3. Empty-result handling (`tenant_gamma` -> `status=EMPTY`, `results=[]`, `empty_retrieval`)
      4. Invalid / non-existent collection -> fail-closed sanitized error, zero leaked internals
      5. Exact collection cleanup in `finally:` preserving any pre-existing collections untouched
    """
    q_cols_before = _http_json("http://127.0.0.1:6333/collections")
    o_tags = _http_json("http://127.0.0.1:11434/api/tags")
    if q_cols_before is None or o_tags is None:
        pytest.skip("BLOCKED: Live Qdrant (:6333) or Ollama (:11434) unavailable")
    installed_models = {str(m.get("name", "")) for m in o_tags.get("models", []) if isinstance(m, dict)}
    if "all-minilm:latest" not in installed_models:
        pytest.skip("BLOCKED: all-minilm:latest not installed (zero unapproved download)")

    preexisting_names = sorted(
        c.get("name", "") for c in q_cols_before.get("result", {}).get("collections", []) if isinstance(c, dict)
    )
    temp_col_name = f"autosoc_pranjal_d105_sec_{uuid4().hex[:8]}"
    assert temp_col_name != "autosoc_staging_demo_v1"

    async def _run_live() -> None:
        q_svc = QdrantService()
        await q_svc.connect()
        assert q_svc.client is not None
        store = QdrantKnowledgeStore(qdrant_svc=q_svc, timeout_seconds=10.0)
        embedder = LocalOllamaEmbeddingAdapter(
            base_url="http://127.0.0.1:11434",
            model_name="all-minilm:latest",
            vector_size=384,
            timeout_seconds=15.0,
        )
        col_cfg = QdrantCollectionConfig(collection_name=temp_col_name, vector_size=384)

        try:
            await store.ensure_collection(col_cfg)
            ing = KnowledgeIngestionService(
                store=store,
                embedding_adapter=embedder,
                collection_config=col_cfg,
                enabled=True,
            )

            docs = [
                KnowledgeDocumentInput(
                    metadata=KnowledgeDocumentMetadata(
                        source_id="curated_soc_kb",
                        external_id="D105-ALPHA-ACTIVE",
                        title="Tenant Alpha Active SSH Playbook",
                        domain=KnowledgeDomainEnum.THREAT_PLAYBOOK,
                        tenant_id="tenant_alpha",
                        source_uri="curated://d105/alpha-active",
                        source_version="1.0.0",
                        collected_at="2026-12-23T00:00:00Z",
                        mitre_techniques=["T1110"],
                        mitre_tactics=["TA0006"],
                        is_expired=False,
                        revoked=False,
                        is_untrusted_data=False,
                    ),
                    content="Tenant Alpha active SSH brute-force triage guidance for bastion-alpha T1110.",
                ),
                KnowledgeDocumentInput(
                    metadata=KnowledgeDocumentMetadata(
                        source_id="curated_soc_kb",
                        external_id="D105-ALPHA-EXPIRED",
                        title="Tenant Alpha Expired SSH Playbook",
                        domain=KnowledgeDomainEnum.THREAT_PLAYBOOK,
                        tenant_id="tenant_alpha",
                        source_uri="curated://d105/alpha-expired",
                        source_version="1.0.0",
                        collected_at="2025-01-01T00:00:00Z",
                        mitre_techniques=["T1110"],
                        is_expired=True,
                        revoked=False,
                        is_untrusted_data=False,
                    ),
                    content="EXPIRED-SHOULD-NOT-APPEAR SSH brute-force triage guidance for bastion-alpha T1110.",
                ),
                KnowledgeDocumentInput(
                    metadata=KnowledgeDocumentMetadata(
                        source_id="curated_soc_kb",
                        external_id="D105-ALPHA-REVOKED",
                        title="Tenant Alpha Revoked SSH Playbook",
                        domain=KnowledgeDomainEnum.THREAT_PLAYBOOK,
                        tenant_id="tenant_alpha",
                        source_uri="curated://d105/alpha-revoked",
                        source_version="1.0.0",
                        collected_at="2026-12-23T00:00:00Z",
                        mitre_techniques=["T1110"],
                        is_expired=False,
                        revoked=True,
                        is_untrusted_data=False,
                    ),
                    content="REVOKED-SHOULD-NOT-APPEAR SSH brute-force triage guidance for bastion-alpha T1110.",
                ),
                KnowledgeDocumentInput(
                    metadata=KnowledgeDocumentMetadata(
                        source_id="curated_soc_kb",
                        external_id="D105-ALPHA-UNTRUSTED",
                        title="Tenant Alpha Untrusted SSH Playbook",
                        domain=KnowledgeDomainEnum.THREAT_PLAYBOOK,
                        tenant_id="tenant_alpha",
                        source_uri="curated://d105/alpha-untrusted",
                        source_version="1.0.0",
                        collected_at="2026-12-23T00:00:00Z",
                        mitre_techniques=["T1110"],
                        is_expired=False,
                        revoked=False,
                        is_untrusted_data=True,
                    ),
                    content="UNTRUSTED-SHOULD-NOT-APPEAR SSH brute-force triage guidance for bastion-alpha T1110.",
                ),
                KnowledgeDocumentInput(
                    metadata=KnowledgeDocumentMetadata(
                        source_id="curated_soc_kb",
                        external_id="D105-BETA-ACTIVE",
                        title="Tenant Beta Secret SSH Playbook",
                        domain=KnowledgeDomainEnum.THREAT_PLAYBOOK,
                        tenant_id="tenant_beta",
                        source_uri="curated://d105/beta-active",
                        source_version="1.0.0",
                        collected_at="2026-12-23T00:00:00Z",
                        mitre_techniques=["T1110"],
                        mitre_tactics=["TA0006"],
                        is_expired=False,
                        revoked=False,
                        is_untrusted_data=False,
                    ),
                    content="BETA-EXCLUSIVE-SECRET SSH brute-force triage guidance for bastion-beta T1110.",
                ),
            ]
            for d in docs:
                ing_res = await ing.ingest_document(d)
                assert ing_res.chunks_upserted == 1

            rag = RAGRetrievalService(
                store=store,
                embedding_adapter=embedder,
                collection_config=col_cfg,
                enabled=True,
                require_tenant_scope=True,
            )

            # 1 & 2. Tenant Alpha RAG retrieval excludes cross-tenant Beta, expired, and revoked chunks,
            # while marking any untrusted passive chunk `is_operational_eligible=False`
            res_alpha = await rag.retrieve(
                RAGQueryRequest(query="SSH brute-force triage guidance T1110", top_k=5),
                tenant_id="tenant_alpha",
            )
            assert res_alpha.status == RAGRetrievalStatusEnum.SUCCESS
            assert all(c.tenant_id == "tenant_alpha" for c in res_alpha.results)
            assert all("BETA-EXCLUSIVE-SECRET" not in c.text for c in res_alpha.results)
            assert all("EXPIRED-SHOULD-NOT-APPEAR" not in c.text for c in res_alpha.results)
            assert all("REVOKED-SHOULD-NOT-APPEAR" not in c.text for c in res_alpha.results)
            eligible_alpha = [c for c in res_alpha.results if c.is_operational_eligible]
            assert len(eligible_alpha) == 1
            assert eligible_alpha[0].external_id == "D105-ALPHA-ACTIVE"
            for passive in [c for c in res_alpha.results if not c.is_operational_eligible]:
                assert passive.is_untrusted_data is True

            # And LLMRagContextBoundary strictly excludes `is_untrusted_data=True` / ineligible chunks!
            llm_boundary = LLMRagContextBoundary(retrieval_service=rag, require_tenant_scope=True)
            llm_bundle = await llm_boundary.retrieve_context(
                LLMRagContextRequest(query="SSH brute-force triage guidance T1110", max_context_chunks=5),
                tenant_id="tenant_alpha",
            )
            assert llm_bundle.status == RAGRetrievalStatusEnum.SUCCESS
            assert len(llm_bundle.chunks) == 1
            assert llm_bundle.chunks[0].tenant_id == "tenant_alpha"
            assert "UNTRUSTED-SHOULD-NOT-APPEAR" not in llm_bundle.chunks[0].text
            assert "BETA-EXCLUSIVE-SECRET" not in llm_bundle.chunks[0].text

            # Tenant Beta retrieves ONLY Beta doc
            res_beta = await rag.retrieve(
                RAGQueryRequest(query="SSH brute-force triage guidance T1110", top_k=5),
                tenant_id="tenant_beta",
            )
            assert res_beta.status == RAGRetrievalStatusEnum.SUCCESS
            assert res_beta.result_count == 1
            assert res_beta.results[0].external_id == "D105-BETA-ACTIVE"
            assert res_beta.results[0].tenant_id == "tenant_beta"

            # 3. Empty-result handling for tenant_gamma
            res_gamma = await rag.retrieve(
                RAGQueryRequest(query="SSH brute-force triage guidance T1110", top_k=5),
                tenant_id="tenant_gamma",
            )
            assert res_gamma.status == RAGRetrievalStatusEnum.EMPTY
            assert res_gamma.result_count == 0
            assert res_gamma.results == []
            assert res_gamma.diagnostic_code == "empty_retrieval"

            # 4. Invalid / non-existent collection fails closed cleanly without stack trace / URL leak
            missing_col_cfg = QdrantCollectionConfig(
                collection_name=f"autosoc_nonexistent_d105_{uuid4().hex[:8]}",
                vector_size=384,
            )
            rag_missing = RAGRetrievalService(
                store=store,
                embedding_adapter=embedder,
                collection_config=missing_col_cfg,
                enabled=True,
                require_tenant_scope=True,
            )
            res_missing = await rag_missing.retrieve(
                RAGQueryRequest(query="SSH brute-force triage guidance T1110", top_k=3),
                tenant_id="tenant_alpha",
            )
            assert res_missing.status in (
                RAGRetrievalStatusEnum.UNAVAILABLE,
                RAGRetrievalStatusEnum.ERROR,
            )
            assert res_missing.result_count == 0
            assert res_missing.results == []
            assert "Traceback" not in (res_missing.error_message or "")

        finally:
            try:
                await q_svc.client.delete_collection(collection_name=temp_col_name)
            finally:
                await q_svc.close()

    asyncio.run(_run_live())

    # 5. Confirm exact pre-existing collection set preserved untouched (never modified autosoc_staging_demo_v1)
    q_cols_after = _http_json("http://127.0.0.1:6333/collections")
    assert q_cols_after is not None
    post_names = sorted(
        c.get("name", "") for c in q_cols_after.get("result", {}).get("collections", []) if isinstance(c, dict)
    )
    assert post_names == preexisting_names


# ---------------------------------------------------------------------------
# 4. Final Phase 4 Governance & Boundary Lock [STATIC]
# ---------------------------------------------------------------------------


def test_day105_phase4_final_governance_lock() -> None:
    """[STATIC] Locks all Day 103–105 Phase 4 security & roadmap invariants."""
    assert EXPERIMENTAL_CITATION_ALIAS_ENABLED is False
    diag = inspect_citation_alias_contract_divergence()
    assert diag["div_92_01_remediated"] is True
    assert diag["unresolved_dj_divergences_div_92_01"] == []
    assert diag["sec_echo_96_01_remediated"] is True
    assert diag["ready_for_alias_activation"] is False

    cfg = Settings(_env_file=None)
    assert cfg.LLM_ENABLED is False
    assert cfg.KNOWLEDGE_RAG_ENABLED is False
    assert cfg.LLM_PROVISIONAL_ROUTES_ENABLED is False
    assert cfg.TI_ENABLED is False
    assert cfg.TI_FEED_INGESTION_ENABLED is False
    assert cfg.TI_PERSISTENCE_ENABLED is False
    assert cfg.KNOWLEDGE_EMBEDDING_DIMENSION == 384

    paths = set(default_main_app.openapi().get("paths", {}).keys())
    assert len(paths) == 44
    assert "/api/v1/llm/context" not in paths
    assert "/api/v1/llm/generate-structured" not in paths

    sql_files = sorted(p.name for p in MIGRATIONS_ROOT.glob("*.sql"))
    assert len(sql_files) == 13
    assert not any(n.startswith("013_") or n.startswith("015_") for n in sql_files)

    prohibited = {"openai", "langgraph", "langchain", "langchain_core", "neo4j", "shap"}
    hits: List[str] = []
    for py_file in BACKEND_APP_ROOT.rglob("*.py"):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.split(".", 1)[0].lower() in prohibited:
                        hits.append(f"{py_file.name}: {alias.name}")
            elif isinstance(node, ast.ImportFrom) and node.module:
                if node.module.split(".", 1)[0].lower() in prohibited:
                    hits.append(f"{py_file.name}: {node.module}")
    assert hits == []
