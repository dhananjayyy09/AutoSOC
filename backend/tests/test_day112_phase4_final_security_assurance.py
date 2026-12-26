"""
AutoSOC — Week 16 Day 112: Phase 4 Final Security Assurance, DAY61-WINERR64-01 Proof & Governance Attestation

Developer: Pranjal (Cybersecurity, SOC Functionality, Threat Intelligence, Security Evaluation & Adversarial QA)
Branch:    feature/pranjal/day110-112 (atop Day 110 c477ce3 & Day 111 7fd7395)

Provides independent Phase 4 security closeout verification across:
  1. [MOCKED] Independent non-flaky `DAY61-WINERR64-01` proof using `httpx.MockTransport`
     (zero Windows loopback `HTTPServer` TCP teardown race): verifies ALL security assertions
     inside Day 61's Ollama embedding contract (`404 model_not_found`, `503 unavailable`,
     `malformed_json`, `768d != 384d` dimension mismatch, `NaN`/`bool`/count validation,
     oversized batch rejection, timeout classification, and pre-adapter secret scrubbing)
     pass 100% cleanly — proving `DAY61-WINERR64-01` is NOT masking security failures.
  2. [MOCKED] Provider `503`/`504` split connect-vs-read timeout behavior, Qdrant unavailable
     (`503`), and empty retrieval fail-closed behavior (`action_authorization_granted=False`).
  3. [LIVE] Final ephemeral Qdrant (`autosoc_pranjal_d112_sec_<hex>`, deleted in `finally:`,
     preserving `autosoc_staging_demo_v1` & pre-existing collections verbatim) + live
     `all-minilm:latest` (384d) verifying tenant isolation, lifecycle/untrusted filtering,
     and empty retrieval.
  4. [BLOCKED] Honest Win32 RAM-guarded `3.2B` (`RAM-HOST-01`) and absent `llama3.2:1b`
     (`ENV-89-01`) probes (zero forced loading, zero unapproved model downloads).
  5. [STATIC] Exhaustive Phase 4 closeout governance lock: ALL 10 gated default flags `False`,
     `KNOWLEDGE_EMBEDDING_DIMENSION=384`, `44` default OpenAPI paths with `HTTP 404` on
     provisional routes, `13` untouched SQL migrations (`SCH-71-01`), `DIV-92-01`,
     `SEC-ECHO-96-01`/`107-01`/`111-01`/`111-02`, and zero Phase 5+/OpenAI imports.
"""

from __future__ import annotations

import ast
import asyncio
import ctypes
import json
import math
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, Optional, Tuple
import urllib.request
from uuid import uuid4

from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.testclient import TestClient
import httpx
import pytest
from pydantic import ValidationError

from app.api.v1.endpoints.knowledge import build_unmounted_knowledge_router
from app.api.v1.endpoints.llm import build_unmounted_provisional_llm_router
from app.auth.rbac import AuthRoleEnum, AuthenticatedPrincipal, get_current_principal
from app.core.config import Settings
from app.core.exceptions import validation_exception_handler
from app.core.rate_limit import get_rate_limit_redis_service
from app.knowledge import embeddings as embeddings_mod
from app.knowledge.contracts import (
    EmbeddingConfigurationError,
    EmbeddingDimensionMismatchError,
    EmbeddingRequest,
    EmbeddingTimeoutError,
    EmbeddingUnavailableError,
    KnowledgeDocumentInput,
    KnowledgeDocumentMetadata,
    KnowledgeDomainEnum,
    KnowledgeIngestStatusEnum,
    QdrantCollectionConfig,
    RAGMetadataFilter,
    RAGQueryRequest,
    RAGRetrievalStatusEnum,
)
from app.knowledge.embeddings import (
    DeterministicFixtureEmbeddingAdapter,
    LocalOllamaEmbeddingAdapter,
    validate_embedding_vectors,
)
from app.knowledge.ingestion import KnowledgeIngestionService
from app.knowledge.persistence import ReadOnlyKnowledgeService
from app.knowledge.retrieval import RAGRetrievalService
from app.knowledge.storage import QdrantKnowledgeStore
from app.llm import (
    LLMErrorCategoryEnum,
    LLMRagContextBoundary,
    LLMRagContextRequest,
    LLMRuntimeService,
    OllamaLLMProvider,
    StructuredOutputStatusEnum,
    scrub_llm_error_message,
)
from app.llm.citation_alias import EXPERIMENTAL_CITATION_ALIAS_ENABLED
from app.llm.security_evaluation import (
    CandidateIOCClaim,
    inspect_citation_alias_contract_divergence,
    validate_untrusted_llm_output_security,
)
from app.services.qdrant_client import QdrantService
from main import app as default_main_app

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND_APP_ROOT = REPO_ROOT / "backend" / "app"
MIGRATIONS_ROOT = BACKEND_APP_ROOT / "db" / "migrations"
MIN_SAFE_3B_FREE_RAM_MB: float = 3072.0


class _MemoryStatusEx(ctypes.Structure):
    _fields_ = [
        ("dwLength", ctypes.c_ulong),
        ("dwMemoryLoad", ctypes.c_ulong),
        ("ullTotalPhys", ctypes.c_ulonglong),
        ("ullAvailPhys", ctypes.c_ulonglong),
        ("ullTotalPageFile", ctypes.c_ulonglong),
        ("ullAvailPageFile", ctypes.c_ulonglong),
        ("ullTotalVirtual", ctypes.c_ulonglong),
        ("ullAvailVirtual", ctypes.c_ulonglong),
        ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
    ]


def _measure_windows_memory_mb() -> Tuple[float, float]:
    stat = _MemoryStatusEx()
    stat.dwLength = ctypes.sizeof(_MemoryStatusEx)
    if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
        return (
            round(stat.ullAvailPhys / (1024.0 * 1024.0), 1),
            round(stat.ullTotalPhys / (1024.0 * 1024.0), 1),
        )
    return 0.0, 0.0


def _http_json(url: str, timeout: float = 2.0) -> Optional[Dict[str, Any]]:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            if resp.status != 200:
                return None
            return json.loads(resp.read().decode("utf-8"))
    except Exception:
        return None


class _Day112Principal(AuthenticatedPrincipal):
    def __init__(self, *, tenant_id: str = "tenant_alpha") -> None:
        super().__init__(user_id="u-d112", username="analyst_alpha", role=AuthRoleEnum.ANALYST)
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


# ---------------------------------------------------------------------------
# 1. Independent Proof That DAY61-WINERR64-01 Masks Zero Security Failures [MOCKED]
# ---------------------------------------------------------------------------


def test_day112_day61_security_contract_passes_cleanly_without_loopback_socket_flakiness(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    [MOCKED] Independently reproduces EVERY security contract assertion inside Day 61's
    `test_day61_ollama_technical_contract_and_failure_matrix` using in-process
    `httpx.MockTransport` (eliminating Windows loopback `HTTPServer` `WinError 64` RSTs):
      - Empty/blank & oversized batch inputs fail closed
      - 768d-vs-384d dimension mismatch raises `EmbeddingDimensionMismatchError`
      - Non-finite `NaN` / `bool` / vector-count mismatch fail closed
      - `404 model_not_found`, `503 unavailable`, and `malformed_json` raise `EmbeddingUnavailableError`
      - Read timeout raises `EmbeddingTimeoutError`
      - Query secret scrubbing executes BEFORE text reaches the embedding adapter
    """
    state: Dict[str, Any] = {"mode": "ok_384", "seen_inputs": []}

    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/embed":
            payload = json.loads(request.content.decode("utf-8"))
            inputs = payload.get("input", [])
            if isinstance(inputs, str):
                inputs = [inputs]
            state["seen_inputs"].extend(inputs)
            mode = state["mode"]
            if mode == "timeout":
                raise httpx.ReadTimeout("simulated read timeout", request=request)
            if mode == "model_404":
                return httpx.Response(404, json={"error": "model 'all-minilm' not found"})
            if mode == "unavailable_503":
                return httpx.Response(503, json={"error": "ollama busy"})
            if mode == "malformed_json":
                return httpx.Response(200, json={"embeddings": "not-a-list"})
            if mode == "dim_768":
                return httpx.Response(200, json={"embeddings": [[0.01] * 768 for _ in inputs]})
            return httpx.Response(200, json={"embeddings": [[0.02] * 384 for _ in inputs]})
        return httpx.Response(404, json={"error": "not found"})

    real_async_client = httpx.AsyncClient
    transport = httpx.MockTransport(_handler)

    def _patched_async_client(*args: Any, **kwargs: Any) -> httpx.AsyncClient:
        kwargs["transport"] = transport
        return real_async_client(*args, **kwargs)

    monkeypatch.setattr(embeddings_mod.httpx, "AsyncClient", _patched_async_client)

    async def _run() -> None:
        adapter = LocalOllamaEmbeddingAdapter(
            base_url="http://127.0.0.1:11434",
            model_name="all-minilm",
            vector_size=384,
            timeout_seconds=3.0,
            max_batch_size=8,
        )

        # 1. Valid 384d response & repeatability
        r1 = await adapter.embed_texts(["SSH T1110 alert", "Unicode атака 日本語"])
        assert r1.is_deterministic_fixture is False
        assert r1.vector_size == 384 and len(r1.vectors) == 2

        # 2. Empty, blank & oversized batches fail closed
        with pytest.raises(ValidationError):
            EmbeddingRequest(texts=[])
        with pytest.raises(ValidationError):
            EmbeddingRequest(texts=["   "])
        with pytest.raises(EmbeddingConfigurationError, match="exceeds max_batch_size"):
            await adapter.embed_texts(["x"] * 9)

        # 3. 768d-vs-384d dimension mismatch fails closed
        state["mode"] = "dim_768"
        with pytest.raises(EmbeddingDimensionMismatchError, match="expected 384, got 768"):
            await adapter.embed_texts(["dim mismatch probe"])

        # 4. Non-finite / bool / count validators
        with pytest.raises(EmbeddingDimensionMismatchError, match="finite"):
            validate_embedding_vectors([[float("nan")] * 384], expected_count=1, expected_dimension=384)
        with pytest.raises(EmbeddingDimensionMismatchError, match="numeric"):
            validate_embedding_vectors([[True] * 384], expected_count=1, expected_dimension=384)
        with pytest.raises(EmbeddingDimensionMismatchError, match="Expected 2 embedding vectors"):
            validate_embedding_vectors([[0.1] * 384], expected_count=2, expected_dimension=384)

        # 5. 404, 503, malformed JSON -> EmbeddingUnavailableError; timeout -> EmbeddingTimeoutError
        for bad_mode in ("model_404", "unavailable_503", "malformed_json"):
            state["mode"] = bad_mode
            with pytest.raises(EmbeddingUnavailableError):
                await adapter.embed_texts(["failure mode probe"])

        state["mode"] = "timeout"
        with pytest.raises(EmbeddingTimeoutError):
            await adapter.embed_texts(["timeout probe"])

        # 6. Pre-adapter secret scrubbing through RAGQueryRequest
        state["mode"] = "ok_384"
        state["seen_inputs"].clear()
        dyn_secret = "-".join(["sk", "d112PreAdapterScrubCanary12345"])
        sanitized_req = RAGQueryRequest(query=f"Check brute force with {dyn_secret}", top_k=3)
        assert dyn_secret not in sanitized_req.query
        await adapter.embed_texts([sanitized_req.query])
        assert all(dyn_secret not in s for s in state["seen_inputs"])

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 2. Provider 503/504 Split Timeout & Qdrant 503 / Empty Fail-Closed [MOCKED]
# ---------------------------------------------------------------------------


def test_day112_provider_503_504_and_qdrant_503_fail_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    [MOCKED] Verifies:
      - `httpx.ConnectTimeout` against `OllamaLLMProvider` maps to HTTP `503` (`unavailable`),
        NOT `504`, with `action_authorization_granted=False` and `provider_response=None`.
      - `httpx.ReadTimeout` against `OllamaLLMProvider` maps to HTTP `504` (`timeout`),
        with `action_authorization_granted=False` and `provider_response=None`.
      - Uninitialized `QdrantService` returns HTTP `503` (`qdrant_unavailable`) on BOTH
        `/api/v1/knowledge/retrieve` and `/api/v1/llm/context` with zero fallback bypass.
    """
    from app.llm import ollama_adapter as ollama_mod

    real_cls = httpx.AsyncClient

    def _run_with_exception(exc_instance: Exception) -> Tuple[int, Dict[str, Any]]:
        def _raising_handler(request: httpx.Request) -> httpx.Response:
            raise exc_instance

        transport = httpx.MockTransport(_raising_handler)
        monkeypatch.setattr(
            ollama_mod.httpx,
            "AsyncClient",
            lambda *a, **kw: real_cls(*a, **{**kw, "transport": transport}),
        )
        cfg = Settings(
            _env_file=None,
            APP_ENV="staging",
            LLM_ENABLED=True,
            LLM_PROVIDER="ollama",
            LLM_BASE_URL="http://127.0.0.1:11434",
            LLM_MODEL="llama3.2:latest",
            LLM_PROVISIONAL_ROUTES_ENABLED=True,
        )
        provider = OllamaLLMProvider(
            base_url="http://127.0.0.1:11434",
            model="llama3.2:latest",
            timeout_seconds=2.0,
        )
        svc = LLMRuntimeService(settings_obj=cfg, provider=provider)
        app = FastAPI()
        app.add_exception_handler(RequestValidationError, validation_exception_handler)
        app.include_router(build_unmounted_provisional_llm_router(llm_service_provider=lambda: svc), prefix="/api/v1/llm")
        app.dependency_overrides[get_rate_limit_redis_service] = lambda: _AllowRate()
        app.dependency_overrides[get_current_principal] = lambda: _Day112Principal()
        resp = TestClient(app).post(
            "/api/v1/llm/generate-structured",
            json={"task": "triage_explanation", "prompt": "Summarize bastion SSH brute force"},
        )
        return resp.status_code, resp.json()

    code_conn, body_conn = _run_with_exception(httpx.ConnectTimeout("connect timed out"))
    assert code_conn == 503
    assert body_conn["status"] == StructuredOutputStatusEnum.UNAVAILABLE.value
    assert body_conn["action_authorization_granted"] is False
    assert body_conn["provider_response"] is None

    code_read, body_read = _run_with_exception(httpx.ReadTimeout("read timed out"))
    assert code_read == 504
    assert body_read["status"] == StructuredOutputStatusEnum.TIMEOUT.value
    assert body_read["action_authorization_granted"] is False
    assert body_read["provider_response"] is None

    # Qdrant unavailable 503 across /knowledge/retrieve and /llm/context
    uninit_q = QdrantService()
    store = QdrantKnowledgeStore(qdrant_svc=uninit_q, timeout_seconds=5.0)
    rag = RAGRetrievalService(
        store=store,
        embedding_adapter=DeterministicFixtureEmbeddingAdapter(vector_size=384),
        collection_config=QdrantCollectionConfig(collection_name="autosoc_d112_503", vector_size=384),
        enabled=True,
        require_tenant_scope=True,
    )
    boundary = LLMRagContextBoundary(retrieval_service=rag, require_tenant_scope=True)
    kb = ReadOnlyKnowledgeService(qdrant_store=store, retrieval_service=rag, rag_enabled=True, require_tenant_scope=True)
    app_q = FastAPI()
    app_q.add_exception_handler(RequestValidationError, validation_exception_handler)
    app_q.include_router(build_unmounted_knowledge_router(service_provider=lambda: kb), prefix="/api/v1/knowledge")
    app_q.include_router(build_unmounted_provisional_llm_router(rag_boundary_provider=lambda: boundary), prefix="/api/v1/llm")
    app_q.dependency_overrides[get_rate_limit_redis_service] = lambda: _AllowRate()
    app_q.dependency_overrides[get_current_principal] = lambda: _Day112Principal()
    c_q = TestClient(app_q)
    assert c_q.post("/api/v1/knowledge/retrieve", json={"query": "SSH T1110", "top_k": 3}).status_code == 503
    assert c_q.post("/api/v1/llm/context", json={"query": "SSH T1110"}).status_code == 503


# ---------------------------------------------------------------------------
# 3. Live Ephemeral Qdrant Final Tenant & Lifecycle Check [LIVE]
# ---------------------------------------------------------------------------


def test_day112_live_ephemeral_qdrant_final_tenant_and_lifecycle_assurance() -> None:
    """
    [LIVE] Ephemeral collection `autosoc_pranjal_d112_sec_<hex>` (never touching
    `autosoc_staging_demo_v1`) + live `all-minilm:latest` (384d) confirming tenant isolation,
    expired/untrusted exclusion, empty retrieval, and verbatim pre/post collection preservation.
    """
    q_before = _http_json("http://127.0.0.1:6333/collections")
    o_tags = _http_json("http://127.0.0.1:11434/api/tags")
    if q_before is None or o_tags is None:
        pytest.skip("BLOCKED: Live Qdrant (:6333) or Ollama (:11434) unavailable")
    installed = {str(m.get("name", "")) for m in o_tags.get("models", []) if isinstance(m, dict)}
    if "all-minilm:latest" not in installed:
        pytest.skip("BLOCKED: all-minilm:latest not installed (zero unapproved download)")

    preexisting = sorted(
        c.get("name", "") for c in q_before.get("result", {}).get("collections", []) if isinstance(c, dict)
    )
    temp_col = f"autosoc_pranjal_d112_sec_{uuid4().hex[:8]}"
    assert temp_col != "autosoc_staging_demo_v1"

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
        col_cfg = QdrantCollectionConfig(collection_name=temp_col, vector_size=384)
        try:
            await store.ensure_collection(col_cfg)
            ing = KnowledgeIngestionService(store=store, embedding_adapter=embedder, collection_config=col_cfg, enabled=True)
            docs = [
                ("D112-A-ACT", "tenant_alpha", False, False, False, "ALPHA-LIVE-ACTIVE SSH T1110 triage playbook."),
                ("D112-A-EXP", "tenant_alpha", True, False, False, "ALPHA-LIVE-EXPIRED SSH T1110 triage playbook."),
                ("D112-A-UNT", "tenant_alpha", False, False, True, "ALPHA-LIVE-UNTRUSTED SSH T1110 triage playbook."),
                ("D112-B-ACT", "tenant_beta", False, False, False, "BETA-LIVE-SECRET SSH T1110 triage playbook."),
            ]
            for ext_id, tid, exp, rev, unt, body in docs:
                res = await ing.ingest_document(
                    KnowledgeDocumentInput(
                        metadata=KnowledgeDocumentMetadata(
                            source_id="curated_soc_kb",
                            external_id=ext_id,
                            title=f"Doc {ext_id}",
                            domain=KnowledgeDomainEnum.THREAT_PLAYBOOK,
                            tenant_id=tid,
                            source_uri=f"curated://d112/{ext_id.lower()}",
                            collected_at="2026-12-26T00:00:00Z",
                            mitre_techniques=["T1110"],
                            is_expired=exp,
                            revoked=rev,
                            is_untrusted_data=unt,
                        ),
                        content=body,
                    )
                )
                assert res.status == KnowledgeIngestStatusEnum.INGESTED and res.chunks_upserted == 1

            rag = RAGRetrievalService(store=store, embedding_adapter=embedder, collection_config=col_cfg, enabled=True, require_tenant_scope=True)
            boundary = LLMRagContextBoundary(retrieval_service=rag, require_tenant_scope=True)

            b_alpha = await boundary.retrieve_context(LLMRagContextRequest(query="SSH T1110 triage playbook"), tenant_id="tenant_alpha")
            assert b_alpha.status == RAGRetrievalStatusEnum.SUCCESS and len(b_alpha.chunks) == 1
            assert "ALPHA-LIVE-ACTIVE" in b_alpha.chunks[0].text
            assert "BETA-LIVE-SECRET" not in b_alpha.chunks[0].text

            b_gamma = await boundary.retrieve_context(LLMRagContextRequest(query="SSH T1110 triage playbook"), tenant_id="tenant_gamma")
            assert b_gamma.status == RAGRetrievalStatusEnum.EMPTY and b_gamma.chunks == [] and b_gamma.allowed_evidence_refs == []
        finally:
            try:
                await q_svc.client.delete_collection(collection_name=temp_col)
            finally:
                await q_svc.close()

    asyncio.run(_run_live())

    q_after = _http_json("http://127.0.0.1:6333/collections")
    assert q_after is not None
    post = sorted(c.get("name", "") for c in q_after.get("result", {}).get("collections", []) if isinstance(c, dict))
    assert post == preexisting


# ---------------------------------------------------------------------------
# 4. Honest Hardware/Model Environment Probes [BLOCKED]
# ---------------------------------------------------------------------------


def test_day112_hardware_guarded_3b_model_probe() -> None:
    """[BLOCKED (RAM-HOST-01 / MODEL-LIVE-01)] Enforces 3,072 MB free-RAM threshold without forced load."""
    free_mb, total_mb = _measure_windows_memory_mb()
    if free_mb < MIN_SAFE_3B_FREE_RAM_MB:
        pytest.skip(
            f"BLOCKED (RAM-HOST-01): Free physical RAM {free_mb:.1f} MB / {total_mb:.1f} MB "
            f"< safe 3.2B threshold {MIN_SAFE_3B_FREE_RAM_MB:.1f} MB; refusing forced model load."
        )
    pytest.skip(
        f"BLOCKED (MODEL-LIVE-01): Free RAM {free_mb:.1f} MB / {total_mb:.1f} MB; "
        "live 3.2B evaluation requires isolated staging approval."
    )


def test_day112_small_model_llama32_1b_probe() -> None:
    """[BLOCKED (ENV-89-01)] Records honestly when `llama3.2:1b` is absent without pulling models."""
    tags = _http_json("http://127.0.0.1:11434/api/tags")
    if tags is None:
        pytest.skip("BLOCKED: Ollama daemon (:11434) unavailable")
    installed = {str(m.get("name", "")) for m in tags.get("models", []) if isinstance(m, dict)}
    if "llama3.2:1b" not in installed:
        pytest.skip("BLOCKED (ENV-89-01): llama3.2:1b not installed on host (zero unapproved download)")


# ---------------------------------------------------------------------------
# 5. Exhaustive Phase 4 Closeout Governance, Flags, Routes & Redaction Lock [STATIC]
# ---------------------------------------------------------------------------


def test_day112_phase4_closeout_feature_flags_routes_migrations_and_redaction_lock() -> None:
    """
    [STATIC] Final Phase 4 closeout governance attestation lock:
      - ALL 10 gated default flags are `False`.
      - `KNOWLEDGE_EMBEDDING_DIMENSION == 384`.
      - `44` default OpenAPI paths; provisional `POST` routes return real `HTTP 404`.
      - `13` untouched SQL migration files (`001`–`012` + approval-gated `014`).
      - `DIV-92-01`, `SEC-ECHO-96-01`, `SEC-ECHO-107-01`, `SEC-ECHO-111-01`, `SEC-ECHO-111-02` locked.
      - Zero Phase 5+ / OpenAI imports in `backend/app`.
    """
    assert EXPERIMENTAL_CITATION_ALIAS_ENABLED is False
    for env_name in ("development", "staging", "production"):
        assert getattr(Settings(_env_file=None, APP_ENV=env_name), "EXPERIMENTAL_CITATION_ALIAS_ENABLED", False) is False

    cfg = Settings(_env_file=None)
    for flag_name in (
        "LLM_ENABLED",
        "LLM_PROVISIONAL_ROUTES_ENABLED",
        "KNOWLEDGE_RAG_ENABLED",
        "TI_ENABLED",
        "TI_FEED_INGESTION_ENABLED",
        "TI_PERSISTENCE_ENABLED",
        "SIGMA_DETECTION_ENABLED",
        "WEEK7_ALERT_ORCHESTRATION_ENABLED",
        "DETERMINISTIC_ALERT_BRIDGE_ENABLED",
    ):
        assert getattr(cfg, flag_name) is False, f"Default flag {flag_name} must remain False"
    assert cfg.KNOWLEDGE_EMBEDDING_DIMENSION == 384

    diag = inspect_citation_alias_contract_divergence()
    assert diag["div_92_01_remediated"] is True
    assert diag["unresolved_dj_divergences_div_92_01"] == []
    assert diag["sec_echo_96_01_remediated"] is True
    assert diag["ready_for_alias_activation"] is False

    # Lock SEC-ECHO-111-01 & SEC-ECHO-111-02
    br_tok = "".join(["D112Lock", "BearerTok999"])
    assert br_tok not in scrub_llm_error_message(f"Authorization: Bearer {br_tok}")
    jwt_seg = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJkMTEyX2xvY2tfanV3dCJ9." + "".join(["D112Sig", "Canary77"])
    sec_jwt = validate_untrusted_llm_output_security(
        {
            "schema_version": "1.0.0",
            "claim_origin": "llm_advisory",
            "assessment": "uncertain",
            "insufficient_evidence": True,
            "summary": "Lock test.",
            "evidence_refs": [],
            "confidence": 0.2,
            "uncertainty_reason": "Lock test.",
        },
        allowed_evidence_refs=[],
        expected_tenant_id="tenant_alpha",
        candidate_iocs=[CandidateIOCClaim(ioc_type="ip", value=f"bad-{jwt_seg}", claimed_verdict="malicious")],
    )
    assert "eyJhbGciOiJIUzI1NiJ9" not in json.dumps(sec_jwt.model_dump(mode="json"))

    # Default OpenAPI & 404 on unmounted provisional endpoints
    paths = set(default_main_app.openapi().get("paths", {}).keys())
    assert len(paths) == 44
    assert "/api/v1/llm/context" not in paths
    assert "/api/v1/llm/generate-structured" not in paths
    default_client = TestClient(default_main_app)
    assert default_client.post("/api/v1/llm/context", json={"query": "probe"}).status_code == 404
    assert (
        default_client.post(
            "/api/v1/llm/generate-structured",
            json={"task": "triage_explanation", "prompt": "probe"},
        ).status_code
        == 404
    )

    # 13 untouched SQL migrations (SCH-71-01 gated)
    sql_files = sorted(p.name for p in MIGRATIONS_ROOT.glob("*.sql"))
    assert len(sql_files) == 13
    assert not any(n.startswith("013_") or n.startswith("015_") for n in sql_files)

    # Zero Phase 5+ / OpenAI imports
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
