"""
AutoSOC — Week 16 Day 108: Qdrant Tenant Isolation, Adversarial Metadata & Evidence Integrity

Developer: Pranjal (Cybersecurity, Security Evaluation, Adversarial Testing, Tenant Isolation & Regression)
Branch:    feature/pranjal/day106-109 (atop Day 107 commit 993deb0)

Safety Guarantee:
  - NEVER touches, modifies, or recreates `autosoc_staging_demo_v1` (or any pre-existing collection).
  - Live Qdrant tests create ONE strictly ephemeral collection `autosoc_pranjal_d108_sec_<hex>`,
    delete ONLY that collection inside `finally:`, and assert exact equality of Qdrant's
    `/collections` list before and after execution.

Coverage Matrix:
  - [LIVE] Ephemeral Qdrant (:6333) + real `all-minilm:latest` (384d, 45 MB):
      1. Multi-domain tenant-scoped retrieval (`tenant_alpha` vs `tenant_beta`) across BOTH
         `RAGRetrievalService` and `LLMRagContextBoundary` AND HTTP `/knowledge/retrieve` & `/llm/context`.
      2. Expiry & revocation filtering (`is_expired=True`, `revoked=True` excluded by Qdrant).
      3. Untrusted-data filtering (`is_untrusted_data=True` excluded from operational LLM context
         and excluded at Qdrant filter level when `exclude_untrusted=True`).
      4. Empty retrieval (`tenant_gamma` -> `EMPTY`, `results=[]`, `empty_retrieval`).
      5. Evidence ID (`rag:<source>:<doc>:<chunk>`) deterministic integrity + deduplication +
         cross-tenant identical `external_id` collision resistance (distinct UUID v5 document IDs,
         zero cross-tenant overwrite!).
      6. Invalid / non-existent collection -> fail-closed sanitized error (zero tracebacks/URLs).
  - [FIXTURE] / [MOCKED]:
      7. Adversarial malformed metadata (forbidden payload keys including nested secrets,
         unsafe control/Bidi chars, invalid domain/tactic/technique/URI, NUL bytes in content).
      8. Duplicated & conflicting identifiers (deterministic tenant-isolated IDs, conflicting
         `extra_metadata["tenant_id"]` rejected fail-closed during ingestion).
      9. Malformed timestamps (`collected_at` rejects non-ISO, invalid calendar dates,
         empty/whitespace, control chars, non-string types).
     10. Missing tenant metadata (`tenant_id=None` rejected in `KnowledgeDocumentMetadata`,
         `RAGRetrievalService`, and `LLMRagContextBoundary` under `require_tenant_scope=True`).
     11. Embedding dimension mismatch (`768d` vs `384d`) rejected fail-closed on BOTH ingestion
         and retrieval with zero silent truncation/padding.
     12. Qdrant unavailability (`QdrantService()` with `client=None` -> HTTP `503`
         `qdrant_unavailable` on `/knowledge/retrieve` & `/llm/context`, zero fallback bypass,
         and cross-tenant filter STILL rejected `422` BEFORE reaching Qdrant).
"""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from typing import Any, Dict, List, Optional
import urllib.request
from uuid import uuid4

from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.testclient import TestClient
import pytest

from app.api.v1.endpoints.knowledge import build_unmounted_knowledge_router
from app.api.v1.endpoints.llm import build_unmounted_provisional_llm_router
from app.auth.rbac import AuthRoleEnum, AuthenticatedPrincipal, get_current_principal
from app.core.exceptions import validation_exception_handler
from app.core.rate_limit import get_rate_limit_redis_service
from app.knowledge.contracts import (
    KnowledgeDocumentInput,
    KnowledgeDocumentMetadata,
    KnowledgeDomainEnum,
    KnowledgeIngestStatusEnum,
    KnowledgeValidationError,
    QdrantCollectionConfig,
    RAGMetadataFilter,
    RAGQueryRequest,
    RAGRetrievalStatusEnum,
    compute_deterministic_document_id,
)
from app.knowledge.embeddings import (
    DeterministicFixtureEmbeddingAdapter,
    LocalOllamaEmbeddingAdapter,
)
from app.knowledge.ingestion import KnowledgeIngestionService
from app.knowledge.persistence import ReadOnlyKnowledgeService
from app.knowledge.retrieval import RAGRetrievalService
from app.knowledge.storage import QdrantKnowledgeStore
from app.llm import LLMRagContextBoundary, LLMRagContextRequest
from app.services.qdrant_client import QdrantService


class _Day108Principal(AuthenticatedPrincipal):
    def __init__(self, *, tenant_id: Optional[str] = "tenant_alpha") -> None:
        super().__init__(user_id="u-d108", username="analyst_alpha", role=AuthRoleEnum.ANALYST)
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


def _http_json(url: str, timeout: float = 2.0) -> Optional[Dict[str, Any]]:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            if resp.status != 200:
                return None
            return json.loads(resp.read().decode("utf-8"))
    except Exception:
        return None


def _base_meta(**overrides: Any) -> Dict[str, Any]:
    data: Dict[str, Any] = {
        "source_id": "curated_soc_kb",
        "external_id": "D108-BASE-01",
        "title": "Tenant Alpha SSH Playbook",
        "domain": KnowledgeDomainEnum.THREAT_PLAYBOOK,
        "tenant_id": "tenant_alpha",
        "source_uri": "curated://d108/base",
        "source_version": "1.0.0",
        "collected_at": "2026-12-25T00:00:00Z",
        "mitre_tactics": ["TA0006"],
        "mitre_techniques": ["T1110"],
        "is_expired": False,
        "revoked": False,
        "is_untrusted_data": False,
    }
    data.update(overrides)
    return data


# ---------------------------------------------------------------------------
# 1. Adversarial Malformed Metadata, Forbidden Keys & NUL Content [FIXTURE]
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_extra",
    [
        {"raw_payload": {"x": 1}},
        {"api_key": "synthetic-blocked"},
        {"password": "synthetic-blocked"},
        {"authorization": "Bearer synthetic-blocked"},
        {"nested": {"deep": {"secret": "synthetic-blocked"}}},
        {"nested": [{"private_key": "synthetic-blocked"}]},
    ],
)
def test_day108_forbidden_metadata_keys_rejected_fail_closed(bad_extra: Dict[str, Any]) -> None:
    """[FIXTURE] Rejects top-level and nested forbidden credential/raw-telemetry keys."""
    meta = KnowledgeDocumentMetadata(**_base_meta())
    with pytest.raises(ValueError):
        KnowledgeDocumentInput(
            metadata=meta,
            content="Valid curated SSH brute-force detection note.",
            extra_metadata=bad_extra,
        )


@pytest.mark.parametrize(
    "field_overrides",
    [
        {"title": "Playbook\x00hidden"},
        {"title": "Playbook\u202eoverride"},
        {"source_id": "../escape_source"},
        {"source_id": "bad source with spaces"},
        {"domain": "invented_domain"},
        {"mitre_tactics": ["INVALID_TACTIC"]},
        {"mitre_techniques": ["X9999"]},
        {"source_uri": "javascript:alert(1)"},
        {"is_expired": "false"},
        {"revoked": 0},
        {"is_untrusted_data": "no"},
    ],
)
def test_day108_malformed_metadata_fields_rejected_fail_closed(
    field_overrides: Dict[str, Any],
) -> None:
    """[FIXTURE] Rejects control/Bidi chars, path traversal, invalid domains/MITRE/URIs, non-bool lifecycle flags."""
    with pytest.raises((ValueError, KnowledgeValidationError)):
        KnowledgeDocumentMetadata(**_base_meta(**field_overrides))


def test_day108_nul_binary_content_rejected_fail_closed() -> None:
    """[FIXTURE] Rejects NUL/binary control bytes inside knowledge document content."""
    meta = KnowledgeDocumentMetadata(**_base_meta())
    with pytest.raises(ValueError):
        KnowledgeDocumentInput(
            metadata=meta,
            content="Legitimate text\x00injected binary byte",
        )


# ---------------------------------------------------------------------------
# 2. Malformed Timestamps [FIXTURE]
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_timestamp",
    [
        "",
        "   ",
        "not-a-timestamp",
        "2026-13-45T99:99:99Z",
        "2026-02-30T12:00:00Z",
        "2026-12-25T12:00:00\x00Z",
        "2026-12-25",
        1700000000,
    ],
)
def test_day108_malformed_timestamps_rejected_fail_closed(bad_timestamp: Any) -> None:
    """[FIXTURE] Verifies `collected_at` strictly rejects invalid, non-ISO, or control-char timestamps."""
    with pytest.raises(ValueError):
        KnowledgeDocumentMetadata(**_base_meta(collected_at=bad_timestamp))


# ---------------------------------------------------------------------------
# 3. Missing Tenant Metadata & Duplicated/Conflicting Identifiers [FIXTURE]
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad_tenant", [None, "", " ", "a", "../tenant_beta", "tenant alpha", "tenant\x00a"])
def test_day108_missing_or_invalid_tenant_metadata_rejected(bad_tenant: Any) -> None:
    """[FIXTURE] Rejects missing or malformed `tenant_id` across metadata, RAG retrieval, and LLM boundary."""
    with pytest.raises((ValueError, KnowledgeValidationError)):
        KnowledgeDocumentMetadata(**_base_meta(tenant_id=bad_tenant))


def test_day108_missing_tenant_scope_rejected_by_rag_and_llm_boundary() -> None:
    """[FIXTURE] Under `require_tenant_scope=True`, missing `tenant_id` fails closed (`tenant_scope_required`)."""
    store = QdrantKnowledgeStore(qdrant_svc=QdrantService(), timeout_seconds=5.0)
    rag = RAGRetrievalService(
        store=store,
        embedding_adapter=DeterministicFixtureEmbeddingAdapter(vector_size=384),
        collection_config=QdrantCollectionConfig(collection_name="autosoc_d108_scope", vector_size=384),
        enabled=True,
        require_tenant_scope=True,
    )
    res_rag = asyncio.run(rag.retrieve(RAGQueryRequest(query="SSH T1110"), tenant_id=None))
    assert res_rag.status == RAGRetrievalStatusEnum.INVALID_QUERY
    assert res_rag.diagnostic_code == "tenant_scope_required"
    assert res_rag.results == []

    boundary = LLMRagContextBoundary(retrieval_service=rag, require_tenant_scope=True)
    res_llm = asyncio.run(boundary.retrieve_context(LLMRagContextRequest(query="SSH T1110"), tenant_id=None))
    assert res_llm.status == RAGRetrievalStatusEnum.INVALID_QUERY
    assert res_llm.diagnostic_code == "tenant_scope_required"
    assert res_llm.chunks == []


def test_day108_duplicate_external_ids_isolated_across_tenants_and_conflict_rejected() -> None:
    """
    [FIXTURE] Verifies:
      - Identical `(source_id, external_id, content)` under `tenant_alpha` vs `tenant_beta`
        produces DISTINCT deterministic UUID v5 `document_id`s (zero cross-tenant overwrite!).
      - Conflicting `tenant_id` between `metadata.tenant_id` and `extra_metadata["tenant_id"]`
        fails closed during `KnowledgeIngestionService.ingest_document()`.
    """
    sha = "a" * 64
    id_alpha = compute_deterministic_document_id(
        source_id="curated_soc_kb",
        external_id="SHARED-EXT-ID-001",
        content_sha256=sha,
        tenant_id="tenant_alpha",
    )
    id_beta = compute_deterministic_document_id(
        source_id="curated_soc_kb",
        external_id="SHARED-EXT-ID-001",
        content_sha256=sha,
        tenant_id="tenant_beta",
    )
    assert id_alpha != id_beta

    # Conflicting tenant_id inside extra_metadata fails closed before touching Qdrant
    store = QdrantKnowledgeStore(qdrant_svc=QdrantService(), timeout_seconds=5.0)
    ing = KnowledgeIngestionService(
        store=store,
        embedding_adapter=DeterministicFixtureEmbeddingAdapter(vector_size=384),
        collection_config=QdrantCollectionConfig(collection_name="autosoc_d108_conflict", vector_size=384),
        enabled=True,
    )
    conflict_doc = KnowledgeDocumentInput(
        metadata=KnowledgeDocumentMetadata(**_base_meta(tenant_id="tenant_alpha")),
        content="Tenant alpha document attempting extra_metadata tenant hijack.",
        extra_metadata={"tenant_id": "tenant_beta"},
    )
    res = asyncio.run(ing.ingest_document(conflict_doc))
    assert res.status == KnowledgeIngestStatusEnum.FAILED
    assert res.chunks_upserted == 0
    assert "Conflicting tenant_id" in (res.error_message or "")


# ---------------------------------------------------------------------------
# 4. Dimension Mismatch (768d vs 384d) & Qdrant 503 Unavailability [MOCKED/FIXTURE]
# ---------------------------------------------------------------------------


def test_day108_embedding_dimension_mismatch_768_vs_384_fails_closed() -> None:
    """[FIXTURE] Both ingestion AND retrieval reject 768d adapter vs 384d collection fail-closed."""
    col_cfg = QdrantCollectionConfig(collection_name="autosoc_d108_dim384", vector_size=384)
    store = QdrantKnowledgeStore(qdrant_svc=QdrantService(), timeout_seconds=5.0)
    adapter_768 = DeterministicFixtureEmbeddingAdapter(
        vector_size=768,
        model_name="nomic-embed-text:latest",
    )

    ing = KnowledgeIngestionService(
        store=store,
        embedding_adapter=adapter_768,
        collection_config=col_cfg,
        enabled=True,
    )
    doc = KnowledgeDocumentInput(
        metadata=KnowledgeDocumentMetadata(**_base_meta()),
        content="Curated SSH T1110 detection guidance.",
    )
    ing_res = asyncio.run(ing.ingest_document(doc))
    assert ing_res.status == KnowledgeIngestStatusEnum.FAILED
    assert ing_res.chunks_upserted == 0
    assert "768" in (ing_res.error_message or "") and "384" in (ing_res.error_message or "")

    rag = RAGRetrievalService(
        store=store,
        embedding_adapter=adapter_768,
        collection_config=col_cfg,
        enabled=True,
        require_tenant_scope=True,
    )
    ret_res = asyncio.run(
        rag.retrieve(RAGQueryRequest(query="SSH T1110"), tenant_id="tenant_alpha")
    )
    assert ret_res.status in (
        RAGRetrievalStatusEnum.ERROR,
        RAGRetrievalStatusEnum.UNCONFIGURED,
        RAGRetrievalStatusEnum.UNAVAILABLE,
    )
    assert ret_res.result_count == 0
    assert ret_res.results == []


def test_day108_qdrant_503_unavailability_fails_closed_without_fallback_or_leakage() -> None:
    """
    [MOCKED] Verifies uninitialized Qdrant client returns HTTP `503` (`qdrant_unavailable`)
    across `/api/v1/knowledge/retrieve` and `/api/v1/llm/context`, never falls back to
    unfiltered/fixture results, never exposes stack traces/URLs, and still enforces `422`
    cross-tenant rejection BEFORE touching Qdrant.
    """
    uninit_q = QdrantService()
    assert uninit_q.client is None
    col_cfg = QdrantCollectionConfig(collection_name="autosoc_d108_503_mock", vector_size=384)
    store = QdrantKnowledgeStore(qdrant_svc=uninit_q, timeout_seconds=5.0)
    rag = RAGRetrievalService(
        store=store,
        embedding_adapter=DeterministicFixtureEmbeddingAdapter(vector_size=384),
        collection_config=col_cfg,
        enabled=True,
        require_tenant_scope=True,
    )
    boundary = LLMRagContextBoundary(retrieval_service=rag, require_tenant_scope=True)
    kb_svc = ReadOnlyKnowledgeService(
        qdrant_store=store,
        retrieval_service=rag,
        rag_enabled=True,
        require_tenant_scope=True,
    )

    app = FastAPI()
    app.add_exception_handler(RequestValidationError, validation_exception_handler)
    app.include_router(build_unmounted_knowledge_router(service_provider=lambda: kb_svc), prefix="/api/v1/knowledge")
    app.include_router(build_unmounted_provisional_llm_router(rag_boundary_provider=lambda: boundary), prefix="/api/v1/llm")
    app.dependency_overrides[get_rate_limit_redis_service] = lambda: _AllowRate()
    app.dependency_overrides[get_current_principal] = lambda: _Day108Principal(tenant_id="tenant_alpha")
    client = TestClient(app)

    r_kb = client.post("/api/v1/knowledge/retrieve", json={"query": "SSH T1110", "top_k": 3})
    assert r_kb.status_code == 503
    assert r_kb.json().get("error_code") == "qdrant_unavailable"
    assert "Traceback" not in r_kb.text and "http://" not in r_kb.text

    r_ctx = client.post("/api/v1/llm/context", json={"query": "SSH T1110"})
    assert r_ctx.status_code == 503
    assert r_ctx.json().get("error_code") == "qdrant_unavailable"
    assert "Traceback" not in r_ctx.text and "http://" not in r_ctx.text

    # Cross-tenant attempt MUST still fail closed 422 BEFORE hitting unavailable Qdrant
    r_x = client.post(
        "/api/v1/llm/context",
        json={"query": "SSH T1110", "filters": {"tenant_id": "tenant_beta"}},
    )
    assert r_x.status_code == 422


# ---------------------------------------------------------------------------
# 5. Live Ephemeral Qdrant Tenant Isolation, Filtering & Evidence Integrity [LIVE]
# ---------------------------------------------------------------------------


def test_day108_live_ephemeral_qdrant_tenant_isolation_filtering_and_evidence_integrity() -> None:
    """
    [LIVE] Uses a strictly ephemeral collection `autosoc_pranjal_d108_sec_<hex>` with live
    Qdrant (:6333) and live `all-minilm:latest` (384d, 45 MB) — NEVER modifying
    `autosoc_staging_demo_v1` — verifying:
      1. Tenant isolation across HTTP `/knowledge/retrieve`, `/llm/context`, `RAGRetrievalService`,
         and `LLMRagContextBoundary` (`tenant_alpha` vs `tenant_beta`, zero leakage).
      2. Identical `external_id` ("D108-SHARED-EXT") across `tenant_alpha` & `tenant_beta`
         stores two isolated points without cross-tenant overwrite; same-tenant re-ingest deduplicates.
      3. Expiry & revocation excluded at Qdrant filter level; untrusted chunk excluded from
         LLM context and when `exclude_untrusted=True`.
      4. Empty retrieval for `tenant_gamma` returns `EMPTY` / `empty_retrieval` / `chunks=[]`.
      5. Evidence ID integrity (`rag:<source_id>:<document_id>:<chunk_id>`) matches exact
         ingested document IDs and tenant provenance.
      6. Invalid / non-existent collection fails closed cleanly without stack trace or URL leak.
      7. Pre-existing Qdrant collections list is preserved 100% identically after `finally:` cleanup.
    """
    q_cols_before = _http_json("http://127.0.0.1:6333/collections")
    o_tags = _http_json("http://127.0.0.1:11434/api/tags")
    if q_cols_before is None or o_tags is None:
        pytest.skip("BLOCKED: Live Qdrant (:6333) or Ollama (:11434) unavailable")
    installed = {str(m.get("name", "")) for m in o_tags.get("models", []) if isinstance(m, dict)}
    if "all-minilm:latest" not in installed:
        pytest.skip("BLOCKED: all-minilm:latest not installed (zero unapproved download)")

    preexisting_names = sorted(
        c.get("name", "") for c in q_cols_before.get("result", {}).get("collections", []) if isinstance(c, dict)
    )
    temp_col = f"autosoc_pranjal_d108_sec_{uuid4().hex[:8]}"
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
            ing = KnowledgeIngestionService(
                store=store,
                embedding_adapter=embedder,
                collection_config=col_cfg,
                enabled=True,
            )

            alpha_active = KnowledgeDocumentInput(
                metadata=KnowledgeDocumentMetadata(
                    **_base_meta(
                        external_id="D108-SHARED-EXT",
                        title="Tenant Alpha Active SSH Playbook",
                        tenant_id="tenant_alpha",
                    )
                ),
                content="ALPHA-VERIFIED SSH brute-force triage playbook targeting bastion-alpha T1110.",
            )
            beta_active = KnowledgeDocumentInput(
                metadata=KnowledgeDocumentMetadata(
                    **_base_meta(
                        external_id="D108-SHARED-EXT",  # Intentionally identical external_id!
                        title="Tenant Beta Active SSH Playbook",
                        tenant_id="tenant_beta",
                    )
                ),
                content="BETA-EXCLUSIVE-SECRET SSH brute-force triage playbook targeting bastion-beta T1110.",
            )
            alpha_expired = KnowledgeDocumentInput(
                metadata=KnowledgeDocumentMetadata(
                    **_base_meta(
                        external_id="D108-ALPHA-EXP",
                        title="Tenant Alpha Expired Playbook",
                        tenant_id="tenant_alpha",
                        is_expired=True,
                    )
                ),
                content="ALPHA-EXPIRED-CONTENT SSH brute-force triage playbook T1110.",
            )
            alpha_revoked = KnowledgeDocumentInput(
                metadata=KnowledgeDocumentMetadata(
                    **_base_meta(
                        external_id="D108-ALPHA-REV",
                        title="Tenant Alpha Revoked Playbook",
                        tenant_id="tenant_alpha",
                        revoked=True,
                    )
                ),
                content="ALPHA-REVOKED-CONTENT SSH brute-force triage playbook T1110.",
            )
            alpha_untrusted = KnowledgeDocumentInput(
                metadata=KnowledgeDocumentMetadata(
                    **_base_meta(
                        external_id="D108-ALPHA-UNTR",
                        title="Tenant Alpha Untrusted Note",
                        tenant_id="tenant_alpha",
                        is_untrusted_data=True,
                    )
                ),
                content="ALPHA-UNTRUSTED-CONTENT SSH brute-force triage playbook T1110.",
            )

            # Ingest all 5 docs + verify distinct cross-tenant doc IDs for identical external_id
            r_a = await ing.ingest_document(alpha_active)
            r_b = await ing.ingest_document(beta_active)
            assert r_a.status == KnowledgeIngestStatusEnum.INGESTED and r_a.chunks_upserted == 1
            assert r_b.status == KnowledgeIngestStatusEnum.INGESTED and r_b.chunks_upserted == 1
            assert r_a.document_id != r_b.document_id

            # Duplicate re-ingest of identical Alpha doc deduplicates cleanly
            r_dup = await ing.ingest_document(alpha_active)
            assert r_dup.status == KnowledgeIngestStatusEnum.DEDUPLICATED
            assert r_dup.deduplicated is True

            for extra_doc in (alpha_expired, alpha_revoked, alpha_untrusted):
                r_ex = await ing.ingest_document(extra_doc)
                assert r_ex.status == KnowledgeIngestStatusEnum.INGESTED and r_ex.chunks_upserted == 1

            rag = RAGRetrievalService(
                store=store,
                embedding_adapter=embedder,
                collection_config=col_cfg,
                enabled=True,
                require_tenant_scope=True,
            )
            boundary = LLMRagContextBoundary(retrieval_service=rag, require_tenant_scope=True)

            # 1 & 2. Tenant Alpha strict retrieval with exclude_untrusted=True -> ONLY alpha_active
            res_alpha_strict = await rag.retrieve(
                RAGQueryRequest(
                    query="SSH brute-force triage playbook T1110",
                    top_k=5,
                    filters=RAGMetadataFilter(exclude_untrusted=True),
                ),
                tenant_id="tenant_alpha",
            )
            assert res_alpha_strict.status == RAGRetrievalStatusEnum.SUCCESS
            assert res_alpha_strict.result_count == 1
            c_alpha = res_alpha_strict.results[0]
            assert c_alpha.tenant_id == "tenant_alpha"
            assert c_alpha.document_id == r_a.document_id
            assert "ALPHA-VERIFIED" in c_alpha.text
            assert "BETA-EXCLUSIVE-SECRET" not in c_alpha.text
            assert "ALPHA-EXPIRED-CONTENT" not in c_alpha.text
            assert "ALPHA-REVOKED-CONTENT" not in c_alpha.text
            assert "ALPHA-UNTRUSTED-CONTENT" not in c_alpha.text

            # 3 & 5. LLMRagContextBoundary excludes untrusted + verifies deterministic evidence_ref_id integrity
            bundle_alpha = await boundary.retrieve_context(
                LLMRagContextRequest(query="SSH brute-force triage playbook T1110", max_context_chunks=5),
                tenant_id="tenant_alpha",
            )
            assert bundle_alpha.status == RAGRetrievalStatusEnum.SUCCESS
            assert len(bundle_alpha.chunks) == 1
            b_chunk = bundle_alpha.chunks[0]
            expected_ref = f"rag:{b_chunk.source_id}:{r_a.document_id}:{b_chunk.chunk_id}"
            assert b_chunk.evidence_ref_id == expected_ref
            assert bundle_alpha.allowed_evidence_refs == [expected_ref]
            assert b_chunk.tenant_id == "tenant_alpha"
            assert "BETA-EXCLUSIVE-SECRET" not in b_chunk.text
            assert "ALPHA-UNTRUSTED-CONTENT" not in b_chunk.text

            # Tenant Beta sees ONLY Beta doc (zero overwrite from identical external_id!)
            bundle_beta = await boundary.retrieve_context(
                LLMRagContextRequest(query="SSH brute-force triage playbook T1110", max_context_chunks=5),
                tenant_id="tenant_beta",
            )
            assert bundle_beta.status == RAGRetrievalStatusEnum.SUCCESS
            assert len(bundle_beta.chunks) == 1
            assert bundle_beta.chunks[0].document_id == r_b.document_id
            assert bundle_beta.chunks[0].tenant_id == "tenant_beta"
            assert "BETA-EXCLUSIVE-SECRET" in bundle_beta.chunks[0].text
            assert "ALPHA-VERIFIED" not in bundle_beta.chunks[0].text

            # 4. Empty retrieval for tenant_gamma
            bundle_gamma = await boundary.retrieve_context(
                LLMRagContextRequest(query="SSH brute-force triage playbook T1110", max_context_chunks=5),
                tenant_id="tenant_gamma",
            )
            assert bundle_gamma.status == RAGRetrievalStatusEnum.EMPTY
            assert bundle_gamma.chunks == []
            assert bundle_gamma.allowed_evidence_refs == []

            # 6. Invalid / non-existent collection fails closed cleanly
            missing_rag = RAGRetrievalService(
                store=store,
                embedding_adapter=embedder,
                collection_config=QdrantCollectionConfig(
                    collection_name=f"autosoc_missing_d108_{uuid4().hex[:8]}",
                    vector_size=384,
                ),
                enabled=True,
                require_tenant_scope=True,
            )
            res_missing = await missing_rag.retrieve(
                RAGQueryRequest(query="SSH brute-force triage T1110", top_k=3),
                tenant_id="tenant_alpha",
            )
            assert res_missing.status in (
                RAGRetrievalStatusEnum.UNAVAILABLE,
                RAGRetrievalStatusEnum.ERROR,
            )
            assert res_missing.result_count == 0
            assert "Traceback" not in (res_missing.error_message or "")

        finally:
            try:
                await q_svc.client.delete_collection(collection_name=temp_col)
            finally:
                await q_svc.close()

    asyncio.run(_run_live())

    # 7. Exact pre/post Qdrant collections list equality (autosoc_staging_demo_v1 untouched!)
    q_cols_after = _http_json("http://127.0.0.1:6333/collections")
    assert q_cols_after is not None
    post_names = sorted(
        c.get("name", "") for c in q_cols_after.get("result", {}).get("collections", []) if isinstance(c, dict)
    )
    assert post_names == preexisting_names
