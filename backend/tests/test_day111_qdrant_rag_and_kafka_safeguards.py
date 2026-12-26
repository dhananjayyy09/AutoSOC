"""
AutoSOC — DJ Day 111 Tests: Qdrant Lifecycle, RAG Fail-Closed Integrity & Kafka Safeguards.

Covers all six required Day 111 RAG/Qdrant regression cases (without modifying protected
collections `autosoc_staging_demo_v1` or `autosoc_pranjal_day60_db64d514`) plus the bounded
deadline safeguard on Day 35's `_subscribe_at_latest` helper.
"""

from __future__ import annotations

import asyncio
import time
from typing import Any
from unittest.mock import patch

import pytest
from pydantic import ValidationError

from app.knowledge.contracts import (
    EmbeddingResponse,
    KnowledgeDocumentMetadata,
    QdrantCollectionConfig,
    RAGQueryRequest,
    RAGRetrievalStatusEnum,
)
from app.knowledge.retrieval import RAGRetrievalService
from app.knowledge.storage import QdrantKnowledgeStore
from app.llm.rag_boundary import LLMRagContextBoundary, LLMRagContextRequest
from app.llm.schemas import LLMMessage, LLMGenerationRequest
from app.llm.security_evaluation import validate_untrusted_llm_output_security
from app.services.qdrant_client import QdrantService


class _FixedVecAdapter:
    def __init__(self, dim: int = 384) -> None:
        self.provider_id = f"fixture_{dim}d"
        self.model_name = f"fixture-{dim}d"
        self.vector_size = dim
        self.is_deterministic_fixture = True

    def is_configured(self) -> bool:
        return True

    async def embed_texts(self, texts: Any, timeout_seconds: Any = None) -> EmbeddingResponse:
        vec = [0.0] * self.vector_size
        vec[0] = 1.0
        return EmbeddingResponse(
            provider_id=self.provider_id,
            model_name=self.model_name,
            vector_size=self.vector_size,
            vectors=[vec for _ in texts],
            is_deterministic_fixture=True,
        )


def _make_mock_qdrant(hits: list[Any], *, dim: int = 384) -> Any:
    from types import SimpleNamespace

    class _FakeClient:
        async def get_collections(self) -> Any:
            return SimpleNamespace(collections=[SimpleNamespace(name="autosoc_d111_mock")])

        async def get_collection(self, collection_name: str) -> Any:
            return SimpleNamespace(
                config=SimpleNamespace(
                    params=SimpleNamespace(
                        vectors=SimpleNamespace(size=dim, distance="Cosine")
                    )
                ),
                points_count=len(hits),
            )

        async def search(self, **_: Any) -> list[Any]:
            return list(hits)

        async def query_points(self, **_: Any) -> Any:
            return SimpleNamespace(points=list(hits))

        async def close(self) -> None:
            return None

    return _FakeClient()


def test_day111_qdrant_lifecycle_double_close_and_unavailable_fail_closed() -> None:
    """[MOCKED] Uninitialized & double-closed QdrantService fail closed with zero fallback."""
    svc = QdrantService()
    assert svc.client is None

    async def _run() -> None:
        # Double close is idempotent and leaves diagnostics closed/uninitialized
        await svc.close()
        await svc.close()
        assert svc.client is None
        assert await svc.check_health() is False

        store = QdrantKnowledgeStore(qdrant_svc=svc, timeout_seconds=1.0)
        rag = RAGRetrievalService(
            store=store,
            embedding_adapter=_FixedVecAdapter(384),  # type: ignore[arg-type]
            collection_config=QdrantCollectionConfig(
                collection_name="autosoc_d111_mock", vector_size=384, distance="Cosine"
            ),
            enabled=True,
            require_tenant_scope=True,
        )
        res = await rag.retrieve(RAGQueryRequest(query="ssh", top_k=3), tenant_id="tenant-alpha")
        assert res.status == RAGRetrievalStatusEnum.UNAVAILABLE
        assert res.result_count == 0
        assert res.results == []
        assert "Traceback" not in (res.error_message or "")

    asyncio.run(_run())


def test_day111_rag_empty_retrieval_and_no_fabricated_citations() -> None:
    """[MOCKED/FIXTURE] Empty retrieval yields zero citations and rejects fabricated evidence refs."""
    from types import SimpleNamespace

    qsvc = QdrantService()
    qsvc.client = _make_mock_qdrant([])
    store = QdrantKnowledgeStore(qdrant_svc=qsvc, timeout_seconds=2.0)
    rag = RAGRetrievalService(
        store=store,
        embedding_adapter=_FixedVecAdapter(384),  # type: ignore[arg-type]
        collection_config=QdrantCollectionConfig(
            collection_name="autosoc_d111_mock", vector_size=384, distance="Cosine"
        ),
        enabled=True,
        require_tenant_scope=True,
    )
    boundary = LLMRagContextBoundary(retrieval_service=rag, require_tenant_scope=True)

    async def _run() -> None:
        bundle = await boundary.retrieve_context(
            LLMRagContextRequest(query="zero-match-query", top_k=5),
            tenant_id="tenant-alpha",
        )
        assert bundle.status == RAGRetrievalStatusEnum.EMPTY
        assert bundle.chunks == []
        assert bundle.allowed_evidence_refs == []

        # Fabricated citation against empty allowed refs is rejected fail-closed
        fab = {
            "summary": "Claimed finding",
            "assessment": "malicious",
            "confidence": 0.9,
            "insufficient_evidence": False,
            "evidence_refs": ["rag:curated_soc_kb:fabricated-doc:chunk-0"],
            "mitre_techniques": ["T1110.001"],
            "ioc_claims": [],
            "recommended_next_steps": ["Verify manually"],
        }
        sec = validate_untrusted_llm_output_security(
            fab,
            allowed_evidence_refs=bundle.allowed_evidence_refs,
            expected_tenant_id="tenant-alpha",
        )
        assert sec.valid is False
        assert sec.action_authorization_granted is False
        assert sec.unauthorized_citations_detected

    asyncio.run(_run())


def test_day111_rag_dimension_mismatch_and_tenant_mismatch_fail_closed() -> None:
    """[MOCKED] 768d-vs-384d mismatch and leaked cross-tenant hit both fail closed."""
    from types import SimpleNamespace

    # 1. Dimension mismatch (768d adapter vs 384d collection)
    qsvc_dim = QdrantService()
    qsvc_dim.client = _make_mock_qdrant([], dim=384)
    store_dim = QdrantKnowledgeStore(qdrant_svc=qsvc_dim, timeout_seconds=2.0)
    rag_bad_dim = RAGRetrievalService(
        store=store_dim,
        embedding_adapter=_FixedVecAdapter(768),  # type: ignore[arg-type]
        collection_config=QdrantCollectionConfig(
            collection_name="autosoc_d111_mock", vector_size=384, distance="Cosine"
        ),
        enabled=True,
        require_tenant_scope=True,
    )

    # 2. Compromised backend returning tenant-beta hit for tenant-alpha query
    beta_hit = SimpleNamespace(
        id="30000000-0000-0000-0000-000000000001",
        score=0.95,
        payload={
            "chunk_id": "30000000-0000-0000-0000-000000000001",
            "document_id": "doc-beta-leaked",
            "source_id": "curated_soc_kb",
            "title": "Beta Secret",
            "domain": "threat_playbook",
            "text": "Confidential beta runbook text.",
            "tenant_id": "tenant-beta",
            "chunk_index": 0,
            "total_chunks": 1,
            "collected_at": "2026-12-25T00:00:00Z",
            "is_expired": False,
            "revoked": False,
            "is_untrusted_data": False,
            "collection_version": "1.0.0",
            "schema_version": "1.0.0",
            "mitre_tactics": [],
            "mitre_techniques": [],
            "ioc_refs": [],
            "tags": [],
        },
    )
    qsvc_leak = QdrantService()
    qsvc_leak.client = _make_mock_qdrant([beta_hit], dim=384)
    store_leak = QdrantKnowledgeStore(qdrant_svc=qsvc_leak, timeout_seconds=2.0)
    rag_leak = RAGRetrievalService(
        store=store_leak,
        embedding_adapter=_FixedVecAdapter(384),  # type: ignore[arg-type]
        collection_config=QdrantCollectionConfig(
            collection_name="autosoc_d111_mock", vector_size=384, distance="Cosine"
        ),
        enabled=True,
        require_tenant_scope=True,
    )

    async def _run() -> None:
        r_dim = await rag_bad_dim.retrieve(RAGQueryRequest(query="ssh", top_k=3), tenant_id="tenant-alpha")
        assert r_dim.status == RAGRetrievalStatusEnum.ERROR
        assert r_dim.result_count == 0
        assert r_dim.diagnostic_code == "embedding_dimension_mismatch"

        r_leak = await rag_leak.retrieve(RAGQueryRequest(query="ssh", top_k=3), tenant_id="tenant-alpha")
        assert r_leak.status in (RAGRetrievalStatusEnum.EMPTY, RAGRetrievalStatusEnum.ERROR)
        assert r_leak.result_count == 0
        assert r_leak.results == []

    asyncio.run(_run())


def test_day111_invalid_evidence_metadata_rejected_fail_closed() -> None:
    """[FIXTURE] Missing tenant, NUL bytes, non-bool lifecycle flags, and bad timestamps fail closed."""
    base_meta: dict[str, Any] = {
        "source_id": "curated_soc_kb",
        "title": "Valid Playbook",
        "domain": "threat_playbook",
        "tenant_id": "tenant-alpha",
        "collected_at": "2026-12-25T00:00:00Z",
        "is_expired": False,
        "revoked": False,
        "is_untrusted_data": False,
    }
    assert KnowledgeDocumentMetadata(**base_meta).tenant_id == "tenant-alpha"

    for bad_override in (
        {"tenant_id": ""},
        {"tenant_id": "../tenant-beta"},
        {"title": "bad\x00title"},
        {"is_expired": "false"},
        {"revoked": 0},
        {"collected_at": "not-a-timestamp"},
    ):
        cand = {**base_meta, **bad_override}
        with pytest.raises((ValidationError, ValueError)):
            KnowledgeDocumentMetadata(**cand)


def test_day111_kafka_subscribe_at_latest_respects_deadline_safeguard() -> None:
    """[MOCKED] Day 35 `_subscribe_at_latest` aborts cleanly at deadline instead of hanging."""
    from tests.test_day35_week5_verification import _subscribe_at_latest

    class _StuckConsumer:
        def subscribe(self, topics: list[str]) -> None:
            return None

        def poll(self, timeout: float = 0.25) -> None:
            time.sleep(0.05)
            return None

        def assignment(self) -> list[Any]:
            return []

    start = time.monotonic()
    with pytest.raises(AssertionError, match="Timed out waiting for Kafka partition assignment"):
        asyncio.run(
            _subscribe_at_latest(
                _StuckConsumer(),
                ["autosoc.raw.sysmon"],
                deadline_seconds=0.35,
                per_call_timeout_seconds=1.0,
            )
        )
    assert (time.monotonic() - start) < 3.0
