"""
AutoSOC — DJ Day 108 Qdrant Lifespan & RAG Reliability Verification.

Verifies real FastAPI startup/shutdown lifecycle, uninitialized 503 fail-closed behavior,
configured 384d `all-minilm:latest` embeddings, 768d mismatch rejection, tenant/expiry/
revocation/trust filtering, empty-retrieval honesty, context eligibility, truncation
diagnostics, and strict preservation of pre-existing Qdrant collections.
"""

from __future__ import annotations

import asyncio
import json
import urllib.request
import uuid
from typing import Any

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api.v1.endpoints import knowledge as kn_ep
from app.auth.rbac import AuthRoleEnum, AuthenticatedPrincipal, get_current_principal
from app.core.config import Settings
from app.core.rate_limit import get_rate_limit_redis_service
from app.knowledge.contracts import (
    EmbeddingResponse,
    QdrantCollectionConfig,
    RAGQueryRequest,
    RAGRetrievalStatusEnum,
)
from app.knowledge.embeddings import LocalOllamaEmbeddingAdapter
from app.knowledge.persistence import ReadOnlyKnowledgeService
from app.knowledge.retrieval import RAGRetrievalService
from app.knowledge.storage import QdrantKnowledgeStore
from app.llm.rag_boundary import LLMRagContextBoundary, LLMRagContextRequest
from app.services.qdrant_client import QdrantService, qdrant_service as global_qsvc
from app.services.redis_client import RedisRateLimitOutcome


class _AllowAllLimiter:
    async def check_rate_limit(
        self, scope_key: str, *, limit: int, window_seconds: int = 60, **_: Any
    ) -> RedisRateLimitOutcome:
        return RedisRateLimitOutcome(allowed=True, checked=True, remaining=limit)


class _Bad768Adapter:
    provider_id = "fixture_bad_768d"
    model_name = "fixture-768d"
    vector_size = 768
    is_deterministic_fixture = True

    def is_configured(self) -> bool:
        return True

    async def embed_texts(self, texts: Any, timeout_seconds: Any = None) -> EmbeddingResponse:
        return EmbeddingResponse(
            provider_id="fixture_bad_768d",
            model_name="fixture-768d",
            vector_size=768,
            vectors=[[0.01] * 768 for _ in texts],
            is_deterministic_fixture=True,
        )


def _qreq(path: str, method: str = "GET", body: Any = None) -> Any:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(
        "http://127.0.0.1:6333" + path,
        data=data,
        headers={"Content-Type": "application/json"} if data else {},
        method=method,
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def test_day108_missing_qdrant_client_returns_safe_503_and_unconfigured_status() -> None:
    """[MOCKED/STATIC] Uninitialized QdrantService fails closed with HTTP 503 and zero fallback."""
    uninit = QdrantService()
    assert uninit.client is None
    store = QdrantKnowledgeStore(qdrant_svc=uninit, timeout_seconds=2.0)

    class _FastVec:
        provider_id = "fixture_384d"
        model_name = "fixture-384d"
        vector_size = 384
        is_deterministic_fixture = True

        def is_configured(self) -> bool:
            return True

        async def embed_texts(self, texts: Any, timeout_seconds: Any = None) -> EmbeddingResponse:
            v = [0.0] * 384
            v[0] = 1.0
            return EmbeddingResponse(
                provider_id="fixture_384d",
                model_name="fixture-384d",
                vector_size=384,
                vectors=[v for _ in texts],
                is_deterministic_fixture=True,
            )

    svc = RAGRetrievalService(
        store=store,
        embedding_adapter=_FastVec(),  # type: ignore[arg-type]
        collection_config=QdrantCollectionConfig(
            collection_name="autosoc_uninit_d108", vector_size=384, distance="Cosine"
        ),
        enabled=True,
        require_tenant_scope=True,
    )
    res = asyncio.run(svc.retrieve(RAGQueryRequest(query="ssh", top_k=3), tenant_id="tenant-alpha"))
    assert res.status == RAGRetrievalStatusEnum.UNAVAILABLE
    assert res.result_count == 0
    assert res.results == []
    assert "Traceback" not in (res.error_message or "")

    # Verify real FastAPI HTTP endpoint maps uninitialized client cleanly to safe 503 + non-healthy status
    ro_service = ReadOnlyKnowledgeService(
        qdrant_store=store,
        retrieval_service=svc,
        rag_enabled=True,
        settings=Settings(_env_file=None, KNOWLEDGE_RAG_ENABLED=True),
        require_tenant_scope=True,
    )
    app = FastAPI()
    app.include_router(
        kn_ep.build_unmounted_knowledge_router(service_provider=lambda: ro_service),
        prefix="/api/v1/knowledge",
    )
    app.dependency_overrides[get_current_principal] = lambda: AuthenticatedPrincipal(
        user_id="dj-d108", username="dj_analyst", role=AuthRoleEnum.ANALYST, tenant_id="tenant-alpha"
    )
    app.dependency_overrides[get_rate_limit_redis_service] = lambda: _AllowAllLimiter()
    with TestClient(app) as client:
        r_ret = client.post("/api/v1/knowledge/retrieve", json={"query": "ssh", "top_k": 3})
        assert r_ret.status_code == 503
        ret_body = r_ret.json()
        assert ret_body.get("error_code")
        assert "Traceback" not in r_ret.text
        r_stat = client.get("/api/v1/knowledge/status")
        assert r_stat.status_code == 200
        stat_body = r_stat.json()
        assert stat_body.get("overall_state") != "healthy"
        assert "Traceback" not in r_stat.text


def test_day108_live_fastapi_lifespan_connect_and_shutdown_cleanup() -> None:
    """[LIVE] Real FastAPI lifespan connects qdrant_service (healthy) and cleanly shuts down."""
    from main import create_app

    pre_cols = sorted(c["name"] for c in _qreq("/collections")["result"]["collections"])
    app = create_app()
    with TestClient(app) as client:
        assert global_qsvc.client is not None
        r_health = client.get("/ready")
        assert r_health.status_code in (200, 503)
        payload = r_health.json()
        readiness = payload if r_health.status_code == 200 else payload.get("detail", {})
        assert readiness.get("qdrant") is True
    assert global_qsvc.client is None
    # After lifespan exit, post-check pre-existing collections remain untouched
    post_cols = sorted(c["name"] for c in _qreq("/collections")["result"]["collections"])
    assert pre_cols == post_cols


def test_day108_live_isolated_qdrant_rag_filtering_384d_768d_and_truncation() -> None:
    """
    [LIVE] Isolated temporary Qdrant collection using real `all-minilm:latest` 384d vectors.
    Preserves all pre-existing collections (`autosoc_staging_demo_v1`, etc.) untouched.
    """
    pre_cols = sorted(c["name"] for c in _qreq("/collections")["result"]["collections"])
    tmp_name = f"autosoc_dj108_rag_tmp_{uuid.uuid4().hex[:8]}"

    async def _run() -> None:
        qsvc = QdrantService()
        await qsvc.connect()
        try:
            emb = LocalOllamaEmbeddingAdapter(
                base_url="http://127.0.0.1:11434",
                model_name="all-minilm:latest",
                vector_size=384,
                timeout_seconds=30.0,
                api_mode="embed",
            )
            vec_res = await emb.embed_texts(
                ["Repeated SSH brute force password guessing investigation playbook for bastion-01."]
            )
            assert vec_res.is_deterministic_fixture is False
            assert vec_res.vector_size == 384
            vec = vec_res.vectors[0]

            _qreq(f"/collections/{tmp_name}", "PUT", {"vectors": {"size": 384, "distance": "Cosine"}})
            try:
                def _pt(pid: str, doc_id: str, tenant: str, exp: bool = False, rev: bool = False, unt: bool = False) -> dict[str, Any]:
                    return {
                        "id": pid,
                        "vector": vec,
                        "payload": {
                            "chunk_id": pid,
                            "document_id": doc_id,
                            "source_id": "curated_soc_kb",
                            "title": f"Playbook {doc_id}",
                            "domain": "threat_playbook",
                            "text": (
                                f"Guidance for {doc_id}: repeated SSH brute force password guessing "
                                "against bastion-01; review auth logs manually. " * 25
                            ),
                            "tenant_id": tenant,
                            "chunk_index": 0,
                            "total_chunks": 1,
                            "collected_at": "2026-12-24T00:00:00Z",
                            "is_expired": exp,
                            "revoked": rev,
                            "is_untrusted_data": unt,
                            "collection_version": "1.0.0",
                            "schema_version": "1.0.0",
                            "mitre_tactics": ["TA0006"],
                            "mitre_techniques": ["T1110.001"],
                            "ioc_refs": ["198.51.100.77"],
                            "tags": ["day108"],
                        },
                    }

                _qreq(
                    f"/collections/{tmp_name}/points?wait=true",
                    "PUT",
                    {
                        "points": [
                            _pt("20000000-0000-0000-0000-000000000001", "doc-alpha-active", "tenant-alpha"),
                            _pt("20000000-0000-0000-0000-000000000002", "doc-alpha-expired", "tenant-alpha", exp=True),
                            _pt("20000000-0000-0000-0000-000000000003", "doc-alpha-revoked", "tenant-alpha", rev=True),
                            _pt("20000000-0000-0000-0000-000000000004", "doc-alpha-untrusted", "tenant-alpha", unt=True),
                            _pt("20000000-0000-0000-0000-000000000005", "doc-beta-secret", "tenant-beta"),
                        ]
                    },
                )

                store = QdrantKnowledgeStore(qdrant_svc=qsvc, timeout_seconds=10.0)
                cfg = QdrantCollectionConfig(collection_name=tmp_name, vector_size=384, distance="Cosine")
                svc = RAGRetrievalService(
                    store=store,
                    embedding_adapter=emb,
                    collection_config=cfg,
                    enabled=True,
                    require_tenant_scope=True,
                )
                boundary = LLMRagContextBoundary(retrieval_service=svc, require_tenant_scope=True)

                # Tenant/expiry/revocation/trust filtering
                raw_a = await svc.retrieve(
                    RAGQueryRequest(query="SSH brute force bastion-01", top_k=10), tenant_id="tenant-alpha"
                )
                assert raw_a.status == RAGRetrievalStatusEnum.SUCCESS
                raw_docs = {r.document_id for r in raw_a.results}
                assert "doc-alpha-active" in raw_docs
                assert "doc-alpha-expired" not in raw_docs
                assert "doc-alpha-revoked" not in raw_docs
                assert "doc-beta-secret" not in raw_docs

                # Bounded provider context includes ONLY eligible active doc + honest truncation metadata
                bundle = await boundary.retrieve_context(
                    LLMRagContextRequest(
                        query="SSH brute force bastion-01",
                        top_k=10,
                        max_rendered_context_chars=1_200,
                    ),
                    tenant_id="tenant-alpha",
                )
                assert [c.document_id for c in bundle.chunks] == ["doc-alpha-active"]
                block = bundle.build_untrusted_context_block()
                assert "doc-alpha-active" in block
                assert "doc-alpha-untrusted" not in block
                assert "doc-beta-secret" not in block
                assert bundle.context_truncated is True
                assert bundle.context_budget is not None
                assert bundle.context_budget.rendered_context_chars <= 1_200
                assert bundle.context_budget.context_consumption_verified is False
                assert bundle.context_budget.actual_tokenizer_count is None

                # Empty retrieval returns explicit empty with zero fabricated guidance
                empty_g = await svc.retrieve(
                    RAGQueryRequest(query="SSH brute force bastion-01", top_k=5), tenant_id="tenant-gamma"
                )
                assert empty_g.status == RAGRetrievalStatusEnum.EMPTY
                assert empty_g.result_count == 0
                assert empty_g.results == []
                assert empty_g.diagnostic_code == "empty_retrieval"

                # 768d embedding dimension mismatch fails safely
                bad_svc = RAGRetrievalService(
                    store=store,
                    embedding_adapter=_Bad768Adapter(),  # type: ignore[arg-type]
                    collection_config=cfg,
                    enabled=True,
                    require_tenant_scope=True,
                )
                bad_res = await bad_svc.retrieve(
                    RAGQueryRequest(query="SSH", top_k=5), tenant_id="tenant-alpha"
                )
                assert bad_res.status == RAGRetrievalStatusEnum.ERROR
                assert bad_res.result_count == 0
                assert bad_res.diagnostic_code == "embedding_dimension_mismatch"
            finally:
                _qreq(f"/collections/{tmp_name}", "DELETE")
        finally:
            await qsvc.close()

    asyncio.run(_run())
    post_cols = sorted(c["name"] for c in _qreq("/collections")["result"]["collections"])
    assert pre_cols == post_cols
    assert tmp_name not in post_cols
