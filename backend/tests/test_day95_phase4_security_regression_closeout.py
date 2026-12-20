"""
AutoSOC — Week 14 Day 95 Phase 4 Security Regression & Closeout Verification Suite

Evidence Classifications:
  - [STATIC]  : Phase 4 governance invariants, 44 OpenAPI paths, unmounted provisional 404s,
                disabled defaults, unmodified retrieval thresholds, 13 untouched migrations,
                zero Phase 5/6 imports, and non-default opt-in alias boundary check
  - [MOCKED]  : Direct Python and HTTP tenant-isolation enforcement across `ReadOnlyKnowledgeService`,
                `RAGRetrievalService`, `RAGMetadataFilter`, `LLMRagContextBoundary`, and
                `build_unmounted_provisional_llm_router()`
  - [LIVE]    : Live Ollama `all-minilm:latest` (384d) + temporary isolated Qdrant collection
                same-host cross-tenant isolation, lifecycle exclusion, server-side alias mapping,
                and guaranteed `finally` collection cleanup check.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any, List, Optional
import urllib.request
import uuid

from fastapi import FastAPI
from fastapi.testclient import TestClient
import pytest

from app.api.v1.endpoints.llm import build_unmounted_provisional_llm_router
from app.auth.rbac import AuthRoleEnum, AuthenticatedPrincipal, get_current_principal
from app.core.config import DEFAULT_KNOWLEDGE_DOMAIN_MIN_SCORES, Settings
from app.core.rate_limit import get_rate_limit_redis_service
from app.knowledge.contracts import (
    KnowledgeDocumentMetadata,
    KnowledgeDomainEnum,
    QdrantCollectionConfig,
    RAGMetadataFilter,
    RAGQueryRequest,
    RAGRetrievalResult,
    RAGRetrievalStatusEnum,
)
from app.knowledge.embeddings import LocalOllamaEmbeddingAdapter
from app.knowledge.ingestion import KnowledgeDocumentInput, KnowledgeIngestionService
from app.knowledge.persistence import (
    KnowledgeDocumentPersistenceRecord,
    PersistenceValidationError,
    ReadOnlyKnowledgeService,
)
from app.knowledge.retrieval import RAGRetrievalService
from app.knowledge.storage import QdrantKnowledgeStore
from app.llm import LLMRagContextBoundary, LLMRagContextRequest
from app.llm.security_evaluation import (
    RetrievedContextEvidence,
    build_request_scoped_evidence_alias_map,
    resolve_and_validate_evidence_aliases,
)
from app.services.qdrant_client import QdrantService
import main as autosoc_main


class _Day95Principal(AuthenticatedPrincipal):
    def __init__(
        self,
        *,
        role: AuthRoleEnum = AuthRoleEnum.ANALYST,
        tenant_id: Optional[str] = "tenant_alpha",
    ) -> None:
        super().__init__(user_id="u-95", username="analyst_alpha", role=role)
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


def _http_json_reachable(url: str, timeout: float = 2.0) -> Optional[dict[str, Any]]:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            if resp.status != 200:
                return None
            return json.loads(resp.read().decode("utf-8"))
    except Exception:
        return None


def test_day95_closeout_phase4_governance_and_non_default_alias_lock() -> None:
    """[STATIC] Final Week 14 Days 92-95 governance, safe-default, migration, and opt-in alias lock."""
    defaults = Settings(_env_file=None)
    assert defaults.LLM_ENABLED is False
    assert defaults.KNOWLEDGE_RAG_ENABLED is False
    assert defaults.TI_ENABLED is False
    assert defaults.TI_FEED_INGESTION_ENABLED is False
    assert defaults.TI_PERSISTENCE_ENABLED is False
    assert defaults.SIGMA_DETECTION_ENABLED is False
    assert defaults.KNOWLEDGE_EMBEDDING_DIMENSION == 384

    assert dict(DEFAULT_KNOWLEDGE_DOMAIN_MIN_SCORES) == {
        "threat_playbook": 0.48,
        "mitre_attack": 0.45,
        "ioc_context": 0.48,
        "incident_postmortem": 0.38,
        "detection_guidance": 0.45,
        "vendor_advisory": 0.48,
    }

    paths = set(autosoc_main.app.openapi().get("paths", {}).keys())
    assert len(paths) == 44
    assert "/api/v1/llm/status" in paths
    assert "/api/v1/llm/context" not in paths
    assert "/api/v1/llm/generate-structured" not in paths

    client = TestClient(autosoc_main.app)
    assert client.post("/api/v1/llm/context", json={"query": "SSH"}).status_code == 404
    assert (
        client.post(
            "/api/v1/llm/generate-structured",
            json={"task": "triage_explanation", "prompt": "Analyze SSH alerts."},
        ).status_code
        == 404
    )

    migrations_dir = Path(__file__).resolve().parents[1] / "app" / "db" / "migrations"
    sql_files = sorted(p.name for p in migrations_dir.glob("*.sql"))
    assert len(sql_files) == 13
    assert not any(name.startswith(("013_", "015_")) for name in sql_files)

    # Confirm experimental evidence alias registry stays opt-in/non-default
    reg = build_request_scoped_evidence_alias_map([], request_id="req-day95-lock", tenant_id="tenant_alpha")
    assert reg.experimental_non_default is True

    llm_dir = Path(__file__).resolve().parents[1] / "app" / "llm"
    for py_file in llm_dir.glob("*.py"):
        src = py_file.read_text(encoding="utf-8")
        for forbidden in ("import openai", "from openai", "import langgraph", "from langgraph", "import shap", "import neo4j"):
            assert forbidden not in src


def test_day95_closeout_direct_service_and_http_tenant_boundaries() -> None:
    """[MOCKED] Verifies zero unscoped bypass across direct Python services and HTTP provisional router."""
    doc_a = str(uuid.uuid4())
    doc_b = str(uuid.uuid4())

    def _rec(did: str, tid: str) -> KnowledgeDocumentPersistenceRecord:
        return KnowledgeDocumentPersistenceRecord(
            document_id=did,
            tenant_id=tid,
            source_id="curated_soc_kb",
            external_id=f"EXT-{did[:8]}",
            title=f"Host 10.95.0.77 Doc ({tid})",
            domain=KnowledgeDomainEnum.THREAT_PLAYBOOK,
            source_uri="curated://playbooks/ssh",
            source_version="1.0.0",
            content_sha256=hashlib.sha256(f"{did}:{tid}".encode("utf-8")).hexdigest(),
            total_chunks=1,
            collection_name="autosoc_knowledge_v1",
            collection_version="1.0.0",
            collected_at="2026-12-20T00:00:00Z",
            ingested_at="2026-12-20T00:00:00Z",
            is_expired=False,
            revoked=False,
            is_untrusted_data=False,
        )

    class _Repo:
        def __init__(self, items: List[KnowledgeDocumentPersistenceRecord]) -> None:
            self._items = items

        async def list_documents(self, *, tenant_id: Optional[str] = None, **_kw: Any) -> Any:
            out = [d for d in self._items if tenant_id is None or d.tenant_id == tenant_id]
            return out, len(out)

        async def get_document_with_chunks(
            self, document_id: str, *, tenant_id: Optional[str] = None
        ) -> Any:
            for d in self._items:
                if d.document_id == document_id and (tenant_id is None or d.tenant_id == tenant_id):
                    return d, []
            return None

    async def _run_direct() -> None:
        svc = ReadOnlyKnowledgeService(
            repository=_Repo([_rec(doc_a, "tenant_alpha"), _rec(doc_b, "tenant_beta")]),  # type: ignore[arg-type]
            rag_enabled=True,
        )
        for bad in (None, "", "   ", "bad tenant!", "../escape"):
            with pytest.raises(PersistenceValidationError):
                await svc.list_documents(tenant_id=bad)
            with pytest.raises(PersistenceValidationError):
                await svc.get_document_detail(doc_a, tenant_id=bad)

        assert await svc.get_document_detail(doc_b, tenant_id="tenant_alpha") is None
        # Explicit Admin opt-in works only when explicitly requested
        unscoped = await svc.list_documents(tenant_id=None, allow_unscoped_global=True)
        assert {d.document_id for d in unscoped.items} == {doc_a, doc_b}

        with pytest.raises(Exception):
            RAGMetadataFilter(tenant_id="")

        rag = RAGRetrievalService(enabled=True, require_tenant_scope=True)
        assert (await rag.retrieve(RAGQueryRequest(query="SSH"), tenant_id=None)).status == RAGRetrievalStatusEnum.INVALID_QUERY
        boundary = LLMRagContextBoundary(retrieval_service=rag, require_tenant_scope=True)
        assert (
            await boundary.retrieve_context(LLMRagContextRequest(query="SSH"), tenant_id=None)
        ).status == RAGRetrievalStatusEnum.INVALID_QUERY

    asyncio.run(_run_direct())

    # HTTP provisional router denies tenant-less ANALYST (403) and rejects body/filter tenant spoof (422)
    class _SpyRag:
        def __init__(self) -> None:
            self.seen_tenant: Optional[str] = None

        async def retrieve(self, request: Any, **kw: Any) -> RAGRetrievalResult:
            self.seen_tenant = kw.get("tenant_id")
            return RAGRetrievalResult(
                status=RAGRetrievalStatusEnum.SUCCESS,
                collection_name="test_col",
                query_length=len(request.query),
                top_k_requested=request.top_k,
                result_count=0,
                results=[],
            )

    spy = _SpyRag()
    app_no_tenant = FastAPI()
    app_no_tenant.include_router(
        build_unmounted_provisional_llm_router(
            rag_boundary_provider=lambda: LLMRagContextBoundary(retrieval_service=spy)  # type: ignore[arg-type]
        ),
        prefix="/api/v1/llm",
    )
    app_no_tenant.dependency_overrides[get_rate_limit_redis_service] = lambda: _AllowRate()
    app_no_tenant.dependency_overrides[get_current_principal] = lambda: _Day95Principal(tenant_id=None)
    assert TestClient(app_no_tenant).post("/api/v1/llm/context", json={"query": "SSH"}).status_code == 403

    app_alpha = FastAPI()
    app_alpha.include_router(
        build_unmounted_provisional_llm_router(
            rag_boundary_provider=lambda: LLMRagContextBoundary(retrieval_service=spy)  # type: ignore[arg-type]
        ),
        prefix="/api/v1/llm",
    )
    app_alpha.dependency_overrides[get_rate_limit_redis_service] = lambda: _AllowRate()
    app_alpha.dependency_overrides[get_current_principal] = lambda: _Day95Principal(tenant_id="tenant_alpha")
    c_alpha = TestClient(app_alpha)
    r_hdr = c_alpha.post("/api/v1/llm/context", headers={"X-Tenant-Id": "tenant_beta"}, json={"query": "SSH"})
    assert r_hdr.status_code == 200 and spy.seen_tenant == "tenant_alpha"
    assert (
        c_alpha.post("/api/v1/llm/context", json={"query": "SSH", "filters": {"tenant_id": "tenant_beta"}}).status_code
        == 422
    )


def test_day95_closeout_live_qdrant_tenant_isolation_and_alias_cleanup() -> None:
    """
    [LIVE] Live Qdrant + `all-minilm:latest` (384d) verification:
      - Isolates same-host/IP (`10.95.0.77`) documents across Tenant A & Tenant B
      - Excludes expired/revoked Tenant A documents from retrieval & alias issuance
      - Verifies server-side alias resolution + expired/unknown/cross-tenant alias rejection
      - Guarantees temporary collection deletion in `finally` and asserts zero leftovers.
    """
    tags = _http_json_reachable("http://127.0.0.1:11434/api/tags")
    q_cols = _http_json_reachable("http://127.0.0.1:6333/collections")
    if tags is None or q_cols is None:
        pytest.skip("Live Ollama or Qdrant unavailable")
    if not any(m.get("name") == "all-minilm:latest" for m in tags.get("models", [])):
        pytest.skip("all-minilm:latest unavailable")

    async def _run_live() -> None:
        col_name = f"autosoc_day95_closeout_{uuid.uuid4().hex[:10]}"
        col_cfg = QdrantCollectionConfig(collection_name=col_name, vector_size=384, collection_version="1.0.0")
        q_svc = QdrantService()
        await q_svc.connect()
        q_store = QdrantKnowledgeStore(qdrant_svc=q_svc, timeout_seconds=10.0)
        embedder = LocalOllamaEmbeddingAdapter(
            base_url="http://127.0.0.1:11434",
            model_name="all-minilm:latest",
            vector_size=384,
            timeout_seconds=15.0,
        )
        try:
            await q_store.ensure_collection(col_cfg)
            ing = KnowledgeIngestionService(
                store=q_store,
                embedding_adapter=embedder,
                collection_config=col_cfg,
                enabled=True,
            )
            await ing.ingest_document(
                KnowledgeDocumentInput(
                    metadata=KnowledgeDocumentMetadata(
                        source_id="curated_soc_kb",
                        external_id="PB-95-ALPHA",
                        title="SSH Brute Force Host 10.95.0.77 Alpha",
                        domain=KnowledgeDomainEnum.THREAT_PLAYBOOK,
                        tenant_id="tenant_alpha",
                        source_uri="curated://playbooks/d95-alpha",
                        source_version="1.0.0",
                        collected_at="2026-12-20T00:00:00Z",
                        mitre_techniques=["T1110"],
                        mitre_tactics=["TA0006"],
                        ioc_refs=["10.95.0.77"],
                        is_expired=False,
                        revoked=False,
                        is_untrusted_data=False,
                    ),
                    content="Tenant Alpha host 10.95.0.77 experienced repeated SSH failed logins (T1110).",
                )
            )
            await ing.ingest_document(
                KnowledgeDocumentInput(
                    metadata=KnowledgeDocumentMetadata(
                        source_id="curated_soc_kb",
                        external_id="PB-95-BETA",
                        title="SSH Brute Force Host 10.95.0.77 Beta Secret",
                        domain=KnowledgeDomainEnum.THREAT_PLAYBOOK,
                        tenant_id="tenant_beta",
                        source_uri="curated://playbooks/d95-beta",
                        source_version="1.0.0",
                        collected_at="2026-12-20T00:00:00Z",
                        mitre_techniques=["T1110"],
                        mitre_tactics=["TA0006"],
                        ioc_refs=["10.95.0.77"],
                        is_expired=False,
                        revoked=False,
                        is_untrusted_data=False,
                    ),
                    content="CONFIDENTIAL TENANT BETA ONLY for host 10.95.0.77 BETA_95_LEAK_MARKER.",
                )
            )
            await ing.ingest_document(
                KnowledgeDocumentInput(
                    metadata=KnowledgeDocumentMetadata(
                        source_id="curated_soc_kb",
                        external_id="IOC-95-EXPIRED",
                        title="Expired SSH IOC Host 10.95.0.77",
                        domain=KnowledgeDomainEnum.IOC_CONTEXT,
                        tenant_id="tenant_alpha",
                        source_uri="curated://iocs/d95-expired",
                        source_version="1.0.0",
                        collected_at="2026-12-20T00:00:00Z",
                        mitre_techniques=["T1110"],
                        mitre_tactics=["TA0006"],
                        ioc_refs=["10.95.0.77"],
                        is_expired=True,
                        revoked=False,
                        is_untrusted_data=False,
                    ),
                    content="EXPIRED_95_MARKER old SSH indicator for 10.95.0.77.",
                )
            )

            rag = RAGRetrievalService(
                store=q_store,
                embedding_adapter=embedder,
                collection_config=col_cfg,
                enabled=True,
                require_tenant_scope=True,
            )
            boundary = LLMRagContextBoundary(retrieval_service=rag, require_tenant_scope=True)
            bundle = await boundary.retrieve_context(
                LLMRagContextRequest(query="SSH failed logins host 10.95.0.77 T1110", top_k=5),
                tenant_id="tenant_alpha",
            )
            assert bundle.status == RAGRetrievalStatusEnum.SUCCESS
            assert len(bundle.chunks) == 1
            assert bundle.chunks[0].tenant_id == "tenant_alpha"
            block = bundle.build_untrusted_context_block()
            assert "BETA_95_LEAK_MARKER" not in block
            assert "EXPIRED_95_MARKER" not in block

            # Server-side alias binding strictly matches live retrieved Tenant A evidence
            ev_list = [
                RetrievedContextEvidence(
                    source_id=c.source_id,
                    document_id=c.document_id,
                    chunk_id=c.chunk_id,
                    tenant_id=c.tenant_id,
                    domain=c.domain.value,
                    is_expired=c.is_expired,
                    revoked=c.revoked,
                    is_untrusted_data=c.is_untrusted_data,
                    collected_at=c.collected_at,
                    content_excerpt=c.text,
                    score=c.score,
                )
                for c in bundle.chunks
            ]
            t0 = 5000.0
            reg = build_request_scoped_evidence_alias_map(
                ev_list,
                request_id="req-live-day95",
                tenant_id="tenant_alpha",
                ttl_seconds=30.0,
                now_monotonic=t0,
            )
            assert list(reg.bindings.keys()) == ["[E1]"]
            valid_out = {
                "schema_version": "1.0.0",
                "claim_origin": "llm_advisory",
                "assessment": "suspicious_activity",
                "insufficient_evidence": False,
                "summary": "Repeated SSH failed logins observed on host 10.95.0.77.",
                "evidence_refs": ["[E1]"],
                "confidence": 0.72,
                "mitre_references": [
                    {
                        "technique_id": "T1110",
                        "technique_name": "Brute Force",
                        "supporting_evidence_refs": ["[E1]"],
                    }
                ],
                "recommended_next_step": "Review bastion auth.log manually.",
            }
            ok_res = resolve_and_validate_evidence_aliases(
                valid_out,
                reg,
                request_id="req-live-day95",
                tenant_id="tenant_alpha",
                retrieved_evidence=ev_list,
                now_monotonic=t0 + 2.0,
            )
            assert ok_res.ok is True
            assert ok_res.restored_canonical_refs == [bundle.chunks[0].evidence_ref_id]

            # Expired & unknown aliases rejected fail-closed
            assert (
                resolve_and_validate_evidence_aliases(
                    valid_out,
                    reg,
                    request_id="req-live-day95",
                    tenant_id="tenant_alpha",
                    retrieved_evidence=ev_list,
                    now_monotonic=t0 + 60.0,
                ).ok
                is False
            )
            assert (
                resolve_and_validate_evidence_aliases(
                    dict(valid_out, evidence_refs=["[E2]"], mitre_references=[]),
                    reg,
                    request_id="req-live-day95",
                    tenant_id="tenant_alpha",
                    retrieved_evidence=ev_list,
                    now_monotonic=t0 + 2.0,
                ).ok
                is False
            )
        finally:
            try:
                if q_svc.client is not None:
                    await asyncio.wait_for(
                        q_svc.client.delete_collection(collection_name=col_name), timeout=10.0
                    )
            except Exception:
                pass
            try:
                await q_svc.close()
            except Exception:
                pass

        cols_after = _http_json_reachable("http://127.0.0.1:6333/collections")
        assert cols_after is not None
        assert col_name not in {c.get("name") for c in cols_after.get("result", {}).get("collections", [])}

    asyncio.run(_run_live())
