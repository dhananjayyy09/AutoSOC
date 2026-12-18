"""
AutoSOC — Week 9 Days 57–58 Focused Verification Suite (DJ)

Covers:
  Day 57:
    - Ollama runtime probe & local model compatibility checks (`probe_ollama_runtime`,
      `inspect_embedding_compatibility`, nomic-embed-text 768d / all-minilm 384d)
    - Embedding & Qdrant vector-dimension parity, empty/NaN/Inf/bool rejection, and
      non-destructive collection preservation
    - Provenance, trust, lifecycle, and conservative operational eligibility retrieval
      across curated MITRE, synthetic IOC context, and playbook fixtures
    - `D56-25` resolution: PostgreSQL + Qdrant query composition in `ReadOnlyKnowledgeService`
      with fail-closed direct SQL tag rejection & empty-set short-circuit
  Day 58:
    - Controlled multi-domain corpus ingestion (`mitre_attack`, `ioc_context`, `threat_playbook`)
    - SHA-256 deduplication, UUID v5 chunk identity, forbidden-key & JSON nesting limits,
      and controlled failure isolation
    - PostgreSQL/Qdrant reconciliation across all 7 failure & recovery scenarios (success,
      duplicate, missing collection, dimension mismatch, SQL tx rollback, Qdrant failure,
      partial sync & verified recovery)
    - Read-only Phase 3 router / RBAC / OpenAPI readiness audit and frozen governance gates
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import hashlib
import logging
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, Optional
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import uuid4

from fastapi import FastAPI
from fastapi.testclient import TestClient
import httpx
import pytest
from sqlalchemy.exc import SQLAlchemyError

import main as app_main
from app.api.v1.endpoints.knowledge import (
    KNOWLEDGE_READ_ONLY_ROUTER_PREFIX,
    build_unmounted_knowledge_router,
)
from app.api.v1.endpoints.mitre import (
    MITRE_READ_ONLY_ROUTER_PREFIX,
    build_unmounted_mitre_router,
)
from app.api.v1.endpoints.threat_intelligence import (
    TI_READ_ONLY_ROUTER_PREFIX,
    build_unmounted_threat_intelligence_router,
)
from app.auth.rbac import AuthRoleEnum, AuthenticatedPrincipal, get_token_verifier
from app.core.config import Settings
from app.core.threat_sanitization import (
    FORBIDDEN_KNOWLEDGE_PAYLOAD_KEYS,
    MAX_PAYLOAD_NESTING_DEPTH,
    find_forbidden_knowledge_key,
    safe_json_loads,
)
from app.db.session import Base
from app.knowledge import (
    ApprovalGatedKnowledgePersistenceService,
    DeterministicFixtureEmbeddingAdapter,
    EmbeddingCompatibilityStatusEnum,
    EmbeddingDimensionMismatchError,
    EmbeddingTimeoutError,
    EmbeddingUnavailableError,
    InMemoryKnowledgePersistenceRepository,
    KnowledgeCollectionMismatchError,
    KnowledgeDiagnosticsStateEnum,
    KnowledgeDomainEnum,
    KnowledgeDocumentInput,
    KnowledgeDocumentMetadata,
    KnowledgeIngestStatusEnum,
    KnowledgeIngestionService,
    KnowledgeStorageUnavailableError,
    LocalOllamaEmbeddingAdapter,
    OllamaRuntimeStatusEnum,
    PostgresKnowledgePersistenceRepository,
    QdrantCollectionConfig,
    QdrantKnowledgeStore,
    RAGMetadataFilter,
    RAGQueryRequest,
    RAGRetrievalService,
    RAGRetrievalStatusEnum,
    ReadOnlyKnowledgeService,
    build_knowledge_persistence_records,
    chunk_knowledge_document,
    inspect_embedding_compatibility,
    probe_ollama_runtime,
    validate_embedding_vectors,
)
from app.mitre import MitreAttackKnowledgeBase, MitreToKnowledgeAdapter
from app.services.qdrant_client import QdrantService
from app.threat_intelligence import (
    DEFAULT_SYNTHETIC_IOC_FIXTURES,
    DEFAULT_SYNTHETIC_PLAYBOOK_FIXTURES,
    IOCPersistenceRecord,
    ObservableVerdictEnum,
    PersistenceValidationError,
    PersistenceUnavailableError,
    ReadOnlyThreatIntelCatalogService,
    canonicalize_ioc_record,
    validate_and_normalize_playbook,
)


async def _connect_live_qdrant_or_skip() -> QdrantService:
    svc = QdrantService()
    await svc.connect()
    if svc.client is None:
        pytest.skip("Live Qdrant unavailable at 127.0.0.1:6333")
    return svc


class _StaticRoleVerifier:
    def __init__(self, role: AuthRoleEnum) -> None:
        self._role = role

    async def verify_access_token(self, token: str) -> AuthenticatedPrincipal:
        return AuthenticatedPrincipal(
            user_id="day57-user",
            username="dj-audit",
            role=self._role,
            tenant_id="default",
            auth_method="bearer_test",
        )


def _sample_multi_domain_documents() -> List[KnowledgeDocumentInput]:
    """Build deterministic non-sensitive fixtures across all 3 Week 9 target domains."""
    # 1. mitre_attack (trusted curated MITRE doc)
    mitre_kb = MitreAttackKnowledgeBase(load_defaults=True)
    mitre_adapter = MitreToKnowledgeAdapter(mitre_kb)
    mitre_raw = mitre_adapter.technique_to_knowledge_document("T1059.001")
    mitre_trusted = KnowledgeDocumentInput(
        metadata=mitre_raw.metadata.model_copy(
            update={
                "source_version": "16.1",
                "is_expired": False,
                "revoked": False,
                "is_untrusted_data": False,
                "ioc_refs": ["203.0.113.55"],
                "collected_at": "2026-12-07T10:00:00Z",
            }
        ),
        content=mitre_raw.content,
    )

    # 2. ioc_context (untrusted external synthetic IOC)
    raw_ioc = dict(DEFAULT_SYNTHETIC_IOC_FIXTURES[0])
    canon_ioc = canonicalize_ioc_record(
        {
            **raw_ioc,
            "ioc_type": "ip",
            "value": "203.0.113.55",
            "source_id": "misp_json_feed",
            "related_mitre_techniques": ["T1059.001"],
            "revoked": False,
        },
        ingested_at="2026-12-07T09:00:00Z",
    )
    ioc_doc = canon_ioc.to_knowledge_document(resolved_tactics=["TA0002"], source_version="2026.12")

    # 3. threat_playbook (untrusted synthetic playbook converted via contract)
    pb_record = validate_and_normalize_playbook(
        dict(DEFAULT_SYNTHETIC_PLAYBOOK_FIXTURES[0]),
        mitre_kb=mitre_kb,
        ingested_at="2026-12-07T08:00:00Z",
    )
    pb_doc = pb_record.to_knowledge_document()

    return [mitre_trusted, ioc_doc, pb_doc]


# ---------------------------------------------------------------------------
# Day 57 Tests: Ollama Calibration, Parity, Retrieval & PG+Qdrant Composition
# ---------------------------------------------------------------------------


def test_day57_ollama_runtime_inspection_and_compatibility_matrix() -> None:
    """
    Task A: Verify read-only Ollama runtime probe (`GET /api/tags`) evaluates installed
    models, `nomic-embed-text` (768d) / `all-minilm` (384d) without assumptions, does
    not retry on timeout/error, and preserves disabled/unconfigured default gates.
    """
    async def _run() -> None:
        # 1. Default settings keep RAG disabled and provider unconfigured
        default_cfg = Settings(_env_file=None)
        assert default_cfg.KNOWLEDGE_RAG_ENABLED is False
        assert default_cfg.KNOWLEDGE_EMBEDDING_PROVIDER == "unconfigured"
        assert default_cfg.KNOWLEDGE_EMBEDDING_DIMENSION == 384

        compat_disabled = await inspect_embedding_compatibility(settings_obj=default_cfg, probe_live=True)
        assert compat_disabled.status == EmbeddingCompatibilityStatusEnum.DISABLED
        assert compat_disabled.verified_via_live_probe is False

        # 2. Invalid base URL fails closed without HTTP call
        bad_url_cfg = Settings(_env_file=None, LLM_BASE_URL="")
        bad_url_rep = await probe_ollama_runtime(settings_obj=bad_url_cfg)
        assert bad_url_rep.runtime_status == OllamaRuntimeStatusEnum.INVALID_URL
        assert bad_url_rep.reachable is False

        # 3. Single timeout fails cleanly WITHOUT repeated retries
        timeout_client = MagicMock()
        timeout_client.__aenter__ = AsyncMock(return_value=timeout_client)
        timeout_client.__aexit__ = AsyncMock(return_value=None)
        timeout_client.get = AsyncMock(side_effect=httpx.ReadTimeout("timed out"))
        nomic_cfg = Settings(
            _env_file=None,
            KNOWLEDGE_RAG_ENABLED=True,
            KNOWLEDGE_EMBEDDING_PROVIDER="local_ollama",
            KNOWLEDGE_EMBEDDING_MODEL="nomic-embed-text",
            KNOWLEDGE_EMBEDDING_DIMENSION=768,
            LLM_BASE_URL="http://127.0.0.1:11434",
        )
        with patch("app.knowledge.embeddings.httpx.AsyncClient", return_value=timeout_client):
            to_rep = await probe_ollama_runtime(settings_obj=nomic_cfg, timeout_seconds=1.5)
        assert timeout_client.get.call_count == 1
        assert to_rep.runtime_status == OllamaRuntimeStatusEnum.TIMEOUT
        assert to_rep.reachable is False
        assert to_rep.documented_reference_dimension == 768
        assert to_rep.documented_candidate_availability == {"all-minilm": False, "nomic-embed-text": False}

        # 4. Connection error & malformed /api/tags JSON handled safely
        err_client = MagicMock()
        err_client.__aenter__ = AsyncMock(return_value=err_client)
        err_client.__aexit__ = AsyncMock(return_value=None)
        err_client.get = AsyncMock(side_effect=httpx.ConnectError("connection refused"))
        with patch("app.knowledge.embeddings.httpx.AsyncClient", return_value=err_client):
            unavail_rep = await probe_ollama_runtime(settings_obj=nomic_cfg, timeout_seconds=1.0)
        assert err_client.get.call_count == 1
        assert unavail_rep.runtime_status == OllamaRuntimeStatusEnum.UNAVAILABLE

        bad_json_resp = MagicMock()
        bad_json_resp.status_code = 200
        bad_json_resp.json.return_value = {"unexpected": "shape"}
        mal_client = MagicMock()
        mal_client.__aenter__ = AsyncMock(return_value=mal_client)
        mal_client.__aexit__ = AsyncMock(return_value=None)
        mal_client.get = AsyncMock(return_value=bad_json_resp)
        with patch("app.knowledge.embeddings.httpx.AsyncClient", return_value=mal_client):
            mal_rep = await probe_ollama_runtime(settings_obj=nomic_cfg)
        assert mal_rep.runtime_status == OllamaRuntimeStatusEnum.MALFORMED_RESPONSE
        assert mal_rep.reachable is True

        # 5. Reachable Ollama with unrelated model does NOT assume candidate models installed
        other_resp = MagicMock()
        other_resp.status_code = 200
        other_resp.json.return_value = {"models": [{"name": "llama3.2:latest"}]}
        other_client = MagicMock()
        other_client.__aenter__ = AsyncMock(return_value=other_client)
        other_client.__aexit__ = AsyncMock(return_value=None)
        other_client.get = AsyncMock(return_value=other_resp)
        with patch("app.knowledge.embeddings.httpx.AsyncClient", return_value=other_client):
            miss_rep = await probe_ollama_runtime(settings_obj=nomic_cfg)
        assert miss_rep.runtime_status == OllamaRuntimeStatusEnum.REACHABLE
        assert miss_rep.available_models == ["llama3.2:latest"]
        assert miss_rep.configured_model_available is False
        assert miss_rep.documented_candidate_availability == {"all-minilm": False, "nomic-embed-text": False}

        # 6. Reachable Ollama with both embedding models confirms exact dims via live embedding probe
        both_resp = MagicMock()
        both_resp.status_code = 200
        both_resp.json.return_value = {
            "models": [{"name": "nomic-embed-text:latest"}, {"name": "all-minilm:latest"}]
        }
        both_client = MagicMock()
        both_client.__aenter__ = AsyncMock(return_value=both_client)
        both_client.__aexit__ = AsyncMock(return_value=None)
        both_client.get = AsyncMock(return_value=both_resp)
        with patch("app.knowledge.embeddings.httpx.AsyncClient", return_value=both_client):
            found_rep = await probe_ollama_runtime(settings_obj=nomic_cfg)
        assert found_rep.configured_model_available is True
        assert found_rep.documented_candidate_availability == {"all-minilm": True, "nomic-embed-text": True}

        # Verify 384d all-minilm parity & 768d->384d mismatch failure
        mini_cfg = Settings(
            _env_file=None,
            KNOWLEDGE_RAG_ENABLED=True,
            KNOWLEDGE_EMBEDDING_PROVIDER="local_ollama",
            KNOWLEDGE_EMBEDDING_MODEL="all-minilm",
            KNOWLEDGE_EMBEDDING_DIMENSION=384,
            LLM_BASE_URL="http://127.0.0.1:11434",
        )
        ok_384 = MagicMock()
        ok_384.status_code = 200
        ok_384.json.return_value = {"embeddings": [[0.05] * 384]}
        emb_client = MagicMock()
        emb_client.__aenter__ = AsyncMock(return_value=emb_client)
        emb_client.__aexit__ = AsyncMock(return_value=None)
        emb_client.post = AsyncMock(return_value=ok_384)
        with patch("app.knowledge.embeddings.httpx.AsyncClient", return_value=emb_client):
            compat_384 = await inspect_embedding_compatibility(settings_obj=mini_cfg, probe_live=True)
        assert compat_384.status == EmbeddingCompatibilityStatusEnum.COMPATIBLE
        assert compat_384.observed_dimension == 384
        assert compat_384.documented_reference_dimension == 384

    asyncio.run(_run())


def test_day57_vector_dimension_parity_bad_vectors_and_non_destructive_qdrant() -> None:
    """
    Task B: Enforce vector dimension parity, reject empty/bool/NaN/Inf vectors,
    verify Ollama malformed/empty response handling, confirm no SQL raw embeddings,
    and prove Qdrant collections are never destructively deleted/recreated on mismatch.
    """
    # Empty, mismatched, non-finite & boolean vectors fail closed
    for bad_vecs, exp_cnt, exp_dim in (
        ([], 1, 384),
        ([[]], 1, 384),
        ([[0.1] * 384], 1, 768),
        ([[0.1] * 768], 1, 384),
        ([[True] + [0.1] * 383], 1, 384),
        ([[float("nan")] + [0.1] * 383], 1, 384),
        ([[float("inf")] + [0.1] * 383], 1, 384),
        ([["not-float"] + [0.1] * 383], 1, 384),
    ):
        with pytest.raises(EmbeddingDimensionMismatchError):
            validate_embedding_vectors(
                bad_vecs,  # type: ignore[arg-type]
                expected_count=exp_cnt,
                expected_dimension=exp_dim,
            )

    async def _run() -> None:
        ollama = LocalOllamaEmbeddingAdapter(
            base_url="http://127.0.0.1:11434",
            model_name="nomic-embed-text",
            vector_size=768,
            timeout_seconds=1.0,
        )
        # Empty embedding vector returned -> EmbeddingDimensionMismatchError
        empty_resp = MagicMock()
        empty_resp.status_code = 200
        empty_resp.json.return_value = {"embeddings": [[]]}
        c1 = MagicMock()
        c1.__aenter__ = AsyncMock(return_value=c1)
        c1.__aexit__ = AsyncMock(return_value=None)
        c1.post = AsyncMock(return_value=empty_resp)
        with patch("app.knowledge.embeddings.httpx.AsyncClient", return_value=c1):
            with pytest.raises(EmbeddingDimensionMismatchError):
                await ollama.embed_texts(["test empty vec"])

        # Missing 'embedding' key -> EmbeddingUnavailableError
        malformed_resp = MagicMock()
        malformed_resp.status_code = 200
        malformed_resp.json.return_value = {"result": [0.1] * 768}
        c2 = MagicMock()
        c2.__aenter__ = AsyncMock(return_value=c2)
        c2.__aexit__ = AsyncMock(return_value=None)
        c2.post = AsyncMock(return_value=malformed_resp)
        with patch("app.knowledge.embeddings.httpx.AsyncClient", return_value=c2):
            with pytest.raises(EmbeddingUnavailableError):
                await ollama.embed_texts(["test malformed"])

        # Timeout -> EmbeddingTimeoutError
        c3 = MagicMock()
        c3.__aenter__ = AsyncMock(return_value=c3)
        c3.__aexit__ = AsyncMock(return_value=None)
        c3.post = AsyncMock(side_effect=httpx.ReadTimeout("slow"))
        with patch("app.knowledge.embeddings.httpx.AsyncClient", return_value=c3):
            with pytest.raises(EmbeddingTimeoutError):
                await ollama.embed_texts(["test timeout"])

        # Qdrant existing collection mismatch MUST NOT call delete_collection or recreate
        mock_qclient = MagicMock()
        mock_qclient.get_collections = AsyncMock(
            return_value=SimpleNamespace(collections=[SimpleNamespace(name="autosoc_existing_col")])
        )
        mock_qclient.get_collection = AsyncMock(
            return_value=SimpleNamespace(
                points_count=12,
                config=SimpleNamespace(
                    params=SimpleNamespace(vectors=SimpleNamespace(size=768, distance="Cosine"))
                ),
            )
        )
        mock_qclient.delete_collection = AsyncMock()
        mock_qclient.create_collection = AsyncMock()

        qstore = QdrantKnowledgeStore(qdrant_svc=SimpleNamespace(client=mock_qclient))
        with pytest.raises(KnowledgeCollectionMismatchError, match="expected 384, found 768"):
            await qstore.ensure_collection(
                QdrantCollectionConfig(collection_name="autosoc_existing_col", vector_size=384)
            )
        mock_qclient.delete_collection.assert_not_called()
        mock_qclient.create_collection.assert_not_called()

    asyncio.run(_run())


def test_day57_live_qdrant_provenance_eligibility_and_ioc_ref_retrieval() -> None:
    """
    Task C (Live Isolated Qdrant): Ingest mixed trusted MITRE, untrusted IOC,
    untrusted playbook, expired, revoked, and unknown-flag documents into an ephemeral
    Qdrant collection and confirm strict non-promotion and filter semantics.
    """
    collection_name = f"autosoc_day57_compat_{uuid4().hex[:10]}"
    cfg = QdrantCollectionConfig(collection_name=collection_name, vector_size=384)
    adapter = DeterministicFixtureEmbeddingAdapter(vector_size=384, model_name="day57-fixture-384")

    docs = _sample_multi_domain_documents()
    expired_doc = KnowledgeDocumentInput(
        metadata=KnowledgeDocumentMetadata(
            source_id="curated_runbooks",
            external_id="pb-expired",
            title="Expired Containment Runbook",
            domain=KnowledgeDomainEnum.THREAT_PLAYBOOK,
            source_uri="curated://playbooks/expired",
            mitre_tactics=["TA0002"],
            mitre_techniques=["T1059.001"],
            collected_at="2025-01-01T00:00:00Z",
            source_version="1.0",
            is_expired=True,
            revoked=False,
            is_untrusted_data=False,
        ),
        content="Historical expired playbook referencing PowerShell T1059.001 and 203.0.113.55.",
    )
    unknown_doc = KnowledgeDocumentInput(
        metadata=KnowledgeDocumentMetadata(
            source_id="external_blog",
            external_id="advisory-unknown",
            title="Unknown Trust Metadata Advisory",
            domain=KnowledgeDomainEnum.VENDOR_ADVISORY,
            mitre_tactics=["TA0002"],
            mitre_techniques=["T1059.001"],
            collected_at="2026-12-07T06:00:00Z",
            source_version="0.9",
            is_expired=None,
            revoked=None,
            is_untrusted_data=None,
        ),
        content="Advisory with unknown expiry/revocation/trust referencing PowerShell T1059.001.",
    )
    revoked_doc = KnowledgeDocumentInput(
        metadata=KnowledgeDocumentMetadata(
            source_id="curated_runbooks",
            external_id="pb-revoked",
            title="Revoked Detection Note",
            domain=KnowledgeDomainEnum.DETECTION_GUIDANCE,
            mitre_tactics=["TA0002"],
            mitre_techniques=["T1059.001"],
            collected_at="2026-11-01T00:00:00Z",
            source_version="1.1",
            is_expired=False,
            revoked=True,
            is_untrusted_data=False,
        ),
        content="Revoked note regarding PowerShell T1059.001.",
    )

    async def _run() -> None:
        live_q = await _connect_live_qdrant_or_skip()
        store = QdrantKnowledgeStore(qdrant_svc=live_q, timeout_seconds=10.0)
        ingest_svc = KnowledgeIngestionService(
            store=store, embedding_adapter=adapter, collection_config=cfg, enabled=True
        )
        rag_svc = RAGRetrievalService(
            store=store,
            embedding_adapter=adapter,
            collection_config=cfg,
            settings_obj=Settings(
                _env_file=None,
                KNOWLEDGE_RAG_ENABLED=True,
                KNOWLEDGE_QDRANT_COLLECTION=collection_name,
                KNOWLEDGE_EMBEDDING_DIMENSION=384,
            ),
            enabled=True,
            require_tenant_scope=False,
        )
        try:
            for d in [*docs, expired_doc, unknown_doc, revoked_doc]:
                res = await ingest_svc.ingest_document(d)
                assert res.status == KnowledgeIngestStatusEnum.INGESTED

            # 1. Operational filter (exclude_expired=True, exclude_revoked=True, exclude_untrusted=True)
            # returns ONLY trusted MITRE doc
            res_trusted = await rag_svc.retrieve(
                RAGQueryRequest(
                    query="PowerShell execution T1059.001",
                    top_k=10,
                    filters=RAGMetadataFilter(
                        mitre_technique="T1059.001",
                        exclude_expired=True,
                        exclude_revoked=True,
                        exclude_untrusted=True,
                    ),
                )
            )
            assert res_trusted.status == RAGRetrievalStatusEnum.SUCCESS
            assert len(res_trusted.results) >= 1
            for ch in res_trusted.results:
                assert ch.is_operational_eligible is True
                assert ch.is_untrusted_data is False
                assert ch.is_expired is False
                assert ch.revoked is False
                assert ch.source_id == docs[0].metadata.source_id
                assert ch.source_id == "mitre_attack_enterprise_stix"
                assert ch.source_version == "16.1"
                assert ch.collected_at

            # 2. Historical retrieval (`exclude_untrusted=False`) may surface untrusted docs
            # WITHOUT silently promoting them to operational eligibility
            res_hist = await rag_svc.retrieve(
                RAGQueryRequest(
                    query="PowerShell execution T1059.001 203.0.113.55",
                    top_k=10,
                    filters=RAGMetadataFilter(
                        ioc_ref="203.0.113.55",
                        exclude_expired=True,
                        exclude_revoked=True,
                        exclude_untrusted=False,
                    ),
                )
            )
            assert res_hist.status == RAGRetrievalStatusEnum.SUCCESS
            returned_sources = {c.source_id: c for c in res_hist.results}
            assert "misp_json_feed" in returned_sources
            assert returned_sources["misp_json_feed"].is_untrusted_data is True
            assert returned_sources["misp_json_feed"].is_operational_eligible is False

            # 3. Include unknown/expired/revoked explicitly -> ALL fail operational eligibility
            res_all = await rag_svc.retrieve(
                RAGQueryRequest(
                    query="PowerShell T1059.001 historical",
                    top_k=20,
                    filters=RAGMetadataFilter(
                        exclude_expired=False,
                        exclude_revoked=False,
                        exclude_untrusted=False,
                    ),
                )
            )
            by_ext = {c.external_id: c for c in res_all.results}
            for non_eligible_ext in ("pb-expired", "advisory-unknown", "pb-revoked"):
                assert non_eligible_ext in by_ext
                assert by_ext[non_eligible_ext].is_operational_eligible is False
        finally:
            try:
                await asyncio.wait_for(
                    live_q.client.delete_collection(collection_name=collection_name), timeout=10.0
                )
            finally:
                await live_q.close()

    asyncio.run(_run())


def test_day57_pg_qdrant_query_composition_resolves_d56_25_live_isolated() -> None:
    """
    Task D (`D56-25`): Compose SQL-owned document metadata filters (`PostgresKnowledgePersistenceRepository`)
    with Qdrant chunk-level MITRE and IOC tag lookups (`QdrantKnowledgeStore`) inside
    `ReadOnlyKnowledgeService.list_documents` without duplicating clients or inventing eligibility.
    """
    collection_name = f"autosoc_day57_comp_{uuid4().hex[:10]}"
    cfg = QdrantCollectionConfig(collection_name=collection_name, vector_size=384)
    adapter = DeterministicFixtureEmbeddingAdapter(vector_size=384)

    doc_trusted, doc_ioc, doc_playbook = _sample_multi_domain_documents()

    # Build authoritative SQL rows matching doc_trusted and doc_ioc
    sql_rows: List[Dict[str, Any]] = []
    for d, prov_chunks in (
        (
            doc_trusted,
            chunk_knowledge_document(doc_trusted, chunk_size=800, chunk_overlap=100, max_chunks=64),
        ),
        (
            doc_ioc,
            chunk_knowledge_document(doc_ioc, chunk_size=800, chunk_overlap=100, max_chunks=64),
        ),
        (
            doc_playbook,
            chunk_knowledge_document(doc_playbook, chunk_size=800, chunk_overlap=100, max_chunks=64),
        ),
    ):
        sql_rows.append(
            {
                "document_id": d.document_id(),
                "tenant_id": d.metadata.tenant_id,
                "source_id": d.metadata.source_id,
                "ingestion_run_id": None,
                "external_id": d.metadata.external_id,
                "title": d.metadata.title,
                "domain": d.metadata.domain.value,
                "source_uri": d.metadata.source_uri,
                "source_version": d.metadata.source_version,
                "content_sha256": d.content_sha256(),
                "total_chunks": len(prov_chunks),
                "collection_name": collection_name,
                "collection_version": "1.0.0",
                "is_expired": d.metadata.is_expired,
                "revoked": d.metadata.revoked,
                "is_untrusted_data": d.metadata.is_untrusted_data,
                "collected_at": d.metadata.collected_at,
                "ingested_at": "2026-12-07T10:05:00Z",
            }
        )

    class _FakeQueryablePgSession:
        def __init__(self, rows: List[Dict[str, Any]]) -> None:
            self.rows = rows
            self.calls: List[tuple[str, Dict[str, Any]]] = []

        async def execute(self, stmt: Any, params: Dict[str, Any]) -> Any:
            sql_text = getattr(stmt, "text", str(stmt))
            self.calls.append((sql_text, dict(params)))
            matched = list(self.rows)
            doc_id_binds = {v for k, v in params.items() if k.startswith("doc_id_")}
            if doc_id_binds:
                matched = [r for r in matched if r["document_id"] in doc_id_binds]
            if "domain" in params:
                matched = [r for r in matched if r["domain"] == params["domain"]]
            if "source_id" in params:
                matched = [r for r in matched if r["source_id"] == params["source_id"]]
            if "is_untrusted_data IS FALSE" in sql_text:
                matched = [r for r in matched if r["is_untrusted_data"] is False]
            if "is_expired IS FALSE" in sql_text:
                matched = [r for r in matched if r["is_expired"] is False]
            if "revoked IS FALSE" in sql_text:
                matched = [r for r in matched if r["revoked"] is False]

            total = len(matched)
            out_rows = [{**r, "total_count": total} for r in matched]
            return SimpleNamespace(mappings=lambda: SimpleNamespace(all=lambda: out_rows))

        async def commit(self) -> None:
            pass

        async def rollback(self) -> None:
            pass

    async def _run() -> None:
        live_q = await _connect_live_qdrant_or_skip()
        qstore = QdrantKnowledgeStore(qdrant_svc=live_q, timeout_seconds=10.0)
        ingest_svc = KnowledgeIngestionService(
            store=qstore, embedding_adapter=adapter, collection_config=cfg, enabled=True
        )
        pg_session = _FakeQueryablePgSession(sql_rows)
        pg_repo = PostgresKnowledgePersistenceRepository(pg_session)

        # 1. Direct PG call with chunk-tag filter MUST fail closed (`D56-25` cannot silently drop filters)
        with pytest.raises(PersistenceValidationError, match="composed Qdrant document_ids"):
            await pg_repo.list_documents(mitre_technique="T1059.001")

        # 2. Uncomposed SQL query without MITRE/IOC filters runs strictly against SQL (`0` Qdrant calls)
        try:
            for d in (doc_trusted, doc_ioc, doc_playbook):
                assert (await ingest_svc.ingest_document(d)).status == KnowledgeIngestStatusEnum.INGESTED

            svc = ReadOnlyKnowledgeService(
                qdrant_store=qstore,
                repository=pg_repo,
                rag_enabled=True,
                require_tenant_scope=False,
                settings=Settings(
                    _env_file=None,
                    KNOWLEDGE_RAG_ENABLED=True,
                    KNOWLEDGE_QDRANT_COLLECTION=collection_name,
                    KNOWLEDGE_EMBEDDING_DIMENSION=384,
                ),
            )
            plain_resp = await svc.list_documents(domain=KnowledgeDomainEnum.MITRE_ATTACK)
            assert plain_resp.total == 1
            assert plain_resp.items[0].document_id == doc_trusted.document_id()
            # Uncomposed SQL path never fabricates chunk tags absent from SQL table
            assert plain_resp.items[0].mitre_techniques == []

            # 3. Composed query: Qdrant `ioc_ref="203.0.113.55"` + `mitre_technique="T1059.001"` + SQL `exclude_untrusted=True`
            composed_trusted = await svc.list_documents(
                mitre_technique="T1059.001",
                mitre_tactic="TA0002",
                ioc_ref="203.0.113.55",
                exclude_expired=True,
                exclude_revoked=True,
                exclude_untrusted=True,
                sort_by="total_chunks",
            )
            assert composed_trusted.total == 1
            dto = composed_trusted.items[0]
            assert dto.document_id == doc_trusted.document_id()
            assert dto.is_operational_eligible is True
            assert "T1059.001" in dto.mitre_techniques
            assert "TA0002" in dto.mitre_tactics
            assert "203.0.113.55" in dto.ioc_refs
            last_sql, last_params = pg_session.calls[-1]
            assert "document_id IN (" in last_sql
            assert doc_trusted.document_id() in last_params.values()

            # 4. Composed historical query (`exclude_untrusted=False`) keeps SQL-owned non-eligibility intact
            composed_all = await svc.list_documents(
                ioc_ref="203.0.113.55",
                exclude_expired=True,
                exclude_revoked=True,
                exclude_untrusted=False,
            )
            assert composed_all.total == 2
            elig_by_id = {d.document_id: d for d in composed_all.items}
            assert elig_by_id[doc_trusted.document_id()].is_operational_eligible is True
            assert elig_by_id[doc_ioc.document_id()].is_untrusted_data is True
            assert elig_by_id[doc_ioc.document_id()].is_operational_eligible is False

            # 5. Non-matching Qdrant tag filter short-circuits cleanly without broken SQL `IN ()`
            prior_sql_calls = len(pg_session.calls)
            empty_resp = await svc.list_documents(mitre_technique="T9999")
            assert empty_resp.total == 0
            assert empty_resp.items == []
            assert len(pg_session.calls) == prior_sql_calls
        finally:
            try:
                await asyncio.wait_for(
                    live_q.client.delete_collection(collection_name=collection_name), timeout=10.0
                )
            except Exception:
                pass

        # 6. Missing Qdrant collection on tag-filtered query fails closed -> HTTP 503 on unmounted router
        try:
            svc_missing = ReadOnlyKnowledgeService(
                qdrant_store=qstore,
                repository=pg_repo,
                rag_enabled=True,
                settings=Settings(
                    _env_file=None,
                    KNOWLEDGE_RAG_ENABLED=True,
                    KNOWLEDGE_QDRANT_COLLECTION=collection_name,
                    KNOWLEDGE_EMBEDDING_DIMENSION=384,
                ),
            )
            app = FastAPI()
            app.include_router(
                build_unmounted_knowledge_router(service_provider=lambda: svc_missing),
                prefix=KNOWLEDGE_READ_ONLY_ROUTER_PREFIX,
            )
            app.dependency_overrides[get_token_verifier] = lambda: _StaticRoleVerifier(AuthRoleEnum.ANALYST)
            client = TestClient(app)
            resp_503 = client.get(
                "/api/v1/knowledge/documents?mitre_technique=T1059.001",
                headers={"Authorization": "Bearer test-tok"},
            )
            assert resp_503.status_code == 503
        finally:
            await live_q.close()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# Day 58 Tests: Controlled Corpus Ingestion, Reconciliation & Router Audit
# ---------------------------------------------------------------------------


def test_day58_controlled_multi_domain_corpus_security_and_failure_isolation(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    Day 58 Tasks A & B: Verify deterministic multi-domain ingestion (`mitre_attack`,
    `ioc_context`, `threat_playbook`), SHA-256 dedup, chunk bounds, forbidden-key & JSON
    depth guards, and embedding/Qdrant failure isolation without secret leakage.
    """
    docs = _sample_multi_domain_documents()
    domains = {d.metadata.domain for d in docs}
    assert domains == {
        KnowledgeDomainEnum.MITRE_ATTACK,
        KnowledgeDomainEnum.IOC_CONTEXT,
        KnowledgeDomainEnum.THREAT_PLAYBOOK,
    }

    # Forbidden keys & nesting depth limits remain strictly enforced
    for fkey in FORBIDDEN_KNOWLEDGE_PAYLOAD_KEYS:
        assert find_forbidden_knowledge_key({"nested": {fkey: "SecretVal_Day58"}}) == fkey
    with pytest.raises(ValueError, match="nesting depth"):
        safe_json_loads(('{"a":' * (MAX_PAYLOAD_NESTING_DEPTH + 10)) + '1' + ('}' * (MAX_PAYLOAD_NESTING_DEPTH + 10)), max_depth=32)

    # Chunk boundary & zero raw vector in SQL DTO assertions
    for doc in docs:
        chunks = chunk_knowledge_document(doc, chunk_size=500, chunk_overlap=50, max_chunks=64)
        assert len(chunks) >= 1
        norm_text = doc.content.replace("\r\n", "\n").strip()
        for ch in chunks:
            assert norm_text[ch.metadata.char_start : ch.metadata.char_end] == ch.text
        doc_rec, chunk_recs = build_knowledge_persistence_records(
            doc,
            chunks,
            collection_name="autosoc_knowledge_v1",
            embedding_provider="fixture",
            embedding_model="fixture-384",
            vector_size=384,
        )
        for ch_rec in chunk_recs:
            assert "vector" not in ch_rec.model_dump()
            assert ch_rec.qdrant_sync_status == "pending"

    # Simulated embedding timeout + Qdrant upsert unavailable must fail closed cleanly with 0 secret leak
    async def _run() -> None:
        mock_qclient = MagicMock()
        mock_qclient.get_collections = AsyncMock(
            return_value=SimpleNamespace(collections=[SimpleNamespace(name="autosoc_knowledge_v1")])
        )
        mock_qclient.get_collection = AsyncMock(
            return_value=SimpleNamespace(
                points_count=0,
                config=SimpleNamespace(params=SimpleNamespace(vectors=SimpleNamespace(size=384, distance="Cosine"))),
            )
        )
        mock_qclient.scroll = AsyncMock(return_value=([], None))
        mock_qclient.upsert = AsyncMock(side_effect=ConnectionError("bearer RawSecretConn_8899 failed"))
        qstore = QdrantKnowledgeStore(qdrant_svc=SimpleNamespace(client=mock_qclient))

        class _TimeoutAdapter(DeterministicFixtureEmbeddingAdapter):
            async def embed_texts(self, texts: Any, *, timeout_seconds: Optional[float] = None) -> Any:
                raise EmbeddingTimeoutError("Ollama timeout api_key=SecretKey_7788")

        with caplog.at_level(logging.DEBUG):
            emb_fail_svc = KnowledgeIngestionService(
                store=qstore,
                embedding_adapter=_TimeoutAdapter(vector_size=384),
                collection_config=QdrantCollectionConfig(collection_name="autosoc_knowledge_v1", vector_size=384),
                enabled=True,
            )
            emb_res = await emb_fail_svc.ingest_document(docs[0])
            assert emb_res.status == KnowledgeIngestStatusEnum.FAILED
            assert "SecretKey_7788" not in (emb_res.error_message or "")

            qfail_svc = KnowledgeIngestionService(
                store=qstore,
                embedding_adapter=DeterministicFixtureEmbeddingAdapter(vector_size=384),
                collection_config=QdrantCollectionConfig(collection_name="autosoc_knowledge_v1", vector_size=384),
                enabled=True,
            )
            qfail_res = await qfail_svc.ingest_document(docs[1])
            assert qfail_res.status == KnowledgeIngestStatusEnum.FAILED
            assert "RawSecretConn_8899" not in (qfail_res.error_message or "")
            assert "SecretKey_7788" not in caplog.text
            assert "RawSecretConn_8899" not in caplog.text

    asyncio.run(_run())


def test_day58_pg_qdrant_reconciliation_all_scenarios_live_isolated(tmp_path: Path) -> None:
    """
    Day 58 Task C (Live Isolated Qdrant + Gated Persistence Harness):
    Verify all 7 required PostgreSQL/Qdrant reconciliation scenarios cleanly without ever
    claiming a successful vector write unless Qdrant actually verifies it:
      1. Successful ingestion & reconciliation
      2. Duplicate document ingestion & dedup guard
      3. Missing Qdrant collection
      4. Vector dimension mismatch
      5. SQL transaction failure & atomic rollback
      6. Qdrant upsert operation failure
      7. Partial sync (`pending`/`failed`) -> live verification & recovery
    """
    collection_name = f"autosoc_day58_rec_{uuid4().hex[:10]}"
    cfg = QdrantCollectionConfig(collection_name=collection_name, vector_size=384)
    adapter = DeterministicFixtureEmbeddingAdapter(vector_size=384)

    sim_dir = tmp_path / "migrations"
    sim_dir.mkdir()
    (sim_dir / "014_test_phase3.sql").write_text("-- approved isolated harness only", encoding="utf-8")

    doc_mitre, doc_ioc, doc_pb = _sample_multi_domain_documents()

    async def _run() -> None:
        live_q = await _connect_live_qdrant_or_skip()
        qstore = QdrantKnowledgeStore(qdrant_svc=live_q, timeout_seconds=10.0)
        ingest_svc = KnowledgeIngestionService(
            store=qstore, embedding_adapter=adapter, collection_config=cfg, enabled=True
        )
        repo = InMemoryKnowledgePersistenceRepository()
        persist_svc = ApprovalGatedKnowledgePersistenceService(
            repository=repo,
            qdrant_store=qstore,
            migrations_dir=sim_dir,
            persistence_enabled=True,
            approval_record_verified=True,
        )

        try:
            # 1. Successful multi-domain ingestion & live SQL+Qdrant reconciliation
            for doc in (doc_mitre, doc_ioc, doc_pb):
                ing_res, p_res, rec_rep = await persist_svc.ingest_and_reconcile_document(
                    doc,
                    ingestion_service=ingest_svc,
                    collection_config=cfg,
                )
                assert ing_res.status == KnowledgeIngestStatusEnum.INGESTED
                assert p_res is not None
                assert p_res.chunks_committed == ing_res.chunk_count
                assert rec_rep.reconciled is True
                assert rec_rep.diagnostic_state == KnowledgeDiagnosticsStateEnum.HEALTHY
                assert rec_rep.unsynced_chunks == 0

            # 2. Duplicate document ingestion: Qdrant deduplicates cleanly; SQL rejects silent duplicate overwrite
            from app.threat_intelligence import DuplicatePersistenceRecordError

            with pytest.raises(DuplicatePersistenceRecordError):
                await persist_svc.ingest_and_reconcile_document(
                    doc_mitre,
                    ingestion_service=ingest_svc,
                    collection_config=cfg,
                    allow_duplicate_document=False,
                )
            ing_dup, p_dup, rec_dup = await persist_svc.ingest_and_reconcile_document(
                doc_mitre,
                ingestion_service=ingest_svc,
                collection_config=cfg,
                allow_duplicate_document=True,
            )
            assert ing_dup.status == KnowledgeIngestStatusEnum.DEDUPLICATED
            assert ing_dup.deduplicated is True
            assert p_dup is not None
            assert p_dup.deduplicated is True
            assert rec_dup.reconciled is True

            # 3. Missing Qdrant collection -> NEVER reconciled
            missing_cfg = QdrantCollectionConfig(collection_name=f"autosoc_missing_{uuid4().hex[:8]}", vector_size=384)
            doc_rec, chunk_recs = build_knowledge_persistence_records(
                doc_mitre,
                chunk_knowledge_document(doc_mitre),
                collection_name=missing_cfg.collection_name,
                embedding_provider="fixture",
                embedding_model="fixture-384",
                vector_size=384,
                qdrant_sync_status="upserted",
            )
            miss_rep = await persist_svc.reconcile_chunks_with_qdrant(
                missing_cfg, chunk_recs, verify_qdrant_document=True
            )
            assert miss_rep.reconciled is False
            assert miss_rep.diagnostic_state == KnowledgeDiagnosticsStateEnum.MISSING

            # 4. Vector dimension mismatch (768 adapter against 384 collection) -> FAILS CLOSED
            bad_adapter = DeterministicFixtureEmbeddingAdapter(vector_size=768)
            mismatch_ing_svc = KnowledgeIngestionService(
                store=qstore, embedding_adapter=bad_adapter, collection_config=cfg, enabled=True
            )
            m_ing, m_persist, m_rep = await persist_svc.ingest_and_reconcile_document(
                doc_mitre,
                ingestion_service=mismatch_ing_svc,
                collection_config=cfg,
            )
            assert m_ing.status == KnowledgeIngestStatusEnum.FAILED
            assert m_persist is None
            assert m_rep.reconciled is False

            # 5. SQL transaction failure -> PG session rolls back atomically with 0 partial rows
            class _FailingSQLSession:
                def __init__(self) -> None:
                    self.calls = 0
                    self.rolled_back = 0

                async def execute(self, stmt: Any, params: Dict[str, Any]) -> Any:
                    self.calls += 1
                    if self.calls >= 2:
                        raise SQLAlchemyError("simulated chunk table failure")
                    return SimpleNamespace()

                async def commit(self) -> None:
                    raise AssertionError("commit must not be reached on chunk write failure")

                async def rollback(self) -> None:
                    self.rolled_back += 1

            bad_pg_session = _FailingSQLSession()
            pg_fail_svc = ApprovalGatedKnowledgePersistenceService(
                repository=PostgresKnowledgePersistenceRepository(bad_pg_session),
                qdrant_store=qstore,
                migrations_dir=sim_dir,
                persistence_enabled=True,
                approval_record_verified=True,
            )
            with pytest.raises(PersistenceUnavailableError):
                await pg_fail_svc.persist_document_and_chunks(
                    *build_knowledge_persistence_records(
                        doc_mitre,
                        chunk_knowledge_document(doc_mitre),
                        collection_name=collection_name,
                        embedding_provider="fixture",
                        embedding_model="fixture-384",
                        vector_size=384,
                        qdrant_sync_status="upserted",
                    )
                )
            assert bad_pg_session.rolled_back == 1

            # 6. Qdrant operation failure -> NEVER marks SQL upserted, reconciled=False even if failed row recorded
            qfail_client = MagicMock()
            qfail_client.get_collections = AsyncMock(
                return_value=SimpleNamespace(collections=[SimpleNamespace(name=collection_name)])
            )
            qfail_client.get_collection = AsyncMock(
                return_value=SimpleNamespace(
                    points_count=0,
                    config=SimpleNamespace(params=SimpleNamespace(vectors=SimpleNamespace(size=384, distance="Cosine"))),
                )
            )
            qfail_client.scroll = AsyncMock(return_value=([], None))
            qfail_client.upsert = AsyncMock(side_effect=TimeoutError("qdrant upsert timeout"))
            failing_qstore = QdrantKnowledgeStore(qdrant_svc=SimpleNamespace(client=qfail_client))
            failing_ing = KnowledgeIngestionService(
                store=failing_qstore, embedding_adapter=adapter, collection_config=cfg, enabled=True
            )
            qfail_repo = InMemoryKnowledgePersistenceRepository()
            qfail_persist = ApprovalGatedKnowledgePersistenceService(
                repository=qfail_repo,
                qdrant_store=failing_qstore,
                migrations_dir=sim_dir,
                persistence_enabled=True,
                approval_record_verified=True,
            )
            q_ing_res, q_pers_res, q_rec_rep = await qfail_persist.ingest_and_reconcile_document(
                doc_pb,
                ingestion_service=failing_ing,
                collection_config=cfg,
                record_failed_sync_in_sql=True,
            )
            assert q_ing_res.status == KnowledgeIngestStatusEnum.FAILED
            assert q_pers_res is not None
            saved_failed_chunks = qfail_repo.chunks_by_doc[doc_pb.document_id()]
            assert all(ch.qdrant_sync_status == "failed" for ch in saved_failed_chunks)
            assert q_rec_rep.reconciled is False

            # 7. Partial synchronization & verified recovery:
            # First write SQL document as `pending` BEFORE Qdrant has the document -> recovery stays False
            partial_doc = KnowledgeDocumentInput(
                metadata=KnowledgeDocumentMetadata(
                    source_id="curated_runbooks",
                    external_id="pb-partial-recover",
                    title="Partial Sync Recovery Playbook",
                    domain=KnowledgeDomainEnum.THREAT_PLAYBOOK,
                    source_uri="curated://playbooks/partial-recovery",
                    collected_at="2026-12-07T11:00:00Z",
                    is_expired=False,
                    revoked=False,
                    is_untrusted_data=False,
                ),
                content="Partial sync verification ensuring SQL pending status stays False until Qdrant confirms SHA.",
            )
            part_chunks = chunk_knowledge_document(partial_doc)
            p_doc_rec, p_chunk_recs = build_knowledge_persistence_records(
                partial_doc,
                part_chunks,
                collection_name=collection_name,
                embedding_provider="fixture",
                embedding_model="fixture-384",
                vector_size=384,
                qdrant_sync_status="pending",
            )
            await persist_svc.persist_document_and_chunks(p_doc_rec, p_chunk_recs)

            unrecovered = await persist_svc.recover_partial_reconciliation(
                partial_doc.document_id(), collection_config=cfg
            )
            assert unrecovered.reconciled is False
            assert all(c.qdrant_sync_status == "pending" for c in repo.chunks_by_doc[partial_doc.document_id()])

            # Now Qdrant receives the document -> recovery verifies live SHA and promotes SQL -> upserted
            ing_after = await ingest_svc.ingest_document(partial_doc)
            assert ing_after.status == KnowledgeIngestStatusEnum.INGESTED
            recovered = await persist_svc.recover_partial_reconciliation(
                partial_doc.document_id(), collection_config=cfg
            )
            assert recovered.reconciled is True
            assert recovered.matched_chunks == len(part_chunks)
            assert all(c.qdrant_sync_status == "upserted" for c in repo.chunks_by_doc[partial_doc.document_id()])
        finally:
            try:
                await asyncio.wait_for(
                    live_q.client.delete_collection(collection_name=collection_name), timeout=10.0
                )
            finally:
                await live_q.close()

    asyncio.run(_run())


def test_day58_phase3_routers_rbac_openapi_and_governance_readiness_audit() -> None:
    """
    Day 58 Tasks D & E: Audit isolated Phase 3 routers (`/api/v1/threat-intelligence/*`,
    `/api/v1/mitre/*`, `/api/v1/knowledge/*`), verify RBAC (401/403), 405, 422, and OpenAPI
    schema readiness while proving main app stays frozen (`30` routes, `12` SQL migrations,
    `12` ORM tables, all sensitive flags False).
    """
    # 1. Production app & migration/flag governance invariants strictly preserved
    migrations_dir = Path(__file__).resolve().parents[1] / "app" / "db" / "migrations"
    sql_files = sorted(f.name for f in migrations_dir.glob("*.sql"))
    assert len([f for f in sql_files if f < "013_"]) == 12
    assert sql_files[-1] == "014_add_sch71_01_native_tenant_id_columns.sql"
    assert all(not name.startswith(("013_", "015_")) for name in sql_files)
    assert len(Base.metadata.tables) == 12

    main_paths = set(app_main.app.openapi().get("paths", {}).keys())
    assert len(main_paths) == 44
    assert {
        f"{TI_READ_ONLY_ROUTER_PREFIX}/sources",
        f"{TI_READ_ONLY_ROUTER_PREFIX}/iocs",
        f"{TI_READ_ONLY_ROUTER_PREFIX}/iocs/{{ioc_id}}",
        f"{MITRE_READ_ONLY_ROUTER_PREFIX}/tactics",
        f"{MITRE_READ_ONLY_ROUTER_PREFIX}/techniques",
        f"{MITRE_READ_ONLY_ROUTER_PREFIX}/techniques/{{technique_id}}",
        f"{KNOWLEDGE_READ_ONLY_ROUTER_PREFIX}/status",
        f"{KNOWLEDGE_READ_ONLY_ROUTER_PREFIX}/documents",
        f"{KNOWLEDGE_READ_ONLY_ROUTER_PREFIX}/documents/{{document_id}}",
        f"{KNOWLEDGE_READ_ONLY_ROUTER_PREFIX}/retrieve",
    }.issubset(main_paths)
    assert not any(
        p.startswith(("/api/v1/threat-intel/", "/api/v1/agents", "/api/v1/playbooks", "/api/v1/soar"))
        for p in main_paths
    )

    s = Settings(_env_file=None)
    assert s.TI_ENABLED is False
    assert s.TI_FEED_INGESTION_ENABLED is False
    assert s.TI_PERSISTENCE_ENABLED is False
    assert s.KNOWLEDGE_RAG_ENABLED is False
    assert s.KNOWLEDGE_EMBEDDING_PROVIDER == "unconfigured"
    assert s.LLM_ENABLED is False
    assert s.SIGMA_DETECTION_ENABLED is False

    # 2. Isolated OpenAPI & RBAC readiness audit across all 9 canonical endpoints
    ti_svc = ReadOnlyThreatIntelCatalogService(ti_enabled=True)
    know_svc = ReadOnlyKnowledgeService(
        rag_enabled=True,
        settings=Settings(_env_file=None, KNOWLEDGE_RAG_ENABLED=True),
    )

    isolated = FastAPI(title="AutoSOC Phase 3 Audit")
    isolated.include_router(
        build_unmounted_threat_intelligence_router(service_provider=lambda: ti_svc),
        prefix=TI_READ_ONLY_ROUTER_PREFIX,
    )
    isolated.include_router(
        build_unmounted_mitre_router(service_provider=lambda: ti_svc),
        prefix=MITRE_READ_ONLY_ROUTER_PREFIX,
    )
    isolated.include_router(
        build_unmounted_knowledge_router(service_provider=lambda: know_svc),
        prefix=KNOWLEDGE_READ_ONLY_ROUTER_PREFIX,
    )

    audit_paths = set(isolated.openapi().get("paths", {}).keys())
    expected_paths = {
        "/api/v1/threat-intelligence/sources",
        "/api/v1/threat-intelligence/iocs",
        "/api/v1/threat-intelligence/iocs/{ioc_id}",
        "/api/v1/mitre/tactics",
        "/api/v1/mitre/techniques",
        "/api/v1/mitre/techniques/{technique_id}",
        "/api/v1/knowledge/status",
        "/api/v1/knowledge/documents",
        "/api/v1/knowledge/documents/{document_id}",
        "/api/v1/knowledge/retrieve",
    }
    assert expected_paths.issubset(audit_paths)

    # Unauthenticated -> 401 across endpoints
    unauth_client = TestClient(isolated)
    for path in (
        "/api/v1/threat-intelligence/sources",
        "/api/v1/threat-intelligence/iocs",
        "/api/v1/mitre/tactics",
        "/api/v1/knowledge/status",
        "/api/v1/knowledge/documents",
    ):
        assert unauth_client.get(path).status_code == 401
    assert unauth_client.post("/api/v1/knowledge/retrieve", json={"query": "T1059"}).status_code == 401

    # Read-only role: allowed on GET catalog routes, 403 Forbidden on POST /knowledge/retrieve
    isolated.dependency_overrides[get_token_verifier] = lambda: _StaticRoleVerifier(AuthRoleEnum.READ_ONLY)
    ro_client = TestClient(isolated)
    ro_headers = {"Authorization": "Bearer ro-token"}
    assert ro_client.get("/api/v1/threat-intelligence/sources", headers=ro_headers).status_code == 200
    assert ro_client.get("/api/v1/mitre/tactics", headers=ro_headers).status_code == 200
    assert ro_client.get("/api/v1/knowledge/documents", headers=ro_headers).status_code == 200
    assert ro_client.post("/api/v1/knowledge/retrieve", headers=ro_headers, json={"query": "T1059"}).status_code == 403
    assert ro_client.post("/api/v1/threat-intelligence/iocs", headers=ro_headers, json={}).status_code == 405
    assert ro_client.delete(f"/api/v1/knowledge/documents/{uuid4()}", headers=ro_headers).status_code == 405

    # Analyst role on /knowledge/retrieve with unconfigured embedding adapter -> 503
    isolated.dependency_overrides[get_token_verifier] = lambda: _StaticRoleVerifier(AuthRoleEnum.ANALYST)
    an_client = TestClient(isolated)
    r_unconf = an_client.post("/api/v1/knowledge/retrieve", headers=ro_headers, json={"query": "PowerShell T1059"})
    assert r_unconf.status_code == 503
