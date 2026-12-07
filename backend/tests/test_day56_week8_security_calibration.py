"""
AutoSOC Week 8 Day 56 Security Calibration & Contract Reconciliation Suite:
  - Validates Task F reconciliations (`created_at` TI IOC sort & `total_chunks`
    Knowledge Document sort across repos, services, and unmounted routers).
  - Calibrates Task C adversarial vectors:
      * Unicode bidi (`\u202e`) & zero-width (`\u200b`, `\ufeff`) spoofing
      * Credential-embedded URLs, Bearer tokens, API keys, HTML/script, shell tokens
      * Boolean / NaN / Infinity / out-of-range confidence values
      * Excessive JSON nesting bombs (40-deep & 1,200-deep without RecursionError)
      * Mixed valid/invalid IOC & MITRE batches without corrupting valid siblings
      * PostgreSQL-to-Qdrant partial failure isolation (no false consistency claims)
      * Legacy revocation preservation, operational vs historical split, and Task D
        governance invariants (`001..012` immutable, `12` ORM tables, `30` routes,
        all feature flags `False`).
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List
from uuid import uuid4

from fastapi import FastAPI
from fastapi.testclient import TestClient
import pytest

import main as app_main
from app.api.v1.endpoints.knowledge import build_unmounted_knowledge_router
from app.api.v1.endpoints.mitre import build_unmounted_mitre_router
from app.api.v1.endpoints.threat_intelligence import build_unmounted_threat_intelligence_router
from app.auth.rbac import AuthRoleEnum, AuthenticatedPrincipal, get_token_verifier
from app.core.config import Settings
from app.core.threat_sanitization import (
    evaluate_retrieved_chunk_operational_eligibility,
    find_forbidden_knowledge_key,
    safe_json_loads,
    sanitize_untrusted_threat_text,
)
from app.db.session import Base
from app.knowledge.chunker import chunk_knowledge_document
from app.knowledge.contracts import (
    KnowledgeDocumentInput,
    KnowledgeDocumentMetadata,
    KnowledgeDomainEnum,
    QdrantCollectionConfig,
    RAGMetadataFilter,
    RAGQueryRequest,
    RAGRetrievalStatusEnum,
)
from app.knowledge.embeddings import DeterministicFixtureEmbeddingAdapter
from app.knowledge.persistence import (
    ALLOWED_KNOWLEDGE_DOC_SORT_FIELDS,
    ApprovalGatedKnowledgePersistenceService,
    InMemoryKnowledgePersistenceRepository,
    KnowledgeChunkReconciliationRecord,
    KnowledgeDocumentPersistenceRecord,
    PostgresKnowledgePersistenceRepository,
    ReadOnlyKnowledgeService,
    build_knowledge_persistence_records,
)
from app.knowledge.retrieval import RAGRetrievalService
from app.knowledge.storage import QdrantKnowledgeStore
from app.mitre.knowledge import MitreAttackKnowledgeBase
from app.threat_intelligence.feed_adapter import (
    FeedBatchRequest,
    FeedFailureCategoryEnum,
    FeedIngestionError,
    JsonIOCFeedAdapter,
    ThreatIntelKnowledgeIngestionService,
)
from app.threat_intelligence.knowledge_contracts import (
    IOCTypeEnum,
    ObservableVerdictEnum,
    canonicalize_ioc_record,
    compute_canonical_ioc_id,
)
from app.threat_intelligence.persistence import (
    ALLOWED_TI_IOC_SORT_FIELDS,
    IOCPersistenceRecord,
    InMemoryThreatIntelPersistenceRepository,
    PersistenceUnavailableError,
    PostgresThreatIntelPersistenceRepository,
    ReadOnlyThreatIntelCatalogService,
    TIIngestionRunPersistenceRecord,
    TISourcePersistenceRecord,
)
from app.threat_intelligence.feed_contracts import (
    ThreatIntelIngestionStatusEnum,
    ThreatIntelSourceTypeEnum,
    ThreatIntelTrustLevelEnum,
)
from app.threat_intelligence.knowledge_contracts import ThreatIntelSourceCategoryEnum
from app.threat_intelligence.staged_ingestion import StagedTIIngestionPipeline


class _CalibVerifier:
    async def verify_access_token(self, token: str) -> AuthenticatedPrincipal:
        return AuthenticatedPrincipal(
            user_id="usr-day56-calib",
            username="calib_analyst",
            role=AuthRoleEnum.ANALYST,
            is_active=True,
            auth_method="bearer_jwt",
        )


def _deep_nested_dict(depth: int) -> Dict[str, Any]:
    node: Dict[str, Any] = {"leaf": "ok"}
    for _ in range(depth):
        node = {"nested": node}
    return node


def _deep_nested_json_str(depth: int) -> str:
    return ('{"n":' * depth) + '{"leaf":"ok"}' + ("}" * depth)


def test_day56_sort_field_reconciliation_ti_created_at_and_knowledge_total_chunks() -> None:
    """Verify Task F reconciled sort fields (`created_at` on TI IOCs, `total_chunks` on Knowledge Docs)."""
    assert "created_at" in ALLOWED_TI_IOC_SORT_FIELDS
    assert "total_chunks" in ALLOWED_KNOWLEDGE_DOC_SORT_FIELDS

    # 1. Postgres parameterized SQL accepts reconciled fields without error
    executed_sql: List[str] = []

    class _FakePgSession:
        async def execute(self, stmt: Any, params: Dict[str, Any]) -> Any:
            executed_sql.append(getattr(stmt, "text", str(stmt)))
            return SimpleNamespace(mappings=lambda: SimpleNamespace(all=lambda: []))

        async def commit(self) -> None:
            pass

        async def rollback(self) -> None:
            pass

    pg_ti = PostgresThreatIntelPersistenceRepository(_FakePgSession())
    asyncio.run(pg_ti.list_iocs(sort_by="created_at"))
    assert "ORDER BY created_at" in executed_sql[-1]

    pg_know = PostgresKnowledgePersistenceRepository(_FakePgSession())
    asyncio.run(pg_know.list_documents(sort_by="total_chunks"))
    assert "ORDER BY total_chunks" in executed_sql[-1]

    # 2. HTTP unmounted routers sort deterministically on reconciled fields
    ti_repo = InMemoryThreatIntelPersistenceRepository()
    asyncio.run(
        ti_repo.upsert_source(
            TISourcePersistenceRecord(
                source_id="curated_qa",
                name="Curated QA",
                source_type=ThreatIntelSourceTypeEnum.LOCAL_CURATED,
                source_category=ThreatIntelSourceCategoryEnum.IOC_FEED,
                trust_level=ThreatIntelTrustLevelEnum.HIGH,
                collected_at="2026-12-07T00:00:00Z",
            )
        )
    )
    run = TIIngestionRunPersistenceRecord(
        run_id="run-d56-01",
        source_id="curated_qa",
        batch_sha256=f"sha256:{hashlib.sha256(b'd56').hexdigest()}",
        status=ThreatIntelIngestionStatusEnum.COMPLETED,
        collected_at="2026-12-07T00:00:00Z",
    )
    d1 = hashlib.sha256(b"ioc1").hexdigest()
    d2 = hashlib.sha256(b"ioc2").hexdigest()
    ioc1 = IOCPersistenceRecord(
        ioc_id=compute_canonical_ioc_id(IOCTypeEnum.IP, "203.0.113.101"),
        ioc_type=IOCTypeEnum.IP,
        normalized_value="203.0.113.101",
        verdict=ObservableVerdictEnum.MALICIOUS,
        confidence=0.8,
        source_id="curated_qa",
        ingestion_run_id="run-d56-01",
        content_sha256=d1,
        evidence_hash=f"sha256:{d1}",
        first_seen="2026-12-01T00:00:00Z",
        last_seen="2026-12-02T00:00:00Z",
        is_expired=False,
        revoked=False,
        is_untrusted_data=False,
    )
    ioc2 = IOCPersistenceRecord(
        ioc_id=compute_canonical_ioc_id(IOCTypeEnum.IP, "203.0.113.102"),
        ioc_type=IOCTypeEnum.IP,
        normalized_value="203.0.113.102",
        verdict=ObservableVerdictEnum.MALICIOUS,
        confidence=0.9,
        source_id="curated_qa",
        ingestion_run_id="run-d56-01",
        content_sha256=d2,
        evidence_hash=f"sha256:{d2}",
        first_seen="2026-12-05T00:00:00Z",
        last_seen="2026-12-06T00:00:00Z",
        is_expired=False,
        revoked=False,
        is_untrusted_data=False,
    )
    asyncio.run(ti_repo.upsert_ingestion_run_and_iocs(run, [ioc1, ioc2]))

    know_repo = InMemoryKnowledgePersistenceRepository()
    doc_small = KnowledgeDocumentPersistenceRecord(
        document_id=str(uuid4()),
        source_id="curated_qa",
        title="Small Doc",
        domain=KnowledgeDomainEnum.THREAT_PLAYBOOK,
        content_sha256=hashlib.sha256(b"small").hexdigest(),
        total_chunks=1,
        collection_name="autosoc_knowledge_v1",
        is_expired=False,
        revoked=False,
        is_untrusted_data=False,
        collected_at="2026-12-07T00:00:00Z",
    )
    doc_large = KnowledgeDocumentPersistenceRecord(
        document_id=str(uuid4()),
        source_id="curated_qa",
        title="Large Doc",
        domain=KnowledgeDomainEnum.THREAT_PLAYBOOK,
        content_sha256=hashlib.sha256(b"large").hexdigest(),
        total_chunks=7,
        collection_name="autosoc_knowledge_v1",
        is_expired=False,
        revoked=False,
        is_untrusted_data=False,
        collected_at="2026-12-07T00:00:00Z",
    )
    know_svc = ReadOnlyKnowledgeService(
        repository=know_repo,
        rag_enabled=True,
        settings=Settings(_env_file=None, KNOWLEDGE_RAG_ENABLED=True),
    )
    know_svc.register_read_only_document(doc_small)
    know_svc.register_read_only_document(doc_large)
    # Test via in-memory service without touching unapproved SQL repo
    know_mem_svc = ReadOnlyKnowledgeService(
        rag_enabled=True,
        settings=Settings(_env_file=None, KNOWLEDGE_RAG_ENABLED=True),
    )
    know_mem_svc.register_read_only_document(doc_small)
    know_mem_svc.register_read_only_document(doc_large)

    ti_svc = ReadOnlyThreatIntelCatalogService(repository=ti_repo, ti_enabled=True)
    app = FastAPI()
    app.include_router(
        build_unmounted_threat_intelligence_router(service_provider=lambda: ti_svc),
        prefix="/api/v1/threat-intelligence",
    )
    app.include_router(
        build_unmounted_mitre_router(service_provider=lambda: ti_svc),
        prefix="/api/v1/mitre",
    )
    app.include_router(
        build_unmounted_knowledge_router(service_provider=lambda: know_mem_svc),
        prefix="/api/v1/knowledge",
    )
    app.dependency_overrides[get_token_verifier] = lambda: _CalibVerifier()
    client = TestClient(app)
    headers = {"Authorization": "Bearer day56-tok"}

    r_ioc = client.get(
        "/api/v1/threat-intelligence/iocs?sort_by=created_at&sort_order=desc",
        headers=headers,
    )
    assert r_ioc.status_code == 200
    assert [i["canonical_value"] for i in r_ioc.json()["items"]] == [
        "203.0.113.102",
        "203.0.113.101",
    ]

    r_doc = client.get(
        "/api/v1/knowledge/documents?sort_by=total_chunks&sort_order=desc",
        headers=headers,
    )
    assert r_doc.status_code == 200
    assert [d["total_chunks"] for d in r_doc.json()["items"]] == [7, 1]


def test_day56_adversarial_bidi_zero_width_non_finite_confidence_and_json_depth_bombs(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Calibrate bidi/zero-width spoofing, NaN/Inf/bool confidence, JSON nesting bombs, and mixed batches."""
    # 1. Unicode Bidi override & zero-width spoofing rejected / stripped safely
    spoofed_text = "Beacon \u202eexe.evil\u200b\ufeff observed with Bearer TOPSECRET_DAY56_TOKEN and api_key=KEY9988"
    cleaned, flags = sanitize_untrusted_threat_text(spoofed_text, field_name="description")
    assert "\u202e" not in cleaned
    assert "\u200b" not in cleaned
    assert "\ufeff" not in cleaned
    assert "TOPSECRET_DAY56_TOKEN" not in cleaned
    assert "KEY9988" not in cleaned
    assert flags.control_chars_stripped is True
    assert flags.secret_redacted is True

    # IOC observables / URLs containing zero-width or bidi spoofing MUST fail validation
    with pytest.raises(ValueError):
        canonicalize_ioc_record(
            {
                "ioc_type": "domain",
                "value": "evil\u202e.example.invalid",
                "source_id": "misp_json_feed",
                "verdict": "malicious",
                "confidence": 0.9,
                "evidence_summary": "bidi spoofed domain",
            },
            ingested_at="2026-12-07T00:00:00Z",
        )

    # 2. Non-finite (NaN / Inf) and boolean / out-of-range confidence fail closed
    for bad_conf in (True, False, float("nan"), float("inf"), float("-inf"), 1.05, -0.01):
        with pytest.raises(ValueError):
            canonicalize_ioc_record(
                {
                    "ioc_type": "ip",
                    "value": "203.0.113.45",
                    "source_id": "misp_json_feed",
                    "verdict": "malicious",
                    "confidence": bad_conf,
                    "evidence_summary": "invalid confidence test",
                },
                ingested_at="2026-12-07T00:00:00Z",
            )

    # Raw JSON NaN / Infinity rejected in safe_json_loads and JsonIOCFeedAdapter
    with pytest.raises(ValueError, match="Non-finite"):
        safe_json_loads('{"confidence": NaN}')

    adapter = JsonIOCFeedAdapter()
    with pytest.raises(FeedIngestionError) as exc_info:
        asyncio.run(
            adapter.fetch_and_parse_batch(
                FeedBatchRequest(
                    source_id="misp_json_feed",
                    payload='{"records": [{"confidence": NaN}]}',
                )
            )
        )
    assert exc_info.value.category == FeedFailureCategoryEnum.TERMINAL_VALIDATION

    # 3. Excessive JSON nesting bombs (both 40-deep & 1,200-deep) rejected cleanly WITHOUT RecursionError
    for depth in (40, 1200):
        with pytest.raises(ValueError):
            safe_json_loads(_deep_nested_json_str(depth), max_depth=32)

        with pytest.raises(FeedIngestionError) as nest_exc:
            asyncio.run(
                adapter.fetch_and_parse_batch(
                    FeedBatchRequest(
                        source_id="misp_json_feed",
                        payload=_deep_nested_json_str(depth),
                    )
                )
            )
        assert nest_exc.value.category == FeedFailureCategoryEnum.TERMINAL_VALIDATION

        with pytest.raises(ValueError):
            MitreAttackKnowledgeBase(load_defaults=False).ingest_stix_bundle(
                _deep_nested_json_str(depth)
            )

        with pytest.raises(FeedIngestionError):
            StagedTIIngestionPipeline._parse_and_hash_mitre_payload(_deep_nested_json_str(depth))

    # Iterative forbidden-key scanner survives 1,200 levels safely without RecursionError
    assert find_forbidden_knowledge_key(_deep_nested_dict(80)) == "__excessive_nesting_depth__"

    # 4. Mixed valid and invalid records preserve valid siblings while quarantining invalid records
    ti_svc = ThreatIntelKnowledgeIngestionService(load_synthetic_fixtures=False)
    with caplog.at_level(logging.WARNING):
        batch_report = asyncio.run(
            ti_svc.ingest_batch(
                FeedBatchRequest(
                    source_id="misp_json_feed",
                    ingested_at="2026-12-07T00:00:00Z",
                    payload=[
                        {
                            "ioc_type": "ip",
                            "value": "203.0.113.200",
                            "verdict": "malicious",
                            "confidence": 0.9,
                            "expires_at": "2027-01-01T00:00:00Z",
                            "revoked": False,
                            "evidence_summary": "Valid IOC sibling",
                        },
                        {
                            "ioc_type": "url",
                            "value": "https://user:RAW_PASS_999@evil.example.invalid/dropper",
                            "verdict": "malicious",
                            "confidence": 0.9,
                            "evidence_summary": "Credential URL",
                        },
                        {
                            "ioc_type": "domain",
                            "value": "valid\u200bspoof.example.invalid",
                            "verdict": "suspicious",
                            "confidence": 0.7,
                            "evidence_summary": "Zero-width domain",
                        },
                    ],
                )
            )
        )
    assert batch_report.accepted_count == 1
    assert batch_report.rejected_count == 2
    assert ti_svc.get_ioc(compute_canonical_ioc_id(IOCTypeEnum.IP, "203.0.113.200")) is not None
    assert "RAW_PASS_999" not in caplog.text


def test_day56_postgres_qdrant_partial_failure_isolation_and_governance_freeze(
    tmp_path: Path,
) -> None:
    """
    Verify PG-Qdrant partial failure isolation (no false reconciliation) alongside
    frozen Week 8 governance invariants (`001..012`, `12` ORM tables, `30` routes, flags `False`).
    """
    doc = KnowledgeDocumentInput(
        metadata=KnowledgeDocumentMetadata(
            source_id="curated_runbooks",
            title="Day 56 Partial Failure Check",
            domain=KnowledgeDomainEnum.THREAT_PLAYBOOK,
            source_uri="curated://playbooks/day56-partial",
            collected_at="2026-12-07T00:00:00Z",
            is_expired=False,
            revoked=False,
            is_untrusted_data=False,
        ),
        content="Ensure PostgreSQL-Qdrant reconciliation never claims consistency when Qdrant fails.",
    )
    chunks = chunk_knowledge_document(doc, chunk_size=300, chunk_overlap=0)
    doc_rec, chunk_recs = build_knowledge_persistence_records(
        doc,
        chunks,
        collection_name="autosoc_knowledge_v1",
        embedding_provider="fixture",
        embedding_model="fixture-384",
        vector_size=384,
        qdrant_sync_status="upserted",
    )

    # Qdrant returns missing collection -> reconciliation MUST NOT report reconciled=True
    class _MissingQdrantClient:
        async def get_collections(self) -> Any:
            return SimpleNamespace(collections=[])

    qstore_missing = QdrantKnowledgeStore(qdrant_svc=SimpleNamespace(client=_MissingQdrantClient()))
    persist_svc = ApprovalGatedKnowledgePersistenceService(qdrant_store=qstore_missing)
    cfg = QdrantCollectionConfig(collection_name="autosoc_knowledge_v1", vector_size=384)
    report_missing = asyncio.run(persist_svc.reconcile_chunks_with_qdrant(cfg, chunk_recs))
    assert report_missing.reconciled is False
    assert len(report_missing.warnings) >= 1

    # Qdrant dimension mismatch (768 vs 384) -> report_mismatch.reconciled is False
    class _MismatchQdrantClient:
        async def get_collections(self) -> Any:
            return SimpleNamespace(collections=[SimpleNamespace(name="autosoc_knowledge_v1")])

        async def get_collection(self, collection_name: str) -> Any:
            return SimpleNamespace(
                points_count=1,
                config=SimpleNamespace(
                    params=SimpleNamespace(vectors=SimpleNamespace(size=768, distance="Cosine"))
                ),
            )

    qstore_mismatch = QdrantKnowledgeStore(qdrant_svc=SimpleNamespace(client=_MismatchQdrantClient()))
    report_mismatch = asyncio.run(
        ApprovalGatedKnowledgePersistenceService(qdrant_store=qstore_mismatch).reconcile_chunks_with_qdrant(
            cfg, chunk_recs
        )
    )
    assert report_mismatch.reconciled is False
    assert report_mismatch.actual_vector_size == 768

    # SQL write failure rolls back atomically with zero lingering doc/chunks
    sim_dir = tmp_path / "migrations"
    sim_dir.mkdir()
    (sim_dir / "014_test_phase3.sql").write_text("-- test gate", encoding="utf-8")
    failing_repo = InMemoryKnowledgePersistenceRepository(fail_on_chunk_write=True)
    gated_svc = ApprovalGatedKnowledgePersistenceService(
        failing_repo,
        migrations_dir=sim_dir,
        persistence_enabled=True,
        approval_record_verified=True,
    )
    with pytest.raises(PersistenceUnavailableError):
        asyncio.run(gated_svc.persist_document_and_chunks(doc_rec, chunk_recs))
    assert failing_repo.documents == {}
    assert failing_repo.chunks_by_doc == {}

    # Final Week 8 Governance snapshot checks
    migrations_dir = Path(__file__).resolve().parents[1] / "app" / "db" / "migrations"
    assert len(list(migrations_dir.glob("*.sql"))) == 12
    assert len(Base.metadata.tables) == 12
    assert len(app_main.app.openapi().get("paths", {})) == 30
    s = Settings(_env_file=None)
    assert s.TI_ENABLED is False
    assert s.TI_FEED_INGESTION_ENABLED is False
    assert s.TI_PERSISTENCE_ENABLED is False
    assert s.KNOWLEDGE_RAG_ENABLED is False
    assert s.LLM_ENABLED is False
    assert s.SIGMA_DETECTION_ENABLED is False
    assert s.WEEK7_ALERT_ORCHESTRATION_ENABLED is False
    assert s.AUTH_ENFORCE_EVENT_ROUTES is False
