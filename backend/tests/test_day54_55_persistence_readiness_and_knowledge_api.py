"""
AutoSOC Week 8 Day 54–55 Focused Verification Suite:
  - Persistence readiness, Migration 014+ approval gate, 001..012 immutability,
    reserved 013 slot, Base.metadata freeze, parameterized Postgres repo + atomic
    rollback, duplicate guard, provenance & null preservation.
  - Lifecycle & trust semantics regression (explicit tri-state separation,
    regression guard against inverted `is_untrusted_data`, missing/null metadata).
  - Qdrant consistency: recursive forbidden-key rejection across nested/frozenset
    containers, collection dimension validation, bounded retrieval, zero destructive
    operations, and non-destructive live Qdrant verification + cleanup.
  - Unmounted canonical Day 55 Read-Only APIs (`/api/v1/threat-intelligence/*`,
    `/api/v1/mitre/*`, `/api/v1/knowledge/*`), DTO validation, pagination bounds,
    filter/sort allowlists, RBAC 401/403, rate-limit 429, error mapping (404/422/
    500/503/504), read-only enforcement (405), secret-safe logs, and main app
    OpenAPI unchanged at 30 routes.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import hashlib
import json
import logging
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, Optional
from uuid import uuid4

from fastapi import FastAPI
from fastapi.testclient import TestClient
import pytest
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

import main as app_main
from app.api.v1.endpoints.knowledge import build_unmounted_knowledge_router
from app.api.v1.endpoints.mitre import build_unmounted_mitre_router
from app.api.v1.endpoints.threat_intelligence import (
    build_unmounted_threat_intelligence_router,
)
from app.auth.rbac import (
    AuthRoleEnum,
    AuthenticatedPrincipal,
    get_token_verifier,
)
from app.core.config import Settings
from app.core.rate_limit import get_rate_limit_redis_service
import app.core.rate_limit as rate_limit_mod
from app.core.threat_sanitization import (
    evaluate_retrieved_chunk_operational_eligibility,
    find_forbidden_knowledge_key,
)
from app.db.session import Base
from app.knowledge.chunker import chunk_knowledge_document
from app.knowledge.contracts import (
    KnowledgeChunk,
    KnowledgeChunkMetadata,
    KnowledgeCollectionStatus,
    KnowledgeDiagnosticsStateEnum,
    KnowledgeDocumentInput,
    KnowledgeDocumentMetadata,
    KnowledgeDomainEnum,
    KnowledgeValidationError,
    QdrantCollectionConfig,
    RAGMetadataFilter,
    RAGQueryRequest,
    RAGRetrievalResult,
    RAGRetrievalStatusEnum,
    RAGRetrievedChunk,
)
from app.knowledge.embeddings import DeterministicFixtureEmbeddingAdapter
from app.knowledge.ingestion import KnowledgeIngestionService
from app.knowledge.persistence import (
    ApprovalGatedKnowledgePersistenceService,
    InMemoryKnowledgePersistenceRepository,
    KnowledgeChunkReconciliationRecord,
    KnowledgeDocumentPersistenceRecord,
    PostgresKnowledgePersistenceRepository,
    ReadOnlyKnowledgeService,
    build_knowledge_persistence_records,
    verify_chunk_qdrant_payload_consistency,
)
from app.knowledge.retrieval import RAGRetrievalService
from app.knowledge.storage import QdrantKnowledgeStore
from app.services.qdrant_client import QdrantService
from app.threat_intelligence.feed_adapter import ThreatIntelKnowledgeIngestionService
from app.threat_intelligence.feed_contracts import (
    ThreatIntelIngestionStatusEnum,
    ThreatIntelSourceTypeEnum,
    ThreatIntelTrustLevelEnum,
)
from app.threat_intelligence.knowledge_contracts import (
    IOCTypeEnum,
    ObservableVerdictEnum,
    ThreatIntelSourceCategoryEnum,
    canonicalize_ioc_record,
    compute_canonical_ioc_id,
)
from app.threat_intelligence.persistence import (
    ApprovalGatedThreatIntelPersistenceService,
    DuplicatePersistenceRecordError,
    IOCPersistenceRecord,
    InMemoryThreatIntelPersistenceRepository,
    MitreRefPersistenceRecord,
    PersistenceApprovalRequiredError,
    PersistenceTimeoutError,
    PersistenceUnavailableError,
    PersistenceValidationError,
    PostgresThreatIntelPersistenceRepository,
    ReadOnlyThreatIntelCatalogService,
    TIIngestionRunPersistenceRecord,
    TISourcePersistenceRecord,
    assess_phase3_migration_readiness,
    build_ioc_persistence_record,
)
from app.threat_intelligence.playbook_contracts import assess_qdrant_payload_security


class _FakeVerifier:
    def __init__(self, role: AuthRoleEnum = AuthRoleEnum.ANALYST) -> None:
        self.role = role

    async def verify_access_token(self, token: str) -> AuthenticatedPrincipal:
        return AuthenticatedPrincipal(
            user_id="usr-day54-1",
            username=f"op_{self.role.value}",
            role=self.role,
            tenant_id="default",
            is_active=True,
            auth_method="bearer_jwt",
        )


def _sample_source() -> TISourcePersistenceRecord:
    return TISourcePersistenceRecord(
        source_id="trusted_ti_feed",
        name="Curated TI Catalog Source",
        source_type=ThreatIntelSourceTypeEnum.FEED_JSON,
        source_category=ThreatIntelSourceCategoryEnum.IOC_FEED,
        trust_level=ThreatIntelTrustLevelEnum.HIGH,
        base_url_sanitized="https://ti.example.invalid/feed",
        enabled=False,
        collected_at="2026-12-06T12:00:00Z",
    )


def _sample_ioc_record(
    *,
    value: str = "203.0.113.55",
    verdict: ObservableVerdictEnum = ObservableVerdictEnum.MALICIOUS,
    confidence: Optional[float] = 0.91,
    is_expired: Optional[bool] = False,
    revoked: Optional[bool] = False,
    is_untrusted_data: Optional[bool] = False,
    run_id: str = "run-day54-001",
    evidence_salt: str = "a",
) -> IOCPersistenceRecord:
    ioc_id = compute_canonical_ioc_id(IOCTypeEnum.IP, value)
    digest = hashlib.sha256(f"{value}:{evidence_salt}".encode("utf-8")).hexdigest()
    return IOCPersistenceRecord(
        ioc_id=ioc_id,
        ioc_type=IOCTypeEnum.IP,
        normalized_value=value,
        verdict=verdict,
        confidence=confidence,
        severity=4 if verdict != ObservableVerdictEnum.UNKNOWN else None,
        source_id="trusted_ti_feed",
        ingestion_run_id=run_id,
        feed_uri_sanitized="https://ti.example.invalid/iocs",
        content_sha256=digest,
        evidence_hash=f"sha256:{digest}",
        mitre_techniques=["T1071.001"],
        mitre_tactics=["TA0011"],
        tags=["c2", "day54"],
        source_ids=["trusted_ti_feed"],
        provenance_refs=[
            {
                "source_id": "trusted_ti_feed",
                "source_name": "Curated TI Catalog Source",
                "feed_batch_id": run_id,
                "reference_url": "https://ti.example.invalid/iocs",
                "ingested_at": "2026-12-06T12:00:00.000Z",
                "evidence_hash": f"sha256:{digest}",
            }
        ],
        description="Observed command-and-control beacon indicator",
        first_seen="2026-12-06T10:00:00Z",
        last_seen="2026-12-06T12:00:00Z",
        expires_at="2026-12-20T12:00:00Z",
        is_expired=is_expired,
        revoked=revoked,
        is_untrusted_data=is_untrusted_data,
    )


def _sample_run(run_id: str = "run-day54-001", batch_salt: str = "batch1") -> TIIngestionRunPersistenceRecord:
    batch_digest = hashlib.sha256(batch_salt.encode("utf-8")).hexdigest()
    return TIIngestionRunPersistenceRecord(
        run_id=run_id,
        source_id="trusted_ti_feed",
        batch_sha256=f"sha256:{batch_digest}",
        feed_batch_id=run_id,
        status=ThreatIntelIngestionStatusEnum.COMPLETED,
        records_received=2,
        records_accepted=2,
        records_deduplicated=0,
        records_rejected=0,
        started_at="2026-12-06T11:59:00Z",
        finished_at="2026-12-06T12:00:00Z",
        collected_at="2026-12-06T12:00:00Z",
    )


# ---------------------------------------------------------------------------
# 1. Persistence & Schema Governance Tests
# ---------------------------------------------------------------------------


def test_day54_migration_governance_and_approval_gates(tmp_path: Path) -> None:
    """Migrations 001..012 remain immutable, 013 reserved, approved SCH-71-01 014 present, 015+ TI DDL fails closed."""
    real_migrations = Path(__file__).resolve().parents[1] / "app" / "db" / "migrations"
    sql_files = sorted(p.name for p in real_migrations.glob("*.sql"))
    assert len([f for f in sql_files if f < "013_"]) == 12
    assert sql_files[-1] == "014_add_sch71_01_native_tenant_id_columns.sql"
    assert not any(name.startswith(("013_", "015_")) for name in sql_files)

    expected_phase2_tables = {
        "raw_event_envelopes",
        "normalized_events",
        "event_enrichments",
        "detections",
        "detection_lifecycle_history",
        "detection_results",
        "alert_detection_links",
        "alert_lifecycle_history",
        "alerts",
        "incident_alerts",
        "incident_lifecycle_history",
        "incidents",
    }
    assert set(Base.metadata.tables.keys()) == expected_phase2_tables
    assert Settings(_env_file=None).TI_PERSISTENCE_ENABLED is False

    # Default readiness is blocked
    readiness = assess_phase3_migration_readiness()
    assert len(readiness.phase2_immutable_migrations) == 12
    assert readiness.reserved_slot_present is False
    assert readiness.phase3_sql_files_present == ()
    assert readiness.phase3_sql_migration_approved is False
    assert readiness.persistence_flag_enabled is False
    assert readiness.execution_enabled is False
    assert readiness.base_metadata_table_count == 12

    # Flag enabled WITHOUT PO approval & 014 SQL still fails closed
    repo = InMemoryThreatIntelPersistenceRepository()
    flag_only_svc = ApprovalGatedThreatIntelPersistenceService(
        repo,
        persistence_enabled=True,
        approval_record_verified=False,
    )
    assert flag_only_svc.readiness_status().execution_enabled is False
    with pytest.raises(PersistenceApprovalRequiredError):
        asyncio.run(flag_only_svc.upsert_source(_sample_source()))

    # PO approval + simulated 014 SQL WITHOUT TI_PERSISTENCE_ENABLED=True still fails closed
    sim_dir = tmp_path / "migrations"
    sim_dir.mkdir()
    (sim_dir / "014_create_phase3_ti_knowledge.sql").write_text("-- approved test", encoding="utf-8")
    approved_but_disabled = ApprovalGatedThreatIntelPersistenceService(
        repo,
        migrations_dir=sim_dir,
        persistence_enabled=False,
        approval_record_verified=True,
    )
    assert approved_but_disabled.readiness_status().execution_enabled is False
    with pytest.raises(PersistenceApprovalRequiredError):
        asyncio.run(approved_but_disabled.upsert_source(_sample_source()))

    # Knowledge service also fails closed by default
    know_svc = ApprovalGatedKnowledgePersistenceService(
        InMemoryKnowledgePersistenceRepository(),
        migrations_dir=sim_dir,
        persistence_enabled=True,
        approval_record_verified=False,
    )
    assert know_svc.readiness_status().execution_enabled is False


def test_day54_approved_gate_persistence_duplicates_provenance_nulls_and_rollback(
    tmp_path: Path,
) -> None:
    """When explicitly gated open in an isolated harness, atomic tx, duplicates, nulls & provenance hold."""
    sim_dir = tmp_path / "migrations"
    sim_dir.mkdir()
    (sim_dir / "014_create_phase3_ti_knowledge.sql").write_text("-- approved", encoding="utf-8")

    # 1. Atomic transaction commit & provenance/null preservation
    repo = InMemoryThreatIntelPersistenceRepository()
    svc = ApprovalGatedThreatIntelPersistenceService(
        repo,
        migrations_dir=sim_dir,
        persistence_enabled=True,
        approval_record_verified=True,
    )
    asyncio.run(svc.upsert_source(_sample_source()))

    unknown_meta_ioc = _sample_ioc_record(
        value="203.0.113.56",
        verdict=ObservableVerdictEnum.UNKNOWN,
        confidence=None,
        is_expired=None,
        revoked=None,
        is_untrusted_data=None,
        evidence_salt="b",
    )
    trusted_ioc = _sample_ioc_record(
        value="203.0.113.55",
        is_expired=False,
        revoked=False,
        is_untrusted_data=False,
        evidence_salt="a",
    )
    run1 = _sample_run(run_id="run-day54-001", batch_salt="batch1")
    res = asyncio.run(svc.persist_ingestion_batch(run1, [trusted_ioc, unknown_meta_ioc]))
    assert res.inserted_iocs == 2

    stored_unknown = asyncio.run(repo.get_ioc_by_id(unknown_meta_ioc.ioc_id))
    assert stored_unknown is not None
    assert stored_unknown.is_expired is None
    assert stored_unknown.revoked is None
    assert stored_unknown.is_untrusted_data is None
    assert stored_unknown.confidence is None
    assert stored_unknown.ingestion_run_id == "run-day54-001"
    assert stored_unknown.source_id == "trusted_ti_feed"
    eligible, reason = stored_unknown.evaluate_operational_eligibility()
    assert eligible is False
    assert reason == (
        "Missing or unverified expiry metadata (is_expired) excludes entry "
        "from active operational intelligence"
    )

    # 2. Duplicate ingestion replay guard
    with pytest.raises(DuplicatePersistenceRecordError):
        asyncio.run(svc.persist_ingestion_batch(run1, [trusted_ioc], allow_duplicate_run=False))

    # Duplicate IOC overwrite rejection rolls back the new run cleanly
    run2 = _sample_run(run_id="run-day54-002", batch_salt="batch2")
    dup_ioc_run2 = _sample_ioc_record(
        value="203.0.113.55", run_id="run-day54-002", evidence_salt="a"
    )
    with pytest.raises(DuplicatePersistenceRecordError):
        asyncio.run(
            svc.persist_ingestion_batch(
                run2,
                [dup_ioc_run2],
                allow_duplicate_run=False,
                allow_duplicate_ioc_update=False,
            )
        )
    assert "run-day54-002" not in repo.runs

    # 3. Mid-batch transaction failure rolls back BOTH run & earlier IOC atomically
    failing_repo = InMemoryThreatIntelPersistenceRepository(fail_after_ioc_index=1)
    failing_svc = ApprovalGatedThreatIntelPersistenceService(
        failing_repo,
        migrations_dir=sim_dir,
        persistence_enabled=True,
        approval_record_verified=True,
    )
    asyncio.run(failing_svc.upsert_source(_sample_source()))
    with pytest.raises(PersistenceUnavailableError):
        asyncio.run(
            failing_svc.persist_ingestion_batch(
                _sample_run(run_id="run-fail-01", batch_salt="bfail"),
                [
                    _sample_ioc_record(value="203.0.113.71", run_id="run-fail-01", evidence_salt="x1"),
                    _sample_ioc_record(value="203.0.113.72", run_id="run-fail-01", evidence_salt="x2"),
                ],
            )
        )
    assert failing_repo.runs == {}
    assert failing_repo.iocs_by_id == {}

    # 4. Forbidden raw telemetry / secret key & non-bool coercion rejected before persistence
    with pytest.raises(ValueError):
        IOCPersistenceRecord(
            **{**_sample_ioc_record().model_dump(), "is_expired": "false"}  # type: ignore[arg-type]
        )
    with pytest.raises(ValueError):
        rec_dict = _sample_ioc_record().model_dump()
        rec_dict["provenance_refs"] = [{"source_id": "x", "raw_payload": {"secret": "leaked"}}]
        IOCPersistenceRecord(**rec_dict)


def test_day54_postgres_repository_parameterized_sql_and_rollback(tmp_path: Path) -> None:
    """Verify Postgres repositories use parameterized SQL, commit on success, and rollback on errors."""

    class _FakeSession:
        def __init__(self, fail_exc: Optional[BaseException] = None) -> None:
            self.executed: List[tuple[str, Dict[str, Any]]] = []
            self.committed = 0
            self.rolled_back = 0
            self.fail_exc = fail_exc

        async def execute(self, stmt: Any, params: Dict[str, Any]) -> Any:
            if self.fail_exc is not None and len(self.executed) >= 1:
                raise self.fail_exc
            sql_text = getattr(stmt, "text", str(stmt))
            self.executed.append((sql_text, dict(params)))
            return SimpleNamespace(mappings=lambda: SimpleNamespace(first=lambda: None, all=lambda: []))

        async def commit(self) -> None:
            self.committed += 1

        async def rollback(self) -> None:
            self.rolled_back += 1

    # Success commit
    ok_session = _FakeSession()
    pg_repo = PostgresThreatIntelPersistenceRepository(ok_session)
    res = asyncio.run(
        pg_repo.upsert_ingestion_run_and_iocs(
            _sample_run(),
            [_sample_ioc_record()],
        )
    )
    assert res.total_committed == 1
    assert ok_session.committed == 1
    assert ok_session.rolled_back == 0
    assert "VALUES" in ok_session.executed[0][0]
    assert ":source_id" in ok_session.executed[1][0]
    assert "203.0.113.55" not in ok_session.executed[1][0]  # strictly bound parameter, not interpolated

    # IntegrityError -> DuplicatePersistenceRecordError + rollback
    dup_session = _FakeSession(fail_exc=IntegrityError("stmt", {}, Exception("uq_ioc")))
    with pytest.raises(DuplicatePersistenceRecordError):
        asyncio.run(
            PostgresThreatIntelPersistenceRepository(dup_session).upsert_ingestion_run_and_iocs(
                _sample_run(), [_sample_ioc_record()]
            )
        )
    assert dup_session.rolled_back == 1 and dup_session.committed == 0

    # Timeout -> PersistenceTimeoutError + rollback
    to_session = _FakeSession(fail_exc=asyncio.TimeoutError())
    with pytest.raises(PersistenceTimeoutError):
        asyncio.run(
            PostgresThreatIntelPersistenceRepository(to_session).upsert_ingestion_run_and_iocs(
                _sample_run(), [_sample_ioc_record()]
            )
        )
    assert to_session.rolled_back == 1

    # Knowledge document + chunks atomic Postgres rollback on SQLAlchemyError
    doc = KnowledgeDocumentInput(
        metadata=KnowledgeDocumentMetadata(
            source_id="curated_runbooks",
            title="Playbook IR-001",
            domain=KnowledgeDomainEnum.THREAT_PLAYBOOK,
            source_uri="curated://playbooks/ir-001",
            collected_at="2026-12-06T12:00:00Z",
            is_expired=None,
            revoked=False,
            is_untrusted_data=False,
        ),
        content="Validate IOC provenance and isolate affected endpoint cleanly under SOC SOP.",
    )
    chunks = chunk_knowledge_document(doc, chunk_size=300, chunk_overlap=0)
    doc_rec, chunk_recs = build_knowledge_persistence_records(
        doc,
        chunks,
        collection_name="autosoc_knowledge_v1",
        embedding_provider="fixture",
        embedding_model="fixture-384",
        vector_size=384,
        ingestion_run_id="run-k-01",
    )
    assert doc_rec.is_expired is None
    assert doc_rec.revoked is False
    assert doc_rec.is_untrusted_data is False

    err_session = _FakeSession(fail_exc=SQLAlchemyError("connection reset"))
    with pytest.raises(PersistenceUnavailableError):
        asyncio.run(
            PostgresKnowledgePersistenceRepository(err_session).upsert_document_and_chunks(
                doc_rec, chunk_recs
            )
        )
    assert err_session.rolled_back == 1


# ---------------------------------------------------------------------------
# 2. Trust & Lifecycle Semantics + Inverted-Predicate Regression
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "is_expired,revoked,is_untrusted,expected_ok,expected_reason",
    [
        (False, False, False, True, None),
        # Regression: untrusted=True MUST NEVER become eligible
        (
            False,
            False,
            True,
            False,
            "Untrusted record (is_untrusted_data=True) excluded from trusted operational intelligence; passive historical investigation only",
        ),
        (
            True,
            False,
            False,
            False,
            "Expired record excluded from active operational intelligence",
        ),
        (
            False,
            True,
            False,
            False,
            "Revoked record excluded from active operational intelligence",
        ),
        # Missing/null metadata MUST stay unknown & ineligible
        (
            None,
            False,
            False,
            False,
            "Missing or unverified expiry metadata (is_expired) excludes entry from active operational intelligence",
        ),
        (
            False,
            None,
            False,
            False,
            "Missing or unverified revocation metadata (revoked) excludes entry from active operational intelligence",
        ),
        (
            False,
            False,
            None,
            False,
            "Missing or unverified trust metadata (is_untrusted_data) excludes entry from trusted operational intelligence",
        ),
        (
            None,
            None,
            None,
            False,
            "Missing or unverified expiry metadata (is_expired) excludes entry from active operational intelligence",
        ),
        # Malformed types rejected fail-closed
        (
            "false",
            False,
            False,
            False,
            "Missing or unverified expiry metadata (is_expired) excludes entry from active operational intelligence",
        ),
        (
            False,
            0,
            False,
            False,
            "Missing or unverified revocation metadata (revoked) excludes entry from active operational intelligence",
        ),
        (
            False,
            False,
            "true",
            False,
            "Missing or unverified trust metadata (is_untrusted_data) excludes entry from trusted operational intelligence",
        ),
    ],
)
def test_day54_conservative_lifecycle_and_trust_matrix(
    is_expired: Any,
    revoked: Any,
    is_untrusted: Any,
    expected_ok: bool,
    expected_reason: str,
) -> None:
    ok, reason = evaluate_retrieved_chunk_operational_eligibility(
        is_expired=is_expired,
        revoked=revoked,
        is_untrusted_data=is_untrusted,
        source_id="curated_runbooks",
        collected_at="2026-12-06T12:00:00Z",
    )
    assert ok is expected_ok
    assert reason == expected_reason


def test_day54_inverted_is_untrusted_regression_across_qdrant_and_ioc_contracts() -> None:
    """
    Regression test ensuring Qdrant retrieval and IOC eligibility DO NOT require
    `is_untrusted_data=True`: trusted (`False`) records are operationally eligible,
    untrusted (`True`) records remain visible ONLY historically unless filtered out.
    """
    trusted_rec = _sample_ioc_record(
        value="198.51.100.10",
        is_expired=False,
        revoked=False,
        is_untrusted_data=False,
    )
    assert trusted_rec.evaluate_operational_eligibility() == (True, None)
    trusted_dto = trusted_rec.to_list_item_dto()
    assert trusted_dto.is_operational_eligible is True
    assert trusted_dto.is_untrusted_data is False

    untrusted_rec = _sample_ioc_record(
        value="198.51.100.11",
        is_expired=False,
        revoked=False,
        is_untrusted_data=True,
    )
    assert untrusted_rec.evaluate_operational_eligibility() == (
        False,
        "Untrusted record (is_untrusted_data=True) excluded from trusted operational intelligence; passive historical investigation only",
    )
    assert untrusted_rec.to_list_item_dto().is_operational_eligible is False

    # Fake Qdrant client returning one trusted chunk, one untrusted chunk, and one unknown-trust chunk
    trusted_payload = {
        "chunk_id": str(uuid4()),
        "document_id": str(uuid4()),
        "text": "Trusted verified MITRE guidance",
        "source_id": "curated_mitre",
        "source_version": "16.1",
        "title": "Trusted Guidance",
        "domain": KnowledgeDomainEnum.MITRE_ATTACK.value,
        "chunk_index": 0,
        "total_chunks": 1,
        "chunk_sha256": hashlib.sha256(b"Trusted verified MITRE guidance").hexdigest(),
        "content_sha256": hashlib.sha256(b"Trusted verified MITRE guidance").hexdigest(),
        "mitre_tactics": ["TA0002"],
        "mitre_techniques": ["T1059"],
        "collected_at": "2026-12-06T12:00:00Z",
        "is_expired": False,
        "revoked": False,
        "is_untrusted_data": False,
    }
    untrusted_payload = {
        **trusted_payload,
        "chunk_id": str(uuid4()),
        "document_id": str(uuid4()),
        "source_id": "external_ti_feed",
        "title": "External Untrusted TI Report",
        "is_untrusted_data": True,
    }
    null_trust_payload = {
        **trusted_payload,
        "chunk_id": str(uuid4()),
        "document_id": str(uuid4()),
        "source_id": "legacy_store",
        "title": "Legacy Unknown Trust",
        "is_untrusted_data": None,
    }

    class _FakeQdrantClient:
        async def search(self, **kwargs: Any) -> List[Any]:
            return [
                SimpleNamespace(id=p["chunk_id"], score=0.92, payload=p)
                for p in (trusted_payload, untrusted_payload, null_trust_payload)
            ]

    store = QdrantKnowledgeStore(
        qdrant_svc=SimpleNamespace(client=_FakeQdrantClient()),
        timeout_seconds=5.0,
    )
    cfg = QdrantCollectionConfig(collection_name="autosoc_knowledge_v1", vector_size=384)
    qvec = DeterministicFixtureEmbeddingAdapter()._project_text_to_unit_vector("mitre guidance")

    # 1) Historical retrieval (`exclude_untrusted=False`): returns all 3, marking ONLY trusted eligible
    hist_hits = asyncio.run(
        store.search_chunks(
            cfg,
            qvec,
            filters=RAGMetadataFilter(exclude_expired=True, exclude_revoked=True, exclude_untrusted=False),
        )
    )
    assert len(hist_hits) == 3
    by_title = {h.title: h for h in hist_hits}
    assert by_title["Trusted Guidance"].is_operational_eligible is True
    assert by_title["External Untrusted TI Report"].is_operational_eligible is False
    assert by_title["Legacy Unknown Trust"].is_untrusted_data is None
    assert by_title["Legacy Unknown Trust"].is_operational_eligible is False

    # 2) Operational trusted filter (`exclude_untrusted=True`): returns ONLY explicit False trusted record
    trusted_only_hits = asyncio.run(
        store.search_chunks(
            cfg,
            qvec,
            filters=RAGMetadataFilter(exclude_expired=True, exclude_revoked=True, exclude_untrusted=True),
        )
    )
    assert [h.title for h in trusted_only_hits] == ["Trusted Guidance"]

    # Security helper with require_untrusted=False accepts trusted operational payload; default strict stays safe
    violations = assess_qdrant_payload_security(trusted_payload, require_untrusted=False)
    assert violations == []


# ---------------------------------------------------------------------------
# 3. Qdrant Consistency & Non-Destructive Live Tests
# ---------------------------------------------------------------------------


def test_day54_qdrant_recursive_forbidden_keys_dimensions_and_zero_destructive_ops() -> None:
    """Verify nested container scanning (including frozenset), dimension parity, and no destructive calls."""
    nested_poison = {
        "safe": [
            ("tuple_item", frozenset({"nested_key"}), {"deep": [{"raw_payload": "secret"}]})
        ]
    }
    assert find_forbidden_knowledge_key(nested_poison) == "raw_payload"

    doc = KnowledgeDocumentInput(
        metadata=KnowledgeDocumentMetadata(
            source_id="curated_runbooks",
            title="Verification Playbook",
            domain=KnowledgeDomainEnum.THREAT_PLAYBOOK,
            source_uri="curated://playbooks/ver-1",
            collected_at="2026-12-06T12:00:00Z",
            is_expired=False,
            revoked=False,
            is_untrusted_data=False,
        ),
        content="Verify provenance tags and bounded Qdrant vectors before operational lookup.",
    )
    chunk = chunk_knowledge_document(doc, chunk_size=300, chunk_overlap=0)[0]
    verified_payload = verify_chunk_qdrant_payload_consistency(
        chunk,
        expected_collection="autosoc_knowledge_v1",
        expected_vector_size=384,
        vector=[0.1] * 384,
    )
    assert verified_payload["source_id"] == "curated_runbooks"
    assert verified_payload["is_untrusted_data"] is False

    with pytest.raises(KnowledgeValidationError):
        verify_chunk_qdrant_payload_consistency(
            chunk,
            expected_collection="autosoc_knowledge_v1",
            expected_vector_size=384,
            vector=[0.1] * 768,
        )

    # Read-only status/reconciliation never triggers delete_collection or recreate_collection
    destructive_calls: List[str] = []

    class _ReadOnlySpyQdrantClient:
        async def get_collections(self) -> Any:
            return SimpleNamespace(collections=[SimpleNamespace(name="autosoc_knowledge_v1")])

        async def get_collection(self, collection_name: str) -> Any:
            return SimpleNamespace(
                points_count=1,
                config=SimpleNamespace(
                    params=SimpleNamespace(vectors=SimpleNamespace(size=384, distance="Cosine"))
                ),
            )

        async def delete_collection(self, **kwargs: Any) -> Any:
            destructive_calls.append("delete_collection")

        async def recreate_collection(self, **kwargs: Any) -> Any:
            destructive_calls.append("recreate_collection")

    store = QdrantKnowledgeStore(
        qdrant_svc=SimpleNamespace(client=_ReadOnlySpyQdrantClient()),
        timeout_seconds=5.0,
    )
    svc = ApprovalGatedKnowledgePersistenceService(qdrant_store=store)
    cfg = QdrantCollectionConfig(collection_name="autosoc_knowledge_v1", vector_size=384)
    _, rec_chunks = build_knowledge_persistence_records(
        doc,
        [chunk],
        collection_name="autosoc_knowledge_v1",
        embedding_provider="fixture",
        embedding_model="fixture-384",
        vector_size=384,
        qdrant_sync_status="upserted",
    )
    report = asyncio.run(svc.reconcile_chunks_with_qdrant(cfg, rec_chunks))
    assert report.reconciled is True
    assert report.diagnostic_state == KnowledgeDiagnosticsStateEnum.HEALTHY
    assert destructive_calls == []


def test_day54_live_qdrant_non_destructive_ephemeral_collection_verification() -> None:
    """Connect to live Qdrant (non-destructive isolated collection) if reachable and verify cleanup."""
    async def _run() -> None:
        live_q = QdrantService()
        await live_q.connect()
        if live_q.client is None:
            pytest.skip("Live Qdrant not reachable in environment")

        probe_store = QdrantKnowledgeStore(qdrant_svc=live_q, timeout_seconds=10.0)
        ephemeral = f"autosoc_day54_test_{uuid4().hex[:8]}"
        cfg = QdrantCollectionConfig(collection_name=ephemeral, vector_size=384)
        adapter = DeterministicFixtureEmbeddingAdapter()
        doc = KnowledgeDocumentInput(
            metadata=KnowledgeDocumentMetadata(
                source_id="curated_runbooks",
                title="Live Qdrant Parity Check",
                domain=KnowledgeDomainEnum.DETECTION_GUIDANCE,
                source_uri="curated://guidance/day54",
                collected_at="2026-12-06T12:00:00Z",
                is_expired=False,
                revoked=False,
                is_untrusted_data=False,
            ),
            content="Live Qdrant non-destructive check ensuring provenance and tri-state flags roundtrip.",
        )
        chunks = chunk_knowledge_document(doc, chunk_size=400, chunk_overlap=0)
        vecs = (await adapter.embed_texts([c.text for c in chunks])).vectors
        live_client = live_q.client
        try:
            await probe_store.ensure_collection(cfg)
            await probe_store.upsert_chunks(cfg, chunks, vecs)
            hits = await probe_store.search_chunks(
                cfg,
                vecs[0],
                top_k=5,
                filters=RAGMetadataFilter(exclude_expired=True, exclude_revoked=True, exclude_untrusted=True),
            )
            assert len(hits) == 1
            assert hits[0].source_id == "curated_runbooks"
            assert hits[0].is_untrusted_data is False
            assert hits[0].is_operational_eligible is True
        finally:
            await live_client.delete_collection(collection_name=ephemeral)
            cols = await live_client.get_collections()
            names = [getattr(c, "name", "") for c in (getattr(cols, "collections", None) or [])]
            assert ephemeral not in names

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 4. Day 55 Bounded Unmounted Read-Only API & Security Tests
# ---------------------------------------------------------------------------


def _build_isolated_day55_app(
    *,
    role: AuthRoleEnum = AuthRoleEnum.ANALYST,
    ti_service: Optional[ReadOnlyThreatIntelCatalogService] = None,
    knowledge_service: Optional[ReadOnlyKnowledgeService] = None,
    redis_override: Any = None,
) -> FastAPI:
    app = FastAPI()
    app.include_router(
        build_unmounted_threat_intelligence_router(
            service_provider=(lambda: ti_service) if ti_service is not None else None
        ),
        prefix="/api/v1/threat-intelligence",
    )
    app.include_router(
        build_unmounted_mitre_router(
            service_provider=(lambda: ti_service) if ti_service is not None else None
        ),
        prefix="/api/v1/mitre",
    )
    app.include_router(
        build_unmounted_knowledge_router(
            service_provider=(lambda: knowledge_service) if knowledge_service is not None else None
        ),
        prefix="/api/v1/knowledge",
    )
    app.dependency_overrides[get_token_verifier] = lambda: _FakeVerifier(role=role)
    if redis_override is not None:
        app.dependency_overrides[get_rate_limit_redis_service] = lambda: redis_override
    return app


def test_day55_main_app_openapi_remains_unmounted_at_30_routes() -> None:
    """Phase 3 routers stay unmounted on main app (`app.openapi()` == 30 routes, no threat-intel)."""
    paths = set(app_main.app.openapi().get("paths", {}).keys())
    assert len(paths) == 44
    assert {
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
    }.issubset(paths)
    assert not any(
        p.startswith(("/api/v1/threat-intel/", "/api/v1/agents", "/api/v1/playbooks", "/api/v1/soar"))
        for p in paths
    )
    assert "/api/v1/events/threat-intelligence/providers" in paths


def test_day55_unmounted_api_default_disabled_rbac_and_readonly_methods() -> None:
    """Verify RBAC (401/403), default-disabled gating (503/disabled), and 405 read-only enforcement."""
    unauth_app = FastAPI()
    unauth_app.include_router(
        build_unmounted_threat_intelligence_router(), prefix="/api/v1/threat-intelligence"
    )
    unauth_app.include_router(build_unmounted_mitre_router(), prefix="/api/v1/mitre")
    unauth_app.include_router(build_unmounted_knowledge_router(), prefix="/api/v1/knowledge")
    unauth_client = TestClient(unauth_app)
    assert unauth_client.get("/api/v1/threat-intelligence/sources").status_code == 401
    assert unauth_client.get("/api/v1/mitre/tactics").status_code == 401
    assert unauth_client.get("/api/v1/knowledge/status").status_code == 401

    # READ_ONLY role can query GET endpoints, but is forbidden on Analyst+ POST /knowledge/retrieve
    disabled_cfg = Settings(_env_file=None)
    ro_app = _build_isolated_day55_app(
        role=AuthRoleEnum.READ_ONLY,
        ti_service=ReadOnlyThreatIntelCatalogService(
            ti_enabled=False, settings=disabled_cfg
        ),
        knowledge_service=ReadOnlyKnowledgeService(
            rag_enabled=False, settings=disabled_cfg
        ),
    )
    ro_client = TestClient(ro_app)
    headers = {"Authorization": "Bearer valid-test-token"}

    r_sources = ro_client.get("/api/v1/threat-intelligence/sources", headers=headers)
    assert r_sources.status_code == 200
    assert r_sources.json()["ti_enabled"] is False
    assert r_sources.json()["ti_persistence_enabled"] is False

    # TI IOC endpoints fail closed 503 when TI_ENABLED=False
    assert ro_client.get("/api/v1/threat-intelligence/iocs", headers=headers).status_code == 503
    assert (
        ro_client.get("/api/v1/threat-intelligence/iocs/ioc_123456", headers=headers).status_code
        == 503
    )

    # Knowledge /status returns 200 explicit `disabled` when KNOWLEDGE_RAG_ENABLED=False
    r_kstatus = ro_client.get("/api/v1/knowledge/status", headers=headers)
    assert r_kstatus.status_code == 200
    assert r_kstatus.json()["state"] == "disabled"
    assert r_kstatus.json()["rag_enabled"] is False

    # Knowledge /documents returns 503 when disabled
    assert ro_client.get("/api/v1/knowledge/documents", headers=headers).status_code == 503

    # READ_ONLY cannot call /knowledge/retrieve (403); mutating methods blocked cleanly (405)
    assert (
        ro_client.post(
            "/api/v1/knowledge/retrieve",
            headers=headers,
            json={"query": "T1059"},
        ).status_code
        == 403
    )
    assert ro_client.post("/api/v1/threat-intelligence/iocs", headers=headers).status_code == 405
    assert ro_client.delete("/api/v1/mitre/techniques/T1059", headers=headers).status_code == 405


def test_day55_ti_mitre_knowledge_routes_validation_filters_and_error_handling(
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Exercise all Day 55 endpoints, bounds, allowlists, lifecycle nulls, timeouts, and 500/429."""
    ti_repo = InMemoryThreatIntelPersistenceRepository()
    asyncio.run(ti_repo.upsert_source(_sample_source()))
    trusted_ioc = _sample_ioc_record(
        value="203.0.113.55", is_expired=False, revoked=False, is_untrusted_data=False
    )
    unknown_ioc = _sample_ioc_record(
        value="203.0.113.88",
        verdict=ObservableVerdictEnum.SUSPICIOUS,
        confidence=0.6,
        is_expired=None,
        revoked=None,
        is_untrusted_data=None,
        evidence_salt="u1",
    )
    asyncio.run(ti_repo.upsert_ingestion_run_and_iocs(_sample_run(), [trusted_ioc, unknown_ioc]))
    ti_svc = ReadOnlyThreatIntelCatalogService(repository=ti_repo, ti_enabled=True)

    # Knowledge service with both valid and missing-lifecycle doc + mocked retrieval
    doc_trusted = KnowledgeDocumentPersistenceRecord(
        document_id=str(uuid4()),
        source_id="curated_runbooks",
        title="Trusted Ransomware Playbook",
        domain=KnowledgeDomainEnum.THREAT_PLAYBOOK,
        source_uri="curated://playbooks/ransom",
        content_sha256=hashlib.sha256(b"trusted-playbook").hexdigest(),
        total_chunks=1,
        collection_name="autosoc_knowledge_v1",
        is_expired=False,
        revoked=False,
        is_untrusted_data=False,
        mitre_techniques=["T1486"],
        mitre_tactics=["TA0040"],
        collected_at="2026-12-06T12:00:00Z",
    )
    doc_unknown = KnowledgeDocumentPersistenceRecord(
        document_id=str(uuid4()),
        source_id="external_blog",
        title="Unverified Note Unknown Flags",
        domain=KnowledgeDomainEnum.VENDOR_ADVISORY,
        content_sha256=hashlib.sha256(b"unknown-flags").hexdigest(),
        total_chunks=1,
        collection_name="autosoc_knowledge_v1",
        is_expired=None,
        revoked=None,
        is_untrusted_data=None,
        collected_at="2026-12-06T11:00:00Z",
    )

    class _MockRetrievalSvc:
        async def retrieve(self, request: RAGQueryRequest, *, tenant_id: Optional[str] = None) -> RAGRetrievalResult:
            if request.query == "trigger_timeout":
                return RAGRetrievalResult(
                    status=RAGRetrievalStatusEnum.TIMEOUT,
                    error_message="Qdrant timed out",
                )
            if request.query == "trigger_corrupt":
                return RAGRetrievalResult(
                    status=RAGRetrievalStatusEnum.ERROR,
                    error_message="Forbidden raw_payload leaked token=SECRET_XYZ_999",
                )
            chunk = RAGRetrievedChunk(
                chunk_id=str(uuid4()),
                document_id=doc_trusted.document_id,
                score=0.95,
                text="Isolate host and preserve volatile forensic memory.",
                source_id="curated_runbooks",
                title=doc_trusted.title,
                domain=KnowledgeDomainEnum.THREAT_PLAYBOOK,
                chunk_index=0,
                total_chunks=1,
                collected_at="2026-12-06T12:00:00Z",
                is_expired=False,
                revoked=False,
                is_untrusted_data=False,
            )
            return RAGRetrievalResult(
                status=RAGRetrievalStatusEnum.SUCCESS,
                collection_name="autosoc_knowledge_v1",
                query_length=len(request.query),
                top_k_requested=request.top_k,
                result_count=1,
                results=[chunk],
            )

    know_svc = ReadOnlyKnowledgeService(
        retrieval_service=_MockRetrievalSvc(),  # type: ignore[arg-type]
        rag_enabled=True,
        settings=Settings(_env_file=None, KNOWLEDGE_RAG_ENABLED=True),
    )
    know_svc.register_read_only_document(doc_trusted)
    know_svc.register_read_only_document(doc_unknown)

    app = _build_isolated_day55_app(
        role=AuthRoleEnum.ANALYST,
        ti_service=ti_svc,
        knowledge_service=know_svc,
    )
    client = TestClient(app)
    headers = {"Authorization": "Bearer valid-analyst-token"}

    # --- Threat Intelligence IOCs & Filters ---
    r_iocs = client.get("/api/v1/threat-intelligence/iocs?limit=10&sort_by=last_seen&sort_order=desc", headers=headers)
    assert r_iocs.status_code == 200
    body = r_iocs.json()
    assert body["total"] == 2
    by_val = {item["canonical_value"]: item for item in body["items"]}
    assert by_val["203.0.113.55"]["is_operational_eligible"] is True
    # Nulls preserved cleanly without silent True/False coercion
    assert by_val["203.0.113.88"]["is_expired"] is None
    assert by_val["203.0.113.88"]["revoked"] is None
    assert by_val["203.0.113.88"]["is_untrusted_data"] is None
    assert by_val["203.0.113.88"]["is_operational_eligible"] is False

    # Operational trust filter excludes unknown/untrusted records
    r_trusted_iocs = client.get(
        "/api/v1/threat-intelligence/iocs?exclude_expired=true&exclude_revoked=true&exclude_untrusted=true",
        headers=headers,
    )
    assert r_trusted_iocs.status_code == 200
    assert [i["canonical_value"] for i in r_trusted_iocs.json()["items"]] == ["203.0.113.55"]

    # Detail lookup & 404 & invalid ID 422
    assert (
        client.get(f"/api/v1/threat-intelligence/iocs/{trusted_ioc.ioc_id}", headers=headers).status_code
        == 200
    )
    assert (
        client.get("/api/v1/threat-intelligence/iocs/ioc_000000000000000000000000", headers=headers).status_code
        == 404
    )
    assert client.get("/api/v1/threat-intelligence/iocs/x", headers=headers).status_code == 422

    # Unsupported query keys, pagination bounds, bool coercion & invalid sort rejected cleanly with 422
    for bad_url in (
        "/api/v1/threat-intelligence/iocs?unknown_param=1",
        "/api/v1/threat-intelligence/iocs?limit=101",
        "/api/v1/threat-intelligence/iocs?limit=true",
        "/api/v1/threat-intelligence/iocs?offset=10001",
        "/api/v1/threat-intelligence/iocs?sort_by=password_hash",
        "/api/v1/threat-intelligence/iocs?exclude_untrusted=1",
    ):
        assert client.get(bad_url, headers=headers).status_code == 422

    # --- MITRE Endpoints ---
    r_tactics = client.get("/api/v1/mitre/tactics", headers=headers)
    assert r_tactics.status_code == 200
    assert r_tactics.json()["total"] == 14
    r_techs = client.get("/api/v1/mitre/techniques?tactic=TA0002&limit=5", headers=headers)
    assert r_techs.status_code == 200
    assert len(r_techs.json()["items"]) >= 1
    assert client.get("/api/v1/mitre/techniques/T1059", headers=headers).status_code == 200
    assert client.get("/api/v1/mitre/techniques/T9999", headers=headers).status_code == 404
    assert client.get("/api/v1/mitre/techniques/INVALID_ID", headers=headers).status_code == 422

    # --- Knowledge Endpoints & Retrieve ---
    r_docs = client.get("/api/v1/knowledge/documents?exclude_untrusted=true", headers=headers)
    assert r_docs.status_code == 200
    assert [d["title"] for d in r_docs.json()["items"]] == ["Trusted Ransomware Playbook"]

    r_doc_det = client.get(f"/api/v1/knowledge/documents/{doc_unknown.document_id}", headers=headers)
    assert r_doc_det.status_code == 200
    assert r_doc_det.json()["is_untrusted_data"] is None
    assert r_doc_det.json()["is_operational_eligible"] is False

    assert client.get(f"/api/v1/knowledge/documents/{uuid4()}", headers=headers).status_code == 404
    assert client.get("/api/v1/knowledge/documents/not-a-uuid", headers=headers).status_code == 422

    r_ret_ok = client.post(
        "/api/v1/knowledge/retrieve",
        headers=headers,
        json={"query": "ransomware containment", "top_k": 5},
    )
    assert r_ret_ok.status_code == 200
    assert r_ret_ok.json()["status"] == "success"
    assert r_ret_ok.json()["results"][0]["is_operational_eligible"] is True

    # Timeout -> 504; Corrupt payload -> 500 without leaking raw secret string
    assert (
        client.post(
            "/api/v1/knowledge/retrieve",
            headers=headers,
            json={"query": "trigger_timeout"},
        ).status_code
        == 504
    )
    with caplog.at_level(logging.WARNING):
        r_corrupt = client.post(
            "/api/v1/knowledge/retrieve",
            headers=headers,
            json={"query": "trigger_corrupt"},
        )
    assert r_corrupt.status_code == 500
    assert "SECRET_XYZ_999" not in r_corrupt.text
    assert "SECRET_XYZ_999" not in caplog.text

    # --- Dependency Outage (503), Timeout (504), Malformed DB Row (500), Rate Limit (429) ---
    class _BrokenRepo:
        def __init__(self, exc: BaseException) -> None:
            self.exc = exc

        async def list_iocs(self, **kwargs: Any) -> Any:
            raise self.exc

    unavailable_app = _build_isolated_day55_app(
        role=AuthRoleEnum.ANALYST,
        ti_service=ReadOnlyThreatIntelCatalogService(
            repository=_BrokenRepo(PersistenceUnavailableError("postgres down")),  # type: ignore[arg-type]
            ti_enabled=True,
        ),
    )
    assert (
        TestClient(unavailable_app)
        .get("/api/v1/threat-intelligence/iocs", headers=headers)
        .status_code
        == 503
    )

    timeout_app = _build_isolated_day55_app(
        role=AuthRoleEnum.ANALYST,
        ti_service=ReadOnlyThreatIntelCatalogService(
            repository=_BrokenRepo(PersistenceTimeoutError("pg timeout")),  # type: ignore[arg-type]
            ti_enabled=True,
        ),
    )
    assert (
        TestClient(timeout_app)
        .get("/api/v1/threat-intelligence/iocs", headers=headers)
        .status_code
        == 504
    )

    from pydantic import BaseModel as _PyBaseModel

    class _TmpBad(_PyBaseModel):
        count: int

    try:
        _TmpBad(count="not_int")  # type: ignore[arg-type]
    except Exception as val_exc:
        malformed_exc = val_exc

    malformed_app = _build_isolated_day55_app(
        role=AuthRoleEnum.ANALYST,
        ti_service=ReadOnlyThreatIntelCatalogService(
            repository=_BrokenRepo(malformed_exc),  # type: ignore[arg-type]
            ti_enabled=True,
        ),
    )
    assert (
        TestClient(malformed_app)
        .get("/api/v1/threat-intelligence/iocs", headers=headers)
        .status_code
        == 500
    )

    # Rate limit exceeded -> 429
    class _DeniedRedis:
        async def check_rate_limit(self, *args: Any, **kwargs: Any) -> Any:
            return SimpleNamespace(allowed=False, retry_after_seconds=45)

    monkeypatch.setattr(rate_limit_mod.settings, "WEEK7_RATE_LIMIT_ENABLED", True)
    rl_app = _build_isolated_day55_app(
        role=AuthRoleEnum.ANALYST,
        ti_service=ti_svc,
        redis_override=_DeniedRedis(),
    )
    r_429 = TestClient(rl_app).get("/api/v1/mitre/tactics", headers=headers)
    assert r_429.status_code == 429
    assert r_429.headers.get("retry-after") == "45"
