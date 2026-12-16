"""
AutoSOC Phase 3 Day 50-51 — Central Cross-Stack Contract Integration Tests

Proves end-to-end interoperability across DJ (`app.knowledge`, `feed_contracts`),
Pranjal (`knowledge_contracts`, `feed_adapter`, `app.mitre`), Shreyash DTOs, and live
Qdrant (`127.0.0.1:6333`):
  1. Single canonical `IOCTypeEnum` (`ip`, `domain`, `url`, `file_hash`, `cve`, `email`) and
     unified `normalize_ioc_value` delegating without duplicate validators.
  2. Consistent conservative safety on private/loopback/reserved IPs across both
     `CanonicalIOCRecord` and `IOCRecord`.
  3. End-to-end Pranjal IOC / MITRE -> DJ `KnowledgeDocumentInput` -> `chunk_knowledge_document`
     -> `KnowledgeIngestionService` -> live Qdrant -> `QdrantPayloadFilterContract` ->
     `RAGRetrievalService`, enforcing `exclude_expired`, `exclude_revoked`, and `is_untrusted_data`.
  4. Bidirectional DTO parity for Shreyash `/threat-intelligence` & `/mitre` contracts.
  5. Phase 3 feature flags disabled by default & Phase 2 migration boundaries untouched.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest

from app.core.config import Settings
from app.knowledge import (
    DeterministicFixtureEmbeddingAdapter,
    EmbeddingDistanceEnum,
    KnowledgeDomainEnum,
    KnowledgeIngestStatusEnum,
    KnowledgeIngestionService,
    KnowledgeValidationError,
    QdrantCollectionConfig,
    QdrantKnowledgeStore,
    RAGMetadataFilter,
    RAGQueryRequest,
    RAGRetrievalService,
    RAGRetrievalStatusEnum,
)
from app.mitre import (
    DEFAULT_FIXTURE_INGESTED_AT,
    MitreAttackKnowledgeBase,
    MitreTacticDisplayDTO,
    MitreTechniqueDisplayDTO,
)
from app.services.qdrant_client import QdrantService
from app.threat_intelligence import (
    APPROVED_TI_SOURCE_BY_ID,
    FeedBatchRequest,
    IOCRecord,
    IOCTypeEnum,
    MITRETacticRef,
    MITRETechniqueRef,
    ObservableVerdictEnum,
    QdrantPayloadFilterContract,
    SourceProvenance,
    ThreatIntelKnowledgeIngestionService,
    canonicalize_ioc_record,
    normalize_ioc_type,
    normalize_ioc_value,
)


def test_unified_canonical_ioc_enum_aliases_and_no_shadowing():
    import app.threat_intelligence as ti_pkg
    import app.threat_intelligence.feed_contracts as fc
    import app.threat_intelligence.knowledge_contracts as kc

    # Zero symbol shadowing between feed_contracts and knowledge_contracts
    assert ti_pkg.IOCTypeEnum is fc.IOCTypeEnum is kc.IOCTypeEnum
    assert ti_pkg.normalize_ioc_value is fc.normalize_ioc_value is kc.normalize_ioc_value

    # Legacy frontend `"hash"` alias maps deterministically to canonical `"file_hash"`
    assert normalize_ioc_type("hash") == IOCTypeEnum.FILE_HASH
    assert normalize_ioc_type("HASH") == IOCTypeEnum.FILE_HASH
    assert normalize_ioc_type("ipv6") == IOCTypeEnum.IP
    assert normalize_ioc_type("cve") == IOCTypeEnum.CVE
    assert normalize_ioc_type("email") == IOCTypeEnum.EMAIL

    res_hash = normalize_ioc_value("hash", "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855")
    assert res_hash.ioc_type == IOCTypeEnum.FILE_HASH
    assert res_hash.canonical_value == "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

    res_email = normalize_ioc_value("email", "  Phish.Actor@Example.INVALID  ")
    assert res_email.ioc_type == IOCTypeEnum.EMAIL
    assert res_email.canonical_value == "phish.actor@example.invalid"

    # Private IP conservative guard enforced consistently in DJ IOCRecord AND Pranjal CanonicalIOCRecord
    priv_rec = IOCRecord(
        ioc_type=IOCTypeEnum.IP,
        raw_value="10.20.30.40",
        verdict=ObservableVerdictEnum.MALICIOUS,
        confidence=0.95,
        source_id="misp_json_feed",
        provenance=SourceProvenance(
            source_id="misp_json_feed",
            source_name="MISP Export",
            external_ref_id="misp-priv-1",
        ),
        description="False malicious tag on internal RFC 1918 address",
    )
    assert priv_rec.verdict == ObservableVerdictEnum.UNKNOWN
    assert priv_rec.confidence is None

    # Bidirectional conversion between DJ IOCRecord & Pranjal CanonicalIOCRecord
    canon = canonicalize_ioc_record(
        {
            "ioc_type": "cve",
            "value": "cve-2026-1234",
            "source_id": "autosoc_synthetic_ioc_fixture",
            "verdict": "suspicious",
            "confidence": 0.8,
            "severity": 4,
            "related_mitre_techniques": ["T1190"],
            "evidence_summary": "Exploit CVE targeting public web service",
        },
        ingested_at="2026-12-06T00:00:00Z",
    )
    dj_rec = canon.to_ioc_record()
    assert dj_rec.ioc_type == IOCTypeEnum.CVE
    assert dj_rec.normalized_value == "CVE-2026-1234"
    roundtrip = dj_rec.to_canonical_ioc()
    assert roundtrip.canonical_value == "CVE-2026-1234"
    assert roundtrip.ioc_id == canon.ioc_id


def test_mitre_and_dto_cross_stack_reconciliation():
    tac_ref = MITRETacticRef(
        tactic_id="ta0002",
        shortname="execution",
        name="Execution",
        description="Execution tactics.",
    )
    tac_rec = tac_ref.to_mitre_tactic_record()
    assert tac_rec.tactic_id == "TA0002"

    tech_ref = MITRETechniqueRef(
        technique_id="t1059.001",
        name="PowerShell",
        tactic_ids=["TA0002"],
        description="PowerShell execution.",
        reference_urls=["https://attack.mitre.org/techniques/T1059/001/"],
    )
    tech_rec = tech_ref.to_mitre_technique_record(ingested_at=DEFAULT_FIXTURE_INGESTED_AT)
    assert tech_rec.technique_id == "T1059.001"
    assert tech_rec.parent_technique_id == "T1059"
    assert tech_rec.is_subtechnique is True

    # Pranjal ingestion service resolves `related_mitre_tactics` and MITRE `related_iocs` for UI DTOs
    svc = ThreatIntelKnowledgeIngestionService(load_synthetic_fixtures=True)
    dto = svc.get_mitre_technique_display_dto("T1059.001")
    assert isinstance(dto, MitreTechniqueDisplayDTO)
    assert dto.subtechnique_id == "T1059.001"
    assert len(dto.external_references) == 1
    assert len(dto.related_iocs) >= 1
    assert dto.related_iocs[0].canonical_value.startswith("https://downloads.example.invalid")

    tactic_dto = svc.mitre_kb.to_tactic_display_dto("TA0002")
    assert isinstance(tactic_dto, MitreTacticDisplayDTO)
    assert tactic_dto.shortname == "execution"
    assert tactic_dto.technique_count >= 1


def test_poisoned_qdrant_payload_rejected_and_migrations_flags_clean():
    # Reject raw_payload leakage returned by a compromised/poisoned Qdrant point payload
    async def _run_poison_check() -> None:
        cfg = QdrantCollectionConfig(collection_name="autosoc_poison_check_v1", vector_size=64)
        bad_point = SimpleNamespace(
            id="bad-pt-1",
            score=0.95,
            payload={
                "chunk_id": "11111111-1111-5111-8111-111111111111",
                "document_id": "22222222-2222-5222-8222-222222222222",
                "text": "IOC context",
                "source_id": "misp_json_feed",
                "title": "Test",
                "domain": "ioc_context",
                "chunk_index": 0,
                "total_chunks": 1,
                "collected_at": "2026-12-06T00:00:00.000Z",
                "raw_payload": {"leaked": "secret_event"},
            },
        )
        fake_client = MagicMock()
        fake_client.search = AsyncMock(return_value=[bad_point])
        q_svc = QdrantService()
        q_svc.client = fake_client
        store = QdrantKnowledgeStore(qdrant_svc=q_svc)
        with pytest.raises(KnowledgeValidationError, match="Forbidden"):
            await store.search_chunks(cfg, [0.1] * 64, top_k=5)

    asyncio.run(_run_poison_check())

    # Confirm Phase 2 migrations stay 001..012 (immutable) + PO-approved SCH-71-01 014 (013 reserved, 015+ unapproved)
    mig_dir = Path(__file__).resolve().parents[1] / "app" / "db" / "migrations"
    sql_files = sorted(p.name for p in mig_dir.glob("*.sql"))
    assert [f for f in sql_files if f < "013_"] == sorted(f for f in sql_files if f[:3].isdigit() and 1 <= int(f[:3]) <= 12)
    assert len([f for f in sql_files if f < "013_"]) == 12
    assert sql_files == sorted(
        f for f in sql_files if f < "013_" or f == "014_add_sch71_01_native_tenant_id_columns.sql"
    )
    assert not any(name.startswith(("013", "015")) for name in sql_files)

    # Confirm all Phase 2/3 runtime feature flags default to False
    s = Settings(_env_file=None)
    assert s.TI_ENABLED is False
    assert s.TI_FEED_INGESTION_ENABLED is False
    assert s.KNOWLEDGE_RAG_ENABLED is False
    assert s.LLM_ENABLED is False
    assert s.SIGMA_DETECTION_ENABLED is False
    assert s.WEEK7_ALERT_ORCHESTRATION_ENABLED is False
    assert s.AUTH_ENFORCE_EVENT_ROUTES is False


def test_ioc_and_mitre_records_ingest_to_live_qdrant_and_respect_expiry_revoked_filters():
    """
    Real end-to-end integration test against local Qdrant (`127.0.0.1:6333`):
      Pranjal IOC + MITRE KB -> DJ KnowledgeDocumentInput -> chunker -> DeterministicFixtureEmbeddingAdapter
      -> QdrantKnowledgeStore -> QdrantPayloadFilterContract / RAGMetadataFilter -> RAGRetrievalService
    Verifies expired IOCs and revoked ATT&CK techniques are filtered out by default!
    """

    # Build integrated Pranjal service outside event loop, then test async ingestion + Qdrant inside `_run`
    kb = MitreAttackKnowledgeBase(load_defaults=True)
    kb.ingest_records(
        [
            {
                "technique_id": "T1998",
                "name": "Revoked Legacy Staging Technique",
                "tactics": ["TA0002"],
                "description": "Deprecated legacy revoked technique entry.",
                "revoked": True,
            }
        ],
        ingested_at="2026-12-06T00:00:00Z",
    )
    ti_svc = ThreatIntelKnowledgeIngestionService(mitre_kb=kb, load_synthetic_fixtures=True)

    async def _run() -> None:
        live_qdrant = QdrantService()
        await live_qdrant.connect()
        if live_qdrant.client is None:
            pytest.skip("Live Qdrant unavailable at 127.0.0.1:6333")

        col_name = f"autosoc_int_day50_51_{uuid4().hex[:8]}"
        cfg = QdrantCollectionConfig(
            collection_name=col_name,
            vector_size=64,
            distance=EmbeddingDistanceEnum.COSINE,
            collection_version="1.0.0",
        )
        adapter = DeterministicFixtureEmbeddingAdapter(vector_size=64, max_batch_size=8)
        store = QdrantKnowledgeStore(qdrant_svc=live_qdrant, timeout_seconds=10.0)
        ing = KnowledgeIngestionService(
            store=store,
            embedding_adapter=adapter,
            collection_config=cfg,
            enabled=True,
        )
        rag = RAGRetrievalService(
            store=store,
            embedding_adapter=adapter,
            collection_config=cfg,
            enabled=True,
            require_tenant_scope=False,
        )

        expired_rep = await ti_svc.ingest_batch(
            FeedBatchRequest(
                source_id="misp_json_feed",
                payload=[
                    {
                        "ioc_type": "domain",
                        "value": "expired-c2.example.invalid",
                        "verdict": "malicious",
                        "confidence": 0.9,
                        "first_seen": "2024-01-01T00:00:00Z",
                        "last_seen": "2024-02-01T00:00:00Z",
                        "expires_at": "2025-01-01T00:00:00Z",
                        "related_mitre_techniques": ["T1071.001"],
                        "evidence_summary": "Expired historical IOC domain for filter check.",
                    }
                ],
                ingested_at="2026-12-06T05:00:00Z",
            )
        )
        assert expired_rep.accepted_count == 1
        expired_ioc = expired_rep.records[0]
        assert expired_ioc.is_expired is True

        active_iocs = ti_svc.list_iocs(include_expired=False, limit=10).items
        active_ioc_doc = ti_svc.to_knowledge_document(active_iocs[0].ioc_id)
        expired_ioc_doc = ti_svc.to_knowledge_document(expired_ioc.ioc_id)
        active_mitre_doc = kb.to_knowledge_document("T1059.001")
        revoked_mitre_doc = kb.to_knowledge_document("T1998")

        assert active_ioc_doc is not None
        assert expired_ioc_doc is not None
        assert active_mitre_doc is not None
        assert revoked_mitre_doc is not None

        try:
            for doc in (active_ioc_doc, expired_ioc_doc, active_mitre_doc, revoked_mitre_doc):
                res = await ing.ingest_document(doc)
                assert res.status == KnowledgeIngestStatusEnum.INGESTED, res.error_message

            # Query via Pranjal QdrantPayloadFilterContract -> DJ RAGMetadataFilter (exclude_expired=True default)
            pranjal_filter = QdrantPayloadFilterContract(
                doc_type="ioc_record",
                exclude_expired=True,
            ).to_rag_filter()
            active_res = await rag.retrieve(
                RAGQueryRequest(query="c2 indicator domain", top_k=10, filters=pranjal_filter)
            )
            assert active_res.status == RAGRetrievalStatusEnum.SUCCESS
            returned_ids = {r.document_id for r in active_res.results}
            assert expired_ioc_doc.document_id() not in returned_ids
            assert all(r.is_untrusted_data is True for r in active_res.results)

            # Query MITRE active vs revoked
            mitre_active_res = await rag.retrieve(
                RAGQueryRequest(
                    query="PowerShell execution technique",
                    top_k=10,
                    filters=RAGMetadataFilter(domain=KnowledgeDomainEnum.MITRE_ATTACK),
                )
            )
            assert mitre_active_res.status == RAGRetrievalStatusEnum.SUCCESS
            mitre_ids = {r.document_id for r in mitre_active_res.results}
            assert active_mitre_doc.document_id() in mitre_ids
            assert revoked_mitre_doc.document_id() not in mitre_ids
            ps_chunk = next(
                r for r in mitre_active_res.results if r.document_id == active_mitre_doc.document_id()
            )
            assert ps_chunk.source_version == "16.1"
            assert ps_chunk.is_untrusted_data is True

            # Opt-in include_expired + include_revoked explicitly retrieves historical entries
            all_res = await rag.retrieve(
                RAGQueryRequest(
                    query="Revoked Legacy Staging expired-c2",
                    top_k=10,
                    filters=RAGMetadataFilter(exclude_expired=False, exclude_revoked=False),
                )
            )
            all_doc_ids = {r.document_id for r in all_res.results}
            assert expired_ioc_doc.document_id() in all_doc_ids
            assert revoked_mitre_doc.document_id() in all_doc_ids
        finally:
            if live_qdrant.client is not None:
                try:
                    await live_qdrant.client.delete_collection(collection_name=col_name)
                except Exception:
                    pass
            await live_qdrant.close()

    asyncio.run(_run())
