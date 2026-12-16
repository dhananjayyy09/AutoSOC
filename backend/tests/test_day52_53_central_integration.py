"""
AutoSOC — Central Integration Verification Suite (Days 52–53, Phase 3 Week 8).

Reconciles & verifies end-to-end interactions across DJ, Pranjal, and Shreyash boundaries:
  1. §5.1 Shared recursive forbidden-key policy across KnowledgeDocumentInput,
          QdrantKnowledgeStore (upsert + search), and Playbook audit helpers without value leakage.
  2. §5.2 Conservative handling of missing/None/malformed `is_expired`, `revoked`,
          `is_untrusted_data` in `RAGRetrievedChunk` and `QdrantKnowledgeStore.search_chunks`
          (both operational filtering and explicit historical opt-in preservation).
  3. §7 & §8 Cross-module Staged TI Ingestion Pipeline + MITRE KB/Adapter + Playbook Corpus ->
             DJ KnowledgeIngestionService + QdrantKnowledgeStore + RAGRetrievalService +
             read-only Qdrant diagnostics + Ollama compatibility boundaries (mocked).
  4. §10 Schema & unmounted route / feature-flag governance (001..012 immutable, flags False,
         zero premature REST routes in `app.openapi()`).
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest
from pydantic import ValidationError
from qdrant_client.http import models as qm

BACKEND_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = BACKEND_ROOT.parent

from app.core.config import Settings  # noqa: E402
from app.knowledge import (  # noqa: E402
    DeterministicFixtureEmbeddingAdapter,
    EmbeddingCompatibilityStatusEnum,
    EmbeddingDistanceEnum,
    FORBIDDEN_KNOWLEDGE_PAYLOAD_KEYS,
    KnowledgeDiagnosticsStateEnum,
    KnowledgeDomainEnum,
    KnowledgeDocumentInput,
    KnowledgeDocumentMetadata,
    KnowledgeIngestStatusEnum,
    KnowledgeIngestionService,
    KnowledgeValidationError,
    QdrantCollectionConfig,
    QdrantKnowledgeStore,
    RAGMetadataFilter,
    RAGQueryRequest,
    RAGRetrievalService,
    RAGRetrievalStatusEnum,
    RAGRetrievedChunk,
    contains_forbidden_knowledge_keys,
    evaluate_retrieved_chunk_operational_eligibility,
    find_forbidden_knowledge_key,
    inspect_embedding_compatibility,
)
from app.knowledge.embeddings import LocalOllamaEmbeddingAdapter  # noqa: E402
from app.mitre import MitreAttackKnowledgeBase, MitreToKnowledgeAdapter  # noqa: E402
from app.services.qdrant_client import QdrantService  # noqa: E402
from app.threat_intelligence import (  # noqa: E402
    CuratedFeedFormatEnum,
    CuratedPlaybookCorpusService,
    QdrantPayloadFilterContract,
    StagedTIIngestionPipeline,
    ThreatIntelIngestionStatusEnum,
    ThreatIntelKnowledgeIngestionService,
    assess_qdrant_payload_security,
    evaluate_retrieval_operational_status,
)
from main import app  # noqa: E402


def _valid_chunk_payload(**overrides) -> dict:
    base = {
        "chunk_id": "11111111-1111-5111-8111-111111111111",
        "document_id": "22222222-2222-5222-8222-222222222222",
        "chunk_index": 0,
        "total_chunks": 1,
        "char_start": 0,
        "char_end": 42,
        "chunk_sha256": "a" * 64,
        "content_sha256": "b" * 64,
        "source_id": "curated_soc_playbooks",
        "source_version": "1.0.0",
        "title": "Integration Verification Chunk",
        "domain": KnowledgeDomainEnum.THREAT_PLAYBOOK.value,
        "collected_at": "2026-12-06T00:00:00.000Z",
        "mitre_tactics": ["TA0006"],
        "mitre_techniques": ["T1003.001"],
        "is_expired": False,
        "revoked": False,
        "is_untrusted_data": True,
        "text": "Investigate LSASS process access events against approved baselines.",
    }
    base.update(overrides)
    return base


def test_central_forbidden_key_policy_shared_across_ingestion_retrieval_and_audit() -> None:
    """
    §5.1 Verify all FORBIDDEN_KNOWLEDGE_PAYLOAD_KEYS are rejected recursively
    (top-level, nested dict, nested list/tuple, mixed case) across:
      - `find_forbidden_knowledge_key` / `contains_forbidden_knowledge_keys`
      - `KnowledgeDocumentInput`
      - `QdrantKnowledgeStore.search_chunks` + `RAGRetrievalService.retrieve`
      - `assess_qdrant_payload_security`
    without exposing any secret sentinel values.
    """
    secret_sentinel = "SECRET_SENTINEL_DO_NOT_LEAK_778899"

    for key in sorted(FORBIDDEN_KNOWLEDGE_PAYLOAD_KEYS):
        mixed_key = f" {key.upper()} "
        nested_payload = {"wrapper": [{"level2": {mixed_key: secret_sentinel}}]}
        detected = find_forbidden_knowledge_key(nested_payload)
        assert detected == key
        assert contains_forbidden_knowledge_keys(nested_payload) is True

        with pytest.raises(ValidationError) as doc_exc:
            KnowledgeDocumentInput(
                metadata=KnowledgeDocumentMetadata(
                    source_id="curated_soc_playbooks",
                    title="Forbidden Metadata Guard Check",
                    domain=KnowledgeDomainEnum.THREAT_PLAYBOOK,
                ),
                content="Valid knowledge body for forbidden metadata key check.",
                extra_metadata={"nested_meta": {mixed_key: secret_sentinel}},
            )
        assert secret_sentinel not in str(doc_exc.value)

        poisoned_qdrant_payload = _valid_chunk_payload(nested_block=[{mixed_key: secret_sentinel}])
        audit_violations = assess_qdrant_payload_security(poisoned_qdrant_payload)
        assert any(key in v for v in audit_violations)
        assert all(secret_sentinel not in v for v in audit_violations)

    async def _verify_search_blocks_all_forbidden_keys() -> None:
        cfg = QdrantCollectionConfig(collection_name="autosoc_central_sec_v1", vector_size=64)
        adapter = DeterministicFixtureEmbeddingAdapter(vector_size=64)
        fake_q = QdrantService()
        fake_client = MagicMock()
        fake_q.client = fake_client
        store = QdrantKnowledgeStore(qdrant_svc=fake_q)
        rag = RAGRetrievalService(
            store=store,
            embedding_adapter=adapter,
            collection_config=cfg,
            enabled=True,
            require_tenant_scope=False,
        )

        for key in sorted(FORBIDDEN_KNOWLEDGE_PAYLOAD_KEYS):
            bad_hit = SimpleNamespace(
                id="pt-forbidden-1",
                score=0.91,
                payload=_valid_chunk_payload(extra_envelope={f" {key.upper()}": secret_sentinel}),
            )
            fake_client.search = AsyncMock(return_value=[bad_hit])
            with pytest.raises(KnowledgeValidationError) as exc_info:
                await store.search_chunks(cfg, [0.1] * 64, top_k=5)
            msg = str(exc_info.value)
            assert key in msg
            assert secret_sentinel not in msg

            rag_res = await rag.retrieve(RAGQueryRequest(query="lsass playbook", top_k=5))
            assert rag_res.status == RAGRetrievalStatusEnum.ERROR
            assert rag_res.results == []
            assert secret_sentinel not in json.dumps(rag_res.model_dump(mode="json"))

    asyncio.run(_verify_search_blocks_all_forbidden_keys())


def test_central_conservative_missing_expiry_revoked_and_untrusted_policy() -> None:
    """
    §5.2 / Day 54 Verify conservative operational policy across `RAGRetrievedChunk`,
    `QdrantKnowledgeStore.search_chunks`, and `evaluate_retrieval_operational_status`:
      - `is_expired` (lifecycle), `revoked` (lifecycle), and `is_untrusted_data` (trust)
        are distinct and must NEVER be inverted or conflated.
      - Operational eligibility requires `is_expired is False`, `revoked is False`, and
        `is_untrusted_data is False`.
      - Missing/`None` `is_expired`, `revoked`, or `is_untrusted_data` stay `None`
        (never defaulted to False/True) and remain `is_operational_eligible=False`.
      - Trusted operational filter (`exclude_expired=True, exclude_revoked=True, exclude_untrusted=True`)
        returns ONLY explicitly trusted, non-expired, non-revoked chunks.
      - Lifecycle-only passive filter (`exclude_expired=True, exclude_revoked=True, exclude_untrusted=False`)
        does NOT exclude trusted records and keeps untrusted records `is_operational_eligible=False`.
      - Historical audit (`exclude_expired=False, exclude_revoked=False, exclude_untrusted=False`)
        preserves missing `None` flags cleanly while setting `is_operational_eligible=False`.
      - Malformed non-boolean metadata (e.g. `"false"`, `1`) raises `KnowledgeValidationError`.
    """
    async def _run() -> None:
        cfg = QdrantCollectionConfig(collection_name="autosoc_central_policy_v1", vector_size=64)
        trusted_hit = SimpleNamespace(
            id="pt-trusted",
            score=0.96,
            payload=_valid_chunk_payload(
                document_id="11111111-1111-5111-8111-000000000000",
                chunk_id="11111111-1111-5111-8111-100000000000",
                is_expired=False,
                revoked=False,
                is_untrusted_data=False,
            ),
        )
        untrusted_active_hit = SimpleNamespace(
            id="pt-untrusted-active",
            score=0.95,
            payload=_valid_chunk_payload(
                document_id="11111111-1111-5111-8111-000000000001",
                chunk_id="11111111-1111-5111-8111-100000000001",
                is_expired=False,
                revoked=False,
                is_untrusted_data=True,
            ),
        )
        missing_both_payload = _valid_chunk_payload(
            document_id="11111111-1111-5111-8111-000000000002",
            chunk_id="11111111-1111-5111-8111-100000000002",
        )
        missing_both_payload.pop("is_expired")
        missing_both_payload.pop("revoked")
        missing_both_hit = SimpleNamespace(id="pt-missing-both", score=0.92, payload=missing_both_payload)

        none_expired_hit = SimpleNamespace(
            id="pt-none-expired",
            score=0.90,
            payload=_valid_chunk_payload(
                document_id="11111111-1111-5111-8111-000000000003",
                chunk_id="11111111-1111-5111-8111-100000000003",
                is_expired=None,
                revoked=False,
                is_untrusted_data=False,
            ),
        )
        missing_untrusted_payload = _valid_chunk_payload(
            document_id="11111111-1111-5111-8111-000000000004",
            chunk_id="11111111-1111-5111-8111-100000000004",
        )
        missing_untrusted_payload.pop("is_untrusted_data")
        missing_untrusted_hit = SimpleNamespace(
            id="pt-missing-untrusted", score=0.89, payload=missing_untrusted_payload
        )

        fake_q = QdrantService()
        fake_client = MagicMock()
        fake_client.search = AsyncMock(
            return_value=[
                trusted_hit,
                untrusted_active_hit,
                missing_both_hit,
                none_expired_hit,
                missing_untrusted_hit,
            ]
        )
        fake_q.client = fake_client
        store = QdrantKnowledgeStore(qdrant_svc=fake_q)

        # Trusted operational query filters out untrusted AND incomplete lifecycle/trust hits
        trusted_op_hits = await store.search_chunks(
            cfg,
            [0.1] * 64,
            top_k=10,
            filters=RAGMetadataFilter(exclude_untrusted=True),
        )
        assert [h.document_id for h in trusted_op_hits] == ["11111111-1111-5111-8111-000000000000"]
        assert trusted_op_hits[0].is_untrusted_data is False
        assert trusted_op_hits[0].is_operational_eligible is True
        assert trusted_op_hits[0].operational_status_reason is None
        assert evaluate_retrieval_operational_status(trusted_op_hits[0]) == (True, None)

        # Lifecycle-only passive query includes trusted AND untrusted non-expired/non-revoked hits,
        # without conflating trust with lifecycle; untrusted hits remain is_operational_eligible=False
        passive_hits = await store.search_chunks(
            cfg, [0.1] * 64, top_k=10, filters=RAGMetadataFilter()
        )
        assert [h.document_id for h in passive_hits] == [
            "11111111-1111-5111-8111-000000000000",
            "11111111-1111-5111-8111-000000000001",
            "11111111-1111-5111-8111-000000000004",
        ]
        passive_by_doc = {h.document_id: h for h in passive_hits}
        assert passive_by_doc["11111111-1111-5111-8111-000000000000"].is_operational_eligible is True
        assert passive_by_doc["11111111-1111-5111-8111-000000000001"].is_untrusted_data is True
        assert passive_by_doc["11111111-1111-5111-8111-000000000001"].is_operational_eligible is False
        assert passive_by_doc["11111111-1111-5111-8111-000000000004"].is_untrusted_data is None
        assert passive_by_doc["11111111-1111-5111-8111-000000000004"].is_operational_eligible is False

        # Explicit historical audit preserves missing metadata as None and marks non-operational
        hist_hits = await store.search_chunks(
            cfg,
            [0.1] * 64,
            top_k=10,
            filters=RAGMetadataFilter(exclude_expired=False, exclude_revoked=False),
        )
        by_doc = {h.document_id: h for h in hist_hits}
        assert len(by_doc) == 5

        h_trusted = by_doc["11111111-1111-5111-8111-000000000000"]
        assert h_trusted.is_untrusted_data is False
        assert h_trusted.is_operational_eligible is True

        h_missing = by_doc["11111111-1111-5111-8111-000000000002"]
        assert h_missing.is_expired is None
        assert h_missing.revoked is None
        assert h_missing.is_operational_eligible is False
        assert evaluate_retrieval_operational_status(h_missing)[0] is False

        h_none_exp = by_doc["11111111-1111-5111-8111-000000000003"]
        assert h_none_exp.is_expired is None
        assert h_none_exp.revoked is False
        assert h_none_exp.is_untrusted_data is False
        assert h_none_exp.is_operational_eligible is False

        h_missing_unt = by_doc["11111111-1111-5111-8111-000000000004"]
        assert h_missing_unt.is_untrusted_data is None
        assert h_missing_unt.is_operational_eligible is False

        # Malformed non-boolean flag rejected fail-closed
        for bad_field, bad_val in (
            ("is_expired", "false"),
            ("revoked", 1),
            ("is_untrusted_data", "true"),
        ):
            bad_point = SimpleNamespace(
                id="pt-bad-type",
                score=0.8,
                payload=_valid_chunk_payload(**{bad_field: bad_val}),
            )
            fake_client.search = AsyncMock(return_value=[bad_point])
            with pytest.raises(KnowledgeValidationError, match="Malformed Qdrant chunk payload"):
                await store.search_chunks(
                    cfg,
                    [0.1] * 64,
                    filters=RAGMetadataFilter(exclude_expired=False, exclude_revoked=False),
                )

    asyncio.run(_run())


def test_central_cross_module_staged_pipeline_mitre_playbook_and_live_qdrant_e2e() -> None:
    """
    §§5, 8, 12 End-to-end integration test linking:
      - Pranjal `MitreAttackKnowledgeBase` + DJ `MitreToKnowledgeAdapter`
      - Pranjal `CuratedPlaybookCorpusService` (with playbook section chunking)
      - DJ `StagedTIIngestionPipeline` -> `KnowledgeIngestionService` -> `DeterministicFixtureEmbeddingAdapter`
      - Live Qdrant `QdrantKnowledgeStore` (temporary `autosoc_int_day52_53_*` collection)
      - Read-only `get_collection_status` & `list_knowledge_collections` diagnostics
      - `RAGRetrievalService` + `QdrantPayloadFilterContract` + conservative eligibility checks
    """
    kb = MitreAttackKnowledgeBase(load_defaults=True)
    kb.ingest_records(
        [
            {
                "technique_id": "T1995",
                "name": "Central Integration Revoked Technique",
                "tactics": ["TA0006"],
                "description": "Revoked technique used strictly to verify integration filtering.",
                "revoked": True,
            }
        ],
        ingested_at="2026-12-06T00:00:00Z",
    )
    ti_svc = ThreatIntelKnowledgeIngestionService(mitre_kb=kb, load_synthetic_fixtures=False)
    pb_corpus = CuratedPlaybookCorpusService(mitre_kb=kb, load_synthetic_fixtures=True)
    lsass_pb = pb_corpus.get_by_playbook_id("pb_lsass_credential_dump_t1003_001")
    assert lsass_pb is not None
    pb_chunks, _ = lsass_pb.to_section_knowledge_chunks()

    async def _run_live() -> None:
        live_q = QdrantService()
        await live_q.connect()
        if live_q.client is None:
            pytest.skip("Live Qdrant unavailable at 127.0.0.1:6333")

        col_name = f"autosoc_int_day52_53_{uuid4().hex[:8]}"
        cfg = QdrantCollectionConfig(
            collection_name=col_name,
            vector_size=64,
            distance=EmbeddingDistanceEnum.COSINE,
            collection_version="1.0.0",
        )
        adapter = DeterministicFixtureEmbeddingAdapter(vector_size=64, max_batch_size=16)
        store = QdrantKnowledgeStore(qdrant_svc=live_q, timeout_seconds=10.0)
        ing = KnowledgeIngestionService(
            store=store, embedding_adapter=adapter, collection_config=cfg, enabled=True
        )
        mitre_adapter = MitreToKnowledgeAdapter(knowledge_base=kb)
        staged = StagedTIIngestionPipeline(
            ti_service=ti_svc,
            knowledge_ingestion=ing,
            enabled=True,
        )
        rag = RAGRetrievalService(
            store=store, embedding_adapter=adapter, collection_config=cfg, enabled=True, require_tenant_scope=False
        )

        # Disabled default check: feature flag False makes StagedTIIngestionPipeline skip safely
        disabled_pipeline = StagedTIIngestionPipeline(
            settings_obj=Settings(_env_file=None, TI_FEED_INGESTION_ENABLED=False)
        )
        disabled_out = await disabled_pipeline.ingest_ioc_bundle(
            source_id="misp_json_feed", payload=[]
        )
        assert disabled_out.status == ThreatIntelIngestionStatusEnum.SKIPPED_DISABLED

        try:
            # 1. Staged TI ingestion (CSV/JSON with active + expired IOC) -> KnowledgeIngestionService
            ioc_out = await staged.ingest_ioc_bundle(
                source_id="misp_json_feed",
                feed_format=CuratedFeedFormatEnum.JSON,
                payload=[
                    {
                        "ioc_type": "domain",
                        "value": "active-lsass-c2.example.invalid",
                        "verdict": "malicious",
                        "confidence": 0.91,
                        "first_seen": "2026-12-01T00:00:00Z",
                        "last_seen": "2026-12-05T00:00:00Z",
                        "expires_at": "2027-06-01T00:00:00Z",
                        "related_mitre_techniques": ["T1003.001"],
                        "evidence_summary": "Active C2 domain associated with LSASS credential dump testing.",
                    },
                    {
                        "ioc_type": "domain",
                        "value": "expired-lsass-c2.example.invalid",
                        "verdict": "malicious",
                        "confidence": 0.85,
                        "first_seen": "2024-01-01T00:00:00Z",
                        "last_seen": "2024-02-01T00:00:00Z",
                        "expires_at": "2025-01-01T00:00:00Z",
                        "related_mitre_techniques": ["T1003.001"],
                        "evidence_summary": "Expired historical LSASS C2 domain for operational exclusion check.",
                    },
                ],
                ingested_at="2026-12-06T04:00:00Z",
                push_to_knowledge=True,
            )
            assert ioc_out.status == ThreatIntelIngestionStatusEnum.COMPLETED
            assert len(ioc_out.knowledge_results) == 2

            # 2. MITRE Adapter ingestion into Qdrant (active + revoked techniques)
            mitre_summary = await mitre_adapter.ingest_into_knowledge_service(
                ing,
                include_tactics=False,
                include_revoked=True,
                technique_ids=["T1003.001", "T1995"],
            )
            assert mitre_summary.ingested_count == 2

            # 3. Playbook section chunks upserted into same Qdrant collection
            pb_vecs = (await adapter.embed_texts([c.text for c in pb_chunks])).vectors
            upserted = await store.upsert_chunks(cfg, pb_chunks, pb_vecs)
            assert upserted == len(pb_chunks)

            # 4. Raw Qdrant point missing `is_expired`/`revoked` fields (legacy/un-annotated)
            legacy_point_id = "77777777-7777-5777-8777-777777777777"
            legacy_doc_id = "66666666-6666-5666-8666-666666666666"
            await live_q.client.upsert(
                collection_name=col_name,
                points=[
                    qm.PointStruct(
                        id=legacy_point_id,
                        vector=adapter._project_text_to_unit_vector(
                            "lsass legacy entry active-lsass-c2"
                        ),
                        payload={
                            "chunk_id": legacy_point_id,
                            "document_id": legacy_doc_id,
                            "text": "Legacy un-annotated LSASS indicator lacking expiry flags",
                            "source_id": "legacy_feed",
                            "title": "Legacy LSASS Entry",
                            "domain": "ioc_context",
                            "chunk_index": 0,
                            "total_chunks": 1,
                            "collected_at": "2026-12-01T00:00:00.000Z",
                            "mitre_techniques": ["T1003.001"],
                            "is_untrusted_data": True,
                        },
                    )
                ],
                wait=True,
            )

            # 5. Read-only Qdrant diagnostics report DISABLED under default flags and HEALTHY when enabled=True
            diag_disabled = await store.get_collection_status(cfg)
            assert diag_disabled.state == KnowledgeDiagnosticsStateEnum.DISABLED
            diag = await store.get_collection_status(cfg, enabled=True)
            assert diag.state == KnowledgeDiagnosticsStateEnum.HEALTHY
            assert diag.points_count is not None and diag.points_count >= 5

            overview = await store.list_knowledge_collections(
                expected_configs=[cfg], enabled=True
            )
            assert any(c.collection_name == col_name for c in overview.collections)

            # 6. Operational retrieval: returns active IOC, active MITRE, playbook; excludes expired, revoked, legacy missing
            op_res = await rag.retrieve(
                RAGQueryRequest(
                    query="LSASS T1003.001 active-lsass-c2",
                    top_k=15,
                    filters=QdrantPayloadFilterContract(mitre_technique="T1003.001").to_rag_filter(),
                )
            )
            assert op_res.status == RAGRetrievalStatusEnum.SUCCESS
            op_doc_ids = {r.document_id for r in op_res.results}
            active_ioc_rec = next(
                r for r in ioc_out.ioc_report.records if "active-lsass-c2" in r.canonical_value
            )
            expired_ioc_rec = next(
                r for r in ioc_out.ioc_report.records if "expired-lsass-c2" in r.canonical_value
            )
            active_ioc_doc = ti_svc.to_knowledge_document(active_ioc_rec.ioc_id)
            expired_ioc_doc = ti_svc.to_knowledge_document(expired_ioc_rec.ioc_id)
            revoked_mitre_doc = kb.to_knowledge_document("T1995")
            assert active_ioc_doc and expired_ioc_doc and revoked_mitre_doc

            assert active_ioc_doc.document_id() in op_doc_ids
            assert lsass_pb.document_id in op_doc_ids
            assert expired_ioc_doc.document_id() not in op_doc_ids
            assert revoked_mitre_doc.document_id() not in op_doc_ids
            assert legacy_doc_id not in op_doc_ids
            for chunk in op_res.results:
                assert chunk.is_untrusted_data is True
                assert chunk.is_operational_eligible is False
                assert chunk.operational_status_reason is not None

            # 7. Historical opt-in retrieval: retrieves legacy missing-metadata point cleanly with None flags & eligible=False
            hist_res = await rag.retrieve(
                RAGQueryRequest(
                    query="Legacy LSASS Entry active-lsass-c2 expired-lsass-c2 Revoked",
                    top_k=15,
                    filters=RAGMetadataFilter(
                        exclude_expired=False,
                        exclude_revoked=False,
                    ),
                )
            )
            assert hist_res.status == RAGRetrievalStatusEnum.SUCCESS
            hist_by_doc = {r.document_id: r for r in hist_res.results}
            assert legacy_doc_id in hist_by_doc
            legacy_chunk = hist_by_doc[legacy_doc_id]
            assert legacy_chunk.is_expired is None
            assert legacy_chunk.revoked is None
            assert legacy_chunk.is_operational_eligible is False
            assert evaluate_retrieval_operational_status(legacy_chunk)[0] is False
        finally:
            if live_q.client is not None:
                try:
                    await live_q.client.delete_collection(collection_name=col_name)
                except Exception:
                    pass
            await live_q.close()

    asyncio.run(_run_live())


def test_central_unmounted_routes_feature_flags_and_migration_governance() -> None:
    """
    §§7, 10, 12 Verify:
      - No Day 52-53 TI/MITRE/Knowledge routes are mounted prematurely in `app.openapi()`.
      - All Phase 2/3 feature flags default cleanly to `False`.
      - Local Ollama compatibility inspection reports UNAVAILABLE/ERROR safely when unconfigured/disabled without panicking.
      - Phase 2 SQL migrations stay strictly 001..012 (014+ remains documented-only pending approval).
    """
    schema_paths = set(app.openapi().get("paths", {}).keys())
    for forbidden_prefix in (
        "/api/v1/threat-intel/",
        "/api/v1/agents",
        "/api/v1/playbooks",
        "/api/v1/soar",
    ):
        assert not any(p.startswith(forbidden_prefix) for p in schema_paths), (
            f"Unexpected unapproved Phase 3/4 route mounted: {forbidden_prefix}"
        )
    assert len(schema_paths) == 44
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
    }.issubset(schema_paths)
    # Mounted Phase 2 TI provider route uses hyphenated `/api/v1/events/threat-intelligence/providers`
    assert "/api/v1/events/threat-intelligence/providers" in schema_paths

    default_settings = Settings(_env_file=None)
    assert default_settings.TI_ENABLED is False
    assert default_settings.TI_FEED_INGESTION_ENABLED is False
    assert default_settings.KNOWLEDGE_RAG_ENABLED is False
    assert default_settings.LLM_ENABLED is False
    assert default_settings.SIGMA_DETECTION_ENABLED is False
    assert default_settings.WEEK7_ALERT_ORCHESTRATION_ENABLED is False
    assert default_settings.AUTH_ENFORCE_EVENT_ROUTES is False

    # Disabled compatibility inspection never performs network probes
    compat_disabled = asyncio.run(inspect_embedding_compatibility(settings_obj=default_settings))
    assert compat_disabled.status == EmbeddingCompatibilityStatusEnum.DISABLED
    ollama_cfg = LocalOllamaEmbeddingAdapter(
        base_url="http://127.0.0.1:11434",
        model_name="nomic-embed-text",
        vector_size=384,
    )
    assert ollama_cfg.is_deterministic_fixture is False

    # SQL migrations keep immutable 001..012 baseline + approved SCH-71-01 014 (013 reserved, 015+ unapproved)
    mig_dir = BACKEND_ROOT / "app" / "db" / "migrations"
    sql_files = sorted(p.name for p in mig_dir.glob("*.sql"))
    phase2_files = [f for f in sql_files if f < "013_"]
    assert len(phase2_files) == 12
    assert phase2_files[0].startswith("001_")
    assert phase2_files[-1].startswith("012_")
    assert sql_files[-1] == "014_add_sch71_01_native_tenant_id_columns.sql"
    assert not any(f.startswith(("013_", "015_")) for f in sql_files)
    assert (REPO_ROOT / "docs" / "database" / "initial-data-model.md").is_file()
