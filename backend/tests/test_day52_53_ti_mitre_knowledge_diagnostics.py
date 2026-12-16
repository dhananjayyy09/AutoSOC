"""
AutoSOC — Day 52–53 Verification Suite:
  - Day 52: Disabled-by-default Staged TI Ingestion Pipeline (CSV/JSON/MISP/STIX 2.1),
            per-record quarantine, formula/secret protection, and deterministic
            MITRE-to-Knowledge Document Adapter (REQ-OUTPUT-004, URL validation, untrusted tagging).
  - Day 53: Read-only Qdrant collection diagnostics (disabled/unconfigured/healthy/missing/
            mismatch/timeout/unavailable/malformed + zero side-effect writes),
            evidence-based Ollama embedding compatibility & mocked dimension probing,
            migration immutability (001..012), and live Qdrant round-trip verification.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import uuid4

import httpx
import pytest

BACKEND_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = BACKEND_ROOT.parent

from app.core.config import Settings  # noqa: E402
from app.core.diagnostics import ErrorCategory  # noqa: E402
from app.knowledge import (  # noqa: E402
    DeterministicFixtureEmbeddingAdapter,
    EmbeddingCompatibilityStatusEnum,
    EmbeddingDistanceEnum,
    KNOWN_OLLAMA_EMBEDDING_DIMENSIONS,
    KnowledgeDiagnosticsStateEnum,
    KnowledgeDomainEnum,
    KnowledgeIngestStatusEnum,
    KnowledgeIngestionService,
    QdrantCollectionConfig,
    QdrantKnowledgeStore,
    RAGMetadataFilter,
    RAGQueryRequest,
    RAGRetrievalService,
    RAGRetrievalStatusEnum,
    inspect_embedding_compatibility,
)
from app.mitre import (  # noqa: E402
    MITRE_TACTIC_ID_RE,
    MitreAttackKnowledgeBase,
    MitreToKnowledgeAdapter,
)
from app.services.qdrant_client import QdrantService  # noqa: E402
from app.threat_intelligence import (  # noqa: E402
    CsvIOCFeedAdapter,
    CuratedFeedFormatEnum,
    FeedFailureCategoryEnum,
    MitreBundleFormatEnum,
    StagedTIIngestionPipeline,
    ThreatIntelIngestionStatusEnum,
    ThreatIntelSourceMetadata,
    ThreatIntelSourceTypeEnum,
    ThreatIntelTrustLevelEnum,
)


def test_day52_staged_pipeline_disabled_by_default_zero_side_effects() -> None:
    s = Settings(_env_file=None)
    assert s.TI_ENABLED is False
    assert s.TI_FEED_INGESTION_ENABLED is False
    assert s.KNOWLEDGE_RAG_ENABLED is False
    assert s.KNOWLEDGE_EMBEDDING_PROVIDER == "unconfigured"
    assert s.LLM_ENABLED is False
    assert s.SIGMA_DETECTION_ENABLED is False
    assert s.WEEK7_ALERT_ORCHESTRATION_ENABLED is False
    assert s.AUTH_ENFORCE_EVENT_ROUTES is False

    pipeline = StagedTIIngestionPipeline(settings_obj=s)
    assert pipeline.enabled is False

    async def _run() -> None:
        ioc_out = await pipeline.ingest_ioc_bundle(
            source_id="local_curated_csv",
            payload="ioc_type,value,verdict\ndomain,c2.example.invalid,malicious\n",
            feed_format=CuratedFeedFormatEnum.CSV,
        )
        assert ioc_out.status == ThreatIntelIngestionStatusEnum.SKIPPED_DISABLED
        assert ioc_out.ioc_report is None
        assert ioc_out.summary.records_accepted == 0
        assert "TI_FEED_INGESTION_ENABLED=False" in ioc_out.summary.warnings[0]

        mitre_out = await pipeline.ingest_mitre_bundle(
            source_id="mitre_attack_enterprise_stix",
            payload={"techniques": []},
        )
        assert mitre_out.status == ThreatIntelIngestionStatusEnum.SKIPPED_DISABLED
        assert mitre_out.mitre_report is None
        assert mitre_out.summary.records_accepted == 0

    asyncio.run(_run())
    assert pipeline.ti_service.ioc_count == 0


def test_day52_csv_and_json_ioc_ingestion_isolation_duplicates_and_formula_guard() -> None:
    src_meta = ThreatIntelSourceMetadata(
        source_id="local_curated_csv",
        name="Local Curated CSV Feed",
        source_type=ThreatIntelSourceTypeEnum.CSV_IOC,
        trust_level=ThreatIntelTrustLevelEnum.HIGH,
        base_url="https://intel.example.invalid/feed?api_key=Secret123",
        enabled=False,
    )
    assert src_meta.base_url == "https://intel.example.invalid/feed"

    pipeline = StagedTIIngestionPipeline(
        enabled=True,
        registered_sources=[src_meta],
    )
    assert [s.source_id for s in pipeline.list_registered_sources()] == ["local_curated_csv"]

    csv_payload = "\n".join(
        [
            "ioc_type,value,verdict,confidence,severity,related_mitre_techniques,description,evidence_summary",
            "ip,203.0.113.77,malicious,0.9,4,T1071.001,Observed C2 IP,Sysmon network match",
            "domain,bad-c2.example.invalid.,suspicious,0.75,3,T1071.004|T1059.001,DNS beacon,DNS logs",
            "cve,cve-2026-4242,malicious,0.85,5,T1190,Exploited flaw api_key=TopSecret999,CVE advisory",
            "email,Attacker@Evil.INVALID,suspicious,0.6,3,,Phishing sender,Mail log evidence",
            "ip,999.999.1.1,malicious,0.9,4,,Malformed IP row should quarantine,Bad IP",
            "domain,=cmd|'/C calc'!A0,malicious,0.9,4,,Formula payload row,Formula check",
            ",missing_type.example.invalid,malicious,0.8,3,,Missing ioc_type,Invalid",
        ]
    )

    async def _run() -> None:
        out = await pipeline.ingest_ioc_bundle(
            source_id="local_curated_csv",
            payload=csv_payload,
            feed_format=CuratedFeedFormatEnum.CSV,
            ingested_at="2026-12-06T12:00:00Z",
        )
        assert out.status == ThreatIntelIngestionStatusEnum.PARTIAL
        assert out.summary.records_received == 7
        assert out.summary.records_accepted == 4
        assert out.summary.records_rejected == 3
        assert out.ioc_report is not None
        assert len(out.ioc_report.rejected_records) == 3

        # Secret token scrubbed cleanly from stored IOC description
        cve_rec = next(r for r in out.ioc_report.records if r.canonical_value == "CVE-2026-4242")
        assert "TopSecret999" not in (cve_rec.description or "")
        assert "[REDACTED]" in (cve_rec.description or "")

        # Replay identical CSV batch -> deterministic duplicate batch guard
        dup_out = await pipeline.ingest_ioc_bundle(
            source_id="local_curated_csv",
            payload=csv_payload,
            feed_format=CuratedFeedFormatEnum.CSV,
            ingested_at="2026-12-06T12:05:00Z",
        )
        assert dup_out.batch_quarantined is True
        assert dup_out.failure_category == FeedFailureCategoryEnum.TERMINAL_DUPLICATE_BATCH
        assert dup_out.summary.records_deduplicated == 7

        # Live external network sync remains blocked fail-closed
        live_blocked = await pipeline.ingest_ioc_bundle(
            source_id="misp_json_feed",
            payload=None,
            require_live_network=True,
        )
        assert live_blocked.status == ThreatIntelIngestionStatusEnum.FAILED
        assert live_blocked.failure_category == FeedFailureCategoryEnum.TERMINAL_UNCONFIGURED
        assert live_blocked.retryable is False

        # Oversized CSV rejected cleanly as TERMINAL_OVERSIZED
        small_adapter = CsvIOCFeedAdapter(max_payload_bytes=64)
        pipeline.ti_service.adapter = small_adapter
        oversized = await pipeline.ingest_ioc_bundle(
            source_id="local_curated_csv",
            payload="ioc_type,value,verdict\n" + ("domain,example.invalid,unknown\n" * 10),
            feed_format=CuratedFeedFormatEnum.AUTO,
        )
        assert oversized.status == ThreatIntelIngestionStatusEnum.FAILED
        assert oversized.failure_category == FeedFailureCategoryEnum.TERMINAL_OVERSIZED

    asyncio.run(_run())


def test_day52_stix_mitre_bundle_and_deterministic_knowledge_adapter() -> None:
    stix_bundle = {
        "type": "bundle",
        "id": "bundle--52525252-0000-4000-8000-000000000001",
        "objects": [
            {
                "type": "attack-pattern",
                "id": "attack-pattern--52520001",
                "name": "Scheduled Task Execution",
                "description": "<script>alert(1)</script>Adversaries may abuse scheduled tasks.",
                "kill_chain_phases": [
                    {"kill_chain_name": "mitre-attack", "phase_name": "execution"},
                    {"kill_chain_name": "mitre-attack", "phase_name": "persistence"},
                ],
                "x_mitre_platforms": ["Windows", "Linux"],
                "external_references": [
                    {
                        "source_name": "mitre-attack",
                        "external_id": "T1053.005",
                        "url": "https://attack.mitre.org/techniques/T1053/005/",
                    }
                ],
            },
            {
                "type": "attack-pattern",
                "id": "attack-pattern--bad-hallucinated",
                "name": "Invalid Technique",
                "description": "Malformed ATT&CK ID must quarantine.",
                "kill_chain_phases": [
                    {"kill_chain_name": "mitre-attack", "phase_name": "execution"},
                ],
                "external_references": [
                    {"source_name": "mitre-attack", "external_id": "T-BAD-99"}
                ],
            },
        ],
    }

    async def _run() -> None:
        # Knowledge RAG disabled by default: adapter still respects gating cleanly
        rag_disabled_ing = KnowledgeIngestionService(enabled=False)
        pipeline = StagedTIIngestionPipeline(
            enabled=True,
            knowledge_ingestion=rag_disabled_ing,
        )
        res = await pipeline.ingest_mitre_bundle(
            source_id="mitre_attack_enterprise_stix",
            payload=stix_bundle,
            bundle_format=MitreBundleFormatEnum.STIX_2_1,
            source_version="16.1",
            ingested_at="2026-12-06T12:15:00Z",
            push_to_knowledge=True,
        )
        assert res.status == ThreatIntelIngestionStatusEnum.PARTIAL
        assert res.summary.records_accepted >= 1
        assert res.summary.records_rejected == 1
        assert res.knowledge_summary is not None
        assert res.knowledge_summary.skipped_disabled_count >= 1

        # Replaying exact STIX bundle triggers duplicate bundle protection
        res_dup = await pipeline.ingest_mitre_bundle(
            source_id="mitre_attack_enterprise_stix",
            payload=stix_bundle,
            bundle_format=MitreBundleFormatEnum.STIX_2_1,
        )
        assert res_dup.failure_category == FeedFailureCategoryEnum.TERMINAL_DUPLICATE_BATCH
        assert res_dup.batch_quarantined is True

        # Adapter deterministic conversion & security guards
        adapter = MitreToKnowledgeAdapter(pipeline.mitre_kb)
        doc_a = adapter.technique_to_knowledge_document(
            "t1053.005",
            extra_reference_urls=[
                "javascript:alert(1)",
                "https://user:pass@evil.invalid/ref",
                "https://docs.example.invalid/mitre/t1053_005",
            ],
        )
        doc_b = adapter.technique_to_knowledge_document(
            "T1053.005",
            extra_reference_urls=[
                "https://docs.example.invalid/mitre/t1053_005",
            ],
        )
        assert doc_a.metadata.domain == KnowledgeDomainEnum.MITRE_ATTACK
        assert doc_a.metadata.external_id == "T1053.005"
        assert doc_a.metadata.is_untrusted_data is True
        assert "[UNTRUSTED_THREAT_INTELLIGENCE_CONTENT]" in doc_a.content
        assert "<script>" not in doc_a.content
        assert doc_a.extra_metadata["parent_technique_id"] == "T1053"
        assert doc_a.extra_metadata["subtechnique_id"] == "T1053.005"
        assert "javascript:" not in str(doc_a.extra_metadata["reference_urls"])
        assert "user:pass" not in str(doc_a.extra_metadata["reference_urls"])
        assert doc_a.document_id() == doc_b.document_id()
        assert doc_a.content_sha256() == doc_b.content_sha256()

        tactic_doc = adapter.tactic_to_knowledge_document("execution")
        assert tactic_doc.metadata.domain == KnowledgeDomainEnum.MITRE_ATTACK
        assert tactic_doc.metadata.external_id == "TA0002"
        assert MITRE_TACTIC_ID_RE.fullmatch(tactic_doc.metadata.external_id)

        # Hallucinated / unknown technique ID rejected cleanly under REQ-OUTPUT-004
        with pytest.raises(ValueError, match="REQ-OUTPUT-004"):
            adapter.technique_to_knowledge_document("T9999")
        with pytest.raises(ValueError, match="REQ-OUTPUT-004"):
            adapter.technique_to_knowledge_document("T1059.999")

    asyncio.run(_run())


def test_day53_qdrant_read_only_diagnostics_all_states_and_no_side_effects() -> None:
    cfg = QdrantCollectionConfig(collection_name="autosoc_diag_v1", vector_size=64)

    async def _run() -> None:
        # 1. Disabled RAG -> immediate DISABLED without touching client
        client_untouched = MagicMock()
        svc_untouched = QdrantService()
        svc_untouched.client = client_untouched
        store_untouched = QdrantKnowledgeStore(qdrant_svc=svc_untouched)
        d_disabled = await store_untouched.get_collection_status(cfg, enabled=False)
        assert d_disabled.state == KnowledgeDiagnosticsStateEnum.DISABLED
        assert client_untouched.get_collections.call_count == 0

        # 2. Unconfigured Qdrant host/service -> UNCONFIGURED
        fresh_svc = QdrantService()
        d_uninit = await QdrantKnowledgeStore(qdrant_svc=fresh_svc).get_collection_status(
            cfg, enabled=True
        )
        assert d_uninit.state == KnowledgeDiagnosticsStateEnum.UNCONFIGURED

        no_host_settings = SimpleNamespace(
            QDRANT_HOST="",
            QDRANT_PORT=6333,
            KNOWLEDGE_RAG_ENABLED=True,
            KNOWLEDGE_QDRANT_COLLECTION="autosoc_diag_v1",
            KNOWLEDGE_EMBEDDING_DIMENSION=64,
            KNOWLEDGE_COLLECTION_VERSION="1.0.0",
        )
        d_no_host = await store_untouched.get_collection_status(
            cfg, settings_obj=no_host_settings, enabled=True
        )
        assert d_no_host.state == KnowledgeDiagnosticsStateEnum.UNCONFIGURED

        # 3. Unavailable Qdrant (failed client connect & ConnectionError) -> UNAVAILABLE
        down_svc = QdrantService()
        down_svc._diagnostics.record_failure(
            category=ErrorCategory.DEPENDENCY_CONNECTION_ERROR,
            error_type="ConnectError",
            summary="refused",
            latency_ms=1.0,
        )
        d_down = await QdrantKnowledgeStore(qdrant_svc=down_svc).get_collection_status(
            cfg, enabled=True
        )
        assert d_down.state == KnowledgeDiagnosticsStateEnum.UNAVAILABLE

        err_client = MagicMock()
        err_client.get_collections = AsyncMock(side_effect=ConnectionError("bearer secret_abc refused"))
        err_svc = QdrantService()
        err_svc.client = err_client
        d_conn_err = await QdrantKnowledgeStore(qdrant_svc=err_svc).get_collection_status(
            cfg, enabled=True
        )
        assert d_conn_err.state == KnowledgeDiagnosticsStateEnum.UNAVAILABLE
        assert "secret_abc" not in d_conn_err.message

        # 4. Timeout -> TIMEOUT
        async def _hang(*_args, **_kwargs):
            await asyncio.sleep(0.5)
            return SimpleNamespace(collections=[])

        hang_svc = QdrantService()
        hang_svc.client = SimpleNamespace(get_collections=_hang)
        d_timeout = await QdrantKnowledgeStore(
            qdrant_svc=hang_svc, timeout_seconds=0.1
        ).get_collection_status(cfg, enabled=True)
        assert d_timeout.state == KnowledgeDiagnosticsStateEnum.TIMEOUT

        # 5. Empty collection list / Missing collection -> MISSING and zero mutating calls
        empty_client = MagicMock()
        empty_client.get_collections = AsyncMock(return_value=SimpleNamespace(collections=[]))
        empty_client.create_collection = AsyncMock()
        empty_client.upsert = AsyncMock()
        empty_client.delete_collection = AsyncMock()
        empty_svc = QdrantService()
        empty_svc.client = empty_client
        empty_store = QdrantKnowledgeStore(qdrant_svc=empty_svc)
        d_missing = await empty_store.get_collection_status(cfg, enabled=True)
        assert d_missing.state == KnowledgeDiagnosticsStateEnum.MISSING
        assert d_missing.exists is False
        assert empty_client.create_collection.call_count == 0
        assert empty_client.upsert.call_count == 0
        assert empty_client.delete_collection.call_count == 0

        overview_empty = await empty_store.list_knowledge_collections(
            expected_configs=[cfg], enabled=True
        )
        assert overview_empty.state == KnowledgeDiagnosticsStateEnum.MISSING
        assert overview_empty.collection_count == 0
        assert empty_client.create_collection.call_count == 0

        # 6. Compatible existing collection -> HEALTHY (no vectors/payload fields exposed)
        ok_client = MagicMock()
        ok_client.get_collections = AsyncMock(
            return_value=SimpleNamespace(collections=[SimpleNamespace(name=cfg.collection_name)])
        )
        ok_client.get_collection = AsyncMock(
            return_value=SimpleNamespace(
                config=SimpleNamespace(
                    params=SimpleNamespace(
                        vectors=SimpleNamespace(size=64, distance="Cosine")
                    )
                ),
                points_count=12,
            )
        )
        ok_svc = QdrantService()
        ok_svc.client = ok_client
        ok_store = QdrantKnowledgeStore(qdrant_svc=ok_svc)
        d_ok = await ok_store.get_collection_status(cfg, enabled=True)
        assert d_ok.state == KnowledgeDiagnosticsStateEnum.HEALTHY
        assert d_ok.exists is True and d_ok.points_count == 12
        dumped_ok = d_ok.model_dump()
        assert "vectors" not in dumped_ok and "payload" not in dumped_ok

        # 7. Dimension mismatch -> MISMATCH
        d_mismatch = await ok_store.get_collection_status(
            QdrantCollectionConfig(collection_name=cfg.collection_name, vector_size=384),
            enabled=True,
        )
        assert d_mismatch.state == KnowledgeDiagnosticsStateEnum.MISMATCH
        assert d_mismatch.diagnostic_code == "vector_dimension_mismatch"

        # 8. Malformed server response -> MISMATCH (malformed_server_response)
        bad_client = MagicMock()
        bad_client.get_collections = AsyncMock(
            return_value=SimpleNamespace(collections=[SimpleNamespace(name=cfg.collection_name)])
        )
        bad_client.get_collection = AsyncMock(
            return_value=SimpleNamespace(
                config=SimpleNamespace(
                    params=SimpleNamespace(
                        vectors=SimpleNamespace(size="bad_int", distance="Cosine")
                    )
                ),
                points_count=0,
            )
        )
        bad_svc = QdrantService()
        bad_svc.client = bad_client
        d_malformed = await QdrantKnowledgeStore(qdrant_svc=bad_svc).get_collection_status(
            cfg, enabled=True
        )
        assert d_malformed.state == KnowledgeDiagnosticsStateEnum.MISMATCH
        assert d_malformed.diagnostic_code == "malformed_server_response"

        # 9. Unrelated unexpected internal exception is NOT silently swallowed
        bug_client = MagicMock()
        bug_client.get_collections = AsyncMock(side_effect=KeyError("unexpected_internal_bug"))
        bug_svc = QdrantService()
        bug_svc.client = bug_client
        with pytest.raises(KeyError, match="unexpected_internal_bug"):
            await QdrantKnowledgeStore(qdrant_svc=bug_svc).get_collection_status(cfg, enabled=True)

    asyncio.run(_run())


def test_day53_ollama_compatibility_and_dimension_verification_boundaries() -> None:
    assert KNOWN_OLLAMA_EMBEDDING_DIMENSIONS["all-minilm"] == 384
    assert KNOWN_OLLAMA_EMBEDDING_DIMENSIONS["nomic-embed-text"] == 768

    async def _run() -> None:
        # 1. Default Settings -> DISABLED, zero HTTP calls
        s_def = Settings(_env_file=None)
        rep_def = await inspect_embedding_compatibility(settings_obj=s_def, probe_live=True)
        assert rep_def.status == EmbeddingCompatibilityStatusEnum.DISABLED
        assert rep_def.verified_via_live_probe is False

        # 2. RAG enabled + unconfigured provider -> UNCONFIGURED
        s_unconf = Settings(_env_file=None, KNOWLEDGE_RAG_ENABLED=True)
        rep_unconf = await inspect_embedding_compatibility(settings_obj=s_unconf, probe_live=True)
        assert rep_unconf.status == EmbeddingCompatibilityStatusEnum.UNCONFIGURED

        # 3. Ollama configured + probe_live=False -> CONFIGURED_UNPROBED (does NOT fake verification)
        s_nomic = Settings(
            _env_file=None,
            KNOWLEDGE_RAG_ENABLED=True,
            KNOWLEDGE_EMBEDDING_PROVIDER="local_ollama",
            KNOWLEDGE_EMBEDDING_MODEL="nomic-embed-text",
            KNOWLEDGE_EMBEDDING_DIMENSION=768,
            LLM_BASE_URL="http://127.0.0.1:11434",
        )
        rep_unprobed = await inspect_embedding_compatibility(settings_obj=s_nomic, probe_live=False)
        assert rep_unprobed.status == EmbeddingCompatibilityStatusEnum.CONFIGURED_UNPROBED
        assert rep_unprobed.documented_reference_dimension == 768
        assert rep_unprobed.verified_via_live_probe is False

        # 4. Mocked HTTP /api/embed matching 768 dims -> COMPATIBLE
        ok_resp = MagicMock()
        ok_resp.status_code = 200
        ok_resp.json.return_value = {"embeddings": [[0.01] * 768]}
        mock_http = MagicMock()
        mock_http.__aenter__ = AsyncMock(return_value=mock_http)
        mock_http.__aexit__ = AsyncMock(return_value=None)
        mock_http.post = AsyncMock(return_value=ok_resp)

        with patch("app.knowledge.embeddings.httpx.AsyncClient", return_value=mock_http):
            rep_match = await inspect_embedding_compatibility(settings_obj=s_nomic, probe_live=True)
        assert rep_match.status == EmbeddingCompatibilityStatusEnum.COMPATIBLE
        assert rep_match.observed_dimension == 768

        # 5. Dimension mismatch caught explicitly (384 configured, 768 returned)
        s_mini = Settings(
            _env_file=None,
            KNOWLEDGE_RAG_ENABLED=True,
            KNOWLEDGE_EMBEDDING_PROVIDER="local_ollama",
            KNOWLEDGE_EMBEDDING_MODEL="all-minilm",
            KNOWLEDGE_EMBEDDING_DIMENSION=384,
            LLM_BASE_URL="http://127.0.0.1:11434",
        )
        with patch("app.knowledge.embeddings.httpx.AsyncClient", return_value=mock_http):
            rep_bad_dim = await inspect_embedding_compatibility(settings_obj=s_mini, probe_live=True)
        assert rep_bad_dim.status == EmbeddingCompatibilityStatusEnum.DIMENSION_MISMATCH

        # 6. ReadTimeout classified cleanly
        mock_http.post = AsyncMock(side_effect=httpx.ReadTimeout("ollama timeout"))
        with patch("app.knowledge.embeddings.httpx.AsyncClient", return_value=mock_http):
            rep_to = await inspect_embedding_compatibility(settings_obj=s_mini, probe_live=True)
        assert rep_to.status == EmbeddingCompatibilityStatusEnum.TIMEOUT

    asyncio.run(_run())


def test_day53_migrations_immutable_and_schema_spec_present() -> None:
    mig_dir = BACKEND_ROOT / "app" / "db" / "migrations"
    sql_files = sorted(p.name for p in mig_dir.glob("*.sql"))
    assert len([f for f in sql_files if f < "013_"]) == 12
    assert sql_files[-1] == "014_add_sch71_01_native_tenant_id_columns.sql"
    assert not any(name.startswith(("013", "015")) for name in sql_files)

    schema_doc = (REPO_ROOT / "docs" / "database" / "initial-data-model.md").read_text(
        encoding="utf-8"
    )
    for table_name in (
        "ti_sources",
        "ti_ingestion_runs",
        "ioc_records",
        "mitre_knowledge_refs",
        "knowledge_documents",
        "knowledge_document_chunks",
    ):
        assert table_name in schema_doc
    assert "ON DELETE RESTRICT" in schema_doc
    assert "DROP TABLE IF EXISTS knowledge_document_chunks" in schema_doc


def test_day52_53_live_qdrant_diagnostics_and_mitre_roundtrip() -> None:
    async def _run() -> None:
        live_qdrant = QdrantService()
        await live_qdrant.connect()
        if live_qdrant.client is None:
            pytest.skip("Live Qdrant unavailable at 127.0.0.1:6333")

        col_name = f"autosoc_day52_53_{uuid4().hex[:8]}"
        cfg = QdrantCollectionConfig(
            collection_name=col_name,
            vector_size=64,
            distance=EmbeddingDistanceEnum.COSINE,
            collection_version="1.0.0",
        )
        store = QdrantKnowledgeStore(qdrant_svc=live_qdrant, timeout_seconds=10.0)
        embed_adapter = DeterministicFixtureEmbeddingAdapter(vector_size=64, max_batch_size=8)
        k_ing = KnowledgeIngestionService(
            store=store,
            embedding_adapter=embed_adapter,
            collection_config=cfg,
            enabled=True,
        )
        rag = RAGRetrievalService(
            store=store,
            embedding_adapter=embed_adapter,
            collection_config=cfg,
            enabled=True,
            require_tenant_scope=False,
        )

        try:
            # Diagnostics BEFORE ingestion returns MISSING without creating collection
            pre_diag = await store.get_collection_status(cfg, enabled=True)
            assert pre_diag.state == KnowledgeDiagnosticsStateEnum.MISSING
            assert pre_diag.exists is False

            # Confirm collection still absent after diagnostics
            pre_list = await store.list_knowledge_collections(enabled=True)
            assert col_name not in pre_list.collection_names

            # Ingest validated STIX bundle -> MITRE adapter -> KnowledgeIngestionService -> live Qdrant
            pipeline = StagedTIIngestionPipeline(
                enabled=True,
                knowledge_ingestion=k_ing,
            )
            stix_payload = {
                "type": "bundle",
                "objects": [
                    {
                        "type": "attack-pattern",
                        "id": "attack-pattern--53530001",
                        "name": "WMI Remote Execution Check",
                        "description": "Adversaries may abuse Windows Management Instrumentation.",
                        "kill_chain_phases": [
                            {"kill_chain_name": "mitre-attack", "phase_name": "execution"}
                        ],
                        "external_references": [
                            {
                                "source_name": "mitre-attack",
                                "external_id": "T1047",
                                "url": "https://attack.mitre.org/techniques/T1047/",
                            }
                        ],
                    }
                ],
            }
            mitre_out = await pipeline.ingest_mitre_bundle(
                source_id="mitre_attack_enterprise_stix",
                payload=stix_payload,
                bundle_format=MitreBundleFormatEnum.STIX_2_1,
                source_version="16.1",
                ingested_at="2026-12-06T12:30:00Z",
                push_to_knowledge=True,
                include_tactics=False,
            )
            assert mitre_out.status == ThreatIntelIngestionStatusEnum.COMPLETED
            assert mitre_out.knowledge_summary is not None
            assert mitre_out.knowledge_summary.ingested_count == 1

            # Diagnostics AFTER ingestion returns HEALTHY with real point count
            post_diag = await store.get_collection_status(cfg, enabled=True)
            assert post_diag.state == KnowledgeDiagnosticsStateEnum.HEALTHY
            assert post_diag.exists is True
            assert (post_diag.points_count or 0) >= 1

            overview = await store.list_knowledge_collections(expected_configs=[cfg], enabled=True)
            assert col_name in overview.collection_names
            assert overview.state == KnowledgeDiagnosticsStateEnum.HEALTHY

            # Mismatch check read-only
            wrong_cfg = QdrantCollectionConfig(collection_name=col_name, vector_size=384)
            mismatch_diag = await store.get_collection_status(wrong_cfg, enabled=True)
            assert mismatch_diag.state == KnowledgeDiagnosticsStateEnum.MISMATCH
            assert mismatch_diag.diagnostic_code == "vector_dimension_mismatch"

            # Verify canonical external_id == T1047 retrieved cleanly
            rag_res = await rag.retrieve(
                RAGQueryRequest(
                    query="Windows Management Instrumentation WMI execution",
                    top_k=5,
                    filters=RAGMetadataFilter(
                        domain=KnowledgeDomainEnum.MITRE_ATTACK,
                        mitre_technique="T1047",
                    ),
                )
            )
            assert rag_res.status == RAGRetrievalStatusEnum.SUCCESS
            assert rag_res.result_count >= 1
            assert rag_res.results[0].external_id == "T1047"
            assert rag_res.results[0].is_untrusted_data is True
        finally:
            if live_qdrant.client is not None:
                try:
                    await live_qdrant.client.delete_collection(collection_name=col_name)
                except Exception:
                    pass
            await live_qdrant.close()

    asyncio.run(_run())
