"""
AutoSOC — Day 50–51 Verification Suite:
Phase 3 Threat Intelligence, MITRE ATT&CK, Knowledge Document/Chunking,
Embedding Adapter, Qdrant Storage & Bounded RAG Retrieval Foundation.

Exercises mocked/unit boundaries (deterministic offline fixture vectors, timeouts,
unavailability, dimension mismatches, malformed external payloads, feature-flag
gating) AND isolated live Qdrant round-trips with full cleanup.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
import sys
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch
import uuid
from uuid import uuid4

import httpx
import pytest
from pydantic import ValidationError

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.core.config import Settings  # noqa: E402
from app.knowledge import (  # noqa: E402
    DeterministicFixtureEmbeddingAdapter,
    EmbeddingConfigurationError,
    EmbeddingDimensionMismatchError,
    EmbeddingDistanceEnum,
    EmbeddingTimeoutError,
    KnowledgeCollectionMismatchError,
    KnowledgeDomainEnum,
    KnowledgeDocumentInput,
    KnowledgeDocumentMetadata,
    KnowledgeIngestStatusEnum,
    KnowledgeIngestionService,
    KnowledgeStorageTimeoutError,
    KnowledgeStorageUnavailableError,
    LocalOllamaEmbeddingAdapter,
    QdrantCollectionConfig,
    QdrantKnowledgeStore,
    RAGMetadataFilter,
    RAGQueryRequest,
    RAGRetrievalService,
    RAGRetrievalStatusEnum,
    build_embedding_adapter,
    chunk_knowledge_document,
    validate_embedding_vectors,
)
from app.services.qdrant_client import QdrantService  # noqa: E402
from app.threat_intelligence import (  # noqa: E402
    IOCRecord,
    IOCTypeEnum,
    MITRETacticRef,
    MITRETechniqueRef,
    ObservableVerdictEnum,
    SourceProvenance,
    ThreatIntelIngestionResult,
    ThreatIntelIngestionStatusEnum,
    ThreatIntelSourceMetadata,
    ThreatIntelSourceTypeEnum,
    ThreatIntelTrustLevelEnum,
    normalize_ioc_value,
)


def _sample_doc(
    *,
    external_id: str = "pb-powershell-t1059",
    content: Optional[str] = None,
    mitre_techniques: Optional[list[str]] = None,
    domain: KnowledgeDomainEnum = KnowledgeDomainEnum.THREAT_PLAYBOOK,
    max_bytes: int = 262_144,
) -> KnowledgeDocumentInput:
    body = content or (
        "MITRE ATT&CK T1059.001 PowerShell Execution Playbook.\n\n"
        "Inspect parent-child chains such as winword.exe spawning powershell.exe with "
        "-EncodedCommand or hidden window flags. Correlate Sysmon Event ID 1 process "
        "creation telemetry alongside DNS queries and network connections before escalation.\n\n"
        "Preserve raw evidence envelopes and verify indicator confidence before triage."
    )
    return KnowledgeDocumentInput(
        metadata=KnowledgeDocumentMetadata(
            source_id="curated_soc_playbooks",
            external_id=external_id,
            title="PowerShell Encoded Command Triage Playbook",
            domain=domain,
            source_uri="curated://playbooks/execution/t1059_001",
            tenant_id="default",
            mitre_tactics=["TA0002"],
            mitre_techniques=mitre_techniques if mitre_techniques is not None else ["T1059.001"],
            ioc_refs=["powershell.exe", "sha256:" + "a" * 64],
            tags=["execution", "windows", "playbook"],
            collected_at="2026-12-06T10:00:00Z",
        ),
        content=body,
        max_bytes=max_bytes,
    )


def test_day50_ti_ioc_mitre_and_source_contract_validation() -> None:
    """Verify Day 50 frozen TI source, IOC normalization, provenance, and MITRE schemas."""
    prov = SourceProvenance(
        source_id="otx_curated_feed",
        source_name="OTX Curated Lab Feed",
        feed_uri_sanitized="https://ti.example.internal/feeds/iocs?api_key=SecretToken123#frag",
        external_ref_id="pulse-2026-001",
        ingestion_run_id="run-001",
        collected_at="2026-12-06T09:30:00+00:00",
        content_sha256="A" * 64,
    )
    # Credentials/query/fragment stripped; SHA-256 lowercased; timestamp canonical UTC Z
    assert prov.feed_uri_sanitized == "https://ti.example.internal/feeds/iocs"
    assert prov.content_sha256 == "a" * 64
    assert prov.collected_at == "2026-12-06T09:30:00.000Z"

    src = ThreatIntelSourceMetadata(
        source_id="otx_curated_feed",
        name="OTX Curated Lab Feed",
        source_type=ThreatIntelSourceTypeEnum.FEED_JSON,
        trust_level=ThreatIntelTrustLevelEnum.HIGH,
        base_url="https://ti.example.internal/v1?token=ShouldBeStripped",
        default_ttl_seconds=3600,
    )
    assert src.enabled is False
    assert src.base_url == "https://ti.example.internal/v1"

    ip_ioc = IOCRecord(
        ioc_type=IOCTypeEnum.IP,
        raw_value=" 2001:0db8:0000:0000:0000:0000:0000:0001 ",
        verdict=ObservableVerdictEnum.SUSPICIOUS,
        confidence=0.75,
        severity=4,
        source_id="otx_curated_feed",
        provenance=prov,
        description="C2 relay observed in lab traffic",
        mitre_techniques=["t1071.001"],
    )
    assert ip_ioc.normalized_value == "2001:db8::1"
    assert ip_ioc.mitre_techniques == ["T1071.001"]

    dom_ioc = IOCRecord(
        ioc_type=IOCTypeEnum.DOMAIN,
        raw_value="Evil.Example.COM.",
        verdict=ObservableVerdictEnum.MALICIOUS,
        confidence=0.92,
        source_id="otx_curated_feed",
        provenance=prov,
        description="Confirmed beacon domain",
    )
    assert dom_ioc.normalized_value == "evil.example.com"

    hash_ioc = IOCRecord(
        ioc_type=IOCTypeEnum.FILE_HASH,
        raw_value="SHA256:" + "B" * 64,
        verdict=ObservableVerdictEnum.UNKNOWN,
        source_id="otx_curated_feed",
        provenance=prov,
    )
    assert hash_ioc.normalized_value == "sha256:" + "b" * 64
    assert hash_ioc.hash_algorithm == "sha256"

    cve_res = normalize_ioc_value(IOCTypeEnum.CVE, " cve-2025-12345 ")
    assert cve_res.canonical_value == "CVE-2025-12345"
    assert cve_res.context.get("algorithm") == "cve"

    tactic = MITRETacticRef(tactic_id="ta0002", shortname="execution", name="Execution")
    tech = MITRETechniqueRef(
        technique_id="t1059.001",
        name="PowerShell",
        tactic_ids=["ta0002"],
        tactic_shortnames=["execution"],
        platforms=["Windows"],
        reference_urls=["https://attack.mitre.org/techniques/T1059/001"],
    )
    assert tactic.tactic_id == "TA0002"
    assert tech.technique_id == "T1059.001"

    summary = ThreatIntelIngestionResult(
        run_id="run-001",
        source_id="otx_curated_feed",
        status=ThreatIntelIngestionStatusEnum.COMPLETED,
        records_received=5,
        records_accepted=4,
        records_deduplicated=1,
        records_rejected=0,
    )
    assert summary.records_accepted == 4


def test_day50_invalid_ioc_and_malformed_untrusted_inputs_rejected() -> None:
    """Reject bad IOC syntax, script payloads, credential leakage, and invalid provenance."""
    prov = SourceProvenance(source_id="feed_one", source_name="Feed One")

    for bad_type, bad_val in (
        (IOCTypeEnum.IP, "999.999.1.1"),
        (IOCTypeEnum.DOMAIN, "192.0.2.10"),  # bare IP rejected as domain
        (IOCTypeEnum.URL, "ftp://evil.example/a"),
        (IOCTypeEnum.URL, "https://user:pass@evil.example/login"),
        (IOCTypeEnum.FILE_HASH, "sha256:nothex"),
        (IOCTypeEnum.CVE, "NOT-A-CVE"),
        (IOCTypeEnum.EMAIL, "bad email"),
        (IOCTypeEnum.DOMAIN, "<script>alert(1)</script>"),
        (IOCTypeEnum.URL, "https://evil.example/a\x00b"),
    ):
        with pytest.raises((ValidationError, ValueError)):
            IOCRecord(
                ioc_type=bad_type,
                raw_value=bad_val,
                verdict=ObservableVerdictEnum.UNKNOWN,
                source_id="feed_one",
                provenance=prov,
            )

    # UNKNOWN verdict cannot carry confidence
    with pytest.raises(ValidationError):
        IOCRecord(
            ioc_type=IOCTypeEnum.DOMAIN,
            raw_value="c2.example",
            verdict=ObservableVerdictEnum.UNKNOWN,
            confidence=0.8,
            source_id="feed_one",
            provenance=prov,
        )

    # Malicious verdict requires backing description or ref/uri
    bare_prov = SourceProvenance(source_id="feed_one", source_name="Feed One")
    with pytest.raises(ValidationError):
        IOCRecord(
            ioc_type=IOCTypeEnum.DOMAIN,
            raw_value="c2.example",
            verdict=ObservableVerdictEnum.MALICIOUS,
            confidence=0.9,
            source_id="feed_one",
            provenance=bare_prov,
        )

    # Forbidden raw_payload / secret keys rejected in IOC metadata & knowledge extra_metadata
    with pytest.raises(ValidationError):
        IOCRecord(
            ioc_type=IOCTypeEnum.DOMAIN,
            raw_value="c2.example",
            source_id="feed_one",
            provenance=prov,
            metadata={"raw_payload": "sensitive"},
        )

    with pytest.raises(ValidationError):
        KnowledgeDocumentInput(
            metadata=KnowledgeDocumentMetadata(
                source_id="curated_docs",
                title="Bad Doc",
                domain=KnowledgeDomainEnum.MITRE_ATTACK,
            ),
            content="Valid content",
            extra_metadata={"api_key": "leaked-key"},
        )

    # NUL control bytes & oversized content rejected cleanly; inline secrets redacted
    with pytest.raises(ValidationError):
        _sample_doc(content="Malicious control byte \x00 injected")

    with pytest.raises(ValidationError):
        _sample_doc(content="A" * 2048, max_bytes=1024)

    scrubbed_doc = _sample_doc(
        content="Use authorization Bearer eyJhbGciOiJIUzI1NiJ9.payload and api_key=Secret99 in alert note."
    )
    assert "Secret99" not in scrubbed_doc.content
    assert "eyJhbGciOiJIUzI1NiJ9" not in scrubbed_doc.content
    assert "[REDACTED]" in scrubbed_doc.content


def test_day51_stable_chunking_boundaries_and_metadata_preservation() -> None:
    """Verify deterministic UUID v5 chunk IDs, char spans, bounds, and provenance payloads."""
    long_body = "\n\n".join(
        [
            f"Paragraph {i}: Monitor sysmon process_creation and DNS exfiltration signals "
            f"covering technique T1059.001 with deterministic audit tracking section {i}."
            for i in range(1, 10)
        ]
    )
    doc = _sample_doc(content=long_body)
    chunks_a = chunk_knowledge_document(doc, chunk_size=260, chunk_overlap=40, max_chunks=20)
    chunks_b = chunk_knowledge_document(doc, chunk_size=260, chunk_overlap=40, max_chunks=20)

    assert len(chunks_a) >= 3
    assert [c.chunk_id for c in chunks_a] == [c.chunk_id for c in chunks_b]
    assert chunks_a[0].metadata.document_id == chunks_b[0].metadata.document_id

    norm_body = doc.content.replace("\r\n", "\n").strip()
    for idx, ch in enumerate(chunks_a):
        parsed_uuid = uuid.UUID(ch.chunk_id)
        assert parsed_uuid.version == 5
        assert ch.metadata.chunk_index == idx
        assert ch.metadata.total_chunks == len(chunks_a)
        assert norm_body[ch.metadata.char_start : ch.metadata.char_end] == ch.text
        payload = ch.to_qdrant_payload()
        assert payload["source_id"] == "curated_soc_playbooks"
        assert payload["external_id"] == "pb-powershell-t1059"
        assert payload["mitre_techniques"] == ["T1059.001"]
        assert payload["mitre_tactics"] == ["TA0002"]
        assert payload["collection_version"] == "1.0.0"

    # Changing document content changes chunk ID deterministically
    modified = _sample_doc(content=long_body + "\n\nAdditional indicator line.")
    chunks_mod = chunk_knowledge_document(modified, chunk_size=260, chunk_overlap=40, max_chunks=20)
    assert chunks_mod[-1].chunk_id != chunks_a[-1].chunk_id

    # Too-small max_chunks raises explicit validation error
    with pytest.raises(ValueError):
        chunk_knowledge_document(doc, chunk_size=120, chunk_overlap=20, max_chunks=2)


def test_day51_embedding_determinism_and_dimension_mismatch() -> None:
    """Verify fixture adapter determinism, strict dimension validation, and Ollama error/mismatch paths."""
    async def _run() -> None:
        adapter = DeterministicFixtureEmbeddingAdapter(vector_size=64, max_batch_size=4)
        assert adapter.is_deterministic_fixture is True
        r1 = await adapter.embed_texts(["PowerShell encoded command", "C2 DNS beacon"])
        r2 = await adapter.embed_texts(["PowerShell encoded command", "C2 DNS beacon"])
        assert r1.vectors == r2.vectors
        assert len(r1.vectors[0]) == 64
        assert r1.vectors[0] != r1.vectors[1]

        # Exceeding batch size fails cleanly
        with pytest.raises(EmbeddingConfigurationError):
            await adapter.embed_texts(["a", "b", "c", "d", "e"])

        # Direct vector validator catches dimension mismatch and NaN/bool
        with pytest.raises(EmbeddingDimensionMismatchError):
            validate_embedding_vectors([[0.1, 0.2]], expected_count=1, expected_dimension=4)
        with pytest.raises(EmbeddingDimensionMismatchError):
            validate_embedding_vectors([[float("nan"), 0.2]], expected_count=1, expected_dimension=2)

        # Ollama adapter rejects wrong vector dimension cleanly
        ollama = LocalOllamaEmbeddingAdapter(
            base_url="http://127.0.0.1:11434",
            model_name="nomic-embed-text",
            vector_size=384,
            timeout_seconds=2.0,
        )
        assert ollama.is_deterministic_fixture is False
        bad_dim_resp = MagicMock()
        bad_dim_resp.status_code = 200
        bad_dim_resp.json.return_value = {"embeddings": [[0.1] * 768]}
        mock_client = MagicMock()
        mock_client.__aenter__ = AsyncMock(return_value=mock_client)
        mock_client.__aexit__ = AsyncMock(return_value=None)
        mock_client.post = AsyncMock(return_value=bad_dim_resp)

        with patch("app.knowledge.embeddings.httpx.AsyncClient", return_value=mock_client):
            with pytest.raises(EmbeddingDimensionMismatchError):
                await ollama.embed_texts(["hello"])

        # Ollama timeout propagates explicit EmbeddingTimeoutError
        mock_client.post = AsyncMock(side_effect=httpx.ReadTimeout("timed out"))
        with patch("app.knowledge.embeddings.httpx.AsyncClient", return_value=mock_client):
            with pytest.raises(EmbeddingTimeoutError):
                await ollama.embed_texts(["hello"])

    asyncio.run(_run())


def test_day51_qdrant_timeout_unavailable_empty_topk_mismatch_and_duplicates() -> None:
    """Verify Qdrant unavailable/timeout/mismatch, empty retrieval, top_k bounds, and duplicate handling."""
    async def _run() -> None:
        cfg = QdrantCollectionConfig(collection_name="autosoc_knowledge_unit_v1", vector_size=64)
        adapter = DeterministicFixtureEmbeddingAdapter(vector_size=64, max_batch_size=8)

        # 1. Uninitialized QdrantService -> KnowledgeStorageUnavailableError & RAG status='unavailable'
        down_qdrant = QdrantService()
        down_store = QdrantKnowledgeStore(qdrant_svc=down_qdrant, timeout_seconds=1.0)
        with pytest.raises(KnowledgeStorageUnavailableError):
            await down_store.ensure_collection(cfg)

        rag_down = RAGRetrievalService(
            store=down_store,
            embedding_adapter=adapter,
            collection_config=cfg,
            enabled=True,
            tenant_id="default",
        )
        res_down = await rag_down.retrieve(RAGQueryRequest(query="T1059.001 powershell", top_k=3))
        assert res_down.status == RAGRetrievalStatusEnum.UNAVAILABLE
        assert res_down.results == []

        # 2. Hanging Qdrant client -> KnowledgeStorageTimeoutError & RAG status='timeout'
        async def _slow_search(*_args, **_kwargs):
            await asyncio.sleep(0.5)
            return []

        slow_client = SimpleNamespace(search=_slow_search)
        slow_svc = QdrantService()
        slow_svc.client = slow_client
        slow_store = QdrantKnowledgeStore(qdrant_svc=slow_svc, timeout_seconds=0.1)
        with pytest.raises(KnowledgeStorageTimeoutError):
            await slow_store.search_chunks(cfg, [0.1] * 64, top_k=2)

        rag_slow = RAGRetrievalService(
            store=slow_store,
            embedding_adapter=adapter,
            collection_config=cfg,
            enabled=True,
            tenant_id="default",
        )
        res_slow = await rag_slow.retrieve(
            RAGQueryRequest(query="powershell", top_k=2, timeout_seconds=0.1)
        )
        assert res_slow.status == RAGRetrievalStatusEnum.TIMEOUT

        # 3. Collection dimension mismatch detected explicitly
        mismatch_client = MagicMock()
        mismatch_client.get_collections = AsyncMock(
            return_value=SimpleNamespace(collections=[SimpleNamespace(name=cfg.collection_name)])
        )
        mismatch_client.get_collection = AsyncMock(
            return_value=SimpleNamespace(
                config=SimpleNamespace(
                    params=SimpleNamespace(
                        vectors=SimpleNamespace(size=768, distance="Cosine")
                    )
                ),
                points_count=0,
            )
        )
        mismatch_svc = QdrantService()
        mismatch_svc.client = mismatch_client
        mismatch_store = QdrantKnowledgeStore(qdrant_svc=mismatch_svc)
        with pytest.raises(KnowledgeCollectionMismatchError):
            await mismatch_store.ensure_collection(cfg)

        # 4. Empty retrieval -> status='empty' & 0 results
        empty_client = MagicMock()
        empty_client.search = AsyncMock(return_value=[])
        empty_svc = QdrantService()
        empty_svc.client = empty_client
        rag_empty = RAGRetrievalService(
            store=QdrantKnowledgeStore(qdrant_svc=empty_svc),
            embedding_adapter=adapter,
            collection_config=cfg,
            enabled=True,
            tenant_id="default",
        )
        res_empty = await rag_empty.retrieve(
            RAGQueryRequest(
                query="unknown indicator",
                top_k=5,
                filters=RAGMetadataFilter(domain=KnowledgeDomainEnum.IOC_CONTEXT),
            )
        )
        assert res_empty.status == RAGRetrievalStatusEnum.EMPTY
        assert res_empty.result_count == 0 and res_empty.results == []
        # Strictly attributed retrieval only: no LLM triage conclusions attached
        assert not hasattr(res_empty, "llm_triage_summary")
        assert not hasattr(res_empty, "conclusion")

        # 5. Top-K bounds validated by schema and Settings limit
        with pytest.raises(ValidationError):
            RAGQueryRequest(query="x", top_k=0)
        with pytest.raises(ValidationError):
            RAGQueryRequest(query="x", top_k=51)
        with pytest.raises(ValidationError):
            RAGQueryRequest(query="x", min_score=float("nan"))

        capped_settings = Settings(
            _env_file=None,
            KNOWLEDGE_RAG_ENABLED=True,
            KNOWLEDGE_EMBEDDING_PROVIDER="fixture",
            KNOWLEDGE_EMBEDDING_DIMENSION=64,
            KNOWLEDGE_RAG_TOP_K_DEFAULT=3,
            KNOWLEDGE_RAG_TOP_K_MAX=5,
        )
        rag_capped = RAGRetrievalService(
            store=QdrantKnowledgeStore(qdrant_svc=empty_svc),
            embedding_adapter=adapter,
            collection_config=cfg,
            settings_obj=capped_settings,
            enabled=True,
            tenant_id="default",
        )
        res_over_max = await rag_capped.retrieve(RAGQueryRequest(query="powershell", top_k=10))
        assert res_over_max.status == RAGRetrievalStatusEnum.INVALID_QUERY

        # 6. Duplicate document ingestion skips second embed/upsert cleanly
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
                points_count=1,
            )
        )
        ok_client.scroll = AsyncMock(return_value=([], None))
        ok_client.upsert = AsyncMock(return_value=None)
        ok_svc = QdrantService()
        ok_svc.client = ok_client

        ing_svc = KnowledgeIngestionService(
            store=QdrantKnowledgeStore(qdrant_svc=ok_svc),
            embedding_adapter=adapter,
            collection_config=cfg,
            enabled=True,
        )
        doc = _sample_doc()
        out1 = await ing_svc.ingest_document(doc)
        assert out1.status == KnowledgeIngestStatusEnum.INGESTED
        assert out1.chunks_upserted >= 1 and out1.deduplicated is False

        out2 = await ing_svc.ingest_document(doc)
        assert out2.status == KnowledgeIngestStatusEnum.DEDUPLICATED
        assert out2.deduplicated is True and out2.chunks_upserted == 0
        assert ok_client.upsert.call_count == 1

    asyncio.run(_run())


def test_day51_feature_flags_disabled_by_default_and_config_validation() -> None:
    """Confirm all Phase 3 runtime flags default to False and disabled paths make 0 network calls."""
    s = Settings(_env_file=None)
    assert s.TI_ENABLED is False
    assert s.TI_FEED_INGESTION_ENABLED is False
    assert s.KNOWLEDGE_RAG_ENABLED is False
    assert s.LLM_ENABLED is False
    assert s.SIGMA_DETECTION_ENABLED is False
    assert s.WEEK7_ALERT_ORCHESTRATION_ENABLED is False
    assert s.KNOWLEDGE_EMBEDDING_PROVIDER == "unconfigured"
    assert build_embedding_adapter(s) is None

    # Config validation rejects bad collection names, bool ints, overlap >= size, and top_k default > max
    with pytest.raises(ValidationError):
        Settings(_env_file=None, KNOWLEDGE_QDRANT_COLLECTION="Bad-Collection-Name!")
    with pytest.raises(ValidationError):
        Settings(_env_file=None, KNOWLEDGE_EMBEDDING_PROVIDER="openai")
    with pytest.raises(ValidationError):
        Settings(_env_file=None, KNOWLEDGE_EMBEDDING_DIMENSION=True)
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            KNOWLEDGE_CHUNK_SIZE_CHARS=400,
            KNOWLEDGE_CHUNK_OVERLAP_CHARS=400,
        )
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            KNOWLEDGE_RAG_TOP_K_DEFAULT=10,
            KNOWLEDGE_RAG_TOP_K_MAX=5,
        )

    async def _verify_disabled_ops() -> None:
        ing = KnowledgeIngestionService(settings_obj=s)
        rag = RAGRetrievalService(settings_obj=s)
        res_ing = await ing.ingest_document(_sample_doc())
        res_rag = await rag.retrieve(RAGQueryRequest(query="T1059.001", top_k=3))
        assert res_ing.status == KnowledgeIngestStatusEnum.SKIPPED_DISABLED
        assert res_ing.chunks_upserted == 0
        assert res_rag.status == RAGRetrievalStatusEnum.DISABLED
        assert res_rag.results == []

    asyncio.run(_verify_disabled_ops())


def test_day51_live_qdrant_collection_upsert_filter_and_cleanup() -> None:
    """
    Exercise real Qdrant (`127.0.0.1:6333`) collection creation, dimension mismatch check,
    batch upsert, duplicate scroll check, metadata-filtered retrieval, and clean collection drop.
    """
    async def _run() -> None:
        live_qdrant = QdrantService()
        await live_qdrant.connect()
        if live_qdrant.client is None:
            pytest.skip("Live Qdrant unavailable at 127.0.0.1:6333")

        col_name = f"autosoc_day51_test_{uuid4().hex[:8]}"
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
            tenant_id="default",
        )

        try:
            doc1 = _sample_doc(
                external_id="pb-ps-live",
                content="MITRE T1059.001 PowerShell encoded payload detection playbook step 1.",
                mitre_techniques=["T1059.001"],
                domain=KnowledgeDomainEnum.THREAT_PLAYBOOK,
            )
            doc2 = _sample_doc(
                external_id="pb-dns-live",
                content="MITRE T1071.004 DNS tunneling anomaly investigation checklist.",
                mitre_techniques=["T1071.004"],
                domain=KnowledgeDomainEnum.DETECTION_GUIDANCE,
            )

            out1 = await ing.ingest_document(doc1)
            out2 = await ing.ingest_document(doc2)
            assert out1.status == KnowledgeIngestStatusEnum.INGESTED, out1.error_message
            assert out2.status == KnowledgeIngestStatusEnum.INGESTED, out2.error_message

            # Fresh ingestion service without in-memory cache still detects duplicate via Qdrant scroll
            ing_fresh = KnowledgeIngestionService(
                store=store,
                embedding_adapter=adapter,
                collection_config=cfg,
                enabled=True,
            )
            out1_dup = await ing_fresh.ingest_document(doc1)
            assert out1_dup.status == KnowledgeIngestStatusEnum.DEDUPLICATED

            # Wrong dimension collection check fails loudly
            wrong_cfg = QdrantCollectionConfig(collection_name=col_name, vector_size=384)
            with pytest.raises(KnowledgeCollectionMismatchError):
                await store.ensure_collection(wrong_cfg)

            # Filtered semantic search returns strictly matching T1059.001 playbook chunk
            q_res = await rag.retrieve(
                RAGQueryRequest(
                    query="PowerShell encoded payload playbook",
                    top_k=5,
                    filters=RAGMetadataFilter(
                        domain=KnowledgeDomainEnum.THREAT_PLAYBOOK,
                        mitre_technique="T1059.001",
                    ),
                )
            )
            assert q_res.status == RAGRetrievalStatusEnum.SUCCESS
            assert q_res.result_count >= 1
            hit = q_res.results[0]
            assert hit.document_id == doc1.document_id()
            assert hit.source_id == "curated_soc_playbooks"
            assert hit.mitre_techniques == ["T1059.001"]
            assert hit.collection_version == "1.0.0"
        finally:
            if live_qdrant.client is not None:
                try:
                    await live_qdrant.client.delete_collection(collection_name=col_name)
                except Exception:
                    pass
            await live_qdrant.close()

    asyncio.run(_run())
