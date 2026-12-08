"""
AutoSOC — Days 59–60 Central Integration Verification Tests.

Covers reconciled cross-developer contracts:
  - INT-59-01: Unified correlation subject validation, tenant resolution, and
    sanitized query generation across `correlate_*_with_rag` and `correlate_*_with_knowledge`.
  - INT-59-03: Fail-closed enforcement on conflicting/blank `extra_metadata["tenant_id"]`
    and chunk tenant mismatch across `KnowledgeIngestionService` and
    `build_knowledge_persistence_records`.
  - INT-59-06: Consistent underscore support (`tenant_alpha`, `source_alpha_pack`)
    across backend contracts, read-only service, unmounted router, and correlator.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Any, List, Optional, Sequence
import uuid

from fastapi import FastAPI
from fastapi.testclient import TestClient
import pytest

from app.alerts.schemas import AlertResponse
from app.api.v1.endpoints.knowledge import (
    KNOWLEDGE_READ_ONLY_ROUTER_PREFIX,
    build_unmounted_knowledge_router,
)
from app.auth.rbac import AuthRoleEnum, AuthenticatedPrincipal, get_current_principal
from app.detection.schemas import (
    AlertStatusEnum,
    DetectorTypeEnum,
    DetectionResult,
    EvidenceItem,
    SourceEventRef,
)
from app.knowledge.chunker import chunk_knowledge_document
from app.knowledge.contracts import (
    EmbeddingAdapterProtocol,
    EmbeddingResponse,
    KnowledgeDocumentInput,
    KnowledgeDocumentMetadata,
    KnowledgeDomainEnum,
    KnowledgeIngestStatusEnum,
    QdrantCollectionConfig,
    RAGMetadataFilter,
    validate_strict_tenant_id,
)
from app.knowledge.ingestion import KnowledgeIngestionService
from app.knowledge.persistence import (
    InMemoryKnowledgePersistenceRepository,
    ReadOnlyKnowledgeService,
    build_knowledge_persistence_records,
)
from app.threat_intelligence.correlation import ReadOnlyThreatCorrelationService
from app.threat_intelligence.persistence import PersistenceValidationError


class _UnusedQdrantStore:
    async def ensure_collection(self, *_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("Qdrant store must not be called on failed tenant preflight")


class _StubEmbedder(EmbeddingAdapterProtocol):
    provider_id = "stub"
    model_name = "stub-384"
    vector_size = 384
    max_batch_size = 8

    async def embed_texts(self, texts: Sequence[str]) -> EmbeddingResponse:
        return EmbeddingResponse(
            provider_id=self.provider_id,
            model_name=self.model_name,
            dimension=self.vector_size,
            vectors=[[0.1] * self.vector_size for _ in texts],
        )


def _sample_detection(*, tenant_meta: Optional[str] = None) -> DetectionResult:
    rule_meta: dict[str, Any] = {
        "title": "Suspicious PowerShell Downloader sk-secret123456",
        "logsource": {"product": "windows", "category": "process_creation"},
    }
    if tenant_meta is not None:
        rule_meta["tenant_id"] = tenant_meta
    return DetectionResult(
        detection_id="11111111-1111-4111-8111-111111111991",
        created_at="2026-12-08T01:00:00Z",
        source_event_id="22222222-2222-4222-8222-222222222991",
        source_event_ref=SourceEventRef(
            event_id="22222222-2222-4222-8222-222222222991",
            timestamp="2026-12-08T00:59:55Z",
            host="ws-01.corp.local",
            event_type="process.creation",
        ),
        detector_type=DetectorTypeEnum.RULE_SIGMA,
        detector_id="6d4a8e21-8f2c-4a11-9c21-100000000099",
        detector_version="1.0.0",
        rule_metadata=rule_meta,
        severity=4,
        confidence=0.95,
        matched_indicators=["evil-c2.example"],
        evidence=[EvidenceItem(field="domain", value="evil-c2.example", indicator="c2_domain")],
        mitre_tactics=["TA0002"],
        mitre_techniques=["T1059.001"],
        explanation="Detected encoded PowerShell contacting evil-c2.example",
    )


def _sample_alert(*, tenant_meta: Optional[str] = None) -> AlertResponse:
    det = _sample_detection(tenant_meta=tenant_meta)
    alert_meta: dict[str, Any] = {}
    if tenant_meta is not None:
        alert_meta["tenant_id"] = tenant_meta
    return AlertResponse(
        alert_id="33333333-3333-4333-8333-333333333991",
        detector_id=det.detector_id,
        detector_type=DetectorTypeEnum.RULE_SIGMA,
        detector_version="1.0.0",
        rule_name="Suspicious PowerShell Downloader sk-secret123456",
        title="Suspicious PowerShell Alert sk-secret123456",
        description="PowerShell execution contacted evil-c2.example.",
        rule_family="sigma:windows.powershell",
        rule_id=det.detector_id,
        status=AlertStatusEnum.OPEN,
        severity=4,
        confidence=0.95,
        host="ws-01.corp.local",
        dedup_hash="b" * 64,
        detection_count=1,
        first_seen="2026-12-08T01:00:05Z",
        last_seen="2026-12-08T01:00:05Z",
        matched_indicators=det.matched_indicators,
        evidence=det.evidence,
        mitre_tactics=det.mitre_tactics,
        mitre_techniques=det.mitre_techniques,
        explanation=det.explanation,
        metadata=alert_meta,
        created_at="2026-12-08T01:00:05Z",
        updated_at="2026-12-08T01:00:05Z",
    )


def test_central_int59_03_ingestion_and_persistence_reject_conflicting_and_blank_tenants() -> None:
    """Reject conflicting `extra_metadata['tenant_id']`, blank tenant, and chunk tenant mismatch."""
    doc_conflict = KnowledgeDocumentInput(
        metadata=KnowledgeDocumentMetadata(
            tenant_id="tenant_alpha",
            source_id="curated_pack",
            external_id="DOC-CONFLICT-01",
            title="Conflicting Extra Tenant Playbook",
            domain=KnowledgeDomainEnum.THREAT_PLAYBOOK,
            is_untrusted_data=False,
            is_expired=False,
            revoked=False,
        ),
        content="Step 1: Verify host telemetry for PowerShell execution.",
        extra_metadata={"tenant_id": "tenant_beta"},
    )
    chunks_ok = chunk_knowledge_document(doc_conflict, chunk_size=400, chunk_overlap=40)

    # 1. Ingestion must fail BEFORE touching Qdrant or embedder
    ing = KnowledgeIngestionService(
        store=_UnusedQdrantStore(),  # type: ignore[arg-type]
        embedding_adapter=_StubEmbedder(),
        collection_config=QdrantCollectionConfig(collection_name="autosoc_knowledge_test", vector_size=384),
        enabled=True,
    )
    res_conflict = asyncio.run(ing.ingest_document(doc_conflict))
    assert res_conflict.status == KnowledgeIngestStatusEnum.FAILED
    assert "Conflicting tenant_id" in (res_conflict.error_message or "")

    # 2. Persistence builder must fail closed on conflicting extra_metadata['tenant_id']
    with pytest.raises(PersistenceValidationError, match="Conflicting tenant_id"):
        build_knowledge_persistence_records(
            doc_conflict,
            chunks_ok,
            collection_name="autosoc_knowledge_test",
            embedding_provider="stub",
            embedding_model="stub-384",
            vector_size=384,
        )

    # 3. Blank/corrupted metadata.tenant_id constructed via model_construct also fails closed
    bad_meta = KnowledgeDocumentMetadata.model_construct(
        tenant_id="   ",
        source_id="curated_pack",
        external_id="DOC-BLANK-01",
        title="Blank Tenant Playbook",
        domain=KnowledgeDomainEnum.THREAT_PLAYBOOK,
        extra_metadata={},
        mitre_tactics=[],
        mitre_techniques=[],
        ioc_refs=[],
        tags=[],
        is_expired=False,
        revoked=False,
        is_untrusted_data=False,
        collected_at="2026-12-08T00:00:00Z",
        source_uri=None,
        source_version=None,
        source_name=None,
    )
    doc_blank = KnowledgeDocumentInput.model_construct(
        metadata=bad_meta,
        content="Blank tenant test document body.",
    )
    res_blank = asyncio.run(ing.ingest_document(doc_blank))
    assert res_blank.status == KnowledgeIngestStatusEnum.FAILED

    # 4. Chunk tenant mismatch must raise PersistenceValidationError
    doc_valid = KnowledgeDocumentInput(
        metadata=KnowledgeDocumentMetadata(
            tenant_id="tenant_alpha",
            source_id="curated_pack",
            external_id="DOC-CHUNK-MISMATCH",
            title="Valid Parent Document",
            domain=KnowledgeDomainEnum.THREAT_PLAYBOOK,
            is_untrusted_data=False,
            is_expired=False,
            revoked=False,
        ),
        content="Step 1: Verify host telemetry for PowerShell execution.",
    )
    chunks_mismatch = chunk_knowledge_document(doc_valid, chunk_size=400, chunk_overlap=40)
    chunks_mismatch[0].metadata.tenant_id = "tenant_beta"
    with pytest.raises(PersistenceValidationError, match="Chunk tenant_id"):
        build_knowledge_persistence_records(
            doc_valid,
            chunks_mismatch,
            collection_name="autosoc_knowledge_test",
            embedding_provider="stub",
            embedding_model="stub-384",
            vector_size=384,
        )


def test_central_int59_06_underscore_tenant_and_source_ids_accepted_uniformly() -> None:
    """Confirm `_SAFE_ID_RE` accepts underscores cleanly across contracts, router, and service."""
    assert validate_strict_tenant_id("tenant_alpha", allow_none=False) == "tenant_alpha"
    assert validate_strict_tenant_id("Tenant_Alpha", allow_none=False) == "tenant_alpha"
    filt = RAGMetadataFilter(tenant_id="tenant_alpha", source_id="source_alpha_pack")
    assert filt.tenant_id == "tenant_alpha"
    assert filt.source_id == "source_alpha_pack"

    for invalid in ("bad tenant", "x\x00y", "x", ""):
        with pytest.raises(ValueError):
            validate_strict_tenant_id(invalid, allow_none=False)

    doc = KnowledgeDocumentInput(
        metadata=KnowledgeDocumentMetadata(
            tenant_id="tenant_alpha",
            source_id="source_alpha_pack",
            external_id="PB-UNDERSCORE-01",
            title="Underscore Tenant Playbook",
            domain=KnowledgeDomainEnum.THREAT_PLAYBOOK,
            is_untrusted_data=False,
            is_expired=False,
            revoked=False,
        ),
        content="Investigate PowerShell network connection.",
    )
    chunks = chunk_knowledge_document(doc, chunk_size=400, chunk_overlap=40)
    doc_rec, chunk_recs = build_knowledge_persistence_records(
        doc,
        chunks,
        collection_name="autosoc_knowledge_test",
        embedding_provider="stub",
        embedding_model="stub-384",
        vector_size=384,
    )
    repo = InMemoryKnowledgePersistenceRepository()
    asyncio.run(repo.upsert_document_and_chunks(doc_rec, chunk_recs))

    svc = ReadOnlyKnowledgeService(
        qdrant_store=SimpleNamespace(),
        retrieval_service=None,
        repository=repo,
        rag_enabled=True,
        tenant_id="tenant_alpha",
    )
    class _TenantPrincipal(AuthenticatedPrincipal):
        def __init__(self, *, user_id: str, username: str, role: AuthRoleEnum, tenant_id: str) -> None:
            super().__init__(user_id=user_id, username=username, role=role)
            self.tenant_id = tenant_id

    app = FastAPI()
    principal = _TenantPrincipal(
        user_id=str(uuid.uuid4()),
        username="analyst_alpha",
        role=AuthRoleEnum.ANALYST,
        tenant_id="tenant_alpha",
    )
    app.dependency_overrides[get_current_principal] = lambda: principal
    app.include_router(
        build_unmounted_knowledge_router(service_provider=lambda: svc),
        prefix=KNOWLEDGE_READ_ONLY_ROUTER_PREFIX,
    )
    client = TestClient(app)
    resp = client.get("/api/v1/knowledge/documents?tenant_id=tenant_alpha&source_id=source_alpha_pack")
    assert resp.status_code == 200
    body = resp.json()
    assert body["total"] == 1
    assert body["items"][0]["tenant_id"] == "tenant_alpha"
    assert body["items"][0]["source_id"] == "source_alpha_pack"

    # Cross-tenant query conflicts with principal tenant_alpha -> 422
    conflict_resp = client.get("/api/v1/knowledge/documents?tenant_id=tenant_beta")
    assert conflict_resp.status_code == 422


def test_central_int59_01_unified_rag_and_knowledge_correlation_contracts() -> None:
    """Verify unified subject validation, secret scrubbing, and tenant conflict checks across async paths."""

    class _CapturingRagService:
        tenant_id = "tenant_alpha"

        def __init__(self) -> None:
            self.captured_queries: List[str] = []

        async def retrieve_chunks(self, req: Any, *, tenant_id: Optional[str] = None) -> Any:
            self.captured_queries.append(req.query)
            assert req.filters.tenant_id == "tenant_alpha"
            return SimpleNamespace(status=SimpleNamespace(value="empty"), results=[], error_message=None)

    # Alias Enum compatibility for status comparison inside _correlate_subject_with_knowledge
    from app.knowledge.contracts import RAGRetrievalResult, RAGRetrievalStatusEnum

    class _TypedRagService(_CapturingRagService):
        async def retrieve_chunks(self, req: Any, *, tenant_id: Optional[str] = None) -> RAGRetrievalResult:
            self.captured_queries.append(req.query)
            assert req.filters.tenant_id == "tenant_alpha"
            return RAGRetrievalResult(
                status=RAGRetrievalStatusEnum.EMPTY,
                query_length=len(req.query),
                top_k_requested=req.top_k,
                result_count=0,
                results=[],
            )

    rag_svc = _TypedRagService()
    correlator = ReadOnlyThreatCorrelationService(tenant_id="tenant_alpha")
    det = _sample_detection()
    alert = _sample_alert()

    r_rag_det = asyncio.run(correlator.correlate_detection_with_rag(det, rag_service=rag_svc))
    r_rag_alert = asyncio.run(correlator.correlate_alert_with_rag(alert, rag_service=rag_svc))
    r_know_det = asyncio.run(
        correlator.correlate_detection_with_knowledge(det, knowledge_service=rag_svc)  # type: ignore[arg-type]
    )

    assert r_rag_det.tenant_id == "tenant_alpha"
    assert r_rag_alert.tenant_id == "tenant_alpha"
    assert r_know_det.tenant_id == "tenant_alpha"
    assert len(rag_svc.captured_queries) == 3
    # Both async paths scrub secret patterns cleanly via _build_sanitized_rag_query_for_subject
    for q in rag_svc.captured_queries:
        assert "sk-secret123456" not in q

    # Cross-tenant subject metadata fails closed on BOTH correlate_detection_with_rag & correlate_alert_with_rag
    det_beta = _sample_detection(tenant_meta="tenant_beta")
    alert_beta = _sample_alert(tenant_meta="tenant_beta")
    with pytest.raises(ValueError, match="Cross-tenant correlation rejected"):
        asyncio.run(correlator.correlate_detection_with_rag(det_beta, rag_service=rag_svc))
    with pytest.raises(ValueError, match="Cross-tenant correlation rejected"):
        asyncio.run(correlator.correlate_alert_with_rag(alert_beta, rag_service=rag_svc))
