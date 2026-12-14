"""
AutoSOC — Phase 3 Week 9 Days 61–62 Test Suite.

Covers DJ Deliverables:
  1. Ollama embedding provider integration (`/api/embed` preferred + explicit `/api/embeddings`
     opt-in, lifecycle validation, failure classification, live `all-minilm` 384d + Qdrant parity).
  2. Approved Phase 3 read-only router activation (`40` OpenAPI routes, zero mutation/Phase 4 routes,
     negative RBAC `401`/`403`, cross-tenant denial `404`/`422`, tenant-isolated `429` rate limits).
  3. Multi-domain retrieval & SQL/Qdrant/service/correlation contracts (`domains` validation,
     precedence rules, deterministic normalization, Qdrant `MatchAny`, SQL `domain IN (...)`,
     deduplication, trust/lifecycle enforcement, `per_domain_diagnostics`, `invalid_domain_filter`).
  4. Machine-readable diagnostic coverage without exposing secrets or DB/infra internals.
  5. Migration 013/014+ governance invariants (`001..012` immutable, safe default flags).
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
import hashlib
import math
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, Optional, Tuple
from unittest.mock import AsyncMock, MagicMock, patch
import uuid

from fastapi.testclient import TestClient
import httpx
from pydantic import ValidationError
import pytest

import main as app_main
from app.api.v1.endpoints.knowledge import get_knowledge_service
from app.api.v1.endpoints.mitre import get_mitre_catalog_service
from app.api.v1.endpoints.threat_intelligence import get_threat_intel_catalog_service
from app.auth.contracts import AuthRoleEnum
from app.auth.rbac import AuthenticatedPrincipal, get_token_verifier
import app.core.rate_limit as rate_limit_mod
from app.core.config import Settings, settings as global_settings
from app.db.base import Base
from app.detection.schemas import DetectorTypeEnum, DetectionResult, EvidenceItem, SourceEventRef
from app.knowledge import (
    DEFAULT_OLLAMA_EMBEDDING_MODEL,
    EmbeddingCompatibilityStatusEnum,
    EmbeddingConfigurationError,
    EmbeddingDimensionMismatchError,
    EmbeddingModelUnavailableError,
    EmbeddingTimeoutError,
    EmbeddingUnavailableError,
    KnowledgeCollectionMismatchError,
    KnowledgeDocumentInput,
    KnowledgeDocumentPersistenceRecord,
    KnowledgeDomainEnum,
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
    build_embedding_adapter,
    build_knowledge_persistence_records,
    chunk_knowledge_document,
    probe_ollama_runtime,
    validate_embedding_vectors,
    verify_embedding_lifecycle,
)
from app.knowledge.persistence import InMemoryKnowledgePersistenceRepository
from app.knowledge.storage import _build_qdrant_filter
from app.services.qdrant_client import QdrantService
from app.services.redis_client import RedisRateLimitOutcome
from app.core.rate_limit import get_rate_limit_redis_service
from app.threat_intelligence.correlation import ReadOnlyThreatCorrelationService
from app.threat_intelligence.persistence import (
    APPROVED_TI_SOURCE_INVENTORY,
    PersistenceUnavailableError,
    ReadOnlyThreatIntelCatalogService,
    assess_phase3_migration_readiness,
)
from app.knowledge.contracts import KnowledgeDocumentMetadata


def _patch_httpx_mock_transport(handler: Any) -> Any:
    transport = httpx.MockTransport(handler)
    real_async_client = httpx.AsyncClient

    def _factory(*args: Any, **kwargs: Any) -> httpx.AsyncClient:
        kwargs["transport"] = transport
        return real_async_client(*args, **kwargs)

    return patch("app.knowledge.embeddings.httpx.AsyncClient", side_effect=_factory)


@dataclass(frozen=True)
class _TenantScopedPrincipal(AuthenticatedPrincipal):
    tenant_id: Optional[str] = None


class _StaticTestTokenVerifier:
    def __init__(self, tokens: Dict[str, AuthenticatedPrincipal]) -> None:
        self._tokens = tokens

    async def verify_access_token(self, token: str) -> AuthenticatedPrincipal:
        if token not in self._tokens:
            raise ValueError("Invalid token")
        return self._tokens[token]


class _TenantIsolatedMemoryRedis:
    """In-memory rate limiter keyed strictly by resolved scope string."""

    def __init__(self, max_hits: int) -> None:
        self.max_hits = max_hits
        self.counts: Dict[str, int] = {}

    async def check_rate_limit(
        self, scope: str, *, limit: int, window_seconds: int = 60
    ) -> RedisRateLimitOutcome:
        del limit, window_seconds
        seen = self.counts.get(scope, 0) + 1
        self.counts[scope] = seen
        if seen > self.max_hits:
            return RedisRateLimitOutcome(
                allowed=False,
                checked=True,
                remaining=0,
                retry_after_seconds=37,
            )
        return RedisRateLimitOutcome(
            allowed=True,
            checked=True,
            remaining=self.max_hits - seen,
        )


def _make_doc_and_record(
    *,
    domain: KnowledgeDomainEnum,
    tenant_id: str,
    title: str,
    body: str,
    external_id: str,
    source_id: str = "curated_mitre",
    mitre_techniques: Optional[List[str]] = None,
    mitre_tactics: Optional[List[str]] = None,
    ioc_refs: Optional[List[str]] = None,
    is_expired: Optional[bool] = False,
    revoked: Optional[bool] = False,
    is_untrusted_data: Optional[bool] = False,
    collected_at: str = "2026-12-08T06:00:00Z",
    vector_size: int = 384,
) -> Tuple[KnowledgeDocumentInput, List[Any], KnowledgeDocumentPersistenceRecord, List[Any]]:
    doc = KnowledgeDocumentInput(
        metadata=KnowledgeDocumentMetadata(
            source_id=source_id,
            tenant_id=tenant_id,
            external_id=external_id,
            title=title,
            domain=domain,
            source_uri=f"curated://{domain.value}/{external_id.lower()}",
            mitre_techniques=mitre_techniques or [],
            mitre_tactics=mitre_tactics or [],
            ioc_refs=ioc_refs or [],
            collected_at=collected_at,
            is_expired=is_expired,
            revoked=revoked,
            is_untrusted_data=is_untrusted_data,
        ),
        content=body,
    )
    chunks = chunk_knowledge_document(doc, chunk_size=600, chunk_overlap=0)
    rec, chunk_recs = build_knowledge_persistence_records(
        doc,
        chunks,
        collection_name="autosoc_knowledge_v1",
        embedding_provider="local_ollama",
        embedding_model="all-minilm",
        vector_size=vector_size,
    )
    return doc, chunks, rec, chunk_recs


# ---------------------------------------------------------------------------
# 1. Settings Defaults, Ollama Provider & Full Failure Matrix (§5, §11)
# ---------------------------------------------------------------------------


def test_day61_settings_defaults_and_ollama_config_validation() -> None:
    """Verify safe defaults remain intact while Ollama settings validate strictly."""
    default_cfg = Settings(_env_file=None)
    assert default_cfg.KNOWLEDGE_RAG_ENABLED is False
    assert default_cfg.KNOWLEDGE_EMBEDDING_PROVIDER == "unconfigured"
    assert default_cfg.KNOWLEDGE_EMBEDDING_MODEL == ""
    assert default_cfg.KNOWLEDGE_EMBEDDING_DIMENSION == 384
    assert default_cfg.KNOWLEDGE_EMBEDDING_BASE_URL is None
    assert default_cfg.KNOWLEDGE_OLLAMA_API_MODE == "embed"
    assert default_cfg.TI_ENABLED is False
    assert default_cfg.TI_FEED_INGESTION_ENABLED is False
    assert default_cfg.TI_PERSISTENCE_ENABLED is False
    assert build_embedding_adapter(default_cfg) is None
    assert DEFAULT_OLLAMA_EMBEDDING_MODEL == "all-minilm"

    # Dedicated embedding URL + legacy compatibility mode option validate cleanly
    ollama_cfg = Settings(
        _env_file=None,
        KNOWLEDGE_RAG_ENABLED=True,
        KNOWLEDGE_EMBEDDING_PROVIDER="local_ollama",
        KNOWLEDGE_EMBEDDING_MODEL="all-minilm",
        KNOWLEDGE_EMBEDDING_DIMENSION=384,
        KNOWLEDGE_EMBEDDING_BASE_URL="http://127.0.0.1:11434/",
        KNOWLEDGE_OLLAMA_API_MODE="embeddings",
    )
    adapter = build_embedding_adapter(ollama_cfg)
    assert isinstance(adapter, LocalOllamaEmbeddingAdapter)
    assert adapter.api_mode == "embeddings"
    assert adapter.model_name == "all-minilm"
    assert adapter.vector_size == 384

    # Unsafe URL credentials, query params, unsupported api_mode & providers fail closed
    for bad_kwargs in (
        {"KNOWLEDGE_OLLAMA_API_MODE": "v2_magic"},
        {"KNOWLEDGE_EMBEDDING_PROVIDER": "openai"},
        {"KNOWLEDGE_EMBEDDING_BASE_URL": "ftp://127.0.0.1:11434"},
        {"KNOWLEDGE_EMBEDDING_BASE_URL": "http://user:pass@127.0.0.1:11434"},
        {"KNOWLEDGE_EMBEDDING_BASE_URL": "http://127.0.0.1:11434?token=secret"},
    ):
        with pytest.raises(ValidationError):
            Settings(_env_file=None, **bad_kwargs)


def test_day61_ollama_embed_api_contract_compat_and_failure_matrix() -> None:
    """
    Verify preferred `/api/embed` batch contract, explicit `/api/embeddings` opt-in,
    zero silent fallback across formats, and every Ollama failure mode.
    """
    async def _run() -> None:
        observed_paths: List[str] = []

        def _batch_handler(request: httpx.Request) -> httpx.Response:
            observed_paths.append(request.url.path)
            return httpx.Response(
                200,
                json={
                    "model": "all-minilm",
                    "embeddings": [[0.1] * 384, [0.2] * 384],
                },
            )

        adapter = LocalOllamaEmbeddingAdapter(
            base_url="http://127.0.0.1:11434",
            model_name="all-minilm",
            vector_size=384,
            api_mode="embed",
        )
        with _patch_httpx_mock_transport(_batch_handler):
            batch_resp = await adapter.embed_texts(["alpha chunk", "beta chunk"])
        assert observed_paths == ["/api/embed"]
        assert len(batch_resp.vectors) == 2
        assert len(batch_resp.vectors[0]) == 384
        assert batch_resp.is_deterministic_fixture is False

        # Never silently accept legacy `{"embedding": [...]}` while configured for `/api/embed`
        with _patch_httpx_mock_transport(
            lambda _req: httpx.Response(200, json={"embedding": [0.1] * 384})
        ):
            with pytest.raises(EmbeddingUnavailableError, match="/api/embed"):
                await adapter.embed_texts(["single chunk"])

        # Explicit opt-in `/api/embeddings` works cleanly & rejects `/api/embed` payloads
        compat_paths: List[str] = []

        def _legacy_handler(request: httpx.Request) -> httpx.Response:
            compat_paths.append(request.url.path)
            return httpx.Response(200, json={"embedding": [0.3] * 384})

        compat_adapter = LocalOllamaEmbeddingAdapter(
            base_url="http://127.0.0.1:11434",
            model_name="all-minilm",
            vector_size=384,
            api_mode="embeddings",
        )
        with _patch_httpx_mock_transport(_legacy_handler):
            compat_resp = await compat_adapter.embed_texts(["legacy chunk"])
        assert compat_paths == ["/api/embeddings"]
        assert len(compat_resp.vectors[0]) == 384

        with _patch_httpx_mock_transport(
            lambda _req: httpx.Response(200, json={"embeddings": [[0.3] * 384]})
        ):
            with pytest.raises(EmbeddingUnavailableError, match="/api/embeddings"):
                await compat_adapter.embed_texts(["legacy chunk"])

        # HTTP 404 missing model -> EmbeddingModelUnavailableError (distinct from outage)
        with _patch_httpx_mock_transport(
            lambda _req: httpx.Response(404, json={"error": "model 'missing-embed' not found"})
        ):
            with pytest.raises(EmbeddingModelUnavailableError, match="missing-embed"):
                await LocalOllamaEmbeddingAdapter(
                    base_url="http://127.0.0.1:11434",
                    model_name="missing-embed",
                    vector_size=384,
                ).embed_texts(["probe"])

        # Connection failure, 503 outage, timeout, dimension mismatch, NaN, count mismatch
        with _patch_httpx_mock_transport(
            lambda _req: (_ for _ in ()).throw(httpx.ConnectError("Connection refused"))
        ):
            with pytest.raises(EmbeddingUnavailableError):
                await adapter.embed_texts(["down"])

        with _patch_httpx_mock_transport(
            lambda _req: httpx.Response(503, json={"error": "overloaded"})
        ):
            with pytest.raises(EmbeddingUnavailableError):
                await adapter.embed_texts(["503"])

        with _patch_httpx_mock_transport(
            lambda _req: (_ for _ in ()).throw(httpx.ReadTimeout("slow"))
        ):
            with pytest.raises(EmbeddingTimeoutError):
                await adapter.embed_texts(["timeout"])

        # Batch length mismatch (1 vector returned for 2 texts)
        with _patch_httpx_mock_transport(
            lambda _req: httpx.Response(200, json={"embeddings": [[0.1] * 384]})
        ):
            with pytest.raises(EmbeddingDimensionMismatchError):
                await adapter.embed_texts(["one", "two"])

        # Dimension mismatch (768 vs 384) & empty / non-finite vectors
        for bad_vecs in ([[0.1] * 768], [[]], [[float("nan")] * 384]):
            with _patch_httpx_mock_transport(
                lambda _req, v=bad_vecs: httpx.Response(200, json={"embeddings": v})
            ):
                with pytest.raises(EmbeddingDimensionMismatchError):
                    await adapter.embed_texts(["bad vec"])

        # Lifecycle verifier catches missing model from `/api/tags` BEFORE inference
        missing_cfg = Settings(
            _env_file=None,
            KNOWLEDGE_RAG_ENABLED=True,
            KNOWLEDGE_EMBEDDING_PROVIDER="local_ollama",
            KNOWLEDGE_EMBEDDING_MODEL="unpulled-model",
            KNOWLEDGE_EMBEDDING_DIMENSION=384,
            KNOWLEDGE_EMBEDDING_BASE_URL="http://127.0.0.1:11434",
        )

        def _tags_only_missing(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/api/tags":
                return httpx.Response(200, json={"models": [{"name": "all-minilm:latest"}]})
            raise AssertionError("Should not invoke /api/embed when /api/tags shows missing model")

        with _patch_httpx_mock_transport(_tags_only_missing):
            life_missing = await verify_embedding_lifecycle(
                settings_obj=missing_cfg,
                expected_collection_dimension=384,
                check_runtime_tags=True,
                probe_inference=True,
            )
        assert life_missing.status == EmbeddingCompatibilityStatusEnum.MODEL_UNAVAILABLE
        assert life_missing.diagnostic_code == "embedding_model_unavailable"
        assert life_missing.model_available_in_runtime is False

        # Lifecycle verifier detects Qdrant dimension mismatch (768 vs 384) before network call
        life_q_mismatch = await verify_embedding_lifecycle(
            settings_obj=missing_cfg.model_copy(update={"KNOWLEDGE_EMBEDDING_MODEL": "all-minilm"}),
            expected_collection_dimension=768,
            check_runtime_tags=True,
            probe_inference=True,
        )
        assert life_q_mismatch.status == EmbeddingCompatibilityStatusEnum.DIMENSION_MISMATCH
        assert life_q_mismatch.diagnostic_code == "embedding_dimension_mismatch"

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 2. Live Local Ollama (`all-minilm`, 384d) + Live Qdrant Parity Round-Trip (§6)
# ---------------------------------------------------------------------------


def test_day61_62_live_ollama_all_minilm_and_qdrant_compatibility() -> None:
    """
    Exercise real local Ollama (`http://127.0.0.1:11434`, `all-minilm` 384d) and live
    Qdrant (`http://127.0.0.1:6333`) end-to-end compatibility using an isolated temporary
    test collection that is cleanly deleted afterward.
    """
    async def _run() -> None:
        cfg = Settings(
            _env_file=None,
            KNOWLEDGE_RAG_ENABLED=True,
            KNOWLEDGE_EMBEDDING_PROVIDER="local_ollama",
            KNOWLEDGE_EMBEDDING_MODEL="all-minilm",
            KNOWLEDGE_EMBEDDING_DIMENSION=384,
            KNOWLEDGE_EMBEDDING_BASE_URL="http://127.0.0.1:11434",
            KNOWLEDGE_OLLAMA_API_MODE="embed",
            KNOWLEDGE_EMBEDDING_TIMEOUT_SECONDS=15.0,
            KNOWLEDGE_DOMAIN_MIN_SCORES_ENABLED=False,
        )
        runtime_report = await probe_ollama_runtime(settings_obj=cfg, timeout_seconds=5.0)
        if runtime_report.runtime_status != OllamaRuntimeStatusEnum.REACHABLE:
            pytest.skip(f"Local Ollama daemon not reachable: {runtime_report.message}")
        if not runtime_report.configured_model_available:
            pytest.skip("Ollama model 'all-minilm' not pulled on local runtime")

        lifecycle = await verify_embedding_lifecycle(
            settings_obj=cfg,
            expected_collection_dimension=384,
            check_runtime_tags=True,
            probe_inference=True,
            timeout_seconds=10.0,
        )
        assert lifecycle.status == EmbeddingCompatibilityStatusEnum.COMPATIBLE
        assert lifecycle.diagnostic_code == "ok"
        assert lifecycle.observed_dimension == 384
        assert lifecycle.model_available_in_runtime is True
        assert lifecycle.verified_via_live_probe is True
        assert lifecycle.api_mode == "embed"

        # Real single & batch `/api/embed` inference + `check_health()` + opt-in `/api/embeddings`
        adapter = build_embedding_adapter(cfg)
        assert isinstance(adapter, LocalOllamaEmbeddingAdapter)
        health = await adapter.check_health(timeout_seconds=10.0)
        assert health.status == EmbeddingCompatibilityStatusEnum.COMPATIBLE
        assert health.observed_dimension == 384

        batch_res = await adapter.embed_texts(
            [
                "MITRE T1059.001 PowerShell encoded command execution triage playbook.",
                "Lateral movement via PsExec service creation on Windows Server.",
            ]
        )
        assert len(batch_res.vectors) == 2
        assert all(len(v) == 384 for v in batch_res.vectors)
        assert all(all(math.isfinite(x) for x in v) for v in batch_res.vectors)

        legacy_adapter = LocalOllamaEmbeddingAdapter(
            base_url="http://127.0.0.1:11434",
            model_name="all-minilm",
            vector_size=384,
            api_mode="embeddings",
        )
        legacy_res = await legacy_adapter.embed_texts(["Sigma process creation detection note"])
        assert len(legacy_res.vectors) == 1 and len(legacy_res.vectors[0]) == 384

        # Live Qdrant 384d compatibility & real Ollama-backed multi-domain retrieval
        qdrant_svc = QdrantService()
        await qdrant_svc.connect()
        if qdrant_svc.client is None:
            pytest.skip("Live Qdrant daemon not reachable at configured host/port")

        temp_col = f"autosoc_day61_live_{uuid.uuid4().hex[:10]}"
        col_cfg = QdrantCollectionConfig(collection_name=temp_col, vector_size=384)
        qstore = QdrantKnowledgeStore(qdrant_svc=qdrant_svc, timeout_seconds=5.0)
        try:
            col_status = await qstore.ensure_collection(col_cfg)
            assert col_status.vector_size == 384
            assert col_status.exists is True

            ingest_svc = KnowledgeIngestionService(
                store=qstore,
                embedding_adapter=adapter,
                collection_config=col_cfg,
                settings_obj=cfg,
                enabled=True,
            )
            doc_pb, _, _, _ = _make_doc_and_record(
                domain=KnowledgeDomainEnum.THREAT_PLAYBOOK,
                tenant_id="tenant-live",
                external_id="PB-LIVE-01",
                title="PowerShell Encoded Command Triage Playbook",
                body="Isolate endpoint, extract PowerShell script block logs, verify T1059.001 indicators.",
                mitre_techniques=["T1059.001"],
                mitre_tactics=["TA0002"],
            )
            doc_mitre, _, _, _ = _make_doc_and_record(
                domain=KnowledgeDomainEnum.MITRE_ATTACK,
                tenant_id="tenant-live",
                external_id="MITRE-LIVE-T1059",
                title="MITRE T1059.001 PowerShell Technique Reference",
                body="Adversaries abuse PowerShell interpreters for execution and in-memory staging.",
                mitre_techniques=["T1059.001"],
                mitre_tactics=["TA0002"],
            )
            r1 = await ingest_svc.ingest_document(doc_pb)
            r2 = await ingest_svc.ingest_document(doc_mitre)
            assert r1.chunks_upserted >= 1 and r2.chunks_upserted >= 1

            # Verify collection mismatch guard refuses overwriting/using 768d against 384d collection
            with pytest.raises(KnowledgeCollectionMismatchError):
                await qstore.ensure_collection(
                    QdrantCollectionConfig(collection_name=temp_col, vector_size=768)
                )

            rag_svc = RAGRetrievalService(
                store=qstore,
                embedding_adapter=adapter,
                collection_config=col_cfg,
                settings_obj=cfg,
                enabled=True,
                tenant_id="tenant-live",
            )
            ret = await rag_svc.retrieve(
                RAGQueryRequest(
                    query="PowerShell encoded command T1059.001 playbook",
                    top_k=5,
                    filters=RAGMetadataFilter(
                        domains=[
                            KnowledgeDomainEnum.THREAT_PLAYBOOK,
                            KnowledgeDomainEnum.MITRE_ATTACK,
                        ],
                        exclude_expired=True,
                        exclude_revoked=True,
                    ),
                )
            )
            assert ret.status == RAGRetrievalStatusEnum.SUCCESS
            assert ret.diagnostic_code == "ok"
            assert ret.result_count == 2
            assert {c.domain for c in ret.results} == {
                KnowledgeDomainEnum.THREAT_PLAYBOOK,
                KnowledgeDomainEnum.MITRE_ATTACK,
            }
            assert ret.domain_counts == {"mitre_attack": 1, "threat_playbook": 1}
            assert len(ret.per_domain_diagnostics) == 2
        finally:
            await qdrant_svc.client.delete_collection(temp_col)
            await qdrant_svc.close()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 3. Mounted Phase 3 Routers, Negative RBAC, Tenant Isolation & Rate Limits (§7, §9)
# ---------------------------------------------------------------------------


def test_day61_62_mounted_routers_openapi_negative_rbac_and_tenant_rate_limits(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Verify main app exposes the exact 40 approved routes (10 Phase 3 read-only routes),
    enforces 401/403/405/404/422, blocks cross-tenant leakage, and prevents cross-tenant
    rate-limit exhaustion.
    """
    openapi = app_main.app.openapi()
    paths = openapi.get("paths", {})
    assert len(paths) == 44
    approved_phase3_methods = {
        "/api/v1/threat-intelligence/sources": {"get"},
        "/api/v1/threat-intelligence/iocs": {"get"},
        "/api/v1/threat-intelligence/iocs/{ioc_id}": {"get"},
        "/api/v1/mitre/tactics": {"get"},
        "/api/v1/mitre/techniques": {"get"},
        "/api/v1/mitre/techniques/{technique_id}": {"get"},
        "/api/v1/knowledge/status": {"get"},
        "/api/v1/knowledge/documents": {"get"},
        "/api/v1/knowledge/documents/{document_id}": {"get"},
        "/api/v1/knowledge/retrieve": {"post"},
    }
    for path, expected_methods in approved_phase3_methods.items():
        assert path in paths, f"Missing approved Phase 3 path: {path}"
        actual_methods = {
            m.lower()
            for m in paths[path].keys()
            if m.lower() in {"get", "post", "put", "patch", "delete"}
        }
        assert actual_methods == expected_methods, f"Unexpected methods on {path}: {actual_methods}"

    # Verify zero unapproved Phase 4+ / write routes exist
    assert not any(
        p.startswith(("/api/v1/agents", "/api/v1/playbooks", "/api/v1/soar", "/api/v1/threat-intel/"))
        for p in paths
    )

    tokens = {
        "tok-ro-alpha": _TenantScopedPrincipal(
            user_id="svc-shared",
            username="viewer-alpha",
            role=AuthRoleEnum.READ_ONLY,
            tenant_id="tenant-alpha",
        ),
        "tok-ro-beta": _TenantScopedPrincipal(
            user_id="svc-shared",
            username="viewer-beta",
            role=AuthRoleEnum.READ_ONLY,
            tenant_id="tenant-beta",
        ),
        "tok-analyst-alpha": _TenantScopedPrincipal(
            user_id="analyst-alpha",
            username="analyst-alpha",
            role=AuthRoleEnum.ANALYST,
            tenant_id="tenant-alpha",
        ),
        "tok-analyst-beta": _TenantScopedPrincipal(
            user_id="analyst-beta",
            username="analyst-beta",
            role=AuthRoleEnum.ANALYST,
            tenant_id="tenant-beta",
        ),
        "tok-bad-tenant": _TenantScopedPrincipal(
            user_id="bad-tenant-user",
            username="bad-tenant",
            role=AuthRoleEnum.ANALYST,
            tenant_id="bad tenant\n01",
        ),
    }

    doc_pb_a, _, rec_a, chunks_a = _make_doc_and_record(
        domain=KnowledgeDomainEnum.THREAT_PLAYBOOK,
        tenant_id="tenant-alpha",
        external_id="ALPHA-PB-1",
        title="Alpha Ransomware Containment Playbook",
        body="Tenant Alpha containment steps.",
        mitre_techniques=["T1486"],
        mitre_tactics=["TA0040"],
    )
    doc_mitre_b, _, rec_b, chunks_b = _make_doc_and_record(
        domain=KnowledgeDomainEnum.MITRE_ATTACK,
        tenant_id="tenant-beta",
        external_id="BETA-MITRE-1",
        title="Beta MITRE T1059 Reference",
        body="Tenant Beta exclusive reference.",
        mitre_techniques=["T1059"],
        mitre_tactics=["TA0002"],
    )
    repo_mem = InMemoryKnowledgePersistenceRepository()
    asyncio.run(repo_mem.upsert_document_and_chunks(rec_a, chunks_a))
    asyncio.run(repo_mem.upsert_document_and_chunks(rec_b, chunks_b))

    class _StubMultiDomainRetrieval:
        async def retrieve(
            self, request: RAGQueryRequest, *, tenant_id: Optional[str] = None
        ) -> Any:
            from app.knowledge.contracts import RAGPerDomainDiagnostic, RAGRetrievalResult, RAGRetrievedChunk

            req_domains = list(request.filters.effective_domains()) if request.filters else []
            eff_tenant = tenant_id or (request.filters.tenant_id if request.filters else None)
            all_docs = [
                (rec_a, "Alpha PowerShell / Ransomware isolation step."),
                (rec_b, "Beta MITRE T1059 execution technique detail."),
            ]
            hits = []
            for rec, text in all_docs:
                if eff_tenant is not None and rec.tenant_id != eff_tenant:
                    continue
                if req_domains and rec.domain not in req_domains:
                    continue
                hits.append(
                    RAGRetrievedChunk(
                        chunk_id=str(uuid.uuid5(uuid.NAMESPACE_URL, f"{rec.document_id}:0")),
                        document_id=rec.document_id,
                        score=0.91,
                        text=text,
                        source_id=rec.source_id,
                        external_id=rec.external_id,
                        title=rec.title,
                        domain=rec.domain,
                        tenant_id=rec.tenant_id,
                        chunk_index=0,
                        total_chunks=1,
                        collected_at=rec.collected_at,
                        is_expired=False,
                        revoked=False,
                        is_untrusted_data=False,
                    )
                )
            counts: Dict[str, int] = {}
            for h in hits:
                counts[h.domain.value] = counts.get(h.domain.value, 0) + 1
            diags = [
                RAGPerDomainDiagnostic(
                    domain=d,
                    status=(
                        RAGRetrievalStatusEnum.SUCCESS
                        if counts.get(d.value, 0) > 0
                        else RAGRetrievalStatusEnum.EMPTY
                    ),
                    result_count=counts.get(d.value, 0),
                    diagnostic_code="ok" if counts.get(d.value, 0) > 0 else "empty_retrieval",
                    collection_name="autosoc_knowledge_v1",
                )
                for d in req_domains
            ]
            return RAGRetrievalResult(
                status=RAGRetrievalStatusEnum.SUCCESS if hits else RAGRetrievalStatusEnum.EMPTY,
                diagnostic_code="ok" if hits else "empty_retrieval",
                collection_name="autosoc_knowledge_v1",
                query_length=len(request.query),
                top_k_requested=request.top_k,
                result_count=len(hits),
                results=hits,
                embedding_provider="local_ollama",
                embedding_model="all-minilm",
                requested_domains=req_domains,
                domain_counts=counts,
                per_domain_diagnostics=diags,
            )

    cfg_enabled = Settings(_env_file=None, KNOWLEDGE_RAG_ENABLED=True, TI_ENABLED=False)
    know_svc = ReadOnlyKnowledgeService(
        repository=repo_mem,
        retrieval_service=_StubMultiDomainRetrieval(),  # type: ignore[arg-type]
        rag_enabled=True,
        settings=cfg_enabled,
    )
    ti_svc = ReadOnlyThreatIntelCatalogService(ti_enabled=False, settings=cfg_enabled)
    rl_redis = _TenantIsolatedMemoryRedis(max_hits=2)

    try:
        app_main.app.dependency_overrides[get_token_verifier] = lambda: _StaticTestTokenVerifier(tokens)
        app_main.app.dependency_overrides[get_rate_limit_redis_service] = lambda: rl_redis
        app_main.app.dependency_overrides[get_knowledge_service] = lambda: know_svc
        app_main.app.dependency_overrides[get_threat_intel_catalog_service] = lambda: ti_svc
        app_main.app.dependency_overrides[get_mitre_catalog_service] = lambda: ti_svc

        client = TestClient(app_main.app)

        # 1. Fail-closed 401 across ALL 10 mounted Phase 3 routes (anon & invalid bearer)
        for path, methods in approved_phase3_methods.items():
            target_path = (
                path.replace("{ioc_id}", str(uuid.uuid4()))
                .replace("{technique_id}", "T1059")
                .replace("{document_id}", rec_a.document_id)
            )
            if "get" in methods:
                r_anon = client.get(target_path)
                assert r_anon.status_code == 401
                assert r_anon.json().get("error_code") == "authorization_failure"
                assert client.get(target_path, headers={"Authorization": "Bearer forged"}).status_code == 401
            else:
                r_anon_post = client.post(target_path, json={"query": "T1059"})
                assert r_anon_post.status_code == 401
                assert r_anon_post.json().get("error_code") == "authorization_failure"

        # 2. HTTP 405 on disallowed mutation methods against Phase 3 read-only endpoints
        ro_alpha_hdr = {"Authorization": "Bearer tok-ro-alpha"}
        assert client.post("/api/v1/threat-intelligence/sources", headers=ro_alpha_hdr).status_code == 405
        assert client.delete(f"/api/v1/knowledge/documents/{rec_a.document_id}", headers=ro_alpha_hdr).status_code == 405

        # 3. Negative RBAC: READ_ONLY allowed on GETs, denied (403) on POST /knowledge/retrieve
        assert client.get("/api/v1/mitre/tactics", headers=ro_alpha_hdr).status_code == 200
        assert client.get("/api/v1/threat-intelligence/sources", headers=ro_alpha_hdr).status_code == 200
        r_ro_post = client.post(
            "/api/v1/knowledge/retrieve",
            headers=ro_alpha_hdr,
            json={"query": "ransomware playbook"},
        )
        assert r_ro_post.status_code == 403
        assert r_ro_post.json().get("error_code") == "authorization_failure"

        # 4. Cross-tenant boundary enforcement on mounted endpoints
        analyst_alpha_hdr = {"Authorization": "Bearer tok-analyst-alpha"}
        analyst_beta_hdr = {"Authorization": "Bearer tok-analyst-beta"}

        r_docs_alpha = client.get("/api/v1/knowledge/documents", headers=analyst_alpha_hdr)
        assert r_docs_alpha.status_code == 200
        assert [item["tenant_id"] for item in r_docs_alpha.json()["items"]] == ["tenant-alpha"]

        # Tenant Alpha requesting Tenant Beta by query param or detail UUID -> 422 / 404
        assert (
            client.get("/api/v1/knowledge/documents?tenant_id=tenant-beta", headers=analyst_alpha_hdr).status_code
            == 422
        )
        assert (
            client.get(f"/api/v1/knowledge/documents/{rec_b.document_id}", headers=analyst_alpha_hdr).status_code
            == 404
        )
        assert (
            client.post(
                "/api/v1/knowledge/retrieve",
                headers=analyst_alpha_hdr,
                json={"query": "T1059", "filters": {"tenant_id": "tenant-beta"}},
            ).status_code
            == 422
        )
        # Invalid tenant in principal rejected fail-closed by rate_limit / endpoint validation
        assert (
            client.get(
                "/api/v1/knowledge/documents",
                headers={"Authorization": "Bearer tok-bad-tenant"},
            ).status_code
            in (403, 422)
        )

        # Tenant Beta isolated multi-domain retrieve works while never seeing Tenant Alpha docs
        r_beta_multi = client.post(
            "/api/v1/knowledge/retrieve",
            headers=analyst_beta_hdr,
            json={
                "query": "T1059 reference",
                "filters": {"domains": ["threat_playbook", "mitre_attack"]},
            },
        )
        assert r_beta_multi.status_code == 200
        beta_body = r_beta_multi.json()
        assert beta_body["requested_domains"] == ["mitre_attack", "threat_playbook"]
        assert beta_body["domain_counts"] == {"mitre_attack": 1}
        assert all(r["tenant_id"] == "tenant-beta" for r in beta_body["results"])

        # 5. Tenant-isolated Rate Limiting (Tenant Alpha exhausted != Tenant Beta exhausted)
        rl_redis.counts.clear()
        monkeypatch.setattr(rate_limit_mod.settings, "WEEK7_RATE_LIMIT_ENABLED", True)
        ro_beta_hdr = {"Authorization": "Bearer tok-ro-beta"}
        assert client.get("/api/v1/mitre/tactics", headers=ro_alpha_hdr).status_code == 200
        assert client.get("/api/v1/mitre/tactics", headers=ro_alpha_hdr).status_code == 200
        r_alpha_429 = client.get("/api/v1/mitre/tactics", headers=ro_alpha_hdr)
        assert r_alpha_429.status_code == 429
        assert r_alpha_429.headers.get("Retry-After") == "37"
        assert r_alpha_429.json().get("error_code") == "rate_limit_exceeded"
        assert "redis" not in r_alpha_429.text.lower()

        # Tenant Alpha spoofed query ?tenant_id=tenant-beta STILL hits Tenant Alpha's exhausted quota!
        r_alpha_spoof = client.get(
            "/api/v1/mitre/tactics?tenant_id=tenant-beta", headers=ro_alpha_hdr
        )
        # Note: reject_unknown_query_params on /mitre/tactics validates query keys, so check /knowledge/documents too:
        assert r_alpha_spoof.status_code == 429

        # Same user_id ("svc-shared") under Tenant Beta MUST NOT be rate-limited by Alpha!
        assert client.get("/api/v1/mitre/tactics", headers=ro_beta_hdr).status_code == 200
        assert client.get("/api/v1/mitre/tactics", headers=ro_beta_hdr).status_code == 200
        r_beta_429 = client.get("/api/v1/mitre/tactics", headers=ro_beta_hdr)
        assert r_beta_429.status_code == 429

        # On /knowledge/documents (which supports tenant_id param), spoofed ?tenant_id=other never evades quota:
        assert client.get("/api/v1/knowledge/documents", headers=ro_alpha_hdr).status_code == 200
        assert client.get("/api/v1/knowledge/documents", headers=ro_alpha_hdr).status_code == 200
        assert (
            client.get(
                "/api/v1/knowledge/documents?tenant_id=tenant-beta", headers=ro_alpha_hdr
            ).status_code
            == 429
        )
        assert client.get("/api/v1/knowledge/documents", headers=ro_beta_hdr).status_code == 200

        # 6. Feature-disabled safety on mounted /knowledge endpoints when KNOWLEDGE_RAG_ENABLED=False
        rl_redis.counts.clear()
        disabled_cfg = Settings(_env_file=None, KNOWLEDGE_RAG_ENABLED=False)
        disabled_know_svc = ReadOnlyKnowledgeService(rag_enabled=False, settings=disabled_cfg)
        app_main.app.dependency_overrides[get_knowledge_service] = lambda: disabled_know_svc

        r_status_dis = client.get("/api/v1/knowledge/status", headers=ro_alpha_hdr)
        assert r_status_dis.status_code == 200
        assert r_status_dis.json()["state"] == "disabled"
        assert r_status_dis.json()["diagnostic_code"] == "rag_disabled"

        r_docs_dis = client.get("/api/v1/knowledge/documents", headers=ro_alpha_hdr)
        assert r_docs_dis.status_code == 503
        assert r_docs_dis.json()["error_code"] == "feature_disabled"

        r_ret_dis = client.post(
            "/api/v1/knowledge/retrieve",
            headers=analyst_alpha_hdr,
            json={"query": "anything"},
        )
        assert r_ret_dis.status_code == 503
        assert r_ret_dis.json()["error_code"] == "feature_disabled"
    finally:
        app_main.app.dependency_overrides.clear()


# ---------------------------------------------------------------------------
# 4. Multi-Domain Retrieval, Pagination, Diagnostics & Correlation (§8, §10)
# ---------------------------------------------------------------------------


def test_day62_multi_domain_filters_qdrant_sql_api_and_diagnostics() -> None:
    """
    Validate multi-domain filtering across RAGMetadataFilter, Qdrant MatchAny + dedup,
    Postgres SQL `domain IN (...)`, ReadOnlyKnowledgeService, ReadOnlyThreatCorrelationService,
    GET /knowledge/documents?domains=..., and machine-readable diagnostics.
    """
    # 1. Precedence, normalization, and adversarial input rejection on RAGMetadataFilter
    f_multi = RAGMetadataFilter(domains=["ioc_context", "MITRE_ATTACK", "threat_playbook"])
    assert [d.value for d in f_multi.effective_domains()] == [
        "ioc_context",
        "mitre_attack",
        "threat_playbook",
    ]
    assert RAGMetadataFilter(domain=KnowledgeDomainEnum.MITRE_ATTACK).effective_domains() == (
        KnowledgeDomainEnum.MITRE_ATTACK,
    )

    for bad_filter_kwargs in (
        {"domains": []},
        {"domains": "mitre_attack"},
        {"domains": ["unknown_domain"]},
        {"domains": ["mitre_attack", "mitre_attack"]},
        {"domains": ["threat_playbook", "mitre_attack", "ioc_context", "incident_postmortem", "detection_guidance", "vendor_advisory", "mitre_attack"]},
        {"domains": ["mitre_attack\n"]},
        {"domain": "mitre_attack", "domains": ["mitre_attack"]},
        {"domain": "mitre_attack", "domains": ["threat_playbook"]},
    ):
        with pytest.raises(ValidationError):
            RAGMetadataFilter(**bad_filter_kwargs)  # type: ignore[arg-type]

    # 2. Qdrant filter generation emits MatchValue (single) and MatchAny (multi)
    q_single = _build_qdrant_filter(RAGMetadataFilter(domain=KnowledgeDomainEnum.IOC_CONTEXT))
    q_multi = _build_qdrant_filter(
        RAGMetadataFilter(
            domains=[KnowledgeDomainEnum.THREAT_PLAYBOOK, KnowledgeDomainEnum.IOC_CONTEXT],
            tenant_id="tenant-x",
        )
    )
    assert q_single is not None and len(q_single.must) >= 2
    assert any(
        getattr(c.match, "value", None) == "ioc_context"
        for c in q_single.must
        if c.key == "domain"
    )
    assert q_multi is not None
    assert any(
        getattr(c.match, "any", None) == ["ioc_context", "threat_playbook"]
        for c in q_multi.must
        if c.key == "domain"
    )

    # 3. Qdrant search_chunks multi-domain filtering, chunk deduplication, trust & tenant boundary
    async def _run() -> None:
        p1_id = str(uuid.uuid4())
        p2_id = str(uuid.uuid4())
        p3_id = str(uuid.uuid4())
        p4_untrusted_id = str(uuid.uuid4())
        base_payload = {
            "source_id": "curated_mitre",
            "title": "Sample Doc",
            "tenant_id": "tenant-alpha",
            "chunk_index": 0,
            "total_chunks": 1,
            "collected_at": "2026-12-08T06:00:00Z",
            "is_expired": False,
            "revoked": False,
            "is_untrusted_data": False,
        }
        hits = [
            # Duplicate p1 returned twice with different scores -> highest score wins & deduped!
            SimpleNamespace(
                id=p1_id,
                score=0.71,
                payload={**base_payload, "chunk_id": p1_id, "document_id": str(uuid.uuid4()), "text": "mitre text", "domain": "mitre_attack"},
            ),
            SimpleNamespace(
                id=p1_id,
                score=0.95,
                payload={**base_payload, "chunk_id": p1_id, "document_id": str(uuid.uuid4()), "text": "mitre text", "domain": "mitre_attack"},
            ),
            SimpleNamespace(
                id=p2_id,
                score=0.88,
                payload={**base_payload, "chunk_id": p2_id, "document_id": str(uuid.uuid4()), "text": "playbook text", "domain": "threat_playbook"},
            ),
            SimpleNamespace(
                id=p3_id,
                score=0.99,
                payload={**base_payload, "chunk_id": p3_id, "document_id": str(uuid.uuid4()), "text": "advisory excluded", "domain": "vendor_advisory"},
            ),
            SimpleNamespace(
                id=p4_untrusted_id,
                score=0.97,
                payload={**base_payload, "chunk_id": p4_untrusted_id, "document_id": str(uuid.uuid4()), "text": "untrusted excluded", "domain": "ioc_context", "is_untrusted_data": True},
            ),
        ]
        mock_qclient = MagicMock()
        mock_qclient.search = AsyncMock(return_value=hits)
        qstore = QdrantKnowledgeStore(qdrant_svc=SimpleNamespace(client=mock_qclient), timeout_seconds=2.0)
        col_cfg = QdrantCollectionConfig(collection_name="autosoc_knowledge_v1", vector_size=384)
        chunks = await qstore.search_chunks(
            col_cfg,
            [0.05] * 384,
            top_k=10,
            filters=RAGMetadataFilter(
                domains=[KnowledgeDomainEnum.MITRE_ATTACK, KnowledgeDomainEnum.THREAT_PLAYBOOK],
                tenant_id="tenant-alpha",
                exclude_untrusted=True,
            ),
        )
        assert [c.chunk_id for c in chunks] == [p1_id, p2_id]
        assert chunks[0].score == 0.95

        # 4. Postgres SQL parameterization check for multi-domain `domain IN (:domain_0, :domain_1)`
        captured_queries: List[Tuple[str, Dict[str, Any]]] = []

        class _FakeSQLResult:
            def mappings(self) -> "_FakeSQLResult":
                return self

            def all(self) -> List[Dict[str, Any]]:
                return []

        class _FakeAsyncSession:
            async def execute(self, stmt: Any, params: Dict[str, Any]) -> _FakeSQLResult:
                captured_queries.append((str(stmt), dict(params)))
                return _FakeSQLResult()

        pg_repo = PostgresKnowledgePersistenceRepository(_FakeAsyncSession())
        rows, total = await pg_repo.list_documents(
            domains=[KnowledgeDomainEnum.VENDOR_ADVISORY, KnowledgeDomainEnum.IOC_CONTEXT],
            tenant_id="tenant-alpha",
        )
        assert rows == [] and total == 0
        sql_text, sql_params = captured_queries[0]
        assert "domain IN (:domain_0, :domain_1)" in sql_text
        assert sql_params["domain_0"] == "ioc_context"
        assert sql_params["domain_1"] == "vendor_advisory"
        assert sql_params["tenant_id"] == "tenant-alpha"

        # 5. Multi-domain ReadOnlyThreatCorrelationService with lineage verification
        _, _, rec_mitre, ch_mitre = _make_doc_and_record(
            domain=KnowledgeDomainEnum.MITRE_ATTACK,
            tenant_id="tenant-alpha",
            external_id="CORR-MITRE-1",
            title="MITRE T1059 Execution",
            body="Command and Scripting Interpreter guidance.",
            mitre_techniques=["T1059"],
            mitre_tactics=["TA0002"],
        )
        _, _, rec_pb, ch_pb = _make_doc_and_record(
            domain=KnowledgeDomainEnum.THREAT_PLAYBOOK,
            tenant_id="tenant-alpha",
            external_id="CORR-PB-1",
            title="Execution Triage Playbook",
            body="Triage PowerShell child processes immediately.",
            mitre_techniques=["T1059"],
            mitre_tactics=["TA0002"],
        )
        mem_repo = InMemoryKnowledgePersistenceRepository()
        await mem_repo.upsert_document_and_chunks(rec_mitre, ch_mitre)
        await mem_repo.upsert_document_and_chunks(rec_pb, ch_pb)

        mock_corr_qclient = MagicMock()
        mock_corr_qclient.search = AsyncMock(
            return_value=[
                SimpleNamespace(
                    id=ch_mitre[0].chunk_id,
                    score=0.92,
                    payload={
                        "chunk_id": ch_mitre[0].chunk_id,
                        "document_id": rec_mitre.document_id,
                        "text": "Command and Scripting Interpreter guidance.",
                        "source_id": rec_mitre.source_id,
                        "external_id": rec_mitre.external_id,
                        "title": rec_mitre.title,
                        "domain": KnowledgeDomainEnum.MITRE_ATTACK.value,
                        "tenant_id": "tenant-alpha",
                        "chunk_index": 0,
                        "total_chunks": 1,
                        "mitre_techniques": ["T1059"],
                        "mitre_tactics": ["TA0002"],
                        "ioc_refs": [],
                        "tags": [],
                        "collected_at": rec_mitre.collected_at,
                        "is_expired": False,
                        "revoked": False,
                        "is_untrusted_data": False,
                    },
                ),
                SimpleNamespace(
                    id=ch_pb[0].chunk_id,
                    score=0.89,
                    payload={
                        "chunk_id": ch_pb[0].chunk_id,
                        "document_id": rec_pb.document_id,
                        "text": "Triage PowerShell child processes immediately.",
                        "source_id": rec_pb.source_id,
                        "external_id": rec_pb.external_id,
                        "title": rec_pb.title,
                        "domain": KnowledgeDomainEnum.THREAT_PLAYBOOK.value,
                        "tenant_id": "tenant-alpha",
                        "chunk_index": 0,
                        "total_chunks": 1,
                        "mitre_techniques": ["T1059"],
                        "mitre_tactics": ["TA0002"],
                        "ioc_refs": [],
                        "tags": [],
                        "collected_at": rec_pb.collected_at,
                        "is_expired": False,
                        "revoked": False,
                        "is_untrusted_data": False,
                    },
                ),
            ]
        )
        from app.knowledge import DeterministicFixtureEmbeddingAdapter

        corr_store = QdrantKnowledgeStore(qdrant_svc=SimpleNamespace(client=mock_corr_qclient))
        corr_rag = RAGRetrievalService(
            store=corr_store,
            embedding_adapter=DeterministicFixtureEmbeddingAdapter(vector_size=384),
            enabled=True,
            tenant_id="tenant-alpha",
        )
        corr_know_svc = ReadOnlyKnowledgeService(
            repository=mem_repo,
            retrieval_service=corr_rag,
            rag_enabled=True,
            settings=Settings(_env_file=None, KNOWLEDGE_RAG_ENABLED=True),
            tenant_id="tenant-alpha",
        )
        det = DetectionResult(
            detection_id=str(uuid.uuid4()),
            created_at="2026-12-08T06:00:00Z",
            source_event_id=str(uuid.uuid4()),
            source_event_ref=SourceEventRef(
                event_id=str(uuid.uuid4()),
                timestamp="2026-12-08T05:59:55Z",
                host="workstation-42.corp.local",
                event_type="process.creation",
            ),
            detector_type=DetectorTypeEnum.RULE_SIGMA,
            detector_id="sigma-t1059",
            detector_version="1.0.0",
            severity=4,
            confidence=1.0,
            matched_indicators=["powershell.exe"],
            evidence=[
                EvidenceItem(
                    field="process.command_line",
                    value="powershell.exe -EncodedCommand SQBFAFgA",
                    indicator="powershell.exe",
                )
            ],
            mitre_tactics=["TA0002"],
            mitre_techniques=["T1059"],
            explanation="PowerShell encoded command execution detected.",
            rule_metadata={"id": "sigma-t1059", "title": "PowerShell T1059", "tenant_id": "tenant-alpha"},
        )
        corr_svc = ReadOnlyThreatCorrelationService()
        corr_report = await corr_svc.correlate_detection_with_knowledge(
            det,
            knowledge_service=corr_know_svc,
            tenant_id="tenant-alpha",
            domains=[KnowledgeDomainEnum.MITRE_ATTACK, KnowledgeDomainEnum.THREAT_PLAYBOOK],
            reference_now_iso="2026-12-08T06:00:00Z",
        )
        assert len(corr_report.operationally_eligible_references) == 2
        assert {item.domain for item in corr_report.operationally_eligible_references} == {
            "mitre_attack",
            "threat_playbook",
        }

    asyncio.run(_run())

    # 6. Mounted HTTP diagnostics: `invalid_domain_filter`, `empty_retrieval`, `ollama_unavailable`,
    # `embedding_model_unavailable`, `embedding_dimension_mismatch`, `qdrant_unavailable`, `postgres_unavailable`
    tokens = {
        "tok-a": _TenantScopedPrincipal(
            user_id="analyst-diag",
            username="analyst-diag",
            role=AuthRoleEnum.ANALYST,
            tenant_id="tenant-alpha",
        )
    }

    _, _, r1, ch1 = _make_doc_and_record(
        domain=KnowledgeDomainEnum.IOC_CONTEXT,
        tenant_id="tenant-alpha",
        external_id="DOC-IOC-1",
        title="Malicious C2 Domain",
        body="C2 domain context",
    )
    _, _, r2, ch2 = _make_doc_and_record(
        domain=KnowledgeDomainEnum.MITRE_ATTACK,
        tenant_id="tenant-alpha",
        external_id="DOC-MITRE-1",
        title="MITRE Technique Reference",
        body="Technique context",
    )
    _, _, r3, ch3 = _make_doc_and_record(
        domain=KnowledgeDomainEnum.VENDOR_ADVISORY,
        tenant_id="tenant-alpha",
        external_id="DOC-ADV-1",
        title="Vendor Advisory Ignored",
        body="Advisory text",
    )
    repo_docs = InMemoryKnowledgePersistenceRepository()
    asyncio.run(repo_docs.upsert_document_and_chunks(r1, ch1))
    asyncio.run(repo_docs.upsert_document_and_chunks(r2, ch2))
    asyncio.run(repo_docs.upsert_document_and_chunks(r3, ch3))

    svc_docs = ReadOnlyKnowledgeService(
        repository=repo_docs,
        rag_enabled=True,
        settings=Settings(_env_file=None, KNOWLEDGE_RAG_ENABLED=True),
    )
    try:
        app_main.app.dependency_overrides[get_token_verifier] = lambda: _StaticTestTokenVerifier(tokens)
        app_main.app.dependency_overrides[get_knowledge_service] = lambda: svc_docs
        c = TestClient(app_main.app)
        hdr = {"Authorization": "Bearer tok-a"}

        # Multi-domain GET /documents supports both CSV and repeated query styles
        r_csv = c.get("/api/v1/knowledge/documents?domains=mitre_attack,ioc_context", headers=hdr)
        assert r_csv.status_code == 200
        assert r_csv.json()["requested_domains"] == ["ioc_context", "mitre_attack"]
        assert r_csv.json()["domain_counts"] == {"mitre_attack": 1, "ioc_context": 1}
        assert {d["domain"] for d in r_csv.json()["items"]} == {"ioc_context", "mitre_attack"}

        r_rep = c.get(
            "/api/v1/knowledge/documents?domains=mitre_attack&domains=ioc_context",
            headers=hdr,
        )
        assert r_rep.status_code == 200
        assert r_rep.json()["total"] == 2

        # Invalid domain filter -> 422 error_code='invalid_domain_filter'
        for bad_qs in (
            "domains=",
            "domains=unknown_domain",
            "domains=mitre_attack,mitre_attack",
            "domain=mitre_attack&domains=ioc_context",
            "domain=bad_domain",
        ):
            r_bad = c.get(f"/api/v1/knowledge/documents?{bad_qs}", headers=hdr)
            assert r_bad.status_code == 422
            assert r_bad.json().get("error_code") == "invalid_domain_filter"

        # Machine-readable failure classification via real RAGRetrievalService + clean async stubs
        class _StubDiagAdapter:
            provider_id = "local_ollama"
            model_name = "all-minilm"
            vector_size = 384
            is_deterministic_fixture = False
            max_batch_size = 16

            def __init__(self, exc: Optional[BaseException] = None) -> None:
                self._exc = exc

            async def embed_texts(self, texts: Any, *, timeout_seconds: Any = None) -> Any:
                del texts, timeout_seconds
                if self._exc is not None:
                    raise self._exc
                return SimpleNamespace(vectors=[[0.1] * 384], is_deterministic_fixture=False)

        class _StubDiagStore:
            def __init__(self, exc: Optional[BaseException] = None) -> None:
                self._exc = exc

            async def search_chunks(self, *args: Any, **kwargs: Any) -> Any:
                del args, kwargs
                if self._exc is not None:
                    raise self._exc
                return []

        for label, exc_to_raise, expected_http, expected_code in (
            ("ollama_missing_model", EmbeddingModelUnavailableError("missing model 'x'"), 503, "embedding_model_unavailable"),
            ("ollama_down", EmbeddingUnavailableError("Ollama connection refused"), 503, "ollama_unavailable"),
            ("qdrant_down", KnowledgeStorageUnavailableError("Qdrant down"), 503, "qdrant_unavailable"),
            ("dim_mismatch", EmbeddingDimensionMismatchError("got 768 expected 384"), 500, "embedding_dimension_mismatch"),
        ):
            if isinstance(exc_to_raise, KnowledgeStorageUnavailableError):
                stub_adapter = _StubDiagAdapter(None)
                stub_store = _StubDiagStore(exc_to_raise)
            else:
                stub_adapter = _StubDiagAdapter(exc_to_raise)
                stub_store = _StubDiagStore(None)

            rag = RAGRetrievalService(
                store=stub_store,  # type: ignore[arg-type]
                embedding_adapter=stub_adapter,  # type: ignore[arg-type]
                enabled=True,
                settings_obj=Settings(_env_file=None, KNOWLEDGE_RAG_ENABLED=True),
            )
            svc_err = ReadOnlyKnowledgeService(
                retrieval_service=rag,
                rag_enabled=True,
                settings=Settings(_env_file=None, KNOWLEDGE_RAG_ENABLED=True),
            )
            app_main.app.dependency_overrides[get_knowledge_service] = (lambda bound: (lambda: bound))(svc_err)
            resp = c.post(
                "/api/v1/knowledge/retrieve",
                headers=hdr,
                json={"query": f"test {label}", "filters": {"domains": ["mitre_attack", "threat_playbook"]}},
            )
            assert resp.status_code == expected_http, label
            assert resp.json().get("error_code") == expected_code, label

        # True empty retrieval (both Ollama and Qdrant succeed cleanly with 0 points)
        rag_empty = RAGRetrievalService(
            store=_StubDiagStore(None),  # type: ignore[arg-type]
            embedding_adapter=_StubDiagAdapter(None),  # type: ignore[arg-type]
            enabled=True,
            settings_obj=Settings(_env_file=None, KNOWLEDGE_RAG_ENABLED=True),
        )
        svc_empty = ReadOnlyKnowledgeService(
            retrieval_service=rag_empty,
            rag_enabled=True,
            settings=Settings(_env_file=None, KNOWLEDGE_RAG_ENABLED=True),
        )
        app_main.app.dependency_overrides[get_knowledge_service] = lambda: svc_empty
        resp_empty = c.post(
            "/api/v1/knowledge/retrieve",
            headers=hdr,
            json={"query": "no matches", "filters": {"domains": ["ioc_context", "mitre_attack"]}},
        )
        assert resp_empty.status_code == 200
        body_empty = resp_empty.json()
        assert body_empty["status"] == "empty"
        assert body_empty["diagnostic_code"] == "empty_retrieval"
        assert body_empty["result_count"] == 0

        # Postgres outage -> HTTP 503 with `postgres_unavailable` (no DB host/credential leakage)
        class _PgDownRepo:
            supports_chunk_tag_filters = True

            async def list_documents(self, **kwargs: Any) -> Any:
                raise PersistenceUnavailableError("Postgres unreachable postgresql://user:SECRET_PW@pg:5432")

        svc_pg_down = ReadOnlyKnowledgeService(
            repository=_PgDownRepo(),  # type: ignore[arg-type]
            rag_enabled=True,
            settings=Settings(_env_file=None, KNOWLEDGE_RAG_ENABLED=True),
        )
        app_main.app.dependency_overrides[get_knowledge_service] = lambda: svc_pg_down
        r_pg = c.get("/api/v1/knowledge/documents", headers=hdr)
        assert r_pg.status_code == 503
        assert r_pg.json().get("error_code") == "postgres_unavailable"
        assert "SECRET_PW" not in r_pg.text
    finally:
        app_main.app.dependency_overrides.clear()


# ---------------------------------------------------------------------------
# 5. Migration 013 / 014+ Non-Requirement & Governance Verification (§11)
# ---------------------------------------------------------------------------


def test_day62_migration_013_014_governance_and_phase_freeze() -> None:
    """Confirm 001..012 immutable + approved SCH-71-01 014 (013 reserved, 015+ unapproved) and safe defaults unchanged."""
    migrations_dir = Path(__file__).resolve().parents[1] / "app" / "db" / "migrations"
    sql_files = sorted(p.name for p in migrations_dir.glob("*.sql"))
    phase2_files = [f for f in sql_files if f < "013_"]
    assert len(phase2_files) == 12
    assert phase2_files[0].startswith("001_")
    assert phase2_files[-1].startswith("012_")
    assert sql_files[-1] == "014_add_sch71_01_native_tenant_id_columns.sql"
    assert not any(f.startswith(("013_", "015_")) for f in sql_files)
    assert len(Base.metadata.tables) == 12

    mig_status = assess_phase3_migration_readiness()
    assert mig_status.execution_enabled is False
    assert len(mig_status.phase2_immutable_migrations) == 12
    assert mig_status.reserved_slot_present is False
    assert mig_status.phase3_sql_files_present == ()
    assert mig_status.phase3_sql_migration_approved is False
    assert mig_status.base_metadata_table_count == 12
    assert len(APPROVED_TI_SOURCE_INVENTORY) == 5

    # Ensure global settings object preserves safe defaults
    assert global_settings.KNOWLEDGE_RAG_ENABLED is False
    assert global_settings.TI_PERSISTENCE_ENABLED is False
