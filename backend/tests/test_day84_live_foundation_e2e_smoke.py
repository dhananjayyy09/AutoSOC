"""
AutoSOC — Phase 4 Day 84 Live Foundation End-to-End Verification & Closeout Smoke Tests

Evidence classifications:
  - [LIVE]: Executes against local Ollama daemon (all-minilm:latest, nomic-embed-text:latest, llama3.2:1b)
            and isolated temporary local Qdrant collection with unconditional cleanup in finally.
  - [STATIC]: Verifies Settings(_env_file=None) safe defaults, OpenAPI path count (44),
              unmounted provisional routes, and SQL migration file inventory (001-012 + 014 only).
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any, List, Optional
from uuid import uuid4

from fastapi.testclient import TestClient
import httpx
from pydantic import BaseModel, ConfigDict, Field
import pytest

from main import app
from app.core.config import Settings
from app.knowledge.contracts import (
    KnowledgeDomainEnum,
    KnowledgeDocumentInput,
    KnowledgeDocumentMetadata,
    KnowledgeIngestStatusEnum,
    QdrantCollectionConfig,
    RAGRetrievalStatusEnum,
)
from app.knowledge.embeddings import (
    EmbeddingCompatibilityStatusEnum,
    LocalOllamaEmbeddingAdapter,
    verify_embedding_lifecycle,
)
from app.knowledge.ingestion import KnowledgeIngestionService
from app.knowledge.retrieval import RAGRetrievalService
from app.knowledge.storage import QdrantKnowledgeStore
from app.llm import (
    LLMErrorCategoryEnum,
    LLMGenerationRequest,
    LLMMessage,
    LLMProviderStatusEnum,
    LLMRagContextBoundary,
    LLMRagContextRequest,
    LLMRuntimeService,
    OllamaLLMProvider,
)
from app.services.qdrant_client import QdrantService


class _Day84SmokeOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: str = Field(min_length=1, max_length=32)
    evidence_ref: str = Field(min_length=1, max_length=256)
    confidence: float = Field(ge=0.0, le=1.0)


def _list_live_ollama_models() -> Optional[List[str]]:
    try:
        resp = httpx.get("http://127.0.0.1:11434/api/tags", timeout=3.0)
        if resp.status_code != 200:
            return None
        return [
            str(m.get("name") or "")
            for m in resp.json().get("models", [])
            if isinstance(m, dict) and m.get("name")
        ]
    except Exception:
        return None


def _qdrant_reachable() -> bool:
    try:
        resp = httpx.get("http://127.0.0.1:6333/collections", timeout=3.0)
        return resp.status_code == 200
    except Exception:
        return False


def test_day84_live_ollama_capabilities_dimensions_and_inference_separation() -> None:
    """[LIVE] Probe all 3 installed Ollama models, capability boundaries, and dimension parity."""
    models = _list_live_ollama_models()
    if models is None:
        pytest.skip("BLOCKED: Local Ollama daemon unavailable at http://127.0.0.1:11434")

    async def _run() -> None:
        # 1. Verify completion model (llama3.2:1b) metadata vs inference separation
        if any(m.startswith("llama3.2:1b") for m in models):
            chat_provider = OllamaLLMProvider(
                base_url="http://127.0.0.1:11434",
                model="llama3.2:1b",
                timeout_seconds=60.0,
            )
            meta, meta_err = await chat_provider.inspect_model_metadata()
            assert meta_err is None and meta is not None
            assert meta.supports_completion is True
            assert meta.is_embedding_only is False
            assert meta.context_length == 131072
            assert meta.embedding_length == 2048

            st_meta = await chat_provider.check_readiness(probe_metadata=True, probe_inference=False)
            assert st_meta.status == LLMProviderStatusEnum.READY
            assert st_meta.model_supports_completion is True
            assert st_meta.inference_verified is False

            st_inf = await chat_provider.check_readiness(
                probe_metadata=True, probe_inference=True, timeout_seconds=60.0
            )
            assert st_inf.status == LLMProviderStatusEnum.READY
            assert st_inf.inference_verified is True

        # 2. Verify embedding-only models fail closed for BOTH readiness and generation
        req = LLMGenerationRequest(
            messages=[LLMMessage(role="user", content="ping")],
            max_tokens=16,
            temperature=0.0,
        )
        for emb_model, expected_dim in (
            ("all-minilm:latest", 384),
            ("nomic-embed-text:latest", 768),
        ):
            if emb_model not in models:
                continue
            emb_llm = OllamaLLMProvider(
                base_url="http://127.0.0.1:11434",
                model=emb_model,
                timeout_seconds=30.0,
            )
            emb_meta, emb_err = await emb_llm.inspect_model_metadata()
            assert emb_err is None and emb_meta is not None
            assert emb_meta.is_embedding_only is True
            assert emb_meta.supports_completion is False
            assert emb_meta.embedding_length == expected_dim

            st_emb = await emb_llm.check_readiness(probe_metadata=True)
            assert st_emb.status == LLMProviderStatusEnum.ERROR
            assert st_emb.error is not None
            assert st_emb.error.category == LLMErrorCategoryEnum.UNSUPPORTED_CAPABILITY

            gen_emb = await emb_llm.generate(req)
            assert gen_emb.ok is False
            assert gen_emb.error is not None
            assert gen_emb.error.category == LLMErrorCategoryEnum.UNSUPPORTED_CAPABILITY

        # 3. Verify Phase 3 embedding lifecycle with live 384d match and live 768d vs 384d mismatch
        if "all-minilm:latest" in models:
            cfg_ok = Settings(
                _env_file=None,
                KNOWLEDGE_RAG_ENABLED=True,
                KNOWLEDGE_EMBEDDING_PROVIDER="local_ollama",
                KNOWLEDGE_EMBEDDING_BASE_URL="http://127.0.0.1:11434",
                KNOWLEDGE_EMBEDDING_MODEL="all-minilm:latest",
                KNOWLEDGE_EMBEDDING_DIM=384,
            )
            rep_ok = await verify_embedding_lifecycle(
                settings_obj=cfg_ok,
                expected_collection_dimension=384,
                probe_inference=True,
                timeout_seconds=30.0,
            )
            assert rep_ok.status == EmbeddingCompatibilityStatusEnum.COMPATIBLE
            assert rep_ok.observed_dimension == 384
            assert rep_ok.qdrant_expected_dimension == 384
            assert rep_ok.verified_via_live_probe is True

        if "nomic-embed-text:latest" in models:
            cfg_mismatch = Settings(
                _env_file=None,
                KNOWLEDGE_RAG_ENABLED=True,
                KNOWLEDGE_EMBEDDING_PROVIDER="local_ollama",
                KNOWLEDGE_EMBEDDING_BASE_URL="http://127.0.0.1:11434",
                KNOWLEDGE_EMBEDDING_MODEL="nomic-embed-text:latest",
                KNOWLEDGE_EMBEDDING_DIM=768,
            )
            rep_bad = await verify_embedding_lifecycle(
                settings_obj=cfg_mismatch,
                expected_collection_dimension=384,
                probe_inference=True,
                timeout_seconds=30.0,
            )
            assert rep_bad.status == EmbeddingCompatibilityStatusEnum.DIMENSION_MISMATCH
            assert rep_bad.observed_dimension == 768
            assert rep_bad.qdrant_expected_dimension == 384

    asyncio.run(_run())


def test_day84_live_foundation_qdrant_rag_metadata_and_cleanup() -> None:
    """[LIVE] Qdrant temp collection + Ollama 384d RAG boundary + llama3.2:1b structured smoke + cleanup."""
    models = _list_live_ollama_models()
    if models is None or "all-minilm:latest" not in models or "llama3.2:1b" not in models:
        pytest.skip("BLOCKED: Required live Ollama models unavailable")
    if not _qdrant_reachable():
        pytest.skip("BLOCKED: Live Qdrant unavailable at http://127.0.0.1:6333")

    col_name = f"day84_smoke_{uuid4().hex[:10]}"

    async def _run() -> None:
        col_cfg = QdrantCollectionConfig(collection_name=col_name, vector_size=384)
        q_svc = QdrantService()
        await q_svc.connect()
        try:
            store = QdrantKnowledgeStore(qdrant_svc=q_svc, timeout_seconds=15.0)
            emb = LocalOllamaEmbeddingAdapter(
                base_url="http://127.0.0.1:11434",
                model_name="all-minilm:latest",
                vector_size=384,
                api_mode="embed",
                timeout_seconds=30.0,
            )
            ing = KnowledgeIngestionService(
                store=store,
                embedding_adapter=emb,
                collection_config=col_cfg,
                enabled=True,
            )
            ingest_res = await ing.ingest_document(
                KnowledgeDocumentInput(
                    metadata=KnowledgeDocumentMetadata(
                        source_id="day84_playbooks",
                        external_id="T1110.001",
                        title="Day 84 SSH Triage Smoke Note",
                        domain=KnowledgeDomainEnum.DETECTION_GUIDANCE,
                        tenant_id="tenant-alpha",
                        mitre_techniques=["T1110.001"],
                        is_untrusted_data=False,
                    ),
                    content=(
                        "Curated SSH brute-force detection note for MITRE T1110.001. "
                        "Inspect sshd authentication logs before escalation."
                    ),
                )
            )
            assert ingest_res.status == KnowledgeIngestStatusEnum.INGESTED

            rag_svc = RAGRetrievalService(
                store=store,
                embedding_adapter=emb,
                collection_config=col_cfg,
                enabled=True,
                require_tenant_scope=True,
            )
            boundary = LLMRagContextBoundary(retrieval_service=rag_svc, require_tenant_scope=True)
            bundle = await boundary.retrieve_context(
                LLMRagContextRequest(
                    query="SSH brute force MITRE T1110.001 sshd logs",
                    domains=[KnowledgeDomainEnum.DETECTION_GUIDANCE],
                    min_score=0.0,
                    top_k=3,
                ),
                tenant_id="tenant-alpha",
            )
            assert bundle.status == RAGRetrievalStatusEnum.SUCCESS
            assert len(bundle.chunks) == 1
            chunk = bundle.chunks[0]
            assert chunk.tenant_id == "tenant-alpha"
            assert chunk.context_metadata is not None
            assert chunk.context_metadata.actual_chunk_chars > 0
            assert chunk.context_metadata.context_metadata_status in {"partial", "verified"}

            llm_svc = LLMRuntimeService.from_settings(
                Settings(
                    _env_file=None,
                    LLM_ENABLED=True,
                    LLM_PROVIDER="ollama",
                    LLM_MODEL="llama3.2:1b",
                    LLM_BASE_URL="http://127.0.0.1:11434",
                    LLM_TIMEOUT_SECONDS=60.0,
                    LLM_MAX_TOKENS=128,
                    LLM_TEMPERATURE=0.0,
                    LLM_OLLAMA_NUM_CTX=2048,
                )
            )
            smoke_res = await llm_svc.generate_structured(
                LLMGenerationRequest(
                    messages=[
                        LLMMessage(
                            role="system",
                            content=(
                                "Respond ONLY with one valid JSON object matching keys: "
                                "status ('ok'), evidence_ref (exact cited evidence string), confidence (0.5)."
                            ),
                        ),
                        LLMMessage(
                            role="user",
                            content=(
                                f"Cite evidence_ref '{chunk.evidence_ref_id}'.\n"
                                f"{bundle.build_untrusted_context_block()}"
                            ),
                        ),
                    ],
                    max_tokens=128,
                    temperature=0.0,
                ),
                _Day84SmokeOutput,
            )
            assert smoke_res.ok is True, f"Day 84 live smoke failed: {smoke_res.error}"
            assert smoke_res.syntactically_valid_json is True
            assert smoke_res.schema_valid is True
            assert smoke_res.validated_output is not None
            assert isinstance(smoke_res.validated_output, _Day84SmokeOutput)
        finally:
            try:
                if q_svc.client is not None:
                    await q_svc.client.delete_collection(collection_name=col_name)
            finally:
                await q_svc.close()

    asyncio.run(_run())

    # Confirm temporary collection removed cleanly
    collections_resp = httpx.get("http://127.0.0.1:6333/collections", timeout=3.0)
    assert collections_resp.status_code == 200
    col_names = [c.get("name") for c in collections_resp.json().get("result", {}).get("collections", [])]
    assert col_name not in col_names


def test_day84_safe_defaults_routes_and_migrations_unchanged() -> None:
    """[STATIC] Safe defaults, unmounted provisional routes, and SQL migrations remain untouched."""
    defaults = Settings(_env_file=None)
    assert defaults.LLM_ENABLED is False
    assert defaults.KNOWLEDGE_RAG_ENABLED is False
    assert defaults.TI_ENABLED is False
    assert defaults.TI_FEED_INGESTION_ENABLED is False
    assert defaults.TI_PERSISTENCE_ENABLED is False

    openapi_paths = set(app.openapi().get("paths", {}).keys())
    assert len(openapi_paths) == 44
    assert "/api/v1/llm/generate-structured" not in openapi_paths
    assert "/api/v1/llm/context" not in openapi_paths
    client = TestClient(app)
    assert client.post("/api/v1/llm/generate-structured", json={}).status_code == 404
    assert client.post("/api/v1/llm/context", json={}).status_code == 404

    mig_dir = Path(__file__).resolve().parents[1] / "app" / "db" / "migrations"
    sql_names = sorted(p.name for p in mig_dir.glob("*.sql"))
    assert sql_names == [
        "001_create_raw_event_envelopes.sql",
        "002_create_normalized_events.sql",
        "003_add_normalized_events_query_indexes.sql",
        "004_create_event_enrichments.sql",
        "005_create_detections.sql",
        "006_add_detection_lifecycle.sql",
        "007_harden_detection_lifecycle_constraints.sql",
        "008_harden_normalized_events_indexes_constraints.sql",
        "009_create_detection_results.sql",
        "010_create_alerts.sql",
        "011_create_incidents.sql",
        "012_add_week7_search_and_fts_indexes.sql",
        "014_add_sch71_01_native_tenant_id_columns.sql",
    ]
