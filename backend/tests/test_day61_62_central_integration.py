"""
AutoSOC — Central Integration Verification & Neural Evaluation Suite: Days 61–62
Phase 3: Threat Intelligence and Knowledge Layer (Week 9)

Independently verifies across real integrated backend components, host Ollama
(`all-minilm` 384d / `nomic-embed-text` 768d), live Qdrant, live Redis, and
mounted FastAPI `main:app` (40 OpenAPI routes):

  1. L-01 / L-02: Direct `EmbeddingRequest`, `DeterministicFixtureEmbeddingAdapter`,
     and `LocalOllamaEmbeddingAdapter` fail-closed secret sanitization against JSON,
     URL-encoded `%3D`, zero-width/Bidi/fullwidth Unicode obfuscation, PEM keys,
     and base64 credential blobs while preserving benign security evidence & CJK/Cyrillic.
  2. L-03 / L-28: CORSMiddleware exposes `Retry-After` alongside `X-Request-ID` &
     `X-Correlation-ID` on preflight and cross-origin HTTP 429 responses.
  3. L-04 / L-14 / L-16: Strict multi-domain `domains` contract across `RAGMetadataFilter`,
     `POST /api/v1/knowledge/retrieve`, `GET /api/v1/knowledge/documents`, and SQL/Qdrant.
  4. L-49: `GET /api/v1/knowledge/status` returns `verified_via_live_probe: false` and
     sanitized `embedding_compatibility` telemetry without probing Ollama unprompted.
  5. L-05 / L-17 / L-18 / L-24..L-27: Mounted HTTP adversarial tenant isolation (11 scenarios),
     RBAC asymmetry (`401`/`403`/`405`/`422`/`404`/`500`/`503`/`504`), live Redis `429`
     tenant-isolated rate limits, multi-page `GET /documents?domains=...` pagination, and
     scroll cursor security (`_validate_scroll_cursor`).
  6. L-12 / L-13: Curated multi-domain neural retrieval evaluation using live Ollama
     `all-minilm` (`384d`) + temporary live Qdrant collection (`Precision@1`, `Precision@3`,
     `Recall@3`), explicitly separated from `DETERMINISTIC_FIXTURE_EVALUATION`, plus 768d
     dimension-mismatch rejection (`nomic-embed-text` vs 384d).
"""

from __future__ import annotations

import asyncio
import base64
from dataclasses import dataclass
import http.server
import json
import math
from types import SimpleNamespace
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple
import threading
from unittest.mock import AsyncMock
import uuid

from fastapi.testclient import TestClient
from pydantic import ValidationError
import pytest

import main as app_main
from app.api.v1.endpoints.knowledge import get_knowledge_service
from app.api.v1.endpoints.mitre import get_mitre_catalog_service
from app.api.v1.endpoints.threat_intelligence import get_threat_intel_catalog_service
from app.auth.contracts import AuthRoleEnum
from app.auth.rbac import AuthenticatedPrincipal, get_token_verifier
from app.core.config import Settings
import app.core.rate_limit as rate_limit_mod
from app.core.rate_limit import get_rate_limit_redis_service
from app.core.threat_sanitization import sanitize_embedding_text
from app.knowledge import (
    DeterministicFixtureEmbeddingAdapter,
    EmbeddingCompatibilityStatusEnum,
    EmbeddingRequest,
    KnowledgeCollectionMismatchError,
    KnowledgeDocumentInput,
    KnowledgeDomainEnum,
    KnowledgeIngestionService,
    KnowledgeValidationError,
    LocalOllamaEmbeddingAdapter,
    OllamaRuntimeStatusEnum,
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
    verify_embedding_lifecycle,
)
from app.knowledge.contracts import KnowledgeDocumentMetadata
from app.knowledge.persistence import InMemoryKnowledgePersistenceRepository
from app.knowledge.storage import _validate_scroll_cursor
from app.mitre.knowledge import MitreAttackKnowledgeBase
from app.services.qdrant_client import QdrantService
from app.services.redis_client import RedisService
from app.threat_intelligence.persistence import (
    APPROVED_TI_SOURCE_INVENTORY,
    ReadOnlyThreatIntelCatalogService,
)


@dataclass(frozen=True)
class _TenantPrincipal(AuthenticatedPrincipal):
    tenant_id: Optional[str] = None


class _StaticTokenVerifier:
    def __init__(self, tokens: Dict[str, AuthenticatedPrincipal]) -> None:
        self._tokens = tokens

    async def verify_access_token(self, token: str) -> AuthenticatedPrincipal:
        if token not in self._tokens:
            raise ValueError("Invalid token")
        return self._tokens[token]


def _make_doc(
    *,
    domain: KnowledgeDomainEnum,
    tenant_id: str,
    external_id: str,
    title: str,
    body: str,
    source_id: str = "curated_mitre",
    mitre_techniques: Optional[List[str]] = None,
    mitre_tactics: Optional[List[str]] = None,
    ioc_refs: Optional[List[str]] = None,
    is_expired: Optional[bool] = False,
    revoked: Optional[bool] = False,
    is_untrusted_data: Optional[bool] = False,
    vector_size: int = 384,
) -> Tuple[KnowledgeDocumentInput, Any, List[Any]]:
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
            collected_at="2026-12-08T08:00:00Z",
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
    return doc, rec, chunk_recs


def _start_capture_ollama_server() -> Tuple[http.server.ThreadingHTTPServer, int, List[str]]:
    captured_inputs: List[str] = []

    class _CaptureHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b"{}"
            payload = json.loads(raw.decode("utf-8"))
            if self.path == "/api/embed":
                items = payload.get("input", [])
                if isinstance(items, str):
                    items = [items]
                captured_inputs.extend(str(x) for x in items)
                vecs = [[0.01] * 384 for _ in items]
                body = json.dumps({"embeddings": vecs}).encode("utf-8")
            elif self.path == "/api/embeddings":
                prompt = str(payload.get("prompt", ""))
                captured_inputs.append(prompt)
                body = json.dumps({"embedding": [0.01] * 384}).encode("utf-8")
            else:
                body = b'{"error":"not found"}'
                self.send_response(404)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _CaptureHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, port, captured_inputs


# ---------------------------------------------------------------------------
# 1. L-01 / L-02 — Direct EmbeddingRequest & Bypass Vector Sanitization
# ---------------------------------------------------------------------------


def test_l01_l02_direct_embedding_sanitization_and_bypass_defenses() -> None:
    """
    Verify direct `EmbeddingRequest`, `DeterministicFixtureEmbeddingAdapter`, and
    `LocalOllamaEmbeddingAdapter` fail-closed scrub secrets across JSON, `%3D`,
    zero-width/Bidi/fullwidth Unicode, PEM keys, and base64 credentials while
    preserving non-secret security telemetry and legitimate CJK/Cyrillic UTF-8.
    """
    b64_kv = base64.b64encode(b"api_key=sk-b64leakvalue1234").decode("ascii")
    b64_basic = base64.b64encode(b"svc_admin:SuperSecretB64Pass!").decode("ascii")
    benign_ps_cmd = base64.b64encode("Invoke-WebRequest -Uri https://contoso.invalid".encode("utf-16-le")).decode("ascii")

    dirty_inputs = [
        '{"nested": {"api_key": "sk-jsonsecret999", "password": "JsonPassword!1"}}',
        r'{\"client_secret\": \"cs_escaped_999\", \"Authorization\": \"Bearer brr_escaped_999\"}',
        "https://soc.local/callback?token%3DUrlSecret999%26view%3D1&api_key=sk-rawleak888",
        "payload=%22api_key%22%3A%22UrlJsonSecret77%22&ok=1",
        "postgresql://autosoc:Db%21Pass999@pg.internal:5432/autosoc",
        "a\u200bpi_k\u200bey\u202e=\u200bsk-zwsecret99",
        "\uff41\uff50\uff49\uff3f\uff4b\uff45\uff59\uff1d\uff53\uff4b\uff0d\uff46\uff57\uff19\uff19\uff18\uff18\uff17\uff17\uff16\uff16",
        f"header Basic {b64_basic} blob {b64_kv}",
        "Line 1\n-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAsecret\n-----END RSA PRIVATE KEY-----\nLine 2",
    ]
    benign_inputs = [
        "MITRE T1059.001 token theft 198.51.100.44 sha256=4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a",
        f"powershell.exe -EncodedCommand {benign_ps_cmd}",
        "атака 日本語 検知ルール API_STATUS=healthy",
    ]

    # Direct EmbeddingRequest contract scrubs before callers inspect `.texts`
    req = EmbeddingRequest(texts=dirty_inputs + benign_inputs, expected_dimension=384)
    joined_req = "\n".join(req.texts)
    for leaked in (
        "sk-jsonsecret999",
        "JsonPassword!1",
        "cs_escaped_999",
        "brr_escaped_999",
        "UrlSecret999",
        "sk-rawleak888",
        "UrlJsonSecret77",
        "Db%21Pass999",
        "sk-zwsecret99",
        "sk-fw99887766",
        "sk-b64leakvalue1234",
        "SuperSecretB64Pass!",
        b64_kv,
        b64_basic,
        "MIIEowIBAAKCAQEAsecret",
    ):
        assert leaked not in joined_req, f"Secret leaked in EmbeddingRequest: {leaked}"
    assert "[REDACTED PRIVATE KEY]" in joined_req
    assert "Line 1\n[REDACTED PRIVATE KEY]\nLine 2" in req.texts[8]
    # Benign evidence preserved intact
    assert "T1059.001 token theft" in req.texts[-3]
    assert "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a" in req.texts[-3]
    assert benign_ps_cmd in req.texts[-2]
    assert "атака 日本語 検知ルール API_STATUS=healthy" == req.texts[-1]
    assert "%26view%3D1" in req.texts[2]

    # Reject raw binary control bytes & empty-after-strip zero-width payloads
    for invalid_item in ("\x00binary", "\u200b\u202e   ", "\n\t "):
        with pytest.raises(ValidationError):
            EmbeddingRequest(texts=[invalid_item])

    async def _run() -> None:
        # Adapter-level safeguard (DeterministicFixtureEmbeddingAdapter & LocalOllamaEmbeddingAdapter)
        srv, port, captured = _start_capture_ollama_server()
        try:
            fx = DeterministicFixtureEmbeddingAdapter(vector_size=384)
            fx_resp = await fx.embed_texts(dirty_inputs[:4])
            assert len(fx_resp.vectors) == 4

            adapter = LocalOllamaEmbeddingAdapter(
                base_url=f"http://127.0.0.1:{port}",
                model_name="all-minilm",
                vector_size=384,
                api_mode="embed",
            )
            resp = await adapter.embed_texts(dirty_inputs + benign_inputs)
            assert len(resp.vectors) == len(dirty_inputs) + len(benign_inputs)
            sent_blob = "\n".join(captured)
            for leaked in (
                "sk-jsonsecret999",
                "UrlSecret999",
                "sk-zwsecret99",
                "MIIEowIBAAKCAQEAsecret",
                b64_kv,
            ):
                assert leaked not in sent_blob
            assert "атака 日本語 検知ルール API_STATUS=healthy" in captured[-1]
        finally:
            srv.shutdown()
            srv.server_close()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 2. L-03 / L-28 — CORS Preflight & Cross-Origin Retry-After Exposure
# ---------------------------------------------------------------------------


def test_l03_l28_cors_exposes_retry_after_on_preflight_and_429() -> None:
    """Confirm CORS exposes `Retry-After` on OPTIONS preflight and real 429 responses."""
    client = TestClient(app_main.app)
    try:
        preflight = client.options(
            "/api/v1/knowledge/documents",
            headers={
                "Origin": "http://localhost:3000",
                "Access-Control-Request-Method": "GET",
                "Access-Control-Request-Headers": "Authorization,Content-Type",
            },
        )
        assert preflight.status_code == 200
        assert preflight.headers.get("access-control-allow-origin") == "http://localhost:3000"

        principal = _TenantPrincipal(
            user_id="cors-u1",
            username="cors_viewer",
            role=AuthRoleEnum.READ_ONLY,
            tenant_id="tenant_alpha",
        )
        app_main.app.dependency_overrides[get_token_verifier] = lambda: _StaticTokenVerifier(
            {"tok-cors": principal}
        )
        app_main.app.dependency_overrides[get_rate_limit_redis_service] = lambda: SimpleNamespace(
            check_rate_limit=AsyncMock(
                return_value=SimpleNamespace(allowed=True, retry_after_seconds=0)
            )
        )
        r200 = client.get(
            "/api/v1/mitre/tactics",
            headers={
                "Origin": "http://localhost:3000",
                "Authorization": "Bearer tok-cors",
            },
        )
        assert r200.status_code == 200
        exposed_200 = {
            h.strip().lower()
            for h in r200.headers.get("access-control-expose-headers", "").split(",")
            if h.strip()
        }
        assert {"x-request-id", "x-correlation-id", "retry-after"}.issubset(exposed_200)
        app_main.app.dependency_overrides[get_rate_limit_redis_service] = lambda: SimpleNamespace(
            check_rate_limit=AsyncMock(
                return_value=SimpleNamespace(allowed=False, retry_after_seconds=29)
            )
        )
        r429 = client.get(
            "/api/v1/knowledge/documents",
            headers={
                "Origin": "http://localhost:3000",
                "Authorization": "Bearer tok-cors",
            },
        )
        assert r429.status_code == 429
        assert r429.headers.get("retry-after") == "29"
        assert r429.headers.get("access-control-allow-origin") == "http://localhost:3000"
        exposed_429 = {
            h.strip().lower()
            for h in r429.headers.get("access-control-expose-headers", "").split(",")
            if h.strip()
        }
        assert "retry-after" in exposed_429
    finally:
        app_main.app.dependency_overrides.clear()


# ---------------------------------------------------------------------------
# 3. L-04 / L-49 — Read-Only Status Probe Honesty & Schema Alignment
# ---------------------------------------------------------------------------


def test_l49_status_endpoint_exposes_unprobed_telemetry_without_live_probe() -> None:
    """
    `/api/v1/knowledge/status` MUST expose `verified_via_live_probe=False` and
    sanitized `embedding_compatibility` metadata while never contacting Ollama unprompted.
    """
    # Point at dead port; if `/status` ever tries live HTTP probing, latency/state would show it
    cfg = Settings(
        _env_file=None,
        KNOWLEDGE_RAG_ENABLED=True,
        KNOWLEDGE_EMBEDDING_PROVIDER="local_ollama",
        KNOWLEDGE_EMBEDDING_MODEL="all-minilm",
        KNOWLEDGE_EMBEDDING_DIMENSION=384,
        KNOWLEDGE_EMBEDDING_BASE_URL="http://127.0.0.1:59999",
    )
    mock_qdrant = SimpleNamespace(
        list_knowledge_collections=AsyncMock(
            return_value=SimpleNamespace(
                state="healthy",
                diagnostic_code="COLLECTION_HEALTHY",
                rag_enabled=True,
                collection_names=["autosoc_knowledge_v1"],
                collection_count=1,
                collections=[],
                message="Healthy read-only",
                checked_at="2026-12-08T09:00:00Z",
                embedding_provider="local_ollama",
            )
        )
    )
    # Build real Overview from QdrantKnowledgeStore with disabled/uninitialized vs healthy mock
    from app.knowledge.contracts import KnowledgeCollectionsOverview, KnowledgeDiagnosticsStateEnum

    base_ov = KnowledgeCollectionsOverview(
        state=KnowledgeDiagnosticsStateEnum.HEALTHY,
        diagnostic_code="ok",
        rag_enabled=True,
        collection_names=["autosoc_knowledge_v1"],
        collection_count=1,
        collections=[],
        message="Found 1 Qdrant collection(s) read-only",
        embedding_provider="local_ollama",
    )
    svc = ReadOnlyKnowledgeService(
        qdrant_store=SimpleNamespace(list_knowledge_collections=AsyncMock(return_value=base_ov)),  # type: ignore[arg-type]
        rag_enabled=True,
        settings=cfg,
    )
    principal = _TenantPrincipal(
        user_id="diag-ro", username="diag_viewer", role=AuthRoleEnum.READ_ONLY, tenant_id="tenant_alpha"
    )
    client = TestClient(app_main.app)
    try:
        app_main.app.dependency_overrides[get_token_verifier] = lambda: _StaticTokenVerifier(
            {"tok-diag": principal}
        )
        app_main.app.dependency_overrides[get_knowledge_service] = lambda: svc
        app_main.app.dependency_overrides[get_rate_limit_redis_service] = lambda: SimpleNamespace(
            check_rate_limit=AsyncMock(
                return_value=SimpleNamespace(allowed=True, retry_after_seconds=0)
            )
        )
        res = client.get("/api/v1/knowledge/status", headers={"Authorization": "Bearer tok-diag"})
        assert res.status_code == 200
        body = res.json()
        assert body["embedding_provider"] == "local_ollama"
        assert body["embedding_model"] == "all-minilm"
        assert body["embedding_status"] == "configured_unprobed"
        assert body["verified_via_live_probe"] is False
        assert body["ollama_runtime"] is None
        assert body["embedding_compatibility"]["verified_via_live_probe"] is False
        assert body["embedding_compatibility"]["compatible"] is None
        assert body["embedding_compatibility"]["expected_dimension"] == 384
    finally:
        app_main.app.dependency_overrides.clear()


# ---------------------------------------------------------------------------
# 4. L-05 / L-17 / L-18 / L-24..27 — Mounted Adversarial Tenant Isolation,
#    Live Redis Rate Limit, Multi-Domain Pagination & Scroll Cursor Security
# ---------------------------------------------------------------------------


def test_l05_l17_l18_mounted_adversarial_isolation_pagination_and_live_redis_rl(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Execute mounted FastAPI HTTP verification covering all 10 routes (40 OpenAPI total),
    write-method blocking (405), adversarial tenant isolation across GET/POST/detail,
    multi-page `GET /documents?domains=...` consistency, scroll cursor replay protection,
    and real Redis rate-limiting when localhost Redis is running.
    """
    openapi_paths = set(app_main.app.openapi().get("paths", {}).keys())
    assert len(openapi_paths) == 44

    repo = InMemoryKnowledgePersistenceRepository()
    alpha_ids: List[str] = []
    # 5 Tenant Alpha docs (3 threat_playbook, 2 mitre_attack) + 2 Tenant Beta docs + 1 expired Alpha doc
    for i in range(3):
        _, rec, chs = _make_doc(
            domain=KnowledgeDomainEnum.THREAT_PLAYBOOK,
            tenant_id="tenant-alpha",
            external_id=f"A-PB-{i}",
            title=f"Alpha Playbook {i}",
            body=f"Alpha playbook isolation pagination doc {i}.",
        )
        asyncio.run(repo.upsert_document_and_chunks(rec, chs))
        alpha_ids.append(rec.document_id)
    for i in range(2):
        _, rec, chs = _make_doc(
            domain=KnowledgeDomainEnum.MITRE_ATTACK,
            tenant_id="tenant-alpha",
            external_id=f"A-MT-{i}",
            title=f"Alpha MITRE {i}",
            body=f"Alpha MITRE isolation pagination doc {i}.",
        )
        asyncio.run(repo.upsert_document_and_chunks(rec, chs))
        alpha_ids.append(rec.document_id)

    _, beta_rec, beta_chs = _make_doc(
        domain=KnowledgeDomainEnum.THREAT_PLAYBOOK,
        tenant_id="tenant-beta",
        external_id="B-PB-SECRET",
        title="Beta Exclusive Secret Playbook",
        body="Beta-only secret incident response.",
    )
    asyncio.run(repo.upsert_document_and_chunks(beta_rec, beta_chs))

    _, exp_rec, exp_chs = _make_doc(
        domain=KnowledgeDomainEnum.THREAT_PLAYBOOK,
        tenant_id="tenant-alpha",
        external_id="A-EXP-1",
        title="Expired Alpha Playbook",
        body="Expired guidance.",
        is_expired=True,
    )
    asyncio.run(repo.upsert_document_and_chunks(exp_rec, exp_chs))

    class _StubRag:
        async def retrieve(self, request: RAGQueryRequest, *, tenant_id: Optional[str] = None) -> Any:
            from app.knowledge.contracts import RAGRetrievalResult, RAGRetrievedChunk

            eff_tenant = tenant_id or (request.filters.tenant_id if request.filters else None)
            if eff_tenant == "tenant-alpha":
                return RAGRetrievalResult(
                    status=RAGRetrievalStatusEnum.SUCCESS,
                    collection_name="autosoc_knowledge_v1",
                    query_length=len(request.query),
                    top_k_requested=request.top_k,
                    result_count=1,
                    results=[
                        RAGRetrievedChunk(
                            chunk_id=str(uuid.uuid4()),
                            document_id=alpha_ids[0],
                            score=0.92,
                            text="Alpha hit",
                            source_id="curated_mitre",
                            external_id="A-PB-0",
                            title="Alpha Playbook 0",
                            domain=KnowledgeDomainEnum.THREAT_PLAYBOOK,
                            tenant_id="tenant-alpha",
                            chunk_index=0,
                            total_chunks=1,
                            collected_at="2026-12-08T08:00:00Z",
                            is_expired=False,
                            revoked=False,
                            is_untrusted_data=False,
                        )
                    ],
                    requested_domains=list(request.filters.effective_domains()) if request.filters else [],
                    domain_counts={"threat_playbook": 1},
                )
            return RAGRetrievalResult(
                status=RAGRetrievalStatusEnum.EMPTY,
                collection_name="autosoc_knowledge_v1",
                query_length=len(request.query),
                top_k_requested=request.top_k,
                result_count=0,
                results=[],
            )

    cfg = Settings(_env_file=None, KNOWLEDGE_RAG_ENABLED=True, TI_ENABLED=True)
    know_svc = ReadOnlyKnowledgeService(
        repository=repo,
        retrieval_service=_StubRag(),  # type: ignore[arg-type]
        rag_enabled=True,
        settings=cfg,
    )
    ti_svc = ReadOnlyThreatIntelCatalogService(
        mitre_kb=MitreAttackKnowledgeBase(load_defaults=True), ti_enabled=True, settings=cfg
    )
    uniq = uuid.uuid4().hex[:8]
    tokens = {
        "tok-alpha": _TenantPrincipal(
            user_id=f"u-alpha-{uniq}", username="alpha_an", role=AuthRoleEnum.ANALYST, tenant_id="tenant-alpha"
        ),
        "tok-alpha-ro": _TenantPrincipal(
            user_id=f"u-ro-{uniq}", username="alpha_ro", role=AuthRoleEnum.READ_ONLY, tenant_id="tenant-alpha"
        ),
        "tok-beta": _TenantPrincipal(
            user_id=f"u-beta-{uniq}", username="beta_an", role=AuthRoleEnum.ANALYST, tenant_id="tenant-beta"
        ),
        "tok-no-tenant": _TenantPrincipal(
            user_id=f"u-none-{uniq}", username="no_tenant", role=AuthRoleEnum.ANALYST, tenant_id=None
        ),
    }

    client = TestClient(app_main.app)
    try:
        app_main.app.dependency_overrides[get_token_verifier] = lambda: _StaticTokenVerifier(tokens)
        app_main.app.dependency_overrides[get_knowledge_service] = lambda: know_svc
        app_main.app.dependency_overrides[get_mitre_catalog_service] = lambda: ti_svc
        app_main.app.dependency_overrides[get_threat_intel_catalog_service] = lambda: ti_svc
        app_main.app.dependency_overrides[get_rate_limit_redis_service] = lambda: SimpleNamespace(
            check_rate_limit=AsyncMock(
                return_value=SimpleNamespace(allowed=True, retry_after_seconds=0)
            )
        )

        hdr_alpha = {"Authorization": "Bearer tok-alpha"}
        hdr_ro = {"Authorization": "Bearer tok-alpha-ro"}
        hdr_beta = {"Authorization": "Bearer tok-beta"}
        hdr_none = {"Authorization": "Bearer tok-no-tenant"}

        # 1. Read-only HTTP method enforcement (405)
        assert client.delete(f"/api/v1/knowledge/documents/{alpha_ids[0]}", headers=hdr_alpha).status_code == 405
        assert client.post("/api/v1/threat-intelligence/iocs", headers=hdr_alpha).status_code == 405
        assert client.patch("/api/v1/mitre/tactics", headers=hdr_alpha).status_code == 405

        # 2. Adversarial Tenant Isolation (Cross-tenant 404/422, SQLi/CRLF 422, Header spoof X-Tenant-ID ignored)
        assert client.get(f"/api/v1/knowledge/documents/{beta_rec.document_id}", headers=hdr_alpha).status_code == 404
        assert client.get(f"/api/v1/knowledge/documents/{alpha_ids[0]}", headers=hdr_beta).status_code == 404
        assert (
            client.get(
                "/api/v1/knowledge/documents?tenant_id=tenant-beta",
                headers={**hdr_alpha, "X-Tenant-ID": "tenant-beta"},
            ).status_code
            == 422
        )
        assert (
            client.post(
                "/api/v1/knowledge/retrieve",
                headers=hdr_alpha,
                json={"query": "Alpha", "filters": {"tenant_id": "tenant-beta"}},
            ).status_code
            == 422
        )
        for bad_tenant in ("tenant-alpha' OR '1'='1", "tenant\nalpha", "tenant alpha", "t" * 70):
            assert (
                client.get(
                    "/api/v1/knowledge/documents",
                    params={"tenant_id": bad_tenant},
                    headers=hdr_none,
                ).status_code
                == 422
            )
        assert client.get("/api/v1/knowledge/documents?domains=mitre_attack&domains=mitre_attack", headers=hdr_alpha).status_code == 422
        assert client.post("/api/v1/knowledge/retrieve", headers=hdr_ro, json={"query": "Alpha"}).status_code == 403

        # 3. L-17: Multi-page Pagination over Multi-Domain GET /documents (zero duplicates/omissions)
        r_unfiltered = client.get(
            "/api/v1/knowledge/documents?domains=threat_playbook&domains=mitre_attack&limit=10&offset=0",
            headers=hdr_alpha,
        )
        assert r_unfiltered.status_code == 200
        assert r_unfiltered.json()["total"] == 6  # 5 active + 1 expired Alpha doc

        seen_ids: List[str] = []
        expected_has_more = [True, True, False]
        for page_idx, offset in enumerate((0, 2, 4)):
            resp = client.get(
                f"/api/v1/knowledge/documents?domains=threat_playbook&domains=mitre_attack&exclude_expired=true&limit=2&offset={offset}",
                headers=hdr_alpha,
            )
            assert resp.status_code == 200
            data = resp.json()
            assert data["total"] == 5
            assert data["has_more"] is expected_has_more[page_idx]
            seen_ids.extend(item["document_id"] for item in data["items"])
        assert len(seen_ids) == 5
        assert len(set(seen_ids)) == 5
        assert set(seen_ids) == set(alpha_ids)
        assert beta_rec.document_id not in seen_ids
        assert exp_rec.document_id not in seen_ids

        # 4. L-18: Scroll cursor tampering / replay validation
        seen: Set[str] = set()
        c1 = _validate_scroll_cursor("cursor-1", previous_cursor=None, seen_cursors=seen)
        assert c1 == "cursor-1"
        with pytest.raises(KnowledgeValidationError):
            _validate_scroll_cursor("cursor-1", previous_cursor="cursor-1", seen_cursors=seen)
        with pytest.raises(KnowledgeValidationError):
            _validate_scroll_cursor(True, previous_cursor=None, seen_cursors=set())
        with pytest.raises(KnowledgeValidationError):
            _validate_scroll_cursor(-1, previous_cursor=None, seen_cursors=set())
        with pytest.raises(KnowledgeValidationError):
            _validate_scroll_cursor("bad\x00cursor", previous_cursor=None, seen_cursors=set())
        with pytest.raises(KnowledgeValidationError):
            _validate_scroll_cursor("x" * 600, previous_cursor=None, seen_cursors=set())

        # 5. Live Redis rate limiting (2 requests/min per-user/tenant when Redis reachable)
        async def _probe_redis() -> bool:
            probe = RedisService()
            await probe.connect()
            ok = probe.client is not None
            await probe.close()
            return ok

        if asyncio.run(_probe_redis()):
            async def _rl_check(scope_key: str, *, limit: int = 100, window_seconds: int = 60) -> Any:
                loop_redis = RedisService()
                await loop_redis.connect()
                try:
                    return await loop_redis.check_rate_limit(
                        f"day62ci:{uniq}:{scope_key}", limit=2, window_seconds=window_seconds
                    )
                finally:
                    await loop_redis.close()

            monkeypatch.setattr(rate_limit_mod.settings, "WEEK7_RATE_LIMIT_ENABLED", True)
            app_main.app.dependency_overrides[get_rate_limit_redis_service] = lambda: SimpleNamespace(
                check_rate_limit=_rl_check
            )
            assert client.get("/api/v1/mitre/tactics", headers=hdr_alpha).status_code == 200
            assert client.get("/api/v1/mitre/tactics", headers=hdr_alpha).status_code == 200
            r_rl = client.get("/api/v1/mitre/tactics", headers=hdr_alpha)
            assert r_rl.status_code == 429
            assert int(r_rl.headers["Retry-After"]) >= 1
            # Beta still allowed cleanly!
            assert client.get("/api/v1/mitre/tactics", headers=hdr_beta).status_code == 200
    finally:
        app_main.app.dependency_overrides.clear()


# ---------------------------------------------------------------------------
# 5. L-12 / L-13 — Curated Live Ollama (`all-minilm` 384d) Neural Evaluation
#    & Dimension Mismatch Verification (`nomic-embed-text` 768d)
# ---------------------------------------------------------------------------


def test_l12_l13_curated_live_ollama_all_minilm_neural_evaluation() -> None:
    """
    Evaluate real neural semantic retrieval using host Ollama `all-minilm` (384d)
    and live Qdrant over a curated 12-document multi-domain ground-truth corpus with
    paraphrased queries (distinct from `DETERMINISTIC_FIXTURE_EVALUATION`).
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
        runtime = await probe_ollama_runtime(settings_obj=cfg, timeout_seconds=5.0)
        if runtime.runtime_status != OllamaRuntimeStatusEnum.REACHABLE:
            pytest.skip(f"Local Ollama daemon offline: {runtime.message}")
        if not runtime.configured_model_available:
            pytest.skip("Model 'all-minilm' missing on host Ollama")

        # Verify incompatible 768d model fails closed cleanly when 384d expected
        if any(m.startswith("nomic-embed-text") for m in runtime.available_models):
            cfg_768 = Settings(
                _env_file=None,
                KNOWLEDGE_RAG_ENABLED=True,
                KNOWLEDGE_EMBEDDING_PROVIDER="local_ollama",
                KNOWLEDGE_EMBEDDING_MODEL="nomic-embed-text",
                KNOWLEDGE_EMBEDDING_DIMENSION=384,
                KNOWLEDGE_EMBEDDING_BASE_URL="http://127.0.0.1:11434",
                KNOWLEDGE_EMBEDDING_TIMEOUT_SECONDS=15.0,
            )
            mismatch_rep = await verify_embedding_lifecycle(
                settings_obj=cfg_768,
                expected_collection_dimension=384,
                probe_inference=True,
                timeout_seconds=10.0,
            )
            assert mismatch_rep.status == EmbeddingCompatibilityStatusEnum.DIMENSION_MISMATCH
            assert mismatch_rep.verified_via_live_probe is True
            assert mismatch_rep.documented_reference_dimension == 768
            assert "768" in mismatch_rep.message

        from qdrant_client import AsyncQdrantClient

        qsvc = QdrantService()
        await qsvc.connect()
        if qsvc.client is None:
            pytest.skip("Live Qdrant offline")
        await qsvc.close()
        qsvc.client = AsyncQdrantClient(
            host=cfg.QDRANT_HOST,
            port=cfg.QDRANT_PORT,
            timeout=15.0,
        )

        temp_col = f"autosoc_d62_neural_{uuid.uuid4().hex[:10]}"
        col_cfg = QdrantCollectionConfig(collection_name=temp_col, vector_size=384)
        store = QdrantKnowledgeStore(qdrant_svc=qsvc, timeout_seconds=15.0)
        adapter = build_embedding_adapter(cfg)

        try:
            await store.ensure_collection(col_cfg)
            ing = KnowledgeIngestionService(
                store=store,
                embedding_adapter=adapter,
                collection_config=col_cfg,
                settings_obj=cfg,
                enabled=True,
            )

            corpus = [
                ("PB-SHADOW", KnowledgeDomainEnum.THREAT_PLAYBOOK, "Volume Shadow Copy Deletion Containment",
                 "When vssadmin delete shadows runs prior to file encryption, immediately isolate the host from SMB shares and capture volatile memory."),
                ("MIT-KERB", KnowledgeDomainEnum.MITRE_ATTACK, "Kerberoasting Service Ticket Extraction T1558.003",
                 "Adversaries request TGS Kerberos service tickets for Active Directory SPN accounts and crack RC4 hashes offline to obtain plaintext service passwords."),
                ("DET-LSASS", KnowledgeDomainEnum.DETECTION_GUIDANCE, "LSASS Memory Access Credential Dumping Rule",
                 "Monitor Sysmon Event ID 10 GrantedAccess targeting lsass.exe from unsigned processes indicative of Mimikatz credential harvesting."),
                ("IOC-DNS", KnowledgeDomainEnum.IOC_CONTEXT, "Suspicious High-Entropy DNS Exfiltration C2",
                 "Repeated TXT record lookups with base32 subdomain labels to 198.51.100.88 indicate covert DNS tunneling exfiltration."),
                ("ADV-BROWSER", KnowledgeDomainEnum.VENDOR_ADVISORY, "Browser Engine Out-of-Bounds Vulnerability Advisory",
                 "Apply emergency browser security patch addressing heap buffer overflow in JIT rendering before exploit chains execute shellcode."),
                ("PM-PTH", KnowledgeDomainEnum.INCIDENT_POSTMORTEM, "Postmortem Lateral Movement via Pass-the-Hash",
                 "Attacker reused extracted NTLM hashes with WMI remote execution to pivot from workstation subnet to domain controller."),
                ("PB-PHISH", KnowledgeDomainEnum.THREAT_PLAYBOOK, "Malicious Office Macro Phishing Triage",
                 "Quarantine attachment, revoke OAuth refresh tokens, and trace winword.exe spawning cmd.exe or powershell downloader."),
                ("MIT-TASK", KnowledgeDomainEnum.MITRE_ATTACK, "Scheduled Task Persistence T1053.005",
                 "Adversaries create Windows schtasks triggers executing hidden payloads upon user logon or system startup."),
                ("DET-CSPIPE", KnowledgeDomainEnum.DETECTION_GUIDANCE, "Cobalt Strike Named Pipe Beacon Detection",
                 "Inspect SMB named pipes matching msagent or postex patterns between workstations for in-memory C2 staging."),
                ("IOC-PSHELL", KnowledgeDomainEnum.IOC_CONTEXT, "Obfuscated PowerShell Stager Indicator",
                 "Base64 encoded command line launching hidden window download cradle from unverified external host."),
            ]

            for ext_id, dom, title, body in corpus:
                doc, _, _ = _make_doc(
                    domain=dom, tenant_id="tenant-neural", external_id=ext_id, title=title, body=body
                )
                r = await ing.ingest_document(doc)
                assert r.chunks_upserted == 1

            # Cross-tenant trap + expired trap (identical keywords to Kerberoasting / LSASS)
            beta_doc, _, _ = _make_doc(
                domain=KnowledgeDomainEnum.MITRE_ATTACK,
                tenant_id="tenant-beta",
                external_id="TRAP-BETA",
                title="Confidential Tenant Beta Kerberoasting SPN",
                body="Kerberoasting TGS service tickets Active Directory SPN passwords.",
            )
            exp_doc, _, _ = _make_doc(
                domain=KnowledgeDomainEnum.DETECTION_GUIDANCE,
                tenant_id="tenant-neural",
                external_id="TRAP-EXPIRED",
                title="Retired LSASS Credential Dump Guidance",
                body="LSASS Mimikatz Sysmon Event ID 10 credential harvesting.",
                is_expired=True,
            )
            await ing.ingest_document(beta_doc)
            await ing.ingest_document(exp_doc)

            rag = RAGRetrievalService(
                store=store,
                embedding_adapter=adapter,
                collection_config=col_cfg,
                settings_obj=cfg,
                enabled=True,
                tenant_id="tenant-neural",
            )

            eval_queries = [
                ("attacker wiping backup snapshots before ransomware encrypts disks", "PB-SHADOW", [KnowledgeDomainEnum.THREAT_PLAYBOOK]),
                ("cracking Active Directory SPN tickets offline to recover service passwords", "MIT-KERB", [KnowledgeDomainEnum.MITRE_ATTACK]),
                ("unsigned process opening handle to read Windows credential memory", "DET-LSASS", [KnowledgeDomainEnum.DETECTION_GUIDANCE]),
                ("covert data exfiltration encoded inside DNS TXT subdomains", "IOC-DNS", [KnowledgeDomainEnum.IOC_CONTEXT]),
                ("zero-day JIT heap corruption patch for web browser", "ADV-BROWSER", [KnowledgeDomainEnum.VENDOR_ADVISORY]),
                ("reusing NTLM hash over WMI to pivot onto domain controller", "PM-PTH", [KnowledgeDomainEnum.INCIDENT_POSTMORTEM]),
                ("Word document macro launching hidden shell downloader after email click", "PB-PHISH", [KnowledgeDomainEnum.THREAT_PLAYBOOK]),
                ("persistence mechanism registering recurring Windows task at logon", "MIT-TASK", [KnowledgeDomainEnum.MITRE_ATTACK]),
                ("in-memory framework communicating over lateral SMB named pipes", "DET-CSPIPE", [KnowledgeDomainEnum.DETECTION_GUIDANCE]),
                ("encoded command line PowerShell download script evasion", "IOC-PSHELL", [KnowledgeDomainEnum.IOC_CONTEXT]),
            ]

            p1_hits = 0
            p3_sum = 0.0
            r3_hits = 0
            cross_tenant_leaks = 0
            lifecycle_leaks = 0
            misses: List[str] = []

            for query_text, expected_ext, dom_filter in eval_queries:
                # Search without domain narrow-down OR with 2-domain pool so retrieval actually ranks candidates
                pool_domains = list({dom_filter[0], KnowledgeDomainEnum.THREAT_PLAYBOOK, KnowledgeDomainEnum.MITRE_ATTACK, KnowledgeDomainEnum.DETECTION_GUIDANCE})
                res = await rag.retrieve(
                    RAGQueryRequest(
                        query=query_text,
                        top_k=3,
                        filters=RAGMetadataFilter(
                            domains=pool_domains,
                            exclude_expired=True,
                            exclude_revoked=True,
                            exclude_untrusted=True,
                        ),
                    )
                )
                assert res.status == RAGRetrievalStatusEnum.SUCCESS
                returned_ext = [c.external_id for c in res.results]
                for c in res.results:
                    if c.tenant_id != "tenant-neural":
                        cross_tenant_leaks += 1
                    if c.is_expired or c.revoked or c.is_untrusted_data:
                        lifecycle_leaks += 1
                if returned_ext and returned_ext[0] == expected_ext:
                    p1_hits += 1
                relevant_in_top3 = sum(1 for eid in returned_ext[:3] if eid == expected_ext)
                p3_sum += relevant_in_top3 / max(1, min(3, len(returned_ext)))
                if expected_ext in returned_ext[:3]:
                    r3_hits += 1
                else:
                    misses.append(f"{expected_ext} -> {returned_ext}")

            precision_at_1 = p1_hits / len(eval_queries)
            precision_at_3 = p3_sum / len(eval_queries)
            recall_at_3 = r3_hits / len(eval_queries)
            print(
                f"LIVE_OLLAMA_NEURAL_EVALUATION model=all-minilm dim=384 "
                f"queries={len(eval_queries)} P@1={precision_at_1:.3f} P@3={precision_at_3:.3f} "
                f"R@3={recall_at_3:.3f} leaks={cross_tenant_leaks} lifecycle_leaks={lifecycle_leaks} misses={misses}"
            )
            assert cross_tenant_leaks == 0
            assert lifecycle_leaks == 0
            assert recall_at_3 >= 0.80, f"Neural Recall@3 unexpectedly low: {recall_at_3} ({misses})"
            assert precision_at_1 >= 0.60, f"Neural Precision@1 unexpectedly low: {precision_at_1} ({misses})"
        finally:
            await qsvc.client.delete_collection(temp_col)
            cols_after = await qsvc.client.get_collections()
            col_names_after = [getattr(c, "name", "") for c in (getattr(cols_after, "collections", None) or [])]
            assert temp_col not in col_names_after
            await qsvc.close()

    asyncio.run(_run())
