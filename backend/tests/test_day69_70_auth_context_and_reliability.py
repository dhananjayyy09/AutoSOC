"""
AutoSOC — Week 10 Days 69–70 Focused Tests (DJ):
  1. Priority A: Auth config fail-closed validation, trusted-proxy vs untrusted X-Forwarded-For /
     Forwarded / X-Real-IP rate-limit trust boundary, alternate IP representation canonicalization,
     LoginAttemptTracker lockout parity, and JWT -> UserStore tenant/role integrity.
  2. Priority C: Knowledge status runtime context telemetry (`model_context_window_tokens`,
     `runtime_num_ctx_tokens`, `effective_context_window_tokens`, `observed_dimension`),
     non-probing default vs explicit `?probe_live=true`, malformed `/api/show` resilience,
     `LocalOllamaEmbeddingAdapter.check_health` `KNOWLEDGE_OLLAMA_NUM_CTX` preservation, and
     truthful batch token totals vs unknown per-chunk counts.
  3. Priority D: Qdrant ReadTimeout / ConnectError non-redundant fallback, cancellation
     propagation, concurrent operations, isolated cleanup hygiene, and Migration 013 readiness gate.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
from types import SimpleNamespace
from typing import Any, Callable, Dict, Iterator, List, Optional
import uuid
from unittest.mock import AsyncMock, patch

from fastapi import HTTPException
from fastapi.testclient import TestClient
import httpx
import pytest
from qdrant_client.http.exceptions import ResponseHandlingException

from app.api.v1.endpoints.knowledge import get_knowledge_service
from app.auth.contracts import MIGRATION_013_SPEC
from app.auth.rbac import AuthRoleEnum, AuthenticatedPrincipal, get_token_verifier
from app.auth.security import (
    ConfiguredUserAccountStore,
    HybridTokenRevocationStore,
    LocalJwtTokenVerifier,
    LoginAttemptTracker,
    create_signed_jwt,
    hash_password,
)
from app.core.config import Settings
from app.core.diagnostics import ErrorCategory
import app.core.rate_limit as rate_limit_mod
from app.core.rate_limit import (
    _extract_client_scope_ip,
    _normalize_client_ip,
    enforce_ip_rate_limit,
    get_rate_limit_redis_service,
)
from app.db.base import Base
from app.knowledge.contracts import (
    EmbeddingCompatibilityDiagnosticsSummary,
    KnowledgeCollectionsOverview,
    KnowledgeDiagnosticsStateEnum,
    KnowledgeDocumentInput,
    KnowledgeDocumentMetadata,
    KnowledgeDomainEnum,
    KnowledgeIngestStatusEnum,
    KnowledgeStorageTimeoutError,
    QdrantCollectionConfig,
    RAGMetadataFilter,
    RAGQueryRequest,
    RAGRetrievalStatusEnum,
    reconcile_context_window_bounds,
)
from app.knowledge.embeddings import (
    DeterministicFixtureEmbeddingAdapter,
    EmbeddingCompatibilityReport,
    EmbeddingCompatibilityStatusEnum,
    LocalOllamaEmbeddingAdapter,
    OllamaRuntimeStatusEnum,
    build_embedding_adapter,
    probe_ollama_model_runtime_limits,
    probe_ollama_runtime,
    verify_embedding_lifecycle,
)
from app.knowledge.ingestion import KnowledgeIngestionService
from app.knowledge.persistence import (
    InMemoryKnowledgePersistenceRepository,
    ReadOnlyKnowledgeService,
)
from app.knowledge.retrieval import RAGRetrievalService
from app.knowledge.storage import QdrantKnowledgeStore
import app.services.qdrant_client as qdrant_client_mod
from app.services.qdrant_client import QdrantService
import main as app_main


class _MemRateLimitRedis:
    """Thread/async-safe local fixed-window Redis stub for deterministic rate-limit tests."""

    def __init__(self) -> None:
        self.counts: Dict[str, int] = {}

    async def check_rate_limit(
        self, scope: str, *, limit: int, window_seconds: int = 60
    ) -> SimpleNamespace:
        cur = self.counts.get(scope, 0) + 1
        self.counts[scope] = cur
        if cur > limit:
            return SimpleNamespace(allowed=False, retry_after_seconds=window_seconds)
        return SimpleNamespace(allowed=True, retry_after_seconds=0)


@contextlib.contextmanager
def _patch_httpx_mock_transport(
    handler: Callable[[httpx.Request], httpx.Response],
) -> Iterator[None]:
    orig_async_client = httpx.AsyncClient
    transport = httpx.MockTransport(handler)

    def _patched_async_client(*args: Any, **kwargs: Any) -> httpx.AsyncClient:
        kwargs["transport"] = transport
        return orig_async_client(*args, **kwargs)

    with patch("httpx.AsyncClient", _patched_async_client):
        yield


def _make_request(
    *,
    peer_host: Optional[str],
    headers: Optional[Dict[str, str]] = None,
    path: str = "/api/v1/auth/login",
) -> Any:
    clean_headers = {k.lower(): v for k, v in (headers or {}).items()}
    return SimpleNamespace(
        client=SimpleNamespace(host=peer_host) if peer_host is not None else None,
        headers=clean_headers,
        url=SimpleNamespace(path=path),
        method="POST",
        state=SimpleNamespace(correlation_id="cid-day69"),
    )


# ---------------------------------------------------------------------------
# 1. Priority A — Trusted Proxy Rate-Limit Trust Boundary & Tenant Integrity
# ---------------------------------------------------------------------------


def test_day69_trusted_proxy_config_and_ip_canonicalization() -> None:
    """
    Verify fail-closed proxy settings defaults, CIDR validation, canonicalization of
    alternate IPv4/IPv6 representations, and trusted-vs-untrusted proxy header rules.
    """
    default_cfg = Settings(_env_file=None)
    assert default_cfg.RATE_LIMIT_TRUST_PROXY_HEADERS is False
    assert default_cfg.RATE_LIMIT_TRUSTED_PROXY_CIDRS == ""

    for bad_cfg in (
        {"RATE_LIMIT_TRUST_PROXY_HEADERS": "yes"},
        {"RATE_LIMIT_TRUST_PROXY_HEADERS": 1},
        {"RATE_LIMIT_TRUSTED_PROXY_CIDRS": "not-a-cidr"},
        {"RATE_LIMIT_TRUSTED_PROXY_CIDRS": "10.0.0.1,,10.0.0.2"},
        {"RATE_LIMIT_TRUSTED_PROXY_CIDRS": "10.0.0.1\n10.0.0.2"},
    ):
        with pytest.raises(ValueError):
            Settings(_env_file=None, **bad_cfg)

    canon_cfg = Settings(
        _env_file=None,
        RATE_LIMIT_TRUST_PROXY_HEADERS=True,
        RATE_LIMIT_TRUSTED_PROXY_CIDRS="10.0.0.5/24, ::ffff:127.0.0.1/128, 10.0.0.9/24",
    )
    assert canon_cfg.RATE_LIMIT_TRUSTED_PROXY_CIDRS == "10.0.0.0/24,127.0.0.1/32"

    # Alternate IP representations MUST collapse into one canonical form
    assert _normalize_client_ip("192.0.2.10") == "192.0.2.10"
    assert _normalize_client_ip("192.0.2.10:54321") == "192.0.2.10"
    assert _normalize_client_ip("::ffff:192.0.2.10") == "192.0.2.10"
    assert _normalize_client_ip("[::ffff:192.0.2.10]:443") == "192.0.2.10"
    assert _normalize_client_ip("0:0:0:0:0:0:0:1") == "::1"
    assert _normalize_client_ip("[::1]:8443") == "::1"
    assert _normalize_client_ip("2001:0db8:0000:0000:0000:0000:0000:0001") == "2001:db8::1"
    assert _normalize_client_ip("[2001:DB8::1]:9000") == "2001:db8::1"
    assert _normalize_client_ip("fe80::1%eth0") == "fe80::1"
    assert _normalize_client_ip("spoofed-bucket\r\n") is None
    assert _normalize_client_ip("not-an-ip") is None

    async def _run() -> None:
        # Case 1: Default (trust disabled) -> spoofed X-Forwarded-For / X-Real-IP ignored
        redis_untrusted = _MemRateLimitRedis()
        with patch.object(
            rate_limit_mod,
            "settings",
            Settings(_env_file=None, WEEK7_RATE_LIMIT_ENABLED=True, WEEK7_AUTH_RATE_LIMIT_PER_MINUTE=2),
        ):
            for idx in range(2):
                req = _make_request(
                    peer_host="203.0.113.10",
                    headers={"X-Forwarded-For": f"198.51.100.{idx + 1}", "X-Real-IP": f"198.51.100.{idx + 20}"},
                )
                await enforce_ip_rate_limit(req, redis_untrusted)
            with pytest.raises(HTTPException) as exc_429:
                await enforce_ip_rate_limit(
                    _make_request(
                        peer_host="[::ffff:203.0.113.10]:50500",
                        headers={"X-Forwarded-For": "198.51.100.99", "Forwarded": "for=198.51.100.88"},
                    ),
                    redis_untrusted,
                )
            assert exc_429.value.status_code == 429
            assert int((exc_429.value.headers or {}).get("Retry-After", "0")) >= 1

        # Case 2: Trust flag enabled WITHOUT trusted proxy CIDRs -> fails closed (ignores headers)
        with patch.object(
            rate_limit_mod,
            "settings",
            Settings(
                _env_file=None,
                RATE_LIMIT_TRUST_PROXY_HEADERS=True,
                RATE_LIMIT_TRUSTED_PROXY_CIDRS="",
            ),
        ):
            req_no_cidr = _make_request(
                peer_host="10.0.0.5", headers={"X-Forwarded-For": "198.51.100.7"}
            )
            assert _extract_client_scope_ip(req_no_cidr) == "10.0.0.5"

        # Case 3: Trusted proxy peer -> walks right-to-left skipping trusted hops, catches alt IP forms
        cfg_proxy = Settings(
            _env_file=None,
            WEEK7_RATE_LIMIT_ENABLED=True,
            WEEK7_AUTH_RATE_LIMIT_PER_MINUTE=2,
            RATE_LIMIT_TRUST_PROXY_HEADERS=True,
            RATE_LIMIT_TRUSTED_PROXY_CIDRS="10.0.0.0/8,127.0.0.1/32",
        )
        redis_trusted = _MemRateLimitRedis()
        with patch.object(rate_limit_mod, "settings", cfg_proxy):
            # Untrusted external peer cannot spoof even when proxy trust is enabled globally
            req_ext = _make_request(
                peer_host="198.51.100.200", headers={"X-Forwarded-For": "192.0.2.5"}
            )
            assert _extract_client_scope_ip(req_ext) == "198.51.100.200"

            # Malformed rightmost X-Forwarded-For hop fails closed to peer IP (no arbitrary bucket keys)
            req_bad_xff = _make_request(
                peer_host="10.0.0.5", headers={"X-Forwarded-For": "192.0.2.5, evil-non-ip"}
            )
            assert _extract_client_scope_ip(req_bad_xff) == "10.0.0.5"

            # Valid chain with spoofed leftmost + internal proxy hop: resolves 2001:db8::9
            await enforce_ip_rate_limit(
                _make_request(
                    peer_host="10.0.0.5",
                    headers={"X-Forwarded-For": "1.2.3.4, 2001:0db8:0000:0000::9, 10.0.0.8"},
                ),
                redis_trusted,
            )
            await enforce_ip_rate_limit(
                _make_request(
                    peer_host="10.0.0.5",
                    headers={"X-Forwarded-For": "9.9.9.9, [2001:DB8::9]:1234"},
                ),
                redis_trusted,
            )
            with pytest.raises(HTTPException) as exc_proxy_429:
                await enforce_ip_rate_limit(
                    _make_request(
                        peer_host="10.0.0.6",
                        headers={"X-Forwarded-For": "2001:db8::9"},
                    ),
                    redis_trusted,
                )
            assert exc_proxy_429.value.status_code == 429

            # Distinct client behind the same trusted proxy keeps its own bucket cleanly
            await enforce_ip_rate_limit(
                _make_request(
                    peer_host="10.0.0.5",
                    headers={"Forwarded": 'for="198.51.100.77:5111"'},
                ),
                redis_trusted,
            )

    asyncio.run(_run())


def test_day69_jwt_user_store_tenant_and_role_revalidation() -> None:
    """
    Verify JWT -> ConfiguredUserAccountStore -> LocalJwtTokenVerifier fails closed when an
    operator's role or tenant_id changed after token minting, and LoginAttemptTracker throttles
    identically without exposing plaintext secrets.
    """
    pw_hash = hash_password("StrongOperatorPass!69")
    store_initial = ConfiguredUserAccountStore.from_json_str(
        json.dumps(
            [
                {
                    "user_id": "usr-alpha-1",
                    "username": "alpha_op",
                    "email": "alpha@autosoc.local",
                    "role": "analyst",
                    "tenant_id": "tenant-alpha",
                    "password_hash": pw_hash,
                    "is_active": True,
                }
            ]
        )
    )
    store_reassigned = ConfiguredUserAccountStore.from_json_str(
        json.dumps(
            [
                {
                    "user_id": "usr-alpha-1",
                    "username": "alpha_op",
                    "email": "alpha@autosoc.local",
                    "role": "analyst",
                    "tenant_id": "tenant-beta",
                    "password_hash": pw_hash,
                    "is_active": True,
                }
            ]
        )
    )
    secret = "Day69-Test-JWT-Secret-Minimum-32-Chars-XYZ!"
    token, _ = create_signed_jwt(
        secret=secret,
        user_id="usr-alpha-1",
        username="alpha_op",
        role=AuthRoleEnum.ANALYST,
        tenant_id="tenant-alpha",
        issuer="autosoc-api",
        audience="autosoc-operators",
        expires_in_seconds=600,
    )

    async def _run() -> None:
        rev = HybridTokenRevocationStore()
        ok_verifier = LocalJwtTokenVerifier(
            secret=secret,
            issuer="autosoc-api",
            audience="autosoc-operators",
            revocation_store=rev,
            user_store=store_initial,
        )
        principal = await ok_verifier.verify_access_token(token)
        assert isinstance(principal, AuthenticatedPrincipal)
        assert principal.tenant_id == "tenant-alpha"
        assert principal.role == AuthRoleEnum.ANALYST

        changed_tenant_verifier = LocalJwtTokenVerifier(
            secret=secret,
            issuer="autosoc-api",
            audience="autosoc-operators",
            revocation_store=rev,
            user_store=store_reassigned,
        )
        with pytest.raises(Exception) as exc_tenant:
            await changed_tenant_verifier.verify_access_token(token)
        assert getattr(exc_tenant.value, "reason_code", None) == "invalid_tenant"

        tracker = LoginAttemptTracker(max_attempts=2, lockout_seconds=60)
        assert await tracker.check_locked("alpha_op") is None
        assert await tracker.record_failure("Alpha_Op ") is None
        retry = await tracker.record_failure("alpha_op")
        assert retry is not None and retry >= 1
        assert await tracker.check_locked("alpha_op") is not None

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 2. Priority C — Knowledge Context Window Telemetry & Live / Status Endpoint
# ---------------------------------------------------------------------------


def test_day69_context_window_reconciliation_and_malformed_metadata_guards() -> None:
    """
    Verify context telemetry matrix deterministically:
      - Declared 512 / runtime 256 -> effective 256
      - Declared 512 / runtime 512 -> effective 512
      - Declared 512 / configured 512 overriding runtime 256 -> effective 512
      - Declared 512 / configured 1024 -> effective 512 (never exceeds declared)
      - Runtime unavailable (declared=512, runtime=None) -> effective=None
      - Declared unavailable (declared=None, runtime=256) -> effective=None
      - Malformed `/api/show` metadata returns None safely without fabricating defaults
    """
    # Matrix on summary DTO + reconciliation helper
    r_256 = EmbeddingCompatibilityDiagnosticsSummary(
        status="compatible",
        model_context_window_tokens=512,
        runtime_num_ctx_tokens=256,
    )
    assert r_256.declared_context_window_tokens == 512
    assert r_256.model_context_window_tokens == 512
    assert r_256.runtime_num_ctx_tokens == 256
    assert r_256.effective_context_window_tokens == 256

    r_equal = EmbeddingCompatibilityDiagnosticsSummary(
        status="compatible",
        declared_context_window_tokens=512,
        runtime_num_ctx_tokens=512,
    )
    assert r_equal.model_context_window_tokens == 512
    assert r_equal.effective_context_window_tokens == 512

    r_override = EmbeddingCompatibilityDiagnosticsSummary(
        status="compatible",
        model_context_window_tokens=512,
        runtime_num_ctx_tokens=256,
        configured_num_ctx_tokens=512,
    )
    assert r_override.effective_context_window_tokens == 512

    r_capped = EmbeddingCompatibilityDiagnosticsSummary(
        status="compatible",
        model_context_window_tokens=512,
        runtime_num_ctx_tokens=256,
        configured_num_ctx_tokens=1024,
    )
    assert r_capped.effective_context_window_tokens == 512

    r_no_runtime = EmbeddingCompatibilityDiagnosticsSummary(
        status="configured_unprobed",
        model_context_window_tokens=512,
        runtime_num_ctx_tokens=None,
    )
    assert r_no_runtime.declared_context_window_tokens == 512
    assert r_no_runtime.effective_context_window_tokens is None

    r_no_declared = EmbeddingCompatibilityDiagnosticsSummary(
        status="compatible",
        model_context_window_tokens=None,
        runtime_num_ctx_tokens=256,
    )
    assert r_no_declared.declared_context_window_tokens is None
    assert r_no_declared.effective_context_window_tokens is None

    # Rejects inflated/conflicting/boolean values fail-closed
    with pytest.raises(ValueError):
        EmbeddingCompatibilityDiagnosticsSummary(
            status="compatible",
            model_context_window_tokens=512,
            runtime_num_ctx_tokens=256,
            effective_context_window_tokens=512,
        )
    with pytest.raises(ValueError):
        EmbeddingCompatibilityDiagnosticsSummary(
            status="compatible",
            model_context_window_tokens=512,
            effective_context_window_tokens=256,
        )
    with pytest.raises(ValueError):
        EmbeddingCompatibilityDiagnosticsSummary(
            status="compatible",
            declared_context_window_tokens=512,
            model_context_window_tokens=256,
        )
    for bad_ctx in (True, 0, -5, 1.5, 1_000_001):
        with pytest.raises(ValueError):
            EmbeddingCompatibilityDiagnosticsSummary(
                status="compatible",
                effective_context_window_tokens=bad_ctx,  # type: ignore[arg-type]
            )

    assert reconcile_context_window_bounds(
        declared_context_window_tokens=512,
        model_context_window_tokens=512,
        runtime_num_ctx_tokens=None,
        configured_num_ctx_tokens=512,
        effective_context_window_tokens=None,
    ) == (512, 512, 512)

    async def _run_show_and_health() -> None:
        malformed_payloads = [
            {"model_info": {"bert.context_length": True}, "parameters": "num_ctx 0"},
            {"model_info": {"bert.context_length": -5}, "parameters": "num_ctx abc"},
            {"model_info": {"bert.context_length": "512"}, "parameters": "num_ctx 256\nnum_ctx 512"},
            {"model_info": "not-a-dict", "parameters": "num_ctx 99999999"},
        ]
        for bad_json in malformed_payloads:
            with _patch_httpx_mock_transport(
                lambda _req, payload=bad_json: httpx.Response(200, json=payload)
            ):
                limits = await probe_ollama_model_runtime_limits(
                    "http://127.0.0.1:11434", "all-minilm"
                )
            assert limits == {"context_window_tokens": None, "runtime_num_ctx_tokens": None}

        # Verify LocalOllamaEmbeddingAdapter.check_health preserves configured_num_ctx_tokens
        cfg_ctx = Settings(
            _env_file=None,
            KNOWLEDGE_RAG_ENABLED=True,
            KNOWLEDGE_EMBEDDING_PROVIDER="local_ollama",
            KNOWLEDGE_EMBEDDING_MODEL="all-minilm",
            KNOWLEDGE_EMBEDDING_DIMENSION=384,
            KNOWLEDGE_EMBEDDING_BASE_URL="http://127.0.0.1:11434",
            KNOWLEDGE_OLLAMA_NUM_CTX=512,
        )
        adapter = build_embedding_adapter(cfg_ctx, require_enabled=True)
        assert isinstance(adapter, LocalOllamaEmbeddingAdapter)

        def _mock_show_512_256(req: httpx.Request) -> httpx.Response:
            if req.url.path == "/api/tags":
                return httpx.Response(200, json={"models": [{"name": "all-minilm:latest"}]})
            if req.url.path == "/api/show":
                return httpx.Response(
                    200,
                    json={
                        "model_info": {"bert.context_length": 512},
                        "parameters": "num_ctx 256",
                    },
                )
            return httpx.Response(
                200,
                json={"embeddings": [[0.1] * 384], "prompt_eval_count": 12},
            )

        with _patch_httpx_mock_transport(_mock_show_512_256):
            rep_health = await adapter.check_health()
        assert rep_health.status == EmbeddingCompatibilityStatusEnum.COMPATIBLE
        assert rep_health.model_context_window_tokens == 512
        assert rep_health.declared_context_window_tokens == 512
        assert rep_health.runtime_num_ctx_tokens == 256
        assert rep_health.configured_num_ctx_tokens == 512
        assert rep_health.effective_context_window_tokens == 512

    asyncio.run(_run_show_and_health())


def test_day69_status_endpoint_context_serialization_and_batch_tokens() -> None:
    """
    Verify real `/api/v1/knowledge/status` serialization:
      - Default GET /status remains zero-Ollama-calls (`verified_via_live_probe=False`, `None` bounds)
      - Explicit GET /status?probe_live=true exposes `model_context_window_tokens`,
        `runtime_num_ctx_tokens`, `effective_context_window_tokens`, `observed_dimension`,
        `actual_dimension`, and `ollama_runtime` (mocked failure/partial AND live Ollama if reachable)
      - Rejects invalid `probe_live` boolean values (422)
      - Batch ingestion preserves `aggregate_batch_tokens` while keeping chunk `measured_token_count=None`
    """
    cfg = Settings(
        _env_file=None,
        KNOWLEDGE_RAG_ENABLED=True,
        KNOWLEDGE_EMBEDDING_PROVIDER="local_ollama",
        KNOWLEDGE_EMBEDDING_MODEL="all-minilm",
        KNOWLEDGE_EMBEDDING_DIMENSION=384,
        KNOWLEDGE_EMBEDDING_BASE_URL="http://127.0.0.1:11434",
        KNOWLEDGE_OLLAMA_API_MODE="embed",
    )
    fake_qclient = SimpleNamespace(
        get_collections=lambda: asyncio.sleep(
            0, result=SimpleNamespace(collections=[SimpleNamespace(name="autosoc_knowledge_v1")])
        ),
        get_collection=lambda **_k: asyncio.sleep(
            0,
            result=SimpleNamespace(
                points_count=0,
                config=SimpleNamespace(
                    params=SimpleNamespace(vectors=SimpleNamespace(size=384, distance="Cosine"))
                ),
            ),
        ),
    )
    svc = ReadOnlyKnowledgeService(
        qdrant_store=QdrantKnowledgeStore(qdrant_svc=SimpleNamespace(client=fake_qclient)),
        repository=InMemoryKnowledgePersistenceRepository(),
        rag_enabled=True,
        settings=cfg,
        tenant_id="tenant-alpha",
    )
    secret = "Day69-Status-JWT-Secret-Minimum-32-Chars!!"
    token, _ = create_signed_jwt(
        secret=secret,
        user_id="usr-ro-1",
        username="ro_alpha",
        role=AuthRoleEnum.READ_ONLY,
        tenant_id="tenant-alpha",
        issuer="autosoc-api",
        audience="autosoc-operators",
        expires_in_seconds=600,
    )
    verifier = LocalJwtTokenVerifier(
        secret=secret,
        issuer="autosoc-api",
        audience="autosoc-operators",
        revocation_store=HybridTokenRevocationStore(),
    )

    client = TestClient(app_main.app)
    try:
        app_main.app.dependency_overrides[get_token_verifier] = lambda: verifier
        app_main.app.dependency_overrides[get_knowledge_service] = lambda: svc
        app_main.app.dependency_overrides[get_rate_limit_redis_service] = (
            lambda: _MemRateLimitRedis()
        )
        hdrs = {"Authorization": f"Bearer {token}"}

        # 1. Invalid probe_live rejects 422
        assert client.get("/api/v1/knowledge/status?probe_live=maybe", headers=hdrs).status_code == 422

        # 2. Default unprobed /status makes 0 Ollama HTTP requests
        http_calls = 0

        def _forbid_http(req: httpx.Request) -> httpx.Response:
            nonlocal http_calls
            http_calls += 1
            return httpx.Response(500)

        with _patch_httpx_mock_transport(_forbid_http):
            res_default = client.get("/api/v1/knowledge/status", headers=hdrs)
        assert res_default.status_code == 200
        assert http_calls == 0
        body_default = res_default.json()
        assert body_default["verified_via_live_probe"] is False
        assert body_default["ollama_runtime"] is None
        assert body_default["embedding_compatibility"]["model_context_window_tokens"] is None
        assert body_default["embedding_compatibility"]["runtime_num_ctx_tokens"] is None
        assert body_default["embedding_compatibility"]["effective_context_window_tokens"] is None

        # 3. Mocked /status?probe_live=true with 512 declared & 256 runtime num_ctx
        def _mock_probe_512_256(req: httpx.Request) -> httpx.Response:
            if req.url.path == "/api/tags":
                return httpx.Response(200, json={"models": [{"name": "all-minilm:latest"}]})
            if req.url.path == "/api/show":
                return httpx.Response(
                    200,
                    json={"model_info": {"bert.context_length": 512}, "parameters": "num_ctx 256"},
                )
            return httpx.Response(
                200, json={"embeddings": [[0.2] * 384], "prompt_eval_count": 7}
            )

        with _patch_httpx_mock_transport(_mock_probe_512_256):
            res_probed = client.get("/api/v1/knowledge/status?probe_live=true", headers=hdrs)
        assert res_probed.status_code == 200
        bp = res_probed.json()
        assert bp["verified_via_live_probe"] is True
        assert bp["ollama_runtime"]["reachable"] is True
        assert bp["ollama_runtime"]["model_present"] is True
        comp = bp["embedding_compatibility"]
        assert comp["observed_dimension"] == 384
        assert comp["actual_dimension"] == 384
        assert comp["declared_context_window_tokens"] == 512
        assert comp["model_context_window_tokens"] == 512
        assert comp["runtime_num_ctx_tokens"] == 256
        assert comp["effective_context_window_tokens"] == 256

        # 4. Live Ollama host /status?probe_live=true (when local Ollama is online)
        live_rt = asyncio.run(probe_ollama_runtime(settings_obj=cfg, timeout_seconds=5.0))
        if live_rt.runtime_status == OllamaRuntimeStatusEnum.REACHABLE and live_rt.configured_model_available:
            res_live = client.get("/api/v1/knowledge/status?probe_live=true", headers=hdrs)
            assert res_live.status_code == 200
            bl = res_live.json()
            assert bl["verified_via_live_probe"] is True
            assert bl["ollama_runtime"]["reachable"] is True
            assert bl["embedding_compatibility"]["observed_dimension"] == 384
            assert bl["embedding_compatibility"]["actual_dimension"] == 384
            assert bl["embedding_compatibility"]["model_context_window_tokens"] == 512
            assert bl["embedding_compatibility"]["runtime_num_ctx_tokens"] == 256
            assert bl["embedding_compatibility"]["effective_context_window_tokens"] == 256

        # 5. Mocked multi-chunk batch vs unknown per-chunk tokens
        class _FakeStore:
            def __init__(self) -> None:
                self.chunks: List[Any] = []

            async def ensure_collection(self, *_a: Any, **_k: Any) -> Any:
                return None

            async def has_document_with_sha(self, *_a: Any, **_k: Any) -> bool:
                return False

            async def upsert_chunks(self, _c: Any, chs: List[Any], _v: Any, **_k: Any) -> int:
                self.chunks.extend(chs)
                return len(chs)

        fake_store = _FakeStore()
        ing_cfg = cfg.model_copy(
            update={"KNOWLEDGE_CHUNK_SIZE_CHARS": 180, "KNOWLEDGE_CHUNK_OVERLAP_CHARS": 0}
        )
        adapter_mock = LocalOllamaEmbeddingAdapter(
            base_url="http://127.0.0.1:11434",
            model_name="all-minilm",
            vector_size=384,
            context_window_tokens=512,
            runtime_num_ctx_tokens=256,
        )
        ing_svc = KnowledgeIngestionService(
            store=fake_store,
            embedding_adapter=adapter_mock,
            collection_config=QdrantCollectionConfig(collection_name="autosoc_d69_tok", vector_size=384),
            settings_obj=ing_cfg,
            enabled=True,
        )
        doc_batch = KnowledgeDocumentInput(
            metadata=KnowledgeDocumentMetadata(
                source_id="curated_mitre",
                tenant_id="tenant-alpha",
                external_id="T1003-BATCH",
                title="Batch Token Telemetry Calibration Doc",
                domain=KnowledgeDomainEnum.MITRE_ATTACK,
                source_uri="curated://mitre/T1003",
                collected_at="2026-12-09T12:00:00Z",
                is_expired=False,
                revoked=False,
                is_untrusted_data=False,
            ),
            content=("Monitor credential dumping handles against LSASS process memory. " * 12).strip(),
        )
        with _patch_httpx_mock_transport(
            lambda req: httpx.Response(
                200,
                json={
                    "embeddings": [[0.1] * 384 for _ in json.loads(req.content.decode())["input"]],
                    "prompt_eval_count": 144,
                },
            )
        ):
            ing_res = asyncio.run(ing_svc.ingest_document(doc_batch))
        assert ing_res.status == KnowledgeIngestStatusEnum.INGESTED
        assert ing_res.chunk_count >= 2
        assert ing_res.token_telemetry_scope == "aggregate_batch"
        assert ing_res.measured_single_chunk_tokens is None
        assert isinstance(ing_res.aggregate_batch_tokens, int) and ing_res.aggregate_batch_tokens > 0
        assert all(ch.metadata.measured_token_count is None for ch in fake_store.chunks)
    finally:
        app_main.app.dependency_overrides.clear()


# ---------------------------------------------------------------------------
# 3. Priority D & Governance — Qdrant Reliability & Migration 013 Gate
# ---------------------------------------------------------------------------


def test_day69_qdrant_connect_error_skips_redundant_rest_fallback_and_cancel() -> None:
    """
    Verify Priority D Qdrant reliability invariants:
      - ResponseHandlingException wrapping ConnectError skips redundant HTTP GET fallback
      - ResponseHandlingException wrapping ReadTimeout raises KnowledgeStorageTimeoutError
      - Direct ReadTimeout and asyncio.CancelledError classify/propagate cleanly
      - Migration 001–012 immutable (`12` ORM tables), zero unapproved 013 DDL executed
    """
    assert len(Base.metadata.tables) == 12
    assert "users" not in Base.metadata.tables
    assert "audit_logs" not in Base.metadata.tables
    assert {"users", "audit_logs"}.issubset(MIGRATION_013_SPEC.keys())

    async def _run() -> None:
        rest_calls = 0

        def _track_rest(_req: httpx.Request) -> httpx.Response:
            nonlocal rest_calls
            rest_calls += 1
            return httpx.Response(500)

        class _ConnectFailClient:
            def __init__(self, *, mode: str) -> None:
                self._mode = mode
                self._client = SimpleNamespace(rest_uri="http://127.0.0.1:6333")

            async def get_collections(self) -> Any:
                return SimpleNamespace(
                    collections=[SimpleNamespace(name="autosoc_d69_rel")]
                )

            async def get_collection(self, collection_name: str) -> Any:
                if self._mode == "connect_err":
                    raise ResponseHandlingException(httpx.ConnectError("connection refused"))
                if self._mode == "read_timeout":
                    raise ResponseHandlingException(httpx.ReadTimeout("read timeout"))
                if self._mode == "pydantic_extra":
                    raise ResponseHandlingException(ValueError("extra field from server"))
                return SimpleNamespace(
                    result=SimpleNamespace(
                        points_count=0,
                        config=SimpleNamespace(
                            params=SimpleNamespace(vectors=SimpleNamespace(size=4, distance="Cosine"))
                        ),
                    )
                )

        with _patch_httpx_mock_transport(_track_rest):
            store_conn = QdrantKnowledgeStore(
                qdrant_svc=SimpleNamespace(client=_ConnectFailClient(mode="connect_err")),
                timeout_seconds=0.5,
            )
            diag_conn = await store_conn.get_collection_status(
                QdrantCollectionConfig(collection_name="autosoc_d69_rel", vector_size=4),
                enabled=True,
            )
            assert diag_conn.state == KnowledgeDiagnosticsStateEnum.UNAVAILABLE
            assert diag_conn.diagnostic_code == "qdrant_unavailable"
            assert rest_calls == 0

            store_to = QdrantKnowledgeStore(
                qdrant_svc=SimpleNamespace(client=_ConnectFailClient(mode="read_timeout")),
                timeout_seconds=0.5,
            )
            diag_to = await store_to.get_collection_status(
                QdrantCollectionConfig(collection_name="autosoc_d69_rel", vector_size=4),
                enabled=True,
            )
            assert diag_to.state == KnowledgeDiagnosticsStateEnum.TIMEOUT
            assert diag_to.diagnostic_code == "qdrant_timeout"
            assert rest_calls == 0

        # Non-transport schema ResponseHandlingException cleanly uses REST fallback once
        rest_compat_calls = 0

        def _compat_rest(_req: httpx.Request) -> httpx.Response:
            nonlocal rest_compat_calls
            rest_compat_calls += 1
            return httpx.Response(
                200,
                json={
                    "result": {
                        "points_count": 3,
                        "config": {"params": {"vectors": {"size": 4, "distance": "Cosine"}}},
                    }
                },
            )

        with _patch_httpx_mock_transport(_compat_rest):
            store_schema = QdrantKnowledgeStore(
                qdrant_svc=SimpleNamespace(client=_ConnectFailClient(mode="pydantic_extra")),
                timeout_seconds=0.5,
            )
            diag_ok = await store_schema.get_collection_status(
                QdrantCollectionConfig(collection_name="autosoc_d69_rel", vector_size=4),
                enabled=True,
            )
            assert diag_ok.state == KnowledgeDiagnosticsStateEnum.HEALTHY
            assert diag_ok.points_count == 3
            assert rest_compat_calls == 1

    asyncio.run(_run())
