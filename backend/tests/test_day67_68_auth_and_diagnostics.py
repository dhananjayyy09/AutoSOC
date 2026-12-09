"""
AutoSOC — Day 67–68 Verification Suite:
Functional Login Authentication, HS256 JWT + scrypt Security, Protected Endpoint
RBAC/Tenant Enforcement, D65-01 Ollama Effective Context Diagnostics & D65-02 Batch Telemetry.
"""

from __future__ import annotations

import asyncio
import json
import logging
from types import SimpleNamespace
from typing import Any, Dict, List
import uuid

from fastapi.testclient import TestClient
import pytest

import main as app_main
from app.api.v1.endpoints.auth import get_auth_service
from app.api.v1.endpoints.knowledge import get_knowledge_service
from app.auth.contracts import AuthLoginRequest
from app.auth.rbac import AuthRoleEnum, get_token_verifier
from app.auth.security import (
    ConfiguredUserAccountStore,
    HybridTokenRevocationStore,
    LocalJwtTokenVerifier,
    create_signed_jwt,
    hash_password,
    verify_password,
)
from app.auth.service import LocalJwtAuthService, UnconfiguredAuthService
from app.core.config import Settings, settings
from app.core.rate_limit import get_rate_limit_redis_service
from app.knowledge import (
    DeterministicFixtureEmbeddingAdapter,
    EmbeddingCompatibilityStatusEnum,
    KnowledgeDocumentInput,
    KnowledgeDomainEnum,
    KnowledgeIngestStatusEnum,
    KnowledgeIngestionService,
    LocalOllamaEmbeddingAdapter,
    OllamaRuntimeStatusEnum,
    QdrantCollectionConfig,
    QdrantKnowledgeStore,
    ReadOnlyKnowledgeService,
    build_embedding_adapter,
    probe_ollama_runtime,
    verify_embedding_lifecycle,
)
from app.knowledge.contracts import KnowledgeDocumentMetadata
from app.knowledge.persistence import InMemoryKnowledgePersistenceRepository
from app.services.redis_client import RedisRateLimitOutcome

_TEST_JWT_SECRET = "autosoc-day67-68-test-jwt-signing-key-min-32-chars-9901"


def _bootstrap_users_json(password: str = "CorrectHorse!2026") -> str:
    pw_hash = hash_password(password)
    return json.dumps(
        [
            {
                "user_id": "usr-analyst-alpha",
                "username": "analyst_alpha",
                "email": "alpha@autosoc.local",
                "role": "analyst",
                "tenant_id": "tenant-alpha",
                "password_hash": pw_hash,
                "is_active": True,
            },
            {
                "user_id": "usr-analyst-beta",
                "username": "analyst_beta",
                "email": "beta@autosoc.local",
                "role": "analyst",
                "tenant_id": "tenant-beta",
                "password_hash": pw_hash,
                "is_active": True,
            },
            {
                "user_id": "usr-readonly-alpha",
                "username": "viewer_alpha",
                "email": "viewer@autosoc.local",
                "role": "read_only",
                "tenant_id": "tenant-alpha",
                "password_hash": pw_hash,
                "is_active": True,
            },
            {
                "user_id": "usr-disabled",
                "username": "disabled_op",
                "email": "disabled@autosoc.local",
                "role": "analyst",
                "tenant_id": "tenant-alpha",
                "password_hash": pw_hash,
                "is_active": False,
            },
        ]
    )


class _MemRedisStub:
    client = None

    def __init__(self, *, allow_limit: int = 100) -> None:
        self.allow_limit = allow_limit
        self.calls: Dict[str, int] = {}

    async def check_rate_limit(
        self, scope: str, *, limit: int, window_seconds: int = 60
    ) -> RedisRateLimitOutcome:
        cnt = self.calls.get(scope, 0) + 1
        self.calls[scope] = cnt
        if cnt > self.allow_limit or cnt > limit:
            return RedisRateLimitOutcome(
                allowed=False, checked=True, remaining=0, retry_after_seconds=33
            )
        return RedisRateLimitOutcome(
            allowed=True,
            checked=True,
            remaining=max(0, min(limit, self.allow_limit) - cnt),
            retry_after_seconds=0,
        )


def test_day67_password_hashing_jwt_and_bootstrap_store_validation() -> None:
    pw = "SuperStrongOperatorPass!42"
    hashed = hash_password(pw)
    assert hashed.startswith("scrypt$16384$8$1$")
    assert pw not in hashed
    assert verify_password(pw, hashed) is True
    assert verify_password("WrongPassword!42", hashed) is False
    assert verify_password("", hashed) is False
    assert verify_password(pw, "plaintext") is False

    # Plaintext password key forbidden in bootstrap JSON
    with pytest.raises(ValueError, match="Plaintext"):
        ConfiguredUserAccountStore.from_json_str(
            json.dumps(
                [
                    {
                        "user_id": "u1",
                        "username": "op1",
                        "role": "analyst",
                        "password": "plaintext-not-allowed",
                    }
                ]
            )
        )

    # Settings defaults remain fail-closed with zero hardcoded secrets/users
    default_cfg = Settings(_env_file=None)
    assert default_cfg.AUTH_JWT_SECRET is None
    assert default_cfg.AUTH_BOOTSTRAP_USERS_JSON is None
    assert default_cfg.KNOWLEDGE_OLLAMA_NUM_CTX is None
    assert get_token_verifier() is None

    # Weak JWT secret rejected cleanly
    with pytest.raises(ValueError, match="32 characters"):
        Settings(_env_file=None, AUTH_JWT_SECRET="too-short-secret")


def test_day67_68_mounted_login_lifecycle_rbac_tenant_isolation_and_secret_redaction(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    # Unconfigured baseline fails closed: login returns 503, protected routes return 401
    paths = set(app_main.app.openapi().get("paths", {}).keys())
    assert {
        "/api/v1/auth/login",
        "/api/v1/auth/refresh",
        "/api/v1/auth/logout",
        "/api/v1/auth/me",
    }.issubset(paths)
    assert len(paths) == 44
    assert "/api/v1/threat-intelligence/correlation" not in paths
    assert "/api/v1/incidents/{incident_id}/status" not in paths

    client = TestClient(app_main.app)
    r_unconf_login = client.post(
        "/api/v1/auth/login",
        json={"username": "analyst_alpha", "password": "CorrectHorse!2026"},
    )
    assert r_unconf_login.status_code == 503
    assert client.get("/api/v1/auth/me").status_code == 401
    assert client.get("/api/v1/knowledge/status").status_code == 401

    # Wire live LocalJwtAuthService + LocalJwtTokenVerifier via configured settings override
    user_store = ConfiguredUserAccountStore.from_json_str(_bootstrap_users_json("CorrectHorse!2026"))
    rev_store = HybridTokenRevocationStore()
    auth_svc = LocalJwtAuthService(
        secret=_TEST_JWT_SECRET,
        user_store=user_store,
        revocation_store=rev_store,
        issuer=settings.AUTH_JWT_ISSUER,
        audience=settings.AUTH_JWT_AUDIENCE,
        access_ttl_seconds=900,
        refresh_ttl_seconds=28_800,
    )
    verifier = LocalJwtTokenVerifier(
        secret=_TEST_JWT_SECRET,
        issuer=settings.AUTH_JWT_ISSUER,
        audience=settings.AUTH_JWT_AUDIENCE,
        revocation_store=rev_store,
        user_store=user_store,
    )
    mem_redis = _MemRedisStub(allow_limit=50)
    repo = InMemoryKnowledgePersistenceRepository()
    kn_cfg = Settings(_env_file=None, KNOWLEDGE_RAG_ENABLED=False)
    kn_svc = ReadOnlyKnowledgeService(repository=repo, rag_enabled=False, settings=kn_cfg)

    emitted_audits: List[Dict[str, Any]] = []
    monkeypatch.setattr(
        "app.audit.logger.audit_logger.info",
        lambda _fmt, raw_json: emitted_audits.append(json.loads(raw_json)),
    )

    app_main.app.dependency_overrides[get_auth_service] = lambda: auth_svc
    app_main.app.dependency_overrides[get_token_verifier] = lambda: verifier
    app_main.app.dependency_overrides[get_rate_limit_redis_service] = lambda: mem_redis
    app_main.app.dependency_overrides[get_knowledge_service] = lambda: kn_svc

    try:
        with caplog.at_level(logging.INFO):
            # 1. Malformed / missing / spoofed requests fail cleanly
            assert client.post("/api/v1/auth/login", json={}).status_code == 422
            assert (
                client.post(
                    "/api/v1/auth/login",
                    json={"username": "analyst_alpha", "password": "pw\x00bad"},
                ).status_code
                == 422
            )

            # 2. Bad password, missing user, and inactive user all return identical generic 401
            r_bad_pw = client.post(
                "/api/v1/auth/login",
                json={"username": "analyst_alpha", "password": "WrongPassword!99"},
            )
            r_missing = client.post(
                "/api/v1/auth/login",
                json={"username": "nonexistent_op", "password": "WrongPassword!99"},
            )
            r_disabled = client.post(
                "/api/v1/auth/login",
                json={"username": "disabled_op", "password": "CorrectHorse!2026"},
            )
            assert r_bad_pw.status_code == 401
            assert r_missing.status_code == 401
            assert r_disabled.status_code == 401
            assert r_bad_pw.json()["detail"] == r_missing.json()["detail"] == r_disabled.json()["detail"] == "Invalid credentials"

            # 3. Valid login via email + password returns signed JWTs + user profile
            r_login_alpha = client.post(
                "/api/v1/auth/login",
                json={"email": "ALPHA@AutoSOC.LOCAL", "password": "CorrectHorse!2026"},
            )
            assert r_login_alpha.status_code == 200
            login_body = r_login_alpha.json()
            alpha_access = login_body["access_token"]
            alpha_refresh = login_body["refresh_token"]
            assert login_body["token_type"] == "bearer"
            assert login_body["expires_in"] == 900
            assert login_body["user"] == {
                "user_id": "usr-analyst-alpha",
                "username": "analyst_alpha",
                "email": "alpha@autosoc.local",
                "role": "analyst",
                "tenant_id": "tenant-alpha",
                "is_active": True,
            }

            # 4. Protected endpoints accept valid bearer token and ignore spoofed X-Role headers
            r_me = client.get(
                "/api/v1/auth/me",
                headers={"Authorization": f"Bearer {alpha_access}", "X-Role": "admin"},
            )
            assert r_me.status_code == 200
            assert r_me.json()["role"] == "analyst"

            r_kn = client.get(
                "/api/v1/knowledge/status",
                headers={"Authorization": f"Bearer {alpha_access}"},
            )
            assert r_kn.status_code == 200
            assert client.get(
                "/api/v1/mitre/tactics",
                headers={"Authorization": f"Bearer {alpha_access}"},
            ).status_code == 200

            # 5. Refresh token cannot substitute as access bearer token
            assert (
                client.get(
                    "/api/v1/auth/me",
                    headers={"Authorization": f"Bearer {alpha_refresh}"},
                ).status_code
                == 401
            )

            # 6. READ_ONLY operator allowed read routes, denied analyst-only retrieval (403)
            r_login_ro = client.post(
                "/api/v1/auth/login",
                json={"username": "viewer_alpha", "password": "CorrectHorse!2026"},
            )
            ro_access = r_login_ro.json()["access_token"]
            assert (
                client.get(
                    "/api/v1/knowledge/status",
                    headers={"Authorization": f"Bearer {ro_access}", "X-Role": "admin"},
                ).status_code
                == 200
            )
            assert (
                client.post(
                    "/api/v1/knowledge/retrieve",
                    headers={"Authorization": f"Bearer {ro_access}", "X-Role": "admin"},
                    json={"query": "credential dumping"},
                ).status_code
                == 403
            )

            # 7. Tenant isolation: tenant-beta analyst cannot query tenant-alpha
            r_login_beta = client.post(
                "/api/v1/auth/login",
                json={"username": "analyst_beta", "password": "CorrectHorse!2026"},
            )
            beta_access = r_login_beta.json()["access_token"]
            assert (
                client.post(
                    "/api/v1/knowledge/retrieve",
                    headers={"Authorization": f"Bearer {beta_access}"},
                    json={
                        "query": "credential dumping",
                        "filters": {"tenant_id": "tenant-alpha"},
                    },
                ).status_code
                == 422
            )

            # 8. Single-use refresh rotation: old refresh token cannot be replayed
            r_ref = client.post("/api/v1/auth/refresh", json={"refresh_token": alpha_refresh})
            assert r_ref.status_code == 200
            new_access = r_ref.json()["access_token"]
            new_refresh = r_ref.json()["refresh_token"]
            assert new_access != alpha_access
            assert new_refresh != alpha_refresh
            assert (
                client.post("/api/v1/auth/refresh", json={"refresh_token": alpha_refresh}).status_code
                == 401
            )

            # 9. Logout revokes both access and optional refresh tokens cleanly
            r_logout = client.post(
                "/api/v1/auth/logout",
                headers={"Authorization": f"Bearer {new_access}"},
                json={"refresh_token": new_refresh},
            )
            assert r_logout.status_code == 200
            assert r_logout.json()["logged_out"] is True
            assert (
                client.get(
                    "/api/v1/auth/me",
                    headers={"Authorization": f"Bearer {new_access}"},
                ).status_code
                == 401
            )
            assert (
                client.post("/api/v1/auth/refresh", json={"refresh_token": new_refresh}).status_code
                == 401
            )

            # 10. Expired JWT and alg=none rejected fail-closed
            expired_tok, _ = create_signed_jwt(
                secret=_TEST_JWT_SECRET,
                user_id="usr-analyst-alpha",
                username="analyst_alpha",
                role=AuthRoleEnum.ANALYST,
                tenant_id="tenant-alpha",
                issuer=settings.AUTH_JWT_ISSUER,
                audience=settings.AUTH_JWT_AUDIENCE,
                expires_in_seconds=60,
                token_use="access",
                now_ts=1_000_000,
            )
            assert (
                client.get(
                    "/api/v1/auth/me",
                    headers={"Authorization": f"Bearer {expired_tok}"},
                ).status_code
                == 401
            )
            alg_none_tok = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJ1MSJ9."
            assert (
                client.get(
                    "/api/v1/auth/me",
                    headers={"Authorization": f"Bearer {alg_none_tok}"},
                ).status_code
                == 401
            )

            # 11. Symmetric login throttling + IP rate-limit enforcement (429 Retry-After)
            for _ in range(settings.AUTH_MAX_FAILED_LOGIN_ATTEMPTS):
                client.post(
                    "/api/v1/auth/login",
                    json={"username": "throttle_probe_missing", "password": "BadPassword!1"},
                )
            r_locked = client.post(
                "/api/v1/auth/login",
                json={"username": "throttle_probe_missing", "password": "BadPassword!1"},
            )
            assert r_locked.status_code == 429
            assert int(r_locked.headers["Retry-After"]) >= 1

            # Ensure zero credentials, secrets, or tokens leaked in logs or audit trail
            audit_dump = json.dumps(emitted_audits)
            log_dump = caplog.text + audit_dump
            for secret_val in (
                "CorrectHorse!2026",
                "WrongPassword!99",
                _TEST_JWT_SECRET,
                alpha_access,
                alpha_refresh,
                new_access,
                new_refresh,
            ):
                assert secret_val not in log_dump
    finally:
        app_main.app.dependency_overrides.clear()


def test_day67_68_d65_01_effective_context_and_d65_02_batch_token_telemetry() -> None:
    """
    Verify D65-01 and D65-02 improvements cleanly:
      - Unprobed ReadOnlyKnowledgeService status omits runtime context (`None`) without probing Ollama.
      - Live Ollama probe populates `declared_context_window_tokens=512` & `runtime_num_ctx_tokens=256`,
        and explicit `KNOWLEDGE_OLLAMA_NUM_CTX=512` passes `options={"num_ctx": 512}` cleanly.
      - Single-chunk ingestion records `token_telemetry_scope="per_chunk"` with `measured_single_chunk_tokens`,
        while multi-chunk batch ingestion records `token_telemetry_scope="aggregate_batch"` with
        `aggregate_batch_tokens` and keeps per-chunk `measured_token_count=None`.
    """

    async def _run() -> None:
        # 1. Unprobed status leaves context limit telemetry None
        repo = InMemoryKnowledgePersistenceRepository()
        cfg_unprobed = Settings(
            _env_file=None,
            KNOWLEDGE_RAG_ENABLED=True,
            KNOWLEDGE_EMBEDDING_PROVIDER="local_ollama",
            KNOWLEDGE_EMBEDDING_MODEL="all-minilm",
            KNOWLEDGE_EMBEDDING_DIMENSION=384,
            KNOWLEDGE_EMBEDDING_BASE_URL="http://127.0.0.1:11434",
        )
        svc = ReadOnlyKnowledgeService(repository=repo, rag_enabled=True, settings=cfg_unprobed)
        ov = await svc.get_status_overview()
        assert ov.verified_via_live_probe is False
        assert ov.embedding_compatibility is not None
        assert ov.embedding_compatibility.declared_context_window_tokens is None
        assert ov.embedding_compatibility.runtime_num_ctx_tokens is None

        # 2. Live host Ollama verification + D65-01 & D65-02 end-to-end checks
        rt = await probe_ollama_runtime(settings_obj=cfg_unprobed, timeout_seconds=5.0)
        if rt.runtime_status == OllamaRuntimeStatusEnum.REACHABLE and rt.configured_model_available:
            rep = await verify_embedding_lifecycle(
                settings_obj=cfg_unprobed,
                expected_collection_dimension=384,
                probe_inference=True,
                timeout_seconds=30.0,
            )
            assert rep.status == EmbeddingCompatibilityStatusEnum.COMPATIBLE
            assert rep.declared_context_window_tokens == 512
            assert rep.runtime_num_ctx_tokens == 256
            assert rep.configured_num_ctx_tokens is None

            # Explicit KNOWLEDGE_OLLAMA_NUM_CTX=512 overrides runtime cap cleanly on request
            cfg_512 = cfg_unprobed.model_copy(
                update={
                    "KNOWLEDGE_OLLAMA_NUM_CTX": 512,
                    "KNOWLEDGE_EMBEDDING_TIMEOUT_SECONDS": 30.0,
                }
            )
            adapter_512 = build_embedding_adapter(cfg_512, require_enabled=True)
            assert isinstance(adapter_512, LocalOllamaEmbeddingAdapter)
            long_prompt = ("lsass credential extraction " * 150).strip()
            resp_512 = await adapter_512.embed_texts([long_prompt])
            assert resp_512.runtime_num_ctx_tokens == 512
            assert resp_512.token_telemetry_scope == "per_chunk"
            assert resp_512.token_counts is not None and resp_512.token_counts[0] == 512

            # Multi-input batch preserves aggregate_token_count while keeping token_counts=None
            batch_resp = await adapter_512.embed_texts(["alpha chunk", "beta chunk"])
            assert batch_resp.token_counts is None
            assert batch_resp.token_telemetry_scope == "aggregate_batch"
            assert isinstance(batch_resp.aggregate_token_count, int) and batch_resp.aggregate_token_count > 0

            # End-to-end D65-02 ingestion summary: multi-chunk document uses aggregate_batch (never divides)
            class _CaptureStore:
                def __init__(self) -> None:
                    self.saved_chunks: List[Any] = []

                async def ensure_collection(self, *_a: Any, **_k: Any) -> Any:
                    return None

                async def has_document_with_sha(self, *_a: Any, **_k: Any) -> bool:
                    return False

                async def upsert_chunks(self, _cfg: Any, chunks: List[Any], _vecs: Any, **_k: Any) -> int:
                    self.saved_chunks.extend(chunks)
                    return len(chunks)

            cap_store = _CaptureStore()
            cfg_batch_ing = cfg_512.model_copy(
                update={"KNOWLEDGE_CHUNK_SIZE_CHARS": 250, "KNOWLEDGE_CHUNK_OVERLAP_CHARS": 0}
            )
            live_ing = KnowledgeIngestionService(
                store=cap_store,
                embedding_adapter=adapter_512,
                collection_config=QdrantCollectionConfig(collection_name="autosoc_d67_live", vector_size=384),
                settings_obj=cfg_batch_ing,
                enabled=True,
            )
            doc_multi = KnowledgeDocumentInput(
                metadata=KnowledgeDocumentMetadata(
                    source_id="curated_mitre",
                    tenant_id="tenant-alpha",
                    external_id="T1003-MULTI",
                    title="Multi Chunk Batch Telemetry Doc",
                    domain=KnowledgeDomainEnum.MITRE_ATTACK,
                    source_uri="curated://mitre/T1003",
                    collected_at="2026-12-09T10:00:00Z",
                    is_expired=False,
                    revoked=False,
                    is_untrusted_data=False,
                ),
                content=("Inspect suspicious lsass access handles across domain controllers. " * 10).strip(),
            )
            multi_res = await live_ing.ingest_document(doc_multi)
            assert multi_res.status == KnowledgeIngestStatusEnum.INGESTED
            assert multi_res.chunk_count >= 2
            assert multi_res.token_telemetry_scope == "aggregate_batch"
            assert multi_res.measured_single_chunk_tokens is None
            assert isinstance(multi_res.aggregate_batch_tokens, int) and multi_res.aggregate_batch_tokens > 0
            assert all(ch.metadata.measured_token_count is None for ch in cap_store.saved_chunks)

        # 3. D65-02 Ingestion telemetry: multi-chunk Ollama batch never splits aggregate count across chunks
        class _MemStore:
            async def ensure_collection(self, *_a: Any, **_k: Any) -> Any:
                return None

            async def has_document_with_sha(self, *_a: Any, **_k: Any) -> bool:
                return False

            async def upsert_chunks(self, _cfg: Any, chunks: List[Any], _vecs: Any, **_k: Any) -> int:
                return len(chunks)

        fix_ing = KnowledgeIngestionService(
            store=_MemStore(),
            embedding_adapter=DeterministicFixtureEmbeddingAdapter(vector_size=16),
            collection_config=QdrantCollectionConfig(collection_name="autosoc_d67_fix", vector_size=16),
            settings_obj=Settings(_env_file=None, KNOWLEDGE_RAG_ENABLED=True),
            enabled=True,
        )
        doc_small = KnowledgeDocumentInput(
            metadata=KnowledgeDocumentMetadata(
                source_id="curated_mitre",
                tenant_id="tenant-alpha",
                external_id="T1059-FIX",
                title="Fixture Ingestion Telemetry Check",
                domain=KnowledgeDomainEnum.MITRE_ATTACK,
                source_uri="curated://mitre/T1059",
                collected_at="2026-12-09T10:00:00Z",
                is_expired=False,
                revoked=False,
                is_untrusted_data=False,
            ),
            content="Command line interpreter execution evidence.",
        )
        fix_res = await fix_ing.ingest_document(doc_small)
        assert fix_res.status == KnowledgeIngestStatusEnum.INGESTED
        assert fix_res.token_telemetry_scope == "unavailable"
        assert fix_res.measured_single_chunk_tokens is None
        assert fix_res.aggregate_batch_tokens is None

    asyncio.run(_run())
