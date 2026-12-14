"""
AutoSOC Day 46-47 Backend Verification Suite (DJ)

Verifies:
  1. Approval-independent Auth/RBAC hardening, audit fault-isolation & secret/payload
     redaction, per-user & per-IP rate limiting (429 + Retry-After + Redis outage),
     and unmounted `/api/v1/auth/*` readiness DTO/router contracts + Migration 013 spec.
  2. Incident mutation API (`PATCH /api/v1/incidents/{id}/status`) preserved unmounted
     pending Decision #8 approval.
  3. Staged Event API auth rollout (`AUTH_ENFORCE_EVENT_ROUTES=False` compatibility mode
     vs `AUTH_ENFORCE_EVENT_ROUTES=True` fail-closed/role-segregated mode).
  4. Gated Alert & Incident runtime orchestration (`WEEK7_ALERT_ORCHESTRATION_ENABLED=True`
     alongside `SIGMA_DETECTION_ENABLED=True`): Ingestion -> Normalization -> Detection ->
     DetectionResult Persistence -> AlertService -> IncidentService on isolated ephemeral PG
     and KafkaIngestionBridge, plus PG GIN FTS search & `X-01` Alert filter compatibility.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
from typing import Any, Dict, List, Optional
from uuid import uuid4

from fastapi import FastAPI
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

import main as autosoc_main  # noqa: E402
from app.alerts.models import AlertDetectionLinkRecord, AlertRecord  # noqa: E402
from app.alerts.orchestrator import AlertIncidentOrchestrationService  # noqa: E402
from app.alerts.service import AlertService  # noqa: E402
from app.api.v1.endpoints.events import get_detection_hook  # noqa: E402
from app.api.v1.router import api_v1_router  # noqa: E402
from app.audit.logger import build_audit_event_record, emit_audit_event  # noqa: E402
from app.auth.contracts import (  # noqa: E402
    MIGRATION_013_SPEC,
    AuthLoginRequest,
    AuthLoginResponse,
    AuthLogoutResponse,
    AuthProviderModeEnum,
    AuthRefreshRequest,
    AuthUserDTO,
)
from app.auth.rbac import (  # noqa: E402
    AuthenticatedPrincipal,
    AuthenticationError,
    AuthRoleEnum,
    get_event_auth_enforced,
    get_token_verifier,
)
from app.auth.service import (  # noqa: E402
    AuthServiceUnconfiguredError,
    UnconfiguredAuthService,
    build_unmounted_auth_router,
)
from app.core.config import Settings, settings  # noqa: E402
from app.core.rate_limit import get_rate_limit_redis_service  # noqa: E402
from app.db.session import get_db  # noqa: E402
from app.detection.models import DetectionResultRecord  # noqa: E402
from app.detection.result_service import DetectionResultPipelineService  # noqa: E402
from app.detection.schemas import DetectorTypeEnum  # noqa: E402
from app.detection.sigma_factory import (  # noqa: E402
    clear_app_runtime_detection_hook,
    create_sigma_engine_bundle,
    resolve_app_runtime_detection_hook,
    resolve_runtime_detection_hook,
)
from app.events.ingestion_service import IngestionService  # noqa: E402
from app.events.kafka_bridge import (  # noqa: E402
    KafkaIngestionBridge,
    build_kafka_ingestion_bridge_from_settings,
)
from app.events.kafka_contract import KafkaTopic  # noqa: E402
from app.events.models import NormalizedEvent, RawEventEnvelope  # noqa: E402
from app.events.schemas import NormalizationStatusEnum  # noqa: E402
from app.events.validation import compute_raw_hash  # noqa: E402
from app.incidents.models import IncidentRecord  # noqa: E402
from app.incidents.schemas import IncidentStatusEnum, IncidentStatusUpdateRequest  # noqa: E402
from app.incidents.service import IncidentService  # noqa: E402
from app.services.kafka_client import KafkaService  # noqa: E402
from app.services.redis_client import RedisRateLimitOutcome, RedisService  # noqa: E402
from tests.test_day34_redis_kafka_runtime import (  # noqa: E402
    FakeKafkaConsumer,
    FakeKafkaMessage,
    RecordingKafkaProducer,
)
from tests.test_day44_45_central_integration import (  # noqa: E402
    _apply_sql_files,
    _create_isolated_database,
    _drop_isolated_database,
    _ensure_isolated_pg_or_skip,
)
from tests.test_normalization_foundation import InMemoryDay7Session  # noqa: E402

_MIGRATIONS_DIR = BACKEND_ROOT / "app" / "db" / "migrations"


class _StaticTestVerifier:
    """Test-only TokenVerifierProtocol double (never shipped as production verifier)."""

    def __init__(self, token_map: Dict[str, AuthenticatedPrincipal]) -> None:
        self._tokens = dict(token_map)

    async def verify_access_token(self, token: str) -> AuthenticatedPrincipal:
        principal = self._tokens.get(token)
        if principal is None:
            raise AuthenticationError("Unknown test token", reason_code="invalid_token")
        return principal


def _default_test_tokens() -> Dict[str, AuthenticatedPrincipal]:
    return {
        "tok-readonly": AuthenticatedPrincipal(
            user_id="usr-ro-46",
            username="readonly_op",
            role=AuthRoleEnum.READ_ONLY,
            auth_method="test_harness",
            tenant_id="default",
        ),
        "tok-analyst": AuthenticatedPrincipal(
            user_id="usr-an-46",
            username="analyst_op",
            role=AuthRoleEnum.ANALYST,
            auth_method="test_harness",
            tenant_id="default",
        ),
        "tok-service": AuthenticatedPrincipal(
            user_id="usr-svc-46",
            username="sysmon_sensor_01",
            role=AuthRoleEnum.SERVICE,
            auth_method="test_harness",
            tenant_id="default",
        ),
        "tok-inactive": AuthenticatedPrincipal(
            user_id="usr-dis-46",
            username="disabled_op",
            role=AuthRoleEnum.ADMIN,
            is_active=False,
        ),
        "tok-whitespace-user": AuthenticatedPrincipal(
            user_id="usr-ws-46",
            username="bad user",
            role=AuthRoleEnum.ADMIN,
        ),
    }


def _sysmon_powershell_payload(*, host: str = "win-host-46.corp.local", extra_cmd: str = "") -> str:
    cmd = f"powershell.exe -NoP -NonI -EncodedCommand ZQBjAGgAbwA= {extra_cmd}".strip()
    return (
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
        "<System><Provider Name='Microsoft-Windows-Sysmon'/><EventID>1</EventID>"
        "<TimeCreated SystemTime='2026-12-06T06:10:00.000Z'/>"
        f"<Computer>{host}</Computer></System>"
        "<EventData>"
        "<Data Name='UtcTime'>2026-12-06 06:10:00.000</Data>"
        "<Data Name='ProcessId'>4412</Data>"
        "<Data Name='Image'>C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe</Data>"
        f"<Data Name='CommandLine'>{cmd}</Data>"
        "<Data Name='User'>CORP\\alice</Data>"
        "<Data Name='ParentImage'>C:\\Windows\\System32\\cmd.exe</Data>"
        "<Data Name='ParentProcessId'>1120</Data>"
        "</EventData></Event>"
    )


def _sysmon_benign_payload(*, host: str = "win-host-46.corp.local") -> str:
    return (
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
        "<System><Provider Name='Microsoft-Windows-Sysmon'/><EventID>1</EventID>"
        "<TimeCreated SystemTime='2026-12-06T06:10:00.000Z'/>"
        f"<Computer>{host}</Computer></System>"
        "<EventData>"
        "<Data Name='UtcTime'>2026-12-06 06:10:00.000</Data>"
        "<Data Name='ProcessId'>2210</Data>"
        "<Data Name='Image'>C:\\Windows\\explorer.exe</Data>"
        "<Data Name='CommandLine'>C:\\Windows\\explorer.exe /n</Data>"
        "<Data Name='User'>CORP\\alice</Data>"
        "<Data Name='ParentImage'>C:\\Windows\\System32\\userinit.exe</Data>"
        "<Data Name='ParentProcessId'>900</Data>"
        "</EventData></Event>"
    )


def _envelope_dict(source_type: str, raw_payload: str, sensor_tag: str = "day46") -> Dict[str, Any]:
    return {
        "ingestion_id": str(uuid4()),
        "source_type": source_type,
        "sensor_id": f"sensor-{sensor_tag}",
        "ingest_time": "2026-12-06T06:11:00.000Z",
        "raw_hash": compute_raw_hash(raw_payload),
        "raw_payload": raw_payload,
    }


# ---------------------------------------------------------------------------
# 1. Config Defaults, Auth DTOs, Readiness Contracts & Migration 013 Design
# ---------------------------------------------------------------------------


def test_day46_config_defaults_and_unmounted_production_routes() -> None:
    cfg = Settings(_env_file=None)
    assert cfg.SIGMA_DETECTION_ENABLED is False
    assert cfg.WEEK7_ALERT_ORCHESTRATION_ENABLED is False
    assert cfg.AUTH_ENFORCE_EVENT_ROUTES is False
    assert cfg.WEEK7_AUTH_RATE_LIMIT_PER_MINUTE == 10
    assert get_token_verifier() is None

    for bad in (
        {"AUTH_ENFORCE_EVENT_ROUTES": "yes"},
        {"AUTH_ENFORCE_EVENT_ROUTES": 1},
        {"WEEK7_ALERT_ORCHESTRATION_ENABLED": "yes"},
        {"WEEK7_ALERT_ORCHESTRATION_ENABLED": 0},
        {"WEEK7_AUTH_RATE_LIMIT_PER_MINUTE": True},
        {"WEEK7_AUTH_RATE_LIMIT_PER_MINUTE": 0},
    ):
        with pytest.raises(ValueError):
            Settings(_env_file=None, **bad)

    mounted = {getattr(r, "path", "") for r in autosoc_main.app.routes}
    assert {
        "/api/v1/auth/login",
        "/api/v1/auth/refresh",
        "/api/v1/auth/logout",
        "/api/v1/auth/me",
    }.issubset(mounted)
    assert not any(p == "/api/v1/incidents/{incident_id}/status" for p in mounted)

    # Check Migration 013 schema design contract remains non-executed and complete
    assert {"users", "audit_logs"}.issubset(MIGRATION_013_SPEC.keys())
    assert set(AuthProviderModeEnum) == {
        AuthProviderModeEnum.LOCAL_JWT_PASSWORD,
        AuthProviderModeEnum.EXTERNAL_OIDC_JWKS,
    }


def test_day46_auth_dtos_and_isolated_unmounted_router(monkeypatch: pytest.MonkeyPatch) -> None:
    req_user = AuthLoginRequest(username="analyst_01", password="StrongTestPassword!1")
    assert req_user.username == "analyst_01"
    req_email = AuthLoginRequest(email="Analyst@AutoSOC.LOCAL", password="StrongTestPassword!1")
    assert req_email.email == "analyst@autosoc.local"

    for bad_login in (
        {"password": "StrongTestPassword!1"},  # neither username nor email
        {"username": "bad\nname", "password": "pw"},
        {"username": "analyst", "password": "pw\x00null"},
        {"email": "not-an-email", "password": "pw"},
        {"username": "analyst", "password": "pw", "unexpected": True},
    ):
        with pytest.raises(ValueError):
            AuthLoginRequest(**bad_login)

    # UnconfiguredAuthService fails closed & redacts credentials from audit details
    emitted_records: List[Dict[str, Any]] = []
    monkeypatch.setattr(
        "app.audit.logger.audit_logger.info",
        lambda _fmt, raw_json: emitted_records.append(json.loads(raw_json)),
    )

    isolated_app = FastAPI()
    isolated_app.include_router(build_unmounted_auth_router(), prefix="/api/v1/auth")
    isolated_app.dependency_overrides[get_rate_limit_redis_service] = lambda: RedisService()
    client = TestClient(isolated_app)

    r_login = client.post(
        "/api/v1/auth/login",
        json={"username": "op1", "password": "TopSecretLoginPw!99"},
    )
    assert r_login.status_code == 503
    r_refresh = client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": "OpaqueRefreshSecretToken!88"},
    )
    assert r_refresh.status_code == 503
    assert client.post("/api/v1/auth/logout").status_code == 401
    assert client.get("/api/v1/auth/me").status_code == 401

    assert len(emitted_records) >= 2
    serialized = json.dumps(emitted_records)
    assert "TopSecretLoginPw!99" not in serialized
    assert "OpaqueRefreshSecretToken!88" not in serialized

    # Verify contract DTOs with a mocked AuthServiceProtocol + rate limiter (10/min -> 429)
    class _MockAuthSvc:
        async def authenticate(
            self, payload: AuthLoginRequest, *, correlation_id: Optional[str] = None
        ) -> AuthLoginResponse:
            return AuthLoginResponse(
                access_token="header.payload.sig",
                token_type="bearer",
                expires_in=900,
                user=AuthUserDTO(
                    user_id="usr-an-46",
                    username=payload.username or "analyst_op",
                    email=payload.email,
                    role=AuthRoleEnum.ANALYST,
                    is_active=True,
                ),
            )

        async def refresh(
            self, payload: AuthRefreshRequest, *, correlation_id: Optional[str] = None
        ) -> AuthLoginResponse:
            return await self.authenticate(
                AuthLoginRequest(username="analyst_op", password="x"),
                correlation_id=correlation_id,
            )

        async def revoke(
            self, principal: AuthenticatedPrincipal, *, correlation_id: Optional[str] = None
        ) -> AuthLogoutResponse:
            return AuthLogoutResponse(logged_out=True, revoked_at="2026-12-06T06:00:00Z")

        async def get_profile(self, principal: AuthenticatedPrincipal) -> AuthUserDTO:
            return AuthUserDTO(
                user_id=principal.user_id,
                username=principal.username,
                role=principal.role,
                is_active=principal.is_active,
            )

    class _CountingRedis:
        def __init__(self, max_hits: int) -> None:
            self.max_hits = max_hits
            self.hits = 0

        async def check_rate_limit(
            self, _scope: str, *, limit: int, window_seconds: int = 60
        ) -> RedisRateLimitOutcome:
            self.hits += 1
            if self.hits > self.max_hits:
                return RedisRateLimitOutcome(
                    allowed=False,
                    checked=True,
                    remaining=0,
                    retry_after_seconds=45,
                )
            return RedisRateLimitOutcome(allowed=True, checked=True, remaining=1)

    auth_app = FastAPI()
    auth_app.include_router(build_unmounted_auth_router(_MockAuthSvc()), prefix="/api/v1/auth")
    auth_app.dependency_overrides[get_token_verifier] = lambda: _StaticTestVerifier(
        _default_test_tokens()
    )
    counting_redis = _CountingRedis(max_hits=2)
    auth_app.dependency_overrides[get_rate_limit_redis_service] = lambda: counting_redis

    auth_client = TestClient(auth_app)
    r_ok = auth_client.post(
        "/api/v1/auth/login",
        json={"username": "analyst_op", "password": "pw"},
    )
    assert r_ok.status_code == 200
    assert r_ok.json()["user"]["role"] == "analyst"

    r_me = auth_client.get(
        "/api/v1/auth/me",
        headers={"Authorization": "Bearer tok-analyst"},
    )
    assert r_me.status_code == 200
    assert r_me.json()["username"] == "analyst_op"

    # Next call exceeds counting limit=2 -> 429 + Retry-After
    r_429 = auth_client.post(
        "/api/v1/auth/login",
        json={"username": "analyst_op", "password": "pw"},
    )
    assert r_429.status_code == 429
    assert r_429.headers.get("Retry-After") == "45"

    with pytest.raises(AuthServiceUnconfiguredError):
        asyncio.run(UnconfiguredAuthService().revoke(list(_default_test_tokens().values())[0]))


# ---------------------------------------------------------------------------
# 2. RBAC Hardening, Audit Failure Isolation & Audit Redaction
# ---------------------------------------------------------------------------


def test_day46_rbac_rejects_bad_principals_and_audit_failures_never_bypass_auth(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app = autosoc_main.create_app()

    # 1. Missing Authorization header AND forged role header without configured verifier -> 401
    unauth_client = TestClient(app)
    assert unauth_client.get("/api/v1/alerts").status_code == 401
    r_forged = unauth_client.get(
        "/api/v1/alerts",
        headers={"X-Role": "admin", "Authorization": "Bearer forged-token"},
    )
    assert r_forged.status_code == 401

    # 2. Exploding audit sink must NEVER convert 401 / 403 into 500 or bypass auth!
    def _broken_audit(**_kwargs: Any) -> Dict[str, Any]:
        raise RuntimeError("Simulated audit logging sink outage")

    monkeypatch.setattr("app.auth.rbac.emit_audit_event", _broken_audit)

    app.dependency_overrides[get_token_verifier] = lambda: _StaticTestVerifier(
        _default_test_tokens()
    )
    client = TestClient(app, raise_server_exceptions=False)

    assert client.get("/api/v1/alerts", headers={"X-Role": "admin"}).status_code == 401
    assert (
        client.get(
            "/api/v1/alerts",
            headers={"Authorization": "Bearer tok-unknown"},
        ).status_code
        == 401
    )
    assert (
        client.get(
            "/api/v1/alerts",
            headers={"Authorization": "Bearer tok-inactive"},
        ).status_code
        == 401
    )
    assert (
        client.get(
            "/api/v1/alerts",
            headers={"Authorization": "Bearer tok-whitespace-user"},
        ).status_code
        == 401
    )
    # Expired token error cleanly yields 401 without traceback
    class _ExpiringRevokingVerifier(_StaticTestVerifier):
        def __init__(self, token_map: Dict[str, AuthenticatedPrincipal]) -> None:
            super().__init__(token_map)
            self.revoked: set[str] = set()

        async def verify_access_token(self, token: str) -> AuthenticatedPrincipal:
            if token == "tok-expired":
                raise AuthenticationError("Expired", reason_code="token_expired")
            if token in self.revoked:
                raise AuthenticationError("Revoked", reason_code="token_revoked")
            return await super().verify_access_token(token)

    exp_verifier = _ExpiringRevokingVerifier(_default_test_tokens())
    app.dependency_overrides[get_token_verifier] = lambda: exp_verifier
    assert (
        client.get(
            "/api/v1/alerts",
            headers={"Authorization": "Bearer tok-expired"},
        ).status_code
        == 401
    )

    # read_only denied 403 on PATCH even when audit sink raises
    r_403 = client.patch(
        f"/api/v1/alerts/{uuid4()}/status",
        headers={"Authorization": "Bearer tok-readonly"},
        json={"status": "acknowledged"},
    )
    assert r_403.status_code == 403

    # Verify logout/revocation behavior on isolated auth router
    class _RevokingAuthSvc:
        async def authenticate(self, *_a: Any, **_kw: Any) -> AuthLoginResponse:
            raise AuthServiceUnconfiguredError()

        async def refresh(self, *_a: Any, **_kw: Any) -> AuthLoginResponse:
            raise AuthServiceUnconfiguredError()

        async def revoke(
            self, principal: AuthenticatedPrincipal, *, correlation_id: Optional[str] = None
        ) -> AuthLogoutResponse:
            exp_verifier.revoked.add("tok-analyst")
            return AuthLogoutResponse(logged_out=True, revoked_at="2026-12-06T06:00:00Z")

        async def get_profile(self, principal: AuthenticatedPrincipal) -> AuthUserDTO:
            return AuthUserDTO(
                user_id=principal.user_id,
                username=principal.username,
                role=principal.role,
                is_active=principal.is_active,
            )

    rev_app = FastAPI()
    rev_app.include_router(build_unmounted_auth_router(_RevokingAuthSvc()), prefix="/api/v1/auth")
    rev_app.dependency_overrides[get_token_verifier] = lambda: exp_verifier
    rev_app.dependency_overrides[get_rate_limit_redis_service] = lambda: RedisService()
    rev_client = TestClient(rev_app)
    assert (
        rev_client.post(
            "/api/v1/auth/logout",
            headers={"Authorization": "Bearer tok-analyst"},
        ).status_code
        == 200
    )
    assert (
        rev_client.get(
            "/api/v1/auth/me",
            headers={"Authorization": "Bearer tok-analyst"},
        ).status_code
        == 401
    )


def test_day46_audit_record_redacts_secrets_tokens_and_telemetry_payloads() -> None:
    record = build_audit_event_record(
        event_type="auth.login_failed",
        actor="op1 --password=LeakMeActor",
        actor_role="analyst",
        resource_type="auth",
        resource_id="/api/v1/auth/login",
        action="POST",
        outcome="denied",
        correlation_id="cid-123",
        details={
            "password": "PlainPasswordValue!1",
            "refresh_token": "rt_raw_secret_value",
            "jwt_secret": "signing_secret_value",
            "command_line": "powershell -EncodedCommand ZQBjAGgAbwA=",
            "evidence": [{"field": "CommandLine", "value": "secret"}],
            "raw_payload": "<Event>raw</Event>",
            "note": "Authorization: Bearer ShouldBeRedactedToken",
        },
    )
    assert record["details"]["password"] == "[REDACTED]"
    assert record["details"]["refresh_token"] == "[REDACTED]"
    assert record["details"]["jwt_secret"] == "[REDACTED]"
    assert record["details"]["command_line"] == "[OMITTED_SENSITIVE_FIELD]"
    assert record["details"]["evidence"] == "[OMITTED_SENSITIVE_FIELD]"
    assert record["details"]["raw_payload"] == "[OMITTED_SENSITIVE_FIELD]"
    assert "ShouldBeRedactedToken" not in record["details"]["note"]
    assert "LeakMeActor" not in (record["actor"] or "")


# ---------------------------------------------------------------------------
# 3. Staged Event Route Auth (`AUTH_ENFORCE_EVENT_ROUTES`)
# ---------------------------------------------------------------------------


def test_day47_staged_event_route_auth_compatibility_and_enforced_modes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from unittest.mock import MagicMock

    class _MemSession(InMemoryDay7Session):
        async def scalars(self, stmt: Any) -> Any:
            compiled = str(stmt)
            if "FROM event_enrichments" in compiled:
                res = MagicMock()
                res.all.return_value = []
                return res
            return await super().scalars(stmt)

    mem_sess = _MemSession()

    async def _override_db():
        yield mem_sess

    # Compatibility mode (default AUTH_ENFORCE_EVENT_ROUTES == False): all Day 27 paths remain accessible
    compat_app = autosoc_main.create_app()
    compat_app.dependency_overrides[get_db] = _override_db
    compat_client = TestClient(compat_app)

    env = _envelope_dict("sysmon", _sysmon_benign_payload(), sensor_tag="day47-compat")
    r_ingest = compat_client.post("/api/v1/events/ingest", json=env)
    assert r_ingest.status_code == 201
    event_id = r_ingest.json()["event_id"]
    assert event_id

    assert compat_client.get("/api/v1/events/ingested").status_code == 200
    assert compat_client.get("/api/v1/events/normalized").status_code == 200
    assert compat_client.get(f"/api/v1/events/normalized/{event_id}").status_code == 200
    assert compat_client.get("/api/v1/events").status_code == 200
    assert compat_client.get(f"/api/v1/events/{event_id}").status_code == 200
    assert compat_client.get("/api/v1/events/enrichments").status_code == 200
    assert compat_client.get("/api/v1/events/threat-intelligence/providers").status_code == 200

    # Enforced mode (AUTH_ENFORCE_EVENT_ROUTES == True) without verifier -> fail closed 401
    monkeypatch.setattr(settings, "AUTH_ENFORCE_EVENT_ROUTES", True)
    for method, path, body in (
        ("POST", "/api/v1/events/ingest", _envelope_dict("sysmon", _sysmon_benign_payload())),
        ("GET", "/api/v1/events/ingested", None),
        ("GET", "/api/v1/events/normalized", None),
        ("GET", f"/api/v1/events/normalized/{event_id}", None),
        ("GET", "/api/v1/events", None),
        ("GET", f"/api/v1/events/{event_id}", None),
        ("GET", "/api/v1/events/enrichments", None),
        ("GET", "/api/v1/events/threat-intelligence/providers", None),
        ("POST", f"/api/v1/events/normalized/{event_id}/enrich", None),
    ):
        resp = compat_client.request(method, path, json=body, headers={"X-Role": "admin"})
        assert resp.status_code == 401, f"Expected 401 on {method} {path}, got {resp.status_code}"

    # Enforced mode WITH verifier: role separation between readers, analysts, and ingestion sensors
    compat_app.dependency_overrides[get_token_verifier] = lambda: _StaticTestVerifier(
        _default_test_tokens()
    )
    assert (
        compat_client.get(
            "/api/v1/events",
            headers={"Authorization": "Bearer tok-readonly"},
        ).status_code
        == 200
    )
    # read_only & analyst denied on /ingest (403); service allowed (201)
    assert (
        compat_client.post(
            "/api/v1/events/ingest",
            json=_envelope_dict("sysmon", _sysmon_benign_payload(), sensor_tag="ro"),
            headers={"Authorization": "Bearer tok-readonly"},
        ).status_code
        == 403
    )
    assert (
        compat_client.post(
            "/api/v1/events/ingest",
            json=_envelope_dict("sysmon", _sysmon_benign_payload(), sensor_tag="an"),
            headers={"Authorization": "Bearer tok-analyst"},
        ).status_code
        == 403
    )
    r_svc_ingest = compat_client.post(
        "/api/v1/events/ingest",
        json=_envelope_dict("sysmon", _sysmon_benign_payload(), sensor_tag="svc"),
        headers={"Authorization": "Bearer tok-service"},
    )
    assert r_svc_ingest.status_code == 201
    svc_event_id = r_svc_ingest.json()["event_id"]

    # read_only denied 403 on enrich trigger; analyst permitted 200
    assert (
        compat_client.post(
            f"/api/v1/events/normalized/{svc_event_id}/enrich",
            headers={"Authorization": "Bearer tok-readonly"},
        ).status_code
        == 403
    )
    assert (
        compat_client.post(
            f"/api/v1/events/normalized/{svc_event_id}/enrich",
            headers={"Authorization": "Bearer tok-analyst"},
        ).status_code
        == 200
    )


# ---------------------------------------------------------------------------
# 4. Gated Alert & Incident Orchestration + Isolated Live PG End-to-End Flow
# ---------------------------------------------------------------------------


def test_day47_orchestration_disabled_by_default_and_gated_by_settings() -> None:
    disabled_bundle = create_sigma_engine_bundle(
        Settings(
            _env_file=None,
            SIGMA_DETECTION_ENABLED=True,
            WEEK7_ALERT_ORCHESTRATION_ENABLED=False,
        )
    )
    assert disabled_bundle.enabled is True
    assert disabled_bundle.alert_orchestration_enabled is False
    assert disabled_bundle.pipeline_service is not None
    assert disabled_bundle.pipeline_service._alert_orchestrator is None

    enabled_bundle = create_sigma_engine_bundle(
        Settings(
            _env_file=None,
            SIGMA_DETECTION_ENABLED=True,
            WEEK7_ALERT_ORCHESTRATION_ENABLED=True,
        )
    )
    assert enabled_bundle.enabled is True
    assert enabled_bundle.alert_orchestration_enabled is True
    assert enabled_bundle.pipeline_service is not None
    assert isinstance(
        enabled_bundle.pipeline_service._alert_orchestrator,
        AlertIncidentOrchestrationService,
    )
    assert resolve_runtime_detection_hook(Settings(_env_file=None)) is None


def test_day47_end_to_end_orchestration_fault_isolation_and_fts_live_pg() -> None:
    admin_uri = asyncio.run(_ensure_isolated_pg_or_skip())
    db_name = f"autosoc_day47_test_{uuid4().hex[:10]}"
    sql_files = [
        _MIGRATIONS_DIR / name
        for name in (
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
        )
    ]

    async def _run() -> None:
        iso_uri = await _create_isolated_database(admin_uri, db_name)
        eng = create_async_engine(iso_uri, poolclass=NullPool)
        session_factory = async_sessionmaker(
            eng, class_=AsyncSession, expire_on_commit=True
        )
        try:
            await _apply_sql_files(iso_uri, sql_files)

            orch_settings = Settings(
                _env_file=None,
                SIGMA_DETECTION_ENABLED=True,
                WEEK7_ALERT_ORCHESTRATION_ENABLED=True,
                DEDUP_REDIS_ENABLED=False,  # prove PG authoritative dedup with no Redis
            )
            hook = resolve_runtime_detection_hook(orch_settings)
            assert hook is not None

            app = autosoc_main.create_app()

            async def _iso_db():
                async with session_factory() as sess:
                    yield sess

            app.dependency_overrides[get_db] = _iso_db
            app.dependency_overrides[get_detection_hook] = lambda: hook
            app.dependency_overrides[get_token_verifier] = lambda: _StaticTestVerifier(
                _default_test_tokens()
            )
            client = TestClient(app)

            # A. Benign event -> 0 detections, 0 alerts, 0 incidents
            r_benign = client.post(
                "/api/v1/events/ingest",
                json=_envelope_dict("sysmon", _sysmon_benign_payload(), sensor_tag="benign"),
                headers={"Authorization": "Bearer tok-analyst"},
            )
            assert r_benign.status_code == 201
            async with session_factory() as s:
                assert await s.scalar(select(func.count(DetectionResultRecord.id))) == 0
                assert await s.scalar(select(func.count(AlertRecord.id))) == 0
                assert await s.scalar(select(func.count(IncidentRecord.id))) == 0

            # B. Malicious Sysmon PowerShell -> DetectionResult -> Alert (created) -> Incident (created)
            r_mal1 = client.post(
                "/api/v1/events/ingest",
                json=_envelope_dict(
                    "sysmon",
                    _sysmon_powershell_payload(extra_cmd="--password=TopSecretOrchestrator99"),
                    sensor_tag="mal1",
                ),
                headers={"Authorization": "Bearer tok-analyst"},
            )
            assert r_mal1.status_code == 201
            assert r_mal1.json()["normalization_status"] == "normalized"

            async with session_factory() as s:
                det_rows = (await s.execute(select(DetectionResultRecord))).scalars().all()
                alert_rows = (await s.execute(select(AlertRecord))).scalars().all()
                inc_rows = (await s.execute(select(IncidentRecord))).scalars().all()
                assert len(det_rows) >= 1
                assert len(alert_rows) == len(det_rows)
                assert len(inc_rows) >= 1
                first_ps_alert = next(
                    a for a in alert_rows if a.rule_id == "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001"
                )
                assert first_ps_alert.detection_count == 1
                assert first_ps_alert.incident_id is not None
                first_inc = await s.scalar(
                    select(IncidentRecord).where(
                        IncidentRecord.incident_id == first_ps_alert.incident_id
                    )
                )
                assert first_inc is not None
                first_inc_id = first_inc.incident_id
                assert first_inc.status == IncidentStatusEnum.NEW.value
                assert first_inc.llm_triage_summary is None
                assert first_inc.llm_recommended_actions == []

            # C. Second malicious event in same 300s bucket (Redis disabled) -> Alert deduplicated cleanly
            r_mal2 = client.post(
                "/api/v1/events/ingest",
                json=_envelope_dict(
                    "sysmon",
                    _sysmon_powershell_payload(),
                    sensor_tag="mal2",
                ),
                headers={"Authorization": "Bearer tok-analyst"},
            )
            assert r_mal2.status_code == 201
            async with session_factory() as s:
                ps_alerts = (
                    await s.execute(
                        select(AlertRecord).where(
                            AlertRecord.rule_id == "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001"
                        )
                    )
                ).scalars().all()
                assert len(ps_alerts) == 1
                assert ps_alerts[0].detection_count == 2

                # D. Replay idempotency: re-running orchestrator on same DetectionResult leaves count=2
                first_det = await s.scalar(
                    select(DetectionResultRecord).where(
                        DetectionResultRecord.detector_id
                        == "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001"
                    )
                )
                norm_for_det = await s.scalar(
                    select(NormalizedEvent).where(
                        NormalizedEvent.id == first_det.normalized_event_row_id
                    )
                )
                replay_out = await hook._alert_orchestrator.orchestrate_detection_results(
                    s, [first_det], norm_for_det
                )
                assert replay_out["alerts_replayed"] == 1
                assert replay_out["alerts_created"] == 0
                refreshed_ps = await s.scalar(
                    select(AlertRecord).where(
                        AlertRecord.alert_id == ps_alerts[0].alert_id
                    )
                )
                assert refreshed_ps.detection_count == 2

                # E. Below-severity threshold detection preserved without alert creation
                low_det = DetectionResultRecord(
                    detection_id=str(uuid4()),
                    normalized_event_row_id=norm_for_det.id,
                    source_event_id=norm_for_det.event_id,
                    ingestion_id=norm_for_det.ingestion_id,
                    source_event_ref={
                        "event_id": norm_for_det.event_id,
                        "source_type": "sysmon",
                        "event_type": "process.create",
                        "host": "win-host-46.corp.local",
                        "timestamp": "2026-12-06T06:10:00Z",
                    },
                    event_timestamp="2026-12-06T06:10:00Z",
                    detector_type=DetectorTypeEnum.RULE_SIGMA.value,
                    detector_id="6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d9999",
                    detector_version="1.0.0",
                    severity=1,
                    confidence=1.0,
                    matched_indicators=["info"],
                    evidence=[{"field": "process", "value": "powershell.exe"}],
                    mitre_tactics=[],
                    mitre_techniques=[],
                    explanation="Informational finding below alert floor",
                    explanation_data={},
                    rule_metadata={
                        "rule_id": "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d9999",
                        "logsource": {"product": "windows", "category": "process_creation"},
                    },
                )
                s.add(low_det)
                await s.commit()
                low_out = await hook._alert_orchestrator.orchestrate_detection_results(
                    s, [low_det], norm_for_det
                )
                assert low_out["alerts_skipped"] == 1
                assert low_out["alerts_created"] == 0

                # F. Terminal incident non-reopen protection
                inc_svc = IncidentService()
                await inc_svc.update_status(
                    s,
                    first_inc_id,
                    IncidentStatusUpdateRequest(status=IncidentStatusEnum.INVESTIGATING),
                    actor="analyst_op",
                )
                await inc_svc.update_status(
                    s,
                    first_inc_id,
                    IncidentStatusUpdateRequest(status=IncidentStatusEnum.CONTAINED),
                    actor="analyst_op",
                )
                await inc_svc.update_status(
                    s,
                    first_inc_id,
                    IncidentStatusUpdateRequest(status=IncidentStatusEnum.CLOSED),
                    actor="analyst_op",
                )

            # G. Alert failure isolation: DetectionResult persists cleanly even if AlertService raises
            class _BrokenAlertSvc(AlertService):
                async def process_detection_result(self, *_args: Any, **_kwargs: Any) -> Any:
                    raise RuntimeError("Simulated Alert PG outage")

            broken_pipe = DetectionResultPipelineService(
                feature_extractor=hook._feature_extractor,
                detector=hook._detector,
                alert_orchestrator=AlertIncidentOrchestrationService(
                    alert_service=_BrokenAlertSvc(),
                    incident_service=IncidentService(),
                ),
            )
            producer = RecordingKafkaProducer()
            consumer = FakeKafkaConsumer()
            kafka_bridge = KafkaIngestionBridge(
                kafka=KafkaService(producer_factory=lambda _c: producer),
                ingestion_service=IngestionService(dedup_cache=None),
                detection_hook=broken_pipe,
                session_factory=session_factory,
            )
            k_env = _envelope_dict(
                "sysmon",
                _sysmon_powershell_payload(host="isolated-host-47.corp.local"),
                sensor_tag="kafka-err",
            )
            k_out = await kafka_bridge.process_message(
                FakeKafkaMessage(
                    topic=KafkaTopic.RAW_SYSMON.value,
                    value=json.dumps(k_env).encode("utf-8"),
                ),
                consumer=consumer,
            )
            assert k_out.outcome == "persisted" and k_out.committed is True

            async with session_factory() as s:
                # DetectionResult from Kafka MUST be persisted despite AlertService failure
                kafka_det_count = await s.scalar(
                    select(func.count(DetectionResultRecord.id)).where(
                        DetectionResultRecord.source_event_id == k_out.event_id
                    )
                )
                assert kafka_det_count >= 1
                assert await s.scalar(
                    select(func.count(AlertRecord.id)).where(
                        AlertRecord.host == "isolated-host-47.corp.local"
                    )
                ) == 0

            # H. Incident failure isolation: Alert stays persisted even if IncidentService raises
            class _BrokenIncidentSvc(IncidentService):
                async def group_alert(self, *_args: Any, **_kwargs: Any) -> Any:
                    raise RuntimeError("Simulated Incident PG lock timeout")

            inc_broken_pipe = DetectionResultPipelineService(
                feature_extractor=hook._feature_extractor,
                detector=hook._detector,
                alert_orchestrator=AlertIncidentOrchestrationService(
                    alert_service=AlertService(),
                    incident_service=_BrokenIncidentSvc(),
                ),
            )
            kafka_bridge_ok_alert = KafkaIngestionBridge(
                kafka=KafkaService(producer_factory=lambda _c: producer),
                ingestion_service=IngestionService(dedup_cache=None),
                detection_hook=inc_broken_pipe,
                session_factory=session_factory,
            )
            k_env2 = _envelope_dict(
                "sysmon",
                _sysmon_powershell_payload(host="alert-preserved-47.corp.local"),
                sensor_tag="kafka-inc-err",
            )
            k_out2 = await kafka_bridge_ok_alert.process_message(
                FakeKafkaMessage(
                    topic=KafkaTopic.RAW_SYSMON.value,
                    value=json.dumps(k_env2).encode("utf-8"),
                ),
                consumer=FakeKafkaConsumer(),
            )
            assert k_out2.committed is True
            async with session_factory() as s:
                preserved_alert = await s.scalar(
                    select(AlertRecord).where(
                        AlertRecord.host == "alert-preserved-47.corp.local"
                    )
                )
                assert preserved_alert is not None
                assert preserved_alert.incident_id is None

            # I. New event on same host with closed incident creates a distinct new Incident (terminal stays frozen)
            closed_host_new_det_payload = _envelope_dict(
                "sysmon",
                _sysmon_powershell_payload(host="win-host-46.corp.local"),
                sensor_tag="kafka-terminal-freeze",
            )
            r_terminal_check = client.post(
                "/api/v1/events/ingest",
                json=closed_host_new_det_payload,
                headers={"Authorization": "Bearer tok-analyst"},
            )
            assert r_terminal_check.status_code == 201
            # Trigger a distinct rule_id alert on the same host after closing first_inc
            async with session_factory() as s:
                fresh_norm = await s.scalar(
                    select(NormalizedEvent).where(
                        NormalizedEvent.event_id == r_terminal_check.json()["event_id"]
                    )
                )
                assert fresh_norm is not None
                distinct_det = DetectionResultRecord(
                    detection_id=str(uuid4()),
                    normalized_event_row_id=fresh_norm.id,
                    source_event_id=fresh_norm.event_id,
                    ingestion_id=fresh_norm.ingestion_id,
                    source_event_ref={
                        "event_id": fresh_norm.event_id,
                        "source_type": "sysmon",
                        "event_type": "process.create",
                        "host": "win-host-46.corp.local",
                        "timestamp": "2026-12-06T06:10:00Z",
                    },
                    event_timestamp="2026-12-06T06:10:00Z",
                    detector_type=DetectorTypeEnum.RULE_SIGMA.value,
                    detector_id="6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d8888",
                    detector_version="1.0.0",
                    severity=4,
                    confidence=1.0,
                    matched_indicators=["lolbin"],
                    evidence=[{"field": "process", "value": "powershell.exe"}],
                    mitre_tactics=["execution"],
                    mitre_techniques=["T1059.001"],
                    explanation="Same-host same-family finding after terminal incident close",
                    explanation_data={},
                    rule_metadata={
                        "rule_id": "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d8888",
                        "logsource": {"product": "windows", "category": "process_creation"},
                    },
                )
                s.add(distinct_det)
                await s.commit()
                inc_freeze_out = await hook._alert_orchestrator.orchestrate_detection_results(
                    s, [distinct_det], fresh_norm
                )
                assert inc_freeze_out["alerts_created"] == 1
                assert inc_freeze_out["incidents_created"] == 1
                new_inc_id = inc_freeze_out["items"][0]["incident_id"]
                assert new_inc_id is not None and new_inc_id != first_inc_id
                recheck_closed = await s.scalar(
                    select(IncidentRecord).where(
                        IncidentRecord.incident_id == first_inc_id
                    )
                )
                assert recheck_closed.status == IncidentStatusEnum.CLOSED.value

            # Also verify full Kafka bridge built via settings factory runs end-to-end
            k_env3 = _envelope_dict(
                "sysmon",
                _sysmon_powershell_payload(host="new-bucket-host-47.corp.local"),
                sensor_tag="kafka-full",
            )
            kafka_bridge_settings = orch_settings.model_copy(
                update={
                    "KAFKA_SENSOR_TENANT_MAP_JSON": json.dumps(
                        {k_env3["sensor_id"]: "default"}
                    )
                }
            )
            full_kafka_bridge = build_kafka_ingestion_bridge_from_settings(
                kafka_bridge_settings,
                kafka=KafkaService(producer_factory=lambda _c: producer),
                ingestion_service=IngestionService(dedup_cache=None),
                session_factory=session_factory,
            )
            assert full_kafka_bridge._detection_hook is not None
            k_out3 = await full_kafka_bridge.process_message(
                FakeKafkaMessage(
                    topic=KafkaTopic.RAW_SYSMON.value,
                    value=json.dumps(k_env3).encode("utf-8"),
                ),
                consumer=FakeKafkaConsumer(),
            )
            assert k_out3.committed is True

            # J. FTS & Search API verification + X-01 rejected unsupported Alert filters
            r_fts = client.get(
                "/api/v1/events",
                params={"command_line": "EncodedCommand", "limit": 10},
                headers={"Authorization": "Bearer tok-readonly"},
            )
            assert r_fts.status_code == 200
            assert r_fts.json()["total"] >= 1
            assert "TopSecretOrchestrator99" not in json.dumps(r_fts.json())

            r_sqli = client.get(
                "/api/v1/events",
                params={"command_line": "EncodedCommand' OR 1=1;--"},
                headers={"Authorization": "Bearer tok-readonly"},
            )
            assert r_sqli.status_code == 200

            r_alerts_list = client.get(
                "/api/v1/alerts",
                headers={"Authorization": "Bearer tok-readonly"},
                params={"host": "new-bucket-host-47.corp.local"},
            )
            assert r_alerts_list.status_code == 200
            assert r_alerts_list.json()["total"] >= 1

            # Analyst permits alert status transition with verified actor provenance
            target_alert_id = r_alerts_list.json()["items"][0]["alert_id"]
            r_alert_patch = client.patch(
                f"/api/v1/alerts/{target_alert_id}/status",
                headers={"Authorization": "Bearer tok-analyst", "X-User": "spoofed_actor"},
                json={"status": "acknowledged", "reason": "Verified Day 47 analyst action"},
            )
            assert r_alert_patch.status_code == 200
            assert r_alert_patch.json()["alert"]["status_updated_by"] == "analyst_op"

            # Search FTS & strict pagination boundary validation
            assert (
                client.get(
                    "/api/v1/events",
                    params={"search": "powershell.exe"},
                    headers={"Authorization": "Bearer tok-readonly"},
                ).status_code
                == 200
            )
            assert (
                client.get(
                    "/api/v1/events",
                    params={"limit": 0},
                    headers={"Authorization": "Bearer tok-readonly"},
                ).status_code
                == 422
            )
            assert (
                client.get(
                    "/api/v1/events",
                    params={"offset": 10001},
                    headers={"Authorization": "Bearer tok-readonly"},
                ).status_code
                == 422
            )

            # X-01 check: unbacked source_ip filter remains cleanly rejected 422
            assert (
                client.get(
                    "/api/v1/alerts",
                    headers={"Authorization": "Bearer tok-readonly"},
                    params={"source_ip": "10.0.0.1"},
                ).status_code
                == 422
            )
            # Decision #8 check: PATCH /api/v1/incidents/{id}/status remains unmounted (404/405)
            assert (
                client.patch(
                    f"/api/v1/incidents/{first_inc_id}/status",
                    headers={"Authorization": "Bearer tok-analyst"},
                    json={"status": "investigating"},
                ).status_code
                in (404, 405)
            )
        finally:
            clear_app_runtime_detection_hook(app)
            await eng.dispose()
            await _drop_isolated_database(admin_uri, db_name)

    asyncio.run(_run())


def test_day47_resolve_app_runtime_cache_key_tracks_orchestration_toggle() -> None:
    app = FastAPI()
    s_no_orch = Settings(
        _env_file=None,
        SIGMA_DETECTION_ENABLED=True,
        WEEK7_ALERT_ORCHESTRATION_ENABLED=False,
    )
    h1 = resolve_app_runtime_detection_hook(app, settings_obj=s_no_orch)
    assert h1 is not None and h1._alert_orchestrator is None

    s_with_orch = Settings(
        _env_file=None,
        SIGMA_DETECTION_ENABLED=True,
        WEEK7_ALERT_ORCHESTRATION_ENABLED=True,
    )
    h2 = resolve_app_runtime_detection_hook(app, settings_obj=s_with_orch)
    assert h2 is not None and h2 is not h1
    assert isinstance(h2._alert_orchestrator, AlertIncidentOrchestrationService)

    s_disabled = Settings(_env_file=None, SIGMA_DETECTION_ENABLED=False)
    assert resolve_app_runtime_detection_hook(app, settings_obj=s_disabled) is None
