"""
AutoSOC — Days 75–77 Backend Closeout Verification Suite (DJ)

Covers:
  - Day 75 (Objective A / ENV-71-01): Deterministic auth/feature test isolation
    regardless of workstation `.env`, while verifying explicit configured auth
    profiles fail-closed and succeed as intended.
  - Day 76 (Objective C): Controlled live PostgreSQL demo profile verification for
    `DETERMINISTIC_ALERT_BRIDGE_ENABLED=True` vs default-`False` repository guardrails,
    confidence contract (`[0.50, 0.95]`, `0.67` for 5 events), replay idempotency,
    and Tenant A vs Tenant B isolation.
  - Day 77 (Objectives B & D / SCH-71-01): Immutable SQL migrations `001–012`,
    absence of unapproved Migration `013`/`014+` DDL, and Phase 3 closeout posture.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Dict
from uuid import uuid4

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import func, select

import main as autosoc_main
from app.alerts.models import AlertRecord
from app.auth.rbac import get_token_verifier
from app.auth.security import build_configured_token_verifier
from app.auth.service import UnconfiguredAuthService, get_default_auth_service
from app.core import config as app_config
from app.core.config import Settings
from app.core.rate_limit import get_rate_limit_redis_service
from app.db.base import Base
from app.db.session import get_db
from app.detection.bridge import (
    build_deterministic_detection_bridge_from_settings,
    compute_deterministic_detection_confidence,
)
from app.detection.models import DetectionRecord, DetectionResultRecord
from app.detection.rules import AUTH_BRUTE_SOURCE_IP_RULE_DEF
from app.incidents.models import IncidentRecord
from tests.test_day44_45_central_integration import _drop_isolated_database
from tests.test_day71_74_bridge_and_tenant_isolation import (
    _MIGRATIONS_DIR,
    _SQL_MIGRATION_NAMES,
    _TEST_JWT_SECRET,
    _TEST_PASSWORD,
    _AllowAllRedisStub,
    _envelope_for_auth_failure,
    _seed_bootstrap_users_json,
    _setup_isolated_pg,
)


def test_day75_env_isolation_preserves_unconfigured_and_configured_auth_profiles(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    ENV-71-01 regression:
      1. `conftest.py` keeps pytest default `get_token_verifier()` and `get_default_auth_service()`
         unconfigured (`503` on login/refresh, `401` on `/me`) even on hosts with `.env` auth keys.
      2. Explicit configured auth profiles (`Settings(_env_file=temp_env)`) activate
         `LocalJwtTokenVerifier` and `LocalJwtAuthService` cleanly with fail-closed validation.
    """
    assert app_config.settings.AUTH_JWT_SECRET is None
    assert app_config.settings.AUTH_BOOTSTRAP_USERS_JSON is None
    assert get_token_verifier() is None
    assert isinstance(get_default_auth_service(), UnconfiguredAuthService)

    app = autosoc_main.create_app()
    app.dependency_overrides[get_rate_limit_redis_service] = lambda: _AllowAllRedisStub()
    unconf_client = TestClient(app)
    assert (
        unconf_client.post(
            "/api/v1/auth/login",
            json={"username": "alpha_analyst", "password": _TEST_PASSWORD},
        ).status_code
        == 503
    )
    assert unconf_client.post("/api/v1/auth/refresh", json={"refresh_token": "tok"}).status_code == 503
    assert unconf_client.get("/api/v1/auth/me").status_code == 401

    # Write an isolated temporary `.env` representing configured workstation auth
    temp_env = tmp_path / "configured_auth.env"
    bootstrap_json = _seed_bootstrap_users_json()
    temp_env.write_text(
        "\n".join(
            [
                f"AUTH_JWT_SECRET={_TEST_JWT_SECRET}",
                f"AUTH_BOOTSTRAP_USERS_JSON={bootstrap_json}",
                "DETERMINISTIC_ALERT_BRIDGE_ENABLED=false",
            ]
        ),
        encoding="utf-8",
    )

    configured_cfg = Settings(_env_file=temp_env)
    verifier = build_configured_token_verifier(configured_cfg)
    auth_svc = get_default_auth_service(configured_cfg)
    assert verifier is not None
    assert not isinstance(auth_svc, UnconfiguredAuthService)

    # Temporarily point runtime settings at configured profile -> login & /me work cleanly
    monkeypatch.setattr(app_config.settings, "AUTH_JWT_SECRET", configured_cfg.AUTH_JWT_SECRET)
    monkeypatch.setattr(
        app_config.settings,
        "AUTH_BOOTSTRAP_USERS_JSON",
        configured_cfg.AUTH_BOOTSTRAP_USERS_JSON,
    )
    assert get_token_verifier() is not None

    bad_login = unconf_client.post(
        "/api/v1/auth/login",
        json={"username": "alpha_analyst", "password": "Wrong!Password99"},
    )
    assert bad_login.status_code == 401

    ok_login = unconf_client.post(
        "/api/v1/auth/login",
        json={"username": "alpha_analyst", "password": _TEST_PASSWORD},
    )
    assert ok_login.status_code == 200
    token = ok_login.json()["access_token"]

    me_resp = unconf_client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me_resp.status_code == 200
    assert me_resp.json()["tenant_id"] == "tenant-alpha"


def test_day76_demo_profile_bridge_isolated_pg_and_default_off_invariant(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Objective C verification against isolated live PostgreSQL:
      - Repository default (`DETERMINISTIC_ALERT_BRIDGE_ENABLED=False`) produces zero Pipeline B rows.
      - Explicit process-scoped demo profile (`DETERMINISTIC_ALERT_BRIDGE_ENABLED=True`, keeping
        `SIGMA_DETECTION_ENABLED=False` and `WEEK7_ALERT_ORCHESTRATION_ENABLED=False`) bridges
        DET-AUTH-001 + DET-AUTH-002 into Alerts (`0.67` confidence) -> grouped Incident, enforces
        replay idempotency, and maintains Tenant A vs Tenant B isolation.
    """
    defaults = Settings(_env_file=None)
    assert defaults.DETERMINISTIC_ALERT_BRIDGE_ENABLED is False
    assert defaults.SIGMA_DETECTION_ENABLED is False
    assert defaults.WEEK7_ALERT_ORCHESTRATION_ENABLED is False
    assert build_deterministic_detection_bridge_from_settings(defaults) is None

    db_name = f"autosoc_day76_demo_{uuid4().hex[:10]}"

    async def _run() -> None:
        admin_uri, eng, factory = await _setup_isolated_pg(db_name)
        try:
            app = autosoc_main.create_app()

            async def _iso_db():
                async with factory() as sess:
                    yield sess

            app.dependency_overrides[get_db] = _iso_db
            app.dependency_overrides[get_rate_limit_redis_service] = lambda: _AllowAllRedisStub()

            bootstrap_json = _seed_bootstrap_users_json()
            demo_cfg = Settings(
                _env_file=None,
                AUTH_JWT_SECRET=_TEST_JWT_SECRET,
                AUTH_BOOTSTRAP_USERS_JSON=bootstrap_json,
                DETERMINISTIC_ALERT_BRIDGE_ENABLED=True,
                SIGMA_DETECTION_ENABLED=False,
                WEEK7_ALERT_ORCHESTRATION_ENABLED=False,
            )
            monkeypatch.setattr(app_config.settings, "AUTH_JWT_SECRET", demo_cfg.AUTH_JWT_SECRET)
            monkeypatch.setattr(
                app_config.settings,
                "AUTH_BOOTSTRAP_USERS_JSON",
                demo_cfg.AUTH_BOOTSTRAP_USERS_JSON,
            )

            client = TestClient(app)

            def _login_headers(uname: str) -> Dict[str, str]:
                r = client.post(
                    "/api/v1/auth/login",
                    json={"username": uname, "password": _TEST_PASSWORD},
                )
                assert r.status_code == 200, r.text
                return {"Authorization": f"Bearer {r.json()['access_token']}"}

            alpha_h = _login_headers("alpha_analyst")
            beta_h = _login_headers("beta_analyst")

            # Phase 1 check: default disabled bridge produces 0 DetectionResult / Alert / Incident rows
            for i in range(5):
                env_off = _envelope_for_auth_failure(
                    ts_str=f"2026-12-14T08:00:0{i}Z",
                    host="demo-off-host.corp.local",
                    user="off_user",
                    source_ip="198.51.100.120",
                    pid=7000 + i,
                    port=52000 + i,
                    sensor_id="sensor-alpha-off",
                )
                assert client.post("/api/v1/events/ingest", json=env_off, headers=alpha_h).status_code == 201

            eval_off = client.post(
                "/api/v1/detections/evaluate",
                json={"rule_ids": ["DET-AUTH-001", "DET-AUTH-002"]},
                headers=alpha_h,
            )
            assert eval_off.status_code == 200
            assert eval_off.json()["created_count"] == 2
            assert eval_off.json()["alert_orchestration"] is None
            async with factory() as check_s:
                assert await check_s.scalar(select(func.count(DetectionRecord.id))) == 2
                assert await check_s.scalar(select(func.count(DetectionResultRecord.id))) == 0
                assert await check_s.scalar(select(func.count(AlertRecord.id))) == 0
                assert await check_s.scalar(select(func.count(IncidentRecord.id))) == 0

            # Phase 2 check: enable process-scoped demo bridge ONLY
            monkeypatch.setattr(app_config.settings, "DETERMINISTIC_ALERT_BRIDGE_ENABLED", True)

            for i in range(5):
                env_a = _envelope_for_auth_failure(
                    ts_str=f"2026-12-14T09:00:0{i}Z",
                    host="demo-on-host.corp.local",
                    user="demo_target_user",
                    source_ip="198.51.100.42",
                    pid=7100 + i,
                    port=53000 + i,
                    sensor_id="sensor-alpha-on",
                )
                assert client.post("/api/v1/events/ingest", json=env_a, headers=alpha_h).status_code == 201

            for i in range(5):
                env_b = _envelope_for_auth_failure(
                    ts_str=f"2026-12-14T09:00:0{i}Z",
                    host="demo-on-host.corp.local",
                    user="demo_target_user",
                    source_ip="198.51.100.42",
                    pid=7200 + i,
                    port=54000 + i,
                    sensor_id="sensor-beta-on",
                )
                assert client.post("/api/v1/events/ingest", json=env_b, headers=beta_h).status_code == 201

            eval_a = client.post(
                "/api/v1/detections/evaluate",
                json={"rule_ids": ["DET-AUTH-001", "DET-AUTH-002"]},
                headers=alpha_h,
            )
            assert eval_a.status_code == 200
            body_a = eval_a.json()
            assert body_a["created_count"] == 2
            assert body_a["alert_orchestration"]["enabled"] is True
            assert body_a["alert_orchestration"]["alerts_created"] == 2
            assert body_a["alert_orchestration"]["incidents_created"] == 1

            # Replay same evaluation window -> 0 new alerts or incidents
            eval_a_rep = client.post(
                "/api/v1/detections/evaluate",
                json={"rule_ids": ["DET-AUTH-001", "DET-AUTH-002"]},
                headers=alpha_h,
            )
            assert eval_a_rep.status_code == 200
            assert eval_a_rep.json()["created_count"] == 0
            assert eval_a_rep.json()["alert_orchestration"]["alerts_created"] == 0

            # Evaluate Tenant B separately -> independent alerts & grouped incident
            eval_b = client.post(
                "/api/v1/detections/evaluate",
                json={"rule_ids": ["DET-AUTH-001", "DET-AUTH-002"]},
                headers=beta_h,
            )
            assert eval_b.status_code == 200
            assert eval_b.json()["created_count"] == 2
            assert eval_b.json()["alert_orchestration"]["alerts_created"] == 2
            assert eval_b.json()["alert_orchestration"]["incidents_created"] == 1

            alerts_a = client.get("/api/v1/alerts", headers=alpha_h).json()
            alerts_b = client.get("/api/v1/alerts", headers=beta_h).json()
            assert alerts_a["total"] == 2 and alerts_b["total"] == 2
            assert all(a["tenant_id"] == "tenant-alpha" for a in alerts_a["items"])
            assert all(a["tenant_id"] == "tenant-beta" for a in alerts_b["items"])
            assert all(round(a["confidence"], 2) == 0.67 for a in alerts_a["items"])

            # Cross-tenant detail access returns 404; spoofed query param returns 422
            alpha_alert_id = alerts_a["items"][0]["alert_id"]
            assert client.get(f"/api/v1/alerts/{alpha_alert_id}", headers=beta_h).status_code == 404
            assert client.get("/api/v1/alerts?tenant_id=tenant-alpha", headers=beta_h).status_code == 422

            # Confidence boundary contract check directly via compute_deterministic_detection_confidence
            det_sample = type(
                "_D", (), {"matched_event_count": 5, "severity": 3, "source_ip": "198.51.100.42", "user_name": "demo_target_user", "destination_ip": None, "domain": None}
            )()
            conf_score, _basis = compute_deterministic_detection_confidence(
                det_sample, rule_def=AUTH_BRUTE_SOURCE_IP_RULE_DEF
            )
            assert conf_score == 0.67
            assert 0.50 <= conf_score <= 0.95
        finally:
            await eng.dispose()
            await _drop_isolated_database(admin_uri, db_name)

    asyncio.run(_run())


def test_day77_sch71_01_migrations_and_phase3_closeout_guardrails() -> None:
    """
    Verify SQL migrations remain strictly `001–012`, ORM tables exclude premature `tenant_id`
    columns prior to PO approval of SCH-71-01, and Phase 4+ features remain disabled/unmounted.
    """
    sql_files = sorted(p.name for p in _MIGRATIONS_DIR.glob("*.sql"))
    assert sql_files == list(_SQL_MIGRATION_NAMES)
    assert not any(name.startswith(("013", "014")) for name in sql_files)

    expected_phase2_tables = {
        "raw_event_envelopes",
        "normalized_events",
        "event_enrichments",
        "detections",
        "detection_lifecycle_history",
        "detection_results",
        "alerts",
        "alert_detection_links",
        "alert_lifecycle_history",
        "incidents",
        "incident_alerts",
        "incident_lifecycle_history",
    }
    assert set(Base.metadata.tables.keys()) == expected_phase2_tables
    for tbl in Base.metadata.tables.values():
        assert "tenant_id" not in tbl.columns

    cfg = Settings(_env_file=None)
    assert cfg.DETERMINISTIC_ALERT_BRIDGE_ENABLED is False
    assert cfg.SIGMA_DETECTION_ENABLED is False
    assert cfg.WEEK7_ALERT_ORCHESTRATION_ENABLED is False
    assert cfg.KAFKA_REQUIRE_TRUSTED_SENSOR_TENANT is False
    assert cfg.TI_FEED_INGESTION_ENABLED is False
    assert cfg.TI_PERSISTENCE_ENABLED is False
    assert cfg.KNOWLEDGE_RAG_ENABLED is False
    assert cfg.LLM_ENABLED is False
    assert len(autosoc_main.app.openapi().get("paths", {})) == 44


def test_day75_77_central_reconciliation_auth_tenant_and_kafka_policies(
    tmp_path: Path,
) -> None:
    """
    Central integration reconciliation tests (Workstreams A, B, C):
      A. Blank whitespace `AUTH_JWT_SECRET` & `AUTH_BOOTSTRAP_USERS_JSON` normalize to `None`
         while malformed non-blank `.env` settings still raise loudly without masking by `conftest.py`.
      B. Unified tenant syntax (`^[a-z0-9][a-z0-9._:-]{1,63}$` without `'..'`) enforced identically
         across `tenant.py`, `auth/security.py`, `knowledge/contracts.py`, and `core/rate_limit.py`.
      C. `build_kafka_ingestion_bridge_from_settings()` keeps `False` default compatibility while
         honoring explicit `KAFKA_REQUIRE_TRUSTED_SENSOR_TENANT=True`.
    """
    from fastapi import HTTPException
    from pydantic import ValidationError
    from starlette.requests import Request

    from app.auth.rbac import AuthenticatedPrincipal, AuthRoleEnum
    from app.auth.security import ConfiguredUserAccountStore, create_signed_jwt, hash_password
    from app.core.rate_limit import build_rate_limit_scope
    from app.core.tenant import TenantIsolationError, normalize_tenant_id
    from app.events.kafka_bridge import build_kafka_ingestion_bridge_from_settings
    from app.knowledge.contracts import KnowledgeValidationError, validate_strict_tenant_id
    from app.services.kafka_client import KafkaService
    from tests.test_day34_redis_kafka_runtime import RecordingKafkaProducer

    # Workstream A: whitespace normalization + malformed `.env` fail-closed detectability
    blank_env = tmp_path / "blank_auth.env"
    blank_env.write_text('AUTH_JWT_SECRET="   "\nAUTH_BOOTSTRAP_USERS_JSON="   "\n', encoding="utf-8")
    blank_cfg = Settings(_env_file=blank_env)
    assert blank_cfg.AUTH_JWT_SECRET is None
    assert blank_cfg.AUTH_BOOTSTRAP_USERS_JSON is None
    assert build_configured_token_verifier(blank_cfg) is None
    assert isinstance(get_default_auth_service(blank_cfg), UnconfiguredAuthService)

    for bad_line in (
        "AUTH_JWT_SECRET=short-secret",
        "AUTH_BOOTSTRAP_USERS_JSON={not-json",
        'AUTH_BOOTSTRAP_USERS_JSON={"not":"array"}',
        "KNOWLEDGE_RAG_ENABLED=maybe",
    ):
        bad_env = tmp_path / f"bad_{abs(hash(bad_line))}.env"
        bad_env.write_text(bad_line + "\n", encoding="utf-8")
        with pytest.raises((ValidationError, ValueError)):
            Settings(_env_file=bad_env)

    # Workstream B: consistent tenant boundary across all 4 enforcement modules
    pw_hash = hash_password(_TEST_PASSWORD)
    for bad_tenant in ("a", "alpha..beta", "a" * 65, "-leadhyphen", "bad$char"):
        with pytest.raises(TenantIsolationError):
            normalize_tenant_id(bad_tenant, allow_none=False)
        with pytest.raises(KnowledgeValidationError):
            validate_strict_tenant_id(bad_tenant, allow_none=False)
        with pytest.raises(ValueError, match="Invalid tenant_id format"):
            ConfiguredUserAccountStore.from_json_str(
                json.dumps(
                    [
                        {
                            "user_id": "u-check",
                            "username": "op_check",
                            "role": "analyst",
                            "tenant_id": bad_tenant,
                            "password_hash": pw_hash,
                        }
                    ]
                )
            )
        with pytest.raises(ValueError, match="Invalid tenant_id format"):
            create_signed_jwt(
                secret=_TEST_JWT_SECRET,
                user_id="u-check",
                username="op_check",
                role=AuthRoleEnum.ANALYST,
                tenant_id=bad_tenant,
                issuer="autosoc-api",
                audience="autosoc-operators",
                expires_in_seconds=300,
            )
        req = Request({"type": "http", "method": "GET", "path": "/api/v1/alerts", "headers": []})
        principal = AuthenticatedPrincipal(
            user_id="u-check",
            username="op_check",
            role=AuthRoleEnum.ANALYST,
            tenant_id=bad_tenant,
        )
        with pytest.raises(HTTPException) as exc_info:
            build_rate_limit_scope(req, principal)
        assert exc_info.value.status_code == 403

    # Valid boundary values (`2`-char `"t1"`, `64`-char max, uppercase `"Tenant-Alpha"`) succeed identically
    max_64 = "t" + ("a" * 63)
    for raw_t, expected_t in (("t1", "t1"), ("  Tenant-Alpha  ", "tenant-alpha"), (max_64, max_64)):
        assert normalize_tenant_id(raw_t, allow_none=False) == expected_t
        assert validate_strict_tenant_id(raw_t, allow_none=False) == expected_t
        store = ConfiguredUserAccountStore.from_json_str(
            json.dumps(
                [
                    {
                        "user_id": "u-ok",
                        "username": "op_ok",
                        "role": "analyst",
                        "tenant_id": raw_t,
                        "password_hash": pw_hash,
                    }
                ]
            )
        )
        acct = store.find_by_user_id("u-ok")
        assert acct is not None and acct.tenant_id == expected_t
        _tok, claims = create_signed_jwt(
            secret=_TEST_JWT_SECRET,
            user_id="u-ok",
            username="op_ok",
            role=AuthRoleEnum.ANALYST,
            tenant_id=raw_t,
            issuer="autosoc-api",
            audience="autosoc-operators",
            expires_in_seconds=300,
        )
        assert claims.tenant_id == expected_t

    # `None` optional normalizes cleanly to `None`; blank whitespace fails closed even when `allow_none=True`
    assert normalize_tenant_id(None, allow_none=True) is None
    assert validate_strict_tenant_id(None, allow_none=True) is None
    with pytest.raises(TenantIsolationError):
        normalize_tenant_id("   ", allow_none=True)
    with pytest.raises(TenantIsolationError):
        normalize_tenant_id("   ", allow_none=False)
    with pytest.raises(KnowledgeValidationError):
        validate_strict_tenant_id("   ", allow_none=True)

    # Workstream C: Kafka factory default (`False`) vs opt-in `KAFKA_REQUIRE_TRUSTED_SENSOR_TENANT=True`
    prod = RecordingKafkaProducer()
    cfg_default = Settings(_env_file=None, KAFKA_SENSOR_TENANT_MAP_JSON='{"sensor-a": "tenant-alpha"}')
    bridge_default = build_kafka_ingestion_bridge_from_settings(
        cfg_default, kafka=KafkaService(producer_factory=lambda _c: prod)
    )
    assert bridge_default._require_trusted_sensor_tenant is False

    cfg_strict = Settings(
        _env_file=None,
        KAFKA_SENSOR_TENANT_MAP_JSON='{"sensor-a": "tenant-alpha"}',
        KAFKA_REQUIRE_TRUSTED_SENSOR_TENANT=True,
    )
    bridge_strict = build_kafka_ingestion_bridge_from_settings(
        cfg_strict, kafka=KafkaService(producer_factory=lambda _c: prod)
    )
    assert bridge_strict._require_trusted_sensor_tenant is True
