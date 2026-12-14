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
from sqlalchemy import func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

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
    Verify Phase 2 SQL migrations remain immutable (`001–012`), PO-approved SCH-71-01 Migration 014
    adds native `tenant_id` columns across all 12 ORM tables (Slot 013 reserved, 015+ TI DDL
    disabled), calibrated domain-aware RAG thresholds & strict Kafka sensor default are active,
    and Phase 4+ features remain disabled/unmounted.
    """
    sql_files = sorted(p.name for p in _MIGRATIONS_DIR.glob("*.sql"))
    assert sql_files == list(_SQL_MIGRATION_NAMES)
    assert "014_add_sch71_01_native_tenant_id_columns.sql" in sql_files
    assert not any(name.startswith(("013", "015")) for name in sql_files)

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
        assert "tenant_id" in tbl.columns

    cfg = Settings(_env_file=None)
    assert cfg.DETERMINISTIC_ALERT_BRIDGE_ENABLED is False
    assert cfg.SIGMA_DETECTION_ENABLED is False
    assert cfg.WEEK7_ALERT_ORCHESTRATION_ENABLED is False
    assert cfg.KAFKA_REQUIRE_TRUSTED_SENSOR_TENANT is True
    assert cfg.KNOWLEDGE_DOMAIN_MIN_SCORES_ENABLED is True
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

    # Workstream C (Post-Closeout PO-Approved Default): Kafka factory defaults strict `True`
    # while explicit opt-out `KAFKA_REQUIRE_TRUSTED_SENSOR_TENANT=False` stays configurable.
    prod = RecordingKafkaProducer()
    cfg_default = Settings(_env_file=None, KAFKA_SENSOR_TENANT_MAP_JSON='{"sensor-a": "tenant-alpha"}')
    bridge_default = build_kafka_ingestion_bridge_from_settings(
        cfg_default, kafka=KafkaService(producer_factory=lambda _c: prod)
    )
    assert bridge_default._require_trusted_sensor_tenant is True

    cfg_opt_out = Settings(
        _env_file=None,
        KAFKA_SENSOR_TENANT_MAP_JSON='{"sensor-a": "tenant-alpha"}',
        KAFKA_REQUIRE_TRUSTED_SENSOR_TENANT=False,
    )
    bridge_opt_out = build_kafka_ingestion_bridge_from_settings(
        cfg_opt_out, kafka=KafkaService(producer_factory=lambda _c: prod)
    )
    assert bridge_opt_out._require_trusted_sensor_tenant is False


def test_post_closeout_sch71_01_live_pg_upgrade_backfill_and_constraints() -> None:
    """
    PO-Approved SCH-71-01 Verification (`001–012 -> pre-014 seed -> 014 upgrade`):
      1. Clean tenant-alpha provenance chain backfills natively across all 12 pipeline tables.
      2. Pre-Day-73 unattributed chain (`metadata={}`) stays NULL across all 12 tables.
      3. Malformed metadata tenant (`Bad..Tenant`) and mixed-tenant detection/incident chains
         fail closed (`tenant_id IS NULL`) during backfill without raising constraint violations.
      4. Re-applying Migration 014 and calling `_apply_sch71_01_migration_014` is idempotent.
      5. PostgreSQL CHECK constraints reject direct invalid `tenant_id` inserts (`UPPER`, `'..'`),
         all composite `(tenant_id, ...)` indexes exist and are `indisvalid=true`, and repository
         queries read/filter native indexed `tenant_id` columns cleanly.
    """
    from app.core.tenant import make_tenant_scope
    from app.db.session import _apply_sch71_01_migration_014
    from app.events.query_contract import NormalizedEventQueryParams
    from app.events.repository import query_normalized_events
    from app.events.validation import compute_raw_hash
    from app.incidents.repository import query_incidents
    from app.incidents.schemas import IncidentQueryParams
    from tests.test_day44_45_central_integration import (
        _apply_sql_files,
        _create_isolated_database,
        _ensure_isolated_pg_or_skip,
    )

    admin_uri = asyncio.run(_ensure_isolated_pg_or_skip())
    db_name = f"autosoc_sch71_upg_{uuid4().hex[:10]}"
    pre_014_sqls = [_MIGRATIONS_DIR / n for n in _SQL_MIGRATION_NAMES if n < "013_"]
    mig_014 = [_MIGRATIONS_DIR / "014_add_sch71_01_native_tenant_id_columns.sql"]

    async def _run() -> None:
        iso_uri = await _create_isolated_database(admin_uri, db_name)
        eng = create_async_engine(iso_uri, poolclass=NullPool)
        factory = async_sessionmaker(eng, class_=AsyncSession, expire_on_commit=False)
        try:
            await _apply_sql_files(iso_uri, pre_014_sqls)

            # Seed pre-014 database: clean tenant-alpha chain, malformed tenant row, mixed detection & incident
            async with factory() as s:
                ing_a = str(uuid4())
                ev_a = str(uuid4())
                enr_a = str(uuid4())
                det_a = str(uuid4())
                dr_a = str(uuid4())
                al_a = str(uuid4())
                inc_a = str(uuid4())
                raw_a_id = (
                    await s.execute(
                        text(
                            "INSERT INTO raw_event_envelopes "
                            "(ingestion_id, source_type, sensor_id, ingest_time, raw_hash, raw_payload, "
                            "payload_size_bytes, possible_duplicate, processing_status) "
                            "VALUES (:iid, 'auth', 'sensor-a', '2026-12-14T10:00:00Z', :rh, '{}', 2, FALSE, 'accepted') "
                            "RETURNING id"
                        ),
                        {"iid": ing_a, "rh": compute_raw_hash("alpha-chain")},
                    )
                ).scalar_one()
                norm_a_id = (
                    await s.execute(
                        text(
                            "INSERT INTO normalized_events "
                            "(event_id, raw_envelope_id, ingestion_id, event_timestamp, source_type, sensor_id, "
                            "event_category, event_type, host, severity, metadata, normalization_status, "
                            "normalization_errors, normalization_warnings) "
                            "VALUES (:eid, :rid, :iid, '2026-12-14T10:00:00Z', 'auth', 'sensor-a', "
                            "'auth', 'auth.failure', 'alpha-host', 3, '{\"tenant_id\": \"tenant-alpha\"}'::jsonb, "
                            "'normalized', '[]'::jsonb, '[]'::jsonb) RETURNING id"
                        ),
                        {"eid": ev_a, "rid": raw_a_id, "iid": ing_a},
                    )
                ).scalar_one()
                await s.execute(
                    text(
                        "INSERT INTO event_enrichments "
                        "(enrichment_id, normalized_event_row_id, event_id, ingestion_id, provider, "
                        "enrichment_status, enrichment_data, provenance, enrichment_warnings, enrichment_errors, attempt_count) "
                        "VALUES (:enrid, :nid, :eid, :iid, 'geo', 'enriched', '{}'::jsonb, "
                        "'{\"tenant_id\": \"tenant-alpha\"}'::jsonb, '[]'::jsonb, '[]'::jsonb, 1)"
                    ),
                    {"enrid": enr_a, "nid": norm_a_id, "eid": ev_a, "iid": ing_a},
                )
                ev_list_json = json.dumps([ev_a])
                await s.execute(
                    text(
                        "INSERT INTO detections "
                        "(detection_id, dedup_key, rule_id, rule_name, severity, status, "
                        "detection_timestamp, first_observed_timestamp, last_observed_timestamp, "
                        "matched_event_count, host, matched_condition_summary, evidence_event_ids, evidence_refs) "
                        "VALUES (:did, :dk, 'DET-AUTH-001', 'SSH Brute', 3, 'acknowledged', "
                        "'2026-12-14T10:00:00Z', '2026-12-14T10:00:00Z', '2026-12-14T10:00:00Z', "
                        "1, 'alpha-host', 'summary', CAST(:evs AS jsonb), '[]'::jsonb)"
                    ),
                    {"did": det_a, "dk": f"dk-{det_a}", "evs": ev_list_json},
                )
                await s.execute(
                    text(
                        "INSERT INTO detection_lifecycle_history "
                        "(history_id, detection_id, previous_status, new_status, actor, reason) "
                        "VALUES (:hid, :did, 'open', 'acknowledged', 'analyst', 'ack')"
                    ),
                    {"hid": str(uuid4()), "did": det_a},
                )
                await s.execute(
                    text(
                        "INSERT INTO detection_results "
                        "(detection_id, normalized_event_row_id, source_event_id, ingestion_id, "
                        "source_event_ref, event_timestamp, detector_type, detector_id, detector_version, "
                        "severity, confidence, matched_indicators, evidence, mitre_tactics, mitre_techniques, rule_metadata) "
                        "VALUES (:did, :nid, :eid, :iid, '{\"tenant_id\":\"tenant-alpha\"}'::jsonb, "
                        "'2026-12-14T10:00:00Z', 'correlation', 'DET-AUTH-001', '1.0.0', 3, 0.67, "
                        "'[]'::jsonb, '[]'::jsonb, '[]'::jsonb, '[]'::jsonb, '{\"tenant_id\":\"tenant-alpha\"}'::jsonb)"
                    ),
                    {"did": dr_a, "nid": norm_a_id, "eid": ev_a, "iid": ing_a},
                )
                await s.execute(
                    text(
                        "INSERT INTO incidents "
                        "(incident_id, grouping_key, grouping_window_seconds, title, rule_family, primary_host, "
                        "affected_hosts, affected_users, severity, status, alert_count, alert_ids, event_ids, "
                        "mitre_tactics, mitre_techniques, llm_recommended_actions, timeline, first_seen, last_seen) "
                        "VALUES (:incid, :gk, 900, 'Alpha Inc', 'det-auth', 'alpha-host', '[]'::jsonb, '[]'::jsonb, "
                        "3, 'investigating', 1, '[]'::jsonb, '[]'::jsonb, '[]'::jsonb, '[]'::jsonb, '[]'::jsonb, "
                        "'[]'::jsonb, NOW(), NOW())"
                    ),
                    {"incid": inc_a, "gk": f"gk-{inc_a}"},
                )
                await s.execute(
                    text(
                        "INSERT INTO alerts "
                        "(alert_id, dedup_hash, dedup_bucket, dedup_window_seconds, detection_count, "
                        "detector_type, detector_id, detector_version, rule_name, severity, confidence, status, "
                        "host, latest_detection_result_id, incident_id, event_ids, detection_result_ids, "
                        "evidence, matched_indicators, mitre_tactics, mitre_techniques, alert_metadata, first_seen, last_seen) "
                        "VALUES (:aid, :dh, 1, 300, 1, 'correlation', 'DET-AUTH-001', '1.0.0', 'SSH Brute', "
                        "3, 0.67, 'acknowledged', 'alpha-host', :drid, :incid, '[]'::jsonb, '[]'::jsonb, '[]'::jsonb, "
                        "'[]'::jsonb, '[]'::jsonb, '[]'::jsonb, '{\"tenant_id\":\"tenant-alpha\"}'::jsonb, NOW(), NOW())"
                    ),
                    {"aid": al_a, "dh": compute_raw_hash(f"alert-{al_a}")[7:], "drid": dr_a, "incid": inc_a},
                )
                await s.execute(
                    text(
                        "INSERT INTO alert_detection_links (link_id, alert_id, detection_result_id, source_event_id) "
                        "VALUES (:lid, :aid, :drid, :eid)"
                    ),
                    {"lid": str(uuid4()), "aid": al_a, "drid": dr_a, "eid": ev_a},
                )
                await s.execute(
                    text(
                        "INSERT INTO alert_lifecycle_history (history_id, alert_id, previous_status, new_status, actor) "
                        "VALUES (:hid, :aid, 'open', 'acknowledged', 'analyst')"
                    ),
                    {"hid": str(uuid4()), "aid": al_a},
                )
                await s.execute(
                    text(
                        "INSERT INTO incident_alerts (link_id, incident_id, alert_id) VALUES (:lid, :incid, :aid)"
                    ),
                    {"lid": str(uuid4()), "incid": inc_a, "aid": al_a},
                )
                await s.execute(
                    text(
                        "INSERT INTO incident_lifecycle_history (history_id, incident_id, previous_status, new_status, actor) "
                        "VALUES (:hid, :incid, 'new', 'investigating', 'analyst')"
                    ),
                    {"hid": str(uuid4()), "incid": inc_a},
                )

                # Malformed legacy metadata ('Bad..Tenant') -> stays NULL fail-closed without error
                ing_bad, ev_bad = str(uuid4()), str(uuid4())
                raw_bad_id = (
                    await s.execute(
                        text(
                            "INSERT INTO raw_event_envelopes "
                            "(ingestion_id, source_type, sensor_id, ingest_time, raw_hash, raw_payload, "
                            "payload_size_bytes, possible_duplicate, processing_status) "
                            "VALUES (:iid, 'auth', 'sensor-bad', '2026-12-14T10:00:00Z', :rh, '{}', 2, FALSE, 'accepted') "
                            "RETURNING id"
                        ),
                        {"iid": ing_bad, "rh": compute_raw_hash("bad-chain")},
                    )
                ).scalar_one()
                await s.execute(
                    text(
                        "INSERT INTO normalized_events "
                        "(event_id, raw_envelope_id, ingestion_id, event_timestamp, source_type, sensor_id, "
                        "event_category, event_type, host, severity, metadata, normalization_status, "
                        "normalization_errors, normalization_warnings) "
                        "VALUES (:eid, :rid, :iid, '2026-12-14T10:00:00Z', 'auth', 'sensor-bad', "
                        "'auth', 'auth.failure', 'legacy-host', 3, '{\"tenant_id\": \"Bad..Tenant\"}'::jsonb, "
                        "'normalized', '[]'::jsonb, '[]'::jsonb)"
                    ),
                    {"eid": ev_bad, "rid": raw_bad_id, "iid": ing_bad},
                )

                # Mixed-tenant detection (alpha + unattributed) & mixed-tenant incident (alpha + beta) -> fail closed NULL
                mixed_det_id = str(uuid4())
                await s.execute(
                    text(
                        "INSERT INTO detections "
                        "(detection_id, dedup_key, rule_id, rule_name, severity, status, "
                        "detection_timestamp, first_observed_timestamp, last_observed_timestamp, "
                        "matched_event_count, host, matched_condition_summary, evidence_event_ids, evidence_refs) "
                        "VALUES (:did, :dk, 'DET-AUTH-001', 'Mixed Det', 3, 'open', "
                        "'2026-12-14T10:00:00Z', '2026-12-14T10:00:00Z', '2026-12-14T10:00:00Z', "
                        "2, 'mixed-host', 'summary', CAST(:evs AS jsonb), '[]'::jsonb)"
                    ),
                    {"did": mixed_det_id, "dk": f"dk-{mixed_det_id}", "evs": json.dumps([ev_a, ev_bad])},
                )
                mixed_inc_id = str(uuid4())
                al_mix_a, al_mix_b = str(uuid4()), str(uuid4())
                await s.execute(
                    text(
                        "INSERT INTO incidents "
                        "(incident_id, grouping_key, grouping_window_seconds, title, rule_family, primary_host, "
                        "affected_hosts, affected_users, severity, status, alert_count, alert_ids, event_ids, "
                        "mitre_tactics, mitre_techniques, llm_recommended_actions, timeline, first_seen, last_seen) "
                        "VALUES (:incid, :gk, 900, 'Mixed Inc', 'det-auth', 'mixed-host', '[]'::jsonb, '[]'::jsonb, "
                        "3, 'new', 2, '[]'::jsonb, '[]'::jsonb, '[]'::jsonb, '[]'::jsonb, '[]'::jsonb, "
                        "'[]'::jsonb, NOW(), NOW())"
                    ),
                    {"incid": mixed_inc_id, "gk": f"gk-{mixed_inc_id}"},
                )
                for aid_x, t_meta in ((al_mix_a, '{"tenant_id":"tenant-alpha"}'), (al_mix_b, '{"tenant_id":"tenant-beta"}')):
                    await s.execute(
                        text(
                            "INSERT INTO alerts "
                            "(alert_id, dedup_hash, dedup_bucket, dedup_window_seconds, detection_count, "
                            "detector_type, detector_id, detector_version, rule_name, severity, confidence, status, "
                            "host, incident_id, event_ids, detection_result_ids, evidence, matched_indicators, "
                            "mitre_tactics, mitre_techniques, alert_metadata, first_seen, last_seen) "
                            "VALUES (:aid, :dh, 1, 300, 1, 'correlation', 'DET-AUTH-001', '1.0.0', 'SSH Brute', "
                            "3, 0.67, 'open', 'mixed-host', :incid, '[]'::jsonb, '[]'::jsonb, '[]'::jsonb, "
                            "'[]'::jsonb, '[]'::jsonb, '[]'::jsonb, CAST(:meta AS jsonb), NOW(), NOW())"
                        ),
                        {"aid": aid_x, "dh": compute_raw_hash(f"mix-{aid_x}")[7:], "incid": mixed_inc_id, "meta": t_meta},
                    )
                await s.commit()

            # Apply Migration 014 TWICE + idempotent session helper
            await _apply_sql_files(iso_uri, mig_014)
            await _apply_sql_files(iso_uri, mig_014)
            async with eng.begin() as conn:
                await conn.run_sync(_apply_sch71_01_migration_014)

            async with factory() as s:
                table_where = (
                    ("raw_event_envelopes", "ingestion_id", ing_a),
                    ("normalized_events", "event_id", ev_a),
                    ("event_enrichments", "enrichment_id", enr_a),
                    ("detections", "detection_id", det_a),
                    ("detection_lifecycle_history", "detection_id", det_a),
                    ("detection_results", "detection_id", dr_a),
                    ("alerts", "alert_id", al_a),
                    ("alert_detection_links", "alert_id", al_a),
                    ("alert_lifecycle_history", "alert_id", al_a),
                    ("incidents", "incident_id", inc_a),
                    ("incident_alerts", "incident_id", inc_a),
                    ("incident_lifecycle_history", "incident_id", inc_a),
                )
                for tbl, col, val in table_where:
                    got_t = await s.scalar(text(f"SELECT tenant_id FROM {tbl} WHERE {col} = :v"), {"v": val})
                    assert got_t == "tenant-alpha", f"Backfill mismatch on {tbl}: {got_t!r}"

                assert await s.scalar(text("SELECT tenant_id FROM normalized_events WHERE event_id = :v"), {"v": ev_bad}) is None
                assert await s.scalar(text("SELECT tenant_id FROM raw_event_envelopes WHERE ingestion_id = :v"), {"v": ing_bad}) is None
                assert await s.scalar(text("SELECT tenant_id FROM detections WHERE detection_id = :v"), {"v": mixed_det_id}) is None
                assert await s.scalar(text("SELECT tenant_id FROM incidents WHERE incident_id = :v"), {"v": mixed_inc_id}) is None

                with pytest.raises(IntegrityError):
                    await s.execute(
                        text("UPDATE normalized_events SET tenant_id = 'bad..tenant' WHERE event_id = :v"),
                        {"v": ev_bad},
                    )
                await s.rollback()

                ev_rows, ev_total = await query_normalized_events(
                    s, NormalizedEventQueryParams(limit=20), tenant_scope=make_tenant_scope("tenant-alpha")
                )
                assert ev_total == 1 and ev_rows[0].event_id == ev_a and ev_rows[0].tenant_id == "tenant-alpha"
                inc_rows, inc_total = await query_incidents(
                    s, IncidentQueryParams(limit=20), tenant_scope=make_tenant_scope("tenant-alpha")
                )
                assert inc_total == 1 and inc_rows[0].incident_id == inc_a and inc_rows[0].tenant_id == "tenant-alpha"

                idx_rows = (
                    await s.execute(
                        text(
                            "SELECT c.relname, i.indisvalid FROM pg_index i "
                            "JOIN pg_class c ON c.oid = i.indexrelid "
                            "WHERE c.relname IN ('uq_detections_tenant_dedup_key', 'uq_alerts_tenant_dedup_hash', 'idx_incidents_tenant_active_cluster')"
                        )
                    )
                ).all()
                assert {r[0]: r[1] for r in idx_rows} == {
                    "uq_detections_tenant_dedup_key": True,
                    "uq_alerts_tenant_dedup_hash": True,
                    "idx_incidents_tenant_active_cluster": True,
                }
        finally:
            await eng.dispose()
            await _drop_isolated_database(admin_uri, db_name)

    asyncio.run(_run())


def test_post_closeout_domain_aware_rag_thresholds_and_strict_kafka_default() -> None:
    """
    PO-Approved Policy Verification:
      1. Domain-aware `KNOWLEDGE_DOMAIN_MIN_SCORES` (`0.38 / 0.45 / 0.48`) enforces per-domain
         cutoffs on neural retrieval when `request.min_score is None`, honors explicit `request.min_score`,
         allows opt-out via `KNOWLEDGE_DOMAIN_MIN_SCORES_ENABLED=False`, and validates Settings strictly.
      2. `build_kafka_ingestion_bridge_from_settings()` defaults `require_trusted_sensor_tenant=True`,
         routing unmapped/spoofed Kafka sensors cleanly to DLQ even without explicit opt-in flags.
    """
    from types import SimpleNamespace
    from pydantic import ValidationError
    from app.events.kafka_bridge import build_kafka_ingestion_bridge_from_settings
    from app.events.kafka_contract import KafkaTopic
    from app.events.ingestion_service import IngestionService
    from app.knowledge.contracts import (
        EmbeddingResponse,
        KnowledgeDomainEnum,
        QdrantCollectionConfig,
        RAGMetadataFilter,
        RAGQueryRequest,
        RAGRetrievalStatusEnum,
    )
    from app.knowledge.retrieval import RAGRetrievalService
    from app.knowledge.storage import QdrantKnowledgeStore
    from app.services.kafka_client import KafkaService
    from tests.test_day34_redis_kafka_runtime import FakeKafkaConsumer, FakeKafkaMessage, RecordingKafkaProducer

    default_cfg = Settings(_env_file=None, KNOWLEDGE_RAG_ENABLED=True)
    assert default_cfg.KNOWLEDGE_DOMAIN_MIN_SCORES_ENABLED is True
    assert default_cfg.KNOWLEDGE_DOMAIN_MIN_SCORES == {
        "incident_postmortem": 0.38,
        "detection_guidance": 0.45,
        "mitre_attack": 0.45,
        "threat_playbook": 0.48,
        "ioc_context": 0.48,
        "vendor_advisory": 0.48,
    }
    assert RAGQueryRequest(query="check").min_score is None

    for bad_map in (
        {"unknown_domain": 0.5},
        {"mitre_attack": True},
        {"mitre_attack": 1.2},
        {"mitre_attack": -0.1},
        {"mitre_attack": float("nan")},
    ):
        with pytest.raises(ValidationError):
            Settings(_env_file=None, KNOWLEDGE_DOMAIN_MIN_SCORES=bad_map)

    class _FakeNeuralAdapter:
        provider_id = "fake_neural_adapter"
        model_name = "all-minilm"
        vector_size = 4
        context_window_tokens = 512
        runtime_num_ctx_tokens = 256

        async def embed_texts(self, texts, *, timeout_seconds=None):
            return EmbeddingResponse(
                provider_id=self.provider_id,
                model_name=self.model_name,
                vector_size=4,
                vectors=[[0.5, 0.5, 0.5, 0.5] for _ in texts],
            )

    def _hit(cid: str, dom: KnowledgeDomainEnum, score: float) -> SimpleNamespace:
        return SimpleNamespace(
            id=cid,
            score=score,
            payload={
                "chunk_id": cid,
                "document_id": f"doc-{cid}",
                "tenant_id": "tenant-alpha",
                "source_id": "curated_mitre",
                "external_id": f"EXT-{cid}",
                "title": f"Title {cid}",
                "domain": dom.value,
                "chunk_index": 0,
                "total_chunks": 1,
                "text": f"Evidence text for {cid}",
                "collected_at": "2026-12-14T10:00:00Z",
                "is_expired": False,
                "revoked": False,
                "is_untrusted_data": False,
            },
        )

    class _FakeQdrantClient:
        async def get_collection(self, collection_name: str):
            return SimpleNamespace(
                config=SimpleNamespace(params=SimpleNamespace(vectors=SimpleNamespace(size=4, distance="Cosine")))
            )

        async def search(self, **kwargs):
            min_s = kwargs.get("score_threshold")
            raw = [
                _hit("pb-low", KnowledgeDomainEnum.THREAT_PLAYBOOK, 0.45),
                _hit("pm-pass", KnowledgeDomainEnum.INCIDENT_POSTMORTEM, 0.40),
                _hit("pm-low", KnowledgeDomainEnum.INCIDENT_POSTMORTEM, 0.35),
                _hit("mitre-pass", KnowledgeDomainEnum.MITRE_ATTACK, 0.46),
            ]
            if min_s is not None:
                raw = [h for h in raw if h.score >= float(min_s)]
            return raw[: int(kwargs.get("limit", 10))]

    async def _check_rag_and_kafka() -> None:
        store = QdrantKnowledgeStore(qdrant_svc=SimpleNamespace(client=_FakeQdrantClient()))
        col_cfg = QdrantCollectionConfig(collection_name="autosoc_domain_thresh_test", vector_size=4)
        rag_default = RAGRetrievalService(
            store=store,
            embedding_adapter=_FakeNeuralAdapter(),
            collection_config=col_cfg,
            settings_obj=default_cfg,
            enabled=True,
            tenant_id="tenant-alpha",
        )
        res_dom = await rag_default.retrieve(
            RAGQueryRequest(
                query="ssh brute force containment",
                top_k=5,
                filters=RAGMetadataFilter(
                    domains=[
                        KnowledgeDomainEnum.THREAT_PLAYBOOK,
                        KnowledgeDomainEnum.INCIDENT_POSTMORTEM,
                        KnowledgeDomainEnum.MITRE_ATTACK,
                    ]
                ),
            )
        )
        assert res_dom.status == RAGRetrievalStatusEnum.SUCCESS
        assert [c.chunk_id for c in res_dom.results] == ["mitre-pass", "pm-pass"]

        res_explicit = await rag_default.retrieve(RAGQueryRequest(query="ssh brute force", top_k=5, min_score=0.42))
        assert [c.chunk_id for c in res_explicit.results] == ["mitre-pass", "pb-low"]

        cfg_off = Settings(_env_file=None, KNOWLEDGE_RAG_ENABLED=True, KNOWLEDGE_DOMAIN_MIN_SCORES_ENABLED=False)
        rag_off = RAGRetrievalService(
            store=store,
            embedding_adapter=_FakeNeuralAdapter(),
            collection_config=col_cfg,
            settings_obj=cfg_off,
            enabled=True,
            tenant_id="tenant-alpha",
        )
        res_off = await rag_off.retrieve(RAGQueryRequest(query="ssh brute force", top_k=5))
        assert len(res_off.results) == 4

        prod = RecordingKafkaProducer()
        strict_default_bridge = build_kafka_ingestion_bridge_from_settings(
            None,
            kafka=KafkaService(producer_factory=lambda _c: prod),
            ingestion_service=IngestionService(dedup_cache=None),
        )
        assert strict_default_bridge._require_trusted_sensor_tenant is True
        spoof_env = _envelope_for_auth_failure(
            ts_str="2026-12-14T10:00:00Z",
            host="host-spoof",
            user="root",
            source_ip="203.0.113.99",
            pid=1111,
            port=22222,
            sensor_id="unmapped-rogue-sensor",
        )
        dlq_out = await strict_default_bridge.process_message(
            FakeKafkaMessage(
                topic=KafkaTopic.RAW_AUTH.value,
                value=json.dumps(spoof_env).encode("utf-8"),
                headers=[("X-Tenant-Id", b"tenant-alpha")],
            ),
            consumer=FakeKafkaConsumer(),
        )
        assert dlq_out.outcome == "dlq_routed"
        assert dlq_out.committed is True
        assert any("untrusted_tenant_boundary" in str(m.get("value", "")) for m in prod.produced)

    asyncio.run(_check_rag_and_kafka())
