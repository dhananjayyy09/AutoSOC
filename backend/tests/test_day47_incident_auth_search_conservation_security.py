"""
AutoSOC Day 47 — Incident Grouping, Auth/RBAC Adversarial Validation, Search Security,
32-Event Benign Corpus, Pipeline Conservation, Sigma Regression & FE/BE Alignment (Pranjal)

Covers Day 47 requirements (§7-§12):
  1. All 12 Incident grouping & lifecycle security scenarios on isolated PG + parity vs `grouping.py`
  2. Adversarial Auth/RBAC (`401`/`403`/forged headers/OCC `409`), real Redis `429 + Retry-After`, audit redaction
  3. Event API & GIN FTS search security (SQLi, wildcard escaping, pagination, Day 27 compat + auth-ready clone)
  4. Full pipeline conservation (`Raw -> Normalized -> DetectionResult -> Alert -> Incident`),
     32 benign fixtures + malicious synthetic fixture + secret zero-leakage
  5. Sigma 40-rule + 4 deterministic rule + 64 ceiling + 6 retained telemetry gap regression
  6. Frontend/backend security contract alignment verification (`OpenAPI` vs `frontend/src/*`)
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import json
import logging
from pathlib import Path
import sys
from typing import Any, Dict, List, Optional, Tuple
from uuid import uuid4

from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

BACKEND_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = BACKEND_ROOT.parent
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from main import create_app  # noqa: E402
from app.alerts.dedup_contract import derive_rule_family  # noqa: E402
from app.alerts.models import AlertRecord  # noqa: E402
from app.alerts.schemas import AlertStatusEnum  # noqa: E402
from app.alerts.service import AlertService, to_alert_response  # noqa: E402
from app.api.v1.endpoints.events import get_detection_hook, router as events_router  # noqa: E402
from app.auth.rbac import (  # noqa: E402
    READ_ACCESS_ROLES,
    AuthenticatedPrincipal,
    AuthRoleEnum,
    get_token_verifier,
    require_roles,
)
from app.core.config import Settings, settings  # noqa: E402
from app.core.rate_limit import get_rate_limit_redis_service  # noqa: E402
from app.db.session import get_db  # noqa: E402
from app.detection.models import DetectionResultRecord  # noqa: E402
from app.detection.schemas import DetectorTypeEnum  # noqa: E402
from app.detection.sigma_config import DEFAULT_SIGMA_MAX_RULES  # noqa: E402
from app.detection.sigma_engine import SigmaDetectionEngine  # noqa: E402
from app.detection.sigma_factory import resolve_runtime_detection_hook  # noqa: E402
from app.detection.sigma_pipeline import (  # noqa: E402
    AUTOSOC_SIGMA_FIELD_MAP,
    DEFAULT_SIGMA_RULES_DIR,
    SigmaUnsupportedRuleError,
    load_sigma_rules_from_directory,
    parse_sigma_rule_yaml,
)
from app.events.models import NormalizedEvent, RawEventEnvelope  # noqa: E402
from app.events.normalizer import DeterministicEventNormalizer  # noqa: E402
from app.events.schemas import DnsFeatures, NormalizationStatusEnum, SourceTypeEnum  # noqa: E402
from app.events.validation import compute_raw_hash  # noqa: E402
from app.incidents.grouping import (  # noqa: E402
    IncidentGroupingCoordinator,
    IncidentWindowAnchorMode,
    InMemoryDurableIncidentStore,
)
from app.incidents.models import IncidentRecord  # noqa: E402
from app.incidents.repository import (  # noqa: E402
    IncidentGroupingAnchorPolicy,
    InvalidIncidentTransitionError,
)
from app.incidents.schemas import IncidentStatusEnum, IncidentStatusUpdateRequest  # noqa: E402
from app.incidents.service import IncidentService  # noqa: E402
from app.services.redis_client import RedisService  # noqa: E402

_MIGRATIONS_DIR = BACKEND_ROOT / "app" / "db" / "migrations"


def _db_uri_for(db_name: str) -> str:
    base, _sep, _orig = settings.async_database_uri.rpartition("/")
    return f"{base}/{db_name}"


async def _ensure_pg_or_skip() -> str:
    admin_uri = _db_uri_for("postgres")
    eng = create_async_engine(admin_uri, poolclass=NullPool)
    try:
        async with eng.connect() as conn:
            await conn.execute(text("SELECT 1"))
        return admin_uri
    except Exception as exc:
        pytest.skip(f"PostgreSQL unavailable for Day 47 isolated tests: {type(exc).__name__}")
    finally:
        await eng.dispose()


async def _create_isolated_db(admin_uri: str, prefix: str) -> Tuple[str, str]:
    db_name = f"{prefix}_{uuid4().hex[:10]}"
    admin_eng = create_async_engine(admin_uri, isolation_level="AUTOCOMMIT", poolclass=NullPool)
    try:
        async with admin_eng.connect() as conn:
            await conn.execute(text(f'CREATE DATABASE "{db_name}"'))
    finally:
        await admin_eng.dispose()

    db_uri = _db_uri_for(db_name)
    eng = create_async_engine(db_uri, poolclass=NullPool)
    try:
        for sql_file in sorted(_MIGRATIONS_DIR.glob("*.sql")):
            sql_text = sql_file.read_text(encoding="utf-8")
            async with eng.begin() as conn:
                raw_conn = await conn.get_raw_connection()
                await raw_conn.driver_connection.execute(sql_text)
    finally:
        await eng.dispose()
    return db_name, db_uri


async def _drop_isolated_db(admin_uri: str, db_name: str) -> None:
    admin_eng = create_async_engine(admin_uri, isolation_level="AUTOCOMMIT", poolclass=NullPool)
    try:
        async with admin_eng.connect() as conn:
            await conn.execute(
                text(
                    "SELECT pg_terminate_backend(pid) "
                    "FROM pg_stat_activity WHERE datname = :db AND pid <> pg_backend_pid()"
                ),
                {"db": db_name},
            )
            await conn.execute(text(f'DROP DATABASE IF EXISTS "{db_name}"'))
    finally:
        await admin_eng.dispose()


async def _seed_alert_row(
    session: AsyncSession,
    alert_svc: AlertService,
    *,
    host: str,
    detector_id: str,
    rule_metadata: Dict[str, Any],
    event_timestamp: str,
    severity: int = 3,
    extra_bucket_ts: Optional[str] = None,
    extra_severity: Optional[int] = None,
    tenant_id: Optional[str] = None,
) -> AlertRecord:
    """Create a persisted AlertRecord (optionally spanning first_seen..last_seen via dedup)."""
    events_spec = [(event_timestamp, severity)]
    if extra_bucket_ts is not None:
        events_spec.append((extra_bucket_ts, extra_severity or severity))

    last_rec: Optional[AlertRecord] = None
    for ts_str, sev_val in events_spec:
        ing_id = str(uuid4())
        ev_id = str(uuid4())
        det_id = str(uuid4())
        now_dt = datetime.now(timezone.utc)
        raw_body = json.dumps({"id": ev_id})
        raw_row = RawEventEnvelope(
            ingestion_id=ing_id,
            source_type=SourceTypeEnum.SYSMON.value,
            sensor_id="d47-inc-sensor",
            ingest_time=ts_str,
            raw_hash=compute_raw_hash(raw_body),
            raw_payload=raw_body,
            payload_size_bytes=len(raw_body.encode("utf-8")),
            possible_duplicate=False,
            processing_status="accepted",
            tenant_id=tenant_id,
            received_at=now_dt,
        )
        session.add(raw_row)
        await session.flush()

        norm_row = NormalizedEvent(
            event_id=ev_id,
            raw_envelope_id=raw_row.id,
            ingestion_id=ing_id,
            event_timestamp=ts_str,
            source_type=SourceTypeEnum.SYSMON.value,
            sensor_id="d47-inc-sensor",
            event_category="process",
            event_type="process.create",
            host=host,
            user_name="CORP\\incuser",
            severity=sev_val,
            tenant_id=tenant_id,
            event_metadata={"tenant_id": tenant_id} if tenant_id else {},
            normalization_status=NormalizationStatusEnum.NORMALIZED.value,
            normalization_errors=[],
            normalization_warnings=[],
            created_at=now_dt,
        )
        session.add(norm_row)
        await session.flush()

        det_row = DetectionResultRecord(
            detection_id=det_id,
            normalized_event_row_id=norm_row.id,
            source_event_id=ev_id,
            ingestion_id=ing_id,
            source_event_ref={
                "event_id": ev_id,
                "timestamp": ts_str,
                "host": host,
                "event_type": "process.create",
                **({"tenant_id": tenant_id} if tenant_id else {}),
            },
            event_timestamp=ts_str,
            detector_type=DetectorTypeEnum.RULE_SIGMA.value,
            detector_id=detector_id,
            detector_version="1.0.0",
            severity=sev_val,
            confidence=0.9,
            matched_indicators=["ps"],
            evidence=[],
            mitre_tactics=["TA0002"],
            mitre_techniques=["T1059.001"],
            explanation="Incident test alert",
            tenant_id=tenant_id,
            rule_metadata=rule_metadata,
            created_at=now_dt,
            updated_at=now_dt,
        )
        session.add(det_row)
        await session.commit()
        await session.refresh(norm_row)
        await session.refresh(det_row)
        out = await alert_svc.process_detection_result(session, det_row, norm_row)
        assert out.record is not None
        last_rec = out.record
    assert last_rec is not None
    return last_rec


# ---------------------------------------------------------------------------
# 1. All 12 Incident Grouping & Lifecycle Security Scenarios (Day 47 §7)
# ---------------------------------------------------------------------------


def test_day47_all_12_incident_grouping_and_lifecycle_scenarios_isolated_pg() -> None:
    """Verify all 12 Incident grouping/lifecycle cases on isolated PG + exact parity with grouping.py."""
    admin_uri = asyncio.run(_ensure_pg_or_skip())

    async def _run() -> None:
        db_name, db_uri = await _create_isolated_db(admin_uri, "autosoc_d47_inc")
        eng = create_async_engine(db_uri, poolclass=NullPool)
        fac = async_sessionmaker(eng, class_=AsyncSession, expire_on_commit=False)
        alert_svc = AlertService(min_severity_to_alert=2)
        inc_svc = IncidentService(
            grouping_window_seconds=900,
            anchor_policy=IncidentGroupingAnchorPolicy.FIXED_FIRST_SEEN,
        )
        pure_coord = IncidentGroupingCoordinator(
            store=InMemoryDurableIncidentStore(),
            window_seconds=900,
            anchor_mode=IncidentWindowAnchorMode.FIXED_FIRST_SEEN,
        )

        win_meta = {"title": "Win Proc", "logsource": {"product": "windows", "category": "process_creation"}}
        zeek_meta = {"title": "Zeek DNS", "logsource": {"product": "zeek", "service": "dns"}}

        try:
            async with fac() as s:
                # 1 & 5 & 7 & 10 & 11: Same host & family inside 900s, same-timestamp, exact 900s boundary, mixed sev (3,5,2), replay
                a_t0 = await _seed_alert_row(s, alert_svc, host="d47-h1", detector_id="6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001", rule_metadata=win_meta, event_timestamp="2026-12-06T10:00:00Z", severity=3)
                a_same = await _seed_alert_row(s, alert_svc, host="d47-h1", detector_id="6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1002", rule_metadata=win_meta, event_timestamp="2026-12-06T10:00:00Z", severity=2)
                a_900 = await _seed_alert_row(s, alert_svc, host="d47-h1", detector_id="6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1003", rule_metadata=win_meta, event_timestamp="2026-12-06T10:15:00Z", severity=5)
                a_low_after = await _seed_alert_row(s, alert_svc, host="d47-h1", detector_id="6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1004", rule_metadata=win_meta, event_timestamp="2026-12-06T10:04:00Z", severity=2)

                g1 = await inc_svc.group_alert(s, a_t0)
                g5 = await inc_svc.group_alert(s, a_same)
                g7 = await inc_svc.group_alert(s, a_900)
                g10 = await inc_svc.group_alert(s, a_low_after)
                g11_replay = await inc_svc.group_alert(s, a_900)

                p1 = pure_coord.group_alert(to_alert_response(a_t0))
                p5 = pure_coord.group_alert(to_alert_response(a_same))
                p7 = pure_coord.group_alert(to_alert_response(a_900))
                p10 = pure_coord.group_alert(to_alert_response(a_low_after))
                p11 = pure_coord.group_alert(to_alert_response(a_900))

                assert g1.disposition == "created" and p1.created_new is True
                assert g5.incident.incident_id == g1.incident.incident_id and p5.incident.incident_id == p1.incident.incident_id
                assert g7.incident.incident_id == g1.incident.incident_id and p7.incident.incident_id == p1.incident.incident_id
                assert g10.incident.incident_id == g1.incident.incident_id and p10.incident.incident_id == p1.incident.incident_id
                assert g10.incident.alert_count == p10.incident.alert_count == 4
                assert g10.incident.severity == p10.incident.severity == 5
                assert g11_replay.disposition == "replayed" and p11.idempotent_replay is True
                assert g11_replay.incident.alert_count == 4
                assert g10.incident.llm_triage_summary is None and g10.incident.llm_recommended_actions == []

                # (2) Outside 900s window (+901s) -> new incident
                a_out = await _seed_alert_row(s, alert_svc, host="d47-h1", detector_id="6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1005", rule_metadata=win_meta, event_timestamp="2026-12-06T10:15:01Z", severity=4)
                g2 = await inc_svc.group_alert(s, a_out)
                p2 = pure_coord.group_alert(to_alert_response(a_out))
                assert g2.disposition == "created" and g2.incident.incident_id != g1.incident.incident_id
                assert p2.created_new is True and p2.incident.incident_id != p1.incident.incident_id

                # (3) Different host & (4) Different rule_family -> separate incidents
                a_host2 = await _seed_alert_row(s, alert_svc, host="d47-h2", detector_id="6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001", rule_metadata=win_meta, event_timestamp="2026-12-06T10:02:00Z", severity=4)
                a_fam2 = await _seed_alert_row(s, alert_svc, host="d47-h1", detector_id="6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d5001", rule_metadata=zeek_meta, event_timestamp="2026-12-06T10:02:00Z", severity=4)
                g3 = await inc_svc.group_alert(s, a_host2)
                g4 = await inc_svc.group_alert(s, a_fam2)
                assert g3.incident.incident_id != g1.incident.incident_id
                assert g4.incident.incident_id != g1.incident.incident_id
                assert g4.incident.rule_family == "sigma:zeek.dns"

                # (6) Out-of-order arrival + multi-hit deduplicated Alert ([first_seen=12:01:00Z, last_seen=12:04:00Z]) into [12:05:00Z, 12:08:00Z]
                # Tests repository first_seen min merge parity with grouping.py!
                a_later = await _seed_alert_row(s, alert_svc, host="d47-ooo2", detector_id="6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001", rule_metadata=win_meta, event_timestamp="2026-12-06T12:05:00Z", extra_bucket_ts="2026-12-06T12:08:00Z", severity=3)
                a_earlier_multi = await _seed_alert_row(s, alert_svc, host="d47-ooo2", detector_id="6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1002", rule_metadata=win_meta, event_timestamp="2026-12-06T12:04:00Z", extra_bucket_ts="2026-12-06T12:01:00Z", severity=4)
                g_lat = await inc_svc.group_alert(s, a_later)
                g_ear = await inc_svc.group_alert(s, a_earlier_multi)
                p_lat = pure_coord.group_alert(to_alert_response(a_later))
                p_ear = pure_coord.group_alert(to_alert_response(a_earlier_multi))
                assert g_ear.disposition == "grouped" and p_ear.created_new is False
                assert g_ear.incident.first_seen == p_ear.incident.first_seen == "2026-12-06T12:01:00.000Z"
                assert g_ear.incident.last_seen == p_ear.incident.last_seen == "2026-12-06T12:08:00.000Z"
                assert g_ear.incident.severity == p_ear.incident.severity == 4

                # (8) 901s total span (cluster is [12:01:00Z, 12:08:00Z]; OOO alert starting at 11:52:59Z -> span = 12:08:00 - 11:52:59 = 901s > 900s)
                a_span901 = await _seed_alert_row(s, alert_svc, host="d47-ooo2", detector_id="6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1003", rule_metadata=win_meta, event_timestamp="2026-12-06T11:52:59Z", severity=4)
                g8 = await inc_svc.group_alert(s, a_span901)
                p8 = pure_coord.group_alert(to_alert_response(a_span901))
                assert g8.disposition == "created" and g8.incident.incident_id != g_lat.incident.incident_id
                assert p8.created_new is True and p8.incident.incident_id != p_lat.incident.incident_id

                # (12) Contained, closed, and false_positive terminal/frozen protection & invalid transitions
                for term_target in (IncidentStatusEnum.CONTAINED, IncidentStatusEnum.CLOSED, IncidentStatusEnum.FALSE_POSITIVE):
                    term_host = f"d47-term-{term_target.value}"
                    a_init = await _seed_alert_row(s, alert_svc, host=term_host, detector_id="6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001", rule_metadata=win_meta, event_timestamp="2026-12-06T13:00:00Z", severity=4)
                    g_init = await inc_svc.group_alert(s, a_init)
                    inc_id_term = g_init.incident.incident_id
                    # new -> investigating
                    await inc_svc.update_status(s, inc_id_term, IncidentStatusUpdateRequest(status="investigating"), actor="analyst_d47")  # type: ignore[arg-type]
                    if term_target == IncidentStatusEnum.CONTAINED:
                        await inc_svc.update_status(s, inc_id_term, IncidentStatusUpdateRequest(status="contained"), actor="analyst_d47")  # type: ignore[arg-type]
                    elif term_target == IncidentStatusEnum.CLOSED:
                        await inc_svc.update_status(s, inc_id_term, IncidentStatusUpdateRequest(status="contained"), actor="analyst_d47")  # type: ignore[arg-type]
                        await inc_svc.update_status(s, inc_id_term, IncidentStatusUpdateRequest(status="closed"), actor="analyst_d47")  # type: ignore[arg-type]
                        with pytest.raises(InvalidIncidentTransitionError):
                            await inc_svc.update_status(s, inc_id_term, IncidentStatusUpdateRequest(status="investigating"), actor="analyst_d47")  # type: ignore[arg-type]
                    else:
                        await inc_svc.update_status(s, inc_id_term, IncidentStatusUpdateRequest(status="false_positive"), actor="analyst_d47")  # type: ignore[arg-type]
                        with pytest.raises(InvalidIncidentTransitionError):
                            await inc_svc.update_status(s, inc_id_term, IncidentStatusUpdateRequest(status="contained"), actor="analyst_d47")  # type: ignore[arg-type]

                    # Subsequent alert within 60s on same host & family must NOT reopen/merge into frozen incident
                    a_late = await _seed_alert_row(s, alert_svc, host=term_host, detector_id="6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1002", rule_metadata=win_meta, event_timestamp="2026-12-06T13:01:00Z", severity=5)
                    g_late = await inc_svc.group_alert(s, a_late)
                    assert g_late.disposition == "created"
                    assert g_late.incident.incident_id != inc_id_term

                # (9) Concurrent incident grouping on isolated PG -> 1 Incident
                conc_alerts: List[AlertRecord] = []
                for idx in range(4):
                    conc_alerts.append(
                        await _seed_alert_row(
                            s,
                            alert_svc,
                            host="d47-conc-inc",
                            detector_id=f"6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d10{10+idx}",
                            rule_metadata=win_meta,
                            event_timestamp="2026-12-06T14:01:00Z",
                            severity=2 + (idx % 3),
                        )
                    )

            async def _group_w(ar: AlertRecord) -> str:
                async with fac() as ws:
                    res = await inc_svc.group_alert(ws, ar)
                    return res.incident.incident_id

            grouped = await asyncio.gather(*[_group_w(a) for a in conc_alerts])
            assert len(set(grouped)) == 1
        finally:
            await eng.dispose()
            await _drop_isolated_db(admin_uri, db_name)

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 2. Auth, RBAC, Real Redis Rate-Limit 429 & Audit Redaction (Day 47 §8)
# ---------------------------------------------------------------------------


def test_day47_auth_rbac_rate_limit_audit_and_occ_isolated_pg(
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Test fail-closed 401, forged headers, read_only 403, analyst 200, OCC 409, real Redis 429 & audit."""
    assert get_token_verifier() is None
    admin_uri = asyncio.run(_ensure_pg_or_skip())

    class TestVerifier:
        TOKENS = {
            "tok-ro-47": AuthenticatedPrincipal(user_id=f"u-ro-{uuid4().hex[:6]}", username="ro_d47", role=AuthRoleEnum.READ_ONLY, tenant_id="default"),
            "tok-an-47": AuthenticatedPrincipal(user_id=f"u-an-{uuid4().hex[:6]}", username="an_d47", role=AuthRoleEnum.ANALYST, tenant_id="default"),
        }

        async def verify_access_token(self, token: str) -> AuthenticatedPrincipal:
            if token not in self.TOKENS:
                raise ValueError("Bad token")
            return self.TOKENS[token]

    async def _seed_one(db_uri: str) -> Tuple[str, str]:
        eng = create_async_engine(db_uri, poolclass=NullPool)
        fac = async_sessionmaker(eng, class_=AsyncSession, expire_on_commit=False)
        alert_svc = AlertService(min_severity_to_alert=2)
        inc_svc = IncidentService()
        try:
            async with fac() as s:
                ar = await _seed_alert_row(
                    s,
                    alert_svc,
                    host="d47-rbac-h1",
                    detector_id="6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001",
                    rule_metadata={"title": "RBAC Test", "logsource": {"product": "windows", "category": "process_creation"}},
                    event_timestamp="2026-12-06T15:00:00Z",
                    severity=4,
                    tenant_id="default",
                )
                g = await inc_svc.group_alert(s, ar)
                return ar.alert_id, g.incident.incident_id
        finally:
            await eng.dispose()

    db_name, db_uri = asyncio.run(_create_isolated_db(admin_uri, "autosoc_d47_rbac"))
    alert_id, inc_id = asyncio.run(_seed_one(db_uri))
    eng = create_async_engine(db_uri, poolclass=NullPool)
    fac = async_sessionmaker(eng, class_=AsyncSession, expire_on_commit=False)

    async def _override_db():
        async with fac() as s:
            yield s

    # Unauth app (fail-closed)
    app_unauth = create_app()
    app_unauth.dependency_overrides[get_db] = _override_db
    c_unauth = TestClient(app_unauth)

    for path in (
        "/api/v1/alerts",
        f"/api/v1/alerts/{alert_id}",
        "/api/v1/incidents",
        f"/api/v1/incidents/{inc_id}",
        "/api/v1/stats/pipeline",
    ):
        assert c_unauth.get(path).status_code == 401
        assert c_unauth.get(path, headers={"X-Role": "admin", "Authorization": "Bearer forged.jwt.tok"}).status_code == 401
    assert c_unauth.patch(
        f"/api/v1/alerts/{alert_id}/status",
        json={"status": "acknowledged"},
        headers={"X-Role": "admin", "Authorization": "Bearer forged.jwt.tok"},
    ).status_code == 401

    # App with verifier + real Redis rate limiter (temporarily cap rate limit = 2/min cleanly)
    class RealRedisLimiterWrapper:
        async def check_rate_limit(self, scope: str, *, limit: int, window_seconds: int = 60):
            r = RedisService()
            await r.connect()
            try:
                return await r.check_rate_limit(scope, limit=limit, window_seconds=window_seconds)
            finally:
                await r.close()

    app_auth = create_app()
    app_auth.dependency_overrides[get_db] = _override_db
    app_auth.dependency_overrides[get_token_verifier] = lambda: TestVerifier()
    app_auth.dependency_overrides[get_rate_limit_redis_service] = lambda: RealRedisLimiterWrapper()
    c_auth = TestClient(app_auth)

    ro_h = {"Authorization": "Bearer tok-ro-47"}
    an_h = {"Authorization": "Bearer tok-an-47"}

    try:
        with caplog.at_level(logging.INFO, logger="autosoc.audit"):
            # Invalid bearer token fails 401 even when verifier configured
            assert c_auth.get("/api/v1/alerts", headers={"Authorization": "Bearer forged-tok"}).status_code == 401
            # read_only denied 403 on PATCH
            assert c_auth.patch(
                f"/api/v1/alerts/{alert_id}/status",
                json={"status": "acknowledged", "reason": "Bearer SecretShouldNotLeak47"},
                headers=ro_h,
            ).status_code == 403
            # analyst succeeds 200
            r_ok = c_auth.patch(
                f"/api/v1/alerts/{alert_id}/status",
                json={"status": "acknowledged", "expected_previous_status": "open", "reason": "Triaging"},
                headers=an_h,
            )
            assert r_ok.status_code == 200
            assert r_ok.json()["alert"]["status_updated_by"] == "an_d47"
            # OCC conflict / invalid transition -> 409
            assert c_auth.patch(
                f"/api/v1/alerts/{alert_id}/status",
                json={"status": "closed", "expected_previous_status": "open"},
                headers=an_h,
            ).status_code == 409

        # Incident PATCH stays unmounted (404 or 405)
        assert c_auth.patch(
            f"/api/v1/incidents/{inc_id}/status",
            json={"status": "investigating"},
            headers=an_h,
        ).status_code in (404, 405)

        # Real Redis rate-limit 429 + Retry-After verification
        monkeypatch.setattr(settings, "WEEK7_RATE_LIMIT_ENABLED", True)
        monkeypatch.setattr(settings, "WEEK7_RATE_LIMIT_PER_MINUTE", 2)
        assert c_auth.get("/api/v1/alerts", headers=ro_h).status_code == 200
        assert c_auth.get("/api/v1/alerts", headers=ro_h).status_code == 200
        r_429 = c_auth.get("/api/v1/alerts", headers=ro_h)
        assert r_429.status_code == 429
        assert int(r_429.headers["Retry-After"]) >= 1

        audit_msgs = "\n".join(rec.getMessage() for rec in caplog.records if rec.name == "autosoc.audit")
        assert "SecretShouldNotLeak47" not in audit_msgs
        assert "tok-an-47" not in audit_msgs and "tok-ro-47" not in audit_msgs
        assert "auth.verify_failed" in audit_msgs
        assert "authz.deny" in audit_msgs
        assert "alert_status_transition" in audit_msgs
    finally:
        asyncio.run(eng.dispose())
        asyncio.run(_drop_isolated_db(admin_uri, db_name))


# ---------------------------------------------------------------------------
# 3. Event API & Search Security (Day 27 Compat + Auth-Ready Clone) (§9)
# ---------------------------------------------------------------------------


def test_day47_event_api_search_security_compat_and_auth_readiness_isolated_pg() -> None:
    """Validate parameterized search, escaping, SQLi safety, bounds, compat & auth-ready router."""
    admin_uri = asyncio.run(_ensure_pg_or_skip())
    db_name, db_uri = asyncio.run(_create_isolated_db(admin_uri, "autosoc_d47_search"))
    eng = create_async_engine(db_uri, poolclass=NullPool)
    fac = async_sessionmaker(eng, class_=AsyncSession, expire_on_commit=False)

    async def _override_db():
        async with fac() as s:
            yield s

    app = create_app()
    app.dependency_overrides[get_db] = _override_db
    client = TestClient(app)

    try:
        # Ingest 2 Sysmon events: one with literal `%_\\` wildcard markers + secret in command_line, one unrelated
        xml_wild = (
            "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
            "<System><Provider Name='Microsoft-Windows-Sysmon'/><EventID>1</EventID><EventRecordID>1</EventRecordID>"
            "<TimeCreated SystemTime='2026-12-06T09:00:00.000Z'/><Computer>SRCH-H1</Computer></System>"
            "<EventData><Data Name='Image'>C:\\Windows\\cmd.exe</Data>"
            "<Data Name='CommandLine'>cmd.exe /c echo 100%_val\\secret Bearer RawCmdTok47</Data>"
            "<Data Name='User'>CORP\\suser</Data></EventData></Event>"
        )
        xml_other = (
            "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
            "<System><Provider Name='Microsoft-Windows-Sysmon'/><EventID>1</EventID><EventRecordID>2</EventRecordID>"
            "<TimeCreated SystemTime='2026-12-06T09:05:00.000Z'/><Computer>SRCH-H2</Computer></System>"
            "<EventData><Data Name='Image'>C:\\Windows\\notepad.exe</Data>"
            "<Data Name='CommandLine'>cmd.exe /c echo 100XvalYsecret</Data>"
            "<Data Name='User'>CORP\\suser</Data></EventData></Event>"
        )
        r1 = client.post(
            "/api/v1/events/ingest",
            json={
                "ingestion_id": str(uuid4()),
                "source_type": "sysmon",
                "sensor_id": "search-sec",
                "ingest_time": "2026-12-06T09:00:01Z",
                "raw_hash": compute_raw_hash(xml_wild),
                "raw_payload": xml_wild,
            },
        )
        r2 = client.post(
            "/api/v1/events/ingest",
            json={
                "ingestion_id": str(uuid4()),
                "source_type": "sysmon",
                "sensor_id": "search-sec",
                "ingest_time": "2026-12-06T09:05:01Z",
                "raw_hash": compute_raw_hash(xml_other),
                "raw_payload": xml_other,
            },
        )
        assert r1.status_code == 201 and r2.status_code == 201
        ev1_id = r1.json()["event_id"]
        ev2_id = r2.json()["event_id"]

        # Day 27 unauthenticated backward compat (`/events/normalized` & `/events`)
        assert client.get("/api/v1/events/normalized").status_code == 200
        assert client.get(f"/api/v1/events/normalized/{ev1_id}").status_code == 200
        assert client.get(f"/api/v1/events/{ev1_id}").status_code == 200

        # No raw_payload exposure on /events or /normalized
        r_ev1 = client.get(f"/api/v1/events/{ev1_id}")
        assert "raw_payload" not in r_ev1.json()
        assert "RawCmdTok47" not in r_ev1.text

        # Wildcard escaping: literal `100%_val\\secret` matches ONLY ev1, NOT ev2 (`100XvalYsecret`)
        r_wild = client.get("/api/v1/events", params={"command_line": r"100%_val\secret", "limit": 100})
        assert r_wild.status_code == 200
        wild_ids = [item["event_id"] for item in r_wild.json()["items"]]
        assert wild_ids == [ev1_id]

        # Domain wildcard escaping on live PG (`sub_1%wild.evil.test` vs `subX1Ywild.evil.test`)
        dns_wild = json.dumps(
            {
                "ts": 1796547600.0,
                "uid": "ZDOMW1",
                "id.orig_h": "10.47.2.1",
                "id.resp_h": "10.47.0.2",
                "id.resp_p": 53,
                "proto": "udp",
                "query": "sub_1%wild.evil.test",
                "qtype_name": "A",
                "rcode_name": "NOERROR",
                "log_type": "dns",
                "host": "srch-dns-h1",
            }
        )
        dns_other = json.dumps(
            {
                "ts": 1796547610.0,
                "uid": "ZDOMW2",
                "id.orig_h": "10.47.2.2",
                "id.resp_h": "10.47.0.2",
                "id.resp_p": 53,
                "proto": "udp",
                "query": "subX1Ywild.evil.test",
                "qtype_name": "A",
                "rcode_name": "NOERROR",
                "log_type": "dns",
                "host": "srch-dns-h2",
            }
        )
        r_d1 = client.post(
            "/api/v1/events/ingest",
            json={
                "ingestion_id": str(uuid4()),
                "source_type": "zeek",
                "sensor_id": "search-dns",
                "ingest_time": "2026-12-06T09:01:00Z",
                "raw_hash": compute_raw_hash(dns_wild),
                "raw_payload": dns_wild,
            },
        )
        r_d2 = client.post(
            "/api/v1/events/ingest",
            json={
                "ingestion_id": str(uuid4()),
                "source_type": "zeek",
                "sensor_id": "search-dns",
                "ingest_time": "2026-12-06T09:02:00Z",
                "raw_hash": compute_raw_hash(dns_other),
                "raw_payload": dns_other,
            },
        )
        assert r_d1.status_code == 201 and r_d2.status_code == 201
        r_dom_wild = client.get("/api/v1/events", params={"domain": "sub_1%wild.evil.test", "limit": 100})
        assert r_dom_wild.status_code == 200
        assert [item["event_id"] for item in r_dom_wild.json()["items"]] == [r_d1.json()["event_id"]]

        # SQLi payloads stay cleanly parameterized and never drop/leak rows
        for sqli in ("' OR '1'='1", "'; DROP TABLE normalized_events; --", "test' UNION SELECT 1--"):
            rsq = client.get("/api/v1/events", params={"command_line": sqli})
            assert rsq.status_code == 200 and rsq.json()["total"] == 0
            rsq_dom = client.get("/api/v1/events", params={"domain": sqli})
            assert rsq_dom.status_code in (200, 422)

        # Empty / whitespace search behaves cleanly as unfiltered
        assert client.get("/api/v1/events", params={"search": "   "}).json()["total"] == 4

        # Pagination & timestamp validation bounds
        assert client.get("/api/v1/events", params={"limit": 100}).status_code == 200
        for bad_q in (
            {"limit": 0},
            {"limit": 101},
            {"offset": -1},
            {"offset": 10001},
            {"start_time": "2026-12-06T09:00:00"},  # naive
            {"start_time": "2026-12-06T09:10:00Z", "end_time": "2026-12-06T09:00:00Z"},
            {"unknown_param": "x"},
        ):
            assert client.get("/api/v1/events", params=bad_q).status_code == 422
            assert client.get("/api/v1/events/normalized", params=bad_q).status_code == 422

        # Timezone-offset start_time boundary filtering (inclusive + deterministic ordering)
        r_tz = client.get(
            "/api/v1/events",
            params={"start_time": "2026-12-06T14:35:00+05:30", "sort_by": "created_at", "sort_order": "asc"},
        )
        assert r_tz.status_code == 200
        assert [item["event_id"] for item in r_tz.json()["items"]] == [ev2_id]

        # Enforced-auth readiness test on isolated clone app (does NOT mutate global router)
        auth_clone = FastAPI()
        auth_clone.include_router(
            events_router,
            prefix="/api/v1/events",
            dependencies=[Depends(require_roles(*READ_ACCESS_ROLES))],
        )
        auth_clone.dependency_overrides[get_db] = _override_db
        clone_client = TestClient(auth_clone)
        assert clone_client.get("/api/v1/events").status_code == 401
        assert clone_client.get("/api/v1/events/normalized").status_code == 401
    finally:
        asyncio.run(eng.dispose())
        asyncio.run(_drop_isolated_db(admin_uri, db_name))


# ---------------------------------------------------------------------------
# 4. Pipeline Conservation, 32-Event Benign Corpus & Malicious Fixture (§10 & §11)
# ---------------------------------------------------------------------------


def test_day47_pipeline_conservation_32_benign_and_malicious_isolated_pg(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Test 32 benign multi-source events -> 0 detections/alerts/incidents + mixed conservation."""
    # Preserve default SIGMA_DETECTION_ENABLED = False
    assert Settings(_env_file=None).SIGMA_DETECTION_ENABLED is False

    admin_uri = asyncio.run(_ensure_pg_or_skip())
    db_name, db_uri = asyncio.run(_create_isolated_db(admin_uri, "autosoc_d47_cons"))
    eng = create_async_engine(db_uri, poolclass=NullPool)
    fac = async_sessionmaker(eng, class_=AsyncSession, expire_on_commit=False)

    async def _override_db():
        async with fac() as s:
            yield s

    class AllowAllPrincipalVerifier:
        async def verify_access_token(self, token: str) -> AuthenticatedPrincipal:
            return AuthenticatedPrincipal(
                user_id="u-1",
                username="sec_tester",
                role=AuthRoleEnum.ANALYST,
                tenant_id="default",
            )

    sigma_hook = resolve_runtime_detection_hook(Settings(_env_file=None, SIGMA_DETECTION_ENABLED=True))
    assert sigma_hook is not None

    app = create_app()
    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_detection_hook] = lambda: sigma_hook
    app.dependency_overrides[get_token_verifier] = lambda: AllowAllPrincipalVerifier()
    client = TestClient(app)
    hdrs = {"Authorization": "Bearer any-test-tok"}

    # Build exact 32 deterministic benign fixtures (8 sysmon, 8 zeek, 8 suricata, 8 auth)
    benign_fixtures: List[Tuple[str, str]] = []
    for i in range(8):
        benign_fixtures.append(
            (
                "sysmon",
                f"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
                f"<System><Provider Name='Microsoft-Windows-Sysmon'/><EventID>1</EventID>"
                f"<EventRecordID>{100+i}</EventRecordID>"
                f"<TimeCreated SystemTime='2026-12-06T07:00:{i:02d}.000Z'/>"
                f"<Computer>BEN-SYS-{i}</Computer></System>"
                f"<EventData><Data Name='Image'>C:\\Windows\\explorer.exe</Data>"
                f"<Data Name='CommandLine'>explorer.exe</Data>"
                f"<Data Name='ParentImage'>C:\\Windows\\System32\\userinit.exe</Data>"
                f"<Data Name='User'>CORP\\user{i}</Data></EventData></Event>",
            )
        )
        benign_fixtures.append(
            (
                "zeek",
                json.dumps(
                    {
                        "ts": 1796540400.0 + i,
                        "uid": f"ZBEN47_{i}",
                        "id.orig_h": f"10.47.1.{i+1}",
                        "id.resp_h": "10.47.0.2",
                        "id.resp_p": 53,
                        "proto": "udp",
                        "query": f"portal-{i}.microsoft.com",
                        "qtype_name": "A",
                        "rcode_name": "NOERROR",
                        "log_type": "dns",
                        "host": f"zeek-ben-{i}",
                    }
                ),
            )
        )
        benign_fixtures.append(
            (
                "suricata",
                json.dumps(
                    {
                        "timestamp": f"2026-12-06T07:00:{20+i:02d}.000Z",
                        "event_type": "http",
                        "host": f"suricata-ben-{i}",
                        "src_ip": f"10.47.1.{i+1}",
                        "dest_ip": "10.47.0.30",
                        "dest_port": 443,
                        "proto": "TCP",
                        "http": {
                            "hostname": f"intranet-{i}.corp.local",
                            "url": "/health",
                            "http_method": "GET",
                            "status": 200,
                        },
                    }
                ),
            )
        )
        benign_fixtures.append(
            (
                "auth",
                f"2026-12-06T07:00:{30+i:02d}Z auth-ben-{i} sshd[20{i}]: Accepted publickey for alice{i} from 10.47.1.{i+1} port 5510{i} ssh2",
            )
        )
    assert len(benign_fixtures) == 32

    try:
        with caplog.at_level(logging.INFO):
            for idx, (src_type, raw_payload) in enumerate(benign_fixtures):
                resp = client.post(
                    "/api/v1/events/ingest",
                    json={
                        "ingestion_id": str(uuid4()),
                        "source_type": src_type,
                        "sensor_id": f"benign-corp-{idx:02d}",
                        "ingest_time": f"2026-12-06T07:01:{idx:02d}Z",
                        "raw_hash": compute_raw_hash(raw_payload),
                        "raw_payload": raw_payload,
                    },
                    headers=hdrs,
                )
                assert resp.status_code == 201, f"Fixture {idx} ({src_type}) failed: {resp.text}"

        st_benign = client.get("/api/v1/stats/pipeline", headers=hdrs).json()
        assert st_benign["raw_events_total"] == 32
        assert st_benign["normalized_events_total"] == 32
        assert st_benign["failed_normalizations_total"] == 0
        assert st_benign["detection_results_total"] == 0
        assert st_benign["alerts_total"] == 0
        assert st_benign["incidents_total"] == 0

        # Add 1 failed normalization + malicious Sigma events proving independent non-equal conservation
        corrupt_xml_payload = "<Event><Corrupt>broken</Event>"
        bad_resp = client.post(
            "/api/v1/events/ingest",
            json={
                "ingestion_id": str(uuid4()),
                "source_type": "sysmon",
                "sensor_id": "corrupt-sensor",
                "ingest_time": "2026-12-06T07:02:00Z",
                "raw_hash": compute_raw_hash(corrupt_xml_payload),
                "raw_payload": corrupt_xml_payload,
            },
            headers=hdrs,
        )
        assert bad_resp.status_code == 201
        assert bad_resp.json()["normalization_status"] == "failed"

        mal_1 = (
            "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
            "<System><Provider Name='Microsoft-Windows-Sysmon'/><EventID>1</EventID><EventRecordID>501</EventRecordID>"
            "<TimeCreated SystemTime='2026-12-06T07:02:10.000Z'/><Computer>WKST-CONS-01</Computer></System>"
            "<EventData><Data Name='Image'>C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe</Data>"
            "<Data Name='CommandLine'>powershell.exe -EncodedCommand ZQBjAGgAbwA= --password SecretCons47</Data>"
            "<Data Name='ParentImage'>C:\\Windows\\System32\\cmd.exe</Data>"
            "<Data Name='User'>CORP\\bob</Data></EventData></Event>"
        )
        mal_2 = (
            "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
            "<System><Provider Name='Microsoft-Windows-Sysmon'/><EventID>1</EventID><EventRecordID>502</EventRecordID>"
            "<TimeCreated SystemTime='2026-12-06T07:03:10.000Z'/><Computer>WKST-CONS-01</Computer></System>"
            "<EventData><Data Name='Image'>C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe</Data>"
            "<Data Name='CommandLine'>powershell.exe -EncodedCommand ZQBjAGgAbwA= --password SecretCons47B</Data>"
            "<Data Name='ParentImage'>C:\\Windows\\System32\\cmd.exe</Data>"
            "<Data Name='User'>CORP\\bob</Data></EventData></Event>"
        )
        r_m1 = client.post(
            "/api/v1/events/ingest",
            json={
                "ingestion_id": str(uuid4()),
                "source_type": "sysmon",
                "sensor_id": "cons-mal-1",
                "ingest_time": "2026-12-06T07:02:11Z",
                "raw_hash": compute_raw_hash(mal_1),
                "raw_payload": mal_1,
            },
            headers=hdrs,
        )
        r_m2 = client.post(
            "/api/v1/events/ingest",
            json={
                "ingestion_id": str(uuid4()),
                "source_type": "sysmon",
                "sensor_id": "cons-mal-2",
                "ingest_time": "2026-12-06T07:03:11Z",
                "raw_hash": compute_raw_hash(mal_2),
                "raw_payload": mal_2,
            },
            headers=hdrs,
        )
        assert r_m1.status_code == 201 and r_m2.status_code == 201

        async def _correlate_and_verify() -> int:
            alert_svc = AlertService(min_severity_to_alert=2)
            inc_svc = IncidentService()
            async with fac() as s:
                # Seed an extra severity=1 detection row to verify below-threshold retention
                m1_norm = await s.scalar(select(NormalizedEvent).where(NormalizedEvent.event_id == r_m1.json()["event_id"]))
                assert m1_norm is not None
                s.add(
                    DetectionResultRecord(
                        detection_id=str(uuid4()),
                        normalized_event_row_id=m1_norm.id,
                        source_event_id=m1_norm.event_id,
                        ingestion_id=m1_norm.ingestion_id,
                        source_event_ref={
                            "event_id": m1_norm.event_id,
                            "timestamp": "2026-12-06T07:02:10Z",
                            "host": "wkst-cons-01",
                            "event_type": "process.create",
                            "tenant_id": "default",
                        },
                        event_timestamp="2026-12-06T07:02:10Z",
                        detector_type=DetectorTypeEnum.RULE_SIGMA.value,
                        detector_id="6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d9999",
                        detector_version="1.0.0",
                        severity=1,
                        confidence=0.4,
                        matched_indicators=[],
                        evidence=[],
                        mitre_tactics=[],
                        mitre_techniques=[],
                        explanation="Info only finding",
                        tenant_id="default",
                        rule_metadata={"title": "Info Event", "logsource": {"product": "windows", "category": "process_creation"}},
                        created_at=datetime.now(timezone.utc),
                        updated_at=datetime.now(timezone.utc),
                    )
                )
                await s.commit()

                all_dets = list((await s.scalars(select(DetectionResultRecord))).all())
                all_norms = {
                    ev.event_id: ev
                    for ev in (await s.scalars(select(NormalizedEvent))).all()
                    if ev.event_id
                }
                for dr in all_dets:
                    out = await alert_svc.process_detection_result(s, dr, all_norms.get(dr.source_event_id))
                    if out.record is not None:
                        await inc_svc.group_alert(s, out.record)
                    # Immediate replay invariance
                    out_rep = await alert_svc.process_detection_result(s, dr, all_norms.get(dr.source_event_id))
                    if dr.severity < 2:
                        assert out_rep.disposition == "skipped_below_severity"
                    else:
                        assert out_rep.disposition == "replayed"
                return len(all_dets)

        det_total = asyncio.run(_correlate_and_verify())
        st_final = client.get("/api/v1/stats/pipeline", headers=hdrs).json()
        assert st_final["raw_events_total"] == 35
        assert st_final["normalized_events_total"] == 35
        assert st_final["failed_normalizations_total"] == 1
        assert st_final["detection_results_total"] == det_total >= 3
        # Below-threshold sev=1 + 300s bucket dedup means strictly fewer Alerts than DetectionResults
        assert 1 <= st_final["alerts_total"] < st_final["detection_results_total"]
        assert st_final["incidents_total"] == 1
        assert "SecretCons47" not in client.get("/api/v1/alerts", headers=hdrs).text
        assert "SecretCons47" not in client.get("/api/v1/incidents", headers=hdrs).text
        assert "SecretCons47" not in caplog.text
        assert "SecretCons47B" not in caplog.text

        # Sigma catalog state intact: 40 rules loaded, ceiling 64, 0 issues
        sigma_engine, sigma_report = SigmaDetectionEngine.from_directory()
        assert len(sigma_engine.rules) == 40
        assert sigma_report.issue_count == 0
        assert len(sigma_engine.invalid_rule_errors) == 0
        assert DEFAULT_SIGMA_MAX_RULES == 64
    finally:
        asyncio.run(eng.dispose())
        asyncio.run(_drop_isolated_db(admin_uri, db_name))


# ---------------------------------------------------------------------------
# 5. Frontend/Backend Security Contract Alignment (§12)
# ---------------------------------------------------------------------------


def test_day47_frontend_backend_security_contract_alignment() -> None:
    """Confirm BE OpenAPI & DTOs match FE types, query builders, polling cursor, and read-only incidents."""
    app = create_app()
    schema = app.openapi()
    paths = schema["paths"]

    # Backend routes mounted & excluded accurately
    assert "/api/v1/alerts" in paths
    assert "/api/v1/alerts/{alert_id}" in paths
    assert "/api/v1/alerts/{alert_id}/status" in paths and "patch" in paths["/api/v1/alerts/{alert_id}/status"]
    assert "/api/v1/incidents" in paths
    assert "/api/v1/incidents/{incident_id}" in paths
    assert "/api/v1/incidents/{incident_id}/status" not in paths
    assert "/api/v1/events" in paths and "/api/v1/events/normalized" in paths
    assert "/api/v1/stats/pipeline" in paths
    assert not any(p.startswith("/ws") for p in paths)

    # Alerts GET OpenAPI does NOT include unsupported source_ip/destination_ip
    alerts_get_params = {p["name"] for p in paths["/api/v1/alerts"]["get"].get("parameters", [])}
    assert "since" in alerts_get_params
    assert "source_ip" not in alerts_get_params
    assert "destination_ip" not in alerts_get_params

    # Frontend AlertQueryParams & buildAlertsQueryString omit source_ip/destination_ip cleanly
    fe_types = (REPO_ROOT / "frontend" / "src" / "types" / "index.ts").read_text(encoding="utf-8")
    fe_api = (REPO_ROOT / "frontend" / "src" / "lib" / "api.ts").read_text(encoding="utf-8")
    alert_iface_start = fe_types.index("export interface AlertQueryParams")
    alert_iface_block = fe_types[alert_iface_start:alert_iface_start + 500]
    assert "source_ip" not in alert_iface_block and "destination_ip" not in alert_iface_block
    build_qs_start = fe_api.index("export function buildAlertsQueryString")
    build_qs_block = fe_api[build_qs_start:build_qs_start + 1300]
    assert '"source_ip"' not in build_qs_block and '"destination_ip"' not in build_qs_block

    # Incident UI stays read-only by default matching unmounted PATCH /incidents/{id}/status
    fe_inc_dash = (REPO_ROOT / "frontend" / "src" / "features" / "incidents" / "incidents-dashboard.tsx").read_text(encoding="utf-8")
    assert "enableStatusMutation = false" in fe_inc_dash

    # Realtime polling hook uses `?since=`, overlap window, and alert_id dedup Map
    fe_hook = (REPO_ROOT / "frontend" / "src" / "hooks" / "use-realtime-alerts.ts").read_text(encoding="utf-8")
    assert "CURSOR_OVERLAP_WINDOW_MS" in fe_hook and "since:" in fe_hook and "alert_id" in fe_hook

    # Enum parity checks
    assert {e.value for e in AlertStatusEnum} == {"open", "acknowledged", "closed", "false_positive"}
    assert {e.value for e in IncidentStatusEnum} == {"new", "investigating", "contained", "closed", "false_positive"}


def test_day47_sigma_catalog_ceiling_and_retained_telemetry_gaps(tmp_path: Path) -> None:
    """Confirm 40 Sigma rules, 4 deterministic rule families, 64 rule ceiling, and all 6 retained gaps (§11)."""
    engine, report = SigmaDetectionEngine.from_directory()
    assert len(engine.rules) == 40
    assert report.issue_count == 0
    assert Settings(_env_file=None).SIGMA_DETECTION_ENABLED is False

    # Deterministic rule_family without UUID prefix reliance
    families = {
        r.metadata.rule_id: derive_rule_family(
            detector_type="rule_sigma",
            detector_id=r.metadata.rule_id,
            rule_metadata={"logsource": r.metadata.logsource},
        )
        for r in engine.rules
    }
    assert all(not fam.startswith("6d4a8e21") for fam in families.values())
    assert families == {
        r.metadata.rule_id: derive_rule_family(
            detector_type="rule_sigma",
            detector_id=r.metadata.rule_id,
            rule_metadata={"logsource": r.metadata.logsource},
        )
        for r in engine.rules
    }
    # 4 deterministic Day 28 rule families
    assert derive_rule_family(detector_type="rule_deterministic", detector_id="DET-AUTH-001") == "det-auth"
    assert derive_rule_family(detector_type="rule_deterministic", detector_id="DET-AUTH-002") == "det-auth"
    assert derive_rule_family(detector_type="rule_deterministic", detector_id="DET-DNS-001") == "det-dns"
    assert derive_rule_family(detector_type="rule_deterministic", detector_id="DET-NET-001") == "det-net"

    # 65th synthetic rule rejected by DEFAULT_SIGMA_MAX_RULES == 64 ceiling
    sample_yaml = next(DEFAULT_SIGMA_RULES_DIR.glob("*.yml")).read_text(encoding="utf-8")
    for idx in range(65):
        rule_uuid = f"6d4a8e21-8f2c-4a6b-9d1e-77000000{idx:04d}"
        patched_lines = [
            f"id: {rule_uuid}" if ln.startswith("id:") else ln
            for ln in sample_yaml.splitlines()
        ]
        (tmp_path / f"syn_{idx:03d}.yml").write_text("\n".join(patched_lines) + "\n", encoding="utf-8")
    cap_report = load_sigma_rules_from_directory(
        tmp_path,
        trusted_root=tmp_path,
        max_rules=DEFAULT_SIGMA_MAX_RULES,
    )
    assert len(cap_report.rules) == 64
    assert any(issue.error_type == "rule_limit_exceeded" for issue in cap_report.issues)

    # All 6 retained telemetry gaps verified unchanged:
    # 1. Zeek notice safely normalizes, unsupported as Sigma rule
    with pytest.raises(SigmaUnsupportedRuleError, match="notice"):
        parse_sigma_rule_yaml(
            "title: Zeek Notice\nid: 6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d9911\nstatus: experimental\nlogsource:\n  product: zeek\n  service: notice\ndetection:\n  sel:\n    message|contains: scan\n  condition: sel\n",
            source_name="gap_notice.yml",
        )
    notice_raw = json.dumps({"ts": 1796547600.0, "uid": "ZN47", "log_type": "notice", "note": "Scan::Port", "host": "zeek-47"})
    norm_notice = DeterministicEventNormalizer().normalize_envelope(
        {
            "ingestion_id": str(uuid4()),
            "source_type": "zeek",
            "sensor_id": "zeek-47",
            "ingest_time": "2026-12-06T09:05:00Z",
            "raw_hash": compute_raw_hash(notice_raw),
            "raw_payload": notice_raw,
        }
    )
    assert norm_notice.event is not None

    # 3. Linux su unsupported as Sigma rule
    with pytest.raises(SigmaUnsupportedRuleError, match="su"):
        parse_sigma_rule_yaml(
            "title: Linux Su\nid: 6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d9912\nstatus: experimental\nlogsource:\n  product: linux\n  service: su\ndetection:\n  sel:\n    message|contains: FAILED su\n  condition: sel\n",
            source_name="gap_su.yml",
        )

    # 2 & 4. Stateful Zeek conn fields & Sysmon EventID 8 thread-address fields stay unmapped
    for unmapped in ("conn_state", "history", "orig_bytes", "resp_bytes", "duration", "StartAddress", "StartModule", "StartFunction"):
        assert unmapped not in AUTOSOC_SIGMA_FIELD_MAP

    # 5. DNS response-size fields remain excluded from DnsFeatures
    assert set(DnsFeatures.model_fields.keys()) == {"domain_length", "subdomain_count", "tld", "domain_entropy"}

    # 6. Catalog ceiling stays 64 (not hardcoded 40)
    assert DEFAULT_SIGMA_MAX_RULES == 64
