"""
AutoSOC Day 44-45 Central Cross-Stack Integration Verification Suite

Validates end-to-end central integration across DJ's persistence/REST layer,
Pranjal's security mapping/Sigma catalog/grouping semantics, and Shreyash's
API/RBAC/polling wire contracts strictly against isolated ephemeral PostgreSQL
databases (leaving developer working DB `autosoc_db` untouched):
  1. Isolated DB Migrations 001-012 fresh bootstrap & 001-009 -> 010-012 upgrade
  2. Single authoritative DetectionResult -> Alert mapping reconciliation
     (AlertService.build_candidate == detection_result_to_alert_candidate parity)
  3. Scenario A: Benign synthetic event -> 0 detections -> 0 alerts -> 0 incidents
  4. Scenario B: Malicious synthetic event -> real Sigma -> Alert -> Incident -> REST
  5. Scenario C & D: DetectionResult replay idempotency + Redis failure + 300s buckets
  6. Scenario E: Incident grouping fixed_first_seen out-of-order total-span check + terminal state
  7. Scenario F: Fail-closed 401, RBAC 403/200, OCC 409, audit redaction, Day 27 compat
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import json
import logging
from pathlib import Path
import sys
from typing import Any, Dict, List, Optional, Tuple
from uuid import uuid4

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import delete, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from main import create_app  # noqa: E402
from app.alerts.dedup_contract import (  # noqa: E402
    AlertContractValidationError,
    build_alert_dedup_redis_key,
)
from app.alerts.mapper import detection_result_to_alert_candidate  # noqa: E402
from app.alerts.models import (  # noqa: E402
    AlertDetectionLinkRecord,
    AlertLifecycleHistoryRecord,
    AlertRecord,
)
from app.alerts.schemas import AlertStatusEnum  # noqa: E402
from app.alerts.service import AlertService  # noqa: E402
from app.api.v1.endpoints.events import get_detection_hook  # noqa: E402
from app.auth.rbac import (  # noqa: E402
    AuthenticatedPrincipal,
    AuthRoleEnum,
    get_token_verifier,
)
from app.core.config import Settings, settings  # noqa: E402
from app.core.rate_limit import get_rate_limit_redis_service  # noqa: E402
from app.db.session import get_db  # noqa: E402
from app.detection.models import DetectionResultRecord  # noqa: E402
from app.detection.schemas import DetectorTypeEnum  # noqa: E402
from app.detection.sigma_factory import resolve_runtime_detection_hook  # noqa: E402
from app.events.models import NormalizedEvent, RawEventEnvelope  # noqa: E402
from app.events.schemas import NormalizationStatusEnum, SourceTypeEnum  # noqa: E402
from app.events.validation import compute_raw_hash  # noqa: E402
from app.incidents.models import IncidentRecord  # noqa: E402
from app.incidents.repository import IncidentGroupingAnchorPolicy  # noqa: E402
from app.incidents.schemas import IncidentStatusUpdateRequest  # noqa: E402
from app.incidents.service import IncidentService  # noqa: E402
from app.services.redis_client import RedisRateLimitOutcome, RedisService  # noqa: E402

_MIGRATIONS_DIR = BACKEND_ROOT / "app" / "db" / "migrations"


def _db_uri_for(db_name: str) -> str:
    base, _sep, _orig = settings.async_database_uri.rpartition("/")
    return f"{base}/{db_name}"


async def _ensure_isolated_pg_or_skip() -> str:
    admin_uri = _db_uri_for("postgres")
    eng = create_async_engine(admin_uri, poolclass=NullPool)
    try:
        async with eng.connect() as conn:
            await conn.execute(text("SELECT 1"))
        return admin_uri
    except Exception as exc:
        pytest.skip(f"PostgreSQL unavailable for central integration tests: {type(exc).__name__}")
    finally:
        await eng.dispose()


async def _create_isolated_database(admin_uri: str, db_name: str) -> str:
    admin_eng = create_async_engine(admin_uri, isolation_level="AUTOCOMMIT", poolclass=NullPool)
    try:
        async with admin_eng.connect() as conn:
            await conn.execute(text(f'CREATE DATABASE "{db_name}"'))
    finally:
        await admin_eng.dispose()
    return _db_uri_for(db_name)


async def _drop_isolated_database(admin_uri: str, db_name: str) -> None:
    admin_eng = create_async_engine(admin_uri, isolation_level="AUTOCOMMIT", poolclass=NullPool)
    try:
        async with admin_eng.connect() as conn:
            await conn.execute(
                text(
                    "SELECT pg_terminate_backend(pid) "
                    "FROM pg_stat_activity "
                    "WHERE datname = :db AND pid <> pg_backend_pid()"
                ),
                {"db": db_name},
            )
            await conn.execute(text(f'DROP DATABASE IF EXISTS "{db_name}"'))
    finally:
        await admin_eng.dispose()


async def _apply_sql_files(db_uri: str, sql_files: List[Path]) -> None:
    eng = create_async_engine(db_uri, poolclass=NullPool)
    try:
        for sql_file in sql_files:
            sql_text = sql_file.read_text(encoding="utf-8")
            async with eng.begin() as conn:
                raw_conn = await conn.get_raw_connection()
                await raw_conn.driver_connection.execute(sql_text)
    finally:
        await eng.dispose()


# ---------------------------------------------------------------------------
# 1. Isolated DB Migrations 001-012 (Fresh + Phase 2 Upgrade)
# ---------------------------------------------------------------------------


def test_central_isolated_db_fresh_and_phase2_upgrade_migrations_001_to_012() -> None:
    admin_uri = asyncio.run(_ensure_isolated_pg_or_skip())
    all_sqls = sorted(_MIGRATIONS_DIR.glob("*.sql"))
    assert [p.name for p in all_sqls][:2] == [
        "001_create_raw_event_envelopes.sql",
        "002_create_normalized_events.sql",
    ]
    assert [p.name for p in all_sqls][-4:] == [
        "010_create_alerts.sql",
        "011_create_incidents.sql",
        "012_add_week7_search_and_fts_indexes.sql",
        "014_add_sch71_01_native_tenant_id_columns.sql",
    ]
    pre_week7_sqls = [p for p in all_sqls if p.name < "010_"]
    week7_sqls = [p for p in all_sqls if p.name >= "010_"]

    fresh_db = f"autosoc_int_fresh_{uuid4().hex[:10]}"
    upgrade_db = f"autosoc_int_upg_{uuid4().hex[:10]}"

    async def _run() -> None:
        fresh_uri = await _create_isolated_database(admin_uri, fresh_db)
        upgrade_uri = await _create_isolated_database(admin_uri, upgrade_db)
        try:
            # A. Fresh isolated DB executing 001 -> 012 + idempotent repeat of 010 -> 012
            await _apply_sql_files(fresh_uri, all_sqls)
            await _apply_sql_files(fresh_uri, week7_sqls)

            fresh_eng = create_async_engine(fresh_uri, poolclass=NullPool)
            try:
                async with fresh_eng.connect() as conn:
                    tables = set(
                        (
                            await conn.scalars(
                                text("SELECT tablename FROM pg_tables WHERE schemaname = 'public'")
                            )
                        ).all()
                    )
                    assert {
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
                    }.issubset(tables)

                    constraints = set(
                        (
                            await conn.scalars(
                                text("SELECT conname FROM pg_constraint")
                            )
                        ).all()
                    )
                    assert {
                        "uq_alerts_alert_id",
                        "uq_alerts_dedup_hash",
                        "uq_adl_detection_result_id",
                        "uq_alh_alert_prev_status",
                        "uq_incidents_incident_id",
                        "uq_incident_alerts_alert_id",
                        "uq_ilh_incident_prev_status",
                        "fk_alerts_latest_detection_result",
                        "fk_alerts_incident_id",
                    }.issubset(constraints)

                    indexes = set(
                        (
                            await conn.scalars(
                                text("SELECT indexname FROM pg_indexes WHERE schemaname = 'public'")
                            )
                        ).all()
                    )
                    assert {
                        "idx_alerts_updated_at_alert_id",
                        "idx_incidents_active_cluster",
                        "idx_normalized_events_command_line_fts",
                        "idx_normalized_events_domain_fts",
                        "idx_alerts_search_fts",
                        "idx_incidents_search_fts",
                    }.issubset(indexes)
            finally:
                await fresh_eng.dispose()

            # B. Phase 2 upgrade DB: apply 001..009, seed Phase 2 data, then apply 010..012
            await _apply_sql_files(upgrade_uri, pre_week7_sqls)
            upg_eng = create_async_engine(upgrade_uri, poolclass=NullPool)
            upg_fac = async_sessionmaker(upg_eng, class_=AsyncSession, expire_on_commit=False)
            try:
                seeded_det_id = str(uuid4())
                seeded_ev_id = str(uuid4())
                seeded_ing_id = str(uuid4())
                now_utc = datetime.now(timezone.utc)
                async with upg_fac() as s:
                    raw_row_id = (
                        await s.execute(
                            text(
                                "INSERT INTO raw_event_envelopes ("
                                "  ingestion_id, source_type, sensor_id, ingest_time, raw_hash, "
                                "  raw_payload, payload_size_bytes, possible_duplicate, processing_status, received_at"
                                ") VALUES ("
                                "  :iid, 'sysmon', 'upgrade-sensor', '2026-12-05T10:00:00Z', :rh, "
                                "  :rp, 16, FALSE, 'accepted', :rx"
                                ") RETURNING id"
                            ),
                            {
                                "iid": seeded_ing_id,
                                "rh": compute_raw_hash('{"upgrade":true}'),
                                "rp": '{"upgrade":true}',
                                "rx": now_utc,
                            },
                        )
                    ).scalar_one()
                    norm_row_id = (
                        await s.execute(
                            text(
                                "INSERT INTO normalized_events ("
                                "  event_id, raw_envelope_id, ingestion_id, event_timestamp, "
                                "  source_type, sensor_id, event_category, event_type, host, severity, "
                                "  metadata, normalization_status, normalization_errors, normalization_warnings, created_at"
                                ") VALUES ("
                                "  :eid, :raw_id, :iid, '2026-12-05T10:00:00Z', "
                                "  'sysmon', 'upgrade-sensor', 'process', 'process.create', 'upgrade-host-01', 4, "
                                "  '{}'::jsonb, 'normalized', '[]'::jsonb, '[]'::jsonb, :cx"
                                ") RETURNING id"
                            ),
                            {"eid": seeded_ev_id, "raw_id": raw_row_id, "iid": seeded_ing_id, "cx": now_utc},
                        )
                    ).scalar_one()
                    src_ref_json = json.dumps(
                        {
                            "event_id": seeded_ev_id,
                            "timestamp": "2026-12-05T10:00:00Z",
                            "host": "upgrade-host-01",
                            "event_type": "process.create",
                        }
                    )
                    rule_meta_json = json.dumps(
                        {
                            "rule_id": "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001",
                            "title": "Encoded PowerShell",
                            "logsource": {"product": "windows", "category": "process_creation"},
                        }
                    )
                    await s.execute(
                        text(
                            "INSERT INTO detection_results ("
                            "  detection_id, normalized_event_row_id, source_event_id, ingestion_id, "
                            "  source_event_ref, event_timestamp, detector_type, detector_id, detector_version, "
                            "  severity, confidence, matched_indicators, evidence, mitre_tactics, mitre_techniques, "
                            "  explanation, rule_metadata, created_at, updated_at"
                            ") VALUES ("
                            "  :did, :nid, :seid, :iid, CAST(:sref AS jsonb), '2026-12-05T10:00:00Z', "
                            "  'rule_sigma', '6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001', '1.0.0', 4, 0.9, "
                            "  '[\"EncodedCommand\"]'::jsonb, '[{\"field\":\"command_line\",\"value\":\"powershell -Enc x\"}]'::jsonb, "
                            "  '[\"TA0002\"]'::jsonb, '[\"T1059.001\"]'::jsonb, 'Pre-existing Phase 2 detection', "
                            "  CAST(:rmeta AS jsonb), :cx, :ux"
                            ")"
                        ),
                        {
                            "did": seeded_det_id,
                            "nid": norm_row_id,
                            "seid": seeded_ev_id,
                            "iid": seeded_ing_id,
                            "sref": src_ref_json,
                            "rmeta": rule_meta_json,
                            "cx": now_utc,
                            "ux": now_utc,
                        },
                    )
                    await s.commit()

                # Apply 010..014 over populated Phase 2 DB
                await _apply_sql_files(upgrade_uri, week7_sqls)

                async with upg_fac() as s:
                    persisted_det = await s.scalar(
                        select(DetectionResultRecord).where(
                            DetectionResultRecord.detection_id == seeded_det_id
                        )
                    )
                    assert persisted_det is not None
                    persisted_norm = await s.scalar(
                        select(NormalizedEvent).where(
                            NormalizedEvent.event_id == seeded_ev_id
                        )
                    )
                    alert_svc = AlertService(min_severity_to_alert=2)
                    outcome = await alert_svc.process_detection_result(
                        s, persisted_det, persisted_norm
                    )
                    assert outcome.disposition == "created"
                    assert outcome.alert is not None
                    assert outcome.alert.host == "upgrade-host-01"
                    # FK RESTRICT blocks deleting referenced DetectionResult
                    with pytest.raises(IntegrityError):
                        await s.execute(
                            delete(DetectionResultRecord).where(
                                DetectionResultRecord.detection_id == seeded_det_id
                            )
                        )
                        await s.commit()
                    await s.rollback()
            finally:
                await upg_eng.dispose()
        finally:
            await _drop_isolated_database(admin_uri, fresh_db)
            await _drop_isolated_database(admin_uri, upgrade_db)

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 2. Pure Mapper & DB Service Single Source of Truth Reconciliation (PR-06)
# ---------------------------------------------------------------------------


def test_central_mapper_and_alert_service_single_source_of_truth() -> None:
    svc = AlertService(min_severity_to_alert=2)
    now_utc = datetime.now(timezone.utc)
    ev_id = str(uuid4())
    det_id = str(uuid4())

    norm_ev = NormalizedEvent(
        event_id=ev_id,
        raw_envelope_id=1,
        ingestion_id=str(uuid4()),
        event_timestamp="2026-12-05T14:02:15Z",
        source_type="sysmon",
        sensor_id="s1",
        event_category="process",
        event_type="process.create",
        host="AUTH-HOST-01.corp.local",
        user_name="CORP\\alice",
        source_ip="10.1.2.3",
        destination_ip="198.51.100.7",
        destination_port=443,
        severity=4,
        normalization_status="normalized",
        created_at=now_utc,
    )

    sigma_det = DetectionResultRecord(
        detection_id=det_id,
        normalized_event_row_id=1,
        source_event_id=ev_id,
        ingestion_id=norm_ev.ingestion_id,
        source_event_ref={
            "event_id": ev_id,
            "timestamp": "2026-12-05T14:02:15Z",
            "host": "stale-ref-host-02",
            "event_type": "process.create",
        },
        event_timestamp="2026-12-05T14:02:15Z",
        detector_type=DetectorTypeEnum.RULE_SIGMA.value,
        detector_id="6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001",
        detector_version="1.0.0",
        severity=4,
        confidence=0.92,
        matched_indicators=["cmd=powershell Bearer RawSecretTokenXYZ"],
        evidence=[{"field": "command_line", "value": "Bearer RawSecretTokenXYZ"}],
        mitre_tactics=["TA0002"],
        mitre_techniques=["T1059.001"],
        explanation="Detected suspicious command --password=TopSecretValue99",
        rule_metadata={
            "rule_id": "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001",
            "title": "PowerShell Encoded Command",
            "level": "high",
            "source_path": "/app/backend/app/detection/rules_sigma/exec_ps.yml",
            "logsource": {"product": "windows", "category": "process_creation"},
        },
        created_at=now_utc,
        updated_at=now_utc,
    )

    pure_cand = detection_result_to_alert_candidate(sigma_det, normalized_event=norm_ev)
    svc_cand = svc.build_candidate(sigma_det, norm_ev)

    assert svc_cand.dedup_hash == pure_cand.dedup_hash
    assert svc_cand.dedup_bucket == pure_cand.dedup_bucket
    assert svc_cand.rule_family == pure_cand.rule_family
    assert svc_cand.host == pure_cand.host == "auth-host-01.corp.local"
    assert svc_cand.rule_id == pure_cand.rule_id
    assert svc_cand.model_id == pure_cand.model_id is None
    assert svc_cand.title == pure_cand.title
    assert svc_cand.description == pure_cand.description
    assert svc_cand.alert_metadata["host_conflict_detected"] is True
    assert svc_cand.alert_metadata["host_mismatch"] == {
        "normalized_event": "auth-host-01.corp.local",
        "source_event_ref": "stale-ref-host-02",
    }
    assert svc_cand.alert_metadata["source_path"] == "exec_ps.yml"
    assert "RawSecretTokenXYZ" not in str(svc_cand.evidence)
    assert "TopSecretValue99" not in str(svc_cand.explanation)

    # ML detector parity (`rule_id=None`, `model_id=detector_id`)
    ml_det = DetectionResultRecord(
        detection_id=str(uuid4()),
        normalized_event_row_id=1,
        source_event_id=ev_id,
        ingestion_id=norm_ev.ingestion_id,
        source_event_ref={
            "event_id": ev_id,
            "timestamp": "2026-12-05T14:02:15Z",
            "host": "auth-host-01.corp.local",
            "event_type": "process.create",
        },
        event_timestamp="2026-12-05T14:02:15Z",
        detector_type=DetectorTypeEnum.ML_ANOMALY.value,
        detector_id="iforest-process-v1",
        detector_version="1.2.0",
        severity=3,
        confidence=0.81,
        matched_indicators=["entropy_high"],
        evidence=[],
        mitre_tactics=[],
        mitre_techniques=[],
        explanation=None,
        rule_metadata={},
        created_at=now_utc,
        updated_at=now_utc,
    )
    ml_svc = svc.build_candidate(ml_det, norm_ev)
    assert ml_svc.rule_id is None
    assert ml_svc.model_id == "iforest-process-v1"
    assert ml_svc.description is not None

    # Embedded raw_payload in evidence is rejected consistently by both paths
    bad_det = DetectionResultRecord(
        detection_id=str(uuid4()),
        normalized_event_row_id=1,
        source_event_id=ev_id,
        ingestion_id=norm_ev.ingestion_id,
        source_event_ref={
            "event_id": ev_id,
            "timestamp": "2026-12-05T14:02:15Z",
            "host": "auth-host-01.corp.local",
            "event_type": "process.create",
        },
        event_timestamp="2026-12-05T14:02:15Z",
        detector_type=DetectorTypeEnum.RULE_SIGMA.value,
        detector_id="6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001",
        detector_version="1.0.0",
        severity=4,
        confidence=0.9,
        matched_indicators=[],
        evidence=[{"field": "x", "raw_payload": "<Event/>"}],
        mitre_tactics=[],
        mitre_techniques=[],
        rule_metadata={"title": "Test"},
        created_at=now_utc,
        updated_at=now_utc,
    )
    with pytest.raises(AlertContractValidationError):
        svc.build_candidate(bad_det, norm_ev)


# ---------------------------------------------------------------------------
# 3. End-to-End Scenarios A-F on Isolated PG + Real Sigma + Real Redis + REST
# ---------------------------------------------------------------------------


def test_central_e2e_scenario_a_to_f_real_pipeline_sigma_alert_incident_rest_pg(
    caplog: pytest.LogCaptureFixture,
) -> None:
    admin_uri = asyncio.run(_ensure_isolated_pg_or_skip())
    all_sqls = sorted(_MIGRATIONS_DIR.glob("*.sql"))
    e2e_db = f"autosoc_int_e2e_{uuid4().hex[:10]}"

    # Default app fails closed without auth verifier & keeps SIGMA_DETECTION_ENABLED=False
    assert Settings(_env_file=None).SIGMA_DETECTION_ENABLED is False
    default_app = create_app()
    assert default_app.dependency_overrides == {}

    class TestTokenVerifier:
        TOKENS = {
            "tok-ro": AuthenticatedPrincipal(
                user_id="usr-ro",
                username="viewer_ro",
                role=AuthRoleEnum.READ_ONLY,
                tenant_id="default",
            ),
            "tok-an": AuthenticatedPrincipal(
                user_id="usr-an",
                username="soc_analyst",
                role=AuthRoleEnum.ANALYST,
                tenant_id="default",
            ),
        }

        async def verify_access_token(self, token: str) -> AuthenticatedPrincipal:
            if token not in self.TOKENS:
                raise ValueError("Invalid token")
            return self.TOKENS[token]

    class AllowRateLimitRedis:
        async def check_rate_limit(
            self, scope: str, *, limit: int, window_seconds: int = 60
        ) -> RedisRateLimitOutcome:
            return RedisRateLimitOutcome(allowed=True, checked=True, remaining=limit - 1)

    sigma_hook = resolve_runtime_detection_hook(
        Settings(_env_file=None, SIGMA_DETECTION_ENABLED=True)
    )
    assert sigma_hook is not None

    async def _setup() -> str:
        db_uri = await _create_isolated_database(admin_uri, e2e_db)
        await _apply_sql_files(db_uri, all_sqls)
        return db_uri

    e2e_uri = asyncio.run(_setup())
    eng = create_async_engine(e2e_uri, poolclass=NullPool)
    fac = async_sessionmaker(eng, class_=AsyncSession, expire_on_commit=False)
    created_redis_keys: List[str] = []

    async def _override_db():
        async with fac() as session:
            yield session

    # Unauthenticated default app against isolated DB verifies fail-closed 401
    app_unauth = create_app()
    app_unauth.dependency_overrides[get_db] = _override_db
    unauth_client = TestClient(app_unauth)

    app_live = create_app()
    app_live.dependency_overrides[get_db] = _override_db
    app_live.dependency_overrides[get_detection_hook] = lambda: sigma_hook
    app_live.dependency_overrides[get_token_verifier] = lambda: TestTokenVerifier()
    app_live.dependency_overrides[get_rate_limit_redis_service] = lambda: AllowRateLimitRedis()
    client = TestClient(app_live)

    ro_headers = {"Authorization": "Bearer tok-ro"}
    an_headers = {"Authorization": "Bearer tok-an"}

    try:
        # Scenario A: Benign Sysmon ingestion -> 0 detections -> 0 alerts -> 0 incidents
        benign_xml = (
            "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
            "<System><Provider Name='Microsoft-Windows-Sysmon'/><EventID>1</EventID>"
            "<EventRecordID>101</EventRecordID>"
            "<TimeCreated SystemTime='2026-12-05T14:00:00.000Z'/>"
            "<Computer>CORP-E2E-01</Computer></System>"
            "<EventData><Data Name='Image'>C:\\Windows\\explorer.exe</Data>"
            "<Data Name='CommandLine'>explorer.exe</Data>"
            "<Data Name='ParentImage'>C:\\Windows\\System32\\userinit.exe</Data>"
            "<Data Name='User'>CORP\\alice</Data></EventData></Event>"
        )
        r_benign = client.post(
            "/api/v1/events/ingest",
            json={
                "ingestion_id": str(uuid4()),
                "source_type": "sysmon",
                "sensor_id": "central-e2e-sensor",
                "ingest_time": "2026-12-05T14:00:01Z",
                "raw_hash": compute_raw_hash(benign_xml),
                "raw_payload": benign_xml,
            },
            headers=an_headers,
        )
        assert r_benign.status_code == 201
        benign_body = r_benign.json()
        assert benign_body["normalization_status"] == "normalized"

        stats_a = client.get("/api/v1/stats/pipeline", headers=ro_headers)
        assert stats_a.status_code == 200
        assert stats_a.json()["raw_events_total"] == 1
        assert stats_a.json()["normalized_events_total"] == 1
        assert stats_a.json()["detection_results_total"] == 0
        assert stats_a.json()["alerts_total"] == 0
        assert stats_a.json()["incidents_total"] == 0

        # Scenario B: Malicious synthetic PowerShell event -> real Sigma -> Alert -> Incident
        mal_xml = (
            "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
            "<System><Provider Name='Microsoft-Windows-Sysmon'/><EventID>1</EventID>"
            "<EventRecordID>102</EventRecordID>"
            "<TimeCreated SystemTime='2026-12-05T14:01:00.000Z'/>"
            "<Computer>WKST-CEN-01.corp.local</Computer></System>"
            "<EventData><Data Name='Image'>C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe</Data>"
            "<Data Name='CommandLine'>powershell.exe -EncodedCommand ZQBjAGgAbwA= --password CentralSecret99</Data>"
            "<Data Name='ParentImage'>C:\\Windows\\System32\\cmd.exe</Data>"
            "<Data Name='User'>CORP\\bob</Data></EventData></Event>"
        )
        r_mal = client.post(
            "/api/v1/events/ingest",
            json={
                "ingestion_id": str(uuid4()),
                "source_type": "sysmon",
                "sensor_id": "central-e2e-sensor",
                "ingest_time": "2026-12-05T14:01:01Z",
                "raw_hash": compute_raw_hash(mal_xml),
                "raw_payload": mal_xml,
            },
            headers=an_headers,
        )
        assert r_mal.status_code == 201
        mal_ev_id = r_mal.json()["event_id"]

        async def _correlate_and_verify_scenarios(
            redis_svc: RedisService,
        ) -> Tuple[str, str, str]:
            alert_svc = AlertService(min_severity_to_alert=2)
            inc_svc = IncidentService(
                grouping_window_seconds=900,
                anchor_policy=IncidentGroupingAnchorPolicy.FIXED_FIRST_SEEN,
            )
            async with fac() as s:
                norm_ev = await s.scalar(
                    select(NormalizedEvent).where(NormalizedEvent.event_id == mal_ev_id)
                )
                assert norm_ev is not None
                det_rows = list(
                    (
                        await s.scalars(
                            select(DetectionResultRecord)
                            .where(DetectionResultRecord.source_event_id == mal_ev_id)
                            .order_by(DetectionResultRecord.detector_id.asc())
                        )
                    ).all()
                )
                assert len(det_rows) >= 1
                primary_det = next(
                    (
                        d
                        for d in det_rows
                        if d.detector_id == "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001"
                    ),
                    det_rows[0],
                )

                a_out = await alert_svc.process_detection_result(
                    s, primary_det, norm_ev, redis_cache=redis_svc
                )
                assert a_out.disposition == "created" and a_out.record is not None
                created_redis_keys.append(
                    build_alert_dedup_redis_key(a_out.record.dedup_hash)
                )

                # Scenario C: DetectionResult replay (even after Redis key cleared) -> idempotent
                if redis_svc.client is not None:
                    await redis_svc.client.delete(created_redis_keys[-1])
                replay_out = await alert_svc.process_detection_result(
                    s, primary_det, norm_ev, redis_cache=redis_svc
                )
                assert replay_out.disposition == "replayed"
                assert replay_out.alert is not None
                assert replay_out.alert.alert_id == a_out.record.alert_id
                assert replay_out.alert.detection_count == 1
                if redis_svc.client is not None:
                    assert (
                        await redis_svc.client.get(created_redis_keys[-1])
                        == a_out.record.alert_id
                    )

                # Incident grouping for Scenario B
                inc_out = await inc_svc.group_alert(s, a_out.record)
                assert inc_out.disposition == "created"
                assert inc_out.incident.llm_triage_summary is None
                assert inc_out.incident.llm_recommended_actions == []

                # Scenario D: Second distinct detection inside same 300s bucket -> dedup hit; next bucket -> miss
                ev2_id = str(uuid4())
                ing2_id = str(uuid4())
                now_dt = datetime.now(timezone.utc)
                raw2_row = RawEventEnvelope(
                    ingestion_id=ing2_id,
                    source_type="sysmon",
                    sensor_id="central-e2e-sensor",
                    ingest_time="2026-12-05T14:03:00Z",
                    raw_hash=compute_raw_hash(f'{{"k":"{ev2_id}"}}'),
                    raw_payload=f'{{"k":"{ev2_id}"}}',
                    payload_size_bytes=20,
                    possible_duplicate=False,
                    processing_status="accepted",
                    tenant_id="default",
                    received_at=now_dt,
                )
                s.add(raw2_row)
                await s.flush()
                n2 = NormalizedEvent(
                    event_id=ev2_id,
                    raw_envelope_id=raw2_row.id,
                    ingestion_id=ing2_id,
                    event_timestamp="2026-12-05T14:03:00Z",
                    source_type="sysmon",
                    sensor_id="central-e2e-sensor",
                    event_category="process",
                    event_type="process.create",
                    host="wkst-cen-01.corp.local",
                    severity=5,
                    tenant_id="default",
                    event_metadata={"tenant_id": "default"},
                    normalization_status="normalized",
                    normalization_errors=[],
                    normalization_warnings=[],
                    created_at=now_dt,
                )
                s.add(n2)
                await s.flush()
                d2 = DetectionResultRecord(
                    detection_id=str(uuid4()),
                    normalized_event_row_id=n2.id,
                    source_event_id=ev2_id,
                    ingestion_id=ing2_id,
                    source_event_ref={
                        "event_id": ev2_id,
                        "timestamp": "2026-12-05T14:03:00Z",
                        "host": "wkst-cen-01.corp.local",
                        "event_type": "process.create",
                        "tenant_id": "default",
                    },
                    event_timestamp="2026-12-05T14:03:00Z",
                    detector_type=DetectorTypeEnum.RULE_SIGMA.value,
                    detector_id=primary_det.detector_id,
                    detector_version="1.0.0",
                    severity=5,
                    confidence=0.98,
                    matched_indicators=["EncodedCommand"],
                    evidence=[{"field": "command_line", "value": "powershell -Enc AAAA"}],
                    mitre_tactics=["TA0002"],
                    mitre_techniques=["T1059.001"],
                    explanation="Same bucket escalation",
                    tenant_id="default",
                    rule_metadata=primary_det.rule_metadata,
                    created_at=now_dt,
                    updated_at=now_dt,
                )
                s.add(d2)
                await s.commit()

                dedup_out = await alert_svc.process_detection_result(
                    s, d2, n2, redis_cache=None
                )
                assert dedup_out.disposition == "deduplicated"
                assert dedup_out.alert is not None
                assert dedup_out.alert.alert_id == a_out.record.alert_id
                assert dedup_out.alert.detection_count == 2
                assert dedup_out.alert.severity == 5

                # Bucket miss at +300s (14:05:00Z) creates a second distinct alert, grouped into SAME incident (< 900s)
                ev3_id = str(uuid4())
                ing3_id = str(uuid4())
                s.add(
                    RawEventEnvelope(
                        ingestion_id=ing3_id,
                        source_type="sysmon",
                        sensor_id="central-e2e-sensor",
                        ingest_time="2026-12-05T14:05:00Z",
                        raw_hash=compute_raw_hash(f'{{"k":"{ev3_id}"}}'),
                        raw_payload=f'{{"k":"{ev3_id}"}}',
                        payload_size_bytes=20,
                        possible_duplicate=False,
                        processing_status="accepted",
                        tenant_id="default",
                        received_at=now_dt,
                    )
                )
                await s.flush()
                raw3 = await s.scalar(
                    select(RawEventEnvelope).where(
                        RawEventEnvelope.ingestion_id == ing3_id
                    )
                )
                assert raw3 is not None
                n3 = NormalizedEvent(
                    event_id=ev3_id,
                    raw_envelope_id=raw3.id,
                    ingestion_id=ing3_id,
                    event_timestamp="2026-12-05T14:05:00Z",
                    source_type="sysmon",
                    sensor_id="central-e2e-sensor",
                    event_category="process",
                    event_type="process.create",
                    host="wkst-cen-01.corp.local",
                    severity=3,
                    tenant_id="default",
                    event_metadata={"tenant_id": "default"},
                    normalization_status="normalized",
                    normalization_errors=[],
                    normalization_warnings=[],
                    created_at=now_dt,
                )
                s.add(n3)
                await s.flush()
                d3 = DetectionResultRecord(
                    detection_id=str(uuid4()),
                    normalized_event_row_id=n3.id,
                    source_event_id=ev3_id,
                    ingestion_id=ing3_id,
                    source_event_ref={
                        "event_id": ev3_id,
                        "timestamp": "2026-12-05T14:05:00Z",
                        "host": "wkst-cen-01.corp.local",
                        "event_type": "process.create",
                        "tenant_id": "default",
                    },
                    event_timestamp="2026-12-05T14:05:00Z",
                    detector_type=DetectorTypeEnum.RULE_SIGMA.value,
                    detector_id=primary_det.detector_id,
                    detector_version="1.0.0",
                    severity=3,
                    confidence=0.8,
                    matched_indicators=["EncodedCommand"],
                    evidence=[],
                    mitre_tactics=["TA0002"],
                    mitre_techniques=["T1059.001"],
                    explanation="Next bucket alert",
                    tenant_id="default",
                    rule_metadata=primary_det.rule_metadata,
                    created_at=now_dt,
                    updated_at=now_dt,
                )
                s.add(d3)
                await s.commit()

                next_bucket_out = await alert_svc.process_detection_result(
                    s, d3, n3, redis_cache=redis_svc
                )
                assert next_bucket_out.disposition == "created"
                assert next_bucket_out.record is not None
                created_redis_keys.append(
                    build_alert_dedup_redis_key(next_bucket_out.record.dedup_hash)
                )
                assert next_bucket_out.record.alert_id != a_out.record.alert_id

                # Grouping lower severity (3) into incident preserves monotonic severity=5 or max(4,3)
                inc_out2 = await inc_svc.group_alert(s, next_bucket_out.record)
                assert inc_out2.disposition == "grouped"
                assert inc_out2.incident.incident_id == inc_out.incident.incident_id
                assert inc_out2.incident.alert_count == 2

                # Scenario E: Fixed-first-seen total span check (out-of-order alert exceeding 900s span splits cleanly)
                # Incident span is currently [14:01:00Z, 14:05:00Z]. An earlier OOO alert at 13:49:59Z makes span
                # (14:05:00 - 13:49:59 = 901s > 900s), even though 14:01:00 - 13:49:59 = 661s <= 900s!
                ev_ooo_id = str(uuid4())
                ing_ooo_id = str(uuid4())
                s.add(
                    RawEventEnvelope(
                        ingestion_id=ing_ooo_id,
                        source_type="sysmon",
                        sensor_id="central-e2e-sensor",
                        ingest_time="2026-12-05T13:49:59Z",
                        raw_hash=compute_raw_hash(f'{{"k":"{ev_ooo_id}"}}'),
                        raw_payload=f'{{"k":"{ev_ooo_id}"}}',
                        payload_size_bytes=20,
                        possible_duplicate=False,
                        processing_status="accepted",
                        tenant_id="default",
                        received_at=now_dt,
                    )
                )
                await s.flush()
                raw_ooo = await s.scalar(
                    select(RawEventEnvelope).where(
                        RawEventEnvelope.ingestion_id == ing_ooo_id
                    )
                )
                assert raw_ooo is not None
                n_ooo = NormalizedEvent(
                    event_id=ev_ooo_id,
                    raw_envelope_id=raw_ooo.id,
                    ingestion_id=ing_ooo_id,
                    event_timestamp="2026-12-05T13:49:59Z",
                    source_type="sysmon",
                    sensor_id="central-e2e-sensor",
                    event_category="process",
                    event_type="process.create",
                    host="wkst-cen-01.corp.local",
                    severity=4,
                    tenant_id="default",
                    event_metadata={"tenant_id": "default"},
                    normalization_status="normalized",
                    normalization_errors=[],
                    normalization_warnings=[],
                    created_at=now_dt,
                )
                s.add(n_ooo)
                await s.flush()
                d_ooo = DetectionResultRecord(
                    detection_id=str(uuid4()),
                    normalized_event_row_id=n_ooo.id,
                    source_event_id=ev_ooo_id,
                    ingestion_id=ing_ooo_id,
                    source_event_ref={
                        "event_id": ev_ooo_id,
                        "timestamp": "2026-12-05T13:49:59Z",
                        "host": "wkst-cen-01.corp.local",
                        "event_type": "process.create",
                        "tenant_id": "default",
                    },
                    event_timestamp="2026-12-05T13:49:59Z",
                    detector_type=DetectorTypeEnum.RULE_SIGMA.value,
                    detector_id="6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1002",
                    detector_version="1.0.0",
                    severity=4,
                    confidence=0.88,
                    matched_indicators=["EncodedCommand"],
                    evidence=[],
                    mitre_tactics=["TA0002"],
                    mitre_techniques=["T1059.001"],
                    explanation="Out-of-order span test",
                    rule_metadata=primary_det.rule_metadata,
                    created_at=now_dt,
                    updated_at=now_dt,
                )
                s.add(d_ooo)
                await s.commit()
                a_ooo = await alert_svc.process_detection_result(s, d_ooo, n_ooo)
                assert a_ooo.record is not None
                inc_ooo = await inc_svc.group_alert(s, a_ooo.record)
                assert inc_ooo.disposition == "created"
                assert inc_ooo.incident.incident_id != inc_out.incident.incident_id

                return (
                    a_out.record.alert_id,
                    next_bucket_out.record.alert_id,
                    inc_out.incident.incident_id,
                )

        async def _run_scenarios_with_redis() -> Tuple[str, str, str]:
            r_svc = RedisService()
            await r_svc.connect()
            try:
                return await _correlate_and_verify_scenarios(r_svc)
            finally:
                await r_svc.close()

        a1_id, a2_id, inc_id = asyncio.run(_run_scenarios_with_redis())

        # REST API verification across /events, /alerts, /incidents, /stats/pipeline
        # Including fail-closed unauthenticated 401 checks + secret zero-leakage check
        assert unauth_client.get("/api/v1/alerts").status_code == 401
        assert unauth_client.get("/api/v1/incidents").status_code == 401
        assert unauth_client.get("/api/v1/stats/pipeline").status_code == 401
        assert (
            unauth_client.patch(
                f"/api/v1/alerts/{a1_id}/status", json={"status": "acknowledged"}
            ).status_code
            == 401
        )

        # Day 27 backward compatibility & Week 7 /api/v1/events FTS
        r_ev_d27 = client.get("/api/v1/events/normalized", params={"limit": 10}, headers=ro_headers)
        assert r_ev_d27.status_code == 200
        assert r_ev_d27.json()["total"] >= 2

        r_ev_fts = client.get(
            "/api/v1/events",
            params={"source": "sysmon", "command_line": "EncodedCommand"},
            headers=ro_headers,
        )
        assert r_ev_fts.status_code == 200
        assert any(item["event_id"] == mal_ev_id for item in r_ev_fts.json()["items"])

        # Authenticated alert & incident REST views + secret non-leakage check
        r_alerts = client.get("/api/v1/alerts", params={"host": "wkst-cen-01.corp.local"}, headers=ro_headers)
        assert r_alerts.status_code == 200
        assert r_alerts.json()["total"] == 3
        assert "CentralSecret99" not in r_alerts.text

        r_inc_det = client.get(f"/api/v1/incidents/{inc_id}", headers=ro_headers)
        assert r_inc_det.status_code == 200
        assert r_inc_det.json()["alert_count"] == 2
        assert r_inc_det.json()["llm_triage_summary"] is None
        assert r_inc_det.json()["llm_recommended_actions"] == []

        # Scenario F: RBAC 403 for read_only, 200 for analyst, 409 for stale OCC, audit redaction
        with caplog.at_level(logging.INFO, logger="autosoc.audit"):
            assert (
                client.patch(
                    f"/api/v1/alerts/{a1_id}/status",
                    json={"status": "acknowledged", "reason": "Bearer AuditLeakToken77"},
                    headers=ro_headers,
                ).status_code
                == 403
            )
            r_ack = client.patch(
                f"/api/v1/alerts/{a1_id}/status",
                json={
                    "status": "acknowledged",
                    "expected_previous_status": "open",
                    "reason": "Verified secret Bearer AuditLeakToken77",
                },
                headers=an_headers,
            )
            assert r_ack.status_code == 200
            assert r_ack.json()["current_status"] == "acknowledged"
            assert (
                client.patch(
                    f"/api/v1/alerts/{a1_id}/status",
                    json={"status": "closed", "expected_previous_status": "open"},
                    headers=an_headers,
                ).status_code
                == 409
            )

        audit_text = "\n".join(rec.getMessage() for rec in caplog.records if rec.name == "autosoc.audit")
        assert "AuditLeakToken77" not in audit_text
        assert "alert_status_transition" in audit_text
        assert "authz.deny" in audit_text

        r_stats_final = client.get("/api/v1/stats/pipeline", headers=ro_headers)
        assert r_stats_final.status_code == 200
        assert r_stats_final.json()["alerts_total"] == 3
        assert r_stats_final.json()["incidents_total"] == 2
    finally:
        async def _cleanup() -> None:
            r_clean = RedisService()
            try:
                if created_redis_keys:
                    await r_clean.connect()
                    if r_clean.client is not None:
                        await r_clean.client.delete(*created_redis_keys)
            finally:
                await r_clean.close()
                await eng.dispose()
                await _drop_isolated_database(admin_uri, e2e_db)

        asyncio.run(_cleanup())
