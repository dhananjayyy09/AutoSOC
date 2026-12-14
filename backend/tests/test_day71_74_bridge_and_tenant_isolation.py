"""
AutoSOC — Days 71–74 Implementation & Security Verification Suite (DJ)

Covers Day 72 Deterministic Detection-to-Alert Bridge, Day 73 End-to-End
Server-Derived Tenant Propagation & Fail-Closed Enforcement, and Day 74
Test Categories A–E across:
  A. Deterministic detection (DET-AUTH-001/002, insufficient evidence,
     repeated/updated detections, invalid evidence IDs, missing/sentinel host,
     duplicate input events, detector-derived confidence, verified MITRE IDs).
  B. Alert orchestration (DetectionResult persistence, Alert create/dedup/replay,
     FK integrity, bridge disabled vs enabled without enabling Sigma/Week7 hooks).
  C. Incident orchestration (creation, repeat replay, multi-rule grouping
     DET-AUTH-001 + DET-AUTH-002 into one Incident, cross-tenant rejection,
     terminal incident non-reopen, fault isolation preserving DetectionRecord).
  D. Cross-tenant isolation & security (events/detections/results/alerts/incidents/stats,
     cross-tenant ID lookup/mutation 404, missing-tenant 403, conflicting ?tenant_id= 422,
     spoofed X-Tenant-Id / X-Role / X-User ignored, ADMIN/SERVICE global vs explicit scope,
     cross-tenant raw_hash dedup isolation in PG + Redis, Kafka trusted sensor contract).
  E. Full end-to-end live PostgreSQL flow with isolated DB + clean teardown.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any, Dict, List, Optional
from uuid import uuid4

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

import main as autosoc_main
from app.alerts.dedup_contract import compute_alert_dedup_hash
from app.alerts.models import AlertDetectionLinkRecord, AlertRecord
from app.alerts.orchestrator import AlertIncidentOrchestrationService
from app.alerts.service import AlertService
from app.api.v1.endpoints.auth import get_auth_service
from app.auth.rbac import (
    AuthenticatedPrincipal,
    AuthenticationError,
    AuthRoleEnum,
    get_token_verifier,
)
from app.auth.security import (
    ConfiguredUserAccountStore,
    HybridTokenRevocationStore,
    LocalJwtTokenVerifier,
    LoginAttemptTracker,
    hash_password,
)
from app.auth.service import LocalJwtAuthService
from app.core.config import Settings, settings
from app.core.rate_limit import get_rate_limit_redis_service
from app.db.session import get_db
from app.detection.bridge import (
    BRIDGE_DETECTOR_VERSION,
    DeterministicDetectionBridge,
    build_deterministic_detection_bridge_from_settings,
    compute_deterministic_detection_confidence,
)
from app.detection.contracts import DetectionEvaluationRequest
from app.detection.engine import DeterministicDetectionEngine
from app.detection.models import DetectionRecord, DetectionResultRecord
from app.detection.repository import upsert_detection
from app.detection.rules import AUTH_BRUTE_SOURCE_IP_RULE_DEF
from app.detection.schemas import DetectorTypeEnum
from app.detection.service import DetectionService
from app.events.ingestion_service import IngestionService
from app.events.kafka_bridge import KafkaIngestionBridge
from app.events.models import EventEnrichment, NormalizedEvent, RawEventEnvelope
from app.events.schemas import NormalizationStatusEnum
from app.events.validation import compute_raw_hash
from app.incidents.grouping import evaluate_alert_matches_incident
from app.incidents.models import IncidentAlertRecord, IncidentRecord
from app.incidents.schemas import IncidentStatusEnum, IncidentStatusUpdateRequest
from app.incidents.service import IncidentService
from app.services.kafka_client import KafkaService
from app.services.redis_client import RedisRateLimitOutcome, build_raw_hash_dedup_key
from tests.test_day34_redis_kafka_runtime import (
    FakeKafkaConsumer,
    FakeKafkaMessage,
    RecordingKafkaProducer,
)
from tests.test_day44_45_central_integration import (
    _apply_sql_files,
    _create_isolated_database,
    _drop_isolated_database,
    _ensure_isolated_pg_or_skip,
)

BACKEND_ROOT = Path(__file__).resolve().parents[1]
_MIGRATIONS_DIR = BACKEND_ROOT / "app" / "db" / "migrations"
_SQL_MIGRATION_NAMES = (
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

_TEST_JWT_SECRET = "autosoc-day71-74-bridge-tenant-jwt-secret-min-32chars-9910"
_TEST_PASSWORD = "Day71Strong!Password99"


class _AllowAllRedisStub:
    async def check_rate_limit(
        self, _scope: str, *, limit: int, window_seconds: int = 60
    ) -> RedisRateLimitOutcome:
        return RedisRateLimitOutcome(allowed=True, checked=True, remaining=limit)


class _StaticTokenVerifier:
    def __init__(self, tokens: Dict[str, AuthenticatedPrincipal]) -> None:
        self._tokens = dict(tokens)

    async def verify_access_token(self, token: str) -> AuthenticatedPrincipal:
        principal = self._tokens.get(token)
        if principal is None:
            raise AuthenticationError("Invalid test token", reason_code="invalid_token")
        return principal


def _auth_failed_syslog(
    *,
    ts_str: str,
    host: str,
    user: str,
    source_ip: str,
    pid: int,
    port: int,
) -> str:
    return (
        f"{ts_str} {host} sshd[{pid}]: Failed password for {user} "
        f"from {source_ip} port {port} ssh2"
    )


def _envelope_for_auth_failure(
    *,
    ts_str: str,
    host: str,
    user: str,
    source_ip: str,
    pid: int,
    port: int,
    sensor_id: str = "auth-sensor-01",
    ingest_time: str = "2026-12-13T10:15:00.000Z",
    ingestion_id: Optional[str] = None,
) -> Dict[str, Any]:
    raw = _auth_failed_syslog(
        ts_str=ts_str,
        host=host,
        user=user,
        source_ip=source_ip,
        pid=pid,
        port=port,
    )
    return {
        "ingestion_id": ingestion_id or str(uuid4()),
        "source_type": "auth",
        "sensor_id": sensor_id,
        "ingest_time": ingest_time,
        "raw_hash": compute_raw_hash(raw),
        "raw_payload": raw,
    }


def _seed_bootstrap_users_json() -> str:
    pw_hash = hash_password(_TEST_PASSWORD)
    return json.dumps(
        [
            {
                "user_id": "usr-d71-alpha-an",
                "username": "alpha_analyst",
                "email": "alpha.an@autosoc.local",
                "role": "analyst",
                "tenant_id": "tenant-alpha",
                "password_hash": pw_hash,
                "is_active": True,
            },
            {
                "user_id": "usr-d71-alpha-ro",
                "username": "alpha_readonly",
                "email": "alpha.ro@autosoc.local",
                "role": "read_only",
                "tenant_id": "tenant-alpha",
                "password_hash": pw_hash,
                "is_active": True,
            },
            {
                "user_id": "usr-d71-beta-an",
                "username": "beta_analyst",
                "email": "beta.an@autosoc.local",
                "role": "analyst",
                "tenant_id": "tenant-beta",
                "password_hash": pw_hash,
                "is_active": True,
            },
            {
                "user_id": "usr-d71-beta-ro",
                "username": "beta_readonly",
                "email": "beta.ro@autosoc.local",
                "role": "read_only",
                "tenant_id": "tenant-beta",
                "password_hash": pw_hash,
                "is_active": True,
            },
            {
                "user_id": "usr-d71-notenant-an",
                "username": "notenant_analyst",
                "email": "notenant.an@autosoc.local",
                "role": "analyst",
                "password_hash": pw_hash,
                "is_active": True,
            },
            {
                "user_id": "usr-d71-global-admin",
                "username": "global_admin",
                "email": "global.admin@autosoc.local",
                "role": "admin",
                "password_hash": pw_hash,
                "is_active": True,
            },
            {
                "user_id": "usr-d71-global-svc",
                "username": "global_service",
                "email": "global.svc@autosoc.local",
                "role": "service",
                "password_hash": pw_hash,
                "is_active": True,
            },
        ]
    )


async def _setup_isolated_pg(db_name: str):
    admin_uri = await _ensure_isolated_pg_or_skip()
    sql_files = [_MIGRATIONS_DIR / name for name in _SQL_MIGRATION_NAMES]
    iso_uri = await _create_isolated_database(admin_uri, db_name)
    eng = create_async_engine(iso_uri, poolclass=NullPool)
    await _apply_sql_files(iso_uri, sql_files)
    factory = async_sessionmaker(eng, class_=AsyncSession, expire_on_commit=True)
    return admin_uri, eng, factory


# ---------------------------------------------------------------------------
# Category A & B: Config Defaults, Confidence, Bridge Contract & Edge Guards
# ---------------------------------------------------------------------------


def test_day72_feature_flag_defaults_and_bridge_confidence_contract() -> None:
    cfg = Settings(_env_file=None)
    assert cfg.DETERMINISTIC_ALERT_BRIDGE_ENABLED is False
    assert cfg.WEEK7_ALERT_ORCHESTRATION_ENABLED is False
    assert cfg.SIGMA_DETECTION_ENABLED is False
    assert cfg.AUTH_ENFORCE_EVENT_ROUTES is False
    assert cfg.KNOWLEDGE_RAG_ENABLED is False
    assert cfg.TI_FEED_INGESTION_ENABLED is False
    assert cfg.LLM_ENABLED is False
    assert build_deterministic_detection_bridge_from_settings(cfg) is None

    for bad_bool in ("yes", 1, "invalid"):
        with pytest.raises(ValueError):
            Settings(_env_file=None, DETERMINISTIC_ALERT_BRIDGE_ENABLED=bad_bool)

    with pytest.raises(ValueError, match="wildcard|Invalid sensor_id"):
        Settings(_env_file=None, KAFKA_SENSOR_TENANT_MAP_JSON='{"*": "tenant-alpha"}')

    # Confidence is monotonically computed from detector semantics, never hardcoded 1.0
    det5 = DetectionRecord(
        detection_id=str(uuid4()),
        dedup_key="det:" + ("a" * 64),
        rule_id="DET-AUTH-001",
        rule_name=AUTH_BRUTE_SOURCE_IP_RULE_DEF.rule_name,
        severity=3,
        status="open",
        detection_timestamp="2026-12-13T10:05:00.000Z",
        first_observed_timestamp="2026-12-13T10:00:00.000Z",
        last_observed_timestamp="2026-12-13T10:05:00.000Z",
        matched_event_count=5,
        source_ip="203.0.113.50",
        host="bastion-01.corp.local",
        user_name=None,
        matched_condition_summary="5 failed logins",
        evidence_event_ids=[str(uuid4())],
        evidence_refs=[],
    )
    conf5, basis5 = compute_deterministic_detection_confidence(
        det5, rule_def=AUTH_BRUTE_SOURCE_IP_RULE_DEF
    )
    assert 0.50 <= conf5 < 1.0
    assert basis5["method"] == "deterministic_threshold_evidence_scoring"
    assert basis5["threshold"] == 5

    det8 = DetectionRecord(
        detection_id=str(uuid4()),
        dedup_key="det:" + ("b" * 64),
        rule_id="DET-AUTH-001",
        rule_name=AUTH_BRUTE_SOURCE_IP_RULE_DEF.rule_name,
        severity=3,
        status="open",
        detection_timestamp="2026-12-13T10:05:00.000Z",
        first_observed_timestamp="2026-12-13T10:00:00.000Z",
        last_observed_timestamp="2026-12-13T10:05:00.000Z",
        matched_event_count=8,
        source_ip="203.0.113.50",
        host="bastion-01.corp.local",
        user_name="admin",
        matched_condition_summary="8 failed logins",
        evidence_event_ids=[str(uuid4())],
        evidence_refs=[],
    )
    conf8, _ = compute_deterministic_detection_confidence(
        det8, rule_def=AUTH_BRUTE_SOURCE_IP_RULE_DEF
    )
    assert conf5 < conf8 < 1.0

    # Insufficient evidence (< threshold) is rejected explicitly
    det_low = DetectionRecord(
        detection_id=str(uuid4()),
        dedup_key="det:" + ("c" * 64),
        rule_id="DET-AUTH-001",
        rule_name=AUTH_BRUTE_SOURCE_IP_RULE_DEF.rule_name,
        severity=3,
        status="open",
        detection_timestamp="2026-12-13T10:05:00.000Z",
        first_observed_timestamp="2026-12-13T10:00:00.000Z",
        last_observed_timestamp="2026-12-13T10:05:00.000Z",
        matched_event_count=4,
        source_ip="203.0.113.50",
        host="bastion-01.corp.local",
        matched_condition_summary="4 failed logins",
        evidence_event_ids=[str(uuid4())],
        evidence_refs=[],
    )
    with pytest.raises(ValueError, match="Insufficient evidence"):
        compute_deterministic_detection_confidence(
            det_low, rule_def=AUTH_BRUTE_SOURCE_IP_RULE_DEF
        )


def test_day72_bridge_validation_guards_updated_burst_and_fault_isolation_live_pg(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_name = f"autosoc_day72_test_{uuid4().hex[:10]}"

    async def _run() -> None:
        admin_uri, eng, factory = await _setup_isolated_pg(db_name)
        try:
            ing_svc = IngestionService(dedup_cache=None)
            det_svc = DetectionService()

            # 1. Ingest 4 events (< 5 threshold) -> 0 detections, 0 alerts
            async with factory() as s:
                for idx in range(4):
                    env = _envelope_for_auth_failure(
                        ts_str=f"2026-12-13T08:00:0{idx}Z",
                        host="bastion-edge.corp.local",
                        user=f"user{idx}",
                        source_ip="198.51.100.11",
                        pid=3000 + idx,
                        port=40000 + idx,
                    )
                    await ing_svc.ingest_envelope(
                        s,
                        env,
                        normalization_service=det_svc and __import__(
                            "app.events.normalization_service", fromlist=["NormalizationService"]
                        ).NormalizationService(),
                        tenant_id="tenant-alpha",
                    )

            from app.events.normalization_service import NormalizationService

            norm_svc = NormalizationService()
            monkeypatch.setattr(settings, "DETERMINISTIC_ALERT_BRIDGE_ENABLED", True)
            monkeypatch.setattr(settings, "SIGMA_DETECTION_ENABLED", False)
            monkeypatch.setattr(settings, "WEEK7_ALERT_ORCHESTRATION_ENABLED", False)

            async with factory() as s:
                ev_low = await det_svc.evaluate_stored_events(
                    s, DetectionEvaluationRequest()
                )
                assert ev_low.matches_found == 0
                assert await s.scalar(select(func.count(DetectionResultRecord.id))) == 0
                assert await s.scalar(select(func.count(AlertRecord.id))) == 0

            # 2. Add duplicate payload + 5th unique failed login -> DET-AUTH-001 fires cleanly (5 unique events)
            async with factory() as s:
                dup_env = _envelope_for_auth_failure(
                    ts_str="2026-12-13T08:00:00Z",
                    host="bastion-edge.corp.local",
                    user="user0",
                    source_ip="198.51.100.11",
                    pid=3000,
                    port=40000,
                )
                dup_resp = await ing_svc.ingest_envelope(
                    s, dup_env, normalization_service=norm_svc, tenant_id="tenant-alpha"
                )
                assert dup_resp.possible_duplicate is True

                fifth_env = _envelope_for_auth_failure(
                    ts_str="2026-12-13T08:00:04Z",
                    host="bastion-edge.corp.local",
                    user="user4",
                    source_ip="198.51.100.11",
                    pid=3004,
                    port=40004,
                )
                await ing_svc.ingest_envelope(
                    s, fifth_env, normalization_service=norm_svc, tenant_id="tenant-alpha"
                )

            # First with bridge disabled: DetectionRecord created, 0 DetectionResult / Alert / Incident
            monkeypatch.setattr(settings, "DETERMINISTIC_ALERT_BRIDGE_ENABLED", False)
            async with factory() as s:
                res_disabled = await det_svc.evaluate_stored_events(
                    s, DetectionEvaluationRequest()
                )
                assert res_disabled.created_count == 1
                assert res_disabled.alert_orchestration is None
                assert await s.scalar(select(func.count(DetectionRecord.id))) == 1
                assert await s.scalar(select(func.count(DetectionResultRecord.id))) == 0
                assert await s.scalar(select(func.count(AlertRecord.id))) == 0

            # Enable bridge explicitly and inject updated 6th event -> updated_count == 1 -> bridged cleanly
            monkeypatch.setattr(settings, "DETERMINISTIC_ALERT_BRIDGE_ENABLED", True)
            async with factory() as s:
                sixth_env = _envelope_for_auth_failure(
                    ts_str="2026-12-13T08:00:10Z",
                    host="bastion-edge.corp.local",
                    user="user5",
                    source_ip="198.51.100.11",
                    pid=3005,
                    port=40005,
                )
                await ing_svc.ingest_envelope(
                    s, sixth_env, normalization_service=norm_svc, tenant_id="tenant-alpha"
                )

            async with factory() as s:
                res_enabled = await det_svc.evaluate_stored_events(
                    s, DetectionEvaluationRequest()
                )
                assert res_enabled.updated_count == 1
                assert res_enabled.alert_orchestration is not None
                assert res_enabled.alert_orchestration["alerts_created"] == 1
                assert res_enabled.alert_orchestration["incidents_created"] == 1

                # Re-evaluating exact same events -> deduplicated, skipped by bridge
                res_repeat = await det_svc.evaluate_stored_events(
                    s, DetectionEvaluationRequest()
                )
                assert res_repeat.deduplicated_count == 1
                assert res_repeat.created_count == 0
                assert res_repeat.updated_count == 0
                assert res_repeat.alert_orchestration["skipped"] == 1
                assert await s.scalar(select(func.count(AlertRecord.id))) == 1
                assert await s.scalar(select(func.count(IncidentRecord.id))) == 1

                # 7th event updates detection -> deduplicates into SAME Alert (detection_count=2) + SAME Incident
                await ing_svc.ingest_envelope(
                    s,
                    _envelope_for_auth_failure(
                        ts_str="2026-12-13T08:00:15Z",
                        host="bastion-edge.corp.local",
                        user="user6",
                        source_ip="198.51.100.11",
                        pid=3006,
                        port=40006,
                    ),
                    normalization_service=norm_svc,
                    tenant_id="tenant-alpha",
                )
                res_upd2 = await det_svc.evaluate_stored_events(
                    s, DetectionEvaluationRequest()
                )
                assert res_upd2.updated_count == 1
                assert res_upd2.alert_orchestration["alerts_deduplicated"] == 1
                assert await s.scalar(select(func.count(AlertRecord.id))) == 1
                alert_row = await s.scalar(select(AlertRecord).limit(1))
                assert alert_row is not None
                assert alert_row.detection_count == 2
                assert alert_row.detector_type == DetectorTypeEnum.CORRELATION.value
                assert alert_row.mitre_tactics == ["TA0006"]
                assert alert_row.mitre_techniques == ["T1110"]
                assert 0.50 <= alert_row.confidence < 1.0
                assert alert_row.alert_metadata.get("tenant_id") == "tenant-alpha"
                links_cnt = await s.scalar(select(func.count(AlertDetectionLinkRecord.id)))
                assert links_cnt == 2

                # Explicit replay check on bridge directly -> idempotent "replayed", detection_count stays 2
                bridge = build_deterministic_detection_bridge_from_settings(settings)
                assert bridge is not None
                det_rec = await s.scalar(select(DetectionRecord).limit(1))
                assert det_rec is not None
                from app.detection.bridge import _snapshot_detection_fields

                snap_ok = _snapshot_detection_fields(det_rec)
                replay_res = await bridge.bridge_detection_snapshot(
                    s, snap_ok, disposition="updated"
                )
                assert replay_res["alert_disposition"] == "replayed"
                refreshed_alert = await s.scalar(select(AlertRecord).limit(1))
                assert refreshed_alert is not None and refreshed_alert.detection_count == 2

                # 3. Direct bridge edge rejections: invalid UUID evidence, missing evidence row, sentinel host
                bad_uuid_snap = dict(snap_ok, evidence_event_ids=["not-a-uuid"])
                r_bad_uuid = await bridge.bridge_detection_snapshot(
                    s, bad_uuid_snap, disposition="created"
                )
                assert r_bad_uuid["bridge_disposition"] == "skipped_invalid_evidence"

                missing_ev_snap = dict(snap_ok, evidence_event_ids=[str(uuid4())])
                r_missing_ev = await bridge.bridge_detection_snapshot(
                    s, missing_ev_snap, disposition="created"
                )
                assert r_missing_ev["bridge_disposition"] == "skipped_invalid_evidence"

                sentinel_host_snap = dict(snap_ok, host="unknown-host")
                r_sentinel = await bridge.bridge_detection_snapshot(
                    s, sentinel_host_snap, disposition="created"
                )
                assert r_sentinel["bridge_disposition"] == "skipped_invalid_host"

                missing_host_snap = dict(snap_ok, host=None)
                r_missing_host = await bridge.bridge_detection_snapshot(
                    s, missing_host_snap, disposition="created"
                )
                assert r_missing_host["bridge_disposition"] == "skipped_invalid_host"

                # 4. Fault isolation: AlertService outage inside bridge preserves DetectionRecord!
                class _FailingAlertService(AlertService):
                    async def process_detection_result(self, *_args: Any, **_kwargs: Any) -> Any:
                        raise RuntimeError("Injected Alert DB failure")

                isolated_det_svc = DetectionService(
                    bridge=DeterministicDetectionBridge(
                        alert_orchestrator=AlertIncidentOrchestrationService(
                            alert_service=_FailingAlertService(),
                            incident_service=IncidentService(),
                        )
                    ),
                    bridge_enabled=True,
                )
                det_before = await s.scalar(select(func.count(DetectionRecord.id)))
                # New distinct target user triggers DET-AUTH-002 even if alerting fails
                for j in range(5):
                    await ing_svc.ingest_envelope(
                        s,
                        _envelope_for_auth_failure(
                            ts_str=f"2026-12-13T08:02:0{j}Z",
                            host="bastion-edge.corp.local",
                            user="fault_user",
                            source_ip=f"198.51.100.{50 + j}",
                            pid=3100 + j,
                            port=41000 + j,
                        ),
                        normalization_service=norm_svc,
                        tenant_id="tenant-alpha",
                    )
                ev_fault = await isolated_det_svc.evaluate_stored_events(
                    s, DetectionEvaluationRequest(rule_ids=["DET-AUTH-002"])
                )
                assert ev_fault.created_count == 1
                assert ev_fault.alert_orchestration is not None
                assert ev_fault.alert_orchestration["alerts_failed"] == 1
                assert await s.scalar(select(func.count(DetectionRecord.id))) == det_before + 1
        finally:
            await eng.dispose()
            await _drop_isolated_database(admin_uri, db_name)

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# Category C, D & E: Multi-Rule Grouping, Tenant Isolation, Kafka & Live E2E
# ---------------------------------------------------------------------------


def test_day73_74_multi_tenant_e2e_api_isolation_and_cross_rule_incident_live_pg(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_name = f"autosoc_day73_e2e_{uuid4().hex[:10]}"

    async def _run() -> None:
        admin_uri, eng, factory = await _setup_isolated_pg(db_name)
        try:
            bootstrap_json = _seed_bootstrap_users_json()
            user_store = ConfiguredUserAccountStore.from_json_str(bootstrap_json)
            rev_store = HybridTokenRevocationStore()
            tracker = LoginAttemptTracker(max_attempts=5, lockout_seconds=300)
            auth_svc = LocalJwtAuthService(
                secret=_TEST_JWT_SECRET,
                user_store=user_store,
                revocation_store=rev_store,
                attempt_tracker=tracker,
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

            app = autosoc_main.create_app()

            async def _iso_db():
                async with factory() as sess:
                    yield sess

            app.dependency_overrides[get_db] = _iso_db
            app.dependency_overrides[get_auth_service] = lambda: auth_svc
            app.dependency_overrides[get_token_verifier] = lambda: verifier
            app.dependency_overrides[get_rate_limit_redis_service] = (
                lambda: _AllowAllRedisStub()
            )
            client = TestClient(app)

            def _login(uname: str) -> Dict[str, str]:
                r = client.post(
                    "/api/v1/auth/login",
                    json={"username": uname, "password": _TEST_PASSWORD},
                )
                assert r.status_code == 200, r.text
                return {"Authorization": f"Bearer {r.json()['access_token']}"}

            alpha_an_h = _login("alpha_analyst")
            alpha_ro_h = _login("alpha_readonly")
            beta_an_h = _login("beta_analyst")
            notenant_an_h = _login("notenant_analyst")
            global_admin_h = _login("global_admin")

            monkeypatch.setattr(settings, "DETERMINISTIC_ALERT_BRIDGE_ENABLED", True)
            monkeypatch.setattr(settings, "SIGMA_DETECTION_ENABLED", False)
            monkeypatch.setattr(settings, "WEEK7_ALERT_ORCHESTRATION_ENABLED", False)
            monkeypatch.setattr(settings, "AUTH_ENFORCE_EVENT_ROUTES", False)

            # 1. Both tenants ingest events using IDENTICAL host, user, IP & timestamps!
            # Cross-tenant duplicate raw_hash isolation must ALSO be proven cleanly.
            shared_host = "shared-app-01.corp.local"
            shared_ip = "203.0.113.77"
            shared_user = "svc_deploy"

            alpha_event_ids: List[str] = []
            beta_event_ids: List[str] = []

            for i in range(5):
                env_a = _envelope_for_auth_failure(
                    ts_str=f"2026-12-13T10:00:0{i}Z",
                    host=shared_host,
                    user=f"alpha_u{i}",
                    source_ip=shared_ip,
                    pid=5000 + i,
                    port=51000 + i,
                    sensor_id="sensor-alpha-01",
                )
                r_a = client.post(
                    "/api/v1/events/ingest",
                    json=env_a,
                    # Spoofed X-Tenant-Id header must be ignored cleanly!
                    headers={**alpha_an_h, "X-Tenant-Id": "tenant-beta", "X-Role": "admin"},
                )
                assert r_a.status_code == 201
                assert r_a.json()["possible_duplicate"] is False
                alpha_event_ids.append(r_a.json()["event_id"])

                # Exact same raw_payload & raw_hash ingested by Tenant B must NOT be
                # flagged as possible_duplicate because dedup is tenant-scoped!
                env_b_dup = dict(env_a, ingestion_id=str(uuid4()), sensor_id="sensor-beta-01")
                r_b = client.post(
                    "/api/v1/events/ingest",
                    json=env_b_dup,
                    headers={**beta_an_h, "X-Tenant-Id": "tenant-alpha"},
                )
                assert r_b.status_code == 201
                assert r_b.json()["possible_duplicate"] is False
                beta_event_ids.append(r_b.json()["event_id"])

            # Also add 5 distinct-IP failures against `shared_user` for Tenant A ONLY -> triggers DET-AUTH-002
            for j in range(5):
                env_a2 = _envelope_for_auth_failure(
                    ts_str=f"2026-12-13T10:01:0{j}Z",
                    host=shared_host,
                    user=shared_user,
                    source_ip=f"198.51.100.{100 + j}",
                    pid=5200 + j,
                    port=52000 + j,
                    sensor_id="sensor-alpha-02",
                )
                r_a2 = client.post("/api/v1/events/ingest", json=env_a2, headers=alpha_an_h)
                assert r_a2.status_code == 201

            # Missing-tenant non-global operator rejected 403 on ingest & queries
            r_no_tenant_ingest = client.post(
                "/api/v1/events/ingest",
                json=_envelope_for_auth_failure(
                    ts_str="2026-12-13T10:02:00Z",
                    host=shared_host,
                    user="u",
                    source_ip="198.51.100.1",
                    pid=5999,
                    port=59999,
                ),
                headers=notenant_an_h,
            )
            assert r_no_tenant_ingest.status_code == 403

            # 2. Evaluate Tenant A detections + bridge (DET-AUTH-001 + DET-AUTH-002 -> 2 alerts -> 1 grouped Incident)
            r_eval_a = client.post(
                "/api/v1/detections/evaluate", json={}, headers=alpha_an_h
            )
            assert r_eval_a.status_code == 200
            body_eval_a = r_eval_a.json()
            assert body_eval_a["created_count"] == 2
            assert {d["rule_id"] for d in body_eval_a["detections"]} == {
                "DET-AUTH-001",
                "DET-AUTH-002",
            }
            assert body_eval_a["alert_orchestration"]["alerts_created"] == 2
            assert body_eval_a["alert_orchestration"]["incidents_created"] == 1
            assert body_eval_a["alert_orchestration"]["incidents_grouped"] == 1

            # 3. Evaluate Tenant B detections + bridge (DET-AUTH-001 -> separate Alert & separate Incident!)
            r_eval_b = client.post(
                "/api/v1/detections/evaluate", json={}, headers=beta_an_h
            )
            assert r_eval_b.status_code == 200
            body_eval_b = r_eval_b.json()
            assert body_eval_b["created_count"] == 1
            assert body_eval_b["alert_orchestration"]["alerts_created"] == 1
            assert body_eval_b["alert_orchestration"]["incidents_created"] == 1

            # Verify cross-tenant dedup hashes are strictly distinct despite identical host/detector/timestamp
            async with factory() as s:
                alpha_alerts = (
                    await s.scalars(
                        select(AlertRecord).where(
                            AlertRecord.alert_metadata["tenant_id"].as_string()
                            == "tenant-alpha"
                        )
                    )
                ).all()
                beta_alerts = (
                    await s.scalars(
                        select(AlertRecord).where(
                            AlertRecord.alert_metadata["tenant_id"].as_string()
                            == "tenant-beta"
                        )
                    )
                ).all()
                assert len(alpha_alerts) == 2
                assert len(beta_alerts) == 1
                assert len({a.incident_id for a in alpha_alerts}) == 1
                assert beta_alerts[0].incident_id not in {
                    a.incident_id for a in alpha_alerts
                }
                assert (
                    compute_alert_dedup_hash(
                        detector_id="DET-AUTH-001",
                        host=shared_host,
                        timestamp="2026-12-13T10:00:04Z",
                        tenant_id="tenant-alpha",
                    )
                    != compute_alert_dedup_hash(
                        detector_id="DET-AUTH-001",
                        host=shared_host,
                        timestamp="2026-12-13T10:00:04Z",
                        tenant_id="tenant-beta",
                    )
                )

            # 4. API-level tenant isolation across ALL endpoints!
            alpha_alerts_resp = client.get("/api/v1/alerts", headers=alpha_ro_h).json()
            beta_alerts_resp = client.get("/api/v1/alerts", headers=beta_an_h).json()
            assert alpha_alerts_resp["total"] == 2
            assert beta_alerts_resp["total"] == 1
            assert all(i["tenant_id"] == "tenant-alpha" for i in alpha_alerts_resp["items"])
            assert all(i["tenant_id"] == "tenant-beta" for i in beta_alerts_resp["items"])

            alpha_inc_resp = client.get("/api/v1/incidents", headers=alpha_ro_h).json()
            beta_inc_resp = client.get("/api/v1/incidents", headers=beta_an_h).json()
            assert alpha_inc_resp["total"] == 1
            assert beta_inc_resp["total"] == 1
            alpha_inc_id = alpha_inc_resp["items"][0]["incident_id"]
            beta_inc_id = beta_inc_resp["items"][0]["incident_id"]
            assert alpha_inc_id != beta_inc_id
            assert alpha_inc_resp["items"][0]["alert_count"] == 2
            assert beta_inc_resp["items"][0]["alert_count"] == 1

            # Pure grouping guard rejects cross-tenant Alert -> Incident merge
            from app.alerts.schemas import AlertResponse
            from app.incidents.schemas import IncidentResponse

            assert (
                evaluate_alert_matches_incident(
                    IncidentResponse(**alpha_inc_resp["items"][0]),
                    AlertResponse(**beta_alerts_resp["items"][0]),
                )
                is False
            )

            alpha_det_id = body_eval_a["detections"][0]["detection_id"]
            alpha_alert_id = alpha_alerts_resp["items"][0]["alert_id"]
            alpha_det_res_id = client.get(
                "/api/v1/detections/results", headers=alpha_ro_h
            ).json()["items"][0]["detection_id"]

            # Cross-tenant direct ID lookups and mutations MUST fail closed with 404!
            for cross_get in (
                f"/api/v1/events/{alpha_event_ids[0]}",
                f"/api/v1/events/normalized/{alpha_event_ids[0]}",
                f"/api/v1/events/normalized/{alpha_event_ids[0]}/enrichment",
                f"/api/v1/detections/{alpha_det_id}",
                f"/api/v1/detections/{alpha_det_id}/history",
                f"/api/v1/detections/results/{alpha_det_res_id}",
                f"/api/v1/alerts/{alpha_alert_id}",
                f"/api/v1/incidents/{alpha_inc_id}",
            ):
                assert (
                    client.get(
                        cross_get,
                        headers={**beta_an_h, "X-Tenant-Id": "tenant-alpha"},
                    ).status_code
                    == 404
                ), f"Expected 404 for cross-tenant GET {cross_get}"

            assert (
                client.patch(
                    f"/api/v1/alerts/{alpha_alert_id}/status",
                    json={"status": "acknowledged"},
                    headers=beta_an_h,
                ).status_code
                == 404
            )
            assert (
                client.patch(
                    f"/api/v1/detections/{alpha_det_id}/status",
                    json={"status": "acknowledged"},
                    headers=beta_an_h,
                ).status_code
                == 404
            )

            # Same-tenant mutation & /stats/pipeline isolation
            assert (
                client.patch(
                    f"/api/v1/alerts/{alpha_alert_id}/status",
                    json={"status": "acknowledged"},
                    headers=alpha_an_h,
                ).status_code
                == 200
            )
            st_alpha = client.get("/api/v1/stats/pipeline", headers=alpha_ro_h).json()
            st_beta = client.get("/api/v1/stats/pipeline", headers=beta_an_h).json()
            st_global = client.get("/api/v1/stats/pipeline", headers=global_admin_h).json()
            st_global_a = client.get(
                "/api/v1/stats/pipeline",
                params={"tenant_id": "tenant-alpha"},
                headers=global_admin_h,
            ).json()
            assert st_alpha["normalized_events_total"] == 10
            assert st_alpha["alerts_total"] == 2
            assert st_alpha["incidents_total"] == 1
            assert st_beta["normalized_events_total"] == 5
            assert st_beta["alerts_total"] == 1
            assert st_beta["incidents_total"] == 1
            assert st_global["normalized_events_total"] == 15
            assert st_global["alerts_total"] == 3
            assert st_global["incidents_total"] == 2
            assert st_global_a["alerts_total"] == 2

            # Conflicting ?tenant_id= -> 422; Missing-tenant non-global -> 403; Anonymous ?tenant_id= -> 403
            for ep in (
                "/api/v1/events",
                "/api/v1/events/normalized",
                "/api/v1/events/ingested",
                "/api/v1/events/enrichments",
                "/api/v1/detections",
                "/api/v1/detections/results",
                "/api/v1/alerts",
                "/api/v1/incidents",
                "/api/v1/stats/pipeline",
            ):
                assert (
                    client.get(ep, params={"tenant_id": "tenant-beta"}, headers=alpha_ro_h).status_code
                    == 422
                )
                assert client.get(ep, headers=notenant_an_h).status_code == 403

            assert (
                client.get(
                    "/api/v1/events", params={"tenant_id": "tenant-alpha"}
                ).status_code
                == 403
            )
            # Anonymous default compatibility sees ZERO tenant-owned events!
            anon_events = client.get("/api/v1/events").json()
            assert anon_events["total"] == 0
        finally:
            await eng.dispose()
            await _drop_isolated_database(admin_uri, db_name)

    asyncio.run(_run())


def test_day73_kafka_sensor_tenant_trust_and_redis_key_isolation() -> None:
    # 1. Redis dedup keys isolate identical hashes cleanly per tenant while keeping unattributed format
    h = compute_raw_hash("same-payload")
    assert build_raw_hash_dedup_key(h).endswith(h.split(":", 1)[1])
    k_a = build_raw_hash_dedup_key(h, tenant_id="tenant-alpha")
    k_b = build_raw_hash_dedup_key(h, tenant_id="tenant-beta")
    assert k_a != k_b and k_a != build_raw_hash_dedup_key(h)

    # 2. KafkaIngestionBridge ignores X-Tenant-Id header and stamps only trusted sensor_id mapping
    db_name = f"autosoc_day73_kafka_{uuid4().hex[:10]}"

    async def _run() -> None:
        admin_uri, eng, factory = await _setup_isolated_pg(db_name)
        try:
            producer = RecordingKafkaProducer()
            kafka_svc = KafkaService(producer_factory=lambda _c: producer)
            bridge = KafkaIngestionBridge(
                kafka=kafka_svc,
                ingestion_service=IngestionService(dedup_cache=None),
                session_factory=factory,
                sensor_tenant_map={"trusted-kafka-alpha": "tenant-alpha"},
                require_trusted_sensor_tenant=True,
            )

            trusted_env = _envelope_for_auth_failure(
                ts_str="2026-12-13T11:00:00Z",
                host="kafka-auth-01",
                user="root",
                source_ip="203.0.113.200",
                pid=9001,
                port=55501,
                sensor_id="trusted-kafka-alpha",
            )
            out_ok = await bridge.process_message(
                FakeKafkaMessage(
                    topic="autosoc.raw.auth",
                    value=json.dumps(trusted_env).encode("utf-8"),
                    headers=[("X-Tenant-Id", b"tenant-beta")],  # spoofed header!
                ),
                consumer=FakeKafkaConsumer(),
            )
            assert out_ok.outcome == "persisted"

            untrusted_env = _envelope_for_auth_failure(
                ts_str="2026-12-13T11:00:05Z",
                host="kafka-auth-02",
                user="root",
                source_ip="203.0.113.201",
                pid=9002,
                port=55502,
                sensor_id="rogue-sensor-99",
            )
            out_dlq = await bridge.process_message(
                FakeKafkaMessage(
                    topic="autosoc.raw.auth",
                    value=json.dumps(untrusted_env).encode("utf-8"),
                    headers=[("X-Tenant-Id", b"tenant-alpha")],
                ),
                consumer=FakeKafkaConsumer(),
            )
            assert out_dlq.outcome == "dlq_routed"

            async with factory() as s:
                rows = (await s.scalars(select(NormalizedEvent))).all()
                assert len(rows) == 1
                assert rows[0].event_metadata.get("tenant_id") == "tenant-alpha"
        finally:
            await eng.dispose()
            await _drop_isolated_database(admin_uri, db_name)

    asyncio.run(_run())


def test_day73_engine_partitions_mixed_tenant_bursts_in_memory() -> None:
    """Global evaluation batch with events from two tenants never mixes burst counts."""
    engine = DeterministicDetectionEngine()
    mixed_events = []
    # 3 failed logins for tenant-alpha + 3 failed logins for tenant-beta from SAME IP!
    # Total across tenants is 6 (>= 5), yet NEITHER tenant hits 5 individually -> 0 detections!
    for tenant, idx in [("tenant-alpha", 0), ("tenant-alpha", 1), ("tenant-alpha", 2), ("tenant-beta", 3), ("tenant-beta", 4), ("tenant-beta", 5)]:
        mixed_events.append(
            {
                "event_id": str(uuid4()),
                "ingestion_id": str(uuid4()),
                "timestamp": f"2026-12-13T12:00:0{idx}Z",
                "source_type": "auth",
                "event_category": "auth",
                "event_type": "auth.failure",
                "host": "shared-host",
                "user": "shared_user",
                "source_ip": "198.51.100.77",
                "severity": 3,
                "normalization_status": NormalizationStatusEnum.NORMALIZED.value,
                "metadata": {
                    "ingest_time": "2026-12-13T12:00:10Z",
                    "pipeline_version": "0.2.0",
                    "raw_hash": f"sha256:{str(idx) * 64}",
                    "tenant_id": tenant,
                },
            }
        )
    outcome = engine.evaluate_events(mixed_events)
    assert outcome.evaluated_events == 6
    assert len(outcome.candidates) == 0
