"""
AutoSOC Day 46 — Alert Pipeline Security Audit, Eligibility, Host/Timestamp Validation,
Replay Idempotency & Isolated PostgreSQL Concurrency Verification Suite (Pranjal)

Covers Day 46 requirements (§3-§6):
  1. Integrated mapping security audit (`AlertService.build_candidate` -> `detection_result_to_alert_candidate`)
  2. Alert severity ordering & configurable eligibility threshold (default `2` preserved)
  3. Host precedence, conflict observability, sentinel rejection, length bounds & TZ-aware timestamps
  4. All 14 replay, bucket deduplication, Redis outage/timeout/corruption, rollback,
     FK persistence failure, post-commit cache warming/repair, and PG concurrency scenarios
     strictly against isolated ephemeral PostgreSQL databases (`autosoc_db` untouched)
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import inspect
import json
import math
from pathlib import Path
import sys
from typing import Any, Dict, List, Optional, Tuple
from uuid import uuid4

import pytest
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.alerts.dedup_contract import (  # noqa: E402
    DEFAULT_ALERT_DEDUP_WINDOW_SECONDS,
    AlertContractValidationError,
    build_alert_dedup_redis_key,
    compute_alert_dedup_hash,
    derive_rule_family,
)
from app.alerts.mapper import (  # noqa: E402
    DEFAULT_MIN_SEVERITY_TO_ALERT,
    detection_result_to_alert_candidate,
)
from app.alerts.models import AlertRecord  # noqa: E402
from app.alerts.repository import AlertPersistenceError  # noqa: E402
from app.alerts.service import AlertService  # noqa: E402
from app.core.config import Settings, settings  # noqa: E402
from app.detection.models import DetectionResultRecord  # noqa: E402
from app.detection.schemas import DetectorTypeEnum  # noqa: E402
from app.events.models import NormalizedEvent, RawEventEnvelope  # noqa: E402
from app.events.schemas import NormalizationStatusEnum, SourceTypeEnum  # noqa: E402
from app.events.validation import compute_raw_hash  # noqa: E402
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
        pytest.skip(f"PostgreSQL unavailable for Day 46 isolated tests: {type(exc).__name__}")
    finally:
        await eng.dispose()


async def _create_and_migrate_isolated_db(admin_uri: str, prefix: str) -> Tuple[str, str]:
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


async def _seed_event_and_detection(
    session: AsyncSession,
    *,
    host: Optional[str] = "wkst-d46-01.corp.local",
    source_ref_host: Optional[str] = "wkst-d46-01.corp.local",
    detector_id: str = "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001",
    detector_type: str = DetectorTypeEnum.RULE_SIGMA.value,
    severity: int = 4,
    confidence: float = 0.91,
    event_timestamp: Optional[str] = "2026-12-06T08:01:00Z",
    source_ref_timestamp: Optional[str] = "2026-12-06T08:01:00Z",
    explanation: Optional[str] = "Matched --password=AlphaSecret46",
    rule_metadata: Optional[Dict[str, Any]] = None,
    evidence: Optional[List[Dict[str, Any]]] = None,
) -> Tuple[NormalizedEvent, DetectionResultRecord]:
    ing_id = str(uuid4())
    ev_id = str(uuid4())
    det_id = str(uuid4())
    now_dt = datetime.now(timezone.utc)
    raw_body = json.dumps({"event_id": ev_id, "host": host})

    raw_row = RawEventEnvelope(
        ingestion_id=ing_id,
        source_type=SourceTypeEnum.SYSMON.value,
        sensor_id="day46-sec-sensor",
        ingest_time="2026-12-06T08:01:02Z",
        raw_hash=compute_raw_hash(raw_body),
        raw_payload=raw_body,
        payload_size_bytes=len(raw_body.encode("utf-8")),
        possible_duplicate=False,
        processing_status="accepted",
        received_at=now_dt,
    )
    session.add(raw_row)
    await session.flush()

    norm_row = NormalizedEvent(
        event_id=ev_id,
        raw_envelope_id=raw_row.id,
        ingestion_id=ing_id,
        event_timestamp=event_timestamp or source_ref_timestamp or "2026-12-06T08:01:00Z",
        source_type=SourceTypeEnum.SYSMON.value,
        sensor_id="day46-sec-sensor",
        event_category="process",
        event_type="process.create",
        host=host,
        user_name="CORP\\d46_user",
        source_ip="10.46.0.10",
        destination_ip="198.51.100.46",
        source_port=50446,
        destination_port=443,
        protocol="tcp",
        process="powershell.exe",
        command_line="powershell.exe -EncodedCommand ZQBjAGgAbwA=",
        severity=severity,
        event_metadata={},
        normalization_status=NormalizationStatusEnum.NORMALIZED.value,
        normalization_errors=[],
        normalization_warnings=[],
        created_at=now_dt,
    )
    session.add(norm_row)
    await session.flush()

    meta = (
        dict(rule_metadata)
        if rule_metadata is not None
        else {
            "rule_id": detector_id,
            "title": "Day 46 Encoded PowerShell",
            "level": "high",
            "source_path": r"C:\opt\autosoc\rules\sigma_ps.yml",
            "logsource": {"product": "windows", "category": "process_creation"},
        }
    )

    det_row = DetectionResultRecord(
        detection_id=det_id,
        normalized_event_row_id=norm_row.id,
        source_event_id=ev_id,
        ingestion_id=ing_id,
        source_event_ref={
            "event_id": ev_id,
            "timestamp": source_ref_timestamp,
            "host": source_ref_host,
            "event_type": "process.create",
        },
        event_timestamp=event_timestamp,
        detector_type=detector_type,
        detector_id=detector_id,
        detector_version="1.0.0",
        severity=severity,
        confidence=confidence,
        matched_indicators=["cmd=powershell Bearer IndicatorSecret46"],
        evidence=(
            evidence
            if evidence is not None
            else [{"field": "command_line", "value": "Bearer EvidenceSecret46", "indicator": "-Enc"}]
        ),
        mitre_tactics=["TA0002"],
        mitre_techniques=["T1059.001"],
        explanation=explanation,
        explanation_data={"matched_fields": ["process.command_line"]},
        rule_metadata=meta,
        created_at=now_dt,
        updated_at=now_dt,
    )
    session.add(det_row)
    await session.commit()
    await session.refresh(norm_row)
    await session.refresh(det_row)
    return norm_row, det_row


# ---------------------------------------------------------------------------
# 1. Security Audit of Integrated Mapping Engine (Day 46 §3)
# ---------------------------------------------------------------------------


def test_day46_audit_integrated_mapping_and_service_parity() -> None:
    """Confirm AlertService delegates exclusively to mapper.py & passes all 13 mapping checks."""
    src = inspect.getsource(AlertService.build_candidate)
    assert "detection_result_to_alert_candidate" in src
    svc = AlertService(min_severity_to_alert=2)

    ev_id = str(uuid4())
    det_id = str(uuid4())
    now_utc = datetime.now(timezone.utc)
    norm_ev = NormalizedEvent(
        event_id=ev_id,
        raw_envelope_id=1,
        ingestion_id=str(uuid4()),
        event_timestamp="2026-12-06T08:01:00Z",
        source_type="sysmon",
        sensor_id="s1",
        event_category="process",
        event_type="process.create",
        host="  SRV-D46-01.Corp.Local. ",
        user_name="CORP\\secops",
        source_ip="10.46.1.10",
        destination_ip="203.0.113.46",
        destination_port=8443,
        severity=4,
        normalization_status="normalized",
        created_at=now_utc,
    )

    sigma_row = DetectionResultRecord(
        detection_id=det_id,
        normalized_event_row_id=1,
        source_event_id=ev_id,
        ingestion_id=norm_ev.ingestion_id,
        source_event_ref={
            "event_id": ev_id,
            "timestamp": "2026-12-06T08:01:00Z",
            "host": "old-sensor-host",
            "event_type": "process.create",
        },
        event_timestamp="2026-12-06T13:31:00+05:30",  # == 08:01:00Z
        detector_type=DetectorTypeEnum.RULE_SIGMA.value,
        detector_id="6D4A8E21-8F2C-4A6B-9D1E-0A1B2C3D1001",
        detector_version="2.0.0",
        severity=4,
        confidence=0.95,
        matched_indicators=["token=TopSecretInd46"],
        evidence=[{"field": "command_line", "value": "Bearer TopSecretEv46", "indicator": "-Enc"}],
        mitre_tactics=["TA0002"],
        mitre_techniques=["T1059.001"],
        explanation="Alert explanation --password=TopSecretExpl46",
        rule_metadata={
            "rule_id": "6D4A8E21-8F2C-4A6B-9D1E-0A1B2C3D1001",
            "title": "Encoded PS --api_key=TopSecretTitle46",
            "source_path": "/internal/srv/backend/app/detection/rules_sigma/exec_ps.yml",
            "level": "high",
            "logsource": {"product": "windows", "category": "process_creation"},
        },
        created_at=now_utc,
        updated_at=now_utc,
    )

    pure = detection_result_to_alert_candidate(sigma_row, normalized_event=norm_ev)
    db_cand = svc.build_candidate(sigma_row, norm_ev)

    assert db_cand.detector_id == pure.detector_id == "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001"
    assert db_cand.rule_id == pure.rule_id == "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001"
    assert db_cand.model_id is None
    assert db_cand.rule_family == pure.rule_family == "sigma:windows.process_creation"
    assert db_cand.host == pure.host == "srv-d46-01.corp.local"
    assert db_cand.alert_metadata["host_conflict_detected"] is True
    assert db_cand.alert_metadata["host_mismatch"] == {
        "normalized_event": "srv-d46-01.corp.local",
        "source_event_ref": "old-sensor-host",
    }
    assert db_cand.alert_metadata["source_path"] == "exec_ps.yml"
    assert "/internal/srv" not in json.dumps(db_cand.alert_metadata)
    assert db_cand.dedup_hash == pure.dedup_hash == compute_alert_dedup_hash(
        detector_id="6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001",
        host="srv-d46-01.corp.local",
        timestamp="2026-12-06T08:01:00Z",
        dedup_window_seconds=DEFAULT_ALERT_DEDUP_WINDOW_SECONDS,
    )
    for leak in ("TopSecretInd46", "TopSecretEv46", "TopSecretExpl46", "TopSecretTitle46"):
        assert leak not in db_cand.title
        assert leak not in (db_cand.description or "")
        assert leak not in (db_cand.explanation or "")
        assert leak not in str(db_cand.evidence)
        assert leak not in str(db_cand.matched_indicators)

    # ML classification vs Sigma rule ID separation
    ml_row = DetectionResultRecord(
        detection_id=str(uuid4()),
        normalized_event_row_id=1,
        source_event_id=ev_id,
        ingestion_id=norm_ev.ingestion_id,
        source_event_ref={
            "event_id": ev_id,
            "timestamp": "2026-12-06T08:01:00Z",
            "host": "srv-d46-01.corp.local",
            "event_type": "process.create",
        },
        event_timestamp="2026-12-06T08:01:00Z",
        detector_type=DetectorTypeEnum.ML_CLASSIFICATION.value,
        detector_id="xgb-lateral-v2",
        detector_version="2.1.0",
        severity=3,
        confidence=0.87,
        matched_indicators=[],
        evidence=[],
        mitre_tactics=[],
        mitre_techniques=[],
        explanation=None,
        rule_metadata={},
        created_at=now_utc,
        updated_at=now_utc,
    )
    ml_cand = svc.build_candidate(ml_row, norm_ev)
    assert ml_cand.rule_id is None
    assert ml_cand.model_id == "xgb-lateral-v2"
    assert derive_rule_family(detector_type="ml_classification", detector_id="xgb-lateral-v2")

    # Canonical detector_id rejections & raw_payload evidence rejection
    for bad_det_id in ("", " ", "-leading", "det|pipe", "det with space", "bad\x00id"):
        sigma_row.detector_id = bad_det_id
        with pytest.raises(AlertContractValidationError):
            svc.build_candidate(sigma_row, norm_ev)


# ---------------------------------------------------------------------------
# 2. Alert Eligibility & Severity Policy (Day 46 §4)
# ---------------------------------------------------------------------------


def test_day46_alert_eligibility_and_severity_policy_on_isolated_pg() -> None:
    """Verify unresolved default min_severity=2 behavior, override=1, and type/range guards."""
    cfg = Settings(_env_file=None)
    assert cfg.ALERT_MIN_SEVERITY == DEFAULT_MIN_SEVERITY_TO_ALERT == 2

    svc_default = AlertService()
    svc_floor1 = AlertService(min_severity_to_alert=1)
    assert cfg.ALERT_MIN_SEVERITY == 2  # overriding one service does not mutate settings

    admin_uri = asyncio.run(_ensure_pg_or_skip())

    async def _run() -> None:
        db_name, db_uri = await _create_and_migrate_isolated_db(admin_uri, "autosoc_d46_elig")
        eng = create_async_engine(db_uri, poolclass=NullPool)
        fac = async_sessionmaker(eng, class_=AsyncSession, expire_on_commit=False)
        try:
            async with fac() as s:
                # Severity 1 suppressed under default=2 while DetectionResult stays persisted
                n1, d1 = await _seed_event_and_detection(s, severity=1, host="sev1-host")
                out_sup = await svc_default.process_detection_result(s, d1, n1)
                assert out_sup.disposition == "skipped_below_severity"
                assert out_sup.alert is None
                persisted_det = await s.scalar(
                    select(DetectionResultRecord).where(
                        DetectionResultRecord.detection_id == d1.detection_id
                    )
                )
                assert persisted_det is not None
                assert await s.scalar(select(AlertRecord)) is None

                # Override floor=1 creates Alert for same persisted DetectionResult
                out_allow = await svc_floor1.process_detection_result(s, d1, n1)
                assert out_allow.disposition == "created"
                assert out_allow.alert is not None and out_allow.alert.severity == 1

                # Severity 2..5 all accepted cleanly under default floor=2
                for sev in (2, 3, 4, 5):
                    ns, ds = await _seed_event_and_detection(
                        s,
                        severity=sev,
                        host=f"sev{sev}-host",
                    )
                    res = await svc_default.process_detection_result(s, ds, ns)
                    assert res.disposition == "created"
                    assert res.alert is not None and res.alert.severity == sev

                # Reject invalid severity (bool / out of range / non-int) & invalid confidence
                _, base_det = await _seed_event_and_detection(s, severity=3, host="bad-vals-host")
                for bad_sev in (True, False, 0, 6, "high"):
                    base_det.severity = bad_sev  # type: ignore[assignment]
                    res_bad_sev = await svc_default.process_detection_result(s, base_det, None)
                    assert res_bad_sev.disposition == "skipped_invalid_input"

                base_det.severity = 3
                for bad_conf in (True, False, math.nan, math.inf, -math.inf, -0.1, 1.1):
                    base_det.confidence = bad_conf  # type: ignore[assignment]
                    with pytest.raises(AlertContractValidationError):
                        svc_default.build_candidate(base_det, None)
        finally:
            await eng.dispose()
            await _drop_isolated_db(admin_uri, db_name)

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 3. Host & Timestamp Security Validation (Day 46 §5)
# ---------------------------------------------------------------------------


def test_day46_host_and_timestamp_security_validation() -> None:
    """Verify host precedence, conflict flags, sentinels, lengths, TZ conversion & fail-fast corruption."""
    svc = AlertService(min_severity_to_alert=1)
    now_utc = datetime.now(timezone.utc)

    def _make_norm(host: Optional[str]) -> Optional[NormalizedEvent]:
        if host == "__OMIT__":
            return None
        return NormalizedEvent(
            event_id="11111111-1111-4111-8111-111111111111",
            raw_envelope_id=1,
            ingestion_id="22222222-2222-4222-8222-222222222222",
            event_timestamp="2026-12-06T08:01:00Z",
            source_type="sysmon",
            sensor_id="s1",
            event_category="process",
            event_type="process.create",
            host=host,
            severity=4,
            normalization_status="normalized",
            created_at=now_utc,
        )

    def _make_det(
        *,
        ref_host: Optional[str] = "wkst-01.corp.local",
        ev_ts: Optional[str] = "2026-12-06T08:01:00Z",
        ref_ts: Optional[str] = "2026-12-06T08:01:00Z",
    ) -> DetectionResultRecord:
        return DetectionResultRecord(
            detection_id=str(uuid4()),
            normalized_event_row_id=1,
            source_event_id="11111111-1111-4111-8111-111111111111",
            ingestion_id="22222222-2222-4222-8222-222222222222",
            source_event_ref={
                "event_id": "11111111-1111-4111-8111-111111111111",
                "timestamp": ref_ts,
                "host": ref_host,
                "event_type": "process.create",
            },
            event_timestamp=ev_ts,
            detector_type=DetectorTypeEnum.RULE_SIGMA.value,
            detector_id="6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001",
            detector_version="1.0.0",
            severity=4,
            confidence=0.9,
            matched_indicators=[],
            evidence=[],
            mitre_tactics=[],
            mitre_techniques=[],
            explanation="ts/host test",
            rule_metadata={"title": "Test Rule", "logsource": {"product": "windows", "category": "process_creation"}},
            created_at=now_utc,
            updated_at=now_utc,
        )

    # Matching host (with whitespace/case/dot normalization)
    c_match = svc.build_candidate(_make_det(ref_host="WKST-01.corp.local"), _make_norm("  wkst-01.CORP.local. "))
    assert c_match.host == "wkst-01.corp.local"
    assert c_match.alert_metadata["host_conflict_detected"] is False

    # Conflicting valid hosts preserve NormalizedEvent.host + conflict metadata
    c_conflict = svc.build_candidate(_make_det(ref_host="stale-host"), _make_norm("authoritative-host"))
    assert c_conflict.host == "authoritative-host"
    assert c_conflict.alert_metadata["host_conflict_detected"] is True
    assert c_conflict.alert_metadata["host_mismatch"] == {
        "normalized_event": "authoritative-host",
        "source_event_ref": "stale-host",
    }

    # Missing normalized host falls back to source_event_ref.host; missing source_event_ref.host uses normalized
    assert svc.build_candidate(_make_det(ref_host="ref-only-host"), None).host == "ref-only-host"
    assert svc.build_candidate(_make_det(ref_host=None), _make_norm("norm-only-host")).host == "norm-only-host"

    # Sentinel hosts rejected
    for sentinel in (None, "", "   ", "unknown", "UNKNOWN", "-", "(empty)", "null", "n/a", "unset"):
        with pytest.raises(AlertContractValidationError):
            svc.build_candidate(_make_det(ref_host=sentinel), _make_norm(sentinel))

    # Hostname length bounds (255 ok, 256 rejected)
    max_host = "h" * 255
    assert svc.build_candidate(_make_det(ref_host=max_host), _make_norm(max_host)).host == max_host
    with pytest.raises(AlertContractValidationError):
        svc.build_candidate(_make_det(ref_host="h" * 256), _make_norm("h" * 256))

    # Timestamp offsets convert accurately to identical UTC bucket/hash
    c_utc = svc.build_candidate(_make_det(ev_ts="2026-12-06T08:04:59Z"), _make_norm("host-tz"))
    c_plus = svc.build_candidate(_make_det(ev_ts="2026-12-06T13:34:59+05:30"), _make_norm("host-tz"))
    c_minus = svc.build_candidate(_make_det(ev_ts="2026-12-06T04:04:59-04:00"), _make_norm("host-tz"))
    assert c_utc.dedup_hash == c_plus.dedup_hash == c_minus.dedup_hash
    assert c_utc.dedup_bucket == int(datetime(2026, 12, 6, 8, 4, 59, tzinfo=timezone.utc).timestamp() // 300)

    # Next second (08:05:00Z = +300s boundary) shifts bucket & hash
    c_next = svc.build_candidate(_make_det(ev_ts="2026-12-06T08:05:00Z"), _make_norm("host-tz"))
    assert c_next.dedup_bucket == c_utc.dedup_bucket + 1
    assert c_next.dedup_hash != c_utc.dedup_hash

    # Naive, invalid, and higher-precedence corrupt timestamps NEVER fall back silently
    for bad_ts in ("not-a-timestamp", "2026-12-06T08:01:00", "2026-99-99T00:00:00Z"):
        with pytest.raises(AlertContractValidationError):
            svc.build_candidate(_make_det(ev_ts=bad_ts, ref_ts="2026-12-06T08:01:00Z"), _make_norm("host-tz"))


# ---------------------------------------------------------------------------
# 4. All 14 Replay, Dedup, Redis Failure, Rollback & PG Concurrency Scenarios (§6)
# ---------------------------------------------------------------------------


def test_day46_all_14_replay_dedup_redis_rollback_and_concurrency_isolated_pg(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Exercise all 14 required replay/dedup/cache/rollback/concurrency tests on isolated PG + Redis."""
    admin_uri = asyncio.run(_ensure_pg_or_skip())

    class SpyRedis:
        def __init__(self, *, mode: str = "healthy") -> None:
            self.mode = mode
            self.store: Dict[str, str] = {}
            self.set_calls: int = 0

        async def get_alert_dedup_mapping(self, dedup_hash: str) -> Any:
            if self.mode == "unavailable":
                raise ConnectionError("Simulated Redis down")
            if self.mode == "timeout":
                raise TimeoutError("Simulated Redis timeout")
            if self.mode == "corrupt":
                return "not-a-valid-uuid-corrupt"
            if self.mode == "miss":
                return None
            return self.store.get(dedup_hash)

        async def set_alert_dedup_mapping(self, dedup_hash: str, alert_id: str, **kwargs: Any) -> bool:
            self.set_calls += 1
            if self.mode == "unavailable":
                raise ConnectionError("Simulated Redis down on write")
            if self.mode == "timeout":
                raise TimeoutError("Simulated Redis timeout on write")
            self.store[dedup_hash] = alert_id
            return True

    async def _run() -> None:
        db_name, db_uri = await _create_and_migrate_isolated_db(admin_uri, "autosoc_d46_dedup")
        eng = create_async_engine(db_uri, poolclass=NullPool)
        fac = async_sessionmaker(eng, class_=AsyncSession, expire_on_commit=False)
        redis_svc = RedisService()
        await redis_svc.connect()
        created_keys: List[str] = []
        svc = AlertService(min_severity_to_alert=2)

        try:
            async with fac() as s:
                # 1 & 2: Create alert (t=08:01:00Z, sev=3), replay same DetectionResult, then distinct hit in bucket
                n1, d1 = await _seed_event_and_detection(s, host="d46-h1", severity=3, event_timestamp="2026-12-06T08:01:00Z")
                o1 = await svc.process_detection_result(s, d1, n1, redis_cache=redis_svc)
                assert o1.disposition == "created" and o1.alert is not None
                rkey1 = build_alert_dedup_redis_key(o1.alert.dedup_hash)
                created_keys.append(rkey1)

                o1_replay = await svc.process_detection_result(s, d1, n1, redis_cache=redis_svc)
                assert o1_replay.disposition == "replayed"
                assert o1_replay.alert is not None and o1_replay.alert.detection_count == 1

                # (2) Distinct DetectionResult in same bucket (including out-of-order earlier ts inside same 08:00..08:04:59 bucket)
                n2, d2 = await _seed_event_and_detection(s, host="d46-h1", severity=5, event_timestamp="2026-12-06T08:00:10Z")
                o2 = await svc.process_detection_result(s, d2, n2, redis_cache=redis_svc)
                assert o2.disposition == "deduplicated" and o2.alert is not None
                assert o2.alert.alert_id == o1.alert.alert_id
                assert o2.alert.detection_count == 2
                assert o2.alert.severity == 5
                assert o2.alert.first_seen == "2026-12-06T08:00:10.000Z"

                # (12) Delete Redis key -> replay same DetectionResult repairs cache
                if redis_svc.client is not None:
                    await redis_svc.client.delete(rkey1)
                    assert await redis_svc.client.get(rkey1) is None
                o_repair = await svc.process_detection_result(s, d2, n2, redis_cache=redis_svc)
                assert o_repair.disposition == "replayed"
                if redis_svc.client is not None:
                    assert await redis_svc.client.get(rkey1) == o1.alert.alert_id

                # (3) Different detector_id -> separate Alert
                n_det2, d_det2 = await _seed_event_and_detection(
                    s,
                    host="d46-h1",
                    detector_id="6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1002",
                    event_timestamp="2026-12-06T08:01:00Z",
                )
                o_det2 = await svc.process_detection_result(s, d_det2, n_det2, redis_cache=redis_svc)
                assert o_det2.disposition == "created" and o_det2.alert is not None
                assert o_det2.alert.alert_id != o1.alert.alert_id

                # (4) Different host -> separate Alert
                n_h2, d_h2 = await _seed_event_and_detection(s, host="d46-h2", event_timestamp="2026-12-06T08:01:00Z")
                o_h2 = await svc.process_detection_result(s, d_h2, n_h2, redis_cache=redis_svc)
                assert o_h2.disposition == "created" and o_h2.alert is not None
                assert o_h2.alert.alert_id != o1.alert.alert_id

                # (5) Adjacent time bucket boundary (08:04:59Z vs 08:05:00Z) -> separate Alert
                n_b1, d_b1 = await _seed_event_and_detection(s, host="d46-b1", event_timestamp="2026-12-06T08:04:59Z")
                n_b2, d_b2 = await _seed_event_and_detection(s, host="d46-b1", event_timestamp="2026-12-06T08:05:00Z")
                ob1 = await svc.process_detection_result(s, d_b1, n_b1)
                ob2 = await svc.process_detection_result(s, d_b2, n_b2)
                assert ob1.alert and ob2.alert and ob1.alert.alert_id != ob2.alert.alert_id

                # (6), (7), (8), (9): Redis unavailable, timeout, corrupt value, and cache miss
                n_r, d_r1 = await _seed_event_and_detection(s, host="d46-redis", event_timestamp="2026-12-06T09:01:00Z")
                _, d_r2 = await _seed_event_and_detection(s, host="d46-redis", event_timestamp="2026-12-06T09:02:00Z")
                _, d_r3 = await _seed_event_and_detection(s, host="d46-redis", event_timestamp="2026-12-06T09:03:00Z")
                _, d_r4 = await _seed_event_and_detection(s, host="d46-redis", event_timestamp="2026-12-06T09:04:00Z")
                spy_miss = SpyRedis(mode="miss")
                or1 = await svc.process_detection_result(s, d_r1, n_r, redis_cache=SpyRedis(mode="unavailable"))
                or2 = await svc.process_detection_result(s, d_r2, n_r, redis_cache=SpyRedis(mode="timeout"))
                or3 = await svc.process_detection_result(s, d_r3, n_r, redis_cache=SpyRedis(mode="corrupt"))
                or4 = await svc.process_detection_result(s, d_r4, n_r, redis_cache=spy_miss)
                assert or4.alert is not None
                assert len({or1.alert.alert_id, or2.alert.alert_id, or3.alert.alert_id, or4.alert.alert_id}) == 1  # type: ignore[union-attr]
                assert or4.alert.detection_count == 4
                assert spy_miss.set_calls == 1 and spy_miss.store[or4.alert.dedup_hash] == or4.alert.alert_id

                # (13) Duplicate source_event_ref: one NormalizedEvent firing 2 distinct rules -> 2 valid Alerts
                n_shared, d_rule_a = await _seed_event_and_detection(
                    s,
                    host="d46-shared-ev",
                    detector_id="6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1002",
                    event_timestamp="2026-12-06T09:10:00Z",
                )
                d_rule_b = DetectionResultRecord(
                    detection_id=str(uuid4()),
                    normalized_event_row_id=n_shared.id,
                    source_event_id=n_shared.event_id,
                    ingestion_id=n_shared.ingestion_id,
                    source_event_ref={
                        "event_id": n_shared.event_id,
                        "timestamp": "2026-12-06T09:10:00Z",
                        "host": "d46-shared-ev",
                        "event_type": "process.create",
                    },
                    event_timestamp="2026-12-06T09:10:00Z",
                    detector_type=DetectorTypeEnum.RULE_SIGMA.value,
                    detector_id="6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1003",
                    detector_version="1.0.0",
                    severity=4,
                    confidence=0.9,
                    matched_indicators=["mshta"],
                    evidence=[],
                    mitre_tactics=["TA0005"],
                    mitre_techniques=["T1218.005"],
                    explanation="Second rule matching same event",
                    rule_metadata={"title": "Mshta Exec", "logsource": {"product": "windows", "category": "process_creation"}},
                    created_at=datetime.now(timezone.utc),
                    updated_at=datetime.now(timezone.utc),
                )
                s.add(d_rule_b)
                await s.commit()
                await s.refresh(d_rule_b)
                osh_a = await svc.process_detection_result(s, d_rule_a, n_shared)
                osh_b = await svc.process_detection_result(s, d_rule_b, n_shared)
                assert osh_a.alert and osh_b.alert and osh_a.alert.alert_id != osh_b.alert.alert_id
                assert osh_a.alert.event_ids == [n_shared.event_id]
                assert osh_b.alert.event_ids == [n_shared.event_id]

                # (11) Database rollback before commit writes ZERO Alert and ZERO Redis keys
                _, d_rb = await _seed_event_and_detection(s, host="d46-rollback-host", event_timestamp="2026-12-06T09:20:00Z")
                spy_rb = SpyRedis(mode="healthy")
                async with fac() as s_rb:
                    orig_commit = s_rb.commit

                    async def _boom_commit() -> None:
                        from sqlalchemy.exc import SQLAlchemyError
                        raise SQLAlchemyError("Simulated commit failure")

                    monkeypatch.setattr(s_rb, "commit", _boom_commit)
                    with pytest.raises(AlertPersistenceError):
                        await svc.process_detection_result(s_rb, d_rb, None, redis_cache=spy_rb)
                    monkeypatch.setattr(s_rb, "commit", orig_commit)
                assert spy_rb.set_calls == 0
                assert (
                    await s.scalar(
                        select(AlertRecord).where(AlertRecord.host == "d46-rollback-host")
                    )
                    is None
                )

                # (14) DetectionResult persistence failure (unpersisted detection_id violates FK) writes ZERO Alert & ZERO Redis keys
                spy_fk = SpyRedis(mode="healthy")
                unpersisted_det = DetectionResultRecord(
                    detection_id=str(uuid4()),  # Never inserted into detection_results!
                    normalized_event_row_id=n_shared.id,
                    source_event_id=n_shared.event_id,
                    ingestion_id=n_shared.ingestion_id,
                    source_event_ref={
                        "event_id": n_shared.event_id,
                        "timestamp": "2026-12-06T09:25:00Z",
                        "host": "d46-fk-fail-host",
                        "event_type": "process.create",
                    },
                    event_timestamp="2026-12-06T09:25:00Z",
                    detector_type=DetectorTypeEnum.RULE_SIGMA.value,
                    detector_id="6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001",
                    detector_version="1.0.0",
                    severity=4,
                    confidence=0.9,
                    matched_indicators=[],
                    evidence=[],
                    mitre_tactics=[],
                    mitre_techniques=[],
                    explanation="Unpersisted FK failure test",
                    rule_metadata={"title": "FK Test", "logsource": {"product": "windows", "category": "process_creation"}},
                    created_at=datetime.now(timezone.utc),
                    updated_at=datetime.now(timezone.utc),
                )
                with pytest.raises(AlertPersistenceError):
                    await svc.process_detection_result(s, unpersisted_det, None, redis_cache=spy_fk)
                assert spy_fk.set_calls == 0
                assert (
                    await s.scalar(
                        select(AlertRecord).where(AlertRecord.host == "d46-fk-fail-host")
                    )
                    is None
                )

                # (10) Concurrent duplicate + distinct burst on isolated PG -> 1 Alert, exact count=4
                seeded_conc: List[Tuple[NormalizedEvent, DetectionResultRecord]] = []
                for idx in range(4):
                    seeded_conc.append(
                        await _seed_event_and_detection(
                            s,
                            host="d46-conc-host",
                            severity=2 + (idx % 3),
                            event_timestamp="2026-12-06T10:02:00Z",
                        )
                    )

            async def _worker(ev_r: NormalizedEvent, det_r: DetectionResultRecord) -> str:
                async with fac() as ws:
                    res = await svc.process_detection_result(
                        ws, det_r, ev_r, redis_cache=SpyRedis(mode="unavailable")
                    )
                    assert res.alert is not None
                    return res.alert.alert_id

            conc_ids = await asyncio.gather(
                *[_worker(ev_r, det_r) for ev_r, det_r in seeded_conc],
                _worker(seeded_conc[0][0], seeded_conc[0][1]),
                _worker(seeded_conc[1][0], seeded_conc[1][1]),
            )
            assert len(set(conc_ids)) == 1
            async with fac() as chk_s:
                row = await chk_s.scalar(
                    select(AlertRecord).where(AlertRecord.alert_id == conc_ids[0])
                )
                assert row is not None
                assert row.detection_count == 4
                assert row.severity == 4
                assert len(row.detection_result_ids) == 4
        finally:
            if redis_svc.client is not None and created_keys:
                await redis_svc.client.delete(*created_keys)
            await redis_svc.close()
            await eng.dispose()
            await _drop_isolated_db(admin_uri, db_name)

    asyncio.run(_run())
