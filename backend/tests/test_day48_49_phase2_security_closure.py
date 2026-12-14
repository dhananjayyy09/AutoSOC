"""
AutoSOC Day 48 & Day 49 — Phase 2 Security Closure & Final Verification Suite (Pranjal)

Validates the complete Phase 2 Security Data Layer end-to-end on isolated ephemeral
PostgreSQL databases and live Redis:
  1. Full pipeline sequence & conservation under live Alert/Incident orchestration:
     `Ingestion -> Normalization -> Detection -> DetectionResult Persistence ->
      Alert Eligibility -> AlertService -> IncidentService -> ?since= Polling`
     including 32-event benign multi-source corpus (0 false alerts), malformed XML,
     multi-source malicious synthetic events, out-of-order timestamps, dedup hash formula
     `sha256(detector_id + host + floor(ts / 300))`, downstream Incident failure isolation,
     secret redaction, zero Phase 3 spillover, and zero deferred behavioral features.
  2. PostgreSQL authority & Redis cache consistency:
     stale valid-UUID cache override/repair, failed post-commit Redis write durability,
     timestamp fallback (`event_timestamp=None -> source_event_ref.timestamp -> created_at`),
     and concurrent Alert/Incident association convergence across independent PG sessions.
  3. Sigma 40-rule YAML catalog, 4 deterministic DET-* rules, semantic non-UUID
     `rule_family` derivation, invalid YAML fault isolation, 64-rule ceiling (`65` rejected),
     `SIGMA_DETECTION_ENABLED=False` default, and all 6 retained telemetry limitations.
  4. Cross-developer security compatibility & fail-closed RBAC/Audit closure (`401`/`403`/`409`/`404`/`429`).
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import hashlib
import json
import logging
import math
from pathlib import Path
import re
import sys
from typing import Any, Dict, List, Optional, Tuple
from uuid import uuid4

from fastapi.testclient import TestClient
import httpx
import pytest
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from main import create_app  # noqa: E402
from app.alerts.dedup_contract import (  # noqa: E402
    build_alert_dedup_redis_key,
    compute_alert_dedup_hash,
    derive_rule_family,
)
from app.alerts.models import AlertDetectionLinkRecord, AlertRecord  # noqa: E402
from app.alerts.orchestrator import AlertIncidentOrchestrationService  # noqa: E402
from app.alerts.schemas import AlertStatusEnum, AlertStatusUpdateRequest  # noqa: E402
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
from app.detection.result_service import DetectionResultPipelineService  # noqa: E402
from app.detection.rules import build_default_rule_registry  # noqa: E402
from app.detection.schemas import DetectorTypeEnum  # noqa: E402
from app.detection.sigma_config import DEFAULT_SIGMA_MAX_RULES  # noqa: E402
from app.detection.sigma_engine import (  # noqa: E402
    SigmaDetectionEngine,
    build_sigma_rule_metadata,
)
from app.detection.sigma_factory import (  # noqa: E402
    create_sigma_engine_bundle,
    resolve_runtime_detection_hook,
)
from app.detection.sigma_pipeline import (  # noqa: E402
    AUTOSOC_SIGMA_FIELD_MAP,
    SigmaUnsupportedRuleError,
    load_sigma_rules_from_directory,
    parse_sigma_rule_yaml,
)
from app.events.models import NormalizedEvent, RawEventEnvelope  # noqa: E402
from app.events.normalizer import DeterministicEventNormalizer  # noqa: E402
from app.events.schemas import DnsFeatures, NormalizationStatusEnum, SourceTypeEnum  # noqa: E402
from app.events.validation import compute_raw_hash  # noqa: E402
from app.incidents.models import IncidentAlertRecord, IncidentRecord  # noqa: E402
from app.incidents.schemas import IncidentStatusEnum, IncidentStatusUpdateRequest  # noqa: E402
from app.incidents.service import IncidentService  # noqa: E402
from app.services.redis_client import RedisAlertDedupOutcome, RedisService  # noqa: E402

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
        pytest.skip(f"PostgreSQL unavailable for Day 48-49 isolated tests: {type(exc).__name__}")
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


async def _seed_raw_norm_and_detection(
    session: AsyncSession,
    *,
    host: str,
    event_timestamp: Optional[str] = "2026-12-06T10:02:00Z",
    ref_timestamp: Optional[str] = "2026-12-06T10:02:00Z",
    detector_id: str = "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001",
    severity: int = 4,
    tenant_id: Optional[str] = None,
) -> Tuple[NormalizedEvent, DetectionResultRecord]:
    ing_id = str(uuid4())
    ev_id = str(uuid4())
    det_id = str(uuid4())
    now_dt = datetime(2026, 12, 6, 10, 4, 0, tzinfo=timezone.utc)
    raw_body = json.dumps({"event_id": ev_id, "host": host})
    raw_row = RawEventEnvelope(
        ingestion_id=ing_id,
        source_type=SourceTypeEnum.SYSMON.value,
        sensor_id="d48-seed-sensor",
        ingest_time=ref_timestamp or "2026-12-06T10:02:00Z",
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
        event_timestamp=event_timestamp or ref_timestamp or "2026-12-06T10:04:00Z",
        source_type=SourceTypeEnum.SYSMON.value,
        sensor_id="d48-seed-sensor",
        event_category="process",
        event_type="process.create",
        host=host,
        user_name="CORP\\d48user",
        source_ip="10.48.1.10",
        destination_ip="10.48.9.9",
        destination_port=443,
        severity=severity,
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
        tenant_id=tenant_id,
        source_event_ref={
            "event_id": ev_id,
            "timestamp": ref_timestamp,
            "host": host,
            "event_type": "process.create",
            **({"tenant_id": tenant_id} if tenant_id else {}),
        },
        event_timestamp=event_timestamp,
        detector_type=DetectorTypeEnum.RULE_SIGMA.value,
        detector_id=detector_id,
        detector_version="1.0.0",
        severity=severity,
        confidence=0.95,
        matched_indicators=["powershell.exe"],
        evidence=[{"field": "command_line", "value": "powershell.exe -EncodedCommand ZQBjAGgAbwA="}],
        mitre_tactics=["TA0002"],
        mitre_techniques=["T1059.001"],
        explanation="Day 48 seeded detection",
        rule_metadata={
            "title": "Suspicious Encoded PowerShell Command Execution",
            "logsource": {"product": "windows", "category": "process_creation"},
        },
        created_at=now_dt,
        updated_at=now_dt,
    )
    session.add(det_row)
    await session.commit()
    await session.refresh(norm_row)
    await session.refresh(det_row)
    return norm_row, det_row


def _sysmon_powershell_xml(
    *,
    event_record_id: int,
    system_time: str,
    computer: str,
    command_line: str,
) -> str:
    return (
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
        "<System><Provider Name='Microsoft-Windows-Sysmon'/><EventID>1</EventID>"
        f"<EventRecordID>{event_record_id}</EventRecordID>"
        f"<TimeCreated SystemTime='{system_time}'/>"
        f"<Computer>{computer}</Computer></System>"
        "<EventData><Data Name='Image'>C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe</Data>"
        f"<Data Name='CommandLine'>{command_line}</Data>"
        "<Data Name='ParentImage'>C:\\Windows\\System32\\cmd.exe</Data>"
        "<Data Name='User'>CORP\\d48analyst</Data></EventData></Event>"
    )


# ---------------------------------------------------------------------------
# 1. Day 48 — Live Full Pipeline Ordering, Conservation, Out-of-Order & Isolation
# ---------------------------------------------------------------------------


def test_day48_full_pipeline_sequence_conservation_out_of_order_and_failure_isolation_isolated_pg(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    Validate live full chain:
      Ingestion -> Normalization -> Detection -> DetectionResult Persistence ->
      Alert Eligibility -> AlertService -> IncidentService -> ?since= Polling
    with 32 benign fixtures (0 alerts), malformed XML, malicious synthetic events,
    out-of-order dedup, bucket rollover within 900s, downstream failure isolation,
    redaction, zero Phase 3 fields, and safe defaults preserved.
    """
    # 1. Verify safe unapproved runtime defaults remain untouched
    default_cfg = Settings(_env_file=None)
    assert default_cfg.SIGMA_DETECTION_ENABLED is False
    assert default_cfg.WEEK7_ALERT_ORCHESTRATION_ENABLED is False
    assert default_cfg.AUTH_ENFORCE_EVENT_ROUTES is False
    assert default_cfg.ALERT_MIN_SEVERITY == 2
    assert default_cfg.ALERT_DEDUP_WINDOW_SECONDS == 300
    assert default_cfg.INCIDENT_GROUPING_WINDOW_SECONDS == 900
    assert default_cfg.INCIDENT_GROUPING_ANCHOR_POLICY == "fixed_first_seen"
    assert resolve_runtime_detection_hook(default_cfg) is None

    admin_uri = asyncio.run(_ensure_pg_or_skip())

    async def _run() -> None:
        db_name, db_uri = await _create_isolated_db(admin_uri, "autosoc_d48_e2e")
        eng = create_async_engine(db_uri, poolclass=NullPool)
        fac = async_sessionmaker(eng, class_=AsyncSession, expire_on_commit=False)

        async def _override_db():
            async with fac() as s:
                yield s

        class AnalystTestVerifier:
            async def verify_access_token(self, token: str) -> AuthenticatedPrincipal:
                return AuthenticatedPrincipal(
                    user_id="d48-sec-qa",
                    username="pranjal_qa",
                    role=AuthRoleEnum.ADMIN,
                )

        redis_svc = RedisService()
        await redis_svc.connect()
        created_redis_keys: List[str] = []

        bundle = create_sigma_engine_bundle(
            Settings(
                _env_file=None,
                SIGMA_DETECTION_ENABLED=True,
                WEEK7_ALERT_ORCHESTRATION_ENABLED=True,
                DEDUP_REDIS_ENABLED=True,
            )
        )
        assert bundle.enabled is True
        assert bundle.alert_orchestration_enabled is True
        assert bundle.pipeline_service is not None
        assert bundle.pipeline_service._alert_orchestrator is not None
        bundle.pipeline_service._alert_orchestrator._redis_cache = redis_svc

        # Trace stage execution order explicitly around live orchestrator
        stage_sequence: List[str] = []
        orig_process_norm = bundle.pipeline_service.process_normalized_event
        orig_orch = bundle.pipeline_service._alert_orchestrator.orchestrate_detection_results

        async def _traced_orch(
            session: Any,
            detection_results: Any,
            normalized_event: Any = None,
        ) -> Dict[str, Any]:
            for det in detection_results:
                persisted_row = await session.scalar(
                    select(DetectionResultRecord).where(
                        DetectionResultRecord.detection_id == det.detection_id
                    )
                )
                assert persisted_row is not None, "DetectionResult MUST persist before Alert orchestration"
            stage_sequence.append(f"orchestrate:{len(detection_results)}")
            return await orig_orch(session, detection_results, normalized_event)

        async def _traced_process(session: Any, norm_event: Any) -> Dict[str, Any]:
            stage_sequence.append(f"detect:{norm_event.event_id}")
            return await orig_process_norm(session, norm_event)

        bundle.pipeline_service._alert_orchestrator.orchestrate_detection_results = _traced_orch  # type: ignore[method-assign]
        bundle.pipeline_service.process_normalized_event = _traced_process  # type: ignore[method-assign]

        app = create_app()
        app.dependency_overrides[get_db] = _override_db
        app.dependency_overrides[get_detection_hook] = lambda: bundle.pipeline_service
        app.dependency_overrides[get_token_verifier] = lambda: AnalystTestVerifier()
        hdrs = {"Authorization": "Bearer d48-qa-token"}

        # Exact 32 benign fixtures (8 Sysmon, 8 Zeek DNS, 8 Suricata HTTP, 8 Auth)
        benign_fixtures: List[Tuple[str, str]] = []
        for i in range(8):
            benign_fixtures.append(
                (
                    "sysmon",
                    f"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
                    f"<System><Provider Name='Microsoft-Windows-Sysmon'/><EventID>1</EventID>"
                    f"<EventRecordID>{200+i}</EventRecordID>"
                    f"<TimeCreated SystemTime='2026-12-06T10:00:{i:02d}.000Z'/>"
                    f"<Computer>D48-BEN-SYS-{i}</Computer></System>"
                    f"<EventData><Data Name='Image'>C:\\Windows\\explorer.exe</Data>"
                    f"<Data Name='CommandLine'>explorer.exe /factory,{{75dff2b7-6936-4c06-a8bb-676a7b00b24b}}</Data>"
                    f"<Data Name='ParentImage'>C:\\Windows\\System32\\userinit.exe</Data>"
                    f"<Data Name='User'>CORP\\benuser{i}</Data></EventData></Event>",
                )
            )
            benign_fixtures.append(
                (
                    "zeek",
                    json.dumps(
                        {
                            "ts": 1796551200.0 + i,
                            "uid": f"ZD48BEN_{i}",
                            "id.orig_h": f"10.48.2.{i+1}",
                            "id.resp_h": "10.48.0.2",
                            "id.resp_p": 53,
                            "proto": "udp",
                            "query": f"updates-{i}.microsoft.com",
                            "qtype_name": "A",
                            "rcode_name": "NOERROR",
                            "log_type": "dns",
                            "host": f"zeek-d48-{i}",
                        }
                    ),
                )
            )
            benign_fixtures.append(
                (
                    "suricata",
                    json.dumps(
                        {
                            "timestamp": f"2026-12-06T10:00:{10+i:02d}.000Z",
                            "event_type": "http",
                            "host": f"suri-d48-{i}",
                            "src_ip": f"10.48.2.{i+1}",
                            "dest_ip": "10.48.0.50",
                            "dest_port": 443,
                            "proto": "TCP",
                            "http": {
                                "hostname": f"portal-{i}.corp.local",
                                "url": "/api/status",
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
                    f"2026-12-06T10:00:{20+i:02d}Z auth-d48-{i} sshd[48{i}]: Accepted publickey for ops{i} from 10.48.2.{i+1} port 502{i} ssh2",
                )
            )
        assert len(benign_fixtures) == 32

        try:
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://testserver",
            ) as client:
                with caplog.at_level(logging.INFO):
                    for idx, (src_type, raw_payload) in enumerate(benign_fixtures):
                        res = await client.post(
                            "/api/v1/events/ingest",
                            json={
                                "ingestion_id": str(uuid4()),
                                "source_type": src_type,
                                "sensor_id": f"d48-ben-{idx:02d}",
                                "ingest_time": f"2026-12-06T10:00:{idx:02d}Z",
                                "raw_hash": compute_raw_hash(raw_payload),
                                "raw_payload": raw_payload,
                            },
                        )
                        assert res.status_code == 201, res.text

                    stats_benign = (await client.get("/api/v1/stats/pipeline", headers=hdrs)).json()
                    assert stats_benign["raw_events_total"] == 32
                    assert stats_benign["normalized_events_total"] == 32
                    assert stats_benign["failed_normalizations_total"] == 0
                    assert stats_benign["detection_results_total"] == 0
                    assert stats_benign["alerts_total"] == 0
                    assert stats_benign["incidents_total"] == 0

                    # Malformed XML fails normalization gracefully without aborting ingest
                    malformed_xml = "<Event><BrokenTag>oops</Event>"
                    r_bad = await client.post(
                        "/api/v1/events/ingest",
                        json={
                            "ingestion_id": str(uuid4()),
                            "source_type": "sysmon",
                            "sensor_id": "d48-bad-xml",
                            "ingest_time": "2026-12-06T10:00:50Z",
                            "raw_hash": compute_raw_hash(malformed_xml),
                            "raw_payload": malformed_xml,
                        },
                    )
                    assert r_bad.status_code == 201
                    assert r_bad.json()["normalization_status"] == "failed"

                    # Malicious inert Sysmon events with secrets & out-of-order timestamps inside [10:00..10:04:59]
                    mal_late_in_bucket = _sysmon_powershell_xml(
                        event_record_id=801,
                        system_time="2026-12-06T10:03:00.000Z",
                        computer="WKST-D48-01.corp.local",
                        command_line="powershell.exe -EncodedCommand ZQBjAGgAbwA= --password=Day48LeakPass1",
                    )
                    mal_earlier_out_of_order = _sysmon_powershell_xml(
                        event_record_id=802,
                        system_time="2026-12-06T10:01:00.000Z",
                        computer="WKST-D48-01.corp.local",
                        command_line="powershell.exe -EncodedCommand ZQBjAGgAbwA= Bearer Day48LeakBearer2",
                    )
                    # Third event at 10:06:00Z -> next 300s dedup bucket, still within 900s of 10:01:00Z -> joins Incident!
                    mal_next_bucket = _sysmon_powershell_xml(
                        event_record_id=803,
                        system_time="2026-12-06T10:06:00.000Z",
                        computer="WKST-D48-01.corp.local",
                        command_line="powershell.exe -EncodedCommand ZQBjAGgAbwA=",
                    )
                    for tag, ts_ing, payload in (
                        ("m1", "2026-12-06T10:03:05Z", mal_late_in_bucket),
                        ("m2", "2026-12-06T10:03:10Z", mal_earlier_out_of_order),
                        ("m3", "2026-12-06T10:06:05Z", mal_next_bucket),
                    ):
                        rm = await client.post(
                            "/api/v1/events/ingest",
                            json={
                                "ingestion_id": str(uuid4()),
                                "source_type": "sysmon",
                                "sensor_id": f"d48-{tag}",
                                "ingest_time": ts_ing,
                                "raw_hash": compute_raw_hash(payload),
                                "raw_payload": payload,
                            },
                        )
                        assert rm.status_code == 201, rm.text

                async with fac() as s:
                    ps_alerts = list(
                        (
                            await s.scalars(
                                select(AlertRecord)
                                .where(
                                    AlertRecord.rule_id == "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001",
                                    AlertRecord.host == "wkst-d48-01.corp.local",
                                )
                                .order_by(AlertRecord.first_seen.asc())
                            )
                        ).all()
                    )
                    assert len(ps_alerts) == 2
                    first_bucket_alert, second_bucket_alert = ps_alerts
                    assert first_bucket_alert.detection_count == 2
                    assert second_bucket_alert.detection_count == 1
                    assert first_bucket_alert.first_seen == datetime(2026, 12, 6, 10, 1, 0, tzinfo=timezone.utc)
                    assert first_bucket_alert.last_seen == datetime(2026, 12, 6, 10, 3, 0, tzinfo=timezone.utc)

                    # Verify exact unchanged SHA-256 delimiter-free dedup formula
                    ep1 = int(datetime(2026, 12, 6, 10, 1, 0, tzinfo=timezone.utc).timestamp())
                    expected_hash = hashlib.sha256(
                        f"6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001wkst-d48-01.corp.local{math.floor(ep1 / 300)}".encode(
                            "utf-8"
                        )
                    ).hexdigest()
                    assert first_bucket_alert.dedup_hash == expected_hash

                    # Verify live Redis contains dedup mappings post-commit
                    rkey_a = build_alert_dedup_redis_key(first_bucket_alert.dedup_hash)
                    rkey_b = build_alert_dedup_redis_key(second_bucket_alert.dedup_hash)
                    created_redis_keys.extend([rkey_a, rkey_b])
                    for a_row in (
                        await s.scalars(select(AlertRecord).where(AlertRecord.host == "wkst-d48-01.corp.local"))
                    ).all():
                        created_redis_keys.append(build_alert_dedup_redis_key(a_row.dedup_hash))
                    if redis_svc.client is not None:
                        assert await redis_svc.client.get(rkey_a) == first_bucket_alert.alert_id
                        assert await redis_svc.client.get(rkey_b) == second_bucket_alert.alert_id

                    # Verify both bucket Alerts grouped into SAME Incident within 900s fixed_first_seen window
                    assert first_bucket_alert.incident_id is not None
                    assert first_bucket_alert.incident_id == second_bucket_alert.incident_id
                    inc = await s.scalar(
                        select(IncidentRecord).where(
                            IncidentRecord.incident_id == first_bucket_alert.incident_id
                        )
                    )
                    assert inc is not None
                    assert inc.alert_count == 2
                    assert inc.first_seen == datetime(2026, 12, 6, 10, 1, 0, tzinfo=timezone.utc)
                    assert inc.last_seen == datetime(2026, 12, 6, 10, 6, 0, tzinfo=timezone.utc)
                    assert inc.llm_triage_summary is None
                    assert inc.llm_recommended_actions == []

                    det_total = await s.scalar(select(func.count(DetectionResultRecord.id)))
                    assert int(det_total or 0) >= 3
                    first_alert_id = first_bucket_alert.alert_id
                    grouped_inc_id = inc.incident_id

                assert any(st.startswith("detect:") for st in stage_sequence)
                assert any(st.startswith("orchestrate:") for st in stage_sequence)

                # Verify API output (?since= realtime polling + /incidents) redaction & zero Phase 3 / behavioral fields
                since_resp = await client.get("/api/v1/alerts?since=2026-12-06T00:00:00Z", headers=hdrs)
                assert since_resp.status_code == 200
                since_text = since_resp.text
                inc_resp = await client.get("/api/v1/incidents", headers=hdrs)
                assert inc_resp.status_code == 200
                inc_text = inc_resp.text
                for body_text in (since_text, inc_text, caplog.text):
                    assert "Day48LeakPass1" not in body_text
                    assert "Day48LeakBearer2" not in body_text
                    assert "raw_payload" not in body_text
                    assert "time_since_last_event_from_host" not in body_text
                assert any(item["alert_id"] == first_alert_id for item in since_resp.json()["items"])
                assert any(item["incident_id"] == grouped_inc_id for item in inc_resp.json()["items"])

                # Downstream IncidentService failure NEVER rolls back committed DetectionResult or Alert
                class _BrokenIncidentSvc(IncidentService):
                    async def group_alert(self, *_args: Any, **_kwargs: Any) -> Any:
                        raise RuntimeError("Simulated Incident PG failure")

                broken_inc_pipe = DetectionResultPipelineService(
                    feature_extractor=bundle.feature_extractor,
                    detector=bundle.engine,
                    alert_orchestrator=AlertIncidentOrchestrationService(
                        alert_service=AlertService(min_severity_to_alert=2),
                        incident_service=_BrokenIncidentSvc(),
                        redis_cache=redis_svc,
                    ),
                )
                app.dependency_overrides[get_detection_hook] = lambda: broken_inc_pipe
                mal_iso = _sysmon_powershell_xml(
                    event_record_id=804,
                    system_time="2026-12-06T10:12:00.000Z",
                    computer="wkst-d48-incfail.corp.local",
                    command_line="powershell.exe -EncodedCommand ZQBjAGgAbwA=",
                )
                r_iso = await client.post(
                    "/api/v1/events/ingest",
                    json={
                        "ingestion_id": str(uuid4()),
                        "source_type": "sysmon",
                        "sensor_id": "d48-incfail",
                        "ingest_time": "2026-12-06T10:12:05Z",
                        "raw_hash": compute_raw_hash(mal_iso),
                        "raw_payload": mal_iso,
                    },
                )
                assert r_iso.status_code == 201

                async with fac() as s:
                    ev = await s.scalar(
                        select(NormalizedEvent).where(NormalizedEvent.host == "wkst-d48-incfail.corp.local")
                    )
                    assert ev is not None
                    det_rows = list(
                        (
                            await s.scalars(
                                select(DetectionResultRecord).where(
                                    DetectionResultRecord.source_event_id == ev.event_id
                                )
                            )
                        ).all()
                    )
                    al_rows = list(
                        (
                            await s.scalars(
                                select(AlertRecord).where(
                                    AlertRecord.host == "wkst-d48-incfail.corp.local"
                                )
                            )
                        ).all()
                    )
                    assert len(det_rows) >= 1
                    assert len(al_rows) == len(det_rows)
                    for a_row in al_rows:
                        assert a_row.incident_id is None
                        created_redis_keys.append(build_alert_dedup_redis_key(a_row.dedup_hash))
                    assert (
                        await s.scalar(
                            select(func.count(IncidentRecord.id)).where(
                                IncidentRecord.primary_host == "wkst-d48-incfail.corp.local"
                            )
                        )
                        == 0
                    )
        finally:
            if redis_svc.client is not None and created_redis_keys:
                await redis_svc.client.delete(*set(created_redis_keys))
            await redis_svc.close()
            await eng.dispose()
            await _drop_isolated_db(admin_uri, db_name)

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 2. Day 48 — Redis Stale Valid-UUID Repair, Failed Write, TS Fallback & Concurrency
# ---------------------------------------------------------------------------


def test_day48_redis_stale_valid_uuid_write_fail_and_concurrent_pg_authority_isolated_pg() -> None:
    """
    Verify on isolated PostgreSQL + live Redis:
      - Redis holding a syntactically valid stale/nonexistent UUID v4 is overridden by PG
        and repaired post-commit to the true authoritative PG alert_id.
      - Failed post-commit Redis SET leaves PostgreSQL durable (`detection_count` preserved).
      - Timestamp fallback chain (`event_timestamp=None -> source_event_ref.timestamp -> created_at`)
        executes cleanly without crashing or dropping dedup buckets.
      - Concurrent duplicate Alerts & Incidents converge cleanly via PG unique constraints +
        advisory lock even when Redis fails on both reads and writes.
    """
    admin_uri = asyncio.run(_ensure_pg_or_skip())

    class WriteFailRedis:
        def __init__(self) -> None:
            self.write_attempts = 0

        async def get_alert_dedup_mapping(self, dedup_hash: str) -> RedisAlertDedupOutcome:
            return RedisAlertDedupOutcome(checked=True, hit=False)

        async def set_alert_dedup_mapping(self, dedup_hash: str, alert_id: str, **kwargs: Any) -> Any:
            self.write_attempts += 1
            raise ConnectionError("Simulated Redis failure on post-commit write")

    async def _run() -> None:
        db_name, db_uri = await _create_isolated_db(admin_uri, "autosoc_d48_redis")
        eng = create_async_engine(db_uri, poolclass=NullPool)
        fac = async_sessionmaker(eng, class_=AsyncSession, expire_on_commit=False)
        redis_svc = RedisService()
        await redis_svc.connect()
        created_keys: List[str] = []
        alert_svc = AlertService(min_severity_to_alert=2)
        inc_svc = IncidentService()

        try:
            async with fac() as s:
                # A. Stale syntactically-valid UUID planted directly in live Redis -> overridden & repaired
                n1, d1 = await _seed_raw_norm_and_detection(
                    s,
                    host="d48-stale-host",
                    event_timestamp="2026-12-06T11:01:00Z",
                    ref_timestamp="2026-12-06T11:01:00Z",
                )
                expected_hash = compute_alert_dedup_hash(
                    detector_id=d1.detector_id,
                    host="d48-stale-host",
                    timestamp="2026-12-06T11:01:00Z",
                )
                rkey_stale = build_alert_dedup_redis_key(expected_hash)
                created_keys.append(rkey_stale)
                bogus_stale_uuid = str(uuid4())
                if redis_svc.client is not None:
                    await redis_svc.client.set(rkey_stale, bogus_stale_uuid, ex=120)

                out1 = await alert_svc.process_detection_result(s, d1, n1, redis_cache=redis_svc)
                assert out1.disposition == "created" and out1.alert is not None
                assert out1.alert.alert_id != bogus_stale_uuid
                if redis_svc.client is not None:
                    repaired = await redis_svc.client.get(rkey_stale)
                    assert repaired == out1.alert.alert_id

                # B. Failed Redis write on post-commit update never aborts PG durability
                n2, d2 = await _seed_raw_norm_and_detection(
                    s,
                    host="d48-stale-host",
                    event_timestamp="2026-12-06T11:02:00Z",
                    ref_timestamp="2026-12-06T11:02:00Z",
                )
                wf_redis = WriteFailRedis()
                out2 = await alert_svc.process_detection_result(s, d2, n2, redis_cache=wf_redis)
                assert out2.disposition == "deduplicated" and out2.alert is not None
                assert out2.alert.alert_id == out1.alert.alert_id
                assert out2.alert.detection_count == 2
                assert wf_redis.write_attempts == 1

                # B2. Linked active Incident monotonic severity sync vs terminal freeze protection
                n_esc1, d_esc1 = await _seed_raw_norm_and_detection(
                    s,
                    host="d48-esc-host",
                    event_timestamp="2026-12-06T11:06:00Z",
                    ref_timestamp="2026-12-06T11:06:00Z",
                    severity=2,
                )
                ao_esc1 = await alert_svc.process_detection_result(s, d_esc1, n_esc1, redis_cache=redis_svc)
                assert ao_esc1.record is not None
                created_keys.append(build_alert_dedup_redis_key(ao_esc1.record.dedup_hash))
                io_esc1 = await inc_svc.group_alert(s, ao_esc1.record)
                assert io_esc1.incident.severity == 2 and io_esc1.incident.alert_count == 1

                # Deduplicated hit escalates Alert severity=5 inside same 300s bucket -> Incident syncs severity=5
                n_esc2, d_esc2 = await _seed_raw_norm_and_detection(
                    s,
                    host="d48-esc-host",
                    event_timestamp="2026-12-06T11:05:30Z",
                    ref_timestamp="2026-12-06T11:05:30Z",
                    severity=5,
                )
                ao_esc2 = await alert_svc.process_detection_result(s, d_esc2, n_esc2, redis_cache=redis_svc)
                assert ao_esc2.disposition == "deduplicated" and ao_esc2.record is not None
                io_esc2 = await inc_svc.group_alert(s, ao_esc2.record)
                assert io_esc2.disposition == "replayed"
                assert io_esc2.incident.incident_id == io_esc1.incident.incident_id
                assert io_esc2.incident.severity == 5
                assert io_esc2.incident.alert_count == 1
                assert io_esc2.incident.first_seen == "2026-12-06T11:05:30.000Z"

                # Terminal CLOSED incident stays frozen even if linked Alert changes afterward
                for next_st in (
                    IncidentStatusEnum.INVESTIGATING,
                    IncidentStatusEnum.CONTAINED,
                    IncidentStatusEnum.CLOSED,
                ):
                    await inc_svc.update_status(
                        s,
                        io_esc1.incident.incident_id,
                        IncidentStatusUpdateRequest(status=next_st),
                        actor="pranjal_d48",
                    )
                n_frozen, d_frozen = await _seed_raw_norm_and_detection(
                    s,
                    host="d48-esc-host",
                    event_timestamp="2026-12-06T11:05:10Z",
                    ref_timestamp="2026-12-06T11:05:10Z",
                    severity=5,
                )
                ao_frozen = await alert_svc.process_detection_result(s, d_frozen, n_frozen, redis_cache=redis_svc)
                assert ao_frozen.record is not None
                io_frozen = await inc_svc.group_alert(s, ao_frozen.record)
                assert io_frozen.incident.status == IncidentStatusEnum.CLOSED
                assert io_frozen.incident.first_seen == "2026-12-06T11:05:30.000Z"

                # C. Missing `event_timestamp=None` falls back to `source_event_ref.timestamp`, then `created_at`
                n_fb1, d_fb1 = await _seed_raw_norm_and_detection(
                    s,
                    host="d48-ts-fallback",
                    event_timestamp=None,
                    ref_timestamp="2026-12-06T11:10:00Z",
                )
                out_fb1 = await alert_svc.process_detection_result(s, d_fb1, n_fb1, redis_cache=redis_svc)
                assert out_fb1.disposition == "created" and out_fb1.alert is not None
                assert out_fb1.alert.first_seen == "2026-12-06T11:10:00.000Z"
                created_keys.append(build_alert_dedup_redis_key(out_fb1.alert.dedup_hash))

                n_fb2, d_fb2 = await _seed_raw_norm_and_detection(
                    s,
                    host="d48-ts-created-only",
                    event_timestamp=None,
                    ref_timestamp=None,
                )
                out_fb2 = await alert_svc.process_detection_result(s, d_fb2, n_fb2, redis_cache=redis_svc)
                assert out_fb2.disposition == "created" and out_fb2.alert is not None
                assert out_fb2.alert.first_seen == "2026-12-06T10:04:00.000Z"
                created_keys.append(build_alert_dedup_redis_key(out_fb2.alert.dedup_hash))

                # D. Concurrent Alert + Incident association with failing Redis -> 1 Alert, 1 Incident, exact counts
                conc_rows: List[Tuple[NormalizedEvent, DetectionResultRecord]] = []
                for idx in range(5):
                    conc_rows.append(
                        await _seed_raw_norm_and_detection(
                            s,
                            host="d48-conc-inc",
                            detector_id=f"6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d100{idx + 1}",
                            event_timestamp=f"2026-12-06T11:2{idx}:00Z",
                            ref_timestamp=f"2026-12-06T11:2{idx}:00Z",
                            severity=2 + (idx % 4),
                        )
                    )

            async def _worker(ev_r: NormalizedEvent, det_r: DetectionResultRecord) -> Tuple[str, str]:
                async with fac() as ws:
                    ao = await alert_svc.process_detection_result(
                        ws, det_r, ev_r, redis_cache=WriteFailRedis()
                    )
                    assert ao.record is not None
                    io = await inc_svc.group_alert(ws, ao.record)
                    return ao.record.alert_id, io.incident.incident_id

            results = await asyncio.gather(
                *[_worker(ev_r, det_r) for ev_r, det_r in conc_rows],
                _worker(conc_rows[0][0], conc_rows[0][1]),
            )
            inc_ids = {inc_id for _, inc_id in results}
            assert len(inc_ids) == 1
            only_inc_id = next(iter(inc_ids))

            async with fac() as chk_s:
                inc = await chk_s.scalar(
                    select(IncidentRecord).where(IncidentRecord.incident_id == only_inc_id)
                )
                assert inc is not None
                assert inc.alert_count == 5
                assert inc.severity == 5
                assert len(inc.alert_ids) == 5
                link_count = await chk_s.scalar(
                    select(func.count(IncidentAlertRecord.id)).where(
                        IncidentAlertRecord.incident_id == only_inc_id
                    )
                )
                assert link_count == 5
        finally:
            if redis_svc.client is not None and created_keys:
                await redis_svc.client.delete(*set(created_keys))
            await redis_svc.close()
            await eng.dispose()
            await _drop_isolated_db(admin_uri, db_name)

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 3. Day 48–49 — Sigma 40 Rules, 4 Deterministic Rules, Invalid Rules, Ceiling & 6 Gaps
# ---------------------------------------------------------------------------


def test_day48_49_sigma_catalog_40_rules_invalid_yaml_deterministic_families_and_limits(
    tmp_path: Path,
) -> None:
    """
    Verify:
      - All 40 YAML Sigma rules load cleanly (issue_count == 0), experimental status, severity distribution
      - All 4 deterministic rules (`DET-AUTH-001`, `DET-AUTH-002`, `DET-DNS-001`, `DET-NET-001`) map cleanly
      - Invalid/malformed Sigma YAML isolated without aborting valid sibling rules
      - 64-rule default catalog ceiling enforced cleanly on synthetic 65th rule (`rule_limit_exceeded`)
      - All 6 retained Phase 2 telemetry limitations remain intact
    """
    assert Settings(_env_file=None).SIGMA_DETECTION_ENABLED is False
    assert DEFAULT_SIGMA_MAX_RULES == 64

    engine, report = SigmaDetectionEngine.from_directory()
    assert len(engine.rules) == 40
    assert report.issue_count == 0
    assert len(engine.invalid_rule_errors) == 0

    statuses = {r.metadata.status for r in engine.rules}
    assert statuses == {"experimental"}

    sevs: Dict[int, int] = {}
    families: set[str] = set()
    for loaded in engine.rules:
        sevs[loaded.metadata.severity] = sevs.get(loaded.metadata.severity, 0) + 1
        rmeta = build_sigma_rule_metadata(loaded.metadata)
        fam = derive_rule_family(
            detector_type="rule_sigma",
            detector_id=loaded.metadata.rule_id,
            rule_metadata=rmeta,
        )
        assert not fam.startswith("6d4a8e21")
        families.add(fam)
    assert sevs == {3: 8, 4: 29, 5: 3}
    assert len(families) == 16

    # Verify the 4 legacy deterministic rule definitions & rule_family mapping
    det_registry = build_default_rule_registry()
    defs = {d.rule_id: d for d in det_registry.list_definitions()}
    assert set(defs.keys()) == {"DET-AUTH-001", "DET-AUTH-002", "DET-DNS-001", "DET-NET-001"}
    assert all(1 <= d.severity <= 5 and d.enabled for d in defs.values())
    assert derive_rule_family(detector_type="correlation", detector_id="DET-AUTH-001") == "det-auth"
    assert derive_rule_family(detector_type="correlation", detector_id="DET-AUTH-002") == "det-auth"
    assert derive_rule_family(detector_type="correlation", detector_id="DET-DNS-001") == "det-dns"
    assert derive_rule_family(detector_type="correlation", detector_id="DET-NET-001") == "det-net"
    assert derive_rule_family(detector_type="rule_sigma", detector_id="DET-DNS-001") == "sigma:unmapped.det-dns-001"

    # Invalid YAML rule fails cleanly alongside a valid sibling rule
    sample_valid = next(Path(BACKEND_ROOT / "app" / "detection" / "rules_sigma").glob("*.yml")).read_text(
        encoding="utf-8"
    )
    mixed_dir = tmp_path / "sigma_mixed"
    mixed_dir.mkdir(parents=True, exist_ok=True)
    (mixed_dir / "valid_01.yml").write_text(sample_valid, encoding="utf-8")
    (mixed_dir / "broken_02.yml").write_text("title: Broken\nid: [invalid: yaml", encoding="utf-8")
    mixed_report = load_sigma_rules_from_directory(
        mixed_dir, trusted_root=mixed_dir, max_rules=DEFAULT_SIGMA_MAX_RULES
    )
    assert len(mixed_report.rules) == 1
    assert mixed_report.issue_count >= 1

    # Synthetic 65th rule hits 64-rule ceiling (`rule_limit_exceeded`)
    ceil_dir = tmp_path / "sigma_ceiling"
    ceil_dir.mkdir(parents=True, exist_ok=True)
    for idx in range(65):
        rule_uuid = f"11111111-1111-4111-8111-{idx:012d}"
        patched = re.sub(
            r"^(id:\s*).*$",
            rf"\g<1>{rule_uuid}",
            sample_valid,
            count=1,
            flags=re.MULTILINE,
        )
        (ceil_dir / f"r_{idx:02d}.yml").write_text(patched, encoding="utf-8")
    ceil_report = load_sigma_rules_from_directory(
        ceil_dir, trusted_root=ceil_dir, max_rules=DEFAULT_SIGMA_MAX_RULES
    )
    assert len(ceil_report.rules) == 64
    assert any(issue.error_type == "rule_limit_exceeded" for issue in ceil_report.issues)

    # All 6 retained telemetry limitations verified intact
    normalizer = DeterministicEventNormalizer()
    notice_raw = json.dumps(
        {
            "ts": 1796551300.0,
            "uid": "ZN48_1",
            "log_type": "notice",
            "note": "Scan::Port_Scan",
            "msg": "retained notice normalization",
            "host": "zeek-sensor-48",
        }
    )
    notice_res = normalizer.normalize_envelope(
        {
            "ingestion_id": str(uuid4()),
            "source_type": "zeek",
            "sensor_id": "zeek-sensor-48",
            "ingest_time": "2026-12-06T10:21:40Z",
            "raw_hash": compute_raw_hash(notice_raw),
            "raw_payload": notice_raw,
        }
    )
    assert notice_res.event is not None
    for bad_ls_yaml in (
        "title: Unsupported Zeek Notice\nid: 22222222-2222-4222-8222-222222222201\nstatus: experimental\nlevel: medium\nlogsource:\n  product: zeek\n  service: notice\ndetection:\n  sel:\n    domain|contains: test\n  condition: sel\n",
        "title: Unsupported Linux Su\nid: 22222222-2222-4222-8222-222222222202\nstatus: experimental\nlevel: high\nlogsource:\n  product: linux\n  service: su\ndetection:\n  sel:\n    User: root\n  condition: sel\n",
    ):
        with pytest.raises(SigmaUnsupportedRuleError):
            parse_sigma_rule_yaml(bad_ls_yaml)

    for excluded in ("conn_state", "history", "orig_bytes", "resp_bytes", "duration", "StartAddress", "StartModule", "StartFunction"):
        assert excluded not in AUTOSOC_SIGMA_FIELD_MAP
    assert set(DnsFeatures.model_fields.keys()) == {"domain_length", "subdomain_count", "tld", "domain_entropy"}


# ---------------------------------------------------------------------------
# 4. Day 49 — Cross-Developer RBAC/Audit/OCC/Event Closure Compatibility
# ---------------------------------------------------------------------------


def test_day49_cross_dev_compatibility_rbac_audit_redaction_and_unmounted_routes_isolated_pg(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    Confirm DJ's auth/RBAC/audit/rate-limit/routes coexist cleanly with Pranjal's
    Alert/Incident validation and persistence invariants.
    """
    admin_uri = asyncio.run(_ensure_pg_or_skip())
    db_name, db_uri = asyncio.run(_create_isolated_db(admin_uri, "autosoc_d49_rbac"))
    eng = create_async_engine(db_uri, poolclass=NullPool)
    fac = async_sessionmaker(eng, class_=AsyncSession, expire_on_commit=False)

    async def _override_db():
        async with fac() as s:
            yield s

    class RoleMatrixVerifier:
        async def verify_access_token(self, token: str) -> Optional[AuthenticatedPrincipal]:
            if token == "ro-tok":
                return AuthenticatedPrincipal(
                    user_id="u-ro",
                    username="viewer",
                    role=AuthRoleEnum.READ_ONLY,
                    tenant_id="default",
                )
            if token == "an-tok":
                return AuthenticatedPrincipal(
                    user_id="u-an",
                    username="analyst49",
                    role=AuthRoleEnum.ANALYST,
                    tenant_id="default",
                )
            return None

    async def _seed_alert_and_incident() -> Tuple[str, str]:
        svc = AlertService(min_severity_to_alert=2)
        inc_svc = IncidentService()
        async with fac() as s:
            n, d = await _seed_raw_norm_and_detection(
                s, host="d49-rbac-host", tenant_id="default"
            )
            ao = await svc.process_detection_result(s, d, n)
            assert ao.record is not None
            io = await inc_svc.group_alert(s, ao.record)
            return ao.record.alert_id, io.incident.incident_id

    alert_id, incident_id = asyncio.run(_seed_alert_and_incident())

    redis_svc = RedisService()
    asyncio.run(redis_svc.connect())

    app = create_app()
    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_rate_limit_redis_service] = lambda: redis_svc

    try:
        # Unconfigured production fail-closed check: /auth/login returns 503 and protected routes 401 (ignores spoofed X-Role)
        anon_client = TestClient(app)
        assert anon_client.post("/api/v1/auth/login", json={"username": "operator_x", "password": "secret_password"}).status_code == 503
        for ep in ("/api/v1/alerts", f"/api/v1/alerts/{alert_id}", "/api/v1/incidents", "/api/v1/stats/pipeline"):
            assert anon_client.get(ep, headers={"X-Role": "admin"}).status_code == 401

        app.dependency_overrides[get_token_verifier] = lambda: RoleMatrixVerifier()
        auth_client = TestClient(app)

        with caplog.at_level(logging.INFO):
            assert auth_client.get("/api/v1/alerts", headers={"Authorization": "Bearer forged-tok"}).status_code == 401
            assert (
                auth_client.patch(
                    f"/api/v1/alerts/{alert_id}/status",
                    headers={"Authorization": "Bearer ro-tok"},
                    json={"status": "acknowledged"},
                ).status_code
                == 403
            )
            ok_patch = auth_client.patch(
                f"/api/v1/alerts/{alert_id}/status",
                headers={"Authorization": "Bearer an-tok"},
                json={"status": "acknowledged", "expected_previous_status": "open", "reason": "Verified Day 49"},
            )
            assert ok_patch.status_code == 200
            assert ok_patch.json()["alert"]["status_updated_by"] == "analyst49"

            # Stale expected_previous_status returns 409 OCC Conflict cleanly
            stale_patch = auth_client.patch(
                f"/api/v1/alerts/{alert_id}/status",
                headers={"Authorization": "Bearer an-tok"},
                json={"status": "closed", "expected_previous_status": "open"},
            )
            assert stale_patch.status_code == 409

            # Incident PATCH route remains unmounted (404 / 405)
            inc_patch = auth_client.patch(
                f"/api/v1/incidents/{incident_id}/status",
                headers={"Authorization": "Bearer an-tok"},
                json={"status": "investigating"},
            )
            assert inc_patch.status_code in (404, 405)

        for secret_tok in ("forged-tok", "ro-tok", "an-tok"):
            assert secret_tok not in caplog.text
        audit_records = [r.getMessage() for r in caplog.records if r.name == "autosoc.audit"]
        assert any("auth.verify_failed" in m for m in audit_records)
        assert any("authz.deny" in m for m in audit_records)
        assert any("alert_status_transition" in m for m in audit_records)
    finally:
        asyncio.run(redis_svc.close())
        asyncio.run(eng.dispose())
        asyncio.run(_drop_isolated_db(admin_uri, db_name))
