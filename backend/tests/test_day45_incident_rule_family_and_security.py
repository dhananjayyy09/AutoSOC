"""
AutoSOC Week 7 Day 45 — Incident Grouping, Severity Aggregation, Rule-Family & Security Tests
=============================================================================================

Validates Pranjal Day 45 cybersecurity pipeline & adversarial security requirements:
  - Incident grouping semantics (same host, same rule_family, 15-min / 900s window,
    fixed vs sliding window anchor non-equivalence, out-of-order arrivals, concurrent
    grouping, duplicate/replay idempotency, terminal closed/false_positive isolation)
  - Monotonic severity aggregation (1=Info .. 5=Critical -> max preserved across
    lower, higher, equal, out-of-order, and duplicate arrivals)
  - Full 40-rule Sigma YAML catalog + 4 deterministic rule family verification
    (load bounds max 64, experimental default disabled runtime safety, distinct
    logsource separation, deterministic repeats, missing/invalid metadata fallback)
  - End-to-end benign multi-source replay -> 0 detections -> 0 alerts -> 0 incidents
  - Adversarial security & API boundary validation (malformed payloads, illegal FSM
    transitions, unauthorized mutation/RBAC posture, parameter injection, pagination
    ceilings, secret/path redaction, zero raw_payload exposure)
  - Explicit regression checks for retained telemetry gaps (Zeek notice, stateful Zeek
    conn, Linux su, Sysmon EventID 8 thread fields, DNS response size, <=40 pagination)
"""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import shutil
import sys
import uuid

from fastapi.testclient import TestClient
from pydantic import ValidationError
import pytest

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

import main as autosoc_main  # noqa: E402
from app.alerts import (  # noqa: E402
    AlertContractValidationError,
    AlertDeduplicationCoordinator,
    AlertMappingValidationError,
    AlertQueryParams,
    AlertResponse,
    AlertStatusEnum,
    AlertStatusUpdateRequest,
    InMemoryDedupRedisCache,
    InMemoryDurableAlertStore,
    alert_candidate_to_response,
    compute_alert_dedup_hash,
    derive_rule_family,
    detection_result_to_alert_candidate,
    is_valid_alert_transition,
)
from app.core.config import Settings  # noqa: E402
from app.detection.rules import build_default_rule_registry  # noqa: E402
from app.detection.schemas import (  # noqa: E402
    DetectionResult,
    DetectorTypeEnum,
    EvidenceItem,
    SourceEventRef,
)
from app.detection.sigma_config import DEFAULT_RULES_DIR, DEFAULT_SIGMA_MAX_RULES  # noqa: E402
from app.detection.sigma_engine import (  # noqa: E402
    SigmaDetectionEngine,
    build_sigma_rule_metadata,
)
from app.detection.sigma_pipeline import (  # noqa: E402
    AUTOSOC_SIGMA_FIELD_MAP,
    SigmaUnsupportedRuleError,
    load_sigma_rules_from_directory,
    parse_sigma_rule_yaml,
)
from app.events.normalizer import DeterministicEventNormalizer  # noqa: E402
from app.events.query_contract import NormalizedEventQueryParams  # noqa: E402
from app.events.schemas import DnsFeatures, IngestionEnvelope, SourceTypeEnum  # noqa: E402
from app.events.validation import compute_raw_hash  # noqa: E402
from app.incidents import (  # noqa: E402
    DEFAULT_INCIDENT_ANCHOR_MODE,
    IncidentGroupingCoordinator,
    IncidentGroupingValidationError,
    IncidentQueryParams,
    IncidentResponse,
    IncidentStatusEnum,
    IncidentStatusUpdateRequest,
    IncidentWindowAnchorMode,
    InMemoryDurableIncidentStore,
    aggregate_incident_severity,
    is_valid_incident_transition,
)


def _ts_at(offset_seconds: float, base_epoch: int = 1796484000) -> str:
    dt = datetime.fromtimestamp(base_epoch + offset_seconds, tz=timezone.utc)
    ms = dt.microsecond // 1000
    return dt.strftime("%Y-%m-%dT%H:%M:%S") + f".{ms:03d}Z"


def _make_alert(
    *,
    host: str = "wkst-01.corp.local",
    detector_id: str = "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001",
    rule_family: str = "sigma:windows.process_creation",
    offset_seconds: float = 0.0,
    severity: int = 4,
    user: str | None = "alice",
    alert_id: str | None = None,
) -> AlertResponse:
    ts = _ts_at(offset_seconds)
    dedup_hash = compute_alert_dedup_hash(detector_id=detector_id, host=host, timestamp=ts)
    return AlertResponse(
        alert_id=alert_id or str(uuid.uuid4()),
        detector_id=detector_id,
        detector_type=DetectorTypeEnum.RULE_SIGMA,
        detector_version="1.0.0",
        rule_name="Suspicious Encoded PowerShell Execution",
        title="Suspicious Encoded PowerShell Execution",
        description=f"Detected {rule_family} on {host}",
        rule_family=rule_family,
        rule_id=detector_id,
        model_id=None,
        severity=severity,
        confidence=1.0,
        status=AlertStatusEnum.OPEN,
        host=host,
        user=user,
        dedup_hash=dedup_hash,
        dedup_window_seconds=300,
        detection_count=1,
        first_seen=ts,
        last_seen=ts,
        latest_detection_result_id=str(uuid.uuid4()),
        event_ids=[str(uuid.uuid4())],
        detection_result_ids=[str(uuid.uuid4())],
        created_at=ts,
        updated_at=ts,
    )


def test_incident_grouping_criteria_window_boundaries_and_anchors() -> None:
    assert DEFAULT_INCIDENT_ANCHOR_MODE is IncidentWindowAnchorMode.FIXED_FIRST_SEEN

    store = InMemoryDurableIncidentStore()
    coordinator = IncidentGroupingCoordinator(store=store)

    # 1. Initial alert creates Incident
    a1 = _make_alert(offset_seconds=0, severity=3)
    o1 = coordinator.group_alert(a1)
    assert o1.created_new is True
    assert o1.incident.alert_count == 1
    assert o1.incident.llm_triage_summary is None
    assert o1.incident.llm_recommended_actions == []

    # 2. Same host + same rule_family + exactly 900s boundary -> merges cleanly
    a_boundary_in = _make_alert(offset_seconds=900, severity=4, user="bob")
    o2 = coordinator.group_alert(a_boundary_in)
    assert o2.created_new is False
    assert o2.incident.incident_id == o1.incident.incident_id
    assert o2.incident.alert_count == 2
    assert o2.incident.affected_users == ["alice", "bob"]

    # 3. Same host + same rule_family + 901s (immediately outside boundary) -> new Incident
    a_outside = _make_alert(offset_seconds=901, severity=3)
    o3 = coordinator.group_alert(a_outside)
    assert o3.created_new is True
    assert o3.incident.incident_id != o1.incident.incident_id

    # 4. Same host + DIFFERENT rule_family -> new Incident (never merges across rule families)
    a_diff_fam = _make_alert(
        detector_id="6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d2001",
        rule_family="sigma:windows.security",
        offset_seconds=120,
    )
    o_diff_fam = coordinator.group_alert(a_diff_fam)
    assert o_diff_fam.created_new is True
    assert o_diff_fam.incident.incident_id not in {o1.incident.incident_id, o3.incident.incident_id}

    # 5. DIFFERENT host + same rule_family -> new Incident (zero cross-host bleed)
    a_diff_host = _make_alert(host="srv-02.corp.local", offset_seconds=120)
    o_diff_host = coordinator.group_alert(a_diff_host)
    assert o_diff_host.created_new is True
    assert o_diff_host.incident.primary_host == "srv-02.corp.local"

    # 6. Repeated identical Alert (replay) -> idempotent without incrementing alert_count
    o_replay = coordinator.group_alert(a1)
    assert o_replay.idempotent_replay is True
    assert o_replay.incident.incident_id == o1.incident.incident_id
    assert store.incidents_by_id[o1.incident.incident_id].alert_count == 2

    # 7. Fixed (first_seen) vs Sliding (last_seen) anchor non-equivalence check
    fixed_store = InMemoryDurableIncidentStore()
    fixed_coord = IncidentGroupingCoordinator(
        store=fixed_store, anchor_mode=IncidentWindowAnchorMode.FIXED_FIRST_SEEN
    )
    sliding_store = InMemoryDurableIncidentStore()
    sliding_coord = IncidentGroupingCoordinator(
        store=sliding_store, anchor_mode=IncidentWindowAnchorMode.SLIDING_LAST_SEEN
    )
    chain_alerts = [
        _make_alert(host="chain-01", offset_seconds=0),
        _make_alert(host="chain-01", offset_seconds=600),
        _make_alert(host="chain-01", offset_seconds=1000),  # 1000-600=400<=900, but 1000-0=1000>900!
    ]
    fixed_ids = [fixed_coord.group_alert(al).incident.incident_id for al in chain_alerts]
    sliding_ids = [sliding_coord.group_alert(al).incident.incident_id for al in chain_alerts]
    assert len(set(fixed_ids)) == 2  # bounded strictly to 900s span from first_seen
    assert len(set(sliding_ids)) == 1  # sliding chains forward past 900s total duration

    # 8. Closed & false_positive terminal incidents NEVER accept late alerts
    term_store = InMemoryDurableIncidentStore()
    term_coord = IncidentGroupingCoordinator(store=term_store)
    t_a1 = _make_alert(host="term-01", offset_seconds=0)
    inc_term = term_coord.group_alert(t_a1).incident
    term_store.transition_status(inc_term.incident_id, IncidentStatusEnum.INVESTIGATING)
    term_store.transition_status(inc_term.incident_id, IncidentStatusEnum.CONTAINED)
    closed_inc = term_store.transition_status(
        inc_term.incident_id, IncidentStatusEnum.CLOSED, closed_at=_ts_at(60)
    )
    assert closed_inc.status is IncidentStatusEnum.CLOSED
    late_alert = _make_alert(host="term-01", offset_seconds=120)
    late_outcome = term_coord.group_alert(late_alert)
    assert late_outcome.created_new is True
    assert late_outcome.incident.incident_id != inc_term.incident_id
    assert term_store.incidents_by_id[inc_term.incident_id].alert_count == 1
    assert term_store.incidents_by_id[inc_term.incident_id].status is IncidentStatusEnum.CLOSED


def test_incident_severity_aggregation_out_of_order_and_concurrent_grouping() -> None:
    store = InMemoryDurableIncidentStore()
    coordinator = IncidentGroupingCoordinator(store=store)

    # First alert sev=3
    a_first = _make_alert(host="sev-01", offset_seconds=300, severity=3)
    o1 = coordinator.group_alert(a_first)
    assert o1.resulting_severity == 3

    # Lower severity arrives -> keeps 3 (never downgrades!)
    a_lower = _make_alert(host="sev-01", offset_seconds=360, severity=2)
    o2 = coordinator.group_alert(a_lower)
    assert o2.resulting_severity == 3

    # Same severity arrives -> keeps 3
    a_same = _make_alert(host="sev-01", offset_seconds=420, severity=3)
    o3 = coordinator.group_alert(a_same)
    assert o3.resulting_severity == 3

    # Out-of-order earlier alert with HIGHER severity (sev=5 at t+60s) -> escalates to 5 & updates first_seen
    a_ooo_high = _make_alert(host="sev-01", offset_seconds=60, severity=5)
    o4 = coordinator.group_alert(a_ooo_high)
    assert o4.resulting_severity == 5
    assert o4.incident.first_seen == _ts_at(60)
    assert o4.incident.last_seen == _ts_at(420)
    assert [int(ev["severity"]) for ev in o4.incident.timeline] == [5, 3, 2, 3]

    # Subsequent lower-severity out-of-order alert & duplicate arrival retain sev=5
    a_ooo_low = _make_alert(host="sev-01", offset_seconds=90, severity=2)
    o5 = coordinator.group_alert(a_ooo_low)
    assert o5.resulting_severity == 5
    o_dup = coordinator.group_alert(a_ooo_high)
    assert o_dup.idempotent_replay is True
    assert o_dup.resulting_severity == 5

    # Concurrent multi-alert grouping produces exactly 1 active Incident cleanly
    conc_alerts = [
        _make_alert(host="conc-inc-01", offset_seconds=i * 10, severity=(i % 3) + 2)
        for i in range(10)
    ]

    async def _group_concurrently() -> list[str]:
        outcomes = await asyncio.gather(
            *[coordinator.group_alert_async(a) for a in conc_alerts]
        )
        return [o.incident.incident_id for o in outcomes]

    inc_ids = asyncio.run(_group_concurrently())
    assert len(set(inc_ids)) == 1
    conc_inc = store.incidents_by_id[inc_ids[0]]
    assert conc_inc.alert_count == 10
    assert conc_inc.severity == 4
    assert conc_inc.llm_triage_summary is None
    assert conc_inc.llm_recommended_actions == []

    for a in conc_alerts:
        assert aggregate_incident_severity(conc_inc.severity, a.severity) == 4


def test_sigma_catalog_40_rules_families_determinism_experimental_default_and_benign_replay(
    tmp_path: Path,
) -> None:
    # Experimental runtime MUST remain disabled by default
    assert Settings(_env_file=None).SIGMA_DETECTION_ENABLED is False
    assert DEFAULT_SIGMA_MAX_RULES == 64

    engine1, report1 = SigmaDetectionEngine.from_directory()
    engine2, report2 = SigmaDetectionEngine.from_directory()
    assert report1.loaded_count == 40
    assert report1.issue_count == 0
    assert report2.loaded_count == 40
    assert report2.issue_count == 0

    rule_ids = [r.metadata.rule_id for r in engine1.rules]
    assert len(rule_ids) == 40
    assert len(set(rule_ids)) == 40  # zero duplicate UUIDs
    assert all(r.metadata.status == "experimental" for r in engine1.rules)

    # Repeated loads & metadata extraction produce identical rule_family strings across all 40 rules
    families1 = {
        r.metadata.rule_id: derive_rule_family(
            detector_type=DetectorTypeEnum.RULE_SIGMA,
            detector_id=r.metadata.rule_id,
            rule_metadata=build_sigma_rule_metadata(r.metadata),
        )
        for r in engine1.rules
    }
    families2 = {
        r.metadata.rule_id: derive_rule_family(
            detector_type=DetectorTypeEnum.RULE_SIGMA,
            detector_id=r.metadata.rule_id,
            rule_metadata=build_sigma_rule_metadata(r.metadata),
        )
        for r in engine2.rules
    }
    assert families1 == families2
    assert len(set(families1.values())) >= 12
    assert not any(fam.startswith("sigma:6d4a8e21") for fam in families1.values())

    # All 4 Day 28 deterministic rules remain deterministic
    registry = build_default_rule_registry()
    assert {
        d.rule_id: derive_rule_family(
            detector_type=DetectorTypeEnum.CORRELATION, detector_id=d.rule_id
        )
        for d in registry.list_definitions()
    } == {
        "DET-AUTH-001": "det-auth",
        "DET-AUTH-002": "det-auth",
        "DET-DNS-001": "det-dns",
        "DET-NET-001": "det-net",
    }

    # Missing or malformed logsource metadata falls back safely to full canonical UUID without collapsing
    u1 = "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001"
    u2 = "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1002"
    assert derive_rule_family(detector_type="rule_sigma", detector_id=u1, rule_metadata=None) == f"sigma:unmapped.{u1}"
    assert derive_rule_family(
        detector_type="rule_sigma",
        detector_id=u2,
        rule_metadata={"logsource": {"product": "win\x00dows", "service": 123, "category": "!!!"}},
    ) == f"sigma:unmapped.{u2}"

    # Verify max_rules=64 loader ceiling on synthetic 65-file directory (without altering rules_sigma)
    sample_rule_src = next(DEFAULT_RULES_DIR.glob("*.yml"))
    sample_yaml = sample_rule_src.read_text(encoding="utf-8")
    for idx in range(65):
        new_uuid = f"6d4a8e21-8f2c-4a6b-9d1e-99000000{idx:04d}"
        patched = sample_yaml.replace("6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d", "6d4a8e21-8f2c-4a6b-9d1e-99000000")
        # Replace exact id line safely
        lines = [
            f"id: {new_uuid}" if line.strip().startswith("id:") else line
            for line in patched.splitlines()
        ]
        (tmp_path / f"rule_{idx:03d}.yml").write_text("\n".join(lines), encoding="utf-8")

    cap_report = load_sigma_rules_from_directory(
        tmp_path, trusted_root=tmp_path, max_rules=DEFAULT_SIGMA_MAX_RULES
    )
    assert cap_report.loaded_count == 64
    assert any(iss.error_type == "rule_limit_exceeded" for iss in cap_report.issues)

    # Multi-source benign replay -> 0 Sigma detections -> 0 alerts -> 0 incidents
    normalizer = DeterministicEventNormalizer()
    alert_store = InMemoryDurableAlertStore()
    alert_coord = AlertDeduplicationCoordinator(store=alert_store, cache=InMemoryDedupRedisCache())
    inc_store = InMemoryDurableIncidentStore()
    inc_coord = IncidentGroupingCoordinator(store=inc_store)

    benign_payloads = [
        (
            "sysmon",
            (
                "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
                "<System><Provider Name='Microsoft-Windows-Sysmon'/><EventID>1</EventID>"
                "<EventRecordID>101</EventRecordID>"
                "<TimeCreated SystemTime='2026-12-05T14:00:00.000Z'/>"
                "<Computer>CORP-LT-01</Computer></System>"
                "<EventData><Data Name='Image'>C:\\Windows\\explorer.exe</Data>"
                "<Data Name='CommandLine'>explorer.exe</Data>"
                "<Data Name='ParentImage'>C:\\Windows\\System32\\userinit.exe</Data>"
                "<Data Name='User'>CORP\\alice</Data></EventData></Event>"
            ),
        ),
        ("zeek", json.dumps({"ts": 1796484900.0, "uid": "ZBEN1", "id.orig_h": "10.10.1.5", "id.resp_h": "10.10.0.2", "id.resp_p": 53, "proto": "udp", "query": "outlook.office365.com", "qtype_name": "A", "rcode_name": "NOERROR", "log_type": "dns", "host": "zeek-01"})),
        ("suricata", json.dumps({"timestamp": "2026-12-05T14:00:00.000Z", "event_type": "http", "host": "suricata-01", "src_ip": "10.10.1.5", "dest_ip": "10.10.0.30", "dest_port": 443, "proto": "TCP", "http": {"hostname": "intranet.corp.local", "url": "/health", "http_method": "GET", "status": 200}})),
        ("auth", "2026-12-05T14:00:00Z ssh-01 sshd[1001]: Accepted publickey for alice from 10.10.1.5 port 55200 ssh2"),
    ]
    total_detections = 0
    for src_type, raw_payload in benign_payloads:
        env_dict = {
            "ingestion_id": str(uuid.uuid4()),
            "source_type": src_type,
            "sensor_id": f"{src_type}-sensor",
            "ingest_time": "2026-12-05T14:00:01Z",
            "raw_hash": compute_raw_hash(raw_payload),
            "raw_payload": raw_payload,
        }
        norm_res = normalizer.normalize_envelope(env_dict)
        assert norm_res.event is not None, f"Failed normalize {src_type}: {norm_res.errors}"
        ev_dict = norm_res.event.model_dump()
        ev_dict["normalization_status"] = norm_res.normalization_status.value
        outcome = engine1.evaluate_event_outcome(ev_dict)
        assert outcome.eligible is True
        for dr in outcome.results:
            total_detections += 1
            a_out = alert_coord.process_detection(dr)
            if a_out.alert is not None:
                inc_coord.group_alert(a_out.alert)

    assert total_detections == 0
    assert len(alert_store.alerts_by_id) == 0
    assert len(inc_store.incidents_by_id) == 0

    # Positive real Sigma detection -> Alert -> Incident end-to-end contract verification (with secret redaction)
    pos_sysmon = (
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
        "<System><Provider Name='Microsoft-Windows-Sysmon'/><EventID>1</EventID>"
        "<EventRecordID>102</EventRecordID>"
        "<TimeCreated SystemTime='2026-12-05T14:04:50.000Z'/>"
        "<Computer>WKST-E2E-01.corp.local</Computer></System>"
        "<EventData><Data Name='Image'>C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe</Data>"
        "<Data Name='CommandLine'>powershell.exe -EncodedCommand ZQBjAGgAbwA= --password TopSecretE2E</Data>"
        "<Data Name='ParentImage'>C:\\Windows\\System32\\cmd.exe</Data>"
        "<Data Name='User'>CORP\\bob</Data></EventData></Event>"
    )
    pos_res = normalizer.normalize_envelope(
        {
            "ingestion_id": str(uuid.uuid4()),
            "source_type": "sysmon",
            "sensor_id": "sysmon-e2e",
            "ingest_time": "2026-12-05T14:05:00Z",
            "raw_hash": compute_raw_hash(pos_sysmon),
            "raw_payload": pos_sysmon,
        }
    )
    assert pos_res.event is not None
    pos_dict = pos_res.event.model_dump()
    pos_dict["normalization_status"] = pos_res.normalization_status.value
    pos_out = engine1.evaluate_event_outcome(pos_dict)
    assert any(r.detector_id == "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001" for r in pos_out.results)
    for dr in pos_out.results:
        a_out = alert_coord.process_detection(dr, normalized_event=pos_res.event)
        assert a_out.alert is not None
        assert "TopSecretE2E" not in json.dumps(a_out.alert.model_dump())
        inc_coord.group_alert(a_out.alert)

    assert len(alert_store.alerts_by_id) == len(pos_out.results)
    assert len(inc_store.incidents_by_id) == 1
    e2e_inc = next(iter(inc_store.incidents_by_id.values()))
    assert e2e_inc.primary_host == "wkst-e2e-01.corp.local"
    assert e2e_inc.rule_family == "sigma:windows.process_creation"
    assert e2e_inc.llm_triage_summary is None
    assert e2e_inc.llm_recommended_actions == []


def test_security_behavior_injection_pagination_leakage_and_rbac_posture() -> None:
    # 1. Malformed / missing / null inputs on Detection -> Alert mapping reject safely without creating alerts
    with pytest.raises(AlertMappingValidationError):
        detection_result_to_alert_candidate(None)

    valid_base = DetectionResult(
        detection_id=str(uuid.uuid4()),
        created_at="2026-12-05T14:00:00Z",
        source_event_id=str(uuid.uuid4()),
        source_event_ref=SourceEventRef(
            event_id=str(uuid.uuid4()),
            timestamp="2026-12-05T14:00:00Z",
            host="wkst-01",
            event_type="process.create",
        ),
        detector_type=DetectorTypeEnum.RULE_SIGMA,
        detector_id="6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001",
        detector_version="1.0.0",
        severity=4,
        confidence=1.0,
        evidence=[EvidenceItem(field="command_line", value="echo ok", indicator=None)],
    )
    # Contradictory source_event_ref.event_id rejected
    with pytest.raises(AlertMappingValidationError):
        detection_result_to_alert_candidate(valid_base)

    # Fix event_id match, test bad detector_id / raw_payload leakage in evidence / control chars
    matching_ev_id = str(uuid.uuid4())
    for bad_fields in (
        {"detector_id": "../etc/passwd"},
        {"detector_id": "bad|id"},
        {"detector_id": ""},
        {"detector_version": "1.0\x00"},
        {"confidence": float("nan")},
        {"evidence": [{"field": "command_line", "value": "x", "raw_payload": "LEAKED"}]},
    ):
        payload = valid_base.model_dump()
        payload["source_event_id"] = matching_ev_id
        payload["source_event_ref"]["event_id"] = matching_ev_id
        payload.update(bad_fields)
        with pytest.raises((AlertContractValidationError, AlertMappingValidationError)):
            detection_result_to_alert_candidate(payload)

    # 2. Invalid FSM transitions on Alert & Incident reject cleanly
    assert not is_valid_alert_transition(AlertStatusEnum.CLOSED, AlertStatusEnum.OPEN)
    assert not is_valid_alert_transition(AlertStatusEnum.FALSE_POSITIVE, AlertStatusEnum.ACKNOWLEDGED)
    assert not is_valid_incident_transition(IncidentStatusEnum.NEW, IncidentStatusEnum.CLOSED)
    assert not is_valid_incident_transition(IncidentStatusEnum.CLOSED, IncidentStatusEnum.INVESTIGATING)

    with pytest.raises(ValidationError):
        AlertStatusUpdateRequest(status="OPEN")  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        IncidentStatusUpdateRequest(status="investigating", reason="inject\x00line")  # type: ignore[arg-type]

    # 3. Parameter injection, unknown query keys, SQLi strings, and excessive pagination bounds
    for bad_query in (
        {"limit": 0},
        {"limit": 101},
        {"limit": 9999},
        {"offset": -1},
        {"offset": 10001},
        {"detector_id": "DET' OR 1=1--"},
        {"rule_family": "sigma:win; DROP TABLE alerts"},
        {"incident_id": "1111' OR '1'='1"},
        {"search": "x\x00' OR 1=1--"},
        {"__proto__": "polluted"},
    ):
        with pytest.raises(ValidationError):
            AlertQueryParams(**bad_query)

    for bad_inc_query in (
        {"limit": 0},
        {"limit": 500},
        {"offset": -1},
        {"rule_family": "bad space; DROP TABLE"},
        {"unknown_filter": "1"},
    ):
        with pytest.raises(ValidationError):
            IncidentQueryParams(**bad_inc_query)

    # Bounded wildcard / SQLi search literal stays safely parameterized string (no control chars)
    safe_wild = NormalizedEventQueryParams(search="powershell%_' OR 1=1--")
    assert safe_wild.search == "powershell%_' OR 1=1--"
    assert IncidentQueryParams(search="%_\\").search == "%_\\"

    # 4. Unauthorized mutation / RBAC posture check: auth & ws routes remain unmounted while mounted Week 7 routes fail closed with 401
    mounted_paths = {getattr(route, "path", "") for route in autosoc_main.app.routes}
    for unmounted_prefix in ("/api/v1/auth", "/ws"):
        assert not any(path.startswith(unmounted_prefix) for path in mounted_paths)
    assert not any(
        getattr(route, "path", "").startswith("/api/v1/incidents")
        and "PATCH" in (getattr(route, "methods", None) or set())
        for route in autosoc_main.app.routes
    )
    unauth_client = TestClient(autosoc_main.app)
    probe_id = str(uuid.uuid4())
    for protected_get in (
        "/api/v1/alerts",
        f"/api/v1/alerts/{probe_id}",
        "/api/v1/incidents",
        f"/api/v1/incidents/{probe_id}",
        "/api/v1/stats/pipeline",
    ):
        resp = unauth_client.get(
            protected_get,
            headers={"Authorization": "Bearer forged-token", "X-Role": "admin"},
        )
        assert resp.status_code == 401
    resp_patch = unauth_client.patch(
        f"/api/v1/alerts/{probe_id}/status",
        json={"status": "acknowledged"},
        headers={"Authorization": "Bearer forged-token", "X-Role": "admin"},
    )
    assert resp_patch.status_code == 401


def test_retained_telemetry_gaps_and_40_rule_pagination_boundary() -> None:
    # 1. Zeek notice & Linux su logsources raise explicit SigmaUnsupportedRuleError (isolated safely)
    zeek_notice_yaml = """
title: Zeek Notice Probe
id: 6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d9901
status: experimental
logsource:
    product: zeek
    service: notice
detection:
    selection:
        note: 'CaptureLoss::Too_Much_Loss'
    condition: selection
level: medium
"""
    with pytest.raises(SigmaUnsupportedRuleError, match="logsource.service 'notice'"):
        parse_sigma_rule_yaml(zeek_notice_yaml, source_name="zeek_notice.yml")

    linux_su_yaml = """
title: Linux Su Probe
id: 6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d9902
status: experimental
logsource:
    product: linux
    service: su
detection:
    selection:
        message|contains: 'FAILED su'
    condition: selection
level: medium
"""
    with pytest.raises(SigmaUnsupportedRuleError, match="logsource.service 'su'"):
        parse_sigma_rule_yaml(linux_su_yaml, source_name="linux_su.yml")

    # Normalizing a real Zeek notice log succeeds cleanly without crashing detection/alert pipeline
    normalizer = DeterministicEventNormalizer()
    notice_raw = json.dumps({"ts": 1796484900.0, "uid": "ZN45", "log_type": "notice", "note": "Scan::Port_Scan", "msg": "scan", "host": "zeek-01"})
    notice_res = normalizer.normalize_envelope(
        {
            "ingestion_id": str(uuid.uuid4()),
            "source_type": "zeek",
            "sensor_id": "zeek-01",
            "ingest_time": "2026-12-05T14:00:01Z",
            "raw_hash": compute_raw_hash(notice_raw),
            "raw_payload": notice_raw,
        }
    )
    assert notice_res.event is not None
    notice_dict = notice_res.event.model_dump()
    notice_dict["normalization_status"] = notice_res.normalization_status.value
    eng, _ = SigmaDetectionEngine.from_directory()
    assert eng.evaluate_event_outcome(notice_dict).results == []

    # 2. Stateful Zeek conn & Sysmon EventID 8 thread-address fields remain absent from AUTOSOC_SIGMA_FIELD_MAP
    for gap_field in ("conn_state", "history", "orig_bytes", "resp_bytes", "duration", "StartAddress", "StartModule", "StartFunction"):
        assert gap_field not in AUTOSOC_SIGMA_FIELD_MAP

    # 3. DNS response-size metrics remain absent from DnsFeatures model fields
    dns_fields = set(DnsFeatures.model_fields.keys())
    assert dns_fields == {"domain_length", "subdomain_count", "tld", "domain_entropy"}

    # 4. Catalog loader enforces 64-rule bound (not hardcoded 40); only test_day39 asserts total-20<=20 page bound
    assert DEFAULT_SIGMA_MAX_RULES == 64
