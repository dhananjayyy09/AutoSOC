"""
AutoSOC Week 7 Day 44 — Detection-to-Alert Security Mapping, Validation & Replay Idempotency Tests
==================================================================================================

Validates Pranjal Day 44 cybersecurity pipeline requirements on top of the
reconciled Day 43 baseline (`ae71479`):
  - Exact verified DetectionResult & DetectionResultRecord + NormalizedEvent mapping
    (zero invented fields, secret/path scrubbing, immutable input preservation)
  - Severity scale verification (1=Informational .. 5=Critical) and configurable
    MIN_SEVERITY_TO_ALERT eligibility policy preserving DetectionResults
  - Strict host resolution (`NormalizedEvent.host -> source_event_ref.host`),
    sentinel rejection, and conflicting host provenance handling
  - Strict UTC timestamp precedence (`event_timestamp -> source_event_ref.timestamp -> created_at`),
    timezone offset equivalence, boundary flipping, and naive/malformed rejection
  - Exact delimiter-free dedup hash `sha256(detector_id + host + bucket)` &
    `autosoc:dedup:alert:<hash>` Redis TTL alignment
  - All 8 DetectionResult replay, concurrency, Redis outage, stale/cold cache, and
    PostgreSQL transaction rollback scenarios
"""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import hashlib
import math
from pathlib import Path
import sys
import uuid

import pytest

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.alerts import (  # noqa: E402
    ALERT_DEDUP_REDIS_KEY_PREFIX,
    DEFAULT_ALERT_DEDUP_WINDOW_SECONDS,
    DEFAULT_MIN_SEVERITY_TO_ALERT,
    SEVERITY_LEVEL_LABELS,
    AlertContractValidationError,
    AlertDeduplicationCoordinator,
    AlertHostConflictError,
    AlertMappingValidationError,
    InMemoryDedupRedisCache,
    InMemoryDurableAlertStore,
    SimulatedTransactionError,
    alert_candidate_to_response,
    compute_alert_dedup_hash,
    detection_result_to_alert_candidate,
    evaluate_alert_eligibility,
    resolve_alert_source_host,
    validate_alert_severity,
)
from app.detection.models import DetectionResultRecord  # noqa: E402
from app.detection.schemas import (  # noqa: E402
    DetectionResult,
    DetectorTypeEnum,
    EvidenceItem,
    SourceEventRef,
)
from app.detection.sigma_config import DEFAULT_RULES_DIR  # noqa: E402
from app.detection.sigma_pipeline import SIGMA_LEVEL_TO_SEVERITY  # noqa: E402
from app.events.models import NormalizedEvent  # noqa: E402
from app.events.schemas import SourceTypeEnum  # noqa: E402


def _make_detection_result(
    *,
    detection_id: str | None = None,
    source_event_id: str | None = None,
    detector_type: DetectorTypeEnum = DetectorTypeEnum.RULE_SIGMA,
    detector_id: str = "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001",
    detector_version: str = "1.0.0",
    host: str = "WKST-01.corp.local",
    ts: str = "2026-12-05T14:02:15Z",
    created_at: str = "2026-12-05T14:02:16Z",
    severity: int = 4,
    confidence: float = 1.0,
    rule_metadata: dict | None = None,
    explanation: str | None = "Matched encoded PowerShell execution",
    evidence: list[EvidenceItem] | None = None,
) -> DetectionResult:
    det_id = detection_id or str(uuid.uuid4())
    ev_id = source_event_id or str(uuid.uuid4())
    default_meta = {
        "title": "Suspicious Encoded PowerShell Execution",
        "rule_id": detector_id,
        "rule_version": "1.0.0",
        "status": "experimental",
        "level": "high",
        "logsource": {"product": "windows", "category": "process_creation"},
        "source_path": str(DEFAULT_RULES_DIR / "sigma_1001_encoded_powershell.yml"),
    }
    return DetectionResult(
        detection_id=det_id,
        created_at=created_at,
        source_event_id=ev_id,
        source_event_ref=SourceEventRef(
            event_id=ev_id,
            timestamp=ts,
            host=host,
            event_type="process.create",
        ),
        detector_type=detector_type,
        detector_id=detector_id,
        detector_version=detector_version,
        severity=severity,
        confidence=confidence,
        matched_indicators=["-EncodedCommand"],
        evidence=evidence
        if evidence is not None
        else [
            EvidenceItem(
                field="command_line",
                value="powershell.exe -EncodedCommand ZQBjAGgAbwA=",
                indicator="-EncodedCommand",
            )
        ],
        mitre_tactics=["TA0002"],
        mitre_techniques=["T1059.001"],
        explanation=explanation,
        explanation_data={"rule_title": "Suspicious Encoded PowerShell Execution"},
        rule_metadata=default_meta if rule_metadata is None else rule_metadata,
    )


def _make_normalized_event(
    *,
    event_id: str,
    host: str | None = "wkst-01.corp.local",
    user_name: str | None = "alice",
    source_ip: str | None = "10.0.1.25",
    destination_ip: str | None = "198.51.100.42",
    destination_port: int | None = 443,
    source_type: str = "sysmon",
) -> NormalizedEvent:
    return NormalizedEvent(
        id=44,
        event_id=event_id,
        raw_envelope_id=10,
        ingestion_id=str(uuid.uuid4()),
        event_timestamp="2026-12-05T14:02:15Z",
        source_type=source_type,
        sensor_id="sysmon-sensor-01",
        event_category="process",
        event_type="process.create",
        host=host,
        user_name=user_name,
        source_ip=source_ip,
        destination_ip=destination_ip,
        source_port=51234,
        destination_port=destination_port,
        protocol="tcp",
        severity=4,
        event_metadata={},
        normalization_status="normalized",
        normalization_errors=[],
        normalization_warnings=[],
    )


def test_detection_result_dto_and_orm_mapping_provenance_and_redaction() -> None:
    dr = _make_detection_result(
        explanation=f"Found Bearer secret-jwt-001 at {DEFAULT_RULES_DIR}/rule.yml with postgresql://svc:DbPass99@pg/autosoc",
        evidence=[
            EvidenceItem(
                field="command_line",
                value="curl -H 'Authorization: Bearer top-secret-token' --password MySecretPass",
                indicator="--password MySecretPass",
            )
        ],
    )
    norm_ev = _make_normalized_event(event_id=dr.source_event_id, user_name="alice")

    candidate = detection_result_to_alert_candidate(dr, normalized_event=norm_ev)
    assert candidate.source_detection_id == dr.detection_id
    assert candidate.detector_id == "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001"
    assert candidate.rule_id == "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001"
    assert candidate.model_id is None
    assert candidate.rule_family == "sigma:windows.process_creation"
    assert candidate.host == "wkst-01.corp.local"
    assert candidate.host_source == "normalized_event.host"
    assert candidate.host_conflict_detected is False
    assert candidate.user == "alice"
    assert candidate.source_ip == "10.0.1.25"
    assert candidate.destination_ip == "198.51.100.42"
    assert candidate.destination_port == 443
    assert candidate.source_type is SourceTypeEnum.SYSMON
    assert candidate.severity == 4
    assert candidate.confidence == 1.0
    assert candidate.mitre_tactics == ("TA0002",)
    assert candidate.mitre_techniques == ("T1059.001",)
    assert "secret-jwt-001" not in (candidate.explanation or "")
    assert "DbPass99" not in candidate.description
    assert str(DEFAULT_RULES_DIR) not in (candidate.explanation or "")
    assert "top-secret-token" not in str(candidate.evidence[0].value)
    assert "MySecretPass" not in (candidate.evidence[0].indicator or "")
    assert candidate.rule_metadata.get("source_path") == "sigma_1001_encoded_powershell.yml"
    assert candidate.redis_dedup_key == f"{ALERT_DEDUP_REDIS_KEY_PREFIX}{candidate.dedup_hash}"
    assert candidate.redis_ttl_seconds == DEFAULT_ALERT_DEDUP_WINDOW_SECONDS

    response = alert_candidate_to_response(candidate)
    assert response.latest_detection_result_id == dr.detection_id
    assert response.detection_result_ids == [dr.detection_id]
    assert response.event_ids == [dr.source_event_id]

    # ORM DetectionResultRecord carrying explicit `event_timestamp` override maps identically
    orm_record = DetectionResultRecord(
        detection_id=dr.detection_id,
        normalized_event_row_id=44,
        source_event_id=dr.source_event_id,
        ingestion_id=norm_ev.ingestion_id,
        source_event_ref=dr.source_event_ref.model_dump(),
        event_timestamp="2026-12-05T19:32:15+05:30",  # Identical UTC instant 14:02:15Z
        detector_type=dr.detector_type.value,
        detector_id=dr.detector_id,
        detector_version=dr.detector_version,
        severity=dr.severity,
        confidence=dr.confidence,
        matched_indicators=list(dr.matched_indicators),
        evidence=[item.model_dump() for item in dr.evidence],
        mitre_tactics=list(dr.mitre_tactics),
        mitre_techniques=list(dr.mitre_techniques),
        explanation=dr.explanation,
        explanation_data=dr.explanation_data,
        rule_metadata=dr.rule_metadata,
        created_at=datetime(2026, 12, 5, 14, 2, 16, tzinfo=timezone.utc),
    )
    orm_candidate = detection_result_to_alert_candidate(orm_record, normalized_event=norm_ev)
    assert orm_candidate.dedup_hash == candidate.dedup_hash
    assert orm_candidate.event_timestamp == "2026-12-05T14:02:15.000Z"

    # ML detector populates model_id cleanly with rule_id=None (no invented rule_id)
    ml_dr = _make_detection_result(
        detector_type=DetectorTypeEnum.ML_ANOMALY,
        detector_id="ml-iforest-dns-v1",
        confidence=0.88,
        rule_metadata={},
    )
    ml_candidate = detection_result_to_alert_candidate(ml_dr)
    assert ml_candidate.model_id == "ml-iforest-dns-v1"
    assert ml_candidate.rule_id is None
    assert ml_candidate.confidence == 0.88


def test_severity_semantics_ordering_and_eligibility_threshold_policy() -> None:
    assert SEVERITY_LEVEL_LABELS == {
        1: "informational",
        2: "low",
        3: "medium",
        4: "high",
        5: "critical",
    }
    assert (
        SIGMA_LEVEL_TO_SEVERITY["informational"]
        < SIGMA_LEVEL_TO_SEVERITY["low"]
        < SIGMA_LEVEL_TO_SEVERITY["medium"]
        < SIGMA_LEVEL_TO_SEVERITY["high"]
        < SIGMA_LEVEL_TO_SEVERITY["critical"]
    )
    assert DEFAULT_MIN_SEVERITY_TO_ALERT == 2

    info_dr = _make_detection_result(severity=1)
    low_dr = _make_detection_result(severity=2)

    # Under recommended default policy (min=2), severity=1 stays preserved in DetectionResults without emitting Alert
    info_decision = evaluate_alert_eligibility(info_dr)
    assert info_decision.eligible is False
    assert info_decision.reason == "below_min_severity"
    assert info_decision.preserve_detection_result is True
    assert info_decision.severity == 1
    assert info_decision.candidate is None

    # Explicit min_severity_to_alert=1 policy override allows informational alerts cleanly
    info_opt_in = evaluate_alert_eligibility(info_dr, min_severity_to_alert=1)
    assert info_opt_in.eligible is True
    assert info_opt_in.candidate is not None
    assert info_opt_in.candidate.severity == 1

    low_decision = evaluate_alert_eligibility(low_dr)
    assert low_decision.eligible is True
    assert low_decision.candidate is not None

    for bad_sev in (0, -1, 6, True, False, "high", None):
        with pytest.raises(AlertMappingValidationError):
            validate_alert_severity(bad_sev)


def test_host_validation_precedence_sentinels_and_conflicts() -> None:
    # Valid uppercase + trailing dot + outer whitespace canonicalization
    res_valid = resolve_alert_source_host(
        normalized_host="  WEB-01.Corp.Local.  ",
        source_event_ref_host="web-01.corp.local",
    )
    assert res_valid.canonical_host == "web-01.corp.local"
    assert res_valid.source_used == "normalized_event.host"
    assert res_valid.conflict_detected is False

    # Missing / None / sentinel NormalizedEvent host falls back safely to valid source_event_ref.host
    for fallback_trigger in (None, "", "   ", "unknown", "UNKNOWN", "-", "(empty)", "null", "N/A"):
        res_fb = resolve_alert_source_host(
            normalized_host=fallback_trigger,
            source_event_ref_host="APP-02.Corp.Local",
        )
        assert res_fb.canonical_host == "app-02.corp.local"
        assert res_fb.source_used == "source_event_ref.host"

    # Conflicting valid normalized_event.host vs source_event_ref.host
    res_conflict = resolve_alert_source_host(
        normalized_host="web-01.corp.local",
        source_event_ref_host="db-02.corp.local",
        strict_conflict=False,
    )
    assert res_conflict.canonical_host == "web-01.corp.local"
    assert res_conflict.conflict_detected is True
    assert res_conflict.normalized_host_candidate == "web-01.corp.local"
    assert res_conflict.source_ref_host_candidate == "db-02.corp.local"

    with pytest.raises(AlertHostConflictError):
        resolve_alert_source_host(
            normalized_host="web-01.corp.local",
            source_event_ref_host="db-02.corp.local",
            strict_conflict=True,
        )

    # All invalid/missing/null/sentinel hosts when no valid fallback exists MUST fail closed (never fabricate)
    for bad_host in (None, "", "   ", "null", "none", "unknown", "UNKNOWN", "-", "(empty)", "n/a", "unset", "bad host", "bad|host"):
        with pytest.raises(AlertContractValidationError):
            resolve_alert_source_host(normalized_host=bad_host, source_event_ref_host=bad_host)


def test_timestamp_validation_precedence_offsets_and_boundaries() -> None:
    dr_utc = _make_detection_result(ts="2026-12-05T14:04:59Z")
    dr_ist = _make_detection_result(
        detection_id=dr_utc.detection_id,
        source_event_id=dr_utc.source_event_id,
        ts="2026-12-05T19:34:59+05:30",
    )
    dr_next_bucket = _make_detection_result(
        detection_id=dr_utc.detection_id,
        source_event_id=dr_utc.source_event_id,
        ts="2026-12-05T14:05:00Z",
    )

    cand_utc = detection_result_to_alert_candidate(dr_utc)
    cand_ist = detection_result_to_alert_candidate(dr_ist)
    cand_next = detection_result_to_alert_candidate(dr_next_bucket)

    assert cand_utc.event_timestamp == "2026-12-05T14:04:59.000Z"
    assert cand_ist.event_timestamp == "2026-12-05T14:04:59.000Z"
    assert cand_utc.event_epoch_seconds == cand_ist.event_epoch_seconds
    assert cand_utc.dedup_bucket + 1 == cand_next.dedup_bucket
    assert cand_utc.dedup_hash == cand_ist.dedup_hash
    assert cand_utc.dedup_hash != cand_next.dedup_hash

    expected_concat_hash = hashlib.sha256(
        f"6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001wkst-01.corp.local{cand_utc.dedup_bucket}".encode("utf-8")
    ).hexdigest()
    assert cand_utc.dedup_hash == expected_concat_hash

    # Missing source_event_ref timestamp falls back to created_at cleanly
    dr_fallback_created = DetectionResultRecord(
        detection_id=str(uuid.uuid4()),
        normalized_event_row_id=1,
        source_event_id=str(uuid.uuid4()),
        ingestion_id=str(uuid.uuid4()),
        source_event_ref={"event_id": str(uuid.uuid4()), "host": "wkst-01.corp.local"},
        event_timestamp=None,
        detector_type=DetectorTypeEnum.RULE_SIGMA.value,
        detector_id="6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001",
        detector_version="1.0.0",
        severity=4,
        confidence=1.0,
        matched_indicators=[],
        evidence=[],
        mitre_tactics=[],
        mitre_techniques=[],
        rule_metadata={"logsource": {"product": "windows", "category": "process_creation"}},
        created_at=datetime(2026, 12, 5, 14, 2, 0, tzinfo=timezone.utc),
    )
    dr_fallback_created.source_event_ref["event_id"] = dr_fallback_created.source_event_id
    cand_fb = detection_result_to_alert_candidate(dr_fallback_created)
    assert cand_fb.event_timestamp == "2026-12-05T14:02:00.000Z"

    # Naive or malformed timestamps rejected loudly without assuming UTC or epoch 0
    for bad_ts in ("2026-12-05T14:02:00", "not-a-timestamp", "1969-12-31T23:59:59Z"):
        dr_bad = _make_detection_result(ts=bad_ts)
        with pytest.raises(AlertContractValidationError):
            detection_result_to_alert_candidate(dr_bad)


def test_detection_replay_idempotency_redis_failure_rollback_and_cache_repair() -> None:
    fake_now = [1000.0]
    cache = InMemoryDedupRedisCache(clock=lambda: fake_now[0])
    store = InMemoryDurableAlertStore()
    coordinator = AlertDeduplicationCoordinator(store=store, cache=cache)

    dr1 = _make_detection_result(ts="2026-12-05T14:00:10Z", severity=3)

    # Scenario 1: Same DetectionResult processed once
    out1 = coordinator.process_detection(dr1)
    assert out1.outcome_status == "created"
    assert out1.created_new is True
    assert out1.idempotent_replay is False
    assert out1.warmed_cache is True
    assert out1.alert is not None
    assert out1.alert.detection_count == 1
    assert cache.get_recorded_ttl(f"{ALERT_DEDUP_REDIS_KEY_PREFIX}{out1.alert.dedup_hash}") == 300

    # Scenario 2: Identical DetectionResult processed twice -> strictly idempotent (count stays 1)
    out2 = coordinator.process_detection(dr1)
    assert out2.outcome_status == "idempotent_replay"
    assert out2.idempotent_replay is True
    assert out2.created_new is False
    assert out2.incremented_count is False
    assert out2.alert is not None
    assert out2.alert.alert_id == out1.alert.alert_id
    assert out2.alert.detection_count == 1

    # Scenario 3: Distinct DetectionResult in same bucket & higher severity -> increments count and escalates max severity
    dr2 = _make_detection_result(ts="2026-12-05T14:02:30Z", severity=5)
    out3 = coordinator.process_detection(dr2)
    assert out3.outcome_status == "deduplicated"
    assert out3.cache_hit is True
    assert out3.alert is not None
    assert out3.alert.alert_id == out1.alert.alert_id
    assert out3.alert.detection_count == 2
    assert out3.alert.severity == 5
    assert set(out3.alert.detection_result_ids) == {dr1.detection_id, dr2.detection_id}

    # Scenario 4: Worker retry after partial failure (Redis SET fails right after DB commit)
    dr3 = _make_detection_result(ts="2026-12-05T14:03:00Z", severity=4)
    cache.flush()  # force cold cache + fail SET EX
    cache.fail_on_next_set = True
    out4 = coordinator.process_detection(dr3)
    assert out4.outcome_status == "deduplicated"
    assert out4.redis_unavailable is True
    assert out4.warmed_cache is False
    assert out4.alert is not None
    assert out4.alert.detection_count == 3
    # Worker retries dr3 -> DB UNIQUE(detection_result_id) prevents double count AND repairs Redis
    out4_retry = coordinator.process_detection(dr3)
    assert out4_retry.outcome_status == "idempotent_replay"
    assert out4_retry.alert is not None
    assert out4_retry.alert.detection_count == 3
    assert out4_retry.warmed_cache is True

    # Scenario 5: Redis unavailable completely -> DB UNIQUE(dedup_hash) & UNIQUE(detection_result_id) still hold
    cache.available = False
    dr4 = _make_detection_result(ts="2026-12-05T14:04:00Z", severity=3)
    out5 = coordinator.process_detection(dr4)
    assert out5.redis_unavailable is True
    assert out5.outcome_status == "deduplicated"
    assert out5.alert is not None
    assert out5.alert.detection_count == 4
    out5_replay = coordinator.process_detection(dr4)
    assert out5_replay.idempotent_replay is True
    assert out5_replay.alert is not None
    assert out5_replay.alert.detection_count == 4
    cache.available = True

    # Scenario 6: DB transaction rollback before commit -> zero partial mutation & no stale cache -> retry creates cleanly
    dr_rollback = _make_detection_result(host="db-rollback-01.corp.local", ts="2026-12-05T14:00:00Z")
    store.fail_before_commit_count = 1
    with pytest.raises(SimulatedTransactionError):
        coordinator.process_detection(dr_rollback)
    rb_hash = compute_alert_dedup_hash(
        detector_id=dr_rollback.detector_id,
        host="db-rollback-01.corp.local",
        timestamp="2026-12-05T14:00:00Z",
    )
    assert cache.get_alert_id(f"{ALERT_DEDUP_REDIS_KEY_PREFIX}{rb_hash}") is None
    assert rb_hash not in store.alert_id_by_dedup_hash

    out_rb_retry = coordinator.process_detection(dr_rollback)
    assert out_rb_retry.outcome_status == "created"
    assert out_rb_retry.alert is not None
    assert out_rb_retry.alert.detection_count == 1

    # Scenario 7: Redis mapping exists (stale alert_id), but DB record is missing -> repairs Redis cleanly
    stale_hash = compute_alert_dedup_hash(
        detector_id="6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001",
        host="stale-cache-01.corp.local",
        timestamp="2026-12-05T14:00:00Z",
    )
    stale_redis_key = f"{ALERT_DEDUP_REDIS_KEY_PREFIX}{stale_hash}"
    stale_fake_id = str(uuid.uuid4())
    cache.set_alert_id(stale_redis_key, stale_fake_id, ttl_seconds=300)
    dr_stale = _make_detection_result(host="stale-cache-01.corp.local", ts="2026-12-05T14:01:00Z")
    out_stale = coordinator.process_detection(dr_stale)
    assert out_stale.cache_hit is True
    assert out_stale.created_new is True
    assert out_stale.repaired_stale_cache is True
    assert out_stale.warmed_cache is True
    assert out_stale.alert is not None
    assert out_stale.alert.alert_id != stale_fake_id
    assert cache.get_alert_id(stale_redis_key) == out_stale.alert.alert_id

    # Scenario 8: DB record exists, Redis mapping expired (TTL=300s) -> DB deduplicates & re-warms Redis
    fake_now[0] += 305.0
    assert cache.get_alert_id(stale_redis_key) is None
    dr_cold_hit = _make_detection_result(host="stale-cache-01.corp.local", ts="2026-12-05T14:02:00Z")
    out_cold = coordinator.process_detection(dr_cold_hit)
    assert out_cold.cache_hit is False
    assert out_cold.outcome_status == "deduplicated"
    assert out_cold.warmed_cache is True
    assert out_cold.alert is not None
    assert out_cold.alert.alert_id == out_stale.alert.alert_id
    assert out_cold.alert.detection_count == 2
    assert cache.get_alert_id(stale_redis_key) == out_stale.alert.alert_id


def test_concurrent_same_and_distinct_detection_processing() -> None:
    cache = InMemoryDedupRedisCache()
    store = InMemoryDurableAlertStore()
    coordinator = AlertDeduplicationCoordinator(store=store, cache=cache)

    # 1. Identical DetectionResult replayed concurrently across async tasks -> 1 Alert, detection_count == 1
    same_dr = _make_detection_result(host="conc-01.corp.local", ts="2026-12-05T14:10:00Z")

    async def _run_same_async() -> list[str]:
        outcomes = await asyncio.gather(
            *[coordinator.process_detection_async(same_dr) for _ in range(12)]
        )
        return [o.outcome_status for o in outcomes]

    statuses = asyncio.run(_run_same_async())
    assert statuses.count("created") == 1
    assert statuses.count("idempotent_replay") == 11
    assert len(store.alerts_by_id) == 1
    only_alert = next(iter(store.alerts_by_id.values()))
    assert only_alert.detection_count == 1

    # 2. 8 distinct DetectionResults in the same bucket submitted concurrently across threads -> 1 Alert, detection_count == 8
    distinct_drs = [
        _make_detection_result(
            host="conc-02.corp.local",
            ts="2026-12-05T14:11:00Z",
            severity=(i % 4) + 2,
        )
        for i in range(8)
    ]
    with ThreadPoolExecutor(max_workers=8) as pool:
        thread_outcomes = list(pool.map(coordinator.process_detection, distinct_drs))

    created_count = sum(1 for o in thread_outcomes if o.created_new)
    dedup_count = sum(1 for o in thread_outcomes if o.incremented_count)
    assert created_count == 1
    assert dedup_count == 7
    alert_ids = {o.alert.alert_id for o in thread_outcomes if o.alert is not None}
    assert len(alert_ids) == 1
    conc2_alert = store.alerts_by_id[next(iter(alert_ids))]
    assert conc2_alert.detection_count == 8
    assert conc2_alert.severity == 5
    assert len(conc2_alert.detection_result_ids) == 8
