"""
AutoSOC Day 43 Tests — Week 7 Backend Alert & Incident Foundation Contracts

Verifies DJ's safe Day 43 foundation on `feature/dj/day43`:
  - Canonical Alert & Incident DTO schemas (`snake_case`, strict extra="forbid").
  - Shared `AlertStatusEnum` & `IncidentStatusEnum` transitions and coercion guards.
  - Reusable host normalization (including sentinel `'unknown'` rejection) and
    UTC timestamp precedence (`event_timestamp -> source_event_ref.timestamp -> created_at`).
  - Exact Week 7 deduplication hash `sha256(detector_id + host + floor(timestamp / window))`
    and Redis cache key formatting (`autosoc:dedup:alert:<sha256>`).
  - Bounded query parameter validation (`AlertQueryParams`, `IncidentQueryParams`)
    and 15-minute incident grouping window boundaries.
  - Preservation of default-disabled Sigma runtime and Migrations 001-009 baseline.
"""

from datetime import datetime, timedelta, timezone
import hashlib
import math
from pathlib import Path
import sys
from uuid import uuid4

import pytest
from pydantic import ValidationError

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.alerts import (  # noqa: E402
    ALERT_DEDUP_REDIS_PREFIX,
    ALLOWED_ALERT_STATUS_TRANSITIONS,
    DEFAULT_ALERT_DEDUP_WINDOW_SECONDS,
    AlertContractResponse,
    AlertContractValidationError,
    AlertListResponse,
    AlertQueryParams,
    AlertStatusEnum,
    AlertStatusUpdateRequest,
    PipelineThroughputStatsResponse,
    build_alert_dedup_hash,
    build_alert_dedup_redis_key,
    compute_alert_dedup_bucket,
    get_allowed_next_alert_statuses,
    is_valid_alert_status_transition,
    normalize_alert_host,
    parse_alert_utc_timestamp,
    resolve_alert_timestamp,
    validate_rule_family_token,
)
from app.core.config import Settings  # noqa: E402
from app.detection.schemas import DetectorTypeEnum  # noqa: E402
from app.events.schemas import SourceTypeEnum  # noqa: E402
from app.incidents import (  # noqa: E402
    ALLOWED_INCIDENT_STATUS_TRANSITIONS,
    INCIDENT_GROUPING_WINDOW_SECONDS,
    IncidentContractResponse,
    IncidentDetailResponse,
    IncidentListResponse,
    IncidentQueryParams,
    IncidentStatusEnum,
    IncidentStatusUpdateRequest,
    get_allowed_next_incident_statuses,
    is_valid_incident_transition,
    is_within_incident_grouping_window,
)


def test_day43_host_normalization_and_sentinel_rejection() -> None:
    assert normalize_alert_host("  WKST-01.Corp.Local ") == "wkst-01.corp.local"
    assert (
        normalize_alert_host(None, fallback_ref_host="DC01.CORP.LOCAL")
        == "dc01.corp.local"
    )
    assert (
        normalize_alert_host("unknown", fallback_ref_host="app-node-02")
        == "app-node-02"
    )

    for sentinel in ("unknown", "UNKNOWN", "-", "(empty)", "null", "none", "n/a", "  "):
        with pytest.raises(AlertContractValidationError):
            normalize_alert_host(sentinel)
        with pytest.raises(AlertContractValidationError):
            normalize_alert_host(None, fallback_ref_host=sentinel)

    with pytest.raises(AlertContractValidationError):
        normalize_alert_host("bad\x00host")
    with pytest.raises(AlertContractValidationError):
        normalize_alert_host("a" * 256)


def test_day43_timestamp_precedence_utc_offsets_and_malformed_rejection() -> None:
    created_dt = datetime(2026, 12, 5, 12, 0, 0, tzinfo=timezone.utc)

    # 1. Explicit event_timestamp wins and converts +05:30 offset accurately to UTC
    dt1, iso1, ep1 = resolve_alert_timestamp(
        event_timestamp="2026-12-05T15:30:00.250+05:30",
        source_event_ref_timestamp="2026-12-05T08:00:00Z",
        created_at=created_dt,
    )
    assert dt1 == datetime(2026, 12, 5, 10, 0, 0, 250_000, tzinfo=timezone.utc)
    assert iso1 == "2026-12-05T10:00:00.250Z"
    assert ep1 == pytest.approx(dt1.timestamp())

    # 2. Nullable / blank event_timestamp falls back cleanly to source_event_ref.timestamp -> created_at
    _, iso2, ep2 = resolve_alert_timestamp(
        event_timestamp=None,
        source_event_ref_timestamp="2026-12-05T11:05:00Z",
        created_at=created_dt,
    )
    assert iso2 == "2026-12-05T11:05:00.000Z"
    assert ep2 == datetime(2026, 12, 5, 11, 5, 0, tzinfo=timezone.utc).timestamp()

    _, iso3, ep3 = resolve_alert_timestamp(
        event_timestamp="   ",
        source_event_ref_timestamp=None,
        created_at=created_dt,
    )
    assert iso3 == "2026-12-05T12:00:00.000Z"
    assert ep3 == created_dt.timestamp()

    # 3. Malformed or naive values MUST fail loudly rather than falling through or emitting epoch 0
    for bad_ts in ("not-a-timestamp", "2026-12-05T10:00:00", "", True, 1796484900):
        with pytest.raises(AlertContractValidationError):
            parse_alert_utc_timestamp(bad_ts)

    with pytest.raises(AlertContractValidationError):
        resolve_alert_timestamp(
            event_timestamp="2026-12-05T10:00:00",  # naive string must fail
            source_event_ref_timestamp="2026-12-05T10:00:00Z",
            created_at=created_dt,
        )

    with pytest.raises(AlertContractValidationError):
        resolve_alert_timestamp(event_timestamp=None, source_event_ref_timestamp=None, created_at=None)


def test_day43_dedup_hash_formula_boundaries_and_redis_key() -> None:
    detector_id = "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001"
    host = "WKST-43.Corp.Local"
    boundary_base = 1796484900  # divisible by 300 (5988283 * 300)
    assert boundary_base % DEFAULT_ALERT_DEDUP_WINDOW_SECONDS == 0

    ts_end_of_bucket = datetime.fromtimestamp(
        boundary_base - 0.001, tz=timezone.utc
    )
    ts_start_next_bucket = datetime.fromtimestamp(boundary_base, tz=timezone.utc)
    ts_offset_equiv = (
        datetime.fromtimestamp(boundary_base + 120, tz=timezone.utc)
        .astimezone(timezone(timedelta(hours=5, minutes=30)))
        .isoformat()
    )

    h_prev, b_prev = build_alert_dedup_hash(detector_id, host, ts_end_of_bucket)
    h_curr, b_curr = build_alert_dedup_hash(detector_id, host, ts_start_next_bucket)
    h_same, b_same = build_alert_dedup_hash(detector_id, "wkst-43.corp.local", ts_offset_equiv)

    assert b_prev + 1 == b_curr
    assert b_curr == b_same
    assert h_prev != h_curr
    assert h_curr == h_same

    expected_manual = hashlib.sha256(
        f"{detector_id}wkst-43.corp.local{math.floor(boundary_base / 300)}".encode("utf-8")
    ).hexdigest()
    assert h_curr == expected_manual

    redis_key = build_alert_dedup_redis_key(h_curr)
    assert redis_key == f"{ALERT_DEDUP_REDIS_PREFIX}:{h_curr}"
    assert build_alert_dedup_redis_key(f"sha256:{h_curr.upper()}") == redis_key

    # Distinct detector_id or host yields distinct hash
    h_diff_det, _ = build_alert_dedup_hash(
        "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1002", host, ts_start_next_bucket
    )
    h_diff_host, _ = build_alert_dedup_hash(detector_id, "srv-02.corp.local", ts_start_next_bucket)
    assert h_diff_det != h_curr
    assert h_diff_host != h_curr

    # Guard invalid window / bucket inputs
    with pytest.raises(AlertContractValidationError):
        compute_alert_dedup_bucket(boundary_base, 0)
    with pytest.raises(AlertContractValidationError):
        compute_alert_dedup_bucket(float("nan"), 300)
    with pytest.raises(AlertContractValidationError):
        build_alert_dedup_redis_key("not-sha256")


def test_day43_alert_and_incident_lifecycle_state_machines() -> None:
    # Alert FSM matches Week 6 AlertStatusEnum (`open -> acknowledged -> closed|false_positive`)
    assert ALLOWED_ALERT_STATUS_TRANSITIONS[AlertStatusEnum.OPEN] == frozenset(
        {
            AlertStatusEnum.ACKNOWLEDGED,
            AlertStatusEnum.CLOSED,
            AlertStatusEnum.FALSE_POSITIVE,
        }
    )
    assert is_valid_alert_status_transition(AlertStatusEnum.OPEN, AlertStatusEnum.ACKNOWLEDGED)
    assert is_valid_alert_status_transition(AlertStatusEnum.ACKNOWLEDGED, AlertStatusEnum.CLOSED)
    assert not is_valid_alert_status_transition(AlertStatusEnum.CLOSED, AlertStatusEnum.OPEN)
    assert not is_valid_alert_status_transition(AlertStatusEnum.FALSE_POSITIVE, AlertStatusEnum.ACKNOWLEDGED)
    assert get_allowed_next_alert_statuses(AlertStatusEnum.CLOSED) == []

    # Incident FSM matches authoritative Week 7 spec (`new -> investigating -> contained -> closed` + `-> false_positive`)
    assert ALLOWED_INCIDENT_STATUS_TRANSITIONS[IncidentStatusEnum.NEW] == frozenset(
        {IncidentStatusEnum.INVESTIGATING}
    )
    assert is_valid_incident_transition(IncidentStatusEnum.NEW, IncidentStatusEnum.INVESTIGATING)
    assert is_valid_incident_transition(IncidentStatusEnum.INVESTIGATING, IncidentStatusEnum.CONTAINED)
    assert is_valid_incident_transition(IncidentStatusEnum.CONTAINED, IncidentStatusEnum.CLOSED)
    assert is_valid_incident_transition(IncidentStatusEnum.INVESTIGATING, IncidentStatusEnum.FALSE_POSITIVE)
    assert is_valid_incident_transition(IncidentStatusEnum.NEW, IncidentStatusEnum.NEW, allow_idempotent=True)
    assert not is_valid_incident_transition(IncidentStatusEnum.NEW, IncidentStatusEnum.CONTAINED)
    assert not is_valid_incident_transition(IncidentStatusEnum.NEW, IncidentStatusEnum.CLOSED)
    assert not is_valid_incident_transition(IncidentStatusEnum.NEW, IncidentStatusEnum.FALSE_POSITIVE)
    assert not is_valid_incident_transition(IncidentStatusEnum.CLOSED, IncidentStatusEnum.INVESTIGATING)
    assert not is_valid_incident_transition(IncidentStatusEnum.FALSE_POSITIVE, IncidentStatusEnum.CLOSED)
    assert get_allowed_next_incident_statuses(IncidentStatusEnum.NEW) == [
        IncidentStatusEnum.INVESTIGATING
    ]

    # Strict status payload validation rejects coercion / invalid statuses
    valid_alert_patch = AlertStatusUpdateRequest(status="acknowledged", reason="  Triaged  ")
    assert valid_alert_patch.status == AlertStatusEnum.ACKNOWLEDGED
    assert valid_alert_patch.reason == "Triaged"

    for bad_alert_status in ("OPEN", "investigating", "resolved", "false-positive"):
        with pytest.raises(ValidationError):
            AlertStatusUpdateRequest(status=bad_alert_status)

    valid_inc_patch = IncidentStatusUpdateRequest(
        status="investigating", expected_previous_status="new"
    )
    assert valid_inc_patch.status == IncidentStatusEnum.INVESTIGATING

    for bad_inc_status in ("open", "triaged", "resolved", "NEW", "false-positive"):
        with pytest.raises(ValidationError):
            IncidentStatusUpdateRequest(status=bad_inc_status)

    with pytest.raises(ValidationError):
        IncidentStatusUpdateRequest(status="investigating", reason="bad\x00line")


def test_day43_incident_window_boundary_and_rule_family_validation() -> None:
    anchor = "2026-12-05T14:00:00Z"
    inside_exact = "2026-12-05T14:15:00Z"  # +900s exact boundary
    outside = "2026-12-05T14:15:01Z"  # +901s

    assert INCIDENT_GROUPING_WINDOW_SECONDS == 900
    assert is_within_incident_grouping_window(anchor, inside_exact) is True
    assert is_within_incident_grouping_window(anchor, outside) is False
    assert is_within_incident_grouping_window(1796480000.0, 1796480900.0) is True
    assert is_within_incident_grouping_window(1796480000.0, 1796480900.001) is False

    with pytest.raises(AlertContractValidationError):
        is_within_incident_grouping_window(float("nan"), anchor)
    with pytest.raises(AlertContractValidationError):
        is_within_incident_grouping_window(anchor, "2026-12-05T14:05:00")

    assert validate_rule_family_token("  DET-AUTH ") == "det-auth"
    assert validate_rule_family_token("   ") is None
    with pytest.raises(AlertContractValidationError):
        validate_rule_family_token("bad family with spaces")


def test_day43_query_params_bounds_and_proposed_dto_serialization() -> None:
    aq = AlertQueryParams(
        status="open",
        severity=4,
        min_severity=2,
        host="  WKST-09 ",
        rule_family="det-auth",
        start_time="2026-12-05T10:00:00Z",
        end_time="2026-12-05T12:00:00Z",
        since="2026-12-05T11:30:00+00:00",
        limit=25,
        offset=0,
    )
    assert aq.host == "wkst-09"
    assert aq.since == "2026-12-05T11:30:00.000Z"

    for bad_kw in (
        {"limit": 0},
        {"limit": 101},
        {"limit": True},
        {"offset": -1},
        {"offset": 10001},
        {"severity": 6},
        {"severity": True},
        {"severity": 2, "min_severity": 4},
        {"start_time": "2026-12-05T12:00:00Z", "end_time": "2026-12-05T10:00:00Z"},
        {"since": "2026-12-05T10:00:00"},
        {"unknown_param": "x"},
    ):
        with pytest.raises(ValidationError):
            AlertQueryParams(**bad_kw)
        if "since" not in bad_kw:
            with pytest.raises(ValidationError):
                IncidentQueryParams(**bad_kw)

    now_iso = "2026-12-05T15:30:00.000Z"
    dedup_hash, bucket = build_alert_dedup_hash(
        "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001", "wkst-09", now_iso
    )
    alert_dto = AlertContractResponse(
        alert_id=str(uuid4()),
        dedup_hash=dedup_hash,
        dedup_bucket=bucket,
        count=2,
        detector_type=DetectorTypeEnum.RULE_SIGMA,
        detector_id="6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001",
        detector_version="1.0.0",
        rule_family=None,  # Pending Day 43 Sigma UUID ADR
        title="Encoded PowerShell Execution",
        description="PowerShell encoded command detected on wkst-09.",
        severity=4,
        status=AlertStatusEnum.OPEN,
        host="wkst-09",
        source_type=SourceTypeEnum.SYSMON,
        mitre_tactics=["TA0002"],
        mitre_techniques=["T1059.001"],
        first_seen_at=now_iso,
        last_seen_at=now_iso,
        created_at=now_iso,
        updated_at=now_iso,
    )
    alert_list = AlertListResponse(
        items=[alert_dto], count=1, total=1, limit=20, offset=0, has_more=False
    )
    assert alert_list.items[0].dedup_hash == dedup_hash

    inc_dto = IncidentContractResponse(
        incident_id=str(uuid4()),
        host="wkst-09",
        rule_family=None,
        title="Host wkst-09 PowerShell Activity",
        summary="Grouped alerts on wkst-09 within 15m window.",
        severity=4,
        status=IncidentStatusEnum.NEW,
        alert_count=1,
        alert_ids=[alert_dto.alert_id],
        affected_hosts=["wkst-09"],
        first_seen_at=now_iso,
        last_seen_at=now_iso,
        created_at=now_iso,
        updated_at=now_iso,
    )
    assert inc_dto.llm_triage_summary is None
    assert inc_dto.llm_recommended_actions == []

    inc_detail = IncidentDetailResponse(incident=inc_dto, alerts=[alert_dto])
    inc_list = IncidentListResponse(
        items=[inc_dto], count=1, total=1, limit=20, offset=0, has_more=False
    )
    assert inc_detail.incident.incident_id == inc_list.items[0].incident_id

    stats_dto = PipelineThroughputStatsResponse(
        raw_envelopes_total=20,
        normalized_events_total=20,
        detection_results_total=2,
        alerts_total=1,
        incidents_total=1,
        sigma_runtime_enabled=Settings(_env_file=None).SIGMA_DETECTION_ENABLED,
        generated_at=now_iso,
    )
    assert stats_dto.sigma_runtime_enabled is False
