"""
AutoSOC Week 7 Day 43 — Canonical Contract, Normalization, and Dedup Unit Tests

Tests safe Day 43 foundational contracts without requiring speculative SQL migrations,
mounted Week 7 HTTP routes, WebSocket runtime, or alert/incident persistence loops:
  - Proposed Alert & Incident DTO validation, strict bounds, extra-forbid, bool rejection
  - Alert & Incident finite-state-machine transitions and strict lowercase coercion rejection
  - Host & detector_id canonical normalization and sentinel rejection (incl. "unknown")
  - Strict UTC epoch timestamp parsing & explicit caller-ordered resolution
  - Exact sha256(detector_id + host + floor(ts / dedup_window_seconds)) math & boundaries
  - Non-regression of Week 6 schemas, disabled-by-default Sigma config, and FastAPI routes
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import math
from pathlib import Path
import sys
import uuid

from pydantic import ValidationError
import pytest

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.alerts import (
    ALERT_ALLOWED_TRANSITIONS,
    ALERT_DEDUP_REDIS_KEY_PREFIX,
    DEFAULT_ALERT_DEDUP_WINDOW_SECONDS,
    AlertContractValidationError,
    AlertDedupInput,
    AlertDetailResponse,
    AlertListResponse,
    AlertQueryParams,
    AlertResponse,
    AlertSortFieldEnum,
    AlertStatusEnum,
    AlertStatusUpdateRequest,
    PipelineStatsResponse,
    build_alert_dedup_redis_key,
    compute_alert_dedup_bucket,
    compute_alert_dedup_hash,
    get_allowed_alert_next_statuses,
    is_valid_alert_transition,
    normalize_alert_host,
    normalize_canonical_detector_id,
    parse_utc_epoch_seconds,
    resolve_detection_timestamp_strict,
)
from app.core.config import Settings
from app.detection.contracts import ALLOWED_STATUS_TRANSITIONS, DetectionStatusEnum
from app.detection.schemas import (
    Alert as LegacyDetectionAlert,
    AlertStatusEnum as DetectionSchemasAlertStatusEnum,
    DetectionResult,
    DetectorTypeEnum,
    EvidenceItem,
    SourceEventRef,
)
from app.incidents import (
    INCIDENT_ALLOWED_TRANSITIONS,
    INCIDENT_GROUPING_WINDOW_SECONDS,
    IncidentDetailResponse,
    IncidentListResponse,
    IncidentQueryParams,
    IncidentResponse,
    IncidentSortFieldEnum,
    IncidentStatusEnum,
    IncidentStatusUpdateRequest,
    get_allowed_incident_next_statuses,
    is_valid_incident_transition,
)
import main as autosoc_main


# ---------------------------------------------------------------------------
# 1. Host & Detector ID Canonical Normalization Tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw_host", "expected"),
    [
        ("WEB-01", "web-01"),
        ("  api-edge-02.corp.local.  ", "api-edge-02.corp.local"),
        ("localhost", "localhost"),
        ("10.20.30.40", "10.20.30.40"),
    ],
)
def test_normalize_alert_host_accepts_and_canonicalizes_valid_hosts(
    raw_host: str, expected: str
) -> None:
    assert normalize_alert_host(raw_host) == expected


@pytest.mark.parametrize(
    "bad_host",
    [
        None,
        123,
        "",
        "   ",
        ".",
        "web 01",
        "web\n01",
        "web\x00host",
        "web|01",
        "a" * 256,
        "-",
        "(empty)",
        "null",
        "None",
        "N/A",
        "unknown",
        "UNKNOWN",
    ],
)
def test_normalize_alert_host_rejects_empty_invalid_and_sentinels_by_default(
    bad_host: object,
) -> None:
    with pytest.raises(AlertContractValidationError):
        normalize_alert_host(bad_host)


def test_normalize_alert_host_explicit_unknown_sentinel_opt_in() -> None:
    assert normalize_alert_host(" UNKNOWN ", allow_unknown_sentinel=True) == "unknown"
    # Even with allow_unknown_sentinel=True, other placeholders remain rejected
    for placeholder in ("-", "(empty)", "null", "n/a"):
        with pytest.raises(AlertContractValidationError):
            normalize_alert_host(placeholder, allow_unknown_sentinel=True)


@pytest.mark.parametrize(
    ("raw_id", "expected"),
    [
        ("DET-AUTH-001", "DET-AUTH-001"),
        ("  DET-AUTH-001  ", "DET-AUTH-001"),
        ("sigma.win_logon_brute:v1", "sigma.win_logon_brute:v1"),
        (
            "6D4A8E21-8F2C-4A12-B3D1-112233445566",
            "6d4a8e21-8f2c-4a12-b3d1-112233445566",
        ),
    ],
)
def test_normalize_canonical_detector_id_valid(raw_id: str, expected: str) -> None:
    assert normalize_canonical_detector_id(raw_id) == expected


@pytest.mark.parametrize(
    "bad_detector_id",
    [
        None,
        "",
        "   ",
        "-leading-dash",
        "rule|pipe",
        "rule space",
        "det\x0001",
        "x" * 129,
    ],
)
def test_normalize_canonical_detector_id_rejects_invalid(
    bad_detector_id: object,
) -> None:
    with pytest.raises(AlertContractValidationError):
        normalize_canonical_detector_id(bad_detector_id)


# ---------------------------------------------------------------------------
# 2. Timestamp Parsing & Explicit Caller-Ordered Resolution Tests
# ---------------------------------------------------------------------------


def test_parse_utc_epoch_seconds_equivalent_timezones() -> None:
    epoch_z = parse_utc_epoch_seconds("2026-06-15T10:02:30Z")
    epoch_offset = parse_utc_epoch_seconds("2026-06-15T15:32:30+05:30")
    dt_obj = datetime(2026, 6, 15, 10, 2, 30, tzinfo=timezone.utc)
    assert epoch_z == pytest.approx(epoch_offset)
    assert epoch_z == pytest.approx(dt_obj.timestamp())


@pytest.mark.parametrize(
    "bad_ts",
    [
        None,
        True,
        1781517750,
        1781517750.0,
        "",
        "   ",
        "2026-06-15T10:02:30",  # naive string
        datetime(2026, 6, 15, 10, 2, 30),  # naive datetime
        "not-a-timestamp",
        "2026-06-15T10:02:30\x00Z",
        "1969-12-31T23:59:59Z",  # negative pre-epoch
    ],
)
def test_parse_utc_epoch_seconds_rejects_missing_naive_and_invalid(
    bad_ts: object,
) -> None:
    with pytest.raises(AlertContractValidationError):
        parse_utc_epoch_seconds(bad_ts)


def test_resolve_detection_timestamp_strict_obeys_caller_order_without_silent_defaults() -> None:
    source, iso_ts, epoch = resolve_detection_timestamp_strict(
        [
            ("detection_results.event_timestamp", None),
            ("normalized_events.event_timestamp", "   "),
            ("normalized_events.ingest_time", "2026-06-15T15:32:00+05:30"),
            ("detection_results.created_at", "2026-06-15T11:00:00Z"),
        ]
    )
    assert source == "normalized_events.ingest_time"
    assert iso_ts == "2026-06-15T10:02:00.000Z"
    assert epoch == pytest.approx(parse_utc_epoch_seconds("2026-06-15T10:02:00Z"))


def test_resolve_detection_timestamp_strict_fails_fast_on_malformed_first_present() -> None:
    with pytest.raises(AlertContractValidationError, match="naive-candidate"):
        resolve_detection_timestamp_strict(
            [
                ("naive-candidate", "2026-06-15T10:00:00"),
                ("valid-fallback", "2026-06-15T10:00:00Z"),
            ]
        )
    with pytest.raises(AlertContractValidationError):
        resolve_detection_timestamp_strict([])
    with pytest.raises(AlertContractValidationError):
        resolve_detection_timestamp_strict([("event_timestamp", None), ("other", " ")])


# ---------------------------------------------------------------------------
# 3. Deterministic Dedup Hash Formula, Bucket Math & Redis Key Tests
# ---------------------------------------------------------------------------


def test_compute_alert_dedup_hash_matches_formula_and_window_boundaries() -> None:
    assert DEFAULT_ALERT_DEDUP_WINDOW_SECONDS == 300

    # Exact 300s boundary on epoch: 299s -> bucket 0, 300s -> bucket 1
    assert compute_alert_dedup_bucket(299.999) == 0
    assert compute_alert_dedup_bucket(300.000) == 1

    h_299 = compute_alert_dedup_hash(
        detector_id="6D4A8E21-8F2C-4A12-B3D1-112233445566",
        host="WEB-01.corp.local.",
        timestamp="1970-01-01T00:04:59Z",
    )
    h_300 = compute_alert_dedup_hash(
        detector_id="6d4a8e21-8f2c-4a12-b3d1-112233445566",
        host="web-01.corp.local",
        timestamp="1970-01-01T00:05:00Z",
    )
    assert h_299 != h_300

    # Same bucket on 2026 timestamps despite case, FQDN dot, and TZ offset variations
    expected_bucket = math.floor(
        parse_utc_epoch_seconds("2026-06-15T10:04:59Z") / 300
    )
    expected_digest = hashlib.sha256(
        f"DET-AUTH-001|srv-auth-01|{expected_bucket}".encode("utf-8")
    ).hexdigest()

    hash_a = compute_alert_dedup_hash(
        detector_id="DET-AUTH-001",
        host="SRV-AUTH-01",
        timestamp="2026-06-15T10:00:01Z",
    )
    hash_b = compute_alert_dedup_hash(
        detector_id="  DET-AUTH-001 ",
        host="srv-auth-01.",
        timestamp="2026-06-15T15:34:59+05:30",
    )
    hash_next_bucket = compute_alert_dedup_hash(
        detector_id="DET-AUTH-001",
        host="srv-auth-01",
        timestamp="2026-06-15T10:05:00Z",
    )
    assert hash_a == expected_digest
    assert hash_b == expected_digest
    assert hash_next_bucket != expected_digest

    redis_key = build_alert_dedup_redis_key(hash_a.upper())
    assert redis_key == f"{ALERT_DEDUP_REDIS_KEY_PREFIX}{hash_a}"

    dedup_input = AlertDedupInput(
        detector_id="DET-AUTH-001",
        host="SRV-AUTH-01",
        timestamp="2026-06-15T10:02:00Z",
    )
    assert dedup_input.compute_dedup_hash() == expected_digest


def test_compute_alert_dedup_bucket_and_redis_key_validation() -> None:
    for bad_window in (0, -300, True, "300", 86_401):
        with pytest.raises(AlertContractValidationError):
            compute_alert_dedup_bucket(100.0, dedup_window_seconds=bad_window)  # type: ignore[arg-type]

    for bad_hash in ("", "abc", "z" * 64, "a" * 63):
        with pytest.raises(AlertContractValidationError):
            build_alert_dedup_redis_key(bad_hash)


# ---------------------------------------------------------------------------
# 4. Alert & Incident FSM Transitions and DTO Validation Tests
# ---------------------------------------------------------------------------


def test_alert_fsm_transitions_align_with_detection_contracts() -> None:
    assert {k.value: {v.value for v in vs} for k, vs in ALERT_ALLOWED_TRANSITIONS.items()} == {
        k.value: {v.value for v in vs} for k, vs in ALLOWED_STATUS_TRANSITIONS.items()
    }
    assert is_valid_alert_transition(AlertStatusEnum.OPEN, AlertStatusEnum.ACKNOWLEDGED)
    assert is_valid_alert_transition(AlertStatusEnum.OPEN, AlertStatusEnum.CLOSED)
    assert is_valid_alert_transition(AlertStatusEnum.OPEN, AlertStatusEnum.FALSE_POSITIVE)
    assert is_valid_alert_transition(
        AlertStatusEnum.ACKNOWLEDGED, AlertStatusEnum.CLOSED
    )
    assert is_valid_alert_transition(
        AlertStatusEnum.ACKNOWLEDGED, AlertStatusEnum.FALSE_POSITIVE
    )
    assert not is_valid_alert_transition(
        AlertStatusEnum.ACKNOWLEDGED, AlertStatusEnum.OPEN
    )
    assert not is_valid_alert_transition(AlertStatusEnum.CLOSED, AlertStatusEnum.OPEN)
    assert not is_valid_alert_transition(
        AlertStatusEnum.FALSE_POSITIVE, AlertStatusEnum.ACKNOWLEDGED
    )
    assert get_allowed_alert_next_statuses(AlertStatusEnum.CLOSED) == frozenset()


def test_incident_fsm_transitions_strict_lifecycle() -> None:
    assert INCIDENT_GROUPING_WINDOW_SECONDS == 900
    assert is_valid_incident_transition(
        IncidentStatusEnum.NEW, IncidentStatusEnum.INVESTIGATING
    )
    assert is_valid_incident_transition(
        IncidentStatusEnum.INVESTIGATING, IncidentStatusEnum.CONTAINED
    )
    assert is_valid_incident_transition(
        IncidentStatusEnum.INVESTIGATING, IncidentStatusEnum.FALSE_POSITIVE
    )
    assert is_valid_incident_transition(
        IncidentStatusEnum.CONTAINED, IncidentStatusEnum.CLOSED
    )

    invalid_pairs = [
        (IncidentStatusEnum.NEW, IncidentStatusEnum.CONTAINED),
        (IncidentStatusEnum.NEW, IncidentStatusEnum.CLOSED),
        (IncidentStatusEnum.NEW, IncidentStatusEnum.FALSE_POSITIVE),
        (IncidentStatusEnum.INVESTIGATING, IncidentStatusEnum.NEW),
        (IncidentStatusEnum.INVESTIGATING, IncidentStatusEnum.CLOSED),
        (IncidentStatusEnum.CONTAINED, IncidentStatusEnum.INVESTIGATING),
        (IncidentStatusEnum.CONTAINED, IncidentStatusEnum.FALSE_POSITIVE),
        (IncidentStatusEnum.CLOSED, IncidentStatusEnum.INVESTIGATING),
        (IncidentStatusEnum.FALSE_POSITIVE, IncidentStatusEnum.INVESTIGATING),
    ]
    for src, dst in invalid_pairs:
        assert not is_valid_incident_transition(src, dst)
        assert dst not in INCIDENT_ALLOWED_TRANSITIONS[src]

    assert get_allowed_incident_next_statuses(IncidentStatusEnum.FALSE_POSITIVE) == frozenset()


def test_alert_and_incident_dto_and_query_contracts() -> None:
    alert_id = str(uuid.uuid4())
    incident_id = str(uuid.uuid4())
    result_id = str(uuid.uuid4())
    dedup_hash = compute_alert_dedup_hash(
        detector_id="DET-AUTH-001",
        host="web-01",
        timestamp="2026-06-15T10:02:00Z",
    )

    alert_dto = AlertResponse(
        alert_id=alert_id,
        detector_id="6d4a8e21-8f2c-4a12-b3d1-112233445566",
        detector_type=DetectorTypeEnum.RULE_SIGMA,
        rule_name="SSH Brute Force",
        severity=4,
        status=AlertStatusEnum.OPEN,
        host="web-01",
        dedup_hash=dedup_hash,
        detection_count=3,
        first_seen="2026-06-15T10:01:00.000Z",
        last_seen="2026-06-15T10:02:00.000Z",
        incident_id=incident_id,
        latest_detection_result_id=result_id,
        created_at="2026-06-15T10:01:05.000Z",
        updated_at="2026-06-15T10:02:05.000Z",
    )
    alert_detail = AlertDetailResponse(
        **alert_dto.model_dump(),
        linked_detection_result_ids=[result_id],
        status_history_count=1,
    )
    alert_list = AlertListResponse(
        items=[alert_dto], count=1, total=1, limit=20, offset=0, has_more=False
    )
    assert alert_detail.linked_detection_result_ids == [result_id]
    assert alert_list.count == 1

    incident_dto = IncidentResponse(
        incident_id=incident_id,
        title="Credential Brute Force on web-01",
        primary_host="web-01",
        affected_hosts=["web-01"],
        severity=4,
        status=IncidentStatusEnum.NEW,
        alert_count=1,
        first_seen="2026-06-15T10:01:00.000Z",
        last_seen="2026-06-15T10:02:00.000Z",
        created_at="2026-06-15T10:02:05.000Z",
        updated_at="2026-06-15T10:02:05.000Z",
    )
    incident_detail = IncidentDetailResponse(
        **incident_dto.model_dump(),
        linked_alert_ids=[alert_id],
        alerts=[alert_dto],
    )
    incident_list = IncidentListResponse(
        items=[incident_dto], count=1, total=1, limit=20, offset=0, has_more=False
    )
    assert incident_detail.alerts[0].alert_id == alert_id
    assert incident_list.total == 1

    # Strict extra="forbid", bool int rejection, and strict PATCH status check
    with pytest.raises(ValidationError):
        AlertResponse(**{**alert_dto.model_dump(), "severity": True})
    with pytest.raises(ValidationError):
        AlertStatusUpdateRequest(status="OPEN")  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        AlertStatusUpdateRequest(status="false-positive")  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        AlertStatusUpdateRequest(status="acknowledged", extra_field="nope")  # type: ignore[call-arg]
    with pytest.raises(ValidationError):
        IncidentStatusUpdateRequest(status="NEW")  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        PipelineStatsResponse(
            raw_events_total=True,  # type: ignore[arg-type]
            normalized_events_total=0,
            detection_results_total=0,
            alerts_total=0,
            open_alerts_total=0,
            incidents_total=0,
            open_incidents_total=0,
            sigma_enabled=False,
            generated_at="2026-06-15T10:02:05.000Z",
        )


def test_query_params_enforce_bounds_timezone_and_uuid() -> None:
    inc_uuid = str(uuid.uuid4()).upper()
    aq = AlertQueryParams(
        status="OPEN",  # type: ignore[arg-type]
        incident_id=inc_uuid,
        start_time="2026-06-15T10:00:00+00:00",
        end_time="2026-06-15T16:30:00+05:30",
        sort_by=AlertSortFieldEnum.LAST_SEEN,
        limit=50,
        offset=10,
    )
    assert aq.status is AlertStatusEnum.OPEN
    assert aq.incident_id == inc_uuid.lower()
    assert aq.start_time == "2026-06-15T10:00:00.000Z"
    assert aq.end_time == "2026-06-15T11:00:00.000Z"

    iq = IncidentQueryParams(
        status="INVESTIGATING",  # type: ignore[arg-type]
        sort_by=IncidentSortFieldEnum.ALERT_COUNT,
        limit=25,
    )
    assert iq.status is IncidentStatusEnum.INVESTIGATING

    with pytest.raises(ValidationError):
        AlertQueryParams(limit=101)
    with pytest.raises(ValidationError):
        AlertQueryParams(limit=True)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        AlertQueryParams(offset=10_001)
    with pytest.raises(ValidationError):
        AlertQueryParams(
            start_time="2026-06-15T12:00:00Z",
            end_time="2026-06-15T11:00:00Z",
        )
    with pytest.raises(ValidationError):
        AlertQueryParams(incident_id="not-a-uuid")
    with pytest.raises(ValidationError):
        IncidentQueryParams(unknown_param="x")  # type: ignore[call-arg]
    with pytest.raises(ValidationError):
        IncidentQueryParams(search="test\x00query")


# ---------------------------------------------------------------------------
# 5. Week 6 Non-Regression & Day 43 Safety Guardrail Verification
# ---------------------------------------------------------------------------


def test_week6_contracts_and_runtime_surfaces_remain_untouched() -> None:
    # AlertStatusEnum stays identical across Week 6 detection schemas and Week 7 contracts
    assert AlertStatusEnum is DetectionSchemasAlertStatusEnum

    # Week 6 DetectionResult + sentinel "unknown" host behavior does NOT silently collapse
    event_id = str(uuid.uuid4())
    detection_id = str(uuid.uuid4())
    dr = DetectionResult(
        detection_id=detection_id,
        created_at="2026-06-15T10:02:01Z",
        source_event_id=event_id,
        source_event_ref=SourceEventRef(
            event_id=event_id,
            timestamp="2026-06-15T10:02:00Z",
            host="unknown",
            event_type="auth.login_failed",
        ),
        detector_type=DetectorTypeEnum.RULE_SIGMA,
        detector_id="6d4a8e21-8f2c-4a12-b3d1-112233445566",
        detector_version="1.0.0",
        severity=3,
        confidence=0.85,
        evidence=[EvidenceItem(field="user", value="root", indicator="exact")],
        feature_snapshot={"failed_auth_count": 5},
    )
    with pytest.raises(AlertContractValidationError, match="untrusted sentinel"):
        compute_alert_dedup_hash(
            detector_id=dr.detector_id,
            host=dr.source_event_ref.host,
            timestamp=dr.source_event_ref.timestamp,
        )

    # Legacy Week 6 Alert schema still instantiates normally
    legacy_alert = LegacyDetectionAlert(
        alert_id=str(uuid.uuid4()),
        created_at="2026-06-15T10:02:00Z",
        title="Legacy Alert",
        description="Legacy compatibility check",
        host="web-01",
        severity=3,
        status=DetectionSchemasAlertStatusEnum.OPEN,
    )
    assert legacy_alert.status is DetectionSchemasAlertStatusEnum.OPEN
    assert legacy_alert.status.value == DetectionStatusEnum.OPEN.value

    # Sigma runtime remains disabled by default
    default_settings = Settings(_env_file=None)
    assert default_settings.SIGMA_DETECTION_ENABLED is False

    # Speculative Week 7 routes must NOT be registered on FastAPI app during Day 43
    mounted_paths = {getattr(route, "path", "") for route in autosoc_main.app.routes}
    for forbidden_prefix in (
        "/api/v1/alerts",
        "/api/v1/incidents",
        "/api/v1/stats/pipeline",
        "/api/v1/auth",
    ):
        assert not any(path.startswith(forbidden_prefix) for path in mounted_paths)
