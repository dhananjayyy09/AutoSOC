"""
AutoSOC Week 7 Day 43 - Canonical Contract, Normalization, and Dedup Unit Tests

Verifies the remediated Day 43 backend foundation on `develop` using a single
canonical DTO, deduplication hash, Redis key prefix, and deterministic
rule-family surface without speculative SQL migrations, mounted Week 7 HTTP
routes, WebSocket runtime, or alert/incident persistence loops:
  - Single canonical `AlertResponse` / `AlertDetailResponse` / `IncidentResponse` /
    `IncidentDetailResponse` / `PipelineStatsResponse` DTOs aligned 1:1 with
    `frontend/src/types/index.ts` (zero duplicate contract aliases)
  - Alert & Incident finite-state-machine transitions and coercion rejection
  - Host & detector_id canonical normalization and sentinel rejection (incl. `"unknown"`)
  - Strict UTC timestamp parsing, precedence, and caller-ordered resolution
  - Single delimiter-free dedup hash `sha256(detector_id + host + bucket)`,
    centralized Redis key `autosoc:dedup:alert:<hash>`, and exact TTL binding
  - Deterministic `derive_rule_family()` verified across all 40 real Sigma YAML
    rules and all 4 legacy deterministic rules
  - Non-regression of Week 6 schemas, disabled-by-default Sigma config, and routes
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

import app.alerts as app_alerts  # noqa: E402
from app.alerts import (  # noqa: E402
    ALERT_ALLOWED_TRANSITIONS,
    ALERT_DEDUP_REDIS_KEY_PREFIX,
    ALERT_DEDUP_REDIS_PREFIX,
    ALLOWED_ALERT_STATUS_TRANSITIONS,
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
    derive_rule_family,
    get_allowed_alert_next_statuses,
    get_allowed_next_alert_statuses,
    is_valid_alert_transition,
    normalize_alert_host,
    normalize_canonical_detector_id,
    parse_alert_utc_timestamp,
    parse_utc_epoch_seconds,
    resolve_alert_dedup_redis_ttl,
    resolve_alert_timestamp,
    resolve_detection_timestamp_strict,
    validate_rule_family_token,
)
from app.core.config import Settings  # noqa: E402
from app.detection.contracts import ALLOWED_STATUS_TRANSITIONS, DetectionStatusEnum  # noqa: E402
from app.detection.rules import build_default_rule_registry  # noqa: E402
from app.detection.schemas import (  # noqa: E402
    Alert as LegacyDetectionAlert,
    AlertStatusEnum as DetectionSchemasAlertStatusEnum,
    DetectionResult,
    DetectorTypeEnum,
    EvidenceItem,
    SourceEventRef,
)
from app.detection.sigma_engine import (  # noqa: E402
    SigmaDetectionEngine,
    build_sigma_rule_metadata,
)
from app.events.schemas import SourceTypeEnum  # noqa: E402
import app.incidents as app_incidents  # noqa: E402
from app.incidents import (  # noqa: E402
    ALLOWED_INCIDENT_STATUS_TRANSITIONS,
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
    get_allowed_next_incident_statuses,
    is_valid_incident_transition,
    is_within_incident_grouping_window,
)
import main as autosoc_main  # noqa: E402


# ---------------------------------------------------------------------------
# 1. Host & Detector ID Canonical Normalization Tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw_host", "expected"),
    [
        ("WEB-01", "web-01"),
        ("  WKST-01.Corp.Local ", "wkst-01.corp.local"),
        ("  api-edge-02.corp.local.  ", "api-edge-02.corp.local"),
        ("localhost", "localhost"),
        ("10.20.30.40", "10.20.30.40"),
    ],
)
def test_normalize_alert_host_accepts_and_canonicalizes_valid_hosts(
    raw_host: str, expected: str
) -> None:
    assert normalize_alert_host(raw_host) == expected


def test_day43_host_normalization_fallback_and_sentinel_rejection() -> None:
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
# 2. Timestamp Parsing & Resolution Tests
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
        "2026-06-15T10:02:30",
        datetime(2026, 6, 15, 10, 2, 30),
        "not-a-timestamp",
        "2026-06-15T10:02:30\x00Z",
        "1969-12-31T23:59:59Z",
    ],
)
def test_parse_utc_epoch_seconds_rejects_missing_naive_and_invalid(
    bad_ts: object,
) -> None:
    with pytest.raises(AlertContractValidationError):
        parse_utc_epoch_seconds(bad_ts)


def test_day43_timestamp_precedence_utc_offsets_and_malformed_rejection() -> None:
    created_dt = datetime(2026, 12, 5, 12, 0, 0, tzinfo=timezone.utc)

    dt1, iso1, ep1 = resolve_alert_timestamp(
        event_timestamp="2026-12-05T15:30:00.250+05:30",
        source_event_ref_timestamp="2026-12-05T08:00:00Z",
        created_at=created_dt,
    )
    assert dt1 == datetime(2026, 12, 5, 10, 0, 0, 250_000, tzinfo=timezone.utc)
    assert iso1 == "2026-12-05T10:00:00.250Z"
    assert ep1 == pytest.approx(dt1.timestamp())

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

    for bad_ts in ("not-a-timestamp", "2026-12-05T10:00:00", "", True, 1796484900):
        with pytest.raises(AlertContractValidationError):
            parse_alert_utc_timestamp(bad_ts)

    with pytest.raises(AlertContractValidationError):
        resolve_alert_timestamp(
            event_timestamp="2026-12-05T10:00:00",
            source_event_ref_timestamp="2026-12-05T10:00:00Z",
            created_at=created_dt,
        )

    with pytest.raises(AlertContractValidationError):
        resolve_alert_timestamp(
            event_timestamp=None, source_event_ref_timestamp=None, created_at=None
        )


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
    assert ALERT_DEDUP_REDIS_PREFIX == "autosoc:dedup:alert"
    assert ALERT_DEDUP_REDIS_KEY_PREFIX == "autosoc:dedup:alert:"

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

    expected_bucket = math.floor(
        parse_utc_epoch_seconds("2026-06-15T10:04:59Z") / 300
    )
    expected_digest = hashlib.sha256(
        f"DET-AUTH-001srv-auth-01{expected_bucket}".encode("utf-8")
    ).hexdigest()
    legacy_pipe_digest = hashlib.sha256(
        f"DET-AUTH-001|srv-auth-01|{expected_bucket}".encode("utf-8")
    ).hexdigest()
    assert expected_digest != legacy_pipe_digest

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
    cache_key, cache_ttl = dedup_input.build_redis_cache_entry()
    assert cache_key == redis_key
    assert cache_ttl == DEFAULT_ALERT_DEDUP_WINDOW_SECONDS

    custom_dedup = AlertDedupInput(
        detector_id="DET-AUTH-001",
        host="SRV-AUTH-01",
        timestamp="2026-06-15T10:02:00Z",
        dedup_window_seconds=600,
    )
    _, custom_ttl = custom_dedup.build_redis_cache_entry()
    assert custom_ttl == 600
    assert resolve_alert_dedup_redis_ttl(600) == 600


def test_day43_dedup_hash_formula_boundaries_and_redis_key() -> None:
    detector_id = "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001"
    host = "WKST-43.Corp.Local"
    boundary_base = 1796484900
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

    h_prev = compute_alert_dedup_hash(
        detector_id=detector_id, host=host, timestamp=ts_end_of_bucket
    )
    h_curr = compute_alert_dedup_hash(
        detector_id=detector_id, host=host, timestamp=ts_start_next_bucket
    )
    h_same = compute_alert_dedup_hash(
        detector_id=detector_id, host="wkst-43.corp.local", timestamp=ts_offset_equiv
    )

    assert h_prev != h_curr
    assert h_curr == h_same

    expected_manual = hashlib.sha256(
        f"{detector_id}wkst-43.corp.local{math.floor(boundary_base / 300)}".encode("utf-8")
    ).hexdigest()
    assert h_curr == expected_manual

    redis_key = build_alert_dedup_redis_key(h_curr)
    assert redis_key == f"{ALERT_DEDUP_REDIS_PREFIX}:{h_curr}"
    assert build_alert_dedup_redis_key(f"sha256:{h_curr.upper()}") == redis_key

    h_diff_det = compute_alert_dedup_hash(
        detector_id="6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1002",
        host=host,
        timestamp=ts_start_next_bucket,
    )
    h_diff_host = compute_alert_dedup_hash(
        detector_id=detector_id,
        host="srv-02.corp.local",
        timestamp=ts_start_next_bucket,
    )
    assert h_diff_det != h_curr
    assert h_diff_host != h_curr

    # Fallback ref host resolution works strictly when primary host is absent,
    # while explicit untrusted sentinel remains rejected unless opted in.
    h_fallback = compute_alert_dedup_hash(
        detector_id=detector_id,
        host="   ",
        fallback_ref_host="SRV-FALLBACK-01.",
        timestamp=ts_start_next_bucket,
    )
    assert h_fallback == compute_alert_dedup_hash(
        detector_id=detector_id,
        host="srv-fallback-01",
        timestamp=ts_start_next_bucket,
    )

    with pytest.raises(AlertContractValidationError):
        compute_alert_dedup_bucket(boundary_base, 0)
    with pytest.raises(AlertContractValidationError):
        compute_alert_dedup_bucket(float("nan"), 300)
    with pytest.raises(AlertContractValidationError):
        build_alert_dedup_redis_key("not-sha256")


def test_compute_alert_dedup_bucket_and_redis_key_validation() -> None:
    for bad_window in (0, -300, True, "300", 86_401):
        with pytest.raises(AlertContractValidationError):
            compute_alert_dedup_bucket(100.0, dedup_window_seconds=bad_window)  # type: ignore[arg-type]
        with pytest.raises(AlertContractValidationError):
            resolve_alert_dedup_redis_ttl(bad_window)  # type: ignore[arg-type]

    for bad_hash in ("", "abc", "z" * 64, "a" * 63):
        with pytest.raises(AlertContractValidationError):
            build_alert_dedup_redis_key(bad_hash)


def test_derive_rule_family_all_sigma_catalog_rules_and_legacy_rules() -> None:
    engine, report = SigmaDetectionEngine.from_directory()
    assert report.loaded_count == 40
    assert report.issue_count == 0
    assert len(engine.invalid_rule_errors) == 0
    assert len(engine.rules) == 40

    families_by_rule_id: dict[str, str] = {}
    for loaded in engine.rules:
        meta = loaded.metadata
        meta_dict = build_sigma_rule_metadata(meta)
        family = derive_rule_family(
            detector_type=DetectorTypeEnum.RULE_SIGMA,
            detector_id=meta.rule_id,
            rule_metadata=meta_dict,
        )
        assert validate_rule_family_token(family) == family
        assert family.startswith("sigma:")
        assert not family.startswith("sigma:6d4a8e21")
        families_by_rule_id[meta.rule_id] = family

    unique_families = set(families_by_rule_id.values())
    assert len(unique_families) >= 10
    assert "sigma:zeek.dns" in unique_families
    assert "sigma:authentication" in unique_families or "sigma:windows.security" in unique_families

    # Rules sharing the same 6d4a8e21-8f2c UUID prefix do NOT collapse to UUID prefix when logsource differs,
    # and missing metadata falls back deterministically to distinct per-UUID tokens.
    fallback_a = derive_rule_family(
        detector_type=DetectorTypeEnum.RULE_SIGMA,
        detector_id="6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001",
        rule_metadata=None,
    )
    fallback_b = derive_rule_family(
        detector_type=DetectorTypeEnum.RULE_SIGMA,
        detector_id="6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1002",
        rule_metadata={"logsource": {}},
    )
    assert fallback_a == "sigma:unmapped.6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001"
    assert fallback_b == "sigma:unmapped.6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1002"
    assert fallback_a != fallback_b

    # All 4 Day 28 deterministic rules retain 2-segment semantic prefixes
    registry = build_default_rule_registry()
    det_families = {
        defn.rule_id: derive_rule_family(
            detector_type=DetectorTypeEnum.CORRELATION,
            detector_id=defn.rule_id,
        )
        for defn in registry.list_definitions()
    }
    assert det_families == {
        "DET-AUTH-001": "det-auth",
        "DET-AUTH-002": "det-auth",
        "DET-DNS-001": "det-dns",
        "DET-NET-001": "det-net",
    }


# ---------------------------------------------------------------------------
# 4. Alert & Incident FSM Transitions and DTO Validation Tests
# ---------------------------------------------------------------------------


def test_alert_fsm_transitions_align_with_detection_contracts() -> None:
    assert {k.value: {v.value for v in vs} for k, vs in ALERT_ALLOWED_TRANSITIONS.items()} == {
        k.value: {v.value for v in vs} for k, vs in ALLOWED_STATUS_TRANSITIONS.items()
    }
    assert ALLOWED_ALERT_STATUS_TRANSITIONS[AlertStatusEnum.OPEN] == frozenset(
        {
            AlertStatusEnum.ACKNOWLEDGED,
            AlertStatusEnum.CLOSED,
            AlertStatusEnum.FALSE_POSITIVE,
        }
    )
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
    assert get_allowed_next_alert_statuses(AlertStatusEnum.CLOSED) == []


def test_incident_fsm_transitions_strict_lifecycle() -> None:
    assert INCIDENT_GROUPING_WINDOW_SECONDS == 900
    assert ALLOWED_INCIDENT_STATUS_TRANSITIONS[IncidentStatusEnum.NEW] == frozenset(
        {IncidentStatusEnum.INVESTIGATING}
    )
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
    assert is_valid_incident_transition(
        IncidentStatusEnum.NEW, IncidentStatusEnum.NEW, allow_idempotent=True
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
        (IncidentStatusEnum.FALSE_POSITIVE, IncidentStatusEnum.CLOSED),
    ]
    for src, dst in invalid_pairs:
        assert not is_valid_incident_transition(src, dst)
        assert dst not in INCIDENT_ALLOWED_TRANSITIONS[src]

    assert get_allowed_incident_next_statuses(IncidentStatusEnum.FALSE_POSITIVE) == frozenset()
    assert get_allowed_next_incident_statuses(IncidentStatusEnum.NEW) == [
        IncidentStatusEnum.INVESTIGATING
    ]

    valid_alert_patch = AlertStatusUpdateRequest(
        status="acknowledged", reason="  Triaged  "  # type: ignore[arg-type]
    )
    assert valid_alert_patch.status == AlertStatusEnum.ACKNOWLEDGED
    assert valid_alert_patch.reason == "Triaged"

    for bad_alert_status in ("OPEN", "investigating", "resolved", "false-positive"):
        with pytest.raises(ValidationError):
            AlertStatusUpdateRequest(status=bad_alert_status)  # type: ignore[arg-type]

    valid_inc_patch = IncidentStatusUpdateRequest(
        status="investigating", expected_previous_status="new"  # type: ignore[arg-type]
    )
    assert valid_inc_patch.status == IncidentStatusEnum.INVESTIGATING

    for bad_inc_status in ("open", "triaged", "resolved", "NEW", "false-positive"):
        with pytest.raises(ValidationError):
            IncidentStatusUpdateRequest(status=bad_inc_status)  # type: ignore[arg-type]

    with pytest.raises(ValidationError):
        IncidentStatusUpdateRequest(status="investigating", reason="bad\x00line")  # type: ignore[arg-type]


def test_day43_incident_window_boundary_and_rule_family_validation() -> None:
    anchor = "2026-12-05T14:00:00Z"
    inside_exact = "2026-12-05T14:15:00Z"
    outside = "2026-12-05T14:15:01Z"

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
        rule_family="sigma:linux.sshd",
        severity=4,
        confidence=0.95,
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
    assert alert_detail.confidence == 0.95
    assert alert_list.count == 1

    incident_dto = IncidentResponse(
        incident_id=incident_id,
        title="Credential Brute Force on web-01",
        rule_family="sigma:linux.sshd",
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
    assert incident_dto.llm_triage_summary is None
    assert incident_dto.llm_recommended_actions == []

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

    with pytest.raises(ValidationError):
        AlertResponse(**{**alert_dto.model_dump(), "severity": True})
    with pytest.raises(ValidationError):
        AlertResponse(**{**alert_dto.model_dump(), "confidence": float("nan")})
    with pytest.raises(ValidationError):
        AlertResponse(**{**alert_dto.model_dump(), "confidence": True})
    with pytest.raises(ValidationError):
        IncidentResponse(
            **{**incident_dto.model_dump(), "llm_triage_summary": "Phase 3 leak"}
        )
    with pytest.raises(ValidationError):
        IncidentResponse(
            **{**incident_dto.model_dump(), "llm_recommended_actions": ["block ip"]}
        )
    with pytest.raises(ValidationError):
        AlertStatusUpdateRequest(status="OPEN")  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        AlertStatusUpdateRequest(status="false-positive")  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        AlertStatusUpdateRequest(status="acknowledged", extra_field="nope")  # type: ignore[call-arg, arg-type]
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


def test_day43_extended_contract_dtos_and_query_bounds() -> None:
    aq = AlertQueryParams(
        status="open",  # type: ignore[arg-type]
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
    dedup_hash = compute_alert_dedup_hash(
        detector_id="6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001",
        host="wkst-09",
        timestamp=now_iso,
    )
    bucket = compute_alert_dedup_bucket(parse_utc_epoch_seconds(now_iso))
    rule_family = derive_rule_family(
        detector_type=DetectorTypeEnum.RULE_SIGMA,
        detector_id="6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001",
        rule_metadata={"logsource": {"product": "windows", "category": "process_creation"}},
    )
    alert_canonical = AlertResponse(
        alert_id=str(uuid.uuid4()),
        dedup_hash=dedup_hash,
        dedup_bucket=bucket,
        detection_count=2,
        detector_type=DetectorTypeEnum.RULE_SIGMA,
        detector_id="6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001",
        detector_version="1.0.0",
        rule_name="Encoded PowerShell Execution",
        rule_family=rule_family,
        title="Encoded PowerShell Execution",
        description="PowerShell encoded command detected on wkst-09.",
        severity=4,
        confidence=1.0,
        status=AlertStatusEnum.OPEN,
        host="wkst-09",
        source_type=SourceTypeEnum.SYSMON,
        mitre_tactics=["TA0002"],
        mitre_techniques=["T1059.001"],
        first_seen=now_iso,
        last_seen=now_iso,
        created_at=now_iso,
        updated_at=now_iso,
    )
    alert_list = AlertListResponse(
        items=[alert_canonical], count=1, total=1, limit=20, offset=0, has_more=False
    )
    assert alert_list.items[0].dedup_hash == dedup_hash
    assert alert_list.items[0].rule_family == "sigma:windows.process_creation"

    inc_canonical = IncidentResponse(
        incident_id=str(uuid.uuid4()),
        primary_host="wkst-09",
        rule_family=rule_family,
        title="Host wkst-09 PowerShell Activity",
        summary="Grouped alerts on wkst-09 within 15m window.",
        severity=4,
        status=IncidentStatusEnum.NEW,
        alert_count=1,
        alert_ids=[alert_canonical.alert_id],
        affected_hosts=["wkst-09"],
        first_seen=now_iso,
        last_seen=now_iso,
        created_at=now_iso,
        updated_at=now_iso,
    )
    assert inc_canonical.llm_triage_summary is None
    assert inc_canonical.llm_recommended_actions == []

    inc_detail = IncidentDetailResponse(
        **inc_canonical.model_dump(),
        linked_alert_ids=[alert_canonical.alert_id],
        alerts=[alert_canonical],
    )
    inc_list = IncidentListResponse(
        items=[inc_canonical], count=1, total=1, limit=20, offset=0, has_more=False
    )
    assert inc_detail.incident_id == inc_list.items[0].incident_id

    stats_dto = PipelineStatsResponse(
        raw_events_total=20,
        normalized_events_total=20,
        detection_results_total=2,
        alerts_total=1,
        open_alerts_total=1,
        incidents_total=1,
        open_incidents_total=1,
        sigma_enabled=Settings(_env_file=None).SIGMA_DETECTION_ENABLED,
        generated_at=now_iso,
    )
    assert stats_dto.sigma_enabled is False

    # Verify duplicate contract schemas & competing hash helper were removed cleanly
    for removed_symbol in (
        "AlertContractResponse",
        "PipelineThroughputStatsResponse",
        "AlertSortField",
        "build_alert_dedup_hash",
    ):
        assert not hasattr(app_alerts, removed_symbol)
    for removed_inc_symbol in (
        "IncidentContractResponse",
        "IncidentContractDetailResponse",
        "IncidentSortField",
    ):
        assert not hasattr(app_incidents, removed_inc_symbol)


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
    assert AlertStatusEnum is DetectionSchemasAlertStatusEnum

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

    default_settings = Settings(_env_file=None)
    assert default_settings.SIGMA_DETECTION_ENABLED is False

    mounted_paths = {getattr(route, "path", "") for route in autosoc_main.app.routes}
    for forbidden_prefix in (
        "/api/v1/alerts",
        "/api/v1/incidents",
        "/api/v1/stats/pipeline",
        "/api/v1/auth",
    ):
        assert not any(path.startswith(forbidden_prefix) for path in mounted_paths)
