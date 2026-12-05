"""
AutoSOC - Week 7 Day 43 Canonical Alert Contracts, Normalization & Dedup Helpers

Defines proposed Day 43 backend contracts, lifecycle transition policy, host and
UTC timestamp normalization helpers, and deterministic Redis deduplication key
computation aligned with docs/security/phase2-implementation-plan.md Week 7 and
docs/security/detection-pipeline.md Section 3.6.

Intentional Day 43 boundaries:
  - Pure contract/helper layer only (no SQL migrations, no Redis/PG runtime
    writes, no REST router registration, no speculative rule_family derivation).
  - Unresolved cross-developer choices (rule_family extraction for Sigma UUIDs,
    MIN_SEVERITY_TO_ALERT threshold, sentinel host quarantine vs rejection)
    are explicitly isolated and documented in Week7_DJ_Daily_Plan.md.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
import hashlib
import math
import re
from typing import Any, Dict, FrozenSet, List, Optional, Tuple

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.detection.contracts import (
    MAX_DETECTOR_ID_LENGTH,
    MAX_LIFECYCLE_REASON_LENGTH,
    MAX_RULE_ID_LENGTH,
    _DETECTOR_ID_PATTERN,
)
from app.detection.schemas import (
    AlertStatusEnum,
    DetectorTypeEnum,
    EvidenceItem,
)
from app.events.query_contract import (
    DEFAULT_QUERY_LIMIT,
    DEFAULT_QUERY_OFFSET,
    MAX_HOST_LENGTH,
    MAX_QUERY_LIMIT,
    MAX_QUERY_OFFSET,
    MAX_SEARCH_LENGTH,
    SortOrderEnum,
    _clean_optional_str,
    _clean_sanitized_filter_str,
    _parse_utc_query_timestamp,
    _validate_enum_field,
    _validate_int_bound,
)
from app.events.schemas import SourceTypeEnum
from app.events.validation import _SHA256_PATTERN, has_unsafe_control_chars

DEFAULT_ALERT_DEDUP_WINDOW_SECONDS = 300
MIN_ALERT_DEDUP_WINDOW_SECONDS = 1
MAX_ALERT_DEDUP_WINDOW_SECONDS = 86_400

MAX_RULE_FAMILY_LENGTH = 64
MAX_ALERT_TITLE_LENGTH = 255
MAX_ALERT_DESCRIPTION_LENGTH = 2_048

ALERT_DEDUP_REDIS_PREFIX = "autosoc:dedup:alert"
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
RULE_FAMILY_TOKEN_PATTERN = re.compile(r"^[a-z0-9][a-z0-9_.:-]{0,63}$")

SENTINEL_HOST_VALUES: FrozenSet[str] = frozenset(
    {
        "-",
        "(empty)",
        "null",
        "none",
        "n/a",
        "unknown",
    }
)


class AlertContractValidationError(ValueError):
    """Raised when an Alert contract input violates Day 43 canonical constraints."""


ALLOWED_ALERT_STATUS_TRANSITIONS: Dict[
    AlertStatusEnum, FrozenSet[AlertStatusEnum]
] = {
    AlertStatusEnum.OPEN: frozenset(
        {
            AlertStatusEnum.ACKNOWLEDGED,
            AlertStatusEnum.CLOSED,
            AlertStatusEnum.FALSE_POSITIVE,
        }
    ),
    AlertStatusEnum.ACKNOWLEDGED: frozenset(
        {
            AlertStatusEnum.CLOSED,
            AlertStatusEnum.FALSE_POSITIVE,
        }
    ),
    AlertStatusEnum.CLOSED: frozenset(),
    AlertStatusEnum.FALSE_POSITIVE: frozenset(),
}


def is_valid_alert_status_transition(
    current_status: AlertStatusEnum, target_status: AlertStatusEnum
) -> bool:
    """Return True when transitioning from `current_status` to `target_status` is valid."""
    if current_status == target_status:
        return True
    return target_status in ALLOWED_ALERT_STATUS_TRANSITIONS.get(
        current_status, frozenset()
    )


def get_allowed_next_alert_statuses(
    current_status: AlertStatusEnum,
) -> List[AlertStatusEnum]:
    """Return deterministic list of valid non-identity next Alert lifecycle statuses."""
    allowed = ALLOWED_ALERT_STATUS_TRANSITIONS.get(current_status, frozenset())
    return [s for s in AlertStatusEnum if s in allowed]


def _normalize_single_host_candidate(value: Any, *, field_name: str) -> Optional[str]:
    """Validate and canonicalize one optional host candidate, rejecting sentinels."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise AlertContractValidationError(f"{field_name} must be a string")
    if has_unsafe_control_chars(value):
        raise AlertContractValidationError(
            f"{field_name} must not contain unsafe control characters"
        )
    cleaned = value.strip().lower()
    if not cleaned:
        return None
    if len(cleaned) > MAX_HOST_LENGTH:
        raise AlertContractValidationError(
            f"{field_name} must not exceed {MAX_HOST_LENGTH} characters"
        )
    if cleaned in SENTINEL_HOST_VALUES:
        return None
    return cleaned


def normalize_alert_host(
    primary_host: Any = None,
    *,
    fallback_ref_host: Any = None,
) -> str:
    """
    Resolve canonical lowercase host following precedence:
      NormalizedEvent.host -> source_event_ref.host.

    Rejects empty, sentinel ('unknown', '-', '(empty)', 'null', 'none', 'n/a'),
    oversized, or control-character hostnames so unrelated unattributed events
    never silently collapse into a shared dedup or incident bucket.
    """
    resolved = _normalize_single_host_candidate(primary_host, field_name="host")
    if resolved is None:
        resolved = _normalize_single_host_candidate(
            fallback_ref_host, field_name="source_event_ref.host"
        )
    if resolved is None:
        raise AlertContractValidationError(
            "host is missing or sentinel; cannot safely derive canonical host identity"
        )
    return resolved


def parse_alert_utc_timestamp(
    value: Any, *, field_name: str = "timestamp"
) -> Tuple[datetime, str, float]:
    """
    Parse an explicit-timezone ISO 8601 string or aware datetime into
    `(utc_datetime, canonical_utc_iso_ms, utc_epoch_seconds)`.

    Strictly rejects timezone-naive datetimes/strings, booleans, numbers,
    blank strings, and malformed values rather than silently coercing to epoch 0.
    """
    if isinstance(value, bool):
        raise AlertContractValidationError(f"{field_name} must not be a boolean")
    if isinstance(value, datetime):
        if value.tzinfo is None or value.utcoffset() is None:
            raise AlertContractValidationError(
                f"{field_name} datetime must include explicit UTC/timezone info"
            )
        utc_dt = value.astimezone(timezone.utc)
    elif isinstance(value, str):
        if has_unsafe_control_chars(value):
            raise AlertContractValidationError(
                f"{field_name} must not contain unsafe control characters"
            )
        stripped = value.strip()
        if not stripped:
            raise AlertContractValidationError(f"{field_name} must not be empty")
        normalized = stripped[:-1] + "+00:00" if stripped.endswith("Z") else stripped
        try:
            parsed = datetime.fromisoformat(normalized)
        except ValueError as exc:
            raise AlertContractValidationError(
                f"{field_name} must be a valid ISO 8601 timestamp"
            ) from exc
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise AlertContractValidationError(
                f"{field_name} must include 'Z' or an explicit timezone offset"
            )
        utc_dt = parsed.astimezone(timezone.utc)
    else:
        raise AlertContractValidationError(
            f"{field_name} must be an ISO 8601 string or aware datetime"
        )

    ms = utc_dt.microsecond // 1000
    canonical_iso = utc_dt.strftime("%Y-%m-%dT%H:%M:%S") + f".{ms:03d}Z"
    return utc_dt, canonical_iso, utc_dt.timestamp()


def _has_present_timestamp_input(value: Any) -> bool:
    if value is None:
        return False
    if isinstance(value, str) and not value.strip():
        return False
    return True


def resolve_alert_timestamp(
    *,
    event_timestamp: Any = None,
    source_event_ref_timestamp: Any = None,
    created_at: Any = None,
) -> Tuple[datetime, str, float]:
    """
    Resolve effective Alert timestamp using agreed Week 7 precedence:
      DetectionResultRecord.event_timestamp -> source_event_ref.timestamp -> created_at.

    Blank or None higher-precedence fields fall through cleanly; explicit
    malformed/naive strings fail loudly instead of masking corrupt inputs.
    """
    candidates = (
        ("event_timestamp", event_timestamp),
        ("source_event_ref.timestamp", source_event_ref_timestamp),
        ("created_at", created_at),
    )
    for field_name, candidate in candidates:
        if _has_present_timestamp_input(candidate):
            return parse_alert_utc_timestamp(candidate, field_name=field_name)
    raise AlertContractValidationError(
        "No valid timestamp available across event_timestamp, source_event_ref.timestamp, or created_at"
    )


def validate_detector_id_token(value: Any) -> str:
    """Validate canonical detector identifier against Week 6 _DETECTOR_ID_PATTERN."""
    if not isinstance(value, str):
        raise AlertContractValidationError("detector_id must be a string")
    if has_unsafe_control_chars(value):
        raise AlertContractValidationError(
            "detector_id must not contain unsafe control characters"
        )
    cleaned = value.strip()
    if (
        not cleaned
        or len(cleaned) > MAX_DETECTOR_ID_LENGTH
        or not _DETECTOR_ID_PATTERN.match(cleaned)
    ):
        raise AlertContractValidationError(
            "detector_id must be 1-128 safe identifier characters"
        )
    return cleaned


def validate_rule_family_token(
    value: Any, *, field_name: str = "rule_family"
) -> Optional[str]:
    """Validate normalized lowercase rule_family token when supplied."""
    cleaned = _clean_optional_str(value, field_name)
    if cleaned is None:
        return None
    if has_unsafe_control_chars(cleaned):
        raise AlertContractValidationError(
            f"{field_name} must not contain unsafe control characters"
        )
    lowered = cleaned.lower()
    if (
        len(lowered) > MAX_RULE_FAMILY_LENGTH
        or not RULE_FAMILY_TOKEN_PATTERN.match(lowered)
    ):
        raise AlertContractValidationError(
            f"{field_name} must be 1-{MAX_RULE_FAMILY_LENGTH} lowercase identifier characters"
        )
    return lowered


def compute_alert_dedup_bucket(
    timestamp_epoch: float,
    dedup_window_seconds: int = DEFAULT_ALERT_DEDUP_WINDOW_SECONDS,
) -> int:
    """Compute integer time bucket `floor(timestamp / dedup_window_seconds)`."""
    if isinstance(timestamp_epoch, bool) or not isinstance(
        timestamp_epoch, (int, float)
    ):
        raise AlertContractValidationError("timestamp_epoch must be a finite number")
    epoch_val = float(timestamp_epoch)
    if not math.isfinite(epoch_val):
        raise AlertContractValidationError("timestamp_epoch must be finite")
    if isinstance(dedup_window_seconds, bool) or not isinstance(
        dedup_window_seconds, int
    ):
        raise AlertContractValidationError("dedup_window_seconds must be an integer")
    if (
        dedup_window_seconds < MIN_ALERT_DEDUP_WINDOW_SECONDS
        or dedup_window_seconds > MAX_ALERT_DEDUP_WINDOW_SECONDS
    ):
        raise AlertContractValidationError(
            f"dedup_window_seconds must be between {MIN_ALERT_DEDUP_WINDOW_SECONDS} and {MAX_ALERT_DEDUP_WINDOW_SECONDS}"
        )
    return math.floor(epoch_val / dedup_window_seconds)


def build_alert_dedup_hash(
    detector_id: str,
    host: str,
    timestamp: Any,
    *,
    dedup_window_seconds: int = DEFAULT_ALERT_DEDUP_WINDOW_SECONDS,
) -> Tuple[str, int]:
    """
    Compute the canonical Week 7 Alert deduplication key:
      sha256(detector_id + host + floor(timestamp / dedup_window_seconds))

    Returns `(sha256_hex_digest, dedup_bucket_index)`.
    """
    clean_detector = validate_detector_id_token(detector_id)
    clean_host = normalize_alert_host(host)
    if isinstance(timestamp, (str, datetime)):
        _, _, epoch_val = parse_alert_utc_timestamp(timestamp, field_name="timestamp")
    elif isinstance(timestamp, (int, float)) and not isinstance(timestamp, bool):
        epoch_val = float(timestamp)
        if not math.isfinite(epoch_val):
            raise AlertContractValidationError("timestamp epoch must be finite")
    else:
        raise AlertContractValidationError(
            "timestamp must be an ISO 8601 string, aware datetime, or finite UTC epoch"
        )
    bucket = compute_alert_dedup_bucket(
        epoch_val, dedup_window_seconds=dedup_window_seconds
    )
    digest = hashlib.sha256(
        f"{clean_detector}{clean_host}{bucket}".encode("utf-8")
    ).hexdigest()
    return digest, bucket


def build_alert_dedup_redis_key(dedup_hash: str) -> str:
    """
    Build the canonical Redis dedup key `autosoc:dedup:alert:<sha256>`.
    Matches RedisService key-safety discipline (no raw payload content).
    """
    if not isinstance(dedup_hash, str):
        raise AlertContractValidationError("dedup_hash must be a string")
    cleaned = dedup_hash.strip().lower()
    if _SHA256_PATTERN.fullmatch(cleaned):
        cleaned = cleaned.split(":", 1)[1]
    if not _HEX64_RE.fullmatch(cleaned):
        raise AlertContractValidationError(
            "dedup_hash must be a 64-character lowercase hexadecimal SHA-256 digest"
        )
    return f"{ALERT_DEDUP_REDIS_PREFIX}:{cleaned}"


def reject_non_canonical_lifecycle_payload(
    data: Any,
    *,
    allowed_values: FrozenSet[str],
    enum_label: str,
) -> Any:
    """Shared strict pre-validator blocking silent coercion on PATCH /status bodies."""
    if not isinstance(data, dict):
        return data
    allowed_csv = ", ".join(sorted(allowed_values))
    raw_status = data.get("status")
    if isinstance(raw_status, str) and raw_status not in allowed_values:
        raise ValueError(
            f"status must be one of canonical lowercase values: {allowed_csv} ({enum_label})"
        )
    if "expected_previous_status" in data:
        raw_expected = data.get("expected_previous_status")
        if raw_expected is not None and (
            isinstance(raw_expected, bool)
            or not isinstance(raw_expected, str)
            or raw_expected not in allowed_values
        ):
            raise ValueError(
                f"expected_previous_status must be one of canonical lowercase values: {allowed_csv}"
            )
    raw_reason = data.get("reason")
    if isinstance(raw_reason, str) and len(raw_reason) > MAX_LIFECYCLE_REASON_LENGTH:
        raise ValueError(
            f"reason must be at most {MAX_LIFECYCLE_REASON_LENGTH} characters"
        )
    return data


def normalize_lifecycle_reason(reason: Optional[str]) -> Optional[str]:
    """Validate and trim lifecycle audit reason strings without unsafe control chars."""
    if reason is None:
        return None
    if has_unsafe_control_chars(reason):
        raise ValueError("reason must not contain unsafe control characters")
    stripped = reason.strip()
    if not stripped:
        return None
    if len(stripped) > MAX_LIFECYCLE_REASON_LENGTH:
        raise ValueError(
            f"reason must be at most {MAX_LIFECYCLE_REASON_LENGTH} characters"
        )
    return stripped


def validate_severity_and_range_inputs(
    data: Any, *, int_fields: Tuple[str, ...], str_fields: Tuple[str, ...]
) -> Any:
    """Pre-normalize boolean-int rejection and blank-string coercion on query params."""
    if not isinstance(data, dict):
        return data
    cleaned = dict(data)
    for int_field in int_fields:
        if int_field in cleaned and isinstance(cleaned[int_field], bool):
            raise ValueError(f"{int_field} must be an integer")
    for str_field in str_fields:
        val = cleaned.get(str_field)
        if isinstance(val, str) and not val.strip():
            cleaned[str_field] = None
    return cleaned


class AlertSortField(str, Enum):
    """Allowlisted sortable fields on proposed `alerts` endpoints."""

    CREATED_AT = "created_at"
    FIRST_SEEN_AT = "first_seen_at"
    LAST_SEEN_AT = "last_seen_at"
    SEVERITY = "severity"
    COUNT = "count"
    STATUS = "status"


class AlertLinkedEventSummary(BaseModel):
    """Sanitized summary of a normalized security event linked to an Alert."""

    model_config = ConfigDict(extra="forbid")

    event_id: str
    timestamp: Optional[str] = None
    source_type: SourceTypeEnum
    event_type: Optional[str] = None
    host: Optional[str] = None
    user: Optional[str] = None
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    destination_port: Optional[int] = Field(default=None, ge=0, le=65535)


class AlertLifecycleHistoryEntry(BaseModel):
    """Immutable audit record of an Alert status transition."""

    model_config = ConfigDict(extra="forbid")

    history_id: str
    alert_id: str
    previous_status: AlertStatusEnum
    new_status: AlertStatusEnum
    changed_at: str
    actor: Optional[str] = None
    reason: Optional[str] = None


class AlertContractResponse(BaseModel):
    """
    Proposed canonical Week 7 Alert API DTO (snake_case).
    Reconciles detection-pipeline.md §3.6, phase2-implementation-plan.md Week 7,
    and Week 6 DetectionResultRecord outputs.
    """

    model_config = ConfigDict(extra="forbid", protected_namespaces=())

    alert_id: str = Field(description="UUID v4 identifying this deduplicated alert")
    dedup_hash: str = Field(description="64-hex SHA-256 deduplication key")
    dedup_bucket: int = Field(ge=0, description="Floor timestamp bucket index")
    dedup_window_seconds: int = Field(
        default=DEFAULT_ALERT_DEDUP_WINDOW_SECONDS,
        ge=MIN_ALERT_DEDUP_WINDOW_SECONDS,
        le=MAX_ALERT_DEDUP_WINDOW_SECONDS,
    )
    count: int = Field(default=1, ge=1, description="Deduplicated occurrence count")

    detector_type: DetectorTypeEnum
    detector_id: str = Field(max_length=MAX_DETECTOR_ID_LENGTH)
    detector_version: str = Field(max_length=64)
    rule_family: Optional[str] = Field(
        default=None,
        max_length=MAX_RULE_FAMILY_LENGTH,
        description="Proposed incident grouping family (pending Day 43 ADR for Sigma UUIDs)",
    )
    rule_id: Optional[str] = Field(default=None, max_length=MAX_RULE_ID_LENGTH)
    model_id: Optional[str] = Field(default=None, max_length=MAX_DETECTOR_ID_LENGTH)

    title: str = Field(max_length=MAX_ALERT_TITLE_LENGTH)
    description: str = Field(max_length=MAX_ALERT_DESCRIPTION_LENGTH)
    severity: int = Field(ge=1, le=5)
    status: AlertStatusEnum = Field(default=AlertStatusEnum.OPEN)

    host: str = Field(max_length=MAX_HOST_LENGTH)
    user: Optional[str] = None
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    destination_port: Optional[int] = Field(default=None, ge=0, le=65535)
    source_type: Optional[SourceTypeEnum] = None

    mitre_tactics: List[str] = Field(default_factory=list)
    mitre_techniques: List[str] = Field(default_factory=list)
    matched_indicators: List[str] = Field(default_factory=list)
    evidence: List[EvidenceItem] = Field(default_factory=list)
    event_ids: List[str] = Field(default_factory=list)
    detection_result_ids: List[str] = Field(default_factory=list)
    linked_events: List[AlertLinkedEventSummary] = Field(default_factory=list)

    assigned_to: Optional[str] = None
    explanation: Optional[str] = None
    metadata: Dict[str, Any] = Field(default_factory=dict)

    first_seen_at: str
    last_seen_at: str
    status_updated_at: Optional[str] = None
    status_updated_by: Optional[str] = None
    created_at: str
    updated_at: str


class AlertQueryParams(BaseModel):
    """Validated query parameters for proposed `GET /api/v1/alerts`."""

    model_config = ConfigDict(extra="forbid")

    status: Optional[AlertStatusEnum] = None
    severity: Optional[int] = Field(default=None, ge=1, le=5)
    min_severity: Optional[int] = Field(default=None, ge=1, le=5)
    host: Optional[str] = None
    detector_id: Optional[str] = None
    rule_family: Optional[str] = None
    start_time: Optional[str] = None
    end_time: Optional[str] = None
    since: Optional[str] = Field(
        default=None,
        description="Incremental lower-bound UTC cursor for real-time alert retrieval",
    )
    search: Optional[str] = None
    sort_by: AlertSortField = AlertSortField.LAST_SEEN_AT
    sort_order: SortOrderEnum = SortOrderEnum.DESC
    limit: int = Field(default=DEFAULT_QUERY_LIMIT, ge=1, le=MAX_QUERY_LIMIT)
    offset: int = Field(default=DEFAULT_QUERY_OFFSET, ge=0, le=MAX_QUERY_OFFSET)

    @model_validator(mode="before")
    @classmethod
    def _pre_normalize(cls, data: Any) -> Any:
        return validate_severity_and_range_inputs(
            data,
            int_fields=("severity", "min_severity", "limit", "offset"),
            str_fields=(
                "status",
                "host",
                "detector_id",
                "rule_family",
                "start_time",
                "end_time",
                "since",
                "search",
                "sort_by",
                "sort_order",
            ),
        )

    @model_validator(mode="after")
    def _validate_all(self) -> "AlertQueryParams":
        status_raw = (
            self.status.lower() if isinstance(self.status, str) else self.status
        )
        self.status = _validate_enum_field(status_raw, AlertStatusEnum, "status")
        if self.severity is not None:
            self.severity = _validate_int_bound(
                self.severity, "severity", min_val=1, max_val=5
            )
        if self.min_severity is not None:
            self.min_severity = _validate_int_bound(
                self.min_severity, "min_severity", min_val=1, max_val=5
            )
        if (
            self.severity is not None
            and self.min_severity is not None
            and self.min_severity > self.severity
        ):
            raise ValueError("min_severity must be less than or equal to severity")

        cleaned_host = _clean_sanitized_filter_str(
            self.host, "host", max_length=MAX_HOST_LENGTH
        )
        self.host = cleaned_host.lower() if cleaned_host is not None else None

        if self.detector_id is not None:
            self.detector_id = validate_detector_id_token(self.detector_id)
        if self.rule_family is not None:
            self.rule_family = validate_rule_family_token(self.rule_family)

        self.start_time = _parse_utc_query_timestamp(self.start_time, "start_time")
        self.end_time = _parse_utc_query_timestamp(self.end_time, "end_time")
        self.since = _parse_utc_query_timestamp(self.since, "since")
        if self.start_time is not None and self.end_time is not None:
            if self.start_time > self.end_time:
                raise ValueError("start_time must be less than or equal to end_time")

        self.search = _clean_sanitized_filter_str(
            self.search, "search", max_length=MAX_SEARCH_LENGTH
        )

        sort_by_raw = (
            self.sort_by.lower() if isinstance(self.sort_by, str) else self.sort_by
        )
        self.sort_by = (
            _validate_enum_field(sort_by_raw, AlertSortField, "sort_by")
            or AlertSortField.LAST_SEEN_AT
        )
        sort_order_raw = (
            self.sort_order.lower()
            if isinstance(self.sort_order, str)
            else self.sort_order
        )
        self.sort_order = (
            _validate_enum_field(sort_order_raw, SortOrderEnum, "sort_order")
            or SortOrderEnum.DESC
        )
        self.limit = _validate_int_bound(
            self.limit, "limit", min_val=1, max_val=MAX_QUERY_LIMIT
        )
        self.offset = _validate_int_bound(
            self.offset, "offset", min_val=0, max_val=MAX_QUERY_OFFSET
        )
        return self


class AlertListResponse(BaseModel):
    """Bounded paginated response for proposed `GET /api/v1/alerts`."""

    model_config = ConfigDict(extra="forbid")

    items: List[AlertContractResponse]
    count: int = Field(ge=0)
    total: int = Field(default=0, ge=0)
    limit: int = Field(ge=1, le=MAX_QUERY_LIMIT)
    offset: int = Field(default=0, ge=0, le=MAX_QUERY_OFFSET)
    has_more: bool = False


class AlertStatusUpdateRequest(BaseModel):
    """Validated payload for proposed `PATCH /api/v1/alerts/{alert_id}/status`."""

    model_config = ConfigDict(extra="forbid")

    status: AlertStatusEnum
    reason: Optional[str] = Field(default=None, max_length=MAX_LIFECYCLE_REASON_LENGTH)
    expected_previous_status: Optional[AlertStatusEnum] = None

    @model_validator(mode="before")
    @classmethod
    def _reject_coercion(cls, data: Any) -> Any:
        return reject_non_canonical_lifecycle_payload(
            data,
            allowed_values=frozenset(s.value for s in AlertStatusEnum),
            enum_label="AlertStatusEnum",
        )

    @model_validator(mode="after")
    def _validate_reason(self) -> "AlertStatusUpdateRequest":
        self.reason = normalize_lifecycle_reason(self.reason)
        return self


class AlertStatusUpdateResponse(BaseModel):
    """Response emitted after updating Alert triage status."""

    model_config = ConfigDict(extra="forbid")

    alert: AlertContractResponse
    previous_status: AlertStatusEnum
    current_status: AlertStatusEnum
    transitioned: bool
    idempotent: bool
    history_entry: Optional[AlertLifecycleHistoryEntry] = None


class PipelineThroughputStatsResponse(BaseModel):
    """Proposed read-only contract for `GET /api/v1/stats/pipeline`."""

    model_config = ConfigDict(extra="forbid")

    raw_envelopes_total: int = Field(default=0, ge=0)
    normalized_events_total: int = Field(default=0, ge=0)
    failed_normalizations_total: int = Field(default=0, ge=0)
    detection_results_total: int = Field(default=0, ge=0)
    alerts_total: int = Field(default=0, ge=0)
    alerts_by_status: Dict[str, int] = Field(default_factory=dict)
    alerts_by_severity: Dict[str, int] = Field(default_factory=dict)
    incidents_total: int = Field(default=0, ge=0)
    incidents_by_status: Dict[str, int] = Field(default_factory=dict)
    dedup_window_seconds: int = Field(
        default=DEFAULT_ALERT_DEDUP_WINDOW_SECONDS,
        ge=MIN_ALERT_DEDUP_WINDOW_SECONDS,
        le=MAX_ALERT_DEDUP_WINDOW_SECONDS,
    )
    sigma_runtime_enabled: bool = False
    generated_at: str
