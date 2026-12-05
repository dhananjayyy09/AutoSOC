"""
AutoSOC Week 7 Day 43 - Canonical Alert Contracts & Unified Normalization Re-Exports
===================================================================================

Contract Status:
  PROPOSED_PENDING_CROSS_DEVELOPER_SIGN_OFF

Reconciles both Day 43 integration streams cleanly without duplicate validators:
  - Uses Stage-3 canonical wire contracts (`AlertResponse`, `AlertDetailResponse`,
    `AlertSortFieldEnum`, `PipelineStatsResponse`) aligned 1:1 with
    `frontend/src/types/index.ts`.
  - Preserves Stage-2 contract DTOs (`AlertContractResponse`,
    `AlertLinkedEventSummary`, `AlertLifecycleHistoryEntry`,
    `PipelineThroughputStatsResponse`, `AlertSortField`) and helper signatures
    (`parse_alert_utc_timestamp`, `resolve_alert_timestamp`,
    `build_alert_dedup_hash`, `is_valid_alert_status_transition`, etc.) without
    duplicating validation logic.
  - Performs zero PostgreSQL, Redis, Kafka I/O and registers zero FastAPI routes.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
import hashlib
import math
import re
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Tuple, Union

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.alerts._contract_utils import (
    MAX_ALERT_TITLE_LENGTH,
    MAX_ASSIGNEE_LENGTH,
    MAX_NOTES_LENGTH,
    MAX_RULE_FAMILY_LENGTH,
    clean_bounded_text,
    enforce_severity_filter_bounds,
    is_valid_fsm_transition,
    normalize_search_filter,
    pre_normalize_query_dict,
    reject_boolean_int_fields,
    validate_dual_sort_enum,
    validate_optional_uuid_v4,
    validate_sort_enum,
    validate_strict_canonical_status_payload,
    validate_utc_time_range,
)
from app.alerts.dedup_contract import (
    ALERT_DEDUP_REDIS_KEY_PREFIX,
    ALERT_DEDUP_REDIS_PREFIX,
    DEFAULT_ALERT_DEDUP_WINDOW_SECONDS,
    MAX_ALERT_DEDUP_WINDOW_SECONDS,
    MIN_ALERT_DEDUP_WINDOW_SECONDS,
    SENTINEL_HOST_VALUES,
    UNTRUSTED_HOST_SENTINELS,
    AlertContractValidationError,
    build_alert_dedup_redis_key,
    compute_alert_dedup_bucket,
    compute_alert_dedup_hash,
    format_canonical_utc_iso,
    normalize_alert_host,
    normalize_canonical_detector_id,
    parse_alert_utc_timestamp,
    parse_utc_epoch_seconds,
    resolve_alert_timestamp,
    resolve_detection_timestamp_strict,
)
from app.detection.contracts import (
    ALLOWED_STATUS_TRANSITIONS,
    MAX_DETECTOR_ID_LENGTH,
    MAX_LIFECYCLE_REASON_LENGTH,
    MAX_RULE_ID_LENGTH,
)
from app.detection.schemas import (
    Alert,
    AlertStatusEnum,
    DetectorTypeEnum,
    EvidenceItem,
    SourceEventRef,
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
from app.events.validation import has_unsafe_control_chars

ALERT_CONTRACT_STATUS = "PROPOSED_PENDING_CROSS_DEVELOPER_SIGN_OFF"
MAX_RULE_NAME_LENGTH = 255
MAX_ALERT_DESCRIPTION_LENGTH = 2_048
RULE_FAMILY_TOKEN_PATTERN = re.compile(r"^[a-z0-9][a-z0-9_.:-]{0,127}$")

# Single-source transition table derived from `app.detection.contracts.ALLOWED_STATUS_TRANSITIONS`.
ALERT_ALLOWED_TRANSITIONS: Dict[AlertStatusEnum, FrozenSet[AlertStatusEnum]] = {
    AlertStatusEnum(src.value): frozenset(
        AlertStatusEnum(dst.value) for dst in targets
    )
    for src, targets in ALLOWED_STATUS_TRANSITIONS.items()
}
ALLOWED_ALERT_STATUS_TRANSITIONS: Mapping[
    AlertStatusEnum, FrozenSet[AlertStatusEnum]
] = ALERT_ALLOWED_TRANSITIONS


def get_allowed_alert_next_statuses(
    current_status: AlertStatusEnum,
) -> FrozenSet[AlertStatusEnum]:
    """Return allowed forward target statuses from `current_status`."""
    if not isinstance(current_status, AlertStatusEnum):
        return frozenset()
    return ALERT_ALLOWED_TRANSITIONS.get(current_status, frozenset())


def get_allowed_next_alert_statuses(
    current_status: AlertStatusEnum,
) -> List[AlertStatusEnum]:
    """Return deterministic ordered list of valid non-identity next Alert statuses."""
    allowed = ALERT_ALLOWED_TRANSITIONS.get(current_status, frozenset())
    return [status for status in AlertStatusEnum if status in allowed]


def is_valid_alert_transition(
    current_status: AlertStatusEnum,
    target_status: AlertStatusEnum,
) -> bool:
    """Validate an explicit forward alert status transition against `ALERT_ALLOWED_TRANSITIONS`."""
    return is_valid_fsm_transition(
        ALERT_ALLOWED_TRANSITIONS, current_status, target_status
    )


def is_valid_alert_status_transition(
    current_status: AlertStatusEnum,
    target_status: AlertStatusEnum,
) -> bool:
    """Validate an Alert transition allowing explicit idempotent same-status no-ops."""
    if not isinstance(current_status, AlertStatusEnum) or not isinstance(
        target_status, AlertStatusEnum
    ):
        return False
    if current_status == target_status:
        return True
    return target_status in ALERT_ALLOWED_TRANSITIONS.get(
        current_status, frozenset()
    )


def validate_detector_id_token(value: Any) -> str:
    """Validate canonical detector identifier using unified `normalize_canonical_detector_id`."""
    return normalize_canonical_detector_id(value)


def validate_rule_family_token(
    value: Any, *, field_name: str = "rule_family"
) -> Optional[str]:
    """Validate normalized lowercase `rule_family` token when supplied."""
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


def build_alert_dedup_hash(
    detector_id: str,
    host: str,
    timestamp: Any,
    *,
    dedup_window_seconds: int = DEFAULT_ALERT_DEDUP_WINDOW_SECONDS,
) -> Tuple[str, int]:
    """
    Compute `(sha256_hex_digest, dedup_bucket_index)` using literal concatenation
    `sha256(detector_id + host + floor(timestamp / dedup_window_seconds))`.
    Note: Day 44 ADR will freeze concatenation vs `compute_alert_dedup_hash`'s
    `|`-delimited digest prior to `010_create_alerts.sql` implementation.
    """
    clean_detector = validate_detector_id_token(detector_id)
    clean_host = normalize_alert_host(host)
    if isinstance(timestamp, (str, datetime)):
        epoch_val = parse_utc_epoch_seconds(timestamp, field_name="timestamp")
    elif isinstance(timestamp, (int, float)) and not isinstance(timestamp, bool):
        epoch_val = float(timestamp)
        if not math.isfinite(epoch_val) or epoch_val < 0:
            raise AlertContractValidationError(
                "timestamp epoch must be finite and non-negative"
            )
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


class AlertSortFieldEnum(str, Enum):
    """Canonical allowlisted sortable columns aligned with frontend `AlertSortField`."""

    CREATED_AT = "created_at"
    FIRST_SEEN = "first_seen"
    LAST_SEEN = "last_seen"
    SEVERITY = "severity"
    DETECTION_COUNT = "detection_count"
    STATUS = "status"


class AlertSortField(str, Enum):
    """Compatibility sort field aliases matching `AlertContractResponse` timestamp names."""

    CREATED_AT = "created_at"
    FIRST_SEEN_AT = "first_seen_at"
    LAST_SEEN_AT = "last_seen_at"
    SEVERITY = "severity"
    COUNT = "count"
    STATUS = "status"


ALERT_SORT_TO_COLUMN_NAME: Dict[AlertSortFieldEnum, str] = {
    field: field.value for field in AlertSortFieldEnum
}


class AlertDedupInput(BaseModel):
    """Validated input contract for computing deterministic alert deduplication keys."""

    model_config = ConfigDict(extra="forbid")

    detector_id: str
    host: str
    timestamp: str
    dedup_window_seconds: int = Field(
        default=DEFAULT_ALERT_DEDUP_WINDOW_SECONDS,
        ge=MIN_ALERT_DEDUP_WINDOW_SECONDS,
        le=MAX_ALERT_DEDUP_WINDOW_SECONDS,
    )
    allow_unknown_sentinel: bool = False

    @model_validator(mode="before")
    @classmethod
    def _reject_booleans(cls, data: Any) -> Any:
        return reject_boolean_int_fields(data, ("dedup_window_seconds",))

    @model_validator(mode="after")
    def _normalize_and_validate(self) -> "AlertDedupInput":
        self.detector_id = normalize_canonical_detector_id(self.detector_id)
        self.host = normalize_alert_host(
            self.host, allow_unknown_sentinel=self.allow_unknown_sentinel
        )
        normalized_ts = _parse_utc_query_timestamp(self.timestamp, "timestamp")
        if normalized_ts is None:
            raise ValueError("timestamp must not be empty")
        parse_utc_epoch_seconds(normalized_ts, field_name="timestamp")
        self.timestamp = normalized_ts
        self.dedup_window_seconds = _validate_int_bound(
            self.dedup_window_seconds,
            "dedup_window_seconds",
            min_val=MIN_ALERT_DEDUP_WINDOW_SECONDS,
            max_val=MAX_ALERT_DEDUP_WINDOW_SECONDS,
        )
        return self

    def compute_dedup_hash(self) -> str:
        """Compute deterministic SHA-256 alert dedup key from validated fields."""
        return compute_alert_dedup_hash(
            detector_id=self.detector_id,
            host=self.host,
            timestamp=self.timestamp,
            dedup_window_seconds=self.dedup_window_seconds,
            allow_unknown_sentinel=self.allow_unknown_sentinel,
        )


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


class AlertResponse(BaseModel):
    """Canonical Week 7 Alert API DTO aligned with `frontend/src/types/index.ts`."""

    model_config = ConfigDict(extra="forbid")

    alert_id: str
    detector_id: str
    detector_type: DetectorTypeEnum
    rule_name: str = Field(min_length=1, max_length=MAX_RULE_NAME_LENGTH)
    rule_family: Optional[str] = Field(
        default=None,
        max_length=MAX_RULE_FAMILY_LENGTH,
        description="Proposed incident grouping family key pending Day 43 team ADR sign-off",
    )
    severity: int = Field(ge=1, le=5)
    status: AlertStatusEnum
    host: str = Field(min_length=1, max_length=MAX_HOST_LENGTH)
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    user: Optional[str] = None
    dedup_hash: str = Field(min_length=64, max_length=64)
    dedup_window_seconds: int = Field(
        default=DEFAULT_ALERT_DEDUP_WINDOW_SECONDS,
        ge=MIN_ALERT_DEDUP_WINDOW_SECONDS,
        le=MAX_ALERT_DEDUP_WINDOW_SECONDS,
    )
    detection_count: int = Field(default=1, ge=1)
    first_seen: str
    last_seen: str
    incident_id: Optional[str] = None
    assigned_to: Optional[str] = Field(default=None, max_length=MAX_ASSIGNEE_LENGTH)
    notes: Optional[str] = Field(default=None, max_length=MAX_NOTES_LENGTH)
    latest_detection_result_id: Optional[str] = None
    created_at: str
    updated_at: str

    @model_validator(mode="before")
    @classmethod
    def _reject_booleans(cls, data: Any) -> Any:
        return reject_boolean_int_fields(
            data, ("severity", "dedup_window_seconds", "detection_count")
        )


class AlertDetailResponse(AlertResponse):
    """Canonical expanded Alert detail DTO with provenance links without raw payloads."""

    evidence_summary: List[EvidenceItem] = Field(default_factory=list)
    linked_detection_result_ids: List[str] = Field(default_factory=list)
    status_history_count: int = Field(default=0, ge=0)


class AlertContractResponse(BaseModel):
    """Extended Week 7 Alert DTO preserving legacy `detection-pipeline.md` §3.6 fields."""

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
        description="Proposed incident grouping family (pending Day 43 UUID ADR lock)",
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
    """Unified bounded query contract for planned `GET /api/v1/alerts`."""

    model_config = ConfigDict(extra="forbid")

    status: Optional[AlertStatusEnum] = None
    severity: Optional[int] = Field(default=None, ge=1, le=5)
    min_severity: Optional[int] = Field(default=None, ge=1, le=5)
    detector_id: Optional[str] = None
    rule_id: Optional[str] = None
    rule_family: Optional[str] = None
    host: Optional[str] = None
    incident_id: Optional[str] = None
    assigned_to: Optional[str] = None
    since: Optional[str] = Field(
        default=None,
        description="Incremental lower-bound UTC cursor for real-time alert retrieval",
    )
    start_time: Optional[str] = None
    end_time: Optional[str] = None
    search: Optional[str] = None
    sort_by: Union[AlertSortFieldEnum, AlertSortField] = AlertSortFieldEnum.CREATED_AT
    sort_order: SortOrderEnum = SortOrderEnum.DESC
    limit: int = Field(default=DEFAULT_QUERY_LIMIT, ge=1, le=MAX_QUERY_LIMIT)
    offset: int = Field(default=DEFAULT_QUERY_OFFSET, ge=0, le=MAX_QUERY_OFFSET)

    @model_validator(mode="before")
    @classmethod
    def _pre_normalize_inputs(cls, data: Any) -> Any:
        return pre_normalize_query_dict(
            data,
            int_fields=("severity", "min_severity", "limit", "offset"),
            enum_fields=("status", "sort_by", "sort_order"),
            opt_str_fields=(
                "detector_id",
                "rule_id",
                "rule_family",
                "host",
                "incident_id",
                "assigned_to",
                "since",
                "start_time",
                "end_time",
                "search",
            ),
        )

    @model_validator(mode="after")
    def _validate_all(self) -> "AlertQueryParams":
        self.status = _validate_enum_field(self.status, AlertStatusEnum, "status")
        if self.severity is not None:
            self.severity = _validate_int_bound(
                self.severity, "severity", min_val=1, max_val=5
            )
        if self.min_severity is not None:
            self.min_severity = _validate_int_bound(
                self.min_severity, "min_severity", min_val=1, max_val=5
            )
        enforce_severity_filter_bounds(self.severity, self.min_severity)

        if self.detector_id is not None:
            self.detector_id = normalize_canonical_detector_id(self.detector_id)
        if self.rule_id is not None:
            self.rule_id = normalize_canonical_detector_id(self.rule_id)
        if self.rule_family is not None:
            self.rule_family = validate_rule_family_token(self.rule_family)

        cleaned_host = _clean_sanitized_filter_str(
            self.host, "host", max_length=MAX_HOST_LENGTH
        )
        self.host = cleaned_host.lower() if cleaned_host is not None else None
        self.incident_id = validate_optional_uuid_v4(self.incident_id, "incident_id")
        self.assigned_to = clean_bounded_text(
            self.assigned_to, "assigned_to", max_length=MAX_ASSIGNEE_LENGTH
        )
        self.start_time, self.end_time = validate_utc_time_range(
            self.start_time, self.end_time
        )
        self.since = _parse_utc_query_timestamp(self.since, "since")
        self.search = normalize_search_filter(self.search, max_length=MAX_SEARCH_LENGTH)
        self.sort_by = validate_dual_sort_enum(
            self.sort_by,
            AlertSortFieldEnum,
            AlertSortField,
            "sort_by",
            AlertSortFieldEnum.CREATED_AT,
        )
        self.sort_order = validate_sort_enum(
            self.sort_order, SortOrderEnum, "sort_order", SortOrderEnum.DESC
        )
        self.limit = _validate_int_bound(
            self.limit, "limit", min_val=1, max_val=MAX_QUERY_LIMIT
        )
        self.offset = _validate_int_bound(
            self.offset, "offset", min_val=0, max_val=MAX_QUERY_OFFSET
        )
        return self


class AlertListResponse(BaseModel):
    """Bounded, paginated list of alerts."""

    model_config = ConfigDict(extra="forbid")

    items: List[Union[AlertResponse, AlertContractResponse]]
    count: int = Field(ge=0)
    total: int = Field(default=0, ge=0)
    limit: int = Field(ge=1, le=MAX_QUERY_LIMIT)
    offset: int = Field(default=0, ge=0, le=MAX_QUERY_OFFSET)
    has_more: bool = False


class AlertStatusUpdateRequest(BaseModel):
    """Strict status update payload for `PATCH /api/v1/alerts/{alert_id}/status`."""

    model_config = ConfigDict(extra="forbid")

    status: AlertStatusEnum
    expected_previous_status: Optional[AlertStatusEnum] = None
    reason: Optional[str] = Field(default=None, max_length=MAX_LIFECYCLE_REASON_LENGTH)
    assigned_to: Optional[str] = Field(default=None, max_length=MAX_ASSIGNEE_LENGTH)
    notes: Optional[str] = Field(default=None, max_length=MAX_NOTES_LENGTH)

    @model_validator(mode="before")
    @classmethod
    def _reject_coercion(cls, data: Any) -> Any:
        return validate_strict_canonical_status_payload(
            data,
            AlertStatusEnum,
            max_reason_length=MAX_LIFECYCLE_REASON_LENGTH,
        )

    @model_validator(mode="after")
    def _validate_text_fields(self) -> "AlertStatusUpdateRequest":
        self.reason = clean_bounded_text(
            self.reason, "reason", max_length=MAX_LIFECYCLE_REASON_LENGTH
        )
        self.assigned_to = clean_bounded_text(
            self.assigned_to, "assigned_to", max_length=MAX_ASSIGNEE_LENGTH
        )
        self.notes = clean_bounded_text(
            self.notes,
            "notes",
            max_length=MAX_NOTES_LENGTH,
            allow_multiline_tabs=True,
        )
        return self


class AlertStatusUpdateResponse(BaseModel):
    """Response emitted after a validated alert status transition."""

    model_config = ConfigDict(extra="forbid")

    alert: Union[AlertResponse, AlertContractResponse]
    previous_status: AlertStatusEnum
    current_status: AlertStatusEnum
    transitioned: bool
    idempotent: bool
    history_entry: Optional[AlertLifecycleHistoryEntry] = None


class PipelineStatsResponse(BaseModel):
    """Canonical read-only telemetry pipeline summary metrics for `/api/v1/stats/pipeline`."""

    model_config = ConfigDict(extra="forbid")

    raw_events_total: int = Field(ge=0)
    normalized_events_total: int = Field(ge=0)
    detection_results_total: int = Field(ge=0)
    alerts_total: int = Field(ge=0)
    open_alerts_total: int = Field(ge=0)
    incidents_total: int = Field(ge=0)
    open_incidents_total: int = Field(ge=0)
    sigma_enabled: bool
    generated_at: str

    @model_validator(mode="before")
    @classmethod
    def _reject_booleans(cls, data: Any) -> Any:
        return reject_boolean_int_fields(
            data,
            (
                "raw_events_total",
                "normalized_events_total",
                "detection_results_total",
                "alerts_total",
                "open_alerts_total",
                "incidents_total",
                "open_incidents_total",
            ),
        )


class PipelineThroughputStatsResponse(BaseModel):
    """Extended throughput summary contract preserving per-status/severity breakdowns."""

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


__all__ = [
    "ALERT_ALLOWED_TRANSITIONS",
    "ALERT_CONTRACT_STATUS",
    "ALERT_DEDUP_REDIS_KEY_PREFIX",
    "ALERT_DEDUP_REDIS_PREFIX",
    "ALERT_SORT_TO_COLUMN_NAME",
    "ALLOWED_ALERT_STATUS_TRANSITIONS",
    "Alert",
    "AlertContractResponse",
    "AlertContractValidationError",
    "AlertDedupInput",
    "AlertDetailResponse",
    "AlertLifecycleHistoryEntry",
    "AlertLinkedEventSummary",
    "AlertListResponse",
    "AlertQueryParams",
    "AlertResponse",
    "AlertSortField",
    "AlertSortFieldEnum",
    "AlertStatusEnum",
    "AlertStatusUpdateRequest",
    "AlertStatusUpdateResponse",
    "DEFAULT_ALERT_DEDUP_WINDOW_SECONDS",
    "DetectorTypeEnum",
    "EvidenceItem",
    "MAX_ALERT_DEDUP_WINDOW_SECONDS",
    "MIN_ALERT_DEDUP_WINDOW_SECONDS",
    "PipelineStatsResponse",
    "PipelineThroughputStatsResponse",
    "SENTINEL_HOST_VALUES",
    "SourceEventRef",
    "UNTRUSTED_HOST_SENTINELS",
    "build_alert_dedup_hash",
    "build_alert_dedup_redis_key",
    "compute_alert_dedup_bucket",
    "compute_alert_dedup_hash",
    "format_canonical_utc_iso",
    "get_allowed_alert_next_statuses",
    "get_allowed_next_alert_statuses",
    "is_valid_alert_status_transition",
    "is_valid_alert_transition",
    "normalize_alert_host",
    "normalize_canonical_detector_id",
    "parse_alert_utc_timestamp",
    "parse_utc_epoch_seconds",
    "resolve_alert_timestamp",
    "resolve_detection_timestamp_strict",
    "validate_detector_id_token",
    "validate_rule_family_token",
]
