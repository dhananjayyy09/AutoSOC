"""
AutoSOC Week 7 Day 43 - Canonical Alert Response & Validation Contracts
=====================================================================

Contract Status:
  REMEDIATED_CANONICAL_CONTRACTS_PENDING_POLICY_APPROVAL

Consolidates Alert API contracts to ONE canonical response model (`AlertResponse`,
plus `AlertDetailResponse` extending it cleanly) aligned 1:1 with
`frontend/src/types/index.ts`, eliminating earlier competing `AlertContractResponse` /
`PipelineThroughputStatsResponse` / `AlertSortField` duplicates while keeping legacy
`app.detection.schemas.Alert` untouched for Day 6-42 regression compatibility.

Performs ZERO database writes, Redis calls, Kafka I/O, or FastAPI route mounting.
"""

from __future__ import annotations

from enum import Enum
from typing import Any, Dict, FrozenSet, List, Mapping, Optional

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
    reject_boolean_or_nonfinite_float,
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
    derive_rule_family,
    format_canonical_utc_iso,
    normalize_alert_host,
    normalize_canonical_detector_id,
    parse_alert_utc_timestamp,
    parse_utc_epoch_seconds,
    resolve_alert_dedup_redis_ttl,
    resolve_alert_timestamp,
    resolve_detection_timestamp_strict,
    validate_rule_family_token,
)
from app.detection.contracts import (
    ALLOWED_STATUS_TRANSITIONS,
    MAX_DETECTOR_ID_LENGTH,
    MAX_LIFECYCLE_REASON_LENGTH,
    MAX_RULE_ID_LENGTH,
)
from app.detection.schemas import (
    Alert as LegacyDetectionAlert,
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
    _clean_sanitized_filter_str,
    _parse_utc_query_timestamp,
    _validate_enum_field,
    _validate_int_bound,
)
from app.events.schemas import SourceTypeEnum

ALERT_CONTRACT_STATUS = "CANONICAL_DAY43_CONTRACTS_PENDING_POLICY_APPROVAL"
MAX_RULE_NAME_LENGTH = 255
MAX_ALERT_DESCRIPTION_LENGTH = 2_048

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
    *,
    allow_idempotent: bool = False,
) -> bool:
    """
    Validate an Alert status transition against `ALERT_ALLOWED_TRANSITIONS`.
    Defaults to strict forward-only transitions; PATCH handlers checking idempotent
    no-ops pass `allow_idempotent=True`.
    """
    if not isinstance(current_status, AlertStatusEnum) or not isinstance(
        target_status, AlertStatusEnum
    ):
        return False
    if current_status == target_status:
        return allow_idempotent
    return is_valid_fsm_transition(
        ALERT_ALLOWED_TRANSITIONS, current_status, target_status
    )


class AlertSortFieldEnum(str, Enum):
    """Canonical allowlisted sortable columns aligned 1:1 with frontend `AlertSortField`."""

    CREATED_AT = "created_at"
    FIRST_SEEN = "first_seen"
    LAST_SEEN = "last_seen"
    SEVERITY = "severity"
    DETECTION_COUNT = "detection_count"
    STATUS = "status"


ALERT_SORT_TO_COLUMN_NAME: Dict[AlertSortFieldEnum, str] = {
    field: field.value for field in AlertSortFieldEnum
}


class AlertDedupInput(BaseModel):
    """Validated input contract for computing canonical alert deduplication hashes."""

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
        self.dedup_window_seconds = resolve_alert_dedup_redis_ttl(
            self.dedup_window_seconds
        )
        return self

    def compute_dedup_hash(self) -> str:
        """Compute canonical SHA-256 alert dedup key using the single dedup contract."""
        return compute_alert_dedup_hash(
            detector_id=self.detector_id,
            host=self.host,
            timestamp=self.timestamp,
            dedup_window_seconds=self.dedup_window_seconds,
            allow_unknown_sentinel=self.allow_unknown_sentinel,
        )

    def build_redis_cache_entry(self) -> tuple[str, int]:
        """Return `(canonical_redis_key, exact_ttl_seconds)` matching configured dedup window."""
        return (
            build_alert_dedup_redis_key(self.compute_dedup_hash()),
            resolve_alert_dedup_redis_ttl(self.dedup_window_seconds),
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
    """
    Canonical Week 7 Alert API DTO (`snake_case`, numeric severity `1..5`)
    aligned 1:1 with `frontend/src/types/index.ts::AlertResponse`.
    """

    model_config = ConfigDict(extra="forbid", protected_namespaces=())

    alert_id: str = Field(description="UUID v4 identifying this deduplicated alert")
    detector_id: str = Field(max_length=MAX_DETECTOR_ID_LENGTH)
    detector_type: DetectorTypeEnum
    detector_version: str = Field(default="1.0.0", max_length=64)
    rule_name: str = Field(min_length=1, max_length=MAX_RULE_NAME_LENGTH)
    title: Optional[str] = Field(default=None, max_length=MAX_ALERT_TITLE_LENGTH)
    description: Optional[str] = Field(
        default=None, max_length=MAX_ALERT_DESCRIPTION_LENGTH
    )
    rule_family: Optional[str] = Field(
        default=None,
        max_length=MAX_RULE_FAMILY_LENGTH,
        description="Deterministic rule family derived via `derive_rule_family()`",
    )
    rule_id: Optional[str] = Field(default=None, max_length=MAX_RULE_ID_LENGTH)
    model_id: Optional[str] = Field(default=None, max_length=MAX_DETECTOR_ID_LENGTH)

    severity: int = Field(ge=1, le=5)
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    status: AlertStatusEnum = Field(default=AlertStatusEnum.OPEN)

    host: str = Field(min_length=1, max_length=MAX_HOST_LENGTH)
    user: Optional[str] = None
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    destination_port: Optional[int] = Field(default=None, ge=0, le=65535)
    source_type: Optional[SourceTypeEnum] = None

    dedup_hash: str = Field(min_length=64, max_length=64)
    dedup_bucket: Optional[int] = Field(default=None, ge=0)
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

    event_ids: List[str] = Field(default_factory=list)
    detection_result_ids: List[str] = Field(default_factory=list)
    evidence: List[EvidenceItem] = Field(default_factory=list)
    matched_indicators: List[str] = Field(default_factory=list)
    mitre_tactics: List[str] = Field(default_factory=list)
    mitre_techniques: List[str] = Field(default_factory=list)

    explanation: Optional[str] = None
    metadata: Dict[str, Any] = Field(default_factory=dict)
    tenant_id: Optional[str] = None

    status_updated_at: Optional[str] = None
    status_updated_by: Optional[str] = None
    created_at: str
    updated_at: str

    @model_validator(mode="before")
    @classmethod
    def _reject_invalid_scalars(cls, data: Any) -> Any:
        cleaned = reject_boolean_int_fields(
            data,
            ("severity", "dedup_bucket", "dedup_window_seconds", "detection_count", "destination_port"),
        )
        return reject_boolean_or_nonfinite_float(cleaned, ("confidence",))

    @model_validator(mode="after")
    def _validate_rule_family(self) -> "AlertResponse":
        if self.rule_family is not None:
            self.rule_family = validate_rule_family_token(self.rule_family)
        return self


class AlertDetailResponse(AlertResponse):
    """Canonical expanded Alert detail DTO carrying linked events and transition audit."""

    evidence_summary: List[EvidenceItem] = Field(default_factory=list)
    linked_detection_result_ids: List[str] = Field(default_factory=list)
    linked_events: List[AlertLinkedEventSummary] = Field(default_factory=list)
    lifecycle_history: List[AlertLifecycleHistoryEntry] = Field(default_factory=list)
    status_history_count: int = Field(default=0, ge=0)


class AlertQueryParams(BaseModel):
    """Canonical bounded query contract for planned `GET /api/v1/alerts`."""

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
        description="Incremental lower-bound UTC cursor for authenticated REST polling",
    )
    start_time: Optional[str] = None
    end_time: Optional[str] = None
    search: Optional[str] = None
    sort_by: AlertSortFieldEnum = AlertSortFieldEnum.CREATED_AT
    sort_order: SortOrderEnum = SortOrderEnum.DESC
    tenant_id: Optional[str] = None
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
                "tenant_id",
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
        self.sort_by = validate_sort_enum(
            self.sort_by, AlertSortFieldEnum, "sort_by", AlertSortFieldEnum.CREATED_AT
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
    """Bounded, paginated list of canonical `AlertResponse` items."""

    model_config = ConfigDict(extra="forbid")

    items: List[AlertResponse]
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

    alert: AlertResponse
    previous_status: AlertStatusEnum
    current_status: AlertStatusEnum
    transitioned: bool
    idempotent: bool
    history_entry: Optional[AlertLifecycleHistoryEntry] = None


class PipelineStatsResponse(BaseModel):
    """Single canonical read-only pipeline summary metrics contract for `/api/v1/stats/pipeline`."""

    model_config = ConfigDict(extra="forbid")

    raw_events_total: int = Field(ge=0)
    normalized_events_total: int = Field(ge=0)
    failed_normalizations_total: int = Field(default=0, ge=0)
    detection_results_total: int = Field(ge=0)
    alerts_total: int = Field(ge=0)
    open_alerts_total: int = Field(ge=0)
    alerts_by_status: Dict[str, int] = Field(default_factory=dict)
    alerts_by_severity: Dict[str, int] = Field(default_factory=dict)
    incidents_total: int = Field(ge=0)
    open_incidents_total: int = Field(ge=0)
    incidents_by_status: Dict[str, int] = Field(default_factory=dict)
    dedup_window_seconds: int = Field(
        default=DEFAULT_ALERT_DEDUP_WINDOW_SECONDS,
        ge=MIN_ALERT_DEDUP_WINDOW_SECONDS,
        le=MAX_ALERT_DEDUP_WINDOW_SECONDS,
    )
    sigma_enabled: bool
    tenant_id: Optional[str] = None
    generated_at: str

    @model_validator(mode="before")
    @classmethod
    def _reject_booleans(cls, data: Any) -> Any:
        return reject_boolean_int_fields(
            data,
            (
                "raw_events_total",
                "normalized_events_total",
                "failed_normalizations_total",
                "detection_results_total",
                "alerts_total",
                "open_alerts_total",
                "incidents_total",
                "open_incidents_total",
                "dedup_window_seconds",
            ),
        )


__all__ = [
    "ALERT_ALLOWED_TRANSITIONS",
    "ALERT_CONTRACT_STATUS",
    "ALERT_DEDUP_REDIS_KEY_PREFIX",
    "ALERT_DEDUP_REDIS_PREFIX",
    "ALERT_SORT_TO_COLUMN_NAME",
    "ALLOWED_ALERT_STATUS_TRANSITIONS",
    "AlertDedupInput",
    "AlertDetailResponse",
    "AlertLifecycleHistoryEntry",
    "AlertLinkedEventSummary",
    "AlertListResponse",
    "AlertQueryParams",
    "AlertResponse",
    "AlertSortFieldEnum",
    "AlertStatusEnum",
    "AlertStatusUpdateRequest",
    "AlertStatusUpdateResponse",
    "DEFAULT_ALERT_DEDUP_WINDOW_SECONDS",
    "DetectorTypeEnum",
    "EvidenceItem",
    "LegacyDetectionAlert",
    "MAX_ALERT_DEDUP_WINDOW_SECONDS",
    "MIN_ALERT_DEDUP_WINDOW_SECONDS",
    "PipelineStatsResponse",
    "SENTINEL_HOST_VALUES",
    "SourceEventRef",
    "UNTRUSTED_HOST_SENTINELS",
    "build_alert_dedup_redis_key",
    "compute_alert_dedup_bucket",
    "compute_alert_dedup_hash",
    "derive_rule_family",
    "format_canonical_utc_iso",
    "get_allowed_alert_next_statuses",
    "get_allowed_next_alert_statuses",
    "is_valid_alert_transition",
    "normalize_alert_host",
    "normalize_canonical_detector_id",
    "parse_alert_utc_timestamp",
    "parse_utc_epoch_seconds",
    "resolve_alert_dedup_redis_ttl",
    "resolve_alert_timestamp",
    "resolve_detection_timestamp_strict",
    "validate_rule_family_token",
]
