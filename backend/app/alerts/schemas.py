"""
AutoSOC Week 7 Day 43 — Proposed Canonical Alert Contracts & DTOs
================================================================

Contract Status:
  PROPOSED_PENDING_CROSS_DEVELOPER_SIGN_OFF

Alignment Notes:
  - Reuses and re-exports `AlertStatusEnum` (`open`, `acknowledged`, `closed`,
    `false_positive`) and legacy Week 6 `Alert` from `app.detection.schemas`, and
    mirrors `app.detection.contracts.ALLOWED_STATUS_TRANSITIONS` as the single
    backend transition graph (`open -> acknowledged | closed | false_positive`,
    `acknowledged -> closed | false_positive`, terminal `closed` / `false_positive`).
  - Frontend `frontend/src/types/index.ts` currently defines `AlertStatus` using
    `new | investigating | closed | false_positive`; cross-developer sign-off
    with Shreyash and Pranjal is required before locking DB constraints and API
    routes on Day 44+.
  - Does NOT register FastAPI routes or alter Week 6 `detections` /
    `detection_results` / `normalized_events` schemas.
"""

from __future__ import annotations

from enum import Enum
from typing import Any, Dict, FrozenSet, List, Mapping, Optional

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.alerts._contract_utils import (
    MAX_ASSIGNEE_LENGTH,
    MAX_NOTES_LENGTH,
    MAX_RULE_FAMILY_LENGTH,
    clean_bounded_text,
    is_valid_fsm_transition,
    normalize_search_filter,
    pre_normalize_query_dict,
    reject_boolean_int_fields,
    validate_optional_uuid_v4,
    validate_sort_enum,
    validate_strict_canonical_status_payload,
    validate_utc_time_range,
)
from app.alerts.dedup_contract import (
    DEFAULT_ALERT_DEDUP_WINDOW_SECONDS,
    MAX_ALERT_DEDUP_WINDOW_SECONDS,
    MIN_ALERT_DEDUP_WINDOW_SECONDS,
    compute_alert_dedup_hash,
    normalize_alert_host,
    normalize_canonical_detector_id,
    parse_utc_epoch_seconds,
)
from app.detection.contracts import (
    ALLOWED_STATUS_TRANSITIONS,
    MAX_LIFECYCLE_REASON_LENGTH,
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
    _clean_sanitized_filter_str,
    _parse_utc_query_timestamp,
    _validate_enum_field,
    _validate_int_bound,
)

ALERT_CONTRACT_STATUS = "PROPOSED_PENDING_CROSS_DEVELOPER_SIGN_OFF"
MAX_RULE_NAME_LENGTH = 255

# Single-source transition table derived directly from `app.detection.contracts.ALLOWED_STATUS_TRANSITIONS`.
ALERT_ALLOWED_TRANSITIONS: Mapping[AlertStatusEnum, FrozenSet[AlertStatusEnum]] = {
    AlertStatusEnum(src.value): frozenset(
        AlertStatusEnum(dst.value) for dst in targets
    )
    for src, targets in ALLOWED_STATUS_TRANSITIONS.items()
}


def get_allowed_alert_next_statuses(
    current_status: AlertStatusEnum,
) -> FrozenSet[AlertStatusEnum]:
    """Return allowed forward target statuses from `current_status`."""
    if not isinstance(current_status, AlertStatusEnum):
        return frozenset()
    return ALERT_ALLOWED_TRANSITIONS.get(current_status, frozenset())


def is_valid_alert_transition(
    current_status: AlertStatusEnum,
    target_status: AlertStatusEnum,
) -> bool:
    """Validate an explicit forward alert status transition against `ALERT_ALLOWED_TRANSITIONS`."""
    return is_valid_fsm_transition(
        ALERT_ALLOWED_TRANSITIONS, current_status, target_status
    )


class AlertSortFieldEnum(str, Enum):
    """Allowlisted sortable columns planned for `alerts` queries."""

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
    """
    Validated input contract for computing deterministic alert deduplication keys.
    Does not execute DB/Redis lookups or fabricate missing timestamps/hosts.
    """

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


class AlertResponse(BaseModel):
    """Proposed safe API representation of a persisted Week 7 alert."""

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
    """Proposed expanded alert detail view carrying provenance links without raw payloads."""

    evidence_summary: List[EvidenceItem] = Field(default_factory=list)
    linked_detection_result_ids: List[str] = Field(default_factory=list)
    status_history_count: int = Field(default=0, ge=0)


class AlertListResponse(BaseModel):
    """Bounded, paginated list of alerts."""

    model_config = ConfigDict(extra="forbid")

    items: List[AlertResponse]
    count: int = Field(ge=0)
    total: int = Field(default=0, ge=0)
    limit: int = Field(ge=1, le=MAX_QUERY_LIMIT)
    offset: int = Field(default=0, ge=0, le=MAX_QUERY_OFFSET)
    has_more: bool = False


class AlertQueryParams(BaseModel):
    """Proposed bounded query contract for `GET /api/v1/alerts`."""

    model_config = ConfigDict(extra="forbid")

    status: Optional[AlertStatusEnum] = None
    severity: Optional[int] = Field(default=None, ge=1, le=5)
    min_severity: Optional[int] = Field(default=None, ge=1, le=5)
    detector_id: Optional[str] = None
    host: Optional[str] = None
    incident_id: Optional[str] = None
    assigned_to: Optional[str] = None
    start_time: Optional[str] = None
    end_time: Optional[str] = None
    search: Optional[str] = None
    sort_by: AlertSortFieldEnum = AlertSortFieldEnum.CREATED_AT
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
                "host",
                "incident_id",
                "assigned_to",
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
        if self.detector_id is not None:
            self.detector_id = normalize_canonical_detector_id(self.detector_id)
        self.host = _clean_sanitized_filter_str(
            self.host, "host", max_length=MAX_HOST_LENGTH
        )
        self.incident_id = validate_optional_uuid_v4(self.incident_id, "incident_id")
        self.assigned_to = clean_bounded_text(
            self.assigned_to, "assigned_to", max_length=MAX_ASSIGNEE_LENGTH
        )
        self.start_time, self.end_time = validate_utc_time_range(
            self.start_time, self.end_time
        )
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


class AlertStatusUpdateRequest(BaseModel):
    """
    Proposed strict status update payload for `PATCH /api/v1/alerts/{alert_id}`.
    Forbids extra fields and rejects non-canonical status aliases or coercion.
    """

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
    """Proposed response returned after a validated alert status transition."""

    model_config = ConfigDict(extra="forbid")

    alert: AlertResponse
    previous_status: AlertStatusEnum
    current_status: AlertStatusEnum
    transitioned: bool
    idempotent: bool


class PipelineStatsResponse(BaseModel):
    """Proposed read-only telemetry pipeline summary metrics for `/api/v1/stats/pipeline`."""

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


__all__ = [
    "ALERT_ALLOWED_TRANSITIONS",
    "ALERT_CONTRACT_STATUS",
    "ALERT_SORT_TO_COLUMN_NAME",
    "Alert",
    "AlertDedupInput",
    "AlertDetailResponse",
    "AlertListResponse",
    "AlertQueryParams",
    "AlertResponse",
    "AlertSortFieldEnum",
    "AlertStatusEnum",
    "AlertStatusUpdateRequest",
    "AlertStatusUpdateResponse",
    "DetectorTypeEnum",
    "EvidenceItem",
    "PipelineStatsResponse",
    "SourceEventRef",
    "get_allowed_alert_next_statuses",
    "is_valid_alert_transition",
]
