"""
AutoSOC - Week 7 Day 43 Canonical Incident Contracts & Lifecycle Validation Policy

Defines proposed Day 43 backend Incident contracts, lifecycle status enum and
state-machine rules (`new -> investigating -> contained -> closed` plus
`investigating -> false_positive`), and pure 15-minute window boundary helpers
aligned with docs/security/phase2-implementation-plan.md Week 7 and
docs/security/detection-pipeline.md Section 3.7.

Intentional Day 43 boundaries:
  - Pure contract and validation layer only (no SQL migrations, no ORM models,
    no runtime incident grouping worker, no Phase 3 LLM triage execution).
  - Incident grouping runtime remains deferred until DJ and Pranjal freeze
    deterministic `rule_family` derivation for UUID Sigma `detector_id`s.
"""

from __future__ import annotations

from enum import Enum
import math
from typing import Any, Dict, FrozenSet, List, Optional

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.alerts.schemas import (
    MAX_RULE_FAMILY_LENGTH,
    AlertContractResponse,
    AlertContractValidationError,
    AlertLinkedEventSummary,
    normalize_lifecycle_reason,
    parse_alert_utc_timestamp,
    reject_non_canonical_lifecycle_payload,
    validate_rule_family_token,
    validate_severity_and_range_inputs,
)
from app.detection.contracts import MAX_LIFECYCLE_REASON_LENGTH
from app.events.query_contract import (
    DEFAULT_QUERY_LIMIT,
    DEFAULT_QUERY_OFFSET,
    MAX_HOST_LENGTH,
    MAX_QUERY_LIMIT,
    MAX_QUERY_OFFSET,
    SortOrderEnum,
    _clean_sanitized_filter_str,
    _parse_utc_query_timestamp,
    _validate_enum_field,
    _validate_int_bound,
)

INCIDENT_GROUPING_WINDOW_SECONDS = 900  # 15 minutes per phase2-implementation-plan.md
MAX_INCIDENT_TITLE_LENGTH = 255
MAX_INCIDENT_SUMMARY_LENGTH = 4_096


class IncidentStatusEnum(str, Enum):
    """Canonical Week 7 Incident lifecycle states per phase2-implementation-plan.md."""

    NEW = "new"
    INVESTIGATING = "investigating"
    CONTAINED = "contained"
    CLOSED = "closed"
    FALSE_POSITIVE = "false_positive"


ALLOWED_INCIDENT_STATUS_TRANSITIONS: Dict[
    IncidentStatusEnum, FrozenSet[IncidentStatusEnum]
] = {
    IncidentStatusEnum.NEW: frozenset({IncidentStatusEnum.INVESTIGATING}),
    IncidentStatusEnum.INVESTIGATING: frozenset(
        {IncidentStatusEnum.CONTAINED, IncidentStatusEnum.FALSE_POSITIVE}
    ),
    IncidentStatusEnum.CONTAINED: frozenset({IncidentStatusEnum.CLOSED}),
    IncidentStatusEnum.CLOSED: frozenset(),
    IncidentStatusEnum.FALSE_POSITIVE: frozenset(),
}


def is_valid_incident_transition(
    current_status: IncidentStatusEnum,
    target_status: IncidentStatusEnum,
    *,
    allow_idempotent: bool = True,
) -> bool:
    """
    Validate permitted Week 7 incident transitions:
      new -> investigating -> contained -> closed
      investigating -> false_positive
    """
    if current_status == target_status:
        return allow_idempotent
    return target_status in ALLOWED_INCIDENT_STATUS_TRANSITIONS.get(
        current_status, frozenset()
    )


def get_allowed_next_incident_statuses(
    current_status: IncidentStatusEnum,
) -> List[IncidentStatusEnum]:
    """Return ordered list of valid next non-identity Incident statuses."""
    allowed = ALLOWED_INCIDENT_STATUS_TRANSITIONS.get(current_status, frozenset())
    return [s for s in IncidentStatusEnum if s in allowed]


def is_within_incident_grouping_window(
    anchor_timestamp: Any,
    candidate_timestamp: Any,
    *,
    window_seconds: int = INCIDENT_GROUPING_WINDOW_SECONDS,
) -> bool:
    """
    Determine whether `candidate_timestamp` falls within `[0, window_seconds]`
    seconds of `anchor_timestamp` (default 900s = 15 minutes, inclusive).
    """
    if isinstance(window_seconds, bool) or not isinstance(window_seconds, int):
        raise AlertContractValidationError("window_seconds must be an integer")
    if window_seconds < 1 or window_seconds > 86_400:
        raise AlertContractValidationError(
            "window_seconds must be between 1 and 86400 seconds"
        )

    def _to_epoch(val: Any, name: str) -> float:
        if isinstance(val, (int, float)) and not isinstance(val, bool):
            num = float(val)
            if not math.isfinite(num):
                raise AlertContractValidationError(f"{name} must be finite")
            return num
        _, _, parsed_epoch = parse_alert_utc_timestamp(val, field_name=name)
        return parsed_epoch

    anchor_epoch = _to_epoch(anchor_timestamp, "anchor_timestamp")
    candidate_epoch = _to_epoch(candidate_timestamp, "candidate_timestamp")
    return abs(candidate_epoch - anchor_epoch) <= float(window_seconds)


class IncidentSortField(str, Enum):
    """Allowlisted sortable fields on proposed `incidents` endpoints."""

    CREATED_AT = "created_at"
    FIRST_SEEN_AT = "first_seen_at"
    LAST_SEEN_AT = "last_seen_at"
    SEVERITY = "severity"
    STATUS = "status"
    ALERT_COUNT = "alert_count"


class IncidentLifecycleHistoryEntry(BaseModel):
    """Immutable audit record of a single Incident status transition."""

    model_config = ConfigDict(extra="forbid")

    history_id: str
    incident_id: str
    previous_status: IncidentStatusEnum
    new_status: IncidentStatusEnum
    changed_at: str
    actor: Optional[str] = None
    reason: Optional[str] = None


class IncidentContractResponse(BaseModel):
    """
    Proposed canonical Week 7 Incident summary DTO (snake_case).
    Reserves Phase 3 LLM fields as read-only defaults (`None` / `[]`) without
    enabling or implementing Phase 3 triage.
    """

    model_config = ConfigDict(extra="forbid")

    incident_id: str = Field(description="UUID v4 identifying this incident")
    host: str = Field(
        max_length=MAX_HOST_LENGTH,
        description="Canonical primary host shared by grouped alerts",
    )
    rule_family: Optional[str] = Field(
        default=None,
        max_length=MAX_RULE_FAMILY_LENGTH,
        description="Agreed rule-family namespace (pending Day 43 UUID ADR lock)",
    )
    grouping_window_seconds: int = Field(
        default=INCIDENT_GROUPING_WINDOW_SECONDS, ge=1, le=86_400
    )

    title: str = Field(max_length=MAX_INCIDENT_TITLE_LENGTH)
    summary: str = Field(max_length=MAX_INCIDENT_SUMMARY_LENGTH)
    severity: int = Field(ge=1, le=5)
    status: IncidentStatusEnum = Field(default=IncidentStatusEnum.NEW)

    alert_count: int = Field(default=1, ge=1)
    alert_ids: List[str] = Field(default_factory=list)
    event_ids: List[str] = Field(default_factory=list)
    affected_hosts: List[str] = Field(default_factory=list)
    affected_users: List[str] = Field(default_factory=list)
    mitre_tactics: List[str] = Field(default_factory=list)
    mitre_techniques: List[str] = Field(default_factory=list)

    assigned_analyst: Optional[str] = None
    llm_triage_summary: Optional[str] = Field(
        default=None, description="Reserved Phase 3 field (always null in Phase 2)"
    )
    llm_recommended_actions: List[str] = Field(
        default_factory=list,
        description="Reserved Phase 3 field (always empty in Phase 2)",
    )
    timeline: List[Dict[str, Any]] = Field(default_factory=list)

    first_seen_at: str
    last_seen_at: str
    closed_at: Optional[str] = None
    created_at: str
    updated_at: str


class IncidentDetailResponse(BaseModel):
    """Proposed detail DTO for `GET /api/v1/incidents/{incident_id}` with linked alerts/events."""

    model_config = ConfigDict(extra="forbid")

    incident: IncidentContractResponse
    alerts: List[AlertContractResponse] = Field(default_factory=list)
    linked_events: List[AlertLinkedEventSummary] = Field(default_factory=list)
    lifecycle_history: List[IncidentLifecycleHistoryEntry] = Field(default_factory=list)


class IncidentQueryParams(BaseModel):
    """Validated query parameters for proposed `GET /api/v1/incidents`."""

    model_config = ConfigDict(extra="forbid")

    status: Optional[IncidentStatusEnum] = None
    severity: Optional[int] = Field(default=None, ge=1, le=5)
    min_severity: Optional[int] = Field(default=None, ge=1, le=5)
    host: Optional[str] = None
    rule_family: Optional[str] = None
    start_time: Optional[str] = None
    end_time: Optional[str] = None
    sort_by: IncidentSortField = IncidentSortField.LAST_SEEN_AT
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
                "rule_family",
                "start_time",
                "end_time",
                "sort_by",
                "sort_order",
            ),
        )

    @model_validator(mode="after")
    def _validate_all(self) -> "IncidentQueryParams":
        status_raw = (
            self.status.lower() if isinstance(self.status, str) else self.status
        )
        self.status = _validate_enum_field(status_raw, IncidentStatusEnum, "status")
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

        if self.rule_family is not None:
            self.rule_family = validate_rule_family_token(self.rule_family)

        self.start_time = _parse_utc_query_timestamp(self.start_time, "start_time")
        self.end_time = _parse_utc_query_timestamp(self.end_time, "end_time")
        if self.start_time is not None and self.end_time is not None:
            if self.start_time > self.end_time:
                raise ValueError("start_time must be less than or equal to end_time")

        sort_by_raw = (
            self.sort_by.lower() if isinstance(self.sort_by, str) else self.sort_by
        )
        self.sort_by = (
            _validate_enum_field(sort_by_raw, IncidentSortField, "sort_by")
            or IncidentSortField.LAST_SEEN_AT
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


class IncidentListResponse(BaseModel):
    """Bounded paginated response for proposed `GET /api/v1/incidents`."""

    model_config = ConfigDict(extra="forbid")

    items: List[IncidentContractResponse]
    count: int = Field(ge=0)
    total: int = Field(default=0, ge=0)
    limit: int = Field(ge=1, le=MAX_QUERY_LIMIT)
    offset: int = Field(default=0, ge=0, le=MAX_QUERY_OFFSET)
    has_more: bool = False


class IncidentStatusUpdateRequest(BaseModel):
    """Validated payload for proposed `PATCH /api/v1/incidents/{incident_id}/status`."""

    model_config = ConfigDict(extra="forbid")

    status: IncidentStatusEnum
    reason: Optional[str] = Field(default=None, max_length=MAX_LIFECYCLE_REASON_LENGTH)
    expected_previous_status: Optional[IncidentStatusEnum] = None

    @model_validator(mode="before")
    @classmethod
    def _reject_coercion(cls, data: Any) -> Any:
        return reject_non_canonical_lifecycle_payload(
            data,
            allowed_values=frozenset(s.value for s in IncidentStatusEnum),
            enum_label="IncidentStatusEnum",
        )

    @model_validator(mode="after")
    def _validate_reason(self) -> "IncidentStatusUpdateRequest":
        self.reason = normalize_lifecycle_reason(self.reason)
        return self


class IncidentStatusUpdateResponse(BaseModel):
    """Response emitted after updating Incident lifecycle status."""

    model_config = ConfigDict(extra="forbid")

    incident: IncidentContractResponse
    previous_status: IncidentStatusEnum
    current_status: IncidentStatusEnum
    transitioned: bool
    idempotent: bool
    history_entry: Optional[IncidentLifecycleHistoryEntry] = None
