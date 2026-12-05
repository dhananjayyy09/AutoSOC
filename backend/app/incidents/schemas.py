"""
AutoSOC Week 7 Day 43 - Canonical Incident Contracts & FSM Helpers
==================================================================

Contract Status:
  PROPOSED_PENDING_CROSS_DEVELOPER_SIGN_OFF

Reconciles both Day 43 integration streams cleanly without duplicate validators:
  - Uses Stage-3 canonical wire contracts (`IncidentResponse`,
    `IncidentDetailResponse`, `IncidentSortFieldEnum`) aligned 1:1 with
    `frontend/src/types/index.ts`.
  - Preserves Stage-2 contract DTOs (`IncidentContractResponse` with reserved
    `llm_triage_summary=None` & `llm_recommended_actions=[]` fields,
    `IncidentContractDetailResponse`, `IncidentLifecycleHistoryEntry`,
    `IncidentSortField`) and 15m (`900s`) grouping window helper.
  - Performs zero clustering/grouping runtime, DB writes, or route registration.
"""

from __future__ import annotations

from enum import Enum
import math
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Union

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.alerts._contract_utils import (
    MAX_ALERT_TITLE_LENGTH,
    MAX_ASSIGNEE_LENGTH,
    MAX_NOTES_LENGTH,
    MAX_RULE_FAMILY_LENGTH,
    clean_bounded_text,
    enforce_severity_filter_bounds,
    normalize_search_filter,
    pre_normalize_query_dict,
    reject_boolean_int_fields,
    validate_dual_sort_enum,
    validate_sort_enum,
    validate_strict_canonical_status_payload,
    validate_utc_time_range,
)
from app.alerts.dedup_contract import (
    AlertContractValidationError,
    parse_utc_epoch_seconds,
)
from app.alerts.schemas import (
    AlertContractResponse,
    AlertLinkedEventSummary,
    AlertResponse,
    validate_rule_family_token,
)
from app.detection.contracts import MAX_LIFECYCLE_REASON_LENGTH
from app.events.query_contract import (
    DEFAULT_QUERY_LIMIT,
    DEFAULT_QUERY_OFFSET,
    MAX_HOST_LENGTH,
    MAX_QUERY_LIMIT,
    MAX_QUERY_OFFSET,
    MAX_SEARCH_LENGTH,
    SortOrderEnum,
    _clean_sanitized_filter_str,
    _validate_enum_field,
    _validate_int_bound,
)

INCIDENT_CONTRACT_STATUS = "PROPOSED_PENDING_CROSS_DEVELOPER_SIGN_OFF"
INCIDENT_GROUPING_WINDOW_SECONDS = 900
MAX_INCIDENT_TITLE_LENGTH = MAX_ALERT_TITLE_LENGTH
MAX_INCIDENT_DESCRIPTION_LENGTH = 2_000
MAX_INCIDENT_SUMMARY_LENGTH = 4_096


class IncidentStatusEnum(str, Enum):
    """Canonical Week 7 incident investigation lifecycle states."""

    NEW = "new"
    INVESTIGATING = "investigating"
    CONTAINED = "contained"
    CLOSED = "closed"
    FALSE_POSITIVE = "false_positive"


INCIDENT_ALLOWED_TRANSITIONS: Dict[
    IncidentStatusEnum, FrozenSet[IncidentStatusEnum]
] = {
    IncidentStatusEnum.NEW: frozenset({IncidentStatusEnum.INVESTIGATING}),
    IncidentStatusEnum.INVESTIGATING: frozenset(
        {
            IncidentStatusEnum.CONTAINED,
            IncidentStatusEnum.FALSE_POSITIVE,
        }
    ),
    IncidentStatusEnum.CONTAINED: frozenset({IncidentStatusEnum.CLOSED}),
    IncidentStatusEnum.CLOSED: frozenset(),
    IncidentStatusEnum.FALSE_POSITIVE: frozenset(),
}
ALLOWED_INCIDENT_STATUS_TRANSITIONS: Mapping[
    IncidentStatusEnum, FrozenSet[IncidentStatusEnum]
] = INCIDENT_ALLOWED_TRANSITIONS


def get_allowed_incident_next_statuses(
    current_status: IncidentStatusEnum,
) -> FrozenSet[IncidentStatusEnum]:
    """Return allowed forward target statuses from `current_status`."""
    if not isinstance(current_status, IncidentStatusEnum):
        return frozenset()
    return INCIDENT_ALLOWED_TRANSITIONS.get(current_status, frozenset())


def get_allowed_next_incident_statuses(
    current_status: IncidentStatusEnum,
) -> List[IncidentStatusEnum]:
    """Return ordered list of valid non-identity next Incident statuses."""
    allowed = INCIDENT_ALLOWED_TRANSITIONS.get(current_status, frozenset())
    return [status for status in IncidentStatusEnum if status in allowed]


def is_valid_incident_transition(
    current_status: IncidentStatusEnum,
    target_status: IncidentStatusEnum,
    *,
    allow_idempotent: bool = False,
) -> bool:
    """
    Validate permitted Week 7 incident transitions:
      `new -> investigating -> contained -> closed` and `investigating -> false_positive`.
    Defaults to forward-only strict FSM; callers performing idempotent PATCH checks
    may pass `allow_idempotent=True`.
    """
    if not isinstance(current_status, IncidentStatusEnum) or not isinstance(
        target_status, IncidentStatusEnum
    ):
        return False
    if current_status == target_status:
        return allow_idempotent
    return target_status in INCIDENT_ALLOWED_TRANSITIONS.get(
        current_status, frozenset()
    )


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
            if not math.isfinite(num) or num < 0:
                raise AlertContractValidationError(f"{name} must be finite and non-negative")
            return num
        return parse_utc_epoch_seconds(val, field_name=name)

    anchor_epoch = _to_epoch(anchor_timestamp, "anchor_timestamp")
    candidate_epoch = _to_epoch(candidate_timestamp, "candidate_timestamp")
    return abs(candidate_epoch - anchor_epoch) <= float(window_seconds)


class IncidentSortFieldEnum(str, Enum):
    """Canonical allowlisted sortable columns aligned with frontend `IncidentSortField`."""

    CREATED_AT = "created_at"
    FIRST_SEEN = "first_seen"
    LAST_SEEN = "last_seen"
    SEVERITY = "severity"
    ALERT_COUNT = "alert_count"
    STATUS = "status"


class IncidentSortField(str, Enum):
    """Compatibility sort field aliases matching `IncidentContractResponse` timestamp names."""

    CREATED_AT = "created_at"
    FIRST_SEEN_AT = "first_seen_at"
    LAST_SEEN_AT = "last_seen_at"
    SEVERITY = "severity"
    STATUS = "status"
    ALERT_COUNT = "alert_count"


INCIDENT_SORT_TO_COLUMN_NAME: Dict[IncidentSortFieldEnum, str] = {
    field: field.value for field in IncidentSortFieldEnum
}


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


class IncidentResponse(BaseModel):
    """Canonical Week 7 Incident API DTO aligned with `frontend/src/types/index.ts`."""

    model_config = ConfigDict(extra="forbid")

    incident_id: str
    title: str = Field(min_length=1, max_length=MAX_INCIDENT_TITLE_LENGTH)
    description: Optional[str] = Field(
        default=None, max_length=MAX_INCIDENT_DESCRIPTION_LENGTH
    )
    rule_family: Optional[str] = Field(
        default=None,
        max_length=MAX_RULE_FAMILY_LENGTH,
        description="Proposed rule family grouping key pending Day 43 ADR sign-off",
    )
    primary_host: Optional[str] = Field(default=None, max_length=MAX_HOST_LENGTH)
    affected_hosts: List[str] = Field(default_factory=list)
    severity: int = Field(ge=1, le=5)
    status: IncidentStatusEnum = IncidentStatusEnum.NEW
    alert_count: int = Field(default=1, ge=1)
    first_seen: str
    last_seen: str
    grouping_window_seconds: int = Field(
        default=INCIDENT_GROUPING_WINDOW_SECONDS, ge=1
    )
    assigned_to: Optional[str] = Field(default=None, max_length=MAX_ASSIGNEE_LENGTH)
    notes: Optional[str] = Field(default=None, max_length=MAX_NOTES_LENGTH)
    created_at: str
    updated_at: str

    @model_validator(mode="before")
    @classmethod
    def _reject_booleans(cls, data: Any) -> Any:
        return reject_boolean_int_fields(
            data, ("severity", "alert_count", "grouping_window_seconds")
        )


class IncidentDetailResponse(IncidentResponse):
    """Canonical expanded Incident detail view aligned with `frontend/src/types/index.ts`."""

    linked_alert_ids: List[str] = Field(default_factory=list)
    alerts: List[Union[AlertResponse, AlertContractResponse]] = Field(default_factory=list)


class IncidentContractResponse(BaseModel):
    """Extended Week 7 Incident DTO preserving reserved Phase 3 nullable fields."""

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


class IncidentContractDetailResponse(BaseModel):
    """Wrapper detail DTO pairing `IncidentContractResponse` with linked alerts/events."""

    model_config = ConfigDict(extra="forbid")

    incident: IncidentContractResponse
    alerts: List[Union[AlertResponse, AlertContractResponse]] = Field(default_factory=list)
    linked_events: List[AlertLinkedEventSummary] = Field(default_factory=list)
    lifecycle_history: List[IncidentLifecycleHistoryEntry] = Field(default_factory=list)


class IncidentQueryParams(BaseModel):
    """Unified bounded query contract for planned `GET /api/v1/incidents`."""

    model_config = ConfigDict(extra="forbid")

    status: Optional[IncidentStatusEnum] = None
    severity: Optional[int] = Field(default=None, ge=1, le=5)
    min_severity: Optional[int] = Field(default=None, ge=1, le=5)
    rule_family: Optional[str] = None
    host: Optional[str] = None
    assigned_to: Optional[str] = None
    assigned_analyst: Optional[str] = None
    start_time: Optional[str] = None
    end_time: Optional[str] = None
    search: Optional[str] = None
    sort_by: Union[IncidentSortFieldEnum, IncidentSortField] = (
        IncidentSortFieldEnum.CREATED_AT
    )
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
                "rule_family",
                "host",
                "assigned_to",
                "assigned_analyst",
                "start_time",
                "end_time",
                "search",
            ),
        )

    @model_validator(mode="after")
    def _validate_all(self) -> "IncidentQueryParams":
        self.status = _validate_enum_field(
            self.status, IncidentStatusEnum, "status"
        )
        if self.severity is not None:
            self.severity = _validate_int_bound(
                self.severity, "severity", min_val=1, max_val=5
            )
        if self.min_severity is not None:
            self.min_severity = _validate_int_bound(
                self.min_severity, "min_severity", min_val=1, max_val=5
            )
        enforce_severity_filter_bounds(self.severity, self.min_severity)

        if self.rule_family is not None:
            self.rule_family = validate_rule_family_token(self.rule_family)
        cleaned_host = _clean_sanitized_filter_str(
            self.host, "host", max_length=MAX_HOST_LENGTH
        )
        self.host = cleaned_host.lower() if cleaned_host is not None else None
        self.assigned_to = clean_bounded_text(
            self.assigned_to, "assigned_to", max_length=MAX_ASSIGNEE_LENGTH
        )
        self.assigned_analyst = clean_bounded_text(
            self.assigned_analyst, "assigned_analyst", max_length=MAX_ASSIGNEE_LENGTH
        )
        self.start_time, self.end_time = validate_utc_time_range(
            self.start_time, self.end_time
        )
        self.search = normalize_search_filter(self.search, max_length=MAX_SEARCH_LENGTH)
        self.sort_by = validate_dual_sort_enum(
            self.sort_by,
            IncidentSortFieldEnum,
            IncidentSortField,
            "sort_by",
            IncidentSortFieldEnum.CREATED_AT,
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


class IncidentListResponse(BaseModel):
    """Bounded, paginated list of incidents."""

    model_config = ConfigDict(extra="forbid")

    items: List[Union[IncidentResponse, IncidentContractResponse]]
    count: int = Field(ge=0)
    total: int = Field(default=0, ge=0)
    limit: int = Field(ge=1, le=MAX_QUERY_LIMIT)
    offset: int = Field(default=0, ge=0, le=MAX_QUERY_OFFSET)
    has_more: bool = False


class IncidentStatusUpdateRequest(BaseModel):
    """Strict status transition payload for `PATCH /api/v1/incidents/{incident_id}/status`."""

    model_config = ConfigDict(extra="forbid")

    status: IncidentStatusEnum
    expected_previous_status: Optional[IncidentStatusEnum] = None
    reason: Optional[str] = Field(default=None, max_length=MAX_LIFECYCLE_REASON_LENGTH)
    assigned_to: Optional[str] = Field(default=None, max_length=MAX_ASSIGNEE_LENGTH)
    notes: Optional[str] = Field(default=None, max_length=MAX_NOTES_LENGTH)

    @model_validator(mode="before")
    @classmethod
    def _reject_coercion(cls, data: Any) -> Any:
        return validate_strict_canonical_status_payload(
            data,
            IncidentStatusEnum,
            max_reason_length=MAX_LIFECYCLE_REASON_LENGTH,
        )

    @model_validator(mode="after")
    def _validate_text_fields(self) -> "IncidentStatusUpdateRequest":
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


class IncidentStatusUpdateResponse(BaseModel):
    """Response returned after a validated incident transition."""

    model_config = ConfigDict(extra="forbid")

    incident: Union[IncidentResponse, IncidentContractResponse]
    previous_status: IncidentStatusEnum
    current_status: IncidentStatusEnum
    transitioned: bool
    idempotent: bool
    history_entry: Optional[IncidentLifecycleHistoryEntry] = None


__all__ = [
    "ALLOWED_INCIDENT_STATUS_TRANSITIONS",
    "INCIDENT_ALLOWED_TRANSITIONS",
    "INCIDENT_CONTRACT_STATUS",
    "INCIDENT_GROUPING_WINDOW_SECONDS",
    "INCIDENT_SORT_TO_COLUMN_NAME",
    "IncidentContractDetailResponse",
    "IncidentContractResponse",
    "IncidentDetailResponse",
    "IncidentLifecycleHistoryEntry",
    "IncidentListResponse",
    "IncidentQueryParams",
    "IncidentResponse",
    "IncidentSortField",
    "IncidentSortFieldEnum",
    "IncidentStatusEnum",
    "IncidentStatusUpdateRequest",
    "IncidentStatusUpdateResponse",
    "get_allowed_incident_next_statuses",
    "get_allowed_next_incident_statuses",
    "is_valid_incident_transition",
    "is_within_incident_grouping_window",
]
