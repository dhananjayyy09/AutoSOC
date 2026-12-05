"""
AutoSOC Week 7 Day 43 — Proposed Canonical Incident Contracts & FSM Helpers
=========================================================================

Contract Status:
  PROPOSED_PENDING_CROSS_DEVELOPER_SIGN_OFF

Alignment Notes:
  - Models the Week 7 incident lifecycle (`new -> investigating -> contained -> closed`
    with `investigating -> false_positive`), bounded 900-second (15-minute) grouping
    window metadata, and typed request/response DTOs.
  - Incident `rule_family` derivation (shared Sigma rule UUID families vs deterministic
    rule codes such as `DET-AUTH-001`) and alert status enum reconciliation remain open
    pending cross-developer ADR sign-off before implementing clustering logic or SQL
    migrations.
  - Does NOT execute grouping, clustering, PostgreSQL writes, or register FastAPI routes.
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
    is_valid_fsm_transition,
    normalize_search_filter,
    pre_normalize_query_dict,
    reject_boolean_int_fields,
    validate_sort_enum,
    validate_strict_canonical_status_payload,
    validate_utc_time_range,
)
from app.alerts.schemas import AlertResponse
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
MAX_INCIDENT_DESCRIPTION_LENGTH = 2000


class IncidentStatusEnum(str, Enum):
    """Proposed Week 7 incident investigation lifecycle states."""

    NEW = "new"
    INVESTIGATING = "investigating"
    CONTAINED = "contained"
    CLOSED = "closed"
    FALSE_POSITIVE = "false_positive"


INCIDENT_ALLOWED_TRANSITIONS: Mapping[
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


def get_allowed_incident_next_statuses(
    current_status: IncidentStatusEnum,
) -> FrozenSet[IncidentStatusEnum]:
    """Return allowed forward target statuses from `current_status`."""
    if not isinstance(current_status, IncidentStatusEnum):
        return frozenset()
    return INCIDENT_ALLOWED_TRANSITIONS.get(current_status, frozenset())


def is_valid_incident_transition(
    current_status: IncidentStatusEnum,
    target_status: IncidentStatusEnum,
) -> bool:
    """Validate an explicit forward incident transition against `INCIDENT_ALLOWED_TRANSITIONS`."""
    return is_valid_fsm_transition(
        INCIDENT_ALLOWED_TRANSITIONS, current_status, target_status
    )


class IncidentSortFieldEnum(str, Enum):
    """Allowlisted sortable columns planned for `incidents` queries."""

    CREATED_AT = "created_at"
    FIRST_SEEN = "first_seen"
    LAST_SEEN = "last_seen"
    SEVERITY = "severity"
    ALERT_COUNT = "alert_count"
    STATUS = "status"


INCIDENT_SORT_TO_COLUMN_NAME: Dict[IncidentSortFieldEnum, str] = {
    field: field.value for field in IncidentSortFieldEnum
}


class IncidentResponse(BaseModel):
    """Proposed safe API representation of a persisted Week 7 security incident."""

    model_config = ConfigDict(extra="forbid")

    incident_id: str
    title: str = Field(min_length=1, max_length=MAX_ALERT_TITLE_LENGTH)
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
    """Proposed expanded incident detail view including linked alerts without raw payloads."""

    linked_alert_ids: List[str] = Field(default_factory=list)
    alerts: List[AlertResponse] = Field(default_factory=list)


class IncidentListResponse(BaseModel):
    """Bounded, paginated list of incidents."""

    model_config = ConfigDict(extra="forbid")

    items: List[IncidentResponse]
    count: int = Field(ge=0)
    total: int = Field(default=0, ge=0)
    limit: int = Field(ge=1, le=MAX_QUERY_LIMIT)
    offset: int = Field(default=0, ge=0, le=MAX_QUERY_OFFSET)
    has_more: bool = False


class IncidentQueryParams(BaseModel):
    """Proposed bounded query contract for `GET /api/v1/incidents`."""

    model_config = ConfigDict(extra="forbid")

    status: Optional[IncidentStatusEnum] = None
    severity: Optional[int] = Field(default=None, ge=1, le=5)
    min_severity: Optional[int] = Field(default=None, ge=1, le=5)
    rule_family: Optional[str] = None
    host: Optional[str] = None
    assigned_to: Optional[str] = None
    start_time: Optional[str] = None
    end_time: Optional[str] = None
    search: Optional[str] = None
    sort_by: IncidentSortFieldEnum = IncidentSortFieldEnum.CREATED_AT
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
        self.rule_family = clean_bounded_text(
            self.rule_family, "rule_family", max_length=MAX_RULE_FAMILY_LENGTH
        )
        self.host = _clean_sanitized_filter_str(
            self.host, "host", max_length=MAX_HOST_LENGTH
        )
        self.assigned_to = clean_bounded_text(
            self.assigned_to, "assigned_to", max_length=MAX_ASSIGNEE_LENGTH
        )
        self.start_time, self.end_time = validate_utc_time_range(
            self.start_time, self.end_time
        )
        self.search = normalize_search_filter(self.search, max_length=MAX_SEARCH_LENGTH)
        self.sort_by = validate_sort_enum(
            self.sort_by,
            IncidentSortFieldEnum,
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


class IncidentStatusUpdateRequest(BaseModel):
    """
    Proposed strict status transition payload for `PATCH /api/v1/incidents/{incident_id}/status`.
    Forbids extra fields and rejects non-canonical status aliases or coercion.
    """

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
    """Proposed response returned after a validated incident transition."""

    model_config = ConfigDict(extra="forbid")

    incident: IncidentResponse
    previous_status: IncidentStatusEnum
    current_status: IncidentStatusEnum
    transitioned: bool
    idempotent: bool


__all__ = [
    "INCIDENT_ALLOWED_TRANSITIONS",
    "INCIDENT_CONTRACT_STATUS",
    "INCIDENT_GROUPING_WINDOW_SECONDS",
    "INCIDENT_SORT_TO_COLUMN_NAME",
    "IncidentDetailResponse",
    "IncidentListResponse",
    "IncidentQueryParams",
    "IncidentResponse",
    "IncidentSortFieldEnum",
    "IncidentStatusEnum",
    "IncidentStatusUpdateRequest",
    "IncidentStatusUpdateResponse",
    "get_allowed_incident_next_statuses",
    "is_valid_incident_transition",
]
