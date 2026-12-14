"""
AutoSOC - Deterministic Security Event Detection Contracts (Day 28)

Defines typed rule metadata contracts, detection candidate/result DTOs,
query/filter validation parameters, and API response schemas without any
LLM, ML, or external threat-intelligence dependencies.
"""

from enum import Enum
import re
from typing import Any, Dict, FrozenSet, List, Optional
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.detection.schemas import DetectionResult, DetectorTypeEnum
from app.detection.sigma_pipeline import SigmaLogsourceSpec
from app.events.query_contract import (
    DEFAULT_QUERY_LIMIT,
    DEFAULT_QUERY_OFFSET,
    MAX_QUERY_LIMIT,
    MAX_QUERY_OFFSET,
    SortOrderEnum,
    _clean_optional_str,
    _parse_utc_query_timestamp,
    _validate_enum_field,
    _validate_int_bound,
)
from app.events.validation import has_unsafe_control_chars

MAX_RULE_ID_LENGTH = 64
MAX_DETECTOR_ID_LENGTH = 128
MAX_SIGMA_FILTER_TOKEN_LENGTH = 64
MAX_SIGMA_DESCRIPTION_LENGTH = 512
MAX_SIGMA_DIAGNOSTICS_ITEMS = 64
MAX_SIGMA_DIAGNOSTIC_MESSAGE_LENGTH = 256
MAX_SUMMARY_LENGTH = 512
MAX_LIFECYCLE_REASON_LENGTH = 500
DEFAULT_EVALUATION_EVENT_LIMIT = 500
MAX_EVALUATION_EVENT_LIMIT = 2000
MAX_EVALUATION_RULE_IDS = 32

_RULE_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_DETECTOR_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
_SIGMA_FILTER_TOKEN_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


class DetectionStatusEnum(str, Enum):
    """
    Lifecycle status of deterministic detection findings.

    Baseline Day 28 (`005_create_detections.sql` and frontend contracts) uses
    `open` as the canonical initial status for newly created detections.
    """

    OPEN = "open"
    ACKNOWLEDGED = "acknowledged"
    CLOSED = "closed"
    FALSE_POSITIVE = "false_positive"


# Explicit Day 29 detection lifecycle state machine:
# Forward triage transitions only; reopening from terminal states (`closed`,
# `false_positive`) is rejected because AutoSOC does not yet have authenticated
# RBAC identities or case-reopen governance workflows.
ALLOWED_STATUS_TRANSITIONS: Dict[
    DetectionStatusEnum, FrozenSet[DetectionStatusEnum]
] = {
    DetectionStatusEnum.OPEN: frozenset(
        {
            DetectionStatusEnum.ACKNOWLEDGED,
            DetectionStatusEnum.CLOSED,
            DetectionStatusEnum.FALSE_POSITIVE,
        }
    ),
    DetectionStatusEnum.ACKNOWLEDGED: frozenset(
        {
            DetectionStatusEnum.CLOSED,
            DetectionStatusEnum.FALSE_POSITIVE,
        }
    ),
    DetectionStatusEnum.CLOSED: frozenset(),
    DetectionStatusEnum.FALSE_POSITIVE: frozenset(),
}


def is_valid_status_transition(
    current_status: DetectionStatusEnum, target_status: DetectionStatusEnum
) -> bool:
    """Return True when transitioning from `current_status` to `target_status` is allowed."""
    if current_status == target_status:
        return True
    return target_status in ALLOWED_STATUS_TRANSITIONS.get(current_status, frozenset())


def get_allowed_next_statuses(
    current_status: DetectionStatusEnum,
) -> List[DetectionStatusEnum]:
    """Return deterministic ordered list of valid next lifecycle statuses."""
    allowed = ALLOWED_STATUS_TRANSITIONS.get(current_status, frozenset())
    return [s for s in DetectionStatusEnum if s in allowed]


def parse_detection_uuid(value: Any) -> Optional[str]:
    """Validate and return canonical lowercase UUID string or None if invalid."""
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    if not stripped or len(stripped) > 64 or has_unsafe_control_chars(stripped):
        return None
    try:
        parsed = UUID(stripped)
    except ValueError:
        return None
    if parsed.version != 4 or str(parsed) != stripped.lower():
        return None
    return stripped.lower()


class DetectionRuleTypeEnum(str, Enum):
    """Supported deterministic evaluation modes."""

    SINGLE_EVENT = "single_event"
    TIME_WINDOW = "time_window"


class DetectionSortField(str, Enum):
    """Allowlisted sortable columns on persisted `detections`."""

    CREATED_AT = "created_at"
    DETECTION_TIMESTAMP = "detection_timestamp"
    SEVERITY = "severity"
    MATCHED_EVENT_COUNT = "matched_event_count"
    RULE_ID = "rule_id"
    STATUS = "status"


DETECTION_SORT_TO_COLUMN_NAME: Dict[DetectionSortField, str] = {
    DetectionSortField.CREATED_AT: "created_at",
    DetectionSortField.DETECTION_TIMESTAMP: "detection_timestamp",
    DetectionSortField.SEVERITY: "severity",
    DetectionSortField.MATCHED_EVENT_COUNT: "matched_event_count",
    DetectionSortField.RULE_ID: "rule_id",
    DetectionSortField.STATUS: "status",
}


class DetectionRuleDefinition(BaseModel):
    """Declarative metadata describing a deterministic detection rule."""

    model_config = ConfigDict(frozen=True)

    rule_id: str = Field(min_length=1, max_length=MAX_RULE_ID_LENGTH)
    rule_name: str = Field(min_length=1, max_length=255)
    description: str = Field(min_length=1, max_length=512)
    severity: int = Field(ge=1, le=5)
    enabled: bool = True
    rule_type: DetectionRuleTypeEnum
    target_event_types: tuple[str, ...]
    required_fields: tuple[str, ...]
    matching_conditions: str = Field(min_length=1, max_length=512)
    window_seconds: Optional[int] = Field(default=None, ge=1)
    threshold: int = Field(default=1, ge=1)


class DetectionEvidenceRef(BaseModel):
    """Lightweight normalized-event provenance reference (never embeds raw_payload)."""

    event_id: str
    timestamp: str
    host: str
    event_type: str


class DetectionCandidate(BaseModel):
    """Deterministic detection match generated by the rule engine before DB upsert."""

    dedup_key: str = Field(min_length=1, max_length=128)
    rule_id: str = Field(min_length=1, max_length=MAX_RULE_ID_LENGTH)
    rule_name: str = Field(min_length=1, max_length=255)
    severity: int = Field(ge=1, le=5)
    detection_timestamp: str
    first_observed_timestamp: str
    last_observed_timestamp: str
    matched_event_count: int = Field(ge=1)
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    destination_port: Optional[int] = Field(default=None, ge=0, le=65535)
    host: Optional[str] = None
    user: Optional[str] = None
    domain: Optional[str] = None
    matched_condition_summary: str = Field(min_length=1, max_length=MAX_SUMMARY_LENGTH)
    evidence_event_ids: List[str] = Field(min_length=1)
    evidence_refs: List[DetectionEvidenceRef] = Field(min_length=1)
    tenant_id: Optional[str] = None


class DetectionRuleSummary(BaseModel):
    """Safe API representation of a registered deterministic detection rule."""

    rule_id: str
    rule_name: str
    description: str
    severity: int
    enabled: bool
    rule_type: DetectionRuleTypeEnum
    target_event_types: List[str]
    required_fields: List[str]
    matching_conditions: str
    window_seconds: Optional[int] = None
    threshold: int


class DetectionRuleListResponse(BaseModel):
    """List of registered deterministic detection rules."""

    items: List[DetectionRuleSummary]
    count: int


class DetectionResponse(BaseModel):
    """Safe API representation of a persisted detection finding."""

    detection_id: str
    rule_id: str
    rule_name: str
    severity: int
    detection_timestamp: str
    first_observed_timestamp: str
    last_observed_timestamp: str
    matched_event_count: int
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    destination_port: Optional[int] = None
    host: Optional[str] = None
    user: Optional[str] = None
    domain: Optional[str] = None
    matched_condition_summary: str
    evidence_event_ids: List[str]
    evidence_refs: List[DetectionEvidenceRef]
    status: DetectionStatusEnum
    status_updated_at: Optional[str] = None
    status_updated_by: Optional[str] = None
    tenant_id: Optional[str] = None
    created_at: str
    updated_at: str


class DetectionListResponse(BaseModel):
    """Bounded, paginated list of persisted detections."""

    items: List[DetectionResponse]
    count: int
    total: int = Field(default=0, ge=0)
    limit: int
    offset: int = Field(default=0, ge=0)
    has_more: bool = False


class DetectionEvaluationRequest(BaseModel):
    """Validated parameters for executing deterministic rules over stored events."""

    model_config = ConfigDict(extra="forbid")

    start_time: Optional[str] = None
    end_time: Optional[str] = None
    rule_ids: Optional[List[str]] = None
    tenant_id: Optional[str] = None
    limit: int = Field(
        default=DEFAULT_EVALUATION_EVENT_LIMIT,
        ge=1,
        le=MAX_EVALUATION_EVENT_LIMIT,
    )

    @model_validator(mode="before")
    @classmethod
    def _pre_clean(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        cleaned = dict(data)
        if "limit" in cleaned and isinstance(cleaned["limit"], bool):
            raise ValueError("limit must be an integer")
        if "rule_ids" in cleaned and cleaned["rule_ids"] is not None:
            raw_rule_ids = cleaned["rule_ids"]
            if not isinstance(raw_rule_ids, list):
                raise ValueError("rule_ids must be a list of rule identifiers")
            if len(raw_rule_ids) > MAX_EVALUATION_RULE_IDS:
                raise ValueError(
                    f"rule_ids must contain at most {MAX_EVALUATION_RULE_IDS} entries"
                )
        for ts_field in ("start_time", "end_time"):
            val = cleaned.get(ts_field)
            if val is None:
                continue
            if not isinstance(val, str):
                raise ValueError(f"{ts_field} must be an ISO 8601 string")
            if not val.strip():
                cleaned[ts_field] = None
                continue
            if len(val) > 64 or has_unsafe_control_chars(val):
                raise ValueError(f"{ts_field} must be a valid bounded ISO 8601 timestamp")
        return cleaned

    @model_validator(mode="after")
    def _validate_bounds(self) -> "DetectionEvaluationRequest":
        self.start_time = _parse_utc_query_timestamp(self.start_time, "start_time")
        self.end_time = _parse_utc_query_timestamp(self.end_time, "end_time")
        if self.start_time is not None and self.end_time is not None:
            if self.start_time > self.end_time:
                raise ValueError("start_time must be less than or equal to end_time")
        if self.rule_ids is not None:
            normalized_ids: List[str] = []
            for raw_id in self.rule_ids:
                if not isinstance(raw_id, str) or not _RULE_ID_PATTERN.match(raw_id.strip()):
                    raise ValueError("Each rule_id must be a valid rule identifier")
                cleaned_id = raw_id.strip()
                if cleaned_id not in normalized_ids:
                    normalized_ids.append(cleaned_id)
            self.rule_ids = normalized_ids or None
        self.limit = _validate_int_bound(
            self.limit, "limit", min_val=1, max_val=MAX_EVALUATION_EVENT_LIMIT
        )
        return self


class DetectionRuleErrorSummary(BaseModel):
    """Sanitized summary when an isolated rule fails during execution."""

    rule_id: str
    error: str


class DetectionEvaluationResponse(BaseModel):
    """Summary returned after evaluating deterministic detection rules."""

    evaluated_events: int = Field(ge=0)
    skipped_ineligible_events: int = Field(ge=0)
    rules_executed: int = Field(ge=0)
    matches_found: int = Field(ge=0)
    created_count: int = Field(ge=0)
    updated_count: int = Field(ge=0)
    deduplicated_count: int = Field(ge=0)
    rule_errors: List[DetectionRuleErrorSummary] = Field(default_factory=list)
    detections: List[DetectionResponse] = Field(default_factory=list)
    alert_orchestration: Optional[Dict[str, Any]] = None


class DetectionQueryParams(BaseModel):
    """Validated query contract for `GET /api/v1/detections`."""

    rule_id: Optional[str] = None
    severity: Optional[int] = Field(default=None, ge=1, le=5)
    status: Optional[DetectionStatusEnum] = None
    start_time: Optional[str] = None
    end_time: Optional[str] = None
    sort_by: DetectionSortField = DetectionSortField.CREATED_AT
    sort_order: SortOrderEnum = SortOrderEnum.DESC
    limit: int = Field(default=DEFAULT_QUERY_LIMIT, ge=1, le=MAX_QUERY_LIMIT)
    offset: int = Field(default=DEFAULT_QUERY_OFFSET, ge=0, le=MAX_QUERY_OFFSET)

    @model_validator(mode="before")
    @classmethod
    def _pre_normalize_inputs(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        cleaned = dict(data)
        for int_field in ("severity", "limit", "offset"):
            if int_field in cleaned and isinstance(cleaned[int_field], bool):
                raise ValueError(f"{int_field} must be an integer")
        for opt_field in ("rule_id", "status", "start_time", "end_time"):
            val = cleaned.get(opt_field)
            if isinstance(val, str) and not val.strip():
                cleaned[opt_field] = None
        return cleaned

    @model_validator(mode="after")
    def _validate_all(self) -> "DetectionQueryParams":
        cleaned_rule_id = _clean_optional_str(self.rule_id, "rule_id")
        if cleaned_rule_id is not None:
            if has_unsafe_control_chars(cleaned_rule_id) or not _RULE_ID_PATTERN.match(
                cleaned_rule_id
            ):
                raise ValueError(
                    "rule_id must contain only alphanumeric, '.', '_', or '-' characters"
                )
            self.rule_id = cleaned_rule_id
        else:
            self.rule_id = None

        if self.severity is not None:
            self.severity = _validate_int_bound(self.severity, "severity", min_val=1, max_val=5)

        self.status = _validate_enum_field(self.status, DetectionStatusEnum, "status")
        self.start_time = _parse_utc_query_timestamp(self.start_time, "start_time")
        self.end_time = _parse_utc_query_timestamp(self.end_time, "end_time")
        if self.start_time is not None and self.end_time is not None:
            if self.start_time > self.end_time:
                raise ValueError("start_time must be less than or equal to end_time")

        sort_by_val = _validate_enum_field(self.sort_by, DetectionSortField, "sort_by")
        self.sort_by = (
            sort_by_val if sort_by_val is not None else DetectionSortField.CREATED_AT
        )
        sort_order_raw = (
            self.sort_order.lower() if isinstance(self.sort_order, str) else self.sort_order
        )
        sort_order_val = _validate_enum_field(sort_order_raw, SortOrderEnum, "sort_order")
        self.sort_order = sort_order_val if sort_order_val is not None else SortOrderEnum.DESC

        self.limit = _validate_int_bound(self.limit, "limit", min_val=1, max_val=MAX_QUERY_LIMIT)
        self.offset = _validate_int_bound(
            self.offset, "offset", min_val=0, max_val=MAX_QUERY_OFFSET
        )
        return self


class DetectionLifecycleHistoryEntry(BaseModel):
    """Immutable audit record of a single detection status transition."""

    history_id: str
    detection_id: str
    previous_status: DetectionStatusEnum
    new_status: DetectionStatusEnum
    changed_at: str
    actor: Optional[str] = None
    reason: Optional[str] = None


class DetectionStatusUpdateRequest(BaseModel):
    """
    Validated payload for `PATCH /api/v1/detections/{detection_id}/status`.
    Forbids extra fields and rejects non-canonical status aliases or coercion.
    Supports optional optimistic concurrency via `expected_previous_status`.
    """

    model_config = ConfigDict(extra="forbid")

    status: DetectionStatusEnum
    reason: Optional[str] = Field(default=None, max_length=MAX_LIFECYCLE_REASON_LENGTH)
    expected_previous_status: Optional[DetectionStatusEnum] = None

    @model_validator(mode="before")
    @classmethod
    def _reject_coercion(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        canonical_values = {s.value for s in DetectionStatusEnum}
        raw_status = data.get("status")
        if isinstance(raw_status, str) and raw_status not in canonical_values:
            raise ValueError(
                "status must be one of canonical lowercase values: open, acknowledged, closed, false_positive"
            )
        if "expected_previous_status" in data:
            raw_expected = data.get("expected_previous_status")
            if raw_expected is not None and (
                isinstance(raw_expected, bool)
                or not isinstance(raw_expected, (str, DetectionStatusEnum))
                or (
                    isinstance(raw_expected, str)
                    and raw_expected not in canonical_values
                )
            ):
                raise ValueError(
                    "expected_previous_status must be one of canonical lowercase values: open, acknowledged, closed, false_positive"
                )
        raw_reason = data.get("reason")
        if isinstance(raw_reason, str) and len(raw_reason) > MAX_LIFECYCLE_REASON_LENGTH:
            raise ValueError(
                f"reason must be at most {MAX_LIFECYCLE_REASON_LENGTH} characters"
            )
        return data

    @model_validator(mode="after")
    def _validate_reason(self) -> "DetectionStatusUpdateRequest":
        if self.reason is not None:
            if has_unsafe_control_chars(self.reason):
                raise ValueError("reason must not contain unsafe control characters")
            stripped = self.reason.strip()
            if not stripped:
                self.reason = None
            elif len(stripped) > MAX_LIFECYCLE_REASON_LENGTH:
                raise ValueError(
                    f"reason must be at most {MAX_LIFECYCLE_REASON_LENGTH} characters"
                )
            else:
                self.reason = stripped
        return self


class DetectionStatusUpdateResponse(BaseModel):
    """Response emitted after applying (or idempotently re-confirming) a status update."""

    detection: DetectionResponse
    previous_status: DetectionStatusEnum
    current_status: DetectionStatusEnum
    transitioned: bool
    idempotent: bool
    history_entry: Optional[DetectionLifecycleHistoryEntry] = None


class DetectionLifecycleHistoryQueryParams(BaseModel):
    """Validated query parameters for `GET /api/v1/detections/{detection_id}/history`."""

    sort_order: SortOrderEnum = SortOrderEnum.ASC
    limit: int = Field(default=DEFAULT_QUERY_LIMIT, ge=1, le=MAX_QUERY_LIMIT)
    offset: int = Field(default=DEFAULT_QUERY_OFFSET, ge=0, le=MAX_QUERY_OFFSET)

    @model_validator(mode="before")
    @classmethod
    def _reject_booleans(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        for int_field in ("limit", "offset"):
            if int_field in data and isinstance(data[int_field], bool):
                raise ValueError(f"{int_field} must be an integer")
        return data

    @model_validator(mode="after")
    def _validate_all(self) -> "DetectionLifecycleHistoryQueryParams":
        sort_raw = (
            self.sort_order.lower() if isinstance(self.sort_order, str) else self.sort_order
        )
        sort_val = _validate_enum_field(sort_raw, SortOrderEnum, "sort_order")
        self.sort_order = sort_val if sort_val is not None else SortOrderEnum.ASC
        self.limit = _validate_int_bound(self.limit, "limit", min_val=1, max_val=MAX_QUERY_LIMIT)
        self.offset = _validate_int_bound(
            self.offset, "offset", min_val=0, max_val=MAX_QUERY_OFFSET
        )
        return self


class DetectionLifecycleHistoryListResponse(BaseModel):
    """Paginated lifecycle history response for a single detection."""

    detection_id: str
    current_status: DetectionStatusEnum
    items: List[DetectionLifecycleHistoryEntry]
    count: int
    total: int = Field(default=0, ge=0)
    limit: int
    offset: int = Field(default=0, ge=0)
    has_more: bool = False


class DetectionResultSortField(str, Enum):
    """Allowlisted sortable columns on persisted `detection_results`."""

    CREATED_AT = "created_at"
    EVENT_TIMESTAMP = "event_timestamp"
    SEVERITY = "severity"
    CONFIDENCE = "confidence"
    DETECTOR_ID = "detector_id"
    DETECTOR_TYPE = "detector_type"


DETECTION_RESULT_SORT_TO_COLUMN_NAME: Dict[DetectionResultSortField, str] = {
    DetectionResultSortField.CREATED_AT: "created_at",
    DetectionResultSortField.EVENT_TIMESTAMP: "event_timestamp",
    DetectionResultSortField.SEVERITY: "severity",
    DetectionResultSortField.CONFIDENCE: "confidence",
    DetectionResultSortField.DETECTOR_ID: "detector_id",
    DetectionResultSortField.DETECTOR_TYPE: "detector_type",
}


class DetectionResultQueryParams(BaseModel):
    """
    Validated query contract for `GET /api/v1/detections/results`.

    Supports `detector_id` (max 128 chars) strictly separate from legacy Day 28
    `rule_id` (max 64 chars) and rejects unknown query parameters.
    """

    model_config = ConfigDict(extra="forbid")

    source_event_id: Optional[str] = None
    detector_id: Optional[str] = None
    detector_type: Optional[DetectorTypeEnum] = None
    severity: Optional[int] = Field(default=None, ge=1, le=5)
    min_severity: Optional[int] = Field(default=None, ge=1, le=5)
    start_time: Optional[str] = None
    end_time: Optional[str] = None
    sort_by: DetectionResultSortField = DetectionResultSortField.CREATED_AT
    sort_order: SortOrderEnum = SortOrderEnum.DESC
    limit: int = Field(default=DEFAULT_QUERY_LIMIT, ge=1, le=MAX_QUERY_LIMIT)
    offset: int = Field(default=DEFAULT_QUERY_OFFSET, ge=0, le=MAX_QUERY_OFFSET)

    @model_validator(mode="before")
    @classmethod
    def _pre_normalize_inputs(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        cleaned = dict(data)
        for int_field in ("severity", "min_severity", "limit", "offset"):
            if int_field in cleaned and isinstance(cleaned[int_field], bool):
                raise ValueError(f"{int_field} must be an integer")
        for opt_field in (
            "source_event_id",
            "detector_id",
            "detector_type",
            "start_time",
            "end_time",
        ):
            val = cleaned.get(opt_field)
            if isinstance(val, str) and not val.strip():
                cleaned[opt_field] = None
        return cleaned

    @model_validator(mode="after")
    def _validate_all(self) -> "DetectionResultQueryParams":
        cleaned_event_id = _clean_optional_str(self.source_event_id, "source_event_id")
        if cleaned_event_id is not None:
            canonical_event_id = parse_detection_uuid(cleaned_event_id)
            if canonical_event_id is None:
                raise ValueError("source_event_id must be a valid UUID v4")
            self.source_event_id = canonical_event_id
        else:
            self.source_event_id = None

        cleaned_detector_id = _clean_optional_str(self.detector_id, "detector_id")
        if cleaned_detector_id is not None:
            if (
                len(cleaned_detector_id) > MAX_DETECTOR_ID_LENGTH
                or has_unsafe_control_chars(cleaned_detector_id)
                or not _DETECTOR_ID_PATTERN.match(cleaned_detector_id)
            ):
                raise ValueError(
                    "detector_id must be 1-128 chars starting with alphanumeric and containing only alphanumeric, '.', '_', ':', or '-' characters"
                )
            self.detector_id = cleaned_detector_id
        else:
            self.detector_id = None

        self.detector_type = _validate_enum_field(
            self.detector_type, DetectorTypeEnum, "detector_type"
        )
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

        self.start_time = _parse_utc_query_timestamp(self.start_time, "start_time")
        self.end_time = _parse_utc_query_timestamp(self.end_time, "end_time")
        if self.start_time is not None and self.end_time is not None:
            if self.start_time > self.end_time:
                raise ValueError("start_time must be less than or equal to end_time")

        sort_by_val = _validate_enum_field(
            self.sort_by, DetectionResultSortField, "sort_by"
        )
        self.sort_by = (
            sort_by_val
            if sort_by_val is not None
            else DetectionResultSortField.CREATED_AT
        )
        sort_order_raw = (
            self.sort_order.lower()
            if isinstance(self.sort_order, str)
            else self.sort_order
        )
        sort_order_val = _validate_enum_field(
            sort_order_raw, SortOrderEnum, "sort_order"
        )
        self.sort_order = (
            sort_order_val if sort_order_val is not None else SortOrderEnum.DESC
        )

        self.limit = _validate_int_bound(
            self.limit, "limit", min_val=1, max_val=MAX_QUERY_LIMIT
        )
        self.offset = _validate_int_bound(
            self.offset, "offset", min_val=0, max_val=MAX_QUERY_OFFSET
        )
        return self


class DetectionResultListResponse(BaseModel):
    """Bounded, paginated list of persisted per-event DetectionResult items."""

    items: List[DetectionResult]
    count: int = Field(ge=0)
    total: int = Field(default=0, ge=0)
    limit: int = Field(ge=1, le=MAX_QUERY_LIMIT)
    offset: int = Field(default=0, ge=0, le=MAX_QUERY_OFFSET)
    has_more: bool = False


class SigmaRuleLevelEnum(str, Enum):
    """Canonical Sigma rule severity levels."""

    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class SigmaRuleCatalogQueryParams(BaseModel):
    """Validated query parameters for `GET /api/v1/detections/rules/sigma`."""

    model_config = ConfigDict(extra="forbid")

    level: Optional[SigmaRuleLevelEnum] = None
    status: Optional[str] = None
    product: Optional[str] = None
    category: Optional[str] = None
    service: Optional[str] = None
    limit: int = Field(default=DEFAULT_QUERY_LIMIT, ge=1, le=MAX_QUERY_LIMIT)
    offset: int = Field(default=DEFAULT_QUERY_OFFSET, ge=0, le=MAX_QUERY_OFFSET)

    @model_validator(mode="before")
    @classmethod
    def _pre_normalize_inputs(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        cleaned = dict(data)
        for int_field in ("limit", "offset"):
            if int_field in cleaned and isinstance(cleaned[int_field], bool):
                raise ValueError(f"{int_field} must be an integer")
        for opt_field in ("level", "status", "product", "category", "service"):
            val = cleaned.get(opt_field)
            if isinstance(val, str) and not val.strip():
                cleaned[opt_field] = None
        return cleaned

    @model_validator(mode="after")
    def _validate_all(self) -> "SigmaRuleCatalogQueryParams":
        self.level = _validate_enum_field(
            self.level, SigmaRuleLevelEnum, "level"
        )
        for field_name in ("status", "product", "category", "service"):
            raw_val = getattr(self, field_name)
            cleaned_val = _clean_optional_str(raw_val, field_name)
            if cleaned_val is not None:
                if (
                    len(cleaned_val) > MAX_SIGMA_FILTER_TOKEN_LENGTH
                    or has_unsafe_control_chars(cleaned_val)
                    or not _SIGMA_FILTER_TOKEN_PATTERN.match(cleaned_val)
                ):
                    raise ValueError(
                        f"{field_name} must be 1-{MAX_SIGMA_FILTER_TOKEN_LENGTH} alphanumeric/'.'/'_'/'-' characters"
                    )
                setattr(self, field_name, cleaned_val.lower())
            else:
                setattr(self, field_name, None)

        self.limit = _validate_int_bound(
            self.limit, "limit", min_val=1, max_val=MAX_QUERY_LIMIT
        )
        self.offset = _validate_int_bound(
            self.offset, "offset", min_val=0, max_val=MAX_QUERY_OFFSET
        )
        return self


class SigmaRuleCatalogItem(BaseModel):
    """
    Sanitized, read-only Sigma rule catalog entry exposed via API.
    Intentionally excludes filesystem paths (`source_path`, `rules_dir`),
    raw YAML content, secrets, and internal exceptions.
    """

    rule_id: str
    title: str
    description: str = Field(max_length=MAX_SIGMA_DESCRIPTION_LENGTH)
    author: Optional[str] = None
    status: str
    level: str
    severity: int = Field(ge=1, le=5)
    logsource: SigmaLogsourceSpec
    target_event_types: List[str] = Field(default_factory=list)
    mitre_tactics: List[str] = Field(default_factory=list)
    mitre_techniques: List[str] = Field(default_factory=list)
    tags: List[str] = Field(default_factory=list)
    rule_version: str
    rule_hash: str


class SigmaRuleCatalogListResponse(BaseModel):
    """Bounded, paginated read-only Sigma rule catalog response."""

    items: List[SigmaRuleCatalogItem]
    count: int = Field(ge=0)
    total: int = Field(default=0, ge=0)
    limit: int = Field(ge=1, le=MAX_QUERY_LIMIT)
    offset: int = Field(default=0, ge=0, le=MAX_QUERY_OFFSET)
    has_more: bool = False
    runtime_enabled: bool = False
    engine_available: bool = False
    catalog_available: bool = False


class SigmaEngineStatusEnum(str, Enum):
    """Sanitized operational status for Sigma detection subsystem."""

    DISABLED = "disabled"
    READY = "ready"
    DEGRADED = "degraded"
    UNAVAILABLE = "unavailable"


class SigmaDiagnosticIssueSummary(BaseModel):
    """Sanitized Sigma rule loading or configuration diagnostic without paths or secrets."""

    source_name: str = Field(max_length=128)
    error_type: str = Field(max_length=64)
    message: str = Field(max_length=MAX_SIGMA_DIAGNOSTIC_MESSAGE_LENGTH)


class SigmaEngineStatusResponse(BaseModel):
    """Read-only operational status snapshot for Sigma detection (never activates hooks)."""

    configured: bool
    engine_available: bool
    catalog_available: bool
    runtime_enabled: bool
    status: SigmaEngineStatusEnum
    loaded_rules_count: int = Field(ge=0)
    invalid_rules_count: int = Field(ge=0)
    http_ingestion_hook_active: bool = False
    kafka_ingestion_hook_active: bool = False
    diagnostics: List[SigmaDiagnosticIssueSummary] = Field(default_factory=list)
    diagnostic_message: Optional[str] = Field(
        default=None, max_length=MAX_SIGMA_DIAGNOSTIC_MESSAGE_LENGTH
    )
    checked_at: str
