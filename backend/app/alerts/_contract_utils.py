"""
Shared internal contract validation primitives for Week 7 Alert and Incident DTOs.

Note: Status enums, deduplication sentinel rules, and grouping semantics built on
these primitives remain PROPOSED pending cross-developer sign-off (DJ, Pranjal,
and Shreyash). No database migrations or API endpoints are wired by this module.
"""

from __future__ import annotations

from enum import Enum
from typing import Any, Dict, FrozenSet, Mapping, Optional, Sequence, Tuple, TypeVar

from app.events.query_contract import (
    _clean_optional_str,
    _clean_sanitized_filter_str,
    _parse_utc_query_timestamp,
    _validate_enum_field,
)
from app.events.validation import _UUID_V4_CANONICAL_RE, has_unsafe_control_chars

MAX_ASSIGNEE_LENGTH = 128
MAX_NOTES_LENGTH = 2000
MAX_RULE_FAMILY_LENGTH = 128
MAX_ALERT_TITLE_LENGTH = 255
MAX_DETECTORS_PER_FILTER = 1

_EnumT = TypeVar("_EnumT", bound=Enum)


def reject_boolean_int_fields(
    data: Any, field_names: Sequence[str]
) -> Any:
    """Reject Python booleans passed for integer fields (since bool subclasses int)."""
    if not isinstance(data, dict):
        return data
    for field_name in field_names:
        if field_name in data and isinstance(data[field_name], bool):
            raise ValueError(f"{field_name} must be an integer")
    return data


def pre_normalize_query_dict(
    data: Any,
    *,
    int_fields: Sequence[str],
    enum_fields: Sequence[str],
    opt_str_fields: Sequence[str],
) -> Any:
    """
    Pre-normalize query parameter mappings uniformly prior to Pydantic parsing,
    matching the canonical pattern in `NormalizedEventQueryParams`.
    """
    if not isinstance(data, dict):
        return data
    cleaned: Dict[str, Any] = dict(data)
    reject_boolean_int_fields(cleaned, int_fields)
    for enum_field in enum_fields:
        enum_val = cleaned.get(enum_field)
        if isinstance(enum_val, str):
            stripped_enum = enum_val.strip()
            cleaned[enum_field] = stripped_enum.lower() if stripped_enum else None
    for str_field in opt_str_fields:
        val = cleaned.get(str_field)
        if isinstance(val, str) and not val.strip():
            cleaned[str_field] = None
    return cleaned


def clean_bounded_text(
    value: Any,
    field_name: str,
    *,
    max_length: int,
    allow_multiline_tabs: bool = False,
) -> Optional[str]:
    """Validate optional bounded free-text fields against empty strings and control chars."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string")
    if has_unsafe_control_chars(value, allow_multiline_tabs=allow_multiline_tabs):
        raise ValueError(f"{field_name} must not contain unsafe control characters")
    stripped = value.strip()
    if not stripped:
        return None
    if len(stripped) > max_length:
        raise ValueError(f"{field_name} must be at most {max_length} characters")
    return stripped


def validate_optional_uuid_v4(value: Any, field_name: str) -> Optional[str]:
    """Validate and lowercase-canonicalize an optional UUID v4 filter value."""
    cleaned = _clean_optional_str(value, field_name)
    if cleaned is None:
        return None
    if has_unsafe_control_chars(cleaned) or not _UUID_V4_CANONICAL_RE.match(cleaned):
        raise ValueError(f"{field_name} must be a valid canonical UUID v4 string")
    return cleaned.lower()


def validate_utc_time_range(
    start_time: Any,
    end_time: Any,
) -> Tuple[Optional[str], Optional[str]]:
    """Parse UTC ISO 8601 bounds with timezone offsets and enforce start <= end."""
    parsed_start = _parse_utc_query_timestamp(start_time, "start_time")
    parsed_end = _parse_utc_query_timestamp(end_time, "end_time")
    if parsed_start is not None and parsed_end is not None and parsed_start > parsed_end:
        raise ValueError("start_time must be less than or equal to end_time")
    return parsed_start, parsed_end


def validate_strict_canonical_status_payload(
    data: Any,
    enum_cls: type[_EnumT],
    *,
    max_reason_length: int,
) -> Any:
    """
    Enforce strict canonical lowercase enum values without silent alias coercion
    for lifecycle PATCH payloads (matching `DetectionStatusUpdateRequest`).
    """
    if not isinstance(data, dict):
        return data
    canonical_values = {member.value for member in enum_cls}
    canonical_list = ", ".join(member.value for member in enum_cls)
    raw_status = data.get("status")
    if isinstance(raw_status, str) and raw_status not in canonical_values:
        raise ValueError(
            f"status must be one of canonical lowercase values: {canonical_list}"
        )
    if "expected_previous_status" in data:
        raw_expected = data.get("expected_previous_status")
        if raw_expected is not None and (
            isinstance(raw_expected, bool)
            or not isinstance(raw_expected, (str, enum_cls))
            or (isinstance(raw_expected, str) and raw_expected not in canonical_values)
        ):
            raise ValueError(
                "expected_previous_status must be one of canonical lowercase values: "
                f"{canonical_list}"
            )
    raw_reason = data.get("reason")
    if isinstance(raw_reason, str) and len(raw_reason) > max_reason_length:
        raise ValueError(f"reason must be at most {max_reason_length} characters")
    return data


def is_valid_fsm_transition(
    transitions: Mapping[_EnumT, FrozenSet[_EnumT]],
    current_status: _EnumT,
    target_status: _EnumT,
) -> bool:
    """Check whether moving from `current_status` to `target_status` is explicitly allowed."""
    if not isinstance(current_status, type(next(iter(transitions)))) or not isinstance(
        target_status, type(next(iter(transitions)))
    ):
        return False
    return target_status in transitions.get(current_status, frozenset())


def normalize_search_filter(
    value: Any, *, max_length: int
) -> Optional[str]:
    """Validate optional literal substring search query without unsafe control chars."""
    return _clean_sanitized_filter_str(value, "search", max_length=max_length)


def validate_sort_enum(
    value: Any, enum_cls: type[_EnumT], field_name: str, default: _EnumT
) -> _EnumT:
    """Normalize and apply default for an allowlisted sort enum field."""
    raw = value.lower() if isinstance(value, str) else value
    parsed = _validate_enum_field(raw, enum_cls, field_name)
    return parsed if parsed is not None else default


def validate_dual_sort_enum(
    value: Any,
    primary_enum: type[Enum],
    compat_enum: type[Enum],
    field_name: str,
    default: Enum,
) -> Enum:
    """
    Validate a sort field against both the canonical enum and Stage-compatible
    alias enum (e.g. `last_seen` vs `last_seen_at`) without duplicating logic.
    """
    if value is None:
        return default
    if isinstance(value, (primary_enum, compat_enum)):
        return value
    raw = value.lower() if isinstance(value, str) else value
    for candidate_cls in (primary_enum, compat_enum):
        try:
            parsed = _validate_enum_field(raw, candidate_cls, field_name)
            if parsed is not None:
                return parsed
        except ValueError:
            continue
    allowed = ", ".join(
        [m.value for m in primary_enum] + [m.value for m in compat_enum]
    )
    raise ValueError(f"{field_name} must be one of: {allowed}")


def enforce_severity_filter_bounds(
    severity: Optional[int],
    min_severity: Optional[int],
) -> Tuple[Optional[int], Optional[int]]:
    """Validate `[1, 5]` bounds and `min_severity <= severity` consistently."""
    if severity is not None and (severity < 1 or severity > 5):
        raise ValueError("severity must be between 1 and 5")
    if min_severity is not None and (min_severity < 1 or min_severity > 5):
        raise ValueError("min_severity must be between 1 and 5")
    if severity is not None and min_severity is not None and min_severity > severity:
        raise ValueError("min_severity must be less than or equal to severity")
    return severity, min_severity
