"""
AutoSOC Day 29 - Detection Lifecycle Policy & Integrity Validation
================================================================

Defines the domain-level detection lifecycle state machine, transition rules,
reason/actor validation, evidence immutability verification, history-chain
consistency checks, and atomic transaction coordination helpers.

Design boundaries:
  - Isolated from DJ's primary Day 28/29 persistence, repository, service, and
    API modules to avoid competing edits while providing an unambiguous shared
    policy contract aligned with ``app.detection.contracts.DetectionStatusEnum``.
  - Uses ``"open"`` as the canonical initial detection status (matching
    ``DetectionRecord``, migration ``005_create_detections.sql``, and frontend types).
  - Zero silent status/type coercion (e.g., ``"new"``, ``"false-positive"``, or
    ``"OPEN"`` are never silently coerced to valid statuses).
  - Treats all user-supplied reason text strictly as bounded plain string data,
    never executable, templated, or SQL-interpolated content.
  - Never fabricates actor identity when authentication is unavailable.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
import inspect
import re
from typing import Any, Dict, FrozenSet, Iterable, List, Mapping, Optional, Protocol, Sequence, Tuple
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, model_validator

from app.core.logging import sanitize_log_text
from app.detection.contracts import (
    ALLOWED_STATUS_TRANSITIONS,
    MAX_LIFECYCLE_REASON_LENGTH,
    DetectionStatusEnum,
)
from app.events.validation import has_unsafe_control_chars

LIFECYCLE_POLICY_VERSION = "0.2.0-day30"

MAX_DETECTION_ID_LENGTH = 64
MAX_LIFECYCLE_ACTOR_LENGTH = 128

_DETECTION_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_:-]{0,63}$")
_UUID_V4_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-4[0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$"
)
_UNTRUSTED_ACTOR_PLACEHOLDERS: FrozenSet[str] = frozenset(
    {
        "-",
        "(empty)",
        "null",
        "none",
        "n/a",
        "unknown",
        "anonymous",
        "anon",
        "unauthenticated",
        "default",
        "guest",
    }
)


class DetectionLifecycleStatusEnum(str, Enum):
    """Authoritative Day 29 detection triage lifecycle statuses."""

    OPEN = "open"
    ACKNOWLEDGED = "acknowledged"
    CLOSED = "closed"
    FALSE_POSITIVE = "false_positive"


INITIAL_LIFECYCLE_STATUS: DetectionLifecycleStatusEnum = (
    DetectionLifecycleStatusEnum.OPEN
)
ALLOWED_LIFECYCLE_STATUSES: FrozenSet[DetectionLifecycleStatusEnum] = frozenset(
    DetectionLifecycleStatusEnum
)
ALLOWED_LIFECYCLE_STATUS_VALUES: FrozenSet[str] = frozenset(
    s.value for s in DetectionLifecycleStatusEnum
)
TERMINAL_LIFECYCLE_STATUSES: FrozenSet[DetectionLifecycleStatusEnum] = frozenset(
    {
        DetectionLifecycleStatusEnum.CLOSED,
        DetectionLifecycleStatusEnum.FALSE_POSITIVE,
    }
)

# Day 29 initial forward-only triage contract derived directly from canonical
# `contracts.ALLOWED_STATUS_TRANSITIONS` (single source of truth; reopening unsupported).
PERMITTED_LIFECYCLE_TRANSITIONS: Mapping[
    DetectionLifecycleStatusEnum, FrozenSet[DetectionLifecycleStatusEnum]
] = {
    DetectionLifecycleStatusEnum(src.value): frozenset(
        DetectionLifecycleStatusEnum(dst.value) for dst in targets
    )
    for src, targets in ALLOWED_STATUS_TRANSITIONS.items()
}


# ---------------------------------------------------------------------------
# Predictable structured policy errors
# ---------------------------------------------------------------------------


class LifecyclePolicyError(ValueError):
    """Base error raised when a detection lifecycle update violates policy."""

    error_code: str = "lifecycle_policy_error"
    http_status_hint: int = 422

    def __init__(
        self,
        message: str,
        *,
        error_code: Optional[str] = None,
        http_status_hint: Optional[int] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        super().__init__(message)
        if error_code is not None:
            self.error_code = error_code
        if http_status_hint is not None:
            self.http_status_hint = http_status_hint
        self.message = message
        self.details: Dict[str, Any] = dict(details or {})

    def to_error_dict(self) -> Dict[str, Any]:
        """Return a sanitized dictionary representation suitable for API errors."""
        return {
            "error_code": self.error_code,
            "message": self.message,
            "details": dict(self.details),
        }


class UnknownLifecycleStatusError(LifecyclePolicyError):
    """Raised when a supplied status is unknown, empty, wrong-typed, or unaligned."""

    error_code = "unknown_lifecycle_status"
    http_status_hint = 422


class UnsupportedLifecycleTransitionError(LifecyclePolicyError):
    """Raised when a requested state transition is disallowed by the policy table."""

    error_code = "unsupported_lifecycle_transition"
    http_status_hint = 409


class RedundantLifecycleTransitionError(UnsupportedLifecycleTransitionError):
    """Raised when attempting a no-op update to the detection's current status."""

    error_code = "redundant_status_transition"
    http_status_hint = 409


class StaleLifecycleStateError(UnsupportedLifecycleTransitionError):
    """Raised when a lifecycle update targets a detection whose state changed concurrently."""

    error_code = "stale_lifecycle_state"
    http_status_hint = 409


class InvalidLifecycleReasonError(LifecyclePolicyError):
    """Raised when an optional lifecycle reason violates type, control-char, or length rules."""

    error_code = "invalid_lifecycle_reason"
    http_status_hint = 422


class InvalidLifecycleActorError(LifecyclePolicyError):
    """Raised when actor attribution is malformed, placeholder-based, or spoofed."""

    error_code = "invalid_lifecycle_actor"
    http_status_hint = 422


class InvalidDetectionIdentifierError(LifecyclePolicyError):
    """Raised when a target detection_id is malformed or missing."""

    error_code = "invalid_detection_id"
    http_status_hint = 422


class DetectionNotFoundError(LifecyclePolicyError):
    """Raised when a lifecycle update targets a non-existent detection."""

    error_code = "detection_not_found"
    http_status_hint = 404


class DetectionImmutabilityViolationError(LifecyclePolicyError):
    """Raised if immutable detection attributes or evidence change during lifecycle updates."""

    error_code = "detection_immutability_violation"
    http_status_hint = 500


class InvalidLifecycleHistoryError(LifecyclePolicyError):
    """Raised when detection lifecycle history entries violate chain or transition invariants."""

    error_code = "invalid_lifecycle_history"
    http_status_hint = 409


# ---------------------------------------------------------------------------
# Field validators (strict, zero silent coercion)
# ---------------------------------------------------------------------------


def parse_lifecycle_status(
    value: Any, *, field_name: str = "status"
) -> DetectionLifecycleStatusEnum:
    """
    Strictly parse a Day 29 lifecycle status without silent coercion.

    Accepts ``DetectionLifecycleStatusEnum``, aligned ``DetectionStatusEnum``, or
    exact lowercase canonical strings (``"open"``, ``"acknowledged"``, ``"closed"``,
    ``"false_positive"``). Rejects aliases (``"new"``, ``"false-positive"``),
    case variants (``"OPEN"``), outer whitespace (``" open "``), booleans,
    numbers, unrelated Enum types, and ``None``.
    """
    if isinstance(value, DetectionLifecycleStatusEnum):
        return value
    if isinstance(value, DetectionStatusEnum):
        return DetectionLifecycleStatusEnum(value.value)
    if isinstance(value, Enum) or type(value) is not str:
        raise UnknownLifecycleStatusError(
            f"{field_name} must be a valid lifecycle status string "
            f"({', '.join(sorted(ALLOWED_LIFECYCLE_STATUS_VALUES))})",
            details={"field": field_name, "received_type": type(value).__name__},
        )
    if has_unsafe_control_chars(value) or value not in ALLOWED_LIFECYCLE_STATUS_VALUES:
        safe_token = sanitize_log_text(value, max_length=40) if len(value) <= 64 else "<oversized>"
        raise UnknownLifecycleStatusError(
            f"Unsupported lifecycle status value for '{field_name}'",
            details={
                "field": field_name,
                "allowed_statuses": sorted(ALLOWED_LIFECYCLE_STATUS_VALUES),
                "received_preview": safe_token,
            },
        )
    return DetectionLifecycleStatusEnum(value)


def validate_detection_id(
    detection_id: Any, *, strict_uuid: bool = False, field_name: str = "detection_id"
) -> str:
    """Validate target detection identifier without allowing path/control-char injection."""
    if not isinstance(detection_id, str) or has_unsafe_control_chars(detection_id):
        raise InvalidDetectionIdentifierError(
            f"{field_name} must be a non-empty identifier string without control characters",
            details={"field": field_name},
        )
    stripped = detection_id.strip()
    if stripped != detection_id or not stripped or len(stripped) > MAX_DETECTION_ID_LENGTH:
        raise InvalidDetectionIdentifierError(
            f"{field_name} must be 1-{MAX_DETECTION_ID_LENGTH} non-whitespace characters",
            details={"field": field_name},
        )
    pattern = _UUID_V4_RE if strict_uuid else _DETECTION_ID_RE
    if not pattern.fullmatch(stripped):
        raise InvalidDetectionIdentifierError(
            f"{field_name} has an invalid identifier format",
            details={"field": field_name, "strict_uuid": strict_uuid},
        )
    return stripped


def validate_lifecycle_reason(
    reason: Any, *, field_name: str = "reason"
) -> Optional[str]:
    """
    Validate optional lifecycle transition reason text as inert plain data.

    Rejects non-string types, strings over ``MAX_LIFECYCLE_REASON_LENGTH``, and
    strings containing unsafe control/Bidi characters (including CR/LF log injection).
    Preserves punctuation/markup characters verbatim without interpretation.
    """
    if reason is None:
        return None
    if not isinstance(reason, str):
        raise InvalidLifecycleReasonError(
            f"{field_name} must be a string when provided",
            details={"field": field_name, "received_type": type(reason).__name__},
        )
    if len(reason) > MAX_LIFECYCLE_REASON_LENGTH:
        raise InvalidLifecycleReasonError(
            f"{field_name} must not exceed {MAX_LIFECYCLE_REASON_LENGTH} characters",
            details={"field": field_name, "max_length": MAX_LIFECYCLE_REASON_LENGTH},
        )
    if has_unsafe_control_chars(reason):
        raise InvalidLifecycleReasonError(
            f"{field_name} must not contain control characters",
            details={"field": field_name},
        )
    stripped = reason.strip()
    return stripped if stripped else None


def validate_lifecycle_actor(
    actor: Any,
    *,
    auth_verified: Optional[bool] = None,
    field_name: str = "actor",
) -> Optional[str]:
    """
    Validate optional actor attribution while preventing identity fabrication.

    When ``auth_verified is False`` (no verified authentication context):
      - ``None`` returns ``None`` cleanly (never fabricates `"system"`, `"admin"`, etc.).
      - Any non-``None`` claimed actor raises ``InvalidLifecycleActorError``.
    """
    if auth_verified is False:
        if actor is not None:
            raise InvalidLifecycleActorError(
                "Actor identity cannot be supplied or fabricated when authentication is unavailable",
                error_code="unverified_actor_claim",
                details={"field": field_name},
            )
        return None

    if actor is None:
        return None
    if not isinstance(actor, str):
        raise InvalidLifecycleActorError(
            f"{field_name} must be a string when provided",
            details={"field": field_name, "received_type": type(actor).__name__},
        )
    if len(actor) > MAX_LIFECYCLE_ACTOR_LENGTH:
        raise InvalidLifecycleActorError(
            f"{field_name} must not exceed {MAX_LIFECYCLE_ACTOR_LENGTH} characters",
            details={"field": field_name, "max_length": MAX_LIFECYCLE_ACTOR_LENGTH},
        )
    if has_unsafe_control_chars(actor):
        raise InvalidLifecycleActorError(
            f"{field_name} must not contain control characters",
            details={"field": field_name},
        )
    stripped = actor.strip()
    if not stripped or stripped.lower() in _UNTRUSTED_ACTOR_PLACEHOLDERS:
        raise InvalidLifecycleActorError(
            f"{field_name} must not be empty or a synthetic placeholder identity",
            details={"field": field_name},
        )
    return stripped


def resolve_authenticated_actor(
    authenticated_principal: Optional[str], *, auth_available: bool
) -> Optional[str]:
    """Safely resolve actor identity for audit trails without fabrication."""
    if not auth_available:
        return None
    return validate_lifecycle_actor(
        authenticated_principal, auth_verified=True, field_name="authenticated_principal"
    )


def _normalize_utc_datetime(value: Any, *, field_name: str = "changed_at") -> datetime:
    if isinstance(value, datetime):
        if value.tzinfo is None:
            raise InvalidLifecycleHistoryError(
                f"{field_name} must be timezone-aware UTC",
                details={"field": field_name},
            )
        return value.astimezone(timezone.utc)
    if isinstance(value, str) and value.strip():
        raw = value.strip()
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(raw)
        except ValueError as exc:
            raise InvalidLifecycleHistoryError(
                f"{field_name} is not a valid ISO 8601 timestamp",
                details={"field": field_name},
            ) from exc
        if parsed.tzinfo is None:
            raise InvalidLifecycleHistoryError(
                f"{field_name} must include a timezone offset",
                details={"field": field_name},
            )
        return parsed.astimezone(timezone.utc)
    raise InvalidLifecycleHistoryError(
        f"{field_name} must be a timezone-aware datetime or ISO 8601 timestamp",
        details={"field": field_name},
    )


# ---------------------------------------------------------------------------
# Transition evaluation and request contract
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class LifecycleTransitionDecision:
    """Validated outcome of evaluating a status transition against policy."""

    from_status: DetectionLifecycleStatusEnum
    to_status: DetectionLifecycleStatusEnum
    changed: bool
    should_record_history: bool
    reason: Optional[str] = None
    actor_id: Optional[str] = None
    expected_previous_status: Optional[DetectionLifecycleStatusEnum] = None


class LifecycleUpdateRequest(BaseModel):
    """
    Validated external request contract for detection lifecycle updates.
    Rejects extra/unexpected fields, unsafe status coercion, and unsafe reasons.
    Supports optional optimistic concurrency via ``expected_previous_status``.
    """

    model_config = ConfigDict(extra="forbid")

    status: DetectionLifecycleStatusEnum
    reason: Optional[str] = None
    expected_previous_status: Optional[DetectionLifecycleStatusEnum] = None

    @model_validator(mode="before")
    @classmethod
    def _validate_inputs(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            raise ValueError("Lifecycle update payload must be a JSON object")
        cleaned = dict(data)
        cleaned["status"] = parse_lifecycle_status(
            cleaned.get("status"), field_name="status"
        )
        if "reason" in cleaned:
            cleaned["reason"] = validate_lifecycle_reason(
                cleaned.get("reason"), field_name="reason"
            )
        if cleaned.get("expected_previous_status") is not None:
            cleaned["expected_previous_status"] = parse_lifecycle_status(
                cleaned.get("expected_previous_status"),
                field_name="expected_previous_status",
            )
        return cleaned


def verify_lifecycle_policy_integrity() -> None:
    """
    Verify internal invariants of the canonical Day 29/30 detection lifecycle policy
    and its parity with ``app.detection.contracts.ALLOWED_STATUS_TRANSITIONS``.
    """
    if INITIAL_LIFECYCLE_STATUS != DetectionLifecycleStatusEnum.OPEN:
        raise LifecyclePolicyError("Initial lifecycle status must be canonical 'open'")
    if ALLOWED_LIFECYCLE_STATUS_VALUES != {s.value for s in DetectionStatusEnum}:
        raise LifecyclePolicyError(
            "DetectionLifecycleStatusEnum diverges from contracts.DetectionStatusEnum"
        )
    if len(ALLOWED_STATUS_TRANSITIONS) != len(ALLOWED_LIFECYCLE_STATUSES):
        raise LifecyclePolicyError("Transition table does not cover all lifecycle statuses")
    for src, targets in PERMITTED_LIFECYCLE_TRANSITIONS.items():
        if src in targets:
            raise LifecyclePolicyError(f"Self-transition forbidden in transition graph for '{src.value}'")
        if src in TERMINAL_LIFECYCLE_STATUSES and targets:
            raise LifecyclePolicyError(f"Terminal status '{src.value}' must have zero outgoing transitions")
        contract_targets = {
            t.value for t in ALLOWED_STATUS_TRANSITIONS.get(DetectionStatusEnum(src.value), frozenset())
        }
        if {t.value for t in targets} != contract_targets:
            raise LifecyclePolicyError(f"Policy graph diverges from contracts for '{src.value}'")
        for dst in targets:
            if src not in TERMINAL_LIFECYCLE_STATUSES and dst == DetectionLifecycleStatusEnum.OPEN:
                raise LifecyclePolicyError("Reopening transitions back to 'open' are forbidden")


def is_transition_permitted(
    current_status: Any, target_status: Any
) -> bool:
    """
    Return True strictly when `(current_status, target_status)` is one of the
    permitted non-identity lifecycle transitions. Returns False cleanly on
    unknown statuses or self-transitions without raising.
    """
    try:
        cur = parse_lifecycle_status(current_status, field_name="current_status")
        tgt = parse_lifecycle_status(target_status, field_name="target_status")
    except UnknownLifecycleStatusError:
        return False
    return tgt in PERMITTED_LIFECYCLE_TRANSITIONS[cur]


def validate_lifecycle_transition(
    current_status: Any,
    target_status: Any,
    *,
    reason: Any = None,
    actor: Any = None,
    auth_verified: Optional[bool] = False,
    allow_idempotent_noop: bool = False,
    expected_previous_status: Optional[Any] = None,
) -> LifecycleTransitionDecision:
    """
    Validate a proposed status transition, optimistic previous-status expectation,
    reason, and actor against the canonical Day 29/30 policy.

    - Fail-closed actor verification: ``auth_verified`` defaults to ``False`` so
      unauthenticated callers cannot supply or impersonate an actor identity.
    - When ``expected_previous_status`` is supplied and differs from ``current_status``,
      raises ``StaleLifecycleStateError`` (HTTP 409) before evaluating idempotency or
      forward transitions.
    - Same-status updates raise ``RedundantLifecycleTransitionError`` unless
      ``allow_idempotent_noop=True``, in which case ``changed=False`` and
      ``should_record_history=False`` (never produces duplicate history).
    """
    cur = parse_lifecycle_status(current_status, field_name="current_status")
    tgt = parse_lifecycle_status(target_status, field_name="target_status")
    clean_reason = validate_lifecycle_reason(reason, field_name="reason")
    effective_auth_verified = True if auth_verified is True else False
    clean_actor = validate_lifecycle_actor(
        actor, auth_verified=effective_auth_verified, field_name="actor"
    )

    parsed_expected: Optional[DetectionLifecycleStatusEnum] = None
    if expected_previous_status is not None:
        parsed_expected = parse_lifecycle_status(
            expected_previous_status, field_name="expected_previous_status"
        )
        if cur != parsed_expected:
            raise StaleLifecycleStateError(
                f"Stale lifecycle state: expected previous status '{parsed_expected.value}', "
                f"but persisted status is '{cur.value}'",
                details={
                    "expected_previous_status": parsed_expected.value,
                    "actual_current_status": cur.value,
                    "target_status": tgt.value,
                },
            )

    if cur == tgt:
        if not allow_idempotent_noop:
            raise RedundantLifecycleTransitionError(
                f"Detection is already in status '{cur.value}'",
                details={
                    "current_status": cur.value,
                    "target_status": tgt.value,
                    "permitted_targets": sorted(
                        s.value for s in PERMITTED_LIFECYCLE_TRANSITIONS[cur]
                    ),
                },
            )
        return LifecycleTransitionDecision(
            from_status=cur,
            to_status=tgt,
            changed=False,
            should_record_history=False,
            reason=clean_reason,
            actor_id=clean_actor,
            expected_previous_status=parsed_expected,
        )

    allowed_targets = PERMITTED_LIFECYCLE_TRANSITIONS[cur]
    if tgt not in allowed_targets:
        raise UnsupportedLifecycleTransitionError(
            f"Transition from '{cur.value}' to '{tgt.value}' is not permitted",
            details={
                "current_status": cur.value,
                "target_status": tgt.value,
                "permitted_targets": sorted(s.value for s in allowed_targets),
            },
        )

    return LifecycleTransitionDecision(
        from_status=cur,
        to_status=tgt,
        changed=True,
        should_record_history=True,
        reason=clean_reason,
        actor_id=clean_actor,
        expected_previous_status=parsed_expected,
    )


# ---------------------------------------------------------------------------
# Detection immutability snapshot & verification
# ---------------------------------------------------------------------------


def _read_attr_or_key(obj: Any, name: str, alt_name: Optional[str] = None) -> Any:
    if isinstance(obj, Mapping):
        if name in obj:
            return obj[name]
        if alt_name and alt_name in obj:
            return obj[alt_name]
        return None
    if hasattr(obj, name):
        return getattr(obj, name)
    if alt_name and hasattr(obj, alt_name):
        return getattr(obj, alt_name)
    return None


def _freeze_evidence_refs(raw_refs: Any) -> Tuple[Dict[str, Any], ...]:
    if not raw_refs:
        return ()
    frozen: List[Dict[str, Any]] = []
    for item in raw_refs:
        if isinstance(item, BaseModel):
            frozen.append(copy.deepcopy(item.model_dump()))
        elif isinstance(item, Mapping):
            frozen.append(copy.deepcopy(dict(item)))
        else:
            frozen.append(
                {
                    "event_id": getattr(item, "event_id", None),
                    "timestamp": getattr(item, "timestamp", None),
                    "host": getattr(item, "host", None),
                    "event_type": getattr(item, "event_type", None),
                }
            )
    return tuple(frozen)


@dataclass(frozen=True)
class DetectionImmutableSnapshot:
    """Deep-copied snapshot of detection fields that must never mutate on triage updates."""

    detection_id: str
    dedup_key: Optional[str]
    rule_id: str
    rule_name: str
    severity: int
    detection_timestamp: str
    first_observed_timestamp: str
    last_observed_timestamp: str
    matched_event_count: int
    matched_condition_summary: str
    evidence_event_ids: Tuple[str, ...]
    evidence_refs: Tuple[Dict[str, Any], ...]
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    destination_port: Optional[int] = None
    host: Optional[str] = None
    user_name: Optional[str] = None
    domain: Optional[str] = None
    created_at: Any = None


def _read_required_int(detection: Any, field_name: str) -> int:
    val = _read_attr_or_key(detection, field_name)
    if isinstance(val, bool) or not isinstance(val, int):
        raise DetectionImmutabilityViolationError(
            f"Detection field '{field_name}' must be an integer",
            details={"field": field_name},
        )
    return val


def capture_detection_snapshot(detection: Any) -> DetectionImmutableSnapshot:
    """Capture an immutable pre-update snapshot from an ORM model, DTO, or dict."""
    if detection is None:
        raise DetectionNotFoundError("Target detection does not exist")

    raw_ev_ids = _read_attr_or_key(detection, "evidence_event_ids") or []
    return DetectionImmutableSnapshot(
        detection_id=str(_read_attr_or_key(detection, "detection_id") or ""),
        dedup_key=_read_attr_or_key(detection, "dedup_key"),
        rule_id=str(_read_attr_or_key(detection, "rule_id") or ""),
        rule_name=str(_read_attr_or_key(detection, "rule_name") or ""),
        severity=_read_required_int(detection, "severity"),
        detection_timestamp=str(_read_attr_or_key(detection, "detection_timestamp") or ""),
        first_observed_timestamp=str(
            _read_attr_or_key(detection, "first_observed_timestamp") or ""
        ),
        last_observed_timestamp=str(
            _read_attr_or_key(detection, "last_observed_timestamp") or ""
        ),
        matched_event_count=_read_required_int(detection, "matched_event_count"),
        matched_condition_summary=str(
            _read_attr_or_key(detection, "matched_condition_summary") or ""
        ),
        evidence_event_ids=tuple(str(eid) for eid in raw_ev_ids),
        evidence_refs=_freeze_evidence_refs(_read_attr_or_key(detection, "evidence_refs")),
        source_ip=_read_attr_or_key(detection, "source_ip"),
        destination_ip=_read_attr_or_key(detection, "destination_ip"),
        destination_port=_read_attr_or_key(detection, "destination_port"),
        host=_read_attr_or_key(detection, "host"),
        user_name=_read_attr_or_key(detection, "user_name", "user"),
        domain=_read_attr_or_key(detection, "domain"),
        created_at=_read_attr_or_key(detection, "created_at"),
    )


_IMMUTABLE_FIELD_NAMES: Tuple[str, ...] = (
    "detection_id",
    "dedup_key",
    "rule_id",
    "rule_name",
    "severity",
    "detection_timestamp",
    "first_observed_timestamp",
    "last_observed_timestamp",
    "matched_event_count",
    "matched_condition_summary",
    "evidence_event_ids",
    "evidence_refs",
    "source_ip",
    "destination_ip",
    "destination_port",
    "host",
    "user_name",
    "domain",
    "created_at",
)


def verify_detection_immutability(
    before: DetectionImmutableSnapshot, after_detection: Any
) -> None:
    """
    Verify that a detection's identity, dedup_key, rule metadata, severity,
    timestamps, entity context, and source evidence remained unchanged.
    """
    if after_detection is None:
        raise DetectionImmutabilityViolationError(
            "Detection missing after lifecycle update",
            details={"mutated_fields": ["detection_missing"]},
        )

    after = capture_detection_snapshot(after_detection)
    mutated: List[str] = []
    for attr in _IMMUTABLE_FIELD_NAMES:
        before_val = getattr(before, attr)
        after_val = getattr(after, attr)
        # Allow public DTOs (e.g. DetectionResponse) that omit internal `dedup_key`,
        # while still catching explicit `dedup_key=None` mutation on ORM records/dicts.
        if attr == "dedup_key" and after_val is None:
            omits_dedup_key = (
                "dedup_key" not in after_detection
                if isinstance(after_detection, Mapping)
                else not hasattr(after_detection, "dedup_key")
            )
            if omits_dedup_key:
                continue
        if attr == "created_at" and before_val != after_val:
            try:
                if (
                    before_val is not None
                    and after_val is not None
                    and abs(
                        (
                            _normalize_utc_datetime(before_val, field_name="created_at")
                            - _normalize_utc_datetime(after_val, field_name="created_at")
                        ).total_seconds()
                    )
                    <= 1e-6
                ):
                    continue
            except InvalidLifecycleHistoryError:
                pass
        if before_val != after_val:
            mutated.append(attr)

    if mutated:
        raise DetectionImmutabilityViolationError(
            f"Lifecycle update illegally altered immutable detection fields: {', '.join(mutated)}",
            details={"detection_id": before.detection_id, "mutated_fields": mutated},
        )


# ---------------------------------------------------------------------------
# Lifecycle history consistency & atomic update coordination
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class LifecycleHistoryEntrySpec:
    """Canonical representation of one detection lifecycle state transition record."""

    detection_id: str
    from_status: DetectionLifecycleStatusEnum
    to_status: DetectionLifecycleStatusEnum
    changed_at: datetime
    reason: Optional[str] = None
    actor_id: Optional[str] = None
    history_id: Optional[str] = None


@dataclass(frozen=True)
class LifecycleUpdatePlan:
    """Atomic plan linking a validated status change with its history record."""

    detection_id: str
    before_snapshot: DetectionImmutableSnapshot
    decision: LifecycleTransitionDecision
    history_entry: Optional[LifecycleHistoryEntrySpec]


def _coerce_history_entry(
    raw_entry: Any, *, auth_verified: Optional[bool] = None
) -> LifecycleHistoryEntrySpec:
    if isinstance(raw_entry, LifecycleHistoryEntrySpec):
        detection_id = validate_detection_id(raw_entry.detection_id)
        from_status = parse_lifecycle_status(raw_entry.from_status, field_name="from_status")
        to_status = parse_lifecycle_status(raw_entry.to_status, field_name="to_status")
        changed_at = _normalize_utc_datetime(raw_entry.changed_at, field_name="changed_at")
        reason = validate_lifecycle_reason(raw_entry.reason, field_name="reason")
        actor_raw = raw_entry.actor_id
        history_id = raw_entry.history_id
    else:
        detection_id = validate_detection_id(_read_attr_or_key(raw_entry, "detection_id"))
        from_status = parse_lifecycle_status(
            _read_attr_or_key(raw_entry, "from_status", "previous_status"),
            field_name="from_status",
        )
        to_status = parse_lifecycle_status(
            _read_attr_or_key(raw_entry, "to_status", "new_status"),
            field_name="to_status",
        )
        changed_at = _normalize_utc_datetime(
            _read_attr_or_key(raw_entry, "changed_at", "created_at"),
            field_name="changed_at",
        )
        reason = validate_lifecycle_reason(
            _read_attr_or_key(raw_entry, "reason"), field_name="reason"
        )
        actor_raw = _read_attr_or_key(raw_entry, "actor_id", "changed_by")
        history_id = _read_attr_or_key(raw_entry, "history_id", "id")

    actor_id = validate_lifecycle_actor(
        actor_raw, auth_verified=auth_verified, field_name="actor_id"
    )
    clean_history_id: Optional[str] = None
    if history_id is not None:
        if isinstance(history_id, bool):
            raise InvalidLifecycleHistoryError(
                "history_id must not be a boolean",
                details={"field": "history_id"},
            )
        raw_hid = str(history_id) if isinstance(history_id, int) else history_id
        clean_history_id = validate_detection_id(raw_hid, field_name="history_id")

    return LifecycleHistoryEntrySpec(
        detection_id=detection_id,
        from_status=from_status,
        to_status=to_status,
        changed_at=changed_at,
        reason=reason,
        actor_id=actor_id,
        history_id=clean_history_id,
    )


def validate_history_entry(
    entry: Any,
    *,
    expected_detection_id: Optional[str] = None,
    auth_verified: Optional[bool] = None,
) -> LifecycleHistoryEntrySpec:
    """Validate an individual lifecycle history record against Day 29 invariants."""
    try:
        spec = _coerce_history_entry(entry, auth_verified=auth_verified)
    except LifecyclePolicyError as exc:
        if isinstance(exc, InvalidLifecycleHistoryError):
            raise
        raise InvalidLifecycleHistoryError(
            f"Invalid lifecycle history entry: {exc.message}",
            details={"cause": exc.error_code, **exc.details},
        ) from exc

    if expected_detection_id is not None and spec.detection_id != expected_detection_id:
        raise InvalidLifecycleHistoryError(
            "History entry belongs to a different detection_id",
            details={
                "expected_detection_id": expected_detection_id,
                "entry_detection_id": spec.detection_id,
            },
        )
    if auth_verified is False and spec.actor_id is not None:
        raise InvalidLifecycleHistoryError(
            "History entry must not contain a fabricated actor when authentication is unavailable",
            details={"detection_id": spec.detection_id},
        )
    if spec.from_status == spec.to_status:
        raise InvalidLifecycleHistoryError(
            f"History entry cannot record a redundant no-op transition '{spec.from_status.value}'",
            details={
                "detection_id": spec.detection_id,
                "status": spec.from_status.value,
            },
        )
    if not is_transition_permitted(spec.from_status, spec.to_status):
        raise InvalidLifecycleHistoryError(
            f"History entry contains disallowed transition '{spec.from_status.value}' -> '{spec.to_status.value}'",
            details={
                "from_status": spec.from_status.value,
                "to_status": spec.to_status.value,
            },
        )
    return spec


def validate_lifecycle_history_chain(
    entries: Sequence[Any],
    *,
    detection_id: Optional[str] = None,
    initial_status: DetectionLifecycleStatusEnum = INITIAL_LIFECYCLE_STATUS,
    current_status: Optional[Any] = None,
    auth_verified: Optional[bool] = None,
) -> List[LifecycleHistoryEntrySpec]:
    """
    Validate that an ordered sequence of lifecycle history entries is contiguous,
    monotonically timestamped, free of duplicate no-op entries, and reconciles with
    the detection's current status.
    """
    expected_det_id = (
        validate_detection_id(detection_id) if detection_id is not None else None
    )
    resolved_current = (
        parse_lifecycle_status(current_status, field_name="current_status")
        if current_status is not None
        else None
    )

    validated: List[LifecycleHistoryEntrySpec] = []
    seen_history_ids: set[str] = set()
    expected_from = initial_status
    prev_ts: Optional[datetime] = None

    for idx, raw_entry in enumerate(entries):
        spec = validate_history_entry(
            raw_entry,
            expected_detection_id=expected_det_id,
            auth_verified=auth_verified,
        )
        if spec.detection_id is not None and expected_det_id is None:
            expected_det_id = spec.detection_id
        if spec.history_id is not None:
            if spec.history_id in seen_history_ids:
                raise InvalidLifecycleHistoryError(
                    f"Duplicate history_id '{spec.history_id}' in lifecycle history chain",
                    details={"index": idx, "history_id": spec.history_id},
                )
            seen_history_ids.add(spec.history_id)

        if spec.from_status != expected_from:
            raise InvalidLifecycleHistoryError(
                f"History discontinuity at index {idx}: expected from_status='{expected_from.value}', "
                f"got '{spec.from_status.value}'",
                details={
                    "index": idx,
                    "expected_from_status": expected_from.value,
                    "actual_from_status": spec.from_status.value,
                },
            )
        if prev_ts is not None and spec.changed_at < prev_ts:
            raise InvalidLifecycleHistoryError(
                f"History timestamps are out of order at index {idx}",
                details={"index": idx},
            )

        expected_from = spec.to_status
        prev_ts = spec.changed_at
        validated.append(spec)

    if resolved_current is not None and expected_from != resolved_current:
        raise InvalidLifecycleHistoryError(
            f"History final status '{expected_from.value}' contradicts detection status '{resolved_current.value}'",
            details={
                "history_final_status": expected_from.value,
                "current_status": resolved_current.value,
            },
        )

    return validated


def verify_detection_and_history_consistency(
    detection: Any,
    history_entries: Sequence[Any],
    *,
    auth_verified: Optional[bool] = False,
    initial_status: DetectionLifecycleStatusEnum = INITIAL_LIFECYCLE_STATUS,
) -> List[LifecycleHistoryEntrySpec]:
    """
    Validate cross-entity consistency between a persisted/returned detection and
    its chronological lifecycle history records (status, timestamps, actor, and evidence integrity).
    """
    if detection is None:
        raise DetectionNotFoundError("Target detection does not exist")

    snapshot = capture_detection_snapshot(detection)
    det_id = validate_detection_id(snapshot.detection_id)
    det_status = parse_lifecycle_status(
        _read_attr_or_key(detection, "status"), field_name="status"
    )
    validated_chain = validate_lifecycle_history_chain(
        history_entries,
        detection_id=det_id,
        initial_status=initial_status,
        current_status=det_status,
        auth_verified=auth_verified,
    )

    status_updated_at = _read_attr_or_key(detection, "status_updated_at")
    status_updated_by = _read_attr_or_key(detection, "status_updated_by", "actor")

    if not validated_chain:
        if status_updated_at is not None:
            raise InvalidLifecycleHistoryError(
                "Detection has status_updated_at set without lifecycle history",
                details={"detection_id": det_id},
            )
        if status_updated_by is not None:
            raise InvalidLifecycleHistoryError(
                "Detection has status_updated_by set without lifecycle history",
                details={"detection_id": det_id},
            )
        return validated_chain

    last_entry = validated_chain[-1]
    if auth_verified is False and status_updated_by is not None:
        raise InvalidLifecycleHistoryError(
            "Detection status_updated_by must remain None when authentication is unavailable",
            details={"detection_id": det_id},
        )
    has_status_updated_by_field = (
        ("status_updated_by" in detection or "actor" in detection)
        if isinstance(detection, Mapping)
        else (hasattr(detection, "status_updated_by") or hasattr(detection, "actor"))
    )
    if has_status_updated_by_field and status_updated_by != last_entry.actor_id:
        raise InvalidLifecycleHistoryError(
            "Detection status_updated_by disagrees with latest lifecycle history actor",
            details={"detection_id": det_id},
        )

    has_status_updated_at_field = (
        "status_updated_at" in detection
        if isinstance(detection, Mapping)
        else hasattr(detection, "status_updated_at")
    )
    if has_status_updated_at_field:
        if status_updated_at is None:
            raise InvalidLifecycleHistoryError(
                "Detection with lifecycle history is missing status_updated_at",
                details={"detection_id": det_id},
            )
        updated_at_dt = _normalize_utc_datetime(
            status_updated_at, field_name="status_updated_at"
        )
        if abs((updated_at_dt - last_entry.changed_at).total_seconds()) > 1e-3:
            raise InvalidLifecycleHistoryError(
                "Detection status_updated_at contradicts latest lifecycle history timestamp",
                details={"detection_id": det_id},
            )

    return validated_chain


def prepare_lifecycle_update(
    detection: Any,
    *,
    target_status: Any,
    reason: Any = None,
    actor: Any = None,
    auth_verified: Optional[bool] = False,
    allow_idempotent_noop: bool = False,
    changed_at: Optional[datetime] = None,
    expected_previous_status: Optional[Any] = None,
) -> LifecycleUpdatePlan:
    """
    Validate all pre-conditions against an existing detection and build an atomic
    update + history plan without mutating the database yet.
    """
    if detection is None:
        raise DetectionNotFoundError("Target detection does not exist")

    det_id = validate_detection_id(_read_attr_or_key(detection, "detection_id"))
    current_raw = _read_attr_or_key(detection, "status")
    before = capture_detection_snapshot(detection)

    decision = validate_lifecycle_transition(
        current_raw,
        target_status,
        reason=reason,
        actor=actor,
        auth_verified=auth_verified,
        allow_idempotent_noop=allow_idempotent_noop,
        expected_previous_status=expected_previous_status,
    )

    history_entry: Optional[LifecycleHistoryEntrySpec] = None
    if decision.should_record_history:
        resolved_ts = (
            _normalize_utc_datetime(changed_at, field_name="changed_at")
            if changed_at is not None
            else datetime.now(timezone.utc)
        )
        history_entry = LifecycleHistoryEntrySpec(
            history_id=str(uuid4()),
            detection_id=det_id,
            from_status=decision.from_status,
            to_status=decision.to_status,
            changed_at=resolved_ts,
            reason=decision.reason,
            actor_id=decision.actor_id,
        )

    return LifecycleUpdatePlan(
        detection_id=det_id,
        before_snapshot=before,
        decision=decision,
        history_entry=history_entry,
    )


class DetectionLifecycleStoreProtocol(Protocol):
    """
    Minimal persistence boundary required from DJ's detection repository/session
    to execute lifecycle transitions atomically.
    """

    async def get_detection_for_update(
        self, session: Any, detection_id: str
    ) -> Optional[Any]:
        ...

    async def persist_lifecycle_update(
        self, session: Any, detection: Any, plan: LifecycleUpdatePlan
    ) -> Any:
        ...


async def _rollback_safely(session: Any) -> None:
    rollback_fn = getattr(session, "rollback", None)
    if callable(rollback_fn):
        res = rollback_fn()
        if inspect.isawaitable(res):
            await res


async def apply_lifecycle_update(
    session: Any,
    store: DetectionLifecycleStoreProtocol,
    *,
    detection_id: Any,
    target_status: Any,
    reason: Any = None,
    actor: Any = None,
    auth_verified: Optional[bool] = False,
    allow_idempotent_noop: bool = False,
    changed_at: Optional[datetime] = None,
    existing_history: Optional[Sequence[Any]] = None,
    expected_previous_status: Optional[Any] = None,
) -> Tuple[Any, LifecycleTransitionDecision]:
    """
    Execute an atomic detection lifecycle update using an explicit repository store.

    Guarantees:
      - Missing or malformed ``detection_id`` fails before any write.
      - Stale ``expected_previous_status`` fails deterministically (409) before writes.
      - Redundant same-status updates (when ``allow_idempotent_noop=True``) return
        immediately without modifying state or writing history.
      - Evidence/rule/severity immutability is verified before committing; any failure
        during persistence, history validation, or commit rolls back cleanly.
    """
    clean_id = validate_detection_id(detection_id)

    try:
        detection = await store.get_detection_for_update(session, clean_id)
        if detection is None:
            raise DetectionNotFoundError(
                f"Detection '{clean_id}' was not found",
                details={"detection_id": clean_id},
            )

        plan = prepare_lifecycle_update(
            detection,
            target_status=target_status,
            reason=reason,
            actor=actor,
            auth_verified=auth_verified,
            allow_idempotent_noop=allow_idempotent_noop,
            changed_at=changed_at,
            expected_previous_status=expected_previous_status,
        )

        if not plan.decision.changed:
            return detection, plan.decision

        if existing_history is not None and plan.history_entry is not None:
            validate_lifecycle_history_chain(
                [*existing_history, plan.history_entry],
                detection_id=clean_id,
                current_status=plan.decision.to_status,
            )

        updated = await store.persist_lifecycle_update(session, detection, plan)
        verify_detection_immutability(plan.before_snapshot, updated)

        commit_fn = getattr(session, "commit", None)
        if callable(commit_fn):
            res = commit_fn()
            if inspect.isawaitable(res):
                await res

        return updated, plan.decision
    except Exception:
        await _rollback_safely(session)
        raise
