"""
AutoSOC - Structured Security Audit Event Logger (Week 7 Days 44-47)

Emits sanitized, correlation-ID-linked structured audit events for authentication,
authorization denials, rate-limit events, and data mutations (`REQ-AUDIT-001..003`).
Database `audit_logs` persistence (Migration 013) remains deferred pending owner
approval of the Week 7 Authentication & Audit Persistence ADR.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import logging
import re
from typing import Any, Callable, Dict, Mapping, Optional
from uuid import uuid4

from app.core.logging import get_correlation_id, sanitize_log_text
from app.events.normalizer import redact_sensitive_text

audit_logger = logging.getLogger("autosoc.audit")
fallback_logger = logging.getLogger("autosoc")

_SENSITIVE_KEY_NORM_RE = re.compile(r"[^a-z0-9]+")
_SENSITIVE_DETAIL_KEYS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "hashed_password",
        "password_hash",
        "secret",
        "jwt_secret",
        "api_key",
        "apikey",
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "bearer_token",
        "authorization",
        "auth_header",
        "cookie",
        "set_cookie",
        "credential",
        "credentials",
        "private_key",
        "client_secret",
        "session_secret",
        "signature",
        "otp",
        "pin",
    }
)
_SENSITIVE_KEY_SUFFIXES = (
    "_password",
    "_passwd",
    "_secret",
    "_token",
    "_api_key",
    "_apikey",
    "_credential",
    "_private_key",
)
_OMITTED_TELEMETRY_DETAIL_KEYS = frozenset(
    {
        "raw_payload",
        "raw_event",
        "command_line",
        "evidence",
        "evidence_items",
        "matched_indicators",
        "feature_snapshot",
        "stack_trace",
        "traceback",
    }
)


def _normalize_detail_key(key: str) -> str:
    return _SENSITIVE_KEY_NORM_RE.sub("_", key.lower()).strip("_")


def _is_sensitive_detail_key(norm_key: str) -> bool:
    if norm_key in _SENSITIVE_DETAIL_KEYS:
        return True
    return norm_key.endswith(_SENSITIVE_KEY_SUFFIXES)


def _sanitize_audit_scalar(value: Optional[str], *, max_length: int) -> Optional[str]:
    if not value:
        return None
    cleaned = redact_sensitive_text(
        sanitize_log_text(value, max_length=max_length),
        include_short_p_flag=True,
    )
    return cleaned or None


def build_audit_event_record(
    *,
    event_type: str,
    actor: Optional[str],
    resource_type: str,
    resource_id: Optional[str],
    action: str,
    outcome: str,
    actor_role: Optional[str] = None,
    correlation_id: Optional[str] = None,
    details: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    """Construct a redacted, bounded structured audit event payload."""
    resolved_cid = correlation_id or get_correlation_id()
    safe_details: Dict[str, Any] = {}
    if isinstance(details, Mapping):
        for k, v in list(details.items())[:32]:
            clean_key = sanitize_log_text(str(k), max_length=64)
            norm_key = _normalize_detail_key(clean_key)
            if _is_sensitive_detail_key(norm_key):
                safe_details[clean_key] = "[REDACTED]"
                continue
            if norm_key in _OMITTED_TELEMETRY_DETAIL_KEYS:
                safe_details[clean_key] = "[OMITTED_SENSITIVE_FIELD]"
                continue
            if isinstance(v, str):
                safe_details[clean_key] = redact_sensitive_text(
                    sanitize_log_text(v, max_length=256),
                    include_short_p_flag=True,
                )
            elif isinstance(v, (int, float, bool)) or v is None:
                safe_details[clean_key] = v
            else:
                safe_details[clean_key] = redact_sensitive_text(
                    sanitize_log_text(str(v), max_length=256),
                    include_short_p_flag=True,
                )

    return {
        "audit_id": str(uuid4()),
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
        "event_type": sanitize_log_text(event_type, max_length=64),
        "actor": _sanitize_audit_scalar(actor, max_length=128),
        "actor_role": sanitize_log_text(actor_role, max_length=32) if actor_role else None,
        "resource_type": sanitize_log_text(resource_type, max_length=64),
        "resource_id": _sanitize_audit_scalar(resource_id, max_length=128),
        "action": sanitize_log_text(action, max_length=64),
        "outcome": sanitize_log_text(outcome, max_length=32),
        "correlation_id": _sanitize_audit_scalar(resolved_cid, max_length=128),
        "details": safe_details,
    }


def emit_audit_event(
    *,
    event_type: str,
    actor: Optional[str],
    resource_type: str,
    resource_id: Optional[str],
    action: str,
    outcome: str,
    actor_role: Optional[str] = None,
    correlation_id: Optional[str] = None,
    details: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    """Emit one sanitized audit record without leaking credentials or stack traces."""
    record = build_audit_event_record(
        event_type=event_type,
        actor=actor,
        resource_type=resource_type,
        resource_id=resource_id,
        action=action,
        outcome=outcome,
        actor_role=actor_role,
        correlation_id=correlation_id,
        details=details,
    )
    audit_logger.info("AUDIT %s", json.dumps(record, sort_keys=True))
    return record


def safe_emit_audit_event(
    *,
    emitter: Optional[Callable[..., Dict[str, Any]]] = None,
    **kwargs: Any,
) -> Optional[Dict[str, Any]]:
    """
    Fault-isolated audit helper ensuring logging/audit failures never bypass
    fail-closed authorization denials, rate limits, or committed transitions.
    """
    target = emitter if emitter is not None else emit_audit_event
    try:
        return target(**kwargs)
    except Exception as exc:
        fallback_logger.error(
            "Audit event emission degraded cleanly [event_type=%s type=%s].",
            sanitize_log_text(str(kwargs.get("event_type", "unknown")), max_length=64),
            type(exc).__name__,
        )
        return None
