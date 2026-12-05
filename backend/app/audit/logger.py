"""
AutoSOC - Structured Security Audit Event Logger (Week 7 Days 44-45)

Emits sanitized, correlation-ID-linked structured audit events for authz
decisions and data mutations (`REQ-AUDIT-001..003`). Database `audit_logs`
persistence remains deferred pending Auth/Migration 012+ ADR sign-off.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import logging
from typing import Any, Dict, Mapping, Optional
from uuid import uuid4

from app.core.logging import get_correlation_id, sanitize_log_text
from app.events.normalizer import redact_sensitive_text

audit_logger = logging.getLogger("autosoc.audit")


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
            if isinstance(v, str):
                safe_details[clean_key] = redact_sensitive_text(
                    sanitize_log_text(v, max_length=256)
                )
            elif isinstance(v, (int, float, bool)) or v is None:
                safe_details[clean_key] = v
            else:
                safe_details[clean_key] = redact_sensitive_text(
                    sanitize_log_text(str(v), max_length=256)
                )

    return {
        "audit_id": str(uuid4()),
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
        "event_type": sanitize_log_text(event_type, max_length=64),
        "actor": sanitize_log_text(actor, max_length=128) if actor else None,
        "actor_role": sanitize_log_text(actor_role, max_length=32) if actor_role else None,
        "resource_type": sanitize_log_text(resource_type, max_length=64),
        "resource_id": sanitize_log_text(resource_id, max_length=128) if resource_id else None,
        "action": sanitize_log_text(action, max_length=64),
        "outcome": sanitize_log_text(outcome, max_length=32),
        "correlation_id": sanitize_log_text(resolved_cid, max_length=128) if resolved_cid else None,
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
