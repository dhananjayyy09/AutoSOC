"""AutoSOC Audit package exports."""

from app.audit.logger import build_audit_event_record, emit_audit_event

__all__ = [
    "build_audit_event_record",
    "emit_audit_event",
]
