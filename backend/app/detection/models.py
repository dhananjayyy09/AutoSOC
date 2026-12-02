"""
AutoSOC - Security Detection Persistence Model (SQLAlchemy 2.0, Day 28)

Stores deterministic security detection findings derived from NormalizedEvent
records with traceable evidence references, deduplication constraints, and
index support for paginated/filtered retrieval without copying raw payloads.
"""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.sql import func

from app.db.base import Base

_JSONB_VARIANT = JSON().with_variant(JSONB(), "postgresql")


class DetectionRecord(Base):
    """SQLAlchemy model for persisted deterministic detection findings."""

    __tablename__ = "detections"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    detection_id: Mapped[str] = mapped_column(String(36), nullable=False)
    dedup_key: Mapped[str] = mapped_column(String(128), nullable=False)
    rule_id: Mapped[str] = mapped_column(String(64), nullable=False)
    rule_name: Mapped[str] = mapped_column(String(255), nullable=False)
    severity: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="open")
    status_updated_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    status_updated_by: Mapped[Optional[str]] = mapped_column(
        String(255), nullable=True
    )

    detection_timestamp: Mapped[str] = mapped_column(String(64), nullable=False)
    first_observed_timestamp: Mapped[str] = mapped_column(String(64), nullable=False)
    last_observed_timestamp: Mapped[str] = mapped_column(String(64), nullable=False)
    matched_event_count: Mapped[int] = mapped_column(Integer, nullable=False)

    source_ip: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)
    destination_ip: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)
    destination_port: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    host: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    user_name: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    domain: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    matched_condition_summary: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_event_ids: Mapped[List[str]] = mapped_column(
        _JSONB_VARIANT, nullable=False, default=list
    )
    evidence_refs: Mapped[List[Dict[str, Any]]] = mapped_column(
        _JSONB_VARIANT, nullable=False, default=list
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
    )

    __table_args__ = (
        UniqueConstraint("detection_id", name="uq_detections_detection_id"),
        UniqueConstraint("dedup_key", name="uq_detections_dedup_key"),
        CheckConstraint("severity >= 1 AND severity <= 5", name="ck_detections_severity_range"),
        CheckConstraint("matched_event_count >= 1", name="ck_detections_matched_count_pos"),
        CheckConstraint(
            "status IN ('open', 'acknowledged', 'closed', 'false_positive')",
            name="ck_detections_status_valid",
        ),
        Index("idx_detections_created_at_id", "created_at", "id"),
        Index("idx_detections_detection_timestamp_id", "detection_timestamp", "id"),
        Index("idx_detections_rule_id", "rule_id"),
        Index("idx_detections_severity", "severity"),
        Index("idx_detections_status", "status"),
    )


class DetectionLifecycleHistoryRecord(Base):
    """Append-only audit trail recording verified detection lifecycle transitions."""

    __tablename__ = "detection_lifecycle_history"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    history_id: Mapped[str] = mapped_column(String(36), nullable=False)
    detection_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("detections.detection_id", ondelete="RESTRICT"),
        nullable=False,
    )
    previous_status: Mapped[str] = mapped_column(String(32), nullable=False)
    new_status: Mapped[str] = mapped_column(String(32), nullable=False)
    changed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
    )
    actor: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    __table_args__ = (
        UniqueConstraint("history_id", name="uq_detection_lifecycle_history_id"),
        UniqueConstraint(
            "detection_id",
            "previous_status",
            name="uq_dlh_detection_prev_status",
        ),
        CheckConstraint(
            "previous_status IN ('open', 'acknowledged', 'closed', 'false_positive')",
            name="ck_dlh_prev_status_valid",
        ),
        CheckConstraint(
            "new_status IN ('open', 'acknowledged', 'closed', 'false_positive')",
            name="ck_dlh_new_status_valid",
        ),
        CheckConstraint("previous_status <> new_status", name="ck_dlh_status_changed"),
        CheckConstraint(
            "(previous_status = 'open' AND new_status IN ('acknowledged', 'closed', 'false_positive')) "
            "OR (previous_status = 'acknowledged' AND new_status IN ('closed', 'false_positive'))",
            name="ck_dlh_valid_transition",
        ),
        Index("idx_dlh_detection_changed_id", "detection_id", "changed_at", "id"),
    )
