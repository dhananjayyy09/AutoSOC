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
        Index("idx_detections_created_at_id", "created_at", "id"),
        Index("idx_detections_detection_timestamp_id", "detection_timestamp", "id"),
        Index("idx_detections_rule_id", "rule_id"),
        Index("idx_detections_severity", "severity"),
        Index("idx_detections_status", "status"),
    )
