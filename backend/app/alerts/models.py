"""
AutoSOC - Alert Persistence Models (SQLAlchemy 2.0, Day 44)

Stores deduplicated alerts, per-DetectionResult replay idempotency links,
and append-only alert lifecycle audit history matching Migration 010.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    Float,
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


class AlertRecord(Base):
    """SQLAlchemy model for deduplicated Week 7 security alerts (`alerts` table)."""

    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    alert_id: Mapped[str] = mapped_column(String(36), nullable=False)
    dedup_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    dedup_bucket: Mapped[int] = mapped_column(BigInteger, nullable=False)
    dedup_window_seconds: Mapped[int] = mapped_column(
        Integer, nullable=False, default=300
    )
    detection_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)

    detector_type: Mapped[str] = mapped_column(String(32), nullable=False)
    detector_id: Mapped[str] = mapped_column(String(128), nullable=False)
    detector_version: Mapped[str] = mapped_column(
        String(64), nullable=False, default="1.0.0"
    )
    rule_family: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    rule_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    model_id: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    rule_name: Mapped[str] = mapped_column(String(255), nullable=False)
    title: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    severity: Mapped[int] = mapped_column(Integer, nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=1.0)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="open")

    host: Mapped[str] = mapped_column(String(255), nullable=False)
    user_name: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    source_ip: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)
    destination_ip: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)
    destination_port: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    source_type: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)

    latest_detection_result_id: Mapped[Optional[str]] = mapped_column(
        String(36),
        ForeignKey(
            "detection_results.detection_id",
            ondelete="RESTRICT",
            name="fk_alerts_latest_detection_result",
        ),
        nullable=True,
    )
    incident_id: Mapped[Optional[str]] = mapped_column(
        String(36),
        ForeignKey(
            "incidents.incident_id",
            ondelete="RESTRICT",
            name="fk_alerts_incident_id",
            use_alter=True,
        ),
        nullable=True,
    )
    assigned_to: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    event_ids: Mapped[List[str]] = mapped_column(
        _JSONB_VARIANT, nullable=False, default=list
    )
    detection_result_ids: Mapped[List[str]] = mapped_column(
        _JSONB_VARIANT, nullable=False, default=list
    )
    evidence: Mapped[List[Dict[str, Any]]] = mapped_column(
        _JSONB_VARIANT, nullable=False, default=list
    )
    matched_indicators: Mapped[List[str]] = mapped_column(
        _JSONB_VARIANT, nullable=False, default=list
    )
    mitre_tactics: Mapped[List[str]] = mapped_column(
        _JSONB_VARIANT, nullable=False, default=list
    )
    mitre_techniques: Mapped[List[str]] = mapped_column(
        _JSONB_VARIANT, nullable=False, default=list
    )
    explanation: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    tenant_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    alert_metadata: Mapped[Dict[str, Any]] = mapped_column(
        _JSONB_VARIANT, nullable=False, default=dict
    )

    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    status_updated_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    status_updated_by: Mapped[Optional[str]] = mapped_column(
        String(255), nullable=True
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
        UniqueConstraint("alert_id", name="uq_alerts_alert_id"),
        UniqueConstraint("dedup_hash", name="uq_alerts_dedup_hash"),
        CheckConstraint("dedup_bucket >= 0", name="ck_alerts_dedup_bucket_nonneg"),
        CheckConstraint(
            "dedup_window_seconds >= 1 AND dedup_window_seconds <= 86400",
            name="ck_alerts_dedup_window_range",
        ),
        CheckConstraint("detection_count >= 1", name="ck_alerts_detection_count_pos"),
        CheckConstraint("severity >= 1 AND severity <= 5", name="ck_alerts_severity_range"),
        CheckConstraint(
            "confidence >= 0.0 AND confidence <= 1.0", name="ck_alerts_confidence_range"
        ),
        CheckConstraint(
            "destination_port IS NULL OR (destination_port >= 0 AND destination_port <= 65535)",
            name="ck_alerts_dest_port_range",
        ),
        CheckConstraint(
            "status IN ('open', 'acknowledged', 'closed', 'false_positive')",
            name="ck_alerts_status_valid",
        ),
        CheckConstraint(
            "detector_type IN ('rule_sigma', 'ml_classification', 'ml_anomaly', 'correlation', 'threat_intel')",
            name="ck_alerts_detector_type_valid",
        ),
        Index("idx_alerts_created_at_id", "created_at", "id"),
        Index("idx_alerts_updated_at_alert_id", "updated_at", "alert_id"),
        Index("idx_alerts_status_severity_created", "status", "severity", "created_at", "id"),
        Index("idx_alerts_host_lower", func.lower(host)),
        Index("idx_alerts_detector_id", "detector_id"),
        Index("idx_alerts_rule_family", "rule_family"),
        Index("idx_alerts_incident_id", "incident_id"),
        Index("idx_alerts_first_seen", "first_seen", "id"),
        Index("idx_alerts_last_seen", "last_seen", "id"),
        Index("idx_alerts_assigned_to", "assigned_to"),
        Index(
            "idx_alerts_tenant_status_sev_created",
            "tenant_id",
            "status",
            "severity",
            "created_at",
            "id",
        ),
        Index("idx_alerts_tenant_host_lower", "tenant_id", func.lower(host)),
        Index("idx_alerts_tenant_last_seen_id", "tenant_id", "last_seen", "id"),
    )


class AlertDetectionLinkRecord(Base):
    """
    Append-only relational provenance binding each persisted `DetectionResult`
    at most once (`UNIQUE (detection_result_id)`) for DB-layer replay idempotency.
    """

    __tablename__ = "alert_detection_links"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    link_id: Mapped[str] = mapped_column(String(36), nullable=False)
    alert_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("alerts.alert_id", ondelete="RESTRICT", name="fk_adl_alert_id"),
        nullable=False,
    )
    detection_result_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey(
            "detection_results.detection_id",
            ondelete="RESTRICT",
            name="fk_adl_detection_result_id",
        ),
        nullable=False,
    )
    source_event_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey(
            "normalized_events.event_id",
            ondelete="RESTRICT",
            name="fk_adl_source_event_id",
        ),
        nullable=False,
    )
    tenant_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    linked_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
    )

    __table_args__ = (
        UniqueConstraint("link_id", name="uq_adl_link_id"),
        UniqueConstraint("detection_result_id", name="uq_adl_detection_result_id"),
        Index("idx_adl_alert_id", "alert_id"),
        Index("idx_adl_source_event_id", "source_event_id"),
        Index("idx_adl_tenant_alert_id", "tenant_id", "alert_id"),
    )


class AlertLifecycleHistoryRecord(Base):
    """Append-only audit trail recording verified Alert status transitions."""

    __tablename__ = "alert_lifecycle_history"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    history_id: Mapped[str] = mapped_column(String(36), nullable=False)
    alert_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("alerts.alert_id", ondelete="RESTRICT", name="fk_alh_alert_id"),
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
    tenant_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)

    __table_args__ = (
        UniqueConstraint("history_id", name="uq_alh_history_id"),
        UniqueConstraint("alert_id", "previous_status", name="uq_alh_alert_prev_status"),
        CheckConstraint(
            "previous_status IN ('open', 'acknowledged', 'closed', 'false_positive')",
            name="ck_alh_prev_status_valid",
        ),
        CheckConstraint(
            "new_status IN ('open', 'acknowledged', 'closed', 'false_positive')",
            name="ck_alh_new_status_valid",
        ),
        CheckConstraint("previous_status <> new_status", name="ck_alh_status_changed"),
        CheckConstraint(
            "(previous_status = 'open' AND new_status IN ('acknowledged', 'closed', 'false_positive')) "
            "OR (previous_status = 'acknowledged' AND new_status IN ('closed', 'false_positive'))",
            name="ck_alh_valid_transition",
        ),
        Index("idx_alh_alert_changed_id", "alert_id", "changed_at", "id"),
        Index("idx_alh_tenant_alert_changed_id", "tenant_id", "alert_id", "changed_at", "id"),
    )
