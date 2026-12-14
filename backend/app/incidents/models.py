"""
AutoSOC - Incident Persistence Models (SQLAlchemy 2.0, Day 44)

Stores grouped Week 7 security incidents, 1:1 alert-to-incident bindings,
and append-only incident lifecycle audit history matching Migration 011.
"""

from __future__ import annotations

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
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.sql import func

from app.db.base import Base

_JSONB_VARIANT = JSON().with_variant(JSONB(), "postgresql")


class IncidentRecord(Base):
    """SQLAlchemy model for grouped Week 7 security incidents (`incidents` table)."""

    __tablename__ = "incidents"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_id: Mapped[str] = mapped_column(String(36), nullable=False)
    grouping_key: Mapped[str] = mapped_column(String(128), nullable=False)
    grouping_window_seconds: Mapped[int] = mapped_column(
        Integer, nullable=False, default=900
    )

    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    summary: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    rule_family: Mapped[str] = mapped_column(String(128), nullable=False)
    primary_host: Mapped[str] = mapped_column(String(255), nullable=False)
    affected_hosts: Mapped[List[str]] = mapped_column(
        _JSONB_VARIANT, nullable=False, default=list
    )
    affected_users: Mapped[List[str]] = mapped_column(
        _JSONB_VARIANT, nullable=False, default=list
    )

    severity: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="new")
    alert_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)

    alert_ids: Mapped[List[str]] = mapped_column(
        _JSONB_VARIANT, nullable=False, default=list
    )
    event_ids: Mapped[List[str]] = mapped_column(
        _JSONB_VARIANT, nullable=False, default=list
    )
    mitre_tactics: Mapped[List[str]] = mapped_column(
        _JSONB_VARIANT, nullable=False, default=list
    )
    mitre_techniques: Mapped[List[str]] = mapped_column(
        _JSONB_VARIANT, nullable=False, default=list
    )

    assigned_to: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    llm_triage_summary: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    llm_recommended_actions: Mapped[List[str]] = mapped_column(
        _JSONB_VARIANT, nullable=False, default=list
    )
    timeline: Mapped[List[Dict[str, Any]]] = mapped_column(
        _JSONB_VARIANT, nullable=False, default=list
    )

    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    closed_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    status_updated_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    status_updated_by: Mapped[Optional[str]] = mapped_column(
        String(255), nullable=True
    )
    tenant_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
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
        UniqueConstraint("incident_id", name="uq_incidents_incident_id"),
        CheckConstraint(
            "grouping_window_seconds >= 1 AND grouping_window_seconds <= 86400",
            name="ck_incidents_grouping_window_range",
        ),
        CheckConstraint(
            "severity >= 1 AND severity <= 5", name="ck_incidents_severity_range"
        ),
        CheckConstraint("alert_count >= 1", name="ck_incidents_alert_count_pos"),
        CheckConstraint(
            "status IN ('new', 'investigating', 'contained', 'closed', 'false_positive')",
            name="ck_incidents_status_valid",
        ),
        Index("idx_incidents_created_at_id", "created_at", "id"),
        Index(
            "idx_incidents_status_severity_last",
            "status",
            "severity",
            "last_seen",
            "id",
        ),
        Index(
            "idx_incidents_active_cluster",
            func.lower(primary_host),
            "rule_family",
            "last_seen",
            postgresql_where=text("status IN ('new', 'investigating')"),
        ),
        Index("idx_incidents_grouping_key", "grouping_key"),
        Index("idx_incidents_primary_host_lower", func.lower(primary_host)),
        Index("idx_incidents_rule_family", "rule_family"),
        Index(
            "idx_incidents_tenant_status_sev_last",
            "tenant_id",
            "status",
            "severity",
            "last_seen",
            "id",
        ),
        Index(
            "idx_incidents_tenant_active_cluster",
            "tenant_id",
            func.lower(primary_host),
            "rule_family",
            "last_seen",
            postgresql_where=text("status IN ('new', 'investigating')"),
        ),
    )


class IncidentAlertRecord(Base):
    """Relational junction guaranteeing each alert maps to at most one Incident (`UNIQUE (alert_id)`)."""

    __tablename__ = "incident_alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    link_id: Mapped[str] = mapped_column(String(36), nullable=False)
    incident_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("incidents.incident_id", ondelete="RESTRICT", name="fk_ia_incident_id"),
        nullable=False,
    )
    alert_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("alerts.alert_id", ondelete="RESTRICT", name="fk_ia_alert_id"),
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
        UniqueConstraint("link_id", name="uq_incident_alerts_link_id"),
        UniqueConstraint("alert_id", name="uq_incident_alerts_alert_id"),
        Index("idx_ia_incident_id", "incident_id"),
        Index("idx_incident_alerts_tenant_incident_id", "tenant_id", "incident_id"),
    )


class IncidentLifecycleHistoryRecord(Base):
    """Append-only audit trail recording verified Incident status transitions."""

    __tablename__ = "incident_lifecycle_history"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    history_id: Mapped[str] = mapped_column(String(36), nullable=False)
    incident_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey(
            "incidents.incident_id", ondelete="RESTRICT", name="fk_ilh_incident_id"
        ),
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
        UniqueConstraint("history_id", name="uq_ilh_history_id"),
        UniqueConstraint(
            "incident_id", "previous_status", name="uq_ilh_incident_prev_status"
        ),
        CheckConstraint(
            "previous_status IN ('new', 'investigating', 'contained', 'closed', 'false_positive')",
            name="ck_ilh_prev_status_valid",
        ),
        CheckConstraint(
            "new_status IN ('new', 'investigating', 'contained', 'closed', 'false_positive')",
            name="ck_ilh_new_status_valid",
        ),
        CheckConstraint("previous_status <> new_status", name="ck_ilh_status_changed"),
        CheckConstraint(
            "(previous_status = 'new' AND new_status = 'investigating') "
            "OR (previous_status = 'investigating' AND new_status IN ('contained', 'false_positive')) "
            "OR (previous_status = 'contained' AND new_status = 'closed')",
            name="ck_ilh_valid_transition",
        ),
        Index("idx_ilh_incident_changed_id", "incident_id", "changed_at", "id"),
        Index(
            "idx_ilh_tenant_incident_changed_id",
            "tenant_id",
            "incident_id",
            "changed_at",
            "id",
        ),
    )
