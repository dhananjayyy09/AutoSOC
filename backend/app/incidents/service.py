"""
AutoSOC - Incident Application Service (Week 7 Days 44-45)

Coordinates deterministic Incident grouping `(same host, same rule_family, 15m window)`
on top of `AlertRecord` outputs, reversible anchor policies, bounded Incident listing
& detail hydration, and strict forward-only lifecycle transitions while enforcing inert
Phase 2 boundaries (`llm_triage_summary=None`, `llm_recommended_actions=[]`).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from sqlalchemy.ext.asyncio import AsyncSession

from app.alerts.dedup_contract import format_canonical_utc_iso
from app.alerts.models import AlertRecord
from app.alerts.service import _to_linked_event_summary, to_alert_response
from app.audit.logger import emit_audit_event, safe_emit_audit_event
from app.core.config import settings
from app.core.tenant import TenantScope, extract_record_tenant_id
from app.incidents.models import IncidentLifecycleHistoryRecord, IncidentRecord
from app.incidents.repository import (
    IncidentGroupingAnchorPolicy,
    get_incident_by_id,
    get_incident_related_records,
    group_alert_into_incident,
    query_incidents,
    resolve_incident_tenants,
    update_incident_status,
)
from app.incidents.schemas import (
    IncidentDetailResponse,
    IncidentLifecycleHistoryEntry,
    IncidentListResponse,
    IncidentQueryParams,
    IncidentResponse,
    IncidentStatusEnum,
    IncidentStatusUpdateRequest,
    IncidentStatusUpdateResponse,
)


@dataclass(frozen=True)
class IncidentGroupingOutcome:
    """Structured result from grouping an Alert into an Incident."""

    disposition: str  # "created" | "grouped" | "replayed"
    incident: IncidentResponse
    record: IncidentRecord


def to_incident_response(
    rec: IncidentRecord, *, tenant_id: Optional[str] = None
) -> IncidentResponse:
    """Serialize a persisted `IncidentRecord` cleanly while enforcing Phase 2 invariants."""
    return IncidentResponse(
        incident_id=rec.incident_id,
        title=rec.title,
        description=rec.description,
        summary=rec.summary,
        rule_family=rec.rule_family,
        primary_host=rec.primary_host,
        affected_hosts=list(rec.affected_hosts or []),
        affected_users=list(rec.affected_users or []),
        severity=int(rec.severity),
        status=IncidentStatusEnum(rec.status),
        alert_count=int(rec.alert_count),
        alert_ids=list(rec.alert_ids or []),
        event_ids=list(rec.event_ids or []),
        mitre_tactics=list(rec.mitre_tactics or []),
        mitre_techniques=list(rec.mitre_techniques or []),
        first_seen=format_canonical_utc_iso(rec.first_seen),
        last_seen=format_canonical_utc_iso(rec.last_seen),
        grouping_window_seconds=int(rec.grouping_window_seconds),
        assigned_to=rec.assigned_to,
        notes=rec.notes,
        llm_triage_summary=None,
        llm_recommended_actions=[],
        timeline=list(rec.timeline or []),
        tenant_id=tenant_id,
        closed_at=(
            format_canonical_utc_iso(rec.closed_at)
            if rec.closed_at is not None
            else None
        ),
        created_at=format_canonical_utc_iso(rec.created_at),
        updated_at=format_canonical_utc_iso(rec.updated_at),
    )


def to_incident_lifecycle_history_entry(
    entry: IncidentLifecycleHistoryRecord,
) -> IncidentLifecycleHistoryEntry:
    return IncidentLifecycleHistoryEntry(
        history_id=entry.history_id,
        incident_id=entry.incident_id,
        previous_status=IncidentStatusEnum(entry.previous_status),
        new_status=IncidentStatusEnum(entry.new_status),
        changed_at=format_canonical_utc_iso(entry.changed_at),
        actor=entry.actor,
        reason=entry.reason,
    )


class IncidentService:
    """Application service coordinating Incident grouping, queries, and lifecycle."""

    def __init__(
        self,
        *,
        grouping_window_seconds: Optional[int] = None,
        anchor_policy: Optional[IncidentGroupingAnchorPolicy] = None,
        allow_unknown_sentinel: Optional[bool] = None,
    ) -> None:
        self._grouping_window_seconds = (
            int(grouping_window_seconds)
            if grouping_window_seconds is not None
            else settings.INCIDENT_GROUPING_WINDOW_SECONDS
        )
        self._anchor_policy = (
            anchor_policy
            if anchor_policy is not None
            else IncidentGroupingAnchorPolicy(settings.INCIDENT_GROUPING_ANCHOR_POLICY)
        )
        self._allow_unknown_sentinel = (
            bool(allow_unknown_sentinel)
            if allow_unknown_sentinel is not None
            else settings.ALERT_ALLOW_UNKNOWN_HOST_SENTINEL
        )

    @property
    def anchor_policy(self) -> IncidentGroupingAnchorPolicy:
        return self._anchor_policy

    async def group_alert(
        self,
        session: AsyncSession,
        alert: AlertRecord,
        *,
        anchor_policy: Optional[IncidentGroupingAnchorPolicy] = None,
    ) -> IncidentGroupingOutcome:
        effective_policy = anchor_policy or self._anchor_policy
        inc_rec, disposition = await group_alert_into_incident(
            session,
            alert,
            window_seconds=self._grouping_window_seconds,
            anchor_policy=effective_policy,
            allow_unknown_sentinel=self._allow_unknown_sentinel,
        )
        return IncidentGroupingOutcome(
            disposition=disposition,
            incident=to_incident_response(
                inc_rec, tenant_id=extract_record_tenant_id(alert)
            ),
            record=inc_rec,
        )

    async def list_incidents(
        self,
        session: AsyncSession,
        params: IncidentQueryParams,
        *,
        tenant_scope: Optional[TenantScope] = None,
    ) -> IncidentListResponse:
        records, total = await query_incidents(
            session, params, tenant_scope=tenant_scope
        )
        tenant_map = await resolve_incident_tenants(session, records)
        items = [
            to_incident_response(rec, tenant_id=tenant_map.get(rec.incident_id))
            for rec in records
        ]
        return IncidentListResponse(
            items=items,
            count=len(items),
            total=total,
            limit=params.limit,
            offset=params.offset,
            has_more=(params.offset + len(items)) < total,
        )

    async def get_incident_detail(
        self,
        session: AsyncSession,
        incident_id: str,
        *,
        tenant_scope: Optional[TenantScope] = None,
    ) -> Optional[IncidentDetailResponse]:
        rec = await get_incident_by_id(
            session, incident_id, tenant_scope=tenant_scope
        )
        if rec is None:
            return None
        alerts, events, history = await get_incident_related_records(session, rec)
        resolved_tenant = next(
            (extract_record_tenant_id(a) for a in alerts if extract_record_tenant_id(a) is not None),
            None,
        )
        base_dto = to_incident_response(rec, tenant_id=resolved_tenant)
        return IncidentDetailResponse(
            **base_dto.model_dump(),
            linked_alert_ids=list(base_dto.alert_ids),
            alerts=[to_alert_response(a) for a in alerts],
            linked_events=[_to_linked_event_summary(ev) for ev in events],
            lifecycle_history=[to_incident_lifecycle_history_entry(h) for h in history],
        )

    async def update_status(
        self,
        session: AsyncSession,
        incident_id: str,
        payload: IncidentStatusUpdateRequest,
        *,
        actor: Optional[str] = None,
        correlation_id: Optional[str] = None,
    ) -> Optional[IncidentStatusUpdateResponse]:
        result = await update_incident_status(
            session,
            incident_id,
            payload.status,
            expected_previous_status=payload.expected_previous_status,
            reason=payload.reason,
            assigned_to=payload.assigned_to,
            notes=payload.notes,
            actor=actor,
        )
        if result is None:
            return None
        record, history_entry, idempotent = result
        prev_status = (
            IncidentStatusEnum(history_entry.previous_status)
            if history_entry is not None
            else IncidentStatusEnum(record.status)
        )
        if history_entry is not None:
            safe_emit_audit_event(
                emitter=emit_audit_event,
                event_type="data.update",
                actor=actor,
                resource_type="incident",
                resource_id=record.incident_id,
                action="incident_status_transition",
                outcome="success",
                correlation_id=correlation_id,
                details={
                    "previous_status": prev_status.value,
                    "new_status": record.status,
                },
            )
        return IncidentStatusUpdateResponse(
            incident=to_incident_response(record),
            previous_status=prev_status,
            current_status=IncidentStatusEnum(record.status),
            transitioned=not idempotent,
            idempotent=idempotent,
            history_entry=(
                to_incident_lifecycle_history_entry(history_entry)
                if history_entry is not None
                else None
            ),
        )
