"""
AutoSOC - Asynchronous Incident Repository (Week 7 Days 44-45)

Manages transaction-safe Incident grouping by `(host, rule_family, 900s window)`,
relational 1:1 alert-to-incident enforcement (`incident_alerts`), terminal-status
isolation (`contained`/`closed`/`false_positive` never absorb new alerts),
parameterized filtering/search, and atomic lifecycle transitions.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
import hashlib
import inspect
import logging
import struct
from typing import Any, Dict, List, Optional, Sequence, Tuple
from uuid import uuid4

from sqlalchemy import exists, func, or_, select, text
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.alerts.dedup_contract import (
    format_canonical_utc_iso,
    normalize_alert_host,
    validate_rule_family_token,
)
from app.alerts.models import AlertRecord
from app.core.diagnostics import classify_exception
from app.core.logging import sanitize_log_text
from app.core.tenant import (
    TenantScope,
    TenantScopeKind,
    build_column_tenant_filter,
    check_record_matches_scope,
    extract_record_tenant_id,
    get_session_dialect_name,
    normalize_tenant_id,
    scope_from_tenant_id,
)
from app.events.models import NormalizedEvent
from app.events.query_contract import SortOrderEnum, escape_like_pattern
from app.events.validation import _UUID_V4_CANONICAL_RE
from app.incidents.grouping import aggregate_incident_severity
from app.incidents.models import (
    IncidentAlertRecord,
    IncidentLifecycleHistoryRecord,
    IncidentRecord,
)
from app.incidents.schemas import (
    INCIDENT_GROUPING_WINDOW_SECONDS,
    INCIDENT_SORT_TO_COLUMN_NAME,
    IncidentQueryParams,
    IncidentSortFieldEnum,
    IncidentStatusEnum,
    is_valid_incident_transition,
    is_within_incident_grouping_window,
)

logger = logging.getLogger("autosoc")

MAX_INCIDENT_COLLECTION_ITEMS = 512
MAX_INCIDENT_TIMELINE_ITEMS = 256
_ACTIVE_GROUPING_STATUSES = (
    IncidentStatusEnum.NEW.value,
    IncidentStatusEnum.INVESTIGATING.value,
)


class IncidentGroupingAnchorPolicy(str, Enum):
    """Explicit reversible window-anchor policy (`POL-05`)."""

    FIXED_FIRST_SEEN = "fixed_first_seen"
    SLIDING_LAST_SEEN = "sliding_last_seen"


class IncidentPersistenceError(Exception):
    """Raised when persisting or querying incidents in PostgreSQL fails."""


class InvalidIncidentTransitionError(Exception):
    """Raised when an incident lifecycle transition violates the Week 7 FSM or OCC state."""

    def __init__(
        self,
        current_status: str,
        target_status: str,
        *,
        message: Optional[str] = None,
    ) -> None:
        self.current_status = current_status
        self.target_status = target_status
        self.message = message or (
            f"Invalid incident lifecycle transition from '{current_status}' to '{target_status}'"
        )
        super().__init__(self.message)


async def _safe_rollback(session: AsyncSession) -> None:
    rollback_fn = getattr(session, "rollback", None)
    if callable(rollback_fn):
        res = rollback_fn()
        if inspect.isawaitable(res):
            await res


def _log_db_error(operation: str, exc: Exception, **context: Any) -> None:
    category = classify_exception(exc)
    detail = sanitize_log_text(type(exc).__name__, max_length=80)
    ctx = " ".join(
        f"{k}={sanitize_log_text(v, max_length=64)}"
        for k, v in context.items()
        if v is not None
    )
    suffix = f" ({ctx})" if ctx else ""
    logger.error(
        "Incident DB error during %s%s [category=%s type=%s]",
        operation,
        suffix,
        category.value,
        detail,
    )


def _merge_unique_bounded(
    existing: Sequence[str], incoming: Sequence[str], *, limit: int = MAX_INCIDENT_COLLECTION_ITEMS
) -> List[str]:
    out: List[str] = []
    seen: set[str] = set()
    for val in tuple(existing) + tuple(incoming):
        if not isinstance(val, str) or not val:
            continue
        if val not in seen:
            seen.add(val)
            out.append(val)
            if len(out) >= limit:
                break
    return out


def _signed_advisory_lock_key(cluster_key: str) -> int:
    digest = hashlib.sha256(cluster_key.encode("utf-8")).digest()
    return struct.unpack(">q", digest[:8])[0]


def _append_timeline_event(
    existing: Sequence[Dict[str, Any]],
    *,
    timestamp_dt: datetime,
    action: str,
    alert_id: str,
    detector_id: str,
    severity: int,
) -> List[Dict[str, Any]]:
    timeline = [dict(entry) for entry in existing if isinstance(entry, dict)]
    if len(timeline) >= MAX_INCIDENT_TIMELINE_ITEMS:
        return timeline
    timeline.append(
        {
            "timestamp": format_canonical_utc_iso(timestamp_dt),
            "event": action,
            "alert_id": alert_id,
            "detector_id": detector_id,
            "severity": int(severity),
        }
    )
    return timeline


def _inc_dialect_name(session: AsyncSession) -> str:
    return get_session_dialect_name(session)


def _build_incident_tenant_clause(tenant_scope: Optional[TenantScope]) -> Any:
    return build_column_tenant_filter(IncidentRecord.tenant_id, tenant_scope)


async def resolve_incident_tenants(
    session: AsyncSession, records: Sequence[IncidentRecord]
) -> Dict[str, Optional[str]]:
    """Batch-resolve each Incident's tenant_id (native column first, linked alerts fallback)."""
    resolved: Dict[str, Optional[str]] = {}
    unresolved_ids: List[str] = []
    for rec in records:
        col_tid = normalize_tenant_id(getattr(rec, "tenant_id", None), allow_none=True)
        if col_tid is not None:
            resolved[rec.incident_id] = col_tid
        elif rec.incident_id:
            unresolved_ids.append(rec.incident_id)
    if not unresolved_ids or not _inc_dialect_name(session):
        for r in records:
            resolved.setdefault(r.incident_id, None)
        return resolved
    rows = (
        await session.execute(
            select(
                AlertRecord.incident_id,
                AlertRecord.tenant_id,
                AlertRecord.alert_metadata,
            ).where(AlertRecord.incident_id.in_(unresolved_ids))
        )
    ).all()
    tenants_by_inc: Dict[str, set[Optional[str]]] = {}
    for inc_id, alert_col_tid, meta in rows:
        if inc_id:
            t_val = (
                normalize_tenant_id(alert_col_tid, allow_none=True)
                if alert_col_tid is not None
                else extract_record_tenant_id(meta)
            )
            tenants_by_inc.setdefault(str(inc_id), set()).add(t_val)
    for rec in records:
        if rec.incident_id not in resolved:
            t_set = tenants_by_inc.get(rec.incident_id, set())
            resolved[rec.incident_id] = next(iter(t_set)) if len(t_set) == 1 else None
    return resolved


def _compute_grouping_key(
    host: str,
    rule_family: str,
    timestamp_dt: datetime,
    window_seconds: int,
    *,
    tenant_id: Optional[str] = None,
) -> str:
    bucket = int(timestamp_dt.astimezone(timezone.utc).timestamp() // window_seconds)
    raw = (
        f"{tenant_id}:{host}:{rule_family}:{bucket}"
        if tenant_id is not None
        else f"{host}:{rule_family}:{bucket}"
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:64]


def _is_unique_violation(exc: IntegrityError, markers: Tuple[str, ...]) -> bool:
    orig = getattr(exc, "orig", None)
    sqlstate = getattr(orig, "sqlstate", None) or getattr(orig, "pgcode", None)
    if sqlstate is not None and str(sqlstate) != "23505":
        return False
    diag = getattr(orig, "diag", None)
    cname = getattr(diag, "constraint_name", None) or getattr(orig, "constraint_name", None)
    if cname:
        cname_l = str(cname).lower()
        return any(m in cname_l for m in markers)
    combined = " ".join(part for part in (str(orig or ""), str(exc or "")) if part).lower()
    return any(m in combined for m in markers)


async def _find_linked_incident(
    session: AsyncSession, alert_id: str
) -> Optional[IncidentRecord]:
    link = await session.scalar(
        select(IncidentAlertRecord)
        .where(IncidentAlertRecord.alert_id == alert_id)
        .limit(1)
    )
    if link is None:
        return None
    return await session.scalar(
        select(IncidentRecord)
        .where(IncidentRecord.incident_id == link.incident_id)
        .limit(1)
    )


async def _sync_linked_active_incident(
    session: AsyncSession,
    existing_incident: IncidentRecord,
    alert: AlertRecord,
    *,
    canonical_host: str,
    window_seconds: int,
    anchor_policy: IncidentGroupingAnchorPolicy,
    alert_first_dt: datetime,
    alert_ts: datetime,
    dialect_name: str,
    use_advisory_lock: bool,
) -> IncidentRecord:
    """
    Synchronize active (`new`/`investigating`) linked Incident metadata when an
    already-linked Alert expands via out-of-order arrival or severity escalation,
    without incrementing `alert_count` or mutating terminal incidents.
    """
    dirty = False
    if alert.incident_id != existing_incident.incident_id:
        alert.incident_id = existing_incident.incident_id
        dirty = True

    if existing_incident.status not in _ACTIVE_GROUPING_STATUSES:
        if dirty:
            await session.commit()
            await session.refresh(existing_incident)
        return existing_incident

    inc_first = (
        existing_incident.first_seen.replace(tzinfo=timezone.utc)
        if existing_incident.first_seen.tzinfo is None
        else existing_incident.first_seen.astimezone(timezone.utc)
    )
    inc_last = (
        existing_incident.last_seen.replace(tzinfo=timezone.utc)
        if existing_incident.last_seen.tzinfo is None
        else existing_incident.last_seen.astimezone(timezone.utc)
    )
    next_sev = aggregate_incident_severity(
        int(existing_incident.severity), int(alert.severity)
    )
    incoming_users = [alert.user_name] if alert.user_name else []
    merged_hosts = _merge_unique_bounded(
        existing_incident.affected_hosts or [], [canonical_host], limit=256
    )
    merged_users = _merge_unique_bounded(
        existing_incident.affected_users or [], incoming_users, limit=256
    )
    merged_events = _merge_unique_bounded(
        existing_incident.event_ids or [], list(alert.event_ids or [])
    )
    merged_tactics = _merge_unique_bounded(
        existing_incident.mitre_tactics or [], list(alert.mitre_tactics or []), limit=64
    )
    merged_techs = _merge_unique_bounded(
        existing_incident.mitre_techniques or [], list(alert.mitre_techniques or []), limit=128
    )

    candidate_first = min(inc_first, alert_first_dt)
    candidate_last = max(inc_last, alert_ts)
    if (
        anchor_policy == IncidentGroupingAnchorPolicy.FIXED_FIRST_SEEN
        and (candidate_last.timestamp() - candidate_first.timestamp()) > float(window_seconds)
    ):
        candidate_first = inc_first
        candidate_last = inc_last

    needs_inc_update = (
        next_sev > int(existing_incident.severity)
        or candidate_first < inc_first
        or candidate_last > inc_last
        or merged_hosts != list(existing_incident.affected_hosts or [])
        or merged_users != list(existing_incident.affected_users or [])
        or merged_events != list(existing_incident.event_ids or [])
        or merged_tactics != list(existing_incident.mitre_tactics or [])
        or merged_techs != list(existing_incident.mitre_techniques or [])
    )

    if needs_inc_update:
        if use_advisory_lock and dialect_name == "postgresql":
            alert_tenant_lock = extract_record_tenant_id(alert) or ""
            lock_id = _signed_advisory_lock_key(
                f"incident:{alert_tenant_lock}:{canonical_host}:{existing_incident.rule_family}"
            )
            await session.execute(
                text("SELECT pg_advisory_xact_lock(:lock_id)"),
                {"lock_id": lock_id},
            )
        locked_inc = await session.scalar(
            select(IncidentRecord)
            .where(IncidentRecord.incident_id == existing_incident.incident_id)
            .execution_options(populate_existing=True)
            .with_for_update()
            if dialect_name == "postgresql"
            else select(IncidentRecord)
            .where(IncidentRecord.incident_id == existing_incident.incident_id)
            .execution_options(populate_existing=True)
        )
        if locked_inc is not None and locked_inc.status in _ACTIVE_GROUPING_STATUSES:
            existing_incident = locked_inc
            existing_incident.severity = aggregate_incident_severity(
                int(existing_incident.severity), int(alert.severity)
            )
            locked_first = (
                existing_incident.first_seen.replace(tzinfo=timezone.utc)
                if existing_incident.first_seen.tzinfo is None
                else existing_incident.first_seen.astimezone(timezone.utc)
            )
            locked_last = (
                existing_incident.last_seen.replace(tzinfo=timezone.utc)
                if existing_incident.last_seen.tzinfo is None
                else existing_incident.last_seen.astimezone(timezone.utc)
            )
            c_first = min(locked_first, alert_first_dt)
            c_last = max(locked_last, alert_ts)
            if (
                anchor_policy != IncidentGroupingAnchorPolicy.FIXED_FIRST_SEEN
                or (c_last.timestamp() - c_first.timestamp()) <= float(window_seconds)
            ):
                existing_incident.first_seen = c_first
                existing_incident.last_seen = c_last
            existing_incident.affected_hosts = _merge_unique_bounded(
                existing_incident.affected_hosts or [], [canonical_host], limit=256
            )
            existing_incident.affected_users = _merge_unique_bounded(
                existing_incident.affected_users or [], incoming_users, limit=256
            )
            existing_incident.event_ids = _merge_unique_bounded(
                existing_incident.event_ids or [], list(alert.event_ids or [])
            )
            existing_incident.mitre_tactics = _merge_unique_bounded(
                existing_incident.mitre_tactics or [], list(alert.mitre_tactics or []), limit=64
            )
            existing_incident.mitre_techniques = _merge_unique_bounded(
                existing_incident.mitre_techniques or [],
                list(alert.mitre_techniques or []),
                limit=128,
            )
            existing_incident.updated_at = datetime.now(timezone.utc)
            dirty = True

    if dirty:
        await session.commit()
        await session.refresh(existing_incident)
    return existing_incident


async def group_alert_into_incident(
    session: AsyncSession,
    alert: AlertRecord,
    *,
    window_seconds: int = INCIDENT_GROUPING_WINDOW_SECONDS,
    anchor_policy: IncidentGroupingAnchorPolicy = IncidentGroupingAnchorPolicy.FIXED_FIRST_SEEN,
    allow_unknown_sentinel: bool = False,
) -> Tuple[IncidentRecord, str]:
    """
    Correlate a persisted `AlertRecord` into an existing open/investigating Incident
    matching `(canonical_host, rule_family, 15m window)` or create a fresh Incident.

    Dispositions returned:
      - `"replayed"`: alert already mapped to an Incident via `incident_alerts` (`UNIQUE(alert_id)`).
      - `"grouped"`: alert merged into active Incident within configured window & anchor policy.
      - `"created"`: new Incident created cleanly (`status="new"`, Phase 3 fields inert).
    """
    canonical_host = normalize_alert_host(
        alert.host, allow_unknown_sentinel=allow_unknown_sentinel
    )
    canonical_family = validate_rule_family_token(alert.rule_family)
    if not canonical_family:
        raise IncidentPersistenceError(
            "Cannot group alert lacking deterministic rule_family"
        )

    alert_ts = (alert.last_seen or alert.first_seen or alert.created_at)
    if alert_ts.tzinfo is None:
        alert_ts = alert_ts.replace(tzinfo=timezone.utc)
    else:
        alert_ts = alert_ts.astimezone(timezone.utc)
    alert_first_raw = alert.first_seen or alert_ts
    alert_first_dt = (
        alert_first_raw.replace(tzinfo=timezone.utc)
        if alert_first_raw.tzinfo is None
        else alert_first_raw.astimezone(timezone.utc)
    )

    dialect_name = (
        session.bind.dialect.name
        if getattr(session, "bind", None) is not None and getattr(session.bind, "dialect", None) is not None
        else ""
    )

    try:
        # 1. Re-check idempotent alert link (and sync active out-of-order / severity updates)
        existing_incident = await _find_linked_incident(session, alert.alert_id)
        if existing_incident is not None:
            synced = await _sync_linked_active_incident(
                session,
                existing_incident,
                alert,
                canonical_host=canonical_host,
                window_seconds=window_seconds,
                anchor_policy=anchor_policy,
                alert_first_dt=alert_first_dt,
                alert_ts=alert_ts,
                dialect_name=dialect_name,
                use_advisory_lock=True,
            )
            return synced, "replayed"

        # 2. Serialize concurrent incident-grouping races for identical (tenant, host, rule_family)
        alert_tenant_id = extract_record_tenant_id(alert)
        if dialect_name == "postgresql":
            lock_id = _signed_advisory_lock_key(
                f"incident:{alert_tenant_id or ''}:{canonical_host}:{canonical_family}"
            )
            await session.execute(
                text("SELECT pg_advisory_xact_lock(:lock_id)"),
                {"lock_id": lock_id},
            )

        # Refresh linked check inside cluster lock in case a concurrent caller just linked it
        existing_after_lock = await _find_linked_incident(session, alert.alert_id)
        if existing_after_lock is not None:
            synced = await _sync_linked_active_incident(
                session,
                existing_after_lock,
                alert,
                canonical_host=canonical_host,
                window_seconds=window_seconds,
                anchor_policy=anchor_policy,
                alert_first_dt=alert_first_dt,
                alert_ts=alert_ts,
                dialect_name=dialect_name,
                use_advisory_lock=False,
            )
            return synced, "replayed"

        # Load persisted AlertRecord in session for safe FK & incident_id update
        db_alert = await session.scalar(
            select(AlertRecord)
            .where(AlertRecord.alert_id == alert.alert_id)
            .execution_options(populate_existing=True)
            .limit(1)
        )
        if db_alert is None:
            raise IncidentPersistenceError(
                f"Alert '{alert.alert_id}' must be persisted before incident grouping"
            )

        db_alert_tenant = extract_record_tenant_id(db_alert)
        alert_tenant_scope = scope_from_tenant_id(
            db_alert_tenant, unattributed_when_none=True
        )
        tenant_cluster_clause = _build_incident_tenant_clause(alert_tenant_scope)

        # 3. Search active (`new`, `investigating`) Incidents matching (tenant, host, rule_family)
        cand_filters: List[Any] = [
            func.lower(IncidentRecord.primary_host) == canonical_host,
            IncidentRecord.rule_family == canonical_family,
            IncidentRecord.status.in_(_ACTIVE_GROUPING_STATUSES),
        ]
        if dialect_name and tenant_cluster_clause is not None:
            cand_filters.append(tenant_cluster_clause)

        candidates_stmt = (
            select(IncidentRecord)
            .where(*cand_filters)
            .order_by(IncidentRecord.last_seen.desc(), IncidentRecord.id.desc())
            .limit(10)
        )
        if dialect_name == "postgresql":
            candidates_stmt = candidates_stmt.with_for_update()

        candidates = list((await session.scalars(candidates_stmt)).all())
        matched: Optional[IncidentRecord] = None
        for inc in candidates:
            if extract_record_tenant_id(inc) != db_alert_tenant:
                continue
            inc_first = (
                inc.first_seen.replace(tzinfo=timezone.utc)
                if inc.first_seen.tzinfo is None
                else inc.first_seen.astimezone(timezone.utc)
            )
            inc_last = (
                inc.last_seen.replace(tzinfo=timezone.utc)
                if inc.last_seen.tzinfo is None
                else inc.last_seen.astimezone(timezone.utc)
            )
            if anchor_policy == IncidentGroupingAnchorPolicy.FIXED_FIRST_SEEN:
                if not is_within_incident_grouping_window(
                    inc_first, alert_ts, window_seconds=window_seconds
                ):
                    continue
                span_seconds = (
                    max(inc_last, alert_ts).timestamp()
                    - min(inc_first, alert_first_dt).timestamp()
                )
                if span_seconds <= float(window_seconds):
                    matched = inc
                    break
            elif is_within_incident_grouping_window(
                inc_last, alert_ts, window_seconds=window_seconds
            ):
                matched = inc
                break

        now_utc = datetime.now(timezone.utc)
        incoming_users = [db_alert.user_name] if db_alert.user_name else []
        incoming_events = list(db_alert.event_ids or [])
        incoming_tactics = list(db_alert.mitre_tactics or [])
        incoming_techs = list(db_alert.mitre_techniques or [])

        if matched is not None:
            matched.alert_count = int(matched.alert_count) + 1
            matched.severity = aggregate_incident_severity(
                int(matched.severity), int(db_alert.severity)
            )
            matched.affected_hosts = _merge_unique_bounded(
                matched.affected_hosts or [], [canonical_host], limit=256
            )
            matched.affected_users = _merge_unique_bounded(
                matched.affected_users or [], incoming_users, limit=256
            )
            matched.alert_ids = _merge_unique_bounded(
                matched.alert_ids or [], [db_alert.alert_id]
            )
            matched.event_ids = _merge_unique_bounded(
                matched.event_ids or [], incoming_events
            )
            matched.mitre_tactics = _merge_unique_bounded(
                matched.mitre_tactics or [], incoming_tactics, limit=64
            )
            matched.mitre_techniques = _merge_unique_bounded(
                matched.mitre_techniques or [], incoming_techs, limit=128
            )
            matched_first = (
                matched.first_seen.replace(tzinfo=timezone.utc)
                if matched.first_seen.tzinfo is None
                else matched.first_seen.astimezone(timezone.utc)
            )
            matched_last = (
                matched.last_seen.replace(tzinfo=timezone.utc)
                if matched.last_seen.tzinfo is None
                else matched.last_seen.astimezone(timezone.utc)
            )
            if alert_first_dt < matched_first:
                matched.first_seen = alert_first_dt
            if alert_ts > matched_last:
                matched.last_seen = alert_ts
            matched.timeline = _append_timeline_event(
                matched.timeline or [],
                timestamp_dt=alert_ts,
                action="alert_grouped",
                alert_id=db_alert.alert_id,
                detector_id=db_alert.detector_id,
                severity=db_alert.severity,
            )
            matched.updated_at = now_utc
            target_incident = matched
            disposition = "grouped"
        else:
            inc_id = str(uuid4())
            title_host = canonical_host[:80]
            inc_title = f"[{canonical_family}] Security Incident on {title_host}"[:255]
            inc_summary = (
                f"Grouped alerts for family '{canonical_family}' on host '{canonical_host}' "
                f"within {window_seconds}s correlation window."
            )
            target_incident = IncidentRecord(
                incident_id=inc_id,
                grouping_key=_compute_grouping_key(
                    canonical_host,
                    canonical_family,
                    alert_ts,
                    window_seconds,
                    tenant_id=db_alert_tenant,
                ),
                grouping_window_seconds=window_seconds,
                title=inc_title,
                description=db_alert.description,
                summary=inc_summary,
                rule_family=canonical_family,
                primary_host=canonical_host,
                affected_hosts=[canonical_host],
                affected_users=incoming_users,
                severity=int(db_alert.severity),
                status=IncidentStatusEnum.NEW.value,
                alert_count=1,
                alert_ids=[db_alert.alert_id],
                event_ids=incoming_events[:MAX_INCIDENT_COLLECTION_ITEMS],
                mitre_tactics=incoming_tactics[:64],
                mitre_techniques=incoming_techs[:128],
                assigned_to=None,
                notes=None,
                llm_triage_summary=None,
                llm_recommended_actions=[],
                timeline=_append_timeline_event(
                    [],
                    timestamp_dt=alert_ts,
                    action="incident_created",
                    alert_id=db_alert.alert_id,
                    detector_id=db_alert.detector_id,
                    severity=db_alert.severity,
                ),
                first_seen=min(alert_first_dt, alert_ts),
                last_seen=max(alert_first_dt, alert_ts),
                closed_at=None,
                status_updated_at=None,
                status_updated_by=None,
                tenant_id=db_alert_tenant,
                created_at=now_utc,
                updated_at=now_utc,
            )
            session.add(target_incident)
            await session.flush()
            disposition = "created"

        db_alert.incident_id = target_incident.incident_id
        db_alert.updated_at = now_utc
        session.add(
            IncidentAlertRecord(
                link_id=str(uuid4()),
                incident_id=target_incident.incident_id,
                alert_id=db_alert.alert_id,
                tenant_id=getattr(target_incident, "tenant_id", db_alert_tenant),
                linked_at=now_utc,
            )
        )
        await session.commit()
        await session.refresh(target_incident)
        await session.refresh(db_alert)
        return target_incident, disposition

    except IntegrityError as exc:
        await _safe_rollback(session)
        if _is_unique_violation(exc, ("uq_incident_alerts_alert_id", "alert_id")):
            replayed = await _find_linked_incident(session, alert.alert_id)
            if replayed is not None:
                return replayed, "replayed"
        _log_db_error("group_alert_into_incident_integrity", exc, alert_id=alert.alert_id)
        raise IncidentPersistenceError("Incident grouping integrity failure") from exc
    except IncidentPersistenceError:
        await _safe_rollback(session)
        raise
    except SQLAlchemyError as exc:
        await _safe_rollback(session)
        _log_db_error("group_alert_into_incident", exc, alert_id=alert.alert_id)
        raise IncidentPersistenceError("Incident grouping persistence failure") from exc


def _parse_iso_to_dt(value: str) -> datetime:
    cleaned = value[:-1] + "+00:00" if value.endswith("Z") else value
    return datetime.fromisoformat(cleaned).astimezone(timezone.utc)


_SORT_COLUMN_MAP = {
    field: getattr(IncidentRecord, col_name)
    for field, col_name in INCIDENT_SORT_TO_COLUMN_NAME.items()
}


def _build_incident_filters(
    params: IncidentQueryParams,
    *,
    dialect_name: str,
    tenant_scope: Optional[TenantScope] = None,
) -> List[Any]:
    filters: List[Any] = []
    if dialect_name:
        tenant_clause = _build_incident_tenant_clause(tenant_scope)
        if tenant_clause is not None:
            filters.append(tenant_clause)
    if params.status is not None:
        filters.append(IncidentRecord.status == params.status.value)
    if params.severity is not None:
        filters.append(IncidentRecord.severity == params.severity)
    if params.min_severity is not None:
        filters.append(IncidentRecord.severity >= params.min_severity)
    if params.rule_family is not None:
        filters.append(IncidentRecord.rule_family == params.rule_family)
    if params.host is not None:
        filters.append(func.lower(IncidentRecord.primary_host) == params.host.lower())
    assignee = params.assigned_to or params.assigned_analyst
    if assignee is not None:
        filters.append(IncidentRecord.assigned_to == assignee)
    if params.start_time is not None:
        filters.append(IncidentRecord.last_seen >= _parse_iso_to_dt(params.start_time))
    if params.end_time is not None:
        filters.append(IncidentRecord.last_seen <= _parse_iso_to_dt(params.end_time))
    if params.search is not None:
        pattern = f"%{escape_like_pattern(params.search)}%"
        like_clauses = [
            IncidentRecord.title.ilike(pattern, escape="\\"),
            IncidentRecord.description.ilike(pattern, escape="\\"),
            IncidentRecord.summary.ilike(pattern, escape="\\"),
            IncidentRecord.notes.ilike(pattern, escape="\\"),
            IncidentRecord.primary_host.ilike(pattern, escape="\\"),
            IncidentRecord.rule_family.ilike(pattern, escape="\\"),
        ]
        if dialect_name == "postgresql":
            ts_doc = func.to_tsvector(
                "simple",
                func.coalesce(IncidentRecord.title, "")
                + " "
                + func.coalesce(IncidentRecord.description, "")
                + " "
                + func.coalesce(IncidentRecord.summary, "")
                + " "
                + func.coalesce(IncidentRecord.notes, ""),
            )
            ts_query = func.plainto_tsquery("simple", params.search)
            like_clauses.append(ts_doc.op("@@")(ts_query))
        filters.append(or_(*like_clauses))
    return filters


async def query_incidents(
    session: AsyncSession,
    params: IncidentQueryParams,
    *,
    tenant_scope: Optional[TenantScope] = None,
) -> Tuple[List[IncidentRecord], int]:
    dialect_name = _inc_dialect_name(session)
    filters = _build_incident_filters(
        params, dialect_name=dialect_name, tenant_scope=tenant_scope
    )
    primary_col = _SORT_COLUMN_MAP[params.sort_by]
    order_clauses = (
        (primary_col.asc(), IncidentRecord.incident_id.asc())
        if params.sort_order == SortOrderEnum.ASC
        else (primary_col.desc(), IncidentRecord.incident_id.desc())
    )
    try:
        count_stmt = select(func.count(IncidentRecord.id))
        data_stmt = select(IncidentRecord)
        if filters:
            count_stmt = count_stmt.where(*filters)
            data_stmt = data_stmt.where(*filters)
        total_raw = await session.scalar(count_stmt)
        total = int(total_raw or 0)
        if total == 0 or params.offset >= total:
            return [], total
        data_stmt = (
            data_stmt.order_by(*order_clauses).limit(params.limit).offset(params.offset)
        )
        items = list((await session.scalars(data_stmt)).all())
        return items, total
    except SQLAlchemyError as exc:
        await _safe_rollback(session)
        _log_db_error("query_incidents", exc)
        raise IncidentPersistenceError("Incident retrieval failure") from exc


async def get_incident_by_id(
    session: AsyncSession,
    incident_id: str,
    *,
    tenant_scope: Optional[TenantScope] = None,
) -> Optional[IncidentRecord]:
    clean_id = incident_id.strip().lower() if isinstance(incident_id, str) else incident_id
    if not isinstance(clean_id, str) or not _UUID_V4_CANONICAL_RE.fullmatch(clean_id):
        return None
    dialect_name = _inc_dialect_name(session)
    try:
        stmt = select(IncidentRecord).where(IncidentRecord.incident_id == clean_id)
        if dialect_name:
            tenant_clause = _build_incident_tenant_clause(tenant_scope)
            if tenant_clause is not None:
                stmt = stmt.where(tenant_clause)
        return await session.scalar(stmt.limit(1))
    except SQLAlchemyError as exc:
        await _safe_rollback(session)
        _log_db_error("get_incident_by_id", exc, incident_id=incident_id)
        raise IncidentPersistenceError("Incident retrieval failure") from exc


async def get_incident_related_records(
    session: AsyncSession, record: IncidentRecord
) -> Tuple[List[AlertRecord], List[NormalizedEvent], List[IncidentLifecycleHistoryRecord]]:
    """Fetch bounded linked Alerts, NormalizedEvents, and chronological lifecycle history."""
    try:
        alert_rows = list(
            (
                await session.scalars(
                    select(AlertRecord)
                    .where(AlertRecord.incident_id == record.incident_id)
                    .order_by(AlertRecord.last_seen.desc(), AlertRecord.alert_id.asc())
                    .limit(100)
                )
            ).all()
        )
        event_ids = [
            eid for eid in (record.event_ids or []) if isinstance(eid, str) and eid
        ][:50]
        events: List[NormalizedEvent] = []
        if event_ids:
            events = list(
                (
                    await session.scalars(
                        select(NormalizedEvent)
                        .where(NormalizedEvent.event_id.in_(event_ids))
                        .order_by(
                            NormalizedEvent.created_at.desc(), NormalizedEvent.id.desc()
                        )
                    )
                ).all()
            )
        hist_rows = list(
            (
                await session.scalars(
                    select(IncidentLifecycleHistoryRecord)
                    .where(
                        IncidentLifecycleHistoryRecord.incident_id == record.incident_id
                    )
                    .order_by(
                        IncidentLifecycleHistoryRecord.changed_at.asc(),
                        IncidentLifecycleHistoryRecord.id.asc(),
                    )
                )
            ).all()
        )
        return alert_rows, events, hist_rows
    except SQLAlchemyError as exc:
        await _safe_rollback(session)
        _log_db_error("get_incident_related_records", exc, incident_id=record.incident_id)
        raise IncidentPersistenceError("Incident detail retrieval failure") from exc


async def update_incident_status(
    session: AsyncSession,
    incident_id: str,
    target_status: IncidentStatusEnum,
    *,
    expected_previous_status: Optional[IncidentStatusEnum] = None,
    reason: Optional[str] = None,
    assigned_to: Optional[str] = None,
    notes: Optional[str] = None,
    actor: Optional[str] = None,
) -> Optional[Tuple[IncidentRecord, Optional[IncidentLifecycleHistoryRecord], bool]]:
    clean_id = incident_id.strip().lower() if isinstance(incident_id, str) else incident_id
    if not isinstance(clean_id, str) or not _UUID_V4_CANONICAL_RE.fullmatch(clean_id):
        return None
    try:
        record = await session.scalar(
            select(IncidentRecord)
            .where(IncidentRecord.incident_id == clean_id)
            .execution_options(populate_existing=True)
            .with_for_update()
            .limit(1)
        )
        if record is None:
            return None

        current_enum = IncidentStatusEnum(record.status)
        if (
            expected_previous_status is not None
            and current_enum != expected_previous_status
        ):
            raise InvalidIncidentTransitionError(
                current_enum.value,
                target_status.value,
                message=(
                    f"Invalid incident lifecycle transition: stale expected_previous_status "
                    f"'{expected_previous_status.value}', persisted status is '{current_enum.value}'"
                ),
            )

        if current_enum == target_status:
            return record, None, True

        if not is_valid_incident_transition(
            current_enum, target_status, allow_idempotent=False
        ):
            raise InvalidIncidentTransitionError(current_enum.value, target_status.value)

        now_utc = datetime.now(timezone.utc)
        record.status = target_status.value
        record.status_updated_at = now_utc
        record.status_updated_by = actor
        if target_status == IncidentStatusEnum.CLOSED:
            record.closed_at = now_utc
        if assigned_to is not None:
            record.assigned_to = assigned_to
        if notes is not None:
            record.notes = notes
        record.updated_at = now_utc

        history_entry = IncidentLifecycleHistoryRecord(
            history_id=str(uuid4()),
            incident_id=record.incident_id,
            previous_status=current_enum.value,
            new_status=target_status.value,
            changed_at=now_utc,
            actor=actor,
            reason=reason,
            tenant_id=getattr(record, "tenant_id", None),
        )
        session.add(history_entry)
        await session.flush()
        await session.commit()
        await session.refresh(record)
        await session.refresh(history_entry)
        return record, history_entry, False
    except InvalidIncidentTransitionError:
        raise
    except IntegrityError as exc:
        await _safe_rollback(session)
        if _is_unique_violation(exc, ("uq_ilh_incident_prev_status", "previous_status")):
            fresh = await get_incident_by_id(session, clean_id)
            if fresh is not None:
                if (
                    expected_previous_status is not None
                    and fresh.status != expected_previous_status.value
                ):
                    raise InvalidIncidentTransitionError(
                        fresh.status, target_status.value
                    ) from exc
                if fresh.status == target_status.value:
                    return fresh, None, True
                raise InvalidIncidentTransitionError(fresh.status, target_status.value) from exc
        _log_db_error("update_incident_status_integrity", exc, incident_id=clean_id)
        raise IncidentPersistenceError("Incident lifecycle integrity conflict") from exc
    except SQLAlchemyError as exc:
        await _safe_rollback(session)
        _log_db_error("update_incident_status", exc, incident_id=clean_id)
        raise IncidentPersistenceError("Incident lifecycle update failure") from exc
