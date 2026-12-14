"""
AutoSOC - Asynchronous Alert Repository (Week 7 Days 44-45)

Manages ACID PostgreSQL persistence, DetectionResult replay idempotency via
`alert_detection_links`, atomic `dedup_hash` upsert/fallback alongside optional
Redis acceleration (`autosoc:dedup:alert:<hash>`), parameterized FTS filtering,
`?since=` realtime cursor retrieval, and row-locked lifecycle transitions.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import inspect
import logging
import re
from typing import Any, Dict, List, Optional, Sequence, Tuple
from uuid import uuid4

from sqlalchemy import func, or_, select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.alerts.models import (
    AlertDetectionLinkRecord,
    AlertLifecycleHistoryRecord,
    AlertRecord,
)
from app.alerts.schemas import (
    ALERT_SORT_TO_COLUMN_NAME,
    AlertQueryParams,
    AlertSortFieldEnum,
    AlertStatusEnum,
    is_valid_alert_transition,
)
from app.core.diagnostics import classify_exception
from app.core.logging import sanitize_log_text
from app.core.tenant import (
    TenantScope,
    apply_unbacked_tenant_post_filter,
    build_column_tenant_filter,
    check_record_matches_scope,
    extract_record_tenant_id,
    get_session_dialect_name,
    normalize_tenant_id,
)
from app.events.models import NormalizedEvent
from app.events.query_contract import SortOrderEnum, escape_like_pattern
from app.events.validation import _UUID_V4_CANONICAL_RE

logger = logging.getLogger("autosoc")

MAX_ALERT_LINKED_IDS = 512
MAX_ALERT_EVIDENCE_ITEMS = 256


class AlertPersistenceError(Exception):
    """Raised when persisting or querying alerts in PostgreSQL fails."""


class InvalidAlertTransitionError(Exception):
    """Raised when an alert status transition violates the Week 7 FSM or OCC state."""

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
            f"Invalid alert lifecycle transition from '{current_status}' to '{target_status}'"
        )
        super().__init__(self.message)


@dataclass(frozen=True)
class AlertUpsertCandidate:
    """Validated, redacted input payload ready for repository persistence."""

    detection_result_id: str
    source_event_id: str
    detector_type: str
    detector_id: str
    detector_version: str
    rule_family: str
    rule_id: Optional[str]
    model_id: Optional[str]
    rule_name: str
    title: str
    description: Optional[str]
    severity: int
    confidence: float
    host: str
    user_name: Optional[str]
    source_ip: Optional[str]
    destination_ip: Optional[str]
    destination_port: Optional[int]
    source_type: Optional[str]
    dedup_hash: str
    dedup_bucket: int
    dedup_window_seconds: int
    event_timestamp_dt: datetime
    matched_indicators: List[str]
    evidence: List[Dict[str, Any]]
    mitre_tactics: List[str]
    mitre_techniques: List[str]
    explanation: Optional[str]
    alert_metadata: Dict[str, Any]
    tenant_id: Optional[str] = None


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
        "Alert DB error during %s%s [category=%s type=%s]",
        operation,
        suffix,
        category.value,
        detail,
    )


def _merge_unique_bounded(
    existing: Sequence[str], incoming: Sequence[str], *, limit: int = MAX_ALERT_LINKED_IDS
) -> List[str]:
    merged: List[str] = []
    seen: set[str] = set()
    for val in tuple(existing) + tuple(incoming):
        if not isinstance(val, str) or not val:
            continue
        if val not in seen:
            seen.add(val)
            merged.append(val)
            if len(merged) >= limit:
                break
    return merged


def _merge_evidence_bounded(
    existing: Sequence[Dict[str, Any]],
    incoming: Sequence[Dict[str, Any]],
    *,
    limit: int = MAX_ALERT_EVIDENCE_ITEMS,
) -> List[Dict[str, Any]]:
    merged = list(existing)[:limit]
    seen_sigs = {
        (item.get("field"), str(item.get("value")), item.get("indicator"))
        for item in merged
        if isinstance(item, dict)
    }
    for item in incoming:
        if not isinstance(item, dict) or len(merged) >= limit:
            continue
        sig = (item.get("field"), str(item.get("value")), item.get("indicator"))
        if sig not in seen_sigs:
            seen_sigs.add(sig)
            merged.append(dict(item))
    return merged


def _apply_candidate_hit_to_record(
    record: AlertRecord,
    candidate: AlertUpsertCandidate,
    now_utc: datetime,
) -> None:
    """Merge a non-replayed DetectionResult hit inside the same dedup bucket."""
    record.detection_count = int(record.detection_count) + 1
    record.severity = max(int(record.severity), int(candidate.severity))
    record.confidence = max(float(record.confidence), float(candidate.confidence))
    if candidate.event_timestamp_dt < record.first_seen:
        record.first_seen = candidate.event_timestamp_dt
    if candidate.event_timestamp_dt > record.last_seen:
        record.last_seen = candidate.event_timestamp_dt
    if candidate.user_name and not record.user_name:
        record.user_name = candidate.user_name
    if candidate.source_ip and not record.source_ip:
        record.source_ip = candidate.source_ip
    if candidate.destination_ip and not record.destination_ip:
        record.destination_ip = candidate.destination_ip
    if candidate.destination_port is not None and record.destination_port is None:
        record.destination_port = candidate.destination_port
    if candidate.explanation:
        record.explanation = candidate.explanation

    record.latest_detection_result_id = candidate.detection_result_id
    record.event_ids = _merge_unique_bounded(
        record.event_ids or [], [candidate.source_event_id]
    )
    record.detection_result_ids = _merge_unique_bounded(
        record.detection_result_ids or [], [candidate.detection_result_id]
    )
    record.matched_indicators = _merge_unique_bounded(
        record.matched_indicators or [], candidate.matched_indicators
    )
    record.mitre_tactics = _merge_unique_bounded(
        record.mitre_tactics or [], candidate.mitre_tactics, limit=64
    )
    record.mitre_techniques = _merge_unique_bounded(
        record.mitre_techniques or [], candidate.mitre_techniques, limit=128
    )
    record.evidence = _merge_evidence_bounded(record.evidence or [], candidate.evidence)
    record.updated_at = now_utc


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


async def _find_replayed_alert(
    session: AsyncSession, detection_result_id: str
) -> Optional[AlertRecord]:
    link = await session.scalar(
        select(AlertDetectionLinkRecord)
        .where(AlertDetectionLinkRecord.detection_result_id == detection_result_id)
        .limit(1)
    )
    if link is None:
        return None
    return await session.scalar(
        select(AlertRecord).where(AlertRecord.alert_id == link.alert_id).limit(1)
    )


async def _warm_or_repair_redis_cache(
    redis_cache: Optional[Any],
    record: AlertRecord,
    *,
    log_warning: bool = True,
) -> None:
    """Safely populate Redis alert dedup cache only after PostgreSQL durability."""
    if redis_cache is None:
        return
    try:
        await redis_cache.set_alert_dedup_mapping(
            record.dedup_hash,
            record.alert_id,
            ttl_seconds=record.dedup_window_seconds,
        )
    except Exception as exc:
        if log_warning:
            logger.warning(
                "Post-commit Redis alert cache write failed (%s); PG durable.",
                type(exc).__name__,
            )


async def upsert_alert_with_replay_protection(
    session: AsyncSession,
    candidate: AlertUpsertCandidate,
    *,
    redis_cache: Optional[Any] = None,
) -> Tuple[AlertRecord, str]:
    """
    Persist or increment a deduplicated Alert with strict DB-enforced replay protection.

    Dispositions returned:
      - `"replayed"`: identical `detection_result_id` already present in `alert_detection_links`
        (no extra `detection_count` increment).
      - `"created"`: new `dedup_hash` bucket created with `detection_count=1`.
      - `"deduplicated"`: distinct `detection_result_id` landed in an active `dedup_hash`
        bucket and atomically incremented `detection_count` + `max(severity)`.

    Redis `autosoc:dedup:alert:<hash>` acts only as an optimization/metadata cache:
    Redis outage, timeout, or cold flush safely falls through to PostgreSQL ACID state.
    """
    if redis_cache is not None:
        try:
            await redis_cache.get_alert_dedup_mapping(candidate.dedup_hash)
        except Exception as exc:
            logger.warning(
                "Redis alert dedup hint degraded (%s); continuing with PostgreSQL.",
                type(exc).__name__,
            )

    dialect_name = (
        session.bind.dialect.name
        if getattr(session, "bind", None) is not None and getattr(session.bind, "dialect", None) is not None
        else ""
    )

    try:
        # 1. Fast idempotent replay check before touching locks or writes
        replayed = await _find_replayed_alert(session, candidate.detection_result_id)
        if replayed is not None:
            await _warm_or_repair_redis_cache(redis_cache, replayed, log_warning=False)
            return replayed, "replayed"

        now_utc = datetime.now(timezone.utc)
        new_alert_id = str(uuid4())
        disposition = "created"
        target_record: Optional[AlertRecord] = None
        cand_tenant = normalize_tenant_id(
            candidate.tenant_id
            if candidate.tenant_id is not None
            else extract_record_tenant_id(candidate.alert_metadata),
            allow_none=True,
        )

        if dialect_name == "postgresql":
            # Concurrent-safe insert attempt using PostgreSQL ON CONFLICT DO NOTHING
            insert_stmt = (
                pg_insert(AlertRecord)
                .values(
                    alert_id=new_alert_id,
                    dedup_hash=candidate.dedup_hash,
                    dedup_bucket=candidate.dedup_bucket,
                    dedup_window_seconds=candidate.dedup_window_seconds,
                    detection_count=1,
                    detector_type=candidate.detector_type,
                    detector_id=candidate.detector_id,
                    detector_version=candidate.detector_version,
                    rule_family=candidate.rule_family,
                    rule_id=candidate.rule_id,
                    model_id=candidate.model_id,
                    rule_name=candidate.rule_name,
                    title=candidate.title,
                    description=candidate.description,
                    severity=candidate.severity,
                    confidence=candidate.confidence,
                    status=AlertStatusEnum.OPEN.value,
                    host=candidate.host,
                    user_name=candidate.user_name,
                    source_ip=candidate.source_ip,
                    destination_ip=candidate.destination_ip,
                    destination_port=candidate.destination_port,
                    source_type=candidate.source_type,
                    latest_detection_result_id=candidate.detection_result_id,
                    incident_id=None,
                    assigned_to=None,
                    notes=None,
                    event_ids=[candidate.source_event_id],
                    detection_result_ids=[candidate.detection_result_id],
                    evidence=list(candidate.evidence),
                    matched_indicators=list(candidate.matched_indicators),
                    mitre_tactics=list(candidate.mitre_tactics),
                    mitre_techniques=list(candidate.mitre_techniques),
                    explanation=candidate.explanation,
                    tenant_id=cand_tenant,
                    alert_metadata=dict(candidate.alert_metadata),
                    first_seen=candidate.event_timestamp_dt,
                    last_seen=candidate.event_timestamp_dt,
                    status_updated_at=None,
                    status_updated_by=None,
                    created_at=now_utc,
                    updated_at=now_utc,
                )
                .on_conflict_do_nothing()
                .returning(AlertRecord.alert_id)
            )
            inserted_id = await session.scalar(insert_stmt)
            if inserted_id is not None:
                target_record = await session.scalar(
                    select(AlertRecord)
                    .where(AlertRecord.alert_id == inserted_id)
                    .limit(1)
                )
                disposition = "created"
            else:
                tenant_lookup_clause = (
                    AlertRecord.tenant_id == cand_tenant
                    if cand_tenant is not None
                    else AlertRecord.tenant_id.is_(None)
                )
                target_record = await session.scalar(
                    select(AlertRecord)
                    .where(
                        AlertRecord.dedup_hash == candidate.dedup_hash,
                        tenant_lookup_clause,
                    )
                    .execution_options(populate_existing=True)
                    .with_for_update()
                    .limit(1)
                )
                if target_record is None:
                    raise AlertPersistenceError(
                        "Concurrent alert bucket conflict could not locate winning row"
                    )
                # Double-check replay inside row lock in case concurrent txn inserted same detection
                replay_inside_lock = await session.scalar(
                    select(AlertDetectionLinkRecord.id)
                    .where(
                        AlertDetectionLinkRecord.detection_result_id
                        == candidate.detection_result_id
                    )
                    .limit(1)
                )
                if replay_inside_lock is not None:
                    return target_record, "replayed"
                _apply_candidate_hit_to_record(target_record, candidate, now_utc)
                disposition = "deduplicated"
        else:
            existing = await session.scalar(
                select(AlertRecord)
                .where(AlertRecord.dedup_hash == candidate.dedup_hash)
                .execution_options(populate_existing=True)
                .limit(1)
            )
            if existing is not None:
                _apply_candidate_hit_to_record(existing, candidate, now_utc)
                target_record = existing
                disposition = "deduplicated"
            else:
                target_record = AlertRecord(
                    alert_id=new_alert_id,
                    dedup_hash=candidate.dedup_hash,
                    dedup_bucket=candidate.dedup_bucket,
                    dedup_window_seconds=candidate.dedup_window_seconds,
                    detection_count=1,
                    detector_type=candidate.detector_type,
                    detector_id=candidate.detector_id,
                    detector_version=candidate.detector_version,
                    rule_family=candidate.rule_family,
                    rule_id=candidate.rule_id,
                    model_id=candidate.model_id,
                    rule_name=candidate.rule_name,
                    title=candidate.title,
                    description=candidate.description,
                    severity=candidate.severity,
                    confidence=candidate.confidence,
                    status=AlertStatusEnum.OPEN.value,
                    host=candidate.host,
                    user_name=candidate.user_name,
                    source_ip=candidate.source_ip,
                    destination_ip=candidate.destination_ip,
                    destination_port=candidate.destination_port,
                    source_type=candidate.source_type,
                    latest_detection_result_id=candidate.detection_result_id,
                    incident_id=None,
                    assigned_to=None,
                    notes=None,
                    event_ids=[candidate.source_event_id],
                    detection_result_ids=[candidate.detection_result_id],
                    evidence=list(candidate.evidence),
                    matched_indicators=list(candidate.matched_indicators),
                    mitre_tactics=list(candidate.mitre_tactics),
                    mitre_techniques=list(candidate.mitre_techniques),
                    explanation=candidate.explanation,
                    tenant_id=cand_tenant,
                    alert_metadata=dict(candidate.alert_metadata),
                    first_seen=candidate.event_timestamp_dt,
                    last_seen=candidate.event_timestamp_dt,
                    status_updated_at=None,
                    status_updated_by=None,
                    created_at=now_utc,
                    updated_at=now_utc,
                )
                session.add(target_record)
                await session.flush()
                disposition = "created"

        assert target_record is not None
        link_record = AlertDetectionLinkRecord(
            link_id=str(uuid4()),
            alert_id=target_record.alert_id,
            detection_result_id=candidate.detection_result_id,
            source_event_id=candidate.source_event_id,
            tenant_id=getattr(target_record, "tenant_id", cand_tenant),
            linked_at=now_utc,
        )
        session.add(link_record)
        await session.commit()
        await session.refresh(target_record)

        await _warm_or_repair_redis_cache(redis_cache, target_record, log_warning=True)

        return target_record, disposition

    except IntegrityError as exc:
        await _safe_rollback(session)
        # Replay race on UNIQUE (detection_result_id)
        if _is_unique_violation(
            exc, ("uq_adl_detection_result_id", "detection_result_id")
        ):
            existing_replay = await _find_replayed_alert(
                session, candidate.detection_result_id
            )
            if existing_replay is not None:
                await _warm_or_repair_redis_cache(
                    redis_cache, existing_replay, log_warning=False
                )
                return existing_replay, "replayed"
        # SQLite/non-PG race on UNIQUE (dedup_hash): retry update inside fresh txn
        if dialect_name != "postgresql" and _is_unique_violation(
            exc, ("uq_alerts_dedup_hash", "dedup_hash")
        ):
            existing_bucket = await session.scalar(
                select(AlertRecord)
                .where(AlertRecord.dedup_hash == candidate.dedup_hash)
                .limit(1)
            )
            if existing_bucket is not None:
                now_retry = datetime.now(timezone.utc)
                _apply_candidate_hit_to_record(existing_bucket, candidate, now_retry)
                session.add(
                    AlertDetectionLinkRecord(
                        link_id=str(uuid4()),
                        alert_id=existing_bucket.alert_id,
                        detection_result_id=candidate.detection_result_id,
                        source_event_id=candidate.source_event_id,
                        tenant_id=getattr(existing_bucket, "tenant_id", cand_tenant),
                        linked_at=now_retry,
                    )
                )
                await session.commit()
                await session.refresh(existing_bucket)
                await _warm_or_repair_redis_cache(
                    redis_cache, existing_bucket, log_warning=False
                )
                return existing_bucket, "deduplicated"
        _log_db_error(
            "upsert_alert_with_replay_protection",
            exc,
            detection_result_id=candidate.detection_result_id,
        )
        raise AlertPersistenceError("Alert persistence integrity failure") from exc
    except AlertPersistenceError:
        await _safe_rollback(session)
        raise
    except SQLAlchemyError as exc:
        await _safe_rollback(session)
        _log_db_error(
            "upsert_alert_with_replay_protection",
            exc,
            detection_result_id=candidate.detection_result_id,
        )
        raise AlertPersistenceError("Alert persistence failure") from exc


def _parse_iso_to_dt(value: str) -> datetime:
    cleaned = value[:-1] + "+00:00" if value.endswith("Z") else value
    return datetime.fromisoformat(cleaned).astimezone(timezone.utc)


_SORT_COLUMN_MAP = {
    field: getattr(AlertRecord, col_name)
    for field, col_name in ALERT_SORT_TO_COLUMN_NAME.items()
}


def _build_alert_filters(
    params: AlertQueryParams,
    *,
    dialect_name: str,
    tenant_scope: Optional[TenantScope] = None,
) -> List[Any]:
    filters: List[Any] = []
    if dialect_name and tenant_scope is not None and not tenant_scope.is_global:
        tenant_pred = build_column_tenant_filter(AlertRecord.tenant_id, tenant_scope)
        if tenant_pred is not None:
            filters.append(tenant_pred)
    if params.status is not None:
        filters.append(AlertRecord.status == params.status.value)
    if params.severity is not None:
        filters.append(AlertRecord.severity == params.severity)
    if params.min_severity is not None:
        filters.append(AlertRecord.severity >= params.min_severity)
    if params.detector_id is not None:
        filters.append(AlertRecord.detector_id == params.detector_id)
    if params.rule_id is not None:
        filters.append(AlertRecord.rule_id == params.rule_id)
    if params.rule_family is not None:
        filters.append(AlertRecord.rule_family == params.rule_family)
    if params.host is not None:
        filters.append(func.lower(AlertRecord.host) == params.host.lower())
    if params.incident_id is not None:
        filters.append(AlertRecord.incident_id == params.incident_id)
    if params.assigned_to is not None:
        filters.append(AlertRecord.assigned_to == params.assigned_to)
    if params.start_time is not None:
        filters.append(AlertRecord.last_seen >= _parse_iso_to_dt(params.start_time))
    if params.end_time is not None:
        filters.append(AlertRecord.last_seen <= _parse_iso_to_dt(params.end_time))
    if params.since is not None:
        filters.append(AlertRecord.updated_at >= _parse_iso_to_dt(params.since))
    if params.search is not None:
        pattern = f"%{escape_like_pattern(params.search)}%"
        like_clauses = [
            AlertRecord.rule_name.ilike(pattern, escape="\\"),
            AlertRecord.title.ilike(pattern, escape="\\"),
            AlertRecord.description.ilike(pattern, escape="\\"),
            AlertRecord.notes.ilike(pattern, escape="\\"),
            AlertRecord.host.ilike(pattern, escape="\\"),
            AlertRecord.detector_id.ilike(pattern, escape="\\"),
            AlertRecord.rule_family.ilike(pattern, escape="\\"),
        ]
        if dialect_name == "postgresql":
            ts_doc = func.to_tsvector(
                "simple",
                func.coalesce(AlertRecord.rule_name, "")
                + " "
                + func.coalesce(AlertRecord.title, "")
                + " "
                + func.coalesce(AlertRecord.description, "")
                + " "
                + func.coalesce(AlertRecord.notes, ""),
            )
            ts_query = func.plainto_tsquery("simple", params.search)
            like_clauses.append(ts_doc.op("@@")(ts_query))
        filters.append(or_(*like_clauses))
    return filters


async def query_alerts(
    session: AsyncSession,
    params: AlertQueryParams,
    *,
    tenant_scope: Optional[TenantScope] = None,
) -> Tuple[List[AlertRecord], int]:
    """
    Query alerts with parameterized filters, bounded pagination, tenant isolation,
    and deterministic sorting.
    """
    dialect_name = get_session_dialect_name(session)
    filters = _build_alert_filters(
        params, dialect_name=dialect_name, tenant_scope=tenant_scope
    )

    if params.since is not None:
        order_clauses: Tuple[Any, ...] = (
            AlertRecord.updated_at.asc(),
            AlertRecord.alert_id.asc(),
        )
    else:
        primary_col = _SORT_COLUMN_MAP[params.sort_by]
        if params.sort_order == SortOrderEnum.ASC:
            order_clauses = (primary_col.asc(), AlertRecord.alert_id.asc())
        else:
            order_clauses = (primary_col.desc(), AlertRecord.alert_id.desc())

    try:
        count_stmt = select(func.count(AlertRecord.id))
        data_stmt = select(AlertRecord)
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
        return apply_unbacked_tenant_post_filter(
            items,
            total_raw=total_raw,
            dialect_name=dialect_name,
            tenant_scope=tenant_scope,
        )
    except SQLAlchemyError as exc:
        await _safe_rollback(session)
        _log_db_error("query_alerts", exc)
        raise AlertPersistenceError("Alert retrieval failure") from exc


async def get_alert_by_id(
    session: AsyncSession,
    alert_id: str,
    *,
    tenant_scope: Optional[TenantScope] = None,
) -> Optional[AlertRecord]:
    clean_id = alert_id.strip().lower() if isinstance(alert_id, str) else alert_id
    if not isinstance(clean_id, str) or not _UUID_V4_CANONICAL_RE.fullmatch(clean_id):
        return None
    dialect_name = (
        session.bind.dialect.name
        if getattr(session, "bind", None) is not None and getattr(session.bind, "dialect", None) is not None
        else ""
    )
    try:
        stmt = select(AlertRecord).where(AlertRecord.alert_id == clean_id)
        if dialect_name and tenant_scope is not None and not tenant_scope.is_global:
            pred = build_column_tenant_filter(AlertRecord.tenant_id, tenant_scope)
            if pred is not None:
                stmt = stmt.where(pred)
        rec = await session.scalar(stmt.limit(1))
        if rec is not None and not check_record_matches_scope(rec, tenant_scope):
            return None
        return rec
    except SQLAlchemyError as exc:
        await _safe_rollback(session)
        _log_db_error("get_alert_by_id", exc, alert_id=alert_id)
        raise AlertPersistenceError("Alert retrieval failure") from exc


async def get_alert_related_records(
    session: AsyncSession, record: AlertRecord
) -> Tuple[List[NormalizedEvent], List[AlertLifecycleHistoryRecord]]:
    """Load linked normalized event summaries (bounded) and chronological lifecycle history."""
    event_ids = [
        eid for eid in (record.event_ids or []) if isinstance(eid, str) and eid
    ][:50]
    try:
        events: List[NormalizedEvent] = []
        if event_ids:
            ev_rows = (
                await session.scalars(
                    select(NormalizedEvent)
                    .where(NormalizedEvent.event_id.in_(event_ids))
                    .order_by(NormalizedEvent.created_at.desc(), NormalizedEvent.id.desc())
                )
            ).all()
            events = list(ev_rows)
        hist_rows = (
            await session.scalars(
                select(AlertLifecycleHistoryRecord)
                .where(AlertLifecycleHistoryRecord.alert_id == record.alert_id)
                .order_by(
                    AlertLifecycleHistoryRecord.changed_at.asc(),
                    AlertLifecycleHistoryRecord.id.asc(),
                )
            )
        ).all()
        return events, list(hist_rows)
    except SQLAlchemyError as exc:
        await _safe_rollback(session)
        _log_db_error("get_alert_related_records", exc, alert_id=record.alert_id)
        raise AlertPersistenceError("Alert detail retrieval failure") from exc


async def update_alert_status(
    session: AsyncSession,
    alert_id: str,
    target_status: AlertStatusEnum,
    *,
    expected_previous_status: Optional[AlertStatusEnum] = None,
    reason: Optional[str] = None,
    assigned_to: Optional[str] = None,
    notes: Optional[str] = None,
    actor: Optional[str] = None,
    tenant_scope: Optional[TenantScope] = None,
) -> Optional[Tuple[AlertRecord, Optional[AlertLifecycleHistoryRecord], bool]]:
    """
    Atomically validate and apply a Week 7 alert lifecycle transition under row lock.
    Returns `(record, history_entry, idempotent)` or `None` if `alert_id` does not
    exist or belongs to a different tenant boundary.
    """
    clean_id = alert_id.strip().lower() if isinstance(alert_id, str) else alert_id
    if not isinstance(clean_id, str) or not _UUID_V4_CANONICAL_RE.fullmatch(clean_id):
        return None

    try:
        record = await session.scalar(
            select(AlertRecord)
            .where(AlertRecord.alert_id == clean_id)
            .execution_options(populate_existing=True)
            .with_for_update()
            .limit(1)
        )
        if record is None or not check_record_matches_scope(record, tenant_scope):
            await _safe_rollback(session)
            return None

        current_enum = AlertStatusEnum(record.status)
        if (
            expected_previous_status is not None
            and current_enum != expected_previous_status
        ):
            raise InvalidAlertTransitionError(
                current_enum.value,
                target_status.value,
                message=(
                    f"Invalid alert lifecycle transition: stale expected_previous_status "
                    f"'{expected_previous_status.value}', persisted status is '{current_enum.value}'"
                ),
            )

        if current_enum == target_status:
            metadata_changed = False
            now_utc = datetime.now(timezone.utc)
            if assigned_to is not None and assigned_to != record.assigned_to:
                record.assigned_to = assigned_to
                metadata_changed = True
            if notes is not None and notes != record.notes:
                record.notes = notes
                metadata_changed = True
            if metadata_changed:
                record.updated_at = now_utc
                await session.commit()
                await session.refresh(record)
            return record, None, True

        if not is_valid_alert_transition(current_enum, target_status, allow_idempotent=False):
            raise InvalidAlertTransitionError(current_enum.value, target_status.value)

        now_utc = datetime.now(timezone.utc)
        record.status = target_status.value
        record.status_updated_at = now_utc
        record.status_updated_by = actor
        if assigned_to is not None:
            record.assigned_to = assigned_to
        if notes is not None:
            record.notes = notes
        record.updated_at = now_utc

        history_entry = AlertLifecycleHistoryRecord(
            history_id=str(uuid4()),
            alert_id=record.alert_id,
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

    except InvalidAlertTransitionError:
        raise
    except IntegrityError as exc:
        await _safe_rollback(session)
        if _is_unique_violation(exc, ("uq_alh_alert_prev_status", "previous_status")):
            fresh = await get_alert_by_id(session, clean_id)
            if fresh is not None:
                if (
                    expected_previous_status is not None
                    and fresh.status != expected_previous_status.value
                ):
                    raise InvalidAlertTransitionError(
                        fresh.status,
                        target_status.value,
                        message=(
                            f"Invalid alert lifecycle transition: stale expected_previous_status "
                            f"'{expected_previous_status.value}', persisted status is '{fresh.status}'"
                        ),
                    ) from exc
                if fresh.status == target_status.value:
                    return fresh, None, True
                raise InvalidAlertTransitionError(fresh.status, target_status.value) from exc
        _log_db_error("update_alert_status_integrity", exc, alert_id=clean_id)
        raise AlertPersistenceError("Alert lifecycle integrity conflict") from exc
    except SQLAlchemyError as exc:
        await _safe_rollback(session)
        _log_db_error("update_alert_status", exc, alert_id=clean_id)
        raise AlertPersistenceError("Alert lifecycle update failure") from exc
