"""
AutoSOC - Asynchronous Detection Persistence Repository (Day 28)

Handles PostgreSQL persistence, deterministic deduplication upsert, bounded
candidate normalized-event retrieval, and paginated/filtered detection queries
using parameterized SQLAlchemy queries with explicit rollback safety.
"""

from datetime import datetime, timezone
import inspect
import logging
from typing import Any, Dict, List, Optional, Sequence, Tuple
from uuid import uuid4

from sqlalchemy import cast, exists, func, select
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.diagnostics import classify_exception
from app.core.logging import sanitize_log_text
from app.core.tenant import (
    TenantScope,
    TenantScopeKind,
    build_json_tenant_filter,
    extract_metadata_tenant_id,
    get_session_dialect_name,
)
from app.detection.contracts import (
    DETECTION_SORT_TO_COLUMN_NAME,
    DetectionCandidate,
    DetectionLifecycleHistoryQueryParams,
    DetectionQueryParams,
    DetectionSortField,
    DetectionStatusEnum,
    is_valid_status_transition,
)
from app.detection.lifecycle import (
    LifecyclePolicyError,
    StaleLifecycleStateError,
    UnsupportedLifecycleTransitionError,
    capture_detection_snapshot,
    validate_lifecycle_transition,
    verify_detection_immutability,
)
from app.detection.models import DetectionLifecycleHistoryRecord, DetectionRecord
from app.events.models import NormalizedEvent
from app.events.query_contract import SortOrderEnum

logger = logging.getLogger("autosoc")

_ELIGIBLE_STATUS_VALUES = ("normalized", "normalized_with_warnings")


class DetectionPersistenceError(Exception):
    """Raised when reading or writing detection findings in PostgreSQL fails."""


class InvalidDetectionTransitionError(Exception):
    """Raised when a requested detection status transition violates lifecycle policy."""

    def __init__(
        self,
        current_status: str,
        target_status: str,
        *,
        message: Optional[str] = None,
    ) -> None:
        self.current_status = current_status
        self.target_status = target_status
        self.message = (
            message
            or f"Invalid lifecycle transition from '{current_status}' to '{target_status}'"
        )
        super().__init__(self.message)


async def _safe_rollback(session: AsyncSession) -> None:
    rollback_fn = getattr(session, "rollback", None)
    if callable(rollback_fn):
        res = rollback_fn()
        if inspect.isawaitable(res):
            await res


async def _safe_flush(session: AsyncSession) -> None:
    flush_fn = getattr(session, "flush", None)
    if callable(flush_fn):
        res = flush_fn()
        if inspect.isawaitable(res):
            await res


async def _release_read_transaction(session: AsyncSession) -> None:
    """Release an active read-only/locked DB transaction cleanly without expiring ORM state."""
    in_tx_fn = getattr(session, "in_transaction", None)
    if callable(in_tx_fn) and in_tx_fn() is True:
        commit_fn = getattr(session, "commit", None)
        if callable(commit_fn):
            sync_sess = getattr(session, "sync_session", None)
            prev_expire = (
                getattr(sync_sess, "expire_on_commit", None)
                if sync_sess is not None
                else None
            )
            restore_expire = isinstance(prev_expire, bool) and prev_expire
            if restore_expire:
                sync_sess.expire_on_commit = False
            try:
                res = commit_fn()
                if inspect.isawaitable(res):
                    await res
            finally:
                if restore_expire:
                    sync_sess.expire_on_commit = True


def _is_history_transition_conflict_error(exc: IntegrityError) -> bool:
    detail = str(getattr(exc, "orig", None) or exc or "").lower()
    return any(
        marker in detail
        for marker in ("uq_dlh_detection_prev_status", "previous_status", "unique", "duplicate")
    )


def _log_db_error(operation: str, exc: Exception, **context: Any) -> None:
    category = classify_exception(exc)
    detail = sanitize_log_text(type(exc).__name__, max_length=80)
    ctx_parts = " ".join(
        f"{k}={sanitize_log_text(v, max_length=64)}" for k, v in context.items() if v is not None
    )
    suffix = f" ({ctx_parts})" if ctx_parts else ""
    logger.error(
        "Detection DB failure during %s%s [category=%s type=%s]",
        operation,
        suffix,
        category.value,
        detail,
    )


def _is_dedup_integrity_error(exc: IntegrityError) -> bool:
    detail = str(getattr(exc, "orig", None) or exc or "").lower()
    return any(
        marker in detail
        for marker in ("dedup_key", "uq_detections_dedup_key", "unique", "duplicate")
    )


def _det_dialect_name(session: AsyncSession) -> str:
    return get_session_dialect_name(session)


async def resolve_detection_evidence_tenants(
    session: AsyncSession,
    records: Sequence[DetectionRecord],
) -> Dict[str, Optional[str]]:
    """
    Resolve `tenant_id` for each `DetectionRecord` from its linked `NormalizedEvent`
    evidence rows without altering Phase 2 `detections` table schema.
    Returns `{detection_id: tenant_id_or_none}`.
    """
    if not records or not _det_dialect_name(session):
        return {rec.detection_id: None for rec in records}

    all_eids = list(
        dict.fromkeys(
            eid
            for rec in records
            for eid in (rec.evidence_event_ids or [])
            if isinstance(eid, str) and eid
        )
    )
    ev_tenants: Dict[str, Optional[str]] = {}
    if all_eids:
        res = await session.execute(
            select(NormalizedEvent.event_id, NormalizedEvent.event_metadata).where(
                NormalizedEvent.event_id.in_(all_eids)
            )
        )
        for ev_id, meta in res.all():
            ev_tenants[str(ev_id)] = extract_metadata_tenant_id(meta)

    resolved: Dict[str, Optional[str]] = {}
    for rec in records:
        rec_eids = [e for e in (rec.evidence_event_ids or []) if isinstance(e, str) and e]
        distinct = {ev_tenants[e] for e in rec_eids if e in ev_tenants}
        resolved[rec.detection_id] = next(iter(distinct)) if len(distinct) == 1 else None
    return resolved


async def _detection_matches_scope(
    session: AsyncSession,
    record: DetectionRecord,
    tenant_scope: Optional[TenantScope],
) -> bool:
    if tenant_scope is None or tenant_scope.is_global:
        return True
    if not _det_dialect_name(session):
        return tenant_scope.is_unattributed_only
    ev_ids = [e for e in (record.evidence_event_ids or []) if isinstance(e, str) and e]
    if not ev_ids:
        return tenant_scope.is_unattributed_only
    res = await session.execute(
        select(NormalizedEvent.event_id, NormalizedEvent.event_metadata).where(
            NormalizedEvent.event_id.in_(ev_ids)
        )
    )
    rows = res.all()
    if tenant_scope.kind == TenantScopeKind.TENANT:
        if len(rows) != len(set(ev_ids)):
            return False
        return all(extract_metadata_tenant_id(meta) == tenant_scope.tenant_id for _, meta in rows)
    return all(extract_metadata_tenant_id(meta) is None for _, meta in rows)


def _build_pg_detection_tenant_filter(tenant_scope: TenantScope) -> Any:
    norm_pred = build_json_tenant_filter(NormalizedEvent.event_metadata, tenant_scope)
    if tenant_scope.kind == TenantScopeKind.TENANT:
        return exists(
            select(NormalizedEvent.id).where(
                cast(DetectionRecord.evidence_event_ids, JSONB).op("@>")(
                    func.jsonb_build_array(NormalizedEvent.event_id)
                ),
                norm_pred,
            )
        )
    # UNATTRIBUTED: exclude any detection whose evidence belongs to any named tenant
    tenant_expr = NormalizedEvent.event_metadata["tenant_id"].as_string()
    return ~exists(
        select(NormalizedEvent.id).where(
            cast(DetectionRecord.evidence_event_ids, JSONB).op("@>")(
                func.jsonb_build_array(NormalizedEvent.event_id)
            ),
            tenant_expr.is_not(None),
            tenant_expr != "",
        )
    )


async def fetch_candidate_normalized_events(
    session: AsyncSession,
    *,
    start_time: Optional[str] = None,
    end_time: Optional[str] = None,
    event_types: Optional[Sequence[str]] = None,
    limit: int = 500,
    tenant_scope: Optional[TenantScope] = None,
) -> List[NormalizedEvent]:
    """
    Fetch eligible NormalizedEvent records using indexed status, timestamp,
    event_type, and tenant-isolation predicates without touching raw_event_envelopes.
    """
    dialect_name = _det_dialect_name(session)
    filters: List[Any] = [
        NormalizedEvent.normalization_status.in_(_ELIGIBLE_STATUS_VALUES),
        NormalizedEvent.event_id.is_not(None),
        NormalizedEvent.event_timestamp.is_not(None),
    ]
    if dialect_name and tenant_scope is not None and not tenant_scope.is_global:
        tenant_pred = build_json_tenant_filter(NormalizedEvent.event_metadata, tenant_scope)
        if tenant_pred is not None:
            filters.append(tenant_pred)
    if event_types:
        filters.append(NormalizedEvent.event_type.in_(list(event_types)))
    if start_time is not None:
        filters.append(NormalizedEvent.event_timestamp >= start_time)
    if end_time is not None:
        filters.append(NormalizedEvent.event_timestamp <= end_time)

    stmt = (
        select(NormalizedEvent)
        .where(*filters)
        .order_by(NormalizedEvent.event_timestamp.desc(), NormalizedEvent.id.desc())
        .limit(limit)
    )
    try:
        res = await session.scalars(stmt)
        rows = list(res.all())
        if not dialect_name and tenant_scope is not None and not tenant_scope.is_global:
            rows = [
                r
                for r in rows
                if (
                    extract_metadata_tenant_id(getattr(r, "event_metadata", None)) is None
                    if tenant_scope.is_unattributed_only
                    else extract_metadata_tenant_id(getattr(r, "event_metadata", None))
                    == tenant_scope.tenant_id
                )
            ]
        rows.reverse()
        return rows
    except SQLAlchemyError as exc:
        await _safe_rollback(session)
        _log_db_error("fetch_candidate_normalized_events", exc)
        raise DetectionPersistenceError("Failed to load candidate normalized events") from exc


def _merge_evidence(
    existing: DetectionRecord, candidate: DetectionCandidate
) -> Tuple[bool, List[str], List[Dict[str, Any]]]:
    """Merge new evidence IDs and refs deterministically without duplicating IDs."""
    merged_ids = list(existing.evidence_event_ids or [])
    seen = set(merged_ids)
    merged_refs = list(existing.evidence_refs or [])

    changed = False
    for ev_id, ref in zip(candidate.evidence_event_ids, candidate.evidence_refs):
        if ev_id not in seen:
            seen.add(ev_id)
            merged_ids.append(ev_id)
            merged_refs.append(ref.model_dump())
            changed = True

    return changed, merged_ids, merged_refs


async def upsert_detection(
    session: AsyncSession, candidate: DetectionCandidate
) -> Tuple[DetectionRecord, str]:
    """
    Persist a DetectionCandidate or merge/deduplicate cleanly when an identical
    `dedup_key` already exists. Returns `(record, disposition)` where disposition
    is `'created'`, `'updated'`, or `'deduplicated'`.
    """
    try:
        existing = await session.scalar(
            select(DetectionRecord)
            .where(DetectionRecord.dedup_key == candidate.dedup_key)
            .execution_options(populate_existing=True)
            .with_for_update()
            .limit(1)
        )
        if existing is not None:
            changed, merged_ids, merged_refs = _merge_evidence(existing, candidate)
            if not changed:
                await _release_read_transaction(session)
                return existing, "deduplicated"
            existing.evidence_event_ids = merged_ids
            existing.evidence_refs = merged_refs
            existing.matched_event_count = len(merged_ids)
            if candidate.first_observed_timestamp < existing.first_observed_timestamp:
                existing.first_observed_timestamp = candidate.first_observed_timestamp
            if candidate.last_observed_timestamp > existing.last_observed_timestamp:
                existing.last_observed_timestamp = candidate.last_observed_timestamp
            if candidate.detection_timestamp > existing.detection_timestamp:
                existing.detection_timestamp = candidate.detection_timestamp
            existing.matched_condition_summary = candidate.matched_condition_summary
            existing.updated_at = datetime.now(timezone.utc)
            await session.commit()
            await session.refresh(existing)
            return existing, "updated"

        now_utc = datetime.now(timezone.utc)
        record = DetectionRecord(
            detection_id=str(uuid4()),
            dedup_key=candidate.dedup_key,
            rule_id=candidate.rule_id,
            rule_name=candidate.rule_name,
            severity=candidate.severity,
            status=DetectionStatusEnum.OPEN.value,
            detection_timestamp=candidate.detection_timestamp,
            first_observed_timestamp=candidate.first_observed_timestamp,
            last_observed_timestamp=candidate.last_observed_timestamp,
            matched_event_count=candidate.matched_event_count,
            source_ip=candidate.source_ip,
            destination_ip=candidate.destination_ip,
            destination_port=candidate.destination_port,
            host=candidate.host,
            user_name=candidate.user,
            domain=candidate.domain,
            matched_condition_summary=candidate.matched_condition_summary,
            evidence_event_ids=list(candidate.evidence_event_ids),
            evidence_refs=[ref.model_dump() for ref in candidate.evidence_refs],
            created_at=now_utc,
            updated_at=now_utc,
        )
        session.add(record)
        await session.commit()
        await session.refresh(record)
        logger.info(
            "Persisted detection detection_id=%s rule_id=%s severity=%d count=%d",
            record.detection_id,
            record.rule_id,
            record.severity,
            record.matched_event_count,
        )
        return record, "created"
    except IntegrityError as exc:
        await _safe_rollback(session)
        if _is_dedup_integrity_error(exc):
            existing = await session.scalar(
                select(DetectionRecord)
                .where(DetectionRecord.dedup_key == candidate.dedup_key)
                .limit(1)
            )
            if existing is not None:
                return existing, "deduplicated"
        _log_db_error("upsert_detection", exc, rule_id=candidate.rule_id)
        raise DetectionPersistenceError("Detection persistence conflict") from exc
    except SQLAlchemyError as exc:
        await _safe_rollback(session)
        _log_db_error("upsert_detection", exc, rule_id=candidate.rule_id)
        raise DetectionPersistenceError("Detection persistence failure") from exc


_SORT_COLUMN_MAP = {
    sort_field: getattr(DetectionRecord, col_name)
    for sort_field, col_name in DETECTION_SORT_TO_COLUMN_NAME.items()
}


def _build_detection_filters(params: DetectionQueryParams) -> List[Any]:
    filters: List[Any] = []
    if params.rule_id is not None:
        filters.append(DetectionRecord.rule_id == params.rule_id)
    if params.severity is not None:
        filters.append(DetectionRecord.severity == params.severity)
    if params.status is not None:
        filters.append(DetectionRecord.status == params.status.value)
    if params.start_time is not None:
        filters.append(DetectionRecord.detection_timestamp >= params.start_time)
    if params.end_time is not None:
        filters.append(DetectionRecord.detection_timestamp <= params.end_time)
    return filters


def _resolve_detection_sort(
    sort_by: DetectionSortField, sort_order: SortOrderEnum
) -> Tuple[Any, ...]:
    primary_col = _SORT_COLUMN_MAP[sort_by]
    if sort_order == SortOrderEnum.ASC:
        return (primary_col.asc().nulls_last(), DetectionRecord.id.asc())
    return (primary_col.desc().nulls_last(), DetectionRecord.id.desc())


async def query_detections(
    session: AsyncSession,
    params: DetectionQueryParams,
    *,
    tenant_scope: Optional[TenantScope] = None,
) -> Tuple[List[DetectionRecord], int]:
    """Query persisted detections with parameterized filtering, tenant isolation, and offset pagination."""
    dialect_name = _det_dialect_name(session)
    filters = _build_detection_filters(params)
    order_clauses = _resolve_detection_sort(params.sort_by, params.sort_order)
    use_pg_tenant_sql = (
        dialect_name == "postgresql"
        and tenant_scope is not None
        and not tenant_scope.is_global
    )
    if use_pg_tenant_sql and tenant_scope is not None:
        filters.append(_build_pg_detection_tenant_filter(tenant_scope))

    try:
        if (
            tenant_scope is not None
            and not tenant_scope.is_global
            and not use_pg_tenant_sql
            and dialect_name
        ):
            stmt = select(DetectionRecord).order_by(*order_clauses)
            if filters:
                stmt = stmt.where(*filters)
            candidates = list((await session.scalars(stmt)).all())
            matched_rows: List[DetectionRecord] = []
            for rec in candidates:
                if await _detection_matches_scope(session, rec, tenant_scope):
                    matched_rows.append(rec)
            total = len(matched_rows)
            return matched_rows[params.offset : params.offset + params.limit], total

        count_stmt = select(func.count(DetectionRecord.id))
        data_stmt = select(DetectionRecord)
        if filters:
            count_stmt = count_stmt.where(*filters)
            data_stmt = data_stmt.where(*filters)

        total_raw = await session.scalar(count_stmt)
        if total_raw is not None:
            total = int(total_raw)
            if total == 0 or params.offset >= total:
                return [], total

        data_stmt = (
            data_stmt.order_by(*order_clauses).limit(params.limit).offset(params.offset)
        )
        res = await session.scalars(data_stmt)
        items = list(res.all())
        total = int(total_raw) if total_raw is not None else len(items)
        return items, total
    except SQLAlchemyError as exc:
        await _safe_rollback(session)
        _log_db_error("query_detections", exc)
        raise DetectionPersistenceError("Detection retrieval failure") from exc


async def get_detection_by_id(
    session: AsyncSession,
    detection_id: str,
    *,
    tenant_scope: Optional[TenantScope] = None,
) -> Optional[DetectionRecord]:
    """Retrieve a single DetectionRecord by its UUID v4 detection_id within `tenant_scope`."""
    try:
        rec = await session.scalar(
            select(DetectionRecord)
            .where(DetectionRecord.detection_id == detection_id)
            .limit(1)
        )
        if rec is None:
            return None
        if not await _detection_matches_scope(session, rec, tenant_scope):
            return None
        return rec
    except SQLAlchemyError as exc:
        await _safe_rollback(session)
        _log_db_error("get_detection_by_id", exc, detection_id=detection_id)
        raise DetectionPersistenceError("Detection retrieval failure") from exc


def _build_stale_transition_error(
    current_status: str,
    target_status: str,
    expected_previous_status: DetectionStatusEnum,
) -> InvalidDetectionTransitionError:
    return InvalidDetectionTransitionError(
        current_status,
        target_status,
        message=(
            f"Invalid lifecycle transition: stale expected_previous_status "
            f"'{expected_previous_status.value}', persisted status is '{current_status}'"
        ),
    )


async def update_detection_status(
    session: AsyncSession,
    detection_id: str,
    target_status: DetectionStatusEnum,
    *,
    reason: Optional[str] = None,
    actor: Optional[str] = None,
    auth_verified: bool = False,
    expected_previous_status: Optional[DetectionStatusEnum] = None,
    tenant_scope: Optional[TenantScope] = None,
) -> Optional[Tuple[DetectionRecord, Optional[DetectionLifecycleHistoryRecord], bool]]:
    """
    Atomically transition a persisted detection's status and append a lifecycle
    history entry in one database transaction.

    Returns:
      - `None` if `detection_id` is not found or outside `tenant_scope`.
      - `(record, None, True)` for idempotent updates to the already-current status.
      - `(record, history_record, False)` when a transition is committed.
    """
    try:
        record = await session.scalar(
            select(DetectionRecord)
            .where(DetectionRecord.detection_id == detection_id)
            .execution_options(populate_existing=True)
            .with_for_update()
            .limit(1)
        )
        if record is None:
            await _safe_rollback(session)
            return None
        if not await _detection_matches_scope(session, record, tenant_scope):
            await _safe_rollback(session)
            return None

        current_status_str = record.status
        try:
            decision = validate_lifecycle_transition(
                current_status_str,
                target_status,
                reason=reason,
                actor=actor,
                auth_verified=auth_verified,
                allow_idempotent_noop=True,
                expected_previous_status=expected_previous_status,
            )
        except StaleLifecycleStateError as exc:
            await _safe_rollback(session)
            assert expected_previous_status is not None
            raise _build_stale_transition_error(
                current_status_str, target_status.value, expected_previous_status
            ) from exc
        except UnsupportedLifecycleTransitionError as exc:
            await _safe_rollback(session)
            raise InvalidDetectionTransitionError(current_status_str, target_status.value) from exc
        except LifecyclePolicyError as exc:
            await _safe_rollback(session)
            _log_db_error(
                "update_detection_status_policy_failure",
                exc,
                detection_id=detection_id,
            )
            raise DetectionPersistenceError("Detection lifecycle policy invariant failure") from exc

        if not decision.changed:
            await _release_read_transaction(session)
            return record, None, True

        before_snapshot = capture_detection_snapshot(record)
        now_utc = datetime.now(timezone.utc)
        record.status = decision.to_status.value
        record.status_updated_at = now_utc
        record.status_updated_by = decision.actor_id
        record.updated_at = now_utc

        history_entry = DetectionLifecycleHistoryRecord(
            history_id=str(uuid4()),
            detection_id=record.detection_id,
            previous_status=decision.from_status.value,
            new_status=decision.to_status.value,
            changed_at=now_utc,
            actor=decision.actor_id,
            reason=decision.reason,
        )
        verify_detection_immutability(before_snapshot, record)
        session.add(history_entry)
        await _safe_flush(session)
        await session.commit()
        await session.refresh(record)
        await session.refresh(history_entry)
        logger.info(
            "Updated detection lifecycle detection_id=%s %s -> %s",
            record.detection_id,
            decision.from_status.value,
            decision.to_status.value,
        )
        return record, history_entry, False
    except InvalidDetectionTransitionError:
        raise
    except LifecyclePolicyError as exc:
        await _safe_rollback(session)
        _log_db_error("update_detection_status_immutability", exc, detection_id=detection_id)
        raise DetectionPersistenceError("Detection lifecycle immutability verification failure") from exc
    except IntegrityError as exc:
        await _safe_rollback(session)
        if _is_history_transition_conflict_error(exc):
            fresh = await session.scalar(
                select(DetectionRecord)
                .where(DetectionRecord.detection_id == detection_id)
                .execution_options(populate_existing=True)
                .limit(1)
            )
            if fresh is not None:
                fresh_status_val = fresh.status
                await _release_read_transaction(session)
                if (
                    expected_previous_status is not None
                    and fresh_status_val != expected_previous_status.value
                ):
                    raise _build_stale_transition_error(
                        fresh_status_val, target_status.value, expected_previous_status
                    ) from exc
                if fresh_status_val == target_status.value:
                    return fresh, None, True
                try:
                    fresh_enum = DetectionStatusEnum(fresh_status_val)
                except ValueError as conv_exc:
                    raise DetectionPersistenceError("Stored detection has invalid status") from conv_exc
                if not is_valid_status_transition(fresh_enum, target_status):
                    raise InvalidDetectionTransitionError(fresh_status_val, target_status.value) from exc
        _log_db_error("update_detection_status_integrity", exc, detection_id=detection_id)
        raise DetectionPersistenceError("Detection lifecycle integrity conflict") from exc
    except SQLAlchemyError as exc:
        await _safe_rollback(session)
        _log_db_error("update_detection_status", exc, detection_id=detection_id)
        raise DetectionPersistenceError("Detection lifecycle update failure") from exc


async def query_detection_lifecycle_history(
    session: AsyncSession,
    detection_id: str,
    params: DetectionLifecycleHistoryQueryParams,
    *,
    tenant_scope: Optional[TenantScope] = None,
) -> Tuple[Optional[DetectionRecord], List[DetectionLifecycleHistoryRecord], int]:
    """
    Retrieve deterministic paginated lifecycle history for `detection_id`.
    Returns `(None, [], 0)` when the target detection does not exist or is outside `tenant_scope`.
    """
    try:
        detection = await session.scalar(
            select(DetectionRecord)
            .where(DetectionRecord.detection_id == detection_id)
            .limit(1)
        )
        if detection is None or not await _detection_matches_scope(
            session, detection, tenant_scope
        ):
            return None, [], 0

        total_raw = await session.scalar(
            select(func.count(DetectionLifecycleHistoryRecord.id)).where(
                DetectionLifecycleHistoryRecord.detection_id == detection_id
            )
        )
        if total_raw is not None:
            total = int(total_raw)
            if total == 0 or params.offset >= total:
                return detection, [], total

        if params.sort_order == SortOrderEnum.DESC:
            order_clauses = (
                DetectionLifecycleHistoryRecord.changed_at.desc(),
                DetectionLifecycleHistoryRecord.id.desc(),
            )
        else:
            order_clauses = (
                DetectionLifecycleHistoryRecord.changed_at.asc(),
                DetectionLifecycleHistoryRecord.id.asc(),
            )

        stmt = (
            select(DetectionLifecycleHistoryRecord)
            .where(DetectionLifecycleHistoryRecord.detection_id == detection_id)
            .order_by(*order_clauses)
            .limit(params.limit)
            .offset(params.offset)
        )
        res = await session.scalars(stmt)
        items = list(res.all())
        total = int(total_raw) if total_raw is not None else len(items)
        return detection, items, total
    except SQLAlchemyError as exc:
        await _safe_rollback(session)
        _log_db_error("query_detection_lifecycle_history", exc, detection_id=detection_id)
        raise DetectionPersistenceError("Detection lifecycle history retrieval failure") from exc
