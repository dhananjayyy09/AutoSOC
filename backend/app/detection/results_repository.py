"""
AutoSOC - Per-Event Detection Results Persistence Repository (Week 6 Day 36)

Manages PostgreSQL persistence, idempotent deduplication conflict resolution,
bounded queries, and explicit transaction rollback safety for `detection_results`
linked to `normalized_events`.
"""

import inspect
import logging
from typing import Any, List, Optional, Sequence, Tuple

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.diagnostics import classify_exception
from app.core.logging import sanitize_log_text
from app.detection.models import DetectionResultRecord
from app.detection.repository import _release_read_transaction, _safe_rollback
from app.events.validation import _UUID_V4_CANONICAL_RE

logger = logging.getLogger("autosoc")

MAX_DETECTION_RESULTS_LIMIT = 200
DEFAULT_DETECTION_RESULTS_LIMIT = 50


class DetectionResultPersistenceError(Exception):
    """Raised when persisting or retrieving per-event detection results fails."""


def _normalize_uuid_lookup(value: Optional[str]) -> Optional[str]:
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    if not stripped or len(stripped) > 64:
        return None
    if _UUID_V4_CANONICAL_RE.fullmatch(stripped):
        return stripped.lower()
    return None


def _is_detection_result_unique_conflict(exc: IntegrityError) -> bool:
    detail = str(getattr(exc, "orig", None) or exc or "").lower()
    return any(
        marker in detail
        for marker in (
            "uq_detection_results_detection_id",
            "uq_detection_results_event_detector",
            "detection_results.detection_id",
            "detection_results.source_event_id",
            "unique",
            "duplicate",
        )
    )


def _log_results_db_error(operation: str, exc: Exception, **context: Any) -> None:
    category = classify_exception(exc)
    detail = sanitize_log_text(type(exc).__name__, max_length=80)
    ctx_parts = " ".join(
        f"{k}={sanitize_log_text(v, max_length=64)}" for k, v in context.items() if v is not None
    )
    suffix = f" ({ctx_parts})" if ctx_parts else ""
    logger.error(
        "DetectionResults DB failure during %s%s [category=%s type=%s]",
        operation,
        suffix,
        category.value,
        detail,
    )


async def get_detection_result_by_id(
    session: AsyncSession, detection_id: str
) -> Optional[DetectionResultRecord]:
    """Retrieve a single DetectionResultRecord by UUID detection_id."""
    clean_id = _normalize_uuid_lookup(detection_id)
    if clean_id is None:
        return None
    try:
        return await session.scalar(
            select(DetectionResultRecord)
            .where(DetectionResultRecord.detection_id == clean_id)
            .limit(1)
        )
    except SQLAlchemyError as exc:
        await _safe_rollback(session)
        _log_results_db_error("get_detection_result_by_id", exc, detection_id=clean_id)
        raise DetectionResultPersistenceError("Failed to fetch detection result") from exc


async def get_existing_detection_result_for_detector(
    session: AsyncSession,
    *,
    source_event_id: str,
    detector_type: str,
    detector_id: str,
    detector_version: str,
) -> Optional[DetectionResultRecord]:
    """Look up an existing DetectionResultRecord by composite natural idempotency key."""
    try:
        return await session.scalar(
            select(DetectionResultRecord)
            .where(
                DetectionResultRecord.source_event_id == source_event_id,
                DetectionResultRecord.detector_type == detector_type,
                DetectionResultRecord.detector_id == detector_id,
                DetectionResultRecord.detector_version == detector_version,
            )
            .limit(1)
        )
    except SQLAlchemyError as exc:
        await _safe_rollback(session)
        _log_results_db_error(
            "get_existing_detection_result_for_detector",
            exc,
            source_event_id=source_event_id,
            detector_id=detector_id,
        )
        raise DetectionResultPersistenceError("Failed to look up detection result") from exc


async def _resolve_duplicate_detection_result(
    session: AsyncSession,
    record: DetectionResultRecord,
) -> Optional[DetectionResultRecord]:
    """Resolve an existing persisted DetectionResultRecord after a unique-key conflict."""
    existing = await get_existing_detection_result_for_detector(
        session,
        source_event_id=record.source_event_id,
        detector_type=record.detector_type,
        detector_id=record.detector_id,
        detector_version=record.detector_version,
    )
    if existing is None:
        existing = await get_detection_result_by_id(session, record.detection_id)
    if existing is not None:
        logger.info(
            "Resolved duplicate detection_result idempotently detection_id=%s source_event_id=%s detector_id=%s",
            existing.detection_id,
            existing.source_event_id,
            existing.detector_id,
        )
    return existing


async def persist_detection_result(
    session: AsyncSession,
    record: DetectionResultRecord,
) -> Tuple[DetectionResultRecord, str]:
    """
    Persist a DetectionResultRecord in PostgreSQL and commit cleanly.

    Returns `(record, disposition)` where `disposition` is `"created"` or
    `"deduplicated"` when a unique conflict on `(source_event_id, detector_type,
    detector_id, detector_version)` or `detection_id` resolves idempotently.
    """
    try:
        begin_nested = getattr(session, "begin_nested", None)
        if callable(begin_nested):
            try:
                async with begin_nested():
                    session.add(record)
                    await session.flush()
            except IntegrityError as exc:
                if _is_detection_result_unique_conflict(exc):
                    existing = await _resolve_duplicate_detection_result(session, record)
                    if existing is not None:
                        await _release_read_transaction(session)
                        return existing, "deduplicated"
                raise
        else:
            session.add(record)

        await session.commit()
        await session.refresh(record)
        logger.info(
            "Persisted detection_result detection_id=%s source_event_id=%s detector_id=%s severity=%s",
            record.detection_id,
            record.source_event_id,
            record.detector_id,
            record.severity,
        )
        return record, "created"
    except IntegrityError as exc:
        await _safe_rollback(session)
        if _is_detection_result_unique_conflict(exc):
            existing = await _resolve_duplicate_detection_result(session, record)
            if existing is not None:
                await _release_read_transaction(session)
                return existing, "deduplicated"
        _log_results_db_error(
            "persist_detection_result",
            exc,
            detection_id=record.detection_id,
            source_event_id=record.source_event_id,
            detector_id=record.detector_id,
        )
        raise DetectionResultPersistenceError("Detection result constraint violation") from exc
    except SQLAlchemyError as exc:
        await _safe_rollback(session)
        _log_results_db_error(
            "persist_detection_result",
            exc,
            detection_id=record.detection_id,
            source_event_id=record.source_event_id,
            detector_id=record.detector_id,
        )
        raise DetectionResultPersistenceError("Detection result persistence failure") from exc


async def persist_detection_results_batch(
    session: AsyncSession,
    records: Sequence[DetectionResultRecord],
) -> Tuple[List[DetectionResultRecord], int, int]:
    """
    Persist a sequence of DetectionResultRecord rows idempotently.
    Returns `(persisted_records, created_count, deduplicated_count)`.
    """
    persisted: List[DetectionResultRecord] = []
    created_count = 0
    dedup_count = 0
    for rec in records:
        stored, disposition = await persist_detection_result(session, rec)
        persisted.append(stored)
        if disposition == "created":
            created_count += 1
        else:
            dedup_count += 1

    # A rollback during a later duplicate conflict expires earlier ORM instances
    # attached to the same AsyncSession; re-hydrate prior rows so synchronous DTO
    # serialization never triggers lazy IO outside a greenlet.
    if dedup_count > 0 and len(persisted) > 1:
        refresh_fn = getattr(session, "refresh", None)
        if callable(refresh_fn):
            for stored in persisted[:-1]:
                res = refresh_fn(stored)
                if inspect.isawaitable(res):
                    await res

    return persisted, created_count, dedup_count


async def list_detection_results_for_event(
    session: AsyncSession,
    source_event_id: str,
    *,
    limit: int = DEFAULT_DETECTION_RESULTS_LIMIT,
) -> List[DetectionResultRecord]:
    """Retrieve bounded detection results associated with one NormalizedEvent event_id."""
    clean_id = _normalize_uuid_lookup(source_event_id)
    if clean_id is None:
        return []
    safe_limit = max(1, min(int(limit), MAX_DETECTION_RESULTS_LIMIT))
    try:
        stmt = (
            select(DetectionResultRecord)
            .where(DetectionResultRecord.source_event_id == clean_id)
            .order_by(DetectionResultRecord.created_at.desc(), DetectionResultRecord.id.desc())
            .limit(safe_limit)
        )
        return list((await session.scalars(stmt)).all())
    except SQLAlchemyError as exc:
        await _safe_rollback(session)
        _log_results_db_error("list_detection_results_for_event", exc, source_event_id=clean_id)
        raise DetectionResultPersistenceError("Failed to list detection results for event") from exc


async def query_detection_results(
    session: AsyncSession,
    *,
    source_event_id: Optional[str] = None,
    detector_id: Optional[str] = None,
    detector_type: Optional[str] = None,
    min_severity: Optional[int] = None,
    limit: int = DEFAULT_DETECTION_RESULTS_LIMIT,
    offset: int = 0,
) -> Tuple[List[DetectionResultRecord], int]:
    """Query persisted detection results with bounded pagination and deterministic ordering."""
    safe_limit = max(1, min(int(limit), MAX_DETECTION_RESULTS_LIMIT))
    safe_offset = max(0, int(offset))

    filters = []
    if source_event_id is not None:
        clean_id = _normalize_uuid_lookup(source_event_id)
        if clean_id is None:
            return [], 0
        filters.append(DetectionResultRecord.source_event_id == clean_id)
    if isinstance(detector_id, str) and detector_id.strip():
        filters.append(DetectionResultRecord.detector_id == detector_id.strip())
    if isinstance(detector_type, str) and detector_type.strip():
        filters.append(DetectionResultRecord.detector_type == detector_type.strip())
    if min_severity is not None:
        filters.append(DetectionResultRecord.severity >= int(min_severity))

    try:
        count_stmt = select(func.count(DetectionResultRecord.id))
        if filters:
            count_stmt = count_stmt.where(*filters)
        total = int((await session.scalar(count_stmt)) or 0)

        rows_stmt = (
            select(DetectionResultRecord)
            .order_by(DetectionResultRecord.created_at.desc(), DetectionResultRecord.id.desc())
            .offset(safe_offset)
            .limit(safe_limit)
        )
        if filters:
            rows_stmt = rows_stmt.where(*filters)
        rows = list((await session.scalars(rows_stmt)).all())
        return rows, total
    except SQLAlchemyError as exc:
        await _safe_rollback(session)
        _log_results_db_error("query_detection_results", exc)
        raise DetectionResultPersistenceError("Failed to query detection results") from exc
