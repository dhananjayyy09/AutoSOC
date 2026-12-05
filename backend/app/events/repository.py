"""
AutoSOC - Asynchronous Security Event Ingestion Repository

Handles PostgreSQL persistence and bounded retrieval of raw IngestionEnvelopes
via SQLAlchemy async sessions. Ensures explicit transaction rollback on error,
enforces delivery-attempt uniqueness (ingestion_id), and flags duplicate raw
payloads (raw_hash) without silently discarding events.
"""

import inspect
import logging
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import and_, func, or_, select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.diagnostics import classify_exception
from app.core.logging import sanitize_log_text
from app.events.enrichment_contract import EnrichmentStatusEnum
from app.events.models import EventEnrichment, NormalizedEvent, RawEventEnvelope
from app.events.query_contract import (
    NormalizedEventQueryParams,
    NormalizedEventSortField,
    SEARCHABLE_NORMALIZED_EVENT_FIELDS,
    SORT_FIELD_TO_ORM_COLUMN,
    SortOrderEnum,
    escape_like_pattern,
)
from app.events.schemas import IngestionEnvelope
from app.events.validation import _UUID_V4_CANONICAL_RE

logger = logging.getLogger("autosoc")


async def _safe_rollback(session: AsyncSession) -> None:
    """Roll back failed DB sessions defensively across real AsyncSession and test doubles."""
    rollback_fn = getattr(session, "rollback", None)
    if callable(rollback_fn):
        result = rollback_fn()
        if inspect.isawaitable(result):
            await result


def _is_duplicate_ingestion_integrity_error(exc: IntegrityError) -> bool:
    """Return True when an IntegrityError represents a unique ingestion_id conflict."""
    detail = str(getattr(exc, "orig", None) or exc or "").lower()
    return any(
        marker in detail
        for marker in (
            "uq_raw_event_envelopes_ingestion_id",
            "ingestion_id",
            "unique",
            "duplicate",
        )
    )


def _log_db_error(operation: str, exc: Exception, **context: Any) -> None:
    """Emit a sanitized, classified database failure log without credentials or raw SQL params."""
    category = classify_exception(exc)
    detail = sanitize_log_text(type(exc).__name__, max_length=80)
    ctx_parts = " ".join(
        f"{k}={sanitize_log_text(v, max_length=64)}" for k, v in context.items() if v is not None
    )
    suffix = f" ({ctx_parts})" if ctx_parts else ""
    logger.error(
        "Database failure during %s%s [category=%s type=%s]",
        operation,
        suffix,
        category.value,
        detail,
    )


class DuplicateIngestionIdError(Exception):
    """Raised when an envelope shares an ingestion_id with an already-persisted delivery."""

    def __init__(self, ingestion_id: str) -> None:
        self.ingestion_id = ingestion_id
        super().__init__(f"Duplicate ingestion_id: {ingestion_id}")


class EventPersistenceError(Exception):
    """Raised when persisting or reading security events from PostgreSQL fails."""


class DuplicateNormalizedIngestionIdError(EventPersistenceError):
    """Raised when normalized_events already contains an entry for ingestion_id."""

    def __init__(self, ingestion_id: str) -> None:
        self.ingestion_id = ingestion_id
        super().__init__(f"Duplicate normalized ingestion_id: {ingestion_id}")


def _is_normalized_ingestion_conflict_error(exc: IntegrityError) -> bool:
    """
    Return True ONLY when an IntegrityError indicates a unique constraint conflict
    on `normalized_events.ingestion_id` (not FK, CHECK, NOT NULL, or `event_id`).
    """
    orig = getattr(exc, "orig", None)
    sqlstate = getattr(orig, "sqlstate", None) or getattr(orig, "pgcode", None)
    if sqlstate is not None and str(sqlstate) != "23505":
        return False

    diag = getattr(orig, "diag", None)
    constraint_name = getattr(diag, "constraint_name", None) or getattr(
        orig, "constraint_name", None
    )
    if constraint_name:
        cname = str(constraint_name).lower()
        if cname in (
            "uq_normalized_events_ingestion_id",
            "ix_normalized_events_ingestion_id",
        ):
            return True
        return False

    combined = " ".join(part for part in (str(orig or ""), str(exc or "")) if part).lower()
    if any(
        non_dup in combined
        for non_dup in (
            "foreign key",
            "fk_",
            "check constraint",
            "ck_normalized_events",
            "not null",
            "not-null",
            "uq_normalized_events_event_id",
            "ix_normalized_events_event_id",
            "normalized_events.event_id",
            "key (event_id)",
        )
    ):
        return False

    return any(
        marker in combined
        for marker in (
            "uq_normalized_events_ingestion_id",
            "ix_normalized_events_ingestion_id",
            "normalized_events.ingestion_id",
            "key (ingestion_id)",
            "unique ingestion_id",
        )
    )


async def persist_raw_envelope(
    session: AsyncSession,
    envelope: IngestionEnvelope,
    processing_status: str = "accepted",
    *,
    dedup_cache: Optional[Any] = None,
    source_event_id: Optional[str] = None,
    redis_duplicate: Optional[bool] = None,
) -> RawEventEnvelope:
    """
    Persist a validated IngestionEnvelope to PostgreSQL.

    - Preserves `raw_payload` verbatim.
    - Rejects duplicate `ingestion_id` (unique delivery attempt per contract §2.4).
    - Flags duplicate `raw_hash` (different `ingestion_id`) with
      `possible_duplicate=True` via PostgreSQL lookup or Redis Level-1 cache hit
      and stores it rather than discarding (§7.4).
    - Rolls back and raises EventPersistenceError on database failure.
    """
    try:
        # 1. Enforce delivery-attempt uniqueness on ingestion_id before touching cache
        existing_id = await session.scalar(
            select(RawEventEnvelope.id)
            .where(RawEventEnvelope.ingestion_id == envelope.ingestion_id)
            .limit(1)
        )
        if existing_id is not None:
            raise DuplicateIngestionIdError(envelope.ingestion_id)

        source_value = (
            envelope.source_type.value
            if hasattr(envelope.source_type, "value")
            else str(envelope.source_type)
        )

        # 2. Optional fail-open Redis Level-1 dedup + durable PostgreSQL raw_hash fallback
        effective_redis_dup = redis_duplicate
        if effective_redis_dup is None and dedup_cache is not None:
            try:
                dedup_res = await dedup_cache.check_and_record_dedup(
                    raw_hash=envelope.raw_hash,
                    source_type=source_value,
                    source_event_id=source_event_id,
                )
                if dedup_res is not None and getattr(dedup_res, "checked", False):
                    effective_redis_dup = bool(getattr(dedup_res, "is_duplicate", False))
            except Exception as exc:
                logger.warning(
                    "Redis Level-1 dedup degraded (%s); continuing with PostgreSQL.",
                    type(exc).__name__,
                )

        existing_hash_id = await session.scalar(
            select(RawEventEnvelope.id)
            .where(RawEventEnvelope.raw_hash == envelope.raw_hash)
            .limit(1)
        )
        is_possible_duplicate = bool(
            existing_hash_id is not None or effective_redis_dup is True
        )

        payload_bytes = len(envelope.raw_payload.encode("utf-8"))

        record = RawEventEnvelope(
            ingestion_id=envelope.ingestion_id,
            source_type=source_value,
            sensor_id=envelope.sensor_id,
            ingest_time=envelope.ingest_time,
            raw_hash=envelope.raw_hash,
            raw_payload=envelope.raw_payload,
            payload_size_bytes=payload_bytes,
            possible_duplicate=is_possible_duplicate,
            processing_status=processing_status,
        )

        session.add(record)
        await session.commit()
        await session.refresh(record)

        logger.info(
            "Persisted raw event envelope ingestion_id=%s source_type=%s possible_duplicate=%s size=%dB",
            record.ingestion_id,
            record.source_type,
            record.possible_duplicate,
            record.payload_size_bytes,
        )
        return record

    except DuplicateIngestionIdError:
        await _safe_rollback(session)
        raise
    except IntegrityError as exc:
        await _safe_rollback(session)
        if _is_duplicate_ingestion_integrity_error(exc):
            logger.warning(
                "IntegrityError persisting ingestion_id=%s (likely concurrent duplicate): %s",
                envelope.ingestion_id,
                type(exc).__name__,
            )
            raise DuplicateIngestionIdError(envelope.ingestion_id) from exc
        _log_db_error("persist_raw_envelope", exc, ingestion_id=envelope.ingestion_id)
        raise EventPersistenceError("Database persistence failure") from exc
    except SQLAlchemyError as exc:
        await _safe_rollback(session)
        _log_db_error("persist_raw_envelope", exc, ingestion_id=envelope.ingestion_id)
        raise EventPersistenceError("Database persistence failure") from exc


async def list_recent_envelopes(
    session: AsyncSession, limit: int = 20
) -> List[RawEventEnvelope]:
    """
    Retrieve recently ingested raw event envelopes using deterministic descending order
    (`received_at DESC, id DESC`).
    """
    try:
        stmt = (
            select(RawEventEnvelope)
            .order_by(RawEventEnvelope.received_at.desc(), RawEventEnvelope.id.desc())
            .limit(limit)
        )
        result = await session.scalars(stmt)
        return list(result.all())
    except SQLAlchemyError as exc:
        await _safe_rollback(session)
        _log_db_error("list_recent_envelopes", exc)
        raise EventPersistenceError("Database retrieval failure") from exc


async def get_raw_envelope_by_ingestion_id(
    session: AsyncSession, ingestion_id: str
) -> Optional[RawEventEnvelope]:
    """Retrieve a persisted RawEventEnvelope by its ingestion_id."""
    try:
        return await session.scalar(
            select(RawEventEnvelope)
            .where(RawEventEnvelope.ingestion_id == ingestion_id)
            .limit(1)
        )
    except SQLAlchemyError as exc:
        await _safe_rollback(session)
        _log_db_error("get_raw_envelope_by_ingestion_id", exc, ingestion_id=ingestion_id)
        raise EventPersistenceError("Database retrieval failure") from exc


async def get_normalized_event_by_ingestion_id(
    session: AsyncSession, ingestion_id: str
) -> Optional[NormalizedEvent]:
    """Retrieve a NormalizedEvent by its originating ingestion_id."""
    try:
        return await session.scalar(
            select(NormalizedEvent)
            .where(NormalizedEvent.ingestion_id == ingestion_id)
            .limit(1)
        )
    except SQLAlchemyError as exc:
        await _safe_rollback(session)
        _log_db_error("get_normalized_event_by_ingestion_id", exc, ingestion_id=ingestion_id)
        raise EventPersistenceError("Database retrieval failure") from exc


async def get_normalized_event_by_event_id(
    session: AsyncSession, event_id: str
) -> Optional[NormalizedEvent]:
    """Retrieve a single NormalizedEvent by its stable event_id."""
    lookup_id = event_id.strip() if isinstance(event_id, str) else event_id
    if isinstance(lookup_id, str) and _UUID_V4_CANONICAL_RE.fullmatch(lookup_id):
        lookup_id = lookup_id.lower()
    try:
        return await session.scalar(
            select(NormalizedEvent)
            .where(NormalizedEvent.event_id == lookup_id)
            .limit(1)
        )
    except SQLAlchemyError as exc:
        await _safe_rollback(session)
        _log_db_error("get_normalized_event_by_event_id", exc, event_id=event_id)
        raise EventPersistenceError("Database retrieval failure") from exc


async def persist_normalized_event(
    session: AsyncSession, record: NormalizedEvent
) -> NormalizedEvent:
    """
    Persist a NormalizedEvent (success or failure record) in PostgreSQL.
    Handles concurrent unique `ingestion_id` conflicts idempotently by rolling back
    the failed transaction and returning the already-committed row when present.
    Rolls back and raises EventPersistenceError on all other database failures.
    """
    try:
        session.add(record)
        await session.commit()
        await session.refresh(record)
        logger.info(
            "Persisted normalized event ingestion_id=%s event_id=%s status=%s",
            record.ingestion_id,
            record.event_id,
            record.normalization_status,
        )
        return record
    except IntegrityError as exc:
        await _safe_rollback(session)
        if _is_normalized_ingestion_conflict_error(exc):
            existing = await get_normalized_event_by_ingestion_id(
                session, record.ingestion_id
            )
            if existing is not None:
                logger.info(
                    "Resolved concurrent normalized insert idempotently ingestion_id=%s event_id=%s",
                    existing.ingestion_id,
                    existing.event_id,
                )
                return existing
            raise DuplicateNormalizedIngestionIdError(record.ingestion_id) from exc
        _log_db_error("persist_normalized_event", exc, ingestion_id=record.ingestion_id)
        raise EventPersistenceError("Normalized event persistence failure") from exc
    except SQLAlchemyError as exc:
        await _safe_rollback(session)
        _log_db_error("persist_normalized_event", exc, ingestion_id=record.ingestion_id)
        raise EventPersistenceError("Normalized event persistence failure") from exc


_SEARCHABLE_NORMALIZED_COLUMNS = tuple(
    getattr(NormalizedEvent, field_name)
    for field_name in SEARCHABLE_NORMALIZED_EVENT_FIELDS
)

_SORT_COLUMN_MAP = {
    sort_field: getattr(NormalizedEvent, col_name)
    for sort_field, col_name in SORT_FIELD_TO_ORM_COLUMN.items()
}


def _build_normalized_event_filters(
    params: NormalizedEventQueryParams, *, dialect_name: str = ""
) -> List[Any]:
    filters: List[Any] = []
    effective_source = getattr(params, "source_type", None) or getattr(
        params, "source", None
    )
    if effective_source is not None:
        filters.append(NormalizedEvent.source_type == effective_source.value)
    if params.normalization_status is not None:
        filters.append(
            NormalizedEvent.normalization_status == params.normalization_status.value
        )
    if params.event_category is not None:
        filters.append(NormalizedEvent.event_category == params.event_category.value)
    if params.event_type is not None:
        filters.append(NormalizedEvent.event_type == params.event_type)
    if params.severity is not None:
        filters.append(NormalizedEvent.severity == params.severity)
    if params.host is not None:
        filters.append(func.lower(NormalizedEvent.host) == params.host.lower())
    if params.domain is not None:
        filters.append(NormalizedEvent.domain == params.domain)
    cmd_filter = getattr(params, "command_line", None)
    if cmd_filter is not None:
        cmd_pattern = f"%{escape_like_pattern(cmd_filter)}%"
        cmd_like = NormalizedEvent.command_line.ilike(cmd_pattern, escape="\\")
        tokens = [tok for tok in cmd_filter.split() if tok][:8]
        cmd_clauses: List[Any] = [cmd_like]
        if len(tokens) > 1:
            cmd_clauses.append(
                and_(
                    *[
                        NormalizedEvent.command_line.ilike(
                            f"%{escape_like_pattern(tok)}%", escape="\\"
                        )
                        for tok in tokens
                    ]
                )
            )
        if dialect_name == "postgresql":
            cmd_ts = func.to_tsvector(
                "simple", func.coalesce(NormalizedEvent.command_line, "")
            ).op("@@")(func.plainto_tsquery("simple", cmd_filter))
            cmd_clauses.insert(0, cmd_ts)
        filters.append(or_(*cmd_clauses))
    if params.ip is not None:
        filters.append(
            or_(
                NormalizedEvent.source_ip == params.ip,
                NormalizedEvent.destination_ip == params.ip,
            )
        )
    if params.source_ip is not None:
        filters.append(NormalizedEvent.source_ip == params.source_ip)
    if params.destination_ip is not None:
        filters.append(NormalizedEvent.destination_ip == params.destination_ip)
    if params.start_time is not None:
        filters.append(NormalizedEvent.event_timestamp >= params.start_time)
    if params.end_time is not None:
        filters.append(NormalizedEvent.event_timestamp <= params.end_time)
    if params.search is not None:
        pattern = f"%{escape_like_pattern(params.search)}%"
        search_clauses = [
            col.ilike(pattern, escape="\\") for col in _SEARCHABLE_NORMALIZED_COLUMNS
        ]
        if dialect_name == "postgresql":
            search_clauses.append(
                func.to_tsvector(
                    "simple", func.coalesce(NormalizedEvent.command_line, "")
                ).op("@@")(func.plainto_tsquery("simple", params.search))
            )
            search_clauses.append(
                func.to_tsvector(
                    "simple", func.coalesce(NormalizedEvent.domain, "")
                ).op("@@")(func.plainto_tsquery("simple", params.search))
            )
        filters.append(or_(*search_clauses))
    return filters


def _resolve_sort_clauses(
    sort_by: NormalizedEventSortField, sort_order: SortOrderEnum
) -> Tuple[Any, ...]:
    primary_col = _SORT_COLUMN_MAP[sort_by]
    if sort_order == SortOrderEnum.ASC:
        return (primary_col.asc().nulls_last(), NormalizedEvent.id.asc())
    return (primary_col.desc().nulls_last(), NormalizedEvent.id.desc())


async def query_normalized_events(
    session: AsyncSession, params: NormalizedEventQueryParams
) -> Tuple[List[NormalizedEvent], int]:
    """
    Query normalized events at the database level with filtering, search,
    deterministic sorting, and offset pagination. Returns `(items, total)`.
    """
    dialect_name = (
        session.bind.dialect.name
        if getattr(session, "bind", None) is not None and getattr(session.bind, "dialect", None) is not None
        else ""
    )
    filters = _build_normalized_event_filters(params, dialect_name=dialect_name)
    order_clauses = _resolve_sort_clauses(params.sort_by, params.sort_order)

    try:
        count_stmt = select(func.count(NormalizedEvent.id))
        data_stmt = select(NormalizedEvent)
        if filters:
            count_stmt = count_stmt.where(*filters)
            data_stmt = data_stmt.where(*filters)

        total_raw = await session.scalar(count_stmt)
        if total_raw is not None:
            total = int(total_raw)
            if total == 0 or params.offset >= total:
                return [], total
        data_stmt = (
            data_stmt.order_by(*order_clauses)
            .limit(params.limit)
            .offset(params.offset)
        )
        result = await session.scalars(data_stmt)
        items = list(result.all())
        total = int(total_raw) if total_raw is not None else len(items)
        return items, total
    except SQLAlchemyError as exc:
        await _safe_rollback(session)
        _log_db_error("query_normalized_events", exc)
        raise EventPersistenceError("Database retrieval failure") from exc


async def list_recent_normalized_events(
    session: AsyncSession, limit: int = 20
) -> List[NormalizedEvent]:
    """
    Retrieve recently processed normalized events using deterministic descending order
    (`created_at DESC, id DESC`).
    """
    items, _ = await query_normalized_events(
        session, NormalizedEventQueryParams(limit=limit)
    )
    return items


async def get_event_enrichment_by_event_id(
    session: AsyncSession, event_id: str
) -> Optional[EventEnrichment]:
    """Retrieve an EventEnrichment record by its linked normalized event_id."""
    lookup_id = event_id.strip() if isinstance(event_id, str) else event_id
    if isinstance(lookup_id, str) and _UUID_V4_CANONICAL_RE.fullmatch(lookup_id):
        lookup_id = lookup_id.lower()
    try:
        return await session.scalar(
            select(EventEnrichment)
            .where(EventEnrichment.event_id == lookup_id)
            .limit(1)
        )
    except SQLAlchemyError as exc:
        await _safe_rollback(session)
        _log_db_error("get_event_enrichment_by_event_id", exc, event_id=event_id)
        raise EventPersistenceError("Database retrieval failure") from exc


async def get_event_enrichments_by_event_ids(
    session: AsyncSession, event_ids: List[str]
) -> Dict[str, EventEnrichment]:
    """
    Batch-retrieve EventEnrichment records keyed by normalized event_id in one
    database query (eliminates N+1 lookups during paginated normalized queries).
    """
    clean_ids = list(dict.fromkeys(eid for eid in event_ids if isinstance(eid, str) and eid))
    if not clean_ids:
        return {}
    try:
        result = await session.scalars(
            select(EventEnrichment).where(EventEnrichment.event_id.in_(clean_ids))
        )
        rows = result.all() if result is not None else []
        if inspect.iscoroutine(rows):
            rows.close()
            return {}
        if not isinstance(rows, (list, tuple)):
            return {}
        out: Dict[str, EventEnrichment] = {}
        for row in rows:
            if isinstance(row, EventEnrichment) and row.event_id:
                out[row.event_id] = row
        return out
    except SQLAlchemyError as exc:
        await _safe_rollback(session)
        _log_db_error("get_event_enrichments_by_event_ids", exc, count=len(clean_ids))
        raise EventPersistenceError("Database retrieval failure") from exc


async def persist_or_update_event_enrichment(
    session: AsyncSession, record: EventEnrichment
) -> EventEnrichment:
    """
    Insert or update an EventEnrichment record without modifying normalized_events
    or raw_event_envelopes. Rolls back on SQLAlchemy error.
    """
    try:
        session.add(record)
        await session.commit()
        await session.refresh(record)
        logger.info(
            "Persisted event enrichment enrichment_id=%s event_id=%s status=%s attempt=%s",
            record.enrichment_id,
            record.event_id,
            record.enrichment_status,
            record.attempt_count,
        )
        return record
    except SQLAlchemyError as exc:
        await _safe_rollback(session)
        _log_db_error("persist_or_update_event_enrichment", exc, event_id=record.event_id)
        raise EventPersistenceError("Event enrichment persistence failure") from exc


async def query_event_enrichments(
    session: AsyncSession,
    *,
    limit: int = 20,
    offset: int = 0,
    enrichment_status: Optional[EnrichmentStatusEnum] = None,
    provider: Optional[str] = None,
    sort_order: SortOrderEnum = SortOrderEnum.DESC,
) -> Tuple[List[EventEnrichment], int]:
    """
    Query persisted enrichment records at the database level with deterministic
    ordering (`created_at`, `id` tie-breaker) and offset pagination.
    """
    filters: List[Any] = []
    if enrichment_status is not None:
        filters.append(EventEnrichment.enrichment_status == enrichment_status.value)
    if provider is not None:
        filters.append(EventEnrichment.provider == provider)

    order_clauses = (
        (EventEnrichment.created_at.asc(), EventEnrichment.id.asc())
        if sort_order == SortOrderEnum.ASC
        else (EventEnrichment.created_at.desc(), EventEnrichment.id.desc())
    )

    try:
        count_stmt = select(func.count(EventEnrichment.id))
        data_stmt = select(EventEnrichment)
        if filters:
            count_stmt = count_stmt.where(*filters)
            data_stmt = data_stmt.where(*filters)

        total_raw = await session.scalar(count_stmt)
        data_stmt = data_stmt.order_by(*order_clauses).limit(limit).offset(offset)
        result = await session.scalars(data_stmt)
        items = list(result.all())
        total = int(total_raw) if total_raw is not None else len(items)
        return items, total
    except SQLAlchemyError as exc:
        await _safe_rollback(session)
        _log_db_error("query_event_enrichments", exc)
        raise EventPersistenceError("Database retrieval failure") from exc
