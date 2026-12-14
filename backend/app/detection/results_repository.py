"""
AutoSOC - Per-Event Detection Results Persistence Repository (Week 6 Days 36-37)

Manages PostgreSQL persistence, deterministic JSON/payload-size validation,
idempotent deduplication conflict resolution, bounded queries, and explicit
transaction rollback safety for `detection_results` linked to `normalized_events`.
"""

from datetime import datetime, timezone
from enum import Enum
import inspect
import json
import logging
import math
from typing import Any, Dict, List, Optional, Sequence, Tuple
from uuid import UUID

from pydantic import BaseModel
from sqlalchemy import exists, func, select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.diagnostics import classify_exception
from app.core.logging import sanitize_log_text
from app.core.tenant import (
    TenantScope,
    apply_unbacked_tenant_post_filter,
    build_json_tenant_filter,
    check_record_matches_scope,
    get_session_dialect_name,
)
from app.events.models import NormalizedEvent
from app.detection.contracts import (
    DETECTION_RESULT_SORT_TO_COLUMN_NAME,
    DetectionResultSortField,
)
from app.detection.models import DetectionResultRecord
from app.detection.repository import _release_read_transaction, _safe_rollback
from app.events.query_contract import SortOrderEnum
from app.events.validation import (
    MAX_METADATA_BYTES,
    MAX_METADATA_KEY_LENGTH,
    MAX_RAW_PAYLOAD_BYTES,
    _UUID_V4_CANONICAL_RE,
)

logger = logging.getLogger("autosoc")

MAX_DETECTION_RESULTS_LIMIT = 200
DEFAULT_DETECTION_RESULTS_LIMIT = 50

# Explicit JSON/size limits derived from existing project bounds in app.events.validation
MAX_DETECTION_JSON_DEPTH = 16
MAX_DETECTION_LIST_ITEMS = 256
MAX_DETECTION_ARRAY_ITEMS = 512
MAX_DETECTION_KEY_LENGTH = MAX_METADATA_KEY_LENGTH  # 128
MAX_DETECTION_STRING_BYTES = MAX_RAW_PAYLOAD_BYTES  # 65,536
MAX_DETECTION_FEATURE_SNAPSHOT_BYTES = MAX_METADATA_BYTES  # 16,384
MAX_DETECTION_EXPLANATION_DATA_BYTES = MAX_METADATA_BYTES  # 16,384
MAX_DETECTION_RULE_METADATA_BYTES = MAX_METADATA_BYTES  # 16,384
MAX_DETECTION_SOURCE_REF_BYTES = MAX_METADATA_BYTES  # 16,384
MAX_DETECTION_EVIDENCE_BYTES = MAX_RAW_PAYLOAD_BYTES  # 65,536


class DetectionResultPersistenceError(Exception):
    """Raised when persisting or retrieving per-event detection results fails."""


class DetectionResultValidationError(ValueError):
    """Raised when a DetectionResultRecord contains invalid JSON types, non-finite floats, or oversized payloads."""


def _sanitize_json_node(
    value: Any,
    *,
    field_name: str,
    depth: int,
    max_depth: int,
) -> Any:
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, Enum):
        return _sanitize_json_node(
            value.value, field_name=field_name, depth=depth, max_depth=max_depth
        )
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise DetectionResultValidationError(
                f"{field_name} contains non-finite float value"
            )
        return value
    if isinstance(value, str):
        if "\x00" in value:
            raise DetectionResultValidationError(
                f"{field_name} must not contain NUL bytes"
            )
        encoded_len = len(value.encode("utf-8"))
        if encoded_len > MAX_DETECTION_STRING_BYTES:
            raise DetectionResultValidationError(
                f"{field_name} string exceeds {MAX_DETECTION_STRING_BYTES} UTF-8 bytes ({encoded_len} bytes)"
            )
        return value
    if isinstance(value, UUID):
        return str(value).lower()
    if isinstance(value, datetime):
        if value.tzinfo is None:
            raise DetectionResultValidationError(
                f"{field_name} contains timezone-naive datetime"
            )
        return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    if isinstance(value, BaseModel):
        return _sanitize_json_node(
            value.model_dump(),
            field_name=field_name,
            depth=depth,
            max_depth=max_depth,
        )
    if isinstance(value, (list, tuple)):
        if depth >= max_depth:
            raise DetectionResultValidationError(
                f"{field_name} exceeds maximum JSON nesting depth ({max_depth})"
            )
        if len(value) > MAX_DETECTION_ARRAY_ITEMS:
            raise DetectionResultValidationError(
                f"{field_name} array exceeds maximum item count ({MAX_DETECTION_ARRAY_ITEMS})"
            )
        return [
            _sanitize_json_node(
                item, field_name=field_name, depth=depth + 1, max_depth=max_depth
            )
            for item in value
        ]
    if isinstance(value, dict):
        if depth >= max_depth:
            raise DetectionResultValidationError(
                f"{field_name} exceeds maximum JSON nesting depth ({max_depth})"
            )
        if len(value) > MAX_DETECTION_ARRAY_ITEMS:
            raise DetectionResultValidationError(
                f"{field_name} object exceeds maximum key count ({MAX_DETECTION_ARRAY_ITEMS})"
            )
        sanitized: Dict[str, Any] = {}
        for k, v in value.items():
            if not isinstance(k, str):
                raise DetectionResultValidationError(
                    f"{field_name} dict keys must be strings, got {type(k).__name__}"
                )
            if "\x00" in k:
                raise DetectionResultValidationError(
                    f"{field_name} dict keys must not contain NUL bytes"
                )
            if len(k) > MAX_DETECTION_KEY_LENGTH:
                raise DetectionResultValidationError(
                    f"{field_name} dict key exceeds maximum length ({MAX_DETECTION_KEY_LENGTH})"
                )
            sanitized[k] = _sanitize_json_node(
                v, field_name=field_name, depth=depth + 1, max_depth=max_depth
            )
        return sanitized

    raise DetectionResultValidationError(
        f"{field_name} contains unsupported Python type '{type(value).__name__}'"
    )


def sanitize_detection_json_field(
    value: Any,
    *,
    field_name: str,
    max_bytes: int,
    allow_none: bool = True,
    expect_type: Optional[type] = None,
    max_items: Optional[int] = None,
) -> Any:
    """
    Validate JSON compatibility (no non-finite numbers, NUL bytes, or unsupported objects),
    enforce documented UTF-8 byte limits without silently truncating evidence, and return
    an isolated deep-copied JSON structure.
    """
    if value is None:
        if allow_none:
            return None
        raise DetectionResultValidationError(f"{field_name} must not be null")

    sanitized = _sanitize_json_node(
        value, field_name=field_name, depth=0, max_depth=MAX_DETECTION_JSON_DEPTH
    )
    if expect_type is not None and not isinstance(sanitized, expect_type):
        raise DetectionResultValidationError(
            f"{field_name} must be a JSON {expect_type.__name__}"
        )
    if max_items is not None and isinstance(sanitized, list) and len(sanitized) > max_items:
        raise DetectionResultValidationError(
            f"{field_name} exceeds maximum item count ({max_items})"
        )

    encoded_bytes = len(
        json.dumps(sanitized, ensure_ascii=False, allow_nan=False).encode("utf-8")
    )
    if encoded_bytes > max_bytes:
        raise DetectionResultValidationError(
            f"{field_name} exceeds maximum serialized size of {max_bytes} bytes ({encoded_bytes} bytes)"
        )
    return sanitized


def validate_detection_result_record_payloads(record: DetectionResultRecord) -> None:
    """
    Validate and deep-clone all JSONB/scalar fields on a DetectionResultRecord BEFORE
    touching an AsyncSession so invalid payloads never poison transactions.
    """
    if isinstance(record.severity, bool) or not isinstance(record.severity, int):
        raise DetectionResultValidationError("severity must be an integer")
    if (
        isinstance(record.confidence, bool)
        or not isinstance(record.confidence, (int, float))
        or not math.isfinite(float(record.confidence))
    ):
        raise DetectionResultValidationError("confidence must be a finite number")
    if record.raw_score is not None:
        if (
            isinstance(record.raw_score, bool)
            or not isinstance(record.raw_score, (int, float))
            or not math.isfinite(float(record.raw_score))
        ):
            raise DetectionResultValidationError("raw_score must be a finite number or null")
    if record.explanation is not None:
        if not isinstance(record.explanation, str) or "\x00" in record.explanation:
            raise DetectionResultValidationError("explanation must be a string without NUL bytes")
        if len(record.explanation.encode("utf-8")) > MAX_DETECTION_STRING_BYTES:
            raise DetectionResultValidationError(
                f"explanation exceeds maximum size ({MAX_DETECTION_STRING_BYTES} bytes)"
            )

    clean_source_ref = sanitize_detection_json_field(
        record.source_event_ref,
        field_name="source_event_ref",
        max_bytes=MAX_DETECTION_SOURCE_REF_BYTES,
        allow_none=False,
        expect_type=dict,
    )
    clean_indicators = sanitize_detection_json_field(
        record.matched_indicators if record.matched_indicators is not None else [],
        field_name="matched_indicators",
        max_bytes=MAX_DETECTION_EVIDENCE_BYTES,
        allow_none=False,
        expect_type=list,
        max_items=MAX_DETECTION_LIST_ITEMS,
    )
    if any(not isinstance(item, str) for item in clean_indicators):
        raise DetectionResultValidationError("matched_indicators items must all be strings")

    clean_evidence = sanitize_detection_json_field(
        record.evidence if record.evidence is not None else [],
        field_name="evidence",
        max_bytes=MAX_DETECTION_EVIDENCE_BYTES,
        allow_none=False,
        expect_type=list,
        max_items=MAX_DETECTION_LIST_ITEMS,
    )
    if any(not isinstance(item, dict) for item in clean_evidence):
        raise DetectionResultValidationError("evidence items must all be JSON objects")

    clean_tactics = sanitize_detection_json_field(
        record.mitre_tactics if record.mitre_tactics is not None else [],
        field_name="mitre_tactics",
        max_bytes=MAX_DETECTION_RULE_METADATA_BYTES,
        allow_none=False,
        expect_type=list,
        max_items=MAX_DETECTION_LIST_ITEMS,
    )
    clean_techniques = sanitize_detection_json_field(
        record.mitre_techniques if record.mitre_techniques is not None else [],
        field_name="mitre_techniques",
        max_bytes=MAX_DETECTION_RULE_METADATA_BYTES,
        allow_none=False,
        expect_type=list,
        max_items=MAX_DETECTION_LIST_ITEMS,
    )
    clean_explanation_data = sanitize_detection_json_field(
        record.explanation_data,
        field_name="explanation_data",
        max_bytes=MAX_DETECTION_EXPLANATION_DATA_BYTES,
        allow_none=True,
        expect_type=dict,
    )
    # Reconciled Day 37 contract: `explanation_data` carries match explanation details
    # and `rule_metadata` carries compact Sigma catalog provenance (defaulting to `{}`).
    clean_rule_metadata = sanitize_detection_json_field(
        record.rule_metadata if record.rule_metadata is not None else {},
        field_name="rule_metadata",
        max_bytes=MAX_DETECTION_RULE_METADATA_BYTES,
        allow_none=False,
        expect_type=dict,
    )
    clean_feature_snapshot = sanitize_detection_json_field(
        record.feature_snapshot,
        field_name="feature_snapshot",
        max_bytes=MAX_DETECTION_FEATURE_SNAPSHOT_BYTES,
        allow_none=True,
        expect_type=dict,
    )

    record.source_event_ref = clean_source_ref
    record.matched_indicators = clean_indicators
    record.evidence = clean_evidence
    record.mitre_tactics = clean_tactics
    record.mitre_techniques = clean_techniques
    record.explanation_data = clean_explanation_data
    record.rule_metadata = clean_rule_metadata
    record.feature_snapshot = clean_feature_snapshot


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
    orig = getattr(exc, "orig", None)
    sqlstate = getattr(orig, "sqlstate", None) or getattr(orig, "pgcode", None)
    if sqlstate is not None and str(sqlstate) != "23505":
        return False

    combined = " ".join(
        part for part in (str(orig or ""), str(exc or "")) if part
    ).lower()
    if any(
        non_dup in combined
        for non_dup in (
            "foreign key",
            "fk_",
            "check constraint",
            "ck_",
            "not null",
            "not-null",
        )
    ):
        return False

    return any(
        marker in combined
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


def _result_dialect_name(session: AsyncSession) -> str:
    return get_session_dialect_name(session)


def _build_detection_result_tenant_clause(tenant_scope: Optional[TenantScope]) -> Any:
    if tenant_scope is None or tenant_scope.is_global:
        return None
    norm_pred = build_json_tenant_filter(NormalizedEvent.event_metadata, tenant_scope)
    if norm_pred is None:
        return None
    return exists(
        select(NormalizedEvent.id).where(
            NormalizedEvent.id == DetectionResultRecord.normalized_event_row_id,
            norm_pred,
        )
    )


async def get_detection_result_by_id(
    session: AsyncSession,
    detection_id: str,
    *,
    tenant_scope: Optional[TenantScope] = None,
) -> Optional[DetectionResultRecord]:
    """Retrieve a single DetectionResultRecord by UUID detection_id within `tenant_scope`."""
    clean_id = _normalize_uuid_lookup(detection_id)
    if clean_id is None:
        return None
    dialect_name = _result_dialect_name(session)
    try:
        stmt = select(DetectionResultRecord).where(
            DetectionResultRecord.detection_id == clean_id
        )
        if dialect_name:
            tenant_clause = _build_detection_result_tenant_clause(tenant_scope)
            if tenant_clause is not None:
                stmt = stmt.where(tenant_clause)
        rec = await session.scalar(stmt.limit(1))
        if rec is not None and not dialect_name and tenant_scope is not None:
            if not check_record_matches_scope(rec, tenant_scope):
                return None
        return rec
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
    Validate all JSON/scalar boundaries before touching `session`, then persist
    a DetectionResultRecord in PostgreSQL and commit cleanly.

    Returns `(record, disposition)` where `disposition` is `"created"` or
    `"deduplicated"` when a unique conflict on `(source_event_id, detector_type,
    detector_id, detector_version)` or `detection_id` resolves idempotently.
    """
    validate_detection_result_record_payloads(record)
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
    Validate every record before any database write, then persist a sequence of
    DetectionResultRecord rows idempotently.
    Returns `(persisted_records, created_count, deduplicated_count)`.
    """
    for rec in records:
        validate_detection_result_record_payloads(rec)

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

    # A commit or duplicate-conflict rollback during a multi-rule batch expires earlier
    # (and potentially the final resolved) ORM instances when expire_on_commit=True;
    # re-hydrate all returned rows so synchronous DTO serialization never triggers lazy IO.
    if persisted and (dedup_count > 0 or len(persisted) > 1):
        refresh_fn = getattr(session, "refresh", None)
        if callable(refresh_fn):
            for stored in persisted:
                res = refresh_fn(stored)
                if inspect.isawaitable(res):
                    await res

    return persisted, created_count, dedup_count


async def list_detection_results_for_event(
    session: AsyncSession,
    source_event_id: str,
    *,
    limit: int = DEFAULT_DETECTION_RESULTS_LIMIT,
    tenant_scope: Optional[TenantScope] = None,
) -> List[DetectionResultRecord]:
    """Retrieve bounded detection results associated with one NormalizedEvent event_id."""
    clean_id = _normalize_uuid_lookup(source_event_id)
    if clean_id is None:
        return []
    safe_limit = max(1, min(int(limit), MAX_DETECTION_RESULTS_LIMIT))
    dialect_name = _result_dialect_name(session)
    try:
        stmt = select(DetectionResultRecord).where(
            DetectionResultRecord.source_event_id == clean_id
        )
        if dialect_name:
            tenant_clause = _build_detection_result_tenant_clause(tenant_scope)
            if tenant_clause is not None:
                stmt = stmt.where(tenant_clause)
        stmt = stmt.order_by(
            DetectionResultRecord.created_at.desc(), DetectionResultRecord.id.desc()
        ).limit(safe_limit)
        rows = list((await session.scalars(stmt)).all())
        if not dialect_name and tenant_scope is not None:
            rows = [r for r in rows if check_record_matches_scope(r, tenant_scope)]
        return rows
    except SQLAlchemyError as exc:
        await _safe_rollback(session)
        _log_results_db_error("list_detection_results_for_event", exc, source_event_id=clean_id)
        raise DetectionResultPersistenceError("Failed to list detection results for event") from exc


_RESULT_SORT_COLUMN_MAP = {
    sort_field: getattr(DetectionResultRecord, col_name)
    for sort_field, col_name in DETECTION_RESULT_SORT_TO_COLUMN_NAME.items()
}


def _resolve_detection_result_sort(
    sort_by: DetectionResultSortField, sort_order: SortOrderEnum
) -> Tuple[Any, ...]:
    sort_field = DetectionResultSortField(sort_by)
    order_dir = SortOrderEnum(sort_order)
    primary_col = _RESULT_SORT_COLUMN_MAP[sort_field]
    if order_dir == SortOrderEnum.ASC:
        return (primary_col.asc().nulls_last(), DetectionResultRecord.id.asc())
    return (primary_col.desc().nulls_last(), DetectionResultRecord.id.desc())


async def query_detection_results(
    session: AsyncSession,
    *,
    source_event_id: Optional[str] = None,
    detector_id: Optional[str] = None,
    detector_type: Optional[str] = None,
    severity: Optional[int] = None,
    min_severity: Optional[int] = None,
    start_time: Optional[str] = None,
    end_time: Optional[str] = None,
    sort_by: DetectionResultSortField = DetectionResultSortField.CREATED_AT,
    sort_order: SortOrderEnum = SortOrderEnum.DESC,
    limit: int = DEFAULT_DETECTION_RESULTS_LIMIT,
    offset: int = 0,
    tenant_scope: Optional[TenantScope] = None,
) -> Tuple[List[DetectionResultRecord], int]:
    """Query persisted detection results with bounded pagination, tenant scope, and deterministic ordering."""
    safe_limit = max(1, min(int(limit), MAX_DETECTION_RESULTS_LIMIT))
    safe_offset = max(0, int(offset))
    order_clauses = _resolve_detection_result_sort(sort_by, sort_order)
    dialect_name = _result_dialect_name(session)

    filters = []
    if dialect_name:
        tenant_clause = _build_detection_result_tenant_clause(tenant_scope)
        if tenant_clause is not None:
            filters.append(tenant_clause)
    if source_event_id is not None:
        clean_id = _normalize_uuid_lookup(source_event_id)
        if clean_id is None:
            return [], 0
        filters.append(DetectionResultRecord.source_event_id == clean_id)
    if isinstance(detector_id, str) and detector_id.strip():
        filters.append(DetectionResultRecord.detector_id == detector_id.strip())
    if isinstance(detector_type, str) and detector_type.strip():
        filters.append(DetectionResultRecord.detector_type == detector_type.strip())
    if severity is not None:
        filters.append(DetectionResultRecord.severity == int(severity))
    if min_severity is not None:
        filters.append(DetectionResultRecord.severity >= int(min_severity))
    if isinstance(start_time, str) and start_time.strip():
        filters.append(DetectionResultRecord.event_timestamp >= start_time.strip())
    if isinstance(end_time, str) and end_time.strip():
        filters.append(DetectionResultRecord.event_timestamp <= end_time.strip())

    try:
        count_stmt = select(func.count(DetectionResultRecord.id))
        if filters:
            count_stmt = count_stmt.where(*filters)
        total_raw = await session.scalar(count_stmt)
        if total_raw is not None:
            total = int(total_raw)
            if total == 0 or safe_offset >= total:
                return [], total
        else:
            total = 0

        rows_stmt = (
            select(DetectionResultRecord)
            .order_by(*order_clauses)
            .offset(safe_offset)
            .limit(safe_limit)
        )
        if filters:
            rows_stmt = rows_stmt.where(*filters)
        rows = list((await session.scalars(rows_stmt)).all())
        return apply_unbacked_tenant_post_filter(
            rows,
            total_raw=total_raw,
            dialect_name=dialect_name,
            tenant_scope=tenant_scope,
        )
    except SQLAlchemyError as exc:
        await _safe_rollback(session)
        _log_results_db_error("query_detection_results", exc)
        raise DetectionResultPersistenceError("Failed to query detection results") from exc
