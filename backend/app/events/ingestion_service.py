"""
AutoSOC - Security Event Ingestion Service (Day 22 — Phase 2 Foundation)

Establishes a clean application-service boundary between FastAPI HTTP controllers
(`app.api.v1.endpoints.events`) and PostgreSQL repository persistence
(`app.events.repository`):
  1. Validates raw IngestionEnvelope payloads against contract boundaries without
     echoing raw_payload content in errors.
  2. Persists immutable RawEventEnvelope records independently with SHA-256
     provenance and duplicate raw_hash flagging.
  3. Dispatches optional post-persist deterministic normalization and enrichment in
     fault-isolated stages so downstream processing errors never discard or roll
     back received raw evidence.
"""

from datetime import datetime, timezone
import inspect
import logging
from typing import Any, Dict, List, Optional

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.tenant import TenantScope, normalize_tenant_id
from app.events.api_schemas import (
    EventIngestionResponse,
    IngestedEventListResponse,
    IngestedEventSummary,
    build_payload_preview,
)
from app.events.enrichment_contract import EnrichmentStatusEnum
from app.events.enrichment_service import EnrichmentService
from app.events.models import NormalizedEvent, RawEventEnvelope
from app.events.normalization_service import NormalizationService
from app.events.protocols import NormalizedEventDetectionHookProtocol
from app.events.repository import list_recent_envelopes, persist_raw_envelope
from app.events.schemas import NormalizationStatusEnum, SourceTypeEnum
from app.events.validation import (
    MAX_RAW_PAYLOAD_BYTES,
    IngestionValidationResult,
    ValidationErrorCategory,
    validate_ingestion_envelope,
)
from app.services.redis_client import RedisDedupOutcome, RedisService, redis_service

logger = logging.getLogger("autosoc")


def format_utc_iso(dt: datetime) -> str:
    """Serialize a datetime to canonical ISO 8601 UTC string ending in 'Z'."""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


class IngestionValidationFailedError(Exception):
    """Raised when an incoming ingestion payload violates contract boundaries."""

    def __init__(self, errors: List[Dict[str, str]]) -> None:
        self.errors = errors
        super().__init__("Validation error")


class IngestionService:
    """
    Application service coordinating raw security-event receipt, validation,
    Level-1 Redis deduplication (failing open gracefully), immutable raw-envelope
    persistence in PostgreSQL, and isolated post-persist processing.
    """

    def __init__(self, *, dedup_cache: Optional[RedisService] = None) -> None:
        self._dedup_cache = dedup_cache if dedup_cache is not None else redis_service

    async def check_level1_duplicate(
        self,
        validation_result: IngestionValidationResult,
        *,
        source_event_id: Optional[str] = None,
        tenant_id: Optional[str] = None,
    ) -> Optional[RedisDedupOutcome]:
        """Run optional fail-open Redis Level-1 dedup without dropping events on failure."""
        if validation_result.envelope is None or self._dedup_cache is None:
            return None
        try:
            source_val = (
                validation_result.envelope.source_type.value
                if hasattr(validation_result.envelope.source_type, "value")
                else str(validation_result.envelope.source_type)
            )
            dedup_fn = self._dedup_cache.check_and_record_dedup
            if "tenant_id" in inspect.signature(dedup_fn).parameters:
                return await dedup_fn(
                    raw_hash=validation_result.envelope.raw_hash,
                    source_type=source_val,
                    source_event_id=source_event_id,
                    tenant_id=normalize_tenant_id(tenant_id, allow_none=True),
                )
            return await dedup_fn(
                raw_hash=validation_result.envelope.raw_hash,
                source_type=source_val,
                source_event_id=source_event_id,
            )
        except Exception as exc:
            logger.warning(
                "Redis Level-1 dedup check failed (%s); falling back to PostgreSQL.",
                type(exc).__name__,
            )
            return None

    def validate_envelope_payload(self, payload: Any) -> IngestionValidationResult:
        """Validate envelope structure, timestamps, SHA-256 integrity, and size limits."""
        result = validate_ingestion_envelope(payload)
        if not result.valid or result.envelope is None:
            errors = [
                {
                    "field": (
                        issue.field
                        if issue.field.startswith("body")
                        else f"body -> {issue.field}"
                    ),
                    "message": issue.message,
                    "type": issue.category.value,
                }
                for issue in result.errors
            ]
            raise IngestionValidationFailedError(errors)

        if result.raw_truncated:
            raise IngestionValidationFailedError(
                [
                    {
                        "field": "body -> raw_payload",
                        "message": f"raw_payload exceeds maximum size of {MAX_RAW_PAYLOAD_BYTES} bytes",
                        "type": ValidationErrorCategory.PAYLOAD_TRUNCATED.value,
                    }
                ]
            )

        return result

    async def persist_raw_receipt(
        self,
        session: AsyncSession,
        validation_result: IngestionValidationResult,
        *,
        source_event_id: Optional[str] = None,
        tenant_id: Optional[str] = None,
    ) -> RawEventEnvelope:
        """Persist a validated RawEventEnvelope verbatim before normalization."""
        if validation_result.envelope is None:
            raise IngestionValidationFailedError(
                [
                    {
                        "field": "body",
                        "message": "Validated envelope is missing",
                        "type": ValidationErrorCategory.INVALID_SCHEMA_TYPE.value,
                    }
                ]
            )
        clean_tenant = normalize_tenant_id(tenant_id, allow_none=True)
        if "tenant_id" in inspect.signature(persist_raw_envelope).parameters:
            return await persist_raw_envelope(
                session,
                validation_result.envelope,
                processing_status=validation_result.disposition.value,
                dedup_cache=self._dedup_cache,
                source_event_id=source_event_id,
                tenant_id=clean_tenant,
            )
        return await persist_raw_envelope(
            session,
            validation_result.envelope,
            processing_status=validation_result.disposition.value,
            dedup_cache=self._dedup_cache,
            source_event_id=source_event_id,
        )

    async def ingest_envelope(
        self,
        session: AsyncSession,
        payload: Any,
        *,
        normalization_service: Optional[NormalizationService] = None,
        enrichment_service: Optional[EnrichmentService] = None,
        detection_hook: Optional[NormalizedEventDetectionHookProtocol] = None,
        tenant_id: Optional[str] = None,
    ) -> EventIngestionResponse:
        """
        Execute Stage 1 raw receipt & persistence, then run fault-isolated
        post-persist normalization and optional enrichment within `tenant_id`.
        """
        clean_tenant = normalize_tenant_id(tenant_id, allow_none=True)
        validation_result = self.validate_envelope_payload(payload)
        record = await self.persist_raw_receipt(
            session, validation_result, tenant_id=clean_tenant
        )
        # Snapshot raw and normalized attributes before downstream post-persist hooks
        # so an internal DB rollback inside an isolated stage never expires response fields.
        raw_ingestion_id = record.ingestion_id
        raw_source_type = record.source_type
        raw_processing_status = record.processing_status
        raw_possible_duplicate = record.possible_duplicate
        raw_received_at = record.received_at

        event_id: Optional[str] = None
        norm_status: Optional[str] = None
        enrichment_status: Optional[str] = None
        norm_record: Optional[NormalizedEvent] = None
        norm_raw_truncated = False

        if normalization_service is not None:
            norm_status = "failed"
            try:
                norm_fn = normalization_service.normalize_and_persist
                if "tenant_id" in inspect.signature(norm_fn).parameters:
                    norm_record = await norm_fn(session, record, tenant_id=clean_tenant)
                else:
                    norm_record = await norm_fn(session, record)
                event_id = norm_record.event_id
                norm_status = norm_record.normalization_status
                norm_raw_truncated = (
                    isinstance(norm_record.event_metadata, dict)
                    and norm_record.event_metadata.get("raw_truncated") is True
                )
            except Exception as exc:
                logger.error(
                    "Post-ingest normalization failed for ingestion_id=%s: %s",
                    raw_ingestion_id,
                    type(exc).__name__,
                )

        if (
            enrichment_service is not None
            and event_id is not None
            and norm_record is not None
        ):
            try:
                enr_fn = enrichment_service.enrich_normalized_event
                if "tenant_id" in inspect.signature(enr_fn).parameters:
                    enrich_record = await enr_fn(
                        session, norm_record, tenant_id=clean_tenant
                    )
                else:
                    enrich_record = await enr_fn(session, norm_record)
                if enrich_record is not None:
                    enrichment_status = enrich_record.enrichment_status
            except Exception as exc:
                enrichment_status = EnrichmentStatusEnum.FAILED.value
                logger.error(
                    "Post-ingest enrichment failed for ingestion_id=%s: %s",
                    raw_ingestion_id,
                    type(exc).__name__,
                )

        if (
            detection_hook is not None
            and event_id is not None
            and norm_record is not None
            and norm_status
            in (
                NormalizationStatusEnum.NORMALIZED.value,
                NormalizationStatusEnum.NORMALIZED_WITH_WARNINGS.value,
            )
        ):
            try:
                refresh_fn = getattr(session, "refresh", None)
                if callable(refresh_fn):
                    res = refresh_fn(norm_record)
                    if inspect.isawaitable(res):
                        await res
                await detection_hook.process_normalized_event(session, norm_record)
            except Exception as exc:
                rollback_fn = getattr(session, "rollback", None)
                if callable(rollback_fn):
                    try:
                        rb_res = rollback_fn()
                        if inspect.isawaitable(rb_res):
                            await rb_res
                    except Exception:
                        pass
                logger.error(
                    "Post-ingest detection hook failed for ingestion_id=%s event_id=%s: %s",
                    raw_ingestion_id,
                    event_id,
                    type(exc).__name__,
                )

        is_raw_truncated = bool(
            validation_result.raw_truncated or norm_raw_truncated
        )

        return EventIngestionResponse(
            ingestion_id=raw_ingestion_id,
            event_id=event_id,
            source_type=SourceTypeEnum(raw_source_type),
            status=raw_processing_status,
            normalization_status=norm_status,
            enrichment_status=enrichment_status,
            possible_duplicate=raw_possible_duplicate,
            raw_truncated=is_raw_truncated,
            received_at=format_utc_iso(raw_received_at),
            warnings=[w.message for w in validation_result.warnings],
        )

    async def list_recent_ingested(
        self,
        session: AsyncSession,
        *,
        limit: int = 20,
        tenant_scope: Optional[TenantScope] = None,
    ) -> IngestedEventListResponse:
        """Retrieve bounded recent raw event receipts with safe payload previews."""
        if "tenant_scope" in inspect.signature(list_recent_envelopes).parameters:
            records = await list_recent_envelopes(
                session, limit=limit, tenant_scope=tenant_scope
            )
        else:
            records = await list_recent_envelopes(session, limit=limit)
        items = [
            IngestedEventSummary(
                ingestion_id=rec.ingestion_id,
                source_type=SourceTypeEnum(rec.source_type),
                sensor_id=rec.sensor_id,
                ingest_time=rec.ingest_time,
                raw_hash=rec.raw_hash,
                payload_size_bytes=rec.payload_size_bytes,
                raw_payload_preview=build_payload_preview(rec.raw_payload),
                possible_duplicate=rec.possible_duplicate,
                status=rec.processing_status,
                received_at=format_utc_iso(rec.received_at),
            )
            for rec in records
        ]
        return IngestedEventListResponse(items=items, count=len(items), limit=limit)
