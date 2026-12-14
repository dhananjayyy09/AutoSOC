"""
AutoSOC - Deterministic Security Event Normalization Service (Day 7)

Coordinates retrieval of an accepted RawEventEnvelope, deterministic parsing
(SourceParserProtocol -> DeterministicSourceParser), deterministic normalization
(EventNormalizerProtocol -> DeterministicEventNormalizer), contract validation
against NormalizedSecurityEvent (plus optional EventValidatorProtocol), and
persistence of the NormalizedEvent record without mutating or deleting the
immutable raw source evidence.
"""

from datetime import datetime
import inspect
import logging
from typing import Any, Callable, Dict, List, Optional, Tuple

from pydantic import ValidationError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.exceptions import format_validation_error_messages
from app.core.tenant import (
    TenantScope,
    apply_unbacked_tenant_post_filter,
    check_record_matches_scope,
    normalize_tenant_id,
    stamp_tenant_metadata,
)

from app.events.models import EventEnrichment, NormalizedEvent, RawEventEnvelope
from app.events.normalizer import (
    DeterministicEventNormalizer,
    NormalizationResult,
    PIPELINE_VERSION,
    _normalize_timestamp,
    redact_command_line,
    redact_sensitive_metadata,
)
from app.events.parser import DeterministicSourceParser
from app.events.protocols import (
    EventNormalizerProtocol,
    EventValidatorProtocol,
    SourceParserProtocol,
)
from app.events.query_contract import NormalizedEventQueryParams
from app.events.repository import (
    get_event_enrichment_by_event_id,
    get_event_enrichments_by_event_ids,
    get_normalized_event_by_event_id,
    get_normalized_event_by_ingestion_id,
    get_raw_envelope_by_ingestion_id,
    persist_normalized_event,
    query_normalized_events,
)
from app.events.schemas import (
    NormalizationStatusEnum,
    NormalizedSecurityEvent,
    SourceTypeEnum,
)
from app.events.validation import (
    MAX_RAW_PAYLOAD_BYTES,
    SemanticEventValidator,
    normalize_lookup_id,
    truncate_utf8_bytes,
)

logger = logging.getLogger("autosoc")

_UNSUPPORTED_SOURCES = {
    SourceTypeEnum.CUSTOM.value,
    SourceTypeEnum.AUDITD.value,
    SourceTypeEnum.OSQUERY.value,
}


def _sanitize_validation_errors(exc: ValidationError) -> List[str]:
    return format_validation_error_messages(exc)


def _envelope_dict_from_raw(raw_envelope: RawEventEnvelope) -> Dict[str, Any]:
    envelope_dict: Dict[str, Any] = {
        "ingestion_id": raw_envelope.ingestion_id,
        "source_type": raw_envelope.source_type,
        "sensor_id": raw_envelope.sensor_id,
        "ingest_time": raw_envelope.ingest_time,
        "raw_hash": raw_envelope.raw_hash,
        "raw_payload": raw_envelope.raw_payload,
    }
    raw_dup = getattr(raw_envelope, "possible_duplicate", None)
    if isinstance(raw_dup, bool) and raw_dup is True:
        envelope_dict["metadata"] = {
            "ingest_time": raw_envelope.ingest_time,
            "pipeline_version": PIPELINE_VERSION,
            "raw_hash": raw_envelope.raw_hash,
            "possible_duplicate": True,
        }
    return envelope_dict


def _build_outcome_record(
    raw_envelope: RawEventEnvelope,
    *,
    normalization_status: str,
    errors: Optional[List[str]] = None,
    warnings: Optional[List[str]] = None,
    partial: Optional[Dict[str, Any]] = None,
    tenant_id: Optional[str] = None,
) -> NormalizedEvent:
    partial_data = partial or {}
    base_metadata: Dict[str, Any] = {
        "ingest_time": raw_envelope.ingest_time,
        "raw_hash": raw_envelope.raw_hash,
    }
    raw_meta = partial_data.get("metadata")
    if isinstance(raw_meta, dict):
        merged_metadata = dict(raw_meta)
        merged_metadata.setdefault("ingest_time", raw_envelope.ingest_time)
        merged_metadata.setdefault("raw_hash", raw_envelope.raw_hash)
    else:
        merged_metadata = base_metadata

    raw_dup = getattr(raw_envelope, "possible_duplicate", None)
    if isinstance(raw_dup, bool) and raw_dup is True:
        merged_metadata["possible_duplicate"] = True
    if (
        isinstance(raw_envelope.raw_payload, str)
        and len(raw_envelope.raw_payload.encode("utf-8")) > MAX_RAW_PAYLOAD_BYTES
    ):
        merged_metadata["raw_truncated"] = True

    # Failed/unsupported records must never expose unvalidated or contradictory
    # normalized classification fields (event_timestamp, event_category, event_type, host).
    resolved_tenant = normalize_tenant_id(
        tenant_id if tenant_id is not None else getattr(raw_envelope, "tenant_id", None),
        allow_none=True,
    )
    return NormalizedEvent(
        event_id=None,
        raw_envelope_id=raw_envelope.id,
        ingestion_id=raw_envelope.ingestion_id,
        source_type=raw_envelope.source_type,
        sensor_id=raw_envelope.sensor_id,
        event_timestamp=None,
        event_category=None,
        event_type=None,
        host=None,
        tenant_id=resolved_tenant,
        event_metadata=stamp_tenant_metadata(merged_metadata, resolved_tenant),
        normalization_status=normalization_status,
        normalization_errors=list(errors or []),
        normalization_warnings=list(warnings or []),
    )


class NormalizationService:
    """
    Application service orchestrating deterministic security-event normalization:
      1. Retrieve accepted raw event (when invoked by ingestion_id)
      2. Parse raw_payload via SourceParserProtocol
      3. Normalize parsed fields via EventNormalizerProtocol
      4. Validate against NormalizedSecurityEvent (+ optional EventValidatorProtocol)
      5. Persist NormalizedEvent outcome (success, warning, failure, or unsupported)
         without altering RawEventEnvelope
    """

    def __init__(
        self,
        parser: Optional[SourceParserProtocol] = None,
        normalizer: Optional[EventNormalizerProtocol] = None,
        validator: Optional[EventValidatorProtocol] = None,
        *,
        check_staleness: Optional[bool] = None,
        max_stale_days: Optional[int] = None,
        max_skew_seconds: Optional[int] = None,
        now_utc: Optional[datetime] = None,
        naive_timestamp_timezone: Optional[str] = None,
    ) -> None:
        self._parser: SourceParserProtocol = parser or DeterministicSourceParser()
        effective_naive_tz = (
            settings.NAIVE_TIMESTAMP_FALLBACK_TIMEZONE
            if naive_timestamp_timezone is None
            else naive_timestamp_timezone
        )
        self._normalizer: EventNormalizerProtocol = normalizer or DeterministicEventNormalizer(
            parser=self._parser
            if isinstance(self._parser, DeterministicSourceParser)
            else None,
            naive_timestamp_timezone=effective_naive_tz,
        )
        effective_check_staleness = (
            bool(settings.EVENT_CHECK_STALENESS)
            if check_staleness is None
            else bool(check_staleness)
        )
        effective_stale_days = (
            settings.EVENT_STALE_DAYS if max_stale_days is None else max_stale_days
        )
        effective_skew_seconds = (
            settings.EVENT_FUTURE_SKEW_SECONDS
            if max_skew_seconds is None
            else max_skew_seconds
        )
        if validator is not None:
            self._validator: Optional[EventValidatorProtocol] = validator
        else:
            self._validator = SemanticEventValidator(
                max_skew_seconds=effective_skew_seconds,
                max_stale_days=effective_stale_days,
                check_staleness=effective_check_staleness,
                now_utc=now_utc,
            )

    async def normalize_by_ingestion_id(
        self,
        session: AsyncSession,
        ingestion_id: str,
        *,
        tenant_id: Optional[str] = None,
    ) -> Optional[NormalizedEvent]:
        """Retrieve an accepted raw envelope by ingestion_id and normalize it."""
        raw_envelope = await get_raw_envelope_by_ingestion_id(session, ingestion_id)
        if raw_envelope is None:
            return None
        return await self.normalize_and_persist(
            session, raw_envelope, tenant_id=tenant_id
        )

    async def normalize_and_persist(
        self,
        session: AsyncSession,
        raw_envelope: RawEventEnvelope,
        *,
        tenant_id: Optional[str] = None,
    ) -> NormalizedEvent:
        """
        Deterministically normalize a persisted RawEventEnvelope and store the
        resulting NormalizedEvent record (or failure/unsupported outcome).
        Idempotent on `ingestion_id`: returns existing record if already normalized.
        """
        clean_tenant = normalize_tenant_id(tenant_id, allow_none=True)
        existing = await get_normalized_event_by_ingestion_id(
            session, raw_envelope.ingestion_id
        )
        if existing is not None:
            return existing

        envelope_dict = _envelope_dict_from_raw(raw_envelope)

        if isinstance(self._parser, DeterministicSourceParser) and isinstance(
            self._normalizer, DeterministicEventNormalizer
        ):
            return await self._normalize_with_deterministic_pipeline(
                session, raw_envelope, envelope_dict, tenant_id=clean_tenant
            )

        return await self._normalize_with_custom_protocols(
            session, raw_envelope, envelope_dict, tenant_id=clean_tenant
        )

    async def _normalize_with_deterministic_pipeline(
        self,
        session: AsyncSession,
        raw_envelope: RawEventEnvelope,
        envelope_dict: Dict[str, Any],
        *,
        tenant_id: Optional[str] = None,
    ) -> NormalizedEvent:
        assert isinstance(self._normalizer, DeterministicEventNormalizer)
        try:
            result: NormalizationResult = self._normalizer.normalize_envelope(
                envelope_dict,
                verify_raw_hash=False,
            )
        except Exception as exc:
            logger.warning(
                "Deterministic normalizer raised %s for ingestion_id=%s",
                type(exc).__name__,
                raw_envelope.ingestion_id,
            )
            failed_record = _build_outcome_record(
                raw_envelope,
                normalization_status=NormalizationStatusEnum.FAILED.value,
                errors=[f"Normalization error: {type(exc).__name__}"],
            )
            failed_record.event_metadata = stamp_tenant_metadata(
                failed_record.event_metadata, tenant_id
            )
            return await persist_normalized_event(session, failed_record)

        warnings = [issue.message for issue in result.warnings]
        if result.event is None:
            errors = [issue.message for issue in result.errors]
            if not errors:
                errors = ["Normalization failed"]
            failed_record = _build_outcome_record(
                raw_envelope,
                normalization_status=result.normalization_status.value,
                errors=errors,
                warnings=warnings,
            )
            failed_record.event_metadata = stamp_tenant_metadata(
                failed_record.event_metadata, tenant_id
            )
            return await persist_normalized_event(session, failed_record)

        return await self._validate_and_persist_normalized(
            session,
            raw_envelope,
            result.event.model_dump(),
            warnings=warnings,
            tenant_id=tenant_id,
        )

    async def _normalize_with_custom_protocols(
        self,
        session: AsyncSession,
        raw_envelope: RawEventEnvelope,
        envelope_dict: Dict[str, Any],
        *,
        tenant_id: Optional[str] = None,
    ) -> NormalizedEvent:
        parse_ok, parsed_fields, parse_error = self._parser.parse(
            raw_envelope.raw_payload, raw_envelope.source_type
        )
        if not parse_ok or parsed_fields is None:
            is_unsupported = (
                raw_envelope.source_type in _UNSUPPORTED_SOURCES
                or (parse_error is not None and "unsupported" in parse_error.lower())
            )
            status_val = (
                NormalizationStatusEnum.UNSUPPORTED.value
                if is_unsupported
                else NormalizationStatusEnum.FAILED.value
            )
            failed_record = _build_outcome_record(
                raw_envelope,
                normalization_status=status_val,
                errors=[parse_error or "Source parsing failed"],
            )
            failed_record.event_metadata = stamp_tenant_metadata(
                failed_record.event_metadata, tenant_id
            )
            return await persist_normalized_event(session, failed_record)

        try:
            normalized_dict = self._normalizer.normalize(parsed_fields, envelope_dict)
        except Exception as exc:
            logger.warning(
                "Normalizer raised %s for ingestion_id=%s",
                type(exc).__name__,
                raw_envelope.ingestion_id,
            )
            failed_record = _build_outcome_record(
                raw_envelope,
                normalization_status=NormalizationStatusEnum.FAILED.value,
                errors=[f"Normalization error: {type(exc).__name__}"],
            )
            failed_record.event_metadata = stamp_tenant_metadata(
                failed_record.event_metadata, tenant_id
            )
            return await persist_normalized_event(session, failed_record)

        return await self._validate_and_persist_normalized(
            session, raw_envelope, normalized_dict, warnings=[], tenant_id=tenant_id
        )

    async def _validate_and_persist_normalized(
        self,
        session: AsyncSession,
        raw_envelope: RawEventEnvelope,
        normalized_dict: Dict[str, Any],
        *,
        warnings: List[str],
        tenant_id: Optional[str] = None,
    ) -> NormalizedEvent:
        combined_warnings = list(warnings)
        candidate: Dict[str, Any] = dict(normalized_dict)
        if isinstance(candidate.get("metadata"), dict):
            candidate["metadata"] = dict(candidate["metadata"])

        raw_dup = getattr(raw_envelope, "possible_duplicate", None)
        if (
            isinstance(raw_dup, bool)
            and raw_dup is True
            and isinstance(candidate.get("metadata"), dict)
        ):
            candidate["metadata"]["possible_duplicate"] = True

        if isinstance(candidate.get("command_line"), str):
            candidate["command_line"] = redact_command_line(candidate["command_line"])
        if isinstance(candidate.get("metadata"), dict):
            candidate["metadata"] = redact_sensitive_metadata(candidate["metadata"])

        raw_event_val = candidate.get("raw_event")
        if isinstance(raw_event_val, str):
            truncated_raw, was_raw_truncated = truncate_utf8_bytes(
                raw_event_val, MAX_RAW_PAYLOAD_BYTES
            )
            if was_raw_truncated:
                candidate["raw_event"] = truncated_raw
                if isinstance(candidate.get("metadata"), dict):
                    candidate["metadata"]["raw_truncated"] = True
                if not any(
                    "raw_truncated" in w or "exceeds 65536 bytes" in w
                    for w in combined_warnings
                ):
                    combined_warnings.append(
                        f"raw_truncated: raw_event exceeded {MAX_RAW_PAYLOAD_BYTES} UTF-8 bytes and was truncated"
                    )

        if isinstance(self._validator, SemanticEventValidator):
            disposition, val_messages = await self._validator.validate(candidate)
            if disposition in ("rejected", "unsupported"):
                failed_record = _build_outcome_record(
                    raw_envelope,
                    normalization_status=(
                        NormalizationStatusEnum.UNSUPPORTED.value
                        if disposition == "unsupported"
                        else NormalizationStatusEnum.FAILED.value
                    ),
                    errors=list(val_messages),
                    warnings=combined_warnings,
                    partial=candidate,
                )
                failed_record.event_metadata = stamp_tenant_metadata(
                    failed_record.event_metadata, tenant_id
                )
                return await persist_normalized_event(session, failed_record)
            if disposition == "accepted_with_warnings":
                combined_warnings.extend(val_messages)

        try:
            validated_model = NormalizedSecurityEvent(**candidate)
        except ValidationError as exc:
            failed_record = _build_outcome_record(
                raw_envelope,
                normalization_status=NormalizationStatusEnum.FAILED.value,
                errors=_sanitize_validation_errors(exc),
                warnings=combined_warnings,
                partial=candidate,
            )
            failed_record.event_metadata = stamp_tenant_metadata(
                failed_record.event_metadata, tenant_id
            )
            return await persist_normalized_event(session, failed_record)

        dumped = validated_model.model_dump()

        if self._validator is not None and not isinstance(
            self._validator, SemanticEventValidator
        ):
            disposition, val_messages = await self._validator.validate(dumped)
            if disposition in ("rejected", "unsupported"):
                failed_record = _build_outcome_record(
                    raw_envelope,
                    normalization_status=(
                        NormalizationStatusEnum.UNSUPPORTED.value
                        if disposition == "unsupported"
                        else NormalizationStatusEnum.FAILED.value
                    ),
                    errors=list(val_messages),
                    warnings=combined_warnings,
                    partial=dumped,
                )
                failed_record.event_metadata = stamp_tenant_metadata(
                    failed_record.event_metadata, tenant_id
                )
                return await persist_normalized_event(session, failed_record)
            if disposition == "accepted_with_warnings":
                combined_warnings.extend(val_messages)

        norm_status = (
            NormalizationStatusEnum.NORMALIZED_WITH_WARNINGS.value
            if combined_warnings
            else NormalizationStatusEnum.NORMALIZED.value
        )
        canonical_timestamp = (
            _normalize_timestamp(dumped["timestamp"]) or dumped["timestamp"].strip()
        )
        canonical_event_type = dumped["event_type"].strip().lower()
        effective_tenant = normalize_tenant_id(
            tenant_id if tenant_id is not None else getattr(raw_envelope, "tenant_id", None),
            allow_none=True,
        )
        persisted_metadata = stamp_tenant_metadata(dumped["metadata"], effective_tenant)
        if isinstance(raw_dup, bool) and raw_dup is True:
            persisted_metadata["possible_duplicate"] = True

        record = NormalizedEvent(
            event_id=dumped["event_id"],
            raw_envelope_id=raw_envelope.id,
            ingestion_id=raw_envelope.ingestion_id,
            event_timestamp=canonical_timestamp,
            source_type=dumped["source"],
            sensor_id=raw_envelope.sensor_id,
            event_category=dumped["event_category"],
            event_type=canonical_event_type,
            host=dumped["host"].strip(),
            user_name=dumped.get("user"),
            source_ip=dumped.get("source_ip"),
            destination_ip=dumped.get("destination_ip"),
            source_port=dumped.get("source_port"),
            destination_port=dumped.get("destination_port"),
            protocol=dumped.get("protocol"),
            process=dumped.get("process"),
            file_hash=dumped.get("file_hash"),
            domain=dumped.get("domain"),
            command_line=dumped.get("command_line"),
            severity=dumped["severity"],
            tenant_id=effective_tenant,
            event_metadata=persisted_metadata,
            normalization_status=norm_status,
            normalization_errors=[],
            normalization_warnings=combined_warnings,
        )
        return await persist_normalized_event(session, record)

    async def query_normalized_events_with_enrichments(
        self,
        session: AsyncSession,
        params: NormalizedEventQueryParams,
        *,
        tenant_scope: Optional[TenantScope] = None,
        query_fn: Optional[Callable[..., Any]] = None,
        enrichments_fn: Optional[Callable[..., Any]] = None,
    ) -> Tuple[List[NormalizedEvent], Dict[str, EventEnrichment], int]:
        """
        Orchestrate bounded retrieval of normalized events and their matching
        enrichment records without loading raw payloads.
        """
        repo_query = query_fn or query_normalized_events
        repo_enrichments = enrichments_fn or get_event_enrichments_by_event_ids
        if "tenant_scope" in inspect.signature(repo_query).parameters:
            records, total = await repo_query(session, params, tenant_scope=tenant_scope)
        else:
            records, total = await repo_query(session, params)
            records, total = apply_unbacked_tenant_post_filter(
                records,
                total_raw=total,
                dialect_name="",
                tenant_scope=tenant_scope,
            )
        event_ids = [rec.event_id for rec in records if rec.event_id]
        if event_ids:
            if "tenant_scope" in inspect.signature(repo_enrichments).parameters:
                enrichment_map = await repo_enrichments(
                    session, event_ids, tenant_scope=tenant_scope
                )
            else:
                enrichment_map = await repo_enrichments(session, event_ids)
        else:
            enrichment_map = {}
        return records, enrichment_map, total

    async def get_normalized_event_with_enrichment(
        self,
        session: AsyncSession,
        event_id: str,
        *,
        tenant_scope: Optional[TenantScope] = None,
        event_fn: Optional[Callable[..., Any]] = None,
        enrichment_fn: Optional[Callable[..., Any]] = None,
    ) -> Optional[Tuple[NormalizedEvent, Optional[EventEnrichment]]]:
        """
        Retrieve a single normalized event and its optional enrichment context,
        safely rejecting malformed or oversized lookup identifiers as missing.
        """
        clean_event_id = normalize_lookup_id(event_id)
        if clean_event_id is None:
            return None

        repo_get_event = event_fn or get_normalized_event_by_event_id
        repo_get_enrichment = enrichment_fn or get_event_enrichment_by_event_id
        if "tenant_scope" in inspect.signature(repo_get_event).parameters:
            record = await repo_get_event(
                session, clean_event_id, tenant_scope=tenant_scope
            )
        else:
            record = await repo_get_event(session, clean_event_id)
        if record is None:
            return None
        if tenant_scope is not None and not check_record_matches_scope(record, tenant_scope):
            return None
        if "tenant_scope" in inspect.signature(repo_get_enrichment).parameters:
            enrichment_rec = await repo_get_enrichment(
                session, record.event_id or clean_event_id, tenant_scope=tenant_scope
            )
        else:
            enrichment_rec = await repo_get_enrichment(
                session, record.event_id or clean_event_id
            )
        return record, enrichment_rec
