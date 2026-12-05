"""
AutoSOC - Alert Application Service (Week 7 Days 44-45)

Orchestrates transforming persisted `DetectionResultRecord` + `NormalizedEvent`
inputs into validated, secret-redacted `AlertUpsertCandidate` payloads using
Day 43 canonical normalization/dedup contracts, delegates ACID dedup & replay
protection to `app.alerts.repository`, manages Alert lifecycle transitions, and
serializes canonical `AlertResponse` / `AlertDetailResponse` wire DTOs.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import logging
import math
from typing import Any, Dict, List, Optional

from sqlalchemy.ext.asyncio import AsyncSession

from app.alerts.dedup_contract import (
    DEFAULT_ALERT_DEDUP_WINDOW_SECONDS,
    AlertContractValidationError,
    compute_alert_dedup_bucket,
    compute_alert_dedup_hash,
    derive_rule_family,
    format_canonical_utc_iso,
    normalize_alert_host,
    normalize_canonical_detector_id,
    resolve_alert_timestamp,
)
from app.alerts.models import (
    AlertLifecycleHistoryRecord,
    AlertRecord,
)
from app.alerts.repository import (
    AlertUpsertCandidate,
    get_alert_by_id,
    get_alert_related_records,
    query_alerts,
    update_alert_status,
    upsert_alert_with_replay_protection,
)
from app.alerts.schemas import (
    AlertDetailResponse,
    AlertLifecycleHistoryEntry,
    AlertLinkedEventSummary,
    AlertListResponse,
    AlertQueryParams,
    AlertResponse,
    AlertStatusEnum,
    AlertStatusUpdateRequest,
    AlertStatusUpdateResponse,
)
from app.audit.logger import emit_audit_event
from app.core.config import settings
from app.core.logging import sanitize_log_text
from app.detection.models import DetectionResultRecord
from app.detection.result_service import (
    collect_internal_paths,
    sanitize_detection_api_text,
)
from app.detection.schemas import DetectorTypeEnum, EvidenceItem
from app.events.models import NormalizedEvent
from app.events.normalizer import redact_sensitive_text
from app.events.schemas import SourceTypeEnum

logger = logging.getLogger("autosoc")


@dataclass(frozen=True)
class AlertGenerationOutcome:
    """Structured result emitted by `AlertService.process_detection_result`."""

    disposition: str  # "created" | "deduplicated" | "replayed" | "skipped_below_severity" | "skipped_invalid_input"
    alert: Optional[AlertResponse] = None
    record: Optional[AlertRecord] = None
    reason: Optional[str] = None


def _sanitize_evidence_list(
    raw_evidence: Any, *, internal_paths: tuple[str, ...]
) -> List[Dict[str, Any]]:
    sanitized: List[Dict[str, Any]] = []
    if not isinstance(raw_evidence, list):
        return sanitized
    for entry in raw_evidence[:256]:
        if not isinstance(entry, dict):
            continue
        raw_field = entry.get("field")
        if not isinstance(raw_field, str) or not raw_field.strip():
            continue
        clean_field = sanitize_detection_api_text(
            raw_field.strip(), max_length=128, scrub_paths=internal_paths
        )
        raw_val = entry.get("value")
        if isinstance(raw_val, str):
            clean_val: Any = redact_sensitive_text(
                sanitize_detection_api_text(
                    raw_val, max_length=1024, scrub_paths=internal_paths
                )
            )
        else:
            clean_val = raw_val
        raw_ind = entry.get("indicator")
        item: Dict[str, Any] = {"field": clean_field, "value": clean_val}
        if isinstance(raw_ind, str) and raw_ind.strip():
            item["indicator"] = redact_sensitive_text(
                sanitize_detection_api_text(
                    raw_ind.strip(), max_length=256, scrub_paths=internal_paths
                )
            )
        sanitized.append(item)
    return sanitized


def to_alert_response(rec: AlertRecord) -> AlertResponse:
    """Serialize a persisted `AlertRecord` into canonical `AlertResponse`."""
    evidence_items: List[EvidenceItem] = []
    for entry in (rec.evidence or [])[:256]:
        if isinstance(entry, dict) and entry.get("field"):
            evidence_items.append(EvidenceItem(**entry))

    source_type_val: Optional[SourceTypeEnum] = None
    if rec.source_type:
        try:
            source_type_val = SourceTypeEnum(rec.source_type)
        except ValueError:
            source_type_val = None

    return AlertResponse(
        alert_id=rec.alert_id,
        detector_id=rec.detector_id,
        detector_type=DetectorTypeEnum(rec.detector_type),
        detector_version=rec.detector_version,
        rule_name=rec.rule_name,
        title=rec.title,
        description=rec.description,
        rule_family=rec.rule_family,
        rule_id=rec.rule_id,
        model_id=rec.model_id,
        severity=int(rec.severity),
        confidence=float(rec.confidence),
        status=AlertStatusEnum(rec.status),
        host=rec.host,
        user=rec.user_name,
        source_ip=rec.source_ip,
        destination_ip=rec.destination_ip,
        destination_port=rec.destination_port,
        source_type=source_type_val,
        dedup_hash=rec.dedup_hash,
        dedup_bucket=int(rec.dedup_bucket),
        dedup_window_seconds=int(rec.dedup_window_seconds),
        detection_count=int(rec.detection_count),
        first_seen=format_canonical_utc_iso(rec.first_seen),
        last_seen=format_canonical_utc_iso(rec.last_seen),
        incident_id=rec.incident_id,
        assigned_to=rec.assigned_to,
        notes=rec.notes,
        latest_detection_result_id=rec.latest_detection_result_id,
        event_ids=list(rec.event_ids or []),
        detection_result_ids=list(rec.detection_result_ids or []),
        evidence=evidence_items,
        matched_indicators=list(rec.matched_indicators or []),
        mitre_tactics=list(rec.mitre_tactics or []),
        mitre_techniques=list(rec.mitre_techniques or []),
        explanation=rec.explanation,
        metadata=dict(rec.alert_metadata or {}),
        status_updated_at=(
            format_canonical_utc_iso(rec.status_updated_at)
            if rec.status_updated_at is not None
            else None
        ),
        status_updated_by=rec.status_updated_by,
        created_at=format_canonical_utc_iso(rec.created_at),
        updated_at=format_canonical_utc_iso(rec.updated_at),
    )


def to_alert_lifecycle_history_entry(
    entry: AlertLifecycleHistoryRecord,
) -> AlertLifecycleHistoryEntry:
    return AlertLifecycleHistoryEntry(
        history_id=entry.history_id,
        alert_id=entry.alert_id,
        previous_status=AlertStatusEnum(entry.previous_status),
        new_status=AlertStatusEnum(entry.new_status),
        changed_at=format_canonical_utc_iso(entry.changed_at),
        actor=entry.actor,
        reason=entry.reason,
    )


def _to_linked_event_summary(ev: NormalizedEvent) -> AlertLinkedEventSummary:
    return AlertLinkedEventSummary(
        event_id=str(ev.event_id),
        timestamp=ev.event_timestamp,
        source_type=SourceTypeEnum(ev.source_type),
        event_type=ev.event_type,
        host=ev.host,
        user=ev.user_name,
        source_ip=ev.source_ip,
        destination_ip=ev.destination_ip,
        destination_port=ev.destination_port,
    )


class AlertService:
    """Application service managing Alert deduplication, retrieval, and lifecycle transitions."""

    def __init__(
        self,
        *,
        dedup_window_seconds: Optional[int] = None,
        min_severity_to_alert: Optional[int] = None,
        allow_unknown_sentinel: Optional[bool] = None,
    ) -> None:
        self._dedup_window_seconds = (
            int(dedup_window_seconds)
            if dedup_window_seconds is not None
            else settings.ALERT_DEDUP_WINDOW_SECONDS
        )
        self._min_severity_to_alert = (
            int(min_severity_to_alert)
            if min_severity_to_alert is not None
            else settings.ALERT_MIN_SEVERITY
        )
        self._allow_unknown_sentinel = (
            bool(allow_unknown_sentinel)
            if allow_unknown_sentinel is not None
            else settings.ALERT_ALLOW_UNKNOWN_HOST_SENTINEL
        )

    def build_candidate(
        self,
        detection_result: DetectionResultRecord,
        normalized_event: Optional[NormalizedEvent] = None,
    ) -> AlertUpsertCandidate:
        """Validate, normalize, redact, and compute dedup key/bucket from a DetectionResult."""
        if (
            isinstance(detection_result.severity, bool)
            or not isinstance(detection_result.severity, int)
            or detection_result.severity < 1
            or detection_result.severity > 5
        ):
            raise AlertContractValidationError("detection severity must be integer 1..5")
        if (
            isinstance(detection_result.confidence, bool)
            or not isinstance(detection_result.confidence, (int, float))
            or not math.isfinite(float(detection_result.confidence))
            or detection_result.confidence < 0.0
            or detection_result.confidence > 1.0
        ):
            raise AlertContractValidationError("detection confidence must be finite 0.0..1.0")

        canonical_detector_id = normalize_canonical_detector_id(
            detection_result.detector_id
        )
        source_ref = (
            detection_result.source_event_ref
            if isinstance(detection_result.source_event_ref, dict)
            else {}
        )
        canonical_host = normalize_alert_host(
            normalized_event.host if normalized_event is not None else None,
            fallback_ref_host=source_ref.get("host"),
            allow_unknown_sentinel=self._allow_unknown_sentinel,
        )
        effective_dt, effective_iso, effective_epoch = resolve_alert_timestamp(
            event_timestamp=detection_result.event_timestamp,
            source_event_ref_timestamp=source_ref.get("timestamp"),
            created_at=detection_result.created_at,
        )
        rule_meta = (
            detection_result.rule_metadata
            if isinstance(detection_result.rule_metadata, dict)
            else {}
        )
        rule_family = derive_rule_family(
            detector_type=detection_result.detector_type,
            detector_id=canonical_detector_id,
            rule_metadata=rule_meta,
        )
        dedup_bucket = compute_alert_dedup_bucket(
            effective_epoch, dedup_window_seconds=self._dedup_window_seconds
        )
        dedup_hash = compute_alert_dedup_hash(
            detector_id=canonical_detector_id,
            host=canonical_host,
            timestamp=effective_iso,
            dedup_window_seconds=self._dedup_window_seconds,
            allow_unknown_sentinel=self._allow_unknown_sentinel,
        )

        internal_paths = collect_internal_paths()
        raw_title = str(
            rule_meta.get("title") or detection_result.detector_id or "Security Detection"
        )
        clean_title = sanitize_detection_api_text(
            redact_sensitive_text(raw_title),
            max_length=255,
            scrub_paths=internal_paths,
        )
        clean_explanation: Optional[str] = None
        if isinstance(detection_result.explanation, str) and detection_result.explanation.strip():
            clean_explanation = sanitize_detection_api_text(
                redact_sensitive_text(detection_result.explanation.strip()),
                max_length=2048,
                scrub_paths=internal_paths,
            )

        clean_evidence = _sanitize_evidence_list(
            detection_result.evidence, internal_paths=internal_paths
        )
        clean_indicators = [
            redact_sensitive_text(
                sanitize_detection_api_text(str(item), max_length=256, scrub_paths=internal_paths)
            )
            for item in (detection_result.matched_indicators or [])
            if isinstance(item, str) and item.strip()
        ]

        rule_id_val: Optional[str] = None
        raw_rule_id = rule_meta.get("rule_id")
        if isinstance(raw_rule_id, str) and raw_rule_id.strip():
            rule_id_val = raw_rule_id.strip()[:64]
        elif len(canonical_detector_id) <= 64:
            rule_id_val = canonical_detector_id

        safe_meta: Dict[str, Any] = {}
        if rule_meta.get("logsource") and isinstance(rule_meta["logsource"], dict):
            safe_meta["logsource"] = dict(rule_meta["logsource"])
        if rule_meta.get("level"):
            safe_meta["level"] = str(rule_meta["level"])[:32]

        return AlertUpsertCandidate(
            detection_result_id=str(detection_result.detection_id),
            source_event_id=str(detection_result.source_event_id),
            detector_type=str(detection_result.detector_type),
            detector_id=canonical_detector_id,
            detector_version=str(detection_result.detector_version or "1.0.0")[:64],
            rule_family=rule_family,
            rule_id=rule_id_val,
            model_id=None,
            rule_name=clean_title or canonical_detector_id,
            title=clean_title or canonical_detector_id,
            description=clean_explanation,
            severity=int(detection_result.severity),
            confidence=float(detection_result.confidence),
            host=canonical_host,
            user_name=normalized_event.user_name if normalized_event is not None else None,
            source_ip=normalized_event.source_ip if normalized_event is not None else None,
            destination_ip=(
                normalized_event.destination_ip if normalized_event is not None else None
            ),
            destination_port=(
                normalized_event.destination_port if normalized_event is not None else None
            ),
            source_type=normalized_event.source_type if normalized_event is not None else None,
            dedup_hash=dedup_hash,
            dedup_bucket=dedup_bucket,
            dedup_window_seconds=self._dedup_window_seconds,
            event_timestamp_dt=effective_dt,
            matched_indicators=clean_indicators,
            evidence=clean_evidence,
            mitre_tactics=[
                str(t)[:64] for t in (detection_result.mitre_tactics or []) if isinstance(t, str) and t.strip()
            ],
            mitre_techniques=[
                str(t)[:64] for t in (detection_result.mitre_techniques or []) if isinstance(t, str) and t.strip()
            ],
            explanation=clean_explanation,
            alert_metadata=safe_meta,
        )

    async def process_detection_result(
        self,
        session: AsyncSession,
        detection_result: DetectionResultRecord,
        normalized_event: Optional[NormalizedEvent] = None,
        *,
        redis_cache: Optional[Any] = None,
    ) -> AlertGenerationOutcome:
        """
        Convert a persisted `DetectionResultRecord` into a durable deduplicated Alert,
        enforcing severity threshold, host/timestamp validation, and replay idempotency.
        """
        if (
            isinstance(detection_result.severity, bool)
            or not isinstance(detection_result.severity, int)
        ):
            return AlertGenerationOutcome(
                disposition="skipped_invalid_input",
                reason="Invalid detection severity type",
            )
        if detection_result.severity < self._min_severity_to_alert:
            return AlertGenerationOutcome(
                disposition="skipped_below_severity",
                reason=f"Severity {detection_result.severity} below min_severity_to_alert={self._min_severity_to_alert}",
            )

        try:
            candidate = self.build_candidate(detection_result, normalized_event)
        except AlertContractValidationError as exc:
            logger.warning(
                "Skipped alert generation for detection_id=%s: %s",
                sanitize_log_text(detection_result.detection_id, max_length=64),
                sanitize_log_text(str(exc), max_length=160),
            )
            return AlertGenerationOutcome(
                disposition="skipped_invalid_input",
                reason=str(exc),
            )

        record, disposition = await upsert_alert_with_replay_protection(
            session, candidate, redis_cache=redis_cache
        )
        return AlertGenerationOutcome(
            disposition=disposition,
            alert=to_alert_response(record),
            record=record,
        )

    async def list_alerts(
        self, session: AsyncSession, params: AlertQueryParams
    ) -> AlertListResponse:
        records, total = await query_alerts(session, params)
        items = [to_alert_response(rec) for rec in records]
        return AlertListResponse(
            items=items,
            count=len(items),
            total=total,
            limit=params.limit,
            offset=params.offset,
            has_more=(params.offset + len(items)) < total,
        )

    async def get_alert_detail(
        self, session: AsyncSession, alert_id: str
    ) -> Optional[AlertDetailResponse]:
        rec = await get_alert_by_id(session, alert_id)
        if rec is None:
            return None
        events, history = await get_alert_related_records(session, rec)
        base_dto = to_alert_response(rec)
        return AlertDetailResponse(
            **base_dto.model_dump(),
            evidence_summary=list(base_dto.evidence),
            linked_detection_result_ids=list(base_dto.detection_result_ids),
            linked_events=[_to_linked_event_summary(ev) for ev in events],
            lifecycle_history=[to_alert_lifecycle_history_entry(h) for h in history],
            status_history_count=len(history),
        )

    async def update_status(
        self,
        session: AsyncSession,
        alert_id: str,
        payload: AlertStatusUpdateRequest,
        *,
        actor: Optional[str] = None,
        correlation_id: Optional[str] = None,
    ) -> Optional[AlertStatusUpdateResponse]:
        result = await update_alert_status(
            session,
            alert_id,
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
            AlertStatusEnum(history_entry.previous_status)
            if history_entry is not None
            else AlertStatusEnum(record.status)
        )
        if history_entry is not None:
            emit_audit_event(
                event_type="data.update",
                actor=actor,
                resource_type="alert",
                resource_id=record.alert_id,
                action="alert_status_transition",
                outcome="success",
                correlation_id=correlation_id,
                details={
                    "previous_status": prev_status.value,
                    "new_status": record.status,
                },
            )
        return AlertStatusUpdateResponse(
            alert=to_alert_response(record),
            previous_status=prev_status,
            current_status=AlertStatusEnum(record.status),
            transitioned=not idempotent,
            idempotent=idempotent,
            history_entry=(
                to_alert_lifecycle_history_entry(history_entry)
                if history_entry is not None
                else None
            ),
        )
