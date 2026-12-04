"""
AutoSOC - Per-Event Detection Result Pipeline Service (Week 6 Day 36 Foundation)

Defines the fault-isolated extension seam connecting persisted `NormalizedEvent`
records to Week 6 feature extraction (`FeatureExtractorProtocol`) and rule-based
Sigma evaluation (`DetectionEngineProtocol`), persisting validated `DetectionResult`
outputs into `detection_results` without altering existing ingestion, normalization,
enrichment, Kafka commit, or Day 28-30 detection endpoints.
"""

import copy
from datetime import datetime, timezone
from enum import Enum
import logging
from typing import Any, Dict, List, Optional
from uuid import uuid4

from sqlalchemy.ext.asyncio import AsyncSession

from app.detection.models import DetectionResultRecord
from app.detection.results_repository import (
    persist_detection_results_batch,
    validate_detection_result_record_payloads,
)
from app.detection.schemas import (
    DetectionResult,
    DetectorTypeEnum,
    EvidenceItem,
    SourceEventRef,
)
from app.events.models import NormalizedEvent
from app.events.protocols import DetectionEngineProtocol, FeatureExtractorProtocol
from app.events.schemas import NormalizationStatusEnum

logger = logging.getLogger("autosoc")

_ELIGIBLE_NORMALIZATION_STATUSES = frozenset(
    {
        NormalizationStatusEnum.NORMALIZED.value,
        NormalizationStatusEnum.NORMALIZED_WITH_WARNINGS.value,
    }
)


def _format_utc_iso(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _unwrap_enum(value: Any) -> Any:
    return value.value if isinstance(value, Enum) else value


def normalized_event_to_pipeline_dict(norm_record: NormalizedEvent) -> Dict[str, Any]:
    """
    Convert a persisted NormalizedEvent ORM row into an isolated canonical
    dictionary consumed by `FeatureExtractorProtocol` and `DetectionEngineProtocol`
    without mutating caller/ORM state or loading raw envelope payloads.
    """
    raw_ts = norm_record.event_timestamp
    if isinstance(raw_ts, datetime):
        raw_ts = _format_utc_iso(raw_ts)

    meta = (
        copy.deepcopy(norm_record.event_metadata)
        if isinstance(norm_record.event_metadata, dict)
        else {}
    )

    return {
        "event_id": norm_record.event_id,
        "ingestion_id": norm_record.ingestion_id,
        "timestamp": raw_ts,
        "source": _unwrap_enum(norm_record.source_type),
        "source_type": _unwrap_enum(norm_record.source_type),
        "sensor_id": norm_record.sensor_id,
        "event_category": _unwrap_enum(norm_record.event_category),
        "event_type": norm_record.event_type,
        "host": norm_record.host,
        "user": norm_record.user_name,
        "source_ip": norm_record.source_ip,
        "destination_ip": norm_record.destination_ip,
        "source_port": norm_record.source_port,
        "destination_port": norm_record.destination_port,
        "protocol": _unwrap_enum(norm_record.protocol),
        "process": norm_record.process,
        "file_hash": norm_record.file_hash,
        "domain": norm_record.domain,
        "command_line": norm_record.command_line,
        "severity": norm_record.severity,
        "metadata": meta,
        "normalization_status": _unwrap_enum(norm_record.normalization_status),
    }


def _default_source_event_ref(norm_record: NormalizedEvent) -> Dict[str, Any]:
    fallback_dt = norm_record.created_at or datetime.now(timezone.utc)
    return {
        "event_id": str(norm_record.event_id),
        "timestamp": str(norm_record.event_timestamp or _format_utc_iso(fallback_dt)),
        "host": str(norm_record.host or "unknown"),
        "event_type": str(norm_record.event_type or "unknown"),
    }


def detection_result_to_record(
    result: DetectionResult,
    *,
    norm_record: NormalizedEvent,
    rule_metadata: Optional[Dict[str, Any]] = None,
) -> DetectionResultRecord:
    """
    Map a validated DetectionResult contract object to a validated, isolated
    DetectionResultRecord ORM entity without mutating caller inputs.

    Rule metadata contract (Day 37 reconciled):
      - `explanation_data` carries per-event match explanation details
        (`rule_title`, `matched_fields`, `indicator_count` for Sigma; SHAP/attribution for ML).
      - `rule_metadata` carries compact Sigma rule catalog provenance
        (`rule_id`, `title`, `rule_version`, `rule_hash`, `status`, `level`, `logsource`),
        sourced from explicit `rule_metadata` override or `result.rule_metadata`,
        and defaulting to `{}` for non-Sigma detectors or legacy rows.
    """
    dumped = result.model_dump()
    source_ref = copy.deepcopy(
        dict(dumped.get("source_event_ref") or _default_source_event_ref(norm_record))
    )
    detector_type_val = _unwrap_enum(dumped["detector_type"])
    effective_rule_meta = (
        rule_metadata if rule_metadata is not None else dumped.get("rule_metadata")
    )

    record = DetectionResultRecord(
        detection_id=str(dumped["detection_id"]),
        normalized_event_row_id=norm_record.id,
        source_event_id=str(norm_record.event_id),
        ingestion_id=norm_record.ingestion_id,
        source_event_ref=source_ref,
        event_timestamp=source_ref.get("timestamp") or norm_record.event_timestamp,
        detector_type=str(detector_type_val),
        detector_id=str(dumped["detector_id"]),
        detector_version=str(dumped["detector_version"]),
        severity=int(dumped["severity"]),
        confidence=float(dumped["confidence"]),
        matched_indicators=[str(x) for x in (dumped.get("matched_indicators") or [])],
        evidence=[
            copy.deepcopy(item) if isinstance(item, dict) else EvidenceItem(**item).model_dump()
            for item in (dumped.get("evidence") or [])
        ],
        mitre_tactics=[str(x) for x in (dumped.get("mitre_tactics") or [])],
        mitre_techniques=[str(x) for x in (dumped.get("mitre_techniques") or [])],
        explanation=dumped.get("explanation"),
        explanation_data=copy.deepcopy(dumped.get("explanation_data")),
        rule_metadata=copy.deepcopy(dict(effective_rule_meta or {})),
        raw_score=dumped.get("raw_score"),
        feature_snapshot=copy.deepcopy(dumped.get("feature_snapshot")),
    )
    validate_detection_result_record_payloads(record)
    return record


def to_detection_result_dto(record: DetectionResultRecord) -> DetectionResult:
    """Reconstruct a canonical DetectionResult contract DTO from a DetectionResultRecord."""
    return DetectionResult(
        detection_id=record.detection_id,
        created_at=_format_utc_iso(record.created_at or datetime.now(timezone.utc)),
        source_event_id=record.source_event_id,
        source_event_ref=SourceEventRef(**(record.source_event_ref or {})),
        detector_type=DetectorTypeEnum(record.detector_type),
        detector_id=record.detector_id,
        detector_version=record.detector_version,
        severity=record.severity,
        confidence=record.confidence,
        matched_indicators=list(record.matched_indicators or []),
        evidence=[EvidenceItem(**item) for item in (record.evidence or [])],
        mitre_tactics=list(record.mitre_tactics or []),
        mitre_techniques=list(record.mitre_techniques or []),
        explanation=record.explanation,
        explanation_data=copy.deepcopy(record.explanation_data),
        rule_metadata=copy.deepcopy(record.rule_metadata) if record.rule_metadata else None,
        raw_score=record.raw_score,
        feature_snapshot=copy.deepcopy(record.feature_snapshot),
    )


class DetectionResultPipelineService:
    """
    Day 36 normalized-event -> feature-extraction -> detection-result persistence orchestrator.

    Satisfies NormalizedEventDetectionHookProtocol and safely no-ops when no
    Week 6 detector engine is attached yet.
    """

    def __init__(
        self,
        *,
        feature_extractor: Optional[FeatureExtractorProtocol] = None,
        detector: Optional[DetectionEngineProtocol] = None,
    ) -> None:
        self._feature_extractor = feature_extractor
        self._detector = detector

    async def process_normalized_event(
        self,
        session: AsyncSession,
        normalized_event: NormalizedEvent,
    ) -> Dict[str, Any]:
        """
        Evaluate a persisted NormalizedEvent cleanly and persist any valid
        DetectionResult findings without mutating normalized or raw rows.
        """
        if (
            normalized_event is None
            or not normalized_event.event_id
            or normalized_event.id is None
            or normalized_event.normalization_status not in _ELIGIBLE_NORMALIZATION_STATUSES
        ):
            return {
                "status": "skipped",
                "reason": "ineligible_normalized_event",
                "created": 0,
                "deduplicated": 0,
                "results": [],
            }

        if self._detector is None:
            return {
                "status": "noop",
                "reason": "no_detector_configured",
                "created": 0,
                "deduplicated": 0,
                "results": [],
            }

        event_dict = normalized_event_to_pipeline_dict(normalized_event)
        features: Dict[str, Any] = {}
        if self._feature_extractor is not None:
            try:
                extracted = self._feature_extractor.extract_features(event_dict)
                if isinstance(extracted, dict):
                    features = extracted
            except Exception as exc:
                logger.warning(
                    "Feature extraction failed cleanly for event_id=%s (%s); continuing without features.",
                    normalized_event.event_id,
                    type(exc).__name__,
                )

        raw_findings = await self._detector.evaluate(event_dict, features)
        if not raw_findings:
            return {
                "status": "no_matches",
                "created": 0,
                "deduplicated": 0,
                "results": [],
            }

        records: List[DetectionResultRecord] = []
        now_iso = _format_utc_iso(datetime.now(timezone.utc))
        for item in raw_findings:
            if not isinstance(item, dict):
                continue
            payload = copy.deepcopy(item)
            payload.setdefault("detection_id", str(uuid4()))
            payload.setdefault("created_at", now_iso)
            payload["source_event_id"] = str(normalized_event.event_id)
            if not payload.get("source_event_ref"):
                payload["source_event_ref"] = _default_source_event_ref(normalized_event)
            if payload.get("feature_snapshot") is None and features:
                payload["feature_snapshot"] = copy.deepcopy(features)

            validated = DetectionResult(**payload)
            records.append(
                detection_result_to_record(
                    validated,
                    norm_record=normalized_event,
                )
            )

        if not records:
            return {
                "status": "no_matches",
                "created": 0,
                "deduplicated": 0,
                "results": [],
            }

        persisted, created_count, dedup_count = await persist_detection_results_batch(
            session, records
        )
        return {
            "status": "persisted",
            "created": created_count,
            "deduplicated": dedup_count,
            "results": [to_detection_result_dto(r) for r in persisted],
        }
