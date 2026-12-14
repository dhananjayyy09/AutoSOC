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
import math
from pathlib import Path, PureWindowsPath
import re
from typing import Any, Dict, List, Optional, Sequence, Tuple
from uuid import uuid4

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.tenant import (
    TenantScope,
    extract_record_tenant_id,
    stamp_tenant_metadata,
)
from app.detection.contracts import (
    DetectionResultListResponse,
    DetectionResultQueryParams,
    parse_detection_uuid,
)
from app.detection.models import DetectionResultRecord
from app.detection.results_repository import (
    MAX_DETECTION_JSON_DEPTH,
    get_detection_result_by_id,
    persist_detection_results_batch,
    query_detection_results,
    validate_detection_result_record_payloads,
)
from app.detection.schemas import (
    DetectionResult,
    DetectorTypeEnum,
    EvidenceItem,
    SourceEventRef,
)
from app.events.models import NormalizedEvent
from app.events.normalizer import (
    _CMD_METADATA_KEYS,
    _SENSITIVE_METADATA_KEYS,
    _normalize_secret_key_name,
    redact_sensitive_text,
)
from app.events.protocols import (
    AlertOrchestrationHookProtocol,
    DetectionEngineProtocol,
    FeatureExtractorProtocol,
)
from app.events.schemas import NormalizationStatusEnum
from app.events.validation import _UNSAFE_CONTROL_CHAR_RE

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
    norm_tenant = extract_record_tenant_id(norm_record)
    source_ref = stamp_tenant_metadata(source_ref, norm_tenant)
    stamped_rule_meta = stamp_tenant_metadata(
        dict(effective_rule_meta or {}), norm_tenant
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
        rule_metadata=copy.deepcopy(stamped_rule_meta),
        raw_score=dumped.get("raw_score"),
        feature_snapshot=copy.deepcopy(dumped.get("feature_snapshot")),
        tenant_id=norm_tenant,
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


_FORBIDDEN_API_RESULT_KEYS = frozenset({"raw_payload", "raw_event"})
_DEFAULT_API_STRING_MAX_LEN = 4096


def collect_internal_paths(settings_obj: Optional[Any] = None) -> Tuple[str, ...]:
    """Collect known internal AutoSOC server/rule directories for path-leak scrubbing."""
    from app.core.config import settings as global_settings
    from app.detection.sigma_config import DEFAULT_RULES_DIR, DEFAULT_TRUSTED_ROOT

    cfg = settings_obj if settings_obj is not None else global_settings
    candidates: List[str] = [
        str(DEFAULT_TRUSTED_ROOT),
        str(DEFAULT_RULES_DIR),
        str(DEFAULT_TRUSTED_ROOT.resolve()),
        str(DEFAULT_RULES_DIR.resolve()),
        str(Path(__file__).resolve().parents[3]),
        str(Path(__file__).resolve().parents[2]),
    ]
    for attr in ("SIGMA_TRUSTED_ROOT", "SIGMA_RULES_DIR"):
        raw = getattr(cfg, attr, None)
        if isinstance(raw, (str, Path)) and str(raw).strip():
            candidates.append(str(raw).strip())
            try:
                candidates.append(str(Path(raw).resolve()))
            except OSError:
                pass

    expanded: List[str] = []
    seen: set[str] = set()
    for item in candidates:
        for variant in (item, item.replace("\\", "/"), item.replace("/", "\\")):
            clean = variant.rstrip("\\/")
            if len(clean) >= 4 and clean.lower() not in seen:
                seen.add(clean.lower())
                expanded.append(clean)
    expanded.sort(key=len, reverse=True)
    return tuple(expanded)


def sanitize_detection_api_text(
    value: str,
    *,
    max_length: int = _DEFAULT_API_STRING_MAX_LEN,
    include_short_p_flag: bool = False,
    scrub_paths: Sequence[str] = (),
) -> str:
    """
    Redact secrets, credentials, internal server/rule paths, and unsafe control/Bidi
    characters from text emitted by read-only detection APIs.
    """
    if not isinstance(value, str):
        return ""
    cleaned = redact_sensitive_text(value, include_short_p_flag=include_short_p_flag)
    for path_prefix in scrub_paths:
        if path_prefix and path_prefix.lower() in cleaned.lower():
            cleaned = re.sub(
                re.escape(path_prefix),
                "[REDACTED_PATH]",
                cleaned,
                flags=re.IGNORECASE,
            )
    cleaned = _UNSAFE_CONTROL_CHAR_RE.sub(" ", cleaned).strip()
    if len(cleaned) > max_length:
        return cleaned[: max(0, max_length - 3)] + "..."
    return cleaned


def _sanitize_source_path_basename(raw_path: Any) -> Optional[str]:
    if not isinstance(raw_path, str):
        return None
    stripped = _UNSAFE_CONTROL_CHAR_RE.sub("", raw_path).strip()
    if not stripped or ".." in stripped:
        return None
    # Treat directory separators across Windows/POSIX uniformly and retain filename only
    normalized = stripped.replace("/", "\\")
    if normalized.endswith("\\"):
        return None
    name = PureWindowsPath(normalized).name.strip()
    if not name or name in (".", "..") or ":" in name or len(name) > 128:
        return None
    return name


def _sanitize_api_json_node(
    value: Any,
    *,
    depth: int,
    max_depth: int,
    scrub_paths: Sequence[str],
    cmd_context: bool = False,
    sanitize_source_path: bool = False,
) -> Any:
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, Enum):
        return _sanitize_api_json_node(
            value.value,
            depth=depth,
            max_depth=max_depth,
            scrub_paths=scrub_paths,
            cmd_context=cmd_context,
            sanitize_source_path=sanitize_source_path,
        )
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, str):
        return sanitize_detection_api_text(
            value,
            include_short_p_flag=cmd_context,
            scrub_paths=scrub_paths,
        )
    if depth >= max_depth:
        return None
    if isinstance(value, (list, tuple)):
        return [
            _sanitize_api_json_node(
                item,
                depth=depth + 1,
                max_depth=max_depth,
                scrub_paths=scrub_paths,
                cmd_context=cmd_context,
                sanitize_source_path=False,
            )
            for item in value
        ]
    if isinstance(value, dict):
        out: Dict[str, Any] = {}
        for raw_key, raw_val in value.items():
            if not isinstance(raw_key, str):
                continue
            key_clean = _UNSAFE_CONTROL_CHAR_RE.sub("", raw_key).strip()
            if not key_clean:
                continue
            key_norm = _normalize_secret_key_name(key_clean)
            if key_norm in _FORBIDDEN_API_RESULT_KEYS:
                continue
            if sanitize_source_path and key_norm == "source_path":
                safe_name = _sanitize_source_path_basename(raw_val)
                if safe_name is not None:
                    out[key_clean] = safe_name
                continue
            if key_norm in _SENSITIVE_METADATA_KEYS and isinstance(raw_val, str):
                lower = raw_val.strip().lower()
                if lower.startswith("bearer "):
                    out[key_clean] = "Bearer [REDACTED]"
                elif lower.startswith("basic "):
                    out[key_clean] = "Basic [REDACTED]"
                elif "PRIVATE KEY" in raw_val and "-----BEGIN" in raw_val:
                    out[key_clean] = "[REDACTED PRIVATE KEY]"
                else:
                    out[key_clean] = "[REDACTED]"
                continue
            is_cmd = cmd_context or (key_norm in _CMD_METADATA_KEYS)
            out[key_clean] = _sanitize_api_json_node(
                raw_val,
                depth=depth + 1,
                max_depth=max_depth,
                scrub_paths=scrub_paths,
                cmd_context=is_cmd,
                sanitize_source_path=False,
            )
        return out
    return sanitize_detection_api_text(str(value), scrub_paths=scrub_paths)


def _sanitize_feature_snapshot_for_api(
    snapshot: Any, *, scrub_paths: Sequence[str]
) -> Optional[Dict[str, Any]]:
    if not isinstance(snapshot, dict):
        return None
    sanitized = _sanitize_api_json_node(
        snapshot,
        depth=0,
        max_depth=MAX_DETECTION_JSON_DEPTH,
        scrub_paths=scrub_paths,
    )
    if not isinstance(sanitized, dict):
        return None
    sanitized.pop("behavioral", None)
    temporal = sanitized.get("temporal")
    if isinstance(temporal, dict):
        temporal.pop("time_since_last_event_from_host", None)
    return sanitized


def serialize_detection_result_for_api(
    record: DetectionResultRecord,
    *,
    scrub_paths: Optional[Sequence[str]] = None,
) -> DetectionResult:
    """
    Convert a persisted DetectionResultRecord into a sanitized, bounded HTTP API DTO.

    Preserves Day 37 separation (`rule_metadata` for catalog provenance vs
    `explanation_data` for event-specific match details), strips internal server/rule
    paths, redacts secrets, drops raw payloads, and guards against non-finite floats.
    """
    internal_paths = (
        tuple(scrub_paths) if scrub_paths is not None else collect_internal_paths()
    )

    raw_ref = record.source_event_ref if isinstance(record.source_event_ref, dict) else {}
    safe_ref_dict = {
        "event_id": str(raw_ref.get("event_id") or record.source_event_id),
        "timestamp": sanitize_detection_api_text(
            str(raw_ref.get("timestamp") or record.event_timestamp or ""),
            max_length=64,
            scrub_paths=internal_paths,
        )
        or _format_utc_iso(record.created_at or datetime.now(timezone.utc)),
        "host": sanitize_detection_api_text(
            str(raw_ref.get("host") or "unknown"),
            max_length=255,
            scrub_paths=internal_paths,
        )
        or "unknown",
        "event_type": sanitize_detection_api_text(
            str(raw_ref.get("event_type") or "unknown"),
            max_length=64,
            scrub_paths=internal_paths,
        )
        or "unknown",
    }

    safe_evidence: List[EvidenceItem] = []
    for raw_item in record.evidence or []:
        if not isinstance(raw_item, dict):
            continue
        field_name = sanitize_detection_api_text(
            str(raw_item.get("field") or ""),
            max_length=128,
            scrub_paths=internal_paths,
        )
        if not field_name:
            continue
        is_cmd_field = any(tok in field_name.lower() for tok in ("command", "cmdline"))
        clean_val = _sanitize_api_json_node(
            raw_item.get("value"),
            depth=0,
            max_depth=MAX_DETECTION_JSON_DEPTH,
            scrub_paths=internal_paths,
            cmd_context=is_cmd_field,
        )
        raw_ind = raw_item.get("indicator")
        clean_ind = (
            sanitize_detection_api_text(
                str(raw_ind),
                max_length=512,
                scrub_paths=internal_paths,
            )
            if raw_ind is not None
            else None
        )
        safe_evidence.append(
            EvidenceItem(field=field_name, value=clean_val, indicator=clean_ind)
        )

    safe_indicators = []
    for ind in record.matched_indicators or []:
        if ind is None:
            continue
        raw_ind = str(ind)
        if "=" in raw_ind:
            ind_key, ind_sep, ind_rhs = raw_ind.partition("=")
            leaf_norm = _normalize_secret_key_name(ind_key.rsplit(".", 1)[-1])
            safe_key = sanitize_detection_api_text(
                ind_key, max_length=128, scrub_paths=internal_paths
            )
            if leaf_norm in _SENSITIVE_METADATA_KEYS:
                safe_indicators.append(f"{safe_key}{ind_sep}[REDACTED]")
                continue
            safe_rhs = sanitize_detection_api_text(
                ind_rhs, max_length=384, scrub_paths=internal_paths
            )
            safe_indicators.append(f"{safe_key}{ind_sep}{safe_rhs}")
        else:
            safe_indicators.append(
                sanitize_detection_api_text(
                    raw_ind, max_length=512, scrub_paths=internal_paths
                )
            )
    safe_tactics = [
        sanitize_detection_api_text(str(t), max_length=64, scrub_paths=internal_paths)
        for t in (record.mitre_tactics or [])
        if t is not None
    ]
    safe_techniques = [
        sanitize_detection_api_text(str(t), max_length=64, scrub_paths=internal_paths)
        for t in (record.mitre_techniques or [])
        if t is not None
    ]

    safe_explanation = (
        sanitize_detection_api_text(
            record.explanation,
            max_length=2048,
            scrub_paths=internal_paths,
        )
        if isinstance(record.explanation, str)
        else None
    )

    safe_explanation_data = (
        _sanitize_api_json_node(
            record.explanation_data,
            depth=0,
            max_depth=MAX_DETECTION_JSON_DEPTH,
            scrub_paths=internal_paths,
        )
        if isinstance(record.explanation_data, dict)
        else None
    )
    if not isinstance(safe_explanation_data, dict):
        safe_explanation_data = None

    safe_rule_metadata: Optional[Dict[str, Any]] = None
    if isinstance(record.rule_metadata, dict) and record.rule_metadata:
        cleaned_meta = _sanitize_api_json_node(
            record.rule_metadata,
            depth=0,
            max_depth=MAX_DETECTION_JSON_DEPTH,
            scrub_paths=internal_paths,
            sanitize_source_path=True,
        )
        if isinstance(cleaned_meta, dict) and cleaned_meta:
            safe_rule_metadata = cleaned_meta

    raw_conf = float(record.confidence)
    safe_conf = raw_conf if math.isfinite(raw_conf) else 0.0
    safe_conf = max(0.0, min(1.0, safe_conf))

    safe_raw_score: Optional[float] = None
    if record.raw_score is not None:
        raw_num = float(record.raw_score)
        safe_raw_score = raw_num if math.isfinite(raw_num) else None

    safe_snapshot = _sanitize_feature_snapshot_for_api(
        record.feature_snapshot, scrub_paths=internal_paths
    )

    return DetectionResult(
        detection_id=str(record.detection_id),
        created_at=_format_utc_iso(record.created_at or datetime.now(timezone.utc)),
        source_event_id=str(record.source_event_id),
        source_event_ref=SourceEventRef(**safe_ref_dict),
        detector_type=DetectorTypeEnum(record.detector_type),
        detector_id=sanitize_detection_api_text(
            str(record.detector_id), max_length=128, scrub_paths=internal_paths
        ),
        detector_version=sanitize_detection_api_text(
            str(record.detector_version), max_length=64, scrub_paths=internal_paths
        ),
        severity=max(1, min(5, int(record.severity))),
        confidence=safe_conf,
        matched_indicators=safe_indicators,
        evidence=safe_evidence,
        mitre_tactics=safe_tactics,
        mitre_techniques=safe_techniques,
        explanation=safe_explanation,
        explanation_data=safe_explanation_data,
        rule_metadata=safe_rule_metadata,
        raw_score=safe_raw_score,
        feature_snapshot=safe_snapshot,
    )


async def list_detection_results_page(
    session: AsyncSession,
    params: DetectionResultQueryParams,
    *,
    tenant_scope: Optional[TenantScope] = None,
) -> DetectionResultListResponse:
    """Query bounded, sorted persisted detection results and serialize safely for HTTP API."""
    records, total = await query_detection_results(
        session,
        source_event_id=params.source_event_id,
        detector_id=params.detector_id,
        detector_type=params.detector_type.value if params.detector_type else None,
        severity=params.severity,
        min_severity=params.min_severity,
        start_time=params.start_time,
        end_time=params.end_time,
        sort_by=params.sort_by,
        sort_order=params.sort_order,
        limit=params.limit,
        offset=params.offset,
        tenant_scope=tenant_scope,
    )
    internal_paths = collect_internal_paths()
    items = [
        serialize_detection_result_for_api(rec, scrub_paths=internal_paths)
        for rec in records
    ]
    return DetectionResultListResponse(
        items=items,
        count=len(items),
        total=total,
        limit=params.limit,
        offset=params.offset,
        has_more=(params.offset + len(items)) < total,
    )


async def get_detection_result_detail(
    session: AsyncSession,
    detection_id: str,
    *,
    tenant_scope: Optional[TenantScope] = None,
) -> Optional[DetectionResult]:
    """Retrieve and safely serialize a single persisted detection result by UUID v4."""
    canonical_id = parse_detection_uuid(detection_id)
    if canonical_id is None:
        return None
    record = await get_detection_result_by_id(
        session, canonical_id, tenant_scope=tenant_scope
    )
    if record is None:
        return None
    return serialize_detection_result_for_api(record)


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
        alert_orchestrator: Optional[AlertOrchestrationHookProtocol] = None,
    ) -> None:
        self._feature_extractor = feature_extractor
        self._detector = detector
        self._alert_orchestrator = alert_orchestrator

    async def process_normalized_event(
        self,
        session: AsyncSession,
        normalized_event: NormalizedEvent,
    ) -> Dict[str, Any]:
        """
        Evaluate a persisted NormalizedEvent cleanly and persist any valid
        DetectionResult findings without mutating normalized or raw rows.
        When an `alert_orchestrator` is explicitly wired, converts persisted
        findings downstream into Alerts/Incidents with strict failure isolation.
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

        from app.alerts.orchestrator import (
            _safe_session_rollback,
            snapshot_normalized_event_for_alerting,
        )

        event_dict = normalized_event_to_pipeline_dict(normalized_event)
        norm_snapshot = snapshot_normalized_event_for_alerting(normalized_event)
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
        result_dtos = [to_detection_result_dto(r) for r in persisted]
        response: Dict[str, Any] = {
            "status": "persisted",
            "created": created_count,
            "deduplicated": dedup_count,
            "results": result_dtos,
        }

        if self._alert_orchestrator is not None and persisted:
            try:
                orchestration_summary = await self._alert_orchestrator.orchestrate_detection_results(
                    session,
                    persisted,
                    norm_snapshot,
                )
            except Exception as exc:
                await _safe_session_rollback(session)
                logger.warning(
                    "Downstream Alert/Incident orchestration failed cleanly (%s); DetectionResults preserved.",
                    type(exc).__name__,
                )
                orchestration_summary = {
                    "status": "failed",
                    "error_type": type(exc).__name__,
                    "processed_detections": len(persisted),
                }
            response["alert_orchestration"] = orchestration_summary

        return response
