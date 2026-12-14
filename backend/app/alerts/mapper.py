"""
AutoSOC Week 7 Day 44 — Detection-to-Alert Security Mapping & Replay Idempotency
===============================================================================

Provides the pure security domain mapping layer from persisted/validated
`DetectionResult` / `DetectionResultRecord` + optional `NormalizedEvent`
provenance into canonical Week 7 `AlertCandidate` / `AlertResponse` payloads,
alongside strict host/timestamp validation, configurable severity eligibility,
secret/path scrubbing, and a protocol-driven deduplication + replay-idempotency
coordinator (`UNIQUE(dedup_hash)` + `UNIQUE(detection_result_id)` + Redis
`autosoc:dedup:alert:<hash>` acceleration).

Design & Scope Guardrails:
  - Performs ZERO real PostgreSQL/Redis I/O and registers ZERO FastAPI routes or
    database migrations (SQL DDL 010+ and REST routers belong to DJ).
  - Never fabricates missing hostnames (`"unknown"` / `""` / sentinels rejected).
  - Never silently treats naive timestamps as UTC.
  - Preserves exact Day 43 delimiter-free dedup hash formula:
      sha256(detector_id + host + floor(timestamp / dedup_window_seconds))
  - Preserves existing Week 6 `DetectionResult` inputs untouched for diagnostics.
"""

from __future__ import annotations

import asyncio
import copy
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
import math
import threading
import time
from typing import (
    Any,
    Callable,
    Dict,
    List,
    Mapping,
    Optional,
    Protocol,
    Sequence,
    Tuple,
    runtime_checkable,
)
from uuid import uuid4

from pydantic import ValidationError

from app.alerts._contract_utils import (
    MAX_ALERT_TITLE_LENGTH,
    clean_bounded_text,
)
from app.alerts.dedup_contract import (
    DEFAULT_ALERT_DEDUP_WINDOW_SECONDS,
    AlertContractValidationError,
    build_alert_dedup_redis_key,
    compute_alert_dedup_bucket,
    compute_alert_dedup_hash,
    derive_rule_family,
    normalize_alert_host,
    normalize_canonical_detector_id,
    parse_alert_utc_timestamp,
    resolve_alert_dedup_redis_ttl,
    resolve_alert_timestamp,
)
from app.alerts.schemas import (
    MAX_ALERT_DESCRIPTION_LENGTH,
    MAX_RULE_ID_LENGTH,
    MAX_RULE_NAME_LENGTH,
    AlertResponse,
    AlertStatusEnum,
)
from app.detection.results_repository import MAX_DETECTION_JSON_DEPTH
from app.detection.result_service import (
    _sanitize_api_json_node,
    collect_internal_paths,
    sanitize_detection_api_text,
)
from app.detection.schemas import DetectorTypeEnum, EvidenceItem
from app.events.schemas import SourceTypeEnum
from app.events.validation import (
    _UUID_V4_CANONICAL_RE,
    has_unsafe_control_chars,
)

# Verified across DetectionResult, SigmaRuleMetadata (SIGMA_LEVEL_TO_SEVERITY),
# NormalizedSecurityEvent, and security-data-contract.md §5:
# larger integer strictly indicates higher security severity (1=Info .. 5=Crit).
SEVERITY_LEVEL_LABELS: Dict[int, str] = {
    1: "informational",
    2: "low",
    3: "medium",
    4: "high",
    5: "critical",
}

# Recommended project policy floor aligned with docs/security/detection-pipeline.md#L477:
# suppress severity=1 informational noise from alerts while retaining DetectionResults.
DEFAULT_MIN_SEVERITY_TO_ALERT = 2
MAX_LINKED_EVENT_IDS_PER_ALERT = 512
MAX_LINKED_DETECTIONS_PER_ALERT = 512
MAX_ALERT_EVIDENCE_ITEMS = 64


class AlertMappingValidationError(AlertContractValidationError):
    """Raised when a DetectionResult cannot safely produce a valid host-bound Alert."""


class AlertHostConflictError(AlertMappingValidationError):
    """Raised in strict conflict mode when NormalizedEvent.host disagrees with source_event_ref.host."""


class SimulatedTransactionError(RuntimeError):
    """Raised by persistence tests to verify atomic DB rollback and retry recovery."""


@dataclass(frozen=True)
class HostResolutionResult:
    """Validated alert host resolved via `NormalizedEvent.host -> source_event_ref.host`."""

    canonical_host: str
    source_used: str
    normalized_host_candidate: Optional[str]
    source_ref_host_candidate: Optional[str]
    conflict_detected: bool


@dataclass(frozen=True)
class AlertCandidate:
    """
    Pure, validated, secret-scrubbed Alert candidate derived deterministically from
    one `DetectionResult` / `DetectionResultRecord` (+ optional `NormalizedEvent`).
    """

    source_detection_id: str
    detector_id: str
    detector_type: DetectorTypeEnum
    detector_version: str
    rule_id: Optional[str]
    model_id: Optional[str]
    rule_name: str
    title: str
    description: str
    rule_family: str
    severity: int
    confidence: float
    host: str
    host_source: str
    host_conflict_detected: bool
    event_timestamp: str
    event_epoch_seconds: float
    source_created_at: str
    source_event_id: str
    source_event_ref: Dict[str, Any]
    user: Optional[str]
    source_ip: Optional[str]
    destination_ip: Optional[str]
    destination_port: Optional[int]
    source_type: Optional[SourceTypeEnum]
    dedup_hash: str
    dedup_bucket: int
    dedup_window_seconds: int
    redis_dedup_key: str
    redis_ttl_seconds: int
    evidence: Tuple[EvidenceItem, ...] = ()
    matched_indicators: Tuple[str, ...] = ()
    mitre_tactics: Tuple[str, ...] = ()
    mitre_techniques: Tuple[str, ...] = ()
    explanation: Optional[str] = None
    rule_metadata: Dict[str, Any] = field(default_factory=dict)
    metadata: Dict[str, Any] = field(default_factory=dict)
    tenant_id: Optional[str] = None


@dataclass(frozen=True)
class AlertEligibilityDecision:
    """Explicit alert creation decision preserving upstream DetectionResult on skip/reject."""

    eligible: bool
    reason: str
    preserve_detection_result: bool = True
    severity: Optional[int] = None
    min_severity_to_alert: int = DEFAULT_MIN_SEVERITY_TO_ALERT
    host_conflict_detected: bool = False
    candidate: Optional[AlertCandidate] = None


@dataclass(frozen=True)
class AlertProcessingOutcome:
    """Structured result emitted by `AlertDeduplicationCoordinator`."""

    alert: Optional[AlertResponse]
    eligible: bool
    eligibility_reason: str
    outcome_status: str  # "created" | "deduplicated" | "idempotent_replay" | "skipped_ineligible"
    created_new: bool
    incremented_count: bool
    idempotent_replay: bool
    cache_hit: bool
    redis_unavailable: bool
    repaired_stale_cache: bool
    warmed_cache: bool


@runtime_checkable
class AlertDedupCacheProtocol(Protocol):
    """Protocol for Redis-backed dedup fast-path cache (`autosoc:dedup:alert:<hash>`)."""

    def get_alert_id(self, redis_key: str) -> Optional[str]: ...

    def set_alert_id(self, redis_key: str, alert_id: str, *, ttl_seconds: int) -> None: ...


@runtime_checkable
class AlertPersistenceStoreProtocol(Protocol):
    """Protocol for PostgreSQL durable alert upsert and unique detection-link tracking."""

    def record_detection_and_upsert_alert(
        self,
        candidate: AlertCandidate,
        *,
        cached_alert_id: Optional[str] = None,
    ) -> Tuple[AlertResponse, bool, bool]: ...


def validate_alert_severity(value: Any, *, field_name: str = "severity") -> int:
    """Validate bounded AutoSOC integer severity (`1=Info .. 5=Crit`), rejecting booleans."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise AlertMappingValidationError(
            f"{field_name} must be an integer between 1 and 5, not {type(value).__name__}"
        )
    if value < 1 or value > 5:
        raise AlertMappingValidationError(f"{field_name} must be between 1 and 5, got {value}")
    return value


def _validate_alert_confidence(value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise AlertMappingValidationError("confidence must be a finite float between 0.0 and 1.0")
    conf = float(value)
    if not math.isfinite(conf) or conf < 0.0 or conf > 1.0:
        raise AlertMappingValidationError("confidence must be a finite float between 0.0 and 1.0")
    return conf


def _validate_required_uuid_v4(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or has_unsafe_control_chars(value):
        raise AlertMappingValidationError(f"{field_name} must be a valid canonical UUID v4 string")
    cleaned = value.strip().lower()
    if not _UUID_V4_CANONICAL_RE.fullmatch(cleaned):
        raise AlertMappingValidationError(f"{field_name} must be a valid canonical UUID v4 string")
    return cleaned


def _attr_or_key(obj: Any, name: str, default: Any = None) -> Any:
    if isinstance(obj, Mapping):
        return obj.get(name, default)
    return getattr(obj, name, default)


def select_utc_timestamp_bound(ts_a: str, ts_b: str, *, pick_max: bool) -> str:
    """Compare two TZ-aware ISO strings by true UTC epoch and return canonical UTC ISO."""
    _, iso_a, ep_a = parse_alert_utc_timestamp(ts_a, field_name="timestamp_a")
    _, iso_b, ep_b = parse_alert_utc_timestamp(ts_b, field_name="timestamp_b")
    if pick_max:
        return iso_b if ep_b > ep_a else iso_a
    return iso_b if ep_b < ep_a else iso_a


def _merge_ordered_unique_strings(existing: Sequence[str], incoming: Sequence[str], *, max_items: int) -> List[str]:
    merged: List[str] = []
    seen: set[str] = set()
    for seq in (existing, incoming):
        for item in seq:
            if not isinstance(item, str):
                continue
            val = item.strip()
            if val and val not in seen:
                seen.add(val)
                merged.append(val)
                if len(merged) >= max_items:
                    return merged
    return merged


def resolve_alert_source_host(
    *,
    normalized_host: Any = None,
    source_event_ref_host: Any = None,
    allow_unknown_sentinel: bool = False,
    strict_conflict: bool = False,
) -> HostResolutionResult:
    """
    Resolve authoritative Alert host using Week 7 Day 43 precedence:
      1. `NormalizedEvent.host`
      2. `source_event_ref.host`

    If both inputs carry distinct valid non-sentinel hosts, flags `conflict_detected=True`
    (or raises `AlertHostConflictError` when `strict_conflict=True`) instead of silently
    inventing or overwriting provenance without visibility.
    """
    resolved_norm: Optional[str] = None
    norm_err: Optional[AlertContractValidationError] = None
    if normalized_host is not None:
        try:
            resolved_norm = normalize_alert_host(
                normalized_host, allow_unknown_sentinel=allow_unknown_sentinel
            )
        except AlertContractValidationError as exc:
            norm_err = exc

    resolved_ref: Optional[str] = None
    ref_err: Optional[AlertContractValidationError] = None
    if source_event_ref_host is not None:
        try:
            resolved_ref = normalize_alert_host(
                source_event_ref_host, allow_unknown_sentinel=allow_unknown_sentinel
            )
        except AlertContractValidationError as exc:
            ref_err = exc

    if resolved_norm is not None and resolved_ref is not None and resolved_norm != resolved_ref:
        if strict_conflict:
            raise AlertHostConflictError(
                f"Conflicting host identity between NormalizedEvent ('{resolved_norm}') "
                f"and source_event_ref ('{resolved_ref}')"
            )
        return HostResolutionResult(
            canonical_host=resolved_norm,
            source_used="normalized_event.host",
            normalized_host_candidate=resolved_norm,
            source_ref_host_candidate=resolved_ref,
            conflict_detected=True,
        )

    if resolved_norm is not None:
        return HostResolutionResult(
            canonical_host=resolved_norm,
            source_used="normalized_event.host",
            normalized_host_candidate=resolved_norm,
            source_ref_host_candidate=resolved_ref,
            conflict_detected=False,
        )

    # Structural host corruption on an explicitly provided primary value (e.g., whitespace/control char/'|')
    # must fail fast rather than masking corruption with a fallback.
    if norm_err is not None and isinstance(normalized_host, str):
        stripped = normalized_host.strip()
        if stripped and stripped.lower() not in {"-", "(empty)", "null", "none", "n/a", "na", "unknown", "unset"}:
            raise norm_err

    if resolved_ref is not None:
        return HostResolutionResult(
            canonical_host=resolved_ref,
            source_used="source_event_ref.host",
            normalized_host_candidate=None,
            source_ref_host_candidate=resolved_ref,
            conflict_detected=False,
        )

    raise (norm_err or ref_err or AlertMappingValidationError("No valid non-sentinel host found"))


def _scrub_evidence_items(
    raw_evidence: Any, *, scrub_paths: Sequence[str]
) -> Tuple[EvidenceItem, ...]:
    if raw_evidence is None:
        return ()
    if not isinstance(raw_evidence, (list, tuple)):
        raise AlertMappingValidationError("evidence must be a list of EvidenceItem mappings")

    items: List[EvidenceItem] = []
    for raw_item in raw_evidence[:MAX_ALERT_EVIDENCE_ITEMS]:
        item_dict = raw_item.model_dump() if hasattr(raw_item, "model_dump") else raw_item
        if not isinstance(item_dict, Mapping):
            raise AlertMappingValidationError("Each evidence entry must be a dict/EvidenceItem")
        if "raw_payload" in item_dict or "raw_event" in item_dict:
            raise AlertMappingValidationError("evidence entry must not embed raw_payload or raw_event")

        raw_field = item_dict.get("field")
        if not isinstance(raw_field, str) or has_unsafe_control_chars(raw_field) or not raw_field.strip():
            raise AlertMappingValidationError("evidence.field must be a safe non-empty string")
        clean_field = sanitize_detection_api_text(raw_field, max_length=128, scrub_paths=scrub_paths)
        if not clean_field:
            raise AlertMappingValidationError("evidence.field must not sanitize to empty")

        is_cmd = any(tok in clean_field.lower() for tok in ("command", "cmdline"))
        clean_val = _sanitize_api_json_node(
            item_dict.get("value"),
            depth=0,
            max_depth=MAX_DETECTION_JSON_DEPTH,
            scrub_paths=scrub_paths,
            cmd_context=is_cmd,
        )
        raw_ind = item_dict.get("indicator")
        clean_ind: Optional[str] = None
        if raw_ind is not None:
            if not isinstance(raw_ind, str) or has_unsafe_control_chars(raw_ind):
                raise AlertMappingValidationError("evidence.indicator must be a safe string")
            clean_ind = (
                sanitize_detection_api_text(raw_ind, max_length=512, scrub_paths=scrub_paths)
                or None
            )
        items.append(EvidenceItem(field=clean_field, value=clean_val, indicator=clean_ind))
    return tuple(items)


def _scrub_string_sequence(
    raw_seq: Any, *, field_name: str, max_items: int, max_len: int, scrub_paths: Sequence[str]
) -> Tuple[str, ...]:
    if raw_seq is None:
        return ()
    if not isinstance(raw_seq, (list, tuple)):
        raise AlertMappingValidationError(f"{field_name} must be a list of strings")
    result: List[str] = []
    seen: set[str] = set()
    for entry in raw_seq[:max_items]:
        if not isinstance(entry, str) or has_unsafe_control_chars(entry):
            raise AlertMappingValidationError(f"{field_name} entries must be safe strings")
        cleaned = sanitize_detection_api_text(entry, max_length=max_len, scrub_paths=scrub_paths)
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            result.append(cleaned)
    return tuple(result)


def _extract_source_event_ref(raw_ref: Any, source_event_id: str) -> Dict[str, Any]:
    if hasattr(raw_ref, "model_dump"):
        raw_ref = raw_ref.model_dump()
    if not isinstance(raw_ref, Mapping):
        raise AlertMappingValidationError("source_event_ref must be a non-null mapping")
    out = copy.deepcopy(dict(raw_ref))
    ref_event_id = out.get("event_id")
    if ref_event_id is not None:
        normalized_ref_id = _validate_required_uuid_v4(ref_event_id, "source_event_ref.event_id")
        if normalized_ref_id != source_event_id:
            raise AlertMappingValidationError(
                "source_event_ref.event_id contradicts source_event_id"
            )
        out["event_id"] = normalized_ref_id
    else:
        out["event_id"] = source_event_id
    return out


def _coerce_detector_type(raw_dtype: Any) -> DetectorTypeEnum:
    if isinstance(raw_dtype, DetectorTypeEnum):
        return raw_dtype
    if isinstance(raw_dtype, str):
        try:
            return DetectorTypeEnum(raw_dtype.strip().lower())
        except ValueError as exc:
            raise AlertMappingValidationError(f"Unsupported detector_type '{raw_dtype}'") from exc
    raise AlertMappingValidationError("detector_type is required")


def _extract_enrichment_context(
    normalized_event: Any, *, scrub_paths: Sequence[str]
) -> Tuple[Optional[str], Optional[str], Optional[str], Optional[int], Optional[SourceTypeEnum], Optional[str]]:
    if normalized_event is None:
        return None, None, None, None, None, None

    raw_host = _attr_or_key(normalized_event, "host")
    raw_user = _attr_or_key(normalized_event, "user_name")
    if raw_user is None:
        raw_user = _attr_or_key(normalized_event, "user")
    raw_src_ip = _attr_or_key(normalized_event, "source_ip")
    raw_dst_ip = _attr_or_key(normalized_event, "destination_ip")
    raw_dst_port = _attr_or_key(normalized_event, "destination_port")
    raw_src_type = _attr_or_key(normalized_event, "source_type")

    clean_user = (
        sanitize_detection_api_text(raw_user, max_length=256, scrub_paths=scrub_paths) or None
        if isinstance(raw_user, str) and not has_unsafe_control_chars(raw_user)
        else None
    )
    clean_src_ip = (
        clean_bounded_text(raw_src_ip, "source_ip", max_length=45)
        if isinstance(raw_src_ip, str)
        else None
    )
    clean_dst_ip = (
        clean_bounded_text(raw_dst_ip, "destination_ip", max_length=45)
        if isinstance(raw_dst_ip, str)
        else None
    )
    dst_port: Optional[int] = None
    if raw_dst_port is not None and not isinstance(raw_dst_port, bool):
        if not isinstance(raw_dst_port, int) or raw_dst_port < 0 or raw_dst_port > 65_535:
            raise AlertMappingValidationError("destination_port must be in 0..65535")
        dst_port = raw_dst_port

    src_type_enum: Optional[SourceTypeEnum] = None
    if raw_src_type is not None:
        if isinstance(raw_src_type, SourceTypeEnum):
            src_type_enum = raw_src_type
        elif isinstance(raw_src_type, str) and raw_src_type.strip():
            try:
                src_type_enum = SourceTypeEnum(raw_src_type.strip().lower())
            except ValueError as exc:
                raise AlertMappingValidationError(f"Invalid source_type '{raw_src_type}'") from exc

    return clean_user, clean_src_ip, clean_dst_ip, dst_port, src_type_enum, raw_host


def detection_result_to_alert_candidate(
    result_or_record: Any,
    *,
    normalized_event: Any = None,
    dedup_window_seconds: int = DEFAULT_ALERT_DEDUP_WINDOW_SECONDS,
    allow_unknown_sentinel: bool = False,
    strict_host_conflict: bool = False,
    scrub_paths: Optional[Sequence[str]] = None,
) -> AlertCandidate:
    """
    Transform a `DetectionResult` DTO or `DetectionResultRecord` ORM row (plus optional
    linked `NormalizedEvent` enrichment) into a validated, sanitized `AlertCandidate`.

    Verifies required provenance, host & timestamp precedence, secret/path redaction,
    deterministic `rule_family`, and canonical delimiter-free `dedup_hash`.
    """
    if result_or_record is None:
        raise AlertMappingValidationError("detection result payload must not be null")

    internal_paths = (
        tuple(scrub_paths) if scrub_paths is not None else collect_internal_paths()
    )

    source_detection_id = _validate_required_uuid_v4(
        _attr_or_key(result_or_record, "detection_id"), "detection_id"
    )
    source_event_id = _validate_required_uuid_v4(
        _attr_or_key(result_or_record, "source_event_id"), "source_event_id"
    )
    detector_type = _coerce_detector_type(_attr_or_key(result_or_record, "detector_type"))
    detector_id = normalize_canonical_detector_id(_attr_or_key(result_or_record, "detector_id"))

    raw_version = _attr_or_key(result_or_record, "detector_version")
    try:
        detector_version = clean_bounded_text(raw_version, "detector_version", max_length=64)
    except ValueError as exc:
        raise AlertMappingValidationError(str(exc)) from exc
    if detector_version is None:
        raise AlertMappingValidationError("detector_version must be a non-empty safe string")

    severity = validate_alert_severity(_attr_or_key(result_or_record, "severity"))
    confidence = _validate_alert_confidence(_attr_or_key(result_or_record, "confidence"))

    source_event_ref = _extract_source_event_ref(
        _attr_or_key(result_or_record, "source_event_ref"), source_event_id
    )
    clean_user, clean_src_ip, clean_dst_ip, dst_port, src_type_enum, norm_host = (
        _extract_enrichment_context(normalized_event, scrub_paths=internal_paths)
    )

    host_res = resolve_alert_source_host(
        normalized_host=norm_host,
        source_event_ref_host=source_event_ref.get("host"),
        allow_unknown_sentinel=allow_unknown_sentinel,
        strict_conflict=strict_host_conflict,
    )

    raw_created_at = _attr_or_key(result_or_record, "created_at")
    if raw_created_at is None:
        raise AlertMappingValidationError("DetectionResult.created_at is required")
    _, created_at_iso, _ = parse_alert_utc_timestamp(raw_created_at, field_name="created_at")

    _, event_ts_iso, event_epoch = resolve_alert_timestamp(
        event_timestamp=_attr_or_key(result_or_record, "event_timestamp"),
        source_event_ref_timestamp=source_event_ref.get("timestamp"),
        created_at=created_at_iso,
    )

    raw_rule_meta = _attr_or_key(result_or_record, "rule_metadata")
    if raw_rule_meta is not None and not isinstance(raw_rule_meta, Mapping):
        raise AlertMappingValidationError("rule_metadata must be a mapping when provided")

    from app.core.tenant import extract_record_tenant_id, stamp_tenant_metadata

    norm_tenant = extract_record_tenant_id(normalized_event)
    det_tenant = extract_record_tenant_id(result_or_record)
    if norm_tenant is not None and det_tenant is not None and norm_tenant != det_tenant:
        raise AlertMappingValidationError(
            "Tenant boundary mismatch between NormalizedEvent and DetectionResult"
        )
    resolved_tenant = norm_tenant if norm_tenant is not None else det_tenant
    sanitized_rule_meta = _sanitize_api_json_node(
        dict(raw_rule_meta or {}),
        depth=0,
        max_depth=MAX_DETECTION_JSON_DEPTH,
        scrub_paths=internal_paths,
        sanitize_source_path=True,
    )
    if not isinstance(sanitized_rule_meta, dict):
        sanitized_rule_meta = {}

    raw_expl_data = _attr_or_key(result_or_record, "explanation_data")
    rule_family = derive_rule_family(
        detector_type=detector_type,
        detector_id=detector_id,
        rule_metadata=sanitized_rule_meta,
    )

    raw_title = (
        sanitized_rule_meta.get("title")
        or (raw_expl_data.get("rule_title") if isinstance(raw_expl_data, Mapping) else None)
        or detector_id
    )
    if not isinstance(raw_title, str) or has_unsafe_control_chars(raw_title) or not raw_title.strip():
        raise AlertMappingValidationError("Derived rule title must be a safe non-empty string")
    rule_name = (
        sanitize_detection_api_text(
            raw_title, max_length=MAX_RULE_NAME_LENGTH, scrub_paths=internal_paths
        )
        or detector_id[:MAX_RULE_NAME_LENGTH]
    )
    title = rule_name[:MAX_ALERT_TITLE_LENGTH]

    evidence = _scrub_evidence_items(
        _attr_or_key(result_or_record, "evidence"), scrub_paths=internal_paths
    )
    matched_indicators = _scrub_string_sequence(
        _attr_or_key(result_or_record, "matched_indicators"),
        field_name="matched_indicators",
        max_items=512,
        max_len=256,
        scrub_paths=internal_paths,
    )
    mitre_tactics = _scrub_string_sequence(
        _attr_or_key(result_or_record, "mitre_tactics"),
        field_name="mitre_tactics",
        max_items=64,
        max_len=64,
        scrub_paths=internal_paths,
    )
    mitre_techniques = _scrub_string_sequence(
        _attr_or_key(result_or_record, "mitre_techniques"),
        field_name="mitre_techniques",
        max_items=128,
        max_len=64,
        scrub_paths=internal_paths,
    )

    raw_explanation = _attr_or_key(result_or_record, "explanation")
    clean_explanation: Optional[str] = None
    if raw_explanation is not None:
        if not isinstance(raw_explanation, str) or has_unsafe_control_chars(
            raw_explanation, allow_multiline_tabs=True
        ):
            raise AlertMappingValidationError("explanation must be a safe string when present")
        clean_explanation = (
            sanitize_detection_api_text(
                raw_explanation, max_length=512, include_short_p_flag=True, scrub_paths=internal_paths
            )
            or None
        )

    desc_base = clean_explanation or (
        f"{title} matched on host {host_res.canonical_host} "
        f"(detector={detector_id}, severity={severity})"
    )
    description = sanitize_detection_api_text(
        desc_base,
        max_length=MAX_ALERT_DESCRIPTION_LENGTH,
        include_short_p_flag=True,
        scrub_paths=internal_paths,
    )

    valid_ttl = resolve_alert_dedup_redis_ttl(dedup_window_seconds)
    dedup_bucket = compute_alert_dedup_bucket(event_epoch, dedup_window_seconds=valid_ttl)
    dedup_hash = compute_alert_dedup_hash(
        detector_id=detector_id,
        host=host_res.canonical_host,
        timestamp=event_ts_iso,
        dedup_window_seconds=valid_ttl,
        allow_unknown_sentinel=allow_unknown_sentinel,
        tenant_id=resolved_tenant,
    )
    redis_key = build_alert_dedup_redis_key(dedup_hash)

    is_ml = detector_type in {
        DetectorTypeEnum.ML_CLASSIFICATION,
        DetectorTypeEnum.ML_ANOMALY,
    }
    rule_id = None if is_ml else detector_id[:MAX_RULE_ID_LENGTH]
    model_id = detector_id if is_ml else None

    metadata: Dict[str, Any] = stamp_tenant_metadata(
        {
            "host_source": host_res.source_used,
            "host_conflict_detected": host_res.conflict_detected,
        },
        resolved_tenant,
    )
    if host_res.conflict_detected:
        metadata["host_mismatch"] = {
            "normalized_event": host_res.normalized_host_candidate,
            "source_event_ref": host_res.source_ref_host_candidate,
        }

    return AlertCandidate(
        source_detection_id=source_detection_id,
        detector_id=detector_id,
        detector_type=detector_type,
        detector_version=detector_version,
        rule_id=rule_id,
        model_id=model_id,
        rule_name=rule_name,
        title=title,
        description=description,
        rule_family=rule_family,
        severity=severity,
        confidence=confidence,
        host=host_res.canonical_host,
        host_source=host_res.source_used,
        host_conflict_detected=host_res.conflict_detected,
        event_timestamp=event_ts_iso,
        event_epoch_seconds=event_epoch,
        source_created_at=created_at_iso,
        source_event_id=source_event_id,
        source_event_ref=source_event_ref,
        user=clean_user,
        source_ip=clean_src_ip,
        destination_ip=clean_dst_ip,
        destination_port=dst_port,
        source_type=src_type_enum,
        dedup_hash=dedup_hash,
        dedup_bucket=dedup_bucket,
        dedup_window_seconds=valid_ttl,
        redis_dedup_key=redis_key,
        redis_ttl_seconds=valid_ttl,
        evidence=evidence,
        matched_indicators=matched_indicators,
        mitre_tactics=mitre_tactics,
        mitre_techniques=mitre_techniques,
        explanation=clean_explanation,
        rule_metadata=sanitized_rule_meta,
        metadata=metadata,
        tenant_id=resolved_tenant,
    )


def evaluate_alert_eligibility(
    result_or_record: Any,
    *,
    normalized_event: Any = None,
    min_severity_to_alert: int = DEFAULT_MIN_SEVERITY_TO_ALERT,
    dedup_window_seconds: int = DEFAULT_ALERT_DEDUP_WINDOW_SECONDS,
    strict_host_conflict: bool = False,
    allow_unknown_sentinel: bool = False,
) -> AlertEligibilityDecision:
    """
    Evaluate whether a `DetectionResult` is eligible for Alert generation under
    current security policy without ever deleting/mutating the source `DetectionResult`.
    """
    valid_floor = validate_alert_severity(
        min_severity_to_alert, field_name="min_severity_to_alert"
    )
    if result_or_record is None:
        return AlertEligibilityDecision(
            eligible=False,
            reason="null_detection_result",
            preserve_detection_result=True,
            min_severity_to_alert=valid_floor,
        )

    sev = validate_alert_severity(_attr_or_key(result_or_record, "severity"))
    if sev < valid_floor:
        return AlertEligibilityDecision(
            eligible=False,
            reason="below_min_severity",
            preserve_detection_result=True,
            severity=sev,
            min_severity_to_alert=valid_floor,
        )

    candidate = detection_result_to_alert_candidate(
        result_or_record,
        normalized_event=normalized_event,
        dedup_window_seconds=dedup_window_seconds,
        strict_host_conflict=strict_host_conflict,
        allow_unknown_sentinel=allow_unknown_sentinel,
    )
    return AlertEligibilityDecision(
        eligible=True,
        reason="eligible",
        preserve_detection_result=True,
        severity=candidate.severity,
        min_severity_to_alert=valid_floor,
        host_conflict_detected=candidate.host_conflict_detected,
        candidate=candidate,
    )


def alert_candidate_to_response(
    candidate: AlertCandidate,
    *,
    alert_id: Optional[str] = None,
    incident_id: Optional[str] = None,
    detection_count: int = 1,
    created_at: Optional[str] = None,
    updated_at: Optional[str] = None,
) -> AlertResponse:
    """Construct the canonical Week 7 `AlertResponse` Pydantic DTO from an `AlertCandidate`."""
    resolved_alert_id = _validate_required_uuid_v4(
        alert_id or str(uuid4()), "alert_id"
    )
    created_iso = created_at or candidate.source_created_at
    updated_iso = updated_at or created_iso
    return AlertResponse(
        alert_id=resolved_alert_id,
        detector_id=candidate.detector_id,
        detector_type=candidate.detector_type,
        detector_version=candidate.detector_version,
        rule_name=candidate.rule_name,
        title=candidate.title,
        description=candidate.description,
        rule_family=candidate.rule_family,
        rule_id=candidate.rule_id,
        model_id=candidate.model_id,
        severity=candidate.severity,
        confidence=candidate.confidence,
        status=AlertStatusEnum.OPEN,
        host=candidate.host,
        user=candidate.user,
        source_ip=candidate.source_ip,
        destination_ip=candidate.destination_ip,
        destination_port=candidate.destination_port,
        source_type=candidate.source_type,
        dedup_hash=candidate.dedup_hash,
        dedup_bucket=candidate.dedup_bucket,
        dedup_window_seconds=candidate.dedup_window_seconds,
        detection_count=detection_count,
        first_seen=candidate.event_timestamp,
        last_seen=candidate.event_timestamp,
        incident_id=incident_id,
        assigned_to=None,
        notes=None,
        latest_detection_result_id=candidate.source_detection_id,
        event_ids=[candidate.source_event_id],
        detection_result_ids=[candidate.source_detection_id],
        evidence=list(candidate.evidence),
        matched_indicators=list(candidate.matched_indicators),
        mitre_tactics=list(candidate.mitre_tactics),
        mitre_techniques=list(candidate.mitre_techniques),
        explanation=candidate.explanation,
        metadata=copy.deepcopy(candidate.metadata),
        tenant_id=candidate.tenant_id,
        created_at=created_iso,
        updated_at=updated_iso,
    )


class InMemoryDedupRedisCache:
    """
    Deterministic in-memory Redis cache test double modeling `autosoc:dedup:alert:<hash>`,
    exact TTL expiration, outage failure injection, and stale/evicted cache states.
    """

    def __init__(
        self,
        *,
        available: bool = True,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.available = available
        self._clock = clock
        self._lock = threading.Lock()
        self._entries: Dict[str, Tuple[str, float, int]] = {}
        self.fail_on_next_set: bool = False

    def get_alert_id(self, redis_key: str) -> Optional[str]:
        if not self.available:
            raise ConnectionError("Simulated Redis unavailability on GET")
        now = self._clock()
        with self._lock:
            entry = self._entries.get(redis_key)
            if entry is None:
                return None
            alert_id, expires_at, _ = entry
            if now >= expires_at:
                del self._entries[redis_key]
                return None
            return alert_id

    def set_alert_id(self, redis_key: str, alert_id: str, *, ttl_seconds: int) -> None:
        if not self.available:
            raise ConnectionError("Simulated Redis unavailability on SET")
        if self.fail_on_next_set:
            self.fail_on_next_set = False
            raise RuntimeError("Simulated partial failure during Redis SET EX")
        valid_ttl = resolve_alert_dedup_redis_ttl(ttl_seconds)
        now = self._clock()
        with self._lock:
            self._entries[redis_key] = (alert_id, now + float(valid_ttl), valid_ttl)

    def get_recorded_ttl(self, redis_key: str) -> Optional[int]:
        with self._lock:
            entry = self._entries.get(redis_key)
            return entry[2] if entry is not None else None

    def flush(self) -> None:
        with self._lock:
            self._entries.clear()


class InMemoryDurableAlertStore:
    """
    Thread-safe ACID persistence contract store simulating PostgreSQL `alerts` +
    `alert_detection_links`:
      - `UNIQUE (detection_result_id)` guarantees idempotent replay on retries/concurrency.
      - `UNIQUE (dedup_hash)` guarantees zero duplicate bucket rows even if Redis fails.
      - Explicit rollback restores pre-transaction snapshot on injected persistence errors.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.alerts_by_id: Dict[str, AlertResponse] = {}
        self.alert_id_by_dedup_hash: Dict[str, str] = {}
        self.alert_id_by_detection_id: Dict[str, str] = {}
        self.fail_before_commit_count: int = 0
        self.commit_count: int = 0

    def record_detection_and_upsert_alert(
        self,
        candidate: AlertCandidate,
        *,
        cached_alert_id: Optional[str] = None,
    ) -> Tuple[AlertResponse, bool, bool]:
        with self._lock:
            if self.fail_before_commit_count > 0:
                self.fail_before_commit_count -= 1
                raise SimulatedTransactionError(
                    "Simulated PostgreSQL transaction rollback before commit"
                )

            existing_for_detection = self.alert_id_by_detection_id.get(
                candidate.source_detection_id
            )
            if existing_for_detection is not None and existing_for_detection in self.alerts_by_id:
                stored = self.alerts_by_id[existing_for_detection]
                return stored.model_copy(deep=True), False, True

            # Resolve durable row by DB unique dedup_hash (cached_alert_id is treated strictly
            # as an optimization hint, never overriding DB truth if stale/missing).
            target_id = self.alert_id_by_dedup_hash.get(candidate.dedup_hash)
            if target_id is None and cached_alert_id and cached_alert_id in self.alerts_by_id:
                candidate_existing = self.alerts_by_id[cached_alert_id]
                if candidate_existing.dedup_hash == candidate.dedup_hash:
                    target_id = cached_alert_id

            if target_id is not None and target_id in self.alerts_by_id:
                current = self.alerts_by_id[target_id]
                merged_events = _merge_ordered_unique_strings(
                    current.event_ids,
                    [candidate.source_event_id],
                    max_items=MAX_LINKED_EVENT_IDS_PER_ALERT,
                )
                merged_detections = _merge_ordered_unique_strings(
                    current.detection_result_ids,
                    [candidate.source_detection_id],
                    max_items=MAX_LINKED_DETECTIONS_PER_ALERT,
                )
                merged_tactics = _merge_ordered_unique_strings(
                    current.mitre_tactics, candidate.mitre_tactics, max_items=64
                )
                merged_techs = _merge_ordered_unique_strings(
                    current.mitre_techniques, candidate.mitre_techniques, max_items=128
                )
                merged_indicators = _merge_ordered_unique_strings(
                    current.matched_indicators, candidate.matched_indicators, max_items=512
                )
                seen_ev_keys = {
                    (ev.field, str(ev.value), ev.indicator) for ev in current.evidence
                }
                merged_evidence = list(current.evidence)
                for ev in candidate.evidence:
                    key = (ev.field, str(ev.value), ev.indicator)
                    if key not in seen_ev_keys and len(merged_evidence) < MAX_ALERT_EVIDENCE_ITEMS:
                        seen_ev_keys.add(key)
                        merged_evidence.append(ev)

                new_first_seen = select_utc_timestamp_bound(
                    current.first_seen, candidate.event_timestamp, pick_max=False
                )
                new_last_seen = select_utc_timestamp_bound(
                    current.last_seen, candidate.event_timestamp, pick_max=True
                )
                new_updated_at = select_utc_timestamp_bound(
                    current.updated_at, candidate.source_created_at, pick_max=True
                )
                # Verified severity scale: larger integer means higher severity (max aggregation)
                new_severity = max(current.severity, candidate.severity)
                new_confidence = max(current.confidence, candidate.confidence)

                updated = current.model_copy(
                    deep=True,
                    update={
                        "detection_count": current.detection_count + 1,
                        "severity": new_severity,
                        "confidence": new_confidence,
                        "first_seen": new_first_seen,
                        "last_seen": new_last_seen,
                        "latest_detection_result_id": candidate.source_detection_id,
                        "event_ids": merged_events,
                        "detection_result_ids": merged_detections,
                        "evidence": merged_evidence,
                        "mitre_tactics": merged_tactics,
                        "mitre_techniques": merged_techs,
                        "matched_indicators": merged_indicators,
                        "updated_at": new_updated_at,
                    },
                )
                self.alerts_by_id[target_id] = updated
                self.alert_id_by_detection_id[candidate.source_detection_id] = target_id
                self.commit_count += 1
                return updated.model_copy(deep=True), False, False

            created = alert_candidate_to_response(candidate)
            self.alerts_by_id[created.alert_id] = created
            self.alert_id_by_dedup_hash[candidate.dedup_hash] = created.alert_id
            self.alert_id_by_detection_id[candidate.source_detection_id] = created.alert_id
            self.commit_count += 1
            return created.model_copy(deep=True), True, False


class AlertDeduplicationCoordinator:
    """
    Coordinates Week 7 Day 44–45 Detection-to-Alert mapping, Redis fast-path caching,
    and durable PostgreSQL-first replay idempotency.
    """

    def __init__(
        self,
        *,
        store: AlertPersistenceStoreProtocol,
        cache: Optional[AlertDedupCacheProtocol] = None,
        min_severity_to_alert: int = DEFAULT_MIN_SEVERITY_TO_ALERT,
        dedup_window_seconds: int = DEFAULT_ALERT_DEDUP_WINDOW_SECONDS,
        strict_host_conflict: bool = False,
    ) -> None:
        self._store = store
        self._cache = cache
        self._min_severity = validate_alert_severity(
            min_severity_to_alert, field_name="min_severity_to_alert"
        )
        self._window = resolve_alert_dedup_redis_ttl(dedup_window_seconds)
        self._strict_host_conflict = strict_host_conflict

    def process_detection(
        self,
        result_or_record: Any,
        *,
        normalized_event: Any = None,
        min_severity_override: Optional[int] = None,
    ) -> AlertProcessingOutcome:
        decision = evaluate_alert_eligibility(
            result_or_record,
            normalized_event=normalized_event,
            min_severity_to_alert=(
                min_severity_override
                if min_severity_override is not None
                else self._min_severity
            ),
            dedup_window_seconds=self._window,
            strict_host_conflict=self._strict_host_conflict,
        )
        if not decision.eligible or decision.candidate is None:
            return AlertProcessingOutcome(
                alert=None,
                eligible=False,
                eligibility_reason=decision.reason,
                outcome_status="skipped_ineligible",
                created_new=False,
                incremented_count=False,
                idempotent_replay=False,
                cache_hit=False,
                redis_unavailable=False,
                repaired_stale_cache=False,
                warmed_cache=False,
            )

        candidate = decision.candidate
        cached_alert_id: Optional[str] = None
        cache_hit = False
        redis_unavailable = False
        if self._cache is not None:
            try:
                cached_alert_id = self._cache.get_alert_id(candidate.redis_dedup_key)
                cache_hit = cached_alert_id is not None
            except Exception:
                redis_unavailable = True

        alert, created_new, idempotent_replay = self._store.record_detection_and_upsert_alert(
            candidate, cached_alert_id=cached_alert_id
        )

        # If Redis pointed to a missing DB row, created_new will be True (or target changed) -> repair cache!
        repaired_stale_cache = bool(
            cache_hit and cached_alert_id is not None and cached_alert_id != alert.alert_id
        )

        warmed_cache = False
        if self._cache is not None and (not cache_hit or repaired_stale_cache):
            try:
                self._cache.set_alert_id(
                    candidate.redis_dedup_key,
                    alert.alert_id,
                    ttl_seconds=candidate.redis_ttl_seconds,
                )
                warmed_cache = True
            except Exception:
                redis_unavailable = True

        if idempotent_replay:
            status = "idempotent_replay"
        elif created_new:
            status = "created"
        else:
            status = "deduplicated"

        return AlertProcessingOutcome(
            alert=alert,
            eligible=True,
            eligibility_reason="eligible",
            outcome_status=status,
            created_new=created_new,
            incremented_count=(not created_new and not idempotent_replay),
            idempotent_replay=idempotent_replay,
            cache_hit=cache_hit,
            redis_unavailable=redis_unavailable,
            repaired_stale_cache=repaired_stale_cache,
            warmed_cache=warmed_cache,
        )

    async def process_detection_async(
        self,
        result_or_record: Any,
        *,
        normalized_event: Any = None,
        min_severity_override: Optional[int] = None,
    ) -> AlertProcessingOutcome:
        return await asyncio.to_thread(
            self.process_detection,
            result_or_record,
            normalized_event=normalized_event,
            min_severity_override=min_severity_override,
        )


__all__ = [
    "AlertCandidate",
    "AlertDedupCacheProtocol",
    "AlertDeduplicationCoordinator",
    "AlertEligibilityDecision",
    "AlertHostConflictError",
    "AlertMappingValidationError",
    "AlertPersistenceStoreProtocol",
    "AlertProcessingOutcome",
    "DEFAULT_MIN_SEVERITY_TO_ALERT",
    "HostResolutionResult",
    "InMemoryDedupRedisCache",
    "InMemoryDurableAlertStore",
    "MAX_ALERT_EVIDENCE_ITEMS",
    "MAX_LINKED_DETECTIONS_PER_ALERT",
    "MAX_LINKED_EVENT_IDS_PER_ALERT",
    "SEVERITY_LEVEL_LABELS",
    "SimulatedTransactionError",
    "alert_candidate_to_response",
    "detection_result_to_alert_candidate",
    "evaluate_alert_eligibility",
    "resolve_alert_source_host",
    "validate_alert_severity",
]
