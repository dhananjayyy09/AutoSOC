"""
AutoSOC — Phase 3 Week 8 Day 55: IOC Lifecycle Evaluation, Multi-Source Conflict
Handling, Duplicate Intelligence Preservation & Adversarial Input Controls.

Reuses shared sanitization and forbidden-key helpers (`app.core.threat_sanitization` /
`app.threat_intelligence._security_utils`) and canonical IOC contracts
(`app.threat_intelligence.knowledge_contracts`) without inventing source-priority rules
or overwriting conflicting intelligence.
"""

from __future__ import annotations

from enum import Enum
import hashlib
import math
from typing import Any, Dict, FrozenSet, List, Optional, Sequence, Tuple, Union

from app.core.logging import sanitize_log_text
from app.core.threat_sanitization import (
    UntrustedTextFlags,
    evaluate_retrieved_chunk_operational_eligibility,
    find_forbidden_knowledge_key,
    normalize_tag_list,
    normalize_utc_timestamp_strict,
    sanitize_untrusted_threat_text,
    utc_now_canonical_iso,
    validate_http_reference_url,
)
from app.events.schemas import PYDANTIC_V2, BaseModel, Field
from app.events.validation import ValidationErrorCategory, ValidationIssue, has_unsafe_control_chars
from app.mitre.contracts import normalize_mitre_technique_id
from app.threat_intelligence.knowledge_contracts import (
    APPROVED_TI_SOURCE_BY_ID,
    CanonicalIOCRecord,
    IOCSourceProvenance,
    IOCTypeEnum,
    ThreatIntelSourceCategoryEnum,
    ThreatIntelTrustTierEnum,
    compute_canonical_ioc_id,
    normalize_ioc_value,
)
from app.threat_intelligence.schemas import ObservableClassificationEnum, ObservableVerdictEnum

if PYDANTIC_V2:
    from pydantic import ConfigDict, field_validator

MAX_OBSERVATIONS_PER_IOC = 64
MAX_REGISTRY_BATCH_RECORDS = 1000
MAX_OBS_TEXT_LENGTH = 2048


class LifecycleStateEnum(str, Enum):
    """Explicit temporal and revocation lifecycle states for TI & knowledge records."""

    ACTIVE = "active"
    EXPIRED = "expired"
    REVOKED = "revoked"
    EXPIRED_AND_REVOKED = "expired_and_revoked"
    MISSING_EXPIRATION_METADATA = "missing_expiration_metadata"
    MISSING_REVOCATION_METADATA = "missing_revocation_metadata"
    MISSING_LIFECYCLE_METADATA = "missing_lifecycle_metadata"
    INVALID_TIMESTAMPS = "invalid_timestamps"
    CONFLICTING_LIFECYCLE_STATE = "conflicting_lifecycle_state"


class TrustClassificationEnum(str, Enum):
    """Trust posture derived strictly from `is_untrusted_data` without conflating lifecycle."""

    UNTRUSTED_EXTERNAL = "untrusted_external"
    UNKNOWN_TRUST = "unknown_trust"
    TRUST_FLAG_FALSE = "trust_flag_false"


class MultiSourceAgreementEnum(str, Enum):
    """Multi-source consensus disposition without invented source-priority rules."""

    SINGLE_SOURCE = "single_source"
    UNANIMOUS_AGREEMENT = "unanimous_agreement"
    CONFLICTING = "conflicting"
    NO_ACTIVE_SOURCES = "no_active_sources"


class ConflictKindEnum(str, Enum):
    """Explicit axes along which TI sources can disagree."""

    VERDICT_CONFLICT = "verdict_conflict"
    CONFIDENCE_CONFLICT = "confidence_conflict"
    SEVERITY_CONFLICT = "severity_conflict"
    LIFECYCLE_CONFLICT = "lifecycle_conflict"
    CLASSIFICATION_CONFLICT = "classification_conflict"
    MITRE_MAPPING_CONFLICT = "mitre_mapping_conflict"


class LifecycleEvaluationResult(BaseModel):
    """Deterministic lifecycle audit preserving unknown `is_expired`/`revoked` faithfully."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    lifecycle_state: LifecycleStateEnum
    is_lifecycle_active: bool
    is_historical: bool
    is_expired: Optional[bool] = None
    revoked: Optional[bool] = None
    expires_at: Optional[str] = None
    reference_now_iso: str
    timestamp_valid: bool = True
    reasons: List[str] = Field(default_factory=list)


class TrustClassificationSummary(BaseModel):
    """Independent trust labeling that never drops a record solely because `is_untrusted_data` is False."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    is_untrusted_data: Optional[bool] = None
    trust_classification: TrustClassificationEnum
    trust_label: str
    requires_provenance_verification: bool = True
    excluded_by_trust_flag: bool = False
    untrusted_data_flags: UntrustedTextFlags = Field(default_factory=UntrustedTextFlags)


class IOCSourceObservation(BaseModel):
    """Immutable per-source observation retaining source timestamps, provenance, lifecycle, and trust."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    observation_id: str = Field(min_length=16, max_length=80)
    ioc_id: str = Field(min_length=1, max_length=64)
    ioc_type: IOCTypeEnum
    canonical_value: str = Field(min_length=1, max_length=2048)
    original_value: str = Field(min_length=1, max_length=2048)
    source_id: str = Field(min_length=1, max_length=64)
    source_name: str = Field(min_length=1, max_length=128)
    verdict: ObservableVerdictEnum = ObservableVerdictEnum.UNKNOWN
    confidence: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    severity: Optional[int] = Field(default=None, ge=1, le=5)
    classification: Optional[ObservableClassificationEnum] = None
    ip_version: Optional[int] = None
    is_private_or_reserved: Optional[bool] = None
    reserved_guard_applied: bool = False
    is_synthetic_fixture: bool = False
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None
    expires_at: Optional[str] = None
    is_expired: Optional[bool] = None
    revoked: Optional[bool] = None
    is_untrusted_data: Optional[bool] = None
    related_mitre_techniques: List[str] = Field(default_factory=list, max_length=32)
    tags: List[str] = Field(default_factory=list, max_length=32)
    description: Optional[str] = Field(default=None, max_length=MAX_OBS_TEXT_LENGTH)
    evidence_summary: Optional[str] = Field(default=None, max_length=512)
    provenance: IOCSourceProvenance
    lifecycle: LifecycleEvaluationResult
    trust: TrustClassificationSummary
    duplicate_count: int = Field(default=1, ge=1)
    duplicate_evidence_hashes: List[str] = Field(default_factory=list)
    validation_warnings: List[ValidationIssue] = Field(default_factory=list)


class QuarantinedObservationError(BaseModel):
    """Secret-scrubbed quarantine record emitted when an observation fails validation."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    record_index: int = Field(ge=0)
    source_id: Optional[str] = Field(default=None, max_length=64)
    value_preview: Optional[str] = Field(default=None, max_length=64)
    reason: str = Field(min_length=1, max_length=320)


class ObservationBatchIngestionReport(BaseModel):
    """Structured batch ingestion outcome isolating invalid records without dropping valid ones."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    submitted_count: int = Field(ge=0)
    accepted_count: int = Field(ge=0)
    exact_duplicate_count: int = Field(ge=0)
    quarantined_count: int = Field(ge=0)
    accepted_observations: List[IOCSourceObservation] = Field(default_factory=list)
    quarantined_records: List[QuarantinedObservationError] = Field(default_factory=list)


class SourceConflictDetail(BaseModel):
    """Explicit description of disagreement across preserved per-source observations."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    conflict_kind: ConflictKindEnum
    summary: str = Field(min_length=1, max_length=512)
    per_source_values: Dict[str, Any] = Field(default_factory=dict)


class MultiSourceIOCAssessment(BaseModel):
    """Full multi-source consensus vs conflict report for a single canonical IOC."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    ioc_id: str
    ioc_type: IOCTypeEnum
    canonical_value: str
    agreement_status: MultiSourceAgreementEnum
    has_conflict: bool
    has_operational_conflict: bool
    conflicts: List[SourceConflictDetail] = Field(default_factory=list)
    effective_verdict: ObservableVerdictEnum = ObservableVerdictEnum.UNKNOWN
    effective_confidence: Optional[float] = None
    confidence_range: Optional[Tuple[float, float]] = None
    effective_severity: Optional[int] = None
    is_lifecycle_active: bool = False
    is_historical: bool = False
    is_operationally_eligible: bool = False
    eligibility_reasons: List[str] = Field(default_factory=list)
    source_ids: List[str] = Field(default_factory=list)
    active_observation_ids: List[str] = Field(default_factory=list)
    historical_or_incomplete_observation_ids: List[str] = Field(default_factory=list)
    observations: List[IOCSourceObservation] = Field(default_factory=list)
    trust_classifications: List[TrustClassificationEnum] = Field(default_factory=list)


def _validate_strict_optional_bool(value: Any, *, field_name: str) -> Optional[bool]:
    if value is None:
        return None
    if not isinstance(value, bool):
        raise ValueError(f"{field_name} must be an explicit boolean or None")
    return value


def classify_trust_metadata(
    is_untrusted_data: Any,
    flags: Optional[UntrustedTextFlags] = None,
) -> TrustClassificationSummary:
    """
    Classify `is_untrusted_data` strictly as a trust posture without treating it as
    expiration or revocation, and without excluding records solely because it is False.
    """
    validated = _validate_strict_optional_bool(
        is_untrusted_data, field_name="is_untrusted_data"
    )
    resolved_flags = flags if flags is not None else UntrustedTextFlags(
        is_untrusted_data=(validated is not False)
    )
    if validated is True:
        return TrustClassificationSummary(
            is_untrusted_data=True,
            trust_classification=TrustClassificationEnum.UNTRUSTED_EXTERNAL,
            trust_label="Untrusted external intelligence (passive data only; not auto-trusted)",
            requires_provenance_verification=True,
            excluded_by_trust_flag=False,
            untrusted_data_flags=resolved_flags,
        )
    if validated is False:
        return TrustClassificationSummary(
            is_untrusted_data=False,
            trust_classification=TrustClassificationEnum.TRUST_FLAG_FALSE,
            trust_label="Trust flag explicitly False (retained for analysis; requires provenance review)",
            requires_provenance_verification=True,
            excluded_by_trust_flag=False,
            untrusted_data_flags=resolved_flags,
        )
    return TrustClassificationSummary(
        is_untrusted_data=None,
        trust_classification=TrustClassificationEnum.UNKNOWN_TRUST,
        trust_label="Unknown trust classification (is_untrusted_data missing/None)",
        requires_provenance_verification=True,
        excluded_by_trust_flag=False,
        untrusted_data_flags=resolved_flags,
    )


def evaluate_ioc_observation_lifecycle(
    *,
    first_seen: Any = None,
    last_seen: Any = None,
    expires_at: Any = None,
    is_expired: Any = None,
    revoked: Any = None,
    reference_now_iso: Optional[str] = None,
) -> LifecycleEvaluationResult:
    """
    Deterministically evaluate lifecycle validity, preserving missing `None` metadata
    and refusing to classify incomplete, conflicting, or invalid-timestamp records as active.
    """
    reasons: List[str] = []
    ref_now = normalize_utc_timestamp_strict(
        reference_now_iso or utc_now_canonical_iso(), field_name="reference_now_iso"
    )

    try:
        parsed_expired = _validate_strict_optional_bool(is_expired, field_name="is_expired")
        parsed_revoked = _validate_strict_optional_bool(revoked, field_name="revoked")
    except ValueError as exc:
        return LifecycleEvaluationResult(
            lifecycle_state=LifecycleStateEnum.CONFLICTING_LIFECYCLE_STATE,
            is_lifecycle_active=False,
            is_historical=False,
            is_expired=None,
            revoked=None,
            expires_at=None,
            reference_now_iso=ref_now,
            timestamp_valid=False,
            reasons=[sanitize_log_text(str(exc), max_length=256)],
        )

    norm_first: Optional[str] = None
    norm_last: Optional[str] = None
    norm_expires: Optional[str] = None
    ts_errors: List[str] = []

    for label, raw_ts in (
        ("first_seen", first_seen),
        ("last_seen", last_seen),
        ("expires_at", expires_at),
    ):
        if raw_ts is None:
            continue
        try:
            canon_ts = normalize_utc_timestamp_strict(raw_ts, field_name=label)
            if label == "first_seen":
                norm_first = canon_ts
            elif label == "last_seen":
                norm_last = canon_ts
            else:
                norm_expires = canon_ts
        except Exception as exc:
            ts_errors.append(sanitize_log_text(f"{label}: {exc}", max_length=160))

    if ts_errors:
        return LifecycleEvaluationResult(
            lifecycle_state=LifecycleStateEnum.INVALID_TIMESTAMPS,
            is_lifecycle_active=False,
            is_historical=False,
            is_expired=parsed_expired,
            revoked=parsed_revoked,
            expires_at=None,
            reference_now_iso=ref_now,
            timestamp_valid=False,
            reasons=ts_errors,
        )

    if norm_first is not None and norm_last is not None and norm_last < norm_first:
        return LifecycleEvaluationResult(
            lifecycle_state=LifecycleStateEnum.INVALID_TIMESTAMPS,
            is_lifecycle_active=False,
            is_historical=False,
            is_expired=parsed_expired,
            revoked=parsed_revoked,
            expires_at=norm_expires,
            reference_now_iso=ref_now,
            timestamp_valid=False,
            reasons=["last_seen cannot precede first_seen"],
        )

    if norm_first is not None and norm_expires is not None and norm_expires < norm_first:
        return LifecycleEvaluationResult(
            lifecycle_state=LifecycleStateEnum.INVALID_TIMESTAMPS,
            is_lifecycle_active=False,
            is_historical=False,
            is_expired=parsed_expired,
            revoked=parsed_revoked,
            expires_at=norm_expires,
            reference_now_iso=ref_now,
            timestamp_valid=False,
            reasons=["expires_at cannot precede first_seen"],
        )

    derived_expired: Optional[bool] = (
        (norm_expires <= ref_now) if norm_expires is not None else None
    )

    if norm_expires is not None and parsed_expired is False and derived_expired is True:
        reasons.append(
            f"Conflicting expiration state: expires_at ({norm_expires}) <= reference time ({ref_now}) contradicts is_expired=False"
        )
        return LifecycleEvaluationResult(
            lifecycle_state=LifecycleStateEnum.CONFLICTING_LIFECYCLE_STATE,
            is_lifecycle_active=False,
            is_historical=True,
            is_expired=True,
            revoked=parsed_revoked,
            expires_at=norm_expires,
            reference_now_iso=ref_now,
            timestamp_valid=True,
            reasons=reasons,
        )

    if norm_expires is not None and parsed_expired is True and derived_expired is False:
        reasons.append(
            f"Explicit is_expired=True overrides future expires_at ({norm_expires}); treated as expired/historical"
        )

    effective_expired: Optional[bool] = (
        True if parsed_expired is True or derived_expired is True else parsed_expired
    )

    if effective_expired is True and parsed_revoked is True:
        reasons.append("Indicator is both expired and revoked; excluded from active operational use")
        return LifecycleEvaluationResult(
            lifecycle_state=LifecycleStateEnum.EXPIRED_AND_REVOKED,
            is_lifecycle_active=False,
            is_historical=True,
            is_expired=True,
            revoked=True,
            expires_at=norm_expires,
            reference_now_iso=ref_now,
            timestamp_valid=True,
            reasons=reasons,
        )

    if effective_expired is True:
        reasons.append("Indicator expired; retained strictly as historical evidence")
        return LifecycleEvaluationResult(
            lifecycle_state=LifecycleStateEnum.EXPIRED,
            is_lifecycle_active=False,
            is_historical=True,
            is_expired=True,
            revoked=parsed_revoked,
            expires_at=norm_expires,
            reference_now_iso=ref_now,
            timestamp_valid=True,
            reasons=reasons,
        )

    if parsed_revoked is True:
        reasons.append("Indicator/knowledge entry revoked; retained strictly as historical evidence")
        return LifecycleEvaluationResult(
            lifecycle_state=LifecycleStateEnum.REVOKED,
            is_lifecycle_active=False,
            is_historical=True,
            is_expired=effective_expired,
            revoked=True,
            expires_at=norm_expires,
            reference_now_iso=ref_now,
            timestamp_valid=True,
            reasons=reasons,
        )

    if effective_expired is None and parsed_revoked is None:
        reasons.append("Missing both expiration (is_expired/expires_at) and revocation (revoked) metadata")
        return LifecycleEvaluationResult(
            lifecycle_state=LifecycleStateEnum.MISSING_LIFECYCLE_METADATA,
            is_lifecycle_active=False,
            is_historical=False,
            is_expired=None,
            revoked=None,
            expires_at=norm_expires,
            reference_now_iso=ref_now,
            timestamp_valid=True,
            reasons=reasons,
        )

    if effective_expired is None:
        reasons.append("Missing expiration metadata (is_expired is None and no expired TTL)")
        return LifecycleEvaluationResult(
            lifecycle_state=LifecycleStateEnum.MISSING_EXPIRATION_METADATA,
            is_lifecycle_active=False,
            is_historical=False,
            is_expired=None,
            revoked=parsed_revoked,
            expires_at=norm_expires,
            reference_now_iso=ref_now,
            timestamp_valid=True,
            reasons=reasons,
        )

    if parsed_revoked is None:
        reasons.append("Missing revocation metadata (revoked is None); not classified active")
        return LifecycleEvaluationResult(
            lifecycle_state=LifecycleStateEnum.MISSING_REVOCATION_METADATA,
            is_lifecycle_active=False,
            is_historical=False,
            is_expired=effective_expired,
            revoked=None,
            expires_at=norm_expires,
            reference_now_iso=ref_now,
            timestamp_valid=True,
            reasons=reasons,
        )

    return LifecycleEvaluationResult(
        lifecycle_state=LifecycleStateEnum.ACTIVE,
        is_lifecycle_active=True,
        is_historical=False,
        is_expired=False,
        revoked=False,
        expires_at=norm_expires,
        reference_now_iso=ref_now,
        timestamp_valid=True,
        reasons=["Explicitly non-expired and non-revoked with valid timestamps"],
    )


def _compute_observation_id(
    *,
    source_id: str,
    ioc_id: str,
    verdict: str,
    first_seen: Optional[str],
    last_seen: Optional[str],
    expires_at: Optional[str],
    evidence_hash: str,
    external_record_id: Optional[str],
) -> str:
    seed = "|".join(
        [
            source_id,
            ioc_id,
            verdict,
            first_seen or "",
            last_seen or "",
            expires_at or "",
            evidence_hash,
            external_record_id or "",
        ]
    )
    digest = hashlib.sha256(seed.encode("utf-8")).hexdigest()
    return f"obs_{digest[:28]}"


def evaluate_observation_operational_eligibility(
    obs: IOCSourceObservation,
) -> Tuple[bool, Optional[str]]:
    """
    Shared authoritative operational eligibility evaluation delegating to
    `evaluate_retrieved_chunk_operational_eligibility`:
      is_expired == False AND revoked == False AND is_untrusted_data == False
      AND valid lifecycle timestamps AND non-empty attribution.
    """
    if not obs.lifecycle.is_lifecycle_active:
        reason = "; ".join(obs.lifecycle.reasons) or "IOC lifecycle state is not active"
        return False, reason
    return evaluate_retrieved_chunk_operational_eligibility(
        is_expired=obs.lifecycle.is_expired,
        revoked=obs.lifecycle.revoked,
        is_untrusted_data=obs.is_untrusted_data,
        source_id=obs.source_id,
        collected_at=obs.provenance.ingested_at,
    )


def _observation_from_canonical(
    canon: CanonicalIOCRecord,
    *,
    reference_now_iso: Optional[str] = None,
) -> IOCSourceObservation:
    """Adapt an existing `CanonicalIOCRecord` preserving explicit vs missing expiry & revocation."""
    # Preserve unknown expiration if CanonicalIOCRecord lacked `expires_at`
    raw_is_expired: Optional[bool] = (
        canon.is_expired if canon.expires_at is not None else None
    )
    # Strictly preserve revocation metadata without inferring False from `expires_at`
    raw_revoked: Optional[bool] = _validate_strict_optional_bool(
        getattr(canon, "revoked", None), field_name="revoked"
    )

    lifecycle = evaluate_ioc_observation_lifecycle(
        first_seen=canon.first_seen,
        last_seen=canon.last_seen,
        expires_at=canon.expires_at,
        is_expired=raw_is_expired,
        revoked=raw_revoked,
        reference_now_iso=reference_now_iso,
    )
    trust = classify_trust_metadata(
        canon.untrusted_data_flags.is_untrusted_data,
        flags=canon.untrusted_data_flags,
    )
    prov = canon.provenance[0]
    obs_id = _compute_observation_id(
        source_id=canon.source_id,
        ioc_id=canon.ioc_id,
        verdict=canon.verdict.value,
        first_seen=canon.first_seen,
        last_seen=canon.last_seen,
        expires_at=canon.expires_at,
        evidence_hash=prov.evidence_hash,
        external_record_id=prov.external_record_id,
    )
    return IOCSourceObservation(
        observation_id=obs_id,
        ioc_id=canon.ioc_id,
        ioc_type=canon.ioc_type,
        canonical_value=canon.canonical_value,
        original_value=canon.original_values[0],
        source_id=canon.source_id,
        source_name=prov.source_name,
        verdict=canon.verdict,
        confidence=canon.confidence,
        severity=canon.severity,
        classification=canon.classification,
        ip_version=canon.ip_version,
        is_private_or_reserved=canon.is_private_or_reserved,
        reserved_guard_applied=canon.reserved_guard_applied,
        is_synthetic_fixture=canon.is_synthetic_fixture,
        first_seen=canon.first_seen,
        last_seen=canon.last_seen,
        expires_at=canon.expires_at,
        is_expired=lifecycle.is_expired,
        revoked=lifecycle.revoked,
        is_untrusted_data=trust.is_untrusted_data,
        related_mitre_techniques=list(canon.related_mitre_techniques),
        tags=list(canon.tags),
        description=canon.description,
        evidence_summary=canon.evidence_summary,
        provenance=prov,
        lifecycle=lifecycle,
        trust=trust,
        duplicate_evidence_hashes=[prov.evidence_hash],
        validation_warnings=list(canon.validation_warnings),
    )


def build_ioc_source_observation(
    raw_input: Union[CanonicalIOCRecord, IOCSourceObservation, Dict[str, Any]],
    *,
    reference_now_iso: Optional[str] = None,
    ingested_at: Optional[str] = None,
    known_mitre_techniques: Optional[FrozenSet[str]] = None,
    reject_unknown_mitre: bool = False,
) -> IOCSourceObservation:
    """
    Build a validated `IOCSourceObservation` from a raw dict or `CanonicalIOCRecord`:
      - Rejects all FORBIDDEN_KNOWLEDGE_PAYLOAD_KEYS recursively via shared helper.
      - Preserves missing (`None`) `is_expired`, `revoked`, and `is_untrusted_data`.
      - Enforces canonical IOC normalization, private-IP safety, MITRE ID validation,
        secret scrubbing, and HTML/prompt-injection neutralization.
    """
    if isinstance(raw_input, IOCSourceObservation):
        return raw_input
    if isinstance(raw_input, CanonicalIOCRecord):
        return _observation_from_canonical(raw_input, reference_now_iso=reference_now_iso)
    if not isinstance(raw_input, dict):
        raise ValueError("Observation input must be a dict, CanonicalIOCRecord, or IOCSourceObservation")

    bad_key = find_forbidden_knowledge_key(raw_input)
    if bad_key is not None:
        raise ValueError(f"Forbidden raw telemetry or credential key in observation: {bad_key!r}")

    source_raw = raw_input.get("source_id")
    if not isinstance(source_raw, str) or not source_raw.strip():
        raise ValueError("Observation source_id must be a non-empty string")
    source_id = source_raw.strip().lower()
    if has_unsafe_control_chars(source_id) or any(ch.isspace() for ch in source_id):
        raise ValueError("Observation source_id contains unsafe characters or whitespace")

    src_spec = APPROVED_TI_SOURCE_BY_ID.get(source_id)
    source_name_raw = raw_input.get("source_name")
    source_name = (
        sanitize_untrusted_threat_text(source_name_raw, field_name="source_name", max_length=128)[0]
        if isinstance(source_name_raw, str) and source_name_raw.strip()
        else (src_spec.source_name if src_spec else source_id)
    )

    ioc_type, canonical_value, classification, extra_ctx = normalize_ioc_value(
        raw_input.get("ioc_type"), raw_input.get("value")
    )
    original_value = str(raw_input.get("value", "")).strip()

    now_iso = normalize_utc_timestamp_strict(
        ingested_at or utc_now_canonical_iso(), field_name="ingested_at"
    )
    lifecycle = evaluate_ioc_observation_lifecycle(
        first_seen=raw_input.get("first_seen"),
        last_seen=raw_input.get("last_seen"),
        expires_at=raw_input.get("expires_at"),
        is_expired=raw_input.get("is_expired"),
        revoked=raw_input.get("revoked"),
        reference_now_iso=reference_now_iso or now_iso,
    )
    if not lifecycle.timestamp_valid:
        raise ValueError("; ".join(lifecycle.reasons) or "Invalid lifecycle timestamps")

    verdict = ObservableVerdictEnum.UNKNOWN
    if raw_input.get("verdict") is not None:
        verdict = ObservableVerdictEnum(str(raw_input["verdict"]).strip().lower())

    confidence: Optional[float] = None
    if raw_input.get("confidence") is not None:
        raw_conf = raw_input["confidence"]
        if isinstance(raw_conf, bool) or not isinstance(raw_conf, (int, float)):
            raise ValueError("confidence must be finite float in [0.0, 1.0]")
        fconf = float(raw_conf)
        if not math.isfinite(fconf) or fconf < 0.0 or fconf > 1.0:
            raise ValueError("confidence must be within [0.0, 1.0]")
        confidence = round(fconf, 4)

    severity: Optional[int] = None
    if raw_input.get("severity") is not None:
        raw_sev = raw_input["severity"]
        if isinstance(raw_sev, bool) or not isinstance(raw_sev, int):
            raise ValueError("severity must be integer in [1, 5]")
        if raw_sev < 1 or raw_sev > 5:
            raise ValueError("severity must be between 1 and 5")
        severity = raw_sev

    warnings: List[ValidationIssue] = []
    text_flags = UntrustedTextFlags(is_untrusted_data=raw_input.get("is_untrusted_data") is not False)

    desc_clean: Optional[str] = None
    if isinstance(raw_input.get("description"), str) and raw_input["description"].strip():
        desc_clean, dflags = sanitize_untrusted_threat_text(
            raw_input["description"],
            field_name="description",
            max_length=MAX_OBS_TEXT_LENGTH,
            allow_empty=True,
        )
        text_flags = UntrustedTextFlags(
            is_untrusted_data=(raw_input.get("is_untrusted_data") is not False),
            html_tags_stripped=text_flags.html_tags_stripped or dflags.html_tags_stripped,
            script_content_stripped=text_flags.script_content_stripped or dflags.script_content_stripped,
            control_chars_stripped=text_flags.control_chars_stripped or dflags.control_chars_stripped,
            secret_redacted=text_flags.secret_redacted or dflags.secret_redacted,
            prompt_injection_detected=text_flags.prompt_injection_detected or dflags.prompt_injection_detected,
            injection_indicators=sorted(set(text_flags.injection_indicators) | set(dflags.injection_indicators)),
        )
        desc_clean = desc_clean or None

    ev_clean: Optional[str] = None
    if isinstance(raw_input.get("evidence_summary"), str) and raw_input["evidence_summary"].strip():
        ev_clean, eflags = sanitize_untrusted_threat_text(
            raw_input["evidence_summary"],
            field_name="evidence_summary",
            max_length=512,
            allow_empty=True,
        )
        text_flags = UntrustedTextFlags(
            is_untrusted_data=(raw_input.get("is_untrusted_data") is not False),
            html_tags_stripped=text_flags.html_tags_stripped or eflags.html_tags_stripped,
            script_content_stripped=text_flags.script_content_stripped or eflags.script_content_stripped,
            control_chars_stripped=text_flags.control_chars_stripped or eflags.control_chars_stripped,
            secret_redacted=text_flags.secret_redacted or eflags.secret_redacted,
            prompt_injection_detected=text_flags.prompt_injection_detected or eflags.prompt_injection_detected,
            injection_indicators=sorted(set(text_flags.injection_indicators) | set(eflags.injection_indicators)),
        )
        ev_clean = ev_clean or None

    trust = classify_trust_metadata(raw_input.get("is_untrusted_data"), flags=text_flags)

    is_priv = extra_ctx.get("is_private_or_reserved")
    reserved_guard = False
    allow_priv = bool(raw_input.get("allow_private_ip_malicious", False))
    if (
        ioc_type == IOCTypeEnum.IP
        and is_priv is True
        and verdict in (ObservableVerdictEnum.MALICIOUS, ObservableVerdictEnum.SUSPICIOUS)
        and not allow_priv
    ):
        verdict = ObservableVerdictEnum.UNKNOWN
        confidence = None
        severity = None
        reserved_guard = True
        warnings.append(
            ValidationIssue(
                category=ValidationErrorCategory.INVALID_METADATA,
                field="value",
                message=f"Private/reserved IP '{canonical_value}' conservatively downgraded to 'unknown'",
                severity="warning",
            )
        )

    ref_url = validate_http_reference_url(raw_input.get("reference_url"), field_name="reference_url")
    if verdict == ObservableVerdictEnum.UNKNOWN:
        confidence = None
    elif not ev_clean and not desc_clean and not ref_url:
        verdict = ObservableVerdictEnum.UNKNOWN
        confidence = None
        warnings.append(
            ValidationIssue(
                category=ValidationErrorCategory.INVALID_METADATA,
                field="verdict",
                message="Non-unknown verdict lacked evidence or reference_url; downgraded to 'unknown'",
                severity="warning",
            )
        )

    tags = normalize_tag_list(raw_input.get("tags"), field_name="tags", max_items=32)
    mitre_list: List[str] = []
    for raw_tid in list(raw_input.get("related_mitre_techniques") or ())[:32]:
        canon_tid = normalize_mitre_technique_id(raw_tid)
        if known_mitre_techniques is not None and canon_tid not in known_mitre_techniques:
            if reject_unknown_mitre:
                raise ValueError(f"Unknown MITRE ATT&CK technique '{canon_tid}'")
            warnings.append(
                ValidationIssue(
                    category=ValidationErrorCategory.INVALID_IDENTIFIER,
                    field="related_mitre_techniques",
                    message=f"Unknown MITRE technique '{canon_tid}' omitted",
                    severity="warning",
                )
            )
            continue
        if canon_tid not in mitre_list:
            mitre_list.append(canon_tid)

    ioc_id = compute_canonical_ioc_id(ioc_type, canonical_value)
    first_s = (
        normalize_utc_timestamp_strict(raw_input["first_seen"], field_name="first_seen")
        if raw_input.get("first_seen") is not None
        else None
    )
    last_s = (
        normalize_utc_timestamp_strict(raw_input["last_seen"], field_name="last_seen")
        if raw_input.get("last_seen") is not None
        else None
    )
    ext_rec = (
        sanitize_log_text(str(raw_input["external_record_id"]), max_length=128)
        if raw_input.get("external_record_id") is not None
        else None
    )
    batch_id = (
        sanitize_log_text(str(raw_input["feed_batch_id"]), max_length=128)
        if raw_input.get("feed_batch_id") is not None
        else None
    )
    evidence_hash = "sha256:" + hashlib.sha256(
        f"{source_id}|{ioc_id}|{verdict.value}|{first_s or ''}|{last_s or ''}|{lifecycle.expires_at or ''}".encode("utf-8")
    ).hexdigest()

    prov = IOCSourceProvenance(
        source_id=source_id,
        source_name=source_name,
        source_category=src_spec.source_category if src_spec else ThreatIntelSourceCategoryEnum.IOC_FEED,
        trust_tier=src_spec.trust_tier if src_spec else ThreatIntelTrustTierEnum.LOW_UNVERIFIED_EXTERNAL,
        feed_batch_id=batch_id,
        external_record_id=ext_rec,
        reference_url=ref_url,
        ingested_at=now_iso,
        evidence_hash=evidence_hash,
    )
    obs_id = _compute_observation_id(
        source_id=source_id,
        ioc_id=ioc_id,
        verdict=verdict.value,
        first_seen=first_s,
        last_seen=last_s,
        expires_at=lifecycle.expires_at,
        evidence_hash=evidence_hash,
        external_record_id=ext_rec,
    )
    return IOCSourceObservation(
        observation_id=obs_id,
        ioc_id=ioc_id,
        ioc_type=ioc_type,
        canonical_value=canonical_value,
        original_value=original_value,
        source_id=source_id,
        source_name=source_name,
        verdict=verdict,
        confidence=confidence,
        severity=severity,
        classification=classification,
        ip_version=extra_ctx.get("ip_version"),
        is_private_or_reserved=is_priv,
        reserved_guard_applied=reserved_guard,
        is_synthetic_fixture=bool(
            raw_input.get("is_synthetic_fixture", False) or extra_ctx.get("is_documentation_test", False)
        ),
        first_seen=first_s,
        last_seen=last_s,
        expires_at=lifecycle.expires_at,
        is_expired=lifecycle.is_expired,
        revoked=lifecycle.revoked,
        is_untrusted_data=trust.is_untrusted_data,
        related_mitre_techniques=mitre_list,
        tags=tags,
        description=desc_clean,
        evidence_summary=ev_clean,
        provenance=prov,
        lifecycle=lifecycle,
        trust=trust,
        duplicate_evidence_hashes=[evidence_hash],
        validation_warnings=warnings,
    )


class IOCObservationRegistry:
    """
    Non-destructive store preserving per-source IOC observations individually without
    overwriting contradictory sources or inventing source-priority rules.
    """

    def __init__(self, *, known_mitre_techniques: Optional[FrozenSet[str]] = None) -> None:
        self._known_mitre = known_mitre_techniques
        self._by_ioc: Dict[str, List[IOCSourceObservation]] = {}

    @property
    def ioc_ids(self) -> List[str]:
        return sorted(self._by_ioc.keys())

    def get_observations(self, ioc_id: str) -> List[IOCSourceObservation]:
        return list(self._by_ioc.get(ioc_id, ()))

    def add_observation(
        self,
        raw_or_obs: Union[CanonicalIOCRecord, IOCSourceObservation, Dict[str, Any]],
        *,
        reference_now_iso: Optional[str] = None,
        ingested_at: Optional[str] = None,
        reject_unknown_mitre: bool = False,
    ) -> Tuple[IOCSourceObservation, bool]:
        """Add one observation; deduplicate only identical same-source observations."""
        obs = build_ioc_source_observation(
            raw_or_obs,
            reference_now_iso=reference_now_iso,
            ingested_at=ingested_at,
            known_mitre_techniques=self._known_mitre,
            reject_unknown_mitre=reject_unknown_mitre,
        )
        bucket = self._by_ioc.setdefault(obs.ioc_id, [])
        for idx, existing in enumerate(bucket):
            same_source_same_claim = (
                existing.source_id == obs.source_id
                and existing.verdict == obs.verdict
                and existing.confidence == obs.confidence
                and existing.severity == obs.severity
                and existing.first_seen == obs.first_seen
                and existing.last_seen == obs.last_seen
                and existing.expires_at == obs.expires_at
                and existing.is_expired == obs.is_expired
                and existing.revoked == obs.revoked
                and existing.is_untrusted_data == obs.is_untrusted_data
                and existing.related_mitre_techniques == obs.related_mitre_techniques
            )
            if same_source_same_claim:
                hashes = list(existing.duplicate_evidence_hashes)
                if obs.provenance.evidence_hash not in hashes and len(hashes) < 32:
                    hashes.append(obs.provenance.evidence_hash)
                updated = existing.model_copy(
                    update={
                        "duplicate_count": existing.duplicate_count + 1,
                        "duplicate_evidence_hashes": hashes,
                    }
                )
                bucket[idx] = updated
                return updated, True

        if len(bucket) >= MAX_OBSERVATIONS_PER_IOC:
            raise ValueError(
                f"Observation cap ({MAX_OBSERVATIONS_PER_IOC}) exceeded for IOC '{obs.ioc_id}'"
            )
        bucket.append(obs)
        return obs, False

    def ingest_observations(
        self,
        items: Sequence[Any],
        *,
        reference_now_iso: Optional[str] = None,
        ingested_at: Optional[str] = None,
        reject_unknown_mitre: bool = False,
    ) -> ObservationBatchIngestionReport:
        if len(items) > MAX_REGISTRY_BATCH_RECORDS:
            raise ValueError(
                f"Batch count {len(items)} exceeds maximum {MAX_REGISTRY_BATCH_RECORDS}"
            )
        accepted: List[IOCSourceObservation] = []
        quarantined: List[QuarantinedObservationError] = []
        exact_dups = 0
        for idx, item in enumerate(items):
            src_prev = (
                sanitize_log_text(str(item.get("source_id")), max_length=64)
                if isinstance(item, dict) and item.get("source_id") is not None
                else None
            )
            val_prev = (
                sanitize_log_text(str(item.get("value")), max_length=64)
                if isinstance(item, dict) and item.get("value") is not None
                else None
            )
            try:
                obs, is_dup = self.add_observation(
                    item,
                    reference_now_iso=reference_now_iso,
                    ingested_at=ingested_at,
                    reject_unknown_mitre=reject_unknown_mitre,
                )
                accepted.append(obs)
                if is_dup:
                    exact_dups += 1
            except Exception as exc:
                quarantined.append(
                    QuarantinedObservationError(
                        record_index=idx,
                        source_id=src_prev,
                        value_preview=val_prev,
                        reason=sanitize_log_text(str(exc), max_length=320),
                    )
                )
        return ObservationBatchIngestionReport(
            submitted_count=len(items),
            accepted_count=len(accepted),
            exact_duplicate_count=exact_dups,
            quarantined_count=len(quarantined),
            accepted_observations=accepted,
            quarantined_records=quarantined,
        )

    def assess_ioc(
        self,
        ioc_id: str,
        *,
        reference_now_iso: Optional[str] = None,
    ) -> Optional[MultiSourceIOCAssessment]:
        """Assess lifecycle eligibility and multi-source agreement/conflicts without arbitrary precedence."""
        raw_obs = self._by_ioc.get(ioc_id)
        if not raw_obs:
            return None

        ref_now = normalize_utc_timestamp_strict(
            reference_now_iso or utc_now_canonical_iso(), field_name="reference_now_iso"
        )
        re_evaluated: List[IOCSourceObservation] = []
        for obs in raw_obs:
            fresh_life = evaluate_ioc_observation_lifecycle(
                first_seen=obs.first_seen,
                last_seen=obs.last_seen,
                expires_at=obs.expires_at,
                is_expired=obs.is_expired,
                revoked=obs.revoked,
                reference_now_iso=ref_now,
            )
            re_evaluated.append(obs.model_copy(update={"lifecycle": fresh_life}))

        active_obs = [o for o in re_evaluated if o.lifecycle.is_lifecycle_active]
        hist_obs = [o for o in re_evaluated if not o.lifecycle.is_lifecycle_active]

        conflicts = _detect_cross_source_conflicts(re_evaluated, active_obs=active_obs)
        has_op_conflict = any(
            c.conflict_kind
            in (ConflictKindEnum.VERDICT_CONFLICT, ConflictKindEnum.LIFECYCLE_CONFLICT)
            for c in conflicts
        )

        eligibility_reasons: List[str] = []
        for o in hist_obs:
            eligibility_reasons.extend(o.lifecycle.reasons)

        effective_verdict = ObservableVerdictEnum.UNKNOWN
        effective_confidence: Optional[float] = None
        confidence_range: Optional[Tuple[float, float]] = None
        effective_severity: Optional[int] = None

        if has_op_conflict:
            agreement = MultiSourceAgreementEnum.CONFLICTING
            eligibility_reasons.append(
                "Cross-source verdict or lifecycle conflict exposed conservatively (no arbitrary precedence)"
            )
            if not active_obs and not eligibility_reasons:
                eligibility_reasons.append("No active non-expired, non-revoked observations available")
        elif not active_obs:
            agreement = MultiSourceAgreementEnum.NO_ACTIVE_SOURCES
            if not eligibility_reasons:
                eligibility_reasons.append("No active non-expired, non-revoked observations available")
        else:
            unique_sources = sorted({o.source_id for o in active_obs})
            agreement = (
                MultiSourceAgreementEnum.SINGLE_SOURCE
                if len(unique_sources) == 1
                else MultiSourceAgreementEnum.UNANIMOUS_AGREEMENT
            )
            agreed_verdict = active_obs[0].verdict
            effective_verdict = agreed_verdict
            if agreed_verdict != ObservableVerdictEnum.UNKNOWN:
                confs = [o.confidence for o in active_obs if o.confidence is not None]
                if confs:
                    confidence_range = (min(confs), max(confs))
                    effective_confidence = min(confs)
                sevs = [o.severity for o in active_obs if o.severity is not None]
                if sevs:
                    effective_severity = min(sevs)

        trust_list = sorted(
            {o.trust.trust_classification for o in re_evaluated},
            key=lambda x: x.value,
        )
        all_active_trusted_and_eligible = bool(active_obs)
        for o in active_obs:
            obs_ok, obs_reason = evaluate_observation_operational_eligibility(o)
            if not obs_ok:
                all_active_trusted_and_eligible = False
                if obs_reason:
                    eligibility_reasons.append(obs_reason)

        is_op_eligible = bool(active_obs) and (not has_op_conflict) and all_active_trusted_and_eligible
        head = re_evaluated[0]
        return MultiSourceIOCAssessment(
            ioc_id=head.ioc_id,
            ioc_type=head.ioc_type,
            canonical_value=head.canonical_value,
            agreement_status=agreement,
            has_conflict=bool(conflicts),
            has_operational_conflict=has_op_conflict,
            conflicts=conflicts,
            effective_verdict=effective_verdict,
            effective_confidence=effective_confidence,
            confidence_range=confidence_range,
            effective_severity=effective_severity,
            is_lifecycle_active=bool(active_obs) and not any(
                c.conflict_kind == ConflictKindEnum.LIFECYCLE_CONFLICT for c in conflicts
            ),
            is_historical=any(o.lifecycle.is_historical for o in re_evaluated),
            is_operationally_eligible=is_op_eligible,
            eligibility_reasons=sorted(set(eligibility_reasons))[:16],
            source_ids=sorted({o.source_id for o in re_evaluated}),
            active_observation_ids=[o.observation_id for o in active_obs],
            historical_or_incomplete_observation_ids=[o.observation_id for o in hist_obs],
            observations=re_evaluated,
            trust_classifications=trust_list,
        )


def _detect_cross_source_conflicts(
    all_obs: Sequence[IOCSourceObservation],
    *,
    active_obs: Sequence[IOCSourceObservation],
) -> List[SourceConflictDetail]:
    """Detect verdict, severity, confidence, lifecycle, and MITRE disagreements cleanly."""
    conflicts: List[SourceConflictDetail] = []
    if len(all_obs) <= 1:
        return conflicts

    # 1. Verdict conflicts across active observations (or across all observations if none active)
    verdict_scope = active_obs if len(active_obs) >= 2 else all_obs
    verdict_map = {f"{o.source_id}#{o.observation_id[-6:]}": o.verdict.value for o in verdict_scope}
    distinct_verdicts = {o.verdict for o in verdict_scope}
    if len(distinct_verdicts) > 1:
        conflicts.append(
            SourceConflictDetail(
                conflict_kind=ConflictKindEnum.VERDICT_CONFLICT,
                summary=(
                    "Sources disagree on IOC verdict: "
                    + ", ".join(sorted(v.value for v in distinct_verdicts))
                ),
                per_source_values=verdict_map,
            )
        )

    # 2. Lifecycle state conflicts across observations (e.g., active vs revoked/expired/missing)
    life_states = {o.lifecycle.lifecycle_state for o in all_obs}
    if len(life_states) > 1:
        conflicts.append(
            SourceConflictDetail(
                conflict_kind=ConflictKindEnum.LIFECYCLE_CONFLICT,
                summary=(
                    "Sources disagree on lifecycle state: "
                    + ", ".join(sorted(s.value for s in life_states))
                ),
                per_source_values={
                    f"{o.source_id}#{o.observation_id[-6:]}": o.lifecycle.lifecycle_state.value
                    for o in all_obs
                },
            )
        )

    # 3. Severity & confidence divergences when non-null values differ
    sev_vals = {o.severity for o in all_obs if o.severity is not None}
    if len(sev_vals) > 1:
        conflicts.append(
            SourceConflictDetail(
                conflict_kind=ConflictKindEnum.SEVERITY_CONFLICT,
                summary=f"Sources report differing severities: {sorted(sev_vals)}",
                per_source_values={
                    f"{o.source_id}#{o.observation_id[-6:]}": o.severity for o in all_obs
                },
            )
        )

    conf_vals = {o.confidence for o in all_obs if o.confidence is not None}
    if len(conf_vals) > 1 and (max(conf_vals) - min(conf_vals)) >= 0.2:
        conflicts.append(
            SourceConflictDetail(
                conflict_kind=ConflictKindEnum.CONFIDENCE_CONFLICT,
                summary=(
                    f"Sources report divergent confidence scores ({min(conf_vals)}..{max(conf_vals)})"
                ),
                per_source_values={
                    f"{o.source_id}#{o.observation_id[-6:]}": o.confidence for o in all_obs
                },
            )
        )

    # 4. MITRE technique mapping divergence
    mitre_sets = {tuple(sorted(o.related_mitre_techniques)) for o in all_obs if o.related_mitre_techniques}
    if len(mitre_sets) > 1:
        conflicts.append(
            SourceConflictDetail(
                conflict_kind=ConflictKindEnum.MITRE_MAPPING_CONFLICT,
                summary="Sources associate different MITRE ATT&CK technique sets with this IOC",
                per_source_values={
                    f"{o.source_id}#{o.observation_id[-6:]}": list(o.related_mitre_techniques)
                    for o in all_obs
                },
            )
        )

    # 5. Context/classification divergence across observations
    cls_vals = {o.classification.value for o in all_obs if o.classification is not None}
    if len(cls_vals) > 1:
        conflicts.append(
            SourceConflictDetail(
                conflict_kind=ConflictKindEnum.CLASSIFICATION_CONFLICT,
                summary=f"Sources report differing classifications: {sorted(cls_vals)}",
                per_source_values={
                    f"{o.source_id}#{o.observation_id[-6:]}": (
                        o.classification.value if o.classification else None
                    )
                    for o in all_obs
                },
            )
        )

    return conflicts
