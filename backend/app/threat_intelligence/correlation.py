"""
AutoSOC — Phase 3 Week 8 Day 54: Deterministic Read-Only Detection / Alert
to Threat Intelligence, MITRE ATT&CK & Curated Knowledge Correlation Engine.

Guarantees:
  - Strictly read-only: NEVER mutates detections, alerts, incidents, DB, or Qdrant.
  - Zero LLM inference, zero SOAR/playbook execution, zero live network calls.
  - Reuses existing Phase 2 models (`DetectionResult`, `DetectionResponse`, `Alert`,
    `AlertResponse`, `AlertDetailResponse`, `EnrichmentResult`) and Phase 3 models
    (`IOCObservationRegistry`, `ThreatIntelKnowledgeIngestionService`,
    `MitreAttackKnowledgeBase`, `CuratedPlaybookCorpusService`,
    `KnowledgeDocumentInput`, `RAGRetrievedChunk`).
  - Separates lifecycle validity (`is_expired`/`revoked`/timestamps) cleanly from
    trust classification (`is_untrusted_data`) without fabricating confidence scores
    or resolving conflicting sources arbitrarily.
"""

from __future__ import annotations

from enum import Enum
import hashlib
import inspect
import re
from typing import TYPE_CHECKING, Any, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple, Union

from app.alerts.dedup_contract import derive_rule_family, validate_rule_family_token
from app.core.logging import sanitize_log_text
from app.knowledge.contracts import (
    MAX_RAG_QUERY_LENGTH,
    KnowledgeDomainEnum,
    KnowledgeStorageTimeoutError,
    KnowledgeStorageUnavailableError,
    KnowledgeValidationError,
    RAGMetadataFilter,
    RAGQueryRequest,
    RAGRetrievalStatusEnum,
    validate_strict_tenant_id,
)
from app.core.threat_sanitization import (
    UntrustedTextFlags,
    evaluate_retrieved_chunk_operational_eligibility,
    find_forbidden_knowledge_key,
    normalize_utc_timestamp_strict,
    sanitize_untrusted_threat_text,
    utc_now_canonical_iso,
)
from app.events.schemas import PYDANTIC_V2, BaseModel, Field
from app.events.validation import has_unsafe_control_chars
from app.mitre.knowledge import MitreAttackKnowledgeBase
from app.threat_intelligence.feed_adapter import ThreatIntelKnowledgeIngestionService
from app.threat_intelligence.ioc_lifecycle import (
    IOCObservationRegistry,
    IOCSourceObservation,
    LifecycleStateEnum,
    MultiSourceAgreementEnum,
    MultiSourceIOCAssessment,
    SourceConflictDetail,
    TrustClassificationEnum,
    classify_trust_metadata,
    evaluate_ioc_observation_lifecycle,
)
from app.threat_intelligence.knowledge_contracts import (
    IOCSourceProvenance,
    IOCTypeEnum,
    compute_canonical_ioc_id,
    normalize_ioc_value,
)
from app.threat_intelligence.playbook_contracts import (
    CuratedPlaybookCorpusService,
    CuratedThreatPlaybookRecord,
)
from app.threat_intelligence.provider_contract import _scrub_secret_text
from app.threat_intelligence.schemas import ObservableVerdictEnum

if TYPE_CHECKING:
    from app.alerts.schemas import AlertDetailResponse, AlertResponse
    from app.detection.contracts import DetectionResponse
    from app.detection.schemas import Alert as LegacyAlert, DetectionResult
    from app.events.enrichment_contract import EnrichmentResult
    from app.knowledge.contracts import (
        KnowledgeDocumentInput,
        KnowledgeDomainEnum,
        RAGRetrievalResult,
        RAGRetrievedChunk,
    )
    from app.knowledge.persistence import ReadOnlyKnowledgeService
    from app.knowledge.retrieval import RAGRetrievalService

if PYDANTIC_V2:
    from pydantic import ConfigDict

MAX_EXTRACTED_OBSERVABLES = 128
MAX_EVIDENCE_ITEMS_INSPECTED = 128
MAX_CORRELATION_BATCH_SIZE = 200
MAX_KNOWLEDGE_REFS_CHECKED = 500

_IP_EVIDENCE_FIELDS = frozenset(
    {
        "source_ip",
        "destination_ip",
        "src_ip",
        "dst_ip",
        "ip",
        "client_ip",
        "server_ip",
        "id.orig_h",
        "id.resp_h",
    }
)
_DOMAIN_EVIDENCE_FIELDS = frozenset(
    {"domain", "query", "dns.question.name", "http_host", "tls_sni", "server_name"}
)
_URL_EVIDENCE_FIELDS = frozenset({"url", "uri", "http.url", "request_url"})
_HASH_EVIDENCE_FIELDS = frozenset(
    {"file_hash", "hash", "sha256", "sha1", "md5", "process_hash", "hashes.sha256"}
)
_CVE_EVIDENCE_FIELDS = frozenset({"cve", "cve_id", "vulnerability_id"})
_EMAIL_EVIDENCE_FIELDS = frozenset({"email", "sender_email", "recipient_email"})

_PREF_HASH_RE = re.compile(r"^(?:sha256|sha1|md5):[0-9a-fA-F]{32,64}$")
_RAW_HEX_HASH_RE = re.compile(r"^[0-9a-fA-F]{32}$|^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$")
_CVE_TOKEN_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_FQDN_LIKELY_RE = re.compile(r"^(?=.{3,253}$)[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\.?$")


class MatchStrengthEnum(str, Enum):
    """Distinguishes exact canonical IOC matches from weaker contextual associations."""

    EXACT_IOC_MATCH = "exact_ioc_match"
    WEAK_CONTEXTUAL_ASSOCIATION = "weak_contextual_association"


class CorrelationSubjectTypeEnum(str, Enum):
    """Supported Phase 2 subjects for read-only TI/knowledge correlation."""

    DETECTION = "detection"
    ALERT = "alert"


class ExtractedObservableRef(BaseModel):
    """Normalized observable extracted deterministically from detection/alert/enrichment."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    field_path: str
    ioc_type: IOCTypeEnum
    canonical_value: str
    original_value: str
    ioc_id: str
    is_private_or_reserved: Optional[bool] = None
    is_exact_ioc_candidate: bool = True


class CorrelatedIOCEvidence(BaseModel):
    """Explainable IOC correlation finding with full provenance, lifecycle, trust, and conflicts."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    ioc_id: str
    ioc_type: IOCTypeEnum
    canonical_value: str
    match_strength: MatchStrengthEnum = MatchStrengthEnum.EXACT_IOC_MATCH
    matched_fields: List[str] = Field(min_length=1)
    matched_original_values: List[str] = Field(min_length=1)
    source_ids: List[str] = Field(default_factory=list)
    provenance: List[IOCSourceProvenance] = Field(default_factory=list)
    source_observations: List[IOCSourceObservation] = Field(default_factory=list)
    agreement_status: MultiSourceAgreementEnum
    conflicts: List[SourceConflictDetail] = Field(default_factory=list)
    effective_verdict: ObservableVerdictEnum = ObservableVerdictEnum.UNKNOWN
    effective_confidence: Optional[float] = None
    confidence_range: Optional[Tuple[float, float]] = None
    is_private_or_reserved: Optional[bool] = None
    reserved_guard_applied: bool = False
    lifecycle_states: List[LifecycleStateEnum] = Field(default_factory=list)
    is_expired: Optional[bool] = None
    revoked: Optional[bool] = None
    is_lifecycle_active: bool = False
    is_historical: bool = False
    trust_classifications: List[TrustClassificationEnum] = Field(default_factory=list)
    trust_label: str
    is_trusted_curated: bool = False
    is_operationally_eligible: bool = False
    eligibility_reasons: List[str] = Field(default_factory=list)
    related_mitre_techniques: List[str] = Field(default_factory=list)


class MitreCorrelationRef(BaseModel):
    """Validated ATT&CK contextual reference linked to the detection/alert or matched IOCs."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    technique_id: str
    parent_technique_id: str
    name: str
    tactics: List[str] = Field(default_factory=list)
    match_strength: MatchStrengthEnum = MatchStrengthEnum.WEAK_CONTEXTUAL_ASSOCIATION
    matched_fields: List[str] = Field(default_factory=list)
    deprecated: Optional[bool] = None
    revoked: Optional[bool] = None
    is_untrusted_data: Optional[bool] = None
    trust_classification: TrustClassificationEnum
    trust_label: str
    source_id: str
    source_version: str
    is_lifecycle_active: bool = False
    is_operationally_eligible: bool = False
    eligibility_reason: Optional[str] = None


class KnowledgePlaybookCorrelationRef(BaseModel):
    """Attributed reference to a curated playbook, knowledge document, or Qdrant chunk."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    reference_kind: str
    document_id: str
    chunk_id: Optional[str] = None
    playbook_id: Optional[str] = None
    title: str
    domain: str
    source_id: str
    source_version: Optional[str] = None
    source_uri: Optional[str] = None
    collected_at: Optional[str] = None
    tenant_id: Optional[str] = None
    match_strength: MatchStrengthEnum
    matched_fields: List[str] = Field(default_factory=list)
    matched_on: List[str] = Field(default_factory=list)
    mitre_tactics: List[str] = Field(default_factory=list)
    mitre_techniques: List[str] = Field(default_factory=list)
    ioc_refs: List[str] = Field(default_factory=list)
    is_expired: Optional[bool] = None
    revoked: Optional[bool] = None
    lifecycle_state: LifecycleStateEnum
    is_lifecycle_active: bool = False
    is_untrusted_data: Optional[bool] = None
    trust_classification: TrustClassificationEnum
    trust_label: str
    is_operationally_eligible: bool = False
    eligibility_reason: Optional[str] = None
    provenance_valid: bool = True
    provenance_issues: List[str] = Field(default_factory=list)


class ReadOnlyCorrelationReport(BaseModel):
    """Complete immutable, explainable, side-effect-free Day 54–55 correlation report."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    correlation_id: str
    subject_type: CorrelationSubjectTypeEnum
    subject_id: str
    rule_id: Optional[str] = None
    rule_family: Optional[str] = None
    tenant_id: Optional[str] = None
    subject_mitre_tactics: List[str] = Field(default_factory=list)
    evaluated_at: str
    read_only: bool = True
    action_taken: str = "none_read_only"
    extracted_observables: List[ExtractedObservableRef] = Field(default_factory=list)
    operationally_eligible_matches: List[CorrelatedIOCEvidence] = Field(default_factory=list)
    historical_or_ineligible_matches: List[CorrelatedIOCEvidence] = Field(default_factory=list)
    all_ioc_matches: List[CorrelatedIOCEvidence] = Field(default_factory=list)
    active_mitre_context: List[MitreCorrelationRef] = Field(default_factory=list)
    historical_or_revoked_mitre_context: List[MitreCorrelationRef] = Field(default_factory=list)
    rejected_mitre_ids: List[str] = Field(default_factory=list)
    operationally_eligible_references: List[KnowledgePlaybookCorrelationRef] = Field(default_factory=list)
    historical_or_ineligible_references: List[KnowledgePlaybookCorrelationRef] = Field(default_factory=list)
    has_exact_ioc_match: bool = False
    has_weak_contextual_only: bool = False
    has_multi_source_conflicts: bool = False
    has_historical_or_incomplete_evidence: bool = False
    has_untrusted_or_unknown_trust_evidence: bool = False
    trusted_operational_match_count: int = 0
    untrusted_or_unknown_operational_match_count: int = 0
    tenant_isolated_excluded_count: int = 0
    rag_retrieval_status: Optional[str] = None
    rag_dependency_error: Optional[str] = None
    is_rag_degraded: bool = False
    rag_query_count: int = 0
    advisory_warnings: List[str] = Field(default_factory=list)
    extraction_warnings: List[str] = Field(default_factory=list)


def _infer_and_normalize_token(
    raw_value: Any,
    *,
    explicit_type: Optional[IOCTypeEnum] = None,
) -> Optional[Tuple[IOCTypeEnum, str, Optional[bool]]]:
    """Deterministically normalize unambiguous observable strings without guessing keywords."""
    if not isinstance(raw_value, str):
        return None
    cleaned = raw_value.strip()
    if not cleaned or has_unsafe_control_chars(cleaned):
        return None

    candidates: List[Tuple[str, str]] = []
    if explicit_type is not None:
        candidates.append((explicit_type.value, cleaned))
    else:
        low = cleaned.lower()
        if ":" in cleaned and low.split(":", 1)[0] in ("ip", "domain", "url", "file_hash", "hash", "cve", "email"):
            prefix, rest = cleaned.split(":", 1)
            if rest.strip():
                candidates.append((prefix.lower(), rest.strip()))
        elif _PREF_HASH_RE.fullmatch(cleaned) or _RAW_HEX_HASH_RE.fullmatch(cleaned):
            candidates.append(("file_hash", cleaned))
        elif low.startswith(("http://", "https://")):
            candidates.append(("url", cleaned))
        elif _CVE_TOKEN_RE.fullmatch(cleaned):
            candidates.append(("cve", cleaned))
        elif "@" in cleaned and " " not in cleaned:
            candidates.append(("email", cleaned))
        else:
            candidates.append(("ip", cleaned))
            if _FQDN_LIKELY_RE.fullmatch(cleaned):
                candidates.append(("domain", cleaned))

    for ioc_type_str, val in candidates:
        try:
            res = normalize_ioc_value(ioc_type_str, val)
            return res.ioc_type, res.canonical_value, res.context.get("is_private_or_reserved")
        except ValueError:
            continue
    return None


def _combine_optional_bool(values: Sequence[Optional[bool]], *, target_bad: bool) -> Optional[bool]:
    """Conservatively combine per-source nullable booleans without promoting None to active."""
    if any(v is target_bad for v in values):
        return target_bad
    if any(v is None for v in values):
        return None
    if values and all(v is (not target_bad) for v in values):
        return not target_bad
    return None


def _summarize_trust_label(trust_classes: Sequence[TrustClassificationEnum]) -> str:
    parts = [tc.value for tc in sorted(set(trust_classes), key=lambda x: x.value)]
    return ", ".join(parts) if parts else TrustClassificationEnum.UNKNOWN_TRUST.value


def _sync_ti_service_into_registry(
    ti_service: Optional[ThreatIntelKnowledgeIngestionService],
    base_registry: IOCObservationRegistry,
    *,
    reference_now_iso: str,
) -> IOCObservationRegistry:
    """Create a read-only view merging caller registry + pre-merge TI service observations."""
    snapshot = IOCObservationRegistry(known_mitre_techniques=base_registry._known_mitre)
    for ioc_id in base_registry.ioc_ids:
        for obs in base_registry.get_observations(ioc_id):
            snapshot.add_observation(obs, reference_now_iso=reference_now_iso)

    if ti_service is not None:
        raw_observations = ti_service.list_all_source_observations()
        if not raw_observations:
            # Fallback if test manually populated private _iocs dict
            raw_observations = list(getattr(ti_service, "_iocs", {}).values())
        for canon in raw_observations:
            snapshot.add_observation(canon, reference_now_iso=reference_now_iso)
    return snapshot


def _extract_subject_rule_and_tenant(subject: Any) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """Extract rule_id, canonical rule_family, and optional tenant_id without mutating inputs."""
    raw_rule_id = (
        getattr(subject, "rule_id", None)
        or getattr(subject, "detector_id", None)
        or getattr(subject, "model_id", None)
    )
    rule_id: Optional[str] = (
        str(raw_rule_id).strip()[:128]
        if isinstance(raw_rule_id, str) and raw_rule_id.strip()
        else None
    )

    rule_family: Optional[str] = None
    explicit_family = getattr(subject, "rule_family", None)
    if isinstance(explicit_family, str) and explicit_family.strip():
        try:
            rule_family = validate_rule_family_token(explicit_family)
        except Exception:
            rule_family = None

    subject_meta = getattr(subject, "rule_metadata", None)
    if not isinstance(subject_meta, dict):
        alt_meta = getattr(subject, "metadata", None)
        if isinstance(alt_meta, dict):
            subject_meta = alt_meta.get("rule_metadata") if isinstance(alt_meta.get("rule_metadata"), dict) else alt_meta
    if rule_family is None and rule_id is not None:
        try:
            rule_family = derive_rule_family(
                detector_type=getattr(subject, "detector_type", None),
                detector_id=rule_id,
                rule_metadata=subject_meta if isinstance(subject_meta, dict) else None,
            )
        except Exception:
            rule_family = None

    raw_tenant = getattr(subject, "tenant_id", None)
    if raw_tenant is None and isinstance(getattr(subject, "rule_metadata", None), dict):
        raw_tenant = subject.rule_metadata.get("tenant_id")
    if raw_tenant is None and isinstance(getattr(subject, "metadata", None), dict):
        raw_tenant = subject.metadata.get("tenant_id")
    subject_tenant = validate_strict_tenant_id(raw_tenant, allow_none=True)
    return rule_id, rule_family, subject_tenant


def _merge_conservative_optional_bad_flag(chunk_flag: Optional[bool], doc_flag: Optional[bool]) -> Optional[bool]:
    """Conservatively combine Qdrant chunk and Postgres document risk/lifecycle booleans."""
    if chunk_flag is True or doc_flag is True:
        return True
    if chunk_flag is None or doc_flag is None:
        return None
    return False


class ReadOnlyThreatCorrelationService:
    """
    Deterministic, read-only evaluator correlating Phase 2 detections/alerts against
    Phase 3 IOC observations, MITRE ATT&CK knowledge, curated playbooks, and retrieved chunks.
    """

    def __init__(
        self,
        *,
        ti_service: Optional[ThreatIntelKnowledgeIngestionService] = None,
        observation_registry: Optional[IOCObservationRegistry] = None,
        mitre_kb: Optional[MitreAttackKnowledgeBase] = None,
        playbook_corpus: Optional[CuratedPlaybookCorpusService] = None,
        knowledge_documents: Sequence[KnowledgeDocumentInput] = (),
        retrieved_chunks: Sequence[RAGRetrievedChunk] = (),
        tenant_id: Optional[str] = None,
    ) -> None:
        self._tenant_id = validate_strict_tenant_id(tenant_id, allow_none=True)
        self._ti_service = ti_service
        self._mitre_kb = mitre_kb or (
            ti_service.mitre_kb if ti_service is not None else MitreAttackKnowledgeBase(load_defaults=True)
        )
        self._registry = (
            observation_registry
            if observation_registry is not None
            else IOCObservationRegistry(known_mitre_techniques=self._mitre_kb.known_technique_ids)
        )
        self._playbook_corpus = playbook_corpus
        self._knowledge_documents = list(knowledge_documents)[:MAX_KNOWLEDGE_REFS_CHECKED]
        self._retrieved_chunks = list(retrieved_chunks)[:MAX_KNOWLEDGE_REFS_CHECKED]

    def _resolve_effective_tenant_id(self, tenant_id: Optional[str]) -> Optional[str]:
        return self._resolve_correlation_tenant(call_tenant_id=tenant_id, subject_tenant_id=None)

    @property
    def tenant_id(self) -> Optional[str]:
        return self._tenant_id

    def _resolve_correlation_tenant(
        self,
        *,
        call_tenant_id: Optional[str],
        subject_tenant_id: Optional[str],
        knowledge_service: Optional[Any] = None,
    ) -> Optional[str]:
        arg_tenant = validate_strict_tenant_id(call_tenant_id, allow_none=True)
        raw_svc_tenant = getattr(knowledge_service, "tenant_id", None) if knowledge_service is not None else None
        svc_tenant = (
            validate_strict_tenant_id(raw_svc_tenant, allow_none=True)
            if not callable(raw_svc_tenant)
            else None
        )
        enforced = self._tenant_id
        for candidate in (arg_tenant, svc_tenant):
            if candidate is not None:
                if enforced is not None and candidate != enforced:
                    raise ValueError(
                        f"Requested tenant_id '{candidate}' conflicts with tenant-scoped correlation service '{enforced}'"
                    )
                enforced = candidate
        if enforced is not None and subject_tenant_id is not None and subject_tenant_id != enforced:
            raise ValueError(
                f"Cross-tenant correlation rejected: subject tenant '{subject_tenant_id}' != '{enforced}'"
            )
        return enforced if enforced is not None else subject_tenant_id

    @staticmethod
    def _validate_subject_type(
        subject: Any,
        subject_type: CorrelationSubjectTypeEnum,
    ) -> None:
        if subject_type == CorrelationSubjectTypeEnum.DETECTION:
            from app.detection.contracts import DetectionResponse
            from app.detection.schemas import DetectionResult

            if not isinstance(subject, (DetectionResult, DetectionResponse)):
                raise TypeError("Expected DetectionResult or DetectionResponse")
        else:
            from app.alerts.schemas import AlertDetailResponse, AlertResponse
            from app.detection.schemas import Alert as LegacyAlert

            if not isinstance(subject, (LegacyAlert, AlertResponse, AlertDetailResponse)):
                raise TypeError("Expected Alert, AlertResponse, or AlertDetailResponse")

    def _prepare_subject_context(
        self,
        *,
        subject: Any,
        subject_type: CorrelationSubjectTypeEnum,
        enrichment: Optional["EnrichmentResult"],
        call_tenant_id: Optional[str],
        scoped_service: Optional[Any] = None,
    ) -> Dict[str, Any]:
        """Validate subject contract, secret keys, tenant boundaries, observables, and rule/MITRE attribution."""
        self._validate_subject_type(subject, subject_type)
        bad_key = find_forbidden_knowledge_key(subject.model_dump(mode="python"))
        if bad_key is not None:
            raise ValueError(
                f"Forbidden raw telemetry or credential key in {subject_type.value} input: {bad_key!r}"
            )

        rule_id, rule_family, subject_tenant = _extract_subject_rule_and_tenant(subject)
        _, _, subject_tactics = _extract_rule_and_tactic_attribution(subject)
        scoped_tenant = self._resolve_correlation_tenant(
            call_tenant_id=call_tenant_id,
            subject_tenant_id=subject_tenant,
            knowledge_service=scoped_service,
        )

        if subject_type == CorrelationSubjectTypeEnum.DETECTION:
            extracted, warnings = self._extract_detection_observables(subject, enrichment=enrichment)
            subject_id = subject.detection_id
            subject_summary = getattr(subject, "explanation", None) or getattr(
                subject, "matched_condition_summary", None
            )
            mitre_prefix = "detection"
        else:
            extracted, warnings = self._extract_alert_observables(subject, enrichment=enrichment)
            subject_id = subject.alert_id
            subject_summary = (
                getattr(subject, "explanation", None)
                or getattr(subject, "description", None)
                or getattr(subject, "title", None)
            )
            mitre_prefix = "alert"

        raw_mitre = list(getattr(subject, "mitre_techniques", ()) or ())
        mitre_sources = {tid: f"{mitre_prefix}.mitre_techniques" for tid in raw_mitre}
        return {
            "subject_id": subject_id,
            "tenant_id": scoped_tenant,
            "rule_id": rule_id,
            "rule_family": rule_family,
            "subject_summary": subject_summary,
            "extracted": extracted,
            "warnings": warnings,
            "mitre_sources": mitre_sources,
            "subject_tactics": subject_tactics,
        }

    def correlate_detection(
        self,
        detection: Union["DetectionResult", "DetectionResponse"],
        *,
        enrichment: Optional["EnrichmentResult"] = None,
        retrieved_chunks: Sequence["RAGRetrievedChunk"] = (),
        include_historical: bool = True,
        reference_now_iso: Optional[str] = None,
        tenant_id: Optional[str] = None,
        _rag_status: Optional[str] = None,
        _rag_dependency_error: Optional[str] = None,
        _is_rag_degraded: bool = False,
        _rag_query_count: int = 0,
        _extra_rag_warnings: Sequence[str] = (),
        _prepared_context: Optional[Dict[str, Any]] = None,
    ) -> ReadOnlyCorrelationReport:
        """Correlate one Phase 2 `DetectionResult` or `DetectionResponse` strictly read-only."""
        ctx = _prepared_context or self._prepare_subject_context(
            subject=detection,
            subject_type=CorrelationSubjectTypeEnum.DETECTION,
            enrichment=enrichment,
            call_tenant_id=tenant_id,
        )
        return self._evaluate_correlation(
            subject_type=CorrelationSubjectTypeEnum.DETECTION,
            subject_id=ctx["subject_id"],
            tenant_id=ctx["tenant_id"],
            rule_id=ctx["rule_id"],
            rule_family=ctx["rule_family"],
            subject_text=ctx["subject_summary"],
            extracted=ctx["extracted"],
            mitre_field_map=ctx["mitre_sources"],
            extra_chunks=retrieved_chunks,
            include_historical=include_historical,
            reference_now_iso=reference_now_iso,
            extraction_warnings=ctx["warnings"],
            subject_mitre_tactics=ctx["subject_tactics"],
            rag_retrieval_status=_rag_status,
            rag_dependency_error=_rag_dependency_error,
            is_rag_degraded=_is_rag_degraded,
            rag_query_count=_rag_query_count,
            extra_advisory_warnings=_extra_rag_warnings,
        )

    def correlate_alert(
        self,
        alert: Union["LegacyAlert", "AlertResponse", "AlertDetailResponse"],
        *,
        enrichment: Optional["EnrichmentResult"] = None,
        retrieved_chunks: Sequence["RAGRetrievedChunk"] = (),
        include_historical: bool = True,
        reference_now_iso: Optional[str] = None,
        tenant_id: Optional[str] = None,
        _rag_status: Optional[str] = None,
        _rag_dependency_error: Optional[str] = None,
        _is_rag_degraded: bool = False,
        _rag_query_count: int = 0,
        _extra_rag_warnings: Sequence[str] = (),
        _prepared_context: Optional[Dict[str, Any]] = None,
    ) -> ReadOnlyCorrelationReport:
        """Correlate one Phase 2 `Alert`, `AlertResponse`, or `AlertDetailResponse` strictly read-only."""
        ctx = _prepared_context or self._prepare_subject_context(
            subject=alert,
            subject_type=CorrelationSubjectTypeEnum.ALERT,
            enrichment=enrichment,
            call_tenant_id=tenant_id,
        )
        return self._evaluate_correlation(
            subject_type=CorrelationSubjectTypeEnum.ALERT,
            subject_id=ctx["subject_id"],
            tenant_id=ctx["tenant_id"],
            rule_id=ctx["rule_id"],
            rule_family=ctx["rule_family"],
            subject_text=ctx["subject_summary"],
            extracted=ctx["extracted"],
            mitre_field_map=ctx["mitre_sources"],
            extra_chunks=retrieved_chunks,
            include_historical=include_historical,
            reference_now_iso=reference_now_iso,
            extraction_warnings=ctx["warnings"],
            subject_mitre_tactics=ctx["subject_tactics"],
            rag_retrieval_status=_rag_status,
            rag_dependency_error=_rag_dependency_error,
            is_rag_degraded=_is_rag_degraded,
            rag_query_count=_rag_query_count,
            extra_advisory_warnings=_extra_rag_warnings,
        )

    async def _correlate_subject_with_rag(
        self,
        *,
        subject: Any,
        subject_type: CorrelationSubjectTypeEnum,
        rag_service: Optional[Union["RAGRetrievalService", "ReadOnlyKnowledgeService"]],
        query: Optional[str],
        domains: Optional[Sequence[Union["KnowledgeDomainEnum", str]]],
        mitre_technique: Optional[str],
        ioc_ref: Optional[str],
        top_k: int,
        min_score: Optional[float],
        timeout_seconds: Optional[float],
        exclude_expired: bool,
        exclude_revoked: bool,
        exclude_untrusted: bool,
        enrichment: Optional["EnrichmentResult"],
        extra_retrieved_chunks: Sequence["RAGRetrievedChunk"],
        include_historical: bool,
        reference_now_iso: Optional[str],
        tenant_id: Optional[str],
    ) -> ReadOnlyCorrelationReport:
        ctx = self._prepare_subject_context(
            subject=subject,
            subject_type=subject_type,
            enrichment=enrichment,
            call_tenant_id=tenant_id,
            scoped_service=rag_service,
        )
        query_text = query or _build_sanitized_rag_query_for_subject(
            subject_type=subject_type,
            subject=subject,
            extracted=ctx["extracted"],
        )
        chunks, rag_status, dep_error, is_degraded, q_count, rag_warnings = await _execute_readonly_rag_queries(
            rag_service=rag_service,
            query_text=query_text,
            domains=domains,
            tenant_id=ctx["tenant_id"],
            mitre_technique=mitre_technique,
            ioc_ref=ioc_ref,
            top_k=top_k,
            min_score=min_score,
            timeout_seconds=timeout_seconds,
            exclude_expired=exclude_expired,
            exclude_revoked=exclude_revoked,
            exclude_untrusted=exclude_untrusted,
        )
        combined = [*chunks, *list(extra_retrieved_chunks)[:MAX_KNOWLEDGE_REFS_CHECKED]]
        correlate_fn = (
            self.correlate_detection
            if subject_type == CorrelationSubjectTypeEnum.DETECTION
            else self.correlate_alert
        )
        return correlate_fn(
            subject,
            enrichment=enrichment,
            retrieved_chunks=combined,
            include_historical=include_historical,
            reference_now_iso=reference_now_iso,
            tenant_id=ctx["tenant_id"],
            _rag_status=rag_status,
            _rag_dependency_error=dep_error,
            _is_rag_degraded=is_degraded,
            _rag_query_count=q_count,
            _extra_rag_warnings=rag_warnings,
            _prepared_context=ctx,
        )

    async def correlate_detection_with_rag(
        self,
        detection: Union["DetectionResult", "DetectionResponse"],
        *,
        rag_service: Optional[Union["RAGRetrievalService", "ReadOnlyKnowledgeService"]] = None,
        query: Optional[str] = None,
        domains: Optional[Sequence[Union["KnowledgeDomainEnum", str]]] = None,
        mitre_technique: Optional[str] = None,
        ioc_ref: Optional[str] = None,
        top_k: int = 5,
        min_score: Optional[float] = None,
        timeout_seconds: Optional[float] = None,
        exclude_expired: bool = True,
        exclude_revoked: bool = True,
        exclude_untrusted: bool = False,
        enrichment: Optional["EnrichmentResult"] = None,
        extra_retrieved_chunks: Sequence["RAGRetrievedChunk"] = (),
        include_historical: bool = True,
        reference_now_iso: Optional[str] = None,
        tenant_id: Optional[str] = None,
    ) -> ReadOnlyCorrelationReport:
        """
        Execute bounded read-only RAG chunk retrieval and correlate against a Phase 2
        detection without mutating detection/DB/Qdrant or invoking any LLM.
        """
        return await self._correlate_subject_with_rag(
            subject=detection,
            subject_type=CorrelationSubjectTypeEnum.DETECTION,
            rag_service=rag_service,
            query=query,
            domains=domains,
            mitre_technique=mitre_technique,
            ioc_ref=ioc_ref,
            top_k=top_k,
            min_score=min_score,
            timeout_seconds=timeout_seconds,
            exclude_expired=exclude_expired,
            exclude_revoked=exclude_revoked,
            exclude_untrusted=exclude_untrusted,
            enrichment=enrichment,
            extra_retrieved_chunks=extra_retrieved_chunks,
            include_historical=include_historical,
            reference_now_iso=reference_now_iso,
            tenant_id=tenant_id,
        )

    async def correlate_alert_with_rag(
        self,
        alert: Union["LegacyAlert", "AlertResponse", "AlertDetailResponse"],
        *,
        rag_service: Optional[Union["RAGRetrievalService", "ReadOnlyKnowledgeService"]] = None,
        query: Optional[str] = None,
        domains: Optional[Sequence[Union["KnowledgeDomainEnum", str]]] = None,
        mitre_technique: Optional[str] = None,
        ioc_ref: Optional[str] = None,
        top_k: int = 5,
        min_score: Optional[float] = None,
        timeout_seconds: Optional[float] = None,
        exclude_expired: bool = True,
        exclude_revoked: bool = True,
        exclude_untrusted: bool = False,
        enrichment: Optional["EnrichmentResult"] = None,
        extra_retrieved_chunks: Sequence["RAGRetrievedChunk"] = (),
        include_historical: bool = True,
        reference_now_iso: Optional[str] = None,
        tenant_id: Optional[str] = None,
    ) -> ReadOnlyCorrelationReport:
        """
        Execute bounded read-only RAG chunk retrieval and correlate against a Phase 2
        alert without mutating alert/DB/Qdrant or invoking any LLM.
        """
        return await self._correlate_subject_with_rag(
            subject=alert,
            subject_type=CorrelationSubjectTypeEnum.ALERT,
            rag_service=rag_service,
            query=query,
            domains=domains,
            mitre_technique=mitre_technique,
            ioc_ref=ioc_ref,
            top_k=top_k,
            min_score=min_score,
            timeout_seconds=timeout_seconds,
            exclude_expired=exclude_expired,
            exclude_revoked=exclude_revoked,
            exclude_untrusted=exclude_untrusted,
            enrichment=enrichment,
            extra_retrieved_chunks=extra_retrieved_chunks,
            include_historical=include_historical,
            reference_now_iso=reference_now_iso,
            tenant_id=tenant_id,
        )

    def correlate_batch(
        self,
        subjects: Sequence[
            Union[
                "DetectionResult",
                "DetectionResponse",
                "LegacyAlert",
                "AlertResponse",
                "AlertDetailResponse",
            ]
        ],
        *,
        include_historical: bool = True,
        reference_now_iso: Optional[str] = None,
        tenant_id: Optional[str] = None,
    ) -> List[ReadOnlyCorrelationReport]:
        """Correlate a bounded batch of Phase 2 detections/alerts without mutating any item."""
        from app.alerts.schemas import AlertDetailResponse, AlertResponse
        from app.detection.contracts import DetectionResponse
        from app.detection.schemas import Alert as LegacyAlert, DetectionResult

        effective_tenant_id = self._resolve_effective_tenant_id(tenant_id)
        if len(subjects) > MAX_CORRELATION_BATCH_SIZE:
            raise ValueError(
                f"Batch size {len(subjects)} exceeds ceiling {MAX_CORRELATION_BATCH_SIZE}"
            )
        reports: List[ReadOnlyCorrelationReport] = []
        for item in subjects:
            if isinstance(item, (DetectionResult, DetectionResponse)):
                reports.append(
                    self.correlate_detection(
                        item,
                        include_historical=include_historical,
                        reference_now_iso=reference_now_iso,
                        tenant_id=effective_tenant_id,
                    )
                )
            elif isinstance(item, (LegacyAlert, AlertResponse, AlertDetailResponse)):
                reports.append(
                    self.correlate_alert(
                        item,
                        include_historical=include_historical,
                        reference_now_iso=reference_now_iso,
                        tenant_id=effective_tenant_id,
                    )
                )
            else:
                raise TypeError(f"Unsupported correlation subject type: {type(item).__name__}")
        return reports

    async def correlate_detection_with_knowledge(
        self,
        detection: Union["DetectionResult", "DetectionResponse"],
        *,
        knowledge_service: "ReadOnlyKnowledgeService",
        enrichment: Optional["EnrichmentResult"] = None,
        tenant_id: Optional[str] = None,
        top_k: int = 10,
        min_score: Optional[float] = None,
        domain: Optional[KnowledgeDomainEnum] = None,
        domains: Optional[Sequence[KnowledgeDomainEnum]] = None,
        include_historical: bool = True,
        exclude_expired: bool = False,
        exclude_revoked: bool = False,
        exclude_untrusted: bool = False,
        reference_now_iso: Optional[str] = None,
        verify_document_lineage: bool = True,
        timeout_seconds: Optional[float] = None,
    ) -> ReadOnlyCorrelationReport:
        """Correlate a Phase 2 detection against live ReadOnlyKnowledgeService (Qdrant + Postgres) strictly read-only."""
        from app.detection.contracts import DetectionResponse
        from app.detection.schemas import DetectionResult

        if not isinstance(detection, (DetectionResult, DetectionResponse)):
            raise TypeError("Expected DetectionResult or DetectionResponse")
        return await self._correlate_subject_with_knowledge(
            subject=detection,
            subject_type=CorrelationSubjectTypeEnum.DETECTION,
            knowledge_service=knowledge_service,
            enrichment=enrichment,
            tenant_id=tenant_id,
            top_k=top_k,
            min_score=min_score,
            domain=domain,
            domains=domains,
            include_historical=include_historical,
            exclude_expired=exclude_expired,
            exclude_revoked=exclude_revoked,
            exclude_untrusted=exclude_untrusted,
            reference_now_iso=reference_now_iso,
            verify_document_lineage=verify_document_lineage,
            timeout_seconds=timeout_seconds,
        )

    async def correlate_alert_with_knowledge(
        self,
        alert: Union["LegacyAlert", "AlertResponse", "AlertDetailResponse"],
        *,
        knowledge_service: "ReadOnlyKnowledgeService",
        enrichment: Optional["EnrichmentResult"] = None,
        tenant_id: Optional[str] = None,
        top_k: int = 10,
        min_score: Optional[float] = None,
        domain: Optional[KnowledgeDomainEnum] = None,
        domains: Optional[Sequence[KnowledgeDomainEnum]] = None,
        include_historical: bool = True,
        exclude_expired: bool = False,
        exclude_revoked: bool = False,
        exclude_untrusted: bool = False,
        reference_now_iso: Optional[str] = None,
        verify_document_lineage: bool = True,
        timeout_seconds: Optional[float] = None,
    ) -> ReadOnlyCorrelationReport:
        """Correlate a Phase 2 alert against live ReadOnlyKnowledgeService (Qdrant + Postgres) strictly read-only."""
        from app.alerts.schemas import AlertDetailResponse, AlertResponse
        from app.detection.schemas import Alert as LegacyAlert

        if not isinstance(alert, (LegacyAlert, AlertResponse, AlertDetailResponse)):
            raise TypeError("Expected Alert, AlertResponse, or AlertDetailResponse")
        return await self._correlate_subject_with_knowledge(
            subject=alert,
            subject_type=CorrelationSubjectTypeEnum.ALERT,
            knowledge_service=knowledge_service,
            enrichment=enrichment,
            tenant_id=tenant_id,
            top_k=top_k,
            min_score=min_score,
            domain=domain,
            domains=domains,
            include_historical=include_historical,
            exclude_expired=exclude_expired,
            exclude_revoked=exclude_revoked,
            exclude_untrusted=exclude_untrusted,
            reference_now_iso=reference_now_iso,
            verify_document_lineage=verify_document_lineage,
            timeout_seconds=timeout_seconds,
        )

    async def _hydrate_grounded_chunks(
        self,
        *,
        chunks: Sequence["RAGRetrievedChunk"],
        knowledge_service: "ReadOnlyKnowledgeService",
        scoped_tenant: Optional[str],
    ) -> List["RAGRetrievedChunk"]:
        from app.knowledge.contracts import RAGRetrievedChunk as _RAGRetrievedChunk

        verified_docs: Dict[str, Any] = {}
        for ch in chunks:
            if scoped_tenant is not None and ch.tenant_id != scoped_tenant:
                raise KnowledgeValidationError(
                    f"Retrieved chunk '{ch.chunk_id}' violated tenant boundary '{scoped_tenant}'"
                )
            if ch.document_id not in verified_docs:
                detail = await knowledge_service.get_document_detail(
                    ch.document_id, tenant_id=scoped_tenant
                )
                if detail is None:
                    raise KnowledgeValidationError(
                        f"Retrieved chunk '{ch.chunk_id}' lacks accessible parent document '{ch.document_id}'"
                    )
                verified_docs[ch.document_id] = detail
            detail = verified_docs[ch.document_id]
            if (
                detail.source_id.strip().lower() != ch.source_id.strip().lower()
                or detail.domain != ch.domain
                or (scoped_tenant is not None and detail.tenant_id != scoped_tenant)
            ):
                raise KnowledgeValidationError(
                    f"Qdrant-to-Postgres provenance mismatch on chunk '{ch.chunk_id}' for document '{ch.document_id}'"
                )

        hydrated_chunks: List["RAGRetrievedChunk"] = []
        for ch in chunks:
            detail = verified_docs[ch.document_id]
            hydrated_chunks.append(
                _RAGRetrievedChunk(
                    chunk_id=ch.chunk_id,
                    document_id=ch.document_id,
                    score=ch.score,
                    text=ch.text,
                    source_id=detail.source_id,
                    external_id=ch.external_id or detail.external_id,
                    title=detail.title,
                    domain=detail.domain,
                    source_uri=ch.source_uri or detail.source_uri,
                    tenant_id=detail.tenant_id,
                    chunk_index=ch.chunk_index,
                    total_chunks=ch.total_chunks,
                    mitre_tactics=ch.mitre_tactics or list(detail.mitre_tactics),
                    mitre_techniques=ch.mitre_techniques or list(detail.mitre_techniques),
                    ioc_refs=ch.ioc_refs or list(detail.ioc_refs),
                    tags=ch.tags or list(detail.tags),
                    collected_at=ch.collected_at or detail.collected_at,
                    source_version=ch.source_version or detail.source_version,
                    is_expired=_merge_conservative_optional_bad_flag(ch.is_expired, detail.is_expired),
                    revoked=_merge_conservative_optional_bad_flag(ch.revoked, detail.revoked),
                    is_untrusted_data=_merge_conservative_optional_bad_flag(
                        ch.is_untrusted_data, detail.is_untrusted_data
                    ),
                    ioc_type=ch.ioc_type,
                    verdict=ch.verdict,
                    collection_version=ch.collection_version or detail.collection_version,
                    context_metadata=ch.context_metadata,
                )
            )
        return hydrated_chunks

    async def _correlate_subject_with_knowledge(
        self,
        *,
        subject: Any,
        subject_type: CorrelationSubjectTypeEnum,
        knowledge_service: "ReadOnlyKnowledgeService",
        enrichment: Optional["EnrichmentResult"],
        tenant_id: Optional[str],
        top_k: int,
        min_score: Optional[float],
        domain: Optional[KnowledgeDomainEnum],
        domains: Optional[Sequence[KnowledgeDomainEnum]],
        include_historical: bool,
        exclude_expired: bool,
        exclude_revoked: bool,
        exclude_untrusted: bool,
        reference_now_iso: Optional[str],
        verify_document_lineage: bool,
        timeout_seconds: Optional[float],
    ) -> ReadOnlyCorrelationReport:
        ctx = self._prepare_subject_context(
            subject=subject,
            subject_type=subject_type,
            enrichment=enrichment,
            call_tenant_id=tenant_id,
            scoped_service=knowledge_service,
        )
        scoped_tenant = ctx["tenant_id"]
        query_text = _build_sanitized_rag_query_for_subject(
            subject_type=subject_type,
            subject=subject,
            extracted=ctx["extracted"],
        )

        filter_kwargs: Dict[str, Any] = {}
        if domain is not None and domains is not None:
            raise KnowledgeValidationError("Specify either 'domain' or 'domains', not both")
        if domains is not None:
            filter_kwargs["domains"] = list(domains)
        elif domain is not None:
            filter_kwargs["domain"] = domain

        try:
            rag_filter = RAGMetadataFilter(
                **filter_kwargs,
                tenant_id=scoped_tenant,
                exclude_expired=exclude_expired,
                exclude_revoked=exclude_revoked,
                exclude_untrusted=exclude_untrusted,
            )
        except Exception as exc:
            raise KnowledgeValidationError(str(exc)) from exc
        rag_req = RAGQueryRequest(
            query=query_text,
            top_k=top_k,
            min_score=min_score,
            filters=rag_filter,
            timeout_seconds=timeout_seconds,
        )
        rag_res = await knowledge_service.retrieve_chunks(rag_req, tenant_id=scoped_tenant)
        if rag_res.status == RAGRetrievalStatusEnum.TIMEOUT:
            raise KnowledgeStorageTimeoutError(
                rag_res.error_message or "Qdrant retrieval timed out during correlation"
            )
        if rag_res.status in (
            RAGRetrievalStatusEnum.UNAVAILABLE,
            RAGRetrievalStatusEnum.UNCONFIGURED,
            RAGRetrievalStatusEnum.DISABLED,
        ):
            raise KnowledgeStorageUnavailableError(
                rag_res.error_message or "Qdrant retrieval unavailable during correlation"
            )
        if rag_res.status in (RAGRetrievalStatusEnum.INVALID_QUERY, RAGRetrievalStatusEnum.ERROR):
            raise KnowledgeValidationError(
                rag_res.error_message or "Qdrant retrieval failed during correlation"
            )

        grounded_chunks: List["RAGRetrievedChunk"] = list(rag_res.results)
        if verify_document_lineage and grounded_chunks:
            grounded_chunks = await self._hydrate_grounded_chunks(
                chunks=grounded_chunks,
                knowledge_service=knowledge_service,
                scoped_tenant=scoped_tenant,
            )

        correlate_fn = (
            self.correlate_detection
            if subject_type == CorrelationSubjectTypeEnum.DETECTION
            else self.correlate_alert
        )
        return correlate_fn(
            subject,
            enrichment=enrichment,
            retrieved_chunks=grounded_chunks,
            include_historical=include_historical,
            reference_now_iso=reference_now_iso,
            tenant_id=scoped_tenant,
            _rag_status=rag_res.status.value,
            _rag_dependency_error=None,
            _is_rag_degraded=False,
            _rag_query_count=1,
            _prepared_context=ctx,
        )

    def _collect_enrichment_observables(
        self,
        enrichment: Optional[EnrichmentResult],
        add_obs: Any,
        warnings: List[str],
    ) -> None:
        if enrichment is None:
            return
        bad_key = find_forbidden_knowledge_key(enrichment.model_dump(mode="python"))
        if bad_key is not None:
            warnings.append(
                sanitize_log_text(f"Enrichment skipped due to forbidden key '{bad_key}'", max_length=160)
            )
            return
        payload_obj = getattr(enrichment, "enrichment_data", None)
        obs_seq = (
            getattr(payload_obj, "observables", None)
            if payload_obj is not None
            else getattr(enrichment, "observables", ())
        ) or ()
        for idx, obs in enumerate(obs_seq):
            try:
                add_obs(
                    f"enrichment.observables[{idx}].normalized_value",
                    obs.normalized_value,
                    explicit_type=IOCTypeEnum(obs.observable_type.value),
                )
            except Exception as exc:
                warnings.append(
                    sanitize_log_text(
                        f"Skipped malformed enrichment observable[{idx}]: {exc}", max_length=160
                    )
                )

    def _extract_common_evidence_and_indicators(
        self,
        *,
        prefix: str,
        evidence_items: Sequence[Any],
        matched_indicators: Sequence[str],
        add_obs: Any,
        warnings: List[str],
    ) -> None:
        for idx, ev in enumerate(list(evidence_items)[:MAX_EVIDENCE_ITEMS_INSPECTED]):
            field_name = str(getattr(ev, "field", "") or "").strip().lower()
            raw_val = getattr(ev, "value", None)
            raw_ind = getattr(ev, "indicator", None)
            explicit: Optional[IOCTypeEnum] = None
            if field_name in _IP_EVIDENCE_FIELDS:
                explicit = IOCTypeEnum.IP
            elif field_name in _DOMAIN_EVIDENCE_FIELDS:
                explicit = IOCTypeEnum.DOMAIN
            elif field_name in _URL_EVIDENCE_FIELDS:
                explicit = IOCTypeEnum.URL
            elif field_name in _HASH_EVIDENCE_FIELDS:
                explicit = IOCTypeEnum.FILE_HASH
            elif field_name in _CVE_EVIDENCE_FIELDS:
                explicit = IOCTypeEnum.CVE
            elif field_name in _EMAIL_EVIDENCE_FIELDS:
                explicit = IOCTypeEnum.EMAIL

            if isinstance(raw_val, str):
                add_obs(f"{prefix}.evidence[{idx}].{field_name or 'value'}", raw_val, explicit_type=explicit)
            if isinstance(raw_ind, str):
                add_obs(f"{prefix}.evidence[{idx}].indicator", raw_ind, explicit_type=explicit)

        for idx, ind in enumerate(list(matched_indicators)[:MAX_EXTRACTED_OBSERVABLES]):
            if isinstance(ind, str) and ind.strip():
                add_obs(f"{prefix}.matched_indicators[{idx}]", ind, explicit_type=None)

    def _extract_detection_observables(
        self,
        detection: Union[DetectionResult, DetectionResponse],
        *,
        enrichment: Optional[EnrichmentResult],
    ) -> Tuple[List[ExtractedObservableRef], List[str]]:
        extracted: List[ExtractedObservableRef] = []
        warnings: List[str] = []
        seen_keys: Set[Tuple[str, str, str]] = set()

        def _add(field_path: str, raw_val: Optional[str], *, explicit_type: Optional[IOCTypeEnum]) -> None:
            if not raw_val or len(extracted) >= MAX_EXTRACTED_OBSERVABLES:
                return
            norm = _infer_and_normalize_token(raw_val, explicit_type=explicit_type)
            if norm is None:
                if explicit_type is not None and isinstance(raw_val, str) and raw_val.strip():
                    warnings.append(
                        sanitize_log_text(
                            f"Rejected malformed {explicit_type.value} in '{field_path}'",
                            max_length=160,
                        )
                    )
                return
            ioc_type, canon_val, is_priv = norm
            ioc_id = compute_canonical_ioc_id(ioc_type, canon_val)
            key = (field_path, ioc_type.value, canon_val)
            if key in seen_keys:
                return
            seen_keys.add(key)
            extracted.append(
                ExtractedObservableRef(
                    field_path=field_path,
                    ioc_type=ioc_type,
                    canonical_value=canon_val,
                    original_value=raw_val.strip()[:512],
                    ioc_id=ioc_id,
                    is_private_or_reserved=is_priv,
                )
            )

        _add("detection.source_ip", getattr(detection, "source_ip", None), explicit_type=IOCTypeEnum.IP)
        _add("detection.destination_ip", getattr(detection, "destination_ip", None), explicit_type=IOCTypeEnum.IP)
        _add("detection.domain", getattr(detection, "domain", None), explicit_type=IOCTypeEnum.DOMAIN)
        host_val = getattr(detection, "host", None)
        if isinstance(host_val, str) and host_val.strip():
            # Only extract host as IP when it is actually a valid IP address (not hostname)
            _add("detection.host", host_val, explicit_type=IOCTypeEnum.IP)

        self._extract_common_evidence_and_indicators(
            prefix="detection",
            evidence_items=getattr(detection, "evidence", ()) or (),
            matched_indicators=getattr(detection, "matched_indicators", ()) or (),
            add_obs=_add,
            warnings=warnings,
        )
        self._collect_enrichment_observables(enrichment, _add, warnings)
        return extracted, warnings

    def _extract_alert_observables(
        self,
        alert: Union[LegacyAlert, AlertResponse, AlertDetailResponse],
        *,
        enrichment: Optional[EnrichmentResult],
    ) -> Tuple[List[ExtractedObservableRef], List[str]]:
        extracted: List[ExtractedObservableRef] = []
        warnings: List[str] = []
        seen_keys: Set[Tuple[str, str, str]] = set()

        def _add(field_path: str, raw_val: Optional[str], *, explicit_type: Optional[IOCTypeEnum]) -> None:
            if not raw_val or len(extracted) >= MAX_EXTRACTED_OBSERVABLES:
                return
            norm = _infer_and_normalize_token(raw_val, explicit_type=explicit_type)
            if norm is None:
                if explicit_type is not None and isinstance(raw_val, str) and raw_val.strip():
                    warnings.append(
                        sanitize_log_text(
                            f"Rejected malformed {explicit_type.value} in '{field_path}'",
                            max_length=160,
                        )
                    )
                return
            ioc_type, canon_val, is_priv = norm
            ioc_id = compute_canonical_ioc_id(ioc_type, canon_val)
            key = (field_path, ioc_type.value, canon_val)
            if key in seen_keys:
                return
            seen_keys.add(key)
            extracted.append(
                ExtractedObservableRef(
                    field_path=field_path,
                    ioc_type=ioc_type,
                    canonical_value=canon_val,
                    original_value=raw_val.strip()[:512],
                    ioc_id=ioc_id,
                    is_private_or_reserved=is_priv,
                )
            )

        _add("alert.source_ip", getattr(alert, "source_ip", None), explicit_type=IOCTypeEnum.IP)
        _add("alert.destination_ip", getattr(alert, "destination_ip", None), explicit_type=IOCTypeEnum.IP)
        _add("alert.host", getattr(alert, "host", None), explicit_type=IOCTypeEnum.IP)
        self._extract_common_evidence_and_indicators(
            prefix="alert",
            evidence_items=getattr(alert, "evidence", ()) or (),
            matched_indicators=getattr(alert, "matched_indicators", ()) or (),
            add_obs=_add,
            warnings=warnings,
        )
        self._collect_enrichment_observables(enrichment, _add, warnings)
        return extracted, warnings

    def _evaluate_correlation(
        self,
        *,
        subject_type: CorrelationSubjectTypeEnum,
        subject_id: str,
        tenant_id: Optional[str] = None,
        rule_id: Optional[str] = None,
        rule_family: Optional[str] = None,
        subject_text: Optional[str],
        extracted: List[ExtractedObservableRef],
        mitre_field_map: Dict[str, str],
        extra_chunks: Sequence[RAGRetrievedChunk],
        include_historical: bool,
        reference_now_iso: Optional[str],
        extraction_warnings: List[str],
        subject_mitre_tactics: Sequence[str] = (),
        rag_retrieval_status: Optional[str] = None,
        rag_dependency_error: Optional[str] = None,
        is_rag_degraded: bool = False,
        rag_query_count: int = 0,
        extra_advisory_warnings: Sequence[str] = (),
    ) -> ReadOnlyCorrelationReport:
        eval_ts = normalize_utc_timestamp_strict(
            reference_now_iso or utc_now_canonical_iso(), field_name="reference_now_iso"
        )
        registry = _sync_ti_service_into_registry(
            self._ti_service, self._registry, reference_now_iso=eval_ts
        )
        advisory_warnings: List[str] = list(extra_advisory_warnings)

        if isinstance(subject_text, str) and subject_text.strip():
            _, text_flags = sanitize_untrusted_threat_text(
                subject_text, field_name=f"{subject_type.value}.text", allow_empty=True
            )
            if text_flags.prompt_injection_detected or text_flags.script_content_stripped:
                advisory_warnings.append(
                    "Subject summary contained untrusted markup/injection patterns (neutralized cleanly)"
                )

        # Group extracted observables by canonical ioc_id while preserving matched fields
        obs_by_ioc_id: Dict[str, List[ExtractedObservableRef]] = {}
        for ref in extracted:
            obs_by_ioc_id.setdefault(ref.ioc_id, []).append(ref)

        op_ioc_matches: List[CorrelatedIOCEvidence] = []
        hist_ioc_matches: List[CorrelatedIOCEvidence] = []
        all_ioc_matches: List[CorrelatedIOCEvidence] = []
        matched_mitre_fields: Dict[str, Set[str]] = {
            tid: {field} for tid, field in mitre_field_map.items()
        }
        matched_ioc_values: Set[str] = set()

        for ioc_id in sorted(obs_by_ioc_id.keys()):
            ext_refs = obs_by_ioc_id[ioc_id]
            assessment = registry.assess_ioc(ioc_id, reference_now_iso=eval_ts)
            if assessment is None:
                continue

            if not include_historical and not assessment.is_operationally_eligible:
                continue

            evidence = _build_correlated_ioc_evidence(assessment, ext_refs)
            all_ioc_matches.append(evidence)
            matched_ioc_values.add(evidence.canonical_value)

            if evidence.is_private_or_reserved:
                advisory_warnings.append(
                    f"Matched private/reserved IP '{evidence.canonical_value}' retained conservatively "
                    "(never auto-elevated to malicious by default)"
                )
            if evidence.conflicts:
                advisory_warnings.append(
                    f"Multi-source conflict exposed for {evidence.ioc_type.value} '{evidence.canonical_value}'"
                )

            if evidence.is_operationally_eligible:
                op_ioc_matches.append(evidence)
                for tid in evidence.related_mitre_techniques:
                    matched_mitre_fields.setdefault(tid, set()).add(
                        f"ioc:{evidence.canonical_value}"
                    )
            else:
                hist_ioc_matches.append(evidence)
                if include_historical:
                    for tid in evidence.related_mitre_techniques:
                        matched_mitre_fields.setdefault(tid, set()).add(
                            f"historical_ioc:{evidence.canonical_value}"
                        )

        active_mitre, hist_mitre, rejected_mitre = self._correlate_mitre(matched_mitre_fields)
        if rejected_mitre:
            advisory_warnings.append(
                f"Rejected unknown/malformed ATT&CK identifiers via REQ-OUTPUT-004: {', '.join(rejected_mitre)}"
            )

        valid_mitre_ids = {m.technique_id for m in active_mitre}
        if include_historical:
            valid_mitre_ids |= {m.technique_id for m in hist_mitre}

        op_refs, hist_refs, ref_warnings, tenant_excluded_count = self._correlate_knowledge_and_playbooks(
            matched_ioc_values=matched_ioc_values,
            valid_mitre_ids=valid_mitre_ids,
            extra_chunks=extra_chunks,
            include_historical=include_historical,
            eval_ts=eval_ts,
            tenant_id=tenant_id,
        )
        advisory_warnings.extend(ref_warnings)

        has_exact_ioc = bool(all_ioc_matches)
        has_weak_only = (not has_exact_ioc) and bool(active_mitre or op_refs or hist_refs)
        has_conflicts = any(bool(m.conflicts) for m in all_ioc_matches)
        has_hist_or_incomplete = bool(hist_ioc_matches or hist_mitre or hist_refs)
        has_untrusted_or_unknown = (
            any(
                tc in (TrustClassificationEnum.UNTRUSTED_EXTERNAL, TrustClassificationEnum.UNKNOWN_TRUST)
                for m in all_ioc_matches
                for tc in m.trust_classifications
            )
            or any(r.trust_classification != TrustClassificationEnum.TRUST_FLAG_FALSE for r in (op_refs + hist_refs))
            or any(m.trust_classification != TrustClassificationEnum.TRUST_FLAG_FALSE for m in (active_mitre + hist_mitre))
        )

        # Count strictly trusted operational matches vs active-lifecycle matches lacking trusted provenance
        trusted_op_count = len(op_ioc_matches)
        untrusted_op_count = sum(
            1
            for m in hist_ioc_matches
            if m.is_lifecycle_active
            and any(
                tc in (TrustClassificationEnum.UNTRUSTED_EXTERNAL, TrustClassificationEnum.UNKNOWN_TRUST)
                for tc in m.trust_classifications
            )
        )

        cid_seed = (
            f"{subject_type.value}|{subject_id}|{eval_ts}|"
            f"{tenant_id or ''}|{len(all_ioc_matches)}|{len(op_refs)}|{rag_retrieval_status or ''}"
        )
        correlation_id = "corr_" + hashlib.sha256(cid_seed.encode("utf-8")).hexdigest()[:24]

        return ReadOnlyCorrelationReport(
            correlation_id=correlation_id,
            subject_type=subject_type,
            subject_id=subject_id,
            rule_id=rule_id,
            rule_family=rule_family,
            tenant_id=tenant_id,
            subject_mitre_tactics=list(subject_mitre_tactics),
            evaluated_at=eval_ts,
            read_only=True,
            action_taken="none_read_only",
            extracted_observables=extracted,
            operationally_eligible_matches=op_ioc_matches,
            historical_or_ineligible_matches=hist_ioc_matches,
            all_ioc_matches=all_ioc_matches,
            active_mitre_context=active_mitre,
            historical_or_revoked_mitre_context=hist_mitre,
            rejected_mitre_ids=rejected_mitre,
            operationally_eligible_references=op_refs,
            historical_or_ineligible_references=hist_refs,
            has_exact_ioc_match=has_exact_ioc,
            has_weak_contextual_only=has_weak_only,
            has_multi_source_conflicts=has_conflicts,
            has_historical_or_incomplete_evidence=has_hist_or_incomplete,
            has_untrusted_or_unknown_trust_evidence=has_untrusted_or_unknown,
            trusted_operational_match_count=trusted_op_count,
            untrusted_or_unknown_operational_match_count=untrusted_op_count,
            tenant_isolated_excluded_count=tenant_excluded_count,
            rag_retrieval_status=rag_retrieval_status,
            rag_dependency_error=rag_dependency_error,
            is_rag_degraded=is_rag_degraded,
            rag_query_count=rag_query_count,
            advisory_warnings=sorted(set(advisory_warnings))[:64],
            extraction_warnings=extraction_warnings[:64],
        )

    def _correlate_mitre(
        self,
        matched_mitre_fields: Dict[str, Set[str]],
    ) -> Tuple[List[MitreCorrelationRef], List[MitreCorrelationRef], List[str]]:
        if not matched_mitre_fields:
            return [], [], []
        val_res = self._mitre_kb.validate_technique_ids(
            sorted(matched_mitre_fields.keys()),
            allow_deprecated=True,
            allow_revoked=True,
        )
        active: List[MitreCorrelationRef] = []
        historical: List[MitreCorrelationRef] = []

        for tid in val_res.valid_technique_ids:
            tech = self._mitre_kb.get_technique(tid)
            if tech is None:
                continue
            fields: Set[str] = set()
            for raw_k, src_fields in matched_mitre_fields.items():
                if raw_k.strip().upper().removeprefix("ATTACK.") == tid:
                    fields.update(src_fields)

            trust = classify_trust_metadata(
                tech.untrusted_data_flags.is_untrusted_data,
                flags=tech.untrusted_data_flags,
            )
            # MITRE knowledge records carry strict boolean `revoked` & `deprecated`
            is_revoked = tech.revoked
            is_active = (is_revoked is False)
            op_ok, op_reason = evaluate_retrieved_chunk_operational_eligibility(
                is_expired=False,
                revoked=is_revoked,
                is_untrusted_data=trust.is_untrusted_data,
                source_id=tech.provenance.source_id,
                collected_at=tech.provenance.ingested_at,
            )
            reason_parts: List[str] = []
            if is_revoked is True:
                reason_parts.append("Revoked ATT&CK technique retained strictly as historical context")
            if tech.deprecated is True:
                reason_parts.append("Deprecated ATT&CK technique retained with deprecation caution")
            if not op_ok and op_reason and is_revoked is not True:
                reason_parts.append(op_reason)
            is_mitre_op_eligible = bool(is_active and tech.deprecated is not True and op_ok)
            reason = None if is_mitre_op_eligible else "; ".join(reason_parts) or None

            ref = MitreCorrelationRef(
                technique_id=tech.technique_id,
                parent_technique_id=tech.parent_technique_id,
                name=tech.name,
                tactics=list(tech.tactics),
                match_strength=MatchStrengthEnum.WEAK_CONTEXTUAL_ASSOCIATION,
                matched_fields=sorted(fields) or ["mitre_techniques"],
                deprecated=tech.deprecated,
                revoked=is_revoked,
                is_untrusted_data=trust.is_untrusted_data,
                trust_classification=trust.trust_classification,
                trust_label=trust.trust_label,
                source_id=tech.provenance.source_id,
                source_version=tech.source_version,
                is_lifecycle_active=is_active,
                is_operationally_eligible=is_mitre_op_eligible,
                eligibility_reason=reason,
            )
            if is_active:
                active.append(ref)
            else:
                historical.append(ref)

        rejected = sorted(
            set(val_res.unknown_technique_ids) | set(val_res.malformed_technique_ids)
        )
        return active, historical, rejected

    def _correlate_knowledge_and_playbooks(
        self,
        *,
        matched_ioc_values: Set[str],
        valid_mitre_ids: Set[str],
        extra_chunks: Sequence[RAGRetrievedChunk],
        include_historical: bool,
        eval_ts: str,
        tenant_id: Optional[str] = None,
    ) -> Tuple[
        List[KnowledgePlaybookCorrelationRef],
        List[KnowledgePlaybookCorrelationRef],
        List[str],
        int,
    ]:
        op_refs: List[KnowledgePlaybookCorrelationRef] = []
        hist_refs: List[KnowledgePlaybookCorrelationRef] = []
        warnings: List[str] = []
        tenant_excluded_count = 0

        # 1. Curated Playbooks
        if self._playbook_corpus is not None:
            for pb in self._playbook_corpus.list_playbooks():
                pb_tenant = validate_strict_tenant_id(getattr(pb, "tenant_id", None), allow_none=True)
                if tenant_id is not None and pb_tenant is not None and pb_tenant != tenant_id:
                    tenant_excluded_count += 1
                    warnings.append(
                        "Excluded cross-tenant curated playbook outside tenant isolation boundary"
                    )
                    continue
                ioc_hits = _match_ioc_refs_case_insensitive(
                    [ioc.canonical_value for ioc in pb.referenced_iocs],
                    matched_ioc_values,
                )
                mitre_hits = _match_mitre_technique_refs(pb.mitre_techniques, valid_mitre_ids)
                if not ioc_hits and not mitre_hits:
                    continue
                strength = (
                    MatchStrengthEnum.EXACT_IOC_MATCH
                    if ioc_hits
                    else MatchStrengthEnum.WEAK_CONTEXTUAL_ASSOCIATION
                )
                fields = (
                    [f"playbook.referenced_iocs[{v}]" for v in ioc_hits]
                    + [f"playbook.mitre_techniques[{m}]" for m in mitre_hits]
                )
                raw_collected_at = (
                    pb.provenance.ingested_at
                    or pb.provenance.updated_at
                    or pb.provenance.published_at
                )
                canon_collected_at, prov_ok, prov_issues = _validate_reference_provenance(
                    document_id=pb.document_id,
                    source_id=pb.source_id,
                    collected_at=raw_collected_at,
                )
                if not prov_ok:
                    warnings.append(
                        sanitize_log_text(
                            f"Curated playbook provenance issue flagged: {'; '.join(prov_issues)}",
                            max_length=160,
                        )
                    )
                life = evaluate_ioc_observation_lifecycle(
                    first_seen=pb.provenance.published_at,
                    last_seen=pb.provenance.updated_at,
                    is_expired=False,
                    revoked=False,
                    reference_now_iso=eval_ts,
                )
                trust = classify_trust_metadata(pb.is_untrusted_data, flags=pb.untrusted_data_flags)
                op_ok, op_reason = evaluate_retrieved_chunk_operational_eligibility(
                    is_expired=life.is_expired,
                    revoked=life.revoked,
                    is_untrusted_data=trust.is_untrusted_data,
                    source_id=pb.source_id,
                    collected_at=canon_collected_at,
                )
                is_ref_op = bool(life.is_lifecycle_active and op_ok and prov_ok)
                ref_reason = None
                if not is_ref_op:
                    if not life.is_lifecycle_active:
                        ref_reason = "; ".join(life.reasons)
                    elif not prov_ok:
                        ref_reason = "; ".join(prov_issues)
                    else:
                        ref_reason = op_reason
                ref = KnowledgePlaybookCorrelationRef(
                    reference_kind="curated_playbook",
                    document_id=pb.document_id,
                    playbook_id=pb.playbook_id,
                    title=pb.title,
                    domain=pb.category.value,
                    source_id=pb.source_id,
                    source_version=pb.source_version,
                    source_uri=pb.provenance.reference_url,
                    collected_at=raw_collected_at or canon_collected_at,
                    tenant_id=pb_tenant,
                    match_strength=strength,
                    matched_fields=fields,
                    matched_on=ioc_hits or mitre_hits,
                    mitre_tactics=[str(t).strip().upper() for t in pb.mitre_tactics if isinstance(t, str) and t.strip()],
                    mitre_techniques=[str(m).strip().upper() for m in pb.mitre_techniques if isinstance(m, str) and m.strip()],
                    ioc_refs=sorted({ioc.canonical_value for ioc in pb.referenced_iocs}),
                    is_expired=life.is_expired,
                    revoked=life.revoked,
                    lifecycle_state=life.lifecycle_state,
                    is_lifecycle_active=life.is_lifecycle_active,
                    is_untrusted_data=trust.is_untrusted_data,
                    trust_classification=trust.trust_classification,
                    trust_label=trust.trust_label,
                    is_operationally_eligible=is_ref_op,
                    eligibility_reason=ref_reason,
                    provenance_valid=prov_ok,
                    provenance_issues=prov_issues,
                )
                if ref.is_operationally_eligible:
                    op_refs.append(ref)
                elif include_historical:
                    hist_refs.append(ref)

        # 2. KnowledgeDocumentInput items
        for doc in self._knowledge_documents:
            bad_key = find_forbidden_knowledge_key(doc.model_dump(mode="python"))
            if bad_key is not None:
                warnings.append(f"KnowledgeDocument skipped due to forbidden key '{bad_key}'")
                continue
            meta = doc.metadata
            tenant_ok, doc_tid, tenant_warn = _check_reference_tenant_isolation(
                raw_tenant_id=getattr(meta, "tenant_id", None),
                extra_metadata=getattr(doc, "extra_metadata", None),
                expected_tenant_id=tenant_id,
            )
            if not tenant_ok:
                tenant_excluded_count += 1
                if tenant_warn:
                    warnings.append(tenant_warn)
                continue

            ioc_hits = _match_ioc_refs_case_insensitive(meta.ioc_refs, matched_ioc_values)
            mitre_hits = _match_mitre_technique_refs(meta.mitre_techniques, valid_mitre_ids)
            if not ioc_hits and not mitre_hits:
                continue
            doc_id = doc.document_id()
            canon_collected_at, prov_ok, prov_issues = _validate_reference_provenance(
                document_id=doc_id,
                source_id=meta.source_id,
                collected_at=meta.collected_at,
            )
            if not prov_ok:
                warnings.append(
                    sanitize_log_text(
                        f"KnowledgeDocument provenance issue flagged: {'; '.join(prov_issues)}",
                        max_length=160,
                    )
                )
            life = evaluate_ioc_observation_lifecycle(
                is_expired=meta.is_expired,
                revoked=meta.revoked,
                reference_now_iso=eval_ts,
            )
            trust = classify_trust_metadata(meta.is_untrusted_data)
            op_ok, op_reason = evaluate_retrieved_chunk_operational_eligibility(
                is_expired=life.is_expired,
                revoked=life.revoked,
                is_untrusted_data=trust.is_untrusted_data,
                source_id=meta.source_id,
                collected_at=canon_collected_at,
            )
            is_doc_op = bool(life.is_lifecycle_active and op_ok and prov_ok)
            doc_reason = None
            if not is_doc_op:
                if not life.is_lifecycle_active:
                    doc_reason = "; ".join(life.reasons)
                elif not prov_ok:
                    doc_reason = "; ".join(prov_issues)
                else:
                    doc_reason = op_reason
            ref = KnowledgePlaybookCorrelationRef(
                reference_kind="knowledge_document",
                document_id=doc_id,
                title=meta.title,
                domain=meta.domain.value,
                source_id=meta.source_id,
                source_version=meta.source_version,
                source_uri=meta.source_uri,
                collected_at=meta.collected_at or canon_collected_at,
                tenant_id=doc_tid,
                match_strength=(
                    MatchStrengthEnum.EXACT_IOC_MATCH
                    if ioc_hits
                    else MatchStrengthEnum.WEAK_CONTEXTUAL_ASSOCIATION
                ),
                matched_fields=(
                    [f"knowledge_document.ioc_refs[{v}]" for v in ioc_hits]
                    + [f"knowledge_document.mitre_techniques[{m}]" for m in mitre_hits]
                ),
                matched_on=ioc_hits or mitre_hits,
                mitre_tactics=list(meta.mitre_tactics),
                mitre_techniques=list(meta.mitre_techniques),
                ioc_refs=list(meta.ioc_refs),
                is_expired=life.is_expired,
                revoked=life.revoked,
                lifecycle_state=life.lifecycle_state,
                is_lifecycle_active=life.is_lifecycle_active,
                is_untrusted_data=trust.is_untrusted_data,
                trust_classification=trust.trust_classification,
                trust_label=trust.trust_label,
                is_operationally_eligible=is_doc_op,
                eligibility_reason=doc_reason,
                provenance_valid=prov_ok,
                provenance_issues=prov_issues,
            )
            if ref.is_operationally_eligible:
                op_refs.append(ref)
            elif include_historical:
                hist_refs.append(ref)

        # 3. RAGRetrievedChunk items (preserving unknown `None` expiry/revocation & never dropping solely on `is_untrusted_data=False`)
        combined_chunks = [*self._retrieved_chunks, *list(extra_chunks)[:MAX_KNOWLEDGE_REFS_CHECKED]]
        seen_chunk_ids: Set[str] = set()
        for ch in combined_chunks:
            if ch.chunk_id in seen_chunk_ids:
                continue
            seen_chunk_ids.add(ch.chunk_id)
            bad_key = find_forbidden_knowledge_key(ch.model_dump(mode="python"))
            if bad_key is not None:
                warnings.append(f"Retrieved chunk skipped due to forbidden key '{bad_key}'")
                continue

            tenant_ok, ch_tid, tenant_warn = _check_reference_tenant_isolation(
                raw_tenant_id=getattr(ch, "tenant_id", None),
                extra_metadata=None,
                expected_tenant_id=tenant_id,
            )
            if not tenant_ok:
                tenant_excluded_count += 1
                if tenant_warn:
                    warnings.append(tenant_warn)
                continue

            ioc_hits = _match_ioc_refs_case_insensitive(ch.ioc_refs, matched_ioc_values)
            mitre_hits = _match_mitre_technique_refs(ch.mitre_techniques, valid_mitre_ids)
            if not ioc_hits and not mitre_hits:
                continue

            canon_collected_at, prov_ok, prov_issues = _validate_reference_provenance(
                document_id=ch.document_id,
                source_id=ch.source_id,
                collected_at=ch.collected_at,
                chunk_index=getattr(ch, "chunk_index", None),
                total_chunks=getattr(ch, "total_chunks", None),
            )
            if not prov_ok:
                warnings.append(
                    sanitize_log_text(
                        f"Retrieved chunk provenance issue flagged: {'; '.join(prov_issues)}",
                        max_length=160,
                    )
                )
            life = evaluate_ioc_observation_lifecycle(
                is_expired=ch.is_expired,
                revoked=ch.revoked,
                reference_now_iso=eval_ts,
            )
            trust = classify_trust_metadata(ch.is_untrusted_data)
            op_ok, op_reason = evaluate_retrieved_chunk_operational_eligibility(
                is_expired=life.is_expired,
                revoked=life.revoked,
                is_untrusted_data=trust.is_untrusted_data,
                source_id=ch.source_id,
                collected_at=canon_collected_at,
            )
            is_chunk_op = bool(life.is_lifecycle_active and op_ok and prov_ok)
            chunk_reason = None
            if not is_chunk_op:
                if not life.is_lifecycle_active:
                    chunk_reason = "; ".join(life.reasons)
                elif not prov_ok:
                    chunk_reason = "; ".join(prov_issues)
                else:
                    chunk_reason = op_reason
            ref = KnowledgePlaybookCorrelationRef(
                reference_kind="qdrant_chunk",
                document_id=ch.document_id,
                chunk_id=ch.chunk_id,
                title=ch.title,
                domain=ch.domain.value,
                source_id=ch.source_id,
                source_version=ch.source_version,
                source_uri=ch.source_uri,
                collected_at=ch.collected_at or canon_collected_at,
                tenant_id=ch_tid,
                match_strength=(
                    MatchStrengthEnum.EXACT_IOC_MATCH
                    if ioc_hits
                    else MatchStrengthEnum.WEAK_CONTEXTUAL_ASSOCIATION
                ),
                matched_fields=(
                    [f"qdrant_chunk.ioc_refs[{v}]" for v in ioc_hits]
                    + [f"qdrant_chunk.mitre_techniques[{m}]" for m in mitre_hits]
                ),
                matched_on=ioc_hits or mitre_hits,
                mitre_tactics=list(ch.mitre_tactics),
                mitre_techniques=list(ch.mitre_techniques),
                ioc_refs=list(ch.ioc_refs),
                is_expired=life.is_expired,
                revoked=life.revoked,
                lifecycle_state=life.lifecycle_state,
                is_lifecycle_active=life.is_lifecycle_active,
                is_untrusted_data=trust.is_untrusted_data,
                trust_classification=trust.trust_classification,
                trust_label=trust.trust_label,
                is_operationally_eligible=is_chunk_op,
                eligibility_reason=chunk_reason,
                provenance_valid=prov_ok,
                provenance_issues=prov_issues,
            )
            if ref.is_operationally_eligible:
                op_refs.append(ref)
            elif include_historical:
                hist_refs.append(ref)

        return op_refs, hist_refs, warnings, tenant_excluded_count


def _build_correlated_ioc_evidence(
    assessment: MultiSourceIOCAssessment,
    extracted_refs: Sequence[ExtractedObservableRef],
) -> CorrelatedIOCEvidence:
    matched_fields = sorted({r.field_path for r in extracted_refs})
    orig_vals: List[str] = []
    for r in extracted_refs:
        if r.original_value not in orig_vals:
            orig_vals.append(r.original_value)

    provenance: List[IOCSourceProvenance] = []
    seen_prov = set()
    mitre_set: Set[str] = set()
    life_states: List[LifecycleStateEnum] = []

    for obs in assessment.observations:
        p = obs.provenance
        pk = (p.source_id, p.feed_batch_id, p.external_record_id, p.evidence_hash)
        if pk not in seen_prov and len(provenance) < 32:
            seen_prov.add(pk)
            provenance.append(p)
        mitre_set.update(obs.related_mitre_techniques)
        if obs.lifecycle.lifecycle_state not in life_states:
            life_states.append(obs.lifecycle.lifecycle_state)

    combined_expired = _combine_optional_bool(
        [o.lifecycle.is_expired for o in assessment.observations], target_bad=True
    )
    combined_revoked = _combine_optional_bool(
        [o.lifecycle.revoked for o in assessment.observations], target_bad=True
    )
    is_priv = any(o.is_private_or_reserved is True for o in assessment.observations) or any(
        r.is_private_or_reserved is True for r in extracted_refs
    )
    reserved_guard = any(o.reserved_guard_applied for o in assessment.observations)

    return CorrelatedIOCEvidence(
        ioc_id=assessment.ioc_id,
        ioc_type=assessment.ioc_type,
        canonical_value=assessment.canonical_value,
        match_strength=MatchStrengthEnum.EXACT_IOC_MATCH,
        matched_fields=matched_fields,
        matched_original_values=orig_vals,
        source_ids=list(assessment.source_ids),
        provenance=provenance,
        source_observations=list(assessment.observations),
        agreement_status=assessment.agreement_status,
        conflicts=list(assessment.conflicts),
        effective_verdict=assessment.effective_verdict,
        effective_confidence=assessment.effective_confidence,
        confidence_range=assessment.confidence_range,
        is_private_or_reserved=is_priv,
        reserved_guard_applied=reserved_guard,
        lifecycle_states=life_states,
        is_expired=combined_expired,
        revoked=combined_revoked,
        is_lifecycle_active=assessment.is_lifecycle_active,
        is_historical=assessment.is_historical,
        trust_classifications=list(assessment.trust_classifications),
        trust_label=_summarize_trust_label(assessment.trust_classifications),
        is_trusted_curated=bool(
            assessment.is_operationally_eligible
            and bool(assessment.observations)
            and all(o.is_untrusted_data is False for o in assessment.observations)
        ),
        is_operationally_eligible=assessment.is_operationally_eligible,
        eligibility_reasons=list(assessment.eligibility_reasons),
        related_mitre_techniques=sorted(mitre_set)[:32],
    )


def _normalize_optional_tenant_id(
    value: Optional[str],
    *,
    field_name: str = "tenant_id",
) -> Optional[str]:
    if value is None:
        return None
    if not isinstance(value, str) or has_unsafe_control_chars(value):
        raise ValueError(f"{field_name} must be a valid single-line identifier")
    cleaned = value.strip().lower()
    if not cleaned:
        raise ValueError(f"{field_name} cannot be blank when explicitly provided")
    if len(cleaned) > 64:
        raise ValueError(f"{field_name} exceeds maximum length of 64 characters")
    return cleaned


def _extract_rule_and_tactic_attribution(
    subject: Any,
) -> Tuple[Optional[str], Optional[str], List[str]]:
    rule_id, rule_family, _ = _extract_subject_rule_and_tenant(subject)

    tactics: List[str] = []
    seen_tactics: Set[str] = set()
    for t in getattr(subject, "mitre_tactics", ()) or ():
        if not isinstance(t, str):
            continue
        tok = t.strip().upper().removeprefix("ATTACK.")
        if tok and tok not in seen_tactics:
            seen_tactics.add(tok)
            tactics.append(tok)
    return rule_id, rule_family, tactics


def _match_ioc_refs_case_insensitive(
    raw_refs: Sequence[Any],
    matched_ioc_values: Set[str],
) -> List[str]:
    if not raw_refs or not matched_ioc_values:
        return []
    exact_map: Dict[str, str] = {v: v for v in matched_ioc_values}
    lower_non_url: Dict[str, str] = {v.lower(): v for v in matched_ioc_values if "://" not in v}
    lower_url_map: Dict[str, str] = {v.lower(): v for v in matched_ioc_values if "://" in v}

    hits: Set[str] = set()
    for raw in raw_refs:
        if not isinstance(raw, str):
            continue
        tok = raw.strip()
        if not tok:
            continue
        if tok in exact_map:
            hits.add(exact_map[tok])
            continue
        if "://" not in tok:
            matched = lower_non_url.get(tok.lower())
            if matched is not None:
                hits.add(matched)
            continue
        try:
            canon_url = normalize_ioc_value(IOCTypeEnum.URL, tok)
            if canon_url in exact_map:
                hits.add(exact_map[canon_url])
                continue
        except Exception:
            pass
        matched_url = lower_url_map.get(tok.lower())
        if matched_url is not None:
            hits.add(matched_url)
    return sorted(hits)


def _match_mitre_technique_refs(
    raw_techniques: Sequence[Any],
    valid_mitre_ids: Set[str],
) -> List[str]:
    if not raw_techniques or not valid_mitre_ids:
        return []
    hits: Set[str] = set()
    for raw in raw_techniques:
        if not isinstance(raw, str):
            continue
        tok = raw.strip().upper().removeprefix("ATTACK.")
        if tok in valid_mitre_ids:
            hits.add(tok)
    return sorted(hits)


def _check_reference_tenant_isolation(
    *,
    raw_tenant_id: Any,
    extra_metadata: Any,
    expected_tenant_id: Optional[str],
) -> Tuple[bool, Optional[str], Optional[str]]:
    if raw_tenant_id is None:
        if isinstance(extra_metadata, Mapping) and "tenant_id" in extra_metadata:
            extra_raw = extra_metadata.get("tenant_id")
            if extra_raw is not None:
                return (
                    False,
                    None,
                    "Excluded knowledge document due to conflicting extra_metadata tenant_id",
                )
        if expected_tenant_id is not None:
            return (
                False,
                None,
                "Excluded knowledge reference with missing or blank tenant_id",
            )
        return True, None, None
    if not isinstance(raw_tenant_id, str) or has_unsafe_control_chars(raw_tenant_id) or not raw_tenant_id.strip():
        return (
            False,
            None,
            "Excluded knowledge reference with missing or blank tenant_id",
        )
    ref_tid = raw_tenant_id.strip().lower()
    if isinstance(extra_metadata, Mapping) and "tenant_id" in extra_metadata:
        extra_raw = extra_metadata.get("tenant_id")
        if not isinstance(extra_raw, str) or has_unsafe_control_chars(extra_raw) or not extra_raw.strip():
            return (
                False,
                ref_tid,
                "Excluded knowledge document due to blank or invalid extra_metadata tenant_id",
            )
        if extra_raw.strip().lower() != ref_tid:
            return (
                False,
                ref_tid,
                "Excluded knowledge document due to conflicting extra_metadata tenant_id",
            )
    if expected_tenant_id is not None and ref_tid != expected_tenant_id:
        return (
            False,
            ref_tid,
            "Excluded cross-tenant knowledge reference outside requested tenant boundary",
        )
    return True, ref_tid, None


def _validate_reference_provenance(
    *,
    document_id: Any,
    source_id: Any,
    collected_at: Any,
    chunk_index: Optional[int] = None,
    total_chunks: Optional[int] = None,
) -> Tuple[Optional[str], bool, List[str]]:
    issues: List[str] = []
    if not isinstance(document_id, str) or has_unsafe_control_chars(document_id) or not document_id.strip():
        issues.append("missing_or_invalid_document_id")
    if not isinstance(source_id, str) or has_unsafe_control_chars(source_id) or not source_id.strip():
        issues.append("missing_or_invalid_source_id")

    canonical_collected: Optional[str] = None
    if not isinstance(collected_at, str) or has_unsafe_control_chars(collected_at) or not collected_at.strip():
        issues.append("missing_or_invalid_collected_at")
    else:
        try:
            canonical_collected = normalize_utc_timestamp_strict(
                collected_at, field_name="collected_at"
            )
        except Exception:
            issues.append("unparseable_collected_at")

    if chunk_index is not None and total_chunks is not None:
        if (
            isinstance(chunk_index, bool)
            or isinstance(total_chunks, bool)
            or not isinstance(chunk_index, int)
            or not isinstance(total_chunks, int)
            or total_chunks < 1
            or chunk_index < 0
            or chunk_index >= total_chunks
        ):
            issues.append("invalid_chunk_span_bounds")

    return canonical_collected, len(issues) == 0, issues


def _build_sanitized_rag_query_for_subject(
    *,
    subject_type: CorrelationSubjectTypeEnum,
    subject: Any,
    extracted: Sequence[ExtractedObservableRef],
) -> str:
    parts: List[str] = []
    raw_title = (
        getattr(subject, "rule_name", None)
        or getattr(subject, "title", None)
        or getattr(subject, "explanation", None)
        or getattr(subject, "matched_condition_summary", None)
    )
    if isinstance(raw_title, str) and raw_title.strip():
        scrubbed = _scrub_secret_text(raw_title)
        sanitized, _ = sanitize_untrusted_threat_text(
            scrubbed, field_name=f"{subject_type.value}.rag_query_text", allow_empty=True
        )
        single = re.sub(r"[\x00-\x1f\x7f-\x9f\r\n\t]+", " ", sanitized).strip()
        if single:
            parts.append(single[:280])

    mitre_tokens = [
        str(m).strip().upper()
        for m in (getattr(subject, "mitre_techniques", ()) or ())
        if isinstance(m, str) and m.strip()
    ][:6]
    if mitre_tokens:
        parts.append("MITRE " + " ".join(mitre_tokens))

    ioc_tokens: List[str] = []
    for ref in extracted[:6]:
        if ref.canonical_value not in ioc_tokens:
            ioc_tokens.append(ref.canonical_value)
    if ioc_tokens:
        parts.append("IOC " + " ".join(ioc_tokens))

    combined = " | ".join(parts).strip()
    if not combined:
        combined = f"Security threat correlation evidence for {subject_type.value}"
    return combined[:512]


async def _execute_readonly_rag_queries(
    *,
    rag_service: Optional[Any],
    query_text: str,
    domains: Optional[Sequence[Union["KnowledgeDomainEnum", str]]],
    tenant_id: Optional[str],
    mitre_technique: Optional[str],
    ioc_ref: Optional[str],
    top_k: int,
    min_score: Optional[float],
    timeout_seconds: Optional[float],
    exclude_expired: bool,
    exclude_revoked: bool,
    exclude_untrusted: bool,
) -> Tuple[List["RAGRetrievedChunk"], str, Optional[str], bool, int, List[str]]:
    from collections.abc import Sequence as AbcSequence
    from pydantic import ValidationError

    from app.knowledge.contracts import (
        EmbeddingTimeoutError,
        EmbeddingUnavailableError,
        KnowledgeDomainEnum,
        KnowledgeStorageTimeoutError,
        KnowledgeStorageUnavailableError,
        KnowledgeValidationError,
        RAGMetadataFilter,
        RAGQueryRequest,
        RAGRetrievalStatusEnum,
    )
    from app.threat_intelligence.persistence import PersistenceUnavailableError

    if rag_service is None:
        return (
            [],
            "unconfigured",
            "No read-only RAG retrieval service supplied",
            True,
            0,
            ["Read-only RAG retrieval skipped: no RAG retrieval service supplied"],
        )

    warnings: List[str] = []
    domain_targets: List[Optional[KnowledgeDomainEnum]]
    if domains is None:
        domain_targets = [None]
    else:
        if isinstance(domains, (str, bytes)) or not isinstance(domains, AbcSequence):
            return (
                [],
                RAGRetrievalStatusEnum.INVALID_QUERY.value,
                "domains must be a non-empty sequence of supported KnowledgeDomainEnum values",
                True,
                0,
                ["Invalid multi-domain specification: expected sequence of domains"],
            )
        if len(domains) == 0:
            return (
                [],
                RAGRetrievalStatusEnum.INVALID_QUERY.value,
                "Empty domains list rejected for multi-domain correlation",
                True,
                0,
                ["Empty domains list rejected fail-closed before RAG fan-out"],
            )
        parsed_domains: List[KnowledgeDomainEnum] = []
        for idx, raw_dom in enumerate(domains):
            if isinstance(raw_dom, KnowledgeDomainEnum):
                parsed_domains.append(raw_dom)
                continue
            if not isinstance(raw_dom, str) or has_unsafe_control_chars(raw_dom) or not raw_dom.strip():
                return (
                    [],
                    RAGRetrievalStatusEnum.INVALID_QUERY.value,
                    f"Malformed domain entry at index {idx}",
                    True,
                    0,
                    [f"Malformed domain entry at domains[{idx}] rejected fail-closed"],
                )
            try:
                parsed_domains.append(KnowledgeDomainEnum(raw_dom.strip().lower()))
            except ValueError:
                clean_tok = _scrub_secret_text(sanitize_log_text(raw_dom, max_length=64))
                return (
                    [],
                    RAGRetrievalStatusEnum.INVALID_QUERY.value,
                    f"Unsupported knowledge domain '{clean_tok}' at index {idx}",
                    True,
                    0,
                    [f"Unsupported knowledge domain '{clean_tok}' at domains[{idx}] rejected fail-closed"],
                )
        dedup_domains = list(dict.fromkeys(parsed_domains))
        if len(dedup_domains) < len(parsed_domains):
            warnings.append(
                f"Deduplicated duplicate domains in multi-domain fan-out ({len(parsed_domains)} -> {len(dedup_domains)})"
            )
        domain_targets = list(dedup_domains[: len(KnowledgeDomainEnum)])

    collected_chunks: List["RAGRetrievedChunk"] = []
    seen_chunk_ids: Set[str] = set()
    query_count = 0
    saw_success = False
    saw_empty = False
    degraded_statuses: List[str] = []
    degraded_errors: List[str] = []
    per_domain_diag: List[str] = []

    candidates = [
        getattr(rag_service, "retrieve_chunks", None),
        getattr(rag_service, "retrieve", None),
    ]
    call_fn = next(
        (fn for fn in candidates if fn is not None and inspect.iscoroutinefunction(fn)),
        None,
    ) or next((fn for fn in candidates if callable(fn)), None)
    if call_fn is None:
        return (
            [],
            "unconfigured",
            "Supplied rag_service lacks retrieve/retrieve_chunks",
            True,
            0,
            ["Read-only RAG retrieval misconfigured cleanly"],
        )

    for dom in domain_targets:
        dom_label = dom.value if dom is not None else "all"
        try:
            metadata_filter = RAGMetadataFilter(
                domain=dom,
                tenant_id=tenant_id,
                mitre_technique=mitre_technique,
                ioc_ref=ioc_ref,
                exclude_expired=exclude_expired,
                exclude_revoked=exclude_revoked,
                exclude_untrusted=exclude_untrusted,
            )
            request = RAGQueryRequest(
                query=query_text,
                top_k=top_k,
                min_score=min_score,
                filters=metadata_filter,
                timeout_seconds=timeout_seconds,
            )
        except (ValidationError, KnowledgeValidationError, ValueError) as exc:
            msg = _scrub_secret_text(sanitize_log_text(str(exc), max_length=200))
            per_domain_diag.append(f"{dom_label}=invalid_query:0")
            return (
                [],
                RAGRetrievalStatusEnum.INVALID_QUERY.value,
                msg or "Invalid RAG correlation query parameters",
                True,
                query_count,
                [*warnings, f"RAG validation failure ({dom_label}): {msg}"],
            )
        query_count += 1
        try:
            call_sig = inspect.signature(call_fn)
            call_kwargs: Dict[str, Any] = {}
            if tenant_id is not None and "tenant_id" in call_sig.parameters:
                call_kwargs["tenant_id"] = tenant_id
            result = await call_fn(request, **call_kwargs)
        except PersistenceUnavailableError as exc:
            msg = _scrub_secret_text(sanitize_log_text(str(exc), max_length=200))
            status_tok = "disabled" if "disabled" in msg.lower() else "unavailable"
            degraded_statuses.append(status_tok)
            degraded_errors.append(msg or "Knowledge persistence unavailable")
            per_domain_diag.append(f"{dom_label}={status_tok}:0")
            warnings.append(f"RAG dependency failure ({dom_label}/{status_tok}): {msg}")
            continue
        except (EmbeddingTimeoutError, KnowledgeStorageTimeoutError, TimeoutError) as exc:
            msg = _scrub_secret_text(sanitize_log_text(str(exc), max_length=200))
            degraded_statuses.append("timeout")
            degraded_errors.append(msg or "Knowledge retrieval timed out")
            per_domain_diag.append(f"{dom_label}=timeout:0")
            warnings.append(f"RAG dependency failure ({dom_label}/timeout): {msg}")
            continue
        except (EmbeddingUnavailableError, KnowledgeStorageUnavailableError, ConnectionError) as exc:
            msg = _scrub_secret_text(sanitize_log_text(str(exc), max_length=200))
            degraded_statuses.append("unavailable")
            degraded_errors.append(msg or "Knowledge retrieval service unavailable")
            per_domain_diag.append(f"{dom_label}=unavailable:0")
            warnings.append(f"RAG dependency failure ({dom_label}/unavailable): {msg}")
            continue
        except KnowledgeValidationError as exc:
            msg = _scrub_secret_text(sanitize_log_text(str(exc), max_length=200))
            degraded_statuses.append("invalid_query")
            degraded_errors.append(msg or "Invalid RAG correlation query")
            per_domain_diag.append(f"{dom_label}=invalid_query:0")
            warnings.append(f"RAG validation failure ({dom_label}): {msg}")
            continue
        except Exception as exc:
            msg = _scrub_secret_text(sanitize_log_text(str(exc), max_length=200))
            degraded_statuses.append("error")
            degraded_errors.append(msg or "Unexpected RAG correlation failure")
            per_domain_diag.append(f"{dom_label}=error:0")
            warnings.append(f"RAG dependency failure ({dom_label}/error): {msg}")
            continue

        if result.status == RAGRetrievalStatusEnum.SUCCESS:
            saw_success = True
            new_hits = 0
            for chunk in result.results:
                if chunk.chunk_id not in seen_chunk_ids:
                    seen_chunk_ids.add(chunk.chunk_id)
                    collected_chunks.append(chunk)
                    new_hits += 1
            per_domain_diag.append(f"{dom_label}=success:{len(result.results)}(unique_added:{new_hits})")
        elif result.status == RAGRetrievalStatusEnum.EMPTY:
            saw_empty = True
            per_domain_diag.append(f"{dom_label}=empty:0")
        else:
            degraded_statuses.append(result.status.value)
            err_txt = _scrub_secret_text(
                sanitize_log_text(result.error_message or result.status.value, max_length=200)
            )
            degraded_errors.append(err_txt)
            per_domain_diag.append(f"{dom_label}={result.status.value}:0")
            warnings.append(f"RAG retrieval degraded ({dom_label}/{result.status.value}): {err_txt}")

    if collected_chunks:
        collected_chunks.sort(
            key=lambda ch: (
                -float(ch.score),
                str(ch.document_id),
                int(ch.chunk_index),
                str(ch.chunk_id),
            )
        )
    if len(domain_targets) > 1 or per_domain_diag:
        warnings.append("Per-domain RAG diagnostics: " + ", ".join(per_domain_diag))

    if degraded_statuses:
        final_status = degraded_statuses[0]
        final_error = "; ".join(dict.fromkeys(degraded_errors))[:256]
        is_degraded = True
    elif saw_success:
        final_status = RAGRetrievalStatusEnum.SUCCESS.value
        final_error = None
        is_degraded = False
    elif saw_empty:
        final_status = RAGRetrievalStatusEnum.EMPTY.value
        final_error = None
        is_degraded = False
    else:
        final_status = RAGRetrievalStatusEnum.EMPTY.value
        final_error = None
        is_degraded = False

    return collected_chunks, final_status, final_error, is_degraded, query_count, warnings
