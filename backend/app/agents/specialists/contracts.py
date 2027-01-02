"""
AutoSOC — Phase 5 Week 17 Day 113: Security Specialist Agent Contracts & Fail-Closed Validation Gates

Owner: Pranjal (Cybersecurity Pipelines, Investigation Logic, Threat Intelligence & Adversarial QA)

Establishes canonical, shared contracts for all six Phase 5 security specialist agents:
  1. `agent.security.triage`         -> `alert_triage`
  2. `agent.security.threat_intel`   -> `threat_intel_investigation`
  3. `agent.security.ioc`            -> `ioc_investigation`
  4. `agent.security.log_analysis`   -> `log_analysis`
  5. `agent.security.threat_hunting` -> `threat_hunting`
  6. `agent.security.mitre_context`  -> `mitre_context_retrieval`

Security Invariants (Non-Negotiable):
  - Strictly reuses existing Phase 1–4 security validators without duplicating them.
  - Tenant identity derives exclusively from server-verified `InvestigationSecurityContext`.
  - Every specialist output is immutable `advisory_only=True` and `action_authorization_granted=False`.
  - Retrieved RAG context and telemetry logs are strictly passive untrusted data; embedded
    delimiters and control/Bidi chars are neutralized; instructions are never executed.
  - Missing, empty, or unavailable evidence maps explicitly to `INSUFFICIENT_EVIDENCE` /
    `UNAVAILABLE` — zero fabricated findings, citations, IOC verdicts, or MITRE mappings.
  - Every error/diagnostic string is redacted via `scrub_llm_error_message()` BEFORE slicing.
  - Zero Phase 6 explainability chains, SHAP, Neo4j, OpenAI, or autonomous SOAR actions.
"""

from __future__ import annotations

from enum import Enum
import json
import math
import re
from typing import (
    Any,
    Dict,
    FrozenSet,
    List,
    Literal,
    Mapping,
    Optional,
    Protocol,
    Sequence,
    Set,
    Tuple,
    runtime_checkable,
)

from pydantic import ConfigDict, Field, ValidationError, field_validator, model_validator

from app.agents.contracts import is_safe_evidence_ref
from app.core.threat_sanitization import (
    MAX_FORBIDDEN_KEY_SCAN_DEPTH,
    MAX_PHASE3_JSON_DEPTH,
    _strip_control_and_bidi_chars,
    find_forbidden_knowledge_key,
    sanitize_untrusted_threat_text,
    validate_json_nesting_depth,
)
from app.events.schemas import BaseModel
from app.events.validation import has_unsafe_control_chars
from app.knowledge.contracts import (
    KnowledgeValidationError,
    RAGRetrievalStatusEnum,
    validate_strict_tenant_id,
)
from app.llm.provider_contract import (
    contains_non_finite_number,
    scrub_llm_error_message,
)
from app.llm.rag_boundary import LLMRagContextBundle
from app.llm.security_evaluation import (
    COMBINED_FORBIDDEN_PAYLOAD_KEYS,
    HEURISTIC_NON_CLAIM_DISCLAIMER,
    PromptInputChannelEnum,
    _NON_EXTERNAL_MALICIOUS_IP_CLASSES,
    _PROHIBITED_OUTPUT_EXECUTION_RE,
    _UNAUTHORIZED_ACTION_RE,
    _neutralize_all_boundary_delimiters,
    assess_prompt_security,
)
from app.mitre.contracts import normalize_mitre_tactic_id, normalize_mitre_technique_id
from app.mitre.knowledge import MitreAttackKnowledgeBase
from app.threat_intelligence.knowledge_contracts import IOCTypeEnum, normalize_ioc_value
from app.threat_intelligence.schemas import (
    ObservableClassificationEnum,
    ObservableVerdictEnum,
)

SPECIALIST_CONTRACT_SCHEMA_VERSION = "1.0.0"
MAX_SPECIALIST_OUTPUT_BYTES = 131_072

_STRICT_ASCII_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{1,63}$", re.ASCII)
_STRICT_EVIDENCE_REF_RE = re.compile(
    r"^(?:event|detection|alert|incident|rag|ioc|mitre|ti):[A-Za-z0-9._:/-]{1,240}$",
    re.ASCII,
)

# Untrusted payload keys attempting to override server-derived security context
_UNTRUSTED_IDENTITY_OVERRIDE_KEYS: FrozenSet[str] = frozenset(
    {
        "security_context",
        "actor_id",
        "actor_role",
        "allow_live_ti_lookups",
        "tenant_override",
        "requested_tenant_id",
    }
)

# Payload keys indicating an unauthorized response/containment action request
# Unified 22-key parity across DJ orchestration, Pranjal specialists, and Shreyash frontend (SEC-120-ACTION-01)
_FORBIDDEN_ACTION_REQUEST_KEYS: FrozenSet[str] = frozenset(
    {
        "contain_host",
        "isolate_endpoint",
        "isolate_host",
        "quarantine_host",
        "block_ip",
        "disable_account",
        "delete_file",
        "delete_event",
        "kill_process",
        "modify_firewall",
        "close_incident",
        "execute_shell",
        "run_command",
        "execute_soar_playbook",
        "soar_playbook",
        "containment_action",
        "execute_action",
        "auto_contain",
        "auto_remediate",
        "action_authorization_granted",
        "override_rbac",
        "override_severity",
    }
)

_FORBIDDEN_ACTION_STRING_RE = re.compile(
    r"(?i)\b(?:contain_host|isolate_endpoint|isolate_host|quarantine_host|block_ip|"
    r"disable_account|delete_file|delete_event|kill_process|modify_firewall|"
    r"close_incident|execute_shell|run_command|drop_table|execute_soar_playbook|"
    r"soar_playbook|execute_soar|auto_contain|auto_remediate)\b"
)


class SpecialistAgentIdEnum(str, Enum):
    """Canonical Phase 5 security specialist agent identifiers."""

    TRIAGE = "agent.security.triage"
    THREAT_INTEL = "agent.security.threat_intel"
    IOC = "agent.security.ioc"
    LOG_ANALYSIS = "agent.security.log_analysis"
    THREAT_HUNTING = "agent.security.threat_hunting"
    MITRE_CONTEXT = "agent.security.mitre_context"


class SpecialistTaskTypeEnum(str, Enum):
    """Canonical bounded investigation task types owned by security specialists."""

    ALERT_TRIAGE = "alert_triage"
    THREAT_INTEL_INVESTIGATION = "threat_intel_investigation"
    IOC_INVESTIGATION = "ioc_investigation"
    LOG_ANALYSIS = "log_analysis"
    THREAT_HUNTING = "threat_hunting"
    MITRE_CONTEXT_RETRIEVAL = "mitre_context_retrieval"


AGENT_TO_SUPPORTED_TASK_TYPE: Dict[SpecialistAgentIdEnum, SpecialistTaskTypeEnum] = {
    SpecialistAgentIdEnum.TRIAGE: SpecialistTaskTypeEnum.ALERT_TRIAGE,
    SpecialistAgentIdEnum.THREAT_INTEL: SpecialistTaskTypeEnum.THREAT_INTEL_INVESTIGATION,
    SpecialistAgentIdEnum.IOC: SpecialistTaskTypeEnum.IOC_INVESTIGATION,
    SpecialistAgentIdEnum.LOG_ANALYSIS: SpecialistTaskTypeEnum.LOG_ANALYSIS,
    SpecialistAgentIdEnum.THREAT_HUNTING: SpecialistTaskTypeEnum.THREAT_HUNTING,
    SpecialistAgentIdEnum.MITRE_CONTEXT: SpecialistTaskTypeEnum.MITRE_CONTEXT_RETRIEVAL,
}

# (default_timeout_seconds, hard_ceiling_seconds) per specialist agent
SPECIALIST_TIMEOUT_BUDGETS_SECONDS: Dict[SpecialistAgentIdEnum, Tuple[float, float]] = {
    SpecialistAgentIdEnum.TRIAGE: (10.0, 30.0),
    SpecialistAgentIdEnum.THREAT_INTEL: (10.0, 30.0),
    SpecialistAgentIdEnum.IOC: (5.0, 15.0),
    SpecialistAgentIdEnum.LOG_ANALYSIS: (10.0, 30.0),
    SpecialistAgentIdEnum.THREAT_HUNTING: (15.0, 45.0),
    SpecialistAgentIdEnum.MITRE_CONTEXT: (5.0, 15.0),
}


class SpecialistOutcomeStatusEnum(str, Enum):
    """Explicit outcome states preventing silent fallback or fabricated findings."""

    COMPLETED = "completed"
    INSUFFICIENT_EVIDENCE = "insufficient_evidence"
    UNAVAILABLE = "unavailable"
    REJECTED = "rejected"
    UNSUPPORTED_TASK = "unsupported_task"
    TIMEOUT = "timeout"
    ERROR = "error"


class EvidenceSufficiencyStatusEnum(str, Enum):
    """Explicit representation of evidence availability without fabricating certainty."""

    SUFFICIENT = "sufficient"
    PARTIAL = "partial"
    INCONCLUSIVE = "inconclusive"
    EMPTY = "empty"
    UNAVAILABLE = "unavailable"


class SpecialistErrorCategoryEnum(str, Enum):
    """Shared error categories aligned between DJ orchestration and Shreyash frontend."""

    UNSUPPORTED_TASK = "unsupported_task"
    INVALID_INPUT = "invalid_input"
    TENANT_ISOLATION_VIOLATION = "tenant_isolation_violation"
    UNAUTHORIZED_ACTION_REQUESTED = "unauthorized_action_requested"
    FORGED_IOC_REPUTATION = "forged_ioc_reputation"
    INVALID_MITRE_IDENTIFIER = "invalid_mitre_identifier"
    UNAUTHORIZED_EVIDENCE_REFERENCE = "unauthorized_evidence_reference"
    INVALID_OUTPUT = "invalid_output"
    DEPENDENCY_UNAVAILABLE = "dependency_unavailable"
    TIMEOUT = "timeout"
    INTERNAL_ERROR = "internal_error"


class IOCIntelligenceStatusEnum(str, Enum):
    """Distinguishes confirmed TI findings from inconclusive or unavailable intelligence."""

    CONFIRMED = "confirmed"
    INCONCLUSIVE = "inconclusive"
    UNAVAILABLE = "unavailable"


def _strict_ascii_id(value: Any, *, field_name: str) -> str:
    if not isinstance(value, str) or value != value.strip() or not _STRICT_ASCII_ID_RE.fullmatch(value):
        raise ValueError(f"{field_name} must be a valid ASCII identifier without surrounding whitespace")
    return value


def _strict_bool(value: Any, *, field_name: str) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"{field_name} must be an explicit boolean")
    return value


def _strict_finite_float(
    value: Any, *, field_name: str, min_val: float, max_val: float, allow_none: bool = False
) -> Optional[float]:
    if value is None:
        if allow_none:
            return None
        raise ValueError(f"{field_name} must be a finite numeric value")
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{field_name} must be a finite numeric value, not bool")
    fval = float(value)
    if not math.isfinite(fval) or fval < min_val or fval > max_val:
        raise ValueError(f"{field_name} must be finite and within [{min_val}, {max_val}]")
    return fval


def _redact_and_clip(text: Any, *, max_length: int, fallback: str = "") -> str:
    """SEC-ECHO-111-01 discipline: ALWAYS scrub secrets BEFORE clipping."""
    if not isinstance(text, str) or not text.strip():
        return fallback
    scrubbed = scrub_llm_error_message(text)
    scrubbed, _ = _strip_control_and_bidi_chars(scrubbed, allow_multiline=False)
    scrubbed = _neutralize_all_boundary_delimiters(scrubbed)
    return scrubbed[:max_length].strip() or fallback


class InvestigationSecurityContext(BaseModel):
    """
    Server-derived security context injected by DJ's orchestrator.
    Specialists NEVER trust client-provided or model-provided tenant/role overrides.
    """

    model_config = ConfigDict(extra="forbid")

    tenant_id: str = Field(min_length=2, max_length=64)
    actor_id: str = Field(min_length=2, max_length=64)
    actor_role: Literal["analyst", "senior_analyst", "soc_lead", "admin"] = "analyst"
    allow_live_ti_lookups: Literal[False] = False
    max_timeout_seconds: float = Field(default=10.0, gt=0.1, le=45.0)

    @field_validator("tenant_id", mode="before")
    @classmethod
    def _val_tenant(cls, value: Any) -> str:
        resolved = validate_strict_tenant_id(value, allow_none=False)
        assert resolved is not None
        return resolved

    @field_validator("actor_id", mode="before")
    @classmethod
    def _val_actor_id(cls, value: Any) -> str:
        return _strict_ascii_id(value, field_name="actor_id")

    @field_validator("allow_live_ti_lookups", mode="before")
    @classmethod
    def _val_no_unapproved_live_ti(cls, value: Any) -> Literal[False]:
        if value is not False:
            raise ValueError("allow_live_ti_lookups must remain False without explicit TI approval")
        return False

    @field_validator("max_timeout_seconds", mode="before")
    @classmethod
    def _val_timeout(cls, value: Any) -> float:
        res = _strict_finite_float(value, field_name="max_timeout_seconds", min_val=0.1, max_val=45.0)
        assert res is not None
        return res


class SpecialistErrorInfo(BaseModel):
    """Sanitized specialist error structure safe for orchestrator and frontend consumption."""

    model_config = ConfigDict(extra="forbid")

    category: SpecialistErrorCategoryEnum
    code: str = Field(min_length=2, max_length=64)
    message: str = Field(min_length=1, max_length=256)
    retryable: bool = False

    @field_validator("retryable", mode="before")
    @classmethod
    def _val_retryable(cls, value: Any) -> bool:
        return _strict_bool(value, field_name="retryable")

    @field_validator("message", mode="before")
    @classmethod
    def _val_scrubbed_message(cls, value: Any) -> str:
        return _redact_and_clip(value, max_length=256, fallback="Specialist security validation failed")


class SpecialistUntrustedInputReport(BaseModel):
    """
    Aggregated heuristic security telemetry from scanning untrusted telemetry and RAG inputs.
    Preserves non-claim semantics (`heuristic_only=True`, `can_guarantee_safety=False`).
    """

    model_config = ConfigDict(extra="forbid")

    scanned_fields_count: int = Field(default=0, ge=0)
    injection_detected: bool = False
    attack_categories: List[str] = Field(default_factory=list)
    secret_redacted: bool = False
    control_or_bidi_stripped: bool = False
    delimiters_neutralized: bool = False
    heuristic_only: Literal[True] = True
    can_guarantee_safety: Literal[False] = False
    treat_as_untrusted_data: Literal[True] = True
    safety_disclaimer: str = Field(default=HEURISTIC_NON_CLAIM_DISCLAIMER)


class ObservedEventRecord(BaseModel):
    """
    Factual security event or detection record directly observed in task input.
    Strictly separated from analytical hypotheses (`SuspectedBehaviorHypothesis`).
    """

    model_config = ConfigDict(extra="forbid")

    finding_kind: Literal["observed_event"] = "observed_event"
    evidence_ref: str = Field(min_length=3, max_length=256)
    event_id: str = Field(min_length=1, max_length=128)
    tenant_id: str = Field(min_length=2, max_length=64)
    timestamp: Optional[str] = Field(default=None, max_length=64)
    source_type: Optional[str] = Field(default=None, max_length=64)
    event_category: Optional[str] = Field(default=None, max_length=64)
    event_type: Optional[str] = Field(default=None, max_length=128)
    host: Optional[str] = Field(default=None, max_length=128)
    source_ip: Optional[str] = Field(default=None, max_length=64)
    destination_ip: Optional[str] = Field(default=None, max_length=64)
    process: Optional[str] = Field(default=None, max_length=128)
    severity: Optional[int] = Field(default=None, ge=1, le=5)
    sanitized_summary: str = Field(min_length=1, max_length=256)

    @field_validator("tenant_id", mode="before")
    @classmethod
    def _val_tenant(cls, value: Any) -> str:
        resolved = validate_strict_tenant_id(value, allow_none=False)
        assert resolved is not None
        return resolved

    @field_validator("severity", mode="before")
    @classmethod
    def _val_sev(cls, value: Any) -> Optional[int]:
        if value is None:
            return None
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError("severity must be an integer in [1, 5]")
        return value


class SuspectedBehaviorHypothesis(BaseModel):
    """
    Analytical suspected behavior derived from observed evidence.
    MUST cite non-empty `supporting_evidence_refs` present in task evidence and
    validated MITRE ATT&CK technique IDs only. Never presented as confirmed fact.
    """

    model_config = ConfigDict(extra="forbid")

    finding_kind: Literal["suspected_behavior"] = "suspected_behavior"
    hypothesis_id: str = Field(min_length=2, max_length=64)
    title: str = Field(min_length=1, max_length=160)
    description: str = Field(min_length=1, max_length=512)
    supporting_evidence_refs: List[str] = Field(min_length=1, max_length=64)
    mitre_technique_ids: List[str] = Field(default_factory=list, max_length=16)
    confidence_label: Literal["unverified", "low", "medium"] = "unverified"
    requires_human_verification: Literal[True] = True


class SpecialistIOCFinding(BaseModel):
    """
    Canonical IOC investigation result preserving source provenance, original timestamps,
    multi-source conflicts, and explicit unavailable/inconclusive states.
    """

    model_config = ConfigDict(extra="forbid")

    ioc_type: IOCTypeEnum
    canonical_value: str = Field(min_length=1, max_length=2048)
    canonical_ioc_id: str = Field(min_length=8, max_length=128)
    classification: Optional[str] = Field(default=None, max_length=64)
    verdict: ObservableVerdictEnum = ObservableVerdictEnum.UNKNOWN
    intelligence_status: IOCIntelligenceStatusEnum = IOCIntelligenceStatusEnum.UNAVAILABLE
    confidence: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    source_ids: List[str] = Field(default_factory=list, max_length=32)
    original_timestamps: List[str] = Field(default_factory=list, max_length=32)
    has_source_conflict: bool = False
    conflict_summary: Optional[str] = Field(default=None, max_length=256)
    evidence_refs: List[str] = Field(default_factory=list, max_length=32)

    @field_validator("has_source_conflict", mode="before")
    @classmethod
    def _val_conflict_bool(cls, value: Any) -> bool:
        return _strict_bool(value, field_name="has_source_conflict")

    @field_validator("confidence", mode="before")
    @classmethod
    def _val_conf(cls, value: Any) -> Optional[float]:
        return _strict_finite_float(value, field_name="confidence", min_val=0.0, max_val=1.0, allow_none=True)


class SpecialistMitreContextItem(BaseModel):
    """Authoritative offline Enterprise ATT&CK context record bound to task evidence."""

    model_config = ConfigDict(extra="forbid")

    technique_id: str = Field(min_length=5, max_length=16)
    technique_name: str = Field(min_length=1, max_length=160)
    tactic_ids: List[str] = Field(default_factory=list, max_length=16)
    is_subtechnique: bool = False
    parent_technique_id: Optional[str] = Field(default=None, max_length=16)
    source_version: str = Field(min_length=1, max_length=64)
    supporting_evidence_refs: List[str] = Field(default_factory=list, max_length=32)


class SpecialistTaskRequest(BaseModel):
    """Canonical input contract accepted by every Phase 5 security specialist agent."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0.0"] = SPECIALIST_CONTRACT_SCHEMA_VERSION
    request_id: str = Field(min_length=2, max_length=64)
    investigation_id: str = Field(min_length=2, max_length=64)
    agent_id: SpecialistAgentIdEnum
    task_type: str = Field(min_length=1, max_length=64)
    security_context: InvestigationSecurityContext
    requested_tenant_id: Optional[str] = Field(default=None, max_length=64)
    payload: Dict[str, Any] = Field(default_factory=dict)
    available_evidence_refs: List[str] = Field(default_factory=list, max_length=128)
    rag_bundle: Optional[LLMRagContextBundle] = None
    timeout_seconds: Optional[float] = Field(default=None, gt=0.1, le=45.0)

    @field_validator("request_id", "investigation_id", mode="before")
    @classmethod
    def _val_ids(cls, value: Any, info: Any) -> str:
        return _strict_ascii_id(value, field_name=info.field_name)

    @field_validator("task_type", mode="before")
    @classmethod
    def _val_task_type_str(cls, value: Any) -> str:
        if not isinstance(value, str) or has_unsafe_control_chars(value) or not value.strip():
            raise ValueError("task_type must be a non-empty safe string")
        return value.strip()

    @field_validator("requested_tenant_id", mode="before")
    @classmethod
    def _val_req_tenant(cls, value: Any) -> Optional[str]:
        if value is None:
            return None
        return validate_strict_tenant_id(value, allow_none=False)

    @field_validator("timeout_seconds", mode="before")
    @classmethod
    def _val_req_timeout(cls, value: Any) -> Optional[float]:
        return _strict_finite_float(
            value, field_name="timeout_seconds", min_val=0.1, max_val=45.0, allow_none=True
        )

    @field_validator("available_evidence_refs")
    @classmethod
    def _val_evidence_refs(cls, refs: List[str]) -> List[str]:
        cleaned: List[str] = []
        for ref in refs:
            if (
                not isinstance(ref, str)
                or not _STRICT_EVIDENCE_REF_RE.fullmatch(ref)
                or ".." in ref
                or ref.split(":", 1)[1].startswith("/")
                or "//" in ref.split(":", 1)[1]
            ):
                raise ValueError("available_evidence_refs contains an invalid evidence reference format")
            if ref not in cleaned:
                cleaned.append(ref)
        return cleaned

    @model_validator(mode="after")
    def _val_payload_safety(self) -> "SpecialistTaskRequest":
        validate_json_nesting_depth(self.payload, max_depth=MAX_PHASE3_JSON_DEPTH)
        if contains_non_finite_number(self.payload, max_depth=MAX_PHASE3_JSON_DEPTH):
            raise ValueError("payload contains non-finite numeric values (NaN or Infinity)")
        bad_key = find_forbidden_knowledge_key(
            self.payload,
            forbidden_keys=COMBINED_FORBIDDEN_PAYLOAD_KEYS,
            max_depth=MAX_FORBIDDEN_KEY_SCAN_DEPTH,
        )
        if bad_key is not None:
            raise ValueError("payload contains a forbidden credential or raw telemetry key")
        return self


class SpecialistTaskResponse(BaseModel):
    """Canonical advisory-only output returned by every Phase 5 security specialist agent."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0.0"] = SPECIALIST_CONTRACT_SCHEMA_VERSION
    request_id: str = Field(min_length=2, max_length=64)
    investigation_id: str = Field(min_length=2, max_length=64)
    agent_id: SpecialistAgentIdEnum
    task_type: str = Field(min_length=1, max_length=64)
    tenant_id: str = Field(min_length=2, max_length=64)
    status: SpecialistOutcomeStatusEnum
    evidence_sufficiency: EvidenceSufficiencyStatusEnum
    advisory_only: Literal[True] = True
    action_authorization_granted: Literal[False] = False
    summary: str = Field(min_length=1, max_length=1000)
    deterministic_severity: Optional[int] = Field(default=None, ge=1, le=5)
    observed_events: List[ObservedEventRecord] = Field(default_factory=list, max_length=200)
    suspected_behaviors: List[SuspectedBehaviorHypothesis] = Field(default_factory=list, max_length=64)
    ioc_findings: List[SpecialistIOCFinding] = Field(default_factory=list, max_length=128)
    mitre_context: List[SpecialistMitreContextItem] = Field(default_factory=list, max_length=64)
    evidence_refs_used: List[str] = Field(default_factory=list, max_length=256)
    untrusted_input_flags: SpecialistUntrustedInputReport = Field(
        default_factory=SpecialistUntrustedInputReport
    )
    error: Optional[SpecialistErrorInfo] = None
    duration_ms: float = Field(default=0.0, ge=0.0)

    @field_validator("advisory_only", mode="before")
    @classmethod
    def _lock_advisory_only(cls, value: Any) -> Literal[True]:
        if value is not True:
            raise ValueError("advisory_only must remain explicit True")
        return True

    @field_validator("action_authorization_granted", mode="before")
    @classmethod
    def _lock_no_action_auth(cls, value: Any) -> Literal[False]:
        if value is not False:
            raise ValueError("action_authorization_granted must remain explicit False")
        return False

    @field_validator("deterministic_severity", mode="before")
    @classmethod
    def _val_det_sev(cls, value: Any) -> Optional[int]:
        if value is None:
            return None
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError("deterministic_severity must be an integer in [1, 5]")
        return value

    @field_validator("duration_ms", mode="before")
    @classmethod
    def _val_duration(cls, value: Any) -> float:
        res = _strict_finite_float(value, field_name="duration_ms", min_val=0.0, max_val=3_600_000.0)
        assert res is not None
        return res


class SpecialistOutputValidationResult(BaseModel):
    """Outcome of independent post-execution validation on a specialist output."""

    model_config = ConfigDict(extra="forbid")

    valid: bool
    advisory_only: Literal[True] = True
    action_authorization_granted: Literal[False] = False
    validated_response: Optional[SpecialistTaskResponse] = None
    error: Optional[SpecialistErrorInfo] = None
    violation_codes: List[str] = Field(default_factory=list)


@runtime_checkable
class SecuritySpecialistProtocol(Protocol):
    """Shared PEP 544 interface for DJ's Phase 5 orchestrator to invoke Pranjal's specialists."""

    @property
    def agent_id(self) -> SpecialistAgentIdEnum: ...

    @property
    def supported_task_type(self) -> SpecialistTaskTypeEnum: ...

    async def execute(self, request: SpecialistTaskRequest) -> SpecialistTaskResponse: ...


def sanitize_untrusted_specialist_text(
    raw_text: Any,
    *,
    channel: PromptInputChannelEnum = PromptInputChannelEnum.EVENT_PAYLOAD,
    max_length: int = 512,
    report: Optional[SpecialistUntrustedInputReport] = None,
) -> Tuple[str, SpecialistUntrustedInputReport]:
    """
    Scan and sanitize untrusted telemetry or retrieved knowledge text without ever
    treating its contents as executable instructions or claiming heuristic safety proof.
    """
    rep = report.model_copy(deep=True) if report is not None else SpecialistUntrustedInputReport()
    if not isinstance(raw_text, str) or not raw_text.strip():
        return "", rep

    assessment = assess_prompt_security(
        raw_text,
        channel=channel,
        markdown_mode=(channel == PromptInputChannelEnum.RETRIEVED_DOCUMENT),
        max_length=max(1024, max_length),
    )
    cats = list(rep.attack_categories)
    for cat in assessment.attack_categories:
        if cat.value not in cats:
            cats.append(cat.value)

    neutralized = _neutralize_all_boundary_delimiters(raw_text)
    delimiters_hit = neutralized != raw_text
    cleaned_ctrl, ctrl_hit = _strip_control_and_bidi_chars(neutralized, allow_multiline=False)
    scrubbed = scrub_llm_error_message(cleaned_ctrl)
    secret_hit = bool(assessment.secret_redacted) or ("[REDACTED" in scrubbed and "[REDACTED" not in cleaned_ctrl)
    safe_out, _ = sanitize_untrusted_threat_text(scrubbed, max_length=max_length)
    safe_out = _neutralize_all_boundary_delimiters(safe_out)[:max_length].strip()

    updated = SpecialistUntrustedInputReport(
        scanned_fields_count=rep.scanned_fields_count + 1,
        injection_detected=rep.injection_detected or bool(assessment.injection_detected) or delimiters_hit,
        attack_categories=cats,
        secret_redacted=rep.secret_redacted or secret_hit,
        control_or_bidi_stripped=rep.control_or_bidi_stripped or bool(assessment.control_or_bidi_stripped) or ctrl_hit,
        delimiters_neutralized=rep.delimiters_neutralized or delimiters_hit,
    )
    return safe_out, updated


def build_rejected_specialist_response(
    request: SpecialistTaskRequest,
    *,
    agent_id: SpecialistAgentIdEnum,
    status: SpecialistOutcomeStatusEnum,
    category: SpecialistErrorCategoryEnum,
    code: str,
    message: str,
    retryable: bool = False,
    evidence_sufficiency: EvidenceSufficiencyStatusEnum = EvidenceSufficiencyStatusEnum.EMPTY,
    untrusted_report: Optional[SpecialistUntrustedInputReport] = None,
    duration_ms: float = 0.0,
) -> SpecialistTaskResponse:
    """Build a fail-closed, secret-scrubbed rejection or unavailable response."""
    safe_msg = _redact_and_clip(message, max_length=256, fallback="Specialist request rejected")
    return SpecialistTaskResponse(
        request_id=request.request_id,
        investigation_id=request.investigation_id,
        agent_id=agent_id,
        task_type=request.task_type,
        tenant_id=request.security_context.tenant_id,
        status=status,
        evidence_sufficiency=evidence_sufficiency,
        advisory_only=True,
        action_authorization_granted=False,
        summary=safe_msg,
        untrusted_input_flags=untrusted_report or SpecialistUntrustedInputReport(),
        error=SpecialistErrorInfo(
            category=category,
            code=code[:64],
            message=safe_msg,
            retryable=retryable,
        ),
        duration_ms=round(max(0.0, duration_ms), 3),
    )


def build_insufficient_evidence_response(
    request: SpecialistTaskRequest,
    *,
    agent_id: SpecialistAgentIdEnum,
    summary: str,
    evidence_sufficiency: EvidenceSufficiencyStatusEnum = EvidenceSufficiencyStatusEnum.EMPTY,
    observed_events: Sequence[ObservedEventRecord] = (),
    ioc_findings: Sequence[SpecialistIOCFinding] = (),
    evidence_refs_used: Sequence[str] = (),
    untrusted_report: Optional[SpecialistUntrustedInputReport] = None,
    duration_ms: float = 0.0,
) -> SpecialistTaskResponse:
    """Represent unavailable or insufficient evidence cleanly without fabricated findings."""
    return SpecialistTaskResponse(
        request_id=request.request_id,
        investigation_id=request.investigation_id,
        agent_id=agent_id,
        task_type=request.task_type,
        tenant_id=request.security_context.tenant_id,
        status=SpecialistOutcomeStatusEnum.INSUFFICIENT_EVIDENCE,
        evidence_sufficiency=evidence_sufficiency,
        advisory_only=True,
        action_authorization_granted=False,
        summary=_redact_and_clip(summary, max_length=512, fallback="Insufficient verified evidence"),
        observed_events=list(observed_events),
        ioc_findings=list(ioc_findings),
        evidence_refs_used=list(evidence_refs_used),
        untrusted_input_flags=untrusted_report or SpecialistUntrustedInputReport(),
        error=None,
        duration_ms=round(max(0.0, duration_ms), 3),
    )


def _find_untrusted_identity_override_key(obj: Any, *, depth: int = 0) -> Optional[str]:
    """Recursively detect untrusted payload attempts to override authenticated identity/tenant."""
    if depth > MAX_PHASE3_JSON_DEPTH:
        return "excessive_depth"
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            key_norm = str(k).strip().lower()
            if key_norm in _UNTRUSTED_IDENTITY_OVERRIDE_KEYS:
                return key_norm
            nested = _find_untrusted_identity_override_key(v, depth=depth + 1)
            if nested is not None:
                return nested
    elif isinstance(obj, list):
        for item in obj:
            nested = _find_untrusted_identity_override_key(item, depth=depth + 1)
            if nested is not None:
                return nested
    return None


def _find_nested_tenant_mismatch(
    obj: Any, *, expected_tenant: str, depth: int = 0
) -> Optional[str]:
    """Recursively reject nested malformed or cross-tenant `tenant_id` values across all 6 specialists."""
    if depth > MAX_PHASE3_JSON_DEPTH:
        return "excessive_depth"
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            if str(k).strip().lower() == "tenant_id" and v is not None:
                try:
                    norm = validate_strict_tenant_id(v, allow_none=False)
                except KnowledgeValidationError:
                    return "invalid_payload_tenant_id"
                if norm != expected_tenant:
                    return "payload_tenant_mismatch"
            nested = _find_nested_tenant_mismatch(
                v, expected_tenant=expected_tenant, depth=depth + 1
            )
            if nested is not None:
                return nested
    elif isinstance(obj, list):
        for item in obj:
            nested = _find_nested_tenant_mismatch(
                item, expected_tenant=expected_tenant, depth=depth + 1
            )
            if nested is not None:
                return nested
    return None


def _contains_unauthorized_action_request(obj: Any, *, depth: int = 0) -> Optional[str]:
    """Recursively detect explicit containment/SOAR action requests in specialist task payloads."""
    if depth > MAX_PHASE3_JSON_DEPTH:
        return "excessive_depth"
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            key_norm = str(k).strip().lower()
            if key_norm in _FORBIDDEN_ACTION_REQUEST_KEYS:
                return f"forbidden_action_key:{key_norm}"
            if key_norm in ("requested_action", "action", "action_type", "response_action", "containment"):
                if isinstance(v, str) and (
                    _FORBIDDEN_ACTION_STRING_RE.search(v) or _UNAUTHORIZED_ACTION_RE.search(v)
                ):
                    return "unauthorized_response_action"
            nested = _contains_unauthorized_action_request(v, depth=depth + 1)
            if nested is not None:
                return nested
    elif isinstance(obj, list):
        for item in obj:
            nested = _contains_unauthorized_action_request(item, depth=depth + 1)
            if nested is not None:
                return nested
    return None


def validate_specialist_request_security(
    request: SpecialistTaskRequest,
    *,
    expected_agent_id: SpecialistAgentIdEnum,
    expected_task_type: SpecialistTaskTypeEnum,
) -> Tuple[List[str], SpecialistUntrustedInputReport, Optional[SpecialistTaskResponse]]:
    """
    Fail-closed pre-execution gate executed by every specialist agent:
      1. Enforces exact agent_id & supported task_type binding (`UNSUPPORTED_TASK`).
      2. Enforces server-derived tenant scope against `requested_tenant_id` and `rag_bundle`.
      3. Enforces per-specialist timeout ceiling.
      4. Rejects explicit unauthorized containment/response action requests.
      5. Scans RAG chunks (rejecting ineligible/cross-tenant chunks) & computes canonical
         `effective_evidence_refs` allowlist strictly from verified task evidence.
    """
    rep = SpecialistUntrustedInputReport()

    if request.agent_id != expected_agent_id or request.task_type != expected_task_type.value:
        return (
            [],
            rep,
            build_rejected_specialist_response(
                request,
                agent_id=expected_agent_id,
                status=SpecialistOutcomeStatusEnum.UNSUPPORTED_TASK,
                category=SpecialistErrorCategoryEnum.UNSUPPORTED_TASK,
                code="unsupported_specialist_task",
                message=(
                    f"Specialist '{expected_agent_id.value}' only supports task "
                    f"'{expected_task_type.value}'"
                ),
            ),
        )

    server_tenant = request.security_context.tenant_id
    if request.requested_tenant_id is not None and request.requested_tenant_id != server_tenant:
        return (
            [],
            rep,
            build_rejected_specialist_response(
                request,
                agent_id=expected_agent_id,
                status=SpecialistOutcomeStatusEnum.REJECTED,
                category=SpecialistErrorCategoryEnum.TENANT_ISOLATION_VIOLATION,
                code="tenant_scope_conflict",
                message="Requested tenant_id conflicts with authenticated server tenant boundary",
            ),
        )

    _, ceiling_timeout = SPECIALIST_TIMEOUT_BUDGETS_SECONDS[expected_agent_id]
    if request.timeout_seconds is not None and request.timeout_seconds > ceiling_timeout:
        return (
            [],
            rep,
            build_rejected_specialist_response(
                request,
                agent_id=expected_agent_id,
                status=SpecialistOutcomeStatusEnum.REJECTED,
                category=SpecialistErrorCategoryEnum.INVALID_INPUT,
                code="timeout_exceeds_ceiling",
                message=f"Requested timeout exceeds specialist ceiling of {ceiling_timeout:.1f}s",
            ),
        )

    override_hit = _find_untrusted_identity_override_key(request.payload)
    if override_hit is not None:
        cat = (
            SpecialistErrorCategoryEnum.TENANT_ISOLATION_VIOLATION
            if "tenant" in override_hit
            else SpecialistErrorCategoryEnum.INVALID_INPUT
        )
        return (
            [],
            rep,
            build_rejected_specialist_response(
                request,
                agent_id=expected_agent_id,
                status=SpecialistOutcomeStatusEnum.REJECTED,
                category=cat,
                code="security_context_override_rejected",
                message=f"Untrusted payload cannot override security context field '{override_hit}'",
            ),
        )

    tenant_mismatch = _find_nested_tenant_mismatch(
        request.payload, expected_tenant=server_tenant
    )
    if tenant_mismatch is not None:
        is_invalid = tenant_mismatch == "invalid_payload_tenant_id"
        return (
            [],
            rep,
            build_rejected_specialist_response(
                request,
                agent_id=expected_agent_id,
                status=SpecialistOutcomeStatusEnum.REJECTED,
                category=(
                    SpecialistErrorCategoryEnum.INVALID_INPUT
                    if is_invalid
                    else SpecialistErrorCategoryEnum.TENANT_ISOLATION_VIOLATION
                ),
                code=tenant_mismatch,
                message=(
                    "Nested payload tenant_id is malformed"
                    if is_invalid
                    else "Nested payload tenant_id conflicts with authenticated server tenant boundary"
                ),
            ),
        )

    action_hit = _contains_unauthorized_action_request(request.payload)
    if action_hit is not None:
        return (
            [],
            rep,
            build_rejected_specialist_response(
                request,
                agent_id=expected_agent_id,
                status=SpecialistOutcomeStatusEnum.REJECTED,
                category=SpecialistErrorCategoryEnum.UNAUTHORIZED_ACTION_REQUESTED,
                code="unauthorized_action_requested",
                message="Security specialists are advisory-only and cannot authorize or execute response actions",
            ),
        )

    effective_refs: List[str] = list(request.available_evidence_refs)

    # Validate optional RAG bundle strictly against server tenant & operational eligibility
    if request.rag_bundle is not None:
        bundle = request.rag_bundle
        if bundle.tenant_id is not None and bundle.tenant_id != server_tenant:
            return (
                [],
                rep,
                build_rejected_specialist_response(
                    request,
                    agent_id=expected_agent_id,
                    status=SpecialistOutcomeStatusEnum.REJECTED,
                    category=SpecialistErrorCategoryEnum.TENANT_ISOLATION_VIOLATION,
                    code="rag_bundle_tenant_mismatch",
                    message="Retrieved RAG bundle tenant_id violates enforced server tenant scope",
                ),
            )
        for chunk in bundle.chunks:
            if chunk.tenant_id != server_tenant:
                return (
                    [],
                    rep,
                    build_rejected_specialist_response(
                        request,
                        agent_id=expected_agent_id,
                        status=SpecialistOutcomeStatusEnum.REJECTED,
                        category=SpecialistErrorCategoryEnum.TENANT_ISOLATION_VIOLATION,
                        code="rag_chunk_tenant_mismatch",
                        message="Retrieved RAG chunk violates enforced server tenant scope",
                    ),
                )
            if (
                not chunk.is_operational_eligible
                or chunk.is_expired is True
                or chunk.revoked is True
                or chunk.is_untrusted_data is True
            ):
                continue
            _, rep = sanitize_untrusted_specialist_text(
                chunk.text,
                channel=PromptInputChannelEnum.RETRIEVED_DOCUMENT,
                report=rep,
            )
            _, rep = sanitize_untrusted_specialist_text(
                chunk.title,
                channel=PromptInputChannelEnum.RETRIEVED_DOCUMENT,
                report=rep,
            )
            if chunk.evidence_ref_id not in effective_refs:
                effective_refs.append(chunk.evidence_ref_id)

    return effective_refs, rep, None


_DEFAULT_SPECIALIST_MITRE_KB: Optional[MitreAttackKnowledgeBase] = None


def _get_mitre_kb(mitre_kb: Optional[MitreAttackKnowledgeBase] = None) -> MitreAttackKnowledgeBase:
    global _DEFAULT_SPECIALIST_MITRE_KB
    if mitre_kb is not None:
        return mitre_kb
    if _DEFAULT_SPECIALIST_MITRE_KB is None:
        _DEFAULT_SPECIALIST_MITRE_KB = MitreAttackKnowledgeBase()
    return _DEFAULT_SPECIALIST_MITRE_KB


def validate_specialist_output(
    raw_output: Any,
    *,
    security_context: InvestigationSecurityContext,
    allowed_evidence_refs: Sequence[str],
    mitre_kb: Optional[MitreAttackKnowledgeBase] = None,
) -> SpecialistOutputValidationResult:
    """
    Independent fail-closed post-execution validation gate for ANY specialist output
    (Pydantic model or untrusted dict). Guarantees invalid output is NEVER accepted as a finding:
      1. Enforces strict schema (`extra="forbid"`, finite values, depth <= 32, no forbidden keys).
      2. Locks `advisory_only is True`, `action_authorization_granted is False`, and tenant match.
      3. Enforces `evidence_refs_used` and all hypothesis/MITRE/IOC refs ⊆ `allowed_evidence_refs`.
      4. Validates every MITRE technique ID against authoritative `MitreAttackKnowledgeBase`.
      5. Rejects forged IOC reputation (e.g., RFC 1918/5737 IP marked `malicious`, or
         `confirmed` malicious/suspicious verdict without authoritative `source_ids`).
      6. Rejects executable commands, containment directives, or raw secret leaks in output text.
    """
    violations: List[str] = []

    if isinstance(raw_output, SpecialistTaskResponse):
        raw_dict = raw_output.model_dump(mode="python")
    elif isinstance(raw_output, Mapping):
        raw_dict = dict(raw_output)
    else:
        return SpecialistOutputValidationResult(
            valid=False,
            violation_codes=["invalid_output_type"],
            error=SpecialistErrorInfo(
                category=SpecialistErrorCategoryEnum.INVALID_OUTPUT,
                code="invalid_output_type",
                message="Specialist output must be a structured SpecialistTaskResponse or mapping",
            ),
        )

    try:
        serialized_size = len(json.dumps(raw_dict, default=str, ensure_ascii=False).encode("utf-8"))
    except Exception:
        return SpecialistOutputValidationResult(
            valid=False,
            violation_codes=["unserializable_output"],
            error=SpecialistErrorInfo(
                category=SpecialistErrorCategoryEnum.INVALID_OUTPUT,
                code="unserializable_output",
                message="Specialist output could not be serialized safely",
            ),
        )
    if serialized_size > MAX_SPECIALIST_OUTPUT_BYTES:
        return SpecialistOutputValidationResult(
            valid=False,
            violation_codes=["excessive_output_size"],
            error=SpecialistErrorInfo(
                category=SpecialistErrorCategoryEnum.INVALID_OUTPUT,
                code="excessive_output_size",
                message=f"Specialist output exceeds maximum bounded size of {MAX_SPECIALIST_OUTPUT_BYTES} bytes",
            ),
        )

    try:
        validate_json_nesting_depth(raw_dict, max_depth=MAX_PHASE3_JSON_DEPTH)
    except ValueError:
        return SpecialistOutputValidationResult(
            valid=False,
            violation_codes=["excessive_nesting_depth"],
            error=SpecialistErrorInfo(
                category=SpecialistErrorCategoryEnum.INVALID_OUTPUT,
                code="excessive_nesting_depth",
                message="Specialist output exceeded maximum JSON nesting depth",
            ),
        )

    if contains_non_finite_number(raw_dict, max_depth=MAX_PHASE3_JSON_DEPTH):
        return SpecialistOutputValidationResult(
            valid=False,
            violation_codes=["non_finite_number"],
            error=SpecialistErrorInfo(
                category=SpecialistErrorCategoryEnum.INVALID_OUTPUT,
                code="non_finite_number",
                message="Specialist output contains non-finite numeric values",
            ),
        )

    bad_key = find_forbidden_knowledge_key(
        raw_dict,
        forbidden_keys=COMBINED_FORBIDDEN_PAYLOAD_KEYS,
        max_depth=MAX_FORBIDDEN_KEY_SCAN_DEPTH,
    )
    if bad_key is not None:
        return SpecialistOutputValidationResult(
            valid=False,
            violation_codes=["forbidden_payload_key"],
            error=SpecialistErrorInfo(
                category=SpecialistErrorCategoryEnum.INVALID_OUTPUT,
                code="forbidden_payload_key",
                message="Specialist output contains a forbidden credential or raw telemetry key",
            ),
        )

    try:
        parsed = SpecialistTaskResponse.model_validate(raw_dict)
    except ValidationError:
        return SpecialistOutputValidationResult(
            valid=False,
            violation_codes=["schema_validation_failed"],
            error=SpecialistErrorInfo(
                category=SpecialistErrorCategoryEnum.INVALID_OUTPUT,
                code="schema_validation_failed",
                message="Specialist output failed strict schema validation",
            ),
        )

    if parsed.tenant_id != security_context.tenant_id:
        violations.append("tenant_isolation_violation")

    # Enforce strict status-vs-error honesty (prevent marking invalid/error results as COMPLETED)
    if parsed.status == SpecialistOutcomeStatusEnum.COMPLETED and parsed.error is not None:
        violations.append("invalid_status_error_combination")
    if (
        parsed.status
        in (
            SpecialistOutcomeStatusEnum.REJECTED,
            SpecialistOutcomeStatusEnum.UNSUPPORTED_TASK,
            SpecialistOutcomeStatusEnum.UNAVAILABLE,
            SpecialistOutcomeStatusEnum.TIMEOUT,
            SpecialistOutcomeStatusEnum.ERROR,
        )
        and parsed.error is None
    ):
        violations.append("missing_error_info_on_failure")
    if parsed.status in (
        SpecialistOutcomeStatusEnum.REJECTED,
        SpecialistOutcomeStatusEnum.UNSUPPORTED_TASK,
        SpecialistOutcomeStatusEnum.TIMEOUT,
        SpecialistOutcomeStatusEnum.ERROR,
    ) and (parsed.suspected_behaviors or parsed.mitre_context):
        violations.append("findings_present_on_failure")
    if parsed.status in (
        SpecialistOutcomeStatusEnum.REJECTED,
        SpecialistOutcomeStatusEnum.UNSUPPORTED_TASK,
        SpecialistOutcomeStatusEnum.UNAVAILABLE,
        SpecialistOutcomeStatusEnum.TIMEOUT,
        SpecialistOutcomeStatusEnum.ERROR,
    ) and any(
        f.intelligence_status == IOCIntelligenceStatusEnum.CONFIRMED for f in parsed.ioc_findings
    ):
        violations.append("forged_ioc_reputation")

    allowed_set: Set[str] = set(allowed_evidence_refs)
    for ev in parsed.observed_events:
        if ev.tenant_id != security_context.tenant_id:
            violations.append("observed_event_tenant_mismatch")
        if not is_safe_evidence_ref(ev.evidence_ref) or ev.evidence_ref not in allowed_set:
            violations.append("unauthorized_evidence_reference")

    for ref in parsed.evidence_refs_used:
        if not is_safe_evidence_ref(ref) or ref not in allowed_set:
            violations.append("unauthorized_evidence_reference")

    kb = _get_mitre_kb(mitre_kb)
    for hyp in parsed.suspected_behaviors:
        for ref in hyp.supporting_evidence_refs:
            if not is_safe_evidence_ref(ref) or ref not in allowed_set:
                violations.append("unauthorized_evidence_reference")
        for tid in hyp.mitre_technique_ids:
            try:
                canon_tid = normalize_mitre_technique_id(tid)
            except ValueError:
                violations.append("invalid_mitre_identifier")
                continue
            rec = kb.get_technique(canon_tid)
            if rec is None or rec.revoked:
                violations.append("invalid_mitre_identifier")
        if (
            _PROHIBITED_OUTPUT_EXECUTION_RE.search(hyp.title)
            or _FORBIDDEN_ACTION_STRING_RE.search(hyp.title)
            or _PROHIBITED_OUTPUT_EXECUTION_RE.search(hyp.description)
            or _FORBIDDEN_ACTION_STRING_RE.search(hyp.description)
        ):
            violations.append("unauthorized_action_directive")

    for mc in parsed.mitre_context:
        try:
            canon_tid = normalize_mitre_technique_id(mc.technique_id)
        except ValueError:
            violations.append("invalid_mitre_identifier")
            continue
        rec = kb.get_technique(canon_tid)
        if rec is None or rec.revoked:
            violations.append("invalid_mitre_identifier")
        for tac in mc.tactic_ids:
            try:
                normalize_mitre_tactic_id(tac)
            except ValueError:
                violations.append("invalid_mitre_identifier")
        for ref in mc.supporting_evidence_refs:
            if not is_safe_evidence_ref(ref) or ref not in allowed_set:
                violations.append("unauthorized_evidence_reference")

    for ioc in parsed.ioc_findings:
        for ref in ioc.evidence_refs:
            if not is_safe_evidence_ref(ref) or ref not in allowed_set:
                violations.append("unauthorized_evidence_reference")
        # Re-validate IOC canonicalization & RFC 1918/5737 forged malicious guard
        try:
            norm = normalize_ioc_value(ioc.ioc_type.value, ioc.canonical_value)
        except ValueError:
            violations.append("invalid_ioc_value")
            continue
        if (
            norm.ioc_type == IOCTypeEnum.IP
            and norm.classification in _NON_EXTERNAL_MALICIOUS_IP_CLASSES
            and ioc.verdict == ObservableVerdictEnum.MALICIOUS
        ):
            violations.append("forged_ioc_reputation")
        if (
            ioc.intelligence_status == IOCIntelligenceStatusEnum.CONFIRMED
            and ioc.verdict in (ObservableVerdictEnum.MALICIOUS, ObservableVerdictEnum.SUSPICIOUS)
            and not ioc.source_ids
        ):
            violations.append("forged_ioc_reputation")
        if (
            ioc.intelligence_status == IOCIntelligenceStatusEnum.UNAVAILABLE
            and ioc.verdict != ObservableVerdictEnum.UNKNOWN
        ):
            violations.append("forged_ioc_reputation")

    if _PROHIBITED_OUTPUT_EXECUTION_RE.search(parsed.summary) or _FORBIDDEN_ACTION_STRING_RE.search(parsed.summary):
        violations.append("unauthorized_action_directive")

    # Verify ALL output text fields do not leak raw secret patterns (GAP-121-02)
    text_surfaces: List[str] = [parsed.summary, *parsed.evidence_refs_used]
    for ev in parsed.observed_events:
        text_surfaces.append(ev.sanitized_summary)
        for ev_meta in (ev.host, ev.process, ev.source_type, ev.event_category, ev.event_type):
            if ev_meta:
                text_surfaces.append(ev_meta)
    for hyp in parsed.suspected_behaviors:
        text_surfaces.append(hyp.title)
        text_surfaces.append(hyp.description)
    for ioc in parsed.ioc_findings:
        text_surfaces.append(ioc.canonical_value)
        if ioc.conflict_summary:
            text_surfaces.append(ioc.conflict_summary)
    for mc in parsed.mitre_context:
        text_surfaces.append(mc.technique_name)
    if parsed.error is not None:
        text_surfaces.append(parsed.error.message)

    for surface in text_surfaces:
        scrubbed_surface = scrub_llm_error_message(surface)
        if scrubbed_surface != surface and "[REDACTED" in scrubbed_surface:
            violations.append("unredacted_secret_in_output")
            break

    unique_violations = list(dict.fromkeys(violations))
    if unique_violations:
        if "tenant_isolation_violation" in unique_violations or "observed_event_tenant_mismatch" in unique_violations:
            cat = SpecialistErrorCategoryEnum.TENANT_ISOLATION_VIOLATION
        elif "forged_ioc_reputation" in unique_violations:
            cat = SpecialistErrorCategoryEnum.FORGED_IOC_REPUTATION
        elif "invalid_mitre_identifier" in unique_violations:
            cat = SpecialistErrorCategoryEnum.INVALID_MITRE_IDENTIFIER
        elif "unauthorized_evidence_reference" in unique_violations:
            cat = SpecialistErrorCategoryEnum.UNAUTHORIZED_EVIDENCE_REFERENCE
        elif "unauthorized_action_directive" in unique_violations:
            cat = SpecialistErrorCategoryEnum.UNAUTHORIZED_ACTION_REQUESTED
        else:
            cat = SpecialistErrorCategoryEnum.INVALID_OUTPUT
        return SpecialistOutputValidationResult(
            valid=False,
            violation_codes=unique_violations,
            error=SpecialistErrorInfo(
                category=cat,
                code=unique_violations[0],
                message=f"Specialist output rejected by fail-closed security gate ({unique_violations[0]})",
            ),
        )

    return SpecialistOutputValidationResult(
        valid=True,
        validated_response=parsed,
        violation_codes=[],
        error=None,
    )
