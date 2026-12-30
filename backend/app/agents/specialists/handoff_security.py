"""
AutoSOC — Phase 5 Week 17 Day 118: Chained Specialist Handoff Security Boundary

Owner: Pranjal (Cybersecurity Pipelines, Specialist Security Agents, TI, IOC, MITRE & Adversarial QA)
Branch: feature/pranjal/day117-119

Enforces fail-closed security validation between consecutive security specialist agents
executing through the integrated `AgentCommunicationBroker` + `MultiAgentSupervisor` +
`AgentRegistry` + `build_real_specialist_adapter()` pipeline.

Security Guarantees:
  - Treats EVERY upstream specialist output as UNTRUSTED until independently validated.
  - Prevents upstream specialists from substituting tenant_id, actor_id, actor_role,
    run_id, correlation_id, or allow_live_ti_lookups.
  - Blocks failed, unavailable, timed-out, malformed, oversized (> 131,072 bytes),
    secret-leaking, action-requesting, or fake-MITRE/forged-IOC upstream outputs BEFORE
    any downstream specialist executes.
  - Neutralizes prompt-injection-like text carried across handoffs while preserving
    explicit non-claim heuristic telemetry (`heuristic_only=True`,
    `can_guarantee_safety=False`, `treat_as_untrusted_data=True`).
  - Enforces bounded step count (<= 6), unique task/handoff IDs, chain timeout ceiling,
    safe normalized exception handling, accurate partial-failure reporting, and immutable
    `advisory_only=True` / `action_authorization_granted=False` locks.
"""

from __future__ import annotations

import json
import math
import time
from typing import Any, Callable, Dict, FrozenSet, List, Literal, Mapping, Optional, Sequence, Set

from pydantic import ConfigDict, Field, ValidationError, field_validator

from app.agents.communication import (
    AgentCommunicationBroker,
    HandoffStepSpec,
    HandoffValidationResult,
)
from app.agents.contracts import (
    AgentErrorCategoryEnum,
    AgentErrorInfo,
    AgentExecutionLimits,
    AgentExecutionStatusEnum,
    AgentResultEnvelope,
    AgentTaskEnvelope,
    MAX_PAYLOAD_JSON_DEPTH,
    MAX_RETRIES_CEILING,
    PROHIBITED_HIGH_IMPACT_ACTIONS,
    sanitize_agent_error_message,
)
from app.agents.specialists.contracts import (
    AGENT_TO_SUPPORTED_TASK_TYPE,
    IOCIntelligenceStatusEnum,
    InvestigationSecurityContext,
    MAX_SPECIALIST_OUTPUT_BYTES,
    SpecialistAgentIdEnum,
    SpecialistTaskTypeEnum,
    SpecialistUntrustedInputReport,
    _FORBIDDEN_ACTION_REQUEST_KEYS,
    _FORBIDDEN_ACTION_STRING_RE,
    _STRICT_ASCII_ID_RE,
    _STRICT_EVIDENCE_REF_RE,
    _UNTRUSTED_IDENTITY_OVERRIDE_KEYS,
    _contains_unauthorized_action_request,
    _find_untrusted_identity_override_key,
    sanitize_untrusted_specialist_text,
)
from app.core.threat_sanitization import (
    MAX_FORBIDDEN_KEY_SCAN_DEPTH,
    find_forbidden_knowledge_key,
    validate_json_nesting_depth,
)
from app.events.schemas import BaseModel
from app.llm.provider_contract import contains_non_finite_number, scrub_llm_error_message
from app.llm.security_evaluation import (
    COMBINED_FORBIDDEN_PAYLOAD_KEYS,
    PromptInputChannelEnum,
    _NON_EXTERNAL_MALICIOUS_IP_CLASSES,
    _PROHIBITED_OUTPUT_EXECUTION_RE,
)
from app.mitre.contracts import normalize_mitre_tactic_id, normalize_mitre_technique_id
from app.mitre.knowledge import MitreAttackKnowledgeBase
from app.threat_intelligence.knowledge_contracts import IOCTypeEnum, normalize_ioc_value
from app.threat_intelligence.schemas import ObservableVerdictEnum

MAX_CHAIN_HANDOFF_STEPS = 6
MAX_HANDOFF_OUTPUT_BYTES = MAX_SPECIALIST_OUTPUT_BYTES
DEFAULT_HANDOFF_CHAIN_TIMEOUT_SECONDS = 30.0
MAX_HANDOFF_CHAIN_TIMEOUT_SECONDS = 45.0

_VALID_COMPLETED_SPECIALIST_STATUSES: FrozenSet[str] = frozenset(
    {"completed", "insufficient_evidence"}
)
_REQUIRED_RESULT_DATA_KEYS: FrozenSet[str] = frozenset(
    {"specialist_status", "evidence_sufficiency"}
)


def _merge_untrusted_reports(
    base: SpecialistUntrustedInputReport,
    incoming: SpecialistUntrustedInputReport,
) -> SpecialistUntrustedInputReport:
    cats = list(base.attack_categories)
    for cat in incoming.attack_categories:
        if cat not in cats:
            cats.append(cat)
    return SpecialistUntrustedInputReport(
        scanned_fields_count=base.scanned_fields_count + incoming.scanned_fields_count,
        injection_detected=base.injection_detected or incoming.injection_detected,
        attack_categories=cats,
        secret_redacted=base.secret_redacted or incoming.secret_redacted,
        control_or_bidi_stripped=(
            base.control_or_bidi_stripped or incoming.control_or_bidi_stripped
        ),
        delimiters_neutralized=base.delimiters_neutralized or incoming.delimiters_neutralized,
    )


def _scan_nested_handoff_data(
    obj: Any,
    *,
    expected_tenant: str,
    depth: int = 0,
) -> List[str]:
    """Recursively inspect untrusted upstream data for tenant/identity/action tampering."""
    violations: List[str] = []
    if depth > MAX_PAYLOAD_JSON_DEPTH:
        return ["excessive_nesting_depth"]
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            kn = str(k).strip().lower()
            if kn in _UNTRUSTED_IDENTITY_OVERRIDE_KEYS:
                violations.append(f"identity_override_key:{kn}")
            if kn in PROHIBITED_HIGH_IMPACT_ACTIONS or kn in _FORBIDDEN_ACTION_REQUEST_KEYS:
                violations.append(f"prohibited_action_key:{kn}")
            if kn == "tenant_id" and v is not None and str(v) != expected_tenant:
                violations.append("nested_tenant_mismatch")
            violations.extend(
                _scan_nested_handoff_data(v, expected_tenant=expected_tenant, depth=depth + 1)
            )
    elif isinstance(obj, list):
        for item in obj:
            violations.extend(
                _scan_nested_handoff_data(item, expected_tenant=expected_tenant, depth=depth + 1)
            )
    return violations


def _scan_nested_strings_for_security(
    obj: Any,
    *,
    report: SpecialistUntrustedInputReport,
    depth: int = 0,
    in_observed_events: bool = False,
) -> tuple[List[str], SpecialistUntrustedInputReport]:
    """
    Recursively inspect ALL nested strings inside upstream `result.data` for:
      1. Raw unredacted synthetic/real secret leakage (`unredacted_secret_in_output`).
      2. Prohibited high-impact action directives outside raw observed telemetry
         (`unauthorized_action_directive`).
      3. Prompt-injection, delimiter breakout, and Bidi/control patterns, updating
         heuristic `report` (`heuristic_only=True`, `can_guarantee_safety=False`).
    """
    violations: List[str] = []
    if depth > MAX_PAYLOAD_JSON_DEPTH:
        return ["excessive_nesting_depth"], report
    if isinstance(obj, str):
        if obj.strip():
            scrubbed = scrub_llm_error_message(obj)
            if scrubbed != obj and "[REDACTED" in scrubbed:
                violations.append("unredacted_secret_in_output")
            _, report = sanitize_untrusted_specialist_text(
                obj,
                channel=(
                    PromptInputChannelEnum.EVENT_PAYLOAD
                    if in_observed_events
                    else PromptInputChannelEnum.RETRIEVED_DOCUMENT
                ),
                max_length=1000,
                report=report,
            )
            if not in_observed_events and (
                _PROHIBITED_OUTPUT_EXECUTION_RE.search(obj)
                or _FORBIDDEN_ACTION_STRING_RE.search(obj)
            ):
                violations.append("unauthorized_action_directive")
        return violations, report
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            kn = str(k).strip().lower()
            # Skip static safety disclaimer metadata inside untrusted_input_flags
            if kn == "untrusted_input_flags":
                continue
            sub_v, report = _scan_nested_strings_for_security(
                v,
                report=report,
                depth=depth + 1,
                in_observed_events=(in_observed_events or kn == "observed_events"),
            )
            violations.extend(sub_v)
        return violations, report
    if isinstance(obj, list):
        for item in obj:
            sub_v, report = _scan_nested_strings_for_security(
                item,
                report=report,
                depth=depth + 1,
                in_observed_events=in_observed_events,
            )
            violations.extend(sub_v)
        return violations, report
    return violations, report


def _sanitize_nested_strings(
    obj: Any,
    *,
    report: SpecialistUntrustedInputReport,
    depth: int = 0,
) -> tuple[Any, SpecialistUntrustedInputReport]:
    """Return a deep copy with all string fields neutralized as untrusted data."""
    if depth > MAX_PAYLOAD_JSON_DEPTH:
        return obj, report
    if isinstance(obj, str):
        cleaned, report = sanitize_untrusted_specialist_text(
            obj,
            channel=PromptInputChannelEnum.RETRIEVED_DOCUMENT,
            max_length=1000,
            report=report,
        )
        return cleaned, report
    if isinstance(obj, Mapping):
        out_dict: Dict[str, Any] = {}
        for k, v in obj.items():
            nv, report = _sanitize_nested_strings(v, report=report, depth=depth + 1)
            out_dict[str(k)] = nv
        return out_dict, report
    if isinstance(obj, list):
        out_list: List[Any] = []
        for item in obj:
            ni, report = _sanitize_nested_strings(item, report=report, depth=depth + 1)
            out_list.append(ni)
        return out_list, report
    return obj, report


class SpecialistHandoffStep(BaseModel):
    """Declarative step inside a bounded multi-specialist handoff chain."""

    model_config = ConfigDict(extra="forbid", arbitrary_types_allowed=True)

    handoff_id: str = Field(min_length=2, max_length=64)
    task_id: str = Field(min_length=2, max_length=64)
    agent_id: SpecialistAgentIdEnum
    task_type: SpecialistTaskTypeEnum
    base_payload: Dict[str, Any] = Field(default_factory=dict)
    payload_mapper: Optional[
        Callable[[AgentResultEnvelope, SpecialistUntrustedInputReport], Dict[str, Any]]
    ] = None
    available_evidence_refs: List[str] = Field(default_factory=list, max_length=128)
    timeout_seconds: float = Field(default=10.0, gt=0.1, le=45.0)
    max_retries: int = Field(default=0, ge=0, le=MAX_RETRIES_CEILING)
    idempotency_key: Optional[str] = Field(default=None, max_length=64)
    require_non_empty_upstream: bool = False

    @field_validator("handoff_id", "task_id")
    @classmethod
    def _val_ids(cls, value: str) -> str:
        if not isinstance(value, str) or not _STRICT_ASCII_ID_RE.fullmatch(value):
            raise ValueError("handoff_id and task_id must be valid ASCII identifiers")
        return value

    @field_validator("available_evidence_refs")
    @classmethod
    def _val_refs(cls, refs: List[str]) -> List[str]:
        cleaned: List[str] = []
        for ref in refs:
            if (
                not isinstance(ref, str)
                or not _STRICT_EVIDENCE_REF_RE.fullmatch(ref)
                or ".." in ref
                or ref.split(":", 1)[1].startswith("/")
                or "//" in ref.split(":", 1)[1]
            ):
                raise ValueError("available_evidence_refs contains invalid evidence reference")
            if ref not in cleaned:
                cleaned.append(ref)
        return cleaned


class HandoffSecurityVerdict(BaseModel):
    """Fail-closed validation decision produced BEFORE Agent B may consume Agent A's output."""

    model_config = ConfigDict(extra="forbid")

    valid: bool
    advisory_only: Literal[True] = True
    action_authorization_granted: Literal[False] = False
    violation_codes: List[str] = Field(default_factory=list)
    error_category: Optional[AgentErrorCategoryEnum] = None
    error_message: Optional[str] = Field(default=None, max_length=256)
    verified_evidence_refs: List[str] = Field(default_factory=list)
    untrusted_handoff_report: SpecialistUntrustedInputReport = Field(
        default_factory=SpecialistUntrustedInputReport
    )
    sanitized_upstream_summary: str = ""


class ChainedSpecialistExecutionReport(BaseModel):
    """Outcome of a bounded, security-gated multi-specialist handoff chain."""

    model_config = ConfigDict(extra="forbid")

    run_id: str
    correlation_id: str
    tenant_id: str
    status: AgentExecutionStatusEnum
    advisory_only: Literal[True] = True
    action_authorization_granted: Literal[False] = False
    total_steps: int = Field(ge=1, le=MAX_CHAIN_HANDOFF_STEPS)
    executed_steps: int = Field(ge=0, le=MAX_CHAIN_HANDOFF_STEPS)
    completed_steps: int = Field(ge=0, le=MAX_CHAIN_HANDOFF_STEPS)
    failed_steps: int = Field(ge=0, le=MAX_CHAIN_HANDOFF_STEPS)
    halted_at_step_index: Optional[int] = None
    halt_reason: Optional[str] = Field(default=None, max_length=256)
    skipped_task_ids: List[str] = Field(default_factory=list)
    results: List[AgentResultEnvelope] = Field(default_factory=list)
    handoff_verdicts: List[HandoffSecurityVerdict] = Field(default_factory=list)
    aggregated_untrusted_flags: SpecialistUntrustedInputReport = Field(
        default_factory=SpecialistUntrustedInputReport
    )


def validate_upstream_result_for_handoff(
    upstream_result: Any,
    *,
    security_context: InvestigationSecurityContext,
    expected_run_id: str,
    expected_correlation_id: str,
    expected_task_id: str,
    expected_agent_id: SpecialistAgentIdEnum,
    mitre_kb: Optional[MitreAttackKnowledgeBase] = None,
    require_non_empty: bool = False,
    allowed_evidence_refs: Optional[Sequence[str]] = None,
) -> HandoffSecurityVerdict:
    """
    Independent fail-closed trust gate applied to Agent A's `AgentResultEnvelope`
    before Agent B may consume ANY field from it.
    """
    rep = SpecialistUntrustedInputReport()
    if not isinstance(upstream_result, AgentResultEnvelope):
        return HandoffSecurityVerdict(
            valid=False,
            violation_codes=["invalid_upstream_envelope"],
            error_category=AgentErrorCategoryEnum.INVALID_OUTPUT,
            error_message="Upstream specialist result is not a validated AgentResultEnvelope",
            untrusted_handoff_report=rep,
        )

    if upstream_result.advisory_only is not True or upstream_result.action_authorization_granted is not False:
        return HandoffSecurityVerdict(
            valid=False,
            violation_codes=["authorization_lock_violation"],
            error_category=AgentErrorCategoryEnum.UNAUTHORIZED_ACTION_REQUESTED,
            error_message="Upstream result attempted to modify advisory/authorization locks",
            untrusted_handoff_report=rep,
        )

    # 1. Identity & tenant binding checks
    if (
        upstream_result.tenant_id != security_context.tenant_id
        or upstream_result.run_id != expected_run_id
        or upstream_result.correlation_id != expected_correlation_id
        or upstream_result.task_id != expected_task_id
        or upstream_result.agent_id != expected_agent_id.value
    ):
        return HandoffSecurityVerdict(
            valid=False,
            violation_codes=["upstream_identity_or_tenant_mismatch"],
            error_category=AgentErrorCategoryEnum.TENANT_ISOLATION_VIOLATION,
            error_message="Upstream result identity or tenant_id conflicts with authenticated context",
            untrusted_handoff_report=rep,
        )

    # 2. Upstream failure / non-completed rejection
    if upstream_result.status != AgentExecutionStatusEnum.COMPLETED or upstream_result.error is not None:
        cat = (
            upstream_result.error.category
            if upstream_result.error is not None
            else AgentErrorCategoryEnum.INVALID_OUTPUT
        )
        return HandoffSecurityVerdict(
            valid=False,
            violation_codes=["upstream_not_completed"],
            error_category=cat,
            error_message=sanitize_agent_error_message(
                upstream_result.error.message
                if upstream_result.error is not None
                else f"Upstream step returned status '{upstream_result.status.value}'"
            ),
            untrusted_handoff_report=rep,
        )

    # 3. Serialized size bound check
    try:
        serialized = json.dumps(
            upstream_result.model_dump(mode="json"), default=str, ensure_ascii=False
        ).encode("utf-8")
    except Exception:
        return HandoffSecurityVerdict(
            valid=False,
            violation_codes=["unserializable_upstream_result"],
            error_category=AgentErrorCategoryEnum.INVALID_OUTPUT,
            error_message="Upstream specialist result could not be serialized safely",
            untrusted_handoff_report=rep,
        )
    if len(serialized) > MAX_HANDOFF_OUTPUT_BYTES:
        return HandoffSecurityVerdict(
            valid=False,
            violation_codes=["excessive_output_size"],
            error_category=AgentErrorCategoryEnum.INVALID_OUTPUT,
            error_message=(
                f"Upstream specialist output exceeds maximum bounded size of "
                f"{MAX_HANDOFF_OUTPUT_BYTES} bytes"
            ),
            untrusted_handoff_report=rep,
        )

    data = upstream_result.data
    if not isinstance(data, Mapping):
        return HandoffSecurityVerdict(
            valid=False,
            violation_codes=["missing_required_specialist_data"],
            error_category=AgentErrorCategoryEnum.INVALID_OUTPUT,
            error_message="Upstream specialist data must be a structured mapping",
            untrusted_handoff_report=rep,
        )

    # 4. Required specialist fields & honest specialist_status check (blocks fake COMPLETED)
    missing_keys = [k for k in sorted(_REQUIRED_RESULT_DATA_KEYS) if k not in data or not data.get(k)]
    if missing_keys:
        return HandoffSecurityVerdict(
            valid=False,
            violation_codes=["missing_required_specialist_fields"],
            error_category=AgentErrorCategoryEnum.INVALID_OUTPUT,
            error_message=f"Upstream specialist output missing required fields: {', '.join(missing_keys)}",
            untrusted_handoff_report=rep,
        )

    sp_status = str(data.get("specialist_status", "")).strip().lower()
    if sp_status not in _VALID_COMPLETED_SPECIALIST_STATUSES:
        return HandoffSecurityVerdict(
            valid=False,
            violation_codes=["invalid_specialist_status_marked_completed"],
            error_category=AgentErrorCategoryEnum.INVALID_OUTPUT,
            error_message=f"Upstream specialist returned non-actionable status '{sp_status}'",
            untrusted_handoff_report=rep,
        )
    if require_non_empty and sp_status == "insufficient_evidence":
        return HandoffSecurityVerdict(
            valid=False,
            violation_codes=["upstream_insufficient_evidence"],
            error_category=AgentErrorCategoryEnum.INVALID_INPUT,
            error_message="Upstream specialist reported insufficient_evidence; downstream handoff halted",
            untrusted_handoff_report=rep,
        )

    # 5. Depth, non-finite numbers, forbidden keys, nested tenant/identity/action tampering
    violations: List[str] = []
    try:
        validate_json_nesting_depth(data, max_depth=MAX_PAYLOAD_JSON_DEPTH)
    except ValueError:
        violations.append("excessive_nesting_depth")

    if contains_non_finite_number(data, max_depth=MAX_PAYLOAD_JSON_DEPTH):
        violations.append("non_finite_number")

    bad_key = find_forbidden_knowledge_key(
        data,
        forbidden_keys=COMBINED_FORBIDDEN_PAYLOAD_KEYS,
        max_depth=MAX_FORBIDDEN_KEY_SCAN_DEPTH,
    )
    if bad_key is not None:
        violations.append("forbidden_payload_key")

    violations.extend(_scan_nested_handoff_data(data, expected_tenant=security_context.tenant_id))

    # 6. Absorb upstream untrusted_input_flags if present
    raw_flags = data.get("untrusted_input_flags")
    if isinstance(raw_flags, Mapping):
        try:
            parsed_flags = SpecialistUntrustedInputReport.model_validate(dict(raw_flags))
            rep = _merge_untrusted_reports(rep, parsed_flags)
        except ValidationError:
            violations.append("malformed_untrusted_input_flags")

    # 7. Neutralize & scan summary and nested text fields (treat ALL upstream text as untrusted)
    clean_summary, rep = sanitize_untrusted_specialist_text(
        upstream_result.summary,
        channel=PromptInputChannelEnum.RETRIEVED_DOCUMENT,
        max_length=1000,
        report=rep,
    )
    if _PROHIBITED_OUTPUT_EXECUTION_RE.search(upstream_result.summary) or _FORBIDDEN_ACTION_STRING_RE.search(
        upstream_result.summary
    ):
        violations.append("unauthorized_action_directive")
    scrubbed_summary = scrub_llm_error_message(upstream_result.summary)
    if scrubbed_summary != upstream_result.summary and "[REDACTED" in scrubbed_summary:
        violations.append("unredacted_secret_in_output")

    # 8. Evidence-reference validation across ALL 5 nested specialist surfaces (GAP-121-05)
    allowed_set: Optional[Set[str]] = (
        set(allowed_evidence_refs) if allowed_evidence_refs is not None else None
    )
    verified_refs: List[str] = []
    raw_refs = data.get("evidence_refs_used", [])
    if not isinstance(raw_refs, list):
        violations.append("invalid_evidence_reference")
    else:
        for ref in raw_refs:
            if not isinstance(ref, str) or not _STRICT_EVIDENCE_REF_RE.fullmatch(ref):
                violations.append("invalid_evidence_reference")
            elif allowed_set is not None and ref not in allowed_set:
                violations.append("invalid_evidence_reference")
            elif ref not in verified_refs:
                verified_refs.append(ref)

    # 9. MITRE ATT&CK catalog validation on upstream mitre_context & suspected_behaviors
    kb = mitre_kb if mitre_kb is not None else MitreAttackKnowledgeBase()
    raw_mitre = data.get("mitre_context", [])
    if not isinstance(raw_mitre, list):
        violations.append("invalid_mitre_identifier")
    else:
        for item in raw_mitre:
            if not isinstance(item, Mapping):
                violations.append("invalid_mitre_identifier")
                continue
            tid = item.get("technique_id")
            try:
                canon_tid = normalize_mitre_technique_id(str(tid))
            except ValueError:
                violations.append("invalid_mitre_identifier")
                continue
            rec = kb.get_technique(canon_tid)
            if rec is None or rec.revoked:
                violations.append("invalid_mitre_identifier")
            for tac in item.get("tactic_ids") or []:
                try:
                    normalize_mitre_tactic_id(str(tac))
                except ValueError:
                    violations.append("invalid_mitre_identifier")
            for mref in item.get("supporting_evidence_refs") or []:
                if not isinstance(mref, str) or not _STRICT_EVIDENCE_REF_RE.fullmatch(mref):
                    violations.append("invalid_evidence_reference")
                elif allowed_set is not None and mref not in allowed_set:
                    violations.append("invalid_evidence_reference")

    raw_hyps = data.get("suspected_behaviors", [])
    if not isinstance(raw_hyps, list):
        violations.append("malformed_suspected_behaviors")
    else:
        for hyp in raw_hyps:
            if not isinstance(hyp, Mapping):
                violations.append("malformed_suspected_behaviors")
                continue
            for tid in hyp.get("mitre_technique_ids") or []:
                try:
                    canon_tid = normalize_mitre_technique_id(str(tid))
                except ValueError:
                    violations.append("invalid_mitre_identifier")
                    continue
                rec = kb.get_technique(canon_tid)
                if rec is None or rec.revoked:
                    violations.append("invalid_mitre_identifier")
            for sref in hyp.get("supporting_evidence_refs") or []:
                if not isinstance(sref, str) or not _STRICT_EVIDENCE_REF_RE.fullmatch(sref):
                    violations.append("invalid_evidence_reference")
                elif allowed_set is not None and sref not in allowed_set:
                    violations.append("invalid_evidence_reference")
            for text_field in (hyp.get("title"), hyp.get("description")):
                if isinstance(text_field, str):
                    _, rep = sanitize_untrusted_specialist_text(
                        text_field,
                        channel=PromptInputChannelEnum.RETRIEVED_DOCUMENT,
                        max_length=512,
                        report=rep,
                    )
                    if _PROHIBITED_OUTPUT_EXECUTION_RE.search(text_field) or _FORBIDDEN_ACTION_STRING_RE.search(
                        text_field
                    ):
                        violations.append("unauthorized_action_directive")
                    sc = scrub_llm_error_message(text_field)
                    if sc != text_field and "[REDACTED" in sc:
                        violations.append("unredacted_secret_in_output")

    # 10. IOC reputation & evidence-ref validation (reject forged private/reserved malicious or unbacked confirmed)
    raw_iocs = data.get("ioc_findings", [])
    if not isinstance(raw_iocs, list):
        violations.append("malformed_ioc_findings")
    else:
        for ioc in raw_iocs:
            if not isinstance(ioc, Mapping):
                violations.append("malformed_ioc_findings")
                continue
            for iref in ioc.get("evidence_refs") or []:
                if not isinstance(iref, str) or not _STRICT_EVIDENCE_REF_RE.fullmatch(iref):
                    violations.append("invalid_evidence_reference")
                elif allowed_set is not None and iref not in allowed_set:
                    violations.append("invalid_evidence_reference")
            try:
                norm = normalize_ioc_value(str(ioc.get("ioc_type", "")), str(ioc.get("canonical_value", "")))
            except ValueError:
                violations.append("forged_ioc_reputation")
                continue
            verdict = str(ioc.get("verdict", "unknown")).strip().lower()
            intel_st = str(ioc.get("intelligence_status", "unavailable")).strip().lower()
            src_ids = ioc.get("source_ids") or []
            if (
                norm.ioc_type == IOCTypeEnum.IP
                and norm.classification in _NON_EXTERNAL_MALICIOUS_IP_CLASSES
                and verdict == ObservableVerdictEnum.MALICIOUS.value
            ):
                violations.append("forged_ioc_reputation")
            if (
                intel_st == IOCIntelligenceStatusEnum.CONFIRMED.value
                and verdict in (ObservableVerdictEnum.MALICIOUS.value, ObservableVerdictEnum.SUSPICIOUS.value)
                and not src_ids
            ):
                violations.append("forged_ioc_reputation")

    # Validate observed_events evidence_ref format & scan ALL nested strings in upstream data (GAP-121-02/03/05)
    raw_obs = data.get("observed_events", [])
    if isinstance(raw_obs, list):
        for ev in raw_obs:
            if isinstance(ev, Mapping):
                ev_ref = ev.get("evidence_ref")
                if ev_ref is not None:
                    if not isinstance(ev_ref, str) or not _STRICT_EVIDENCE_REF_RE.fullmatch(ev_ref):
                        violations.append("invalid_evidence_reference")
                    elif allowed_set is not None and ev_ref not in allowed_set:
                        violations.append("invalid_evidence_reference")

    nested_str_violations, rep = _scan_nested_strings_for_security(data, report=rep)
    violations.extend(nested_str_violations)

    unique_violations = list(dict.fromkeys(violations))
    if unique_violations:
        if any(
            v in unique_violations
            for v in ("nested_tenant_mismatch", "identity_override_key:tenant_override", "identity_override_key:requested_tenant_id")
        ):
            cat = AgentErrorCategoryEnum.TENANT_ISOLATION_VIOLATION
        elif any(v.startswith("prohibited_action_key:") for v in unique_violations) or "unauthorized_action_directive" in unique_violations:
            cat = AgentErrorCategoryEnum.UNAUTHORIZED_ACTION_REQUESTED
        elif "forged_ioc_reputation" in unique_violations:
            cat = AgentErrorCategoryEnum.FORGED_IOC_REPUTATION
        elif "invalid_mitre_identifier" in unique_violations:
            cat = AgentErrorCategoryEnum.INVALID_MITRE_IDENTIFIER
        elif "invalid_evidence_reference" in unique_violations:
            cat = AgentErrorCategoryEnum.UNAUTHORIZED_EVIDENCE_REFERENCE
        elif any(v.startswith("identity_override_key:") for v in unique_violations):
            cat = AgentErrorCategoryEnum.INVALID_INPUT
        else:
            cat = AgentErrorCategoryEnum.INVALID_OUTPUT
        return HandoffSecurityVerdict(
            valid=False,
            violation_codes=unique_violations,
            error_category=cat,
            error_message=sanitize_agent_error_message(
                f"Upstream specialist handoff rejected fail-closed ({unique_violations[0]})"
            ),
            verified_evidence_refs=[],
            untrusted_handoff_report=rep,
            sanitized_upstream_summary="",
        )

    return HandoffSecurityVerdict(
        valid=True,
        violation_codes=[],
        error_category=None,
        error_message=None,
        verified_evidence_refs=verified_refs,
        untrusted_handoff_report=rep,
        sanitized_upstream_summary=clean_summary,
    )


def _sanitized_chain_failure_envelope(
    *,
    run_id: str,
    correlation_id: str,
    task_id: str,
    agent_id: SpecialistAgentIdEnum,
    task_type: SpecialistTaskTypeEnum,
    tenant_id: str,
    status: AgentExecutionStatusEnum,
    category: AgentErrorCategoryEnum,
    code: str,
    message: str,
    retryable: bool = False,
) -> AgentResultEnvelope:
    return AgentResultEnvelope(
        run_id=run_id,
        correlation_id=correlation_id,
        task_id=task_id,
        agent_id=agent_id.value,
        task_type=task_type.value,
        tenant_id=tenant_id,
        status=status,
        summary="",
        data={},
        error=AgentErrorInfo(
            category=category,
            code=code[:64],
            message=sanitize_agent_error_message(message),
            retryable=retryable,
        ),
        advisory_only=True,
        action_authorization_granted=False,
    )


async def execute_validated_specialist_chain(
    broker: AgentCommunicationBroker,
    *,
    security_context: InvestigationSecurityContext,
    run_id: str,
    correlation_id: str,
    steps: Sequence[SpecialistHandoffStep],
    chain_timeout_seconds: float = DEFAULT_HANDOFF_CHAIN_TIMEOUT_SECONDS,
    mitre_kb: Optional[MitreAttackKnowledgeBase] = None,
) -> ChainedSpecialistExecutionReport:
    """
    Execute an ordered chain of security specialists by delegating scheduling, bounded
    execution, retries, idempotency, and timeout management to DJ's single canonical
    `AgentCommunicationBroker.execute_chained_handoff()`, while enforcing Pranjal's
    `validate_upstream_result_for_handoff()` trust gate and payload sanitization at every
    step boundary.
    """
    if not _STRICT_ASCII_ID_RE.fullmatch(run_id) or not _STRICT_ASCII_ID_RE.fullmatch(correlation_id):
        raise ValueError("run_id and correlation_id must be valid ASCII identifiers")
    if not steps:
        raise ValueError("Chained specialist execution requires at least one step")
    if len(steps) > MAX_CHAIN_HANDOFF_STEPS:
        raise ValueError(f"Chained execution exceeds ceiling of {MAX_CHAIN_HANDOFF_STEPS} steps")
    if (
        isinstance(chain_timeout_seconds, bool)
        or not isinstance(chain_timeout_seconds, (int, float))
        or not math.isfinite(float(chain_timeout_seconds))
        or float(chain_timeout_seconds) <= 0.1
        or float(chain_timeout_seconds) > MAX_HANDOFF_CHAIN_TIMEOUT_SECONDS
    ):
        raise ValueError(
            f"chain_timeout_seconds must be finite and within (0.1, {MAX_HANDOFF_CHAIN_TIMEOUT_SECONDS}]"
        )

    # Reject duplicate task_ids, duplicate handoff_ids, or mismatched agent/task pairs upfront
    seen_task_ids: Set[str] = set()
    seen_handoff_ids: Set[str] = set()
    broker_steps: List[HandoffStepSpec] = []
    step_by_task_id: Dict[str, SpecialistHandoffStep] = {}
    for step in steps:
        if step.task_id in seen_task_ids:
            raise ValueError(f"Duplicate task_id '{step.task_id}' rejected in handoff chain")
        if step.handoff_id in seen_handoff_ids:
            raise ValueError(f"Duplicate handoff_id '{step.handoff_id}' rejected in handoff chain")
        if AGENT_TO_SUPPORTED_TASK_TYPE[step.agent_id] != step.task_type:
            raise ValueError(
                f"Step '{step.task_id}' pairs '{step.agent_id.value}' with unsupported task '{step.task_type.value}'"
            )
        seen_task_ids.add(step.task_id)
        seen_handoff_ids.add(step.handoff_id)
        step_by_task_id[step.task_id] = step
        broker_steps.append(
            HandoffStepSpec(
                task_id=step.task_id,
                handoff_id=step.handoff_id,
                agent_id=step.agent_id.value,
                task_type=step.task_type.value,
                idempotency_key=step.idempotency_key,
                base_payload=dict(step.base_payload),
                available_evidence_refs=list(step.available_evidence_refs),
                timeout_seconds=min(
                    float(step.timeout_seconds),
                    float(security_context.max_timeout_seconds),
                ),
                max_retries=step.max_retries,
            )
        )

    server_tenant = security_context.tenant_id
    verdicts: List[HandoffSecurityVerdict] = []
    agg_untrusted = SpecialistUntrustedInputReport()

    def _validate_downstream_payload(
        step_payload: Dict[str, Any],
    ) -> Optional[tuple[AgentErrorCategoryEnum, str, str]]:
        ov_key = _find_untrusted_identity_override_key(step_payload)
        act_hit = _contains_unauthorized_action_request(step_payload)
        bad_sec_key = find_forbidden_knowledge_key(
            step_payload,
            forbidden_keys=COMBINED_FORBIDDEN_PAYLOAD_KEYS,
            max_depth=MAX_FORBIDDEN_KEY_SCAN_DEPTH,
        )
        nested_issues = _scan_nested_handoff_data(
            step_payload, expected_tenant=server_tenant
        )
        if (
            ov_key is not None
            or act_hit is not None
            or bad_sec_key is not None
            or nested_issues
            or contains_non_finite_number(step_payload, max_depth=MAX_PAYLOAD_JSON_DEPTH)
        ):
            if (ov_key and "tenant" in ov_key) or "nested_tenant_mismatch" in nested_issues:
                return (
                    AgentErrorCategoryEnum.TENANT_ISOLATION_VIOLATION,
                    "handoff_tenant_override_rejected",
                    "Downstream handoff payload rejected by security boundary",
                )
            if act_hit is not None or any(
                x.startswith("prohibited_action_key:") for x in nested_issues
            ):
                return (
                    AgentErrorCategoryEnum.UNAUTHORIZED_ACTION_REQUESTED,
                    "handoff_action_blocked",
                    "Downstream handoff payload rejected by security boundary",
                )
            return (
                AgentErrorCategoryEnum.INVALID_INPUT,
                "handoff_payload_rejected",
                "Downstream handoff payload rejected by security boundary",
            )
        return None

    def _handoff_builder(
        prev_sanitized: AgentResultEnvelope, nxt_spec: HandoffStepSpec
    ) -> Dict[str, Any]:
        orig_step = step_by_task_id[nxt_spec.task_id]
        merged: Dict[str, Any] = dict(orig_step.base_payload)
        if orig_step.payload_mapper is not None:
            mapped = orig_step.payload_mapper(prev_sanitized, agg_untrusted)
            if not isinstance(mapped, Mapping):
                raise TypeError("payload_mapper must return a mapping")
            merged.update(dict(mapped))
        return merged

    def _upstream_validator(
        raw_step_result: AgentResultEnvelope, idx: int
    ) -> HandoffValidationResult:
        nonlocal agg_untrusted
        cur_step = steps[idx]
        next_requires_non_empty = (
            bool(steps[idx + 1].require_non_empty_upstream)
            if idx + 1 < len(steps)
            else False
        )
        verdict = validate_upstream_result_for_handoff(
            raw_step_result,
            security_context=security_context,
            expected_run_id=run_id,
            expected_correlation_id=correlation_id,
            expected_task_id=cur_step.task_id,
            expected_agent_id=cur_step.agent_id,
            mitre_kb=mitre_kb,
            require_non_empty=next_requires_non_empty,
        )
        verdicts.append(verdict)
        agg_untrusted = _merge_untrusted_reports(
            agg_untrusted, verdict.untrusted_handoff_report
        )
        if not verdict.valid:
            return HandoffValidationResult(
                valid=False,
                error_category=verdict.error_category
                or AgentErrorCategoryEnum.INVALID_OUTPUT,
                error_code=(
                    verdict.violation_codes[0]
                    if verdict.violation_codes
                    else "handoff_rejected"
                ),
                message=verdict.error_message
                or "Specialist output failed handoff security gate",
            )
        return HandoffValidationResult(valid=True)

    def _upstream_sanitizer(
        raw_step_result: AgentResultEnvelope, idx: int
    ) -> AgentResultEnvelope:
        nonlocal agg_untrusted
        sanitized_data, agg_untrusted = _sanitize_nested_strings(
            raw_step_result.data, report=agg_untrusted
        )
        verdict_summary = verdicts[idx].sanitized_upstream_summary if idx < len(verdicts) else ""
        return raw_step_result.model_copy(
            update={
                "summary": verdict_summary,
                "data": sanitized_data,
                "advisory_only": True,
                "action_authorization_granted": False,
            }
        )

    summary = await broker.execute_chained_handoff(
        run_id=run_id,
        correlation_id=correlation_id,
        tenant_id=server_tenant,
        steps=broker_steps,
        handoff_builder=_handoff_builder,
        total_timeout_seconds=chain_timeout_seconds,
        upstream_validator=_upstream_validator,
        downstream_payload_validator=_validate_downstream_payload,
        upstream_sanitizer=_upstream_sanitizer,
    )

    return ChainedSpecialistExecutionReport(
        run_id=summary.run_id,
        correlation_id=summary.correlation_id,
        tenant_id=summary.tenant_id,
        status=summary.status,
        advisory_only=True,
        action_authorization_granted=False,
        total_steps=summary.total_steps,
        executed_steps=summary.executed_steps,
        completed_steps=summary.completed_tasks,
        failed_steps=summary.failed_tasks,
        halted_at_step_index=summary.halted_at_step_index,
        halt_reason=summary.halt_reason,
        skipped_task_ids=summary.skipped_task_ids,
        results=summary.results,
        handoff_verdicts=verdicts,
        aggregated_untrusted_flags=agg_untrusted,
    )


__all__ = [
    "ChainedSpecialistExecutionReport",
    "DEFAULT_HANDOFF_CHAIN_TIMEOUT_SECONDS",
    "HandoffSecurityVerdict",
    "MAX_CHAIN_HANDOFF_STEPS",
    "MAX_HANDOFF_CHAIN_TIMEOUT_SECONDS",
    "MAX_HANDOFF_OUTPUT_BYTES",
    "SpecialistHandoffStep",
    "execute_validated_specialist_chain",
    "validate_upstream_result_for_handoff",
]
