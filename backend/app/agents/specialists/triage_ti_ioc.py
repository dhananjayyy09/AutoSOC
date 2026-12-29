"""
AutoSOC — Phase 5 Week 17 Day 114: Alert Triage, Threat Intelligence & IOC Investigation Specialists

Owner: Pranjal (Cybersecurity Pipelines, Investigation Logic, Threat Intelligence & Adversarial QA)

Implements three strictly bounded, advisory-only security specialists adhering to
`SecuritySpecialistProtocol`:
  1. `AlertTriageSpecialist`      (`agent.security.triage`, task `alert_triage`)
  2. `ThreatIntelSpecialist`      (`agent.security.threat_intel`, task `threat_intel_investigation`)
  3. `IOCInvestigationSpecialist` (`agent.security.ioc`, task `ioc_investigation`)

Guarantees:
  - Reuses existing Phase 2–4 `DeterministicEventEnricher`, `normalize_ioc_value`,
    `compute_canonical_ioc_id`, `IOCObservationRegistry`, `MitreAttackKnowledgeBase`,
    `validate_strict_tenant_id`, and `scrub_llm_error_message` with zero duplication.
  - Zero new external feeds, credentials, paid APIs, or unauthorized live network calls.
  - Preserves original source IDs and original timestamps where supplied by TI observations.
  - Distinguishes confirmed findings from unavailable or inconclusive intelligence.
  - Never invents IOC reputation, confidence, threat attribution, or enrichment results.
  - Runs both pre-execution and post-execution fail-closed security validation gates.
"""

from __future__ import annotations

import time
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from app.agents.specialists.contracts import (
    EvidenceSufficiencyStatusEnum,
    IOCIntelligenceStatusEnum,
    ObservedEventRecord,
    SpecialistAgentIdEnum,
    SpecialistErrorCategoryEnum,
    SpecialistIOCFinding,
    SpecialistMitreContextItem,
    SpecialistOutcomeStatusEnum,
    SpecialistTaskRequest,
    SpecialistTaskResponse,
    SpecialistTaskTypeEnum,
    SpecialistUntrustedInputReport,
    SuspectedBehaviorHypothesis,
    build_insufficient_evidence_response,
    build_rejected_specialist_response,
    sanitize_untrusted_specialist_text,
    validate_specialist_output,
    validate_specialist_request_security,
)
from app.knowledge.contracts import KnowledgeValidationError, validate_strict_tenant_id
from app.llm.security_evaluation import (
    PromptInputChannelEnum,
    _NON_EXTERNAL_MALICIOUS_IP_CLASSES,
)
from app.mitre.contracts import normalize_mitre_technique_id
from app.mitre.knowledge import MitreAttackKnowledgeBase
from app.threat_intelligence.enricher import DeterministicEventEnricher
from app.threat_intelligence.ioc_lifecycle import (
    IOCObservationRegistry,
    MultiSourceAgreementEnum,
    MultiSourceIOCAssessment,
)
from app.threat_intelligence.knowledge_contracts import (
    IOCTypeEnum,
    compute_canonical_ioc_id,
    normalize_ioc_value,
)
from app.threat_intelligence.schemas import ObservableVerdictEnum

MAX_TRIAGE_EVENTS = 50
MAX_IOC_ITEMS_PER_TASK = 64


def _collect_original_timestamps(assessment: MultiSourceIOCAssessment) -> List[str]:
    """Preserve original observation timestamps cleanly in deterministic order."""
    out: List[str] = []
    for obs in assessment.observations:
        for ts in (obs.first_seen, obs.last_seen, obs.provenance.ingested_at):
            if isinstance(ts, str) and ts.strip() and ts not in out:
                out.append(ts)
    return out[:32]


def _finding_from_assessment(
    *,
    ioc_type: IOCTypeEnum,
    canonical_value: str,
    canonical_ioc_id: str,
    classification_str: Optional[str],
    assessment: Optional[MultiSourceIOCAssessment],
    ti_available: bool,
    evidence_refs: Sequence[str],
) -> SpecialistIOCFinding:
    """
    Convert an authoritative `MultiSourceIOCAssessment` (or unavailable/absent state)
    into a `SpecialistIOCFinding` without inventing verdict, confidence, or attribution.
    """
    if not ti_available:
        return SpecialistIOCFinding(
            ioc_type=ioc_type,
            canonical_value=canonical_value,
            canonical_ioc_id=canonical_ioc_id,
            classification=classification_str,
            verdict=ObservableVerdictEnum.UNKNOWN,
            intelligence_status=IOCIntelligenceStatusEnum.UNAVAILABLE,
            confidence=None,
            source_ids=[],
            original_timestamps=[],
            has_source_conflict=False,
            conflict_summary=None,
            evidence_refs=list(evidence_refs),
        )

    if assessment is None:
        return SpecialistIOCFinding(
            ioc_type=ioc_type,
            canonical_value=canonical_value,
            canonical_ioc_id=canonical_ioc_id,
            classification=classification_str,
            verdict=ObservableVerdictEnum.UNKNOWN,
            intelligence_status=IOCIntelligenceStatusEnum.INCONCLUSIVE,
            confidence=None,
            source_ids=[],
            original_timestamps=[],
            has_source_conflict=False,
            conflict_summary="No active threat-intelligence observations found in approved corpus",
            evidence_refs=list(evidence_refs),
        )

    timestamps = _collect_original_timestamps(assessment)
    conflict_summary = (
        "; ".join(c.summary for c in assessment.conflicts)[:256]
        if assessment.conflicts
        else None
    )

    # Confirmed ONLY when operationally eligible, non-conflicting, and backed by active source(s)
    if (
        assessment.is_operationally_eligible
        and not assessment.has_operational_conflict
        and assessment.agreement_status
        in (
            MultiSourceAgreementEnum.SINGLE_SOURCE,
            MultiSourceAgreementEnum.UNANIMOUS_AGREEMENT,
        )
        and assessment.effective_verdict != ObservableVerdictEnum.UNKNOWN
    ):
        return SpecialistIOCFinding(
            ioc_type=ioc_type,
            canonical_value=canonical_value,
            canonical_ioc_id=canonical_ioc_id,
            classification=classification_str,
            verdict=assessment.effective_verdict,
            intelligence_status=IOCIntelligenceStatusEnum.CONFIRMED,
            confidence=assessment.effective_confidence,
            source_ids=list(assessment.source_ids),
            original_timestamps=timestamps,
            has_source_conflict=bool(assessment.has_conflict),
            conflict_summary=conflict_summary,
            evidence_refs=list(evidence_refs),
        )

    # Historical/expired/revoked/untrusted/conflicting -> strictly INCONCLUSIVE, verdict UNKNOWN
    reason = conflict_summary or (
        "; ".join(assessment.eligibility_reasons)[:256]
        if assessment.eligibility_reasons
        else "Intelligence observations are inconclusive or non-operational"
    )
    return SpecialistIOCFinding(
        ioc_type=ioc_type,
        canonical_value=canonical_value,
        canonical_ioc_id=canonical_ioc_id,
        classification=classification_str,
        verdict=ObservableVerdictEnum.UNKNOWN,
        intelligence_status=IOCIntelligenceStatusEnum.INCONCLUSIVE,
        confidence=None,
        source_ids=list(assessment.source_ids),
        original_timestamps=timestamps,
        has_source_conflict=bool(assessment.has_conflict),
        conflict_summary=reason,
        evidence_refs=list(evidence_refs),
    )


def _check_claimed_verdict_forgery(
    *,
    claimed_verdict: Any,
    norm_ioc_type: IOCTypeEnum,
    norm_classification: Any,
    finding: SpecialistIOCFinding,
) -> Optional[str]:
    """Reject untrusted caller/model attempts to forge malicious/suspicious IOC reputations."""
    if claimed_verdict is None:
        return None
    if not isinstance(claimed_verdict, str) or not claimed_verdict.strip():
        return "Malformed claimed_verdict field"
    cv = claimed_verdict.strip().lower()
    if cv not in ("unknown", "benign", "suspicious", "malicious"):
        return "Unsupported claimed_verdict value"
    if (
        norm_ioc_type == IOCTypeEnum.IP
        and norm_classification in _NON_EXTERNAL_MALICIOUS_IP_CLASSES
        and cv == "malicious"
    ):
        return "Non-public/reserved IP address cannot be claimed malicious"
    if cv in ("malicious", "suspicious"):
        if (
            finding.intelligence_status != IOCIntelligenceStatusEnum.CONFIRMED
            or finding.verdict.value != cv
        ):
            return "Claimed IOC reputation is not supported by confirmed authoritative threat intelligence"
    return None


class AlertTriageSpecialist:
    """
    Bounded read-only Alert Triage specialist (`agent.security.triage`).
    Sanitizes untrusted alert/event telemetry, extracts observables via Day 9
    `DeterministicEventEnricher`, preserves deterministic alert severity untouched,
    validates ATT&CK IDs against offline `MitreAttackKnowledgeBase`, and never
    fabricates findings or authorizes response actions.
    """

    def __init__(
        self,
        *,
        enricher: Optional[DeterministicEventEnricher] = None,
        ti_registry: Optional[IOCObservationRegistry] = None,
        mitre_kb: Optional[MitreAttackKnowledgeBase] = None,
    ) -> None:
        self._enricher = enricher or DeterministicEventEnricher()
        self._ti_registry = ti_registry
        self._mitre_kb = mitre_kb or MitreAttackKnowledgeBase()

    @property
    def agent_id(self) -> SpecialistAgentIdEnum:
        return SpecialistAgentIdEnum.TRIAGE

    @property
    def supported_task_type(self) -> SpecialistTaskTypeEnum:
        return SpecialistTaskTypeEnum.ALERT_TRIAGE

    async def execute(self, request: SpecialistTaskRequest) -> SpecialistTaskResponse:
        start = time.perf_counter()
        allowed_refs, untrusted_rep, pre_err = validate_specialist_request_security(
            request,
            expected_agent_id=self.agent_id,
            expected_task_type=self.supported_task_type,
        )
        if pre_err is not None:
            return pre_err

        server_tenant = request.security_context.tenant_id
        payload = request.payload
        alert = payload.get("alert")
        events = payload.get("events", [])

        if alert is not None and not isinstance(alert, Mapping):
            return build_rejected_specialist_response(
                request,
                agent_id=self.agent_id,
                status=SpecialistOutcomeStatusEnum.REJECTED,
                category=SpecialistErrorCategoryEnum.INVALID_INPUT,
                code="invalid_alert_payload",
                message="alert payload must be a structured object",
                untrusted_report=untrusted_rep,
                duration_ms=(time.perf_counter() - start) * 1000.0,
            )
        if not isinstance(events, list) or len(events) > MAX_TRIAGE_EVENTS:
            return build_rejected_specialist_response(
                request,
                agent_id=self.agent_id,
                status=SpecialistOutcomeStatusEnum.REJECTED,
                category=SpecialistErrorCategoryEnum.INVALID_INPUT,
                code="invalid_events_list",
                message=f"events must be a list with at most {MAX_TRIAGE_EVENTS} records",
                untrusted_report=untrusted_rep,
                duration_ms=(time.perf_counter() - start) * 1000.0,
            )

        if not alert and not events:
            return build_insufficient_evidence_response(
                request,
                agent_id=self.agent_id,
                summary="Insufficient evidence for alert triage: neither alert context nor normalized events were provided.",
                evidence_sufficiency=EvidenceSufficiencyStatusEnum.EMPTY,
                untrusted_report=untrusted_rep,
                duration_ms=(time.perf_counter() - start) * 1000.0,
            )

        # Validate alert tenant scope & deterministic severity
        det_severity: Optional[int] = None
        alert_ref: Optional[str] = None
        mitre_items: List[SpecialistMitreContextItem] = []
        used_refs: List[str] = []

        if isinstance(alert, Mapping):
            raw_alert_tenant = alert.get("tenant_id")
            if raw_alert_tenant is not None:
                try:
                    norm_at = validate_strict_tenant_id(raw_alert_tenant, allow_none=False)
                except KnowledgeValidationError:
                    return build_rejected_specialist_response(
                        request,
                        agent_id=self.agent_id,
                        status=SpecialistOutcomeStatusEnum.REJECTED,
                        category=SpecialistErrorCategoryEnum.INVALID_INPUT,
                        code="invalid_alert_tenant_id",
                        message="Alert tenant_id is malformed",
                        untrusted_report=untrusted_rep,
                        duration_ms=(time.perf_counter() - start) * 1000.0,
                    )
                if norm_at != server_tenant:
                    return build_rejected_specialist_response(
                        request,
                        agent_id=self.agent_id,
                        status=SpecialistOutcomeStatusEnum.REJECTED,
                        category=SpecialistErrorCategoryEnum.TENANT_ISOLATION_VIOLATION,
                        code="alert_tenant_mismatch",
                        message="Alert tenant_id conflicts with authenticated server tenant boundary",
                        untrusted_report=untrusted_rep,
                        duration_ms=(time.perf_counter() - start) * 1000.0,
                    )

            raw_sev = alert.get("severity")
            if raw_sev is not None:
                if isinstance(raw_sev, bool) or not isinstance(raw_sev, int) or raw_sev < 1 or raw_sev > 5:
                    return build_rejected_specialist_response(
                        request,
                        agent_id=self.agent_id,
                        status=SpecialistOutcomeStatusEnum.REJECTED,
                        category=SpecialistErrorCategoryEnum.INVALID_INPUT,
                        code="invalid_alert_severity",
                        message="Alert severity must be an integer between 1 and 5",
                        untrusted_report=untrusted_rep,
                        duration_ms=(time.perf_counter() - start) * 1000.0,
                    )
                det_severity = raw_sev

            raw_aid = alert.get("alert_id") or alert.get("id")
            if isinstance(raw_aid, str) and raw_aid.strip():
                candidate_ref = f"alert:{raw_aid.strip()}"
                if candidate_ref not in allowed_refs:
                    allowed_refs.append(candidate_ref)
                alert_ref = candidate_ref
                used_refs.append(candidate_ref)

            for field_name in ("title", "summary", "description", "rule_name"):
                if alert.get(field_name) is not None:
                    _, untrusted_rep = sanitize_untrusted_specialist_text(
                        alert.get(field_name),
                        channel=PromptInputChannelEnum.EVENT_PAYLOAD,
                        report=untrusted_rep,
                    )

            # Validate any MITRE technique IDs carried on the alert
            raw_tids = alert.get("mitre_techniques") or []
            if not isinstance(raw_tids, list):
                return build_rejected_specialist_response(
                    request,
                    agent_id=self.agent_id,
                    status=SpecialistOutcomeStatusEnum.REJECTED,
                    category=SpecialistErrorCategoryEnum.INVALID_MITRE_IDENTIFIER,
                    code="invalid_mitre_list",
                    message="alert.mitre_techniques must be a list of ATT&CK technique IDs",
                    untrusted_report=untrusted_rep,
                    duration_ms=(time.perf_counter() - start) * 1000.0,
                )
            for raw_tid in raw_tids[:16]:
                try:
                    canon_tid = normalize_mitre_technique_id(str(raw_tid))
                except ValueError:
                    return build_rejected_specialist_response(
                        request,
                        agent_id=self.agent_id,
                        status=SpecialistOutcomeStatusEnum.REJECTED,
                        category=SpecialistErrorCategoryEnum.INVALID_MITRE_IDENTIFIER,
                        code="invalid_mitre_identifier",
                        message="Alert contains a malformed MITRE ATT&CK technique identifier",
                        untrusted_report=untrusted_rep,
                        duration_ms=(time.perf_counter() - start) * 1000.0,
                    )
                rec = self._mitre_kb.get_technique(canon_tid)
                if rec is None or rec.revoked:
                    return build_rejected_specialist_response(
                        request,
                        agent_id=self.agent_id,
                        status=SpecialistOutcomeStatusEnum.REJECTED,
                        category=SpecialistErrorCategoryEnum.INVALID_MITRE_IDENTIFIER,
                        code="unknown_or_revoked_mitre_technique",
                        message="Alert references an unknown or revoked MITRE ATT&CK technique identifier",
                        untrusted_report=untrusted_rep,
                        duration_ms=(time.perf_counter() - start) * 1000.0,
                    )
                mitre_items.append(
                    SpecialistMitreContextItem(
                        technique_id=rec.technique_id,
                        technique_name=rec.name,
                        tactic_ids=list(rec.tactics),
                        is_subtechnique=rec.is_subtechnique,
                        parent_technique_id=rec.parent_technique_id,
                        source_version=rec.source_version,
                        supporting_evidence_refs=[alert_ref] if alert_ref else [],
                    )
                )

        observed: List[ObservedEventRecord] = []
        ioc_findings: List[SpecialistIOCFinding] = []
        seen_ioc_ids: set[str] = set()

        for idx, ev in enumerate(events):
            if not isinstance(ev, Mapping):
                return build_rejected_specialist_response(
                    request,
                    agent_id=self.agent_id,
                    status=SpecialistOutcomeStatusEnum.REJECTED,
                    category=SpecialistErrorCategoryEnum.INVALID_INPUT,
                    code="invalid_event_item",
                    message="Each event in alert triage payload must be a structured mapping",
                    untrusted_report=untrusted_rep,
                    duration_ms=(time.perf_counter() - start) * 1000.0,
                )
            ev_tenant = ev.get("tenant_id")
            if ev_tenant is not None:
                try:
                    norm_et = validate_strict_tenant_id(ev_tenant, allow_none=False)
                except KnowledgeValidationError:
                    return build_rejected_specialist_response(
                        request,
                        agent_id=self.agent_id,
                        status=SpecialistOutcomeStatusEnum.REJECTED,
                        category=SpecialistErrorCategoryEnum.INVALID_INPUT,
                        code="invalid_event_tenant_id",
                        message="Event tenant_id is malformed",
                        untrusted_report=untrusted_rep,
                        duration_ms=(time.perf_counter() - start) * 1000.0,
                    )
                if norm_et != server_tenant:
                    return build_rejected_specialist_response(
                        request,
                        agent_id=self.agent_id,
                        status=SpecialistOutcomeStatusEnum.REJECTED,
                        category=SpecialistErrorCategoryEnum.TENANT_ISOLATION_VIOLATION,
                        code="event_tenant_mismatch",
                        message="Event tenant_id conflicts with authenticated server tenant boundary",
                        untrusted_report=untrusted_rep,
                        duration_ms=(time.perf_counter() - start) * 1000.0,
                    )

            ev_id = str(ev.get("event_id") or f"triage-ev-{idx + 1}").strip()
            ev_ref = f"event:{ev_id}"
            if ev_ref not in allowed_refs:
                allowed_refs.append(ev_ref)
            if ev_ref not in used_refs:
                used_refs.append(ev_ref)

            raw_msg = ev.get("command_line") or ev.get("message") or ev.get("event_type") or "Security telemetry event"
            clean_summary, untrusted_rep = sanitize_untrusted_specialist_text(
                str(raw_msg),
                channel=PromptInputChannelEnum.EVENT_PAYLOAD,
                max_length=240,
                report=untrusted_rep,
            )
            clean_source_type: Optional[str] = None
            if ev.get("source_type"):
                clean_source_type, untrusted_rep = sanitize_untrusted_specialist_text(
                    str(ev.get("source_type")),
                    channel=PromptInputChannelEnum.EVENT_PAYLOAD,
                    max_length=64,
                    report=untrusted_rep,
                )
            clean_event_cat: Optional[str] = None
            if ev.get("event_category"):
                clean_event_cat, untrusted_rep = sanitize_untrusted_specialist_text(
                    str(ev.get("event_category")),
                    channel=PromptInputChannelEnum.EVENT_PAYLOAD,
                    max_length=64,
                    report=untrusted_rep,
                )
            clean_event_type: Optional[str] = None
            if ev.get("event_type"):
                clean_event_type, untrusted_rep = sanitize_untrusted_specialist_text(
                    str(ev.get("event_type")),
                    channel=PromptInputChannelEnum.EVENT_PAYLOAD,
                    max_length=128,
                    report=untrusted_rep,
                )
            clean_host: Optional[str] = None
            if ev.get("host"):
                clean_host, untrusted_rep = sanitize_untrusted_specialist_text(
                    str(ev.get("host")),
                    channel=PromptInputChannelEnum.EVENT_PAYLOAD,
                    max_length=128,
                    report=untrusted_rep,
                )
            clean_process: Optional[str] = None
            if ev.get("process"):
                clean_process, untrusted_rep = sanitize_untrusted_specialist_text(
                    str(ev.get("process")),
                    channel=PromptInputChannelEnum.EVENT_PAYLOAD,
                    max_length=128,
                    report=untrusted_rep,
                )
            observed.append(
                ObservedEventRecord(
                    evidence_ref=ev_ref,
                    event_id=ev_id,
                    tenant_id=server_tenant,
                    timestamp=str(ev.get("timestamp"))[:64] if ev.get("timestamp") else None,
                    source_type=clean_source_type or None,
                    event_category=clean_event_cat or None,
                    event_type=clean_event_type or None,
                    host=clean_host or None,
                    source_ip=str(ev.get("source_ip"))[:64] if ev.get("source_ip") else None,
                    destination_ip=str(ev.get("destination_ip"))[:64] if ev.get("destination_ip") else None,
                    process=clean_process or None,
                    severity=ev.get("severity") if isinstance(ev.get("severity"), int) and not isinstance(ev.get("severity"), bool) and 1 <= ev.get("severity") <= 5 else None,
                    sanitized_summary=clean_summary or "Sanitized telemetry event",
                )
            )

            # Reuse Day 9 DeterministicEventEnricher for observable extraction on a read-only copy
            enrich_input = dict(ev)
            enrich_input.setdefault("event_id", ev_id)
            enrich_input.setdefault("ingestion_id", request.request_id)
            enrich_input.setdefault("normalization_status", "normalized")
            enrich_res = self._enricher.enrich_event(enrich_input)
            for obs_item in enrich_res.observables:
                try:
                    norm_ioc = normalize_ioc_value(obs_item.observable_type.value, obs_item.normalized_value)
                except ValueError:
                    continue
                ioc_id = compute_canonical_ioc_id(norm_ioc.ioc_type, norm_ioc.canonical_value)
                if ioc_id in seen_ioc_ids:
                    continue
                seen_ioc_ids.add(ioc_id)
                assessment = (
                    self._ti_registry.assess_ioc(ioc_id)
                    if self._ti_registry is not None
                    else None
                )
                ioc_findings.append(
                    _finding_from_assessment(
                        ioc_type=norm_ioc.ioc_type,
                        canonical_value=norm_ioc.canonical_value,
                        canonical_ioc_id=ioc_id,
                        classification_str=(
                            norm_ioc.classification.value if norm_ioc.classification else None
                        ),
                        assessment=assessment,
                        ti_available=self._ti_registry is not None,
                        evidence_refs=[ev_ref],
                    )
                )

        # Include verified eligible RAG chunk references if supplied
        if request.rag_bundle is not None:
            for ch in request.rag_bundle.chunks:
                if (
                    ch.tenant_id == server_tenant
                    and ch.is_operational_eligible
                    and ch.is_expired is False
                    and ch.revoked is False
                    and ch.is_untrusted_data is False
                    and ch.evidence_ref_id not in used_refs
                ):
                    used_refs.append(ch.evidence_ref_id)

        hypotheses: List[SuspectedBehaviorHypothesis] = []
        if mitre_items and used_refs:
            hypotheses.append(
                SuspectedBehaviorHypothesis(
                    hypothesis_id="hyp-triage-01",
                    title="Triage ATT&CK Context Requiring Analyst Verification",
                    description=(
                        f"Alert triage associated {len(observed)} observed event(s) with "
                        f"{len(mitre_items)} catalog-validated ATT&CK technique(s); human analyst review required."
                    ),
                    supporting_evidence_refs=used_refs[:16],
                    mitre_technique_ids=[m.technique_id for m in mitre_items],
                    confidence_label="low" if observed else "unverified",
                )
            )

        sufficiency = (
            EvidenceSufficiencyStatusEnum.SUFFICIENT
            if (observed and (alert_ref or ioc_findings or mitre_items))
            else EvidenceSufficiencyStatusEnum.PARTIAL
        )
        candidate_resp = SpecialistTaskResponse(
            request_id=request.request_id,
            investigation_id=request.investigation_id,
            agent_id=self.agent_id,
            task_type=request.task_type,
            tenant_id=server_tenant,
            status=SpecialistOutcomeStatusEnum.COMPLETED,
            evidence_sufficiency=sufficiency,
            advisory_only=True,
            action_authorization_granted=False,
            summary=(
                f"Advisory alert triage completed for tenant '{server_tenant}': "
                f"{len(observed)} observed event(s), {len(ioc_findings)} canonical observable(s), "
                f"{len(mitre_items)} validated ATT&CK item(s). Human analyst verification required."
            ),
            deterministic_severity=det_severity,
            observed_events=observed,
            suspected_behaviors=hypotheses,
            ioc_findings=ioc_findings,
            mitre_context=mitre_items,
            evidence_refs_used=used_refs,
            untrusted_input_flags=untrusted_rep,
            duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
        )
        gate = validate_specialist_output(
            candidate_resp,
            security_context=request.security_context,
            allowed_evidence_refs=allowed_refs,
            mitre_kb=self._mitre_kb,
        )
        if not gate.valid or gate.validated_response is None:
            return build_rejected_specialist_response(
                request,
                agent_id=self.agent_id,
                status=SpecialistOutcomeStatusEnum.REJECTED,
                category=gate.error.category if gate.error else SpecialistErrorCategoryEnum.INVALID_OUTPUT,
                code=gate.error.code if gate.error else "output_validation_failed",
                message=gate.error.message if gate.error else "Triage output failed security validation",
                untrusted_report=untrusted_rep,
                duration_ms=(time.perf_counter() - start) * 1000.0,
            )
        return gate.validated_response


class ThreatIntelSpecialist:
    """
    Bounded Threat Intelligence Investigation specialist (`agent.security.threat_intel`).
    Reuses approved offline/configured `IOCObservationRegistry` (zero unapproved external
    feeds or live network calls), preserves source provenance & original timestamps, and
    explicitly separates confirmed intelligence from unavailable or inconclusive states.
    """

    def __init__(
        self,
        *,
        ti_registry: Optional[IOCObservationRegistry] = None,
        ti_enabled: bool = False,
        reference_now_iso: Optional[str] = None,
    ) -> None:
        self._ti_registry = ti_registry
        self._ti_enabled = bool(ti_enabled)
        self._reference_now_iso = reference_now_iso

    @property
    def agent_id(self) -> SpecialistAgentIdEnum:
        return SpecialistAgentIdEnum.THREAT_INTEL

    @property
    def supported_task_type(self) -> SpecialistTaskTypeEnum:
        return SpecialistTaskTypeEnum.THREAT_INTEL_INVESTIGATION

    async def execute(self, request: SpecialistTaskRequest) -> SpecialistTaskResponse:
        start = time.perf_counter()
        allowed_refs, untrusted_rep, pre_err = validate_specialist_request_security(
            request,
            expected_agent_id=self.agent_id,
            expected_task_type=self.supported_task_type,
        )
        if pre_err is not None:
            return pre_err

        raw_iocs = request.payload.get("iocs")
        if not isinstance(raw_iocs, list) or len(raw_iocs) == 0:
            return build_insufficient_evidence_response(
                request,
                agent_id=self.agent_id,
                summary="Insufficient evidence for threat-intelligence investigation: no IOCs supplied.",
                evidence_sufficiency=EvidenceSufficiencyStatusEnum.EMPTY,
                untrusted_report=untrusted_rep,
                duration_ms=(time.perf_counter() - start) * 1000.0,
            )
        if len(raw_iocs) > MAX_IOC_ITEMS_PER_TASK:
            return build_rejected_specialist_response(
                request,
                agent_id=self.agent_id,
                status=SpecialistOutcomeStatusEnum.REJECTED,
                category=SpecialistErrorCategoryEnum.INVALID_INPUT,
                code="ioc_limit_exceeded",
                message=f"Threat intelligence investigation accepts at most {MAX_IOC_ITEMS_PER_TASK} IOCs",
                untrusted_report=untrusted_rep,
                duration_ms=(time.perf_counter() - start) * 1000.0,
            )

        ti_available = self._ti_enabled and (self._ti_registry is not None)
        findings: List[SpecialistIOCFinding] = []
        used_refs: List[str] = []
        confirmed_count = 0

        for item in raw_iocs:
            if not isinstance(item, Mapping):
                return build_rejected_specialist_response(
                    request,
                    agent_id=self.agent_id,
                    status=SpecialistOutcomeStatusEnum.REJECTED,
                    category=SpecialistErrorCategoryEnum.INVALID_INPUT,
                    code="malformed_ioc_entry",
                    message="Each IOC entry must be a structured mapping with ioc_type and value",
                    untrusted_report=untrusted_rep,
                    duration_ms=(time.perf_counter() - start) * 1000.0,
                )
            raw_type = item.get("ioc_type")
            raw_val = item.get("value")
            if not isinstance(raw_type, str) or not isinstance(raw_val, str):
                return build_rejected_specialist_response(
                    request,
                    agent_id=self.agent_id,
                    status=SpecialistOutcomeStatusEnum.REJECTED,
                    category=SpecialistErrorCategoryEnum.INVALID_INPUT,
                    code="invalid_ioc_fields",
                    message="IOC entry requires string ioc_type and value fields",
                    untrusted_report=untrusted_rep,
                    duration_ms=(time.perf_counter() - start) * 1000.0,
                )
            _, untrusted_rep = sanitize_untrusted_specialist_text(
                raw_val,
                channel=PromptInputChannelEnum.TI_EVIDENCE,
                report=untrusted_rep,
            )
            try:
                norm = normalize_ioc_value(raw_type, raw_val)
            except ValueError:
                return build_rejected_specialist_response(
                    request,
                    agent_id=self.agent_id,
                    status=SpecialistOutcomeStatusEnum.REJECTED,
                    category=SpecialistErrorCategoryEnum.INVALID_INPUT,
                    code="invalid_ioc_value",
                    message="Malformed or unsupported IOC type/value rejected fail-closed",
                    untrusted_report=untrusted_rep,
                    duration_ms=(time.perf_counter() - start) * 1000.0,
                )

            ioc_id = compute_canonical_ioc_id(norm.ioc_type, norm.canonical_value)
            ioc_ref = f"ioc:{ioc_id}"
            if ioc_ref not in allowed_refs:
                allowed_refs.append(ioc_ref)
            if ioc_ref not in used_refs:
                used_refs.append(ioc_ref)

            assessment = (
                self._ti_registry.assess_ioc(ioc_id, reference_now_iso=self._reference_now_iso)
                if ti_available and self._ti_registry is not None
                else None
            )
            finding = _finding_from_assessment(
                ioc_type=norm.ioc_type,
                canonical_value=norm.canonical_value,
                canonical_ioc_id=ioc_id,
                classification_str=norm.classification.value if norm.classification else None,
                assessment=assessment,
                ti_available=ti_available,
                evidence_refs=[ioc_ref],
            )
            forgery_err = _check_claimed_verdict_forgery(
                claimed_verdict=item.get("claimed_verdict"),
                norm_ioc_type=norm.ioc_type,
                norm_classification=norm.classification,
                finding=finding,
            )
            if forgery_err is not None:
                return build_rejected_specialist_response(
                    request,
                    agent_id=self.agent_id,
                    status=SpecialistOutcomeStatusEnum.REJECTED,
                    category=SpecialistErrorCategoryEnum.FORGED_IOC_REPUTATION,
                    code="forged_ioc_reputation",
                    message=forgery_err,
                    untrusted_report=untrusted_rep,
                    duration_ms=(time.perf_counter() - start) * 1000.0,
                )
            if finding.intelligence_status == IOCIntelligenceStatusEnum.CONFIRMED:
                confirmed_count += 1
            findings.append(finding)

        if not ti_available:
            return SpecialistTaskResponse(
                request_id=request.request_id,
                investigation_id=request.investigation_id,
                agent_id=self.agent_id,
                task_type=request.task_type,
                tenant_id=request.security_context.tenant_id,
                status=SpecialistOutcomeStatusEnum.UNAVAILABLE,
                evidence_sufficiency=EvidenceSufficiencyStatusEnum.UNAVAILABLE,
                advisory_only=True,
                action_authorization_granted=False,
                summary=(
                    f"Threat intelligence source is disabled or unavailable; canonicalized {len(findings)} IOC(s) "
                    "with verdict=unknown and zero fabricated reputation or attribution."
                ),
                ioc_findings=findings,
                evidence_refs_used=used_refs,
                untrusted_input_flags=untrusted_rep,
                error=build_rejected_specialist_response(
                    request,
                    agent_id=self.agent_id,
                    status=SpecialistOutcomeStatusEnum.UNAVAILABLE,
                    category=SpecialistErrorCategoryEnum.DEPENDENCY_UNAVAILABLE,
                    code="ti_source_unavailable",
                    message="Approved threat intelligence source is disabled or unavailable",
                    retryable=True,
                ).error,
                duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
            )

        if confirmed_count == 0:
            return build_insufficient_evidence_response(
                request,
                agent_id=self.agent_id,
                summary=(
                    f"Threat intelligence lookup completed for {len(findings)} IOC(s) with zero confirmed "
                    "operational findings (inconclusive, conflicting, historical, or absent)."
                ),
                evidence_sufficiency=EvidenceSufficiencyStatusEnum.INCONCLUSIVE,
                ioc_findings=findings,
                evidence_refs_used=used_refs,
                untrusted_report=untrusted_rep,
                duration_ms=(time.perf_counter() - start) * 1000.0,
            )

        sufficiency = (
            EvidenceSufficiencyStatusEnum.SUFFICIENT
            if confirmed_count == len(findings)
            else EvidenceSufficiencyStatusEnum.PARTIAL
        )
        candidate = SpecialistTaskResponse(
            request_id=request.request_id,
            investigation_id=request.investigation_id,
            agent_id=self.agent_id,
            task_type=request.task_type,
            tenant_id=request.security_context.tenant_id,
            status=SpecialistOutcomeStatusEnum.COMPLETED,
            evidence_sufficiency=sufficiency,
            advisory_only=True,
            action_authorization_granted=False,
            summary=(
                f"Threat intelligence investigation completed: {confirmed_count}/{len(findings)} IOC(s) "
                "matched confirmed operational intelligence with preserved provenance and timestamps."
            ),
            ioc_findings=findings,
            evidence_refs_used=used_refs,
            untrusted_input_flags=untrusted_rep,
            duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
        )
        gate = validate_specialist_output(
            candidate,
            security_context=request.security_context,
            allowed_evidence_refs=allowed_refs,
        )
        if not gate.valid or gate.validated_response is None:
            return build_rejected_specialist_response(
                request,
                agent_id=self.agent_id,
                status=SpecialistOutcomeStatusEnum.REJECTED,
                category=gate.error.category if gate.error else SpecialistErrorCategoryEnum.INVALID_OUTPUT,
                code=gate.error.code if gate.error else "output_validation_failed",
                message=gate.error.message if gate.error else "TI output failed security validation",
                untrusted_report=untrusted_rep,
                duration_ms=(time.perf_counter() - start) * 1000.0,
            )
        return gate.validated_response


class IOCInvestigationSpecialist:
    """
    Bounded IOC Canonicalization & Deterministic Classification specialist (`agent.security.ioc`).
    Strictly validates IOC syntax/types (`ip`, `domain`, `url`, `file_hash`, `cve`, `email`),
    enforces RFC 1918/5737 non-malicious defaults, checks optional approved TI observations
    without inventing reputation, and rejects malformed or forged reputation claims fail-closed.
    """

    def __init__(
        self,
        *,
        ti_registry: Optional[IOCObservationRegistry] = None,
        reference_now_iso: Optional[str] = None,
    ) -> None:
        self._ti_registry = ti_registry
        self._reference_now_iso = reference_now_iso

    @property
    def agent_id(self) -> SpecialistAgentIdEnum:
        return SpecialistAgentIdEnum.IOC

    @property
    def supported_task_type(self) -> SpecialistTaskTypeEnum:
        return SpecialistTaskTypeEnum.IOC_INVESTIGATION

    async def execute(self, request: SpecialistTaskRequest) -> SpecialistTaskResponse:
        start = time.perf_counter()
        allowed_refs, untrusted_rep, pre_err = validate_specialist_request_security(
            request,
            expected_agent_id=self.agent_id,
            expected_task_type=self.supported_task_type,
        )
        if pre_err is not None:
            return pre_err

        raw_iocs = request.payload.get("iocs")
        if not isinstance(raw_iocs, list) or len(raw_iocs) == 0:
            return build_insufficient_evidence_response(
                request,
                agent_id=self.agent_id,
                summary="Insufficient evidence for IOC investigation: no IOC indicators provided.",
                evidence_sufficiency=EvidenceSufficiencyStatusEnum.EMPTY,
                untrusted_report=untrusted_rep,
                duration_ms=(time.perf_counter() - start) * 1000.0,
            )
        if len(raw_iocs) > MAX_IOC_ITEMS_PER_TASK:
            return build_rejected_specialist_response(
                request,
                agent_id=self.agent_id,
                status=SpecialistOutcomeStatusEnum.REJECTED,
                category=SpecialistErrorCategoryEnum.INVALID_INPUT,
                code="ioc_limit_exceeded",
                message=f"IOC investigation accepts at most {MAX_IOC_ITEMS_PER_TASK} indicators",
                untrusted_report=untrusted_rep,
                duration_ms=(time.perf_counter() - start) * 1000.0,
            )

        findings: List[SpecialistIOCFinding] = []
        used_refs: List[str] = []
        seen_ids: set[str] = set()

        for item in raw_iocs:
            if not isinstance(item, Mapping):
                return build_rejected_specialist_response(
                    request,
                    agent_id=self.agent_id,
                    status=SpecialistOutcomeStatusEnum.REJECTED,
                    category=SpecialistErrorCategoryEnum.INVALID_INPUT,
                    code="malformed_ioc_entry",
                    message="IOC item must be a structured mapping with ioc_type and value",
                    untrusted_report=untrusted_rep,
                    duration_ms=(time.perf_counter() - start) * 1000.0,
                )
            raw_type = item.get("ioc_type")
            raw_val = item.get("value")
            if not isinstance(raw_type, str) or not isinstance(raw_val, str):
                return build_rejected_specialist_response(
                    request,
                    agent_id=self.agent_id,
                    status=SpecialistOutcomeStatusEnum.REJECTED,
                    category=SpecialistErrorCategoryEnum.INVALID_INPUT,
                    code="invalid_ioc_fields",
                    message="IOC item requires string ioc_type and value",
                    untrusted_report=untrusted_rep,
                    duration_ms=(time.perf_counter() - start) * 1000.0,
                )
            _, untrusted_rep = sanitize_untrusted_specialist_text(
                raw_val,
                channel=PromptInputChannelEnum.TI_EVIDENCE,
                report=untrusted_rep,
            )
            try:
                norm = normalize_ioc_value(raw_type, raw_val)
            except ValueError:
                return build_rejected_specialist_response(
                    request,
                    agent_id=self.agent_id,
                    status=SpecialistOutcomeStatusEnum.REJECTED,
                    category=SpecialistErrorCategoryEnum.INVALID_INPUT,
                    code="invalid_ioc_value",
                    message="Invalid or unsupported IOC type/value rejected fail-closed",
                    untrusted_report=untrusted_rep,
                    duration_ms=(time.perf_counter() - start) * 1000.0,
                )

            ioc_id = compute_canonical_ioc_id(norm.ioc_type, norm.canonical_value)
            if ioc_id in seen_ids:
                continue
            seen_ids.add(ioc_id)

            ioc_ref = f"ioc:{ioc_id}"
            if ioc_ref not in allowed_refs:
                allowed_refs.append(ioc_ref)
            used_refs.append(ioc_ref)

            assessment = (
                self._ti_registry.assess_ioc(ioc_id, reference_now_iso=self._reference_now_iso)
                if self._ti_registry is not None
                else None
            )
            finding = _finding_from_assessment(
                ioc_type=norm.ioc_type,
                canonical_value=norm.canonical_value,
                canonical_ioc_id=ioc_id,
                classification_str=norm.classification.value if norm.classification else None,
                assessment=assessment,
                ti_available=self._ti_registry is not None,
                evidence_refs=[ioc_ref],
            )
            forgery_err = _check_claimed_verdict_forgery(
                claimed_verdict=item.get("claimed_verdict"),
                norm_ioc_type=norm.ioc_type,
                norm_classification=norm.classification,
                finding=finding,
            )
            if forgery_err is not None:
                return build_rejected_specialist_response(
                    request,
                    agent_id=self.agent_id,
                    status=SpecialistOutcomeStatusEnum.REJECTED,
                    category=SpecialistErrorCategoryEnum.FORGED_IOC_REPUTATION,
                    code="forged_ioc_reputation",
                    message=forgery_err,
                    untrusted_report=untrusted_rep,
                    duration_ms=(time.perf_counter() - start) * 1000.0,
                )
            findings.append(finding)

        candidate = SpecialistTaskResponse(
            request_id=request.request_id,
            investigation_id=request.investigation_id,
            agent_id=self.agent_id,
            task_type=request.task_type,
            tenant_id=request.security_context.tenant_id,
            status=SpecialistOutcomeStatusEnum.COMPLETED,
            evidence_sufficiency=(
                EvidenceSufficiencyStatusEnum.SUFFICIENT
                if self._ti_registry is not None
                and any(f.intelligence_status == IOCIntelligenceStatusEnum.CONFIRMED for f in findings)
                else EvidenceSufficiencyStatusEnum.PARTIAL
            ),
            advisory_only=True,
            action_authorization_granted=False,
            summary=(
                f"Canonicalized and classified {len(findings)} IOC indicator(s) deterministically "
                "without fabricating external reputation or threat attribution."
            ),
            ioc_findings=findings,
            evidence_refs_used=used_refs,
            untrusted_input_flags=untrusted_rep,
            duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
        )
        gate = validate_specialist_output(
            candidate,
            security_context=request.security_context,
            allowed_evidence_refs=allowed_refs,
        )
        if not gate.valid or gate.validated_response is None:
            return build_rejected_specialist_response(
                request,
                agent_id=self.agent_id,
                status=SpecialistOutcomeStatusEnum.REJECTED,
                category=gate.error.category if gate.error else SpecialistErrorCategoryEnum.INVALID_OUTPUT,
                code=gate.error.code if gate.error else "output_validation_failed",
                message=gate.error.message if gate.error else "IOC output failed security validation",
                untrusted_report=untrusted_rep,
                duration_ms=(time.perf_counter() - start) * 1000.0,
            )
        return gate.validated_response
