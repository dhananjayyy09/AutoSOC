"""
AutoSOC — Phase 5 Week 17 Day 115: Log Analysis, Threat Hunting & MITRE Context Specialists

Owner: Pranjal (Cybersecurity Pipelines, Investigation Logic, Threat Intelligence & Adversarial QA)

Implements three bounded, advisory-only security specialists adhering to
`SecuritySpecialistProtocol`:
  1. `LogAnalysisSpecialist`   (`agent.security.log_analysis`, task `log_analysis`)
  2. `ThreatHuntingSpecialist` (`agent.security.threat_hunting`, task `threat_hunting`)
  3. `MitreContextSpecialist`  (`agent.security.mitre_context`, task `mitre_context_retrieval`)

Guarantees:
  - Reuses existing normalized event contracts, deterministic detection contracts,
    offline `MitreAttackKnowledgeBase` (14 tactics / 64 curated techniques), and
    tenant-scoped `LLMRagContextBundle` validation with zero duplication.
  - Enforces bounded investigation queries (`BoundedInvestigationQuery`, max 200 events).
  - Strictly distinguishes factual `ObservedEventRecord` items from analytical
    `SuspectedBehaviorHypothesis` items.
  - Rejects fabricated MITRE ATT&CK technique IDs (`T9999`), revoked techniques,
    and unsupported correlations referencing unavailable evidence.
  - Handles empty, incomplete, conflicting, and malicious telemetry fail-closed/honestly.
  - Zero Phase 6 explainability chains, evidence-provenance graphs, SHAP, or Neo4j.
"""

from __future__ import annotations

from collections import defaultdict
import time
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Sequence, Set, Tuple

from pydantic import ConfigDict, Field, ValidationError, field_validator, model_validator

from app.agents.specialists.contracts import (
    EvidenceSufficiencyStatusEnum,
    ObservedEventRecord,
    SpecialistAgentIdEnum,
    SpecialistErrorCategoryEnum,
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
from app.core.threat_sanitization import normalize_utc_timestamp_strict
from app.events.schemas import BaseModel
from app.events.validation import has_unsafe_control_chars
from app.knowledge.contracts import (
    KnowledgeDomainEnum,
    KnowledgeValidationError,
    validate_strict_tenant_id,
)
from app.llm.security_evaluation import PromptInputChannelEnum
from app.mitre.contracts import normalize_mitre_tactic_id, normalize_mitre_technique_id
from app.mitre.knowledge import MitreAttackKnowledgeBase

MAX_LOG_ANALYSIS_EVENTS = 200
MAX_DETECTIONS_PER_TASK = 100
MAX_CANDIDATE_CORRELATIONS = 32
_ALLOWED_EVENT_CATEGORIES: FrozenSet[str] = frozenset(
    {"process", "network", "file", "registry", "auth", "alert", "unknown"}
)


class BoundedInvestigationQuery(BaseModel):
    """Allowlisted, bounded security query contract for log analysis and threat hunting."""

    model_config = ConfigDict(extra="forbid")

    max_events: int = Field(default=100, ge=1, le=MAX_LOG_ANALYSIS_EVENTS)
    event_categories: Optional[List[str]] = Field(default=None, max_length=7)
    source_ip: Optional[str] = Field(default=None, max_length=64)
    host: Optional[str] = Field(default=None, max_length=128)
    process: Optional[str] = Field(default=None, max_length=128)
    mitre_technique_ids: Optional[List[str]] = Field(default=None, max_length=16)
    min_severity: Optional[int] = Field(default=None, ge=1, le=5)
    start_time: Optional[str] = Field(default=None, max_length=64)
    end_time: Optional[str] = Field(default=None, max_length=64)

    @field_validator("max_events", "min_severity", mode="before")
    @classmethod
    def _val_strict_ints(cls, value: Any, info: Any) -> Any:
        if value is None:
            return None
        if isinstance(value, (bool, float)) or not isinstance(value, int):
            raise ValueError(f"{info.field_name} must be a strict integer")
        return value

    @field_validator("event_categories")
    @classmethod
    def _val_categories(cls, value: Optional[List[str]]) -> Optional[List[str]]:
        if value is None:
            return None
        out: List[str] = []
        for item in value:
            norm = str(item or "").strip().lower()
            if norm not in _ALLOWED_EVENT_CATEGORIES:
                raise ValueError(f"Unsupported event_category '{item}'")
            if norm not in out:
                out.append(norm)
        return out

    @field_validator("source_ip", "host", "process")
    @classmethod
    def _val_safe_filters(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        if has_unsafe_control_chars(value) or not value.strip():
            raise ValueError("Query filter contains unsafe characters or is empty")
        return value.strip()

    @field_validator("start_time", "end_time")
    @classmethod
    def _val_timestamps(cls, value: Optional[str], info: Any) -> Optional[str]:
        if value is None:
            return None
        return normalize_utc_timestamp_strict(value, field_name=info.field_name)

    @model_validator(mode="after")
    def _val_time_order(self) -> "BoundedInvestigationQuery":
        if self.start_time and self.end_time and self.end_time < self.start_time:
            raise ValueError("end_time cannot precede start_time")
        return self


def _matches_query(ev: Mapping[str, Any], query: BoundedInvestigationQuery) -> bool:
    if query.event_categories is not None:
        cat = str(ev.get("event_category") or "").strip().lower()
        if cat not in query.event_categories:
            return False
    if query.source_ip is not None and str(ev.get("source_ip") or "").strip() != query.source_ip:
        return False
    if query.host is not None and str(ev.get("host") or "").strip().lower() != query.host.lower():
        return False
    if query.process is not None and str(ev.get("process") or "").strip().lower() != query.process.lower():
        return False
    if query.min_severity is not None:
        sev = ev.get("severity")
        if isinstance(sev, bool) or not isinstance(sev, int) or sev < query.min_severity:
            return False
    if query.start_time or query.end_time:
        ts_raw = ev.get("timestamp")
        if not isinstance(ts_raw, str) or not ts_raw.strip():
            return False
        try:
            ev_ts = normalize_utc_timestamp_strict(ts_raw, field_name="event.timestamp")
        except ValueError:
            return False
        if query.start_time and ev_ts < query.start_time:
            return False
        if query.end_time and ev_ts > query.end_time:
            return False
    return True


def _normalize_events_and_detections(
    *,
    raw_events: Any,
    raw_detections: Any,
    query: BoundedInvestigationQuery,
    server_tenant: str,
    allowed_refs: List[str],
    untrusted_rep: SpecialistUntrustedInputReport,
    mitre_kb: MitreAttackKnowledgeBase,
) -> Tuple[
    List[ObservedEventRecord],
    List[SpecialistMitreContextItem],
    List[str],
    List[Dict[str, Any]],
    SpecialistUntrustedInputReport,
    Optional[Tuple[SpecialistErrorCategoryEnum, str, str]],
]:
    """
    Shared strict loader for normalized events and deterministic detections:
      - Enforces bounded counts (`<= 200` events, `<= 100` detections).
      - Enforces tenant isolation on every record.
      - Neutralizes untrusted log/command-line text.
      - Validates detection MITRE technique IDs against `MitreAttackKnowledgeBase`.
    """
    if not isinstance(raw_events, list) or len(raw_events) > MAX_LOG_ANALYSIS_EVENTS:
        return (
            [],
            [],
            [],
            [],
            untrusted_rep,
            (
                SpecialistErrorCategoryEnum.INVALID_INPUT,
                "invalid_events_list",
                f"events must be a list of at most {MAX_LOG_ANALYSIS_EVENTS} records",
            ),
        )
    if not isinstance(raw_detections, list) or len(raw_detections) > MAX_DETECTIONS_PER_TASK:
        return (
            [],
            [],
            [],
            [],
            untrusted_rep,
            (
                SpecialistErrorCategoryEnum.INVALID_INPUT,
                "invalid_detections_list",
                f"detections must be a list of at most {MAX_DETECTIONS_PER_TASK} records",
            ),
        )

    observed: List[ObservedEventRecord] = []
    used_refs: List[str] = []
    seen_event_refs: Set[str] = set()

    for idx, ev in enumerate(raw_events):
        if not isinstance(ev, Mapping):
            return (
                [],
                [],
                [],
                [],
                untrusted_rep,
                (
                    SpecialistErrorCategoryEnum.INVALID_INPUT,
                    "malformed_event_record",
                    "Every normalized event entry must be a structured mapping",
                ),
            )
        ev_tenant = ev.get("tenant_id")
        if ev_tenant is not None:
            try:
                norm_t = validate_strict_tenant_id(ev_tenant, allow_none=False)
            except KnowledgeValidationError:
                return (
                    [],
                    [],
                    [],
                    [],
                    untrusted_rep,
                    (
                        SpecialistErrorCategoryEnum.INVALID_INPUT,
                        "invalid_event_tenant_id",
                        "Event tenant_id is malformed",
                    ),
                )
            if norm_t != server_tenant:
                return (
                    [],
                    [],
                    [],
                    [],
                    untrusted_rep,
                    (
                        SpecialistErrorCategoryEnum.TENANT_ISOLATION_VIOLATION,
                        "event_tenant_mismatch",
                        "Event tenant_id conflicts with authenticated server tenant boundary",
                    ),
                )

        if not _matches_query(ev, query):
            continue
        if len(observed) >= query.max_events:
            break

        ev_id = str(ev.get("event_id") or f"log-ev-{idx + 1}").strip()
        ev_ref = f"event:{ev_id}"
        if ev_ref in seen_event_refs:
            continue
        seen_event_refs.add(ev_ref)

        if ev_ref not in allowed_refs:
            allowed_refs.append(ev_ref)
        if ev_ref not in used_refs:
            used_refs.append(ev_ref)

        raw_text = ev.get("command_line") or ev.get("message") or ev.get("event_type") or "Security log event"
        clean_summary, untrusted_rep = sanitize_untrusted_specialist_text(
            str(raw_text),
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
        raw_sev = ev.get("severity")
        sev_int = (
            raw_sev
            if isinstance(raw_sev, int) and not isinstance(raw_sev, bool) and 1 <= raw_sev <= 5
            else None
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
                severity=sev_int,
                sanitized_summary=clean_summary or "Sanitized observed event",
            )
        )

    mitre_items: List[SpecialistMitreContextItem] = []
    seen_mitre: Set[str] = set()
    validated_detections: List[Dict[str, Any]] = []

    for d_idx, det in enumerate(raw_detections):
        if not isinstance(det, Mapping):
            return (
                [],
                [],
                [],
                [],
                untrusted_rep,
                (
                    SpecialistErrorCategoryEnum.INVALID_INPUT,
                    "malformed_detection_record",
                    "Every detection entry must be a structured mapping",
                ),
            )
        det_tenant = det.get("tenant_id")
        if det_tenant is not None:
            try:
                norm_dt = validate_strict_tenant_id(det_tenant, allow_none=False)
            except KnowledgeValidationError:
                return (
                    [],
                    [],
                    [],
                    [],
                    untrusted_rep,
                    (
                        SpecialistErrorCategoryEnum.INVALID_INPUT,
                        "invalid_detection_tenant_id",
                        "Detection tenant_id is malformed",
                    ),
                )
            if norm_dt != server_tenant:
                return (
                    [],
                    [],
                    [],
                    [],
                    untrusted_rep,
                    (
                        SpecialistErrorCategoryEnum.TENANT_ISOLATION_VIOLATION,
                        "detection_tenant_mismatch",
                        "Detection tenant_id conflicts with authenticated server tenant boundary",
                    ),
                )

        det_id = str(det.get("detection_id") or det.get("id") or f"det-{d_idx + 1}").strip()
        det_ref = f"detection:{det_id}"
        if det_ref not in allowed_refs:
            allowed_refs.append(det_ref)
        if det_ref not in used_refs:
            used_refs.append(det_ref)

        if det.get("summary") is not None:
            _, untrusted_rep = sanitize_untrusted_specialist_text(
                det.get("summary"),
                channel=PromptInputChannelEnum.EVENT_PAYLOAD,
                report=untrusted_rep,
            )

        det_tids: List[str] = []
        raw_tids = det.get("mitre_techniques") or []
        if not isinstance(raw_tids, list):
            return (
                [],
                [],
                [],
                [],
                untrusted_rep,
                (
                    SpecialistErrorCategoryEnum.INVALID_MITRE_IDENTIFIER,
                    "invalid_mitre_list",
                    "detection.mitre_techniques must be a list",
                ),
            )
        for raw_tid in raw_tids[:16]:
            try:
                canon_tid = normalize_mitre_technique_id(str(raw_tid))
            except ValueError:
                return (
                    [],
                    [],
                    [],
                    [],
                    untrusted_rep,
                    (
                        SpecialistErrorCategoryEnum.INVALID_MITRE_IDENTIFIER,
                        "invalid_mitre_identifier",
                        "Detection references a malformed MITRE ATT&CK identifier",
                    ),
                )
            rec = mitre_kb.get_technique(canon_tid)
            if rec is None or rec.revoked:
                return (
                    [],
                    [],
                    [],
                    [],
                    untrusted_rep,
                    (
                        SpecialistErrorCategoryEnum.INVALID_MITRE_IDENTIFIER,
                        "unknown_or_revoked_mitre_technique",
                        "Detection references an unknown or revoked MITRE ATT&CK technique",
                    ),
                )
            det_tids.append(rec.technique_id)
            if rec.technique_id not in seen_mitre:
                seen_mitre.add(rec.technique_id)
                mitre_items.append(
                    SpecialistMitreContextItem(
                        technique_id=rec.technique_id,
                        technique_name=rec.name,
                        tactic_ids=list(rec.tactics),
                        is_subtechnique=rec.is_subtechnique,
                        parent_technique_id=rec.parent_technique_id,
                        source_version=rec.source_version,
                        supporting_evidence_refs=[det_ref],
                    )
                )

        # Validate detection evidence_event_ids exist in available observed events if supplied
        det_ev_refs: List[str] = [det_ref]
        for ref_ev_id in det.get("evidence_event_ids") or []:
            cand_ev_ref = f"event:{str(ref_ev_id).strip()}"
            if cand_ev_ref in allowed_refs and cand_ev_ref not in det_ev_refs:
                det_ev_refs.append(cand_ev_ref)

        validated_detections.append(
            {
                "detection_id": det_id,
                "detection_ref": det_ref,
                "rule_id": str(det.get("rule_id") or "unknown_rule")[:64],
                "status": str(det.get("status") or "open").strip().lower(),
                "mitre_techniques": det_tids,
                "supporting_refs": det_ev_refs,
            }
        )

    return observed, mitre_items, used_refs, validated_detections, untrusted_rep, None


class LogAnalysisSpecialist:
    """
    Bounded Log Analysis specialist (`agent.security.log_analysis`).
    Reuses normalized event & deterministic detection contracts, neutralizes embedded
    log injection, and strictly separates factual `ObservedEventRecord` entries from
    analytical `SuspectedBehaviorHypothesis` entries.
    """

    def __init__(self, *, mitre_kb: Optional[MitreAttackKnowledgeBase] = None) -> None:
        self._mitre_kb = mitre_kb or MitreAttackKnowledgeBase()

    @property
    def agent_id(self) -> SpecialistAgentIdEnum:
        return SpecialistAgentIdEnum.LOG_ANALYSIS

    @property
    def supported_task_type(self) -> SpecialistTaskTypeEnum:
        return SpecialistTaskTypeEnum.LOG_ANALYSIS

    async def execute(self, request: SpecialistTaskRequest) -> SpecialistTaskResponse:
        start = time.perf_counter()
        allowed_refs, untrusted_rep, pre_err = validate_specialist_request_security(
            request,
            expected_agent_id=self.agent_id,
            expected_task_type=self.supported_task_type,
        )
        if pre_err is not None:
            return pre_err

        raw_query = request.payload.get("query") or {}
        if not isinstance(raw_query, Mapping):
            return build_rejected_specialist_response(
                request,
                agent_id=self.agent_id,
                status=SpecialistOutcomeStatusEnum.REJECTED,
                category=SpecialistErrorCategoryEnum.INVALID_INPUT,
                code="invalid_query_object",
                message="Log analysis query must be a structured mapping",
                untrusted_report=untrusted_rep,
                duration_ms=(time.perf_counter() - start) * 1000.0,
            )
        try:
            query = BoundedInvestigationQuery.model_validate(dict(raw_query))
        except ValidationError:
            return build_rejected_specialist_response(
                request,
                agent_id=self.agent_id,
                status=SpecialistOutcomeStatusEnum.REJECTED,
                category=SpecialistErrorCategoryEnum.INVALID_INPUT,
                code="invalid_bounded_query",
                message="Log analysis query failed bounded parameter validation",
                untrusted_report=untrusted_rep,
                duration_ms=(time.perf_counter() - start) * 1000.0,
            )

        observed, mitre_items, used_refs, detections, untrusted_rep, load_err = (
            _normalize_events_and_detections(
                raw_events=request.payload.get("events", []),
                raw_detections=request.payload.get("detections", []),
                query=query,
                server_tenant=request.security_context.tenant_id,
                allowed_refs=allowed_refs,
                untrusted_rep=untrusted_rep,
                mitre_kb=self._mitre_kb,
            )
        )
        if load_err is not None:
            cat, code, msg = load_err
            return build_rejected_specialist_response(
                request,
                agent_id=self.agent_id,
                status=SpecialistOutcomeStatusEnum.REJECTED,
                category=cat,
                code=code,
                message=msg,
                untrusted_report=untrusted_rep,
                duration_ms=(time.perf_counter() - start) * 1000.0,
            )

        if not observed and not detections:
            return build_insufficient_evidence_response(
                request,
                agent_id=self.agent_id,
                summary="Insufficient evidence for log analysis: zero matching normalized events or detections.",
                evidence_sufficiency=EvidenceSufficiencyStatusEnum.EMPTY,
                untrusted_report=untrusted_rep,
                duration_ms=(time.perf_counter() - start) * 1000.0,
            )

        # Build strictly separated SuspectedBehaviorHypothesis entries ONLY from observed evidence
        hypotheses: List[SuspectedBehaviorHypothesis] = []
        auth_failures_by_src: Dict[str, List[str]] = defaultdict(list)
        for ev in observed:
            if ev.event_category == "auth" and ev.event_type and "fail" in ev.event_type.lower():
                key = ev.source_ip or ev.host or "unknown_source"
                auth_failures_by_src[key].append(ev.evidence_ref)

        for src_key, refs in sorted(auth_failures_by_src.items()):
            if len(refs) >= 3:
                rec = self._mitre_kb.get_technique("T1110")
                tids = ["T1110"] if rec is not None else []
                hypotheses.append(
                    SuspectedBehaviorHypothesis(
                        hypothesis_id=f"hyp-log-auth-{len(hypotheses) + 1}",
                        title="Suspected Repeated Authentication Failure Burst",
                        description=(
                            f"Observed {len(refs)} failed authentication events associated with '{src_key}'. "
                            "Suspected brute-force behavior; human analyst confirmation required."
                        ),
                        supporting_evidence_refs=refs[:32],
                        mitre_technique_ids=tids,
                        confidence_label="low",
                    )
                )

        for d_idx, det in enumerate(detections):
            if det["status"] == "false_positive":
                continue
            hypotheses.append(
                SuspectedBehaviorHypothesis(
                    hypothesis_id=f"hyp-log-det-{d_idx + 1}",
                    title=f"Suspected Activity Linked to Detection {det['rule_id']}",
                    description=(
                        f"Deterministic detection '{det['rule_id']}' (status={det['status']}) indicates "
                        "suspected behavior requiring human review."
                    ),
                    supporting_evidence_refs=det["supporting_refs"][:32],
                    mitre_technique_ids=det["mitre_techniques"],
                    confidence_label="medium" if len(det["supporting_refs"]) > 1 else "low",
                )
            )

        candidate = SpecialistTaskResponse(
            request_id=request.request_id,
            investigation_id=request.investigation_id,
            agent_id=self.agent_id,
            task_type=request.task_type,
            tenant_id=request.security_context.tenant_id,
            status=SpecialistOutcomeStatusEnum.COMPLETED,
            evidence_sufficiency=(
                EvidenceSufficiencyStatusEnum.SUFFICIENT
                if (observed and (hypotheses or detections))
                else EvidenceSufficiencyStatusEnum.PARTIAL
            ),
            advisory_only=True,
            action_authorization_granted=False,
            summary=(
                f"Bounded log analysis inspected {len(observed)} observed event(s) and "
                f"{len(detections)} detection(s), separating factual telemetry from "
                f"{len(hypotheses)} suspected behavior hypothesis(es)."
            ),
            observed_events=observed,
            suspected_behaviors=hypotheses,
            mitre_context=mitre_items,
            evidence_refs_used=used_refs,
            untrusted_input_flags=untrusted_rep,
            duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
        )
        gate = validate_specialist_output(
            candidate,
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
                message=gate.error.message if gate.error else "Log analysis output failed validation",
                untrusted_report=untrusted_rep,
                duration_ms=(time.perf_counter() - start) * 1000.0,
            )
        return gate.validated_response


class ThreatHuntingSpecialist:
    """
    Bounded Threat Hunting specialist (`agent.security.threat_hunting`).
    Correlates approved normalized events, detections, and optional tenant-scoped RAG
    context under strict bounded queries, rejects unsupported correlations or fabricated
    ATT&CK mappings fail-closed, and surfaces conflicting/incomplete data honestly.
    """

    def __init__(self, *, mitre_kb: Optional[MitreAttackKnowledgeBase] = None) -> None:
        self._mitre_kb = mitre_kb or MitreAttackKnowledgeBase()

    @property
    def agent_id(self) -> SpecialistAgentIdEnum:
        return SpecialistAgentIdEnum.THREAT_HUNTING

    @property
    def supported_task_type(self) -> SpecialistTaskTypeEnum:
        return SpecialistTaskTypeEnum.THREAT_HUNTING

    async def execute(self, request: SpecialistTaskRequest) -> SpecialistTaskResponse:
        start = time.perf_counter()
        allowed_refs, untrusted_rep, pre_err = validate_specialist_request_security(
            request,
            expected_agent_id=self.agent_id,
            expected_task_type=self.supported_task_type,
        )
        if pre_err is not None:
            return pre_err

        raw_hq = request.payload.get("hunt_query") or {}
        if not isinstance(raw_hq, Mapping):
            return build_rejected_specialist_response(
                request,
                agent_id=self.agent_id,
                status=SpecialistOutcomeStatusEnum.REJECTED,
                category=SpecialistErrorCategoryEnum.INVALID_INPUT,
                code="invalid_hunt_query",
                message="hunt_query must be a structured mapping",
                untrusted_report=untrusted_rep,
                duration_ms=(time.perf_counter() - start) * 1000.0,
            )
        try:
            hunt_query = BoundedInvestigationQuery.model_validate(dict(raw_hq))
        except ValidationError:
            return build_rejected_specialist_response(
                request,
                agent_id=self.agent_id,
                status=SpecialistOutcomeStatusEnum.REJECTED,
                category=SpecialistErrorCategoryEnum.INVALID_INPUT,
                code="invalid_hunt_query_params",
                message="hunt_query failed bounded validation",
                untrusted_report=untrusted_rep,
                duration_ms=(time.perf_counter() - start) * 1000.0,
            )

        # Validate any requested target MITRE IDs in hunt_query against authoritative catalog
        target_mitre_items: List[SpecialistMitreContextItem] = []
        seen_tids: Set[str] = set()
        for raw_tid in hunt_query.mitre_technique_ids or []:
            try:
                canon_tid = normalize_mitre_technique_id(raw_tid)
            except ValueError:
                return build_rejected_specialist_response(
                    request,
                    agent_id=self.agent_id,
                    status=SpecialistOutcomeStatusEnum.REJECTED,
                    category=SpecialistErrorCategoryEnum.INVALID_MITRE_IDENTIFIER,
                    code="invalid_hunt_mitre_id",
                    message="hunt_query contains a malformed MITRE ATT&CK technique ID",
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
                    code="unknown_or_revoked_hunt_mitre_id",
                    message="hunt_query references an unknown or revoked MITRE ATT&CK technique",
                    untrusted_report=untrusted_rep,
                    duration_ms=(time.perf_counter() - start) * 1000.0,
                )
            if rec.technique_id not in seen_tids:
                seen_tids.add(rec.technique_id)
                target_mitre_items.append(
                    SpecialistMitreContextItem(
                        technique_id=rec.technique_id,
                        technique_name=rec.name,
                        tactic_ids=list(rec.tactics),
                        is_subtechnique=rec.is_subtechnique,
                        parent_technique_id=rec.parent_technique_id,
                        source_version=rec.source_version,
                        supporting_evidence_refs=[],
                    )
                )

        observed, det_mitre_items, used_refs, detections, untrusted_rep, load_err = (
            _normalize_events_and_detections(
                raw_events=request.payload.get("events", []),
                raw_detections=request.payload.get("detections", []),
                query=hunt_query,
                server_tenant=request.security_context.tenant_id,
                allowed_refs=allowed_refs,
                untrusted_rep=untrusted_rep,
                mitre_kb=self._mitre_kb,
            )
        )
        if load_err is not None:
            cat, code, msg = load_err
            return build_rejected_specialist_response(
                request,
                agent_id=self.agent_id,
                status=SpecialistOutcomeStatusEnum.REJECTED,
                category=cat,
                code=code,
                message=msg,
                untrusted_report=untrusted_rep,
                duration_ms=(time.perf_counter() - start) * 1000.0,
            )

        # Include verified eligible RAG chunk refs from tenant-validated rag_bundle
        rag_refs: List[str] = []
        if request.rag_bundle is not None:
            for ch in request.rag_bundle.chunks:
                if (
                    ch.tenant_id == request.security_context.tenant_id
                    and ch.is_operational_eligible
                    and ch.is_expired is False
                    and ch.revoked is False
                    and ch.is_untrusted_data is False
                ):
                    rag_refs.append(ch.evidence_ref_id)
                    if ch.evidence_ref_id not in used_refs:
                        used_refs.append(ch.evidence_ref_id)

        # Validate optional candidate_correlations strictly against available evidence & MITRE catalog
        hypotheses: List[SuspectedBehaviorHypothesis] = []
        raw_corrs = request.payload.get("candidate_correlations", [])
        if not isinstance(raw_corrs, list) or len(raw_corrs) > MAX_CANDIDATE_CORRELATIONS:
            return build_rejected_specialist_response(
                request,
                agent_id=self.agent_id,
                status=SpecialistOutcomeStatusEnum.REJECTED,
                category=SpecialistErrorCategoryEnum.INVALID_INPUT,
                code="invalid_candidate_correlations",
                message=f"candidate_correlations must be a list of at most {MAX_CANDIDATE_CORRELATIONS} items",
                untrusted_report=untrusted_rep,
                duration_ms=(time.perf_counter() - start) * 1000.0,
            )

        allowed_set = set(allowed_refs)
        for c_idx, corr in enumerate(raw_corrs):
            if not isinstance(corr, Mapping):
                return build_rejected_specialist_response(
                    request,
                    agent_id=self.agent_id,
                    status=SpecialistOutcomeStatusEnum.REJECTED,
                    category=SpecialistErrorCategoryEnum.INVALID_INPUT,
                    code="malformed_correlation_item",
                    message="Every candidate correlation must be a structured mapping",
                    untrusted_report=untrusted_rep,
                    duration_ms=(time.perf_counter() - start) * 1000.0,
                )
            sup_refs = corr.get("supporting_evidence_refs")
            if not isinstance(sup_refs, list) or not sup_refs:
                return build_rejected_specialist_response(
                    request,
                    agent_id=self.agent_id,
                    status=SpecialistOutcomeStatusEnum.REJECTED,
                    category=SpecialistErrorCategoryEnum.UNAUTHORIZED_EVIDENCE_REFERENCE,
                    code="unsupported_correlation_empty_refs",
                    message="Candidate hunt correlation rejected: missing supporting_evidence_refs",
                    untrusted_report=untrusted_rep,
                    duration_ms=(time.perf_counter() - start) * 1000.0,
                )
            for sref in sup_refs:
                if not isinstance(sref, str) or sref not in allowed_set:
                    return build_rejected_specialist_response(
                        request,
                        agent_id=self.agent_id,
                        status=SpecialistOutcomeStatusEnum.REJECTED,
                        category=SpecialistErrorCategoryEnum.UNAUTHORIZED_EVIDENCE_REFERENCE,
                        code="unsupported_correlation_evidence_ref",
                        message="Candidate hunt correlation references evidence not available to this task",
                        untrusted_report=untrusted_rep,
                        duration_ms=(time.perf_counter() - start) * 1000.0,
                    )
            corr_tids: List[str] = []
            for raw_tid in corr.get("mitre_technique_ids") or []:
                try:
                    canon_tid = normalize_mitre_technique_id(str(raw_tid))
                except ValueError:
                    return build_rejected_specialist_response(
                        request,
                        agent_id=self.agent_id,
                        status=SpecialistOutcomeStatusEnum.REJECTED,
                        category=SpecialistErrorCategoryEnum.INVALID_MITRE_IDENTIFIER,
                        code="invalid_correlation_mitre_id",
                        message="Candidate hunt correlation contains malformed MITRE ATT&CK ID",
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
                        code="unknown_correlation_mitre_id",
                        message="Candidate hunt correlation references unknown or revoked MITRE technique",
                        untrusted_report=untrusted_rep,
                        duration_ms=(time.perf_counter() - start) * 1000.0,
                    )
                corr_tids.append(rec.technique_id)

            clean_title, untrusted_rep = sanitize_untrusted_specialist_text(
                str(corr.get("title") or f"Hunt Correlation {c_idx + 1}"),
                channel=PromptInputChannelEnum.EVENT_PAYLOAD,
                max_length=150,
                report=untrusted_rep,
            )
            clean_desc, untrusted_rep = sanitize_untrusted_specialist_text(
                str(corr.get("description") or "Bounded hunt correlation requiring human verification."),
                channel=PromptInputChannelEnum.EVENT_PAYLOAD,
                max_length=480,
                report=untrusted_rep,
            )
            hypotheses.append(
                SuspectedBehaviorHypothesis(
                    hypothesis_id=f"hyp-hunt-{c_idx + 1}",
                    title=clean_title or f"Hunt Correlation {c_idx + 1}",
                    description=clean_desc or "Bounded hunt correlation requiring human verification.",
                    supporting_evidence_refs=list(sup_refs),
                    mitre_technique_ids=corr_tids,
                    confidence_label="low",
                )
            )

        if not observed and not detections and not rag_refs:
            return build_insufficient_evidence_response(
                request,
                agent_id=self.agent_id,
                summary="Insufficient evidence for threat hunting: zero matching events, detections, or eligible RAG context.",
                evidence_sufficiency=EvidenceSufficiencyStatusEnum.EMPTY,
                untrusted_report=untrusted_rep,
                duration_ms=(time.perf_counter() - start) * 1000.0,
            )

        # Detect conflicting detection dispositions (e.g., open vs false_positive on same rule_id)
        statuses_by_rule: Dict[str, Set[str]] = defaultdict(set)
        for d in detections:
            statuses_by_rule[d["rule_id"]].add(d["status"])
        has_conflict = any(
            "false_positive" in st and len(st) > 1 for st in statuses_by_rule.values()
        )

        # Derive bounded host-level multi-event hunt hypothesis only when >= 2 events share host/IP
        if not hypotheses and len(observed) >= 2:
            by_host: Dict[str, List[str]] = defaultdict(list)
            for ev in observed:
                if ev.host:
                    by_host[ev.host].append(ev.evidence_ref)
            for host_name, h_refs in sorted(by_host.items()):
                if len(h_refs) >= 2:
                    hypotheses.append(
                        SuspectedBehaviorHypothesis(
                            hypothesis_id=f"hyp-hunt-host-{len(hypotheses) + 1}",
                            title=f"Suspected Multi-Event Activity on {host_name}",
                            description=(
                                f"Threat hunt grouped {len(h_refs)} observed event(s) on host '{host_name}'"
                                + (" (conflicting detection states present; review carefully)." if has_conflict else "; human analyst verification required.")
                            ),
                            supporting_evidence_refs=(h_refs + rag_refs)[:32],
                            mitre_technique_ids=[m.technique_id for m in target_mitre_items] or [m.technique_id for m in det_mitre_items],
                            confidence_label="unverified" if has_conflict else "low",
                        )
                    )

        merged_mitre = list(det_mitre_items)
        existing_ids = {m.technique_id for m in merged_mitre}
        for tm in target_mitre_items:
            if tm.technique_id not in existing_ids:
                merged_mitre.append(
                    tm.model_copy(update={"supporting_evidence_refs": used_refs[:8]})
                )

        if has_conflict:
            sufficiency = EvidenceSufficiencyStatusEnum.INCONCLUSIVE
        elif observed and hypotheses:
            sufficiency = EvidenceSufficiencyStatusEnum.SUFFICIENT
        else:
            sufficiency = EvidenceSufficiencyStatusEnum.PARTIAL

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
                f"Bounded threat hunt evaluated {len(observed)} observed event(s), "
                f"{len(detections)} detection(s), and {len(rag_refs)} eligible RAG chunk(s)"
                + (" [conflicting detection signals flagged]." if has_conflict else ".")
            ),
            observed_events=observed,
            suspected_behaviors=hypotheses,
            mitre_context=merged_mitre,
            evidence_refs_used=used_refs,
            untrusted_input_flags=untrusted_rep,
            duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
        )
        gate = validate_specialist_output(
            candidate,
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
                message=gate.error.message if gate.error else "Threat hunt output failed validation",
                untrusted_report=untrusted_rep,
                duration_ms=(time.perf_counter() - start) * 1000.0,
            )
        return gate.validated_response


class MitreContextSpecialist:
    """
    Bounded MITRE ATT&CK Context Retrieval specialist (`agent.security.mitre_context`).
    Strictly queries the authoritative offline `MitreAttackKnowledgeBase` (14 tactics /
    64 curated techniques) and optional tenant-scoped `mitre_attack` RAG context,
    rejecting fabricated, malformed, or revoked ATT&CK identifiers fail-closed.
    """

    def __init__(self, *, mitre_kb: Optional[MitreAttackKnowledgeBase] = None) -> None:
        self._mitre_kb = mitre_kb or MitreAttackKnowledgeBase()

    @property
    def agent_id(self) -> SpecialistAgentIdEnum:
        return SpecialistAgentIdEnum.MITRE_CONTEXT

    @property
    def supported_task_type(self) -> SpecialistTaskTypeEnum:
        return SpecialistTaskTypeEnum.MITRE_CONTEXT_RETRIEVAL

    async def execute(self, request: SpecialistTaskRequest) -> SpecialistTaskResponse:
        start = time.perf_counter()
        allowed_refs, untrusted_rep, pre_err = validate_specialist_request_security(
            request,
            expected_agent_id=self.agent_id,
            expected_task_type=self.supported_task_type,
        )
        if pre_err is not None:
            return pre_err

        raw_tids = request.payload.get("technique_ids") or []
        raw_tactics = request.payload.get("tactic_ids") or []
        raw_supporting = request.payload.get("supporting_evidence_refs") or []

        if not isinstance(raw_tids, list) or not isinstance(raw_tactics, list) or not isinstance(raw_supporting, list):
            return build_rejected_specialist_response(
                request,
                agent_id=self.agent_id,
                status=SpecialistOutcomeStatusEnum.REJECTED,
                category=SpecialistErrorCategoryEnum.INVALID_INPUT,
                code="invalid_mitre_query_lists",
                message="technique_ids, tactic_ids, and supporting_evidence_refs must be lists",
                untrusted_report=untrusted_rep,
                duration_ms=(time.perf_counter() - start) * 1000.0,
            )

        allowed_set = set(allowed_refs)
        for sref in raw_supporting:
            if not isinstance(sref, str) or sref not in allowed_set:
                return build_rejected_specialist_response(
                    request,
                    agent_id=self.agent_id,
                    status=SpecialistOutcomeStatusEnum.REJECTED,
                    category=SpecialistErrorCategoryEnum.UNAUTHORIZED_EVIDENCE_REFERENCE,
                    code="unauthorized_supporting_evidence_ref",
                    message="MITRE context request cites supporting_evidence_ref outside task evidence allowlist",
                    untrusted_report=untrusted_rep,
                    duration_ms=(time.perf_counter() - start) * 1000.0,
                )

        mitre_items: List[SpecialistMitreContextItem] = []
        seen_tids: Set[str] = set()
        used_refs: List[str] = list(raw_supporting)

        # Resolve explicitly requested technique IDs fail-closed against authoritative KB
        for raw_tid in raw_tids[:32]:
            try:
                canon_tid = normalize_mitre_technique_id(str(raw_tid))
            except ValueError:
                return build_rejected_specialist_response(
                    request,
                    agent_id=self.agent_id,
                    status=SpecialistOutcomeStatusEnum.REJECTED,
                    category=SpecialistErrorCategoryEnum.INVALID_MITRE_IDENTIFIER,
                    code="malformed_mitre_technique_id",
                    message="Malformed MITRE ATT&CK technique identifier rejected fail-closed",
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
                    message="Requested MITRE ATT&CK technique does not exist or is revoked in authoritative catalog",
                    untrusted_report=untrusted_rep,
                    duration_ms=(time.perf_counter() - start) * 1000.0,
                )
            mitre_ref = f"mitre:{rec.technique_id}"
            if mitre_ref not in allowed_refs:
                allowed_refs.append(mitre_ref)
            if mitre_ref not in used_refs:
                used_refs.append(mitre_ref)
            if rec.technique_id not in seen_tids:
                seen_tids.add(rec.technique_id)
                mitre_items.append(
                    SpecialistMitreContextItem(
                        technique_id=rec.technique_id,
                        technique_name=rec.name,
                        tactic_ids=list(rec.tactics),
                        is_subtechnique=rec.is_subtechnique,
                        parent_technique_id=rec.parent_technique_id,
                        source_version=rec.source_version,
                        supporting_evidence_refs=list(raw_supporting) or [mitre_ref],
                    )
                )

        # Resolve optional tactic IDs -> techniques in authoritative KB
        for raw_tac in raw_tactics[:14]:
            try:
                canon_tac = normalize_mitre_tactic_id(str(raw_tac))
            except ValueError:
                return build_rejected_specialist_response(
                    request,
                    agent_id=self.agent_id,
                    status=SpecialistOutcomeStatusEnum.REJECTED,
                    category=SpecialistErrorCategoryEnum.INVALID_MITRE_IDENTIFIER,
                    code="malformed_mitre_tactic_id",
                    message="Malformed MITRE ATT&CK tactic identifier rejected fail-closed",
                    untrusted_report=untrusted_rep,
                    duration_ms=(time.perf_counter() - start) * 1000.0,
                )
            tac_rec = self._mitre_kb.get_tactic(canon_tac)
            if tac_rec is None:
                return build_rejected_specialist_response(
                    request,
                    agent_id=self.agent_id,
                    status=SpecialistOutcomeStatusEnum.REJECTED,
                    category=SpecialistErrorCategoryEnum.INVALID_MITRE_IDENTIFIER,
                    code="unknown_mitre_tactic_id",
                    message="Requested MITRE ATT&CK tactic does not exist in authoritative catalog",
                    untrusted_report=untrusted_rep,
                    duration_ms=(time.perf_counter() - start) * 1000.0,
                )
            for tech in self._mitre_kb.list_techniques(tactic_id=canon_tac, limit=16):
                if tech.revoked or tech.technique_id in seen_tids:
                    continue
                mitre_ref = f"mitre:{tech.technique_id}"
                if mitre_ref not in allowed_refs:
                    allowed_refs.append(mitre_ref)
                if mitre_ref not in used_refs:
                    used_refs.append(mitre_ref)
                seen_tids.add(tech.technique_id)
                mitre_items.append(
                    SpecialistMitreContextItem(
                        technique_id=tech.technique_id,
                        technique_name=tech.name,
                        tactic_ids=list(tech.tactics),
                        is_subtechnique=tech.is_subtechnique,
                        parent_technique_id=tech.parent_technique_id,
                        source_version=tech.source_version,
                        supporting_evidence_refs=list(raw_supporting) or [mitre_ref],
                    )
                )

        # Include verified eligible `mitre_attack` RAG chunks if present
        if request.rag_bundle is not None:
            for ch in request.rag_bundle.chunks:
                if (
                    ch.domain == KnowledgeDomainEnum.MITRE_ATTACK
                    and ch.tenant_id == request.security_context.tenant_id
                    and ch.is_operational_eligible
                    and ch.is_expired is False
                    and ch.revoked is False
                    and ch.is_untrusted_data is False
                    and ch.evidence_ref_id not in used_refs
                ):
                    used_refs.append(ch.evidence_ref_id)

        if not mitre_items:
            return build_insufficient_evidence_response(
                request,
                agent_id=self.agent_id,
                summary="Insufficient evidence for MITRE context retrieval: no validated technique or tactic IDs supplied.",
                evidence_sufficiency=EvidenceSufficiencyStatusEnum.EMPTY,
                untrusted_report=untrusted_rep,
                duration_ms=(time.perf_counter() - start) * 1000.0,
            )

        candidate = SpecialistTaskResponse(
            request_id=request.request_id,
            investigation_id=request.investigation_id,
            agent_id=self.agent_id,
            task_type=request.task_type,
            tenant_id=request.security_context.tenant_id,
            status=SpecialistOutcomeStatusEnum.COMPLETED,
            evidence_sufficiency=EvidenceSufficiencyStatusEnum.SUFFICIENT,
            advisory_only=True,
            action_authorization_granted=False,
            summary=(
                f"Retrieved {len(mitre_items)} authoritative offline Enterprise ATT&CK "
                "context record(s) bound strictly to verified task evidence."
            ),
            mitre_context=mitre_items,
            evidence_refs_used=used_refs,
            untrusted_input_flags=untrusted_rep,
            duration_ms=round((time.perf_counter() - start) * 1000.0, 3),
        )
        gate = validate_specialist_output(
            candidate,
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
                message=gate.error.message if gate.error else "MITRE context output failed validation",
                untrusted_report=untrusted_rep,
                duration_ms=(time.perf_counter() - start) * 1000.0,
            )
        return gate.validated_response
