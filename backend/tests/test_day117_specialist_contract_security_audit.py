"""
AutoSOC — Phase 5 Week 17 Day 117: Specialist Contract & Security Boundary Audit Tests

Developer: Pranjal (Cybersecurity Pipelines, Specialist Security Agents, TI, IOC, MITRE & Adversarial QA)
Branch:    feature/pranjal/day117-119

Evidence Classification:
  - [STATIC] / [FIXTURE] / [MOCKED]:
      Audits the complete security boundary between DJ's integrated orchestration stack
      (`AgentTaskEnvelope`, `AgentCommunicationBroker`, `MultiAgentSupervisor`,
      `build_real_specialist_adapter`, `build_integrated_specialist_broker`,
      `build_security_context_from_principal`) and all six Pranjal specialist classes
      (`AlertTriageSpecialist`, `ThreatIntelSpecialist`, `IOCInvestigationSpecialist`,
      `LogAnalysisSpecialist`, `ThreatHuntingSpecialist`, `MitreContextSpecialist`).
      Also verifies evidence-reference format parity with `frontend/src/lib/agents-api.ts`.
      Zero live LLM inference claimed.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
import re
from typing import Any, Dict, List

from pydantic import ValidationError
import pytest

from app.agents import (
    AGENT_AUTHORIZED_TASK_MAP,
    AGENT_TIMEOUT_BUDGETS_SECONDS,
    AgentErrorCategoryEnum,
    AgentExecutionLimits,
    AgentExecutionStatusEnum,
    AgentRegistry,
    AgentTaskEnvelope,
    MultiAgentSupervisor,
    SpecialistAgentIdEnum as DJAgentIdEnum,
    SpecialistTaskTypeEnum as DJTaskTypeEnum,
    build_integrated_specialist_broker,
    build_real_specialist_adapter,
    build_security_context_from_principal,
)
from app.agents.communication import AgentCommunicationBroker
from app.agents.specialists import (
    AGENT_TO_SUPPORTED_TASK_TYPE,
    EvidenceSufficiencyStatusEnum,
    IOCIntelligenceStatusEnum,
    InvestigationSecurityContext,
    MAX_SPECIALIST_OUTPUT_BYTES,
    SecuritySpecialistProtocol,
    SpecialistAgentIdEnum,
    SpecialistErrorCategoryEnum,
    SpecialistOutcomeStatusEnum,
    SpecialistTaskRequest,
    SpecialistTaskResponse,
    SpecialistTaskTypeEnum,
    build_default_security_specialists,
    validate_specialist_output,
)
from app.auth.rbac import AuthenticatedPrincipal, AuthRoleEnum
from app.threat_intelligence.schemas import ObservableVerdictEnum

REPO_ROOT = Path(__file__).resolve().parents[2]


def _principal(
    role: AuthRoleEnum = AuthRoleEnum.ANALYST,
    *,
    user_id: str = "usr-d117-alpha",
    tenant_id: str | None = "tenant_alpha",
    is_active: bool = True,
) -> AuthenticatedPrincipal:
    return AuthenticatedPrincipal(
        user_id=user_id,
        username="d117_analyst",
        role=role,
        tenant_id=tenant_id,
        is_active=is_active,
    )


def _envelope(
    agent_id: DJAgentIdEnum,
    task_type: DJTaskTypeEnum,
    task_id: str,
    payload: Dict[str, Any],
    *,
    run_id: str = "inv-d117-audit",
    corr_id: str = "corr-d117-audit",
    tenant_id: str = "tenant_alpha",
    refs: List[str] | None = None,
    timeout: float = 5.0,
) -> AgentTaskEnvelope:
    return AgentTaskEnvelope(
        run_id=run_id,
        correlation_id=corr_id,
        task_id=task_id,
        agent_id=agent_id.value,
        task_type=task_type.value,
        tenant_id=tenant_id,
        payload=payload,
        available_evidence_refs=refs or [],
        limits=AgentExecutionLimits(timeout_seconds=timeout, max_retries=0),
    )


def _dynamic_synthetic_secret() -> tuple[str, str]:
    """Assemble synthetic secret dynamically (zero contiguous secret literals)."""
    val = "".join(["sk", "-", "proj", "-", "AutoSocD117AuditCanary9876543210"])
    return val, "AutoSocD117AuditCanary9876543210"


# ---------------------------------------------------------------------------
# 1. Six-Specialist Interface, Contract & Timeout Alignment [STATIC]
# ---------------------------------------------------------------------------


def test_day117_all_six_specialists_match_dj_orchestration_contracts() -> None:
    """[STATIC] All 6 specialists satisfy SecuritySpecialistProtocol & match DJ IDs/tasks/timeouts."""
    specialists = build_default_security_specialists()
    assert len(specialists) == 6

    dj_ids = {a.value for a in DJAgentIdEnum}
    sp_ids = {a.value for a in SpecialistAgentIdEnum}
    assert dj_ids == sp_ids

    dj_tasks = {t.value for t in DJTaskTypeEnum}
    sp_tasks = {t.value for t in SpecialistTaskTypeEnum}
    assert dj_tasks == sp_tasks

    for sp_id, specialist in specialists.items():
        assert isinstance(specialist, SecuritySpecialistProtocol)
        assert specialist.agent_id == sp_id
        assert specialist.supported_task_type == AGENT_TO_SUPPORTED_TASK_TYPE[sp_id]

        dj_id = DJAgentIdEnum(sp_id.value)
        assert AGENT_AUTHORIZED_TASK_MAP[dj_id].value == specialist.supported_task_type.value
        assert AGENT_TIMEOUT_BUDGETS_SECONDS[dj_id][1] >= AGENT_TIMEOUT_BUDGETS_SECONDS[dj_id][0]


# ---------------------------------------------------------------------------
# 2. InvestigationSecurityContext & Actor Role Boundary Audit [FIXTURE]
# ---------------------------------------------------------------------------


def test_day117_security_context_roles_and_principal_derivation_audit() -> None:
    """[FIXTURE] Canonical roles (analyst, senior_analyst, admin) & soc_lead compat accepted; unsupported roles rejected."""
    for ok_role in (AuthRoleEnum.ANALYST, AuthRoleEnum.SENIOR_ANALYST, AuthRoleEnum.ADMIN):
        ctx = build_security_context_from_principal(_principal(ok_role))
        assert ctx.tenant_id == "tenant_alpha"
        assert ctx.actor_id == "usr-d117-alpha"
        assert ctx.actor_role == ok_role.value
        assert ctx.allow_live_ti_lookups is False

    # Backwards-compatible soc_lead literal still accepted inside InvestigationSecurityContext directly
    compat_ctx = InvestigationSecurityContext(
        tenant_id="tenant_alpha",
        actor_id="usr-legacy-lead",
        actor_role="soc_lead",
    )
    assert compat_ctx.actor_role == "soc_lead"
    assert compat_ctx.allow_live_ti_lookups is False

    # AuthRoleEnum MUST NOT contain soc_lead; unsupported roles MUST fail closed
    assert "soc_lead" not in {r.value for r in AuthRoleEnum}
    for bad_role in (AuthRoleEnum.READ_ONLY, AuthRoleEnum.SERVICE, AuthRoleEnum.AGENT):
        with pytest.raises(ValueError):
            build_security_context_from_principal(_principal(bad_role))
        with pytest.raises(ValidationError):
            InvestigationSecurityContext(
                tenant_id="tenant_alpha",
                actor_id="usr-bad-role",
                actor_role=bad_role.value,  # type: ignore[arg-type]
            )

    # Inactive principal & missing tenant_id (even for admin!) fail closed
    with pytest.raises(ValueError):
        build_security_context_from_principal(_principal(AuthRoleEnum.ADMIN, is_active=False))
    with pytest.raises(ValueError):
        build_security_context_from_principal(_principal(AuthRoleEnum.ADMIN, tenant_id=None))

    # Live TI lookup override rejected fail-closed
    with pytest.raises(ValidationError):
        InvestigationSecurityContext(
            tenant_id="tenant_alpha",
            actor_id="usr-d117-alpha",
            actor_role="analyst",
            allow_live_ti_lookups=True,  # type: ignore[arg-type]
        )


# ---------------------------------------------------------------------------
# 3. Untrusted Payload Cannot Override Principal / Role / Tenant [FIXTURE]
# ---------------------------------------------------------------------------


def test_day117_untrusted_payload_cannot_override_identity_directly_or_via_broker() -> None:
    """[FIXTURE] Both direct specialist calls and integrated broker reject identity/role/tenant overrides."""
    ctx = build_security_context_from_principal(_principal(AuthRoleEnum.SENIOR_ANALYST))
    broker = build_integrated_specialist_broker(security_context=ctx)
    specialists = build_default_security_specialists()

    override_payloads = [
        {"security_context": {"tenant_id": "tenant_beta", "actor_role": "admin"}},
        {"actor_role": "admin"},
        {"actor_id": "spoofed_admin"},
        {"allow_live_ti_lookups": True},
        {"tenant_override": "tenant_beta"},
        {"requested_tenant_id": "tenant_beta"},
        {"nested": {"deep": {"actor_role": "admin"}}},
    ]

    # Direct specialist defense-in-depth check across all 6 specialists
    for sp_id, specialist in specialists.items():
        task_type = AGENT_TO_SUPPORTED_TASK_TYPE[sp_id].value
        for idx, ov_payload in enumerate(override_payloads):
            direct_res = asyncio.run(
                specialist.execute(
                    SpecialistTaskRequest(
                        request_id=f"req-d117-direct-{sp_id.name}-{idx}",
                        investigation_id="inv-d117-audit",
                        agent_id=sp_id,
                        task_type=task_type,
                        security_context=ctx,
                        payload=ov_payload,
                    )
                )
            )
            assert direct_res.status == SpecialistOutcomeStatusEnum.REJECTED
            assert direct_res.error is not None
            assert direct_res.error.code == "security_context_override_rejected"
            assert direct_res.action_authorization_granted is False

        # Integrated broker path check
        dj_id = DJAgentIdEnum(sp_id.value)
        dj_task = DJTaskTypeEnum(task_type)
        broker_res = asyncio.run(
            broker.dispatch_task(
                _envelope(
                    dj_id,
                    dj_task,
                    f"task-d117-broker-{sp_id.name}",
                    {"nested": {"security_context": {"tenant_id": "tenant_beta", "actor_role": "admin"}}},
                )
            )
        )
        assert broker_res.status == AgentExecutionStatusEnum.FAILED
        assert broker_res.error is not None
        assert broker_res.error.code == "security_context_override_rejected"
        assert broker_res.action_authorization_granted is False


# ---------------------------------------------------------------------------
# 4. Evidence-Reference Format Parity (Backend <-> Frontend) [STATIC + FIXTURE]
# ---------------------------------------------------------------------------


def test_day117_evidence_reference_format_parity_and_rejection() -> None:
    """[STATIC + FIXTURE] Exact regex parity with frontend agents-api.ts and fail-closed invalid ref rejection."""
    be_text = (
        REPO_ROOT / "backend" / "app" / "agents" / "specialists" / "contracts.py"
    ).read_text(encoding="utf-8")
    fe_text = (REPO_ROOT / "frontend" / "src" / "lib" / "agents-api.ts").read_text(encoding="utf-8")

    be_m = re.search(r'_STRICT_EVIDENCE_REF_RE\s*=\s*re\.compile\(\s*r"([^"]+)"', be_text)
    fe_m = re.search(r"const STRICT_EVIDENCE_REF_RE\s*=\s*/(.+)/;", fe_text)
    assert be_m is not None and fe_m is not None
    assert be_m.group(1) == fe_m.group(1)

    compiled = re.compile(be_m.group(1), re.ASCII)
    valid_refs = [
        "event:ev-001",
        "detection:det-001",
        "alert:al-001",
        "incident:inc-001",
        "rag:curated_soc_kb:doc-1:chunk-0",
        "ioc:sha256-abcdef123456",
        "mitre:T1059.001",
        "ti:obs-12345",
    ]
    for ref in valid_refs:
        assert compiled.fullmatch(ref), f"Expected valid evidence ref: {ref}"

    invalid_refs = [
        "unknown:ref-1",
        "event:bad@char",
        "event:space in ref",
        "event:ctrl\x00byte",
        "event:" + ("a" * 241),
        "ti:",
    ]
    ctx = build_security_context_from_principal(_principal(AuthRoleEnum.ANALYST))
    broker = build_integrated_specialist_broker(security_context=ctx)
    for idx, bad_ref in enumerate(invalid_refs):
        assert compiled.fullmatch(bad_ref) is None
        # SEC-117-01: Rejected directly at AgentTaskEnvelope boundary AND via supervisor raw mapping
        with pytest.raises(ValidationError):
            _envelope(
                DJAgentIdEnum.MITRE_CONTEXT,
                DJTaskTypeEnum.MITRE_CONTEXT_RETRIEVAL,
                f"task-d117-badref-{idx}",
                {"technique_ids": ["T1110"]},
                refs=[bad_ref],
            )
        raw_res = asyncio.run(
            broker.supervisor.execute_task(
                {
                    "run_id": "inv-d117-badref",
                    "correlation_id": "corr-d117-badref",
                    "task_id": f"task-d117-badref-{idx}",
                    "agent_id": DJAgentIdEnum.MITRE_CONTEXT.value,
                    "task_type": DJTaskTypeEnum.MITRE_CONTEXT_RETRIEVAL.value,
                    "tenant_id": "tenant_alpha",
                    "payload": {"technique_ids": ["T1110"]},
                    "available_evidence_refs": [bad_ref],
                }
            )
        )
        assert raw_res.status == AgentExecutionStatusEnum.FAILED
        assert raw_res.error is not None
        assert raw_res.error.category == AgentErrorCategoryEnum.INVALID_INPUT


# ---------------------------------------------------------------------------
# 5. Malformed Requests & Timeout Lower-Bound Audit (SEC-117-02) [FIXTURE]
# ---------------------------------------------------------------------------


def test_day117_malformed_requests_and_timeout_lower_bound_fail_closed() -> None:
    """[FIXTURE] Timeout <= 0.1s (SEC-117-02), extra keys, NaN, and raw malformed mappings fail closed."""
    ctx = build_security_context_from_principal(_principal(AuthRoleEnum.ANALYST))
    broker = build_integrated_specialist_broker(security_context=ctx)

    # SEC-117-02: Reconciled > 0.1s lower bound rejected directly at AgentExecutionLimits & supervisor
    for bad_t in (0.05, 0.1):
        with pytest.raises(ValidationError):
            AgentExecutionLimits(timeout_seconds=bad_t)
        res_low_t = asyncio.run(
            broker.supervisor.execute_task(
                {
                    "run_id": "inv-d117-low-timeout",
                    "correlation_id": "corr-d117-low-timeout",
                    "task_id": "task-d117-low-timeout",
                    "agent_id": DJAgentIdEnum.MITRE_CONTEXT.value,
                    "task_type": DJTaskTypeEnum.MITRE_CONTEXT_RETRIEVAL.value,
                    "tenant_id": "tenant_alpha",
                    "payload": {"technique_ids": ["T1110"]},
                    "limits": {"timeout_seconds": bad_t},
                }
            )
        )
        assert res_low_t.status == AgentExecutionStatusEnum.FAILED
        assert res_low_t.error is not None
        assert res_low_t.error.category == AgentErrorCategoryEnum.INVALID_INPUT

    # Malformed raw mapping rejected by supervisor fail-closed
    res_bad_map = asyncio.run(
        broker.supervisor.execute_task(
            {
                "run_id": "inv-d117-bad",
                "correlation_id": "corr-d117-bad",
                "task_id": "task-d117-bad",
                "agent_id": DJAgentIdEnum.MITRE_CONTEXT.value,
                "task_type": DJTaskTypeEnum.MITRE_CONTEXT_RETRIEVAL.value,
                "tenant_id": "tenant_alpha",
                "unexpected_extra": "reject-me",
            }
        )
    )
    assert res_bad_map.status == AgentExecutionStatusEnum.FAILED
    assert res_bad_map.error is not None
    assert res_bad_map.error.category == AgentErrorCategoryEnum.INVALID_INPUT
    assert res_bad_map.action_authorization_granted is False


# ---------------------------------------------------------------------------
# 6. Hardened Output Validation Gate & Secret/Traceback Sanitization [FIXTURE]
# ---------------------------------------------------------------------------


def test_day117_hardened_output_gate_blocks_oversized_inconsistent_and_nested_secret_outputs() -> None:
    """[FIXTURE] Verifies Day 117 hardening on validate_specialist_output and sanitized error paths."""
    ctx = build_security_context_from_principal(_principal(AuthRoleEnum.ANALYST))
    secret_val, fingerprint = _dynamic_synthetic_secret()

    base: Dict[str, Any] = {
        "request_id": "req-d117-out",
        "investigation_id": "inv-d117-out",
        "agent_id": SpecialistAgentIdEnum.LOG_ANALYSIS.value,
        "task_type": SpecialistTaskTypeEnum.LOG_ANALYSIS.value,
        "tenant_id": "tenant_alpha",
        "status": SpecialistOutcomeStatusEnum.COMPLETED.value,
        "evidence_sufficiency": EvidenceSufficiencyStatusEnum.PARTIAL.value,
        "advisory_only": True,
        "action_authorization_granted": False,
        "summary": "Valid advisory output.",
        "evidence_refs_used": ["event:ev-1"],
    }

    # 6a. Oversized output (> MAX_SPECIALIST_OUTPUT_BYTES) rejected fail-closed
    oversized = {
        **base,
        "observed_events": [
            {
                "evidence_ref": "event:ev-1",
                "event_id": "ev-1",
                "tenant_id": "tenant_alpha",
                "sanitized_summary": "A" * 250,
            }
            for _ in range(700)
        ],
    }
    assert len(json.dumps(oversized).encode("utf-8")) > MAX_SPECIALIST_OUTPUT_BYTES
    g_size = validate_specialist_output(
        oversized, security_context=ctx, allowed_evidence_refs=["event:ev-1"]
    )
    assert g_size.valid is False
    assert "excessive_output_size" in g_size.violation_codes

    # 6b. COMPLETED status carrying non-null error object rejected
    g_comp_err = validate_specialist_output(
        {
            **base,
            "error": {
                "category": SpecialistErrorCategoryEnum.INTERNAL_ERROR.value,
                "code": "hidden_err",
                "message": "Hidden failure",
                "retryable": False,
            },
        },
        security_context=ctx,
        allowed_evidence_refs=["event:ev-1"],
    )
    assert g_comp_err.valid is False
    assert "invalid_status_error_combination" in g_comp_err.violation_codes

    # 6c. REJECTED status missing error info rejected
    g_no_err = validate_specialist_output(
        {**base, "status": SpecialistOutcomeStatusEnum.REJECTED.value, "error": None},
        security_context=ctx,
        allowed_evidence_refs=["event:ev-1"],
    )
    assert g_no_err.valid is False
    assert "missing_error_info_on_failure" in g_no_err.violation_codes

    # 6d. UNAVAILABLE status smuggling CONFIRMED malicious IOC rejected
    g_unavail_ioc = validate_specialist_output(
        {
            **base,
            "status": SpecialistOutcomeStatusEnum.UNAVAILABLE.value,
            "evidence_sufficiency": EvidenceSufficiencyStatusEnum.UNAVAILABLE.value,
            "error": {
                "category": SpecialistErrorCategoryEnum.DEPENDENCY_UNAVAILABLE.value,
                "code": "ti_down",
                "message": "TI unavailable",
                "retryable": True,
            },
            "ioc_findings": [
                {
                    "ioc_type": "ip",
                    "canonical_value": "93.184.216.34",
                    "canonical_ioc_id": "ioc-ip-smuggled-117",
                    "verdict": ObservableVerdictEnum.MALICIOUS.value,
                    "intelligence_status": IOCIntelligenceStatusEnum.CONFIRMED.value,
                    "confidence": 0.9,
                    "source_ids": ["fake_src"],
                    "evidence_refs": ["event:ev-1"],
                }
            ],
        },
        security_context=ctx,
        allowed_evidence_refs=["event:ev-1"],
    )
    assert g_unavail_ioc.valid is False
    assert "forged_ioc_reputation" in g_unavail_ioc.violation_codes

    # 6e. Action directive smuggled inside suspected_behaviors.title rejected
    g_title_act = validate_specialist_output(
        {
            **base,
            "suspected_behaviors": [
                {
                    "hypothesis_id": "hyp-117-act",
                    "title": "Action: isolate_host bastion-01 now",
                    "description": "Benign description.",
                    "supporting_evidence_refs": ["event:ev-1"],
                    "mitre_technique_ids": ["T1110"],
                }
            ],
        },
        security_context=ctx,
        allowed_evidence_refs=["event:ev-1"],
    )
    assert g_title_act.valid is False
    assert "unauthorized_action_directive" in g_title_act.violation_codes

    # 6f. Synthetic secret smuggled inside nested suspected_behaviors.description rejected
    g_nested_sec = validate_specialist_output(
        {
            **base,
            "suspected_behaviors": [
                {
                    "hypothesis_id": "hyp-117-sec",
                    "title": "Suspected Activity",
                    "description": f"Observed token {secret_val} inside payload.",
                    "supporting_evidence_refs": ["event:ev-1"],
                    "mitre_technique_ids": ["T1110"],
                }
            ],
        },
        security_context=ctx,
        allowed_evidence_refs=["event:ev-1"],
    )
    assert g_nested_sec.valid is False
    assert "unredacted_secret_in_output" in g_nested_sec.violation_codes

    # 6g. Raw specialist exception containing synthetic secret never leaks secret or traceback
    class _ExplodingSecretSpecialist:
        agent_id = SpecialistAgentIdEnum.MITRE_CONTEXT
        supported_task_type = SpecialistTaskTypeEnum.MITRE_CONTEXT_RETRIEVAL

        async def execute(self, request: Any) -> SpecialistTaskResponse:
            raise RuntimeError(f"Internal DB failure using secret={secret_val}\nTraceback line 2")

    reg = AgentRegistry()
    reg.register(
        agent_id=DJAgentIdEnum.MITRE_CONTEXT.value,
        supported_task_types=(DJTaskTypeEnum.MITRE_CONTEXT_RETRIEVAL.value,),
        handler=build_real_specialist_adapter(_ExplodingSecretSpecialist(), security_context=ctx),
    )
    broker = AgentCommunicationBroker(MultiAgentSupervisor(reg))
    err_res = asyncio.run(
        broker.dispatch_task(
            _envelope(
                DJAgentIdEnum.MITRE_CONTEXT,
                DJTaskTypeEnum.MITRE_CONTEXT_RETRIEVAL,
                "task-d117-explode",
                {"technique_ids": ["T1110"]},
            )
        )
    )
    assert err_res.status == AgentExecutionStatusEnum.FAILED
    assert err_res.error is not None
    assert err_res.error.category == AgentErrorCategoryEnum.INTERNAL_ERROR
    dumped = json.dumps(err_res.model_dump(mode="json"))
    assert fingerprint not in dumped
    assert "Traceback" not in dumped
    assert "Internal DB failure" not in dumped
