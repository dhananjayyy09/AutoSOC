"""
AutoSOC Phase 5 — Central Integration Verification Suite (Days 117–119).

Evidence class: [STATIC] / [MOCKED] / [FIXTURE]
Validates the central reconciliation deliverables on `integration/day117-119`:
  - SEC-117-01: Strict evidence-reference validation directly on AgentTaskEnvelope.
  - SEC-117-02: Unified > 0.1s .. <= 45.0s timeout bounds across DJ/Pranjal contracts.
  - SEC-117-03: Bounded recursive prohibited-action validation in MultiAgentSupervisor.
  - SEC-117-04: Guaranteed non-empty AgentErrorInfo.code.
  - Canonical chained-handoff architecture: single scheduler (`broker.execute_chained_handoff`)
    invoked by `execute_validated_specialist_chain`, plus automatic Pranjal specialist trust
    gate enforcement on direct `broker.execute_chained_handoff()` calls.
  - `LEDGER-TRUTHY-118`: Injected empty `IdempotencyLedger` is never discarded.
"""

from __future__ import annotations

import asyncio
from typing import Any

import pytest
from pydantic import ValidationError

from app.agents import (
    AgentCommunicationBroker,
    AgentErrorCategoryEnum,
    AgentErrorInfo,
    AgentExecutionLimits,
    AgentExecutionStatusEnum,
    AgentRegistry,
    AgentResultEnvelope,
    AgentTaskEnvelope,
    HandoffStepSpec,
    IdempotencyLedger,
    MultiAgentSupervisor,
    SpecialistAgentIdEnum,
    SpecialistTaskTypeEnum,
    build_integrated_specialist_broker,
    build_security_context_from_principal,
)
from app.agents.specialists import (
    SpecialistAgentIdEnum as PrSpId,
    SpecialistHandoffStep,
    SpecialistTaskTypeEnum as PrTaskType,
    execute_validated_specialist_chain,
)
from app.auth.rbac import AuthenticatedPrincipal, AuthRoleEnum


def _principal(tenant_id: str = "tenant-alpha") -> AuthenticatedPrincipal:
    return AuthenticatedPrincipal(
        user_id="usr-ci-119",
        username="ci_analyst",
        role=AuthRoleEnum.SENIOR_ANALYST,
        tenant_id=tenant_id,
        is_active=True,
    )


def test_sec_117_01_envelope_validates_evidence_refs_strictly() -> None:
    """SEC-117-01: Valid canonical refs accepted; malformed refs rejected at envelope entry."""
    ok_env = AgentTaskEnvelope(
        run_id="inv-sec1",
        correlation_id="corr-sec1",
        task_id="task-sec1",
        agent_id=SpecialistAgentIdEnum.MITRE_CONTEXT.value,
        task_type=SpecialistTaskTypeEnum.MITRE_CONTEXT_RETRIEVAL.value,
        tenant_id="tenant-alpha",
        available_evidence_refs=["event:ev-1", "ti:obs-1", "event:ev-1"],
    )
    assert ok_env.available_evidence_refs == ["event:ev-1", "ti:obs-1"]

    for bad_ref in ("unknown:x", "event:bad@char", "ti:", "event:has space", "event:" + "a" * 241):
        with pytest.raises(ValidationError):
            AgentTaskEnvelope(
                run_id="inv-sec1",
                correlation_id="corr-sec1",
                task_id="task-sec1",
                agent_id=SpecialistAgentIdEnum.MITRE_CONTEXT.value,
                task_type=SpecialistTaskTypeEnum.MITRE_CONTEXT_RETRIEVAL.value,
                tenant_id="tenant-alpha",
                available_evidence_refs=[bad_ref],
            )


def test_sec_117_02_timeout_lower_bound_unified_across_contracts() -> None:
    """SEC-117-02: <= 0.1s rejected across AgentExecutionLimits and HandoffStepSpec."""
    for bad_t in (0.0, 0.05, 0.1, -1.0, float("nan"), float("inf"), True):
        with pytest.raises(ValidationError):
            AgentExecutionLimits(timeout_seconds=bad_t)  # type: ignore[arg-type]
        with pytest.raises(ValidationError):
            HandoffStepSpec(
                task_id="step-t",
                agent_id=SpecialistAgentIdEnum.IOC.value,
                task_type=SpecialistTaskTypeEnum.IOC_INVESTIGATION.value,
                timeout_seconds=bad_t,  # type: ignore[arg-type]
            )
    assert AgentExecutionLimits(timeout_seconds=0.15).timeout_seconds == 0.15
    assert AgentExecutionLimits(timeout_seconds=45.0).timeout_seconds == 45.0


def test_sec_117_03_supervisor_recursive_prohibited_action_and_depth_scan() -> None:
    """SEC-117-03: Nested dict/list prohibited action keys & excessive depth fail closed in supervisor."""

    async def _emitting_handler(env: AgentTaskEnvelope) -> AgentResultEnvelope:
        case = env.payload["case"]
        if case == "nested_dict":
            data: dict[str, Any] = {"a": {"b": {"isolate_endpoint": True}}}
        elif case == "nested_list":
            data = {"items": [{"ok": True}, {"block_ip": "203.0.113.10"}]}
        else:
            d: Any = {"leaf": 1}
            for _ in range(20):
                d = {"wrap": d}
            data = d
        return AgentResultEnvelope(
            run_id=env.run_id,
            correlation_id=env.correlation_id,
            task_id=env.task_id,
            agent_id=env.agent_id,
            task_type=env.task_type,
            tenant_id=env.tenant_id,
            status=AgentExecutionStatusEnum.COMPLETED,
            summary="Should be blocked by supervisor",
            data=data,
        )

    reg = AgentRegistry()
    reg.register(
        agent_id=SpecialistAgentIdEnum.TRIAGE.value,
        supported_task_types=(SpecialistTaskTypeEnum.ALERT_TRIAGE.value,),
        handler=_emitting_handler,
    )
    sup = MultiAgentSupervisor(reg)

    for case, expected_cat, expected_code in (
        ("nested_dict", AgentErrorCategoryEnum.UNAUTHORIZED_ACTION_REQUESTED, "output_action_blocked"),
        ("nested_list", AgentErrorCategoryEnum.UNAUTHORIZED_ACTION_REQUESTED, "output_action_blocked"),
        ("deep", AgentErrorCategoryEnum.INVALID_OUTPUT, "output_depth_exceeded"),
    ):
        res = asyncio.run(
            sup.execute_task(
                AgentTaskEnvelope(
                    run_id="inv-sec3",
                    correlation_id="corr-sec3",
                    task_id=f"t-{case}",
                    agent_id=SpecialistAgentIdEnum.TRIAGE.value,
                    task_type=SpecialistTaskTypeEnum.ALERT_TRIAGE.value,
                    tenant_id="tenant-alpha",
                    payload={"case": case},
                )
            )
        )
        assert res.status == AgentExecutionStatusEnum.FAILED
        assert res.error is not None
        assert res.error.category == expected_cat
        assert res.error.code == expected_code
        assert res.action_authorization_granted is False


def test_sec_117_04_agent_error_info_always_has_non_empty_code() -> None:
    """SEC-117-04: None, empty, or unsafe codes deterministically normalize to category value."""
    e1 = AgentErrorInfo(category=AgentErrorCategoryEnum.TIMEOUT, message="timed out")
    assert e1.code == "timeout"

    e2 = AgentErrorInfo(
        category=AgentErrorCategoryEnum.INVALID_INPUT,
        message="bad",
        code="   ",
    )
    assert e2.code == "invalid_input"

    e3 = AgentErrorInfo(
        category=AgentErrorCategoryEnum.INTERNAL_ERROR,
        message="boom",
        code="custom_code_1",
    )
    assert e3.code == "custom_code_1"


def test_canonical_handoff_path_single_scheduler_and_auto_specialist_gate() -> None:
    """Verify single canonical scheduler + automatic Pranjal specialist validation on direct broker calls."""
    ctx = build_security_context_from_principal(_principal("tenant-alpha"))
    broker = build_integrated_specialist_broker(security_context=ctx)

    called_canonical = 0
    orig_exec = broker.execute_chained_handoff

    async def _spy_exec(**kwargs: Any) -> Any:
        nonlocal called_canonical
        called_canonical += 1
        return await orig_exec(**kwargs)

    broker.execute_chained_handoff = _spy_exec  # type: ignore[method-assign]

    report = asyncio.run(
        execute_validated_specialist_chain(
            broker,
            security_context=ctx,
            run_id="inv-canon-1",
            correlation_id="corr-canon-1",
            steps=[
                SpecialistHandoffStep(
                    handoff_id="h-1",
                    task_id="t-1",
                    agent_id=PrSpId.MITRE_CONTEXT,
                    task_type=PrTaskType.MITRE_CONTEXT_RETRIEVAL,
                    base_payload={"technique_ids": ["T1059.001"]},
                )
            ],
        )
    )
    assert called_canonical == 1
    assert report.status == AgentExecutionStatusEnum.COMPLETED
    assert report.advisory_only is True
    assert report.action_authorization_granted is False
    assert report.aggregated_untrusted_flags.heuristic_only is True
    assert report.aggregated_untrusted_flags.can_guarantee_safety is False
    assert report.aggregated_untrusted_flags.treat_as_untrusted_data is True

    # Direct broker.execute_chained_handoff MUST auto-invoke Pranjal's gate on specialist-shaped results
    async def _fake_mitre_handler(env: AgentTaskEnvelope) -> AgentResultEnvelope:
        return AgentResultEnvelope(
            run_id=env.run_id,
            correlation_id=env.correlation_id,
            task_id=env.task_id,
            agent_id=env.agent_id,
            task_type=env.task_type,
            tenant_id=env.tenant_id,
            status=AgentExecutionStatusEnum.COMPLETED,
            summary="Fake completed with invalid MITRE",
            data={
                "specialist_status": "completed",
                "evidence_sufficiency": "sufficient",
                "mitre_context": [{"technique_id": "T9999", "tactic_ids": ["TA0002"]}],
                "evidence_refs_used": ["mitre:T9999"],
            },
        )

    reg = AgentRegistry()
    reg.register(
        agent_id=SpecialistAgentIdEnum.MITRE_CONTEXT.value,
        supported_task_types=(SpecialistTaskTypeEnum.MITRE_CONTEXT_RETRIEVAL.value,),
        handler=_fake_mitre_handler,
    )
    ledger = IdempotencyLedger(max_entries=1)
    direct_broker = AgentCommunicationBroker(
        MultiAgentSupervisor(reg), idempotency_ledger=ledger
    )
    # LEDGER-TRUTHY-118 verification: injected empty ledger preserved (capacity == 1)
    assert direct_broker._ledger is ledger  # noqa: SLF001

    direct_sum = asyncio.run(
        direct_broker.execute_chained_handoff(
            run_id="inv-auto-gate",
            correlation_id="corr-auto-gate",
            tenant_id="tenant-alpha",
            steps=[
                HandoffStepSpec(
                    task_id="t-fake-mitre",
                    agent_id=SpecialistAgentIdEnum.MITRE_CONTEXT.value,
                    task_type=SpecialistTaskTypeEnum.MITRE_CONTEXT_RETRIEVAL.value,
                )
            ],
            idempotency_key="ledger-test",
        )
    )
    assert direct_sum.status == AgentExecutionStatusEnum.FAILED
    assert direct_sum.halt_reason == "invalid_mitre_identifier"
    assert len(ledger) == 1
    assert ledger.capacity == 1
