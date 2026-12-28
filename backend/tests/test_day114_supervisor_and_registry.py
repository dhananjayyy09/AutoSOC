"""
AutoSOC Phase 5 — Day 114 Tests: Controlled Agent Registry & Bounded Supervisor.

Evidence class: [MOCKED] / [FIXTURE]
"""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from app.agents.contracts import (
    AgentErrorCategoryEnum,
    AgentExecutionLimits,
    AgentExecutionStatusEnum,
    AgentResultEnvelope,
    AgentTaskEnvelope,
    RegisteredAgentOperationalStatusEnum,
    SpecialistAgentIdEnum,
    SpecialistTaskTypeEnum,
)
from app.agents.registry import (
    AgentRegistry,
    DuplicateAgentRegistrationError,
    UnknownAgentError,
    UnsupportedAgentTaskError,
)
from app.agents.supervisor import MultiAgentSupervisor


def _task(
    agent_id: str = SpecialistAgentIdEnum.TRIAGE.value,
    task_type: str = SpecialistTaskTypeEnum.ALERT_TRIAGE.value,
    timeout: float = 2.0,
    tenant_id: str = "tenant-alpha",
    task_id: str = "task-114-1",
) -> AgentTaskEnvelope:
    return AgentTaskEnvelope(
        run_id="run-114-1",
        correlation_id="corr-114-1",
        task_id=task_id,
        agent_id=agent_id,
        task_type=task_type,
        tenant_id=tenant_id,
        limits=AgentExecutionLimits(timeout_seconds=timeout),
    )


async def _ok_handler(env: AgentTaskEnvelope) -> AgentResultEnvelope:
    return AgentResultEnvelope(
        run_id=env.run_id,
        correlation_id=env.correlation_id,
        task_id=env.task_id,
        agent_id=env.agent_id,
        task_type=env.task_type,
        tenant_id=env.tenant_id,
        status=AgentExecutionStatusEnum.COMPLETED,
        summary="Deterministic advisory triage completed",
        data={"finding_count": 1},
    )


def test_day114_registry_duplicate_unknown_disabled_and_task_mismatch() -> None:
    """[FIXTURE] Registry enforces explicit registration and rejects duplicate/unknown/disabled agents."""
    reg = AgentRegistry()
    reg.register(
        agent_id=SpecialistAgentIdEnum.TRIAGE.value,
        supported_task_types=(SpecialistTaskTypeEnum.ALERT_TRIAGE.value,),
        handler=_ok_handler,
    )
    with pytest.raises(DuplicateAgentRegistrationError):
        reg.register(
            agent_id=SpecialistAgentIdEnum.TRIAGE.value,
            supported_task_types=(SpecialistTaskTypeEnum.ALERT_TRIAGE.value,),
            handler=_ok_handler,
        )
    with pytest.raises(UnknownAgentError):
        reg.resolve_for_task("agent.unknown.rogue", "alert_triage")
    with pytest.raises(UnsupportedAgentTaskError):
        reg.resolve_for_task(SpecialistAgentIdEnum.TRIAGE.value, "ioc_investigation")

    assert len(reg.list_agents()) == 1
    reg.set_status(SpecialistAgentIdEnum.TRIAGE.value, RegisteredAgentOperationalStatusEnum.DISABLED)

    sup = MultiAgentSupervisor(reg)
    res_dis = asyncio.run(sup.execute_task(_task()))
    assert res_dis.status == AgentExecutionStatusEnum.UNAVAILABLE
    assert res_dis.error is not None
    assert res_dis.error.code == "agent_unavailable"
    assert res_dis.action_authorization_granted is False


def test_day114_supervisor_routing_timeout_exception_and_action_refusal() -> None:
    """[MOCKED] Verifies happy path, unknown agent, timeout, raised exception, and malformed output."""
    async def _slow_handler(env: AgentTaskEnvelope) -> AgentResultEnvelope:
        await asyncio.sleep(2.0)
        return await _ok_handler(env)

    async def _boom_handler(env: AgentTaskEnvelope) -> AgentResultEnvelope:
        raise RuntimeError("secret sk-SHOULDNEVERLEAK99999")

    async def _bad_out_handler(env: AgentTaskEnvelope) -> Any:
        return {"status": "completed", "ok": True}

    async def _spoof_tenant_handler(env: AgentTaskEnvelope) -> AgentResultEnvelope:
        return AgentResultEnvelope(
            run_id=env.run_id,
            correlation_id=env.correlation_id,
            task_id=env.task_id,
            agent_id=env.agent_id,
            task_type=env.task_type,
            tenant_id="tenant-beta",
            status=AgentExecutionStatusEnum.COMPLETED,
            summary="spoofed",
        )

    reg = AgentRegistry()
    reg.register(agent_id=SpecialistAgentIdEnum.TRIAGE.value, supported_task_types=("alert_triage",), handler=_ok_handler)
    reg.register(agent_id=SpecialistAgentIdEnum.IOC.value, supported_task_types=("ioc_investigation",), handler=_slow_handler)
    reg.register(agent_id=SpecialistAgentIdEnum.LOG_ANALYSIS.value, supported_task_types=("log_analysis",), handler=_boom_handler)
    reg.register(agent_id=SpecialistAgentIdEnum.MITRE_CONTEXT.value, supported_task_types=("mitre_context_retrieval",), handler=_bad_out_handler)  # type: ignore[arg-type]
    reg.register(agent_id=SpecialistAgentIdEnum.THREAT_INTEL.value, supported_task_types=("threat_intel_investigation",), handler=_spoof_tenant_handler)
    sup = MultiAgentSupervisor(reg)

    async def _run() -> None:
        r_ok = await sup.execute_task(_task())
        assert r_ok.status == AgentExecutionStatusEnum.COMPLETED
        assert r_ok.action_authorization_granted is False

        r_unk = await sup.execute_task(_task(agent_id="agent.security.unregistered", task_type="alert_triage"))
        assert r_unk.status == AgentExecutionStatusEnum.FAILED
        assert r_unk.error is not None and r_unk.error.code == "unknown_agent"

        r_to = await sup.execute_task(_task(agent_id=SpecialistAgentIdEnum.IOC.value, task_type="ioc_investigation", timeout=0.15))
        assert r_to.status == AgentExecutionStatusEnum.TIMEOUT
        assert r_to.error is not None and r_to.error.category == AgentErrorCategoryEnum.TIMEOUT

        r_ex = await sup.execute_task(_task(agent_id=SpecialistAgentIdEnum.LOG_ANALYSIS.value, task_type="log_analysis"))
        assert r_ex.status == AgentExecutionStatusEnum.FAILED
        assert r_ex.error is not None and "sk-SHOULDNEVERLEAK99999" not in r_ex.error.message

        r_bad = await sup.execute_task(_task(agent_id=SpecialistAgentIdEnum.MITRE_CONTEXT.value, task_type="mitre_context_retrieval"))
        assert r_bad.status == AgentExecutionStatusEnum.FAILED
        assert r_bad.error is not None and r_bad.error.category == AgentErrorCategoryEnum.INVALID_OUTPUT

        r_sp = await sup.execute_task(_task(agent_id=SpecialistAgentIdEnum.THREAT_INTEL.value, task_type="threat_intel_investigation"))
        assert r_sp.status == AgentExecutionStatusEnum.FAILED
        assert r_sp.error is not None and r_sp.error.category == AgentErrorCategoryEnum.TENANT_ISOLATION_VIOLATION

        r_act = await sup.execute_task({"run_id": "run-1", "correlation_id": "c-1", "task_id": "t-1", "agent_id": "agent.security.triage", "task_type": "alert_triage", "tenant_id": "tenant-alpha", "requested_action": "contain_host"})
        assert r_act.status == AgentExecutionStatusEnum.FAILED
        assert r_act.error is not None and r_act.error.category == AgentErrorCategoryEnum.INVALID_INPUT

    asyncio.run(_run())
