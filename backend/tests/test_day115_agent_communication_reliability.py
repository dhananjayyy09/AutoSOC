"""
AutoSOC Phase 5 — Day 115 Tests: Agent Communication, Idempotency, Bounded Retries & Isolation.

Evidence class: [MOCKED] / [FIXTURE]
"""

from __future__ import annotations

import asyncio
from typing import Dict

import pytest

from app.agents.communication import AgentCommunicationBroker, IdempotencyLedger
from app.agents.contracts import (
    AgentErrorCategoryEnum,
    AgentErrorInfo,
    AgentExecutionLimits,
    AgentExecutionStatusEnum,
    AgentResultEnvelope,
    AgentTaskEnvelope,
    SpecialistAgentIdEnum,
    SpecialistTaskTypeEnum,
)
from app.agents.registry import AgentRegistry
from app.agents.supervisor import MultiAgentSupervisor


def _make_task(
    agent_id: str,
    task_type: str,
    task_id: str,
    *,
    tenant_id: str = "tenant-alpha",
    idem: str | None = None,
    retries: int = 0,
) -> AgentTaskEnvelope:
    return AgentTaskEnvelope(
        run_id="run-115",
        correlation_id="corr-115",
        task_id=task_id,
        agent_id=agent_id,
        task_type=task_type,
        tenant_id=tenant_id,
        idempotency_key=idem,
        limits=AgentExecutionLimits(timeout_seconds=1.0, max_retries=retries),
    )


def test_day115_idempotency_deduplication_is_tenant_scoped() -> None:
    """[MOCKED] Matching idempotency_key dedups within same tenant, never across tenants."""
    calls: Dict[str, int] = {}

    async def _handler(env: AgentTaskEnvelope) -> AgentResultEnvelope:
        calls[env.tenant_id] = calls.get(env.tenant_id, 0) + 1
        return AgentResultEnvelope(
            run_id=env.run_id,
            correlation_id=env.correlation_id,
            task_id=env.task_id,
            agent_id=env.agent_id,
            task_type=env.task_type,
            tenant_id=env.tenant_id,
            status=AgentExecutionStatusEnum.COMPLETED,
            summary=f"ok-{env.tenant_id}",
        )

    reg = AgentRegistry()
    reg.register(agent_id=SpecialistAgentIdEnum.TRIAGE.value, supported_task_types=("alert_triage",), handler=_handler)
    broker = AgentCommunicationBroker(MultiAgentSupervisor(reg), idempotency_ledger=IdempotencyLedger(max_entries=16))

    async def _run() -> None:
        r1 = await broker.dispatch_task(_make_task("agent.security.triage", "alert_triage", "t1", tenant_id="tenant-alpha", idem="idem-shared"))
        r2 = await broker.dispatch_task(_make_task("agent.security.triage", "alert_triage", "t2", tenant_id="tenant-alpha", idem="idem-shared"))
        r3 = await broker.dispatch_task(_make_task("agent.security.triage", "alert_triage", "t3", tenant_id="tenant-beta", idem="idem-shared"))
        assert r1.deduplicated is False
        assert r2.deduplicated is True and r2.task_id == "t2"
        assert r3.deduplicated is False and r3.tenant_id == "tenant-beta"
        assert calls == {"tenant-alpha": 1, "tenant-beta": 1}

    asyncio.run(_run())


def test_day115_bounded_retry_only_on_transient_errors_never_on_validation_or_auth() -> None:
    """[MOCKED] Retries transient unavailable up to max_retries; never retries non-retryable failures."""
    flaky_calls = {"n": 0}
    hard_calls = {"n": 0}

    async def _flaky(env: AgentTaskEnvelope) -> AgentResultEnvelope:
        flaky_calls["n"] += 1
        if flaky_calls["n"] == 1:
            return AgentResultEnvelope(
                run_id=env.run_id,
                correlation_id=env.correlation_id,
                task_id=env.task_id,
                agent_id=env.agent_id,
                task_type=env.task_type,
                tenant_id=env.tenant_id,
                status=AgentExecutionStatusEnum.UNAVAILABLE,
                error=AgentErrorInfo(category=AgentErrorCategoryEnum.DEPENDENCY_UNAVAILABLE, message="transient 503", retryable=True),
            )
        return AgentResultEnvelope(
            run_id=env.run_id,
            correlation_id=env.correlation_id,
            task_id=env.task_id,
            agent_id=env.agent_id,
            task_type=env.task_type,
            tenant_id=env.tenant_id,
            status=AgentExecutionStatusEnum.COMPLETED,
            summary="recovered",
        )

    async def _hard_fail(env: AgentTaskEnvelope) -> AgentResultEnvelope:
        hard_calls["n"] += 1
        return AgentResultEnvelope(
            run_id=env.run_id,
            correlation_id=env.correlation_id,
            task_id=env.task_id,
            agent_id=env.agent_id,
            task_type=env.task_type,
            tenant_id=env.tenant_id,
            status=AgentExecutionStatusEnum.FAILED,
            error=AgentErrorInfo(category=AgentErrorCategoryEnum.UNAUTHORIZED_ACTION_REQUESTED, message="blocked", retryable=True),
        )

    reg = AgentRegistry()
    reg.register(agent_id=SpecialistAgentIdEnum.TRIAGE.value, supported_task_types=("alert_triage",), handler=_flaky)
    reg.register(agent_id=SpecialistAgentIdEnum.IOC.value, supported_task_types=("ioc_investigation",), handler=_hard_fail)
    broker = AgentCommunicationBroker(MultiAgentSupervisor(reg), retry_backoff_seconds=0.0)

    async def _run() -> None:
        r_ok = await broker.dispatch_task(_make_task("agent.security.triage", "alert_triage", "t-flaky", retries=2))
        assert r_ok.status == AgentExecutionStatusEnum.COMPLETED
        assert r_ok.attempts == 2 and flaky_calls["n"] == 2

        r_hard = await broker.dispatch_task(_make_task("agent.security.ioc", "ioc_investigation", "t-hard", retries=2))
        assert r_hard.status == AgentExecutionStatusEnum.FAILED
        assert r_hard.attempts == 1 and hard_calls["n"] == 1
        assert r_hard.action_authorization_granted is False

    asyncio.run(_run())


def test_day115_partial_failure_isolation_and_tenant_run_guard() -> None:
    """[MOCKED] One failed specialist yields partial_failure without corrupting sibling tasks."""
    async def _ok(env: AgentTaskEnvelope) -> AgentResultEnvelope:
        return AgentResultEnvelope(
            run_id=env.run_id,
            correlation_id=env.correlation_id,
            task_id=env.task_id,
            agent_id=env.agent_id,
            task_type=env.task_type,
            tenant_id=env.tenant_id,
            status=AgentExecutionStatusEnum.COMPLETED,
            summary="sibling intact",
        )

    async def _fail(env: AgentTaskEnvelope) -> AgentResultEnvelope:
        return AgentResultEnvelope(
            run_id=env.run_id,
            correlation_id=env.correlation_id,
            task_id=env.task_id,
            agent_id=env.agent_id,
            task_type=env.task_type,
            tenant_id=env.tenant_id,
            status=AgentExecutionStatusEnum.UNAVAILABLE,
            error=AgentErrorInfo(category=AgentErrorCategoryEnum.DEPENDENCY_UNAVAILABLE, message="provider offline", retryable=False),
        )

    reg = AgentRegistry()
    reg.register(agent_id=SpecialistAgentIdEnum.TRIAGE.value, supported_task_types=("alert_triage",), handler=_ok)
    reg.register(agent_id=SpecialistAgentIdEnum.THREAT_INTEL.value, supported_task_types=("threat_intel_investigation",), handler=_fail)
    broker = AgentCommunicationBroker(MultiAgentSupervisor(reg))

    async def _run() -> None:
        summary = await broker.execute_run(
            run_id="run-partial-1",
            correlation_id="corr-partial-1",
            tenant_id="tenant-alpha",
            tasks=[
                _make_task("agent.security.triage", "alert_triage", "t-ok"),
                _make_task("agent.security.threat_intel", "threat_intel_investigation", "t-fail"),
            ],
        )
        assert summary.status == AgentExecutionStatusEnum.PARTIAL_FAILURE
        assert summary.completed_tasks == 1
        assert summary.failed_tasks == 1
        assert summary.action_authorization_granted is False
        assert summary.results[0].status == AgentExecutionStatusEnum.COMPLETED
        assert summary.results[1].status == AgentExecutionStatusEnum.UNAVAILABLE
        assert all(r.run_id == "run-partial-1" and r.correlation_id == "corr-partial-1" for r in summary.results)

        with pytest.raises(ValueError, match="tenant_id"):
            await broker.execute_run(
                run_id="run-bad-t",
                correlation_id="corr-bad-t",
                tenant_id="tenant-alpha",
                tasks=[_make_task("agent.security.triage", "alert_triage", "t-b", tenant_id="tenant-beta")],
            )

    asyncio.run(_run())
