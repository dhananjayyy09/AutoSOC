"""
AutoSOC Phase 5 — Day 116 Tests: Multi-Agent Orchestration Integration & Fail-Closed Gates.

Evidence class: [MOCKED] / [FIXTURE]
Covers all required Day 116 scenarios without touching `backend/app/llm/`,
SQL migrations, protected docs, or mounting unapproved routes.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any

from app.agents import (
    AgentErrorCategoryEnum,
    AgentExecutionLimits,
    AgentExecutionStatusEnum,
    AgentTaskEnvelope,
    SpecialistAgentIdEnum,
    SpecialistTaskTypeEnum,
    build_default_specialist_broker,
)


def _task(
    agent_id: SpecialistAgentIdEnum,
    task_type: SpecialistTaskTypeEnum,
    task_id: str,
    *,
    run_id: str = "run-116",
    tenant_id: str = "tenant-alpha",
    idem: str | None = None,
    timeout: float = 2.0,
) -> AgentTaskEnvelope:
    return AgentTaskEnvelope(
        run_id=run_id,
        correlation_id="corr-116",
        task_id=task_id,
        agent_id=agent_id.value,
        task_type=task_type.value,
        tenant_id=tenant_id,
        idempotency_key=idem,
        limits=AgentExecutionLimits(timeout_seconds=timeout, max_retries=0),
    )


def test_day116_end_to_end_multi_agent_run_and_specialist_adapter_mapping() -> None:
    """[MOCKED] Executes multi-agent run across duck-typed SpecialistTaskResponse payloads."""
    async def _triage(env: AgentTaskEnvelope) -> dict[str, Any]:
        return {
            "request_id": env.run_id,
            "agent_id": env.agent_id,
            "task_type": env.task_type,
            "tenant_id": env.tenant_id,
            "status": "completed",
            "evidence_sufficiency": "sufficient",
            "summary": "Triage complete (advisory only)",
        }

    async def _ioc(env: AgentTaskEnvelope) -> dict[str, Any]:
        return {
            "request_id": env.run_id,
            "agent_id": env.agent_id,
            "task_type": env.task_type,
            "tenant_id": env.tenant_id,
            "status": "insufficient_evidence",
            "evidence_sufficiency": "empty",
            "summary": "No IOC matches available",
        }

    async def _timeout_agent(env: AgentTaskEnvelope) -> dict[str, Any]:
        await asyncio.sleep(2.0)
        return {}

    async def _malformed_agent(env: AgentTaskEnvelope) -> Any:
        return {"status": "invented_status"}

    fake_llm = SimpleNamespace(
        get_status=lambda: _async_val(SimpleNamespace(enabled=True, available=True, status="ready"))
    )
    broker = build_default_specialist_broker(
        {
            SpecialistAgentIdEnum.TRIAGE: _triage,  # type: ignore[dict-item]
            SpecialistAgentIdEnum.IOC: _ioc,  # type: ignore[dict-item]
            SpecialistAgentIdEnum.LOG_ANALYSIS: _timeout_agent,  # type: ignore[dict-item]
            SpecialistAgentIdEnum.MITRE_CONTEXT: _malformed_agent,  # type: ignore[dict-item]
        },
        llm_service=fake_llm,
        require_provider_ready=True,
    )

    async def _run() -> None:
        # 1. Happy multi-agent run + duplicate idempotent request
        s_ok = await broker.execute_run(
            run_id="run-116",
            correlation_id="corr-116",
            tenant_id="tenant-alpha",
            tasks=[
                _task(SpecialistAgentIdEnum.TRIAGE, SpecialistTaskTypeEnum.ALERT_TRIAGE, "t1", idem="d116-tri"),
                _task(SpecialistAgentIdEnum.IOC, SpecialistTaskTypeEnum.IOC_INVESTIGATION, "t2"),
                _task(SpecialistAgentIdEnum.TRIAGE, SpecialistTaskTypeEnum.ALERT_TRIAGE, "t3", idem="d116-tri"),
            ],
        )
        assert s_ok.status == AgentExecutionStatusEnum.COMPLETED
        assert s_ok.completed_tasks == 3
        assert s_ok.deduplicated_tasks == 1
        assert s_ok.action_authorization_granted is False

        # 2. Unknown agent, malformed output, and timeout inside one run -> partial_failure
        s_mixed = await broker.execute_run(
            run_id="run-116-mixed",
            correlation_id="corr-116",
            tenant_id="tenant-alpha",
            tasks=[
                _task(SpecialistAgentIdEnum.TRIAGE, SpecialistTaskTypeEnum.ALERT_TRIAGE, "m1", run_id="run-116-mixed"),
                AgentTaskEnvelope(
                    run_id="run-116-mixed",
                    correlation_id="corr-116",
                    task_id="m2",
                    agent_id="agent.security.rogue",
                    task_type="alert_triage",
                    tenant_id="tenant-alpha",
                ),
                _task(SpecialistAgentIdEnum.MITRE_CONTEXT, SpecialistTaskTypeEnum.MITRE_CONTEXT_RETRIEVAL, "m3", run_id="run-116-mixed"),
                _task(SpecialistAgentIdEnum.LOG_ANALYSIS, SpecialistTaskTypeEnum.LOG_ANALYSIS, "m4", run_id="run-116-mixed", timeout=0.15),
            ],
        )
        assert s_mixed.status == AgentExecutionStatusEnum.PARTIAL_FAILURE
        assert s_mixed.completed_tasks == 1
        assert s_mixed.failed_tasks == 3
        assert s_mixed.results[1].error is not None and s_mixed.results[1].error.code == "unknown_agent"
        assert s_mixed.results[2].error is not None and s_mixed.results[2].error.category == AgentErrorCategoryEnum.INVALID_OUTPUT
        assert s_mixed.results[3].status == AgentExecutionStatusEnum.TIMEOUT
        assert s_mixed.action_authorization_granted is False

    asyncio.run(_run())


def test_day116_provider_unavailable_fails_closed_without_invoking_specialist() -> None:
    """[MOCKED] Disabled/unavailable Phase 4 LLMRuntimeService fails closed without calling handler."""
    called = {"n": 0}

    async def _handler(env: AgentTaskEnvelope) -> dict[str, Any]:
        called["n"] += 1
        return {}

    offline_llm = SimpleNamespace(
        get_status=lambda: _async_val(SimpleNamespace(enabled=False, available=False, status="disabled"))
    )
    broker = build_default_specialist_broker(
        {SpecialistAgentIdEnum.THREAT_INTEL: _handler},  # type: ignore[dict-item]
        llm_service=offline_llm,
        require_provider_ready=True,
    )

    res = asyncio.run(
        broker.dispatch_task(
            _task(SpecialistAgentIdEnum.THREAT_INTEL, SpecialistTaskTypeEnum.THREAT_INTEL_INVESTIGATION, "p1")
        )
    )
    assert res.status == AgentExecutionStatusEnum.UNAVAILABLE
    assert res.error is not None and res.error.code == "provider_disabled"
    assert called["n"] == 0
    assert res.action_authorization_granted is False


async def _async_val(v: Any) -> Any:
    return v
