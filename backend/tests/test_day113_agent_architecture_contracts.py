"""
AutoSOC Phase 5 — Day 113 Tests: Multi-Agent Architecture Contracts & Lifecycle.

Evidence class: [STATIC] / [FIXTURE]
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.agents.contracts import (
    AGENT_AUTHORIZED_TASK_MAP,
    AGENT_TIMEOUT_BUDGETS_SECONDS,
    AgentErrorCategoryEnum,
    AgentErrorInfo,
    AgentExecutionLimits,
    AgentExecutionStatusEnum,
    AgentResultEnvelope,
    AgentTaskEnvelope,
    PROHIBITED_HIGH_IMPACT_ACTIONS,
    RegisteredAgentOperationalStatusEnum,
    SpecialistAgentIdEnum,
    SpecialistTaskTypeEnum,
)
from app.agents.lifecycle import (
    AgentLifecycleTracker,
    IllegalLifecycleTransitionError,
    TERMINAL_AGENT_STATUSES,
    can_transition,
    is_terminal_status,
)


def test_day113_canonical_team_contract_parity() -> None:
    """[STATIC] Verifies exact parity with Pranjal and Shreyash canonical enums and ceilings."""
    assert {a.value for a in SpecialistAgentIdEnum} == {
        "agent.security.triage",
        "agent.security.threat_intel",
        "agent.security.ioc",
        "agent.security.log_analysis",
        "agent.security.threat_hunting",
        "agent.security.mitre_context",
    }
    assert len(AGENT_AUTHORIZED_TASK_MAP) == 6
    assert len(AGENT_TIMEOUT_BUDGETS_SECONDS) == 6
    for agent_id, (default_s, ceil_s) in AGENT_TIMEOUT_BUDGETS_SECONDS.items():
        assert 0 < default_s <= ceil_s <= 45.0
    assert {s.value for s in AgentExecutionStatusEnum} == {
        "pending",
        "running",
        "completed",
        "partial_failure",
        "failed",
        "unavailable",
        "timeout",
        "cancelled",
    }
    assert {s.value for s in RegisteredAgentOperationalStatusEnum} == {
        "available",
        "busy",
        "degraded",
        "unavailable",
        "disabled",
        "unknown",
    }
    assert len(AgentErrorCategoryEnum) == 11


def test_day113_task_envelope_validation_strict_bools_and_action_locks() -> None:
    """[FIXTURE] Enforces extra='forbid', strict booleans, tenant conflict, and high-impact action ban."""
    ok = AgentTaskEnvelope(
        run_id="run-113-01",
        correlation_id="corr-113-01",
        task_id="task-113-01",
        agent_id=SpecialistAgentIdEnum.TRIAGE.value,
        task_type=SpecialistTaskTypeEnum.ALERT_TRIAGE.value,
        tenant_id="tenant-alpha",
        payload={"alert_id": "alrt-1", "severity": "high"},
    )
    assert ok.advisory_only is True
    assert ok.allow_autonomous_actions is False

    # Extra unknown field forbidden
    with pytest.raises(ValidationError):
        AgentTaskEnvelope(
            run_id="run-113-01",
            correlation_id="corr-113-01",
            task_id="task-113-01",
            agent_id="agent.security.triage",
            task_type="alert_triage",
            tenant_id="tenant-alpha",
            unexpected="boom",  # type: ignore[call-arg]
        )

    # Boolean/invalid numeric limits rejected
    for bad in (True, False, -1.0, 0.0, 60.0, float("nan"), float("inf")):
        with pytest.raises(ValidationError):
            AgentExecutionLimits(timeout_seconds=bad)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        AgentExecutionLimits(max_retries=True)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        AgentExecutionLimits(max_retries=3)

    # Autonomous action or high-impact requested_action / payload key rejected
    with pytest.raises(ValidationError):
        AgentTaskEnvelope(
            run_id="run-113-01",
            correlation_id="corr-113-01",
            task_id="task-113-01",
            agent_id="agent.security.triage",
            task_type="alert_triage",
            tenant_id="tenant-alpha",
            allow_autonomous_actions=True,  # type: ignore[arg-type]
        )
    for act in ("contain_host", "block_ip", "delete_file", "execute_soar_playbook"):
        assert act in PROHIBITED_HIGH_IMPACT_ACTIONS
        with pytest.raises(ValidationError):
            AgentTaskEnvelope(
                run_id="run-113-01",
                correlation_id="corr-113-01",
                task_id="task-113-01",
                agent_id="agent.security.triage",
                task_type="alert_triage",
                tenant_id="tenant-alpha",
                requested_action=act,
            )
    with pytest.raises(ValidationError):
        AgentTaskEnvelope(
            run_id="run-113-01",
            correlation_id="corr-113-01",
            task_id="task-113-01",
            agent_id="agent.security.triage",
            task_type="alert_triage",
            tenant_id="tenant-alpha",
            payload={"tenant_id": "tenant-beta"},
        )


def test_day113_result_envelope_honesty_and_secret_scrubbing() -> None:
    """[FIXTURE] Failed results require error info; completed cannot hold errors; secrets scrubbed."""
    with pytest.raises(ValidationError):
        AgentResultEnvelope(
            run_id="run-1",
            correlation_id="corr-1",
            task_id="t-1",
            agent_id="agent.security.triage",
            task_type="alert_triage",
            tenant_id="tenant-alpha",
            status=AgentExecutionStatusEnum.FAILED,
        )
    with pytest.raises(ValidationError):
        AgentResultEnvelope(
            run_id="run-1",
            correlation_id="corr-1",
            task_id="t-1",
            agent_id="agent.security.triage",
            task_type="alert_triage",
            tenant_id="tenant-alpha",
            status=AgentExecutionStatusEnum.COMPLETED,
            error=AgentErrorInfo(category=AgentErrorCategoryEnum.INTERNAL_ERROR, message="oops"),
        )
    canary = "sk-DAY113CANARY1234567890"
    err = AgentErrorInfo(
        category=AgentErrorCategoryEnum.DEPENDENCY_UNAVAILABLE,
        message=f"Provider down key={canary}",
        retryable=True,
    )
    assert canary not in err.message
    with pytest.raises(ValidationError):
        AgentResultEnvelope(
            run_id="run-1",
            correlation_id="corr-1",
            task_id="t-1",
            agent_id="agent.security.triage",
            task_type="alert_triage",
            tenant_id="tenant-alpha",
            status=AgentExecutionStatusEnum.COMPLETED,
            action_authorization_granted=True,  # type: ignore[arg-type]
        )


def test_day113_lifecycle_legal_and_illegal_transitions() -> None:
    """[FIXTURE] Terminal states are immutable; failed tasks can never become completed."""
    tracker = AgentLifecycleTracker()
    assert tracker.status == AgentExecutionStatusEnum.PENDING
    assert tracker.transition(AgentExecutionStatusEnum.RUNNING) == AgentExecutionStatusEnum.RUNNING
    assert tracker.transition(AgentExecutionStatusEnum.FAILED) == AgentExecutionStatusEnum.FAILED
    assert tracker.is_terminal is True
    assert tracker.history == (
        AgentExecutionStatusEnum.PENDING,
        AgentExecutionStatusEnum.RUNNING,
        AgentExecutionStatusEnum.FAILED,
    )
    for target in AgentExecutionStatusEnum:
        assert not can_transition(AgentExecutionStatusEnum.FAILED, target)
        with pytest.raises(IllegalLifecycleTransitionError):
            tracker.transition(target)

    # Pending -> cancelled allowed; pending -> completed illegal
    t2 = AgentLifecycleTracker()
    with pytest.raises(IllegalLifecycleTransitionError):
        t2.transition(AgentExecutionStatusEnum.COMPLETED)
    assert t2.transition(AgentExecutionStatusEnum.CANCELLED) == AgentExecutionStatusEnum.CANCELLED

    for term in TERMINAL_AGENT_STATUSES:
        assert is_terminal_status(term) is True
