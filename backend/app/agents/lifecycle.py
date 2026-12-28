"""
AutoSOC Phase 5 — Agent Execution Lifecycle State Machine (Week 17 · Day 113).

Enforces legal transitions strictly and rejects mutations out of terminal states
so a failed, timed-out, unavailable, or cancelled task can never become `completed`.
"""

from __future__ import annotations

from typing import FrozenSet, Mapping

from app.agents.contracts import AgentExecutionStatusEnum

TERMINAL_AGENT_STATUSES: FrozenSet[AgentExecutionStatusEnum] = frozenset(
    {
        AgentExecutionStatusEnum.COMPLETED,
        AgentExecutionStatusEnum.PARTIAL_FAILURE,
        AgentExecutionStatusEnum.FAILED,
        AgentExecutionStatusEnum.UNAVAILABLE,
        AgentExecutionStatusEnum.TIMEOUT,
        AgentExecutionStatusEnum.CANCELLED,
    }
)

LEGAL_AGENT_TRANSITIONS: Mapping[AgentExecutionStatusEnum, FrozenSet[AgentExecutionStatusEnum]] = {
    AgentExecutionStatusEnum.PENDING: frozenset(
        {
            AgentExecutionStatusEnum.RUNNING,
            AgentExecutionStatusEnum.FAILED,
            AgentExecutionStatusEnum.UNAVAILABLE,
            AgentExecutionStatusEnum.CANCELLED,
        }
    ),
    AgentExecutionStatusEnum.RUNNING: frozenset(
        {
            AgentExecutionStatusEnum.COMPLETED,
            AgentExecutionStatusEnum.PARTIAL_FAILURE,
            AgentExecutionStatusEnum.FAILED,
            AgentExecutionStatusEnum.UNAVAILABLE,
            AgentExecutionStatusEnum.TIMEOUT,
            AgentExecutionStatusEnum.CANCELLED,
        }
    ),
    AgentExecutionStatusEnum.COMPLETED: frozenset(),
    AgentExecutionStatusEnum.PARTIAL_FAILURE: frozenset(),
    AgentExecutionStatusEnum.FAILED: frozenset(),
    AgentExecutionStatusEnum.UNAVAILABLE: frozenset(),
    AgentExecutionStatusEnum.TIMEOUT: frozenset(),
    AgentExecutionStatusEnum.CANCELLED: frozenset(),
}


class IllegalLifecycleTransitionError(ValueError):
    """Raised when attempting an illegal or post-terminal agent lifecycle transition."""


def is_terminal_status(status: AgentExecutionStatusEnum) -> bool:
    return status in TERMINAL_AGENT_STATUSES


def can_transition(
    current: AgentExecutionStatusEnum, target: AgentExecutionStatusEnum
) -> bool:
    return target in LEGAL_AGENT_TRANSITIONS.get(current, frozenset())


class AgentLifecycleTracker:
    """Explicit single-task lifecycle tracker preventing illegal or backward transitions."""

    def __init__(self, initial: AgentExecutionStatusEnum = AgentExecutionStatusEnum.PENDING) -> None:
        if initial != AgentExecutionStatusEnum.PENDING:
            raise IllegalLifecycleTransitionError(
                f"Agent task lifecycle must start at 'pending', got '{initial.value}'"
            )
        self._status = initial
        self._history: list[AgentExecutionStatusEnum] = [initial]

    @property
    def status(self) -> AgentExecutionStatusEnum:
        return self._status

    @property
    def history(self) -> tuple[AgentExecutionStatusEnum, ...]:
        return tuple(self._history)

    @property
    def is_terminal(self) -> bool:
        return is_terminal_status(self._status)

    def transition(self, target: AgentExecutionStatusEnum) -> AgentExecutionStatusEnum:
        if not can_transition(self._status, target):
            raise IllegalLifecycleTransitionError(
                f"Illegal agent lifecycle transition: {self._status.value} -> {target.value}"
            )
        self._status = target
        self._history.append(target)
        return target


__all__ = [
    "AgentLifecycleTracker",
    "IllegalLifecycleTransitionError",
    "LEGAL_AGENT_TRANSITIONS",
    "TERMINAL_AGENT_STATUSES",
    "can_transition",
    "is_terminal_status",
]
