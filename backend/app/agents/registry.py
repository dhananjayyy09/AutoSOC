"""
AutoSOC Phase 5 — Controlled Agent Registry (Week 17 · Day 114).

Prevents unknown, unregistered, disabled, or task-mismatched agents from ever executing.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Awaitable, Callable, Dict, List, Optional, Tuple

from app.agents.contracts import (
    AGENT_TIMEOUT_BUDGETS_SECONDS,
    AgentResultEnvelope,
    AgentTaskEnvelope,
    RegisteredAgentOperationalStatusEnum,
    SpecialistAgentIdEnum,
)

AgentHandlerFn = Callable[[AgentTaskEnvelope], Awaitable[AgentResultEnvelope]]


class UnknownAgentError(LookupError):
    """Raised when attempting to route a task to an unregistered agent_id."""


class DuplicateAgentRegistrationError(ValueError):
    """Raised when registering an agent_id that is already present."""


class AgentDisabledError(RuntimeError):
    """Raised when routing a task to a disabled or unavailable agent."""


class UnsupportedAgentTaskError(ValueError):
    """Raised when a registered agent does not authorize the requested task_type."""


@dataclass
class RegisteredAgentEntry:
    """Immutable metadata and handler binding for one controlled specialist agent."""

    agent_id: str
    supported_task_types: Tuple[str, ...]
    display_name: str
    handler: AgentHandlerFn
    default_timeout_seconds: float
    ceiling_timeout_seconds: float
    operational_status: RegisteredAgentOperationalStatusEnum = (
        RegisteredAgentOperationalStatusEnum.AVAILABLE
    )
    metadata: Dict[str, str] = field(default_factory=dict)

    def supports_task(self, task_type: str) -> bool:
        return task_type in self.supported_task_types


class AgentRegistry:
    """Deterministic in-memory agent registry with fail-closed lookup and routing checks."""

    def __init__(self) -> None:
        self._entries: Dict[str, RegisteredAgentEntry] = {}

    def register(
        self,
        *,
        agent_id: str,
        supported_task_types: Tuple[str, ...],
        handler: AgentHandlerFn,
        display_name: Optional[str] = None,
        default_timeout_seconds: Optional[float] = None,
        ceiling_timeout_seconds: Optional[float] = None,
        operational_status: RegisteredAgentOperationalStatusEnum = (
            RegisteredAgentOperationalStatusEnum.AVAILABLE
        ),
        metadata: Optional[Dict[str, str]] = None,
    ) -> RegisteredAgentEntry:
        if agent_id in self._entries:
            raise DuplicateAgentRegistrationError(f"Agent '{agent_id}' is already registered")
        if not supported_task_types:
            raise ValueError("Agent must declare at least one supported task_type")
        if not callable(handler):
            raise TypeError("Agent handler must be callable")

        default_t = default_timeout_seconds
        ceil_t = ceiling_timeout_seconds
        try:
            canon = SpecialistAgentIdEnum(agent_id)
            canon_def, canon_ceil = AGENT_TIMEOUT_BUDGETS_SECONDS[canon]
            if default_t is None:
                default_t = canon_def
            if ceil_t is None:
                ceil_t = canon_ceil
        except ValueError:
            if default_t is None:
                default_t = 10.0
            if ceil_t is None:
                ceil_t = 30.0

        if default_t <= 0 or ceil_t <= 0 or default_t > ceil_t or ceil_t > 45.0:
            raise ValueError("Invalid timeout budget: require 0 < default <= ceiling <= 45.0")

        entry = RegisteredAgentEntry(
            agent_id=agent_id,
            supported_task_types=tuple(supported_task_types),
            display_name=display_name or agent_id,
            handler=handler,
            default_timeout_seconds=float(default_t),
            ceiling_timeout_seconds=float(ceil_t),
            operational_status=operational_status,
            metadata=dict(metadata or {}),
        )
        self._entries[agent_id] = entry
        return entry

    def get(self, agent_id: str) -> Optional[RegisteredAgentEntry]:
        return self._entries.get(agent_id)

    def resolve_for_task(self, agent_id: str, task_type: str) -> RegisteredAgentEntry:
        """Deterministically resolve an eligible registered agent or fail closed."""
        entry = self._entries.get(agent_id)
        if entry is None:
            raise UnknownAgentError(f"Agent '{agent_id}' is not registered")
        if entry.operational_status in (
            RegisteredAgentOperationalStatusEnum.DISABLED,
            RegisteredAgentOperationalStatusEnum.UNAVAILABLE,
        ):
            raise AgentDisabledError(
                f"Agent '{agent_id}' is currently {entry.operational_status.value}"
            )
        if not entry.supports_task(task_type):
            raise UnsupportedAgentTaskError(
                f"Agent '{agent_id}' does not support task_type '{task_type}'"
            )
        return entry

    def set_status(
        self, agent_id: str, status: RegisteredAgentOperationalStatusEnum
    ) -> None:
        entry = self._entries.get(agent_id)
        if entry is None:
            raise UnknownAgentError(f"Agent '{agent_id}' is not registered")
        entry.operational_status = status

    def list_agents(self) -> List[RegisteredAgentEntry]:
        return [self._entries[k] for k in sorted(self._entries.keys())]


__all__ = [
    "AgentDisabledError",
    "AgentHandlerFn",
    "AgentRegistry",
    "DuplicateAgentRegistrationError",
    "RegisteredAgentEntry",
    "UnknownAgentError",
    "UnsupportedAgentTaskError",
]
