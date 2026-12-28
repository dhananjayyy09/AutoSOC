"""
AutoSOC Phase 5 — Multi-Agent Orchestration Foundation (Week 17 · Days 113–116).

Public exports for DJ-owned bounded orchestration modules. Does not touch
`backend/app/agents/specialists/` (Pranjal-owned) or `backend/app/llm/`.
"""

from app.agents.communication import (
    AgentCommunicationBroker,
    IdempotencyLedger,
    InvestigationRunSummary,
    RETRYABLE_ERROR_CATEGORIES,
)
from app.agents.contracts import (
    AGENT_AUTHORIZED_TASK_MAP,
    AGENT_CONTRACT_SCHEMA_VERSION,
    AGENT_TIMEOUT_BUDGETS_SECONDS,
    AgentErrorCategoryEnum,
    AgentErrorInfo,
    AgentExecutionLimits,
    AgentExecutionStatusEnum,
    AgentResultEnvelope,
    AgentTaskEnvelope,
    MAX_AGENT_TASKS_PER_RUN,
    MAX_RETRIES_CEILING,
    PROHIBITED_HIGH_IMPACT_ACTIONS,
    RegisteredAgentOperationalStatusEnum,
    SpecialistAgentIdEnum,
    SpecialistTaskTypeEnum,
    sanitize_agent_error_message,
)
from app.agents.integration import (
    LLMStatusReaderProtocol,
    Phase4ProviderHealthBridge,
    build_default_specialist_broker,
    build_integrated_specialist_broker,
    build_real_specialist_adapter,
    build_security_context_from_principal,
    build_specialist_adapter_handler,
)
from app.agents.lifecycle import (
    AgentLifecycleTracker,
    IllegalLifecycleTransitionError,
    LEGAL_AGENT_TRANSITIONS,
    TERMINAL_AGENT_STATUSES,
    can_transition,
    is_terminal_status,
)
from app.agents.registry import (
    AgentDisabledError,
    AgentHandlerFn,
    AgentRegistry,
    DuplicateAgentRegistrationError,
    RegisteredAgentEntry,
    UnknownAgentError,
    UnsupportedAgentTaskError,
)
from app.agents.supervisor import MultiAgentSupervisor

__all__ = [
    "AGENT_AUTHORIZED_TASK_MAP",
    "AGENT_CONTRACT_SCHEMA_VERSION",
    "AGENT_TIMEOUT_BUDGETS_SECONDS",
    "AgentCommunicationBroker",
    "AgentDisabledError",
    "AgentErrorCategoryEnum",
    "AgentErrorInfo",
    "AgentExecutionLimits",
    "AgentExecutionStatusEnum",
    "AgentHandlerFn",
    "AgentLifecycleTracker",
    "AgentRegistry",
    "AgentResultEnvelope",
    "AgentTaskEnvelope",
    "DuplicateAgentRegistrationError",
    "IdempotencyLedger",
    "IllegalLifecycleTransitionError",
    "InvestigationRunSummary",
    "LEGAL_AGENT_TRANSITIONS",
    "LLMStatusReaderProtocol",
    "MAX_AGENT_TASKS_PER_RUN",
    "MAX_RETRIES_CEILING",
    "MultiAgentSupervisor",
    "PROHIBITED_HIGH_IMPACT_ACTIONS",
    "Phase4ProviderHealthBridge",
    "RETRYABLE_ERROR_CATEGORIES",
    "RegisteredAgentEntry",
    "RegisteredAgentOperationalStatusEnum",
    "SpecialistAgentIdEnum",
    "SpecialistTaskTypeEnum",
    "TERMINAL_AGENT_STATUSES",
    "UnknownAgentError",
    "UnsupportedAgentTaskError",
    "build_default_specialist_broker",
    "build_integrated_specialist_broker",
    "build_real_specialist_adapter",
    "build_security_context_from_principal",
    "build_specialist_adapter_handler",
    "can_transition",
    "is_terminal_status",
    "sanitize_agent_error_message",
]
