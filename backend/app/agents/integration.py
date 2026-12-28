"""
AutoSOC Phase 5 — Specialist Interface & Phase 4 Provider Integration Bridge (Week 17 · Day 116).

Connects DJ's `AgentCommunicationBroker` and `MultiAgentSupervisor` to:
  1. Team specialist-agent interfaces (duck-typed adapter matching Pranjal's
     `PROPOSED_SHARED_CONTRACT_V1` without copying or modifying specialist modules).
  2. Existing Phase 4 `LLMRuntimeService` read-only status/health boundary without
     modifying any file under `backend/app/llm/`.
"""

from __future__ import annotations

from typing import Any, Awaitable, Callable, Mapping, Optional, Protocol

from app.agents.communication import AgentCommunicationBroker
from app.agents.contracts import (
    AGENT_AUTHORIZED_TASK_MAP,
    AgentErrorCategoryEnum,
    AgentErrorInfo,
    AgentExecutionStatusEnum,
    AgentResultEnvelope,
    AgentTaskEnvelope,
    SpecialistAgentIdEnum,
    sanitize_agent_error_message,
)
from app.agents.registry import AgentHandlerFn, AgentRegistry
from app.agents.supervisor import MultiAgentSupervisor


class LLMStatusReaderProtocol(Protocol):
    """Read-only structural interface matching Phase 4 `LLMRuntimeService.get_status()`."""

    async def get_status(self) -> Any: ...


_SPECIALIST_OUTCOME_TO_LIFECYCLE: Mapping[str, AgentExecutionStatusEnum] = {
    "completed": AgentExecutionStatusEnum.COMPLETED,
    "insufficient_evidence": AgentExecutionStatusEnum.COMPLETED,
    "unavailable": AgentExecutionStatusEnum.UNAVAILABLE,
    "rejected": AgentExecutionStatusEnum.FAILED,
    "unsupported_task": AgentExecutionStatusEnum.FAILED,
    "timeout": AgentExecutionStatusEnum.TIMEOUT,
    "error": AgentExecutionStatusEnum.FAILED,
}


class Phase4ProviderHealthBridge:
    """
    Fail-closed read-only bridge to Phase 4's `LLMRuntimeService` status interface.
    Translates disabled/unavailable/errored providers into structured `AgentErrorInfo`.
    """

    def __init__(self, llm_service: Optional[LLMStatusReaderProtocol] = None) -> None:
        self._llm_service = llm_service

    async def check_provider_ready(self) -> tuple[bool, Optional[AgentErrorInfo]]:
        if self._llm_service is None:
            return False, AgentErrorInfo(
                category=AgentErrorCategoryEnum.DEPENDENCY_UNAVAILABLE,
                message="LLM provider service is not configured",
                retryable=False,
                code="provider_unconfigured",
            )
        try:
            st = await self._llm_service.get_status()
        except Exception as exc:
            return False, AgentErrorInfo(
                category=AgentErrorCategoryEnum.DEPENDENCY_UNAVAILABLE,
                message=sanitize_agent_error_message(f"Provider status check failed: {type(exc).__name__}"),
                retryable=True,
                code="provider_status_error",
            )
        enabled = bool(getattr(st, "enabled", False))
        available = bool(getattr(st, "available", False))
        if not enabled or not available:
            raw_status = str(getattr(getattr(st, "status", None), "value", getattr(st, "status", "unavailable")))
            return False, AgentErrorInfo(
                category=AgentErrorCategoryEnum.DEPENDENCY_UNAVAILABLE,
                message=f"LLM provider is not ready ({sanitize_agent_error_message(raw_status)})",
                retryable=enabled,
                code="provider_unavailable" if enabled else "provider_disabled",
            )
        return True, None


def build_specialist_adapter_handler(
    specialist_callable: Callable[[AgentTaskEnvelope], Awaitable[Any]],
    *,
    provider_bridge: Optional[Phase4ProviderHealthBridge] = None,
    require_provider_ready: bool = False,
) -> AgentHandlerFn:
    """
    Wrap a team specialist callable (returning `AgentResultEnvelope` or a duck-typed
    Pranjal `SpecialistTaskResponse`-compatible object/dict) with provider readiness checks,
    outcome normalization, and strict authorization locking.
    """

    async def _adapted(envelope: AgentTaskEnvelope) -> AgentResultEnvelope:
        if require_provider_ready:
            bridge = provider_bridge or Phase4ProviderHealthBridge(None)
            ready, err = await bridge.check_provider_ready()
            if not ready:
                return AgentResultEnvelope(
                    run_id=envelope.run_id,
                    correlation_id=envelope.correlation_id,
                    task_id=envelope.task_id,
                    agent_id=envelope.agent_id,
                    task_type=envelope.task_type,
                    tenant_id=envelope.tenant_id,
                    status=AgentExecutionStatusEnum.UNAVAILABLE,
                    error=err
                    or AgentErrorInfo(
                        category=AgentErrorCategoryEnum.DEPENDENCY_UNAVAILABLE,
                        message="LLM provider unavailable",
                        retryable=True,
                    ),
                    advisory_only=True,
                    action_authorization_granted=False,
                )

        raw = await specialist_callable(envelope)
        if isinstance(raw, AgentResultEnvelope):
            return raw

        # Duck-type mapping for SpecialistTaskResponse-compatible objects or dicts
        if hasattr(raw, "model_dump"):
            payload = raw.model_dump(mode="json")
        elif isinstance(raw, Mapping):
            payload = dict(raw)
        else:
            # Return non-envelope object so supervisor rejects it as malformed output
            return raw  # type: ignore[return-value]

        raw_status = str(payload.get("status", "")).strip().lower()
        if raw_status not in _SPECIALIST_OUTCOME_TO_LIFECYCLE:
            return raw  # type: ignore[return-value]
        mapped_status = _SPECIALIST_OUTCOME_TO_LIFECYCLE[raw_status]
        err_info: Optional[AgentErrorInfo] = None
        if mapped_status != AgentExecutionStatusEnum.COMPLETED:
            raw_err = payload.get("error") if isinstance(payload.get("error"), Mapping) else {}
            raw_cat = str(raw_err.get("category", "internal_error")).strip().lower()
            try:
                cat_enum = AgentErrorCategoryEnum(raw_cat)
            except ValueError:
                cat_enum = AgentErrorCategoryEnum.INTERNAL_ERROR
            err_info = AgentErrorInfo(
                category=cat_enum,
                message=str(raw_err.get("message") or f"Specialist returned status '{raw_status}'"),
                retryable=bool(raw_err.get("retryable", False))
                if isinstance(raw_err.get("retryable", False), bool)
                else False,
            )

        return AgentResultEnvelope(
            run_id=str(payload.get("request_id", envelope.run_id)),
            correlation_id=envelope.correlation_id,
            task_id=envelope.task_id,
            agent_id=str(payload.get("agent_id", envelope.agent_id)),
            task_type=str(payload.get("task_type", envelope.task_type)),
            tenant_id=str(payload.get("tenant_id", envelope.tenant_id)),
            status=mapped_status,
            summary=str(payload.get("summary", "")),
            data={
                "specialist_status": raw_status,
                "evidence_sufficiency": payload.get("evidence_sufficiency"),
            },
            error=err_info,
            advisory_only=True,
            action_authorization_granted=False,
        )

    return _adapted


def build_default_specialist_broker(
    specialist_handlers: Mapping[SpecialistAgentIdEnum, AgentHandlerFn],
    *,
    llm_service: Optional[LLMStatusReaderProtocol] = None,
    require_provider_ready: bool = False,
) -> AgentCommunicationBroker:
    """Register supplied canonical specialist handlers into a fresh bounded broker."""
    reg = AgentRegistry()
    bridge = Phase4ProviderHealthBridge(llm_service)
    for agent_id, handler in specialist_handlers.items():
        task_type = AGENT_AUTHORIZED_TASK_MAP[agent_id]
        reg.register(
            agent_id=agent_id.value,
            supported_task_types=(task_type.value,),
            handler=build_specialist_adapter_handler(
                handler,
                provider_bridge=bridge,
                require_provider_ready=require_provider_ready,
            ),
        )
    return AgentCommunicationBroker(MultiAgentSupervisor(reg))


__all__ = [
    "LLMStatusReaderProtocol",
    "Phase4ProviderHealthBridge",
    "build_default_specialist_broker",
    "build_specialist_adapter_handler",
]
