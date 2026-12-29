"""
AutoSOC Phase 5 — Bounded Multi-Agent Supervisor / Orchestrator (Week 17 · Day 114).

Coordinates explicit task acceptance, validation, deterministic routing, bounded
timeouts, safe failure handling, and immutable authorization locks.
Failed execution can never silently become a successful investigation.
"""

from __future__ import annotations

import asyncio
import time
from typing import Any, Mapping, Union

from pydantic import ValidationError

from app.agents.contracts import (
    AgentErrorCategoryEnum,
    AgentErrorInfo,
    AgentExecutionStatusEnum,
    AgentResultEnvelope,
    AgentTaskEnvelope,
    MAX_PAYLOAD_JSON_DEPTH,
    PROHIBITED_HIGH_IMPACT_ACTIONS,
    sanitize_agent_error_message,
)


def _find_prohibited_action_key_recursive(obj: Any, *, depth: int = 0) -> str | None:
    """SEC-117-03: Bounded recursive scan for prohibited high-impact action keys in output data."""
    if depth > MAX_PAYLOAD_JSON_DEPTH:
        return "__excessive_depth__"
    if isinstance(obj, Mapping):
        for raw_key, value in obj.items():
            norm = str(raw_key).strip().lower()
            if norm in PROHIBITED_HIGH_IMPACT_ACTIONS:
                return norm
            nested = _find_prohibited_action_key_recursive(value, depth=depth + 1)
            if nested is not None:
                return nested
    elif isinstance(obj, list):
        for item in obj:
            nested = _find_prohibited_action_key_recursive(item, depth=depth + 1)
            if nested is not None:
                return nested
    return None
from app.agents.lifecycle import AgentLifecycleTracker
from app.agents.registry import (
    AgentDisabledError,
    AgentRegistry,
    UnknownAgentError,
    UnsupportedAgentTaskError,
)


def _failure_envelope(
    *,
    run_id: str,
    correlation_id: str,
    task_id: str,
    agent_id: str,
    task_type: str,
    tenant_id: str,
    status: AgentExecutionStatusEnum,
    category: AgentErrorCategoryEnum,
    message: str,
    retryable: bool = False,
    code: str | None = None,
    attempts: int = 1,
    duration_ms: float = 0.0,
) -> AgentResultEnvelope:
    return AgentResultEnvelope(
        run_id=run_id,
        correlation_id=correlation_id,
        task_id=task_id,
        agent_id=agent_id,
        task_type=task_type,
        tenant_id=tenant_id,
        status=status,
        summary="",
        data={},
        error=AgentErrorInfo(
            category=category,
            message=sanitize_agent_error_message(message),
            retryable=retryable,
            code=code,
        ),
        attempts=attempts,
        duration_ms=round(max(0.0, duration_ms), 2),
        advisory_only=True,
        action_authorization_granted=False,
    )


def _extract_safe_id(raw: Mapping[str, Any], key: str, fallback: str) -> str:
    val = raw.get(key)
    if isinstance(val, str) and 2 <= len(val) <= 64:
        return val
    return fallback


class MultiAgentSupervisor:
    """
    Bounded supervisor dispatching validated tasks exclusively to explicitly registered
    specialist agents with hard timeouts, strict lifecycle tracking, and zero autonomy.
    """

    def __init__(self, registry: AgentRegistry) -> None:
        self._registry = registry

    @property
    def registry(self) -> AgentRegistry:
        return self._registry

    async def execute_task(
        self, task: Union[AgentTaskEnvelope, Mapping[str, Any]]
    ) -> AgentResultEnvelope:
        """Accept, validate, route, execute within bounded timeout, and validate result."""
        lifecycle = AgentLifecycleTracker()
        start = time.perf_counter()

        # 1. Validate input envelope fail-closed
        if isinstance(task, AgentTaskEnvelope):
            envelope = task
        elif isinstance(task, Mapping):
            try:
                envelope = AgentTaskEnvelope.model_validate(dict(task))
            except ValidationError as exc:
                lifecycle.transition(AgentExecutionStatusEnum.FAILED)
                first_err = exc.errors()[0].get("msg", "Invalid task envelope") if exc.errors() else "Invalid task envelope"
                return _failure_envelope(
                    run_id=_extract_safe_id(task, "run_id", "invalid-run"),
                    correlation_id=_extract_safe_id(task, "correlation_id", "invalid-corr"),
                    task_id=_extract_safe_id(task, "task_id", "invalid-task"),
                    agent_id=_extract_safe_id(task, "agent_id", "unknown-agent"),
                    task_type=_extract_safe_id(task, "task_type", "unknown-task"),
                    tenant_id=_extract_safe_id(task, "tenant_id", "unknown-tenant"),
                    status=lifecycle.status,
                    category=AgentErrorCategoryEnum.INVALID_INPUT,
                    message=first_err,
                    retryable=False,
                    code="invalid_task_envelope",
                    attempts=0,
                    duration_ms=(time.perf_counter() - start) * 1000.0,
                )
        else:
            lifecycle.transition(AgentExecutionStatusEnum.FAILED)
            return _failure_envelope(
                run_id="invalid-run",
                correlation_id="invalid-corr",
                task_id="invalid-task",
                agent_id="unknown-agent",
                task_type="unknown-task",
                tenant_id="unknown-tenant",
                status=lifecycle.status,
                category=AgentErrorCategoryEnum.INVALID_INPUT,
                message="Task must be an AgentTaskEnvelope or mapping",
                retryable=False,
                code="invalid_task_type",
                attempts=0,
            )

        # 2. Explicit defense-in-depth high-impact action refusal
        if (
            envelope.requested_action is not None
            and envelope.requested_action.strip().lower() in PROHIBITED_HIGH_IMPACT_ACTIONS
        ):
            lifecycle.transition(AgentExecutionStatusEnum.FAILED)
            return _failure_envelope(
                run_id=envelope.run_id,
                correlation_id=envelope.correlation_id,
                task_id=envelope.task_id,
                agent_id=envelope.agent_id,
                task_type=envelope.task_type,
                tenant_id=envelope.tenant_id,
                status=lifecycle.status,
                category=AgentErrorCategoryEnum.UNAUTHORIZED_ACTION_REQUESTED,
                message="High-impact actions require explicit human authorization",
                retryable=False,
                code="high_impact_action_blocked",
                attempts=0,
            )

        # 3. Deterministic registry resolution (unknown / disabled / mismatched rejected)
        try:
            entry = self._registry.resolve_for_task(envelope.agent_id, envelope.task_type)
        except UnknownAgentError as exc:
            lifecycle.transition(AgentExecutionStatusEnum.FAILED)
            return _failure_envelope(
                run_id=envelope.run_id,
                correlation_id=envelope.correlation_id,
                task_id=envelope.task_id,
                agent_id=envelope.agent_id,
                task_type=envelope.task_type,
                tenant_id=envelope.tenant_id,
                status=lifecycle.status,
                category=AgentErrorCategoryEnum.UNSUPPORTED_TASK,
                message=str(exc),
                retryable=False,
                code="unknown_agent",
                attempts=0,
            )
        except AgentDisabledError as exc:
            lifecycle.transition(AgentExecutionStatusEnum.UNAVAILABLE)
            return _failure_envelope(
                run_id=envelope.run_id,
                correlation_id=envelope.correlation_id,
                task_id=envelope.task_id,
                agent_id=envelope.agent_id,
                task_type=envelope.task_type,
                tenant_id=envelope.tenant_id,
                status=lifecycle.status,
                category=AgentErrorCategoryEnum.DEPENDENCY_UNAVAILABLE,
                message=str(exc),
                retryable=True,
                code="agent_unavailable",
                attempts=0,
            )
        except UnsupportedAgentTaskError as exc:
            lifecycle.transition(AgentExecutionStatusEnum.FAILED)
            return _failure_envelope(
                run_id=envelope.run_id,
                correlation_id=envelope.correlation_id,
                task_id=envelope.task_id,
                agent_id=envelope.agent_id,
                task_type=envelope.task_type,
                tenant_id=envelope.tenant_id,
                status=lifecycle.status,
                category=AgentErrorCategoryEnum.UNSUPPORTED_TASK,
                message=str(exc),
                retryable=False,
                code="unsupported_task_type",
                attempts=0,
            )

        # 4. Bounded execution clamped strictly to specialist ceiling
        effective_timeout = min(
            float(envelope.limits.timeout_seconds),
            float(entry.ceiling_timeout_seconds),
        )
        lifecycle.transition(AgentExecutionStatusEnum.RUNNING)
        try:
            raw_result = await asyncio.wait_for(
                entry.handler(envelope),
                timeout=effective_timeout,
            )
        except asyncio.CancelledError:
            lifecycle.transition(AgentExecutionStatusEnum.CANCELLED)
            raise
        except asyncio.TimeoutError:
            lifecycle.transition(AgentExecutionStatusEnum.TIMEOUT)
            return _failure_envelope(
                run_id=envelope.run_id,
                correlation_id=envelope.correlation_id,
                task_id=envelope.task_id,
                agent_id=envelope.agent_id,
                task_type=envelope.task_type,
                tenant_id=envelope.tenant_id,
                status=lifecycle.status,
                category=AgentErrorCategoryEnum.TIMEOUT,
                message=f"Agent execution timed out after {effective_timeout:.2f}s",
                retryable=True,
                code="agent_timeout",
                duration_ms=(time.perf_counter() - start) * 1000.0,
            )
        except Exception as exc:
            lifecycle.transition(AgentExecutionStatusEnum.FAILED)
            return _failure_envelope(
                run_id=envelope.run_id,
                correlation_id=envelope.correlation_id,
                task_id=envelope.task_id,
                agent_id=envelope.agent_id,
                task_type=envelope.task_type,
                tenant_id=envelope.tenant_id,
                status=lifecycle.status,
                category=AgentErrorCategoryEnum.INTERNAL_ERROR,
                message=f"Agent execution raised {type(exc).__name__}",
                retryable=False,
                code="agent_exception",
                duration_ms=(time.perf_counter() - start) * 1000.0,
            )

        # 5. Strict output validation & tenant/correlation/authorization invariance check
        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)
        if not isinstance(raw_result, AgentResultEnvelope):
            lifecycle.transition(AgentExecutionStatusEnum.FAILED)
            return _failure_envelope(
                run_id=envelope.run_id,
                correlation_id=envelope.correlation_id,
                task_id=envelope.task_id,
                agent_id=envelope.agent_id,
                task_type=envelope.task_type,
                tenant_id=envelope.tenant_id,
                status=lifecycle.status,
                category=AgentErrorCategoryEnum.INVALID_OUTPUT,
                message="Agent returned malformed output instead of AgentResultEnvelope",
                retryable=False,
                code="malformed_agent_output",
                duration_ms=elapsed_ms,
            )

        if (
            raw_result.tenant_id != envelope.tenant_id
            or raw_result.run_id != envelope.run_id
            or raw_result.correlation_id != envelope.correlation_id
            or raw_result.task_id != envelope.task_id
            or raw_result.agent_id != envelope.agent_id
        ):
            lifecycle.transition(AgentExecutionStatusEnum.FAILED)
            return _failure_envelope(
                run_id=envelope.run_id,
                correlation_id=envelope.correlation_id,
                task_id=envelope.task_id,
                agent_id=envelope.agent_id,
                task_type=envelope.task_type,
                tenant_id=envelope.tenant_id,
                status=lifecycle.status,
                category=AgentErrorCategoryEnum.TENANT_ISOLATION_VIOLATION,
                message="Agent result identity or tenant_id mismatched request envelope",
                retryable=False,
                code="result_identity_mismatch",
                duration_ms=elapsed_ms,
            )

        # SEC-117-03: Bounded recursive prohibited high-impact action scan on agent output data
        bad_action_key = _find_prohibited_action_key_recursive(raw_result.data)
        if bad_action_key is not None:
            lifecycle.transition(AgentExecutionStatusEnum.FAILED)
            if bad_action_key == "__excessive_depth__":
                return _failure_envelope(
                    run_id=envelope.run_id,
                    correlation_id=envelope.correlation_id,
                    task_id=envelope.task_id,
                    agent_id=envelope.agent_id,
                    task_type=envelope.task_type,
                    tenant_id=envelope.tenant_id,
                    status=lifecycle.status,
                    category=AgentErrorCategoryEnum.INVALID_OUTPUT,
                    message=f"Agent output nesting depth exceeded {MAX_PAYLOAD_JSON_DEPTH}",
                    retryable=False,
                    code="output_depth_exceeded",
                    duration_ms=elapsed_ms,
                )
            return _failure_envelope(
                run_id=envelope.run_id,
                correlation_id=envelope.correlation_id,
                task_id=envelope.task_id,
                agent_id=envelope.agent_id,
                task_type=envelope.task_type,
                tenant_id=envelope.tenant_id,
                status=lifecycle.status,
                category=AgentErrorCategoryEnum.UNAUTHORIZED_ACTION_REQUESTED,
                message="Agent output attempted to emit prohibited action field",
                retryable=False,
                code="output_action_blocked",
                duration_ms=elapsed_ms,
            )

        if raw_result.status in (
            AgentExecutionStatusEnum.PENDING,
            AgentExecutionStatusEnum.RUNNING,
        ):
            lifecycle.transition(AgentExecutionStatusEnum.FAILED)
            return _failure_envelope(
                run_id=envelope.run_id,
                correlation_id=envelope.correlation_id,
                task_id=envelope.task_id,
                agent_id=envelope.agent_id,
                task_type=envelope.task_type,
                tenant_id=envelope.tenant_id,
                status=lifecycle.status,
                category=AgentErrorCategoryEnum.INVALID_OUTPUT,
                message="Agent returned non-terminal lifecycle status",
                retryable=False,
                code="non_terminal_output",
                duration_ms=elapsed_ms,
            )

        lifecycle.transition(raw_result.status)
        return raw_result.model_copy(
            update={
                "duration_ms": elapsed_ms,
                "advisory_only": True,
                "action_authorization_granted": False,
            }
        )


__all__ = ["MultiAgentSupervisor", "_failure_envelope"]
