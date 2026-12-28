"""
AutoSOC Phase 5 — Validated Agent Communication & Execution Reliability (Week 17 · Day 115).

Adds tenant-scoped idempotency deduplication, bounded retry execution strictly limited
to retryable transient categories, multi-task partial-failure isolation, correlation ID
propagation, and immutable authorization locking across multi-agent investigation runs.
"""

from __future__ import annotations

import asyncio
from collections import OrderedDict
from typing import Dict, FrozenSet, List, Literal, Optional, Sequence, Tuple

from pydantic import BaseModel, ConfigDict, Field

from app.agents.contracts import (
    AgentErrorCategoryEnum,
    AgentExecutionStatusEnum,
    AgentResultEnvelope,
    AgentTaskEnvelope,
    MAX_AGENT_TASKS_PER_RUN,
    MAX_RETRIES_CEILING,
)
from app.agents.supervisor import MultiAgentSupervisor

RETRYABLE_ERROR_CATEGORIES: FrozenSet[AgentErrorCategoryEnum] = frozenset(
    {
        AgentErrorCategoryEnum.TIMEOUT,
        AgentErrorCategoryEnum.DEPENDENCY_UNAVAILABLE,
    }
)


class IdempotencyLedger:
    """Bounded LRU ledger keyed strictly by `(tenant_id, idempotency_key)`."""

    def __init__(self, max_entries: int = 1024) -> None:
        if max_entries < 1:
            raise ValueError("max_entries must be >= 1")
        self._max_entries = max_entries
        self._store: OrderedDict[Tuple[str, str], AgentResultEnvelope] = OrderedDict()

    def get(self, tenant_id: str, idempotency_key: str) -> Optional[AgentResultEnvelope]:
        key = (tenant_id, idempotency_key)
        res = self._store.get(key)
        if res is not None:
            self._store.move_to_end(key)
        return res

    def put(
        self, tenant_id: str, idempotency_key: str, result: AgentResultEnvelope
    ) -> None:
        key = (tenant_id, idempotency_key)
        self._store[key] = result
        self._store.move_to_end(key)
        while len(self._store) > self._max_entries:
            self._store.popitem(last=False)


class InvestigationRunSummary(BaseModel):
    """Aggregated multi-agent investigation run outcome preserving partial-failure honesty."""

    model_config = ConfigDict(extra="forbid")

    run_id: str
    correlation_id: str
    tenant_id: str
    status: AgentExecutionStatusEnum
    total_tasks: int = Field(ge=0)
    completed_tasks: int = Field(ge=0)
    failed_tasks: int = Field(ge=0)
    deduplicated_tasks: int = Field(ge=0)
    results: List[AgentResultEnvelope] = Field(default_factory=list)
    advisory_only: Literal[True] = True
    action_authorization_granted: Literal[False] = False


class AgentCommunicationBroker:
    """
    Coordinates validated communication between `MultiAgentSupervisor` and specialists:
      - Strict tenant-scoped idempotency deduplication.
      - Bounded retry policy (<= 2 retries, transient retryable categories only).
      - Partial-failure isolation across independent tasks in one run.
    """

    def __init__(
        self,
        supervisor: MultiAgentSupervisor,
        *,
        idempotency_ledger: Optional[IdempotencyLedger] = None,
        retry_backoff_seconds: float = 0.02,
    ) -> None:
        self._supervisor = supervisor
        self._ledger = idempotency_ledger or IdempotencyLedger()
        self._retry_backoff_seconds = max(0.0, min(0.5, float(retry_backoff_seconds)))

    @property
    def supervisor(self) -> MultiAgentSupervisor:
        return self._supervisor

    async def dispatch_task(self, task: AgentTaskEnvelope) -> AgentResultEnvelope:
        """Dispatch one validated task with tenant-scoped idempotency and bounded retry."""
        if task.idempotency_key is not None:
            cached = self._ledger.get(task.tenant_id, task.idempotency_key)
            if cached is not None:
                return cached.model_copy(
                    update={
                        "task_id": task.task_id,
                        "run_id": task.run_id,
                        "correlation_id": task.correlation_id,
                        "deduplicated": True,
                        "advisory_only": True,
                        "action_authorization_granted": False,
                    }
                )

        max_retries = min(MAX_RETRIES_CEILING, int(task.limits.max_retries))
        attempts = 0
        last_result: Optional[AgentResultEnvelope] = None

        for attempt_idx in range(max_retries + 1):
            attempts = attempt_idx + 1
            res = await self._supervisor.execute_task(task)
            last_result = res.model_copy(
                update={
                    "attempts": attempts,
                    "advisory_only": True,
                    "action_authorization_granted": False,
                }
            )
            if last_result.status == AgentExecutionStatusEnum.COMPLETED:
                break
            is_retryable = bool(
                last_result.error is not None
                and last_result.error.retryable is True
                and last_result.error.category in RETRYABLE_ERROR_CATEGORIES
            )
            if not is_retryable or attempt_idx >= max_retries:
                break
            if self._retry_backoff_seconds > 0:
                await asyncio.sleep(self._retry_backoff_seconds * (attempt_idx + 1))

        assert last_result is not None
        if task.idempotency_key is not None:
            self._ledger.put(task.tenant_id, task.idempotency_key, last_result)
        return last_result

    async def execute_run(
        self,
        *,
        run_id: str,
        correlation_id: str,
        tenant_id: str,
        tasks: Sequence[AgentTaskEnvelope],
    ) -> InvestigationRunSummary:
        """
        Execute a bounded sequence of specialist tasks with strict tenant alignment and
        per-task failure isolation (one failed specialist never corrupts siblings).
        """
        if not tasks:
            raise ValueError("Investigation run requires at least one task")
        if len(tasks) > MAX_AGENT_TASKS_PER_RUN:
            raise ValueError(f"Investigation run exceeds ceiling of {MAX_AGENT_TASKS_PER_RUN} tasks")

        results: List[AgentResultEnvelope] = []
        completed = 0
        failed = 0
        deduped = 0

        for task in tasks:
            if task.tenant_id != tenant_id:
                raise ValueError(
                    f"Task '{task.task_id}' tenant_id '{task.tenant_id}' conflicts with run tenant '{tenant_id}'"
                )
            aligned = task.model_copy(
                update={"run_id": run_id, "correlation_id": correlation_id}
            )
            out = await self.dispatch_task(aligned)
            results.append(out)
            if out.deduplicated:
                deduped += 1
            if out.status == AgentExecutionStatusEnum.COMPLETED:
                completed += 1
            else:
                failed += 1

        if completed == len(tasks):
            agg_status = AgentExecutionStatusEnum.COMPLETED
        elif completed > 0 and failed > 0:
            agg_status = AgentExecutionStatusEnum.PARTIAL_FAILURE
        else:
            # Preserve homogeneous timeout/unavailable status when all tasks share it
            distinct = {r.status for r in results}
            if distinct == {AgentExecutionStatusEnum.TIMEOUT}:
                agg_status = AgentExecutionStatusEnum.TIMEOUT
            elif distinct == {AgentExecutionStatusEnum.UNAVAILABLE}:
                agg_status = AgentExecutionStatusEnum.UNAVAILABLE
            else:
                agg_status = AgentExecutionStatusEnum.FAILED

        return InvestigationRunSummary(
            run_id=run_id,
            correlation_id=correlation_id,
            tenant_id=tenant_id,
            status=agg_status,
            total_tasks=len(tasks),
            completed_tasks=completed,
            failed_tasks=failed,
            deduplicated_tasks=deduped,
            results=results,
            advisory_only=True,
            action_authorization_granted=False,
        )


__all__ = [
    "AgentCommunicationBroker",
    "IdempotencyLedger",
    "InvestigationRunSummary",
    "RETRYABLE_ERROR_CATEGORIES",
]
