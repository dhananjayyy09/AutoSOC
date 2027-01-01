"""
AutoSOC Phase 5 — Validated Agent Communication & Execution Reliability (Week 17 · Day 115).

Adds tenant-scoped idempotency deduplication, bounded retry execution strictly limited
to retryable transient categories, multi-task partial-failure isolation, correlation ID
propagation, and immutable authorization locking across multi-agent investigation runs.
"""

from __future__ import annotations

import asyncio
from collections import OrderedDict
import hashlib
import math
import re
import time
from typing import Any, Callable, Dict, FrozenSet, List, Literal, Mapping, Optional, Sequence, Tuple

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.agents.contracts import (
    AgentErrorCategoryEnum,
    AgentErrorInfo,
    AgentExecutionLimits,
    AgentExecutionStatusEnum,
    AgentResultEnvelope,
    AgentTaskEnvelope,
    MAX_AGENT_TASKS_PER_RUN,
    MAX_AGENT_TIMEOUT_SECONDS,
    MAX_PAYLOAD_JSON_DEPTH,
    MAX_PAYLOAD_KEYS,
    MAX_RETRIES_CEILING,
    MIN_AGENT_TIMEOUT_SECONDS_EXCLUSIVE,
    PROHIBITED_HIGH_IMPACT_ACTIONS,
    STRICT_EVIDENCE_REF_RE,
    is_safe_evidence_ref,
    sanitize_agent_error_message,
)
from app.agents.supervisor import MultiAgentSupervisor
from app.core.logging import CANONICAL_CORRELATION_ID_RE

RETRYABLE_ERROR_CATEGORIES: FrozenSet[AgentErrorCategoryEnum] = frozenset(
    {
        AgentErrorCategoryEnum.TIMEOUT,
        AgentErrorCategoryEnum.DEPENDENCY_UNAVAILABLE,
    }
)

MAX_HANDOFF_STEPS = 6
DEFAULT_CHAIN_TIMEOUT_SECONDS = 30.0
MAX_CHAIN_TIMEOUT_SECONDS = MAX_AGENT_TIMEOUT_SECONDS

_POISONED_HANDOFF_IDENTITY_KEYS: FrozenSet[str] = frozenset(
    {
        "security_context",
        "actor_id",
        "actor_role",
        "allow_live_ti_lookups",
        "tenant_override",
        "requested_tenant_id",
    }
)

_FORBIDDEN_HANDOFF_SECRET_KEYS: FrozenSet[str] = frozenset(
    {
        "password",
        "passwd",
        "secret",
        "secret_key",
        "api_key",
        "apikey",
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "authorization",
        "private_key",
        "credentials",
    }
)

_PROHIBITED_ACTION_TEXT_RE = re.compile(
    r"(?i)\b(?:contain[_\s-]+host|isolate[_\s-]+endpoint|isolate[_\s-]+host|"
    r"quarantine[_\s-]+host|block[_\s-]+ip|disable[_\s-]+account|"
    r"delete[_\s-]+file|delete[_\s-]+event|kill[_\s-]+process|"
    r"modify[_\s-]+firewall|close[_\s-]+incident|execute[_\s-]+shell|"
    r"run[_\s-]+command|execute[_\s-]+soar(?:[_\s-]+playbook)?|soar[_\s-]+playbook|"
    r"auto[_\s-]+contain|auto[_\s-]+remediate|"
    r"action_authorization_granted\s*[:=]\s*true)\b"
)

_ASCII_ID_RE = CANONICAL_CORRELATION_ID_RE
_CANONICAL_EVIDENCE_REF_RE = re.compile(
    r"^(?:event|detection|alert|incident|rag|ioc|mitre|ti):[A-Za-z0-9._:/-]{1,240}$",
    re.ASCII,
)


class IdempotencyLedger:
    """Bounded LRU ledger keyed strictly by `(tenant_id, idempotency_key)`."""

    def __init__(self, max_entries: int = 1024) -> None:
        if max_entries < 1:
            raise ValueError("max_entries must be >= 1")
        self._max_entries = max_entries
        self._store: OrderedDict[Tuple[str, str], AgentResultEnvelope] = OrderedDict()

    @property
    def capacity(self) -> int:
        return self._max_entries

    def __len__(self) -> int:
        return len(self._store)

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


class HandoffValidationResult(BaseModel):
    """Fail-closed validation verdict for an upstream specialist result before downstream handoff."""

    model_config = ConfigDict(extra="forbid")

    valid: bool
    error_category: Optional[AgentErrorCategoryEnum] = None
    error_code: Optional[str] = None
    message: Optional[str] = None


class HandoffStepSpec(BaseModel):
    """Bounded declarative step specification for deterministic chained-agent handoffs."""

    model_config = ConfigDict(extra="forbid")

    task_id: str = Field(min_length=2, max_length=64)
    agent_id: str = Field(min_length=3, max_length=64)
    task_type: str = Field(min_length=2, max_length=64)
    handoff_id: Optional[str] = Field(default=None, max_length=64)
    idempotency_key: Optional[str] = Field(default=None, max_length=64)
    base_payload: Dict[str, Any] = Field(default_factory=dict)
    available_evidence_refs: List[str] = Field(default_factory=list, max_length=128)
    timeout_seconds: float = Field(
        default=10.0,
        gt=MIN_AGENT_TIMEOUT_SECONDS_EXCLUSIVE,
        le=MAX_CHAIN_TIMEOUT_SECONDS,
    )
    max_retries: int = Field(default=0, ge=0, le=MAX_RETRIES_CEILING)

    @field_validator("task_id")
    @classmethod
    def _val_task_id(cls, value: str) -> str:
        if not isinstance(value, str) or not _ASCII_ID_RE.fullmatch(value):
            raise ValueError("task_id must be a strict ASCII identifier (2-64 chars)")
        return value

    @field_validator("handoff_id", "idempotency_key")
    @classmethod
    def _val_optional_ascii_id(cls, value: Optional[str], info: Any) -> Optional[str]:
        if value is None:
            return None
        if not isinstance(value, str) or not _ASCII_ID_RE.fullmatch(value):
            raise ValueError(f"{info.field_name} must be a strict ASCII identifier (2-64 chars)")
        return value

    @field_validator("available_evidence_refs")
    @classmethod
    def _val_step_evidence_refs(cls, refs: List[str]) -> List[str]:
        cleaned: List[str] = []
        for ref in refs:
            if not is_safe_evidence_ref(ref):
                raise ValueError(
                    "available_evidence_refs contains an invalid evidence reference format"
                )
            if ref not in cleaned:
                cleaned.append(ref)
        return cleaned

    @field_validator("timeout_seconds", mode="before")
    @classmethod
    def _val_timeout(cls, value: Any) -> float:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError("timeout_seconds must be a finite number in (0.1, 45.0]")
        fval = float(value)
        if (
            not math.isfinite(fval)
            or fval <= MIN_AGENT_TIMEOUT_SECONDS_EXCLUSIVE
            or fval > MAX_CHAIN_TIMEOUT_SECONDS
        ):
            raise ValueError("timeout_seconds must be a finite number in (0.1, 45.0]")
        return fval

    @field_validator("max_retries", mode="before")
    @classmethod
    def _val_retries(cls, value: Any) -> int:
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError("max_retries must be a strict integer")
        return value


class ChainedHandoffSummary(BaseModel):
    """Aggregated outcome of a bounded multi-step specialist handoff chain."""

    model_config = ConfigDict(extra="forbid")

    run_id: str
    correlation_id: str
    tenant_id: str
    status: AgentExecutionStatusEnum
    total_steps: int = Field(ge=1, le=MAX_HANDOFF_STEPS)
    executed_steps: int = Field(ge=0, le=MAX_HANDOFF_STEPS)
    completed_tasks: int = Field(ge=0, le=MAX_HANDOFF_STEPS)
    failed_tasks: int = Field(ge=0, le=MAX_HANDOFF_STEPS)
    deduplicated_tasks: int = Field(ge=0, le=MAX_HANDOFF_STEPS)
    halted_at_step_index: Optional[int] = Field(default=None, ge=0)
    halt_reason: Optional[str] = Field(default=None, max_length=256)
    skipped_task_ids: List[str] = Field(default_factory=list)
    results: List[AgentResultEnvelope] = Field(default_factory=list)
    advisory_only: Literal[True] = True
    action_authorization_granted: Literal[False] = False


def _scan_handoff_mapping(
    obj: Any,
    *,
    expected_tenant_id: str,
    depth: int = 0,
) -> Optional[Tuple[AgentErrorCategoryEnum, str, str]]:
    """Recursively reject poisoned identity, forbidden credentials, high-impact actions, NaN/Inf, and deep nesting."""
    if depth > MAX_PAYLOAD_JSON_DEPTH:
        return (
            AgentErrorCategoryEnum.INVALID_OUTPUT,
            "handoff_depth_exceeded",
            f"Handoff payload nesting depth exceeds {MAX_PAYLOAD_JSON_DEPTH}",
        )
    if isinstance(obj, float) and not math.isfinite(obj):
        return (
            AgentErrorCategoryEnum.INVALID_OUTPUT,
            "handoff_non_finite_number",
            "Handoff payload contains non-finite numeric values",
        )
    if isinstance(obj, Mapping):
        if len(obj) > MAX_PAYLOAD_KEYS:
            return (
                AgentErrorCategoryEnum.INVALID_OUTPUT,
                "handoff_too_many_keys",
                f"Handoff object exceeds {MAX_PAYLOAD_KEYS} keys",
            )
        for raw_key, value in obj.items():
            if not isinstance(raw_key, str):
                return (
                    AgentErrorCategoryEnum.INVALID_OUTPUT,
                    "handoff_non_string_key",
                    "Handoff object keys must be strings",
                )
            norm = raw_key.strip().lower()
            if norm in _POISONED_HANDOFF_IDENTITY_KEYS:
                cat = (
                    AgentErrorCategoryEnum.TENANT_ISOLATION_VIOLATION
                    if "tenant" in norm
                    else AgentErrorCategoryEnum.INVALID_INPUT
                )
                return (
                    cat,
                    "handoff_identity_override_rejected",
                    f"Handoff payload attempted to override trusted field '{norm}'",
                )
            if norm == "tenant_id" and value is not None and value != expected_tenant_id:
                return (
                    AgentErrorCategoryEnum.TENANT_ISOLATION_VIOLATION,
                    "handoff_tenant_mismatch",
                    "Handoff payload tenant_id conflicts with trusted server tenant boundary",
                )
            if norm in PROHIBITED_HIGH_IMPACT_ACTIONS:
                return (
                    AgentErrorCategoryEnum.UNAUTHORIZED_ACTION_REQUESTED,
                    "handoff_action_blocked",
                    f"Handoff payload contained prohibited high-impact action key '{norm}'",
                )
            if norm in _FORBIDDEN_HANDOFF_SECRET_KEYS:
                return (
                    AgentErrorCategoryEnum.INVALID_OUTPUT,
                    "handoff_forbidden_secret_key",
                    "Handoff payload contained a forbidden credential key",
                )
            nested = _scan_handoff_mapping(
                value, expected_tenant_id=expected_tenant_id, depth=depth + 1
            )
            if nested is not None:
                return nested
    elif isinstance(obj, list):
        if len(obj) > 256:
            return (
                AgentErrorCategoryEnum.INVALID_OUTPUT,
                "handoff_list_too_large",
                "Handoff list exceeds 256 items",
            )
        for item in obj:
            nested = _scan_handoff_mapping(
                item, expected_tenant_id=expected_tenant_id, depth=depth + 1
            )
            if nested is not None:
                return nested
    return None


def validate_handoff_result(
    result: Any,
    *,
    expected_run_id: str,
    expected_correlation_id: str,
    expected_tenant_id: str,
    expected_task_id: str,
    expected_agent_id: str,
) -> HandoffValidationResult:
    """
    Fail-closed gate executed between consecutive chained specialist steps.
    Guarantees malformed, failed, cross-tenant, identity-poisoned, or action-escalating
    upstream outputs can NEVER flow into a downstream specialist.
    """
    if not isinstance(result, AgentResultEnvelope):
        return HandoffValidationResult(
            valid=False,
            error_category=AgentErrorCategoryEnum.INVALID_OUTPUT,
            error_code="handoff_malformed_envelope",
            message="Upstream specialist did not return an AgentResultEnvelope",
        )
    if result.advisory_only is not True or result.action_authorization_granted is not False:
        return HandoffValidationResult(
            valid=False,
            error_category=AgentErrorCategoryEnum.UNAUTHORIZED_ACTION_REQUESTED,
            error_code="handoff_authorization_tampered",
            message="Upstream specialist output violated advisory-only authorization locks",
        )
    if result.tenant_id != expected_tenant_id:
        return HandoffValidationResult(
            valid=False,
            error_category=AgentErrorCategoryEnum.TENANT_ISOLATION_VIOLATION,
            error_code="handoff_tenant_mismatch",
            message="Upstream specialist output tenant_id conflicted with chain tenant",
        )
    if (
        result.run_id != expected_run_id
        or result.correlation_id != expected_correlation_id
        or result.task_id != expected_task_id
        or result.agent_id != expected_agent_id
    ):
        return HandoffValidationResult(
            valid=False,
            error_category=AgentErrorCategoryEnum.TENANT_ISOLATION_VIOLATION,
            error_code="handoff_identity_mismatch",
            message="Upstream specialist output identifiers conflicted with chain step",
        )
    if result.status != AgentExecutionStatusEnum.COMPLETED:
        cat = (
            result.error.category
            if result.error is not None
            else AgentErrorCategoryEnum.INTERNAL_ERROR
        )
        code = (
            result.error.code
            if result.error is not None and result.error.code
            else f"handoff_upstream_{result.status.value}"
        )
        msg = (
            result.error.message
            if result.error is not None
            else f"Upstream step ended with non-completed status '{result.status.value}'"
        )
        return HandoffValidationResult(
            valid=False,
            error_category=cat,
            error_code=code,
            message=sanitize_agent_error_message(msg),
        )
    if _PROHIBITED_ACTION_TEXT_RE.search(result.summary or ""):
        return HandoffValidationResult(
            valid=False,
            error_category=AgentErrorCategoryEnum.UNAUTHORIZED_ACTION_REQUESTED,
            error_code="handoff_action_directive_blocked",
            message="Upstream specialist summary contained prohibited action directive",
        )
    scan_err = _scan_handoff_mapping(result.data, expected_tenant_id=expected_tenant_id)
    if scan_err is not None:
        cat, code, msg = scan_err
        return HandoffValidationResult(
            valid=False,
            error_category=cat,
            error_code=code,
            message=sanitize_agent_error_message(msg),
        )
    return HandoffValidationResult(valid=True)


def _derive_step_idempotency_key(base_key: Optional[str], step_index: int) -> Optional[str]:
    if base_key is None:
        return None
    suffix = f"-s{step_index}"
    if len(base_key) + len(suffix) <= 64 and _ASCII_ID_RE.fullmatch(base_key + suffix):
        return base_key + suffix
    digest = hashlib.sha256(f"{base_key}:{step_index}".encode("utf-8")).hexdigest()[:12]
    return f"hnd-{digest}-s{step_index}"


def _extract_safe_upstream_refs(result: AgentResultEnvelope) -> List[str]:
    raw_refs = result.data.get("evidence_refs_used")
    if not isinstance(raw_refs, list):
        return []
    safe: List[str] = []
    for ref in raw_refs[:128]:
        if is_safe_evidence_ref(ref) and _CANONICAL_EVIDENCE_REF_RE.fullmatch(ref):
            if ref not in safe:
                safe.append(ref)
    return safe


def _handoff_error_envelope(
    *,
    run_id: str,
    correlation_id: str,
    task_id: str,
    agent_id: str,
    task_type: str,
    tenant_id: str,
    status: AgentExecutionStatusEnum,
    category: AgentErrorCategoryEnum,
    code: str,
    message: str,
    attempts: int = 0,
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
            code=code[:64],
            message=sanitize_agent_error_message(message),
            retryable=False,
        ),
        attempts=attempts,
        advisory_only=True,
        action_authorization_granted=False,
    )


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
        self._ledger = (
            idempotency_ledger if idempotency_ledger is not None else IdempotencyLedger()
        )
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

    async def execute_chained_handoff(
        self,
        *,
        run_id: str,
        correlation_id: str,
        tenant_id: str,
        steps: Sequence[HandoffStepSpec],
        handoff_builder: Optional[
            Callable[[AgentResultEnvelope, HandoffStepSpec], Dict[str, Any]]
        ] = None,
        total_timeout_seconds: float = DEFAULT_CHAIN_TIMEOUT_SECONDS,
        idempotency_key: Optional[str] = None,
        upstream_validator: Optional[
            Callable[[AgentResultEnvelope, int], HandoffValidationResult]
        ] = None,
        downstream_payload_validator: Optional[
            Callable[[Dict[str, Any]], Optional[Tuple[AgentErrorCategoryEnum, str, str]]]
        ] = None,
        upstream_sanitizer: Optional[
            Callable[[AgentResultEnvelope, int], AgentResultEnvelope]
        ] = None,
    ) -> ChainedHandoffSummary:
        """
        Canonical single bounded chained-handoff scheduler (no dynamic or autonomous
        agent loops). Coordinates lifecycle, retries, timeouts, idempotency, and fail-closed
        upstream/downstream security validation — automatically delegating specialist-shaped
        outputs to Pranjal's `validate_upstream_result_for_handoff()` trust gate.
        """
        if not _ASCII_ID_RE.fullmatch(run_id) or not _ASCII_ID_RE.fullmatch(correlation_id):
            raise ValueError("run_id and correlation_id must be strict ASCII identifiers")
        if not steps:
            raise ValueError("Chained handoff requires at least one step")
        if len(steps) > MAX_HANDOFF_STEPS:
            raise ValueError(f"Chained handoff exceeds hard ceiling of {MAX_HANDOFF_STEPS} steps")
        if (
            isinstance(total_timeout_seconds, bool)
            or not isinstance(total_timeout_seconds, (int, float))
            or not math.isfinite(float(total_timeout_seconds))
            or float(total_timeout_seconds) <= MIN_AGENT_TIMEOUT_SECONDS_EXCLUSIVE
            or float(total_timeout_seconds) > MAX_CHAIN_TIMEOUT_SECONDS
        ):
            raise ValueError(
                f"total_timeout_seconds must be finite in (0.1, {MAX_CHAIN_TIMEOUT_SECONDS}]"
            )
        seen_task_ids: set[str] = set()
        seen_handoff_ids: set[str] = set()
        for step in steps:
            if step.task_id in seen_task_ids:
                raise ValueError(f"Duplicate task_id '{step.task_id}' rejected in chained handoff")
            seen_task_ids.add(step.task_id)
            if step.handoff_id is not None:
                if step.handoff_id in seen_handoff_ids:
                    raise ValueError(
                        f"Duplicate handoff_id '{step.handoff_id}' rejected in chained handoff"
                    )
                seen_handoff_ids.add(step.handoff_id)

        deadline = time.monotonic() + float(total_timeout_seconds)
        results: List[AgentResultEnvelope] = []
        completed = 0
        failed = 0
        deduped = 0
        prev_validated: Optional[AgentResultEnvelope] = None
        halted_at: Optional[int] = None
        halt_reason: Optional[str] = None
        skipped_ids: List[str] = []

        for idx, step in enumerate(steps):
            remaining = deadline - time.monotonic()
            if remaining <= MIN_AGENT_TIMEOUT_SECONDS_EXCLUSIVE:
                err_env = _handoff_error_envelope(
                    run_id=run_id,
                    correlation_id=correlation_id,
                    task_id=step.task_id,
                    agent_id=step.agent_id,
                    task_type=step.task_type,
                    tenant_id=tenant_id,
                    status=AgentExecutionStatusEnum.TIMEOUT,
                    category=AgentErrorCategoryEnum.TIMEOUT,
                    code="chain_timeout_budget_exhausted",
                    message="Chained handoff exhausted total timeout budget before step dispatch",
                )
                results.append(err_env)
                failed += 1
                halted_at = idx
                halt_reason = "chain_timeout_budget_exhausted"
                skipped_ids = [s.task_id for s in steps[idx + 1 :]]
                break

            # Construct downstream payload strictly from validated upstream output + step config
            if idx == 0 or prev_validated is None or handoff_builder is None:
                candidate_payload: Dict[str, Any] = dict(step.base_payload)
            else:
                try:
                    built = handoff_builder(prev_validated, step)
                except Exception as exc:
                    err_env = _handoff_error_envelope(
                        run_id=run_id,
                        correlation_id=correlation_id,
                        task_id=step.task_id,
                        agent_id=step.agent_id,
                        task_type=step.task_type,
                        tenant_id=tenant_id,
                        status=AgentExecutionStatusEnum.FAILED,
                        category=AgentErrorCategoryEnum.INVALID_INPUT,
                        code="handoff_builder_failed",
                        message=f"Handoff payload builder failed: {type(exc).__name__}",
                    )
                    results.append(err_env)
                    failed += 1
                    halted_at = idx
                    halt_reason = "handoff_builder_failed"
                    skipped_ids = [s.task_id for s in steps[idx + 1 :]]
                    break
                if not isinstance(built, dict):
                    err_env = _handoff_error_envelope(
                        run_id=run_id,
                        correlation_id=correlation_id,
                        task_id=step.task_id,
                        agent_id=step.agent_id,
                        task_type=step.task_type,
                        tenant_id=tenant_id,
                        status=AgentExecutionStatusEnum.FAILED,
                        category=AgentErrorCategoryEnum.INVALID_INPUT,
                        code="handoff_builder_invalid_type",
                        message="Handoff payload builder must return a dict",
                    )
                    results.append(err_env)
                    failed += 1
                    halted_at = idx
                    halt_reason = "handoff_builder_invalid_type"
                    skipped_ids = [s.task_id for s in steps[idx + 1 :]]
                    break
                candidate_payload = built

            # Fail-closed validation of outbound step payload before constructing envelope
            payload_err = _scan_handoff_mapping(
                candidate_payload, expected_tenant_id=tenant_id
            )
            if payload_err is None and downstream_payload_validator is not None:
                payload_err = downstream_payload_validator(candidate_payload)
            if payload_err is not None:
                cat, code, msg = payload_err
                err_env = _handoff_error_envelope(
                    run_id=run_id,
                    correlation_id=correlation_id,
                    task_id=step.task_id,
                    agent_id=step.agent_id,
                    task_type=step.task_type,
                    tenant_id=tenant_id,
                    status=AgentExecutionStatusEnum.FAILED,
                    category=cat,
                    code=code,
                    message=msg,
                )
                results.append(err_env)
                failed += 1
                halted_at = idx
                halt_reason = code
                skipped_ids = [s.task_id for s in steps[idx + 1 :]]
                break

            # Propagate only verified canonical evidence refs from validated upstream
            merged_refs: List[str] = []
            for ref in step.available_evidence_refs:
                if ref not in merged_refs:
                    merged_refs.append(ref)
            if prev_validated is not None:
                for ref in _extract_safe_upstream_refs(prev_validated):
                    if ref not in merged_refs:
                        merged_refs.append(ref)
            merged_refs = merged_refs[:128]

            step_timeout = min(float(step.timeout_seconds), remaining)
            step_idem = (
                step.idempotency_key
                if step.idempotency_key is not None
                else _derive_step_idempotency_key(idempotency_key, idx)
            )
            try:
                envelope = AgentTaskEnvelope(
                    run_id=run_id,
                    correlation_id=correlation_id,
                    task_id=step.task_id,
                    agent_id=step.agent_id,
                    task_type=step.task_type,
                    tenant_id=tenant_id,
                    idempotency_key=step_idem,
                    payload=candidate_payload,
                    available_evidence_refs=merged_refs,
                    limits=AgentExecutionLimits(
                        timeout_seconds=step_timeout,
                        max_retries=step.max_retries,
                    ),
                )
            except Exception as exc:
                err_env = _handoff_error_envelope(
                    run_id=run_id,
                    correlation_id=correlation_id,
                    task_id=step.task_id,
                    agent_id=step.agent_id,
                    task_type=step.task_type,
                    tenant_id=tenant_id,
                    status=AgentExecutionStatusEnum.FAILED,
                    category=AgentErrorCategoryEnum.INVALID_INPUT,
                    code="handoff_envelope_invalid",
                    message=f"Handoff envelope rejected: {type(exc).__name__}",
                )
                results.append(err_env)
                failed += 1
                halted_at = idx
                halt_reason = "handoff_envelope_invalid"
                skipped_ids = [s.task_id for s in steps[idx + 1 :]]
                break

            res = await self.dispatch_task(envelope)
            if res.deduplicated:
                deduped += 1

            # Mandatory fail-closed validation of upstream output before ANY downstream handoff
            verdict = validate_handoff_result(
                res,
                expected_run_id=run_id,
                expected_correlation_id=correlation_id,
                expected_tenant_id=tenant_id,
                expected_task_id=step.task_id,
                expected_agent_id=step.agent_id,
            )
            if verdict.valid:
                if upstream_validator is not None:
                    verdict = upstream_validator(res, idx)
                elif isinstance(res.data, Mapping) and any(
                    k in res.data
                    for k in (
                        "specialist_status",
                        "mitre_context",
                        "ioc_findings",
                        "suspected_behaviors",
                        "observed_events",
                    )
                ):
                    # Delegate specialist-shaped payloads to Pranjal's authoritative trust gate
                    from app.agents.contracts import SpecialistAgentIdEnum as _SpId
                    from app.agents.specialists.contracts import (
                        InvestigationSecurityContext as _SpCtx,
                        SpecialistAgentIdEnum as _PrSpId,
                    )
                    from app.agents.specialists.handoff_security import (
                        validate_upstream_result_for_handoff as _pr_validate,
                    )

                    if step.agent_id in {e.value for e in _SpId}:
                        pr_verdict = _pr_validate(
                            res,
                            security_context=_SpCtx(
                                tenant_id=tenant_id,
                                actor_id="orchestrator-gate",
                                actor_role="analyst",
                            ),
                            expected_run_id=run_id,
                            expected_correlation_id=correlation_id,
                            expected_task_id=step.task_id,
                            expected_agent_id=_PrSpId(step.agent_id),
                        )
                        if not pr_verdict.valid:
                            verdict = HandoffValidationResult(
                                valid=False,
                                error_category=pr_verdict.error_category
                                or AgentErrorCategoryEnum.INVALID_OUTPUT,
                                error_code=(
                                    pr_verdict.violation_codes[0]
                                    if pr_verdict.violation_codes
                                    else "specialist_handoff_rejected"
                                ),
                                message=pr_verdict.error_message
                                or "Specialist output failed canonical handoff trust gate",
                            )
            if not verdict.valid:
                clean_failure = (
                    res
                    if (
                        isinstance(res, AgentResultEnvelope)
                        and res.status != AgentExecutionStatusEnum.COMPLETED
                        and res.advisory_only is True
                        and res.action_authorization_granted is False
                        and res.tenant_id == tenant_id
                    )
                    else _handoff_error_envelope(
                        run_id=run_id,
                        correlation_id=correlation_id,
                        task_id=step.task_id,
                        agent_id=step.agent_id,
                        task_type=step.task_type,
                        tenant_id=tenant_id,
                        status=AgentExecutionStatusEnum.FAILED,
                        category=verdict.error_category
                        or AgentErrorCategoryEnum.INVALID_OUTPUT,
                        code=verdict.error_code or "handoff_output_rejected",
                        message=verdict.message
                        or "Upstream specialist output rejected by handoff gate",
                        attempts=res.attempts if isinstance(res, AgentResultEnvelope) else 1,
                    )
                )
                results.append(clean_failure)
                failed += 1
                halted_at = idx
                halt_reason = verdict.error_code or "handoff_output_rejected"
                skipped_ids = [s.task_id for s in steps[idx + 1 :]]
                break

            results.append(res)
            completed += 1
            prev_validated = (
                upstream_sanitizer(res, idx) if upstream_sanitizer is not None else res
            )

        if completed == len(steps) and failed == 0:
            agg_status = AgentExecutionStatusEnum.COMPLETED
        elif completed > 0:
            agg_status = AgentExecutionStatusEnum.PARTIAL_FAILURE
        elif results and results[-1].status == AgentExecutionStatusEnum.TIMEOUT:
            agg_status = AgentExecutionStatusEnum.TIMEOUT
        elif results and results[-1].status == AgentExecutionStatusEnum.UNAVAILABLE:
            agg_status = AgentExecutionStatusEnum.UNAVAILABLE
        else:
            agg_status = AgentExecutionStatusEnum.FAILED

        return ChainedHandoffSummary(
            run_id=run_id,
            correlation_id=correlation_id,
            tenant_id=tenant_id,
            status=agg_status,
            total_steps=len(steps),
            executed_steps=len(results),
            completed_tasks=completed,
            failed_tasks=failed,
            deduplicated_tasks=deduped,
            halted_at_step_index=halted_at,
            halt_reason=halt_reason,
            skipped_task_ids=skipped_ids,
            results=results,
            advisory_only=True,
            action_authorization_granted=False,
        )


__all__ = [
    "AgentCommunicationBroker",
    "ChainedHandoffSummary",
    "DEFAULT_CHAIN_TIMEOUT_SECONDS",
    "HandoffStepSpec",
    "HandoffValidationResult",
    "IdempotencyLedger",
    "InvestigationRunSummary",
    "MAX_CHAIN_TIMEOUT_SECONDS",
    "MAX_HANDOFF_STEPS",
    "RETRYABLE_ERROR_CATEGORIES",
    "validate_handoff_result",
]
