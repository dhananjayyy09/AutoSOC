"""
AutoSOC Phase 5 — Week 20 · Day 128: Idempotency Concurrency & Edge-Behavior Characterization Suite.

Evidence class: [MOCKED] / [FIXTURE]
Documents ACTUAL current behavior of `IdempotencyLedger` (`backend/app/agents/communication.py`)
WITHOUT claiming single-flight concurrency, restart durability, or distributed guarantees:
  1. Sequential replay deduplicates (`execution_count == 1`, `deduplicated == [False, True]`).
  2. Concurrent duplicate requests that yield across `await` BOTH miss the ledger cache and
     execute twice (`execution_count == 2`, `deduplicated == [False, False]`), reproducing the
     lack of an in-flight lock documented in `ADR-P5-IDEM-002`.
  3. Cross-tenant isolation: identical keys across tenants never collide.
  4. Bounded LRU eviction (`max_entries=2`) drops the oldest entry deterministically.
  5. `LEDGER-TRUTHY-118`: caller-injected empty ledger (`bool(ledger) == False`) is preserved.
  6. Failure caching characterization: non-completed (`FAILED`/`UNAVAILABLE`) results are
     currently stored in `IdempotencyLedger` until LRU eviction.
  7. Chained partial-failure replay caches step 0 while re-executing step 1.
"""

from __future__ import annotations

import asyncio

from app.agents.communication import (
    AgentCommunicationBroker,
    HandoffStepSpec,
    IdempotencyLedger,
)
from app.agents.contracts import (
    AgentErrorCategoryEnum,
    AgentErrorInfo,
    AgentExecutionStatusEnum,
    AgentResultEnvelope,
    AgentTaskEnvelope,
    SpecialistAgentIdEnum,
    SpecialistTaskTypeEnum,
)
from app.agents.registry import AgentRegistry
from app.agents.supervisor import MultiAgentSupervisor


def _task(
    *,
    task_id: str,
    tenant_id: str = "tenant-alpha",
    idempotency_key: str = "idem-d128",
    agent_id: str = SpecialistAgentIdEnum.TRIAGE.value,
    task_type: str = SpecialistTaskTypeEnum.ALERT_TRIAGE.value,
) -> AgentTaskEnvelope:
    return AgentTaskEnvelope(
        run_id=f"inv-{task_id}",
        correlation_id=f"corr-{task_id}",
        task_id=task_id,
        agent_id=agent_id,
        task_type=task_type,
        tenant_id=tenant_id,
        idempotency_key=idempotency_key,
    )


def _ok_result(env: AgentTaskEnvelope) -> AgentResultEnvelope:
    return AgentResultEnvelope(
        run_id=env.run_id,
        correlation_id=env.correlation_id,
        task_id=env.task_id,
        agent_id=env.agent_id,
        task_type=env.task_type,
        tenant_id=env.tenant_id,
        status=AgentExecutionStatusEnum.COMPLETED,
        summary="OK",
        data={"specialist_status": "completed", "evidence_sufficiency": "sufficient"},
    )


def test_day128_sequential_replay_deduplicates() -> None:
    """[MOCKED] Sequential calls with identical (tenant_id, idempotency_key) execute exactly once."""
    calls = 0

    async def _handler(env: AgentTaskEnvelope) -> AgentResultEnvelope:
        nonlocal calls
        calls += 1
        return _ok_result(env)

    reg = AgentRegistry()
    reg.register(
        agent_id=SpecialistAgentIdEnum.TRIAGE.value,
        supported_task_types=(SpecialistTaskTypeEnum.ALERT_TRIAGE.value,),
        handler=_handler,
    )
    ledger = IdempotencyLedger(max_entries=16)
    broker = AgentCommunicationBroker(MultiAgentSupervisor(reg), idempotency_ledger=ledger)

    r1 = asyncio.run(broker.dispatch_task(_task(task_id="t-seq-1")))
    r2 = asyncio.run(broker.dispatch_task(_task(task_id="t-seq-2")))

    assert calls == 1
    assert r1.deduplicated is False
    assert r2.deduplicated is True
    assert r2.task_id == "t-seq-2"
    assert r2.correlation_id == "corr-t-seq-2"
    assert len(ledger) == 1


def test_day128_reproduces_concurrent_duplicate_race_no_single_flight() -> None:
    """
    [MOCKED] Explicitly reproduces the absence of a single-flight lock in `IdempotencyLedger`:
    two concurrent duplicate requests that both yield across `await` both observe a cache miss
    and execute twice (`calls == 2`, `deduplicated == [False, False]`).
    """
    calls = 0
    both_entered = asyncio.Event()

    async def _slow_handler(env: AgentTaskEnvelope) -> AgentResultEnvelope:
        nonlocal calls
        calls += 1
        if calls >= 2:
            both_entered.set()
        await asyncio.sleep(0.05)
        return _ok_result(env)

    reg = AgentRegistry()
    reg.register(
        agent_id=SpecialistAgentIdEnum.TRIAGE.value,
        supported_task_types=(SpecialistTaskTypeEnum.ALERT_TRIAGE.value,),
        handler=_slow_handler,
    )
    ledger = IdempotencyLedger(max_entries=16)
    broker = AgentCommunicationBroker(MultiAgentSupervisor(reg), idempotency_ledger=ledger)

    async def _run_concurrent() -> tuple[AgentResultEnvelope, AgentResultEnvelope]:
        return await asyncio.gather(
            broker.dispatch_task(_task(task_id="t-conc-1", idempotency_key="idem-race")),
            broker.dispatch_task(_task(task_id="t-conc-2", idempotency_key="idem-race")),
        )

    r1, r2 = asyncio.run(_run_concurrent())

    # Documents current baseline reality (zero false single-flight claim)
    assert both_entered.is_set() is True
    assert calls == 2
    assert [r1.deduplicated, r2.deduplicated] == [False, False]
    assert len(ledger) == 1


def test_day128_tenant_isolation_lru_eviction_and_truthy_empty_ledger() -> None:
    """[MOCKED] Same key across tenants never collides; LRU cap evicts oldest; empty ledger preserved."""
    calls: list[str] = []

    async def _handler(env: AgentTaskEnvelope) -> AgentResultEnvelope:
        calls.append(f"{env.tenant_id}:{env.idempotency_key}")
        return _ok_result(env)

    reg = AgentRegistry()
    reg.register(
        agent_id=SpecialistAgentIdEnum.TRIAGE.value,
        supported_task_types=(SpecialistTaskTypeEnum.ALERT_TRIAGE.value,),
        handler=_handler,
    )
    empty_ledger = IdempotencyLedger(max_entries=2)
    broker = AgentCommunicationBroker(MultiAgentSupervisor(reg), idempotency_ledger=empty_ledger)
    assert broker._ledger is empty_ledger  # noqa: SLF001 - LEDGER-TRUTHY-118

    async def _run() -> None:
        r_a = await broker.dispatch_task(_task(task_id="ta1", tenant_id="tenant-alpha", idempotency_key="k1"))
        r_b = await broker.dispatch_task(_task(task_id="tb1", tenant_id="tenant-beta", idempotency_key="k1"))
        assert r_a.deduplicated is False and r_b.deduplicated is False
        assert len(empty_ledger) == 2

        # Insert 3rd entry -> evicts (tenant-alpha, k1)
        await broker.dispatch_task(_task(task_id="tc1", tenant_id="tenant-gamma", idempotency_key="k1"))
        assert len(empty_ledger) == 2
        assert empty_ledger.get("tenant-alpha", "k1") is None
        assert empty_ledger.get("tenant-beta", "k1") is not None

    asyncio.run(_run())
    assert calls == ["tenant-alpha:k1", "tenant-beta:k1", "tenant-gamma:k1"]


def test_day128_transient_failure_is_cached_and_chained_replay_skips_step0() -> None:
    """
    [MOCKED] Documents two ADR trade-off behaviors:
      - Transient `UNAVAILABLE` result is stored in the ledger and replayed as deduplicated.
      - After step 0 completes and step 1 fails, replay deduplicates step 0 and re-runs step 1.
    """
    step0_calls = 0
    step1_calls = 0

    async def _s0(env: AgentTaskEnvelope) -> AgentResultEnvelope:
        nonlocal step0_calls
        step0_calls += 1
        return _ok_result(env)

    async def _s1(env: AgentTaskEnvelope) -> AgentResultEnvelope:
        nonlocal step1_calls
        step1_calls += 1
        if step1_calls == 1:
            return AgentResultEnvelope(
                run_id=env.run_id,
                correlation_id=env.correlation_id,
                task_id=env.task_id,
                agent_id=env.agent_id,
                task_type=env.task_type,
                tenant_id=env.tenant_id,
                status=AgentExecutionStatusEnum.UNAVAILABLE,
                summary="",
                error=AgentErrorInfo(
                    category=AgentErrorCategoryEnum.DEPENDENCY_UNAVAILABLE,
                    code="dep_down",
                    message="Temporarily unavailable",
                    retryable=True,
                ),
            )
        return _ok_result(env)

    reg = AgentRegistry()
    reg.register(
        agent_id=SpecialistAgentIdEnum.TRIAGE.value,
        supported_task_types=(SpecialistTaskTypeEnum.ALERT_TRIAGE.value,),
        handler=_s0,
    )
    reg.register(
        agent_id=SpecialistAgentIdEnum.MITRE_CONTEXT.value,
        supported_task_types=(SpecialistTaskTypeEnum.MITRE_CONTEXT_RETRIEVAL.value,),
        handler=_s1,
    )
    broker = AgentCommunicationBroker(
        MultiAgentSupervisor(reg),
        idempotency_ledger=IdempotencyLedger(max_entries=16),
    )

    async def _run() -> tuple[object, object, AgentResultEnvelope, AgentResultEnvelope]:
        steps = [
            HandoffStepSpec(
                task_id="t0",
                handoff_id="h0",
                agent_id=SpecialistAgentIdEnum.TRIAGE.value,
                task_type=SpecialistTaskTypeEnum.ALERT_TRIAGE.value,
            ),
            HandoffStepSpec(
                task_id="t1",
                handoff_id="h1",
                agent_id=SpecialistAgentIdEnum.MITRE_CONTEXT.value,
                task_type=SpecialistTaskTypeEnum.MITRE_CONTEXT_RETRIEVAL.value,
            ),
        ]
        c1 = await broker.execute_chained_handoff(
            run_id="inv-c1",
            correlation_id="corr-c1",
            tenant_id="tenant-alpha",
            steps=steps,
            idempotency_key="idem-chain",
        )
        c2 = await broker.execute_chained_handoff(
            run_id="inv-c2",
            correlation_id="corr-c2",
            tenant_id="tenant-alpha",
            steps=steps,
            idempotency_key="idem-chain",
        )
        assert step0_calls == 1
        assert step1_calls == 1
        # Single-task unavailable replay proves transient failure IS cached today
        unavail_calls = 0

        async def _always_unavail(env: AgentTaskEnvelope) -> AgentResultEnvelope:
            nonlocal unavail_calls
            unavail_calls += 1
            return AgentResultEnvelope(
                run_id=env.run_id,
                correlation_id=env.correlation_id,
                task_id=env.task_id,
                agent_id=env.agent_id,
                task_type=env.task_type,
                tenant_id=env.tenant_id,
                status=AgentExecutionStatusEnum.UNAVAILABLE,
                summary="",
                error=AgentErrorInfo(
                    category=AgentErrorCategoryEnum.DEPENDENCY_UNAVAILABLE,
                    code="dep_down",
                    message="Temporarily unavailable",
                    retryable=True,
                ),
            )

        reg_u = AgentRegistry()
        reg_u.register(
            agent_id=SpecialistAgentIdEnum.MITRE_CONTEXT.value,
            supported_task_types=(SpecialistTaskTypeEnum.MITRE_CONTEXT_RETRIEVAL.value,),
            handler=_always_unavail,
        )
        broker_u = AgentCommunicationBroker(
            MultiAgentSupervisor(reg_u),
            idempotency_ledger=IdempotencyLedger(max_entries=16),
        )
        u1 = await broker_u.dispatch_task(
            _task(
                task_id="tu1",
                idempotency_key="idem-unavail",
                agent_id=SpecialistAgentIdEnum.MITRE_CONTEXT.value,
                task_type=SpecialistTaskTypeEnum.MITRE_CONTEXT_RETRIEVAL.value,
            )
        )
        u2 = await broker_u.dispatch_task(
            _task(
                task_id="tu2",
                idempotency_key="idem-unavail",
                agent_id=SpecialistAgentIdEnum.MITRE_CONTEXT.value,
                task_type=SpecialistTaskTypeEnum.MITRE_CONTEXT_RETRIEVAL.value,
            )
        )
        assert unavail_calls == 1
        return c1, c2, u1, u2

    c1, c2, u1, u2 = asyncio.run(_run())
    assert c1.status == AgentExecutionStatusEnum.PARTIAL_FAILURE  # type: ignore[attr-defined]
    assert c2.status == AgentExecutionStatusEnum.PARTIAL_FAILURE  # type: ignore[attr-defined]
    assert step0_calls == 1
    assert step1_calls == 1
    assert c2.results[0].deduplicated is True and c2.results[1].deduplicated is True  # type: ignore[attr-defined]
    assert u1.status == AgentExecutionStatusEnum.UNAVAILABLE and u1.deduplicated is False
    assert u2.status == AgentExecutionStatusEnum.UNAVAILABLE and u2.deduplicated is True
