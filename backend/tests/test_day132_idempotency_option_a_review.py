"""
AutoSOC — Phase 5 Week 20 Day 132: Idempotency `ADR-P5-IDEM-002` Option A Adversarial Review Tests

Owner:   Pranjal (Cybersecurity Pipeline, Specialist Agents, TI, IOC, MITRE & Adversarial QA)
Branch:  feature/pranjal/day131-133
Base:    develop @ 774aece3d874cc7bd4d5598b4922999f67ac3e2e

Evidence Classification: [MOCKED] / [STATIC]

IMPORTANT — APPROVAL GATE:
  - Option A, Option B1 (Redis), and Option B2 (PostgreSQL Migration 015+) are NOT implemented.
  - Zero edits were made to `backend/app/agents/communication.py`, Redis, or SQL migrations.
  - These tests empirically characterize concrete cross-tenant, collision, aliasing, cancellation,
    and retry-state risks that ANY future approved Option A implementation MUST close.
"""

from __future__ import annotations

import asyncio

from app.agents.communication import (
    AgentCommunicationBroker,
    IdempotencyLedger,
    _derive_step_idempotency_key,
)
from app.agents.contracts import (
    AgentExecutionStatusEnum,
    AgentResultEnvelope,
    AgentTaskEnvelope,
    SpecialistAgentIdEnum,
    SpecialistTaskTypeEnum,
)
from app.agents.registry import AgentRegistry
from app.agents.supervisor import MultiAgentSupervisor


def _envelope(
    *,
    task_id: str,
    tenant_id: str = "tenant-alpha",
    idempotency_key: str = "idem-p132",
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


def _ok(env: AgentTaskEnvelope) -> AgentResultEnvelope:
    return AgentResultEnvelope(
        run_id=env.run_id,
        correlation_id=env.correlation_id,
        task_id=env.task_id,
        agent_id=env.agent_id,
        task_type=env.task_type,
        tenant_id=env.tenant_id,
        status=AgentExecutionStatusEnum.COMPLETED,
        summary=f"Handled by {env.agent_id}",
        data={"specialist_status": "completed", "evidence_sufficiency": "sufficient", "nested": {"tag": "orig"}},
    )


def test_day132_idem_risk_same_tenant_key_reused_across_different_agent_and_task() -> None:
    """
    [MOCKED] `IDEM-OPT-A-01`: `(tenant_id, idempotency_key)` omits request fingerprint, so
    reusing key `k-mismatch` for a different specialist/task silently returns the prior
    specialist's cached envelope as `deduplicated=True`.
    """
    reg = AgentRegistry()

    async def _handler(env: AgentTaskEnvelope) -> AgentResultEnvelope:
        return _ok(env)

    reg.register(
        agent_id=SpecialistAgentIdEnum.TRIAGE.value,
        supported_task_types=(SpecialistTaskTypeEnum.ALERT_TRIAGE.value,),
        handler=_handler,
    )
    reg.register(
        agent_id=SpecialistAgentIdEnum.MITRE_CONTEXT.value,
        supported_task_types=(SpecialistTaskTypeEnum.MITRE_CONTEXT_RETRIEVAL.value,),
        handler=_handler,
    )
    broker = AgentCommunicationBroker(
        MultiAgentSupervisor(reg), idempotency_ledger=IdempotencyLedger(max_entries=16)
    )

    r1 = asyncio.run(
        broker.dispatch_task(
            _envelope(
                task_id="t-m1",
                idempotency_key="k-mismatch",
                agent_id=SpecialistAgentIdEnum.TRIAGE.value,
                task_type=SpecialistTaskTypeEnum.ALERT_TRIAGE.value,
            )
        )
    )
    r2 = asyncio.run(
        broker.dispatch_task(
            _envelope(
                task_id="t-m2",
                idempotency_key="k-mismatch",
                agent_id=SpecialistAgentIdEnum.MITRE_CONTEXT.value,
                task_type=SpecialistTaskTypeEnum.MITRE_CONTEXT_RETRIEVAL.value,
            )
        )
    )
    assert r1.agent_id == SpecialistAgentIdEnum.TRIAGE.value
    # Documents cross-agent replay risk Option A must prevent via request fingerprinting
    assert r2.deduplicated is True
    assert r2.agent_id == SpecialistAgentIdEnum.TRIAGE.value


def test_day132_idem_risk_cross_tenant_global_lru_eviction() -> None:
    """
    [MOCKED] `IDEM-OPT-A-02`: Single global `OrderedDict` LRU lets Tenant B evict Tenant A's
    completed entry without any per-tenant quota boundary.
    """
    ledger = IdempotencyLedger(max_entries=2)
    env_a = _envelope(task_id="t-a", tenant_id="tenant-alpha", idempotency_key="ka")
    env_b1 = _envelope(task_id="t-b1", tenant_id="tenant-beta", idempotency_key="kb1")
    env_b2 = _envelope(task_id="t-b2", tenant_id="tenant-beta", idempotency_key="kb2")

    ledger.put("tenant-alpha", "ka", _ok(env_a))
    ledger.put("tenant-beta", "kb1", _ok(env_b1))
    ledger.put("tenant-beta", "kb2", _ok(env_b2))

    # Tenant B alone pushed Tenant A out of the shared LRU
    assert ledger.get("tenant-alpha", "ka") is None
    assert ledger.get("tenant-beta", "kb1") is not None
    assert ledger.get("tenant-beta", "kb2") is not None


def test_day132_idem_risk_shallow_copy_allows_cached_data_mutation() -> None:
    """
    [MOCKED] `IDEM-OPT-A-04`: `model_copy(update=...)` shares `.data` dict objects across the
    ledger and callers; mutating `.data['nested']` corrupts subsequent deduplicated replays.
    """
    reg = AgentRegistry()

    async def _handler(env: AgentTaskEnvelope) -> AgentResultEnvelope:
        return _ok(env)

    reg.register(
        agent_id=SpecialistAgentIdEnum.TRIAGE.value,
        supported_task_types=(SpecialistTaskTypeEnum.ALERT_TRIAGE.value,),
        handler=_handler,
    )
    broker = AgentCommunicationBroker(
        MultiAgentSupervisor(reg), idempotency_ledger=IdempotencyLedger(max_entries=16)
    )
    r1 = asyncio.run(broker.dispatch_task(_envelope(task_id="t-sh1", idempotency_key="k-shallow")))
    r1.data["nested"]["tag"] = "mutated_by_caller"
    r2 = asyncio.run(broker.dispatch_task(_envelope(task_id="t-sh2", idempotency_key="k-shallow")))
    assert r2.deduplicated is True
    # Demonstrates shallow-copy aliasing risk Option A must fix with deep copy / immutability
    assert r2.data["nested"]["tag"] == "mutated_by_caller"


def test_day132_idem_risk_step_key_namespace_collision() -> None:
    """
    [STATIC] `IDEM-OPT-A-06`: Chained step-key derivation `{base_key}-s0` collides verbatim
    with a standalone `dispatch_task()` using literal `idempotency_key="foo-s0"`.
    """
    assert _derive_step_idempotency_key("foo", 0) == "foo-s0"


def test_day132_idem_risk_leader_cancellation_propagates_cleanly_without_caching() -> None:
    """
    [MOCKED] `IDEM-OPT-A-05` baseline check: cancelling an in-flight call today raises
    `CancelledError` cleanly and does NOT store a partial entry in `IdempotencyLedger`.
    Future Option A must preserve this property while shielding followers from each other.
    """
    started = asyncio.Event()

    async def _blocking_handler(env: AgentTaskEnvelope) -> AgentResultEnvelope:
        started.set()
        await asyncio.sleep(5.0)
        return _ok(env)

    reg = AgentRegistry()
    reg.register(
        agent_id=SpecialistAgentIdEnum.TRIAGE.value,
        supported_task_types=(SpecialistTaskTypeEnum.ALERT_TRIAGE.value,),
        handler=_blocking_handler,
    )
    ledger = IdempotencyLedger(max_entries=16)
    broker = AgentCommunicationBroker(MultiAgentSupervisor(reg), idempotency_ledger=ledger)

    async def _run() -> None:
        task = asyncio.create_task(
            broker.dispatch_task(_envelope(task_id="t-can", idempotency_key="k-cancel"))
        )
        await started.wait()
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
        assert ledger.get("tenant-alpha", "k-cancel") is None

    asyncio.run(_run())
