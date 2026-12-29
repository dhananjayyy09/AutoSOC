"""
AutoSOC Phase 5 — Day 122 Backend Adversarial & Regression Hardening Suite.

Evidence class: [STATIC] / [MOCKED] / [FIXTURE]
Covers all 12 Day 122 adversarial vectors + canonical scheduler ownership + `LEDGER-TRUTHY-118`.
Zero modifications to Pranjal's specialist modules or Shreyash's frontend features.
"""

from __future__ import annotations

import ast
import asyncio
from pathlib import Path
from typing import Any, List

from pydantic import ValidationError
import pytest

from app.agents.communication import (
    AgentCommunicationBroker,
    HandoffStepSpec,
    IdempotencyLedger,
    validate_handoff_result,
)
from app.agents.contracts import (
    AgentErrorCategoryEnum,
    AgentErrorInfo,
    AgentExecutionLimits,
    AgentExecutionStatusEnum,
    AgentResultEnvelope,
    AgentTaskEnvelope,
    SpecialistAgentIdEnum,
    SpecialistTaskTypeEnum,
    sanitize_agent_error_message,
)
from app.agents.http_contracts import (
    InvestigationCreateRequestDTO,
    flatten_agent_result_envelope,
)
from app.agents.integration import (
    build_integrated_specialist_broker,
    build_security_context_from_principal,
)
from app.agents.registry import AgentRegistry
from app.agents.specialists import (
    SpecialistAgentIdEnum as PrSpId,
    SpecialistHandoffStep,
    SpecialistTaskTypeEnum as PrTaskType,
    execute_validated_specialist_chain,
)
from app.agents.supervisor import MultiAgentSupervisor
from app.auth.rbac import AuthenticatedPrincipal, AuthRoleEnum


def _principal(
    role: AuthRoleEnum = AuthRoleEnum.ANALYST,
    tenant_id: str | None = "tenant-alpha",
    *,
    is_active: bool = True,
) -> AuthenticatedPrincipal:
    return AuthenticatedPrincipal(
        user_id="usr-d122",
        username="d122_user",
        role=role,
        tenant_id=tenant_id,
        is_active=is_active,
    )


def _synthetic_secrets() -> List[tuple[str, str]]:
    """Construct synthetic secret shapes dynamically so scanners never flag literal tokens."""
    return [
        ("openai_like", "sk-" + "D122Synth" + "Token0123456789"),
        ("github_pat", "ghp_" + "A1B2C3D4" + "E5F6G7H8I9J0K1L2"),
        ("aws_key", "AKIA" + "01234567" + "89ABCDEF"),
        ("slack_bot", "-".join(["xoxb", "111222333", "444555666", "D122SynthBot"])),
        ("bearer_hdr", "Bearer " + "d122.synth.tokenvalue99"),
        ("kv_secret", "api_key=" + "d122_synth_secret_val"),
        ("jwt_like", ".".join(["eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiJkMTIyIn0", "sigValue123456"])),
        ("pem_marker", "-----BEGIN " + "PRIVATE KEY----- abcdef"),
    ]


def test_day122_static_single_canonical_scheduler_ownership() -> None:
    """[STATIC] Confirm zero secondary chain schedulers exist in DJ agents/API modules."""
    backend_root = Path(__file__).resolve().parents[1]
    agents_dir = backend_root / "app" / "agents"
    api_agents = backend_root / "app" / "api" / "v1" / "endpoints" / "agents.py"

    scheduler_defs: List[str] = []
    for py_file in [*agents_dir.glob("*.py"), api_agents]:
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if node.name == "execute_chained_handoff":
                    scheduler_defs.append(f"{py_file.name}:{node.name}")
    assert scheduler_defs == ["communication.py:execute_chained_handoff"]

    # Confirm endpoints/agents.py delegates exclusively via execute_chained_handoff
    ep_text = api_agents.read_text(encoding="utf-8")
    assert "execute_chained_handoff(" in ep_text
    assert "execute_validated_specialist_chain(" not in ep_text
    assert "specialist.execute(" not in ep_text


def test_day122_cross_tenant_and_actor_role_substitution_blocked() -> None:
    """[FIXTURE] Block tenant & role override attempts at principal, envelope, and handoff layers."""
    for bad_role in (AuthRoleEnum.READ_ONLY, AuthRoleEnum.SERVICE, AuthRoleEnum.AGENT):
        with pytest.raises(ValueError):
            build_security_context_from_principal(_principal(bad_role, "tenant-alpha"))
    with pytest.raises(ValueError):
        build_security_context_from_principal(_principal(AuthRoleEnum.ADMIN, None))
    with pytest.raises(ValueError):
        build_security_context_from_principal(_principal(AuthRoleEnum.ANALYST, "tenant-alpha", is_active=False))

    with pytest.raises(ValidationError):
        AgentTaskEnvelope(
            run_id="inv-t1",
            correlation_id="corr-t1",
            task_id="task-t1",
            agent_id=SpecialistAgentIdEnum.TRIAGE.value,
            task_type=SpecialistTaskTypeEnum.ALERT_TRIAGE.value,
            tenant_id="tenant-alpha",
            payload={"tenant_id": "tenant-beta"},
        )

    for override_key, override_val in (
        ("actor_role", "admin"),
        ("actor_id", "usr-root"),
        ("security_context", {"tenant_id": "tenant-beta"}),
        ("allow_live_ti_lookups", True),
        ("tenant_override", "tenant-beta"),
        ("requested_tenant_id", "tenant-beta"),
    ):
        with pytest.raises(ValidationError):
            InvestigationCreateRequestDTO(
                title="Override probe",
                summary="Attempt context override",
                target_agents=[SpecialistAgentIdEnum.TRIAGE],
                payload={"nested": {override_key: override_val}},
            )

    ctx = build_security_context_from_principal(_principal(AuthRoleEnum.ANALYST, "tenant-alpha"))
    broker = build_integrated_specialist_broker(security_context=ctx)
    # Cross-tenant result returned to validate_handoff_result fails closed
    spoof = AgentResultEnvelope(
        run_id="inv-t2",
        correlation_id="corr-t2",
        task_id="task-t2",
        agent_id=SpecialistAgentIdEnum.TRIAGE.value,
        task_type=SpecialistTaskTypeEnum.ALERT_TRIAGE.value,
        tenant_id="tenant-beta",
        status=AgentExecutionStatusEnum.COMPLETED,
        summary="Spoofed tenant",
        data={},
    )
    verdict = validate_handoff_result(
        spoof,
        expected_run_id="inv-t2",
        expected_correlation_id="corr-t2",
        expected_tenant_id="tenant-alpha",
        expected_task_id="task-t2",
        expected_agent_id=SpecialistAgentIdEnum.TRIAGE.value,
    )
    assert verdict.valid is False
    assert verdict.error_category == AgentErrorCategoryEnum.TENANT_ISOLATION_VIOLATION
    # Verify broker delegates cleanly via execute_validated_specialist_chain
    rep = asyncio.run(
        execute_validated_specialist_chain(
            broker,
            security_context=ctx,
            run_id="inv-t3",
            correlation_id="corr-t3",
            steps=[
                SpecialistHandoffStep(
                    handoff_id="h-t3",
                    task_id="t-t3",
                    agent_id=PrSpId.MITRE_CONTEXT,
                    task_type=PrTaskType.MITRE_CONTEXT_RETRIEVAL,
                    base_payload={"technique_ids": ["T1059.001"]},
                )
            ],
        )
    )
    assert rep.status == AgentExecutionStatusEnum.COMPLETED
    assert rep.advisory_only is True
    assert rep.action_authorization_granted is False


def test_day122_malformed_oversized_and_deep_payloads_rejected() -> None:
    """[MOCKED] Excessive nesting depth, key count, list size, and >131KB specialist output fail closed."""
    deep: Any = {"leaf": 1}
    for _ in range(18):
        deep = {"w": deep}
    with pytest.raises(ValidationError):
        InvestigationCreateRequestDTO(
            title="Deep payload",
            summary="Should reject",
            target_agents=[SpecialistAgentIdEnum.TRIAGE],
            payload=deep,
        )
    wide = {f"k{i}": i for i in range(65)}
    with pytest.raises(ValidationError):
        InvestigationCreateRequestDTO(
            title="Wide payload",
            summary="Should reject",
            target_agents=[SpecialistAgentIdEnum.TRIAGE],
            payload=wide,
        )
    big_list = {"items": list(range(257))}
    with pytest.raises(ValidationError):
        InvestigationCreateRequestDTO(
            title="Big list",
            summary="Should reject",
            target_agents=[SpecialistAgentIdEnum.TRIAGE],
            payload=big_list,
        )

    # Oversized (>131,072 byte) specialist-shaped output blocked by auto-invoked trust gate
    async def _oversized_handler(env: AgentTaskEnvelope) -> AgentResultEnvelope:
        return AgentResultEnvelope(
            run_id=env.run_id,
            correlation_id=env.correlation_id,
            task_id=env.task_id,
            agent_id=env.agent_id,
            task_type=env.task_type,
            tenant_id=env.tenant_id,
            status=AgentExecutionStatusEnum.COMPLETED,
            summary="Too large",
            data={
                "specialist_status": "completed",
                "evidence_sufficiency": "sufficient",
                "observed_events": [{"blob": "A" * 2000} for _ in range(80)],
            },
        )

    reg = AgentRegistry()
    reg.register(
        agent_id=SpecialistAgentIdEnum.LOG_ANALYSIS.value,
        supported_task_types=(SpecialistTaskTypeEnum.LOG_ANALYSIS.value,),
        handler=_oversized_handler,
    )
    broker = AgentCommunicationBroker(MultiAgentSupervisor(reg))
    out = asyncio.run(
        broker.execute_chained_handoff(
            run_id="inv-big",
            correlation_id="corr-big",
            tenant_id="tenant-alpha",
            steps=[
                HandoffStepSpec(
                    task_id="t-big",
                    agent_id=SpecialistAgentIdEnum.LOG_ANALYSIS.value,
                    task_type=SpecialistTaskTypeEnum.LOG_ANALYSIS.value,
                )
            ],
        )
    )
    assert out.status == AgentExecutionStatusEnum.FAILED
    assert out.halted_at_step_index == 0
    assert out.results[0].status == AgentExecutionStatusEnum.FAILED


def test_day122_invalid_evidence_refs_and_timeout_budget_exhaustion() -> None:
    """[MOCKED] Invalid evidence refs rejected; timeout bounds & exhausted chain budget halt cleanly."""
    for bad_ref in ("raw:123", "event:", "event:has space", "alert:a@b", "mitre:" + "9" * 241):
        with pytest.raises(ValidationError):
            HandoffStepSpec(
                task_id="t-ref",
                agent_id=SpecialistAgentIdEnum.IOC.value,
                task_type=SpecialistTaskTypeEnum.IOC_INVESTIGATION.value,
                available_evidence_refs=[bad_ref],
            )
    for bad_t in (0.0, 0.05, 0.1, 45.01, -5.0, float("nan"), float("inf"), float("-inf"), True):
        with pytest.raises(ValidationError):
            AgentExecutionLimits(timeout_seconds=bad_t)  # type: ignore[arg-type]

    called: List[str] = []

    async def _slow_step(env: AgentTaskEnvelope) -> AgentResultEnvelope:
        called.append(env.task_id)
        if env.task_id == "t-s0":
            await asyncio.sleep(0.18)
        return AgentResultEnvelope(
            run_id=env.run_id,
            correlation_id=env.correlation_id,
            task_id=env.task_id,
            agent_id=env.agent_id,
            task_type=env.task_type,
            tenant_id=env.tenant_id,
            status=AgentExecutionStatusEnum.COMPLETED,
            summary="Done",
            data={},
        )

    reg = AgentRegistry()
    reg.register(
        agent_id=SpecialistAgentIdEnum.TRIAGE.value,
        supported_task_types=(SpecialistTaskTypeEnum.ALERT_TRIAGE.value,),
        handler=_slow_step,
    )
    reg.register(
        agent_id=SpecialistAgentIdEnum.IOC.value,
        supported_task_types=(SpecialistTaskTypeEnum.IOC_INVESTIGATION.value,),
        handler=_slow_step,
    )
    broker = AgentCommunicationBroker(MultiAgentSupervisor(reg))
    chain = asyncio.run(
        broker.execute_chained_handoff(
            run_id="inv-budget",
            correlation_id="corr-budget",
            tenant_id="tenant-alpha",
            total_timeout_seconds=0.25,
            steps=[
                HandoffStepSpec(
                    task_id="t-s0",
                    agent_id=SpecialistAgentIdEnum.TRIAGE.value,
                    task_type=SpecialistTaskTypeEnum.ALERT_TRIAGE.value,
                    timeout_seconds=0.25,
                ),
                HandoffStepSpec(
                    task_id="t-s1",
                    agent_id=SpecialistAgentIdEnum.IOC.value,
                    task_type=SpecialistTaskTypeEnum.IOC_INVESTIGATION.value,
                    timeout_seconds=0.25,
                ),
            ],
        )
    )
    assert called == ["t-s0"]
    assert chain.status == AgentExecutionStatusEnum.PARTIAL_FAILURE
    assert chain.halted_at_step_index == 1
    assert chain.halt_reason == "chain_timeout_budget_exhausted"


def test_day122_duplicate_ids_retries_idempotency_and_ledger_truthy_118() -> None:
    """[MOCKED] Reject dup task/handoff IDs; retry only transient errors; verify LEDGER-TRUTHY-118."""
    calls = 0

    async def _flaky(env: AgentTaskEnvelope) -> AgentResultEnvelope:
        nonlocal calls
        calls += 1
        mode = env.payload.get("mode", "ok")
        if mode == "transient" and calls < 3:
            return AgentResultEnvelope(
                run_id=env.run_id,
                correlation_id=env.correlation_id,
                task_id=env.task_id,
                agent_id=env.agent_id,
                task_type=env.task_type,
                tenant_id=env.tenant_id,
                status=AgentExecutionStatusEnum.UNAVAILABLE,
                error=AgentErrorInfo(
                    category=AgentErrorCategoryEnum.DEPENDENCY_UNAVAILABLE,
                    message="temp down",
                    retryable=True,
                ),
            )
        if mode == "non_retryable":
            return AgentResultEnvelope(
                run_id=env.run_id,
                correlation_id=env.correlation_id,
                task_id=env.task_id,
                agent_id=env.agent_id,
                task_type=env.task_type,
                tenant_id=env.tenant_id,
                status=AgentExecutionStatusEnum.FAILED,
                error=AgentErrorInfo(
                    category=AgentErrorCategoryEnum.INVALID_INPUT,
                    message="bad input",
                    retryable=False,
                ),
            )
        return AgentResultEnvelope(
            run_id=env.run_id,
            correlation_id=env.correlation_id,
            task_id=env.task_id,
            agent_id=env.agent_id,
            task_type=env.task_type,
            tenant_id=env.tenant_id,
            status=AgentExecutionStatusEnum.COMPLETED,
            summary="Recovered",
            data={},
        )

    reg = AgentRegistry()
    reg.register(
        agent_id=SpecialistAgentIdEnum.TRIAGE.value,
        supported_task_types=(SpecialistTaskTypeEnum.ALERT_TRIAGE.value,),
        handler=_flaky,
    )
    ledger = IdempotencyLedger(max_entries=2)
    broker = AgentCommunicationBroker(
        MultiAgentSupervisor(reg), idempotency_ledger=ledger, retry_backoff_seconds=0.0
    )
    # LEDGER-TRUTHY-118: empty caller-injected ledger preserved by identity
    assert broker._ledger is ledger  # noqa: SLF001

    with pytest.raises(ValueError, match="Duplicate task_id"):
        asyncio.run(
            broker.execute_chained_handoff(
                run_id="inv-dup",
                correlation_id="corr-dup",
                tenant_id="tenant-alpha",
                steps=[
                    HandoffStepSpec(task_id="t-same", agent_id=SpecialistAgentIdEnum.TRIAGE.value, task_type=SpecialistTaskTypeEnum.ALERT_TRIAGE.value),
                    HandoffStepSpec(task_id="t-same", agent_id=SpecialistAgentIdEnum.TRIAGE.value, task_type=SpecialistTaskTypeEnum.ALERT_TRIAGE.value),
                ],
            )
        )
    with pytest.raises(ValueError, match="Duplicate handoff_id"):
        asyncio.run(
            broker.execute_chained_handoff(
                run_id="inv-duph",
                correlation_id="corr-duph",
                tenant_id="tenant-alpha",
                steps=[
                    HandoffStepSpec(task_id="t-1", handoff_id="h-same", agent_id=SpecialistAgentIdEnum.TRIAGE.value, task_type=SpecialistTaskTypeEnum.ALERT_TRIAGE.value),
                    HandoffStepSpec(task_id="t-2", handoff_id="h-same", agent_id=SpecialistAgentIdEnum.TRIAGE.value, task_type=SpecialistTaskTypeEnum.ALERT_TRIAGE.value),
                ],
            )
        )

    # Transient retry succeeds on attempt 3
    r_tr = asyncio.run(
        broker.dispatch_task(
            AgentTaskEnvelope(
                run_id="inv-r1",
                correlation_id="corr-r1",
                task_id="t-r1",
                agent_id=SpecialistAgentIdEnum.TRIAGE.value,
                task_type=SpecialistTaskTypeEnum.ALERT_TRIAGE.value,
                tenant_id="tenant-alpha",
                idempotency_key="idem-k1",
                payload={"mode": "transient"},
                limits=AgentExecutionLimits(timeout_seconds=5.0, max_retries=2),
            )
        )
    )
    assert r_tr.status == AgentExecutionStatusEnum.COMPLETED
    assert r_tr.attempts == 3
    assert calls == 3
    assert len(ledger) == 1

    # Cross-tenant idempotency isolation: tenant-beta with same key executes fresh
    calls = 0
    r_beta = asyncio.run(
        broker.dispatch_task(
            AgentTaskEnvelope(
                run_id="inv-r2",
                correlation_id="corr-r2",
                task_id="t-r2",
                agent_id=SpecialistAgentIdEnum.TRIAGE.value,
                task_type=SpecialistTaskTypeEnum.ALERT_TRIAGE.value,
                tenant_id="tenant-beta",
                idempotency_key="idem-k1",
                payload={"mode": "non_retryable"},
                limits=AgentExecutionLimits(timeout_seconds=5.0, max_retries=2),
            )
        )
    )
    assert r_beta.deduplicated is False
    assert r_beta.attempts == 1  # non-retryable never retried
    assert calls == 1
    assert len(ledger) == 2

    # LRU eviction keeps len <= max_entries (2)
    asyncio.run(
        broker.dispatch_task(
            AgentTaskEnvelope(
                run_id="inv-r3",
                correlation_id="corr-r3",
                task_id="t-r3",
                agent_id=SpecialistAgentIdEnum.TRIAGE.value,
                task_type=SpecialistTaskTypeEnum.ALERT_TRIAGE.value,
                tenant_id="tenant-gamma",
                idempotency_key="idem-k3",
                payload={"mode": "ok"},
            )
        )
    )
    assert len(ledger) == 2
    assert ledger.get("tenant-alpha", "idem-k1") is None


def test_day122_nested_prohibited_actions_and_non_finite_values() -> None:
    """[MOCKED] Reject nested prohibited-action keys/directives and NaN/Inf across contracts."""
    with pytest.raises(ValidationError):
        InvestigationCreateRequestDTO(
            title="Action test",
            summary="Nested action",
            target_agents=[SpecialistAgentIdEnum.TRIAGE],
            payload={"a": [{"b": {"execute_soar_playbook": "pb-1"}}]},
        )
    with pytest.raises(ValidationError):
        InvestigationCreateRequestDTO(
            title="Non-finite test",
            summary="Bad float",
            target_agents=[SpecialistAgentIdEnum.TRIAGE],
            payload={"scores": [1.0, float("nan")]},
        )

    async def _bad_out(env: AgentTaskEnvelope) -> AgentResultEnvelope:
        mode = env.payload["mode"]
        if mode == "action":
            data: dict[str, Any] = {"wrap": [{"auto_remediate": True}]}
            summary = "ok"
        elif mode == "directive":
            data = {}
            summary = "Recommend you execute_soar playbook now"
        else:
            data = {"metrics": {"score": float("inf")}}
            summary = "ok"
        return AgentResultEnvelope(
            run_id=env.run_id,
            correlation_id=env.correlation_id,
            task_id=env.task_id,
            agent_id=env.agent_id,
            task_type=env.task_type,
            tenant_id=env.tenant_id,
            status=AgentExecutionStatusEnum.COMPLETED,
            summary=summary,
            data=data,
        )

    reg = AgentRegistry()
    reg.register(
        agent_id=SpecialistAgentIdEnum.TRIAGE.value,
        supported_task_types=(SpecialistTaskTypeEnum.ALERT_TRIAGE.value,),
        handler=_bad_out,
    )
    broker = AgentCommunicationBroker(MultiAgentSupervisor(reg))
    for mode, expected_code in (
        ("action", "output_action_blocked"),
        ("directive", "handoff_action_directive_blocked"),
        ("nan", "handoff_non_finite_number"),
    ):
        res = asyncio.run(
            broker.execute_chained_handoff(
                run_id=f"inv-{mode}",
                correlation_id=f"corr-{mode}",
                tenant_id="tenant-alpha",
                steps=[
                    HandoffStepSpec(
                        task_id=f"t-{mode}",
                        agent_id=SpecialistAgentIdEnum.TRIAGE.value,
                        task_type=SpecialistTaskTypeEnum.ALERT_TRIAGE.value,
                        base_payload={"mode": mode},
                    )
                ],
            )
        )
        assert res.status == AgentExecutionStatusEnum.FAILED
        assert res.halt_reason == expected_code
        assert res.results[0].action_authorization_granted is False


def test_day122_secret_leakage_blocked_across_nested_outputs_and_errors() -> None:
    """[MOCKED] Synthetic secrets are redacted from errors/summaries and blocked in nested output keys."""
    for label, secret in _synthetic_secrets():
        scrubbed = sanitize_agent_error_message(f"Upstream failed with {secret}")
        assert secret not in scrubbed, f"Secret leaked for {label}: {scrubbed}"

        err_env = AgentResultEnvelope(
            run_id="inv-sec",
            correlation_id="corr-sec",
            task_id="inv-sec-s0",
            agent_id=SpecialistAgentIdEnum.TRIAGE.value,
            task_type=SpecialistTaskTypeEnum.ALERT_TRIAGE.value,
            tenant_id="tenant-alpha",
            status=AgentExecutionStatusEnum.COMPLETED,
            summary=f"Note: {secret}",
            data={},
        )
        flat = flatten_agent_result_envelope(err_env)
        assert flat.summary is None or secret not in flat.summary

    # Nested forbidden credential key blocked before next step executes
    downstream_ran = False

    async def _secret_step(env: AgentTaskEnvelope) -> AgentResultEnvelope:
        nonlocal downstream_ran
        if env.task_id == "t-s1":
            downstream_ran = True
        return AgentResultEnvelope(
            run_id=env.run_id,
            correlation_id=env.correlation_id,
            task_id=env.task_id,
            agent_id=env.agent_id,
            task_type=env.task_type,
            tenant_id=env.tenant_id,
            status=AgentExecutionStatusEnum.COMPLETED,
            summary="Clean summary",
            data={"nested": [{"access_token": "synthetic-value"}]} if env.task_id == "t-s0" else {},
        )

    reg = AgentRegistry()
    reg.register(
        agent_id=SpecialistAgentIdEnum.TRIAGE.value,
        supported_task_types=(SpecialistTaskTypeEnum.ALERT_TRIAGE.value,),
        handler=_secret_step,
    )
    reg.register(
        agent_id=SpecialistAgentIdEnum.IOC.value,
        supported_task_types=(SpecialistTaskTypeEnum.IOC_INVESTIGATION.value,),
        handler=_secret_step,
    )
    broker = AgentCommunicationBroker(MultiAgentSupervisor(reg))
    out = asyncio.run(
        broker.execute_chained_handoff(
            run_id="inv-seckey",
            correlation_id="corr-seckey",
            tenant_id="tenant-alpha",
            steps=[
                HandoffStepSpec(task_id="t-s0", agent_id=SpecialistAgentIdEnum.TRIAGE.value, task_type=SpecialistTaskTypeEnum.ALERT_TRIAGE.value),
                HandoffStepSpec(task_id="t-s1", agent_id=SpecialistAgentIdEnum.IOC.value, task_type=SpecialistTaskTypeEnum.IOC_INVESTIGATION.value),
            ],
        )
    )
    assert downstream_ran is False
    assert out.status == AgentExecutionStatusEnum.FAILED
    assert out.halt_reason == "handoff_forbidden_secret_key"
    assert out.skipped_task_ids == ["t-s1"]


def test_day122_partial_and_total_chain_failure_isolation() -> None:
    """[MOCKED] Total failure stops at step 0; partial failure skips downstream cleanly."""
    seen: List[str] = []

    async def _handler(env: AgentTaskEnvelope) -> AgentResultEnvelope:
        seen.append(env.task_id)
        if env.payload.get("fail"):
            raise RuntimeError("secret-sk-should-not-leak")
        return AgentResultEnvelope(
            run_id=env.run_id,
            correlation_id=env.correlation_id,
            task_id=env.task_id,
            agent_id=env.agent_id,
            task_type=env.task_type,
            tenant_id=env.tenant_id,
            status=AgentExecutionStatusEnum.COMPLETED,
            summary="ok",
            data={},
        )

    reg = AgentRegistry()
    reg.register(agent_id=SpecialistAgentIdEnum.TRIAGE.value, supported_task_types=(SpecialistTaskTypeEnum.ALERT_TRIAGE.value,), handler=_handler)
    reg.register(agent_id=SpecialistAgentIdEnum.IOC.value, supported_task_types=(SpecialistTaskTypeEnum.IOC_INVESTIGATION.value,), handler=_handler)
    reg.register(agent_id=SpecialistAgentIdEnum.MITRE_CONTEXT.value, supported_task_types=(SpecialistTaskTypeEnum.MITRE_CONTEXT_RETRIEVAL.value,), handler=_handler)
    broker = AgentCommunicationBroker(MultiAgentSupervisor(reg))

    # Total failure at step 0
    total = asyncio.run(
        broker.execute_chained_handoff(
            run_id="inv-tot",
            correlation_id="corr-tot",
            tenant_id="tenant-alpha",
            steps=[
                HandoffStepSpec(task_id="t0", agent_id=SpecialistAgentIdEnum.TRIAGE.value, task_type=SpecialistTaskTypeEnum.ALERT_TRIAGE.value, base_payload={"fail": True}),
                HandoffStepSpec(task_id="t1", agent_id=SpecialistAgentIdEnum.IOC.value, task_type=SpecialistTaskTypeEnum.IOC_INVESTIGATION.value),
            ],
        )
    )
    assert seen == ["t0"]
    assert total.status == AgentExecutionStatusEnum.FAILED
    assert total.skipped_task_ids == ["t1"]
    assert total.results[0].error is not None
    assert "should-not-leak" not in total.results[0].error.message

    # Partial failure at step 1 skips step 2
    seen.clear()
    part = asyncio.run(
        broker.execute_chained_handoff(
            run_id="inv-prt",
            correlation_id="corr-prt",
            tenant_id="tenant-alpha",
            steps=[
                HandoffStepSpec(task_id="p0", agent_id=SpecialistAgentIdEnum.TRIAGE.value, task_type=SpecialistTaskTypeEnum.ALERT_TRIAGE.value),
                HandoffStepSpec(task_id="p1", agent_id=SpecialistAgentIdEnum.IOC.value, task_type=SpecialistTaskTypeEnum.IOC_INVESTIGATION.value, base_payload={"fail": True}),
                HandoffStepSpec(task_id="p2", agent_id=SpecialistAgentIdEnum.MITRE_CONTEXT.value, task_type=SpecialistTaskTypeEnum.MITRE_CONTEXT_RETRIEVAL.value),
            ],
        )
    )
    assert seen == ["p0", "p1"]
    assert part.status == AgentExecutionStatusEnum.PARTIAL_FAILURE
    assert part.completed_tasks == 1
    assert part.failed_tasks == 1
    assert part.skipped_task_ids == ["p2"]
