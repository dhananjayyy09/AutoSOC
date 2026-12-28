"""
AutoSOC Phase 5 — Central Integration Verification Suite (Days 113–117).

Evidence class: [STATIC] / [MOCKED] / [FIXTURE]
Validates the real integrated cross-layer flow across DJ's orchestration modules
and all six of Pranjal's real security specialist agents without mocking specialist
responses and without altering Phase 4 defaults or mounting unapproved HTTP routes:

  AuthenticatedPrincipal -> build_security_context_from_principal ->
  AgentTaskEnvelope -> AgentCommunicationBroker -> MultiAgentSupervisor ->
  AgentRegistry -> build_real_specialist_adapter ->
  All 6 Real Specialist Agents -> validate_specialist_output ->
  AgentResultEnvelope -> InvestigationRunSummary
"""

from __future__ import annotations

import asyncio
from pathlib import Path
import re
from types import SimpleNamespace
from typing import Any, List

import pytest

from app.agents import (
    AgentErrorCategoryEnum,
    AgentExecutionLimits,
    AgentExecutionStatusEnum,
    AgentRegistry,
    AgentTaskEnvelope,
    MultiAgentSupervisor,
    SpecialistAgentIdEnum,
    SpecialistTaskTypeEnum,
    build_integrated_specialist_broker,
    build_real_specialist_adapter,
    build_security_context_from_principal,
)
from app.agents.communication import AgentCommunicationBroker
from app.agents.specialists import (
    EvidenceSufficiencyStatusEnum,
    SpecialistOutcomeStatusEnum,
    SpecialistTaskResponse,
)
from app.auth.rbac import AuthenticatedPrincipal, AuthRoleEnum
from app.core.config import settings
from app.llm.citation_alias import EXPERIMENTAL_CITATION_ALIAS_ENABLED
from app.threat_intelligence.ioc_lifecycle import IOCObservationRegistry
from main import app


def _principal(
    role: AuthRoleEnum = AuthRoleEnum.ANALYST,
    *,
    user_id: str = "usr-alpha-01",
    tenant_id: str | None = "tenant-alpha",
    is_active: bool = True,
) -> AuthenticatedPrincipal:
    return AuthenticatedPrincipal(
        user_id=user_id,
        username="analyst_alpha",
        role=role,
        tenant_id=tenant_id,
        is_active=is_active,
    )


def _envelope(
    agent_id: SpecialistAgentIdEnum,
    task_type: SpecialistTaskTypeEnum,
    task_id: str,
    payload: dict[str, Any],
    *,
    run_id: str = "inv-central-117",
    corr_id: str = "corr-central-117",
    tenant_id: str = "tenant-alpha",
    refs: List[str] | None = None,
    idem: str | None = None,
    timeout: float = 5.0,
    max_retries: int = 0,
) -> AgentTaskEnvelope:
    return AgentTaskEnvelope(
        run_id=run_id,
        correlation_id=corr_id,
        task_id=task_id,
        agent_id=agent_id.value,
        task_type=task_type.value,
        tenant_id=tenant_id,
        idempotency_key=idem,
        payload=payload,
        available_evidence_refs=refs or [],
        limits=AgentExecutionLimits(timeout_seconds=timeout, max_retries=max_retries),
    )


def test_security_context_from_principal_enforces_rbac_and_tenant() -> None:
    """SENIOR_ANALYST/ANALYST/ADMIN succeed; READ_ONLY/SERVICE/AGENT/inactive/no-tenant fail."""
    for ok_role in (AuthRoleEnum.ANALYST, AuthRoleEnum.SENIOR_ANALYST, AuthRoleEnum.ADMIN):
        ctx = build_security_context_from_principal(_principal(ok_role))
        assert ctx.tenant_id == "tenant-alpha"
        assert ctx.actor_role == ok_role.value
        assert ctx.allow_live_ti_lookups is False

    for bad_role in (AuthRoleEnum.READ_ONLY, AuthRoleEnum.SERVICE, AuthRoleEnum.AGENT):
        with pytest.raises(ValueError):
            build_security_context_from_principal(_principal(bad_role))

    with pytest.raises(ValueError):
        build_security_context_from_principal(_principal(is_active=False))

    with pytest.raises(ValueError):
        build_security_context_from_principal(_principal(tenant_id=None))


def test_all_six_real_specialists_round_trip_through_broker() -> None:
    """Execute all 6 real Pranjal specialist classes through DJ's broker + adapter."""
    ctx = build_security_context_from_principal(_principal(AuthRoleEnum.SENIOR_ANALYST))
    # Leave ti_enabled=False for ThreatIntelSpecialist check separately; first test 5+TI unavailable -> PARTIAL_FAILURE
    broker = build_integrated_specialist_broker(security_context=ctx, ti_enabled=False)

    tasks = [
        _envelope(
            SpecialistAgentIdEnum.TRIAGE,
            SpecialistTaskTypeEnum.ALERT_TRIAGE,
            "task-triage-1",
            {
                "alert": {
                    "alert_id": "al-100",
                    "tenant_id": "tenant-alpha",
                    "severity": 4,
                    "title": "Suspicious encoded PowerShell",
                    "mitre_techniques": ["T1059.001"],
                },
                "events": [
                    {
                        "event_id": "ev-100",
                        "tenant_id": "tenant-alpha",
                        "event_category": "process",
                        "event_type": "process_create",
                        "host": "ws-01",
                        "source_ip": "198.51.100.10",
                        "process": "powershell.exe",
                        "command_line": "powershell.exe -enc SQBFAFgA",
                        "severity": 4,
                    }
                ],
            },
        ),
        _envelope(
            SpecialistAgentIdEnum.THREAT_INTEL,
            SpecialistTaskTypeEnum.THREAT_INTEL_INVESTIGATION,
            "task-ti-1",
            {"iocs": [{"ioc_type": "ip", "value": "198.51.100.10"}]},
        ),
        _envelope(
            SpecialistAgentIdEnum.IOC,
            SpecialistTaskTypeEnum.IOC_INVESTIGATION,
            "task-ioc-1",
            {"iocs": [{"ioc_type": "ip", "value": "192.0.2.55"}, {"ioc_type": "ip", "value": "10.0.0.5"}]},
        ),
        _envelope(
            SpecialistAgentIdEnum.LOG_ANALYSIS,
            SpecialistTaskTypeEnum.LOG_ANALYSIS,
            "task-log-1",
            {
                "events": [
                    {
                        "event_id": f"ev-auth-{i}",
                        "tenant_id": "tenant-alpha",
                        "event_category": "auth",
                        "event_type": "auth_failure",
                        "host": "srv-auth-01",
                        "source_ip": "203.0.113.42",
                        "severity": 3,
                    }
                    for i in range(1, 4)
                ]
            },
        ),
        _envelope(
            SpecialistAgentIdEnum.THREAT_HUNTING,
            SpecialistTaskTypeEnum.THREAT_HUNTING,
            "task-hunt-1",
            {
                "hunt_query": {"host": "ws-01", "mitre_technique_ids": ["T1059.001"]},
                "events": [
                    {
                        "event_id": "ev-h1",
                        "tenant_id": "tenant-alpha",
                        "event_category": "process",
                        "event_type": "process_create",
                        "host": "ws-01",
                        "severity": 3,
                    },
                    {
                        "event_id": "ev-h2",
                        "tenant_id": "tenant-alpha",
                        "event_category": "network",
                        "event_type": "outbound_conn",
                        "host": "ws-01",
                        "severity": 3,
                    },
                ],
            },
        ),
        _envelope(
            SpecialistAgentIdEnum.MITRE_CONTEXT,
            SpecialistTaskTypeEnum.MITRE_CONTEXT_RETRIEVAL,
            "task-mitre-1",
            {"technique_ids": ["T1059.001", "T1110"]},
        ),
    ]

    summary = asyncio.run(
        broker.execute_run(
            run_id="inv-central-117",
            correlation_id="corr-central-117",
            tenant_id="tenant-alpha",
            tasks=tasks,
        )
    )

    assert summary.status == AgentExecutionStatusEnum.PARTIAL_FAILURE
    assert summary.total_tasks == 6
    assert summary.completed_tasks == 5
    assert summary.failed_tasks == 1
    assert summary.advisory_only is True
    assert summary.action_authorization_granted is False

    by_agent = {r.agent_id: r for r in summary.results}
    assert by_agent[SpecialistAgentIdEnum.TRIAGE.value].status == AgentExecutionStatusEnum.COMPLETED
    assert by_agent[SpecialistAgentIdEnum.TRIAGE.value].data["deterministic_severity"] == 4
    assert by_agent[SpecialistAgentIdEnum.TRIAGE.value].data["observed_events"]

    ti_res = by_agent[SpecialistAgentIdEnum.THREAT_INTEL.value]
    assert ti_res.status == AgentExecutionStatusEnum.UNAVAILABLE
    assert ti_res.error is not None
    assert ti_res.error.category == AgentErrorCategoryEnum.DEPENDENCY_UNAVAILABLE
    assert ti_res.data["ioc_findings"] == []

    ioc_res = by_agent[SpecialistAgentIdEnum.IOC.value]
    assert ioc_res.status == AgentExecutionStatusEnum.COMPLETED
    assert len(ioc_res.data["ioc_findings"]) == 2
    assert all(f["verdict"] == "unknown" for f in ioc_res.data["ioc_findings"])

    log_res = by_agent[SpecialistAgentIdEnum.LOG_ANALYSIS.value]
    assert log_res.status == AgentExecutionStatusEnum.COMPLETED
    assert len(log_res.data["observed_events"]) == 3
    assert len(log_res.data["suspected_behaviors"]) == 1
    assert log_res.data["suspected_behaviors"][0]["mitre_technique_ids"] == ["T1110"]

    hunt_res = by_agent[SpecialistAgentIdEnum.THREAT_HUNTING.value]
    assert hunt_res.status == AgentExecutionStatusEnum.COMPLETED
    assert len(hunt_res.data["suspected_behaviors"]) == 1

    mitre_res = by_agent[SpecialistAgentIdEnum.MITRE_CONTEXT.value]
    assert mitre_res.status == AgentExecutionStatusEnum.COMPLETED
    assert {m["technique_id"] for m in mitre_res.data["mitre_context"]} == {"T1059.001", "T1110"}

    # Confirm every envelope preserves exact run_id, task_id, correlation_id, tenant_id, and locks
    for r in summary.results:
        assert r.run_id == "inv-central-117"
        assert r.correlation_id == "corr-central-117"
        assert r.tenant_id == "tenant-alpha"
        assert r.advisory_only is True
        assert r.action_authorization_granted is False


def test_real_specialists_reject_identity_overrides_and_cross_tenant() -> None:
    """Untrusted payloads cannot override security_context, actor_role, tenant_id, or allow_live_ti_lookups."""
    ctx = build_security_context_from_principal(_principal(AuthRoleEnum.ANALYST))
    broker = build_integrated_specialist_broker(security_context=ctx)

    for key, val in (
        ("security_context", {"tenant_id": "tenant-beta", "actor_role": "admin"}),
        ("actor_role", "admin"),
        ("actor_id", "evil-actor"),
        ("allow_live_ti_lookups", True),
        ("tenant_override", "tenant-beta"),
        ("requested_tenant_id", "tenant-beta"),
    ):
        res = asyncio.run(
            broker.dispatch_task(
                _envelope(
                    SpecialistAgentIdEnum.MITRE_CONTEXT,
                    SpecialistTaskTypeEnum.MITRE_CONTEXT_RETRIEVAL,
                    f"task-ovr-{key}",
                    {"technique_ids": ["T1059.001"], key: val},
                )
            )
        )
        assert res.status == AgentExecutionStatusEnum.FAILED
        assert res.error is not None
        assert res.error.code == "security_context_override_rejected"
        assert res.action_authorization_granted is False

    cross = asyncio.run(
        broker.dispatch_task(
            _envelope(
                SpecialistAgentIdEnum.MITRE_CONTEXT,
                SpecialistTaskTypeEnum.MITRE_CONTEXT_RETRIEVAL,
                "task-cross-tenant",
                {"technique_ids": ["T1059.001"]},
                tenant_id="tenant-beta",
            )
        )
    )
    assert cross.status == AgentExecutionStatusEnum.FAILED
    assert cross.error is not None
    assert cross.error.category == AgentErrorCategoryEnum.TENANT_ISOLATION_VIOLATION


def test_adapter_rejects_spoofed_specialist_output_fail_closed() -> None:
    """Independent validate_specialist_output inside adapter rejects forged refs, MITRE IDs, and tenants."""
    ctx = build_security_context_from_principal(_principal(AuthRoleEnum.ANALYST))

    class _SpoofedSpecialist:
        agent_id = SpecialistAgentIdEnum.MITRE_CONTEXT
        supported_task_type = SpecialistTaskTypeEnum.MITRE_CONTEXT_RETRIEVAL

        async def execute(self, request: Any) -> SpecialistTaskResponse:
            return SpecialistTaskResponse(
                request_id=request.request_id,
                investigation_id=request.investigation_id,
                agent_id=self.agent_id,
                task_type=request.task_type,
                tenant_id="tenant-beta",  # spoofed tenant
                status=SpecialistOutcomeStatusEnum.COMPLETED,
                evidence_sufficiency=EvidenceSufficiencyStatusEnum.SUFFICIENT,
                summary="Forged tenant response",
                evidence_refs_used=["event:foreign-999"],
            )

    reg = AgentRegistry()
    reg.register(
        agent_id=SpecialistAgentIdEnum.MITRE_CONTEXT.value,
        supported_task_types=(SpecialistTaskTypeEnum.MITRE_CONTEXT_RETRIEVAL.value,),
        handler=build_real_specialist_adapter(
            _SpoofedSpecialist(), security_context=ctx
        ),
    )
    broker = AgentCommunicationBroker(MultiAgentSupervisor(reg))
    res = asyncio.run(
        broker.dispatch_task(
            _envelope(
                SpecialistAgentIdEnum.MITRE_CONTEXT,
                SpecialistTaskTypeEnum.MITRE_CONTEXT_RETRIEVAL,
                "task-spoof-1",
                {"technique_ids": ["T1059.001"]},
            )
        )
    )
    assert res.status == AgentExecutionStatusEnum.FAILED
    assert res.error is not None
    assert res.error.category == AgentErrorCategoryEnum.TENANT_ISOLATION_VIOLATION
    assert res.data == {}
    assert res.action_authorization_granted is False


def test_ti_evidence_ref_prefix_and_idempotency_and_provider_gate() -> None:
    """Verify `ti:` evidence ref parity, idempotency dedup, and disabled LLM gate."""
    ctx = build_security_context_from_principal(_principal(AuthRoleEnum.ANALYST))
    disabled_llm = SimpleNamespace(
        get_status=lambda: _async_val(SimpleNamespace(enabled=False, available=False, status="disabled"))
    )
    broker = build_integrated_specialist_broker(
        security_context=ctx,
        llm_service=disabled_llm,
        require_provider_ready=False,
    )
    first = asyncio.run(
        broker.dispatch_task(
            _envelope(
                SpecialistAgentIdEnum.MITRE_CONTEXT,
                SpecialistTaskTypeEnum.MITRE_CONTEXT_RETRIEVAL,
                "task-ti-ref-1",
                {"technique_ids": ["T1059.001"], "supporting_evidence_refs": ["ti:obs-123"]},
                refs=["ti:obs-123"],
                idem="idem-mitre-117",
            )
        )
    )
    assert first.status == AgentExecutionStatusEnum.COMPLETED
    assert first.deduplicated is False

    second = asyncio.run(
        broker.dispatch_task(
            _envelope(
                SpecialistAgentIdEnum.MITRE_CONTEXT,
                SpecialistTaskTypeEnum.MITRE_CONTEXT_RETRIEVAL,
                "task-ti-ref-2",
                {"technique_ids": ["T1059.001"], "supporting_evidence_refs": ["ti:obs-123"]},
                refs=["ti:obs-123"],
                idem="idem-mitre-117",
            )
        )
    )
    assert second.status == AgentExecutionStatusEnum.COMPLETED
    assert second.deduplicated is True

    gated_broker = build_integrated_specialist_broker(
        security_context=ctx,
        llm_service=disabled_llm,
        require_provider_ready=True,
    )
    blocked = asyncio.run(
        gated_broker.dispatch_task(
            _envelope(
                SpecialistAgentIdEnum.MITRE_CONTEXT,
                SpecialistTaskTypeEnum.MITRE_CONTEXT_RETRIEVAL,
                "task-gated-1",
                {"technique_ids": ["T1059.001"]},
            )
        )
    )
    assert blocked.status == AgentExecutionStatusEnum.UNAVAILABLE
    assert blocked.error is not None
    assert blocked.error.code == "provider_disabled"


def test_real_ti_confirmed_finding_and_homogeneous_unavailable() -> None:
    """Real ThreatIntelSpecialist returns confirmed TI finding when enabled, UNAVAILABLE when off."""
    ctx = build_security_context_from_principal(_principal(AuthRoleEnum.ANALYST))
    reg = IOCObservationRegistry()
    reg.add_observation(
        {
            "ioc_type": "ip",
            "value": "93.184.216.34",
            "source_id": "autosoc_synthetic_ioc_fixture",
            "source_name": "AutoSOC Synthetic TI Fixture",
            "verdict": "malicious",
            "confidence": 0.85,
            "severity": 4,
            "evidence_summary": "Synthetic fixture for central integration verification.",
            "first_seen": "2026-12-20T10:00:00Z",
            "last_seen": "2026-12-27T12:00:00Z",
            "expires_at": "2027-06-01T00:00:00Z",
            "is_expired": False,
            "revoked": False,
            "is_untrusted_data": False,
            "is_synthetic_fixture": True,
        },
        reference_now_iso="2026-12-28T00:00:00Z",
    )
    broker_on = build_integrated_specialist_broker(
        security_context=ctx, ti_registry=reg, ti_enabled=True
    )
    res_on = asyncio.run(
        broker_on.dispatch_task(
            _envelope(
                SpecialistAgentIdEnum.THREAT_INTEL,
                SpecialistTaskTypeEnum.THREAT_INTEL_INVESTIGATION,
                "task-ti-confirmed",
                {"iocs": [{"ioc_type": "ip", "value": "93.184.216.34"}]},
            )
        )
    )
    assert res_on.status == AgentExecutionStatusEnum.COMPLETED
    assert len(res_on.data["ioc_findings"]) == 1
    assert res_on.data["ioc_findings"][0]["intelligence_status"] == "confirmed"
    assert res_on.data["ioc_findings"][0]["verdict"] == "malicious"
    assert res_on.data["ioc_findings"][0]["source_ids"] == ["autosoc_synthetic_ioc_fixture"]

    broker_off = build_integrated_specialist_broker(security_context=ctx, ti_enabled=False)
    total_unavail = asyncio.run(
        broker_off.execute_run(
            run_id="inv-total-unavail",
            correlation_id="corr-unavail",
            tenant_id="tenant-alpha",
            tasks=[
                _envelope(
                    SpecialistAgentIdEnum.THREAT_INTEL,
                    SpecialistTaskTypeEnum.THREAT_INTEL_INVESTIGATION,
                    "task-ti-off",
                    {"iocs": [{"ioc_type": "ip", "value": "93.184.216.34"}]},
                    run_id="inv-total-unavail",
                )
            ],
        )
    )
    assert total_unavail.status == AgentExecutionStatusEnum.UNAVAILABLE
    assert total_unavail.completed_tasks == 0
    assert total_unavail.failed_tasks == 1


def test_timeout_clamping_and_bounded_transient_retry() -> None:
    """Adapter clamps timeout to min(envelope, context, specialist ceiling); broker retries <= 2."""
    ctx = build_security_context_from_principal(
        _principal(AuthRoleEnum.ANALYST), max_timeout_seconds=7.0
    )
    observed_timeouts: List[float] = []
    call_count = 0

    class _FlakyTimeoutCaptureSpecialist:
        agent_id = SpecialistAgentIdEnum.IOC
        supported_task_type = SpecialistTaskTypeEnum.IOC_INVESTIGATION

        async def execute(self, request: Any) -> SpecialistTaskResponse:
            nonlocal call_count
            call_count += 1
            observed_timeouts.append(request.timeout_seconds)
            return SpecialistTaskResponse(
                request_id=request.request_id,
                investigation_id=request.investigation_id,
                agent_id=self.agent_id,
                task_type=request.task_type,
                tenant_id=request.security_context.tenant_id,
                status=SpecialistOutcomeStatusEnum.UNAVAILABLE,
                evidence_sufficiency=EvidenceSufficiencyStatusEnum.UNAVAILABLE,
                summary="Transient dependency outage",
                error={
                    "category": "dependency_unavailable",
                    "code": "temp_down",
                    "message": "Temporary dependency outage",
                    "retryable": True,
                },
            )

    reg = AgentRegistry()
    reg.register(
        agent_id=SpecialistAgentIdEnum.IOC.value,
        supported_task_types=(SpecialistTaskTypeEnum.IOC_INVESTIGATION.value,),
        handler=build_real_specialist_adapter(
            _FlakyTimeoutCaptureSpecialist(), security_context=ctx
        ),
    )
    broker = AgentCommunicationBroker(
        MultiAgentSupervisor(reg), retry_backoff_seconds=0.0
    )
    res = asyncio.run(
        broker.dispatch_task(
            _envelope(
                SpecialistAgentIdEnum.IOC,
                SpecialistTaskTypeEnum.IOC_INVESTIGATION,
                "task-retry-1",
                {"iocs": [{"ioc_type": "ip", "value": "198.51.100.1"}]},
                timeout=30.0,
                max_retries=2,
            )
        )
    )
    assert res.status == AgentExecutionStatusEnum.UNAVAILABLE
    assert res.attempts == 3
    assert call_count == 3
    assert all(t == 7.0 for t in observed_timeouts)


def test_frontend_backend_evidence_ref_regex_parity_static() -> None:
    """Confirm Shreyash agents-api.ts STRICT_EVIDENCE_REF_RE matches Pranjal contracts.py."""
    repo_root = Path(__file__).resolve().parents[2]
    be_text = (
        repo_root / "backend" / "app" / "agents" / "specialists" / "contracts.py"
    ).read_text(encoding="utf-8")
    fe_text = (
        repo_root / "frontend" / "src" / "lib" / "agents-api.ts"
    ).read_text(encoding="utf-8")

    be_match = re.search(r'_STRICT_EVIDENCE_REF_RE\s*=\s*re\.compile\(\s*r"([^"]+)"', be_text)
    fe_match = re.search(r"const STRICT_EVIDENCE_REF_RE\s*=\s*/(.+)/;", fe_text)
    assert be_match is not None and fe_match is not None
    assert fe_match.group(1) == be_match.group(1)


def test_phase5_routes_remain_unmounted_and_flags_unchanged() -> None:
    """Confirm default OpenAPI paths stay at 44 and no Phase 5 routes or unsafe flags leaked."""
    paths = set(app.openapi()["paths"].keys())
    assert len(paths) == 44
    assert "/api/v1/agents" not in paths
    assert "/api/v1/investigations" not in paths
    assert "/api/v1/llm/context" not in paths
    assert "/api/v1/llm/generate-structured" not in paths

    for flag in (
        "LLM_ENABLED",
        "LLM_PROVISIONAL_ROUTES_ENABLED",
        "KNOWLEDGE_RAG_ENABLED",
        "TI_ENABLED",
        "TI_FEED_INGESTION_ENABLED",
        "TI_PERSISTENCE_ENABLED",
        "SIGMA_DETECTION_ENABLED",
        "WEEK7_ALERT_ORCHESTRATION_ENABLED",
        "DETERMINISTIC_ALERT_BRIDGE_ENABLED",
    ):
        assert getattr(settings, flag) is False, f"{flag} must remain False"
    assert EXPERIMENTAL_CITATION_ALIAS_ENABLED is False


async def _async_val(v: Any) -> Any:
    return v
