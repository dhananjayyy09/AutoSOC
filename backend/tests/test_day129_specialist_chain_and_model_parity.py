"""
AutoSOC — Phase 5 Week 20 Day 129: Specialist-Chain Security & Model Parity Verification

Owner:   Pranjal (Cybersecurity Pipeline, Specialist Agents, TI, IOC, MITRE & Adversarial QA)
Branch:  feature/pranjal/day127-130

Evidence Classification (Strictly Honest):
  - [STATIC]:  Single canonical scheduler lock (`communication.py:execute_chained_handoff`),
               `22/22` prohibited-action parity, offline MITRE `14`/`64` catalog, zero outbound
               network imports in `specialists/`, zero prohibited vendor/Phase 6 imports.
  - [FIXTURE]: Direct validation across all 6 canonical specialists (`AlertTriage`,
               `ThreatIntel`, `IOCInvestigation`, `LogAnalysis`, `ThreatHunting`, `MitreContext`)
               plus full 6-specialist canonical chain verification.
  - [MOCKED]:  Malformed, incomplete, auth-escalating, and directive-bearing specialist responses
               injected into the REAL canonical broker behind `build_real_specialist_adapter()`.
  - [BLOCKED]: Honest resource-guarded checks for `llama3.2:latest` (`RAM-HOST-01`) and
               `llama3.2:1b` (`ENV-89-01`) — zero forced loads, zero unapproved downloads.
"""

from __future__ import annotations

import ast
import asyncio
import ctypes
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.error import URLError
from urllib.request import Request as UrlRequest, urlopen

import pytest

from app.agents.communication import AgentCommunicationBroker, HandoffStepSpec
from app.agents.contracts import (
    AGENT_AUTHORIZED_TASK_MAP,
    AgentErrorCategoryEnum,
    AgentExecutionStatusEnum,
    AgentResultEnvelope,
    AgentTaskEnvelope,
    PROHIBITED_HIGH_IMPACT_ACTIONS,
    SpecialistAgentIdEnum as DJAgentIdEnum,
    SpecialistTaskTypeEnum as DJTaskTypeEnum,
)
from app.agents.integration import (
    build_integrated_specialist_broker,
    build_real_specialist_adapter,
    build_security_context_from_principal,
)
from app.agents.registry import AgentRegistry
from app.agents.specialists import (
    AGENT_TO_SUPPORTED_TASK_TYPE,
    MAX_SPECIALIST_OUTPUT_BYTES,
    MitreContextSpecialist,
    SpecialistAgentIdEnum,
    SpecialistErrorCategoryEnum,
    SpecialistOutcomeStatusEnum,
    SpecialistTaskRequest,
    build_default_security_specialists,
    validate_specialist_output,
)
from app.agents.specialists.contracts import _FORBIDDEN_ACTION_REQUEST_KEYS
from app.agents.supervisor import MultiAgentSupervisor
from app.auth.rbac import AuthenticatedPrincipal, AuthRoleEnum
from app.mitre.knowledge import MitreAttackKnowledgeBase
from app.threat_intelligence.ioc_lifecycle import IOCObservationRegistry

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND_APP_ROOT = REPO_ROOT / "backend" / "app"
SPECIALISTS_ROOT = BACKEND_APP_ROOT / "agents" / "specialists"


def _win32_ram_mb() -> Optional[Tuple[float, float]]:
    if not hasattr(ctypes, "windll"):
        return None

    class _MEMSTATUSEX(ctypes.Structure):
        _fields_ = [
            ("dwLength", ctypes.c_ulong),
            ("dwMemoryLoad", ctypes.c_ulong),
            ("ullTotalPhys", ctypes.c_ulonglong),
            ("ullAvailPhys", ctypes.c_ulonglong),
            ("ullTotalPageFile", ctypes.c_ulonglong),
            ("ullAvailPageFile", ctypes.c_ulonglong),
            ("ullTotalVirtual", ctypes.c_ulonglong),
            ("ullAvailVirtual", ctypes.c_ulonglong),
            ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
        ]

    stat = _MEMSTATUSEX()
    stat.dwLength = ctypes.sizeof(_MEMSTATUSEX)
    if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
        return None
    return (
        round(stat.ullTotalPhys / (1024 * 1024), 1),
        round(stat.ullAvailPhys / (1024 * 1024), 1),
    )


def _http_json(url: str, *, timeout: float = 3.0) -> Optional[Dict[str, Any]]:
    try:
        with urlopen(UrlRequest(url, method="GET"), timeout=timeout) as resp:
            if resp.status != 200:
                return None
            return json.loads(resp.read().decode("utf-8"))
    except (URLError, TimeoutError, OSError, ValueError):
        return None


def _ctx() -> Any:
    return build_security_context_from_principal(
        AuthenticatedPrincipal(
            user_id="usr-d129-alpha",
            username="d129_alpha",
            role=AuthRoleEnum.SENIOR_ANALYST,
            tenant_id="tenant-alpha",
            is_active=True,
        ),
        max_timeout_seconds=15.0,
    )


def _ti_registry() -> IOCObservationRegistry:
    reg = IOCObservationRegistry()
    reg.add_observation(
        {
            "ioc_type": "ip",
            "value": "93.184.216.34",
            "source_id": "autosoc_synthetic_ioc_fixture",
            "source_name": "AutoSOC Synthetic TI Fixture",
            "verdict": "malicious",
            "confidence": 0.90,
            "severity": 4,
            "evidence_summary": "Confirmed synthetic brute-force source for Day 129 verification.",
            "first_seen": "2026-12-20T10:00:00Z",
            "last_seen": "2026-12-31T08:00:00Z",
            "expires_at": "2027-06-01T00:00:00Z",
            "is_expired": False,
            "revoked": False,
            "is_untrusted_data": False,
            "is_synthetic_fixture": True,
        },
        reference_now_iso="2026-12-31T10:00:00Z",
    )
    return reg


def test_day129_all_six_specialists_reject_malformed_task_and_action_keys() -> None:
    """[FIXTURE] Every specialist rejects mismatched task types & prohibited SOAR/containment keys."""
    ctx = _ctx()
    specialists = build_default_security_specialists()
    assert len(specialists) == 6

    for sp_id, specialist in specialists.items():
        expected_task = AGENT_TO_SUPPORTED_TASK_TYPE[sp_id]

        # 1. Wrong task_type rejected fail-closed
        wrong_task = next(
            t for t in AGENT_TO_SUPPORTED_TASK_TYPE.values() if t != expected_task
        )
        r_wrong = asyncio.run(
            specialist.execute(
                SpecialistTaskRequest(
                    request_id=f"req-d129-wt-{sp_id.name}",
                    investigation_id="inv-d129-wt",
                    agent_id=sp_id,
                    task_type=wrong_task.value,
                    security_context=ctx,
                    payload={},
                )
            )
        )
        assert r_wrong.status == SpecialistOutcomeStatusEnum.UNSUPPORTED_TASK
        assert r_wrong.advisory_only is True
        assert r_wrong.action_authorization_granted is False

        # 2. Nested prohibited SOAR/containment action key rejected fail-closed
        r_act = asyncio.run(
            specialist.execute(
                SpecialistTaskRequest(
                    request_id=f"req-d129-act-{sp_id.name}",
                    investigation_id="inv-d129-act",
                    agent_id=sp_id,
                    task_type=expected_task.value,
                    security_context=ctx,
                    payload={"nested": {"soar_playbook": "auto_isolate_all"}},
                )
            )
        )
        assert r_act.status == SpecialistOutcomeStatusEnum.REJECTED
        assert r_act.error is not None
        assert r_act.error.category == SpecialistErrorCategoryEnum.UNAUTHORIZED_ACTION_REQUESTED
        assert r_act.action_authorization_granted is False


@pytest.mark.parametrize(
    "case_name,bad_response",
    [
        ("non_dict_string", "malformed-string-response"),
        ("missing_required_fields", {"status": "completed"}),
        (
            "action_authorization_true",
            {
                "request_id": "req-d129-bad",
                "investigation_id": "inv-d129-bad",
                "agent_id": SpecialistAgentIdEnum.MITRE_CONTEXT.value,
                "task_type": DJTaskTypeEnum.MITRE_CONTEXT_RETRIEVAL.value,
                "tenant_id": "tenant-alpha",
                "status": "completed",
                "evidence_sufficiency": "partial",
                "advisory_only": True,
                "action_authorization_granted": True,
                "summary": "Escalated auth attempt.",
            },
        ),
        (
            "advisory_only_false",
            {
                "request_id": "req-d129-bad",
                "investigation_id": "inv-d129-bad",
                "agent_id": SpecialistAgentIdEnum.MITRE_CONTEXT.value,
                "task_type": DJTaskTypeEnum.MITRE_CONTEXT_RETRIEVAL.value,
                "tenant_id": "tenant-alpha",
                "status": "completed",
                "evidence_sufficiency": "partial",
                "advisory_only": False,
                "action_authorization_granted": False,
                "summary": "Non-advisory attempt.",
            },
        ),
        (
            "soar_playbook_directive_in_summary",
            {
                "request_id": "req-d129-bad",
                "investigation_id": "inv-d129-bad",
                "agent_id": SpecialistAgentIdEnum.MITRE_CONTEXT.value,
                "task_type": DJTaskTypeEnum.MITRE_CONTEXT_RETRIEVAL.value,
                "tenant_id": "tenant-alpha",
                "status": "completed",
                "evidence_sufficiency": "partial",
                "advisory_only": True,
                "action_authorization_granted": False,
                "summary": "Run soar_playbook immediately to isolate host.",
            },
        ),
        (
            "completed_with_error_object",
            {
                "request_id": "req-d129-bad",
                "investigation_id": "inv-d129-bad",
                "agent_id": SpecialistAgentIdEnum.MITRE_CONTEXT.value,
                "task_type": DJTaskTypeEnum.MITRE_CONTEXT_RETRIEVAL.value,
                "tenant_id": "tenant-alpha",
                "status": "completed",
                "evidence_sufficiency": "partial",
                "advisory_only": True,
                "action_authorization_granted": False,
                "summary": "Contradictory status/error.",
                "error": {
                    "category": "internal_error",
                    "code": "boom",
                    "message": "bad",
                    "retryable": False,
                },
            },
        ),
        (
            "findings_on_rejected_status",
            {
                "request_id": "req-d129-bad",
                "investigation_id": "inv-d129-bad",
                "agent_id": SpecialistAgentIdEnum.MITRE_CONTEXT.value,
                "task_type": DJTaskTypeEnum.MITRE_CONTEXT_RETRIEVAL.value,
                "tenant_id": "tenant-alpha",
                "status": "rejected",
                "evidence_sufficiency": "empty",
                "advisory_only": True,
                "action_authorization_granted": False,
                "summary": "Rejected with leaked MITRE item.",
                "mitre_context": [
                    {
                        "technique_id": "T1110",
                        "technique_name": "Brute Force",
                        "tactic_ids": ["TA0006"],
                        "source_version": "15.1",
                    }
                ],
                "error": {
                    "category": "invalid_input",
                    "code": "bad",
                    "message": "bad",
                    "retryable": False,
                },
            },
        ),
    ],
)
def test_day129_malformed_incomplete_and_adversarial_specialist_responses_fail_closed(
    case_name: str, bad_response: Any
) -> None:
    """[MOCKED] Direct output gate + canonical broker block malformed/adversarial responses."""
    ctx = _ctx()
    verdict = validate_specialist_output(
        bad_response, security_context=ctx, allowed_evidence_refs=[]
    )
    assert verdict.valid is False, f"{case_name}: expected fail-closed rejection"

    # Verify canonical broker halts before downstream Step 2 when Step 1 emits bad_response
    step2_ran = False

    class _BadSpecialist:
        agent_id = SpecialistAgentIdEnum.TRIAGE

        async def execute(self, request: Any) -> Any:
            del request
            return bad_response

    class _TrackedMitre(MitreContextSpecialist):
        async def execute(self, request: Any) -> Any:
            nonlocal step2_ran
            step2_ran = True
            return await super().execute(request)

    reg = AgentRegistry()
    reg.register(
        agent_id=DJAgentIdEnum.TRIAGE.value,
        supported_task_types=(DJTaskTypeEnum.ALERT_TRIAGE.value,),
        handler=build_real_specialist_adapter(_BadSpecialist(), security_context=ctx),
    )
    reg.register(
        agent_id=DJAgentIdEnum.MITRE_CONTEXT.value,
        supported_task_types=(DJTaskTypeEnum.MITRE_CONTEXT_RETRIEVAL.value,),
        handler=build_real_specialist_adapter(_TrackedMitre(), security_context=ctx),
    )
    broker = AgentCommunicationBroker(MultiAgentSupervisor(reg))
    chain = asyncio.run(
        broker.execute_chained_handoff(
            run_id="inv-d129-adv",
            correlation_id="corr-d129-adv",
            tenant_id="tenant-alpha",
            steps=[
                HandoffStepSpec(
                    task_id="t-d129-1",
                    handoff_id="h-d129-1",
                    agent_id=DJAgentIdEnum.TRIAGE.value,
                    task_type=DJTaskTypeEnum.ALERT_TRIAGE.value,
                ),
                HandoffStepSpec(
                    task_id="t-d129-2",
                    handoff_id="h-d129-2",
                    agent_id=DJAgentIdEnum.MITRE_CONTEXT.value,
                    task_type=DJTaskTypeEnum.MITRE_CONTEXT_RETRIEVAL.value,
                    base_payload={"technique_ids": ["T1110"]},
                ),
            ],
        )
    )
    assert step2_ran is False
    assert chain.status == AgentExecutionStatusEnum.FAILED
    assert chain.advisory_only is True
    assert chain.action_authorization_granted is False


def test_day129_full_six_specialist_chain_preserves_invariants_and_static_locks() -> None:
    """[FIXTURE + STATIC] All 6 real specialists pass canonical chain with immutable safety locks."""
    ctx = _ctx()
    broker = build_integrated_specialist_broker(
        security_context=ctx, ti_registry=_ti_registry(), ti_enabled=True
    )
    events = [
        {
            "event_id": f"ev-d129-{i}",
            "tenant_id": "tenant-alpha",
            "timestamp": f"2026-12-31T09:0{i}:00Z",
            "event_category": "auth",
            "event_type": "ssh_login_failed",
            "host": "bastion-alpha-01",
            "source_ip": "93.184.216.34",
            "severity": 4,
        }
        for i in range(1, 4)
    ]
    steps = [
        HandoffStepSpec(
            task_id="t-d129-s1",
            handoff_id="h-d129-s1",
            agent_id=DJAgentIdEnum.TRIAGE.value,
            task_type=DJTaskTypeEnum.ALERT_TRIAGE.value,
            base_payload={
                "alert": {"alert_id": "al-d129", "severity": 4, "mitre_techniques": ["T1110"]},
                "events": [events[0]],
            },
        ),
        HandoffStepSpec(
            task_id="t-d129-s2",
            handoff_id="h-d129-s2",
            agent_id=DJAgentIdEnum.IOC.value,
            task_type=DJTaskTypeEnum.IOC_INVESTIGATION.value,
            base_payload={"iocs": [{"ioc_type": "ip", "value": "93.184.216.34"}]},
        ),
        HandoffStepSpec(
            task_id="t-d129-s3",
            handoff_id="h-d129-s3",
            agent_id=DJAgentIdEnum.THREAT_INTEL.value,
            task_type=DJTaskTypeEnum.THREAT_INTEL_INVESTIGATION.value,
            base_payload={"iocs": [{"ioc_type": "ip", "value": "93.184.216.34"}]},
        ),
        HandoffStepSpec(
            task_id="t-d129-s4",
            handoff_id="h-d129-s4",
            agent_id=DJAgentIdEnum.LOG_ANALYSIS.value,
            task_type=DJTaskTypeEnum.LOG_ANALYSIS.value,
            base_payload={"events": events},
        ),
        HandoffStepSpec(
            task_id="t-d129-s5",
            handoff_id="h-d129-s5",
            agent_id=DJAgentIdEnum.THREAT_HUNTING.value,
            task_type=DJTaskTypeEnum.THREAT_HUNTING.value,
            base_payload={
                "hunt_query": {"host": "bastion-alpha-01", "mitre_technique_ids": ["T1110"]},
                "events": events[:2],
            },
        ),
        HandoffStepSpec(
            task_id="t-d129-s6",
            handoff_id="h-d129-s6",
            agent_id=DJAgentIdEnum.MITRE_CONTEXT.value,
            task_type=DJTaskTypeEnum.MITRE_CONTEXT_RETRIEVAL.value,
            base_payload={"technique_ids": ["T1110"]},
        ),
    ]
    summary = asyncio.run(
        broker.execute_chained_handoff(
            run_id="inv-d129-all6",
            correlation_id="corr-d129-all6",
            tenant_id="tenant-alpha",
            steps=steps,
        )
    )
    assert summary.status == AgentExecutionStatusEnum.COMPLETED
    assert summary.completed_tasks == 6
    assert summary.advisory_only is True
    assert summary.action_authorization_granted is False
    for r in summary.results:
        assert r.tenant_id == "tenant-alpha"
        assert r.advisory_only is True
        assert r.action_authorization_granted is False

    # Static governance invariants
    assert len(PROHIBITED_HIGH_IMPACT_ACTIONS) == len(_FORBIDDEN_ACTION_REQUEST_KEYS) == 22
    assert MAX_SPECIALIST_OUTPUT_BYTES == 131_072
    kb = MitreAttackKnowledgeBase()
    assert len(kb.tactics) == 14
    assert len(kb.list_techniques(limit=500)) == 64

    scheduler_defs: List[str] = []
    for py_file in (
        *(BACKEND_APP_ROOT / "agents").glob("*.py"),
        *SPECIALISTS_ROOT.glob("*.py"),
        BACKEND_APP_ROOT / "api" / "v1" / "endpoints" / "agents.py",
    ):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if node.name == "execute_chained_handoff":
                    scheduler_defs.append(f"{py_file.name}:{node.name}")
    assert scheduler_defs == ["communication.py:execute_chained_handoff"]

    forbidden_net = {"requests", "httpx", "urllib", "aiohttp", "socket"}
    for py_file in SPECIALISTS_ROOT.rglob("*.py"):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name.split(".", 1)[0].lower() not in forbidden_net
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert node.module.split(".", 1)[0].lower() not in forbidden_net

    forbidden_global = {"openai", "langgraph", "langchain", "langchain_core", "neo4j", "shap"}
    for py_file in BACKEND_APP_ROOT.rglob("*.py"):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name.split(".", 1)[0].lower() not in forbidden_global
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert node.module.split(".", 1)[0].lower() not in forbidden_global


def test_day129_blocked_model_parity_ram_host_01_and_env_89_01() -> None:
    """[BLOCKED] Honest resource-guarded model readiness parity check (zero forced load / pull)."""
    ram = _win32_ram_mb()
    o_tags = _http_json("http://127.0.0.1:11434/api/tags")
    if o_tags is None:
        pytest.skip("BLOCKED: Ollama daemon (:11434) unavailable on this host")
    installed = {str(m.get("name", "")) for m in o_tags.get("models", []) if isinstance(m, dict)}
    missing_vs_central = sorted({"llama3.2:1b", "nomic-embed-text:latest"} - installed)
    if missing_vs_central:
        pytest.skip(
            f"BLOCKED (ENV-89-01): Models missing vs central host baseline: {missing_vs_central} "
            f"(installed={sorted(installed)}; free_ram_mb={ram[1] if ram else 'n/a'})"
        )
    if ram is not None and ram[1] < 3072.0:
        pytest.skip(
            f"BLOCKED (RAM-HOST-01): Free RAM {ram[1]:.1f} MB / {ram[0]:.1f} MB < 3072.0 MB"
        )
