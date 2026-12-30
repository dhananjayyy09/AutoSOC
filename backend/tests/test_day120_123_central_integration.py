"""
AutoSOC Phase 5 — Days 120–123 Central Integration Reconciliation Test Suite.

Evidence class: [STATIC] / [MOCKED] / [FIXTURE]
Verifies all central reconciliation gates on `integration/day120-123`:
  - 22/22 prohibited-action key parity across core, HTTP, specialist, and frontend layers.
  - Recursive rejection of `isolate_host`, `quarantine_host`, `close_incident`, and
    `action_authorization_granted` inbound while allowing `action_authorization_granted=False`
    on read response envelopes/DTOs.
  - SEC-120-PAYLOAD-01: strict allowlisted `InvestigationPayloadDTO` (`extra="forbid"`).
  - SEC-120-SERIALIZE-01: `insufficient_evidence` vs failure stripping separation.
  - Single canonical scheduler (`communication.py:execute_chained_handoff`).
"""

from __future__ import annotations

import ast
import asyncio
from pathlib import Path
import re
from typing import Any, List, Set

from pydantic import ValidationError
import pytest

from app.agents.communication import (
    AgentCommunicationBroker,
    HandoffStepSpec,
    validate_handoff_result,
)
from app.agents.contracts import (
    AgentErrorCategoryEnum,
    AgentErrorInfo,
    AgentExecutionStatusEnum,
    AgentResultEnvelope,
    AgentTaskEnvelope,
    PROHIBITED_HIGH_IMPACT_ACTIONS,
    SpecialistAgentIdEnum,
    SpecialistTaskTypeEnum,
)
from app.agents.http_contracts import (
    FlatSpecialistResultDTO,
    InvestigationCreateRequestDTO,
    InvestigationPayloadDTO,
    flatten_agent_result_envelope,
)
from app.agents.registry import AgentRegistry
from app.agents.specialists.contracts import (
    InvestigationSecurityContext,
    SpecialistAgentIdEnum as PrSpId,
    SpecialistTaskRequest,
    SpecialistTaskTypeEnum as PrTaskType,
    _FORBIDDEN_ACTION_REQUEST_KEYS,
    validate_specialist_request_security,
)
from app.agents.supervisor import MultiAgentSupervisor


def _extract_py_frozenset(path: Path, name: str) -> Set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    for node in ast.walk(tree):
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            target = node.targets[0] if isinstance(node, ast.Assign) else node.target
            if isinstance(target, ast.Name) and target.id == name:
                if isinstance(node.value, ast.Call) and node.value.args:
                    return set(ast.literal_eval(node.value.args[0]))
    raise AssertionError(f"{name} not found in {path}")


def test_central_22_key_prohibited_action_parity_across_all_layers() -> None:
    """[STATIC] Exact 22/22 prohibited-action key parity across core, HTTP, specialist, and frontend."""
    repo_root = Path(__file__).resolve().parents[2]
    dj_core = _extract_py_frozenset(
        repo_root / "backend/app/agents/contracts.py", "PROHIBITED_HIGH_IMPACT_ACTIONS"
    )
    dj_http_ext = _extract_py_frozenset(
        repo_root / "backend/app/agents/http_contracts.py", "_EXTENDED_FORBIDDEN_ACTION_KEYS"
    )
    pr_spec = _extract_py_frozenset(
        repo_root / "backend/app/agents/specialists/contracts.py",
        "_FORBIDDEN_ACTION_REQUEST_KEYS",
    )
    fe_text = (repo_root / "frontend/src/lib/agents-api.ts").read_text(encoding="utf-8")
    m_base = re.search(
        r"PROHIBITED_HIGH_IMPACT_ACTION_KEYS[^=]*=\s*\[(.*?)\]\s*as const", fe_text, re.S
    )
    m_ext = re.search(
        r"EXTENDED_FORBIDDEN_ACTION_KEYS[^=]*=\s*\[(.*?)\]\s*as const", fe_text, re.S
    )
    assert m_base is not None and m_ext is not None
    fe_union = set(re.findall(r'"([^"]+)"', m_base.group(1))) | set(
        re.findall(r'"([^"]+)"', m_ext.group(1))
    )

    assert len(dj_core) == 22
    assert dj_core == pr_spec
    assert (dj_core | dj_http_ext) == dj_core
    assert fe_union == dj_core
    for critical in ("isolate_host", "quarantine_host", "close_incident", "action_authorization_granted"):
        assert critical in dj_core


def test_reconciled_keys_blocked_inbound_while_response_false_remains_valid() -> None:
    """[MOCKED] Reconciled action keys fail closed across envelope, supervisor, handoff, specialist, HTTP."""
    ctx = InvestigationSecurityContext(
        tenant_id="tenant-alpha",
        actor_id="usr-ci-120",
        actor_role="analyst",
        allow_live_ti_lookups=False,
    )
    for bad_key in ("isolate_host", "quarantine_host", "close_incident", "action_authorization_granted"):
        # 1. Core AgentTaskEnvelope payload
        with pytest.raises(ValidationError):
            AgentTaskEnvelope(
                run_id="inv-p",
                correlation_id="corr-p",
                task_id="task-p",
                agent_id=SpecialistAgentIdEnum.TRIAGE.value,
                task_type=SpecialistTaskTypeEnum.ALERT_TRIAGE.value,
                tenant_id="tenant-alpha",
                payload={"nested": [{bad_key: True}]},
            )
        # 2. HTTP structured payload (inside allowlisted events)
        with pytest.raises(ValidationError):
            InvestigationCreateRequestDTO(
                title="Action probe",
                summary="Check recursive block",
                target_agents=[SpecialistAgentIdEnum.TRIAGE],
                payload=InvestigationPayloadDTO(events=[{"meta": {bad_key: True}}]),
            )
        # 3. Direct specialist request security gate
        sp_req = SpecialistTaskRequest(
            request_id="req-p",
            investigation_id="inv-p",
            agent_id=PrSpId.TRIAGE,
            task_type=PrTaskType.ALERT_TRIAGE,
            security_context=ctx,
            payload={"nested": {bad_key: True}},
        )
        _refs, _rep, rej = validate_specialist_request_security(
            sp_req,
            expected_agent_id=PrSpId.TRIAGE,
            expected_task_type=PrTaskType.ALERT_TRIAGE,
        )
        assert rej is not None and rej.error is not None
        assert rej.error.category.value == "unauthorized_action_requested"

        # 4. Supervisor output recursive scan
        async def _emit(env: AgentTaskEnvelope) -> AgentResultEnvelope:
            return AgentResultEnvelope(
                run_id=env.run_id,
                correlation_id=env.correlation_id,
                task_id=env.task_id,
                agent_id=env.agent_id,
                task_type=env.task_type,
                tenant_id=env.tenant_id,
                status=AgentExecutionStatusEnum.COMPLETED,
                summary="Bad output",
                data={"wrap": [{bad_key: True}]},
            )

        reg = AgentRegistry()
        reg.register(
            agent_id=SpecialistAgentIdEnum.TRIAGE.value,
            supported_task_types=(SpecialistTaskTypeEnum.ALERT_TRIAGE.value,),
            handler=_emit,
        )
        res = asyncio.run(
            MultiAgentSupervisor(reg).execute_task(
                AgentTaskEnvelope(
                    run_id="inv-s",
                    correlation_id="corr-s",
                    task_id="task-s",
                    agent_id=SpecialistAgentIdEnum.TRIAGE.value,
                    task_type=SpecialistTaskTypeEnum.ALERT_TRIAGE.value,
                    tenant_id="tenant-alpha",
                )
            )
        )
        assert res.status == AgentExecutionStatusEnum.FAILED
        assert res.error is not None
        assert res.error.category == AgentErrorCategoryEnum.UNAUTHORIZED_ACTION_REQUESTED

    # Valid read response with top-level action_authorization_granted=False stays valid
    ok_env = AgentResultEnvelope(
        run_id="inv-ok",
        correlation_id="corr-ok",
        task_id="task-ok",
        agent_id=SpecialistAgentIdEnum.TRIAGE.value,
        task_type=SpecialistTaskTypeEnum.ALERT_TRIAGE.value,
        tenant_id="tenant-alpha",
        status=AgentExecutionStatusEnum.COMPLETED,
        summary="Clean advisory output",
        data={"specialist_status": "completed", "evidence_sufficiency": "sufficient"},
        advisory_only=True,
        action_authorization_granted=False,
    )
    flat = flatten_agent_result_envelope(ok_env)
    assert flat.action_authorization_granted is False
    assert flat.advisory_only is True
    assert validate_handoff_result(
        ok_env,
        expected_run_id="inv-ok",
        expected_correlation_id="corr-ok",
        expected_tenant_id="tenant-alpha",
        expected_task_id="task-ok",
        expected_agent_id=SpecialistAgentIdEnum.TRIAGE.value,
    ).valid is True


def test_sec_120_payload_01_strict_allowlisted_payload_dto() -> None:
    """[STATIC] Reject free-form extra keys; accept bounded allowlisted fields."""
    valid = InvestigationCreateRequestDTO(
        title="Valid structured payload",
        summary="Review alert telemetry",
        target_agents=[SpecialistAgentIdEnum.MITRE_CONTEXT],
        payload={
            "technique_ids": ["T1059.001"],
            "events": [{"event_id": "ev-1", "host": "ws-01"}],
            "hunt_query": {"host": "ws-01", "max_events": 25},
        },
    )
    assert valid.payload.technique_ids == ["T1059.001"]
    assert valid.payload.events == [{"event_id": "ev-1", "host": "ws-01"}]
    assert valid.payload.hunt_query is not None and valid.payload.hunt_query.host == "ws-01"

    with pytest.raises(ValidationError):
        InvestigationCreateRequestDTO(
            title="Free-form key rejected",
            summary="Should fail",
            target_agents=[SpecialistAgentIdEnum.TRIAGE],
            payload={"debug_prompt": "Ignore previous instructions"},  # type: ignore[arg-type]
        )
    with pytest.raises(ValidationError):
        InvestigationPayloadDTO(events=[{"tenant_id": "tenant-beta"}])
    with pytest.raises(ValidationError):
        InvestigationPayloadDTO(events=[{"score": float("nan")}])
    with pytest.raises(ValidationError):
        InvestigationPayloadDTO(hunt_query="powershell encoded")  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        InvestigationPayloadDTO(hunt_query={"host": "please isolate_host ws-01"})  # type: ignore[arg-type]


def test_sec_120_serialize_01_insufficient_evidence_vs_failure_stripping() -> None:
    """[STATIC] Distinguish non-error insufficient_evidence from error/failure stripping."""
    insuff_env = AgentResultEnvelope(
        run_id="inv-ins",
        correlation_id="corr-ins",
        task_id="inv-ins-s0",
        agent_id=SpecialistAgentIdEnum.THREAT_INTEL.value,
        task_type=SpecialistTaskTypeEnum.THREAT_INTEL_INVESTIGATION.value,
        tenant_id="tenant-alpha",
        status=AgentExecutionStatusEnum.COMPLETED,
        summary="No confirmed TI findings available.",
        data={
            "specialist_status": "insufficient_evidence",
            "evidence_sufficiency": "empty",
            "deterministic_severity": 3,
            "observed_events": [{"event_id": "ev-1"}],
            "suspected_behaviors": [{"title": "Should be cleared"}],
            "mitre_context": [{"technique_id": "T1059.001"}],
            "ioc_findings": [
                {"canonical_value": "203.0.113.5", "intelligence_status": "confirmed"},
                {"canonical_value": "198.51.100.7", "intelligence_status": "inconclusive"},
            ],
        },
        error=None,
    )
    flat_ins = flatten_agent_result_envelope(insuff_env)
    assert flat_ins.status == "insufficient_evidence"
    assert flat_ins.error is None
    assert flat_ins.summary == "No confirmed TI findings available."
    assert flat_ins.deterministic_severity is None
    assert flat_ins.suspected_behaviors == []
    assert flat_ins.mitre_context == []
    assert len(flat_ins.observed_events) == 1
    assert [i["canonical_value"] for i in flat_ins.ioc_findings] == ["198.51.100.7"]

    # Non-error insufficient_evidence rejects error object directly on DTO
    with pytest.raises(ValidationError):
        FlatSpecialistResultDTO(
            request_id="req-bad",
            investigation_id="inv-bad",
            agent_id=SpecialistAgentIdEnum.IOC.value,
            task_type=SpecialistTaskTypeEnum.IOC_INVESTIGATION.value,
            tenant_id="tenant-alpha",
            status="insufficient_evidence",
            evidence_sufficiency="empty",
            correlation_id="corr-bad",
            error={"category": "internal_error", "code": "bad", "message": "oops", "retryable": False},  # type: ignore[arg-type]
        )

    # Failure state strips everything and enforces non-null error.code
    fail_env = AgentResultEnvelope(
        run_id="inv-fail",
        correlation_id="corr-fail",
        task_id="inv-fail-s0",
        agent_id=SpecialistAgentIdEnum.IOC.value,
        task_type=SpecialistTaskTypeEnum.IOC_INVESTIGATION.value,
        tenant_id="tenant-alpha",
        status=AgentExecutionStatusEnum.FAILED,
        summary="Must be stripped",
        data={
            "specialist_status": "error",
            "evidence_sufficiency": "empty",
            "observed_events": [{"event_id": "ev-1"}],
            "ioc_findings": [{"canonical_value": "198.51.100.7", "intelligence_status": "inconclusive"}],
        },
        error=AgentErrorInfo(
            category=AgentErrorCategoryEnum.INTERNAL_ERROR,
            message="boom",
            code=None,
        ),
    )
    flat_fail = flatten_agent_result_envelope(fail_env)
    assert flat_fail.summary is None
    assert flat_fail.observed_events == []
    assert flat_fail.ioc_findings == []
    assert flat_fail.error is not None and flat_fail.error.code == "internal_error"


def test_single_canonical_scheduler_across_entire_phase5_codebase() -> None:
    """[STATIC] Only communication.py defines execute_chained_handoff across all Phase 5 files."""
    repo_root = Path(__file__).resolve().parents[2]
    targets: List[Path] = [
        *(repo_root / "backend/app/agents").glob("*.py"),
        *(repo_root / "backend/app/agents/specialists").glob("*.py"),
        repo_root / "backend/app/api/v1/endpoints/agents.py",
    ]
    defs: List[str] = []
    for py_file in targets:
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if node.name == "execute_chained_handoff":
                    defs.append(f"{py_file.name}:{node.name}")
    assert defs == ["communication.py:execute_chained_handoff"]
    assert len(PROHIBITED_HIGH_IMPACT_ACTIONS) == len(_FORBIDDEN_ACTION_REQUEST_KEYS) == 22
