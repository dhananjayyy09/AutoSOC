"""
AutoSOC — Phase 5 Week 20 Days 131–133: Evidence-Reference & Specialist Contract Adversarial Audit

Owner:   Pranjal (Cybersecurity Pipeline, Specialist Agents, TI, IOC, MITRE & Adversarial QA)
Branch:  feature/pranjal/day131-133
Base:    develop @ 774aece3d874cc7bd4d5598b4922999f67ac3e2e

Evidence Classification:
  - [STATIC]:  Regex/helper parity between backend & frontend `agents-api.ts`, direct
               `validate_specialist_output()` checks across all 5 nested evidence-ref surfaces,
               and serializer characterization.
  - [FIXTURE]: Direct invocation of specialist agents and isolated staging HTTP tests for
               traversal/encoded/malformed refs, IOC/event/hunt-query DTO boundaries, unknown
               fields, tenant isolation, timestamps, and severity limits.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
import re
import secrets
from typing import Any, Dict, Tuple

from fastapi.testclient import TestClient
from pydantic import ValidationError
import pytest

from app.agents.contracts import (
    AgentExecutionStatusEnum,
    AgentResultEnvelope,
    STRICT_EVIDENCE_REF_RE,
    SpecialistAgentIdEnum,
    SpecialistTaskTypeEnum,
    is_safe_evidence_ref,
)
from app.agents.http_contracts import (
    HuntQueryDTO,
    InvestigationCreateRequestDTO,
    flatten_agent_result_envelope,
)
from app.agents.specialists.contracts import (
    EvidenceSufficiencyStatusEnum,
    InvestigationSecurityContext,
    SpecialistAgentIdEnum as PrAgentId,
    SpecialistErrorCategoryEnum,
    SpecialistOutcomeStatusEnum,
    SpecialistTaskRequest,
    SpecialistTaskTypeEnum as PrTaskType,
    _STRICT_EVIDENCE_REF_RE,
    validate_specialist_output,
)
from app.agents.specialists.handoff_security import validate_upstream_result_for_handoff
from app.agents.specialists.log_hunt_mitre import LogAnalysisSpecialist, ThreatHuntingSpecialist
from app.agents.specialists.triage_ti_ioc import AlertTriageSpecialist
from app.auth.rbac import AuthRoleEnum, get_token_verifier
from app.auth.security import LocalJwtTokenVerifier, create_signed_jwt
from app.core.config import Settings
from main import create_app

REPO_ROOT = Path(__file__).resolve().parents[2]


def _ctx(tenant_id: str = "tenant-alpha") -> InvestigationSecurityContext:
    return InvestigationSecurityContext(
        tenant_id=tenant_id,
        actor_id="usr-p132-alpha",
        actor_role="analyst",
        allow_live_ti_lookups=False,
    )


def _make_staging_client() -> Tuple[TestClient, str]:
    secret = secrets.token_urlsafe(48)
    verifier = LocalJwtTokenVerifier(
        secret=secret, issuer="autosoc-api", audience="autosoc-operators"
    )
    cfg = Settings(
        _env_file=None,
        APP_ENV="staging",
        AGENTS_ROUTES_ENABLED=True,
        LLM_PROVISIONAL_ROUTES_ENABLED=False,
        LLM_ENABLED=False,
        KNOWLEDGE_RAG_ENABLED=False,
        TI_ENABLED=False,
        WEEK7_RATE_LIMIT_ENABLED=False,
    )
    app = create_app(settings_override=cfg)
    app.dependency_overrides[get_token_verifier] = lambda: verifier
    tok, _ = create_signed_jwt(
        secret=secret,
        user_id="usr-p132-alpha",
        username="p132_alpha",
        role=AuthRoleEnum.ANALYST,
        tenant_id="tenant-alpha",
        issuer="autosoc-api",
        audience="autosoc-operators",
        expires_in_seconds=300,
    )
    return TestClient(app), tok


def _make_token_for_tenant(secret: str, tenant_id: str, user_id: str) -> str:
    tok, _ = create_signed_jwt(
        secret=secret,
        user_id=user_id,
        username=user_id,
        role=AuthRoleEnum.ANALYST,
        tenant_id=tenant_id,
        issuer="autosoc-api",
        audience="autosoc-operators",
        expires_in_seconds=300,
    )
    return tok


# ---------------------------------------------------------------------------
# C1. Direct Specialist Output Gate Evidence-Ref Hardening (`EVIDENCE-REF-SPECIALIST-GATE-131`)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "surface_key,bad_ref,payload_entry",
    [
        ("evidence_refs_used", "rag:../escape", ["rag:../escape"]),
        ("observed_events", "event:/etc/passwd", [{"evidence_ref": "event:/etc/passwd", "event_id": "e1", "tenant_id": "tenant-alpha", "sanitized_summary": "x"}]),
        ("suspected_behaviors", "rag:a//b", [{"hypothesis_id": "h1", "title": "T", "description": "D", "supporting_evidence_refs": ["rag:a//b"], "mitre_technique_ids": ["T1110"]}]),
        ("ioc_findings", "ioc:%2e%2e/x", [{"ioc_type": "ip", "canonical_value": "93.184.216.34", "canonical_ioc_id": "ioc-12345678", "verdict": "unknown", "intelligence_status": "unavailable", "evidence_refs": ["ioc:%2e%2e/x"]}]),
        ("mitre_context", "mitre:/T1110", [{"technique_id": "T1110", "technique_name": "Brute Force", "tactic_ids": ["TA0006"], "source_version": "15.1", "supporting_evidence_refs": ["mitre:/T1110"]}]),
    ],
)
def test_day132_validate_specialist_output_blocks_unsafe_refs_even_if_allowlisted(
    surface_key: str, bad_ref: str, payload_entry: Any
) -> None:
    """
    [STATIC] Regression lock for hardened `validate_specialist_output()`: rejects traversal,
    leading-slash, double-slash, and encoded refs across ALL 5 nested output surfaces even when
    an upstream caller accidentally appended `bad_ref` into `allowed_evidence_refs`.
    """
    raw: Dict[str, Any] = {
        "request_id": "req-p132-ref",
        "investigation_id": "inv-p132-ref",
        "agent_id": PrAgentId.TRIAGE.value,
        "task_type": PrTaskType.ALERT_TRIAGE.value,
        "tenant_id": "tenant-alpha",
        "status": SpecialistOutcomeStatusEnum.COMPLETED.value,
        "evidence_sufficiency": EvidenceSufficiencyStatusEnum.PARTIAL.value,
        "advisory_only": True,
        "action_authorization_granted": False,
        "summary": "Safe summary.",
        surface_key: payload_entry,
    }
    res = validate_specialist_output(
        raw,
        security_context=_ctx(),
        allowed_evidence_refs=[bad_ref],
    )
    assert res.valid is False
    assert "unauthorized_evidence_reference" in res.violation_codes
    assert res.error is not None
    assert res.error.category == SpecialistErrorCategoryEnum.UNAUTHORIZED_EVIDENCE_REFERENCE


@pytest.mark.parametrize("bad_id", ["../escape", "/etc/passwd", "a//b", "ev%2e%2e", "ev with space"])
def test_day132_direct_specialists_now_reject_unsafe_generated_evidence_refs(bad_id: str) -> None:
    """
    [FIXTURE] Direct calls to `AlertTriageSpecialist`, `LogAnalysisSpecialist`, and
    `ThreatHuntingSpecialist` now fail closed when `event_id`/`alert_id`/`detection_id`
    synthesizes an unsafe evidence reference.
    """
    ctx = _ctx()
    tr = AlertTriageSpecialist()
    r_ev = asyncio.run(
        tr.execute(
            SpecialistTaskRequest(
                request_id="req-p132-ev",
                investigation_id="inv-p132-ev",
                agent_id=PrAgentId.TRIAGE,
                task_type=PrTaskType.ALERT_TRIAGE.value,
                security_context=ctx,
                payload={"events": [{"event_id": bad_id, "message": "test"}]},
            )
        )
    )
    assert r_ev.status == SpecialistOutcomeStatusEnum.REJECTED
    assert r_ev.error is not None
    assert r_ev.error.category == SpecialistErrorCategoryEnum.UNAUTHORIZED_EVIDENCE_REFERENCE

    r_al = asyncio.run(
        tr.execute(
            SpecialistTaskRequest(
                request_id="req-p132-al",
                investigation_id="inv-p132-al",
                agent_id=PrAgentId.TRIAGE,
                task_type=PrTaskType.ALERT_TRIAGE.value,
                security_context=ctx,
                payload={"alert": {"alert_id": bad_id, "severity": 4}},
            )
        )
    )
    assert r_al.status == SpecialistOutcomeStatusEnum.REJECTED
    assert r_al.error is not None
    assert r_al.error.category == SpecialistErrorCategoryEnum.UNAUTHORIZED_EVIDENCE_REFERENCE

    la = LogAnalysisSpecialist()
    r_det = asyncio.run(
        la.execute(
            SpecialistTaskRequest(
                request_id="req-p132-det",
                investigation_id="inv-p132-det",
                agent_id=PrAgentId.LOG_ANALYSIS,
                task_type=PrTaskType.LOG_ANALYSIS.value,
                security_context=ctx,
                payload={"detections": [{"detection_id": bad_id, "mitre_techniques": ["T1110"]}]},
            )
        )
    )
    assert r_det.status == SpecialistOutcomeStatusEnum.REJECTED
    assert r_det.error is not None
    assert r_det.error.category == SpecialistErrorCategoryEnum.UNAUTHORIZED_EVIDENCE_REFERENCE

    th = ThreatHuntingSpecialist()
    r_th = asyncio.run(
        th.execute(
            SpecialistTaskRequest(
                request_id="req-p132-th",
                investigation_id="inv-p132-th",
                agent_id=PrAgentId.THREAT_HUNTING,
                task_type=PrTaskType.THREAT_HUNTING.value,
                security_context=ctx,
                payload={"events": [{"event_id": bad_id, "host": "ws-01"}]},
            )
        )
    )
    assert r_th.status == SpecialistOutcomeStatusEnum.REJECTED
    assert r_th.error is not None
    assert r_th.error.category == SpecialistErrorCategoryEnum.UNAUTHORIZED_EVIDENCE_REFERENCE


def test_day132_frontend_backend_evidence_ref_parity_and_inert_rendering_static() -> None:
    """
    [STATIC] Confirms verbatim regex & check parity across backend and frontend `agents-api.ts`
    (all 5 nested response surfaces filtered via `isSafeEvidenceRef`), plus inert `<span>` UI.
    """
    agents_ts = (REPO_ROOT / "frontend/src/lib/agents-api.ts").read_text(encoding="utf-8")
    dash = (
        REPO_ROOT
        / "frontend/src/features/investigations/multi-agent-investigations-dashboard.tsx"
    ).read_text(encoding="utf-8")

    m = re.search(r"export const STRICT_EVIDENCE_REF_RE = /(.+)/;", agents_ts)
    assert m is not None
    assert m.group(1) == STRICT_EVIDENCE_REF_RE.pattern == _STRICT_EVIDENCE_REF_RE.pattern
    assert 'ref.includes("..")' in agents_ts
    assert 'body.startsWith("/") || body.includes("//")' in agents_ts
    assert agents_ts.count("isSafeEvidenceRef") >= 7
    assert "Validated Evidence References (inert display)" in dash
    assert "href={ref}" not in dash
    assert "href={`" not in dash


def test_day132_characterize_flatten_envelope_only_filters_top_level_refs() -> None:
    """
    [STATIC] Characterizes defense-in-depth note on DJ-owned `flatten_agent_result_envelope()`:
    when called directly on an unvalidated envelope, it strips unsafe entries from
    `evidence_refs_used` but does NOT filter nested `observed_events[].evidence_ref`
    (protected upstream by `handoff_security.py` and `validate_specialist_output()` and
    downstream by frontend `agents-api.ts`).
    """
    env = AgentResultEnvelope(
        run_id="inv-p132-flat",
        correlation_id="corr-p132-flat",
        task_id="task-p132-flat",
        agent_id=SpecialistAgentIdEnum.TRIAGE.value,
        task_type=SpecialistTaskTypeEnum.ALERT_TRIAGE.value,
        tenant_id="tenant-alpha",
        status=AgentExecutionStatusEnum.COMPLETED,
        summary="Safe summary.",
        data={
            "specialist_status": "completed",
            "evidence_sufficiency": "partial",
            "evidence_refs_used": ["event:../escape", "event:valid-1"],
            "observed_events": [{"evidence_ref": "event:../escape", "event_id": "../escape"}],
        },
    )
    hv = validate_upstream_result_for_handoff(
        env,
        security_context=_ctx(),
        expected_run_id="inv-p132-flat",
        expected_correlation_id="corr-p132-flat",
        expected_task_id="task-p132-flat",
        expected_agent_id=PrAgentId.TRIAGE,
    )
    assert hv.valid is False
    assert "invalid_evidence_reference" in hv.violation_codes

    flat = flatten_agent_result_envelope(env)
    assert flat.evidence_refs_used == ["event:valid-1"]
    assert flat.observed_events[0]["evidence_ref"] == "event:../escape"


# ---------------------------------------------------------------------------
# C2. DTO Validation, Unknown Fields, Timestamps, Severity & Tenant Anti-IDOR
# ---------------------------------------------------------------------------


def test_day132_http_contract_rejects_unknown_top_and_hunt_query_fields_and_anti_idor() -> None:
    """[FIXTURE] Unknown top/payload/hunt_query fields fail 422; cross-tenant GET returns 404."""
    secret = secrets.token_urlsafe(48)
    verifier = LocalJwtTokenVerifier(
        secret=secret, issuer="autosoc-api", audience="autosoc-operators"
    )
    cfg = Settings(
        _env_file=None,
        APP_ENV="staging",
        AGENTS_ROUTES_ENABLED=True,
        LLM_PROVISIONAL_ROUTES_ENABLED=False,
        LLM_ENABLED=False,
        KNOWLEDGE_RAG_ENABLED=False,
        TI_ENABLED=False,
        WEEK7_RATE_LIMIT_ENABLED=False,
    )
    app = create_app(settings_override=cfg)
    app.dependency_overrides[get_token_verifier] = lambda: verifier
    client = TestClient(app)

    tok_a = _make_token_for_tenant(secret, "tenant-alpha", "usr-p132-a")
    tok_b = _make_token_for_tenant(secret, "tenant-beta", "usr-p132-b")

    # Unknown top-level / payload / hunt_query keys rejected 422
    for bad_body in (
        {
            "title": "Extra top",
            "summary": "Check extra key.",
            "target_agents": ["agent.security.mitre_context"],
            "unexpected": "x",
        },
        {
            "title": "Extra payload",
            "summary": "Check extra key.",
            "target_agents": ["agent.security.mitre_context"],
            "payload": {"unexpected_bucket": []},
        },
        {
            "title": "Extra hunt_query",
            "summary": "Check extra key.",
            "target_agents": ["agent.security.threat_hunting"],
            "payload": {"hunt_query": {"unexpected_filter": "x"}},
        },
        {
            "title": "Nested tenant spoof",
            "summary": "Check tenant spoof.",
            "target_agents": ["agent.security.triage"],
            "payload": {"events": [{"event_id": "ev-1", "tenant_id": "tenant-beta"}]},
        },
    ):
        r = client.post(
            "/api/v1/investigations",
            json=bad_body,
            headers={"Authorization": f"Bearer {tok_a}"},
        )
        assert r.status_code == 422

    # Valid Tenant A investigation cannot be read or listed by Tenant B (anti-IDOR 404)
    r_create = client.post(
        "/api/v1/investigations",
        json={
            "title": "Tenant A scoped probe",
            "summary": "Verify strict tenant isolation.",
            "target_agents": ["agent.security.mitre_context"],
            "payload": {"technique_ids": ["T1110"]},
        },
        headers={"Authorization": f"Bearer {tok_a}"},
    )
    assert r_create.status_code == 200
    inv_id = r_create.json()["investigation_id"]

    assert (
        client.get(
            f"/api/v1/investigations/{inv_id}",
            headers={"Authorization": f"Bearer {tok_b}"},
        ).status_code
        == 404
    )
    list_b = client.get(
        "/api/v1/investigations", headers={"Authorization": f"Bearer {tok_b}"}
    )
    assert list_b.status_code == 200
    assert inv_id not in [item["investigation_id"] for item in list_b.json()["items"]]


def test_day132_characterize_loose_event_ioc_subdict_validation_without_schema_expansion() -> None:
    """
    [FIXTURE] Documents exact existing validation boundary (without expanding schemas):
      - `InvestigationPayloadDTO.events` and `.iocs` remain untyped `Dict[str, Any]` at HTTP
        ingress, so unknown non-forbidden keys and malformed event timestamps pass HTTP DTO.
      - `AlertTriageSpecialist` coerces invalid event severity (999) to `None` while rejecting
        invalid `alert.severity` (0) fail-closed.
      - Direct `HuntQueryDTO` enforces strict `min_severity` & UTC timestamps, whereas direct
        specialist `BoundedInvestigationQuery` omits `_contains_inline_secret` / directive checks.
    """
    dto = InvestigationCreateRequestDTO(
        title="Loose subdict audit",
        summary="Document existing schema boundary.",
        target_agents=[SpecialistAgentIdEnum.TRIAGE],
        payload={
            "events": [{"event_id": "ev-ok", "timestamp": "not-a-ts", "severity": 999, "extra_key": "v"}],
            "iocs": [{"ioc_type": "ip", "value": "198.51.100.1", "extra_ioc": "v"}],
        },
    )
    assert dto.payload.events[0]["extra_key"] == "v"
    assert dto.payload.iocs[0]["extra_ioc"] == "v"

    with pytest.raises(ValidationError):
        HuntQueryDTO(start_time="not-a-ts")
    with pytest.raises(ValidationError):
        HuntQueryDTO(min_severity=6)

    ctx = _ctx()
    tr = AlertTriageSpecialist()
    r_bad_al = asyncio.run(
        tr.execute(
            SpecialistTaskRequest(
                request_id="req-p132-sev0",
                investigation_id="inv-p132-sev0",
                agent_id=PrAgentId.TRIAGE,
                task_type=PrTaskType.ALERT_TRIAGE.value,
                security_context=ctx,
                payload={"alert": {"alert_id": "al-1", "severity": 0}},
            )
        )
    )
    assert r_bad_al.status == SpecialistOutcomeStatusEnum.REJECTED
    assert r_bad_al.error is not None and r_bad_al.error.code == "invalid_alert_severity"

    r_ev = asyncio.run(
        tr.execute(
            SpecialistTaskRequest(
                request_id="req-p132-evts",
                investigation_id="inv-p132-evts",
                agent_id=PrAgentId.TRIAGE,
                task_type=PrTaskType.ALERT_TRIAGE.value,
                security_context=ctx,
                payload={"events": [{"event_id": "ev-ok", "timestamp": "not-a-ts", "severity": 999}]},
            )
        )
    )
    assert r_ev.status == SpecialistOutcomeStatusEnum.COMPLETED
    assert r_ev.observed_events[0].severity is None
    assert r_ev.observed_events[0].timestamp == "not-a-ts"

    # Direct `ThreatHuntingSpecialist` (`BoundedInvestigationQuery`) lacks HTTP secret/directive checks
    th = ThreatHuntingSpecialist()
    secret_uri = "".join(["postgres", "ql://svc:P132DirectUri99@db.local:5432/autosoc"])
    r_dir_uri = asyncio.run(
        th.execute(
            SpecialistTaskRequest(
                request_id="req-p132-hq",
                investigation_id="inv-p132-hq",
                agent_id=PrAgentId.THREAT_HUNTING,
                task_type=PrTaskType.THREAT_HUNTING.value,
                security_context=ctx,
                payload={
                    "hunt_query": {"host": secret_uri},
                    "events": [{"event_id": "ev-1", "host": "ws-01"}],
                },
            )
        )
    )
    assert r_dir_uri.status == SpecialistOutcomeStatusEnum.INSUFFICIENT_EVIDENCE
    assert is_safe_evidence_ref("event:ev-1") is True
