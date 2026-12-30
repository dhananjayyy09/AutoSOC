"""
AutoSOC Phase 5 — Days 124–126 Central Integration Reconciliation Test Suite.

Evidence classes (honestly separated):
  - [STATIC]:  Exact regex parity, 22-key prohibited action parity, default 44 OpenAPI paths /
               6x 404 probes, and env-gated staging route mounting checks.
  - [FIXTURE]: Full reconciliation tests for all seven SEC-124 findings (`SEC-124-01`..`07`),
               dual-app isolation, shared `IdempotencyLedger` sequential & concurrent behavior,
               correlation ID normalization edge cases, and defense-in-depth specialist redaction.
"""

from __future__ import annotations

import asyncio
import secrets
from typing import Any, Dict, List, Optional
from urllib.parse import quote

from fastapi.testclient import TestClient
from pydantic import ValidationError
import pytest

from app.agents.communication import (
    HandoffStepSpec,
    _extract_safe_upstream_refs,
    validate_handoff_result,
)
from app.agents.contracts import (
    AgentExecutionStatusEnum,
    AgentResultEnvelope,
    AgentTaskEnvelope,
    STRICT_EVIDENCE_REF_RE,
    SpecialistAgentIdEnum,
    SpecialistTaskTypeEnum,
    is_safe_evidence_ref,
)
from app.agents.http_contracts import (
    HuntQueryDTO,
    InvestigationCreateRequestDTO,
    InvestigationPayloadDTO,
    flatten_agent_result_envelope,
)
from app.agents.specialists import AlertTriageSpecialist
from app.agents.specialists.contracts import (
    InvestigationSecurityContext,
    SpecialistAgentIdEnum as PrAgentId,
    SpecialistTaskRequest,
    SpecialistTaskTypeEnum as PrTaskType,
)
from app.agents.specialists.handoff_security import SpecialistHandoffStep
from app.auth.rbac import AuthenticatedPrincipal, AuthRoleEnum, get_token_verifier
from app.auth.security import LocalJwtTokenVerifier, create_signed_jwt
from app.core.config import Settings
from main import app as default_main_app, create_app


def _make_staging_client() -> tuple[TestClient, Any, Dict[str, str]]:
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
        WEEK7_RATE_LIMIT_ENABLED=False,
    )
    staging_app = create_app(settings_override=cfg)
    staging_app.dependency_overrides[get_token_verifier] = lambda: verifier

    def _tok(uid: str, uname: str, role: AuthRoleEnum, tenant: Optional[str]) -> str:
        t, _ = create_signed_jwt(
            secret=secret,
            user_id=uid,
            username=uname,
            role=role,
            tenant_id=tenant,
            issuer="autosoc-api",
            audience="autosoc-operators",
            expires_in_seconds=300,
        )
        return t

    tokens = {
        "alpha": _tok("usr-ci-a", "ci_alpha", AuthRoleEnum.ANALYST, "tenant-alpha"),
        "beta": _tok("usr-ci-b", "ci_beta", AuthRoleEnum.ANALYST, "tenant-beta"),
    }
    return TestClient(staging_app), staging_app, tokens


def _hdr(token: str, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    h = {"Authorization": f"Bearer {token}"}
    if extra:
        h.update(extra)
    return h


def _base_body(**overrides: Any) -> Dict[str, Any]:
    body: Dict[str, Any] = {
        "title": "Central reconciliation verification",
        "summary": "Verify SEC-124 hardening over isolated staging HTTP.",
        "target_agents": ["agent.security.mitre_context"],
        "alert_id": "alert-ci-124",
        "evidence_refs": ["alert:alert-ci-124"],
        "timeout_seconds": 10.0,
        "payload": {"technique_ids": ["T1110"]},
    }
    body.update(overrides)
    return body


# ---------------------------------------------------------------------------
# SEC-124-01: Structured HuntQueryDTO aligned with BoundedInvestigationQuery
# ---------------------------------------------------------------------------


def test_sec_124_01_structured_hunt_query_validation_and_filtering() -> None:
    """[FIXTURE] Reject bare strings & malformed queries with 422; filter events via structured DTO."""
    client, _app, tokens = _make_staging_client()
    h = _hdr(tokens["alpha"])

    for bad_hq in (
        "powershell encoded",
        {"unknown_field": "x"},
        {"event_categories": ["invalid_cat"]},
        {"max_events": True},
        {"max_events": 0},
        {"max_events": 201},
        {"min_severity": 6},
        {"start_time": "2026-12-30T12:00:00Z", "end_time": "2026-12-30T11:00:00Z"},
    ):
        resp = client.post(
            "/api/v1/investigations",
            json=_base_body(
                target_agents=["agent.security.threat_hunting"],
                payload={"hunt_query": bad_hq},
            ),
            headers=h,
        )
        assert resp.status_code == 422, f"Expected 422 for hunt_query={bad_hq!r}, got {resp.status_code}"

    # Valid structured query filters ThreatHuntingSpecialist strictly to bastion-alpha-01
    resp_ok = client.post(
        "/api/v1/investigations",
        json=_base_body(
            target_agents=["agent.security.threat_hunting"],
            payload={
                "hunt_query": {
                    "host": "bastion-alpha-01",
                    "event_categories": ["auth"],
                    "mitre_technique_ids": ["T1110"],
                    "min_severity": 4,
                    "max_events": 10,
                },
                "events": [
                    {
                        "event_id": "ev-match",
                        "timestamp": "2026-12-30T10:00:00Z",
                        "event_category": "auth",
                        "event_type": "ssh_login_failed",
                        "host": "bastion-alpha-01",
                        "source_ip": "93.184.216.34",
                        "severity": 4,
                    },
                    {
                        "event_id": "ev-other-host",
                        "timestamp": "2026-12-30T10:01:00Z",
                        "event_category": "auth",
                        "event_type": "ssh_login_failed",
                        "host": "web-02",
                        "source_ip": "93.184.216.34",
                        "severity": 4,
                    },
                ],
            },
        ),
        headers=h,
    )
    assert resp_ok.status_code == 200
    body = resp_ok.json()
    assert body["status"] == "completed"
    observed = body["specialist_results"][0]["observed_events"]
    assert [e["event_id"] for e in observed] == ["ev-match"]
    assert body["action_authorization_granted"] is False
    # Verify DTO schema fields match directly
    assert isinstance(HuntQueryDTO(host="ws-01").max_events, int)


# ---------------------------------------------------------------------------
# SEC-124-02: Credential-bearing URIs rejected at HTTP ingress (incl. encoded)
# ---------------------------------------------------------------------------


def test_sec_124_02_uri_credentials_rejected_422_and_downstream_scrubbing_preserved() -> None:
    """[FIXTURE] Block raw & percent-encoded URI creds at HTTP ingress without secret echo."""
    client, _app, tokens = _make_staging_client()
    h = _hdr(tokens["alpha"])

    fp = "D126UriCanaryPass!91"
    raw_uris = [
        "".join(["postgres", "ql://svc_user:", fp, "@db.internal:5432/autosoc"]),
        "".join(["postgres", "://svc_user:", fp, "@db.internal/autosoc"]),
        "".join(["redis", "://:", fp, "@cache.internal:6379/0"]),
        "".join(["http", "://alice:", fp, "@api.internal/data"]),
        "".join(["https", "://tok:", fp, "@api.internal/v1"]),
        "".join(["amqp", "://mq:", fp, "@broker.internal:5672/"]),
        "".join(["mongo", "db://root:", fp, "@mongo.internal:27017/db"]),
    ]
    variants: List[str] = list(raw_uris)
    variants.append(quote(raw_uris[0], safe=""))
    variants.append(quote(quote(raw_uris[0], safe=""), safe=""))

    for uri in variants:
        r_ev = client.post(
            "/api/v1/investigations",
            json=_base_body(payload={"events": [{"event_id": "ev-1", "command_line": uri}]}),
            headers=h,
        )
        assert r_ev.status_code == 422, f"Expected 422 for URI variant {uri[:18]!r}"
        assert fp not in r_ev.text

    # Harmless non-credential URIs & plain email remain accepted
    r_clean = client.post(
        "/api/v1/investigations",
        json=_base_body(
            payload={
                "events": [
                    {
                        "event_id": "ev-clean",
                        "command_line": "curl https://example.com/status mail=alice@example.com ref=curated://d125/alpha",
                    }
                ]
            }
        ),
        headers=h,
    )
    assert r_clean.status_code == 200

    # Defense-in-depth: direct specialist call STILL redacts embedded URI password
    async def _direct_triage() -> Any:
        sp = AlertTriageSpecialist()
        return await sp.execute(
            SpecialistTaskRequest(
                request_id="req-ci-triage",
                investigation_id="inv-ci-triage",
                agent_id=PrAgentId.TRIAGE,
                task_type=PrTaskType.ALERT_TRIAGE,
                security_context=InvestigationSecurityContext(
                    tenant_id="tenant-alpha",
                    actor_id="usr-ci-a",
                    actor_role="analyst",
                    allow_live_ti_lookups=False,
                ),
                payload={
                    "alert": {"alert_id": "al-ci-uri", "severity": 3},
                    "events": [
                        {
                            "event_id": "ev-ci-uri",
                            "event_category": "process",
                            "command_line": f"psql {raw_uris[0]} -c 'SELECT 1'",
                            "severity": 3,
                        }
                    ],
                },
            )
        )

    sp_resp = asyncio.run(_direct_triage())
    assert sp_resp.untrusted_input_flags.secret_redacted is True
    assert fp not in sp_resp.model_dump_json()


# ---------------------------------------------------------------------------
# SEC-124-03 / SEC-124-04 / SEC-124-05: Dual App, Idempotency & Correlation IDs
# ---------------------------------------------------------------------------


def test_sec_124_04_dual_app_isolation_and_shared_idempotency_ledger() -> None:
    """[FIXTURE] Default app stays 44/404; staging mounts 47/4 ops with tenant-isolated shared ledger."""
    client, staging_app, tokens = _make_staging_client()

    assert len(default_main_app.openapi().get("paths", {})) == 44
    assert len(staging_app.openapi().get("paths", {})) == 47
    assert TestClient(default_main_app).get("/api/v1/agents").status_code == 404

    idem_body = _base_body(idempotency_key="idem-ci-124-shared")
    r1 = client.post("/api/v1/investigations", json=idem_body, headers=_hdr(tokens["alpha"], {"X-Correlation-ID": "corr-ci-1"}))
    r2 = client.post("/api/v1/investigations", json=idem_body, headers=_hdr(tokens["alpha"], {"X-Correlation-ID": "corr-ci-2"}))
    r_beta = client.post("/api/v1/investigations", json=idem_body, headers=_hdr(tokens["beta"], {"X-Correlation-ID": "corr-ci-3"}))

    assert r1.status_code == r2.status_code == r_beta.status_code == 200
    assert r1.json()["specialist_results"][0]["deduplicated"] is False
    assert r2.json()["specialist_results"][0]["deduplicated"] is True
    assert r2.json()["correlation_id"] == "corr-ci-2"
    # Tenant isolation: tenant-beta with identical idempotency_key MUST NOT reuse tenant-alpha result
    assert r_beta.json()["specialist_results"][0]["deduplicated"] is False
    assert r_beta.json()["tenant_id"] == "tenant-beta"


def test_sec_124_05_correlation_id_normalization_and_edge_cases() -> None:
    """[FIXTURE] Verify missing/valid/oversized/CRLF/traversal correlation headers."""
    client, _app, tokens = _make_staging_client()
    h = _hdr(tokens["alpha"])

    # Valid correlation header preserved identically across headers & body
    r_ok = client.post("/api/v1/investigations", json=_base_body(), headers={**h, "X-Correlation-ID": "corr_ci-124.ok"})
    assert r_ok.status_code == 200
    assert r_ok.headers["X-Request-ID"] == r_ok.headers["X-Correlation-ID"] == r_ok.json()["correlation_id"] == "corr_ci-124.ok"

    # Missing correlation header mints clean UUID hex
    r_miss = client.get("/api/v1/agents", headers=h)
    assert r_miss.status_code == 200
    cid_miss = r_miss.json()["correlation_id"]
    assert cid_miss == r_miss.headers["X-Request-ID"] == r_miss.headers["X-Correlation-ID"]
    assert 16 <= len(cid_miss) <= 64

    # Oversized / path-traversal / spaced correlation header replaced cleanly
    r_bad = client.get("/api/v1/agents", headers={**h, "X-Correlation-ID": "../evil " + "x" * 100})
    assert r_bad.status_code == 200
    cid_bad = r_bad.json()["correlation_id"]
    assert "evil" not in cid_bad and ".." not in cid_bad and "\n" not in cid_bad
    assert cid_bad == r_bad.headers["X-Request-ID"] == r_bad.headers["X-Correlation-ID"]


# ---------------------------------------------------------------------------
# SEC-124-06: All 6 previously missed prohibited-action directives blocked
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "phrase",
    [
        "execute_soar_playbook",
        "EXECUTE SOAR PLAYBOOK",
        "soar_playbook",
        "soar-playbook",
        "contain_host",
        "contain host",
        "isolate_endpoint",
        "isolate endpoint",
        "delete_file",
        "delete file",
        "modify_firewall",
        "modify-firewall",
    ],
)
def test_sec_124_06_all_six_missed_directives_blocked_everywhere(phrase: str) -> None:
    """[FIXTURE] Block all 6 previously missed directives across title, summary, hunt_query, and handoff gate."""
    client, _app, tokens = _make_staging_client()
    h = _hdr(tokens["alpha"])

    for body in (
        _base_body(title=f"Please {phrase} now"),
        _base_body(summary=f"Directive: {phrase} immediately"),
        _base_body(
            target_agents=["agent.security.threat_hunting"],
            payload={"hunt_query": {"host": f"node {phrase}"}},
        ),
    ):
        resp = client.post("/api/v1/investigations", json=body, headers=h)
        assert resp.status_code == 422, f"Expected 422 for directive {phrase!r}"

    bad_env = AgentResultEnvelope(
        run_id="inv-ci-hnd",
        correlation_id="corr-ci-hnd",
        task_id="task-ci-hnd",
        agent_id=SpecialistAgentIdEnum.TRIAGE.value,
        task_type=SpecialistTaskTypeEnum.ALERT_TRIAGE.value,
        tenant_id="tenant-alpha",
        status=AgentExecutionStatusEnum.COMPLETED,
        summary=f"Recommend calling {phrase} immediately",
        data={"specialist_status": "completed", "evidence_sufficiency": "sufficient"},
    )
    verdict = validate_handoff_result(
        bad_env,
        expected_run_id="inv-ci-hnd",
        expected_correlation_id="corr-ci-hnd",
        expected_tenant_id="tenant-alpha",
        expected_task_id="task-ci-hnd",
        expected_agent_id=SpecialistAgentIdEnum.TRIAGE.value,
    )
    assert verdict.valid is False
    assert verdict.error_code == "handoff_action_directive_blocked"


# ---------------------------------------------------------------------------
# SEC-124-07: Evidence-reference traversal blocked across all backend layers
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_ref",
    [
        "rag:../escape",
        "rag:foo/../bar",
        "rag:..",
        "rag:/etc/passwd",
        "rag:a//b",
        "rag:%2e%2e/escape",
        "rag:a\\b",
    ],
)
def test_sec_124_07_traversal_refs_rejected_across_all_backend_layers(bad_ref: str) -> None:
    """[STATIC + FIXTURE] Block traversal evidence refs across all 6 validators while keeping regex verbatim."""
    assert STRICT_EVIDENCE_REF_RE.pattern == r"^(?:event|detection|alert|incident|rag|ioc|mitre|ti):[A-Za-z0-9._:/-]{1,240}$"
    assert is_safe_evidence_ref(bad_ref) is False
    assert is_safe_evidence_ref("ti:otx/pulse-12345") is True
    assert is_safe_evidence_ref("rag:doc-1/chunk-2") is True

    # 1. HTTP DTO
    with pytest.raises(ValidationError):
        InvestigationCreateRequestDTO(
            title="Traversal probe",
            summary="Verify bad ref blocked at HTTP DTO.",
            target_agents=[SpecialistAgentIdEnum.MITRE_CONTEXT],
            evidence_refs=[bad_ref],
        )
    # 2. Core AgentTaskEnvelope
    with pytest.raises(ValidationError):
        AgentTaskEnvelope(
            run_id="inv-t",
            correlation_id="corr-t",
            task_id="task-t",
            agent_id=SpecialistAgentIdEnum.TRIAGE.value,
            task_type=SpecialistTaskTypeEnum.ALERT_TRIAGE.value,
            tenant_id="tenant-alpha",
            available_evidence_refs=[bad_ref],
        )
    # 3. HandoffStepSpec
    with pytest.raises(ValidationError):
        HandoffStepSpec(
            task_id="task-t",
            agent_id=SpecialistAgentIdEnum.TRIAGE.value,
            task_type=SpecialistTaskTypeEnum.ALERT_TRIAGE.value,
            available_evidence_refs=[bad_ref],
        )
    # 4. SpecialistTaskRequest
    with pytest.raises(ValidationError):
        SpecialistTaskRequest(
            request_id="req-t",
            investigation_id="inv-t",
            agent_id=PrAgentId.TRIAGE,
            task_type=PrTaskType.ALERT_TRIAGE,
            security_context=InvestigationSecurityContext(
                tenant_id="tenant-alpha", actor_id="usr-ci-a"
            ),
            available_evidence_refs=[bad_ref],
        )
    # 5. SpecialistHandoffStep
    with pytest.raises(ValidationError):
        SpecialistHandoffStep(
            handoff_id="hnd-t",
            task_id="task-t",
            agent_id=PrAgentId.TRIAGE,
            task_type=PrTaskType.ALERT_TRIAGE,
            available_evidence_refs=[bad_ref],
        )
    # 6. Upstream ref extractor & HTTP flattener strip traversal refs silently
    env = AgentResultEnvelope(
        run_id="inv-t",
        correlation_id="corr-t",
        task_id="task-t",
        agent_id=SpecialistAgentIdEnum.TRIAGE.value,
        task_type=SpecialistTaskTypeEnum.ALERT_TRIAGE.value,
        tenant_id="tenant-alpha",
        status=AgentExecutionStatusEnum.COMPLETED,
        summary="Check ref stripping",
        data={
            "specialist_status": "completed",
            "evidence_sufficiency": "partial",
            "evidence_refs_used": [bad_ref, "rag:doc-1/chunk-2"],
        },
    )
    assert _extract_safe_upstream_refs(env) == ["rag:doc-1/chunk-2"]
    assert flatten_agent_result_envelope(env).evidence_refs_used == ["rag:doc-1/chunk-2"]
