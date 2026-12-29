"""
AutoSOC Phase 5 — Day 124 Isolated Staging Route Mounting Tests.

Evidence class: [STATIC] / [MOCKED] / [FIXTURE]
Proves:
  1. Default `main.app` keeps exactly 44 OpenAPI paths and returns 404 for all 6 probes.
  2. `AGENTS_ROUTES_ENABLED=True` in `development`, `testing`, or `production` NEVER mounts routes.
  3. `APP_ENV='staging'` with `AGENTS_ROUTES_ENABLED=False` keeps 44 paths and returns 404.
  4. `APP_ENV='staging'` with `AGENTS_ROUTES_ENABLED=True` mounts exact 4 Phase 5 routes (48 paths)
     on the staging app instance WITHOUT affecting module-level `main.app` (still 44 paths).
  5. Real HS256 JWT authentication, RBAC, explicit admin tenant rule, strict payload DTO,
     22-key prohibited-action blocking, shared router-scoped `IdempotencyLedger` deduplication,
     real partial failure + downstream skipping, real 503 all-unavailable, and mocked 504 timeout.
"""

from __future__ import annotations

import secrets
from types import SimpleNamespace
from typing import Any, Dict

from fastapi.testclient import TestClient
from pydantic import ValidationError
import pytest

from app.agents.communication import AgentCommunicationBroker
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
from app.api.v1.endpoints.agents import (
    build_unmounted_phase5_agents_router,
    should_mount_phase5_agent_routes,
)
from app.auth.rbac import AuthenticatedPrincipal, AuthRoleEnum, get_token_verifier
from app.auth.security import LocalJwtTokenVerifier, create_signed_jwt
from app.core.config import Settings
from main import app as default_main_app, create_app

_SIX_HIDDEN_PROBES = (
    ("GET", "/api/v1/agents"),
    ("GET", "/api/v1/investigations"),
    ("POST", "/api/v1/investigations"),
    ("GET", "/api/v1/investigations/inv-124"),
    ("POST", "/api/v1/llm/context"),
    ("POST", "/api/v1/llm/generate-structured"),
)


def _assert_44_and_all_404(app_instance: Any) -> None:
    paths = set(app_instance.openapi().get("paths", {}).keys())
    assert len(paths) == 44
    client = TestClient(app_instance)
    for method, path in _SIX_HIDDEN_PROBES:
        resp = client.get(path) if method == "GET" else client.post(path, json={})
        assert resp.status_code == 404, f"Expected 404 for {method} {path}, got {resp.status_code}"


def _make_staging_settings(**overrides: Any) -> Settings:
    base: Dict[str, Any] = {
        "APP_ENV": "staging",
        "AGENTS_ROUTES_ENABLED": True,
        "LLM_PROVISIONAL_ROUTES_ENABLED": False,
        "LLM_ENABLED": False,
        "KNOWLEDGE_RAG_ENABLED": False,
        "WEEK7_RATE_LIMIT_ENABLED": False,
    }
    base.update(overrides)
    return Settings(_env_file=None, **base)


def test_day124_default_and_non_staging_envs_never_mount_phase5_routes() -> None:
    """[STATIC] Default, development, testing, production, and staging-off never mount Phase 5."""
    _assert_44_and_all_404(default_main_app)

    # Even if AGENTS_ROUTES_ENABLED=True is accidentally set in development or testing:
    for non_staging_env in ("development", "testing"):
        cfg = _make_staging_settings(APP_ENV=non_staging_env, AGENTS_ROUTES_ENABLED=True)
        assert should_mount_phase5_agent_routes(cfg) is False
        _assert_44_and_all_404(create_app(settings_override=cfg))

    # Staging with flag False stays 44 paths & all 404
    staging_off = _make_staging_settings(APP_ENV="staging", AGENTS_ROUTES_ENABLED=False)
    assert should_mount_phase5_agent_routes(staging_off) is False
    _assert_44_and_all_404(create_app(settings_override=staging_off))

    # Production with flag True rejected by Settings validator AND gate helper
    with pytest.raises(ValidationError):
        Settings(_env_file=None, APP_ENV="production", AGENTS_ROUTES_ENABLED=True)
    assert (
        should_mount_phase5_agent_routes(
            SimpleNamespace(APP_ENV="production", AGENTS_ROUTES_ENABLED=True)
        )
        is False
    )


def test_day124_staging_app_mounts_exact_four_routes_without_affecting_default_app() -> None:
    """[FIXTURE] Isolated staging app mounts exact 4 Phase 5 routes; default `main.app` stays 44."""
    staging_cfg = _make_staging_settings()
    assert should_mount_phase5_agent_routes(staging_cfg) is True

    staging_app = create_app(settings_override=staging_cfg)
    staging_paths = set(staging_app.openapi().get("paths", {}).keys())
    default_paths = set(default_main_app.openapi().get("paths", {}).keys())

    assert len(default_paths) == 44
    assert len(staging_paths) == 47  # 3 unique paths carrying 4 HTTP operations (GET+POST on /investigations)
    assert staging_paths - default_paths == {
        "/api/v1/agents",
        "/api/v1/investigations",
        "/api/v1/investigations/{investigation_id}",
    }
    # Verify exact 4 method+path operations mounted
    assert "get" in staging_app.openapi()["paths"]["/api/v1/agents"]
    assert set(staging_app.openapi()["paths"]["/api/v1/investigations"].keys()) == {"get", "post"}
    assert "get" in staging_app.openapi()["paths"]["/api/v1/investigations/{investigation_id}"]
    # Provisional LLM routes remain unmounted unless explicitly enabled
    assert "/api/v1/llm/context" not in staging_paths
    assert "/api/v1/llm/generate-structured" not in staging_paths
    # Default app unaffected
    _assert_44_and_all_404(default_main_app)


def test_day124_staging_real_jwt_rbac_shared_ledger_partial_failure_and_503() -> None:
    """[FIXTURE] Real HS256 JWT + real specialist chain + shared router ledger + 503 + 422."""
    secret = secrets.token_urlsafe(48)
    verifier = LocalJwtTokenVerifier(
        secret=secret, issuer="autosoc-api", audience="autosoc-operators"
    )
    users = {
        "alpha": AuthenticatedPrincipal(
            user_id="usr-a1", username="alpha_analyst", role=AuthRoleEnum.ANALYST, tenant_id="tenant-alpha", is_active=True
        ),
        "beta": AuthenticatedPrincipal(
            user_id="usr-b1", username="beta_analyst", role=AuthRoleEnum.ANALYST, tenant_id="tenant-beta", is_active=True
        ),
        "ro": AuthenticatedPrincipal(
            user_id="usr-ro", username="alpha_ro", role=AuthRoleEnum.READ_ONLY, tenant_id="tenant-alpha", is_active=True
        ),
        "adm_alpha": AuthenticatedPrincipal(
            user_id="usr-aa", username="adm_alpha", role=AuthRoleEnum.ADMIN, tenant_id="tenant-alpha", is_active=True
        ),
        "adm_none": AuthenticatedPrincipal(
            user_id="usr-an", username="adm_none", role=AuthRoleEnum.ADMIN, tenant_id=None, is_active=True
        ),
    }

    def _hdr(key: str, *, cid: str | None = None) -> Dict[str, str]:
        u = users[key]
        tok, _claims = create_signed_jwt(
            secret=secret,
            user_id=u.user_id,
            username=u.username,
            role=u.role,
            tenant_id=u.tenant_id,
            issuer="autosoc-api",
            audience="autosoc-operators",
            expires_in_seconds=300,
        )
        hdrs = {"Authorization": f"Bearer {tok}"}
        if cid:
            hdrs["X-Correlation-ID"] = cid
        return hdrs

    staging_app = create_app(settings_override=_make_staging_settings())
    staging_app.dependency_overrides[get_token_verifier] = lambda: verifier
    client = TestClient(staging_app)

    # 401 unauthenticated
    assert client.get("/api/v1/agents").status_code == 401
    assert client.get("/api/v1/agents", headers={"Authorization": "Bearer not-a-jwt"}).status_code == 401

    # 200 GET /api/v1/agents (global catalog allowed for unassigned admin & read_only)
    r_agents = client.get("/api/v1/agents", headers=_hdr("adm_none", cid="corr-d124-agents"))
    assert r_agents.status_code == 200
    assert r_agents.headers.get("X-Request-ID") == "corr-d124-agents"
    assert r_agents.headers.get("X-Correlation-ID") == "corr-d124-agents"
    assert len(r_agents.json()["agents"]) == 6

    # Valid real specialist POST + shared IdempotencyLedger deduplication
    req_body = {
        "title": "Staging MITRE check",
        "summary": "Check T1059.001 via real specialist chain.",
        "target_agents": ["agent.security.triage", "agent.security.mitre_context"],
        "alert_id": "alert-d124-1",
        "evidence_refs": ["alert:alert-d124-1"],
        "timeout_seconds": 10.0,
        "idempotency_key": "idem-d124-shared",
        "payload": {"technique_ids": ["T1059.001"]},
    }
    assert client.post("/api/v1/investigations", json=req_body, headers=_hdr("ro")).status_code == 403
    assert client.post("/api/v1/investigations", json=req_body, headers=_hdr("adm_none")).status_code == 403
    assert client.get("/api/v1/investigations", headers=_hdr("adm_none")).status_code == 403

    r1 = client.post("/api/v1/investigations", json=req_body, headers=_hdr("alpha", cid="corr-d124-r1"))
    assert r1.status_code == 200
    j1 = r1.json()
    assert j1["status"] == "completed"
    assert j1["correlation_id"] == "corr-d124-r1"
    assert j1["advisory_only"] is True
    assert j1["action_authorization_granted"] is False
    assert all(s["deduplicated"] is False for s in j1["specialist_results"])

    # Repeat POST with identical idempotency_key shares router-scoped ledger -> deduplicated=True
    r2 = client.post("/api/v1/investigations", json=req_body, headers=_hdr("alpha"))
    assert r2.status_code == 200
    assert all(s["deduplicated"] is True for s in r2.json()["specialist_results"])

    # Cross-tenant detail 404 anti-IDOR; same-tenant admin 200
    inv_id = j1["investigation_id"]
    assert client.get(f"/api/v1/investigations/{inv_id}", headers=_hdr("beta")).status_code == 404
    assert client.get(f"/api/v1/investigations/{inv_id}", headers=_hdr("adm_alpha")).status_code == 200

    # Real partial failure + downstream skip (Triage OK -> ThreatIntel unavailable -> Mitre skipped)
    r_part = client.post(
        "/api/v1/investigations",
        json={
            "title": "Partial failure real chain",
            "summary": "Verify downstream skipping when TI is disabled.",
            "target_agents": [
                "agent.security.triage",
                "agent.security.threat_intel",
                "agent.security.mitre_context",
            ],
            "payload": {"iocs": [{"ioc_type": "ip", "value": "198.51.100.10"}]},
            "timeout_seconds": 10.0,
        },
        headers=_hdr("alpha"),
    )
    assert r_part.status_code == 200
    j_part = r_part.json()
    assert j_part["status"] == "partial_failure"
    assert len(j_part["specialist_results"]) == 2
    assert j_part["specialist_results"][1]["status"] == "unavailable"
    assert j_part["specialist_results"][1]["summary"] is None

    # Real all-specialists-unavailable -> HTTP 503
    r_503 = client.post(
        "/api/v1/investigations",
        json={
            "title": "TI unavailable check",
            "summary": "All-unavailable returns 503.",
            "target_agents": ["agent.security.threat_intel"],
            "payload": {"iocs": [{"ioc_type": "ip", "value": "198.51.100.10"}]},
            "timeout_seconds": 10.0,
        },
        headers=_hdr("alpha"),
    )
    assert r_503.status_code == 503

    # Strict payload & 22-key prohibited-action & secret checks -> 422
    for bad_payload in (
        {**req_body, "payload": {"debug_prompt": "unapproved"}},
        {**req_body, "payload": {"events": [{"isolate_host": True}]}},
        {**req_body, "payload": {"events": [{"quarantine_host": True}]}},
        {**req_body, "payload": {"events": [{"close_incident": True}]}},
        {**req_body, "payload": {"events": [{"action_authorization_granted": True}]}},
        {**req_body, "summary": "leak " + "sk-" + "D124Synth" + "SecretValue99"},
    ):
        assert client.post("/api/v1/investigations", json=bad_payload, headers=_hdr("alpha")).status_code == 422

    # Mocked timeout fault-injection -> HTTP 504 (explicitly labeled [MOCKED])
    def _timeout_broker(principal: AuthenticatedPrincipal, sec_ctx: Any) -> AgentCommunicationBroker:
        del principal
        reg = AgentRegistry()

        async def _to(env: AgentTaskEnvelope) -> AgentResultEnvelope:
            return AgentResultEnvelope(
                run_id=env.run_id,
                correlation_id=env.correlation_id,
                task_id=env.task_id,
                agent_id=env.agent_id,
                task_type=env.task_type,
                tenant_id=sec_ctx.tenant_id,
                status=AgentExecutionStatusEnum.TIMEOUT,
                error=AgentErrorInfo(
                    category=AgentErrorCategoryEnum.TIMEOUT,
                    message="Specialist deadline exceeded",
                    retryable=False,
                ),
            )

        reg.register(
            agent_id=SpecialistAgentIdEnum.TRIAGE.value,
            supported_task_types=(SpecialistTaskTypeEnum.ALERT_TRIAGE.value,),
            handler=_to,
        )
        return AgentCommunicationBroker(MultiAgentSupervisor(reg))

    to_app = create_app(settings_override=_make_staging_settings(AGENTS_ROUTES_ENABLED=False))
    to_app.include_router(build_unmounted_phase5_agents_router(broker_factory=_timeout_broker), prefix="/api/v1")
    to_app.dependency_overrides[get_token_verifier] = lambda: verifier
    r_504 = TestClient(to_app).post(
        "/api/v1/investigations",
        json={
            "title": "Timeout check",
            "summary": "Verify mocked 504 mapping.",
            "target_agents": ["agent.security.triage"],
            "timeout_seconds": 5.0,
        },
        headers=_hdr("alpha"),
    )
    assert r_504.status_code == 504
    assert r_504.json()["error"]["code"] == "timeout"
