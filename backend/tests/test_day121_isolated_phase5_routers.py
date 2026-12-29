"""
AutoSOC Phase 5 — Day 121 Isolated Unmounted Router & Default-App Governance Tests.

Evidence class: [STATIC] / [MOCKED] / [FIXTURE]
Never mounts Phase 5 routers onto `main.app`; never claims live HTTP availability.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any, Dict, List, Optional

from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.testclient import TestClient
from pydantic import ValidationError
import pytest

from app.agents.communication import AgentCommunicationBroker, IdempotencyLedger
from app.agents.contracts import (
    AgentErrorCategoryEnum,
    AgentErrorInfo,
    AgentExecutionStatusEnum,
    AgentResultEnvelope,
    AgentTaskEnvelope,
    SpecialistAgentIdEnum,
    SpecialistTaskTypeEnum,
)
from app.agents.http_contracts import (
    InvestigationCreateRequestDTO,
    Phase5ErrorDTO,
    flatten_agent_result_envelope,
)
from app.agents.registry import AgentRegistry
from app.agents.supervisor import MultiAgentSupervisor
from app.api.v1.endpoints.agents import (
    AGENTS_ROUTES_ENABLED_DEFAULT,
    InMemoryInvestigationStore,
    build_unmounted_phase5_agents_router,
    should_mount_phase5_agent_routes,
)
from app.auth.rbac import AuthenticatedPrincipal, AuthRoleEnum, get_token_verifier
from app.core.config import Settings
from app.core.exceptions import RequestLoggingMiddleware, validation_exception_handler
from app.core.rate_limit import get_rate_limit_redis_service
from main import app as default_main_app


class _FakeVerifier:
    def __init__(self, tokens: Dict[str, AuthenticatedPrincipal]) -> None:
        self._tokens = tokens

    async def verify_access_token(self, token: str) -> AuthenticatedPrincipal:
        if token not in self._tokens:
            from app.auth.rbac import AuthenticationError

            raise AuthenticationError("Invalid token")
        return self._tokens[token]


class _FakeRedisLimiter:
    def __init__(self, *, allow: bool = True, retry_after_seconds: int = 12) -> None:
        self._allow = allow
        self._retry_after_seconds = retry_after_seconds

    async def check_rate_limit(
        self, scope: str, *, limit: int, window_seconds: int
    ) -> Any:
        del scope, limit, window_seconds
        return SimpleNamespace(
            allowed=self._allow,
            retry_after_seconds=self._retry_after_seconds,
        )


def _principal(
    token_id: str,
    role: AuthRoleEnum,
    tenant_id: Optional[str] = "tenant-alpha",
    *,
    is_active: bool = True,
) -> AuthenticatedPrincipal:
    return AuthenticatedPrincipal(
        user_id=f"usr-{token_id}",
        username=f"user_{token_id}",
        role=role,
        tenant_id=tenant_id,
        is_active=is_active,
    )


def _build_isolated_app(
    *,
    store: Optional[InMemoryInvestigationStore] = None,
    broker_factory: Any = None,
    registry_broker_factory: Any = None,
    tokens: Optional[Dict[str, AuthenticatedPrincipal]] = None,
    redis_override: Any = None,
) -> FastAPI:
    iso = FastAPI(title="Isolated Phase 5 Test App")
    iso.add_middleware(RequestLoggingMiddleware)
    iso.add_exception_handler(RequestValidationError, validation_exception_handler)
    router = build_unmounted_phase5_agents_router(
        store=store,
        broker_factory=broker_factory,
        registry_broker_factory=registry_broker_factory,
    )
    iso.include_router(router, prefix="/api/v1")
    token_map = tokens or {
        "tok-alpha": _principal("alpha", AuthRoleEnum.ANALYST, "tenant-alpha"),
        "tok-beta": _principal("beta", AuthRoleEnum.ANALYST, "tenant-beta"),
        "tok-readonly": _principal("ro", AuthRoleEnum.READ_ONLY, "tenant-alpha"),
        "tok-service": _principal("svc", AuthRoleEnum.SERVICE, "tenant-alpha"),
        "tok-agent": _principal("agt", AuthRoleEnum.AGENT, "tenant-alpha"),
        "tok-admin-alpha": _principal("adm-a", AuthRoleEnum.ADMIN, "tenant-alpha"),
        "tok-admin-none": _principal("adm-n", AuthRoleEnum.ADMIN, None),
    }
    iso.dependency_overrides[get_token_verifier] = lambda: _FakeVerifier(token_map)
    if redis_override is not None:
        iso.dependency_overrides[get_rate_limit_redis_service] = lambda: redis_override
    else:
        iso.dependency_overrides[get_rate_limit_redis_service] = lambda: _FakeRedisLimiter()
    return iso


def test_default_app_remains_44_paths_and_all_phase5_routes_404() -> None:
    """[STATIC] Default `main.app` keeps exactly 44 OpenAPI paths and returns 404 for Phase 5."""
    paths = set(default_main_app.openapi().get("paths", {}).keys())
    assert len(paths) == 44
    for hidden in (
        "/api/v1/agents",
        "/api/v1/investigations",
        "/api/v1/investigations/{investigation_id}",
        "/api/v1/llm/context",
        "/api/v1/llm/generate-structured",
    ):
        assert hidden not in paths

    client = TestClient(default_main_app)
    assert client.get("/api/v1/agents").status_code == 404
    assert client.get("/api/v1/investigations").status_code == 404
    assert client.post("/api/v1/investigations", json={}).status_code == 404
    assert client.get("/api/v1/investigations/inv-121").status_code == 404
    assert client.post("/api/v1/llm/context", json={"query": "x"}).status_code == 404
    assert client.post("/api/v1/llm/generate-structured", json={}).status_code == 404


def test_agents_routes_flag_fails_closed_by_default_and_in_production() -> None:
    """[STATIC] `AGENTS_ROUTES_ENABLED` defaults False, rejects implicit values, blocked in prod."""
    assert AGENTS_ROUTES_ENABLED_DEFAULT is False
    cfg = Settings(_env_file=None)
    assert cfg.AGENTS_ROUTES_ENABLED is False
    assert should_mount_phase5_agent_routes(cfg) is False
    assert should_mount_phase5_agent_routes(None) is False
    assert should_mount_phase5_agent_routes(SimpleNamespace()) is False
    assert (
        should_mount_phase5_agent_routes(
            SimpleNamespace(AGENTS_ROUTES_ENABLED="true", APP_ENV="staging")
        )
        is False
    )
    assert (
        should_mount_phase5_agent_routes(
            SimpleNamespace(AGENTS_ROUTES_ENABLED=1, APP_ENV="staging")
        )
        is False
    )
    assert (
        should_mount_phase5_agent_routes(
            SimpleNamespace(AGENTS_ROUTES_ENABLED=True, APP_ENV="production")
        )
        is False
    )
    assert (
        should_mount_phase5_agent_routes(
            SimpleNamespace(AGENTS_ROUTES_ENABLED=True, APP_ENV="staging")
        )
        is True
    )
    for bad in ("1", "yes", "on", 1):
        with pytest.raises(ValidationError):
            Settings(_env_file=None, AGENTS_ROUTES_ENABLED=bad)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        Settings(_env_file=None, APP_ENV="production", AGENTS_ROUTES_ENABLED=True)


def test_isolated_get_agents_contract_auth_and_headers() -> None:
    """[FIXTURE] Isolated GET /api/v1/agents maps max_timeout_seconds and enforces RBAC."""
    client = TestClient(_build_isolated_app())
    assert client.get("/api/v1/agents").status_code == 401
    assert (
        client.get("/api/v1/agents", headers={"Authorization": "Bearer tok-agent"}).status_code
        == 403
    )
    assert (
        client.get(
            "/api/v1/agents?unknown=1", headers={"Authorization": "Bearer tok-alpha"}
        ).status_code
        == 422
    )
    # Admin without assigned tenant may still read the global non-tenant agent catalog
    res = client.get(
        "/api/v1/agents",
        headers={"Authorization": "Bearer tok-admin-none", "X-Correlation-ID": "corr-121-agents"},
    )
    assert res.status_code == 200
    assert res.headers.get("X-Request-ID") == "corr-121-agents"
    assert res.headers.get("X-Correlation-ID") == "corr-121-agents"
    body = res.json()
    assert body["correlation_id"] == "corr-121-agents"
    assert body["enabled"] is True
    assert len(body["agents"]) == 6
    for agent in body["agents"]:
        assert "max_timeout_seconds" in agent
        assert "ceiling_timeout_seconds" not in agent
        assert agent["advisory_only"] is True
        assert agent["action_authorization_granted"] is False


def test_isolated_investigations_rbac_tenant_isolation_pagination_and_canonical_scheduler() -> None:
    """[FIXTURE] POST/GET investigations enforce RBAC, explicit admin tenant, 404 anti-IDOR, flat DTO."""
    store = InMemoryInvestigationStore()
    ledger = IdempotencyLedger(max_entries=16)
    canonical_calls = 0

    def _broker_factory(principal: AuthenticatedPrincipal, sec_ctx: Any) -> AgentCommunicationBroker:
        from app.agents.integration import build_integrated_specialist_broker

        del principal
        broker = build_integrated_specialist_broker(security_context=sec_ctx, ti_enabled=False)
        broker._ledger = ledger  # noqa: SLF001
        orig = broker.execute_chained_handoff

        async def _spy(**kwargs: Any) -> Any:
            nonlocal canonical_calls
            canonical_calls += 1
            return await orig(**kwargs)

        broker.execute_chained_handoff = _spy  # type: ignore[method-assign]
        return broker

    client = TestClient(_build_isolated_app(store=store, broker_factory=_broker_factory))

    valid_body = {
        "title": "Review encoded PowerShell",
        "summary": "Check ATT&CK technique T1059.001 for alert-10.",
        "target_agents": ["agent.security.mitre_context"],
        "alert_id": "alert-10",
        "evidence_refs": ["alert:alert-10"],
        "timeout_seconds": 10.0,
        "idempotency_key": "idem-d121-01",
        "payload": {"technique_ids": ["T1059.001"]},
    }

    assert client.post("/api/v1/investigations", json=valid_body).status_code == 401
    for denied_tok in ("tok-readonly", "tok-service", "tok-agent", "tok-admin-none"):
        r_den = client.post(
            "/api/v1/investigations",
            json=valid_body,
            headers={"Authorization": f"Bearer {denied_tok}"},
        )
        assert r_den.status_code == 403, f"expected 403 for {denied_tok}, got {r_den.status_code}"

    # Missing tenant for admin also denied on GET list
    assert (
        client.get(
            "/api/v1/investigations", headers={"Authorization": "Bearer tok-admin-none"}
        ).status_code
        == 403
    )

    r_ok = client.post(
        "/api/v1/investigations",
        json=valid_body,
        headers={"Authorization": "Bearer tok-alpha", "X-Request-ID": "req-121-post"},
    )
    assert r_ok.status_code == 200
    assert canonical_calls == 1
    assert r_ok.headers.get("X-Request-ID") == "req-121-post"
    assert r_ok.headers.get("X-Correlation-ID") == "req-121-post"
    rec = r_ok.json()
    assert rec["correlation_id"] == "req-121-post"
    assert rec["tenant_id"] == "tenant-alpha"
    assert rec["status"] == "completed"
    assert rec["advisory_only"] is True
    assert rec["action_authorization_granted"] is False
    assert rec["error"] is None
    assert len(rec["specialist_results"]) == 1
    sp = rec["specialist_results"][0]
    assert "data" not in sp  # Flattened, NOT nested AgentResultEnvelope.data
    assert sp["request_id"].startswith(rec["investigation_id"])
    assert sp["investigation_id"] == rec["investigation_id"]
    assert sp["untrusted_input_flags"]["heuristic_only"] is True
    assert sp["untrusted_input_flags"]["can_guarantee_safety"] is False
    assert sp["untrusted_input_flags"]["treat_as_untrusted_data"] is True

    # Repeat same idempotency_key -> deduplicated via shared IdempotencyLedger
    r_dup = client.post(
        "/api/v1/investigations",
        json=valid_body,
        headers={"Authorization": "Bearer tok-alpha"},
    )
    assert r_dup.status_code == 200
    assert r_dup.json()["specialist_results"][0]["deduplicated"] is True

    # List pagination & tenant isolation
    r_list = client.get(
        "/api/v1/investigations?limit=1&offset=0",
        headers={"Authorization": "Bearer tok-alpha"},
    )
    assert r_list.status_code == 200
    lbody = r_list.json()
    assert lbody["limit"] == 1
    assert lbody["offset"] == 0
    assert lbody["total"] == 2
    assert lbody["has_more"] is True
    assert len(lbody["items"]) == 1

    # Beta cannot see Alpha's records (list empty; detail 404 anti-IDOR)
    inv_id = rec["investigation_id"]
    assert (
        client.get(
            "/api/v1/investigations", headers={"Authorization": "Bearer tok-beta"}
        ).json()["total"]
        == 0
    )
    r_cross = client.get(
        f"/api/v1/investigations/{inv_id}", headers={"Authorization": "Bearer tok-beta"}
    )
    r_miss = client.get(
        "/api/v1/investigations/inv-does-not-exist", headers={"Authorization": "Bearer tok-alpha"}
    )
    assert r_cross.status_code == 404
    assert r_miss.status_code == 404
    assert r_cross.json() == r_miss.json()
    assert (
        client.get(
            "/api/v1/investigations/bad!id", headers={"Authorization": "Bearer tok-alpha"}
        ).status_code
        == 422
    )
    assert (
        client.get(
            "/api/v1/investigations?limit=101", headers={"Authorization": "Bearer tok-alpha"}
        ).status_code
        == 422
    )
    assert (
        client.get(
            "/api/v1/investigations?extra=1", headers={"Authorization": "Bearer tok-alpha"}
        ).status_code
        == 422
    )
    # Same-tenant admin can read Alpha investigation
    assert (
        client.get(
            f"/api/v1/investigations/{inv_id}", headers={"Authorization": "Bearer tok-admin-alpha"}
        ).status_code
        == 200
    )


def test_isolated_post_status_mapping_503_504_partial_and_422() -> None:
    """[MOCKED] Verify 503 unavailable, 504 timeout, 200 partial_failure, and 422 strict validation."""

    def _make_fault_broker(mode: str) -> Any:
        def _factory(principal: AuthenticatedPrincipal, sec_ctx: Any) -> AgentCommunicationBroker:
            del principal
            reg = AgentRegistry()

            async def _handler(env: AgentTaskEnvelope) -> AgentResultEnvelope:
                if mode == "unavail" or (mode == "partial" and env.agent_id == SpecialistAgentIdEnum.THREAT_INTEL.value):
                    return AgentResultEnvelope(
                        run_id=env.run_id,
                        correlation_id=env.correlation_id,
                        task_id=env.task_id,
                        agent_id=env.agent_id,
                        task_type=env.task_type,
                        tenant_id=sec_ctx.tenant_id,
                        status=AgentExecutionStatusEnum.UNAVAILABLE,
                        error=AgentErrorInfo(
                            category=AgentErrorCategoryEnum.DEPENDENCY_UNAVAILABLE,
                            message="disabled",
                            retryable=False,
                            code="dep_down",
                        ),
                    )
                if mode == "timeout":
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
                            message="timed out",
                            retryable=False,
                        ),
                    )
                return AgentResultEnvelope(
                    run_id=env.run_id,
                    correlation_id=env.correlation_id,
                    task_id=env.task_id,
                    agent_id=env.agent_id,
                    task_type=env.task_type,
                    tenant_id=sec_ctx.tenant_id,
                    status=AgentExecutionStatusEnum.COMPLETED,
                    summary="Step ok",
                    data={"specialist_status": "completed", "evidence_sufficiency": "sufficient"},
                )

            reg.register(
                agent_id=SpecialistAgentIdEnum.TRIAGE.value,
                supported_task_types=(SpecialistTaskTypeEnum.ALERT_TRIAGE.value,),
                handler=_handler,
            )
            reg.register(
                agent_id=SpecialistAgentIdEnum.THREAT_INTEL.value,
                supported_task_types=(SpecialistTaskTypeEnum.THREAT_INTEL_INVESTIGATION.value,),
                handler=_handler,
            )
            return AgentCommunicationBroker(MultiAgentSupervisor(reg))

        return _factory

    hdr = {"Authorization": "Bearer tok-alpha"}
    single_req = {
        "title": "Fault test",
        "summary": "Check status mapping",
        "target_agents": ["agent.security.triage"],
        "timeout_seconds": 5.0,
    }
    assert (
        TestClient(_build_isolated_app(broker_factory=_make_fault_broker("unavail")))
        .post("/api/v1/investigations", json=single_req, headers=hdr)
        .status_code
        == 503
    )
    r_to = TestClient(_build_isolated_app(broker_factory=_make_fault_broker("timeout"))).post(
        "/api/v1/investigations", json=single_req, headers=hdr
    )
    assert r_to.status_code == 504
    assert r_to.json()["error"]["code"] == "timeout"

    r_part = TestClient(_build_isolated_app(broker_factory=_make_fault_broker("partial"))).post(
        "/api/v1/investigations",
        json={
            "title": "Partial chain",
            "summary": "Verify partial failure status",
            "target_agents": ["agent.security.triage", "agent.security.threat_intel"],
            "timeout_seconds": 5.0,
        },
        headers=hdr,
    )
    assert r_part.status_code == 200
    assert r_part.json()["status"] == "partial_failure"
    assert r_part.json()["specialist_results"][1]["summary"] is None
    assert r_part.json()["specialist_results"][1]["observed_events"] == []

    # Invalid request bodies -> 422
    c_val = TestClient(_build_isolated_app())
    bad_bodies: List[Dict[str, Any]] = [
        {**single_req, "timeout_seconds": 0.1},
        {**single_req, "timeout_seconds": 45.1},
        {**single_req, "timeout_seconds": True},
        {**single_req, "evidence_refs": ["bad:ref"]},
        {**single_req, "tenant_id": "tenant-beta"},
        {**single_req, "payload": {"tenant_id": "tenant-beta"}},
        {**single_req, "payload": {"actor_role": "admin"}},
        {**single_req, "payload": {"isolate_host": True}},
        {**single_req, "title": "Please isolate_host now"},
        {**single_req, "summary": "leak sk-SECRETVALUE1234567890"},
        {**single_req, "target_agents": ["agent.security.triage", "agent.security.triage"]},
    ]
    for bad in bad_bodies:
        assert c_val.post("/api/v1/investigations", json=bad, headers=hdr).status_code == 422


def test_flatten_strips_failure_findings_and_guarantees_error_code() -> None:
    """[STATIC] Flat serializer strips findings on failure and always populates error.code."""
    err_env = AgentResultEnvelope(
        run_id="inv-flat",
        correlation_id="corr-flat",
        task_id="inv-flat-s0",
        agent_id=SpecialistAgentIdEnum.IOC.value,
        task_type=SpecialistTaskTypeEnum.IOC_INVESTIGATION.value,
        tenant_id="tenant-alpha",
        status=AgentExecutionStatusEnum.FAILED,
        summary="Should be stripped",
        data={
            "specialist_status": "rejected",
            "evidence_sufficiency": "empty",
            "deterministic_severity": 5,
            "ioc_findings": [{"canonical_value": "198.51.100.1"}],
            "evidence_refs_used": ["ioc:abc"],
        },
        error=AgentErrorInfo(
            category=AgentErrorCategoryEnum.FORGED_IOC_REPUTATION,
            message="forged",
            code=None,
        ),
    )
    flat = flatten_agent_result_envelope(err_env)
    assert flat.status == "rejected"
    assert flat.summary is None
    assert flat.deterministic_severity is None
    assert flat.ioc_findings == []
    assert flat.evidence_refs_used == []
    assert flat.error is not None
    assert flat.error.code == "forged_ioc_reputation"
    assert flat.advisory_only is True
    assert flat.action_authorization_granted is False
    # Direct DTO validation rejects bad non-empty error code bypass
    e = Phase5ErrorDTO(category="timeout", code="  ", message="boom", retryable=True)
    assert e.code == "timeout"
    with pytest.raises(ValidationError):
        InvestigationCreateRequestDTO(
            title="bad",
            summary="bad",
            target_agents=[SpecialistAgentIdEnum.IOC],
            task_type=SpecialistTaskTypeEnum.ALERT_TRIAGE,
        )


def test_isolated_rate_limit_429_and_retry_after() -> None:
    """[MOCKED] Verify `require_rate_limited_roles` returns 429 with explicit Retry-After."""
    client = TestClient(
        _build_isolated_app(redis_override=_FakeRedisLimiter(allow=False, retry_after_seconds=17))
    )
    r_get = client.get("/api/v1/agents", headers={"Authorization": "Bearer tok-alpha"})
    assert r_get.status_code == 429
    assert r_get.headers.get("Retry-After") == "17"
    r_post = client.post(
        "/api/v1/investigations",
        json={
            "title": "Rate limit probe",
            "summary": "Check 429",
            "target_agents": ["agent.security.triage"],
        },
        headers={"Authorization": "Bearer tok-alpha"},
    )
    assert r_post.status_code == 429
    assert r_post.headers.get("Retry-After") == "17"
