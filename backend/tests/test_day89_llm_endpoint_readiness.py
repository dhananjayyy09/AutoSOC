"""
AutoSOC — Week 13 Day 89 Approval-Gated Provisional LLM Endpoint Readiness Tests

Evidence Classifications:
  - [STATIC]  : Confirms `POST /api/v1/llm/context` and `POST /api/v1/llm/generate-structured`
                remain UNMOUNTED (HTTP 404, 44 OpenAPI paths) with disabled safe defaults
  - [MOCKED]  : Exercises `build_unmounted_provisional_llm_router()` on an isolated FastAPI
                instance across RBAC (401/403), Redis rate limiting (429), tenant isolation,
                feature-flag disabled fail-closed (503), timeout (504), validation (422),
                secret scrubbing, advisory-only invariants, and cancellation propagation
  - [FIXTURE] : Valid/invalid structured outputs via `DeterministicFixtureLLMProvider`
"""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from typing import Any, Optional

from fastapi import FastAPI
from fastapi.testclient import TestClient
import pytest

import main as app_main
from app.api.v1.endpoints.llm import (
    ProvisionalStructuredGenerateRequest,
    build_unmounted_provisional_llm_router,
)
from app.auth.rbac import AuthRoleEnum, AuthenticatedPrincipal, get_current_principal
from app.core.config import Settings
from app.core.rate_limit import get_rate_limit_redis_service
from app.knowledge.contracts import (
    KnowledgeDomainEnum,
    RAGMetadataFilter,
    RAGRetrievalResult,
    RAGRetrievalStatusEnum,
    RAGRetrievedChunk,
)
from app.knowledge.retrieval import RAGRetrievalService
from app.llm import (
    DeterministicFixtureLLMProvider,
    LLMGenerationRequest,
    LLMRagContextBoundary,
    LLMRuntimeService,
)


class _Day89Principal(AuthenticatedPrincipal):
    def __init__(
        self,
        *,
        user_id: str,
        username: str,
        role: AuthRoleEnum,
        tenant_id: Optional[str] = None,
    ) -> None:
        super().__init__(user_id=user_id, username=username, role=role)
        self.tenant_id = tenant_id


class _FakeRateRedis:
    def __init__(self, *, allowed: bool = True, retry_after: int = 0) -> None:
        self._allowed = allowed
        self._retry_after = retry_after

    async def check_rate_limit(self, *_args: Any, **_kwargs: Any) -> Any:
        return SimpleNamespace(
            allowed=self._allowed,
            remaining=99 if self._allowed else 0,
            limit=100,
            retry_after_seconds=self._retry_after,
            reset_seconds=60,
            degraded=False,
        )


def _isolated_app(
    *,
    llm_service: Optional[LLMRuntimeService] = None,
    rag_boundary: Optional[LLMRagContextBoundary] = None,
) -> FastAPI:
    app = FastAPI()
    provisional = build_unmounted_provisional_llm_router(
        llm_service_provider=(lambda: llm_service) if llm_service is not None else None,
        rag_boundary_provider=(lambda: rag_boundary) if rag_boundary is not None else None,
    )
    app.include_router(provisional, prefix="/api/v1/llm")
    return app


def test_day89_static_provisional_endpoints_remain_unmounted_and_safe_defaults_intact() -> None:
    """[STATIC] Without explicit Project Owner authorization, main.app returns 404 and flags stay off."""
    defaults = Settings(_env_file=None)
    assert defaults.LLM_ENABLED is False
    assert defaults.KNOWLEDGE_RAG_ENABLED is False
    assert defaults.TI_ENABLED is False

    paths = set(app_main.app.openapi().get("paths", {}).keys())
    assert len(paths) == 44
    assert "/api/v1/llm/status" in paths
    assert "/api/v1/llm/context" not in paths
    assert "/api/v1/llm/generate-structured" not in paths

    client = TestClient(app_main.app)
    assert client.post("/api/v1/llm/context", json={"query": "SSH brute force"}).status_code == 404
    assert (
        client.post(
            "/api/v1/llm/generate-structured",
            json={"task": "triage_explanation", "prompt": "Summarize SSH activity"},
        ).status_code
        == 404
    )


def test_day89_unmounted_context_endpoint_rbac_rate_limit_tenant_flags_and_errors() -> None:
    """[MOCKED] Isolated pre-mount /context enforces 401/403/429/422/503/504, tenant scope, and redaction."""
    disabled_boundary = LLMRagContextBoundary(
        retrieval_service=RAGRetrievalService(enabled=False)
    )
    app = _isolated_app(rag_boundary=disabled_boundary)
    client = TestClient(app)

    # 1. Unauthenticated -> 401
    assert client.post("/api/v1/llm/context", json={"query": "SSH triage"}).status_code == 401

    # 2. READ_ONLY role -> 403
    app.dependency_overrides[get_rate_limit_redis_service] = lambda: _FakeRateRedis(allowed=True)
    app.dependency_overrides[get_current_principal] = lambda: _Day89Principal(
        user_id="u-ro", username="viewer", role=AuthRoleEnum.READ_ONLY, tenant_id="tenant_alpha"
    )
    assert client.post("/api/v1/llm/context", json={"query": "SSH triage"}).status_code == 403

    # 3. ANALYST missing tenant_id -> 403
    app.dependency_overrides[get_current_principal] = lambda: _Day89Principal(
        user_id="u-an", username="analyst", role=AuthRoleEnum.ANALYST, tenant_id=None
    )
    assert client.post("/api/v1/llm/context", json={"query": "SSH triage"}).status_code == 403

    # 4. Rate limit exceeded -> 429 + Retry-After
    app.dependency_overrides[get_current_principal] = lambda: _Day89Principal(
        user_id="u-an", username="analyst", role=AuthRoleEnum.ANALYST, tenant_id="tenant_alpha"
    )
    app.dependency_overrides[get_rate_limit_redis_service] = lambda: _FakeRateRedis(allowed=False, retry_after=25)
    r_429 = client.post("/api/v1/llm/context", json={"query": "SSH triage"})
    assert r_429.status_code == 429
    assert r_429.headers.get("Retry-After") == "25"

    # 5. Disabled KNOWLEDGE_RAG_ENABLED=false -> 503
    app.dependency_overrides[get_rate_limit_redis_service] = lambda: _FakeRateRedis(allowed=True)
    r_dis = client.post("/api/v1/llm/context", json={"query": "SSH triage"})
    assert r_dis.status_code == 503

    # 6. Conflicting filter tenant_id -> 422 & unknown query param -> 422
    assert (
        client.post(
            "/api/v1/llm/context",
            json={"query": "SSH triage", "filters": {"tenant_id": "tenant_beta"}},
        ).status_code
        == 422
    )
    assert client.post("/api/v1/llm/context?extra=1", json={"query": "SSH triage"}).status_code == 422

    # 7. Timeout stub -> 504; working stub -> 200 with untrusted & secret-redacted bundle
    class _TimeoutRag:
        async def retrieve(self, *_a: Any, **_kw: Any) -> RAGRetrievalResult:
            return RAGRetrievalResult(
                status=RAGRetrievalStatusEnum.TIMEOUT,
                diagnostic_code="qdrant_timeout",
                collection_name="test_col",
                query_length=10,
                top_k_requested=5,
                error_message="Qdrant timed out",
            )

    app_to = _isolated_app(rag_boundary=LLMRagContextBoundary(retrieval_service=_TimeoutRag()))  # type: ignore[arg-type]
    app_to.dependency_overrides[get_rate_limit_redis_service] = lambda: _FakeRateRedis(allowed=True)
    app_to.dependency_overrides[get_current_principal] = lambda: _Day89Principal(
        user_id="u-an", username="analyst", role=AuthRoleEnum.ANALYST, tenant_id="tenant_alpha"
    )
    assert TestClient(app_to).post("/api/v1/llm/context", json={"query": "SSH triage"}).status_code == 504

    class _OkRag:
        async def retrieve(self, request: Any, **_kw: Any) -> RAGRetrievalResult:
            return RAGRetrievalResult(
                status=RAGRetrievalStatusEnum.SUCCESS,
                diagnostic_code="ok",
                collection_name="test_col",
                query_length=len(request.query),
                top_k_requested=request.top_k,
                result_count=1,
                results=[
                    RAGRetrievedChunk(
                        chunk_id="chk-89",
                        document_id="doc-89",
                        score=0.9,
                        text="SSH guidance token=sk-Day89ContextSecret1234567890abcd",
                        source_id="curated_playbooks",
                        title="SSH Playbook",
                        domain=KnowledgeDomainEnum.THREAT_PLAYBOOK,
                        tenant_id="tenant_alpha",
                        chunk_index=0,
                        total_chunks=1,
                        collected_at="2026-12-18T10:00:00Z",
                        is_expired=False,
                        revoked=False,
                        is_untrusted_data=False,
                        is_operational_eligible=True,
                    )
                ],
            )

    app_ok = _isolated_app(rag_boundary=LLMRagContextBoundary(retrieval_service=_OkRag()))  # type: ignore[arg-type]
    app_ok.dependency_overrides[get_rate_limit_redis_service] = lambda: _FakeRateRedis(allowed=True)
    app_ok.dependency_overrides[get_current_principal] = lambda: _Day89Principal(
        user_id="u-an", username="analyst", role=AuthRoleEnum.ANALYST, tenant_id="tenant_alpha"
    )
    r_ok = TestClient(app_ok).post("/api/v1/llm/context", json={"query": "SSH triage"})
    assert r_ok.status_code == 200
    body_ok = r_ok.json()
    assert body_ok["tenant_id"] == "tenant_alpha"
    assert body_ok["chunks"][0]["treat_as_untrusted_prompt_data"] is True
    assert "sk-Day89ContextSecret1234567890abcd" not in json.dumps(body_ok)


def test_day89_unmounted_generate_structured_rbac_validation_errors_and_advisory_invariant() -> None:
    """[MOCKED/FIXTURE] Isolated /generate-structured enforces RBAC, bounds, flag gates, and advisory output."""
    valid_advisory_json = json.dumps(
        {
            "schema_version": "1.0.0",
            "claim_origin": "llm_advisory",
            "assessment": "uncertain",
            "insufficient_evidence": True,
            "summary": "Available logs require manual verification before classification.",
            "evidence_refs": [],
            "confidence": 0.4,
            "mitre_references": [],
            "uncertainty_reason": "No corroborating TI reference supplied yet.",
            "recommended_next_step": "Review bastion auth logs manually.",
        }
    )

    disabled_svc = LLMRuntimeService(
        settings_obj=Settings(_env_file=None, LLM_ENABLED=False, LLM_PROVIDER="fixture", LLM_MODEL="fixture-v1"),
        provider=DeterministicFixtureLLMProvider(model="fixture-v1", fixed_response=valid_advisory_json),
    )
    app = _isolated_app(llm_service=disabled_svc)
    client = TestClient(app)

    req_body = {"task": "triage_explanation", "prompt": "Review SSH failed password burst on bastion-01."}

    # 1. Unauthenticated -> 401
    assert client.post("/api/v1/llm/generate-structured", json=req_body).status_code == 401

    # 2. READ_ONLY -> 403; ANALYST without tenant -> 403
    app.dependency_overrides[get_rate_limit_redis_service] = lambda: _FakeRateRedis(allowed=True)
    app.dependency_overrides[get_current_principal] = lambda: _Day89Principal(
        user_id="u-ro", username="viewer", role=AuthRoleEnum.READ_ONLY, tenant_id="tenant_alpha"
    )
    assert client.post("/api/v1/llm/generate-structured", json=req_body).status_code == 403

    app.dependency_overrides[get_current_principal] = lambda: _Day89Principal(
        user_id="u-an", username="analyst", role=AuthRoleEnum.ANALYST, tenant_id=None
    )
    assert client.post("/api/v1/llm/generate-structured", json=req_body).status_code == 403

    # 3. Validation failures -> 422 (extra forbidden field, blank prompt, secret in prompt, bool max_tokens)
    app.dependency_overrides[get_current_principal] = lambda: _Day89Principal(
        user_id="u-an", username="analyst", role=AuthRoleEnum.ANALYST, tenant_id="tenant_alpha"
    )
    for bad_payload in (
        {"task": "triage_explanation", "prompt": "   "},
        {"task": "triage_explanation", "prompt": "Inspect token=sk-LeakSecret1234567890abcd"},
        {"task": "triage_explanation", "prompt": "Valid text", "raw_payload": {"x": 1}},
        {"task": "triage_explanation", "prompt": "Valid text", "max_tokens": True},
        {"task": "triage_explanation", "prompt": "Valid text", "tenant_id": "tenant_beta"},
    ):
        assert client.post("/api/v1/llm/generate-structured", json=bad_payload).status_code == 422

    # 4. Rate-limit exceeded -> 429
    app.dependency_overrides[get_rate_limit_redis_service] = lambda: _FakeRateRedis(allowed=False, retry_after=15)
    r_429 = client.post("/api/v1/llm/generate-structured", json=req_body)
    assert r_429.status_code == 429 and r_429.headers.get("Retry-After") == "15"

    # 5. Disabled runtime -> 503 with status=disabled & zero provider calls
    app.dependency_overrides[get_rate_limit_redis_service] = lambda: _FakeRateRedis(allowed=True)
    r_dis = client.post("/api/v1/llm/generate-structured", json=req_body)
    assert r_dis.status_code == 503
    assert r_dis.json()["status"] == "disabled"
    assert disabled_svc.resolve_provider().calls == []  # type: ignore[union-attr]

    # 6. Enabled timeout -> 504; invalid/semantic failure -> 422; valid advisory -> 200 (action_authorization_granted=False)
    class _SlowProvider(DeterministicFixtureLLMProvider):
        async def generate(self, request: LLMGenerationRequest):
            await asyncio.sleep(0.5)
            return await super().generate(request)

    to_svc = LLMRuntimeService(
        settings_obj=Settings(
            _env_file=None, LLM_ENABLED=True, LLM_PROVIDER="fixture", LLM_MODEL="fixture-v1", LLM_TIMEOUT_SECONDS=0.05
        ),
        provider=_SlowProvider(model="fixture-v1"),
    )
    app_to = _isolated_app(llm_service=to_svc)
    app_to.dependency_overrides[get_rate_limit_redis_service] = lambda: _FakeRateRedis(allowed=True)
    app_to.dependency_overrides[get_current_principal] = lambda: _Day89Principal(
        user_id="u-an", username="analyst", role=AuthRoleEnum.ANALYST, tenant_id="tenant_alpha"
    )
    r_to = TestClient(app_to).post("/api/v1/llm/generate-structured", json=req_body)
    assert r_to.status_code == 504 and r_to.json()["status"] == "timeout"

    bad_semantic_svc = LLMRuntimeService(
        settings_obj=Settings(_env_file=None, LLM_ENABLED=True, LLM_PROVIDER="fixture", LLM_MODEL="fixture-v1"),
        provider=DeterministicFixtureLLMProvider(
            model="fixture-v1",
            fixed_response=json.dumps(
                {
                    "schema_version": "1.0.0",
                    "claim_origin": "llm_advisory",
                    "assessment": "suspicious_activity",
                    "insufficient_evidence": False,
                    "summary": "Claiming attack without evidence refs.",
                    "evidence_refs": [],
                    "confidence": 0.9,
                }
            ),
        ),
    )
    app_sem = _isolated_app(llm_service=bad_semantic_svc)
    app_sem.dependency_overrides[get_rate_limit_redis_service] = lambda: _FakeRateRedis(allowed=True)
    app_sem.dependency_overrides[get_current_principal] = lambda: _Day89Principal(
        user_id="u-an", username="analyst", role=AuthRoleEnum.ANALYST, tenant_id="tenant_alpha"
    )
    r_sem = TestClient(app_sem).post("/api/v1/llm/generate-structured", json=req_body)
    assert r_sem.status_code == 422
    assert r_sem.json()["validated_output"] is None
    assert r_sem.json()["semantically_verified"] is False

    ok_svc = LLMRuntimeService(
        settings_obj=Settings(_env_file=None, LLM_ENABLED=True, LLM_PROVIDER="fixture", LLM_MODEL="fixture-v1"),
        provider=DeterministicFixtureLLMProvider(model="fixture-v1", fixed_response=valid_advisory_json),
    )
    app_ok = _isolated_app(llm_service=ok_svc)
    app_ok.dependency_overrides[get_rate_limit_redis_service] = lambda: _FakeRateRedis(allowed=True)
    app_ok.dependency_overrides[get_current_principal] = lambda: _Day89Principal(
        user_id="u-an", username="analyst", role=AuthRoleEnum.ANALYST, tenant_id="tenant_alpha"
    )
    r_ok = TestClient(app_ok).post("/api/v1/llm/generate-structured", json=req_body)
    assert r_ok.status_code == 200
    body_ok = r_ok.json()
    assert body_ok["ok"] is True
    assert body_ok["action_authorization_granted"] is False
    assert body_ok["validated_output"]["claim_origin"] == "llm_advisory"


def test_day89_unmounted_context_cancellation_propagates() -> None:
    """[MOCKED] asyncio.CancelledError propagates out of the pre-mount /context dependency path."""
    class _CancellingRag:
        async def retrieve(self, *_a: Any, **_kw: Any) -> RAGRetrievalResult:
            raise asyncio.CancelledError()

    provisional = build_unmounted_provisional_llm_router(
        rag_boundary_provider=lambda: LLMRagContextBoundary(retrieval_service=_CancellingRag())  # type: ignore[arg-type]
    )
    context_route = next(r for r in provisional.routes if getattr(r, "path", "") == "/context")

    async def _call() -> None:
        fake_req = SimpleNamespace(query_params={}, url=SimpleNamespace(path="/api/v1/llm/context"), method="POST", state=SimpleNamespace())
        principal = _Day89Principal(user_id="u-1", username="analyst", role=AuthRoleEnum.ANALYST, tenant_id="tenant_alpha")
        with pytest.raises(asyncio.CancelledError):
            await context_route.endpoint(
                request=fake_req,
                payload=SimpleNamespace(query="SSH", filters=None, top_k=3, min_score=None, domains=None, max_context_chunks=3, max_context_chars=1000, exclude_ineligible=True),
                principal=principal,
                boundary=LLMRagContextBoundary(retrieval_service=_CancellingRag()),  # type: ignore[arg-type]
            )

    asyncio.run(_call())
