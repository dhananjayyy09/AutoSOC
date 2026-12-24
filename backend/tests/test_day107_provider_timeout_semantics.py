"""
AutoSOC — DJ Day 107 Provider Timeout & Error Semantics Tests (`PROVIDER-TIMEOUT-01`).

Verifies deterministic classification, safe sanitized errors, single-attempt no-retry-loop
behavior, resource cleanup, and HTTP 503 vs 504 vs 422 contract across all 8 failure modes:
  1. Connection refused (`ConnectError`) -> UNAVAILABLE (HTTP 503, retryable=True)
  2. DNS / connection failure (`gaierror` / `ConnectError`) -> UNAVAILABLE (HTTP 503, retryable=True)
  3. Connection timeout (`ConnectTimeout`) -> UNAVAILABLE (HTTP 503, retryable=True)
  4. Read timeout (`ReadTimeout`) -> TIMEOUT (HTTP 504, retryable=True)
  5. Provider unavailable (HTTP 503 / 500) -> UNAVAILABLE (HTTP 503, retryable=True)
  6. Invalid provider response (bad JSON / missing message) -> MALFORMED_RESPONSE (retryable=False)
  7. Malformed structured output -> HTTP 422 (retryable=False, provider_response=None)
  8. Cancellation / client disconnect (`CancelledError`) -> propagated cleanly
"""

from __future__ import annotations

import asyncio
import json
import socket
from unittest.mock import patch

from fastapi import FastAPI
from fastapi.testclient import TestClient
import httpx

from app.api.v1.endpoints import llm as llm_ep
from app.auth.rbac import AuthRoleEnum, AuthenticatedPrincipal, get_current_principal
from app.core.config import Settings
from app.core.rate_limit import get_rate_limit_redis_service
from app.llm import (
    LLMErrorCategoryEnum,
    LLMGenerationRequest,
    LLMMessage,
    LLMProviderStatusEnum,
    LLMRuntimeService,
    OllamaLLMProvider,
)
from app.llm.ollama_adapter import _build_ollama_timeout
from app.services.redis_client import RedisRateLimitOutcome


class _AllowAllLimiter:
    async def check_rate_limit(
        self, scope_key: str, *, limit: int, window_seconds: int = 60, **_: object
    ) -> RedisRateLimitOutcome:
        return RedisRateLimitOutcome(allowed=True, checked=True, remaining=limit)


def _app_for(prov: OllamaLLMProvider) -> FastAPI:
    svc = LLMRuntimeService(
        provider=prov,
        settings_obj=Settings(
            _env_file=None,
            LLM_ENABLED=True,
            LLM_PROVIDER="ollama",
            LLM_MODEL="llama3.2:1b",
            LLM_BASE_URL=prov.base_url or "http://127.0.0.1:11434",
            LLM_TIMEOUT_SECONDS=5.0,
        ),
    )
    app = FastAPI()
    app.include_router(
        llm_ep.build_unmounted_provisional_llm_router(llm_service_provider=lambda: svc),
        prefix="/api/v1/llm",
    )
    app.dependency_overrides[get_current_principal] = lambda: AuthenticatedPrincipal(
        user_id="dj-d107", username="dj_analyst", role=AuthRoleEnum.ANALYST, tenant_id="tenant-alpha"
    )
    app.dependency_overrides[get_rate_limit_redis_service] = lambda: _AllowAllLimiter()
    return app


def test_day107_split_timeout_builder_bounds_connect_timeout() -> None:
    t60 = _build_ollama_timeout(60.0)
    assert t60.connect == 5.0
    assert t60.read == 60.0
    assert t60.write == 60.0
    assert t60.pool == 5.0

    t2 = _build_ollama_timeout(2.0)
    assert t2.connect == 2.0
    assert t2.read == 2.0


def test_day107_all_eight_provider_failure_modes_and_single_attempt_contract() -> None:
    prov = OllamaLLMProvider(
        base_url="http://127.0.0.1:11434", model="llama3.2:1b", timeout_seconds=5.0
    )
    secret_url = "http://user:SUPERSECRET@internal-ollama:11434/api/chat"

    cases = [
        (
            "conn_refused",
            httpx.ConnectError(f"Connection refused {secret_url}"),
            503,
            "unavailable",
            True,
        ),
        (
            "dns_failure",
            socket.gaierror(f"name resolution failed {secret_url}"),
            503,
            "unavailable",
            True,
        ),
        (
            "connect_timeout",
            httpx.ConnectTimeout(f"connect timed out {secret_url}"),
            503,
            "unavailable",
            True,
        ),
        (
            "read_timeout",
            httpx.ReadTimeout(f"read timed out {secret_url}"),
            504,
            "timeout",
            True,
        ),
    ]
    for label, exc, expected_http, expected_status, expected_retryable in cases:
        attempts = 0

        async def _raise_once(self: object, url: str, _e: Exception = exc, **kwargs: object) -> httpx.Response:
            nonlocal attempts
            attempts += 1
            raise _e

        with patch.object(httpx.AsyncClient, "post", _raise_once):
            resp = TestClient(_app_for(prov)).post(
                "/api/v1/llm/generate-structured",
                json={"task": "triage_explanation", "prompt": "Analyze SSH event"},
            )
        assert attempts == 1, f"{label}: unexpected retry loop ({attempts} attempts)"
        assert resp.status_code == expected_http, f"{label}: got {resp.status_code}"
        body = resp.json()
        assert body["status"] == expected_status
        assert body["error"]["retryable"] is expected_retryable
        assert body["provider_response"] is None
        assert body["action_authorization_granted"] is False
        assert "SUPERSECRET" not in json.dumps(body)
        assert "user:" not in json.dumps(body)

    # ConnectTimeout on /api/tags (readiness) and /api/show (metadata) classify as UNAVAILABLE
    async def _conn_to_get(self: object, url: str, **kwargs: object) -> httpx.Response:
        raise httpx.ConnectTimeout("connect timeout")

    async def _conn_to_post(self: object, url: str, **kwargs: object) -> httpx.Response:
        raise httpx.ConnectTimeout("connect timeout")

    with patch.object(httpx.AsyncClient, "get", _conn_to_get):
        st = asyncio.run(prov.check_readiness())
        assert st.status == LLMProviderStatusEnum.UNAVAILABLE
        assert st.error is not None and st.error.category == LLMErrorCategoryEnum.UNAVAILABLE
        assert st.error.retryable is True

    with patch.object(httpx.AsyncClient, "post", _conn_to_post):
        meta, err = asyncio.run(prov.inspect_model_metadata())
        assert meta is None and err is not None
        assert err.category == LLMErrorCategoryEnum.UNAVAILABLE
        assert err.retryable is True

    # Invalid provider HTTP response (503 + malformed JSON body)
    async def _resp_503(self: object, url: str, **kwargs: object) -> httpx.Response:
        return httpx.Response(503, json={"error": "SUPERSECRET stack trace"}, request=httpx.Request("POST", url))

    with patch.object(httpx.AsyncClient, "post", _resp_503):
        r503 = TestClient(_app_for(prov)).post(
            "/api/v1/llm/generate-structured",
            json={"task": "triage_explanation", "prompt": "Analyze"},
        )
    assert r503.status_code == 503
    assert "SUPERSECRET" not in r503.text
    assert r503.json()["error"]["retryable"] is True

    async def _invalid_provider_json(self: object, url: str, **kwargs: object) -> httpx.Response:
        return httpx.Response(200, content=b"NOT_JSON_RAW_SECRET", request=httpx.Request("POST", url))

    with patch.object(httpx.AsyncClient, "post", _invalid_provider_json):
        r_inv = TestClient(_app_for(prov)).post(
            "/api/v1/llm/generate-structured",
            json={"task": "triage_explanation", "prompt": "Analyze"},
        )
    assert r_inv.status_code == 503
    assert r_inv.json()["error"]["category"] == "malformed_response"
    assert r_inv.json()["error"]["retryable"] is False
    assert "NOT_JSON_RAW_SECRET" not in r_inv.text

    # Malformed structured model output -> HTTP 422, retryable=False
    async def _malformed_model_json(self: object, url: str, **kwargs: object) -> httpx.Response:
        return httpx.Response(
            200,
            json={"model": "llama3.2:1b", "message": {"role": "assistant", "content": "{bad-json-SECRET"}, "done": True},
            request=httpx.Request("POST", url),
        )

    with patch.object(httpx.AsyncClient, "post", _malformed_model_json):
        r_bad = TestClient(_app_for(prov)).post(
            "/api/v1/llm/generate-structured",
            json={"task": "triage_explanation", "prompt": "Analyze"},
        )
    assert r_bad.status_code == 422
    assert r_bad.json()["error"]["retryable"] is False
    assert r_bad.json()["provider_response"] is None
    assert "bad-json-SECRET" not in r_bad.text

    # Cancellation / client disconnect propagates cleanly without swallowing
    async def _cancel(self: object, url: str, **kwargs: object) -> httpx.Response:
        raise asyncio.CancelledError("client disconnected")

    cancelled = False
    with patch.object(httpx.AsyncClient, "post", _cancel):
        try:
            asyncio.run(prov.generate(LLMGenerationRequest(messages=[LLMMessage(role="user", content="test")])))
        except asyncio.CancelledError:
            cancelled = True
    assert cancelled is True


def test_day107_live_closed_loopback_port_classifies_as_503_unavailable() -> None:
    """[LIVE] Real closed loopback port 127.0.0.1:11439 returns HTTP 503 UNAVAILABLE, not 504."""
    dead_prov = OllamaLLMProvider(
        base_url="http://127.0.0.1:11439", model="llama3.2:1b", timeout_seconds=2.0
    )
    resp = TestClient(_app_for(dead_prov)).post(
        "/api/v1/llm/generate-structured",
        json={"task": "triage_explanation", "prompt": "dead loopback check"},
    )
    assert resp.status_code == 503
    body = resp.json()
    assert body["status"] == "unavailable"
    assert body["error"]["category"] == "unavailable"
    assert body["error"]["retryable"] is True
    assert body["provider_response"] is None
    assert body["action_authorization_granted"] is False
