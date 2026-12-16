"""
AutoSOC — Phase 4 Week 12 Day 82 Runtime Readiness & Provider Contract Hardening Tests

Evidence Classifications:
  - [STATIC]  : Configuration, OpenAPI, and Pydantic schema invariant checks
  - [MOCKED]  : `OllamaLLMProvider` / `LLMRuntimeService` HTTP error, redirect, timeout,
                metadata-vs-inference, and embedding-only model guards via `httpx.MockTransport`
  - [FIXTURE] : `DeterministicFixtureLLMProvider` probe-failure and `response_schema` depth/key bounds
"""

from __future__ import annotations

import asyncio
import json
from typing import List
from unittest.mock import patch

import httpx
import pytest
from pydantic import ValidationError

from app.core.config import Settings
from app.llm import (
    DeterministicFixtureLLMProvider,
    LLMErrorCategoryEnum,
    LLMGenerationRequest,
    LLMMessage,
    LLMProviderCapabilities,
    LLMProviderStatusEnum,
    LLMProviderStatusResponse,
    LLMRuntimeService,
    OllamaLLMProvider,
)
from app.llm.provider_contract import FORBIDDEN_LLM_PAYLOAD_KEYS
from app.llm.schemas import LLMErrorInfo


def test_day82_embedding_only_models_rejected_in_readiness_and_generation() -> None:
    """[MOCKED] Embedding-only models (known or inspected via /api/show) cannot run completion."""
    orig_async_client = httpx.AsyncClient
    chat_calls: List[str] = []

    def _transport(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/tags":
            return httpx.Response(
                200,
                json={
                    "models": [
                        {"name": "all-minilm:latest"},
                        {"name": "nomic-embed-text:latest"},
                        {"name": "custom-vector:v1"},
                    ]
                },
            )
        if request.url.path == "/api/show":
            body = json.loads(request.content.decode("utf-8"))
            if body.get("model") == "custom-vector:v1":
                return httpx.Response(
                    200,
                    json={
                        "details": {"family": "custom", "format": "gguf", "context_length": 512, "embedding_length": 384},
                        "capabilities": ["embedding"],
                    },
                )
        if request.url.path == "/api/chat":
            chat_calls.append(request.content.decode("utf-8"))
            return httpx.Response(
                400,
                json={"error": "model does not support chat"},
            )
        return httpx.Response(404)

    async def _run() -> None:
        mock_t = httpx.MockTransport(_transport)
        req = LLMGenerationRequest(messages=[LLMMessage(role="user", content="hello")])

        # 1. Known embedding model names blocked pre-flight before /api/chat
        for emb_name in ("all-minilm:latest", "nomic-embed-text:latest"):
            p = OllamaLLMProvider(base_url="http://127.0.0.1:11434", model=emb_name)
            svc = LLMRuntimeService.from_settings(
                Settings(_env_file=None, LLM_ENABLED=True, LLM_PROVIDER="ollama", LLM_MODEL=emb_name),
                provider=p,
            )
            with patch(
                "app.llm.ollama_adapter.httpx.AsyncClient",
                side_effect=lambda *a, **kw: orig_async_client(transport=mock_t, *a, **kw),
            ):
                res = await svc.generate(req)
            assert res.ok is False
            assert res.error is not None
            assert res.error.category == LLMErrorCategoryEnum.UNSUPPORTED_CAPABILITY
            assert res.error.retryable is False

        assert chat_calls == []

        # 2. Custom model discovered as embedding-only via /api/show is cached & blocked on generate()
        p_custom = OllamaLLMProvider(base_url="http://127.0.0.1:11434", model="custom-vector:v1")
        with patch(
            "app.llm.ollama_adapter.httpx.AsyncClient",
            side_effect=lambda *a, **kw: orig_async_client(transport=mock_t, *a, **kw),
        ):
            st = await p_custom.check_readiness(probe_metadata=True)
            assert st.status == LLMProviderStatusEnum.ERROR
            assert st.available is False
            assert st.model_supports_completion is False
            assert st.error is not None
            assert st.error.category == LLMErrorCategoryEnum.UNSUPPORTED_CAPABILITY

            gen_blocked = await p_custom.generate(req)
            assert gen_blocked.ok is False
            assert gen_blocked.error is not None
            assert gen_blocked.error.category == LLMErrorCategoryEnum.UNSUPPORTED_CAPABILITY

        assert chat_calls == []

        # 3. Direct /api/chat HTTP 400 with "does not support chat" normalizes to UNSUPPORTED_CAPABILITY
        p_other = OllamaLLMProvider(base_url="http://127.0.0.1:11434", model="opaque-model:v2")
        with patch(
            "app.llm.ollama_adapter.httpx.AsyncClient",
            side_effect=lambda *a, **kw: orig_async_client(transport=mock_t, *a, **kw),
        ):
            res_400 = await p_other.generate(req)
        assert res_400.ok is False
        assert res_400.error is not None
        assert res_400.error.category == LLMErrorCategoryEnum.UNSUPPORTED_CAPABILITY

    asyncio.run(_run())


def test_day82_metadata_vs_inference_distinction_and_status_invariants() -> None:
    """[MOCKED/FIXTURE] Metadata readiness stays distinct from inference verification; contradictions fail."""
    with pytest.raises(ValidationError):
        LLMProviderStatusResponse(
            enabled=True,
            configured=True,
            provider="ollama",
            model="llama3.2:1b",
            status=LLMProviderStatusEnum.READY,
            available=True,
            model_supports_completion=False,
            inference_verified=False,
            timeout_seconds=30.0,
            max_tokens=512,
            temperature=0.1,
            capabilities=LLMProviderCapabilities(),
        )

    with pytest.raises(ValidationError):
        LLMProviderStatusResponse(
            enabled=True,
            configured=True,
            provider="ollama",
            model="llama3.2:1b",
            status=LLMProviderStatusEnum.ERROR,
            available=False,
            inference_verified=True,
            timeout_seconds=30.0,
            max_tokens=512,
            temperature=0.1,
            capabilities=LLMProviderCapabilities(),
            error=LLMErrorInfo(
                category=LLMErrorCategoryEnum.PROVIDER_ERROR,
                message="contradictory state",
                retryable=False,
            ),
        )

    # DeterministicFixtureLLMProvider failing inference probe (oversized response) fails closed
    async def _run_fixture() -> None:
        fix = DeterministicFixtureLLMProvider(
            model="fixture-v1",
            fixed_response="x" * 2048,
            max_response_bytes=1024,
        )
        st = await fix.check_readiness(probe_metadata=True, probe_inference=True)
        assert st.status == LLMProviderStatusEnum.ERROR
        assert st.available is False
        assert st.inference_verified is False
        assert st.error is not None
        assert st.error.category == LLMErrorCategoryEnum.RESPONSE_TOO_LARGE

    asyncio.run(_run_fixture())


def test_day82_redirects_malformed_http_and_redacted_error_states() -> None:
    """[MOCKED] HTTP 3xx redirects, malformed JSON, 5xx, and secret-bearing errors fail safely."""
    orig_async_client = httpx.AsyncClient

    async def _run() -> None:
        redir_transport = httpx.MockTransport(
            lambda _r: httpx.Response(302, headers={"Location": "http://evil.invalid"})
        )
        provider = OllamaLLMProvider(base_url="http://127.0.0.1:11434", model="llama3.2:1b")
        req = LLMGenerationRequest(
            messages=[LLMMessage(role="user", content="SECRET_PROMPT_VALUE_SHOULD_NEVER_LEAK")]
        )

        with patch(
            "app.llm.ollama_adapter.httpx.AsyncClient",
            side_effect=lambda *a, **kw: orig_async_client(transport=redir_transport, *a, **kw),
        ):
            st_redir = await provider.check_readiness()
            meta, meta_err = await provider.inspect_model_metadata()
            gen_redir = await provider.generate(req)

        assert st_redir.status == LLMProviderStatusEnum.ERROR
        assert st_redir.available is False
        assert st_redir.error is not None
        assert st_redir.error.category == LLMErrorCategoryEnum.PROVIDER_ERROR
        assert meta is None and meta_err is not None
        assert meta_err.category == LLMErrorCategoryEnum.PROVIDER_ERROR
        assert gen_redir.ok is False and gen_redir.error is not None
        assert gen_redir.error.category == LLMErrorCategoryEnum.PROVIDER_ERROR

        # Secret inside HTTP 400 error body is redacted cleanly
        secret_err_transport = httpx.MockTransport(
            lambda _r: httpx.Response(
                400,
                json={"error": "model does not support chat; Bearer sk-TopSecretKey998877"},
            )
        )
        with patch(
            "app.llm.ollama_adapter.httpx.AsyncClient",
            side_effect=lambda *a, **kw: orig_async_client(transport=secret_err_transport, *a, **kw),
        ):
            gen_sec = await provider.generate(req)

        assert gen_sec.ok is False and gen_sec.error is not None
        assert gen_sec.error.category == LLMErrorCategoryEnum.UNSUPPORTED_CAPABILITY
        assert "sk-TopSecretKey998877" not in gen_sec.error.message
        assert "SECRET_PROMPT_VALUE_SHOULD_NEVER_LEAK" not in gen_sec.error.message
        assert "[REDACTED]" in gen_sec.error.message

    asyncio.run(_run())


def test_day82_response_schema_rejects_all_forbidden_keys_and_excessive_depth() -> None:
    """[FIXTURE] LLMGenerationRequest.response_schema enforces 17 forbidden keys and depth<=32."""
    msgs = [LLMMessage(role="user", content="summarize")]

    for fk in sorted(FORBIDDEN_LLM_PAYLOAD_KEYS):
        with pytest.raises(ValidationError):
            LLMGenerationRequest(
                messages=msgs,
                response_schema={"type": "object", "properties": {fk: {"type": "string"}}},
            )

    deep_schema: dict = {"type": "string"}
    for _ in range(40):
        deep_schema = {"properties": deep_schema}
    with pytest.raises(ValidationError):
        LLMGenerationRequest(messages=msgs, response_schema=deep_schema)
