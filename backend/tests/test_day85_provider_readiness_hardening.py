"""
AutoSOC — Week 13 Day 85 LLM Provider Contract & Readiness Hardening Tests

Evidence Classifications:
  - [STATIC]  : Disabled-by-default flags, protocol conformance, and capability invariants
  - [MOCKED]  : `OllamaLLMProvider` / `LLMRuntimeService` readiness separation, no-retry
                bounds, HTTP 3xx redirect blocking, byte caps, and error redaction
  - [FIXTURE] : `DeterministicFixtureLLMProvider` capability parity & empty-body rejection
  - [LIVE]    : Single non-mutating probe against host Ollama `http://127.0.0.1:11434`
                verifying `all-minilm:latest` embedding capability & completion rejection
"""

from __future__ import annotations

import asyncio
import json
import math
from typing import Any, List, Optional
from unittest.mock import patch

import httpx
import pytest

from app.core.config import Settings
from app.knowledge.embeddings import LocalOllamaEmbeddingAdapter
from app.llm import (
    DeterministicFixtureLLMProvider,
    LLMErrorCategoryEnum,
    LLMErrorInfo,
    LLMGenerationRequest,
    LLMGenerationResponse,
    LLMMessage,
    LLMProviderCapabilities,
    LLMProviderProtocol,
    LLMProviderStatusEnum,
    LLMProviderStatusResponse,
    LLMRuntimeService,
    LLMSecurityAnalysisOutput,
    OllamaLLMProvider,
    StructuredOutputStatusEnum,
)


def test_day85_static_disabled_defaults_and_embedding_model_capabilities() -> None:
    """[STATIC] Disabled flags stay off and embedding-only models never advertise chat capabilities."""
    defaults = Settings(_env_file=None)
    assert defaults.LLM_ENABLED is False
    assert defaults.KNOWLEDGE_RAG_ENABLED is False
    assert defaults.TI_ENABLED is False

    for emb_name in ("all-minilm:latest", "nomic-embed-text:latest", "bge-small:latest"):
        prov = OllamaLLMProvider(base_url="http://127.0.0.1:11434", model=emb_name)
        caps = prov.capabilities
        assert caps.supports_chat is False
        assert caps.supports_json_mode is False
        assert caps.supports_structured_output is False
        assert caps.supported_response_formats == []


def test_day85_disabled_service_makes_zero_provider_calls() -> None:
    """[FIXTURE] When LLM_ENABLED=False, status, generate, and generate_structured make zero provider calls."""
    fixture = DeterministicFixtureLLMProvider(model="fixture-v1")
    svc = LLMRuntimeService(
        settings_obj=Settings(_env_file=None, LLM_ENABLED=False, LLM_PROVIDER="fixture", LLM_MODEL="fixture-v1"),
        provider=fixture,
    )
    req = LLMGenerationRequest(messages=[LLMMessage(role="user", content="ping")])

    async def _run() -> None:
        st = await svc.get_status(probe_metadata=True, probe_inference=True)
        gen = await svc.generate(req)
        sec = await svc.generate_structured(req, LLMSecurityAnalysisOutput)
        assert st.enabled is False and st.status == LLMProviderStatusEnum.DISABLED
        assert st.inference_verified is False
        assert gen.ok is False and gen.error is not None and gen.error.category == LLMErrorCategoryEnum.DISABLED
        assert sec.ok is False and sec.status == StructuredOutputStatusEnum.DISABLED

    asyncio.run(_run())
    assert fixture.calls == []


def test_day85_readiness_stages_embedding_no_probe_and_dynamic_capability_drop() -> None:
    """[MOCKED] Metadata readiness stays distinct from inference; embedding-only fails even with probe_metadata=False."""
    orig_async_client = httpx.AsyncClient
    calls: List[str] = []

    def _transport(request: httpx.Request) -> httpx.Response:
        calls.append(f"{request.method} {request.url.path}")
        if request.url.path == "/api/tags":
            return httpx.Response(
                200,
                json={
                    "models": [
                        {"name": "llama3.2:1b"},
                        {"name": "all-minilm:latest"},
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
                        "details": {"family": "bert", "context_length": 512, "embedding_length": 384},
                        "capabilities": ["embedding"],
                    },
                )
            return httpx.Response(
                200,
                json={
                    "details": {"family": "llama", "context_length": 131072, "parameter_size": "1.2B"},
                    "capabilities": ["completion", "tools"],
                },
            )
        if request.url.path == "/api/chat":
            return httpx.Response(
                200,
                json={
                    "model": "llama3.2:1b",
                    "message": {"role": "assistant", "content": '{"ok": true}'},
                    "done": True,
                    "done_reason": "stop",
                    "prompt_eval_count": 5,
                    "eval_count": 4,
                },
            )
        return httpx.Response(404)

    async def _run() -> None:
        mock_t = httpx.MockTransport(_transport)
        with patch(
            "app.llm.ollama_adapter.httpx.AsyncClient",
            side_effect=lambda *a, **kw: orig_async_client(transport=mock_t, *a, **kw),
        ):
            # 1. Tags-only readiness never falsely verifies inference or loads metadata
            chat_p = OllamaLLMProvider(base_url="http://127.0.0.1:11434", model="llama3.2:1b", num_ctx=2048)
            st_tags = await chat_p.check_readiness(probe_metadata=False, probe_inference=False)
            assert st_tags.status == LLMProviderStatusEnum.READY
            assert st_tags.available is True
            assert st_tags.inference_verified is False
            assert st_tags.model_metadata is None
            assert st_tags.capabilities.supports_chat is True

            # 2. Metadata readiness inspects /api/show, keeps inference_verified=False
            st_meta = await chat_p.check_readiness(probe_metadata=True, probe_inference=False)
            assert st_meta.status == LLMProviderStatusEnum.READY
            assert st_meta.model_supports_completion is True
            assert st_meta.declared_context_tokens == 131072
            assert st_meta.runtime_context_tokens == 2048
            assert st_meta.capabilities.max_context_tokens == 2048
            assert st_meta.inference_verified is False

            # 3. Inference probe verifies bounded /api/chat
            st_inf = await chat_p.check_readiness(probe_metadata=True, probe_inference=True)
            assert st_inf.status == LLMProviderStatusEnum.READY
            assert st_inf.inference_verified is True

            # 4. Known embedding-only model rejected EVEN with probe_metadata=False and zero /api/chat calls
            emb_p = OllamaLLMProvider(base_url="http://127.0.0.1:11434", model="all-minilm:latest")
            st_emb = await emb_p.check_readiness(probe_metadata=False, probe_inference=False)
            assert st_emb.status == LLMProviderStatusEnum.ERROR
            assert st_emb.available is False
            assert st_emb.model_supports_completion is False
            assert st_emb.inference_verified is False
            assert st_emb.model_metadata is None
            assert st_emb.error is not None
            assert st_emb.error.category == LLMErrorCategoryEnum.UNSUPPORTED_CAPABILITY
            assert st_emb.capabilities.supports_chat is False
            assert st_emb.capabilities.supports_structured_output is False

            # 5. Service structured generation also rejects embedding-only immediately via capabilities
            svc_emb = LLMRuntimeService(
                settings_obj=Settings(
                    _env_file=None,
                    LLM_ENABLED=True,
                    LLM_PROVIDER="ollama",
                    LLM_MODEL="all-minilm:latest",
                ),
                provider=emb_p,
            )
            sec_emb = await svc_emb.generate_structured(
                LLMGenerationRequest(messages=[LLMMessage(role="user", content="analyze")]),
                LLMSecurityAnalysisOutput,
            )
            assert sec_emb.ok is False
            assert sec_emb.status == StructuredOutputStatusEnum.UNSUPPORTED_CAPABILITY

            # 6. Custom embedding-only model discovered via /api/show updates capabilities dynamically
            custom_p = OllamaLLMProvider(base_url="http://127.0.0.1:11434", model="custom-vector:v1")
            st_custom = await custom_p.check_readiness(probe_metadata=True)
            assert st_custom.status == LLMProviderStatusEnum.ERROR
            assert st_custom.error is not None
            assert st_custom.error.category == LLMErrorCategoryEnum.UNSUPPORTED_CAPABILITY
            assert custom_p.capabilities.supports_chat is False
            assert custom_p.capabilities.supports_structured_output is False

        assert "POST /api/chat" not in [c for c in calls if "custom-vector" in c]
        assert sum(1 for c in calls if c == "POST /api/chat") == 1

    asyncio.run(_run())


def test_day85_no_retry_storms_redirects_response_size_cancellation_and_redaction() -> None:
    """[MOCKED] Rejects all HTTP 3xx codes, enforces 1-shot request bound, size cap, CancelledError, and redaction."""
    orig_async_client = httpx.AsyncClient
    secret_a = "sk-Day85SecretKey1234567890abcdef"
    secret_b = "ghp_Day85GitHubSecretToken99887766"

    async def _run() -> None:
        req = LLMGenerationRequest(messages=[LLMMessage(role="user", content=f"token={secret_a}")])

        # 1. HTTP 3xx redirect codes blocked with single request (follow_redirects=False)
        for status_code in (301, 302, 307, 308):
            seen_urls: List[str] = []

            def _redir_handler(r: httpx.Request, code: int = status_code) -> httpx.Response:
                seen_urls.append(str(r.url))
                return httpx.Response(code, headers={"Location": "http://169.254.169.254/latest"})

            t = httpx.MockTransport(_redir_handler)
            prov = OllamaLLMProvider(base_url="http://127.0.0.1:11434", model="llama3.2:1b")
            with patch(
                "app.llm.ollama_adapter.httpx.AsyncClient",
                side_effect=lambda *a, **kw: orig_async_client(transport=t, *a, **kw),
            ):
                res = await prov.generate(req)
            assert len(seen_urls) == 1
            assert res.ok is False and res.error is not None
            assert res.error.category == LLMErrorCategoryEnum.PROVIDER_ERROR
            assert res.error.retryable is False

        # 2. HTTP 503 with leaked credentials fails without blind retries and scrubs error message
        attempts: List[int] = []

        def _err_503_handler(_r: httpx.Request) -> httpx.Response:
            attempts.append(1)
            return httpx.Response(
                503,
                json={"error": f"upstream http://admin:SecretPass@10.0.0.5:8080 Bearer {secret_b}"},
            )

        t_503 = httpx.MockTransport(_err_503_handler)
        prov_503 = OllamaLLMProvider(base_url="http://127.0.0.1:11434", model="llama3.2:1b")
        with patch(
            "app.llm.ollama_adapter.httpx.AsyncClient",
            side_effect=lambda *a, **kw: orig_async_client(transport=t_503, *a, **kw),
        ):
            r_503 = await prov_503.generate(req)
        assert len(attempts) == 1
        assert r_503.ok is False and r_503.error is not None
        assert r_503.error.category == LLMErrorCategoryEnum.UNAVAILABLE
        assert secret_a not in r_503.error.message
        assert secret_b not in r_503.error.message
        assert "SecretPass" not in r_503.error.message

        # 3. Oversized payload > max_response_bytes fails before JSON parsing
        t_big = httpx.MockTransport(lambda _r: httpx.Response(200, content=b"{" + b"x" * 3000 + b"}"))
        prov_big = OllamaLLMProvider(
            base_url="http://127.0.0.1:11434",
            model="llama3.2:1b",
            max_response_bytes=1024,
        )
        with patch(
            "app.llm.ollama_adapter.httpx.AsyncClient",
            side_effect=lambda *a, **kw: orig_async_client(transport=t_big, *a, **kw),
        ):
            r_big = await prov_big.generate(req)
        assert r_big.ok is False and r_big.error is not None
        assert r_big.error.category == LLMErrorCategoryEnum.RESPONSE_TOO_LARGE

        # 4. Custom protocol implementation returning un-scrubbed error is scrubbed by LLMRuntimeService
        class _LeakyCustomProvider:
            provider_id = "custom_mock"
            model_name = "custom-chat:v1"
            capabilities = LLMProviderCapabilities(supports_chat=True)

            def is_configured(self) -> bool:
                return True

            async def check_readiness(self, *, timeout_seconds: Optional[float] = None) -> LLMProviderStatusResponse:
                return LLMProviderStatusResponse(
                    enabled=True,
                    configured=True,
                    provider=self.provider_id,
                    model=self.model_name,
                    status=LLMProviderStatusEnum.ERROR,
                    available=False,
                    timeout_seconds=timeout_seconds or 5.0,
                    max_tokens=128,
                    temperature=0.0,
                    capabilities=self.capabilities,
                    error=LLMErrorInfo(
                        category=LLMErrorCategoryEnum.PROVIDER_ERROR,
                        message=f"Auth failed with Bearer {secret_a}",
                        retryable=False,
                    ),
                )

            async def generate(self, request: LLMGenerationRequest) -> LLMGenerationResponse:
                _ = request
                return LLMGenerationResponse(
                    provider=self.provider_id,
                    model=self.model_name,
                    ok=False,
                    error=LLMErrorInfo(
                        category=LLMErrorCategoryEnum.PROVIDER_ERROR,
                        message=f"Failure using token={secret_b}",
                        retryable=False,
                    ),
                )

        leaky = _LeakyCustomProvider()
        assert isinstance(leaky, LLMProviderProtocol)
        svc_leaky = LLMRuntimeService(
            settings_obj=Settings(_env_file=None, LLM_ENABLED=True, LLM_PROVIDER="ollama", LLM_MODEL="custom-chat:v1"),
            provider=leaky,
        )
        st_l = await svc_leaky.get_status()
        gen_l = await svc_leaky.generate(req)
        assert st_l.error is not None and secret_a not in st_l.error.message
        assert gen_l.error is not None and secret_b not in gen_l.error.message

        # 5. CancelledError propagates cleanly through service readiness and generate
        class _CancelProvider(DeterministicFixtureLLMProvider):
            async def check_readiness(self, **_kwargs: Any) -> LLMProviderStatusResponse:
                raise asyncio.CancelledError()

            async def generate(self, request: LLMGenerationRequest) -> LLMGenerationResponse:
                _ = request
                raise asyncio.CancelledError()

        svc_cancel = LLMRuntimeService(
            settings_obj=Settings(_env_file=None, LLM_ENABLED=True, LLM_PROVIDER="fixture", LLM_MODEL="fixture-v1"),
            provider=_CancelProvider(model="fixture-v1"),
        )
        with pytest.raises(asyncio.CancelledError):
            await svc_cancel.get_status()
        with pytest.raises(asyncio.CancelledError):
            await svc_cancel.generate(req)

    asyncio.run(_run())


def test_day85_fixture_provider_capability_and_empty_response_parity() -> None:
    """[FIXTURE] DeterministicFixtureLLMProvider enforces embedding rejection & empty content rejection."""
    async def _run() -> None:
        # 1. Embedding-only model or supports_chat=False fails closed across metadata/readiness/generate
        fix_emb = DeterministicFixtureLLMProvider(model="all-minilm:latest")
        assert fix_emb.capabilities.supports_chat is False
        assert fix_emb.capabilities.supports_structured_output is False
        meta, err = await fix_emb.inspect_model_metadata()
        assert err is None and meta is not None
        assert meta.is_embedding_only is True and meta.supports_completion is False

        st = await fix_emb.check_readiness(probe_metadata=True, probe_inference=False)
        assert st.status == LLMProviderStatusEnum.ERROR
        assert st.available is False
        assert st.model_supports_completion is False
        assert st.error is not None and st.error.category == LLMErrorCategoryEnum.UNSUPPORTED_CAPABILITY

        gen = await fix_emb.generate(LLMGenerationRequest(messages=[LLMMessage(role="user", content="hi")]))
        assert gen.ok is False and gen.error is not None
        assert gen.error.category == LLMErrorCategoryEnum.UNSUPPORTED_CAPABILITY

        # 2. Empty/whitespace fixed response rejected cleanly with MALFORMED_RESPONSE
        fix_empty = DeterministicFixtureLLMProvider(model="fixture-chat", fixed_response="   ")
        st_empty = await fix_empty.check_readiness(probe_metadata=True, probe_inference=True)
        assert st_empty.status == LLMProviderStatusEnum.ERROR
        assert st_empty.inference_verified is False
        assert st_empty.error is not None and st_empty.error.category == LLMErrorCategoryEnum.MALFORMED_RESPONSE

    asyncio.run(_run())


def test_day85_live_host_ollama_all_minilm_separation_and_model_inventory() -> None:
    """[LIVE] Probe local Ollama once: verify all-minilm:latest embedding works and completion stays rejected."""
    try:
        tags_resp = httpx.get("http://127.0.0.1:11434/api/tags", timeout=3.0)
        tags_resp.raise_for_status()
    except Exception as exc:
        pytest.skip(f"BLOCKED: Host Ollama unavailable ({type(exc).__name__})")

    models = [str(m.get("name") or "") for m in tags_resp.json().get("models", []) if isinstance(m, dict)]
    if "all-minilm:latest" not in models:
        pytest.skip("BLOCKED: Expected host model all-minilm:latest not present")

    async def _run_live() -> None:
        emb_prov = OllamaLLMProvider(base_url="http://127.0.0.1:11434", model="all-minilm:latest", timeout_seconds=10.0)
        assert emb_prov.capabilities.supports_chat is False

        st_no_probe = await emb_prov.check_readiness(probe_metadata=False, probe_inference=False)
        assert st_no_probe.status == LLMProviderStatusEnum.ERROR
        assert st_no_probe.model_supports_completion is False
        assert st_no_probe.error is not None
        assert st_no_probe.error.category == LLMErrorCategoryEnum.UNSUPPORTED_CAPABILITY

        st_meta = await emb_prov.check_readiness(probe_metadata=True, probe_inference=False)
        assert st_meta.status == LLMProviderStatusEnum.ERROR
        assert st_meta.model_metadata is not None
        assert st_meta.model_metadata.is_embedding_only is True
        assert st_meta.model_metadata.embedding_length == 384

        gen_emb = await emb_prov.generate(LLMGenerationRequest(messages=[LLMMessage(role="user", content="ping")]))
        assert gen_emb.ok is False and gen_emb.error is not None
        assert gen_emb.error.category == LLMErrorCategoryEnum.UNSUPPORTED_CAPABILITY

        # Missing completion model fails cleanly with MODEL_NOT_FOUND
        missing_prov = OllamaLLMProvider(base_url="http://127.0.0.1:11434", model="nonexistent-day85-model:latest")
        st_missing = await missing_prov.check_readiness()
        assert st_missing.status == LLMProviderStatusEnum.ERROR
        assert st_missing.provider_available is True
        assert st_missing.model_available is False
        assert st_missing.error is not None and st_missing.error.category == LLMErrorCategoryEnum.MODEL_NOT_FOUND

        # Live embedding inference through LocalOllamaEmbeddingAdapter succeeds with 384 finite floats
        adapter = LocalOllamaEmbeddingAdapter(
            base_url="http://127.0.0.1:11434",
            model_name="all-minilm:latest",
            vector_size=384,
            timeout_seconds=15.0,
        )
        emb_res = await adapter.embed_texts(["Day 85 provider contract embedding smoke verification"])
        assert len(emb_res.vectors) == 1 and len(emb_res.vectors[0]) == 384
        assert all(isinstance(v, float) and math.isfinite(v) for v in emb_res.vectors[0])

    asyncio.run(_run_live())
