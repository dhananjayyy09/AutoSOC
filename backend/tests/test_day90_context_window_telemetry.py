"""
AutoSOC — Week 13 Day 90 Context Window & Runtime Telemetry Hardening Tests

Evidence Classifications:
  - [STATIC]  : Backward compatibility, field bounds, and `context_consumption_verified=False` invariants
  - [FIXTURE] : Configured vs declared vs requested vs effective window reconciliation, RAG budget
                & multi-byte truncation metrics, and zero secret/prompt leakage in telemetry
  - [MOCKED]  : `OllamaLLMProvider` & `GET /api/v1/llm/status` telemetry across states, finish_reason
                truncation detection, timeout, and cancellation propagation
  - [LIVE]    : Single non-mutating probe of host Ollama `all-minilm:latest` reporting 512/256/1024
                context reconciliation cleanly while keeping completion disabled
"""

from __future__ import annotations

import asyncio
import json
from typing import Any, List, Optional
from unittest.mock import patch

from fastapi.testclient import TestClient
import httpx
import pytest
from pydantic import ValidationError

import main as app_main
from app.api.v1.endpoints.llm import get_llm_service
from app.core.config import Settings
from app.knowledge.contracts import (
    KnowledgeDomainEnum,
    RAGRetrievalResult,
    RAGRetrievalStatusEnum,
    RAGRetrievedChunk,
)
from app.llm import (
    DeterministicFixtureLLMProvider,
    LLMGenerationRequest,
    LLMMessage,
    LLMProviderCapabilities,
    LLMProviderStatusEnum,
    LLMProviderStatusResponse,
    LLMRuntimeContextTelemetry,
    LLMRuntimeService,
    LLMRagContextBoundary,
    LLMRagContextRequest,
    OllamaLLMProvider,
    build_llm_runtime_context_telemetry,
    summarize_rag_context_budget,
)


def test_day90_context_telemetry_invariants_and_backward_compatibility() -> None:
    """[STATIC/FIXTURE] Enforces configured vs declared vs requested vs effective and blocks consumption lies."""
    # 1. Backward compatibility: legacy status construction without context_telemetry remains valid
    legacy = LLMProviderStatusResponse(
        enabled=True,
        configured=True,
        provider="ollama",
        model="llama3.2:latest",
        status=LLMProviderStatusEnum.READY,
        available=True,
        timeout_seconds=30.0,
        max_tokens=512,
        temperature=0.1,
        capabilities=LLMProviderCapabilities(),
    )
    assert legacy.context_telemetry is None

    # 2. Consumption invariant: telemetry can never claim configured == consumed context
    with pytest.raises(ValidationError):
        LLMRuntimeContextTelemetry(
            configured_num_ctx_tokens=2048,
            declared_model_context_tokens=4096,
            effective_context_window_tokens=2048,
            context_window_source="reconciled",
            timeout_seconds=30.0,
            context_consumption_verified=True,
        )

    # 3. Effective bound cannot exceed minimum of configured/declared/requested
    with pytest.raises(ValidationError):
        LLMRuntimeContextTelemetry(
            configured_num_ctx_tokens=256,
            declared_model_context_tokens=512,
            effective_context_window_tokens=512,
            context_window_source="reconciled",
            timeout_seconds=30.0,
        )

    # 4. Source classification matrix across unconfigured, single-source, and reconciled modes
    t_unconf = build_llm_runtime_context_telemetry(
        configured_num_ctx_tokens=None, declared_model_context_tokens=None
    )
    assert t_unconf.context_window_source == "unconfigured"
    assert t_unconf.effective_context_window_tokens is None

    t_cfg = build_llm_runtime_context_telemetry(
        configured_num_ctx_tokens=2048, declared_model_context_tokens=None
    )
    assert t_cfg.context_window_source == "configured_num_ctx"
    assert t_cfg.effective_context_window_tokens == 2048

    t_meta = build_llm_runtime_context_telemetry(
        configured_num_ctx_tokens=None, declared_model_context_tokens=131072
    )
    assert t_meta.context_window_source == "model_metadata"
    assert t_meta.effective_context_window_tokens == 131072

    t_req = build_llm_runtime_context_telemetry(
        configured_num_ctx_tokens=None, declared_model_context_tokens=None, requested_context_tokens=1024
    )
    assert t_req.context_window_source == "requested"
    assert t_req.effective_context_window_tokens == 1024

    t_rec = build_llm_runtime_context_telemetry(
        configured_num_ctx_tokens=2048,
        declared_model_context_tokens=131072,
        requested_context_tokens=1024,
    )
    assert t_rec.context_window_source == "reconciled"
    assert t_rec.configured_num_ctx_tokens == 2048
    assert t_rec.declared_model_context_tokens == 131072
    assert t_rec.requested_context_tokens == 1024
    assert t_rec.effective_context_window_tokens == 1024
    assert t_rec.context_consumption_verified is False


def test_day90_status_endpoint_and_service_context_telemetry_across_states() -> None:
    """[MOCKED] GET /api/v1/llm/status and service snapshots report bounded telemetry without leaking secrets."""
    secret_url = "http://admin:SuperSecretPass@127.0.0.1:11434"

    async def _run() -> None:
        # 1. Disabled runtime preserves configured num_ctx & max output/response telemetry safely,
        # while OllamaLLMProvider strips credentials from base_url if passed directly
        with pytest.raises(ValidationError):
            Settings(_env_file=None, LLM_BASE_URL=secret_url)

        dis_prov = OllamaLLMProvider(base_url=secret_url, model="llama3.2:latest", num_ctx=2048)
        dis_svc = LLMRuntimeService(
            settings_obj=Settings(
                _env_file=None,
                LLM_ENABLED=False,
                LLM_PROVIDER="ollama",
                LLM_MODEL="llama3.2:latest",
                LLM_BASE_URL="http://127.0.0.1:11434",
                LLM_OLLAMA_NUM_CTX=2048,
                LLM_MAX_TOKENS=256,
                LLM_MAX_RESPONSE_BYTES=131072,
                LLM_TIMEOUT_SECONDS=15.0,
            ),
            provider=dis_prov,
        )
        st_dis = await dis_svc.get_status(requested_context_tokens=1024)
        assert st_dis.status == LLMProviderStatusEnum.DISABLED
        assert st_dis.base_url == "http://127.0.0.1:11434"
        assert st_dis.runtime_context_tokens == 2048
        assert st_dis.context_telemetry is not None
        assert st_dis.context_telemetry.configured_num_ctx_tokens == 2048
        assert st_dis.context_telemetry.requested_context_tokens == 1024
        assert st_dis.context_telemetry.effective_context_window_tokens == 1024
        assert st_dis.context_telemetry.max_output_tokens == 256
        assert st_dis.context_telemetry.max_response_bytes == 131072
        assert st_dis.context_telemetry.metadata_available is False
        assert st_dis.context_telemetry.inference_verified is False
        assert st_dis.context_telemetry.context_consumption_verified is False
        serialized = json.dumps(st_dis.model_dump(mode="json"))
        assert "SuperSecretPass" not in serialized

        # 2. Metadata vs Live inference separation in OllamaLLMProvider
        orig_async_client = httpx.AsyncClient

        def _transport(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/api/tags":
                return httpx.Response(200, json={"models": [{"name": "llama3.2:latest"}]})
            if request.url.path == "/api/show":
                return httpx.Response(
                    200,
                    json={
                        "details": {"family": "llama", "context_length": 131072, "parameter_size": "3.2B"},
                        "capabilities": ["completion"],
                    },
                )
            if request.url.path == "/api/chat":
                return httpx.Response(
                    200,
                    json={
                        "model": "llama3.2:latest",
                        "message": {"role": "assistant", "content": '{"ok": true}'},
                        "done": True,
                        "done_reason": "length",
                        "prompt_eval_count": 40,
                        "eval_count": 16,
                    },
                )
            return httpx.Response(404)

        mock_t = httpx.MockTransport(_transport)
        prov = OllamaLLMProvider(
            base_url="http://127.0.0.1:11434",
            model="llama3.2:latest",
            num_ctx=4096,
            max_tokens=256,
            max_response_bytes=65536,
        )
        en_svc = LLMRuntimeService(
            settings_obj=Settings(
                _env_file=None,
                LLM_ENABLED=True,
                LLM_PROVIDER="ollama",
                LLM_MODEL="llama3.2:latest",
                LLM_OLLAMA_NUM_CTX=4096,
                LLM_MAX_TOKENS=256,
                LLM_MAX_RESPONSE_BYTES=65536,
            ),
            provider=prov,
        )
        with patch(
            "app.llm.ollama_adapter.httpx.AsyncClient",
            side_effect=lambda *a, **kw: orig_async_client(transport=mock_t, *a, **kw),
        ):
            st_meta = await en_svc.get_status(probe_metadata=True, probe_inference=False)
            assert st_meta.context_telemetry is not None
            assert st_meta.context_telemetry.declared_model_context_tokens == 131072
            assert st_meta.context_telemetry.configured_num_ctx_tokens == 4096
            assert st_meta.context_telemetry.effective_context_window_tokens == 4096
            assert st_meta.context_telemetry.metadata_available is True
            assert st_meta.context_telemetry.inference_verified is False
            assert st_meta.context_telemetry.context_consumption_verified is False

            st_inf = await en_svc.get_status(
                probe_metadata=True, probe_inference=True, requested_context_tokens=2048
            )
            assert st_inf.context_telemetry is not None
            assert st_inf.context_telemetry.effective_context_window_tokens == 2048
            assert st_inf.context_telemetry.metadata_available is True
            assert st_inf.context_telemetry.inference_verified is True
            assert st_inf.context_telemetry.context_consumption_verified is False

            # Generation response carries non-sensitive input/output size & truncation metadata
            gen_res = await en_svc.generate(
                LLMGenerationRequest(
                    messages=[LLMMessage(role="user", content="Analyze SECRET_PROMPT_NEVER_LOG")],
                    max_tokens=16,
                )
            )
            assert gen_res.ok is True
            assert gen_res.metadata["input_char_count"] == len("Analyze SECRET_PROMPT_NEVER_LOG")
            assert gen_res.metadata["requested_max_output_tokens"] == 16
            assert gen_res.metadata["configured_num_ctx_tokens"] == 4096
            assert gen_res.metadata["truncated_by_finish_reason"] is True
            assert "SECRET_PROMPT_NEVER_LOG" not in json.dumps(gen_res.metadata)

    asyncio.run(_run())

    # 3. HTTP GET /api/v1/llm/status exposes context_telemetry cleanly via DI override
    orig = dict(app_main.app.dependency_overrides)
    try:
        fix_svc = LLMRuntimeService(
            settings_obj=Settings(
                _env_file=None, LLM_ENABLED=True, LLM_PROVIDER="fixture", LLM_MODEL="fixture-v1", LLM_OLLAMA_NUM_CTX=2048
            ),
            provider=DeterministicFixtureLLMProvider(model="fixture-v1"),
        )
        app_main.app.dependency_overrides[get_llm_service] = lambda: fix_svc
        resp = TestClient(app_main.app).get("/api/v1/llm/status")
        assert resp.status_code == 200
        data = resp.json()
        assert data["context_telemetry"]["max_input_message_chars"] == 32_768
        assert data["context_telemetry"]["context_consumption_verified"] is False
    finally:
        app_main.app.dependency_overrides.clear()
        app_main.app.dependency_overrides.update(orig)


def test_day90_truncation_wrapper_budget_timeout_and_cancellation() -> None:
    """[FIXTURE/MOCKED] Verifies UTF-8-safe truncation, wrapper budget metrics, timeout, and cancellation."""
    utf8_prefix = "Анализ安全जाँच_"
    c1 = RAGRetrievedChunk(
        chunk_id="chk-1",
        document_id="doc-1",
        score=0.92,
        text=(utf8_prefix + "X" * 400),
        source_id="curated_playbooks",
        title="UTF-8 Chunk 1",
        domain=KnowledgeDomainEnum.THREAT_PLAYBOOK,
        tenant_id="tenant_alpha",
        chunk_index=0,
        total_chunks=2,
        collected_at="2026-12-18T10:00:00Z",
        is_expired=False,
        revoked=False,
        is_untrusted_data=False,
        is_operational_eligible=True,
    )
    c2 = c1.model_copy(update={"chunk_id": "chk-2", "chunk_index": 1, "text": "Second chunk dropped by budget"})

    class _TwoChunkRag:
        async def retrieve(self, request: Any, **_kw: Any) -> RAGRetrievalResult:
            return RAGRetrievalResult(
                status=RAGRetrievalStatusEnum.SUCCESS,
                diagnostic_code="ok",
                collection_name="test_col",
                query_length=len(request.query),
                top_k_requested=request.top_k,
                result_count=2,
                results=[c1, c2],
            )

    boundary = LLMRagContextBoundary(retrieval_service=_TwoChunkRag())  # type: ignore[arg-type]

    async def _run() -> None:
        bundle = await boundary.retrieve_context(
            LLMRagContextRequest(query="UTF-8 truncation test", max_context_chunks=5, max_context_chars=256),
            tenant_id="tenant_alpha",
        )
        assert bundle.context_truncated is True
        assert len(bundle.chunks) == 1
        assert bundle.chunks[0].text.endswith("...")
        assert len(bundle.chunks[0].text) <= 256
        bundle.chunks[0].text.encode("utf-8")

        budget = summarize_rag_context_budget(bundle, configured_num_ctx_tokens=2048)
        assert budget["chunk_count"] == 1
        assert budget["raw_text_chars"] == len(bundle.chunks[0].text)
        assert budget["rendered_block_chars"] > budget["raw_text_chars"]
        assert budget["wrapper_expansion_ratio"] > 1.0
        assert budget["context_truncated"] is True
        assert budget["configured_num_ctx_tokens"] == 2048

        # Timeout and cancellation propagation on service.get_status with requested_context_tokens
        class _HangingProvider(DeterministicFixtureLLMProvider):
            async def check_readiness(self, **_kwargs: Any) -> LLMProviderStatusResponse:
                await asyncio.sleep(0.5)
                return await super().check_readiness(**_kwargs)

        svc_to = LLMRuntimeService(
            settings_obj=Settings(
                _env_file=None, LLM_ENABLED=True, LLM_PROVIDER="fixture", LLM_MODEL="fixture-v1", LLM_TIMEOUT_SECONDS=0.05
            ),
            provider=_HangingProvider(model="fixture-v1"),
        )
        st_to = await svc_to.get_status(requested_context_tokens=1024)
        assert st_to.status == LLMProviderStatusEnum.UNAVAILABLE
        assert st_to.context_telemetry is not None
        assert st_to.context_telemetry.requested_context_tokens == 1024
        assert st_to.context_telemetry.context_consumption_verified is False

        class _CancelProvider(DeterministicFixtureLLMProvider):
            async def check_readiness(self, **_kwargs: Any) -> LLMProviderStatusResponse:
                raise asyncio.CancelledError()

        svc_cancel = LLMRuntimeService(
            settings_obj=Settings(_env_file=None, LLM_ENABLED=True, LLM_PROVIDER="fixture", LLM_MODEL="fixture-v1"),
            provider=_CancelProvider(model="fixture-v1"),
        )
        with pytest.raises(asyncio.CancelledError):
            await svc_cancel.get_status(requested_context_tokens=1024)

    asyncio.run(_run())


def test_day90_live_host_ollama_context_telemetry_reconciliation() -> None:
    """[LIVE] Verifies real host Ollama all-minilm:latest context telemetry without modifying config."""
    try:
        tags = httpx.get("http://127.0.0.1:11434/api/tags", timeout=3.0)
        tags.raise_for_status()
    except Exception as exc:
        pytest.skip(f"BLOCKED: Host Ollama unavailable ({type(exc).__name__})")

    models = [str(m.get("name") or "") for m in tags.json().get("models", []) if isinstance(m, dict)]
    if "all-minilm:latest" not in models:
        pytest.skip("BLOCKED: Expected host model all-minilm:latest absent")

    async def _run_live() -> None:
        prov = OllamaLLMProvider(base_url="http://127.0.0.1:11434", model="all-minilm:latest", num_ctx=256)
        st = await prov.check_readiness(
            probe_metadata=True, probe_inference=False, requested_context_tokens=1024
        )
        assert st.status == LLMProviderStatusEnum.ERROR
        assert st.model_supports_completion is False
        assert st.context_telemetry is not None
        assert st.context_telemetry.configured_num_ctx_tokens == 256
        assert st.context_telemetry.declared_model_context_tokens == 512
        assert st.context_telemetry.requested_context_tokens == 1024
        assert st.context_telemetry.effective_context_window_tokens == 256
        assert st.context_telemetry.context_window_source == "reconciled"
        assert st.context_telemetry.metadata_available is True
        assert st.context_telemetry.inference_verified is False
        assert st.context_telemetry.context_consumption_verified is False

    asyncio.run(_run_live())
