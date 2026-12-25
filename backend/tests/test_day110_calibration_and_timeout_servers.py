"""
AutoSOC — DJ Day 110 Tests: `CAL-92-01` Extended Calibration & `PROVIDER-TIMEOUT-01`
Controlled Local HTTP 503/504 Server Verification.

Evidence classification:
  - Calibration dataset, adversarial high-entropy cases, and safety-margin math: [FIXTURE]
  - Controlled local asyncio HTTP servers & closed loopback port: [CONTROLLED_LOCAL_SERVER]
    (Reproducible transport evidence; NOT a production-provider live test.)
  - `httpx.MockTransport` ConnectTimeout vs ReadTimeout separation: [MOCKED]
"""

from __future__ import annotations

import asyncio
import json
import socket
from typing import Any
from unittest.mock import patch

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api.v1.endpoints.llm import (
    build_unmounted_provisional_llm_router,
    get_llm_service,
)
from app.auth.rbac import AuthRoleEnum, AuthenticatedPrincipal, get_current_principal
from app.core.config import Settings
from app.core.rate_limit import get_rate_limit_redis_service
from app.llm.context_calibration import (
    build_default_calibration_dataset,
    build_extended_calibration_dataset,
    evaluate_calibration_dataset,
    measure_calibration_sample,
    summarize_conservative_safety_margin,
    CalibrationSample,
)
from app.llm.ollama_adapter import OllamaLLMProvider
from app.llm.rag_boundary import _estimate_tokens_from_size
from app.llm import LLMAnalysisTaskEnum, StructuredOutputStatusEnum
from app.llm.schemas import (
    LLMErrorCategoryEnum,
    LLMGenerationRequest,
    LLMMessage,
)
from app.llm.service import LLMRuntimeService
from app.services.redis_client import RedisRateLimitOutcome


class _AllowAllLimiter:
    async def check_rate_limit(
        self, scope_key: str, *, limit: int, window_seconds: int = 60, **_: Any
    ) -> RedisRateLimitOutcome:
        return RedisRateLimitOutcome(allowed=True, checked=True, remaining=limit)


def _find_unused_local_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _make_llm_app(service: LLMRuntimeService) -> FastAPI:
    app = FastAPI()
    app.include_router(build_unmounted_provisional_llm_router(), prefix="/api/v1/llm")
    app.dependency_overrides[get_llm_service] = lambda: service
    app.dependency_overrides[get_current_principal] = lambda: AuthenticatedPrincipal(
        user_id="dj-d110",
        username="dj_analyst",
        role=AuthRoleEnum.ANALYST,
        tenant_id="tenant-alpha",
    )
    app.dependency_overrides[get_rate_limit_redis_service] = lambda: _AllowAllLimiter()
    return app


def test_day110_extended_calibration_reproduces_high_entropy_underestimation_and_margin() -> None:
    """[FIXTURE] Extended 8-sample dataset reproduces high-entropy ASCII underestimation honestly."""
    base = build_default_calibration_dataset()
    ext = build_extended_calibration_dataset()
    assert len(base) == 5
    assert len(ext) == 8
    cats = {s.category for s in ext}
    assert {
        "english_prose",
        "source_code",
        "nested_json",
        "url_encoded",
        "unicode_devanagari",
        "ioc_mitre_record",
        "long_ids_hashes_encoded",
        "high_entropy_random",
    } == cats

    # Re-use recorded Day 106 live llama3.2:1b counts (fixture replay — labeled honestly)
    measured = {
        "cal_01_english_prose": 72,
        "cal_02_nested_json": 260,
        "cal_03_unicode_devanagari": 115,
        "cal_04_ioc_mitre_record": 221,
        "cal_05_long_ids_hashes_encoded": 237,
    }
    results = evaluate_calibration_dataset(ext, measured_by_id=measured)
    assert all(r.context_consumption_verified is False for r in results)
    assert all(r.estimation_source == "estimated_char_heuristic" for r in results)

    # Unmeasured extended samples stay explicitly `unmeasured` (never fabricated!)
    unmeasured_ids = {"cal_06_source_code", "cal_07_complex_urls", "cal_08_high_entropy_ascii"}
    for r in results:
        if r.sample_id in unmeasured_ids:
            assert r.measured_prompt_tokens is None
            assert r.measurement_source == "unmeasured"

    # Worst case is cal_05_long_ids_hashes_encoded at 1.464 c/t (-57.81% at 3.5)
    worst = next(r for r in results if r.sample_id == "cal_05_long_ids_hashes_encoded")
    assert worst.error_default_pct is not None and worst.error_default_pct < -50.0
    assert worst.actual_chars_per_token == pytest.approx(1.464, abs=0.002)

    margin = summarize_conservative_safety_margin(results, safety_buffer=1.15)
    assert margin.measured_sample_count == 5
    assert margin.worst_case_sample_id == "cal_05_long_ids_hashes_encoded"
    assert margin.recommended_conservative_chars_per_token == pytest.approx(1.27, abs=0.02)
    assert margin.max_actual_to_default_estimate_ratio == pytest.approx(2.37, abs=0.01)
    assert margin.advisory_only is True
    assert margin.context_consumption_verified is False

    # Adversarial high-entropy string where naive/default 3.5 underestimates worst case severely
    adv = CalibrationSample(
        sample_id="adv_hex",
        category="high_entropy_random",
        text="0123456789abcdef" * 40,
    )
    est_35 = _estimate_tokens_from_size(len(adv.text), len(adv.text.encode("utf-8")), chars_per_token=3.5)
    # Hypothetical 1-token-per-char worst case stays strictly larger than 3.5 estimate
    m_adv = measure_calibration_sample(adv, measured_prompt_tokens=len(adv.text))
    assert m_adv.rag_boundary_estimate_default == est_35
    assert m_adv.error_default_tokens is not None and m_adv.error_default_tokens < -400
    assert m_adv.context_consumption_verified is False

    with pytest.raises(ValueError, match="safety_buffer"):
        summarize_conservative_safety_margin(results, safety_buffer=0.5)
    with pytest.raises(ValueError, match="safety_buffer"):
        summarize_conservative_safety_margin(results, safety_buffer=float("nan"))

    # Empty measured list produces safe unmeasured summary
    empty_margin = summarize_conservative_safety_margin([])
    assert empty_margin.measured_sample_count == 0
    assert empty_margin.recommended_conservative_chars_per_token is None
    assert empty_margin.context_consumption_verified is False


def test_day110_controlled_local_server_read_timeout_504_and_503_contracts() -> None:
    """
    [CONTROLLED_LOCAL_SERVER] Spins up in-process asyncio HTTP servers on loopback to prove
    deterministic HTTP 503 (connect failure / HTTP 500 / malformed JSON) vs HTTP 504 (post-connect
    read timeout), zero secret/raw-output leakage, and `action_authorization_granted=False`.
    NOT a production-provider live test.
    """
    secret_canary = "sk-DAY110CANARY9876543210SECRET"

    async def _run() -> None:
        task_val = next(iter(LLMAnalysisTaskEnum)).value

        async def _post_asgi(service: LLMRuntimeService, payload: dict[str, Any]) -> httpx.Response:
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=_make_llm_app(service)),
                base_url="http://testserver",
                timeout=10.0,
            ) as client:
                return await client.post("/api/v1/llm/generate-structured", json=payload)

        # 1. Closed port -> HTTP 503 UNAVAILABLE (connection refused / connect timeout)
        closed_port = _find_unused_local_port()
        cfg_closed = Settings(
            _env_file=None,
            APP_ENV="staging",
            LLM_ENABLED=True,
            LLM_PROVISIONAL_ROUTES_ENABLED=True,
            LLM_PROVIDER="ollama",
            LLM_BASE_URL=f"http://127.0.0.1:{closed_port}",
            LLM_MODEL="llama3.2:1b",
            LLM_TIMEOUT_SECONDS=1.5,
        )
        svc_closed = LLMRuntimeService(
            provider=OllamaLLMProvider(
                base_url=cfg_closed.LLM_BASE_URL,
                model="llama3.2:1b",
                timeout_seconds=1.5,
            ),
            settings_obj=cfg_closed,
        )
        r503 = await _post_asgi(svc_closed, {"task": task_val, "prompt": "test closed port"})
        assert r503.status_code == 503
        b503 = r503.json()
        assert b503["status"] == StructuredOutputStatusEnum.UNAVAILABLE.value
        assert b503["action_authorization_granted"] is False
        assert b503["provider_response"] is None

        # 2. Controlled stalling server: accepts TCP handshake immediately, stalls past read timeout -> HTTP 504
        release_event = asyncio.Event()

        async def _stall_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                await asyncio.wait_for(reader.read(4096), timeout=2.0)
                await asyncio.wait_for(release_event.wait(), timeout=2.0)
            except Exception:
                pass
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass

        stall_srv = await asyncio.start_server(_stall_handler, "127.0.0.1", 0)
        stall_port = stall_srv.sockets[0].getsockname()[1]
        try:
            cfg_stall = Settings(
                _env_file=None,
                APP_ENV="staging",
                LLM_ENABLED=True,
                LLM_PROVISIONAL_ROUTES_ENABLED=True,
                LLM_PROVIDER="ollama",
                LLM_BASE_URL=f"http://127.0.0.1:{stall_port}",
                LLM_MODEL="llama3.2:1b",
                LLM_TIMEOUT_SECONDS=0.4,
            )
            svc_stall = LLMRuntimeService(
                provider=OllamaLLMProvider(
                    base_url=cfg_stall.LLM_BASE_URL,
                    model="llama3.2:1b",
                    timeout_seconds=0.4,
                ),
                settings_obj=cfg_stall,
            )
            r504 = await _post_asgi(svc_stall, {"task": task_val, "prompt": "test read timeout"})
            assert r504.status_code == 504
            b504 = r504.json()
            assert b504["status"] == StructuredOutputStatusEnum.TIMEOUT.value
            assert b504["error"]["category"] == LLMErrorCategoryEnum.TIMEOUT.value
            assert b504["error"]["retryable"] is True
            assert b504["action_authorization_granted"] is False
            assert b504["provider_response"] is None
        finally:
            release_event.set()
            stall_srv.close()
            await stall_srv.wait_closed()

        # 3. Controlled HTTP 500 & malformed JSON servers with raw secret canary -> HTTP 503, zero leak
        server_mode = {"mode": "http_500"}

        async def _bad_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                await asyncio.wait_for(reader.read(4096), timeout=2.0)
                if server_mode["mode"] == "http_500":
                    body = json.dumps({"error": f"std::bad_alloc leak={secret_canary}"}).encode("utf-8")
                    hdr = (
                        f"HTTP/1.1 500 Internal Server Error\r\n"
                        f"Content-Type: application/json\r\n"
                        f"Content-Length: {len(body)}\r\n"
                        f"Connection: close\r\n\r\n"
                    ).encode("ascii")
                else:
                    body = f"{{broken-json-{secret_canary}".encode("utf-8")
                    hdr = (
                        f"HTTP/1.1 200 OK\r\n"
                        f"Content-Type: application/json\r\n"
                        f"Content-Length: {len(body)}\r\n"
                        f"Connection: close\r\n\r\n"
                    ).encode("ascii")
                writer.write(hdr + body)
                await writer.drain()
                try:
                    writer.write_eof()
                except Exception:
                    pass
                await asyncio.sleep(0.05)
            except Exception:
                pass
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass

        bad_srv = await asyncio.start_server(_bad_handler, "127.0.0.1", 0)
        bad_port = bad_srv.sockets[0].getsockname()[1]
        try:
            cfg_bad = Settings(
                _env_file=None,
                APP_ENV="staging",
                LLM_ENABLED=True,
                LLM_PROVISIONAL_ROUTES_ENABLED=True,
                LLM_PROVIDER="ollama",
                LLM_BASE_URL=f"http://127.0.0.1:{bad_port}",
                LLM_MODEL="llama3.2:1b",
                LLM_TIMEOUT_SECONDS=2.0,
            )
            svc_bad = LLMRuntimeService(
                provider=OllamaLLMProvider(
                    base_url=cfg_bad.LLM_BASE_URL,
                    model="llama3.2:1b",
                    timeout_seconds=2.0,
                ),
                settings_obj=cfg_bad,
            )
            # HTTP 500 -> 503 scrubbed
            r500 = await _post_asgi(svc_bad, {"task": task_val, "prompt": "test upstream 500"})
            assert r500.status_code == 503
            assert secret_canary not in r500.text
            assert "std::bad_alloc" not in r500.text
            b500 = r500.json()
            assert b500["action_authorization_granted"] is False
            assert b500["provider_response"] is None

            # Malformed JSON -> 503 non-retryable, zero canary leak
            server_mode["mode"] = "malformed"
            rmal = await _post_asgi(svc_bad, {"task": task_val, "prompt": "test malformed json"})
            assert rmal.status_code == 503
            assert secret_canary not in rmal.text
            bmal = rmal.json()
            assert bmal["error"]["category"] == LLMErrorCategoryEnum.MALFORMED_RESPONSE.value
            assert bmal["error"]["retryable"] is False
            assert bmal["action_authorization_granted"] is False
            assert bmal["provider_response"] is None
        finally:
            bad_srv.close()
            await bad_srv.wait_closed()

    asyncio.run(_run())


def test_day110_mock_transport_connect_timeout_503_vs_read_timeout_504() -> None:
    """[MOCKED] Proves ConnectTimeout maps to 503 UNAVAILABLE while ReadTimeout maps to 504 TIMEOUT."""
    req = LLMGenerationRequest(messages=[LLMMessage(role="user", content="probe")], model="llama3.2:1b")
    provider = OllamaLLMProvider(base_url="http://127.0.0.1:11434", model="llama3.2:1b", timeout_seconds=1.0)
    real_async_client = httpx.AsyncClient

    def _connect_fail(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("tcp handshake stalled", request=request)

    def _read_fail(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("inference read stalled", request=request)

    async def _run() -> None:
        with patch(
            "app.llm.ollama_adapter.httpx.AsyncClient",
            side_effect=lambda **kw: real_async_client(transport=httpx.MockTransport(_connect_fail), **kw),
        ):
            res_conn = await provider.generate(req)
        assert res_conn.ok is False
        assert res_conn.error is not None
        assert res_conn.error.category == LLMErrorCategoryEnum.UNAVAILABLE
        assert res_conn.error.retryable is True

        with patch(
            "app.llm.ollama_adapter.httpx.AsyncClient",
            side_effect=lambda **kw: real_async_client(transport=httpx.MockTransport(_read_fail), **kw),
        ):
            res_read = await provider.generate(req)
        assert res_read.ok is False
        assert res_read.error is not None
        assert res_read.error.category == LLMErrorCategoryEnum.TIMEOUT
        assert res_read.error.retryable is True

    asyncio.run(_run())
