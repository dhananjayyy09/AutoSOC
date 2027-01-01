"""
AutoSOC Phase 5 — Week 20 · Day 127: Canonical Correlation ID Contract Regression Suite (`SEC-124-05`).

Evidence class: [STATIC] / [FIXTURE]
Verifies one canonical correlation ID contract (`CANONICAL_CORRELATION_ID_RE` =
`^[A-Za-z0-9][A-Za-z0-9._:-]{1,63}$`, ASCII, no control chars, no surrounding whitespace)
consistently across:
  - `app.core.logging` (`is_valid_correlation_id`, `normalize_correlation_id`)
  - `RequestLoggingMiddleware` (`X-Request-ID` / `X-Correlation-ID`)
  - Phase 5 `AgentTaskEnvelope` (`correlation_id` validator)
  - Isolated staging router (`/api/v1/agents` & `/api/v1/investigations`)
  - Phase 2 Kafka DLQ builder (`build_dead_letter_event`)
  - Zero disclosure of untrusted invalid identifiers in error messages or responses.
"""

from __future__ import annotations

import secrets
from typing import Any, Optional

from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import ValidationError
import pytest

from app.agents.communication import _ASCII_ID_RE as COMM_ASCII_ID_RE
from app.agents.contracts import (
    AgentTaskEnvelope,
    SpecialistAgentIdEnum,
    SpecialistTaskTypeEnum,
    _ASCII_ID_RE as CORE_ASCII_ID_RE,
)
from app.agents.http_contracts import _ASCII_ID_RE as HTTP_ASCII_ID_RE
from app.api.v1.endpoints.agents import _ASCII_ID_RE as ENDPOINT_ASCII_ID_RE
from app.auth.rbac import AuthRoleEnum, get_token_verifier
from app.auth.security import LocalJwtTokenVerifier, create_signed_jwt
from app.core.config import Settings
from app.core.exceptions import RequestLoggingMiddleware
from app.core.logging import (
    CANONICAL_CORRELATION_ID_RE,
    _VALID_CORRELATION_ID_RE,
    is_valid_correlation_id,
    normalize_correlation_id,
)
from app.events.kafka_contract import PipelineFailureStage, resolve_failure_route
from main import create_app


VALID_IDS = [
    "ab",
    "9z",
    "req-day16-001",
    "corr_ci-124.ok",
    "trace:abc-123",
    "A0:b._-9",
    "a" * 64,
]

INVALID_IDS: list[Any] = [
    # One-character identifiers (previously accepted by logging.py)
    "a",
    "0",
    "Z",
    # Leading punctuation (previously accepted by logging.py)
    ".abc",
    "-abc",
    "_abc",
    ":abc",
    ".",
    "-",
    # Empty & whitespace-only / surrounding whitespace
    None,
    "",
    "   ",
    "\t",
    " ab",
    "ab ",
    " ab ",
    # Overlong identifiers
    "a" * 65,
    "req-" + "x" * 120,
    # Control chars / CRLF / log injection
    "ab\n",
    "\rab",
    "bad\nid",
    "bad\r\nid",
    "ab\x00cd",
    "ab\x7fcd",
    # Unicode & Bidi override
    "ébc",
    "req-αβ",
    "req\u202e12",
    # Malformed / traversal / spaces / HTML
    "id with spaces",
    "../evil",
    "req/slash",
    "<script>alert(1)</script>",
    "req?a=1",
]


def test_day127_single_canonical_regex_shared_across_layers() -> None:
    """[STATIC] Middleware, core envelope, broker, HTTP DTO, and router share exact compiled regex."""
    assert CANONICAL_CORRELATION_ID_RE.pattern == r"^[A-Za-z0-9][A-Za-z0-9._:-]{1,63}$"
    assert _VALID_CORRELATION_ID_RE is CANONICAL_CORRELATION_ID_RE
    assert CORE_ASCII_ID_RE is CANONICAL_CORRELATION_ID_RE
    assert COMM_ASCII_ID_RE is CANONICAL_CORRELATION_ID_RE
    assert HTTP_ASCII_ID_RE is CANONICAL_CORRELATION_ID_RE
    assert ENDPOINT_ASCII_ID_RE is CANONICAL_CORRELATION_ID_RE


@pytest.mark.parametrize("cid", VALID_IDS)
def test_day127_valid_correlation_ids_preserved_across_all_layers(cid: str) -> None:
    """[FIXTURE] Valid 2-64 char ASCII alnum-leading IDs (incl. colons) accepted & propagated verbatim."""
    assert is_valid_correlation_id(cid) is True
    assert normalize_correlation_id(cid) == cid

    env = AgentTaskEnvelope(
        run_id="inv-d127",
        correlation_id=cid,
        task_id="task-d127",
        agent_id=SpecialistAgentIdEnum.TRIAGE.value,
        task_type=SpecialistTaskTypeEnum.ALERT_TRIAGE.value,
        tenant_id="tenant-alpha",
    )
    assert env.correlation_id == cid

    dlq = resolve_failure_route(
        stage=PipelineFailureStage.VALIDATION,
        error_category="validation_error",
        error_summary="test",
        raw_payload="{}",
        source_topic="autosoc.raw.auth",
        correlation_id=cid,
    )
    assert dlq.correlation.correlation_id == cid


@pytest.mark.parametrize("bad_cid", INVALID_IDS)
def test_day127_invalid_correlation_ids_replaced_in_logging_and_rejected_in_dto(
    bad_cid: Any,
) -> None:
    """[FIXTURE] Invalid IDs replaced with fresh 32-hex UUID in logging & rejected cleanly in DTO without echo."""
    assert is_valid_correlation_id(bad_cid) is False

    normalized = normalize_correlation_id(bad_cid)
    assert is_valid_correlation_id(normalized) is True
    assert len(normalized) == 32 and normalized.isalnum()
    if isinstance(bad_cid, str) and len(bad_cid.strip()) >= 3:
        assert bad_cid.strip() not in normalized

    with pytest.raises(ValidationError) as exc_info:
        AgentTaskEnvelope(
            run_id="inv-d127",
            correlation_id=bad_cid,  # type: ignore[arg-type]
            task_id="task-d127",
            agent_id=SpecialistAgentIdEnum.TRIAGE.value,
            task_type=SpecialistTaskTypeEnum.ALERT_TRIAGE.value,
            tenant_id="tenant-alpha",
        )
    # Zero disclosure of untrusted input inside custom error message text
    err_msgs = " | ".join(err.get("msg", "") for err in exc_info.value.errors())
    if isinstance(bad_cid, str) and bad_cid.strip() and len(bad_cid.strip()) >= 4:
        assert bad_cid.strip() not in err_msgs


def test_day127_middleware_and_staging_router_consistency_no_disclosure() -> None:
    """[FIXTURE] Middleware & staging Phase 5 endpoints produce identical canonical headers & bodies."""
    # Standalone middleware check
    probe_app = FastAPI()
    probe_app.add_middleware(RequestLoggingMiddleware)

    @probe_app.get("/probe")
    async def _probe() -> dict[str, str]:
        return {"ok": "1"}

    pc = TestClient(probe_app)
    for bad in ("a", ".bad", "-bad", "_bad", ":bad", "x" * 65, "../evil", "  "):
        # Non-ASCII / raw CR/LF tested directly at normalize_correlation_id & ASGI middleware below
        r = pc.get("/probe", headers={"X-Request-ID": bad})
        assert r.status_code == 200
        out_cid = r.headers["X-Request-ID"]
        assert is_valid_correlation_id(out_cid) is True
        assert len(out_cid) == 32 and out_cid != bad

    # Raw ASGI scope check for non-ASCII / CRLF / control-char header bytes
    import asyncio

    async def _raw_asgi_check(raw_val: bytes) -> str:
        captured: dict[str, str] = {}

        async def _send(msg: Any) -> None:
            if msg["type"] == "http.response.start":
                for k, v in msg.get("headers", []):
                    if k.lower() == b"x-request-id":
                        captured["cid"] = v.decode("ascii")

        async def _receive() -> dict[str, Any]:
            return {"type": "http.request", "body": b"", "more_body": False}

        scope = {
            "type": "http",
            "method": "GET",
            "path": "/probe",
            "query_string": b"",
            "headers": [(b"x-request-id", raw_val)],
        }
        await probe_app(scope, _receive, _send)
        return captured["cid"]

    for raw_bad in (b"\xc3\xa9bc", b"bad\r\nid", b"ab\x00cd", b"req\xe2\x80\xae12"):
        out_raw = asyncio.run(_raw_asgi_check(raw_bad))
        assert is_valid_correlation_id(out_raw) is True and len(out_raw) == 32

    # Staging Phase 5 router check (end-to-end middleware -> endpoint -> AgentTaskEnvelope)
    secret = secrets.token_urlsafe(48)
    verifier = LocalJwtTokenVerifier(
        secret=secret, issuer="autosoc-api", audience="autosoc-operators"
    )
    tok, _ = create_signed_jwt(
        secret=secret,
        user_id="usr-d127",
        username="d127_analyst",
        role=AuthRoleEnum.ANALYST,
        tenant_id="tenant-alpha",
        issuer="autosoc-api",
        audience="autosoc-operators",
        expires_in_seconds=300,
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
    app = create_app(settings_override=cfg)
    app.dependency_overrides[get_token_verifier] = lambda: verifier
    client = TestClient(app)

    for hdr_val, expect_exact in (
        ("a", False),
        (".leading-dot", False),
        ("-leading-dash", False),
        ("trace:d127-01", True),
        ("a" * 64, True),
        ("a" * 65, False),
    ):
        r = client.post(
            "/api/v1/investigations",
            json={
                "title": "Correlation ID contract check",
                "summary": "Verify SEC-124-05 end-to-end alignment.",
                "target_agents": ["agent.security.mitre_context"],
                "timeout_seconds": 10.0,
                "payload": {"technique_ids": ["T1110"]},
            },
            headers={"Authorization": f"Bearer {tok}", "X-Correlation-ID": hdr_val},
        )
        assert r.status_code == 200
        body = r.json()
        cid_req = r.headers["X-Request-ID"]
        cid_p5 = r.headers["X-Correlation-ID"]
        assert cid_req == cid_p5 == body["correlation_id"]
        assert is_valid_correlation_id(cid_req) is True
        assert body["status"] == "completed"
        if expect_exact:
            assert cid_req == hdr_val
        else:
            assert len(cid_req) == 32 and cid_req != hdr_val
            assert hdr_val not in r.text if len(hdr_val) >= 4 else True
