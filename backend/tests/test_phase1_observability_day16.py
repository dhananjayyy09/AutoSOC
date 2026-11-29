"""
AutoSOC Day 16 Tests - Operational Observability & Diagnostics
==============================================================
Focused regression and verification tests for Day 16:
  1. Structured UTC logging & secret/credential/control-char redaction
  2. Request correlation IDs (valid client propagation, unsafe rejection,
     X-Request-ID response header, concurrent async isolation, reset after request)
  3. Dependency health diagnostics (timeout, connection error, transient vs
     persistent tracking, recovery transitions across DB/Redis/Qdrant/Kafka)
  4. Standardized internal error classification without flattening 4xx to 500
  5. Repository failure logging sanitization & verify.py diagnostic output/exit code
"""

import asyncio
import logging
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest
from fastapi import HTTPException
from fastapi.exceptions import RequestValidationError
from fastapi.testclient import TestClient
from sqlalchemy.exc import OperationalError

from main import create_app
from app.core.diagnostics import (
    DependencyHealthTracker,
    ErrorCategory,
    classify_exception,
)
from app.core.logging import (
    get_correlation_id,
    normalize_correlation_id,
    sanitize_log_text,
    setup_logging,
)
from app.events.repository import DuplicateIngestionIdError, EventPersistenceError, _log_db_error
from app.services.kafka_client import KafkaService
from app.services.qdrant_client import QdrantService
from app.services.redis_client import RedisService
from app.threat_intelligence.providers import ThreatIntelProviderUnavailableError
import verify as verify_script


def test_sanitize_log_text_redacts_secrets_and_strips_control_chars():
    raw = (
        "connect failed postgresql+asyncpg://autosoc:db_pass_123@pg:5432/autosoc\n"
        "Authorization: Bearer jwt_secret_token_999 api_key=vt_key_abc "
        "token=sk-1234567890abcdef"
    )
    cleaned = sanitize_log_text(raw)
    assert "db_pass_123" not in cleaned
    assert "jwt_secret_token_999" not in cleaned
    assert "vt_key_abc" not in cleaned
    assert "1234567890abcdef" not in cleaned
    assert "\n" not in cleaned
    assert "\r" not in cleaned
    assert "[REDACTED]" in cleaned


def test_structured_logging_utc_format_and_correlation_redaction(caplog):
    app_logger = setup_logging(log_level="INFO")
    with caplog.at_level(logging.INFO, logger="autosoc"):
        app_logger.info(
            "Probe failed for https://user:pw_secret@host/api with Bearer tok_xyz"
        )

    assert caplog.records
    last = caplog.records[-1]
    assert getattr(last, "correlation_id", None) == "-"
    assert "pw_secret" not in last.message
    assert "tok_xyz" not in last.message
    assert "[REDACTED]" in last.message


def test_normalize_correlation_id_rejects_malicious_inputs():
    assert normalize_correlation_id("req-day16-001") == "req-day16-001"

    for unsafe in (
        None,
        "",
        "   ",
        "bad\nid",
        "bad\rid",
        "id with spaces",
        "<script>alert(1)</script>",
        "a" * 65,
    ):
        generated = normalize_correlation_id(unsafe)
        assert len(generated) == 32
        assert generated.isalnum()


def test_request_correlation_isolation_across_concurrent_requests_and_background(caplog):
    isolated_app = create_app()
    seen_inside_handler = []

    @isolated_app.get("/test-day16-corr")
    async def _corr_probe(delay: float = 0.0):
        cid_start = get_correlation_id()
        logging.getLogger("autosoc").info("handler-start")
        await asyncio.sleep(delay)
        cid_end = get_correlation_id()
        seen_inside_handler.append((cid_start, cid_end))
        return {"correlation_id": cid_end}

    async def _run():
        with caplog.at_level(logging.INFO, logger="autosoc"):
            transport = httpx.ASGITransport(app=isolated_app)
            async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
                r1, r2, r_bad = await asyncio.gather(
                    client.get("/test-day16-corr?delay=0.05", headers={"X-Request-ID": "trace-alpha-1"}),
                    client.get("/test-day16-corr?delay=0.01", headers={"X-Request-ID": "trace-beta-2"}),
                    client.get("/test-day16-corr", headers={"X-Request-ID": "bad\nheader"}),
                )
        return r1, r2, r_bad

    r1, r2, r_bad = asyncio.run(_run())
    assert r1.status_code == 200
    assert r1.headers["X-Request-ID"] == "trace-alpha-1"
    assert r1.json() == {"correlation_id": "trace-alpha-1"}

    assert r2.status_code == 200
    assert r2.headers["X-Request-ID"] == "trace-beta-2"
    assert r2.json() == {"correlation_id": "trace-beta-2"}

    assert r_bad.status_code == 200
    bad_cid = r_bad.headers["X-Request-ID"]
    assert len(bad_cid) == 32
    assert "\n" not in bad_cid

    # Neither request leaked its ID to the other or into post-request/background context
    assert ("trace-alpha-1", "trace-alpha-1") in seen_inside_handler
    assert ("trace-beta-2", "trace-beta-2") in seen_inside_handler
    assert get_correlation_id() == "-"


def test_dependency_diagnostics_classify_timeout_connection_and_recovery(caplog):
    tracker = DependencyHealthTracker("redis")
    with caplog.at_level(logging.INFO, logger="autosoc"):
        tracker.record_failure(
            category=ErrorCategory.DEPENDENCY_TIMEOUT,
            error_type="TimeoutError",
            summary="ping timed out after 2.0s",
            latency_ms=2001.2,
        )
        snap1 = tracker.snapshot()
        assert snap1["status"] == "degraded"
        assert snap1["failure_persistence"] == "transient"
        assert snap1["consecutive_failures"] == 1

        tracker.record_failure(
            category=ErrorCategory.DEPENDENCY_CONNECTION_ERROR,
            error_type="ConnectionError",
            summary="redis://user:secret_pw@redis:6379 refused",
            latency_ms=12.4,
        )
        snap2 = tracker.snapshot()
        assert snap2["failure_persistence"] == "persistent"
        assert snap2["consecutive_failures"] == 2
        assert "secret_pw" not in snap2["last_error_summary"]

        tracker.record_success(latency_ms=1.5)
        snap3 = tracker.snapshot()
        assert snap3["status"] == "healthy"
        assert snap3["failure_persistence"] == "none"
        assert snap3["consecutive_failures"] == 0

    joined = "\n".join(r.message for r in caplog.records)
    assert "recovered after 2 consecutive failures" in joined
    assert "secret_pw" not in joined


def test_infra_clients_populate_diagnostics_on_timeout_and_failure():
    async def _run():
        r_svc = RedisService()
        assert await r_svc.check_health() is False
        assert r_svc.diagnostics["status"] == "uninitialized"
        assert r_svc.diagnostics["last_error_category"] == ErrorCategory.NOT_INITIALIZED.value

        r_svc.client = MagicMock()
        r_svc.client.ping = AsyncMock(side_effect=asyncio.TimeoutError())
        assert await r_svc.check_health() is False
        assert r_svc.diagnostics["last_error_category"] == ErrorCategory.DEPENDENCY_TIMEOUT.value

        q_svc = QdrantService()
        q_svc.client = MagicMock()
        q_svc.client.get_collections = AsyncMock(side_effect=ConnectionError("refused"))
        assert await q_svc.check_health() is False
        assert q_svc.diagnostics["last_error_category"] == ErrorCategory.DEPENDENCY_CONNECTION_ERROR.value

        k_svc = KafkaService()
        k_svc.admin = MagicMock()
        k_svc.admin.list_topics.side_effect = TimeoutError("broker timeout")
        assert await k_svc.check_health() is False
        assert k_svc.diagnostics["last_error_category"] == ErrorCategory.DEPENDENCY_TIMEOUT.value

    asyncio.run(_run())


def test_classify_exception_covers_all_standard_categories():
    assert classify_exception(asyncio.TimeoutError()) == ErrorCategory.DEPENDENCY_TIMEOUT
    assert classify_exception(ConnectionError("down")) == ErrorCategory.DEPENDENCY_CONNECTION_ERROR
    assert classify_exception(EventPersistenceError("db down")) == ErrorCategory.DEPENDENCY_CONNECTION_ERROR
    assert classify_exception(DuplicateIngestionIdError("dup")) == ErrorCategory.CONFLICT_ERROR
    assert classify_exception(RequestValidationError([])) == ErrorCategory.VALIDATION_ERROR
    assert classify_exception(ThreatIntelProviderUnavailableError("503")) == ErrorCategory.EXTERNAL_SERVICE_ERROR
    assert classify_exception(HTTPException(status_code=400, detail="bad")) == ErrorCategory.HTTP_ERROR
    assert classify_exception(RuntimeError("unexpected")) == ErrorCategory.UNEXPECTED_INTERNAL_ERROR


def test_non_500_http_statuses_and_sanitized_repository_logging(caplog):
    isolated_app = create_app()

    @isolated_app.get("/test-day16-conflict")
    async def _conflict():
        raise DuplicateIngestionIdError("dup-123")

    with TestClient(isolated_app, raise_server_exceptions=False) as client:
        c_resp = client.get("/test-day16-conflict")
        n_resp = client.get("/api/v1/nonexistent-day16")
    assert c_resp.status_code == 409
    assert n_resp.status_code == 404

    with caplog.at_level(logging.ERROR, logger="autosoc"):
        fake_sa_exc = OperationalError(
            "INSERT INTO raw_event_envelopes ...",
            {"raw_payload": "SENSITIVE_RAW_PAYLOAD_BODY"},
            Exception("password=secret_db_pw"),
        )
        _log_db_error("persist_raw_envelope", fake_sa_exc, ingestion_id="ing-1")

    joined = "\n".join(r.message for r in caplog.records)
    assert "SENSITIVE_RAW_PAYLOAD_BODY" not in joined
    assert "secret_db_pw" not in joined
    assert "category=dependency_connection_error" in joined


def test_verify_script_prints_sanitized_diagnostics_and_exits_nonzero(capsys):
    async def _run():
        with patch.object(verify_script.redis_service, "connect", new_callable=AsyncMock), \
             patch.object(verify_script.qdrant_service, "connect", new_callable=AsyncMock), \
             patch.object(verify_script.kafka_service, "connect", new_callable=AsyncMock), \
             patch.object(verify_script, "check_health", new_callable=AsyncMock, return_value=True), \
             patch.object(verify_script, "get_db_diagnostics", return_value={"last_latency_ms": 2.1}), \
             patch.object(verify_script.redis_service, "check_health", new_callable=AsyncMock, return_value=True), \
             patch.object(verify_script.qdrant_service, "check_health", new_callable=AsyncMock, return_value=False), \
             patch.object(verify_script.kafka_service, "check_health", new_callable=AsyncMock, return_value=True), \
             patch.object(verify_script.redis_service, "close", new_callable=AsyncMock), \
             patch.object(verify_script.qdrant_service, "close", new_callable=AsyncMock), \
             patch.object(verify_script.kafka_service, "close", new_callable=AsyncMock), \
             patch.object(verify_script, "close_db", new_callable=AsyncMock):
            code = await verify_script.main()
        assert code == 1

    asyncio.run(_run())
    out = capsys.readouterr().out
    assert "Diagnostics:" in out
    assert "[postgres] OK" in out
    assert "[qdrant] FAIL" in out
