"""
AutoSOC Day 19 Tests - Backend Reliability, Infrastructure Consistency & Recovery
================================================================================
Focused regression tests for Day 19 lifecycle, dependency state consistency,
readiness/cancellation behavior, configuration validation, correlation IDs,
and diagnostic secret redaction.
"""

import asyncio
import logging
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
from pydantic import ValidationError
import pytest

from main import create_app
from app.core.config import Settings
from app.core.diagnostics import DependencyHealthTracker, ErrorCategory
from app.core.lifespan import lifespan
from app.core.logging import get_correlation_id, sanitize_log_text
import app.db.session as db_session
from app.services.kafka_client import KafkaService
from app.services.qdrant_client import QdrantService
from app.services.redis_client import RedisService


def test_partial_startup_and_shutdown_preserve_failed_vs_closed_states():
    isolated_app = create_app()
    r_svc = RedisService()
    q_svc = QdrantService()
    k_svc = KafkaService()

    good_q = MagicMock()
    good_q.get_collections = AsyncMock(return_value=[])
    good_q.close = AsyncMock()

    async def _run():
        with patch("app.core.lifespan.init_db", new_callable=AsyncMock, return_value=True) as m_init_db, \
             patch("app.core.lifespan.close_db", new_callable=AsyncMock) as m_close_db, \
             patch("app.core.lifespan.redis_service", r_svc), \
             patch("app.core.lifespan.qdrant_service", q_svc), \
             patch("app.core.lifespan.kafka_service", k_svc), \
             patch(
                 "app.services.redis_client.redis.from_url",
                 side_effect=lambda *a, **kw: MagicMock(
                     ping=AsyncMock(side_effect=ConnectionError("redis://:pw_1@redis:6379 refused")),
                     aclose=AsyncMock(),
                 ),
             ), \
             patch("app.services.qdrant_client.AsyncQdrantClient", return_value=good_q), \
             patch(
                 "app.services.kafka_client.AdminClient",
                 side_effect=TimeoutError("kafka broker timed out"),
             ):
            async with lifespan(isolated_app):
                # Connected Qdrant reports healthy; failed Redis and Kafka remain degraded (not uninitialized)
                assert q_svc.diagnostics["status"] == "healthy"
                assert q_svc.diagnostics["healthy"] is True

                assert r_svc.diagnostics["status"] == "degraded"
                assert r_svc.diagnostics["healthy"] is False
                assert r_svc.diagnostics["last_error_category"] == ErrorCategory.DEPENDENCY_CONNECTION_ERROR.value
                assert "pw_1" not in (r_svc.diagnostics["last_error_summary"] or "")

                assert k_svc.diagnostics["status"] == "degraded"
                assert k_svc.diagnostics["healthy"] is False
                assert k_svc.diagnostics["last_error_category"] == ErrorCategory.DEPENDENCY_TIMEOUT.value

                # Calling check_health() after failed connect must preserve degraded startup state
                assert await r_svc.check_health() is False
                assert r_svc.diagnostics["status"] == "degraded"
                assert r_svc.diagnostics["last_error_category"] == ErrorCategory.DEPENDENCY_CONNECTION_ERROR.value

            # Shutdown ran for all services; connected Qdrant transitioned to closed,
            # while never-connected Redis/Kafka preserve degraded startup failure diagnostics.
            m_init_db.assert_awaited_once()
            m_close_db.assert_awaited_once()
            assert good_q.close.await_count == 1
            assert q_svc.diagnostics["status"] == "closed"
            assert r_svc.diagnostics["status"] == "degraded"
            assert k_svc.diagnostics["status"] == "degraded"

            # Repeated shutdown & check_health while closed stay idempotent and preserve closed state
            await q_svc.close()
            await q_svc.close()
            assert good_q.close.await_count == 1
            assert await q_svc.check_health() is False
            assert q_svc.diagnostics["status"] == "closed"
            assert q_svc.diagnostics["last_error_type"] == "ClientClosed"

    asyncio.run(_run())


def test_postgres_session_partial_failure_stale_probe_and_recovery():
    async def _run():
        orig_tracker = db_session._db_diagnostics
        orig_connected = db_session._db_connected
        orig_gen = db_session._db_generation
        db_session._db_diagnostics = DependencyHealthTracker("postgres")
        db_session._db_connected = False
        db_session._db_generation = 0

        try:
            # 1. Failed init_db followed by close_db preserves degraded state (not overwritten to closed)
            fake_engine = MagicMock(dispose=AsyncMock())
            with patch.object(db_session, "_init_db_schema", new_callable=AsyncMock, side_effect=ConnectionError("pg://autosoc:secret@pg:5432 down")), \
                 patch.object(db_session, "engine", fake_engine):
                ok = await db_session.init_db(timeout_seconds=1.0)
                assert ok is False
                assert db_session.get_db_diagnostics()["status"] == "degraded"
                assert "secret" not in (db_session.get_db_diagnostics()["last_error_summary"] or "")

                await db_session.close_db()
                fake_engine.dispose.assert_awaited_once()
                assert db_session.get_db_diagnostics()["status"] == "degraded"

            # 2. Recovery via init_db transitions cleanly to healthy
            with patch.object(db_session, "_init_db_schema", new_callable=AsyncMock):
                assert await db_session.init_db(timeout_seconds=1.0) is True
                assert db_session.get_db_diagnostics()["status"] == "healthy"
                assert db_session.get_db_diagnostics()["healthy"] is True

            # 3. Stale in-flight check_health overlapping close_db cannot overwrite closed state
            started = asyncio.Event()
            gate = asyncio.Event()

            async def _slow_ping():
                started.set()
                await gate.wait()

            fake_engine2 = MagicMock(dispose=AsyncMock())
            with patch.object(db_session, "_ping_db", side_effect=_slow_ping), \
                 patch.object(db_session, "engine", fake_engine2):
                probe = asyncio.create_task(db_session.check_health(timeout_seconds=2.0))
                await started.wait()
                await db_session.close_db()
                gate.set()
                assert await probe is False
                assert db_session.get_db_diagnostics()["status"] == "closed"
                assert db_session.get_db_diagnostics()["healthy"] is False

            # Repeated close_db remains safe
            fake_engine3 = MagicMock(dispose=AsyncMock())
            with patch.object(db_session, "engine", fake_engine3):
                await db_session.close_db()
                await db_session.close_db()
                assert fake_engine3.dispose.await_count == 2
                assert db_session.get_db_diagnostics()["status"] == "closed"
        finally:
            db_session._db_diagnostics = orig_tracker
            db_session._db_connected = orig_connected
            db_session._db_generation = orig_gen

    asyncio.run(_run())


def test_stale_health_probe_overlapping_reconnection_and_connect_cancellation():
    async def _run():
        # 1. Stale probe from client1 overlaps reconnect to client2
        r_svc = RedisService()
        started = asyncio.Event()
        gate = asyncio.Event()

        client1 = MagicMock()
        async def _stale_ping():
            started.set()
            await gate.wait()
            return True
        client1.ping = AsyncMock(side_effect=_stale_ping)
        client1.aclose = AsyncMock()

        client2 = MagicMock()
        client2.ping = AsyncMock(return_value=True)
        client2.aclose = AsyncMock()

        r_svc.client = client1
        r_svc._generation = 1

        probe_task = asyncio.create_task(r_svc.check_health())
        await started.wait()

        with patch("app.services.redis_client.redis.from_url", return_value=client2):
            await r_svc.connect()

        gate.set()
        assert await probe_task is False
        assert r_svc.client is client2
        assert r_svc.diagnostics["status"] == "healthy"
        assert r_svc.diagnostics["healthy"] is True

        # 2. Cancelled connect() closes temporary client sockets cleanly
        r_svc2 = RedisService()
        temp_r = MagicMock()
        temp_r.ping = AsyncMock(side_effect=asyncio.CancelledError())
        temp_r.aclose = AsyncMock()
        with patch("app.services.redis_client.redis.from_url", return_value=temp_r):
            with pytest.raises(asyncio.CancelledError):
                await r_svc2.connect()
        temp_r.aclose.assert_awaited_once()
        assert r_svc2.client is None

        q_svc2 = QdrantService()
        temp_q = MagicMock()
        temp_q.get_collections = AsyncMock(side_effect=asyncio.CancelledError())
        temp_q.close = AsyncMock()
        with patch("app.services.qdrant_client.AsyncQdrantClient", return_value=temp_q):
            with pytest.raises(asyncio.CancelledError):
                await q_svc2.connect()
        temp_q.close.assert_awaited_once()
        assert q_svc2.client is None

    asyncio.run(_run())


def test_readiness_during_recovery_and_middleware_cancellation_cleanup():
    isolated_app = create_app()
    state = {"healthy": False}

    async def _dynamic_redis():
        return state["healthy"]

    @isolated_app.get("/test-day19-cancel")
    async def _cancel_route():
        raise asyncio.CancelledError()

    async def _run():
        with patch("app.api.health.check_db_health", new_callable=AsyncMock, return_value=True), \
             patch("app.api.health.redis_service.check_health", side_effect=_dynamic_redis), \
             patch("app.api.health.qdrant_service.check_health", new_callable=AsyncMock, return_value=True), \
             patch("app.api.health.kafka_service.check_health", new_callable=AsyncMock, return_value=True):
            transport = httpx.ASGITransport(app=isolated_app)
            async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
                r1 = await client.get("/ready", headers={"X-Request-ID": "day19-rec-1"})
                assert r1.status_code == 503
                assert r1.headers["X-Request-ID"] == "day19-rec-1"
                assert r1.json()["detail"]["redis"] is False

                state["healthy"] = True
                r2 = await client.get("/ready", headers={"X-Request-ID": "day19-rec-2"})
                assert r2.status_code == 200
                assert r2.headers["X-Request-ID"] == "day19-rec-2"
                assert r2.json() == {
                    "status": "ok",
                    "postgres": True,
                    "redis": True,
                    "qdrant": True,
                    "kafka": True,
                }

                # Cancellation propagates out of RequestLoggingMiddleware without 500 or leaking correlation_id
                with pytest.raises(asyncio.CancelledError):
                    await client.get("/test-day19-cancel", headers={"X-Request-ID": "day19-cancel-cid"})
                assert get_correlation_id() == "-"

    asyncio.run(_run())


def test_day19_configuration_validation_matrix():
    # Valid configs: IPv4, DNS, bracketed IPv6, multi-broker deduplication, empty optional URLs
    valid = Settings(
        _env_file=None,
        POSTGRES_SERVER="127.0.0.1",
        REDIS_HOST="redis.internal",
        QDRANT_HOST="[::1]",
        KAFKA_BROKERS="localhost:9092, 127.0.0.1:9092, [::1]:9092, localhost:9092",
        LLM_BASE_URL="",
        TI_GENERIC_BASE_URL="   ",
    )
    assert valid.POSTGRES_SERVER == "127.0.0.1"
    assert valid.REDIS_HOST == "redis.internal"
    assert valid.QDRANT_HOST == "[::1]"
    assert valid.KAFKA_BROKERS == "localhost:9092,127.0.0.1:9092,[::1]:9092"
    assert valid.LLM_BASE_URL is None
    assert valid.TI_GENERIC_BASE_URL is None

    for bad_kwargs in (
        {"POSTGRES_SERVER": ""},
        {"POSTGRES_SERVER": "   "},
        {"POSTGRES_SERVER": "pg:5432"},
        {"POSTGRES_SERVER": ".pg.internal"},
        {"POSTGRES_SERVER": "pg..internal"},
        {"REDIS_HOST": "[not-ipv6]"},
        {"QDRANT_HOST": "qdrant;rm"},
        {"POSTGRES_PORT": "0"},
        {"POSTGRES_PORT": "65536"},
        {"POSTGRES_PORT": "abc"},
        {"INFRA_CONNECT_TIMEOUT_SECONDS": True},
        {"INFRA_HEALTH_TIMEOUT_SECONDS": False},
        {"KAFKA_BROKERS": ",localhost:9092"},
        {"KAFKA_BROKERS": "kafka://localhost:9092"},
        {"KAFKA_BROKERS": "user@localhost:9092"},
        {"KAFKA_BROKERS": "::1:9092"},
        {"KAFKA_BROKERS": "[not-ipv6]:9092"},
        {"KAFKA_BROKERS": "localhost:0"},
        {"KAFKA_BROKERS": "localhost:65536"},
        {"LLM_BASE_URL": "http://:11434"},
        {"LLM_BASE_URL": "http://localhost:99999"},
        {"LLM_BASE_URL": "ftp://localhost:11434"},
        {"TI_GENERIC_BASE_URL": "https://user:secret@ti.example.com"},
        {"TI_GENERIC_BASE_URL": "https://ti.example.com/path?token=1"},
    ):
        with pytest.raises(ValidationError):
            Settings(_env_file=None, **bad_kwargs)


def test_day19_correlation_and_secret_redaction_under_500_and_concurrency(caplog):
    # Password-only URI credentials must also be redacted
    redacted = sanitize_log_text(
        "failed redis://:only_password@cache:6379/0 Bearer tok_abc api_key=key_123"
    )
    assert "only_password" not in redacted
    assert "tok_abc" not in redacted
    assert "key_123" not in redacted

    isolated_app = create_app()

    @isolated_app.get("/test-day19-boom")
    async def _boom():
        # Log both message with secret AND format arg to verify filter sanitizes both
        logging.getLogger("autosoc").error(
            "Upstream token=secret_in_msg failed for %s",
            "postgresql+asyncpg://autosoc:db_pw_999@pg:5432/autosoc",
        )
        raise RuntimeError("boom redis://:boom_pw@redis:6379")

    @isolated_app.get("/test-day19-ok")
    async def _ok(delay: float = 0.0):
        await asyncio.sleep(delay)
        return {"cid": get_correlation_id()}

    async def _run():
        with caplog.at_level(logging.ERROR, logger="autosoc"):
            transport = httpx.ASGITransport(app=isolated_app)
            async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
                r_boom, r_ok, r_404 = await asyncio.gather(
                    client.get("/test-day19-boom", headers={"X-Request-ID": "cid-boom-19"}),
                    client.get("/test-day19-ok?delay=0.02", headers={"X-Request-ID": "cid-ok-19"}),
                    client.get("/no-such-route-day19", headers={"X-Request-ID": "invalid\ncid"}),
                )
        return r_boom, r_ok, r_404

    r_boom, r_ok, r_404 = asyncio.run(_run())
    assert r_boom.status_code == 500
    assert r_boom.json() == {"message": "Internal Server Error"}
    assert r_boom.headers["X-Request-ID"] == "cid-boom-19"

    assert r_ok.status_code == 200
    assert r_ok.json() == {"cid": "cid-ok-19"}
    assert r_ok.headers["X-Request-ID"] == "cid-ok-19"

    assert r_404.status_code == 404
    assert len(r_404.headers["X-Request-ID"]) == 32
    assert get_correlation_id() == "-"

    boom_records = [r for r in caplog.records if getattr(r, "correlation_id", None) == "cid-boom-19"]
    assert boom_records
    joined = "\n".join(r.message for r in boom_records)
    assert "secret_in_msg" not in joined
    assert "db_pw_999" not in joined
    assert "boom_pw" not in joined
    assert "[REDACTED]" in joined
