"""
AutoSOC Day 20 Tests - Infrastructure Lifecycle, Failure Injection & Recovery
===========================================================================
Deterministic lifecycle, concurrency, and failure-injection regression tests:
  1. PostgreSQL LoopAsyncLock serialization (concurrent init_db/close_db, failed reconnect, cancel)
  2. Full 4-service lifespan orchestration (all healthy, single/multi failure, partial shutdown, cancel)
  3. Recovery after failure & reconnection after shutdown without app restart
  4. Deterministic failure injection: connection refused, timeout, auth error, partial init,
     reconnection failure, and cleanup exceptions during reconnect/shutdown
  5. Diagnostic streak/recovery counters, timestamps, and credential redaction
"""

import asyncio
import logging
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest

from main import create_app
from app.core.diagnostics import DependencyHealthTracker, ErrorCategory
from app.core.lifespan import lifespan
import app.db.session as db_session
from app.services.kafka_client import KafkaService
from app.services.qdrant_client import QdrantService
from app.services.redis_client import RedisService


def test_postgres_lifecycle_lock_serializes_concurrent_init_and_close():
    async def _run():
        orig_tracker = db_session._db_diagnostics
        orig_connected = db_session._db_connected
        orig_gen = db_session._db_generation
        db_session._db_diagnostics = DependencyHealthTracker("postgres")
        db_session._db_connected = False
        db_session._db_generation = 0

        try:
            init_entered = asyncio.Event()
            release_init = asyncio.Event()
            events = []

            async def _gated_schema():
                events.append("init_start")
                init_entered.set()
                await release_init.wait()
                events.append("init_end")

            fake_engine = MagicMock()
            async def _dispose():
                events.append("dispose")
            fake_engine.dispose = AsyncMock(side_effect=_dispose)

            with patch.object(db_session, "_init_db_schema", side_effect=_gated_schema), \
                 patch.object(db_session, "engine", fake_engine):
                init_task = asyncio.create_task(db_session.init_db(timeout_seconds=2.0))
                await init_entered.wait()

                # Concurrent close_db must wait for in-flight init_db rather than disposing mid-init
                close_task = asyncio.create_task(db_session.close_db())
                await asyncio.sleep(0)
                assert events == ["init_start"]

                release_init.set()
                init_ok, _ = await asyncio.gather(init_task, close_task)

            assert init_ok is True
            assert events == ["init_start", "init_end", "dispose"]
            assert db_session._db_connected is False
            snap = db_session.get_db_diagnostics()
            assert snap["status"] == "closed"
            assert snap["healthy"] is False
            assert snap["consecutive_failures"] == 0
            assert snap["failure_persistence"] == "none"
            assert snap["last_checked_at"] is not None

            # Failed reconnect after prior connection clears _db_connected and preserves degraded state
            with patch.object(db_session, "_init_db_schema", new_callable=AsyncMock):
                assert await db_session.init_db(timeout_seconds=1.0) is True
                assert db_session._db_connected is True

            fake_engine2 = MagicMock(dispose=AsyncMock())
            with patch.object(db_session, "_init_db_schema", new_callable=AsyncMock, side_effect=PermissionError("password=pg_secret auth failed")), \
                 patch.object(db_session, "engine", fake_engine2):
                assert await db_session.init_db(timeout_seconds=1.0) is False
                assert db_session._db_connected is False
                await db_session.close_db()
                assert db_session.get_db_diagnostics()["status"] == "degraded"
                assert "pg_secret" not in (db_session.get_db_diagnostics()["last_error_summary"] or "")

            # Cancellation during init_db resets _db_connected and propagates CancelledError
            with patch.object(db_session, "_init_db_schema", new_callable=AsyncMock, side_effect=asyncio.CancelledError()):
                with pytest.raises(asyncio.CancelledError):
                    await db_session.init_db(timeout_seconds=1.0)
                assert db_session._db_connected is False
        finally:
            db_session._db_diagnostics = orig_tracker
            db_session._db_connected = orig_connected
            db_session._db_generation = orig_gen

    asyncio.run(_run())


def test_lifespan_single_dependency_outage_isolation_recovery_and_shutdown():
    isolated_app = create_app()
    r_svc = RedisService()
    q_svc = QdrantService()
    k_svc = KafkaService()

    good_r = MagicMock(ping=AsyncMock(return_value=True), aclose=AsyncMock())
    bad_q = MagicMock(get_collections=AsyncMock(side_effect=ConnectionRefusedError("qdrant port 6333 refused")), close=AsyncMock())
    recovered_q = MagicMock(get_collections=AsyncMock(return_value=[]), close=AsyncMock())
    good_k = MagicMock()
    good_k.list_topics.return_value = SimpleNamespace(topics={})

    async def _run():
        orig_tracker = db_session._db_diagnostics
        orig_connected = db_session._db_connected
        orig_gen = db_session._db_generation
        db_session._db_diagnostics = DependencyHealthTracker("postgres")
        db_session._db_connected = False
        db_session._db_generation = 0

        try:
            with patch("app.core.lifespan.init_db", new_callable=AsyncMock, side_effect=lambda: (db_session._db_diagnostics.record_success(latency_ms=1.0), True)[1]), \
                 patch("app.core.lifespan.close_db", new_callable=AsyncMock, side_effect=lambda: db_session._db_diagnostics.record_closed()), \
                 patch("app.api.health.check_db_health", new_callable=AsyncMock, return_value=True), \
                 patch("app.core.lifespan.redis_service", r_svc), \
                 patch("app.api.health.redis_service", r_svc), \
                 patch("app.core.lifespan.qdrant_service", q_svc), \
                 patch("app.api.health.qdrant_service", q_svc), \
                 patch("app.core.lifespan.kafka_service", k_svc), \
                 patch("app.api.health.kafka_service", k_svc), \
                 patch("app.services.redis_client.redis.from_url", return_value=good_r), \
                 patch("app.services.qdrant_client.AsyncQdrantClient", side_effect=[bad_q, recovered_q]), \
                 patch("app.services.kafka_client.AdminClient", return_value=good_k):
                async with lifespan(isolated_app):
                    # Unrelated dependencies remain healthy even when Qdrant failed startup
                    assert r_svc.diagnostics["status"] == "healthy"
                    assert k_svc.diagnostics["status"] == "healthy"
                    assert q_svc.diagnostics["status"] == "degraded"
                    assert q_svc.diagnostics["healthy"] is False
                    assert bad_q.close.await_count == 1  # partial client cleaned up

                    transport = httpx.ASGITransport(app=isolated_app)
                    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
                        h = await client.get("/health", headers={"X-Request-ID": "day20-h1"})
                        r_deg = await client.get("/ready", headers={"X-Request-ID": "day20-r1"})
                        assert h.status_code == 200
                        assert r_deg.status_code == 503
                        assert r_deg.json()["detail"] == {
                            "status": "degraded",
                            "postgres": True,
                            "redis": True,
                            "qdrant": False,
                            "kafka": True,
                        }

                        # Repeated check_health after startup failure keeps degraded status
                        assert await q_svc.check_health() is False
                        assert q_svc.diagnostics["status"] == "degraded"

                        # Qdrant recovers without app restart -> /ready transitions to 200
                        await q_svc.connect()
                        assert q_svc.diagnostics["status"] == "healthy"
                        assert q_svc.diagnostics["consecutive_failures"] == 0
                        r_ok = await client.get("/ready", headers={"X-Request-ID": "day20-r2"})
                        assert r_ok.status_code == 200
                        assert r_ok.json() == {
                            "status": "ok",
                            "postgres": True,
                            "redis": True,
                            "qdrant": True,
                            "kafka": True,
                        }

                # Shutdown leaves all connected services cleanly closed
                assert r_svc.diagnostics["status"] == "closed"
                assert q_svc.diagnostics["status"] == "closed"
                assert k_svc.diagnostics["status"] == "closed"
                assert r_svc.diagnostics["failure_persistence"] == "none"

                # Reconnection after shutdown succeeds cleanly
                recovered_q.get_collections.reset_mock()
                with patch("app.services.qdrant_client.AsyncQdrantClient", return_value=recovered_q):
                    await q_svc.connect()
                    assert q_svc.diagnostics["status"] == "healthy"
                    assert await q_svc.check_health() is True
                    await q_svc.close()
                    assert q_svc.diagnostics["status"] == "closed"
        finally:
            db_session._db_diagnostics = orig_tracker
            db_session._db_connected = orig_connected
            db_session._db_generation = orig_gen

    asyncio.run(_run())


def test_lifespan_cancellation_during_startup_cleans_up_partial_services():
    isolated_app = create_app()
    closed = []

    async def _close_k():
        closed.append("kafka")

    async def _close_q():
        closed.append("qdrant")

    async def _close_r():
        closed.append("redis")

    async def _close_db():
        closed.append("postgres")

    async def _run():
        with patch("app.core.lifespan.init_db", new_callable=AsyncMock, return_value=True), \
             patch("app.core.lifespan.redis_service.connect", new_callable=AsyncMock, side_effect=asyncio.CancelledError()), \
             patch("app.core.lifespan.kafka_service.close", side_effect=_close_k), \
             patch("app.core.lifespan.qdrant_service.close", side_effect=_close_q), \
             patch("app.core.lifespan.redis_service.close", side_effect=_close_r), \
             patch("app.core.lifespan.close_db", side_effect=_close_db):
            with pytest.raises(asyncio.CancelledError):
                async with lifespan(isolated_app):
                    pass

    asyncio.run(_run())
    assert closed == ["kafka", "qdrant", "redis", "postgres"]


def test_failure_injection_cleanup_exceptions_auth_timeouts_and_stale_kafka_probe(caplog):
    async def _run():
        # 1. Cleanup exception on old Redis client during reconnect must not abort reconnection
        r_svc = RedisService()
        broken_old = MagicMock()
        broken_old.ping = AsyncMock(return_value=True)
        broken_old.aclose = AsyncMock(side_effect=OSError("redis://:pw_close@redis:6379 socket stuck"))

        healthy_new = MagicMock()
        healthy_new.ping = AsyncMock(return_value=True)
        healthy_new.aclose = AsyncMock()

        with caplog.at_level(logging.WARNING, logger="autosoc"):
            with patch("app.services.redis_client.redis.from_url", side_effect=[broken_old, healthy_new]):
                await r_svc.connect()
                assert r_svc.client is broken_old
                # Reconnect closes broken_old (swallows/logs cleanup OSError) and installs healthy_new
                await r_svc.connect()
                assert r_svc.client is healthy_new
                assert r_svc.diagnostics["status"] == "healthy"

        # Cleanup exception during Qdrant close() marks client None & closed without raising
        q_svc = QdrantService()
        broken_q = MagicMock()
        broken_q.close = AsyncMock(side_effect=RuntimeError("qdrant close error"))
        q_svc.client = broken_q
        await q_svc.close()
        assert q_svc.client is None
        assert q_svc.diagnostics["status"] == "closed"
        assert q_svc.diagnostics["failure_persistence"] == "none"

        # 2. Authentication failure redacts credentials and marks degraded; reconnection failure clears client
        r_auth = RedisService()
        bad_auth_client = MagicMock(
            ping=AsyncMock(side_effect=PermissionError("AUTH failed password=super_secret_pw")),
            aclose=AsyncMock(),
        )
        with patch("app.services.redis_client.redis.from_url", return_value=bad_auth_client):
            await r_auth.connect()
        assert r_auth.client is None
        assert r_auth.diagnostics["status"] == "degraded"
        assert "super_secret_pw" not in (r_auth.diagnostics["last_error_summary"] or "")
        assert bad_auth_client.aclose.await_count == 1

        # Reconnect failure after prior healthy connection clears client & marks degraded
        r_reconn = RedisService()
        c_ok = MagicMock(ping=AsyncMock(return_value=True), aclose=AsyncMock())
        c_fail = MagicMock(ping=AsyncMock(side_effect=asyncio.TimeoutError()), aclose=AsyncMock())
        with patch("app.services.redis_client.redis.from_url", side_effect=[c_ok, c_fail]):
            await r_reconn.connect()
            assert r_reconn.client is c_ok
            await r_reconn.connect()
            assert r_reconn.client is None
            assert r_reconn.diagnostics["status"] == "degraded"
            assert r_reconn.diagnostics["last_error_category"] == ErrorCategory.DEPENDENCY_TIMEOUT.value

        # 3. Kafka stale health probe overlapping close() & CancelledError during connect()
        k_svc = KafkaService()
        started = asyncio.Event()
        gate = asyncio.Event()
        slow_admin = MagicMock()

        def _slow_topics(timeout=2.0):
            started.set()
            # Deterministic wait via threading-friendly Event? Use non-blocking loop flag instead:
            return SimpleNamespace(topics={})

        # Async overlap via patching to_thread for check_health deterministically
        k_svc.admin = slow_admin
        k_svc._generation = 1

        async def _fake_to_thread(fn, *args, **kwargs):
            started.set()
            await gate.wait()
            return SimpleNamespace(topics={})

        with patch("app.services.kafka_client.asyncio.to_thread", side_effect=_fake_to_thread):
            probe = asyncio.create_task(k_svc.check_health())
            await started.wait()
            await k_svc.close()
            gate.set()
            assert await probe is False
        assert k_svc.admin is None
        assert k_svc.diagnostics["status"] == "closed"

        # Kafka CancelledError during connect clears admin and propagates
        k_cancel = KafkaService()
        with patch("app.services.kafka_client.asyncio.to_thread", new_callable=AsyncMock, side_effect=asyncio.CancelledError()):
            with pytest.raises(asyncio.CancelledError):
                await k_cancel.connect()
        assert k_cancel.admin is None

    asyncio.run(_run())
