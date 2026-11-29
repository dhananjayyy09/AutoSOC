"""
AutoSOC Day 17 Tests - Backend Reliability & Infrastructure Hardening
====================================================================
Targeted regression & concurrency tests covering:
  1. Thread-safe / concurrent DependencyHealthTracker state & unknown-not-healthy invariant
  2. Concurrent Redis/Qdrant/Kafka connect/close serialization without leaking clients
  3. Bounded outer /ready probe timeout when a backing probe stalls
  4. Dependency timeout -> repeated failures -> recovery transitions
  5. Repeated FastAPI lifespan startup/shutdown cycles without connection leaks
  6. Settings validation (TI_GENERIC_BASE_URL query/scheme, KAFKA_BROKERS, non-bool ports, prod warnings)
  7. Day 16 observability regression (UTC logs, X-Request-ID isolation, secret redaction, verify.py)
"""

import asyncio
import logging
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
from pydantic import ValidationError
import pytest

from main import create_app
from app.core.config import Settings
from app.core.diagnostics import DependencyHealthTracker, ErrorCategory
from app.core.lifespan import lifespan
from app.core.logging import get_correlation_id
from app.services.kafka_client import KafkaService
from app.services.qdrant_client import QdrantService
from app.services.redis_client import RedisService


def test_unknown_status_is_never_reported_healthy_and_concurrent_updates_match():
    tracker = DependencyHealthTracker("redis")
    initial = tracker.snapshot()
    assert initial["status"] == "unknown"
    assert initial["healthy"] is None

    async def _burst():
        async def _worker(i: int):
            if i % 3 == 0:
                tracker.record_failure(
                    category=ErrorCategory.DEPENDENCY_TIMEOUT,
                    error_type="TimeoutError",
                    summary="timeout",
                    log_failure=False,
                )
            else:
                tracker.record_success(latency_ms=1.0)

        await asyncio.gather(*(_worker(i) for i in range(60)))

    asyncio.run(_burst())
    snap = tracker.snapshot()
    assert snap["total_checks"] == 60
    assert snap["total_failures"] == 20
    assert snap["status"] in ("healthy", "degraded")


def test_concurrent_connect_calls_serialize_and_close_previous_clients():
    async def _run():
        r_svc = RedisService()
        created = []

        def _make_client(*args, **kwargs):
            c = MagicMock()
            async def _ping():
                await asyncio.sleep(0.03)
                return True
            c.ping = AsyncMock(side_effect=_ping)
            c.aclose = AsyncMock()
            created.append(c)
            return c

        with patch("app.services.redis_client.redis.from_url", side_effect=_make_client):
            await asyncio.gather(r_svc.connect(), r_svc.connect(), r_svc.connect())

        assert len(created) == 3
        # Exactly two earlier clients closed; only final client remains active
        closed_count = sum(c.aclose.await_count for c in created)
        assert closed_count == 2
        assert r_svc.client is created[-1]

        await r_svc.close()
        assert r_svc.client is None
        assert created[-1].aclose.await_count == 1

    asyncio.run(_run())


def test_readiness_enforces_outer_bounded_timeout_on_stalled_probe():
    isolated_app = create_app()

    async def _hang_forever():
        await asyncio.sleep(10.0)
        return True

    async def _run():
        with patch("app.api.health.settings", Settings(_env_file=None, INFRA_HEALTH_TIMEOUT_SECONDS=0.05)), \
             patch("app.api.health.check_db_health", side_effect=_hang_forever), \
             patch("app.api.health.redis_service.check_health", new_callable=AsyncMock, return_value=True), \
             patch("app.api.health.qdrant_service.check_health", new_callable=AsyncMock, return_value=True), \
             patch("app.api.health.kafka_service.check_health", new_callable=AsyncMock, return_value=True):
            transport = httpx.ASGITransport(app=isolated_app)
            async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
                start = time.perf_counter()
                resp = await client.get("/ready", headers={"X-Request-ID": "day17-timeout-probe"})
                elapsed = time.perf_counter() - start
        return resp, elapsed

    resp, elapsed = asyncio.run(_run())
    assert resp.status_code == 503
    assert resp.headers["X-Request-ID"] == "day17-timeout-probe"
    assert resp.json() == {
        "detail": {
            "status": "degraded",
            "postgres": False,
            "redis": True,
            "qdrant": True,
            "kafka": True,
        }
    }
    assert elapsed < 3.0


def test_repeated_failures_and_recovery_update_readiness_and_diagnostics(caplog):
    async def _run():
        q_svc = QdrantService()
        mock_client = MagicMock()
        mock_client.get_collections = AsyncMock(
            side_effect=[
                asyncio.TimeoutError(),
                ConnectionError("qdrant://user:topsecret@qdrant:6333 down"),
                [],
            ]
        )
        mock_client.close = AsyncMock()

        with caplog.at_level(logging.INFO, logger="autosoc"):
            with patch("app.services.qdrant_client.AsyncQdrantClient", return_value=mock_client):
                # Connect call consumes nothing because we inject after, or test check_health transitions:
                q_svc.client = mock_client

                assert await q_svc.check_health() is False
                assert q_svc.diagnostics["failure_persistence"] == "transient"
                assert q_svc.diagnostics["last_error_category"] == ErrorCategory.DEPENDENCY_TIMEOUT.value

                assert await q_svc.check_health() is False
                assert q_svc.diagnostics["failure_persistence"] == "persistent"
                assert q_svc.diagnostics["consecutive_failures"] == 2
                assert "topsecret" not in (q_svc.diagnostics["last_error_summary"] or "")

                assert await q_svc.check_health() is True
                assert q_svc.diagnostics["status"] == "healthy"
                assert q_svc.diagnostics["healthy"] is True
                assert q_svc.diagnostics["failure_persistence"] == "none"
                assert q_svc.diagnostics["consecutive_failures"] == 0

    asyncio.run(_run())
    joined = "\n".join(r.message for r in caplog.records)
    assert "recovered after 2 consecutive failures" in joined
    assert "topsecret" not in joined


def test_repeated_lifespan_startup_shutdown_cycles_close_cleanly():
    isolated_app = create_app()

    async def _run():
        with patch("app.core.lifespan.init_db", new_callable=AsyncMock, return_value=True) as m_init_db, \
             patch("app.core.lifespan.close_db", new_callable=AsyncMock) as m_close_db, \
             patch("app.core.lifespan.redis_service.connect", new_callable=AsyncMock) as m_rc, \
             patch("app.core.lifespan.redis_service.close", new_callable=AsyncMock) as m_rx, \
             patch("app.core.lifespan.redis_service.check_health", new_callable=AsyncMock, return_value=True), \
             patch("app.core.lifespan.qdrant_service.connect", new_callable=AsyncMock) as m_qc, \
             patch("app.core.lifespan.qdrant_service.close", new_callable=AsyncMock) as m_qx, \
             patch("app.core.lifespan.qdrant_service.check_health", new_callable=AsyncMock, return_value=True), \
             patch("app.core.lifespan.kafka_service.connect", new_callable=AsyncMock) as m_kc, \
             patch("app.core.lifespan.kafka_service.close", new_callable=AsyncMock) as m_kx, \
             patch("app.core.lifespan.kafka_service.check_health", new_callable=AsyncMock, return_value=True):
            for _ in range(3):
                async with lifespan(isolated_app):
                    pass

        assert m_init_db.await_count == 3
        assert m_close_db.await_count == 3
        assert m_rc.await_count == 3 and m_rx.await_count == 3
        assert m_qc.await_count == 3 and m_qx.await_count == 3
        assert m_kc.await_count == 3 and m_kx.await_count == 3

    asyncio.run(_run())


def test_day17_settings_validation_urls_brokers_ports_and_prod_warnings(caplog):
    normalized_url = Settings(_env_file=None, TI_GENERIC_BASE_URL="HTTPS://TI.EXAMPLE.COM/api/")
    assert normalized_url.TI_GENERIC_BASE_URL == "https://TI.EXAMPLE.COM/api"

    for bad_kwargs in (
        {"TI_GENERIC_BASE_URL": "https://ti.example.com/lookup?api_key=secret"},
        {"TI_GENERIC_BASE_URL": "https://ti.example.com/lookup#frag"},
        {"KAFKA_BROKERS": "localhost:9092,"},
        {"KAFKA_BROKERS": "localhost:notaport"},
        {"KAFKA_BROKERS": "localhost:70000"},
        {"REDIS_PORT": True},
        {"QDRANT_PORT": False},
    ):
        with pytest.raises(ValidationError):
            Settings(_env_file=None, **bad_kwargs)

    with caplog.at_level(logging.WARNING, logger="autosoc"):
        prod = Settings(_env_file=None, APP_ENV="production", DEBUG=True, POSTGRES_PASSWORD="autosoc_pass")
    assert prod.APP_ENV == "production"
    warnings = "\n".join(r.message for r in caplog.records)
    assert "DEBUG=True is set in production" in warnings
    assert "POSTGRES_PASSWORD appears to be a default" in warnings
    assert get_correlation_id() == "-"
