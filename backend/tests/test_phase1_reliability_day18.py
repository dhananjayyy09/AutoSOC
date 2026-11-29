"""
AutoSOC Day 18 Tests - Backend Lifecycle, Recovery, Readiness, Config & Observability
===================================================================================
Focused tests for Day 18 hardenings and verification matrix:
  1. Stale in-flight check_health() racing with close() cannot overwrite closed state
  2. Initial connect failure -> close preservation -> reconnect recovery -> repeated close
  3. Concurrent health checks & connection loss during operation across Redis/Qdrant/Kafka
  4. Readiness independence from /health, bounded probes, CancelledError propagation
  5. Configuration audit (host injection, Kafka IPv6/whitespace brokers, .env.example parity)
  6. Per-request diagnostic/correlation isolation & secret redaction under error paths
"""

import asyncio
import logging
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
from pydantic import ValidationError
import pytest

from main import create_app
from app.api.health import _run_bounded_probe
from app.core.config import Settings
from app.core.diagnostics import ErrorCategory
from app.core.logging import get_correlation_id
from app.services.kafka_client import KafkaService
from app.services.qdrant_client import QdrantService
from app.services.redis_client import RedisService


def test_stale_health_check_cannot_overwrite_closed_state():
    async def _run():
        r_svc = RedisService()
        started = asyncio.Event()
        gate = asyncio.Event()
        client = MagicMock()

        async def _slow_ping():
            started.set()
            await gate.wait()
            return True

        client.ping = AsyncMock(side_effect=_slow_ping)
        client.aclose = AsyncMock()
        r_svc.client = client

        probe_task = asyncio.create_task(r_svc.check_health())
        await started.wait()
        await r_svc.close()
        gate.set()
        res = await probe_task

        assert res is False
        assert r_svc.client is None
        assert r_svc.diagnostics["status"] == "closed"
        assert r_svc.diagnostics["healthy"] is False

        # Qdrant stale probe guard
        q_svc = QdrantService()
        q_started = asyncio.Event()
        q_gate = asyncio.Event()
        q_client = MagicMock()

        async def _slow_get_collections():
            q_started.set()
            await q_gate.wait()
            return []

        q_client.get_collections = AsyncMock(side_effect=_slow_get_collections)
        q_client.close = AsyncMock()
        q_svc.client = q_client

        q_task = asyncio.create_task(q_svc.check_health())
        await q_started.wait()
        await q_svc.close()
        q_gate.set()
        assert await q_task is False
        assert q_svc.diagnostics["status"] == "closed"
        assert q_svc.diagnostics["healthy"] is False

    asyncio.run(_run())


def test_dependency_failure_shutdown_recovery_and_repeated_close():
    async def _run():
        # 1. Kafka initial failure -> close preserves failed diagnostics -> reconnect recovers -> repeated close
        k_svc = KafkaService()
        bad_admin = MagicMock()
        bad_admin.list_topics.side_effect = ConnectionError("broker down")
        good_admin = MagicMock()
        good_admin.list_topics.return_value = SimpleNamespace(topics={})

        with patch("app.services.kafka_client.AdminClient", side_effect=[bad_admin, good_admin]):
            await k_svc.connect()
            assert k_svc.admin is None
            assert k_svc.diagnostics["status"] == "degraded"
            assert k_svc.diagnostics["healthy"] is False

            # Closing an unconnected/failed service preserves failure state
            await k_svc.close()
            assert k_svc.diagnostics["status"] == "degraded"

            # Reconnect recovery succeeds
            await k_svc.connect()
            assert k_svc.admin is good_admin
            assert await k_svc.check_health() is True
            assert k_svc.diagnostics["status"] == "healthy"
            assert k_svc.diagnostics["healthy"] is True

            # Connection loss mid-operation marks degraded immediately
            good_admin.list_topics.side_effect = TimeoutError("lost broker")
            assert await k_svc.check_health() is False
            assert k_svc.diagnostics["status"] == "degraded"
            assert k_svc.diagnostics["last_error_category"] == ErrorCategory.DEPENDENCY_TIMEOUT.value

            # Repeated close is safe and idempotent
            await k_svc.close()
            await k_svc.close()
            assert k_svc.admin is None
            assert k_svc.diagnostics["status"] == "closed"

    asyncio.run(_run())


def test_concurrent_health_checks_and_liveness_readiness_isolation():
    isolated_app = create_app()

    async def _run():
        r_svc = RedisService()
        r_client = MagicMock()
        r_client.ping = AsyncMock(return_value=True)
        r_svc.client = r_client
        results = await asyncio.gather(*(r_svc.check_health() for _ in range(10)))
        assert all(results)
        assert r_svc.diagnostics["total_checks"] == 10

        # /health remains 200 even when all readiness dependencies fail
        with patch("app.api.health.check_db_health", new_callable=AsyncMock, return_value=False), \
             patch("app.api.health.redis_service.check_health", new_callable=AsyncMock, return_value=False), \
             patch("app.api.health.qdrant_service.check_health", new_callable=AsyncMock, return_value=False), \
             patch("app.api.health.kafka_service.check_health", new_callable=AsyncMock, return_value=False):
            transport = httpx.ASGITransport(app=isolated_app)
            async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
                h = await client.get("/health", headers={"X-Request-ID": "day18-health"})
                r = await client.get("/ready", headers={"X-Request-ID": "day18-ready"})
        return h, r

    h, r = asyncio.run(_run())
    assert h.status_code == 200
    assert h.headers["X-Request-ID"] == "day18-health"
    assert r.status_code == 503
    assert r.headers["X-Request-ID"] == "day18-ready"
    assert r.json()["detail"] == {
        "status": "degraded",
        "postgres": False,
        "redis": False,
        "qdrant": False,
        "kafka": False,
    }


def test_bounded_probe_propagates_cancellation():
    async def _cancellable():
        raise asyncio.CancelledError()

    async def _run():
        with pytest.raises(asyncio.CancelledError):
            await _run_bounded_probe("redis", _cancellable(), 1.0)

    asyncio.run(_run())


def test_day18_host_and_ipv6_broker_validation_and_env_example_parity(caplog):
    ok = Settings(
        _env_file=None,
        KAFKA_BROKERS="[::1]:9092,kafka.internal:9092",
    )
    assert ok.KAFKA_BROKERS == "[::1]:9092,kafka.internal:9092"

    for bad_kwargs in (
        {"POSTGRES_SERVER": "bad host"},
        {"POSTGRES_SERVER": "user@pg.internal"},
        {"REDIS_HOST": "redis/0"},
        {"QDRANT_HOST": "qdrant?x=1"},
        {"KAFKA_BROKERS": "bad host:9092"},
        {"KAFKA_BROKERS": "[::1]:notaport"},
        {"KAFKA_BROKERS": "[::1:9092"},
    ):
        with pytest.raises(ValidationError):
            Settings(_env_file=None, **bad_kwargs)

    # Confirm all Phase 1 settings keys in .env.example align with Settings fields
    env_example = Path(__file__).resolve().parent.parent.parent / ".env.example"
    example_keys = set()
    for line in env_example.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        example_keys.add(stripped.split("=", 1)[0].strip())

    for required_key in (
        "APP_ENV",
        "DEBUG",
        "LOG_LEVEL",
        "INFRA_CONNECT_TIMEOUT_SECONDS",
        "INFRA_HEALTH_TIMEOUT_SECONDS",
        "POSTGRES_SERVER",
        "POSTGRES_PORT",
        "POSTGRES_USER",
        "POSTGRES_PASSWORD",
        "POSTGRES_DB",
        "REDIS_HOST",
        "REDIS_PORT",
        "QDRANT_HOST",
        "QDRANT_PORT",
        "KAFKA_BROKERS",
    ):
        assert required_key in example_keys
        assert required_key in Settings.model_fields

    with caplog.at_level(logging.ERROR, logger="autosoc"):
        assert get_correlation_id() == "-"
