"""
AutoSOC Day 14 Tests - Phase 1 Backend Hardening & Lifecycle Stability
======================================================================
Focused regression tests covering Day 14 fixes:
  1. RedisService & QdrantService close previous client instances on repeated connect()
  2. PostgreSQL check_health() enforces a bounded timeout when DB I/O stalls
  3. Global 500 exception handler scrubs embedded URI credentials and bearer tokens from logs
  4. Non-404 Starlette/FastAPI HTTPException forwarding preserves response headers
  5. Settings.LOG_LEVEL normalizes casing/whitespace and rejects invalid levels
  6. Shared global main.app remains free of test-injected routes after isolated app tests
"""

import asyncio
import logging
import time
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from pydantic import ValidationError

from main import app, create_app
from app.core.config import Settings
from app.db.session import check_health as check_db_health
from app.services.qdrant_client import QdrantService
from app.services.redis_client import RedisService


def test_redis_and_qdrant_reconnect_closes_previous_client():
    async def _run():
        r_svc = RedisService()
        first_redis = MagicMock()
        first_redis.ping = AsyncMock(return_value=True)
        first_redis.aclose = AsyncMock()
        second_redis = MagicMock()
        second_redis.ping = AsyncMock(return_value=True)
        second_redis.aclose = AsyncMock()

        with patch(
            "app.services.redis_client.redis.from_url",
            side_effect=[first_redis, second_redis],
        ):
            await r_svc.connect()
            await r_svc.connect()

        first_redis.aclose.assert_awaited_once()
        assert r_svc.client is second_redis

        q_svc = QdrantService()
        first_qdrant = MagicMock()
        first_qdrant.get_collections = AsyncMock(return_value=[])
        first_qdrant.close = AsyncMock()
        second_qdrant = MagicMock()
        second_qdrant.get_collections = AsyncMock(return_value=[])
        second_qdrant.close = AsyncMock()

        with patch(
            "app.services.qdrant_client.AsyncQdrantClient",
            side_effect=[first_qdrant, second_qdrant],
        ):
            await q_svc.connect()
            await q_svc.connect()

        first_qdrant.close.assert_awaited_once()
        assert q_svc.client is second_qdrant

    asyncio.run(_run())


def test_db_check_health_times_out_cleanly_when_stalled():
    async def _stalled_ping():
        await asyncio.sleep(1.0)

    async def _run():
        start = time.perf_counter()
        with patch("app.db.session._ping_db", side_effect=_stalled_ping):
            healthy = await check_db_health(timeout_seconds=0.1)
        elapsed = time.perf_counter() - start
        assert healthy is False
        assert elapsed < 0.6

    asyncio.run(_run())


def test_global_exception_handler_sanitizes_credentials_in_logs(caplog):
    isolated_app = create_app()

    @isolated_app.get("/test-day14-secret-crash")
    async def _crash():
        raise RuntimeError(
            "connect failed postgresql+asyncpg://autosoc:super_secret_pw@db:5432/autosoc "
            "Authorization Bearer tok_secret_123"
        )

    with caplog.at_level(logging.ERROR, logger="autosoc"):
        with patch("app.core.lifespan.init_db", new_callable=AsyncMock, return_value=True), \
             patch("app.core.lifespan.close_db", new_callable=AsyncMock), \
             patch("app.core.lifespan.redis_service.connect", new_callable=AsyncMock), \
             patch("app.core.lifespan.redis_service.close", new_callable=AsyncMock), \
             patch("app.core.lifespan.redis_service.check_health", new_callable=AsyncMock, return_value=True), \
             patch("app.core.lifespan.qdrant_service.connect", new_callable=AsyncMock), \
             patch("app.core.lifespan.qdrant_service.close", new_callable=AsyncMock), \
             patch("app.core.lifespan.qdrant_service.check_health", new_callable=AsyncMock, return_value=True), \
             patch("app.core.lifespan.kafka_service.connect", new_callable=AsyncMock), \
             patch("app.core.lifespan.kafka_service.close", new_callable=AsyncMock), \
             patch("app.core.lifespan.kafka_service.check_health", new_callable=AsyncMock, return_value=True):
            with TestClient(isolated_app, raise_server_exceptions=False) as client:
                resp = client.get("/test-day14-secret-crash")

    assert resp.status_code == 500
    assert resp.json() == {"message": "Internal Server Error"}
    joined_logs = "\n".join(r.message for r in caplog.records)
    assert "super_secret_pw" not in joined_logs
    assert "tok_secret_123" not in joined_logs
    assert "[REDACTED]" in joined_logs


def test_non_404_http_exception_preserves_custom_headers():
    isolated_app = create_app()

    @isolated_app.get("/test-day14-rate-limit")
    async def _limited():
        raise HTTPException(
            status_code=429,
            detail="Rate limit exceeded",
            headers={"Retry-After": "15"},
        )

    with patch("app.core.lifespan.init_db", new_callable=AsyncMock, return_value=True), \
         patch("app.core.lifespan.close_db", new_callable=AsyncMock), \
         patch("app.core.lifespan.redis_service.connect", new_callable=AsyncMock), \
         patch("app.core.lifespan.redis_service.close", new_callable=AsyncMock), \
         patch("app.core.lifespan.redis_service.check_health", new_callable=AsyncMock, return_value=True), \
         patch("app.core.lifespan.qdrant_service.connect", new_callable=AsyncMock), \
         patch("app.core.lifespan.qdrant_service.close", new_callable=AsyncMock), \
         patch("app.core.lifespan.qdrant_service.check_health", new_callable=AsyncMock, return_value=True), \
         patch("app.core.lifespan.kafka_service.connect", new_callable=AsyncMock), \
         patch("app.core.lifespan.kafka_service.close", new_callable=AsyncMock), \
         patch("app.core.lifespan.kafka_service.check_health", new_callable=AsyncMock, return_value=True):
        with TestClient(isolated_app) as client:
            resp = client.get("/test-day14-rate-limit")

    assert resp.status_code == 429
    assert resp.json() == {"detail": "Rate limit exceeded"}
    assert resp.headers.get("retry-after") == "15"


def test_settings_log_level_normalization_and_validation():
    normalized = Settings(LOG_LEVEL="  warning ")
    assert normalized.LOG_LEVEL == "WARNING"

    with pytest.raises(ValidationError):
        Settings(LOG_LEVEL="TRACE")


def test_global_main_app_has_no_test_route_pollution():
    route_paths = {getattr(route, "path", "") for route in app.routes}
    assert not any(path.startswith("/test-") for path in route_paths)
