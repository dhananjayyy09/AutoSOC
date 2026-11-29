"""
AutoSOC Day 15 Tests - Phase 1 Backend & Infrastructure Operational Reliability
============================================================================
Covers Day 15 reliability hardenings:
  1. Lifespan startup failure triggers resource cleanup without masking original error
  2. Reverse-order shutdown cleanup survives individual closer failures
  3. Bounded timeouts for init_db, RedisService, QdrantService, and KafkaService
  4. Configuration validation for API_V1_STR, metadata fields, brokers, and timeouts
  5. Readiness error sanitization & verify.py non-zero exit status on degraded infra
  6. Docker Compose v2 validity & Zookeeper readiness dependency healthcheck
"""

import asyncio
from pathlib import Path
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

from fastapi.testclient import TestClient
from pydantic import ValidationError
import pytest

from main import create_app
from app.core.config import Settings
from app.core.lifespan import lifespan
from app.db.session import init_db
from app.services.kafka_client import KafkaService
from app.services.qdrant_client import QdrantService
from app.services.redis_client import RedisService
import verify as verify_script


def test_lifespan_startup_failure_cleans_up_without_masking_original_error():
    isolated_app = create_app()
    close_order = []

    async def _close_kafka():
        close_order.append("kafka")

    async def _close_qdrant():
        close_order.append("qdrant")
        raise RuntimeError("cleanup secondary failure")

    async def _close_redis():
        close_order.append("redis")

    async def _close_db():
        close_order.append("postgres")

    async def _run():
        with patch("app.core.lifespan.init_db", new_callable=AsyncMock, return_value=True), \
             patch("app.core.lifespan.redis_service.connect", new_callable=AsyncMock), \
             patch("app.core.lifespan.redis_service.check_health", new_callable=AsyncMock, return_value=True), \
             patch(
                 "app.core.lifespan.qdrant_service.connect",
                 new_callable=AsyncMock,
                 side_effect=RuntimeError("original startup boom"),
             ), \
             patch("app.core.lifespan.kafka_service.close", side_effect=_close_kafka), \
             patch("app.core.lifespan.qdrant_service.close", side_effect=_close_qdrant), \
             patch("app.core.lifespan.redis_service.close", side_effect=_close_redis), \
             patch("app.core.lifespan.close_db", side_effect=_close_db):
            with pytest.raises(RuntimeError, match="original startup boom"):
                async with lifespan(isolated_app):
                    pass

    asyncio.run(_run())
    assert close_order == ["kafka", "qdrant", "redis", "postgres"]


def test_init_db_and_infra_clients_enforce_bounded_timeouts():
    async def _slow_forever(*args, **kwargs):
        await asyncio.sleep(1.0)

    async def _run():
        start = time.perf_counter()
        with patch("app.db.session._init_db_schema", side_effect=_slow_forever):
            ok = await init_db(timeout_seconds=0.1)
        assert ok is False
        assert (time.perf_counter() - start) < 0.6

        r_svc = RedisService()
        r_svc.client = MagicMock()
        r_svc.client.ping = AsyncMock(side_effect=_slow_forever)
        with patch("app.services.redis_client.settings", Settings(_env_file=None, INFRA_HEALTH_TIMEOUT_SECONDS=0.1)):
            start = time.perf_counter()
            assert await r_svc.check_health() is False
            assert (time.perf_counter() - start) < 0.6

        q_svc = QdrantService()
        q_svc.client = MagicMock()
        q_svc.client.get_collections = AsyncMock(side_effect=_slow_forever)
        with patch("app.services.qdrant_client.settings", Settings(_env_file=None, INFRA_HEALTH_TIMEOUT_SECONDS=0.1)):
            start = time.perf_counter()
            assert await q_svc.check_health() is False
            assert (time.perf_counter() - start) < 0.6

    asyncio.run(_run())


def test_kafka_reconnect_clears_admin_when_new_connect_fails():
    async def _run():
        svc = KafkaService()
        ok_admin = MagicMock()
        ok_admin.list_topics.return_value = SimpleNamespace(topics={})
        bad_admin = MagicMock()
        bad_admin.list_topics.side_effect = RuntimeError("broker unreachable")

        with patch("app.services.kafka_client.AdminClient", side_effect=[ok_admin, bad_admin]):
            await svc.connect()
            assert svc.admin is ok_admin
            await svc.connect()
            assert svc.admin is None
            assert await svc.check_health() is False

    asyncio.run(_run())


def test_day15_settings_validation():
    s = Settings(_env_file=None, API_V1_STR=" /api/v1/ ")
    assert s.API_V1_STR == "/api/v1"
    assert s.INFRA_CONNECT_TIMEOUT_SECONDS == 3.0
    assert s.INFRA_HEALTH_TIMEOUT_SECONDS == 2.0

    for bad_kwargs in (
        {"PROJECT_NAME": "   "},
        {"VERSION": ""},
        {"API_V1_STR": "api/v1"},
        {"API_V1_STR": "/"},
        {"KAFKA_BROKERS": " , "},
        {"INFRA_CONNECT_TIMEOUT_SECONDS": 0},
        {"INFRA_CONNECT_TIMEOUT_SECONDS": 31.0},
        {"INFRA_HEALTH_TIMEOUT_SECONDS": -1.0},
    ):
        with pytest.raises(ValidationError):
            Settings(_env_file=None, **bad_kwargs)


def test_readiness_dependency_failure_omits_credentials_and_marks_503():
    isolated_app = create_app()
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
         patch("app.core.lifespan.kafka_service.check_health", new_callable=AsyncMock, return_value=True), \
         patch("app.api.health.check_db_health", new_callable=AsyncMock, return_value=True), \
         patch("app.api.health.redis_service.check_health", new_callable=AsyncMock, return_value=True), \
         patch("app.api.health.qdrant_service.check_health", new_callable=AsyncMock, return_value=False), \
         patch("app.api.health.kafka_service.check_health", new_callable=AsyncMock, return_value=True):
        with TestClient(isolated_app) as client:
            health_resp = client.get("/health")
            ready_resp = client.get("/ready")

    assert health_resp.status_code == 200
    assert health_resp.json() == {"status": "ok", "service": "autosoc-backend"}
    assert ready_resp.status_code == 503
    assert ready_resp.json() == {
        "detail": {
            "status": "degraded",
            "postgres": True,
            "redis": True,
            "qdrant": False,
            "kafka": True,
        }
    }
    assert "autosoc_pass" not in ready_resp.text


def test_verify_script_returns_nonzero_when_degraded():
    async def _run():
        with patch.object(verify_script.redis_service, "connect", new_callable=AsyncMock), \
             patch.object(verify_script.qdrant_service, "connect", new_callable=AsyncMock), \
             patch.object(verify_script.kafka_service, "connect", new_callable=AsyncMock), \
             patch.object(verify_script.redis_service, "check_health", new_callable=AsyncMock, return_value=True), \
             patch.object(verify_script.qdrant_service, "check_health", new_callable=AsyncMock, return_value=False), \
             patch.object(verify_script.kafka_service, "check_health", new_callable=AsyncMock, return_value=True), \
             patch.object(verify_script, "check_health", new_callable=AsyncMock, return_value=True), \
             patch.object(verify_script.redis_service, "close", new_callable=AsyncMock) as m_rc, \
             patch.object(verify_script.qdrant_service, "close", new_callable=AsyncMock) as m_qc, \
             patch.object(verify_script.kafka_service, "close", new_callable=AsyncMock) as m_kc, \
             patch.object(verify_script, "close_db", new_callable=AsyncMock) as m_dc:
            code = await verify_script.main()
        assert code == 1
        m_rc.assert_awaited_once()
        m_qc.assert_awaited_once()
        m_kc.assert_awaited_once()
        m_dc.assert_awaited_once()

    asyncio.run(_run())


def test_docker_compose_has_zookeeper_healthcheck_and_no_obsolete_version():
    compose_path = Path(__file__).resolve().parent.parent.parent / "docker-compose.yml"
    text = compose_path.read_text(encoding="utf-8")
    assert "version:" not in text
    assert "condition: service_healthy" in text
    assert "127.0.0.1/2181" in text
