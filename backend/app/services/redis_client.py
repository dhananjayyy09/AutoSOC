import asyncio
import logging
import time
from typing import Any, Dict
import redis.asyncio as redis
from app.core.config import settings
from app.core.diagnostics import DependencyHealthTracker, ErrorCategory, classify_exception

logger = logging.getLogger("autosoc")


class RedisService:
    def __init__(self):
        self.client = None
        self._diagnostics = DependencyHealthTracker("redis")

    @property
    def diagnostics(self) -> Dict[str, Any]:
        return self._diagnostics.snapshot()

    async def connect(self):
        if self.client is not None:
            await self.close()
        connect_timeout = float(settings.INFRA_CONNECT_TIMEOUT_SECONDS)
        health_timeout = float(settings.INFRA_HEALTH_TIMEOUT_SECONDS)
        client = redis.from_url(
            settings.redis_uri,
            decode_responses=True,
            socket_connect_timeout=connect_timeout,
            socket_timeout=health_timeout,
        )
        start = time.perf_counter()
        try:
            await asyncio.wait_for(client.ping(), timeout=connect_timeout)
            self.client = client
            self._diagnostics.record_success(latency_ms=(time.perf_counter() - start) * 1000.0)
            logger.info("Connected to Redis successfully.")
        except Exception as e:
            category = classify_exception(e)
            self._diagnostics.record_failure(
                category=category,
                error_type=type(e).__name__,
                summary=str(e) or type(e).__name__,
                latency_ms=(time.perf_counter() - start) * 1000.0,
                log_failure=False,
            )
            logger.error(
                "Failed to connect to Redis [category=%s type=%s].",
                category.value,
                type(e).__name__,
            )
            try:
                await client.aclose()
            except Exception:
                pass
            self.client = None

    async def close(self):
        if self.client:
            try:
                await self.client.aclose()
            finally:
                self.client = None
                self._diagnostics.record_closed()

    async def check_health(self) -> bool:
        if not self.client:
            self._diagnostics.record_failure(
                category=ErrorCategory.NOT_INITIALIZED,
                error_type="ClientNotInitialized",
                summary="Redis client is not initialized",
                uninitialized=True,
                log_failure=False,
            )
            return False
        start = time.perf_counter()
        try:
            ok = bool(
                await asyncio.wait_for(
                    self.client.ping(),
                    timeout=float(settings.INFRA_HEALTH_TIMEOUT_SECONDS),
                )
            )
            latency_ms = (time.perf_counter() - start) * 1000.0
            if ok:
                self._diagnostics.record_success(latency_ms=latency_ms)
            else:
                self._diagnostics.record_failure(
                    category=ErrorCategory.DEPENDENCY_CONNECTION_ERROR,
                    error_type="PingReturnedFalse",
                    summary="Redis ping returned False",
                    latency_ms=latency_ms,
                )
            return ok
        except Exception as exc:
            self._diagnostics.record_failure(
                category=classify_exception(exc),
                error_type=type(exc).__name__,
                summary=str(exc) or type(exc).__name__,
                latency_ms=(time.perf_counter() - start) * 1000.0,
            )
            return False

redis_service = RedisService()
