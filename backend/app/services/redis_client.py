import asyncio
import logging
import time
from typing import Any, Dict
import redis.asyncio as redis
from app.core.config import settings
from app.core.diagnostics import DependencyHealthTracker, ErrorCategory, LoopAsyncLock, classify_exception

logger = logging.getLogger("autosoc")


class RedisService:
    def __init__(self):
        self.client = None
        self._diagnostics = DependencyHealthTracker("redis")
        self._lifecycle_lock = LoopAsyncLock()
        self._generation = 0

    @property
    def diagnostics(self) -> Dict[str, Any]:
        return self._diagnostics.snapshot()

    async def _close_unlocked(self) -> None:
        client = self.client
        if client is not None:
            self.client = None
            self._generation += 1
            try:
                await client.aclose()
            except Exception as exc:
                logger.warning("Error closing Redis client (%s).", type(exc).__name__)
            finally:
                self._diagnostics.record_closed()

    async def connect(self):
        async with self._lifecycle_lock.get():
            if self.client is not None:
                await self._close_unlocked()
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
                self._generation += 1
                self._diagnostics.record_success(latency_ms=(time.perf_counter() - start) * 1000.0)
                logger.info("Connected to Redis successfully.")
            except asyncio.CancelledError:
                try:
                    await client.aclose()
                except Exception:
                    pass
                self.client = None
                raise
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
        async with self._lifecycle_lock.get():
            await self._close_unlocked()

    async def check_health(self) -> bool:
        client = self.client
        gen = self._generation
        if not client:
            self._diagnostics.record_uninitialized("Redis client is not initialized")
            return False
        start = time.perf_counter()
        try:
            ok = bool(
                await asyncio.wait_for(
                    client.ping(),
                    timeout=float(settings.INFRA_HEALTH_TIMEOUT_SECONDS),
                )
            )
            latency_ms = (time.perf_counter() - start) * 1000.0
            if self._generation != gen or self.client is not client:
                return False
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
            if self._generation == gen and self.client is client:
                self._diagnostics.record_failure(
                    category=classify_exception(exc),
                    error_type=type(exc).__name__,
                    summary=str(exc) or type(exc).__name__,
                    latency_ms=(time.perf_counter() - start) * 1000.0,
                )
            return False

redis_service = RedisService()
