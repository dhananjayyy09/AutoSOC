import asyncio
import logging
import time
from typing import Any, Dict
from confluent_kafka.admin import AdminClient
from app.core.config import settings
from app.core.diagnostics import DependencyHealthTracker, ErrorCategory, LoopAsyncLock, classify_exception

logger = logging.getLogger("autosoc")


class KafkaService:
    def __init__(self):
        self.admin = None
        self._diagnostics = DependencyHealthTracker("kafka")
        self._lifecycle_lock = LoopAsyncLock()
        self._generation = 0

    @property
    def diagnostics(self) -> Dict[str, Any]:
        return self._diagnostics.snapshot()

    async def _close_unlocked(self) -> None:
        if self.admin is not None:
            self.admin = None
            self._generation += 1
            self._diagnostics.record_closed()

    async def connect(self):
        async with self._lifecycle_lock.get():
            if self.admin is not None:
                await self._close_unlocked()
            connect_timeout = float(settings.INFRA_CONNECT_TIMEOUT_SECONDS)
            start = time.perf_counter()
            try:
                # Minimal connection check using AdminClient off the asyncio event loop
                admin = await asyncio.to_thread(
                    AdminClient,
                    {"bootstrap.servers": settings.KAFKA_BROKERS},
                )
                await asyncio.wait_for(
                    asyncio.to_thread(admin.list_topics, timeout=connect_timeout),
                    timeout=connect_timeout + 1.0,
                )
                self.admin = admin
                self._generation += 1
                self._diagnostics.record_success(latency_ms=(time.perf_counter() - start) * 1000.0)
                logger.info("Connected to Kafka successfully.")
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
                    "Failed to connect to Kafka [category=%s type=%s].",
                    category.value,
                    type(e).__name__,
                )
                self.admin = None

    async def close(self):
        async with self._lifecycle_lock.get():
            await self._close_unlocked()

    async def check_health(self) -> bool:
        admin = self.admin
        gen = self._generation
        if admin is None:
            self._diagnostics.record_failure(
                category=ErrorCategory.NOT_INITIALIZED,
                error_type="ClientNotInitialized",
                summary="Kafka AdminClient is not initialized",
                uninitialized=True,
                log_failure=False,
            )
            return False
        health_timeout = float(settings.INFRA_HEALTH_TIMEOUT_SECONDS)
        start = time.perf_counter()
        try:
            await asyncio.wait_for(
                asyncio.to_thread(admin.list_topics, timeout=health_timeout),
                timeout=health_timeout + 1.0,
            )
            if self._generation != gen or self.admin is not admin:
                return False
            self._diagnostics.record_success(latency_ms=(time.perf_counter() - start) * 1000.0)
            return True
        except Exception as exc:
            if self._generation == gen and self.admin is admin:
                self._diagnostics.record_failure(
                    category=classify_exception(exc),
                    error_type=type(exc).__name__,
                    summary=str(exc) or type(exc).__name__,
                    latency_ms=(time.perf_counter() - start) * 1000.0,
                )
            return False

kafka_service = KafkaService()
