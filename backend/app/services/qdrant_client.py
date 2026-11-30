import asyncio
import logging
import time
from typing import Any, Dict
from qdrant_client import AsyncQdrantClient
from app.core.config import settings
from app.core.diagnostics import DependencyHealthTracker, ErrorCategory, LoopAsyncLock, classify_exception

logger = logging.getLogger("autosoc")


class QdrantService:
    def __init__(self):
        self.client = None
        self._diagnostics = DependencyHealthTracker("qdrant")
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
                await client.close()
            except Exception as exc:
                logger.warning("Error closing Qdrant client (%s).", type(exc).__name__)
            finally:
                self._diagnostics.record_closed()

    async def connect(self):
        async with self._lifecycle_lock.get():
            if self.client is not None:
                await self._close_unlocked()
            client = None
            connect_timeout = float(settings.INFRA_CONNECT_TIMEOUT_SECONDS)
            start = time.perf_counter()
            try:
                client = AsyncQdrantClient(
                    host=settings.QDRANT_HOST,
                    port=settings.QDRANT_PORT,
                    timeout=connect_timeout,
                )
                # Check connection with explicit bounded timeout
                await asyncio.wait_for(client.get_collections(), timeout=connect_timeout)
                self.client = client
                self._generation += 1
                self._diagnostics.record_success(latency_ms=(time.perf_counter() - start) * 1000.0)
                logger.info("Connected to Qdrant successfully.")
            except asyncio.CancelledError:
                if client is not None:
                    try:
                        await client.close()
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
                    "Failed to connect to Qdrant [category=%s type=%s].",
                    category.value,
                    type(e).__name__,
                )
                if client is not None:
                    try:
                        await client.close()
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
            self._diagnostics.record_uninitialized("Qdrant client is not initialized")
            return False
        start = time.perf_counter()
        try:
            await asyncio.wait_for(
                client.get_collections(),
                timeout=float(settings.INFRA_HEALTH_TIMEOUT_SECONDS),
            )
            if self._generation != gen or self.client is not client:
                return False
            self._diagnostics.record_success(latency_ms=(time.perf_counter() - start) * 1000.0)
            return True
        except Exception as exc:
            if self._generation == gen and self.client is client:
                self._diagnostics.record_failure(
                    category=classify_exception(exc),
                    error_type=type(exc).__name__,
                    summary=str(exc) or type(exc).__name__,
                    latency_ms=(time.perf_counter() - start) * 1000.0,
                )
            return False

qdrant_service = QdrantService()
