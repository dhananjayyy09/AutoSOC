import asyncio
import logging
import time
from typing import Any, Dict
from qdrant_client import AsyncQdrantClient
from app.core.config import settings
from app.core.diagnostics import DependencyHealthTracker, ErrorCategory, classify_exception

logger = logging.getLogger("autosoc")


class QdrantService:
    def __init__(self):
        self.client = None
        self._diagnostics = DependencyHealthTracker("qdrant")

    @property
    def diagnostics(self) -> Dict[str, Any]:
        return self._diagnostics.snapshot()

    async def connect(self):
        if self.client is not None:
            await self.close()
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
            self._diagnostics.record_success(latency_ms=(time.perf_counter() - start) * 1000.0)
            logger.info("Connected to Qdrant successfully.")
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
        if self.client:
            try:
                await self.client.close()
            finally:
                self.client = None
                self._diagnostics.record_closed()

    async def check_health(self) -> bool:
        if not self.client:
            self._diagnostics.record_failure(
                category=ErrorCategory.NOT_INITIALIZED,
                error_type="ClientNotInitialized",
                summary="Qdrant client is not initialized",
                uninitialized=True,
                log_failure=False,
            )
            return False
        start = time.perf_counter()
        try:
            await asyncio.wait_for(
                self.client.get_collections(),
                timeout=float(settings.INFRA_HEALTH_TIMEOUT_SECONDS),
            )
            self._diagnostics.record_success(latency_ms=(time.perf_counter() - start) * 1000.0)
            return True
        except Exception as exc:
            self._diagnostics.record_failure(
                category=classify_exception(exc),
                error_type=type(exc).__name__,
                summary=str(exc) or type(exc).__name__,
                latency_ms=(time.perf_counter() - start) * 1000.0,
            )
            return False

qdrant_service = QdrantService()
