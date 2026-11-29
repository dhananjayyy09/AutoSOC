import asyncio
import logging
from qdrant_client import AsyncQdrantClient
from app.core.config import settings

logger = logging.getLogger("autosoc")


class QdrantService:
    def __init__(self):
        self.client = None

    async def connect(self):
        if self.client is not None:
            await self.close()
        client = None
        connect_timeout = float(settings.INFRA_CONNECT_TIMEOUT_SECONDS)
        try:
            client = AsyncQdrantClient(
                host=settings.QDRANT_HOST,
                port=settings.QDRANT_PORT,
                timeout=connect_timeout,
            )
            # Check connection with explicit bounded timeout
            await asyncio.wait_for(client.get_collections(), timeout=connect_timeout)
            self.client = client
            logger.info("Connected to Qdrant successfully.")
        except Exception as e:
            logger.error("Failed to connect to Qdrant (%s).", type(e).__name__)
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

    async def check_health(self) -> bool:
        if not self.client:
            return False
        try:
            await asyncio.wait_for(
                self.client.get_collections(),
                timeout=float(settings.INFRA_HEALTH_TIMEOUT_SECONDS),
            )
            return True
        except Exception:
            return False

qdrant_service = QdrantService()
