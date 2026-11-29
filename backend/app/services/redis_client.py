import asyncio
import logging
import redis.asyncio as redis
from app.core.config import settings

logger = logging.getLogger("autosoc")


class RedisService:
    def __init__(self):
        self.client = None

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
        try:
            await asyncio.wait_for(client.ping(), timeout=connect_timeout)
            self.client = client
            logger.info("Connected to Redis successfully.")
        except Exception as e:
            logger.error("Failed to connect to Redis (%s).", type(e).__name__)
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

    async def check_health(self) -> bool:
        if not self.client:
            return False
        try:
            return bool(
                await asyncio.wait_for(
                    self.client.ping(),
                    timeout=float(settings.INFRA_HEALTH_TIMEOUT_SECONDS),
                )
            )
        except Exception:
            return False

redis_service = RedisService()
