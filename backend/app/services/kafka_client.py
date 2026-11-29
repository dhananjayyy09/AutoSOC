import asyncio
import logging
from confluent_kafka.admin import AdminClient
from app.core.config import settings

logger = logging.getLogger("autosoc")


class KafkaService:
    def __init__(self):
        self.admin = None

    async def connect(self):
        if self.admin is not None:
            await self.close()
        connect_timeout = float(settings.INFRA_CONNECT_TIMEOUT_SECONDS)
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
            logger.info("Connected to Kafka successfully.")
        except Exception as e:
            logger.error("Failed to connect to Kafka (%s).", type(e).__name__)
            self.admin = None

    async def close(self):
        self.admin = None

    async def check_health(self) -> bool:
        if self.admin is None:
            return False
        health_timeout = float(settings.INFRA_HEALTH_TIMEOUT_SECONDS)
        try:
            await asyncio.wait_for(
                asyncio.to_thread(self.admin.list_topics, timeout=health_timeout),
                timeout=health_timeout + 1.0,
            )
            return True
        except Exception:
            return False

kafka_service = KafkaService()
