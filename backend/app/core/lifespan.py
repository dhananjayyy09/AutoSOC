from contextlib import asynccontextmanager
from fastapi import FastAPI
from app.core.config import settings
from app.detection.sigma_factory import (
    clear_app_runtime_detection_hook,
    resolve_app_runtime_detection_hook,
)
from app.services.redis_client import redis_service
from app.services.qdrant_client import qdrant_service
from app.services.kafka_client import kafka_service
from app.events.kafka_bridge import kafka_ingestion_bridge
from app.db.session import init_db, close_db
import logging

logger = logging.getLogger("autosoc")

@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("Starting up AutoSOC backend infrastructure...")
    prev_kafka_hook = kafka_ingestion_bridge._detection_hook
    managed_kafka_hook = prev_kafka_hook is None
    try:
        # 1. PostgreSQL
        db_ok = await init_db()
        if not db_ok:
            logger.warning("PostgreSQL startup check degraded: database connection failed.")

        # 2. Redis
        await redis_service.connect()
        if not await redis_service.check_health():
            logger.warning("Redis startup check degraded: cache service connection failed.")

        # 3. Qdrant
        await qdrant_service.connect()
        if not await qdrant_service.check_health():
            logger.warning("Qdrant startup check degraded: vector store connection failed.")

        # 4. Guarded runtime Sigma hook activation (inert by default unless explicitly enabled)
        runtime_hook = resolve_app_runtime_detection_hook(app=app, settings_obj=settings)
        if managed_kafka_hook:
            kafka_ingestion_bridge.set_detection_hook(runtime_hook)

        # 5. Kafka + background raw ingestion bridge (non-blocking; HTTP /ingest stays isolated)
        await kafka_service.connect()
        if not await kafka_service.check_health():
            logger.warning("Kafka startup check degraded: broker connection failed.")
        await kafka_ingestion_bridge.start()

        logger.info("AutoSOC backend startup completed.")

        yield
    finally:
        logger.info("Shutting down AutoSOC backend infrastructure...")
        for service_name, closer in (
            ("kafka_bridge", kafka_ingestion_bridge.stop),
            ("kafka", kafka_service.close),
            ("qdrant", qdrant_service.close),
            ("redis", redis_service.close),
            ("postgres", close_db),
        ):
            try:
                await closer()
            except Exception as exc:
                logger.warning(
                    "Error shutting down %s infrastructure client (%s).",
                    service_name,
                    type(exc).__name__,
                )
        if managed_kafka_hook:
            kafka_ingestion_bridge.set_detection_hook(prev_kafka_hook)
        clear_app_runtime_detection_hook(app)
        logger.info("AutoSOC backend shutdown completed.")
