import asyncio
import logging

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from app.core.config import settings
from app.db.session import check_health as check_db_health
from app.services.kafka_client import kafka_service
from app.services.qdrant_client import qdrant_service
from app.services.redis_client import redis_service

logger = logging.getLogger("autosoc")

router = APIRouter()


class HealthResponse(BaseModel):
    status: str
    service: str


class ReadinessResponse(BaseModel):
    status: str
    postgres: bool
    redis: bool
    qdrant: bool
    kafka: bool


def _coerce_probe_result(service_name: str, result: object) -> bool:
    if isinstance(result, BaseException):
        logger.warning(
            "Readiness probe failed for %s (%s)",
            service_name,
            type(result).__name__,
        )
        return False
    return bool(result)


@router.get("/health", response_model=HealthResponse)
async def health_check():
    """
    Health check endpoint to verify backend status.
    """
    return {"status": "ok", "service": "autosoc-backend"}


async def _run_bounded_probe(service_name: str, probe_coro: object, timeout: float) -> bool:
    try:
        res = await asyncio.wait_for(probe_coro, timeout=timeout)
        return _coerce_probe_result(service_name, res)
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        return _coerce_probe_result(service_name, exc)


@router.get("/ready", response_model=ReadinessResponse)
async def readiness_check():
    """
    Readiness check endpoint to verify infrastructure connectivity concurrently
    within an upper-bounded probe timeout.
    """
    probe_timeout = max(1.0, float(settings.INFRA_HEALTH_TIMEOUT_SECONDS) + 2.0)
    postgres_ok, redis_ok, qdrant_ok, kafka_ok = await asyncio.gather(
        _run_bounded_probe("postgres", check_db_health(), probe_timeout),
        _run_bounded_probe("redis", redis_service.check_health(), probe_timeout),
        _run_bounded_probe("qdrant", qdrant_service.check_health(), probe_timeout),
        _run_bounded_probe("kafka", kafka_service.check_health(), probe_timeout),
    )

    status = "ok" if (postgres_ok and redis_ok and qdrant_ok and kafka_ok) else "degraded"

    if status == "degraded":
        logger.warning(
            "Readiness check degraded: Postgres=%s, Redis=%s, Qdrant=%s, Kafka=%s",
            postgres_ok,
            redis_ok,
            qdrant_ok,
            kafka_ok,
        )
        raise HTTPException(
            status_code=503,
            detail={
                "status": "degraded",
                "postgres": postgres_ok,
                "redis": redis_ok,
                "qdrant": qdrant_ok,
                "kafka": kafka_ok,
            },
        )

    return {
        "status": status,
        "postgres": postgres_ok,
        "redis": redis_ok,
        "qdrant": qdrant_ok,
        "kafka": kafka_ok,
    }
