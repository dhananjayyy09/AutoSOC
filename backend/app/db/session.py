import asyncio
from collections.abc import AsyncGenerator
import logging
import time
from typing import Any, Dict, Optional
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine, async_sessionmaker
from sqlalchemy import text
from app.core.config import settings
from app.core.diagnostics import DependencyHealthTracker, classify_exception
from app.db.base import Base

logger = logging.getLogger("autosoc")

engine = create_async_engine(settings.async_database_uri, echo=False, pool_pre_ping=True)
AsyncSessionLocal = async_sessionmaker(engine, expire_on_commit=False)
_db_diagnostics = DependencyHealthTracker("postgres")


def get_db_diagnostics() -> Dict[str, Any]:
    """Return a sanitized diagnostic snapshot for PostgreSQL connectivity."""
    return _db_diagnostics.snapshot()


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    """FastAPI dependency: yields an async database session and guarantees closure."""
    async with AsyncSessionLocal() as session:
        yield session

async def _ping_db() -> None:
    async with engine.connect() as conn:
        await conn.execute(text("SELECT 1"))

async def check_health(timeout_seconds: Optional[float] = None) -> bool:
    timeout = max(
        0.1,
        float(
            timeout_seconds
            if timeout_seconds is not None
            else settings.INFRA_HEALTH_TIMEOUT_SECONDS
        ),
    )
    start = time.perf_counter()
    try:
        await asyncio.wait_for(_ping_db(), timeout=timeout)
        _db_diagnostics.record_success(latency_ms=(time.perf_counter() - start) * 1000.0)
        return True
    except Exception as exc:
        _db_diagnostics.record_failure(
            category=classify_exception(exc),
            error_type=type(exc).__name__,
            summary=str(exc) or type(exc).__name__,
            latency_ms=(time.perf_counter() - start) * 1000.0,
        )
        return False

async def _init_db_schema() -> None:
    # Ensure ORM models are imported and registered before metadata sync
    import app.events.models  # noqa: F401
    async with engine.begin() as conn:
        await conn.execute(text("SELECT 1"))
        await conn.run_sync(Base.metadata.create_all)

async def init_db(timeout_seconds: Optional[float] = None) -> bool:
    timeout = max(
        0.1,
        float(
            timeout_seconds
            if timeout_seconds is not None
            else settings.INFRA_CONNECT_TIMEOUT_SECONDS
        ),
    )
    start = time.perf_counter()
    try:
        await asyncio.wait_for(_init_db_schema(), timeout=timeout)
        _db_diagnostics.record_success(latency_ms=(time.perf_counter() - start) * 1000.0)
        logger.info("Connected to PostgreSQL and verified schema successfully.")
        return True
    except Exception as e:
        category = classify_exception(e)
        _db_diagnostics.record_failure(
            category=category,
            error_type=type(e).__name__,
            summary=str(e) or type(e).__name__,
            latency_ms=(time.perf_counter() - start) * 1000.0,
            log_failure=False,
        )
        logger.error(
            "Failed to connect to PostgreSQL [category=%s type=%s].",
            category.value,
            type(e).__name__,
        )
        return False

async def close_db():
    logger.info("Disposing PostgreSQL engine connections.")
    await engine.dispose()
    _db_diagnostics.record_closed()
