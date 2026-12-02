import asyncio
from collections.abc import AsyncGenerator
import logging
import time
from typing import Any, Dict, Optional
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine, async_sessionmaker
from sqlalchemy import text
from app.core.config import settings
from app.core.diagnostics import DependencyHealthTracker, LoopAsyncLock, classify_exception
from app.db.base import Base

logger = logging.getLogger("autosoc")

engine = create_async_engine(settings.async_database_uri, echo=False, pool_pre_ping=True)
AsyncSessionLocal = async_sessionmaker(engine, expire_on_commit=False)
_db_diagnostics = DependencyHealthTracker("postgres")
_db_lifecycle_lock = LoopAsyncLock()
_db_connected: bool = False
_db_generation: int = 0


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
    global _db_connected
    timeout = max(
        0.1,
        float(
            timeout_seconds
            if timeout_seconds is not None
            else settings.INFRA_HEALTH_TIMEOUT_SECONDS
        ),
    )
    gen = _db_generation
    start = time.perf_counter()
    try:
        await asyncio.wait_for(_ping_db(), timeout=timeout)
        if _db_generation != gen:
            return False
        _db_connected = True
        _db_diagnostics.record_success(latency_ms=(time.perf_counter() - start) * 1000.0)
        return True
    except Exception as exc:
        if _db_generation == gen:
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
    import app.detection.models  # noqa: F401

    def _sync_schema_and_indexes(sync_conn: Any) -> None:
        Base.metadata.create_all(sync_conn)
        if sync_conn.dialect.name == "postgresql":
            sync_conn.execute(
                text(
                    "ALTER TABLE detections "
                    "ADD COLUMN IF NOT EXISTS status_updated_at TIMESTAMPTZ, "
                    "ADD COLUMN IF NOT EXISTS status_updated_by VARCHAR(255)"
                )
            )
            sync_conn.execute(
                text(
                    "DO $$ BEGIN "
                    "IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'ck_detections_status_valid') THEN "
                    "ALTER TABLE detections ADD CONSTRAINT ck_detections_status_valid "
                    "CHECK (status IN ('open', 'acknowledged', 'closed', 'false_positive')); "
                    "END IF; END $$;"
                )
            )
            sync_conn.execute(
                text(
                    "DO $$ BEGIN "
                    "IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'uq_dlh_detection_prev_status') THEN "
                    "ALTER TABLE detection_lifecycle_history ADD CONSTRAINT uq_dlh_detection_prev_status "
                    "UNIQUE (detection_id, previous_status); "
                    "END IF; END $$;"
                )
            )
            sync_conn.execute(
                text(
                    "DO $$ BEGIN "
                    "IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'ck_dlh_valid_transition') THEN "
                    "ALTER TABLE detection_lifecycle_history ADD CONSTRAINT ck_dlh_valid_transition "
                    "CHECK ((previous_status = 'open' AND new_status IN ('acknowledged', 'closed', 'false_positive')) "
                    "OR (previous_status = 'acknowledged' AND new_status IN ('closed', 'false_positive'))); "
                    "END IF; END $$;"
                )
            )
        for table in Base.metadata.tables.values():
            for idx in table.indexes:
                idx.create(sync_conn, checkfirst=True)

    async with engine.begin() as conn:
        await conn.execute(text("SELECT 1"))
        await conn.run_sync(_sync_schema_and_indexes)

async def init_db(timeout_seconds: Optional[float] = None) -> bool:
    global _db_connected, _db_generation
    timeout = max(
        0.1,
        float(
            timeout_seconds
            if timeout_seconds is not None
            else settings.INFRA_CONNECT_TIMEOUT_SECONDS
        ),
    )
    async with _db_lifecycle_lock.get():
        start = time.perf_counter()
        try:
            await asyncio.wait_for(_init_db_schema(), timeout=timeout)
            _db_generation += 1
            _db_connected = True
            _db_diagnostics.record_success(latency_ms=(time.perf_counter() - start) * 1000.0)
            logger.info("Connected to PostgreSQL and verified schema successfully.")
            return True
        except asyncio.CancelledError:
            _db_connected = False
            raise
        except Exception as e:
            _db_connected = False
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
    global _db_connected, _db_generation
    async with _db_lifecycle_lock.get():
        logger.info("Disposing PostgreSQL engine connections.")
        _db_generation += 1
        was_connected = _db_connected
        _db_connected = False
        try:
            await engine.dispose()
        finally:
            _db_diagnostics.record_closed(preserve_degraded=not was_connected)
