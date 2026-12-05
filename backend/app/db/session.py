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

def _apply_normalized_events_migration_008(sync_conn: Any) -> None:
    """
    Idempotently apply Day 33 Migration 008 DDL to PostgreSQL `normalized_events`
    without re-executing historical migrations 001-007.
    """
    if sync_conn.dialect.name != "postgresql":
        return

    # Preserve canonical status index from Migration 002 before dropping redundant ORM index
    sync_conn.execute(
        text(
            "CREATE INDEX IF NOT EXISTS ix_normalized_events_status "
            "ON normalized_events (normalization_status)"
        )
    )
    sync_conn.execute(text("DROP INDEX IF EXISTS ix_normalized_events_normalization_status"))
    sync_conn.execute(
        text(
            "CREATE INDEX IF NOT EXISTS idx_normalized_events_host_lower "
            "ON normalized_events (LOWER(host))"
        )
    )
    sync_conn.execute(
        text(
            "CREATE INDEX IF NOT EXISTS idx_normalized_events_metadata_gin "
            "ON normalized_events USING GIN (metadata)"
        )
    )
    for conname, check_expr in (
        (
            "ck_normalized_events_severity_range",
            "severity IS NULL OR (severity >= 1 AND severity <= 5)",
        ),
        (
            "ck_normalized_events_source_port_range",
            "source_port IS NULL OR (source_port >= 0 AND source_port <= 65535)",
        ),
        (
            "ck_normalized_events_destination_port_range",
            "destination_port IS NULL OR (destination_port >= 0 AND destination_port <= 65535)",
        ),
    ):
        sync_conn.execute(
            text(
                f"DO $$ BEGIN "
                f"IF NOT EXISTS ("
                f"SELECT 1 FROM pg_constraint "
                f"WHERE conname = '{conname}' AND conrelid = 'normalized_events'::regclass"
                f") THEN "
                f"ALTER TABLE normalized_events ADD CONSTRAINT {conname} CHECK ({check_expr}); "
                f"END IF; END $$;"
            )
        )


def _apply_week7_migrations_010_012(sync_conn: Any) -> None:
    """
    Idempotently ensure Week 7 PostgreSQL foreign keys and GIN full-text search
    indexes (Migrations 010-012) exist without dropping or altering existing data.
    """
    if sync_conn.dialect.name != "postgresql":
        return

    sync_conn.execute(
        text(
            "DO $$ BEGIN "
            "IF NOT EXISTS ("
            "SELECT 1 FROM pg_constraint "
            "WHERE conname = 'fk_alerts_incident_id' AND conrelid = 'alerts'::regclass"
            ") THEN "
            "ALTER TABLE alerts ADD CONSTRAINT fk_alerts_incident_id "
            "FOREIGN KEY (incident_id) REFERENCES incidents(incident_id) ON DELETE RESTRICT; "
            "END IF; END $$;"
        )
    )
    for fts_sql in (
        "CREATE INDEX IF NOT EXISTS idx_normalized_events_command_line_fts "
        "ON normalized_events USING GIN (to_tsvector('simple', COALESCE(command_line, '')))",
        "CREATE INDEX IF NOT EXISTS idx_normalized_events_domain_fts "
        "ON normalized_events USING GIN (to_tsvector('simple', COALESCE(domain, '')))",
        "CREATE INDEX IF NOT EXISTS idx_alerts_search_fts "
        "ON alerts USING GIN (to_tsvector('simple', "
        "COALESCE(rule_name, '') || ' ' || COALESCE(title, '') || ' ' "
        "|| COALESCE(description, '') || ' ' || COALESCE(notes, '')))",
        "CREATE INDEX IF NOT EXISTS idx_incidents_search_fts "
        "ON incidents USING GIN (to_tsvector('simple', "
        "COALESCE(title, '') || ' ' || COALESCE(description, '') || ' ' "
        "|| COALESCE(summary, '') || ' ' || COALESCE(notes, '')))",
    ):
        sync_conn.execute(text(fts_sql))


async def _init_db_schema() -> None:
    # Ensure ORM models are imported and registered before metadata sync
    import app.events.models  # noqa: F401
    import app.detection.models  # noqa: F401
    import app.alerts.models  # noqa: F401
    import app.incidents.models  # noqa: F401

    def _sync_schema_and_indexes(sync_conn: Any) -> None:
        Base.metadata.create_all(sync_conn)
        if sync_conn.dialect.name == "postgresql":
            _apply_normalized_events_migration_008(sync_conn)
            _apply_week7_migrations_010_012(sync_conn)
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
            sync_conn.execute(
                text(
                    "DO $$ BEGIN "
                    "IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'ck_detection_results_detector_type_valid' AND conrelid = 'detection_results'::regclass) THEN "
                    "ALTER TABLE detection_results ADD CONSTRAINT ck_detection_results_detector_type_valid "
                    "CHECK (detector_type IN ('rule_sigma', 'ml_classification', 'ml_anomaly', 'correlation', 'threat_intel')); "
                    "END IF; END $$;"
                )
            )
        for table in Base.metadata.tables.values():
            for idx in table.indexes:
                idx.create(sync_conn, checkfirst=True)
        if sync_conn.dialect.name == "postgresql":
            sync_conn.execute(
                text(
                    "DO $$ BEGIN "
                    "IF NOT EXISTS ("
                    "SELECT 1 FROM pg_constraint "
                    "WHERE conname = 'uq_raw_event_envelopes_ingestion_id' "
                    "AND conrelid = 'raw_event_envelopes'::regclass"
                    ") THEN "
                    "IF EXISTS ("
                    "SELECT 1 FROM pg_indexes "
                    "WHERE schemaname = current_schema() "
                    "AND tablename = 'raw_event_envelopes' "
                    "AND indexname = 'ix_raw_event_envelopes_ingestion_id'"
                    ") THEN "
                    "ALTER TABLE raw_event_envelopes "
                    "ADD CONSTRAINT uq_raw_event_envelopes_ingestion_id "
                    "UNIQUE USING INDEX ix_raw_event_envelopes_ingestion_id; "
                    "ELSE "
                    "ALTER TABLE raw_event_envelopes "
                    "ADD CONSTRAINT uq_raw_event_envelopes_ingestion_id "
                    "UNIQUE (ingestion_id); "
                    "END IF; "
                    "END IF; END $$;"
                )
            )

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
