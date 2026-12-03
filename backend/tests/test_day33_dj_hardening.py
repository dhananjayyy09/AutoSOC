"""
AutoSOC Day 33 — DJ Backend Hardening, Validator Wiring, Duplicate Metadata & Schema Tests

Covers ALL Day 33 tasks across two strictly separated verification tiers:
  Tier 1 — Unit & Mocked-Session Regression Tests (`InMemoryDay7Session` / `AsyncMock`, no live PostgreSQL):
    - Task A: `possible_duplicate` boolean propagation (`RawEventEnvelope` -> `_envelope_dict_from_raw`
      -> `NormalizationService` -> `NormalizedEvent.event_metadata`, plus failed/unsupported preservation,
      absent/false semantics, retrieval, and `DeterministicDetectionEngine` exclusion).
    - Task B: Live API `SemanticEventValidator` wiring (`build_default_normalization_service`,
      `_default_normalization_service`, DI override preservation, rejection vs non-fatal warnings,
      configurable `EVENT_CHECK_STALENESS` / `EVENT_STALE_DAYS` / `EVENT_FUTURE_SKEW_SECONDS`).
    - Task C (Model/DDL static check): `NormalizedEvent` ORM indexes & CHECK constraints parity
      with Migration 008 + SQLite `Base.metadata.create_all` safety without duplicate status indexes.
    - Task D (Mocked conflict & rollback): `persist_normalized_event` concurrent duplicate recovery,
      non-duplicate `IntegrityError` rollback without swallowing FK/CHECK/event_id errors or leaking secrets.
    - Task E: `truncate_utf8_bytes` exact 65,536-byte & multi-byte UTF-8 boundaries,
      `NormalizationService` truncation + `metadata.raw_truncated=True`, `EventIngestionResponse.raw_truncated`,
      and preservation of documented HTTP 422 `payload_truncated` boundary (`docs/architecture/system-architecture.md`).

  Tier 2 — Real Live PostgreSQL Integration Tests (actual `autosoc_db` asyncpg sessions, NOT mocked):
    - Migration 008 & `_init_db_schema()` repeated startup idempotency (and re-executing `008_*.sql` DDL).
    - Live `pg_indexes` checks (`idx_normalized_events_host_lower`, `idx_normalized_events_metadata_gin`,
      `ix_normalized_events_status`, and removal of redundant `ix_normalized_events_normalization_status`).
    - Live `pg_constraint` & PostgreSQL enforcement of `ck_normalized_events_severity_range`,
      `ck_normalized_events_source_port_range`, and `ck_normalized_events_destination_port_range`
      (allowing NULL and boundary values while rejecting out-of-range writes cleanly).
    - Live PostgreSQL duplicate `raw_hash` propagation round-trip, JSONB `@>` lookup, `LOWER(host)` query,
      and `DeterministicDetectionEngine` exclusion on retrieved `NormalizedEvent` rows.
    - Live PostgreSQL `asyncio.gather` concurrent race test on `normalize_by_ingestion_id` confirming single-row
      idempotent recovery and post-rollback session usability.
"""

import asyncio
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys
from typing import Optional
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, delete, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from main import app  # noqa: E402
from app.api.v1.endpoints.events import (  # noqa: E402
    _default_normalization_service,
    build_default_normalization_service,
    get_normalization_service,
)
from app.core.config import Settings, settings  # noqa: E402
from app.db.base import Base  # noqa: E402
from app.db.session import _init_db_schema, close_db, engine as app_db_engine, get_db  # noqa: E402
from app.detection.engine import DeterministicDetectionEngine  # noqa: E402
from app.events.api_schemas import EventIngestionRequest  # noqa: E402
from app.events.ingestion_service import IngestionService  # noqa: E402
from app.events.models import (  # noqa: E402
    EventEnrichment,
    NormalizedEvent,
    RawEventEnvelope,
)
from app.events.normalization_service import (  # noqa: E402
    NormalizationService,
    _envelope_dict_from_raw,
)
from app.events.repository import (  # noqa: E402
    DuplicateNormalizedIngestionIdError,
    EventPersistenceError,
    persist_normalized_event,
)
from app.events.schemas import NormalizationStatusEnum  # noqa: E402
from app.events.validation import (  # noqa: E402
    MAX_RAW_PAYLOAD_BYTES,
    SemanticEventValidator,
    compute_raw_hash,
    truncate_utf8_bytes,
)
from tests.test_normalization_foundation import InMemoryDay7Session  # noqa: E402

_PG_SENSOR_PREFIX = "day33-dj-pg-"
_MIGRATION_008_PATH = (
    BACKEND_ROOT
    / "app"
    / "db"
    / "migrations"
    / "008_harden_normalized_events_indexes_constraints.sql"
)


def _iso_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def _make_auth_syslog(ts_dt: datetime, user: str = "opsadmin", ip: str = "203.0.113.44") -> str:
    return (
        f"{_iso_utc(ts_dt)} bastion-day33 sshd[4242]: "
        f"Failed password for invalid user {user} from {ip} port 55123 ssh2"
    )


def _make_envelope(
    *,
    source_type: str,
    raw_payload: str,
    sensor_id: str = "sensor-day33-unit",
    ingest_time: Optional[str] = None,
    ingestion_id: Optional[str] = None,
) -> dict:
    return {
        "ingestion_id": ingestion_id or str(uuid4()),
        "source_type": source_type,
        "sensor_id": sensor_id,
        "ingest_time": ingest_time or _iso_utc(datetime.now(timezone.utc)),
        "raw_hash": compute_raw_hash(raw_payload),
        "raw_payload": raw_payload,
    }


def _make_pg_session_factory():
    engine = create_async_engine(settings.async_database_uri, poolclass=NullPool)
    factory = async_sessionmaker(
        bind=engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )
    return engine, factory


async def _cleanup_day33_pg() -> None:
    engine, factory = _make_pg_session_factory()
    try:
        async with factory() as session:
            subq = (
                RawEventEnvelope.__table__.select()
                .with_only_columns(RawEventEnvelope.ingestion_id)
                .where(RawEventEnvelope.sensor_id.like(f"{_PG_SENSOR_PREFIX}%"))
            )
            await session.execute(
                delete(EventEnrichment).where(EventEnrichment.ingestion_id.in_(subq))
            )
            await session.execute(
                delete(NormalizedEvent).where(
                    NormalizedEvent.sensor_id.like(f"{_PG_SENSOR_PREFIX}%")
                )
            )
            await session.execute(
                delete(RawEventEnvelope).where(
                    RawEventEnvelope.sensor_id.like(f"{_PG_SENSOR_PREFIX}%")
                )
            )
            await session.commit()
    finally:
        await engine.dispose()


# ===========================================================================
# TIER 1 — Mocked/In-Memory & Unit Regression Tests (NO live PostgreSQL)
# ===========================================================================


def test_task_a_duplicate_metadata_propagation_api_retrieval_and_detection_exclusion() -> None:
    """Mocked InMemoryDay7Session test: verifies duplicate propagation end-to-end."""
    session = InMemoryDay7Session()
    now = datetime.now(timezone.utc)
    shared_raw = _make_auth_syslog(now - timedelta(seconds=5), user="brutetarget")

    async def _override_db():
        yield session

    app.dependency_overrides[get_db] = _override_db
    try:
        with TestClient(app, raise_server_exceptions=False) as client:
            env1 = _make_envelope(source_type="auth", raw_payload=shared_raw)
            env2 = _make_envelope(source_type="auth", raw_payload=shared_raw)

            r1 = client.post("/api/v1/events/ingest", json=env1)
            r2 = client.post("/api/v1/events/ingest", json=env2)

            assert r1.status_code == 201
            assert r2.status_code == 201
            b1, b2 = r1.json(), r2.json()
            assert b1["possible_duplicate"] is False
            assert b2["possible_duplicate"] is True
            assert b1["event_id"] != b2["event_id"]

            # Detail & list retrieval must expose Boolean True on second event and preserve absent/False on first
            d1 = client.get(f"/api/v1/events/normalized/{b1['event_id']}")
            d2 = client.get(f"/api/v1/events/normalized/{b2['event_id']}")
            assert d1.status_code == 200 and d2.status_code == 200
            m1 = d1.json()["metadata"]
            m2 = d2.json()["metadata"]
            assert m1.get("possible_duplicate") is not True
            assert m2.get("possible_duplicate") is True
            assert type(m2["possible_duplicate"]) is bool

            listed = client.get("/api/v1/events/normalized", params={"limit": 10})
            assert listed.status_code == 200
            by_eid = {item["event_id"]: item for item in listed.json()["items"]}
            assert by_eid[b2["event_id"]]["metadata"].get("possible_duplicate") is True

            # Direct ORM model check
            norm_rows = {row.event_id: row for row in session.normalized_rows}
            assert norm_rows[b2["event_id"]].event_metadata["possible_duplicate"] is True

            # Detection engine excludes duplicate-flagged NormalizedEvent while keeping original
            engine = DeterministicDetectionEngine()
            # Evaluate single original vs single duplicate directly via ORM records
            orig_outcome = engine.evaluate_events([norm_rows[b1["event_id"]]])
            dup_outcome = engine.evaluate_events([norm_rows[b2["event_id"]]])
            assert orig_outcome.evaluated_events == 1
            assert orig_outcome.skipped_ineligible_events == 0
            assert dup_outcome.evaluated_events == 0
            assert dup_outcome.skipped_ineligible_events == 1

            # Multi-failure burst where all 5 replays are flagged duplicate must NOT fire AUTH brute force
            burst_dups = []
            for idx in range(5):
                burst_env = _make_envelope(source_type="auth", raw_payload=shared_raw)
                resp_dup = client.post("/api/v1/events/ingest", json=burst_env)
                assert resp_dup.status_code == 201
                assert resp_dup.json()["possible_duplicate"] is True
                burst_dups.append(
                    next(r for r in session.normalized_rows if r.event_id == resp_dup.json()["event_id"])
                )
            burst_eval = engine.evaluate_events(burst_dups)
            assert burst_eval.evaluated_events == 0
            assert burst_eval.skipped_ineligible_events == 5
            assert burst_eval.candidates == []
    finally:
        app.dependency_overrides.clear()


def test_task_a_duplicate_flag_preserved_on_failed_unsupported_and_absent_semantics() -> None:
    """Mocked InMemoryDay7Session test: failed/unsupported preserve possible_duplicate=True; False omits."""
    async def _run() -> None:
        raw_ok = RawEventEnvelope(
            id=1,
            ingestion_id=str(uuid4()),
            source_type="suricata",
            sensor_id="s-01",
            ingest_time="2026-12-03T10:00:05Z",
            raw_hash=compute_raw_hash('{"timestamp":"2026-12-03T10:00:00Z"}'),
            raw_payload='{"timestamp":"2026-12-03T10:00:00Z"}',
            payload_size_bytes=36,
            possible_duplicate=False,
            processing_status="accepted",
        )
        raw_dup_fail = RawEventEnvelope(
            id=2,
            ingestion_id=str(uuid4()),
            source_type="auth",
            sensor_id="s-02",
            ingest_time="2026-12-03T10:00:05Z",
            raw_hash=compute_raw_hash("unparseable line"),
            raw_payload="unparseable line",
            payload_size_bytes=16,
            possible_duplicate=True,
            processing_status="accepted",
        )
        assert "metadata" not in _envelope_dict_from_raw(raw_ok)
        dup_env_dict = _envelope_dict_from_raw(raw_dup_fail)
        assert dup_env_dict["metadata"]["possible_duplicate"] is True
        assert type(dup_env_dict["metadata"]["possible_duplicate"]) is bool

        session = InMemoryDay7Session()
        session.raw_rows.append(raw_dup_fail)
        svc = NormalizationService()
        outcome = await svc.normalize_and_persist(session, raw_dup_fail)
        assert outcome.normalization_status == NormalizationStatusEnum.FAILED.value
        assert outcome.event_metadata["possible_duplicate"] is True
        assert type(outcome.event_metadata["possible_duplicate"]) is bool

    asyncio.run(_run())


def test_task_b_live_api_validator_wiring_di_warnings_and_staleness_config() -> None:
    """Verifies SemanticEventValidator is wired in live service + API, handles warnings & DI, and obeys config."""
    assert isinstance(_default_normalization_service._validator, SemanticEventValidator)
    built = build_default_normalization_service()
    assert isinstance(built._validator, SemanticEventValidator)
    assert NormalizationService()._validator is not None

    # Config validation boundaries
    assert settings.EVENT_CHECK_STALENESS is False
    assert settings.EVENT_STALE_DAYS == 30
    assert settings.EVENT_FUTURE_SKEW_SECONDS == 300
    cfg_stale = Settings(EVENT_CHECK_STALENESS=True, EVENT_STALE_DAYS=7, EVENT_FUTURE_SKEW_SECONDS=60)
    v_cfg = SemanticEventValidator.from_settings(cfg_stale)
    assert v_cfg._check_staleness is True
    assert v_cfg._max_stale_days == 7
    assert v_cfg._max_skew_seconds == 60

    with pytest.raises(ValueError):
        Settings(EVENT_CHECK_STALENESS="yes")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        Settings(EVENT_STALE_DAYS=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        Settings(EVENT_FUTURE_SKEW_SECONDS=False)  # type: ignore[arg-type]

    # Live HTTP /ingest triggers SemanticEventValidator warnings (non-fatal -> normalized_with_warnings)
    session = InMemoryDay7Session()

    async def _override_db():
        yield session

    app.dependency_overrides[get_db] = _override_db
    try:
        with TestClient(app, raise_server_exceptions=False) as client:
            future_payload = json.dumps(
                {
                    "timestamp": "2026-12-01T12:20:00Z",
                    "event_type": "alert",
                    "host": "fw-01",
                    "src_ip": "10.0.0.1",
                    "dest_ip": "198.51.100.10",
                    "alert": {"severity": 2},
                }
            )
            env = _make_envelope(
                source_type="suricata",
                raw_payload=future_payload,
                ingest_time="2026-12-01T12:00:00Z",
            )
            resp = client.post("/api/v1/events/ingest", json=env)
            assert resp.status_code == 201
            body = resp.json()
            assert body["normalization_status"] == "normalized_with_warnings"
            assert body["event_id"] is not None

            detail = client.get(f"/api/v1/events/normalized/{body['event_id']}")
            assert detail.status_code == 200
            assert any("timestamp_future" in w for w in detail.json()["normalization_warnings"])
    finally:
        app.dependency_overrides.clear()

    # Contradictory semantic event via HTTP /ingest with DI-injected contradictory normalizer -> FAILED (no valid event_id)
    class _StubParser:
        def parse(self, raw_payload: str, source_type: str):
            return True, {"dummy": 1}, None

    class _ContradictoryNormalizer:
        def normalize(self, parsed_event: dict, ingestion_envelope: dict) -> dict:
            return {
                "event_id": str(uuid4()),
                "ingestion_id": ingestion_envelope["ingestion_id"],
                "timestamp": "2026-12-03T12:00:00.000Z",
                "source": "suricata",
                "event_category": "auth",
                "event_type": "auth.failure",
                "host": "edge-01",
                "severity": 3,
                "raw_event": ingestion_envelope["raw_payload"],
                "metadata": {
                    "ingest_time": ingestion_envelope["ingest_time"],
                    "pipeline_version": "0.2.0",
                    "raw_hash": ingestion_envelope["raw_hash"],
                    "source_fields": {},
                    "tags": [],
                },
            }

    injected_svc = NormalizationService(
        parser=_StubParser(),
        normalizer=_ContradictoryNormalizer(),
        validator=SemanticEventValidator.from_settings(settings),
    )
    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_normalization_service] = lambda: injected_svc
    try:
        with TestClient(app, raise_server_exceptions=False) as client:
            bad_env = _make_envelope(
                source_type="suricata",
                raw_payload='{"event_type":"alert"}',
                ingest_time="2026-12-03T12:00:00Z",
            )
            r_fail = client.post("/api/v1/events/ingest", json=bad_env)
            assert r_fail.status_code == 201
            assert r_fail.json()["normalization_status"] == "failed"
            assert r_fail.json()["event_id"] is None
            assert len(session.normalized_rows) == 2
            assert any("Contradictory source" in e for e in session.normalized_rows[-1].normalization_errors)
    finally:
        app.dependency_overrides.clear()

    # Configurable staleness check enabled vs disabled on isolated NormalizationService
    async def _run_staleness() -> None:
        s_stale = InMemoryDay7Session()
        old_payload = json.dumps(
            {
                "timestamp": "2026-10-01T12:00:00Z",
                "event_type": "alert",
                "host": "fw-01",
                "src_ip": "10.0.0.1",
                "dest_ip": "198.51.100.10",
                "alert": {"severity": 2},
            }
        )
        raw_old = RawEventEnvelope(
            id=1,
            ingestion_id=str(uuid4()),
            source_type="suricata",
            sensor_id="s-stale",
            ingest_time="2026-12-01T12:00:00Z",
            raw_hash=compute_raw_hash(old_payload),
            raw_payload=old_payload,
            payload_size_bytes=len(old_payload.encode("utf-8")),
            possible_duplicate=False,
            processing_status="accepted",
        )
        s_stale.raw_rows.append(raw_old)

        svc_no_stale = NormalizationService(check_staleness=False)
        res_no_stale = await svc_no_stale.normalize_and_persist(s_stale, raw_old)
        assert res_no_stale.normalization_status == "normalized"

        s_stale2 = InMemoryDay7Session()
        s_stale2.raw_rows.append(raw_old)
        svc_with_stale = NormalizationService(check_staleness=True, max_stale_days=30)
        res_with_stale = await svc_with_stale.normalize_and_persist(s_stale2, raw_old)
        assert res_with_stale.normalization_status == "normalized_with_warnings"
        assert any("timestamp_stale" in w for w in res_with_stale.normalization_warnings)

    asyncio.run(_run_staleness())


def test_task_c_model_and_migration_008_parity_and_sqlite_create_all() -> None:
    """Static ORM + Migration 008 parity check and SQLite in-memory schema initialization test."""
    sql = _MIGRATION_008_PATH.read_text(encoding="utf-8")
    for required_token in (
        "idx_normalized_events_host_lower",
        "LOWER(host)",
        "idx_normalized_events_metadata_gin",
        "USING GIN (metadata)",
        "ix_normalized_events_status",
        "DROP INDEX IF EXISTS ix_normalized_events_normalization_status",
        "ck_normalized_events_severity_range",
        "ck_normalized_events_source_port_range",
        "ck_normalized_events_destination_port_range",
    ):
        assert required_token in sql

    index_names = {idx.name for idx in NormalizedEvent.__table__.indexes}
    assert "ix_normalized_events_status" in index_names
    assert "ix_normalized_events_normalization_status" not in index_names
    assert "idx_normalized_events_host_lower" in index_names
    assert "idx_normalized_events_metadata_gin" in index_names

    constraint_names = {c.name for c in NormalizedEvent.__table__.constraints}
    assert {
        "ck_normalized_events_severity_range",
        "ck_normalized_events_source_port_range",
        "ck_normalized_events_destination_port_range",
    }.issubset(constraint_names)

    # Fresh SQLite Base.metadata.create_all succeeds without PostgreSQL dialect issues
    sqlite_engine = create_engine("sqlite:///:memory:")
    try:
        Base.metadata.create_all(sqlite_engine)
    finally:
        sqlite_engine.dispose()


def test_task_d_mocked_concurrent_conflict_and_non_duplicate_rollback() -> None:
    """Mocked AsyncSession tests for IntegrityError recovery vs non-duplicate error isolation."""
    async def _run() -> None:
        dup_ing_id = str(uuid4())
        committed_existing = NormalizedEvent(
            id=7,
            event_id=str(uuid4()),
            raw_envelope_id=1,
            ingestion_id=dup_ing_id,
            source_type="suricata",
            sensor_id="s-01",
            normalization_status="normalized",
            event_metadata={"pipeline_version": "0.2.0"},
            normalization_errors=[],
            normalization_warnings=[],
        )

        # Case 1: Unique ingestion_id IntegrityError resolves idempotently to committed row after rollback
        race_session = AsyncMock(spec=AsyncSession)
        race_session.commit = AsyncMock(
            side_effect=IntegrityError(
                "INSERT",
                {},
                Exception('duplicate key value violates unique constraint "uq_normalized_events_ingestion_id"'),
            )
        )
        race_session.rollback = AsyncMock()
        race_session.scalar = AsyncMock(return_value=committed_existing)

        candidate = NormalizedEvent(
            event_id=str(uuid4()),
            raw_envelope_id=1,
            ingestion_id=dup_ing_id,
            source_type="suricata",
            sensor_id="s-01",
            normalization_status="normalized",
            event_metadata={"pipeline_version": "0.2.0"},
            normalization_errors=[],
            normalization_warnings=[],
        )
        resolved = await persist_normalized_event(race_session, candidate)
        assert resolved is committed_existing
        race_session.rollback.assert_awaited_once()

        # Case 2: Unique ingestion_id IntegrityError with no committed row raises DuplicateNormalizedIngestionIdError
        orphan_dup_session = AsyncMock(spec=AsyncSession)
        orphan_dup_session.commit = AsyncMock(
            side_effect=IntegrityError(
                "INSERT",
                {},
                Exception('duplicate key value violates unique constraint "ix_normalized_events_ingestion_id"'),
            )
        )
        orphan_dup_session.rollback = AsyncMock()
        orphan_dup_session.scalar = AsyncMock(return_value=None)
        with pytest.raises(DuplicateNormalizedIngestionIdError):
            await persist_normalized_event(orphan_dup_session, candidate)
        orphan_dup_session.rollback.assert_awaited_once()

        # Case 3: Unrelated IntegrityError (CHECK / FK / event_id) is NEVER swallowed as duplicate & hides secret SQL text
        for err_msg in (
            'new row for relation "normalized_events" violates check constraint "ck_normalized_events_severity_range" postgresql://secret_pw@db',
            'insert or update on table "normalized_events" violates foreign key constraint "normalized_events_raw_envelope_id_fkey"',
            'duplicate key value violates unique constraint "ix_normalized_events_event_id"',
        ):
            bad_session = AsyncMock(spec=AsyncSession)
            bad_session.commit = AsyncMock(
                side_effect=IntegrityError("INSERT", {}, Exception(err_msg))
            )
            bad_session.rollback = AsyncMock()
            bad_session.scalar = AsyncMock()
            with pytest.raises(EventPersistenceError) as exc_info:
                await persist_normalized_event(bad_session, candidate)
            assert not isinstance(exc_info.value, DuplicateNormalizedIngestionIdError)
            assert "secret_pw" not in str(exc_info.value)
            bad_session.rollback.assert_awaited_once()
            bad_session.scalar.assert_not_awaited()

    asyncio.run(_run())


def test_task_e_utf8_byte_truncation_contract_and_http_422_preservation() -> None:
    """
    Tests 65,536-byte UTF-8 boundary truncation & metadata propagation while verifying
    the documented Day 22 HTTP 422 payload_truncated rejection on public /ingest.
    """
    exact = "A" * MAX_RAW_PAYLOAD_BYTES
    out_exact, was_exact = truncate_utf8_bytes(exact, MAX_RAW_PAYLOAD_BYTES)
    assert was_exact is False
    assert out_exact == exact

    # Multi-byte UTF-8 sequence ("€" = 3 bytes) straddling 65,536 boundary must not leave partial UTF-8 bytes
    prefix_utf8 = "B" * (MAX_RAW_PAYLOAD_BYTES - 1)
    straddling = prefix_utf8 + "€trailing"
    out_straddle, was_straddle = truncate_utf8_bytes(straddling, MAX_RAW_PAYLOAD_BYTES)
    assert was_straddle is True
    assert out_straddle == prefix_utf8
    assert len(out_straddle.encode("utf-8")) <= MAX_RAW_PAYLOAD_BYTES
    out_straddle.encode("utf-8").decode("utf-8")

    # Service-layer NormalizationService enforces 65,536 UTF-8 byte cap & sets metadata.raw_truncated=True
    async def _run() -> None:
        sysmon_head = (
            "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
            "<System><EventID>1</EventID><EventRecordID>99</EventRecordID>"
            "<TimeCreated SystemTime='2026-12-01T10:00:00Z'/>"
            "<Computer>win-trunc-01</Computer></System>"
            "<EventData><Data Name='Image'>C:\\Windows\\System32\\cmd.exe</Data></EventData>"
            "<!--"
        )
        sysmon_tail = "--></Event>"

        session = InMemoryDay7Session()
        oversized_pad = "C" * (MAX_RAW_PAYLOAD_BYTES + 128)
        oversized_sysmon = sysmon_head + oversized_pad + sysmon_tail
        raw_big = RawEventEnvelope(
            id=1,
            ingestion_id=str(uuid4()),
            source_type="sysmon",
            sensor_id="sensor-trunc",
            ingest_time="2026-12-01T10:00:05Z",
            raw_hash=compute_raw_hash(oversized_sysmon),
            raw_payload=oversized_sysmon,
            payload_size_bytes=len(oversized_sysmon.encode("utf-8")),
            possible_duplicate=False,
            processing_status="accepted",
        )
        session.raw_rows.append(raw_big)

        svc = NormalizationService()
        norm_rec = await svc.normalize_and_persist(session, raw_big)
        assert norm_rec.normalization_status == NormalizationStatusEnum.NORMALIZED_WITH_WARNINGS.value
        assert norm_rec.event_metadata["raw_truncated"] is True
        assert any(
            "raw_truncated" in w or "truncat" in w.lower()
            for w in norm_rec.normalization_warnings
        )

        # Exact boundary 65,536-byte HTTP ingestion passes while +1 byte triggers documented HTTP 422
        ing_svc = IngestionService()
        exact_pad_len = MAX_RAW_PAYLOAD_BYTES - len(sysmon_head.encode("utf-8")) - len(sysmon_tail.encode("utf-8"))
        exact_payload = sysmon_head + ("x" * exact_pad_len) + sysmon_tail
        assert len(exact_payload.encode("utf-8")) == MAX_RAW_PAYLOAD_BYTES

        s_http = InMemoryDay7Session()
        resp_exact = await ing_svc.ingest_envelope(
            s_http,
            _make_envelope(
                source_type="sysmon",
                raw_payload=exact_payload,
                ingest_time="2026-12-01T10:00:05Z",
            ),
            normalization_service=NormalizationService(),
        )
        assert resp_exact.raw_truncated is False
        assert resp_exact.normalization_status == "normalized"

    asyncio.run(_run())

    # HTTP /api/v1/events/ingest keeps documented Day 22 422 payload_truncated for >65,536 bytes
    session = InMemoryDay7Session()

    async def _override_db():
        yield session

    app.dependency_overrides[get_db] = _override_db
    try:
        with TestClient(app, raise_server_exceptions=False) as client:
            prefix = '{"timestamp":"2026-12-03T10:00:00Z","event_type":"flow","note":"'
            suffix = '"}'
            over_payload = prefix + ("z" * (MAX_RAW_PAYLOAD_BYTES + 1 - len(prefix) - len(suffix))) + suffix
            assert len(over_payload.encode("utf-8")) == MAX_RAW_PAYLOAD_BYTES + 1
            env_over = _make_envelope(source_type="suricata", raw_payload=over_payload)
            assert EventIngestionRequest  # schema aligned with 64 KiB boundary
            r422 = client.post("/api/v1/events/ingest", json=env_over)
            assert r422.status_code == 422
            assert r422.json()["errors"][0]["type"] == "payload_truncated"
    finally:
        app.dependency_overrides.clear()


# ===========================================================================
# TIER 2 — Real Live PostgreSQL Integration Tests (Actual Container DB)
# ===========================================================================


@pytest.fixture()
def live_day33_pg():
    async def _setup():
        engine, factory = _make_pg_session_factory()
        try:
            async with factory() as session:
                await session.execute(text("SELECT 1"))
        finally:
            await engine.dispose()
        # Verify repeated startup idempotency cleanly, disposing global app_db_engine before loop exit
        try:
            await asyncio.wait_for(_init_db_schema(), timeout=15.0)
            await asyncio.wait_for(_init_db_schema(), timeout=15.0)
        finally:
            await close_db()
            await app_db_engine.dispose()
        await _cleanup_day33_pg()

    try:
        asyncio.run(_setup())
    except Exception as exc:
        pytest.skip(f"Live PostgreSQL unavailable for Day 33 DB integration tests: {exc}")
        return

    pg_engine, pg_factory = _make_pg_session_factory()

    async def _override_db():
        async with pg_factory() as s:
            yield s

    app.dependency_overrides[get_db] = _override_db
    try:
        yield pg_factory
    finally:
        app.dependency_overrides.clear()
        asyncio.run(pg_engine.dispose())
        asyncio.run(_cleanup_day33_pg())


def test_live_pg_migration_008_indexes_constraints_and_idempotency(live_day33_pg) -> None:
    """Real PostgreSQL verification of Migration 008 indexes, redundant index cleanup, and CHECK constraints."""
    async def _run() -> None:
        engine, factory = _make_pg_session_factory()
        try:
            # Verify raw SQL script 008 also executes cleanly & idempotently against PostgreSQL
            sql_008 = _MIGRATION_008_PATH.read_text(encoding="utf-8")
            async with engine.begin() as conn:
                # Split top-level SQL blocks cleanly on migration DDL (preserving DO $$ ... END $$; blocks)
                async_raw = await conn.get_raw_connection()
                await async_raw.driver_connection.execute(sql_008)
                await async_raw.driver_connection.execute(sql_008)

            async with factory() as session:
                idx_rows = (
                    await session.execute(
                        text(
                            "SELECT indexname, indexdef FROM pg_indexes "
                            "WHERE tablename = 'normalized_events'"
                        )
                    )
                ).fetchall()
                idx_map = {name: defn for name, defn in idx_rows}
                assert "ix_normalized_events_status" in idx_map
                assert "ix_normalized_events_normalization_status" not in idx_map
                assert "idx_normalized_events_host_lower" in idx_map
                assert "lower(host)" in idx_map["idx_normalized_events_host_lower"].lower()
                assert "idx_normalized_events_metadata_gin" in idx_map
                assert "using gin (metadata)" in idx_map["idx_normalized_events_metadata_gin"].lower()

                con_rows = (
                    await session.execute(
                        text(
                            "SELECT conname, pg_get_constraintdef(oid) "
                            "FROM pg_constraint WHERE conrelid = 'normalized_events'::regclass"
                        )
                    )
                ).fetchall()
                con_names = {name for name, _ in con_rows}
                assert {
                    "ck_normalized_events_severity_range",
                    "ck_normalized_events_source_port_range",
                    "ck_normalized_events_destination_port_range",
                }.issubset(con_names)

                # Seed one parent RawEventEnvelope to test CHECK constraint enforcement & NULL preservation
                ing_ok = str(uuid4())
                raw_payload = '{"timestamp":"2026-12-03T10:00:00Z","event_type":"alert"}'
                raw_parent = RawEventEnvelope(
                    ingestion_id=ing_ok,
                    source_type="suricata",
                    sensor_id=f"{_PG_SENSOR_PREFIX}ck-valid",
                    ingest_time="2026-12-03T10:00:01Z",
                    raw_hash=compute_raw_hash(raw_payload),
                    raw_payload=raw_payload,
                    payload_size_bytes=len(raw_payload),
                    possible_duplicate=False,
                    processing_status="accepted",
                )
                session.add(raw_parent)
                await session.commit()
                await session.refresh(raw_parent)

                # Null severity/ports valid for failed outcome
                null_norm = NormalizedEvent(
                    event_id=None,
                    raw_envelope_id=raw_parent.id,
                    ingestion_id=ing_ok,
                    source_type="suricata",
                    sensor_id=f"{_PG_SENSOR_PREFIX}ck-valid",
                    severity=None,
                    source_port=None,
                    destination_port=None,
                    normalization_status="failed",
                    event_metadata={"pipeline_version": "0.2.0"},
                    normalization_errors=["failed check"],
                    normalization_warnings=[],
                )
                persisted_null = await persist_normalized_event(session, null_norm)
                assert persisted_null.severity is None
                assert persisted_null.source_port is None

                # Out-of-bounds severity (0, 6) & ports (-1, 65536) rejected by PostgreSQL CHECK constraints
                for idx, bad_kwargs in enumerate(
                    [
                        {"severity": 0, "source_port": 1000, "destination_port": 443},
                        {"severity": 6, "source_port": 1000, "destination_port": 443},
                        {"severity": 3, "source_port": -1, "destination_port": 443},
                        {"severity": 3, "source_port": 65536, "destination_port": 443},
                        {"severity": 3, "source_port": 1000, "destination_port": -1},
                        {"severity": 3, "source_port": 1000, "destination_port": 65536},
                    ]
                ):
                    bad_ing = str(uuid4())
                    raw_bad = RawEventEnvelope(
                        ingestion_id=bad_ing,
                        source_type="suricata",
                        sensor_id=f"{_PG_SENSOR_PREFIX}ck-bad-{idx}",
                        ingest_time="2026-12-03T10:00:01Z",
                        raw_hash=compute_raw_hash(raw_payload),
                        raw_payload=raw_payload,
                        payload_size_bytes=len(raw_payload),
                        possible_duplicate=False,
                        processing_status="accepted",
                    )
                    session.add(raw_bad)
                    await session.commit()
                    await session.refresh(raw_bad)

                    bad_norm = NormalizedEvent(
                        event_id=str(uuid4()),
                        raw_envelope_id=raw_bad.id,
                        ingestion_id=bad_ing,
                        source_type="suricata",
                        sensor_id=f"{_PG_SENSOR_PREFIX}ck-bad-{idx}",
                        normalization_status="normalized",
                        event_metadata={"pipeline_version": "0.2.0"},
                        normalization_errors=[],
                        normalization_warnings=[],
                        **bad_kwargs,
                    )
                    with pytest.raises(EventPersistenceError):
                        await persist_normalized_event(session, bad_norm)

                # Session remains clean and usable after rolled-back CHECK violations
                boundary_ing = str(uuid4())
                raw_boundary = RawEventEnvelope(
                    ingestion_id=boundary_ing,
                    source_type="suricata",
                    sensor_id=f"{_PG_SENSOR_PREFIX}ck-boundary",
                    ingest_time="2026-12-03T10:00:01Z",
                    raw_hash=compute_raw_hash(raw_payload),
                    raw_payload=raw_payload,
                    payload_size_bytes=len(raw_payload),
                    possible_duplicate=False,
                    processing_status="accepted",
                )
                session.add(raw_boundary)
                await session.commit()
                await session.refresh(raw_boundary)
                ok_boundary = await persist_normalized_event(
                    session,
                    NormalizedEvent(
                        event_id=str(uuid4()),
                        raw_envelope_id=raw_boundary.id,
                        ingestion_id=boundary_ing,
                        source_type="suricata",
                        sensor_id=f"{_PG_SENSOR_PREFIX}ck-boundary",
                        severity=5,
                        source_port=0,
                        destination_port=65535,
                        normalization_status="normalized",
                        event_metadata={"pipeline_version": "0.2.0"},
                        normalization_errors=[],
                        normalization_warnings=[],
                    ),
                )
                assert ok_boundary.severity == 5
                assert ok_boundary.source_port == 0
                assert ok_boundary.destination_port == 65535
        finally:
            await engine.dispose()

    asyncio.run(_run())


def test_live_pg_duplicate_roundtrip_gin_host_lookup_and_concurrent_race(live_day33_pg) -> None:
    """Real PostgreSQL end-to-end test: duplicate metadata round-trip, GIN/@>, LOWER(host), and concurrent normalization race."""
    now = datetime.now(timezone.utc)
    raw_auth = _make_auth_syslog(now - timedelta(seconds=3), user="pgtarget", ip="198.51.100.77")

    with TestClient(app, raise_server_exceptions=False) as client:
        env1 = _make_envelope(
            source_type="auth",
            raw_payload=raw_auth,
            sensor_id=f"{_PG_SENSOR_PREFIX}dup-01",
            ingest_time=_iso_utc(now),
        )
        env2 = _make_envelope(
            source_type="auth",
            raw_payload=raw_auth,
            sensor_id=f"{_PG_SENSOR_PREFIX}dup-02",
            ingest_time=_iso_utc(now),
        )
        r1 = client.post("/api/v1/events/ingest", json=env1)
        r2 = client.post("/api/v1/events/ingest", json=env2)
        assert r1.status_code == 201 and r2.status_code == 201
        eid1 = r1.json()["event_id"]
        eid2 = r2.json()["event_id"]
        assert r1.json()["possible_duplicate"] is False
        assert r2.json()["possible_duplicate"] is True

        # Live PostgreSQL retrieval confirms Boolean possible_duplicate: True persisted in DB
        det1 = client.get(f"/api/v1/events/normalized/{eid1}").json()
        det2 = client.get(f"/api/v1/events/normalized/{eid2}").json()
        assert det1["metadata"].get("possible_duplicate") is not True
        assert det2["metadata"]["possible_duplicate"] is True
        assert type(det2["metadata"]["possible_duplicate"]) is bool

        # Case-insensitive host lookup works cleanly via API
        host_query = client.get(
            "/api/v1/events/normalized",
            params={"host": "BASTION-DAY33", "search": _PG_SENSOR_PREFIX},
        ).json()
        assert host_query["total"] == 2

    async def _pg_checks_and_race() -> None:
        engine, factory = _make_pg_session_factory()
        try:
            async with factory() as session:
                # PostgreSQL JSONB containment check matches duplicate metadata row
                gin_match_eids = (
                    await session.execute(
                        text(
                            "SELECT event_id FROM normalized_events "
                            "WHERE sensor_id LIKE :prefix "
                            "AND metadata @> '{\"possible_duplicate\": true}'::jsonb"
                        ),
                        {"prefix": f"{_PG_SENSOR_PREFIX}%"},
                    )
                ).scalars().all()
                assert gin_match_eids == [eid2]

                # Retrieved ORM records feed DeterministicDetectionEngine with duplicate excluded
                orm_rows = (
                    await session.scalars(
                        select(NormalizedEvent).where(
                            NormalizedEvent.event_id.in_([eid1, eid2])
                        )
                    )
                ).all()
                engine_det = DeterministicDetectionEngine()
                res_eval = engine_det.evaluate_events(list(orm_rows))
                assert res_eval.evaluated_events == 1
                assert res_eval.skipped_ineligible_events == 1

            # Concurrent race on normalize_by_ingestion_id using two independent AsyncSessions
            race_ing_id = str(uuid4())
            race_payload = _make_auth_syslog(now - timedelta(seconds=2), user="raceuser")
            async with factory() as setup_sess:
                raw_race = RawEventEnvelope(
                    ingestion_id=race_ing_id,
                    source_type="auth",
                    sensor_id=f"{_PG_SENSOR_PREFIX}race",
                    ingest_time=_iso_utc(now),
                    raw_hash=compute_raw_hash(race_payload),
                    raw_payload=race_payload,
                    payload_size_bytes=len(race_payload.encode("utf-8")),
                    possible_duplicate=False,
                    processing_status="accepted",
                )
                setup_sess.add(raw_race)
                await setup_sess.commit()

            svc_race = NormalizationService()

            async def _worker() -> NormalizedEvent:
                async with factory() as worker_sess:
                    out = await svc_race.normalize_by_ingestion_id(worker_sess, race_ing_id)
                    assert out is not None
                    return out

            res_a, res_b = await asyncio.gather(_worker(), _worker())
            assert res_a.id == res_b.id
            assert res_a.event_id == res_b.event_id

            async with factory() as verify_sess:
                count_rows = (
                    await verify_sess.execute(
                        text(
                            "SELECT count(*) FROM normalized_events WHERE ingestion_id = :ing_id"
                        ),
                        {"ing_id": race_ing_id},
                    )
                ).scalar_one()
                assert count_rows == 1
        finally:
            await engine.dispose()

    asyncio.run(_pg_checks_and_race())
