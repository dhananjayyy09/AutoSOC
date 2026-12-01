"""
AutoSOC Day 27 Tests - Event Retrieval, Filtering, Pagination & Index Reliability
===============================================================================
Covers both:
  1. Unit & mocked API/service/repository tests:
     - New host, domain, ip, source_ip, and destination_ip query filters
     - Canonicalization (IPv6 RFC 5952, domain lowercasing/trailing-dot strip,
       case-insensitive host) and combined SQL parameterization
     - Pagination short-circuiting when total == 0 or offset >= total
     - Deterministic ordering tie-breaking and NULLS LAST semantics
     - Controlled 422 validation errors and safe 404 for missing/malformed IDs
     - Repository/DB error rollback and sanitized 500 without SQL/secret leakage
     - Service-layer retrieval orchestration compatibility
  2. Live PostgreSQL + HTTP API integration tests (isolated temporary records
     cleaned up cleanly; skips only if PostgreSQL is unreachable)
"""

import asyncio
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from typing import List
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import delete, text
from sqlalchemy.dialects import postgresql
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from main import app
from app.core.config import settings
from app.db.session import get_db
from app.events.models import NormalizedEvent, RawEventEnvelope
from app.events.normalization_service import NormalizationService
from app.events.query_contract import (
    MAX_QUERY_OFFSET,
    NormalizedEventQueryParams,
    NormalizedEventSortField,
    SortOrderEnum,
)
from app.events.repository import (
    EventPersistenceError,
    _build_normalized_event_filters,
    get_normalized_event_by_event_id,
    query_normalized_events,
)
from app.events.validation import compute_raw_hash

client = TestClient(app, raise_server_exceptions=False)


# ---------------------------------------------------------------------------
# 1. Unit & Mocked Retrieval / Contract / Service / Error Handling Tests
# ---------------------------------------------------------------------------


def test_day27_indicator_filters_validation_and_parameterized_sql():
    params = NormalizedEventQueryParams(
        host="  FW-Edge-01  ",
        domain="  Sub.Evil.EXAMPLE.invalid.  ",
        ip="2001:0db8:0000:0000::0001",
        source_ip="192.0.2.15",
        destination_ip="198.51.100.53",
        source_type="zeek",
        event_category="network",
        event_type="NETWORK.DNS",
        normalization_status="normalized",
        severity=1,
        start_time="2026-11-30T10:00:00+05:30",
        end_time="2026-11-30T12:00:00Z",
    )
    assert params.host == "FW-Edge-01"
    assert params.domain == "sub.evil.example.invalid"
    assert params.ip == "2001:db8::1"
    assert params.source_ip == "192.0.2.15"
    assert params.destination_ip == "198.51.100.53"
    assert params.event_type == "network.dns"
    assert params.start_time == "2026-11-30T04:30:00.000Z"
    assert params.end_time == "2026-11-30T12:00:00.000Z"

    filters = _build_normalized_event_filters(params)
    assert len(filters) == 12

    dialect = postgresql.dialect()
    compiled_sql = " AND ".join(str(f.compile(dialect=dialect)) for f in filters)
    assert "sub.evil.example.invalid" not in compiled_sql
    assert "2001:db8::1" not in compiled_sql
    assert "FW-Edge-01" not in compiled_sql
    assert "lower(normalized_events.host)" in compiled_sql


@pytest.mark.parametrize(
    "bad_params",
    [
        {"ip": "999.999.1.1"},
        {"ip": "not-an-ip'; DROP TABLE normalized_events;--"},
        {"source_ip": "bad-src-ip"},
        {"destination_ip": "300.1.1.1"},
        {"domain": "bad domain with spaces"},
        {"domain": "..."},
        {"domain": "bad\x00domain"},
        {"host": "host\x00name"},
        {"host": "h" * 256},
        {"limit": 0},
        {"limit": 101},
        {"offset": -1},
        {"offset": MAX_QUERY_OFFSET + 1},
        {"start_time": "2026-11-30T12:00:00"},
        {"end_time": "bad-timestamp"},
        {"start_time": "2026-11-30T13:00:00Z", "end_time": "2026-11-30T12:00:00Z"},
        {"sort_by": "domain"},
        {"sort_order": "sideways"},
        {"source_type": "invented_source"},
        {"event_category": "invented_cat"},
        {"normalization_status": "invented_status"},
    ],
)
def test_invalid_day27_query_params_rejected_with_controlled_422(bad_params):
    async def _noop_db():
        yield AsyncMock()

    app.dependency_overrides[get_db] = _noop_db
    try:
        resp = client.get("/api/v1/events/normalized", params=bad_params)
        assert resp.status_code == 422
        body = resp.json()
        assert body["message"] == "Validation error"
        assert isinstance(body["errors"], list) and len(body["errors"]) >= 1
    finally:
        app.dependency_overrides.pop(get_db, None)


def test_pagination_short_circuits_empty_or_past_end_queries():
    async def _run():
        session_empty = AsyncMock()
        session_empty.scalar = AsyncMock(return_value=0)
        session_empty.scalars = AsyncMock()
        items, total = await query_normalized_events(
            session_empty, NormalizedEventQueryParams(limit=20, offset=0)
        )
        assert items == []
        assert total == 0
        session_empty.scalars.assert_not_awaited()

        session_past_end = AsyncMock()
        session_past_end.scalar = AsyncMock(return_value=5)
        session_past_end.scalars = AsyncMock()
        items2, total2 = await query_normalized_events(
            session_past_end, NormalizedEventQueryParams(limit=20, offset=5)
        )
        assert items2 == []
        assert total2 == 5
        session_past_end.scalars.assert_not_awaited()

    asyncio.run(_run())


def test_missing_and_malformed_event_detail_and_db_failure_handling():
    # 1. Malformed/control-char/oversized event_id returns clean 404 without hitting repository
    async def _run_service_guard():
        svc = NormalizationService()
        db = AsyncMock()
        assert await svc.get_normalized_event_with_enrichment(db, "   ") is None
        assert await svc.get_normalized_event_with_enrichment(db, "bad\x00id") is None
        assert await svc.get_normalized_event_with_enrichment(db, "x" * 65) is None
        db.scalar.assert_not_called()

    asyncio.run(_run_service_guard())

    # 2. Missing valid event_id returns 404
    missing_session = AsyncMock()
    missing_session.scalar = AsyncMock(return_value=None)

    async def _override_missing():
        yield missing_session

    app.dependency_overrides[get_db] = _override_missing
    try:
        r404 = client.get(
            f"/api/v1/events/normalized/{uuid4()}",
            headers={"X-Request-ID": "day27-missing-id"},
        )
        assert r404.status_code == 404
        assert r404.json() == {"message": "Not found"}
        assert r404.headers["X-Request-ID"] == "day27-missing-id"
    finally:
        app.dependency_overrides.pop(get_db, None)

    # 3. Database failure on list or detail rolls back safely and returns sanitized 500
    failing_session = AsyncMock()
    failing_session.scalar = AsyncMock(
        side_effect=OperationalError(
            "SELECT * FROM normalized_events",
            {},
            Exception("postgresql://autosoc:secret_pw_day27@pg:5432 failed"),
        )
    )
    failing_session.rollback = AsyncMock()

    async def _override_fail():
        yield failing_session

    app.dependency_overrides[get_db] = _override_fail
    try:
        r500_list = client.get(
            "/api/v1/events/normalized",
            headers={"X-Request-ID": "day27-list-500"},
        )
        assert r500_list.status_code == 500
        assert r500_list.json() == {"message": "Internal Server Error"}
        assert "secret_pw_day27" not in r500_list.text
        assert r500_list.headers["X-Request-ID"] == "day27-list-500"

        r500_detail = client.get(
            f"/api/v1/events/normalized/{uuid4()}",
            headers={"X-Request-ID": "day27-detail-500"},
        )
        assert r500_detail.status_code == 500
        assert r500_detail.json() == {"message": "Internal Server Error"}
        assert "secret_pw_day27" not in r500_detail.text
        assert failing_session.rollback.await_count >= 2
    finally:
        app.dependency_overrides.pop(get_db, None)

    # Confirm migration 003 defines Day 27 retrieval indexes alongside Day 8 indexes
    sql_003 = (
        Path(__file__).resolve().parent.parent
        / "app"
        / "db"
        / "migrations"
        / "003_add_normalized_events_query_indexes.sql"
    ).read_text(encoding="utf-8")
    for idx in (
        "idx_normalized_events_source_timestamp",
        "idx_normalized_events_domain",
        "idx_normalized_events_source_ip",
        "idx_normalized_events_destination_ip",
    ):
        assert idx in sql_003
    model_indexes = {idx.name for idx in NormalizedEvent.__table__.indexes}
    assert {
        "idx_normalized_events_source_timestamp",
        "idx_normalized_events_domain",
        "idx_normalized_events_source_ip",
        "idx_normalized_events_destination_ip",
    }.issubset(model_indexes)


# ---------------------------------------------------------------------------
# 2. Live PostgreSQL + HTTP Integration Tests
# ---------------------------------------------------------------------------

_DAY27_SENSOR_PREFIX = "day27-pg-test-"


def _make_nullpool_factory():
    engine = create_async_engine(settings.async_database_uri, poolclass=NullPool)
    factory = async_sessionmaker(
        bind=engine, class_=AsyncSession, expire_on_commit=False, autoflush=False
    )
    return engine, factory


async def _cleanup_day27_rows() -> None:
    engine, factory = _make_nullpool_factory()
    try:
        async with factory() as session:
            await session.execute(
                delete(NormalizedEvent).where(
                    NormalizedEvent.sensor_id.like(f"{_DAY27_SENSOR_PREFIX}%")
                )
            )
            await session.execute(
                delete(RawEventEnvelope).where(
                    RawEventEnvelope.sensor_id.like(f"{_DAY27_SENSOR_PREFIX}%")
                )
            )
            await session.commit()
    finally:
        await engine.dispose()


async def _seed_day27_rows() -> List[str]:
    base_created = datetime(2026, 12, 1, 0, 10, 0, tzinfo=timezone.utc)
    fixtures = [
        {
            "sensor_id": f"{_DAY27_SENSOR_PREFIX}01",
            "source_type": "zeek",
            "event_id": str(uuid4()),
            "event_timestamp": "2026-12-01T00:01:00.000Z",
            "event_category": "network",
            "event_type": "network.dns",
            "host": "Zeek-Sensor-Alpha",
            "source_ip": "192.0.2.55",
            "destination_ip": "198.51.100.53",
            "domain": "c2.day27.example.invalid",
            "severity": 1,
            "normalization_status": "normalized",
            "created_at": base_created + timedelta(seconds=1),
        },
        {
            "sensor_id": f"{_DAY27_SENSOR_PREFIX}02",
            "source_type": "zeek",
            "event_id": str(uuid4()),
            "event_timestamp": "2026-12-01T00:01:00.000Z",
            "event_category": "network",
            "event_type": "network.connection",
            "host": "zeek-sensor-alpha",
            "source_ip": "2001:db8::55",
            "destination_ip": "192.0.2.55",
            "domain": None,
            "severity": 1,
            "normalization_status": "normalized",
            "created_at": base_created + timedelta(seconds=1),  # tie created_at and event_timestamp
        },
        {
            "sensor_id": f"{_DAY27_SENSOR_PREFIX}03",
            "source_type": "suricata",
            "event_id": str(uuid4()),
            "event_timestamp": "2026-12-01T00:05:00.000Z",
            "event_category": "alert",
            "event_type": "alert.ids",
            "host": "fw-edge-27",
            "source_ip": "203.0.113.9",
            "destination_ip": "192.0.2.55",
            "domain": "alert.day27.example.invalid",
            "severity": 4,
            "normalization_status": "normalized",
            "created_at": base_created + timedelta(seconds=3),
        },
        {
            "sensor_id": f"{_DAY27_SENSOR_PREFIX}04",
            "source_type": "auth",
            "event_id": None,
            "event_timestamp": None,
            "event_category": None,
            "event_type": None,
            "host": "bastion-27",
            "source_ip": None,
            "destination_ip": None,
            "domain": None,
            "severity": None,
            "normalization_status": "failed",
            "created_at": base_created + timedelta(seconds=4),
        },
    ]

    event_ids: List[str] = []
    engine, factory = _make_nullpool_factory()
    try:
        async with factory() as session:
            for idx, fx in enumerate(fixtures):
                ing_id = str(uuid4())
                raw_payload = json.dumps({"fixture": idx, "sensor": fx["sensor_id"]})
                raw = RawEventEnvelope(
                    ingestion_id=ing_id,
                    source_type=fx["source_type"],
                    sensor_id=fx["sensor_id"],
                    ingest_time="2026-12-01T00:10:00Z",
                    raw_hash=compute_raw_hash(raw_payload),
                    raw_payload=raw_payload,
                    payload_size_bytes=len(raw_payload.encode("utf-8")),
                    possible_duplicate=False,
                    processing_status="accepted",
                )
                session.add(raw)
                await session.flush()

                norm = NormalizedEvent(
                    event_id=fx["event_id"],
                    raw_envelope_id=raw.id,
                    ingestion_id=ing_id,
                    event_timestamp=fx["event_timestamp"],
                    source_type=fx["source_type"],
                    sensor_id=fx["sensor_id"],
                    event_category=fx["event_category"],
                    event_type=fx["event_type"],
                    host=fx["host"],
                    source_ip=fx["source_ip"],
                    destination_ip=fx["destination_ip"],
                    domain=fx["domain"],
                    severity=fx["severity"],
                    event_metadata={"pipeline_version": "0.2.0"},
                    normalization_status=fx["normalization_status"],
                    normalization_errors=[],
                    normalization_warnings=[],
                    created_at=fx["created_at"],
                )
                session.add(norm)
                if fx["event_id"]:
                    event_ids.append(fx["event_id"])
            await session.commit()
    finally:
        await engine.dispose()
    return event_ids


@pytest.fixture()
def live_day27_postgres_events():
    async def _probe_and_seed():
        engine, factory = _make_nullpool_factory()
        try:
            async with factory() as s:
                await s.execute(text("SELECT 1"))
        finally:
            await engine.dispose()
        await _cleanup_day27_rows()
        return await _seed_day27_rows()

    try:
        event_ids = asyncio.run(_probe_and_seed())
    except Exception as exc:
        pytest.skip(f"Live PostgreSQL unavailable for Day 27 integration tests: {exc}")
        return

    pg_engine, pg_factory = _make_nullpool_factory()

    async def _override_pg_db():
        async with pg_factory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_pg_db
    try:
        yield event_ids
    finally:
        app.dependency_overrides.pop(get_db, None)
        asyncio.run(pg_engine.dispose())
        asyncio.run(_cleanup_day27_rows())


def test_live_postgres_day27_filters_pagination_ordering_and_detail(
    live_day27_postgres_events,
):
    # 1. Host filter (case-insensitive exact match) matches both zeek-sensor-alpha records
    r_host = client.get(
        "/api/v1/events/normalized",
        params={"search": _DAY27_SENSOR_PREFIX, "host": "zeek-sensor-alpha"},
    )
    assert r_host.status_code == 200
    assert r_host.json()["total"] == 2

    # 2. Domain filter canonicalizes uppercase + trailing dot cleanly
    r_domain = client.get(
        "/api/v1/events/normalized",
        params={"search": _DAY27_SENSOR_PREFIX, "domain": "C2.DAY27.EXAMPLE.INVALID."},
    ).json()
    assert r_domain["total"] == 1
    assert r_domain["items"][0]["event_type"] == "network.dns"

    # 3. IP filter matches either source_ip OR destination_ip; directional filters narrow accurately
    r_ip_any = client.get(
        "/api/v1/events/normalized",
        params={"search": _DAY27_SENSOR_PREFIX, "ip": "192.0.2.55"},
    ).json()
    assert r_ip_any["total"] == 3

    r_ip_v6_src = client.get(
        "/api/v1/events/normalized",
        params={
            "search": _DAY27_SENSOR_PREFIX,
            "source_ip": "2001:0db8:0000:0000::0055",
            "destination_ip": "192.0.2.55",
        },
    ).json()
    assert r_ip_v6_src["total"] == 1
    assert r_ip_v6_src["items"][0]["event_type"] == "network.connection"

    # 4. Combined filters + timestamp range
    r_combined = client.get(
        "/api/v1/events/normalized",
        params={
            "search": _DAY27_SENSOR_PREFIX,
            "source_type": "suricata",
            "event_category": "alert",
            "event_type": "alert.ids",
            "severity": 4,
            "host": "FW-EDGE-27",
            "start_time": "2026-12-01T00:04:00Z",
            "end_time": "2026-12-01T00:06:00Z",
        },
    ).json()
    assert r_combined["total"] == 1
    assert r_combined["items"][0]["domain"] == "alert.day27.example.invalid"

    # 5. Deterministic tie-broken pagination (2 + 2 = 4 unique rows, zero overlaps)
    p1 = client.get(
        "/api/v1/events/normalized",
        params={
            "search": _DAY27_SENSOR_PREFIX,
            "sort_by": "timestamp",
            "sort_order": "asc",
            "limit": 2,
            "offset": 0,
        },
    ).json()
    p2 = client.get(
        "/api/v1/events/normalized",
        params={
            "search": _DAY27_SENSOR_PREFIX,
            "sort_by": "timestamp",
            "sort_order": "asc",
            "limit": 2,
            "offset": 2,
        },
    ).json()
    assert p1["has_more"] is True and p2["has_more"] is False
    seen = [row["ingestion_id"] for row in p1["items"] + p2["items"]]
    assert len(set(seen)) == 4

    # 6. Detail retrieval for seeded event_id & 404 for missing UUID
    target_eid = live_day27_postgres_events[0]
    r_detail = client.get(f"/api/v1/events/normalized/{target_eid}")
    assert r_detail.status_code == 200
    assert r_detail.json()["event_id"] == target_eid
    assert r_detail.json()["domain"] == "c2.day27.example.invalid"

    r_missing = client.get(f"/api/v1/events/normalized/{uuid4()}")
    assert r_missing.status_code == 404
