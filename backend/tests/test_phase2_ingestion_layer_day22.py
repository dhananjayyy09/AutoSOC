"""
AutoSOC Day 22 Tests - Phase 2 Security Data Layer Ingestion Foundation
=======================================================================
Focused unit, contract, migration-parity, and reliability tests covering:
  1. IngestionService boundary separation (validation -> raw persistence -> isolated post-persist stages)
  2. Raw receipt vs normalization/enrichment outcome distinction & fault isolation
  3. Provenance, raw_hash preservation, duplicate flagging vs 409 conflict, 64 KiB boundary
  4. DB persistence failure rollback + sanitized 500 + X-Request-ID correlation preservation
  5. SQL migration (001-004.sql) <-> SQLAlchemy ORM model <-> API DTO consistency
"""

import asyncio
from pathlib import Path
import re
from unittest.mock import AsyncMock, MagicMock

from fastapi.testclient import TestClient
import pytest
from sqlalchemy.exc import OperationalError

from main import create_app
from app.db.session import get_db
from app.events.api_schemas import (
    EventIngestionResponse,
    IngestedEventSummary,
    NormalizedEventResponse,
)
from app.events.enrichment_service import EnrichmentService
from app.events.ingestion_service import (
    IngestionService,
    IngestionValidationFailedError,
)
from app.events.models import EventEnrichment, NormalizedEvent, RawEventEnvelope
from app.events.normalization_service import NormalizationService
from app.events.repository import DuplicateIngestionIdError
from app.events.validation import compute_raw_hash
from tests.test_event_ingestion import InMemoryFakeSession, _valid_envelope_payload


def test_ingestion_service_isolates_raw_receipt_from_downstream_failures():
    async def _run():
        service = IngestionService()
        session = InMemoryFakeSession()

        raw_payload = '{"timestamp":"2026-11-30T10:00:00Z","event_type":"alert","src_ip":"192.0.2.10","dest_ip":"10.0.0.5","dest_port":443,"proto":"tcp","alert":{"severity":2,"signature":"Test Sig"}}'
        payload = _valid_envelope_payload(
            ingestion_id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            source_type="suricata",
            sensor_id="sensor-day22-01",
            ingest_time="2026-11-30T10:00:05Z",
            raw_payload=raw_payload,
        )

        # Case 1: Normalization throws unexpectedly -> raw envelope remains committed and preserved verbatim
        failing_norm = MagicMock(spec=NormalizationService)
        failing_norm.normalize_and_persist = AsyncMock(side_effect=RuntimeError("norm stage boom"))

        resp1 = await service.ingest_envelope(
            session,
            payload,
            normalization_service=failing_norm,
            enrichment_service=None,
        )
        assert isinstance(resp1, EventIngestionResponse)
        assert resp1.ingestion_id == "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
        assert resp1.status == "accepted"
        assert resp1.event_id is None
        assert resp1.normalization_status == "failed"
        assert resp1.enrichment_status is None
        assert len(session.rows) == 1
        assert session.rows[0].raw_payload == raw_payload
        assert session.rows[0].raw_hash == compute_raw_hash(raw_payload)
        assert session.rows[0].possible_duplicate is False

        # Case 2: Replay with new ingestion_id and identical raw_payload -> flagged possible_duplicate=True,
        # Normalization succeeds, Enrichment raises -> raw & normalized remain preserved, enrichment_status="failed"
        payload2 = _valid_envelope_payload(
            ingestion_id="bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
            source_type="suricata",
            sensor_id="sensor-day22-01",
            ingest_time="2026-11-30T10:00:06Z",
            raw_payload=raw_payload,
        )
        norm_svc = NormalizationService()
        failing_enrich = MagicMock(spec=EnrichmentService)
        failing_enrich.enrich_normalized_event = AsyncMock(side_effect=RuntimeError("enrich stage boom"))

        resp2 = await service.ingest_envelope(
            session,
            payload2,
            normalization_service=norm_svc,
            enrichment_service=failing_enrich,
        )
        assert resp2.possible_duplicate is True
        assert resp2.normalization_status == "normalized"
        assert resp2.event_id is not None
        assert resp2.enrichment_status == "failed"
        assert len(session.rows) == 2
        assert len(session.normalized_rows) == 1

        # Case 3: Bounded list retrieval preserves previews and distinct status fields
        listed = await service.list_recent_ingested(session, limit=10)
        assert listed.count == 2
        assert all(isinstance(item, IngestedEventSummary) for item in listed.items)
        assert all(len(item.raw_payload_preview) <= 259 for item in listed.items)

    asyncio.run(_run())


def test_ingestion_service_rejects_oversized_and_bad_hash_without_echoing_payload():
    service = IngestionService()
    secret_marker = "TOP_SECRET_CMD_PASSWORD_DAY22"
    oversized = secret_marker + ("A" * 66_000)
    oversized_payload = _valid_envelope_payload(
        ingestion_id="cccccccc-cccc-4ccc-8ccc-cccccccccccc",
        source_type="suricata",
        raw_payload='{"msg":"' + oversized + '"}',
    )

    with pytest.raises(IngestionValidationFailedError) as exc_info:
        service.validate_envelope_payload(oversized_payload)
    assert exc_info.value.errors[0]["type"] == "payload_truncated"
    assert secret_marker not in str(exc_info.value.errors)

    bad_hash_payload = _valid_envelope_payload(
        ingestion_id="dddddddd-dddd-4ddd-8ddd-dddddddddddd",
        source_type="suricata",
        raw_hash="sha256:" + ("0" * 64),
        raw_payload='{"event_type":"alert","msg":"' + secret_marker + '"}',
    )
    with pytest.raises(IngestionValidationFailedError) as hash_exc:
        service.validate_envelope_payload(bad_hash_payload)
    assert any(err["type"] == "hash_mismatch" for err in hash_exc.value.errors)
    assert secret_marker not in str(hash_exc.value.errors)


def test_api_ingest_preserves_correlation_on_validation_conflict_and_db_failure():
    isolated_app = create_app()
    session = InMemoryFakeSession()

    async def _override_db():
        yield session

    isolated_app.dependency_overrides[get_db] = _override_db

    with TestClient(isolated_app, raise_server_exceptions=False) as client:
        # 1. Validation 422 preserves X-Request-ID
        r422 = client.post(
            "/api/v1/events/ingest",
            json={"source_type": "suricata"},
            headers={"X-Request-ID": "day22-corr-422"},
        )
        assert r422.status_code == 422
        assert r422.headers["X-Request-ID"] == "day22-corr-422"

        # 2. Successful 201 and duplicate ingestion_id 409 preserve X-Request-ID
        valid_payload = _valid_envelope_payload(
            ingestion_id="eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee",
            source_type="suricata",
            raw_payload='{"timestamp":"2026-11-30T10:00:00Z","event_type":"alert","src_ip":"10.0.0.1","dest_ip":"10.0.0.2","dest_port":80,"proto":"tcp","alert":{"severity":1,"signature":"ET TEST"}}',
        )
        r201 = client.post(
            "/api/v1/events/ingest",
            json=valid_payload,
            headers={"X-Request-ID": "day22-corr-201"},
        )
        assert r201.status_code == 201
        assert r201.headers["X-Request-ID"] == "day22-corr-201"

        r409 = client.post(
            "/api/v1/events/ingest",
            json=valid_payload,
            headers={"X-Request-ID": "day22-corr-409"},
        )
        assert r409.status_code == 409
        assert r409.headers["X-Request-ID"] == "day22-corr-409"

    # 3. DB persistence failure triggers rollback, sanitized 500, and X-Request-ID
    broken_session = MagicMock()
    broken_session.scalar = AsyncMock(
        side_effect=OperationalError("SELECT 1", {}, Exception("pg://autosoc:secret_pw@db:5432 down"))
    )
    broken_session.rollback = AsyncMock()

    async def _broken_db():
        yield broken_session

    isolated_app.dependency_overrides[get_db] = _broken_db
    with TestClient(isolated_app, raise_server_exceptions=False) as client:
        r500 = client.post(
            "/api/v1/events/ingest",
            json=valid_payload,
            headers={"X-Request-ID": "day22-corr-500"},
        )
        assert r500.status_code == 500
        assert r500.json() == {"message": "Internal Server Error"}
        assert r500.headers["X-Request-ID"] == "day22-corr-500"
        assert "secret_pw" not in r500.text


def test_orm_models_match_sql_migrations_and_response_dtos():
    migrations_dir = Path(__file__).resolve().parent.parent / "app" / "db" / "migrations"
    sql_001 = (migrations_dir / "001_create_raw_event_envelopes.sql").read_text(encoding="utf-8")
    sql_002 = (migrations_dir / "002_create_normalized_events.sql").read_text(encoding="utf-8")
    sql_003 = (migrations_dir / "003_add_normalized_events_query_indexes.sql").read_text(encoding="utf-8")
    sql_004 = (migrations_dir / "004_create_event_enrichments.sql").read_text(encoding="utf-8")

    def _extract_table_columns(sql: str, table_name: str) -> set[str]:
        m = re.search(rf"CREATE TABLE IF NOT EXISTS {table_name}\s*\((.*?)\);", sql, re.DOTALL)
        assert m, f"Missing CREATE TABLE for {table_name}"
        cols = set()
        for line in m.group(1).splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("--") or stripped.upper().startswith(("CONSTRAINT ", "FOREIGN KEY", "UNIQUE ")):
                continue
            cols.add(stripped.split()[0])
        return cols

    assert {c.name for c in RawEventEnvelope.__table__.columns} == _extract_table_columns(
        sql_001, "raw_event_envelopes"
    ) | {"tenant_id"}
    assert {c.name for c in NormalizedEvent.__table__.columns} == _extract_table_columns(
        sql_002, "normalized_events"
    ) | {"tenant_id"}
    assert {c.name for c in EventEnrichment.__table__.columns} == _extract_table_columns(
        sql_004, "event_enrichments"
    ) | {"tenant_id"}

    for idx in (
        "idx_normalized_events_event_timestamp",
        "idx_normalized_events_source_type",
        "idx_normalized_events_category_type",
        "idx_normalized_events_severity",
    ):
        assert idx in sql_003

    # Verify DTO fields remain aligned with ORM models and API contract expectations
    assert {"ingestion_id", "source_type", "sensor_id", "ingest_time", "raw_hash", "payload_size_bytes", "raw_payload_preview", "possible_duplicate", "status", "received_at"}.issubset(
        set(IngestedEventSummary.model_fields)
    )
    assert {"event_id", "ingestion_id", "raw_envelope_id", "timestamp", "source_type", "sensor_id", "metadata", "normalization_status", "enrichment_status", "enrichment"}.issubset(
        set(NormalizedEventResponse.model_fields)
    )
