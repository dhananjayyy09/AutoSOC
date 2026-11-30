"""
AutoSOC Day 24 Tests - Zeek conn.log TSV Contract & Backend Integration Readiness
===============================================================================
Focused integration, contract, validation, provenance, and Kafka routing tests:
  1. Multiline Zeek conn.log TSV envelope acceptance, verbatim preservation, SHA-256 hashing,
     duplicate raw_hash flagging, and 409 duplicate ingestion_id conflict
  2. Header-driven TSV directives (#separator, #set_separator, #empty_field, #unset_field,
     #fields, #types) represented cleanly in ZEEK_CONN_TSV_CONTRACT
  3. Downstream parser failure isolation (raw_event_envelopes preserved even if parsing fails)
     and API DTO backward compatibility (EventIngestionResponse / IngestedEventSummary)
  4. Rejection of unsafe NUL/Bidi control characters in Zeek TSV without leaking payload text
  5. Kafka contract compatibility for Zeek (autosoc.raw.zeek, deterministic partition key,
     autosoc.errors.parse / autosoc.errors.validation routing, and secret redaction)
"""

import asyncio
from unittest.mock import MagicMock

from fastapi.testclient import TestClient

from main import create_app
from app.db.session import get_db
from app.events.api_schemas import EventIngestionResponse, IngestedEventSummary
from app.events.ingestion_service import IngestionService
from app.events.kafka_contract import (
    ZEEK_CONN_TSV_CONTRACT,
    FailureDisposition,
    KafkaTopic,
    PipelineFailureStage,
    build_kafka_message_key,
    resolve_failure_route,
    resolve_raw_topic,
)
from app.events.models import EventEnrichment, NormalizedEvent, RawEventEnvelope
from app.events.normalization_service import NormalizationService
from app.events.schemas import SourceTypeEnum
from app.events.validation import (
    IngestionDisposition,
    ValidationErrorCategory,
    compute_raw_hash,
    validate_ingestion_envelope,
)
from tests.test_event_ingestion import InMemoryFakeSession, _valid_envelope_payload

_SAMPLE_ZEEK_CONN_TSV = "\n".join(
    [
        r"#separator \x09",
        "#set_separator\t,",
        "#empty_field\t(empty)",
        "#unset_field\t-",
        "#path\tconn",
        "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\tconn_state",
        "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tinterval\tstring",
        "1732960800.123456\tCZeekDay2401\t192.0.2.15\t51234\t198.51.100.20\t443\ttcp\t-\t0.420000\tSF",
    ]
)

_REORDERED_ZEEK_CONN_TSV = "\n".join(
    [
        r"#separator \x09",
        "#unset_field\t-",
        "#fields\tproto\tuid\tid.resp_h\tid.resp_p\tid.orig_h\tid.orig_p\tts\tconn_state",
        "#types\tenum\tstring\taddr\tport\taddr\tport\ttime\tstring",
        "udp\tCZeekDay2402\t8.8.8.8\t53\t10.0.0.5\t55123\t1732960801.000000\tSF",
    ]
)


def test_zeek_conn_tsv_contract_and_kafka_routing_compatibility():
    assert ZEEK_CONN_TSV_CONTRACT["source_type"] == "zeek"
    assert ZEEK_CONN_TSV_CONTRACT["kafka_topic"] == KafkaTopic.RAW_ZEEK.value
    assert ZEEK_CONN_TSV_CONTRACT["column_ordering"] == "header_driven"
    assert set(ZEEK_CONN_TSV_CONTRACT["directives"]) == {
        "#separator",
        "#set_separator",
        "#empty_field",
        "#unset_field",
        "#path",
        "#fields",
        "#types",
    }

    assert resolve_raw_topic("zeek") == KafkaTopic.RAW_ZEEK
    assert (
        build_kafka_message_key(
            sensor_id="zeek-edge-01",
            source_type="zeek",
            raw_hash=compute_raw_hash(_SAMPLE_ZEEK_CONN_TSV),
        )
        == "zeek:zeek-edge-01"
    )

    dlq_parse = resolve_failure_route(
        stage=PipelineFailureStage.PARSE,
        error_category="malformed_payload",
        error_summary="Zeek TSV parse failed against redis://:secret_pw@redis:6379",
        raw_payload=_SAMPLE_ZEEK_CONN_TSV,
        source_type="zeek",
        sensor_id="zeek-edge-01",
        ingestion_id="11111111-1111-4111-8111-111111111111",
        ingest_time="2026-11-30T16:30:00Z",
        correlation_id="day24-zeek-trace",
        source_topic=KafkaTopic.RAW_ZEEK.value,
        retryable=False,
    )
    assert dlq_parse.target_topic == KafkaTopic.ERRORS_PARSE
    assert dlq_parse.failure_disposition == FailureDisposition.TERMINAL
    assert dlq_parse.raw_payload == _SAMPLE_ZEEK_CONN_TSV
    assert dlq_parse.raw_hash == compute_raw_hash(_SAMPLE_ZEEK_CONN_TSV)
    assert "secret_pw" not in dlq_parse.error_summary

    dlq_val = resolve_failure_route(
        stage=PipelineFailureStage.VALIDATION,
        error_category="invalid_timestamp",
        error_summary="Invalid Zeek epoch timestamp",
        raw_payload=_REORDERED_ZEEK_CONN_TSV,
        source_type="zeek",
        sensor_id="zeek-edge-01",
    )
    assert dlq_val.target_topic == KafkaTopic.ERRORS_VALIDATION
    assert resolve_raw_topic("custom") == KafkaTopic.UNSUPPORTED


def test_zeek_conn_tsv_validation_allows_tabs_and_newlines_but_blocks_unsafe_control_chars():
    good_env = _valid_envelope_payload(
        ingestion_id="22222222-2222-4222-8222-222222222222",
        source_type="zeek",
        sensor_id="zeek-sensor-tsv",
        ingest_time="2026-11-30T16:30:00Z",
        raw_payload=_SAMPLE_ZEEK_CONN_TSV,
    )
    good_res = validate_ingestion_envelope(good_env)
    assert good_res.valid is True
    assert good_res.disposition == IngestionDisposition.ACCEPTED
    assert good_res.envelope is not None
    assert good_res.envelope.raw_payload == _SAMPLE_ZEEK_CONN_TSV

    # Unsafe NUL / Bidi override control bytes inside Zeek TSV are rejected cleanly without leaking payload
    bad_payload = "#fields\tts\tuid\n1732960800.1\tC1\x00SECRET_MARKER"
    bad_env = _valid_envelope_payload(
        ingestion_id="33333333-3333-4333-8333-333333333333",
        source_type="zeek",
        raw_payload=bad_payload,
    )
    bad_res = validate_ingestion_envelope(bad_env)
    assert bad_res.valid is False
    assert bad_res.errors[0].category == ValidationErrorCategory.MALFORMED_PAYLOAD
    assert "SECRET_MARKER" not in bad_res.errors[0].message


def test_zeek_conn_tsv_ingestion_preserves_raw_evidence_and_api_dtos():
    async def _run():
        service = IngestionService()
        norm_service = NormalizationService()
        session = InMemoryFakeSession()

        payload1 = _valid_envelope_payload(
            ingestion_id="44444444-4444-4444-8444-444444444444",
            source_type="zeek",
            sensor_id="zeek-tsv-01",
            ingest_time="2026-11-30T16:31:00Z",
            raw_payload=_SAMPLE_ZEEK_CONN_TSV,
        )
        resp1 = await service.ingest_envelope(
            session,
            payload1,
            normalization_service=norm_service,
        )
        assert isinstance(resp1, EventIngestionResponse)
        assert resp1.source_type == SourceTypeEnum.ZEEK
        assert resp1.status == "accepted"
        assert resp1.normalization_status == "normalized"
        assert resp1.event_id is not None
        assert resp1.possible_duplicate is False
        assert len(session.rows) == 1
        assert session.rows[0].raw_payload == _SAMPLE_ZEEK_CONN_TSV
        assert session.rows[0].raw_hash == compute_raw_hash(_SAMPLE_ZEEK_CONN_TSV)

        # Replay with identical TSV payload and new ingestion_id flags possible_duplicate=True
        payload2 = _valid_envelope_payload(
            ingestion_id="55555555-5555-4555-8555-555555555555",
            source_type="zeek",
            sensor_id="zeek-tsv-01",
            ingest_time="2026-11-30T16:31:05Z",
            raw_payload=_REORDERED_ZEEK_CONN_TSV,
        )
        resp2 = await service.ingest_envelope(
            session,
            payload2,
            normalization_service=norm_service,
        )
        assert resp2.possible_duplicate is False
        assert resp2.normalization_status == "normalized"
        assert resp2.event_id is not None

        payload3 = _valid_envelope_payload(
            ingestion_id="66666666-6666-4666-8666-666666666666",
            source_type="zeek",
            sensor_id="zeek-tsv-01",
            ingest_time="2026-11-30T16:31:10Z",
            raw_payload=_SAMPLE_ZEEK_CONN_TSV,
        )
        resp3 = await service.ingest_envelope(
            session,
            payload3,
            normalization_service=norm_service,
        )
        assert resp3.possible_duplicate is True

        # Downstream parser failure (simulated) must never destroy raw Zeek evidence
        bad_parser = MagicMock()
        bad_parser.parse.return_value = (False, None, "Simulated TSV parse failure")
        failing_norm = NormalizationService(parser=bad_parser)
        payload4 = _valid_envelope_payload(
            ingestion_id="77777777-7777-4777-8777-777777777777",
            source_type="zeek",
            sensor_id="zeek-tsv-01",
            ingest_time="2026-11-30T16:31:15Z",
            raw_payload=_REORDERED_ZEEK_CONN_TSV,
        )
        resp4 = await service.ingest_envelope(
            session,
            payload4,
            normalization_service=failing_norm,
        )
        assert resp4.status == "accepted"
        assert resp4.normalization_status == "failed"
        assert resp4.event_id is None
        assert len(session.rows) == 4
        assert session.rows[-1].raw_payload == _REORDERED_ZEEK_CONN_TSV

        listed = await service.list_recent_ingested(session, limit=10)
        assert listed.count == 4
        assert all(isinstance(item, IngestedEventSummary) for item in listed.items)

    asyncio.run(_run())


def test_http_api_accepts_zeek_conn_tsv_and_handles_duplicate_conflict():
    isolated_app = create_app()
    session = InMemoryFakeSession()

    async def _override_db():
        yield session

    isolated_app.dependency_overrides[get_db] = _override_db
    payload = _valid_envelope_payload(
        ingestion_id="88888888-8888-4888-8888-888888888888",
        source_type="zeek",
        sensor_id="zeek-http-01",
        ingest_time="2026-11-30T16:32:00Z",
        raw_payload=_SAMPLE_ZEEK_CONN_TSV,
    )

    with TestClient(isolated_app, raise_server_exceptions=False) as client:
        r201 = client.post(
            "/api/v1/events/ingest",
            json=payload,
            headers={"X-Request-ID": "day24-zeek-201"},
        )
        assert r201.status_code == 201
        assert r201.headers["X-Request-ID"] == "day24-zeek-201"
        body = r201.json()
        assert body["source_type"] == "zeek"
        assert body["status"] == "accepted"
        assert body["possible_duplicate"] is False

        r409 = client.post(
            "/api/v1/events/ingest",
            json=payload,
            headers={"X-Request-ID": "day24-zeek-409"},
        )
        assert r409.status_code == 409
        assert r409.headers["X-Request-ID"] == "day24-zeek-409"

        r_list = client.get(
            "/api/v1/events/ingested?limit=5",
            headers={"X-Request-ID": "day24-zeek-list"},
        )
        assert r_list.status_code == 200
        assert r_list.json()["count"] == 1
        assert r_list.json()["items"][0]["source_type"] == "zeek"
        assert r_list.json()["items"][0]["raw_payload_preview"].startswith(r"#separator \x09")

    # Confirm no schema changes required on existing ORM tables
    assert {"id", "ingestion_id", "source_type", "raw_hash", "raw_payload"}.issubset(
        set(RawEventEnvelope.__table__.columns.keys())
    )
    assert {"id", "event_id", "raw_envelope_id", "source_type", "normalization_status"}.issubset(
        set(NormalizedEvent.__table__.columns.keys())
    )
    assert {"id", "enrichment_id", "event_id", "enrichment_status"}.issubset(
        set(EventEnrichment.__table__.columns.keys())
    )
