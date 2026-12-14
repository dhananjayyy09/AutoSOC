"""
AutoSOC Day 23 Tests - Kafka Routing Contracts, Auth Source Alignment & Migration Parity
=======================================================================================
Deterministic contract and parity tests verifying:
  1. Kafka raw topic & dead-letter routing contracts (`autosoc.raw.*`, `autosoc.errors.*`, `autosoc.unsupported`)
  2. Retryable vs terminal disposition semantics, provenance, correlation IDs, and secret redaction
  3. Fourth telemetry source coordination (`windows_event_log` -> `autosoc.raw.auth`, safe persistence & unsupported isolation)
  4. Schema-vs-ORM-vs-SQL migration consistency and non-destructive baseline verification
"""

import asyncio
from pathlib import Path
import re

from app.events.ingestion_service import IngestionService
from app.events.kafka_contract import (
    AUTH_SOURCE_COORDINATION_CONTRACT,
    DeadLetterEventContract,
    FailureDisposition,
    KafkaCorrelationMetadata,
    KafkaTopic,
    PipelineFailureStage,
    RawKafkaMessageContract,
    build_kafka_message_key,
    resolve_failure_route,
    resolve_raw_topic,
)
from app.events.models import EventEnrichment, NormalizedEvent, RawEventEnvelope
from app.events.normalization_service import NormalizationService
from app.events.schemas import IngestionEnvelope, SourceTypeEnum
from app.events.validation import MAX_RAW_PAYLOAD_BYTES, compute_raw_hash
from tests.test_event_ingestion import InMemoryFakeSession, _valid_envelope_payload


def test_kafka_raw_topic_and_partition_key_contracts():
    assert resolve_raw_topic(SourceTypeEnum.SYSMON) == KafkaTopic.RAW_SYSMON
    assert resolve_raw_topic(SourceTypeEnum.ZEEK) == KafkaTopic.RAW_ZEEK
    assert resolve_raw_topic(SourceTypeEnum.SURICATA) == KafkaTopic.RAW_SURICATA
    assert resolve_raw_topic(SourceTypeEnum.AUTH) == KafkaTopic.RAW_AUTH
    assert resolve_raw_topic(SourceTypeEnum.WINDOWS_EVENT_LOG) == KafkaTopic.RAW_AUTH
    assert resolve_raw_topic(SourceTypeEnum.AUDITD) == KafkaTopic.UNSUPPORTED
    assert resolve_raw_topic(SourceTypeEnum.CUSTOM) == KafkaTopic.UNSUPPORTED
    assert resolve_raw_topic(SourceTypeEnum.OSQUERY) == KafkaTopic.UNSUPPORTED
    assert resolve_raw_topic("unknown_source") == KafkaTopic.UNSUPPORTED

    key = build_kafka_message_key(
        sensor_id="bastion-01",
        source_type="auth",
        raw_hash="sha256:" + ("a" * 64),
    )
    assert key == "auth:bastion-01"

    env = IngestionEnvelope(**_valid_envelope_payload(source_type="suricata", raw_payload='{"event_type":"alert"}'))
    msg = RawKafkaMessageContract(
        topic=resolve_raw_topic(env.source_type),
        partition_key=build_kafka_message_key(
            sensor_id=env.sensor_id,
            source_type=env.source_type.value,
            raw_hash=env.raw_hash,
            ingestion_id=env.ingestion_id,
        ),
        envelope=env,
        correlation=KafkaCorrelationMetadata(
            correlation_id="day23-trace-001",
            ingestion_id=env.ingestion_id,
            source_type=env.source_type.value,
            sensor_id=env.sensor_id,
            raw_hash=env.raw_hash,
            ingest_time=env.ingest_time,
            pipeline_stage=PipelineFailureStage.INGESTION,
        ),
    )
    assert msg.topic == KafkaTopic.RAW_SURICATA
    assert msg.correlation.correlation_id == "day23-trace-001"


def test_kafka_dead_letter_routing_preserves_raw_evidence_and_redacts_secrets():
    # Terminal parse failure routes to autosoc.errors.parse and scrubs URI passwords/tokens
    parse_dlq = resolve_failure_route(
        stage=PipelineFailureStage.PARSE,
        error_category="malformed_payload",
        error_summary="XML parse failed against postgresql+asyncpg://autosoc:db_pw_secret@pg:5432 Bearer tok_xyz",
        raw_payload="<Event><Broken>",
        source_type="sysmon",
        sensor_id="win-01",
        ingestion_id="11111111-1111-4111-8111-111111111111",
        ingest_time="2026-11-30T16:00:00Z",
        correlation_id="bad\ncid",
        source_topic=KafkaTopic.RAW_SYSMON.value,
        retryable=False,
    )
    assert isinstance(parse_dlq, DeadLetterEventContract)
    assert parse_dlq.target_topic == KafkaTopic.ERRORS_PARSE
    assert parse_dlq.failure_disposition == FailureDisposition.TERMINAL
    assert parse_dlq.retryable is False
    assert parse_dlq.raw_payload == "<Event><Broken>"
    assert parse_dlq.raw_hash == compute_raw_hash("<Event><Broken>")
    assert "db_pw_secret" not in parse_dlq.error_summary
    assert "tok_xyz" not in parse_dlq.error_summary
    assert len(parse_dlq.correlation.correlation_id) == 32

    # Retryable ingestion infrastructure failure routes to autosoc.errors.ingestion with retryable=True
    ingest_dlq = resolve_failure_route(
        stage=PipelineFailureStage.INGESTION,
        error_category="dependency_connection_error",
        error_summary="Temporary storage connection outage",
        raw_payload='{"event_type":"flow"}',
        source_type="suricata",
        sensor_id="sensor-02",
        attempt=2,
        retryable=True,
    )
    assert ingest_dlq.target_topic == KafkaTopic.ERRORS_INGESTION
    assert ingest_dlq.failure_disposition == FailureDisposition.RETRYABLE
    assert ingest_dlq.retryable is True
    assert ingest_dlq.correlation.attempt == 2

    # Validation & unsupported routes map cleanly; oversized payloads mark raw_truncated=True
    oversized = "X" * (MAX_RAW_PAYLOAD_BYTES + 128)
    val_dlq = resolve_failure_route(
        stage=PipelineFailureStage.VALIDATION,
        error_category="invalid_schema_type",
        error_summary="Validation rejected envelope",
        raw_payload=oversized,
        source_type="zeek",
    )
    assert val_dlq.target_topic == KafkaTopic.ERRORS_VALIDATION
    assert val_dlq.raw_truncated is True
    assert val_dlq.payload_size_bytes == len(oversized.encode("utf-8"))

    unsup_dlq = resolve_failure_route(
        stage=PipelineFailureStage.UNSUPPORTED,
        error_category="unsupported_source_type",
        error_summary="Unsupported custom telemetry",
        raw_payload="raw line",
        source_type="custom",
    )
    assert unsup_dlq.target_topic == KafkaTopic.UNSUPPORTED

    # Auth & Windows EventLog have implemented parsers -> PARSE failures route to autosoc.errors.parse;
    # auditd remains unsupported -> PARSE stage redirects to autosoc.unsupported.
    auth_parse_dlq = resolve_failure_route(
        stage=PipelineFailureStage.PARSE,
        error_category="malformed_payload",
        error_summary="Malformed Linux sshd syslog line",
        raw_payload="bad auth line",
        source_type="auth",
        source_topic=KafkaTopic.RAW_AUTH.value,
    )
    assert auth_parse_dlq.target_topic == KafkaTopic.ERRORS_PARSE
    assert auth_parse_dlq.failure_stage == PipelineFailureStage.PARSE

    win_parse_dlq = resolve_failure_route(
        stage=PipelineFailureStage.PARSE,
        error_category="malformed_payload",
        error_summary="Malformed Windows EventLog XML",
        raw_payload="<Event/>",
        source_type="windows_event_log",
        source_topic=KafkaTopic.RAW_AUTH.value,
    )
    assert win_parse_dlq.target_topic == KafkaTopic.ERRORS_PARSE
    assert win_parse_dlq.failure_stage == PipelineFailureStage.PARSE

    auditd_parse_dlq = resolve_failure_route(
        stage=PipelineFailureStage.PARSE,
        error_category="unsupported_source_type",
        error_summary="Auditd parser not yet implemented",
        raw_payload="type=SYSCALL",
        source_type="auditd",
    )
    assert auditd_parse_dlq.target_topic == KafkaTopic.UNSUPPORTED
    assert auditd_parse_dlq.failure_stage == PipelineFailureStage.UNSUPPORTED


def test_fourth_source_auth_contract_and_safe_persistence_before_parser_rollout():
    assert AUTH_SOURCE_COORDINATION_CONTRACT["source_type"] == "auth"
    assert AUTH_SOURCE_COORDINATION_CONTRACT["parser_implemented"] is True
    assert AUTH_SOURCE_COORDINATION_CONTRACT["kafka_topic"] == KafkaTopic.RAW_AUTH.value
    assert AUTH_SOURCE_COORDINATION_CONTRACT["event_category"] == "auth"
    assert set(AUTH_SOURCE_COORDINATION_CONTRACT["event_types"]) == {
        "auth.logon",
        "auth.logoff",
        "auth.failure",
    }
    assert AUTH_SOURCE_COORDINATION_CONTRACT["planned_future_sources"] == (
        "auditd",
    )

    # Verify integrated Day 34 pipeline normalizes supported windows_event_log XML
    # while unsupported auditd preserves raw evidence with normalization_status='unsupported'.
    async def _run():
        service = IngestionService()
        norm_svc = NormalizationService()
        session = InMemoryFakeSession()
        auth_xml = (
            "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
            "<System><EventID>4625</EventID><EventRecordID>101</EventRecordID>"
            "<TimeCreated SystemTime='2026-11-30T16:00:00Z'/><Computer>DC-01</Computer></System>"
            "<EventData><Data Name='TargetUserName'>alice</Data></EventData>"
            "</Event>"
        )
        payload = _valid_envelope_payload(
            ingestion_id="99999999-9999-4999-8999-999999999999",
            source_type="windows_event_log",
            sensor_id="dc-01",
            raw_payload=auth_xml,
        )
        resp = await service.ingest_envelope(session, payload, normalization_service=norm_svc)
        assert resp.source_type == SourceTypeEnum.WINDOWS_EVENT_LOG
        assert resp.status == "accepted"
        assert resp.normalization_status in ("normalized", "normalized_with_warnings")
        assert session.rows[0].raw_payload == auth_xml

        auditd_payload = _valid_envelope_payload(
            ingestion_id="88888888-8888-4888-8888-888888888888",
            source_type="auditd",
            sensor_id="linux-audit-01",
            raw_payload="type=SYSCALL msg=audit(1732530000.0:1): arch=c000003e",
        )
        resp_auditd = await service.ingest_envelope(
            session, auditd_payload, normalization_service=norm_svc
        )
        assert resp_auditd.source_type == SourceTypeEnum.AUDITD
        assert resp_auditd.normalization_status == "unsupported"
        assert len(session.rows) == 2

    asyncio.run(_run())


def test_migration_sql_matches_orm_without_destructive_ddl():
    migrations_dir = Path(__file__).resolve().parent.parent / "app" / "db" / "migrations"
    sql_files = sorted(migrations_dir.glob("*.sql"))
    assert [p.name for p in sql_files] == [
        "001_create_raw_event_envelopes.sql",
        "002_create_normalized_events.sql",
        "003_add_normalized_events_query_indexes.sql",
        "004_create_event_enrichments.sql",
        "005_create_detections.sql",
        "006_add_detection_lifecycle.sql",
        "007_harden_detection_lifecycle_constraints.sql",
        "008_harden_normalized_events_indexes_constraints.sql",
        "009_create_detection_results.sql",
        "010_create_alerts.sql",
        "011_create_incidents.sql",
        "012_add_week7_search_and_fts_indexes.sql",
        "014_add_sch71_01_native_tenant_id_columns.sql",
    ]
    for sql_file in sql_files:
        text = sql_file.read_text(encoding="utf-8")
        assert not re.search(r"\bDROP\s+TABLE\b", text, re.IGNORECASE)
        assert not re.search(r"\bTRUNCATE\b", text, re.IGNORECASE)

    assert set(RawEventEnvelope.__table__.columns.keys()) >= {
        "id",
        "ingestion_id",
        "source_type",
        "sensor_id",
        "ingest_time",
        "raw_hash",
        "raw_payload",
        "payload_size_bytes",
        "possible_duplicate",
        "processing_status",
        "received_at",
    }
    assert {"id", "event_id", "raw_envelope_id", "ingestion_id", "normalization_status"}.issubset(
        set(NormalizedEvent.__table__.columns.keys())
    )
    assert {"id", "enrichment_id", "normalized_event_row_id", "event_id", "enrichment_status"}.issubset(
        set(EventEnrichment.__table__.columns.keys())
    )
