"""
AutoSOC Day 27 - Security Event Query Semantics and Data Integrity Tests
=========================================================================
Covers three distinct verification tiers:
  1. Unit tests (pure Python, no DB):
     - Source/category/type consistency across Sysmon XML, structured Sysmon JSON
       dict, Suricata EVE JSON (including mixed-case event_type), Linux sshd/PAM
       syslog, Zeek JSON, Zeek conn.log TSV, and Zeek dns.log TSV
     - Placeholder handling ('-', '(empty)', non-hex hashes) -> None (never fake strings)
     - Query contract canonicalization (host, domain, IPv4/IPv6 source_ip/destination_ip,
       case-insensitive enums, UTC timestamps) and strict rejection of unsupported filters
  2. Mocked repository / in-memory session tests:
     - Failed & contradictory normalization outcomes never leak unvalidated
       event_category, event_type, event_timestamp, or host into NormalizedEvent rows,
       and preserve ingest_time/raw_hash provenance even when partial metadata is {}
     - Custom EventNormalizerProtocol +00:00 / Z timestamps canonicalized to .sssZ
     - FastAPI /api/v1/events/normalized 422 validation on invalid host/domain/IP/time ranges
  3. Live PostgreSQL end-to-end ingestion & query integration tests:
     - Multi-source realistic security telemetry ingested through IngestionService +
       NormalizationService into PostgreSQL and queried via /api/v1/events/normalized
     - Exact IPv4/IPv6, domain, and host filtering without substring false positives
     - Combined filters, null/missing optional field isolation, identical timestamps with
       deterministic tie-breaker pagination, warnings, failed, and unsupported records
"""

import asyncio
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
from typing import Any, Dict, List
from unittest.mock import AsyncMock, patch
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import delete, text
from sqlalchemy.dialects import postgresql
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from main import app  # noqa: E402
from app.core.config import settings  # noqa: E402
from app.db.session import get_db  # noqa: E402
from app.events.ingestion_service import IngestionService  # noqa: E402
from app.events.models import EventEnrichment, NormalizedEvent, RawEventEnvelope  # noqa: E402
from app.events.normalization_service import NormalizationService  # noqa: E402
from app.events.normalizer import DeterministicEventNormalizer  # noqa: E402
from app.events.query_contract import (  # noqa: E402
    NormalizedEventQueryParams,
    NormalizedEventSortField,
    SortOrderEnum,
    validate_normalized_event_query,
)
from app.events.repository import _build_normalized_event_filters  # noqa: E402
from app.events.schemas import (  # noqa: E402
    EventCategoryEnum,
    NormalizationStatusEnum,
    SourceTypeEnum,
)
from app.events.validation import compute_raw_hash  # noqa: E402
from tests.test_normalization_foundation import InMemoryDay7Session  # noqa: E402

client = TestClient(app)
_DAY27_SENSOR_PREFIX = "day27-query-sec-"


def _make_envelope(
    source_type: str,
    raw_payload: str,
    *,
    sensor_id: str = "day27-unit-sensor",
    ingest_time: str = "2026-11-30T16:00:00.000Z",
) -> Dict[str, Any]:
    return {
        "ingestion_id": str(uuid4()),
        "source_type": source_type,
        "sensor_id": sensor_id,
        "ingest_time": ingest_time,
        "raw_hash": compute_raw_hash(raw_payload),
        "raw_payload": raw_payload,
    }


# ===========================================================================
# TIER 1: Pure Unit Tests — Event Semantics & Query Contract Integrity
# ===========================================================================


def test_unit_seven_telemetry_representations_and_placeholder_semantics() -> None:
    normalizer = DeterministicEventNormalizer()

    # 1. Sysmon XML (with unset '-' placeholders on optional fields)
    sysmon_xml = (
        "<Event><System><EventID>1</EventID><EventRecordID>9001</EventRecordID>"
        "<TimeCreated SystemTime='2026-11-30T14:00:00Z'/>"
        "<Computer>WIN-SRV01.CORP.INVALID</Computer></System>"
        "<EventData>"
        "<Data Name='User'>-</Data>"
        "<Data Name='Image'>C:\\Windows\\System32\\powershell.exe</Data>"
        "<Data Name='Hashes'>SHA256=-</Data>"
        "<Data Name='QueryName'>-</Data>"
        "</EventData></Event>"
    )
    r_sys_xml = normalizer.normalize_envelope(_make_envelope("sysmon", sysmon_xml))
    assert r_sys_xml.normalization_status == NormalizationStatusEnum.NORMALIZED
    assert r_sys_xml.event is not None
    assert r_sys_xml.event.event_category == EventCategoryEnum.PROCESS
    assert r_sys_xml.event.event_type == "process.create"
    assert r_sys_xml.event.timestamp == "2026-11-30T14:00:00.000Z"
    assert r_sys_xml.event.host == "WIN-SRV01.CORP.INVALID"
    assert r_sys_xml.event.process == "powershell.exe"
    assert r_sys_xml.event.user is None
    assert r_sys_xml.event.file_hash is None
    assert r_sys_xml.event.domain is None

    # 2. Structured Sysmon JSON dict via EventNormalizerProtocol.normalize()
    sysmon_json_parsed = {
        "source_fields": {
            "EventID": 22,
            "EventRecordID": "9002",
            "TimeCreated": "2026-11-30T19:30:00+05:30",
            "Computer": "win-dns-client",
            "EventData": {
                "User": "CORP\\Analyst",
                "Image": "C:\\Windows\\System32\\svchost.exe",
                "QueryName": "Telemetry.Corp.INVALID.",
            },
        }
    }
    sys_env = _make_envelope("sysmon", sysmon_xml)
    sys_json_norm = normalizer.normalize(sysmon_json_parsed, sys_env)
    assert sys_json_norm["event_category"] == "network"
    assert sys_json_norm["event_type"] == "network.dns"
    assert sys_json_norm["timestamp"] == "2026-11-30T14:00:00.000Z"
    assert sys_json_norm["user"] == "analyst"
    assert sys_json_norm["domain"] == "telemetry.corp.invalid"

    # 3. Suricata EVE JSON (mixed-case 'Alert' & non-hex placeholder hash)
    suricata_eve = json.dumps(
        {
            "timestamp": "2026-11-30T14:00:00.500Z",
            "event_type": "Alert",
            "host": "suricata-edge-01",
            "src_ip": "10.0.0.1",
            "dest_ip": "198.51.100.25",
            "src_port": 51515,
            "dest_port": 443,
            "proto": "TCP",
            "alert": {"severity": 1},
            "tls": {"sni": "C2.EXAMPLE.INVALID."},
            "fileinfo": {"sha256": "-"},
        }
    )
    r_suri = normalizer.normalize_envelope(_make_envelope("suricata", suricata_eve))
    assert r_suri.normalization_status == NormalizationStatusEnum.NORMALIZED
    assert r_suri.event is not None
    assert r_suri.event.event_category == EventCategoryEnum.ALERT
    assert r_suri.event.event_type == "alert.ids"
    assert r_suri.event.severity == 5
    assert r_suri.event.domain == "c2.example.invalid"
    assert r_suri.event.file_hash is None

    # 4. Linux authentication syslog (IPv6 remote host)
    auth_line = (
        "2026-11-30T14:00:00Z bastion-auth-01 sshd[3100]: "
        "Failed password for invalid user root from 2001:0db8:0000:0000:0000:0000:0000:0099 port 48000 ssh2"
    )
    r_auth = normalizer.normalize_envelope(_make_envelope("auth", auth_line))
    assert r_auth.normalization_status == NormalizationStatusEnum.NORMALIZED
    assert r_auth.event is not None
    assert r_auth.event.event_category == EventCategoryEnum.AUTH
    assert r_auth.event.event_type == "auth.failure"
    assert r_auth.event.source_ip == "2001:db8::99"
    assert r_auth.event.user == "root"

    # 5. Zeek JSON (unset _path='-' falls back to field inference; unset query='-' -> None)
    zeek_json = json.dumps(
        {
            "_path": "-",
            "ts": 1796047200.0,
            "uid": "CZeekJson27",
            "id.orig_h": "10.0.0.10",
            "id.orig_p": 52001,
            "id.resp_h": "2001:db8::53",
            "id.resp_p": 53,
            "proto": "udp",
            "query": "-",
            "sha256": "(empty)",
        }
    )
    r_zjson = normalizer.normalize_envelope(
        _make_envelope("zeek", zeek_json, sensor_id="zeek-sensor-27")
    )
    assert r_zjson.normalization_status == NormalizationStatusEnum.NORMALIZED
    assert r_zjson.event is not None
    assert r_zjson.event.event_category == EventCategoryEnum.NETWORK
    assert r_zjson.event.event_type == "network.dns"
    assert r_zjson.event.domain is None
    assert r_zjson.event.file_hash is None
    assert r_zjson.event.destination_ip == "2001:db8::53"

    # 6. Zeek conn.log TSV
    zeek_conn_tsv = (
        "#separator \\x09\n"
        "#path\tconn\n"
        "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tconn_state\n"
        "1796047200.000\tCConn27\t10.0.0.15\t54321\t198.51.100.80\t443\ttcp\ttls\tSF"
    )
    r_zconn = normalizer.normalize_envelope(_make_envelope("zeek", zeek_conn_tsv))
    assert r_zconn.normalization_status == NormalizationStatusEnum.NORMALIZED
    assert r_zconn.event is not None
    assert r_zconn.event.event_type == "network.connection"
    assert r_zconn.event.protocol is not None and r_zconn.event.protocol.value == "tls"

    # 7. Zeek dns.log TSV
    zeek_dns_tsv = (
        "#separator \\x09\n"
        "#path\tdns\n"
        "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tquery\tqtype_name\n"
        "1796047200.000\tCDns27\t10.0.0.1\t55000\t198.51.100.53\t53\tudp\tAPI.EXAMPLE.INVALID.\tAAAA"
    )
    r_zdns = normalizer.normalize_envelope(_make_envelope("zeek", zeek_dns_tsv))
    assert r_zdns.normalization_status == NormalizationStatusEnum.NORMALIZED
    assert r_zdns.event is not None
    assert r_zdns.event.event_type == "network.dns"
    assert r_zdns.event.domain == "api.example.invalid"


def test_unit_query_contract_canonicalization_and_unsupported_filter_rejection() -> None:
    params = NormalizedEventQueryParams(
        source_type="ZEEK",
        event_category="NETWORK",
        normalization_status="NORMALIZED",
        event_type="  NETWORK.DNS  ",
        host="  WIN-SRV01.CORP.INVALID  ",
        domain="  API.EXAMPLE.INVALID.  ",
        source_ip=" 10.0.0.1 ",
        destination_ip="2001:0DB8:0000:0000:0000:0000:0000:0053",
        start_time="2026-11-30T19:30:00+05:30",
        end_time="2026-11-30T15:00:00Z",
        sort_by="TIMESTAMP",
        sort_order="ASC",
    )
    assert params.source_type == SourceTypeEnum.ZEEK
    assert params.event_category == EventCategoryEnum.NETWORK
    assert params.normalization_status == NormalizationStatusEnum.NORMALIZED
    assert params.event_type == "network.dns"
    assert params.host == "WIN-SRV01.CORP.INVALID"
    assert params.domain == "api.example.invalid"
    assert params.source_ip == "10.0.0.1"
    assert params.destination_ip == "2001:db8::53"
    assert params.start_time == "2026-11-30T14:00:00.000Z"
    assert params.end_time == "2026-11-30T15:00:00.000Z"
    assert params.sort_by == NormalizedEventSortField.TIMESTAMP
    assert params.sort_order == SortOrderEnum.ASC

    # Compiled SQL uses exact bind parameters (not substring ILIKE) for host/domain/IPs
    filters = _build_normalized_event_filters(params)
    compiled = " AND ".join(
        str(f.compile(dialect=postgresql.dialect())) for f in filters
    )
    assert "lower(normalized_events.host) =" in compiled
    assert "normalized_events.domain =" in compiled
    assert "normalized_events.source_ip =" in compiled
    assert "normalized_events.destination_ip =" in compiled

    # Unsupported filter keys must be rejected by BOTH NormalizedEventQueryParams and validate_normalized_event_query
    for unsupported in (
        {"tenant_id": "org-1"},
        {"min_severity": 3},
        {"raw_payload": "secret"},
        {"source_port": 443},
    ):
        with pytest.raises((ValidationError, ValueError)):
            NormalizedEventQueryParams(**unsupported)
        res = validate_normalized_event_query(unsupported)
        assert not res.valid

    # Malformed host, domain, IP, and control-character search inputs rejected
    for invalid_kwargs in (
        {"source_ip": "999.999.999.999"},
        {"source_ip": "10.0.0.0/24"},
        {"destination_ip": "not-an-ip"},
        {"domain": "..."},
        {"domain": "-"},
        {"domain": "(empty)"},
        {"domain": "bad domain.example.com"},
        {"host": "bad\x00host"},
        {"search": "bad\x07search"},
    ):
        with pytest.raises((ValidationError, ValueError)):
            NormalizedEventQueryParams(**invalid_kwargs)


# ===========================================================================
# TIER 2: Mocked Repository / In-Memory Session Tests
# ===========================================================================


def test_mocked_failed_outcomes_do_not_leak_unvalidated_classification_fields() -> None:
    class ContradictoryNormalizer:
        def normalize(
            self, parsed_event: Dict[str, Any], ingestion_envelope: Dict[str, Any]
        ) -> Dict[str, Any]:
            return {
                "event_id": str(uuid4()),
                "ingestion_id": ingestion_envelope["ingestion_id"],
                "timestamp": "2026-11-30T14:00:00.000Z",
                "source": "suricata",
                "event_category": "alert",  # contradicts process.create
                "event_type": "process.create",
                "host": "spoofed-prod-host",
                "severity": 5,
                "raw_event": ingestion_envelope["raw_payload"],
                "metadata": {},  # empty metadata bag
            }

    class OffsetTimestampNormalizer:
        def normalize(
            self, parsed_event: Dict[str, Any], ingestion_envelope: Dict[str, Any]
        ) -> Dict[str, Any]:
            return {
                "event_id": str(uuid4()),
                "ingestion_id": ingestion_envelope["ingestion_id"],
                "timestamp": "2026-11-30T14:00:00+00:00",
                "source": "suricata",
                "event_category": "alert",
                "event_type": "alert.ids",
                "host": "  edge-fw-02  ",
                "severity": 4,
                "raw_event": ingestion_envelope["raw_payload"],
                "metadata": {},
            }

    async def _run() -> None:
        session = InMemoryDay7Session()
        raw1 = RawEventEnvelope(
            id=1,
            ingestion_id=str(uuid4()),
            source_type="suricata",
            sensor_id="sensor-mock-01",
            ingest_time="2026-11-30T14:00:05Z",
            raw_hash="sha256:" + ("1" * 64),
            raw_payload='{"timestamp":"2026-11-30T14:00:00Z","event_type":"alert"}',
            payload_size_bytes=56,
            possible_duplicate=False,
            processing_status="accepted",
            received_at=datetime.now(timezone.utc),
        )
        session.raw_rows.append(raw1)

        failed_svc = NormalizationService(normalizer=ContradictoryNormalizer())
        failed_norm = await failed_svc.normalize_and_persist(session, raw1)
        assert failed_norm.normalization_status == "failed"
        assert failed_norm.event_id is None
        assert failed_norm.event_timestamp is None
        assert failed_norm.event_category is None
        assert failed_norm.event_type is None
        assert failed_norm.host is None
        assert failed_norm.severity is None
        assert failed_norm.event_metadata["ingest_time"] == raw1.ingest_time
        assert failed_norm.event_metadata["raw_hash"] == raw1.raw_hash

        raw2 = RawEventEnvelope(
            id=2,
            ingestion_id=str(uuid4()),
            source_type="suricata",
            sensor_id="sensor-mock-02",
            ingest_time="2026-11-30T14:00:06Z",
            raw_hash="sha256:" + ("2" * 64),
            raw_payload='{"timestamp":"2026-11-30T14:00:00Z","event_type":"alert"}',
            payload_size_bytes=56,
            possible_duplicate=False,
            processing_status="accepted",
            received_at=datetime.now(timezone.utc),
        )
        session.raw_rows.append(raw2)

        ok_svc = NormalizationService(normalizer=OffsetTimestampNormalizer())
        ok_norm = await ok_svc.normalize_and_persist(session, raw2)
        assert ok_norm.normalization_status == "normalized"
        assert ok_norm.event_timestamp == "2026-11-30T14:00:00.000Z"
        assert ok_norm.host == "edge-fw-02"
        assert ok_norm.event_metadata == {}

    asyncio.run(_run())


@pytest.mark.parametrize(
    "bad_params",
    [
        {"source_ip": "999.0.0.1"},
        {"destination_ip": "10.0.0.1/16"},
        {"domain": "..."},
        {"domain": "-"},
        {"host": "bad\x00host"},
        {"start_time": "2026-11-30T15:00:00Z", "end_time": "2026-11-30T14:00:00Z"},
        {"min_severity": 2},
        {"tenant_id": "org alpha!"},
        {"raw_payload": "secret"},
        {"unsupported_filter": "value"},
    ],
)
def test_mocked_api_rejects_invalid_day27_filters_with_422(bad_params: Dict[str, Any]) -> None:
    async def _noop_db():
        yield AsyncMock()

    app.dependency_overrides[get_db] = _noop_db
    try:
        with patch(
            "app.api.v1.endpoints.events.query_normalized_events",
            new_callable=AsyncMock,
        ) as mocked_query:
            resp = client.get("/api/v1/events/normalized", params=bad_params)
        assert resp.status_code == 422
        mocked_query.assert_not_awaited()
    finally:
        app.dependency_overrides.pop(get_db, None)


def test_mocked_api_forbids_anonymous_tenant_filter_with_403() -> None:
    async def _noop_db():
        yield AsyncMock()

    app.dependency_overrides[get_db] = _noop_db
    try:
        with patch(
            "app.api.v1.endpoints.events.query_normalized_events",
            new_callable=AsyncMock,
        ) as mocked_query:
            resp = client.get("/api/v1/events/normalized", params={"tenant_id": "org-alpha"})
        assert resp.status_code == 403
        mocked_query.assert_not_awaited()
    finally:
        app.dependency_overrides.pop(get_db, None)


# ===========================================================================
# TIER 3: Live PostgreSQL End-to-End Ingestion & Query Integration Tests
# ===========================================================================


def _make_nullpool_factory():
    engine = create_async_engine(settings.async_database_uri, poolclass=NullPool)
    factory = async_sessionmaker(
        bind=engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )
    return engine, factory


async def _cleanup_day27_pg() -> None:
    engine, factory = _make_nullpool_factory()
    try:
        async with factory() as session:
            subq = (
                RawEventEnvelope.__table__.select()
                .with_only_columns(RawEventEnvelope.ingestion_id)
                .where(RawEventEnvelope.sensor_id.like(f"{_DAY27_SENSOR_PREFIX}%"))
            )
            await session.execute(
                delete(EventEnrichment).where(EventEnrichment.ingestion_id.in_(subq))
            )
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


async def _seed_day27_realistic_dataset() -> Dict[str, Any]:
    ing_svc = IngestionService()
    norm_svc = NormalizationService()
    envelopes = [
        # 1. Suricata IDS alert (10.0.0.1 -> 198.51.100.10, domain=api.evil.invalid, ts=14:00:00.000Z)
        _make_envelope(
            "suricata",
            json.dumps(
                {
                    "timestamp": "2026-11-30T14:00:00.000Z",
                    "event_type": "Alert",
                    "host": "DAY27-FW-01",
                    "src_ip": "10.0.0.1",
                    "dest_ip": "198.51.100.10",
                    "src_port": 50100,
                    "dest_port": 443,
                    "proto": "TCP",
                    "alert": {"severity": 1},
                    "tls": {"sni": "API.EVIL.INVALID."},
                }
            ),
            sensor_id=f"{_DAY27_SENSOR_PREFIX}01",
        ),
        # 2. Zeek dns.log TSV (identical ts=14:00:00.000Z, 10.0.0.10 -> 2001:db8::53, sub.api.evil.invalid)
        _make_envelope(
            "zeek",
            (
                "#separator \\x09\n"
                "#path\tdns\n"
                "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tquery\tqtype_name\n"
                "1796047200.000\tCDnsDay27\t10.0.0.10\t53010\t2001:0db8:0000:0000:0000:0000:0000:0053\t53\tudp\tsub.api.evil.invalid.\tAAAA"
            ),
            sensor_id=f"{_DAY27_SENSOR_PREFIX}02",
        ),
        # 3. Zeek conn.log TSV (identical ts=14:00:00.000Z, 10.0.0.15 -> 198.51.100.10, no domain)
        _make_envelope(
            "zeek",
            (
                "#separator \\x09\n"
                "#path\tconn\n"
                "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tconn_state\n"
                "1796047200.000\tCConnDay27\t10.0.0.15\t54015\t198.51.100.10\t443\ttcp\ttls\tSF"
            ),
            sensor_id=f"{_DAY27_SENSOR_PREFIX}03",
        ),
        # 4. Sysmon XML process.create (missing optional network/domain fields, ts=14:05:00.000Z)
        _make_envelope(
            "sysmon",
            (
                "<Event><System><EventID>1</EventID><EventRecordID>701</EventRecordID>"
                "<TimeCreated SystemTime='2026-11-30T14:05:00Z'/>"
                "<Computer>DAY27-WIN-01</Computer></System>"
                "<EventData><Data Name='User'>CORP\\bob</Data>"
                "<Data Name='Image'>C:\\Windows\\System32\\cmd.exe</Data></EventData></Event>"
            ),
            sensor_id=f"{_DAY27_SENSOR_PREFIX}04",
        ),
        # 5. Linux Auth syslog with out-of-range port -> normalized_with_warnings (ts=14:10:00.000Z)
        _make_envelope(
            "auth",
            (
                "2026-11-30T19:40:00+05:30 day27-bastion-01 sshd[900]: "
                "Failed password for invalid user admin from 10.0.0.1 port 99999 ssh2"
            ),
            sensor_id=f"{_DAY27_SENSOR_PREFIX}05",
        ),
        # 6. Zeek JSON HTTP (ts=14:15:00.000Z, host header domain=api.evil.invalid)
        _make_envelope(
            "zeek",
            json.dumps(
                {
                    "_path": "http",
                    "ts": 1796048100.0,
                    "uid": "CHttpJson27",
                    "id.orig_h": "10.0.0.1",
                    "id.orig_p": 55100,
                    "id.resp_h": "198.51.100.80",
                    "id.resp_p": 80,
                    "proto": "tcp",
                    "method": "GET",
                    "uri": "/ status",
                    "host": "api.evil.invalid",
                }
            ),
            sensor_id=f"{_DAY27_SENSOR_PREFIX}06",
        ),
        # 7. Malformed Suricata missing event_type -> normalization_status='failed'
        _make_envelope(
            "suricata",
            json.dumps({"timestamp": "2026-11-30T14:00:00.000Z", "host": "DAY27-FW-01"}),
            sensor_id=f"{_DAY27_SENSOR_PREFIX}07",
        ),
        # 8. Unsupported Zeek TSV (#path x509) -> normalization_status='unsupported'
        _make_envelope(
            "zeek",
            "#separator \\x09\n#path\tx509\n#fields\tts\tid\n1796047200.0\tFXUnsup27",
            sensor_id=f"{_DAY27_SENSOR_PREFIX}08",
        ),
    ]

    responses = []
    engine, factory = _make_nullpool_factory()
    try:
        async with factory() as session:
            for env in envelopes:
                resp = await ing_svc.ingest_envelope(
                    session, env, normalization_service=norm_svc
                )
                responses.append(resp)
    finally:
        await engine.dispose()

    return {"responses": responses}


@pytest.fixture()
def live_day27_pg():
    async def _setup():
        engine, factory = _make_nullpool_factory()
        try:
            async with factory() as session:
                await session.execute(text("SELECT 1"))
        finally:
            await engine.dispose()
        await _cleanup_day27_pg()
        return await _seed_day27_realistic_dataset()

    try:
        seeded = asyncio.run(_setup())
    except Exception as exc:
        pytest.skip(f"Live PostgreSQL unavailable for Day 27 query tests: {exc}")
        return

    pg_engine, pg_factory = _make_nullpool_factory()

    async def _override_db():
        async with pg_factory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_db
    try:
        yield seeded
    finally:
        app.dependency_overrides.pop(get_db, None)
        asyncio.run(pg_engine.dispose())
        asyncio.run(_cleanup_day27_pg())


def test_live_pg_exact_ip_domain_host_combinations_null_isolation_and_tie_pagination(
    live_day27_pg,
) -> None:
    # Total seeded for day27 prefix: 8 rows (5 normalized, 1 normalized_with_warnings, 1 failed, 1 unsupported)
    r_all = client.get(
        "/api/v1/events/normalized",
        params={"search": _DAY27_SENSOR_PREFIX, "limit": 50},
    )
    assert r_all.status_code == 200
    assert r_all.json()["total"] == 8

    # 1. Exact source_ip='10.0.0.1' MUST match ONLY 10.0.0.1 (01, 05, 06), NEVER 10.0.0.10 (02) or 10.0.0.15 (03) or NULL (04, 07, 08)
    r_src_ip = client.get(
        "/api/v1/events/normalized",
        params={"search": _DAY27_SENSOR_PREFIX, "source_ip": "10.0.0.1"},
    ).json()
    assert r_src_ip["total"] == 3
    assert {i["sensor_id"] for i in r_src_ip["items"]} == {
        f"{_DAY27_SENSOR_PREFIX}01",
        f"{_DAY27_SENSOR_PREFIX}05",
        f"{_DAY27_SENSOR_PREFIX}06",
    }

    # 2. Canonical IPv6 destination_ip filter (uncompressed uppercase query matches compressed DB value)
    r_ipv6 = client.get(
        "/api/v1/events/normalized",
        params={
            "search": _DAY27_SENSOR_PREFIX,
            "destination_ip": "2001:0DB8:0000:0000:0000:0000:0000:0053",
        },
    ).json()
    assert r_ipv6["total"] == 1
    assert r_ipv6["items"][0]["sensor_id"] == f"{_DAY27_SENSOR_PREFIX}02"
    assert r_ipv6["items"][0]["destination_ip"] == "2001:db8::53"

    # 3. Exact domain filter ('API.EVIL.INVALID.') matches ONLY 'api.evil.invalid' (01, 06), NOT 'sub.api.evil.invalid' (02) or NULL
    r_dom = client.get(
        "/api/v1/events/normalized",
        params={"search": _DAY27_SENSOR_PREFIX, "domain": "API.EVIL.INVALID."},
    ).json()
    assert r_dom["total"] == 2
    assert {i["sensor_id"] for i in r_dom["items"]} == {
        f"{_DAY27_SENSOR_PREFIX}01",
        f"{_DAY27_SENSOR_PREFIX}06",
    }

    # 4. Case-insensitive exact host filter ('day27-fw-01') matches ONLY normalized 01, NEVER failed 07 or unrelated hosts
    r_host = client.get(
        "/api/v1/events/normalized",
        params={"search": _DAY27_SENSOR_PREFIX, "host": "day27-fw-01"},
    ).json()
    assert r_host["total"] == 1
    assert r_host["items"][0]["sensor_id"] == f"{_DAY27_SENSOR_PREFIX}01"
    assert r_host["items"][0]["normalization_status"] == "normalized"

    # 5. Combined multi-dimension filter (source_type + event_category + event_type + domain)
    r_combo = client.get(
        "/api/v1/events/normalized",
        params={
            "search": _DAY27_SENSOR_PREFIX,
            "source_type": "zeek",
            "event_category": "network",
            "event_type": "network.http",
            "domain": "api.evil.invalid",
            "source_ip": "10.0.0.1",
        },
    ).json()
    assert r_combo["total"] == 1
    assert r_combo["items"][0]["sensor_id"] == f"{_DAY27_SENSOR_PREFIX}06"

    # 6. Time-range with non-UTC offset query parameters (+05:30 -> UTC) excludes NULL failed/unsupported records
    r_window = client.get(
        "/api/v1/events/normalized",
        params={
            "search": _DAY27_SENSOR_PREFIX,
            "start_time": "2026-11-30T19:34:00+05:30",  # 14:04:00.000Z
            "end_time": "2026-11-30T19:41:00+05:30",    # 14:11:00.000Z
            "sort_by": "timestamp",
            "sort_order": "asc",
        },
    ).json()
    assert r_window["total"] == 2
    assert [i["sensor_id"] for i in r_window["items"]] == [
        f"{_DAY27_SENSOR_PREFIX}04",
        f"{_DAY27_SENSOR_PREFIX}05",
    ]
    assert r_window["items"][1]["normalization_status"] == "normalized_with_warnings"

    # 7. Failed & unsupported status isolation
    r_failed = client.get(
        "/api/v1/events/normalized",
        params={"search": _DAY27_SENSOR_PREFIX, "normalization_status": "failed"},
    ).json()
    assert r_failed["total"] == 1
    assert r_failed["items"][0]["sensor_id"] == f"{_DAY27_SENSOR_PREFIX}07"
    assert r_failed["items"][0]["event_category"] is None
    assert r_failed["items"][0]["host"] is None

    r_unsup = client.get(
        "/api/v1/events/normalized",
        params={"search": _DAY27_SENSOR_PREFIX, "normalization_status": "unsupported"},
    ).json()
    assert r_unsup["total"] == 1
    assert r_unsup["items"][0]["sensor_id"] == f"{_DAY27_SENSOR_PREFIX}08"

    # 8. Deterministic pagination across identical timestamps (3 events at 14:00:00.000Z + 2 NULLs at tail)
    seen_ing_ids: List[str] = []
    for offset in (0, 2, 4, 6):
        page = client.get(
            "/api/v1/events/normalized",
            params={
                "search": _DAY27_SENSOR_PREFIX,
                "sort_by": "timestamp",
                "sort_order": "asc",
                "limit": 2,
                "offset": offset,
            },
        ).json()
        assert page["count"] == 2
        seen_ing_ids.extend(i["ingestion_id"] for i in page["items"])
    assert len(seen_ing_ids) == 8
    assert len(set(seen_ing_ids)) == 8  # zero duplicates or skipped records across pages

    # 9. Case-insensitive UUID v4 detail lookup on /api/v1/events/normalized/{event_id}
    first_event_id = r_src_ip["items"][0]["event_id"]
    det_upper = client.get(f"/api/v1/events/normalized/{first_event_id.upper()}")
    assert det_upper.status_code == 200
    assert det_upper.json()["event_id"] == first_event_id

    # 10. HTTP boundary rejects undeclared query parameters rather than ignoring them
    r_unknown = client.get(
        "/api/v1/events/normalized",
        params={"search": _DAY27_SENSOR_PREFIX, "unknown_param": "abc"},
    )
    assert r_unknown.status_code == 422
    assert r_unknown.json()["message"] == "Validation error"
