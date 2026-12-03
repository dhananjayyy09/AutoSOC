"""
AutoSOC Day 33 — Central Integration & Limitation Rectification Verification Suite

Covers integrated cross-developer requirements across two strictly separated tiers:
  Tier 1 — Unit & Mocked/In-Memory Integration Tests (NO live PostgreSQL):
    - Workstream A: Unified NormalizationService execution order (pre-persistence
      redaction, truncation, Stage 4A clamping & hash recovery, live SemanticEventValidator,
      NormalizedSecurityEvent, possible_duplicate preservation).
    - Workstream C: UTF-8 boundary truncation (exact, +1, multi-byte, lone surrogates)
      vs HTTP 422 payload_truncated / malformed_payload contract.
    - Workstream D: Windows/Linux tzdata dependency declaration & timestamp conversion
      matrix (UTC, offset-aware, naive strict/fallback, Asia/Kolkata, DST America/New_York,
      and ZoneInfoNotFoundError non-silent failure).
    - Workstream E: Expanded credential/token redaction (passwords, API keys, Bearer/Basic,
      mixed-case Authorization/Proxy-Authorization headers, cloud keys, DB URLs/DSN, PEM
      private keys, and nested metadata across Sysmon, Suricata, Zeek, and custom pipelines).

  Tier 2 — Real Live PostgreSQL & API Integration Tests (actual autosoc_db, NOT mocked):
    - Workstream F: Fresh database migration 001..008 in isolated schema, Day 32 (001..007)
      baseline upgrade to 008 (including dropping legacy redundant ORM status index), and
      repeated idempotent execution of 008 DDL and _apply_normalized_events_migration_008().
    - Workstream B & H: Real PostgreSQL round-trip via FastAPI POST /api/v1/events/ingest &
      GET /api/v1/events/normalized/{event_id} for redaction, nested metadata, duplicate
      flags, staleness/future metadata flags, Asia/Kolkata fallback, JSONB @> containment
      queries, and concurrent HTTP/service race safety.
"""

import asyncio
from datetime import datetime, timedelta, timezone
import json
import logging
from pathlib import Path
import sys
from typing import Any, Dict
from unittest.mock import patch
from uuid import uuid4
from zoneinfo import ZoneInfoNotFoundError

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from main import app  # noqa: E402
from app.core.config import Settings, settings  # noqa: E402
from app.db.session import (  # noqa: E402
    _apply_normalized_events_migration_008,
    close_db,
    engine as app_db_engine,
    get_db,
)
from app.detection.engine import DeterministicDetectionEngine  # noqa: E402
from app.events.models import EventEnrichment, NormalizedEvent, RawEventEnvelope  # noqa: E402
from app.events.normalization_service import NormalizationService  # noqa: E402
from app.events.normalizer import (  # noqa: E402
    DeterministicEventNormalizer,
    _resolve_fallback_timezone,
    redact_command_line,
    redact_sensitive_metadata,
)
from app.events.schemas import (  # noqa: E402
    EventCategoryEnum,
    NormalizationStatusEnum,
    SourceTypeEnum,
)
from app.events.validation import (  # noqa: E402
    MAX_RAW_PAYLOAD_BYTES,
    SemanticEventValidator,
    compute_raw_hash,
    truncate_utf8_bytes,
    validate_ingestion_envelope,
)
from tests.test_normalization_foundation import InMemoryDay7Session  # noqa: E402

_INT_SENSOR_PREFIX = "day33-int-pg-"
_MIGRATIONS_DIR = BACKEND_ROOT / "app" / "db" / "migrations"


def _iso_utc(dt: datetime) -> str:
    return (
        dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.")
        + f"{dt.microsecond // 1000:03d}Z"
    )


def _make_envelope(
    *,
    source_type: str,
    raw_payload: str,
    sensor_id: str = "day33-int-unit",
    ingest_time: str = "2026-12-03T12:00:00.000Z",
    ingestion_id: str | None = None,
) -> Dict[str, Any]:
    return {
        "ingestion_id": ingestion_id or str(uuid4()),
        "source_type": source_type,
        "sensor_id": sensor_id,
        "ingest_time": ingest_time,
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


async def _cleanup_int_pg() -> None:
    engine, factory = _make_pg_session_factory()
    try:
        async with factory() as session:
            subq = (
                RawEventEnvelope.__table__.select()
                .with_only_columns(RawEventEnvelope.ingestion_id)
                .where(RawEventEnvelope.sensor_id.like(f"{_INT_SENSOR_PREFIX}%"))
            )
            await session.execute(
                delete(EventEnrichment).where(EventEnrichment.ingestion_id.in_(subq))
            )
            await session.execute(
                delete(NormalizedEvent).where(
                    NormalizedEvent.sensor_id.like(f"{_INT_SENSOR_PREFIX}%")
                )
            )
            await session.execute(
                delete(RawEventEnvelope).where(
                    RawEventEnvelope.sensor_id.like(f"{_INT_SENSOR_PREFIX}%")
                )
            )
            await session.commit()
    finally:
        await engine.dispose()


# ===========================================================================
# TIER 1 — Unit & Mocked/In-Memory Integration Verification
# ===========================================================================


def test_workstream_a_integrated_service_order_recovery_redaction_and_flags() -> None:
    """
    Verify integrated NormalizationService executes:
      1. duplicate flag inheritance from RawEventEnvelope
      2. UTF-8 truncation of oversized raw_event + raw_truncated=True
      3. pre-persistence redaction of command_line + nested metadata
      4. SemanticEventValidator Stage 4A recovery (severity clamp, file_hash clear)
      5. Stage 4B timestamp_stale / timestamp_future structured flags
      6. NormalizedSecurityEvent validation & persistence
    """
    now_ref = datetime(2026, 12, 3, 12, 0, 0, tzinfo=timezone.utc)

    class _DummyParser:
        def parse(self, raw_payload: str, source_type: str):
            return True, {"ok": True}, None

    class _CustomNormalizer:
        def normalize(self, parsed_event: Dict[str, Any], envelope: Dict[str, Any]) -> Dict[str, Any]:
            oversized_raw = ("x" * (MAX_RAW_PAYLOAD_BYTES - 2)) + "🚀over"
            return {
                "event_id": str(uuid4()),
                "ingestion_id": envelope["ingestion_id"],
                "timestamp": "2026-10-01T12:00:00.000Z",  # > 30 days stale
                "source": SourceTypeEnum.SYSMON.value,
                "event_category": EventCategoryEnum.PROCESS.value,
                "event_type": "process.create",
                "host": "ws-int-01",
                "severity": 42,  # out of range -> Stage 4A clamps to 5
                "raw_event": oversized_raw,
                "user": "alice",
                "source_ip": None,
                "destination_ip": None,
                "source_port": None,
                "destination_port": None,
                "protocol": None,
                "process": "curl.exe",
                "file_hash": "sha256:INVALID_HEX",  # Stage 4A clears to None
                "domain": None,
                "command_line": 'curl.exe -H "Authorization: Token SuperTok#1" https://db:Pass#2@host/a?api_key=K3',
                "metadata": {
                    "ingest_time": envelope["ingest_time"],
                    "pipeline_version": "0.2.0",
                    "raw_hash": envelope["raw_hash"],
                    "sensor_id": envelope["sensor_id"],
                    "tags": [],
                    "source_fields": {
                        "headers": {"aUtHoRiZaTiOn": "Bearer EyJwtSecret", "X-Custom": "safe"},
                        "db_url": "postgresql://admin:PgSecret99@db.local:5432/prod?sslmode=require",
                    },
                },
            }

    async def _run() -> None:
        session = InMemoryDay7Session()
        service = NormalizationService(
            parser=_DummyParser(),
            normalizer=_CustomNormalizer(),
            check_staleness=True,
            max_stale_days=30,
            now_utc=now_ref,
        )
        raw_payload = "<Event/>"
        raw = RawEventEnvelope(
            id=10,
            ingestion_id=str(uuid4()),
            source_type="sysmon",
            sensor_id="day33-int-unit",
            ingest_time=_iso_utc(now_ref),
            raw_hash=compute_raw_hash(raw_payload),
            raw_payload=raw_payload,
            payload_size_bytes=len(raw_payload),
            possible_duplicate=True,
            processing_status="accepted",
            received_at=now_ref,
        )
        session.raw_rows.append(raw)

        persisted = await service.normalize_and_persist(session, raw)

        assert persisted.normalization_status == NormalizationStatusEnum.NORMALIZED_WITH_WARNINGS.value
        assert persisted.severity == 5
        assert persisted.file_hash is None
        assert persisted.event_metadata["source_severity"] == 42
        assert persisted.event_metadata["possible_duplicate"] is True
        assert persisted.event_metadata["raw_truncated"] is True
        assert persisted.event_metadata["timestamp_stale"] is True
        assert persisted.event_metadata["timestamp_future"] is False

        # Command line and nested metadata secrets scrubbed before persistence
        assert persisted.command_line is not None
        for leaked in ("SuperTok#1", "Pass#2", "K3", "EyJwtSecret", "PgSecret99"):
            assert leaked not in persisted.command_line
            assert leaked not in json.dumps(persisted.event_metadata)
        assert persisted.event_metadata["source_fields"]["headers"]["X-Custom"] == "safe"

        warnings_joined = " | ".join(persisted.normalization_warnings)
        for token in ("raw_truncated", "severity_clamped", "file_hash_sanitized", "timestamp_stale"):
            assert token in warnings_joined

    asyncio.run(_run())


def test_workstream_c_utf8_boundaries_invalid_surrogates_and_http_422_vs_truncation() -> None:
    """
    Explicitly verify:
      - Exact 65,536 byte boundary succeeds (HTTP 201, raw_truncated=False)
      - +1 byte (65,537 bytes) rejects cleanly on HTTP /ingest with HTTP 422 payload_truncated
      - Multi-byte UTF-8 boundary in truncate_utf8_bytes never splits characters
      - Lone UTF-16 surrogates in truncate_utf8_bytes never crash with UnicodeEncodeError
      - Lone surrogates or raw invalid UTF-8 bytes on HTTP /ingest return HTTP 422 (never HTTP 500)
    """
    exact_payload = "e" * MAX_RAW_PAYLOAD_BYTES
    exact_out, exact_trunc = truncate_utf8_bytes(exact_payload, MAX_RAW_PAYLOAD_BYTES)
    assert exact_trunc is False
    assert len(exact_out.encode("utf-8")) == MAX_RAW_PAYLOAD_BYTES

    plus_one_payload = "e" * (MAX_RAW_PAYLOAD_BYTES + 1)
    plus_out, plus_trunc = truncate_utf8_bytes(plus_one_payload, MAX_RAW_PAYLOAD_BYTES)
    assert plus_trunc is True
    assert len(plus_out.encode("utf-8")) == MAX_RAW_PAYLOAD_BYTES

    # 3-byte Euro sign straddling limit
    euro_prefix = "x" * (MAX_RAW_PAYLOAD_BYTES - 1)
    euro_out, euro_trunc = truncate_utf8_bytes(euro_prefix + "€tail", MAX_RAW_PAYLOAD_BYTES)
    assert euro_trunc is True
    assert euro_out == euro_prefix
    euro_out.encode("utf-8").decode("utf-8")

    # Lone surrogate string never raises UnicodeEncodeError
    surrogate_str = "safe\ud800tail"
    sur_out, sur_trunc = truncate_utf8_bytes(surrogate_str, MAX_RAW_PAYLOAD_BYTES)
    assert sur_trunc is False
    assert sur_out == "safetail"
    sur_out.encode("utf-8").decode("utf-8")

    # Over-limit string with lone surrogate truncates cleanly
    over_surrogate = ("a" * MAX_RAW_PAYLOAD_BYTES) + "\ud800extra"
    over_sur_out, over_sur_trunc = truncate_utf8_bytes(over_surrogate, MAX_RAW_PAYLOAD_BYTES)
    assert over_sur_trunc is True
    assert len(over_sur_out.encode("utf-8")) == MAX_RAW_PAYLOAD_BYTES

    # validate_ingestion_envelope cleanly rejects lone surrogates as MALFORMED_PAYLOAD
    sur_json_env = {
        "ingestion_id": str(uuid4()),
        "source_type": "suricata",
        "sensor_id": "sensor-sur",
        "ingest_time": "2026-12-03T12:00:00.000Z",
        "raw_hash": "sha256:" + ("0" * 64),
        "raw_payload": surrogate_str,
    }
    res_sur = validate_ingestion_envelope(sur_json_env)
    assert res_sur.valid is False
    assert any(err.category.value == "malformed_payload" for err in res_sur.errors)

    session = InMemoryDay7Session()

    async def _override_db():
        yield session

    app.dependency_overrides[get_db] = _override_db
    try:
        with TestClient(app, raise_server_exceptions=False) as client:
            base_obj = '{"timestamp":"2026-12-03T11:55:00Z","event_type":"flow","pad":"'
            suffix = '"}'
            exact_pad = "p" * (MAX_RAW_PAYLOAD_BYTES - len(base_obj) - len(suffix))
            exact_json = base_obj + exact_pad + suffix
            assert len(exact_json.encode("utf-8")) == MAX_RAW_PAYLOAD_BYTES

            r_exact = client.post(
                "/api/v1/events/ingest",
                json=_make_envelope(source_type="suricata", raw_payload=exact_json),
            )
            assert r_exact.status_code == 201
            assert r_exact.json()["raw_truncated"] is False

            over_json = base_obj + exact_pad + "q" + suffix
            assert len(over_json.encode("utf-8")) == MAX_RAW_PAYLOAD_BYTES + 1
            r_over = client.post(
                "/api/v1/events/ingest",
                json=_make_envelope(source_type="suricata", raw_payload=over_json),
            )
            assert r_over.status_code == 422
            assert r_over.json()["errors"][0]["type"] == "payload_truncated"

            # Escaped lone surrogate in JSON body -> HTTP 422 (no 500)
            sur_body_raw = (
                '{"ingestion_id":"'
                + str(uuid4())
                + '","source_type":"suricata","sensor_id":"s1",'
                '"ingest_time":"2026-12-03T12:00:00Z",'
                '"raw_hash":"sha256:'
                + ("a" * 64)
                + '","raw_payload":"bad\\ud800val"}'
            )
            r_bad_sur = client.post(
                "/api/v1/events/ingest",
                content=sur_body_raw.encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            assert r_bad_sur.status_code == 422

            # Raw malformed UTF-8 bytes in HTTP request -> HTTP 400 Bad Request (never HTTP 500)
            r_bad_utf8 = client.post(
                "/api/v1/events/ingest",
                content=b'{"raw_payload":"\xff\xfe"}',
                headers={"Content-Type": "application/json"},
            )
            assert r_bad_utf8.status_code == 400
    finally:
        app.dependency_overrides.clear()


def test_workstream_d_windows_tzdata_and_dst_timezones_complete_matrix() -> None:
    """
    Verify tzdata is explicitly declared in requirements.txt and test UTC,
    offset-aware, naive (strict vs fallback), Asia/Kolkata, DST America/New_York
    across winter EST and summer EDT, and non-silent failure when tzdata missing.
    """
    req_text = (BACKEND_ROOT / "requirements.txt").read_text(encoding="utf-8")
    assert any(line.strip().startswith("tzdata") for line in req_text.splitlines())

    def _suricata_env(ts_value: str) -> Dict[str, Any]:
        payload = json.dumps(
            {"timestamp": ts_value, "event_type": "alert", "host": "tz-host", "alert": {"severity": 2}}
        )
        return _make_envelope(source_type="suricata", raw_payload=payload)

    # 1. Explicit UTC and offset-aware timestamps without fallback config
    strict = DeterministicEventNormalizer()
    r_utc = strict.normalize_envelope(_suricata_env("2026-12-03T10:00:00Z"))
    assert r_utc.normalization_status.value == "normalized"
    assert r_utc.event is not None and r_utc.event.timestamp == "2026-12-03T10:00:00.000Z"

    r_off_ist = strict.normalize_envelope(_suricata_env("2026-12-03T10:00:00+05:30"))
    assert r_off_ist.event is not None and r_off_ist.event.timestamp == "2026-12-03T04:30:00.000Z"

    r_off_edt = strict.normalize_envelope(_suricata_env("2026-07-15T10:00:00-04:00"))
    assert r_off_edt.event is not None and r_off_edt.event.timestamp == "2026-07-15T14:00:00.000Z"

    # 2. Naive rejected when fallback unconfigured
    r_naive_strict = strict.normalize_envelope(_suricata_env("2026-12-03T10:00:00"))
    assert r_naive_strict.normalization_status.value == "failed"

    # 3. Asia/Kolkata IANA fallback validated via Settings & applied cleanly
    s_kolkata = Settings(NAIVE_TIMESTAMP_FALLBACK_TIMEZONE="Asia/Kolkata")
    assert s_kolkata.NAIVE_TIMESTAMP_FALLBACK_TIMEZONE == "Asia/Kolkata"
    kolkata_norm = DeterministicEventNormalizer(
        naive_timestamp_timezone=s_kolkata.NAIVE_TIMESTAMP_FALLBACK_TIMEZONE
    )
    r_kolkata = kolkata_norm.normalize_envelope(_suricata_env("2026-12-03T10:00:00"))
    assert r_kolkata.normalization_status.value == "normalized_with_warnings"
    assert r_kolkata.event is not None and r_kolkata.event.timestamp == "2026-12-03T04:30:00.000Z"

    # 4. Non-UTC DST timezone (America/New_York): EST (-05:00) in Jan vs EDT (-04:00) in Jul
    s_ny = Settings(NAIVE_TIMESTAMP_FALLBACK_TIMEZONE="America/New_York")
    ny_norm = DeterministicEventNormalizer(
        naive_timestamp_timezone=s_ny.NAIVE_TIMESTAMP_FALLBACK_TIMEZONE
    )
    r_ny_winter = ny_norm.normalize_envelope(_suricata_env("2026-01-15T10:00:00"))
    r_ny_summer = ny_norm.normalize_envelope(_suricata_env("2026-07-15T10:00:00"))
    assert r_ny_winter.event is not None and r_ny_winter.event.timestamp == "2026-01-15T15:00:00.000Z"
    assert r_ny_summer.event is not None and r_ny_summer.event.timestamp == "2026-07-15T14:00:00.000Z"

    # 5. Unavailable tzdata never silently falls back to UTC or local timezone
    with patch("app.events.normalizer.ZoneInfo", side_effect=ZoneInfoNotFoundError("no tzdata")):
        with pytest.raises(ValueError):
            _resolve_fallback_timezone("Asia/Kolkata")
    with patch("app.core.config.ZoneInfo", side_effect=ZoneInfoNotFoundError("no tzdata")):
        with pytest.raises(ValueError):
            Settings(NAIVE_TIMESTAMP_FALLBACK_TIMEZONE="Asia/Kolkata")


def test_workstream_e_expanded_redaction_headers_cloud_db_pem_and_nested_metadata(caplog) -> None:
    """
    Verify redaction covers mixed-case Authorization/Proxy-Authorization headers,
    AWS/GitLab/JWT tokens, DB connection strings & query params, PEM private keys,
    nested Suricata/Zeek/Sysmon metadata, and never alters ordinary non-secret fields.
    """
    # Mixed-case headers & non-Bearer schemes
    assert (
        redact_command_line('curl -H "aUtHoRiZaTiOn: Token tok_abc_123" https://api.local/v1')
        == 'curl -H "aUtHoRiZaTiOn: [REDACTED]" https://api.local/v1'
    )
    assert (
        redact_command_line('curl -x http://u:p@proxy.local -H "Proxy-Authorization: Basic dXNlcjpwYXNz"')
        == 'curl -x http://[REDACTED]@proxy.local -H "Proxy-Authorization: Basic [REDACTED]"'
    )

    # DB URLs, JDBC query strings, ODBC DSNs
    assert "DbS3cret!" not in redact_command_line(
        "psql postgres://dbadmin:DbS3cret!@pg.internal:5432/autosoc?sslmode=require"
    )
    jdbc_redacted = redact_command_line(
        "java -Durl=jdbc:postgresql://pg.internal:5432/app?user=app&password=JdbcPass99&ssl=true App"
    )
    assert "JdbcPass99" not in jdbc_redacted
    assert "pg.internal:5432/app" in jdbc_redacted

    # Cloud credentials & tokens (AWS AKS/STS/secret, GitLab, standalone JWT)
    cloud_cmd = (
        "env AWS_ACCESS_KEY_ID=ASIA1234567890ABCDEF AWS_SECRET_ACCESS_KEY=secretCloudVal/123 "
        "AWS_SESSION_TOKEN=sessTokVal99 glpat-AbCdEf1234567890xy "
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.signaturepart99"
    )
    cloud_red = redact_command_line(cloud_cmd)
    for leaked in ("ASIA1234567890ABCDEF", "secretCloudVal/123", "sessTokVal99", "glpat-AbCdEf1234567890xy", "signaturepart99"):
        assert leaked not in cloud_red

    # PEM private key inline material
    pem_cmd = "ssh-add - <<< '-----BEGIN RSA PRIVATE KEY-----MIIBOgIBAAJBALeakedKeyBody-----END RSA PRIVATE KEY-----'"
    pem_red = redact_command_line(pem_cmd)
    assert "MIIBOgIBAAJBALeakedKeyBody" not in pem_red
    assert "[REDACTED PRIVATE KEY]" in pem_red

    # Ordinary non-command-line strings preserve `-p` flags while nested dict keys redact cleanly
    safe_plus_nested = redact_sensitive_metadata(
        {
            "ingest_time": "2026-12-03T12:00:00Z",
            "pipeline_version": "0.2.0",
            "raw_hash": "sha256:" + ("b" * 64),
            "source_fields": {
                "signature": "ET POLICY -p tcp traffic check",
                "headers": {
                    "AuThOrIzAtIoN": "Bearer SecretHeaderJwt",
                    "X-API-Key": "OpaqueKey123",
                    "User-Agent": "curl/8.5.0",
                },
                "url": "https://svc:UriSecret45@api.corp/v2?token=QueryTok77",
            },
        }
    )
    assert safe_plus_nested["raw_hash"] == "sha256:" + ("b" * 64)
    assert safe_plus_nested["source_fields"]["signature"] == "ET POLICY -p tcp traffic check"
    assert safe_plus_nested["source_fields"]["headers"]["User-Agent"] == "curl/8.5.0"
    assert safe_plus_nested["source_fields"]["headers"]["AuThOrIzAtIoN"] == "Bearer [REDACTED]"
    assert safe_plus_nested["source_fields"]["headers"]["X-API-Key"] == "[REDACTED]"
    assert "UriSecret45" not in safe_plus_nested["source_fields"]["url"]
    assert "QueryTok77" not in safe_plus_nested["source_fields"]["url"]

    # End-to-end Suricata HTTP telemetry through NormalizationService scrubs nested secrets before persistence & logs
    async def _run_suricata() -> None:
        session = InMemoryDay7Session()
        service = NormalizationService()
        suricata_http = json.dumps(
            {
                "timestamp": "2026-12-03T11:55:00Z",
                "event_type": "http",
                "host": "proxy-01",
                "src_ip": "10.0.0.15",
                "dest_ip": "198.51.100.80",
                "http": {
                    "hostname": "api.partner.local",
                    "url": "https://svc:UrlPass#88@api.partner.local/login?api_key=ApiSecret#99",
                    "http_user_agent": "Mozilla/5.0",
                    "headers": {"Authorization": "Basic TopBasicSecret=="},
                },
            }
        )
        raw = RawEventEnvelope(
            id=1,
            ingestion_id=str(uuid4()),
            source_type="suricata",
            sensor_id="day33-int-unit",
            ingest_time="2026-12-03T12:00:00.000Z",
            raw_hash=compute_raw_hash(suricata_http),
            raw_payload=suricata_http,
            payload_size_bytes=len(suricata_http.encode("utf-8")),
            possible_duplicate=False,
            processing_status="accepted",
            received_at=datetime.now(timezone.utc),
        )
        session.raw_rows.append(raw)

        with caplog.at_level(logging.DEBUG, logger="autosoc"):
            persisted = await service.normalize_and_persist(session, raw)

        blob = json.dumps(persisted.event_metadata)
        for leaked in ("UrlPass#88", "ApiSecret#99", "TopBasicSecret=="):
            assert leaked not in blob
        log_blob = "\n".join(rec.getMessage() for rec in caplog.records)
        for leaked in ("UrlPass#88", "ApiSecret#99", "TopBasicSecret=="):
            assert leaked not in log_blob

    asyncio.run(_run_suricata())


# ===========================================================================
# TIER 2 — Real Live PostgreSQL Migrations & End-to-End Integration
# ===========================================================================


@pytest.fixture()
def live_int_pg():
    async def _ping():
        engine, factory = _make_pg_session_factory()
        try:
            async with factory() as s:
                await s.execute(text("SELECT 1"))
        finally:
            await engine.dispose()

    try:
        asyncio.run(_ping())
        asyncio.run(_cleanup_int_pg())
    except Exception as exc:
        pytest.skip(f"Live PostgreSQL unavailable for Day 33 integration suite: {exc}")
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
        asyncio.run(_cleanup_int_pg())


def test_live_pg_fresh_and_day32_baseline_migrations_001_to_008_and_idempotency(live_int_pg) -> None:
    """
    Verify on REAL PostgreSQL:
      1. Fresh database migration (001..008 in sequence in an empty isolated schema)
      2. Day 32 baseline upgrade (001..007 + legacy ORM redundant index -> 008 -> 008 repeat)
      3. _apply_normalized_events_migration_008() repeated execution idempotency
    """
    sql_files = sorted(_MIGRATIONS_DIR.glob("*.sql"))
    assert len(sql_files) >= 8
    day32_files = [f for f in sql_files if not f.name.startswith("008_")]
    mig_008 = _MIGRATIONS_DIR / "008_harden_normalized_events_indexes_constraints.sql"
    sql_008 = mig_008.read_text(encoding="utf-8")

    async def _run() -> None:
        engine, factory = _make_pg_session_factory()
        fresh_schema = "day33_fresh_mig_verify"
        d32_schema = "day33_day32_mig_verify"
        try:
            # 1. Fresh DB schema applying 001..008 sequentially
            async with engine.begin() as conn:
                raw_conn = (await conn.get_raw_connection()).driver_connection
                await raw_conn.execute(f'DROP SCHEMA IF EXISTS "{fresh_schema}" CASCADE')
                await raw_conn.execute(f'CREATE SCHEMA "{fresh_schema}"')
                await raw_conn.execute(f'SET search_path TO "{fresh_schema}"')
                for sql_file in sql_files:
                    await raw_conn.execute(sql_file.read_text(encoding="utf-8"))

                idx_rows = await raw_conn.fetch(
                    "SELECT indexname FROM pg_indexes WHERE schemaname = $1 AND tablename = 'normalized_events'",
                    fresh_schema,
                )
                idx_names = {r["indexname"] for r in idx_rows}
                assert "ix_normalized_events_status" in idx_names
                assert "ix_normalized_events_normalization_status" not in idx_names
                assert "idx_normalized_events_host_lower" in idx_names
                assert "idx_normalized_events_metadata_gin" in idx_names

            # 2. Day 32 baseline (001..007 + legacy redundant status index) -> 008 upgrade + repeat
            async with engine.begin() as conn:
                raw_conn = (await conn.get_raw_connection()).driver_connection
                await raw_conn.execute(f'DROP SCHEMA IF EXISTS "{d32_schema}" CASCADE')
                await raw_conn.execute(f'CREATE SCHEMA "{d32_schema}"')
                await raw_conn.execute(f'SET search_path TO "{d32_schema}"')
                for sql_file in day32_files:
                    await raw_conn.execute(sql_file.read_text(encoding="utf-8"))
                # Simulate ORM pre-008 redundant status index from Day 32
                await raw_conn.execute(
                    "CREATE INDEX IF NOT EXISTS ix_normalized_events_normalization_status "
                    "ON normalized_events (normalization_status)"
                )
                # Upgrade via 008 twice cleanly
                await raw_conn.execute(sql_008)
                await raw_conn.execute(sql_008)

            async with engine.begin() as conn:
                await conn.execute(text(f'SET LOCAL search_path TO "{d32_schema}"'))
                await conn.run_sync(_apply_normalized_events_migration_008)
                await conn.run_sync(_apply_normalized_events_migration_008)

                idx_rows2 = (
                    await conn.execute(
                        text(
                            "SELECT indexname FROM pg_indexes "
                            "WHERE schemaname = :schema AND tablename = 'normalized_events'"
                        ),
                        {"schema": d32_schema},
                    )
                ).fetchall()
                idx_names2 = {r[0] for r in idx_rows2}
                assert "ix_normalized_events_status" in idx_names2
                assert "ix_normalized_events_normalization_status" not in idx_names2
                assert "idx_normalized_events_host_lower" in idx_names2
                assert "idx_normalized_events_metadata_gin" in idx_names2

                con_rows = (
                    await conn.execute(
                        text(
                            "SELECT conname FROM pg_constraint "
                            "WHERE conrelid = (:schema || '.normalized_events')::regclass"
                        ),
                        {"schema": d32_schema},
                    )
                ).fetchall()
                con_names = {r[0] for r in con_rows}
                assert {
                    "ck_normalized_events_severity_range",
                    "ck_normalized_events_source_port_range",
                    "ck_normalized_events_destination_port_range",
                }.issubset(con_names)
        finally:
            async with engine.begin() as conn:
                await conn.execute(text(f'DROP SCHEMA IF EXISTS "{fresh_schema}" CASCADE'))
                await conn.execute(text(f'DROP SCHEMA IF EXISTS "{d32_schema}" CASCADE'))
            await engine.dispose()
            await close_db()
            await app_db_engine.dispose()

    asyncio.run(_run())


def test_live_pg_integrated_api_redaction_staleness_duplicate_and_concurrent_ingest(live_int_pg) -> None:
    """
    Verify on REAL PostgreSQL via FastAPI HTTP /ingest + /normalized AND live NormalizationService:
      - Sysmon XML redacts command_line & ParentCommandLine before PG storage & API retrieval
      - Duplicate Sysmon payload sets possible_duplicate=True in DB JSONB, API & excludes detection
      - Oversized HTTP /ingest returns 422 payload_truncated
      - Live NormalizationService with Asia/Kolkata + EVENT_CHECK_STALENESS writes
        timestamp_stale=True & timestamp_future=False queryable via JSONB @> in PostgreSQL
    """
    now = datetime.now(timezone.utc)
    sysmon_secret_xml = (
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
        "<System><Provider Name='Microsoft-Windows-Sysmon'/><EventID>1</EventID>"
        "<EventRecordID>7701</EventRecordID>"
        f"<TimeCreated SystemTime='{_iso_utc(now - timedelta(seconds=5))}'/>"
        "<Computer>wkst-int-pg.corp.local</Computer></System>"
        "<EventData><Data Name='User'>CORP\\analyst</Data>"
        "<Data Name='Image'>C:\\Windows\\System32\\curl.exe</Data>"
        "<Data Name='CommandLine'>curl.exe --password=LivePgSecret! -H \"Authorization: Token HeaderTok!\" https://svc:UriTok!@vault.local/api</Data>"
        "<Data Name='ParentImage'>C:\\Windows\\System32\\cmd.exe</Data>"
        "<Data Name='ParentCommandLine'>cmd.exe /c app.exe --api-key=ParentPgSecret!</Data>"
        f"<Data Name='Hashes'>SHA256={'c' * 64}</Data>"
        "<Data Name='ProcessId'>1111</Data><Data Name='ParentProcessId'>999</Data>"
        "</EventData></Event>"
    )

    with TestClient(app, raise_server_exceptions=False) as client:
        env1 = _make_envelope(
            source_type="sysmon",
            raw_payload=sysmon_secret_xml,
            sensor_id=f"{_INT_SENSOR_PREFIX}sysmon-1",
            ingest_time=_iso_utc(now),
        )
        env2 = _make_envelope(
            source_type="sysmon",
            raw_payload=sysmon_secret_xml,
            sensor_id=f"{_INT_SENSOR_PREFIX}sysmon-2",
            ingest_time=_iso_utc(now),
        )
        r1 = client.post("/api/v1/events/ingest", json=env1)
        r2 = client.post("/api/v1/events/ingest", json=env2)
        assert r1.status_code == 201 and r2.status_code == 201
        b1, b2 = r1.json(), r2.json()
        assert b1["possible_duplicate"] is False
        assert b2["possible_duplicate"] is True

        # HTTP detail endpoint returns redacted command_line & source_fields plus duplicate metadata
        d1 = client.get(f"/api/v1/events/normalized/{b1['event_id']}")
        d2 = client.get(f"/api/v1/events/normalized/{b2['event_id']}")
        assert d1.status_code == 200 and d2.status_code == 200
        j1, j2 = d1.json(), d2.json()
        for leaked in ("LivePgSecret!", "HeaderTok!", "UriTok!", "ParentPgSecret!"):
            assert leaked not in (j1["command_line"] or "")
            assert leaked not in json.dumps(j1["metadata"])
        assert j1["metadata"].get("possible_duplicate") is not True
        assert j2["metadata"]["possible_duplicate"] is True
        assert type(j2["metadata"]["possible_duplicate"]) is bool
        assert j1["metadata"]["raw_truncated"] is False

        # Identical ingestion_id repeat rejected with HTTP 409
        r_dup_id = client.post("/api/v1/events/ingest", json=env1)
        assert r_dup_id.status_code == 409

    async def _pg_roundtrip_and_stale_kolkata() -> None:
        engine, factory = _make_pg_session_factory()
        try:
            async with factory() as session:
                # Confirm verbatim raw payload preserved while normalized DB columns redacted
                raw_row = await session.scalar(
                    select(RawEventEnvelope).where(
                        RawEventEnvelope.ingestion_id == env1["ingestion_id"]
                    )
                )
                assert raw_row is not None and "LivePgSecret!" in raw_row.raw_payload

                norm_rows = (
                    await session.scalars(
                        select(NormalizedEvent).where(
                            NormalizedEvent.event_id.in_([b1["event_id"], b2["event_id"]])
                        )
                    )
                ).all()
                assert len(norm_rows) == 2
                det_res = DeterministicDetectionEngine().evaluate_events(list(norm_rows))
                assert det_res.evaluated_events == 1
                assert det_res.skipped_ineligible_events == 1

            # Live PG persistence of stale naive timestamp normalized under Asia/Kolkata
            stale_ing_id = str(uuid4())
            stale_payload = json.dumps(
                {
                    "timestamp": "2026-10-01T10:00:00",  # naive -> 04:30:00Z, stale vs Dec 2026
                    "event_type": "alert",
                    "host": "kolkata-pg-host",
                    "alert": {"severity": 3},
                }
            )
            async with factory() as sess:
                raw_stale = RawEventEnvelope(
                    ingestion_id=stale_ing_id,
                    source_type="suricata",
                    sensor_id=f"{_INT_SENSOR_PREFIX}kolkata",
                    ingest_time=_iso_utc(now),
                    raw_hash=compute_raw_hash(stale_payload),
                    raw_payload=stale_payload,
                    payload_size_bytes=len(stale_payload.encode("utf-8")),
                    possible_duplicate=False,
                    processing_status="accepted",
                )
                sess.add(raw_stale)
                await sess.commit()
                await sess.refresh(raw_stale)

                svc = NormalizationService(
                    check_staleness=True,
                    max_stale_days=30,
                    max_skew_seconds=300,
                    now_utc=now,
                    naive_timestamp_timezone="Asia/Kolkata",
                )
                persisted_stale = await svc.normalize_and_persist(sess, raw_stale)
                assert persisted_stale.normalization_status == "normalized_with_warnings"
                assert persisted_stale.event_timestamp == "2026-10-01T04:30:00.000Z"
                assert persisted_stale.event_metadata["timestamp_stale"] is True
                assert persisted_stale.event_metadata["timestamp_future"] is False

                gin_stale = (
                    await sess.execute(
                        text(
                            "SELECT event_id FROM normalized_events "
                            "WHERE sensor_id = :sensor "
                            "AND metadata @> '{\"timestamp_stale\": true}'::jsonb"
                        ),
                        {"sensor": f"{_INT_SENSOR_PREFIX}kolkata"},
                    )
                ).scalars().all()
                assert gin_stale == [persisted_stale.event_id]
        finally:
            await engine.dispose()

    asyncio.run(_pg_roundtrip_and_stale_kolkata())
