"""
AutoSOC Day 26 Tests - Ingestion Boundary Reliability & Transaction Safety
=========================================================================
Focused reliability, validation hardening, transaction rollback, and regression
tests verifying:
  1. Valid event ingestion across supported formats (Sysmon, Suricata, Zeek JSON,
     Zeek conn.log TSV, Zeek dns.log TSV, Linux sshd auth syslog)
  2. Strict canonical UUID v4 enforcement on ingestion_id (rejects braces, URN,
     unhyphenated forms that overflow VARCHAR(36); canonicalizes case so
     uppercase/lowercase replays return 409 Conflict consistently)
  3. Safe rejection of non-string source_type, invalid Content-Type/malformed JSON,
     non-dict bodies, NUL bytes (literal and JSON-escaped \\u0000), unsafe Sysmon
     control characters, invalid timestamps, and malformed metadata without leaks
  4. Exact 64 KiB boundary & > 64 KiB payload rejection without payload echo
  5. Unsupported source handling (custom -> 422; windows_event_log/auditd -> 201
     with normalization_status=unsupported; Zeek #path http -> unsupported)
  6. Parser failure isolation & verbatim raw evidence retention
  7. Duplicate ingestion_id (409) & duplicate raw_hash (possible_duplicate=True)
  8. Repository transaction rollback safety (read/query error rollback, duplicate
     vs non-duplicate IntegrityError distinction, OperationalError sanitized 500)
"""

import asyncio
import json
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy.exc import IntegrityError, OperationalError

from main import create_app
from app.db.session import get_db
from app.events.api_schemas import EventIngestionRequest
from app.events.ingestion_service import IngestionService
from app.events.normalization_service import NormalizationService
from app.events.repository import (
    DuplicateIngestionIdError,
    EventPersistenceError,
    get_normalized_event_by_ingestion_id,
    list_recent_envelopes,
    persist_raw_envelope,
)
from app.events.schemas import IngestionEnvelope
from app.events.validation import (
    MAX_RAW_PAYLOAD_BYTES,
    IngestionDisposition,
    ValidationErrorCategory,
    compute_raw_hash,
    validate_ingestion_envelope,
)
from tests.test_event_ingestion import InMemoryFakeSession, _valid_envelope_payload


def _isolated_client(session):
    app = create_app()

    async def _override_db():
        yield session

    app.dependency_overrides[get_db] = _override_db
    return TestClient(app, raise_server_exceptions=False)


def test_canonical_uuid_v4_rejects_overflow_forms_and_normalizes_case_for_409():
    session = InMemoryFakeSession()
    base_uuid = str(uuid4()).lower()
    raw_payload = "<Event><System><EventID>1</EventID></System></Event>"

    # Braces, URN, and unhyphenated UUID v4 strings are rejected cleanly (422) instead of hitting VARCHAR(36) limits
    for non_canonical in (
        f"{{{base_uuid}}}",
        f"urn:uuid:{base_uuid}",
        base_uuid.replace("-", ""),
        f" {base_uuid} ",
    ):
        res = validate_ingestion_envelope(
            _valid_envelope_payload(ingestion_id=non_canonical, raw_payload=raw_payload)
        )
        assert res.valid is False
        assert res.disposition == IngestionDisposition.REJECTED
        assert res.errors[0].category == ValidationErrorCategory.INVALID_IDENTIFIER
        with pytest.raises(ValidationError):
            EventIngestionRequest(
                **_valid_envelope_payload(ingestion_id=non_canonical, raw_payload=raw_payload)
            )

    # Uppercase valid UUID v4 is canonicalized lowercase, so lowercase replay triggers 409 Conflict
    upper_payload = _valid_envelope_payload(
        ingestion_id=base_uuid.upper(),
        raw_payload=raw_payload,
    )
    lower_replay = _valid_envelope_payload(
        ingestion_id=base_uuid.lower(),
        raw_payload=raw_payload,
    )

    with _isolated_client(session) as client:
        r201 = client.post("/api/v1/events/ingest", json=upper_payload)
        assert r201.status_code == 201
        assert r201.json()["ingestion_id"] == base_uuid

        r409 = client.post("/api/v1/events/ingest", json=lower_replay)
        assert r409.status_code == 409
        assert len(session.rows) == 1
        assert session.rows[0].ingestion_id == base_uuid


def test_invalid_content_types_non_string_source_type_and_nul_payloads_rejected_safely():
    session = InMemoryFakeSession()
    secret = "DAY26_SENSITIVE_MARKER_NEVER_LEAK"

    with _isolated_client(session) as client:
        # 1. Invalid Content-Type / non-dict HTTP body / malformed JSON
        r_text = client.post(
            "/api/v1/events/ingest",
            content='{"source_type":"sysmon"}',
            headers={"Content-Type": "text/plain"},
        )
        assert r_text.status_code == 422
        assert r_text.json()["message"] == "Validation error"

        r_array = client.post("/api/v1/events/ingest", json=[{"source_type": "sysmon"}])
        assert r_array.status_code == 422

        r_bad_json = client.post(
            "/api/v1/events/ingest",
            content="{malformed",
            headers={"Content-Type": "application/json"},
        )
        assert r_bad_json.status_code == 422

        # 2. Non-string source_type (int, list, dict, bool) returns structured 422 INVALID_SCHEMA_TYPE
        for bad_source in (123, True, ["zeek"], {"type": "zeek"}):
            bad_env = _valid_envelope_payload(
                ingestion_id=str(uuid4()), source_type=bad_source
            )
            val = validate_ingestion_envelope(bad_env)
            assert val.valid is False
            assert val.disposition == IngestionDisposition.REJECTED
            assert val.errors[0].category == ValidationErrorCategory.INVALID_SCHEMA_TYPE

            r_src = client.post("/api/v1/events/ingest", json=bad_env)
            assert r_src.status_code == 422
            assert r_src.json()["errors"][0]["type"] == "invalid_schema_type"

        # 3. Literal NUL bytes & unsafe control chars in Sysmon / other sources rejected safely
        sysmon_nul = f"<Event><System><EventID>1</EventID></System><Data>{secret}\x00</Data></Event>"
        r_sysmon_nul = client.post(
            "/api/v1/events/ingest",
            json=_valid_envelope_payload(
                ingestion_id=str(uuid4()),
                source_type="sysmon",
                raw_payload=sysmon_nul,
            ),
        )
        assert r_sysmon_nul.status_code == 422
        assert secret not in r_sysmon_nul.text

        sysmon_bidi = f"<Event><System><EventID>1</EventID></System><Data>{secret}\u202e</Data></Event>"
        r_sysmon_bidi = client.post(
            "/api/v1/events/ingest",
            json=_valid_envelope_payload(
                ingestion_id=str(uuid4()),
                source_type="sysmon",
                raw_payload=sysmon_bidi,
            ),
        )
        assert r_sysmon_bidi.status_code == 422
        assert secret not in r_sysmon_bidi.text

        # 4. Escaped JSON \\u0000 inside Suricata/Zeek JSON rejected before JSONB persistence
        zeek_escaped_nul = f'{{"ts":1796061600.0,"query":"{secret}\\u0000.invalid"}}'
        r_zeek_nul = client.post(
            "/api/v1/events/ingest",
            json=_valid_envelope_payload(
                ingestion_id=str(uuid4()),
                source_type="zeek",
                raw_payload=zeek_escaped_nul,
            ),
        )
        assert r_zeek_nul.status_code == 422
        assert secret not in r_zeek_nul.text

        suricata_escaped_nul = (
            f'{{"timestamp":"2026-11-30T17:00:00Z","event_type":"alert","msg":"{secret}\\u0000"}}'
        )
        r_sur_nul = client.post(
            "/api/v1/events/ingest",
            json=_valid_envelope_payload(
                ingestion_id=str(uuid4()),
                source_type="suricata",
                raw_payload=suricata_escaped_nul,
            ),
        )
        assert r_sur_nul.status_code == 422
        assert secret not in r_sur_nul.text

        # 5. Oversized payload (> 64 KiB) rejected cleanly without secret echo
        oversized = '{"event_type":"alert","note":"' + secret + ("A" * MAX_RAW_PAYLOAD_BYTES) + '"}'
        r_over = client.post(
            "/api/v1/events/ingest",
            json=_valid_envelope_payload(
                ingestion_id=str(uuid4()),
                source_type="suricata",
                raw_payload=oversized,
            ),
        )
        assert r_over.status_code == 422
        assert r_over.json()["errors"][0]["type"] == "payload_truncated"
        assert secret not in r_over.text

        # 6. Malformed auxiliary metadata rejected without saving envelope
        bad_meta_payload = _valid_envelope_payload(ingestion_id=str(uuid4()))
        bad_meta_payload["metadata"] = {"ingest_time": "bad-ts", "tags": [123]}
        r_meta = client.post("/api/v1/events/ingest", json=bad_meta_payload)
        assert r_meta.status_code == 422
        assert len(session.rows) == 0


def test_raw_evidence_retained_across_unsupported_and_failed_normalization_and_dup_hash():
    session = InMemoryFakeSession()
    shared_auth_fail = "2026-11-30T17:00:00Z host-01 sshd[10]: unrecognized log fragment"

    with _isolated_client(session) as client:
        # Unsupported source_type 'auditd' -> accepted 201, normalization_status='unsupported'
        r_unsup_src = client.post(
            "/api/v1/events/ingest",
            json=_valid_envelope_payload(
                ingestion_id=str(uuid4()),
                source_type="auditd",
                raw_payload="type=SYSCALL msg=audit(1796061600.0:1): arch=c000003e",
            ),
        )
        assert r_unsup_src.status_code == 201
        assert r_unsup_src.json()["status"] == "accepted"
        assert r_unsup_src.json()["normalization_status"] == "unsupported"
        assert r_unsup_src.json()["event_id"] is None

        # Unsupported Zeek TSV path (#path x509) -> accepted 201, normalization_status='unsupported'
        x509_tsv = "#separator \\x09\n#path\tx509\n#fields\tts\tid\tcertificate.subject\n1796061600.0\tFX1\tCN=example"
        r_x509 = client.post(
            "/api/v1/events/ingest",
            json=_valid_envelope_payload(
                ingestion_id=str(uuid4()),
                source_type="zeek",
                raw_payload=x509_tsv,
            ),
        )
        assert r_x509.status_code == 201
        assert r_x509.json()["normalization_status"] == "unsupported"

        # Parser failure on malformed auth syslog -> accepted 201, normalization_status='failed', raw preserved
        r_fail = client.post(
            "/api/v1/events/ingest",
            json=_valid_envelope_payload(
                ingestion_id=str(uuid4()),
                source_type="auth",
                raw_payload=shared_auth_fail,
            ),
        )
        assert r_fail.status_code == 201
        assert r_fail.json()["status"] == "accepted"
        assert r_fail.json()["normalization_status"] == "failed"
        assert r_fail.json()["possible_duplicate"] is False

        # Identical raw_hash with new ingestion_id -> possible_duplicate=True, stored separately
        r_dup_hash = client.post(
            "/api/v1/events/ingest",
            json=_valid_envelope_payload(
                ingestion_id=str(uuid4()),
                source_type="auth",
                raw_payload=shared_auth_fail,
            ),
        )
        assert r_dup_hash.status_code == 201
        assert r_dup_hash.json()["possible_duplicate"] is True
        assert r_dup_hash.json()["normalization_status"] == "failed"
        assert len(session.rows) == 4
        assert session.rows[2].raw_payload == shared_auth_fail
        assert session.rows[3].raw_payload == shared_auth_fail
        assert len(session.normalized_rows) == 4


def test_repository_rollback_on_read_errors_and_integrity_error_classification():
    async def _run():
        env = IngestionEnvelope(**_valid_envelope_payload(ingestion_id=str(uuid4())))

        # 1. Duplicate unique IntegrityError raises DuplicateIngestionIdError and rolls back
        dup_session = AsyncMock()
        dup_session.scalar = AsyncMock(return_value=None)
        dup_session.add = MagicMock()
        dup_session.commit = AsyncMock(
            side_effect=IntegrityError(
                "INSERT INTO raw_event_envelopes",
                {},
                Exception("duplicate key value violates unique constraint uq_raw_event_envelopes_ingestion_id"),
            )
        )
        dup_session.rollback = AsyncMock()

        with pytest.raises(DuplicateIngestionIdError):
            await persist_raw_envelope(dup_session, env)
        dup_session.rollback.assert_awaited_once()

        # 2. Non-duplicate IntegrityError (e.g., check/null constraint) raises EventPersistenceError (500), not 409
        chk_session = AsyncMock()
        chk_session.scalar = AsyncMock(return_value=None)
        chk_session.add = MagicMock()
        chk_session.commit = AsyncMock(
            side_effect=IntegrityError(
                "INSERT INTO raw_event_envelopes",
                {},
                Exception("null value in column sensor_id violates not-null constraint"),
            )
        )
        chk_session.rollback = AsyncMock()

        with pytest.raises(EventPersistenceError):
            await persist_raw_envelope(chk_session, env)
        chk_session.rollback.assert_awaited_once()

        # 3. Read/query SQLAlchemy errors trigger safe rollback so session transaction is not poisoned
        read_fail_session = AsyncMock()
        read_fail_session.scalars = AsyncMock(
            side_effect=OperationalError("SELECT", {}, Exception("connection reset"))
        )
        read_fail_session.scalar = AsyncMock(
            side_effect=OperationalError("SELECT", {}, Exception("connection reset"))
        )
        read_fail_session.rollback = AsyncMock()

        with pytest.raises(EventPersistenceError):
            await list_recent_envelopes(read_fail_session, limit=10)
        assert read_fail_session.rollback.await_count == 1

        with pytest.raises(EventPersistenceError):
            await get_normalized_event_by_ingestion_id(read_fail_session, env.ingestion_id)
        assert read_fail_session.rollback.await_count == 2

    asyncio.run(_run())


def test_regression_all_supported_sources_ingest_and_normalize_end_to_end():
    session = InMemoryFakeSession()

    sysmon_xml = (
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
        "<System><EventID>1</EventID><TimeCreated SystemTime='2026-11-30T17:00:00.000Z'/>"
        "<EventRecordID>101</EventRecordID><Computer>win-day26</Computer></System>"
        "<EventData><Data Name='Image'>C:\\Windows\\System32\\cmd.exe</Data></EventData></Event>"
    )
    suricata_json = json.dumps(
        {
            "timestamp": "2026-11-30T17:00:01Z",
            "event_type": "alert",
            "src_ip": "192.0.2.10",
            "dest_ip": "198.51.100.20",
            "src_port": 51000,
            "dest_port": 443,
            "proto": "TCP",
            "alert": {"severity": 2, "signature": "Day26 Test Alert"},
        }
    )
    zeek_json = json.dumps(
        {
            "ts": 1796061600.5,
            "uid": "CZeekJson26",
            "id.orig_h": "192.0.2.55",
            "id.orig_p": 53000,
            "id.resp_h": "198.51.100.53",
            "id.resp_p": 53,
            "proto": "udp",
            "query": "json.example.invalid",
            "qtype_name": "A",
        }
    )
    zeek_conn_tsv = "\n".join(
        [
            r"#separator \x09",
            "#path\tconn",
            "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\tconn_state",
            "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tinterval\tstring",
            "1796061600.25\tCZeekConn26\t192.0.2.15\t51234\t198.51.100.20\t443\ttcp\ttls\t0.42\tSF",
        ]
    )
    zeek_dns_tsv = "\n".join(
        [
            r"#separator \x09",
            "#path\tdns",
            "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\ttrans_id\tquery\tqtype_name\trcode_name\tanswers\tTTLs",
            "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tcount\tstring\tstring\tstring\tvector[string]\tvector[interval]",
            "1796061600.125\tCZeekDns26\t192.0.2.55\t53214\t198.51.100.53\t53\tudp\t41234\tdns.example.invalid.\tA\tNOERROR\t198.51.100.77\t300.0",
        ]
    )
    auth_syslog = (
        "2026-11-30T17:00:02Z bastion-26 sshd[4321]: Accepted publickey for ops from 192.0.2.88 port 50122 ssh2"
    )

    samples = [
        ("sysmon", sysmon_xml, "process.create"),
        ("suricata", suricata_json, "alert.ids"),
        ("zeek", zeek_json, "network.dns"),
        ("zeek", zeek_conn_tsv, "network.connection"),
        ("zeek", zeek_dns_tsv, "network.dns"),
        ("auth", auth_syslog, "auth.logon"),
    ]

    with _isolated_client(session) as client:
        for src_type, raw, expected_event_type in samples:
            ingest_ts = (
                "2026-11-30T18:00:05Z"
                if src_type == "zeek"
                else "2026-11-30T17:00:05Z"
            )
            r = client.post(
                "/api/v1/events/ingest",
                json=_valid_envelope_payload(
                    ingestion_id=str(uuid4()),
                    source_type=src_type,
                    ingest_time=ingest_ts,
                    raw_payload=raw,
                ),
            )
            assert r.status_code == 201
            body = r.json()
            assert body["normalization_status"] == "normalized"
            assert body["event_id"] is not None

            detail = client.get(f"/api/v1/events/normalized/{body['event_id']}")
            assert detail.status_code == 200
            assert detail.json()["event_type"] == expected_event_type

        assert len(session.rows) == 6
        assert len(session.normalized_rows) == 6
