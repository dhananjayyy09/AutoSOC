"""
AutoSOC Day 23 - Authentication Telemetry Parser & Normalization Tests

Deterministic tests for the fourth telemetry source adapter (`source_type="auth"`,
strict ISO 8601/timezone-offset Linux sshd/PAM syslog):
  1. Valid successful authentication & logoff events
  2. Valid failed authentication events (IPv4, IPv6, invalid user, PAM auth failure)
  3. Missing optional fields remaining None (never invented)
  4. Missing required fields & unsupported daemon/syslog structure
  5. Malformed & naive timestamps
  6. UTC & timezone-offset timestamp equivalence
  7. Invalid IP addresses & out-of-range ports nulled with warnings
  8. Unsupported source identifiers (`windows_event_log`, `auditd`, `osquery`, `custom`, `authentication`)
  9. Ambiguous messages, malformed payloads & sanitized non-leaking errors
 10. Raw hash/provenance preservation & end-to-end NormalizationService persistence
"""

import asyncio
import json
from pathlib import Path
import sys
import unittest
from uuid import uuid4

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.events.normalizer import DeterministicEventNormalizer
from app.events.parser import DeterministicSourceParser, SUPPORTED_PARSER_SOURCES
from app.events.protocols import EventNormalizerProtocol, SourceParserProtocol
from app.events.schemas import (
    PYDANTIC_V2,
    EventCategoryEnum,
    NormalizationStatusEnum,
    NormalizedSecurityEvent,
    ProtocolEnum,
    SourceTypeEnum,
)
from app.events.validation import (
    IngestionDisposition,
    ValidationErrorCategory,
    compute_raw_hash,
    validate_ingestion_envelope,
)

try:
    from app.events.normalization_service import NormalizationService
    from tests.test_event_ingestion import InMemoryFakeSession
    HAS_SERVICE_DEPS = True
except ImportError:
    HAS_SERVICE_DEPS = False


def _auth_envelope(raw_payload: str, *, source_type: str = "auth", sensor_id: str = "bastion-sensor-01") -> dict:
    return {
        "ingestion_id": str(uuid4()),
        "source_type": source_type,
        "sensor_id": sensor_id,
        "ingest_time": "2026-11-30T16:05:00.000Z",
        "raw_hash": compute_raw_hash(raw_payload),
        "raw_payload": raw_payload,
    }


class TestDay23AuthParserAndDispatch(unittest.TestCase):
    """Verify Day 23 auth parser contract, dispatch, and stateless isolation."""

    def setUp(self) -> None:
        self.parser = DeterministicSourceParser()
        self.normalizer = DeterministicEventNormalizer(parser=self.parser)

    def test_protocol_and_supported_registry(self) -> None:
        self.assertIsInstance(self.parser, SourceParserProtocol)
        self.assertIsInstance(self.normalizer, EventNormalizerProtocol)
        self.assertEqual(
            SUPPORTED_PARSER_SOURCES,
            frozenset({"suricata", "sysmon", "zeek", "auth", "windows_event_log"}),
        )
        self.assertEqual(SourceTypeEnum.AUTH.value, "auth")
        self.assertEqual(EventCategoryEnum.AUTH.value, "auth")

    def test_valid_successful_authentication_and_logoff(self) -> None:
        raw_logon = (
            "2026-11-30T15:30:00.250Z auth-host-01 sshd[4821]: "
            "Accepted publickey for CORP\\Alice.Test from 203.0.113.10 port 51234 ssh2"
        )
        ok, parsed, err = self.parser.parse(raw_logon, "auth")
        self.assertTrue(ok, msg=err)
        self.assertEqual(parsed["auth_format"], "linux_sshd_syslog")
        self.assertEqual(parsed["outcome"], "success")
        self.assertEqual(parsed["auth_method"], "publickey")

        res = self.normalizer.normalize_envelope(_auth_envelope(raw_logon))
        self.assertEqual(res.normalization_status, NormalizationStatusEnum.NORMALIZED)
        ev = res.event
        self.assertIsInstance(ev, NormalizedSecurityEvent)
        self.assertEqual(ev.source, SourceTypeEnum.AUTH)
        self.assertEqual(ev.event_category, EventCategoryEnum.AUTH)
        self.assertEqual(ev.event_type, "auth.logon")
        self.assertEqual(ev.timestamp, "2026-11-30T15:30:00.250Z")
        self.assertEqual(ev.host, "auth-host-01")
        self.assertEqual(ev.user, "alice.test")
        self.assertEqual(ev.metadata["user_domain"], "CORP")
        self.assertEqual(ev.source_ip, "203.0.113.10")
        self.assertEqual(ev.source_port, 51234)
        self.assertEqual(ev.protocol, ProtocolEnum.SSH)
        self.assertEqual(ev.process, "sshd")
        self.assertEqual(ev.severity, 1)
        self.assertEqual(ev.metadata["pid"], 4821)
        self.assertIsNone(ev.metadata["source_event_id"])
        self.assertEqual(ev.metadata["source_fields"]["auth_method"], "publickey")

        raw_logoff = (
            "2026-11-30T15:35:10Z auth-host-01 sshd[4821]: "
            "Disconnected from user alice.test 203.0.113.10 port 51234"
        )
        res_off = self.normalizer.normalize_envelope(_auth_envelope(raw_logoff))
        self.assertEqual(res_off.normalization_status, NormalizationStatusEnum.NORMALIZED)
        self.assertEqual(res_off.event.event_category, EventCategoryEnum.AUTH)
        self.assertEqual(res_off.event.event_type, "auth.logoff")
        self.assertEqual(res_off.event.user, "alice.test")
        self.assertEqual(res_off.event.severity, 1)

    def test_valid_failed_authentication_ipv4_ipv6_and_pam(self) -> None:
        raw_fail_ipv6 = (
            "2026-11-30T15:40:00Z edge-bastion sshd[9001]: "
            "Failed password for invalid user bob from 2001:db8::55 port 44120 ssh2"
        )
        res_fail = self.normalizer.normalize_envelope(_auth_envelope(raw_fail_ipv6))
        self.assertEqual(res_fail.normalization_status, NormalizationStatusEnum.NORMALIZED)
        ev = res_fail.event
        self.assertEqual(ev.event_category, EventCategoryEnum.AUTH)
        self.assertEqual(ev.event_type, "auth.failure")
        self.assertEqual(ev.severity, 2)
        self.assertEqual(ev.user, "bob")
        self.assertEqual(ev.source_ip, "2001:db8::55")
        self.assertEqual(ev.source_port, 44120)
        self.assertTrue(ev.metadata["source_fields"]["invalid_user"])

        raw_pam_fail = (
            "2026-11-30T15:41:00Z edge-bastion sshd[9002]: "
            "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=198.51.100.77 user=Mallory"
        )
        res_pam = self.normalizer.normalize_envelope(_auth_envelope(raw_pam_fail))
        self.assertEqual(res_pam.normalization_status, NormalizationStatusEnum.NORMALIZED)
        self.assertEqual(res_pam.event.event_type, "auth.failure")
        self.assertEqual(res_pam.event.user, "mallory")
        self.assertEqual(res_pam.event.source_ip, "198.51.100.77")
        self.assertIsNone(res_pam.event.source_port)

    def test_missing_optional_fields_remain_none(self) -> None:
        raw_pam_open = (
            "2026-11-30T15:30:01Z auth-host-01 sshd: "
            "pam_unix(sshd:session): session opened for user svc_deploy(uid=1001) by (uid=0)"
        )
        res = self.normalizer.normalize_envelope(_auth_envelope(raw_pam_open))
        self.assertEqual(res.normalization_status, NormalizationStatusEnum.NORMALIZED)
        ev = res.event
        self.assertEqual(ev.event_type, "auth.logon")
        self.assertEqual(ev.user, "svc_deploy")
        self.assertIsNone(ev.metadata["pid"])
        for opt_none in (
            "source_ip",
            "destination_ip",
            "source_port",
            "destination_port",
            "file_hash",
            "domain",
            "command_line",
        ):
            self.assertIsNone(getattr(ev, opt_none), f"{opt_none} must remain None")


class TestDay23AuthValidationTimestampsAndBoundaries(unittest.TestCase):
    """Verify timestamps, IP warnings, malformed/ambiguous rejection, unsupported sources, and provenance."""

    def setUp(self) -> None:
        self.parser = DeterministicSourceParser()
        self.normalizer = DeterministicEventNormalizer(parser=self.parser)

    def test_utc_and_timezone_offset_equivalence_and_malformed_timestamps(self) -> None:
        line_ist = "2026-11-30T21:00:00.500+05:30 bastion sshd[10]: Accepted password for alice from 203.0.113.10 port 50000 ssh2"
        line_est = "2026-11-30T10:30:00.500-05:00 bastion sshd[10]: Accepted password for alice from 203.0.113.10 port 50000 ssh2"
        res_ist = self.normalizer.normalize_envelope(_auth_envelope(line_ist))
        res_est = self.normalizer.normalize_envelope(_auth_envelope(line_est))
        self.assertEqual(res_ist.event.timestamp, "2026-11-30T15:30:00.500Z")
        self.assertEqual(res_est.event.timestamp, "2026-11-30T15:30:00.500Z")

        for bad_ts_line in (
            "2026-11-30T15:30:00 bastion sshd[10]: Accepted password for alice from 203.0.113.10 port 50000 ssh2",
            "2025-02-29T15:30:00Z bastion sshd[10]: Accepted password for alice from 203.0.113.10 port 50000 ssh2",
            "not-a-timestamp bastion sshd[10]: Accepted password for alice from 203.0.113.10 port 50000 ssh2",
        ):
            res = self.normalizer.normalize_envelope(_auth_envelope(bad_ts_line))
            self.assertEqual(res.normalization_status, NormalizationStatusEnum.FAILED)
            self.assertIsNone(res.event)
            self.assertEqual(res.errors[0].category, ValidationErrorCategory.INVALID_TIMESTAMP)

    def test_invalid_ip_and_out_of_range_port_nulled_with_warnings(self) -> None:
        bad_net_line = (
            "2026-11-30T15:30:00Z bastion sshd[10]: "
            "Failed password for alice from 999.999.1.1 port 70000 ssh2"
        )
        res = self.normalizer.normalize_envelope(_auth_envelope(bad_net_line))
        self.assertEqual(res.normalization_status, NormalizationStatusEnum.NORMALIZED_WITH_WARNINGS)
        self.assertIsNotNone(res.event)
        self.assertEqual(res.event.event_type, "auth.failure")
        self.assertIsNone(res.event.source_ip)
        self.assertIsNone(res.event.source_port)
        self.assertEqual(len(res.warnings), 2)
        self.assertTrue(
            all(w.category == ValidationErrorCategory.INVALID_SCHEMA_TYPE for w in res.warnings)
        )

    def test_missing_required_fields_ambiguous_messages_and_sanitized_errors(self) -> None:
        secret = "SYNTHETIC_DAY23_AUTH_SECRET_TOKEN"
        for bad_payload in (
            # Legacy RFC 3164 missing year/timezone + host layout
            f"Nov 30 15:30:00 bastion sshd[1]: Failed password for {secret} from 203.0.113.10",
            # Ambiguous message — must NOT guess success or failure
            f"2026-11-30T15:30:00Z bastion sshd[1]: Connection closed by 203.0.113.10 port 51234 [preauth] token={secret}",
            # Non-sshd program unsupported cleanly
            f"2026-11-30T15:30:00Z bastion sudo[1]: {secret} : TTY=pts/0",
            # Multiline injection attempt
            f"2026-11-30T15:30:00Z bastion sshd[1]: Accepted publickey for alice from 203.0.113.10 port 1 ssh2\n{secret}",
            # BiDi override control char inside payload
            f"2026-11-30T15:30:00Z bastion sshd[1]: Accepted publickey for \u202ealice from 203.0.113.10 port 1 ssh2 {secret}",
        ):
            res = self.normalizer.normalize_envelope(_auth_envelope(bad_payload))
            self.assertEqual(res.normalization_status, NormalizationStatusEnum.FAILED)
            self.assertIsNone(res.event)
            self.assertNotIn(secret, json.dumps(res.model_dump()))

            val = validate_ingestion_envelope(_auth_envelope(bad_payload))
            self.assertNotIn(
                secret,
                json.dumps(
                    [e.model_dump() for e in val.errors]
                    + [w.model_dump() for w in val.warnings]
                ),
            )

    def test_unsupported_source_identifiers_remain_isolated(self) -> None:
        sample_auth = "2026-11-30T15:30:00Z bastion sshd[1]: Accepted password for alice from 203.0.113.10 port 1 ssh2"
        for unsupported in ("auditd", "osquery", "custom", "authentication", "linux_auth"):
            res = self.normalizer.normalize_envelope(_auth_envelope(sample_auth, source_type=unsupported))
            self.assertEqual(res.normalization_status, NormalizationStatusEnum.UNSUPPORTED)
            self.assertIsNone(res.event)
            self.assertEqual(res.errors[0].category, ValidationErrorCategory.UNSUPPORTED_SOURCE_TYPE)

        # Windows Event Log XML must never be accepted under Linux syslog 'auth'
        win_xml = "<Event><System><EventID>4625</EventID><TimeCreated SystemTime='2026-11-30T15:30:00Z'/><Computer>DC-01</Computer></System></Event>"
        res_xml = self.normalizer.normalize_envelope(_auth_envelope(win_xml, source_type="windows_event_log"))
        self.assertEqual(res_xml.normalization_status, NormalizationStatusEnum.NORMALIZED)
        res_xml_as_auth = self.normalizer.normalize_envelope(_auth_envelope(win_xml, source_type="auth"))
        self.assertEqual(res_xml_as_auth.normalization_status, NormalizationStatusEnum.FAILED)

    def test_raw_hash_provenance_and_rfc5424_msgid_preserved(self) -> None:
        raw_rfc5424 = (
            "<38>1 2026-11-30T15:30:00Z - sshd[777] SSHD_EVT_901 -: "
            "Invalid user unknown_actor from 198.51.100.44 port 55555"
        )
        env = _auth_envelope(raw_rfc5424, sensor_id="auth-sensor-fallback")
        res = self.normalizer.normalize_envelope(env)
        self.assertEqual(res.normalization_status, NormalizationStatusEnum.NORMALIZED)
        ev = res.event
        self.assertEqual(ev.raw_event, raw_rfc5424)
        self.assertEqual(ev.host, "auth-sensor-fallback")
        self.assertEqual(ev.metadata["raw_hash"], env["raw_hash"])
        self.assertEqual(ev.metadata["ingest_time"], env["ingest_time"])
        self.assertEqual(ev.metadata["source_event_id"], "SSHD_EVT_901")
        self.assertNotEqual(ev.event_id, ev.ingestion_id)

        # Tampered raw_hash must reject cleanly
        tampered = dict(env, raw_hash="sha256:" + ("a" * 64))
        val_bad = validate_ingestion_envelope(tampered)
        self.assertFalse(val_bad.valid)
        self.assertEqual(val_bad.disposition, IngestionDisposition.REJECTED)
        self.assertTrue(any(e.category == ValidationErrorCategory.HASH_MISMATCH for e in val_bad.errors))


class TestDay23NormalizationServiceIntegration(unittest.TestCase):
    """Verify NormalizationService persists normalized auth events cleanly when venv deps are installed."""

    @unittest.skipUnless(PYDANTIC_V2 and HAS_SERVICE_DEPS, "Requires Pydantic v2 and SQLAlchemy test session")
    def test_normalization_service_persists_auth_event_without_altering_raw(self) -> None:
        from app.events.models import RawEventEnvelope

        async def _run() -> None:
            session = InMemoryFakeSession()
            raw_line = (
                "2026-11-30T16:00:00Z edge-01 sshd[314]: "
                "Failed password for admin from 203.0.113.88 port 60123 ssh2"
            )
            raw_env = RawEventEnvelope(
                id=1,
                ingestion_id=str(uuid4()),
                source_type="auth",
                sensor_id="edge-01",
                ingest_time="2026-11-30T16:00:02Z",
                raw_hash=compute_raw_hash(raw_line),
                raw_payload=raw_line,
                payload_size_bytes=len(raw_line.encode("utf-8")),
                possible_duplicate=False,
                processing_status="accepted",
            )
            session.rows.append(raw_env)

            svc = NormalizationService()
            norm = await svc.normalize_and_persist(session, raw_env)
            self.assertEqual(norm.normalization_status, "normalized")
            self.assertEqual(norm.source_type, "auth")
            self.assertEqual(norm.event_category, "auth")
            self.assertEqual(norm.event_type, "auth.failure")
            self.assertEqual(norm.user_name, "admin")
            self.assertEqual(norm.source_ip, "203.0.113.88")
            self.assertEqual(norm.source_port, 60123)
            self.assertEqual(norm.protocol, "ssh")
            self.assertEqual(norm.severity, 2)
            self.assertEqual(raw_env.raw_payload, raw_line)

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
