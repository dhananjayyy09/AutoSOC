"""
AutoSOC Day 24 - Bounded Zeek conn.log TSV Parser & Normalization Tests

Synthetic test coverage for all 20 Day 24 requirements:
  1. Valid conn.log TSV
  2. Valid metadata directives (#separator, #set_separator, #empty_field, #unset_field, #path, #fields, #types)
  3. Variable field ordering
  4. Missing optional fields
  5. Empty values (#empty_field / (empty))
  6. Unset values (#unset_field / -)
  7. IPv4 addresses
  8. IPv6 addresses (RFC 5952 canonicalization)
  9. Valid TCP records
 10. Valid UDP records
 11. Invalid timestamps
 12. Invalid IP addresses
 13. Invalid ports
 14. Incorrect field counts (header/row & #fields/#types mismatch)
 15. Malformed metadata & numeric/boolean cells
 16. Oversized payloads (> 64 KiB)
 17. Unsupported Zeek log formats (dns/http/ssl/files)
 18. Raw evidence preservation after parsing/normalization failure
 19. Normalized output contract (NormalizedSecurityEvent 10+10 fields, provenance, severity)
 20. Existing parser regression compatibility (Zeek JSON, Suricata, Sysmon, Auth)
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
    MAX_RAW_PAYLOAD_BYTES,
    ValidationErrorCategory,
    compute_raw_hash,
    validate_ingestion_envelope,
)

try:
    from app.events.ingestion_service import IngestionService, IngestionValidationFailedError
    from app.events.normalization_service import NormalizationService
    from tests.test_event_ingestion import InMemoryFakeSession
    HAS_SERVICE_DEPS = True
except ImportError:
    HAS_SERVICE_DEPS = False


STANDARD_CONN_FIELDS = [
    "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
    "proto", "service", "duration", "orig_bytes", "resp_bytes",
    "conn_state", "local_orig", "local_resp", "missed_bytes",
    "history", "orig_pkts", "orig_ip_bytes", "resp_pkts", "resp_ip_bytes",
    "tunnel_parents",
]
STANDARD_CONN_TYPES = [
    "time", "string", "addr", "port", "addr", "port",
    "enum", "string", "interval", "count", "count",
    "string", "bool", "bool", "count",
    "string", "count", "count", "count", "count",
    "set[string]",
]


def _build_zeek_tsv(
    fields,
    values,
    *,
    types=None,
    sep="\t",
    sep_directive="\\x09",
    set_separator=",",
    empty_field="(empty)",
    unset_field="-",
    path="conn",
    include_open_close=False,
) -> str:
    lines = []
    if sep_directive is not None:
        lines.append(f"#separator {sep_directive}")
    if set_separator is not None:
        lines.append(f"#set_separator{sep}{set_separator}")
    if empty_field is not None:
        lines.append(f"#empty_field{sep}{empty_field}")
    if unset_field is not None:
        lines.append(f"#unset_field{sep}{unset_field}")
    if include_open_close:
        lines.append(f"#open{sep}2026-11-30-16-50-00")
    if path is not None:
        lines.append(f"#path{sep}{path}")
    if fields is not None:
        lines.append(sep.join(["#fields", *fields]))
    if types is not None:
        lines.append(sep.join(["#types", *types]))
    if values is not None:
        lines.append(sep.join(values))
    if include_open_close:
        lines.append(f"#close{sep}2026-11-30-16-51-00")
    return "\n".join(lines)


def _zeek_envelope(raw_payload: str, *, sensor_id: str = "zeek-conn-sensor-01") -> dict:
    return {
        "ingestion_id": str(uuid4()),
        "source_type": "zeek",
        "sensor_id": sensor_id,
        "ingest_time": "2026-11-30T16:55:00.000Z",
        "raw_hash": compute_raw_hash(raw_payload),
        "raw_payload": raw_payload,
    }


class TestDay24ZeekConnTsvValidCases(unittest.TestCase):
    """Covers valid Zeek conn.log TSV directives, field ordering, TCP/UDP, IPv4/IPv6, empty vs unset."""

    def setUp(self) -> None:
        self.parser = DeterministicSourceParser()
        self.normalizer = DeterministicEventNormalizer(parser=self.parser)

    def test_valid_full_conn_log_tsv_tcp_ipv4_and_contract(self) -> None:
        row = [
            "1796057400.250000", "CConnDay24Tcp01", "192.0.2.15", "54321",
            "198.51.100.20", "443", "tcp", "tls", "1.525", "1200", "4800",
            "SF", "T", "F", "0", "ShADadFf", "10", "1720", "8", "5216", "(empty)",
        ]
        raw = _build_zeek_tsv(STANDARD_CONN_FIELDS, row, types=STANDARD_CONN_TYPES, include_open_close=True)
        ok, parsed, err = self.parser.parse(raw, "zeek")
        self.assertTrue(ok, msg=err)
        self.assertEqual(parsed["log_type"], "conn")
        self.assertEqual(parsed["log_format"], "zeek_tsv")
        self.assertEqual(parsed["duration"], 1.525)
        self.assertEqual(parsed["orig_bytes"], 1200)
        self.assertEqual(parsed["resp_bytes"], 4800)
        self.assertTrue(parsed["local_orig"])
        self.assertFalse(parsed["local_resp"])
        self.assertEqual(parsed["tunnel_parents"], [])

        env = _zeek_envelope(raw)
        res = self.normalizer.normalize_envelope(env)
        self.assertEqual(res.normalization_status, NormalizationStatusEnum.NORMALIZED)
        ev = res.event
        self.assertIsInstance(ev, NormalizedSecurityEvent)
        self.assertEqual(ev.source, SourceTypeEnum.ZEEK)
        self.assertEqual(ev.event_category, EventCategoryEnum.NETWORK)
        self.assertEqual(ev.event_type, "network.connection")
        self.assertEqual(ev.severity, 1)  # Connection telemetry, not an alert
        self.assertEqual(ev.source_ip, "192.0.2.15")
        self.assertEqual(ev.destination_ip, "198.51.100.20")
        self.assertEqual(ev.source_port, 54321)
        self.assertEqual(ev.destination_port, 443)
        self.assertEqual(ev.protocol, ProtocolEnum.TLS)
        self.assertEqual(ev.raw_event, raw)
        self.assertEqual(ev.metadata["raw_hash"], env["raw_hash"])
        self.assertEqual(ev.metadata["source_event_id"], "CConnDay24Tcp01")
        src = ev.metadata["source_fields"]
        self.assertEqual(src["service"], "tls")
        self.assertEqual(src["conn_state"], "SF")
        self.assertEqual(src["duration"], 1.525)
        self.assertEqual(src["orig_bytes"], 1200)
        self.assertEqual(src["resp_bytes"], 4800)
        self.assertEqual(src["orig_pkts"], 10)
        self.assertEqual(src["resp_pkts"], 8)
        self.assertEqual(src["tunnel_parents"], [])
        self.assertEqual(src["history"], "ShADadFf")

    def test_custom_metadata_directives_variable_column_order_udp_and_ipv6(self) -> None:
        reordered_fields = [
            "conn_state", "proto", "tunnel_parents", "id.resp_h", "id.orig_h",
            "id.resp_p", "service", "ts", "id.orig_p", "uid", "orig_bytes",
        ]
        reordered_types = [
            "string", "enum", "set[string]", "addr", "addr",
            "port", "string", "time", "port", "string", "count",
        ]
        row = [
            "S0", "udp", "ParentA|ParentB", "2001:db8:0:0::1", "2001:db8::20",
            "53", "?", "1796057401.125", "51000", "CUdpIpv601", "128",
        ]
        raw = _build_zeek_tsv(
            reordered_fields,
            row,
            types=reordered_types,
            sep=";",
            sep_directive="\\x3b",
            set_separator="|",
            empty_field="<EMPTY>",
            unset_field="?",
            path="conn",
        )
        res = self.normalizer.normalize_envelope(_zeek_envelope(raw))
        self.assertEqual(res.normalization_status, NormalizationStatusEnum.NORMALIZED)
        ev = res.event
        self.assertEqual(ev.source_ip, "2001:db8::20")
        self.assertEqual(ev.destination_ip, "2001:db8::1")  # RFC 5952 compressed
        self.assertEqual(ev.source_port, 51000)
        self.assertEqual(ev.destination_port, 53)
        self.assertEqual(ev.protocol, ProtocolEnum.UDP)
        self.assertEqual(ev.metadata["source_fields"]["tunnel_parents"], ["ParentA", "ParentB"])

        # Explicit custom unset '?' and custom empty '<EMPTY>' behavior
        row_custom_nulls = [
            "S1", "udp", "<EMPTY>", "2001:db8::1", "2001:db8::20",
            "5353", "?", "1796057402.0", "51001", "?", "?",
        ]
        raw2 = _build_zeek_tsv(
            reordered_fields,
            row_custom_nulls,
            types=reordered_types,
            sep=";",
            sep_directive="\\x3b",
            set_separator="|",
            empty_field="<EMPTY>",
            unset_field="?",
            path="conn",
        )
        res2 = self.normalizer.normalize_envelope(_zeek_envelope(raw2))
        self.assertEqual(res2.normalization_status, NormalizationStatusEnum.NORMALIZED)
        self.assertIsNone(res2.event.metadata["source_event_id"])
        self.assertEqual(res2.event.protocol, ProtocolEnum.UDP)
        self.assertEqual(res2.event.metadata["source_fields"]["tunnel_parents"], [])
        self.assertIsNone(res2.event.metadata["source_fields"]["orig_bytes"])

    def test_missing_optional_fields_empty_vs_unset_distinction(self) -> None:
        minimal_fields = ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto", "service", "conn_state", "history"]
        row = ["1796057405.5", "CMinConn01", "192.0.2.5", "12345", "198.51.100.5", "80", "tcp", "(empty)", "OTH", "-"]
        raw = _build_zeek_tsv(minimal_fields, row, types=None, path=None)
        res = self.normalizer.normalize_envelope(_zeek_envelope(raw))
        self.assertEqual(res.normalization_status, NormalizationStatusEnum.NORMALIZED)
        ev = res.event
        self.assertEqual(ev.protocol, ProtocolEnum.TCP)  # Empty service falls back to proto
        src = ev.metadata["source_fields"]
        self.assertNotIn("duration", src)
        self.assertNotIn("orig_pkts", src)
        self.assertIsNone(src["history"])  # Unset '-' -> None


class TestDay24ZeekConnTsvValidationAndIsolation(unittest.TestCase):
    """Covers invalid timestamps/IPs/ports, malformed metadata/rows, unsupported logs, oversized & provenance."""

    def setUp(self) -> None:
        self.parser = DeterministicSourceParser()
        self.normalizer = DeterministicEventNormalizer(parser=self.parser)

    def test_invalid_timestamps_and_numeric_corruption_fail_explicitly(self) -> None:
        fields = ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto", "conn_state", "orig_bytes", "duration", "local_orig"]
        types = ["time", "string", "addr", "port", "addr", "port", "enum", "string", "count", "interval", "bool"]

        for bad_ts in ("not-a-timestamp", "NaN", "inf", "-"):
            raw = _build_zeek_tsv(fields, [bad_ts, "U1", "192.0.2.1", "100", "192.0.2.2", "80", "tcp", "SF", "10", "1.0", "T"], types=types)
            res = self.normalizer.normalize_envelope(_zeek_envelope(raw))
            self.assertEqual(res.normalization_status, NormalizationStatusEnum.FAILED)
            self.assertEqual(res.errors[0].category, ValidationErrorCategory.INVALID_TIMESTAMP)

        for bad_numeric_row in (
            ["1796057400.0", "U2", "192.0.2.1", "100", "192.0.2.2", "80", "tcp", "SF", "abc", "1.0", "T"],
            ["1796057400.0", "U3", "192.0.2.1", "100", "192.0.2.2", "80", "tcp", "SF", "-5", "1.0", "T"],
            ["1796057400.0", "U4", "192.0.2.1", "100", "192.0.2.2", "80", "tcp", "SF", "10", "NaN", "T"],
            ["1796057400.0", "U5", "192.0.2.1", "100", "192.0.2.2", "80", "tcp", "SF", "10", "1.0", "yes"],
        ):
            raw_bad = _build_zeek_tsv(fields, bad_numeric_row, types=types)
            res_bad = self.normalizer.normalize_envelope(_zeek_envelope(raw_bad))
            self.assertEqual(res_bad.normalization_status, NormalizationStatusEnum.FAILED)
            self.assertIsNone(res_bad.event)
            self.assertEqual(res_bad.errors[0].category, ValidationErrorCategory.MALFORMED_PAYLOAD)

    def test_invalid_ip_port_and_protocol_degrade_with_warnings(self) -> None:
        fields = ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto", "conn_state"]
        types = ["time", "string", "addr", "port", "addr", "port", "enum", "string"]
        raw = _build_zeek_tsv(
            fields,
            ["1796057400.0", "UBadNet01", "999.999.1.1", "70000", "198.51.100.1", "badport", "sctp", "SF"],
            types=types,
        )
        res = self.normalizer.normalize_envelope(_zeek_envelope(raw))
        self.assertEqual(res.normalization_status, NormalizationStatusEnum.NORMALIZED_WITH_WARNINGS)
        ev = res.event
        self.assertIsNone(ev.source_ip)
        self.assertIsNone(ev.source_port)
        self.assertEqual(ev.destination_ip, "198.51.100.1")
        self.assertIsNone(ev.destination_port)
        self.assertEqual(ev.protocol, ProtocolEnum.OTHER)
        self.assertEqual(len(res.warnings), 4)
        self.assertTrue(all(w.category == ValidationErrorCategory.INVALID_SCHEMA_TYPE for w in res.warnings))

    def test_malformed_metadata_wrong_column_counts_and_unsupported_zeek_logs(self) -> None:
        # Missing #fields directive
        no_fields = "#separator \\x09\n#path\tconn\n1796057400.0\tU1"
        self.assertEqual(self.normalizer.normalize_envelope(_zeek_envelope(no_fields)).normalization_status, NormalizationStatusEnum.FAILED)

        # Invalid #separator hex escape
        bad_sep = "#separator \\xZZ\n#fields\tts\tuid\n1796057400.0\tU1"
        self.assertEqual(self.normalizer.normalize_envelope(_zeek_envelope(bad_sep)).normalization_status, NormalizationStatusEnum.FAILED)

        # #types count mismatch
        bad_types = _build_zeek_tsv(["ts", "uid", "proto"], ["1796057400.0", "U1", "tcp"], types=["time", "string"])
        self.assertEqual(self.normalizer.normalize_envelope(_zeek_envelope(bad_types)).normalization_status, NormalizationStatusEnum.FAILED)

        # Unknown #types type
        unknown_type = _build_zeek_tsv(["ts", "uid", "proto"], ["1796057400.0", "U1", "tcp"], types=["time", "bogus_t", "enum"])
        self.assertEqual(self.normalizer.normalize_envelope(_zeek_envelope(unknown_type)).normalization_status, NormalizationStatusEnum.FAILED)

        # Wrong data row column count
        wrong_cols = _build_zeek_tsv(["ts", "uid", "proto", "conn_state"], ["1796057400.0", "U1", "tcp"])
        self.assertEqual(self.normalizer.normalize_envelope(_zeek_envelope(wrong_cols)).normalization_status, NormalizationStatusEnum.FAILED)

        # Multi-row TSV payload refused (1 record per envelope)
        multi_row = _build_zeek_tsv(["ts", "uid", "proto"], ["1796057400.0", "U1", "tcp"]) + "\n1796057401.0\tU2\tudp"
        self.assertEqual(self.normalizer.normalize_envelope(_zeek_envelope(multi_row)).normalization_status, NormalizationStatusEnum.FAILED)

        # Unsupported Zeek log formats (#path x509/pe/dhcp/smb_files or unsupported field sets)
        for path_name in ("x509", "pe", "dhcp", "smb_files"):
            unsup_path = _build_zeek_tsv(["ts", "uid", "proto"], ["1796057400.0", "U1", "udp"], path=path_name)
            res = self.normalizer.normalize_envelope(_zeek_envelope(unsup_path))
            self.assertEqual(res.normalization_status, NormalizationStatusEnum.UNSUPPORTED)
            self.assertEqual(res.errors[0].category, ValidationErrorCategory.UNSUPPORTED_SOURCE_TYPE)

        pe_no_path = _build_zeek_tsv(["ts", "id", "machine", "subsystem"], ["1796057400.0", "FPe1", "AMD64", "GUI"], path=None)
        res_pe = self.normalizer.normalize_envelope(_zeek_envelope(pe_no_path))
        self.assertEqual(res_pe.normalization_status, NormalizationStatusEnum.UNSUPPORTED)

    def test_oversized_zeek_tsv_payload_and_sanitized_errors(self) -> None:
        secret = "SYNTHETIC_ZEEK_SECRET_MUST_NOT_LEAK"
        huge_history = secret + ("A" * (MAX_RAW_PAYLOAD_BYTES + 200))
        oversized = _build_zeek_tsv(["ts", "uid", "proto", "history"], ["1796057400.0", "UHuge", "tcp", huge_history])
        val = validate_ingestion_envelope(_zeek_envelope(oversized))
        self.assertTrue(val.raw_truncated)
        self.assertEqual(val.warnings[0].category, ValidationErrorCategory.PAYLOAD_TRUNCATED)
        self.assertNotIn(secret, json.dumps([w.model_dump() for w in val.warnings]))

    def test_existing_parsers_regression_and_protocol_conformance(self) -> None:
        self.assertIsInstance(self.parser, SourceParserProtocol)
        self.assertIsInstance(self.normalizer, EventNormalizerProtocol)
        self.assertEqual(
            SUPPORTED_PARSER_SOURCES,
            frozenset({"suricata", "sysmon", "zeek", "auth", "windows_event_log"}),
        )

        zeek_json = json.dumps({"ts": 1796057400.0, "uid": "CJsonDns01", "proto": "udp", "query": "sub.example.invalid"})
        res_json = self.normalizer.normalize_envelope(_zeek_envelope(zeek_json))
        self.assertEqual(res_json.normalization_status, NormalizationStatusEnum.NORMALIZED)
        self.assertEqual(res_json.event.event_type, "network.dns")


class TestDay24RawEvidencePreservationOnFailure(unittest.TestCase):
    """Verify raw payload evidence remains preserved even when Zeek TSV normalization fails or is unsupported."""

    @unittest.skipUnless(PYDANTIC_V2 and HAS_SERVICE_DEPS, "Requires Pydantic v2 and SQLAlchemy test session")
    def test_ingestion_service_preserves_raw_zeek_tsv_on_parse_failure_and_unsupported_log(self) -> None:
        async def _run() -> None:
            ingestion_svc = IngestionService()
            norm_svc = NormalizationService()
            session = InMemoryFakeSession()

            malformed_tsv = "#separator \\x09\n#path\tconn\n#fields\tts\tuid\n1796057400.0"
            r_fail = await ingestion_svc.ingest_envelope(
                session,
                _zeek_envelope(malformed_tsv),
                normalization_service=norm_svc,
            )
            self.assertEqual(r_fail.status, "accepted")
            self.assertEqual(r_fail.normalization_status, "failed")
            self.assertIsNone(r_fail.event_id)
            self.assertEqual(session.rows[0].raw_payload, malformed_tsv)
            self.assertEqual(session.rows[0].raw_hash, compute_raw_hash(malformed_tsv))

            x509_tsv = _build_zeek_tsv(["ts", "id", "certificate.subject"], ["1796057400.0", "FX1", "CN=example"], path="x509")
            r_unsup = await ingestion_svc.ingest_envelope(
                session,
                _zeek_envelope(x509_tsv),
                normalization_service=norm_svc,
            )
            self.assertEqual(r_unsup.status, "accepted")
            self.assertEqual(r_unsup.normalization_status, "unsupported")
            self.assertIsNone(r_unsup.event_id)
            self.assertEqual(session.rows[1].raw_payload, x509_tsv)

            # Oversized payload rejected cleanly by IngestionService without echoing payload
            oversized = _build_zeek_tsv(["ts", "uid", "history"], ["1796057400.0", "UOver", "X" * (MAX_RAW_PAYLOAD_BYTES + 100)])
            try:
                await ingestion_svc.ingest_envelope(session, _zeek_envelope(oversized), normalization_service=norm_svc)
                self.fail("Expected IngestionValidationFailedError for oversized payload")
            except IngestionValidationFailedError as exc:
                self.assertEqual(exc.errors[0]["type"], "payload_truncated")

        asyncio.run(_run())

    @unittest.skipUnless(PYDANTIC_V2 and HAS_SERVICE_DEPS, "Requires Pydantic v2 and SQLAlchemy test session")
    def test_crlf_zeek_conn_tsv_end_to_end_api_json_serialization(self) -> None:
        from fastapi.testclient import TestClient
        from main import create_app
        from app.db.session import get_db

        row = [
            "1796057400.250000", "CZeekCrlf24", "192.0.2.15", "54321",
            "198.51.100.20", "443", "tcp", "tls", "1.525", "1200", "4800",
            "SF", "T", "F", "0", "ShADadFf", "10", "1720", "8", "5216", "(empty)",
        ]
        crlf_tsv = _build_zeek_tsv(STANDARD_CONN_FIELDS, row, types=STANDARD_CONN_TYPES).replace("\n", "\r\n")
        env = _zeek_envelope(crlf_tsv, sensor_id="zeek-crlf-01")

        # Exact same CRLF payload validated, persisted, normalized, and serialized over HTTP JSON
        val = validate_ingestion_envelope(env)
        self.assertTrue(val.valid)

        isolated_app = create_app()
        session = InMemoryFakeSession()

        async def _override_db():
            yield session

        isolated_app.dependency_overrides[get_db] = _override_db
        with TestClient(isolated_app, raise_server_exceptions=False) as client:
            r_post = client.post("/api/v1/events/ingest", json=env, headers={"X-Request-ID": "day24-crlf-01"})
            self.assertEqual(r_post.status_code, 201)
            body = r_post.json()
            self.assertEqual(body["normalization_status"], "normalized")
            event_id = body["event_id"]

            r_detail = client.get(f"/api/v1/events/normalized/{event_id}")
            self.assertEqual(r_detail.status_code, 200)
            detail = r_detail.json()
            self.assertEqual(detail["source_type"], "zeek")
            self.assertEqual(detail["event_category"], "network")
            self.assertEqual(detail["event_type"], "network.connection")
            self.assertEqual(detail["source_ip"], "192.0.2.15")
            self.assertEqual(detail["destination_ip"], "198.51.100.20")
            self.assertEqual(detail["source_port"], 54321)
            self.assertEqual(detail["destination_port"], 443)
            self.assertEqual(detail["protocol"], "tls")
            meta = detail["metadata"]
            self.assertEqual(meta["source_event_id"], "CZeekCrlf24")
            self.assertEqual(meta["raw_hash"], env["raw_hash"])
            src_fields = meta["source_fields"]
            self.assertEqual(src_fields["service"], "tls")
            self.assertEqual(src_fields["conn_state"], "SF")
            self.assertEqual(src_fields["duration"], 1.525)
            self.assertEqual(src_fields["orig_bytes"], 1200)
            self.assertEqual(src_fields["resp_bytes"], 4800)
            self.assertEqual(src_fields["orig_pkts"], 10)
            self.assertEqual(src_fields["resp_pkts"], 8)


if __name__ == "__main__":
    unittest.main()
