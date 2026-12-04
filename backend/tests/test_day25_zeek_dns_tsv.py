"""
AutoSOC Day 25 - Bounded Zeek dns.log TSV Parser & Normalization Tests

Dedicated test suite covering every Day 25 requirement:
  1. Standard DNS TSV record (full Zeek dns.log schema & normalization)
  2. Header-driven field ordering (arbitrary permutations, #fields/#types alignment)
  3. Optional and unset fields (omitted columns vs '-' unset values)
  4. Empty answers ('(empty)' -> [] vs '-' -> None, plus empty string fields)
  5. Multiple answers and matching multi-element TTLs (vector[string] & vector[interval])
  6. Configured set separator (custom #set_separator, #separator, #empty_field, #unset_field)
  7. LF and CRLF line endings
  8. Valid timestamps and invalid timestamps (epoch float/UTC ISO vs NaN/inf/unset/text)
  9. Invalid IP addresses and ports (degrade to None + non-blocking warnings)
 10. Invalid numeric fields (negative counts, non-numeric ints, NaN/negative rtt/TTLs, invalid bool)
 11. Missing required fields (missing #fields, missing ts, missing query, missing data record)
 12. Malformed directives (#separator, #set_separator, #empty_field, #unset_field, #path, #types, unknown)
 13. Unsupported Zeek paths (http, ssl, notice, files, weird; and keeping conn isolated from dns)
 14. Payload size boundaries (exact 64 KiB boundary vs >64 KiB truncation & sanitized errors)
 15. Raw payload and SHA-256 preservation (on normalized, failed, and unsupported outcomes)
 16. DNS normalization output contract (network / network.dns / domain / ports / protocol / metadata)
 17. Existing conn.log regression
 18. Existing Zeek JSON regression
 19. Existing authentication parser regression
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


STANDARD_DNS_FIELDS = [
    "ts",
    "uid",
    "id.orig_h",
    "id.orig_p",
    "id.resp_h",
    "id.resp_p",
    "proto",
    "trans_id",
    "rtt",
    "query",
    "qclass",
    "qclass_name",
    "qtype",
    "qtype_name",
    "rcode",
    "rcode_name",
    "AA",
    "TC",
    "RD",
    "RA",
    "Z",
    "answers",
    "TTLs",
    "rejected",
]

STANDARD_DNS_TYPES = [
    "time",
    "string",
    "addr",
    "port",
    "addr",
    "port",
    "enum",
    "count",
    "interval",
    "string",
    "count",
    "string",
    "count",
    "string",
    "count",
    "string",
    "bool",
    "bool",
    "bool",
    "bool",
    "count",
    "vector[string]",
    "vector[interval]",
    "bool",
]


def _build_zeek_dns_tsv(
    fields,
    values,
    *,
    types=None,
    sep="\t",
    sep_directive="\\x09",
    set_separator=",",
    empty_field="(empty)",
    unset_field="-",
    path="dns",
    include_open_close=False,
    newline="\n",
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
        lines.append(f"#open{sep}2026-11-30-17-40-00")
    if path is not None:
        lines.append(f"#path{sep}{path}")
    if fields is not None:
        lines.append(sep.join(["#fields", *fields]))
    if types is not None:
        lines.append(sep.join(["#types", *types]))
    if values is not None:
        lines.append(sep.join(values))
    if include_open_close:
        lines.append(f"#close{sep}2026-11-30-17-41-00")
    return newline.join(lines)


def _envelope(raw_payload: str, *, source_type: str = "zeek", sensor_id: str = "zeek-dns-sensor-01") -> dict:
    return {
        "ingestion_id": str(uuid4()),
        "source_type": source_type,
        "sensor_id": sensor_id,
        "ingest_time": "2026-11-30T17:45:00.000Z",
        "raw_hash": compute_raw_hash(raw_payload),
        "raw_payload": raw_payload,
    }


class TestDay25ZeekDnsTsvValidCases(unittest.TestCase):
    """Valid Zeek dns.log TSV parsing, header-driven mapping, vectors, separators, LF/CRLF, and normalization."""

    def setUp(self) -> None:
        self.parser = DeterministicSourceParser()
        self.normalizer = DeterministicEventNormalizer(parser=self.parser)

    def test_standard_dns_tsv_record_and_normalization_contract(self) -> None:
        row = [
            "1796057400.125000", "CDnsDay25Std01", "192.0.2.15", "54321",
            "198.51.100.53", "53", "udp", "41234", "0.024500",
            "API.EXAMPLE.INVALID.", "1", "C_INTERNET", "1", "A",
            "0", "NOERROR", "F", "F", "T", "T", "0",
            "203.0.113.10", "300.0", "F",
        ]
        raw = _build_zeek_dns_tsv(
            STANDARD_DNS_FIELDS,
            row,
            types=STANDARD_DNS_TYPES,
            include_open_close=True,
        )

        ok, parsed, err = self.parser.parse(raw, "zeek")
        self.assertTrue(ok, msg=err)
        self.assertEqual(parsed["log_type"], "dns")
        self.assertEqual(parsed["log_format"], "zeek_tsv")
        self.assertEqual(parsed["trans_id"], 41234)
        self.assertAlmostEqual(parsed["rtt"], 0.0245, places=6)
        self.assertEqual(parsed["qclass"], 1)
        self.assertEqual(parsed["qtype"], 1)
        self.assertEqual(parsed["rcode"], 0)
        self.assertFalse(parsed["AA"])
        self.assertFalse(parsed["TC"])
        self.assertTrue(parsed["RD"])
        self.assertTrue(parsed["RA"])
        self.assertEqual(parsed["Z"], 0)
        self.assertEqual(parsed["answers"], ["203.0.113.10"])
        self.assertEqual(parsed["TTLs"], [300.0])
        self.assertFalse(parsed["rejected"])

        env = _envelope(raw)
        res = self.normalizer.normalize_envelope(env)
        self.assertEqual(res.normalization_status, NormalizationStatusEnum.NORMALIZED)
        self.assertEqual(res.errors, [])
        self.assertEqual(res.warnings, [])

        ev = res.event
        self.assertIsInstance(ev, NormalizedSecurityEvent)
        self.assertEqual(ev.timestamp, "2026-11-30T16:50:00.125Z")
        self.assertEqual(ev.source, SourceTypeEnum.ZEEK)
        self.assertEqual(ev.event_category, EventCategoryEnum.NETWORK)
        self.assertEqual(ev.event_type, "network.dns")
        self.assertEqual(ev.host, "zeek-dns-sensor-01")
        self.assertEqual(ev.severity, 1)
        self.assertEqual(ev.source_ip, "192.0.2.15")
        self.assertEqual(ev.destination_ip, "198.51.100.53")
        self.assertEqual(ev.source_port, 54321)
        self.assertEqual(ev.destination_port, 53)
        self.assertEqual(ev.protocol, ProtocolEnum.UDP)
        self.assertEqual(ev.domain, "api.example.invalid")
        self.assertIsNone(ev.user)
        self.assertIsNone(ev.process)
        self.assertIsNone(ev.file_hash)
        self.assertIsNone(ev.command_line)
        self.assertEqual(ev.raw_event, raw)

        meta = ev.metadata
        self.assertEqual(meta["raw_hash"], env["raw_hash"])
        self.assertEqual(meta["source_event_id"], "CDnsDay25Std01")
        self.assertEqual(meta["sensor_id"], "zeek-dns-sensor-01")
        src = meta["source_fields"]
        self.assertEqual(src["uid"], "CDnsDay25Std01")
        self.assertEqual(src["log_type"], "dns")
        self.assertEqual(src["log_format"], "zeek_tsv")
        self.assertEqual(src["query"], "API.EXAMPLE.INVALID.")
        self.assertEqual(src["qtype_name"], "A")
        self.assertEqual(src["rcode_name"], "NOERROR")
        self.assertEqual(src["answers"], ["203.0.113.10"])
        self.assertEqual(src["TTLs"], [300.0])

    def test_header_driven_reordered_columns_multiple_answers_and_custom_set_separator(self) -> None:
        reordered_fields = [
            "answers",
            "TTLs",
            "rcode_name",
            "query",
            "proto",
            "id.resp_p",
            "id.resp_h",
            "id.orig_p",
            "id.orig_h",
            "qtype_name",
            "RD",
            "uid",
            "ts",
            "trans_id",
        ]
        reordered_types = [
            "vector[string]",
            "vector[interval]",
            "string",
            "string",
            "enum",
            "port",
            "addr",
            "port",
            "addr",
            "string",
            "bool",
            "string",
            "time",
            "count",
        ]
        row = [
            "198.51.100.10|198.51.100.11|cname.example.invalid",
            "60.0|60.5|120",
            "NOERROR",
            "Multi.Example.INVALID.",
            "tcp",
            "53",
            "2001:db8:0:0::53",
            "49152",
            "2001:db8::10",
            "A",
            "T",
            "CDnsDay25Order02",
            "1796057405.500",
            "65001",
        ]
        raw = _build_zeek_dns_tsv(
            reordered_fields,
            row,
            types=reordered_types,
            sep=";",
            sep_directive="\\x3b",
            set_separator="|",
            path="dns",
        )
        res = self.normalizer.normalize_envelope(_envelope(raw))
        self.assertEqual(res.normalization_status, NormalizationStatusEnum.NORMALIZED)
        ev = res.event
        self.assertEqual(ev.timestamp, "2026-11-30T16:50:05.500Z")
        self.assertEqual(ev.event_category, EventCategoryEnum.NETWORK)
        self.assertEqual(ev.event_type, "network.dns")
        self.assertEqual(ev.source_ip, "2001:db8::10")
        self.assertEqual(ev.destination_ip, "2001:db8::53")
        self.assertEqual(ev.source_port, 49152)
        self.assertEqual(ev.destination_port, 53)
        self.assertEqual(ev.protocol, ProtocolEnum.TCP)
        self.assertEqual(ev.domain, "multi.example.invalid")
        self.assertEqual(ev.metadata["source_event_id"], "CDnsDay25Order02")

        src = ev.metadata["source_fields"]
        self.assertEqual(
            src["answers"],
            ["198.51.100.10", "198.51.100.11", "cname.example.invalid"],
        )
        self.assertEqual(src["TTLs"], [60.0, 60.5, 120.0])
        self.assertEqual(src["trans_id"], 65001)
        self.assertTrue(src["RD"])

    def test_optional_unset_fields_and_empty_answers_without_fabricating_values(self) -> None:
        # Unset '-' answers/TTLs/rcode -> None; optional columns omitted -> absent from source_fields
        unset_fields = ["ts", "uid", "id.orig_h", "id.resp_h", "proto", "query", "rcode_name", "answers", "TTLs"]
        unset_row = ["1796057410.000", "?", "192.0.2.20", "198.51.100.53", "udp", "nx.example.invalid", "NXDOMAIN", "?", "?"]
        raw_unset = _build_zeek_dns_tsv(
            unset_fields,
            unset_row,
            types=["time", "string", "addr", "addr", "enum", "string", "string", "vector[string]", "vector[interval]"],
            empty_field="<EMPTY>",
            unset_field="?",
            path="dns",
        )
        res_unset = self.normalizer.normalize_envelope(_envelope(raw_unset))
        self.assertEqual(res_unset.normalization_status, NormalizationStatusEnum.NORMALIZED)
        ev_unset = res_unset.event
        self.assertIsNone(ev_unset.source_port)
        self.assertIsNone(ev_unset.destination_port)
        self.assertEqual(ev_unset.domain, "nx.example.invalid")
        self.assertIsNone(ev_unset.metadata["source_event_id"])
        src_unset = ev_unset.metadata["source_fields"]
        self.assertIsNone(src_unset["answers"])
        self.assertIsNone(src_unset["TTLs"])
        self.assertNotIn("trans_id", src_unset)
        self.assertNotIn("rejected", src_unset)
        self.assertNotIn("AA", src_unset)

        # Empty answers using configured empty_field '(empty)' -> [], unset query '-' -> domain=None
        empty_row = ["1796057411.000", "CDnsEmpty01", "192.0.2.20", "198.51.100.53", "udp", "-", "-", "(empty)", "(empty)"]
        raw_empty = _build_zeek_dns_tsv(unset_fields, empty_row, types=None, path="dns")
        res_empty = self.normalizer.normalize_envelope(_envelope(raw_empty))
        self.assertEqual(res_empty.normalization_status, NormalizationStatusEnum.NORMALIZED)
        ev_empty = res_empty.event
        self.assertIsNone(ev_empty.domain)
        self.assertEqual(ev_empty.metadata["source_fields"]["answers"], [])
        self.assertEqual(ev_empty.metadata["source_fields"]["TTLs"], [])
        self.assertIsNone(ev_empty.metadata["source_fields"]["rcode_name"])

    def test_lf_and_crlf_line_endings_produce_equivalent_normalized_event(self) -> None:
        fields = ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto", "query", "answers", "TTLs"]
        row = ["1796057420.750", "CDnsLineEnd01", "10.0.0.5", "53000", "8.8.8.8", "53", "udp", "crlf.example.invalid", "192.0.2.99", "45.0"]
        raw_lf = _build_zeek_dns_tsv(fields, row, types=None, path="dns", newline="\n")
        raw_crlf = _build_zeek_dns_tsv(fields, row, types=None, path="dns", newline="\r\n")

        fixed_id = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
        res_lf = self.normalizer.normalize_envelope(_envelope(raw_lf), event_id=fixed_id)
        res_crlf = self.normalizer.normalize_envelope(_envelope(raw_crlf), event_id=fixed_id)

        self.assertEqual(res_lf.normalization_status, NormalizationStatusEnum.NORMALIZED)
        self.assertEqual(res_crlf.normalization_status, NormalizationStatusEnum.NORMALIZED)
        self.assertEqual(res_lf.event.timestamp, res_crlf.event.timestamp)
        self.assertEqual(res_lf.event.domain, res_crlf.event.domain)
        self.assertEqual(res_lf.event.metadata["source_fields"], res_crlf.event.metadata["source_fields"])
        self.assertEqual(res_crlf.event.raw_event, raw_crlf)
        self.assertEqual(res_crlf.raw_hash, compute_raw_hash(raw_crlf))


class TestDay25ZeekDnsTsvValidationAndIsolation(unittest.TestCase):
    """Validation failures, warnings, unsupported paths, directive errors, and size limits."""

    def setUp(self) -> None:
        self.parser = DeterministicSourceParser()
        self.normalizer = DeterministicEventNormalizer(parser=self.parser)

    def test_invalid_timestamps_fail_explicitly(self) -> None:
        fields = ["ts", "uid", "query"]
        types = ["time", "string", "string"]
        for bad_ts in ("not-a-timestamp", "NaN", "inf", "-"):
            raw = _build_zeek_dns_tsv(fields, [bad_ts, "UDnsBadTs", "example.invalid"], types=types, path="dns")
            res = self.normalizer.normalize_envelope(_envelope(raw))
            self.assertEqual(res.normalization_status, NormalizationStatusEnum.FAILED)
            self.assertIsNone(res.event)
            self.assertEqual(res.errors[0].category, ValidationErrorCategory.INVALID_TIMESTAMP)

    def test_invalid_ip_addresses_and_ports_degrade_with_warnings(self) -> None:
        fields = ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto", "query"]
        types = ["time", "string", "addr", "port", "addr", "port", "enum", "string"]
        raw = _build_zeek_dns_tsv(
            fields,
            ["1796057400.0", "UDnsBadNet01", "999.999.1.1", "70000", "198.51.100.53", "badport", "sctp", "warn.example.invalid"],
            types=types,
            path="dns",
        )
        res = self.normalizer.normalize_envelope(_envelope(raw))
        self.assertEqual(res.normalization_status, NormalizationStatusEnum.NORMALIZED_WITH_WARNINGS)
        ev = res.event
        self.assertIsNotNone(ev)
        self.assertIsNone(ev.source_ip)
        self.assertIsNone(ev.source_port)
        self.assertEqual(ev.destination_ip, "198.51.100.53")
        self.assertIsNone(ev.destination_port)
        self.assertEqual(ev.protocol, ProtocolEnum.OTHER)
        self.assertEqual(ev.domain, "warn.example.invalid")
        self.assertEqual(len(res.warnings), 4)
        self.assertTrue(all(w.category == ValidationErrorCategory.INVALID_SCHEMA_TYPE for w in res.warnings))

    def test_invalid_numeric_and_boolean_fields_rejected_safely(self) -> None:
        fields = ["ts", "uid", "query", "trans_id", "rtt", "qtype", "rcode", "AA", "TTLs"]
        types = ["time", "string", "string", "count", "interval", "count", "count", "bool", "vector[interval]"]
        base = ["1796057400.0", "UDnsNum", "num.example.invalid", "100", "0.01", "1", "0", "T", "300.0"]

        bad_mutations = [
            (3, "not-an-int"),
            (3, "-1"),
            (4, "-0.5"),
            (4, "NaN"),
            (5, "1.5"),
            (6, "-2"),
            (7, "true"),
            (8, "300.0,badttl"),
            (8, "300.0,-10.0"),
            (8, "NaN"),
        ]
        for idx, bad_val in bad_mutations:
            row = list(base)
            row[idx] = bad_val
            raw = _build_zeek_dns_tsv(fields, row, types=types, path="dns")
            res = self.normalizer.normalize_envelope(_envelope(raw))
            self.assertEqual(res.normalization_status, NormalizationStatusEnum.FAILED, msg=f"Failed for {bad_val}")
            self.assertIsNone(res.event)
            self.assertEqual(res.errors[0].category, ValidationErrorCategory.MALFORMED_PAYLOAD)

    def test_missing_required_fields_and_malformed_directives(self) -> None:
        # Missing #fields directive
        no_fields = "#separator \\x09\n#path\tdns\n1796057400.0\tUDns1\texample.invalid"
        self.assertEqual(self.normalizer.normalize_envelope(_envelope(no_fields)).normalization_status, NormalizationStatusEnum.FAILED)

        # Missing required 'ts' column in dns.log
        no_ts = _build_zeek_dns_tsv(["uid", "query"], ["UDnsNoTs", "example.invalid"], path="dns")
        res_no_ts = self.normalizer.normalize_envelope(_envelope(no_ts))
        self.assertEqual(res_no_ts.normalization_status, NormalizationStatusEnum.FAILED)
        self.assertIn("ts", res_no_ts.errors[0].message)

        # Missing required 'query' column in dns.log
        no_query = _build_zeek_dns_tsv(["ts", "uid", "proto"], ["1796057400.0", "UDnsNoQ", "udp"], path="dns")
        res_no_q = self.normalizer.normalize_envelope(_envelope(no_query))
        self.assertEqual(res_no_q.normalization_status, NormalizationStatusEnum.FAILED)
        self.assertIn("query", res_no_q.errors[0].message)

        # Missing data record
        header_only = "#separator \\x09\n#path\tdns\n#fields\tts\tuid\tquery"
        self.assertEqual(self.normalizer.normalize_envelope(_envelope(header_only)).normalization_status, NormalizationStatusEnum.FAILED)

        # Malformed directives (#separator, #set_separator, #empty_field, #unset_field, #path, #types, unknown)
        malformed_samples = [
            "#separator \\xZZ\n#path\tdns\n#fields\tts\tquery\n1796057400.0\texample.invalid",
            "#separator \\x09\n#set_separator\n#path\tdns\n#fields\tts\tquery\n1796057400.0\texample.invalid",
            "#separator \\x09\n#empty_field\n#path\tdns\n#fields\tts\tquery\n1796057400.0\texample.invalid",
            "#separator \\x09\n#unset_field\n#path\tdns\n#fields\tts\tquery\n1796057400.0\texample.invalid",
            "#separator \\x09\n#path\t   \n#fields\tts\tquery\n1796057400.0\texample.invalid",
            "#separator \\x09\n#unknown_directive\tx\n#path\tdns\n#fields\tts\tquery\n1796057400.0\texample.invalid",
            _build_zeek_dns_tsv(["ts", "query"], ["1796057400.0", "example.invalid"], types=["time"], path="dns"),
            _build_zeek_dns_tsv(["ts", "query"], ["1796057400.0", "example.invalid"], types=["time", "bogus_t"], path="dns"),
            _build_zeek_dns_tsv(["ts", "query", "proto"], ["1796057400.0", "example.invalid"], path="dns"),
        ]
        for bad_raw in malformed_samples:
            res = self.normalizer.normalize_envelope(_envelope(bad_raw))
            self.assertEqual(res.normalization_status, NormalizationStatusEnum.FAILED)
            self.assertIsNone(res.event)

    def test_unsupported_zeek_paths_and_path_isolation(self) -> None:
        # Unsupported paths must stay unsupported
        for unsup_path in ("x509", "pe", "dhcp", "krb", "smb_files"):
            raw = _build_zeek_dns_tsv(["ts", "uid", "query"], ["1796057400.0", "U1", "example.invalid"], path=unsup_path)
            res = self.normalizer.normalize_envelope(_envelope(raw))
            self.assertEqual(res.normalization_status, NormalizationStatusEnum.UNSUPPORTED)
            self.assertEqual(res.errors[0].category, ValidationErrorCategory.UNSUPPORTED_SOURCE_TYPE)

        # DNS fields inside #path conn must remain rejected from conn adapter
        dns_in_conn = _build_zeek_dns_tsv(["ts", "uid", "query"], ["1796057400.0", "U1", "example.invalid"], path="conn")
        self.assertEqual(self.normalizer.normalize_envelope(_envelope(dns_in_conn)).normalization_status, NormalizationStatusEnum.UNSUPPORTED)

        # Conn fields inside #path dns must be rejected cleanly
        conn_in_dns = _build_zeek_dns_tsv(
            ["ts", "uid", "query", "conn_state"],
            ["1796057400.0", "U1", "example.invalid", "SF"],
            path="dns",
        )
        self.assertEqual(self.normalizer.normalize_envelope(_envelope(conn_in_dns)).normalization_status, NormalizationStatusEnum.FAILED)

    def test_payload_size_boundaries_and_secret_redaction(self) -> None:
        prefix = _build_zeek_dns_tsv(["ts", "uid", "query", "answers"], ["1796057400.0", "USize", "size.example.invalid", ""], path="dns")
        # Exact 64 KiB boundary succeeds without truncation
        exact_fill_len = MAX_RAW_PAYLOAD_BYTES - len(prefix.encode("utf-8"))
        exact_payload = prefix + ("a" * exact_fill_len)
        self.assertEqual(len(exact_payload.encode("utf-8")), MAX_RAW_PAYLOAD_BYTES)
        res_exact = self.normalizer.normalize_envelope(_envelope(exact_payload))
        self.assertEqual(res_exact.normalization_status, NormalizationStatusEnum.NORMALIZED)

        # Over 64 KiB rejected/truncated cleanly without echoing payload secrets
        secret = "SYNTHETIC_DNS_SECRET_MUST_NOT_LEAK"
        oversized_payload = prefix + secret + ("a" * exact_fill_len)
        self.assertGreater(len(oversized_payload.encode("utf-8")), MAX_RAW_PAYLOAD_BYTES)
        val_over = validate_ingestion_envelope(_envelope(oversized_payload))
        self.assertTrue(val_over.raw_truncated)
        self.assertEqual(val_over.warnings[0].category, ValidationErrorCategory.PAYLOAD_TRUNCATED)
        self.assertNotIn(secret, json.dumps([w.model_dump() for w in val_over.warnings]))

        # Malformed numeric cell never echoes raw secret token in error response
        secret_num = _build_zeek_dns_tsv(["ts", "query", "trans_id"], ["1796057400.0", "example.invalid", secret], path="dns")
        res_num = self.normalizer.normalize_envelope(_envelope(secret_num))
        self.assertEqual(res_num.normalization_status, NormalizationStatusEnum.FAILED)
        self.assertNotIn(secret, json.dumps([e.model_dump() for e in res_num.errors]))


class TestDay25RawPreservationAndRegressionCompatibility(unittest.TestCase):
    """Raw evidence / SHA-256 preservation plus conn.log, Zeek JSON, and auth parser regressions."""

    def setUp(self) -> None:
        self.parser = DeterministicSourceParser()
        self.normalizer = DeterministicEventNormalizer(parser=self.parser)

    @unittest.skipUnless(PYDANTIC_V2 and HAS_SERVICE_DEPS, "Requires Pydantic v2 and SQLAlchemy test session")
    def test_raw_payload_and_sha256_preserved_across_normalized_failed_and_unsupported(self) -> None:
        async def _run() -> None:
            ingestion_svc = IngestionService()
            norm_svc = NormalizationService()
            session = InMemoryFakeSession()

            valid_dns = _build_zeek_dns_tsv(
                ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto", "query", "answers", "TTLs"],
                ["1796057400.5", "CDnsRaw01", "192.0.2.15", "53001", "198.51.100.53", "53", "udp", "ok.example.invalid", "203.0.113.5", "60.0"],
                path="dns",
            )
            r_ok = await ingestion_svc.ingest_envelope(session, _envelope(valid_dns), normalization_service=norm_svc)
            self.assertEqual(r_ok.normalization_status, "normalized")
            self.assertEqual(session.rows[0].raw_payload, valid_dns)
            self.assertEqual(session.rows[0].raw_hash, compute_raw_hash(valid_dns))

            malformed_dns = _build_zeek_dns_tsv(
                ["ts", "uid", "query", "trans_id"],
                ["1796057400.5", "CDnsFail01", "bad.example.invalid", "-99"],
                path="dns",
            )
            r_fail = await ingestion_svc.ingest_envelope(session, _envelope(malformed_dns), normalization_service=norm_svc)
            self.assertEqual(r_fail.status, "accepted")
            self.assertEqual(r_fail.normalization_status, "failed")
            self.assertIsNone(r_fail.event_id)
            self.assertEqual(session.rows[1].raw_payload, malformed_dns)
            self.assertEqual(session.rows[1].raw_hash, compute_raw_hash(malformed_dns))

            x509_tsv = _build_zeek_dns_tsv(
                ["ts", "id", "certificate.subject"],
                ["1796057400.5", "CX509_01", "CN=example.invalid"],
                path="x509",
            )
            r_unsup = await ingestion_svc.ingest_envelope(session, _envelope(x509_tsv), normalization_service=norm_svc)
            self.assertEqual(r_unsup.status, "accepted")
            self.assertEqual(r_unsup.normalization_status, "unsupported")
            self.assertIsNone(r_unsup.event_id)
            self.assertEqual(session.rows[2].raw_payload, x509_tsv)
            self.assertEqual(session.rows[2].raw_hash, compute_raw_hash(x509_tsv))

            # Oversized rejected cleanly without persisting secret
            over_dns = _build_zeek_dns_tsv(
                ["ts", "query", "answers"],
                ["1796057400.5", "over.example.invalid", "A" * (MAX_RAW_PAYLOAD_BYTES + 100)],
                path="dns",
            )
            try:
                await ingestion_svc.ingest_envelope(session, _envelope(over_dns), normalization_service=norm_svc)
                self.fail("Expected IngestionValidationFailedError for oversized DNS TSV")
            except IngestionValidationFailedError as exc:
                self.assertEqual(exc.errors[0]["type"], "payload_truncated")

        asyncio.run(_run())

    def test_conn_tsv_zeek_json_and_auth_regressions(self) -> None:
        self.assertIsInstance(self.parser, SourceParserProtocol)
        self.assertIsInstance(self.normalizer, EventNormalizerProtocol)
        self.assertEqual(
            SUPPORTED_PARSER_SOURCES,
            frozenset({"suricata", "sysmon", "zeek", "auth", "windows_event_log"}),
        )

        # 1. Existing Zeek conn.log TSV regression
        conn_tsv = _build_zeek_dns_tsv(
            ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto", "service", "conn_state"],
            ["1796057400.0", "CConnReg01", "192.0.2.10", "50000", "198.51.100.10", "443", "tcp", "tls", "SF"],
            types=["time", "string", "addr", "port", "addr", "port", "enum", "string", "string"],
            path="conn",
        )
        res_conn = self.normalizer.normalize_envelope(_envelope(conn_tsv))
        self.assertEqual(res_conn.normalization_status, NormalizationStatusEnum.NORMALIZED)
        self.assertEqual(res_conn.event.event_type, "network.connection")
        self.assertEqual(res_conn.event.protocol, ProtocolEnum.TLS)

        # 2. Existing Zeek DNS JSON regression
        zeek_json = json.dumps(
            {
                "ts": 1796057400.5,
                "uid": "CZeekJsonDns01",
                "id.orig_h": "192.0.2.55",
                "id.resp_h": "198.51.100.53",
                "id.resp_p": 53,
                "proto": "udp",
                "query": "JSON.EXAMPLE.INVALID.",
            }
        )
        res_json = self.normalizer.normalize_envelope(_envelope(zeek_json))
        self.assertEqual(res_json.normalization_status, NormalizationStatusEnum.NORMALIZED)
        self.assertEqual(res_json.event.event_type, "network.dns")
        self.assertEqual(res_json.event.domain, "json.example.invalid")

        # 3. Existing authentication parser regression
        auth_line = "2026-11-30T17:40:00Z bastion-01 sshd[4210]: Failed password for invalid user admin from 203.0.113.77 port 44444 ssh2"
        res_auth = self.normalizer.normalize_envelope(_envelope(auth_line, source_type="auth", sensor_id="bastion-01"))
        self.assertEqual(res_auth.normalization_status, NormalizationStatusEnum.NORMALIZED)
        self.assertEqual(res_auth.event.event_category, EventCategoryEnum.AUTH)
        self.assertEqual(res_auth.event.event_type, "auth.failure")
        self.assertEqual(res_auth.event.user, "admin")
        self.assertEqual(res_auth.event.source_ip, "203.0.113.77")
