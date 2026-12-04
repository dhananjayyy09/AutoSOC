"""
AutoSOC Day 22 - Security Event Ingestion & Normalization Foundation Tests

Focused deterministic unit & contract regression tests for the Day 22 Phase 2 increment:
  - Supported parser/normalizer contracts across Suricata, Sysmon, and Zeek
  - Whitespace-only Sysmon XML System fields (EventRecordID -> None, Computer -> sensor_id)
  - Rejection of fractional float, boolean, and non-finite port/PID values without silent truncation
  - Missing/malformed required fields, invalid timestamps/timezones, and non-standard JSON constants
  - Explicit failure & warning isolation for unsupported source types and filtered Sysmon EventIDs
  - Raw payload verbatim provenance, raw_hash mismatch detection, and sanitized error non-leakage
"""

import json
import math
from pathlib import Path
import sys
import unittest
from uuid import uuid4

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.events.normalizer import DeterministicEventNormalizer
from app.events.parser import DeterministicSourceParser, SUPPORTED_PARSER_SOURCES
from app.events.schemas import (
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


def _make_envelope(source_type: str, raw_payload: str, *, sensor_id: str = "day22-sensor-01") -> dict:
    return {
        "ingestion_id": str(uuid4()),
        "source_type": source_type,
        "sensor_id": sensor_id,
        "ingest_time": "2026-11-30T15:00:00.000Z",
        "raw_hash": compute_raw_hash(raw_payload),
        "raw_payload": raw_payload,
    }


class TestDay22SupportedTelemetryAndFocusedFixes(unittest.TestCase):
    """Verify supported format normalization and Day 22 field-integrity improvements."""

    def setUp(self) -> None:
        self.parser = DeterministicSourceParser()
        self.normalizer = DeterministicEventNormalizer(parser=self.parser)

    def test_supported_sources_registry_and_valid_mappings(self) -> None:
        self.assertEqual(
            SUPPORTED_PARSER_SOURCES,
            frozenset({"suricata", "sysmon", "zeek", "auth", "windows_event_log"}),
        )

        zeek_raw = json.dumps(
            {
                "ts": 1796050800.25,
                "uid": "CDay22Zeek01",
                "id.orig_h": "192.0.2.15",
                "id.orig_p": 51234,
                "id.resp_h": "198.51.100.20",
                "id.resp_p": 443,
                "proto": "tcp",
                "service": "TLS",
                "server_name": "AUTH.EXAMPLE.INVALID.",
            }
        )
        zeek_res = self.normalizer.normalize_envelope(_make_envelope("zeek", zeek_raw))
        self.assertEqual(zeek_res.normalization_status, NormalizationStatusEnum.NORMALIZED)
        self.assertEqual(zeek_res.event.event_category, EventCategoryEnum.NETWORK)
        self.assertEqual(zeek_res.event.event_type, "network.connection")
        self.assertEqual(zeek_res.event.protocol, ProtocolEnum.TLS)
        self.assertEqual(zeek_res.event.domain, "auth.example.invalid")
        self.assertEqual(zeek_res.event.raw_event, zeek_raw)

    def test_sysmon_whitespace_only_system_fields_normalize_to_none_and_sensor_fallback(self) -> None:
        sysmon_xml = (
            "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
            "<System>"
            "<EventID> 1 </EventID>"
            "<EventRecordID>   \t  </EventRecordID>"
            "<TimeCreated SystemTime='2026-11-30T14:59:59.500Z'/>"
            "<Computer>   </Computer>"
            "</System>"
            "<EventData>"
            "<Data Name='Image'>C:\\Windows\\System32\\whoami.exe</Data>"
            "</EventData>"
            "</Event>"
        )
        ok, parsed, err = self.parser.parse(sysmon_xml, "sysmon")
        self.assertTrue(ok, msg=err)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["EventID"], "1")
        self.assertIsNone(parsed["EventRecordID"])
        self.assertIsNone(parsed["Computer"])

        res = self.normalizer.normalize_envelope(
            _make_envelope("sysmon", sysmon_xml, sensor_id="win-endpoint-day22")
        )
        self.assertEqual(res.normalization_status, NormalizationStatusEnum.NORMALIZED)
        self.assertIsNotNone(res.event)
        self.assertIsNone(res.event.metadata["source_event_id"])
        self.assertEqual(res.event.host, "win-endpoint-day22")
        self.assertEqual(res.event.process, "whoami.exe")

    def test_float_boolean_and_non_finite_ports_or_pids_rejected_without_truncation(self) -> None:
        suricata_float_port = json.dumps(
            {
                "timestamp": "2026-11-30T15:00:00.000Z",
                "event_type": "flow",
                "src_ip": "192.0.2.10",
                "dest_ip": "198.51.100.10",
                "src_port": 80.9,
                "dest_port": True,
                "proto": "tcp",
            }
        )
        res = self.normalizer.normalize_envelope(_make_envelope("suricata", suricata_float_port))
        self.assertEqual(res.normalization_status, NormalizationStatusEnum.NORMALIZED_WITH_WARNINGS)
        self.assertIsNotNone(res.event)
        self.assertIsNone(res.event.source_port)
        self.assertIsNone(res.event.destination_port)
        self.assertEqual(len(res.warnings), 2)
        self.assertTrue(
            all(w.category == ValidationErrorCategory.INVALID_SCHEMA_TYPE for w in res.warnings)
        )

        # Direct EventNormalizerProtocol call with non-finite float port & float PID never raises OverflowError
        parsed_event = {
            "source_fields": {
                "EventID": "1",
                "TimeCreated": "2026-11-30T15:00:00.000Z",
                "Computer": "host-day22",
                "EventData": {
                    "Image": "/usr/bin/id",
                    "ProcessId": 1234.9,
                    "ParentProcessId": math.inf,
                    "SourcePort": math.inf,
                    "DestinationPort": "53.7",
                },
            }
        }
        direct_env = _make_envelope("sysmon", "<Event/>", sensor_id="host-day22")
        normalized_dict = self.normalizer.normalize(parsed_event, direct_env)
        self.assertIsNone(normalized_dict["source_port"])
        self.assertIsNone(normalized_dict["destination_port"])
        self.assertIsNone(normalized_dict["metadata"]["pid"])
        self.assertIsNone(normalized_dict["metadata"]["parent_pid"])


class TestDay22ValidationTimestampsAndUnsupportedBoundaries(unittest.TestCase):
    """Verify missing fields, timestamps, unsupported sources, provenance, and sanitized errors."""

    def setUp(self) -> None:
        self.normalizer = DeterministicEventNormalizer()

    def test_timestamp_and_timezone_normalization_and_edge_rejections(self) -> None:
        suri_ist = json.dumps({"timestamp": "2026-11-30T20:30:00.250+05:30", "event_type": "flow"})
        suri_est = json.dumps({"timestamp": "2026-11-30T10:00:00.250-05:00", "event_type": "flow"})
        res_ist = self.normalizer.normalize_envelope(_make_envelope("suricata", suri_ist))
        res_est = self.normalizer.normalize_envelope(_make_envelope("suricata", suri_est))
        self.assertEqual(res_ist.event.timestamp, "2026-11-30T15:00:00.250Z")
        self.assertEqual(res_est.event.timestamp, "2026-11-30T15:00:00.250Z")

        # Naive and impossible leap-day timestamps must fail cleanly
        for bad_ts in ("2026-11-30T15:00:00", "2025-02-29T00:00:00Z", "not-a-timestamp"):
            bad_payload = json.dumps({"timestamp": bad_ts, "event_type": "flow"})
            res = self.normalizer.normalize_envelope(_make_envelope("suricata", bad_payload))
            self.assertEqual(res.normalization_status, NormalizationStatusEnum.FAILED)
            self.assertIsNone(res.event)
            self.assertEqual(res.errors[0].category, ValidationErrorCategory.INVALID_TIMESTAMP)

    def test_missing_required_fields_malformed_json_and_unsafe_xml_sanitized(self) -> None:
        secret = "SYNTHETIC_DAY22_SENSITIVE_TOKEN_DO_NOT_LEAK"

        missing_event_id_xml = (
            "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
            f"<System><TimeCreated SystemTime='2026-11-30T15:00:00Z'/><Secret>{secret}</Secret></System>"
            "</Event>"
        )
        res_missing_id = self.normalizer.normalize_envelope(_make_envelope("sysmon", missing_event_id_xml))
        self.assertEqual(res_missing_id.normalization_status, NormalizationStatusEnum.FAILED)
        self.assertIsNone(res_missing_id.event)
        self.assertNotIn(secret, json.dumps(res_missing_id.model_dump()))

        doctype_xml = (
            f"<!DOCTYPE foo [<!ENTITY x '{secret}'>]>"
            "<Event><System><EventID>1</EventID></System></Event>"
        )
        res_xxe = self.normalizer.normalize_envelope(_make_envelope("sysmon", doctype_xml))
        self.assertEqual(res_xxe.normalization_status, NormalizationStatusEnum.FAILED)
        self.assertNotIn(secret, json.dumps(res_xxe.model_dump()))

        nan_json = f'{{"timestamp": "2026-11-30T15:00:00Z", "x": NaN, "secret": "{secret}"}}'
        res_nan = self.normalizer.normalize_envelope(_make_envelope("suricata", nan_json))
        self.assertEqual(res_nan.normalization_status, NormalizationStatusEnum.FAILED)
        self.assertNotIn(secret, json.dumps(res_nan.model_dump()))

    def test_unsupported_source_types_and_filtered_sysmon_event_ids(self) -> None:
        for unsupported in ("auditd", "osquery", "custom", "syslog_unknown"):
            res = self.normalizer.normalize_envelope(
                _make_envelope(unsupported, '{"message": "synthetic"}')
            )
            self.assertEqual(res.normalization_status, NormalizationStatusEnum.UNSUPPORTED)
            self.assertIsNone(res.event)
            self.assertEqual(res.errors[0].category, ValidationErrorCategory.UNSUPPORTED_SOURCE_TYPE)

        for filtered_id in ("4", "16"):
            xml_filtered = (
                "<Event><System>"
                f"<EventID>{filtered_id}</EventID>"
                "<TimeCreated SystemTime='2026-11-30T15:00:00Z'/>"
                "</System></Event>"
            )
            res_filt = self.normalizer.normalize_envelope(_make_envelope("sysmon", xml_filtered))
            self.assertEqual(res_filt.normalization_status, NormalizationStatusEnum.UNSUPPORTED)
            self.assertIsNone(res_filt.event)
            self.assertEqual(res_filt.errors[0].category, ValidationErrorCategory.UNSUPPORTED_SOURCE_TYPE)

    def test_raw_hash_tampering_rejected_and_provenance_preserved(self) -> None:
        raw = json.dumps({"ts": 1796050800.0, "uid": "CProv01", "proto": "tcp", "conn_state": "SF"})
        tampered = _make_envelope("zeek", raw)
        tampered["raw_hash"] = "sha256:" + ("0" * 64)

        val_res = validate_ingestion_envelope(tampered)
        self.assertFalse(val_res.valid)
        self.assertEqual(val_res.disposition, IngestionDisposition.REJECTED)
        self.assertTrue(any(e.category == ValidationErrorCategory.HASH_MISMATCH for e in val_res.errors))

        valid_env = _make_envelope("zeek", raw, sensor_id="zeek-prov")
        norm_res = self.normalizer.normalize_envelope(valid_env)
        self.assertEqual(norm_res.normalization_status, NormalizationStatusEnum.NORMALIZED)
        self.assertEqual(norm_res.raw_hash, valid_env["raw_hash"])
        self.assertEqual(norm_res.event.raw_event, raw)
        self.assertEqual(norm_res.event.metadata["raw_hash"], valid_env["raw_hash"])
        self.assertEqual(norm_res.event.metadata["ingest_time"], valid_env["ingest_time"])
        self.assertNotEqual(norm_res.event.event_id, norm_res.event.ingestion_id)
        self.assertIsInstance(norm_res.event, NormalizedSecurityEvent)
        self.assertEqual(norm_res.event.source, SourceTypeEnum.ZEEK)


if __name__ == "__main__":
    unittest.main()
