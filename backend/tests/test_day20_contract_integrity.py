"""
AutoSOC - Day 20 Security Event Contract Integrity & Regression Hardening Tests

Targeted regression tests covering Day 20 audit findings and cross-layer consistency:
  - Whitespace trimming & canonical UTC normalization parity (DTO, validator, event schema, normalizer)
  - Auxiliary envelope metadata.raw_hash mismatch detection inside validate_ingestion_envelope
  - Rejection of non-standard JSON NaN/Infinity/-Infinity tokens in validator & parser
  - Normalizer offset equivalence, precision, invalid IP/port degradation, and unsupported source handling
  - Python 3.12 fallback _FieldInfo (gt/min_length/max_length/finite-float) & Enum parity
  - Threat intelligence mock provenance & verdict/confidence/diagnostic stability
"""

import json
from pathlib import Path
import sys
import unittest
from uuid import uuid4

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.events.normalizer import DeterministicEventNormalizer
from app.events.parser import DeterministicSourceParser
from app.events.schemas import (
    PYDANTIC_V2,
    EventCategoryEnum,
    NormalizationStatusEnum,
    NormalizedSecurityEvent,
    SourceTypeEnum,
)
from app.events.validation import (
    IngestionDisposition,
    ValidationErrorCategory,
    compute_raw_hash,
    validate_ingestion_envelope,
)
from app.threat_intelligence.mock_adapter import FixtureThreatIntelProvider
from app.threat_intelligence.provider_contract import ObservableLookupRequest
from app.threat_intelligence.schemas import (
    ObservableTypeEnum,
    ObservableVerdictEnum,
    ThreatIntelLookupRequest,
    ThreatIntelLookupResult,
    ThreatIntelLookupStatusEnum,
)


def _norm_kwargs(**overrides) -> dict:
    base = {
        "event_id": str(uuid4()),
        "ingestion_id": str(uuid4()),
        "timestamp": "2026-11-29T13:00:00.123Z",
        "source": SourceTypeEnum.SURICATA,
        "event_category": EventCategoryEnum.ALERT,
        "event_type": "alert.ids",
        "host": "suri-day20",
        "severity": 4,
        "raw_event": '{"timestamp": "2026-11-29T13:00:00.123Z", "event_type": "alert"}',
        "metadata": {
            "ingest_time": "2026-11-29T13:00:01.000Z",
            "pipeline_version": "0.2.0",
            "raw_hash": "sha256:" + ("e" * 64),
        },
    }
    base.update(overrides)
    return base


class TestDay20EnvelopeMetadataAndTimestampParity(unittest.TestCase):
    """Verify envelope-to-metadata provenance, trimmed UTC timestamps, and JSON constant guards."""

    def test_envelope_validator_detects_auxiliary_metadata_raw_hash_mismatch(self):
        raw = json.dumps({"ts": 1732885200.0, "uid": "CD20MISMATCH"})
        env_hash = compute_raw_hash(raw)
        bad_meta_hash = "sha256:" + ("f" * 64)

        payload = {
            "ingestion_id": str(uuid4()),
            "source_type": "zeek",
            "sensor_id": "zeek-day20",
            "ingest_time": "2026-11-29T13:00:01Z",
            "raw_hash": env_hash,
            "raw_payload": raw,
            "metadata": {
                "ingest_time": "2026-11-29T13:00:01Z",
                "pipeline_version": "0.2.0",
                "raw_hash": bad_meta_hash,
            },
        }
        res = validate_ingestion_envelope(payload)
        self.assertFalse(res.valid)
        self.assertEqual(res.disposition, IngestionDisposition.REJECTED)
        self.assertTrue(
            any(
                err.category == ValidationErrorCategory.HASH_MISMATCH
                and err.field == "metadata.raw_hash"
                for err in res.errors
            )
        )

    def test_trimmed_utc_timestamp_consistency_across_dto_validator_and_event_schema(self):
        raw = json.dumps({"ts": 1732885200.0, "uid": "CD20TRIM"})
        env_payload = {
            "ingestion_id": str(uuid4()),
            "source_type": "zeek",
            "sensor_id": "  zeek-day20  ",
            "ingest_time": "  2026-11-29T13:00:01.500Z  ",
            "raw_hash": compute_raw_hash(raw),
            "raw_payload": raw,
        }

        val_res = validate_ingestion_envelope(env_payload)
        self.assertTrue(val_res.valid)
        self.assertEqual(val_res.envelope.ingest_time, "2026-11-29T13:00:01.500Z")
        self.assertEqual(val_res.envelope.sensor_id, "zeek-day20")

        if PYDANTIC_V2:
            from app.events.api_schemas import EventIngestionRequest

            dto = EventIngestionRequest(**env_payload)
            self.assertEqual(dto.ingest_time, "2026-11-29T13:00:01.500Z")
            self.assertEqual(dto.sensor_id, "zeek-day20")

        ev = NormalizedSecurityEvent(**_norm_kwargs(timestamp="  2026-11-29T13:00:00.123Z  "))
        self.assertEqual(ev.timestamp, "2026-11-29T13:00:00.123Z")

        # Non-leap-year Feb 29 rejected across event schema and envelope validator
        with self.assertRaises(ValueError):
            NormalizedSecurityEvent(**_norm_kwargs(timestamp="2025-02-29T00:00:00Z"))
        bad_feb = validate_ingestion_envelope({**env_payload, "ingest_time": "2025-02-29T00:00:00Z"})
        self.assertFalse(bad_feb.valid)
        self.assertEqual(bad_feb.errors[0].category, ValidationErrorCategory.INVALID_TIMESTAMP)

    def test_non_standard_json_nan_and_infinity_rejected_by_validator_and_parser(self):
        parser = DeterministicSourceParser()
        secret_token = "SECRET_SHOULD_NOT_ECHO"

        for src, bad_json in (
            ("suricata", f'{{"timestamp":"2026-11-29T13:00:00Z","event_type":"flow","x":NaN,"k":"{secret_token}"}}'),
            ("suricata", '{"timestamp":"2026-11-29T13:00:00Z","event_type":"flow","x":Infinity}'),
            ("zeek", '{"ts": 1732885200.0, "uid": "C1", "dur": -Infinity}'),
        ):
            env = {
                "ingestion_id": str(uuid4()),
                "source_type": src,
                "sensor_id": f"{src}-20",
                "ingest_time": "2026-11-29T13:00:01Z",
                "raw_hash": compute_raw_hash(bad_json),
                "raw_payload": bad_json,
            }
            val_res = validate_ingestion_envelope(env)
            self.assertFalse(val_res.valid)
            self.assertEqual(val_res.errors[0].category, ValidationErrorCategory.MALFORMED_PAYLOAD)
            self.assertNotIn(secret_token, val_res.errors[0].message)

            ok, parsed, err = parser.parse(bad_json, src)
            self.assertFalse(ok)
            self.assertIsNone(parsed)
            self.assertIsNotNone(err)
            self.assertNotIn(secret_token, err)


class TestDay20NormalizerOffsetsAndParity(unittest.TestCase):
    """Verify offset-equivalent UTC ordering, graceful field degradation, and fallback parity."""

    def test_equivalent_timezone_offsets_normalize_to_identical_utc_timestamp(self):
        normalizer = DeterministicEventNormalizer()
        fixed_event_id = str(uuid4())
        ing_id = str(uuid4())

        # Same instant written in +05:30, UTC Z, and -05:00 with sub-ms precision
        variants = (
            "2026-11-29T18:30:00.456789+05:30",
            "2026-11-29T13:00:00.456123Z",
            "2026-11-29T08:00:00.456999-05:00",
        )
        normalized_timestamps = []
        for ts in variants:
            raw = json.dumps(
                {
                    "timestamp": ts,
                    "event_type": "flow",
                    "src_ip": "not-an-ip",
                    "src_port": 70000,
                    "dest_ip": "198.51.100.12",
                    "proto": "TCP",
                }
            )
            res = normalizer.normalize_envelope(
                {
                    "ingestion_id": ing_id,
                    "source_type": "suricata",
                    "sensor_id": "suri-20",
                    "ingest_time": "2026-11-29T13:05:00Z",
                    "raw_hash": compute_raw_hash(raw),
                    "raw_payload": raw,
                },
                event_id=fixed_event_id,
            )
            self.assertEqual(res.normalization_status, NormalizationStatusEnum.NORMALIZED_WITH_WARNINGS)
            self.assertIsNotNone(res.event)
            # Invalid non-fatal IP & out-of-range port nullified cleanly; raw_event preserved
            self.assertIsNone(res.event.source_ip)
            self.assertIsNone(res.event.source_port)
            self.assertEqual(res.event.raw_event, raw)
            normalized_timestamps.append(res.event.timestamp)

        self.assertEqual(normalized_timestamps, ["2026-11-29T13:00:00.456Z"] * 3)

        # All planned Phase 2+ sources remain cleanly UNSUPPORTED
        for unsup_src in ("custom", "windows_event_log", "auditd", "osquery"):
            u_res = normalizer.normalize_envelope(
                {
                    "ingestion_id": str(uuid4()),
                    "source_type": unsup_src,
                    "sensor_id": "sensor-unsup",
                    "ingest_time": "2026-11-29T13:05:00Z",
                    "raw_hash": compute_raw_hash("{}"),
                    "raw_payload": "{}",
                }
            )
            self.assertEqual(u_res.normalization_status, NormalizationStatusEnum.UNSUPPORTED)
            self.assertIsNone(u_res.event)

    def test_pydantic_and_fallback_field_constraints_and_ti_mock_invariants(self):
        # Verify gt / min_length / max_length & Enum invariants work in both Pydantic v2 and fallback
        with self.assertRaises((ValueError, TypeError)):
            ThreatIntelLookupRequest(
                observable_type=ObservableTypeEnum.IP,
                normalized_value="",
                ingestion_id=str(uuid4()),
            )
        with self.assertRaises((ValueError, TypeError)):
            ThreatIntelLookupRequest(
                observable_type=ObservableTypeEnum.IP,
                normalized_value="198.51.100.1",
                ingestion_id=str(uuid4()),
                timeout_seconds=0.0,
            )
        with self.assertRaises((ValueError, TypeError)):
            ThreatIntelLookupRequest(
                observable_type=ObservableTypeEnum.IP,
                normalized_value="x" * 2049,
                ingestion_id=str(uuid4()),
            )
        with self.assertRaises((ValueError, TypeError)):
            NormalizedSecurityEvent(**_norm_kwargs(source="not_a_source"))

        # Verify UNKNOWN confidence & mock provenance invariants on ThreatIntelLookupResult
        with self.assertRaises(ValueError):
            ThreatIntelLookupResult(
                provider="mock_ti",
                provider_version="1.0.0",
                observable_type=ObservableTypeEnum.IP,
                normalized_value="198.51.100.1",
                lookup_status=ThreatIntelLookupStatusEnum.NO_DATA,
                verdict=ObservableVerdictEnum.UNKNOWN,
                confidence=0.1,
                lookup_timestamp="2026-11-29T13:00:00Z",
                is_mock=True,
            )

        provider = FixtureThreatIntelProvider()
        self.assertFalse(provider.is_live_lookup)
        fx = provider.lookup(
            ObservableLookupRequest(
                observable_type=ObservableTypeEnum.IP,
                normalized_value="203.0.113.100",
            )
        )
        self.assertFalse(fx.live_lookup_performed)
        if fx.verdict != ObservableVerdictEnum.UNKNOWN:
            self.assertTrue(bool(fx.evidence) or bool(fx.references))


if __name__ == "__main__":
    unittest.main()
