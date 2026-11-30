"""
AutoSOC - Day 19 Security Event Integrity, Normalization & Contract Regression Suite

Comprehensive non-duplicative regression tests verifying Day 18/19 security invariants:
  - Adversarial identifiers, C1/Bidi/BOM/CRLF controls, length bounds & scalar confusion
  - Timestamp parsing edge cases (leap days, offsets, naive/non-UTC, invalid calendar dates)
  - Raw payload verbatim preservation, immutability, hash tamper rejection, and nested forbidden keys
  - Suricata & Zeek normalizer determinism, missing-optional null invariants, and blank native IDs
  - Threat intelligence boolean/NaN/Infinity coercion defense, reference sanitization, and round-trip serialization
  - Pydantic v2 and Python 3.12 fallback BaseModel behavioral parity
"""

import copy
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
from app.events.schemas import (
    PYDANTIC_V2,
    EventCategoryEnum,
    EventMetadata,
    NormalizationStatusEnum,
    NormalizedSecurityEvent,
    SourceTypeEnum,
)
from app.events.validation import (
    IngestionDisposition,
    ValidationErrorCategory,
    compute_raw_hash,
    validate_event_metadata,
    validate_ingestion_envelope,
)
from app.threat_intelligence.mock_adapter import FixtureThreatIntelProvider
from app.threat_intelligence.provider_contract import (
    ObservableLookupRequest,
    ProviderLookupStatusEnum,
    ProviderReference,
    sanitize_provider_response,
)
from app.threat_intelligence.schemas import (
    EnrichedObservable,
    EnrichmentProvenance,
    ObservableClassificationEnum,
    ObservableTypeEnum,
    ObservableVerdictEnum,
    ThreatIntelLookupResult,
    ThreatIntelLookupStatusEnum,
    contains_forbidden_ti_keys,
)


def _valid_norm_kwargs(**overrides) -> dict:
    base = {
        "event_id": str(uuid4()),
        "ingestion_id": str(uuid4()),
        "timestamp": "2026-11-30T15:00:00.250Z",
        "source": SourceTypeEnum.ZEEK,
        "event_category": EventCategoryEnum.NETWORK,
        "event_type": "network.connection",
        "host": "zeek-sensor-day19",
        "severity": 2,
        "raw_event": '{"ts": 1732978800.25, "uid": "CDAY19OK"}',
        "metadata": {
            "ingest_time": "2026-11-30T15:00:01.000Z",
            "pipeline_version": "0.2.0",
            "raw_hash": "sha256:" + ("c" * 64),
        },
    }
    base.update(overrides)
    return base


def _ti_provenance() -> EnrichmentProvenance:
    return EnrichmentProvenance(
        source_event_id=str(uuid4()),
        ingestion_id=str(uuid4()),
        source_fields=["destination_ip"],
        original_values=["198.51.100.77"],
        provider="autosoc.day19.regression",
        provider_version="1.0.0",
        method="ti_lookup",
        evidence="Fixture diagnostic evidence",
    )


class TestDay19AdversarialBoundariesAndParity(unittest.TestCase):
    """Test adversarial identifiers, controls, numeric edge cases, and Pydantic/fallback parity."""

    def test_adversarial_control_bom_bidi_and_length_parity_at_ingestion_boundary(self):
        raw = json.dumps({"ts": 1732978800.0, "uid": "C19"})
        rh = compute_raw_hash(raw)
        uid = str(uuid4())
        base_env = {
            "ingestion_id": uid,
            "source_type": "zeek",
            "sensor_id": "zeek-01",
            "ingest_time": "2026-11-30T15:00:00Z",
            "raw_hash": rh,
            "raw_payload": raw,
        }

        adversarial_sensors = [
            "",
            "   \t  ",
            "s1\x00nul",
            "s1\r\nHEADER: injected",
            "s1\x85c1_nel",
            "\ufeffbom-sensor",
            "s1\u2066bidi-isolate",
            "s1\u200bzero-width",
            "  " + ("a" * 254),  # exceeds MAX_SENSOR_ID_LENGTH=255 before strip
            "x" * 1024,
        ]
        for bad_sensor in adversarial_sensors:
            res = validate_ingestion_envelope({**base_env, "sensor_id": bad_sensor})
            self.assertFalse(res.valid, f"Envelope validator accepted {bad_sensor!r}")
            self.assertEqual(res.disposition, IngestionDisposition.REJECTED)
            self.assertEqual(res.errors[0].category, ValidationErrorCategory.INVALID_IDENTIFIER)

            if PYDANTIC_V2:
                from pydantic import ValidationError
                from app.events.api_schemas import EventIngestionRequest

                with self.assertRaises(ValidationError, msg=f"API DTO accepted {bad_sensor!r}"):
                    EventIngestionRequest(**{**base_env, "sensor_id": bad_sensor})

        # Valid whitespace-padded bounded sensor_id trims cleanly on both boundaries
        ok_env = validate_ingestion_envelope({**base_env, "sensor_id": "  zeek-edge-01  "})
        self.assertTrue(ok_env.valid)
        self.assertEqual(ok_env.envelope.sensor_id, "zeek-edge-01")
        if PYDANTIC_V2:
            from app.events.api_schemas import EventIngestionRequest

            ok_dto = EventIngestionRequest(**{**base_env, "sensor_id": "  zeek-edge-01  "})
            self.assertEqual(ok_dto.sensor_id, "zeek-edge-01")

        # Padded UUIDs and >255 raw hashes rejected at both boundaries
        for bad_field, bad_val in (
            ("ingestion_id", f" {uid} "),
            ("ingestion_id", "x" * 128),
            ("raw_hash", "sha256:" + ("a" * 63)),
            ("raw_hash", "sha256:" + ("A" * 64)),
        ):
            r_bad = validate_ingestion_envelope({**base_env, bad_field: bad_val})
            self.assertFalse(r_bad.valid)
            if PYDANTIC_V2:
                from pydantic import ValidationError
                from app.events.api_schemas import EventIngestionRequest

                with self.assertRaises(ValidationError):
                    EventIngestionRequest(**{**base_env, bad_field: bad_val})

    def test_timestamp_edge_cases_and_distinct_trimmed_id_enforcement(self):
        uid = str(uuid4())
        # Valid UTC edge cases (leap year, midnight, -00:00 / +00:00)
        for good_ts in (
            "2024-02-29T23:59:59.999Z",
            "2026-11-30T00:00:00+00:00",
            "2026-11-30T00:00:00-00:00",
        ):
            ev = NormalizedSecurityEvent(**_valid_norm_kwargs(timestamp=good_ts))
            self.assertEqual(ev.timestamp, good_ts)

        # Invalid calendar dates, non-UTC offsets, naive timestamps, and non-strings
        for bad_ts in (
            "2026-02-30T00:00:00Z",
            "2026-11-30T15:00:00",
            "2026-11-30T15:00:00+05:30",
            "2026-11-30T15:00:00-04:00",
            "",
            "   ",
            1732978800,
            True,
        ):
            with self.assertRaises((ValueError, TypeError), msg=f"Accepted bad timestamp {bad_ts!r}"):
                NormalizedSecurityEvent(**_valid_norm_kwargs(timestamp=bad_ts))

        # Whitespace-padded identical IDs violate identifier isolation
        with self.assertRaises(ValueError):
            NormalizedSecurityEvent(**_valid_norm_kwargs(event_id=f" {uid} ", ingestion_id=uid))

    def test_scalar_type_coercion_and_metadata_list_control_chars(self):
        # Fractional floats and booleans rejected identically across Pydantic v2 and fallback
        for bad_sev in (True, False, 2.5, 0, 6):
            with self.assertRaises((ValueError, TypeError)):
                NormalizedSecurityEvent(**_valid_norm_kwargs(severity=bad_sev))

        for bad_port in (True, False, -1, 65536, 443.5):
            with self.assertRaises((ValueError, TypeError)):
                NormalizedSecurityEvent(**_valid_norm_kwargs(destination_port=bad_port))

        # Metadata nested structures & control-char checks in list fields (mitre_techniques, tags)
        issues = validate_event_metadata(
            {
                "ingest_time": "2026-11-30T15:00:00Z",
                "pipeline_version": "0.2.0",
                "raw_hash": "sha256:" + ("c" * 64),
                "mitre_techniques": ["T1059\r\nFAKE"],
                "tags": ["safe-tag", "spoof\u202etag"],
                "hashes": {"sha256": 12345},
                "source_fields": ["not-a-dict"],
            }
        )
        fields = {i.field for i in issues}
        self.assertIn("metadata.mitre_techniques", fields)
        self.assertIn("metadata.tags", fields)
        self.assertIn("metadata.hashes", fields)
        self.assertIn("metadata.source_fields", fields)


class TestDay19ProvenanceNormalizationAndDeterminism(unittest.TestCase):
    """Verify raw payload immutability, hash provenance, and normalizer consistency."""

    def test_raw_payload_verbatim_immutability_and_hash_tamper_rejection(self):
        normalizer = DeterministicEventNormalizer()
        # Preserve exact key spacing/formatting in raw_payload
        raw_payload = '{\n  "timestamp" : "2026-11-29T15:05:00+02:00",\n  "event_type": "alert",\n  "flow_id": "  ",\n  "src_ip": "10.1.2.3",\n  "dest_ip": "198.51.100.88",\n  "alert": {"severity": 2}\n}'
        envelope = {
            "ingestion_id": str(uuid4()),
            "source_type": "suricata",
            "sensor_id": "suri-edge-19",
            "ingest_time": "2026-11-29T15:05:01Z",
            "raw_hash": compute_raw_hash(raw_payload),
            "raw_payload": raw_payload,
        }
        snapshot = copy.deepcopy(envelope)

        # Verify single-character tamper in raw_payload triggers HASH_MISMATCH
        tampered = {**envelope, "raw_payload": raw_payload.replace("10.1.2.3", "10.1.2.4")}
        res_tampered = validate_ingestion_envelope(tampered)
        self.assertFalse(res_tampered.valid)
        self.assertEqual(res_tampered.errors[0].category, ValidationErrorCategory.HASH_MISMATCH)

        # Valid normalization never mutates input envelope or raw_payload and normalizes +02:00 -> UTC
        fixed_event_id = str(uuid4())
        res1 = normalizer.normalize_envelope(envelope, event_id=fixed_event_id)
        res2 = normalizer.normalize_envelope(envelope, event_id=fixed_event_id)
        self.assertEqual(envelope, snapshot)
        self.assertEqual(res1.normalization_status, NormalizationStatusEnum.NORMALIZED)
        self.assertIsNotNone(res1.event)
        self.assertEqual(res1.event.raw_event, raw_payload)
        self.assertEqual(res1.event.timestamp, "2026-11-29T13:05:00.000Z")
        self.assertEqual(res1.event.severity, 4)
        self.assertEqual(res1.event.metadata["raw_hash"], envelope["raw_hash"])
        self.assertIsNone(res1.event.metadata["source_event_id"])
        self.assertIsNone(res1.event.user)
        self.assertIsNone(res1.event.domain)
        self.assertIsNone(res1.event.command_line)
        # Strict determinism for identical inputs
        self.assertEqual(res1.model_dump(), res2.model_dump())

    def test_zeek_and_suricata_native_id_preservation_and_invalid_payload_isolation(self):
        normalizer = DeterministicEventNormalizer()

        zeek_valid_raw = json.dumps(
            {
                "ts": 1732978800.5,
                "uid": "  CValidUid99  ",
                "id.orig_h": "192.0.2.10",
                "id.resp_h": "2001:db8:0:0::1",
                "proto": "tcp",
            }
        )
        zeek_env = {
            "ingestion_id": str(uuid4()),
            "source_type": "zeek",
            "sensor_id": "zeek-19",
            "ingest_time": "2026-11-30T15:00:01Z",
            "raw_hash": compute_raw_hash(zeek_valid_raw),
            "raw_payload": zeek_valid_raw,
        }
        zeek_res = normalizer.normalize_envelope(zeek_env)
        self.assertIsNotNone(zeek_res.event)
        self.assertEqual(zeek_res.event.metadata["source_event_id"], "CValidUid99")
        # IPv6 RFC 5952 compressed form preserved
        self.assertEqual(zeek_res.event.destination_ip, "2001:db8::1")
        self.assertIsNone(zeek_res.event.file_hash)
        self.assertIsNone(zeek_res.event.process)

        # Unsupported source_type keeps normalization fail-safe
        custom_env = {
            "ingestion_id": str(uuid4()),
            "source_type": "custom",
            "sensor_id": "custom-19",
            "ingest_time": "2026-11-30T15:00:01Z",
            "raw_hash": compute_raw_hash("{}"),
            "raw_payload": "{}",
        }
        custom_res = normalizer.normalize_envelope(custom_env)
        self.assertEqual(custom_res.normalization_status, NormalizationStatusEnum.UNSUPPORTED)
        self.assertIsNone(custom_res.event)


class TestDay19ThreatIntelAndSerializationParity(unittest.TestCase):
    """Verify TI confidence/boolean guards, nested forbidden keys, references, and round-trips."""

    def test_ti_lookup_result_rejects_boolean_coercion_and_non_finite_diagnostics(self):
        base = {
            "provider": "fixture_ti",
            "provider_version": "1.0.0",
            "observable_type": ObservableTypeEnum.IP,
            "normalized_value": "198.51.100.77",
            "lookup_status": ThreatIntelLookupStatusEnum.SUCCESS,
            "verdict": ObservableVerdictEnum.BENIGN,
            "evidence": "Verified fixture allowlist match",
            "lookup_timestamp": "2026-11-30T15:00:00Z",
        }

        for field, bad_val in (
            ("confidence", True),
            ("confidence", False),
            ("confidence", float("nan")),
            ("confidence", float("inf")),
            ("confidence", float("-inf")),
            ("score", True),
            ("score", False),
            ("retry_count", True),
            ("processing_duration_ms", True),
            ("processing_duration_ms", float("nan")),
        ):
            with self.assertRaises((ValueError, TypeError), msg=f"Accepted {field}={bad_val!r}"):
                ThreatIntelLookupResult(**{**base, field: bad_val})

        # Valid diagnostic fields round-trip cleanly with optional nulls preserved
        valid_ti = ThreatIntelLookupResult(
            **base,
            confidence=0.85,
            score=10,
            processing_duration_ms=12.5,
            retry_count=1,
            retry_exhausted=False,
            is_mock=True,
        )
        dumped = valid_ti.model_dump()
        self.assertIsNone(dumped["failure_category"])
        self.assertEqual(dumped["is_mock"], True)
        rehydrated = ThreatIntelLookupResult(**json.loads(json.dumps(dumped)))
        self.assertEqual(rehydrated.model_dump(), dumped)

    def test_nested_mixed_case_forbidden_keys_and_reference_sanitization(self):
        # Nested mixed-case variants caught by TI guard
        for payload in (
            {"outer": [{"rAw_PaYlOaD": "x"}]},
            {"nested": {"deep": {" Raw_Event ": "y"}}},
        ):
            self.assertTrue(contains_forbidden_ti_keys(payload))
            with self.assertRaises(ValueError):
                EnrichedObservable(
                    observable_type=ObservableTypeEnum.IP,
                    normalized_value="198.51.100.77",
                    original_value="198.51.100.77",
                    classification=ObservableClassificationEnum.PUBLIC_ROUTABLE,
                    verdict=ObservableVerdictEnum.UNKNOWN,
                    context=payload,
                    provenance=_ti_provenance(),
                )

        if PYDANTIC_V2:
            from app.events.enrichment_contract import contains_forbidden_raw_keys

            self.assertTrue(contains_forbidden_raw_keys({"a": [{"rAw_EvEnT": "z"}]}))
            self.assertTrue(contains_forbidden_raw_keys({"a": [{"  raw_payload  ": "z"}]}))

        # Sanitizer strips invisible-only reference_id -> None while preserving valid HTTPS ref
        san = sanitize_provider_response(
            {
                "lookup_status": "found",
                "verdict": "suspicious",
                "confidence": 0.65,
                "evidence": {"summary": "Observed in fixture feed"},
                "references": [
                    {
                        "source_name": "  fixture-feed  ",
                        "reference_id": "\u200b\u202e",
                        "reference_url": "https://intel.example.invalid/ioc/198.51.100.77",
                    }
                ],
            },
            provider_name="fixture_ti",
            provider_version="1.0.0",
            observable_type=ObservableTypeEnum.IP,
            normalized_value="198.51.100.77",
            live_lookup_performed=False,
        )
        self.assertEqual(san.lookup_status, ProviderLookupStatusEnum.FOUND)
        self.assertEqual(len(san.references), 1)
        self.assertEqual(san.references[0].source_name, "fixture-feed")
        self.assertIsNone(san.references[0].reference_id)
        self.assertEqual(
            san.references[0].reference_url,
            "https://intel.example.invalid/ioc/198.51.100.77",
        )

        # Fixture provider remains strictly local/non-live
        fixture_provider = FixtureThreatIntelProvider()
        self.assertFalse(fixture_provider.is_live_lookup)
        res = fixture_provider.lookup(
            ObservableLookupRequest(
                observable_type=ObservableTypeEnum.IP,
                normalized_value="203.0.113.254",
            )
        )
        self.assertFalse(res.live_lookup_performed)
        if res.verdict == ObservableVerdictEnum.UNKNOWN:
            self.assertIsNone(res.confidence)

    def test_normalized_event_and_metadata_serialization_roundtrip_parity(self):
        meta = EventMetadata(
            ingest_time="2026-11-30T15:00:01.000Z",
            pipeline_version="0.2.0",
            raw_hash="sha256:" + ("d" * 64),
            source_event_id=None,
            tags=["regression"],
        )
        ev = NormalizedSecurityEvent(
            **_valid_norm_kwargs(metadata=meta.model_dump())
        )
        dumped = ev.model_dump()
        self.assertIsNone(dumped["user"])
        self.assertIsNone(dumped["source_ip"])
        self.assertIsNone(dumped["command_line"])
        rehydrated = NormalizedSecurityEvent(**json.loads(json.dumps(dumped)))
        self.assertEqual(rehydrated.model_dump(), dumped)


if __name__ == "__main__":
    unittest.main()
