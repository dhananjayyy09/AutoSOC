"""
AutoSOC - Day 18 Security Data Contract & Validation Consistency Tests

Targeted regression tests covering Day 18 security contract and validation alignment:
  - NormalizedSecurityEvent identifier isolation, non-empty required strings, UTC timestamps
  - API ingestion DTO and envelope validator control/Bidi Unicode parity
  - EventMetadata structural, provenance (raw_hash mismatch), and identifier sanitization checks
  - Case-insensitive forbidden raw-key protection across enrichment_contract and TI schemas
  - Direct-construction verdict/confidence/evidence invariants on EnrichedObservable and
    CanonicalEnrichedObservable
  - ProviderReference / reference sanitizer handling for invisible Unicode and URL credentials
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
from app.events.schemas import (
    PYDANTIC_V2,
    EventCategoryEnum,
    NormalizedSecurityEvent,
    SourceTypeEnum,
)
from app.events.validation import (
    ValidationErrorCategory,
    compute_raw_hash,
    validate_event_metadata,
    validate_ingestion_envelope,
)
from app.threat_intelligence.provider_contract import (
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
)


def _base_normalized_event_kwargs() -> dict:
    return {
        "event_id": str(uuid4()),
        "ingestion_id": str(uuid4()),
        "timestamp": "2026-11-30T10:15:30.123Z",
        "source": SourceTypeEnum.ZEEK,
        "event_category": EventCategoryEnum.NETWORK,
        "event_type": "network.connection",
        "host": "zeek-sensor-01",
        "severity": 2,
        "raw_event": '{"ts": 1732961730.123, "uid": "Cday18test"}',
        "metadata": {
            "ingest_time": "2026-11-30T10:15:31.000Z",
            "pipeline_version": "0.2.0",
            "raw_hash": "sha256:" + ("a" * 64),
        },
    }


def _observable_provenance() -> EnrichmentProvenance:
    return EnrichmentProvenance(
        source_event_id=str(uuid4()),
        ingestion_id=str(uuid4()),
        source_fields=["source_ip"],
        original_values=["203.0.113.50"],
        provider="autosoc.ti.test",
        provider_version="1.0.0",
        method="ti_lookup",
        evidence="Test provider evidence",
    )


class TestDay18EventContractConsistency(unittest.TestCase):
    """Verify event schema invariants, identifier isolation, and metadata/normalizer alignment."""

    def test_normalized_event_rejects_empty_required_strings_same_ids_and_non_utc_timestamps(self):
        base = _base_normalized_event_kwargs()

        # Valid baseline constructs cleanly
        valid_ev = NormalizedSecurityEvent(**base)
        self.assertEqual(valid_ev.event_id, base["event_id"])

        # Explicit +00:00 UTC offset accepted cleanly
        utc_offset_ev = NormalizedSecurityEvent(**{**base, "timestamp": "2026-11-30T10:15:30+00:00"})
        self.assertEqual(utc_offset_ev.timestamp, "2026-11-30T10:15:30+00:00")

        # Empty/whitespace required strings rejected
        for field in ("event_id", "ingestion_id", "timestamp", "event_type", "host", "raw_event"):
            with self.assertRaises(ValueError, msg=f"Expected rejection for blank {field}"):
                NormalizedSecurityEvent(**{**base, field: "   "})

        # Identifier isolation: event_id must not duplicate ingestion_id
        same_uuid = str(uuid4())
        with self.assertRaises(ValueError):
            NormalizedSecurityEvent(**{**base, "event_id": same_uuid, "ingestion_id": same_uuid})

        # Naive, non-UTC, or invalid timestamps rejected
        for bad_ts in ("2026-11-30T10:15:30", "2026-11-30T10:15:30+05:30", "not-a-timestamp"):
            with self.assertRaises(ValueError, msg=f"Expected rejection for timestamp={bad_ts!r}"):
                NormalizedSecurityEvent(**{**base, "timestamp": bad_ts})

    def test_metadata_validation_provenance_hash_mismatch_nested_types_and_control_chars(self):
        expected_hash = "sha256:" + ("a" * 64)
        wrong_hash = "sha256:" + ("b" * 64)

        issues = validate_event_metadata(
            {
                "ingest_time": "2026-11-30T10:15:31.000Z",
                "pipeline_version": "0.2.0",
                "raw_hash": wrong_hash,
                "sensor_id": "sensor\u202espoof",
                "correlation_id": "corr\r\ninject",
                "source_event_id": "src\u200bid",
                "source_severity": True,
                "pid": False,
                "parent_pid": -1,
                "is_internal_src": "yes",
                "hashes": {"": "abc"},
                "geo": "not-an-object",
                "threat_intel": ["bad"],
            },
            expected_raw_hash=expected_hash,
        )
        by_field = {issue.field: issue for issue in issues}

        self.assertEqual(by_field["metadata.raw_hash"].category, ValidationErrorCategory.HASH_MISMATCH)
        self.assertEqual(by_field["metadata.sensor_id"].category, ValidationErrorCategory.INVALID_IDENTIFIER)
        self.assertEqual(by_field["metadata.correlation_id"].category, ValidationErrorCategory.INVALID_IDENTIFIER)
        self.assertIn("metadata.source_event_id", by_field)
        self.assertIn("metadata.source_severity", by_field)
        self.assertIn("metadata.pid", by_field)
        self.assertIn("metadata.parent_pid", by_field)
        self.assertIn("metadata.is_internal_src", by_field)
        self.assertIn("metadata.hashes", by_field)
        self.assertIn("metadata.geo", by_field)
        self.assertIn("metadata.threat_intel", by_field)

    def test_envelope_validator_and_api_dto_reject_bidi_and_control_sensor_ids(self):
        raw_payload = json.dumps({"ts": 1732961730.0, "uid": "C1"})
        base_env = {
            "ingestion_id": str(uuid4()),
            "source_type": "zeek",
            "sensor_id": "zeek-01",
            "ingest_time": "2026-11-30T10:15:31Z",
            "raw_hash": compute_raw_hash(raw_payload),
            "raw_payload": raw_payload,
        }

        for bad_sensor in ("fw-01\r\nINJECT", "fw-01\u202ebidi", "fw-01\u200b"):
            bad_env = {**base_env, "sensor_id": bad_sensor}
            res = validate_ingestion_envelope(bad_env)
            self.assertFalse(res.valid)
            self.assertEqual(res.errors[0].category, ValidationErrorCategory.INVALID_IDENTIFIER)

            if PYDANTIC_V2:
                from pydantic import ValidationError
                from app.events.api_schemas import EventIngestionRequest

                with self.assertRaises(ValidationError):
                    EventIngestionRequest(**bad_env)

    def test_normalizer_blank_source_event_ids_become_null_not_empty_strings(self):
        normalizer = DeterministicEventNormalizer()

        zeek_raw = json.dumps({"ts": 1732961730.0, "uid": "   ", "id.orig_h": "10.0.0.5"})
        zeek_env = {
            "ingestion_id": str(uuid4()),
            "source_type": "zeek",
            "sensor_id": "zeek-01",
            "ingest_time": "2026-11-30T10:15:31Z",
            "raw_hash": compute_raw_hash(zeek_raw),
            "raw_payload": zeek_raw,
        }
        zeek_res = normalizer.normalize_envelope(zeek_env)
        self.assertIsNotNone(zeek_res.event)
        self.assertIsNone(zeek_res.event.metadata["source_event_id"])
        self.assertEqual(zeek_res.event.raw_event, zeek_raw)

        suri_raw = json.dumps(
            {
                "timestamp": "2026-11-30T10:15:30Z",
                "event_type": "flow",
                "flow_id": "   ",
                "src_ip": "10.0.0.5",
                "dest_ip": "198.51.100.10",
                "proto": "TCP",
            }
        )
        suri_env = {
            "ingestion_id": str(uuid4()),
            "source_type": "suricata",
            "sensor_id": "suri-01",
            "ingest_time": "2026-11-30T10:15:31Z",
            "raw_hash": compute_raw_hash(suri_raw),
            "raw_payload": suri_raw,
        }
        suri_res = normalizer.normalize_envelope(suri_env)
        self.assertIsNotNone(suri_res.event)
        self.assertIsNone(suri_res.event.metadata["source_event_id"])


class TestDay18ThreatIntelAndEnrichmentConsistency(unittest.TestCase):
    """Verify TI observable, reference, raw-key, and evidence-verdict contract consistency."""

    def test_enriched_observable_enforces_unknown_confidence_evidence_and_raw_keys(self):
        prov = _observable_provenance()
        base = {
            "observable_type": ObservableTypeEnum.IP,
            "normalized_value": "203.0.113.50",
            "original_value": "203.0.113.50",
            "classification": ObservableClassificationEnum.PUBLIC_ROUTABLE,
            "provenance": prov,
        }

        # UNKNOWN with confidence must fail directly
        with self.assertRaises(ValueError):
            EnrichedObservable(**base, verdict=ObservableVerdictEnum.UNKNOWN, confidence=0.8)

        # Non-UNKNOWN without evidence_summary or references must fail directly
        with self.assertRaises(ValueError):
            EnrichedObservable(**base, verdict=ObservableVerdictEnum.MALICIOUS, confidence=0.9)

        # Non-finite / boolean confidence must fail
        with self.assertRaises(ValueError):
            EnrichedObservable(
                **base,
                verdict=ObservableVerdictEnum.MALICIOUS,
                confidence=float("nan"),
                evidence_summary="matched feed",
            )
        with self.assertRaises(ValueError):
            EnrichedObservable(
                **base,
                verdict=ObservableVerdictEnum.MALICIOUS,
                confidence=True,
                evidence_summary="matched feed",
            )

        # Raw keys inside context or references must fail (case-insensitively)
        with self.assertRaises(ValueError):
            EnrichedObservable(
                **base,
                verdict=ObservableVerdictEnum.UNKNOWN,
                context={"nested": {"RAW_PAYLOAD": "leak"}},
            )
        with self.assertRaises(ValueError):
            EnrichedObservable(
                **base,
                verdict=ObservableVerdictEnum.BENIGN,
                evidence_summary="allowlisted",
                references=[{"source_name": "feed", "raw_event": "leak"}],
            )

        # Evidence-backed BENIGN passes cleanly
        ok = EnrichedObservable(
            **base,
            verdict=ObservableVerdictEnum.BENIGN,
            confidence=0.95,
            evidence_summary="allowlisted CDN",
        )
        self.assertEqual(ok.confidence, 0.95)

    def test_enrichment_contract_canonical_observable_and_forbidden_keys_case_insensitive(self):
        if not PYDANTIC_V2:
            self.skipTest("enrichment_contract requires Pydantic v2")

        from pydantic import ValidationError
        from app.events.enrichment_contract import (
            CanonicalEnrichedObservable,
            CanonicalObservableProvenance,
            ThreatIntelContext,
            contains_forbidden_raw_keys,
        )

        self.assertTrue(contains_forbidden_raw_keys({"nested": [{"RAW_PAYLOAD": "secret"}]}))
        self.assertTrue(contains_forbidden_raw_keys({" Raw_Event ": "secret"}))

        prov = CanonicalObservableProvenance(
            source_event_id=str(uuid4()),
            ingestion_id=str(uuid4()),
            source_fields=["domain"],
            original_values=["evil.example.invalid"],
            provider="autosoc.ti.test",
            provider_version="1.0.0",
            method="ti_lookup",
            evidence="matched",
        )

        with self.assertRaises(ValidationError):
            CanonicalEnrichedObservable(
                observable_type=ObservableTypeEnum.DOMAIN,
                normalized_value="evil.example.invalid",
                original_value="evil.example.invalid",
                classification=ObservableClassificationEnum.RESERVED_TEST_DOMAIN,
                verdict=ObservableVerdictEnum.UNKNOWN,
                confidence=0.7,
                provenance=prov,
            )

        with self.assertRaises(ValidationError):
            CanonicalEnrichedObservable(
                observable_type=ObservableTypeEnum.DOMAIN,
                normalized_value="evil.example.invalid",
                original_value="evil.example.invalid",
                classification=ObservableClassificationEnum.RESERVED_TEST_DOMAIN,
                verdict=ObservableVerdictEnum.SUSPICIOUS,
                confidence=0.6,
                evidence_summary="   ",
                references=[],
                provenance=prov,
            )

        with self.assertRaises(ValidationError):
            CanonicalEnrichedObservable(
                observable_type=ObservableTypeEnum.DOMAIN,
                normalized_value="evil.example.invalid",
                original_value="evil.example.invalid",
                classification=ObservableClassificationEnum.RESERVED_TEST_DOMAIN,
                verdict=ObservableVerdictEnum.UNKNOWN,
                context={"RAW_EVENT": "raw"},
                provenance=prov,
            )

        with self.assertRaises(ValidationError):
            ThreatIntelContext(confidence=float("nan"))

    def test_ti_lookup_result_and_provider_reference_sanitize_unicode_and_urls(self):
        # ThreatIntelLookupResult rejects forbidden raw keys in references & bool/NaN fields
        with self.assertRaises(ValueError):
            ThreatIntelLookupResult(
                provider="p",
                provider_version="1.0",
                observable_type=ObservableTypeEnum.IP,
                normalized_value="203.0.113.50",
                lookup_status=ThreatIntelLookupStatusEnum.SUCCESS,
                verdict=ObservableVerdictEnum.BENIGN,
                confidence=0.9,
                evidence="clean",
                references=[{"source_name": "ok", "RAW_PAYLOAD": "secret"}],
                lookup_timestamp="2026-11-30T10:00:00Z",
            )
        with self.assertRaises(ValueError):
            ThreatIntelLookupResult(
                provider="p",
                provider_version="1.0",
                observable_type=ObservableTypeEnum.IP,
                normalized_value="203.0.113.50",
                lookup_status=ThreatIntelLookupStatusEnum.SUCCESS,
                verdict=ObservableVerdictEnum.BENIGN,
                confidence=float("inf"),
                evidence="clean",
                lookup_timestamp="2026-11-30T10:00:00Z",
            )

        # Direct ProviderReference rejects invisible-only source_name and non-http URLs
        with self.assertRaises(ValueError):
            ProviderReference(source_name="\u200b\u202e")
        with self.assertRaises(ValueError):
            ProviderReference(source_name="valid", reference_url="javascript:alert(1)")

        # Sanitizer rejects references whose source_name collapses to empty after scrubbing
        res_empty_src = sanitize_provider_response(
            {
                "lookup_status": "found",
                "verdict": "malicious",
                "confidence": 0.9,
                "evidence": {"feed": "hit"},
                "references": [{"source_name": "\u200b\u202e"}],
            },
            provider_name="adv",
            provider_version="1.0",
            observable_type=ObservableTypeEnum.IP,
            normalized_value="203.0.113.50",
            live_lookup_performed=False,
        )
        self.assertEqual(res_empty_src.lookup_status, ProviderLookupStatusEnum.MALFORMED_RESPONSE)
        self.assertEqual(res_empty_src.verdict, ObservableVerdictEnum.UNKNOWN)
        self.assertIsNone(res_empty_src.confidence)

        # Sanitizer rejects reference_url containing embedded userinfo credentials
        res_cred_url = sanitize_provider_response(
            {
                "lookup_status": "found",
                "verdict": "malicious",
                "confidence": 0.9,
                "evidence": {"feed": "hit"},
                "references": [
                    {
                        "source_name": "feed",
                        "reference_url": "https://user:SECRET@ti.example.invalid/report/1",
                    }
                ],
            },
            provider_name="adv",
            provider_version="1.0",
            observable_type=ObservableTypeEnum.IP,
            normalized_value="203.0.113.50",
            live_lookup_performed=False,
        )
        self.assertEqual(res_cred_url.lookup_status, ProviderLookupStatusEnum.MALFORMED_RESPONSE)
        self.assertEqual(res_cred_url.verdict, ObservableVerdictEnum.UNKNOWN)


if __name__ == "__main__":
    unittest.main()
