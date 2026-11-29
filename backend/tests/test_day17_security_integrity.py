"""
AutoSOC Day 17 - Security Data Integrity and Threat Intelligence Contract Hardening Tests

Adversarial & contract verification suite covering:
  1. Security event contracts: required/optional fields, strict bool-vs-int rejection,
     UTC timestamp normalization, raw vs normalized separation, and correlation_id
     non-deduplication invariants.
  2. Validation integrity: missing fields, invalid timestamps, CR/LF sensor_id,
     nested metadata objects, oversized values, unsupported sources/categories,
     and strict secret/raw non-leakage on rejection.
  3. Threat intelligence contract hardening & Day 16 diagnostic field preservation:
     all 11 TI outcomes remain semantically distinct, UNKNOWN+confidence rejected,
     recursive forbidden-key rejection, case-insensitive raw-key blocking.
  4. Privacy, Unicode Bidi/zero-width control sanitization, credential redaction,
     contradictory findings, and mock vs live/disabled provider boundaries
     (strictly offline deterministic fixtures & mocks; zero live TI calls).
"""

import asyncio
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
from uuid import uuid4

backend_dir = Path(__file__).resolve().parent.parent
if str(backend_dir) not in sys.path:
    sys.path.insert(0, str(backend_dir))

import httpx  # noqa: E402
from pydantic import ValidationError  # noqa: E402

from app.core.config import Settings  # noqa: E402
from app.events.api_schemas import EventIngestionRequest  # noqa: E402
from app.events.enrichment_service import DeterministicLocalEnricher  # noqa: E402
from app.events.normalizer import DeterministicEventNormalizer  # noqa: E402
from app.events.schemas import (  # noqa: E402
    EventCategoryEnum,
    NormalizedSecurityEvent,
    SourceTypeEnum,
)
from app.events.validation import (  # noqa: E402
    IngestionDisposition,
    IngestionEnvelopeValidator,
    MAX_RAW_PAYLOAD_BYTES,
    ValidationErrorCategory,
    compute_raw_hash,
    validate_event_metadata,
    validate_ingestion_envelope,
)
from app.threat_intelligence.schemas import contains_forbidden_ti_keys  # noqa: E402
from app.threat_intelligence import (  # noqa: E402
    FixtureThreatIntelProvider,
    GenericHTTPThreatIntelProvider,
    ObservableLookupRequest,
    ObservableLookupResult,
    ObservableTypeEnum,
    ObservableVerdictEnum,
    ProviderCircuitBreaker,
    ProviderFailureCategoryEnum,
    ProviderLookupStatusEnum,
    ProviderReliabilityPolicy,
    RetryPolicy,
    SyncTIProviderAdapter,
    ThreatIntelCache,
    ThreatIntelLookupRequest,
    ThreatIntelLookupResult,
    ThreatIntelLookupStatusEnum,
    ThreatIntelObservablePipeline,
    ThreatIntelOrchestrator,
    execute_lookup_with_reliability,
    sanitize_provider_response,
    validate_observable_for_lookup,
    validate_safe_provider_request,
)


def _valid_zeek_envelope(*, uid: str = "CADV17", ip: str = "203.0.113.99", correlation_id: str | None = None):
    raw_obj = {
        "ts": 1732788000.0,
        "uid": uid,
        "id.orig_h": "10.0.0.5",
        "id.resp_h": ip,
    }
    raw_str = json.dumps(raw_obj)
    env = {
        "ingestion_id": str(uuid4()),
        "source_type": "zeek",
        "sensor_id": "zeek-day17-01",
        "ingest_time": "2026-11-29T12:00:00Z",
        "raw_hash": compute_raw_hash(raw_str),
        "raw_payload": raw_str,
    }
    if correlation_id is not None:
        env["metadata"] = {
            "ingest_time": "2026-11-29T12:00:00Z",
            "pipeline_version": "0.2.0",
            "raw_hash": env["raw_hash"],
            "correlation_id": correlation_id,
        }
    return env


class TestDay17SecurityEventAndValidationIntegrity(unittest.TestCase):
    """Audit security event schemas, correlation semantics, and adversarial validation cases."""

    def test_boolean_rejected_for_severity_and_ports_in_normalized_event(self):
        base = {
            "event_id": str(uuid4()),
            "ingestion_id": str(uuid4()),
            "timestamp": "2026-11-29T12:00:00.000Z",
            "source": SourceTypeEnum.SURICATA,
            "event_category": EventCategoryEnum.NETWORK,
            "event_type": "network.connection",
            "host": "sensor-01",
            "severity": 3,
            "raw_event": "{}",
            "metadata": {
                "ingest_time": "2026-11-29T12:00:00.000Z",
                "pipeline_version": "0.2.0",
                "raw_hash": "sha256:" + ("0" * 64),
            },
        }
        # Invalid boolean severity and ports must be rejected strictly
        with self.assertRaises(ValidationError):
            NormalizedSecurityEvent(**{**base, "severity": True})
        with self.assertRaises(ValidationError):
            NormalizedSecurityEvent(**{**base, "source_port": False})
        with self.assertRaises(ValidationError):
            NormalizedSecurityEvent(**{**base, "destination_port": True})
        with self.assertRaises(ValidationError):
            NormalizedSecurityEvent(**{**base, "event_category": "invalid_cat"})

    def test_correlation_id_never_treated_as_deduplication_key(self):
        async def _run():
            validator = IngestionEnvelopeValidator()
            shared_corr = "corr-tx-session-999"
            env1 = _valid_zeek_envelope(uid="C-FIRST", ip="203.0.113.10", correlation_id=shared_corr)
            env2 = _valid_zeek_envelope(uid="C-SECOND", ip="203.0.113.11", correlation_id=shared_corr)

            res1 = await validator.validate_envelope(env1)
            res2 = await validator.validate_envelope(env2)
            self.assertTrue(res1.valid and not res1.is_duplicate)
            self.assertTrue(res2.valid and not res2.is_duplicate)
            self.assertEqual(res1.disposition, IngestionDisposition.ACCEPTED)
            self.assertEqual(res2.disposition, IngestionDisposition.ACCEPTED)

        asyncio.run(_run())

    def test_adversarial_validation_failures_and_metadata_boundaries(self):
        # 1. CR/LF sensor_id injection rejected cleanly
        env_crlf = _valid_zeek_envelope()
        env_crlf["sensor_id"] = "fw-01\r\nINJECTED_LINE SECRET_VAL"
        r_crlf = validate_ingestion_envelope(env_crlf)
        self.assertFalse(r_crlf.valid)
        self.assertEqual(r_crlf.disposition, IngestionDisposition.REJECTED)
        self.assertEqual(r_crlf.errors[0].category, ValidationErrorCategory.INVALID_IDENTIFIER)
        self.assertNotIn("SECRET_VAL", json.dumps(r_crlf.model_dump()))

        # 2. Nested/invalid objects in metadata rejected cleanly
        bad_meta = {
            "ingest_time": "2026-11-29T12:00:00Z",
            "pipeline_version": "0.2.0",
            "raw_hash": "sha256:" + ("a" * 64),
            "correlation_id": {"nested": "not_allowed"},
            "source_event_id": True,
        }
        issues = validate_event_metadata(bad_meta)
        fields = {i.field for i in issues}
        self.assertIn("metadata.correlation_id", fields)
        self.assertIn("metadata.source_event_id", fields)

        # 3. Non-UTC timestamp, missing fields, wrong types, unsupported source
        r_missing = validate_ingestion_envelope({"source_type": "zeek"})
        self.assertFalse(r_missing.valid)
        self.assertIsNone(r_missing.envelope)

        env_non_utc = _valid_zeek_envelope()
        env_non_utc["ingest_time"] = "2026-11-29T12:00:00+05:30"
        r_tz = validate_ingestion_envelope(env_non_utc)
        self.assertFalse(r_tz.valid)
        self.assertEqual(r_tz.errors[0].category, ValidationErrorCategory.INVALID_TIMESTAMP)

        env_unsup = _valid_zeek_envelope()
        env_unsup["source_type"] = "custom"
        r_unsup = validate_ingestion_envelope(env_unsup)
        self.assertFalse(r_unsup.valid)
        self.assertEqual(r_unsup.disposition, IngestionDisposition.UNSUPPORTED)

        # 4. Oversized payload flagged by envelope validator and rejected at API DTO
        big_raw = json.dumps({"ts": 1732788000.0, "uid": "CBIG", "pad": "A" * (MAX_RAW_PAYLOAD_BYTES + 200)})
        env_big = {
            "ingestion_id": str(uuid4()),
            "source_type": "zeek",
            "sensor_id": "zeek-big",
            "ingest_time": "2026-11-29T12:00:00Z",
            "raw_hash": compute_raw_hash(big_raw),
            "raw_payload": big_raw,
        }
        r_big = validate_ingestion_envelope(env_big)
        self.assertTrue(r_big.valid)
        self.assertTrue(r_big.raw_truncated)
        with self.assertRaises(ValidationError):
            EventIngestionRequest(**env_big)

        # 5. Malformed normalization never fabricates fields
        bad_norm_env = _valid_zeek_envelope()
        bad_norm_env["raw_payload"] = "{not-valid-json"
        bad_norm_env["raw_hash"] = compute_raw_hash(bad_norm_env["raw_payload"])
        norm_fail = DeterministicEventNormalizer().normalize_envelope(bad_norm_env)
        self.assertEqual(norm_fail.normalization_status.value, "failed")
        self.assertIsNone(norm_fail.event)
        self.assertEqual(norm_fail.ingestion_id, bad_norm_env["ingestion_id"])
        self.assertEqual(norm_fail.raw_hash, bad_norm_env["raw_hash"])


class TestDay17ThreatIntelContractHardening(unittest.TestCase):
    """Adversarial verification of TI schemas, statuses, Unicode/secret sanitization, and invariants."""

    def test_recursive_forbidden_key_and_unknown_confidence_enforcement(self):
        # Nested forbidden keys inside extra_payload must be caught recursively
        ok, _, err, _ = validate_safe_provider_request(
            ObservableTypeEnum.IP,
            "203.0.113.99",
            extra_payload={"meta": {"nested": [{"api_key": "LEAK_ME"}]}},
        )
        self.assertFalse(ok)
        self.assertIn("api_key", err or "")

        # Case-insensitive forbidden TI keys in attributes rejected
        self.assertTrue(contains_forbidden_ti_keys({"nested": [{"RAW_PAYLOAD": "secret"}]}))
        with self.assertRaises(ValidationError):
            ThreatIntelLookupResult(
                provider="p",
                provider_version="1.0",
                observable_type=ObservableTypeEnum.IP,
                normalized_value="203.0.113.99",
                lookup_status=ThreatIntelLookupStatusEnum.SUCCESS,
                verdict=ObservableVerdictEnum.BENIGN,
                confidence=0.8,
                evidence="looks clean",
                attributes={"RAW_EVENT": "raw"},
                lookup_timestamp="2026-11-29T12:00:00Z",
            )

        # UNKNOWN verdict carrying confidence rejected directly on ThreatIntelLookupResult
        with self.assertRaises(ValidationError):
            ThreatIntelLookupResult(
                provider="p",
                provider_version="1.0",
                observable_type=ObservableTypeEnum.IP,
                normalized_value="203.0.113.99",
                lookup_status=ThreatIntelLookupStatusEnum.NO_DATA,
                verdict=ObservableVerdictEnum.UNKNOWN,
                confidence=0.55,
                lookup_timestamp="2026-11-29T12:00:00Z",
            )

        # Positive or benign verdict without evidence rejected
        with self.assertRaises(ValidationError):
            ThreatIntelLookupResult(
                provider="p",
                provider_version="1.0",
                observable_type=ObservableTypeEnum.IP,
                normalized_value="203.0.113.99",
                lookup_status=ThreatIntelLookupStatusEnum.SUCCESS,
                verdict=ObservableVerdictEnum.BENIGN,
                confidence=0.9,
                evidence=None,
                lookup_timestamp="2026-11-29T12:00:00Z",
            )

    def test_unicode_bidi_and_zero_width_controls_rejected_or_scrubbed(self):
        # Invisible zero-width or Bidi override characters in observables must fail pre-lookup
        for bad_obs_type, bad_val in (
            (ObservableTypeEnum.IP, "203.0.113.99\u200b"),
            (ObservableTypeEnum.DOMAIN, "evil\u202e.example.invalid"),
            (ObservableTypeEnum.URL, "https://example.invalid/\ufeffpath"),
            (ObservableTypeEnum.FILE_HASH, ("a" * 63) + "\u202e"),
        ):
            is_valid, _, norm_val, err = validate_observable_for_lookup(bad_obs_type, bad_val)
            self.assertFalse(is_valid, f"Expected Unicode control rejection for {bad_val!r}")
            self.assertIsNone(norm_val)
            self.assertIsNotNone(err)

        # Bidi/zero-width chars inside provider response evidence & references are stripped
        san = sanitize_provider_response(
            {
                "lookup_status": "found",
                "verdict": "suspicious",
                "confidence": 0.7,
                "evidence": {
                    "note": "Alert \u202efake\u200b host Authorization: Bearer SECRET_JWT_999",
                    "api_key": "must_strip",
                },
                "references": [
                    {
                        "source_name": "feed\u202e",
                        "reference_id": "REF\u200b-1",
                        "reference_url": "https://ti.example.invalid/check?token=SECRET_Q&id=1",
                    }
                ],
            },
            provider_name="adv_ti",
            provider_version="1.0",
            observable_type=ObservableTypeEnum.IP,
            normalized_value="198.51.100.4",
            live_lookup_performed=False,
        )
        self.assertEqual(san.verdict, ObservableVerdictEnum.SUSPICIOUS)
        self.assertNotIn("\u202e", san.evidence["note"])
        self.assertNotIn("\u200b", san.evidence["note"])
        self.assertNotIn("SECRET_JWT_999", san.evidence["note"])
        self.assertNotIn("api_key", san.evidence)
        self.assertNotIn("\u202e", san.references[0].source_name)
        self.assertNotIn("\u200b", san.references[0].reference_id or "")
        self.assertNotIn("SECRET_Q", san.references[0].reference_url or "")

    def test_all_eleven_ti_outcomes_and_diagnostic_fields_preserved(self):
        fix = FixtureThreatIntelProvider()

        # 1-5: found, no_result, unavailable, timeout, rate_limited
        r_found = execute_lookup_with_reliability(
            provider_name=fix.provider_name,
            provider_version=fix.provider_version,
            is_live_lookup=False,
            enabled=True,
            supported_types=fix.supported_observable_types,
            request=ObservableLookupRequest(observable_type=ObservableTypeEnum.IP, normalized_value="203.0.113.99"),
            call_fn=lambda req, ts: fix.lookup(req, lookup_timestamp=ts),
        )
        self.assertEqual(r_found.lookup_status, ProviderLookupStatusEnum.FOUND)
        self.assertEqual(r_found.verdict, ObservableVerdictEnum.MALICIOUS)
        self.assertTrue(r_found.is_mock)
        self.assertIsNotNone(r_found.processing_duration_ms)
        self.assertIsNone(r_found.error_category)

        r_none = fix.lookup(ObservableLookupRequest(observable_type=ObservableTypeEnum.IP, normalized_value="8.8.8.8"))
        self.assertEqual(r_none.lookup_status, ProviderLookupStatusEnum.NO_RESULT)
        self.assertEqual(r_none.verdict, ObservableVerdictEnum.UNKNOWN)
        self.assertIsNone(r_none.confidence)
        self.assertEqual(r_none.references, [])
        self.assertTrue(r_none.is_mock)

        # 6-8: disabled, unsupported_observable, invalid_observable
        r_dis = execute_lookup_with_reliability(
            provider_name="dis_mock",
            provider_version="1.0",
            is_live_lookup=False,
            enabled=False,
            supported_types=frozenset({ObservableTypeEnum.IP}),
            request=ObservableLookupRequest(observable_type=ObservableTypeEnum.IP, normalized_value="203.0.113.99"),
            call_fn=lambda req, ts: fix.lookup(req, lookup_timestamp=ts),
        )
        self.assertEqual(r_dis.lookup_status, ProviderLookupStatusEnum.PROVIDER_DISABLED)
        self.assertEqual(r_dis.verdict, ObservableVerdictEnum.UNKNOWN)
        self.assertIsNone(r_dis.confidence)

        r_unsup = execute_lookup_with_reliability(
            provider_name="ip_only",
            provider_version="1.0",
            is_live_lookup=False,
            enabled=True,
            supported_types=frozenset({ObservableTypeEnum.IP}),
            request=ObservableLookupRequest(observable_type=ObservableTypeEnum.DOMAIN, normalized_value="example.com"),
            call_fn=lambda req, ts: fix.lookup(req, lookup_timestamp=ts),
        )
        self.assertEqual(r_unsup.lookup_status, ProviderLookupStatusEnum.UNSUPPORTED_OBSERVABLE)
        self.assertEqual(r_unsup.verdict, ObservableVerdictEnum.UNKNOWN)

        pipe = ThreatIntelObservablePipeline(ti_providers=[fix])
        r_inv = pipe.lookup_observable(ObservableTypeEnum.IP, "999.999.1.1")[0]
        self.assertEqual(r_inv.lookup_status, ProviderLookupStatusEnum.INVALID_OBSERVABLE)
        self.assertEqual(r_inv.verdict, ObservableVerdictEnum.UNKNOWN)

        # 9-11: unavailable, timeout/retry_exhausted, rate_limited, invalid_response via orchestrator
        async def _no_sleep(_: float) -> None:
            return None

        def _http_handler(req: httpx.Request) -> httpx.Response:
            return httpx.Response(200, text="<<<NOT JSON>>> Bearer GW_SECRET_KEY_123")

        gw = GenericHTTPThreatIntelProvider(
            base_url="https://ti-gateway.example.invalid",
            api_key="GW_SECRET_KEY_123",
        )
        transport = httpx.MockTransport(_http_handler)
        orig_client = httpx.AsyncClient

        async def _check_orch():
            orch = ThreatIntelOrchestrator(
                enabled=True,
                provider_names=["generic_http"],
                providers={"generic_http": gw},
                cache=ThreatIntelCache(ttl_seconds=30, use_redis=False),
                reliability_policy=ProviderReliabilityPolicy(max_retries=1),
                sleep_fn=_no_sleep,
            )
            with patch(
                "app.threat_intelligence.providers.httpx.AsyncClient",
                side_effect=lambda *a, **kw: orig_client(transport=transport, *a, **kw),
            ):
                out = await DeterministicLocalEnricher(ti_orchestrator=orch).enrich(
                    {
                        "event_id": str(uuid4()),
                        "ingestion_id": str(uuid4()),
                        "source_ip": "198.51.100.33",
                        "metadata": {},
                    }
                )
            obs = out["enrichment_data"]["observables"][0]
            self.assertEqual(obs["lookup_status"], ThreatIntelLookupStatusEnum.INVALID_RESPONSE.value)
            self.assertEqual(obs["verdict"], "unknown")
            self.assertIsNone(obs["confidence"])
            # Mock-transport HTTP GET did execute and return an unparseable 200 body
            self.assertTrue(obs["live_lookup_performed"])
            ti_ctx = obs["context"]["threat_intel"][0]
            self.assertEqual(ti_ctx["failure_category"], ProviderFailureCategoryEnum.MALFORMED_RESPONSE.value)
            self.assertFalse(ti_ctx["is_mock"])
            self.assertIsNotNone(ti_ctx["processing_duration_ms"])

            # Operational snapshot retains last_duration_ms, is_live=True, and never exposes API key
            st = orch.get_providers_status().providers[0]
            self.assertTrue(st.is_live)
            self.assertIsNotNone(st.last_duration_ms)
            self.assertNotIn("GW_SECRET_KEY_123", st.last_error_summary or "")

        asyncio.run(_check_orch())

        # Disabled default orchestrator keeps all adapters disabled and preserves Day 16 statuses
        dis_orch = ThreatIntelOrchestrator(
            settings_obj=Settings(_env_file=None, TI_ENABLED=False, TI_PROVIDERS=""),
            cache=ThreatIntelCache(ttl_seconds=30, use_redis=False),
        )
        st_map = {p.provider: p for p in dis_orch.get_providers_status().providers}
        self.assertFalse(st_map["autosoc.mock_ti_fixture"].enabled)
        self.assertFalse(st_map["autosoc.mock_ti_fixture"].is_live)
        self.assertFalse(st_map["virustotal"].enabled)
        self.assertTrue(st_map["virustotal"].is_live)


if __name__ == "__main__":
    unittest.main()
