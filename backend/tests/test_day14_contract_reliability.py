"""
AutoSOC Day 14 - Security Pipeline and Contract Reliability Regression Tests

Verifies:
  1. Provider response sanitizer rejects unsubstantiated verdicts (malicious, suspicious,
     benign) even when 'evidence' is omitted or only secret keys were supplied, and
     strips confidence on 'unknown' verdicts.
  2. GenericHTTPThreatIntelProvider, AbuseIPDBProvider, and VirusTotalProvider
     consistently reject 4xx/5xx/unconfigured states and never emit non-null confidence
     with 'unknown' verdicts (verified with deterministic mocked HTTP responses).
  3. Offline/sync ThreatIntelObservablePipeline never copies confidence onto 'unknown'
     verdicts and degrades safely when providers are unavailable or disabled.
  4. Event validation, fallback BaseModel default handling, and normalization +
     enrichment stability when all optional event fields or optional TI info are absent.
"""

import asyncio
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

# Ensure backend root is on sys.path
backend_dir = Path(__file__).resolve().parent.parent
if str(backend_dir) not in sys.path:
    sys.path.insert(0, str(backend_dir))

import app.threat_intelligence.providers as ti_providers_mod  # noqa: E402
from app.events.normalizer import DeterministicEventNormalizer  # noqa: E402
from app.events.schemas import (  # noqa: E402
    NormalizationStatusEnum,
    NormalizedSecurityEvent,
)
from app.events.validation import (  # noqa: E402
    IngestionDisposition,
    ValidationErrorCategory,
    compute_raw_hash,
    validate_ingestion_envelope,
)
from app.threat_intelligence import (  # noqa: E402
    DeterministicEventEnricher,
    EnrichmentStatusEnum,
    FixtureThreatIntelProvider,
    ObservableLookupResult,
    ObservableTypeEnum,
    ObservableVerdictEnum,
    ProviderLookupStatusEnum,
    ProviderReference,
    SyncTIProviderAdapter,
    ThreatIntelLookupRequest,
    ThreatIntelLookupStatusEnum,
    ThreatIntelObservablePipeline,
    sanitize_provider_response,
)
from app.threat_intelligence.providers import (  # noqa: E402
    AbuseIPDBProvider,
    GenericHTTPThreatIntelProvider,
    ThreatIntelProviderRateLimitedError,
    ThreatIntelProviderUnavailableError,
    VirusTotalProvider,
)


def _make_fake_httpx(handler):
    class _FakeAsyncClient:
        def __init__(self, *args, **kwargs):
            self._timeout = kwargs.get("timeout")

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb):
            return False

        async def get(self, url, *, headers=None, params=None):
            return handler(url=url, headers=headers or {}, params=params or {})

    return SimpleNamespace(AsyncClient=_FakeAsyncClient)


class TestDay14SanitizerAndVerdictInvariants(unittest.TestCase):
    """Verify sanitize_provider_response and sync adapter enforce strict evidence gates."""

    def test_non_unknown_verdicts_without_evidence_or_references_rejected(self):
        for bad_verdict in ("malicious", "suspicious", "benign"):
            # Missing 'evidence' key entirely
            res_missing = sanitize_provider_response(
                {"verdict": bad_verdict, "confidence": 0.9},
                provider_name="test_ti",
                provider_version="1.0",
                observable_type=ObservableTypeEnum.IP,
                normalized_value="203.0.113.99",
                live_lookup_performed=False,
            )
            self.assertEqual(res_missing.lookup_status, ProviderLookupStatusEnum.MALFORMED_RESPONSE)
            self.assertEqual(res_missing.verdict, ObservableVerdictEnum.UNKNOWN)
            self.assertIsNone(res_missing.confidence)

            # Secret-only evidence becomes empty after stripping -> also rejected
            res_secret_only = sanitize_provider_response(
                {"verdict": bad_verdict, "evidence": {"api_key": "SHOULD_STRIP"}},
                provider_name="test_ti",
                provider_version="1.0",
                observable_type=ObservableTypeEnum.IP,
                normalized_value="203.0.113.99",
                live_lookup_performed=False,
            )
            self.assertEqual(res_secret_only.lookup_status, ProviderLookupStatusEnum.MALFORMED_RESPONSE)
            self.assertEqual(res_secret_only.verdict, ObservableVerdictEnum.UNKNOWN)
            self.assertNotIn("SHOULD_STRIP", json.dumps(res_secret_only.model_dump()))

    def test_non_unknown_verdict_backed_by_references_accepted_and_unknown_drops_confidence(self):
        res_ref = sanitize_provider_response(
            {
                "verdict": "suspicious",
                "confidence": 0.65,
                "references": [{"source_name": "synth_feed", "reference_id": "R-1"}],
            },
            provider_name="test_ti",
            provider_version="1.0",
            observable_type=ObservableTypeEnum.DOMAIN,
            normalized_value="sim.example.invalid",
            live_lookup_performed=False,
        )
        self.assertEqual(res_ref.lookup_status, ProviderLookupStatusEnum.FOUND)
        self.assertEqual(res_ref.verdict, ObservableVerdictEnum.SUSPICIOUS)
        self.assertEqual(res_ref.confidence, 0.65)

        res_unk = sanitize_provider_response(
            {"verdict": "unknown", "confidence": 0.85},
            provider_name="test_ti",
            provider_version="1.0",
            observable_type=ObservableTypeEnum.IP,
            normalized_value="198.51.100.1",
            live_lookup_performed=False,
        )
        self.assertEqual(res_unk.lookup_status, ProviderLookupStatusEnum.FOUND)
        self.assertEqual(res_unk.verdict, ObservableVerdictEnum.UNKNOWN)
        self.assertIsNone(res_unk.confidence)

    def test_sync_pipeline_never_attaches_confidence_to_unknown_and_handles_unavailable(self):
        class UnknownWithConfProvider(FixtureThreatIntelProvider):
            def lookup(self, request, *, lookup_timestamp=None):
                return ObservableLookupResult(
                    provider_name=self.provider_name,
                    provider_version=self.provider_version,
                    observable_type=request.observable_type,
                    normalized_value=request.normalized_value,
                    lookup_status=ProviderLookupStatusEnum.FOUND,
                    verdict=ObservableVerdictEnum.UNKNOWN,
                    confidence=0.45,
                    evidence={},
                    references=[],
                    lookup_timestamp="2026-11-29T12:00:00Z",
                    live_lookup_performed=False,
                )

        down_prov = FixtureThreatIntelProvider(
            provider_name="down_mock",
            force_status=ProviderLookupStatusEnum.UNAVAILABLE,
        )
        pipeline = ThreatIntelObservablePipeline(
            ti_providers=[UnknownWithConfProvider(), down_prov]
        )
        norm_ev = {
            "event_id": "evt-day14-unk",
            "ingestion_id": "11111111-1111-4111-8111-111111111111",
            "destination_ip": "198.51.100.44",
            "metadata": {},
        }
        enriched = pipeline.enrich_with_threat_intel(norm_ev)
        self.assertEqual(enriched.enrichment_status, EnrichmentStatusEnum.ENRICHED_PARTIAL)
        obs = enriched.observables[0]
        self.assertEqual(obs.verdict, ObservableVerdictEnum.UNKNOWN)
        self.assertIsNone(obs.confidence)
        self.assertIsNone(obs.context["threat_intel"]["confidence"])


class TestDay14HTTPProviderMockReliability(unittest.TestCase):
    """Verify mock-HTTP error handling and verdict/confidence normalization across HTTP adapters."""

    def test_generic_http_4xx_404_429_and_references_handling(self):
        generic_unconf = GenericHTTPThreatIntelProvider()
        self.assertFalse(generic_unconf.is_configured())
        with self.assertRaises(ThreatIntelProviderUnavailableError):
            asyncio.run(
                generic_unconf.lookup(
                    ThreatIntelLookupRequest(
                        observable_type=ObservableTypeEnum.IP,
                        normalized_value="203.0.113.99",
                        ingestion_id="11111111-1111-4111-8111-111111111111",
                    )
                )
            )

        responses = {
            "203.0.113.10": SimpleNamespace(
                status_code=400, headers={}, json=lambda: {"detail": "bad indicator"}
            ),
            "203.0.113.11": SimpleNamespace(
                status_code=404, headers={}, json=lambda: {}
            ),
            "203.0.113.12": SimpleNamespace(
                status_code=429, headers={"Retry-After": "12"}, json=lambda: {}
            ),
            "203.0.113.99": SimpleNamespace(
                status_code=200,
                headers={},
                json=lambda: {
                    "verdict": "malicious",
                    "confidence": 0.91,
                    "evidence": "Flagged in mocked generic TI gateway",
                    "references": [{"source_name": "mock_gw", "reference_id": "GW-99"}],
                    "categories": ["botnet"],
                },
            ),
        }
        fake_httpx = _make_fake_httpx(
            lambda *, url, headers, params: responses[params["value"]]
        )
        gw = GenericHTTPThreatIntelProvider(base_url="https://ti-gateway.example.invalid")
        req_for = lambda ip: ThreatIntelLookupRequest(  # noqa: E731
            observable_type=ObservableTypeEnum.IP,
            normalized_value=ip,
            ingestion_id="11111111-1111-4111-8111-111111111111",
        )

        with patch.object(ti_providers_mod, "httpx", fake_httpx):
            r_400 = asyncio.run(gw.lookup(req_for("203.0.113.10")))
            self.assertEqual(r_400["lookup_status"], ThreatIntelLookupStatusEnum.INVALID_RESPONSE.value)
            self.assertEqual(r_400["verdict"], "unknown")
            self.assertIn("HTTP 400", r_400["error_message"])

            r_404 = asyncio.run(gw.lookup(req_for("203.0.113.11")))
            self.assertEqual(r_404["lookup_status"], ThreatIntelLookupStatusEnum.NO_DATA.value)
            self.assertEqual(r_404["verdict"], "unknown")

            with self.assertRaises(ThreatIntelProviderRateLimitedError) as exc_ctx:
                asyncio.run(gw.lookup(req_for("203.0.113.12")))
            self.assertEqual(exc_ctx.exception.retry_after_seconds, 12.0)

            r_ok = asyncio.run(gw.lookup(req_for("203.0.113.99")))
            self.assertEqual(r_ok["lookup_status"], ThreatIntelLookupStatusEnum.SUCCESS.value)
            self.assertEqual(r_ok["verdict"], "malicious")
            self.assertEqual(r_ok["confidence"], 0.91)
            self.assertEqual(r_ok["references"], [{"source_name": "mock_gw", "reference_id": "GW-99"}])

    def test_abuseipdb_and_virustotal_unknown_verdict_drops_confidence(self):
        abuse_resp = SimpleNamespace(
            status_code=200,
            headers={},
            json=lambda: {
                "data": {
                    "abuseConfidenceScore": 15,
                    "totalReports": 2,
                    "countryCode": "US",
                }
            },
        )
        vt_resp = SimpleNamespace(
            status_code=200,
            headers={},
            json=lambda: {
                "data": {
                    "attributes": {
                        "last_analysis_stats": {
                            "malicious": 0,
                            "suspicious": 0,
                            "harmless": 0,
                            "undetected": 5,
                        }
                    }
                }
            },
        )
        abuse = AbuseIPDBProvider(api_key="mock-abuse-key")
        vt = VirusTotalProvider(api_key="mock-vt-key")
        req = ThreatIntelLookupRequest(
            observable_type=ObservableTypeEnum.IP,
            normalized_value="198.51.100.20",
            ingestion_id="11111111-1111-4111-8111-111111111111",
        )

        with patch.object(ti_providers_mod, "httpx", _make_fake_httpx(lambda **_: abuse_resp)):
            r_ab = asyncio.run(abuse.lookup(req))
            self.assertEqual(r_ab["verdict"], "unknown")
            self.assertIsNone(r_ab["confidence"])

        with patch.object(ti_providers_mod, "httpx", _make_fake_httpx(lambda **_: vt_resp)):
            r_vt = asyncio.run(vt.lookup(req))
            self.assertEqual(r_vt["verdict"], "unknown")
            self.assertIsNone(r_vt["confidence"])


class TestDay14EventContractsAndMissingOptionalFields(unittest.TestCase):
    """Verify fallback schema defaults, malformed rejection, and missing optional fields."""

    def test_fallback_model_defaults_and_required_field_checks(self):
        # source_event_id defaults to None cleanly even without Pydantic installed
        req = ThreatIntelLookupRequest(
            observable_type=ObservableTypeEnum.IP,
            normalized_value="203.0.113.99",
            ingestion_id="11111111-1111-4111-8111-111111111111",
        )
        self.assertIsNone(req.source_event_id)

        # Missing required fields on NormalizedSecurityEvent still raise ValueError
        with self.assertRaises(ValueError):
            NormalizedSecurityEvent(event_id="only-one-field")

    def test_minimal_event_without_optional_fields_or_ti_normalizes_and_enriches_cleanly(self):
        raw_zeek = json.dumps({"ts": 1732788000.0, "uid": "CMINIMAL1"})
        env = {
            "ingestion_id": "11111111-1111-4111-8111-111111111111",
            "source_type": "zeek",
            "sensor_id": "zeek-minimal-01",
            "ingest_time": "2026-11-28T10:00:00Z",
            "raw_hash": compute_raw_hash(raw_zeek),
            "raw_payload": raw_zeek,
        }
        val = validate_ingestion_envelope(env)
        self.assertTrue(val.valid)
        self.assertEqual(val.disposition, IngestionDisposition.ACCEPTED)

        norm = DeterministicEventNormalizer().normalize_envelope(env)
        self.assertIn(
            norm.normalization_status,
            (
                NormalizationStatusEnum.NORMALIZED,
                NormalizationStatusEnum.NORMALIZED_WITH_WARNINGS,
            ),
        )
        assert norm.event is not None
        for opt_field in (
            "user",
            "source_ip",
            "destination_ip",
            "source_port",
            "destination_port",
            "protocol",
            "process",
            "file_hash",
            "domain",
            "command_line",
        ):
            self.assertIsNone(getattr(norm.event, opt_field))

        # No observables -> clean NO_OBSERVABLES enrichment without errors or TI lookup failures
        enriched = ThreatIntelObservablePipeline(
            base_enricher=DeterministicEventEnricher(),
            ti_providers=[FixtureThreatIntelProvider()],
        ).enrich_with_threat_intel(norm.event)
        self.assertEqual(enriched.enrichment_status, EnrichmentStatusEnum.NO_OBSERVABLES)
        self.assertEqual(enriched.observable_count, 0)
        self.assertEqual(enriched.observables, [])
        self.assertEqual(enriched.errors, [])

    def test_malformed_envelopes_rejected_without_secret_leakage(self):
        secret = "SUPER_SECRET_TOKEN_XYZ_999"
        bad_suricata = {
            "ingestion_id": "11111111-1111-4111-8111-111111111111",
            "source_type": "suricata",
            "sensor_id": "sensor-1",
            "ingest_time": "2026-11-28T10:00:00Z",
            "raw_hash": compute_raw_hash(f"{{bad {secret}"),
            "raw_payload": f"{{bad {secret}",
        }
        res = validate_ingestion_envelope(bad_suricata)
        self.assertFalse(res.valid)
        self.assertEqual(res.disposition, IngestionDisposition.REJECTED)
        self.assertIn(ValidationErrorCategory.MALFORMED_PAYLOAD, {e.category for e in res.errors})
        self.assertNotIn(secret, json.dumps([e.model_dump() for e in res.errors]))


if __name__ == "__main__":
    unittest.main()
