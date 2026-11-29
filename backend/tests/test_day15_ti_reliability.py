"""
AutoSOC Day 15 - Security Contracts and Threat Intelligence Reliability Regression Tests

Verifies using strictly local deterministic fixtures and mocks (zero live network calls):
  1. Valid provider responses across sync and async adapters.
  2. Empty payloads, invalid JSON, unexpected JSON types/shapes -> fail-closed invalid_response.
  3. HTTP error codes (400/404/429/500) and timeout/unavailable handling without losing error distinction.
  4. Missing fields, unexpected confidence values on unknown verdicts, and missing evidence checks.
  5. Explicit status preservation (no_result vs found vs timeout/error) in sanitize_provider_response.
  6. Recursive key & inline credential scrubbing (Bearer tokens, api_key=..., query params) + URL guards.
  7. Contradictory verdicts (MALICIOUS vs BENIGN, SUSPICIOUS vs BENIGN) -> conservative UNKNOWN
     and accurate multi-provider provenance selection.
  8. Cross-contract compatibility across event normalization/enrichment models, sync/async bridge,
     optional/null fields, and Pydantic v2 / fallback BaseModel serialization round-trips.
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
from app.events.schemas import NormalizedSecurityEvent  # noqa: E402
from app.events.validation import compute_raw_hash  # noqa: E402
from app.threat_intelligence import (  # noqa: E402
    DeterministicEventEnricher,
    EnrichedObservable,
    EnrichmentStatusEnum,
    FixtureThreatIntelProvider,
    ObservableLookupRequest,
    ObservableLookupResult,
    ObservableTypeEnum,
    ObservableVerdictEnum,
    ProviderLookupStatusEnum,
    ProviderReference,
    SyncTIProviderAdapter,
    ThreatIntelLookupRequest,
    ThreatIntelLookupResult,
    ThreatIntelLookupStatusEnum,
    ThreatIntelObservablePipeline,
    execute_lookup_with_reliability,
    sanitize_provider_response,
)
from app.threat_intelligence.providers import (  # noqa: E402
    AbuseIPDBProvider,
    GenericHTTPThreatIntelProvider,
    ThreatIntelProviderRateLimitedError,
    ThreatIntelProviderUnavailableError,
    VirusTotalProvider,
)
from app.threat_intelligence.reliability import (  # noqa: E402
    ProviderCircuitBreaker,
    ProviderReliabilityTracker,
    enforce_verdict_and_evidence_invariants,
)

try:
    from app.threat_intelligence.orchestrator import ThreatIntelOrchestrator

    HAS_ORCHESTRATOR = True
except ImportError:
    ThreatIntelOrchestrator = None  # type: ignore[assignment,misc]
    HAS_ORCHESTRATOR = False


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


class _FakeHTTPResponse:
    def __init__(self, status_code: int, payload=None, *, raw_json_exc=None, headers=None):
        self.status_code = status_code
        self._payload = payload
        self._raw_json_exc = raw_json_exc
        self.headers = headers or {}

    def json(self):
        if self._raw_json_exc is not None:
            raise self._raw_json_exc
        return self._payload


class _StubSyncProvider:
    def __init__(self, name: str, result: ObservableLookupResult, version: str = "1.0") -> None:
        self._name = name
        self._version = version
        self._result = result

    @property
    def provider_name(self) -> str:
        return self._name

    @property
    def provider_version(self) -> str:
        return self._version

    @property
    def is_live_lookup(self) -> bool:
        return False

    @property
    def supported_observable_types(self):
        return frozenset(ObservableTypeEnum)

    def supports(self, observable_type: ObservableTypeEnum) -> bool:
        return True

    def lookup(
        self,
        request: ObservableLookupRequest,
        *,
        lookup_timestamp=None,
    ) -> ObservableLookupResult:
        return self._result


class TestDay15ResponseSanitizationAndStatusPreservation(unittest.TestCase):
    """Verify sanitize_provider_response preserves non-found statuses and scrubs secrets."""

    def test_explicit_no_result_preserved_and_not_coerced_to_found(self):
        res = sanitize_provider_response(
            {
                "lookup_status": "no_result",
                "verdict": "unknown",
                "confidence": 0.99,
            },
            provider_name="mock_ti",
            provider_version="1.0",
            observable_type=ObservableTypeEnum.IP,
            normalized_value="8.8.8.8",
            live_lookup_performed=False,
        )
        self.assertEqual(res.lookup_status, ProviderLookupStatusEnum.NO_RESULT)
        self.assertEqual(res.verdict, ObservableVerdictEnum.UNKNOWN)
        self.assertIsNone(res.confidence)
        self.assertEqual(res.evidence, {})
        self.assertEqual(res.references, [])
        self.assertEqual(res.errors, [])

    def test_contradictory_no_result_with_malicious_verdict_rejected(self):
        res = sanitize_provider_response(
            {
                "lookup_status": "no_result",
                "verdict": "malicious",
                "evidence": {"reason": "impossible"},
            },
            provider_name="mock_ti",
            provider_version="1.0",
            observable_type=ObservableTypeEnum.IP,
            normalized_value="203.0.113.10",
            live_lookup_performed=False,
        )
        self.assertEqual(res.lookup_status, ProviderLookupStatusEnum.MALFORMED_RESPONSE)
        self.assertEqual(res.verdict, ObservableVerdictEnum.UNKNOWN)
        self.assertIsNone(res.confidence)

    def test_explicit_failure_status_preserved_and_never_propagates_verdict(self):
        for status_str, expected_enum in (
            ("timeout", ProviderLookupStatusEnum.TIMEOUT),
            ("rate_limited", ProviderLookupStatusEnum.RATE_LIMITED),
            ("unavailable", ProviderLookupStatusEnum.UNAVAILABLE),
            ("failed", ProviderLookupStatusEnum.FAILED),
        ):
            res = sanitize_provider_response(
                {
                    "lookup_status": status_str,
                    "verdict": "malicious",
                    "confidence": 0.95,
                    "error_message": f"upstream {status_str} token=supersecret123",
                },
                provider_name="mock_ti",
                provider_version="1.0",
                observable_type=ObservableTypeEnum.DOMAIN,
                normalized_value="evil.example.invalid",
                live_lookup_performed=False,
            )
            self.assertEqual(res.lookup_status, expected_enum)
            self.assertEqual(res.verdict, ObservableVerdictEnum.UNKNOWN)
            self.assertIsNone(res.confidence)
            self.assertEqual(res.evidence, {})
            self.assertEqual(res.references, [])
            self.assertTrue(len(res.errors) >= 1)
            self.assertNotIn("supersecret123", res.errors[0].message)
            self.assertIn("[REDACTED]", res.errors[0].message)

    def test_unrecognized_lookup_status_rejected_as_malformed(self):
        res = sanitize_provider_response(
            {
                "lookup_status": "mystery_state",
                "verdict": "benign",
                "evidence": {"note": "looks fine"},
            },
            provider_name="mock_ti",
            provider_version="1.0",
            observable_type=ObservableTypeEnum.DOMAIN,
            normalized_value="example.com",
            live_lookup_performed=False,
        )
        self.assertEqual(res.lookup_status, ProviderLookupStatusEnum.MALFORMED_RESPONSE)
        self.assertEqual(res.verdict, ObservableVerdictEnum.UNKNOWN)

    def test_inline_credentials_scrubbed_from_evidence_and_references(self):
        res = sanitize_provider_response(
            {
                "verdict": "suspicious",
                "confidence": 0.65,
                "evidence": {
                    "api_key": "must_be_dropped_by_key",
                    "note": "Called upstream with Bearer abc.def.ghi and api_key=VT_SECRET_999",
                    "nested": ["Authorization: secret_hdr_val"],
                },
                "references": [
                    {
                        "source_name": "gateway",
                        "reference_id": "token=REF_SECRET_42",
                        "reference_url": "https://ti.example.invalid/check?api_key=URL_SECRET_77&ioc=bad",
                    }
                ],
            },
            provider_name="mock_ti",
            provider_version="1.0",
            observable_type=ObservableTypeEnum.IP,
            normalized_value="198.51.100.77",
            live_lookup_performed=False,
        )
        self.assertEqual(res.lookup_status, ProviderLookupStatusEnum.FOUND)
        self.assertNotIn("api_key", res.evidence)
        self.assertNotIn("abc.def.ghi", res.evidence["note"])
        self.assertNotIn("VT_SECRET_999", res.evidence["note"])
        self.assertIn("[REDACTED]", res.evidence["note"])
        self.assertNotIn("secret_hdr_val", res.evidence["nested"][0])
        self.assertNotIn("REF_SECRET_42", res.references[0].reference_id or "")
        self.assertNotIn("URL_SECRET_77", res.references[0].reference_url or "")
        self.assertIn("ioc=bad", res.references[0].reference_url or "")

    def test_unknown_verdict_never_retains_confidence_after_invariants(self):
        direct = ObservableLookupResult(
            provider_name="direct_provider",
            provider_version="1.0",
            observable_type=ObservableTypeEnum.IP,
            normalized_value="203.0.113.5",
            lookup_status=ProviderLookupStatusEnum.FOUND,
            verdict=ObservableVerdictEnum.UNKNOWN,
            confidence=0.88,
            evidence={"note": "ambiguous signal"},
            references=[],
            lookup_timestamp="2026-10-01T00:00:00Z",
        )
        checked = enforce_verdict_and_evidence_invariants(direct)
        self.assertEqual(checked.lookup_status, ProviderLookupStatusEnum.FOUND)
        self.assertEqual(checked.verdict, ObservableVerdictEnum.UNKNOWN)
        self.assertIsNone(checked.confidence)
        self.assertEqual(checked.evidence, {"note": "ambiguous signal"})


class TestDay15HTTPProvidersNormalizationAndFailures(unittest.TestCase):
    """Verify VT, AbuseIPDB, and GenericHTTP providers handle malformed JSON, shapes, and HTTP errors."""

    def _run(self, coro):
        return asyncio.run(coro)

    def test_valid_mock_responses_across_http_providers(self):
        vt = VirusTotalProvider(api_key="vt-test-key-secret")
        abuse = AbuseIPDBProvider(api_key="abuse-test-key-secret")
        gw = GenericHTTPThreatIntelProvider(base_url="https://ti.example.invalid", api_key="gw-secret")

        req_ip = ThreatIntelLookupRequest(
            observable_type=ObservableTypeEnum.IP,
            normalized_value="203.0.113.50",
            ingestion_id="11111111-1111-4111-8111-111111111111",
        )

        vt_payload = {
            "data": {
                "attributes": {
                    "last_analysis_stats": {"malicious": 5, "suspicious": 1, "harmless": 4, "undetected": 0},
                    "categories": {"vendor": "C2"},
                }
            }
        }
        abuse_payload = {
            "data": {
                "abuseConfidenceScore": 90,
                "totalReports": 12,
                "usageType": "Data Center",
                "isp": "ExampleNet",
                "countryCode": "US",
                "isWhitelisted": False,
            }
        }
        gw_payload = {
            "lookup_status": "found",
            "verdict": "SUSPICIOUS",
            "confidence": 0.65,
            "evidence": {"note": "Matched staging feed", "categories": ["phishing"]},
            "references": [
                {
                    "source_name": "mock_feed",
                    "reference_id": "MF-1",
                    "reference_url": "https://ti.example.invalid/ioc/1",
                }
            ],
        }

        with patch.object(
            ti_providers_mod, "httpx", _make_fake_httpx(lambda **_: _FakeHTTPResponse(200, vt_payload))
        ):
            vt_res = self._run(vt.lookup(req_ip))
        self.assertEqual(vt_res["lookup_status"], ThreatIntelLookupStatusEnum.SUCCESS.value)
        self.assertEqual(vt_res["verdict"], ObservableVerdictEnum.MALICIOUS.value)
        self.assertEqual(vt_res["confidence"], 0.55)

        with patch.object(
            ti_providers_mod, "httpx", _make_fake_httpx(lambda **_: _FakeHTTPResponse(200, abuse_payload))
        ):
            abuse_res = self._run(abuse.lookup(req_ip))
        self.assertEqual(abuse_res["lookup_status"], ThreatIntelLookupStatusEnum.SUCCESS.value)
        self.assertEqual(abuse_res["verdict"], ObservableVerdictEnum.MALICIOUS.value)
        self.assertEqual(abuse_res["confidence"], 0.9)

        with patch.object(
            ti_providers_mod, "httpx", _make_fake_httpx(lambda **_: _FakeHTTPResponse(200, gw_payload))
        ):
            gw_res = self._run(gw.lookup(req_ip))
        self.assertEqual(gw_res["lookup_status"], ThreatIntelLookupStatusEnum.SUCCESS.value)
        self.assertEqual(gw_res["verdict"], ObservableVerdictEnum.SUSPICIOUS.value)
        self.assertEqual(gw_res["confidence"], 0.65)
        self.assertIn("Matched staging feed", gw_res["evidence"])
        # Resulting dict must validate cleanly into ThreatIntelLookupResult
        validated = ThreatIntelLookupResult(**gw_res)
        self.assertEqual(validated.verdict, ObservableVerdictEnum.SUSPICIOUS)

    def test_invalid_json_empty_object_and_unexpected_shape_fail_closed(self):
        vt = VirusTotalProvider(api_key="vt-key-secret")
        abuse = AbuseIPDBProvider(api_key="abuse-key-secret")
        gw = GenericHTTPThreatIntelProvider(base_url="https://ti.example.invalid", api_key="gw-key-secret")
        req = ThreatIntelLookupRequest(
            observable_type=ObservableTypeEnum.IP,
            normalized_value="198.51.100.9",
            ingestion_id="11111111-1111-4111-8111-111111111111",
        )

        bad_responses = [
            _FakeHTTPResponse(200, raw_json_exc=json.JSONDecodeError("Expecting value", "", 0)),
            _FakeHTTPResponse(200, payload=["unexpected", "list"]),
            _FakeHTTPResponse(200, payload="plain string"),
        ]
        for prov in (vt, abuse, gw):
            for bad_resp in bad_responses:
                with patch.object(
                    ti_providers_mod, "httpx", _make_fake_httpx(lambda _r=bad_resp, **_: _r)
                ):
                    out = self._run(prov.lookup(req))
                self.assertEqual(out["lookup_status"], ThreatIntelLookupStatusEnum.INVALID_RESPONSE.value)
                self.assertEqual(out["verdict"], ObservableVerdictEnum.UNKNOWN.value)
                self.assertIsNone(out["confidence"])

        # Provider-specific shape corruptions
        vt_bad_stats = _FakeHTTPResponse(
            200, {"data": {"attributes": {"last_analysis_stats": {"malicious": "NaN"}}}}
        )
        with patch.object(ti_providers_mod, "httpx", _make_fake_httpx(lambda **_: vt_bad_stats)):
            out = self._run(vt.lookup(req))
        self.assertEqual(out["lookup_status"], ThreatIntelLookupStatusEnum.INVALID_RESPONSE.value)

        abuse_bool = _FakeHTTPResponse(200, {"data": {"abuseConfidenceScore": True, "totalReports": 2}})
        with patch.object(ti_providers_mod, "httpx", _make_fake_httpx(lambda **_: abuse_bool)):
            out = self._run(abuse.lookup(req))
        self.assertEqual(out["lookup_status"], ThreatIntelLookupStatusEnum.INVALID_RESPONSE.value)

        for gw_bad_payload in (
            {},
            {"verdict": "malicious", "confidence": 0.9},  # missing evidence & refs
            {"verdict": "benign", "confidence": "high", "evidence": "ok"},
            {"verdict": "benign", "confidence": 1.5, "evidence": "ok"},
            {
                "verdict": "malicious",
                "confidence": 0.8,
                "evidence": "bad",
                "references": [{"source_name": "x", "reference_url": "javascript:alert(1)"}],
            },
            {"lookup_status": "no_result", "verdict": "malicious", "evidence": "contradictory"},
        ):
            with patch.object(
                ti_providers_mod,
                "httpx",
                _make_fake_httpx(lambda _p=gw_bad_payload, **_: _FakeHTTPResponse(200, _p)),
            ):
                out = self._run(gw.lookup(req))
            self.assertEqual(out["lookup_status"], ThreatIntelLookupStatusEnum.INVALID_RESPONSE.value)
            self.assertEqual(out["verdict"], ObservableVerdictEnum.UNKNOWN.value)
            self.assertIsNone(out["confidence"])

    def test_http_404_429_500_and_secret_scrubbing(self):
        gw = GenericHTTPThreatIntelProvider(base_url="https://ti.example.invalid", api_key="SECRET_TOKEN_XYZ")
        req = ThreatIntelLookupRequest(
            observable_type=ObservableTypeEnum.IP,
            normalized_value="203.0.113.8",
            ingestion_id="11111111-1111-4111-8111-111111111111",
        )

        with patch.object(
            ti_providers_mod, "httpx", _make_fake_httpx(lambda **_: _FakeHTTPResponse(404, {}))
        ):
            res_404 = self._run(gw.lookup(req))
        self.assertEqual(res_404["lookup_status"], ThreatIntelLookupStatusEnum.NO_DATA.value)
        self.assertEqual(res_404["verdict"], ObservableVerdictEnum.UNKNOWN.value)
        self.assertIsNone(res_404["confidence"])

        with patch.object(
            ti_providers_mod,
            "httpx",
            _make_fake_httpx(lambda **_: _FakeHTTPResponse(429, {}, headers={"Retry-After": "12"})),
        ):
            with self.assertRaises(ThreatIntelProviderRateLimitedError) as ctx:
                self._run(gw.lookup(req))
        self.assertEqual(ctx.exception.retry_after_seconds, 12.0)

        with patch.object(
            ti_providers_mod, "httpx", _make_fake_httpx(lambda **_: _FakeHTTPResponse(503, {}))
        ):
            with self.assertRaises(ThreatIntelProviderUnavailableError):
                self._run(gw.lookup(req))

        # Verify secret never survives in evidence/attributes/error_message
        leaking_payload = {
            "lookup_status": "success",
            "verdict": "unknown",
            "confidence": 0.77,
            "evidence": "Bearer SECRET_TOKEN_XYZ api_key=ANOTHER_KEY",
            "attributes": {"raw_payload": {"x": 1}, "safe": "ok"},
            "error_message": "token=SECRET_TOKEN_XYZ",
        }
        with patch.object(
            ti_providers_mod, "httpx", _make_fake_httpx(lambda **_: _FakeHTTPResponse(200, leaking_payload))
        ):
            clean = self._run(gw.lookup(req))
        self.assertEqual(clean["verdict"], ObservableVerdictEnum.UNKNOWN.value)
        self.assertIsNone(clean["confidence"])
        self.assertNotIn("SECRET_TOKEN_XYZ", clean["evidence"] or "")
        self.assertNotIn("ANOTHER_KEY", clean["evidence"] or "")
        self.assertNotIn("raw_payload", clean["attributes"])
        self.assertNotIn("SECRET_TOKEN_XYZ", clean["error_message"] or "")

    def test_timeout_status_preserved_in_reliability_wrapper(self):
        def _slow_call(req: ObservableLookupRequest, ts: str) -> ObservableLookupResult:
            raise TimeoutError("simulated timeout")

        res = execute_lookup_with_reliability(
            provider_name="slow_sync",
            provider_version="1.0",
            is_live_lookup=False,
            enabled=True,
            supported_types=frozenset({ObservableTypeEnum.IP}),
            request=ObservableLookupRequest(
                observable_type=ObservableTypeEnum.IP, normalized_value="203.0.113.11"
            ),
            call_fn=_slow_call,
            circuit_breaker=ProviderCircuitBreaker(),
        )
        self.assertEqual(res.lookup_status, ProviderLookupStatusEnum.TIMEOUT)
        self.assertEqual(res.verdict, ObservableVerdictEnum.UNKNOWN)
        self.assertIsNone(res.confidence)


class TestDay15ConflictResolutionAndCrossContractCompatibility(unittest.TestCase):
    """Verify contradictory verdicts, provenance selection, and cross-contract serialization."""

    def _enriched_ip_event(self, ip: str = "203.0.113.42") -> NormalizedSecurityEvent:
        raw_json = json.dumps(
            {
                "ts": 1732788000.0,
                "uid": "CTEST15",
                "id.orig_h": "10.0.0.10",
                "id.resp_h": ip,
            }
        )
        norm = DeterministicEventNormalizer().normalize_envelope(
            {
                "ingestion_id": "11111111-1111-4111-8111-111111111111",
                "source_type": "zeek",
                "sensor_id": "zeek-01",
                "ingest_time": "2026-10-01T12:00:00Z",
                "raw_hash": compute_raw_hash(raw_json),
                "raw_payload": raw_json,
            }
        )
        self.assertIsNotNone(norm.event)
        return norm.event  # type: ignore[return-value]

    def test_suspicious_vs_benign_resolves_conservatively_to_unknown_in_pipeline(self):
        event = self._enriched_ip_event("203.0.113.42")
        p_susp = _StubSyncProvider(
            "prov_susp",
            ObservableLookupResult(
                provider_name="prov_susp",
                provider_version="1.0",
                observable_type=ObservableTypeEnum.IP,
                normalized_value="203.0.113.42",
                lookup_status=ProviderLookupStatusEnum.FOUND,
                verdict=ObservableVerdictEnum.SUSPICIOUS,
                confidence=0.62,
                evidence={"note": "suspicious behavior"},
                references=[ProviderReference(source_name="prov_susp", reference_id="S-1")],
                lookup_timestamp="2026-10-01T12:00:01Z",
            ),
        )
        p_benign = _StubSyncProvider(
            "prov_benign",
            ObservableLookupResult(
                provider_name="prov_benign",
                provider_version="1.0",
                observable_type=ObservableTypeEnum.IP,
                normalized_value="203.0.113.42",
                lookup_status=ProviderLookupStatusEnum.FOUND,
                verdict=ObservableVerdictEnum.BENIGN,
                confidence=0.90,
                evidence={"note": "allowlisted"},
                references=[],
                lookup_timestamp="2026-10-01T12:00:01Z",
            ),
        )
        pipeline = ThreatIntelObservablePipeline(ti_providers=[p_susp, p_benign])
        result = pipeline.enrich_with_threat_intel(event)
        target_obs = [o for o in result.observables if o.normalized_value == "203.0.113.42"][0]
        self.assertEqual(target_obs.verdict, ObservableVerdictEnum.UNKNOWN)
        self.assertIsNone(target_obs.confidence)
        self.assertIn("Conflicting", target_obs.evidence_summary or "")

    def test_multi_provider_provenance_selects_matching_verdict_provider(self):
        event = self._enriched_ip_event("203.0.113.44")
        p_unknown = _StubSyncProvider(
            "prov_unknown",
            ObservableLookupResult(
                provider_name="prov_unknown",
                provider_version="1.0",
                observable_type=ObservableTypeEnum.IP,
                normalized_value="203.0.113.44",
                lookup_status=ProviderLookupStatusEnum.FOUND,
                verdict=ObservableVerdictEnum.UNKNOWN,
                confidence=None,
                evidence={"note": "inconclusive"},
                references=[],
                lookup_timestamp="2026-10-01T12:00:01Z",
            ),
        )
        p_malicious = _StubSyncProvider(
            "prov_malicious",
            ObservableLookupResult(
                provider_name="prov_malicious",
                provider_version="2.0",
                observable_type=ObservableTypeEnum.IP,
                normalized_value="203.0.113.44",
                lookup_status=ProviderLookupStatusEnum.FOUND,
                verdict=ObservableVerdictEnum.MALICIOUS,
                confidence=0.93,
                evidence={"note": "confirmed botnet controller"},
                references=[ProviderReference(source_name="prov_malicious", reference_id="M-99")],
                lookup_timestamp="2026-10-01T12:00:02Z",
            ),
        )
        pipeline = ThreatIntelObservablePipeline(ti_providers=[p_unknown, p_malicious])
        result = pipeline.enrich_with_threat_intel(event)
        target_obs = [o for o in result.observables if o.normalized_value == "203.0.113.44"][0]
        self.assertEqual(target_obs.verdict, ObservableVerdictEnum.MALICIOUS)
        self.assertEqual(target_obs.confidence, 0.93)
        self.assertEqual(target_obs.lookup_timestamp, "2026-10-01T12:00:02Z")
        self.assertEqual(target_obs.provenance.lookup_timestamp, "2026-10-01T12:00:02Z")
        self.assertIn("confirmed botnet controller", target_obs.evidence_summary or "")

    @unittest.skipUnless(HAS_ORCHESTRATOR, "pydantic_settings/orchestrator dependencies not installed")
    def test_orchestrator_suspicious_vs_benign_conflict_resolution(self):
        r_susp = ThreatIntelLookupResult(
            provider="p1",
            provider_version="1.0",
            observable_type=ObservableTypeEnum.IP,
            normalized_value="203.0.113.55",
            lookup_status=ThreatIntelLookupStatusEnum.SUCCESS,
            verdict=ObservableVerdictEnum.SUSPICIOUS,
            confidence=0.6,
            evidence="p1 suspicious",
            lookup_timestamp="2026-10-01T12:00:00Z",
        )
        r_benign = ThreatIntelLookupResult(
            provider="p2",
            provider_version="1.0",
            observable_type=ObservableTypeEnum.IP,
            normalized_value="203.0.113.55",
            lookup_status=ThreatIntelLookupStatusEnum.SUCCESS,
            verdict=ObservableVerdictEnum.BENIGN,
            confidence=0.9,
            evidence="p2 benign",
            lookup_timestamp="2026-10-01T12:00:00Z",
        )
        selected, had_conflict = ThreatIntelOrchestrator._select_consolidated_result([r_susp, r_benign])
        self.assertTrue(had_conflict)
        self.assertIsNotNone(selected)
        self.assertEqual(selected.verdict, ObservableVerdictEnum.UNKNOWN)
        self.assertIsNone(selected.confidence)

    def test_sync_adapter_bridge_and_serialization_roundtrip_with_optional_nulls(self):
        event = self._enriched_ip_event("203.0.113.99")
        event_dict = event.model_dump()
        enricher = DeterministicEventEnricher()
        from_model = enricher.enrich_event(event)
        from_dict = enricher.enrich_event(event_dict)
        self.assertEqual(from_model.enrichment_status, EnrichmentStatusEnum.ENRICHED)
        self.assertEqual(from_model.observable_count, from_dict.observable_count)

        # Bridge sync FixtureThreatIntelProvider through SyncTIProviderAdapter into ThreatIntelLookupResult
        adapter = SyncTIProviderAdapter(FixtureThreatIntelProvider())
        async_req = ThreatIntelLookupRequest(
            observable_type=ObservableTypeEnum.IP,
            normalized_value="203.0.113.99",
            ingestion_id="11111111-1111-4111-8111-111111111111",
        )
        bridged_dict = asyncio.run(adapter.lookup(async_req))
        validated = ThreatIntelLookupResult(**bridged_dict)
        self.assertEqual(validated.lookup_status, ThreatIntelLookupStatusEnum.SUCCESS)
        self.assertEqual(validated.verdict, ObservableVerdictEnum.MALICIOUS)

        # Round-trip EventEnrichmentResult with null optional fields (supports Pydantic & fallback BaseModel)
        dumped = from_model.model_dump()
        restored = type(from_model)(**dumped)
        self.assertEqual(restored.enrichment_status, from_model.enrichment_status)
        self.assertEqual(restored.observable_count, from_model.observable_count)
        first_obs = restored.observables[0]
        obs_conf = first_obs["confidence"] if isinstance(first_obs, dict) else first_obs.confidence
        obs_ev_sum = (
            first_obs.get("evidence_summary")
            if isinstance(first_obs, dict)
            else first_obs.evidence_summary
        )
        obs_refs = (
            first_obs.get("references", []) if isinstance(first_obs, dict) else first_obs.references
        )
        self.assertIsNone(obs_conf)
        self.assertIsNone(obs_ev_sum)
        self.assertEqual(obs_refs, [])
        self.assertIsInstance(json.dumps(dumped), str)


if __name__ == "__main__":
    unittest.main()
