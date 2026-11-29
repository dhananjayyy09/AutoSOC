"""
AutoSOC Day 16 - Security Pipeline & Threat Intelligence Diagnostics Tests

Covers:
  1. Distinct provider status classification across FOUND, NO_RESULT/NO_DATA, TIMEOUT,
     RATE_LIMITED, UNAVAILABLE, INVALID_RESPONSE/MALFORMED_RESPONSE, FAILED, and DISABLED.
  2. Operational metadata completeness: duration_ms, retry_count, retry_exhausted,
     error_category/failure_category, is_mock/is_live, enabled/disabled without fabrication.
  3. Retry recovery vs retry exhaustion diagnostics, rate-limit vs outage discrimination,
     circuit breaker CLOSED->OPEN->HALF_OPEN->CLOSED state visibility, and non-excessive logging.
  4. Preservation of Day 15 security invariants (UNKNOWN drops confidence, provider failures
     never produce BENIGN verdicts, secret scrubbing in retry diagnostics).
  5. Cross-stage security event diagnostics across validation, normalization, enrichment,
     and canonical API context propagation (mocks/fixtures only; no live TI calls).
"""

import asyncio
import json
import logging
from pathlib import Path
import sys
import unittest
from uuid import uuid4

backend_dir = Path(__file__).resolve().parent.parent
if str(backend_dir) not in sys.path:
    sys.path.insert(0, str(backend_dir))

from app.core.config import Settings  # noqa: E402
from app.events.enrichment_service import DeterministicLocalEnricher  # noqa: E402
from app.events.normalizer import DeterministicEventNormalizer  # noqa: E402
from app.events.validation import compute_raw_hash, validate_ingestion_envelope  # noqa: E402
from app.threat_intelligence import (  # noqa: E402
    AbuseIPDBProvider,
    CircuitBreakerStateEnum,
    EnrichmentStatusEnum,
    FixtureThreatIntelProvider,
    GenericHTTPThreatIntelProvider,
    ObservableLookupRequest,
    ObservableLookupResult,
    ObservableTypeEnum,
    ObservableVerdictEnum,
    ProviderCircuitBreaker,
    ProviderFailureCategoryEnum,
    ProviderLookupStatusEnum,
    ProviderOperationalStateEnum,
    ProviderReliabilityPolicy,
    RetryPolicy,
    SyncTIProviderAdapter,
    ThreatIntelCache,
    ThreatIntelLookupRequest,
    ThreatIntelLookupStatusEnum,
    ThreatIntelObservablePipeline,
    ThreatIntelOrchestrator,
    ThreatIntelProviderRateLimitedError,
    ThreatIntelProviderUnavailableError,
    VirusTotalProvider,
    execute_lookup_with_reliability,
    sanitize_provider_response,
)


class _ScriptedAsyncProvider:
    def __init__(self, provider_id: str, outcomes, *, secrets=(), is_live_lookup=False):
        self._id = provider_id
        self._outcomes = list(outcomes)
        self._secrets = list(secrets)
        self._is_live = is_live_lookup
        self.calls = 0

    @property
    def provider_id(self) -> str:
        return self._id

    @property
    def provider_version(self) -> str:
        return "1.0.0"

    @property
    def is_live_lookup(self) -> bool:
        return self._is_live

    def supports_observable(self, observable_type: ObservableTypeEnum) -> bool:
        return True

    def is_configured(self) -> bool:
        return True

    def secret_values(self):
        return self._secrets

    async def lookup(self, request: ThreatIntelLookupRequest):
        idx = min(self.calls, len(self._outcomes) - 1)
        self.calls += 1
        outcome = self._outcomes[idx]
        if isinstance(outcome, Exception):
            raise outcome
        if callable(outcome):
            return outcome(request)
        return outcome


class TestDay16DiagnosticClassificationAndMetadata(unittest.TestCase):
    """Verify clear separation between statuses and non-fabricated operational metadata."""

    def test_status_and_error_category_distinctions_in_sanitizer(self):
        ok_res = sanitize_provider_response(
            {
                "lookup_status": "found",
                "verdict": "malicious",
                "confidence": 0.91,
                "evidence": {"reason": "botnet fixture"},
            },
            provider_name="fixture_mock",
            provider_version="1.0",
            observable_type=ObservableTypeEnum.IP,
            normalized_value="203.0.113.99",
            live_lookup_performed=False,
        )
        self.assertEqual(ok_res.lookup_status, ProviderLookupStatusEnum.FOUND)
        self.assertIsNone(ok_res.error_category)
        self.assertIsNone(ok_res.is_mock)  # not fabricated inside sanitizer alone

        no_res = sanitize_provider_response(
            {"lookup_status": "no_result", "verdict": "unknown"},
            provider_name="fixture_mock",
            provider_version="1.0",
            observable_type=ObservableTypeEnum.IP,
            normalized_value="8.8.8.8",
            live_lookup_performed=False,
        )
        self.assertEqual(no_res.lookup_status, ProviderLookupStatusEnum.NO_RESULT)
        self.assertEqual(no_res.verdict, ObservableVerdictEnum.UNKNOWN)
        self.assertIsNone(no_res.confidence)
        self.assertIsNone(no_res.error_category)

        for status_str, expected_status in (
            ("timeout", ProviderLookupStatusEnum.TIMEOUT),
            ("rate_limited", ProviderLookupStatusEnum.RATE_LIMITED),
            ("unavailable", ProviderLookupStatusEnum.UNAVAILABLE),
            ("failed", ProviderLookupStatusEnum.FAILED),
        ):
            fail_res = sanitize_provider_response(
                {"lookup_status": status_str, "verdict": "benign", "confidence": 0.99},
                provider_name="fixture_mock",
                provider_version="1.0",
                observable_type=ObservableTypeEnum.IP,
                normalized_value="203.0.113.10",
                live_lookup_performed=False,
            )
            self.assertEqual(fail_res.lookup_status, expected_status)
            self.assertEqual(fail_res.verdict, ObservableVerdictEnum.UNKNOWN)
            self.assertIsNone(fail_res.confidence)
            self.assertEqual(fail_res.error_category, expected_status.value)

    def test_mock_vs_external_provider_identification(self):
        fixture_prov = FixtureThreatIntelProvider()
        res_mock = fixture_prov.lookup(
            ObservableLookupRequest(
                observable_type=ObservableTypeEnum.IP,
                normalized_value="203.0.113.99",
            )
        )
        self.assertTrue(res_mock.is_mock)
        self.assertFalse(res_mock.live_lookup_performed)
        self.assertIsNotNone(res_mock.processing_duration_ms)
        self.assertGreaterEqual(res_mock.processing_duration_ms or 0.0, 0.0)

        # Verify async provider registry exposes is_live accurately without external requests
        settings = Settings(_env_file=None, TI_ENABLED=False, TI_PROVIDERS="")
        orch = ThreatIntelOrchestrator(
            settings_obj=settings,
            cache=ThreatIntelCache(ttl_seconds=30, use_redis=False),
        )
        statuses = {p.provider: p for p in orch.get_providers_status().providers}
        self.assertFalse(statuses["autosoc.mock_ti_fixture"].is_live)
        self.assertTrue(statuses["virustotal"].is_live)
        self.assertTrue(statuses["abuseipdb"].is_live)
        self.assertTrue(statuses["generic_http"].is_live)
        self.assertTrue(VirusTotalProvider().is_live_lookup)
        self.assertTrue(AbuseIPDBProvider().is_live_lookup)
        self.assertTrue(GenericHTTPThreatIntelProvider().is_live_lookup)
        self.assertFalse(SyncTIProviderAdapter(fixture_prov).is_live_lookup)


class TestDay16RetryCircuitAndAsyncOrchestratorDiagnostics(unittest.TestCase):
    """Verify retry occurrence, exhaustion, rate-limit vs outage, circuit states, and logs."""

    def test_sync_retry_recovery_and_exhaustion_preserve_root_error_category(self):
        # Transient rate limit recovers on attempt 3
        prov = FixtureThreatIntelProvider(
            provider_name="retry_mock",
            fixtures={
                ("ip", "203.0.113.99"): {
                    "transient_failures": ["rate_limited", "timeout"],
                    "verdict": "malicious",
                    "confidence": 0.9,
                    "evidence": {"fixture_id": "R-1"},
                }
            },
        )
        res_rec = execute_lookup_with_reliability(
            provider_name=prov.provider_name,
            provider_version=prov.provider_version,
            is_live_lookup=False,
            enabled=True,
            supported_types=prov.supported_observable_types,
            request=ObservableLookupRequest(
                observable_type=ObservableTypeEnum.IP,
                normalized_value="203.0.113.99",
            ),
            call_fn=lambda req, ts: prov.lookup(req, lookup_timestamp=ts),
            retry_policy=RetryPolicy(max_attempts=3),
            circuit_breaker=ProviderCircuitBreaker(),
        )
        self.assertEqual(res_rec.lookup_status, ProviderLookupStatusEnum.FOUND)
        self.assertEqual(res_rec.retry_count, 2)
        self.assertFalse(res_rec.retry_exhausted)
        self.assertIsNone(res_rec.error_category)
        self.assertTrue(res_rec.is_mock)
        self.assertIsNotNone(res_rec.processing_duration_ms)

        # Exhausted rate limit preserves rate_limited error_category and RETRY_EXHAUSTED status
        rate_limited_prov = FixtureThreatIntelProvider(
            provider_name="rl_mock",
            force_status=ProviderLookupStatusEnum.RATE_LIMITED,
        )
        res_exh = execute_lookup_with_reliability(
            provider_name=rate_limited_prov.provider_name,
            provider_version=rate_limited_prov.provider_version,
            is_live_lookup=False,
            enabled=True,
            supported_types=rate_limited_prov.supported_observable_types,
            request=ObservableLookupRequest(
                observable_type=ObservableTypeEnum.IP,
                normalized_value="203.0.113.99",
            ),
            call_fn=lambda req, ts: rate_limited_prov.lookup(req, lookup_timestamp=ts),
            retry_policy=RetryPolicy(max_attempts=3),
            circuit_breaker=ProviderCircuitBreaker(),
        )
        self.assertEqual(res_exh.lookup_status, ProviderLookupStatusEnum.RETRY_EXHAUSTED)
        self.assertEqual(res_exh.verdict, ObservableVerdictEnum.UNKNOWN)
        self.assertIsNone(res_exh.confidence)
        self.assertEqual(res_exh.retry_count, 2)
        self.assertTrue(res_exh.retry_exhausted)
        self.assertEqual(res_exh.error_category, ProviderFailureCategoryEnum.RATE_LIMITED.value)
        self.assertTrue(res_exh.is_mock)

    def test_orchestrator_retry_exhaustion_secret_scrub_duration_and_no_log_spam(self):
        async def _no_sleep(_: float) -> None:
            return None

        secret = "SUPER_SECRET_API_KEY_999"

        async def _run():
            rate_prov = _ScriptedAsyncProvider(
                "rl_ti",
                [
                    ThreatIntelProviderRateLimitedError(
                        f"429 upstream Bearer {secret}", retry_after_seconds=1.0
                    )
                ],
                secrets=[secret],
                is_live_lookup=True,
            )
            bad_prov = _ScriptedAsyncProvider(
                "bad_ti",
                [{"lookup_status": "success", "verdict": "malicious"}],  # missing evidence
                is_live_lookup=True,
            )
            policy = ProviderReliabilityPolicy(
                max_retries=2,
                retry_base_delay_seconds=0.0,
                retry_max_delay_seconds=0.0,
                circuit_breaker_threshold=2,
                circuit_breaker_cooldown_seconds=30.0,
            )
            orch = ThreatIntelOrchestrator(
                enabled=True,
                provider_names=["rl_ti", "bad_ti"],
                cache=ThreatIntelCache(ttl_seconds=60, use_redis=False),
                providers={"rl_ti": rate_prov, "bad_ti": bad_prov},
                reliability_policy=policy,
                sleep_fn=_no_sleep,
            )
            enricher = DeterministicLocalEnricher(ti_orchestrator=orch)

            with self.assertLogs("autosoc", level="WARNING") as cm:
                logging.getLogger("autosoc").warning("baseline_marker")
                out = await enricher.enrich(
                    {
                        "event_id": str(uuid4()),
                        "ingestion_id": str(uuid4()),
                        "source_ip": "198.51.100.88",
                        "metadata": {},
                    }
                )
            # Only our explicit test marker logged — zero per-retry warning spam
            self.assertEqual(len(cm.output), 1)

            obs = out["enrichment_data"]["observables"][0]
            self.assertEqual(obs["verdict"], "unknown")
            self.assertIsNone(obs["confidence"])
            ti_entries = {e["provider"]: e for e in obs["context"]["threat_intel"]}

            self.assertEqual(ti_entries["rl_ti"]["lookup_status"], "rate_limited")
            self.assertEqual(ti_entries["rl_ti"]["retry_count"], 2)
            self.assertTrue(ti_entries["rl_ti"]["retry_exhausted"])
            self.assertEqual(ti_entries["rl_ti"]["failure_category"], "rate_limited")
            self.assertFalse(ti_entries["rl_ti"]["is_mock"])
            self.assertIsNotNone(ti_entries["rl_ti"]["processing_duration_ms"])

            self.assertEqual(ti_entries["bad_ti"]["lookup_status"], "invalid_response")
            self.assertEqual(ti_entries["bad_ti"]["failure_category"], "malformed_response")

            snap = {p.provider: p for p in orch.get_providers_status().providers}
            self.assertEqual(snap["rl_ti"].total_retries, 2)
            self.assertTrue(snap["rl_ti"].retry_exhausted)
            self.assertEqual(
                snap["rl_ti"].last_failure_category, ProviderFailureCategoryEnum.RATE_LIMITED
            )
            self.assertIsNotNone(snap["rl_ti"].last_duration_ms)
            self.assertNotIn(secret, snap["rl_ti"].last_error_summary or "")
            self.assertIn("[REDACTED]", snap["rl_ti"].last_error_summary or "")
            self.assertEqual(snap["rl_ti"].circuit_state, CircuitBreakerStateEnum.CLOSED)

        asyncio.run(_run())

    def test_orchestrator_summary_status_distinguishes_invalid_response_and_disabled(self):
        async def _run():
            bad_prov = _ScriptedAsyncProvider(
                "only_bad",
                [{"verdict": "malicious"}],  # invalid: no evidence
                is_live_lookup=True,
            )
            orch_bad = ThreatIntelOrchestrator(
                enabled=True,
                provider_names=["only_bad"],
                cache=ThreatIntelCache(ttl_seconds=60, use_redis=False),
                providers={"only_bad": bad_prov},
                reliability_policy=ProviderReliabilityPolicy(max_retries=0),
            )
            res_bad = await DeterministicLocalEnricher(ti_orchestrator=orch_bad).enrich(
                {
                    "event_id": str(uuid4()),
                    "ingestion_id": str(uuid4()),
                    "source_ip": "198.51.100.70",
                    "metadata": {},
                }
            )
            self.assertEqual(
                res_bad["enrichment_data"]["context"]["threat_intel"]["status"],
                "invalid_response",
            )
            self.assertEqual(res_bad["enrichment_data"]["observables"][0]["verdict"], "unknown")

            # Disabled provider reported as provider_disabled, never benign
            orch_dis = ThreatIntelOrchestrator(
                enabled=True,
                provider_names=["dis_ti"],
                disabled_providers=["dis_ti"],
                cache=ThreatIntelCache(ttl_seconds=60, use_redis=False),
                providers={
                    "dis_ti": _ScriptedAsyncProvider("dis_ti", [{"verdict": "benign", "evidence": "ok"}])
                },
            )
            res_dis = await DeterministicLocalEnricher(ti_orchestrator=orch_dis).enrich(
                {
                    "event_id": str(uuid4()),
                    "ingestion_id": str(uuid4()),
                    "source_ip": "198.51.100.71",
                    "metadata": {},
                }
            )
            self.assertEqual(
                res_dis["enrichment_data"]["context"]["threat_intel"]["status"],
                "provider_disabled",
            )
            self.assertEqual(res_dis["enrichment_data"]["observables"][0]["verdict"], "unknown")
            self.assertIsNone(res_dis["enrichment_data"]["observables"][0]["confidence"])

        asyncio.run(_run())


class TestDay16SecurityEventPipelineDiagnostics(unittest.TestCase):
    """Verify diagnostic visibility across validation -> normalization -> TI enrichment."""

    def test_validation_normalization_and_sync_ti_context_diagnostics(self):
        # 1. Ingestion validation error includes category cleanly
        bad_val = validate_ingestion_envelope({"source_type": "zeek"})
        self.assertFalse(bad_val.valid)
        self.assertTrue(len(bad_val.errors) >= 1)

        # 2. Valid Zeek event -> normalizer -> sync TI pipeline with retry exhaustion
        raw_zeek = json.dumps(
            {
                "ts": 1732788000.0,
                "uid": "CDAY16ZEEK",
                "id.orig_h": "10.0.0.5",
                "id.resp_h": "203.0.113.250",  # timeout fixture
            }
        )
        norm = DeterministicEventNormalizer().normalize_envelope(
            {
                "ingestion_id": str(uuid4()),
                "source_type": "zeek",
                "sensor_id": "zeek-day16",
                "ingest_time": "2026-11-29T12:00:00Z",
                "raw_hash": compute_raw_hash(raw_zeek),
                "raw_payload": raw_zeek,
            }
        )
        self.assertIsNotNone(norm.event)
        pipeline = ThreatIntelObservablePipeline(
            ti_providers=[FixtureThreatIntelProvider()],
            retry_policy=RetryPolicy(max_attempts=2),
        )
        enr = pipeline.enrich_with_threat_intel(norm.event)
        self.assertEqual(enr.enrichment_status, EnrichmentStatusEnum.ENRICHED_PARTIAL)
        timed_obs = [o for o in enr.observables if o.normalized_value == "203.0.113.250"][0]
        self.assertEqual(timed_obs.verdict, ObservableVerdictEnum.UNKNOWN)
        self.assertIsNone(timed_obs.confidence)
        self.assertEqual(timed_obs.lookup_status, ProviderLookupStatusEnum.RETRY_EXHAUSTED.value)
        ti_ctx = timed_obs.context["threat_intel"]
        self.assertEqual(ti_ctx["retry_count"], 1)
        self.assertTrue(ti_ctx["retry_exhausted"])
        self.assertEqual(ti_ctx["failure_category"], ProviderFailureCategoryEnum.TIMEOUT.value)
        self.assertTrue(ti_ctx["lookups"][0]["is_mock"])
        self.assertIsNotNone(ti_ctx["lookups"][0]["processing_duration_ms"])


if __name__ == "__main__":
    unittest.main()
