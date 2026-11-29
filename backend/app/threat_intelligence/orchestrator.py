"""
AutoSOC - Threat Intelligence Provider Orchestrator (Day 10)

Coordinates configured external Threat Intelligence providers on top of Day 9's
deterministic local enrichment while enforcing:
  - Offline deterministic fallback when TI is disabled or unconfigured
  - Per-event maximum observable lookup caps
  - Strict timeout enforcement (asyncio.wait_for) without blocking ingestion
  - Two-tier TTL cache + single-flight request coalescing
  - Untrusted external response validation (rejecting malformed / raw-leak / unsubstantiated malicious verdicts)
  - Conservative verdict aggregation and secret redaction
"""

import asyncio
from datetime import datetime, timezone
import logging
import time
from typing import Any, Awaitable, Callable, Dict, List, Optional, Sequence

import httpx
from pydantic import BaseModel, Field, ValidationError

from app.core.config import settings
from app.events.validation import ValidationErrorCategory, ValidationIssue
from app.threat_intelligence.cache import ThreatIntelCache
from app.threat_intelligence.provider_contract import validate_observable_for_lookup
from app.threat_intelligence.providers import (
    ThreatIntelProviderProtocol,
    ThreatIntelProviderRateLimitedError,
    ThreatIntelProviderUnavailableError,
    build_configured_ti_providers,
    scrub_secrets,
)
from app.threat_intelligence.reliability import (
    RETRYABLE_STATUS_VALUES,
    ProviderCircuitBreaker,
    ProviderFailureCategoryEnum,
    ProviderOperationalStatus,
    ProviderReliabilityPolicy,
    ProviderReliabilityTracker,
    RetryPolicy,
    ThreatIntelProvidersStatusResponse,
    deduplicate_references,
    map_status_to_failure_category,
)
from app.threat_intelligence.schemas import (
    EnrichedObservable,
    ObservableTypeEnum,
    ObservableVerdictEnum,
    ThreatIntelLookupRequest,
    ThreatIntelLookupResult,
    ThreatIntelLookupStatusEnum,
    contains_forbidden_ti_keys,
)

logger = logging.getLogger("autosoc")

_VERDICT_PRIORITY: Dict[ObservableVerdictEnum, int] = {
    ObservableVerdictEnum.MALICIOUS: 4,
    ObservableVerdictEnum.SUSPICIOUS: 3,
    ObservableVerdictEnum.BENIGN: 2,
    ObservableVerdictEnum.UNKNOWN: 1,
}


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _provider_is_live(provider: Any) -> Optional[bool]:
    val = getattr(provider, "is_live_lookup", None)
    if callable(val):
        val = val()
    return val if isinstance(val, bool) else None


def _attach_lookup_diagnostics(
    result: ThreatIntelLookupResult,
    *,
    duration_ms: float,
    retry_count: int = 0,
    retry_exhausted: bool = False,
    failure_category: Optional[str] = None,
    is_mock: Optional[bool] = None,
) -> ThreatIntelLookupResult:
    resolved_cat = (
        failure_category
        if failure_category is not None
        else map_status_to_failure_category(result.lookup_status)
    )
    resolved_mock = (
        result.is_mock if result.is_mock is not None else is_mock
    )
    return result.model_copy(
        update={
            "processing_duration_ms": (
                result.processing_duration_ms
                if result.processing_duration_ms is not None
                else round(max(0.0, duration_ms), 3)
            ),
            "retry_count": max(int(result.retry_count or 0), int(retry_count)),
            "retry_exhausted": bool(result.retry_exhausted or retry_exhausted),
            "failure_category": resolved_cat,
            "is_mock": resolved_mock,
        }
    )


class ThreatIntelOrchestrationOutcome(BaseModel):
    """Result returned by ThreatIntelOrchestrator back into DeterministicEventEnricher."""

    observables: List[EnrichedObservable] = Field(default_factory=list)
    live_lookup_performed: bool = False
    providers_queried: List[str] = Field(default_factory=list)
    cache_hits: int = 0
    live_lookups: int = 0
    threat_intel_context: Optional[Dict[str, Any]] = None
    warnings: List[ValidationIssue] = Field(default_factory=list)
    has_partial_failures: bool = False


class ThreatIntelOrchestrator:
    """
    Executes configured external TI providers deterministically, safely, and
    non-blockingly across deduplicated observables extracted by Day 9 enrichment.
    """

    def __init__(
        self,
        *,
        enabled: Optional[bool] = None,
        provider_names: Optional[Sequence[str]] = None,
        timeout_seconds: Optional[float] = None,
        max_observables_per_event: Optional[int] = None,
        cache: Optional[ThreatIntelCache] = None,
        providers: Optional[Dict[str, ThreatIntelProviderProtocol]] = None,
        retry_policy: Optional[RetryPolicy] = None,
        circuit_breaker: Optional[ProviderCircuitBreaker] = None,
        disabled_providers: Optional[Sequence[str]] = None,
        settings_obj: Any = settings,
        reliability_policy: Optional[ProviderReliabilityPolicy] = None,
        reliability_tracker: Optional[ProviderReliabilityTracker] = None,
        sleep_fn: Optional[Callable[[float], Awaitable[None]]] = None,
        clock: Optional[Callable[[], float]] = None,
    ) -> None:
        self._settings = settings_obj
        self._explicit_enabled = enabled
        self._explicit_provider_names = (
            [p.strip().lower() for p in provider_names if p and p.strip()]
            if provider_names is not None
            else None
        )
        self._explicit_timeout = timeout_seconds
        self._explicit_max_observables = max_observables_per_event
        self._explicit_providers = providers
        self._explicit_retry_policy = retry_policy
        self._explicit_reliability_policy = reliability_policy
        self._retry_policy = retry_policy or RetryPolicy(max_attempts=1)
        self._disabled_providers = {
            p.strip().lower() for p in (disabled_providers or ()) if p and p.strip()
        }

        self._cache = cache or ThreatIntelCache(
            ttl_seconds=int(getattr(settings_obj, "TI_CACHE_TTL_SECONDS", 300)),
            use_redis=bool(getattr(settings_obj, "TI_USE_REDIS_CACHE", True)),
        )
        self._reliability_policy = reliability_policy or ProviderReliabilityPolicy(
            max_retries=int(getattr(settings_obj, "TI_MAX_RETRIES", 2)),
            retry_base_delay_seconds=float(
                getattr(settings_obj, "TI_RETRY_BASE_DELAY_SECONDS", 0.25)
            ),
            retry_max_delay_seconds=float(
                getattr(settings_obj, "TI_RETRY_MAX_DELAY_SECONDS", 5.0)
            ),
            circuit_breaker_threshold=int(
                getattr(settings_obj, "TI_CIRCUIT_BREAKER_THRESHOLD", 3)
            ),
            circuit_breaker_cooldown_seconds=float(
                getattr(settings_obj, "TI_CIRCUIT_BREAKER_COOLDOWN_SECONDS", 60.0)
            ),
        )
        self._circuit_breaker = circuit_breaker or ProviderCircuitBreaker(
            failure_threshold=self._reliability_policy.circuit_breaker_threshold,
            cooldown_seconds=self._reliability_policy.circuit_breaker_cooldown_seconds,
            clock=clock,
        )
        self._tracker = reliability_tracker or ProviderReliabilityTracker(
            policy=self._reliability_policy,
            clock=clock,
        )
        self._sleep_fn = sleep_fn or asyncio.sleep

    @property
    def enabled(self) -> bool:
        if self._explicit_enabled is not None:
            return bool(self._explicit_enabled)
        return bool(getattr(self._settings, "TI_ENABLED", False))

    @property
    def timeout_seconds(self) -> float:
        if self._explicit_timeout is not None:
            return float(self._explicit_timeout)
        return float(getattr(self._settings, "TI_TIMEOUT_SECONDS", 3.0))

    @property
    def max_observables_per_event(self) -> int:
        if self._explicit_max_observables is not None:
            return int(self._explicit_max_observables)
        return int(getattr(self._settings, "TI_MAX_OBSERVABLES_PER_EVENT", 10))

    @property
    def cache(self) -> ThreatIntelCache:
        return self._cache

    @property
    def reliability_tracker(self) -> ProviderReliabilityTracker:
        return self._tracker

    @property
    def reliability_policy(self) -> ProviderReliabilityPolicy:
        return self._reliability_policy

    @property
    def circuit_breaker(self) -> ProviderCircuitBreaker:
        return self._circuit_breaker

    @property
    def retry_policy(self) -> RetryPolicy:
        return self._retry_policy

    def record_provider_health_check(
        self,
        provider_id: str,
        *,
        healthy: bool,
        provider_version: str = "unknown",
        error_summary: Optional[str] = None,
    ) -> ProviderOperationalStatus:
        """Record a safe operational health check and return updated provider status."""
        self._tracker.record_health_check(
            provider_id,
            healthy=healthy,
            provider_version=provider_version,
            error_summary=scrub_secrets(error_summary, self._collect_secrets())
            if error_summary
            else None,
        )
        if healthy:
            self._circuit_breaker.record_success(provider_id)
        else:
            self._circuit_breaker.record_failure(provider_id, ThreatIntelLookupStatusEnum.UNAVAILABLE.value)
        registry = self._resolve_provider_registry()
        prov = registry.get(provider_id.strip().lower())
        requested = set(self._resolve_requested_provider_names())
        return self._tracker.snapshot_status(
            provider_id,
            provider_version=prov.provider_version if prov else provider_version,
            enabled=self.enabled and (provider_id.strip().lower() in requested),
            configured=prov.is_configured() if prov else False,
        )

    def get_providers_status(self) -> ThreatIntelProvidersStatusResponse:
        """Return safe, credential-free operational diagnostics for TI providers."""
        registry = self._resolve_provider_registry()
        requested = self._resolve_requested_provider_names()

        seen_ids: Dict[str, ThreatIntelProviderProtocol] = {}
        for key, prov in registry.items():
            pid = prov.provider_id
            if pid not in seen_ids:
                seen_ids[pid] = prov

        requested_canonical = set()
        for name in requested:
            mapped = registry.get(name)
            requested_canonical.add(mapped.provider_id if mapped is not None else name)

        statuses: List[ProviderOperationalStatus] = []
        for pid, prov in seen_ids.items():
            is_enabled = self.enabled and (
                pid in requested_canonical
                or (not requested_canonical and self._explicit_providers is not None)
            ) and (pid.strip().lower() not in self._disabled_providers)
            statuses.append(
                self._tracker.snapshot_status(
                    pid,
                    provider_version=prov.provider_version,
                    enabled=is_enabled,
                    configured=prov.is_configured(),
                    is_live=_provider_is_live(prov),
                )
            )

        for name in requested:
            if name not in registry:
                statuses.append(
                    self._tracker.snapshot_status(
                        name,
                        provider_version="unknown",
                        enabled=self.enabled and (name.strip().lower() not in self._disabled_providers),
                        configured=False,
                        is_live=None,
                    )
                )

        return ThreatIntelProvidersStatusResponse(
            ti_enabled=self.enabled,
            policy={
                "timeout_seconds": self.timeout_seconds,
                "cache_ttl_seconds": self._cache.ttl_seconds,
                "max_observables_per_event": self.max_observables_per_event,
                **self._reliability_policy.model_dump(),
            },
            providers=statuses,
            generated_at=_utc_now_iso(),
        )

    def _collect_secrets(self) -> List[str]:
        secrets: List[str] = []
        for attr in (
            "TI_VIRUSTOTAL_API_KEY",
            "TI_ABUSEIPDB_API_KEY",
            "TI_OTX_API_KEY",
            "TI_GENERIC_API_KEY",
        ):
            val = getattr(self._settings, attr, None)
            if val is not None:
                raw = val.get_secret_value() if hasattr(val, "get_secret_value") else str(val)
                if raw and raw.strip():
                    secrets.append(raw.strip())
        if self._explicit_providers:
            for prov in self._explicit_providers.values():
                getter = getattr(prov, "secret_values", None)
                if callable(getter):
                    secrets.extend(getter())
        return secrets

    def _resolve_requested_provider_names(self) -> List[str]:
        if self._explicit_provider_names is not None:
            return list(dict.fromkeys(self._explicit_provider_names))
        if hasattr(self._settings, "enabled_ti_providers"):
            if self.enabled and getattr(self._settings, "TI_PROVIDERS", ""):
                return [
                    p.strip().lower()
                    for p in str(self._settings.TI_PROVIDERS).split(",")
                    if p.strip()
                ]
            return []
        return []

    def _resolve_provider_registry(self) -> Dict[str, ThreatIntelProviderProtocol]:
        if self._explicit_providers is not None:
            return self._explicit_providers
        return build_configured_ti_providers(self._settings)

    def resolve_active_providers(self) -> tuple[List[ThreatIntelProviderProtocol], List[ValidationIssue]]:
        """
        Return configured, ready providers for this orchestrator along with
        non-blocking warnings for requested providers that are missing/unconfigured.
        """
        if not self.enabled:
            return [], []

        requested = self._resolve_requested_provider_names()
        registry = self._resolve_provider_registry()
        active: List[ThreatIntelProviderProtocol] = []
        warnings: List[ValidationIssue] = []

        # If TI_ENABLED=True with no TI_PROVIDERS list, auto-select configured registry entries
        if not requested and self._explicit_providers is not None:
            requested = list(registry.keys())

        for name in requested:
            provider = registry.get(name)
            if provider is None:
                warnings.append(
                    ValidationIssue(
                        category=ValidationErrorCategory.UNSUPPORTED_SOURCE_TYPE,
                        field=f"ti.provider.{name}",
                        message=f"Configured TI provider '{name}' is unknown; skipped",
                        severity="warning",
                    )
                )
                continue
            if not provider.is_configured():
                warnings.append(
                    ValidationIssue(
                        category=ValidationErrorCategory.MISSING_REQUIRED_FIELD,
                        field=f"ti.provider.{name}",
                        message=f"TI provider '{name}' is enabled but missing credentials/configuration",
                        severity="warning",
                    )
                )
                continue
            active.append(provider)

        return active, warnings

    async def _execute_single_provider_lookup(
        self,
        provider: ThreatIntelProviderProtocol,
        request: ThreatIntelLookupRequest,
        secrets: Sequence[str],
    ) -> ThreatIntelLookupResult:
        prov_live = _provider_is_live(provider)
        prov_is_mock = (not prov_live) if isinstance(prov_live, bool) else None

        if (
            provider.provider_id.strip().lower() in self._disabled_providers
            or not bool(
                getattr(provider, "is_enabled", lambda: True)()
                if callable(getattr(provider, "is_enabled", None))
                else getattr(provider, "is_enabled", True)
            )
        ):
            return ThreatIntelLookupResult(
                provider=provider.provider_id,
                provider_version=provider.provider_version,
                observable_type=request.observable_type,
                normalized_value=request.normalized_value,
                lookup_status=ThreatIntelLookupStatusEnum.PROVIDER_DISABLED,
                verdict=ObservableVerdictEnum.UNKNOWN,
                evidence=f"TI provider '{provider.provider_id}' is disabled",
                lookup_timestamp=_utc_now_iso(),
                live_lookup_performed=False,
                error_message=f"Provider '{provider.provider_id}' is disabled",
                processing_duration_ms=0.0,
                retry_count=0,
                retry_exhausted=False,
                failure_category=ProviderFailureCategoryEnum.UNCONFIGURED.value,
                is_mock=prov_is_mock,
            )

        def _validate_raw_response(
            raw_output: Any,
        ) -> tuple[Optional[ThreatIntelLookupResult], Optional[str]]:
            if not isinstance(raw_output, dict) or contains_forbidden_ti_keys(raw_output):
                return None, f"{provider.provider_id} returned malformed or unsafe response"

            candidate = dict(raw_output)
            candidate.setdefault("provider", provider.provider_id)
            candidate.setdefault("provider_version", provider.provider_version)
            candidate.setdefault("observable_type", request.observable_type.value)
            candidate.setdefault("normalized_value", request.normalized_value)
            candidate.setdefault("lookup_timestamp", _utc_now_iso())

            if isinstance(candidate.get("evidence"), str):
                candidate["evidence"] = scrub_secrets(candidate["evidence"], secrets)
            if isinstance(candidate.get("error_message"), str):
                candidate["error_message"] = scrub_secrets(candidate["error_message"], secrets)
            if isinstance(candidate.get("references"), list):
                candidate["references"] = deduplicate_references(candidate["references"])

            try:
                validated = ThreatIntelLookupResult(**candidate)
            except (ValidationError, ValueError, TypeError):
                return None, f"{provider.provider_id} response failed strict TI schema validation"

            if (
                validated.observable_type != request.observable_type
                or validated.normalized_value != request.normalized_value
            ):
                return None, f"{provider.provider_id} returned mismatched observable identity"
            return validated, None

        async def _call_and_validate() -> ThreatIntelLookupResult:
            started = time.perf_counter()

            def _elapsed_ms() -> float:
                return round(max(0.0, (time.perf_counter() - started) * 1000.0), 3)

            allowed, cooldown_remaining = self._tracker.can_execute(
                provider.provider_id, provider.provider_version
            )
            if not allowed or not self._circuit_breaker.allow_request(provider.provider_id):
                return ThreatIntelLookupResult(
                    provider=provider.provider_id,
                    provider_version=provider.provider_version,
                    observable_type=request.observable_type,
                    normalized_value=request.normalized_value,
                    lookup_status=ThreatIntelLookupStatusEnum.CIRCUIT_OPEN,
                    verdict=ObservableVerdictEnum.UNKNOWN,
                    evidence=(
                        f"TI provider '{provider.provider_id}' circuit breaker open"
                        + (
                            f" ({cooldown_remaining:.1f}s remaining)"
                            if cooldown_remaining is not None
                            else ""
                        )
                    ),
                    lookup_timestamp=_utc_now_iso(),
                    live_lookup_performed=False,
                    error_message=f"Provider '{provider.provider_id}' circuit breaker open",
                    processing_duration_ms=_elapsed_ms(),
                    retry_count=0,
                    retry_exhausted=False,
                    failure_category=ProviderFailureCategoryEnum.UNAVAILABLE.value,
                    is_mock=prov_is_mock,
                )

            if self._explicit_retry_policy is not None and self._explicit_reliability_policy is None:
                max_retries = max(0, self._retry_policy.max_attempts - 1)
            else:
                max_retries = self._reliability_policy.max_retries

            last_result: Optional[ThreatIntelLookupResult] = None
            last_failure_cat = ProviderFailureCategoryEnum.NONE
            last_err_summary: Optional[str] = None
            counts_toward_breaker = False
            attempts_run = 0

            for attempt in range(max_retries + 1):
                attempts_run = attempt + 1
                if attempt > 0:
                    self._tracker.record_retry(provider.provider_id, provider.provider_version)
                self._tracker.record_request(provider.provider_id, provider.provider_version)

                retryable = False
                retry_after: Optional[float] = None
                try:
                    raw_output = await asyncio.wait_for(
                        provider.lookup(request),
                        timeout=request.timeout_seconds,
                    )
                except asyncio.TimeoutError:
                    retryable = True
                    last_failure_cat = ProviderFailureCategoryEnum.TIMEOUT
                    counts_toward_breaker = True
                    last_err_summary = f"Provider '{provider.provider_id}' lookup timeout"
                    last_result = ThreatIntelLookupResult(
                        provider=provider.provider_id,
                        provider_version=provider.provider_version,
                        observable_type=request.observable_type,
                        normalized_value=request.normalized_value,
                        lookup_status=ThreatIntelLookupStatusEnum.TIMEOUT,
                        verdict=ObservableVerdictEnum.UNKNOWN,
                        evidence=f"TI provider '{provider.provider_id}' timed out after {request.timeout_seconds:.1f}s",
                        lookup_timestamp=_utc_now_iso(),
                        live_lookup_performed=False,
                        error_message=last_err_summary,
                    )
                except ThreatIntelProviderUnavailableError as exc:
                    retryable = bool(exc.retryable)
                    retry_after = exc.retry_after_seconds
                    is_rate_limited = bool(
                        exc.rate_limited or isinstance(exc, ThreatIntelProviderRateLimitedError)
                    )
                    last_failure_cat = (
                        ProviderFailureCategoryEnum.RATE_LIMITED
                        if is_rate_limited
                        else ProviderFailureCategoryEnum.UNAVAILABLE
                    )
                    counts_toward_breaker = True
                    safe_msg = scrub_secrets(str(exc), secrets) or type(exc).__name__
                    if is_rate_limited:
                        last_err_summary = f"{provider.provider_id} rate limited: {safe_msg}"[:256]
                        last_result = ThreatIntelLookupResult(
                            provider=provider.provider_id,
                            provider_version=provider.provider_version,
                            observable_type=request.observable_type,
                            normalized_value=request.normalized_value,
                            lookup_status=ThreatIntelLookupStatusEnum.RATE_LIMITED,
                            verdict=ObservableVerdictEnum.UNKNOWN,
                            evidence=f"TI provider '{provider.provider_id}' rate limited",
                            lookup_timestamp=_utc_now_iso(),
                            live_lookup_performed=False,
                            error_message=last_err_summary,
                        )
                    else:
                        last_err_summary = f"{provider.provider_id} unavailable: {safe_msg}"[:256]
                        last_result = ThreatIntelLookupResult(
                            provider=provider.provider_id,
                            provider_version=provider.provider_version,
                            observable_type=request.observable_type,
                            normalized_value=request.normalized_value,
                            lookup_status=ThreatIntelLookupStatusEnum.UNAVAILABLE,
                            verdict=ObservableVerdictEnum.UNKNOWN,
                            evidence=f"TI provider '{provider.provider_id}' unavailable",
                            lookup_timestamp=_utc_now_iso(),
                            live_lookup_performed=False,
                            error_message=last_err_summary,
                        )
                except (httpx.HTTPError, ConnectionError, OSError) as exc:
                    retryable = True
                    last_failure_cat = ProviderFailureCategoryEnum.UNAVAILABLE
                    counts_toward_breaker = True
                    safe_msg = scrub_secrets(str(exc), secrets) or type(exc).__name__
                    last_err_summary = f"{provider.provider_id} unavailable: {safe_msg}"[:256]
                    last_result = ThreatIntelLookupResult(
                        provider=provider.provider_id,
                        provider_version=provider.provider_version,
                        observable_type=request.observable_type,
                        normalized_value=request.normalized_value,
                        lookup_status=ThreatIntelLookupStatusEnum.UNAVAILABLE,
                        verdict=ObservableVerdictEnum.UNKNOWN,
                        evidence=f"TI provider '{provider.provider_id}' unavailable",
                        lookup_timestamp=_utc_now_iso(),
                        live_lookup_performed=False,
                        error_message=last_err_summary,
                    )
                except Exception as exc:
                    # Non-transient exception: never retry
                    elapsed = _elapsed_ms()
                    retries_done = max(0, attempts_run - 1)
                    safe_msg = scrub_secrets(type(exc).__name__, secrets)
                    last_failure_cat = ProviderFailureCategoryEnum.MALFORMED_RESPONSE
                    last_err_summary = f"{provider.provider_id} error: {safe_msg}"[:256]
                    self._tracker.record_failure(
                        provider.provider_id,
                        provider.provider_version,
                        category=last_failure_cat,
                        error_summary=last_err_summary,
                        counts_toward_breaker=False,
                        retry_exhausted=False,
                        duration_ms=elapsed,
                    )
                    self._circuit_breaker.record_failure(
                        provider.provider_id, ThreatIntelLookupStatusEnum.INVALID_RESPONSE.value
                    )
                    return ThreatIntelLookupResult(
                        provider=provider.provider_id,
                        provider_version=provider.provider_version,
                        observable_type=request.observable_type,
                        normalized_value=request.normalized_value,
                        lookup_status=ThreatIntelLookupStatusEnum.INVALID_RESPONSE,
                        verdict=ObservableVerdictEnum.UNKNOWN,
                        evidence=f"TI provider '{provider.provider_id}' failed with {safe_msg}",
                        lookup_timestamp=_utc_now_iso(),
                        live_lookup_performed=False,
                        error_message=last_err_summary,
                        processing_duration_ms=elapsed,
                        retry_count=retries_done,
                        retry_exhausted=False,
                        failure_category=last_failure_cat.value,
                        is_mock=prov_is_mock,
                    )
                else:
                    validated, validation_err = _validate_raw_response(raw_output)
                    if validated is None:
                        elapsed = _elapsed_ms()
                        retries_done = max(0, attempts_run - 1)
                        self._tracker.record_failure(
                            provider.provider_id,
                            provider.provider_version,
                            category=ProviderFailureCategoryEnum.MALFORMED_RESPONSE,
                            error_summary=validation_err,
                            counts_toward_breaker=False,
                            retry_exhausted=False,
                            duration_ms=elapsed,
                        )
                        self._circuit_breaker.record_failure(
                            provider.provider_id, ThreatIntelLookupStatusEnum.INVALID_RESPONSE.value
                        )
                        return ThreatIntelLookupResult(
                            provider=provider.provider_id,
                            provider_version=provider.provider_version,
                            observable_type=request.observable_type,
                            normalized_value=request.normalized_value,
                            lookup_status=ThreatIntelLookupStatusEnum.INVALID_RESPONSE,
                            verdict=ObservableVerdictEnum.UNKNOWN,
                            evidence=f"TI provider '{provider.provider_id}' failed contract validation; verdict kept unknown",
                            lookup_timestamp=_utc_now_iso(),
                            live_lookup_performed=False,
                            error_message=validation_err,
                            processing_duration_ms=elapsed,
                            retry_count=retries_done,
                            retry_exhausted=False,
                            failure_category=ProviderFailureCategoryEnum.MALFORMED_RESPONSE.value,
                            is_mock=prov_is_mock,
                        )

                    if validated.lookup_status in (
                        ThreatIntelLookupStatusEnum.SUCCESS,
                        ThreatIntelLookupStatusEnum.NO_DATA,
                    ):
                        # NO_DATA confirms provider reachability without error; never retry
                        elapsed = _elapsed_ms()
                        retries_done = max(0, attempts_run - 1)
                        self._tracker.record_success(
                            provider.provider_id,
                            provider.provider_version,
                            duration_ms=elapsed,
                        )
                        self._circuit_breaker.record_success(provider.provider_id)
                        return _attach_lookup_diagnostics(
                            validated,
                            duration_ms=elapsed,
                            retry_count=retries_done,
                            retry_exhausted=False,
                            failure_category=None,
                            is_mock=prov_is_mock,
                        )

                    if validated.lookup_status in (
                        ThreatIntelLookupStatusEnum.UNSUPPORTED,
                        ThreatIntelLookupStatusEnum.SKIPPED_LIMIT,
                        ThreatIntelLookupStatusEnum.INVALID_OBSERVABLE,
                    ):
                        elapsed = _elapsed_ms()
                        retries_done = max(0, attempts_run - 1)
                        self._tracker.record_failure(
                            provider.provider_id,
                            provider.provider_version,
                            category=ProviderFailureCategoryEnum.VALIDATION_ERROR,
                            error_summary=validated.error_message,
                            counts_toward_breaker=False,
                            retry_exhausted=False,
                            duration_ms=elapsed,
                        )
                        return _attach_lookup_diagnostics(
                            validated,
                            duration_ms=elapsed,
                            retry_count=retries_done,
                            retry_exhausted=False,
                            failure_category=ProviderFailureCategoryEnum.VALIDATION_ERROR.value,
                            is_mock=prov_is_mock,
                        )

                    if validated.lookup_status == ThreatIntelLookupStatusEnum.INVALID_RESPONSE:
                        elapsed = _elapsed_ms()
                        retries_done = max(0, attempts_run - 1)
                        self._tracker.record_failure(
                            provider.provider_id,
                            provider.provider_version,
                            category=ProviderFailureCategoryEnum.MALFORMED_RESPONSE,
                            error_summary=validated.error_message,
                            counts_toward_breaker=False,
                            retry_exhausted=False,
                            duration_ms=elapsed,
                        )
                        self._circuit_breaker.record_failure(
                            provider.provider_id, validated.lookup_status.value
                        )
                        return _attach_lookup_diagnostics(
                            validated,
                            duration_ms=elapsed,
                            retry_count=retries_done,
                            retry_exhausted=False,
                            failure_category=ProviderFailureCategoryEnum.MALFORMED_RESPONSE.value,
                            is_mock=prov_is_mock,
                        )

                    # Returned transient status dict (e.g. fixture simulated timeout / rate_limited / unavailable)
                    last_result = validated
                    last_err_summary = validated.error_message or (
                        f"Provider '{provider.provider_id}' status '{validated.lookup_status.value}'"
                    )
                    if validated.lookup_status == ThreatIntelLookupStatusEnum.TIMEOUT:
                        last_failure_cat = ProviderFailureCategoryEnum.TIMEOUT
                    elif validated.lookup_status == ThreatIntelLookupStatusEnum.RATE_LIMITED:
                        last_failure_cat = ProviderFailureCategoryEnum.RATE_LIMITED
                    else:
                        last_failure_cat = ProviderFailureCategoryEnum.UNAVAILABLE
                    counts_toward_breaker = True
                    retryable = validated.lookup_status.value in RETRYABLE_STATUS_VALUES

                if retryable and attempt < max_retries:
                    delay = self._reliability_policy.compute_backoff_delay(
                        attempt, retry_after_seconds=retry_after
                    )
                    if delay > 0:
                        await self._sleep_fn(delay)
                    continue
                break

            elapsed = _elapsed_ms()
            retries_done = max(0, attempts_run - 1)
            exhausted = bool(retries_done > 0 and counts_toward_breaker)
            if counts_toward_breaker:
                self._tracker.record_failure(
                    provider.provider_id,
                    provider.provider_version,
                    category=last_failure_cat,
                    error_summary=last_err_summary,
                    counts_toward_breaker=True,
                    retry_exhausted=exhausted,
                    duration_ms=elapsed,
                )
                self._circuit_breaker.record_failure(
                    provider.provider_id,
                    last_result.lookup_status.value if last_result else ThreatIntelLookupStatusEnum.UNAVAILABLE.value,
                )
            assert last_result is not None
            return _attach_lookup_diagnostics(
                last_result,
                duration_ms=elapsed,
                retry_count=retries_done,
                retry_exhausted=exhausted,
                failure_category=(
                    last_failure_cat.value
                    if last_failure_cat != ProviderFailureCategoryEnum.NONE
                    else map_status_to_failure_category(last_result.lookup_status)
                ),
                is_mock=prov_is_mock,
            )

        return await self._cache.get_or_fetch_singleflight(
            provider=provider.provider_id,
            observable_type=request.observable_type,
            normalized_value=request.normalized_value,
            fetcher=_call_and_validate,
        )

    @staticmethod
    def _select_consolidated_result(
        results: Sequence[ThreatIntelLookupResult],
    ) -> tuple[Optional[ThreatIntelLookupResult], bool]:
        """
        Consolidate per-observable results across providers.
        Returns (selected_result, had_verdict_conflict).
        Conflicting MALICIOUS vs BENIGN verdicts NEVER silently return malicious.
        """
        if not results:
            return None, False
        trusted = [
            r
            for r in results
            if r.lookup_status
            in (ThreatIntelLookupStatusEnum.SUCCESS, ThreatIntelLookupStatusEnum.CACHE_HIT)
        ]
        if trusted:
            verdicts = {r.verdict for r in trusted}
            if (
                ObservableVerdictEnum.MALICIOUS in verdicts
                or ObservableVerdictEnum.SUSPICIOUS in verdicts
            ) and ObservableVerdictEnum.BENIGN in verdicts:
                conflict_label = (
                    "malicious"
                    if ObservableVerdictEnum.MALICIOUS in verdicts
                    else "suspicious"
                )
                base = trusted[0]
                return (
                    base.model_copy(
                        update={
                            "verdict": ObservableVerdictEnum.UNKNOWN,
                            "confidence": None,
                            "score": None,
                            "evidence": f"Conflicting provider verdicts ({conflict_label} vs benign); resolved conservatively to 'unknown'",
                        }
                    ),
                    True,
                )
            chosen = max(
                trusted,
                key=lambda r: (
                    _VERDICT_PRIORITY.get(r.verdict, 0),
                    r.confidence if r.confidence is not None else -1.0,
                ),
            )
            return chosen, False

        for preferred_status in (
            ThreatIntelLookupStatusEnum.NO_DATA,
            ThreatIntelLookupStatusEnum.RETRY_EXHAUSTED,
            ThreatIntelLookupStatusEnum.RATE_LIMITED,
            ThreatIntelLookupStatusEnum.CIRCUIT_OPEN,
            ThreatIntelLookupStatusEnum.TIMEOUT,
            ThreatIntelLookupStatusEnum.UNAVAILABLE,
            ThreatIntelLookupStatusEnum.INVALID_RESPONSE,
            ThreatIntelLookupStatusEnum.PROVIDER_DISABLED,
            ThreatIntelLookupStatusEnum.UNSUPPORTED,
        ):
            for r in results:
                if r.lookup_status == preferred_status:
                    return r, False
        return results[0], False

    async def enrich_observables(
        self,
        observables: List[EnrichedObservable],
        *,
        ingestion_id: str,
        source_event_id: Optional[str] = None,
    ) -> ThreatIntelOrchestrationOutcome:
        """
        Execute configured external TI providers across deduplicated observables.
        When TI is disabled or no providers are active, preserves offline-only mode.
        """
        if not observables:
            return ThreatIntelOrchestrationOutcome(observables=[])

        active_providers, warnings = self.resolve_active_providers()
        secrets = self._collect_secrets()

        if not self.enabled or not active_providers:
            offline_obs = [
                obs.model_copy(
                    update={
                        "lookup_status": ThreatIntelLookupStatusEnum.OFFLINE_ONLY.value,
                        "provenance": obs.provenance.model_copy(
                            update={
                                "lookup_status": ThreatIntelLookupStatusEnum.OFFLINE_ONLY.value,
                            }
                        ),
                    }
                )
                for obs in observables
            ]
            return ThreatIntelOrchestrationOutcome(
                observables=offline_obs,
                live_lookup_performed=False,
                warnings=warnings,
                has_partial_failures=bool(warnings),
            )

        max_lookups = self.max_observables_per_event
        timeout = self.timeout_seconds
        updated_obs: List[EnrichedObservable] = []
        providers_queried: List[str] = []
        cache_hits = 0
        live_lookups = 0
        has_partial_failures = bool(warnings)

        ip_scores: List[int] = []
        ip_categories: List[str] = []
        domain_scores: List[int] = []
        hash_known_malware: Optional[bool] = None
        confidences: List[float] = []
        latest_lookup_ts: Optional[str] = None
        evidence_notes: List[str] = []
        obs_statuses: List[ThreatIntelLookupStatusEnum] = []

        for idx, obs in enumerate(observables):
            if idx >= max_lookups:
                if idx == max_lookups:
                    warnings.append(
                        ValidationIssue(
                            category=ValidationErrorCategory.INVALID_SCHEMA_TYPE,
                            field="ti.max_observables_per_event",
                            message=(
                                f"TI observable lookup cap ({max_lookups}) reached; "
                                "remaining observables kept offline"
                            ),
                            severity="warning",
                        )
                    )
                updated_obs.append(
                    obs.model_copy(
                        update={
                            "lookup_status": ThreatIntelLookupStatusEnum.SKIPPED_LIMIT.value,
                            "provenance": obs.provenance.model_copy(
                                update={
                                    "lookup_status": ThreatIntelLookupStatusEnum.SKIPPED_LIMIT.value,
                                }
                            ),
                        }
                    )
                )
                continue

            supporting = [p for p in active_providers if p.supports_observable(obs.observable_type)]
            if not supporting:
                updated_obs.append(
                    obs.model_copy(
                        update={
                            "lookup_status": ThreatIntelLookupStatusEnum.UNSUPPORTED.value,
                            "provenance": obs.provenance.model_copy(
                                update={
                                    "lookup_status": ThreatIntelLookupStatusEnum.UNSUPPORTED.value,
                                }
                            ),
                        }
                    )
                )
                continue

            is_valid_obs, _, canonical_obs, obs_err = validate_observable_for_lookup(
                obs.observable_type, obs.normalized_value
            )
            if not is_valid_obs or canonical_obs is None:
                has_partial_failures = True
                warnings.append(
                    ValidationIssue(
                        category=ValidationErrorCategory.INVALID_SCHEMA_TYPE,
                        field=f"ti.observable.{obs.observable_type.value}",
                        message=obs_err or "Invalid observable rejected before TI provider lookup",
                        severity="warning",
                    )
                )
                updated_obs.append(
                    obs.model_copy(
                        update={
                            "verdict": ObservableVerdictEnum.UNKNOWN,
                            "confidence": None,
                            "lookup_status": ThreatIntelLookupStatusEnum.INVALID_OBSERVABLE.value,
                            "provenance": obs.provenance.model_copy(
                                update={
                                    "lookup_status": ThreatIntelLookupStatusEnum.INVALID_OBSERVABLE.value,
                                }
                            ),
                        }
                    )
                )
                continue

            req = ThreatIntelLookupRequest(
                observable_type=obs.observable_type,
                normalized_value=canonical_obs,
                source_event_id=source_event_id,
                ingestion_id=ingestion_id,
                timeout_seconds=timeout,
            )

            provider_results = await asyncio.gather(
                *(
                    self._execute_single_provider_lookup(prov, req, secrets)
                    for prov in supporting
                )
            )

            for r in provider_results:
                if r.provider not in providers_queried:
                    providers_queried.append(r.provider)
                if r.cache_hit:
                    cache_hits += 1
                elif r.live_lookup_performed:
                    live_lookups += 1

                if r.lookup_timestamp and (
                    latest_lookup_ts is None or r.lookup_timestamp > latest_lookup_ts
                ):
                    latest_lookup_ts = r.lookup_timestamp

                if r.lookup_status in (
                    ThreatIntelLookupStatusEnum.TIMEOUT,
                    ThreatIntelLookupStatusEnum.UNAVAILABLE,
                    ThreatIntelLookupStatusEnum.RATE_LIMITED,
                    ThreatIntelLookupStatusEnum.RETRY_EXHAUSTED,
                    ThreatIntelLookupStatusEnum.CIRCUIT_OPEN,
                    ThreatIntelLookupStatusEnum.PROVIDER_DISABLED,
                    ThreatIntelLookupStatusEnum.INVALID_RESPONSE,
                ):
                    has_partial_failures = True
                    warnings.append(
                        ValidationIssue(
                            category=ValidationErrorCategory.INVALID_SCHEMA_TYPE,
                            field=f"ti.{r.provider}.{obs.observable_type.value}",
                            message=r.error_message
                            or f"TI provider '{r.provider}' returned status '{r.lookup_status.value}'",
                            severity="warning",
                        )
                    )

            primary, had_conflict = self._select_consolidated_result(provider_results)
            if primary is None:
                updated_obs.append(obs)
                continue

            if had_conflict:
                has_partial_failures = True
                warnings.append(
                    ValidationIssue(
                        category=ValidationErrorCategory.INVALID_SCHEMA_TYPE,
                        field="ti.verdict",
                        message=primary.evidence
                        or "Conflicting provider verdicts; resolved conservatively to 'unknown'",
                        severity="warning",
                    )
                )

            obs_statuses.append(primary.lookup_status)
            is_trusted = primary.lookup_status in (
                ThreatIntelLookupStatusEnum.SUCCESS,
                ThreatIntelLookupStatusEnum.CACHE_HIT,
            )
            if is_trusted:
                if primary.score is not None:
                    if obs.observable_type == ObservableTypeEnum.IP:
                        ip_scores.append(primary.score)
                    elif obs.observable_type == ObservableTypeEnum.DOMAIN:
                        domain_scores.append(primary.score)
                for cat in primary.categories:
                    if obs.observable_type == ObservableTypeEnum.IP and cat not in ip_categories:
                        ip_categories.append(cat)
                if (
                    obs.observable_type == ObservableTypeEnum.FILE_HASH
                    and primary.verdict == ObservableVerdictEnum.MALICIOUS
                ):
                    hash_known_malware = True
                elif (
                    obs.observable_type == ObservableTypeEnum.FILE_HASH
                    and primary.verdict == ObservableVerdictEnum.BENIGN
                    and hash_known_malware is None
                ):
                    hash_known_malware = False
                if primary.confidence is not None:
                    confidences.append(primary.confidence)
                if primary.evidence and len(evidence_notes) < 3:
                    evidence_notes.append(f"{obs.normalized_value}: {primary.evidence}")

            # Only allow trustworthy SUCCESS / CACHE_HIT verdicts to alter verdict
            resolved_verdict = (
                primary.verdict if is_trusted else ObservableVerdictEnum.UNKNOWN
            )

            obs_context = dict(obs.context)
            obs_context["threat_intel"] = [
                {
                    "provider": r.provider,
                    "provider_version": r.provider_version,
                    "lookup_status": r.lookup_status.value,
                    "verdict": r.verdict.value,
                    "confidence": r.confidence,
                    "score": r.score,
                    "categories": list(r.categories),
                    "cache_hit": r.cache_hit,
                    "live_lookup_performed": r.live_lookup_performed,
                    "lookup_timestamp": r.lookup_timestamp,
                    "processing_duration_ms": r.processing_duration_ms,
                    "retry_count": r.retry_count,
                    "retry_exhausted": r.retry_exhausted,
                    "failure_category": r.failure_category,
                    "is_mock": r.is_mock,
                }
                for r in provider_results
            ]

            merged_evidence = obs.provenance.evidence
            if primary.evidence:
                merged_evidence = f"{obs.provenance.evidence}; TI: {primary.evidence}"[:512]

            any_live_for_obs = any(r.live_lookup_performed for r in provider_results)
            any_cached_for_obs = bool(primary.cache_hit)
            obs_evidence_summary = (
                primary.evidence
                if primary.evidence and primary.lookup_status != ThreatIntelLookupStatusEnum.NO_DATA
                else (primary.error_message or None)
            )
            merged_refs: List[Dict[str, Any]] = []
            seen_refs: set[tuple[Any, Any, Any]] = set()
            for r in provider_results:
                for ref in r.references:
                    key_ref = (ref.get("source_name"), ref.get("reference_id"), ref.get("reference_url"))
                    if key_ref not in seen_refs and len(merged_refs) < 20:
                        seen_refs.add(key_ref)
                        merged_refs.append(dict(ref))

            updated_obs.append(
                obs.model_copy(
                    update={
                        "verdict": resolved_verdict,
                        "confidence": (
                            primary.confidence
                            if (is_trusted and resolved_verdict != ObservableVerdictEnum.UNKNOWN)
                            else None
                        ),
                        "lookup_status": primary.lookup_status.value,
                        "lookup_timestamp": primary.lookup_timestamp,
                        "cached": any_cached_for_obs,
                        "live_lookup_performed": any_live_for_obs,
                        "evidence_summary": obs_evidence_summary[:512] if obs_evidence_summary else None,
                        "references": merged_refs,
                        "context": obs_context,
                        "provenance": obs.provenance.model_copy(
                            update={
                                "provider": primary.provider,
                                "provider_version": primary.provider_version,
                                "evidence": merged_evidence,
                                "live_lookup_performed": any_live_for_obs,
                                "lookup_status": primary.lookup_status.value,
                                "lookup_timestamp": primary.lookup_timestamp,
                            }
                        ),
                    }
                )
            )

        summary_status: Optional[str] = None
        if obs_statuses:
            if any(
                s in (ThreatIntelLookupStatusEnum.SUCCESS, ThreatIntelLookupStatusEnum.CACHE_HIT)
                for s in obs_statuses
            ):
                summary_status = "completed"
            elif any(s == ThreatIntelLookupStatusEnum.NO_DATA for s in obs_statuses):
                summary_status = "no_result"
            elif any(s == ThreatIntelLookupStatusEnum.RETRY_EXHAUSTED for s in obs_statuses):
                summary_status = "retry_exhausted"
            elif any(s == ThreatIntelLookupStatusEnum.TIMEOUT for s in obs_statuses):
                summary_status = "timeout"
            elif any(s == ThreatIntelLookupStatusEnum.RATE_LIMITED for s in obs_statuses):
                summary_status = "rate_limited"
            elif any(s == ThreatIntelLookupStatusEnum.CIRCUIT_OPEN for s in obs_statuses):
                summary_status = "circuit_open"
            elif any(s == ThreatIntelLookupStatusEnum.UNAVAILABLE for s in obs_statuses):
                summary_status = "provider_unavailable"
            elif any(s == ThreatIntelLookupStatusEnum.INVALID_RESPONSE for s in obs_statuses):
                summary_status = "invalid_response"
            elif any(s == ThreatIntelLookupStatusEnum.PROVIDER_DISABLED for s in obs_statuses):
                summary_status = "provider_disabled"
            elif any(s == ThreatIntelLookupStatusEnum.INVALID_OBSERVABLE for s in obs_statuses):
                summary_status = "invalid_observable"
            elif any(s == ThreatIntelLookupStatusEnum.UNSUPPORTED for s in obs_statuses):
                summary_status = "unsupported"
            elif any(s == ThreatIntelLookupStatusEnum.SKIPPED_LIMIT for s in obs_statuses):
                summary_status = "skipped_limit"
            else:
                summary_status = "failed"

        ti_context = (
            {
                "status": summary_status,
                "provider": ", ".join(providers_queried),
                "lookup_timestamp": latest_lookup_ts,
                "cached": cache_hits > 0,
                "live_lookup_performed": live_lookups > 0,
                "confidence": max(confidences) if confidences else None,
                "evidence_summary": " | ".join(evidence_notes)[:512] if evidence_notes else None,
                "ip_score": max(ip_scores) if ip_scores else None,
                "ip_categories": ip_categories[:20],
                "domain_score": max(domain_scores) if domain_scores else None,
                "hash_known_malware": hash_known_malware,
                "sources": list(providers_queried),
                "providers_queried": list(providers_queried),
                "cache_hits": cache_hits,
                "live_lookups": live_lookups,
                "max_confidence": max(confidences) if confidences else None,
            }
            if providers_queried
            else None
        )

        return ThreatIntelOrchestrationOutcome(
            observables=updated_obs,
            live_lookup_performed=live_lookups > 0,
            providers_queried=providers_queried,
            cache_hits=cache_hits,
            live_lookups=live_lookups,
            threat_intel_context=ti_context,
            warnings=warnings,
            has_partial_failures=has_partial_failures,
        )
