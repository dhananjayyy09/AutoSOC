"""
AutoSOC - Controlled Sigma Engine Factory & Runtime Integration Boundary (Day 38)

Constructs a validated `SigmaEngineBundle` and optional runtime detection hook
from canonical application `Settings` / `SigmaConfig` without enabling global
HTTP/Kafka runtime Sigma detection unless explicitly enabled by configuration.
"""

from dataclasses import dataclass
import logging
from pathlib import Path
import threading
from typing import Any, Optional, Tuple

from sigma.processing.pipeline import ProcessingPipeline

from app.detection.result_service import DetectionResultPipelineService
from app.detection.sigma_config import SigmaConfig, SigmaConfigurationError
from app.detection.sigma_engine import SigmaDetectionEngine
from app.detection.sigma_pipeline import (
    SigmaLoadReport,
    SigmaRuleError,
    load_sigma_rules_from_directory,
)
from app.events.features import DeterministicFeatureExtractor

logger = logging.getLogger("autosoc")
_APP_HOOK_RESOLVE_LOCK = threading.Lock()


class SigmaStrictLoadError(SigmaRuleError, SigmaConfigurationError):
    """Raised when `fail_on_invalid_rules=True` and rule loading reports issues."""

    def __init__(self, message: str, *, report: SigmaLoadReport) -> None:
        super().__init__(message)
        self.report = report


@dataclass(frozen=True)
class SigmaEngineBundle:
    """Validated bundle of Sigma configuration, load diagnostics, and optional runtime engine."""

    config: SigmaConfig
    enabled: bool
    load_report: Optional[SigmaLoadReport]
    feature_extractor: Optional[DeterministicFeatureExtractor]
    engine: Optional[SigmaDetectionEngine]
    pipeline_service: Optional[DetectionResultPipelineService]
    alert_orchestration_enabled: bool = False

    @property
    def loaded_rule_count(self) -> int:
        return len(self.load_report.rules) if self.load_report is not None else 0

    @property
    def issue_count(self) -> int:
        return len(self.load_report.issues) if self.load_report is not None else 0


def build_sigma_config(settings_obj: Optional[Any] = None) -> SigmaConfig:
    """Build and validate a canonical `SigmaConfig` from `Settings` (or global `settings`)."""
    return SigmaConfig.from_settings(settings_obj)


def load_sigma_rules_from_config(
    config: SigmaConfig,
    *,
    pipeline: Optional[ProcessingPipeline] = None,
) -> SigmaLoadReport:
    """
    Execute controlled read-only Sigma rule loading governed strictly by `config`.
    Enforces `trusted_root`, `allowed_extensions`, `max_rules`, `max_rule_bytes`,
    and `fail_on_invalid_rules`.
    """
    if not isinstance(config, SigmaConfig):
        raise SigmaConfigurationError("config must be a SigmaConfig instance")

    report = load_sigma_rules_from_directory(
        config.rules_dir,
        pipeline=pipeline,
        trusted_root=config.trusted_root,
        allowed_extensions=config.allowed_extensions,
        max_rules=config.max_rules,
        max_rule_bytes=config.max_rule_bytes,
    )
    if config.fail_on_invalid_rules and report.issues:
        issue_summary = "; ".join(
            f"{issue.source_name}:{issue.error_type}" for issue in report.issues[:5]
        )
        raise SigmaStrictLoadError(
            f"Sigma rule loading failed strict policy ({len(report.issues)} issues: {issue_summary})",
            report=report,
        )
    return report


def _resolve_orchestrator_settings(
    settings_obj: Optional[Any],
    enable_alert_orchestration: Optional[bool],
) -> Tuple[bool, Any]:
    cfg_obj = settings_obj
    if cfg_obj is None:
        from app.core.config import settings as global_settings

        cfg_obj = global_settings
    if enable_alert_orchestration is not None:
        if not isinstance(enable_alert_orchestration, bool):
            raise SigmaConfigurationError("enable_alert_orchestration must be a boolean")
        orch_enabled = enable_alert_orchestration
    else:
        orch_enabled = bool(getattr(cfg_obj, "WEEK7_ALERT_ORCHESTRATION_ENABLED", False))
    return orch_enabled, cfg_obj


def _build_alert_orchestrator_from_settings(cfg_obj: Any):
    from app.alerts.orchestrator import AlertIncidentOrchestrationService
    from app.alerts.service import AlertService
    from app.incidents.repository import IncidentGroupingAnchorPolicy
    from app.incidents.service import IncidentService
    from app.services.redis_client import redis_service

    dedup_window = getattr(cfg_obj, "ALERT_DEDUP_WINDOW_SECONDS", None)
    min_severity = getattr(cfg_obj, "ALERT_MIN_SEVERITY", None)
    allow_sentinel = getattr(cfg_obj, "ALERT_ALLOW_UNKNOWN_HOST_SENTINEL", None)
    inc_window = getattr(cfg_obj, "INCIDENT_GROUPING_WINDOW_SECONDS", None)
    inc_anchor_raw = getattr(cfg_obj, "INCIDENT_GROUPING_ANCHOR_POLICY", None)
    inc_anchor = (
        IncidentGroupingAnchorPolicy(inc_anchor_raw)
        if isinstance(inc_anchor_raw, str)
        else None
    )
    use_redis = bool(getattr(cfg_obj, "DEDUP_REDIS_ENABLED", True))
    alert_svc = AlertService(
        dedup_window_seconds=dedup_window,
        min_severity_to_alert=min_severity,
        allow_unknown_sentinel=allow_sentinel,
    )
    incident_svc = IncidentService(
        grouping_window_seconds=inc_window,
        anchor_policy=inc_anchor,
        allow_unknown_sentinel=allow_sentinel,
    )
    return AlertIncidentOrchestrationService(
        alert_service=alert_svc,
        incident_service=incident_svc,
        redis_cache=redis_service if use_redis else None,
    )


def create_sigma_engine_bundle(
    settings_obj: Optional[Any] = None,
    *,
    config: Optional[SigmaConfig] = None,
    pipeline: Optional[ProcessingPipeline] = None,
    enable_alert_orchestration: Optional[bool] = None,
    _policy_settings: Optional[Any] = None,
) -> SigmaEngineBundle:
    """
    Construct the Day 38+ Sigma engine bundle cleanly without mutating live ingestion singletons.

    - Validates configuration upfront even when disabled.
    - When `config.enabled` is False, skips rule loading and leaves runtime detection inert.
    - When `config.enabled` is True, loads rules under configured bounds and constructs
      `SigmaDetectionEngine` and `DetectionResultPipelineService`, attaching
      `AlertIncidentOrchestrationService` ONLY when explicitly enabled.
    """
    if config is not None and settings_obj is not None:
        raise SigmaConfigurationError("Provide either settings_obj or config, not both")

    orch_enabled, cfg_obj = _resolve_orchestrator_settings(
        _policy_settings if _policy_settings is not None else settings_obj,
        enable_alert_orchestration,
    )
    effective_config = (
        config if config is not None else build_sigma_config(cfg_obj)
    )
    if not isinstance(effective_config, SigmaConfig):
        raise SigmaConfigurationError("config must be a SigmaConfig instance")

    if not effective_config.enabled:
        return SigmaEngineBundle(
            config=effective_config,
            enabled=False,
            load_report=None,
            feature_extractor=None,
            engine=None,
            pipeline_service=None,
            alert_orchestration_enabled=False,
        )

    report = load_sigma_rules_from_config(effective_config, pipeline=pipeline)
    fatal_dir_issues = [
        issue
        for issue in report.issues
        if issue.error_type in ("directory_missing", "path_security_error", "invalid_config")
    ]
    if fatal_dir_issues:
        raise SigmaConfigurationError(
            f"Sigma rule directory unavailable ({fatal_dir_issues[0].error_type})"
        )

    feature_extractor = DeterministicFeatureExtractor()
    engine = SigmaDetectionEngine(report.rules, feature_extractor=feature_extractor)
    alert_orchestrator = (
        _build_alert_orchestrator_from_settings(cfg_obj)
        if orch_enabled
        else None
    )
    pipeline_service = DetectionResultPipelineService(
        feature_extractor=feature_extractor,
        detector=engine,
        alert_orchestrator=alert_orchestrator,
    )
    logger.info(
        "Initialized Sigma engine bundle [loaded_rules=%d, issues=%d, alert_orchestration=%s].",
        len(report.rules),
        len(report.issues),
        orch_enabled,
    )
    return SigmaEngineBundle(
        config=effective_config,
        enabled=True,
        load_report=report,
        feature_extractor=feature_extractor,
        engine=engine,
        pipeline_service=pipeline_service,
        alert_orchestration_enabled=orch_enabled,
    )


def resolve_runtime_detection_hook(
    settings_obj: Optional[Any] = None,
    *,
    config: Optional[SigmaConfig] = None,
    pipeline: Optional[ProcessingPipeline] = None,
    enable_alert_orchestration: Optional[bool] = None,
) -> Optional[DetectionResultPipelineService]:
    """
    Resolve an optional `NormalizedEventDetectionHookProtocol` implementation from configuration.
    Returns `None` when Sigma detection is disabled so HTTP and Kafka ingestion remain unaffected.
    """
    bundle = create_sigma_engine_bundle(
        settings_obj,
        config=config,
        pipeline=pipeline,
        enable_alert_orchestration=enable_alert_orchestration,
    )
    return bundle.pipeline_service


def _build_rules_dir_signature(rules_dir: Path) -> Optional[Tuple[Any, ...]]:
    """Compute a lightweight directory/file stat signature to detect rule reloads cleanly."""
    try:
        dir_stat = rules_dir.stat()
        entries = []
        for entry in sorted(rules_dir.iterdir(), key=lambda p: p.name):
            try:
                if entry.is_file():
                    st = entry.stat()
                    entries.append((entry.name, st.st_size, st.st_mtime_ns))
                else:
                    entries.append((entry.name, -1, 0))
            except OSError:
                return None
        return (dir_stat.st_mtime_ns, tuple(entries))
    except OSError:
        return None


def _build_runtime_cache_key(
    config: SigmaConfig,
    *,
    cfg_obj: Optional[Any] = None,
    orch_enabled: bool = False,
) -> Tuple[Any, ...]:
    return (
        config.enabled,
        str(config.trusted_root),
        str(config.rules_dir),
        config.allowed_extensions,
        config.max_rules,
        config.max_rule_bytes,
        config.fail_on_invalid_rules,
        _build_rules_dir_signature(config.rules_dir),
        bool(orch_enabled),
        getattr(cfg_obj, "ALERT_DEDUP_WINDOW_SECONDS", None),
        getattr(cfg_obj, "ALERT_MIN_SEVERITY", None),
        getattr(cfg_obj, "ALERT_ALLOW_UNKNOWN_HOST_SENTINEL", None),
        getattr(cfg_obj, "INCIDENT_GROUPING_WINDOW_SECONDS", None),
        getattr(cfg_obj, "INCIDENT_GROUPING_ANCHOR_POLICY", None),
        getattr(cfg_obj, "DEDUP_REDIS_ENABLED", True),
    )


def clear_app_runtime_detection_hook(app: Optional[Any]) -> None:
    """Clear any per-app cached runtime Sigma detection hook safely."""
    state = getattr(app, "state", None) if app is not None else None
    if state is None:
        return
    setattr(state, "_sigma_runtime_cache_key", None)
    setattr(state, "_sigma_runtime_hook", None)
    setattr(state, "_sigma_runtime_init_failed", False)


def resolve_safe_runtime_detection_hook(
    settings_obj: Optional[Any] = None,
    *,
    config: Optional[SigmaConfig] = None,
    pipeline: Optional[ProcessingPipeline] = None,
    enable_alert_orchestration: Optional[bool] = None,
    _policy_settings: Optional[Any] = None,
) -> Optional[DetectionResultPipelineService]:
    """
    Fail-safe Day 40+ runtime resolver returning an initialized detection hook ONLY
    when Sigma detection is explicitly enabled and configuration/rules/engine checks pass.

    Any invalid config, strict-load violation, unavailable rule set, or engine init
    failure logs a sanitized diagnostic and returns `None` so ingestion stays operational.
    """
    orch_enabled, policy_cfg = _resolve_orchestrator_settings(
        _policy_settings if _policy_settings is not None else settings_obj,
        enable_alert_orchestration,
    )
    if config is None:
        cfg_obj = policy_cfg
        if getattr(cfg_obj, "SIGMA_DETECTION_ENABLED", False) is False:
            return None
        try:
            effective_config = build_sigma_config(cfg_obj)
        except (SigmaConfigurationError, ValueError) as exc:
            logger.warning(
                "Sigma runtime detection remains disabled due to invalid configuration [type=%s].",
                type(exc).__name__,
            )
            return None
    else:
        effective_config = config
        if not effective_config.enabled:
            return None

    if not effective_config.enabled:
        return None

    try:
        bundle = create_sigma_engine_bundle(
            config=effective_config,
            pipeline=pipeline,
            enable_alert_orchestration=orch_enabled,
            _policy_settings=policy_cfg,
        )
    except SigmaStrictLoadError as exc:
        logger.warning(
            "Sigma runtime activation aborted by strict rule validation policy [loaded=%d issues=%d].",
            exc.report.loaded_count,
            exc.report.issue_count,
        )
        return None
    except (SigmaConfigurationError, SigmaRuleError, ValueError) as exc:
        logger.warning(
            "Sigma runtime activation skipped due to unavailable or invalid rule config [type=%s].",
            type(exc).__name__,
        )
        return None
    except Exception as exc:
        logger.error(
            "Sigma engine initialization failed safely; ingestion remains operational [type=%s].",
            type(exc).__name__,
        )
        return None

    if bundle.pipeline_service is None or bundle.engine is None:
        return None

    if bundle.loaded_rule_count == 0 and bundle.issue_count > 0:
        logger.warning(
            "Sigma runtime activation skipped: zero valid rules loaded across %d loader issues.",
            bundle.issue_count,
        )
        return None

    return bundle.pipeline_service


def resolve_app_runtime_detection_hook(
    app: Optional[Any] = None,
    *,
    settings_obj: Optional[Any] = None,
    pipeline: Optional[ProcessingPipeline] = None,
    enable_alert_orchestration: Optional[bool] = None,
) -> Optional[DetectionResultPipelineService]:
    """
    Resolve and cache the optional runtime detection hook on `app.state` keyed by
    validated Sigma + alert orchestration configuration and rules-directory stat signature.

    Immediately returns `None` and clears any cached hook when `SIGMA_DETECTION_ENABLED`
    is False so configuration-based rollback takes effect cleanly.
    """
    if app is None:
        return resolve_safe_runtime_detection_hook(
            settings_obj,
            pipeline=pipeline,
            enable_alert_orchestration=enable_alert_orchestration,
        )

    orch_enabled, cfg_obj = _resolve_orchestrator_settings(
        settings_obj, enable_alert_orchestration
    )

    if getattr(cfg_obj, "SIGMA_DETECTION_ENABLED", False) is False:
        clear_app_runtime_detection_hook(app)
        return None

    state = getattr(app, "state", None)
    try:
        config = build_sigma_config(cfg_obj)
    except (SigmaConfigurationError, ValueError) as exc:
        clear_app_runtime_detection_hook(app)
        if state is not None:
            setattr(state, "_sigma_runtime_init_failed", True)
        logger.warning(
            "Sigma runtime detection remains disabled due to invalid configuration [type=%s].",
            type(exc).__name__,
        )
        return None

    if not config.enabled:
        clear_app_runtime_detection_hook(app)
        return None

    cache_key = _build_runtime_cache_key(
        config,
        cfg_obj=cfg_obj,
        orch_enabled=orch_enabled,
    )
    with _APP_HOOK_RESOLVE_LOCK:
        if state is not None:
            cached_key = getattr(state, "_sigma_runtime_cache_key", None)
            cached_hook = getattr(state, "_sigma_runtime_hook", None)
            if cached_key is not None and cached_key == cache_key and cached_hook is not None:
                return cached_hook

        hook = resolve_safe_runtime_detection_hook(
            config=config,
            pipeline=pipeline,
            enable_alert_orchestration=orch_enabled,
            _policy_settings=cfg_obj,
        )
        if state is not None:
            if hook is not None:
                setattr(state, "_sigma_runtime_cache_key", cache_key)
                setattr(state, "_sigma_runtime_hook", hook)
                setattr(state, "_sigma_runtime_init_failed", False)
            else:
                clear_app_runtime_detection_hook(app)
                setattr(state, "_sigma_runtime_init_failed", True)
        return hook
