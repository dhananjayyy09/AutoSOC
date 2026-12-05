"""
AutoSOC - Controlled Sigma Engine Factory & Runtime Integration Boundary (Day 38)

Constructs a validated `SigmaEngineBundle` and optional runtime detection hook
from canonical application `Settings` / `SigmaConfig` without enabling global
HTTP/Kafka runtime Sigma detection unless explicitly enabled by configuration.
"""

from dataclasses import dataclass
import logging
from typing import Any, Optional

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


def create_sigma_engine_bundle(
    settings_obj: Optional[Any] = None,
    *,
    config: Optional[SigmaConfig] = None,
    pipeline: Optional[ProcessingPipeline] = None,
) -> SigmaEngineBundle:
    """
    Construct the Day 38 Sigma engine bundle cleanly without mutating live ingestion singletons.

    - Validates configuration upfront even when disabled.
    - When `config.enabled` is False, skips rule loading and leaves runtime detection inert.
    - When `config.enabled` is True, loads rules under configured bounds and constructs
      `SigmaDetectionEngine` and `DetectionResultPipelineService`.
    """
    if config is not None and settings_obj is not None:
        raise SigmaConfigurationError("Provide either settings_obj or config, not both")

    effective_config = (
        config if config is not None else build_sigma_config(settings_obj)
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
        )

    report = load_sigma_rules_from_config(effective_config, pipeline=pipeline)
    feature_extractor = DeterministicFeatureExtractor()
    engine = SigmaDetectionEngine(report.rules, feature_extractor=feature_extractor)
    pipeline_service = DetectionResultPipelineService(
        feature_extractor=feature_extractor,
        detector=engine,
    )
    logger.info(
        "Initialized Sigma engine bundle [loaded_rules=%d, issues=%d].",
        len(report.rules),
        len(report.issues),
    )
    return SigmaEngineBundle(
        config=effective_config,
        enabled=True,
        load_report=report,
        feature_extractor=feature_extractor,
        engine=engine,
        pipeline_service=pipeline_service,
    )


def resolve_runtime_detection_hook(
    settings_obj: Optional[Any] = None,
    *,
    config: Optional[SigmaConfig] = None,
    pipeline: Optional[ProcessingPipeline] = None,
) -> Optional[DetectionResultPipelineService]:
    """
    Resolve an optional `NormalizedEventDetectionHookProtocol` implementation from configuration.
    Returns `None` when Sigma detection is disabled so HTTP and Kafka ingestion remain unaffected.
    """
    bundle = create_sigma_engine_bundle(
        settings_obj,
        config=config,
        pipeline=pipeline,
    )
    return bundle.pipeline_service
