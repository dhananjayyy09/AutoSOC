"""
AutoSOC - Read-Only Sanitized Sigma Rule Catalog & Operational Status Service (Day 39)

Exposes validated Sigma rule catalog metadata (`GET /api/v1/detections/rules/sigma`)
and safe operational diagnostics (`GET /api/v1/detections/rules/sigma/status`) using Day 38
`SigmaConfig` and controlled read-only rule loading without activating or mutating
HTTP `/ingest` or `KafkaIngestionBridge` detection hooks.
"""

from datetime import datetime, timezone
import inspect
from pathlib import PureWindowsPath
import re
from typing import Any, Callable, List, Optional, Sequence

from app.core.config import settings as global_settings
from app.detection.contracts import (
    MAX_SIGMA_DESCRIPTION_LENGTH,
    MAX_SIGMA_DIAGNOSTICS_ITEMS,
    MAX_SIGMA_DIAGNOSTIC_MESSAGE_LENGTH,
    SigmaDiagnosticIssueSummary,
    SigmaEngineStatusEnum,
    SigmaEngineStatusResponse,
    SigmaRuleCatalogItem,
    SigmaRuleCatalogListResponse,
    SigmaRuleCatalogQueryParams,
)
from app.detection.result_service import (
    collect_internal_paths,
    sanitize_detection_api_text,
)
from app.detection.sigma_config import SigmaConfig, SigmaConfigurationError
from app.detection.sigma_factory import (
    SigmaStrictLoadError,
    build_sigma_config,
    load_sigma_rules_from_config,
)
from app.detection.sigma_pipeline import (
    SigmaLoadIssue,
    SigmaLoadReport,
    SigmaLogsourceSpec,
    SigmaRuleError,
    SigmaRuleMetadata,
)
from app.events.ingestion_service import IngestionService
from app.events.kafka_bridge import kafka_ingestion_bridge
from app.events.validation import _UNSAFE_CONTROL_CHAR_RE

_GENERIC_ABS_PATH_RE = re.compile(
    r"(?:[A-Za-z]:[\\/][^\s\"'<>|]+|\\\\[^\s\"'<>|]+|/(?:app|etc|home|opt|root|srv|tmp|Users|usr|var)/[^\s\"'<>|]+)"
)
_DIRECTORY_FATAL_ERRORS = frozenset(
    {"directory_missing", "path_security_error", "invalid_config"}
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _scrub_catalog_text(
    value: Any,
    *,
    max_length: int,
    scrub_paths: Sequence[str],
    scrub_generic_paths: bool = True,
) -> str:
    if not isinstance(value, str):
        return ""
    cleaned = sanitize_detection_api_text(
        value,
        max_length=max_length * 2,
        scrub_paths=scrub_paths,
    )
    if scrub_generic_paths:
        cleaned = _GENERIC_ABS_PATH_RE.sub("[REDACTED_PATH]", cleaned)
    cleaned = _UNSAFE_CONTROL_CHAR_RE.sub(" ", cleaned).strip()
    if len(cleaned) > max_length:
        return cleaned[: max(0, max_length - 3)] + "..."
    return cleaned


def _sanitize_issue_source_name(issue: SigmaLoadIssue) -> str:
    if issue.error_type in _DIRECTORY_FATAL_ERRORS:
        return "rules_dir"
    raw = str(issue.source_name or "").strip()
    cleaned = _UNSAFE_CONTROL_CHAR_RE.sub("", raw).strip()
    if not cleaned:
        return "unknown"
    normalized = cleaned.replace("/", "\\")
    if normalized.endswith("\\"):
        return "rules_dir"
    name = PureWindowsPath(normalized).name.strip()
    if not name or name in (".", "..") or ":" in name:
        return "rule_file"
    return name[:128]


def _sanitize_load_issues(
    issues: Sequence[SigmaLoadIssue], *, scrub_paths: Sequence[str]
) -> List[SigmaDiagnosticIssueSummary]:
    sanitized: List[SigmaDiagnosticIssueSummary] = []
    for issue in list(issues)[:MAX_SIGMA_DIAGNOSTICS_ITEMS]:
        safe_msg = _scrub_catalog_text(
            issue.message,
            max_length=MAX_SIGMA_DIAGNOSTIC_MESSAGE_LENGTH,
            scrub_paths=scrub_paths,
            scrub_generic_paths=True,
        )
        sanitized.append(
            SigmaDiagnosticIssueSummary(
                source_name=_sanitize_issue_source_name(issue),
                error_type=_scrub_catalog_text(
                    issue.error_type,
                    max_length=64,
                    scrub_paths=scrub_paths,
                )
                or "load_error",
                message=safe_msg or "Sigma rule loading issue",
            )
        )
    return sanitized


def _to_catalog_item(
    meta: SigmaRuleMetadata, *, scrub_paths: Sequence[str]
) -> SigmaRuleCatalogItem:
    safe_title = (
        _scrub_catalog_text(
            meta.title,
            max_length=255,
            scrub_paths=scrub_paths,
        )
        or meta.rule_id
    )
    safe_desc = (
        _scrub_catalog_text(
            meta.description,
            max_length=MAX_SIGMA_DESCRIPTION_LENGTH,
            scrub_paths=scrub_paths,
        )
        or safe_title
    )
    safe_author = (
        _scrub_catalog_text(
            meta.author,
            max_length=128,
            scrub_paths=scrub_paths,
        )
        if meta.author
        else None
    )
    safe_author = safe_author or None

    logsource_dict = meta.logsource.model_dump()
    safe_logsource = SigmaLogsourceSpec(
        category=(
            _scrub_catalog_text(logsource_dict.get("category"), max_length=64, scrub_paths=scrub_paths)
            or None
            if logsource_dict.get("category") is not None
            else None
        ),
        product=(
            _scrub_catalog_text(logsource_dict.get("product"), max_length=64, scrub_paths=scrub_paths)
            or None
            if logsource_dict.get("product") is not None
            else None
        ),
        service=(
            _scrub_catalog_text(logsource_dict.get("service"), max_length=64, scrub_paths=scrub_paths)
            or None
            if logsource_dict.get("service") is not None
            else None
        ),
    )

    return SigmaRuleCatalogItem(
        rule_id=_scrub_catalog_text(meta.rule_id, max_length=128, scrub_paths=scrub_paths),
        title=safe_title,
        description=safe_desc,
        author=safe_author,
        status=_scrub_catalog_text(meta.status, max_length=64, scrub_paths=scrub_paths) or "experimental",
        level=_scrub_catalog_text(meta.level, max_length=32, scrub_paths=scrub_paths) or "medium",
        severity=max(1, min(5, int(meta.severity))),
        logsource=safe_logsource,
        target_event_types=[
            _scrub_catalog_text(et, max_length=64, scrub_paths=scrub_paths)
            for et in meta.target_event_types
            if et
        ],
        mitre_tactics=[
            _scrub_catalog_text(t, max_length=64, scrub_paths=scrub_paths)
            for t in meta.mitre_tactics
            if t
        ],
        mitre_techniques=[
            _scrub_catalog_text(t, max_length=64, scrub_paths=scrub_paths)
            for t in meta.mitre_techniques
            if t
        ],
        tags=[
            _scrub_catalog_text(t, max_length=128, scrub_paths=scrub_paths)
            for t in meta.tags
            if t
        ],
        rule_version=_scrub_catalog_text(meta.rule_version, max_length=64, scrub_paths=scrub_paths) or "1.0.0",
        rule_hash=_scrub_catalog_text(meta.rule_hash, max_length=128, scrub_paths=scrub_paths),
    )


def _runtime_hooks_status(
    *,
    app: Optional[Any] = None,
    settings_is_global: bool = False,
    engine_available: bool = False,
) -> tuple[bool, bool]:
    """Read-only inspection confirming whether HTTP or Kafka ingestion hooks are active."""
    try:
        http_default = inspect.signature(IngestionService.ingest_envelope).parameters[
            "detection_hook"
        ].default
        http_active = http_default is not None
    except (KeyError, ValueError, TypeError):
        http_active = False
    if not http_active and getattr(global_settings, "SIGMA_DETECTION_ENABLED", False) is True:
        app_state = getattr(app, "state", None) if app is not None else None
        if app_state is not None and getattr(app_state, "_sigma_runtime_hook", None) is not None:
            http_active = True
        elif (
            settings_is_global
            and engine_available
            and not bool(getattr(app_state, "_sigma_runtime_init_failed", False))
        ):
            http_active = True
    kafka_active = getattr(kafka_ingestion_bridge, "_detection_hook", None) is not None
    return http_active, kafka_active


class SigmaCatalogService:
    """
    Read-only Sigma catalog and status service.

    Never instantiates ingestion detection hooks or modifies global runtime settings.
    """

    def __init__(
        self,
        *,
        settings_obj: Optional[Any] = None,
        report_loader: Optional[Callable[[SigmaConfig], SigmaLoadReport]] = None,
    ) -> None:
        self._settings = settings_obj if settings_obj is not None else global_settings
        self._report_loader = report_loader or load_sigma_rules_from_config

    def _safe_runtime_enabled(self) -> bool:
        val = getattr(self._settings, "SIGMA_DETECTION_ENABLED", False)
        return val is True

    def _inspect_catalog_state(self) -> tuple[
        Optional[SigmaConfig],
        Optional[SigmaLoadReport],
        bool,
        bool,
        bool,
        SigmaEngineStatusEnum,
        List[SigmaDiagnosticIssueSummary],
        Optional[str],
    ]:
        scrub_paths = collect_internal_paths(self._settings)
        runtime_enabled = self._safe_runtime_enabled()

        try:
            config = build_sigma_config(self._settings)
        except (SigmaConfigurationError, ValueError):
            diag = SigmaDiagnosticIssueSummary(
                source_name="config",
                error_type="configuration_error",
                message="Sigma configuration or rule directory policy check failed",
            )
            return (
                None,
                None,
                False,
                False,
                False,
                SigmaEngineStatusEnum.UNAVAILABLE,
                [diag],
                "Sigma configuration is invalid or unavailable.",
            )

        runtime_enabled = config.enabled
        try:
            report = self._report_loader(config)
        except SigmaStrictLoadError as exc:
            diagnostics = _sanitize_load_issues(exc.report.issues, scrub_paths=scrub_paths)
            return (
                config,
                exc.report,
                True,
                False,
                False,
                SigmaEngineStatusEnum.UNAVAILABLE,
                diagnostics,
                "Sigma strict rule loading failed validation policy.",
            )
        except (SigmaRuleError, SigmaConfigurationError, OSError):
            diag = SigmaDiagnosticIssueSummary(
                source_name="rules_dir",
                error_type="loader_unavailable",
                message="Sigma rule catalog loader is unavailable",
            )
            return (
                config,
                None,
                True,
                False,
                False,
                SigmaEngineStatusEnum.UNAVAILABLE,
                [diag],
                "Sigma rule catalog is unavailable.",
            )

        diagnostics = _sanitize_load_issues(report.issues, scrub_paths=scrub_paths)
        has_dir_failure = any(
            issue.error_type in _DIRECTORY_FATAL_ERRORS for issue in report.issues
        )
        if has_dir_failure:
            return (
                config,
                report,
                True,
                False,
                False,
                SigmaEngineStatusEnum.UNAVAILABLE,
                diagnostics,
                "Sigma rule directory is missing or failed containment checks.",
            )

        catalog_available = True
        if not runtime_enabled:
            return (
                config,
                report,
                True,
                False,
                catalog_available,
                SigmaEngineStatusEnum.DISABLED,
                diagnostics,
                "Sigma runtime detection is disabled by default; read-only rule catalog is available.",
            )

        engine_status = (
            SigmaEngineStatusEnum.DEGRADED
            if report.issue_count > 0
            else SigmaEngineStatusEnum.READY
        )
        msg = (
            "Sigma engine ready with non-fatal rule diagnostics."
            if report.issue_count > 0
            else "Sigma engine ready."
        )
        return (
            config,
            report,
            True,
            True,
            catalog_available,
            engine_status,
            diagnostics,
            msg,
        )

    def list_rules(
        self, params: SigmaRuleCatalogQueryParams
    ) -> SigmaRuleCatalogListResponse:
        """Return bounded, sanitized Sigma rule catalog metadata without side effects."""
        scrub_paths = collect_internal_paths(self._settings)
        (
            config,
            report,
            _configured,
            engine_available,
            catalog_available,
            _status,
            _diagnostics,
            _msg,
        ) = self._inspect_catalog_state()
        runtime_enabled = config.enabled if config is not None else self._safe_runtime_enabled()

        if not catalog_available or report is None:
            return SigmaRuleCatalogListResponse(
                items=[],
                count=0,
                total=0,
                limit=params.limit,
                offset=params.offset,
                has_more=False,
                runtime_enabled=runtime_enabled,
                engine_available=False,
                catalog_available=False,
            )

        filtered: List[SigmaRuleMetadata] = []
        for loaded in report.rules:
            meta = loaded.metadata
            if params.level is not None and meta.level.lower() != params.level.value:
                continue
            if params.status is not None and meta.status.lower() != params.status:
                continue
            if params.product is not None and (meta.logsource.product or "").lower() != params.product:
                continue
            if params.category is not None and (meta.logsource.category or "").lower() != params.category:
                continue
            if params.service is not None and (meta.logsource.service or "").lower() != params.service:
                continue
            filtered.append(meta)

        filtered.sort(key=lambda m: (m.rule_id.lower(), m.title.lower()))
        total = len(filtered)
        page = filtered[params.offset : params.offset + params.limit]
        items = [_to_catalog_item(meta, scrub_paths=scrub_paths) for meta in page]
        return SigmaRuleCatalogListResponse(
            items=items,
            count=len(items),
            total=total,
            limit=params.limit,
            offset=params.offset,
            has_more=(params.offset + len(items)) < total,
            runtime_enabled=runtime_enabled,
            engine_available=engine_available,
            catalog_available=True,
        )

    def get_status(self, *, app: Optional[Any] = None) -> SigmaEngineStatusResponse:
        """Return sanitized read-only Sigma operational status without activating hooks."""
        (
            config,
            report,
            configured,
            engine_available,
            catalog_available,
            engine_status,
            diagnostics,
            diag_msg,
        ) = self._inspect_catalog_state()
        runtime_enabled = config.enabled if config is not None else self._safe_runtime_enabled()
        http_active, kafka_active = _runtime_hooks_status(
            app=app,
            settings_is_global=(self._settings is global_settings),
            engine_available=engine_available,
        )

        if report is None:
            loaded_count = 0
            invalid_count = len(diagnostics) if not configured else 0
        elif not catalog_available:
            loaded_count = 0
            invalid_count = report.issue_count
        else:
            loaded_count = report.loaded_count
            invalid_count = report.issue_count

        return SigmaEngineStatusResponse(
            configured=configured,
            engine_available=engine_available,
            catalog_available=catalog_available,
            runtime_enabled=runtime_enabled,
            status=engine_status,
            loaded_rules_count=loaded_count,
            invalid_rules_count=invalid_count,
            http_ingestion_hook_active=http_active,
            kafka_ingestion_hook_active=kafka_active,
            diagnostics=diagnostics,
            diagnostic_message=diag_msg,
            checked_at=_utc_now_iso(),
        )
