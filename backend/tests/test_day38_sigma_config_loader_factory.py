"""
AutoSOC Day 38 Tests — Sigma Configuration, Path Security, Controlled Rule Loader & Factory Boundary

Verifies DJ's Day 38 deliverables:
  1. Typed Sigma configuration in `Settings` + `SigmaConfig` (single source of truth, disabled by default).
  2. Path traversal, outside root, UNC, Windows drive, symlink, extension, and missing-path defenses.
  3. Controlled rule loading bounds (`max_rules`, `max_rule_bytes`, duplicate IDs, structured issues, 9-rule baseline).
  4. Factory construction & runtime hook boundary while preserving HTTP/Kafka disabled-by-default hooks.
  5. Reconciled Day 37 `explanation_data` + `rule_metadata` contract parity through the Day 38 bundle.
"""

import asyncio
from datetime import datetime, timezone
from pathlib import Path
import sys
from typing import Any
from uuid import uuid4

import pytest
from pydantic import ValidationError

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.api.v1.endpoints.events import _default_normalization_service  # noqa: E402
from app.core.config import Settings  # noqa: E402
from app.detection.models import DetectionResultRecord  # noqa: E402
from app.detection.result_service import (  # noqa: E402
    DetectionResultPipelineService,
    to_detection_result_dto,
)
from app.detection.schemas import DetectorTypeEnum  # noqa: E402
from app.detection.sigma_config import (  # noqa: E402
    DEFAULT_RULES_DIR,
    DEFAULT_TRUSTED_ROOT,
    SigmaConfig,
    SigmaConfigurationError,
    SigmaPathSecurityError,
    resolve_safe_rule_directory,
    resolve_safe_rule_file,
)
from app.detection.sigma_factory import (  # noqa: E402
    SigmaStrictLoadError,
    build_sigma_config,
    create_sigma_engine_bundle,
    load_sigma_rules_from_config,
    resolve_runtime_detection_hook,
)
from app.detection.sigma_pipeline import (  # noqa: E402
    SigmaParseError,
    load_sigma_rule_file,
    load_sigma_rules_from_directory,
)
from app.events.kafka_bridge import KafkaIngestionBridge  # noqa: E402
from app.events.models import NormalizedEvent  # noqa: E402
from app.events.normalization_service import NormalizationService  # noqa: E402
from app.events.schemas import NormalizationStatusEnum  # noqa: E402
from tests.test_day36_detection_results_foundation import InMemoryDetectionResultsSession  # noqa: E402

_VALID_SIGMA_TEMPLATE = """title: {title}
id: {rule_id}
status: stable
level: high
description: Day 38 synthetic test rule
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine|contains: "{needle}"
  condition: selection
tags:
  - attack.execution
  - attack.t1059.001
"""


def _write_rule(path: Path, *, title: str, rule_id: str, needle: str = "evil-marker") -> Path:
    path.write_text(
        _VALID_SIGMA_TEMPLATE.format(title=title, rule_id=rule_id, needle=needle),
        encoding="utf-8",
    )
    return path


# ---------------------------------------------------------------------------
# 1. Typed Configuration Validation
# ---------------------------------------------------------------------------


def test_day38_settings_sigma_defaults_and_config_bridge() -> None:
    cfg_settings = Settings(_env_file=None)
    assert cfg_settings.SIGMA_DETECTION_ENABLED is False
    assert cfg_settings.SIGMA_RULES_DIR is None
    assert cfg_settings.SIGMA_TRUSTED_ROOT is None
    assert cfg_settings.SIGMA_RULE_EXTENSIONS == ".yml,.yaml"
    assert cfg_settings.SIGMA_MAX_RULES == 64
    assert cfg_settings.SIGMA_MAX_RULE_BYTES == 65_536
    assert cfg_settings.SIGMA_FAIL_ON_INVALID_RULES is False

    sigma_cfg = cfg_settings.build_sigma_config()
    assert sigma_cfg == build_sigma_config(cfg_settings)
    assert sigma_cfg.enabled is False
    assert sigma_cfg.trusted_root == DEFAULT_TRUSTED_ROOT.resolve()
    assert sigma_cfg.rules_dir == DEFAULT_RULES_DIR.resolve()
    assert sigma_cfg.allowed_extensions == (".yml", ".yaml")
    assert sigma_cfg.max_rules == 64
    assert sigma_cfg.max_rule_bytes == 65_536
    assert sigma_cfg.fail_on_invalid_rules is False


def test_day38_settings_sigma_env_overrides_and_extension_normalization(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    rules_dir = tmp_path / "sigma_custom"
    rules_dir.mkdir()

    monkeypatch.setenv("SIGMA_DETECTION_ENABLED", "true")
    monkeypatch.setenv("SIGMA_FAIL_ON_INVALID_RULES", "false")
    monkeypatch.setenv("SIGMA_TRUSTED_ROOT", str(tmp_path))
    monkeypatch.setenv("SIGMA_RULES_DIR", str(rules_dir))
    monkeypatch.setenv("SIGMA_RULE_EXTENSIONS", " .YML , .yaml , .yml ")
    monkeypatch.setenv("SIGMA_MAX_RULES", "16")
    monkeypatch.setenv("SIGMA_MAX_RULE_BYTES", "16384")

    cfg_settings = Settings(_env_file=None)
    sigma_cfg = cfg_settings.build_sigma_config()
    assert sigma_cfg.enabled is True
    assert sigma_cfg.fail_on_invalid_rules is False
    assert sigma_cfg.trusted_root == tmp_path.resolve()
    assert sigma_cfg.rules_dir == rules_dir.resolve()
    assert sigma_cfg.allowed_extensions == (".yml", ".yaml")
    assert sigma_cfg.max_rules == 16
    assert sigma_cfg.max_rule_bytes == 16_384


@pytest.mark.parametrize(
    "bad_kwargs",
    [
        {"SIGMA_DETECTION_ENABLED": "yes"},
        {"SIGMA_DETECTION_ENABLED": "1"},
        {"SIGMA_DETECTION_ENABLED": 1},
        {"SIGMA_DETECTION_ENABLED": 1.5},
        {"SIGMA_DETECTION_ENABLED": None},
        {"SIGMA_FAIL_ON_INVALID_RULES": "yes"},
        {"SIGMA_FAIL_ON_INVALID_RULES": 0},
        {"SIGMA_MAX_RULES": True},
        {"SIGMA_MAX_RULES": 1.5},
        {"SIGMA_MAX_RULES": 0},
        {"SIGMA_MAX_RULES": 513},
        {"SIGMA_MAX_RULE_BYTES": False},
        {"SIGMA_MAX_RULE_BYTES": 2.5},
        {"SIGMA_MAX_RULE_BYTES": 0},
        {"SIGMA_MAX_RULE_BYTES": 1_048_577},
        {"SIGMA_RULE_EXTENSIONS": ".json"},
        {"SIGMA_RULE_EXTENSIONS": ".yml,.py"},
        {"SIGMA_RULE_EXTENSIONS": ""},
        {"SIGMA_RULE_EXTENSIONS": ".yml\x00"},
        {"SIGMA_RULES_DIR": "../outside"},
        {"SIGMA_RULES_DIR": "rules\x00evil"},
        {"SIGMA_RULES_DIR": r"\\fileserver\share\rules"},
        {"SIGMA_RULES_DIR": "//fileserver/share/rules"},
        {"SIGMA_RULES_DIR": "C:relative_drive"},
        {"SIGMA_TRUSTED_ROOT": ""},
        {"SIGMA_TRUSTED_ROOT": "   "},
    ],
)
def test_day38_settings_rejects_malformed_sigma_inputs(bad_kwargs: dict[str, Any]) -> None:
    with pytest.raises((ValidationError, ValueError, SigmaConfigurationError)):
        Settings(_env_file=None, **bad_kwargs)


def test_day38_direct_sigma_config_validation_and_secret_safety(tmp_path: Path) -> None:
    trusted = tmp_path / "trusted"
    rules = trusted / "rules"
    outside = tmp_path / "outside"
    trusted.mkdir()
    rules.mkdir()
    outside.mkdir()

    # Outside trusted root fails on both Settings and SigmaConfig even when disabled
    with pytest.raises((ValidationError, SigmaPathSecurityError)):
        Settings(
            _env_file=None,
            SIGMA_DETECTION_ENABLED=False,
            SIGMA_TRUSTED_ROOT=str(trusted),
            SIGMA_RULES_DIR=str(outside),
        )

    with pytest.raises(SigmaConfigurationError):
        SigmaConfig(enabled="true", trusted_root=trusted, rules_dir=rules)  # type: ignore[arg-type]

    with pytest.raises(SigmaConfigurationError):
        SigmaConfig(max_rules=True, trusted_root=trusted, rules_dir=rules)  # type: ignore[arg-type]

    # Ensure POSTGRES_PASSWORD secret never leaks in Sigma errors
    with pytest.raises(ValidationError) as exc_info:
        Settings(
            _env_file=None,
            POSTGRES_PASSWORD="SuperSecretDay38Password!99",
            SIGMA_RULES_DIR="../bad",
        )
    assert "SuperSecretDay38Password!99" not in str(exc_info.value)


# ---------------------------------------------------------------------------
# 2. Path Traversal & Rule-Directory Security
# ---------------------------------------------------------------------------


def test_day38_path_security_blocks_traversal_outside_unc_drive_and_extensions(
    tmp_path: Path,
) -> None:
    trusted = tmp_path / "trusted"
    rules = trusted / "rules"
    outside = tmp_path / "outside"
    subdir = rules / "nested"
    trusted.mkdir()
    rules.mkdir()
    outside.mkdir()
    subdir.mkdir()

    valid_file = _write_rule(
        rules / "ok.yml",
        title="OK Rule",
        rule_id="10000000-0000-4000-8000-000000000001",
    )
    outside_file = _write_rule(
        outside / "escape.yml",
        title="Escape Rule",
        rule_id="10000000-0000-4000-8000-000000000002",
    )
    txt_file = rules / "notes.txt"
    txt_file.write_text("not a sigma rule", encoding="utf-8")

    # Happy path inside trusted root
    assert resolve_safe_rule_directory(rules, trusted_root=trusted) == rules.resolve()
    assert resolve_safe_rule_directory("rules", trusted_root=trusted) == rules.resolve()
    assert (
        resolve_safe_rule_file(valid_file, rules_dir=rules, trusted_root=trusted)
        == valid_file.resolve()
    )
    assert (
        resolve_safe_rule_file("ok.yml", rules_dir=rules, trusted_root=trusted)
        == valid_file.resolve()
    )

    # Reject directory traversal, outside absolute, UNC, drive-relative, cross-drive, wrong ext, dir-as-file, missing
    bad_dirs = [
        "../outside",
        "rules/../rules",
        str(outside),
        r"\\server\share\rules",
        "//server/share/rules",
        "C:rules",
        "Z:\\unlikely_cross_drive_escape\\rules",
        str(valid_file),  # file passed where directory expected
        str(rules / "missing_dir"),
    ]
    for bad_dir in bad_dirs:
        with pytest.raises(SigmaPathSecurityError):
            resolve_safe_rule_directory(bad_dir, trusted_root=trusted)

    bad_files = [
        "../escape.yml",
        "nested/../../outside/escape.yml",
        str(outside_file),
        r"\\server\share\rule.yml",
        "//server/share/rule.yml",
        "D:rule.yml",
        "Z:\\unlikely_cross_drive_escape\\rule.yml",
        "ok\x00.yml",
        str(txt_file),
        str(subdir),  # directory passed as rule file
        str(rules),  # rules_dir itself passed as rule file
        "does_not_exist.yml",
    ]
    for bad_file in bad_files:
        with pytest.raises(SigmaPathSecurityError):
            resolve_safe_rule_file(bad_file, rules_dir=rules, trusted_root=trusted)


def test_day38_symlink_escape_rejected_in_file_and_directory_loaders(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    trusted = tmp_path / "trusted"
    rules = trusted / "rules"
    outside = tmp_path / "outside"
    trusted.mkdir()
    rules.mkdir()
    outside.mkdir()

    outside_file = _write_rule(
        outside / "secret.yml",
        title="Outside Secret",
        rule_id="20000000-0000-4000-8000-000000000001",
    )
    _write_rule(
        rules / "safe.yml",
        title="Safe Rule",
        rule_id="20000000-0000-4000-8000-000000000002",
    )

    symlink_file = rules / "linked.yml"
    symlink_supported = False
    try:
        symlink_file.symlink_to(outside_file)
        symlink_supported = True
    except (OSError, NotImplementedError):
        symlink_supported = False

    if symlink_supported:
        with pytest.raises(SigmaPathSecurityError):
            resolve_safe_rule_file(symlink_file, rules_dir=rules, trusted_root=trusted)

        report = load_sigma_rules_from_directory(rules, trusted_root=trusted)
        assert [r.metadata.title for r in report.rules] == ["Safe Rule"]
        assert any(
            i.source_name == "linked.yml" and i.error_type == "symlink_disallowed"
            for i in report.issues
        )
    else:
        # Windows without SeCreateSymbolicLinkPrivilege: simulate symlink flag directly
        simulated_link = rules / "simulated_link.yml"
        simulated_link.write_text("title: Simulated\n", encoding="utf-8")
        orig_is_symlink = Path.is_symlink

        def _fake_is_symlink(self: Path) -> bool:
            if self.name == "simulated_link.yml":
                return True
            return orig_is_symlink(self)

        monkeypatch.setattr(Path, "is_symlink", _fake_is_symlink)

        with pytest.raises(SigmaPathSecurityError):
            resolve_safe_rule_file(simulated_link, rules_dir=rules, trusted_root=trusted)

        report = load_sigma_rules_from_directory(rules, trusted_root=trusted)
        assert [r.metadata.title for r in report.rules] == ["Safe Rule"]
        assert any(
            i.source_name == "simulated_link.yml" and i.error_type == "symlink_disallowed"
            for i in report.issues
        )


# ---------------------------------------------------------------------------
# 3. Controlled Rule Loading & Diagnostics
# ---------------------------------------------------------------------------


def test_day38_load_actual_nine_rule_baseline_and_single_file() -> None:
    report = load_sigma_rules_from_directory(
        DEFAULT_RULES_DIR,
        trusted_root=DEFAULT_TRUSTED_ROOT,
    )
    assert report.loaded_count >= 9
    assert report.issue_count == 0
    assert report.has_issues is False
    assert len(set(report.rule_ids)) == report.loaded_count

    single = load_sigma_rule_file(
        DEFAULT_RULES_DIR / "win_powershell_encoded_command.yml",
        rules_dir=DEFAULT_RULES_DIR,
        trusted_root=DEFAULT_TRUSTED_ROOT,
    )
    assert single.metadata.title == "Encoded PowerShell Command Execution"
    assert "T1059.001" in single.metadata.mitre_techniques


def test_day38_directory_loader_enforces_limits_duplicates_and_diagnostics(
    tmp_path: Path,
) -> None:
    trusted = tmp_path / "trusted"
    rules = trusted / "rules"
    trusted.mkdir()
    rules.mkdir()

    _write_rule(
        rules / "01_first.yml",
        title="First Valid",
        rule_id="30000000-0000-4000-8000-000000000001",
    )
    (rules / "01b_malformed.yml").write_text("title: [broken", encoding="utf-8")
    _write_rule(
        rules / "02_duplicate.yaml",
        title="Duplicate ID",
        rule_id="30000000-0000-4000-8000-000000000001",
    )
    _write_rule(
        rules / "03_second.yml",
        title="Second Valid",
        rule_id="30000000-0000-4000-8000-000000000002",
        needle="another-marker",
    )
    _write_rule(
        rules / "04_third.yml",
        title="Third Valid Surplus",
        rule_id="30000000-0000-4000-8000-000000000003",
    )
    (rules / "05_notes.txt").write_text("ignored text", encoding="utf-8")

    report = load_sigma_rules_from_directory(
        rules,
        trusted_root=trusted,
        max_rules=2,
        max_rule_bytes=4_096,
    )
    assert report.loaded_count == 2
    assert [r.metadata.title for r in report.rules] == ["First Valid", "Second Valid"]
    issue_map = {issue.source_name: issue.error_type for issue in report.issues}
    assert issue_map["01b_malformed.yml"] == "parse_error"
    assert issue_map["02_duplicate.yaml"] == "parse_error"
    assert issue_map["04_third.yml"] == "rule_limit_exceeded"
    assert issue_map["05_notes.txt"] == "unsupported_extension"

    # Byte-limit enforcement on both single-file and directory loaders
    with pytest.raises(SigmaParseError):
        load_sigma_rule_file(
            rules / "01_first.yml",
            rules_dir=rules,
            trusted_root=trusted,
            max_rule_bytes=40,
        )

    small_limit_report = load_sigma_rules_from_directory(
        rules,
        trusted_root=trusted,
        max_rule_bytes=40,
    )
    assert small_limit_report.loaded_count == 0
    assert any(i.error_type == "parse_error" for i in small_limit_report.issues)


# ---------------------------------------------------------------------------
# 4. Factory Boundary & Disabled-by-Default Ingestion Preservation
# ---------------------------------------------------------------------------


def test_day38_factory_disabled_by_default_does_not_load_rules_or_activate_hooks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[Path] = []

    def _spy_loader(*args: Any, **kwargs: Any) -> Any:
        calls.append(args[0])
        raise AssertionError("Disabled factory must never load Sigma rules")

    monkeypatch.setattr("app.detection.sigma_factory.load_sigma_rules_from_directory", _spy_loader)

    default_settings = Settings(_env_file=None)
    bundle = create_sigma_engine_bundle(default_settings)
    assert bundle.enabled is False
    assert bundle.load_report is None
    assert bundle.feature_extractor is None
    assert bundle.engine is None
    assert bundle.pipeline_service is None
    assert bundle.loaded_rule_count == 0
    assert bundle.issue_count == 0
    assert calls == []

    hook = resolve_runtime_detection_hook(default_settings)
    assert hook is None

    # Confirm HTTP & Kafka singletons remain strictly disabled by default (`detection_hook=None`)
    assert not hasattr(_default_normalization_service, "_detection_hook")
    assert not hasattr(NormalizationService(), "_detection_hook")
    assert KafkaIngestionBridge()._detection_hook is None
    assert KafkaIngestionBridge(detection_hook=hook)._detection_hook is None


def test_day38_factory_strict_policy_and_enabled_bundle(tmp_path: Path) -> None:
    trusted = tmp_path / "trusted"
    rules = trusted / "rules"
    trusted.mkdir()
    rules.mkdir()
    _write_rule(
        rules / "01_ok.yml",
        title="Valid Strict Rule",
        rule_id="40000000-0000-4000-8000-000000000001",
    )
    (rules / "02_bad.yml").write_text("title: [broken", encoding="utf-8")

    strict_settings = Settings(
        _env_file=None,
        SIGMA_DETECTION_ENABLED=True,
        SIGMA_TRUSTED_ROOT=str(trusted),
        SIGMA_RULES_DIR=str(rules),
        SIGMA_FAIL_ON_INVALID_RULES=True,
    )
    with pytest.raises(SigmaStrictLoadError) as exc_info:
        create_sigma_engine_bundle(strict_settings)
    assert exc_info.value.report.loaded_count == 1
    assert exc_info.value.report.issue_count == 1

    # Strict load on clean baseline succeeds with all curated rules
    enabled_settings = Settings(
        _env_file=None,
        SIGMA_DETECTION_ENABLED=True,
        SIGMA_FAIL_ON_INVALID_RULES=True,
    )
    bundle = create_sigma_engine_bundle(enabled_settings)
    assert bundle.enabled is True
    assert bundle.loaded_rule_count >= 9
    assert bundle.issue_count == 0
    assert bundle.engine is not None
    assert isinstance(bundle.pipeline_service, DetectionResultPipelineService)
    assert isinstance(
        resolve_runtime_detection_hook(enabled_settings),
        DetectionResultPipelineService,
    )

    # Strict loader helper rejects invalid config argument cleanly
    with pytest.raises(SigmaConfigurationError):
        load_sigma_rules_from_config({"enabled": True})  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# 5. Day 37 Metadata Contract Compatibility Through Day 38 Factory Hook
# ---------------------------------------------------------------------------


def test_day38_factory_hook_preserves_day37_metadata_and_persistence_contract() -> None:
    enabled_settings = Settings(
        _env_file=None,
        SIGMA_DETECTION_ENABLED=True,
        SIGMA_FAIL_ON_INVALID_RULES=True,
    )
    hook = resolve_runtime_detection_hook(enabled_settings)
    assert hook is not None

    norm_row = NormalizedEvent(
        id=801,
        raw_envelope_id=801,
        event_id="day38-ps-evt-001",
        ingestion_id=str(uuid4()),
        source_type="sysmon",
        sensor_id="day38-sensor-01",
        event_timestamp="2026-12-05T01:30:00Z",
        event_category="process",
        event_type="process.create",
        host="win-host-38",
        user_name="alice",
        process="powershell.exe",
        command_line="powershell.exe -NoP -EncodedCommand SQBFAFgAIAAoACkA",
        severity=3,
        event_metadata={
            "ingest_time": "2026-12-05T01:30:01Z",
            "process_path": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "parent_process": "cmd.exe",
            "source_fields": {
                "EventID": 1,
                "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                "CommandLine": "powershell.exe -NoP -EncodedCommand SQBFAFgAIAAoACkA",
            },
        },
        normalization_status=NormalizationStatusEnum.NORMALIZED.value,
    )

    session = InMemoryDetectionResultsSession()
    summary = asyncio.run(hook.process_normalized_event(session, norm_row))
    assert summary["status"] == "persisted"
    assert summary["created"] >= 1

    ps_record = next(
        rec
        for rec in session.detection_result_rows
        if "T1059.001" in (rec.mitre_techniques or [])
    )
    assert ps_record.detector_type == DetectorTypeEnum.RULE_SIGMA.value
    # Day 37 reconciled explanation_data vs rule_metadata separation
    assert ps_record.explanation_data is not None
    assert "rule_title" in ps_record.explanation_data
    assert "matched_fields" in ps_record.explanation_data
    assert "indicator_count" in ps_record.explanation_data
    assert ps_record.rule_metadata["rule_id"] == ps_record.detector_id
    assert ps_record.rule_metadata["rule_version"] == ps_record.detector_version
    assert ps_record.rule_metadata["rule_hash"].startswith("sha256:")
    assert "logsource" in ps_record.rule_metadata

    dto = to_detection_result_dto(ps_record)
    assert dto.explanation_data == ps_record.explanation_data
    assert dto.rule_metadata == ps_record.rule_metadata

    # Backward compatibility for legacy/non-Sigma record (`rule_metadata={}` -> DTO `None`)
    legacy_record = DetectionResultRecord(
        id=99,
        detection_id=str(uuid4()),
        normalized_event_row_id=801,
        source_event_id="day38-ps-evt-001",
        ingestion_id=norm_row.ingestion_id,
        source_event_ref=dict(ps_record.source_event_ref),
        event_timestamp="2026-12-05T01:30:00Z",
        detector_type=DetectorTypeEnum.ML_CLASSIFICATION.value,
        detector_id="ml_iforest_v1",
        detector_version="1.0.0",
        severity=3,
        confidence=0.82,
        matched_indicators=[],
        evidence=[],
        mitre_tactics=[],
        mitre_techniques=[],
        explanation="Legacy non-Sigma anomaly score.",
        explanation_data={"anomaly_score": 0.82},
        rule_metadata={},
        raw_score=0.82,
        feature_snapshot={"source": "sysmon"},
    )
    legacy_dto = to_detection_result_dto(legacy_record)
    assert legacy_dto.rule_metadata is None
