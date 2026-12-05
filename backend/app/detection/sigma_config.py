"""
AutoSOC - Typed Sigma Configuration & Path Security Controls (Day 38)

Provides:
- Immutable, strictly validated `SigmaConfig` domain configuration bridged from
  `app.core.config.Settings` without creating duplicate configuration sources.
- Canonical directory/file containment helpers (`resolve_safe_rule_directory`,
  `resolve_safe_rule_file`) blocking traversal (`..`), UNC/network shares,
  Windows cross-drive and drive-relative escapes, symlinks inside rule trees,
  unexpected file extensions, directory-vs-file confusion, and untrusted roots.
"""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path, PureWindowsPath
import re
from typing import Any, FrozenSet, Optional, Sequence, Tuple, Union

from app.events.validation import has_unsafe_control_chars

DEFAULT_TRUSTED_ROOT: Path = Path(__file__).resolve().parent
DEFAULT_RULES_DIR: Path = DEFAULT_TRUSTED_ROOT / "rules_sigma"
ALLOWED_SIGMA_RULE_EXTENSIONS: FrozenSet[str] = frozenset({".yml", ".yaml"})
DEFAULT_SIGMA_RULE_EXTENSIONS: Tuple[str, ...] = (".yml", ".yaml")
DEFAULT_SIGMA_MAX_RULES: int = 64
MAX_SIGMA_MAX_RULES: int = 512
DEFAULT_SIGMA_MAX_RULE_BYTES: int = 65_536
MAX_SIGMA_MAX_RULE_BYTES: int = 1_048_576

_WINDOWS_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")
_WINDOWS_DRIVE_RELATIVE_RE = re.compile(r"^[A-Za-z]:(?![\\/])")


class SigmaConfigurationError(ValueError):
    """Raised when Sigma configuration values are malformed, wrong type, or out of bounds."""


class SigmaPathSecurityError(SigmaConfigurationError):
    """Raised when a Sigma rule directory or file fails canonical containment checks."""


def _validate_strict_bool(value: object, field_name: str) -> bool:
    if not isinstance(value, bool):
        raise SigmaConfigurationError(f"{field_name} must be a boolean")
    return value


def _validate_strict_int(value: object, field_name: str, *, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise SigmaConfigurationError(f"{field_name} must be an integer")
    if value < minimum or value > maximum:
        raise SigmaConfigurationError(
            f"{field_name} must be within [{minimum}, {maximum}], got {value}"
        )
    return value


def normalize_sigma_rule_extensions(
    extensions: Union[str, Sequence[str], FrozenSet[str]],
) -> Tuple[str, ...]:
    """
    Parse and validate allowed Sigma rule extensions.
    Only `.yml` and `.yaml` (case-insensitive) are permitted.
    """
    if isinstance(extensions, str):
        if has_unsafe_control_chars(extensions):
            raise SigmaConfigurationError("SIGMA_RULE_EXTENSIONS must not contain control characters")
        raw_items = [item.strip() for item in extensions.split(",")]
    elif isinstance(extensions, (tuple, list, set, frozenset)):
        raw_items = []
        for item in extensions:
            if not isinstance(item, str):
                raise SigmaConfigurationError("SIGMA_RULE_EXTENSIONS entries must be strings")
            if has_unsafe_control_chars(item):
                raise SigmaConfigurationError(
                    "SIGMA_RULE_EXTENSIONS must not contain control characters"
                )
            raw_items.append(item.strip())
    else:
        raise SigmaConfigurationError(
            "SIGMA_RULE_EXTENSIONS must be a comma-separated string or sequence of extensions"
        )

    cleaned: list[str] = []
    for raw in raw_items:
        if not raw:
            continue
        ext = raw.lower()
        if ext not in ALLOWED_SIGMA_RULE_EXTENSIONS:
            raise SigmaConfigurationError(
                f"Unsupported Sigma rule extension {raw!r}; only .yml and .yaml are allowed"
            )
        if ext not in cleaned:
            cleaned.append(ext)

    if not cleaned:
        raise SigmaConfigurationError("SIGMA_RULE_EXTENSIONS must specify at least one extension")
    return tuple(cleaned)


def _coerce_safe_raw_path(raw_path: Union[str, os.PathLike[str]], label: str) -> str:
    if isinstance(raw_path, os.PathLike):
        raw = os.fspath(raw_path)
    elif isinstance(raw_path, str):
        raw = raw_path
    else:
        raise SigmaPathSecurityError(f"{label} must be a path string or Path object")

    if not isinstance(raw, str):
        raise SigmaPathSecurityError(f"{label} must coerce to a path string")
    if "\x00" in raw or has_unsafe_control_chars(raw):
        raise SigmaPathSecurityError(f"{label} contains unsafe control characters or NUL bytes")
    stripped = raw.strip()
    if not stripped:
        raise SigmaPathSecurityError(f"{label} must not be empty")
    if stripped.startswith("\\\\") or stripped.startswith("//"):
        raise SigmaPathSecurityError(f"{label} must not be a UNC or network share path")
    if _WINDOWS_DRIVE_RELATIVE_RE.match(stripped):
        raise SigmaPathSecurityError(f"{label} must not use a drive-relative Windows path")
    if os.name != "nt" and _WINDOWS_DRIVE_PREFIX_RE.match(stripped):
        raise SigmaPathSecurityError(f"{label} must not use a Windows drive path on this host")

    segments = [seg for seg in re.split(r"[\\/]+", stripped) if seg]
    if ".." in segments:
        raise SigmaPathSecurityError(f"{label} must not contain '..' traversal segments")
    return stripped


def _reject_symlink_chain(base_resolved: Path, lexical_target: Path, label: str) -> None:
    """
    Verify no directory or file at or below `base_resolved` is a symlink.
    Walks upward from `lexical_target` until reaching `base_resolved` so OS-level
    ancestor symlinks (e.g., `/var -> /private/var`) do not cause false positives,
    while matching Windows drive-casing variants cleanly.
    """
    if lexical_target.is_symlink():
        raise SigmaPathSecurityError(f"{label} must not be a symbolic link")

    base_norm = os.path.normcase(str(base_resolved))
    curr = lexical_target
    while True:
        curr_norm = os.path.normcase(os.path.abspath(str(curr)))
        if curr_norm == base_norm:
            break
        if curr.is_symlink():
            raise SigmaPathSecurityError(f"{label} traverses a symbolic link inside trusted root")
        parent = curr.parent
        if parent == curr:
            break
        curr = parent


def _assert_contained(resolved_target: Path, resolved_base: Path, label: str) -> None:
    win_target_drive = PureWindowsPath(str(resolved_target)).drive.lower()
    win_base_drive = PureWindowsPath(str(resolved_base)).drive.lower()
    if win_target_drive != win_base_drive:
        raise SigmaPathSecurityError(f"{label} resolves to a different drive than trusted root")

    try:
        common = os.path.commonpath([str(resolved_base), str(resolved_target)])
    except ValueError as exc:
        raise SigmaPathSecurityError(f"{label} resolves outside trusted boundary") from exc

    if common != str(resolved_base) or not resolved_target.is_relative_to(resolved_base):
        raise SigmaPathSecurityError(f"{label} resolves outside trusted boundary")


def resolve_trusted_root(trusted_root: Optional[Union[str, os.PathLike[str]]] = None) -> Path:
    """Validate and resolve the trusted root directory under which Sigma rules may reside."""
    if trusted_root is None:
        resolved = DEFAULT_TRUSTED_ROOT
    else:
        raw = _coerce_safe_raw_path(trusted_root, "SIGMA_TRUSTED_ROOT")
        candidate = Path(raw)
        if candidate.is_symlink():
            raise SigmaPathSecurityError("SIGMA_TRUSTED_ROOT must not be a symbolic link")
        try:
            resolved = candidate.resolve(strict=True)
        except OSError as exc:
            raise SigmaPathSecurityError("SIGMA_TRUSTED_ROOT does not exist") from exc

    if not resolved.exists() or not resolved.is_dir():
        raise SigmaPathSecurityError("SIGMA_TRUSTED_ROOT must reference an existing directory")
    if resolved.is_symlink():
        raise SigmaPathSecurityError("SIGMA_TRUSTED_ROOT must not be a symbolic link")
    return resolved


def resolve_safe_rule_directory(
    directory: Optional[Union[str, os.PathLike[str]]],
    *,
    trusted_root: Optional[Union[str, os.PathLike[str]]] = None,
) -> Path:
    """
    Canonicalize and validate a Sigma rule directory strictly within `trusted_root`.
    Blocks traversal (`..`), UNC/drive escapes, symlinks, missing directories, and files.
    """
    safe_root = resolve_trusted_root(trusted_root)
    if directory is None:
        lexical_dir = safe_root / "rules_sigma"
    else:
        raw = _coerce_safe_raw_path(directory, "SIGMA_RULES_DIR")
        candidate = Path(raw)
        lexical_dir = candidate if candidate.is_absolute() else (safe_root / candidate)

    _reject_symlink_chain(safe_root, lexical_dir, "SIGMA_RULES_DIR")
    try:
        resolved_dir = lexical_dir.resolve(strict=True)
    except OSError as exc:
        raise SigmaPathSecurityError("Sigma rule directory does not exist") from exc

    _assert_contained(resolved_dir, safe_root, "SIGMA_RULES_DIR")
    if not resolved_dir.is_dir():
        raise SigmaPathSecurityError("SIGMA_RULES_DIR must reference a directory")
    return resolved_dir


def resolve_safe_rule_file(
    file_path: Union[str, os.PathLike[str]],
    *,
    rules_dir: Union[str, os.PathLike[str]],
    trusted_root: Optional[Union[str, os.PathLike[str]]] = None,
    allowed_extensions: Union[str, Sequence[str], FrozenSet[str]] = DEFAULT_SIGMA_RULE_EXTENSIONS,
) -> Path:
    """
    Canonicalize and validate a single Sigma rule file within `rules_dir` (and `trusted_root`).
    Blocks traversal, UNC/drive escapes, symlinks, non-YAML files, directories, and missing files.
    """
    safe_rules_dir = resolve_safe_rule_directory(rules_dir, trusted_root=trusted_root)
    allowed_exts = normalize_sigma_rule_extensions(allowed_extensions)

    raw = _coerce_safe_raw_path(file_path, "Sigma rule file path")
    candidate = Path(raw)
    lexical_file = candidate if candidate.is_absolute() else (safe_rules_dir / candidate)

    _reject_symlink_chain(safe_rules_dir, lexical_file, "Sigma rule file")
    try:
        resolved_file = lexical_file.resolve(strict=True)
    except OSError as exc:
        raise SigmaPathSecurityError("Sigma rule file does not exist") from exc

    _assert_contained(resolved_file, safe_rules_dir, "Sigma rule file")
    if resolved_file == safe_rules_dir or resolved_file.is_dir() or not resolved_file.is_file():
        raise SigmaPathSecurityError("Sigma rule target must be a regular file inside rules directory")
    if resolved_file.suffix.lower() not in allowed_exts:
        raise SigmaPathSecurityError(
            f"Unsupported Sigma rule file extension {resolved_file.suffix!r}"
        )
    return resolved_file


@dataclass(frozen=True)
class SigmaConfig:
    """Immutable, validated Sigma engine & loader policy derived from application settings."""

    enabled: bool = False
    trusted_root: Path = DEFAULT_TRUSTED_ROOT
    rules_dir: Path = DEFAULT_RULES_DIR
    allowed_extensions: Tuple[str, ...] = DEFAULT_SIGMA_RULE_EXTENSIONS
    max_rules: int = DEFAULT_SIGMA_MAX_RULES
    max_rule_bytes: int = DEFAULT_SIGMA_MAX_RULE_BYTES
    fail_on_invalid_rules: bool = False

    def __post_init__(self) -> None:
        enabled = _validate_strict_bool(self.enabled, "SIGMA_DETECTION_ENABLED")
        fail_on_invalid = _validate_strict_bool(
            self.fail_on_invalid_rules,
            "SIGMA_FAIL_ON_INVALID_RULES",
        )
        max_rules = _validate_strict_int(
            self.max_rules,
            "SIGMA_MAX_RULES",
            minimum=1,
            maximum=MAX_SIGMA_MAX_RULES,
        )
        max_rule_bytes = _validate_strict_int(
            self.max_rule_bytes,
            "SIGMA_MAX_RULE_BYTES",
            minimum=1,
            maximum=MAX_SIGMA_MAX_RULE_BYTES,
        )
        extensions = normalize_sigma_rule_extensions(self.allowed_extensions)
        safe_root = resolve_trusted_root(self.trusted_root)
        safe_rules_dir = resolve_safe_rule_directory(self.rules_dir, trusted_root=safe_root)

        object.__setattr__(self, "enabled", enabled)
        object.__setattr__(self, "fail_on_invalid_rules", fail_on_invalid)
        object.__setattr__(self, "max_rules", max_rules)
        object.__setattr__(self, "max_rule_bytes", max_rule_bytes)
        object.__setattr__(self, "allowed_extensions", extensions)
        object.__setattr__(self, "trusted_root", safe_root)
        object.__setattr__(self, "rules_dir", safe_rules_dir)

    @classmethod
    def from_settings(cls, settings_obj: Optional[Any] = None) -> "SigmaConfig":
        """Build a validated `SigmaConfig` from the canonical `app.core.config.Settings` object."""
        if settings_obj is None:
            from app.core.config import settings as global_settings

            cfg = global_settings
        else:
            cfg = settings_obj

        trusted_root_raw = getattr(cfg, "SIGMA_TRUSTED_ROOT", None)
        rules_dir_raw = getattr(cfg, "SIGMA_RULES_DIR", None)
        safe_root = resolve_trusted_root(trusted_root_raw)
        safe_rules_dir = resolve_safe_rule_directory(rules_dir_raw, trusted_root=safe_root)

        return cls(
            enabled=getattr(cfg, "SIGMA_DETECTION_ENABLED", False),
            trusted_root=safe_root,
            rules_dir=safe_rules_dir,
            allowed_extensions=getattr(
                cfg,
                "SIGMA_RULE_EXTENSIONS",
                ",".join(DEFAULT_SIGMA_RULE_EXTENSIONS),
            ),
            max_rules=getattr(cfg, "SIGMA_MAX_RULES", DEFAULT_SIGMA_MAX_RULES),
            max_rule_bytes=getattr(cfg, "SIGMA_MAX_RULE_BYTES", DEFAULT_SIGMA_MAX_RULE_BYTES),
            fail_on_invalid_rules=getattr(cfg, "SIGMA_FAIL_ON_INVALID_RULES", False),
        )
