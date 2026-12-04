"""
AutoSOC - Security Event Ingestion Envelope Validation Component

Validates incoming IngestionEnvelope payloads against the Day 5 schemas and
docs/security/security-data-contract.md (Stage 1 & Stage 4 rules).
Produces structured, sanitized validation results without executing parsing,
normalization, detection, or database persistence.
"""

from datetime import datetime, timezone, timedelta
from enum import Enum
import hashlib
import ipaddress
import json
import math
import re
from typing import Any, Dict, List, Optional, Protocol, Set, Tuple, runtime_checkable
import uuid

from app.events.protocols import EventValidatorProtocol
from app.events.schemas import (
    BaseModel,
    EventCategoryEnum,
    EventMetadata,
    Field,
    IngestionEnvelope,
    ProtocolEnum,
    SourceTypeEnum,
)

MAX_RAW_PAYLOAD_BYTES = 65_536  # 64 KiB per security-event-model.md §4.17
MAX_SENSOR_ID_LENGTH = 255
MAX_JSON_NESTING_DEPTH = 32
DEFAULT_FUTURE_SKEW_SECONDS = 300  # 5 minutes per security-data-contract.md §4B
DEFAULT_STALE_DAYS = 30
MAX_METADATA_BYTES = 16_384
MAX_METADATA_DEPTH = 6
MAX_METADATA_NODES = 8_192
MAX_JSON_NODES = 32_768
MAX_METADATA_LIST_ITEMS = 32
MAX_METADATA_TAG_LENGTH = 64
MAX_METADATA_HASHES = 16
MAX_METADATA_KEY_LENGTH = 128
_ALLOWED_ENVELOPE_KEYS = frozenset(
    {
        "ingestion_id",
        "source_type",
        "sensor_id",
        "ingest_time",
        "raw_hash",
        "raw_payload",
        "metadata",
    }
)

_SHA256_PATTERN = re.compile(r"^sha256:[0-9a-f]{64}$")
_UUID_V4_CANONICAL_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-4[0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$"
)
_FILE_HASH_PREFIX_RE = re.compile(r"^(?:sha256|sha1|md5|sha512):[0-9a-f]{8,128}$", re.IGNORECASE)
ALLOWED_CATEGORIES_BY_SOURCE: Dict[str, Set[str]] = {
    "suricata": {"network", "file", "alert", "unknown"},
    "zeek": {"network", "file", "alert", "unknown"},
    "sysmon": {"process", "network", "file", "registry", "unknown"},
    "auth": {"auth", "network", "unknown"},
    "windows_event_log": {"auth", "unknown"},
}
_ALLOWED_CATEGORIES_BY_SOURCE = ALLOWED_CATEGORIES_BY_SOURCE
_UNSAFE_CONTROL_CHAR_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]"
)
_UNSAFE_MULTILINE_CONTROL_CHAR_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]"
)


def has_unsafe_control_chars(value: str, *, allow_multiline_tabs: bool = False) -> bool:
    """Return True when value contains ASCII/C1 control, zero-width, or Bidi override characters."""
    pattern = _UNSAFE_MULTILINE_CONTROL_CHAR_RE if allow_multiline_tabs else _UNSAFE_CONTROL_CHAR_RE
    return bool(pattern.search(value))


def normalize_lookup_id(value: Any, *, max_length: int = 64) -> Optional[str]:
    """
    Validate and normalize an untrusted path/lookup identifier before database access.
    Returns None for non-strings, empty strings, whitespace/control chars, or oversized IDs.
    Canonical UUID v4 strings are normalized to lowercase.
    """
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    if (
        not cleaned
        or len(value) > max_length
        or has_unsafe_control_chars(value)
        or any(ch.isspace() for ch in cleaned)
    ):
        return None
    if _UUID_V4_CANONICAL_RE.fullmatch(cleaned):
        return cleaned.lower()
    return cleaned


_DEDICATED_METADATA_FIELD_KEYS = frozenset(
    {
        "ingest_time",
        "pipeline_version",
        "raw_hash",
        "raw_truncated",
        "possible_duplicate",
        "timestamp_future",
        "timestamp_stale",
        "is_internal_src",
        "is_internal_dst",
        "mitre_techniques",
        "tags",
        "sensor_id",
        "correlation_id",
        "alert_id",
        "parent_process",
        "process_path",
        "user_domain",
        "source_event_id",
        "source_severity",
        "pid",
        "parent_pid",
        "hashes",
    }
)


def _inspect_metadata_structure(
    metadata: Dict[str, Any],
) -> Tuple[Optional[Tuple[str, str]], List[Tuple[str, str]]]:
    """
    Iteratively inspect metadata nesting depth, keys, finite floats, and nested
    NUL/control characters without recursion.
    Returns `(fatal_structural_error, non_fatal_nested_issues)`:
      - `fatal_structural_error`: `(field, message)` when depth exceeds
        `MAX_METADATA_DEPTH` or non-finite floats appear (must short-circuit
        before `json.dumps` to prevent RecursionError/crash).
      - `non_fatal_nested_issues`: key/string violations outside dedicated
        reserved-field validators so Day 18/19 per-field errors still collect.
    """
    subobj_keys = ("geo", "threat_intel", "source_fields")
    nested_issues: List[Tuple[str, str]] = []
    seen_nested: Set[Tuple[str, str]] = set()
    stack: List[Tuple[Any, int, Optional[str]]] = [(metadata, 0, None)]
    nodes_visited = 0

    def _record_nested(field_name: str, msg: str) -> None:
        item = (field_name, msg)
        if item not in seen_nested:
            seen_nested.add(item)
            nested_issues.append(item)

    while stack:
        current, depth, top_key = stack.pop()
        nodes_visited += 1
        target_field = f"metadata.{top_key}" if top_key in subobj_keys else "metadata"
        if nodes_visited > MAX_METADATA_NODES:
            return (
                target_field,
                f"metadata exceeds maximum element count of {MAX_METADATA_NODES}",
            ), nested_issues
        if depth > MAX_METADATA_DEPTH:
            msg = (
                f"metadata.{top_key} exceeds maximum nesting depth of {MAX_METADATA_DEPTH}"
                if top_key in subobj_keys
                else f"metadata exceeds maximum nesting depth of {MAX_METADATA_DEPTH}"
            )
            return (target_field, msg), nested_issues

        skip_dedicated = depth >= 1 and top_key in _DEDICATED_METADATA_FIELD_KEYS

        if isinstance(current, dict):
            if len(current) > MAX_METADATA_NODES or nodes_visited + len(current) > MAX_METADATA_NODES:
                return (
                    target_field,
                    f"metadata exceeds maximum element count of {MAX_METADATA_NODES}",
                ), nested_issues
            next_depth = depth + 1
            for k, v in current.items():
                if not skip_dedicated and (
                    not isinstance(k, str)
                    or not k.strip()
                    or len(k) > MAX_METADATA_KEY_LENGTH
                    or has_unsafe_control_chars(k)
                ):
                    if isinstance(k, str) and "\x00" in k:
                        _record_nested(target_field, f"{target_field} keys must not contain NUL bytes")
                    else:
                        _record_nested(
                            target_field,
                            "metadata contains invalid, empty, control-char, or oversized key",
                        )
                child_top = k if depth == 0 else top_key
                stack.append((v, next_depth, child_top))
        elif isinstance(current, (list, tuple)):
            if len(current) > MAX_METADATA_NODES or nodes_visited + len(current) > MAX_METADATA_NODES:
                return (
                    target_field,
                    f"metadata exceeds maximum element count of {MAX_METADATA_NODES}",
                ), nested_issues
            next_depth = depth + 1
            for item in current:
                stack.append((item, next_depth, top_key))
        elif isinstance(current, float) and not math.isfinite(current):
            return ("metadata", "metadata must not contain NaN or Infinity values"), nested_issues
        elif isinstance(current, str) and not skip_dedicated:
            if "\x00" in current or has_unsafe_control_chars(current, allow_multiline_tabs=True):
                _record_nested(
                    target_field,
                    f"{target_field} string values must not contain NUL or unsafe control characters",
                )
    return None, nested_issues

# Source types that have defined canonical ingestion formats vs. unsupported
UNSUPPORTED_SOURCE_TYPES: Set[SourceTypeEnum] = {SourceTypeEnum.CUSTOM}


class IngestionDisposition(str, Enum):
    """Deterministic acceptance outcome for an incoming ingestion envelope."""
    ACCEPTED = "accepted"
    ACCEPTED_WITH_WARNINGS = "accepted_with_warnings"
    REJECTED = "rejected"
    UNSUPPORTED = "unsupported"


class ValidationErrorCategory(str, Enum):
    """Structured error/warning categories for ingestion validation."""
    MISSING_REQUIRED_FIELD = "missing_required_field"
    INVALID_SCHEMA_TYPE = "invalid_schema_type"
    INVALID_IDENTIFIER = "invalid_identifier"
    INVALID_TIMESTAMP = "invalid_timestamp"
    UNSUPPORTED_SOURCE_TYPE = "unsupported_source_type"
    MALFORMED_PAYLOAD = "malformed_payload"
    HASH_MISMATCH = "hash_mismatch"
    INVALID_METADATA = "invalid_metadata"
    DUPLICATE_EVENT = "duplicate_event"
    PAYLOAD_TRUNCATED = "payload_truncated"


class ValidationIssue(BaseModel):
    """Sanitized validation error or warning entry (never embeds raw payload)."""
    category: ValidationErrorCategory = Field(description="Structured issue category")
    field: str = Field(description="Envelope or metadata field associated with the issue")
    message: str = Field(description="Sanitized human-readable diagnostic message")
    severity: str = Field(default="error", description="'error' or 'warning'")


class IngestionValidationResult(BaseModel):
    """Structured outcome returned by the ingestion envelope validator."""
    valid: bool = Field(description="True if accepted or accepted_with_warnings; False otherwise")
    disposition: IngestionDisposition = Field(description="Deterministic disposition")
    envelope: Optional[IngestionEnvelope] = Field(default=None, description="Validated IngestionEnvelope when valid")
    ingestion_id: Optional[str] = Field(default=None, description="Sanitized ingestion_id if valid UUID v4")
    raw_hash: Optional[str] = Field(default=None, description="Validated sha256 digest if well-formed")
    is_duplicate: bool = Field(default=False, description="True if duplicate raw_hash or ingestion_id was observed")
    duplicate_type: Optional[str] = Field(default=None, description="'raw_hash', 'ingestion_id', or None")
    raw_truncated: bool = Field(default=False, description="True if raw_payload exceeded 64 KiB limit")
    errors: List[ValidationIssue] = Field(default_factory=list, description="Blocking validation errors")
    warnings: List[ValidationIssue] = Field(default_factory=list, description="Non-blocking validation warnings")


@runtime_checkable
class DuplicateTrackerProtocol(Protocol):
    """Interface for tracking seen raw_hash and ingestion_id values (e.g. Redis in Phase 2)."""

    async def check_and_record(
        self, ingestion_id: str, raw_hash: str
    ) -> Tuple[bool, Optional[str]]:
        """
        Checks if ingestion_id or raw_hash was previously seen and records new entries.
        Returns: (is_duplicate: bool, duplicate_type: Optional[str])
        """
        ...


class InMemoryDuplicateTracker:
    """
    Deterministic in-memory duplicate tracker for contract testing and local verification.
    Follows docs/security/security-data-contract.md §7: duplicates are flagged, never dropped.
    """

    def __init__(self) -> None:
        self._seen_ingestion_ids: Set[str] = set()
        self._seen_raw_hashes: Set[str] = set()

    async def check_and_record(
        self, ingestion_id: str, raw_hash: str
    ) -> Tuple[bool, Optional[str]]:
        if ingestion_id in self._seen_ingestion_ids:
            self._seen_raw_hashes.add(raw_hash)
            return True, "ingestion_id"

        if raw_hash in self._seen_raw_hashes:
            self._seen_ingestion_ids.add(ingestion_id)
            return True, "raw_hash"

        self._seen_ingestion_ids.add(ingestion_id)
        self._seen_raw_hashes.add(raw_hash)
        return False, None


def compute_raw_hash(raw_payload: str) -> str:
    """Compute canonical sha256:<hex> digest of raw_payload UTF-8 bytes."""
    digest = hashlib.sha256(raw_payload.encode("utf-8")).hexdigest()
    return f"sha256:{digest}"


def truncate_utf8_bytes(
    value: str, max_bytes: int = MAX_RAW_PAYLOAD_BYTES
) -> Tuple[str, bool]:
    """
    Truncate `value` so its UTF-8 byte length is at most `max_bytes`,
    never splitting a multi-byte character or producing invalid UTF-8 / surrogates.
    Returns `(resulting_str, was_truncated)`.
    """
    if max_bytes <= 0:
        return "", bool(value)
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError:
        encoded = value.encode("utf-8", errors="ignore")
        if len(encoded) <= max_bytes:
            return encoded.decode("utf-8"), False
        return encoded[:max_bytes].decode("utf-8", errors="ignore"), True
    if len(encoded) <= max_bytes:
        return value, False
    truncated = encoded[:max_bytes].decode("utf-8", errors="ignore")
    return truncated, True


def _is_valid_uuid_v4(value: Any) -> bool:
    """Return True if value is a canonical 36-char hyphenated RFC 4122 UUID v4."""
    if not isinstance(value, str) or not _UUID_V4_CANONICAL_RE.fullmatch(value):
        return False
    try:
        parsed = uuid.UUID(value)
    except (ValueError, AttributeError):
        return False
    return parsed.version == 4 and parsed.variant == uuid.RFC_4122


def _parse_iso8601_utc(value: Any) -> Optional[datetime]:
    """Parse an explicit UTC ISO 8601 timestamp string, returning None if invalid or non-UTC."""
    if not isinstance(value, str) or not value.strip():
        return None
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    elif not (normalized.endswith("+00:00") or normalized.endswith("-00:00")):
        return None
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if dt.tzinfo is None or dt.utcoffset() != timedelta(0):
        return None
    return dt


def _reject_json_constant(token: str) -> None:
    """Reject non-standard RFC 8259 JSON constants (NaN, Infinity, -Infinity)."""
    raise ValueError(f"Non-standard JSON constant {token!r} is not allowed")


def _inspect_json_object(
    value: Any,
    *,
    max_depth: int = MAX_JSON_NESTING_DEPTH,
    max_nodes: int = MAX_JSON_NODES,
) -> Tuple[bool, Optional[str]]:
    """
    Iteratively inspect a decoded JSON structure without Python recursion.
    Returns `(has_nul_byte, structural_error_code)` where `structural_error_code`
    is `None`, `'excessive_depth'`, or `'excessive_complexity'`.
    """
    stack: List[Tuple[Any, int]] = [(value, 0)]
    nodes_visited = 0
    while stack:
        current, depth = stack.pop()
        nodes_visited += 1
        if nodes_visited > max_nodes:
            return False, "excessive_complexity"
        if isinstance(current, str):
            if "\x00" in current:
                return True, None
        elif isinstance(current, dict):
            next_depth = depth + 1
            if next_depth > max_depth:
                return False, "excessive_depth"
            if len(current) > max_nodes or nodes_visited + len(current) > max_nodes:
                return False, "excessive_complexity"
            for key, item in current.items():
                if isinstance(key, str) and "\x00" in key:
                    return True, None
                stack.append((item, next_depth))
        elif isinstance(current, list):
            next_depth = depth + 1
            if next_depth > max_depth:
                return False, "excessive_depth"
            if len(current) > max_nodes or nodes_visited + len(current) > max_nodes:
                return False, "excessive_complexity"
            for item in current:
                stack.append((item, next_depth))
    return False, None


def parse_bounded_json_dict(
    raw_text: str,
    *,
    max_depth: int = MAX_JSON_NESTING_DEPTH,
    max_nodes: int = MAX_JSON_NODES,
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """
    Parse a JSON object bounded against non-standard constants, NUL bytes,
    pathological container nesting (`RecursionError` / `max_depth`), and excessive
    node counts (`max_nodes`).
    Returns `(parsed_dict, error_code)` where `error_code` is one of:
    `'malformed_json'`, `'not_object'`, `'excessive_depth'`,
    `'excessive_complexity'`, or `'nul_byte'`.
    """
    try:
        parsed = json.loads(raw_text, parse_constant=_reject_json_constant)
    except RecursionError:
        return None, "excessive_depth"
    except (json.JSONDecodeError, ValueError):
        return None, "malformed_json"

    if not isinstance(parsed, dict):
        return None, "not_object"

    has_nul, struct_err = _inspect_json_object(
        parsed, max_depth=max_depth, max_nodes=max_nodes
    )
    if struct_err is not None:
        return None, struct_err
    if has_nul:
        return None, "nul_byte"
    return parsed, None


def _check_payload_structure(
    source_type: SourceTypeEnum, raw_payload: str
) -> Optional[ValidationIssue]:
    """
    Lightweight structural sanity check per source_type without parsing fields.
    Never includes raw_payload content in the returned message.
    """
    if "\x00" in raw_payload:
        return ValidationIssue(
            category=ValidationErrorCategory.MALFORMED_PAYLOAD,
            field="raw_payload",
            message="raw_payload must not contain NUL bytes",
            severity="error",
        )
    stripped = raw_payload.strip()
    if source_type == SourceTypeEnum.SURICATA:
        _, json_err = parse_bounded_json_dict(stripped)
        if json_err == "malformed_json":
            return ValidationIssue(
                category=ValidationErrorCategory.MALFORMED_PAYLOAD,
                field="raw_payload",
                message="raw_payload for source_type 'suricata' must be valid JSON",
                severity="error",
            )
        if json_err == "not_object":
            return ValidationIssue(
                category=ValidationErrorCategory.MALFORMED_PAYLOAD,
                field="raw_payload",
                message="raw_payload for source_type 'suricata' must be a JSON object",
                severity="error",
            )
        if json_err == "excessive_depth":
            return ValidationIssue(
                category=ValidationErrorCategory.MALFORMED_PAYLOAD,
                field="raw_payload",
                message="raw_payload JSON for source_type 'suricata' exceeds maximum nesting depth",
                severity="error",
            )
        if json_err == "excessive_complexity":
            return ValidationIssue(
                category=ValidationErrorCategory.MALFORMED_PAYLOAD,
                field="raw_payload",
                message="raw_payload JSON for source_type 'suricata' exceeds maximum node count",
                severity="error",
            )
        if json_err == "nul_byte":
            return ValidationIssue(
                category=ValidationErrorCategory.MALFORMED_PAYLOAD,
                field="raw_payload",
                message="raw_payload JSON for source_type 'suricata' must not contain NUL bytes",
                severity="error",
            )
    elif source_type in (SourceTypeEnum.SYSMON, SourceTypeEnum.WINDOWS_EVENT_LOG):
        if not (stripped.startswith("<") and stripped.endswith(">")):
            return ValidationIssue(
                category=ValidationErrorCategory.MALFORMED_PAYLOAD,
                field="raw_payload",
                message=f"raw_payload for source_type '{source_type.value}' must be XML-formatted",
                severity="error",
            )
        if has_unsafe_control_chars(raw_payload, allow_multiline_tabs=True):
            return ValidationIssue(
                category=ValidationErrorCategory.MALFORMED_PAYLOAD,
                field="raw_payload",
                message=f"raw_payload for source_type '{source_type.value}' contains disallowed control characters",
                severity="error",
            )
    elif source_type == SourceTypeEnum.ZEEK:
        if stripped.startswith("{"):
            _, json_err = parse_bounded_json_dict(stripped)
            if json_err == "malformed_json":
                return ValidationIssue(
                    category=ValidationErrorCategory.MALFORMED_PAYLOAD,
                    field="raw_payload",
                    message="raw_payload JSON for source_type 'zeek' is malformed",
                    severity="error",
                )
            if json_err == "not_object":
                return ValidationIssue(
                    category=ValidationErrorCategory.MALFORMED_PAYLOAD,
                    field="raw_payload",
                    message="raw_payload JSON for source_type 'zeek' must be a JSON object",
                    severity="error",
                )
            if json_err == "excessive_depth":
                return ValidationIssue(
                    category=ValidationErrorCategory.MALFORMED_PAYLOAD,
                    field="raw_payload",
                    message="raw_payload JSON for source_type 'zeek' exceeds maximum nesting depth",
                    severity="error",
                )
            if json_err == "excessive_complexity":
                return ValidationIssue(
                    category=ValidationErrorCategory.MALFORMED_PAYLOAD,
                    field="raw_payload",
                    message="raw_payload JSON for source_type 'zeek' exceeds maximum node count",
                    severity="error",
                )
            if json_err == "nul_byte":
                return ValidationIssue(
                    category=ValidationErrorCategory.MALFORMED_PAYLOAD,
                    field="raw_payload",
                    message="raw_payload JSON for source_type 'zeek' must not contain NUL bytes",
                    severity="error",
                )
        elif has_unsafe_control_chars(raw_payload, allow_multiline_tabs=True):
            return ValidationIssue(
                category=ValidationErrorCategory.MALFORMED_PAYLOAD,
                field="raw_payload",
                message="raw_payload TSV for source_type 'zeek' contains disallowed control characters",
                severity="error",
            )
    elif source_type == SourceTypeEnum.AUTH:
        if "\n" in stripped or "\r" in stripped or has_unsafe_control_chars(stripped):
            return ValidationIssue(
                category=ValidationErrorCategory.MALFORMED_PAYLOAD,
                field="raw_payload",
                message="raw_payload for source_type 'auth' must be a sanitized single-line syslog record",
                severity="error",
            )
    return None


def validate_event_metadata(
    metadata: Any,
    *,
    expected_raw_hash: Optional[str] = None,
    require_provenance_keys: bool = True,
) -> List[ValidationIssue]:
    """
    Validate EventMetadata structure and reserved field constraints without leaking values.
    """
    issues: List[ValidationIssue] = []
    if not isinstance(metadata, dict):
        issues.append(
            ValidationIssue(
                category=ValidationErrorCategory.INVALID_METADATA,
                field="metadata",
                message="metadata must be a JSON object",
                severity="error",
            )
        )
        return issues

    fatal_struct_err, nested_content_issues = _inspect_metadata_structure(metadata)
    if fatal_struct_err is not None:
        err_field, err_msg = fatal_struct_err
        issues.append(
            ValidationIssue(
                category=ValidationErrorCategory.INVALID_METADATA,
                field=err_field,
                message=err_msg,
                severity="error",
            )
        )
        return issues

    try:
        encoded_len = len(
            json.dumps(metadata, ensure_ascii=False, allow_nan=False).encode("utf-8")
        )
    except (TypeError, ValueError, RecursionError):
        issues.append(
            ValidationIssue(
                category=ValidationErrorCategory.INVALID_METADATA,
                field="metadata",
                message="metadata must be JSON-serializable",
                severity="error",
            )
        )
        return issues

    if encoded_len > MAX_METADATA_BYTES:
        issues.append(
            ValidationIssue(
                category=ValidationErrorCategory.INVALID_METADATA,
                field="metadata",
                message=f"metadata must not exceed {MAX_METADATA_BYTES} serialized bytes",
                severity="error",
            )
        )
        return issues

    for nested_field, nested_msg in nested_content_issues:
        issues.append(
            ValidationIssue(
                category=ValidationErrorCategory.INVALID_METADATA,
                field=nested_field,
                message=nested_msg,
                severity="error",
            )
        )

    required_meta = ("ingest_time", "pipeline_version", "raw_hash")
    if require_provenance_keys:
        for key in required_meta:
            val = metadata.get(key)
            if val is None or (isinstance(val, str) and not val.strip()):
                issues.append(
                    ValidationIssue(
                        category=ValidationErrorCategory.INVALID_METADATA,
                        field=f"metadata.{key}",
                        message=f"Required metadata field '{key}' is missing or empty",
                        severity="error",
                    )
                )

    if "ingest_time" in metadata and metadata["ingest_time"] is not None:
        if _parse_iso8601_utc(metadata["ingest_time"]) is None:
            issues.append(
                ValidationIssue(
                    category=ValidationErrorCategory.INVALID_TIMESTAMP,
                    field="metadata.ingest_time",
                    message="metadata.ingest_time must be a valid ISO 8601 UTC timestamp",
                    severity="error",
                )
            )

    if "raw_hash" in metadata and metadata["raw_hash"] is not None:
        raw_hash = metadata["raw_hash"]
        if not isinstance(raw_hash, str) or not _SHA256_PATTERN.match(raw_hash):
            issues.append(
                ValidationIssue(
                    category=ValidationErrorCategory.INVALID_IDENTIFIER,
                    field="metadata.raw_hash",
                    message="metadata.raw_hash must match 'sha256:<64-lowercase-hex>'",
                    severity="error",
                )
            )
        elif expected_raw_hash is not None and raw_hash != expected_raw_hash:
            issues.append(
                ValidationIssue(
                    category=ValidationErrorCategory.HASH_MISMATCH,
                    field="metadata.raw_hash",
                    message="metadata.raw_hash does not match envelope raw_hash",
                    severity="error",
                )
            )

    for bool_key in (
        "raw_truncated",
        "possible_duplicate",
        "timestamp_future",
        "timestamp_stale",
        "is_internal_src",
        "is_internal_dst",
    ):
        if bool_key in metadata and metadata[bool_key] is not None:
            if not isinstance(metadata[bool_key], bool):
                issues.append(
                    ValidationIssue(
                        category=ValidationErrorCategory.INVALID_METADATA,
                        field=f"metadata.{bool_key}",
                        message=f"metadata.{bool_key} must be a boolean",
                        severity="error",
                    )
                )

    for list_key in ("mitre_techniques", "tags"):
        if list_key in metadata and metadata[list_key] is not None:
            val = metadata[list_key]
            if (
                not isinstance(val, list)
                or len(val) > MAX_METADATA_LIST_ITEMS
                or not all(
                    isinstance(item, str)
                    and 0 < len(item.strip()) <= MAX_METADATA_TAG_LENGTH
                    and not has_unsafe_control_chars(item)
                    for item in val
                )
            ):
                issues.append(
                    ValidationIssue(
                        category=ValidationErrorCategory.INVALID_METADATA,
                        field=f"metadata.{list_key}",
                        message=(
                            f"metadata.{list_key} must contain at most {MAX_METADATA_LIST_ITEMS} "
                            f"sanitized non-empty strings of <= {MAX_METADATA_TAG_LENGTH} chars"
                        ),
                        severity="error",
                    )
                )

    for str_key in (
        "sensor_id",
        "correlation_id",
        "alert_id",
        "parent_process",
        "process_path",
        "user_domain",
        "pipeline_version",
    ):
        if str_key in metadata and metadata[str_key] is not None:
            s_val = metadata[str_key]
            if not isinstance(s_val, str) or len(s_val) > 512 or has_unsafe_control_chars(s_val):
                issues.append(
                    ValidationIssue(
                        category=(
                            ValidationErrorCategory.INVALID_IDENTIFIER
                            if str_key in ("sensor_id", "correlation_id", "alert_id")
                            else ValidationErrorCategory.INVALID_METADATA
                        ),
                        field=f"metadata.{str_key}",
                        message=f"metadata.{str_key} must be a bounded sanitized string",
                        severity="error",
                    )
                )

    if "source_event_id" in metadata and metadata["source_event_id"] is not None:
        sev_id = metadata["source_event_id"]
        if (
            isinstance(sev_id, bool)
            or not isinstance(sev_id, (str, int))
            or (isinstance(sev_id, str) and (len(sev_id) > 255 or has_unsafe_control_chars(sev_id)))
        ):
            issues.append(
                ValidationIssue(
                    category=ValidationErrorCategory.INVALID_METADATA,
                    field="metadata.source_event_id",
                    message="metadata.source_event_id must be a bounded sanitized string or integer",
                    severity="error",
                )
            )

    if "source_severity" in metadata and metadata["source_severity"] is not None:
        src_sev = metadata["source_severity"]
        if (
            isinstance(src_sev, bool)
            or not isinstance(src_sev, (str, int))
            or (
                isinstance(src_sev, str)
                and (
                    not src_sev.strip()
                    or len(src_sev) > 128
                    or has_unsafe_control_chars(src_sev)
                )
            )
        ):
            issues.append(
                ValidationIssue(
                    category=ValidationErrorCategory.INVALID_METADATA,
                    field="metadata.source_severity",
                    message="metadata.source_severity must be a sanitized bounded string or integer",
                    severity="error",
                )
            )

    for pid_key in ("pid", "parent_pid"):
        if pid_key in metadata and metadata[pid_key] is not None:
            pid_val = metadata[pid_key]
            if isinstance(pid_val, bool) or not isinstance(pid_val, int) or pid_val < 0:
                issues.append(
                    ValidationIssue(
                        category=ValidationErrorCategory.INVALID_METADATA,
                        field=f"metadata.{pid_key}",
                        message=f"metadata.{pid_key} must be a non-negative integer",
                        severity="error",
                    )
                )

    if "hashes" in metadata and metadata["hashes"] is not None:
        hashes_val = metadata["hashes"]
        if (
            not isinstance(hashes_val, dict)
            or len(hashes_val) > MAX_METADATA_HASHES
            or any(
                not isinstance(hk, str)
                or not hk.strip()
                or len(hk) > 32
                or has_unsafe_control_chars(hk)
                or not isinstance(hv, str)
                or not hv.strip()
                or len(hv) > 256
                or has_unsafe_control_chars(hv)
                for hk, hv in hashes_val.items()
            )
        ):
            issues.append(
                ValidationIssue(
                    category=ValidationErrorCategory.INVALID_METADATA,
                    field="metadata.hashes",
                    message="metadata.hashes must map sanitized algorithm names to hash strings",
                    severity="error",
                )
            )

    for obj_key in ("geo", "threat_intel", "source_fields"):
        if obj_key in metadata and metadata[obj_key] is not None:
            if not isinstance(metadata[obj_key], dict):
                issues.append(
                    ValidationIssue(
                        category=ValidationErrorCategory.INVALID_METADATA,
                        field=f"metadata.{obj_key}",
                        message=f"metadata.{obj_key} must be a JSON object",
                        severity="error",
                    )
                )

    return issues


def validate_ingestion_envelope(
    payload: Any,
    *,
    verify_raw_hash: bool = True,
    max_skew_seconds: int = DEFAULT_FUTURE_SKEW_SECONDS,
    now_utc: Optional[datetime] = None,
) -> IngestionValidationResult:
    """
    Validate an incoming ingestion envelope dictionary against IngestionEnvelope
    and Stage 1 / Stage 4 data contracts.

    Returns a structured IngestionValidationResult with sanitized error messages.
    """
    errors: List[ValidationIssue] = []
    warnings: List[ValidationIssue] = []

    if not isinstance(payload, dict):
        errors.append(
            ValidationIssue(
                category=ValidationErrorCategory.INVALID_SCHEMA_TYPE,
                field="envelope",
                message="Ingestion payload must be a JSON object",
                severity="error",
            )
        )
        return IngestionValidationResult(
            valid=False,
            disposition=IngestionDisposition.REJECTED,
            errors=errors,
        )

    extra_keys = sorted(str(k) for k in payload.keys() if k not in _ALLOWED_ENVELOPE_KEYS)
    for extra_key in extra_keys:
        safe_field = (
            extra_key
            if len(extra_key) <= 64 and not has_unsafe_control_chars(extra_key)
            else "envelope"
        )
        errors.append(
            ValidationIssue(
                category=ValidationErrorCategory.INVALID_SCHEMA_TYPE,
                field=safe_field,
                message="Extra inputs are not permitted",
                severity="error",
            )
        )

    required_fields = (
        "ingestion_id",
        "source_type",
        "sensor_id",
        "ingest_time",
        "raw_hash",
        "raw_payload",
    )
    for field_name in required_fields:
        if field_name not in payload or payload[field_name] is None:
            errors.append(
                ValidationIssue(
                    category=ValidationErrorCategory.MISSING_REQUIRED_FIELD,
                    field=field_name,
                    message=f"Missing required field '{field_name}'",
                    severity="error",
                )
            )

    if errors:
        return IngestionValidationResult(
            valid=False,
            disposition=IngestionDisposition.REJECTED,
            errors=errors,
        )

    # Validate source_type and detect unsupported formats early
    raw_source_type = payload["source_type"]
    if not isinstance(raw_source_type, (str, SourceTypeEnum)):
        errors.append(
            ValidationIssue(
                category=ValidationErrorCategory.INVALID_SCHEMA_TYPE,
                field="source_type",
                message="source_type must be a string",
                severity="error",
            )
        )
        return IngestionValidationResult(
            valid=False,
            disposition=IngestionDisposition.REJECTED,
            errors=errors,
        )
    try:
        source_type = (
            raw_source_type
            if isinstance(raw_source_type, SourceTypeEnum)
            else SourceTypeEnum(raw_source_type)
        )
    except ValueError:
        errors.append(
            ValidationIssue(
                category=ValidationErrorCategory.UNSUPPORTED_SOURCE_TYPE,
                field="source_type",
                message="Unsupported or unrecognized source_type",
                severity="error",
            )
        )
        return IngestionValidationResult(
            valid=False,
            disposition=IngestionDisposition.UNSUPPORTED,
            errors=errors,
        )

    if source_type in UNSUPPORTED_SOURCE_TYPES:
        errors.append(
            ValidationIssue(
                category=ValidationErrorCategory.UNSUPPORTED_SOURCE_TYPE,
                field="source_type",
                message=f"source_type '{source_type.value}' is not supported for automated normalization",
                severity="error",
            )
        )
        return IngestionValidationResult(
            valid=False,
            disposition=IngestionDisposition.UNSUPPORTED,
            errors=errors,
        )

    # Validate ingestion_id (canonical 36-char RFC 4122 UUID v4, normalized lowercase)
    ingestion_id = payload["ingestion_id"]
    valid_ingestion_id: Optional[str] = None
    if not _is_valid_uuid_v4(ingestion_id):
        errors.append(
            ValidationIssue(
                category=ValidationErrorCategory.INVALID_IDENTIFIER,
                field="ingestion_id",
                message="ingestion_id must be a valid RFC 4122 UUID v4",
                severity="error",
            )
        )
    else:
        valid_ingestion_id = ingestion_id.lower()

    # Validate sensor_id
    sensor_id = payload["sensor_id"]
    if not isinstance(sensor_id, str) or not sensor_id.strip():
        errors.append(
            ValidationIssue(
                category=ValidationErrorCategory.INVALID_IDENTIFIER,
                field="sensor_id",
                message="sensor_id must be a non-empty string",
                severity="error",
            )
        )
    elif len(sensor_id) > MAX_SENSOR_ID_LENGTH:
        errors.append(
            ValidationIssue(
                category=ValidationErrorCategory.INVALID_IDENTIFIER,
                field="sensor_id",
                message=f"sensor_id exceeds maximum length of {MAX_SENSOR_ID_LENGTH} characters",
                severity="error",
            )
        )
    elif has_unsafe_control_chars(sensor_id):
        errors.append(
            ValidationIssue(
                category=ValidationErrorCategory.INVALID_IDENTIFIER,
                field="sensor_id",
                message="sensor_id must not contain control characters",
                severity="error",
            )
        )

    # Validate ingest_time (ISO 8601 UTC)
    ingest_dt = _parse_iso8601_utc(payload["ingest_time"])
    if ingest_dt is None:
        errors.append(
            ValidationIssue(
                category=ValidationErrorCategory.INVALID_TIMESTAMP,
                field="ingest_time",
                message="ingest_time must be a valid ISO 8601 UTC timestamp",
                severity="error",
            )
        )
    else:
        ref_now = now_utc or datetime.now(timezone.utc)
        if ingest_dt > ref_now + timedelta(seconds=max_skew_seconds):
            warnings.append(
                ValidationIssue(
                    category=ValidationErrorCategory.INVALID_TIMESTAMP,
                    field="ingest_time",
                    message="ingest_time is ahead of server clock beyond skew tolerance",
                    severity="warning",
                )
            )

    # Validate raw_hash format
    raw_hash = payload["raw_hash"]
    valid_raw_hash: Optional[str] = None
    if not isinstance(raw_hash, str) or not _SHA256_PATTERN.match(raw_hash):
        errors.append(
            ValidationIssue(
                category=ValidationErrorCategory.INVALID_IDENTIFIER,
                field="raw_hash",
                message="raw_hash must match 'sha256:<64-lowercase-hex>'",
                severity="error",
            )
        )
    else:
        valid_raw_hash = raw_hash

    # Validate raw_payload (non-empty string, size policy, hash integrity, structure)
    raw_payload = payload["raw_payload"]
    raw_truncated = False
    if not isinstance(raw_payload, str) or not raw_payload.strip():
        errors.append(
            ValidationIssue(
                category=ValidationErrorCategory.MALFORMED_PAYLOAD,
                field="raw_payload",
                message="raw_payload must be a non-empty string",
                severity="error",
            )
        )
    else:
        payload_bytes: Optional[int] = None
        try:
            payload_bytes = len(raw_payload.encode("utf-8"))
        except UnicodeEncodeError:
            errors.append(
                ValidationIssue(
                    category=ValidationErrorCategory.MALFORMED_PAYLOAD,
                    field="raw_payload",
                    message="raw_payload contains invalid UTF-8 or unpaired surrogate code points",
                    severity="error",
                )
            )
        if payload_bytes is not None and payload_bytes > MAX_RAW_PAYLOAD_BYTES:
            raw_truncated = True
            warnings.append(
                ValidationIssue(
                    category=ValidationErrorCategory.PAYLOAD_TRUNCATED,
                    field="raw_payload",
                    message=f"raw_payload exceeds {MAX_RAW_PAYLOAD_BYTES} bytes and requires truncation",
                    severity="warning",
                )
            )

        if verify_raw_hash and valid_raw_hash is not None and payload_bytes is not None:
            expected_hash = compute_raw_hash(raw_payload)
            if valid_raw_hash != expected_hash:
                errors.append(
                    ValidationIssue(
                        category=ValidationErrorCategory.HASH_MISMATCH,
                        field="raw_hash",
                        message="raw_hash does not match SHA-256 digest of raw_payload",
                        severity="error",
                    )
                )

        struct_issue = _check_payload_structure(source_type, raw_payload)
        if struct_issue is not None:
            errors.append(struct_issue)

    # Optional metadata sanity check if caller includes an auxiliary metadata bag
    if "metadata" in payload and payload["metadata"] is not None:
        errors.extend(
            validate_event_metadata(
                payload["metadata"], expected_raw_hash=valid_raw_hash
            )
        )

    if errors:
        return IngestionValidationResult(
            valid=False,
            disposition=IngestionDisposition.REJECTED,
            ingestion_id=valid_ingestion_id,
            raw_hash=valid_raw_hash,
            raw_truncated=raw_truncated,
            errors=errors,
            warnings=warnings,
        )

    # Construct validated IngestionEnvelope via existing Pydantic schema
    try:
        envelope = IngestionEnvelope(
            ingestion_id=valid_ingestion_id or payload["ingestion_id"].lower(),
            source_type=source_type,
            sensor_id=payload["sensor_id"].strip(),
            ingest_time=payload["ingest_time"].strip(),
            raw_hash=payload["raw_hash"],
            raw_payload=payload["raw_payload"],
        )
    except Exception:
        errors.append(
            ValidationIssue(
                category=ValidationErrorCategory.INVALID_SCHEMA_TYPE,
                field="envelope",
                message="Envelope failed schema validation",
                severity="error",
            )
        )
        return IngestionValidationResult(
            valid=False,
            disposition=IngestionDisposition.REJECTED,
            ingestion_id=valid_ingestion_id,
            raw_hash=valid_raw_hash,
            raw_truncated=raw_truncated,
            errors=errors,
            warnings=warnings,
        )

    disposition = (
        IngestionDisposition.ACCEPTED_WITH_WARNINGS
        if warnings
        else IngestionDisposition.ACCEPTED
    )
    return IngestionValidationResult(
        valid=True,
        disposition=disposition,
        envelope=envelope,
        ingestion_id=envelope.ingestion_id,
        raw_hash=envelope.raw_hash,
        raw_truncated=raw_truncated,
        errors=[],
        warnings=warnings,
    )


class IngestionEnvelopeValidator:
    """
    Focused validation service combining schema validation with duplicate-identity tracking.
    Designed for direct integration with DJ's backend ingestion endpoint.
    """

    def __init__(
        self,
        duplicate_tracker: Optional[DuplicateTrackerProtocol] = None,
        *,
        verify_raw_hash: bool = True,
        max_skew_seconds: int = DEFAULT_FUTURE_SKEW_SECONDS,
    ) -> None:
        self._tracker = duplicate_tracker or InMemoryDuplicateTracker()
        self._verify_raw_hash = verify_raw_hash
        self._max_skew_seconds = max_skew_seconds

    async def validate_envelope(
        self, payload: Any, *, now_utc: Optional[datetime] = None
    ) -> IngestionValidationResult:
        """
        Validate an incoming envelope and flag duplicates without silently dropping events.
        """
        result = validate_ingestion_envelope(
            payload,
            verify_raw_hash=self._verify_raw_hash,
            max_skew_seconds=self._max_skew_seconds,
            now_utc=now_utc,
        )
        if not result.valid or result.envelope is None:
            return result

        is_dup, dup_type = await self._tracker.check_and_record(
            result.envelope.ingestion_id, result.envelope.raw_hash
        )
        if is_dup:
            result.is_duplicate = True
            result.duplicate_type = dup_type
            result.warnings.append(
                ValidationIssue(
                    category=ValidationErrorCategory.DUPLICATE_EVENT,
                    field=dup_type or "raw_hash",
                    message=f"Duplicate {dup_type} observed; event flagged for downstream tracking",
                    severity="warning",
                )
            )
            result.disposition = IngestionDisposition.ACCEPTED_WITH_WARNINGS

        return result


def validate_normalized_event_semantics(
    normalized_event: Any,
    *,
    max_skew_seconds: int = DEFAULT_FUTURE_SKEW_SECONDS,
    max_stale_days: int = DEFAULT_STALE_DAYS,
    check_staleness: bool = False,
    now_utc: Optional[datetime] = None,
) -> Tuple[str, List[str]]:
    """
    Validate a NormalizedSecurityEvent dictionary against Stage 4 schema & semantic
    rules (docs/security/security-data-contract.md §4A & §4B).

    Returns `(disposition, messages)` matching EventValidatorProtocol:
      - 'unsupported' for unknown or unimplemented sources
      - 'rejected' for blocking schema or contradictory semantic violations
      - 'accepted_with_warnings' for non-fatal semantic warnings
      - 'accepted' when all checks pass cleanly
    """
    if not isinstance(normalized_event, dict):
        return IngestionDisposition.REJECTED.value, ["Normalized event must be a JSON object"]

    errors: List[str] = []
    warnings: List[str] = []

    raw_source = normalized_event.get("source")
    source_val = raw_source.value if isinstance(raw_source, SourceTypeEnum) else str(raw_source or "").strip().lower()
    if source_val not in {s.value for s in SourceTypeEnum} or source_val in {
        s.value for s in UNSUPPORTED_SOURCE_TYPES
    }:
        return IngestionDisposition.UNSUPPORTED.value, [
            "Event source is unsupported for normalized semantic validation"
        ]

    for req_str in ("event_id", "ingestion_id", "timestamp", "event_type", "host", "raw_event"):
        val = normalized_event.get(req_str)
        if not isinstance(val, str) or not val.strip():
            errors.append(f"Required normalized field '{req_str}' must be a non-empty string")

    ev_id = normalized_event.get("event_id")
    ing_id = normalized_event.get("ingestion_id")
    if (
        isinstance(ev_id, str)
        and isinstance(ing_id, str)
        and ev_id.strip()
        and ev_id.strip().lower() == ing_id.strip().lower()
    ):
        errors.append("event_id and ingestion_id must be distinct identifiers")

    host_val = normalized_event.get("host")
    if isinstance(host_val, str) and has_unsafe_control_chars(host_val):
        errors.append("host contains unsafe control characters")

    ev_dt = _parse_iso8601_utc(normalized_event.get("timestamp"))
    if ev_dt is None:
        errors.append("timestamp must be a valid ISO 8601 UTC timestamp")

    raw_cat = normalized_event.get("event_category")
    cat_val = raw_cat.value if isinstance(raw_cat, EventCategoryEnum) else str(raw_cat or "").strip().lower()
    if cat_val not in {c.value for c in EventCategoryEnum}:
        errors.append("event_category must be a recognized EventCategoryEnum member")

    ev_type = str(normalized_event.get("event_type") or "").strip()
    if ev_type:
        if has_unsafe_control_chars(ev_type) or any(ch.isspace() for ch in ev_type):
            errors.append("event_type must not contain whitespace or control characters")
        elif ev_type == "unknown":
            if cat_val != EventCategoryEnum.UNKNOWN.value:
                errors.append("event_type 'unknown' contradicts non-'unknown' event_category")
        elif "." in ev_type:
            prefix, subtype = ev_type.split(".", 1)
            if not prefix or not subtype:
                errors.append("event_type dot-notation requires category and subtype")
            elif prefix in {c.value for c in EventCategoryEnum} and cat_val != prefix:
                errors.append(
                    f"event_category '{cat_val}' contradicts event_type '{ev_type}'"
                )

    allowed_cats = _ALLOWED_CATEGORIES_BY_SOURCE.get(source_val)
    if allowed_cats is not None and cat_val in {c.value for c in EventCategoryEnum} and cat_val not in allowed_cats:
        errors.append(
            f"Contradictory source '{source_val}' and event_category '{cat_val}'"
        )

    severity = normalized_event.get("severity")
    severity_clamped_msg: Optional[str] = None
    if isinstance(severity, bool) or not isinstance(severity, int):
        errors.append("severity must be an integer within [1, 5]")
    elif severity < 1 or severity > 5:
        clamped = 1 if severity < 1 else 5
        normalized_event["severity"] = clamped
        severity_clamped_msg = (
            f"severity_clamped: out-of-range severity {severity} clamped to {clamped}"
        )

    for ip_field in ("source_ip", "destination_ip"):
        ip_val = normalized_event.get(ip_field)
        if ip_val is not None:
            if not isinstance(ip_val, str):
                errors.append(f"{ip_field} must be an IPv4/IPv6 string or null")
            else:
                try:
                    ipaddress.ip_address(ip_val.strip())
                except ValueError:
                    errors.append(f"{ip_field} must be a valid IPv4 or IPv6 address")

    for port_field in ("source_port", "destination_port"):
        port_val = normalized_event.get(port_field)
        if port_val is not None:
            if isinstance(port_val, bool) or not isinstance(port_val, int) or not (0 <= port_val <= 65535):
                errors.append(f"{port_field} must be an integer within [0, 65535]")

    proto_val = normalized_event.get("protocol")
    if proto_val is not None:
        proto_str = proto_val.value if isinstance(proto_val, ProtocolEnum) else str(proto_val).strip().lower()
        if proto_str not in {p.value for p in ProtocolEnum}:
            errors.append("protocol must be a recognized ProtocolEnum member")

    file_hash_val = normalized_event.get("file_hash")
    file_hash_warning_msg: Optional[str] = None
    if file_hash_val is not None:
        if (
            not isinstance(file_hash_val, str)
            or has_unsafe_control_chars(file_hash_val)
            or not _FILE_HASH_PREFIX_RE.match(file_hash_val.strip())
        ):
            normalized_event["file_hash"] = None
            file_hash_warning_msg = "file_hash_sanitized: invalid file_hash cleared to null"

    metadata = normalized_event.get("metadata")
    if not isinstance(metadata, dict):
        errors.append("metadata must be a JSON object")
    else:
        if severity_clamped_msg is not None and metadata.get("source_severity") is None:
            if isinstance(severity, int) and -1_000_000 <= severity <= 1_000_000:
                metadata["source_severity"] = severity
        has_provenance = any(
            k in metadata for k in ("ingest_time", "pipeline_version", "raw_hash")
        )
        for issue in validate_event_metadata(
            metadata, require_provenance_keys=has_provenance
        ):
            errors.append(issue.message)

    if errors:
        return IngestionDisposition.REJECTED.value, errors

    if severity_clamped_msg is not None:
        warnings.append(severity_clamped_msg)
    if file_hash_warning_msg is not None:
        warnings.append(file_hash_warning_msg)

    raw_event_val = normalized_event.get("raw_event")
    if isinstance(raw_event_val, str):
        truncated_raw, was_raw_truncated = truncate_utf8_bytes(
            raw_event_val, MAX_RAW_PAYLOAD_BYTES
        )
        if was_raw_truncated:
            normalized_event["raw_event"] = truncated_raw
            if isinstance(metadata, dict):
                metadata["raw_truncated"] = True
            warnings.append(
                f"raw_truncated: raw_event exceeded {MAX_RAW_PAYLOAD_BYTES} UTF-8 bytes and was truncated"
            )
        elif isinstance(metadata, dict) and (has_provenance or "raw_truncated" in metadata):
            metadata["raw_truncated"] = bool(metadata.get("raw_truncated") is True)

    # Stage 4B non-blocking semantic completeness & clock checks
    src_ip = normalized_event.get("source_ip")
    dst_ip = normalized_event.get("destination_ip")
    src_port = normalized_event.get("source_port")
    dst_port = normalized_event.get("destination_port")
    if (src_port is not None and src_ip is None) or (dst_port is not None and dst_ip is None):
        warnings.append("port_ip_mismatch: port present without corresponding IP address")

    if cat_val == EventCategoryEnum.NETWORK.value and src_ip is None and dst_ip is None and normalized_event.get("domain") is None:
        warnings.append("network_incomplete: network event lacks source_ip, destination_ip, and domain")

    if cat_val == EventCategoryEnum.PROCESS.value and not normalized_event.get("process"):
        warnings.append("process_incomplete: process event lacks executable basename")

    if ev_dt is not None:
        ref_dt = now_utc or (
            _parse_iso8601_utc(metadata.get("ingest_time")) if isinstance(metadata, dict) else None
        )
        if ref_dt is not None:
            is_future = ev_dt > ref_dt + timedelta(seconds=max_skew_seconds)
            if isinstance(metadata, dict):
                metadata["timestamp_future"] = is_future
            if is_future:
                warnings.append("timestamp_future: event timestamp exceeds future skew tolerance")
            if check_staleness:
                is_stale = ev_dt < ref_dt - timedelta(days=max_stale_days)
                if isinstance(metadata, dict):
                    metadata["timestamp_stale"] = is_stale
                if is_stale:
                    warnings.append("timestamp_stale: event timestamp exceeds retention window")

    if warnings:
        return IngestionDisposition.ACCEPTED_WITH_WARNINGS.value, warnings
    return IngestionDisposition.ACCEPTED.value, []


class SemanticEventValidator:
    """
    Stage 4 EventValidatorProtocol implementation separating normalized schema and
    semantic validation from transport-envelope checks.
    """

    def __init__(
        self,
        *,
        max_skew_seconds: int = DEFAULT_FUTURE_SKEW_SECONDS,
        max_stale_days: int = DEFAULT_STALE_DAYS,
        check_staleness: bool = False,
        now_utc: Optional[datetime] = None,
    ) -> None:
        self._max_skew_seconds = max_skew_seconds
        self._max_stale_days = max_stale_days
        self._check_staleness = check_staleness
        self._now_utc = now_utc

    @classmethod
    def from_settings(
        cls,
        settings_obj: Any = None,
        *,
        now_utc: Optional[datetime] = None,
    ) -> "SemanticEventValidator":
        """Build a configured validator using explicit Phase 2 settings defaults."""
        if settings_obj is None:
            from app.core.config import settings as default_settings

            settings_obj = default_settings
        return cls(
            max_skew_seconds=getattr(
                settings_obj, "EVENT_FUTURE_SKEW_SECONDS", DEFAULT_FUTURE_SKEW_SECONDS
            ),
            max_stale_days=getattr(settings_obj, "EVENT_STALE_DAYS", DEFAULT_STALE_DAYS),
            check_staleness=bool(getattr(settings_obj, "EVENT_CHECK_STALENESS", False)),
            now_utc=now_utc,
        )

    async def validate(
        self, normalized_event: Dict[str, Any]
    ) -> Tuple[str, List[str]]:
        return validate_normalized_event_semantics(
            normalized_event,
            max_skew_seconds=self._max_skew_seconds,
            max_stale_days=self._max_stale_days,
            check_staleness=self._check_staleness,
            now_utc=self._now_utc,
        )
