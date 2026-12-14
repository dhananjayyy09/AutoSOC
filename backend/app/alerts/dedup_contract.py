"""
AutoSOC Week 7 Day 43 - Canonical Alert Normalization, Dedup Key & Rule-Family Contract
=======================================================================================

Provides pure, deterministic, I/O-free normalization, deduplication hash, Redis key,
and `rule_family` derivation helpers for Week 7 alert and incident contracts.

Architectural & Hard-Gate Guardrails:
  - Performs ZERO PostgreSQL, Redis, or Kafka I/O.
  - Enforces exact original Week 7 deduplication hash formula with NO delimiters:
      sha256(detector_id + host + floor(timestamp / dedup_window_seconds))
  - Standardizes Redis deduplication cache keys on one centralized prefix:
      autosoc:dedup:alert:<64-hex-sha256>
    with TTL equal to `dedup_window_seconds` (matching `autosoc:dedup:*` in
    `app.services.redis_client`).
  - Derives `rule_family` deterministically from `rule_metadata["logsource"]` for
    UUID-based Sigma rules (never collapsing distinct rules on UUID prefixes) while
    preserving two-segment prefix extraction for legacy deterministic `DET-*` rules.
  - Rejects empty or sentinel hosts (`"unknown"`, `"-"`, `"(empty)"`, `"null"`, etc.)
    by default so unrelated unattributed events never collide into one bucket.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
import hashlib
import math
import re
from typing import Any, FrozenSet, Mapping, Optional, Sequence, Tuple

from app.core.tenant import normalize_tenant_id
from app.detection.contracts import MAX_DETECTOR_ID_LENGTH, _DETECTOR_ID_PATTERN
from app.events.query_contract import MAX_HOST_LENGTH
from app.events.validation import _SHA256_PATTERN, has_unsafe_control_chars

DEFAULT_ALERT_DEDUP_WINDOW_SECONDS = 300
MIN_ALERT_DEDUP_WINDOW_SECONDS = 1
MAX_ALERT_DEDUP_WINDOW_SECONDS = 86_400

ALERT_DEDUP_REDIS_PREFIX = "autosoc:dedup:alert"
ALERT_DEDUP_REDIS_KEY_PREFIX = f"{ALERT_DEDUP_REDIS_PREFIX}:"
MAX_TIMESTAMP_STRING_LENGTH = 64
MAX_RULE_FAMILY_LENGTH = 128

# Common placeholder / sentinel strings that must NOT silently coalesce
# alerts from unrelated unknown assets into one dedup bucket.
UNTRUSTED_HOST_SENTINELS: FrozenSet[str] = frozenset(
    {
        "-",
        "(empty)",
        "null",
        "none",
        "n/a",
        "na",
        "unknown",
        "unset",
    }
)
SENTINEL_HOST_VALUES: FrozenSet[str] = UNTRUSTED_HOST_SENTINELS

_DETECTOR_ID_RE = re.compile(_DETECTOR_ID_PATTERN)
_UUID_HEX_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
RULE_FAMILY_TOKEN_PATTERN = re.compile(r"^[a-z0-9][a-z0-9_.:-]{0,127}$")


class AlertContractValidationError(ValueError):
    """Raised when an alert dedup, host, timestamp, or rule-family input is invalid."""


def _validate_single_host_candidate(
    value: Any,
    *,
    field_name: str,
    allow_unknown_sentinel: bool,
    allow_fallback_on_missing_or_sentinel: bool,
) -> Optional[str]:
    """Validate and normalize one host candidate without masking structural errors."""
    if value is None:
        if allow_fallback_on_missing_or_sentinel:
            return None
        raise AlertContractValidationError(f"{field_name} must be a non-empty string")
    if not isinstance(value, str):
        raise AlertContractValidationError(f"{field_name} must be a non-empty string")
    if has_unsafe_control_chars(value):
        raise AlertContractValidationError(
            f"{field_name} must not contain unsafe control characters"
        )

    trimmed = value.strip()
    if not trimmed:
        if allow_fallback_on_missing_or_sentinel:
            return None
        raise AlertContractValidationError(f"{field_name} must not be empty")
    if len(trimmed) > MAX_HOST_LENGTH:
        raise AlertContractValidationError(
            f"{field_name} must not exceed {MAX_HOST_LENGTH} characters"
        )
    if any(ch.isspace() for ch in trimmed):
        raise AlertContractValidationError(f"{field_name} must not contain whitespace")

    normalized = trimmed.lower().rstrip(".")
    if not normalized:
        if allow_fallback_on_missing_or_sentinel:
            return None
        raise AlertContractValidationError(f"{field_name} must not be empty")
    if "|" in normalized:
        raise AlertContractValidationError(
            f"{field_name} must not contain delimiter character '|'"
        )

    if normalized in UNTRUSTED_HOST_SENTINELS:
        if allow_fallback_on_missing_or_sentinel:
            return None
        if allow_unknown_sentinel and normalized == "unknown":
            return normalized
        raise AlertContractValidationError(
            f"{field_name} value '{normalized}' is an untrusted sentinel placeholder"
        )

    return normalized


def normalize_alert_host(
    value: Any = None,
    *,
    fallback_ref_host: Any = None,
    allow_unknown_sentinel: bool = False,
) -> str:
    """
    Canonicalize an alert source host identifier deterministically:
      1. Trims outer whitespace, lowercases, and strips a trailing FQDN dot.
      2. When `fallback_ref_host` is supplied and `value` is `None`/empty/sentinel,
         falls back strictly once to `fallback_ref_host`.
      3. Rejects control chars, whitespace, `|`, length > 255, and sentinel values
         unless `allow_unknown_sentinel=True` specifically permits `"unknown"`.
    """
    has_fallback = fallback_ref_host is not None
    primary = _validate_single_host_candidate(
        value,
        field_name="host",
        allow_unknown_sentinel=allow_unknown_sentinel and not has_fallback,
        allow_fallback_on_missing_or_sentinel=has_fallback,
    )
    if primary is not None:
        return primary

    fallback = _validate_single_host_candidate(
        fallback_ref_host,
        field_name="source_event_ref.host",
        allow_unknown_sentinel=allow_unknown_sentinel,
        allow_fallback_on_missing_or_sentinel=False,
    )
    assert fallback is not None
    return fallback


def normalize_canonical_detector_id(value: Any) -> str:
    """
    Validate and canonicalize a detector identifier cleanly across deterministic
    rules (`DET-AUTH-001`) and Sigma rule UUIDs (canonicalized to lowercase).
    """
    if not isinstance(value, str):
        raise AlertContractValidationError("detector_id must be a non-empty string")
    if has_unsafe_control_chars(value):
        raise AlertContractValidationError(
            "detector_id must not contain unsafe control characters"
        )

    trimmed = value.strip()
    if not trimmed:
        raise AlertContractValidationError("detector_id must not be empty")
    if len(trimmed) > MAX_DETECTOR_ID_LENGTH:
        raise AlertContractValidationError(
            f"detector_id must not exceed {MAX_DETECTOR_ID_LENGTH} characters"
        )
    if not _DETECTOR_ID_RE.match(trimmed):
        raise AlertContractValidationError(
            "detector_id must start with an alphanumeric character and contain only "
            "alphanumeric characters, '.', '_', ':', or '-'"
        )

    if _UUID_HEX_RE.match(trimmed):
        return trimmed.lower()
    return trimmed


def _clean_logsource_segment(value: Any) -> Optional[str]:
    """Sanitize one Sigma `logsource` token (`product`, `service`, `category`)."""
    if not isinstance(value, str):
        return None
    if has_unsafe_control_chars(value):
        return None
    normalized = re.sub(r"[^a-z0-9_-]+", "_", value.strip().lower()).strip("_")
    return normalized or None


def validate_rule_family_token(
    value: Any, *, field_name: str = "rule_family"
) -> Optional[str]:
    """Validate normalized lowercase `rule_family` token when supplied."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise AlertContractValidationError(f"{field_name} must be a string")
    if has_unsafe_control_chars(value):
        raise AlertContractValidationError(
            f"{field_name} must not contain unsafe control characters"
        )
    cleaned = value.strip().lower()
    if not cleaned:
        return None
    if (
        len(cleaned) > MAX_RULE_FAMILY_LENGTH
        or not RULE_FAMILY_TOKEN_PATTERN.match(cleaned)
    ):
        raise AlertContractValidationError(
            f"{field_name} must be 1-{MAX_RULE_FAMILY_LENGTH} lowercase identifier characters"
        )
    return cleaned


def derive_rule_family(
    *,
    detector_type: Any = None,
    detector_id: Any,
    rule_metadata: Optional[Mapping[str, Any]] = None,
) -> str:
    """
    Deterministically derive Incident grouping `rule_family` without ever
    collapsing UUID-based Sigma rules by shared UUID prefix (`6d4a8e21-8f2c`).

    Derivation rules:
      - Sigma / UUID detector IDs (`detector_type == "rule_sigma"` or RFC 4122 UUID):
          1. Use explicit `rule_metadata["logsource"]` tokens in canonical order
             `(product, service, category)` -> `sigma:<product>[.<service>][.<category>]`
             (e.g., `sigma:zeek.dns`, `sigma:windows.security`,
             `sigma:windows.process_creation`, `sigma:windows.sysmon.process_access`,
             `sigma:authentication`, `sigma:dns`).
          2. If `rule_metadata` or `logsource` is missing/empty, fall back cleanly to
             the full unique rule identity `sigma:unmapped.<canonical_detector_id>`
             so missing metadata remains deterministic and never conflates unrelated rules.
      - Non-UUID legacy deterministic / namespaced IDs (e.g., `DET-AUTH-001`):
          Extract up to the first two semantic segments lowercased and joined with `-`
          (e.g., `det-auth`, `det-dns`, `det-net`), preserving original semantics.
    """
    canonical_id = normalize_canonical_detector_id(detector_id)
    dtype_raw = (
        detector_type.value
        if isinstance(detector_type, Enum)
        else (str(detector_type).strip().lower() if detector_type is not None else "")
    )
    is_uuid = bool(_UUID_HEX_RE.match(canonical_id))

    if isinstance(rule_metadata, Mapping):
        explicit_family = rule_metadata.get("rule_family")
        if isinstance(explicit_family, str) and explicit_family.strip():
            validated_explicit = validate_rule_family_token(explicit_family)
            if validated_explicit is not None:
                return validated_explicit

    if dtype_raw == "rule_sigma" or is_uuid:
        logsource = (
            rule_metadata.get("logsource")
            if isinstance(rule_metadata, Mapping)
            else None
        )
        if isinstance(logsource, Mapping):
            parts = [
                seg
                for seg in (
                    _clean_logsource_segment(logsource.get("product")),
                    _clean_logsource_segment(logsource.get("service")),
                    _clean_logsource_segment(logsource.get("category")),
                )
                if seg is not None
            ]
            if parts:
                candidate = f"sigma:{'.'.join(parts)}"
                return candidate[:MAX_RULE_FAMILY_LENGTH]
        return f"sigma:unmapped.{canonical_id.lower()}"[:MAX_RULE_FAMILY_LENGTH]

    segments = re.findall(r"[a-z0-9]+", canonical_id.lower())
    if len(segments) >= 2:
        return f"{segments[0]}-{segments[1]}"[:MAX_RULE_FAMILY_LENGTH]
    if segments:
        return segments[0][:MAX_RULE_FAMILY_LENGTH]
    return canonical_id.lower()[:MAX_RULE_FAMILY_LENGTH]


def _parse_utc_datetime(value: Any, *, field_name: str = "timestamp") -> datetime:
    """Parse an ISO 8601 string or tz-aware datetime strictly into UTC `datetime`."""
    if isinstance(value, bool):
        raise AlertContractValidationError(f"{field_name} must be a valid UTC timestamp")

    if isinstance(value, datetime):
        if value.tzinfo is None or value.utcoffset() is None:
            raise AlertContractValidationError(
                f"{field_name} datetime must be timezone-aware"
            )
        utc_dt = value.astimezone(timezone.utc)
    elif isinstance(value, str):
        if has_unsafe_control_chars(value):
            raise AlertContractValidationError(
                f"{field_name} must not contain unsafe control characters"
            )
        cleaned = value.strip()
        if not cleaned or len(cleaned) > MAX_TIMESTAMP_STRING_LENGTH:
            raise AlertContractValidationError(
                f"{field_name} must be a non-empty ISO 8601 timestamp string"
            )
        normalized = cleaned[:-1] + "+00:00" if cleaned.endswith("Z") else cleaned
        try:
            parsed = datetime.fromisoformat(normalized)
        except ValueError as exc:
            raise AlertContractValidationError(
                f"{field_name} must be a valid ISO 8601 timestamp"
            ) from exc
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise AlertContractValidationError(
                f"{field_name} must include 'Z' or an explicit UTC timezone offset"
            )
        utc_dt = parsed.astimezone(timezone.utc)
    else:
        raise AlertContractValidationError(
            f"{field_name} must be an ISO 8601 string or timezone-aware datetime"
        )

    epoch = utc_dt.timestamp()
    if not math.isfinite(epoch) or epoch < 0:
        raise AlertContractValidationError(
            f"{field_name} must resolve to a non-negative finite UTC epoch timestamp"
        )
    return utc_dt


def format_canonical_utc_iso(utc_dt: datetime) -> str:
    """Format a UTC `datetime` to canonical millisecond `YYYY-MM-DDTHH:MM:SS.sssZ`."""
    resolved = utc_dt.astimezone(timezone.utc)
    ms = resolved.microsecond // 1000
    return resolved.strftime("%Y-%m-%dT%H:%M:%S") + f".{ms:03d}Z"


def parse_alert_utc_timestamp(
    value: Any, *, field_name: str = "timestamp"
) -> Tuple[datetime, str, float]:
    """
    Parse an explicit-timezone ISO 8601 string or aware datetime into
    `(utc_datetime, canonical_utc_iso_ms, utc_epoch_seconds)`.
    """
    utc_dt = _parse_utc_datetime(value, field_name=field_name)
    return utc_dt, format_canonical_utc_iso(utc_dt), utc_dt.timestamp()


def parse_utc_epoch_seconds(value: Any, *, field_name: str = "timestamp") -> float:
    """Parse a timezone-aware ISO 8601 string or `datetime` into UTC epoch seconds."""
    return _parse_utc_datetime(value, field_name=field_name).timestamp()


def _resolve_timestamp_dt_strict(
    candidate_timestamps: Sequence[Tuple[str, Any]],
) -> Tuple[str, datetime]:
    """Resolve first non-empty candidate timestamp strictly without silent defaults."""
    if not candidate_timestamps:
        raise AlertContractValidationError(
            "candidate_timestamps must contain at least one (source_label, value) pair"
        )

    for item in candidate_timestamps:
        if not isinstance(item, tuple) or len(item) != 2:
            raise AlertContractValidationError(
                "Each candidate timestamp entry must be a (source_label, value) tuple"
            )
        source_label, raw_value = item
        if not isinstance(source_label, str) or not source_label.strip():
            raise AlertContractValidationError(
                "Timestamp candidate source_label must be non-empty"
            )
        if raw_value is None:
            continue
        if isinstance(raw_value, str) and not raw_value.strip():
            continue

        utc_dt = _parse_utc_datetime(raw_value, field_name=source_label.strip())
        return source_label.strip(), utc_dt

    raise AlertContractValidationError(
        "No non-empty valid UTC timestamp found across supplied candidate_timestamps"
    )


def resolve_detection_timestamp_strict(
    candidate_timestamps: Sequence[Tuple[str, Any]],
) -> Tuple[str, str, float]:
    """Resolve `(source_label, canonical_utc_iso_ms, epoch_seconds)` in caller order."""
    source_label, utc_dt = _resolve_timestamp_dt_strict(candidate_timestamps)
    return source_label, format_canonical_utc_iso(utc_dt), utc_dt.timestamp()


def resolve_alert_timestamp(
    *,
    event_timestamp: Any = None,
    source_event_ref_timestamp: Any = None,
    created_at: Any = None,
) -> Tuple[datetime, str, float]:
    """
    Resolve effective Alert timestamp using precedence:
      `event_timestamp -> source_event_ref.timestamp -> created_at`.
    """
    _, utc_dt = _resolve_timestamp_dt_strict(
        (
            ("event_timestamp", event_timestamp),
            ("source_event_ref.timestamp", source_event_ref_timestamp),
            ("created_at", created_at),
        )
    )
    return utc_dt, format_canonical_utc_iso(utc_dt), utc_dt.timestamp()


def resolve_alert_dedup_redis_ttl(
    dedup_window_seconds: int = DEFAULT_ALERT_DEDUP_WINDOW_SECONDS,
) -> int:
    """Validate and return the Redis TTL matching the exact dedup window in seconds."""
    if isinstance(dedup_window_seconds, bool) or not isinstance(dedup_window_seconds, int):
        raise AlertContractValidationError("dedup_window_seconds must be an integer")
    if (
        dedup_window_seconds < MIN_ALERT_DEDUP_WINDOW_SECONDS
        or dedup_window_seconds > MAX_ALERT_DEDUP_WINDOW_SECONDS
    ):
        raise AlertContractValidationError(
            f"dedup_window_seconds must be between {MIN_ALERT_DEDUP_WINDOW_SECONDS} "
            f"and {MAX_ALERT_DEDUP_WINDOW_SECONDS}"
        )
    return dedup_window_seconds


def compute_alert_dedup_bucket(
    timestamp_epoch_seconds: float,
    dedup_window_seconds: int = DEFAULT_ALERT_DEDUP_WINDOW_SECONDS,
) -> int:
    """Compute `floor(timestamp / dedup_window_seconds)` over validated UTC epoch seconds."""
    validated_window = resolve_alert_dedup_redis_ttl(dedup_window_seconds)
    if isinstance(timestamp_epoch_seconds, bool) or not isinstance(
        timestamp_epoch_seconds, (int, float)
    ):
        raise AlertContractValidationError("timestamp_epoch_seconds must be numeric")
    epoch_val = float(timestamp_epoch_seconds)
    if not math.isfinite(epoch_val) or epoch_val < 0:
        raise AlertContractValidationError(
            "timestamp_epoch_seconds must be finite and non-negative"
        )
    return math.floor(epoch_val / validated_window)


def compute_alert_dedup_hash(
    *,
    detector_id: Any,
    host: Any,
    timestamp: Any,
    fallback_ref_host: Any = None,
    dedup_window_seconds: int = DEFAULT_ALERT_DEDUP_WINDOW_SECONDS,
    allow_unknown_sentinel: bool = False,
    tenant_id: Any = None,
) -> str:
    """
    Compute the canonical 64-char hex SHA-256 deduplication digest:
      - Unattributed legacy (`tenant_id=None`): exact Week 7 concatenation
        `sha256(detector_id + host + floor(timestamp / dedup_window_seconds))`.
      - Tenant-scoped (`tenant_id` set): `sha256(tenant_id|detector_id|host|bucket)`
        so identical detections across distinct tenants never merge or overwrite.
    """
    canonical_detector_id = normalize_canonical_detector_id(detector_id)
    canonical_host = normalize_alert_host(
        host,
        fallback_ref_host=fallback_ref_host,
        allow_unknown_sentinel=allow_unknown_sentinel,
    )
    epoch_seconds = parse_utc_epoch_seconds(timestamp, field_name="timestamp")
    bucket = compute_alert_dedup_bucket(
        epoch_seconds, dedup_window_seconds=dedup_window_seconds
    )
    clean_tenant = normalize_tenant_id(tenant_id, allow_none=True)
    if clean_tenant is not None:
        payload = f"{clean_tenant}|{canonical_detector_id}|{canonical_host}|{bucket}".encode(
            "utf-8"
        )
    else:
        payload = f"{canonical_detector_id}{canonical_host}{bucket}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def build_alert_dedup_redis_key(dedup_hash: str) -> str:
    """
    Build the ONE canonical Redis dedup key `autosoc:dedup:alert:<sha256>`.
    Matches `app.services.redis_client` key naming conventions.
    """
    if not isinstance(dedup_hash, str):
        raise AlertContractValidationError(
            "dedup_hash must be a 64-character SHA-256 hex digest"
        )
    cleaned = dedup_hash.strip().lower()
    if _SHA256_PATTERN.fullmatch(cleaned):
        cleaned = cleaned.split(":", 1)[1]
    if not _SHA256_HEX_RE.match(cleaned):
        raise AlertContractValidationError(
            "dedup_hash must be a 64-character SHA-256 hex digest"
        )
    return f"{ALERT_DEDUP_REDIS_KEY_PREFIX}{cleaned}"
