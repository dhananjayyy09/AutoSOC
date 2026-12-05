"""
AutoSOC Week 7 Day 43 — Pure Alert Normalization & Deduplication Hash Contract
================================================================================

Provides pure, deterministic, I/O-free normalization and deduplication key helpers
for Week 7 alert generation.

Architectural & Hard-Gate Guardrails:
  - Performs ZERO PostgreSQL, Redis, or Kafka I/O.
  - Preserves exact Week 7 deduplication hash semantics:
      sha256(detector_id + host + floor(timestamp / dedup_window_seconds))
    serialized with an unambiguous ``|`` separator (disallowed in both
    canonical detector IDs and normalized hostnames).
  - Never silently falls back across unapproved sentinel values:
    - Host sentinel ``"unknown"`` (injected by Week 6 `_default_source_event_ref`)
      and empty/placeholder host values are rejected by default unless the
      caller explicitly passes ``allow_unknown_sentinel=True`` after team ADR lock.
    - `resolve_detection_timestamp_strict` requires callers to supply an explicit
      ordered sequence of `(source_label, value)` pairs rather than hardcoding
      an unapproved fallback precedence internally.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import math
import re
from typing import Any, FrozenSet, Sequence, Tuple

from app.detection.contracts import MAX_DETECTOR_ID_LENGTH, _DETECTOR_ID_PATTERN
from app.events.query_contract import MAX_HOST_LENGTH
from app.events.validation import has_unsafe_control_chars

DEFAULT_ALERT_DEDUP_WINDOW_SECONDS = 300
MIN_ALERT_DEDUP_WINDOW_SECONDS = 1
MAX_ALERT_DEDUP_WINDOW_SECONDS = 86_400
ALERT_DEDUP_REDIS_KEY_PREFIX = "autosoc:dedup:alert:"
MAX_TIMESTAMP_STRING_LENGTH = 64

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

_DETECTOR_ID_RE = re.compile(_DETECTOR_ID_PATTERN)
_UUID_HEX_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")


class AlertContractValidationError(ValueError):
    """Raised when an alert dedup or normalization contract input violates invariants."""


def normalize_alert_host(
    value: Any,
    *,
    allow_unknown_sentinel: bool = False,
) -> str:
    """
    Canonicalize an alert source host identifier deterministically.

    Rules:
      - Requires a non-empty string without unsafe control characters or internal
        whitespace, up to ``MAX_HOST_LENGTH`` (255) characters.
      - Trims outer whitespace, lowercases, and removes a trailing FQDN dot.
      - Rejects untrusted placeholders (``""``, ``"-"``, ``"(empty)"``, ``"null"``,
        ``"unknown"``, etc.) unless ``allow_unknown_sentinel=True`` specifically
        for the literal ``"unknown"`` placeholder.
    """
    if not isinstance(value, str):
        raise AlertContractValidationError("host must be a non-empty string")
    if has_unsafe_control_chars(value):
        raise AlertContractValidationError("host must not contain unsafe control characters")

    trimmed = value.strip()
    if not trimmed:
        raise AlertContractValidationError("host must not be empty")
    if len(trimmed) > MAX_HOST_LENGTH:
        raise AlertContractValidationError(
            f"host must not exceed {MAX_HOST_LENGTH} characters"
        )
    if any(ch.isspace() for ch in trimmed):
        raise AlertContractValidationError("host must not contain whitespace")

    normalized = trimmed.lower().rstrip(".")
    if not normalized:
        raise AlertContractValidationError("host must not be empty")

    if normalized in UNTRUSTED_HOST_SENTINELS:
        if allow_unknown_sentinel and normalized == "unknown":
            return normalized
        raise AlertContractValidationError(
            f"host value '{normalized}' is an untrusted sentinel placeholder"
        )

    if "|" in normalized:
        raise AlertContractValidationError("host must not contain delimiter character '|'")

    return normalized


def normalize_canonical_detector_id(value: Any) -> str:
    """
    Validate and canonicalize a detector identifier cleanly across deterministic
    rules (e.g., ``DET-AUTH-001``) and Sigma rule UUIDs.

    Rules:
      - Requires a non-empty string up to ``MAX_DETECTOR_ID_LENGTH`` (128).
      - Rejects control characters and invalid characters outside
        ``app.detection.contracts._DETECTOR_ID_PATTERN``.
      - Canonicalizes standard 36-char UUIDs (e.g., Sigma UUIDs) to lowercase while
        preserving exact case on deterministic rule codes such as ``DET-AUTH-001``.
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


def _parse_utc_datetime(value: Any, *, field_name: str = "timestamp") -> datetime:
    """Parse an ISO 8601 string or tz-aware datetime strictly into UTC ``datetime``."""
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
    """Format a UTC ``datetime`` to canonical millisecond ``YYYY-MM-DDTHH:MM:SS.sssZ``."""
    resolved = utc_dt.astimezone(timezone.utc)
    ms = resolved.microsecond // 1000
    return resolved.strftime("%Y-%m-%dT%H:%M:%S") + f".{ms:03d}Z"


def parse_utc_epoch_seconds(value: Any, *, field_name: str = "timestamp") -> float:
    """Parse a timezone-aware ISO 8601 string or ``datetime`` into UTC epoch seconds."""
    return _parse_utc_datetime(value, field_name=field_name).timestamp()


def resolve_detection_timestamp_strict(
    candidate_timestamps: Sequence[Tuple[str, Any]],
) -> Tuple[str, str, float]:
    """
    Resolve the alert dedup timestamp using a caller-supplied ordered candidate list.

    Why caller-ordered:
      The fallback policy across ``detection_results.event_timestamp``,
      ``normalized_events.event_timestamp``, and ``detection_results.created_at``
      is an open Day 43 cross-developer ADR decision. This helper refuses to
      invent an unapproved hardcoded precedence:
        - Skips ``None`` and blank whitespace-only values to advance to the next
          explicitly provided candidate source.
        - Fails immediately with ``AlertContractValidationError`` if the first
          non-empty candidate is malformed or lacks timezone information rather than
          silently swallowing corrupt timestamps.
    """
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
            raise AlertContractValidationError("Timestamp candidate source_label must be non-empty")
        if raw_value is None:
            continue
        if isinstance(raw_value, str) and not raw_value.strip():
            continue

        utc_dt = _parse_utc_datetime(raw_value, field_name=source_label.strip())
        return (
            source_label.strip(),
            format_canonical_utc_iso(utc_dt),
            utc_dt.timestamp(),
        )

    raise AlertContractValidationError(
        "No non-empty valid UTC timestamp found across supplied candidate_timestamps"
    )


def compute_alert_dedup_bucket(
    timestamp_epoch_seconds: float,
    *,
    dedup_window_seconds: int = DEFAULT_ALERT_DEDUP_WINDOW_SECONDS,
) -> int:
    """Compute ``floor(timestamp / dedup_window_seconds)`` over validated UTC epoch seconds."""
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
    if isinstance(timestamp_epoch_seconds, bool) or not isinstance(
        timestamp_epoch_seconds, (int, float)
    ):
        raise AlertContractValidationError("timestamp_epoch_seconds must be numeric")
    if not math.isfinite(timestamp_epoch_seconds) or timestamp_epoch_seconds < 0:
        raise AlertContractValidationError(
            "timestamp_epoch_seconds must be finite and non-negative"
        )
    return math.floor(timestamp_epoch_seconds / dedup_window_seconds)


def compute_alert_dedup_hash(
    *,
    detector_id: Any,
    host: Any,
    timestamp: Any,
    dedup_window_seconds: int = DEFAULT_ALERT_DEDUP_WINDOW_SECONDS,
    allow_unknown_sentinel: bool = False,
) -> str:
    """
    Compute deterministic 64-char hex SHA-256 deduplication digest:
      sha256(f"{canonical_detector_id}|{canonical_host}|{bucket}")
    where ``bucket = floor(utc_epoch_seconds / dedup_window_seconds)``.
    """
    canonical_detector_id = normalize_canonical_detector_id(detector_id)
    canonical_host = normalize_alert_host(
        host, allow_unknown_sentinel=allow_unknown_sentinel
    )
    epoch_seconds = parse_utc_epoch_seconds(timestamp, field_name="timestamp")
    bucket = compute_alert_dedup_bucket(
        epoch_seconds, dedup_window_seconds=dedup_window_seconds
    )
    payload = f"{canonical_detector_id}|{canonical_host}|{bucket}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def build_alert_dedup_redis_key(dedup_hash: str) -> str:
    """Build canonical Redis key `autosoc:dedup:alert:<sha256>` from a 64-hex digest."""
    if not isinstance(dedup_hash, str) or not _SHA256_HEX_RE.match(dedup_hash.strip()):
        raise AlertContractValidationError("dedup_hash must be a 64-character SHA-256 hex digest")
    return f"{ALERT_DEDUP_REDIS_KEY_PREFIX}{dedup_hash.strip().lower()}"
