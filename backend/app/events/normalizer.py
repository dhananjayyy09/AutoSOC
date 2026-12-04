"""
AutoSOC - Deterministic Security Event Normalizer (Day 7)

Implements EventNormalizerProtocol and produces NormalizationResult objects
for backend and frontend consumption without altering raw payloads, inventing
threat classifications, or performing detection/enrichment.
"""

from datetime import datetime, timedelta, timezone, tzinfo
import ipaddress
import math
import ntpath
import posixpath
import re
from typing import Any, Dict, List, Optional, Tuple, Union
import uuid
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from app.events.parser import (
    DeterministicSourceParser,
    SUPPORTED_PARSER_SOURCES,
    resolve_zeek_log_type,
)
from app.events.schemas import (
    BaseModel,
    EventCategoryEnum,
    Field,
    IngestionEnvelope,
    NormalizationStatusEnum,
    NormalizedSecurityEvent,
    ProtocolEnum,
    SourceTypeEnum,
)
from app.events.validation import (
    MAX_RAW_PAYLOAD_BYTES,
    ValidationErrorCategory,
    ValidationIssue,
    has_unsafe_control_chars,
    truncate_utf8_bytes,
    validate_ingestion_envelope,
)

PIPELINE_VERSION = "0.2.1"

_SURICATA_EVENT_TYPE_MAP: Dict[str, str] = {
    "alert": "alert.ids",
    "flow": "network.connection",
    "dns": "network.dns",
    "http": "network.http",
    "tls": "network.connection",
    "fileinfo": "file.create",
    "anomaly": "alert.anomaly",
    "netflow": "network.connection",
}

_SURICATA_SEVERITY_MAP: Dict[int, int] = {
    1: 5,
    2: 4,
    3: 3,
    4: 2,
}

_SYSMON_EVENT_ID_MAP: Dict[str, str] = {
    "1": "process.create",
    "2": "file.modify",
    "3": "network.connection",
    "5": "process.terminate",
    "6": "file.create",
    "7": "file.create",
    "8": "process.inject",
    "9": "file.modify",
    "10": "process.inject",
    "11": "file.create",
    "12": "registry.create",
    "13": "registry.modify",
    "15": "file.create",
    "22": "network.dns",
    "23": "file.delete",
    "25": "process.inject",
}

_SYSMON_FILTERED_EVENT_IDS = frozenset({"4", "16"})

_SYSMON_SEVERITY_MAP: Dict[str, int] = {
    "process.inject": 3,
    "network.connection": 2,
    "registry.modify": 2,
}

_ZEEK_LOG_TYPE_MAP: Dict[str, str] = {
    "conn": "network.connection",
    "dns": "network.dns",
    "http": "network.http",
    "ssl": "network.connection",
    "tls": "network.connection",
    "files": "file.create",
    "weird": "network.alert",
    "notice": "alert.ids",
}

_ZEEK_NOTICE_SEVERITY_MAP: Dict[str, int] = {
    "notice": 2,
    "warning": 3,
    "critical": 4,
}

_ZEEK_DOMAIN_KEY_BY_LOG_TYPE: Dict[str, str] = {
    "dns": "query",
    "http": "host",
    "ssl": "server_name",
    "tls": "server_name",
}

_UNSET_PLACEHOLDERS = frozenset({"-", "(empty)"})
_HEX_DIGEST_RE = re.compile(r"^[0-9a-f]{8,128}$")

# Pre-storage deterministic credential redaction patterns
_CMD_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:[\s\S]{0,8192}?-----END [A-Z0-9 ]*PRIVATE KEY-----|[^\r\n]*)"
)
_CMD_URI_USERINFO_RE = re.compile(
    r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^\s/@\"'`]+)@"
)
_CMD_AUTH_BASIC_RE = re.compile(
    r"(?i)\b((?:proxy-)?authorization\s*[:=]\s*basic\s+)(?:\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|\"[^\"]*$|'[^']*$|[^\s\"';,&|]+)"
)
_CMD_BEARER_RE = re.compile(
    r"(?i)\b(bearer\s+)(?:\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|\"[^\"]*$|'[^']*$|[^\s\"';,&|]+)"
)
_CMD_AUTH_OTHER_RE = re.compile(
    r"(?i)\b((?:proxy-)?authorization\s*[:=]\s*)(?!(?:bearer|basic)\b)"
    r"(?:(?:token|apikey|api-key|aws4-hmac-sha256|digest|negotiate|ntlm)\s+"
    r"(?:\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|\"[^\"]*$|'[^']*$|[^\s\"';,&|]+)|"
    r"(?:\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|\"[^\"]*$|'[^']*$|[^\s\"';,&|]+))"
)
_CMD_KV_SECRET_RE = re.compile(
    r"(?i)(?<![^\s\"'`;,&|(?])"
    r"((?:--|[-/])?(?:password|passwd|pass|pwd|secret|secret[_-]?key|client[_-]?secret|"
    r"api[_-]?key|apikey|x-api-key|x-apikey|x-auth-token|x-amz-security-token|"
    r"token|access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|session[_-]?token|"
    r"private[_-]?key|aws[_-]?secret[_-]?access[_-]?key|aws[_-]?access[_-]?key[_-]?id|"
    r"aws[_-]?session[_-]?token|db[_-]?password|database[_-]?password|"
    r"accountkey|sas[_-]?token|sharedaccesssignature|bearer))"
    r"(\s*[:=]\s*)"
    r"(?:\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|\"[^\"]*$|'[^']*$|[^\s\"';&|]+)"
)
_CMD_FLAG_SECRET_WITH_P_RE = re.compile(
    r"(?i)(?<![^\s\"'`;,&|(])"
    r"((?:--|[-/])(?:password|passwd|pass|pwd|secret|client[-_]?secret|token|"
    r"access[-_]?token|refresh[-_]?token|id[-_]?token|auth[-_]?token|session[-_]?token|"
    r"api[-_]?key|apikey|private[-_]?key|aws[-_]?secret[-_]?access[-_]?key|"
    r"aws[-_]?access[-_]?key[-_]?id|aws[-_]?session[-_]?token|bearer)|-p)"
    r"\s+(?:\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|\"[^\"]*$|'[^']*$|(?!--?(?:\S))[^\s\"'&|;]+)"
)
_CMD_FLAG_SECRET_NO_P_RE = re.compile(
    r"(?i)(?<![^\s\"'`;,&|(])"
    r"((?:--|[-/])(?:password|passwd|pass|pwd|secret|client[-_]?secret|token|"
    r"access[-_]?token|refresh[-_]?token|id[-_]?token|auth[-_]?token|session[-_]?token|"
    r"api[-_]?key|apikey|private[-_]?key|aws[-_]?secret[-_]?access[-_]?key|"
    r"aws[-_]?access[-_]?key[-_]?id|aws[-_]?session[-_]?token|bearer))"
    r"\s+(?:\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|\"[^\"]*$|'[^']*$|(?!--?(?:\S))[^\s\"'&|;]+)"
)
_CMD_TOKEN_PREFIX_RE = re.compile(
    r"(?<![^\s\"'`;,&|(=:])(?:sk-[A-Za-z0-9_-]{16,}|gh[pous]_[A-Za-z0-9]{20,}|"
    r"github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|npm_[A-Za-z0-9]{20,}|"
    r"A[KS]IA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{20,}|"
    r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})"
)
_SENSITIVE_METADATA_KEYS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "secret_key",
        "client_secret",
        "api_key",
        "apikey",
        "x_api_key",
        "x_apikey",
        "x_auth_token",
        "x_amz_security_token",
        "authorization",
        "proxy_authorization",
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "auth_token",
        "session_token",
        "private_key",
        "aws_secret_access_key",
        "aws_access_key_id",
        "aws_session_token",
        "db_password",
        "database_password",
        "shared_access_signature",
        "sas_token",
        "account_key",
        "accountkey",
    }
)
_PROTECTED_METADATA_KEYS = frozenset(
    {
        "ingest_time",
        "pipeline_version",
        "raw_hash",
        "sensor_id",
        "source_event_id",
        "hashes",
        "possible_duplicate",
        "raw_truncated",
        "timestamp_future",
        "timestamp_stale",
        "source_severity",
        "is_internal_src",
        "is_internal_dst",
        "pid",
        "parent_pid",
        "tags",
        "mitre_techniques",
    }
)
_CMD_METADATA_KEYS = frozenset(
    {
        "command_line",
        "commandline",
        "parent_command_line",
        "parentcommandline",
        "cmd",
        "cmdline",
    }
)


def redact_sensitive_text(value: str, *, include_short_p_flag: bool = True) -> str:
    """
    Deterministically redact sensitive credentials, headers, URIs, cloud keys,
    tokens, and private key blocks from text prior to persistence.
    Note: covers explicit patterns only and does not claim complete secret detection.
    """
    if not isinstance(value, str) or not value:
        return value
    redacted = _CMD_PEM_PRIVATE_KEY_RE.sub("[REDACTED PRIVATE KEY]", value)
    redacted = _CMD_URI_USERINFO_RE.sub(r"\1[REDACTED]@", redacted)
    redacted = _CMD_AUTH_BASIC_RE.sub(r"\1[REDACTED]", redacted)
    redacted = _CMD_BEARER_RE.sub(r"\1[REDACTED]", redacted)
    redacted = _CMD_AUTH_OTHER_RE.sub(r"\1[REDACTED]", redacted)
    redacted = _CMD_KV_SECRET_RE.sub(r"\1\2[REDACTED]", redacted)
    flag_re = (
        _CMD_FLAG_SECRET_WITH_P_RE
        if include_short_p_flag
        else _CMD_FLAG_SECRET_NO_P_RE
    )
    redacted = flag_re.sub(r"\1 [REDACTED]", redacted)
    redacted = _CMD_TOKEN_PREFIX_RE.sub("[REDACTED]", redacted)
    return redacted


def redact_command_line(value: str) -> str:
    """
    Deterministically redact sensitive credential arguments, tokens, API keys,
    and URI userinfo credentials from a command line prior to persistence.
    Note: covers explicit patterns only and does not claim complete secret detection.
    """
    return redact_sensitive_text(value, include_short_p_flag=True)


def _normalize_secret_key_name(key: str) -> str:
    return re.sub(r"[-_\s]+", "_", key.strip().lower())


def redact_sensitive_metadata(
    metadata: Any, *, max_depth: int = 8, max_nodes: int = 512
) -> Any:
    """
    Recursively scrub explicit secret keys, authorization headers, database URIs,
    cloud credentials, and private-key material from normalized metadata before storage,
    preserving provenance and contract fields intact.
    """
    if not isinstance(metadata, dict):
        return metadata
    nodes_remaining = [max_nodes]

    def _scrub_scalar_for_sensitive_key(key_norm: str, raw_val: str) -> str:
        stripped = raw_val.strip()
        if not stripped:
            return raw_val
        if "[REDACTED" in stripped and len(stripped) <= 32:
            return raw_val
        if "PRIVATE KEY" in stripped and "-----BEGIN" in stripped:
            return "[REDACTED PRIVATE KEY]"
        if key_norm in ("authorization", "proxy_authorization"):
            lower = stripped.lower()
            if lower.startswith("bearer "):
                return "Bearer [REDACTED]"
            if lower.startswith("basic "):
                return "Basic [REDACTED]"
        return "[REDACTED]"

    def _walk(node: Any, depth: int, *, cmd_context: bool = False) -> Any:
        if nodes_remaining[0] <= 0 or depth > max_depth:
            return node
        nodes_remaining[0] -= 1

        if isinstance(node, dict):
            out: Dict[str, Any] = {}
            for k, v in node.items():
                if not isinstance(k, str):
                    out[k] = v
                    continue
                if depth == 0 and k in _PROTECTED_METADATA_KEYS:
                    out[k] = v
                    continue
                key_norm = _normalize_secret_key_name(k)
                is_cmd_key = key_norm in _CMD_METADATA_KEYS
                if key_norm in _SENSITIVE_METADATA_KEYS and isinstance(v, str):
                    out[k] = _scrub_scalar_for_sensitive_key(key_norm, v)
                else:
                    out[k] = _walk(v, depth + 1, cmd_context=cmd_context or is_cmd_key)
            return out

        if isinstance(node, list):
            return [_walk(item, depth + 1, cmd_context=cmd_context) for item in node]

        if isinstance(node, str):
            return redact_sensitive_text(node, include_short_p_flag=cmd_context)

        return node

    return _walk(metadata, 0, cmd_context=False)


def _resolve_fallback_timezone(
    tz_spec: Optional[Union[str, tzinfo]]
) -> Optional[tzinfo]:
    """Resolve an explicit configured naive-timestamp fallback timezone, or None."""
    if tz_spec is None:
        return None
    if isinstance(tz_spec, tzinfo):
        return tz_spec
    if not isinstance(tz_spec, str):
        raise ValueError("naive_timestamp_timezone must be a timezone string, tzinfo, or None")
    if has_unsafe_control_chars(tz_spec):
        raise ValueError("naive_timestamp_timezone must not contain control characters")
    cleaned = tz_spec.strip()
    if not cleaned:
        return None
    if cleaned.upper() in ("UTC", "Z"):
        return timezone.utc
    offset_match = re.fullmatch(r"([+-])(\d{2}):(\d{2})", cleaned)
    if offset_match:
        sign = 1 if offset_match.group(1) == "+" else -1
        hours = int(offset_match.group(2))
        minutes = int(offset_match.group(3))
        if hours > 23 or minutes > 59:
            raise ValueError(f"Invalid UTC offset timezone: {cleaned!r}")
        return timezone(sign * timedelta(hours=hours, minutes=minutes))
    try:
        return ZoneInfo(cleaned)
    except (ZoneInfoNotFoundError, ValueError, KeyError) as exc:
        raise ValueError(f"Unknown naive_timestamp_timezone: {cleaned!r}") from exc


class NormalizationResult(BaseModel):
    """Structured normalization outcome shared by backend and frontend."""

    normalization_status: NormalizationStatusEnum = Field(
        description="Deterministic normalization status"
    )
    event: Optional[NormalizedSecurityEvent] = Field(
        default=None, description="Normalized security event when normalization succeeds"
    )
    ingestion_id: Optional[str] = Field(
        default=None, description="Delivery attempt UUID from IngestionEnvelope"
    )
    sensor_id: Optional[str] = Field(
        default=None, description="Originating sensor identifier from IngestionEnvelope"
    )
    source_type: Optional[str] = Field(
        default=None, description="Source type string from envelope"
    )
    raw_hash: Optional[str] = Field(
        default=None, description="SHA-256 digest of unmodified raw payload"
    )
    errors: List[ValidationIssue] = Field(
        default_factory=list, description="Blocking normalization/validation errors"
    )
    warnings: List[ValidationIssue] = Field(
        default_factory=list, description="Non-blocking normalization/validation warnings"
    )


def _format_utc_ms(dt: datetime) -> str:
    utc_dt = dt.astimezone(timezone.utc)
    ms = utc_dt.microsecond // 1000
    return utc_dt.strftime("%Y-%m-%dT%H:%M:%S") + f".{ms:03d}Z"


def _normalize_timestamp(
    value: Any,
    *,
    naive_fallback_tz: Optional[tzinfo] = None,
    warnings: Optional[List[ValidationIssue]] = None,
    field_name: str = "timestamp",
) -> Optional[str]:
    """
    Convert ISO 8601 (with timezone) or Unix epoch float/int into ISO 8601 UTC.
    Naive timestamps are rejected unless an explicit `naive_fallback_tz` is configured.
    """
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        epoch = float(value)
        if not math.isfinite(epoch) or epoch < 0.0:
            return None
        try:
            dt = datetime.fromtimestamp(epoch, tz=timezone.utc)
            return _format_utc_ms(dt)
        except (ValueError, OverflowError, OSError):
            return None

    if not isinstance(value, str) or not value.strip():
        return None

    raw = value.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError:
        return None

    if dt.tzinfo is None:
        if naive_fallback_tz is None:
            return None
        dt = dt.replace(tzinfo=naive_fallback_tz)
        if warnings is not None:
            warnings.append(
                ValidationIssue(
                    category=ValidationErrorCategory.INVALID_TIMESTAMP,
                    field=field_name,
                    message="Naive event timestamp normalized using configured fallback timezone",
                    severity="warning",
                )
            )
    return _format_utc_ms(dt)


def _normalize_ip(
    value: Any, field_name: str, warnings: List[ValidationIssue]
) -> Optional[str]:
    if value is None or (isinstance(value, str) and not value.strip()):
        return None
    if not isinstance(value, str):
        warnings.append(
            ValidationIssue(
                category=ValidationErrorCategory.INVALID_SCHEMA_TYPE,
                field=field_name,
                message=f"Invalid IP address type in '{field_name}'; set to null",
                severity="warning",
            )
        )
        return None
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        warnings.append(
            ValidationIssue(
                category=ValidationErrorCategory.INVALID_SCHEMA_TYPE,
                field=field_name,
                message=f"Invalid IP address in '{field_name}'; set to null",
                severity="warning",
            )
        )
        return None


def _normalize_port(
    value: Any, field_name: str, warnings: List[ValidationIssue]
) -> Optional[int]:
    if value is None or (isinstance(value, str) and not value.strip()):
        return None
    if isinstance(value, (bool, float)):
        kind = "boolean" if isinstance(value, bool) else "float"
        warnings.append(
            ValidationIssue(
                category=ValidationErrorCategory.INVALID_SCHEMA_TYPE,
                field=field_name,
                message=f"Invalid port {kind} in '{field_name}'; set to null",
                severity="warning",
            )
        )
        return None
    try:
        port = int(value)
    except (ValueError, TypeError, OverflowError):
        warnings.append(
            ValidationIssue(
                category=ValidationErrorCategory.INVALID_SCHEMA_TYPE,
                field=field_name,
                message=f"Invalid port value in '{field_name}'; set to null",
                severity="warning",
            )
        )
        return None

    if port < 0 or port > 65535:
        warnings.append(
            ValidationIssue(
                category=ValidationErrorCategory.INVALID_SCHEMA_TYPE,
                field=field_name,
                message=f"Port out of range [0, 65535] in '{field_name}'; set to null",
                severity="warning",
            )
        )
        return None
    return port


def _normalize_protocol(
    value: Any, warnings: List[ValidationIssue]
) -> Optional[ProtocolEnum]:
    if value is None or (isinstance(value, str) and not value.strip()):
        return None
    if not isinstance(value, str):
        warnings.append(
            ValidationIssue(
                category=ValidationErrorCategory.INVALID_SCHEMA_TYPE,
                field="protocol",
                message="Invalid protocol type; mapped to 'other'",
                severity="warning",
            )
        )
        return ProtocolEnum.OTHER

    lowered = value.strip().lower()
    try:
        return ProtocolEnum(lowered)
    except ValueError:
        proto_detail = (
            "unsafe or oversized value"
            if has_unsafe_control_chars(lowered) or len(lowered) > 64
            else f"'{lowered}'"
        )
        warnings.append(
            ValidationIssue(
                category=ValidationErrorCategory.INVALID_SCHEMA_TYPE,
                field="protocol",
                message=f"Unrecognized protocol {proto_detail}; mapped to 'other'",
                severity="warning",
            )
        )
        return ProtocolEnum.OTHER


def _normalize_domain(value: Any) -> Optional[str]:
    if not isinstance(value, str):
        return None
    raw_stripped = value.strip()
    if not raw_stripped or raw_stripped.lower() in _UNSET_PLACEHOLDERS:
        return None
    cleaned = raw_stripped.rstrip(".").lower()
    if (
        not cleaned
        or cleaned in _UNSET_PLACEHOLDERS
        or any(ch.isspace() for ch in cleaned)
        or has_unsafe_control_chars(cleaned)
    ):
        return None
    return cleaned


def _extract_basename(path_value: Any) -> Tuple[Optional[str], Optional[str]]:
    if not isinstance(path_value, str) or not path_value.strip():
        return None, None
    full_path = path_value.strip()
    if full_path.lower() in _UNSET_PLACEHOLDERS or has_unsafe_control_chars(full_path):
        return None, None
    if "\\" in full_path:
        basename = ntpath.basename(full_path)
    else:
        basename = posixpath.basename(full_path)
    return (basename or None), full_path


def _normalize_user(value: Any) -> Tuple[Optional[str], Optional[str]]:
    if not isinstance(value, str) or not value.strip():
        return None, None
    raw = value.strip()
    if raw.lower() in _UNSET_PLACEHOLDERS or has_unsafe_control_chars(raw):
        return None, None
    if "\\" in raw:
        domain_part, user_part = raw.split("\\", 1)
        user_clean = user_part.strip().lower()
        domain_clean = domain_part.strip()
        if not user_clean or user_clean in _UNSET_PLACEHOLDERS:
            return None, None
        return user_clean, (domain_clean if domain_clean and domain_clean.lower() not in _UNSET_PLACEHOLDERS else None)
    return raw.lower(), None


def _derive_event_category(event_type: str) -> EventCategoryEnum:
    prefix = event_type.split(".", 1)[0]
    try:
        return EventCategoryEnum(prefix)
    except ValueError:
        return EventCategoryEnum.UNKNOWN


def _sanitize_hash_digest(
    algo: str,
    raw_val: Any,
    warnings: List[ValidationIssue],
    *,
    field_name: str = "file_hash",
) -> Optional[str]:
    """Validate a hash digest string, emitting a warning and returning None when malformed."""
    if raw_val is None:
        return None
    if isinstance(raw_val, str):
        cleaned = raw_val.strip().lower()
        if not cleaned or cleaned in _UNSET_PLACEHOLDERS:
            return None
        if not has_unsafe_control_chars(cleaned) and _HEX_DIGEST_RE.fullmatch(cleaned):
            return cleaned
    warnings.append(
        ValidationIssue(
            category=ValidationErrorCategory.INVALID_SCHEMA_TYPE,
            field=field_name,
            message=f"Invalid or malformed {algo} file hash sanitized to null",
            severity="warning",
        )
    )
    return None


def _parse_sysmon_hashes(
    hashes_str: Any,
    warnings: Optional[List[ValidationIssue]] = None,
) -> Tuple[Optional[str], Optional[Dict[str, str]]]:
    if hashes_str is None:
        return None, None
    if not isinstance(hashes_str, str):
        if warnings is not None:
            warnings.append(
                ValidationIssue(
                    category=ValidationErrorCategory.INVALID_SCHEMA_TYPE,
                    field="file_hash",
                    message="Invalid Sysmon Hashes type sanitized to null",
                    severity="warning",
                )
            )
        return None, None
    stripped = hashes_str.strip()
    if not stripped or stripped.lower() in _UNSET_PLACEHOLDERS:
        return None, None

    hashes_map: Dict[str, str] = {}
    had_invalid = False
    for part in stripped.split(","):
        if not part.strip():
            continue
        if "=" not in part:
            had_invalid = True
            continue
        algo, digest = part.split("=", 1)
        algo_clean = algo.strip().lower()
        digest_clean = digest.strip().lower()
        if (
            algo_clean
            and not has_unsafe_control_chars(algo_clean)
            and (not digest_clean or digest_clean in _UNSET_PLACEHOLDERS)
        ):
            continue
        if (
            algo_clean
            and not has_unsafe_control_chars(algo_clean)
            and not has_unsafe_control_chars(digest_clean)
            and _HEX_DIGEST_RE.fullmatch(digest_clean)
        ):
            hashes_map[algo_clean] = digest_clean
        else:
            had_invalid = True

    if had_invalid and warnings is not None:
        warnings.append(
            ValidationIssue(
                category=ValidationErrorCategory.INVALID_SCHEMA_TYPE,
                field="file_hash",
                message="Invalid or malformed Sysmon Hashes entry sanitized to null",
                severity="warning",
            )
        )

    if not hashes_map:
        return None, None
    for preferred in ("sha256", "sha1", "md5"):
        if preferred in hashes_map:
            return f"{preferred}:{hashes_map[preferred]}", hashes_map
    first_algo = next(iter(hashes_map))
    return f"{first_algo}:{hashes_map[first_algo]}", hashes_map


def _safe_int(value: Any) -> Optional[int]:
    if value is None or isinstance(value, (bool, float)):
        return None
    try:
        return int(value)
    except (ValueError, TypeError, OverflowError):
        return None


def _safe_nonneg_int(value: Any) -> Optional[int]:
    parsed = _safe_int(value)
    if parsed is None or parsed < 0:
        return None
    return parsed


def _sanitize_source_severity(
    raw_value: Any, warnings: List[ValidationIssue]
) -> Optional[Union[str, int]]:
    if raw_value is None:
        return None
    if isinstance(raw_value, bool) or not isinstance(raw_value, (str, int)):
        warnings.append(
            ValidationIssue(
                category=ValidationErrorCategory.INVALID_SCHEMA_TYPE,
                field="metadata.source_severity",
                message="Invalid source severity type; set to null",
                severity="warning",
            )
        )
        return None
    if isinstance(raw_value, str):
        cleaned = raw_value.strip()
        if not cleaned or len(cleaned) > 128 or has_unsafe_control_chars(cleaned):
            warnings.append(
                ValidationIssue(
                    category=ValidationErrorCategory.INVALID_SCHEMA_TYPE,
                    field="metadata.source_severity",
                    message="Unsafe or empty source severity string; set to null",
                    severity="warning",
                )
            )
            return None
        return cleaned
    return raw_value


def _sanitize_host(
    raw_host: Any, fallback_sensor_id: str, warnings: List[ValidationIssue]
) -> str:
    if isinstance(raw_host, str):
        cleaned = raw_host.strip()
        if cleaned and cleaned != "-":
            if has_unsafe_control_chars(cleaned):
                warnings.append(
                    ValidationIssue(
                        category=ValidationErrorCategory.INVALID_SCHEMA_TYPE,
                        field="host",
                        message="Source host contained unsafe control characters; using sensor_id",
                        severity="warning",
                    )
                )
                return fallback_sensor_id
            return cleaned
    return fallback_sensor_id


def _sanitize_source_event_id(
    raw_id: Any, warnings: List[ValidationIssue]
) -> Optional[str]:
    if raw_id is None or isinstance(raw_id, bool):
        return None
    cleaned = str(raw_id).strip()
    if not cleaned or cleaned == "-":
        return None
    if len(cleaned) > 255 or has_unsafe_control_chars(cleaned):
        warnings.append(
            ValidationIssue(
                category=ValidationErrorCategory.INVALID_METADATA,
                field="metadata.source_event_id",
                message="Unsafe or oversized source_event_id; set to null",
                severity="warning",
            )
        )
        return None
    return cleaned


def _map_suricata(
    parsed: Dict[str, Any],
    envelope: Dict[str, Any],
    warnings: List[ValidationIssue],
    *,
    naive_fallback_tz: Optional[tzinfo] = None,
) -> Tuple[Optional[Dict[str, Any]], Optional[ValidationIssue]]:
    timestamp = _normalize_timestamp(
        parsed.get("timestamp"),
        naive_fallback_tz=naive_fallback_tz,
        warnings=warnings,
    )
    if timestamp is None:
        return None, ValidationIssue(
            category=ValidationErrorCategory.INVALID_TIMESTAMP,
            field="timestamp",
            message="Suricata event missing or invalid UTC ISO 8601 'timestamp'",
            severity="error",
        )

    raw_event_type = parsed.get("event_type")
    if (
        not isinstance(raw_event_type, str)
        or not raw_event_type.strip()
        or has_unsafe_control_chars(raw_event_type)
    ):
        return None, ValidationIssue(
            category=ValidationErrorCategory.MALFORMED_PAYLOAD,
            field="event_type",
            message="Suricata event missing valid string 'event_type'",
            severity="error",
        )

    raw_event_type_clean = raw_event_type.strip()
    raw_event_type_lower = raw_event_type_clean.lower()
    if raw_event_type_lower in _SURICATA_EVENT_TYPE_MAP:
        event_type = _SURICATA_EVENT_TYPE_MAP[raw_event_type_lower]
    else:
        event_type = "unknown"
        warnings.append(
            ValidationIssue(
                category=ValidationErrorCategory.INVALID_SCHEMA_TYPE,
                field="event_type",
                message="Unrecognized Suricata event_type; mapped to 'unknown'",
                severity="warning",
            )
        )

    dns_obj = parsed.get("dns") if isinstance(parsed.get("dns"), dict) else {}
    http_obj = parsed.get("http") if isinstance(parsed.get("http"), dict) else {}
    tls_obj = parsed.get("tls") if isinstance(parsed.get("tls"), dict) else {}
    fileinfo_obj = parsed.get("fileinfo") if isinstance(parsed.get("fileinfo"), dict) else {}
    alert_obj = parsed.get("alert") if isinstance(parsed.get("alert"), dict) else {}

    if raw_event_type_lower == "dns":
        raw_domain = dns_obj.get("rrname")
    elif raw_event_type_lower == "http":
        raw_domain = http_obj.get("hostname")
    elif raw_event_type_lower == "tls":
        raw_domain = tls_obj.get("sni")
    elif raw_event_type_lower == "alert":
        raw_domain = dns_obj.get("rrname") or http_obj.get("hostname") or tls_obj.get("sni")
    else:
        raw_domain = None
    domain = _normalize_domain(raw_domain)

    file_hash: Optional[str] = None
    hashes_map: Optional[Dict[str, str]] = None
    sha = _sanitize_hash_digest("sha256", fileinfo_obj.get("sha256"), warnings)
    md5 = _sanitize_hash_digest("md5", fileinfo_obj.get("md5"), warnings)
    if sha or md5:
        hashes_map = {}
        if sha:
            hashes_map["sha256"] = sha
            file_hash = f"sha256:{sha}"
        if md5:
            hashes_map["md5"] = md5
            if file_hash is None:
                file_hash = f"md5:{md5}"

    raw_source_severity = alert_obj.get("severity")
    source_severity = _sanitize_source_severity(raw_source_severity, warnings)
    severity = 1
    if raw_event_type_lower == "alert" and isinstance(source_severity, int):
        severity = _SURICATA_SEVERITY_MAP.get(source_severity, 1)

    host = _sanitize_host(parsed.get("host"), envelope["sensor_id"], warnings)

    mapped_keys = {"timestamp", "event_type", "host", "src_ip", "dest_ip", "src_port", "dest_port", "proto"}
    source_fields = {k: v for k, v in parsed.items() if k not in mapped_keys}
    if event_type == "unknown":
        source_fields["original_event_type"] = raw_event_type_clean

    flow_id = parsed.get("flow_id")
    source_event_id = _sanitize_source_event_id(
        f"flow_id:{str(flow_id).strip()}"
        if flow_id is not None and not isinstance(flow_id, bool) and str(flow_id).strip()
        else None,
        warnings,
    )

    metadata: Dict[str, Any] = {
        "ingest_time": envelope["ingest_time"],
        "pipeline_version": PIPELINE_VERSION,
        "raw_hash": envelope["raw_hash"],
        "sensor_id": envelope["sensor_id"],
        "source_event_id": source_event_id,
        "source_severity": source_severity,
        "hashes": hashes_map,
        "source_fields": source_fields,
        "tags": [],
    }

    return {
        "timestamp": timestamp,
        "source": SourceTypeEnum.SURICATA,
        "event_category": _derive_event_category(event_type),
        "event_type": event_type,
        "host": host,
        "severity": severity,
        "user": None,
        "source_ip": _normalize_ip(parsed.get("src_ip"), "source_ip", warnings),
        "destination_ip": _normalize_ip(parsed.get("dest_ip"), "destination_ip", warnings),
        "source_port": _normalize_port(parsed.get("src_port"), "source_port", warnings),
        "destination_port": _normalize_port(parsed.get("dest_port"), "destination_port", warnings),
        "protocol": _normalize_protocol(parsed.get("proto") or parsed.get("app_proto"), warnings),
        "process": None,
        "file_hash": file_hash,
        "domain": domain,
        "command_line": None,
        "metadata": metadata,
    }, None


def _map_sysmon(
    parsed: Dict[str, Any],
    envelope: Dict[str, Any],
    warnings: List[ValidationIssue],
    *,
    naive_fallback_tz: Optional[tzinfo] = None,
) -> Tuple[Optional[Dict[str, Any]], Optional[ValidationIssue]]:
    event_id_str = str(parsed.get("EventID", "")).strip()
    if (
        not re.fullmatch(r"\d+", event_id_str)
        or len(event_id_str) > 10
        or int(event_id_str) <= 0
    ):
        return None, ValidationIssue(
            category=ValidationErrorCategory.MALFORMED_PAYLOAD,
            field="EventID",
            message="Sysmon event missing valid positive integer 'System.EventID'",
            severity="error",
        )
    if event_id_str in _SYSMON_FILTERED_EVENT_IDS:
        return None, ValidationIssue(
            category=ValidationErrorCategory.UNSUPPORTED_SOURCE_TYPE,
            field="EventID",
            message=f"Sysmon EventID {event_id_str} is filtered and not normalized per contract",
            severity="error",
        )

    timestamp = _normalize_timestamp(
        parsed.get("TimeCreated"),
        naive_fallback_tz=naive_fallback_tz,
        warnings=warnings,
    )
    if timestamp is None:
        return None, ValidationIssue(
            category=ValidationErrorCategory.INVALID_TIMESTAMP,
            field="timestamp",
            message="Sysmon event missing or invalid UTC ISO 8601 'System.TimeCreated'",
            severity="error",
        )

    event_data = parsed.get("EventData") if isinstance(parsed.get("EventData"), dict) else {}
    if event_id_str in _SYSMON_EVENT_ID_MAP:
        event_type = _SYSMON_EVENT_ID_MAP[event_id_str]
        if event_id_str == "12":
            sysmon_reg_action = str(event_data.get("EventType", "")).strip().lower()
            if sysmon_reg_action in ("deletekey", "deletevalue"):
                event_type = "registry.delete"
    else:
        event_type = "unknown"
        warnings.append(
            ValidationIssue(
                category=ValidationErrorCategory.INVALID_SCHEMA_TYPE,
                field="event_type",
                message="Unrecognized Sysmon EventID; mapped to 'unknown'",
                severity="warning",
            )
        )

    host = _sanitize_host(parsed.get("Computer"), envelope["sensor_id"], warnings)

    user, user_domain = _normalize_user(event_data.get("User"))
    process, process_path = _extract_basename(event_data.get("Image"))
    parent_process, _ = _extract_basename(event_data.get("ParentImage"))
    file_hash, hashes_map = _parse_sysmon_hashes(event_data.get("Hashes"), warnings=warnings)

    cmd_raw = event_data.get("CommandLine")
    command_line: Optional[str] = None
    if isinstance(cmd_raw, str) and cmd_raw.strip():
        cmd_stripped = cmd_raw.strip()
        if has_unsafe_control_chars(cmd_stripped):
            warnings.append(
                ValidationIssue(
                    category=ValidationErrorCategory.MALFORMED_PAYLOAD,
                    field="command_line",
                    message="Sysmon CommandLine contains unsafe control characters; cleared",
                    severity="warning",
                )
            )
        else:
            command_line = redact_command_line(cmd_stripped)

    mapped_event_data_keys = {
        "User",
        "Image",
        "CommandLine",
        "Hashes",
        "SourceIp",
        "DestinationIp",
        "SourcePort",
        "DestinationPort",
        "Protocol",
        "QueryName",
        "ProcessId",
        "ParentProcessId",
        "ParentImage",
    }
    source_fields = {k: v for k, v in event_data.items() if k not in mapped_event_data_keys}
    for sf_key, sf_val in list(source_fields.items()):
        if isinstance(sf_key, str) and sf_key.strip().lower() in (
            "parentcommandline",
            "parent_command_line",
            "commandline",
            "command_line",
        ):
            if isinstance(sf_val, str) and sf_val.strip():
                sf_stripped = sf_val.strip()
                if has_unsafe_control_chars(sf_stripped):
                    warnings.append(
                        ValidationIssue(
                            category=ValidationErrorCategory.MALFORMED_PAYLOAD,
                            field=f"metadata.source_fields.{sf_key}",
                            message=f"Sysmon {sf_key} contains unsafe control characters; cleared",
                            severity="warning",
                        )
                    )
                    source_fields[sf_key] = None
                else:
                    source_fields[sf_key] = redact_command_line(sf_stripped)
    source_fields["EventID"] = event_id_str
    if event_type == "unknown":
        source_fields["original_event_type"] = f"sysmon_event_id_{event_id_str}"

    severity = _SYSMON_SEVERITY_MAP.get(event_type, 1)

    source_event_id = _sanitize_source_event_id(parsed.get("EventRecordID"), warnings)

    metadata: Dict[str, Any] = {
        "ingest_time": envelope["ingest_time"],
        "pipeline_version": PIPELINE_VERSION,
        "raw_hash": envelope["raw_hash"],
        "sensor_id": envelope["sensor_id"],
        "source_event_id": source_event_id,
        "process_path": process_path,
        "parent_process": parent_process,
        "pid": _safe_nonneg_int(event_data.get("ProcessId")),
        "parent_pid": _safe_nonneg_int(event_data.get("ParentProcessId")),
        "user_domain": user_domain,
        "hashes": hashes_map,
        "source_fields": source_fields,
        "tags": [],
    }

    return {
        "timestamp": timestamp,
        "source": SourceTypeEnum.SYSMON,
        "event_category": _derive_event_category(event_type),
        "event_type": event_type,
        "host": host,
        "severity": severity,
        "user": user,
        "source_ip": _normalize_ip(event_data.get("SourceIp"), "source_ip", warnings),
        "destination_ip": _normalize_ip(event_data.get("DestinationIp"), "destination_ip", warnings),
        "source_port": _normalize_port(event_data.get("SourcePort"), "source_port", warnings),
        "destination_port": _normalize_port(event_data.get("DestinationPort"), "destination_port", warnings),
        "protocol": _normalize_protocol(event_data.get("Protocol"), warnings),
        "process": process,
        "file_hash": file_hash,
        "domain": _normalize_domain(event_data.get("QueryName")),
        "command_line": command_line,
        "metadata": metadata,
    }, None


def _infer_zeek_log_type(parsed: Dict[str, Any]) -> Optional[str]:
    ok_type, resolved, _ = resolve_zeek_log_type(parsed)
    return resolved if ok_type else None


def _map_zeek(
    parsed: Dict[str, Any],
    envelope: Dict[str, Any],
    warnings: List[ValidationIssue],
    *,
    naive_fallback_tz: Optional[tzinfo] = None,
) -> Tuple[Optional[Dict[str, Any]], Optional[ValidationIssue]]:
    timestamp = _normalize_timestamp(
        parsed.get("ts"),
        naive_fallback_tz=naive_fallback_tz,
        warnings=warnings,
    )
    if timestamp is None:
        return None, ValidationIssue(
            category=ValidationErrorCategory.INVALID_TIMESTAMP,
            field="timestamp",
            message="Zeek event missing or invalid 'ts' timestamp",
            severity="error",
        )

    ok_type, log_type, type_err = resolve_zeek_log_type(parsed)
    if not ok_type:
        return None, ValidationIssue(
            category=ValidationErrorCategory.MALFORMED_PAYLOAD,
            field="log_type",
            message=type_err or "Zeek event contains invalid or conflicting log_type metadata",
            severity="error",
        )
    if log_type and log_type in _ZEEK_LOG_TYPE_MAP:
        event_type = _ZEEK_LOG_TYPE_MAP[log_type]
    else:
        event_type = "unknown"
        warnings.append(
            ValidationIssue(
                category=ValidationErrorCategory.INVALID_SCHEMA_TYPE,
                field="event_type",
                message="Unrecognized Zeek log type; mapped to 'unknown'",
                severity="warning",
            )
        )

    file_hash: Optional[str] = None
    hashes_map: Dict[str, str] = {}
    for algo in ("sha256", "sha1", "md5"):
        if algo in parsed:
            clean_digest = _sanitize_hash_digest(algo, parsed.get(algo), warnings)
            if clean_digest is not None:
                hashes_map[algo] = clean_digest
    for preferred in ("sha256", "sha1", "md5"):
        if preferred in hashes_map:
            file_hash = f"{preferred}:{hashes_map[preferred]}"
            break

    severity = 1
    if log_type == "weird":
        severity = 2
    elif log_type == "notice":
        notice_sev = str(parsed.get("severity", "")).strip().lower()
        severity = _ZEEK_NOTICE_SEVERITY_MAP.get(notice_sev, 2)

    mapped_keys = {
        "ts",
        "id.orig_h",
        "id.orig_p",
        "id.resp_h",
        "id.resp_p",
        "proto",
        "service",
        "query",
        "host",
        "server_name",
        "sha256",
        "sha1",
        "md5",
    }
    source_fields = {k: v for k, v in parsed.items() if k not in mapped_keys}
    if log_type is not None:
        source_fields["log_type"] = log_type
    if parsed.get("log_format") == "zeek_tsv":
        if parsed.get("service"):
            source_fields["service"] = parsed["service"]
        if "query" in parsed:
            source_fields["query"] = parsed["query"]
        if log_type == "http" and "host" in parsed:
            source_fields["host"] = parsed["host"]
        if log_type in ("ssl", "tls") and "server_name" in parsed:
            source_fields["server_name"] = parsed["server_name"]
    if event_type == "unknown" and log_type is not None:
        source_fields["original_event_type"] = log_type

    raw_event_id_val = parsed.get("uid")
    if raw_event_id_val is None and log_type == "files":
        raw_event_id_val = parsed.get("fuid")

    metadata: Dict[str, Any] = {
        "ingest_time": envelope["ingest_time"],
        "pipeline_version": PIPELINE_VERSION,
        "raw_hash": envelope["raw_hash"],
        "sensor_id": envelope["sensor_id"],
        "source_event_id": _sanitize_source_event_id(raw_event_id_val, warnings),
        "hashes": hashes_map or None,
        "source_fields": source_fields,
        "tags": [],
    }
    if log_type == "notice" and parsed.get("severity") is not None:
        metadata["source_severity"] = _sanitize_source_severity(
            parsed.get("severity"), warnings
        )

    domain_key = _ZEEK_DOMAIN_KEY_BY_LOG_TYPE.get(log_type or "")
    domain = _normalize_domain(parsed.get(domain_key)) if domain_key else None

    raw_src_ip = parsed.get("id.orig_h")
    raw_dst_ip = parsed.get("id.resp_h")
    if log_type == "notice":
        if raw_src_ip is None:
            raw_src_ip = parsed.get("src")
        if raw_dst_ip is None:
            raw_dst_ip = parsed.get("dst")

    return {
        "timestamp": timestamp,
        "source": SourceTypeEnum.ZEEK,
        "event_category": _derive_event_category(event_type),
        "event_type": event_type,
        "host": envelope["sensor_id"],
        "severity": severity,
        "user": None,
        "source_ip": _normalize_ip(raw_src_ip, "source_ip", warnings),
        "destination_ip": _normalize_ip(raw_dst_ip, "destination_ip", warnings),
        "source_port": _normalize_port(parsed.get("id.orig_p"), "source_port", warnings),
        "destination_port": _normalize_port(parsed.get("id.resp_p"), "destination_port", warnings),
        "protocol": _normalize_protocol(parsed.get("service") or parsed.get("proto"), warnings),
        "process": None,
        "file_hash": file_hash,
        "domain": domain,
        "command_line": None,
        "metadata": metadata,
    }, None


_AUTH_OUTCOME_MAP: Dict[str, Tuple[str, int]] = {
    "success": ("auth.logon", 1),
    "logoff": ("auth.logoff", 1),
    "failure": ("auth.failure", 2),
}

_WINDOWS_LOGON_TYPE_MAP: Dict[int, str] = {
    0: "system",
    2: "interactive",
    3: "network",
    4: "batch",
    5: "service",
    7: "unlock",
    8: "network_cleartext",
    9: "new_credentials",
    10: "remote_interactive",
    11: "cached_interactive",
    12: "cached_remote_interactive",
    13: "cached_unlock",
}

_WINDOWS_AUTH_EVENT_ACTIONS: Dict[str, Tuple[str, Optional[str]]] = {
    "4624": ("logon", "success"),
    "4625": ("logon_failed", "failure"),
    "4634": ("logoff", "logoff"),
    "4648": ("explicit_credential_logon", "success"),
    "4768": ("kerberos_tgt_request", None),
    "4769": ("kerberos_service_ticket_request", None),
    "4776": ("credential_validation", None),
}


def _clean_unset_placeholder(value: Any) -> Optional[str]:
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    if not cleaned or cleaned.lower() in _UNSET_PLACEHOLDERS:
        return None
    return cleaned


def _parse_windows_status_nonzero(status_val: Any) -> Optional[bool]:
    cleaned = _clean_unset_placeholder(status_val)
    if cleaned is None:
        return None
    lower = cleaned.lower()
    if lower.startswith("0x"):
        hex_digits = lower[2:]
        if not hex_digits or len(hex_digits) > 16 or not re.fullmatch(r"[0-9a-f]+", hex_digits):
            return None
        return int(hex_digits, 16) != 0
    if re.fullmatch(r"\d{1,12}", lower):
        return int(lower) != 0
    return None


def _normalize_target_user_and_domain(
    raw_user: Any, raw_domain: Any
) -> Tuple[Optional[str], Optional[str]]:
    clean_user_in = _clean_unset_placeholder(raw_user)
    user, inline_domain = _normalize_user(clean_user_in)
    explicit_domain = _clean_unset_placeholder(raw_domain)
    if explicit_domain and has_unsafe_control_chars(explicit_domain):
        explicit_domain = None
    return user, (inline_domain or explicit_domain)


def _map_windows_event_log(
    parsed: Dict[str, Any],
    envelope: Dict[str, Any],
    warnings: List[ValidationIssue],
    *,
    naive_fallback_tz: Optional[tzinfo] = None,
) -> Tuple[Optional[Dict[str, Any]], Optional[ValidationIssue]]:
    event_id_str = str(parsed.get("EventID", "")).strip()
    if (
        not re.fullmatch(r"\d+", event_id_str)
        or len(event_id_str) > 10
        or int(event_id_str) <= 0
    ):
        return None, ValidationIssue(
            category=ValidationErrorCategory.MALFORMED_PAYLOAD,
            field="EventID",
            message="Windows EventLog event missing valid positive integer 'System.EventID'",
            severity="error",
        )
    if event_id_str not in _WINDOWS_AUTH_EVENT_ACTIONS:
        return None, ValidationIssue(
            category=ValidationErrorCategory.UNSUPPORTED_SOURCE_TYPE,
            field="EventID",
            message=f"Unsupported Windows EventLog EventID '{event_id_str}'",
            severity="error",
        )

    timestamp = _normalize_timestamp(
        parsed.get("TimeCreated"),
        naive_fallback_tz=naive_fallback_tz,
        warnings=warnings,
    )
    if timestamp is None:
        return None, ValidationIssue(
            category=ValidationErrorCategory.INVALID_TIMESTAMP,
            field="timestamp",
            message="Windows EventLog event missing or invalid UTC ISO 8601 'System.TimeCreated'",
            severity="error",
        )

    host = _sanitize_host(parsed.get("Computer"), envelope["sensor_id"], warnings)
    event_data = parsed.get("EventData") if isinstance(parsed.get("EventData"), dict) else {}

    action, fixed_outcome = _WINDOWS_AUTH_EVENT_ACTIONS[event_id_str]
    if fixed_outcome is not None:
        outcome = fixed_outcome
    else:
        status_nonzero = _parse_windows_status_nonzero(event_data.get("Status"))
        sub_status_nonzero = _parse_windows_status_nonzero(event_data.get("SubStatus"))
        if status_nonzero is True or (status_nonzero is None and sub_status_nonzero is True):
            outcome = "failure"
        else:
            outcome = "success"

    event_type, severity = _AUTH_OUTCOME_MAP[outcome]
    user, user_domain = _normalize_target_user_and_domain(
        event_data.get("TargetUserName"),
        event_data.get("TargetDomainName"),
    )

    raw_ip = _clean_unset_placeholder(event_data.get("IpAddress"))
    raw_port = _clean_unset_placeholder(event_data.get("IpPort"))
    source_event_id = _sanitize_source_event_id(parsed.get("EventRecordID"), warnings)

    source_fields: Dict[str, Any] = dict(event_data)
    source_fields["EventID"] = event_id_str
    source_fields["auth_format"] = "windows_event_log_xml"
    source_fields["action"] = action
    source_fields["outcome"] = outcome
    if parsed.get("Channel"):
        source_fields["Channel"] = parsed["Channel"]
    if parsed.get("Provider"):
        source_fields["Provider"] = parsed["Provider"]

    raw_logon_type = _clean_unset_placeholder(event_data.get("LogonType"))
    if raw_logon_type is not None and re.fullmatch(r"\d{1,10}", raw_logon_type):
        logon_type_num = int(raw_logon_type)
        source_fields["logon_type"] = logon_type_num
        if logon_type_num in _WINDOWS_LOGON_TYPE_MAP:
            source_fields["logon_type_name"] = _WINDOWS_LOGON_TYPE_MAP[logon_type_num]

    metadata: Dict[str, Any] = {
        "ingest_time": envelope["ingest_time"],
        "pipeline_version": PIPELINE_VERSION,
        "raw_hash": envelope["raw_hash"],
        "sensor_id": envelope["sensor_id"],
        "source_event_id": source_event_id,
        "user_domain": user_domain,
        "source_fields": source_fields,
        "tags": [],
    }

    return {
        "timestamp": timestamp,
        "source": SourceTypeEnum.WINDOWS_EVENT_LOG,
        "event_category": EventCategoryEnum.AUTH,
        "event_type": event_type,
        "host": host,
        "severity": severity,
        "user": user,
        "source_ip": _normalize_ip(raw_ip, "source_ip", warnings),
        "destination_ip": None,
        "source_port": _normalize_port(raw_port, "source_port", warnings),
        "destination_port": None,
        "protocol": None,
        "process": None,
        "file_hash": None,
        "domain": None,
        "command_line": None,
        "metadata": metadata,
    }, None


def _map_auth(
    parsed: Dict[str, Any],
    envelope: Dict[str, Any],
    warnings: List[ValidationIssue],
    *,
    naive_fallback_tz: Optional[tzinfo] = None,
) -> Tuple[Optional[Dict[str, Any]], Optional[ValidationIssue]]:
    timestamp = _normalize_timestamp(
        parsed.get("timestamp"),
        naive_fallback_tz=naive_fallback_tz,
        warnings=warnings,
    )
    if timestamp is None:
        return None, ValidationIssue(
            category=ValidationErrorCategory.INVALID_TIMESTAMP,
            field="timestamp",
            message="Auth event missing or invalid UTC ISO 8601 timestamp",
            severity="error",
        )

    outcome = str(parsed.get("outcome", "")).strip().lower()
    if outcome not in _AUTH_OUTCOME_MAP:
        return None, ValidationIssue(
            category=ValidationErrorCategory.MALFORMED_PAYLOAD,
            field="outcome",
            message="Auth event missing recognized authentication outcome",
            severity="error",
        )

    event_type, severity = _AUTH_OUTCOME_MAP[outcome]
    host = _sanitize_host(parsed.get("host"), envelope["sensor_id"], warnings)

    raw_user = parsed.get("user")
    user, user_domain = _normalize_user(None if raw_user == "-" else raw_user)
    process, _ = _extract_basename(parsed.get("program"))

    source_event_id = _sanitize_source_event_id(parsed.get("source_event_id"), warnings)

    raw_command = parsed.get("command")
    redacted_command: Optional[str] = None
    if isinstance(raw_command, str) and raw_command.strip():
        cmd_clean = raw_command.strip()
        if not has_unsafe_control_chars(cmd_clean):
            redacted_command = redact_command_line(cmd_clean)

    source_fields = {
        k: v
        for k, v in parsed.items()
        if k
        in (
            "auth_format",
            "action",
            "outcome",
            "auth_method",
            "invalid_user",
            "program",
            "target_user",
            "tty",
            "working_directory",
            "failure_reason",
            "message",
        )
        and v is not None
    }
    if redacted_command is not None:
        source_fields["command"] = redacted_command
    if parsed.get("program") == "sudo" and isinstance(source_fields.get("message"), str):
        # Ensure short `-p` password flags in raw sudo `COMMAND=...` tails are redacted consistently.
        msg_text = source_fields["message"]
        if isinstance(raw_command, str) and raw_command.strip() and redacted_command is None:
            source_fields["message"] = re.sub(
                r"((?:^|;\s*)COMMAND=).+$",
                r"\1[REDACTED]",
                msg_text,
            )
        else:
            source_fields["message"] = re.sub(
                r"((?:^|;\s*)COMMAND=)(.+)$",
                lambda m: m.group(1) + redact_command_line(m.group(2)),
                msg_text,
            )

    metadata: Dict[str, Any] = {
        "ingest_time": envelope["ingest_time"],
        "pipeline_version": PIPELINE_VERSION,
        "raw_hash": envelope["raw_hash"],
        "sensor_id": envelope["sensor_id"],
        "source_event_id": source_event_id,
        "pid": _safe_nonneg_int(parsed.get("pid")),
        "user_domain": user_domain,
        "source_fields": source_fields,
        "tags": [],
    }

    return {
        "timestamp": timestamp,
        "source": SourceTypeEnum.AUTH,
        "event_category": _derive_event_category(event_type),
        "event_type": event_type,
        "host": host,
        "severity": severity,
        "user": user,
        "source_ip": _normalize_ip(parsed.get("source_ip"), "source_ip", warnings),
        "destination_ip": None,
        "source_port": _normalize_port(parsed.get("source_port"), "source_port", warnings),
        "destination_port": None,
        "protocol": _normalize_protocol(parsed.get("protocol"), warnings),
        "process": process,
        "file_hash": None,
        "domain": None,
        "command_line": redacted_command if parsed.get("program") == "sudo" else None,
        "metadata": metadata,
    }, None


class DeterministicEventNormalizer:
    """
    Deterministic normalizer implementing EventNormalizerProtocol and providing
    structured NormalizationResult responses for backend and frontend use.
    """

    def __init__(
        self,
        parser: Optional[DeterministicSourceParser] = None,
        *,
        naive_timestamp_timezone: Optional[Union[str, tzinfo]] = None,
    ) -> None:
        self._parser = parser or DeterministicSourceParser()
        self._naive_fallback_tz = _resolve_fallback_timezone(naive_timestamp_timezone)

    def normalize(
        self, parsed_event: Dict[str, Any], ingestion_envelope: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        EventNormalizerProtocol-compliant method mapping ParsedEvent + IngestionEnvelope
        into a NormalizedSecurityEvent dictionary.
        """
        source_type = str(ingestion_envelope.get("source_type", "")).lower()
        source_fields = parsed_event.get("source_fields", parsed_event)
        warnings: List[ValidationIssue] = []

        mapped, err = self._map_by_source(
            source_type,
            source_fields,
            ingestion_envelope,
            warnings,
            naive_fallback_tz=self._naive_fallback_tz,
        )
        if err is not None or mapped is None:
            raise ValueError(err.message if err else "Normalization failed")

        raw_event_text, raw_truncated = truncate_utf8_bytes(
            ingestion_envelope["raw_payload"], MAX_RAW_PAYLOAD_BYTES
        )
        mapped["metadata"]["raw_truncated"] = bool(raw_truncated)
        raw_env_meta = (
            ingestion_envelope.get("metadata")
            if isinstance(ingestion_envelope, dict)
            else None
        )
        if isinstance(raw_env_meta, dict) and isinstance(
            raw_env_meta.get("possible_duplicate"), bool
        ):
            mapped["metadata"]["possible_duplicate"] = raw_env_meta["possible_duplicate"]

        event = NormalizedSecurityEvent(
            event_id=str(uuid.uuid4()),
            ingestion_id=ingestion_envelope["ingestion_id"],
            raw_event=raw_event_text,
            **mapped,
        )
        return event.model_dump()

    def normalize_envelope(
        self,
        envelope: Union[IngestionEnvelope, Dict[str, Any]],
        *,
        event_id: Optional[str] = None,
        verify_raw_hash: bool = True,
    ) -> NormalizationResult:
        """
        Validate an IngestionEnvelope, parse raw_payload deterministically, and
        produce a structured NormalizationResult.
        """
        envelope_dict = envelope.model_dump() if isinstance(envelope, BaseModel) else envelope

        validation = validate_ingestion_envelope(
            envelope_dict, verify_raw_hash=verify_raw_hash
        )
        if not validation.valid or validation.envelope is None:
            status = (
                NormalizationStatusEnum.UNSUPPORTED
                if any(
                    e.category == ValidationErrorCategory.UNSUPPORTED_SOURCE_TYPE
                    for e in validation.errors
                )
                else NormalizationStatusEnum.FAILED
            )
            return NormalizationResult(
                normalization_status=status,
                ingestion_id=validation.ingestion_id,
                sensor_id=envelope_dict.get("sensor_id") if isinstance(envelope_dict, dict) else None,
                source_type=str(envelope_dict.get("source_type")) if isinstance(envelope_dict, dict) and envelope_dict.get("source_type") is not None else None,
                raw_hash=validation.raw_hash,
                errors=validation.errors,
                warnings=validation.warnings,
            )

        env = validation.envelope
        env_data = env.model_dump()
        source_type = env_data["source_type"]

        if source_type not in SUPPORTED_PARSER_SOURCES:
            return NormalizationResult(
                normalization_status=NormalizationStatusEnum.UNSUPPORTED,
                ingestion_id=env.ingestion_id,
                sensor_id=env.sensor_id,
                source_type=source_type,
                raw_hash=env.raw_hash,
                errors=[
                    ValidationIssue(
                        category=ValidationErrorCategory.UNSUPPORTED_SOURCE_TYPE,
                        field="source_type",
                        message=f"Source type '{source_type}' does not have a Day 7 normalization mapping",
                        severity="error",
                    )
                ],
                warnings=validation.warnings,
            )

        ok, parsed, parse_err = self._parser.parse(env.raw_payload, source_type)
        if not ok or parsed is None:
            is_unsupported_format = (
                (
                    source_type == "zeek"
                    and isinstance(parse_err, str)
                    and parse_err.startswith("Unsupported Zeek TSV")
                )
                or (
                    source_type == "windows_event_log"
                    and isinstance(parse_err, str)
                    and parse_err.startswith("Unsupported Windows EventLog EventID")
                )
            )
            return NormalizationResult(
                normalization_status=(
                    NormalizationStatusEnum.UNSUPPORTED
                    if is_unsupported_format
                    else NormalizationStatusEnum.FAILED
                ),
                ingestion_id=env.ingestion_id,
                sensor_id=env.sensor_id,
                source_type=source_type,
                raw_hash=env.raw_hash,
                errors=[
                    ValidationIssue(
                        category=(
                            ValidationErrorCategory.UNSUPPORTED_SOURCE_TYPE
                            if is_unsupported_format
                            else ValidationErrorCategory.MALFORMED_PAYLOAD
                        ),
                        field="raw_payload",
                        message=parse_err or "Failed to parse raw_payload",
                        severity="error",
                    )
                ],
                warnings=validation.warnings,
            )

        warnings: List[ValidationIssue] = list(validation.warnings)
        mapped, map_err = self._map_by_source(
            source_type,
            parsed,
            env_data,
            warnings,
            naive_fallback_tz=self._naive_fallback_tz,
        )
        if map_err is not None or mapped is None:
            status = (
                NormalizationStatusEnum.UNSUPPORTED
                if map_err and map_err.category == ValidationErrorCategory.UNSUPPORTED_SOURCE_TYPE
                else NormalizationStatusEnum.FAILED
            )
            return NormalizationResult(
                normalization_status=status,
                ingestion_id=env.ingestion_id,
                sensor_id=env.sensor_id,
                source_type=source_type,
                raw_hash=env.raw_hash,
                errors=[map_err] if map_err else [],
                warnings=warnings,
            )

        raw_event_text, truncated_now = truncate_utf8_bytes(
            env.raw_payload, MAX_RAW_PAYLOAD_BYTES
        )
        mapped["metadata"]["raw_truncated"] = bool(truncated_now or validation.raw_truncated)
        raw_env_meta = envelope_dict.get("metadata") if isinstance(envelope_dict, dict) else None
        if isinstance(raw_env_meta, dict) and isinstance(
            raw_env_meta.get("possible_duplicate"), bool
        ):
            mapped["metadata"]["possible_duplicate"] = raw_env_meta["possible_duplicate"]

        event = NormalizedSecurityEvent(
            event_id=event_id or str(uuid.uuid4()),
            ingestion_id=env.ingestion_id,
            raw_event=raw_event_text,
            **mapped,
        )

        norm_status = (
            NormalizationStatusEnum.NORMALIZED_WITH_WARNINGS
            if warnings
            else NormalizationStatusEnum.NORMALIZED
        )
        return NormalizationResult(
            normalization_status=norm_status,
            event=event,
            ingestion_id=env.ingestion_id,
            sensor_id=env.sensor_id,
            source_type=source_type,
            raw_hash=env.raw_hash,
            errors=[],
            warnings=warnings,
        )

    @staticmethod
    def _map_by_source(
        source_type: str,
        parsed: Dict[str, Any],
        envelope: Dict[str, Any],
        warnings: List[ValidationIssue],
        *,
        naive_fallback_tz: Optional[tzinfo] = None,
    ) -> Tuple[Optional[Dict[str, Any]], Optional[ValidationIssue]]:
        if source_type == "suricata":
            mapped, issue = _map_suricata(
                parsed, envelope, warnings, naive_fallback_tz=naive_fallback_tz
            )
        elif source_type == "sysmon":
            mapped, issue = _map_sysmon(
                parsed, envelope, warnings, naive_fallback_tz=naive_fallback_tz
            )
        elif source_type == "zeek":
            mapped, issue = _map_zeek(
                parsed, envelope, warnings, naive_fallback_tz=naive_fallback_tz
            )
        elif source_type == "auth":
            mapped, issue = _map_auth(
                parsed, envelope, warnings, naive_fallback_tz=naive_fallback_tz
            )
        elif source_type == "windows_event_log":
            mapped, issue = _map_windows_event_log(
                parsed, envelope, warnings, naive_fallback_tz=naive_fallback_tz
            )
        else:
            return None, ValidationIssue(
                category=ValidationErrorCategory.UNSUPPORTED_SOURCE_TYPE,
                field="source_type",
                message=f"Unsupported source_type '{source_type}'",
                severity="error",
            )
        if mapped is not None:
            if isinstance(mapped.get("command_line"), str):
                mapped["command_line"] = redact_command_line(mapped["command_line"])
            if isinstance(mapped.get("metadata"), dict):
                mapped["metadata"] = redact_sensitive_metadata(mapped["metadata"])
        return mapped, issue
