"""
AutoSOC - Deterministic Security Event Feature Extractor (Day 36 / Week 6 Foundation)

Implements `FeatureExtractorProtocol` to derive deterministic `EventFeatures`
(`categorical`, `network`, `process`, `file`, `dns`, `temporal`) from validated
`NormalizedSecurityEvent` records without mutating input events, running
detection logic, executing rolling-window behavioral baselines, or making network/DB calls.
"""

from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
import ipaddress
import math
import ntpath
import posixpath
import re
from typing import Any, Dict, FrozenSet, Optional, Sequence, Tuple, Union

from pydantic import BaseModel

from app.events.models import NormalizedEvent
from app.events.parser import SUPPORTED_PARSER_SOURCES
from app.events.schemas import (
    CategoricalFeatures,
    DnsFeatures,
    EventCategoryEnum,
    EventFeatures,
    FileFeatures,
    NetworkFeatures,
    ProcessFeatures,
    TemporalFeatures,
)
from app.events.validation import UNSUPPORTED_SOURCE_TYPES, has_unsafe_control_chars

# Default internal ranges excluding RFC 5737 / RFC 3849 test-net documentation blocks
DEFAULT_INTERNAL_IPV4_CIDRS: Tuple[str, ...] = (
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "127.0.0.0/8",
    "169.254.0.0/16",
)

DEFAULT_INTERNAL_IPV6_CIDRS: Tuple[str, ...] = (
    "fc00::/7",
    "::1/128",
    "fe80::/10",
)

DEFAULT_SUSPICIOUS_PORTS: FrozenSet[int] = frozenset(
    {4444, 1337, 31337, 5555, 6666, 6667, 9001, 9050, 12345, 54321}
)

DEFAULT_LOLBIN_NAMES: FrozenSet[str] = frozenset(
    {
        "bitsadmin.exe",
        "certutil.exe",
        "cmd.exe",
        "cscript.exe",
        "curl.exe",
        "forfiles.exe",
        "installutil.exe",
        "msbuild.exe",
        "mshta.exe",
        "msiexec.exe",
        "pcalua.exe",
        "powershell.exe",
        "pwsh.exe",
        "regasm.exe",
        "regsvcs.exe",
        "regsvr32.exe",
        "rundll32.exe",
        "schtasks.exe",
        "wget.exe",
        "wmic.exe",
        "wscript.exe",
    }
)

_SCRIPT_OR_PROXY_CHILDREN: FrozenSet[str] = frozenset(
    {
        "certutil.exe",
        "cmd.exe",
        "cscript.exe",
        "mshta.exe",
        "powershell.exe",
        "pwsh.exe",
        "regsvr32.exe",
        "rundll32.exe",
        "wmic.exe",
        "wscript.exe",
    }
)

_OFFICE_AND_READER_PARENTS: FrozenSet[str] = (
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "outlook.exe",
    "onenote.exe",
    "msaccess.exe",
    "mspub.exe",
    "acrord32.exe",
    "acrobat.exe",
)

_SERVER_DAEMON_PARENTS: FrozenSet[str] = (
    "w3wp.exe",
    "sqlservr.exe",
    "services.exe",
    "spoolsv.exe",
    "httpd.exe",
    "nginx.exe",
    "tomcat9.exe",
    "javaw.exe",
)

DEFAULT_SUSPICIOUS_PARENT_CHILD_PAIRS: FrozenSet[Tuple[str, str]] = frozenset(
    {
        (parent, child)
        for parent in (*_OFFICE_AND_READER_PARENTS, *_SERVER_DAEMON_PARENTS)
        for child in _SCRIPT_OR_PROXY_CHILDREN
    }
    | {
        ("w3wp.exe", "bash"),
        ("w3wp.exe", "sh"),
        ("httpd.exe", "bash"),
        ("httpd.exe", "sh"),
        ("nginx.exe", "bash"),
        ("nginx.exe", "sh"),
        ("mshta.exe", "powershell.exe"),
        ("mshta.exe", "pwsh.exe"),
        ("mshta.exe", "cmd.exe"),
        ("wscript.exe", "powershell.exe"),
        ("cscript.exe", "powershell.exe"),
    }
)

_ELIGIBLE_NORMALIZATION_STATUSES: FrozenSet[str] = frozenset(
    {"normalized", "normalized_with_warnings"}
)
_EXCLUDED_DISPOSITIONS: FrozenSet[str] = frozenset({"rejected", "failed", "unsupported"})
_SUPPORTED_FEATURE_SOURCES: FrozenSet[str] = frozenset(SUPPORTED_PARSER_SOURCES) - frozenset(
    s.value for s in UNSUPPORTED_SOURCE_TYPES
)
_ALLOWED_CATEGORIES: FrozenSet[str] = frozenset(c.value for c in EventCategoryEnum)
_UNSET_PLACEHOLDERS: FrozenSet[str] = frozenset(
    {"-", "(empty)", "null", "none", "n/a", "unknown"}
)

_ENCODED_COMMAND_FLAG_RE = re.compile(
    r"(?i)(?:^|\s)(?:[-/](?:ec|en(?:c(?:o(?:d(?:e(?:d(?:c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?)?)?)?)?)?)?)"
    r"(?:\s+[A-Za-z0-9+/=]{8,}|\s+\[REDACTED\])|[-/]e\s+[A-Za-z0-9+/]{16,}={0,2})"
)
_BASE64_API_RE = re.compile(
    r"(?i)(?:frombase64string|convert\.frombase64string|--decode\b|-base64\b)"
)
_PS_B64_PREFIX_RE = re.compile(
    r"(?:^|\s)(?:SQBFAFg|JAB|SUVY|aQBlAHg|cwB0AGEAcgB0|dAByAHk)[A-Za-z0-9+/=]{12,}"
)
_SAFE_FILE_EXT_RE = re.compile(r"^\.[a-z0-9]{1,16}$")


class FeatureExtractionError(ValueError):
    """Raised when an event is ineligible or invalid for deterministic feature extraction."""


@dataclass(frozen=True)
class FeatureExtractionConfig:
    """Explicit immutable configuration for deterministic feature derivation."""

    internal_ipv4_cidrs: Tuple[str, ...] = DEFAULT_INTERNAL_IPV4_CIDRS
    internal_ipv6_cidrs: Tuple[str, ...] = DEFAULT_INTERNAL_IPV6_CIDRS
    suspicious_ports: FrozenSet[int] = DEFAULT_SUSPICIOUS_PORTS
    lolbin_names: FrozenSet[str] = DEFAULT_LOLBIN_NAMES
    suspicious_parent_child_pairs: FrozenSet[Tuple[str, str]] = (
        DEFAULT_SUSPICIOUS_PARENT_CHILD_PAIRS
    )
    business_hours_start: int = 9
    business_hours_end: int = 17
    business_days: FrozenSet[int] = frozenset({0, 1, 2, 3, 4})


def _clean_str(value: Any) -> Optional[str]:
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    if not stripped or has_unsafe_control_chars(stripped):
        return None
    if stripped.lower() in _UNSET_PLACEHOLDERS:
        return None
    return stripped


def _enum_str(value: Any) -> Optional[str]:
    if isinstance(value, Enum):
        value = value.value
    if not isinstance(value, str):
        return None
    cleaned = value.strip().lower()
    if not cleaned or has_unsafe_control_chars(cleaned):
        return None
    return cleaned


def _parse_strict_utc_timestamp(value: Any) -> Optional[datetime]:
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return None
        return value.astimezone(timezone.utc)
    if not isinstance(value, str) or not value.strip():
        return None
    raw = value.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    elif not (raw.endswith("+00:00") or raw.endswith("-00:00")):
        try:
            probe = datetime.fromisoformat(raw)
        except ValueError:
            return None
        if probe.tzinfo is None:
            return None
        return probe.astimezone(timezone.utc)
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    return dt.astimezone(timezone.utc)


def _extract_basename_lower(value: Any) -> Optional[str]:
    cleaned = _clean_str(value)
    if cleaned is None:
        return None
    base = ntpath.basename(cleaned) if "\\" in cleaned else posixpath.basename(cleaned)
    base_clean = base.strip().lower()
    if not base_clean or base_clean in _UNSET_PLACEHOLDERS:
        return None
    return base_clean


def _normalize_domain_for_features(value: Any) -> Optional[str]:
    cleaned = _clean_str(value)
    if cleaned is None or any(ch.isspace() for ch in cleaned):
        return None
    fqdn = cleaned.rstrip(".").lower()
    if not fqdn or fqdn in _UNSET_PLACEHOLDERS:
        return None
    return fqdn


def _compute_shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    total = len(text)
    counts = Counter(text)
    entropy = 0.0
    for count in counts.values():
        prob = count / total
        entropy -= prob * math.log2(prob)
    if abs(entropy) < 1e-12:
        return 0.0
    return round(entropy, 6)


def _extract_file_extension(event_dict: Dict[str, Any], meta: Dict[str, Any]) -> Optional[str]:
    source_fields = meta.get("source_fields") if isinstance(meta.get("source_fields"), dict) else {}
    fileinfo = source_fields.get("fileinfo") if isinstance(source_fields.get("fileinfo"), dict) else {}
    candidates = (
        source_fields.get("TargetFilename"),
        source_fields.get("target_filename"),
        source_fields.get("filename"),
        fileinfo.get("filename"),
        meta.get("process_path"),
    )
    for raw_path in candidates:
        cleaned = _clean_str(raw_path)
        if cleaned is None:
            continue
        base = ntpath.basename(cleaned) if "\\" in cleaned else posixpath.basename(cleaned)
        if not base or "." not in base or base.startswith(".") and base.count(".") == 1:
            continue
        _, ext = posixpath.splitext(base.lower())
        if _SAFE_FILE_EXT_RE.fullmatch(ext):
            return ext
    return None


def _coerce_event_mapping(normalized_event: Any) -> Dict[str, Any]:
    """Validate and extract an immutable normalized event snapshot without mutating caller input."""
    if isinstance(normalized_event, NormalizedEvent):
        norm_status = _enum_str(normalized_event.normalization_status)
        if norm_status not in _ELIGIBLE_NORMALIZATION_STATUSES:
            raise FeatureExtractionError("Event is not normalized for feature extraction")
        data: Dict[str, Any] = {
            "event_id": normalized_event.event_id,
            "ingestion_id": normalized_event.ingestion_id,
            "timestamp": normalized_event.event_timestamp,
            "source": normalized_event.source_type,
            "event_category": normalized_event.event_category,
            "event_type": normalized_event.event_type,
            "host": normalized_event.host,
            "user": normalized_event.user_name,
            "source_ip": normalized_event.source_ip,
            "destination_ip": normalized_event.destination_ip,
            "source_port": normalized_event.source_port,
            "destination_port": normalized_event.destination_port,
            "protocol": normalized_event.protocol,
            "process": normalized_event.process,
            "file_hash": normalized_event.file_hash,
            "domain": normalized_event.domain,
            "command_line": normalized_event.command_line,
            "severity": normalized_event.severity,
            "metadata": dict(normalized_event.event_metadata or {}),
        }
    else:
        raw_dict = (
            normalized_event.model_dump()
            if isinstance(normalized_event, BaseModel)
            else normalized_event
        )
        if not isinstance(raw_dict, dict):
            raise FeatureExtractionError("normalized_event must be a mapping or model instance")

        disposition = _enum_str(raw_dict.get("disposition"))
        if disposition in _EXCLUDED_DISPOSITIONS:
            raise FeatureExtractionError("Rejected or unsupported event cannot extract features")

        norm_status = _enum_str(raw_dict.get("normalization_status"))
        if "normalization_status" in raw_dict and "event" in raw_dict and "event_id" not in raw_dict:
            if norm_status not in _ELIGIBLE_NORMALIZATION_STATUSES:
                raise FeatureExtractionError("NormalizationResult is not eligible for feature extraction")
            inner = raw_dict.get("event")
            inner_dict = inner.model_dump() if isinstance(inner, BaseModel) else inner
            if not isinstance(inner_dict, dict):
                raise FeatureExtractionError("NormalizationResult missing normalized event payload")
            raw_dict = inner_dict
        elif norm_status is not None and norm_status not in _ELIGIBLE_NORMALIZATION_STATUSES:
            raise FeatureExtractionError("Event normalization_status is not eligible for feature extraction")

        raw_source = raw_dict.get("source") if raw_dict.get("source") is not None else raw_dict.get("source_type")
        raw_ts = raw_dict.get("timestamp") if "timestamp" in raw_dict else raw_dict.get("event_timestamp")
        raw_meta = raw_dict.get("metadata") if isinstance(raw_dict.get("metadata"), dict) else raw_dict.get("event_metadata")
        data = {
            "event_id": raw_dict.get("event_id"),
            "ingestion_id": raw_dict.get("ingestion_id"),
            "timestamp": raw_ts,
            "source": raw_source,
            "event_category": raw_dict.get("event_category"),
            "event_type": raw_dict.get("event_type"),
            "host": raw_dict.get("host"),
            "user": raw_dict.get("user") if "user" in raw_dict else raw_dict.get("user_name"),
            "source_ip": raw_dict.get("source_ip"),
            "destination_ip": raw_dict.get("destination_ip"),
            "source_port": raw_dict.get("source_port"),
            "destination_port": raw_dict.get("destination_port"),
            "protocol": raw_dict.get("protocol"),
            "process": raw_dict.get("process"),
            "file_hash": raw_dict.get("file_hash"),
            "domain": raw_dict.get("domain"),
            "command_line": raw_dict.get("command_line"),
            "severity": raw_dict.get("severity"),
            "metadata": dict(raw_meta) if isinstance(raw_meta, dict) else {},
        }

    event_id = _clean_str(data.get("event_id"))
    if event_id is None:
        raise FeatureExtractionError("Normalized event missing valid event_id")

    source = _enum_str(data.get("source"))
    if source is None or source not in _SUPPORTED_FEATURE_SOURCES:
        raise FeatureExtractionError(f"Unsupported or missing normalized source '{source}'")

    event_category = _enum_str(data.get("event_category"))
    if event_category is None or event_category not in _ALLOWED_CATEGORIES:
        raise FeatureExtractionError("Normalized event missing valid event_category")

    event_type = _enum_str(data.get("event_type"))
    if event_type is None or any(ch.isspace() for ch in event_type):
        raise FeatureExtractionError("Normalized event missing valid event_type")

    host = _clean_str(data.get("host"))
    if host is None:
        raise FeatureExtractionError("Normalized event missing valid host")

    severity = data.get("severity")
    if isinstance(severity, bool) or not isinstance(severity, int) or not (1 <= severity <= 5):
        raise FeatureExtractionError("Normalized event severity must be integer in [1, 5]")

    parsed_ts = _parse_strict_utc_timestamp(data.get("timestamp"))
    if parsed_ts is None:
        raise FeatureExtractionError("Normalized event missing valid UTC ISO 8601 timestamp")

    data["event_id"] = event_id
    data["source"] = source
    data["event_category"] = event_category
    data["event_type"] = event_type
    data["host"] = host
    data["_parsed_ts"] = parsed_ts
    return data


class DeterministicFeatureExtractor:
    """
    Deterministic `FeatureExtractorProtocol` implementation deriving structured
    `EventFeatures` (`categorical`, `network`, `process`, `file`, `dns`, `temporal`)
    from validated `NormalizedSecurityEvent` payloads.
    """

    def __init__(self, config: Optional[FeatureExtractionConfig] = None) -> None:
        self._config = config or FeatureExtractionConfig()
        self._v4_nets = tuple(
            ipaddress.IPv4Network(cidr) for cidr in self._config.internal_ipv4_cidrs
        )
        self._v6_nets = tuple(
            ipaddress.IPv6Network(cidr) for cidr in self._config.internal_ipv6_cidrs
        )

    def _is_internal_ip(self, raw_ip: Any) -> Optional[bool]:
        cleaned = _clean_str(raw_ip)
        if cleaned is None:
            return None
        try:
            ip_obj = ipaddress.ip_address(cleaned)
        except ValueError:
            return None
        if ip_obj.version == 4:
            return any(ip_obj in net for net in self._v4_nets)
        return any(ip_obj in net for net in self._v6_nets)

    @staticmethod
    def _has_encoded_command(command_line: Optional[str]) -> Optional[bool]:
        if command_line is None:
            return None
        return bool(
            _ENCODED_COMMAND_FLAG_RE.search(command_line)
            or _BASE64_API_RE.search(command_line)
            or _PS_B64_PREFIX_RE.search(command_line)
        )

    def extract_event_features(self, normalized_event: Any) -> EventFeatures:
        """Validate eligibility and return a typed `EventFeatures` instance."""
        ev = _coerce_event_mapping(normalized_event)
        meta: Dict[str, Any] = ev["metadata"]

        src_internal = self._is_internal_ip(ev.get("source_ip"))
        if src_internal is None and isinstance(meta.get("is_internal_src"), bool):
            src_internal = meta["is_internal_src"]

        dst_internal = self._is_internal_ip(ev.get("destination_ip"))
        if dst_internal is None and isinstance(meta.get("is_internal_dst"), bool):
            dst_internal = meta["is_internal_dst"]

        is_external_to_internal: Optional[bool] = None
        if src_internal is not None and dst_internal is not None:
            is_external_to_internal = (not src_internal) and dst_internal

        dst_port_raw = ev.get("destination_port")
        dst_port_valid: Optional[int] = (
            dst_port_raw
            if isinstance(dst_port_raw, int)
            and not isinstance(dst_port_raw, bool)
            and 0 <= dst_port_raw <= 65535
            else None
        )
        dst_port_well_known: Optional[bool] = (
            (dst_port_valid <= 1023) if dst_port_valid is not None else None
        )
        dst_port_suspicious: Optional[bool] = (
            (dst_port_valid in self._config.suspicious_ports)
            if dst_port_valid is not None
            else None
        )

        geo = meta.get("geo") if isinstance(meta.get("geo"), dict) else {}
        geo_country_src = _clean_str(geo.get("src_country") or geo.get("country"))
        geo_country_dst = _clean_str(geo.get("dst_country"))

        categorical = CategoricalFeatures(
            event_type=ev["event_type"],
            event_category=ev["event_category"],
            source=ev["source"],
            protocol=_enum_str(ev.get("protocol")),
            severity=ev["severity"],
            is_internal_src=src_internal,
            is_internal_dst=dst_internal,
        )

        network = NetworkFeatures(
            src_ip_private=src_internal,
            dst_ip_private=dst_internal,
            dst_port_well_known=dst_port_well_known,
            dst_port_suspicious=dst_port_suspicious,
            geo_country_src=geo_country_src,
            geo_country_dst=geo_country_dst,
            is_external_to_internal=is_external_to_internal,
        )

        process_name = _extract_basename_lower(ev.get("process"))
        parent_name = _extract_basename_lower(meta.get("parent_process"))
        cmd_raw = ev.get("command_line")
        cmd_clean = cmd_raw.strip() if isinstance(cmd_raw, str) and cmd_raw.strip() and not has_unsafe_control_chars(cmd_raw) else None

        parent_child_suspicious: Optional[bool] = None
        if process_name is not None and parent_name is not None:
            parent_child_suspicious = (
                (parent_name, process_name) in self._config.suspicious_parent_child_pairs
            )

        is_lolbin: Optional[bool] = (
            process_name in self._config.lolbin_names if process_name is not None else None
        )

        process_features = ProcessFeatures(
            process_name=process_name,
            has_encoded_command=self._has_encoded_command(cmd_clean),
            command_line_length=len(cmd_clean) if cmd_clean is not None else None,
            parent_child_suspicious=parent_child_suspicious,
            is_lolbin=is_lolbin,
        )

        file_hash_clean = _clean_str(ev.get("file_hash"))
        hashes_map = meta.get("hashes") if isinstance(meta.get("hashes"), dict) else {}
        has_valid_hashes = any(
            isinstance(k, str) and _clean_str(v) is not None for k, v in hashes_map.items()
        )
        file_extension = _extract_file_extension(ev, meta)
        has_file_context = (
            file_hash_clean is not None
            or has_valid_hashes
            or file_extension is not None
            or ev["event_category"] == EventCategoryEnum.FILE.value
        )
        has_hash: Optional[bool] = (
            True
            if (file_hash_clean is not None or has_valid_hashes)
            else (False if has_file_context else None)
        )
        ti_map = meta.get("threat_intel") if isinstance(meta.get("threat_intel"), dict) else {}
        known_malware = (
            ti_map.get("hash_known_malware")
            if isinstance(ti_map.get("hash_known_malware"), bool)
            else None
        )
        file_features = FileFeatures(
            has_hash=has_hash,
            hash_known_malware=known_malware,
            file_extension=file_extension,
        )

        domain_clean = _normalize_domain_for_features(ev.get("domain"))
        if domain_clean is not None:
            labels = [lbl for lbl in domain_clean.split(".") if lbl]
            subdomain_count: Optional[int] = max(0, len(labels) - 2) if labels else 0
            tld: Optional[str] = labels[-1][:64] if len(labels) >= 2 else None
            dns_features = DnsFeatures(
                domain_length=len(domain_clean),
                subdomain_count=subdomain_count,
                tld=tld,
                domain_entropy=_compute_shannon_entropy(domain_clean),
            )
        else:
            dns_features = DnsFeatures()

        parsed_ts: datetime = ev["_parsed_ts"]
        is_business_hours = (
            parsed_ts.weekday() in self._config.business_days
            and self._config.business_hours_start <= parsed_ts.hour < self._config.business_hours_end
        )
        temporal = TemporalFeatures(
            hour_of_day=parsed_ts.hour,
            day_of_week=parsed_ts.weekday(),
            is_business_hours=is_business_hours,
        )

        return EventFeatures(
            categorical=categorical,
            network=network,
            process=process_features,
            file=file_features,
            dns=dns_features,
            temporal=temporal,
        )

    def extract_features(self, normalized_event: Dict[str, Any]) -> Dict[str, Any]:
        """`FeatureExtractorProtocol` entry point returning structured EventFeatures dict."""
        return self.extract_event_features(normalized_event).model_dump()
