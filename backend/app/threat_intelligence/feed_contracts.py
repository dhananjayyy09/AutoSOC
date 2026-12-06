"""
AutoSOC — Phase 3 Week 8 Day 50 Frozen Contracts:
Threat Intelligence Sources, IOC Records, Provenance & MITRE ATT&CK Knowledge.

Reuses canonical observable validators and secret scrubbers from Day 9–12 modules
(`app.threat_intelligence.enricher`, `schemas`, `provider_contract`, `llm.schemas`)
to guarantee zero duplicated normalization logic and strict protection against untrusted
external feeds or malformed indicators.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
import math
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.alerts.dedup_contract import parse_alert_utc_timestamp
from app.llm.schemas import sanitize_base_url
from app.threat_intelligence.enricher import (
    _normalize_domain_observable,
    _normalize_hash_observable,
    _normalize_ip_observable,
    _normalize_url_observable,
)
from app.threat_intelligence.provider_contract import _scrub_secret_text
from app.threat_intelligence.schemas import (
    ObservableVerdictEnum,
    contains_forbidden_ti_keys,
)

TI_FEED_CONTRACT_SCHEMA_VERSION = "1.0.0"

_SOURCE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._:-]{1,63}$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_MITRE_TACTIC_RE = re.compile(r"^TA\d{4}$")
_MITRE_TECHNIQUE_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)
_EMAIL_RE = re.compile(r"^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+$")
_CONTROL_CHAR_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]"
)
_UNSAFE_SCRIPT_RE = re.compile(
    r"(?:<\s*script\b|javascript:|powershell\s+-enc|\$\(|`[^`]+`)",
    re.IGNORECASE,
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _clean_safe_text(value: Any, *, field_name: str, max_length: int) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string")
    if _CONTROL_CHAR_RE.search(value):
        raise ValueError(f"{field_name} must not contain unsafe control characters")
    cleaned = _scrub_secret_text(value)
    if not cleaned:
        raise ValueError(f"{field_name} must not be blank")
    if len(cleaned) > max_length:
        cleaned = cleaned[:max_length].rstrip()
    return cleaned


def _validate_clean_tag_list(
    raw_items: List[str], *, max_items: int = 32, max_len: int = 64, field_name: str = "tags"
) -> List[str]:
    cleaned: List[str] = []
    for item in raw_items:
        if not isinstance(item, str):
            raise ValueError(f"{field_name} entries must be strings")
        if _CONTROL_CHAR_RE.search(item):
            raise ValueError(f"{field_name} must not contain unsafe control characters")
        tok = _scrub_secret_text(item).strip()
        if not tok:
            continue
        if len(tok) > max_len:
            raise ValueError(f"{field_name} entries must not exceed {max_len} characters")
        if tok not in cleaned:
            cleaned.append(tok)
        if len(cleaned) >= max_items:
            break
    return cleaned


class ThreatIntelSourceTypeEnum(str, Enum):
    """Canonical Threat Intelligence source classification."""

    FEED_TAXII = "feed_taxii"
    FEED_JSON = "feed_json"
    CSV_IOC = "csv_ioc"
    MITRE_STIX = "mitre_stix"
    LOCAL_CURATED = "local_curated"
    MANUAL_ANALYST = "manual_analyst"


class ThreatIntelTrustLevelEnum(str, Enum):
    """Provenance trust level assigned to an ingested TI or knowledge source."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    UNTRUSTED = "untrusted"


class IOCTypeEnum(str, Enum):
    """
    Canonical IOC indicator types aligned with `ObservableTypeEnum`
    (`ip`, `domain`, `url`, `file_hash`) plus Phase 3 vulnerability/email indicators.
    """

    IP = "ip"
    DOMAIN = "domain"
    URL = "url"
    FILE_HASH = "file_hash"
    CVE = "cve"
    EMAIL = "email"


class ThreatIntelIngestionStatusEnum(str, Enum):
    """Outcome disposition for a bounded Threat Intelligence feed ingestion run."""

    COMPLETED = "completed"
    PARTIAL = "partial"
    SKIPPED_DISABLED = "skipped_disabled"
    FAILED = "failed"


def normalize_ioc_value(ioc_type: IOCTypeEnum, raw_value: Any) -> Tuple[str, Optional[str]]:
    """
    Deterministically normalize and validate an untrusted IOC string without executing
    or silently coercing dangerous payloads. Returns `(normalized_value, hash_algorithm_or_note)`.
    """
    if not isinstance(raw_value, str) or not raw_value.strip():
        raise ValueError("IOC value must be a non-empty string")
    if _CONTROL_CHAR_RE.search(raw_value):
        raise ValueError("IOC value must not contain control characters")
    if _UNSAFE_SCRIPT_RE.search(raw_value):
        raise ValueError("IOC value rejected due to unsafe script or shell syntax")

    if ioc_type == IOCTypeEnum.IP:
        norm, err = _normalize_ip_observable(raw_value)
        if err or not norm:
            raise ValueError(err or "Invalid IP IOC")
        return norm, None

    if ioc_type == IOCTypeEnum.DOMAIN:
        norm, err = _normalize_domain_observable(raw_value)
        if err or not norm:
            raise ValueError(err or "Invalid domain IOC")
        return norm, None

    if ioc_type == IOCTypeEnum.URL:
        try:
            raw_parsed = urlsplit(raw_value.strip())
        except ValueError as exc:
            raise ValueError("Malformed URL syntax") from exc
        if raw_parsed.username or raw_parsed.password:
            raise ValueError("URL IOC must not embed credentials")
        norm, err = _normalize_url_observable(raw_value)
        if err or not norm:
            raise ValueError(err or "Invalid URL IOC")
        parsed = urlsplit(norm)
        if parsed.username or parsed.password:
            raise ValueError("URL IOC must not embed credentials")
        return norm, None

    if ioc_type == IOCTypeEnum.FILE_HASH:
        norm, err = _normalize_hash_observable(raw_value)
        if err or not norm:
            raise ValueError(err or "Invalid file hash IOC")
        alg = norm.split(":", 1)[0] if ":" in norm else None
        return norm, alg

    if ioc_type == IOCTypeEnum.CVE:
        candidate = raw_value.strip().upper()
        if not _CVE_RE.fullmatch(candidate):
            raise ValueError("Invalid CVE identifier format (expected CVE-YYYY-NNNN)")
        return candidate, "cve"

    if ioc_type == IOCTypeEnum.EMAIL:
        candidate = raw_value.strip().lower()
        if len(candidate) > 320 or not _EMAIL_RE.fullmatch(candidate):
            raise ValueError("Invalid email IOC format")
        return candidate, "email"

    raise ValueError(f"Unsupported IOC type: {ioc_type!r}")


class SourceProvenance(BaseModel):
    """Source provenance and collection metadata for ingested TI or MITRE records."""

    model_config = ConfigDict(extra="forbid")

    source_id: str = Field(min_length=2, max_length=64)
    source_name: str = Field(min_length=1, max_length=128)
    feed_uri_sanitized: Optional[str] = Field(default=None, max_length=512)
    external_ref_id: Optional[str] = Field(default=None, max_length=128)
    ingestion_run_id: Optional[str] = Field(default=None, max_length=64)
    collected_at: str = Field(default_factory=_utc_now_iso, min_length=10, max_length=64)
    content_sha256: Optional[str] = Field(default=None, min_length=64, max_length=64)

    @field_validator("source_id")
    @classmethod
    def _validate_source_id(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not _SOURCE_ID_RE.fullmatch(cleaned):
            raise ValueError(
                "source_id must match ^[a-z0-9][a-z0-9._:-]{1,63}$"
            )
        return cleaned

    @field_validator("source_name")
    @classmethod
    def _validate_source_name(cls, value: str) -> str:
        return _clean_safe_text(value, field_name="source_name", max_length=128)

    @field_validator("feed_uri_sanitized")
    @classmethod
    def _validate_feed_uri(cls, value: Optional[str]) -> Optional[str]:
        if value is None or not value.strip():
            return None
        if value.strip().lower().startswith("curated://"):
            clean_curated = _clean_safe_text(value, field_name="feed_uri_sanitized", max_length=256)
            if any(ch.isspace() for ch in clean_curated):
                raise ValueError("feed_uri_sanitized must not contain whitespace")
            return clean_curated
        sanitized = sanitize_base_url(value)
        if not sanitized:
            raise ValueError("feed_uri_sanitized must be a valid http(s) or curated:// URI")
        parsed = urlsplit(sanitized)
        if parsed.scheme not in ("http", "https"):
            raise ValueError("feed_uri_sanitized must use http, https, or curated scheme")
        return sanitized[:512]

    @field_validator("collected_at")
    @classmethod
    def _validate_collected_at(cls, value: str) -> str:
        _, canonical, _ = parse_alert_utc_timestamp(value, field_name="collected_at")
        return canonical

    @field_validator("content_sha256")
    @classmethod
    def _validate_sha256(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        cleaned = value.strip().lower()
        if not _SHA256_HEX_RE.fullmatch(cleaned):
            raise ValueError("content_sha256 must be a 64-character lowercase hex SHA-256")
        return cleaned


class ThreatIntelSourceMetadata(BaseModel):
    """Typed registry/metadata contract describing an external or curated TI source."""

    model_config = ConfigDict(extra="forbid")

    source_id: str = Field(min_length=2, max_length=64)
    name: str = Field(min_length=1, max_length=128)
    source_type: ThreatIntelSourceTypeEnum
    trust_level: ThreatIntelTrustLevelEnum = ThreatIntelTrustLevelEnum.MEDIUM
    base_url: Optional[str] = Field(default=None, max_length=512)
    default_ttl_seconds: int = Field(default=86_400, ge=60, le=2_592_000)
    enabled: bool = False
    collected_at: Optional[str] = Field(default=None, max_length=64)
    description: Optional[str] = Field(default=None, max_length=512)
    schema_version: str = Field(default=TI_FEED_CONTRACT_SCHEMA_VERSION, max_length=16)

    @field_validator("default_ttl_seconds", mode="before")
    @classmethod
    def _reject_bool_ttl(cls, value: Any) -> Any:
        if isinstance(value, (bool, float)):
            raise ValueError("default_ttl_seconds must be an integer")
        return value

    @field_validator("source_id")
    @classmethod
    def _validate_source_id(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not _SOURCE_ID_RE.fullmatch(cleaned):
            raise ValueError("source_id must match ^[a-z0-9][a-z0-9._:-]{1,63}$")
        return cleaned

    @field_validator("name")
    @classmethod
    def _validate_name(cls, value: str) -> str:
        return _clean_safe_text(value, field_name="name", max_length=128)

    @field_validator("base_url")
    @classmethod
    def _validate_base_url(cls, value: Optional[str]) -> Optional[str]:
        if value is None or not value.strip():
            return None
        sanitized = sanitize_base_url(value)
        if not sanitized:
            raise ValueError("base_url must be a valid http(s) URL")
        parsed = urlsplit(sanitized)
        if parsed.scheme not in ("http", "https"):
            raise ValueError("base_url scheme must be http or https")
        return sanitized

    @field_validator("collected_at")
    @classmethod
    def _validate_collected_at(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        _, canonical, _ = parse_alert_utc_timestamp(value, field_name="collected_at")
        return canonical

    @field_validator("description")
    @classmethod
    def _validate_description(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        return _clean_safe_text(value, field_name="description", max_length=512)


class IOCRecord(BaseModel):
    """
    Normalized, validated IOC intelligence record aligned across DJ backend,
    Pranjal TI enrichment semantics, and Shreyash `ThreatIntelIndicator` DTOs.
    """

    model_config = ConfigDict(extra="forbid")

    ioc_id: Optional[str] = Field(default=None, max_length=64)
    ioc_type: IOCTypeEnum
    raw_value: str = Field(min_length=1, max_length=2048)
    normalized_value: Optional[str] = Field(default=None, max_length=2048)
    hash_algorithm: Optional[str] = Field(default=None, max_length=16)
    verdict: ObservableVerdictEnum = ObservableVerdictEnum.UNKNOWN
    confidence: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    severity: int = Field(default=3, ge=1, le=5)
    source_id: str = Field(min_length=2, max_length=64)
    provenance: SourceProvenance
    description: Optional[str] = Field(default=None, max_length=1024)
    tags: List[str] = Field(default_factory=list, max_length=32)
    mitre_techniques: List[str] = Field(default_factory=list, max_length=32)
    first_seen: Optional[str] = Field(default=None, max_length=64)
    last_seen: Optional[str] = Field(default=None, max_length=64)
    expires_at: Optional[str] = Field(default=None, max_length=64)
    metadata: Dict[str, Any] = Field(default_factory=dict)
    schema_version: str = Field(default=TI_FEED_CONTRACT_SCHEMA_VERSION, max_length=16)

    @field_validator("severity", mode="before")
    @classmethod
    def _reject_bool_severity(cls, value: Any) -> Any:
        if isinstance(value, (bool, float)):
            raise ValueError("severity must be an integer between 1 and 5")
        return value

    @field_validator("confidence", mode="before")
    @classmethod
    def _reject_bad_confidence(cls, value: Any) -> Any:
        if value is None:
            return None
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError("confidence must be numeric in [0.0, 1.0]")
        fval = float(value)
        if math.isnan(fval) or math.isinf(fval):
            raise ValueError("confidence must be finite")
        return fval

    @field_validator("source_id")
    @classmethod
    def _validate_source_id(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not _SOURCE_ID_RE.fullmatch(cleaned):
            raise ValueError("source_id must match ^[a-z0-9][a-z0-9._:-]{1,63}$")
        return cleaned

    @field_validator("tags")
    @classmethod
    def _validate_tags(cls, value: List[str]) -> List[str]:
        return _validate_clean_tag_list(value, max_items=32, max_len=64, field_name="tags")

    @field_validator("mitre_techniques")
    @classmethod
    def _validate_techniques(cls, value: List[str]) -> List[str]:
        cleaned: List[str] = []
        for item in value[:32]:
            tok = str(item or "").strip().upper()
            if not _MITRE_TECHNIQUE_RE.fullmatch(tok):
                raise ValueError(f"Invalid MITRE ATT&CK technique ID: {item!r}")
            if tok not in cleaned:
                cleaned.append(tok)
        return cleaned

    @field_validator("first_seen", "last_seen", "expires_at")
    @classmethod
    def _validate_optional_ts(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        _, canonical, _ = parse_alert_utc_timestamp(value, field_name="timestamp")
        return canonical

    @field_validator("description")
    @classmethod
    def _validate_desc(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        return _clean_safe_text(value, field_name="description", max_length=1024)

    @model_validator(mode="after")
    def _normalize_and_enforce_boundaries(self) -> "IOCRecord":
        if contains_forbidden_ti_keys(self.metadata):
            raise ValueError("Forbidden raw payload or credential key found in IOC metadata")
        norm_val, alg = normalize_ioc_value(self.ioc_type, self.raw_value)
        if self.normalized_value is not None and self.normalized_value.strip():
            candidate_norm, _ = normalize_ioc_value(self.ioc_type, self.normalized_value)
            if candidate_norm != norm_val:
                raise ValueError(
                    "Supplied normalized_value conflicts with canonical normalization of raw_value"
                )
        self.normalized_value = norm_val
        if self.ioc_type == IOCTypeEnum.FILE_HASH and alg:
            self.hash_algorithm = alg
        if self.source_id != self.provenance.source_id:
            raise ValueError("IOC source_id must match provenance.source_id")
        if self.verdict == ObservableVerdictEnum.UNKNOWN and self.confidence is not None:
            raise ValueError("UNKNOWN IOC verdict must not carry a fabricated confidence")
        if self.verdict != ObservableVerdictEnum.UNKNOWN:
            has_backing = bool(
                (self.description and self.description.strip())
                or self.provenance.external_ref_id
                or self.provenance.feed_uri_sanitized
            )
            if not has_backing:
                raise ValueError(
                    "Non-unknown IOC verdict requires description or provenance reference"
                )
        return self


class MITRETacticRef(BaseModel):
    """Typed MITRE ATT&CK tactic metadata reference."""

    model_config = ConfigDict(extra="forbid")

    tactic_id: str = Field(min_length=6, max_length=16)
    shortname: str = Field(min_length=2, max_length=64)
    name: str = Field(min_length=2, max_length=128)
    description: Optional[str] = Field(default=None, max_length=2000)
    source_version: str = Field(default="1.0.0", max_length=32)

    @field_validator("tactic_id")
    @classmethod
    def _validate_tactic_id(cls, value: str) -> str:
        tok = value.strip().upper()
        if not _MITRE_TACTIC_RE.fullmatch(tok):
            raise ValueError("tactic_id must match TA#### (e.g., TA0002)")
        return tok

    @field_validator("shortname", "name")
    @classmethod
    def _validate_names(cls, value: str) -> str:
        return _clean_safe_text(value, field_name="mitre_tactic_name", max_length=128)

    @field_validator("description")
    @classmethod
    def _validate_desc(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        return _clean_safe_text(value, field_name="description", max_length=2000)


class MITRETechniqueRef(BaseModel):
    """Typed MITRE ATT&CK technique/sub-technique reference for RAG & TI alignment."""

    model_config = ConfigDict(extra="forbid")

    technique_id: str = Field(min_length=5, max_length=16)
    name: str = Field(min_length=2, max_length=256)
    tactic_ids: List[str] = Field(default_factory=list, max_length=16)
    tactic_shortnames: List[str] = Field(default_factory=list, max_length=16)
    platforms: List[str] = Field(default_factory=list, max_length=32)
    data_sources: List[str] = Field(default_factory=list, max_length=32)
    description: Optional[str] = Field(default=None, max_length=4000)
    deprecated: bool = False
    revoked: bool = False
    source_version: str = Field(default="1.0.0", max_length=32)
    reference_urls: List[str] = Field(default_factory=list, max_length=16)

    @field_validator("technique_id")
    @classmethod
    def _validate_technique_id(cls, value: str) -> str:
        tok = value.strip().upper()
        if not _MITRE_TECHNIQUE_RE.fullmatch(tok):
            raise ValueError("technique_id must match T#### or T####.###")
        return tok

    @field_validator("tactic_ids")
    @classmethod
    def _validate_tactic_ids(cls, value: List[str]) -> List[str]:
        cleaned: List[str] = []
        for raw in value[:16]:
            tok = str(raw or "").strip().upper()
            if not _MITRE_TACTIC_RE.fullmatch(tok):
                raise ValueError(f"Invalid tactic_id: {raw!r}")
            if tok not in cleaned:
                cleaned.append(tok)
        return cleaned

    @field_validator("name")
    @classmethod
    def _validate_name(cls, value: str) -> str:
        return _clean_safe_text(value, field_name="name", max_length=256)

    @field_validator("description")
    @classmethod
    def _validate_desc(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        return _clean_safe_text(value, field_name="description", max_length=4000)

    @field_validator("tactic_shortnames", "platforms", "data_sources")
    @classmethod
    def _validate_lists(cls, value: List[str]) -> List[str]:
        return _validate_clean_tag_list(value, max_items=32, max_len=96, field_name="mitre_list")

    @field_validator("reference_urls")
    @classmethod
    def _validate_ref_urls(cls, value: List[str]) -> List[str]:
        cleaned: List[str] = []
        for raw in value[:16]:
            sanitized = sanitize_base_url(raw)
            if not sanitized:
                raise ValueError(f"Invalid MITRE reference URL: {raw!r}")
            parsed = urlsplit(sanitized)
            if parsed.scheme not in ("http", "https"):
                raise ValueError("MITRE reference URLs must use http or https")
            cleaned.append(sanitized)
        return cleaned


class ThreatIntelIngestionResult(BaseModel):
    """Structured summary of one bounded Threat Intelligence ingestion execution."""

    model_config = ConfigDict(extra="forbid")

    run_id: str = Field(min_length=1, max_length=64)
    source_id: str = Field(min_length=2, max_length=64)
    status: ThreatIntelIngestionStatusEnum
    collected_at: str = Field(default_factory=_utc_now_iso, min_length=10, max_length=64)
    records_received: int = Field(default=0, ge=0)
    records_accepted: int = Field(default=0, ge=0)
    records_deduplicated: int = Field(default=0, ge=0)
    records_rejected: int = Field(default=0, ge=0)
    warnings: List[str] = Field(default_factory=list, max_length=64)
    schema_version: str = Field(default=TI_FEED_CONTRACT_SCHEMA_VERSION, max_length=16)

    @field_validator(
        "records_received",
        "records_accepted",
        "records_deduplicated",
        "records_rejected",
        mode="before",
    )
    @classmethod
    def _reject_bool_counts(cls, value: Any) -> Any:
        if isinstance(value, (bool, float)):
            raise ValueError("Ingestion record counts must be integers")
        return value

    @field_validator("source_id")
    @classmethod
    def _validate_source_id(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not _SOURCE_ID_RE.fullmatch(cleaned):
            raise ValueError("source_id must match ^[a-z0-9][a-z0-9._:-]{1,63}$")
        return cleaned

    @field_validator("collected_at")
    @classmethod
    def _validate_ts(cls, value: str) -> str:
        _, canonical, _ = parse_alert_utc_timestamp(value, field_name="collected_at")
        return canonical

    @field_validator("warnings")
    @classmethod
    def _validate_warnings(cls, value: List[str]) -> List[str]:
        return _validate_clean_tag_list(value, max_items=64, max_len=256, field_name="warnings")
