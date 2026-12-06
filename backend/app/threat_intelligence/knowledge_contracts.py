"""
AutoSOC Phase 3 Day 50 — Threat Intelligence Source Inventory, Canonical IOC Contract
& Shared Knowledge Coordination DTOs

Defines:
  1. Documented inventory of approved Phase 3 threat-intelligence source categories
     (`mitre_attack`, `ioc_feed`, `observable_reputation`, `threat_report_playbook`).
  2. Canonical IOC representation and strict normalization (`IPv4`, `IPv6`, `Domain`,
     `URL`, `File Hash`) reusing Day 9 observable validators while enforcing
     case/path/hash preservation, non-malicious private/reserved IP defaults, provenance,
     timestamp order, finite confidence bounds, optional source-supported severity, and
     validated MITRE ATT&CK relationships.
  3. Shared coordination contracts aligned with DJ (Qdrant chunk & payload filter schemas)
     and Shreyash (paginated IOC/Source/Validation DTOs).
"""

from __future__ import annotations

from enum import Enum
import hashlib
import ipaddress
import math
import re
from typing import Any, Dict, FrozenSet, List, Optional, Tuple
from urllib.parse import urlsplit, urlunsplit

from app.events.schemas import PYDANTIC_V2, BaseModel, Field
from app.events.validation import ValidationErrorCategory, ValidationIssue, has_unsafe_control_chars
from app.mitre.contracts import normalize_mitre_technique_id
from app.threat_intelligence._security_utils import (
    UntrustedTextFlags,
    normalize_tag_list,
    normalize_utc_timestamp_strict,
    sanitize_untrusted_threat_text,
    validate_http_reference_url,
)
from app.threat_intelligence.enricher import (
    MAX_URL_LENGTH,
    _HASH_LENGTHS,
    _HEX_RE,
    _normalize_domain_observable,
    _normalize_hash_observable,
    _normalize_ip_observable,
)
from app.threat_intelligence.providers import _DOCUMENTATION_IP_NETWORKS
from app.threat_intelligence.schemas import (
    ObservableClassificationEnum,
    ObservableTypeEnum,
    ObservableVerdictEnum,
    contains_forbidden_ti_keys,
)

if PYDANTIC_V2:
    from pydantic import ConfigDict, field_validator, model_validator

DEFAULT_IOC_CONFIDENCE = 0.5
MAX_IOC_VALUE_LENGTH = 2048
MAX_IOC_DESCRIPTION_LENGTH = 2048

# Alias support for existing Phase 1 draft (`frontend/src/types/index.ts` ThreatIndicatorType = "hash")
_IOC_TYPE_ALIASES: Dict[str, ObservableTypeEnum] = {
    "ip": ObservableTypeEnum.IP,
    "ipv4": ObservableTypeEnum.IP,
    "ipv6": ObservableTypeEnum.IP,
    "domain": ObservableTypeEnum.DOMAIN,
    "url": ObservableTypeEnum.URL,
    "file_hash": ObservableTypeEnum.FILE_HASH,
    "hash": ObservableTypeEnum.FILE_HASH,
}

# RFC 1918 / RFC 4193 / loopback / link-local / multicast / reserved / unspecified ranges
# treated strictly as non-malicious by default unless an explicit opt-in override applies.
_NON_MALICIOUS_DEFAULT_IP_CLASSIFICATIONS: FrozenSet[ObservableClassificationEnum] = frozenset(
    {
        ObservableClassificationEnum.PRIVATE_RFC1918,
        ObservableClassificationEnum.LOOPBACK,
        ObservableClassificationEnum.LINK_LOCAL,
        ObservableClassificationEnum.MULTICAST,
        ObservableClassificationEnum.RESERVED,
    }
)


class ThreatIntelSourceCategoryEnum(str, Enum):
    """Approved Phase 3 Threat Intelligence & Knowledge source categories."""

    MITRE_ATTACK = "mitre_attack"
    IOC_FEED = "ioc_feed"
    OBSERVABLE_REPUTATION = "observable_reputation"
    THREAT_REPORT_PLAYBOOK = "threat_report_playbook"


class ThreatIntelSourceFormatEnum(str, Enum):
    """Supported ingestion formats for approved TI knowledge sources."""

    STIX_2_1_JSON = "stix_2_1_json"
    JSON_IOC_FEED = "json_ioc_feed"
    MISP_JSON = "misp_json"
    HTTP_JSON_API = "http_json_api"
    STRUCTURED_MARKDOWN_JSON = "structured_markdown_json"


class ThreatIntelTrustTierEnum(str, Enum):
    """Source trust metadata driving default confidence ceilings and verification."""

    HIGH_AUTHORITATIVE = "high_authoritative"
    HIGH_CONTROLLED_FIXTURE = "high_controlled_fixture"
    MEDIUM_CURATED_COMMUNITY = "medium_curated_community"
    LOW_UNVERIFIED_EXTERNAL = "low_unverified_external"


class ThreatIntelSourceStatusEnum(str, Enum):
    """Operational availability status of a configured or cataloged TI source."""

    READY_FIXTURE = "ready_fixture"
    UNCONFIGURED = "unconfigured"
    DISABLED_BY_DEFAULT = "disabled_by_default"
    PLANNED_DEFERRED = "planned_deferred"
    ACTIVE_INGESTED = "active_ingested"
    DEGRADED = "degraded"


class ThreatIntelSourceMetadata(BaseModel):
    """
    Contract metadata documenting every approved threat-intelligence source category
    without fabricating credentials or making unauthorized live network calls.
    """

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    source_id: str = Field(min_length=1, max_length=64)
    source_name: str = Field(min_length=1, max_length=128)
    source_category: ThreatIntelSourceCategoryEnum
    provenance: str = Field(min_length=1, max_length=512)
    ingestion_method: str = Field(min_length=1, max_length=256)
    updated_at: Optional[str] = Field(default=None, max_length=64)
    license_or_usage_constraints: str = Field(min_length=1, max_length=512)
    trust_tier: ThreatIntelTrustTierEnum
    default_confidence_ceiling: float = Field(ge=0.0, le=1.0)
    data_format: ThreatIntelSourceFormatEnum
    expected_ioc_types: List[ObservableTypeEnum] = Field(default_factory=list)
    validation_requirements: List[str] = Field(default_factory=list)
    failure_behavior: str = Field(min_length=1, max_length=512)
    configured_by_default: bool = False
    live_network_required: bool = False
    operational_status: ThreatIntelSourceStatusEnum = ThreatIntelSourceStatusEnum.UNCONFIGURED

    if PYDANTIC_V2:

        @field_validator("updated_at")
        @classmethod
        def _val_updated_at(cls, value: Optional[str]) -> Optional[str]:
            if value is None:
                return None
            return normalize_utc_timestamp_strict(value, field_name="source.updated_at")


APPROVED_TI_SOURCE_INVENTORY: Tuple[ThreatIntelSourceMetadata, ...] = (
    ThreatIntelSourceMetadata(
        source_id="mitre_attack_enterprise_stix",
        source_name="MITRE ATT&CK Enterprise Knowledge Base (STIX 2.1)",
        source_category=ThreatIntelSourceCategoryEnum.MITRE_ATTACK,
        provenance="MITRE Corporation attack-stix-data / offline curated AutoSOC ATT&CK fixture corpus (v16.1 aligned)",
        ingestion_method="Offline STIX 2.1 JSON bundle / curated fixture loader (`app.mitre.knowledge.MitreAttackKnowledgeBase`); live TAXII sync disabled unless explicitly approved",
        updated_at="2026-12-06T00:00:00.000Z",
        license_or_usage_constraints="Apache-2.0 (attack-stix-data) / MITRE ATT&CK Terms of Use; attribution required",
        trust_tier=ThreatIntelTrustTierEnum.HIGH_AUTHORITATIVE,
        default_confidence_ceiling=1.0,
        data_format=ThreatIntelSourceFormatEnum.STIX_2_1_JSON,
        expected_ioc_types=[],
        validation_requirements=[
            "Canonical TAxxxx tactic & Txxxx / Txxxx.xxx ID validation",
            "Parent-subtechnique consistency & tactic membership verification",
            "Unknown or hallucinated ATT&CK IDs rejected/quarantined (REQ-OUTPUT-004)",
            "Untrusted HTML/prompt-injection neutralization on technique descriptions",
        ],
        failure_behavior="Reject invalid records into structured quarantine list without aborting valid siblings",
        configured_by_default=True,
        live_network_required=False,
        operational_status=ThreatIntelSourceStatusEnum.READY_FIXTURE,
    ),
    ThreatIntelSourceMetadata(
        source_id="autosoc_synthetic_ioc_fixture",
        source_name="AutoSOC Synthetic Threat-Intel IOC Fixture Corpus",
        source_category=ThreatIntelSourceCategoryEnum.IOC_FEED,
        provenance="Internal AutoSOC security QA synthetic feed using exclusively RFC 5737/3849/2606 reserved ranges & inert hashes",
        ingestion_method="Offline deterministic JSON batch adapter (`app.threat_intelligence.feed_adapter.JsonIOCFeedAdapter`)",
        updated_at="2026-12-06T00:00:00.000Z",
        license_or_usage_constraints="Internal AutoSOC test & evaluation use only; never treat as production telemetry",
        trust_tier=ThreatIntelTrustTierEnum.HIGH_CONTROLLED_FIXTURE,
        default_confidence_ceiling=1.0,
        data_format=ThreatIntelSourceFormatEnum.JSON_IOC_FEED,
        expected_ioc_types=[
            ObservableTypeEnum.IP,
            ObservableTypeEnum.DOMAIN,
            ObservableTypeEnum.URL,
            ObservableTypeEnum.FILE_HASH,
        ],
        validation_requirements=[
            "Strict per-type canonical normalization (IPv4/IPv6/Domain/URL/MD5/SHA1/SHA256)",
            "Non-malicious private/reserved IP default enforcement",
            "Provenance, UTC timestamps, finite confidence [0.0, 1.0], ATT&CK reference validation",
        ],
        failure_behavior="Isolate per-record errors and preserve valid canonical IOCs with batch report",
        configured_by_default=True,
        live_network_required=False,
        operational_status=ThreatIntelSourceStatusEnum.READY_FIXTURE,
    ),
    ThreatIntelSourceMetadata(
        source_id="misp_json_feed",
        source_name="MISP Attribute/Event JSON Feed Boundary",
        source_category=ThreatIntelSourceCategoryEnum.IOC_FEED,
        provenance="External MISP instance / exported MISP JSON feed (`docs/security/detection-pipeline.md` & `security-tools.md`)",
        ingestion_method="Bounded JSON batch adapter (`JsonIOCFeedAdapter`); live MISP HTTP polling UNCONFIGURED / disabled by default",
        updated_at=None,
        license_or_usage_constraints="Subject to feeding organization TLP marking (TLP:CLEAR / TLP:GREEN / TLP:AMBER handling required before live activation)",
        trust_tier=ThreatIntelTrustTierEnum.MEDIUM_CURATED_COMMUNITY,
        default_confidence_ceiling=0.9,
        data_format=ThreatIntelSourceFormatEnum.MISP_JSON,
        expected_ioc_types=[
            ObservableTypeEnum.IP,
            ObservableTypeEnum.DOMAIN,
            ObservableTypeEnum.URL,
            ObservableTypeEnum.FILE_HASH,
        ],
        validation_requirements=[
            "Strict byte ceiling (1 MiB), batch pagination cap, duplicate batch SHA-256 guard",
            "Missing provenance & malformed IOCs rejected; private IPs downgraded conservatively",
            "Prompt-injection & HTML sanitization on feed comments/descriptions",
        ],
        failure_behavior="Fail closed on unconfigured credentials or oversized/malformed feeds; retryable classification for HTTP 429/5xx/timeouts",
        configured_by_default=False,
        live_network_required=True,
        operational_status=ThreatIntelSourceStatusEnum.UNCONFIGURED,
    ),
    ThreatIntelSourceMetadata(
        source_id="external_observable_ti_providers",
        source_name="On-Demand Observable TI Lookups (VirusTotal / AbuseIPDB / Generic HTTP)",
        source_category=ThreatIntelSourceCategoryEnum.OBSERVABLE_REPUTATION,
        provenance="Existing Day 10-11 `ThreatIntelOrchestrator` & `providers.py` adapters (`TI_ENABLED=False` default)",
        ingestion_method="Event-driven single-observable HTTPS lookup with Redis/LRU TTL cache, bounded retry & circuit breaker",
        updated_at="2026-12-06T00:00:00.000Z",
        license_or_usage_constraints="Commercial / free API rate limits and ToS apply (API keys omitted from repo)",
        trust_tier=ThreatIntelTrustTierEnum.LOW_UNVERIFIED_EXTERNAL,
        default_confidence_ceiling=0.95,
        data_format=ThreatIntelSourceFormatEnum.HTTP_JSON_API,
        expected_ioc_types=[
            ObservableTypeEnum.IP,
            ObservableTypeEnum.DOMAIN,
            ObservableTypeEnum.URL,
            ObservableTypeEnum.FILE_HASH,
        ],
        validation_requirements=[
            "Strict observable-only outbound request (`ObservableLookupRequest`, zero raw events)",
            "Response sanitization (`sanitize_provider_response`), conservative conflict downgrade to UNKNOWN",
            "Secret scrubbing across headers, URLs & error diagnostics",
        ],
        failure_behavior="Degrade safely to `unknown` verdict / offline deterministic context without blocking ingestion",
        configured_by_default=False,
        live_network_required=True,
        operational_status=ThreatIntelSourceStatusEnum.DISABLED_BY_DEFAULT,
    ),
    ThreatIntelSourceMetadata(
        source_id="verified_threat_reports_playbooks",
        source_name="Curated SOC Playbooks & Verified Threat Reports (Planned Day 52+ RAG)",
        source_category=ThreatIntelSourceCategoryEnum.THREAT_REPORT_PLAYBOOK,
        provenance="Curated incident response playbooks & DFIR threat advisories (`research-plan.md` / `system-architecture.md`)",
        ingestion_method="Deferred to Day 52+ chunking & Qdrant indexing coordinated with DJ (`QdrantService`)",
        updated_at=None,
        license_or_usage_constraints="Curated non-proprietary / attributed threat advisories & internal AutoSOC SOP playbooks",
        trust_tier=ThreatIntelTrustTierEnum.MEDIUM_CURATED_COMMUNITY,
        default_confidence_ceiling=0.85,
        data_format=ThreatIntelSourceFormatEnum.STRUCTURED_MARKDOWN_JSON,
        expected_ioc_types=[
            ObservableTypeEnum.IP,
            ObservableTypeEnum.DOMAIN,
            ObservableTypeEnum.URL,
            ObservableTypeEnum.FILE_HASH,
        ],
        validation_requirements=[
            "Chunk provenance & hash lineage required before Qdrant ingestion (`ThreatIntelKnowledgeChunkContract`)",
            "Untrusted narrative neutralization (`is_untrusted_data=True`)",
        ],
        failure_behavior="Not active in Day 50-51; planned storage contract only",
        configured_by_default=False,
        live_network_required=False,
        operational_status=ThreatIntelSourceStatusEnum.PLANNED_DEFERRED,
    ),
)

APPROVED_TI_SOURCE_BY_ID: Dict[str, ThreatIntelSourceMetadata] = {
    src.source_id: src for src in APPROVED_TI_SOURCE_INVENTORY
}


class IOCTypeEnum(str, Enum):
    """Canonical supported IOC categories aligned 1:1 with `ObservableTypeEnum`."""

    IP = "ip"
    DOMAIN = "domain"
    URL = "url"
    FILE_HASH = "file_hash"


class IOCSourceProvenance(BaseModel):
    """Per-source attribution & audit trail attached to a `CanonicalIOCRecord`."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    source_id: str = Field(min_length=1, max_length=64)
    source_name: str = Field(min_length=1, max_length=128)
    source_category: ThreatIntelSourceCategoryEnum = ThreatIntelSourceCategoryEnum.IOC_FEED
    trust_tier: ThreatIntelTrustTierEnum = ThreatIntelTrustTierEnum.MEDIUM_CURATED_COMMUNITY
    feed_batch_id: Optional[str] = Field(default=None, max_length=128)
    external_record_id: Optional[str] = Field(default=None, max_length=128)
    reference_url: Optional[str] = Field(default=None, max_length=2048)
    ingested_at: str = Field(min_length=1, max_length=64)
    evidence_hash: str = Field(min_length=7, max_length=128)

    if PYDANTIC_V2:

        @field_validator("ingested_at")
        @classmethod
        def _val_ingested_at(cls, value: Any) -> str:
            return normalize_utc_timestamp_strict(value, field_name="provenance.ingested_at")

        @field_validator("reference_url")
        @classmethod
        def _val_ref_url(cls, value: Any) -> Optional[str]:
            return validate_http_reference_url(value, field_name="provenance.reference_url")


class IOCInputRecord(BaseModel):
    """Typed untrusted input contract prior to canonical IOC validation & normalization."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    ioc_type: str = Field(min_length=1, max_length=32)
    value: str = Field(min_length=1, max_length=MAX_IOC_VALUE_LENGTH)
    source_id: str = Field(min_length=1, max_length=64)
    source_name: Optional[str] = Field(default=None, max_length=128)
    external_record_id: Optional[str] = Field(default=None, max_length=128)
    reference_url: Optional[str] = Field(default=None, max_length=2048)
    first_seen: Optional[Any] = None
    last_seen: Optional[Any] = None
    expires_at: Optional[Any] = None
    confidence: Any = None
    verdict: Optional[str] = Field(default=None, max_length=32)
    severity: Optional[Any] = None
    tags: List[str] = Field(default_factory=list)
    related_mitre_techniques: List[str] = Field(default_factory=list)
    description: Optional[str] = None
    evidence_summary: Optional[str] = None
    allow_private_ip_malicious: bool = False
    is_synthetic_fixture: bool = False
    metadata: Dict[str, Any] = Field(default_factory=dict)


class CanonicalIOCRecord(BaseModel):
    """
    Authoritative normalized IOC record with deterministic ID, preserved source evidence,
    strict bounds, MITRE ATT&CK linkage, and non-malicious private IP protection.
    """

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    ioc_id: str = Field(min_length=1, max_length=64)
    ioc_type: IOCTypeEnum
    canonical_value: str = Field(min_length=1, max_length=MAX_IOC_VALUE_LENGTH)
    original_values: List[str] = Field(min_length=1, max_length=32)
    source_id: str = Field(min_length=1, max_length=64)
    source_ids: List[str] = Field(min_length=1, max_length=32)
    first_seen: str = Field(min_length=1, max_length=64)
    last_seen: str = Field(min_length=1, max_length=64)
    expires_at: Optional[str] = Field(default=None, max_length=64)
    is_expired: bool = False
    confidence: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    verdict: ObservableVerdictEnum = ObservableVerdictEnum.UNKNOWN
    severity: Optional[int] = Field(default=None, ge=1, le=5)
    tags: List[str] = Field(default_factory=list, max_length=32)
    related_mitre_techniques: List[str] = Field(default_factory=list, max_length=32)
    description: Optional[str] = Field(default=None, max_length=MAX_IOC_DESCRIPTION_LENGTH)
    evidence_summary: Optional[str] = Field(default=None, max_length=512)
    classification: Optional[ObservableClassificationEnum] = None
    ip_version: Optional[int] = None
    is_private_or_reserved: Optional[bool] = None
    reserved_guard_applied: bool = False
    is_synthetic_fixture: bool = False
    provenance: List[IOCSourceProvenance] = Field(min_length=1, max_length=32)
    validation_warnings: List[ValidationIssue] = Field(default_factory=list)
    untrusted_data_flags: UntrustedTextFlags = Field(default_factory=UntrustedTextFlags)


def compute_canonical_ioc_id(ioc_type: IOCTypeEnum, canonical_value: str) -> str:
    """Derive deterministic unique identifier for canonical `(ioc_type, canonical_value)`."""
    digest = hashlib.sha256(f"{ioc_type.value}:{canonical_value}".encode("utf-8")).hexdigest()
    return f"ioc_{digest[:24]}"


def normalize_ioc_type(raw_type: Any) -> IOCTypeEnum:
    """Resolve explicit IOC type string or enum cleanly without guessing unknown categories."""
    if isinstance(raw_type, IOCTypeEnum):
        return raw_type
    if isinstance(raw_type, ObservableTypeEnum):
        return IOCTypeEnum(raw_type.value)
    if not isinstance(raw_type, str) or has_unsafe_control_chars(raw_type):
        raise ValueError("ioc_type must be a valid non-empty string")
    cleaned = raw_type.strip().lower()
    mapped = _IOC_TYPE_ALIASES.get(cleaned)
    if mapped is None:
        raise ValueError(f"Unsupported ioc_type '{raw_type[:32]}'")
    return IOCTypeEnum(mapped.value)


def normalize_ioc_value(
    raw_type: Any, raw_value: Any
) -> Tuple[IOCTypeEnum, str, Optional[ObservableClassificationEnum], Dict[str, Any]]:
    """
    Strictly validate and canonicalize an IOC value according to its declared type:
      - IPv4/IPv6: canonical RFC 5952 lowercase string + RFC1918/reserved metadata
      - Domain: lowercase hostname without trailing dot; blocks bare IPs & control chars
      - URL: http/https only, lowercase scheme/host, strips userinfo, PRESERVES path & query case
      - File Hash: supports `algo:hex` or unambiguous 32/40/64-char hex digest normalized to `algo:lower_hex`
    """
    ioc_type = normalize_ioc_type(raw_type)
    if not isinstance(raw_value, str) or not raw_value.strip():
        raise ValueError("IOC value must be a non-empty string")
    if has_unsafe_control_chars(raw_value):
        raise ValueError("IOC value contains unsafe control characters")

    if ioc_type == IOCTypeEnum.IP:
        norm, err = _normalize_ip_observable(raw_value)
        if err or norm is None:
            raise ValueError(err or "Invalid IP IOC")
        ip_obj = ipaddress.ip_address(norm)
        is_doc_test = any(ip_obj in net for net in _DOCUMENTATION_IP_NETWORKS)
        if ip_obj.is_loopback:
            cls = ObservableClassificationEnum.LOOPBACK
        elif ip_obj.is_link_local:
            cls = ObservableClassificationEnum.LINK_LOCAL
        elif ip_obj.is_multicast:
            cls = ObservableClassificationEnum.MULTICAST
        elif is_doc_test:
            cls = ObservableClassificationEnum.DOCUMENTATION_TEST
        elif ip_obj.is_private:
            cls = ObservableClassificationEnum.PRIVATE_RFC1918
        elif ip_obj.is_reserved or ip_obj.is_unspecified:
            cls = ObservableClassificationEnum.RESERVED
        elif ip_obj.is_global:
            cls = ObservableClassificationEnum.PUBLIC_ROUTABLE
        else:
            cls = ObservableClassificationEnum.RESERVED
        is_priv_or_res = cls in _NON_MALICIOUS_DEFAULT_IP_CLASSIFICATIONS
        return ioc_type, norm, cls, {
            "ip_version": ip_obj.version,
            "is_private_or_reserved": is_priv_or_res,
            "is_documentation_test": is_doc_test,
        }

    if ioc_type == IOCTypeEnum.DOMAIN:
        norm, err = _normalize_domain_observable(raw_value)
        if err or norm is None:
            raise ValueError(err or "Invalid domain IOC")
        return ioc_type, norm, ObservableClassificationEnum.EXTERNAL_FQDN, {}

    if ioc_type == IOCTypeEnum.URL:
        candidate = raw_value.strip()
        if len(candidate) > MAX_URL_LENGTH or any(ch.isspace() for ch in candidate):
            raise ValueError("URL IOC exceeds max length or contains whitespace")
        parsed = urlsplit(candidate)
        scheme = parsed.scheme.lower()
        if scheme not in ("http", "https"):
            raise ValueError("URL IOC must use http or https scheme")
        if parsed.username or parsed.password:
            raise ValueError("URL IOC must not contain embedded credentials")
        if not parsed.hostname:
            raise ValueError("URL IOC missing hostname")
        # Validate URL hostname cleanly as non-IP domain or valid IP literal
        hostname = parsed.hostname.lower().rstrip(".")
        if not hostname:
            raise ValueError("URL IOC hostname empty")
        if "<" in candidate or ">" in candidate or '"' in candidate or "'" in candidate:
            raise ValueError("URL IOC contains disallowed script/HTML delimiter characters")
        try:
            port = parsed.port
        except ValueError as exc:
            raise ValueError("URL IOC has an invalid port") from exc
        netloc = f"[{hostname}]:{port}" if (":" in hostname and port) else (
            f"[{hostname}]" if ":" in hostname else (f"{hostname}:{port}" if port else hostname)
        )
        # Do NOT lowercase path, query, or fragment (preserves case-sensitive paths/tokens!)
        canonical_url = urlunsplit((scheme, netloc, parsed.path or "", parsed.query, parsed.fragment))
        cls = ObservableClassificationEnum.URL_HTTPS if scheme == "https" else ObservableClassificationEnum.URL_HTTP
        return ioc_type, canonical_url, cls, {}

    # File Hash (md5 / sha1 / sha256)
    candidate_hash = raw_value.strip()
    if ":" in candidate_hash:
        norm_h, err = _normalize_hash_observable(candidate_hash)
    else:
        lowered = candidate_hash.lower()
        inferred_algo = next(
            (alg for alg, length in _HASH_LENGTHS.items() if len(lowered) == length),
            None,
        )
        if inferred_algo is None or not _HEX_RE.fullmatch(lowered):
            norm_h, err = None, "Malformed or unsupported cryptographic file hash digest"
        else:
            norm_h, err = _normalize_hash_observable(lowered, default_algo=inferred_algo)
    if err or norm_h is None:
        raise ValueError(err or "Invalid file hash IOC")
    algo = norm_h.split(":", 1)[0]
    cls_map = {
        "sha256": ObservableClassificationEnum.HASH_SHA256,
        "sha1": ObservableClassificationEnum.HASH_SHA1,
        "md5": ObservableClassificationEnum.HASH_MD5,
    }
    return ioc_type, norm_h, cls_map[algo], {"algorithm": algo}


# ---------------------------------------------------------------------------
# Cross-Developer Coordination Contracts (DJ Storage/Qdrant & Shreyash UI)
# ---------------------------------------------------------------------------


class QdrantPayloadFilterContract(BaseModel):
    """Allowlisted filter contract coordinated with DJ for Phase 3 Qdrant queries."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    doc_type: Optional[str] = Field(default=None, max_length=32)
    source_id: Optional[str] = Field(default=None, max_length=64)
    ioc_type: Optional[IOCTypeEnum] = None
    mitre_tactic: Optional[str] = Field(default=None, max_length=16)
    mitre_technique: Optional[str] = Field(default=None, max_length=16)
    verdict: Optional[ObservableVerdictEnum] = None
    min_confidence: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    exclude_expired: bool = True


class ThreatIntelKnowledgeChunkContract(BaseModel):
    """
    Document chunk contract prepared for DJ's Day 52+ Qdrant RAG indexing service.
    Forbids embedded raw telemetry keys (`raw_payload`, `raw_event`) or credentials.
    """

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    chunk_id: str = Field(min_length=1, max_length=128)
    doc_type: str = Field(min_length=1, max_length=32)  # e.g. "ioc_record" | "mitre_technique"
    source_id: str = Field(min_length=1, max_length=64)
    source_version: Optional[str] = Field(default=None, max_length=32)
    ingested_at: str = Field(min_length=1, max_length=64)
    content_sha256: str = Field(min_length=7, max_length=128)
    ioc_type: Optional[IOCTypeEnum] = None
    canonical_value: Optional[str] = Field(default=None, max_length=MAX_IOC_VALUE_LENGTH)
    mitre_tactics: List[str] = Field(default_factory=list, max_length=16)
    mitre_techniques: List[str] = Field(default_factory=list, max_length=32)
    text: str = Field(min_length=1, max_length=8192)
    is_untrusted_data: bool = True

    if PYDANTIC_V2:

        @model_validator(mode="after")
        def _reject_forbidden_text(self) -> "ThreatIntelKnowledgeChunkContract":
            if contains_forbidden_ti_keys({"text": self.text}):
                raise ValueError("Forbidden key in knowledge chunk")
            return self


class IOCListItemDTO(BaseModel):
    """Shreyash UI list item DTO for `/threat-intelligence` IOC management views."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    ioc_id: str
    ioc_type: IOCTypeEnum
    canonical_value: str
    verdict: ObservableVerdictEnum
    confidence: Optional[float] = None
    severity: Optional[int] = None
    source_id: str
    source_ids: List[str] = Field(default_factory=list)
    tags: List[str] = Field(default_factory=list)
    related_mitre_techniques: List[str] = Field(default_factory=list)
    first_seen: str
    last_seen: str
    expires_at: Optional[str] = None
    is_expired: bool = False
    is_private_or_reserved: Optional[bool] = None
    reserved_guard_applied: bool = False
    is_untrusted_data: bool = True


class IOCDetailDTO(IOCListItemDTO):
    """Shreyash UI detail DTO preserving full source provenance and sanitized context."""

    original_values: List[str] = Field(default_factory=list)
    description: Optional[str] = None
    evidence_summary: Optional[str] = None
    classification: Optional[ObservableClassificationEnum] = None
    provenance: List[IOCSourceProvenance] = Field(default_factory=list)
    validation_warnings: List[ValidationIssue] = Field(default_factory=list)


class IOCListResponse(BaseModel):
    """Paginated IOC list response aligned with Week 7 bounded pagination."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    items: List[IOCListItemDTO]
    count: int
    total: int
    limit: int
    offset: int
    has_more: bool


class ThreatIntelSourceStatusDTO(BaseModel):
    """Shreyash UI TI source operational metadata & ingestion health summary."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    source_id: str
    source_name: str
    source_category: ThreatIntelSourceCategoryEnum
    trust_tier: ThreatIntelTrustTierEnum
    data_format: ThreatIntelSourceFormatEnum
    operational_status: ThreatIntelSourceStatusEnum
    configured_by_default: bool
    live_network_required: bool
    last_ingested_at: Optional[str] = None
    records_ingested: int = 0
    records_rejected: int = 0


def canonicalize_ioc_record(
    raw_input: Any,
    *,
    ingested_at: Optional[str] = None,
    feed_batch_id: Optional[str] = None,
    known_mitre_techniques: Optional[FrozenSet[str]] = None,
    reject_unknown_mitre: bool = False,
) -> CanonicalIOCRecord:
    """
    Validate, normalize, and sanitize an untrusted IOC input dictionary/model into
    a `CanonicalIOCRecord`, enforcing private-IP safety defaults and strict bounds.
    """
    from app.threat_intelligence._security_utils import utc_now_canonical_iso

    if isinstance(raw_input, IOCInputRecord):
        payload = raw_input
    elif isinstance(raw_input, dict):
        if contains_forbidden_ti_keys(raw_input):
            raise ValueError("Forbidden raw telemetry key inside IOC input record")
        payload = IOCInputRecord(**raw_input)
    else:
        raise ValueError("IOC input record must be an IOCInputRecord or dict")

    if contains_forbidden_ti_keys(payload.metadata):
        raise ValueError("Forbidden raw telemetry key inside IOC metadata")

    source_id = str(payload.source_id).strip().lower()
    if not source_id or has_unsafe_control_chars(source_id) or any(ch.isspace() for ch in source_id):
        raise ValueError("IOC source_id must be a non-empty sanitized identifier")

    src_meta = APPROVED_TI_SOURCE_BY_ID.get(source_id)
    source_name = (
        str(payload.source_name).strip()
        if payload.source_name and payload.source_name.strip()
        else (src_meta.source_name if src_meta else source_id)
    )
    if has_unsafe_control_chars(source_name):
        raise ValueError("IOC source_name contains unsafe control characters")

    ioc_type, canonical_value, classification, extra_ctx = normalize_ioc_value(
        payload.ioc_type, payload.value
    )
    original_trimmed = payload.value.strip()

    now_iso = normalize_utc_timestamp_strict(
        ingested_at or utc_now_canonical_iso(), field_name="ingested_at"
    )
    first_seen_iso = normalize_utc_timestamp_strict(
        payload.first_seen if payload.first_seen is not None else now_iso,
        field_name="first_seen",
    )
    last_seen_iso = normalize_utc_timestamp_strict(
        payload.last_seen if payload.last_seen is not None else first_seen_iso,
        field_name="last_seen",
    )
    if last_seen_iso < first_seen_iso:
        raise ValueError("IOC last_seen cannot precede first_seen")

    expires_iso: Optional[str] = None
    is_expired = False
    if payload.expires_at is not None:
        expires_iso = normalize_utc_timestamp_strict(
            payload.expires_at, field_name="expires_at"
        )
        if expires_iso < first_seen_iso:
            raise ValueError("IOC expires_at cannot precede first_seen")
        is_expired = expires_iso <= now_iso

    verdict = ObservableVerdictEnum.UNKNOWN
    if payload.verdict is not None:
        raw_v = str(payload.verdict).strip().lower()
        try:
            verdict = ObservableVerdictEnum(raw_v)
        except ValueError as exc:
            raise ValueError(f"Unsupported IOC verdict '{payload.verdict[:32]}'") from exc

    confidence: Optional[float] = None
    if payload.confidence is not None:
        if isinstance(payload.confidence, bool) or not isinstance(payload.confidence, (int, float)):
            raise ValueError("IOC confidence must be a finite float within [0.0, 1.0]")
        fconf = float(payload.confidence)
        if not math.isfinite(fconf) or fconf < 0.0 or fconf > 1.0:
            raise ValueError("IOC confidence must be within [0.0, 1.0]")
        confidence = round(fconf, 4)

    severity: Optional[int] = None
    if payload.severity is not None:
        if isinstance(payload.severity, bool) or not isinstance(payload.severity, int):
            raise ValueError("IOC severity must be an integer between 1 and 5")
        if payload.severity < 1 or payload.severity > 5:
            raise ValueError("IOC severity must be between 1 and 5")
        severity = payload.severity

    warnings: List[ValidationIssue] = []

    desc_clean: Optional[str] = None
    text_flags = UntrustedTextFlags()
    if payload.description is not None and payload.description.strip():
        desc_clean, text_flags = sanitize_untrusted_threat_text(
            payload.description,
            field_name="description",
            max_length=MAX_IOC_DESCRIPTION_LENGTH,
            allow_empty=True,
        )
        if not desc_clean:
            desc_clean = None

    ev_clean: Optional[str] = None
    if payload.evidence_summary is not None and payload.evidence_summary.strip():
        ev_clean, ev_flags = sanitize_untrusted_threat_text(
            payload.evidence_summary,
            field_name="evidence_summary",
            max_length=512,
            allow_empty=True,
        )
        if ev_flags.prompt_injection_detected:
            text_flags = UntrustedTextFlags(
                is_untrusted_data=True,
                html_tags_stripped=text_flags.html_tags_stripped or ev_flags.html_tags_stripped,
                script_content_stripped=text_flags.script_content_stripped or ev_flags.script_content_stripped,
                control_chars_stripped=text_flags.control_chars_stripped or ev_flags.control_chars_stripped,
                secret_redacted=text_flags.secret_redacted or ev_flags.secret_redacted,
                prompt_injection_detected=True,
                injection_indicators=sorted(
                    set(text_flags.injection_indicators) | set(ev_flags.injection_indicators)
                ),
            )
        if not ev_clean:
            ev_clean = None

    # Validate tags & MITRE ATT&CK techniques
    tags = normalize_tag_list(payload.tags, field_name="tags", max_items=32)

    mitre_techniques: List[str] = []
    for raw_tid in list(payload.related_mitre_techniques)[:32]:
        canon_tid = normalize_mitre_technique_id(raw_tid)
        if known_mitre_techniques is not None and canon_tid not in known_mitre_techniques:
            if reject_unknown_mitre:
                raise ValueError(f"Unknown MITRE technique '{canon_tid}' not present in ATT&CK catalog")
            warnings.append(
                ValidationIssue(
                    category=ValidationErrorCategory.INVALID_IDENTIFIER,
                    field="related_mitre_techniques",
                    message=f"Unknown MITRE technique '{canon_tid}' omitted from validated mapping",
                    severity="warning",
                )
            )
            continue
        if canon_tid not in mitre_techniques:
            mitre_techniques.append(canon_tid)

    # Guard: private / loopback / link-local / reserved IPs NEVER default to malicious!
    is_priv_or_res = extra_ctx.get("is_private_or_reserved")
    reserved_guard_applied = False
    if (
        ioc_type == IOCTypeEnum.IP
        and is_priv_or_res is True
        and verdict in (ObservableVerdictEnum.MALICIOUS, ObservableVerdictEnum.SUSPICIOUS)
        and not payload.allow_private_ip_malicious
    ):
        verdict = ObservableVerdictEnum.UNKNOWN
        confidence = None
        severity = None
        reserved_guard_applied = True
        warnings.append(
            ValidationIssue(
                category=ValidationErrorCategory.INVALID_METADATA,
                field="value",
                message=(
                    f"Private or reserved IP '{canonical_value}' downgraded conservatively to "
                    "'unknown' (never treated as malicious by default)"
                ),
                severity="warning",
            )
        )

    # Evidence invariant matching Day 9/10 `EnrichedObservable` contract
    if verdict == ObservableVerdictEnum.UNKNOWN:
        if confidence is not None:
            confidence = None
    elif not ev_clean and not desc_clean and not payload.reference_url:
        verdict = ObservableVerdictEnum.UNKNOWN
        confidence = None
        warnings.append(
            ValidationIssue(
                category=ValidationErrorCategory.INVALID_METADATA,
                field="verdict",
                message="Non-unknown verdict lacked supporting evidence or reference; downgraded to 'unknown'",
                severity="warning",
            )
        )

    ref_url = validate_http_reference_url(payload.reference_url, field_name="reference_url")
    ext_rec_id = (
        str(payload.external_record_id).strip()[:128]
        if payload.external_record_id and not has_unsafe_control_chars(str(payload.external_record_id))
        else None
    )
    evidence_hash = "sha256:" + hashlib.sha256(
        f"{source_id}|{ioc_type.value}|{canonical_value}|{verdict.value}|{first_seen_iso}|{last_seen_iso}".encode("utf-8")
    ).hexdigest()

    prov = IOCSourceProvenance(
        source_id=source_id,
        source_name=source_name,
        source_category=src_meta.source_category if src_meta else ThreatIntelSourceCategoryEnum.IOC_FEED,
        trust_tier=src_meta.trust_tier if src_meta else ThreatIntelTrustTierEnum.LOW_UNVERIFIED_EXTERNAL,
        feed_batch_id=feed_batch_id,
        external_record_id=ext_rec_id,
        reference_url=ref_url,
        ingested_at=now_iso,
        evidence_hash=evidence_hash,
    )

    ioc_id = compute_canonical_ioc_id(ioc_type, canonical_value)
    return CanonicalIOCRecord(
        ioc_id=ioc_id,
        ioc_type=ioc_type,
        canonical_value=canonical_value,
        original_values=[original_trimmed],
        source_id=source_id,
        source_ids=[source_id],
        first_seen=first_seen_iso,
        last_seen=last_seen_iso,
        expires_at=expires_iso,
        is_expired=is_expired,
        confidence=confidence,
        verdict=verdict,
        severity=severity,
        tags=tags,
        related_mitre_techniques=mitre_techniques,
        description=desc_clean,
        evidence_summary=ev_clean,
        classification=classification,
        ip_version=extra_ctx.get("ip_version"),
        is_private_or_reserved=is_priv_or_res,
        reserved_guard_applied=reserved_guard_applied,
        is_synthetic_fixture=bool(payload.is_synthetic_fixture or extra_ctx.get("is_documentation_test", False)),
        provenance=[prov],
        validation_warnings=warnings,
        untrusted_data_flags=text_flags,
    )
