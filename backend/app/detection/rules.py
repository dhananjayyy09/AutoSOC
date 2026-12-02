"""
AutoSOC Day 28 - Deterministic Security Detection Rule Foundation
================================================================

Defines, documents, and validates AutoSOC's initial deterministic security
detection rules strictly over validated NormalizedSecurityEvent records.

Design & Safety Boundaries (Phase 2 — Security Data Layer):
  - Pure, deterministic, stateless evaluation over normalized event collections
    (zero database I/O, zero Kafka workers, zero LLM/RAG calls, zero external
    threat-intelligence lookups, zero invented ML/confidence scores).
  - Evaluates ONLY validated, successfully normalized telemetry from currently
    supported sources (`suricata`, `zeek`, `sysmon`, `auth`); rejects/excludes
    failed/unsupported/malformed records, raw unvalidated payload substrings,
    and duplicate ingestions (`possible_duplicate=True`, repeated `event_id`,
    `ingestion_id`, or `metadata.raw_hash`).
  - Operates strictly on normalized `timestamp` (event observation time in UTC),
    never `metadata.ingest_time` or DB insertion time.
  - Emits explicit explainable `DeterministicRuleMatch` records and adapts
    cleanly to `app.detection.schemas.DetectionResult` without altering shared
    backend ORM models, endpoints, or detection persistence contracts.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
import ipaddress
import re
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple
import uuid

from app.detection.schemas import (
    DetectionResult,
    DetectorTypeEnum,
    EvidenceItem,
    SourceEventRef,
)
from app.events.parser import SUPPORTED_PARSER_SOURCES
from app.events.schemas import (
    BaseModel,
    EventCategoryEnum,
    SourceTypeEnum,
)
from app.events.validation import (
    UNSUPPORTED_SOURCE_TYPES,
    _is_valid_uuid_v4,
    _parse_iso8601_utc,
    has_unsafe_control_chars,
)

RULE_CATALOG_VERSION = "0.1.0-day28"
DEFAULT_EVALUATION_WINDOW_SECONDS = 300
DEFAULT_AUTH_FAILURE_THRESHOLD = 5
DEFAULT_DNS_PATTERN_THRESHOLD = 5

RULE_AUTH_SRC_IP_ID = "autosoc.auth.repeated_failures_src_ip"
RULE_AUTH_ACCOUNT_ID = "autosoc.auth.repeated_failures_account"
RULE_DNS_NXDOMAIN_ID = "autosoc.dns.nxdomain_burst"
RULE_DNS_SUBDOMAIN_TUNNELING_ID = "autosoc.dns.subdomain_tunneling_burst"
RULE_CONN_REPEATED_DEST_ID = "autosoc.network.repeated_connections"

_UNSET_PLACEHOLDERS = frozenset({"-", "(empty)", "null", "none", "n/a", "unknown"})
_ALLOWED_EVENT_CATEGORIES = frozenset(c.value for c in EventCategoryEnum)
_SUPPORTED_SOURCES = frozenset(SUPPORTED_PARSER_SOURCES) - frozenset(
    s.value for s in UNSUPPORTED_SOURCE_TYPES
)
_EVENT_TYPE_TOKEN_RE = re.compile(r"^[a-z0-9_]+(\.[a-z0-9_]+)*$")
_LONG_DNS_DOMAIN_THRESHOLD = 48
_LONG_DNS_LABEL_THRESHOLD = 20
_DEEP_DNS_MIN_LABELS = 4
_DEEP_DNS_SUBDOMAIN_PREFIX_THRESHOLD = 24


class DetectionRuleStatusEnum(str, Enum):
    """Operational readiness of a candidate detection rule against current data."""

    ACTIVE = "active"
    DEFERRED = "deferred"


@dataclass(frozen=True)
class DetectionRuleSpecification:
    """
    Complete security documentation and operational contract for a candidate
    or active deterministic detection rule.
    """

    rule_id: str
    rule_version: str
    name: str
    status: DetectionRuleStatusEnum
    implemented: bool
    detector_type: DetectorTypeEnum
    security_objective: str
    required_event_types: Tuple[str, ...]
    required_fields: Tuple[str, ...]
    matching_conditions: Tuple[str, ...]
    exclusion_conditions: Tuple[str, ...]
    window_seconds: int
    threshold: int
    severity: int
    severity_rationale: str
    evidence_requirements: Tuple[str, ...]
    known_false_positives: Tuple[str, ...]
    deferral_rationale: Optional[str] = None
    required_contract_prerequisites: Tuple[str, ...] = ()


@dataclass(frozen=True)
class ValidatedNormalizedInput:
    """Sanitized internal view of a validated normalized event for rule evaluation."""

    event_id: str
    ingestion_id: str
    timestamp_iso: str
    timestamp_dt: datetime
    source: str
    event_category: str
    event_type: str
    host: str
    severity: int
    user: Optional[str]
    source_ip: Optional[str]
    destination_ip: Optional[str]
    source_port: Optional[int]
    destination_port: Optional[int]
    protocol: Optional[str]
    domain: Optional[str]
    raw_hash: Optional[str]
    source_fields: Dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class DeterministicRuleMatch:
    """
    Deterministic, explainable finding produced when normalized events satisfy a
    rule within its evaluation window.
    """

    rule_id: str
    rule_version: str
    rule_name: str
    severity: int
    detector_type: DetectorTypeEnum
    grouping_key: Dict[str, Any]
    matched_conditions: Tuple[str, ...]
    matched_event_ids: Tuple[str, ...]
    matched_ingestion_ids: Tuple[str, ...]
    trigger_event_id: str
    trigger_timestamp: str
    trigger_host: str
    trigger_event_type: str
    window_start: str
    window_end: str
    window_seconds: int
    observed_count: int
    threshold: int
    evidence: Tuple[EvidenceItem, ...]
    explanation: str
    context: Dict[str, Any] = field(default_factory=dict)

    def to_detection_result(
        self,
        *,
        detection_id: Optional[str] = None,
        created_at: Optional[str] = None,
    ) -> DetectionResult:
        """
        Convert this finding into a canonical `app.detection.schemas.DetectionResult`
        without inventing AI confidence scores (`confidence=1.0` for deterministic rule)
        or adding unrequested MITRE mappings.
        """
        resolved_detection_id = detection_id or str(uuid.uuid4())
        resolved_created_at = (
            created_at
            or datetime.now(timezone.utc)
            .strftime("%Y-%m-%dT%H:%M:%S.")
            + f"{datetime.now(timezone.utc).microsecond // 1000:03d}Z"
        )
        indicators = [f"{k}={v}" for k, v in self.grouping_key.items()]
        return DetectionResult(
            detection_id=resolved_detection_id,
            created_at=resolved_created_at,
            source_event_id=self.trigger_event_id,
            source_event_ref=SourceEventRef(
                event_id=self.trigger_event_id,
                timestamp=self.trigger_timestamp,
                host=self.trigger_host,
                event_type=self.trigger_event_type,
            ),
            detector_type=self.detector_type,
            detector_id=self.rule_id,
            detector_version=self.rule_version,
            severity=self.severity,
            confidence=1.0,
            matched_indicators=indicators,
            evidence=list(self.evidence),
            mitre_tactics=[],
            mitre_techniques=[],
            explanation=self.explanation,
            explanation_data={
                "rule_name": self.rule_name,
                "grouping_key": dict(self.grouping_key),
                "matched_conditions": list(self.matched_conditions),
                "matched_event_ids": list(self.matched_event_ids),
                "matched_ingestion_ids": list(self.matched_ingestion_ids),
                "window_start": self.window_start,
                "window_end": self.window_end,
                "window_seconds": self.window_seconds,
                "observed_count": self.observed_count,
                "threshold": self.threshold,
                "context": dict(self.context),
            },
        )


@dataclass(frozen=True)
class RuleEvaluationReport:
    """Combined deterministic evaluation output across active and deferred rules."""

    matches: Tuple[DeterministicRuleMatch, ...]
    evaluated_event_count: int
    excluded_event_count: int
    excluded_reasons: Dict[str, int]
    deferred_rules: Tuple[DetectionRuleSpecification, ...]


RULE_SPECIFICATIONS: Dict[str, DetectionRuleSpecification] = {
    RULE_AUTH_SRC_IP_ID: DetectionRuleSpecification(
        rule_id=RULE_AUTH_SRC_IP_ID,
        rule_version="1.0.0",
        name="Repeated Authentication Failures by Source IP",
        status=DetectionRuleStatusEnum.ACTIVE,
        implemented=True,
        detector_type=DetectorTypeEnum.CORRELATION,
        security_objective=(
            "Detect potential SSH/PAM brute-force or password-spraying activity "
            "originating from a single client source IP within a bounded time window."
        ),
        required_event_types=("auth.failure",),
        required_fields=(
            "event_id",
            "ingestion_id",
            "timestamp",
            "source",
            "event_category",
            "event_type",
            "host",
            "source_ip",
        ),
        matching_conditions=(
            "event_category == 'auth' and event_type == 'auth.failure'",
            "metadata.source_fields.outcome (if present) == 'failure'",
            "Canonical non-null IPv4/IPv6 source_ip present",
            "At least <threshold> distinct deduplicated failure events share source_ip "
            "within <= <window_seconds> seconds measured by normalized event timestamp",
        ),
        exclusion_conditions=(
            "normalization_status in {'failed', 'unsupported', 'rejected'} or unsupported source",
            "auth.logon or auth.logoff events (and non-'failure' outcomes)",
            "Missing, null, unset placeholder ('-', '(empty)'), or unparseable source_ip",
            "Events supplying destination_ip only without source_ip",
            "Invalid, missing, or non-UTC event timestamp (never uses metadata.ingest_time)",
            "Duplicate ingestion (possible_duplicate=True or duplicate event_id/ingestion_id/raw_hash)",
        ),
        window_seconds=DEFAULT_EVALUATION_WINDOW_SECONDS,
        threshold=DEFAULT_AUTH_FAILURE_THRESHOLD,
        severity=3,
        severity_rationale=(
            "Escalated from single auth.failure severity 2 (Low) to 3 (Medium) because "
            "repeated failures from one source IP within 300s indicate active credential guessing."
        ),
        evidence_requirements=(
            "rule_id",
            "matched_event_ids",
            "matched_ingestion_ids",
            "source_ip",
            "distinct_target_hosts",
            "distinct_target_users",
            "window_start",
            "window_end",
            "observed_count",
            "threshold",
        ),
        known_false_positives=(
            "Automated deployment/backup tools authenticating with expired SSH keys from a jump host",
            "Legitimate health-check or vulnerability scanners probing SSH endpoints",
            "Shared corporate NAT gateway forwarding failures from multiple distinct users",
        ),
    ),
    RULE_AUTH_ACCOUNT_ID: DetectionRuleSpecification(
        rule_id=RULE_AUTH_ACCOUNT_ID,
        rule_version="1.0.0",
        name="Repeated Authentication Failures Against One Account",
        status=DetectionRuleStatusEnum.ACTIVE,
        implemented=True,
        detector_type=DetectorTypeEnum.CORRELATION,
        security_objective=(
            "Detect targeted brute-force, credential stuffing, or distributed password guessing "
            "directed at a single normalized account identity within a bounded time window."
        ),
        required_event_types=("auth.failure",),
        required_fields=(
            "event_id",
            "ingestion_id",
            "timestamp",
            "source",
            "event_category",
            "event_type",
            "host",
            "user",
        ),
        matching_conditions=(
            "event_category == 'auth' and event_type == 'auth.failure'",
            "metadata.source_fields.outcome (if present) == 'failure'",
            "Non-placeholder normalized lowercase account identifier present in user field",
            "At least <threshold> distinct deduplicated failure events target the same account "
            "within <= <window_seconds> seconds measured by normalized event timestamp",
        ),
        exclusion_conditions=(
            "normalization_status in {'failed', 'unsupported', 'rejected'} or unsupported source",
            "auth.logon or auth.logoff events (and non-'failure' outcomes)",
            "Missing, null, blank, or placeholder user ('-', '(empty)', 'null', 'none', 'n/a', 'unknown')",
            "Invalid, missing, or non-UTC event timestamp (never uses metadata.ingest_time)",
            "Duplicate ingestion (possible_duplicate=True or duplicate event_id/ingestion_id/raw_hash)",
        ),
        window_seconds=DEFAULT_EVALUATION_WINDOW_SECONDS,
        threshold=DEFAULT_AUTH_FAILURE_THRESHOLD,
        severity=3,
        severity_rationale=(
            "Escalated from single auth.failure severity 2 (Low) to 3 (Medium) because "
            "concentrated failures against one account indicate credential stuffing or lockout risk."
        ),
        evidence_requirements=(
            "rule_id",
            "matched_event_ids",
            "matched_ingestion_ids",
            "target_user",
            "distinct_hosts",
            "distinct_source_ips",
            "window_start",
            "window_end",
            "observed_count",
            "threshold",
        ),
        known_false_positives=(
            "Internet-exposed SSH services attracting bots probing ubiquitous usernames (root, admin)",
            "Recently rotated user password cached on multiple client devices retrying simultaneously",
            "Misconfigured cron job or daemon using stale credentials",
        ),
    ),
    RULE_DNS_NXDOMAIN_ID: DetectionRuleSpecification(
        rule_id=RULE_DNS_NXDOMAIN_ID,
        rule_version="1.0.0",
        name="Suspicious Zeek DNS NXDOMAIN Burst Across Distinct Domains",
        status=DetectionRuleStatusEnum.ACTIVE,
        implemented=True,
        detector_type=DetectorTypeEnum.CORRELATION,
        security_objective=(
            "Detect potential DGA beaconing or aggressive DNS subdomain enumeration where a "
            "client generates repeated NXDOMAIN responses across distinct FQDNs without relying "
            "on external threat intelligence scores."
        ),
        required_event_types=("network.dns",),
        required_fields=(
            "event_id",
            "ingestion_id",
            "timestamp",
            "source",
            "event_category",
            "event_type",
            "host",
            "source_ip",
            "domain",
            "metadata.source_fields.rcode_name",
        ),
        matching_conditions=(
            "source == 'zeek' and event_category == 'network' and event_type == 'network.dns'",
            "Canonical non-null IPv4/IPv6 client source_ip and valid normalized domain present",
            "Validated metadata.source_fields.rcode_name == 'NXDOMAIN' (case-insensitive)",
            "At least <threshold> distinct normalized domain FQDNs fail with NXDOMAIN from the "
            "same client source_ip within <= <window_seconds> seconds",
        ),
        exclusion_conditions=(
            "Non-Zeek events or failed/unsupported/rejected normalization records",
            "DNS queries without rcode_name == 'NXDOMAIN' (e.g. NOERROR, SERVFAIL, omitted)",
            "Missing/placeholder domain or sensor host confused for queried domain",
            "Repeated retries for the same FQDN (deduplicated per FQDN; only distinct domains advance count)",
            "Duplicate ingestion (possible_duplicate=True or duplicate event_id/ingestion_id/raw_hash)",
        ),
        window_seconds=DEFAULT_EVALUATION_WINDOW_SECONDS,
        threshold=DEFAULT_DNS_PATTERN_THRESHOLD,
        severity=3,
        severity_rationale=(
            "Escalated from telemetry severity 1 to 3 (Medium) because >= 5 distinct nonexistent "
            "FQDN lookups by one client within 300s strongly indicates DGA or DNS brute-force."
        ),
        evidence_requirements=(
            "rule_id",
            "matched_event_ids",
            "matched_ingestion_ids",
            "source_ip",
            "destination_ips_resolvers",
            "distinct_domains",
            "rcode_name",
            "window_start",
            "window_end",
            "distinct_domain_count",
            "threshold",
        ),
        known_false_positives=(
            "Misconfigured DNS search-list suffix expansion generating nonexistent host queries",
            "Broken service-discovery client or vulnerability scanner enumerating internal subdomains",
            "Software uninstallers/trackers referencing decommissioned SaaS domains",
        ),
    ),
    RULE_DNS_SUBDOMAIN_TUNNELING_ID: DetectionRuleSpecification(
        rule_id=RULE_DNS_SUBDOMAIN_TUNNELING_ID,
        rule_version="1.0.0",
        name="Suspicious Zeek DNS High-Depth or Long Subdomain Burst",
        status=DetectionRuleStatusEnum.ACTIVE,
        implemented=True,
        detector_type=DetectorTypeEnum.CORRELATION,
        security_objective=(
            "Detect deterministic structural indicators of DNS tunneling or data exfiltration "
            "where a client queries multiple distinct long or multi-level subdomains under a "
            "single parent domain within a bounded window."
        ),
        required_event_types=("network.dns",),
        required_fields=(
            "event_id",
            "ingestion_id",
            "timestamp",
            "source",
            "event_category",
            "event_type",
            "host",
            "source_ip",
            "domain",
        ),
        matching_conditions=(
            "source == 'zeek' and event_category == 'network' and event_type == 'network.dns'",
            "Canonical client source_ip and normalized domain with >= 3 DNS labels (non-apex)",
            "Structural anomaly predicate: len(domain) >= 48, OR max(label_len) >= 20, "
            "OR (label_count >= 4 and len(subdomain_prefix) >= 24)",
            "At least <threshold> distinct normalized FQDNs sharing the same 2-label parent domain "
            "from one client source_ip within <= <window_seconds> seconds",
        ),
        exclusion_conditions=(
            "Apex 2-label domains (e.g. 'example.com') without explicit subdomain hierarchy",
            "Short ordinary subdomains below structural length/depth bounds",
            "Queries spread across unrelated parent domains that individually remain < threshold",
            "Repeated retries of a single long FQDN (distinct FQDNs required)",
            "Missing/null source_ip or domain (never substitutes sensor host for domain)",
            "Duplicate ingestion (possible_duplicate=True or duplicate event_id/ingestion_id/raw_hash)",
        ),
        window_seconds=DEFAULT_EVALUATION_WINDOW_SECONDS,
        threshold=DEFAULT_DNS_PATTERN_THRESHOLD,
        severity=3,
        severity_rationale=(
            "Escalated from telemetry severity 1 to 3 (Medium) because >= 5 distinct long/deep "
            "subdomains under one parent domain from one client is a measurable tunneling indicator."
        ),
        evidence_requirements=(
            "rule_id",
            "matched_event_ids",
            "matched_ingestion_ids",
            "source_ip",
            "base_domain",
            "distinct_subdomains",
            "max_domain_length",
            "max_label_count",
            "window_start",
            "window_end",
            "distinct_subdomain_count",
            "threshold",
        ),
        known_false_positives=(
            "CDN, telemetry, or multi-region cloud endpoints encoding cluster/instance IDs in long FQDNs",
            "Anti-spam RBL/DKIM/DMARC verification lookups issuing long subdomain queries",
            "Two-part public suffixes (e.g. '.co.uk') collapsing distinct customer domains at 2-label granularity",
        ),
    ),
    RULE_CONN_REPEATED_DEST_ID: DetectionRuleSpecification(
        rule_id=RULE_CONN_REPEATED_DEST_ID,
        rule_version="1.0.0",
        name="Repeated Network Connections to Same Destination (Evaluated — Deferred)",
        status=DetectionRuleStatusEnum.DEFERRED,
        implemented=False,
        detector_type=DetectorTypeEnum.CORRELATION,
        security_objective=(
            "Candidate rule evaluated for detecting suspicious repeated outbound/internal "
            "connections to a single destination within a bounded interval."
        ),
        required_event_types=("network.connection",),
        required_fields=(
            "source_ip",
            "destination_ip",
            "destination_port",
            "protocol",
            "timestamp",
        ),
        matching_conditions=(),
        exclusion_conditions=(
            "Not active: repeated connections to a destination cannot be reliably distinguished "
            "from normal application traffic using current NormalizedSecurityEvent fields alone."
        ),
        window_seconds=DEFAULT_EVALUATION_WINDOW_SECONDS,
        threshold=0,
        severity=1,
        severity_rationale=(
            "Deferred: assigning an attack severity without zone/allowlist/state context would "
            "misclassify normal HTTP/API/CDN/database pooling as malicious."
        ),
        evidence_requirements=(),
        known_false_positives=(
            "Normal web browsing / SPA API polling / CDN asset fetching to a single destination:443",
            "Database connection pool churn (5432), cache traffic (6379), or telemetry keepalives",
            "Package managers, OS updates, and health checks connecting repeatedly to fixed endpoints",
        ),
        deferral_rationale=(
            "NormalizedSecurityEvent currently lacks mandatory destination asset/service allowlists, "
            "network zone flags populated during normalization, unified cross-source connection failure "
            "disposition (conn_state S0/REJ is optional Zeek metadata absent from Suricata flow and "
            "Sysmon EventID 3), and behavioral periodicity baselines. Per Day 28 security policy, "
            "ordinary repeated connections must not be labeled as attacks without a defensible condition."
        ),
        required_contract_prerequisites=(
            "Normalized cross-source connection state / outcome field (established vs rejected/unanswered)",
            "Configured internal subnet / trusted service-endpoint allowlist context during evaluation",
            "Behavioral baseline or periodicity/jitter feature set for C2 beacon discrimination",
        ),
    ),
}


def _clean_normalized_text(value: Any) -> Optional[str]:
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    if (
        not stripped
        or stripped.lower() in _UNSET_PLACEHOLDERS
        or has_unsafe_control_chars(stripped)
    ):
        return None
    return stripped


def _normalize_account_identifier(value: Any) -> Optional[str]:
    cleaned = _clean_normalized_text(value)
    if cleaned is None:
        return None
    if "\\" in cleaned:
        _, account_part = cleaned.split("\\", 1)
        account_clean = account_part.strip()
        if (
            not account_clean
            or account_clean.lower() in _UNSET_PLACEHOLDERS
            or has_unsafe_control_chars(account_clean)
        ):
            return None
        return account_clean.lower()
    return cleaned.lower()


def _normalize_canonical_ip(value: Any) -> Optional[str]:
    cleaned = _clean_normalized_text(value)
    if cleaned is None:
        return None
    try:
        return str(ipaddress.ip_address(cleaned))
    except ValueError:
        return None


def _normalize_canonical_domain(value: Any) -> Optional[str]:
    cleaned = _clean_normalized_text(value)
    if cleaned is None or any(ch.isspace() for ch in cleaned):
        return None
    fqdn = cleaned.rstrip(".").lower()
    if not fqdn or fqdn in _UNSET_PLACEHOLDERS:
        return None
    return fqdn


def _normalize_port(value: Any) -> Optional[int]:
    if value is None or isinstance(value, bool) or not isinstance(value, int):
        return None
    if 0 <= value <= 65535:
        return value
    return None


def _split_domain_hierarchy(domain: str) -> Optional[Tuple[str, Tuple[str, ...], Tuple[str, ...]]]:
    """
    Split an FQDN into `(base_domain, all_labels, subdomain_labels)`.
    Returns None for single-label hosts or bare 2-label apex domains so callers
    can distinguish explicit subdomains from root domains.
    """
    labels = tuple(part for part in domain.split(".") if part)
    if len(labels) < 3:
        return None
    base_domain = ".".join(labels[-2:])
    subdomain_labels = labels[:-2]
    return base_domain, labels, subdomain_labels


def _validate_event_for_detection(
    raw_item: Any,
) -> Tuple[Optional[ValidatedNormalizedInput], Optional[str]]:
    """
    Strictly validate that an event represents a normalized, uncorrupted security
    event from a supported source before any rule logic touches it.
    """
    if isinstance(raw_item, BaseModel):
        raw_item = raw_item.model_dump()

    if not isinstance(raw_item, dict):
        return None, "non_dict_input"

    norm_status_raw = raw_item.get("normalization_status")
    if norm_status_raw is not None:
        if isinstance(norm_status_raw, Enum):
            norm_status_raw = norm_status_raw.value
        if not isinstance(norm_status_raw, str):
            return None, "invalid_normalization_status"
        norm_status = norm_status_raw.strip().lower()
        if norm_status not in ("normalized", "normalized_with_warnings"):
            return None, f"excluded_status:{norm_status}"

    disposition_raw = raw_item.get("disposition")
    if isinstance(disposition_raw, str):
        disp = disposition_raw.strip().lower()
        if disp in ("rejected", "failed", "unsupported"):
            return None, f"excluded_disposition:{disp}"

    # Support callers passing Serialization/NormalizationResult wrappers directly
    if "normalization_status" in raw_item and "event" in raw_item and "event_id" not in raw_item:
        inner_event = raw_item.get("event")
        if isinstance(inner_event, BaseModel):
            inner_event = inner_event.model_dump()
        if not isinstance(inner_event, dict):
            return None, "missing_normalized_event"
        raw_item = inner_event

    metadata = raw_item.get("metadata")
    if metadata is None and "event_metadata" in raw_item:
        metadata = raw_item.get("event_metadata")
    if not isinstance(metadata, dict):
        return None, "invalid_metadata"

    if metadata.get("possible_duplicate") is True:
        return None, "possible_duplicate_flag"

    event_id_raw = raw_item.get("event_id")
    if not _is_valid_uuid_v4(event_id_raw):
        return None, "invalid_or_missing_event_id"
    event_id = str(event_id_raw).lower()

    ingestion_id_raw = raw_item.get("ingestion_id")
    if not _is_valid_uuid_v4(ingestion_id_raw):
        return None, "invalid_or_missing_ingestion_id"
    ingestion_id = str(ingestion_id_raw).lower()

    if event_id == ingestion_id:
        return None, "event_id_equals_ingestion_id"

    ts_raw = raw_item.get("timestamp") if "timestamp" in raw_item else raw_item.get("event_timestamp")
    ts_dt = _parse_iso8601_utc(ts_raw)
    if ts_dt is None:
        return None, "invalid_timestamp"

    raw_source = raw_item.get("source") if raw_item.get("source") is not None else raw_item.get("source_type")
    if isinstance(raw_source, SourceTypeEnum):
        source_val = raw_source.value
    elif isinstance(raw_source, str):
        source_val = raw_source.strip().lower()
    else:
        return None, "invalid_source"
    if source_val not in _SUPPORTED_SOURCES:
        return None, "unsupported_source"

    raw_cat = raw_item.get("event_category")
    cat_val = raw_cat.value if isinstance(raw_cat, EventCategoryEnum) else (
        raw_cat.strip().lower() if isinstance(raw_cat, str) else ""
    )
    if cat_val not in _ALLOWED_EVENT_CATEGORIES:
        return None, "invalid_event_category"

    ev_type_raw = raw_item.get("event_type")
    if not isinstance(ev_type_raw, str):
        return None, "invalid_event_type"
    ev_type = ev_type_raw.strip().lower()
    if (
        not ev_type
        or has_unsafe_control_chars(ev_type)
        or not _EVENT_TYPE_TOKEN_RE.fullmatch(ev_type)
    ):
        return None, "invalid_event_type"

    if ev_type == "unknown":
        if cat_val != EventCategoryEnum.UNKNOWN.value:
            return None, "category_type_mismatch"
    elif "." in ev_type:
        prefix, subtype = ev_type.split(".", 1)
        if not prefix or not subtype:
            return None, "invalid_event_type"
        if prefix in _ALLOWED_EVENT_CATEGORIES and prefix != cat_val:
            return None, "category_type_mismatch"

    host = _clean_normalized_text(raw_item.get("host"))
    if host is None:
        return None, "invalid_or_missing_host"

    severity = raw_item.get("severity")
    if isinstance(severity, bool) or not isinstance(severity, int) or not (1 <= severity <= 5):
        return None, "invalid_severity"

    user_raw = raw_item.get("user") if "user" in raw_item else raw_item.get("user_name")
    raw_hash_raw = metadata.get("raw_hash")
    raw_hash = raw_hash_raw.strip().lower() if isinstance(raw_hash_raw, str) and raw_hash_raw.strip() else None
    source_fields = metadata.get("source_fields")
    if not isinstance(source_fields, dict):
        source_fields = {}

    proto_raw = raw_item.get("protocol")
    proto_val = _clean_normalized_text(
        proto_raw.value if hasattr(proto_raw, "value") else proto_raw
    )
    if proto_val is not None:
        proto_val = proto_val.lower()

    utc_dt = ts_dt.astimezone(timezone.utc)
    canonical_ts = (
        utc_dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{utc_dt.microsecond // 1000:03d}Z"
    )

    return (
        ValidatedNormalizedInput(
            event_id=event_id,
            ingestion_id=ingestion_id,
            timestamp_iso=canonical_ts,
            timestamp_dt=utc_dt,
            source=source_val,
            event_category=cat_val,
            event_type=ev_type,
            host=host,
            severity=severity,
            user=_normalize_account_identifier(user_raw),
            source_ip=_normalize_canonical_ip(raw_item.get("source_ip")),
            destination_ip=_normalize_canonical_ip(raw_item.get("destination_ip")),
            source_port=_normalize_port(raw_item.get("source_port")),
            destination_port=_normalize_port(raw_item.get("destination_port")),
            protocol=proto_val,
            domain=_normalize_canonical_domain(raw_item.get("domain")),
            raw_hash=raw_hash,
            source_fields=dict(source_fields),
        ),
        None,
    )


def _prepare_validated_unique_events(
    events: Iterable[Any],
) -> Tuple[List[ValidatedNormalizedInput], Dict[str, int]]:
    """
    Validate and deterministically deduplicate incoming normalized event records so
    repeated deliveries/replays (`possible_duplicate`, `event_id`, `ingestion_id`,
    or identical `raw_hash`) are counted once and unvalidated records are excluded.
    """
    accepted: List[ValidatedNormalizedInput] = []
    excluded_reasons: Dict[str, int] = defaultdict(int)
    seen_event_ids: set[str] = set()
    seen_ingestion_ids: set[str] = set()
    seen_raw_hashes: set[str] = set()

    for raw_item in events:
        validated, err_reason = _validate_event_for_detection(raw_item)
        if validated is None:
            excluded_reasons[err_reason or "invalid_input"] += 1
            continue
        if validated.event_id in seen_event_ids:
            excluded_reasons["duplicate_event_id"] += 1
            continue
        if validated.ingestion_id in seen_ingestion_ids:
            excluded_reasons["duplicate_ingestion_id"] += 1
            continue
        if validated.raw_hash and validated.raw_hash in seen_raw_hashes:
            excluded_reasons["duplicate_raw_hash"] += 1
            continue

        seen_event_ids.add(validated.event_id)
        seen_ingestion_ids.add(validated.ingestion_id)
        if validated.raw_hash:
            seen_raw_hashes.add(validated.raw_hash)
        accepted.append(validated)

    accepted.sort(key=lambda ev: (ev.timestamp_dt, ev.event_id))
    return accepted, dict(excluded_reasons)


def _evaluate_grouped_bursts(
    events: Sequence[ValidatedNormalizedInput],
    *,
    spec: DetectionRuleSpecification,
    window_seconds: int,
    threshold: int,
    group_key_fn: Callable[[ValidatedNormalizedInput], Optional[Tuple[str, ...]]],
    distinct_metric_fn: Optional[Callable[[ValidatedNormalizedInput], str]] = None,
    build_match_fn: Callable[
        [Tuple[str, ...], List[ValidatedNormalizedInput], int], DeterministicRuleMatch
    ],
) -> List[DeterministicRuleMatch]:
    """
    Shared sliding-window burst detector with contiguous burst coalescing.

    Groups qualifying normalized events by `group_key_fn`, slides an inclusive
    `<= window_seconds` window across chronologically ordered events, counts either
    unique events (`distinct_metric_fn is None`) or distinct attribute values (e.g.
    distinct queried FQDNs for DNS rules), extends an active qualifying burst across
    remaining events inside that burst's window to avoid per-event duplicate spam,
    and resumes cleanly after each finalized burst.
    """
    if window_seconds <= 0 or threshold < 1:
        raise ValueError("window_seconds and threshold must be positive integers")

    grouped: Dict[Tuple[str, ...], List[ValidatedNormalizedInput]] = defaultdict(list)
    for ev in events:
        key = group_key_fn(ev)
        if key is not None:
            grouped[key].append(ev)

    matches: List[DeterministicRuleMatch] = []
    for key in sorted(grouped.keys()):
        bucket = grouped[key]
        bucket.sort(key=lambda ev: (ev.timestamp_dt, ev.event_id))

        n = len(bucket)
        idx_start = 0
        while idx_start < n:
            left = idx_start
            triggered_range: Optional[Tuple[int, int]] = None

            for right in range(idx_start, n):
                while (
                    left < right
                    and (bucket[right].timestamp_dt - bucket[left].timestamp_dt).total_seconds()
                    > window_seconds
                ):
                    left += 1

                current_slice = bucket[left : right + 1]
                metric_count = (
                    len({distinct_metric_fn(item) for item in current_slice})
                    if distinct_metric_fn is not None
                    else len(current_slice)
                )
                if metric_count >= threshold:
                    # Coalesce trailing events falling within the same active burst window
                    burst_end = right
                    while (
                        burst_end + 1 < n
                        and (
                            bucket[burst_end + 1].timestamp_dt - bucket[left].timestamp_dt
                        ).total_seconds()
                        <= window_seconds
                    ):
                        burst_end += 1
                    triggered_range = (left, burst_end)
                    break

            if triggered_range is None:
                break

            b_left, b_right = triggered_range
            burst_events = bucket[b_left : b_right + 1]
            observed_count = (
                len({distinct_metric_fn(item) for item in burst_events})
                if distinct_metric_fn is not None
                else len(burst_events)
            )
            matches.append(build_match_fn(key, burst_events, observed_count))
            idx_start = b_right + 1

    matches.sort(key=lambda m: (m.window_end, m.rule_id, m.trigger_event_id))
    return matches


def _is_auth_failure(ev: ValidatedNormalizedInput) -> bool:
    if ev.event_category != EventCategoryEnum.AUTH.value or ev.event_type != "auth.failure":
        return False
    outcome = ev.source_fields.get("outcome")
    if isinstance(outcome, str) and outcome.strip():
        return outcome.strip().lower() == "failure"
    return True


def _build_auth_src_ip_match(
    spec: DetectionRuleSpecification,
    window_seconds: int,
    threshold: int,
) -> Callable[[Tuple[str, ...], List[ValidatedNormalizedInput], int], DeterministicRuleMatch]:
    def _builder(
        key: Tuple[str, ...],
        burst: List[ValidatedNormalizedInput],
        observed_count: int,
    ) -> DeterministicRuleMatch:
        src_ip = key[0]
        hosts = sorted({ev.host for ev in burst})
        users = sorted({ev.user for ev in burst if ev.user is not None})
        trigger = burst[-1]
        return DeterministicRuleMatch(
            rule_id=spec.rule_id,
            rule_version=spec.rule_version,
            rule_name=spec.name,
            severity=spec.severity,
            detector_type=spec.detector_type,
            grouping_key={"source_ip": src_ip},
            matched_conditions=(
                "event_category == 'auth'",
                "event_type == 'auth.failure'",
                f"source_ip == {src_ip}",
                f"observed_count ({observed_count}) >= threshold ({threshold}) within {window_seconds}s",
            ),
            matched_event_ids=tuple(ev.event_id for ev in burst),
            matched_ingestion_ids=tuple(ev.ingestion_id for ev in burst),
            trigger_event_id=trigger.event_id,
            trigger_timestamp=trigger.timestamp_iso,
            trigger_host=trigger.host,
            trigger_event_type=trigger.event_type,
            window_start=burst[0].timestamp_iso,
            window_end=trigger.timestamp_iso,
            window_seconds=window_seconds,
            observed_count=observed_count,
            threshold=threshold,
            evidence=(
                EvidenceItem(field="source_ip", value=src_ip, indicator="repeated_auth_failure_origin"),
                EvidenceItem(field="event_type", value="auth.failure", indicator="failed_authentication_outcome"),
                EvidenceItem(field="host", value=hosts, indicator="affected_hosts"),
                EvidenceItem(field="user", value=users, indicator="targeted_accounts"),
            ),
            explanation=(
                f"Detected {observed_count} deduplicated failed authentication events "
                f"(threshold={threshold}) from source_ip={src_ip} between "
                f"{burst[0].timestamp_iso} and {trigger.timestamp_iso} "
                f"(window={window_seconds}s) targeting hosts={hosts}."
            ),
            context={
                "distinct_hosts": hosts,
                "distinct_users": users,
            },
        )

    return _builder


def _build_auth_account_match(
    spec: DetectionRuleSpecification,
    window_seconds: int,
    threshold: int,
) -> Callable[[Tuple[str, ...], List[ValidatedNormalizedInput], int], DeterministicRuleMatch]:
    def _builder(
        key: Tuple[str, ...],
        burst: List[ValidatedNormalizedInput],
        observed_count: int,
    ) -> DeterministicRuleMatch:
        target_user = key[0]
        hosts = sorted({ev.host for ev in burst})
        source_ips = sorted({ev.source_ip for ev in burst if ev.source_ip is not None})
        trigger = burst[-1]
        return DeterministicRuleMatch(
            rule_id=spec.rule_id,
            rule_version=spec.rule_version,
            rule_name=spec.name,
            severity=spec.severity,
            detector_type=spec.detector_type,
            grouping_key={"user": target_user},
            matched_conditions=(
                "event_category == 'auth'",
                "event_type == 'auth.failure'",
                f"normalized user == {target_user}",
                f"observed_count ({observed_count}) >= threshold ({threshold}) within {window_seconds}s",
            ),
            matched_event_ids=tuple(ev.event_id for ev in burst),
            matched_ingestion_ids=tuple(ev.ingestion_id for ev in burst),
            trigger_event_id=trigger.event_id,
            trigger_timestamp=trigger.timestamp_iso,
            trigger_host=trigger.host,
            trigger_event_type=trigger.event_type,
            window_start=burst[0].timestamp_iso,
            window_end=trigger.timestamp_iso,
            window_seconds=window_seconds,
            observed_count=observed_count,
            threshold=threshold,
            evidence=(
                EvidenceItem(field="user", value=target_user, indicator="repeated_auth_failure_account"),
                EvidenceItem(field="event_type", value="auth.failure", indicator="failed_authentication_outcome"),
                EvidenceItem(field="host", value=hosts, indicator="target_hosts"),
                EvidenceItem(field="source_ip", value=source_ips, indicator="originating_source_ips"),
            ),
            explanation=(
                f"Detected {observed_count} deduplicated failed authentication events "
                f"(threshold={threshold}) targeting account user={target_user} between "
                f"{burst[0].timestamp_iso} and {trigger.timestamp_iso} "
                f"(window={window_seconds}s) from source_ips={source_ips} on hosts={hosts}."
            ),
            context={
                "distinct_hosts": hosts,
                "distinct_source_ips": source_ips,
            },
        )

    return _builder


def _is_zeek_nxdomain(ev: ValidatedNormalizedInput) -> Optional[Tuple[str, ...]]:
    if (
        ev.source != SourceTypeEnum.ZEEK.value
        or ev.event_category != EventCategoryEnum.NETWORK.value
        or ev.event_type != "network.dns"
    ):
        return None
    if ev.source_ip is None or ev.domain is None:
        return None
    rcode = ev.source_fields.get("rcode_name")
    if not isinstance(rcode, str) or rcode.strip().upper() != "NXDOMAIN":
        return None
    return (ev.source_ip,)


def _build_dns_nxdomain_match(
    spec: DetectionRuleSpecification,
    window_seconds: int,
    threshold: int,
) -> Callable[[Tuple[str, ...], List[ValidatedNormalizedInput], int], DeterministicRuleMatch]:
    def _builder(
        key: Tuple[str, ...],
        burst: List[ValidatedNormalizedInput],
        observed_count: int,
    ) -> DeterministicRuleMatch:
        src_ip = key[0]
        distinct_domains = sorted({ev.domain for ev in burst if ev.domain is not None})
        resolvers = sorted({ev.destination_ip for ev in burst if ev.destination_ip is not None})
        qtypes = sorted(
            {
                str(ev.source_fields["qtype_name"]).strip().upper()
                for ev in burst
                if isinstance(ev.source_fields.get("qtype_name"), str)
                and ev.source_fields["qtype_name"].strip()
            }
        )
        trigger = burst[-1]
        return DeterministicRuleMatch(
            rule_id=spec.rule_id,
            rule_version=spec.rule_version,
            rule_name=spec.name,
            severity=spec.severity,
            detector_type=spec.detector_type,
            grouping_key={"source_ip": src_ip, "rcode_name": "NXDOMAIN"},
            matched_conditions=(
                "source == 'zeek' and event_type == 'network.dns'",
                "metadata.source_fields.rcode_name == 'NXDOMAIN'",
                f"source_ip == {src_ip}",
                f"distinct_domains ({observed_count}) >= threshold ({threshold}) within {window_seconds}s",
            ),
            matched_event_ids=tuple(ev.event_id for ev in burst),
            matched_ingestion_ids=tuple(ev.ingestion_id for ev in burst),
            trigger_event_id=trigger.event_id,
            trigger_timestamp=trigger.timestamp_iso,
            trigger_host=trigger.host,
            trigger_event_type=trigger.event_type,
            window_start=burst[0].timestamp_iso,
            window_end=trigger.timestamp_iso,
            window_seconds=window_seconds,
            observed_count=observed_count,
            threshold=threshold,
            evidence=(
                EvidenceItem(field="source_ip", value=src_ip, indicator="dns_client_source_ip"),
                EvidenceItem(field="metadata.source_fields.rcode_name", value="NXDOMAIN", indicator="nonexistent_domain_response"),
                EvidenceItem(field="domain", value=distinct_domains, indicator="distinct_nxdomain_queries"),
                EvidenceItem(field="destination_ip", value=resolvers, indicator="dns_resolvers"),
            ),
            explanation=(
                f"Detected {observed_count} distinct NXDOMAIN DNS queries (total events={len(burst)}, "
                f"threshold={threshold}) from source_ip={src_ip} between "
                f"{burst[0].timestamp_iso} and {trigger.timestamp_iso} (window={window_seconds}s)."
            ),
            context={
                "total_matching_events": len(burst),
                "distinct_domains": distinct_domains,
                "resolvers": resolvers,
                "qtype_names": qtypes,
            },
        )

    return _builder


def _suspicious_dns_subdomain_group(ev: ValidatedNormalizedInput) -> Optional[Tuple[str, ...]]:
    if (
        ev.source != SourceTypeEnum.ZEEK.value
        or ev.event_category != EventCategoryEnum.NETWORK.value
        or ev.event_type != "network.dns"
    ):
        return None
    if ev.source_ip is None or ev.domain is None:
        return None

    split = _split_domain_hierarchy(ev.domain)
    if split is None:
        return None
    base_domain, labels, sub_labels = split
    max_label_len = max((len(lbl) for lbl in sub_labels), default=0)
    sub_prefix_len = len(".".join(sub_labels))
    is_structurally_unusual = (
        len(ev.domain) >= _LONG_DNS_DOMAIN_THRESHOLD
        or max_label_len >= _LONG_DNS_LABEL_THRESHOLD
        or (
            len(labels) >= _DEEP_DNS_MIN_LABELS
            and sub_prefix_len >= _DEEP_DNS_SUBDOMAIN_PREFIX_THRESHOLD
        )
    )
    if not is_structurally_unusual:
        return None
    return (ev.source_ip, base_domain)


def _build_dns_subdomain_match(
    spec: DetectionRuleSpecification,
    window_seconds: int,
    threshold: int,
) -> Callable[[Tuple[str, ...], List[ValidatedNormalizedInput], int], DeterministicRuleMatch]:
    def _builder(
        key: Tuple[str, ...],
        burst: List[ValidatedNormalizedInput],
        observed_count: int,
    ) -> DeterministicRuleMatch:
        src_ip, base_domain = key
        distinct_domains = sorted({ev.domain for ev in burst if ev.domain is not None})
        max_len = max(len(d) for d in distinct_domains)
        max_labels = max(len(d.split(".")) for d in distinct_domains)
        resolvers = sorted({ev.destination_ip for ev in burst if ev.destination_ip is not None})
        trigger = burst[-1]
        return DeterministicRuleMatch(
            rule_id=spec.rule_id,
            rule_version=spec.rule_version,
            rule_name=spec.name,
            severity=spec.severity,
            detector_type=spec.detector_type,
            grouping_key={"source_ip": src_ip, "base_domain": base_domain},
            matched_conditions=(
                "source == 'zeek' and event_type == 'network.dns'",
                f"source_ip == {src_ip} querying subdomains under base_domain == {base_domain}",
                "Unusual DNS subdomain length/depth predicate satisfied",
                f"distinct_subdomains ({observed_count}) >= threshold ({threshold}) within {window_seconds}s",
            ),
            matched_event_ids=tuple(ev.event_id for ev in burst),
            matched_ingestion_ids=tuple(ev.ingestion_id for ev in burst),
            trigger_event_id=trigger.event_id,
            trigger_timestamp=trigger.timestamp_iso,
            trigger_host=trigger.host,
            trigger_event_type=trigger.event_type,
            window_start=burst[0].timestamp_iso,
            window_end=trigger.timestamp_iso,
            window_seconds=window_seconds,
            observed_count=observed_count,
            threshold=threshold,
            evidence=(
                EvidenceItem(field="source_ip", value=src_ip, indicator="dns_client_source_ip"),
                EvidenceItem(field="domain", value=distinct_domains, indicator=f"unusual_subdomains_under:{base_domain}"),
                EvidenceItem(field="destination_ip", value=resolvers, indicator="dns_resolvers"),
            ),
            explanation=(
                f"Detected {observed_count} distinct long/high-depth DNS subdomains "
                f"(max_length={max_len}, max_labels={max_labels}, threshold={threshold}) under "
                f"base_domain={base_domain} from source_ip={src_ip} between "
                f"{burst[0].timestamp_iso} and {trigger.timestamp_iso} (window={window_seconds}s)."
            ),
            context={
                "base_domain": base_domain,
                "total_matching_events": len(burst),
                "distinct_subdomains": distinct_domains,
                "max_domain_length": max_len,
                "max_label_count": max_labels,
                "resolvers": resolvers,
            },
        )

    return _builder


def evaluate_repeated_auth_failures_by_source_ip(
    events: Iterable[Any],
    *,
    window_seconds: int = DEFAULT_EVALUATION_WINDOW_SECONDS,
    threshold: int = DEFAULT_AUTH_FAILURE_THRESHOLD,
) -> List[DeterministicRuleMatch]:
    """Evaluate Rule A (`autosoc.auth.repeated_failures_src_ip`) on normalized events."""
    validated, _ = _prepare_validated_unique_events(events)
    spec = RULE_SPECIFICATIONS[RULE_AUTH_SRC_IP_ID]
    return _evaluate_grouped_bursts(
        validated,
        spec=spec,
        window_seconds=window_seconds,
        threshold=threshold,
        group_key_fn=lambda ev: (
            (ev.source_ip,) if _is_auth_failure(ev) and ev.source_ip is not None else None
        ),
        build_match_fn=_build_auth_src_ip_match(spec, window_seconds, threshold),
    )


def evaluate_repeated_auth_failures_by_account(
    events: Iterable[Any],
    *,
    window_seconds: int = DEFAULT_EVALUATION_WINDOW_SECONDS,
    threshold: int = DEFAULT_AUTH_FAILURE_THRESHOLD,
) -> List[DeterministicRuleMatch]:
    """Evaluate Rule B (`autosoc.auth.repeated_failures_account`) on normalized events."""
    validated, _ = _prepare_validated_unique_events(events)
    spec = RULE_SPECIFICATIONS[RULE_AUTH_ACCOUNT_ID]
    return _evaluate_grouped_bursts(
        validated,
        spec=spec,
        window_seconds=window_seconds,
        threshold=threshold,
        group_key_fn=lambda ev: (
            (ev.user,) if _is_auth_failure(ev) and ev.user is not None else None
        ),
        build_match_fn=_build_auth_account_match(spec, window_seconds, threshold),
    )


def evaluate_suspicious_dns_nxdomain_burst(
    events: Iterable[Any],
    *,
    window_seconds: int = DEFAULT_EVALUATION_WINDOW_SECONDS,
    threshold: int = DEFAULT_DNS_PATTERN_THRESHOLD,
) -> List[DeterministicRuleMatch]:
    """Evaluate Rule C1 (`autosoc.dns.nxdomain_burst`) on normalized Zeek DNS events."""
    validated, _ = _prepare_validated_unique_events(events)
    spec = RULE_SPECIFICATIONS[RULE_DNS_NXDOMAIN_ID]
    return _evaluate_grouped_bursts(
        validated,
        spec=spec,
        window_seconds=window_seconds,
        threshold=threshold,
        group_key_fn=_is_zeek_nxdomain,
        distinct_metric_fn=lambda ev: ev.domain or "",
        build_match_fn=_build_dns_nxdomain_match(spec, window_seconds, threshold),
    )


def evaluate_suspicious_dns_subdomain_tunneling(
    events: Iterable[Any],
    *,
    window_seconds: int = DEFAULT_EVALUATION_WINDOW_SECONDS,
    threshold: int = DEFAULT_DNS_PATTERN_THRESHOLD,
) -> List[DeterministicRuleMatch]:
    """Evaluate Rule C2 (`autosoc.dns.subdomain_tunneling_burst`) on normalized Zeek DNS events."""
    validated, _ = _prepare_validated_unique_events(events)
    spec = RULE_SPECIFICATIONS[RULE_DNS_SUBDOMAIN_TUNNELING_ID]
    return _evaluate_grouped_bursts(
        validated,
        spec=spec,
        window_seconds=window_seconds,
        threshold=threshold,
        group_key_fn=_suspicious_dns_subdomain_group,
        distinct_metric_fn=lambda ev: ev.domain or "",
        build_match_fn=_build_dns_subdomain_match(spec, window_seconds, threshold),
    )


def evaluate_deterministic_detection_rules(
    events: Iterable[Any],
    *,
    window_seconds: int = DEFAULT_EVALUATION_WINDOW_SECONDS,
    auth_failure_threshold: int = DEFAULT_AUTH_FAILURE_THRESHOLD,
    dns_pattern_threshold: int = DEFAULT_DNS_PATTERN_THRESHOLD,
) -> RuleEvaluationReport:
    """
    Validate incoming normalized events once, deduplicate deliveries, evaluate all
    active deterministic rules (`Rule A`, `Rule B`, `Rule C1`, `Rule C2`), and return
    explainable findings alongside exclusion telemetry and deferred rule metadata (`Rule D`).
    """
    validated, excluded_reasons = _prepare_validated_unique_events(events)

    spec_a = RULE_SPECIFICATIONS[RULE_AUTH_SRC_IP_ID]
    spec_b = RULE_SPECIFICATIONS[RULE_AUTH_ACCOUNT_ID]
    spec_c1 = RULE_SPECIFICATIONS[RULE_DNS_NXDOMAIN_ID]
    spec_c2 = RULE_SPECIFICATIONS[RULE_DNS_SUBDOMAIN_TUNNELING_ID]

    all_matches: List[DeterministicRuleMatch] = []
    all_matches.extend(
        _evaluate_grouped_bursts(
            validated,
            spec=spec_a,
            window_seconds=window_seconds,
            threshold=auth_failure_threshold,
            group_key_fn=lambda ev: (
                (ev.source_ip,) if _is_auth_failure(ev) and ev.source_ip is not None else None
            ),
            build_match_fn=_build_auth_src_ip_match(
                spec_a, window_seconds, auth_failure_threshold
            ),
        )
    )
    all_matches.extend(
        _evaluate_grouped_bursts(
            validated,
            spec=spec_b,
            window_seconds=window_seconds,
            threshold=auth_failure_threshold,
            group_key_fn=lambda ev: (
                (ev.user,) if _is_auth_failure(ev) and ev.user is not None else None
            ),
            build_match_fn=_build_auth_account_match(
                spec_b, window_seconds, auth_failure_threshold
            ),
        )
    )
    all_matches.extend(
        _evaluate_grouped_bursts(
            validated,
            spec=spec_c1,
            window_seconds=window_seconds,
            threshold=dns_pattern_threshold,
            group_key_fn=_is_zeek_nxdomain,
            distinct_metric_fn=lambda ev: ev.domain or "",
            build_match_fn=_build_dns_nxdomain_match(
                spec_c1, window_seconds, dns_pattern_threshold
            ),
        )
    )
    all_matches.extend(
        _evaluate_grouped_bursts(
            validated,
            spec=spec_c2,
            window_seconds=window_seconds,
            threshold=dns_pattern_threshold,
            group_key_fn=_suspicious_dns_subdomain_group,
            distinct_metric_fn=lambda ev: ev.domain or "",
            build_match_fn=_build_dns_subdomain_match(
                spec_c2, window_seconds, dns_pattern_threshold
            ),
        )
    )
    all_matches.sort(key=lambda m: (m.window_end, m.rule_id, m.trigger_event_id))

    deferred = tuple(
        spec
        for spec in RULE_SPECIFICATIONS.values()
        if spec.status == DetectionRuleStatusEnum.DEFERRED
    )
    return RuleEvaluationReport(
        matches=tuple(all_matches),
        evaluated_event_count=len(validated),
        excluded_event_count=sum(excluded_reasons.values()),
        excluded_reasons=excluded_reasons,
        deferred_rules=deferred,
    )
