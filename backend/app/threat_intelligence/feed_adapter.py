"""
AutoSOC Phase 3 Day 51 — Bounded Threat-Intel Feed Adapter & Knowledge Ingestion Service

Implements:
  1. `ThreatIntelFeedAdapterProtocol` and offline bounded `JsonIOCFeedAdapter` supporting
     AutoSOC IOC feed JSON envelopes, flat IOC lists, and MISP Event/Attribute JSON exports.
  2. Strict payload size limit (1 MiB), pagination caps, duplicate batch SHA-256 guard,
     timeout enforcement (`asyncio.wait_for`), and retryable vs terminal error classification.
  3. Deterministic multi-source IOC deduplication & conservative conflict resolution
     (MALICIOUS vs BENIGN -> UNKNOWN + warning).
  4. Offline synthetic IOC evaluation fixture corpus (`DEFAULT_SYNTHETIC_IOC_FIXTURES`)
     and cross-developer DJ Qdrant chunk / Shreyash UI DTO projections.

Zero live external network requests or API calls are executed by default.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from enum import Enum
import hashlib
import json
import logging
import re
from typing import Any, Dict, List, Optional, Protocol, Sequence, Set, Tuple, Union

from app.core.logging import sanitize_log_text
from app.core.threat_sanitization import (
    evaluate_retrieved_chunk_operational_eligibility,
    exceeds_max_nesting_depth,
)
from app.events.schemas import PYDANTIC_V2, BaseModel, Field
from app.events.validation import ValidationErrorCategory, ValidationIssue, has_unsafe_control_chars
from app.mitre.knowledge import MitreAttackKnowledgeBase
from app.threat_intelligence._security_utils import (
    UntrustedTextFlags,
    normalize_utc_timestamp_strict,
    utc_now_canonical_iso,
)
from app.threat_intelligence.knowledge_contracts import (
    APPROVED_TI_SOURCE_BY_ID,
    APPROVED_TI_SOURCE_INVENTORY,
    CanonicalIOCRecord,
    IOCDetailDTO,
    IOCListItemDTO,
    IOCListResponse,
    IOCTypeEnum,
    ThreatIntelKnowledgeChunkContract,
    ThreatIntelSourceStatusDTO,
    ThreatIntelSourceStatusEnum,
    canonicalize_ioc_record,
)
from app.threat_intelligence.schemas import ObservableVerdictEnum

if PYDANTIC_V2:
    from pydantic import ConfigDict

logger = logging.getLogger(__name__)

MAX_FEED_PAYLOAD_BYTES = 1024 * 1024  # 1 MiB strict ceiling
MAX_FEED_RECORDS_PER_CALL = 1000
DEFAULT_FEED_PAGE_LIMIT = 100
DEFAULT_FEED_TIMEOUT_SECONDS = 5.0
MAX_FEED_QUERY_LIMIT = 500

_MISP_TYPE_MAP: Dict[str, str] = {
    "ip-src": "ip",
    "ip-dst": "ip",
    "domain": "domain",
    "hostname": "domain",
    "url": "url",
    "md5": "file_hash",
    "sha1": "file_hash",
    "sha256": "file_hash",
}
_ATT_CK_IN_TAG_RE = re.compile(r"\b(T\d{4}(?:\.\d{3})?)\b", re.IGNORECASE)


# ---------------------------------------------------------------------------
# Feed Status, Error Taxonomy & Quarantine Models
# ---------------------------------------------------------------------------


class FeedIngestionStatusEnum(str, Enum):
    """Outcome states for a threat-intel feed batch ingestion run."""

    SUCCEEDED = "succeeded"
    PARTIAL_SUCCESS = "partial_success"
    REJECTED_DUPLICATE_BATCH = "rejected_duplicate_batch"
    FAILED_TIMEOUT = "failed_timeout"
    FAILED_RATE_LIMITED = "failed_rate_limited"
    FAILED_UPSTREAM = "failed_upstream"
    FAILED_VALIDATION = "failed_validation"
    UNCONFIGURED = "unconfigured"


class FeedFailureCategoryEnum(str, Enum):
    """Explicit classification separating retryable upstream failures from terminal errors."""

    RETRYABLE_RATE_LIMIT = "retryable_rate_limit"
    RETRYABLE_TIMEOUT = "retryable_timeout"
    RETRYABLE_UPSTREAM = "retryable_upstream"
    TERMINAL_VALIDATION = "terminal_validation"
    TERMINAL_OVERSIZED = "terminal_oversized"
    TERMINAL_UNCONFIGURED = "terminal_unconfigured"
    TERMINAL_DUPLICATE_BATCH = "terminal_duplicate_batch"


class FeedIngestionError(Exception):
    """Structured error raised by feed adapters with sanitized diagnostics."""

    def __init__(
        self,
        message: str,
        *,
        category: FeedFailureCategoryEnum,
        retryable: bool,
    ) -> None:
        safe_msg = sanitize_log_text(message, max_length=320)
        super().__init__(safe_msg)
        self.message = safe_msg
        self.category = category
        self.retryable = retryable


class FeedBatchRequest(BaseModel):
    """Bounded request contract for ingesting an offline or mock TI feed batch."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    source_id: str = Field(min_length=1, max_length=64)
    payload: Optional[Union[Dict[str, Any], List[Dict[str, Any]], str, bytes]] = None
    limit: int = Field(default=DEFAULT_FEED_PAGE_LIMIT, ge=1, le=MAX_FEED_RECORDS_PER_CALL)
    offset: int = Field(default=0, ge=0)
    feed_batch_id: Optional[str] = Field(default=None, max_length=128)
    timeout_seconds: float = Field(default=DEFAULT_FEED_TIMEOUT_SECONDS, gt=0.0, le=60.0)
    reject_unknown_mitre: bool = False
    ingested_at: Optional[str] = None
    require_live_network: bool = False


class QuarantinedIOCRecord(BaseModel):
    """Structured quarantine entry for an invalid/rejected IOC record inside a feed batch."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    record_index: int
    raw_ioc_type: Optional[str] = None
    raw_value_preview: Optional[str] = None
    reason: str


class FeedIngestionReport(BaseModel):
    """Deterministic audit report emitted for every feed batch ingestion call."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    source_id: str
    feed_batch_id: str
    batch_sha256: str
    status: FeedIngestionStatusEnum
    retryable: bool = False
    failure_category: Optional[FeedFailureCategoryEnum] = None
    error_message: Optional[str] = None
    total_in_payload: int = 0
    processed_in_batch: int = 0
    accepted_count: int = 0
    merged_duplicate_count: int = 0
    rejected_count: int = 0
    limit: int = DEFAULT_FEED_PAGE_LIMIT
    offset: int = 0
    has_more: bool = False
    next_offset: Optional[int] = None
    ingested_at: str
    records: List[CanonicalIOCRecord] = Field(default_factory=list)
    rejected_records: List[QuarantinedIOCRecord] = Field(default_factory=list)


class ThreatIntelFeedAdapterProtocol(Protocol):
    """Protocol implemented by all Day 51+ TI feed batch adapters."""

    async def fetch_and_parse_batch(
        self, request: FeedBatchRequest
    ) -> Tuple[List[Dict[str, Any]], int, bool, str, str]:
        """
        Return `(raw_records_slice, total_count, has_more, feed_batch_id, batch_sha256)`
        without leaking credentials or exceeding memory/size ceilings.
        """


# ---------------------------------------------------------------------------
# Deterministic Synthetic Offline Evaluation Fixture Corpus
# ---------------------------------------------------------------------------

DEFAULT_SYNTHETIC_IOC_FIXTURES: Tuple[Dict[str, Any], ...] = (
    {
        "ioc_type": "ip",
        "value": "203.0.113.10",
        "source_id": "autosoc_synthetic_ioc_fixture",
        "external_record_id": "SYN-IOC-0001",
        "reference_url": "https://attack.mitre.org/techniques/T1071/001/",
        "first_seen": "2026-12-01T08:00:00Z",
        "last_seen": "2026-12-05T14:30:00Z",
        "expires_at": "2027-06-01T00:00:00Z",
        "confidence": 0.92,
        "verdict": "malicious",
        "severity": 4,
        "tags": ["synthetic_c2", "http_beacon"],
        "related_mitre_techniques": ["T1071.001", "T1105"],
        "description": "Synthetic TEST-NET-3 C2 relay fixture demonstrating HTTP application-layer beaconing.",
        "evidence_summary": "Controlled RFC 5737 synthetic beacon fixture (T1071.001 / T1105).",
        "revoked": False,
        "is_synthetic_fixture": True,
    },
    {
        "ioc_type": "ipv6",
        "value": "2001:0db8:85a3:0000:0000:8a2e:0370:7334",
        "source_id": "autosoc_synthetic_ioc_fixture",
        "external_record_id": "SYN-IOC-0002",
        "reference_url": "https://attack.mitre.org/techniques/T1573/002/",
        "first_seen": "2026-12-02T09:15:00Z",
        "last_seen": "2026-12-05T16:00:00Z",
        "expires_at": "2027-06-01T00:00:00Z",
        "confidence": 0.85,
        "verdict": "suspicious",
        "severity": 3,
        "tags": ["synthetic_ipv6", "encrypted_channel"],
        "related_mitre_techniques": ["T1573.002"],
        "description": "Synthetic RFC 3849 IPv6 documentation address used to verify canonical RFC 5952 compression.",
        "evidence_summary": "Controlled RFC 3849 IPv6 C2 staging fixture (T1573.002).",
        "revoked": False,
        "is_synthetic_fixture": True,
    },
    {
        "ioc_type": "domain",
        "value": "C2-Beacon.Example.INVALID.",
        "source_id": "autosoc_synthetic_ioc_fixture",
        "external_record_id": "SYN-IOC-0003",
        "reference_url": "https://attack.mitre.org/techniques/T1568/002/",
        "first_seen": "2026-12-03T10:00:00Z",
        "last_seen": "2026-12-06T00:00:00Z",
        "expires_at": "2027-06-01T00:00:00Z",
        "confidence": 0.88,
        "verdict": "malicious",
        "severity": 4,
        "tags": ["synthetic_dga", "dns_c2"],
        "related_mitre_techniques": ["T1568.002", "T1071.004"],
        "description": "Synthetic RFC 2606 reserved .invalid domain linked to DGA and DNS C2 detection rules.",
        "evidence_summary": "Controlled .invalid domain fixture for DGA/DNS ATT&CK validation.",
        "revoked": False,
        "is_synthetic_fixture": True,
    },
    {
        "ioc_type": "url",
        "value": "HTTPS://Downloads.Example.INVALID:8443/Stage2/Payload.ps1?Token=CaseSensitiveAbC",
        "source_id": "autosoc_synthetic_ioc_fixture",
        "external_record_id": "SYN-IOC-0004",
        "reference_url": "https://attack.mitre.org/techniques/T1059/001/",
        "first_seen": "2026-12-04T12:00:00Z",
        "last_seen": "2026-12-05T19:45:00Z",
        "expires_at": "2027-06-01T00:00:00Z",
        "confidence": 0.95,
        "verdict": "malicious",
        "severity": 5,
        "tags": ["synthetic_stager", "powershell"],
        "related_mitre_techniques": ["T1059.001", "T1105"],
        "description": "Synthetic PowerShell second-stage URL fixture verifying host lowercasing and case-sensitive path preservation.",
        "evidence_summary": "Controlled synthetic PowerShell delivery URL fixture.",
        "revoked": False,
        "is_synthetic_fixture": True,
    },
    {
        "ioc_type": "file_hash",
        "value": "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855",
        "source_id": "autosoc_synthetic_ioc_fixture",
        "external_record_id": "SYN-IOC-0005",
        "reference_url": "https://attack.mitre.org/techniques/T1003/001/",
        "first_seen": "2026-12-01T00:00:00Z",
        "last_seen": "2026-12-05T20:00:00Z",
        "expires_at": "2027-06-01T00:00:00Z",
        "confidence": 0.90,
        "verdict": "malicious",
        "severity": 4,
        "tags": ["synthetic_hash", "lsass_dumper"],
        "related_mitre_techniques": ["T1003.001"],
        "description": "Inert SHA-256 empty-file digest used strictly as a synthetic credential-dumping payload hash fixture.",
        "evidence_summary": "Inert synthetic SHA-256 hash linked to T1003.001 LSASS Memory.",
        "revoked": False,
        "is_synthetic_fixture": True,
    },
)


# ---------------------------------------------------------------------------
# MISP JSON Envelope Helper & JsonIOCFeedAdapter
# ---------------------------------------------------------------------------


def _epoch_or_iso_to_timestamp(raw_ts: Any) -> Optional[str]:
    if raw_ts is None:
        return None
    if isinstance(raw_ts, (int, float)) and not isinstance(raw_ts, bool):
        return datetime.fromtimestamp(float(raw_ts), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    if isinstance(raw_ts, str):
        stripped = raw_ts.strip()
        if stripped.isdigit():
            return datetime.fromtimestamp(float(stripped), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        return stripped
    return str(raw_ts)


def _convert_misp_attributes_to_records(
    event_obj: Dict[str, Any],
    attributes: Sequence[Any],
    *,
    default_source_id: str,
) -> List[Dict[str, Any]]:
    """Translate MISP JSON Attribute records into standard IOC candidate dicts."""
    event_info = event_obj.get("info")
    event_uuid = str(event_obj.get("uuid") or "")[:64] or None
    event_ts = _epoch_or_iso_to_timestamp(event_obj.get("timestamp") or event_obj.get("date"))
    converted: List[Dict[str, Any]] = []

    for attr in attributes:
        if not isinstance(attr, dict):
            converted.append({"__parse_error": "Non-object MISP attribute"})
            continue

        raw_attr_type = str(attr.get("type") or "").strip().lower()
        raw_val = attr.get("value")
        mapped_type = _MISP_TYPE_MAP.get(raw_attr_type)
        if not mapped_type:
            converted.append(
                {
                    "__parse_error": f"Unsupported MISP attribute type '{raw_attr_type[:32]}'",
                    "ioc_type": raw_attr_type or None,
                    "value": str(raw_val)[:80] if raw_val is not None else None,
                }
            )
            continue

        tags: List[str] = []
        mitre_ids: List[str] = []
        for tag_obj in (attr.get("Tag") or []):
            if not isinstance(tag_obj, dict):
                continue
            tag_name = tag_obj.get("name")
            if not isinstance(tag_name, str) or not tag_name.strip():
                continue
            for match in _ATT_CK_IN_TAG_RE.findall(tag_name):
                up = match.upper()
                if up not in mitre_ids:
                    mitre_ids.append(up)
            # Strip galaxy namespaces for clean bounded tag storage
            short_tag = tag_name.split(":")[-1].strip().strip('"')
            if short_tag and len(tags) < 32:
                # Replace spaces/quotes conservatively for _SAFE_TAG_RE
                safe_candidate = re.sub(r"[^a-z0-9_.:/-]+", "_", short_tag.lower()).strip("_")
                if safe_candidate and safe_candidate not in tags:
                    tags.append(safe_candidate[:64])

        to_ids = bool(attr.get("to_ids", False))
        comment = attr.get("comment") or event_info
        attr_ts = _epoch_or_iso_to_timestamp(
            attr.get("first_seen") or attr.get("timestamp") or event_ts
        )
        last_ts = _epoch_or_iso_to_timestamp(
            attr.get("last_seen") or attr.get("timestamp") or attr_ts
        )
        verdict = "suspicious" if (to_ids and comment) else "unknown"
        confidence = 0.7 if verdict == "suspicious" else None

        converted.append(
            {
                "ioc_type": mapped_type,
                "value": raw_val,
                "source_id": str(attr.get("source_id") or default_source_id),
                "external_record_id": str(attr.get("uuid") or attr.get("id") or event_uuid or "")[:128] or None,
                "reference_url": attr.get("reference_url"),
                "first_seen": attr_ts,
                "last_seen": last_ts,
                "confidence": confidence,
                "verdict": verdict,
                "tags": tags,
                "related_mitre_techniques": mitre_ids,
                "description": str(comment) if comment is not None else None,
                "evidence_summary": f"MISP {raw_attr_type} attribute (to_ids={to_ids})" if comment else None,
            }
        )

    return converted


class JsonIOCFeedAdapter:
    """
    Bounded offline JSON & MISP IOC feed adapter enforcing payload byte caps,
    pagination slicing, malformed payload rejection, and deterministic batch hashing.
    """

    def __init__(
        self,
        *,
        max_payload_bytes: int = MAX_FEED_PAYLOAD_BYTES,
        max_records_per_call: int = MAX_FEED_RECORDS_PER_CALL,
    ) -> None:
        self.max_payload_bytes = max_payload_bytes
        self.max_records_per_call = max_records_per_call

    async def fetch_and_parse_batch(
        self, request: FeedBatchRequest
    ) -> Tuple[List[Dict[str, Any]], int, bool, str, str]:
        if request.require_live_network:
            raise FeedIngestionError(
                f"Live network TI feed sync blocked/unconfigured for source '{request.source_id}'",
                category=FeedFailureCategoryEnum.TERMINAL_UNCONFIGURED,
                retryable=False,
            )

        payload = request.payload
        if payload is None:
            raise FeedIngestionError(
                f"Feed payload missing or source '{request.source_id}' is unconfigured for offline ingestion",
                category=FeedFailureCategoryEnum.TERMINAL_UNCONFIGURED,
                retryable=False,
            )

        raw_bytes: bytes
        parsed_obj: Any
        if isinstance(payload, bytes):
            if len(payload) > self.max_payload_bytes:
                raise FeedIngestionError(
                    f"Feed payload size {len(payload)} exceeds {self.max_payload_bytes} byte limit",
                    category=FeedFailureCategoryEnum.TERMINAL_OVERSIZED,
                    retryable=False,
                )
            raw_bytes = payload
            try:
                parsed_obj = json.loads(payload.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise FeedIngestionError(
                    f"Malformed UTF-8/JSON in feed payload: {exc}",
                    category=FeedFailureCategoryEnum.TERMINAL_VALIDATION,
                    retryable=False,
                ) from exc
        elif isinstance(payload, str):
            raw_bytes = payload.encode("utf-8", errors="replace")
            if len(raw_bytes) > self.max_payload_bytes:
                raise FeedIngestionError(
                    f"Feed payload size {len(raw_bytes)} exceeds {self.max_payload_bytes} byte limit",
                    category=FeedFailureCategoryEnum.TERMINAL_OVERSIZED,
                    retryable=False,
                )
            try:
                parsed_obj = json.loads(payload)
            except json.JSONDecodeError as exc:
                raise FeedIngestionError(
                    f"Malformed JSON in feed payload: {exc}",
                    category=FeedFailureCategoryEnum.TERMINAL_VALIDATION,
                    retryable=False,
                ) from exc
        elif isinstance(payload, (dict, list)):
            if exceeds_max_nesting_depth(payload):
                raise FeedIngestionError(
                    "Feed JSON payload exceeds maximum nesting depth",
                    category=FeedFailureCategoryEnum.TERMINAL_VALIDATION,
                    retryable=False,
                )
            try:
                serialized = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
            except (TypeError, ValueError, RecursionError) as exc:
                raise FeedIngestionError(
                    f"Non-serializable feed payload structure: {exc}",
                    category=FeedFailureCategoryEnum.TERMINAL_VALIDATION,
                    retryable=False,
                ) from exc
            if len(serialized) > self.max_payload_bytes:
                raise FeedIngestionError(
                    f"Feed payload size {len(serialized)} exceeds {self.max_payload_bytes} byte limit",
                    category=FeedFailureCategoryEnum.TERMINAL_OVERSIZED,
                    retryable=False,
                )
            raw_bytes = serialized
            parsed_obj = payload
        else:
            raise FeedIngestionError(
                "Unsupported feed payload type",
                category=FeedFailureCategoryEnum.TERMINAL_VALIDATION,
                retryable=False,
            )

        if exceeds_max_nesting_depth(parsed_obj):
            raise FeedIngestionError(
                "Feed JSON payload exceeds maximum nesting depth",
                category=FeedFailureCategoryEnum.TERMINAL_VALIDATION,
                retryable=False,
            )

        extracted_records: List[Dict[str, Any]]
        derived_batch_id = request.feed_batch_id

        if isinstance(parsed_obj, list):
            extracted_records = [
                item if isinstance(item, dict) else {"__parse_error": "Non-object entry in IOC list"}
                for item in parsed_obj
            ]
        elif isinstance(parsed_obj, dict):
            if "Event" in parsed_obj and isinstance(parsed_obj["Event"], dict):
                ev = parsed_obj["Event"]
                attrs = ev.get("Attribute")
                if not isinstance(attrs, list):
                    raise FeedIngestionError(
                        "MISP Event payload missing 'Attribute' list",
                        category=FeedFailureCategoryEnum.TERMINAL_VALIDATION,
                        retryable=False,
                    )
                derived_batch_id = derived_batch_id or str(ev.get("uuid") or "")[:128] or None
                extracted_records = _convert_misp_attributes_to_records(
                    ev, attrs, default_source_id=request.source_id
                )
            elif "Attribute" in parsed_obj and isinstance(parsed_obj["Attribute"], list):
                extracted_records = _convert_misp_attributes_to_records(
                    parsed_obj, parsed_obj["Attribute"], default_source_id=request.source_id
                )
            elif isinstance(parsed_obj.get("response"), dict) and isinstance(
                parsed_obj["response"].get("Attribute"), list
            ):
                extracted_records = _convert_misp_attributes_to_records(
                    parsed_obj["response"],
                    parsed_obj["response"]["Attribute"],
                    default_source_id=request.source_id,
                )
            elif "records" in parsed_obj or "indicators" in parsed_obj:
                raw_list = (
                    parsed_obj["records"]
                    if "records" in parsed_obj
                    else parsed_obj["indicators"]
                )
                if not isinstance(raw_list, list):
                    raise FeedIngestionError(
                        "Feed JSON 'records'/'indicators' must be a list",
                        category=FeedFailureCategoryEnum.TERMINAL_VALIDATION,
                        retryable=False,
                    )
                derived_batch_id = derived_batch_id or (
                    str(parsed_obj.get("feed_batch_id") or "")[:128] or None
                )
                extracted_records = [
                    item if isinstance(item, dict) else {"__parse_error": "Non-object IOC entry"}
                    for item in raw_list
                ]
            else:
                raise FeedIngestionError(
                    "Feed JSON dictionary must contain 'records', 'indicators', or MISP 'Event'/'Attribute'",
                    category=FeedFailureCategoryEnum.TERMINAL_VALIDATION,
                    retryable=False,
                )
        else:
            raise FeedIngestionError(
                "Parsed feed JSON root must be an object or array",
                category=FeedFailureCategoryEnum.TERMINAL_VALIDATION,
                retryable=False,
            )

        total_count = len(extracted_records)
        effective_limit = min(int(request.limit), self.max_records_per_call)
        effective_offset = int(request.offset)
        sliced = extracted_records[effective_offset : effective_offset + effective_limit]
        has_more = (effective_offset + len(sliced)) < total_count

        slice_bytes = json.dumps(
            {"source_id": request.source_id, "offset": effective_offset, "records": sliced},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        batch_sha256 = "sha256:" + hashlib.sha256(slice_bytes).hexdigest()
        effective_batch_id = derived_batch_id or f"{request.source_id}:{batch_sha256[7:19]}"
        return sliced, total_count, has_more, effective_batch_id, batch_sha256


# ---------------------------------------------------------------------------
# Deterministic Multi-Source IOC Merge Logic
# ---------------------------------------------------------------------------


def merge_ioc_records(
    existing: CanonicalIOCRecord,
    incoming: CanonicalIOCRecord,
    *,
    reference_now_iso: Optional[str] = None,
) -> CanonicalIOCRecord:
    """
    Deterministically merge two `CanonicalIOCRecord` instances sharing the same `ioc_id`:
      - `first_seen = min(...)`, `last_seen = max(...)`
      - Preserves deduplicated provenance, original_values, tags, and validated MITRE IDs
      - Enforces private-IP safety override consistently
      - Downgrades active conflicting verdicts (`MALICIOUS`/`SUSPICIOUS` vs `BENIGN`)
        conservatively to `UNKNOWN` with an explicit audit warning
    """
    if existing.ioc_id != incoming.ioc_id:
        raise ValueError(
            f"Cannot merge mismatched IOC IDs '{existing.ioc_id}' vs '{incoming.ioc_id}'"
        )

    warnings = list(existing.validation_warnings)
    for w in incoming.validation_warnings:
        if w not in warnings:
            warnings.append(w)

    first_seen = min(existing.first_seen, incoming.first_seen)
    last_seen = max(existing.last_seen, incoming.last_seen)

    expires_candidates = [x for x in (existing.expires_at, incoming.expires_at) if x is not None]
    expires_at = max(expires_candidates) if expires_candidates else None
    now_cmp = reference_now_iso or utc_now_canonical_iso()
    is_expired = bool(expires_at is not None and expires_at <= now_cmp)
    if existing.revoked is True or incoming.revoked is True:
        revoked: Optional[bool] = True
    elif existing.revoked is None or incoming.revoked is None:
        revoked = None
    else:
        revoked = False

    original_values = list(existing.original_values)
    for val in incoming.original_values:
        if val not in original_values and len(original_values) < 32:
            original_values.append(val)

    source_ids = list(existing.source_ids)
    for sid in incoming.source_ids:
        if sid not in source_ids and len(source_ids) < 32:
            source_ids.append(sid)

    provenance = list(existing.provenance)
    seen_prov = {
        (p.source_id, p.feed_batch_id, p.external_record_id, p.evidence_hash)
        for p in provenance
    }
    for p in incoming.provenance:
        key = (p.source_id, p.feed_batch_id, p.external_record_id, p.evidence_hash)
        if key not in seen_prov and len(provenance) < 32:
            seen_prov.add(key)
            provenance.append(p)

    tags = list(existing.tags)
    for t in incoming.tags:
        if t not in tags and len(tags) < 32:
            tags.append(t)

    mitre_techniques = list(existing.related_mitre_techniques)
    for tid in incoming.related_mitre_techniques:
        if tid not in mitre_techniques and len(mitre_techniques) < 32:
            mitre_techniques.append(tid)

    mitre_tactics = list(existing.related_mitre_tactics)
    for tac in incoming.related_mitre_tactics:
        if tac not in mitre_tactics and len(mitre_tactics) < 16:
            mitre_tactics.append(tac)

    reserved_guard = existing.reserved_guard_applied or incoming.reserved_guard_applied
    verdict: ObservableVerdictEnum
    confidence: Optional[float]
    severity: Optional[int]

    if reserved_guard:
        verdict = ObservableVerdictEnum.UNKNOWN
        confidence = None
        severity = None
    else:
        v1, v2 = existing.verdict, incoming.verdict
        if v1 == v2:
            verdict = v1
            if verdict == ObservableVerdictEnum.UNKNOWN:
                confidence = None
                severity = None
            else:
                conf_vals = [c for c in (existing.confidence, incoming.confidence) if c is not None]
                confidence = max(conf_vals) if conf_vals else None
                sev_vals = [s for s in (existing.severity, incoming.severity) if s is not None]
                severity = max(sev_vals) if sev_vals else None
        elif v1 == ObservableVerdictEnum.UNKNOWN:
            verdict = v2
            confidence = incoming.confidence
            severity = incoming.severity
        elif v2 == ObservableVerdictEnum.UNKNOWN:
            verdict = v1
            confidence = existing.confidence
            severity = existing.severity
        elif {v1, v2} == {ObservableVerdictEnum.MALICIOUS, ObservableVerdictEnum.SUSPICIOUS}:
            verdict = ObservableVerdictEnum.MALICIOUS
            conf_vals = [c for c in (existing.confidence, incoming.confidence) if c is not None]
            confidence = max(conf_vals) if conf_vals else None
            sev_vals = [s for s in (existing.severity, incoming.severity) if s is not None]
            severity = max(sev_vals) if sev_vals else None
        else:
            # Explicit active conflict (MALICIOUS/SUSPICIOUS vs BENIGN) -> conservative UNKNOWN
            verdict = ObservableVerdictEnum.UNKNOWN
            confidence = None
            severity = None
            warnings.append(
                ValidationIssue(
                    category=ValidationErrorCategory.INVALID_METADATA,
                    field="verdict",
                    message=(
                        f"Conflicting TI verdicts '{v1.value}' vs '{v2.value}' across sources "
                        "downgraded conservatively to 'unknown'"
                    ),
                    severity="warning",
                )
            )

    merged_flags = UntrustedTextFlags(
        is_untrusted_data=True,
        html_tags_stripped=(
            existing.untrusted_data_flags.html_tags_stripped
            or incoming.untrusted_data_flags.html_tags_stripped
        ),
        script_content_stripped=(
            existing.untrusted_data_flags.script_content_stripped
            or incoming.untrusted_data_flags.script_content_stripped
        ),
        control_chars_stripped=(
            existing.untrusted_data_flags.control_chars_stripped
            or incoming.untrusted_data_flags.control_chars_stripped
        ),
        secret_redacted=(
            existing.untrusted_data_flags.secret_redacted
            or incoming.untrusted_data_flags.secret_redacted
        ),
        prompt_injection_detected=(
            existing.untrusted_data_flags.prompt_injection_detected
            or incoming.untrusted_data_flags.prompt_injection_detected
        ),
        injection_indicators=sorted(
            set(existing.untrusted_data_flags.injection_indicators)
            | set(incoming.untrusted_data_flags.injection_indicators)
        ),
    )

    desc = existing.description or incoming.description
    if existing.description and incoming.description and incoming.last_seen >= existing.last_seen:
        desc = incoming.description
    ev_sum = existing.evidence_summary or incoming.evidence_summary
    if existing.evidence_summary and incoming.evidence_summary and incoming.last_seen >= existing.last_seen:
        ev_sum = incoming.evidence_summary

    return CanonicalIOCRecord(
        ioc_id=existing.ioc_id,
        ioc_type=existing.ioc_type,
        canonical_value=existing.canonical_value,
        original_values=original_values,
        source_id=existing.source_id,
        source_ids=source_ids,
        first_seen=first_seen,
        last_seen=last_seen,
        expires_at=expires_at,
        is_expired=is_expired,
        revoked=revoked,
        confidence=confidence,
        verdict=verdict,
        severity=severity,
        tags=tags,
        related_mitre_techniques=mitre_techniques,
        related_mitre_tactics=mitre_tactics,
        description=desc,
        evidence_summary=ev_sum,
        classification=existing.classification or incoming.classification,
        ip_version=existing.ip_version or incoming.ip_version,
        is_private_or_reserved=existing.is_private_or_reserved,
        reserved_guard_applied=reserved_guard,
        is_synthetic_fixture=existing.is_synthetic_fixture and incoming.is_synthetic_fixture,
        provenance=provenance,
        validation_warnings=warnings,
        untrusted_data_flags=merged_flags,
    )


# ---------------------------------------------------------------------------
# Stateful Bounded Threat-Intel Knowledge Ingestion Service
# ---------------------------------------------------------------------------


class ThreatIntelKnowledgeIngestionService:
    """
    Coordinates IOC feed ingestion, quarantine, deterministic duplicate merge,
    ATT&CK technique validation & linkage, source health tracking, UI DTO
    projections (Shreyash), and Day 52+ Qdrant chunk preparation (DJ).
    """

    def __init__(
        self,
        *,
        mitre_kb: Optional[MitreAttackKnowledgeBase] = None,
        adapter: Optional[ThreatIntelFeedAdapterProtocol] = None,
        load_synthetic_fixtures: bool = False,
    ) -> None:
        self.mitre_kb = mitre_kb if mitre_kb is not None else MitreAttackKnowledgeBase(load_defaults=True)
        self.adapter: ThreatIntelFeedAdapterProtocol = (
            adapter if adapter is not None else JsonIOCFeedAdapter()
        )
        self._iocs: Dict[str, CanonicalIOCRecord] = {}
        self._source_observations: Dict[str, List[CanonicalIOCRecord]] = {}
        self._seen_batch_hashes: Set[str] = set()
        self._source_statuses: Dict[str, ThreatIntelSourceStatusDTO] = {
            src.source_id: ThreatIntelSourceStatusDTO(
                source_id=src.source_id,
                source_name=src.source_name,
                source_category=src.source_category,
                trust_tier=src.trust_tier,
                data_format=src.data_format,
                operational_status=src.operational_status,
                configured_by_default=src.configured_by_default,
                live_network_required=src.live_network_required,
                provenance=src.provenance,
                supported_ioc_types=[
                    IOCTypeEnum(t.value)
                    for t in src.expected_ioc_types
                    if t.value in IOCTypeEnum._value2member_map_
                ],
                description=src.license_or_usage_constraints,
            )
            for src in APPROVED_TI_SOURCE_INVENTORY
        }

        if load_synthetic_fixtures:
            self.ingest_batch_sync(
                FeedBatchRequest(
                    source_id="autosoc_synthetic_ioc_fixture",
                    payload={"feed_batch_id": "autosoc_synthetic_baseline_v1", "records": list(DEFAULT_SYNTHETIC_IOC_FIXTURES)},
                    feed_batch_id="autosoc_synthetic_baseline_v1",
                    ingested_at="2026-12-06T00:00:00.000Z",
                )
            )

    @property
    def ioc_count(self) -> int:
        return len(self._iocs)

    def get_ioc(self, ioc_id: str) -> Optional[CanonicalIOCRecord]:
        return self._iocs.get(ioc_id)

    def get_source_observations(self, ioc_id: str) -> List[CanonicalIOCRecord]:
        """Return un-merged per-source IOC observations preserved in ingestion order."""
        return list(self._source_observations.get(ioc_id, ()))

    def list_all_source_observations(self) -> List[CanonicalIOCRecord]:
        """Return all un-merged per-source IOC observations ordered deterministically."""
        ordered: List[CanonicalIOCRecord] = []
        for ioc_id in sorted(self._source_observations.keys()):
            ordered.extend(self._source_observations[ioc_id])
        return ordered

    def _record_source_observation(self, canon: CanonicalIOCRecord) -> None:
        obs_list = self._source_observations.setdefault(canon.ioc_id, [])
        key = (
            canon.source_id,
            canon.verdict.value,
            canon.first_seen,
            canon.last_seen,
            canon.expires_at,
            canon.provenance[0].evidence_hash if canon.provenance else "",
        )
        for existing in obs_list:
            existing_key = (
                existing.source_id,
                existing.verdict.value,
                existing.first_seen,
                existing.last_seen,
                existing.expires_at,
                existing.provenance[0].evidence_hash if existing.provenance else "",
            )
            if existing_key == key:
                return
        if len(obs_list) < 64:
            obs_list.append(canon)

    def _update_source_status(
        self,
        source_id: str,
        *,
        operational_status: Optional[ThreatIntelSourceStatusEnum] = None,
        last_ingested_at: Optional[str] = None,
        added_ingested: int = 0,
        added_rejected: int = 0,
    ) -> None:
        current = self._source_statuses.get(source_id)
        if current is None:
            meta = APPROVED_TI_SOURCE_BY_ID.get(source_id)
            if meta is None:
                return
            current = ThreatIntelSourceStatusDTO(
                source_id=meta.source_id,
                source_name=meta.source_name,
                source_category=meta.source_category,
                trust_tier=meta.trust_tier,
                data_format=meta.data_format,
                operational_status=meta.operational_status,
                configured_by_default=meta.configured_by_default,
                live_network_required=meta.live_network_required,
            )
        self._source_statuses[source_id] = current.model_copy(
            update={
                "operational_status": operational_status or current.operational_status,
                "last_ingested_at": last_ingested_at or current.last_ingested_at,
                "records_ingested": current.records_ingested + added_ingested,
                "records_rejected": current.records_rejected + added_rejected,
            }
        )

    def get_source_statuses(self) -> List[ThreatIntelSourceStatusDTO]:
        return [self._source_statuses[k] for k in sorted(self._source_statuses.keys())]

    def ingest_batch_sync(self, request: FeedBatchRequest) -> FeedIngestionReport:
        """Synchronous wrapper for unit tests and CLI/startup fixture loaders."""
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(self.ingest_batch(request))
        raise RuntimeError(
            "Cannot call ingest_batch_sync inside a running event loop; await ingest_batch() instead."
        )

    async def ingest_batch(self, request: FeedBatchRequest) -> FeedIngestionReport:
        """
        Ingest a bounded batch of IOC records under strict timeout, duplicate-batch,
        and per-record quarantine enforcement. Preserves existing IOCs on failure.
        """
        now_iso = normalize_utc_timestamp_strict(
            request.ingested_at or utc_now_canonical_iso(), field_name="ingested_at"
        )
        default_batch_id = request.feed_batch_id or f"{request.source_id}:pending"

        try:
            raw_slice, total_count, has_more, batch_id, batch_sha256 = await asyncio.wait_for(
                self.adapter.fetch_and_parse_batch(request),
                timeout=request.timeout_seconds,
            )
        except asyncio.TimeoutError:
            msg = sanitize_log_text(
                f"Feed ingestion timeout after {request.timeout_seconds}s for source '{request.source_id}'"
            )
            logger.warning("TI feed ingestion timeout: %s", msg)
            self._update_source_status(
                request.source_id,
                operational_status=ThreatIntelSourceStatusEnum.DEGRADED,
            )
            return FeedIngestionReport(
                source_id=request.source_id,
                feed_batch_id=default_batch_id,
                batch_sha256="sha256:" + ("0" * 64),
                status=FeedIngestionStatusEnum.FAILED_TIMEOUT,
                retryable=True,
                failure_category=FeedFailureCategoryEnum.RETRYABLE_TIMEOUT,
                error_message=msg,
                limit=request.limit,
                offset=request.offset,
                ingested_at=now_iso,
            )
        except FeedIngestionError as exc:
            status_map = {
                FeedFailureCategoryEnum.RETRYABLE_RATE_LIMIT: FeedIngestionStatusEnum.FAILED_RATE_LIMITED,
                FeedFailureCategoryEnum.RETRYABLE_TIMEOUT: FeedIngestionStatusEnum.FAILED_TIMEOUT,
                FeedFailureCategoryEnum.RETRYABLE_UPSTREAM: FeedIngestionStatusEnum.FAILED_UPSTREAM,
                FeedFailureCategoryEnum.TERMINAL_UNCONFIGURED: FeedIngestionStatusEnum.UNCONFIGURED,
                FeedFailureCategoryEnum.TERMINAL_OVERSIZED: FeedIngestionStatusEnum.FAILED_VALIDATION,
                FeedFailureCategoryEnum.TERMINAL_VALIDATION: FeedIngestionStatusEnum.FAILED_VALIDATION,
            }
            logger.warning(
                "TI feed adapter error source=%s category=%s retryable=%s msg=%s",
                sanitize_log_text(request.source_id),
                exc.category.value,
                exc.retryable,
                exc.message,
            )
            if exc.category != FeedFailureCategoryEnum.TERMINAL_UNCONFIGURED:
                self._update_source_status(
                    request.source_id,
                    operational_status=ThreatIntelSourceStatusEnum.DEGRADED,
                )
            return FeedIngestionReport(
                source_id=request.source_id,
                feed_batch_id=default_batch_id,
                batch_sha256="sha256:" + ("0" * 64),
                status=status_map.get(exc.category, FeedIngestionStatusEnum.FAILED_VALIDATION),
                retryable=exc.retryable,
                failure_category=exc.category,
                error_message=exc.message,
                limit=request.limit,
                offset=request.offset,
                ingested_at=now_iso,
            )
        except Exception as exc:
            safe_err = sanitize_log_text(str(exc), max_length=320)
            logger.warning(
                "Unexpected TI feed failure source=%s err=%s",
                sanitize_log_text(request.source_id),
                safe_err,
            )
            self._update_source_status(
                request.source_id,
                operational_status=ThreatIntelSourceStatusEnum.DEGRADED,
            )
            return FeedIngestionReport(
                source_id=request.source_id,
                feed_batch_id=default_batch_id,
                batch_sha256="sha256:" + ("0" * 64),
                status=FeedIngestionStatusEnum.FAILED_UPSTREAM,
                retryable=True,
                failure_category=FeedFailureCategoryEnum.RETRYABLE_UPSTREAM,
                error_message=safe_err,
                limit=request.limit,
                offset=request.offset,
                ingested_at=now_iso,
            )

        # Duplicate batch guard
        if batch_sha256 in self._seen_batch_hashes:
            return FeedIngestionReport(
                source_id=request.source_id,
                feed_batch_id=batch_id,
                batch_sha256=batch_sha256,
                status=FeedIngestionStatusEnum.REJECTED_DUPLICATE_BATCH,
                retryable=False,
                failure_category=FeedFailureCategoryEnum.TERMINAL_DUPLICATE_BATCH,
                error_message=f"Duplicate TI feed batch detected ({batch_sha256[:20]}...)",
                total_in_payload=total_count,
                processed_in_batch=0,
                limit=request.limit,
                offset=request.offset,
                has_more=has_more,
                next_offset=(request.offset + len(raw_slice)) if has_more else None,
                ingested_at=now_iso,
            )

        self._seen_batch_hashes.add(batch_sha256)

        known_mitre = self.mitre_kb.known_technique_ids
        accepted_records: List[CanonicalIOCRecord] = []
        rejected_records: List[QuarantinedIOCRecord] = []
        merged_count = 0

        for rel_idx, raw_rec in enumerate(raw_slice):
            abs_idx = request.offset + rel_idx
            if not isinstance(raw_rec, dict) or "__parse_error" in raw_rec:
                reason = (
                    raw_rec.get("__parse_error")
                    if isinstance(raw_rec, dict)
                    else "Non-object record"
                )
                rejected_records.append(
                    QuarantinedIOCRecord(
                        record_index=abs_idx,
                        raw_ioc_type=str(raw_rec.get("ioc_type"))[:32] if isinstance(raw_rec, dict) and raw_rec.get("ioc_type") else None,
                        raw_value_preview=sanitize_log_text(str(raw_rec.get("value")), max_length=64) if isinstance(raw_rec, dict) and raw_rec.get("value") else None,
                        reason=sanitize_log_text(str(reason), max_length=256),
                    )
                )
                continue

            enriched_raw = dict(raw_rec)
            enriched_raw.setdefault("source_id", request.source_id)

            try:
                canon = canonicalize_ioc_record(
                    enriched_raw,
                    ingested_at=now_iso,
                    feed_batch_id=batch_id,
                    known_mitre_techniques=known_mitre,
                    reject_unknown_mitre=request.reject_unknown_mitre,
                )
            except Exception as exc:
                raw_type = enriched_raw.get("ioc_type")
                raw_val = enriched_raw.get("value")
                rejected_records.append(
                    QuarantinedIOCRecord(
                        record_index=abs_idx,
                        raw_ioc_type=sanitize_log_text(str(raw_type), max_length=32) if raw_type is not None else None,
                        raw_value_preview=sanitize_log_text(str(raw_val), max_length=64) if raw_val is not None else None,
                        reason=sanitize_log_text(str(exc), max_length=256),
                    )
                )
                continue

            self._record_source_observation(canon)
            if canon.ioc_id in self._iocs:
                canon = merge_ioc_records(
                    self._iocs[canon.ioc_id],
                    canon,
                    reference_now_iso=now_iso,
                )
                merged_count += 1
            if canon.related_mitre_techniques:
                resolved_tactics: List[str] = list(canon.related_mitre_tactics)
                for tid in canon.related_mitre_techniques:
                    tech = self.mitre_kb.get_technique(tid)
                    if tech:
                        for tac in tech.tactics:
                            if tac not in resolved_tactics and len(resolved_tactics) < 16:
                                resolved_tactics.append(tac)
                if resolved_tactics != canon.related_mitre_tactics:
                    canon = canon.model_copy(update={"related_mitre_tactics": resolved_tactics})
                self.mitre_kb.link_ioc_to_techniques(
                    canon.ioc_id,
                    canon.related_mitre_techniques,
                    ti_reference=f"{canon.source_id}:{canon.ioc_id}",
                )
            self._iocs[canon.ioc_id] = canon
            accepted_records.append(canon)

        if accepted_records and not rejected_records:
            final_status = FeedIngestionStatusEnum.SUCCEEDED
        elif accepted_records and rejected_records:
            final_status = FeedIngestionStatusEnum.PARTIAL_SUCCESS
        elif rejected_records:
            final_status = FeedIngestionStatusEnum.FAILED_VALIDATION
        else:
            final_status = FeedIngestionStatusEnum.SUCCEEDED

        op_status = (
            ThreatIntelSourceStatusEnum.ACTIVE_INGESTED
            if accepted_records
            else ThreatIntelSourceStatusEnum.DEGRADED
        )
        self._update_source_status(
            request.source_id,
            operational_status=op_status,
            last_ingested_at=now_iso if accepted_records else None,
            added_ingested=len(accepted_records),
            added_rejected=len(rejected_records),
        )

        return FeedIngestionReport(
            source_id=request.source_id,
            feed_batch_id=batch_id,
            batch_sha256=batch_sha256,
            status=final_status,
            retryable=False,
            total_in_payload=total_count,
            processed_in_batch=len(raw_slice),
            accepted_count=len(accepted_records),
            merged_duplicate_count=merged_count,
            rejected_count=len(rejected_records),
            limit=request.limit,
            offset=request.offset,
            has_more=has_more,
            next_offset=(request.offset + len(raw_slice)) if has_more else None,
            ingested_at=now_iso,
            records=accepted_records,
            rejected_records=rejected_records,
        )

    def list_iocs(
        self,
        *,
        ioc_type: Optional[IOCTypeEnum] = None,
        source_id: Optional[str] = None,
        verdict: Optional[ObservableVerdictEnum] = None,
        mitre_technique: Optional[str] = None,
        include_expired: bool = False,
        limit: int = DEFAULT_FEED_PAGE_LIMIT,
        offset: int = 0,
    ) -> IOCListResponse:
        """Return deterministically paginated IOC list DTOs aligned with Shreyash UI."""
        bounded_limit = max(1, min(int(limit), MAX_FEED_QUERY_LIMIT))
        bounded_offset = max(0, int(offset))

        norm_mitre = mitre_technique.strip().upper() if mitre_technique else None
        norm_source = source_id.strip().lower() if source_id else None

        filtered = [
            rec
            for rec in self._iocs.values()
            if (include_expired or not rec.is_expired)
            and (ioc_type is None or rec.ioc_type == ioc_type)
            and (norm_source is None or norm_source in rec.source_ids)
            and (verdict is None or rec.verdict == verdict)
            and (norm_mitre is None or norm_mitre in rec.related_mitre_techniques)
        ]
        filtered.sort(key=lambda r: (r.ioc_type.value, r.canonical_value, r.ioc_id))

        total = len(filtered)
        page = filtered[bounded_offset : bounded_offset + bounded_limit]
        items = []
        for r in page:
            collected_at = max((p.ingested_at for p in r.provenance), default=r.last_seen)
            is_untrusted = r.untrusted_data_flags.is_untrusted_data
            eligible, reason = evaluate_retrieved_chunk_operational_eligibility(
                is_expired=r.is_expired,
                revoked=r.revoked,
                is_untrusted_data=is_untrusted,
                source_id=r.source_id,
                collected_at=collected_at,
            )
            items.append(
                IOCListItemDTO(
                    ioc_id=r.ioc_id,
                    ioc_type=r.ioc_type,
                    canonical_value=r.canonical_value,
                    verdict=r.verdict,
                    confidence=r.confidence,
                    severity=r.severity,
                    source_id=r.source_id,
                    source_ids=list(r.source_ids),
                    tags=list(r.tags),
                    related_mitre_techniques=list(r.related_mitre_techniques),
                    related_mitre_tactics=list(r.related_mitre_tactics),
                    first_seen=r.first_seen,
                    last_seen=r.last_seen,
                    expires_at=r.expires_at,
                    is_expired=r.is_expired,
                    revoked=r.revoked,
                    is_private_or_reserved=r.is_private_or_reserved,
                    reserved_guard_applied=r.reserved_guard_applied,
                    is_untrusted_data=is_untrusted,
                    is_operational_eligible=eligible,
                    operational_status_reason=reason,
                )
            )
        return IOCListResponse(
            items=items,
            count=len(items),
            total=total,
            limit=bounded_limit,
            offset=bounded_offset,
            has_more=(bounded_offset + len(items)) < total,
        )

    def get_ioc_detail(self, ioc_id: str) -> Optional[IOCDetailDTO]:
        if not isinstance(ioc_id, str) or has_unsafe_control_chars(ioc_id):
            return None
        r = self._iocs.get(ioc_id.strip().lower())
        if r is None:
            return None
        collected_at = max((p.ingested_at for p in r.provenance), default=r.last_seen)
        is_untrusted = r.untrusted_data_flags.is_untrusted_data
        eligible, reason = evaluate_retrieved_chunk_operational_eligibility(
            is_expired=r.is_expired,
            revoked=r.revoked,
            is_untrusted_data=is_untrusted,
            source_id=r.source_id,
            collected_at=collected_at,
        )
        return IOCDetailDTO(
            ioc_id=r.ioc_id,
            ioc_type=r.ioc_type,
            canonical_value=r.canonical_value,
            verdict=r.verdict,
            confidence=r.confidence,
            severity=r.severity,
            source_id=r.source_id,
            source_ids=list(r.source_ids),
            tags=list(r.tags),
            related_mitre_techniques=list(r.related_mitre_techniques),
            related_mitre_tactics=list(r.related_mitre_tactics),
            first_seen=r.first_seen,
            last_seen=r.last_seen,
            expires_at=r.expires_at,
            is_expired=r.is_expired,
            revoked=r.revoked,
            is_private_or_reserved=r.is_private_or_reserved,
            reserved_guard_applied=r.reserved_guard_applied,
            is_untrusted_data=is_untrusted,
            is_operational_eligible=eligible,
            operational_status_reason=reason,
            original_values=list(r.original_values),
            description=r.description,
            evidence_summary=r.evidence_summary,
            classification=r.classification,
            provenance=list(r.provenance),
            validation_warnings=list(r.validation_warnings),
        )

    def to_knowledge_chunk(self, ioc_id: str) -> Optional[ThreatIntelKnowledgeChunkContract]:
        """Project a validated IOC record into DJ's Day 52+ Qdrant chunk contract."""
        r = self._iocs.get(ioc_id)
        if r is None:
            return None
        tactics: List[str] = []
        for tid in r.related_mitre_techniques:
            tech = self.mitre_kb.get_technique(tid)
            if tech:
                for tac in tech.tactics:
                    if tac not in tactics:
                        tactics.append(tac)
        text_body = (
            f"IOC [{r.ioc_type.value}] {r.canonical_value} | Verdict: {r.verdict.value}\n"
            f"Sources: {', '.join(r.source_ids)} | Techniques: {', '.join(r.related_mitre_techniques) or 'none'}\n"
            f"Context: {r.evidence_summary or r.description or 'Validated threat indicator'}"
        )
        content_sha = "sha256:" + hashlib.sha256(text_body.encode("utf-8")).hexdigest()
        latest_ingested = max(p.ingested_at for p in r.provenance)
        return ThreatIntelKnowledgeChunkContract(
            chunk_id=f"ioc:{r.ioc_id}",
            doc_type="ioc_record",
            source_id=r.source_id,
            ingested_at=latest_ingested,
            content_sha256=content_sha,
            ioc_type=r.ioc_type,
            canonical_value=r.canonical_value,
            mitre_tactics=tactics,
            mitre_techniques=list(r.related_mitre_techniques),
            text=text_body,
            is_untrusted_data=True,
        )

    def to_knowledge_document(
        self,
        ioc_id: str,
        *,
        tenant_id: str = "default",
    ) -> Optional[Any]:
        """Convert validated IOC record directly into DJ's `KnowledgeDocumentInput` for Qdrant."""
        r = self._iocs.get(ioc_id)
        if r is None:
            return None
        tactics = list(r.related_mitre_tactics)
        for tid in r.related_mitre_techniques:
            tech = self.mitre_kb.get_technique(tid)
            if tech:
                for tac in tech.tactics:
                    if tac not in tactics and len(tactics) < 16:
                        tactics.append(tac)
        return r.to_knowledge_document(tenant_id=tenant_id, resolved_tactics=tactics)

    def get_mitre_technique_display_dto(self, technique_id: str) -> Optional[Any]:
        """Resolve canonical MITRE technique DTO populated with backend-verified `related_iocs`."""
        from app.mitre.contracts import MitreRelatedIOCDTO

        rec = self.mitre_kb.get_technique(technique_id)
        if rec is None:
            return None
        related_iocs: List[MitreRelatedIOCDTO] = []
        for ioc_id in rec.related_ioc_ids:
            ioc_rec = self._iocs.get(ioc_id)
            if ioc_rec is not None:
                related_iocs.append(
                    MitreRelatedIOCDTO(
                        ioc_id=ioc_rec.ioc_id,
                        ioc_type=ioc_rec.ioc_type.value,
                        canonical_value=ioc_rec.canonical_value,
                        source=ioc_rec.source_id,
                        confidence=ioc_rec.confidence,
                    )
                )
        return self.mitre_kb.to_display_dto(rec.technique_id, related_iocs=related_iocs)
