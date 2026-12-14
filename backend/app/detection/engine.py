"""
AutoSOC - Deterministic Detection Execution Engine (Day 28)

Evaluates eligible normalized security events against registered deterministic
rules, isolates rule failures, enforces strict input eligibility and duplicate
protection (never firing on failed, unsupported, rejected, replayed, or
structurally invalid records), and implements `DetectionEngineProtocol`.
"""

from enum import Enum
import ipaddress
import logging
import re
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set
from uuid import uuid4

from pydantic import BaseModel, Field

from app.core.logging import sanitize_log_text
from app.core.tenant import extract_metadata_tenant_id
from app.detection.contracts import (
    DetectionCandidate,
    DetectionRuleErrorSummary,
)
from app.detection.rules import (
    EventRecordView,
    RuleRegistry,
    build_default_rule_registry,
    parse_utc_timestamp_strict,
)
from app.events.models import NormalizedEvent
from app.events.parser import SUPPORTED_PARSER_SOURCES
from app.events.schemas import EventCategoryEnum
from app.events.validation import (
    ALLOWED_CATEGORIES_BY_SOURCE,
    UNSUPPORTED_SOURCE_TYPES,
    has_unsafe_control_chars,
)

logger = logging.getLogger("autosoc")

_ELIGIBLE_NORMALIZATION_STATUSES = frozenset(
    {"normalized", "normalized_with_warnings"}
)
_EXCLUDED_DISPOSITIONS = frozenset({"rejected", "failed", "unsupported"})
_SUPPORTED_SOURCES = frozenset(SUPPORTED_PARSER_SOURCES) - frozenset(
    s.value for s in UNSUPPORTED_SOURCE_TYPES
)
_ALLOWED_CATEGORIES = frozenset(c.value for c in EventCategoryEnum)
_UNSET_PLACEHOLDERS = frozenset({"-", "(empty)", "null", "none", "n/a", "unknown"})
_EVENT_TYPE_TOKEN_RE = re.compile(r"^[a-z0-9_]+(\.[a-z0-9_]+)*$")
_UUID_CANONICAL_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)


def _canonical_identifier(value: str) -> str:
    stripped = value.strip()
    if _UUID_CANONICAL_RE.fullmatch(stripped):
        return stripped.lower()
    return stripped


class EngineEvaluationOutcome(BaseModel):
    """Structured batch-evaluation output emitted by DeterministicDetectionEngine."""

    evaluated_events: int = 0
    skipped_ineligible_events: int = 0
    rules_executed: int = 0
    candidates: List[DetectionCandidate] = Field(default_factory=list)
    rule_errors: List[DetectionRuleErrorSummary] = Field(default_factory=list)


def _clean_text(value: Any) -> Optional[str]:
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


def _normalize_user_account(value: Any) -> Optional[str]:
    cleaned = _clean_text(value)
    if cleaned is None:
        return None
    if "\\" in cleaned:
        _, account_part = cleaned.split("\\", 1)
        cleaned = _clean_text(account_part)
        if cleaned is None:
            return None
    return cleaned.lower()


def _normalize_canonical_ip(value: Any) -> Optional[str]:
    cleaned = _clean_text(value)
    if cleaned is None:
        return None
    try:
        return str(ipaddress.ip_address(cleaned))
    except ValueError:
        return None


def _normalize_canonical_domain(value: Any) -> Optional[str]:
    cleaned = _clean_text(value)
    if cleaned is None or any(ch.isspace() for ch in cleaned):
        return None
    fqdn = cleaned.rstrip(".").lower()
    if not fqdn or fqdn in _UNSET_PLACEHOLDERS:
        return None
    return fqdn


def _enum_str(val: Any) -> Optional[str]:
    if isinstance(val, Enum):
        val = val.value
    if not isinstance(val, str):
        return None
    cleaned = val.strip().lower()
    return cleaned or None


def _extract_event_view(item: Any) -> Optional[EventRecordView]:
    """
    Validate and coerce a NormalizedEvent ORM model, Pydantic NormalizedSecurityEvent /
    NormalizationResult, or dict into a canonical evaluation view. Returns None for
    failed, unsupported, duplicate-flagged, or structurally invalid records.
    """
    if isinstance(item, NormalizedEvent):
        norm_status = _enum_str(item.normalization_status)
        disposition = None
        event_id = item.event_id
        ingestion_id = item.ingestion_id
        timestamp = item.event_timestamp
        event_type = item.event_type
        host = item.host
        user = item.user_name
        source_ip = item.source_ip
        destination_ip = item.destination_ip
        destination_port = item.destination_port
        domain = item.domain
        source_type = item.source_type
        event_category = item.event_category
        protocol = item.protocol
        severity = item.severity
        metadata = item.event_metadata if isinstance(item.event_metadata, dict) else {}
    else:
        if isinstance(item, BaseModel):
            item = item.model_dump()
        if not isinstance(item, dict):
            return None

        norm_status = _enum_str(item.get("normalization_status"))
        disposition = _enum_str(item.get("disposition"))
        if disposition in _EXCLUDED_DISPOSITIONS:
            return None

        # Support NormalizationResult wrapper dicts transparently
        if "normalization_status" in item and "event" in item and "event_id" not in item:
            if norm_status not in _ELIGIBLE_NORMALIZATION_STATUSES:
                return None
            inner = item.get("event")
            if isinstance(inner, BaseModel):
                inner = inner.model_dump()
            if not isinstance(inner, dict):
                return None
            item = inner
        else:
            # Direct in-memory NormalizedSecurityEvent dicts may omit persistence status
            if norm_status is None and item.get("event_id") and (
                item.get("timestamp") or item.get("event_timestamp")
            ):
                norm_status = "normalized"

        event_id = item.get("event_id")
        ingestion_id = item.get("ingestion_id")
        timestamp = item.get("timestamp") if "timestamp" in item else item.get("event_timestamp")
        event_type = item.get("event_type")
        host = item.get("host")
        user = item.get("user") if "user" in item else item.get("user_name")
        source_ip = item.get("source_ip")
        destination_ip = item.get("destination_ip")
        destination_port = item.get("destination_port")
        domain = item.get("domain")
        source_type = (
            item.get("source_type")
            if item.get("source_type") is not None
            else item.get("source")
        )
        event_category = item.get("event_category")
        protocol = item.get("protocol")
        severity = item.get("severity")
        metadata_raw = item.get("metadata")
        if metadata_raw is None and "event_metadata" in item:
            metadata_raw = item.get("event_metadata")
        metadata = metadata_raw if isinstance(metadata_raw, dict) else {}

    if norm_status not in _ELIGIBLE_NORMALIZATION_STATUSES:
        return None
    if metadata.get("possible_duplicate") is True:
        return None

    clean_event_id_raw = _clean_text(event_id)
    if clean_event_id_raw is None:
        return None
    clean_event_id = _canonical_identifier(clean_event_id_raw)

    clean_ingestion_id_raw = _clean_text(ingestion_id) if ingestion_id is not None else None
    clean_ingestion_id = (
        _canonical_identifier(clean_ingestion_id_raw)
        if clean_ingestion_id_raw is not None
        else None
    )
    if clean_ingestion_id is not None and clean_ingestion_id == clean_event_id:
        return None

    clean_source = _enum_str(source_type) if source_type is not None else None
    if clean_source is not None and clean_source not in _SUPPORTED_SOURCES:
        return None

    clean_event_type = _enum_str(event_type)
    if (
        clean_event_type is None
        or has_unsafe_control_chars(clean_event_type)
        or not _EVENT_TYPE_TOKEN_RE.fullmatch(clean_event_type)
    ):
        return None

    clean_category = _enum_str(event_category) if event_category is not None else None
    derived_category: Optional[str] = None
    if clean_event_type == "unknown":
        derived_category = EventCategoryEnum.UNKNOWN.value
    elif "." in clean_event_type:
        prefix, subtype = clean_event_type.split(".", 1)
        if not prefix or not subtype:
            return None
        if prefix in _ALLOWED_CATEGORIES:
            derived_category = prefix

    if clean_category is not None:
        if clean_category not in _ALLOWED_CATEGORIES:
            return None
        if derived_category is not None and derived_category != clean_category:
            return None

    effective_category = clean_category if clean_category is not None else derived_category
    if clean_source is not None and effective_category is not None:
        allowed_cats = ALLOWED_CATEGORIES_BY_SOURCE.get(clean_source)
        if allowed_cats is not None and effective_category not in allowed_cats:
            return None

    clean_host = _clean_text(host)
    if clean_host is None:
        return None

    if severity is not None:
        if isinstance(severity, bool) or not isinstance(severity, int) or not (1 <= severity <= 5):
            return None

    parsed_ts = parse_utc_timestamp_strict(timestamp)
    if parsed_ts is None:
        return None

    raw_hash_raw = metadata.get("raw_hash")
    raw_hash = (
        raw_hash_raw.strip().lower()
        if isinstance(raw_hash_raw, str) and raw_hash_raw.strip()
        else None
    )
    source_fields = metadata.get("source_fields")
    safe_source_fields = dict(source_fields) if isinstance(source_fields, dict) else {}

    clean_protocol = _enum_str(protocol)
    tenant_id = extract_metadata_tenant_id(metadata)

    return {
        "event_id": clean_event_id,
        "ingestion_id": clean_ingestion_id,
        "raw_hash": raw_hash,
        "tenant_id": tenant_id,
        "timestamp": timestamp.strip(),
        "_parsed_ts": parsed_ts,
        "source_type": clean_source,
        "event_category": clean_category,
        "event_type": clean_event_type,
        "host": clean_host,
        "user": _normalize_user_account(user),
        "source_ip": _normalize_canonical_ip(source_ip),
        "destination_ip": _normalize_canonical_ip(destination_ip),
        "destination_port": (
            destination_port
            if isinstance(destination_port, int)
            and not isinstance(destination_port, bool)
            and 0 <= destination_port <= 65535
            else None
        ),
        "protocol": clean_protocol,
        "domain": _normalize_canonical_domain(domain),
        "source_fields": safe_source_fields,
    }


class DeterministicDetectionEngine:
    """
    Fault-isolated deterministic rule execution engine.
    Evaluates eligible normalized events across enabled rules from a RuleRegistry.
    """

    def __init__(self, registry: Optional[RuleRegistry] = None) -> None:
        self._registry = registry or build_default_rule_registry()

    @property
    def registry(self) -> RuleRegistry:
        return self._registry

    def evaluate_events(
        self,
        events: Iterable[Any],
        *,
        rule_ids: Optional[Sequence[str]] = None,
    ) -> EngineEvaluationOutcome:
        """
        Evaluate a batch of normalized events against registered enabled rules.
        Invalid, failed, unsupported, or duplicate-replay events are skipped safely
        before evaluation, and per-rule exceptions are isolated without aborting
        sibling rules.
        """
        eligible_views: List[EventRecordView] = []
        skipped = 0
        seen_event_ids: Set[str] = set()
        seen_ingestion_ids: Set[str] = set()
        seen_raw_hashes: Set[str] = set()

        for raw_item in events:
            view = _extract_event_view(raw_item)
            if view is None:
                skipped += 1
                continue

            ev_id = str(view["event_id"])
            ing_id = view.get("ingestion_id")
            raw_hash = view.get("raw_hash")
            ev_tenant = view.get("tenant_id")
            raw_hash_key = (
                f"{ev_tenant or ''}:{raw_hash}" if raw_hash is not None else None
            )

            if ev_id in seen_event_ids:
                skipped += 1
                continue
            if ing_id is not None and ing_id in seen_ingestion_ids:
                skipped += 1
                continue
            if raw_hash_key is not None and raw_hash_key in seen_raw_hashes:
                skipped += 1
                continue

            seen_event_ids.add(ev_id)
            if ing_id is not None:
                seen_ingestion_ids.add(ing_id)
            if raw_hash_key is not None:
                seen_raw_hashes.add(raw_hash_key)
            eligible_views.append(view)

        rules_to_run = self._registry.list_rules(enabled_only=True)
        if rule_ids is not None:
            requested = set(rule_ids)
            rules_to_run = [r for r in rules_to_run if r.definition.rule_id in requested]

        candidates: List[DetectionCandidate] = []
        rule_errors: List[DetectionRuleErrorSummary] = []

        for rule in rules_to_run:
            try:
                rule_matches = rule.evaluate(eligible_views)
                candidates.extend(rule_matches)
            except Exception as exc:
                err_type = type(exc).__name__
                logger.warning(
                    "Deterministic rule %s failed safely during evaluation: %s",
                    rule.definition.rule_id,
                    sanitize_log_text(err_type, max_length=64),
                )
                rule_errors.append(
                    DetectionRuleErrorSummary(
                        rule_id=rule.definition.rule_id,
                        error=f"Rule evaluation error ({sanitize_log_text(err_type, max_length=64)})",
                    )
                )

        return EngineEvaluationOutcome(
            evaluated_events=len(eligible_views),
            skipped_ineligible_events=skipped,
            rules_executed=len(rules_to_run),
            candidates=candidates,
            rule_errors=rule_errors,
        )

    async def evaluate(
        self, normalized_event: Dict[str, Any], features: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        """
        DetectionEngineProtocol-compatible single-event entry point evaluating
        enabled single-event rules deterministically.
        """
        outcome = self.evaluate_events([normalized_event])
        return [
            {
                "detection_id": str(uuid4()),
                "rule_id": c.rule_id,
                "rule_name": c.rule_name,
                "severity": c.severity,
                "detection_timestamp": c.detection_timestamp,
                "first_observed_timestamp": c.first_observed_timestamp,
                "last_observed_timestamp": c.last_observed_timestamp,
                "matched_event_count": c.matched_event_count,
                "source_ip": c.source_ip,
                "destination_ip": c.destination_ip,
                "destination_port": c.destination_port,
                "host": c.host,
                "user": c.user,
                "domain": c.domain,
                "matched_condition_summary": c.matched_condition_summary,
                "evidence_event_ids": list(c.evidence_event_ids),
                "dedup_key": c.dedup_key,
            }
            for c in outcome.candidates
        ]
