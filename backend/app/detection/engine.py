"""
AutoSOC - Deterministic Detection Execution Engine (Day 28)

Evaluates eligible normalized security events against registered deterministic
rules, isolates rule failures, enforces input eligibility (never firing on failed,
unsupported, or structurally invalid records), and provides PEP 544 compatibility
with `DetectionEngineProtocol`.
"""

import logging
from typing import Any, Dict, Iterable, List, Optional, Sequence
from uuid import uuid4

from pydantic import BaseModel, Field

from app.core.logging import sanitize_log_text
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

logger = logging.getLogger("autosoc")

_ELIGIBLE_NORMALIZATION_STATUSES = frozenset(
    {"normalized", "normalized_with_warnings"}
)


class EngineEvaluationOutcome(BaseModel):
    """Structured batch-evaluation output emitted by DeterministicDetectionEngine."""

    evaluated_events: int = 0
    skipped_ineligible_events: int = 0
    rules_executed: int = 0
    candidates: List[DetectionCandidate] = Field(default_factory=list)
    rule_errors: List[DetectionRuleErrorSummary] = Field(default_factory=list)


def _extract_event_view(item: Any) -> Optional[EventRecordView]:
    """
    Validate and coerce a NormalizedEvent ORM model or dict into an immutable
    evaluation view. Returns None for failed, unsupported, or malformed records.
    """
    if isinstance(item, NormalizedEvent):
        norm_status = item.normalization_status
        event_id = item.event_id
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
    elif isinstance(item, dict):
        norm_status = item.get("normalization_status")
        # Direct in-memory NormalizedSecurityEvent dicts may omit persistence status
        if norm_status is None and item.get("event_id") and item.get("timestamp"):
            norm_status = "normalized"
        event_id = item.get("event_id")
        timestamp = item.get("timestamp") or item.get("event_timestamp")
        event_type = item.get("event_type")
        host = item.get("host")
        user = item.get("user") if "user" in item else item.get("user_name")
        source_ip = item.get("source_ip")
        destination_ip = item.get("destination_ip")
        destination_port = item.get("destination_port")
        domain = item.get("domain")
        source_type = item.get("source_type") or item.get("source")
        event_category = item.get("event_category")
        protocol = item.get("protocol")
    else:
        return None

    if norm_status not in _ELIGIBLE_NORMALIZATION_STATUSES:
        return None
    if not isinstance(event_id, str) or not event_id.strip():
        return None
    if not isinstance(event_type, str) or not event_type.strip():
        return None
    if not isinstance(host, str) or not host.strip():
        return None

    parsed_ts = parse_utc_timestamp_strict(timestamp)
    if parsed_ts is None:
        return None

    return {
        "event_id": event_id.strip(),
        "timestamp": timestamp.strip(),
        "_parsed_ts": parsed_ts,
        "source_type": str(source_type) if source_type is not None else None,
        "event_category": str(event_category) if event_category is not None else None,
        "event_type": event_type.strip().lower(),
        "host": host.strip(),
        "user": user.strip().lower() if isinstance(user, str) and user.strip() else None,
        "source_ip": source_ip.strip() if isinstance(source_ip, str) and source_ip.strip() else None,
        "destination_ip": (
            destination_ip.strip()
            if isinstance(destination_ip, str) and destination_ip.strip()
            else None
        ),
        "destination_port": (
            destination_port
            if isinstance(destination_port, int) and not isinstance(destination_port, bool)
            else None
        ),
        "protocol": protocol.strip().lower() if isinstance(protocol, str) and protocol.strip() else None,
        "domain": domain.strip().lower() if isinstance(domain, str) and domain.strip() else None,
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
        Invalid, failed, or unsupported events are skipped safely before evaluation,
        and per-rule exceptions are isolated without aborting sibling rules.
        """
        eligible_views: List[EventRecordView] = []
        skipped = 0
        for raw_item in events:
            view = _extract_event_view(raw_item)
            if view is None:
                skipped += 1
            else:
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
