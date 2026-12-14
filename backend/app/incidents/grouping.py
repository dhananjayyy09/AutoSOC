"""
AutoSOC Week 7 Day 45 — Incident Grouping Semantics & Severity Aggregation
========================================================================

Provides pure, deterministic domain logic and concurrency-safe reference
coordination for Week 7 Incident correlation:
  - Same canonical host (`normalize_alert_host`)
  - Same canonical rule family (`validate_rule_family_token`)
  - Within bounded 15-minute window (`INCIDENT_GROUPING_WINDOW_SECONDS = 900`)
  - Non-terminal active Incident statuses (`new`, `investigating` only)
  - Monotonic severity aggregation (`max(existing_severity, incoming_severity)`)
  - Explicit window anchor comparison (`fixed_first_seen` recommended vs
    `sliding_last_seen` comparison)

Scope Guardrails:
  - Performs ZERO real PostgreSQL/Redis I/O and registers ZERO migrations or routes.
  - Enforces Phase 2 inert AI placeholders (`llm_triage_summary=None`,
    `llm_recommended_actions=[]`).
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from enum import Enum
import threading
from typing import Dict, List, Optional, Protocol, Sequence, Tuple, runtime_checkable
from uuid import uuid4

from app.alerts.dedup_contract import (
    AlertContractValidationError,
    normalize_alert_host,
    parse_utc_epoch_seconds,
    validate_rule_family_token,
)
from app.alerts.mapper import (
    _merge_ordered_unique_strings,
    _validate_required_uuid_v4,
    select_utc_timestamp_bound,
    validate_alert_severity,
)
from app.alerts.schemas import AlertResponse
from app.core.tenant import extract_record_tenant_id
from app.detection.result_service import collect_internal_paths, sanitize_detection_api_text
from app.incidents.schemas import (
    INCIDENT_GROUPING_WINDOW_SECONDS,
    IncidentResponse,
    IncidentStatusEnum,
    is_valid_incident_transition,
    is_within_incident_grouping_window,
)

ACTIVE_MERGEABLE_INCIDENT_STATUSES = frozenset(
    {IncidentStatusEnum.NEW, IncidentStatusEnum.INVESTIGATING}
)
TERMINAL_OR_FROZEN_INCIDENT_STATUSES = frozenset(
    {
        IncidentStatusEnum.CONTAINED,
        IncidentStatusEnum.CLOSED,
        IncidentStatusEnum.FALSE_POSITIVE,
    }
)
MAX_ALERTS_PER_INCIDENT = 512
MAX_INCIDENT_TIMELINE_ITEMS = 256


class IncidentGroupingValidationError(AlertContractValidationError):
    """Raised when an Alert cannot safely be evaluated for Incident correlation."""


class IncidentWindowAnchorMode(str, Enum):
    """
    Selectable 15-minute grouping window anchor modes:
      - `fixed_first_seen` (RECOMMENDED): Bounds maximum incident duration strictly
        within `window_seconds` from initial incident detection (`max_last - min_first <= 900s`
        and `abs(candidate - first_seen) <= 900s`), preventing unbounded sliding-window
        chaining across multi-hour slow-drip campaigns.
      - `sliding_last_seen`: Anchors `[0, window_seconds]` to the most recent merged alert's
        `last_seen`, extending cluster lifetime whenever another alert arrives within 15m.
    """

    FIXED_FIRST_SEEN = "fixed_first_seen"
    SLIDING_LAST_SEEN = "sliding_last_seen"


DEFAULT_INCIDENT_ANCHOR_MODE = IncidentWindowAnchorMode.FIXED_FIRST_SEEN


@dataclass(frozen=True)
class IncidentGroupingOutcome:
    """Structured correlation decision returned by `IncidentGroupingCoordinator`."""

    incident: IncidentResponse
    created_new: bool
    idempotent_replay: bool
    anchor_mode: IncidentWindowAnchorMode
    previous_severity: Optional[int]
    resulting_severity: int


@runtime_checkable
class IncidentPersistenceStoreProtocol(Protocol):
    """Protocol for PostgreSQL transactional Incident grouping and status transitions."""

    def correlate_alert(
        self,
        alert: AlertResponse,
        *,
        window_seconds: int = INCIDENT_GROUPING_WINDOW_SECONDS,
        anchor_mode: IncidentWindowAnchorMode = DEFAULT_INCIDENT_ANCHOR_MODE,
    ) -> Tuple[IncidentResponse, bool, bool, Optional[int]]: ...


def aggregate_incident_severity(existing_severity: int, incoming_severity: int) -> int:
    """
    Compute monotonically non-decreasing Incident severity (`max(existing, incoming)`).
    Ensures later lower-severity or out-of-order alerts never downgrade an Incident's
    highest observed severity on the verified `1=Info .. 5=Critical` scale.
    """
    cur = validate_alert_severity(existing_severity, field_name="existing_severity")
    inc = validate_alert_severity(incoming_severity, field_name="incoming_severity")
    return max(cur, inc)


def evaluate_alert_matches_incident(
    incident: IncidentResponse,
    alert: AlertResponse,
    *,
    window_seconds: int = INCIDENT_GROUPING_WINDOW_SECONDS,
    anchor_mode: IncidentWindowAnchorMode = DEFAULT_INCIDENT_ANCHOR_MODE,
) -> bool:
    """
    Determine whether an existing `IncidentResponse` can accept `alert` under Week 7
    correlation rules:
      1. Incident status must be non-terminal & active (`new` or `investigating`).
      2. Alert has not already been linked into this Incident (idempotency handled separately).
      3. Normalized `host` matches `incident.primary_host` (or active cluster host).
      4. Canonical non-empty `rule_family` matches `incident.rule_family`.
      5. Alert timestamp satisfies `<= window_seconds` (`900s`) under configured anchor mode.
    """
    if incident.status not in ACTIVE_MERGEABLE_INCIDENT_STATUSES:
        return False

    alert_tenant = extract_record_tenant_id(alert)
    inc_tenant = extract_record_tenant_id(incident)
    if alert_tenant != inc_tenant:
        return False

    alert_host = normalize_alert_host(alert.host)
    inc_host = (
        normalize_alert_host(incident.primary_host)
        if incident.primary_host is not None
        else None
    )
    if inc_host is None or alert_host != inc_host:
        return False

    alert_family = validate_rule_family_token(alert.rule_family, field_name="alert.rule_family")
    inc_family = validate_rule_family_token(incident.rule_family, field_name="incident.rule_family")
    if not alert_family or not inc_family or alert_family != inc_family:
        return False

    alert_ts = alert.last_seen
    if anchor_mode is IncidentWindowAnchorMode.FIXED_FIRST_SEEN:
        if not is_within_incident_grouping_window(
            incident.first_seen, alert_ts, window_seconds=window_seconds
        ):
            return False
        first_epoch = min(
            parse_utc_epoch_seconds(incident.first_seen, field_name="incident.first_seen"),
            parse_utc_epoch_seconds(alert.first_seen, field_name="alert.first_seen"),
        )
        last_epoch = max(
            parse_utc_epoch_seconds(incident.last_seen, field_name="incident.last_seen"),
            parse_utc_epoch_seconds(alert_ts, field_name="alert.last_seen"),
        )
        return (last_epoch - first_epoch) <= float(window_seconds)

    if anchor_mode is IncidentWindowAnchorMode.SLIDING_LAST_SEEN:
        return is_within_incident_grouping_window(
            incident.last_seen, alert_ts, window_seconds=window_seconds
        )

    raise IncidentGroupingValidationError(f"Unsupported anchor_mode '{anchor_mode}'")


def build_new_incident_from_alert(
    alert: AlertResponse,
    *,
    incident_id: Optional[str] = None,
    grouping_window_seconds: int = INCIDENT_GROUPING_WINDOW_SECONDS,
    scrub_paths: Optional[Sequence[str]] = None,
) -> IncidentResponse:
    """Create a validated initial Week 7 `IncidentResponse` from a single `AlertResponse`."""
    clean_host = normalize_alert_host(alert.host)
    clean_family = validate_rule_family_token(alert.rule_family, field_name="rule_family")
    if not clean_family:
        raise IncidentGroupingValidationError(
            "Alert must carry a non-empty canonical rule_family before Incident grouping"
        )
    severity = validate_alert_severity(alert.severity, field_name="alert.severity")
    resolved_id = _validate_required_uuid_v4(incident_id or str(uuid4()), "incident_id")
    internal_paths = tuple(scrub_paths) if scrub_paths is not None else collect_internal_paths()

    raw_title = f"[{clean_family}] Security Incident on {clean_host}"
    title = sanitize_detection_api_text(raw_title, max_length=255, scrub_paths=internal_paths)
    raw_summary = (
        f"Grouped {clean_family} activity on {clean_host} starting at {alert.first_seen} "
        f"(initial rule: {alert.rule_name}, severity={severity})."
    )
    summary = sanitize_detection_api_text(raw_summary, max_length=4096, scrub_paths=internal_paths)

    timeline_entry = {
        "timestamp": alert.last_seen,
        "event": "incident_created_from_alert",
        "alert_id": alert.alert_id,
        "detector_id": alert.detector_id,
        "severity": severity,
    }
    affected_users = [alert.user] if isinstance(alert.user, str) and alert.user.strip() else []

    return IncidentResponse(
        incident_id=resolved_id,
        title=title,
        description=summary[:2000],
        summary=summary,
        rule_family=clean_family,
        primary_host=clean_host,
        affected_hosts=[clean_host],
        affected_users=affected_users,
        severity=severity,
        status=IncidentStatusEnum.NEW,
        alert_count=1,
        alert_ids=[alert.alert_id],
        event_ids=list(alert.event_ids[:MAX_ALERTS_PER_INCIDENT]),
        mitre_tactics=list(alert.mitre_tactics[:64]),
        mitre_techniques=list(alert.mitre_techniques[:128]),
        first_seen=alert.first_seen,
        last_seen=alert.last_seen,
        grouping_window_seconds=grouping_window_seconds,
        assigned_to=None,
        notes=None,
        llm_triage_summary=None,
        llm_recommended_actions=[],
        timeline=[timeline_entry],
        tenant_id=extract_record_tenant_id(alert),
        closed_at=None,
        created_at=alert.created_at,
        updated_at=alert.updated_at,
    )


def merge_alert_into_incident(
    incident: IncidentResponse,
    alert: AlertResponse,
) -> IncidentResponse:
    """
    Merge a qualifying `AlertResponse` into `incident`, updating chronological bounds,
    monotonic `max` severity, deduplicated linked IDs, and bounded timeline entries.
    """
    if alert.alert_id in incident.alert_ids:
        return incident.model_copy(deep=True)

    inc_sev = validate_alert_severity(incident.severity, field_name="incident.severity")
    alt_sev = validate_alert_severity(alert.severity, field_name="alert.severity")
    new_severity = aggregate_incident_severity(inc_sev, alt_sev)

    new_alert_ids = _merge_ordered_unique_strings(
        incident.alert_ids, [alert.alert_id], max_items=MAX_ALERTS_PER_INCIDENT
    )
    new_event_ids = _merge_ordered_unique_strings(
        incident.event_ids, alert.event_ids, max_items=MAX_ALERTS_PER_INCIDENT
    )
    alert_host = normalize_alert_host(alert.host)
    new_hosts = _merge_ordered_unique_strings(
        incident.affected_hosts, [alert_host], max_items=256
    )
    incoming_users = [alert.user] if isinstance(alert.user, str) and alert.user.strip() else []
    new_users = _merge_ordered_unique_strings(
        incident.affected_users, incoming_users, max_items=256
    )
    new_tactics = _merge_ordered_unique_strings(
        incident.mitre_tactics, alert.mitre_tactics, max_items=64
    )
    new_techs = _merge_ordered_unique_strings(
        incident.mitre_techniques, alert.mitre_techniques, max_items=128
    )

    new_first_seen = select_utc_timestamp_bound(
        incident.first_seen, alert.first_seen, pick_max=False
    )
    new_last_seen = select_utc_timestamp_bound(
        incident.last_seen, alert.last_seen, pick_max=True
    )
    new_updated_at = select_utc_timestamp_bound(
        incident.updated_at, alert.updated_at, pick_max=True
    )

    timeline = list(incident.timeline)
    if len(timeline) < MAX_INCIDENT_TIMELINE_ITEMS:
        timeline.append(
            {
                "timestamp": alert.last_seen,
                "event": "alert_grouped",
                "alert_id": alert.alert_id,
                "detector_id": alert.detector_id,
                "severity": alt_sev,
            }
        )
        timeline.sort(
            key=lambda item: (
                parse_utc_epoch_seconds(str(item.get("timestamp", alert.last_seen)), field_name="timeline.timestamp"),
                str(item.get("alert_id", "")),
            )
        )

    return incident.model_copy(
        deep=True,
        update={
            "severity": new_severity,
            "alert_count": len(new_alert_ids),
            "alert_ids": new_alert_ids,
            "event_ids": new_event_ids,
            "affected_hosts": new_hosts,
            "affected_users": new_users,
            "mitre_tactics": new_tactics,
            "mitre_techniques": new_techs,
            "first_seen": new_first_seen,
            "last_seen": new_last_seen,
            "timeline": timeline,
            "updated_at": new_updated_at,
            "llm_triage_summary": None,
            "llm_recommended_actions": [],
        },
    )


class InMemoryDurableIncidentStore:
    """
    Thread-safe ACID contract simulator for Week 7 Incident correlation (`011_create_incidents.sql`):
      - Synchronizes cluster lookup + insert/update so concurrent alerts never spawn
        duplicate active incidents for the same `(host, rule_family)` within `900s`.
      - Enforces strict `UNIQUE (alert_id)` idempotency on `incident_alerts`.
      - Never mutates or reopens terminal (`closed`, `false_positive`) or `contained` incidents.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.incidents_by_id: Dict[str, IncidentResponse] = {}
        self.incident_id_by_alert_id: Dict[str, str] = {}

    def correlate_alert(
        self,
        alert: AlertResponse,
        *,
        window_seconds: int = INCIDENT_GROUPING_WINDOW_SECONDS,
        anchor_mode: IncidentWindowAnchorMode = DEFAULT_INCIDENT_ANCHOR_MODE,
    ) -> Tuple[IncidentResponse, bool, bool, Optional[int]]:
        if not isinstance(alert, AlertResponse):
            raise IncidentGroupingValidationError("alert must be an AlertResponse instance")
        # Validate host & rule_family upfront before locking cluster search
        normalize_alert_host(alert.host)
        clean_family = validate_rule_family_token(alert.rule_family, field_name="alert.rule_family")
        if not clean_family:
            raise IncidentGroupingValidationError(
                "alert.rule_family is required for Incident correlation"
            )
        validate_alert_severity(alert.severity, field_name="alert.severity")

        with self._lock:
            existing_inc_id = self.incident_id_by_alert_id.get(alert.alert_id)
            if existing_inc_id is not None and existing_inc_id in self.incidents_by_id:
                existing_inc = self.incidents_by_id[existing_inc_id]
                # Even on replay, verify monotonic severity integrity if updated alert escalated
                if alert.severity > existing_inc.severity:
                    updated_existing = existing_inc.model_copy(
                        deep=True,
                        update={
                            "severity": aggregate_incident_severity(
                                existing_inc.severity, alert.severity
                            ),
                            "last_seen": select_utc_timestamp_bound(
                                existing_inc.last_seen, alert.last_seen, pick_max=True
                            ),
                            "updated_at": select_utc_timestamp_bound(
                                existing_inc.updated_at, alert.updated_at, pick_max=True
                            ),
                        },
                    )
                    self.incidents_by_id[existing_inc_id] = updated_existing
                    return (
                        updated_existing.model_copy(deep=True),
                        False,
                        True,
                        existing_inc.severity,
                    )
                return existing_inc.model_copy(deep=True), False, True, existing_inc.severity

            matching_candidates: List[IncidentResponse] = [
                inc
                for inc in self.incidents_by_id.values()
                if evaluate_alert_matches_incident(
                    inc,
                    alert,
                    window_seconds=window_seconds,
                    anchor_mode=anchor_mode,
                )
            ]
            if matching_candidates:
                # Deterministic selection: earliest first_seen active cluster (ties broken by incident_id)
                matching_candidates.sort(
                    key=lambda inc: (
                        parse_utc_epoch_seconds(inc.first_seen, field_name="incident.first_seen"),
                        inc.incident_id,
                    )
                )
                target = matching_candidates[0]
                prev_sev = target.severity
                merged = merge_alert_into_incident(target, alert)
                self.incidents_by_id[merged.incident_id] = merged
                self.incident_id_by_alert_id[alert.alert_id] = merged.incident_id
                return merged.model_copy(deep=True), False, False, prev_sev

            created = build_new_incident_from_alert(
                alert, grouping_window_seconds=window_seconds
            )
            self.incidents_by_id[created.incident_id] = created
            self.incident_id_by_alert_id[alert.alert_id] = created.incident_id
            return created.model_copy(deep=True), True, False, None

    def transition_status(
        self,
        incident_id: str,
        target_status: IncidentStatusEnum,
        *,
        closed_at: Optional[str] = None,
    ) -> IncidentResponse:
        with self._lock:
            inc = self.incidents_by_id.get(incident_id)
            if inc is None:
                raise IncidentGroupingValidationError(f"Incident '{incident_id}' not found")
            if not is_valid_incident_transition(inc.status, target_status):
                raise IncidentGroupingValidationError(
                    f"Illegal Incident status transition {inc.status.value} -> {target_status.value}"
                )
            updated = inc.model_copy(
                deep=True,
                update={
                    "status": target_status,
                    "closed_at": closed_at if target_status is IncidentStatusEnum.CLOSED else inc.closed_at,
                },
            )
            self.incidents_by_id[incident_id] = updated
            return updated.model_copy(deep=True)


class IncidentGroupingCoordinator:
    """Coordinates Week 7 Day 45 Incident clustering across sync and concurrent async paths."""

    def __init__(
        self,
        *,
        store: IncidentPersistenceStoreProtocol,
        window_seconds: int = INCIDENT_GROUPING_WINDOW_SECONDS,
        anchor_mode: IncidentWindowAnchorMode = DEFAULT_INCIDENT_ANCHOR_MODE,
    ) -> None:
        if isinstance(window_seconds, bool) or not isinstance(window_seconds, int) or not (1 <= window_seconds <= 86_400):
            raise IncidentGroupingValidationError("window_seconds must be in 1..86400")
        self._store = store
        self._window_seconds = window_seconds
        self._anchor_mode = anchor_mode

    def group_alert(
        self,
        alert: AlertResponse,
        *,
        anchor_mode_override: Optional[IncidentWindowAnchorMode] = None,
    ) -> IncidentGroupingOutcome:
        mode = anchor_mode_override or self._anchor_mode
        inc, created_new, idempotent_replay, prev_sev = self._store.correlate_alert(
            alert,
            window_seconds=self._window_seconds,
            anchor_mode=mode,
        )
        return IncidentGroupingOutcome(
            incident=inc,
            created_new=created_new,
            idempotent_replay=idempotent_replay,
            anchor_mode=mode,
            previous_severity=prev_sev,
            resulting_severity=inc.severity,
        )

    async def group_alert_async(
        self,
        alert: AlertResponse,
        *,
        anchor_mode_override: Optional[IncidentWindowAnchorMode] = None,
    ) -> IncidentGroupingOutcome:
        return await asyncio.to_thread(
            self.group_alert,
            alert,
            anchor_mode_override=anchor_mode_override,
        )


__all__ = [
    "ACTIVE_MERGEABLE_INCIDENT_STATUSES",
    "DEFAULT_INCIDENT_ANCHOR_MODE",
    "IncidentGroupingCoordinator",
    "IncidentGroupingOutcome",
    "IncidentGroupingValidationError",
    "IncidentPersistenceStoreProtocol",
    "IncidentWindowAnchorMode",
    "InMemoryDurableIncidentStore",
    "MAX_ALERTS_PER_INCIDENT",
    "MAX_INCIDENT_TIMELINE_ITEMS",
    "TERMINAL_OR_FROZEN_INCIDENT_STATUSES",
    "aggregate_incident_severity",
    "build_new_incident_from_alert",
    "evaluate_alert_matches_incident",
    "merge_alert_into_incident",
]
