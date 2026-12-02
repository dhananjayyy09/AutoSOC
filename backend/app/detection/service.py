"""
AutoSOC - Deterministic Detection Application Service (Day 28)

Orchestrates rule discovery, candidate event fetching, deterministic engine
execution, deduplicated persistence, and safe detection retrieval.
"""

from datetime import datetime, timezone
from typing import List, Optional, Tuple

from sqlalchemy.ext.asyncio import AsyncSession

from app.detection.contracts import (
    DetectionEvaluationRequest,
    DetectionEvaluationResponse,
    DetectionEvidenceRef,
    DetectionListResponse,
    DetectionQueryParams,
    DetectionResponse,
    DetectionRuleListResponse,
    DetectionRuleSummary,
    DetectionStatusEnum,
)
from app.detection.engine import DeterministicDetectionEngine
from app.detection.models import DetectionRecord
from app.detection.repository import (
    fetch_candidate_normalized_events,
    get_detection_by_id,
    query_detections,
    upsert_detection,
)
from app.detection.rules import RuleRegistry, build_default_rule_registry
from app.events.validation import has_unsafe_control_chars


def _format_utc_iso(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def to_detection_response(rec: DetectionRecord) -> DetectionResponse:
    """Serialize a persisted DetectionRecord into a safe API DTO."""
    refs = [
        DetectionEvidenceRef(**ref)
        for ref in (rec.evidence_refs or [])
        if isinstance(ref, dict)
    ]
    return DetectionResponse(
        detection_id=rec.detection_id,
        rule_id=rec.rule_id,
        rule_name=rec.rule_name,
        severity=rec.severity,
        detection_timestamp=rec.detection_timestamp,
        first_observed_timestamp=rec.first_observed_timestamp,
        last_observed_timestamp=rec.last_observed_timestamp,
        matched_event_count=rec.matched_event_count,
        source_ip=rec.source_ip,
        destination_ip=rec.destination_ip,
        destination_port=rec.destination_port,
        host=rec.host,
        user=rec.user_name,
        domain=rec.domain,
        matched_condition_summary=rec.matched_condition_summary,
        evidence_event_ids=list(rec.evidence_event_ids or []),
        evidence_refs=refs,
        status=DetectionStatusEnum(rec.status),
        created_at=_format_utc_iso(rec.created_at),
        updated_at=_format_utc_iso(rec.updated_at),
    )


class DetectionService:
    """Application service coordinating deterministic detection workflows."""

    def __init__(
        self,
        registry: Optional[RuleRegistry] = None,
        engine: Optional[DeterministicDetectionEngine] = None,
    ) -> None:
        self._registry = registry or (engine.registry if engine is not None else build_default_rule_registry())
        self._engine = engine or DeterministicDetectionEngine(registry=self._registry)

    def list_rules(self, *, enabled_only: bool = False) -> DetectionRuleListResponse:
        defs = self._registry.list_definitions(enabled_only=enabled_only)
        items = [
            DetectionRuleSummary(
                rule_id=d.rule_id,
                rule_name=d.rule_name,
                description=d.description,
                severity=d.severity,
                enabled=d.enabled,
                rule_type=d.rule_type,
                target_event_types=list(d.target_event_types),
                required_fields=list(d.required_fields),
                matching_conditions=d.matching_conditions,
                window_seconds=d.window_seconds,
                threshold=d.threshold,
            )
            for d in defs
        ]
        return DetectionRuleListResponse(items=items, count=len(items))

    async def evaluate_stored_events(
        self,
        session: AsyncSession,
        request: DetectionEvaluationRequest,
    ) -> DetectionEvaluationResponse:
        """
        Fetch eligible normalized events in indexed order, run registered enabled
        rules safely, persist/deduplicate detections, and return structured metrics.
        """
        target_rules = self._registry.list_rules(enabled_only=True)
        if request.rule_ids is not None:
            wanted = set(request.rule_ids)
            target_rules = [r for r in target_rules if r.definition.rule_id in wanted]

        target_event_types = sorted(
            {et for r in target_rules for et in r.definition.target_event_types}
        )
        if not target_rules or not target_event_types:
            return DetectionEvaluationResponse(
                evaluated_events=0,
                skipped_ineligible_events=0,
                rules_executed=0,
                matches_found=0,
                created_count=0,
                updated_count=0,
                deduplicated_count=0,
                rule_errors=[],
                detections=[],
            )

        events = await fetch_candidate_normalized_events(
            session,
            start_time=request.start_time,
            end_time=request.end_time,
            event_types=target_event_types,
            limit=request.limit,
        )
        outcome = self._engine.evaluate_events(events, rule_ids=request.rule_ids)

        created_count = 0
        updated_count = 0
        deduplicated_count = 0
        persisted_dtos: List[DetectionResponse] = []

        for candidate in outcome.candidates:
            rec, disposition = await upsert_detection(session, candidate)
            if disposition == "created":
                created_count += 1
            elif disposition == "updated":
                updated_count += 1
            else:
                deduplicated_count += 1
            persisted_dtos.append(to_detection_response(rec))

        return DetectionEvaluationResponse(
            evaluated_events=outcome.evaluated_events,
            skipped_ineligible_events=outcome.skipped_ineligible_events,
            rules_executed=outcome.rules_executed,
            matches_found=len(outcome.candidates),
            created_count=created_count,
            updated_count=updated_count,
            deduplicated_count=deduplicated_count,
            rule_errors=outcome.rule_errors,
            detections=persisted_dtos,
        )

    async def list_detections(
        self,
        session: AsyncSession,
        params: DetectionQueryParams,
    ) -> DetectionListResponse:
        records, total = await query_detections(session, params)
        items = [to_detection_response(rec) for rec in records]
        return DetectionListResponse(
            items=items,
            count=len(items),
            total=total,
            limit=params.limit,
            offset=params.offset,
            has_more=(params.offset + len(items)) < total,
        )

    async def get_detection_detail(
        self,
        session: AsyncSession,
        detection_id: str,
    ) -> Optional[DetectionResponse]:
        if (
            not isinstance(detection_id, str)
            or not detection_id.strip()
            or len(detection_id) > 64
            or has_unsafe_control_chars(detection_id)
        ):
            return None
        record = await get_detection_by_id(session, detection_id.strip())
        if record is None:
            return None
        return to_detection_response(record)
