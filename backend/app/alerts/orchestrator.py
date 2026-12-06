"""
AutoSOC - Controlled Post-Detection Alert & Incident Orchestrator (Week 7 Day 47)

Implements the fault-isolated pipeline extension downstream of persisted
`DetectionResultRecord` rows:
  `DetectionResult Persistence -> Alert Eligibility -> AlertService -> IncidentService`

Design invariants:
  - Always delegates mapping/validation/dedup to `AlertService` (which uses the
    single authoritative `detection_result_to_alert_candidate` mapper).
  - Preserves PostgreSQL ACID deduplication & replay idempotency; Redis acts
    purely as an optional acceleration cache.
  - Snapshots ORM scalars before transactions so `AsyncSession` commit/rollback
    inside downstream stages never invalidates already-committed `DetectionResult`,
    `NormalizedEvent`, or `RawEventEnvelope` records.
  - Incident grouping failures never roll back or erase committed `AlertRecord`s.
"""

from __future__ import annotations

import copy
import inspect
import logging
from types import SimpleNamespace
from typing import Any, Dict, List, Optional, Sequence

from app.alerts.service import AlertService
from app.core.logging import sanitize_log_text
from app.incidents.service import IncidentService

logger = logging.getLogger("autosoc")


async def _safe_session_rollback(session: Any) -> None:
    rollback_fn = getattr(session, "rollback", None)
    if callable(rollback_fn):
        try:
            res = rollback_fn()
            if inspect.isawaitable(res):
                await res
        except Exception:
            pass


async def _refresh_orm_if_attached(session: Any, obj: Any) -> None:
    """Re-hydrate expired SQLAlchemy ORM instances before snapshotting attributes."""
    if obj is None or not hasattr(obj, "_sa_instance_state"):
        return
    refresh_fn = getattr(session, "refresh", None)
    if callable(refresh_fn):
        try:
            res = refresh_fn(obj)
            if inspect.isawaitable(res):
                await res
        except Exception:
            pass


def snapshot_normalized_event_for_alerting(normalized_event: Optional[Any]) -> Optional[SimpleNamespace]:
    """Capture non-expiring scalar fields from a NormalizedEvent prior to downstream commits."""
    if normalized_event is None:
        return None
    raw_source = getattr(normalized_event, "source_type", None)
    source_val = raw_source.value if hasattr(raw_source, "value") else raw_source
    raw_cat = getattr(normalized_event, "event_category", None)
    cat_val = raw_cat.value if hasattr(raw_cat, "value") else raw_cat
    user_val = getattr(normalized_event, "user_name", None)
    if user_val is None:
        user_val = getattr(normalized_event, "user", None)
    meta = getattr(normalized_event, "event_metadata", None)
    return SimpleNamespace(
        id=getattr(normalized_event, "id", None),
        event_id=getattr(normalized_event, "event_id", None),
        ingestion_id=getattr(normalized_event, "ingestion_id", None),
        source_type=source_val,
        sensor_id=getattr(normalized_event, "sensor_id", None),
        event_timestamp=getattr(normalized_event, "event_timestamp", None),
        event_category=cat_val,
        event_type=getattr(normalized_event, "event_type", None),
        host=getattr(normalized_event, "host", None),
        user_name=user_val,
        source_ip=getattr(normalized_event, "source_ip", None),
        destination_ip=getattr(normalized_event, "destination_ip", None),
        destination_port=getattr(normalized_event, "destination_port", None),
        event_metadata=copy.deepcopy(meta) if isinstance(meta, dict) else {},
    )


def _snapshot_detection_result_record(record: Any) -> SimpleNamespace:
    """Capture immutable detached fields from a committed DetectionResultRecord."""
    return SimpleNamespace(
        id=getattr(record, "id", None),
        detection_id=getattr(record, "detection_id", None),
        normalized_event_row_id=getattr(record, "normalized_event_row_id", None),
        source_event_id=getattr(record, "source_event_id", None),
        ingestion_id=getattr(record, "ingestion_id", None),
        source_event_ref=copy.deepcopy(getattr(record, "source_event_ref", {})),
        event_timestamp=getattr(record, "event_timestamp", None),
        detector_type=getattr(record, "detector_type", None),
        detector_id=getattr(record, "detector_id", None),
        detector_version=getattr(record, "detector_version", None),
        severity=getattr(record, "severity", None),
        confidence=getattr(record, "confidence", None),
        matched_indicators=list(getattr(record, "matched_indicators", None) or []),
        evidence=copy.deepcopy(list(getattr(record, "evidence", None) or [])),
        mitre_tactics=list(getattr(record, "mitre_tactics", None) or []),
        mitre_techniques=list(getattr(record, "mitre_techniques", None) or []),
        explanation=getattr(record, "explanation", None),
        explanation_data=copy.deepcopy(getattr(record, "explanation_data", None)),
        rule_metadata=copy.deepcopy(getattr(record, "rule_metadata", None) or {}),
        created_at=getattr(record, "created_at", None),
    )


class AlertIncidentOrchestrationService:
    """
    Fault-isolated Week 7 orchestrator converting committed `DetectionResultRecord`
    findings into deduplicated `Alert`s and correlated `Incident`s.
    """

    def __init__(
        self,
        *,
        alert_service: Optional[AlertService] = None,
        incident_service: Optional[IncidentService] = None,
        redis_cache: Optional[Any] = None,
        enable_incident_grouping: bool = True,
    ) -> None:
        self._alert_service = alert_service if alert_service is not None else AlertService()
        self._incident_service: Optional[IncidentService] = (
            (incident_service if incident_service is not None else IncidentService())
            if enable_incident_grouping
            else None
        )
        self._redis_cache = redis_cache

    async def orchestrate_detection_results(
        self,
        session: Any,
        detection_results: Sequence[Any],
        normalized_event: Optional[Any] = None,
    ) -> Dict[str, Any]:
        """
        Execute per-detection Alert deduplication and downstream Incident grouping.
        Each detection and grouping stage is exception-isolated and rollback-safe so
        upstream committed `DetectionResult` rows are never lost on downstream errors.
        """
        if not detection_results:
            return {
                "status": "no_detections",
                "processed_detections": 0,
                "alerts_created": 0,
                "alerts_deduplicated": 0,
                "alerts_replayed": 0,
                "alerts_skipped": 0,
                "alerts_failed": 0,
                "incidents_created": 0,
                "incidents_grouped": 0,
                "incidents_replayed": 0,
                "incidents_failed": 0,
                "items": [],
            }

        await _refresh_orm_if_attached(session, normalized_event)
        for rec in detection_results:
            await _refresh_orm_if_attached(session, rec)

        norm_snapshot = snapshot_normalized_event_for_alerting(normalized_event)
        det_snapshots = [_snapshot_detection_result_record(rec) for rec in detection_results]

        summary: Dict[str, Any] = {
            "status": "completed",
            "processed_detections": len(det_snapshots),
            "alerts_created": 0,
            "alerts_deduplicated": 0,
            "alerts_replayed": 0,
            "alerts_skipped": 0,
            "alerts_failed": 0,
            "incidents_created": 0,
            "incidents_grouped": 0,
            "incidents_replayed": 0,
            "incidents_failed": 0,
            "items": [],
        }
        items: List[Dict[str, Any]] = summary["items"]

        for det_snap in det_snapshots:
            det_id_safe = sanitize_log_text(str(getattr(det_snap, "detection_id", "")), max_length=64)
            try:
                alert_outcome = await self._alert_service.process_detection_result(
                    session,
                    det_snap,  # type: ignore[arg-type]
                    norm_snapshot,  # type: ignore[arg-type]
                    redis_cache=self._redis_cache,
                )
            except Exception as exc:
                await _safe_session_rollback(session)
                summary["alerts_failed"] += 1
                summary["status"] = "completed_with_errors"
                logger.warning(
                    "Alert orchestration failed cleanly for detection_id=%s (%s); DetectionResult preserved.",
                    det_id_safe,
                    type(exc).__name__,
                )
                items.append(
                    {
                        "detection_id": det_id_safe,
                        "alert_disposition": "failed",
                        "alert_id": None,
                        "incident_disposition": "skipped",
                        "incident_id": None,
                        "error_type": type(exc).__name__,
                    }
                )
                continue

            disp = alert_outcome.disposition
            if disp == "created":
                summary["alerts_created"] += 1
            elif disp == "deduplicated":
                summary["alerts_deduplicated"] += 1
            elif disp == "replayed":
                summary["alerts_replayed"] += 1
            else:
                summary["alerts_skipped"] += 1
                items.append(
                    {
                        "detection_id": det_id_safe,
                        "alert_disposition": disp,
                        "alert_id": None,
                        "incident_disposition": "skipped",
                        "incident_id": None,
                    }
                )
                continue

            alert_record = alert_outcome.record
            alert_id_safe = (
                sanitize_log_text(str(alert_outcome.alert.alert_id), max_length=64)
                if alert_outcome.alert is not None
                else None
            )
            item_entry: Dict[str, Any] = {
                "detection_id": det_id_safe,
                "alert_disposition": disp,
                "alert_id": alert_id_safe,
                "incident_disposition": "disabled" if self._incident_service is None else "skipped",
                "incident_id": None,
            }

            if (
                self._incident_service is not None
                and alert_record is not None
                and disp in ("created", "deduplicated", "replayed")
            ):
                try:
                    inc_outcome = await self._incident_service.group_alert(
                        session, alert_record
                    )
                    inc_disp = inc_outcome.disposition
                    if inc_disp == "created":
                        summary["incidents_created"] += 1
                    elif inc_disp == "grouped":
                        summary["incidents_grouped"] += 1
                    elif inc_disp == "replayed":
                        summary["incidents_replayed"] += 1
                    item_entry["incident_disposition"] = inc_disp
                    item_entry["incident_id"] = inc_outcome.incident.incident_id
                except Exception as exc:
                    await _safe_session_rollback(session)
                    summary["incidents_failed"] += 1
                    summary["status"] = "completed_with_errors"
                    item_entry["incident_disposition"] = "failed"
                    item_entry["error_type"] = type(exc).__name__
                    logger.warning(
                        "Incident grouping failed cleanly for alert_id=%s (%s); Alert preserved.",
                        alert_id_safe or "unknown",
                        type(exc).__name__,
                    )

            items.append(item_entry)

        return summary
