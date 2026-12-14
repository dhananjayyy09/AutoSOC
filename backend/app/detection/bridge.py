"""
AutoSOC - Deterministic Detection-to-Alert Bridge Service (Phase 3 Day 72)

Safely bridges persisted deterministic `DetectionRecord` rows (`detections` table)
into canonical `DetectionResultRecord` rows (`detection_results` table) and delegates
to `AlertIncidentOrchestrationService` (`alerts` + `alert_detection_links` +
`incidents` + `incident_alerts`), strictly gated by
`DETERMINISTIC_ALERT_BRIDGE_ENABLED` (default False) without enabling the separate
Sigma rule runtime (`SIGMA_DETECTION_ENABLED`) or Sigma alert hook.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import logging
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.alerts.dedup_contract import (
    AlertContractValidationError,
    normalize_alert_host,
    parse_alert_utc_timestamp,
)
from app.alerts.orchestrator import AlertIncidentOrchestrationService
from app.core.config import settings
from app.core.logging import sanitize_log_text
from app.core.tenant import (
    TenantScope,
    check_record_matches_scope,
    extract_record_tenant_id,
    normalize_tenant_id,
    stamp_tenant_metadata,
)
from app.detection.contracts import parse_detection_uuid
from app.detection.models import DetectionRecord, DetectionResultRecord
from app.detection.results_repository import (
    DetectionResultPersistenceError,
    DetectionResultValidationError,
    persist_detection_result,
    sanitize_detection_json_field,
)
from app.detection.rules import (
    DetectionRuleDefinition,
    DetectionRuleTypeEnum,
    RuleRegistry,
    build_default_rule_registry,
)
from app.detection.schemas import DetectorTypeEnum
from app.events.models import NormalizedEvent
from app.mitre.knowledge import MitreAttackKnowledgeBase

logger = logging.getLogger("autosoc")

BRIDGE_DETECTOR_VERSION = "1.0.0"

_RULE_MITRE_TECHNIQUES: Dict[str, Tuple[str, ...]] = {
    "DET-AUTH-001": ("T1110",),
    "DET-AUTH-002": ("T1110.001",),
    "DET-DNS-001": ("T1071.004",),
    "DET-NET-001": (),
}

_SHARED_MITRE_KB: Optional[MitreAttackKnowledgeBase] = None


def _get_mitre_kb() -> MitreAttackKnowledgeBase:
    global _SHARED_MITRE_KB
    if _SHARED_MITRE_KB is None:
        _SHARED_MITRE_KB = MitreAttackKnowledgeBase()
    return _SHARED_MITRE_KB


def _resolve_verified_mitre_context(rule_id: str) -> Tuple[List[str], List[str]]:
    """
    Resolve MITRE ATT&CK tactics and techniques strictly via `MitreAttackKnowledgeBase`.
    Unrecognized or hallucinated ATT&CK IDs are never emitted.
    """
    kb = _get_mitre_kb()
    mapped = _RULE_MITRE_TECHNIQUES.get(rule_id, ())
    techniques: List[str] = []
    tactics: List[str] = []
    for raw_tech_id in mapped:
        tech = kb.get_technique(raw_tech_id)
        if tech is None:
            continue
        if tech.technique_id not in techniques:
            techniques.append(tech.technique_id)
        for tac in tech.tactics or ():
            if tac not in tactics:
                tactics.append(tac)
    return sorted(tactics), sorted(techniques)


def _deterministic_uuid_v4(seed: str) -> str:
    """Derive a canonical lowercase RFC-4122 UUID v4 string deterministically from `seed`."""
    raw = bytearray(hashlib.sha256(seed.encode("utf-8")).digest()[:16])
    raw[6] = (raw[6] & 0x0F) | 0x40
    raw[8] = (raw[8] & 0x3F) | 0x80
    return str(UUID(bytes=bytes(raw))).lower()


def compute_deterministic_detection_confidence(
    detection: Any,
    *,
    rule_def: Optional[DetectionRuleDefinition] = None,
) -> Tuple[float, Dict[str, Any]]:
    """
    Derive deterministic detection confidence in `[0.50, 0.95]` directly from
    detector rule semantics, threshold margin, severity, and entity corroboration.
    Never hardcodes `1.0` and refuses insufficient evidence cleanly.
    """
    matched_count = getattr(detection, "matched_event_count", None)
    if isinstance(matched_count, bool) or not isinstance(matched_count, int) or matched_count < 1:
        raise ValueError("matched_event_count must be a positive integer")

    severity = getattr(detection, "severity", None)
    if isinstance(severity, bool) or not isinstance(severity, int) or not (1 <= severity <= 5):
        raise ValueError("severity must be an integer between 1 and 5")

    threshold = int(getattr(rule_def, "threshold", None) or 1)
    if threshold > 1 and matched_count < threshold:
        raise ValueError(
            f"Insufficient evidence: matched_event_count={matched_count} < threshold={threshold}"
        )

    rule_type_val = (
        rule_def.rule_type.value
        if rule_def is not None
        else DetectionRuleTypeEnum.TIME_WINDOW.value
    )
    if rule_type_val == DetectionRuleTypeEnum.TIME_WINDOW.value or threshold > 1:
        base = 0.60 if severity >= 3 else 0.52
        excess_bonus = min(0.28, round(max(0, matched_count - threshold) * 0.04, 4))
    else:
        base = 0.56 if severity >= 3 else 0.50
        excess_bonus = min(0.20, round(max(0, matched_count - 1) * 0.05, 4))

    corroborated_entities: List[str] = []
    corr_bonus = 0.0
    if getattr(detection, "source_ip", None):
        corroborated_entities.append("source_ip")
        corr_bonus += 0.04
    if getattr(detection, "user_name", None):
        corroborated_entities.append("user")
        corr_bonus += 0.03
    if getattr(detection, "destination_ip", None):
        corroborated_entities.append("destination_ip")
        corr_bonus += 0.02
    if getattr(detection, "domain", None):
        corroborated_entities.append("domain")
        corr_bonus += 0.03
    corr_bonus = min(0.07, round(corr_bonus, 4))

    score = round(min(0.95, max(0.50, base + excess_bonus + corr_bonus)), 4)
    basis: Dict[str, Any] = {
        "method": "deterministic_threshold_evidence_scoring",
        "rule_type": rule_type_val,
        "matched_event_count": matched_count,
        "threshold": threshold,
        "severity": severity,
        "base_confidence": base,
        "excess_evidence_bonus": excess_bonus,
        "corroboration_bonus": corr_bonus,
        "corroborated_entities": corroborated_entities,
    }
    return score, basis


def _snapshot_detection_fields(rec: DetectionRecord) -> Dict[str, Any]:
    """Snapshot ORM DetectionRecord fields cleanly before downstream commits."""
    return {
        "detection_id": rec.detection_id,
        "dedup_key": rec.dedup_key,
        "rule_id": rec.rule_id,
        "rule_name": rec.rule_name,
        "severity": rec.severity,
        "status": rec.status,
        "detection_timestamp": rec.detection_timestamp,
        "first_observed_timestamp": rec.first_observed_timestamp,
        "last_observed_timestamp": rec.last_observed_timestamp,
        "matched_event_count": rec.matched_event_count,
        "source_ip": rec.source_ip,
        "destination_ip": rec.destination_ip,
        "destination_port": rec.destination_port,
        "host": rec.host,
        "user_name": rec.user_name,
        "domain": rec.domain,
        "matched_condition_summary": rec.matched_condition_summary,
        "evidence_event_ids": list(rec.evidence_event_ids or []),
        "evidence_refs": [dict(r) for r in (rec.evidence_refs or []) if isinstance(r, dict)],
    }


def _collect_safe_indicators(det: Dict[str, Any]) -> List[str]:
    indicators: List[str] = []
    for raw_val in (
        det.get("source_ip"),
        det.get("user_name"),
        det.get("destination_ip"),
        det.get("domain"),
    ):
        if isinstance(raw_val, str) and raw_val.strip():
            clean = sanitize_log_text(raw_val.strip(), max_length=256)
            if clean and clean not in indicators:
                indicators.append(clean)
    return indicators


def _collect_sanitized_evidence(
    det: Dict[str, Any], anchor_event: NormalizedEvent
) -> List[Dict[str, Any]]:
    evidence: List[Dict[str, Any]] = []
    field_pairs = (
        ("source_ip", det.get("source_ip")),
        ("user", det.get("user_name")),
        ("destination_ip", det.get("destination_ip")),
        ("domain", det.get("domain")),
        ("host", det.get("host")),
    )
    for fname, fval in field_pairs:
        if isinstance(fval, str) and fval.strip():
            evidence.append(
                {
                    "field": fname,
                    "value": sanitize_log_text(fval.strip(), max_length=256),
                    "indicator": fname if fname != "host" else None,
                }
            )
    if not evidence:
        evidence.append(
            {
                "field": "event_type",
                "value": sanitize_log_text(
                    str(anchor_event.event_type or "auth.failure"), max_length=128
                ),
                "indicator": None,
            }
        )
    return evidence


class _DetView:
    """Lightweight attribute wrapper matching `compute_deterministic_detection_confidence`."""

    def __init__(self, data: Dict[str, Any]) -> None:
        for k, v in data.items():
            setattr(self, k, v)


class DeterministicDetectionBridge:
    """
    Bridges validated deterministic `DetectionRecord` hits into persistent
    `DetectionResultRecord` + `AlertRecord` + `IncidentRecord` records.
    """

    def __init__(
        self,
        *,
        alert_orchestrator: AlertIncidentOrchestrationService,
        registry: Optional[RuleRegistry] = None,
        allow_unknown_sentinel: Optional[bool] = None,
    ) -> None:
        self._alert_orchestrator = alert_orchestrator
        self._registry = registry or build_default_rule_registry()
        self._allow_unknown_sentinel = (
            bool(allow_unknown_sentinel)
            if allow_unknown_sentinel is not None
            else bool(settings.ALERT_ALLOW_UNKNOWN_HOST_SENTINEL)
        )

    async def bridge_detection_snapshot(
        self,
        session: AsyncSession,
        det: Dict[str, Any],
        *,
        disposition: str,
        tenant_scope: Optional[TenantScope] = None,
    ) -> Dict[str, Any]:
        """
        Validate, map, persist, and orchestrate one deterministic detection snapshot.
        Returns a sanitized per-detection summary dict; errors are fault-isolated so
        upstream `DetectionRecord` state is never lost.
        """
        det_id_safe = sanitize_log_text(str(det.get("detection_id") or ""), max_length=64)
        rule_id_safe = sanitize_log_text(str(det.get("rule_id") or ""), max_length=64)

        if disposition not in ("created", "updated"):
            return {
                "detection_id": det_id_safe,
                "rule_id": rule_id_safe,
                "bridge_disposition": "skipped_deduplicated",
                "detection_result_id": None,
                "alert_disposition": "skipped",
                "alert_id": None,
                "incident_disposition": "skipped",
                "incident_id": None,
            }

        rule_def = self._registry.get(str(det.get("rule_id") or ""))
        if rule_def is None or not rule_def.definition.enabled:
            return {
                "detection_id": det_id_safe,
                "rule_id": rule_id_safe,
                "bridge_disposition": "skipped_ineligible_rule",
                "reason": "Rule missing or disabled",
                "detection_result_id": None,
                "alert_disposition": "skipped",
                "alert_id": None,
                "incident_disposition": "skipped",
                "incident_id": None,
            }

        try:
            confidence, confidence_basis = compute_deterministic_detection_confidence(
                _DetView(det),
                rule_def=rule_def.definition,
            )
        except ValueError as exc:
            logger.warning(
                "Deterministic bridge skipped detection_id=%s rule_id=%s: %s",
                det_id_safe,
                rule_id_safe,
                sanitize_log_text(str(exc), max_length=160),
            )
            return {
                "detection_id": det_id_safe,
                "rule_id": rule_id_safe,
                "bridge_disposition": "skipped_invalid_input",
                "reason": sanitize_log_text(str(exc), max_length=160),
                "detection_result_id": None,
                "alert_disposition": "skipped",
                "alert_id": None,
                "incident_disposition": "skipped",
                "incident_id": None,
            }

        try:
            canonical_host = normalize_alert_host(
                det.get("host"),
                allow_unknown_sentinel=self._allow_unknown_sentinel,
            )
        except AlertContractValidationError as exc:
            logger.warning(
                "Deterministic bridge rejected invalid/sentinel host on detection_id=%s rule_id=%s",
                det_id_safe,
                rule_id_safe,
            )
            return {
                "detection_id": det_id_safe,
                "rule_id": rule_id_safe,
                "bridge_disposition": "skipped_invalid_host",
                "reason": sanitize_log_text(str(exc), max_length=160),
                "detection_result_id": None,
                "alert_disposition": "skipped",
                "alert_id": None,
                "incident_disposition": "skipped",
                "incident_id": None,
            }

        raw_ev_ids = det.get("evidence_event_ids")
        if not isinstance(raw_ev_ids, list) or not raw_ev_ids:
            return {
                "detection_id": det_id_safe,
                "rule_id": rule_id_safe,
                "bridge_disposition": "skipped_invalid_evidence",
                "reason": "evidence_event_ids must be a non-empty list",
                "detection_result_id": None,
                "alert_disposition": "skipped",
                "alert_id": None,
                "incident_disposition": "skipped",
                "incident_id": None,
            }

        clean_ev_ids: List[str] = []
        for raw_eid in raw_ev_ids:
            parsed_eid = parse_detection_uuid(raw_eid) if isinstance(raw_eid, str) else None
            if parsed_eid is None:
                logger.warning(
                    "Deterministic bridge rejected invalid evidence UUID on detection_id=%s rule_id=%s",
                    det_id_safe,
                    rule_id_safe,
                )
                return {
                    "detection_id": det_id_safe,
                    "rule_id": rule_id_safe,
                    "bridge_disposition": "skipped_invalid_evidence",
                    "reason": "All evidence_event_ids must be valid UUID v4 strings",
                    "detection_result_id": None,
                    "alert_disposition": "skipped",
                    "alert_id": None,
                    "incident_disposition": "skipped",
                    "incident_id": None,
                }
            if parsed_eid not in clean_ev_ids:
                clean_ev_ids.append(parsed_eid)

        try:
            ev_rows = list(
                (
                    await session.scalars(
                        select(NormalizedEvent).where(
                            NormalizedEvent.event_id.in_(clean_ev_ids)
                        )
                    )
                ).all()
            )
        except Exception as exc:
            logger.error(
                "Deterministic bridge failed loading evidence for detection_id=%s (%s)",
                det_id_safe,
                type(exc).__name__,
            )
            return {
                "detection_id": det_id_safe,
                "rule_id": rule_id_safe,
                "bridge_disposition": "failed",
                "reason": f"Evidence lookup error ({type(exc).__name__})",
                "detection_result_id": None,
                "alert_disposition": "failed",
                "alert_id": None,
                "incident_disposition": "skipped",
                "incident_id": None,
            }

        rows_by_id = {row.event_id: row for row in ev_rows if row.event_id}
        if len(rows_by_id) != len(clean_ev_ids):
            logger.warning(
                "Deterministic bridge rejected missing normalized evidence for detection_id=%s",
                det_id_safe,
            )
            return {
                "detection_id": det_id_safe,
                "rule_id": rule_id_safe,
                "bridge_disposition": "skipped_invalid_evidence",
                "reason": "Referenced evidence_event_ids missing from normalized_events",
                "detection_result_id": None,
                "alert_disposition": "skipped",
                "alert_id": None,
                "incident_disposition": "skipped",
                "incident_id": None,
            }

        evidence_tenants = {extract_record_tenant_id(row) for row in rows_by_id.values()}
        if len(evidence_tenants) > 1:
            logger.warning(
                "Deterministic bridge rejected mixed-tenant evidence on detection_id=%s",
                det_id_safe,
            )
            return {
                "detection_id": det_id_safe,
                "rule_id": rule_id_safe,
                "bridge_disposition": "skipped_tenant_conflict",
                "reason": "Evidence events span conflicting tenant boundaries",
                "detection_result_id": None,
                "alert_disposition": "skipped",
                "alert_id": None,
                "incident_disposition": "skipped",
                "incident_id": None,
            }

        resolved_tenant = next(iter(evidence_tenants))
        if tenant_scope is not None and not tenant_scope.is_global:
            if tenant_scope.is_unattributed_only and resolved_tenant is not None:
                return {
                    "detection_id": det_id_safe,
                    "rule_id": rule_id_safe,
                    "bridge_disposition": "skipped_tenant_conflict",
                    "reason": "Tenant-owned evidence skipped under unattributed scope",
                    "detection_result_id": None,
                    "alert_disposition": "skipped",
                    "alert_id": None,
                    "incident_disposition": "skipped",
                    "incident_id": None,
                }
            if (
                tenant_scope.tenant_id is not None
                and resolved_tenant != tenant_scope.tenant_id
            ):
                return {
                    "detection_id": det_id_safe,
                    "rule_id": rule_id_safe,
                    "bridge_disposition": "skipped_tenant_conflict",
                    "reason": "Evidence tenant conflicts with authorized evaluation tenant",
                    "detection_result_id": None,
                    "alert_disposition": "skipped",
                    "alert_id": None,
                    "incident_disposition": "skipped",
                    "incident_id": None,
                }

        # Deterministic chronological ordering -> anchor on latest event in burst
        ordered_rows = sorted(
            rows_by_id.values(),
            key=lambda r: (str(r.event_timestamp or ""), str(r.event_id or "")),
        )
        anchor = ordered_rows[-1]
        if not anchor.event_id:
            return {
                "detection_id": det_id_safe,
                "rule_id": rule_id_safe,
                "bridge_disposition": "skipped_invalid_evidence",
                "reason": "Anchor event missing event_id",
                "detection_result_id": None,
                "alert_disposition": "skipped",
                "alert_id": None,
                "incident_disposition": "skipped",
                "incident_id": None,
            }

        # Re-validate anchor event host consistency & normalize UTC timestamp
        try:
            anchor_host = normalize_alert_host(
                anchor.host or canonical_host,
                allow_unknown_sentinel=self._allow_unknown_sentinel,
            )
            if anchor_host != canonical_host:
                return {
                    "detection_id": det_id_safe,
                    "rule_id": rule_id_safe,
                    "bridge_disposition": "skipped_invalid_host",
                    "reason": "Anchor event host mismatches detection host",
                    "detection_result_id": None,
                    "alert_disposition": "skipped",
                    "alert_id": None,
                    "incident_disposition": "skipped",
                    "incident_id": None,
                }
            raw_ts = (
                det.get("last_observed_timestamp")
                or det.get("detection_timestamp")
                or anchor.event_timestamp
            )
            _, canonical_ts_iso, _ = parse_alert_utc_timestamp(
                raw_ts, field_name="event_timestamp"
            )
        except AlertContractValidationError as exc:
            return {
                "detection_id": det_id_safe,
                "rule_id": rule_id_safe,
                "bridge_disposition": "skipped_invalid_input",
                "reason": sanitize_log_text(str(exc), max_length=160),
                "detection_result_id": None,
                "alert_disposition": "skipped",
                "alert_id": None,
                "incident_disposition": "skipped",
                "incident_id": None,
            }

        if not check_record_matches_scope(anchor, tenant_scope):
            return {
                "detection_id": det_id_safe,
                "rule_id": rule_id_safe,
                "bridge_disposition": "skipped_tenant_conflict",
                "reason": "Anchor evidence outside tenant scope",
                "detection_result_id": None,
                "alert_disposition": "skipped",
                "alert_id": None,
                "incident_disposition": "skipped",
                "incident_id": None,
            }

        mitre_tactics, mitre_techniques = _resolve_verified_mitre_context(
            rule_def.definition.rule_id
        )
        now_utc = datetime.now(timezone.utc)
        det_result_seed = "|".join(
            [
                "det-bridge",
                det_id_safe,
                rule_def.definition.rule_id,
                anchor.event_id,
                resolved_tenant or "",
            ]
        )
        detection_result_id = _deterministic_uuid_v4(det_result_seed)
        rule_title = rule_def.definition.rule_name

        source_ref = stamp_tenant_metadata(
            {
                "event_id": anchor.event_id,
                "ingestion_id": anchor.ingestion_id,
                "source_type": anchor.source_type,
                "event_type": anchor.event_type or "unknown",
                "host": canonical_host,
                "timestamp": canonical_ts_iso,
                "user": det.get("user_name") or anchor.user_name,
                "source_ip": det.get("source_ip") or anchor.source_ip,
                "destination_ip": det.get("destination_ip") or anchor.destination_ip,
                "destination_port": det.get("destination_port") or anchor.destination_port,
            },
            resolved_tenant,
        )
        rule_meta = stamp_tenant_metadata(
            {
                "rule_id": rule_def.definition.rule_id,
                "title": rule_title,
                "source_detection_id": det_id_safe,
                "bridge_source": "deterministic_detection_bridge",
                "rule_type": rule_def.definition.rule_type.value,
                "threshold": int(rule_def.definition.threshold or 1),
                "matched_event_count": int(det["matched_event_count"]),
                "dedup_key": det.get("dedup_key"),
            },
            resolved_tenant,
        )
        explanation_data = {
            "source_detection_id": det_id_safe,
            "matched_event_count": int(det["matched_event_count"]),
            "evidence_event_count": len(clean_ev_ids),
            "first_observed_timestamp": det.get("first_observed_timestamp"),
            "last_observed_timestamp": det.get("last_observed_timestamp"),
            "confidence_basis": confidence_basis,
        }
        indicators = _collect_safe_indicators(det)
        evidence_items = _collect_sanitized_evidence(det, anchor)

        record = DetectionResultRecord(
            detection_id=detection_result_id,
            normalized_event_row_id=anchor.id,
            source_event_id=anchor.event_id,
            ingestion_id=anchor.ingestion_id,
            source_event_ref=source_ref,
            event_timestamp=canonical_ts_iso,
            detector_type=DetectorTypeEnum.CORRELATION.value,
            detector_id=rule_def.definition.rule_id,
            detector_version=BRIDGE_DETECTOR_VERSION,
            severity=int(det["severity"]),
            confidence=confidence,
            raw_score=float(det["matched_event_count"]),
            matched_indicators=indicators,
            evidence=evidence_items,
            mitre_tactics=mitre_tactics,
            mitre_techniques=mitre_techniques,
            explanation=sanitize_log_text(
                str(det.get("matched_condition_summary") or rule_title),
                max_length=1000,
            ),
            explanation_data=sanitize_detection_json_field(
                explanation_data,
                field_name="explanation_data",
                max_bytes=16_384,
                allow_none=False,
                expect_type=dict,
            ),
            rule_metadata=rule_meta,
            feature_snapshot=None,
            tenant_id=resolved_tenant,
            created_at=now_utc,
        )

        # Anchor snapshot captured before persistence commits/rollbacks expire `anchor`.
        anchor_norm_id = anchor.id
        anchor_event_id = anchor.event_id
        anchor_ingestion_id = anchor.ingestion_id
        anchor_source_type = anchor.source_type
        anchor_event_type = anchor.event_type
        anchor_host = anchor.host
        anchor_user = anchor.user_name
        anchor_src_ip = anchor.source_ip
        anchor_dst_ip = anchor.destination_ip
        anchor_dst_port = anchor.destination_port
        anchor_ts = anchor.event_timestamp
        anchor_meta = dict(anchor.event_metadata or {})
        anchor_meta = stamp_tenant_metadata(anchor_meta, resolved_tenant)

        class _DetachedAnchor:
            id = anchor_norm_id
            event_id = anchor_event_id
            ingestion_id = anchor_ingestion_id
            source_type = anchor_source_type
            event_type = anchor_event_type
            host = anchor_host
            user_name = anchor_user
            source_ip = anchor_src_ip
            destination_ip = anchor_dst_ip
            destination_port = anchor_dst_port
            event_timestamp = anchor_ts
            event_metadata = anchor_meta

        try:
            persisted, res_disp = await persist_detection_result(session, record)
        except (DetectionResultPersistenceError, DetectionResultValidationError) as exc:
            logger.error(
                "Deterministic bridge failed persisting DetectionResult for detection_id=%s rule_id=%s (%s)",
                det_id_safe,
                rule_id_safe,
                type(exc).__name__,
            )
            return {
                "detection_id": det_id_safe,
                "rule_id": rule_id_safe,
                "bridge_disposition": "failed",
                "reason": f"DetectionResult persistence failed ({type(exc).__name__})",
                "detection_result_id": None,
                "alert_disposition": "failed",
                "alert_id": None,
                "incident_disposition": "skipped",
                "incident_id": None,
            }
        except Exception as exc:
            logger.error(
                "Deterministic bridge unexpected error persisting DetectionResult for detection_id=%s (%s)",
                det_id_safe,
                type(exc).__name__,
            )
            return {
                "detection_id": det_id_safe,
                "rule_id": rule_id_safe,
                "bridge_disposition": "failed",
                "reason": f"Bridge error ({type(exc).__name__})",
                "detection_result_id": None,
                "alert_disposition": "failed",
                "alert_id": None,
                "incident_disposition": "skipped",
                "incident_id": None,
            }

        persisted_det_id = persisted.detection_id
        try:
            orch_summary = await self._alert_orchestrator.orchestrate_detection_results(
                session,
                [persisted],
                _DetachedAnchor(),  # type: ignore[arg-type]
            )
        except Exception as exc:
            logger.error(
                "Deterministic bridge alert orchestration error for detection_id=%s det_result_id=%s (%s); DetectionRecord preserved.",
                det_id_safe,
                persisted_det_id,
                type(exc).__name__,
            )
            return {
                "detection_id": det_id_safe,
                "rule_id": rule_id_safe,
                "bridge_disposition": f"persisted_result_{res_disp}_orch_failed",
                "detection_result_id": persisted_det_id,
                "alert_disposition": "failed",
                "alert_id": None,
                "incident_disposition": "skipped",
                "incident_id": None,
                "error_type": type(exc).__name__,
            }

        item = (orch_summary.get("items") or [{}])[0]
        alert_disp = str(item.get("alert_disposition") or "skipped")
        inc_disp = str(item.get("incident_disposition") or "skipped")
        logger.info(
            "Deterministic bridge orchestrated detection_id=%s rule_id=%s tenant_id=%s det_result_id=%s alert=%s:%s incident=%s:%s",
            det_id_safe,
            rule_id_safe,
            resolved_tenant or "none",
            persisted_det_id,
            alert_disp,
            item.get("alert_id"),
            inc_disp,
            item.get("incident_id"),
        )
        return {
            "detection_id": det_id_safe,
            "rule_id": rule_id_safe,
            "tenant_id": resolved_tenant,
            "bridge_disposition": f"detection_result_{res_disp}",
            "detection_result_id": persisted_det_id,
            "alert_disposition": alert_disp,
            "alert_id": item.get("alert_id"),
            "incident_disposition": inc_disp,
            "incident_id": item.get("incident_id"),
        }

    async def bridge_upserted_detections(
        self,
        session: AsyncSession,
        upserted: Sequence[Tuple[Dict[str, Any], str]],
        *,
        tenant_scope: Optional[TenantScope] = None,
    ) -> Dict[str, Any]:
        """Bridge a sequence of `(detection_snapshot, disposition)` outcomes."""
        summary: Dict[str, Any] = {
            "enabled": True,
            "processed_detections": 0,
            "detection_results_created": 0,
            "detection_results_deduplicated": 0,
            "alerts_created": 0,
            "alerts_deduplicated": 0,
            "alerts_replayed": 0,
            "alerts_skipped": 0,
            "alerts_failed": 0,
            "incidents_created": 0,
            "incidents_grouped": 0,
            "incidents_replayed": 0,
            "incidents_failed": 0,
            "skipped": 0,
            "errors": 0,
            "items": [],
        }
        items: List[Dict[str, Any]] = summary["items"]

        for snap, disposition in upserted:
            res = await self.bridge_detection_snapshot(
                session,
                snap,
                disposition=disposition,
                tenant_scope=tenant_scope,
            )
            items.append(res)
            b_disp = res.get("bridge_disposition", "")
            if b_disp.startswith("skipped"):
                summary["skipped"] += 1
                continue
            summary["processed_detections"] += 1
            if b_disp == "detection_result_created":
                summary["detection_results_created"] += 1
            elif b_disp == "detection_result_deduplicated":
                summary["detection_results_deduplicated"] += 1
            elif b_disp == "failed" or "orch_failed" in b_disp:
                summary["errors"] += 1

            a_disp = res.get("alert_disposition")
            if a_disp == "created":
                summary["alerts_created"] += 1
            elif a_disp == "deduplicated":
                summary["alerts_deduplicated"] += 1
            elif a_disp == "replayed":
                summary["alerts_replayed"] += 1
            elif a_disp == "failed":
                summary["alerts_failed"] += 1
            elif a_disp == "skipped" or (isinstance(a_disp, str) and a_disp.startswith("skipped")):
                summary["alerts_skipped"] += 1

            i_disp = res.get("incident_disposition")
            if i_disp == "created":
                summary["incidents_created"] += 1
            elif i_disp == "grouped":
                summary["incidents_grouped"] += 1
            elif i_disp == "replayed":
                summary["incidents_replayed"] += 1
            elif i_disp == "failed":
                summary["incidents_failed"] += 1

        return summary


def build_deterministic_detection_bridge_from_settings(
    cfg_obj: Optional[Any] = None,
    *,
    registry: Optional[RuleRegistry] = None,
) -> Optional[DeterministicDetectionBridge]:
    """
    Build `DeterministicDetectionBridge` only when `DETERMINISTIC_ALERT_BRIDGE_ENABLED=True`.
    Remains `None` when disabled by default, independent of `SIGMA_DETECTION_ENABLED` and
    `WEEK7_ALERT_ORCHESTRATION_ENABLED`.
    """
    from app.detection.sigma_factory import _build_alert_orchestrator_from_settings

    effective_cfg = cfg_obj if cfg_obj is not None else settings
    if not bool(getattr(effective_cfg, "DETERMINISTIC_ALERT_BRIDGE_ENABLED", False)):
        return None
    orchestrator = _build_alert_orchestrator_from_settings(effective_cfg)
    allow_sentinel = bool(
        getattr(effective_cfg, "ALERT_ALLOW_UNKNOWN_HOST_SENTINEL", False)
    )
    return DeterministicDetectionBridge(
        alert_orchestrator=orchestrator,
        registry=registry,
        allow_unknown_sentinel=allow_sentinel,
    )
