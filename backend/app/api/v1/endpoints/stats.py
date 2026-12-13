"""
AutoSOC API v1 - Pipeline Telemetry Statistics Endpoint (Week 7 Day 45)

Exposes `GET /api/v1/stats/pipeline` returning strictly aggregated operational
counts across ingestion, normalization, detection results, alerts, and incidents
without exposing raw payloads, secrets, or internal traces.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict

from fastapi import APIRouter, Depends, Request, status
from fastapi.responses import JSONResponse
from sqlalchemy import exists, func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.alerts.models import AlertRecord
from app.alerts.repository import AlertPersistenceError
from app.alerts.schemas import AlertStatusEnum, PipelineStatsResponse
from app.auth.rbac import READ_ACCESS_ROLES, AuthenticatedPrincipal
from app.core.config import settings
from app.core.exceptions import reject_unknown_query_params
from app.core.rate_limit import require_rate_limited_roles
from app.core.tenant import (
    TENANT_METADATA_KEY,
    build_json_tenant_filter,
    resolve_principal_tenant_scope,
)
from app.db.session import get_db
from app.detection.models import DetectionResultRecord
from app.events.models import NormalizedEvent, RawEventEnvelope
from app.events.schemas import NormalizationStatusEnum
from app.incidents.models import IncidentRecord
from app.incidents.schemas import IncidentStatusEnum

router = APIRouter()
_ALLOWED_STATS_QUERY_KEYS = frozenset({"tenant_id"})


@router.get(
    "/pipeline",
    status_code=status.HTTP_200_OK,
    response_model=PipelineStatsResponse,
    summary="Get Telemetry & Alerting Pipeline Statistics",
)
async def get_pipeline_stats(
    request: Request,
    _principal: AuthenticatedPrincipal = Depends(
        require_rate_limited_roles(*READ_ACCESS_ROLES)
    ),
    db: AsyncSession = Depends(get_db),
) -> Any:
    """Return bounded, tenant-scoped pipeline counts across Phase 2/3 storage tables."""
    rejected = reject_unknown_query_params(request, _ALLOWED_STATS_QUERY_KEYS)
    if rejected is not None:
        return rejected

    tenant_scope, tenant_err = resolve_principal_tenant_scope(
        request, _principal, allow_anonymous=False
    )
    if tenant_err is not None:
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={"message": "Validation error", "errors": [tenant_err]},
        )

    assert tenant_scope is not None
    is_scoped = not tenant_scope.is_global
    norm_tenant_pred = (
        build_json_tenant_filter(NormalizedEvent.event_metadata, tenant_scope)
        if is_scoped
        else None
    )
    alert_tenant_pred = (
        build_json_tenant_filter(AlertRecord.alert_metadata, tenant_scope)
        if is_scoped
        else None
    )

    try:
        raw_stmt = select(func.count(RawEventEnvelope.id))
        norm_stmt = select(func.count(NormalizedEvent.id))
        failed_norm_stmt = select(func.count(NormalizedEvent.id)).where(
            NormalizedEvent.normalization_status == NormalizationStatusEnum.FAILED.value
        )
        det_res_stmt = select(func.count(DetectionResultRecord.id))
        alert_status_stmt = select(AlertRecord.status, func.count(AlertRecord.id))
        alert_sev_stmt = select(AlertRecord.severity, func.count(AlertRecord.id))
        inc_status_stmt = select(IncidentRecord.status, func.count(IncidentRecord.id))

        if is_scoped and norm_tenant_pred is not None and alert_tenant_pred is not None:
            raw_stmt = raw_stmt.where(
                exists(
                    select(NormalizedEvent.id).where(
                        NormalizedEvent.raw_envelope_id == RawEventEnvelope.id,
                        norm_tenant_pred,
                    )
                )
            )
            norm_stmt = norm_stmt.where(norm_tenant_pred)
            failed_norm_stmt = failed_norm_stmt.where(norm_tenant_pred)
            det_res_stmt = det_res_stmt.where(
                exists(
                    select(NormalizedEvent.id).where(
                        NormalizedEvent.id == DetectionResultRecord.normalized_event_row_id,
                        norm_tenant_pred,
                    )
                )
            )
            alert_status_stmt = alert_status_stmt.where(alert_tenant_pred)
            alert_sev_stmt = alert_sev_stmt.where(alert_tenant_pred)
            inc_status_stmt = inc_status_stmt.where(
                exists(
                    select(AlertRecord.id).where(
                        AlertRecord.incident_id == IncidentRecord.incident_id,
                        alert_tenant_pred,
                    )
                )
            )

        raw_total = int((await db.scalar(raw_stmt)) or 0)
        norm_total = int((await db.scalar(norm_stmt)) or 0)
        failed_norm_total = int((await db.scalar(failed_norm_stmt)) or 0)
        det_results_total = int((await db.scalar(det_res_stmt)) or 0)

        alert_status_rows = (
            await db.execute(alert_status_stmt.group_by(AlertRecord.status))
        ).all()
        alerts_by_status: Dict[str, int] = {
            str(row[0]): int(row[1]) for row in alert_status_rows
        }
        alerts_total = sum(alerts_by_status.values())
        open_alerts_total = int(
            alerts_by_status.get(AlertStatusEnum.OPEN.value, 0)
        )

        alert_sev_rows = (
            await db.execute(alert_sev_stmt.group_by(AlertRecord.severity))
        ).all()
        alerts_by_severity: Dict[str, int] = {
            str(row[0]): int(row[1]) for row in alert_sev_rows
        }

        inc_status_rows = (
            await db.execute(inc_status_stmt.group_by(IncidentRecord.status))
        ).all()
        incidents_by_status: Dict[str, int] = {
            str(row[0]): int(row[1]) for row in inc_status_rows
        }
        incidents_total = sum(incidents_by_status.values())
        open_incidents_total = int(
            incidents_by_status.get(IncidentStatusEnum.NEW.value, 0)
            + incidents_by_status.get(IncidentStatusEnum.INVESTIGATING.value, 0)
        )
    except SQLAlchemyError as exc:
        raise AlertPersistenceError("Failed to compute pipeline statistics") from exc

    generated_iso = (
        datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    )
    return PipelineStatsResponse(
        raw_events_total=raw_total,
        normalized_events_total=norm_total,
        failed_normalizations_total=failed_norm_total,
        detection_results_total=det_results_total,
        alerts_total=alerts_total,
        open_alerts_total=open_alerts_total,
        alerts_by_status=alerts_by_status,
        alerts_by_severity=alerts_by_severity,
        incidents_total=incidents_total,
        open_incidents_total=open_incidents_total,
        incidents_by_status=incidents_by_status,
        dedup_window_seconds=settings.ALERT_DEDUP_WINDOW_SECONDS,
        sigma_enabled=bool(settings.SIGMA_DETECTION_ENABLED),
        tenant_id=tenant_scope.tenant_id,
        generated_at=generated_iso,
    )
