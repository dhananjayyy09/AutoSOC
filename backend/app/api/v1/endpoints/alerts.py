"""
AutoSOC API v1 - Alerts Endpoints (Week 7 Day 45)

Exposes RBAC-protected, rate-limited endpoints:
  - `GET /api/v1/alerts` (filters, FTS search, pagination, `?since=` REST polling cursor)
  - `GET /api/v1/alerts/{alert_id}` (enriched detail, linked events, lifecycle history)
  - `PATCH /api/v1/alerts/{alert_id}/status` (Analyst+ RBAC, FSM validation, OCC 409)
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse
from pydantic import ValidationError
from sqlalchemy.ext.asyncio import AsyncSession

from app.alerts.schemas import (
    AlertDetailResponse,
    AlertListResponse,
    AlertQueryParams,
    AlertSortFieldEnum,
    AlertStatusEnum,
    AlertStatusUpdateRequest,
    AlertStatusUpdateResponse,
)
from app.alerts.service import AlertService
from app.auth.rbac import (
    ANALYST_OR_HIGHER_ROLES,
    READ_ACCESS_ROLES,
    AuthenticatedPrincipal,
)
from app.core.exceptions import reject_unknown_query_params, validation_error_response
from app.core.rate_limit import require_rate_limited_roles
from app.core.tenant import resolve_principal_tenant_scope
from app.db.session import get_db
from app.detection.contracts import MAX_DETECTOR_ID_LENGTH, parse_detection_uuid
from app.events.query_contract import (
    DEFAULT_QUERY_LIMIT,
    DEFAULT_QUERY_OFFSET,
    MAX_HOST_LENGTH,
    MAX_QUERY_LIMIT,
    MAX_QUERY_OFFSET,
    MAX_SEARCH_LENGTH,
    SortOrderEnum,
)

router = APIRouter()
_default_alert_service = AlertService()
_ALLOWED_ALERT_QUERY_KEYS = frozenset(AlertQueryParams.__annotations__.keys()) | frozenset(
    {"tenant_id"}
)
_ALLOWED_ALERT_DETAIL_QUERY_KEYS = frozenset({"tenant_id"})


def get_alert_service() -> AlertService:
    """FastAPI dependency provider returning the active AlertService."""
    return _default_alert_service


def _invalid_alert_id_response(request: Request) -> JSONResponse:
    cid = getattr(getattr(request, "state", None), "correlation_id", None)
    headers = {"X-Request-ID": cid} if isinstance(cid, str) and cid else None
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content={
            "message": "Validation error",
            "errors": [
                {
                    "field": "path -> alert_id",
                    "message": "alert_id must be a valid UUID v4",
                    "type": "uuid_parsing",
                }
            ],
        },
        headers=headers,
    )


@router.get(
    "",
    status_code=status.HTTP_200_OK,
    response_model=AlertListResponse,
    summary="Query Alerts & Incremental REST Polling Feed",
)
async def list_alerts(
    request: Request,
    limit: int = Query(default=DEFAULT_QUERY_LIMIT, ge=1, le=MAX_QUERY_LIMIT),
    offset: int = Query(default=DEFAULT_QUERY_OFFSET, ge=0, le=MAX_QUERY_OFFSET),
    alert_status: Optional[AlertStatusEnum] = Query(default=None, alias="status"),
    severity: Optional[int] = Query(default=None, ge=1, le=5),
    min_severity: Optional[int] = Query(default=None, ge=1, le=5),
    detector_id: Optional[str] = Query(default=None, max_length=MAX_DETECTOR_ID_LENGTH),
    rule_id: Optional[str] = Query(default=None, max_length=MAX_DETECTOR_ID_LENGTH),
    rule_family: Optional[str] = Query(default=None, max_length=128),
    host: Optional[str] = Query(default=None, max_length=MAX_HOST_LENGTH),
    incident_id: Optional[str] = Query(default=None, max_length=64),
    assigned_to: Optional[str] = Query(default=None, max_length=128),
    since: Optional[str] = Query(
        default=None,
        description="Incremental lower-bound UTC cursor for authenticated REST polling (`updated_at >= since`)",
    ),
    start_time: Optional[str] = Query(default=None),
    end_time: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None, max_length=MAX_SEARCH_LENGTH),
    sort_by: AlertSortFieldEnum = Query(default=AlertSortFieldEnum.CREATED_AT),
    sort_order: SortOrderEnum = Query(default=SortOrderEnum.DESC),
    _principal: AuthenticatedPrincipal = Depends(
        require_rate_limited_roles(*READ_ACCESS_ROLES)
    ),
    db: AsyncSession = Depends(get_db),
    alert_service: AlertService = Depends(get_alert_service),
) -> Any:
    """
    Query persisted alerts with bounded pagination, parameterized filters, and
    deterministic `(updated_at ASC, alert_id ASC)` ordering when `?since=` is active.
    """
    rejected = reject_unknown_query_params(request, _ALLOWED_ALERT_QUERY_KEYS)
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

    try:
        query_params = AlertQueryParams(
            limit=limit,
            offset=offset,
            status=alert_status,
            severity=severity,
            min_severity=min_severity,
            detector_id=detector_id,
            rule_id=rule_id,
            rule_family=rule_family,
            host=host,
            incident_id=incident_id,
            assigned_to=assigned_to,
            since=since,
            start_time=start_time,
            end_time=end_time,
            search=search,
            sort_by=sort_by,
            sort_order=sort_order,
        )
    except ValidationError as exc:
        return validation_error_response(exc, prefix="query", request=request)

    return await alert_service.list_alerts(
        db, query_params, tenant_scope=tenant_scope
    )


@router.get(
    "/{alert_id}",
    status_code=status.HTTP_200_OK,
    response_model=AlertDetailResponse,
    summary="Get Alert Detail by Alert ID",
)
async def get_alert_detail(
    request: Request,
    alert_id: str,
    _principal: AuthenticatedPrincipal = Depends(
        require_rate_limited_roles(*READ_ACCESS_ROLES)
    ),
    db: AsyncSession = Depends(get_db),
    alert_service: AlertService = Depends(get_alert_service),
) -> Any:
    """Retrieve a single deduplicated Alert with linked normalized events and transition history."""
    rejected = reject_unknown_query_params(request, _ALLOWED_ALERT_DETAIL_QUERY_KEYS)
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

    canonical_id = parse_detection_uuid(alert_id)
    if canonical_id is None:
        return _invalid_alert_id_response(request)

    detail = await alert_service.get_alert_detail(
        db, canonical_id, tenant_scope=tenant_scope
    )
    if detail is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not found")
    return detail


@router.patch(
    "/{alert_id}/status",
    status_code=status.HTTP_200_OK,
    response_model=AlertStatusUpdateResponse,
    summary="Transition Alert Lifecycle Status",
)
async def update_alert_lifecycle_status(
    request: Request,
    alert_id: str,
    payload: Any = Body(...),
    principal: AuthenticatedPrincipal = Depends(
        require_rate_limited_roles(*ANALYST_OR_HIGHER_ROLES)
    ),
    db: AsyncSession = Depends(get_db),
    alert_service: AlertService = Depends(get_alert_service),
) -> Any:
    """
    Atomically transition an Alert's status (`Analyst` role or higher required),
    enforcing canonical state transitions (`open -> acknowledged -> closed|false_positive`),
    optimistic concurrency checks, and append-only audit logging.
    """
    rejected = reject_unknown_query_params(request, _ALLOWED_ALERT_DETAIL_QUERY_KEYS)
    if rejected is not None:
        return rejected

    tenant_scope, tenant_err = resolve_principal_tenant_scope(
        request, principal, allow_anonymous=False
    )
    if tenant_err is not None:
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={"message": "Validation error", "errors": [tenant_err]},
        )

    canonical_id = parse_detection_uuid(alert_id)
    if canonical_id is None:
        return _invalid_alert_id_response(request)

    if not isinstance(payload, dict):
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={
                "message": "Validation error",
                "errors": [
                    {
                        "field": "body",
                        "message": "Input should be a valid dictionary",
                        "type": "dict_type",
                    }
                ],
            },
        )

    try:
        update_req = AlertStatusUpdateRequest(**payload)
    except ValidationError as exc:
        return validation_error_response(exc, prefix="body", request=request)

    cid = getattr(getattr(request, "state", None), "correlation_id", None)
    updated = await alert_service.update_status(
        db,
        canonical_id,
        update_req,
        actor=principal.username,
        correlation_id=cid if isinstance(cid, str) else None,
        tenant_scope=tenant_scope,
    )
    if updated is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not found")
    return updated
