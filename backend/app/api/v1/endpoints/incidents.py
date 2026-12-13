"""
AutoSOC API v1 - Incidents Endpoints (Week 7 Day 45)

Exposes RBAC-protected, rate-limited endpoints:
  - `GET /api/v1/incidents` (bounded listing, filters, FTS search)
  - `GET /api/v1/incidents/{incident_id}` (grouped alerts, events, timeline, history)
"""

from __future__ import annotations

from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse
from pydantic import ValidationError
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.rbac import READ_ACCESS_ROLES, AuthenticatedPrincipal
from app.core.exceptions import reject_unknown_query_params, validation_error_response
from app.core.rate_limit import require_rate_limited_roles
from app.core.tenant import resolve_principal_tenant_scope
from app.db.session import get_db
from app.detection.contracts import parse_detection_uuid
from app.events.query_contract import (
    DEFAULT_QUERY_LIMIT,
    DEFAULT_QUERY_OFFSET,
    MAX_HOST_LENGTH,
    MAX_QUERY_LIMIT,
    MAX_QUERY_OFFSET,
    MAX_SEARCH_LENGTH,
    SortOrderEnum,
)
from app.incidents.schemas import (
    IncidentDetailResponse,
    IncidentListResponse,
    IncidentQueryParams,
    IncidentSortFieldEnum,
    IncidentStatusEnum,
)
from app.incidents.service import IncidentService

router = APIRouter()
_default_incident_service = IncidentService()
_ALLOWED_INCIDENT_QUERY_KEYS = frozenset(
    IncidentQueryParams.__annotations__.keys()
) | frozenset({"tenant_id"})
_ALLOWED_INCIDENT_DETAIL_QUERY_KEYS = frozenset({"tenant_id"})


def get_incident_service() -> IncidentService:
    """FastAPI dependency provider returning the active IncidentService."""
    return _default_incident_service


def _invalid_incident_id_response(request: Request) -> JSONResponse:
    cid = getattr(getattr(request, "state", None), "correlation_id", None)
    headers = {"X-Request-ID": cid} if isinstance(cid, str) and cid else None
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content={
            "message": "Validation error",
            "errors": [
                {
                    "field": "path -> incident_id",
                    "message": "incident_id must be a valid UUID v4",
                    "type": "uuid_parsing",
                }
            ],
        },
        headers=headers,
    )


@router.get(
    "",
    status_code=status.HTTP_200_OK,
    response_model=IncidentListResponse,
    summary="Query Grouped Security Incidents",
)
async def list_incidents(
    request: Request,
    limit: int = Query(default=DEFAULT_QUERY_LIMIT, ge=1, le=MAX_QUERY_LIMIT),
    offset: int = Query(default=DEFAULT_QUERY_OFFSET, ge=0, le=MAX_QUERY_OFFSET),
    incident_status: Optional[IncidentStatusEnum] = Query(default=None, alias="status"),
    severity: Optional[int] = Query(default=None, ge=1, le=5),
    min_severity: Optional[int] = Query(default=None, ge=1, le=5),
    rule_family: Optional[str] = Query(default=None, max_length=128),
    host: Optional[str] = Query(default=None, max_length=MAX_HOST_LENGTH),
    assigned_to: Optional[str] = Query(default=None, max_length=128),
    assigned_analyst: Optional[str] = Query(default=None, max_length=128),
    start_time: Optional[str] = Query(default=None),
    end_time: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None, max_length=MAX_SEARCH_LENGTH),
    sort_by: IncidentSortFieldEnum = Query(default=IncidentSortFieldEnum.CREATED_AT),
    sort_order: SortOrderEnum = Query(default=SortOrderEnum.DESC),
    _principal: AuthenticatedPrincipal = Depends(
        require_rate_limited_roles(*READ_ACCESS_ROLES)
    ),
    db: AsyncSession = Depends(get_db),
    incident_service: IncidentService = Depends(get_incident_service),
) -> Any:
    """Query persisted grouped Incidents with parameterized filtering and bounded pagination."""
    rejected = reject_unknown_query_params(request, _ALLOWED_INCIDENT_QUERY_KEYS)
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
        query_params = IncidentQueryParams(
            limit=limit,
            offset=offset,
            status=incident_status,
            severity=severity,
            min_severity=min_severity,
            rule_family=rule_family,
            host=host,
            assigned_to=assigned_to,
            assigned_analyst=assigned_analyst,
            start_time=start_time,
            end_time=end_time,
            search=search,
            sort_by=sort_by,
            sort_order=sort_order,
        )
    except ValidationError as exc:
        return validation_error_response(exc, prefix="query", request=request)

    return await incident_service.list_incidents(
        db, query_params, tenant_scope=tenant_scope
    )


@router.get(
    "/{incident_id}",
    status_code=status.HTTP_200_OK,
    response_model=IncidentDetailResponse,
    summary="Get Incident Detail by Incident ID",
)
async def get_incident_detail(
    request: Request,
    incident_id: str,
    _principal: AuthenticatedPrincipal = Depends(
        require_rate_limited_roles(*READ_ACCESS_ROLES)
    ),
    db: AsyncSession = Depends(get_db),
    incident_service: IncidentService = Depends(get_incident_service),
) -> Any:
    """Retrieve a grouped Incident including linked Alerts, NormalizedEvents, and history."""
    rejected = reject_unknown_query_params(request, _ALLOWED_INCIDENT_DETAIL_QUERY_KEYS)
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

    canonical_id = parse_detection_uuid(incident_id)
    if canonical_id is None:
        return _invalid_incident_id_response(request)

    detail = await incident_service.get_incident_detail(
        db, canonical_id, tenant_scope=tenant_scope
    )
    if detail is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not found")
    return detail
