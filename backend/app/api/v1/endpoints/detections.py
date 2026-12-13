"""
AutoSOC API v1 - Deterministic Detection Rules, Evaluation, and Retrieval Endpoints

Exposes endpoints for:
  - Discovering registered deterministic detection rules (`GET /api/v1/detections/rules`)
  - Discovering sanitized read-only Sigma rule catalog (`GET /api/v1/detections/rules/sigma`)
  - Inspecting read-only Sigma operational status (`GET /api/v1/detections/rules/sigma/status`)
  - Querying and paginating persisted detection results (`GET /api/v1/detections/results`)
  - Retrieving single detection result details by ID (`GET /api/v1/detections/results/{detection_id}`)
  - Evaluating eligible normalized security events (`POST /api/v1/detections/evaluate`)
  - Querying and paginating persisted detections (`GET /api/v1/detections`)
  - Retrieving single detection details by ID (`GET /api/v1/detections/{detection_id}`)
  - Transitioning detection lifecycle status (`PATCH /api/v1/detections/{detection_id}/status`)
  - Retrieving lifecycle transition history (`GET /api/v1/detections/{detection_id}/history`)
"""

import inspect
from typing import Any, Dict, Optional

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse
from pydantic import ValidationError
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.rbac import AuthenticatedPrincipal, get_event_auth_enforced
from app.core.exceptions import reject_unknown_query_params, validation_error_response
from app.core.rate_limit import (
    require_optional_detection_read_principal,
    require_optional_detection_write_principal,
)
from app.core.tenant import resolve_principal_tenant_scope
from app.db.session import get_db
from app.detection.contracts import (
    DetectionEvaluationRequest,
    DetectionEvaluationResponse,
    DetectionLifecycleHistoryListResponse,
    DetectionLifecycleHistoryQueryParams,
    DetectionListResponse,
    DetectionQueryParams,
    DetectionResponse,
    DetectionResultListResponse,
    DetectionResultQueryParams,
    DetectionResultSortField,
    DetectionRuleListResponse,
    DetectionSortField,
    DetectionStatusEnum,
    DetectionStatusUpdateRequest,
    DetectionStatusUpdateResponse,
    MAX_DETECTOR_ID_LENGTH,
    MAX_RULE_ID_LENGTH,
    MAX_SIGMA_FILTER_TOKEN_LENGTH,
    SigmaEngineStatusResponse,
    SigmaRuleCatalogListResponse,
    SigmaRuleCatalogQueryParams,
    SigmaRuleLevelEnum,
    parse_detection_uuid,
)
from app.detection.result_service import (
    get_detection_result_detail,
    list_detection_results_page,
)
from app.detection.schemas import DetectionResult, DetectorTypeEnum
from app.detection.service import DetectionService
from app.detection.sigma_catalog import SigmaCatalogService
from app.events.query_contract import (
    DEFAULT_QUERY_LIMIT,
    DEFAULT_QUERY_OFFSET,
    MAX_QUERY_LIMIT,
    MAX_QUERY_OFFSET,
    SortOrderEnum,
)

router = APIRouter()
_default_detection_service = DetectionService()
_default_sigma_catalog_service = SigmaCatalogService()
_ALLOWED_RULES_QUERY_KEYS = frozenset({"enabled_only"})
_ALLOWED_SIGMA_CATALOG_QUERY_KEYS = frozenset(
    SigmaRuleCatalogQueryParams.__annotations__.keys()
)
_ALLOWED_DETECTION_RESULTS_QUERY_KEYS = frozenset(
    DetectionResultQueryParams.__annotations__.keys()
) | frozenset({"tenant_id"})
_ALLOWED_DETECTION_QUERY_KEYS = frozenset(
    DetectionQueryParams.__annotations__.keys()
) | frozenset({"tenant_id"})
_ALLOWED_HISTORY_QUERY_KEYS = frozenset(
    DetectionLifecycleHistoryQueryParams.__annotations__.keys()
) | frozenset({"tenant_id"})
_ALLOWED_DETAIL_TENANT_QUERY_KEYS = frozenset({"tenant_id"})


def _invalid_detection_id_response() -> JSONResponse:
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content={
            "message": "Validation error",
            "errors": [
                {
                    "field": "path -> detection_id",
                    "message": "detection_id must be a valid UUID v4",
                    "type": "uuid_parsing",
                }
            ],
        },
    )


def get_detection_service() -> DetectionService:
    """FastAPI dependency provider returning the active DetectionService."""
    return _default_detection_service


def get_sigma_catalog_service() -> SigmaCatalogService:
    """FastAPI dependency provider returning the read-only SigmaCatalogService."""
    return _default_sigma_catalog_service


def _validation_error_response(exc: ValidationError, *, prefix: str) -> JSONResponse:
    return validation_error_response(exc, prefix=prefix)


@router.get(
    "/rules",
    status_code=status.HTTP_200_OK,
    response_model=DetectionRuleListResponse,
    summary="List Registered Deterministic Detection Rules",
)
async def list_detection_rules(
    request: Request,
    enabled_only: bool = Query(
        default=False,
        description="Return only enabled deterministic detection rules",
    ),
    detection_service: DetectionService = Depends(get_detection_service),
) -> Any:
    """Return metadata for registered deterministic detection rules."""
    rejected = reject_unknown_query_params(request, _ALLOWED_RULES_QUERY_KEYS)
    if rejected is not None:
        return rejected
    return detection_service.list_rules(enabled_only=enabled_only)


@router.get(
    "/rules/sigma",
    status_code=status.HTTP_200_OK,
    response_model=SigmaRuleCatalogListResponse,
    summary="List Sanitized Read-Only Sigma Rule Catalog",
)
async def list_sigma_rules(
    request: Request,
    level: Optional[SigmaRuleLevelEnum] = Query(
        default=None,
        description="Filter by Sigma severity level (informational, low, medium, high, critical)",
    ),
    rule_status: Optional[str] = Query(
        default=None,
        alias="status",
        max_length=MAX_SIGMA_FILTER_TOKEN_LENGTH,
        description="Filter by Sigma rule status (e.g., experimental, stable)",
    ),
    product: Optional[str] = Query(
        default=None,
        max_length=MAX_SIGMA_FILTER_TOKEN_LENGTH,
        description="Filter by Sigma logsource product (e.g., windows, linux, zeek, suricata)",
    ),
    category: Optional[str] = Query(
        default=None,
        max_length=MAX_SIGMA_FILTER_TOKEN_LENGTH,
        description="Filter by Sigma logsource category (e.g., process_creation, dns)",
    ),
    service: Optional[str] = Query(
        default=None,
        max_length=MAX_SIGMA_FILTER_TOKEN_LENGTH,
        description="Filter by Sigma logsource service (e.g., sysmon, http, sudo)",
    ),
    limit: int = Query(
        default=DEFAULT_QUERY_LIMIT,
        ge=1,
        le=MAX_QUERY_LIMIT,
        description="Maximum number of Sigma rule entries to return per page (1-100)",
    ),
    offset: int = Query(
        default=DEFAULT_QUERY_OFFSET,
        ge=0,
        le=MAX_QUERY_OFFSET,
        description="Number of matching Sigma rule entries to skip (0-10000)",
    ),
    sigma_catalog_service: SigmaCatalogService = Depends(get_sigma_catalog_service),
) -> Any:
    """Return sanitized, read-only metadata for loaded Sigma rules without triggering runtime detection."""
    rejected = reject_unknown_query_params(request, _ALLOWED_SIGMA_CATALOG_QUERY_KEYS)
    if rejected is not None:
        return rejected

    try:
        query_params = SigmaRuleCatalogQueryParams(
            level=level,
            status=rule_status,
            product=product,
            category=category,
            service=service,
            limit=limit,
            offset=offset,
        )
    except ValidationError as exc:
        return _validation_error_response(exc, prefix="query")

    return sigma_catalog_service.list_rules(query_params)


@router.get(
    "/rules/sigma/status",
    status_code=status.HTTP_200_OK,
    response_model=SigmaEngineStatusResponse,
    summary="Get Read-Only Sigma Engine Operational Status",
)
async def get_sigma_engine_status(
    request: Request,
    sigma_catalog_service: SigmaCatalogService = Depends(get_sigma_catalog_service),
) -> Any:
    """
    Return safe operational diagnostics for the Sigma detection subsystem without
    activating runtime ingestion hooks or exposing paths/secrets.
    """
    rejected = reject_unknown_query_params(request, frozenset())
    if rejected is not None:
        return rejected
    if "app" in inspect.signature(sigma_catalog_service.get_status).parameters:
        return sigma_catalog_service.get_status(app=request.app)
    return sigma_catalog_service.get_status()


@router.get(
    "/results",
    status_code=status.HTTP_200_OK,
    response_model=DetectionResultListResponse,
    summary="Query and Paginate Per-Event Detection Results",
)
async def list_detection_results(
    request: Request,
    limit: int = Query(
        default=DEFAULT_QUERY_LIMIT,
        ge=1,
        le=MAX_QUERY_LIMIT,
        description="Maximum number of detection results to return per page (1-100)",
    ),
    offset: int = Query(
        default=DEFAULT_QUERY_OFFSET,
        ge=0,
        le=MAX_QUERY_OFFSET,
        description="Number of matching detection results to skip (0-10000)",
    ),
    source_event_id: Optional[str] = Query(
        default=None,
        max_length=64,
        description="Filter by source NormalizedSecurityEvent UUID v4",
    ),
    detector_id: Optional[str] = Query(
        default=None,
        max_length=MAX_DETECTOR_ID_LENGTH,
        description="Filter by detector_id (up to 128 chars; distinct from legacy rule_id)",
    ),
    detector_type: Optional[DetectorTypeEnum] = Query(
        default=None,
        description="Filter by detector_type (rule_sigma, ml_classification, ml_anomaly, correlation, threat_intel)",
    ),
    severity: Optional[int] = Query(
        default=None,
        ge=1,
        le=5,
        description="Filter by exact severity level (1-5)",
    ),
    min_severity: Optional[int] = Query(
        default=None,
        ge=1,
        le=5,
        description="Filter by minimum severity level (1-5)",
    ),
    start_time: Optional[str] = Query(
        default=None,
        description="Filter event_timestamp >= start_time (ISO 8601 with timezone)",
    ),
    end_time: Optional[str] = Query(
        default=None,
        description="Filter event_timestamp <= end_time (ISO 8601 with timezone)",
    ),
    sort_by: DetectionResultSortField = Query(
        default=DetectionResultSortField.CREATED_AT,
        description="Allowlisted column to sort detection results by",
    ),
    sort_order: SortOrderEnum = Query(
        default=SortOrderEnum.DESC,
        description="Sort direction (asc or desc)",
    ),
    _principal: Optional[AuthenticatedPrincipal] = Depends(
        require_optional_detection_read_principal
    ),
    auth_enforced: bool = Depends(get_event_auth_enforced),
    db: AsyncSession = Depends(get_db),
) -> Any:
    """
    Query persisted per-event detection results (`detection_results`) with strict
    parameter allowlisting, deterministic ordering, bounded pagination, and safe DTO serialization.
    """
    rejected = reject_unknown_query_params(
        request, _ALLOWED_DETECTION_RESULTS_QUERY_KEYS
    )
    if rejected is not None:
        return rejected

    tenant_scope, tenant_err = resolve_principal_tenant_scope(
        request,
        _principal,
        allow_anonymous=not bool(auth_enforced),
    )
    if tenant_err is not None:
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={"message": "Validation error", "errors": [tenant_err]},
        )

    try:
        query_params = DetectionResultQueryParams(
            limit=limit,
            offset=offset,
            source_event_id=source_event_id,
            detector_id=detector_id,
            detector_type=detector_type,
            severity=severity,
            min_severity=min_severity,
            start_time=start_time,
            end_time=end_time,
            sort_by=sort_by,
            sort_order=sort_order,
        )
    except ValidationError as exc:
        return _validation_error_response(exc, prefix="query")

    return await list_detection_results_page(
        db, query_params, tenant_scope=tenant_scope
    )


@router.get(
    "/results/{detection_id}",
    status_code=status.HTTP_200_OK,
    response_model=DetectionResult,
    summary="Get Per-Event Detection Result by Detection ID",
)
async def get_detection_result(
    request: Request,
    detection_id: str,
    _principal: Optional[AuthenticatedPrincipal] = Depends(
        require_optional_detection_read_principal
    ),
    auth_enforced: bool = Depends(get_event_auth_enforced),
    db: AsyncSession = Depends(get_db),
) -> Any:
    """Retrieve a single persisted per-event detection result by its UUID v4 detection_id."""
    canonical_id = parse_detection_uuid(detection_id)
    if canonical_id is None:
        return _invalid_detection_id_response()

    rejected = reject_unknown_query_params(request, _ALLOWED_DETAIL_TENANT_QUERY_KEYS)
    if rejected is not None:
        return rejected

    tenant_scope, tenant_err = resolve_principal_tenant_scope(
        request,
        _principal,
        allow_anonymous=not bool(auth_enforced),
    )
    if tenant_err is not None:
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={"message": "Validation error", "errors": [tenant_err]},
        )

    found = await get_detection_result_detail(
        db, canonical_id, tenant_scope=tenant_scope
    )
    if found is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not found")
    return found


@router.post(
    "/evaluate",
    status_code=status.HTTP_200_OK,
    response_model=DetectionEvaluationResponse,
    summary="Evaluate Stored Normalized Events Against Deterministic Rules",
)
async def evaluate_normalized_events(
    request: Request,
    payload: Optional[Dict[str, Any]] = Body(default=None),
    _principal: Optional[AuthenticatedPrincipal] = Depends(
        require_optional_detection_write_principal
    ),
    auth_enforced: bool = Depends(get_event_auth_enforced),
    db: AsyncSession = Depends(get_db),
    detection_service: DetectionService = Depends(get_detection_service),
) -> Any:
    """
    Evaluate eligible normalized security events against enabled deterministic rules
    and persist deduplicated detection findings.
    """
    rejected = reject_unknown_query_params(request, _ALLOWED_DETAIL_TENANT_QUERY_KEYS)
    if rejected is not None:
        return rejected
    if payload is not None and not isinstance(payload, dict):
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
        eval_req = DetectionEvaluationRequest(**(payload or {}))
    except ValidationError as exc:
        return _validation_error_response(exc, prefix="body")

    tenant_scope, tenant_err = resolve_principal_tenant_scope(
        request,
        _principal,
        explicit_tenant_id=eval_req.tenant_id,
        allow_anonymous=not bool(auth_enforced),
    )
    if tenant_err is not None:
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={"message": "Validation error", "errors": [tenant_err]},
        )

    return await detection_service.evaluate_stored_events(
        db, eval_req, tenant_scope=tenant_scope
    )


@router.get(
    "",
    status_code=status.HTTP_200_OK,
    response_model=DetectionListResponse,
    summary="Query and Paginate Deterministic Detection Findings",
)
async def list_detections(
    request: Request,
    limit: int = Query(
        default=DEFAULT_QUERY_LIMIT,
        ge=1,
        le=MAX_QUERY_LIMIT,
        description="Maximum number of detection records to return per page (1-100)",
    ),
    offset: int = Query(
        default=DEFAULT_QUERY_OFFSET,
        ge=0,
        le=MAX_QUERY_OFFSET,
        description="Number of matching detection records to skip (0-10000)",
    ),
    rule_id: Optional[str] = Query(
        default=None,
        max_length=MAX_RULE_ID_LENGTH,
        description="Filter by deterministic rule_id",
    ),
    severity: Optional[int] = Query(
        default=None,
        ge=1,
        le=5,
        description="Filter by detection severity (1-5)",
    ),
    detection_status: Optional[DetectionStatusEnum] = Query(
        default=None,
        alias="status",
        description="Filter by detection status (open, acknowledged, closed, false_positive)",
    ),
    start_time: Optional[str] = Query(
        default=None,
        description="Filter detection_timestamp >= start_time (ISO 8601 with timezone)",
    ),
    end_time: Optional[str] = Query(
        default=None,
        description="Filter detection_timestamp <= end_time (ISO 8601 with timezone)",
    ),
    sort_by: DetectionSortField = Query(
        default=DetectionSortField.CREATED_AT,
        description="Allowlisted column to sort detections by",
    ),
    sort_order: SortOrderEnum = Query(
        default=SortOrderEnum.DESC,
        description="Sort direction (asc or desc)",
    ),
    _principal: Optional[AuthenticatedPrincipal] = Depends(
        require_optional_detection_read_principal
    ),
    auth_enforced: bool = Depends(get_event_auth_enforced),
    db: AsyncSession = Depends(get_db),
    detection_service: DetectionService = Depends(get_detection_service),
) -> Any:
    """
    Query persisted deterministic detection records with strict validation,
    parameterized filtering, deterministic sorting, and bounded pagination.
    """
    rejected = reject_unknown_query_params(request, _ALLOWED_DETECTION_QUERY_KEYS)
    if rejected is not None:
        return rejected

    tenant_scope, tenant_err = resolve_principal_tenant_scope(
        request,
        _principal,
        allow_anonymous=not bool(auth_enforced),
    )
    if tenant_err is not None:
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={"message": "Validation error", "errors": [tenant_err]},
        )

    try:
        query_params = DetectionQueryParams(
            limit=limit,
            offset=offset,
            rule_id=rule_id,
            severity=severity,
            status=detection_status,
            start_time=start_time,
            end_time=end_time,
            sort_by=sort_by,
            sort_order=sort_order,
        )
    except ValidationError as exc:
        return _validation_error_response(exc, prefix="query")

    return await detection_service.list_detections(
        db, query_params, tenant_scope=tenant_scope
    )


@router.get(
    "/{detection_id}",
    status_code=status.HTTP_200_OK,
    response_model=DetectionResponse,
    summary="Get Detection Finding by Detection ID",
)
async def get_detection(
    request: Request,
    detection_id: str,
    _principal: Optional[AuthenticatedPrincipal] = Depends(
        require_optional_detection_read_principal
    ),
    auth_enforced: bool = Depends(get_event_auth_enforced),
    db: AsyncSession = Depends(get_db),
    detection_service: DetectionService = Depends(get_detection_service),
) -> Any:
    """Retrieve a single persisted detection finding by its detection_id."""
    rejected = reject_unknown_query_params(request, _ALLOWED_DETAIL_TENANT_QUERY_KEYS)
    if rejected is not None:
        return rejected
    tenant_scope, tenant_err = resolve_principal_tenant_scope(
        request,
        _principal,
        allow_anonymous=not bool(auth_enforced),
    )
    if tenant_err is not None:
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={"message": "Validation error", "errors": [tenant_err]},
        )
    found = await detection_service.get_detection_detail(
        db, detection_id, tenant_scope=tenant_scope
    )
    if found is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not found")
    return found


@router.patch(
    "/{detection_id}/status",
    status_code=status.HTTP_200_OK,
    response_model=DetectionStatusUpdateResponse,
    summary="Update Detection Lifecycle Status",
)
async def update_detection_lifecycle_status(
    request: Request,
    detection_id: str,
    payload: Any = Body(...),
    _principal: Optional[AuthenticatedPrincipal] = Depends(
        require_optional_detection_write_principal
    ),
    auth_enforced: bool = Depends(get_event_auth_enforced),
    db: AsyncSession = Depends(get_db),
    detection_service: DetectionService = Depends(get_detection_service),
) -> Any:
    """
    Validate and transition a detection's lifecycle status atomically, recording
    an audit entry in `detection_lifecycle_history` on genuine state changes.
    """
    canonical_id = parse_detection_uuid(detection_id)
    if canonical_id is None:
        return _invalid_detection_id_response()

    rejected = reject_unknown_query_params(request, _ALLOWED_DETAIL_TENANT_QUERY_KEYS)
    if rejected is not None:
        return rejected

    tenant_scope, tenant_err = resolve_principal_tenant_scope(
        request,
        _principal,
        allow_anonymous=not bool(auth_enforced),
    )
    if tenant_err is not None:
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={"message": "Validation error", "errors": [tenant_err]},
        )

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
        update_req = DetectionStatusUpdateRequest(**payload)
    except ValidationError as exc:
        return _validation_error_response(exc, prefix="body")

    updated = await detection_service.update_lifecycle_status(
        db,
        canonical_id,
        update_req,
        actor=_principal.username if _principal is not None else None,
        auth_verified=bool(_principal is not None),
        tenant_scope=tenant_scope,
    )
    if updated is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not found")
    return updated


@router.get(
    "/{detection_id}/history",
    status_code=status.HTTP_200_OK,
    response_model=DetectionLifecycleHistoryListResponse,
    summary="List Detection Lifecycle History",
)
async def get_detection_lifecycle_history(
    request: Request,
    detection_id: str,
    sort_order: SortOrderEnum = Query(
        default=SortOrderEnum.ASC,
        description="Chronological order of lifecycle history records (asc or desc)",
    ),
    limit: int = Query(
        default=DEFAULT_QUERY_LIMIT,
        ge=1,
        le=MAX_QUERY_LIMIT,
        description="Maximum number of history records to return per page (1-100)",
    ),
    offset: int = Query(
        default=DEFAULT_QUERY_OFFSET,
        ge=0,
        le=MAX_QUERY_OFFSET,
        description="Number of history records to skip (0-10000)",
    ),
    _principal: Optional[AuthenticatedPrincipal] = Depends(
        require_optional_detection_read_principal
    ),
    auth_enforced: bool = Depends(get_event_auth_enforced),
    db: AsyncSession = Depends(get_db),
    detection_service: DetectionService = Depends(get_detection_service),
) -> Any:
    """Retrieve ordered lifecycle status history for a persisted detection."""
    canonical_id = parse_detection_uuid(detection_id)
    if canonical_id is None:
        return _invalid_detection_id_response()

    rejected = reject_unknown_query_params(request, _ALLOWED_HISTORY_QUERY_KEYS)
    if rejected is not None:
        return rejected

    tenant_scope, tenant_err = resolve_principal_tenant_scope(
        request,
        _principal,
        allow_anonymous=not bool(auth_enforced),
    )
    if tenant_err is not None:
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={"message": "Validation error", "errors": [tenant_err]},
        )

    try:
        history_params = DetectionLifecycleHistoryQueryParams(
            sort_order=sort_order,
            limit=limit,
            offset=offset,
        )
    except ValidationError as exc:
        return _validation_error_response(exc, prefix="query")

    history = await detection_service.list_lifecycle_history(
        db, canonical_id, history_params, tenant_scope=tenant_scope
    )
    if history is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not found")
    return history
