"""
AutoSOC API v1 - Deterministic Detection Rules, Evaluation, and Retrieval Endpoints

Exposes endpoints for:
  - Discovering registered deterministic detection rules (`GET /api/v1/detections/rules`)
  - Evaluating eligible normalized security events (`POST /api/v1/detections/evaluate`)
  - Querying and paginating persisted detections (`GET /api/v1/detections`)
  - Retrieving single detection details by ID (`GET /api/v1/detections/{detection_id}`)
  - Transitioning detection lifecycle status (`PATCH /api/v1/detections/{detection_id}/status`)
  - Retrieving lifecycle transition history (`GET /api/v1/detections/{detection_id}/history`)
"""

from typing import Any, Dict, Optional

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse
from pydantic import ValidationError
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import get_db
from app.detection.contracts import (
    DetectionEvaluationRequest,
    DetectionEvaluationResponse,
    DetectionLifecycleHistoryListResponse,
    DetectionLifecycleHistoryQueryParams,
    DetectionListResponse,
    DetectionQueryParams,
    DetectionResponse,
    DetectionRuleListResponse,
    DetectionSortField,
    DetectionStatusEnum,
    DetectionStatusUpdateRequest,
    DetectionStatusUpdateResponse,
    MAX_RULE_ID_LENGTH,
    parse_detection_uuid,
)
from app.detection.service import DetectionService
from app.events.query_contract import (
    DEFAULT_QUERY_LIMIT,
    DEFAULT_QUERY_OFFSET,
    MAX_QUERY_LIMIT,
    MAX_QUERY_OFFSET,
    SortOrderEnum,
)
from app.events.validation import has_unsafe_control_chars

router = APIRouter()
_default_detection_service = DetectionService()
_ALLOWED_DETECTION_QUERY_KEYS = frozenset(DetectionQueryParams.__annotations__.keys())
_ALLOWED_HISTORY_QUERY_KEYS = frozenset(
    DetectionLifecycleHistoryQueryParams.__annotations__.keys()
)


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


def _validation_error_response(exc: ValidationError, *, prefix: str) -> JSONResponse:
    errors = [
        {
            "field": " -> ".join([prefix, *(str(loc) for loc in err.get("loc", []))]),
            "message": str(err.get("msg", "Invalid value")),
            "type": str(err.get("type", "")),
        }
        for err in exc.errors()
    ]
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content={"message": "Validation error", "errors": errors},
    )


@router.get(
    "/rules",
    status_code=status.HTTP_200_OK,
    response_model=DetectionRuleListResponse,
    summary="List Registered Deterministic Detection Rules",
)
async def list_detection_rules(
    enabled_only: bool = Query(
        default=False,
        description="Return only enabled deterministic detection rules",
    ),
    detection_service: DetectionService = Depends(get_detection_service),
) -> DetectionRuleListResponse:
    """Return metadata for registered deterministic detection rules."""
    return detection_service.list_rules(enabled_only=enabled_only)


@router.post(
    "/evaluate",
    status_code=status.HTTP_200_OK,
    response_model=DetectionEvaluationResponse,
    summary="Evaluate Stored Normalized Events Against Deterministic Rules",
)
async def evaluate_normalized_events(
    payload: Optional[Dict[str, Any]] = Body(default=None),
    db: AsyncSession = Depends(get_db),
    detection_service: DetectionService = Depends(get_detection_service),
) -> Any:
    """
    Evaluate eligible normalized security events against enabled deterministic rules
    and persist deduplicated detection findings.
    """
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

    return await detection_service.evaluate_stored_events(db, eval_req)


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
    db: AsyncSession = Depends(get_db),
    detection_service: DetectionService = Depends(get_detection_service),
) -> Any:
    """
    Query persisted deterministic detection records with strict validation,
    parameterized filtering, deterministic sorting, and bounded pagination.
    """
    unknown_keys = sorted(
        k for k in request.query_params.keys() if k not in _ALLOWED_DETECTION_QUERY_KEYS
    )
    if unknown_keys:
        errors = []
        for key in unknown_keys:
            safe_key = (
                key
                if len(key) <= 64 and not has_unsafe_control_chars(key)
                else "unsupported"
            )
            errors.append(
                {
                    "field": f"query -> {safe_key}",
                    "message": f"Unsupported query parameter '{safe_key}'",
                    "type": "extra_forbidden",
                }
            )
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={"message": "Validation error", "errors": errors},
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

    return await detection_service.list_detections(db, query_params)


@router.get(
    "/{detection_id}",
    status_code=status.HTTP_200_OK,
    response_model=DetectionResponse,
    summary="Get Detection Finding by Detection ID",
)
async def get_detection(
    detection_id: str,
    db: AsyncSession = Depends(get_db),
    detection_service: DetectionService = Depends(get_detection_service),
) -> DetectionResponse:
    """Retrieve a single persisted detection finding by its detection_id."""
    found = await detection_service.get_detection_detail(db, detection_id)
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
    detection_id: str,
    payload: Any = Body(...),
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

    updated = await detection_service.update_lifecycle_status(db, canonical_id, update_req)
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
    db: AsyncSession = Depends(get_db),
    detection_service: DetectionService = Depends(get_detection_service),
) -> Any:
    """Retrieve ordered lifecycle status history for a persisted detection."""
    canonical_id = parse_detection_uuid(detection_id)
    if canonical_id is None:
        return _invalid_detection_id_response()

    unknown_keys = sorted(
        k for k in request.query_params.keys() if k not in _ALLOWED_HISTORY_QUERY_KEYS
    )
    if unknown_keys:
        errors = []
        for key in unknown_keys:
            safe_key = (
                key
                if len(key) <= 64 and not has_unsafe_control_chars(key)
                else "unsupported"
            )
            errors.append(
                {
                    "field": f"query -> {safe_key}",
                    "message": f"Unsupported query parameter '{safe_key}'",
                    "type": "extra_forbidden",
                }
            )
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={"message": "Validation error", "errors": errors},
        )

    try:
        history_params = DetectionLifecycleHistoryQueryParams(
            sort_order=sort_order,
            limit=limit,
            offset=offset,
        )
    except ValidationError as exc:
        return _validation_error_response(exc, prefix="query")

    history = await detection_service.list_lifecycle_history(db, canonical_id, history_params)
    if history is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not found")
    return history
