"""
AutoSOC API v1 - Security Event Ingestion, Normalization, and Retrieval Endpoints

Exposes endpoints for:
  - Accepting raw IngestionEnvelopes into PostgreSQL and triggering post-persist
    deterministic normalization (`POST /api/v1/events/ingest`)
  - Retrieving bounded recent raw ingestion summaries (`GET /api/v1/events/ingested`)
  - Retrieving bounded normalized security events (`GET /api/v1/events/normalized`,
    `GET /api/v1/events/normalized/{event_id}`)
"""

import logging
from datetime import datetime
from typing import Any, Dict, Optional

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse
from pydantic import ValidationError
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.rbac import AuthenticatedPrincipal, get_event_auth_enforced
from app.core.config import settings
from app.core.exceptions import reject_unknown_query_params, validation_error_response
from app.core.rate_limit import (
    require_optional_event_enrich_principal,
    require_optional_event_ingest_principal,
    require_optional_event_read_principal,
)
from app.core.tenant import (
    resolve_ingest_tenant_id,
    resolve_principal_tenant_scope,
)
from app.db.session import get_db
from app.events.api_schemas import (
    EventEnrichmentListResponse,
    EventEnrichmentQueryParams,
    EventEnrichmentResponse,
    EventIngestionResponse,
    IngestedEventListResponse,
    NormalizedEventListResponse,
    NormalizedEventResponse,
)
from app.events.enrichment_contract import (
    ENRICHMENT_PIPELINE_VERSION,
    EnrichmentProvenance,
    EnrichmentStatusEnum,
    MAX_PROVIDER_NAME_LENGTH,
    NormalizedEventEnrichmentPayload,
)
from app.events.enrichment_service import EnrichmentService
from app.events.ingestion_service import (
    IngestionService,
    IngestionValidationFailedError,
    format_utc_iso,
)
from app.events.models import EventEnrichment, NormalizedEvent
from app.detection.sigma_factory import resolve_app_runtime_detection_hook
from app.events.normalization_service import NormalizationService
from app.events.protocols import NormalizedEventDetectionHookProtocol
from app.events.query_contract import (
    DEFAULT_QUERY_LIMIT,
    DEFAULT_QUERY_OFFSET,
    MAX_DOMAIN_LENGTH,
    MAX_EVENT_TYPE_LENGTH,
    MAX_HOST_LENGTH,
    MAX_IP_LENGTH,
    MAX_QUERY_LIMIT,
    MAX_QUERY_OFFSET,
    MAX_SEARCH_LENGTH,
    NormalizedEventQueryParams,
    NormalizedEventSortField,
    SortOrderEnum,
    Week7EventQueryParams,
)
from app.events.repository import (
    get_event_enrichment_by_event_id,
    get_event_enrichments_by_event_ids,
    get_normalized_event_by_event_id,
    persist_raw_envelope,
    query_event_enrichments,
    query_normalized_events,
)
from app.events.schemas import (
    EventCategoryEnum,
    IngestionEnvelope,
    NormalizationStatusEnum,
    SourceTypeEnum,
)
from app.events.validation import SemanticEventValidator, normalize_lookup_id
from app.threat_intelligence import (
    ThreatIntelOrchestrator,
    ThreatIntelProvidersStatusResponse,
)

logger = logging.getLogger("autosoc")

router = APIRouter()


def build_default_normalization_service() -> NormalizationService:
    """Construct the live NormalizationService with configured SemanticEventValidator."""
    return NormalizationService(validator=SemanticEventValidator.from_settings(settings))


_default_ingestion_service = IngestionService()
_default_normalization_service = build_default_normalization_service()
_default_enrichment_service = EnrichmentService()
_ALLOWED_INGESTED_QUERY_KEYS = frozenset({"limit", "tenant_id"})
_ALLOWED_NORMALIZED_QUERY_KEYS = frozenset(
    NormalizedEventQueryParams.__annotations__.keys()
) | frozenset({"tenant_id"})
_ALLOWED_WEEK7_EVENTS_QUERY_KEYS = (
    _ALLOWED_NORMALIZED_QUERY_KEYS
    | frozenset(Week7EventQueryParams.__annotations__.keys())
    | frozenset({"tenant_id"})
)
_ALLOWED_ENRICHMENT_QUERY_KEYS = frozenset(
    EventEnrichmentQueryParams.__annotations__.keys()
) | frozenset({"tenant_id"})
_ALLOWED_DETAIL_TENANT_QUERY_KEYS = frozenset({"tenant_id"})
_ALLOWED_ENRICH_TRIGGER_QUERY_KEYS = frozenset({"force_retry", "tenant_id"})


def get_ingestion_service() -> IngestionService:
    """FastAPI dependency provider returning the active IngestionService."""
    return _default_ingestion_service


def get_normalization_service() -> NormalizationService:
    """FastAPI dependency provider returning the active NormalizationService."""
    return _default_normalization_service


def get_enrichment_service() -> EnrichmentService:
    """FastAPI dependency provider returning the active EnrichmentService."""
    return _default_enrichment_service


def get_detection_hook(
    request: Request,
) -> Optional[NormalizedEventDetectionHookProtocol]:
    """
    FastAPI dependency provider resolving the guarded runtime Sigma detection hook.

    Returns `None` by default (`SIGMA_DETECTION_ENABLED=False`) or when Sigma config,
    rule validation, or engine initialization fails safely.
    """
    return resolve_app_runtime_detection_hook(app=request.app, settings_obj=settings)


def _format_utc_iso(dt: datetime) -> str:
    return format_utc_iso(dt)


def _to_enrichment_response(rec: EventEnrichment) -> EventEnrichmentResponse:
    raw_prov = rec.provenance or {}
    provider_version = str(raw_prov.get("provider_version") or "1.0.0")
    live_lookup = bool(raw_prov.get("live_lookup_performed", False))
    provenance = EnrichmentProvenance(
        pipeline_version=str(raw_prov.get("pipeline_version") or ENRICHMENT_PIPELINE_VERSION),
        provider=str(raw_prov.get("provider") or rec.provider),
        provider_version=provider_version,
        live_lookup_performed=live_lookup,
        enriched_fields=list(raw_prov.get("enriched_fields") or []),
        source_event_id=str(raw_prov.get("source_event_id") or rec.event_id),
        source_ingestion_id=str(raw_prov.get("source_ingestion_id") or rec.ingestion_id),
    )
    enrichment_payload = (
        NormalizedEventEnrichmentPayload(**rec.enrichment_data)
        if rec.enrichment_data
        else None
    )
    observables = enrichment_payload.observables if enrichment_payload else []
    observable_count = (
        enrichment_payload.observable_count if enrichment_payload else 0
    )
    context = enrichment_payload.context if enrichment_payload else None
    return EventEnrichmentResponse(
        enrichment_id=rec.enrichment_id,
        event_id=rec.event_id,
        ingestion_id=rec.ingestion_id,
        provider=rec.provider,
        provider_version=provider_version,
        enrichment_status=EnrichmentStatusEnum(rec.enrichment_status),
        live_lookup_performed=live_lookup,
        observable_count=observable_count,
        observables=observables,
        context=context,
        enrichment_data=enrichment_payload,
        provenance=provenance,
        warnings=list(rec.enrichment_warnings or []),
        errors=list(rec.enrichment_errors or []),
        attempt_count=int(rec.attempt_count or 1),
        enriched_at=_format_utc_iso(rec.enriched_at) if rec.enriched_at is not None else None,
        created_at=_format_utc_iso(rec.created_at),
        updated_at=_format_utc_iso(rec.updated_at),
    )


def _to_normalized_response(
    rec: NormalizedEvent, enrichment_rec: Optional[EventEnrichment] = None
) -> NormalizedEventResponse:
    enrichment_dto = (
        _to_enrichment_response(enrichment_rec)
        if enrichment_rec is not None
        else None
    )
    if enrichment_dto is not None:
        enrichment_status: Optional[str] = enrichment_dto.enrichment_status.value
    elif rec.event_id is None:
        enrichment_status = EnrichmentStatusEnum.SKIPPED.value
    else:
        enrichment_status = None

    return NormalizedEventResponse(
        event_id=rec.event_id,
        ingestion_id=rec.ingestion_id,
        raw_envelope_id=rec.raw_envelope_id,
        timestamp=rec.event_timestamp,
        source_type=SourceTypeEnum(rec.source_type),
        sensor_id=rec.sensor_id,
        event_category=rec.event_category,
        event_type=rec.event_type,
        host=rec.host,
        user=rec.user_name,
        source_ip=rec.source_ip,
        destination_ip=rec.destination_ip,
        source_port=rec.source_port,
        destination_port=rec.destination_port,
        protocol=rec.protocol,
        process=rec.process,
        file_hash=rec.file_hash,
        domain=rec.domain,
        command_line=rec.command_line,
        severity=rec.severity,
        metadata=rec.event_metadata or {},
        normalization_status=rec.normalization_status,
        normalization_errors=list(rec.normalization_errors or []),
        normalization_warnings=list(rec.normalization_warnings or []),
        enrichment_status=enrichment_status,
        enrichment=enrichment_dto,
        created_at=_format_utc_iso(rec.created_at),
    )


@router.post(
    "/ingest",
    status_code=status.HTTP_201_CREATED,
    response_model=EventIngestionResponse,
    summary="Ingest Raw Security Event Envelope",
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {
                "application/json": {
                    "schema": IngestionEnvelope.model_json_schema()
                }
            },
        }
    },
)
async def ingest_event_envelope(
    request: Request,
    payload: Dict[str, Any] = Body(...),
    _principal: Optional[AuthenticatedPrincipal] = Depends(
        require_optional_event_ingest_principal
    ),
    db: AsyncSession = Depends(get_db),
    ingestion_service: IngestionService = Depends(get_ingestion_service),
    normalization_service: NormalizationService = Depends(get_normalization_service),
    enrichment_service: EnrichmentService = Depends(get_enrichment_service),
    detection_hook: Optional[NormalizedEventDetectionHookProtocol] = Depends(
        get_detection_hook
    ),
) -> Any:
    """
    Accept a raw security-event envelope conforming to the IngestionEnvelope contract,
    delegate validation and raw persistence to IngestionService, and trigger
    fault-isolated post-persist normalization, enrichment, and optional detection.
    """
    rejected = reject_unknown_query_params(request, frozenset())
    if rejected is not None:
        return rejected
    raw_sensor = (
        payload.get("sensor_id")
        if isinstance(payload, dict) and isinstance(payload.get("sensor_id"), str)
        else None
    )
    ingest_tenant = resolve_ingest_tenant_id(
        request,
        _principal,
        sensor_id=raw_sensor,
        sensor_tenant_map=settings.get_kafka_sensor_tenant_map(),
        allow_anonymous=not bool(get_event_auth_enforced()),
    )
    try:
        return await ingestion_service.ingest_envelope(
            db,
            payload,
            normalization_service=normalization_service,
            enrichment_service=enrichment_service,
            detection_hook=detection_hook,
            tenant_id=ingest_tenant,
        )
    except IngestionValidationFailedError as exc:
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={"message": "Validation error", "errors": exc.errors},
        )


@router.get(
    "/ingested",
    status_code=status.HTTP_200_OK,
    response_model=IngestedEventListResponse,
    summary="List Recently Ingested Event Envelopes",
)
async def get_recent_ingested_events(
    request: Request,
    limit: int = Query(
        default=20,
        ge=1,
        le=100,
        description="Maximum number of recent ingested envelopes to return (1-100)",
    ),
    _principal: Optional[AuthenticatedPrincipal] = Depends(
        require_optional_event_read_principal
    ),
    db: AsyncSession = Depends(get_db),
    ingestion_service: IngestionService = Depends(get_ingestion_service),
) -> Any:
    """
    Retrieve recently ingested raw event envelopes in deterministic descending order
    (`received_at DESC, id DESC`). Payloads are bounded to safe previews.
    """
    rejected = reject_unknown_query_params(request, _ALLOWED_INGESTED_QUERY_KEYS)
    if rejected is not None:
        return rejected
    tenant_scope, tenant_err = resolve_principal_tenant_scope(
        request,
        _principal,
        allow_anonymous=not bool(get_event_auth_enforced()),
    )
    if tenant_err is not None:
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={"message": "Validation error", "errors": [tenant_err]},
        )
    return await ingestion_service.list_recent_ingested(
        db, limit=limit, tenant_scope=tenant_scope
    )


@router.get(
    "/normalized",
    status_code=status.HTTP_200_OK,
    response_model=NormalizedEventListResponse,
    summary="Query and Paginate Normalized Security Events",
)
async def get_recent_normalized_events(
    request: Request,
    limit: int = Query(
        default=DEFAULT_QUERY_LIMIT,
        ge=1,
        le=MAX_QUERY_LIMIT,
        description="Maximum number of normalized events to return per page (1-100)",
    ),
    offset: int = Query(
        default=DEFAULT_QUERY_OFFSET,
        ge=0,
        le=MAX_QUERY_OFFSET,
        description="Number of matching normalized events to skip (0-10000)",
    ),
    source_type: Optional[SourceTypeEnum] = Query(
        default=None,
        description="Filter by telemetry source_type",
    ),
    normalization_status: Optional[NormalizationStatusEnum] = Query(
        default=None,
        description="Filter by normalization_status",
    ),
    event_category: Optional[EventCategoryEnum] = Query(
        default=None,
        description="Filter by normalized event_category",
    ),
    event_type: Optional[str] = Query(
        default=None,
        max_length=MAX_EVENT_TYPE_LENGTH,
        description="Filter by canonical lowercase dot-notation event_type (e.g. alert.ids, process.create)",
    ),
    severity: Optional[int] = Query(
        default=None,
        ge=1,
        le=5,
        description="Filter by exact severity level (1-5)",
    ),
    host: Optional[str] = Query(
        default=None,
        max_length=MAX_HOST_LENGTH,
        description="Filter by exact normalized source host (case-insensitive)",
    ),
    domain: Optional[str] = Query(
        default=None,
        max_length=MAX_DOMAIN_LENGTH + 1,
        description="Filter by canonicalized queried/contacted domain",
    ),
    ip: Optional[str] = Query(
        default=None,
        max_length=MAX_IP_LENGTH,
        description="Filter by canonical IPv4/IPv6 matching source_ip or destination_ip",
    ),
    source_ip: Optional[str] = Query(
        default=None,
        max_length=MAX_IP_LENGTH,
        description="Filter by canonical source IPv4/IPv6 address",
    ),
    destination_ip: Optional[str] = Query(
        default=None,
        max_length=MAX_IP_LENGTH,
        description="Filter by canonical destination IPv4/IPv6 address",
    ),
    start_time: Optional[str] = Query(
        default=None,
        description="Filter normalized event_timestamp >= start_time (ISO 8601 with timezone)",
    ),
    end_time: Optional[str] = Query(
        default=None,
        description="Filter normalized event_timestamp <= end_time (ISO 8601 with timezone)",
    ),
    search: Optional[str] = Query(
        default=None,
        max_length=MAX_SEARCH_LENGTH,
        description="Case-insensitive literal substring search across approved normalized fields",
    ),
    sort_by: NormalizedEventSortField = Query(
        default=NormalizedEventSortField.CREATED_AT,
        description="Allowlisted column to sort normalized events by",
    ),
    sort_order: SortOrderEnum = Query(
        default=SortOrderEnum.DESC,
        description="Sort direction (asc or desc)",
    ),
    _principal: Optional[AuthenticatedPrincipal] = Depends(
        require_optional_event_read_principal
    ),
    db: AsyncSession = Depends(get_db),
    normalization_service: NormalizationService = Depends(get_normalization_service),
) -> Any:
    """
    Query normalized security events with canonical contract validation
    (`query_contract.NormalizedEventQueryParams`), service orchestration, SQL filtering,
    deterministic sorting, and offset pagination. Raw payloads are omitted.
    """
    rejected = reject_unknown_query_params(request, _ALLOWED_NORMALIZED_QUERY_KEYS)
    if rejected is not None:
        return rejected

    tenant_scope, tenant_err = resolve_principal_tenant_scope(
        request,
        _principal,
        allow_anonymous=not bool(get_event_auth_enforced()),
    )
    if tenant_err is not None:
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={"message": "Validation error", "errors": [tenant_err]},
        )

    try:
        query_params = NormalizedEventQueryParams(
            limit=limit,
            offset=offset,
            source_type=source_type,
            normalization_status=normalization_status,
            event_category=event_category,
            event_type=event_type,
            severity=severity,
            host=host,
            domain=domain,
            ip=ip,
            source_ip=source_ip,
            destination_ip=destination_ip,
            start_time=start_time,
            end_time=end_time,
            search=search,
            sort_by=sort_by,
            sort_order=sort_order,
        )
    except ValidationError as exc:
        return validation_error_response(exc, prefix="query", request=request)

    return await _execute_normalized_event_query(
        db, normalization_service, query_params, tenant_scope=tenant_scope
    )


async def _execute_normalized_event_query(
    db: AsyncSession,
    normalization_service: NormalizationService,
    query_params: NormalizedEventQueryParams,
    *,
    tenant_scope: Any = None,
) -> NormalizedEventListResponse:
    records, enrichment_map, total = (
        await normalization_service.query_normalized_events_with_enrichments(
            db,
            query_params,
            tenant_scope=tenant_scope,
            query_fn=query_normalized_events,
            enrichments_fn=get_event_enrichments_by_event_ids,
        )
    )
    items = [
        _to_normalized_response(
            rec, enrichment_map.get(rec.event_id) if rec.event_id else None
        )
        for rec in records
    ]
    return NormalizedEventListResponse(
        items=items,
        count=len(items),
        total=total,
        limit=query_params.limit,
        offset=query_params.offset,
        has_more=(query_params.offset + len(items)) < total,
    )


@router.get(
    "/enrichments",
    status_code=status.HTTP_200_OK,
    response_model=EventEnrichmentListResponse,
    summary="Query and Paginate Normalized Event Enrichments",
)
async def list_event_enrichments(
    request: Request,
    limit: int = Query(
        default=DEFAULT_QUERY_LIMIT,
        ge=1,
        le=MAX_QUERY_LIMIT,
        description="Maximum number of enrichment records to return per page (1-100)",
    ),
    offset: int = Query(
        default=DEFAULT_QUERY_OFFSET,
        ge=0,
        le=MAX_QUERY_OFFSET,
        description="Number of matching enrichment records to skip (0-10000)",
    ),
    enrichment_status: Optional[EnrichmentStatusEnum] = Query(
        default=None,
        description="Filter by enrichment_status",
    ),
    provider: Optional[str] = Query(
        default=None,
        max_length=MAX_PROVIDER_NAME_LENGTH,
        description="Filter by enrichment provider name",
    ),
    sort_order: SortOrderEnum = Query(
        default=SortOrderEnum.DESC,
        description="Sort direction by created_at (asc or desc)",
    ),
    _principal: Optional[AuthenticatedPrincipal] = Depends(
        require_optional_event_read_principal
    ),
    db: AsyncSession = Depends(get_db),
) -> Any:
    """List persisted security event enrichments with bounded offset pagination."""
    rejected = reject_unknown_query_params(request, _ALLOWED_ENRICHMENT_QUERY_KEYS)
    if rejected is not None:
        return rejected

    tenant_scope, tenant_err = resolve_principal_tenant_scope(
        request,
        _principal,
        allow_anonymous=not bool(get_event_auth_enforced()),
    )
    if tenant_err is not None:
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={"message": "Validation error", "errors": [tenant_err]},
        )

    try:
        query_params = EventEnrichmentQueryParams(
            limit=limit,
            offset=offset,
            enrichment_status=enrichment_status,
            provider=provider,
            sort_order=sort_order,
        )
    except ValidationError as exc:
        return validation_error_response(exc, prefix="query", request=request)

    records, total = await query_event_enrichments(
        db,
        limit=query_params.limit,
        offset=query_params.offset,
        enrichment_status=query_params.enrichment_status,
        provider=query_params.provider,
        sort_order=query_params.sort_order,
        tenant_scope=tenant_scope,
    )
    items = [_to_enrichment_response(rec) for rec in records]
    return EventEnrichmentListResponse(
        items=items,
        count=len(items),
        total=total,
        limit=query_params.limit,
        offset=query_params.offset,
        has_more=(query_params.offset + len(items)) < total,
    )


@router.get(
    "/normalized/{event_id}",
    status_code=status.HTTP_200_OK,
    response_model=NormalizedEventResponse,
    summary="Get Normalized Security Event by Event ID",
)
async def get_normalized_event(
    request: Request,
    event_id: str,
    _principal: Optional[AuthenticatedPrincipal] = Depends(
        require_optional_event_read_principal
    ),
    db: AsyncSession = Depends(get_db),
    normalization_service: NormalizationService = Depends(get_normalization_service),
) -> Any:
    """Retrieve a single normalized security event by its stable event_id."""
    rejected = reject_unknown_query_params(request, _ALLOWED_DETAIL_TENANT_QUERY_KEYS)
    if rejected is not None:
        return rejected

    tenant_scope, tenant_err = resolve_principal_tenant_scope(
        request,
        _principal,
        allow_anonymous=not bool(get_event_auth_enforced()),
    )
    if tenant_err is not None:
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={"message": "Validation error", "errors": [tenant_err]},
        )

    found = await normalization_service.get_normalized_event_with_enrichment(
        db,
        event_id,
        tenant_scope=tenant_scope,
        event_fn=get_normalized_event_by_event_id,
        enrichment_fn=get_event_enrichment_by_event_id,
    )
    if found is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not found")
    record, enrichment_rec = found
    return _to_normalized_response(record, enrichment_rec)


@router.get(
    "/normalized/{event_id}/enrichment",
    status_code=status.HTTP_200_OK,
    response_model=EventEnrichmentResponse,
    summary="Get Enrichment Context for a Normalized Event",
)
async def get_normalized_event_enrichment(
    request: Request,
    event_id: str,
    _principal: Optional[AuthenticatedPrincipal] = Depends(
        require_optional_event_read_principal
    ),
    db: AsyncSession = Depends(get_db),
) -> Any:
    """Retrieve the enrichment record associated with a normalized event_id."""
    rejected = reject_unknown_query_params(request, _ALLOWED_DETAIL_TENANT_QUERY_KEYS)
    if rejected is not None:
        return rejected

    tenant_scope, tenant_err = resolve_principal_tenant_scope(
        request,
        _principal,
        allow_anonymous=not bool(get_event_auth_enforced()),
    )
    if tenant_err is not None:
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={"message": "Validation error", "errors": [tenant_err]},
        )

    clean_event_id = normalize_lookup_id(event_id)
    if clean_event_id is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not found")

    record = await get_event_enrichment_by_event_id(
        db, clean_event_id, tenant_scope=tenant_scope
    )
    if record is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not found")
    return _to_enrichment_response(record)


@router.post(
    "/normalized/{event_id}/enrich",
    status_code=status.HTTP_200_OK,
    response_model=EventEnrichmentResponse,
    summary="Enrich or Retry Enrichment for a Normalized Event",
)
async def trigger_normalized_event_enrichment(
    request: Request,
    event_id: str,
    force_retry: bool = Query(
        default=False,
        description="Retry enrichment even if already completed or failed",
    ),
    _principal: Optional[AuthenticatedPrincipal] = Depends(
        require_optional_event_enrich_principal
    ),
    db: AsyncSession = Depends(get_db),
    enrichment_service: EnrichmentService = Depends(get_enrichment_service),
) -> Any:
    """
    Deterministically enrich a persisted NormalizedEvent by event_id, or retry
    a failed enrichment in place without creating duplicate enrichment records.
    """
    rejected = reject_unknown_query_params(request, _ALLOWED_ENRICH_TRIGGER_QUERY_KEYS)
    if rejected is not None:
        return rejected

    tenant_scope, tenant_err = resolve_principal_tenant_scope(
        request,
        _principal,
        allow_anonymous=not bool(get_event_auth_enforced()),
    )
    if tenant_err is not None:
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={"message": "Validation error", "errors": [tenant_err]},
        )

    clean_event_id = normalize_lookup_id(event_id)
    if clean_event_id is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not found")

    norm_record = await get_normalized_event_by_event_id(
        db, clean_event_id, tenant_scope=tenant_scope
    )
    if norm_record is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not found")

    existing = await get_event_enrichment_by_event_id(
        db, clean_event_id, tenant_scope=tenant_scope
    )
    should_retry = force_retry or (
        existing is not None
        and existing.enrichment_status == EnrichmentStatusEnum.FAILED.value
    )
    record = await enrichment_service.enrich_normalized_event(
        db, norm_record, retry=should_retry
    )
    if record is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not found")
    return _to_enrichment_response(record)


@router.get(
    "/threat-intelligence/providers",
    status_code=status.HTTP_200_OK,
    response_model=ThreatIntelProvidersStatusResponse,
    summary="Get Threat Intelligence Provider Operational Status",
)
async def get_threat_intelligence_providers_status(
    request: Request,
    _principal: Optional[AuthenticatedPrincipal] = Depends(
        require_optional_event_read_principal
    ),
    enrichment_service: EnrichmentService = Depends(get_enrichment_service),
) -> Any:
    """
    Return safe, credential-free operational health and circuit-breaker status
    for configured Threat Intelligence providers without triggering live lookups.
    """
    rejected = reject_unknown_query_params(request, frozenset())
    if rejected is not None:
        return rejected
    enricher = enrichment_service.enricher
    orchestrator = getattr(enricher, "ti_orchestrator", None)
    if isinstance(orchestrator, ThreatIntelOrchestrator):
        return orchestrator.get_providers_status()
    return ThreatIntelOrchestrator().get_providers_status()


@router.get(
    "",
    status_code=status.HTTP_200_OK,
    response_model=NormalizedEventListResponse,
    summary="Query Security Events (Week 7 Explorer & FTS Search)",
)
async def list_week7_events(
    request: Request,
    limit: int = Query(default=DEFAULT_QUERY_LIMIT, ge=1, le=MAX_QUERY_LIMIT),
    offset: int = Query(default=DEFAULT_QUERY_OFFSET, ge=0, le=MAX_QUERY_OFFSET),
    source: Optional[SourceTypeEnum] = Query(
        default=None, description="Alias filter by telemetry source_type"
    ),
    source_type: Optional[SourceTypeEnum] = Query(default=None),
    normalization_status: Optional[NormalizationStatusEnum] = Query(default=None),
    event_category: Optional[EventCategoryEnum] = Query(default=None),
    event_type: Optional[str] = Query(default=None, max_length=MAX_EVENT_TYPE_LENGTH),
    severity: Optional[int] = Query(default=None, ge=1, le=5),
    host: Optional[str] = Query(default=None, max_length=MAX_HOST_LENGTH),
    domain: Optional[str] = Query(default=None, max_length=MAX_DOMAIN_LENGTH + 1),
    command_line: Optional[str] = Query(
        default=None,
        max_length=MAX_SEARCH_LENGTH,
        description="Parameterized PostgreSQL GIN FTS + substring search on command_line",
    ),
    ip: Optional[str] = Query(default=None, max_length=MAX_IP_LENGTH),
    source_ip: Optional[str] = Query(default=None, max_length=MAX_IP_LENGTH),
    destination_ip: Optional[str] = Query(default=None, max_length=MAX_IP_LENGTH),
    start_time: Optional[str] = Query(default=None),
    end_time: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None, max_length=MAX_SEARCH_LENGTH),
    sort_by: NormalizedEventSortField = Query(
        default=NormalizedEventSortField.CREATED_AT
    ),
    sort_order: SortOrderEnum = Query(default=SortOrderEnum.DESC),
    _principal: Optional[AuthenticatedPrincipal] = Depends(
        require_optional_event_read_principal
    ),
    db: AsyncSession = Depends(get_db),
    normalization_service: NormalizationService = Depends(get_normalization_service),
) -> Any:
    """
    Week 7 normalized security event explorer endpoint (`GET /api/v1/events`)
    supporting `source`, GIN FTS `command_line`/`domain`, and strict bounded pagination.
    """
    rejected = reject_unknown_query_params(request, _ALLOWED_WEEK7_EVENTS_QUERY_KEYS)
    if rejected is not None:
        return rejected

    tenant_scope, tenant_err = resolve_principal_tenant_scope(
        request,
        _principal,
        allow_anonymous=not bool(get_event_auth_enforced()),
    )
    if tenant_err is not None:
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={"message": "Validation error", "errors": [tenant_err]},
        )

    try:
        query_params = Week7EventQueryParams(
            limit=limit,
            offset=offset,
            source=source,
            source_type=source_type,
            normalization_status=normalization_status,
            event_category=event_category,
            event_type=event_type,
            severity=severity,
            host=host,
            domain=domain,
            command_line=command_line,
            ip=ip,
            source_ip=source_ip,
            destination_ip=destination_ip,
            start_time=start_time,
            end_time=end_time,
            search=search,
            sort_by=sort_by,
            sort_order=sort_order,
        )
    except ValidationError as exc:
        return validation_error_response(exc, prefix="query", request=request)

    return await _execute_normalized_event_query(
        db, normalization_service, query_params, tenant_scope=tenant_scope
    )


@router.get(
    "/{event_id}",
    status_code=status.HTTP_200_OK,
    response_model=NormalizedEventResponse,
    summary="Get Security Event by Event ID (Week 7 Route Alias)",
)
async def get_week7_event_detail(
    request: Request,
    event_id: str,
    _principal: Optional[AuthenticatedPrincipal] = Depends(
        require_optional_event_read_principal
    ),
    db: AsyncSession = Depends(get_db),
    normalization_service: NormalizationService = Depends(get_normalization_service),
) -> Any:
    """Retrieve a single persisted NormalizedEvent by its stable UUID v4 event_id."""
    rejected = reject_unknown_query_params(request, _ALLOWED_DETAIL_TENANT_QUERY_KEYS)
    if rejected is not None:
        return rejected

    tenant_scope, tenant_err = resolve_principal_tenant_scope(
        request,
        _principal,
        allow_anonymous=not bool(get_event_auth_enforced()),
    )
    if tenant_err is not None:
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={"message": "Validation error", "errors": [tenant_err]},
        )

    found = await normalization_service.get_normalized_event_with_enrichment(
        db,
        event_id,
        tenant_scope=tenant_scope,
        event_fn=get_normalized_event_by_event_id,
        enrichment_fn=get_event_enrichment_by_event_id,
    )
    if found is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not found")
    record, enrichment_rec = found
    return _to_normalized_response(record, enrichment_rec)
