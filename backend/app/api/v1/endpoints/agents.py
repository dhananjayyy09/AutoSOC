"""
AutoSOC Phase 5 — Isolated, Unmounted Multi-Agent HTTP Routers (Week 18 · Day 121).

INTENTIONALLY UNMOUNTED:
  - NOT imported by `backend/app/api/v1/router.py` or `backend/main.py`.
  - Default `main.app` keeps `DEFAULT_OPENAPI_PATHS=44` and returns `HTTP 404` on all
    Phase 5 paths (`/api/v1/agents`, `/api/v1/investigations`, `/api/v1/investigations/{id}`).
  - `should_mount_phase5_agent_routes()` fails closed (`False` by default, requires explicit
    boolean `True`, and blocks `APP_ENV == 'production'`).
  - Mirrors `backend/app/api/v1/endpoints/llm.py::build_unmounted_provisional_llm_router()`
    strictly for isolated contract, RBAC, rate-limit, tenant-isolation, and security testing.
  - Uses Option A single-process `InMemoryInvestigationStore` (see
    `docs/security/architecture/Phase5_Persistence_ADR.md`); zero Redis persistence and
    zero SQL migrations implemented.
"""

from __future__ import annotations

from collections import OrderedDict
import re
from typing import Any, Callable, Dict, List, Optional, Tuple
import uuid

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import JSONResponse

from app.agents.communication import (
    AgentCommunicationBroker,
    HandoffStepSpec,
    IdempotencyLedger,
)
from app.agents.contracts import (
    AGENT_AUTHORIZED_TASK_MAP,
    AgentExecutionStatusEnum,
    AgentResultEnvelope,
)
from app.agents.http_contracts import (
    AgentsRegistryResponseDTO,
    InvestigationCreateRequestDTO,
    InvestigationListResponseDTO,
    InvestigationRecordDTO,
    serialize_chained_handoff_to_investigation,
    serialize_registered_agent,
    utc_now_iso,
)
from app.agents.integration import (
    build_integrated_specialist_broker,
    build_security_context_from_principal,
)
from app.api.v1.endpoints._phase3_common import (
    parse_pagination_params,
    reject_unknown_query_params,
    single_validation_error_response,
    validation_errors_json_response,
)
from app.audit.logger import emit_audit_event, safe_emit_audit_event
from app.auth.rbac import (
    ANALYST_OR_HIGHER_ROLES,
    AuthenticatedPrincipal,
    READ_ACCESS_ROLES,
)
from app.core.config import settings
from app.core.exceptions import CORRELATION_ID_HEADER
from app.core.logging import CANONICAL_CORRELATION_ID_RE, normalize_correlation_id
from app.core.rate_limit import require_rate_limited_roles
from app.knowledge.contracts import validate_strict_tenant_id

AGENTS_ROUTES_ENABLED_DEFAULT = False
PHASE5_CORRELATION_HEADER = "X-Correlation-ID"
_ASCII_ID_RE = CANONICAL_CORRELATION_ID_RE

BrokerFactoryFn = Callable[[AuthenticatedPrincipal, Any], AgentCommunicationBroker]
RegistryBrokerFactoryFn = Callable[[], AgentCommunicationBroker]


def should_mount_phase5_agent_routes(settings_obj: Any = settings) -> bool:
    """
    Fail-closed gate controlling isolated staging-only mounting of Phase 5 agent routes.
    Requires BOTH explicit boolean `AGENTS_ROUTES_ENABLED is True` (rejects truthy
    strings/ints) AND `APP_ENV == 'staging'` so neither `development`, `testing`, nor
    `production` can accidentally expose Phase 5 routes.
    """
    if settings_obj is None:
        return False
    flag = getattr(settings_obj, "AGENTS_ROUTES_ENABLED", False)
    if flag is not True:
        return False
    app_env = str(getattr(settings_obj, "APP_ENV", "production")).strip().lower()
    if app_env != "staging":
        return False
    return True


class InMemoryInvestigationStore:
    """
    Option A bounded, tenant-partitioned, single-process LRU investigation store.
    See `docs/security/architecture/Phase5_Persistence_ADR.md` (`--workers 1` staging only).
    """

    def __init__(self, max_entries: int = 1024) -> None:
        if isinstance(max_entries, bool) or not isinstance(max_entries, int) or max_entries < 1:
            raise ValueError("max_entries must be a positive integer")
        self._max_entries = max_entries
        self._store: OrderedDict[Tuple[str, str], InvestigationRecordDTO] = OrderedDict()

    @property
    def capacity(self) -> int:
        return self._max_entries

    def __len__(self) -> int:
        return len(self._store)

    def put(self, record: InvestigationRecordDTO) -> None:
        key = (record.tenant_id, record.investigation_id)
        self._store[key] = record
        self._store.move_to_end(key)
        while len(self._store) > self._max_entries:
            self._store.popitem(last=False)

    def get_for_tenant(
        self, tenant_id: str, investigation_id: str
    ) -> Optional[InvestigationRecordDTO]:
        rec = self._store.get((tenant_id, investigation_id))
        if rec is None:
            return None
        if rec.tenant_id != tenant_id:
            return None
        self._store.move_to_end((tenant_id, investigation_id))
        return rec

    def list_for_tenant(
        self, tenant_id: str, *, limit: int, offset: int
    ) -> Tuple[List[InvestigationRecordDTO], int, bool]:
        matching = [
            rec for (rec_tenant, _), rec in self._store.items() if rec_tenant == tenant_id
        ]
        matching.sort(key=lambda r: (r.created_at, r.investigation_id), reverse=True)
        total = len(matching)
        page = matching[offset : offset + limit]
        has_more = (offset + len(page)) < total
        return page, total, has_more


def _resolve_correlation_id(request: Request) -> str:
    state_cid = getattr(getattr(request, "state", None), "correlation_id", None)
    if isinstance(state_cid, str) and state_cid.strip():
        return normalize_correlation_id(state_cid)
    raw = request.headers.get(CORRELATION_ID_HEADER) or request.headers.get(
        PHASE5_CORRELATION_HEADER
    )
    return normalize_correlation_id(raw)


def _dual_correlation_headers(correlation_id: str) -> Dict[str, str]:
    """Emit both existing AutoSOC `X-Request-ID` and Phase 5 `X-Correlation-ID`."""
    return {
        CORRELATION_ID_HEADER: correlation_id,
        PHASE5_CORRELATION_HEADER: correlation_id,
    }


def _require_explicit_principal_tenant(
    request: Request,
    principal: AuthenticatedPrincipal,
    *,
    correlation_id: str,
) -> str:
    """
    Enforce explicit server-verified `tenant_id` on `/api/v1/investigations*` even for
    `AuthRoleEnum.ADMIN` (matches `build_security_context_from_principal()`).
    """
    raw_tenant = getattr(principal, "tenant_id", None)
    if raw_tenant is None:
        safe_emit_audit_event(
            emitter=emit_audit_event,
            event_type="authz.deny",
            actor=getattr(principal, "username", None),
            actor_role=principal.role.value if hasattr(principal.role, "value") else None,
            resource_type="endpoint",
            resource_id=request.url.path,
            action=request.method,
            outcome="denied",
            correlation_id=correlation_id,
            details={"reason": "missing_principal_tenant", "tenant_id": None},
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Authenticated principal lacks an assigned tenant boundary",
            headers=_dual_correlation_headers(correlation_id),
        )
    try:
        return validate_strict_tenant_id(raw_tenant, allow_none=False)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Authenticated principal has an invalid tenant boundary",
            headers=_dual_correlation_headers(correlation_id),
        ) from exc


def _default_broker_factory(
    principal: AuthenticatedPrincipal,
    security_context: Any,
    *,
    idempotency_ledger: Optional[IdempotencyLedger] = None,
) -> AgentCommunicationBroker:
    del principal
    return build_integrated_specialist_broker(
        security_context=security_context,
        ti_enabled=False,
        idempotency_ledger=idempotency_ledger,
    )


def _default_registry_broker_factory() -> AgentCommunicationBroker:
    from app.agents.specialists.contracts import InvestigationSecurityContext

    # Catalog-only read broker (never executes investigations)
    return build_integrated_specialist_broker(
        security_context=InvestigationSecurityContext(
            tenant_id="catalog-readonly",
            actor_id="registry-catalog",
            actor_role="analyst",
            allow_live_ti_lookups=False,
        ),
        ti_enabled=False,
    )


def _build_handoff_steps(
    payload: InvestigationCreateRequestDTO,
    *,
    investigation_id: str,
) -> List[HandoffStepSpec]:
    steps: List[HandoffStepSpec] = []
    base_refs = list(payload.evidence_refs)
    per_step_payload: Dict[str, Any] = payload.payload.model_dump(
        exclude_none=True, exclude_unset=True
    )
    if payload.alert_id and "alert" not in per_step_payload:
        per_step_payload["alert"] = {"alert_id": payload.alert_id}
        ref = f"alert:{payload.alert_id}"
        if ref not in base_refs and len(base_refs) < 128:
            base_refs.append(ref)

    for idx, agent_id in enumerate(payload.target_agents):
        task_type = (
            payload.task_type
            if payload.task_type is not None
            else AGENT_AUTHORIZED_TASK_MAP[agent_id]
        )
        steps.append(
            HandoffStepSpec(
                task_id=f"{investigation_id}-s{idx}",
                handoff_id=f"hnd-{investigation_id}-s{idx}"[:64],
                agent_id=agent_id.value,
                task_type=task_type.value,
                base_payload=dict(per_step_payload),
                available_evidence_refs=list(base_refs),
                timeout_seconds=payload.timeout_seconds,
                max_retries=0,
            )
        )
    return steps


def build_unmounted_phase5_agents_router(
    *,
    store: Optional[InMemoryInvestigationStore] = None,
    idempotency_ledger: Optional[IdempotencyLedger] = None,
    broker_factory: Optional[BrokerFactoryFn] = None,
    registry_broker_factory: Optional[RegistryBrokerFactoryFn] = None,
) -> APIRouter:
    """
    Build isolated Phase 5 router exposing:
      - `GET /agents`
      - `GET /investigations`
      - `POST /investigations`
      - `GET /investigations/{investigation_id}`

    Mounted strictly inside isolated staging (`APP_ENV='staging'` AND
    `AGENTS_ROUTES_ENABLED is True`) or isolated test apps; never mounted in default
    `development`, `testing`, or `production` applications.
    """
    router = APIRouter(tags=["Phase 5 Multi-Agent (Staging Only)"])
    active_store = store if store is not None else InMemoryInvestigationStore()
    active_ledger = (
        idempotency_ledger if idempotency_ledger is not None else IdempotencyLedger()
    )
    make_broker = (
        broker_factory
        if broker_factory is not None
        else lambda principal, security_context: _default_broker_factory(
            principal, security_context, idempotency_ledger=active_ledger
        )
    )
    make_registry_broker = (
        registry_broker_factory
        if registry_broker_factory is not None
        else _default_registry_broker_factory
    )
    require_read = require_rate_limited_roles(*READ_ACCESS_ROLES)
    require_analyst = require_rate_limited_roles(*ANALYST_OR_HIGHER_ROLES)

    @router.get(
        "/agents",
        status_code=status.HTTP_200_OK,
        response_model=AgentsRegistryResponseDTO,
        summary="List Registered Phase 5 Specialist Agents (Unmounted / Provisional)",
    )
    async def list_registered_agents(
        request: Request,
        principal: AuthenticatedPrincipal = Depends(require_read),
    ) -> Any:
        del principal
        cid = _resolve_correlation_id(request)
        rejected = reject_unknown_query_params(request, frozenset())
        if rejected is not None:
            for k, v in _dual_correlation_headers(cid).items():
                rejected.headers[k] = v
            return rejected
        checked_at = utc_now_iso()
        broker = make_registry_broker()
        entries = broker.supervisor.registry.list_agents()
        body = AgentsRegistryResponseDTO(
            agents=[serialize_registered_agent(e, checked_at=checked_at) for e in entries],
            enabled=True,
            diagnostic_code="ok",
            message="Registered Phase 5 specialist agents",
            checked_at=checked_at,
            correlation_id=cid,
            error=None,
        )
        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content=body.model_dump(mode="json"),
            headers=_dual_correlation_headers(cid),
        )

    @router.get(
        "/investigations",
        status_code=status.HTTP_200_OK,
        response_model=InvestigationListResponseDTO,
        summary="List Tenant-Scoped Multi-Agent Investigations (Unmounted / Provisional)",
    )
    async def list_investigations(
        request: Request,
        principal: AuthenticatedPrincipal = Depends(require_read),
    ) -> Any:
        cid = _resolve_correlation_id(request)
        tenant_id = _require_explicit_principal_tenant(
            request, principal, correlation_id=cid
        )
        rejected = reject_unknown_query_params(request, frozenset({"limit", "offset"}))
        if rejected is not None:
            for k, v in _dual_correlation_headers(cid).items():
                rejected.headers[k] = v
            return rejected
        limit, offset, errors = parse_pagination_params(
            request, default_limit=20, max_limit=100, default_offset=0, max_offset=10_000
        )
        if errors:
            resp = validation_errors_json_response(request, errors)
            for k, v in _dual_correlation_headers(cid).items():
                resp.headers[k] = v
            return resp
        items, total, has_more = active_store.list_for_tenant(
            tenant_id, limit=limit, offset=offset
        )
        body = InvestigationListResponseDTO(
            items=items,
            total=total,
            limit=limit,
            offset=offset,
            has_more=has_more,
            correlation_id=cid,
            error=None,
        )
        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content=body.model_dump(mode="json"),
            headers=_dual_correlation_headers(cid),
        )

    @router.post(
        "/investigations",
        status_code=status.HTTP_200_OK,
        response_model=InvestigationRecordDTO,
        summary="Execute Bounded Multi-Agent Investigation (Unmounted / Provisional)",
    )
    async def create_investigation(
        request: Request,
        body: InvestigationCreateRequestDTO,
        principal: AuthenticatedPrincipal = Depends(require_analyst),
    ) -> Any:
        cid = _resolve_correlation_id(request)
        tenant_id = _require_explicit_principal_tenant(
            request, principal, correlation_id=cid
        )
        rejected = reject_unknown_query_params(request, frozenset())
        if rejected is not None:
            for k, v in _dual_correlation_headers(cid).items():
                rejected.headers[k] = v
            return rejected
        try:
            security_context = build_security_context_from_principal(
                principal, max_timeout_seconds=body.timeout_seconds
            )
        except Exception as exc:
            resp = single_validation_error_response(
                request, field="auth", message=str(exc)
            )
            for k, v in _dual_correlation_headers(cid).items():
                resp.headers[k] = v
            return resp

        investigation_id = f"inv-{uuid.uuid4().hex[:16]}"
        created_at = utc_now_iso()
        steps = _build_handoff_steps(body, investigation_id=investigation_id)

        def _forward_verified_refs(
            prev_result: AgentResultEnvelope, next_step: HandoffStepSpec
        ) -> Dict[str, Any]:
            # Only forward validated step base_payload; verified evidence refs are merged
            # exclusively by `broker.execute_chained_handoff()`.
            del prev_result
            return dict(next_step.base_payload)

        broker = make_broker(principal, security_context)
        chain_summary = await broker.execute_chained_handoff(
            run_id=investigation_id,
            correlation_id=cid,
            tenant_id=tenant_id,
            steps=steps,
            handoff_builder=_forward_verified_refs,
            total_timeout_seconds=body.timeout_seconds,
            idempotency_key=body.idempotency_key,
        )

        record = serialize_chained_handoff_to_investigation(
            chain_summary,
            request_id=cid,
            title=body.title,
            requested_agents=[a.value for a in body.target_agents],
            alert_id=body.alert_id,
            incident_id=body.incident_id,
            created_at=created_at,
        )
        active_store.put(record)

        if chain_summary.status == AgentExecutionStatusEnum.TIMEOUT:
            http_status = status.HTTP_504_GATEWAY_TIMEOUT
        elif chain_summary.status == AgentExecutionStatusEnum.UNAVAILABLE:
            http_status = status.HTTP_503_SERVICE_UNAVAILABLE
        else:
            http_status = status.HTTP_200_OK

        return JSONResponse(
            status_code=http_status,
            content=record.model_dump(mode="json"),
            headers=_dual_correlation_headers(cid),
        )

    @router.get(
        "/investigations/{investigation_id}",
        status_code=status.HTTP_200_OK,
        response_model=InvestigationRecordDTO,
        summary="Get Tenant-Scoped Investigation by ID (Unmounted / Provisional)",
    )
    async def get_investigation_detail(
        request: Request,
        investigation_id: str,
        principal: AuthenticatedPrincipal = Depends(require_read),
    ) -> Any:
        cid = _resolve_correlation_id(request)
        tenant_id = _require_explicit_principal_tenant(
            request, principal, correlation_id=cid
        )
        rejected = reject_unknown_query_params(request, frozenset())
        if rejected is not None:
            for k, v in _dual_correlation_headers(cid).items():
                rejected.headers[k] = v
            return rejected
        if not _ASCII_ID_RE.fullmatch(investigation_id):
            resp = single_validation_error_response(
                request,
                field="path -> investigation_id",
                message="investigation_id must be a strict ASCII identifier (2-64 chars)",
            )
            for k, v in _dual_correlation_headers(cid).items():
                resp.headers[k] = v
            return resp
        record = active_store.get_for_tenant(tenant_id, investigation_id)
        if record is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Investigation not found",
                headers=_dual_correlation_headers(cid),
            )
        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content=record.model_dump(mode="json"),
            headers=_dual_correlation_headers(cid),
        )

    return router


__all__ = [
    "AGENTS_ROUTES_ENABLED_DEFAULT",
    "InMemoryInvestigationStore",
    "PHASE5_CORRELATION_HEADER",
    "build_unmounted_phase5_agents_router",
    "should_mount_phase5_agent_routes",
]
