"""
AutoSOC Phase 5 — Specialist Interface & Phase 4 Provider Integration Bridge (Week 17 · Day 116).

Connects DJ's `AgentCommunicationBroker` and `MultiAgentSupervisor` to:
  1. Team specialist-agent interfaces (duck-typed adapter matching Pranjal's
     `PROPOSED_SHARED_CONTRACT_V1` without copying or modifying specialist modules).
  2. Existing Phase 4 `LLMRuntimeService` read-only status/health boundary without
     modifying any file under `backend/app/llm/`.
"""

from __future__ import annotations

from typing import Any, Awaitable, Callable, FrozenSet, List, Mapping, Optional, Protocol

from pydantic import ValidationError

from app.agents.communication import AgentCommunicationBroker
from app.agents.contracts import (
    AGENT_AUTHORIZED_TASK_MAP,
    AGENT_TIMEOUT_BUDGETS_SECONDS,
    AgentErrorCategoryEnum,
    AgentErrorInfo,
    AgentExecutionStatusEnum,
    AgentResultEnvelope,
    AgentTaskEnvelope,
    SpecialistAgentIdEnum,
    sanitize_agent_error_message,
)
from app.agents.registry import AgentHandlerFn, AgentRegistry
from app.agents.supervisor import MultiAgentSupervisor
from app.auth.rbac import ANALYST_OR_HIGHER_ROLES, AuthenticatedPrincipal, AuthRoleEnum
from app.knowledge.contracts import validate_strict_tenant_id


class LLMStatusReaderProtocol(Protocol):
    """Read-only structural interface matching Phase 4 `LLMRuntimeService.get_status()`."""

    async def get_status(self) -> Any: ...


_SPECIALIST_OUTCOME_TO_LIFECYCLE: Mapping[str, AgentExecutionStatusEnum] = {
    "completed": AgentExecutionStatusEnum.COMPLETED,
    "insufficient_evidence": AgentExecutionStatusEnum.COMPLETED,
    "unavailable": AgentExecutionStatusEnum.UNAVAILABLE,
    "rejected": AgentExecutionStatusEnum.FAILED,
    "unsupported_task": AgentExecutionStatusEnum.FAILED,
    "timeout": AgentExecutionStatusEnum.TIMEOUT,
    "error": AgentExecutionStatusEnum.FAILED,
}


class Phase4ProviderHealthBridge:
    """
    Fail-closed read-only bridge to Phase 4's `LLMRuntimeService` status interface.
    Translates disabled/unavailable/errored providers into structured `AgentErrorInfo`.
    """

    def __init__(self, llm_service: Optional[LLMStatusReaderProtocol] = None) -> None:
        self._llm_service = llm_service

    async def check_provider_ready(self) -> tuple[bool, Optional[AgentErrorInfo]]:
        if self._llm_service is None:
            return False, AgentErrorInfo(
                category=AgentErrorCategoryEnum.DEPENDENCY_UNAVAILABLE,
                message="LLM provider service is not configured",
                retryable=False,
                code="provider_unconfigured",
            )
        try:
            st = await self._llm_service.get_status()
        except Exception as exc:
            return False, AgentErrorInfo(
                category=AgentErrorCategoryEnum.DEPENDENCY_UNAVAILABLE,
                message=sanitize_agent_error_message(f"Provider status check failed: {type(exc).__name__}"),
                retryable=True,
                code="provider_status_error",
            )
        enabled = bool(getattr(st, "enabled", False))
        available = bool(getattr(st, "available", False))
        if not enabled or not available:
            raw_status = str(getattr(getattr(st, "status", None), "value", getattr(st, "status", "unavailable")))
            return False, AgentErrorInfo(
                category=AgentErrorCategoryEnum.DEPENDENCY_UNAVAILABLE,
                message=f"LLM provider is not ready ({sanitize_agent_error_message(raw_status)})",
                retryable=enabled,
                code="provider_unavailable" if enabled else "provider_disabled",
            )
        return True, None


def build_specialist_adapter_handler(
    specialist_callable: Callable[[AgentTaskEnvelope], Awaitable[Any]],
    *,
    provider_bridge: Optional[Phase4ProviderHealthBridge] = None,
    require_provider_ready: bool = False,
) -> AgentHandlerFn:
    """
    Wrap a team specialist callable (returning `AgentResultEnvelope` or a duck-typed
    Pranjal `SpecialistTaskResponse`-compatible object/dict) with provider readiness checks,
    outcome normalization, and strict authorization locking.
    """

    async def _adapted(envelope: AgentTaskEnvelope) -> AgentResultEnvelope:
        if require_provider_ready:
            bridge = provider_bridge or Phase4ProviderHealthBridge(None)
            ready, err = await bridge.check_provider_ready()
            if not ready:
                return AgentResultEnvelope(
                    run_id=envelope.run_id,
                    correlation_id=envelope.correlation_id,
                    task_id=envelope.task_id,
                    agent_id=envelope.agent_id,
                    task_type=envelope.task_type,
                    tenant_id=envelope.tenant_id,
                    status=AgentExecutionStatusEnum.UNAVAILABLE,
                    error=err
                    or AgentErrorInfo(
                        category=AgentErrorCategoryEnum.DEPENDENCY_UNAVAILABLE,
                        message="LLM provider unavailable",
                        retryable=True,
                    ),
                    advisory_only=True,
                    action_authorization_granted=False,
                )

        raw = await specialist_callable(envelope)
        if isinstance(raw, AgentResultEnvelope):
            return raw

        # Duck-type mapping for SpecialistTaskResponse-compatible objects or dicts
        if hasattr(raw, "model_dump"):
            payload = raw.model_dump(mode="json")
        elif isinstance(raw, Mapping):
            payload = dict(raw)
        else:
            # Return non-envelope object so supervisor rejects it as malformed output
            return raw  # type: ignore[return-value]

        raw_status = str(payload.get("status", "")).strip().lower()
        if raw_status not in _SPECIALIST_OUTCOME_TO_LIFECYCLE:
            return raw  # type: ignore[return-value]
        mapped_status = _SPECIALIST_OUTCOME_TO_LIFECYCLE[raw_status]
        err_info: Optional[AgentErrorInfo] = None
        if mapped_status != AgentExecutionStatusEnum.COMPLETED:
            raw_err = payload.get("error") if isinstance(payload.get("error"), Mapping) else {}
            raw_cat = str(raw_err.get("category", "internal_error")).strip().lower()
            try:
                cat_enum = AgentErrorCategoryEnum(raw_cat)
            except ValueError:
                cat_enum = AgentErrorCategoryEnum.INTERNAL_ERROR
            err_info = AgentErrorInfo(
                category=cat_enum,
                message=str(raw_err.get("message") or f"Specialist returned status '{raw_status}'"),
                retryable=bool(raw_err.get("retryable", False))
                if isinstance(raw_err.get("retryable", False), bool)
                else False,
            )

        return AgentResultEnvelope(
            run_id=str(payload.get("request_id", envelope.run_id)),
            correlation_id=envelope.correlation_id,
            task_id=envelope.task_id,
            agent_id=str(payload.get("agent_id", envelope.agent_id)),
            task_type=str(payload.get("task_type", envelope.task_type)),
            tenant_id=str(payload.get("tenant_id", envelope.tenant_id)),
            status=mapped_status,
            summary=str(payload.get("summary", "")),
            data={
                "specialist_status": raw_status,
                "evidence_sufficiency": payload.get("evidence_sufficiency"),
            },
            error=err_info,
            advisory_only=True,
            action_authorization_granted=False,
        )

    return _adapted


def build_default_specialist_broker(
    specialist_handlers: Mapping[SpecialistAgentIdEnum, AgentHandlerFn],
    *,
    llm_service: Optional[LLMStatusReaderProtocol] = None,
    require_provider_ready: bool = False,
) -> AgentCommunicationBroker:
    """Register supplied canonical specialist handlers into a fresh bounded broker."""
    reg = AgentRegistry()
    bridge = Phase4ProviderHealthBridge(llm_service)
    for agent_id, handler in specialist_handlers.items():
        task_type = AGENT_AUTHORIZED_TASK_MAP[agent_id]
        reg.register(
            agent_id=agent_id.value,
            supported_task_types=(task_type.value,),
            handler=build_specialist_adapter_handler(
                handler,
                provider_bridge=bridge,
                require_provider_ready=require_provider_ready,
            ),
        )
    return AgentCommunicationBroker(MultiAgentSupervisor(reg))


_UNTRUSTED_IDENTITY_OVERRIDE_KEYS: FrozenSet[str] = frozenset(
    {
        "security_context",
        "actor_id",
        "actor_role",
        "allow_live_ti_lookups",
        "tenant_override",
        "requested_tenant_id",
    }
)


def _find_identity_override_key(obj: Any, *, depth: int = 0) -> Optional[str]:
    """Recursively reject untrusted payload keys trying to override server security context."""
    if depth > 16:
        return "excessive_depth"
    if isinstance(obj, Mapping):
        for key, value in obj.items():
            norm = str(key).strip().lower()
            if norm in _UNTRUSTED_IDENTITY_OVERRIDE_KEYS:
                return norm
            nested = _find_identity_override_key(value, depth=depth + 1)
            if nested is not None:
                return nested
    elif isinstance(obj, list):
        for item in obj:
            nested = _find_identity_override_key(item, depth=depth + 1)
            if nested is not None:
                return nested
    return None


def _derive_independent_allowed_refs(
    envelope: AgentTaskEnvelope,
    *,
    server_tenant: str,
    rag_bundle: Optional[Any],
    mitre_kb: Optional[Any],
) -> List[str]:
    """
    Independently compute allowed canonical evidence references strictly from the
    request envelope, trusted server-side RAG bundle, and offline MITRE catalog so
    `validate_specialist_output()` cannot be bypassed by fabricated specialist outputs.
    """
    from app.mitre.contracts import normalize_mitre_tactic_id, normalize_mitre_technique_id
    from app.mitre.knowledge import MitreAttackKnowledgeBase
    from app.threat_intelligence.knowledge_contracts import (
        compute_canonical_ioc_id,
        normalize_ioc_value,
    )

    allowed: List[str] = list(envelope.available_evidence_refs)

    def _add(ref: str) -> None:
        if ref and ref not in allowed:
            allowed.append(ref)

    payload = envelope.payload
    alert = payload.get("alert")
    if isinstance(alert, Mapping):
        raw_aid = alert.get("alert_id") or alert.get("id")
        if isinstance(raw_aid, str) and raw_aid.strip():
            _add(f"alert:{raw_aid.strip()}")

    raw_events = payload.get("events")
    if isinstance(raw_events, list):
        for idx, ev in enumerate(raw_events):
            if not isinstance(ev, Mapping):
                continue
            ev_id = str(ev.get("event_id") or "").strip()
            if ev_id:
                _add(f"event:{ev_id}")
            else:
                _add(f"event:triage-ev-{idx + 1}")
                _add(f"event:log-ev-{idx + 1}")

    raw_detections = payload.get("detections")
    if isinstance(raw_detections, list):
        for d_idx, det in enumerate(raw_detections):
            if not isinstance(det, Mapping):
                continue
            det_id = str(det.get("detection_id") or det.get("id") or f"det-{d_idx + 1}").strip()
            if det_id:
                _add(f"detection:{det_id}")

    raw_iocs = payload.get("iocs")
    if isinstance(raw_iocs, list):
        for item in raw_iocs:
            if not isinstance(item, Mapping):
                continue
            raw_type = item.get("ioc_type")
            raw_val = item.get("value")
            if isinstance(raw_type, str) and isinstance(raw_val, str):
                try:
                    norm = normalize_ioc_value(raw_type, raw_val)
                    ioc_id = compute_canonical_ioc_id(norm.ioc_type, norm.canonical_value)
                    _add(f"ioc:{ioc_id}")
                except ValueError:
                    continue

    raw_tids = payload.get("technique_ids")
    raw_tactics = payload.get("tactic_ids")
    if isinstance(raw_tids, list) or isinstance(raw_tactics, list):
        kb = mitre_kb if mitre_kb is not None else MitreAttackKnowledgeBase()
        if isinstance(raw_tids, list):
            for raw_tid in raw_tids[:32]:
                try:
                    canon_tid = normalize_mitre_technique_id(str(raw_tid))
                except ValueError:
                    continue
                rec = kb.get_technique(canon_tid)
                if rec is not None and not rec.revoked:
                    _add(f"mitre:{rec.technique_id}")
        if isinstance(raw_tactics, list):
            for raw_tac in raw_tactics[:14]:
                try:
                    canon_tac = normalize_mitre_tactic_id(str(raw_tac))
                except ValueError:
                    continue
                tac_rec = kb.get_tactic(canon_tac)
                if tac_rec is None:
                    continue
                for tech in kb.list_techniques(tactic_id=canon_tac, limit=16):
                    if not tech.revoked:
                        _add(f"mitre:{tech.technique_id}")

    if rag_bundle is not None:
        for ch in getattr(rag_bundle, "chunks", ()):
            if (
                getattr(ch, "tenant_id", None) == server_tenant
                and getattr(ch, "is_operational_eligible", False)
                and getattr(ch, "is_expired", None) is False
                and getattr(ch, "revoked", None) is False
                and getattr(ch, "is_untrusted_data", None) is False
            ):
                _add(str(getattr(ch, "evidence_ref_id", "")))

    return allowed


def build_security_context_from_principal(
    principal: AuthenticatedPrincipal,
    *,
    max_timeout_seconds: float = 10.0,
) -> Any:
    """
    Derive Pranjal's immutable `InvestigationSecurityContext` strictly from a
    server-verified `AuthenticatedPrincipal`. Fails closed on inactive users,
    non-analyst roles (`read_only`, `service`, `agent`), missing/invalid `tenant_id`,
    and always locks `allow_live_ti_lookups=False`.
    """
    from app.agents.specialists.contracts import InvestigationSecurityContext

    if not isinstance(principal, AuthenticatedPrincipal):
        raise ValueError("AuthenticatedPrincipal required to build security context")
    if principal.is_active is not True:
        raise ValueError("Inactive principals cannot initiate specialist investigations")
    if principal.role not in ANALYST_OR_HIGHER_ROLES:
        raise ValueError(
            f"Role '{principal.role.value}' is not authorized for specialist investigations"
        )
    tenant_id = validate_strict_tenant_id(principal.tenant_id, allow_none=False)
    role_map: Mapping[AuthRoleEnum, str] = {
        AuthRoleEnum.ANALYST: "analyst",
        AuthRoleEnum.SENIOR_ANALYST: "senior_analyst",
        AuthRoleEnum.ADMIN: "admin",
    }
    return InvestigationSecurityContext(
        tenant_id=tenant_id,
        actor_id=principal.user_id,
        actor_role=role_map[principal.role],  # type: ignore[arg-type]
        allow_live_ti_lookups=False,
        max_timeout_seconds=max_timeout_seconds,
    )


def _adapter_failure_envelope(
    envelope: AgentTaskEnvelope,
    *,
    tenant_id: str,
    status: AgentExecutionStatusEnum,
    category: AgentErrorCategoryEnum,
    message: str,
    code: str,
    retryable: bool = False,
) -> AgentResultEnvelope:
    return AgentResultEnvelope(
        run_id=envelope.run_id,
        correlation_id=envelope.correlation_id,
        task_id=envelope.task_id,
        agent_id=envelope.agent_id,
        task_type=envelope.task_type,
        tenant_id=tenant_id,
        status=status,
        summary="",
        data={},
        error=AgentErrorInfo(
            category=category,
            message=sanitize_agent_error_message(message),
            retryable=retryable,
            code=code,
        ),
        advisory_only=True,
        action_authorization_granted=False,
    )


def build_real_specialist_adapter(
    specialist: Any,
    *,
    security_context: Any,
    provider_bridge: Optional[Phase4ProviderHealthBridge] = None,
    require_provider_ready: bool = False,
    rag_bundle: Optional[Any] = None,
    mitre_kb: Optional[Any] = None,
) -> AgentHandlerFn:
    """
    Canonical central integration adapter bridging DJ's `AgentTaskEnvelope` to Pranjal's
    `SecuritySpecialistProtocol` (`SpecialistTaskRequest` -> `SpecialistTaskResponse`).

    Enforces:
      - Server-derived `InvestigationSecurityContext` (never overridable by untrusted payload).
      - Tenant parity across envelope, security context, optional RAG bundle, and response.
      - Per-specialist timeout ceiling clamping.
      - Independent post-execution `validate_specialist_output()` verification before
        results enter orchestration aggregation.
      - Immutable `advisory_only=True` and `action_authorization_granted=False`.
    """
    from app.agents.specialists.contracts import (
        SpecialistTaskRequest,
        validate_specialist_output,
    )

    server_tenant = str(security_context.tenant_id)

    async def _adapted(envelope: AgentTaskEnvelope) -> AgentResultEnvelope:
        if not isinstance(envelope, AgentTaskEnvelope):
            raise TypeError("Specialist adapter requires a validated AgentTaskEnvelope")

        if envelope.tenant_id != server_tenant:
            return _adapter_failure_envelope(
                envelope,
                tenant_id=envelope.tenant_id,
                status=AgentExecutionStatusEnum.FAILED,
                category=AgentErrorCategoryEnum.TENANT_ISOLATION_VIOLATION,
                message="Envelope tenant_id conflicts with server-derived security context",
                code="envelope_context_tenant_mismatch",
            )

        override_key = _find_identity_override_key(envelope.payload)
        if override_key is not None:
            cat = (
                AgentErrorCategoryEnum.TENANT_ISOLATION_VIOLATION
                if "tenant" in override_key
                else AgentErrorCategoryEnum.INVALID_INPUT
            )
            return _adapter_failure_envelope(
                envelope,
                tenant_id=server_tenant,
                status=AgentExecutionStatusEnum.FAILED,
                category=cat,
                message=f"Untrusted payload cannot override security context field '{override_key}'",
                code="security_context_override_rejected",
            )

        if (
            "tenant_id" in envelope.payload
            and envelope.payload["tenant_id"] != server_tenant
        ):
            return _adapter_failure_envelope(
                envelope,
                tenant_id=server_tenant,
                status=AgentExecutionStatusEnum.FAILED,
                category=AgentErrorCategoryEnum.TENANT_ISOLATION_VIOLATION,
                message="Payload tenant_id conflicts with server-derived security context",
                code="payload_tenant_mismatch",
            )

        if require_provider_ready:
            bridge = provider_bridge or Phase4ProviderHealthBridge(None)
            ready, err = await bridge.check_provider_ready()
            if not ready:
                return AgentResultEnvelope(
                    run_id=envelope.run_id,
                    correlation_id=envelope.correlation_id,
                    task_id=envelope.task_id,
                    agent_id=envelope.agent_id,
                    task_type=envelope.task_type,
                    tenant_id=server_tenant,
                    status=AgentExecutionStatusEnum.UNAVAILABLE,
                    error=err
                    or AgentErrorInfo(
                        category=AgentErrorCategoryEnum.DEPENDENCY_UNAVAILABLE,
                        message="LLM provider unavailable",
                        retryable=True,
                    ),
                    advisory_only=True,
                    action_authorization_granted=False,
                )

        # Clamp timeout strictly to min(envelope, security_context, specialist ceiling)
        try:
            canon_id = SpecialistAgentIdEnum(envelope.agent_id)
            _, spec_ceiling = AGENT_TIMEOUT_BUDGETS_SECONDS[canon_id]
        except ValueError:
            return _adapter_failure_envelope(
                envelope,
                tenant_id=server_tenant,
                status=AgentExecutionStatusEnum.FAILED,
                category=AgentErrorCategoryEnum.UNSUPPORTED_TASK,
                message="Unsupported specialist agent identifier",
                code="unsupported_agent_id",
            )

        effective_timeout = min(
            float(envelope.limits.timeout_seconds),
            float(security_context.max_timeout_seconds),
            float(spec_ceiling),
        )

        # Build strict SpecialistTaskRequest (`request_id` = per-task ID, `investigation_id` = run ID)
        try:
            req = SpecialistTaskRequest(
                request_id=envelope.task_id,
                investigation_id=envelope.run_id,
                agent_id=specialist.agent_id,
                task_type=envelope.task_type,
                security_context=security_context,
                requested_tenant_id=envelope.tenant_id,
                payload=dict(envelope.payload),
                available_evidence_refs=list(envelope.available_evidence_refs),
                rag_bundle=rag_bundle,
                timeout_seconds=effective_timeout,
            )
        except ValidationError as exc:
            first_msg = (
                exc.errors()[0].get("msg", "Invalid specialist task request")
                if exc.errors()
                else "Invalid specialist task request"
            )
            return _adapter_failure_envelope(
                envelope,
                tenant_id=server_tenant,
                status=AgentExecutionStatusEnum.FAILED,
                category=AgentErrorCategoryEnum.INVALID_INPUT,
                message=first_msg,
                code="invalid_specialist_request",
            )

        raw_resp = await specialist.execute(req)

        # Independent post-execution output validation against request-derived evidence allowlist
        allowed_refs = _derive_independent_allowed_refs(
            envelope,
            server_tenant=server_tenant,
            rag_bundle=rag_bundle,
            mitre_kb=mitre_kb,
        )
        gate = validate_specialist_output(
            raw_resp,
            security_context=security_context,
            allowed_evidence_refs=allowed_refs,
            mitre_kb=mitre_kb,
        )
        if not gate.valid or gate.validated_response is None:
            gate_err = gate.error
            try:
                cat_enum = (
                    AgentErrorCategoryEnum(gate_err.category.value)
                    if gate_err is not None
                    else AgentErrorCategoryEnum.INVALID_OUTPUT
                )
            except ValueError:
                cat_enum = AgentErrorCategoryEnum.INVALID_OUTPUT
            return _adapter_failure_envelope(
                envelope,
                tenant_id=server_tenant,
                status=AgentExecutionStatusEnum.FAILED,
                category=cat_enum,
                message=(
                    gate_err.message
                    if gate_err is not None
                    else "Specialist output failed independent validation gate"
                ),
                code=gate_err.code if gate_err is not None else "specialist_output_rejected",
                retryable=False,
            )

        validated = gate.validated_response
        if (
            validated.request_id != envelope.task_id
            or validated.investigation_id != envelope.run_id
            or validated.agent_id.value != envelope.agent_id
            or validated.tenant_id != server_tenant
        ):
            return _adapter_failure_envelope(
                envelope,
                tenant_id=server_tenant,
                status=AgentExecutionStatusEnum.FAILED,
                category=AgentErrorCategoryEnum.TENANT_ISOLATION_VIOLATION,
                message="Specialist response identifiers conflicted with dispatched envelope",
                code="specialist_response_identity_mismatch",
            )

        raw_status = validated.status.value
        mapped_status = _SPECIALIST_OUTCOME_TO_LIFECYCLE.get(
            raw_status, AgentExecutionStatusEnum.FAILED
        )

        err_info: Optional[AgentErrorInfo] = None
        if mapped_status != AgentExecutionStatusEnum.COMPLETED:
            sp_err = validated.error
            if sp_err is not None:
                try:
                    cat_enum = AgentErrorCategoryEnum(sp_err.category.value)
                except ValueError:
                    cat_enum = AgentErrorCategoryEnum.INTERNAL_ERROR
                err_info = AgentErrorInfo(
                    category=cat_enum,
                    message=sp_err.message,
                    retryable=sp_err.retryable,
                    code=sp_err.code,
                )
            else:
                err_info = AgentErrorInfo(
                    category=AgentErrorCategoryEnum.INTERNAL_ERROR,
                    message=f"Specialist returned non-completed status '{raw_status}'",
                    retryable=False,
                    code=f"specialist_{raw_status}",
                )

        # Strip unverified finding arrays when specialist returned a failure/unavailable state
        is_failed = mapped_status != AgentExecutionStatusEnum.COMPLETED
        payload_data = validated.model_dump(mode="json")
        return AgentResultEnvelope(
            run_id=validated.investigation_id,
            correlation_id=envelope.correlation_id,
            task_id=validated.request_id,
            agent_id=validated.agent_id.value,
            task_type=validated.task_type,
            tenant_id=server_tenant,
            status=mapped_status,
            summary="" if is_failed else validated.summary,
            data={
                "schema_version": validated.schema_version,
                "specialist_status": raw_status,
                "evidence_sufficiency": validated.evidence_sufficiency.value,
                "deterministic_severity": None if is_failed else validated.deterministic_severity,
                "observed_events": [] if is_failed else payload_data["observed_events"],
                "suspected_behaviors": [] if is_failed else payload_data["suspected_behaviors"],
                "ioc_findings": [] if is_failed else payload_data["ioc_findings"],
                "mitre_context": [] if is_failed else payload_data["mitre_context"],
                "evidence_refs_used": [] if is_failed else payload_data["evidence_refs_used"],
                "untrusted_input_flags": payload_data["untrusted_input_flags"],
                "specialist_duration_ms": validated.duration_ms,
            },
            error=err_info,
            advisory_only=True,
            action_authorization_granted=False,
        )

    return _adapted


def build_integrated_specialist_broker(
    *,
    security_context: Any,
    ti_registry: Optional[Any] = None,
    ti_enabled: bool = False,
    mitre_kb: Optional[Any] = None,
    llm_service: Optional[LLMStatusReaderProtocol] = None,
    require_provider_ready: bool = False,
    rag_bundles: Optional[Mapping[SpecialistAgentIdEnum, Any]] = None,
    idempotency_ledger: Optional[Any] = None,
) -> AgentCommunicationBroker:
    """
    Register all six canonical Pranjal security specialists behind DJ's bounded
    `AgentRegistry`, `MultiAgentSupervisor`, and `AgentCommunicationBroker` using
    server-derived `InvestigationSecurityContext` and independent output validation.
    """
    from app.agents.specialists import build_default_security_specialists

    specialists = build_default_security_specialists(
        ti_registry=ti_registry,
        ti_enabled=ti_enabled,
        mitre_kb=mitre_kb,
    )
    reg = AgentRegistry()
    bridge = Phase4ProviderHealthBridge(llm_service)
    bundle_map = rag_bundles or {}
    for sp_agent_id, specialist in specialists.items():
        dj_agent_id = SpecialistAgentIdEnum(sp_agent_id.value)
        task_type = AGENT_AUTHORIZED_TASK_MAP[dj_agent_id]
        reg.register(
            agent_id=dj_agent_id.value,
            supported_task_types=(task_type.value,),
            handler=build_real_specialist_adapter(
                specialist,
                security_context=security_context,
                provider_bridge=bridge,
                require_provider_ready=require_provider_ready,
                rag_bundle=bundle_map.get(dj_agent_id),
                mitre_kb=mitre_kb,
            ),
        )
    return AgentCommunicationBroker(
        MultiAgentSupervisor(reg), idempotency_ledger=idempotency_ledger
    )


__all__ = [
    "LLMStatusReaderProtocol",
    "Phase4ProviderHealthBridge",
    "build_default_specialist_broker",
    "build_integrated_specialist_broker",
    "build_real_specialist_adapter",
    "build_security_context_from_principal",
    "build_specialist_adapter_handler",
]
