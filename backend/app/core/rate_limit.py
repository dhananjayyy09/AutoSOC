"""
AutoSOC - Redis-Backed API Rate-Limiting & Staged Event Auth Dependencies (Week 7 Days 44-47)

Enforces bounded per-user and per-IP rate limits (`REQ-RATE-002/004/005`)
emitting HTTP 429 with explicit `Retry-After` header and sanitized audit events,
while failing open cleanly when Redis is unavailable without crashing handlers.
Also houses the staged `AUTH_ENFORCE_EVENT_ROUTES` dependencies for `/api/v1/events*`.
"""

from __future__ import annotations

import re
from typing import Any, Callable, Optional

from fastapi import Depends, Header, HTTPException, Request, status

from app.audit.logger import emit_audit_event, safe_emit_audit_event
from app.auth.rbac import (
    ENRICHMENT_WRITE_ROLES,
    INGESTION_ROLES,
    READ_ACCESS_ROLES,
    AuthenticatedPrincipal,
    AuthRoleEnum,
    TokenVerifierProtocol,
    enforce_role_membership,
    get_current_principal,
    get_event_auth_enforced,
    get_token_verifier,
    require_roles,
)
from app.core.config import settings
from app.services.redis_client import redis_service


def get_rate_limit_redis_service() -> Any:
    """FastAPI dependency provider for testability of Redis rate limiting."""
    return redis_service


def _extract_client_scope_ip(request: Request) -> str:
    client = getattr(request, "client", None)
    host = getattr(client, "host", None) if client is not None else None
    if isinstance(host, str) and host.strip():
        return host.strip()[:64]
    return "unknown"


_SAFE_TENANT_SCOPE_RE = re.compile(r"^[a-z0-9][a-z0-9._:-]{0,63}$")


def build_rate_limit_scope(
    request: Request,
    principal: AuthenticatedPrincipal,
) -> str:
    """
    Build a deterministic Redis rate-limit key isolated per authenticated tenant
    (when bound on the principal), user, and endpoint path.
    """
    raw_tenant = getattr(principal, "tenant_id", None)
    if raw_tenant is None:
        return f"api:{principal.user_id}:{request.url.path}"
    if not isinstance(raw_tenant, str) or any(
        ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in raw_tenant
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid authenticated tenant context",
        )
    cleaned_tenant = raw_tenant.strip().lower()
    if not _SAFE_TENANT_SCOPE_RE.fullmatch(cleaned_tenant):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid authenticated tenant context",
        )
    return f"api:tenant:{cleaned_tenant}:{principal.user_id}:{request.url.path}"


async def enforce_authenticated_rate_limit(
    request: Request,
    principal: AuthenticatedPrincipal,
    redis_client: Any,
) -> None:
    """Enforce bounded per-user/per-tenant fixed-window rate limits via Redis."""
    if not settings.WEEK7_RATE_LIMIT_ENABLED:
        return
    scope = build_rate_limit_scope(request, principal)
    outcome = await redis_client.check_rate_limit(
        scope,
        limit=settings.WEEK7_RATE_LIMIT_PER_MINUTE,
        window_seconds=60,
    )
    if not outcome.allowed:
        cid = getattr(getattr(request, "state", None), "correlation_id", None)
        safe_emit_audit_event(
            emitter=emit_audit_event,
            event_type="rate_limit.exceeded",
            actor=principal.username,
            actor_role=principal.role.value,
            resource_type="endpoint",
            resource_id=request.url.path,
            action=request.method,
            outcome="denied",
            correlation_id=cid,
            details={"scope_type": "authenticated_user", "limit": settings.WEEK7_RATE_LIMIT_PER_MINUTE},
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded",
            headers={"Retry-After": str(max(1, outcome.retry_after_seconds))},
        )


async def enforce_ip_rate_limit(
    request: Request,
    redis_client: Any,
    *,
    scope_prefix: str = "auth_login",
    limit: Optional[int] = None,
    window_seconds: int = 60,
) -> None:
    """Enforce bounded per-client-IP rate limit (e.g. 10/min on login/refresh routes)."""
    if not settings.WEEK7_RATE_LIMIT_ENABLED:
        return
    effective_limit = int(limit if limit is not None else settings.WEEK7_AUTH_RATE_LIMIT_PER_MINUTE)
    client_ip = _extract_client_scope_ip(request)
    scope = f"{scope_prefix}:{client_ip}:{request.url.path}"
    outcome = await redis_client.check_rate_limit(
        scope,
        limit=effective_limit,
        window_seconds=window_seconds,
    )
    if not outcome.allowed:
        cid = getattr(getattr(request, "state", None), "correlation_id", None)
        safe_emit_audit_event(
            emitter=emit_audit_event,
            event_type="rate_limit.exceeded",
            actor=None,
            resource_type="endpoint",
            resource_id=request.url.path,
            action=request.method,
            outcome="denied",
            correlation_id=cid,
            details={"scope_type": scope_prefix, "limit": effective_limit},
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded",
            headers={"Retry-After": str(max(1, outcome.retry_after_seconds))},
        )


def require_rate_limited_roles(
    *allowed_roles: AuthRoleEnum,
) -> Callable[..., AuthenticatedPrincipal]:
    """Combine server-side RBAC enforcement with Redis rate limiting cleanly."""
    role_dep = require_roles(*allowed_roles)

    async def _dependency(
        request: Request,
        principal: AuthenticatedPrincipal = Depends(role_dep),
        redis_client: Any = Depends(get_rate_limit_redis_service),
    ) -> AuthenticatedPrincipal:
        await enforce_authenticated_rate_limit(request, principal, redis_client)
        return principal

    return _dependency


def require_optional_rate_limited_roles(
    *allowed_roles: AuthRoleEnum,
) -> Callable[..., Optional[AuthenticatedPrincipal]]:
    """
    Staged authentication/RBAC dependency gated by `get_event_auth_enforced`
    (`AUTH_ENFORCE_EVENT_ROUTES`). When disabled (default), returns `None` for
    Day 27 compatibility; when enabled, enforces verified bearer auth, role
    membership, and Redis rate limiting fail-closed.
    """
    allowed_set = frozenset(allowed_roles)

    async def _optional_dependency(
        request: Request,
        authorization: Optional[str] = Header(default=None),
        verifier: Optional[TokenVerifierProtocol] = Depends(get_token_verifier),
        auth_enforced: bool = Depends(get_event_auth_enforced),
        redis_client: Any = Depends(get_rate_limit_redis_service),
    ) -> Optional[AuthenticatedPrincipal]:
        if not auth_enforced:
            return None
        principal = await get_current_principal(
            request,
            authorization=authorization,
            verifier=verifier,
        )
        enforce_role_membership(request, principal, allowed_set)
        await enforce_authenticated_rate_limit(request, principal, redis_client)
        return principal

    return _optional_dependency


require_optional_event_read_principal = require_optional_rate_limited_roles(
    *READ_ACCESS_ROLES
)
require_optional_event_ingest_principal = require_optional_rate_limited_roles(
    *INGESTION_ROLES
)
require_optional_event_enrich_principal = require_optional_rate_limited_roles(
    *ENRICHMENT_WRITE_ROLES
)
