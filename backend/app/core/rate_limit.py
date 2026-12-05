"""
AutoSOC - Redis-Backed API Rate-Limiting Dependency (Week 7 Days 44-45)

Enforces bounded per-user / per-client rate limits (`REQ-RATE-002/004/005`)
emitting HTTP 429 with explicit `Retry-After` header while failing open cleanly
when Redis is unavailable without crashing endpoints.
"""

from __future__ import annotations

from typing import Any, Callable

from fastapi import Depends, HTTPException, Request, status

from app.auth.rbac import AuthenticatedPrincipal, AuthRoleEnum, require_roles
from app.core.config import settings
from app.services.redis_client import redis_service


def get_rate_limit_redis_service() -> Any:
    """FastAPI dependency provider for testability of Redis rate limiting."""
    return redis_service


async def enforce_authenticated_rate_limit(
    request: Request,
    principal: AuthenticatedPrincipal,
    redis_client: Any,
) -> None:
    """Enforce bounded per-user fixed-window rate limits via Redis."""
    if not settings.WEEK7_RATE_LIMIT_ENABLED:
        return
    scope = f"api:{principal.user_id}:{request.url.path}"
    outcome = await redis_client.check_rate_limit(
        scope,
        limit=settings.WEEK7_RATE_LIMIT_PER_MINUTE,
        window_seconds=60,
    )
    if not outcome.allowed:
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
