"""
AutoSOC - Fail-Closed Authentication & RBAC Dependency Interface (Week 7 Days 44-45)

Defines canonical operator/service RBAC roles aligned with `docs/security/security-baseline.md`
§3.1 and `frontend/src/types/index.ts::AuthRole`, together with strict fail-closed
FastAPI authorization dependencies:
  - Missing/invalid `Authorization: Bearer <token>` -> HTTP 401 Unauthorized.
  - Unconfigured token verifier (JWT dependencies/user schema pending team ADR lock)
    -> fails closed HTTP 401 Unauthorized (never trusts unverified headers or bypasses).
  - Unauthorized role (e.g., `read_only` on `PATCH /alerts/{alert_id}/status`)
    -> HTTP 403 Forbidden with audit trail emission.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import logging
from typing import Callable, FrozenSet, Optional, Protocol, runtime_checkable

from fastapi import Depends, Header, HTTPException, Request, status

from app.audit.logger import emit_audit_event
from app.events.validation import has_unsafe_control_chars

logger = logging.getLogger("autosoc")


class AuthRoleEnum(str, Enum):
    """Canonical RBAC roles matching `security-baseline.md` §3.1 and frontend `AuthRole`."""

    ADMIN = "admin"
    SENIOR_ANALYST = "senior_analyst"
    ANALYST = "analyst"
    READ_ONLY = "read_only"
    SERVICE = "service"
    AGENT = "agent"


READ_ACCESS_ROLES: FrozenSet[AuthRoleEnum] = frozenset(
    {
        AuthRoleEnum.ADMIN,
        AuthRoleEnum.SENIOR_ANALYST,
        AuthRoleEnum.ANALYST,
        AuthRoleEnum.READ_ONLY,
        AuthRoleEnum.SERVICE,
    }
)

ANALYST_OR_HIGHER_ROLES: FrozenSet[AuthRoleEnum] = frozenset(
    {
        AuthRoleEnum.ADMIN,
        AuthRoleEnum.SENIOR_ANALYST,
        AuthRoleEnum.ANALYST,
    }
)


@dataclass(frozen=True)
class AuthenticatedPrincipal:
    """Verified server-side security principal injected by `get_current_principal`."""

    user_id: str
    username: str
    role: AuthRoleEnum
    token_jti: Optional[str] = None


class AuthenticationError(Exception):
    """Raised by a configured `TokenVerifierProtocol` when bearer verification fails."""


@runtime_checkable
class TokenVerifierProtocol(Protocol):
    """Pluggable server-side JWT/session verifier wired once Day 46 Auth ADR lands."""

    async def verify_access_token(self, token: str) -> AuthenticatedPrincipal:
        ...


def get_token_verifier() -> Optional[TokenVerifierProtocol]:
    """
    FastAPI dependency provider returning the active token verifier.
    Returns `None` until PyJWT/password-hashing packages and the `users` table
    receive joint team/maintainer approval (`day43_remediation_report.md` §11).
    """
    return None


def _extract_bearer_token(authorization: Optional[str]) -> str:
    if not isinstance(authorization, str) or not authorization.strip():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if has_unsafe_control_chars(authorization) or len(authorization) > 4096:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authorization header",
            headers={"WWW-Authenticate": "Bearer"},
        )
    parts = authorization.strip().split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Bearer authentication token required",
            headers={"WWW-Authenticate": "Bearer"},
        )
    token = parts[1].strip()
    if any(ch.isspace() for ch in token):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid bearer token format",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return token


async def get_current_principal(
    request: Request,
    authorization: Optional[str] = Header(default=None),
    verifier: Optional[TokenVerifierProtocol] = Depends(get_token_verifier),
) -> AuthenticatedPrincipal:
    """
    Resolve the authenticated server-side principal fail-closed (`HTTP 401`).
    Never trusts client-supplied role headers or silently downgrades to anonymous access.
    """
    cid = getattr(getattr(request, "state", None), "correlation_id", None)
    token = _extract_bearer_token(authorization)

    if verifier is None:
        emit_audit_event(
            event_type="auth.verify_failed",
            actor=None,
            resource_type="endpoint",
            resource_id=request.url.path,
            action=request.method,
            outcome="denied",
            correlation_id=cid,
            details={"reason": "auth_provider_unconfigured"},
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication service is not configured",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        principal = await verifier.verify_access_token(token)
    except HTTPException:
        raise
    except Exception as exc:
        logger.warning(
            "Bearer token verification rejected on %s %s (%s).",
            request.method,
            request.url.path,
            type(exc).__name__,
        )
        emit_audit_event(
            event_type="auth.verify_failed",
            actor=None,
            resource_type="endpoint",
            resource_id=request.url.path,
            action=request.method,
            outcome="denied",
            correlation_id=cid,
            details={"reason": "invalid_or_expired_token"},
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired credentials",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    if not isinstance(principal, AuthenticatedPrincipal) or not isinstance(
        principal.role, AuthRoleEnum
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid principal identity",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return principal


def require_roles(
    *allowed_roles: AuthRoleEnum,
) -> Callable[..., AuthenticatedPrincipal]:
    """Build a FastAPI RBAC dependency enforcing explicit server-side role membership."""
    allowed_set = frozenset(allowed_roles)

    async def _enforce_role(
        request: Request,
        principal: AuthenticatedPrincipal = Depends(get_current_principal),
    ) -> AuthenticatedPrincipal:
        cid = getattr(getattr(request, "state", None), "correlation_id", None)
        if principal.role not in allowed_set:
            emit_audit_event(
                event_type="authz.deny",
                actor=principal.username,
                actor_role=principal.role.value,
                resource_type="endpoint",
                resource_id=request.url.path,
                action=request.method,
                outcome="denied",
                correlation_id=cid,
                details={
                    "required_roles": sorted(r.value for r in allowed_set),
                },
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions",
            )
        return principal

    return _enforce_role
