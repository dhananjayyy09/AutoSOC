"""
AutoSOC - Fail-Closed Authentication & RBAC Dependency Interface (Week 7 Days 44-47)

Defines canonical operator/service RBAC roles aligned with `docs/security/security-baseline.md`
§3.1 and `frontend/src/types/index.ts::AuthRole`, together with strict fail-closed
FastAPI authorization dependencies:
  - Missing/invalid `Authorization: Bearer <token>` -> HTTP 401 Unauthorized.
  - Unconfigured token verifier (JWT dependencies/user schema pending Decision #6 lock)
    -> fails closed HTTP 401 Unauthorized (never trusts unverified headers or bypasses).
  - Invalid/inactive principal fields -> fails closed HTTP 401 Unauthorized.
  - Unauthorized role (e.g., `read_only` on `PATCH /alerts/{alert_id}/status`,
    or `analyst`/`read_only` on `POST /events/ingest` when event auth is enforced)
    -> HTTP 403 Forbidden with fault-isolated audit trail emission.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import logging
from typing import Any, Callable, FrozenSet, Optional, Protocol, Tuple, runtime_checkable

from fastapi import Depends, Header, HTTPException, Request, status

from app.audit.logger import emit_audit_event, safe_emit_audit_event
from app.core.config import settings
from app.events.validation import has_unsafe_control_chars

logger = logging.getLogger("autosoc")

_MAX_BEARER_HEADER_LEN = 4096
_MAX_PRINCIPAL_ID_LEN = 128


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

INGESTION_ROLES: FrozenSet[AuthRoleEnum] = frozenset(
    {
        AuthRoleEnum.ADMIN,
        AuthRoleEnum.SERVICE,
        AuthRoleEnum.AGENT,
    }
)

GLOBAL_TENANT_SCOPE_ROLES: FrozenSet[AuthRoleEnum] = frozenset(
    {
        AuthRoleEnum.ADMIN,
        AuthRoleEnum.SERVICE,
    }
)

ENRICHMENT_WRITE_ROLES: FrozenSet[AuthRoleEnum] = frozenset(
    ANALYST_OR_HIGHER_ROLES | INGESTION_ROLES
)


@dataclass(frozen=True)
class AuthenticatedPrincipal:
    """Verified server-side security principal injected by `get_current_principal`."""

    user_id: str
    username: str
    role: AuthRoleEnum
    token_jti: Optional[str] = None
    is_active: bool = True
    auth_method: Optional[str] = None
    scopes: Tuple[str, ...] = ()
    tenant_id: Optional[str] = None


_ORIG_PRINCIPAL_SETATTR = AuthenticatedPrincipal.__setattr__


def _compat_principal_setattr(self: Any, name: str, value: Any) -> None:
    # Preserve compatibility with legacy test subclasses that assign `self.tenant_id = ...`
    # once in `__init__` while keeping direct `AuthenticatedPrincipal` instances immutable.
    if (
        type(self) is not AuthenticatedPrincipal
        and name == "tenant_id"
        and object.__getattribute__(self, "tenant_id") is None
    ):
        object.__setattr__(self, name, value)
        return
    _ORIG_PRINCIPAL_SETATTR(self, name, value)


AuthenticatedPrincipal.__setattr__ = _compat_principal_setattr  # type: ignore[method-assign]


class AuthenticationError(Exception):
    """Raised by a configured `TokenVerifierProtocol` when bearer verification fails."""

    def __init__(self, message: str = "Invalid or expired credentials", *, reason_code: str = "invalid_or_expired_token") -> None:
        super().__init__(message)
        self.reason_code = reason_code


@runtime_checkable
class TokenVerifierProtocol(Protocol):
    """Pluggable server-side JWT/OIDC verifier wired once Decision #6 Auth ADR lands."""

    async def verify_access_token(self, token: str) -> AuthenticatedPrincipal:
        ...


def get_token_verifier() -> Optional[TokenVerifierProtocol]:
    """
    FastAPI dependency provider returning the active token verifier.
    Returns `None` fail-closed when `AUTH_JWT_SECRET` is unconfigured, or a live
    `LocalJwtTokenVerifier` when `AUTH_PROVIDER_MODE='local_jwt_password'` and a
    validated JWT signing secret are configured.
    """
    from app.auth.security import build_configured_token_verifier

    return build_configured_token_verifier(settings)


def get_event_auth_enforced() -> bool:
    """
    FastAPI dependency provider returning whether Day 27 / Week 7 `/events*` routes
    require bearer authentication (`AUTH_ENFORCE_EVENT_ROUTES`). Defaults to False
    pending Decision #7 rollout approval.
    """
    return bool(settings.AUTH_ENFORCE_EVENT_ROUTES)


def _extract_bearer_token(authorization: Optional[str]) -> str:
    if not isinstance(authorization, str) or not authorization.strip():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if has_unsafe_control_chars(authorization) or len(authorization) > _MAX_BEARER_HEADER_LEN:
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
    if any(ch.isspace() for ch in token) or has_unsafe_control_chars(token):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid bearer token format",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return token


def _is_valid_principal_identity(principal: Any) -> bool:
    if not isinstance(principal, AuthenticatedPrincipal):
        return False
    if not isinstance(principal.role, AuthRoleEnum):
        return False
    if principal.is_active is not True:
        return False
    for field_val in (principal.user_id, principal.username):
        if not isinstance(field_val, str):
            return False
        stripped = field_val.strip()
        if (
            not stripped
            or len(stripped) > _MAX_PRINCIPAL_ID_LEN
            or stripped != field_val
            or any(ch.isspace() for ch in stripped)
            or has_unsafe_control_chars(stripped)
        ):
            return False
    if principal.token_jti is not None:
        if (
            not isinstance(principal.token_jti, str)
            or not principal.token_jti.strip()
            or len(principal.token_jti) > _MAX_PRINCIPAL_ID_LEN
            or has_unsafe_control_chars(principal.token_jti)
        ):
            return False
    return True


def _safe_audit_auth_event(**kwargs: Any) -> None:
    safe_emit_audit_event(emitter=emit_audit_event, **kwargs)


def enforce_role_membership(
    request: Request,
    principal: AuthenticatedPrincipal,
    allowed_roles: FrozenSet[AuthRoleEnum],
) -> AuthenticatedPrincipal:
    """Enforce verified role membership fail-closed and emit a fault-isolated audit denial."""
    cid = getattr(getattr(request, "state", None), "correlation_id", None)
    if not _is_valid_principal_identity(principal):
        _safe_audit_auth_event(
            event_type="auth.verify_failed",
            actor=None,
            resource_type="endpoint",
            resource_id=request.url.path,
            action=request.method,
            outcome="denied",
            correlation_id=cid,
            details={"reason": "invalid_principal_identity"},
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid principal identity",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if principal.role not in allowed_roles:
        _safe_audit_auth_event(
            event_type="authz.deny",
            actor=principal.username,
            actor_role=principal.role.value,
            resource_type="endpoint",
            resource_id=request.url.path,
            action=request.method,
            outcome="denied",
            correlation_id=cid,
            details={
                "required_roles": sorted(r.value for r in allowed_roles),
                "tenant_id": getattr(principal, "tenant_id", None),
            },
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Insufficient permissions",
        )
    return principal


async def get_current_principal(
    request: Request,
    authorization: Optional[str] = Header(default=None),
    verifier: Optional[TokenVerifierProtocol] = Depends(get_token_verifier),
) -> AuthenticatedPrincipal:
    """
    Resolve the authenticated server-side principal fail-closed (`HTTP 401`).
    Never trusts client-supplied role headers (`X-Role`, `X-User`) or downgrades cleanly
    to anonymous access, and never allows audit failures to bypass HTTP 401.
    """
    cid = getattr(getattr(request, "state", None), "correlation_id", None)
    try:
        token = _extract_bearer_token(authorization)
    except HTTPException as exc:
        _safe_audit_auth_event(
            event_type="auth.verify_failed",
            actor=None,
            resource_type="endpoint",
            resource_id=request.url.path,
            action=request.method,
            outcome="denied",
            correlation_id=cid,
            details={"reason": "missing_or_malformed_bearer"},
        )
        raise exc

    if verifier is None:
        _safe_audit_auth_event(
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
        _safe_audit_auth_event(
            event_type="auth.verify_failed",
            actor=None,
            resource_type="endpoint",
            resource_id=request.url.path,
            action=request.method,
            outcome="denied",
            correlation_id=cid,
            details={"reason": "token_rejected"},
        )
        raise
    except Exception as exc:
        logger.warning(
            "Bearer token verification rejected on %s %s (%s).",
            request.method,
            request.url.path,
            type(exc).__name__,
        )
        reason_code = getattr(exc, "reason_code", "invalid_or_expired_token")
        _safe_audit_auth_event(
            event_type="auth.verify_failed",
            actor=None,
            resource_type="endpoint",
            resource_id=request.url.path,
            action=request.method,
            outcome="denied",
            correlation_id=cid,
            details={"reason": str(reason_code)[:64]},
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired credentials",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    if not _is_valid_principal_identity(principal):
        _safe_audit_auth_event(
            event_type="auth.verify_failed",
            actor=None,
            resource_type="endpoint",
            resource_id=request.url.path,
            action=request.method,
            outcome="denied",
            correlation_id=cid,
            details={"reason": "invalid_or_inactive_principal"},
        )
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
        return enforce_role_membership(request, principal, allowed_set)

    return _enforce_role
