"""
AutoSOC - Authentication Service Boundary & Unmounted Route Specification (Day 46)

Defines the pluggable authentication service protocol, fail-closed unconfigured
service default, and unmounted route builder (`build_unmounted_auth_router`) for
contract verification while keeping `/api/v1/auth/*` UNMOUNTED on `api_v1_router`
until Decision #6 and Migration 013 receive explicit project-owner approval.
"""

from __future__ import annotations

from typing import Any, Optional, Protocol, runtime_checkable

from fastapi import APIRouter, Depends, HTTPException, Request, status

from app.audit.logger import emit_audit_event, safe_emit_audit_event
from app.auth.contracts import (
    AuthLoginRequest,
    AuthLoginResponse,
    AuthLogoutResponse,
    AuthRefreshRequest,
    AuthUserDTO,
)
from app.auth.rbac import (
    AuthenticatedPrincipal,
    AuthRoleEnum,
    get_current_principal,
)
from app.core.rate_limit import (
    enforce_ip_rate_limit,
    get_rate_limit_redis_service,
    require_rate_limited_roles,
)


class AuthServiceUnconfiguredError(RuntimeError):
    """Raised fail-closed when authentication routes are invoked before provider approval."""


@runtime_checkable
class AuthServiceProtocol(Protocol):
    """Contract implemented by the future approved Auth provider (JWT+DB or OIDC)."""

    async def authenticate(
        self, payload: AuthLoginRequest, *, correlation_id: Optional[str] = None
    ) -> AuthLoginResponse:
        ...

    async def refresh(
        self, payload: AuthRefreshRequest, *, correlation_id: Optional[str] = None
    ) -> AuthLoginResponse:
        ...

    async def revoke(
        self,
        principal: AuthenticatedPrincipal,
        *,
        correlation_id: Optional[str] = None,
    ) -> AuthLogoutResponse:
        ...

    async def get_profile(self, principal: AuthenticatedPrincipal) -> AuthUserDTO:
        ...


class UnconfiguredAuthService:
    """Fail-closed placeholder refusing credential issuance before Decision #6 approval."""

    async def authenticate(
        self, payload: AuthLoginRequest, *, correlation_id: Optional[str] = None
    ) -> AuthLoginResponse:
        actor_hint = payload.username or payload.email or "unknown"
        safe_emit_audit_event(
            emitter=emit_audit_event,
            event_type="auth.login_denied",
            actor=actor_hint,
            resource_type="auth",
            resource_id="/api/v1/auth/login",
            action="POST",
            outcome="denied",
            correlation_id=correlation_id,
            details={"reason": "auth_provider_unconfigured", "password": payload.password},
        )
        raise AuthServiceUnconfiguredError("Authentication provider is not configured")

    async def refresh(
        self, payload: AuthRefreshRequest, *, correlation_id: Optional[str] = None
    ) -> AuthLoginResponse:
        safe_emit_audit_event(
            emitter=emit_audit_event,
            event_type="auth.refresh_denied",
            actor=None,
            resource_type="auth",
            resource_id="/api/v1/auth/refresh",
            action="POST",
            outcome="denied",
            correlation_id=correlation_id,
            details={"reason": "auth_provider_unconfigured", "refresh_token": payload.refresh_token},
        )
        raise AuthServiceUnconfiguredError("Authentication provider is not configured")

    async def revoke(
        self,
        principal: AuthenticatedPrincipal,
        *,
        correlation_id: Optional[str] = None,
    ) -> AuthLogoutResponse:
        raise AuthServiceUnconfiguredError("Authentication provider is not configured")

    async def get_profile(self, principal: AuthenticatedPrincipal) -> AuthUserDTO:
        return AuthUserDTO(
            user_id=principal.user_id,
            username=principal.username,
            role=principal.role,
            is_active=principal.is_active,
        )


def build_unmounted_auth_router(
    auth_service: Optional[AuthServiceProtocol] = None,
) -> APIRouter:
    """
    Construct the Day 46 `/auth` APIRouter contract for isolated test verification ONLY.
    Do NOT mount onto `app.api.v1.router.api_v1_router` before Decision #6 approval.
    """
    service: AuthServiceProtocol = auth_service if auth_service is not None else UnconfiguredAuthService()
    router = APIRouter()

    def _get_auth_service() -> AuthServiceProtocol:
        return service

    @router.post(
        "/login",
        status_code=status.HTTP_200_OK,
        response_model=AuthLoginResponse,
        summary="Authenticate Operator Credentials (Unmounted Readiness Contract)",
    )
    async def auth_login(
        request: Request,
        payload: AuthLoginRequest,
        redis_client: Any = Depends(get_rate_limit_redis_service),
        svc: AuthServiceProtocol = Depends(_get_auth_service),
    ) -> AuthLoginResponse:
        await enforce_ip_rate_limit(request, redis_client, scope_prefix="auth_login")
        cid = getattr(getattr(request, "state", None), "correlation_id", None)
        try:
            return await svc.authenticate(payload, correlation_id=cid if isinstance(cid, str) else None)
        except AuthServiceUnconfiguredError as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Authentication service is not configured",
            ) from exc

    @router.post(
        "/refresh",
        status_code=status.HTTP_200_OK,
        response_model=AuthLoginResponse,
        summary="Refresh Access Token (Unmounted Readiness Contract)",
    )
    async def auth_refresh(
        request: Request,
        payload: AuthRefreshRequest,
        redis_client: Any = Depends(get_rate_limit_redis_service),
        svc: AuthServiceProtocol = Depends(_get_auth_service),
    ) -> AuthLoginResponse:
        await enforce_ip_rate_limit(request, redis_client, scope_prefix="auth_refresh")
        cid = getattr(getattr(request, "state", None), "correlation_id", None)
        try:
            return await svc.refresh(payload, correlation_id=cid if isinstance(cid, str) else None)
        except AuthServiceUnconfiguredError as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Authentication service is not configured",
            ) from exc

    @router.post(
        "/logout",
        status_code=status.HTTP_200_OK,
        response_model=AuthLogoutResponse,
        summary="Revoke Active Token Session (Unmounted Readiness Contract)",
    )
    async def auth_logout(
        request: Request,
        principal: AuthenticatedPrincipal = Depends(get_current_principal),
        svc: AuthServiceProtocol = Depends(_get_auth_service),
    ) -> AuthLogoutResponse:
        cid = getattr(getattr(request, "state", None), "correlation_id", None)
        try:
            return await svc.revoke(principal, correlation_id=cid if isinstance(cid, str) else None)
        except AuthServiceUnconfiguredError as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Authentication service is not configured",
            ) from exc

    @router.get(
        "/me",
        status_code=status.HTTP_200_OK,
        response_model=AuthUserDTO,
        summary="Return Verified Operator Identity (Unmounted Readiness Contract)",
    )
    async def auth_me(
        principal: AuthenticatedPrincipal = Depends(
            require_rate_limited_roles(*tuple(AuthRoleEnum))
        ),
        svc: AuthServiceProtocol = Depends(_get_auth_service),
    ) -> AuthUserDTO:
        return await svc.get_profile(principal)

    return router
