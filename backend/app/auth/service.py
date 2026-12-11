"""
AutoSOC - Authentication Service Boundary & Unmounted Route Specification (Day 46)

Defines the pluggable authentication service protocol, fail-closed unconfigured
service default, and unmounted route builder (`build_unmounted_auth_router`) for
contract verification while keeping `/api/v1/auth/*` UNMOUNTED on `api_v1_router`
until Decision #6 and Migration 013 receive explicit project-owner approval.
"""

from __future__ import annotations

from datetime import datetime, timezone
import inspect
from typing import Any, Callable, Optional, Protocol, runtime_checkable

from fastapi import APIRouter, Body, Depends, HTTPException, Request, status

from app.audit.logger import emit_audit_event, safe_emit_audit_event
from app.auth.contracts import (
    AuthLoginRequest,
    AuthLoginResponse,
    AuthLogoutRequest,
    AuthLogoutResponse,
    AuthRefreshRequest,
    AuthUserDTO,
)
from app.auth.rbac import (
    AuthenticatedPrincipal,
    AuthenticationError,
    AuthRoleEnum,
    get_current_principal,
)
from app.auth.security import (
    ConfiguredUserAccountStore,
    HybridTokenRevocationStore,
    LoginAttemptTracker,
    TokenRevocationStoreProtocol,
    build_configured_user_store,
    create_signed_jwt,
    decode_and_verify_jwt,
    get_default_revocation_store,
    verify_dummy_password,
    verify_password,
)
from app.core.config import settings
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
            tenant_id=getattr(principal, "tenant_id", None),
            is_active=principal.is_active,
        )


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class LocalJwtAuthService:
    """
    Fail-closed HS256 JWT + `scrypt` authentication service implementing login,
    single-use refresh token rotation, logout revocation, and profile retrieval.
    Zero plaintext passwords or token values are written to logs or audit events.
    """

    def __init__(
        self,
        *,
        secret: str,
        user_store: ConfiguredUserAccountStore,
        revocation_store: Optional[TokenRevocationStoreProtocol] = None,
        attempt_tracker: Optional[LoginAttemptTracker] = None,
        issuer: str = "autosoc-api",
        audience: str = "autosoc-operators",
        access_ttl_seconds: int = 900,
        refresh_ttl_seconds: int = 28_800,
    ) -> None:
        self._secret = secret
        self._user_store = user_store
        self._revocation = (
            revocation_store
            if revocation_store is not None
            else get_default_revocation_store()
        )
        self._attempts = (
            attempt_tracker
            if attempt_tracker is not None
            else LoginAttemptTracker(
                max_attempts=settings.AUTH_MAX_FAILED_LOGIN_ATTEMPTS,
                lockout_seconds=settings.AUTH_LOCKOUT_SECONDS,
                redis_service_provider=get_rate_limit_redis_service,
            )
        )
        self._issuer = issuer
        self._audience = audience
        self._access_ttl = int(access_ttl_seconds)
        self._refresh_ttl = int(refresh_ttl_seconds)

    def _issue_session_response(
        self,
        *,
        user_id: str,
        username: str,
        email: Optional[str],
        role: AuthRoleEnum,
        tenant_id: Optional[str],
        is_active: bool,
    ) -> AuthLoginResponse:
        access_tok, _access_claims = create_signed_jwt(
            secret=self._secret,
            user_id=user_id,
            username=username,
            role=role,
            tenant_id=tenant_id,
            issuer=self._issuer,
            audience=self._audience,
            expires_in_seconds=self._access_ttl,
            token_use="access",
        )
        refresh_tok, _refresh_claims = create_signed_jwt(
            secret=self._secret,
            user_id=user_id,
            username=username,
            role=role,
            tenant_id=tenant_id,
            issuer=self._issuer,
            audience=self._audience,
            expires_in_seconds=self._refresh_ttl,
            token_use="refresh",
        )
        return AuthLoginResponse(
            access_token=access_tok,
            token_type="bearer",
            expires_in=self._access_ttl,
            refresh_token=refresh_tok,
            refresh_expires_in=self._refresh_ttl,
            user=AuthUserDTO(
                user_id=user_id,
                username=username,
                email=email,
                role=role,
                tenant_id=tenant_id,
                is_active=is_active,
            ),
        )

    async def authenticate(
        self, payload: AuthLoginRequest, *, correlation_id: Optional[str] = None
    ) -> AuthLoginResponse:
        if not self._user_store.is_configured:
            raise AuthServiceUnconfiguredError("No operator accounts are configured")

        identifier = (payload.email or payload.username or "").strip().lower()
        acct = self._user_store.find_by_login(
            username=payload.username, email=payload.email
        )
        lockout_subject = f"uid:{acct.user_id}" if acct is not None else f"ident:{identifier}"
        acct_tenant = acct.tenant_id if acct is not None else None
        locked_retry = await self._attempts.check_locked(lockout_subject)
        if locked_retry is not None:
            throttle_details: dict[str, Any] = {"reason": "account_temporarily_throttled"}
            if acct is not None:
                throttle_details["tenant_id"] = acct_tenant
            safe_emit_audit_event(
                emitter=emit_audit_event,
                event_type="auth.login_denied",
                actor=None,
                resource_type="auth",
                resource_id="/api/v1/auth/login",
                action="POST",
                outcome="denied",
                correlation_id=correlation_id,
                details=throttle_details,
            )
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many failed authentication attempts. Try again later.",
                headers={"Retry-After": str(locked_retry)},
            )

        if acct is None:
            verify_dummy_password(payload.password)
            retry_after = await self._attempts.record_failure(lockout_subject)
            safe_emit_audit_event(
                emitter=emit_audit_event,
                event_type="auth.login_denied",
                actor=None,
                resource_type="auth",
                resource_id="/api/v1/auth/login",
                action="POST",
                outcome="denied",
                correlation_id=correlation_id,
                details={"reason": "invalid_credentials"},
            )
            if retry_after is not None:
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Too many failed authentication attempts. Try again later.",
                    headers={"Retry-After": str(retry_after)},
                )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid credentials",
                headers={"WWW-Authenticate": "Bearer"},
            )

        password_ok = verify_password(payload.password, acct.password_hash)
        if not password_ok or acct.is_active is not True:
            retry_after = await self._attempts.record_failure(lockout_subject)
            safe_emit_audit_event(
                emitter=emit_audit_event,
                event_type="auth.login_denied",
                actor=acct.username if acct.is_active is not True else None,
                actor_role=acct.role.value if acct.is_active is not True else None,
                resource_type="auth",
                resource_id="/api/v1/auth/login",
                action="POST",
                outcome="denied",
                correlation_id=correlation_id,
                details={
                    "reason": (
                        "account_inactive" if password_ok and acct.is_active is not True else "invalid_credentials"
                    ),
                    "tenant_id": acct.tenant_id,
                },
            )
            if retry_after is not None:
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Too many failed authentication attempts. Try again later.",
                    headers={"Retry-After": str(retry_after)},
                )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid credentials",
                headers={"WWW-Authenticate": "Bearer"},
            )

        await self._attempts.clear(lockout_subject)
        response = self._issue_session_response(
            user_id=acct.user_id,
            username=acct.username,
            email=acct.email,
            role=acct.role,
            tenant_id=acct.tenant_id,
            is_active=acct.is_active,
        )
        safe_emit_audit_event(
            emitter=emit_audit_event,
            event_type="auth.login_succeeded",
            actor=acct.username,
            actor_role=acct.role.value,
            resource_type="auth",
            resource_id="/api/v1/auth/login",
            action="POST",
            outcome="allowed",
            correlation_id=correlation_id,
            details={
                "user_id": acct.user_id,
                "auth_method": "local_jwt_password",
                "tenant_id": acct.tenant_id,
            },
        )
        return response

    async def refresh(
        self, payload: AuthRefreshRequest, *, correlation_id: Optional[str] = None
    ) -> AuthLoginResponse:
        if not payload.refresh_token:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Refresh token required",
                headers={"WWW-Authenticate": "Bearer"},
            )
        try:
            claims = decode_and_verify_jwt(
                payload.refresh_token,
                secret=self._secret,
                expected_issuer=self._issuer,
                expected_audience=self._audience,
                expected_token_use="refresh",
            )
        except AuthenticationError as exc:
            safe_emit_audit_event(
                emitter=emit_audit_event,
                event_type="auth.refresh_denied",
                actor=None,
                resource_type="auth",
                resource_id="/api/v1/auth/refresh",
                action="POST",
                outcome="denied",
                correlation_id=correlation_id,
                details={"reason": exc.reason_code},
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired refresh token",
                headers={"WWW-Authenticate": "Bearer"},
            ) from exc

        if await self._revocation.is_revoked(claims.token_jti):
            safe_emit_audit_event(
                emitter=emit_audit_event,
                event_type="auth.refresh_denied",
                actor=claims.username,
                actor_role=claims.role.value,
                resource_type="auth",
                resource_id="/api/v1/auth/refresh",
                action="POST",
                outcome="denied",
                correlation_id=correlation_id,
                details={
                    "reason": "refresh_token_revoked",
                    "tenant_id": claims.tenant_id,
                },
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Refresh token has been revoked",
                headers={"WWW-Authenticate": "Bearer"},
            )

        acct = self._user_store.find_by_user_id(claims.user_id)
        if acct is None or acct.is_active is not True:
            safe_emit_audit_event(
                emitter=emit_audit_event,
                event_type="auth.refresh_denied",
                actor=claims.username,
                resource_type="auth",
                resource_id="/api/v1/auth/refresh",
                action="POST",
                outcome="denied",
                correlation_id=correlation_id,
                details={
                    "reason": "account_inactive",
                    "tenant_id": acct.tenant_id if acct is not None else claims.tenant_id,
                },
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Account disabled or unavailable",
                headers={"WWW-Authenticate": "Bearer"},
            )

        # Enforce single-use refresh rotation cleanly
        await self._revocation.revoke(claims.token_jti, max(1, claims.expires_at - int(datetime.now(timezone.utc).timestamp())))
        response = self._issue_session_response(
            user_id=acct.user_id,
            username=acct.username,
            email=acct.email,
            role=acct.role,
            tenant_id=acct.tenant_id,
            is_active=acct.is_active,
        )
        safe_emit_audit_event(
            emitter=emit_audit_event,
            event_type="auth.refresh_succeeded",
            actor=acct.username,
            actor_role=acct.role.value,
            resource_type="auth",
            resource_id="/api/v1/auth/refresh",
            action="POST",
            outcome="allowed",
            correlation_id=correlation_id,
            details={
                "user_id": acct.user_id,
                "tenant_id": acct.tenant_id,
            },
        )
        return response

    async def revoke(
        self,
        principal: AuthenticatedPrincipal,
        *,
        correlation_id: Optional[str] = None,
        refresh_token: Optional[str] = None,
    ) -> AuthLogoutResponse:
        if principal.token_jti:
            await self._revocation.revoke(principal.token_jti, max(self._access_ttl, 60))
        if refresh_token:
            try:
                r_claims = decode_and_verify_jwt(
                    refresh_token,
                    secret=self._secret,
                    expected_issuer=self._issuer,
                    expected_audience=self._audience,
                    expected_token_use="refresh",
                )
                if r_claims.user_id == principal.user_id:
                    await self._revocation.revoke(r_claims.token_jti, max(self._refresh_ttl, 60))
            except AuthenticationError:
                pass
        revoked_at = _utc_now_iso()
        safe_emit_audit_event(
            emitter=emit_audit_event,
            event_type="auth.logout",
            actor=principal.username,
            actor_role=principal.role.value,
            resource_type="auth",
            resource_id="/api/v1/auth/logout",
            action="POST",
            outcome="allowed",
            correlation_id=correlation_id,
            details={
                "user_id": principal.user_id,
                "tenant_id": getattr(principal, "tenant_id", None),
            },
        )
        return AuthLogoutResponse(logged_out=True, revoked_at=revoked_at)

    async def get_profile(self, principal: AuthenticatedPrincipal) -> AuthUserDTO:
        acct = self._user_store.find_by_user_id(principal.user_id)
        return AuthUserDTO(
            user_id=principal.user_id,
            username=principal.username,
            email=acct.email if acct is not None else None,
            role=principal.role,
            tenant_id=getattr(principal, "tenant_id", None) or (acct.tenant_id if acct else None),
            is_active=principal.is_active,
        )


def get_default_auth_service(settings_obj: Optional[Any] = None) -> AuthServiceProtocol:
    """Resolve active AuthService fail-closed based on validated Settings."""
    cfg = settings_obj if settings_obj is not None else settings
    mode = str(getattr(cfg, "AUTH_PROVIDER_MODE", "local_jwt_password") or "").strip().lower()
    if mode != "local_jwt_password":
        return UnconfiguredAuthService()
    secret_obj = getattr(cfg, "AUTH_JWT_SECRET", None)
    if secret_obj is None:
        return UnconfiguredAuthService()
    secret = secret_obj.get_secret_value() if hasattr(secret_obj, "get_secret_value") else str(secret_obj)
    if len(secret.strip()) < 32:
        return UnconfiguredAuthService()
    user_store = build_configured_user_store(cfg)
    if not user_store.is_configured:
        return UnconfiguredAuthService()
    return LocalJwtAuthService(
        secret=secret.strip(),
        user_store=user_store,
        revocation_store=get_default_revocation_store(),
        issuer=str(getattr(cfg, "AUTH_JWT_ISSUER", "autosoc-api")),
        audience=str(getattr(cfg, "AUTH_JWT_AUDIENCE", "autosoc-operators")),
        access_ttl_seconds=int(getattr(cfg, "AUTH_ACCESS_TOKEN_EXPIRE_SECONDS", 900)),
        refresh_ttl_seconds=int(getattr(cfg, "AUTH_REFRESH_TOKEN_EXPIRE_SECONDS", 28_800)),
    )


def build_auth_router(
    auth_service: Optional[AuthServiceProtocol] = None,
    *,
    service_provider: Optional[Callable[[], AuthServiceProtocol]] = None,
) -> APIRouter:
    """Construct the `/api/v1/auth` FastAPI APIRouter for login, refresh, logout, and profile."""
    if service_provider is not None:
        _get_auth_service = service_provider
    else:
        fixed_service: AuthServiceProtocol = (
            auth_service if auth_service is not None else UnconfiguredAuthService()
        )

        def _get_auth_service() -> AuthServiceProtocol:
            return fixed_service

    router = APIRouter()

    @router.post(
        "/login",
        status_code=status.HTTP_200_OK,
        response_model=AuthLoginResponse,
        summary="Authenticate Operator Credentials",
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
        summary="Rotate Refresh Token & Issue Fresh Access Token",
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
        summary="Revoke Active Token Session",
    )
    async def auth_logout(
        request: Request,
        payload: Optional[AuthLogoutRequest] = Body(default=None),
        principal: AuthenticatedPrincipal = Depends(get_current_principal),
        svc: AuthServiceProtocol = Depends(_get_auth_service),
    ) -> AuthLogoutResponse:
        cid = getattr(getattr(request, "state", None), "correlation_id", None)
        refresh_tok = payload.refresh_token if payload is not None else None
        try:
            sig = inspect.signature(svc.revoke)
            if "refresh_token" in sig.parameters:
                return await svc.revoke(
                    principal,
                    correlation_id=cid if isinstance(cid, str) else None,
                    # pyrefly: ignore[unexpected-keyword]
                    refresh_token=refresh_tok,
                )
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
        summary="Return Verified Operator Identity",
    )
    async def auth_me(
        principal: AuthenticatedPrincipal = Depends(
            require_rate_limited_roles(*tuple(AuthRoleEnum))
        ),
        svc: AuthServiceProtocol = Depends(_get_auth_service),
    ) -> AuthUserDTO:
        return await svc.get_profile(principal)

    return router


def build_unmounted_auth_router(
    auth_service: Optional[AuthServiceProtocol] = None,
) -> APIRouter:
    """Backward-compatible Day 46 router builder alias for isolated test suites."""
    return build_auth_router(auth_service=auth_service)
