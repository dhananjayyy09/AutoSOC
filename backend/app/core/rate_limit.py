"""
AutoSOC - Redis-Backed API Rate-Limiting & Staged Event Auth Dependencies (Week 7 Days 44-47)

Enforces bounded per-user and per-IP rate limits (`REQ-RATE-002/004/005`)
emitting HTTP 429 with explicit `Retry-After` header and sanitized audit events,
while failing open cleanly when Redis is unavailable without crashing handlers.
Also houses the staged `AUTH_ENFORCE_EVENT_ROUTES` dependencies for `/api/v1/events*`.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Callable, List, Optional, Sequence, Tuple, Union

from fastapi import Depends, Header, HTTPException, Request, status

from app.audit.logger import emit_audit_event, safe_emit_audit_event
from app.auth.rbac import (
    ANALYST_OR_HIGHER_ROLES,
    ENRICHMENT_WRITE_ROLES,
    INGESTION_ROLES,
    READ_ACCESS_ROLES,
    AuthenticatedPrincipal,
    AuthRoleEnum,
    TokenVerifierProtocol,
    _extract_bearer_token,
    _is_valid_principal_identity,
    enforce_role_membership,
    get_current_principal,
    get_event_auth_enforced,
    get_token_verifier,
    require_roles,
)
from app.core.config import settings
from app.events.validation import has_unsafe_control_chars
from app.services.redis_client import redis_service


def get_rate_limit_redis_service() -> Any:
    """FastAPI dependency provider for testability of Redis rate limiting."""
    return redis_service


_ZONE_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,32}$")
_MAX_FORWARDED_HEADER_LEN = 2048
_MAX_FORWARDED_HOPS = 16


def _normalize_client_ip(raw_value: Optional[str]) -> Optional[str]:
    """
    Canonicalize an IPv4/IPv6 peer or forwarded address (handling optional ports,
    brackets, zone suffixes, uncompressed IPv6, and ::ffff: IPv4-mapped forms)
    so alternate IP representations collapse to one identical rate-limit key.
    """
    if not isinstance(raw_value, str):
        return None
    cleaned = raw_value.strip()
    if not cleaned or len(cleaned) > 128 or has_unsafe_control_chars(cleaned):
        return None
    if any(ch.isspace() for ch in cleaned):
        return None

    candidate = cleaned
    if candidate.startswith("["):
        end_idx = candidate.find("]")
        if end_idx <= 1:
            return None
        addr_part = candidate[1:end_idx]
        remainder = candidate[end_idx + 1 :]
        if remainder:
            if not remainder.startswith(":") or not remainder[1:].isdigit():
                return None
            port_num = int(remainder[1:])
            if port_num < 1 or port_num > 65535:
                return None
        candidate = addr_part
    elif candidate.count(":") == 1 and "." in candidate:
        host_part, port_part = candidate.rsplit(":", 1)
        if not port_part.isdigit():
            return None
        port_num = int(port_part)
        if port_num < 1 or port_num > 65535:
            return None
        candidate = host_part

    if "%" in candidate:
        addr_part, zone_part = candidate.split("%", 1)
        if not zone_part or not _ZONE_ID_RE.fullmatch(zone_part):
            return None
        candidate = addr_part

    try:
        ip_obj = ipaddress.ip_address(candidate)
    except ValueError:
        return None

    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    return str(ip_obj)


def _parse_trusted_proxy_networks(
    raw_cidrs: Optional[str],
) -> Tuple[Union[ipaddress.IPv4Network, ipaddress.IPv6Network], ...]:
    if not isinstance(raw_cidrs, str) or not raw_cidrs.strip():
        return ()
    if has_unsafe_control_chars(raw_cidrs):
        return ()
    nets: List[Union[ipaddress.IPv4Network, ipaddress.IPv6Network]] = []
    for raw_entry in raw_cidrs.split(","):
        entry = raw_entry.strip()
        if not entry:
            continue
        try:
            net = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            continue
        if (
            isinstance(net, ipaddress.IPv6Network)
            and net.prefixlen == 128
            and net.network_address.ipv4_mapped is not None
        ):
            net = ipaddress.IPv4Network((net.network_address.ipv4_mapped, 32))
        nets.append(net)
    return tuple(nets)


def _is_trusted_proxy_ip(
    norm_ip: Optional[str],
    trusted_nets: Sequence[Union[ipaddress.IPv4Network, ipaddress.IPv6Network]],
) -> bool:
    if not norm_ip or not trusted_nets:
        return False
    try:
        ip_obj = ipaddress.ip_address(norm_ip)
    except ValueError:
        return False
    return any(ip_obj.version == net.version and ip_obj in net for net in trusted_nets)


def _extract_trusted_forwarded_client_ip(
    request: Request,
    trusted_nets: Sequence[Union[ipaddress.IPv4Network, ipaddress.IPv6Network]],
) -> Optional[str]:
    """
    Walk right-to-left across X-Forwarded-For (or validated X-Real-IP / Forwarded)
    ONLY when direct peer belongs to `trusted_nets`. Fails closed on malformed hops.
    """
    headers = getattr(request, "headers", None)
    if headers is None:
        return None

    xff = headers.get("x-forwarded-for")
    if isinstance(xff, str) and xff.strip():
        if len(xff) > _MAX_FORWARDED_HEADER_LEN or has_unsafe_control_chars(xff):
            return None
        parts = [seg.strip() for seg in xff.split(",")]
        if len(parts) > _MAX_FORWARDED_HOPS:
            return None
        for raw_hop in reversed(parts):
            norm_hop = _normalize_client_ip(raw_hop)
            if norm_hop is None:
                return None
            if _is_trusted_proxy_ip(norm_hop, trusted_nets):
                continue
            return norm_hop
        return None

    x_real = headers.get("x-real-ip")
    if isinstance(x_real, str) and x_real.strip():
        if len(x_real) > 128 or has_unsafe_control_chars(x_real):
            return None
        return _normalize_client_ip(x_real)

    fwd = headers.get("forwarded")
    if isinstance(fwd, str) and fwd.strip():
        if len(fwd) > _MAX_FORWARDED_HEADER_LEN or has_unsafe_control_chars(fwd):
            return None
        for_hops: List[str] = []
        for entry in fwd.split(","):
            for param in entry.split(";"):
                kv = param.strip().split("=", 1)
                if len(kv) == 2 and kv[0].strip().lower() == "for":
                    val = kv[1].strip().strip('"')
                    for_hops.append(val)
        if not for_hops or len(for_hops) > _MAX_FORWARDED_HOPS:
            return None
        for raw_hop in reversed(for_hops):
            norm_hop = _normalize_client_ip(raw_hop)
            if norm_hop is None:
                return None
            if _is_trusted_proxy_ip(norm_hop, trusted_nets):
                continue
            return norm_hop
    return None


def _extract_client_scope_ip(request: Request) -> str:
    client = getattr(request, "client", None)
    host = getattr(client, "host", None) if client is not None else None
    norm_peer = _normalize_client_ip(host)

    if bool(getattr(settings, "RATE_LIMIT_TRUST_PROXY_HEADERS", False)) and norm_peer is not None:
        trusted_nets = _parse_trusted_proxy_networks(
            getattr(settings, "RATE_LIMIT_TRUSTED_PROXY_CIDRS", "")
        )
        if trusted_nets and _is_trusted_proxy_ip(norm_peer, trusted_nets):
            forwarded_ip = _extract_trusted_forwarded_client_ip(request, trusted_nets)
            if forwarded_ip is not None:
                return forwarded_ip

    if norm_peer is not None:
        return norm_peer
    if isinstance(host, str) and host.strip() and not has_unsafe_control_chars(host):
        return host.strip().lower()[:64]
    return "unknown"


_SAFE_TENANT_SCOPE_RE = re.compile(r"^[a-z0-9][a-z0-9._:-]{1,63}$")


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
    if ".." in cleaned_tenant or not _SAFE_TENANT_SCOPE_RE.fullmatch(cleaned_tenant):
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
            details={
                "scope_type": "authenticated_user",
                "limit": settings.WEEK7_RATE_LIMIT_PER_MINUTE,
                "tenant_id": getattr(principal, "tenant_id", None),
            },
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
    enforce_roles_when_optional: bool = True,
) -> Callable[..., Optional[AuthenticatedPrincipal]]:
    """
    Staged authentication/RBAC dependency gated by `get_event_auth_enforced`
    (`AUTH_ENFORCE_EVENT_ROUTES`).
    - When `AUTH_ENFORCE_EVENT_ROUTES=True`: enforces verified bearer auth, role
      membership, and Redis rate limiting fail-closed (`401` / `403` / `429`).
    - When `AUTH_ENFORCE_EVENT_ROUTES=False` (default compatibility): returns `None`
      for unauthenticated/unverified calls while still cryptographically resolving
      any valid supplied `Authorization: Bearer <token>` so server-derived
      `tenant_id` and actor provenance remain trustworthy without trusting headers.
    """
    allowed_set = frozenset(allowed_roles)

    async def _optional_dependency(
        request: Request,
        authorization: Optional[str] = Header(default=None),
        verifier: Optional[TokenVerifierProtocol] = Depends(get_token_verifier),
        auth_enforced: bool = Depends(get_event_auth_enforced),
        redis_client: Any = Depends(get_rate_limit_redis_service),
    ) -> Optional[AuthenticatedPrincipal]:
        if auth_enforced:
            principal = await get_current_principal(
                request,
                authorization=authorization,
                verifier=verifier,
            )
            enforce_role_membership(request, principal, allowed_set)
            await enforce_authenticated_rate_limit(request, principal, redis_client)
            return principal

        if not isinstance(authorization, str) or not authorization.strip() or verifier is None:
            return None
        try:
            token = _extract_bearer_token(authorization)
            principal = await verifier.verify_access_token(token)
        except Exception:
            # Compatibility mode ignores unverified/forged tokens safely -> anonymous
            # unattributed scope (`tenant_id=None`, `actor=None`), never granting
            # access to named tenant boundaries.
            return None
        if not _is_valid_principal_identity(principal):
            return None
        if enforce_roles_when_optional:
            enforce_role_membership(request, principal, allowed_set)
        await enforce_authenticated_rate_limit(request, principal, redis_client)
        return principal

    return _optional_dependency


require_optional_event_read_principal = require_optional_rate_limited_roles(
    *READ_ACCESS_ROLES
)
require_optional_event_ingest_principal = require_optional_rate_limited_roles(
    *INGESTION_ROLES,
    enforce_roles_when_optional=False,
)
require_optional_event_enrich_principal = require_optional_rate_limited_roles(
    *ENRICHMENT_WRITE_ROLES
)
require_optional_detection_read_principal = require_optional_rate_limited_roles(
    *READ_ACCESS_ROLES
)
require_optional_detection_write_principal = require_optional_rate_limited_roles(
    *(ANALYST_OR_HIGHER_ROLES | INGESTION_ROLES)
)
