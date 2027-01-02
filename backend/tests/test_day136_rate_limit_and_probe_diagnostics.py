"""
AutoSOC Phase 5 — Week 21 · Day 136: Rate-Limit & Staging Probe Diagnostic Suite.

Evidence class: [MOCKED] / [FIXTURE]
Covers:
  - Preserved fail-open behavior of `RedisService.check_rate_limit()` on EOF / ConnectionError.
  - `enforce_authenticated_rate_limit()` emits HTTP `429` + integer `Retry-After` when
    Redis reports `allowed=False`, and passes through when Redis is degraded.
  - `build_rate_limit_scope()` isolates keys per tenant/user/path and rejects malformed tenants.
  - `scripts.run_staging_429_504_probe._probe_redis_resp_ping()` accurately distinguishes
    `+PONG` from immediate EOF (`REDIS-HOST-LOOPBACK-EOF-133`) and refused sockets.
  - Default rate-limit and route-mounting invariants remain untouched.
"""

from __future__ import annotations

import asyncio
import socket
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from fastapi import HTTPException
import pytest

from app.auth.rbac import AuthenticatedPrincipal, AuthRoleEnum
from app.core.config import Settings
from app.core.rate_limit import build_rate_limit_scope, enforce_authenticated_rate_limit
from app.services.redis_client import RedisRateLimitOutcome, RedisService
from scripts.run_staging_429_504_probe import _probe_redis_resp_ping


def _make_principal(tenant_id: str | None = "tenant-alpha", user_id: str = "usr-d136") -> AuthenticatedPrincipal:
    return AuthenticatedPrincipal(
        user_id=user_id,
        username="d136_analyst",
        role=AuthRoleEnum.ANALYST,
        tenant_id=tenant_id,
        is_active=True,
    )


def _make_request(path: str = "/api/v1/agents") -> SimpleNamespace:
    return SimpleNamespace(
        url=SimpleNamespace(path=path),
        method="GET",
        state=SimpleNamespace(correlation_id="trace:d136-rl-ok"),
    )


def test_day136_default_rate_limit_and_route_flags_unchanged() -> None:
    """[FIXTURE] Default/production rate limits and Phase 5 route flag remain untouched."""
    cfg = Settings(_env_file=None)
    assert cfg.WEEK7_RATE_LIMIT_ENABLED is True
    assert cfg.WEEK7_RATE_LIMIT_PER_MINUTE == 1000
    assert cfg.WEEK7_AUTH_RATE_LIMIT_PER_MINUTE == 10
    assert cfg.AGENTS_ROUTES_ENABLED is False


def test_day136_redis_check_rate_limit_fails_open_on_eof_error() -> None:
    """[MOCKED] ConnectionError (e.g., host-loopback EOF) returns allowed=True, degraded=True."""
    svc = RedisService()

    class _EofClient:
        async def incr(self, _key: str) -> int:
            raise ConnectionError("Connection closed by server")

    svc._client = _EofClient()  # type: ignore[assignment]
    out = asyncio.run(svc.check_rate_limit("api:tenant:tenant-alpha:usr-1:/api/v1/agents", limit=2))
    assert out.allowed is True
    assert out.checked is False
    assert out.degraded is True


def test_day136_enforce_rate_limit_429_retry_after_and_degraded_passthrough() -> None:
    """[MOCKED] Over-limit raises HTTP 429 with integer Retry-After; degraded passes through."""
    principal = _make_principal()
    req = _make_request()

    class _LimitedRedis:
        async def check_rate_limit(self, _scope: str, *, limit: int, window_seconds: int = 60) -> RedisRateLimitOutcome:
            del limit, window_seconds
            return RedisRateLimitOutcome(allowed=False, checked=True, remaining=0, retry_after_seconds=37)

    with pytest.raises(HTTPException) as exc_info:
        asyncio.run(enforce_authenticated_rate_limit(req, principal, _LimitedRedis()))  # type: ignore[arg-type]
    assert exc_info.value.status_code == 429
    assert exc_info.value.headers == {"Retry-After": "37"}

    class _DegradedRedis:
        async def check_rate_limit(self, _scope: str, *, limit: int, window_seconds: int = 60) -> RedisRateLimitOutcome:
            del limit, window_seconds
            return RedisRateLimitOutcome(allowed=True, checked=False, remaining=2, degraded=True, reason="connection_error")

    asyncio.run(enforce_authenticated_rate_limit(req, principal, _DegradedRedis()))  # type: ignore[arg-type]


def test_day136_build_rate_limit_scope_isolates_tenants_and_rejects_bad_tenant() -> None:
    """[FIXTURE] Rate-limit keys isolate tenant boundaries and reject invalid tenant IDs (403)."""
    req = _make_request()
    k_alpha = build_rate_limit_scope(req, _make_principal("tenant-alpha"))  # type: ignore[arg-type]
    k_beta = build_rate_limit_scope(req, _make_principal("tenant-beta"))  # type: ignore[arg-type]
    assert k_alpha != k_beta
    assert "tenant-alpha" in k_alpha and "tenant-beta" in k_beta

    for bad_tenant in ("tenant..alpha", "bad tenant", "bad\ntenant"):
        with pytest.raises(HTTPException) as exc_info:
            build_rate_limit_scope(req, _make_principal(bad_tenant))  # type: ignore[arg-type]
        assert exc_info.value.status_code == 403


def test_day136_probe_redis_resp_ping_classifies_pong_eof_and_refused() -> None:
    """[MOCKED] Preflight probe classifies +PONG, immediate EOF, and OSError accurately."""
    def _mock_sock(reply: bytes) -> MagicMock:
        cm = MagicMock()
        sock = cm.__enter__.return_value
        sock.recv.return_value = reply
        return cm

    with patch.object(socket, "create_connection", return_value=_mock_sock(b"+PONG\r\n")):
        ok = _probe_redis_resp_ping()
    assert ok["reachable"] is True and ok["blocker_id"] is None

    with patch.object(socket, "create_connection", return_value=_mock_sock(b"")):
        eof = _probe_redis_resp_ping()
    assert eof["reachable"] is False and eof["blocker_id"] == "REDIS-HOST-LOOPBACK-EOF-133"

    with patch.object(socket, "create_connection", side_effect=ConnectionRefusedError("refused")):
        refused = _probe_redis_resp_ping()
    assert refused["reachable"] is False and refused["blocker_id"] == "REDIS-UNREACHABLE"
