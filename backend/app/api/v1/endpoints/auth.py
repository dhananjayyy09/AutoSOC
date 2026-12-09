"""
AutoSOC — Mounted Versioned Authentication Endpoints (`/api/v1/auth/*`, Days 67–68).

Mounts:
  - `POST /api/v1/auth/login`
  - `POST /api/v1/auth/refresh`
  - `POST /api/v1/auth/logout`
  - `GET /api/v1/auth/me`

Fails closed (`503 Service Unavailable`) when JWT secret or bootstrap accounts are unconfigured.
"""

from __future__ import annotations

from app.auth.service import (
    AuthServiceProtocol,
    build_auth_router,
    get_default_auth_service,
)


def get_auth_service() -> AuthServiceProtocol:
    """FastAPI dependency provider resolving configured auth service fail-closed."""
    return get_default_auth_service()


router = build_auth_router(service_provider=get_auth_service)
