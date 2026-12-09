"""
AutoSOC - Authentication DTO Contracts & Migration 013 Readiness Spec (Day 46)

Defines frontend-aligned authentication request/response models matching
`frontend/src/types/index.ts` and documents the design specification for deferred
Migration 013 (`users` + `audit_logs`) without executing unapproved DDL or
exposing unapproved `/api/v1/auth/*` production endpoints.
"""

from __future__ import annotations

from enum import Enum
import re
from typing import Dict, Optional, Tuple

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.auth.rbac import AuthRoleEnum
from app.events.validation import has_unsafe_control_chars

_EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,255}\.[^@\s]{1,63}$")
_USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@-]{1,127}$")
_MAX_PASSWORD_LEN = 256
_MAX_TOKEN_LEN = 4096


class AuthProviderModeEnum(str, Enum):
    """Candidate authentication modes awaiting project-owner Decision #6 sign-off."""

    LOCAL_JWT_PASSWORD = "local_jwt_password"
    EXTERNAL_OIDC_JWKS = "external_oidc_jwks"


class AuthUserDTO(BaseModel):
    """Canonical operator/service user profile aligned with frontend `AuthUser`."""

    model_config = ConfigDict(extra="forbid")

    user_id: str = Field(..., min_length=1, max_length=128)
    username: Optional[str] = Field(default=None, max_length=128)
    email: Optional[str] = Field(default=None, max_length=255)
    role: AuthRoleEnum
    tenant_id: Optional[str] = Field(default=None, min_length=1, max_length=64)
    is_active: bool = True

    @field_validator("user_id", "username", "email", "tenant_id")
    @classmethod
    def _reject_control_chars(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        if "\x00" in value or has_unsafe_control_chars(value):
            raise ValueError("Identity field contains unsafe control characters")
        cleaned = value.strip()
        return cleaned or None


class AuthLoginRequest(BaseModel):
    """
    Request payload aligned with `POST /api/v1/auth/login` and frontend `LoginRequest`.
    Requires either `username` or `email` (never blank) plus a bounded `password`.
    """

    model_config = ConfigDict(extra="forbid")

    username: Optional[str] = Field(default=None, max_length=128)
    email: Optional[str] = Field(default=None, max_length=255)
    password: str = Field(..., min_length=1, max_length=_MAX_PASSWORD_LEN)

    @field_validator("username")
    @classmethod
    def _validate_username(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        if "\x00" in value or has_unsafe_control_chars(value):
            raise ValueError("username must not contain control characters")
        cleaned = value.strip()
        if not cleaned:
            return None
        if not _USERNAME_RE.fullmatch(cleaned):
            raise ValueError("Invalid username format")
        return cleaned

    @field_validator("email")
    @classmethod
    def _validate_email(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        if "\x00" in value or has_unsafe_control_chars(value):
            raise ValueError("email must not contain control characters")
        cleaned = value.strip().lower()
        if not cleaned:
            return None
        if not _EMAIL_RE.fullmatch(cleaned):
            raise ValueError("Invalid email address format")
        return cleaned

    @field_validator("password")
    @classmethod
    def _validate_password(cls, value: str) -> str:
        if "\x00" in value:
            raise ValueError("password must not contain NUL bytes")
        if len(value) > _MAX_PASSWORD_LEN or not value:
            raise ValueError("password must be 1-256 characters")
        return value

    @model_validator(mode="after")
    def _require_identifier(self) -> "AuthLoginRequest":
        if not self.username and not self.email:
            raise ValueError("Either username or email is required")
        return self


class AuthLoginResponse(BaseModel):
    """Response payload aligned with frontend `LoginResponse`."""

    model_config = ConfigDict(extra="forbid")

    access_token: str = Field(..., min_length=1, max_length=_MAX_TOKEN_LEN)
    token_type: str = Field(default="bearer", min_length=1, max_length=32)
    expires_in: int = Field(..., ge=60, le=86_400)
    refresh_token: Optional[str] = Field(default=None, min_length=1, max_length=_MAX_TOKEN_LEN)
    refresh_expires_in: Optional[int] = Field(default=None, ge=60, le=604_800)
    user: AuthUserDTO

    @field_validator("access_token", "refresh_token")
    @classmethod
    def _validate_access_token(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in value):
            raise ValueError("token must not contain whitespace or control characters")
        return value


class AuthRefreshRequest(BaseModel):
    """Request model for optional bearer/body refresh flow once Decision #10 is ratified."""

    model_config = ConfigDict(extra="forbid")

    refresh_token: Optional[str] = Field(default=None, min_length=1, max_length=_MAX_TOKEN_LEN)

    @field_validator("refresh_token")
    @classmethod
    def _validate_refresh_token(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in value):
            raise ValueError("refresh_token must not contain whitespace or control characters")
        return value


class AuthLogoutRequest(BaseModel):
    """Optional logout body allowing callers to revoke a paired refresh token cleanly."""

    model_config = ConfigDict(extra="forbid")

    refresh_token: Optional[str] = Field(default=None, min_length=1, max_length=_MAX_TOKEN_LEN)

    @field_validator("refresh_token")
    @classmethod
    def _validate_logout_refresh_token(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in value):
            raise ValueError("refresh_token must not contain whitespace or control characters")
        return value


class AuthLogoutResponse(BaseModel):
    """Canonical logout / token revocation acknowledgement DTO."""

    model_config = ConfigDict(extra="forbid")

    logged_out: bool = True
    revoked_at: str = Field(..., min_length=1, max_length=64)


# Non-executable Migration 013 schema readiness contract (deferred until Decision #6 approval)
MIGRATION_013_SPEC: Dict[str, Tuple[str, ...]] = {
    "users": (
        "id (SERIAL PK)",
        "user_id (VARCHAR(36) UNIQUE NOT NULL)",
        "username (VARCHAR(128) UNIQUE NOT NULL)",
        "email (VARCHAR(255) UNIQUE NOT NULL)",
        "hashed_password (TEXT NULL — required for local_jwt_password; NULLable for external_oidc_jwks)",
        "auth_provider (VARCHAR(32) NOT NULL DEFAULT 'local')",
        "external_subject (VARCHAR(255) NULL)",
        "role (VARCHAR(32) CHECK IN ('admin','senior_analyst','analyst','read_only','service','agent'))",
        "is_active (BOOLEAN NOT NULL DEFAULT TRUE)",
        "failed_login_attempts (INTEGER NOT NULL DEFAULT 0)",
        "locked_until (TIMESTAMPTZ NULL)",
        "password_updated_at (TIMESTAMPTZ NULL)",
        "created_at / updated_at (TIMESTAMPTZ NOT NULL)",
    ),
    "audit_logs": (
        "id (BIGSERIAL PK)",
        "audit_id (VARCHAR(36) UNIQUE NOT NULL)",
        "timestamp (TIMESTAMPTZ NOT NULL)",
        "event_type (VARCHAR(64) NOT NULL)",
        "actor_user_id (VARCHAR(128) NULL)",
        "actor_username (VARCHAR(128) NULL)",
        "actor_role (VARCHAR(32) NULL)",
        "resource_type (VARCHAR(64) NOT NULL)",
        "resource_id (VARCHAR(128) NULL)",
        "action (VARCHAR(64) NOT NULL)",
        "outcome (VARCHAR(32) NOT NULL)",
        "correlation_id (VARCHAR(128) NULL)",
        "details (JSONB NOT NULL DEFAULT '{}'::jsonb — redacted only)",
    ),
}
