"""AutoSOC Auth/RBAC dependency interface and readiness contract exports."""

from app.auth.contracts import (
    MIGRATION_013_SPEC,
    AuthLoginRequest,
    AuthLoginResponse,
    AuthLogoutResponse,
    AuthProviderModeEnum,
    AuthRefreshRequest,
    AuthUserDTO,
)
from app.auth.rbac import (
    ANALYST_OR_HIGHER_ROLES,
    ENRICHMENT_WRITE_ROLES,
    INGESTION_ROLES,
    READ_ACCESS_ROLES,
    AuthenticatedPrincipal,
    AuthenticationError,
    AuthRoleEnum,
    TokenVerifierProtocol,
    enforce_role_membership,
    get_current_principal,
    get_event_auth_enforced,
    get_token_verifier,
    require_roles,
)

__all__ = [
    "ANALYST_OR_HIGHER_ROLES",
    "AuthenticatedPrincipal",
    "AuthenticationError",
    "AuthLoginRequest",
    "AuthLoginResponse",
    "AuthLogoutResponse",
    "AuthProviderModeEnum",
    "AuthRefreshRequest",
    "AuthRoleEnum",
    "AuthUserDTO",
    "ENRICHMENT_WRITE_ROLES",
    "INGESTION_ROLES",
    "MIGRATION_013_SPEC",
    "READ_ACCESS_ROLES",
    "TokenVerifierProtocol",
    "enforce_role_membership",
    "get_current_principal",
    "get_event_auth_enforced",
    "get_token_verifier",
    "require_roles",
]
