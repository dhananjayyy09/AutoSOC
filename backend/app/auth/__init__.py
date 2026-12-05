"""AutoSOC Auth/RBAC dependency interface exports."""

from app.auth.rbac import (
    ANALYST_OR_HIGHER_ROLES,
    READ_ACCESS_ROLES,
    AuthenticatedPrincipal,
    AuthenticationError,
    AuthRoleEnum,
    TokenVerifierProtocol,
    get_current_principal,
    get_token_verifier,
    require_roles,
)

__all__ = [
    "ANALYST_OR_HIGHER_ROLES",
    "AuthenticatedPrincipal",
    "AuthenticationError",
    "AuthRoleEnum",
    "READ_ACCESS_ROLES",
    "TokenVerifierProtocol",
    "get_current_principal",
    "get_token_verifier",
    "require_roles",
]
