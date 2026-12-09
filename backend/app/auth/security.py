"""
AutoSOC — Authentication Cryptographic Primitives, Token Verification,
Revocation Registry, Attempt Lockout & Secure Bootstrap User Store (Days 67–68).

Zero external JWT/password dependencies: uses Python 3.11 stdlib OpenSSL `hashlib.scrypt`
for memory-hard password verification and constant-time HMAC-SHA256 (`HS256`) JWT signing
and validation, integrated with Redis (`revoked JTI` + failure throttling) and safe
in-memory bounded fallback for single-node/unit operation.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import hmac
import json
import logging
import re
import secrets
import sys
import threading
import time
from typing import Any, Dict, List, Optional, Protocol, Tuple, runtime_checkable
import uuid

from app.auth.rbac import (
    AuthenticatedPrincipal,
    AuthenticationError,
    AuthRoleEnum,
)
from app.core.config import settings
from app.events.validation import has_unsafe_control_chars

logger = logging.getLogger("autosoc")

_SCRYPT_N = 16384
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_DKLEN = 32
_SCRYPT_PREFIX = "scrypt"
_MIN_JWT_SECRET_LEN = 32
_CLOCK_SKEW_SECONDS = 30
_SAFE_TENANT_RE = re.compile(r"^[a-z0-9][a-z0-9._:-]{0,63}$")
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@-]{0,127}$")


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64u_decode(segment: str) -> bytes:
    if not segment or not isinstance(segment, str) or any(ch.isspace() for ch in segment):
        raise ValueError("Malformed base64url segment")
    if "=" in segment:
        raise ValueError("Unexpected base64 padding in compact token segment")
    padded = segment + ("=" * (-len(segment) % 4))
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def hash_password(password: str, *, salt: Optional[bytes] = None) -> str:
    """Hash a plaintext password using memory-hard RFC 7914 `scrypt`."""
    if not isinstance(password, str) or not password or "\x00" in password or len(password) > 256:
        raise ValueError("Password must be 1-256 characters without NUL bytes")
    salt_bytes = salt if salt is not None else secrets.token_bytes(16)
    if len(salt_bytes) < 16:
        raise ValueError("Salt must be at least 16 bytes")
    derived = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt_bytes,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=_SCRYPT_DKLEN,
    )
    return (
        f"{_SCRYPT_PREFIX}${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}$"
        f"{_b64u_encode(salt_bytes)}${_b64u_encode(derived)}"
    )


def verify_password(password: str, stored_hash: str) -> bool:
    """Constant-time verification of a candidate password against an `scrypt` hash."""
    if (
        not isinstance(password, str)
        or not isinstance(stored_hash, str)
        or not password
        or "\x00" in password
        or len(password) > 256
    ):
        return False
    parts = stored_hash.strip().split("$")
    if len(parts) != 6 or parts[0] != _SCRYPT_PREFIX:
        return False
    try:
        n_val = int(parts[1])
        r_val = int(parts[2])
        p_val = int(parts[3])
        if (
            n_val < 1024
            or n_val > 65536
            or (n_val & (n_val - 1)) != 0
            or r_val < 1
            or r_val > 32
            or p_val < 1
            or p_val > 8
        ):
            return False
        salt_bytes = _b64u_decode(parts[4])
        expected_dk = _b64u_decode(parts[5])
        if len(salt_bytes) < 16 or len(expected_dk) != _SCRYPT_DKLEN:
            return False
        candidate_dk = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt_bytes,
            n=n_val,
            r=r_val,
            p=p_val,
            dklen=_SCRYPT_DKLEN,
        )
        return hmac.compare_digest(candidate_dk, expected_dk)
    except Exception:
        return False


_DUMMY_PASSWORD_HASH: Optional[str] = None


def verify_dummy_password(candidate_password: str) -> None:
    """Burn constant `scrypt` work on missing usernames to defeat timing enumeration."""
    global _DUMMY_PASSWORD_HASH
    if _DUMMY_PASSWORD_HASH is None:
        _DUMMY_PASSWORD_HASH = hash_password("autosoc-constant-time-dummy-password-never-used")
    verify_password(candidate_password, _DUMMY_PASSWORD_HASH)


def _validate_optional_tenant(tenant_id: Any) -> Optional[str]:
    if tenant_id is None:
        return None
    if not isinstance(tenant_id, str) or has_unsafe_control_chars(tenant_id):
        raise ValueError("Invalid tenant_id")
    cleaned = tenant_id.strip().lower()
    if not cleaned:
        return None
    if ".." in cleaned or "@" in cleaned or not _SAFE_TENANT_RE.fullmatch(cleaned):
        raise ValueError("Invalid tenant_id format")
    return cleaned


@dataclass(frozen=True)
class JwtTokenClaims:
    """Validated claims decoded from a signed AutoSOC HS256 JWT."""

    user_id: str
    username: str
    role: AuthRoleEnum
    tenant_id: Optional[str]
    token_jti: str
    token_use: str
    issued_at: int
    expires_at: int
    issuer: str
    audience: str


def create_signed_jwt(
    *,
    secret: str,
    user_id: str,
    username: str,
    role: AuthRoleEnum,
    tenant_id: Optional[str],
    issuer: str,
    audience: str,
    expires_in_seconds: int,
    token_use: str = "access",
    token_jti: Optional[str] = None,
    now_ts: Optional[int] = None,
) -> Tuple[str, JwtTokenClaims]:
    """Mint a signed HS256 JWT with explicit `token_use`, `jti`, `iss`, `aud`, and `exp`."""
    if not isinstance(secret, str) or len(secret) < _MIN_JWT_SECRET_LEN:
        raise ValueError("JWT secret must be at least 32 characters")
    if token_use not in ("access", "refresh"):
        raise ValueError("token_use must be 'access' or 'refresh'")
    if not _SAFE_ID_RE.fullmatch(user_id) or not _SAFE_ID_RE.fullmatch(username):
        raise ValueError("Invalid subject identity fields for JWT")
    clean_tenant = _validate_optional_tenant(tenant_id)
    now_i = int(now_ts if now_ts is not None else time.time())
    ttl = int(expires_in_seconds)
    if ttl < 1 or ttl > 604_800:
        raise ValueError("Token lifetime out of bounds")
    jti = token_jti or uuid.uuid4().hex

    header = {"alg": "HS256", "typ": "JWT"}
    payload: Dict[str, Any] = {
        "iss": issuer,
        "aud": audience,
        "sub": user_id,
        "username": username,
        "role": role.value,
        "jti": jti,
        "token_use": token_use,
        "iat": now_i,
        "nbf": now_i,
        "exp": now_i + ttl,
        "auth_method": "local_jwt_password",
    }
    if clean_tenant is not None:
        payload["tenant_id"] = clean_tenant

    header_seg = _b64u_encode(json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    payload_seg = _b64u_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    signing_input = f"{header_seg}.{payload_seg}".encode("ascii")
    sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    token = f"{header_seg}.{payload_seg}.{_b64u_encode(sig)}"
    claims = JwtTokenClaims(
        user_id=user_id,
        username=username,
        role=role,
        tenant_id=clean_tenant,
        token_jti=jti,
        token_use=token_use,
        issued_at=now_i,
        expires_at=now_i + ttl,
        issuer=issuer,
        audience=audience,
    )
    return token, claims


def decode_and_verify_jwt(
    token: str,
    *,
    secret: str,
    expected_issuer: str,
    expected_audience: str,
    expected_token_use: str = "access",
    now_ts: Optional[int] = None,
) -> JwtTokenClaims:
    """Strictly verify HS256 JWT signature, algorithm, claims, and lifetime."""
    if not isinstance(secret, str) or len(secret) < _MIN_JWT_SECRET_LEN:
        raise AuthenticationError("Authentication verifier is misconfigured", reason_code="verifier_unconfigured")
    if not isinstance(token, str) or len(token) > 4096 or has_unsafe_control_chars(token) or any(ch.isspace() for ch in token):
        raise AuthenticationError("Invalid token format", reason_code="malformed_token")
    segments = token.split(".")
    if len(segments) != 3:
        raise AuthenticationError("Invalid JWT segment structure", reason_code="malformed_token")
    header_seg, payload_seg, sig_seg = segments

    try:
        header = json.loads(_b64u_decode(header_seg).decode("utf-8"))
        payload = json.loads(_b64u_decode(payload_seg).decode("utf-8"))
        provided_sig = _b64u_decode(sig_seg)
    except Exception as exc:
        raise AuthenticationError("Malformed JWT encoding", reason_code="malformed_token") from exc

    if not isinstance(header, dict) or header.get("alg") != "HS256" or header.get("typ") != "JWT":
        raise AuthenticationError("Unsupported JWT algorithm or header", reason_code="unsupported_alg")

    signing_input = f"{header_seg}.{payload_seg}".encode("ascii")
    expected_sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    if not hmac.compare_digest(provided_sig, expected_sig):
        raise AuthenticationError("Invalid token signature", reason_code="invalid_signature")

    if not isinstance(payload, dict):
        raise AuthenticationError("Malformed JWT payload", reason_code="malformed_token")
    if payload.get("iss") != expected_issuer or payload.get("aud") != expected_audience:
        raise AuthenticationError("Token issuer or audience mismatch", reason_code="claim_mismatch")
    if payload.get("token_use") != expected_token_use:
        raise AuthenticationError("Invalid token type for requested operation", reason_code="wrong_token_use")

    iat = payload.get("iat")
    nbf = payload.get("nbf")
    exp = payload.get("exp")
    if any(isinstance(v, bool) or not isinstance(v, int) for v in (iat, nbf, exp)):
        raise AuthenticationError("Invalid token timestamps", reason_code="invalid_timestamps")

    now_i = int(now_ts if now_ts is not None else time.time())
    if now_i >= exp:
        raise AuthenticationError("Token has expired", reason_code="token_expired")
    if nbf > now_i + _CLOCK_SKEW_SECONDS or iat > now_i + _CLOCK_SKEW_SECONDS:
        raise AuthenticationError("Token not valid yet", reason_code="token_not_yet_valid")

    sub = payload.get("sub")
    username = payload.get("username")
    raw_role = payload.get("role")
    jti = payload.get("jti")
    if not isinstance(sub, str) or not _SAFE_ID_RE.fullmatch(sub):
        raise AuthenticationError("Invalid token subject", reason_code="invalid_subject")
    if not isinstance(username, str) or not _SAFE_ID_RE.fullmatch(username):
        raise AuthenticationError("Invalid token username", reason_code="invalid_subject")
    if not isinstance(jti, str) or not jti.strip() or len(jti) > 128 or has_unsafe_control_chars(jti):
        raise AuthenticationError("Missing or invalid token jti", reason_code="invalid_jti")
    try:
        role = AuthRoleEnum(str(raw_role))
    except ValueError as exc:
        raise AuthenticationError("Invalid role claim", reason_code="invalid_role") from exc
    try:
        clean_tenant = _validate_optional_tenant(payload.get("tenant_id"))
    except ValueError as exc:
        raise AuthenticationError("Invalid tenant claim", reason_code="invalid_tenant") from exc

    return JwtTokenClaims(
        user_id=sub,
        username=username,
        role=role,
        tenant_id=clean_tenant,
        token_jti=jti.strip(),
        token_use=expected_token_use,
        issued_at=iat,
        expires_at=exp,
        issuer=expected_issuer,
        audience=expected_audience,
    )


@runtime_checkable
class TokenRevocationStoreProtocol(Protocol):
    async def revoke(self, jti: str, ttl_seconds: int) -> None:
        ...

    async def is_revoked(self, jti: str) -> bool:
        ...


class HybridTokenRevocationStore:
    """
    Revocation registry using Redis (`auth:revoked:jti:<jti>`) when connected, backed by
    a thread-safe bounded local TTL cache for immediate revocation during unit tests
    or single-node Redis degradation.
    """

    _MAX_LOCAL_ENTRIES = 10_000

    def __init__(self, redis_service_provider: Any = None) -> None:
        self._redis_provider = redis_service_provider
        self._local: Dict[str, float] = {}
        self._lock = threading.Lock()

    def _prune_locked(self, now: float) -> None:
        expired = [k for k, exp_ts in self._local.items() if exp_ts <= now]
        for k in expired:
            self._local.pop(k, None)
        while len(self._local) > self._MAX_LOCAL_ENTRIES:
            oldest_key = next(iter(self._local))
            self._local.pop(oldest_key, None)

    def _get_redis_client(self) -> Any:
        if self._redis_provider is None:
            return None
        svc = self._redis_provider() if callable(self._redis_provider) else self._redis_provider
        return getattr(svc, "client", None)

    async def revoke(self, jti: str, ttl_seconds: int) -> None:
        clean_jti = jti.strip()
        eff_ttl = max(1, min(604_800, int(ttl_seconds)))
        now = time.monotonic()
        with self._lock:
            self._prune_locked(now)
            self._local[clean_jti] = now + eff_ttl
        client = self._get_redis_client()
        if client is not None:
            try:
                await client.set(f"auth:revoked:jti:{clean_jti}", "1", ex=eff_ttl)
            except Exception as exc:
                logger.warning("Redis revocation write degraded cleanly (%s).", type(exc).__name__)

    async def is_revoked(self, jti: str) -> bool:
        clean_jti = jti.strip()
        now = time.monotonic()
        with self._lock:
            self._prune_locked(now)
            if clean_jti in self._local:
                return True
        client = self._get_redis_client()
        if client is not None:
            try:
                exists_res = await client.exists(f"auth:revoked:jti:{clean_jti}")
                return bool(exists_res)
            except Exception as exc:
                logger.warning("Redis revocation lookup degraded cleanly (%s).", type(exc).__name__)
        return False


_DEFAULT_REVOCATION_STORE: Optional[HybridTokenRevocationStore] = None


def get_default_revocation_store() -> HybridTokenRevocationStore:
    global _DEFAULT_REVOCATION_STORE
    if _DEFAULT_REVOCATION_STORE is None:
        from app.services.redis_client import redis_service

        _DEFAULT_REVOCATION_STORE = HybridTokenRevocationStore(redis_service)
    return _DEFAULT_REVOCATION_STORE


@dataclass(frozen=True)
class BootstrapUserAccount:
    """Validated server-side operator account record loaded from configuration."""

    user_id: str
    username: str
    email: Optional[str]
    role: AuthRoleEnum
    tenant_id: Optional[str]
    password_hash: str
    is_active: bool = True


class ConfiguredUserAccountStore:
    """
    Fail-closed operator account store loaded strictly from explicit JSON configuration
    (`AUTH_BOOTSTRAP_USERS_JSON`). Zero hardcoded default accounts or plaintext secrets.
    """

    def __init__(self, accounts: Optional[List[BootstrapUserAccount]] = None) -> None:
        self._by_username: Dict[str, BootstrapUserAccount] = {}
        self._by_email: Dict[str, BootstrapUserAccount] = {}
        self._by_user_id: Dict[str, BootstrapUserAccount] = {}
        for acct in accounts or []:
            self._register(acct)

    def _register(self, acct: BootstrapUserAccount) -> None:
        uname_key = acct.username.lower()
        if acct.user_id in self._by_user_id or uname_key in self._by_username:
            raise ValueError(f"Duplicate bootstrap user_id or username: {acct.username!r}")
        if acct.email is not None:
            email_key = acct.email.lower()
            if email_key in self._by_email:
                raise ValueError("Duplicate bootstrap user email")
            self._by_email[email_key] = acct
        self._by_user_id[acct.user_id] = acct
        self._by_username[uname_key] = acct

    @property
    def is_configured(self) -> bool:
        return len(self._by_user_id) > 0

    def find_by_login(self, *, username: Optional[str], email: Optional[str]) -> Optional[BootstrapUserAccount]:
        if email:
            return self._by_email.get(email.strip().lower())
        if username:
            return self._by_username.get(username.strip().lower())
        return None

    def find_by_user_id(self, user_id: str) -> Optional[BootstrapUserAccount]:
        return self._by_user_id.get(user_id)

    @classmethod
    def from_json_str(cls, raw_json: Optional[str]) -> "ConfiguredUserAccountStore":
        if raw_json is None or not raw_json.strip():
            return cls([])
        parsed = json.loads(raw_json)
        if not isinstance(parsed, list):
            raise ValueError("AUTH_BOOTSTRAP_USERS_JSON must be a JSON array")
        accounts: List[BootstrapUserAccount] = []
        for entry in parsed:
            if not isinstance(entry, dict):
                raise ValueError("Each bootstrap user entry must be an object")
            if "password" in entry:
                raise ValueError("Plaintext 'password' key forbidden in AUTH_BOOTSTRAP_USERS_JSON; store 'password_hash'")
            user_id = str(entry.get("user_id") or "").strip()
            username = str(entry.get("username") or "").strip()
            raw_email = entry.get("email")
            email = str(raw_email).strip().lower() if isinstance(raw_email, str) and raw_email.strip() else None
            if not _SAFE_ID_RE.fullmatch(user_id) or not _SAFE_ID_RE.fullmatch(username):
                raise ValueError("Invalid bootstrap user_id or username")
            role = AuthRoleEnum(str(entry.get("role") or ""))
            tenant_id = _validate_optional_tenant(entry.get("tenant_id"))
            pw_hash = str(entry.get("password_hash") or "").strip()
            if not pw_hash.startswith(f"{_SCRYPT_PREFIX}$") or len(pw_hash.split("$")) != 6:
                raise ValueError("Bootstrap user password_hash must use verified scrypt$ format")
            is_active = entry.get("is_active", True)
            if not isinstance(is_active, bool):
                raise ValueError("Bootstrap user is_active must be a strict boolean")
            accounts.append(
                BootstrapUserAccount(
                    user_id=user_id,
                    username=username,
                    email=email,
                    role=role,
                    tenant_id=tenant_id,
                    password_hash=pw_hash,
                    is_active=is_active,
                )
            )
        return cls(accounts)


class LoginAttemptTracker:
    """
    Bounded failed-login throttling keyed symmetrically by SHA-256 digest of identifier
    so attackers cannot enumerate existing vs. non-existing usernames via lockout timing/429s.
    """

    def __init__(
        self,
        *,
        max_attempts: int = 5,
        lockout_seconds: int = 300,
        redis_service_provider: Any = None,
    ) -> None:
        self._max_attempts = max(1, int(max_attempts))
        self._lockout_seconds = max(30, int(lockout_seconds))
        self._redis_provider = redis_service_provider
        self._local: Dict[str, Tuple[int, float]] = {}
        self._lock = threading.Lock()

    @staticmethod
    def _key(identifier: str) -> str:
        digest = hashlib.sha256(identifier.strip().lower().encode("utf-8")).hexdigest()[:24]
        return f"auth:fail:{digest}"

    def _get_redis_client(self) -> Any:
        if self._redis_provider is None:
            return None
        svc = self._redis_provider() if callable(self._redis_provider) else self._redis_provider
        return getattr(svc, "client", None)

    async def check_locked(self, identifier: str) -> Optional[int]:
        key = self._key(identifier)
        now = time.monotonic()
        with self._lock:
            entry = self._local.get(key)
            if entry is not None:
                count, exp_ts = entry
                if exp_ts <= now:
                    self._local.pop(key, None)
                elif count >= self._max_attempts:
                    return max(1, int(exp_ts - now))
        client = self._get_redis_client()
        if client is not None:
            try:
                raw_cnt = await client.get(key)
                if raw_cnt is not None and int(raw_cnt) >= self._max_attempts:
                    ttl = await client.ttl(key)
                    return max(1, int(ttl if ttl and ttl > 0 else self._lockout_seconds))
            except Exception:
                pass
        return None

    async def record_failure(self, identifier: str) -> Optional[int]:
        key = self._key(identifier)
        now = time.monotonic()
        with self._lock:
            entry = self._local.get(key)
            if entry is None or entry[1] <= now:
                count = 1
                exp_ts = now + self._lockout_seconds
            else:
                count = entry[0] + 1
                exp_ts = entry[1]
            if len(self._local) > 10_000:
                self._local.clear()
            self._local[key] = (count, exp_ts)
            local_retry = max(1, int(exp_ts - now)) if count >= self._max_attempts else None

        client = self._get_redis_client()
        if client is not None:
            try:
                new_cnt = await client.incr(key)
                if int(new_cnt) == 1:
                    await client.expire(key, self._lockout_seconds)
                if int(new_cnt) >= self._max_attempts:
                    ttl = await client.ttl(key)
                    return max(1, int(ttl if ttl and ttl > 0 else self._lockout_seconds))
            except Exception:
                pass
        return local_retry

    async def clear(self, identifier: str) -> None:
        key = self._key(identifier)
        with self._lock:
            self._local.pop(key, None)
        client = self._get_redis_client()
        if client is not None:
            try:
                await client.delete(key)
            except Exception:
                pass


class LocalJwtTokenVerifier:
    """Server-side `TokenVerifierProtocol` verifying HS256 JWTs + revocation state."""

    def __init__(
        self,
        *,
        secret: str,
        issuer: str,
        audience: str,
        revocation_store: Optional[TokenRevocationStoreProtocol] = None,
        user_store: Optional[ConfiguredUserAccountStore] = None,
    ) -> None:
        self._secret = secret
        self._issuer = issuer
        self._audience = audience
        self._revocation = revocation_store if revocation_store is not None else get_default_revocation_store()
        self._user_store = user_store

    async def verify_access_token(self, token: str) -> AuthenticatedPrincipal:
        claims = decode_and_verify_jwt(
            token,
            secret=self._secret,
            expected_issuer=self._issuer,
            expected_audience=self._audience,
            expected_token_use="access",
        )
        if await self._revocation.is_revoked(claims.token_jti):
            raise AuthenticationError("Token has been revoked", reason_code="token_revoked")

        is_active = True
        if self._user_store is not None and self._user_store.is_configured:
            acct = self._user_store.find_by_user_id(claims.user_id)
            if acct is None or acct.is_active is not True:
                raise AuthenticationError("Account disabled or unavailable", reason_code="account_inactive")
            if acct.role != claims.role:
                raise AuthenticationError("Account role assignment changed", reason_code="invalid_role")
            if acct.tenant_id != claims.tenant_id:
                raise AuthenticationError("Account tenant boundary changed", reason_code="invalid_tenant")
            is_active = acct.is_active

        return AuthenticatedPrincipal(
            user_id=claims.user_id,
            username=claims.username,
            role=claims.role,
            tenant_id=claims.tenant_id,
            token_jti=claims.token_jti,
            is_active=is_active,
            auth_method="local_jwt_password",
        )


def build_configured_user_store(settings_obj: Optional[Any] = None) -> ConfiguredUserAccountStore:
    cfg = settings_obj if settings_obj is not None else settings
    secret_raw = getattr(cfg, "AUTH_BOOTSTRAP_USERS_JSON", None)
    raw_json = secret_raw.get_secret_value() if hasattr(secret_raw, "get_secret_value") else secret_raw
    return ConfiguredUserAccountStore.from_json_str(raw_json)


def build_configured_token_verifier(settings_obj: Optional[Any] = None) -> Optional[LocalJwtTokenVerifier]:
    cfg = settings_obj if settings_obj is not None else settings
    mode = str(getattr(cfg, "AUTH_PROVIDER_MODE", "local_jwt_password") or "").strip().lower()
    if mode != "local_jwt_password":
        return None
    raw_secret_obj = getattr(cfg, "AUTH_JWT_SECRET", None)
    if raw_secret_obj is None:
        return None
    secret = raw_secret_obj.get_secret_value() if hasattr(raw_secret_obj, "get_secret_value") else str(raw_secret_obj)
    if not secret or len(secret.strip()) < _MIN_JWT_SECRET_LEN:
        return None
    user_store = build_configured_user_store(cfg)
    return LocalJwtTokenVerifier(
        secret=secret.strip(),
        issuer=str(getattr(cfg, "AUTH_JWT_ISSUER", "autosoc-api")),
        audience=str(getattr(cfg, "AUTH_JWT_AUDIENCE", "autosoc-operators")),
        revocation_store=get_default_revocation_store(),
        user_store=user_store if user_store.is_configured else None,
    )


def _cli_main() -> int:
    """Secure helper generating `scrypt` password hash from stdin without shell-arg leaks."""
    if not sys.stdin.isatty():
        pw = sys.stdin.read().rstrip("\r\n")
    else:
        import getpass

        pw = getpass.getpass("Password to hash for AUTH_BOOTSTRAP_USERS_JSON: ")
    print(hash_password(pw))
    return 0


if __name__ == "__main__":
    raise SystemExit(_cli_main())
