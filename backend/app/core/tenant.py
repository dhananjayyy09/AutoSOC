"""
AutoSOC - Canonical Multi-Tenant Context, Validation & Isolation Helpers (Day 73)

Provides unified, fail-closed tenant identity validation, server-side scope
resolution (never trusting caller headers like X-Tenant-Id), trusted sensor-to-tenant
mapping parsing, metadata stamping, and cross-dialect SQLAlchemy JSONB/JSON filters
compatible with both PostgreSQL (`asyncpg`) and SQLite (`pysqlite`).
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import hashlib
import json
import logging
import re
from typing import Any, Dict, Mapping, Optional, Tuple

from fastapi import HTTPException, Request, status
from sqlalchemy import and_, exists, func, or_, select

logger = logging.getLogger("autosoc")

TENANT_METADATA_KEY = "tenant_id"
DEFAULT_MAX_TENANT_LENGTH = 64
MAX_SENSOR_TENANT_MAP_ENTRIES = 1024

_TENANT_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._:-]{1,63}$")
_CONTROL_CHAR_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]"
)
_SHA256_PREFIX_RE = re.compile(r"^(?:sha256:)?([0-9a-fA-F]{64})$")


class TenantIsolationError(ValueError):
    """Raised when tenant context violates isolation, syntax, or trust boundaries."""


class TenantScopeKind(str, Enum):
    """Explicit query/evaluation isolation mode across tenant boundaries."""

    TENANT = "tenant"
    GLOBAL = "global"
    UNATTRIBUTED = "unattributed"


@dataclass(frozen=True)
class TenantScope:
    """Resolved server-side tenant scope derived from principal + validated query filter."""

    kind: TenantScopeKind
    tenant_id: Optional[str] = None

    @property
    def is_global(self) -> bool:
        return self.kind == TenantScopeKind.GLOBAL

    @property
    def is_unattributed_only(self) -> bool:
        return self.kind == TenantScopeKind.UNATTRIBUTED


GLOBAL_TENANT_SCOPE = TenantScope(kind=TenantScopeKind.GLOBAL, tenant_id=None)
UNATTRIBUTED_TENANT_SCOPE = TenantScope(kind=TenantScopeKind.UNATTRIBUTED, tenant_id=None)


def make_tenant_scope(tenant_id: str) -> TenantScope:
    """Construct a strict single-tenant `TenantScope`."""
    clean = normalize_tenant_id(tenant_id, allow_none=False)
    assert clean is not None
    return TenantScope(kind=TenantScopeKind.TENANT, tenant_id=clean)


def normalize_tenant_id(value: Any, *, allow_none: bool = True) -> Optional[str]:
    """
    Validate and normalize a tenant identifier cleanly.
    Rejects non-strings, booleans, blank strings, control chars, and invalid syntax.
    """
    if value is None:
        if allow_none:
            return None
        raise TenantIsolationError("tenant_id is required and cannot be None")
    if not isinstance(value, str):
        raise TenantIsolationError("tenant_id must be a string")
    if _CONTROL_CHAR_RE.search(value):
        raise TenantIsolationError("tenant_id contains unsafe control characters")
    cleaned = value.strip().lower()
    if not cleaned:
        raise TenantIsolationError("tenant_id cannot be empty or whitespace")
    if ".." in cleaned:
        raise TenantIsolationError("tenant_id must not contain consecutive dots ('..')")
    if not _TENANT_ID_RE.fullmatch(cleaned):
        raise TenantIsolationError("tenant_id must match ^[a-z0-9][a-z0-9._:-]{1,63}$")
    return cleaned


def parse_sensor_tenant_map(raw_json: Optional[str]) -> Dict[str, str]:
    """
    Parse `KAFKA_SENSOR_TENANT_MAP_JSON` mapping trusted `sensor_id -> tenant_id`.
    Rejects non-dict payloads, wildcard keys (`*`), unsafe chars, and invalid tenants.
    """
    if raw_json is None:
        return {}
    if not isinstance(raw_json, str):
        raise ValueError("KAFKA_SENSOR_TENANT_MAP_JSON must be a JSON string")
    if _CONTROL_CHAR_RE.search(raw_json):
        raise ValueError("KAFKA_SENSOR_TENANT_MAP_JSON contains unsafe control characters")
    stripped = raw_json.strip()
    if not stripped:
        return {}
    try:
        parsed = json.loads(stripped)
    except json.JSONDecodeError as exc:
        raise ValueError("KAFKA_SENSOR_TENANT_MAP_JSON must contain valid JSON") from exc
    if not isinstance(parsed, dict):
        raise ValueError("KAFKA_SENSOR_TENANT_MAP_JSON must decode to a JSON object")
    if len(parsed) > MAX_SENSOR_TENANT_MAP_ENTRIES:
        raise ValueError(
            f"KAFKA_SENSOR_TENANT_MAP_JSON exceeds max entries ({MAX_SENSOR_TENANT_MAP_ENTRIES})"
        )

    out: Dict[str, str] = {}
    for raw_sensor, raw_tenant in parsed.items():
        if not isinstance(raw_sensor, str) or _CONTROL_CHAR_RE.search(raw_sensor):
            raise ValueError("Sensor identifier in KAFKA_SENSOR_TENANT_MAP_JSON must be a safe string")
        sensor_clean = raw_sensor.strip()
        if not sensor_clean or len(sensor_clean) > 255 or sensor_clean == "*":
            raise ValueError("Invalid sensor_id key in KAFKA_SENSOR_TENANT_MAP_JSON")
        tenant_clean = normalize_tenant_id(raw_tenant, allow_none=False)
        assert tenant_clean is not None
        out[sensor_clean] = tenant_clean
    return out


def resolve_trusted_sensor_tenant(
    sensor_id: Optional[str],
    sensor_map: Mapping[str, str],
) -> Optional[str]:
    """Resolve trusted tenant_id from an explicit configured sensor mapping."""
    if not isinstance(sensor_id, str) or not sensor_map:
        return None
    clean_sensor = sensor_id.strip()
    if not clean_sensor:
        return None
    mapped = sensor_map.get(clean_sensor)
    if mapped is None:
        return None
    return normalize_tenant_id(mapped, allow_none=False)


def extract_metadata_tenant_id(
    mapping: Any, *, strict: bool = False
) -> Optional[str]:
    """Extract normalized `tenant_id` from a metadata/provenance mapping."""
    if not isinstance(mapping, Mapping):
        return None
    raw = mapping.get(TENANT_METADATA_KEY)
    if raw is None:
        return None
    try:
        return normalize_tenant_id(raw, allow_none=True)
    except TenantIsolationError:
        if strict:
            raise
        return None


def extract_record_tenant_id(record: Any) -> Optional[str]:
    """
    Resolve `tenant_id` from an ORM record, Pydantic DTO, or dict payload safely
    without touching SQLAlchemy InstrumentedAttribute descriptors or client headers.
    """
    if record is None:
        return None
    if isinstance(record, Mapping):
        direct = extract_metadata_tenant_id(record)
        if direct is not None:
            return direct
        for container_key in (
            "metadata",
            "event_metadata",
            "alert_metadata",
            "rule_metadata",
            "provenance",
            "source_event_ref",
            "explanation_data",
        ):
            found = extract_metadata_tenant_id(record.get(container_key))
            if found is not None:
                return found
        return None

    direct_val = getattr(record, "tenant_id", None)
    if isinstance(direct_val, str):
        found = extract_metadata_tenant_id({TENANT_METADATA_KEY: direct_val})
        if found is not None:
            return found

    for attr_name in (
        "event_metadata",
        "alert_metadata",
        "rule_metadata",
        "metadata",
        "provenance",
        "source_event_ref",
        "explanation_data",
    ):
        container = getattr(record, attr_name, None)
        found = extract_metadata_tenant_id(container)
        if found is not None:
            return found
    return None


def stamp_tenant_metadata(
    metadata: Optional[Mapping[str, Any]],
    tenant_id: Optional[str],
) -> Dict[str, Any]:
    """
    Return a shallow copy of `metadata` stamped authoritatively with server-derived
    `tenant_id`, or stripped of any untrusted `tenant_id` claim when `tenant_id is None`.
    """
    out: Dict[str, Any] = dict(metadata) if isinstance(metadata, Mapping) else {}
    if tenant_id is None:
        out.pop(TENANT_METADATA_KEY, None)
        return out
    clean = normalize_tenant_id(tenant_id, allow_none=False)
    assert clean is not None
    out[TENANT_METADATA_KEY] = clean
    return out


def tenant_redis_scope_token(tenant_id: Optional[str]) -> Optional[str]:
    """
    Hash normalized `tenant_id` into a safe fixed-length 16-hex token for Redis keys.
    Returns `None` when `tenant_id is None` so unattributed keys keep Day 34 format.
    """
    clean = normalize_tenant_id(tenant_id, allow_none=True)
    if clean is None:
        return None
    return hashlib.sha256(clean.encode("utf-8")).hexdigest()[:16]


def _extract_json_tenant_expr(json_col: Any) -> Any:
    return json_col[TENANT_METADATA_KEY].as_string()


def build_column_tenant_filter(tenant_col: Any, scope: Optional[TenantScope]) -> Any:
    """
    Build an indexed cross-dialect SQLAlchemy filter predicate matching native SQL
    `tenant_id` column (`SCH-71-01`):
      - `scope is None` or `scope.is_global`: `None` (no restriction)
      - `scope.kind == TENANT`: exact indexed equality `tenant_col == scope.tenant_id`
      - `scope.kind == UNATTRIBUTED`: matches only unattributed rows (`tenant_id IS NULL`)
    """
    if scope is None or scope.kind == TenantScopeKind.GLOBAL:
        return None
    if scope.kind == TenantScopeKind.UNATTRIBUTED:
        return or_(tenant_col.is_(None), tenant_col == "")
    return tenant_col == scope.tenant_id


def build_json_tenant_filter(json_col: Any, scope: Optional[TenantScope]) -> Any:
    """
    Build a cross-dialect SQLAlchemy filter predicate matching `json_col['tenant_id']`:
      - `scope is None` or `scope.is_global`: `None` (no restriction)
      - `scope.kind == TENANT`: exact lowercase `tenant_id` match
      - `scope.kind == UNATTRIBUTED`: matches only rows with missing/null `tenant_id`
    """
    if scope is None or scope.kind == TenantScopeKind.GLOBAL:
        return None
    expr = _extract_json_tenant_expr(json_col)
    if scope.kind == TenantScopeKind.UNATTRIBUTED:
        return or_(expr.is_(None), expr == "")
    return expr == scope.tenant_id


def check_record_matches_scope(record: Any, scope: Optional[TenantScope]) -> bool:
    """Verify in-memory whether an ORM object/dict falls within `scope`."""
    if scope is None or scope.kind == TenantScopeKind.GLOBAL:
        return True
    rec_tenant = extract_record_tenant_id(record)
    if scope.kind == TenantScopeKind.UNATTRIBUTED:
        return rec_tenant is None
    return rec_tenant == scope.tenant_id


def forbid_missing_principal_tenant(
    request: Request,
    principal: Any,
    *,
    reason: str = "missing_principal_tenant",
    detail: str = "Authenticated principal lacks an assigned tenant boundary",
) -> None:
    """Fail closed with HTTP 403 and sanitized audit trail when tenant identity is required."""
    from app.audit.logger import emit_audit_event, safe_emit_audit_event

    cid = getattr(getattr(request, "state", None), "correlation_id", None)
    role_val = (
        principal.role.value
        if hasattr(getattr(principal, "role", None), "value")
        else None
    )
    safe_emit_audit_event(
        emitter=emit_audit_event,
        event_type="authz.deny",
        actor=getattr(principal, "username", None),
        actor_role=role_val,
        resource_type="endpoint",
        resource_id=request.url.path,
        action=request.method,
        outcome="denied",
        correlation_id=cid,
        details={"reason": reason, "tenant_id": None},
    )
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail=detail,
    )


def resolve_principal_tenant_scope(
    request: Request,
    principal: Optional[Any],
    *,
    explicit_tenant_id: Optional[str] = None,
    allow_anonymous: bool = False,
) -> Tuple[Optional[TenantScope], Optional[Dict[str, str]]]:
    """
    Resolve authoritative `TenantScope` from verified principal and optional query
    parameter `tenant_id` (`request.query_params` or `explicit_tenant_id`).
    Never reads `X-Tenant-Id` or unverified headers.

    Returns `(TenantScope, None)` on success, `(None, error_dict)` on HTTP 422
    query/principal validation errors, or raises HTTP 403/401 on fail-closed
    missing tenant / anonymous tenant query attempts.
    """
    from app.auth.rbac import GLOBAL_TENANT_SCOPE_ROLES

    query_tenant: Optional[str] = None
    has_query_param = False
    raw_query_tenant: Any = explicit_tenant_id
    if explicit_tenant_id is not None:
        has_query_param = True
    elif hasattr(request, "query_params") and "tenant_id" in request.query_params:
        has_query_param = True
        raw_query_tenant = request.query_params.get("tenant_id")

    if has_query_param:
        try:
            query_tenant = normalize_tenant_id(raw_query_tenant, allow_none=False)
        except TenantIsolationError as exc:
            return None, {
                "field": "query -> tenant_id",
                "message": str(exc),
                "type": "value_error",
            }

    if principal is None:
        if not allow_anonymous:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required",
                headers={"WWW-Authenticate": "Bearer"},
            )
        if query_tenant is not None:
            forbid_missing_principal_tenant(
                request,
                None,
                reason="anonymous_tenant_query_forbidden",
                detail="Authentication required to query a tenant boundary",
            )
        return UNATTRIBUTED_TENANT_SCOPE, None

    raw_principal_tenant = getattr(principal, "tenant_id", None)
    principal_tenant: Optional[str] = None
    if raw_principal_tenant is not None:
        try:
            principal_tenant = normalize_tenant_id(raw_principal_tenant, allow_none=False)
        except TenantIsolationError as exc:
            return None, {
                "field": "auth -> tenant_id",
                "message": str(exc),
                "type": "value_error",
            }

    if (
        principal_tenant is not None
        and query_tenant is not None
        and principal_tenant != query_tenant
    ):
        return None, {
            "field": "query -> tenant_id",
            "message": "Query tenant_id conflicts with authenticated principal tenant boundary",
            "type": "value_error",
        }

    role = getattr(principal, "role", None)
    if principal_tenant is None:
        if role not in GLOBAL_TENANT_SCOPE_ROLES:
            forbid_missing_principal_tenant(request, principal)
        if query_tenant is not None:
            return make_tenant_scope(query_tenant), None
        return GLOBAL_TENANT_SCOPE, None

    return make_tenant_scope(principal_tenant), None


def resolve_ingest_tenant_id(
    request: Request,
    principal: Optional[Any],
    *,
    sensor_id: Optional[str] = None,
    sensor_tenant_map: Optional[Mapping[str, str]] = None,
    allow_anonymous: bool = False,
) -> Optional[str]:
    """
    Derive trustworthy ingestion `tenant_id`:
      - Verified principal `tenant_id` takes strict precedence (for non-global
        principals missing a `tenant_id`, fails closed with HTTP 403).
      - Global principals (`ADMIN`/`SERVICE` with `tenant_id=None`) may resolve
        via explicit trusted `sensor_tenant_map` for `sensor_id`, else `None`.
      - Anonymous compatibility (`allow_anonymous=True` when auth not enforced):
        uses `sensor_tenant_map` if configured, otherwise `None` (never trusts
        `X-Tenant-Id` headers).
    """
    from app.auth.rbac import GLOBAL_TENANT_SCOPE_ROLES

    mapped_sensor_tenant = (
        resolve_trusted_sensor_tenant(sensor_id, sensor_tenant_map)
        if sensor_tenant_map
        else None
    )

    if principal is None:
        if not allow_anonymous:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required",
                headers={"WWW-Authenticate": "Bearer"},
            )
        return mapped_sensor_tenant

    raw_pt = getattr(principal, "tenant_id", None)
    principal_tenant: Optional[str] = None
    if raw_pt is not None:
        try:
            principal_tenant = normalize_tenant_id(raw_pt, allow_none=False)
        except TenantIsolationError as exc:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Authenticated principal has an invalid tenant boundary",
            ) from exc

    role = getattr(principal, "role", None)
    if principal_tenant is None:
        if role not in GLOBAL_TENANT_SCOPE_ROLES:
            forbid_missing_principal_tenant(request, principal)
        return mapped_sensor_tenant

    if mapped_sensor_tenant is not None and mapped_sensor_tenant != principal_tenant:
        forbid_missing_principal_tenant(
            request,
            principal,
            reason="sensor_tenant_mismatch",
            detail="Sensor tenant mapping conflicts with authenticated principal tenant boundary",
        )
    return principal_tenant


def scope_from_tenant_id(
    tenant_id: Optional[str], *, unattributed_when_none: bool = False
) -> Optional[TenantScope]:
    """Convert an optional string `tenant_id` into an explicit `TenantScope`."""
    if tenant_id is not None:
        return make_tenant_scope(tenant_id)
    if unattributed_when_none:
        return UNATTRIBUTED_TENANT_SCOPE
    return GLOBAL_TENANT_SCOPE


def get_session_dialect_name(session: Any) -> str:
    """Return engine dialect name for real SQLAlchemy sessions, or '' for mocks/fakes."""
    bind = getattr(session, "bind", None)
    dialect = getattr(bind, "dialect", None) if bind is not None else None
    name = getattr(dialect, "name", None) if dialect is not None else None
    return name if isinstance(name, str) else ""


def apply_unbacked_tenant_post_filter(
    records: list[Any],
    *,
    total_raw: Any,
    dialect_name: str,
    tenant_scope: Optional[TenantScope],
) -> tuple[list[Any], int]:
    """
    Apply Python `check_record_matches_scope` only when a test double lacks a SQL
    dialect (`dialect_name == ''`), adjusting `total_raw` only by excluded rows so
    server-side `COUNT(*)` / mocked pagination totals stay exact.
    """
    before_len = len(records)
    filtered = list(records)
    if not dialect_name and tenant_scope is not None and not tenant_scope.is_global:
        filtered = [rec for rec in filtered if check_record_matches_scope(rec, tenant_scope)]
    excluded = before_len - len(filtered)
    if total_raw is not None:
        total = max(0, int(total_raw) - excluded)
    else:
        total = len(filtered)
    return filtered, total
