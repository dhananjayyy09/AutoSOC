"""
AutoSOC Phase 3 Threat Intelligence Persistence Readiness & Catalog Boundary (Week 8 Day 54–55)

Governance & Architectural Boundaries:
- Phase 2 migrations `001`–`012` are immutable; `013` is reserved for Decision `#6`.
- Migration `014+` remains **approval-gated**: zero `.sql` DDL files are created or
  executed here, and ZERO Phase 3 ORM tables are registered on `Base.metadata`.
- Preserves strict tri-state `Optional[bool]` semantics on lifecycle (`is_expired`,
  `revoked`) and trust (`is_untrusted_data`) metadata: missing/null metadata remains
  `None` and never coerces silently into active or trusted operational eligibility.
- Separates trusted operational eligibility (`is_expired is False and revoked is False
  and is_untrusted_data is False`) from passive historical investigation.
- Executes write paths ONLY when BOTH `TI_PERSISTENCE_ENABLED=True` AND an approved
  Migration `014+` SQL gate are verified; otherwise fails closed with
  `PersistenceApprovalRequiredError`.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from enum import Enum
import hashlib
import json
import logging
from pathlib import Path
import re
from typing import Any, Dict, FrozenSet, List, Optional, Protocol, Sequence, Tuple
from uuid import uuid4

from pydantic import ConfigDict, Field, field_validator, model_validator
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from app.core.config import Settings
from app.core.logging import sanitize_log_text
from app.core.threat_sanitization import (
    evaluate_retrieved_chunk_operational_eligibility,
    find_forbidden_knowledge_key,
    normalize_tag_list,
    normalize_utc_timestamp_strict,
    sanitize_untrusted_threat_text,
    utc_now_canonical_iso,
    validate_http_reference_url,
)
from app.db.session import Base
from app.events.query_contract import (
    DEFAULT_QUERY_LIMIT,
    DEFAULT_QUERY_OFFSET,
    MAX_QUERY_LIMIT,
    MAX_QUERY_OFFSET,
    MAX_SEARCH_LENGTH,
    SortOrderEnum,
)
from app.events.schemas import BaseModel, PYDANTIC_V2
from app.events.validation import has_unsafe_control_chars
from app.mitre.contracts import (
    DEFAULT_MITRE_SOURCE_VERSION,
    MitreTacticDisplayDTO,
    MitreTechniqueDisplayDTO,
    normalize_mitre_tactic_id,
    normalize_mitre_technique_id,
    split_mitre_technique_id,
)
from app.mitre.knowledge import MitreAttackKnowledgeBase
from app.threat_intelligence.feed_adapter import ThreatIntelKnowledgeIngestionService
from app.threat_intelligence.feed_contracts import (
    ThreatIntelIngestionStatusEnum,
    ThreatIntelSourceTypeEnum,
    ThreatIntelTrustLevelEnum,
)
from app.threat_intelligence.knowledge_contracts import (
    APPROVED_TI_SOURCE_BY_ID,
    APPROVED_TI_SOURCE_INVENTORY,
    CanonicalIOCRecord,
    IOCDetailDTO,
    IOCListItemDTO,
    IOCListResponse,
    IOCSourceProvenance,
    IOCTypeEnum,
    ObservableVerdictEnum,
    ThreatIntelSourceCategoryEnum,
    ThreatIntelSourceStatusDTO,
    ThreatIntelSourceStatusEnum,
    ThreatIntelTrustTierEnum,
    compute_canonical_ioc_id,
)

logger = logging.getLogger("autosoc")

PHASE3_LOGICAL_TABLES: Tuple[str, ...] = (
    "ti_sources",
    "ti_ingestion_runs",
    "ioc_records",
    "mitre_knowledge_refs",
    "knowledge_documents",
    "knowledge_document_chunks",
)

DEFAULT_MIGRATIONS_DIR = Path(__file__).resolve().parents[1] / "db" / "migrations"

_SOURCE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._:-]{1,63}$")
_SAFE_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{1,127}$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_EVIDENCE_HASH_RE = re.compile(r"^(?:sha256:)?[0-9a-f]{64}$")
_SEMVER_RE = re.compile(r"^[0-9A-Za-z][0-9A-Za-z._+-]{0,31}$")
_MIGRATION_NUM_RE = re.compile(r"^(\d{3})_.*\.sql$")
_HASH_PREFIX_RE = re.compile(r"^(md5|sha1|sha256):([0-9a-f]+)$")
_UNSET = object()

ALLOWED_TI_IOC_SORT_FIELDS: FrozenSet[str] = frozenset(
    {"last_seen", "first_seen", "confidence", "canonical_value", "severity", "created_at"}
)


class Phase3PersistenceError(Exception):
    """Base error for Phase 3 persistence readiness and repository operations."""


class PersistenceApprovalRequiredError(Phase3PersistenceError):
    """Raised when Migration 014+ approval or TI_PERSISTENCE_ENABLED is absent."""


class PersistenceValidationError(Phase3PersistenceError, ValueError):
    """Raised when pre-persistence records fail validation or contain forbidden keys."""


class DuplicatePersistenceRecordError(Phase3PersistenceError):
    """Raised when duplicate persistence conflict checks reject an overwrite/replay."""


class PersistenceUnavailableError(Phase3PersistenceError):
    """Raised when Postgres persistence is unreachable or fails safely."""


class PersistenceTimeoutError(PersistenceUnavailableError):
    """Raised when Postgres persistence exceeds its bounded timeout."""


def validate_strict_optional_bool(value: Any, *, field_name: str) -> Optional[bool]:
    """Accept only `bool` or `None`; never coerce strings or ints into active booleans."""
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    raise ValueError(f"{field_name} must be an explicit boolean or None (unknown)")


def validate_sha256_hex(
    value: Any,
    *,
    field_name: str,
    allow_none: bool = False,
) -> Optional[str]:
    """Validate lowercase 64-hex SHA-256 string (stripping optional `sha256:` prefix)."""
    if value is None:
        if allow_none:
            return None
        raise ValueError(f"{field_name} is required")
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a SHA-256 hex string")
    raw = value.strip().lower()
    if raw.startswith("sha256:"):
        raw = raw.split(":", 1)[1]
    if not _SHA256_HEX_RE.fullmatch(raw):
        raise ValueError(f"{field_name} must be a 64-character lowercase hex SHA-256 digest")
    return raw


def sanitize_and_validate_text(
    value: Any,
    *,
    field_name: str,
    max_length: int,
    allow_none: bool = False,
) -> Optional[str]:
    """Reject unsafe control chars and apply shared untrusted-text sanitization."""
    if value is None:
        if allow_none:
            return None
        raise ValueError(f"{field_name} is required")
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string")
    if has_unsafe_control_chars(value):
        raise ValueError(f"{field_name} contains disallowed control characters")
    cleaned, _ = sanitize_untrusted_threat_text(
        value,
        field_name=field_name,
        max_length=max_length,
        allow_empty=allow_none,
    )
    cleaned = cleaned.strip()
    if not cleaned:
        if allow_none:
            return None
        raise ValueError(f"{field_name} must not be empty")
    return cleaned


def validate_safe_payload_structure(value: Any, *, field_name: str) -> None:
    """Reject nested structures containing forbidden raw-telemetry or secret keys."""
    bad_key = find_forbidden_knowledge_key(value)
    if bad_key is not None:
        raise ValueError(
            f"{field_name} contains forbidden raw telemetry or secret key: {bad_key}"
        )


def _safe_utc_parse(timestamp_str: str) -> datetime:
    normalized = normalize_utc_timestamp_strict(timestamp_str, field_name="timestamp")
    return datetime.fromisoformat(normalized.replace("Z", "+00:00"))


def _infer_hash_algorithm(ioc_type: IOCTypeEnum, normalized_value: str) -> Optional[str]:
    if ioc_type == IOCTypeEnum.FILE_HASH:
        match = _HASH_PREFIX_RE.fullmatch(normalized_value)
        if match:
            return match.group(1)
    if ioc_type in (IOCTypeEnum.CVE, IOCTypeEnum.EMAIL):
        return ioc_type.value
    return None


_SCH71_01_MIGRATION_FILENAME = "014_add_sch71_01_native_tenant_id_columns.sql"


class Phase3MigrationGovernanceStatus(BaseModel):
    """Readiness & governance gate report for proposed Phase 3 TI/Knowledge DDL."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid", frozen=True)

    phase2_immutable_migrations: Tuple[str, ...]
    sch71_01_migrations: Tuple[str, ...] = ()
    reserved_migration_slot: str = "013"
    reserved_slot_present: bool = False
    proposed_migration_slot: str = "015+"
    phase3_sql_files_present: Tuple[str, ...] = ()
    phase3_sql_migration_approved: bool = False
    persistence_flag_enabled: bool = False
    execution_enabled: bool = False
    base_metadata_table_count: int
    required_tables: Tuple[str, ...] = PHASE3_LOGICAL_TABLES
    blocking_reasons: Tuple[str, ...] = ()


def assess_phase3_migration_readiness(
    *,
    migrations_dir: Optional[Path] = None,
    persistence_enabled: Optional[bool] = None,
    approval_record_verified: bool = False,
) -> Phase3MigrationGovernanceStatus:
    """
    Evaluate whether Phase 3 relational TI/Knowledge persistence execution is permitted.

    `014_add_sch71_01_native_tenant_id_columns.sql` is the approved Phase 2 pipeline
    native `tenant_id` hardening migration (`SCH-71-01`). Phase 3 TI/Knowledge DDL
    remains blocked unless BOTH:
    1. Explicit project-owner approval (`approval_record_verified=True` AND a dedicated
       TI/Knowledge migration SQL script in target migrations directory), AND
    2. `TI_PERSISTENCE_ENABLED=True`.

    Never creates or executes DDL and never mutates `Base.metadata`.
    """
    target_dir = migrations_dir or DEFAULT_MIGRATIONS_DIR
    effective_enabled = (
        bool(Settings().TI_PERSISTENCE_ENABLED)
        if persistence_enabled is None
        else bool(persistence_enabled)
    )

    sql_names: List[str] = []
    if target_dir.exists() and target_dir.is_dir():
        sql_names = sorted(p.name for p in target_dir.glob("*.sql"))

    phase2_files: List[str] = []
    sch71_files: List[str] = []
    phase3_files: List[str] = []
    reserved_present = False
    for name in sql_names:
        match = _MIGRATION_NUM_RE.fullmatch(name)
        if not match:
            continue
        num = int(match.group(1))
        if 1 <= num <= 12:
            phase2_files.append(name)
        elif num == 13:
            reserved_present = True
        elif name == _SCH71_01_MIGRATION_FILENAME:
            sch71_files.append(name)
        elif num >= 14:
            phase3_files.append(name)

    blockers: List[str] = []
    if not approval_record_verified:
        blockers.append(
            "Explicit project-owner approval for Phase 3 TI/Knowledge DDL (015+) is absent (INT-11 BLOCKED_APPROVAL)"
        )
    if not phase3_files:
        blockers.append(
            "No approved TI/Knowledge Migration 015+ SQL script exists in backend/app/db/migrations"
        )
    if not effective_enabled:
        blockers.append("Feature flag TI_PERSISTENCE_ENABLED is disabled (false)")

    migration_approved = bool(approval_record_verified and phase3_files)
    execution_enabled = bool(migration_approved and effective_enabled)

    return Phase3MigrationGovernanceStatus(
        phase2_immutable_migrations=tuple(phase2_files),
        sch71_01_migrations=tuple(sch71_files),
        reserved_migration_slot="013",
        reserved_slot_present=reserved_present,
        proposed_migration_slot="015+",
        phase3_sql_files_present=tuple(phase3_files),
        phase3_sql_migration_approved=migration_approved,
        persistence_flag_enabled=effective_enabled,
        execution_enabled=execution_enabled,
        base_metadata_table_count=len(Base.metadata.tables),
        required_tables=PHASE3_LOGICAL_TABLES,
        blocking_reasons=tuple(blockers),
    )


class TISourcePersistenceRecord(BaseModel):
    """Validated pre-persistence representation of a `ti_sources` row."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    source_id: str = Field(min_length=2, max_length=64)
    name: str = Field(min_length=1, max_length=128)
    source_type: ThreatIntelSourceTypeEnum
    source_category: ThreatIntelSourceCategoryEnum
    trust_level: ThreatIntelTrustLevelEnum = ThreatIntelTrustLevelEnum.MEDIUM
    base_url_sanitized: Optional[str] = Field(default=None, max_length=512)
    default_ttl_seconds: int = Field(default=86400, ge=60, le=2_592_000)
    enabled: bool = False
    description: Optional[str] = Field(default=None, max_length=512)
    schema_version: str = Field(default="1.0.0", max_length=16)
    collected_at: Optional[str] = Field(default=None, max_length=64)

    @field_validator("source_id")
    @classmethod
    def _val_source_id(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not _SOURCE_ID_RE.fullmatch(cleaned):
            raise ValueError("source_id must match ^[a-z0-9][a-z0-9._:-]{1,63}$")
        return cleaned

    @field_validator("name")
    @classmethod
    def _val_name(cls, value: str) -> str:
        return sanitize_and_validate_text(value, field_name="name", max_length=128) or ""

    @field_validator("description")
    @classmethod
    def _val_description(cls, value: Optional[str]) -> Optional[str]:
        return sanitize_and_validate_text(
            value, field_name="description", max_length=512, allow_none=True
        )

    @field_validator("base_url_sanitized")
    @classmethod
    def _val_base_url(cls, value: Optional[str]) -> Optional[str]:
        return validate_http_reference_url(value, field_name="base_url_sanitized")

    @field_validator("collected_at")
    @classmethod
    def _val_collected_at(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        return normalize_utc_timestamp_strict(value, field_name="collected_at")

    @field_validator("enabled", mode="before")
    @classmethod
    def _val_enabled(cls, value: Any) -> bool:
        if not isinstance(value, bool):
            raise ValueError("enabled must be a strict boolean")
        return value


class TIIngestionRunPersistenceRecord(BaseModel):
    """Validated pre-persistence representation of a `ti_ingestion_runs` row."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    run_id: str = Field(min_length=2, max_length=64)
    source_id: str = Field(min_length=2, max_length=64)
    batch_sha256: str = Field(min_length=64, max_length=71)
    feed_batch_id: Optional[str] = Field(default=None, max_length=128)
    status: ThreatIntelIngestionStatusEnum
    failure_category: Optional[str] = Field(default=None, max_length=48)
    records_received: int = Field(default=0, ge=0)
    records_accepted: int = Field(default=0, ge=0)
    records_deduplicated: int = Field(default=0, ge=0)
    records_rejected: int = Field(default=0, ge=0)
    warnings: List[str] = Field(default_factory=list, max_length=64)
    started_at: str = Field(default_factory=utc_now_canonical_iso, max_length=64)
    finished_at: Optional[str] = Field(default=None, max_length=64)
    collected_at: str = Field(default_factory=utc_now_canonical_iso, max_length=64)

    @field_validator("run_id")
    @classmethod
    def _val_run_id(cls, value: str) -> str:
        cleaned = value.strip()
        if not _SAFE_IDENTIFIER_RE.fullmatch(cleaned) or has_unsafe_control_chars(cleaned):
            raise ValueError("run_id must be a safe bounded identifier")
        return cleaned[:64]

    @field_validator("source_id")
    @classmethod
    def _val_source_id(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not _SOURCE_ID_RE.fullmatch(cleaned):
            raise ValueError("source_id must match ^[a-z0-9][a-z0-9._:-]{1,63}$")
        return cleaned

    @field_validator("batch_sha256")
    @classmethod
    def _val_batch_sha256(cls, value: str) -> str:
        digest = validate_sha256_hex(value, field_name="batch_sha256")
        return f"sha256:{digest}"

    @field_validator("warnings")
    @classmethod
    def _val_warnings(cls, value: List[str]) -> List[str]:
        cleaned: List[str] = []
        for entry in value[:64]:
            sanitized = sanitize_and_validate_text(
                entry, field_name="warnings[]", max_length=256, allow_none=True
            )
            if sanitized:
                cleaned.append(sanitized)
        return cleaned

    @field_validator("started_at", "collected_at")
    @classmethod
    def _val_req_ts(cls, value: str, info: Any) -> str:
        return normalize_utc_timestamp_strict(value, field_name=str(info.field_name))

    @field_validator("finished_at")
    @classmethod
    def _val_opt_ts(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        return normalize_utc_timestamp_strict(value, field_name="finished_at")


class IOCPersistenceRecord(BaseModel):
    """
    Validated pre-persistence `ioc_records` row preserving source provenance,
    ingestion run linkage, SHA-256 digests, and tri-state lifecycle/trust flags.
    """

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    ioc_id: str = Field(min_length=4, max_length=64)
    ioc_type: IOCTypeEnum
    normalized_value: str = Field(min_length=1, max_length=2048)
    hash_algorithm: Optional[str] = Field(default=None, max_length=16)
    verdict: ObservableVerdictEnum = ObservableVerdictEnum.UNKNOWN
    confidence: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    severity: Optional[int] = Field(default=None, ge=1, le=5)
    source_id: str = Field(min_length=2, max_length=64)
    ingestion_run_id: Optional[str] = Field(default=None, max_length=64)
    feed_uri_sanitized: Optional[str] = Field(default=None, max_length=512)
    content_sha256: Optional[str] = Field(default=None, max_length=64)
    evidence_hash: str = Field(min_length=64, max_length=71)
    is_private_or_reserved: Optional[bool] = None
    reserved_guard_applied: bool = False
    mitre_techniques: List[str] = Field(default_factory=list, max_length=32)
    mitre_tactics: List[str] = Field(default_factory=list, max_length=16)
    tags: List[str] = Field(default_factory=list, max_length=32)
    source_ids: List[str] = Field(default_factory=list, max_length=32)
    provenance_refs: List[Dict[str, Any]] = Field(default_factory=list, max_length=32)
    description: Optional[str] = Field(default=None, max_length=2048)
    first_seen: str = Field(min_length=10, max_length=64)
    last_seen: str = Field(min_length=10, max_length=64)
    expires_at: Optional[str] = Field(default=None, max_length=64)
    is_expired: Optional[bool] = None
    revoked: Optional[bool] = None
    is_untrusted_data: Optional[bool] = None

    @field_validator(
        "is_expired",
        "revoked",
        "is_untrusted_data",
        "is_private_or_reserved",
        mode="before",
    )
    @classmethod
    def _val_optional_flags(cls, value: Any, info: Any) -> Optional[bool]:
        return validate_strict_optional_bool(value, field_name=str(info.field_name))

    @field_validator("source_id")
    @classmethod
    def _val_source_id(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not _SOURCE_ID_RE.fullmatch(cleaned):
            raise ValueError("source_id must match ^[a-z0-9][a-z0-9._:-]{1,63}$")
        return cleaned

    @field_validator("ingestion_run_id")
    @classmethod
    def _val_run_id(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        cleaned = value.strip()
        if not _SAFE_IDENTIFIER_RE.fullmatch(cleaned):
            raise ValueError("ingestion_run_id must be a safe bounded identifier")
        return cleaned[:64]

    @field_validator("feed_uri_sanitized")
    @classmethod
    def _val_feed_uri(cls, value: Optional[str]) -> Optional[str]:
        return validate_http_reference_url(value, field_name="feed_uri_sanitized")

    @field_validator("content_sha256")
    @classmethod
    def _val_content_sha(cls, value: Optional[str]) -> Optional[str]:
        return validate_sha256_hex(value, field_name="content_sha256", allow_none=True)

    @field_validator("evidence_hash")
    @classmethod
    def _val_evidence_hash(cls, value: str) -> str:
        digest = validate_sha256_hex(value, field_name="evidence_hash")
        return f"sha256:{digest}"

    @field_validator("description")
    @classmethod
    def _val_description(cls, value: Optional[str]) -> Optional[str]:
        return sanitize_and_validate_text(
            value, field_name="description", max_length=2048, allow_none=True
        )

    @field_validator("tags")
    @classmethod
    def _val_tags(cls, value: List[str]) -> List[str]:
        return normalize_tag_list(value, max_items=32)

    @field_validator("mitre_techniques")
    @classmethod
    def _val_mitre_techniques(cls, value: List[str]) -> List[str]:
        return [normalize_mitre_technique_id(v) for v in value[:32]]

    @field_validator("mitre_tactics")
    @classmethod
    def _val_mitre_tactics(cls, value: List[str]) -> List[str]:
        return [normalize_mitre_tactic_id(v) for v in value[:16]]

    @field_validator("provenance_refs")
    @classmethod
    def _val_provenance_refs(cls, value: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        validate_safe_payload_structure(value, field_name="provenance_refs")
        cleaned_list: List[Dict[str, Any]] = []
        for entry in value[:32]:
            sanitized_entry: Dict[str, Any] = {}
            for key, item in entry.items():
                if isinstance(item, str):
                    sanitized_item = sanitize_and_validate_text(
                        item, field_name=f"provenance_refs.{key}", max_length=512, allow_none=True
                    )
                    if sanitized_item is not None:
                        sanitized_entry[key] = sanitized_item
                elif isinstance(item, (bool, int, float)) or item is None:
                    sanitized_entry[key] = item
                else:
                    raise ValueError("provenance_refs values must be scalar JSON primitives")
            cleaned_list.append(sanitized_entry)
        return cleaned_list

    @field_validator("first_seen", "last_seen")
    @classmethod
    def _val_req_ts(cls, value: str, info: Any) -> str:
        return normalize_utc_timestamp_strict(value, field_name=str(info.field_name))

    @field_validator("expires_at")
    @classmethod
    def _val_expires_at(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        return normalize_utc_timestamp_strict(value, field_name="expires_at")

    @model_validator(mode="after")
    def _check_cross_field_invariants(self) -> "IOCPersistenceRecord":
        expected_id = compute_canonical_ioc_id(self.ioc_type, self.normalized_value)
        if self.ioc_id != expected_id:
            raise ValueError(
                f"ioc_id mismatch for ({self.ioc_type.value}, normalized_value): expected {expected_id}"
            )
        if _safe_utc_parse(self.last_seen) < _safe_utc_parse(self.first_seen):
            raise ValueError("last_seen must be >= first_seen")
        if self.expires_at is not None and _safe_utc_parse(self.expires_at) < _safe_utc_parse(
            self.first_seen
        ):
            raise ValueError("expires_at must be >= first_seen")
        if self.verdict == ObservableVerdictEnum.UNKNOWN and self.confidence is not None:
            raise ValueError("confidence must be None when verdict is unknown")
        if self.source_id not in self.source_ids:
            self.source_ids = [self.source_id, *self.source_ids][:32]
        return self

    @property
    def dedup_key(self) -> Tuple[str, str, str]:
        return (self.source_id, self.ioc_type.value, self.normalized_value)

    def evaluate_operational_eligibility(self) -> Tuple[bool, str]:
        """Compute conservative tri-state operational eligibility without mutating nulls."""
        collected_at = self.last_seen
        return evaluate_retrieved_chunk_operational_eligibility(
            is_expired=self.is_expired,
            revoked=self.revoked,
            is_untrusted_data=self.is_untrusted_data,
            source_id=self.source_id,
            collected_at=collected_at,
        )

    def to_list_item_dto(self) -> IOCListItemDTO:
        eligible, reason = self.evaluate_operational_eligibility()
        return IOCListItemDTO(
            ioc_id=self.ioc_id,
            ioc_type=self.ioc_type,
            canonical_value=self.normalized_value,
            verdict=self.verdict,
            confidence=self.confidence,
            severity=self.severity,
            source_id=self.source_id,
            source_ids=list(self.source_ids),
            tags=list(self.tags),
            related_mitre_techniques=list(self.mitre_techniques),
            related_mitre_tactics=list(self.mitre_tactics),
            first_seen=self.first_seen,
            last_seen=self.last_seen,
            expires_at=self.expires_at,
            is_expired=self.is_expired,
            revoked=self.revoked,
            is_private_or_reserved=self.is_private_or_reserved,
            reserved_guard_applied=self.reserved_guard_applied,
            is_untrusted_data=self.is_untrusted_data,
            is_operational_eligible=eligible,
            operational_status_reason=reason,
        )

    def to_detail_dto(self) -> IOCDetailDTO:
        base = self.to_list_item_dto()
        parsed_prov: List[IOCSourceProvenance] = []
        for ref in self.provenance_refs:
            try:
                parsed_prov.append(IOCSourceProvenance(**ref))
            except Exception:
                continue
        if not parsed_prov:
            parsed_prov.append(
                IOCSourceProvenance(
                    source_id=self.source_id,
                    source_name=self.source_id,
                    feed_batch_id=self.ingestion_run_id,
                    reference_url=self.feed_uri_sanitized,
                    ingested_at=self.last_seen,
                    evidence_hash=self.evidence_hash,
                )
            )
        return IOCDetailDTO(
            **base.model_dump(),
            original_values=[self.normalized_value],
            description=self.description,
            evidence_summary=self.description,
            provenance=parsed_prov,
        )


class MitreRefPersistenceRecord(BaseModel):
    """Validated pre-persistence representation of a `mitre_knowledge_refs` row."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    ref_id: str = Field(min_length=4, max_length=96)
    ref_type: str = Field(pattern=r"^(tactic|technique)$")
    mitre_id: str = Field(max_length=16)
    parent_technique_id: Optional[str] = Field(default=None, max_length=16)
    is_subtechnique: bool = False
    name: str = Field(min_length=1, max_length=256)
    shortname: Optional[str] = Field(default=None, max_length=64)
    tactic_ids: List[str] = Field(default_factory=list, max_length=16)
    platforms: List[str] = Field(default_factory=list, max_length=32)
    data_sources: List[str] = Field(default_factory=list, max_length=32)
    external_reference: Optional[str] = Field(default=None, max_length=512)
    source_id: str = Field(min_length=2, max_length=64)
    ingestion_run_id: Optional[str] = Field(default=None, max_length=64)
    source_version: str = Field(default=DEFAULT_MITRE_SOURCE_VERSION, max_length=32)
    deprecated: Optional[bool] = None
    is_expired: Optional[bool] = None
    revoked: Optional[bool] = None
    is_untrusted_data: Optional[bool] = None
    description: Optional[str] = Field(default=None, max_length=4096)
    content_sha256: str = Field(min_length=64, max_length=64)
    ingested_at: str = Field(default_factory=utc_now_canonical_iso, max_length=64)

    @field_validator("deprecated", "is_expired", "revoked", "is_untrusted_data", mode="before")
    @classmethod
    def _val_tri_state(cls, value: Any, info: Any) -> Optional[bool]:
        return validate_strict_optional_bool(value, field_name=str(info.field_name))

    @field_validator("source_id")
    @classmethod
    def _val_source_id(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not _SOURCE_ID_RE.fullmatch(cleaned):
            raise ValueError("source_id must match ^[a-z0-9][a-z0-9._:-]{1,63}$")
        return cleaned

    @field_validator("ingestion_run_id")
    @classmethod
    def _val_run_id(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        cleaned = value.strip()
        if not _SAFE_IDENTIFIER_RE.fullmatch(cleaned):
            raise ValueError("ingestion_run_id must be a safe bounded identifier")
        return cleaned[:64]

    @field_validator("content_sha256")
    @classmethod
    def _val_sha(cls, value: str) -> str:
        return validate_sha256_hex(value, field_name="content_sha256") or ""

    @field_validator("external_reference")
    @classmethod
    def _val_ref_url(cls, value: Optional[str]) -> Optional[str]:
        return validate_http_reference_url(value, field_name="external_reference")

    @field_validator("name")
    @classmethod
    def _val_name(cls, value: str) -> str:
        return sanitize_and_validate_text(value, field_name="name", max_length=256) or ""

    @field_validator("description")
    @classmethod
    def _val_desc(cls, value: Optional[str]) -> Optional[str]:
        return sanitize_and_validate_text(
            value, field_name="description", max_length=4096, allow_none=True
        )

    @field_validator("ingested_at")
    @classmethod
    def _val_ingested_at(cls, value: str) -> str:
        return normalize_utc_timestamp_strict(value, field_name="ingested_at")

    @model_validator(mode="after")
    def _val_mitre_ids(self) -> "MitreRefPersistenceRecord":
        if self.ref_type == "tactic":
            self.mitre_id = normalize_mitre_tactic_id(self.mitre_id)
        else:
            self.mitre_id = normalize_mitre_technique_id(self.mitre_id)
            parent, sub = split_mitre_technique_id(self.mitre_id)
            if self.parent_technique_id is None:
                self.parent_technique_id = parent
            self.is_subtechnique = sub is not None
        self.tactic_ids = [normalize_mitre_tactic_id(t) for t in self.tactic_ids[:16]]
        return self

    @property
    def dedup_key(self) -> Tuple[str, str, str]:
        return (self.ref_type, self.mitre_id, self.source_version)

    def evaluate_operational_eligibility(self) -> Tuple[bool, str]:
        return evaluate_retrieved_chunk_operational_eligibility(
            is_expired=self.is_expired,
            revoked=self.revoked,
            is_untrusted_data=self.is_untrusted_data,
            source_id=self.source_id,
            collected_at=self.ingested_at,
        )


class TIIngestionBatchPersistResult(BaseModel):
    """Structured outcome returned by atomic TI batch persistence."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    run_id: str
    source_id: str
    inserted_iocs: int = 0
    updated_iocs: int = 0
    deduplicated_iocs: int = 0
    total_committed: int = 0


def build_ioc_persistence_record(
    record: CanonicalIOCRecord,
    *,
    ingestion_run_id: Optional[str] = None,
    revoked: Any = _UNSET,
    is_expired: Any = _UNSET,
    is_untrusted_data: Any = _UNSET,
) -> IOCPersistenceRecord:
    """
    Convert a canonical IOC record into a validated `IOCPersistenceRecord`
    preserving source provenance, run linkage, digests, and tri-state flags.
    """
    primary = record.provenance[0]
    effective_run_id = ingestion_run_id if ingestion_run_id is not None else primary.feed_batch_id
    effective_expired = record.is_expired if is_expired is _UNSET else is_expired
    effective_revoked = record.revoked if revoked is _UNSET else revoked
    effective_untrusted = (
        record.untrusted_data_flags.is_untrusted_data
        if is_untrusted_data is _UNSET
        else is_untrusted_data
    )
    digest = validate_sha256_hex(primary.evidence_hash, field_name="evidence_hash")
    prov_refs = [p.model_dump(mode="json") for p in record.provenance]

    return IOCPersistenceRecord(
        ioc_id=record.ioc_id,
        ioc_type=record.ioc_type,
        normalized_value=record.canonical_value,
        hash_algorithm=_infer_hash_algorithm(record.ioc_type, record.canonical_value),
        verdict=record.verdict,
        confidence=record.confidence,
        severity=record.severity,
        source_id=record.source_id,
        ingestion_run_id=effective_run_id,
        feed_uri_sanitized=primary.reference_url,
        content_sha256=digest,
        evidence_hash=f"sha256:{digest}",
        is_private_or_reserved=record.is_private_or_reserved,
        reserved_guard_applied=record.reserved_guard_applied,
        mitre_techniques=list(record.related_mitre_techniques),
        mitre_tactics=list(record.related_mitre_tactics),
        tags=list(record.tags),
        source_ids=list(record.source_ids),
        provenance_refs=prov_refs,
        description=record.description or record.evidence_summary,
        first_seen=record.first_seen,
        last_seen=record.last_seen,
        expires_at=record.expires_at,
        is_expired=effective_expired,
        revoked=effective_revoked,
        is_untrusted_data=effective_untrusted,
    )


class ThreatIntelPersistenceRepositoryProtocol(Protocol):
    """Repository boundary for Phase 3 TI sources, runs, IOCs, and MITRE refs."""

    async def upsert_source(self, source: TISourcePersistenceRecord) -> TISourcePersistenceRecord: ...

    async def get_source(self, source_id: str) -> Optional[TISourcePersistenceRecord]: ...

    async def list_sources(
        self, *, limit: int = DEFAULT_QUERY_LIMIT, offset: int = DEFAULT_QUERY_OFFSET
    ) -> Tuple[List[TISourcePersistenceRecord], int]: ...

    async def upsert_ingestion_run_and_iocs(
        self,
        run: TIIngestionRunPersistenceRecord,
        iocs: Sequence[IOCPersistenceRecord],
        *,
        allow_duplicate_run: bool = False,
        allow_duplicate_ioc_update: bool = True,
    ) -> TIIngestionBatchPersistResult: ...

    async def list_iocs(
        self,
        *,
        ioc_type: Optional[IOCTypeEnum] = None,
        source_id: Optional[str] = None,
        verdict: Optional[ObservableVerdictEnum] = None,
        mitre_technique: Optional[str] = None,
        search: Optional[str] = None,
        exclude_expired: bool = False,
        exclude_revoked: bool = False,
        exclude_untrusted: bool = False,
        sort_by: str = "last_seen",
        sort_order: SortOrderEnum = SortOrderEnum.DESC,
        limit: int = DEFAULT_QUERY_LIMIT,
        offset: int = DEFAULT_QUERY_OFFSET,
    ) -> Tuple[List[IOCPersistenceRecord], int]: ...

    async def get_ioc_by_id(self, ioc_id: str) -> Optional[IOCPersistenceRecord]: ...

    async def upsert_mitre_refs(
        self, refs: Sequence[MitreRefPersistenceRecord]
    ) -> int: ...

    async def list_mitre_refs(
        self,
        *,
        ref_type: Optional[str] = None,
        source_version: Optional[str] = None,
        exclude_revoked: bool = False,
        limit: int = DEFAULT_QUERY_LIMIT,
        offset: int = DEFAULT_QUERY_OFFSET,
    ) -> Tuple[List[MitreRefPersistenceRecord], int]: ...

    async def get_mitre_ref(
        self, *, ref_type: str, mitre_id: str, source_version: Optional[str] = None
    ) -> Optional[MitreRefPersistenceRecord]: ...


async def _safe_rollback(session: Any) -> None:
    rollback_fn = getattr(session, "rollback", None)
    if callable(rollback_fn):
        try:
            await rollback_fn()
        except Exception:
            return


class PostgresThreatIntelPersistenceRepository:
    """
    Parameterized SQL repository for approved Migration 014+ TI tables.

    Uses strictly parameterized `sqlalchemy.text` queries inside explicit
    transactions (`commit()` / `rollback()`). Holds NO ORM bindings on
    `Base.metadata` and NEVER emits DDL.
    """

    def __init__(self, session: Any, *, timeout_seconds: float = 5.0) -> None:
        self._session = session
        self._timeout_seconds = max(0.5, float(timeout_seconds))

    async def _exec(self, sql: str, params: Dict[str, Any]) -> Any:
        return await asyncio.wait_for(
            self._session.execute(text(sql), params),
            timeout=self._timeout_seconds,
        )

    async def upsert_source(self, source: TISourcePersistenceRecord) -> TISourcePersistenceRecord:
        sql = """
            INSERT INTO ti_sources (
                source_id, name, source_type, source_category, trust_level,
                base_url_sanitized, default_ttl_seconds, enabled, description,
                schema_version, collected_at, updated_at
            ) VALUES (
                :source_id, :name, :source_type, :source_category, :trust_level,
                :base_url_sanitized, :default_ttl_seconds, :enabled, :description,
                :schema_version, :collected_at, NOW()
            )
            ON CONFLICT (source_id) DO UPDATE SET
                name = EXCLUDED.name,
                source_type = EXCLUDED.source_type,
                source_category = EXCLUDED.source_category,
                trust_level = EXCLUDED.trust_level,
                base_url_sanitized = EXCLUDED.base_url_sanitized,
                default_ttl_seconds = EXCLUDED.default_ttl_seconds,
                enabled = EXCLUDED.enabled,
                description = EXCLUDED.description,
                schema_version = EXCLUDED.schema_version,
                collected_at = EXCLUDED.collected_at,
                updated_at = NOW()
        """
        try:
            await self._exec(
                sql,
                {
                    "source_id": source.source_id,
                    "name": source.name,
                    "source_type": source.source_type.value,
                    "source_category": source.source_category.value,
                    "trust_level": source.trust_level.value,
                    "base_url_sanitized": source.base_url_sanitized,
                    "default_ttl_seconds": source.default_ttl_seconds,
                    "enabled": source.enabled,
                    "description": source.description,
                    "schema_version": source.schema_version,
                    "collected_at": (
                        _safe_utc_parse(source.collected_at) if source.collected_at else None
                    ),
                },
            )
            await self._session.commit()
            return source
        except (asyncio.TimeoutError, TimeoutError) as exc:
            await _safe_rollback(self._session)
            raise PersistenceTimeoutError("Postgres TI source upsert timed out") from exc
        except (SQLAlchemyError, OSError) as exc:
            await _safe_rollback(self._session)
            raise PersistenceUnavailableError(
                f"Postgres TI source upsert failed ({type(exc).__name__})"
            ) from exc

    async def get_source(self, source_id: str) -> Optional[TISourcePersistenceRecord]:
        cleaned = source_id.strip().lower()
        if not _SOURCE_ID_RE.fullmatch(cleaned):
            raise PersistenceValidationError("Invalid source_id format")
        sql = """
            SELECT source_id, name, source_type, source_category, trust_level,
                   base_url_sanitized, default_ttl_seconds, enabled, description,
                   schema_version, collected_at
            FROM ti_sources
            WHERE source_id = :source_id
            LIMIT 1
        """
        try:
            result = await self._exec(sql, {"source_id": cleaned})
            row = result.mappings().first() if hasattr(result, "mappings") else None
            if row is None:
                return None
            return TISourcePersistenceRecord(
                source_id=row["source_id"],
                name=row["name"],
                source_type=ThreatIntelSourceTypeEnum(row["source_type"]),
                source_category=ThreatIntelSourceCategoryEnum(row["source_category"]),
                trust_level=ThreatIntelTrustLevelEnum(row["trust_level"]),
                base_url_sanitized=row.get("base_url_sanitized"),
                default_ttl_seconds=row["default_ttl_seconds"],
                enabled=bool(row["enabled"]),
                description=row.get("description"),
                schema_version=row["schema_version"],
                collected_at=row.get("collected_at"),
            )
        except (asyncio.TimeoutError, TimeoutError) as exc:
            raise PersistenceTimeoutError("Postgres TI source lookup timed out") from exc
        except (SQLAlchemyError, OSError) as exc:
            raise PersistenceUnavailableError(
                f"Postgres TI source lookup failed ({type(exc).__name__})"
            ) from exc

    async def list_sources(
        self, *, limit: int = DEFAULT_QUERY_LIMIT, offset: int = DEFAULT_QUERY_OFFSET
    ) -> Tuple[List[TISourcePersistenceRecord], int]:
        bounded_limit = max(1, min(int(limit), MAX_QUERY_LIMIT))
        bounded_offset = max(0, min(int(offset), MAX_QUERY_OFFSET))
        sql = """
            SELECT source_id, name, source_type, source_category, trust_level,
                   base_url_sanitized, default_ttl_seconds, enabled, description,
                   schema_version, collected_at, COUNT(*) OVER() AS total_count
            FROM ti_sources
            ORDER BY source_id ASC
            LIMIT :limit OFFSET :offset
        """
        try:
            result = await self._exec(sql, {"limit": bounded_limit, "offset": bounded_offset})
            rows = list(result.mappings().all()) if hasattr(result, "mappings") else []
            total = int(rows[0]["total_count"]) if rows else 0
            items = [
                TISourcePersistenceRecord(
                    source_id=r["source_id"],
                    name=r["name"],
                    source_type=ThreatIntelSourceTypeEnum(r["source_type"]),
                    source_category=ThreatIntelSourceCategoryEnum(r["source_category"]),
                    trust_level=ThreatIntelTrustLevelEnum(r["trust_level"]),
                    base_url_sanitized=r.get("base_url_sanitized"),
                    default_ttl_seconds=r["default_ttl_seconds"],
                    enabled=bool(r["enabled"]),
                    description=r.get("description"),
                    schema_version=r["schema_version"],
                    collected_at=r.get("collected_at"),
                )
                for r in rows
            ]
            return items, total
        except (asyncio.TimeoutError, TimeoutError) as exc:
            raise PersistenceTimeoutError("Postgres TI sources query timed out") from exc
        except (SQLAlchemyError, OSError) as exc:
            raise PersistenceUnavailableError(
                f"Postgres TI sources query failed ({type(exc).__name__})"
            ) from exc

    async def upsert_ingestion_run_and_iocs(
        self,
        run: TIIngestionRunPersistenceRecord,
        iocs: Sequence[IOCPersistenceRecord],
        *,
        allow_duplicate_run: bool = False,
        allow_duplicate_ioc_update: bool = True,
    ) -> TIIngestionBatchPersistResult:
        run_insert_sql = (
            """
            INSERT INTO ti_ingestion_runs (
                run_id, source_id, batch_sha256, feed_batch_id, status, failure_category,
                records_received, records_accepted, records_deduplicated, records_rejected,
                warnings, started_at, finished_at, collected_at
            ) VALUES (
                :run_id, :source_id, :batch_sha256, :feed_batch_id, :status, :failure_category,
                :records_received, :records_accepted, :records_deduplicated, :records_rejected,
                CAST(:warnings AS jsonb), :started_at, :finished_at, :collected_at
            )
            ON CONFLICT (source_id, batch_sha256) DO UPDATE SET
                status = EXCLUDED.status,
                finished_at = EXCLUDED.finished_at
            """
            if allow_duplicate_run
            else """
            INSERT INTO ti_ingestion_runs (
                run_id, source_id, batch_sha256, feed_batch_id, status, failure_category,
                records_received, records_accepted, records_deduplicated, records_rejected,
                warnings, started_at, finished_at, collected_at
            ) VALUES (
                :run_id, :source_id, :batch_sha256, :feed_batch_id, :status, :failure_category,
                :records_received, :records_accepted, :records_deduplicated, :records_rejected,
                CAST(:warnings AS jsonb), :started_at, :finished_at, :collected_at
            )
            """
        )

        ioc_sql = (
            """
            INSERT INTO ioc_records (
                ioc_id, ioc_type, normalized_value, hash_algorithm, verdict, confidence,
                severity, source_id, ingestion_run_id, feed_uri_sanitized, content_sha256,
                evidence_hash, is_private_or_reserved, reserved_guard_applied,
                mitre_techniques, mitre_tactics, tags, source_ids, provenance_refs,
                description, first_seen, last_seen, expires_at,
                is_expired, revoked, is_untrusted_data, updated_at
            ) VALUES (
                :ioc_id, :ioc_type, :normalized_value, :hash_algorithm, :verdict, :confidence,
                :severity, :source_id, :ingestion_run_id, :feed_uri_sanitized, :content_sha256,
                :evidence_hash, :is_private_or_reserved, :reserved_guard_applied,
                CAST(:mitre_techniques AS jsonb), CAST(:mitre_tactics AS jsonb),
                CAST(:tags AS jsonb), CAST(:source_ids AS jsonb), CAST(:provenance_refs AS jsonb),
                :description, :first_seen, :last_seen, :expires_at,
                :is_expired, :revoked, :is_untrusted_data, NOW()
            )
            ON CONFLICT (source_id, ioc_type, normalized_value) DO UPDATE SET
                verdict = EXCLUDED.verdict,
                confidence = EXCLUDED.confidence,
                severity = EXCLUDED.severity,
                ingestion_run_id = EXCLUDED.ingestion_run_id,
                feed_uri_sanitized = EXCLUDED.feed_uri_sanitized,
                content_sha256 = EXCLUDED.content_sha256,
                evidence_hash = EXCLUDED.evidence_hash,
                mitre_techniques = EXCLUDED.mitre_techniques,
                mitre_tactics = EXCLUDED.mitre_tactics,
                tags = EXCLUDED.tags,
                source_ids = EXCLUDED.source_ids,
                provenance_refs = EXCLUDED.provenance_refs,
                description = EXCLUDED.description,
                first_seen = LEAST(ioc_records.first_seen, EXCLUDED.first_seen),
                last_seen = GREATEST(ioc_records.last_seen, EXCLUDED.last_seen),
                expires_at = EXCLUDED.expires_at,
                is_expired = EXCLUDED.is_expired,
                revoked = COALESCE(EXCLUDED.revoked, ioc_records.revoked),
                is_untrusted_data = EXCLUDED.is_untrusted_data,
                updated_at = NOW()
            """
            if allow_duplicate_ioc_update
            else """
            INSERT INTO ioc_records (
                ioc_id, ioc_type, normalized_value, hash_algorithm, verdict, confidence,
                severity, source_id, ingestion_run_id, feed_uri_sanitized, content_sha256,
                evidence_hash, is_private_or_reserved, reserved_guard_applied,
                mitre_techniques, mitre_tactics, tags, source_ids, provenance_refs,
                description, first_seen, last_seen, expires_at,
                is_expired, revoked, is_untrusted_data, updated_at
            ) VALUES (
                :ioc_id, :ioc_type, :normalized_value, :hash_algorithm, :verdict, :confidence,
                :severity, :source_id, :ingestion_run_id, :feed_uri_sanitized, :content_sha256,
                :evidence_hash, :is_private_or_reserved, :reserved_guard_applied,
                CAST(:mitre_techniques AS jsonb), CAST(:mitre_tactics AS jsonb),
                CAST(:tags AS jsonb), CAST(:source_ids AS jsonb), CAST(:provenance_refs AS jsonb),
                :description, :first_seen, :last_seen, :expires_at,
                :is_expired, :revoked, :is_untrusted_data, NOW()
            )
            """
        )

        try:
            await self._exec(
                run_insert_sql,
                {
                    "run_id": run.run_id,
                    "source_id": run.source_id,
                    "batch_sha256": run.batch_sha256,
                    "feed_batch_id": run.feed_batch_id,
                    "status": run.status.value,
                    "failure_category": run.failure_category,
                    "records_received": run.records_received,
                    "records_accepted": run.records_accepted,
                    "records_deduplicated": run.records_deduplicated,
                    "records_rejected": run.records_rejected,
                    "warnings": json.dumps(run.warnings),
                    "started_at": _safe_utc_parse(run.started_at),
                    "finished_at": _safe_utc_parse(run.finished_at) if run.finished_at else None,
                    "collected_at": _safe_utc_parse(run.collected_at),
                },
            )
            for rec in iocs:
                await self._exec(
                    ioc_sql,
                    {
                        "ioc_id": rec.ioc_id,
                        "ioc_type": rec.ioc_type.value,
                        "normalized_value": rec.normalized_value,
                        "hash_algorithm": rec.hash_algorithm,
                        "verdict": rec.verdict.value,
                        "confidence": rec.confidence,
                        "severity": rec.severity,
                        "source_id": rec.source_id,
                        "ingestion_run_id": rec.ingestion_run_id or run.run_id,
                        "feed_uri_sanitized": rec.feed_uri_sanitized,
                        "content_sha256": rec.content_sha256,
                        "evidence_hash": rec.evidence_hash,
                        "is_private_or_reserved": rec.is_private_or_reserved,
                        "reserved_guard_applied": rec.reserved_guard_applied,
                        "mitre_techniques": json.dumps(rec.mitre_techniques),
                        "mitre_tactics": json.dumps(rec.mitre_tactics),
                        "tags": json.dumps(rec.tags),
                        "source_ids": json.dumps(rec.source_ids),
                        "provenance_refs": json.dumps(rec.provenance_refs),
                        "description": rec.description,
                        "first_seen": _safe_utc_parse(rec.first_seen),
                        "last_seen": _safe_utc_parse(rec.last_seen),
                        "expires_at": _safe_utc_parse(rec.expires_at) if rec.expires_at else None,
                        "is_expired": rec.is_expired,
                        "revoked": rec.revoked,
                        "is_untrusted_data": rec.is_untrusted_data,
                    },
                )
            await self._session.commit()
            return TIIngestionBatchPersistResult(
                run_id=run.run_id,
                source_id=run.source_id,
                inserted_iocs=len(iocs),
                total_committed=len(iocs),
            )
        except IntegrityError as exc:
            await _safe_rollback(self._session)
            raise DuplicatePersistenceRecordError(
                "Duplicate TI ingestion run or IOC uniqueness conflict detected"
            ) from exc
        except (asyncio.TimeoutError, TimeoutError) as exc:
            await _safe_rollback(self._session)
            raise PersistenceTimeoutError("Postgres TI batch persistence timed out") from exc
        except (SQLAlchemyError, OSError) as exc:
            await _safe_rollback(self._session)
            raise PersistenceUnavailableError(
                f"Postgres TI batch persistence failed ({type(exc).__name__})"
            ) from exc

    async def list_iocs(
        self,
        *,
        ioc_type: Optional[IOCTypeEnum] = None,
        source_id: Optional[str] = None,
        verdict: Optional[ObservableVerdictEnum] = None,
        mitre_technique: Optional[str] = None,
        search: Optional[str] = None,
        exclude_expired: bool = False,
        exclude_revoked: bool = False,
        exclude_untrusted: bool = False,
        sort_by: str = "last_seen",
        sort_order: SortOrderEnum = SortOrderEnum.DESC,
        limit: int = DEFAULT_QUERY_LIMIT,
        offset: int = DEFAULT_QUERY_OFFSET,
    ) -> Tuple[List[IOCPersistenceRecord], int]:
        if sort_by not in ALLOWED_TI_IOC_SORT_FIELDS:
            raise PersistenceValidationError(f"Unsupported IOC sort_by field: {sort_by}")
        bounded_limit = max(1, min(int(limit), MAX_QUERY_LIMIT))
        bounded_offset = max(0, min(int(offset), MAX_QUERY_OFFSET))

        sort_column_map = {
            "last_seen": "last_seen",
            "first_seen": "first_seen",
            "confidence": "confidence",
            "canonical_value": "normalized_value",
            "severity": "severity",
            "created_at": "created_at",
        }
        order_col = sort_column_map[sort_by]
        order_dir = "ASC" if sort_order == SortOrderEnum.ASC else "DESC"

        clauses = ["1 = 1"]
        params: Dict[str, Any] = {"limit": bounded_limit, "offset": bounded_offset}
        if ioc_type is not None:
            clauses.append("ioc_type = :ioc_type")
            params["ioc_type"] = ioc_type.value
        if source_id is not None:
            clauses.append("source_id = :source_id")
            params["source_id"] = source_id.strip().lower()
        if verdict is not None:
            clauses.append("verdict = :verdict")
            params["verdict"] = verdict.value
        if mitre_technique is not None:
            clauses.append("mitre_techniques @> CAST(:mitre_tech_json AS jsonb)")
            params["mitre_tech_json"] = json.dumps([normalize_mitre_technique_id(mitre_technique)])
        if search is not None and search.strip():
            clauses.append("(normalized_value ILIKE :search_pat OR COALESCE(description, '') ILIKE :search_pat)")
            params["search_pat"] = f"%{search.strip()[:MAX_SEARCH_LENGTH]}%"
        if exclude_expired:
            clauses.append("is_expired IS FALSE")
        if exclude_revoked:
            clauses.append("revoked IS FALSE")
        if exclude_untrusted:
            clauses.append("is_untrusted_data IS FALSE")

        where_sql = " AND ".join(clauses)
        sql = f"""
            SELECT ioc_id, ioc_type, normalized_value, hash_algorithm, verdict, confidence,
                   severity, source_id, ingestion_run_id, feed_uri_sanitized, content_sha256,
                   evidence_hash, is_private_or_reserved, reserved_guard_applied,
                   mitre_techniques, mitre_tactics, tags, source_ids, provenance_refs,
                   description, first_seen, last_seen, expires_at,
                   is_expired, revoked, is_untrusted_data, COUNT(*) OVER() AS total_count
            FROM ioc_records
            WHERE {where_sql}
            ORDER BY {order_col} {order_dir} NULLS LAST, ioc_id ASC
            LIMIT :limit OFFSET :offset
        """
        try:
            result = await self._exec(sql, params)
            rows = list(result.mappings().all()) if hasattr(result, "mappings") else []
            total = int(rows[0]["total_count"]) if rows else 0
            return [_row_to_ioc_record(r) for r in rows], total
        except (asyncio.TimeoutError, TimeoutError) as exc:
            raise PersistenceTimeoutError("Postgres IOC list query timed out") from exc
        except (SQLAlchemyError, OSError) as exc:
            raise PersistenceUnavailableError(
                f"Postgres IOC list query failed ({type(exc).__name__})"
            ) from exc

    async def get_ioc_by_id(self, ioc_id: str) -> Optional[IOCPersistenceRecord]:
        cleaned = ioc_id.strip().lower()
        if not _SAFE_IDENTIFIER_RE.fullmatch(cleaned):
            raise PersistenceValidationError("Invalid ioc_id format")
        sql = """
            SELECT ioc_id, ioc_type, normalized_value, hash_algorithm, verdict, confidence,
                   severity, source_id, ingestion_run_id, feed_uri_sanitized, content_sha256,
                   evidence_hash, is_private_or_reserved, reserved_guard_applied,
                   mitre_techniques, mitre_tactics, tags, source_ids, provenance_refs,
                   description, first_seen, last_seen, expires_at,
                   is_expired, revoked, is_untrusted_data
            FROM ioc_records
            WHERE ioc_id = :ioc_id
            LIMIT 1
        """
        try:
            result = await self._exec(sql, {"ioc_id": cleaned})
            row = result.mappings().first() if hasattr(result, "mappings") else None
            if row is None:
                return None
            return _row_to_ioc_record(row)
        except (asyncio.TimeoutError, TimeoutError) as exc:
            raise PersistenceTimeoutError("Postgres IOC lookup timed out") from exc
        except (SQLAlchemyError, OSError) as exc:
            raise PersistenceUnavailableError(
                f"Postgres IOC lookup failed ({type(exc).__name__})"
            ) from exc

    async def upsert_mitre_refs(self, refs: Sequence[MitreRefPersistenceRecord]) -> int:
        sql = """
            INSERT INTO mitre_knowledge_refs (
                ref_id, ref_type, mitre_id, parent_technique_id, is_subtechnique,
                name, shortname, tactic_ids, platforms, data_sources,
                external_reference, source_id, ingestion_run_id, source_version,
                deprecated, revoked, is_untrusted_data, description,
                content_sha256, ingested_at, updated_at
            ) VALUES (
                :ref_id, :ref_type, :mitre_id, :parent_technique_id, :is_subtechnique,
                :name, :shortname, CAST(:tactic_ids AS jsonb), CAST(:platforms AS jsonb),
                CAST(:data_sources AS jsonb), :external_reference, :source_id,
                :ingestion_run_id, :source_version, :deprecated, :revoked,
                :is_untrusted_data, :description, :content_sha256, :ingested_at, NOW()
            )
            ON CONFLICT (ref_type, mitre_id, source_version) DO UPDATE SET
                name = EXCLUDED.name,
                shortname = EXCLUDED.shortname,
                tactic_ids = EXCLUDED.tactic_ids,
                platforms = EXCLUDED.platforms,
                data_sources = EXCLUDED.data_sources,
                external_reference = EXCLUDED.external_reference,
                ingestion_run_id = EXCLUDED.ingestion_run_id,
                deprecated = EXCLUDED.deprecated,
                revoked = EXCLUDED.revoked,
                is_untrusted_data = EXCLUDED.is_untrusted_data,
                description = EXCLUDED.description,
                content_sha256 = EXCLUDED.content_sha256,
                ingested_at = EXCLUDED.ingested_at,
                updated_at = NOW()
        """
        try:
            count = 0
            for ref in refs:
                await self._exec(
                    sql,
                    {
                        "ref_id": ref.ref_id,
                        "ref_type": ref.ref_type,
                        "mitre_id": ref.mitre_id,
                        "parent_technique_id": ref.parent_technique_id,
                        "is_subtechnique": ref.is_subtechnique,
                        "name": ref.name,
                        "shortname": ref.shortname,
                        "tactic_ids": json.dumps(ref.tactic_ids),
                        "platforms": json.dumps(ref.platforms),
                        "data_sources": json.dumps(ref.data_sources),
                        "external_reference": ref.external_reference,
                        "source_id": ref.source_id,
                        "ingestion_run_id": ref.ingestion_run_id,
                        "source_version": ref.source_version,
                        "deprecated": ref.deprecated,
                        "revoked": ref.revoked,
                        "is_untrusted_data": ref.is_untrusted_data,
                        "description": ref.description,
                        "content_sha256": ref.content_sha256,
                        "ingested_at": _safe_utc_parse(ref.ingested_at),
                    },
                )
                count += 1
            await self._session.commit()
            return count
        except (asyncio.TimeoutError, TimeoutError) as exc:
            await _safe_rollback(self._session)
            raise PersistenceTimeoutError("Postgres MITRE refs upsert timed out") from exc
        except (SQLAlchemyError, OSError) as exc:
            await _safe_rollback(self._session)
            raise PersistenceUnavailableError(
                f"Postgres MITRE refs upsert failed ({type(exc).__name__})"
            ) from exc

    async def list_mitre_refs(
        self,
        *,
        ref_type: Optional[str] = None,
        source_version: Optional[str] = None,
        exclude_revoked: bool = False,
        limit: int = DEFAULT_QUERY_LIMIT,
        offset: int = DEFAULT_QUERY_OFFSET,
    ) -> Tuple[List[MitreRefPersistenceRecord], int]:
        bounded_limit = max(1, min(int(limit), MAX_QUERY_LIMIT))
        bounded_offset = max(0, min(int(offset), MAX_QUERY_OFFSET))
        clauses = ["1 = 1"]
        params: Dict[str, Any] = {"limit": bounded_limit, "offset": bounded_offset}
        if ref_type is not None:
            clauses.append("ref_type = :ref_type")
            params["ref_type"] = ref_type
        if source_version is not None:
            clauses.append("source_version = :source_version")
            params["source_version"] = source_version
        if exclude_revoked:
            clauses.append("revoked IS FALSE")
        where_sql = " AND ".join(clauses)
        sql = f"""
            SELECT ref_id, ref_type, mitre_id, parent_technique_id, is_subtechnique,
                   name, shortname, tactic_ids, platforms, data_sources,
                   external_reference, source_id, ingestion_run_id, source_version,
                   deprecated, revoked, is_untrusted_data, description,
                   content_sha256, ingested_at, COUNT(*) OVER() AS total_count
            FROM mitre_knowledge_refs
            WHERE {where_sql}
            ORDER BY mitre_id ASC
            LIMIT :limit OFFSET :offset
        """
        try:
            result = await self._exec(sql, params)
            rows = list(result.mappings().all()) if hasattr(result, "mappings") else []
            total = int(rows[0]["total_count"]) if rows else 0
            return [_row_to_mitre_ref(r) for r in rows], total
        except (asyncio.TimeoutError, TimeoutError) as exc:
            raise PersistenceTimeoutError("Postgres MITRE query timed out") from exc
        except (SQLAlchemyError, OSError) as exc:
            raise PersistenceUnavailableError(
                f"Postgres MITRE query failed ({type(exc).__name__})"
            ) from exc

    async def get_mitre_ref(
        self, *, ref_type: str, mitre_id: str, source_version: Optional[str] = None
    ) -> Optional[MitreRefPersistenceRecord]:
        sql = """
            SELECT ref_id, ref_type, mitre_id, parent_technique_id, is_subtechnique,
                   name, shortname, tactic_ids, platforms, data_sources,
                   external_reference, source_id, ingestion_run_id, source_version,
                   deprecated, revoked, is_untrusted_data, description,
                   content_sha256, ingested_at
            FROM mitre_knowledge_refs
            WHERE ref_type = :ref_type AND mitre_id = :mitre_id
              AND (:source_version IS NULL OR source_version = :source_version)
            ORDER BY ingested_at DESC
            LIMIT 1
        """
        try:
            result = await self._exec(
                sql,
                {
                    "ref_type": ref_type,
                    "mitre_id": mitre_id,
                    "source_version": source_version,
                },
            )
            row = result.mappings().first() if hasattr(result, "mappings") else None
            if row is None:
                return None
            return _row_to_mitre_ref(row)
        except (asyncio.TimeoutError, TimeoutError) as exc:
            raise PersistenceTimeoutError("Postgres MITRE lookup timed out") from exc
        except (SQLAlchemyError, OSError) as exc:
            raise PersistenceUnavailableError(
                f"Postgres MITRE lookup failed ({type(exc).__name__})"
            ) from exc


def _row_to_ioc_record(row: Dict[str, Any]) -> IOCPersistenceRecord:
    return IOCPersistenceRecord(
        ioc_id=row["ioc_id"],
        ioc_type=IOCTypeEnum(row["ioc_type"]),
        normalized_value=row["normalized_value"],
        hash_algorithm=row.get("hash_algorithm"),
        verdict=ObservableVerdictEnum(row["verdict"]),
        confidence=row.get("confidence"),
        severity=row.get("severity"),
        source_id=row["source_id"],
        ingestion_run_id=row.get("ingestion_run_id"),
        feed_uri_sanitized=row.get("feed_uri_sanitized"),
        content_sha256=row.get("content_sha256"),
        evidence_hash=row["evidence_hash"],
        is_private_or_reserved=row.get("is_private_or_reserved"),
        reserved_guard_applied=bool(row.get("reserved_guard_applied", False)),
        mitre_techniques=list(row.get("mitre_techniques") or []),
        mitre_tactics=list(row.get("mitre_tactics") or []),
        tags=list(row.get("tags") or []),
        source_ids=list(row.get("source_ids") or []),
        provenance_refs=list(row.get("provenance_refs") or []),
        description=row.get("description"),
        first_seen=row["first_seen"],
        last_seen=row["last_seen"],
        expires_at=row.get("expires_at"),
        is_expired=row.get("is_expired"),
        revoked=row.get("revoked"),
        is_untrusted_data=row.get("is_untrusted_data"),
    )


def _row_to_mitre_ref(row: Dict[str, Any]) -> MitreRefPersistenceRecord:
    return MitreRefPersistenceRecord(
        ref_id=row["ref_id"],
        ref_type=row["ref_type"],
        mitre_id=row["mitre_id"],
        parent_technique_id=row.get("parent_technique_id"),
        is_subtechnique=bool(row.get("is_subtechnique", False)),
        name=row["name"],
        shortname=row.get("shortname"),
        tactic_ids=list(row.get("tactic_ids") or []),
        platforms=list(row.get("platforms") or []),
        data_sources=list(row.get("data_sources") or []),
        external_reference=row.get("external_reference"),
        source_id=row["source_id"],
        ingestion_run_id=row.get("ingestion_run_id"),
        source_version=row.get("source_version") or DEFAULT_MITRE_SOURCE_VERSION,
        deprecated=row.get("deprecated"),
        revoked=row.get("revoked"),
        is_untrusted_data=row.get("is_untrusted_data"),
        description=row.get("description"),
        content_sha256=row["content_sha256"],
        ingested_at=row["ingested_at"],
    )


class InMemoryThreatIntelPersistenceRepository:
    """
    Transactional in-memory reference repository mirroring Phase 3 unique
    constraints (`ti_sources`, `ti_ingestion_runs`, `ioc_records`, `mitre_knowledge_refs`)
    for isolated testing without touching PostgreSQL or creating DDL.
    """

    def __init__(self, *, fail_after_ioc_index: Optional[int] = None) -> None:
        self.sources: Dict[str, TISourcePersistenceRecord] = {}
        self.runs: Dict[str, TIIngestionRunPersistenceRecord] = {}
        self.run_batch_index: Dict[Tuple[str, str], str] = {}
        self.iocs_by_id: Dict[str, IOCPersistenceRecord] = {}
        self.ioc_dedup_index: Dict[Tuple[str, str, str], str] = {}
        self.mitre_refs: Dict[Tuple[str, str, str], MitreRefPersistenceRecord] = {}
        self._fail_after_ioc_index = fail_after_ioc_index

    async def upsert_source(self, source: TISourcePersistenceRecord) -> TISourcePersistenceRecord:
        self.sources[source.source_id] = source.model_copy(deep=True)
        return self.sources[source.source_id]

    async def get_source(self, source_id: str) -> Optional[TISourcePersistenceRecord]:
        return self.sources.get(source_id.strip().lower())

    async def list_sources(
        self, *, limit: int = DEFAULT_QUERY_LIMIT, offset: int = DEFAULT_QUERY_OFFSET
    ) -> Tuple[List[TISourcePersistenceRecord], int]:
        ordered = [self.sources[k] for k in sorted(self.sources.keys())]
        return ordered[offset : offset + limit], len(ordered)

    async def upsert_ingestion_run_and_iocs(
        self,
        run: TIIngestionRunPersistenceRecord,
        iocs: Sequence[IOCPersistenceRecord],
        *,
        allow_duplicate_run: bool = False,
        allow_duplicate_ioc_update: bool = True,
    ) -> TIIngestionBatchPersistResult:
        if run.source_id not in self.sources:
            raise PersistenceValidationError(
                f"Referential integrity check failed: unknown source_id '{run.source_id}'"
            )

        # Snapshot state for atomic rollback on failure or duplicate rejection
        runs_snap = dict(self.runs)
        batch_snap = dict(self.run_batch_index)
        iocs_snap = dict(self.iocs_by_id)
        dedup_snap = dict(self.ioc_dedup_index)

        try:
            batch_key = (run.source_id, run.batch_sha256)
            if not allow_duplicate_run and (run.run_id in self.runs or batch_key in self.run_batch_index):
                raise DuplicatePersistenceRecordError(
                    f"Duplicate TI ingestion run ({run.run_id}) or batch digest"
                )
            self.runs[run.run_id] = run.model_copy(deep=True)
            self.run_batch_index[batch_key] = run.run_id

            inserted = 0
            updated = 0
            for idx, rec in enumerate(iocs):
                if self._fail_after_ioc_index is not None and idx >= self._fail_after_ioc_index:
                    raise PersistenceUnavailableError("Simulated transaction write failure")
                if rec.source_id not in self.sources:
                    raise PersistenceValidationError(
                        f"Referential integrity check failed: unknown source_id '{rec.source_id}'"
                    )
                staged = rec.model_copy(
                    update={"ingestion_run_id": rec.ingestion_run_id or run.run_id},
                    deep=True,
                )
                dkey = staged.dedup_key
                existing_id = self.ioc_dedup_index.get(dkey)
                if existing_id is not None:
                    if not allow_duplicate_ioc_update:
                        raise DuplicatePersistenceRecordError(
                            f"Duplicate IOC conflict for key {dkey}"
                        )
                    updated += 1
                else:
                    inserted += 1
                self.ioc_dedup_index[dkey] = staged.ioc_id
                self.iocs_by_id[staged.ioc_id] = staged

            return TIIngestionBatchPersistResult(
                run_id=run.run_id,
                source_id=run.source_id,
                inserted_iocs=inserted,
                updated_iocs=updated,
                deduplicated_iocs=updated,
                total_committed=len(iocs),
            )
        except Exception:
            self.runs = runs_snap
            self.run_batch_index = batch_snap
            self.iocs_by_id = iocs_snap
            self.ioc_dedup_index = dedup_snap
            raise

    async def list_iocs(
        self,
        *,
        ioc_type: Optional[IOCTypeEnum] = None,
        source_id: Optional[str] = None,
        verdict: Optional[ObservableVerdictEnum] = None,
        mitre_technique: Optional[str] = None,
        search: Optional[str] = None,
        exclude_expired: bool = False,
        exclude_revoked: bool = False,
        exclude_untrusted: bool = False,
        sort_by: str = "last_seen",
        sort_order: SortOrderEnum = SortOrderEnum.DESC,
        limit: int = DEFAULT_QUERY_LIMIT,
        offset: int = DEFAULT_QUERY_OFFSET,
    ) -> Tuple[List[IOCPersistenceRecord], int]:
        if sort_by not in ALLOWED_TI_IOC_SORT_FIELDS:
            raise PersistenceValidationError(f"Unsupported IOC sort_by field: {sort_by}")
        norm_source = source_id.strip().lower() if source_id else None
        norm_tech = normalize_mitre_technique_id(mitre_technique) if mitre_technique else None
        norm_search = search.strip().lower() if search else None

        items: List[IOCPersistenceRecord] = []
        for rec in self.iocs_by_id.values():
            if ioc_type is not None and rec.ioc_type != ioc_type:
                continue
            if norm_source is not None and norm_source not in rec.source_ids:
                continue
            if verdict is not None and rec.verdict != verdict:
                continue
            if norm_tech is not None and norm_tech not in rec.mitre_techniques:
                continue
            if exclude_expired and rec.is_expired is not False:
                continue
            if exclude_revoked and rec.revoked is not False:
                continue
            if exclude_untrusted and rec.is_untrusted_data is not False:
                continue
            if norm_search and (
                norm_search not in rec.normalized_value.lower()
                and norm_search not in (rec.description or "").lower()
            ):
                continue
            items.append(rec)

        reverse = sort_order == SortOrderEnum.DESC
        if sort_by == "confidence":
            items.sort(
                key=lambda r: (r.confidence is not None, r.confidence or 0.0, r.ioc_id),
                reverse=reverse,
            )
        elif sort_by == "severity":
            items.sort(
                key=lambda r: (r.severity is not None, r.severity or 0, r.ioc_id),
                reverse=reverse,
            )
        elif sort_by == "canonical_value":
            items.sort(key=lambda r: (r.normalized_value, r.ioc_id), reverse=reverse)
        elif sort_by in ("first_seen", "created_at"):
            items.sort(key=lambda r: (r.first_seen, r.ioc_id), reverse=reverse)
        else:
            items.sort(key=lambda r: (r.last_seen, r.ioc_id), reverse=reverse)

        total = len(items)
        return items[offset : offset + limit], total

    async def get_ioc_by_id(self, ioc_id: str) -> Optional[IOCPersistenceRecord]:
        return self.iocs_by_id.get(ioc_id.strip().lower())

    async def upsert_mitre_refs(self, refs: Sequence[MitreRefPersistenceRecord]) -> int:
        snap = dict(self.mitre_refs)
        try:
            for ref in refs:
                self.mitre_refs[ref.dedup_key] = ref.model_copy(deep=True)
            return len(refs)
        except Exception:
            self.mitre_refs = snap
            raise

    async def list_mitre_refs(
        self,
        *,
        ref_type: Optional[str] = None,
        source_version: Optional[str] = None,
        exclude_revoked: bool = False,
        limit: int = DEFAULT_QUERY_LIMIT,
        offset: int = DEFAULT_QUERY_OFFSET,
    ) -> Tuple[List[MitreRefPersistenceRecord], int]:
        filtered = [
            ref
            for ref in self.mitre_refs.values()
            if (ref_type is None or ref.ref_type == ref_type)
            and (source_version is None or ref.source_version == source_version)
            and (not exclude_revoked or ref.revoked is False)
        ]
        filtered.sort(key=lambda r: (r.mitre_id, r.source_version))
        return filtered[offset : offset + limit], len(filtered)

    async def get_mitre_ref(
        self, *, ref_type: str, mitre_id: str, source_version: Optional[str] = None
    ) -> Optional[MitreRefPersistenceRecord]:
        matches = [
            ref
            for ref in self.mitre_refs.values()
            if ref.ref_type == ref_type
            and ref.mitre_id == mitre_id
            and (source_version is None or ref.source_version == source_version)
        ]
        matches.sort(key=lambda r: r.ingested_at, reverse=True)
        return matches[0] if matches else None


class ApprovalGatedThreatIntelPersistenceService:
    """
    Service wrapper around `ThreatIntelPersistenceRepositoryProtocol` enforcing
    Migration `014+` approval + `TI_PERSISTENCE_ENABLED` before any persistence write,
    intra-batch duplicate detection, and sanitized structured logging.
    """

    def __init__(
        self,
        repository: Optional[ThreatIntelPersistenceRepositoryProtocol] = None,
        *,
        migrations_dir: Optional[Path] = None,
        persistence_enabled: Optional[bool] = None,
        approval_record_verified: bool = False,
    ) -> None:
        self._repository = repository
        self._migrations_dir = migrations_dir
        self._persistence_enabled = persistence_enabled
        self._approval_record_verified = approval_record_verified

    def readiness_status(self) -> Phase3MigrationGovernanceStatus:
        return assess_phase3_migration_readiness(
            migrations_dir=self._migrations_dir,
            persistence_enabled=self._persistence_enabled,
            approval_record_verified=self._approval_record_verified,
        )

    def _require_approved_execution(self, operation: str) -> ThreatIntelPersistenceRepositoryProtocol:
        status_report = self.readiness_status()
        if not status_report.execution_enabled:
            logger.warning(
                "Phase 3 TI persistence blocked",
                extra={
                    "operation": operation,
                    "reasons": "; ".join(status_report.blocking_reasons),
                },
            )
            raise PersistenceApprovalRequiredError(
                "Phase 3 TI persistence disabled pending approval: "
                + "; ".join(status_report.blocking_reasons)
            )
        if self._repository is None:
            raise PersistenceUnavailableError(
                "TI persistence repository is not configured"
            )
        return self._repository

    async def upsert_source(self, source: TISourcePersistenceRecord) -> TISourcePersistenceRecord:
        repo = self._require_approved_execution("upsert_source")
        validated = TISourcePersistenceRecord.model_validate(source.model_dump())
        stored = await repo.upsert_source(validated)
        logger.info(
            "Persisted TI source metadata",
            extra={"source_id": stored.source_id, "enabled": stored.enabled},
        )
        return stored

    async def persist_ingestion_batch(
        self,
        run: TIIngestionRunPersistenceRecord,
        iocs: Sequence[IOCPersistenceRecord],
        *,
        allow_duplicate_run: bool = False,
        allow_duplicate_ioc_update: bool = True,
    ) -> TIIngestionBatchPersistResult:
        repo = self._require_approved_execution("persist_ingestion_batch")
        validated_run = TIIngestionRunPersistenceRecord.model_validate(run.model_dump())
        validated_iocs: List[IOCPersistenceRecord] = []
        seen_keys: Dict[Tuple[str, str, str], str] = {}

        for raw_ioc in iocs:
            ioc = IOCPersistenceRecord.model_validate(raw_ioc.model_dump())
            if ioc.source_id != validated_run.source_id:
                raise PersistenceValidationError(
                    "IOC source_id must match ingestion run source_id within atomic batch"
                )
            dkey = ioc.dedup_key
            if dkey in seen_keys and seen_keys[dkey] != ioc.evidence_hash:
                raise DuplicatePersistenceRecordError(
                    f"Conflicting duplicate IOC inside batch for source={ioc.source_id}, type={ioc.ioc_type.value}"
                )
            seen_keys[dkey] = ioc.evidence_hash
            validated_iocs.append(
                ioc.model_copy(update={"ingestion_run_id": ioc.ingestion_run_id or validated_run.run_id})
            )

        try:
            result = await repo.upsert_ingestion_run_and_iocs(
                validated_run,
                validated_iocs,
                allow_duplicate_run=allow_duplicate_run,
                allow_duplicate_ioc_update=allow_duplicate_ioc_update,
            )
        except Phase3PersistenceError:
            raise
        except Exception as exc:
            logger.error(
                "Unexpected TI batch persistence error",
                extra={"run_id": validated_run.run_id, "error_type": type(exc).__name__},
            )
            raise PersistenceUnavailableError(
                f"TI batch persistence failed ({type(exc).__name__})"
            ) from exc

        logger.info(
            "Persisted atomic TI ingestion batch",
            extra={
                "run_id": sanitize_log_text(validated_run.run_id),
                "source_id": sanitize_log_text(validated_run.source_id),
                "committed": result.total_committed,
            },
        )
        return result

    async def persist_mitre_refs(self, refs: Sequence[MitreRefPersistenceRecord]) -> int:
        repo = self._require_approved_execution("persist_mitre_refs")
        validated = [MitreRefPersistenceRecord.model_validate(r.model_dump()) for r in refs]
        count = await repo.upsert_mitre_refs(validated)
        logger.info("Persisted MITRE reference records", extra={"count": count})
        return count


class ThreatIntelSourcesListResponse(BaseModel):
    """Paginated response DTO for `/api/v1/threat-intelligence/sources`."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    items: List[ThreatIntelSourceStatusDTO]
    count: int
    total: int
    limit: int
    offset: int
    has_more: bool
    ti_enabled: bool = False
    ti_feed_ingestion_enabled: bool = False
    ti_persistence_enabled: bool = False


class MitreTacticsListResponse(BaseModel):
    """Paginated response DTO for `/api/v1/mitre/tactics`."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    items: List[MitreTacticDisplayDTO]
    count: int
    total: int
    source_version: str = DEFAULT_MITRE_SOURCE_VERSION


class MitreTechniquesListResponse(BaseModel):
    """Paginated response DTO for `/api/v1/mitre/techniques`."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    items: List[MitreTechniqueDisplayDTO]
    count: int
    total: int
    limit: int
    offset: int
    has_more: bool
    source_version: str = DEFAULT_MITRE_SOURCE_VERSION


_TRUST_LEVEL_TO_TIER: Dict[ThreatIntelTrustLevelEnum, ThreatIntelTrustTierEnum] = {
    ThreatIntelTrustLevelEnum.HIGH: ThreatIntelTrustTierEnum.HIGH_AUTHORITATIVE,
    ThreatIntelTrustLevelEnum.MEDIUM: ThreatIntelTrustTierEnum.MEDIUM_CURATED_COMMUNITY,
    ThreatIntelTrustLevelEnum.LOW: ThreatIntelTrustTierEnum.LOW_UNVERIFIED_EXTERNAL,
    ThreatIntelTrustLevelEnum.UNTRUSTED: ThreatIntelTrustTierEnum.LOW_UNVERIFIED_EXTERNAL,
}


class ReadOnlyThreatIntelCatalogService:
    """
    Bounded read-only backend service for `/api/v1/threat-intelligence/*` and
    `/api/v1/mitre/*` Day 55 endpoint contracts.
    """

    def __init__(
        self,
        *,
        ingestion_service: Optional[ThreatIntelKnowledgeIngestionService] = None,
        mitre_kb: Optional[MitreAttackKnowledgeBase] = None,
        repository: Optional[ThreatIntelPersistenceRepositoryProtocol] = None,
        ti_enabled: Optional[bool] = None,
        settings: Optional[Settings] = None,
    ) -> None:
        self._settings = settings or Settings()
        self._mitre_kb = mitre_kb or MitreAttackKnowledgeBase()
        self._ingestion_service = ingestion_service or ThreatIntelKnowledgeIngestionService(
            mitre_kb=self._mitre_kb
        )
        self._repository = repository
        self._ti_enabled_override = ti_enabled

    @property
    def ti_enabled(self) -> bool:
        if self._ti_enabled_override is not None:
            return bool(self._ti_enabled_override)
        return bool(getattr(self._settings, "TI_ENABLED", False))

    async def list_sources(
        self, *, limit: int = DEFAULT_QUERY_LIMIT, offset: int = DEFAULT_QUERY_OFFSET
    ) -> ThreatIntelSourcesListResponse:
        bounded_limit = max(1, min(int(limit), MAX_QUERY_LIMIT))
        bounded_offset = max(0, min(int(offset), MAX_QUERY_OFFSET))

        items = list(self._ingestion_service.get_source_statuses())
        if self._repository is not None:
            repo_sources, _ = await self._repository.list_sources(
                limit=MAX_QUERY_LIMIT, offset=0
            )
            by_id = {dto.source_id: dto for dto in items}
            for src in repo_sources:
                by_id[src.source_id] = ThreatIntelSourceStatusDTO(
                    source_id=src.source_id,
                    source_name=src.name,
                    source_category=src.source_category,
                    trust_tier=_TRUST_LEVEL_TO_TIER[src.trust_level],
                    data_format=by_id[src.source_id].data_format
                    if src.source_id in by_id
                    else APPROVED_TI_SOURCE_INVENTORY[0].data_format,
                    operational_status=(
                        ThreatIntelSourceStatusEnum.ACTIVE_INGESTED
                        if (src.enabled and self.ti_enabled)
                        else ThreatIntelSourceStatusEnum.DISABLED_BY_DEFAULT
                    ),
                    configured_by_default=False,
                    live_network_required=False,
                    last_ingested_at=src.collected_at,
                    provenance=src.base_url_sanitized or "postgresql_ti_sources",
                    description=src.description,
                )
            items = [by_id[k] for k in sorted(by_id.keys())]

        if not self.ti_enabled:
            items = [
                dto.model_copy(
                    update={"operational_status": ThreatIntelSourceStatusEnum.DISABLED_BY_DEFAULT}
                )
                for dto in items
            ]

        total = len(items)
        page = items[bounded_offset : bounded_offset + bounded_limit]
        return ThreatIntelSourcesListResponse(
            items=page,
            count=len(page),
            total=total,
            limit=bounded_limit,
            offset=bounded_offset,
            has_more=(bounded_offset + len(page)) < total,
            ti_enabled=self.ti_enabled,
            ti_feed_ingestion_enabled=bool(
                getattr(self._settings, "TI_FEED_INGESTION_ENABLED", False)
            ),
            ti_persistence_enabled=bool(getattr(self._settings, "TI_PERSISTENCE_ENABLED", False)),
        )

    async def list_iocs(
        self,
        *,
        ioc_type: Optional[IOCTypeEnum] = None,
        source: Optional[str] = None,
        verdict: Optional[ObservableVerdictEnum] = None,
        mitre_technique: Optional[str] = None,
        search: Optional[str] = None,
        exclude_expired: bool = False,
        exclude_revoked: bool = False,
        exclude_untrusted: bool = False,
        sort_by: str = "last_seen",
        sort_order: SortOrderEnum = SortOrderEnum.DESC,
        limit: int = DEFAULT_QUERY_LIMIT,
        offset: int = DEFAULT_QUERY_OFFSET,
    ) -> IOCListResponse:
        if not self.ti_enabled:
            raise PersistenceUnavailableError("Threat intelligence queries are disabled (TI_ENABLED=false)")
        if sort_by not in ALLOWED_TI_IOC_SORT_FIELDS:
            raise PersistenceValidationError(f"Unsupported sort_by field: {sort_by}")

        bounded_limit = max(1, min(int(limit), MAX_QUERY_LIMIT))
        bounded_offset = max(0, min(int(offset), MAX_QUERY_OFFSET))

        if self._repository is not None:
            records, total = await self._repository.list_iocs(
                ioc_type=ioc_type,
                source_id=source,
                verdict=verdict,
                mitre_technique=mitre_technique,
                search=search,
                exclude_expired=exclude_expired,
                exclude_revoked=exclude_revoked,
                exclude_untrusted=exclude_untrusted,
                sort_by=sort_by,
                sort_order=sort_order,
                limit=bounded_limit,
                offset=bounded_offset,
            )
            dtos = [r.to_list_item_dto() for r in records]
            return IOCListResponse(
                items=dtos,
                count=len(dtos),
                total=total,
                limit=bounded_limit,
                offset=bounded_offset,
                has_more=(bounded_offset + len(dtos)) < total,
            )

        # Bounded read from validated in-memory ingestion service
        all_resp = self._ingestion_service.list_iocs(
            ioc_type=ioc_type,
            source_id=source,
            verdict=verdict,
            mitre_technique=mitre_technique,
            include_expired=not exclude_expired,
            limit=MAX_QUERY_LIMIT,
            offset=0,
        )
        norm_search = search.strip().lower() if search else None
        filtered = [
            item
            for item in all_resp.items
            if (not exclude_expired or item.is_expired is False)
            and (not exclude_revoked or item.revoked is False)
            and (not exclude_untrusted or item.is_untrusted_data is False)
            and (
                norm_search is None
                or norm_search in item.canonical_value.lower()
                or norm_search in item.source_id.lower()
            )
        ]

        reverse = sort_order == SortOrderEnum.DESC
        if sort_by == "confidence":
            filtered.sort(
                key=lambda i: (i.confidence is not None, i.confidence or 0.0, i.ioc_id),
                reverse=reverse,
            )
        elif sort_by == "severity":
            filtered.sort(
                key=lambda i: (i.severity is not None, i.severity or 0, i.ioc_id),
                reverse=reverse,
            )
        elif sort_by == "canonical_value":
            filtered.sort(key=lambda i: (i.canonical_value, i.ioc_id), reverse=reverse)
        elif sort_by in ("first_seen", "created_at"):
            filtered.sort(key=lambda i: (i.first_seen, i.ioc_id), reverse=reverse)
        else:
            filtered.sort(key=lambda i: (i.last_seen, i.ioc_id), reverse=reverse)

        total = len(filtered)
        page = filtered[bounded_offset : bounded_offset + bounded_limit]
        return IOCListResponse(
            items=page,
            count=len(page),
            total=total,
            limit=bounded_limit,
            offset=bounded_offset,
            has_more=(bounded_offset + len(page)) < total,
        )

    async def get_ioc_detail(self, ioc_id: str) -> Optional[IOCDetailDTO]:
        if not self.ti_enabled:
            raise PersistenceUnavailableError("Threat intelligence queries are disabled (TI_ENABLED=false)")
        cleaned = ioc_id.strip().lower()
        if not _SAFE_IDENTIFIER_RE.fullmatch(cleaned) or has_unsafe_control_chars(cleaned):
            raise PersistenceValidationError("Invalid ioc_id format")
        if self._repository is not None:
            record = await self._repository.get_ioc_by_id(cleaned)
            return record.to_detail_dto() if record is not None else None
        return self._ingestion_service.get_ioc_detail(cleaned)

    async def list_mitre_tactics(
        self, *, source_version: Optional[str] = None
    ) -> MitreTacticsListResponse:
        if source_version is not None and not _SEMVER_RE.fullmatch(source_version.strip()):
            raise PersistenceValidationError("Invalid source_version format")
        dtos: List[MitreTacticDisplayDTO] = []
        for tactic_id in sorted(self._mitre_kb.tactics.keys()):
            dto = self._mitre_kb.to_tactic_display_dto(tactic_id)
            if dto is None:
                continue
            if source_version is not None and dto.source_version != source_version.strip():
                continue
            dtos.append(dto)
        return MitreTacticsListResponse(
            items=dtos,
            count=len(dtos),
            total=len(dtos),
            source_version=(source_version.strip() if source_version else DEFAULT_MITRE_SOURCE_VERSION),
        )

    async def list_mitre_techniques(
        self,
        *,
        tactic: Optional[str] = None,
        technique_id: Optional[str] = None,
        subtechnique_id: Optional[str] = None,
        search: Optional[str] = None,
        include_subtechniques: bool = True,
        include_deprecated: bool = False,
        exclude_revoked: bool = True,
        source_version: Optional[str] = None,
        limit: int = DEFAULT_QUERY_LIMIT,
        offset: int = DEFAULT_QUERY_OFFSET,
    ) -> MitreTechniquesListResponse:
        bounded_limit = max(1, min(int(limit), MAX_QUERY_LIMIT))
        bounded_offset = max(0, min(int(offset), MAX_QUERY_OFFSET))

        norm_tactic = normalize_mitre_tactic_id(tactic) if tactic else None
        norm_tech = normalize_mitre_technique_id(technique_id) if technique_id else None
        norm_sub = normalize_mitre_technique_id(subtechnique_id) if subtechnique_id else None
        if norm_sub is not None and "." not in norm_sub:
            raise PersistenceValidationError("subtechnique_id must match T####.### format")
        if source_version is not None and not _SEMVER_RE.fullmatch(source_version.strip()):
            raise PersistenceValidationError("Invalid source_version format")

        norm_search = search.strip().lower()[:MAX_SEARCH_LENGTH] if search else None
        all_recs = self._mitre_kb.list_techniques(
            tactic_id=norm_tactic,
            include_deprecated=include_deprecated,
            include_revoked=not exclude_revoked,
            limit=500,
            offset=0,
        )
        matched: List[MitreTechniqueDisplayDTO] = []
        for rec in all_recs:
            if not include_subtechniques and rec.is_subtechnique:
                continue
            if norm_tech is not None and rec.technique_id != norm_tech and rec.parent_technique_id != norm_tech:
                continue
            if norm_sub is not None and rec.technique_id != norm_sub:
                continue
            if source_version is not None and rec.source_version != source_version.strip():
                continue
            if norm_search and (
                norm_search not in rec.technique_id.lower()
                and norm_search not in rec.name.lower()
                and norm_search not in rec.description.lower()
            ):
                continue
            dto = self._mitre_kb.to_display_dto(rec.technique_id)
            if dto is not None:
                matched.append(dto)

        total = len(matched)
        page = matched[bounded_offset : bounded_offset + bounded_limit]
        return MitreTechniquesListResponse(
            items=page,
            count=len(page),
            total=total,
            limit=bounded_limit,
            offset=bounded_offset,
            has_more=(bounded_offset + len(page)) < total,
            source_version=(source_version.strip() if source_version else DEFAULT_MITRE_SOURCE_VERSION),
        )

    async def get_mitre_technique(
        self,
        technique_id: str,
        *,
        include_deprecated: bool = True,
        include_revoked: bool = True,
    ) -> Optional[MitreTechniqueDisplayDTO]:
        if not isinstance(technique_id, str) or has_unsafe_control_chars(technique_id):
            raise PersistenceValidationError("Invalid MITRE technique_id format")
        try:
            canon = normalize_mitre_technique_id(technique_id)
        except ValueError as exc:
            raise PersistenceValidationError(str(exc)) from exc
        rec = self._mitre_kb.get_technique(
            canon,
            include_deprecated=include_deprecated,
            include_revoked=include_revoked,
        )
        if rec is None:
            return None
        return self._mitre_kb.to_display_dto(canon)


__all__ = [
    "ALLOWED_TI_IOC_SORT_FIELDS",
    "ApprovalGatedThreatIntelPersistenceService",
    "DuplicatePersistenceRecordError",
    "IOCPersistenceRecord",
    "InMemoryThreatIntelPersistenceRepository",
    "MitreRefPersistenceRecord",
    "MitreTacticsListResponse",
    "MitreTechniquesListResponse",
    "PHASE3_LOGICAL_TABLES",
    "PersistenceApprovalRequiredError",
    "PersistenceTimeoutError",
    "PersistenceUnavailableError",
    "PersistenceValidationError",
    "Phase3MigrationGovernanceStatus",
    "Phase3PersistenceError",
    "PostgresThreatIntelPersistenceRepository",
    "ReadOnlyThreatIntelCatalogService",
    "TIIngestionBatchPersistResult",
    "TIIngestionRunPersistenceRecord",
    "TISourcePersistenceRecord",
    "ThreatIntelPersistenceRepositoryProtocol",
    "ThreatIntelSourcesListResponse",
    "assess_phase3_migration_readiness",
    "build_ioc_persistence_record",
    "sanitize_and_validate_text",
    "validate_safe_payload_structure",
    "validate_sha256_hex",
    "validate_strict_optional_bool",
]
