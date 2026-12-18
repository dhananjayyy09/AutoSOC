"""
AutoSOC Phase 3 Knowledge Persistence Readiness & Read-Only Service (Week 8 Day 54–55)

Governance & Architectural Boundaries:
- Reuses existing `QdrantKnowledgeStore`, `RAGRetrievalService`, shared
  `evaluate_retrieved_chunk_operational_eligibility`, and `find_forbidden_knowledge_key`
  without introducing a competing chunker, Qdrant adapter, or duplicate sanitizer.
- Enforces the PostgreSQL-vs-Qdrant ownership boundary: SQL reconciliation rows
  (`knowledge_documents`, `knowledge_document_chunks`) NEVER store dense float vectors.
- Keeps Migration `014+` approval-gated (`TI_PERSISTENCE_ENABLED=False` default,
  zero `.sql` files created, zero `Base.metadata` tables registered).
- Preserves strict tri-state `Optional[bool]` semantics on `is_expired`, `revoked`,
  and `is_untrusted_data` across persistence, reconciliation, and read-only retrieval.
"""

from __future__ import annotations

import asyncio
from datetime import datetime
import hashlib
import inspect
import logging
import re
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Optional, Protocol, Sequence, Tuple
from uuid import UUID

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
    utc_now_canonical_iso,
    validate_curated_reference_url,
)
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
from app.knowledge.chunker import chunk_knowledge_document
from app.knowledge.contracts import (
    DEFAULT_COLLECTION_VERSION,
    DEFAULT_TENANT_ID,
    KnowledgeChunk,
    KnowledgeCollectionDiagnostics,
    KnowledgeCollectionsOverview,
    KnowledgeDiagnosticsStateEnum,
    KnowledgeDomainEnum,
    KnowledgeDocumentInput,
    KnowledgeIngestResult,
    KnowledgeIngestStatusEnum,
    KnowledgeStorageTimeoutError,
    KnowledgeStorageUnavailableError,
    KnowledgeValidationError,
    OllamaRuntimeDiagnosticsSummary,
    QdrantCollectionConfig,
    RAGMetadataFilter,
    RAGQueryRequest,
    RAGRetrievalResult,
    RAGRetrievedChunk,
    validate_strict_tenant_id,
)
from app.knowledge.embeddings import (
    OllamaRuntimeReport,
    OllamaRuntimeStatusEnum,
    inspect_embedding_compatibility,
    probe_ollama_runtime,
    verify_embedding_lifecycle,
)
from app.knowledge.ingestion import KnowledgeIngestionService
from app.knowledge.retrieval import RAGRetrievalService
from app.knowledge.storage import QdrantKnowledgeStore
from app.mitre.contracts import normalize_mitre_tactic_id, normalize_mitre_technique_id
from app.threat_intelligence.persistence import (
    DuplicatePersistenceRecordError,
    PersistenceApprovalRequiredError,
    PersistenceTimeoutError,
    PersistenceUnavailableError,
    PersistenceValidationError,
    Phase3MigrationGovernanceStatus,
    Phase3PersistenceError,
    _safe_rollback,
    assess_phase3_migration_readiness,
    sanitize_and_validate_text,
    validate_sha256_hex,
    validate_strict_optional_bool,
)

logger = logging.getLogger("autosoc")

_COLLECTION_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{2,62}$")
_SAFE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._:-]{1,63}$")
_SAFE_DOC_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{1,127}$")

ALLOWED_QDRANT_SYNC_STATUSES: FrozenSet[str] = frozenset(
    {"pending", "upserted", "failed", "deleted"}
)
ALLOWED_KNOWLEDGE_DOC_SORT_FIELDS: FrozenSet[str] = frozenset(
    {"collected_at", "ingested_at", "title", "domain", "total_chunks"}
)


def _sort_knowledge_docs(
    items: List[Any], *, sort_by: str, sort_order: SortOrderEnum
) -> None:
    """Sort persisted or read-DTO knowledge documents deterministically."""
    reverse = sort_order == SortOrderEnum.DESC
    if sort_by == "title":
        items.sort(key=lambda d: (d.title.lower(), d.document_id), reverse=reverse)
    elif sort_by == "domain":
        items.sort(key=lambda d: (d.domain.value, d.document_id), reverse=reverse)
    elif sort_by == "total_chunks":
        items.sort(key=lambda d: (int(d.total_chunks), d.document_id), reverse=reverse)
    elif sort_by == "ingested_at":
        items.sort(key=lambda d: (d.ingested_at or "", d.document_id), reverse=reverse)
    else:
        items.sort(key=lambda d: (d.collected_at, d.document_id), reverse=reverse)


def _validate_uuid_or_safe_id(value: str, *, field_name: str, require_uuid: bool = False) -> str:
    if not isinstance(value, str) or has_unsafe_control_chars(value):
        raise ValueError(f"{field_name} contains disallowed characters")
    cleaned = value.strip()
    if require_uuid:
        try:
            return str(UUID(cleaned))
        except ValueError as exc:
            raise ValueError(f"{field_name} must be a valid UUID string") from exc
    if not _SAFE_DOC_ID_RE.fullmatch(cleaned):
        raise ValueError(f"{field_name} must be a safe bounded identifier")
    return cleaned


def _parse_utc(value: str) -> datetime:
    normalized = normalize_utc_timestamp_strict(value, field_name="timestamp")
    return datetime.fromisoformat(normalized.replace("Z", "+00:00"))


class KnowledgeDocumentPersistenceRecord(BaseModel):
    """
    Validated pre-persistence `knowledge_documents` row preserving provenance,
    run linkage, collection parity, and nullable tri-state lifecycle/trust flags.
    """

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid", protected_namespaces=())

    document_id: str = Field(min_length=8, max_length=36)
    tenant_id: str = Field(default=DEFAULT_TENANT_ID, max_length=64)
    source_id: str = Field(min_length=2, max_length=64)
    ingestion_run_id: Optional[str] = Field(default=None, max_length=64)
    external_id: Optional[str] = Field(default=None, max_length=128)
    title: str = Field(min_length=1, max_length=256)
    domain: KnowledgeDomainEnum
    source_uri: Optional[str] = Field(default=None, max_length=512)
    source_version: Optional[str] = Field(default=None, max_length=32)
    content_sha256: str = Field(min_length=64, max_length=64)
    total_chunks: int = Field(ge=1, le=512)
    collection_name: str = Field(max_length=63)
    collection_version: str = Field(default=DEFAULT_COLLECTION_VERSION, max_length=32)
    is_expired: Optional[bool] = None
    revoked: Optional[bool] = None
    is_untrusted_data: Optional[bool] = None
    summary: Optional[str] = Field(default=None, max_length=1024)
    mitre_tactics: List[str] = Field(default_factory=list, max_length=16)
    mitre_techniques: List[str] = Field(default_factory=list, max_length=64)
    ioc_refs: List[str] = Field(default_factory=list, max_length=64)
    tags: List[str] = Field(default_factory=list, max_length=32)
    collected_at: str = Field(min_length=10, max_length=64)
    ingested_at: str = Field(default_factory=utc_now_canonical_iso, max_length=64)

    @field_validator("document_id")
    @classmethod
    def _val_doc_id(cls, value: str) -> str:
        return _validate_uuid_or_safe_id(value, field_name="document_id", require_uuid=True)

    @field_validator("tenant_id", "source_id")
    @classmethod
    def _val_id_slug(cls, value: str, info: Any) -> str:
        cleaned = value.strip().lower()
        if not _SAFE_ID_RE.fullmatch(cleaned):
            raise ValueError(f"{info.field_name} must match ^[a-z0-9][a-z0-9._:-]{{1,63}}$")
        return cleaned

    @field_validator("collection_name")
    @classmethod
    def _val_collection(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not _COLLECTION_NAME_RE.fullmatch(cleaned):
            raise ValueError("collection_name must match ^[a-z][a-z0-9_]{2,62}$")
        return cleaned

    @field_validator("content_sha256")
    @classmethod
    def _val_sha(cls, value: str) -> str:
        return validate_sha256_hex(value, field_name="content_sha256") or ""

    @field_validator("source_uri")
    @classmethod
    def _val_source_uri(cls, value: Optional[str]) -> Optional[str]:
        if value is None or not value.strip():
            return None
        return validate_curated_reference_url(value, field_name="source_uri")

    @field_validator("title")
    @classmethod
    def _val_title(cls, value: str) -> str:
        return sanitize_and_validate_text(value, field_name="title", max_length=256) or ""

    @field_validator("summary")
    @classmethod
    def _val_summary(cls, value: Optional[str]) -> Optional[str]:
        return sanitize_and_validate_text(
            value, field_name="summary", max_length=1024, allow_none=True
        )

    @field_validator("tags")
    @classmethod
    def _val_tags(cls, value: List[str]) -> List[str]:
        return normalize_tag_list(value, max_items=32)

    @field_validator("mitre_tactics")
    @classmethod
    def _val_tactics(cls, value: List[str]) -> List[str]:
        return [normalize_mitre_tactic_id(t) for t in value[:16]]

    @field_validator("mitre_techniques")
    @classmethod
    def _val_techs(cls, value: List[str]) -> List[str]:
        return [normalize_mitre_technique_id(t) for t in value[:64]]

    @field_validator("is_expired", "revoked", "is_untrusted_data", mode="before")
    @classmethod
    def _val_tri_state(cls, value: Any, info: Any) -> Optional[bool]:
        return validate_strict_optional_bool(value, field_name=str(info.field_name))

    @field_validator("collected_at", "ingested_at")
    @classmethod
    def _val_ts(cls, value: str, info: Any) -> str:
        return normalize_utc_timestamp_strict(value, field_name=str(info.field_name))

    @property
    def dedup_key(self) -> Tuple[str, str, str]:
        return (self.tenant_id, self.source_id, self.content_sha256)

    def evaluate_operational_eligibility(self) -> Tuple[bool, str]:
        return evaluate_retrieved_chunk_operational_eligibility(
            is_expired=self.is_expired,
            revoked=self.revoked,
            is_untrusted_data=self.is_untrusted_data,
            source_id=self.source_id,
            collected_at=self.collected_at,
        )


class KnowledgeChunkReconciliationRecord(BaseModel):
    """
    Validated SQL-to-Qdrant reconciliation record (`knowledge_document_chunks`).
    Dense embedding vectors are explicitly prohibited (`extra="forbid"`).
    """

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid", protected_namespaces=())

    chunk_id: str = Field(min_length=8, max_length=36)
    document_id: str = Field(min_length=8, max_length=36)
    chunk_index: int = Field(ge=0, le=511)
    char_start: int = Field(ge=0)
    char_end: int = Field(gt=0)
    chunk_sha256: str = Field(min_length=64, max_length=64)
    qdrant_collection: str = Field(max_length=63)
    collection_version: str = Field(default=DEFAULT_COLLECTION_VERSION, max_length=32)
    embedding_provider: str = Field(min_length=1, max_length=32)
    embedding_model: str = Field(min_length=1, max_length=128)
    vector_size: int = Field(ge=1, le=4096)
    qdrant_sync_status: str = Field(default="pending")

    @field_validator("chunk_id", "document_id")
    @classmethod
    def _val_uuid(cls, value: str, info: Any) -> str:
        return _validate_uuid_or_safe_id(value, field_name=str(info.field_name), require_uuid=True)

    @field_validator("chunk_sha256")
    @classmethod
    def _val_sha(cls, value: str) -> str:
        return validate_sha256_hex(value, field_name="chunk_sha256") or ""

    @field_validator("qdrant_collection")
    @classmethod
    def _val_col(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not _COLLECTION_NAME_RE.fullmatch(cleaned):
            raise ValueError("qdrant_collection must match ^[a-z][a-z0-9_]{2,62}$")
        return cleaned

    @field_validator("qdrant_sync_status")
    @classmethod
    def _val_sync_status(cls, value: str) -> str:
        if value not in ALLOWED_QDRANT_SYNC_STATUSES:
            raise ValueError(f"Unsupported qdrant_sync_status: {value}")
        return value

    @model_validator(mode="after")
    def _val_offsets(self) -> "KnowledgeChunkReconciliationRecord":
        if self.char_end <= self.char_start:
            raise ValueError("char_end must be > char_start")
        return self


class KnowledgeBatchPersistResult(BaseModel):
    """Structured result for atomic `knowledge_documents` + chunk persistence."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    document_id: str
    content_sha256: str
    chunks_committed: int
    deduplicated: bool = False


class KnowledgeReconciliationReport(BaseModel):
    """Non-destructive parity report between SQL reconciliation rows and Qdrant."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    collection_name: str
    diagnostic_state: KnowledgeDiagnosticsStateEnum
    expected_vector_size: int
    actual_vector_size: Optional[int] = None
    total_sql_chunks: int = 0
    matched_chunks: int = 0
    mismatched_collection_chunks: int = 0
    mismatched_dimension_chunks: int = 0
    unsynced_chunks: int = 0
    reconciled: bool = False
    warnings: List[str] = Field(default_factory=list)


def verify_chunk_qdrant_payload_consistency(
    chunk: KnowledgeChunk,
    *,
    expected_collection: str,
    expected_vector_size: Optional[int] = None,
    vector: Optional[Sequence[float]] = None,
) -> Dict[str, Any]:
    """
    Validate a `KnowledgeChunk`'s Qdrant payload via the shared forbidden-key scanner,
    preserve provenance/lifecycle/trust fields, and check collection/vector dimensions
    without invoking any destructive Qdrant operation.
    """
    if not _COLLECTION_NAME_RE.fullmatch(expected_collection.strip().lower()):
        raise KnowledgeValidationError("Invalid expected Qdrant collection name")

    payload = chunk.to_qdrant_payload()
    bad_key = find_forbidden_knowledge_key(payload)
    if bad_key is not None:
        raise KnowledgeValidationError(
            f"Knowledge chunk payload rejected for forbidden key: {bad_key}"
        )

    if not chunk.metadata.source_id or not chunk.metadata.collected_at:
        raise KnowledgeValidationError("Knowledge chunk missing required source_id or collected_at")

    if vector is not None and expected_vector_size is not None:
        if len(vector) != expected_vector_size:
            raise KnowledgeValidationError(
                f"Vector dimension mismatch: got {len(vector)}, expected {expected_vector_size}"
            )

    return payload


def build_knowledge_persistence_records(
    document: KnowledgeDocumentInput,
    chunks: Sequence[KnowledgeChunk],
    *,
    collection_name: str,
    embedding_provider: str,
    embedding_model: str,
    vector_size: int,
    ingestion_run_id: Optional[str] = None,
    qdrant_sync_status: str = "pending",
    collection_version: str = DEFAULT_COLLECTION_VERSION,
) -> Tuple[KnowledgeDocumentPersistenceRecord, List[KnowledgeChunkReconciliationRecord]]:
    """
    Convert a validated `KnowledgeDocumentInput` + deterministic `KnowledgeChunk` sequence
    into transactional SQL pre-persistence & Qdrant reconciliation records.
    """
    if not chunks:
        raise PersistenceValidationError("At least one deterministic chunk is required")
    doc_id = document.document_id()
    content_sha = document.content_sha256()
    meta = document.metadata
    try:
        resolved_tenant_id = validate_strict_tenant_id(meta.tenant_id, allow_none=False)
        extra_meta = getattr(document, "extra_metadata", None) or {}
        if "tenant_id" in extra_meta:
            extra_tenant_id = validate_strict_tenant_id(
                extra_meta.get("tenant_id"), allow_none=False
            )
            if extra_tenant_id != resolved_tenant_id:
                raise ValueError(
                    f"Conflicting tenant_id between document metadata ('{resolved_tenant_id}') "
                    f"and extra_metadata ('{extra_tenant_id}')"
                )
    except ValueError as exc:
        raise PersistenceValidationError(str(exc)) from exc
    summary_excerpt = re.sub(r"[\r\n\t]+", " ", document.content[:512]).strip()
    summary_text = sanitize_and_validate_text(
        summary_excerpt, field_name="summary", max_length=1024, allow_none=True
    )

    doc_rec = KnowledgeDocumentPersistenceRecord(
        document_id=doc_id,
        tenant_id=resolved_tenant_id,
        source_id=meta.source_id,
        ingestion_run_id=ingestion_run_id,
        external_id=meta.external_id,
        title=meta.title,
        domain=meta.domain,
        source_uri=meta.source_uri,
        source_version=meta.source_version,
        content_sha256=content_sha,
        total_chunks=len(chunks),
        collection_name=collection_name,
        collection_version=collection_version,
        is_expired=meta.is_expired,
        revoked=meta.revoked,
        is_untrusted_data=meta.is_untrusted_data,
        summary=summary_text,
        mitre_tactics=list(meta.mitre_tactics),
        mitre_techniques=list(meta.mitre_techniques),
        ioc_refs=list(meta.ioc_refs),
        tags=list(meta.tags),
        collected_at=meta.collected_at,
    )

    chunk_recs: List[KnowledgeChunkReconciliationRecord] = []
    for idx, ch in enumerate(chunks):
        meta_ch = ch.metadata
        if meta_ch.document_id != doc_id:
            raise PersistenceValidationError(
                f"Chunk document_id {meta_ch.document_id} does not match parent {doc_id}"
            )
        try:
            chunk_tenant_id = validate_strict_tenant_id(meta_ch.tenant_id, allow_none=False)
        except ValueError as exc:
            raise PersistenceValidationError(str(exc)) from exc
        if chunk_tenant_id != resolved_tenant_id:
            raise PersistenceValidationError(
                f"Chunk tenant_id {chunk_tenant_id} does not match parent {resolved_tenant_id}"
            )
        if meta_ch.chunk_index != idx:
            raise PersistenceValidationError(
                f"Chunk index sequence mismatch: expected {idx}, got {meta_ch.chunk_index}"
            )
        verify_chunk_qdrant_payload_consistency(ch, expected_collection=collection_name)
        chunk_sha = meta_ch.chunk_sha256 or hashlib.sha256(ch.text.encode("utf-8")).hexdigest()
        chunk_recs.append(
            KnowledgeChunkReconciliationRecord(
                chunk_id=ch.chunk_id,
                document_id=doc_id,
                chunk_index=meta_ch.chunk_index,
                char_start=meta_ch.char_start,
                char_end=meta_ch.char_end,
                chunk_sha256=chunk_sha,
                qdrant_collection=collection_name,
                collection_version=collection_version,
                embedding_provider=embedding_provider,
                embedding_model=embedding_model,
                vector_size=vector_size,
                qdrant_sync_status=qdrant_sync_status,
            )
        )
    return doc_rec, chunk_recs


def _resolve_requested_domains(
    domain: Optional[KnowledgeDomainEnum],
    domains: Optional[Sequence[KnowledgeDomainEnum]],
) -> Optional[List[KnowledgeDomainEnum]]:
    """Validate single-domain vs multi-domain precedence and normalize deterministically."""
    if domain is not None and domains is not None:
        raise PersistenceValidationError("Specify either 'domain' or 'domains', not both")
    if domains is not None:
        if isinstance(domains, (str, bytes, dict)):
            raise PersistenceValidationError("domains must be a non-empty sequence of knowledge domains")
        raw_seq = list(domains)
        if not raw_seq:
            raise PersistenceValidationError(
                "domains must not be empty; omit domains or supply at least one domain"
            )
        if len(raw_seq) > len(KnowledgeDomainEnum):
            raise PersistenceValidationError(
                f"domains cannot contain more than {len(KnowledgeDomainEnum)} entries"
            )
        parsed: List[KnowledgeDomainEnum] = []
        seen: set[KnowledgeDomainEnum] = set()
        for item in raw_seq:
            if isinstance(item, KnowledgeDomainEnum):
                enum_val = item
            elif isinstance(item, str):
                cleaned = item.strip().lower()
                if not cleaned or has_unsafe_control_chars(item):
                    raise PersistenceValidationError("domains item must be a valid knowledge domain")
                try:
                    enum_val = KnowledgeDomainEnum(cleaned)
                except ValueError as exc:
                    raise PersistenceValidationError(
                        f"Unsupported knowledge domain '{cleaned}' in domains"
                    ) from exc
            else:
                raise PersistenceValidationError("domains items must be valid knowledge domains")
            if enum_val in seen:
                raise PersistenceValidationError(
                    f"Duplicate knowledge domain '{enum_val.value}' in domains"
                )
            seen.add(enum_val)
            parsed.append(enum_val)
        return sorted(parsed, key=lambda d: d.value)
    if domain is not None:
        if isinstance(domain, KnowledgeDomainEnum):
            return [domain]
        if isinstance(domain, str):
            cleaned = domain.strip().lower()
            try:
                return [KnowledgeDomainEnum(cleaned)]
            except ValueError as exc:
                raise PersistenceValidationError(f"Unsupported knowledge domain '{cleaned}'") from exc
        raise PersistenceValidationError("domain must be a valid KnowledgeDomainEnum")
    return None


class KnowledgePersistenceRepositoryProtocol(Protocol):
    """Repository boundary for `knowledge_documents` & `knowledge_document_chunks`."""

    supports_chunk_tag_filters: bool

    async def upsert_document_and_chunks(
        self,
        document: KnowledgeDocumentPersistenceRecord,
        chunks: Sequence[KnowledgeChunkReconciliationRecord],
        *,
        allow_duplicate_document: bool = True,
    ) -> KnowledgeBatchPersistResult: ...

    async def update_chunk_sync_status(
        self,
        document_id: str,
        *,
        qdrant_sync_status: str,
    ) -> int: ...

    async def list_documents(
        self,
        *,
        domain: Optional[KnowledgeDomainEnum] = None,
        domains: Optional[Sequence[KnowledgeDomainEnum]] = None,
        source_id: Optional[str] = None,
        tenant_id: Optional[str] = None,
        mitre_technique: Optional[str] = None,
        mitre_tactic: Optional[str] = None,
        ioc_ref: Optional[str] = None,
        document_ids: Optional[Sequence[str]] = None,
        search: Optional[str] = None,
        exclude_expired: bool = False,
        exclude_revoked: bool = False,
        exclude_untrusted: bool = False,
        sort_by: str = "collected_at",
        sort_order: SortOrderEnum = SortOrderEnum.DESC,
        limit: int = DEFAULT_QUERY_LIMIT,
        offset: int = DEFAULT_QUERY_OFFSET,
    ) -> Tuple[List[KnowledgeDocumentPersistenceRecord], int]: ...

    async def get_document_with_chunks(
        self, document_id: str, *, tenant_id: Optional[str] = None
    ) -> Optional[Tuple[KnowledgeDocumentPersistenceRecord, List[KnowledgeChunkReconciliationRecord]]]: ...


class PostgresKnowledgePersistenceRepository:
    """
    Parameterized SQL repository for approved Migration 014+ knowledge tables.
    Enforces atomic `commit()` / `rollback()` transactions with zero ORM registration.
    """

    supports_chunk_tag_filters: bool = False

    def __init__(self, session: Any, *, timeout_seconds: float = 5.0) -> None:
        self._session = session
        self._timeout_seconds = max(0.5, float(timeout_seconds))

    async def _exec(self, sql: str, params: Dict[str, Any]) -> Any:
        return await asyncio.wait_for(
            self._session.execute(text(sql), params),
            timeout=self._timeout_seconds,
        )

    async def upsert_document_and_chunks(
        self,
        document: KnowledgeDocumentPersistenceRecord,
        chunks: Sequence[KnowledgeChunkReconciliationRecord],
        *,
        allow_duplicate_document: bool = True,
    ) -> KnowledgeBatchPersistResult:
        if len(chunks) != document.total_chunks:
            raise PersistenceValidationError(
                f"total_chunks={document.total_chunks} does not match chunk count={len(chunks)}"
            )

        doc_sql = (
            """
            INSERT INTO knowledge_documents (
                document_id, tenant_id, source_id, ingestion_run_id, external_id,
                title, domain, source_uri, source_version, content_sha256,
                total_chunks, collection_name, collection_version,
                is_expired, revoked, is_untrusted_data, collected_at, ingested_at
            ) VALUES (
                :document_id, :tenant_id, :source_id, :ingestion_run_id, :external_id,
                :title, :domain, :source_uri, :source_version, :content_sha256,
                :total_chunks, :collection_name, :collection_version,
                :is_expired, :revoked, :is_untrusted_data, :collected_at, :ingested_at
            )
            ON CONFLICT (tenant_id, source_id, content_sha256) DO UPDATE SET
                ingestion_run_id = EXCLUDED.ingestion_run_id,
                title = EXCLUDED.title,
                is_expired = EXCLUDED.is_expired,
                revoked = EXCLUDED.revoked,
                is_untrusted_data = EXCLUDED.is_untrusted_data,
                total_chunks = EXCLUDED.total_chunks,
                ingested_at = EXCLUDED.ingested_at
            """
            if allow_duplicate_document
            else """
            INSERT INTO knowledge_documents (
                document_id, tenant_id, source_id, ingestion_run_id, external_id,
                title, domain, source_uri, source_version, content_sha256,
                total_chunks, collection_name, collection_version,
                is_expired, revoked, is_untrusted_data, collected_at, ingested_at
            ) VALUES (
                :document_id, :tenant_id, :source_id, :ingestion_run_id, :external_id,
                :title, :domain, :source_uri, :source_version, :content_sha256,
                :total_chunks, :collection_name, :collection_version,
                :is_expired, :revoked, :is_untrusted_data, :collected_at, :ingested_at
            )
            """
        )

        chunk_sql = """
            INSERT INTO knowledge_document_chunks (
                chunk_id, document_id, chunk_index, char_start, char_end,
                chunk_sha256, qdrant_collection, collection_version,
                embedding_provider, embedding_model, vector_size,
                qdrant_sync_status, updated_at
            ) VALUES (
                :chunk_id, :document_id, :chunk_index, :char_start, :char_end,
                :chunk_sha256, :qdrant_collection, :collection_version,
                :embedding_provider, :embedding_model, :vector_size,
                :qdrant_sync_status, NOW()
            )
            ON CONFLICT (document_id, chunk_index) DO UPDATE SET
                chunk_sha256 = EXCLUDED.chunk_sha256,
                qdrant_collection = EXCLUDED.qdrant_collection,
                collection_version = EXCLUDED.collection_version,
                embedding_provider = EXCLUDED.embedding_provider,
                embedding_model = EXCLUDED.embedding_model,
                vector_size = EXCLUDED.vector_size,
                qdrant_sync_status = EXCLUDED.qdrant_sync_status,
                updated_at = NOW()
        """

        try:
            await self._exec(
                doc_sql,
                {
                    "document_id": document.document_id,
                    "tenant_id": document.tenant_id,
                    "source_id": document.source_id,
                    "ingestion_run_id": document.ingestion_run_id,
                    "external_id": document.external_id,
                    "title": document.title,
                    "domain": document.domain.value,
                    "source_uri": document.source_uri,
                    "source_version": document.source_version,
                    "content_sha256": document.content_sha256,
                    "total_chunks": document.total_chunks,
                    "collection_name": document.collection_name,
                    "collection_version": document.collection_version,
                    "is_expired": document.is_expired,
                    "revoked": document.revoked,
                    "is_untrusted_data": document.is_untrusted_data,
                    "collected_at": _parse_utc(document.collected_at),
                    "ingested_at": _parse_utc(document.ingested_at),
                },
            )
            for ch in chunks:
                await self._exec(
                    chunk_sql,
                    {
                        "chunk_id": ch.chunk_id,
                        "document_id": ch.document_id,
                        "chunk_index": ch.chunk_index,
                        "char_start": ch.char_start,
                        "char_end": ch.char_end,
                        "chunk_sha256": ch.chunk_sha256,
                        "qdrant_collection": ch.qdrant_collection,
                        "collection_version": ch.collection_version,
                        "embedding_provider": ch.embedding_provider,
                        "embedding_model": ch.embedding_model,
                        "vector_size": ch.vector_size,
                        "qdrant_sync_status": ch.qdrant_sync_status,
                    },
                )
            await self._session.commit()
            return KnowledgeBatchPersistResult(
                document_id=document.document_id,
                content_sha256=document.content_sha256,
                chunks_committed=len(chunks),
            )
        except IntegrityError as exc:
            await _safe_rollback(self._session)
            raise DuplicatePersistenceRecordError(
                "Duplicate knowledge document or chunk uniqueness conflict"
            ) from exc
        except (asyncio.TimeoutError, TimeoutError) as exc:
            await _safe_rollback(self._session)
            raise PersistenceTimeoutError("Postgres knowledge persistence timed out") from exc
        except (SQLAlchemyError, OSError) as exc:
            await _safe_rollback(self._session)
            raise PersistenceUnavailableError(
                f"Postgres knowledge persistence failed ({type(exc).__name__})"
            ) from exc

    async def update_chunk_sync_status(
        self,
        document_id: str,
        *,
        qdrant_sync_status: str,
    ) -> int:
        doc_uuid = _validate_uuid_or_safe_id(document_id, field_name="document_id", require_uuid=True)
        if qdrant_sync_status not in ALLOWED_QDRANT_SYNC_STATUSES:
            raise PersistenceValidationError(f"Unsupported qdrant_sync_status: {qdrant_sync_status}")
        sql = """
            UPDATE knowledge_document_chunks
            SET qdrant_sync_status = :qdrant_sync_status,
                updated_at = NOW()
            WHERE document_id = :document_id
        """
        try:
            result = await self._exec(
                sql,
                {"document_id": doc_uuid, "qdrant_sync_status": qdrant_sync_status},
            )
            await self._session.commit()
            return int(getattr(result, "rowcount", 0) or 0)
        except (asyncio.TimeoutError, TimeoutError) as exc:
            await _safe_rollback(self._session)
            raise PersistenceTimeoutError("Postgres knowledge sync status update timed out") from exc
        except (SQLAlchemyError, OSError) as exc:
            await _safe_rollback(self._session)
            raise PersistenceUnavailableError(
                f"Postgres knowledge sync status update failed ({type(exc).__name__})"
            ) from exc

    async def list_documents(
        self,
        *,
        domain: Optional[KnowledgeDomainEnum] = None,
        domains: Optional[Sequence[KnowledgeDomainEnum]] = None,
        source_id: Optional[str] = None,
        tenant_id: Optional[str] = None,
        mitre_technique: Optional[str] = None,
        mitre_tactic: Optional[str] = None,
        ioc_ref: Optional[str] = None,
        document_ids: Optional[Sequence[str]] = None,
        search: Optional[str] = None,
        exclude_expired: bool = False,
        exclude_revoked: bool = False,
        exclude_untrusted: bool = False,
        sort_by: str = "collected_at",
        sort_order: SortOrderEnum = SortOrderEnum.DESC,
        limit: int = DEFAULT_QUERY_LIMIT,
        offset: int = DEFAULT_QUERY_OFFSET,
    ) -> Tuple[List[KnowledgeDocumentPersistenceRecord], int]:
        if sort_by not in ALLOWED_KNOWLEDGE_DOC_SORT_FIELDS:
            raise PersistenceValidationError(f"Unsupported knowledge sort_by: {sort_by}")
        norm_tenant: Optional[str] = None
        if tenant_id is not None:
            try:
                norm_tenant = validate_strict_tenant_id(tenant_id, allow_none=False)
            except KnowledgeValidationError as exc:
                raise PersistenceValidationError(str(exc)) from exc
        has_chunk_tag_filters = bool(
            (mitre_technique and mitre_technique.strip())
            or (mitre_tactic and mitre_tactic.strip())
            or (ioc_ref and ioc_ref.strip())
        )
        if has_chunk_tag_filters and document_ids is None:
            raise PersistenceValidationError(
                "PostgresKnowledgePersistenceRepository cannot apply mitre_technique, mitre_tactic, "
                "or ioc_ref filters without composed Qdrant document_ids; use ReadOnlyKnowledgeService.list_documents"
            )
        bounded_limit = max(1, min(int(limit), MAX_QUERY_LIMIT))
        bounded_offset = max(0, min(int(offset), MAX_QUERY_OFFSET))
        clauses = ["1 = 1"]
        params: Dict[str, Any] = {"limit": bounded_limit, "offset": bounded_offset}
        req_domains = _resolve_requested_domains(domain, domains)
        if document_ids is not None:
            validated_ids: List[str] = []
            seen_ids = set()
            for raw_id in document_ids:
                uid = _validate_uuid_or_safe_id(raw_id, field_name="document_id", require_uuid=True)
                if uid not in seen_ids:
                    seen_ids.add(uid)
                    validated_ids.append(uid)
            if not validated_ids:
                return [], 0
            if len(validated_ids) > 500:
                raise PersistenceValidationError(
                    "Composed Qdrant filter matched more than 500 documents; refine query filters"
                )
            placeholders: List[str] = []
            for idx, uid in enumerate(validated_ids):
                pname = f"doc_id_{idx}"
                placeholders.append(f":{pname}")
                params[pname] = uid
            clauses.append(f"document_id IN ({', '.join(placeholders)})")
        if req_domains is not None:
            if len(req_domains) == 1:
                clauses.append("domain = :domain")
                params["domain"] = req_domains[0].value
            else:
                dom_placeholders: List[str] = []
                for idx, d_enum in enumerate(req_domains):
                    pname = f"domain_{idx}"
                    dom_placeholders.append(f":{pname}")
                    params[pname] = d_enum.value
                clauses.append(f"domain IN ({', '.join(dom_placeholders)})")
        if source_id is not None:
            clauses.append("source_id = :source_id")
            params["source_id"] = source_id.strip().lower()
        if norm_tenant is not None:
            clauses.append("tenant_id = :tenant_id")
            params["tenant_id"] = norm_tenant
        if search is not None and search.strip():
            clauses.append("(title ILIKE :search_pat OR COALESCE(external_id, '') ILIKE :search_pat)")
            params["search_pat"] = f"%{search.strip()[:MAX_SEARCH_LENGTH]}%"
        if exclude_expired:
            clauses.append("is_expired IS FALSE")
        if exclude_revoked:
            clauses.append("revoked IS FALSE")
        if exclude_untrusted:
            clauses.append("is_untrusted_data IS FALSE")

        order_dir = "ASC" if sort_order == SortOrderEnum.ASC else "DESC"
        where_sql = " AND ".join(clauses)
        sql = f"""
            SELECT document_id, tenant_id, source_id, ingestion_run_id, external_id,
                   title, domain, source_uri, source_version, content_sha256,
                   total_chunks, collection_name, collection_version,
                   is_expired, revoked, is_untrusted_data, collected_at, ingested_at,
                   COUNT(*) OVER() AS total_count
            FROM knowledge_documents
            WHERE {where_sql}
            ORDER BY {sort_by} {order_dir}, document_id ASC
            LIMIT :limit OFFSET :offset
        """
        try:
            result = await self._exec(sql, params)
            rows = list(result.mappings().all()) if hasattr(result, "mappings") else []
            total = int(rows[0]["total_count"]) if rows else 0
            docs = [_row_to_knowledge_doc(r) for r in rows]
            if norm_tenant is not None:
                for doc in docs:
                    if doc.tenant_id != norm_tenant:
                        raise PersistenceValidationError(
                            f"Stored knowledge document '{doc.document_id}' violated tenant boundary"
                        )
            return docs, total
        except (asyncio.TimeoutError, TimeoutError) as exc:
            raise PersistenceTimeoutError("Postgres knowledge list timed out") from exc
        except (SQLAlchemyError, OSError) as exc:
            raise PersistenceUnavailableError(
                f"Postgres knowledge list failed ({type(exc).__name__})"
            ) from exc

    async def get_document_with_chunks(
        self, document_id: str, *, tenant_id: Optional[str] = None
    ) -> Optional[Tuple[KnowledgeDocumentPersistenceRecord, List[KnowledgeChunkReconciliationRecord]]]:
        doc_uuid = _validate_uuid_or_safe_id(document_id, field_name="document_id", require_uuid=True)
        norm_tenant: Optional[str] = None
        if tenant_id is not None:
            try:
                norm_tenant = validate_strict_tenant_id(tenant_id, allow_none=False)
            except KnowledgeValidationError as exc:
                raise PersistenceValidationError(str(exc)) from exc
        tenant_clause = " AND tenant_id = :tenant_id" if norm_tenant is not None else ""
        doc_sql = f"""
            SELECT document_id, tenant_id, source_id, ingestion_run_id, external_id,
                   title, domain, source_uri, source_version, content_sha256,
                   total_chunks, collection_name, collection_version,
                   is_expired, revoked, is_untrusted_data, collected_at, ingested_at
            FROM knowledge_documents
            WHERE document_id = :document_id{tenant_clause}
            LIMIT 1
        """
        chunk_sql = """
            SELECT chunk_id, document_id, chunk_index, char_start, char_end,
                   chunk_sha256, qdrant_collection, collection_version,
                   embedding_provider, embedding_model, vector_size, qdrant_sync_status
            FROM knowledge_document_chunks
            WHERE document_id = :document_id
            ORDER BY chunk_index ASC
            LIMIT 512
        """
        doc_params: Dict[str, Any] = {"document_id": doc_uuid}
        if norm_tenant is not None:
            doc_params["tenant_id"] = norm_tenant
        try:
            res_doc = await self._exec(doc_sql, doc_params)
            doc_row = res_doc.mappings().first() if hasattr(res_doc, "mappings") else None
            if doc_row is None:
                return None
            doc_rec = _row_to_knowledge_doc(doc_row)
            if norm_tenant is not None and doc_rec.tenant_id != norm_tenant:
                return None
            res_chunks = await self._exec(chunk_sql, {"document_id": doc_uuid})
            chunk_rows = list(res_chunks.mappings().all()) if hasattr(res_chunks, "mappings") else []
            return doc_rec, [_row_to_knowledge_chunk(c) for c in chunk_rows]
        except (asyncio.TimeoutError, TimeoutError) as exc:
            raise PersistenceTimeoutError("Postgres knowledge detail lookup timed out") from exc
        except (SQLAlchemyError, OSError) as exc:
            raise PersistenceUnavailableError(
                f"Postgres knowledge detail lookup failed ({type(exc).__name__})"
            ) from exc


def _row_to_knowledge_doc(row: Dict[str, Any]) -> KnowledgeDocumentPersistenceRecord:
    raw_tenant = row.get("tenant_id")
    try:
        explicit_tenant = validate_strict_tenant_id(raw_tenant, allow_none=False)
    except KnowledgeValidationError as exc:
        raise PersistenceValidationError(
            "Stored knowledge document row missing explicit valid tenant_id"
        ) from exc
    return KnowledgeDocumentPersistenceRecord(
        document_id=row["document_id"],
        tenant_id=explicit_tenant,
        source_id=row["source_id"],
        ingestion_run_id=row.get("ingestion_run_id"),
        external_id=row.get("external_id"),
        title=row["title"],
        domain=KnowledgeDomainEnum(row["domain"]),
        source_uri=row.get("source_uri"),
        source_version=row.get("source_version"),
        content_sha256=row["content_sha256"],
        total_chunks=int(row["total_chunks"]),
        collection_name=row["collection_name"],
        collection_version=row.get("collection_version") or DEFAULT_COLLECTION_VERSION,
        is_expired=row.get("is_expired"),
        revoked=row.get("revoked"),
        is_untrusted_data=row.get("is_untrusted_data"),
        collected_at=row["collected_at"],
        ingested_at=row.get("ingested_at") or utc_now_canonical_iso(),
    )


def _row_to_knowledge_chunk(row: Dict[str, Any]) -> KnowledgeChunkReconciliationRecord:
    return KnowledgeChunkReconciliationRecord(
        chunk_id=row["chunk_id"],
        document_id=row["document_id"],
        chunk_index=int(row["chunk_index"]),
        char_start=int(row["char_start"]),
        char_end=int(row["char_end"]),
        chunk_sha256=row["chunk_sha256"],
        qdrant_collection=row["qdrant_collection"],
        collection_version=row.get("collection_version") or DEFAULT_COLLECTION_VERSION,
        embedding_provider=row["embedding_provider"],
        embedding_model=row["embedding_model"],
        vector_size=int(row["vector_size"]),
        qdrant_sync_status=row["qdrant_sync_status"],
    )


class InMemoryKnowledgePersistenceRepository:
    """
    Transactional in-memory reference repository for `knowledge_documents` and
    `knowledge_document_chunks` with atomic rollback on error.
    """

    supports_chunk_tag_filters: bool = True

    def __init__(self, *, fail_on_chunk_write: bool = False) -> None:
        self.documents: Dict[str, KnowledgeDocumentPersistenceRecord] = {}
        self.doc_dedup_index: Dict[Tuple[str, str, str], str] = {}
        self.chunks_by_doc: Dict[str, List[KnowledgeChunkReconciliationRecord]] = {}
        self._fail_on_chunk_write = fail_on_chunk_write

    async def upsert_document_and_chunks(
        self,
        document: KnowledgeDocumentPersistenceRecord,
        chunks: Sequence[KnowledgeChunkReconciliationRecord],
        *,
        allow_duplicate_document: bool = True,
    ) -> KnowledgeBatchPersistResult:
        if len(chunks) != document.total_chunks:
            raise PersistenceValidationError("total_chunks must match chunks length")

        docs_snap = dict(self.documents)
        dedup_snap = dict(self.doc_dedup_index)
        chunks_snap = {k: list(v) for k, v in self.chunks_by_doc.items()}

        try:
            dkey = document.dedup_key
            existing_id = self.doc_dedup_index.get(dkey)
            dedup = False
            if existing_id is not None:
                if not allow_duplicate_document:
                    raise DuplicatePersistenceRecordError(
                        f"Duplicate knowledge document {dkey} rejected"
                    )
                dedup = True

            self.documents[document.document_id] = document.model_copy(deep=True)
            self.doc_dedup_index[dkey] = document.document_id
            if self._fail_on_chunk_write:
                raise PersistenceUnavailableError("Simulated knowledge chunk transaction failure")
            self.chunks_by_doc[document.document_id] = [
                ch.model_copy(deep=True) for ch in chunks
            ]
            return KnowledgeBatchPersistResult(
                document_id=document.document_id,
                content_sha256=document.content_sha256,
                chunks_committed=len(chunks),
                deduplicated=dedup,
            )
        except Exception:
            self.documents = docs_snap
            self.doc_dedup_index = dedup_snap
            self.chunks_by_doc = chunks_snap
            raise

    async def update_chunk_sync_status(
        self,
        document_id: str,
        *,
        qdrant_sync_status: str,
    ) -> int:
        doc_uuid = _validate_uuid_or_safe_id(document_id, field_name="document_id", require_uuid=True)
        if qdrant_sync_status not in ALLOWED_QDRANT_SYNC_STATUSES:
            raise PersistenceValidationError(f"Unsupported qdrant_sync_status: {qdrant_sync_status}")
        chunks = self.chunks_by_doc.get(doc_uuid)
        if not chunks:
            return 0
        self.chunks_by_doc[doc_uuid] = [
            ch.model_copy(update={"qdrant_sync_status": qdrant_sync_status})
            for ch in chunks
        ]
        return len(chunks)

    async def list_documents(
        self,
        *,
        domain: Optional[KnowledgeDomainEnum] = None,
        domains: Optional[Sequence[KnowledgeDomainEnum]] = None,
        source_id: Optional[str] = None,
        tenant_id: Optional[str] = None,
        mitre_technique: Optional[str] = None,
        mitre_tactic: Optional[str] = None,
        ioc_ref: Optional[str] = None,
        document_ids: Optional[Sequence[str]] = None,
        search: Optional[str] = None,
        exclude_expired: bool = False,
        exclude_revoked: bool = False,
        exclude_untrusted: bool = False,
        sort_by: str = "collected_at",
        sort_order: SortOrderEnum = SortOrderEnum.DESC,
        limit: int = DEFAULT_QUERY_LIMIT,
        offset: int = DEFAULT_QUERY_OFFSET,
    ) -> Tuple[List[KnowledgeDocumentPersistenceRecord], int]:
        if sort_by not in ALLOWED_KNOWLEDGE_DOC_SORT_FIELDS:
            raise PersistenceValidationError(f"Unsupported knowledge sort_by: {sort_by}")
        norm_tenant: Optional[str] = None
        if tenant_id is not None:
            try:
                norm_tenant = validate_strict_tenant_id(tenant_id, allow_none=False)
            except KnowledgeValidationError as exc:
                raise PersistenceValidationError(str(exc)) from exc
        allowed_id_set = set(document_ids) if document_ids is not None else None
        if allowed_id_set is not None and not allowed_id_set:
            return [], 0
        norm_src = source_id.strip().lower() if source_id else None
        norm_tech = normalize_mitre_technique_id(mitre_technique) if mitre_technique else None
        norm_tac = normalize_mitre_tactic_id(mitre_tactic) if mitre_tactic else None
        norm_ioc = ioc_ref.strip().lower() if ioc_ref else None
        norm_search = search.strip().lower() if search else None
        req_domains = _resolve_requested_domains(domain, domains)
        allowed_domains = set(req_domains) if req_domains is not None else None

        filtered: List[KnowledgeDocumentPersistenceRecord] = []
        for doc in self.documents.values():
            if allowed_id_set is not None and doc.document_id not in allowed_id_set:
                continue
            if norm_tenant is not None and doc.tenant_id != norm_tenant:
                continue
            if allowed_domains is not None and doc.domain not in allowed_domains:
                continue
            if norm_src is not None and doc.source_id != norm_src:
                continue
            if norm_tech is not None and norm_tech not in doc.mitre_techniques:
                continue
            if norm_tac is not None and norm_tac not in doc.mitre_tactics:
                continue
            if norm_ioc is not None and norm_ioc not in [i.lower() for i in doc.ioc_refs]:
                continue
            if exclude_expired and doc.is_expired is not False:
                continue
            if exclude_revoked and doc.revoked is not False:
                continue
            if exclude_untrusted and doc.is_untrusted_data is not False:
                continue
            if norm_search and (
                norm_search not in doc.title.lower()
                and norm_search not in (doc.external_id or "").lower()
                and norm_search not in (doc.summary or "").lower()
            ):
                continue
            filtered.append(doc)

        _sort_knowledge_docs(filtered, sort_by=sort_by, sort_order=sort_order)

        return filtered[offset : offset + limit], len(filtered)

    async def get_document_with_chunks(
        self, document_id: str, *, tenant_id: Optional[str] = None
    ) -> Optional[Tuple[KnowledgeDocumentPersistenceRecord, List[KnowledgeChunkReconciliationRecord]]]:
        norm_tenant: Optional[str] = None
        if tenant_id is not None:
            try:
                norm_tenant = validate_strict_tenant_id(tenant_id, allow_none=False)
            except KnowledgeValidationError as exc:
                raise PersistenceValidationError(str(exc)) from exc
        doc = self.documents.get(document_id.strip())
        if doc is None:
            return None
        if norm_tenant is not None and doc.tenant_id != norm_tenant:
            return None
        return doc, list(self.chunks_by_doc.get(doc.document_id, []))


class ApprovalGatedKnowledgePersistenceService:
    """
    Approval-gated PostgreSQL persistence & Qdrant reconciliation service for
    `knowledge_documents` and `knowledge_document_chunks`.
    """

    def __init__(
        self,
        repository: Optional[KnowledgePersistenceRepositoryProtocol] = None,
        *,
        qdrant_store: Optional[QdrantKnowledgeStore] = None,
        migrations_dir: Optional[Path] = None,
        persistence_enabled: Optional[bool] = None,
        approval_record_verified: bool = False,
    ) -> None:
        self._repository = repository
        self._qdrant_store = qdrant_store
        self._migrations_dir = migrations_dir
        self._persistence_enabled = persistence_enabled
        self._approval_record_verified = approval_record_verified

    def readiness_status(self) -> Phase3MigrationGovernanceStatus:
        return assess_phase3_migration_readiness(
            migrations_dir=self._migrations_dir,
            persistence_enabled=self._persistence_enabled,
            approval_record_verified=self._approval_record_verified,
        )

    def _require_approved_execution(self, operation: str) -> KnowledgePersistenceRepositoryProtocol:
        status_report = self.readiness_status()
        if not status_report.execution_enabled:
            logger.warning(
                "Phase 3 knowledge persistence blocked",
                extra={
                    "operation": operation,
                    "reasons": "; ".join(status_report.blocking_reasons),
                },
            )
            raise PersistenceApprovalRequiredError(
                "Phase 3 knowledge persistence disabled pending approval: "
                + "; ".join(status_report.blocking_reasons)
            )
        if self._repository is None:
            raise PersistenceUnavailableError("Knowledge persistence repository is not configured")
        return self._repository

    async def persist_document_and_chunks(
        self,
        document: KnowledgeDocumentPersistenceRecord,
        chunks: Sequence[KnowledgeChunkReconciliationRecord],
        *,
        allow_duplicate_document: bool = True,
    ) -> KnowledgeBatchPersistResult:
        repo = self._require_approved_execution("persist_document_and_chunks")
        validated_doc = KnowledgeDocumentPersistenceRecord.model_validate(document.model_dump())
        validated_chunks = [
            KnowledgeChunkReconciliationRecord.model_validate(c.model_dump()) for c in chunks
        ]
        if len(validated_chunks) != validated_doc.total_chunks:
            raise PersistenceValidationError(
                "Chunk reconciliation count must match document total_chunks"
            )
        for ch in validated_chunks:
            if ch.document_id != validated_doc.document_id:
                raise PersistenceValidationError("Chunk document_id mismatch")
            if ch.qdrant_collection != validated_doc.collection_name:
                raise PersistenceValidationError("Chunk collection mismatch with parent document")

        try:
            result = await repo.upsert_document_and_chunks(
                validated_doc,
                validated_chunks,
                allow_duplicate_document=allow_duplicate_document,
            )
        except Phase3PersistenceError:
            raise
        except Exception as exc:
            raise PersistenceUnavailableError(
                f"Knowledge persistence failed ({type(exc).__name__})"
            ) from exc

        logger.info(
            "Persisted knowledge document and Qdrant reconciliation chunks",
            extra={
                "document_id": sanitize_log_text(validated_doc.document_id),
                "chunks": result.chunks_committed,
            },
        )
        return result

    async def reconcile_chunks_with_qdrant(
        self,
        config: QdrantCollectionConfig,
        chunks: Sequence[KnowledgeChunkReconciliationRecord],
        *,
        expected_document_id: Optional[str] = None,
        expected_content_sha256: Optional[str] = None,
        verify_qdrant_document: bool = False,
    ) -> KnowledgeReconciliationReport:
        """
        Verify read-only parity between SQL chunk reconciliation rows and live/mocked
        Qdrant collection metadata without recreating or deleting collections.
        Never claims `reconciled=True` for empty chunk lists, unsynced chunks, or
        unverified Qdrant document presence when requested.
        """
        store = self._qdrant_store or QdrantKnowledgeStore()
        diag: KnowledgeCollectionDiagnostics = await store.get_collection_status(
            config, enabled=True
        )
        warnings: List[str] = []
        matched = 0
        mismatched_col = 0
        mismatched_dim = 0
        unsynced = 0

        if not chunks:
            warnings.append("No SQL chunk reconciliation records supplied")

        for ch in chunks:
            col_ok = ch.qdrant_collection == config.collection_name
            dim_ok = ch.vector_size == config.vector_size
            sync_ok = ch.qdrant_sync_status == "upserted"
            if not col_ok:
                mismatched_col += 1
            if not dim_ok:
                mismatched_dim += 1
            if not sync_ok:
                unsynced += 1
            if col_ok and dim_ok and sync_ok:
                matched += 1

        if diag.state == KnowledgeDiagnosticsStateEnum.MISMATCH:
            warnings.append(diag.message)
        elif diag.state in (
            KnowledgeDiagnosticsStateEnum.MISSING,
            KnowledgeDiagnosticsStateEnum.UNCONFIGURED,
            KnowledgeDiagnosticsStateEnum.TIMEOUT,
            KnowledgeDiagnosticsStateEnum.UNAVAILABLE,
        ):
            warnings.append(diag.message)

        doc_present = True
        if (
            verify_qdrant_document
            and expected_document_id
            and expected_content_sha256
            and diag.state == KnowledgeDiagnosticsStateEnum.HEALTHY
        ):
            try:
                doc_present = await store.has_document_with_sha(
                    config,
                    document_id=expected_document_id,
                    content_sha256=expected_content_sha256,
                )
                if not doc_present:
                    warnings.append(
                        f"Verified document '{expected_document_id}' and content SHA were not found in Qdrant"
                    )
            except (KnowledgeStorageTimeoutError, KnowledgeStorageUnavailableError) as exc:
                doc_present = False
                warnings.append(sanitize_log_text(str(exc), max_length=200))

        reconciled = (
            bool(chunks)
            and diag.state == KnowledgeDiagnosticsStateEnum.HEALTHY
            and mismatched_col == 0
            and mismatched_dim == 0
            and unsynced == 0
            and matched == len(chunks)
            and doc_present
        )
        return KnowledgeReconciliationReport(
            collection_name=config.collection_name,
            diagnostic_state=diag.state,
            expected_vector_size=config.vector_size,
            actual_vector_size=diag.actual_vector_size,
            total_sql_chunks=len(chunks),
            matched_chunks=matched,
            mismatched_collection_chunks=mismatched_col,
            mismatched_dimension_chunks=mismatched_dim,
            unsynced_chunks=unsynced,
            reconciled=reconciled,
            warnings=warnings,
        )

    async def ingest_and_reconcile_document(
        self,
        document: KnowledgeDocumentInput,
        *,
        ingestion_service: KnowledgeIngestionService,
        collection_config: QdrantCollectionConfig,
        ingestion_run_id: Optional[str] = None,
        allow_duplicate_document: bool = False,
        record_failed_sync_in_sql: bool = False,
        chunk_size: int = 800,
        chunk_overlap: int = 100,
        max_chunks: int = 64,
    ) -> Tuple[KnowledgeIngestResult, Optional[KnowledgeBatchPersistResult], KnowledgeReconciliationReport]:
        """
        Approval-gated orchestration connecting controlled Qdrant ingestion with SQL
        reconciliation. NEVER marks SQL rows as `upserted` or `reconciled=True` unless
        the Qdrant upsert/presence check succeeds and SQL commits atomically.
        """
        repo = self._require_approved_execution("ingest_and_reconcile_document")
        chunks = chunk_knowledge_document(
            document,
            chunk_size=chunk_size,
            chunk_overlap=chunk_overlap,
            max_chunks=max_chunks,
            collection_version=collection_config.collection_version,
        )
        adapter = ingestion_service.resolve_embedding_adapter()
        emb_provider = adapter.provider_id if adapter is not None else "unconfigured"
        emb_model = adapter.model_name if adapter is not None else "unconfigured"
        emb_dim = adapter.vector_size if adapter is not None else collection_config.vector_size

        ingest_result = await ingestion_service.ingest_document(document, allow_duplicate=False)
        doc_id = document.document_id()
        content_sha = document.content_sha256()

        verified_qdrant = False
        if ingest_result.status == KnowledgeIngestStatusEnum.INGESTED:
            verified_qdrant = ingest_result.chunks_upserted == len(chunks)
        elif ingest_result.status == KnowledgeIngestStatusEnum.DEDUPLICATED:
            store = self._qdrant_store or QdrantKnowledgeStore()
            try:
                verified_qdrant = await store.has_document_with_sha(
                    collection_config,
                    document_id=doc_id,
                    content_sha256=content_sha,
                )
            except (KnowledgeStorageTimeoutError, KnowledgeStorageUnavailableError):
                verified_qdrant = False

        sync_status = "upserted" if verified_qdrant else "failed"
        doc_rec, chunk_recs = build_knowledge_persistence_records(
            document,
            chunks,
            collection_name=collection_config.collection_name,
            embedding_provider=emb_provider,
            embedding_model=emb_model,
            vector_size=emb_dim,
            ingestion_run_id=ingestion_run_id,
            qdrant_sync_status=sync_status,
            collection_version=collection_config.collection_version,
        )

        persist_result: Optional[KnowledgeBatchPersistResult] = None
        if verified_qdrant or record_failed_sync_in_sql:
            persist_result = await self.persist_document_and_chunks(
                doc_rec,
                chunk_recs,
                allow_duplicate_document=allow_duplicate_document,
            )

        reconcile_report = await self.reconcile_chunks_with_qdrant(
            collection_config,
            chunk_recs,
            expected_document_id=doc_id,
            expected_content_sha256=content_sha,
            verify_qdrant_document=verified_qdrant,
        )
        if not verified_qdrant:
            warnings = list(reconcile_report.warnings)
            msg = ingest_result.error_message or (
                "Qdrant vector write was not verified; SQL never marked upserted"
            )
            if msg not in warnings:
                warnings.insert(0, sanitize_log_text(msg, max_length=256))
            reconcile_report = reconcile_report.model_copy(
                update={"reconciled": False, "warnings": warnings}
            )
        return ingest_result, persist_result, reconcile_report

    async def recover_partial_reconciliation(
        self,
        document_id: str,
        *,
        collection_config: QdrantCollectionConfig,
    ) -> KnowledgeReconciliationReport:
        """
        Inspect a previously saved (`pending` or `failed`) SQL document and promote SQL
        `qdrant_sync_status` to `upserted` ONLY if live Qdrant confirms collection parity
        AND `(document_id, content_sha256)` presence.
        """
        repo = self._require_approved_execution("recover_partial_reconciliation")
        doc_uuid = _validate_uuid_or_safe_id(document_id, field_name="document_id", require_uuid=True)
        existing = await repo.get_document_with_chunks(doc_uuid)
        if existing is None:
            raise PersistenceValidationError(f"Document '{doc_uuid}' not found in repository")
        doc_rec, chunk_recs = existing

        # Require actual Qdrant presence & collection parity before promoting SQL status
        probe_chunks = [
            ch.model_copy(update={"qdrant_sync_status": "upserted"}) for ch in chunk_recs
        ]
        probe_report = await self.reconcile_chunks_with_qdrant(
            collection_config,
            probe_chunks,
            expected_document_id=doc_rec.document_id,
            expected_content_sha256=doc_rec.content_sha256,
            verify_qdrant_document=True,
        )
        if not probe_report.reconciled:
            return await self.reconcile_chunks_with_qdrant(
                collection_config,
                chunk_recs,
                expected_document_id=doc_rec.document_id,
                expected_content_sha256=doc_rec.content_sha256,
                verify_qdrant_document=True,
            )

        await repo.update_chunk_sync_status(doc_rec.document_id, qdrant_sync_status="upserted")
        updated = await repo.get_document_with_chunks(doc_rec.document_id)
        final_chunks = updated[1] if updated is not None else probe_chunks
        return await self.reconcile_chunks_with_qdrant(
            collection_config,
            final_chunks,
            expected_document_id=doc_rec.document_id,
            expected_content_sha256=doc_rec.content_sha256,
            verify_qdrant_document=True,
        )


class KnowledgeDocumentReadDTO(BaseModel):
    """Sanitized read-only Knowledge document DTO preserving nullable lifecycle/trust flags."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    document_id: str
    tenant_id: str = DEFAULT_TENANT_ID
    source_id: str
    source_name: Optional[str] = None
    external_id: Optional[str] = None
    title: str
    domain: KnowledgeDomainEnum
    source_uri: Optional[str] = None
    source_version: Optional[str] = None
    collection_name: Optional[str] = None
    collection_version: str = DEFAULT_COLLECTION_VERSION
    content_sha256: str
    total_chunks: int = Field(ge=0)
    mitre_tactics: List[str] = Field(default_factory=list)
    mitre_techniques: List[str] = Field(default_factory=list)
    ioc_refs: List[str] = Field(default_factory=list)
    tags: List[str] = Field(default_factory=list)
    summary: Optional[str] = None
    provenance: Optional[str] = None
    collected_at: str
    ingested_at: Optional[str] = None
    is_expired: Optional[bool] = None
    revoked: Optional[bool] = None
    is_untrusted_data: Optional[bool] = None
    is_operational_eligible: Optional[bool] = None
    operational_status_reason: Optional[str] = None
    chunks: List[KnowledgeChunkReconciliationRecord] = Field(default_factory=list)


class KnowledgeDocumentListResponse(BaseModel):
    """Bounded paginated response for `/api/v1/knowledge/documents`."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    items: List[KnowledgeDocumentReadDTO]
    count: int
    total: int
    limit: int
    offset: int
    has_more: bool
    truncated: bool = False
    diagnostic_code: Optional[str] = None
    diagnostic_message: Optional[str] = None
    requested_domains: List[KnowledgeDomainEnum] = Field(default_factory=list)
    domain_counts: Dict[str, int] = Field(default_factory=dict)


class ReadOnlyKnowledgeService:
    """
    Bounded read-only backend service powering `/api/v1/knowledge/status`,
    `/api/v1/knowledge/documents*`, and `/api/v1/knowledge/retrieve`.
    """

    def __init__(
        self,
        *,
        qdrant_store: Optional[QdrantKnowledgeStore] = None,
        retrieval_service: Optional[RAGRetrievalService] = None,
        repository: Optional[KnowledgePersistenceRepositoryProtocol] = None,
        rag_enabled: Optional[bool] = None,
        settings: Optional[Settings] = None,
        tenant_id: Optional[str] = None,
        probe_embedding_status: bool = False,
        require_tenant_scope: bool = True,
    ) -> None:
        self._settings = settings or Settings()
        self._require_tenant_scope = bool(require_tenant_scope)
        try:
            self._tenant_id = validate_strict_tenant_id(tenant_id, allow_none=True)
        except KnowledgeValidationError as exc:
            raise PersistenceValidationError(str(exc)) from exc
        self._qdrant_store = qdrant_store or QdrantKnowledgeStore(
            timeout_seconds=float(
                getattr(self._settings, "KNOWLEDGE_QDRANT_TIMEOUT_SECONDS", 5.0)
            )
        )
        if retrieval_service is not None:
            svc_tenant = getattr(retrieval_service, "tenant_id", None)
            if self._tenant_id is not None and svc_tenant is not None and svc_tenant != self._tenant_id:
                raise PersistenceValidationError(
                    "retrieval_service tenant_id conflicts with ReadOnlyKnowledgeService tenant_id"
                )
            self._retrieval_service = retrieval_service
        else:
            self._retrieval_service = RAGRetrievalService(
                store=self._qdrant_store,
                settings_obj=self._settings,
                enabled=rag_enabled,
                tenant_id=self._tenant_id,
                require_tenant_scope=self._require_tenant_scope,
            )
        self._repository = repository
        self._rag_enabled_override = rag_enabled
        self._probe_embedding_status = bool(probe_embedding_status)
        self._in_memory_docs: Dict[str, KnowledgeDocumentReadDTO] = {}

    @property
    def tenant_id(self) -> Optional[str]:
        return self._tenant_id

    def _resolve_scoped_tenant(self, tenant_id: Optional[str]) -> Optional[str]:
        arg_tenant: Optional[str] = None
        if tenant_id is not None:
            try:
                arg_tenant = validate_strict_tenant_id(tenant_id, allow_none=False)
            except KnowledgeValidationError as exc:
                raise PersistenceValidationError(str(exc)) from exc
        if self._tenant_id is not None and arg_tenant is not None and arg_tenant != self._tenant_id:
            raise PersistenceValidationError(
                "Requested tenant_id conflicts with ReadOnlyKnowledgeService tenant boundary"
            )
        return arg_tenant if arg_tenant is not None else self._tenant_id

    @property
    def rag_enabled(self) -> bool:
        if self._rag_enabled_override is not None:
            return bool(self._rag_enabled_override)
        return bool(getattr(self._settings, "KNOWLEDGE_RAG_ENABLED", False))

    def register_read_only_document(
        self,
        record: KnowledgeDocumentPersistenceRecord,
        *,
        chunks: Sequence[KnowledgeChunkReconciliationRecord] = (),
        source_name: Optional[str] = None,
        provenance: Optional[str] = None,
    ) -> KnowledgeDocumentReadDTO:
        """Register an in-memory validated document snapshot for read-only inspection."""
        dto = self._to_read_dto(
            record,
            chunks=list(chunks),
            source_name=source_name,
            provenance=provenance,
        )
        self._in_memory_docs[dto.document_id] = dto
        return dto

    def _to_read_dto(
        self,
        record: KnowledgeDocumentPersistenceRecord,
        *,
        chunks: Optional[List[KnowledgeChunkReconciliationRecord]] = None,
        source_name: Optional[str] = None,
        provenance: Optional[str] = None,
    ) -> KnowledgeDocumentReadDTO:
        eligible, reason = record.evaluate_operational_eligibility()
        return KnowledgeDocumentReadDTO(
            document_id=record.document_id,
            tenant_id=record.tenant_id,
            source_id=record.source_id,
            source_name=source_name,
            external_id=record.external_id,
            title=record.title,
            domain=record.domain,
            source_uri=record.source_uri,
            source_version=record.source_version,
            collection_name=record.collection_name,
            collection_version=record.collection_version,
            content_sha256=record.content_sha256,
            total_chunks=record.total_chunks,
            mitre_tactics=list(record.mitre_tactics),
            mitre_techniques=list(record.mitre_techniques),
            ioc_refs=list(record.ioc_refs),
            tags=list(record.tags),
            summary=record.summary,
            provenance=provenance or f"source:{record.source_id}",
            collected_at=record.collected_at,
            ingested_at=record.ingested_at,
            is_expired=record.is_expired,
            revoked=record.revoked,
            is_untrusted_data=record.is_untrusted_data,
            is_operational_eligible=eligible,
            operational_status_reason=reason,
            chunks=chunks or [],
        )

    @staticmethod
    def _build_ollama_runtime_summary(
        runtime: OllamaRuntimeReport, *, checked_at: Optional[str] = None
    ) -> OllamaRuntimeDiagnosticsSummary:
        error_code: Optional[str] = None
        if runtime.runtime_status != OllamaRuntimeStatusEnum.REACHABLE:
            error_code = runtime.runtime_status.value
        elif runtime.configured_model_available is False and runtime.configured_model:
            error_code = "embedding_model_unavailable"
        return OllamaRuntimeDiagnosticsSummary(
            status=runtime.runtime_status.value,
            reachable=runtime.reachable,
            configured_model=runtime.configured_model or None,
            available_models=list(runtime.available_models)[:32],
            model_present=runtime.configured_model_available,
            checked_at=checked_at,
            error_code=error_code,
            message=runtime.message[:256] if runtime.message else None,
            verified_via_live_probe=bool(runtime.reachable),
        )

    async def get_status_overview(
        self,
        *,
        collection_name: Optional[str] = None,
        probe_live: Optional[bool] = None,
    ) -> KnowledgeCollectionsOverview:
        target_collection = collection_name or self._settings.KNOWLEDGE_QDRANT_COLLECTION
        if not _COLLECTION_NAME_RE.fullmatch(target_collection.strip().lower()):
            raise PersistenceValidationError("Invalid collection_name parameter")

        config = QdrantCollectionConfig(
            collection_name=target_collection.strip().lower(),
            vector_size=self._settings.KNOWLEDGE_EMBEDDING_DIMENSION,
            collection_version=self._settings.KNOWLEDGE_COLLECTION_VERSION,
        )
        should_probe = self._probe_embedding_status if probe_live is None else bool(probe_live)
        provider_cfg = str(
            getattr(self._settings, "KNOWLEDGE_EMBEDDING_PROVIDER", "unconfigured") or "unconfigured"
        ).strip().lower()
        effective_settings = (
            self._settings
            if self._rag_enabled_override is None
            or bool(getattr(self._settings, "KNOWLEDGE_RAG_ENABLED", False)) == self.rag_enabled
            else self._settings.model_copy(update={"KNOWLEDGE_RAG_ENABLED": self.rag_enabled})
        )
        runtime_report: Optional[OllamaRuntimeReport] = None
        if should_probe and self.rag_enabled and provider_cfg != "unconfigured":
            if provider_cfg == "local_ollama":
                runtime_report = await probe_ollama_runtime(settings_obj=effective_settings)
                compat = await verify_embedding_lifecycle(
                    settings_obj=effective_settings,
                    collection_config=config,
                    check_runtime_tags=True,
                    probe_inference=True,
                    # pyrefly: ignore[unexpected-keyword]
                    pre_checked_runtime=runtime_report,
                )
            else:
                compat = await verify_embedding_lifecycle(
                    settings_obj=effective_settings,
                    collection_config=config,
                    check_runtime_tags=False,
                    probe_inference=True,
                )
        else:
            compat = await inspect_embedding_compatibility(
                settings_obj=effective_settings, probe_live=False
            )
        overview = await self._qdrant_store.list_knowledge_collections(
            expected_configs=(config,),
            settings_obj=effective_settings,
            enabled=self.rag_enabled,
        )
        from app.knowledge.contracts import EmbeddingCompatibilityDiagnosticsSummary

        declared_ctx = getattr(compat, "declared_context_window_tokens", None)
        model_ctx = getattr(compat, "model_context_window_tokens", None)
        runtime_ctx = getattr(compat, "runtime_num_ctx_tokens", None)
        configured_ctx = getattr(compat, "configured_num_ctx_tokens", None)
        effective_ctx = getattr(compat, "effective_context_window_tokens", None)
        compat_summary = EmbeddingCompatibilityDiagnosticsSummary(
            status=compat.status.value,
            provider=compat.provider_id or overview.embedding_provider,
            model=compat.model_name or None,
            expected_dimension=compat.qdrant_expected_dimension or compat.configured_dimension,
            actual_dimension=compat.observed_dimension,
            observed_dimension=compat.observed_dimension,
            compatible=(
                True
                if compat.verified_via_live_probe
                and compat.status.value == "compatible"
                else False
                if compat.status.value == "dimension_mismatch"
                else None
            ),
            diagnostic_code=compat.diagnostic_code,
            message=compat.message[:256] if compat.message else None,
            checked_at=getattr(compat, "checked_at", None) or overview.checked_at,
            verified_via_live_probe=compat.verified_via_live_probe,
            declared_context_window_tokens=declared_ctx,
            # pyrefly: ignore[unexpected-keyword]
            model_context_window_tokens=model_ctx if model_ctx is not None else declared_ctx,
            runtime_num_ctx_tokens=runtime_ctx,
            configured_num_ctx_tokens=configured_ctx,
            # pyrefly: ignore[unexpected-keyword]
            effective_context_window_tokens=effective_ctx,
        )
        overview_updates: Dict[str, Any] = {
            "embedding_model": compat.model_name or None,
            "embedding_status": compat.status.value,
            "embedding_diagnostic_code": compat.diagnostic_code,
            "embedding_dimension": compat.configured_dimension,
            "verified_via_live_probe": compat.verified_via_live_probe,
            "embedding_compatibility": compat_summary,
        }
        if runtime_report is not None:
            overview_updates["ollama_runtime"] = self._build_ollama_runtime_summary(
                runtime_report, checked_at=overview.checked_at
            )
        if compat.provider_id and not overview.embedding_provider:
            overview_updates["embedding_provider"] = compat.provider_id
        return overview.model_copy(update=overview_updates)

    async def list_documents(
        self,
        *,
        domain: Optional[KnowledgeDomainEnum] = None,
        domains: Optional[Sequence[KnowledgeDomainEnum]] = None,
        source_id: Optional[str] = None,
        tenant_id: Optional[str] = None,
        mitre_technique: Optional[str] = None,
        mitre_tactic: Optional[str] = None,
        ioc_ref: Optional[str] = None,
        search: Optional[str] = None,
        exclude_expired: bool = False,
        exclude_revoked: bool = False,
        exclude_untrusted: bool = False,
        sort_by: str = "collected_at",
        sort_order: SortOrderEnum = SortOrderEnum.DESC,
        limit: int = DEFAULT_QUERY_LIMIT,
        offset: int = DEFAULT_QUERY_OFFSET,
        require_tenant_scope: Optional[bool] = None,
        allow_unscoped_global: bool = False,
    ) -> KnowledgeDocumentListResponse:
        if not self.rag_enabled:
            raise PersistenceUnavailableError(
                "Knowledge documents endpoint is disabled (KNOWLEDGE_RAG_ENABLED=false)"
            )
        if sort_by not in ALLOWED_KNOWLEDGE_DOC_SORT_FIELDS:
            raise PersistenceValidationError(f"Unsupported sort_by field: {sort_by}")

        req_domains = _resolve_requested_domains(domain, domains)
        norm_tenant = self._resolve_scoped_tenant(tenant_id)
        enforce_scope = (
            self._require_tenant_scope
            if require_tenant_scope is None
            else bool(require_tenant_scope)
        )
        if norm_tenant is None:
            if enforce_scope and not allow_unscoped_global:
                raise PersistenceValidationError(
                    "Tenant isolation scope is required for strict knowledge document listing"
                )
            logger.warning(
                "ReadOnlyKnowledgeService.list_documents executing unscoped global query "
                "(require_tenant_scope=%s, allow_unscoped_global=%s)",
                enforce_scope,
                allow_unscoped_global,
            )
        bounded_limit = max(1, min(int(limit), MAX_QUERY_LIMIT))
        bounded_offset = max(0, min(int(offset), MAX_QUERY_OFFSET))

        norm_src = source_id.strip().lower() if source_id else None
        norm_tech = normalize_mitre_technique_id(mitre_technique) if mitre_technique else None
        norm_tac = normalize_mitre_tactic_id(mitre_tactic) if mitre_tactic else None
        norm_ioc: Optional[str] = None
        if ioc_ref is not None:
            if has_unsafe_control_chars(ioc_ref):
                raise PersistenceValidationError("ioc_ref contains disallowed control characters")
            cleaned_ioc = ioc_ref.strip()
            if cleaned_ioc:
                if len(cleaned_ioc) > 256:
                    raise PersistenceValidationError("ioc_ref must not exceed 256 characters")
                norm_ioc = cleaned_ioc.lower()

        requested_domains_out = list(req_domains) if req_domains is not None else []
        if self._repository is not None:
            repo_supports_tags = bool(getattr(self._repository, "supports_chunk_tag_filters", False))
            needs_tag_lookup = bool(norm_tech or norm_tac or norm_ioc)
            qdrant_tags_by_doc: Dict[str, Dict[str, List[str]]] = {}
            qdrant_doc_tenants: Dict[str, Optional[str]] = {}
            scroll_diag: Any = None
            composed_doc_ids: Optional[List[str]] = None

            if needs_tag_lookup and not repo_supports_tags:
                col_cfg = QdrantCollectionConfig(
                    collection_name=str(getattr(self._settings, "KNOWLEDGE_QDRANT_COLLECTION", "autosoc_knowledge_v1")),
                    vector_size=int(getattr(self._settings, "KNOWLEDGE_EMBEDDING_DIMENSION", 384)),
                    collection_version=str(getattr(self._settings, "KNOWLEDGE_COLLECTION_VERSION", "1.0.0")),
                )
                rag_filter = RAGMetadataFilter(
                    domains=list(req_domains) if req_domains is not None else None,
                    source_id=norm_src,
                    tenant_id=norm_tenant,
                    mitre_technique=norm_tech,
                    mitre_tactic=norm_tac,
                    ioc_ref=cleaned_ioc if norm_ioc else None,
                    exclude_expired=exclude_expired,
                    exclude_revoked=exclude_revoked,
                    exclude_untrusted=exclude_untrusted,
                )
                if hasattr(self._qdrant_store, "scroll_document_metadata_by_filters"):
                    scroll_res = await self._qdrant_store.scroll_document_metadata_by_filters(
                        col_cfg, filters=rag_filter
                    )
                    qdrant_tags_by_doc = scroll_res.docs_tags
                    qdrant_doc_tenants = scroll_res.doc_tenants
                    scroll_diag = scroll_res.diagnostics
                else:
                    qdrant_tags_by_doc = await self._qdrant_store.query_document_metadata_by_filters(
                        col_cfg, filters=rag_filter
                    )
                if norm_tenant is not None:
                    for q_doc_id, q_tenant in qdrant_doc_tenants.items():
                        if q_tenant != norm_tenant:
                            raise PersistenceValidationError(
                                f"Qdrant composed result for document '{q_doc_id}' violated tenant isolation"
                            )
                composed_doc_ids = list(qdrant_tags_by_doc.keys())
                if not composed_doc_ids:
                    return KnowledgeDocumentListResponse(
                        items=[],
                        count=0,
                        total=0,
                        limit=bounded_limit,
                        offset=bounded_offset,
                        has_more=False,
                        truncated=bool(scroll_diag.truncated) if scroll_diag else False,
                        diagnostic_code=(
                            scroll_diag.diagnostic_code
                            if (scroll_diag and scroll_diag.truncated)
                            else None
                        ),
                        diagnostic_message=(
                            scroll_diag.truncation_reason
                            if (scroll_diag and scroll_diag.truncated)
                            else None
                        ),
                        requested_domains=requested_domains_out,
                        domain_counts={},
                    )

            repo_kwargs: Dict[str, Any] = {
                "domain": req_domains[0] if (req_domains is not None and len(req_domains) == 1) else None,
                "source_id": source_id,
                "mitre_technique": norm_tech,
                "mitre_tactic": norm_tac,
                "ioc_ref": norm_ioc,
                "document_ids": composed_doc_ids,
                "search": search,
                "exclude_expired": exclude_expired,
                "exclude_revoked": exclude_revoked,
                "exclude_untrusted": exclude_untrusted,
                "sort_by": sort_by,
                "sort_order": sort_order,
                "limit": bounded_limit,
                "offset": bounded_offset,
            }
            if req_domains is not None and len(req_domains) > 1:
                repo_kwargs["domains"] = req_domains
            if norm_tenant is not None:
                repo_kwargs["tenant_id"] = norm_tenant
            records, total = await self._repository.list_documents(**repo_kwargs)
            dtos: List[KnowledgeDocumentReadDTO] = []
            domain_counts: Dict[str, int] = {}
            for rec in records:
                if norm_tenant is not None and rec.tenant_id != norm_tenant:
                    raise PersistenceValidationError(
                        f"Repository returned document '{rec.document_id}' outside tenant boundary"
                    )
                if rec.document_id in qdrant_doc_tenants:
                    q_tenant = qdrant_doc_tenants[rec.document_id]
                    if q_tenant is not None and q_tenant != rec.tenant_id:
                        raise PersistenceValidationError(
                            f"Tenant mismatch between Postgres and Qdrant for document '{rec.document_id}'"
                        )
                    if norm_tenant is not None and q_tenant is None:
                        raise PersistenceValidationError(
                            f"Qdrant payload missing tenant_id for scoped document '{rec.document_id}'"
                        )
                dto = self._to_read_dto(rec)
                q_tags = qdrant_tags_by_doc.get(rec.document_id)
                if q_tags:
                    dto = dto.model_copy(
                        update={
                            "mitre_tactics": dto.mitre_tactics or list(q_tags["mitre_tactics"]),
                            "mitre_techniques": dto.mitre_techniques or list(q_tags["mitre_techniques"]),
                            "ioc_refs": dto.ioc_refs or list(q_tags["ioc_refs"]),
                            "tags": dto.tags or list(q_tags["tags"]),
                        }
                    )
                domain_counts[dto.domain.value] = domain_counts.get(dto.domain.value, 0) + 1
                dtos.append(dto)
            return KnowledgeDocumentListResponse(
                items=dtos,
                count=len(dtos),
                total=total,
                limit=bounded_limit,
                offset=bounded_offset,
                has_more=(bounded_offset + len(dtos)) < total,
                truncated=bool(scroll_diag.truncated) if scroll_diag else False,
                diagnostic_code=(
                    scroll_diag.diagnostic_code
                    if (scroll_diag and scroll_diag.truncated)
                    else None
                ),
                diagnostic_message=(
                    scroll_diag.truncation_reason
                    if (scroll_diag and scroll_diag.truncated)
                    else None
                ),
                requested_domains=requested_domains_out,
                domain_counts=domain_counts,
            )

        norm_search = search.strip().lower()[:MAX_SEARCH_LENGTH] if search else None
        allowed_domains = set(req_domains) if req_domains is not None else None

        filtered: List[KnowledgeDocumentReadDTO] = []
        for doc in self._in_memory_docs.values():
            if norm_tenant is not None and doc.tenant_id != norm_tenant:
                continue
            if allowed_domains is not None and doc.domain not in allowed_domains:
                continue
            if norm_src is not None and doc.source_id != norm_src:
                continue
            if norm_tech is not None and norm_tech not in doc.mitre_techniques:
                continue
            if norm_tac is not None and norm_tac not in doc.mitre_tactics:
                continue
            if norm_ioc is not None and norm_ioc not in [i.lower() for i in doc.ioc_refs]:
                continue
            if exclude_expired and doc.is_expired is not False:
                continue
            if exclude_revoked and doc.revoked is not False:
                continue
            if exclude_untrusted and doc.is_untrusted_data is not False:
                continue
            if norm_search and (
                norm_search not in doc.title.lower()
                and norm_search not in (doc.external_id or "").lower()
                and norm_search not in (doc.summary or "").lower()
            ):
                continue
            filtered.append(doc)

        _sort_knowledge_docs(filtered, sort_by=sort_by, sort_order=sort_order)

        total = len(filtered)
        page = filtered[bounded_offset : bounded_offset + bounded_limit]
        domain_counts_mem: Dict[str, int] = {}
        for doc in page:
            domain_counts_mem[doc.domain.value] = domain_counts_mem.get(doc.domain.value, 0) + 1
        return KnowledgeDocumentListResponse(
            items=page,
            count=len(page),
            total=total,
            limit=bounded_limit,
            offset=bounded_offset,
            has_more=(bounded_offset + len(page)) < total,
            requested_domains=requested_domains_out,
            domain_counts=domain_counts_mem,
        )

    async def get_document_detail(
        self,
        document_id: str,
        *,
        tenant_id: Optional[str] = None,
        require_tenant_scope: Optional[bool] = None,
        allow_unscoped_global: bool = False,
    ) -> Optional[KnowledgeDocumentReadDTO]:
        if not self.rag_enabled:
            raise PersistenceUnavailableError(
                "Knowledge document detail is disabled (KNOWLEDGE_RAG_ENABLED=false)"
            )
        norm_tenant = self._resolve_scoped_tenant(tenant_id)
        enforce_scope = (
            self._require_tenant_scope
            if require_tenant_scope is None
            else bool(require_tenant_scope)
        )
        if norm_tenant is None:
            if enforce_scope and not allow_unscoped_global:
                raise PersistenceValidationError(
                    "Tenant isolation scope is required for strict knowledge document detail"
                )
            logger.warning(
                "ReadOnlyKnowledgeService.get_document_detail executing unscoped global lookup "
                "(require_tenant_scope=%s, allow_unscoped_global=%s)",
                enforce_scope,
                allow_unscoped_global,
            )
        doc_uuid = _validate_uuid_or_safe_id(document_id, field_name="document_id", require_uuid=True)
        if self._repository is not None:
            if norm_tenant is not None:
                res = await self._repository.get_document_with_chunks(doc_uuid, tenant_id=norm_tenant)
            else:
                res = await self._repository.get_document_with_chunks(doc_uuid)
            if res is None:
                return None
            doc_rec, chunk_recs = res
            if norm_tenant is not None and doc_rec.tenant_id != norm_tenant:
                return None
            return self._to_read_dto(doc_rec, chunks=chunk_recs)
        dto = self._in_memory_docs.get(doc_uuid)
        if dto is None:
            return None
        if norm_tenant is not None and dto.tenant_id != norm_tenant:
            return None
        return dto

    async def retrieve_chunks(
        self,
        request: RAGQueryRequest,
        *,
        tenant_id: Optional[str] = None,
        require_tenant_scope: Optional[bool] = None,
        allow_unscoped_global: bool = False,
    ) -> RAGRetrievalResult:
        if not self.rag_enabled:
            raise PersistenceUnavailableError(
                "Knowledge RAG retrieval is disabled (KNOWLEDGE_RAG_ENABLED=false)"
            )
        norm_tenant = self._resolve_scoped_tenant(tenant_id)
        enforce_scope = (
            self._require_tenant_scope
            if require_tenant_scope is None
            else bool(require_tenant_scope)
        )
        retrieve_sig = inspect.signature(self._retrieval_service.retrieve)
        kwargs: Dict[str, Any] = {}
        if norm_tenant is not None:
            kwargs["tenant_id"] = norm_tenant
        if "require_tenant_scope" in retrieve_sig.parameters:
            kwargs["require_tenant_scope"] = enforce_scope
        if allow_unscoped_global and "allow_unscoped_global" in retrieve_sig.parameters:
            kwargs["allow_unscoped_global"] = allow_unscoped_global
        return await self._retrieval_service.retrieve(request, **kwargs)


__all__ = [
    "ALLOWED_KNOWLEDGE_DOC_SORT_FIELDS",
    "ALLOWED_QDRANT_SYNC_STATUSES",
    "ApprovalGatedKnowledgePersistenceService",
    "InMemoryKnowledgePersistenceRepository",
    "KnowledgeBatchPersistResult",
    "KnowledgeChunkReconciliationRecord",
    "KnowledgeDocumentListResponse",
    "KnowledgeDocumentPersistenceRecord",
    "KnowledgeDocumentReadDTO",
    "KnowledgePersistenceRepositoryProtocol",
    "KnowledgeReconciliationReport",
    "PostgresKnowledgePersistenceRepository",
    "ReadOnlyKnowledgeService",
    "build_knowledge_persistence_records",
    "verify_chunk_qdrant_payload_consistency",
]
