"""
AutoSOC — Phase 3 Week 8 Day 50–51 Frozen Knowledge, Embedding & Qdrant RAG Contracts.

Defines provider-neutral, versionable, untrusted-input-safe Pydantic schemas and
explicit error hierarchy for:
  - Knowledge documents & document metadata
  - Deterministic document/chunk identifiers & provenance payloads
  - Embedding adapter protocol, request/response validation & vector dimension checks
  - Qdrant collection configuration & attributed-only RAG retrieval contracts
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
import hashlib
import math
import re
from typing import Any, Dict, FrozenSet, List, Literal, Optional, Protocol, Sequence, Tuple, runtime_checkable
import uuid

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.alerts.dedup_contract import parse_alert_utc_timestamp
from app.core.threat_sanitization import (
    FORBIDDEN_KNOWLEDGE_PAYLOAD_KEYS,
    contains_forbidden_knowledge_keys,
    evaluate_retrieved_chunk_operational_eligibility,
    find_forbidden_knowledge_key,
)
from app.detection.sigma_pipeline import MITRE_TACTIC_TAG_TO_ID
from app.llm.schemas import sanitize_base_url
from app.threat_intelligence.provider_contract import _scrub_secret_text

KNOWLEDGE_CONTRACT_SCHEMA_VERSION = "1.0.0"
DEFAULT_COLLECTION_VERSION = "1.0.0"
DEFAULT_TENANT_ID = "default"
MAX_KNOWLEDGE_DOCUMENT_BYTES_CEILING = 1_048_576
MAX_RAG_QUERY_LENGTH = 1000
MAX_RAG_TOP_K_CEILING = 50

_COLLECTION_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{2,62}$")
_SAFE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._:-]{1,63}$")
_SAFE_DOC_ID_FILTER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$")
_MITRE_TACTIC_RE = re.compile(r"^TA\d{4}$")
_CANONICAL_MITRE_TACTIC_IDS: FrozenSet[str] = frozenset(MITRE_TACTIC_TAG_TO_ID.values())
_ALLOWED_FILTER_IOC_TYPES: FrozenSet[str] = frozenset(
    {"ip", "domain", "url", "file_hash", "cve", "email"}
)
_ALLOWED_FILTER_VERDICTS: FrozenSet[str] = frozenset(
    {"unknown", "benign", "suspicious", "malicious"}
)
_MITRE_TECHNIQUE_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
# Allow \n, \r, \t in document body text while blocking NUL and dangerous control bytes
_UNSAFE_DOC_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\ufeff]")
_UNSAFE_SINGLELINE_CONTROL_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]"
)

class KnowledgeError(Exception):
    """Base error for Phase 3 Knowledge Storage, Embedding, Ingestion, and RAG retrieval."""


class KnowledgeValidationError(KnowledgeError, ValueError):
    """Raised when untrusted knowledge input, metadata, or query parameters fail validation."""


class KnowledgeCollectionMismatchError(KnowledgeError):
    """Raised when an existing Qdrant collection has incompatible vector size or distance."""


class KnowledgeStorageUnavailableError(KnowledgeError):
    """Raised when the vector database service is unreachable or uninitialized."""


class KnowledgeStorageTimeoutError(KnowledgeError):
    """Raised when a vector database operation exceeds configured timeout bounds."""


class EmbeddingError(KnowledgeError):
    """Base error raised by embedding adapters or vector validators."""


class EmbeddingConfigurationError(EmbeddingError):
    """Raised when embedding adapter configuration is invalid or disabled."""


def _validate_strict_int(
    value: Any,
    *,
    field_name: str,
    min_value: int,
    max_value: int,
    allow_none: bool = True,
) -> Optional[int]:
    """Validate strict bounded integer values, rejecting booleans, floats, NaN, and Inf."""
    if value is None:
        if allow_none:
            return None
        raise ValueError(f"{field_name} is required and must be an integer")
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{field_name} must be a strict integer between {min_value} and {max_value}")
    if value < min_value or value > max_value:
        raise ValueError(f"{field_name} must be between {min_value} and {max_value}")
    return value


class EmbeddingDimensionMismatchError(EmbeddingError):
    """Raised when returned embeddings do not match the expected vector dimensionality."""

    def __init__(
        self,
        message: str = "",
        *,
        observed_dimension: Optional[int] = None,
        expected_dimension: Optional[int] = None,
    ) -> None:
        super().__init__(message)
        self.observed_dimension = _validate_strict_int(
            observed_dimension,
            field_name="observed_dimension",
            min_value=1,
            max_value=4096,
            allow_none=True,
        )
        self.expected_dimension = _validate_strict_int(
            expected_dimension,
            field_name="expected_dimension",
            min_value=1,
            max_value=4096,
            allow_none=True,
        )


class EmbeddingTimeoutError(EmbeddingError):
    """Raised when an embedding request exceeds configured timeout bounds."""


class EmbeddingUnavailableError(EmbeddingError):
    """Raised when an embedding service is unreachable or returns malformed payloads."""


class EmbeddingModelUnavailableError(EmbeddingUnavailableError):
    """Raised when the configured embedding model is missing or not loaded on the provider."""


class KnowledgeDomainEnum(str, Enum):
    """Supported curated/external security knowledge domains stored in Qdrant."""

    THREAT_PLAYBOOK = "threat_playbook"
    MITRE_ATTACK = "mitre_attack"
    IOC_CONTEXT = "ioc_context"
    INCIDENT_POSTMORTEM = "incident_postmortem"
    DETECTION_GUIDANCE = "detection_guidance"
    VENDOR_ADVISORY = "vendor_advisory"


class EmbeddingDistanceEnum(str, Enum):
    """Qdrant vector distance metrics matching qdrant-client Distance enum."""

    COSINE = "Cosine"
    DOT = "Dot"
    EUCLID = "Euclid"


class KnowledgeIngestStatusEnum(str, Enum):
    """Outcome disposition for a controlled knowledge document ingestion request."""

    INGESTED = "ingested"
    DEDUPLICATED = "deduplicated"
    SKIPPED_DISABLED = "skipped_disabled"
    FAILED = "failed"


class RAGRetrievalStatusEnum(str, Enum):
    """Explicit retrieval outcome without silent swallowing or synthetic conclusions."""

    SUCCESS = "success"
    EMPTY = "empty"
    DISABLED = "disabled"
    UNCONFIGURED = "unconfigured"
    INVALID_QUERY = "invalid_query"
    TIMEOUT = "timeout"
    UNAVAILABLE = "unavailable"
    ERROR = "error"


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def normalize_knowledge_text(text: str) -> str:
    """Normalize line endings and strip leading/trailing whitespace safely."""
    return text.replace("\r\n", "\n").replace("\r", "\n").strip()


def compute_content_sha256(text: str) -> str:
    """Compute SHA-256 hex digest of normalized UTF-8 knowledge text."""
    return hashlib.sha256(normalize_knowledge_text(text).encode("utf-8")).hexdigest()


def compute_deterministic_document_id(
    *,
    source_id: str,
    external_id: Optional[str],
    content_sha256: str,
    tenant_id: str = DEFAULT_TENANT_ID,
) -> str:
    """
    Derive a stable deterministic UUID v5 identifier for a KnowledgeDocument.
    Uses `(tenant_id, source_id, external_id)` when `external_id` is supplied, or
    falls back cleanly to `content_sha256`.
    """
    key_anchor = (external_id or "").strip() or content_sha256.strip().lower()
    canonical_seed = f"autosoc:knowledge:doc:{tenant_id.strip().lower()}:{source_id.strip().lower()}:{key_anchor}"
    return str(uuid.uuid5(uuid.NAMESPACE_URL, canonical_seed))


def compute_deterministic_chunk_id(
    *,
    document_id: str,
    chunk_index: int,
    chunk_sha256: str,
) -> str:
    """
    Derive a stable deterministic UUID v5 string valid natively as a Qdrant point ID.
    """
    canonical_seed = f"autosoc:knowledge:chunk:{document_id}:{int(chunk_index)}:{chunk_sha256.strip().lower()}"
    return str(uuid.uuid5(uuid.NAMESPACE_URL, canonical_seed))


def _sanitize_single_line(value: Any, *, field_name: str, max_length: int) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string")
    if _UNSAFE_SINGLELINE_CONTROL_RE.search(value):
        raise ValueError(f"{field_name} must not contain unsafe control characters")
    from app.core.threat_sanitization import sanitize_embedding_text

    cleaned = sanitize_embedding_text(value, preserve_multiline=False)
    if not cleaned:
        raise ValueError(f"{field_name} must not be blank")
    return cleaned[:max_length].rstrip()


def _sanitize_identifier_list(
    raw_items: List[str], *, pattern: re.Pattern[str], field_name: str, max_items: int
) -> List[str]:
    out: List[str] = []
    for raw in raw_items[:max_items]:
        tok = str(raw or "").strip().upper()
        if not pattern.fullmatch(tok):
            raise ValueError(f"Invalid {field_name} entry: {raw!r}")
        if tok not in out:
            out.append(tok)
    return out


class KnowledgeDocumentMetadata(BaseModel):
    """Structured provenance and classification metadata for a security knowledge document."""

    model_config = ConfigDict(extra="forbid")

    source_id: str = Field(min_length=2, max_length=64)
    external_id: Optional[str] = Field(default=None, max_length=128)
    title: str = Field(min_length=1, max_length=256)
    domain: KnowledgeDomainEnum
    source_uri: Optional[str] = Field(default=None, max_length=512)
    tenant_id: str = Field(default=DEFAULT_TENANT_ID, min_length=2, max_length=64)
    mitre_tactics: List[str] = Field(default_factory=list, max_length=16)
    mitre_techniques: List[str] = Field(default_factory=list, max_length=32)
    ioc_refs: List[str] = Field(default_factory=list, max_length=64)
    tags: List[str] = Field(default_factory=list, max_length=32)
    collected_at: str = Field(default_factory=_utc_now_iso, min_length=10, max_length=64)
    source_version: Optional[str] = Field(default=None, max_length=32)
    is_expired: Optional[bool] = False
    revoked: Optional[bool] = False
    is_untrusted_data: Optional[bool] = True
    ioc_type: Optional[str] = Field(default=None, max_length=32)
    verdict: Optional[str] = Field(default=None, max_length=32)
    schema_version: str = Field(default=KNOWLEDGE_CONTRACT_SCHEMA_VERSION, max_length=16)

    @field_validator("tenant_id", mode="before")
    @classmethod
    def _validate_chunk_tenant_id(cls, value: Any) -> Optional[str]:
        return validate_strict_tenant_id(value, allow_none=True)

    @field_validator("is_expired", "revoked", "is_untrusted_data", mode="before")
    @classmethod
    def _validate_optional_strict_bool(cls, value: Any) -> Optional[bool]:
        if value is None:
            return None
        if not isinstance(value, bool):
            raise ValueError("Lifecycle and trust flags must be explicit booleans or None")
        return value

    @field_validator("source_id", "tenant_id")
    @classmethod
    def _validate_safe_id(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not _SAFE_ID_RE.fullmatch(cleaned):
            raise ValueError("Identifier must match ^[a-z0-9][a-z0-9._:-]{1,63}$")
        return cleaned

    @field_validator("external_id")
    @classmethod
    def _validate_external_id(cls, value: Optional[str]) -> Optional[str]:
        if value is None or not value.strip():
            return None
        return _sanitize_single_line(value, field_name="external_id", max_length=128)

    @field_validator("title")
    @classmethod
    def _validate_title(cls, value: str) -> str:
        return _sanitize_single_line(value, field_name="title", max_length=256)

    @field_validator("source_uri")
    @classmethod
    def _validate_source_uri(cls, value: Optional[str]) -> Optional[str]:
        if value is None or not value.strip():
            return None
        raw = value.strip()
        if _UNSAFE_SINGLELINE_CONTROL_RE.search(raw):
            raise ValueError("source_uri must not contain control characters")
        if raw.lower().startswith("curated://"):
            cleaned = _scrub_secret_text(raw)
            if any(ch.isspace() for ch in cleaned):
                raise ValueError("source_uri must not contain whitespace")
            return cleaned[:512]
        sanitized = sanitize_base_url(raw)
        if not sanitized:
            raise ValueError("source_uri must be a valid http(s) or curated:// URI")
        return sanitized[:512]

    @field_validator("mitre_tactics")
    @classmethod
    def _validate_tactics(cls, value: List[str]) -> List[str]:
        return _sanitize_identifier_list(
            value, pattern=_MITRE_TACTIC_RE, field_name="mitre_tactics", max_items=16
        )

    @field_validator("mitre_techniques")
    @classmethod
    def _validate_techniques(cls, value: List[str]) -> List[str]:
        return _sanitize_identifier_list(
            value, pattern=_MITRE_TECHNIQUE_RE, field_name="mitre_techniques", max_items=32
        )

    @field_validator("ioc_refs", "tags")
    @classmethod
    def _validate_string_lists(cls, value: List[str]) -> List[str]:
        cleaned: List[str] = []
        for item in value[:64]:
            tok = _sanitize_single_line(item, field_name="metadata_tag", max_length=128)
            if tok not in cleaned:
                cleaned.append(tok)
        return cleaned

    @field_validator("collected_at")
    @classmethod
    def _validate_collected_at(cls, value: str) -> str:
        _, canonical, _ = parse_alert_utc_timestamp(value, field_name="collected_at")
        return canonical


class KnowledgeDocumentInput(BaseModel):
    """Validated untrusted document payload entering the controlled knowledge ingestion boundary."""

    model_config = ConfigDict(extra="forbid")

    metadata: KnowledgeDocumentMetadata
    content: str = Field(min_length=1)
    max_bytes: int = Field(default=262_144, ge=1024, le=MAX_KNOWLEDGE_DOCUMENT_BYTES_CEILING)
    extra_metadata: Dict[str, Any] = Field(default_factory=dict)

    @field_validator("max_bytes", mode="before")
    @classmethod
    def _reject_bool_max_bytes(cls, value: Any) -> Any:
        if isinstance(value, (bool, float)):
            raise ValueError("max_bytes must be an integer")
        return value

    @field_validator("content")
    @classmethod
    def _validate_content(cls, value: str) -> str:
        if not isinstance(value, str):
            raise ValueError("content must be a UTF-8 string")
        if _UNSAFE_DOC_CONTROL_RE.search(value):
            raise ValueError("content must not contain NUL or unsafe binary control bytes")
        normalized = normalize_knowledge_text(value)
        if not normalized:
            raise ValueError("content must not be empty or whitespace-only")
        return _scrub_secret_text_multiline(normalized)

    @model_validator(mode="after")
    def _validate_size_and_extra(self) -> "KnowledgeDocumentInput":
        encoded = self.content.encode("utf-8")
        if len(encoded) > self.max_bytes:
            raise ValueError(
                f"Document content size {len(encoded)} bytes exceeds max_bytes={self.max_bytes}"
            )
        bad_key = find_forbidden_knowledge_key(self.extra_metadata)
        if bad_key is not None:
            raise ValueError(
                f"Forbidden credential or raw telemetry key in extra_metadata: {bad_key!r}"
            )
        return self

    def content_sha256(self) -> str:
        return compute_content_sha256(self.content)

    def document_id(self) -> str:
        return compute_deterministic_document_id(
            source_id=self.metadata.source_id,
            external_id=self.metadata.external_id,
            content_sha256=self.content_sha256(),
            tenant_id=self.metadata.tenant_id,
        )


def _scrub_secret_text_multiline(text: str) -> str:
    """Apply comprehensive secret redaction line-by-line while preserving newlines."""
    from app.core.threat_sanitization import sanitize_embedding_text

    return sanitize_embedding_text(text, preserve_multiline=True)


class KnowledgeChunkMetadata(BaseModel):
    """Typed Qdrant-serializable chunk metadata preserving complete source provenance."""

    model_config = ConfigDict(extra="forbid", protected_namespaces=())

    document_id: str = Field(min_length=32, max_length=64)
    chunk_index: int = Field(ge=0)
    total_chunks: int = Field(ge=1)
    char_start: int = Field(ge=0)
    char_end: int = Field(gt=0)
    chunk_sha256: str = Field(min_length=64, max_length=64)
    content_sha256: str = Field(min_length=64, max_length=64)
    source_id: str = Field(min_length=2, max_length=64)
    external_id: Optional[str] = Field(default=None, max_length=128)
    title: str = Field(min_length=1, max_length=256)
    domain: KnowledgeDomainEnum
    source_uri: Optional[str] = Field(default=None, max_length=512)
    tenant_id: str = Field(default=DEFAULT_TENANT_ID, min_length=2, max_length=64)
    mitre_tactics: List[str] = Field(default_factory=list, max_length=16)
    mitre_techniques: List[str] = Field(default_factory=list, max_length=32)
    ioc_refs: List[str] = Field(default_factory=list, max_length=64)
    tags: List[str] = Field(default_factory=list, max_length=32)
    collected_at: str = Field(min_length=10, max_length=64)
    source_version: Optional[str] = Field(default=None, max_length=32)
    is_expired: Optional[bool] = False
    revoked: Optional[bool] = False
    is_untrusted_data: Optional[bool] = True
    ioc_type: Optional[str] = Field(default=None, max_length=32)
    verdict: Optional[str] = Field(default=None, max_length=32)
    collection_version: str = Field(default=DEFAULT_COLLECTION_VERSION, max_length=32)
    schema_version: str = Field(default=KNOWLEDGE_CONTRACT_SCHEMA_VERSION, max_length=16)
    configured_chunk_size_chars: Optional[int] = Field(default=None, ge=100, le=4000)
    configured_chunk_overlap_chars: Optional[int] = Field(default=None, ge=0, le=1000)
    measured_token_count: Optional[int] = Field(default=None, ge=0, le=1_000_000)
    model_context_window_tokens: Optional[int] = Field(default=None, ge=1, le=1_000_000)
    runtime_num_ctx_tokens: Optional[int] = Field(default=None, ge=1, le=1_000_000)

    @field_validator("tenant_id", mode="before")
    @classmethod
    def _validate_chunk_tenant_id(cls, value: Any) -> Optional[str]:
        return validate_strict_tenant_id(value, allow_none=True)

    @field_validator(
        "configured_chunk_size_chars",
        "configured_chunk_overlap_chars",
        "measured_token_count",
        "model_context_window_tokens",
        "runtime_num_ctx_tokens",
        mode="before",
    )
    @classmethod
    def _validate_chunk_context_ints(cls, value: Any, info: Any) -> Optional[int]:
        bounds = {
            "configured_chunk_size_chars": (100, 4000),
            "configured_chunk_overlap_chars": (0, 1000),
            "measured_token_count": (0, 1_000_000),
            "model_context_window_tokens": (1, 1_000_000),
            "runtime_num_ctx_tokens": (1, 1_000_000),
        }
        lo, hi = bounds[info.field_name]
        return _validate_strict_int(value, field_name=info.field_name, min_value=lo, max_value=hi, allow_none=True)

    @field_validator("is_expired", "revoked", "is_untrusted_data", mode="before")
    @classmethod
    def _validate_optional_strict_bool(cls, value: Any) -> Optional[bool]:
        if value is None:
            return None
        if not isinstance(value, bool):
            raise ValueError("Lifecycle and trust flags must be explicit booleans or None")
        return value

    @field_validator("chunk_sha256", "content_sha256")
    @classmethod
    def _validate_hashes(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not _SHA256_HEX_RE.fullmatch(cleaned):
            raise ValueError("Hash must be a 64-character lowercase SHA-256 hex digest")
        return cleaned

    @model_validator(mode="after")
    def _check_span(self) -> "KnowledgeChunkMetadata":
        if self.char_end <= self.char_start:
            raise ValueError("char_end must be strictly greater than char_start")
        if self.chunk_index >= self.total_chunks:
            raise ValueError("chunk_index must be strictly less than total_chunks")
        return self


class KnowledgeChunk(BaseModel):
    """Deterministic document chunk with UUID v5 ID and bounded Qdrant payload."""

    model_config = ConfigDict(extra="forbid")

    chunk_id: str = Field(min_length=36, max_length=36)
    text: str = Field(min_length=1, max_length=8000)
    metadata: KnowledgeChunkMetadata

    def to_qdrant_payload(self) -> Dict[str, Any]:
        """Serialize strictly allowlisted provenance metadata + chunk text for Qdrant storage."""
        payload = self.metadata.model_dump(mode="json")
        for opt_key in (
            "configured_chunk_size_chars",
            "configured_chunk_overlap_chars",
            "measured_token_count",
            "model_context_window_tokens",
            "runtime_num_ctx_tokens",
        ):
            if payload.get(opt_key) is None:
                payload.pop(opt_key, None)
        payload["chunk_id"] = self.chunk_id
        payload["text"] = self.text
        return payload


class EmbeddingRequest(BaseModel):
    """Bounded batch request sent to an `EmbeddingAdapterProtocol` implementation."""

    model_config = ConfigDict(extra="forbid")

    texts: List[str] = Field(min_length=1, max_length=128)
    expected_dimension: Optional[int] = Field(default=None, ge=1, le=4096)
    timeout_seconds: Optional[float] = Field(default=None, gt=0.0, le=120.0)

    @field_validator("texts")
    @classmethod
    def _validate_texts(cls, value: List[str]) -> List[str]:
        from app.core.threat_sanitization import sanitize_embedding_text

        cleaned: List[str] = []
        for idx, item in enumerate(value):
            if not isinstance(item, str) or not item.strip():
                raise ValueError(f"texts[{idx}] must be a non-empty string")
            if _UNSAFE_DOC_CONTROL_RE.search(item):
                raise ValueError(f"texts[{idx}] contains unsafe control bytes")
            sanitized = sanitize_embedding_text(item, preserve_multiline=True)
            if not sanitized.strip():
                raise ValueError(f"texts[{idx}] must be a non-empty string")
            cleaned.append(sanitized)
        return cleaned


class EmbeddingResponse(BaseModel):
    """Validated embedding adapter response enforcing explicit dimension & finite vectors."""

    model_config = ConfigDict(extra="forbid", protected_namespaces=())

    provider_id: str = Field(min_length=1, max_length=64)
    model_name: str = Field(min_length=1, max_length=128)
    vector_size: int = Field(ge=1, le=4096)
    vectors: List[List[float]] = Field(min_length=1, max_length=128)
    is_deterministic_fixture: bool = False
    duration_ms: float = Field(default=0.0, ge=0.0)
    token_counts: Optional[List[Optional[int]]] = None
    aggregate_token_count: Optional[int] = Field(default=None, ge=0, le=1_000_000)
    token_telemetry_scope: Literal["per_chunk", "aggregate_batch", "unavailable"] = "unavailable"
    context_window_tokens: Optional[int] = Field(default=None, ge=1, le=1_000_000)
    runtime_num_ctx_tokens: Optional[int] = Field(default=None, ge=1, le=1_000_000)

    @field_validator("context_window_tokens", "runtime_num_ctx_tokens", mode="before")
    @classmethod
    def _validate_context_window(cls, value: Any, info: Any) -> Optional[int]:
        return _validate_strict_int(
            value,
            field_name=info.field_name,
            min_value=1,
            max_value=1_000_000,
            allow_none=True,
        )

    @field_validator("aggregate_token_count", mode="before")
    @classmethod
    def _validate_aggregate_token_count(cls, value: Any) -> Optional[int]:
        return _validate_strict_int(
            value,
            field_name="aggregate_token_count",
            min_value=0,
            max_value=1_000_000,
            allow_none=True,
        )

    @model_validator(mode="after")
    def _validate_vectors(self) -> "EmbeddingResponse":
        for idx, vec in enumerate(self.vectors):
            if len(vec) != self.vector_size:
                raise ValueError(
                    f"vectors[{idx}] dimension mismatch: expected {self.vector_size}, got {len(vec)}"
                )
            for j, val in enumerate(vec):
                if isinstance(val, bool) or not isinstance(val, (int, float)):
                    raise ValueError(f"vectors[{idx}][{j}] must be a finite float")
                if math.isnan(float(val)) or math.isinf(float(val)):
                    raise ValueError(f"vectors[{idx}][{j}] must be finite")
        if self.token_counts is not None:
            if len(self.token_counts) != len(self.vectors):
                raise ValueError("token_counts length must match vectors length")
            for idx, count in enumerate(self.token_counts):
                _validate_strict_int(
                    count,
                    field_name=f"token_counts[{idx}]",
                    min_value=0,
                    max_value=1_000_000,
                    allow_none=True,
                )
        return self


@runtime_checkable
class EmbeddingAdapterProtocol(Protocol):
    """Provider-neutral async interface for dense text embedding generation."""

    @property
    def provider_id(self) -> str:
        ...

    @property
    def model_name(self) -> str:
        ...

    @property
    def vector_size(self) -> int:
        ...

    @property
    def is_deterministic_fixture(self) -> bool:
        ...

    @property
    def max_batch_size(self) -> int:
        ...

    async def embed_texts(
        self,
        texts: Sequence[str],
        *,
        timeout_seconds: Optional[float] = None,
    ) -> EmbeddingResponse:
        ...


class QdrantCollectionConfig(BaseModel):
    """Authoritative Qdrant collection configuration matching verified vector dimensions."""

    model_config = ConfigDict(extra="forbid")

    collection_name: str = Field(default="autosoc_knowledge_v1", min_length=3, max_length=63)
    vector_size: int = Field(ge=1, le=4096)
    distance: EmbeddingDistanceEnum = EmbeddingDistanceEnum.COSINE
    collection_version: str = Field(default=DEFAULT_COLLECTION_VERSION, max_length=32)
    on_disk_payload: bool = True
    tenant_isolation_field: str = Field(default="tenant_id", min_length=1, max_length=64)

    @field_validator("vector_size", mode="before")
    @classmethod
    def _reject_bool_vector_size(cls, value: Any) -> Any:
        if isinstance(value, (bool, float)):
            raise ValueError("vector_size must be an integer")
        return value

    @field_validator("collection_name")
    @classmethod
    def _validate_collection_name(cls, value: str) -> str:
        cleaned = value.strip()
        if not _COLLECTION_NAME_RE.fullmatch(cleaned):
            raise ValueError(
                "collection_name must match ^[a-z][a-z0-9_]{2,62}$"
            )
        return cleaned


class KnowledgeCollectionStatus(BaseModel):
    """Sanitized status snapshot for a Qdrant knowledge collection."""

    model_config = ConfigDict(extra="forbid")

    collection_name: str
    exists: bool
    created: bool = False
    vector_size: int
    distance: EmbeddingDistanceEnum
    points_count: Optional[int] = Field(default=None, ge=0)
    collection_version: str = DEFAULT_COLLECTION_VERSION
    checked_at: str = Field(default_factory=_utc_now_iso)


class KnowledgeIngestResult(BaseModel):
    """Controlled ingestion boundary summary for a submitted knowledge document."""

    model_config = ConfigDict(extra="forbid", protected_namespaces=())

    status: KnowledgeIngestStatusEnum
    document_id: Optional[str] = None
    content_sha256: Optional[str] = None
    collection_name: Optional[str] = None
    chunk_count: int = Field(default=0, ge=0)
    chunks_upserted: int = Field(default=0, ge=0)
    deduplicated: bool = False
    embedding_provider: Optional[str] = None
    embedding_model: Optional[str] = None
    token_telemetry_scope: Literal["per_chunk", "aggregate_batch", "mixed", "unavailable"] = "unavailable"
    measured_single_chunk_tokens: Optional[int] = Field(default=None, ge=0, le=1_000_000)
    aggregate_batch_tokens: Optional[int] = Field(default=None, ge=0, le=1_000_000)
    warnings: List[str] = Field(default_factory=list)
    error_message: Optional[str] = Field(default=None, max_length=256)
    duration_ms: float = Field(default=0.0, ge=0.0)


def validate_strict_tenant_id(value: Any, *, allow_none: bool = True) -> Optional[str]:
    """Validate and normalize a strict tenant_id identifier without silent 'default' coercion."""
    if value is None:
        if allow_none:
            return None
        raise KnowledgeValidationError("tenant_id is required and cannot be None")
    if not isinstance(value, str):
        raise KnowledgeValidationError("tenant_id must be a string")
    if _UNSAFE_SINGLELINE_CONTROL_RE.search(value):
        raise KnowledgeValidationError("tenant_id contains unsafe control characters")
    cleaned = value.strip().lower()
    if not cleaned:
        raise KnowledgeValidationError("tenant_id cannot be empty or whitespace")
    if ".." in cleaned:
        raise KnowledgeValidationError("tenant_id must not contain consecutive dots ('..')")
    if not _SAFE_ID_RE.fullmatch(cleaned):
        raise KnowledgeValidationError("tenant_id must match ^[a-z0-9][a-z0-9._:-]{1,63}$")
    return cleaned


class RAGMetadataFilter(BaseModel):
    """Typed equality metadata filters passed safely into Qdrant retrieval queries."""

    model_config = ConfigDict(extra="forbid")

    domain: Optional[KnowledgeDomainEnum] = None
    domains: Optional[List[KnowledgeDomainEnum]] = Field(default=None, max_length=6)
    source_id: Optional[str] = Field(default=None, max_length=64)
    tenant_id: Optional[str] = Field(default=None, max_length=64)
    document_id: Optional[str] = Field(default=None, max_length=64)
    mitre_technique: Optional[str] = Field(default=None, max_length=16)
    mitre_tactic: Optional[str] = Field(default=None, max_length=16)
    ioc_ref: Optional[str] = Field(default=None, max_length=256)
    ioc_type: Optional[str] = Field(default=None, max_length=32)
    verdict: Optional[str] = Field(default=None, max_length=32)
    exclude_expired: bool = True
    exclude_revoked: bool = True
    exclude_untrusted: bool = False

    @field_validator("exclude_expired", "exclude_revoked", "exclude_untrusted", mode="before")
    @classmethod
    def _require_strict_bool_filter(cls, value: Any) -> bool:
        if not isinstance(value, bool):
            raise ValueError("Filter boolean flags must be strict booleans")
        return value

    @field_validator("source_id")
    @classmethod
    def _validate_safe_id(cls, value: Optional[str]) -> Optional[str]:
        if value is None or not value.strip():
            return None
        cleaned = value.strip().lower()
        if not _SAFE_ID_RE.fullmatch(cleaned):
            raise ValueError("Filter identifier must match ^[a-z0-9][a-z0-9._:-]{1,63}$")
        return cleaned

    @field_validator("tenant_id")
    @classmethod
    def _validate_tenant_id_filter(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        try:
            return validate_strict_tenant_id(value, allow_none=False)
        except KnowledgeValidationError as exc:
            raise ValueError(str(exc)) from exc

    @field_validator("document_id")
    @classmethod
    def _validate_document_id_filter(cls, value: Optional[str]) -> Optional[str]:
        if value is None or not value.strip():
            return None
        cleaned = _sanitize_single_line(value, field_name="document_id", max_length=64).strip()
        if ".." in cleaned or not _SAFE_DOC_ID_FILTER_RE.fullmatch(cleaned):
            raise ValueError(
                "document_id filter must be a safe identifier without control chars or traversal"
            )
        return cleaned

    @field_validator("mitre_technique")
    @classmethod
    def _validate_tech(cls, value: Optional[str]) -> Optional[str]:
        if value is None or not value.strip():
            return None
        tok = value.strip().upper()
        if not _MITRE_TECHNIQUE_RE.fullmatch(tok):
            raise ValueError("Invalid MITRE technique filter")
        return tok

    @field_validator("mitre_tactic")
    @classmethod
    def _validate_tactic(cls, value: Optional[str]) -> Optional[str]:
        if value is None or not value.strip():
            return None
        tok = value.strip().upper()
        if not _MITRE_TACTIC_RE.fullmatch(tok):
            raise ValueError("Invalid MITRE tactic filter")
        if tok not in _CANONICAL_MITRE_TACTIC_IDS:
            raise ValueError(f"Unknown MITRE ATT&CK tactic filter '{tok}'")
        return tok

    @field_validator("ioc_ref")
    @classmethod
    def _validate_ioc_ref(cls, value: Optional[str]) -> Optional[str]:
        if value is None or not value.strip():
            return None
        return _sanitize_single_line(value, field_name="ioc_ref", max_length=256)

    @field_validator("ioc_type")
    @classmethod
    def _validate_ioc_type_filter(cls, value: Optional[str]) -> Optional[str]:
        if value is None or not value.strip():
            return None
        cleaned = _sanitize_single_line(value, field_name="ioc_type", max_length=32).strip().lower()
        if cleaned not in _ALLOWED_FILTER_IOC_TYPES:
            raise ValueError(
                "ioc_type filter must be one of ip, domain, url, file_hash, cve, or email"
            )
        return cleaned

    @field_validator("domains", mode="before")
    @classmethod
    def _validate_domains(cls, value: Any) -> Optional[List[KnowledgeDomainEnum]]:
        if value is None:
            return None
        if isinstance(value, (str, bytes, dict)) or not isinstance(value, (list, tuple)):
            raise ValueError("domains must be a non-empty list of valid knowledge domains")
        if len(value) == 0:
            raise ValueError("domains must not be empty; omit domains or provide at least one domain")
        if len(value) > len(KnowledgeDomainEnum):
            raise ValueError(
                f"domains cannot contain more than {len(KnowledgeDomainEnum)} items"
            )
        parsed: List[KnowledgeDomainEnum] = []
        seen: set[KnowledgeDomainEnum] = set()
        for raw_item in value:
            if isinstance(raw_item, KnowledgeDomainEnum):
                enum_val = raw_item
            elif isinstance(raw_item, str):
                if _UNSAFE_SINGLELINE_CONTROL_RE.search(raw_item):
                    raise ValueError("domains item contains unsafe control characters")
                cleaned = raw_item.strip().lower()
                if not cleaned:
                    raise ValueError("domains items must not be empty")
                try:
                    enum_val = KnowledgeDomainEnum(cleaned)
                except ValueError as exc:
                    raise ValueError(f"Unsupported knowledge domain '{cleaned}' in domains") from exc
            else:
                raise ValueError("domains items must be valid knowledge domain strings")
            if enum_val in seen:
                raise ValueError(f"Duplicate knowledge domain '{enum_val.value}' in domains")
            seen.add(enum_val)
            parsed.append(enum_val)
        return sorted(parsed, key=lambda d: d.value)

    @model_validator(mode="after")
    def _validate_domain_precedence(self) -> "RAGMetadataFilter":
        if self.domain is not None and self.domains is not None:
            raise ValueError("Specify either 'domain' or 'domains', not both")
        return self

    def effective_domains(self) -> Tuple[KnowledgeDomainEnum, ...]:
        """Return deterministically sorted target domains from either `domains` or `domain`."""
        if self.domains is not None:
            return tuple(sorted(self.domains, key=lambda d: d.value))
        if self.domain is not None:
            return (self.domain,)
        return ()

    @field_validator("verdict")
    @classmethod
    def _validate_verdict_filter(cls, value: Optional[str]) -> Optional[str]:
        if value is None or not value.strip():
            return None
        cleaned = _sanitize_single_line(value, field_name="verdict", max_length=32).strip().lower()
        if cleaned not in _ALLOWED_FILTER_VERDICTS:
            raise ValueError(
                "verdict filter must be one of unknown, benign, suspicious, or malicious"
            )
        return cleaned


class RAGQueryRequest(BaseModel):
    """Bounded semantic retrieval query over the AutoSOC knowledge store."""

    model_config = ConfigDict(extra="forbid")

    query: str = Field(min_length=1, max_length=MAX_RAG_QUERY_LENGTH)
    top_k: int = Field(default=5, ge=1, le=MAX_RAG_TOP_K_CEILING)
    min_score: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    filters: Optional[RAGMetadataFilter] = None
    timeout_seconds: Optional[float] = Field(default=None, gt=0.0, le=60.0)

    @field_validator("top_k", mode="before")
    @classmethod
    def _reject_bool_top_k(cls, value: Any) -> Any:
        if isinstance(value, (bool, float)):
            raise ValueError("top_k must be an integer")
        return value

    @field_validator("min_score", mode="before")
    @classmethod
    def _reject_bad_min_score(cls, value: Any) -> Any:
        if value is None:
            return None
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError("min_score must be numeric in [0.0, 1.0]")
        fval = float(value)
        if math.isnan(fval) or math.isinf(fval):
            raise ValueError("min_score must be finite")
        return fval

    @field_validator("query")
    @classmethod
    def _validate_query(cls, value: str) -> str:
        return _sanitize_single_line(value, field_name="query", max_length=MAX_RAG_QUERY_LENGTH)


class RetrievalChunkContextMetadata(BaseModel):
    """
    Chunk-level context-window and truncation metadata paired with retrieved evidence.
    Distinguishes document chunking, verified embedding context-window truncation,
    retrieval-result truncation, and UI display clipping without estimating tokens
    from character counts.
    """

    model_config = ConfigDict(extra="forbid", protected_namespaces=())

    # Provenance continuity attached cleanly to parent RAGRetrievedChunk
    source_id: str = Field(min_length=1, max_length=64)
    document_id: str = Field(min_length=1, max_length=128)
    chunk_id: str = Field(min_length=1, max_length=128)
    chunk_index: int = Field(ge=0)
    total_chunks: int = Field(ge=1)

    # Document chunking geometry (characters — never converted into estimated tokens)
    configured_chunk_size_chars: Optional[int] = Field(default=None, ge=100, le=4000)
    configured_chunk_overlap_chars: Optional[int] = Field(default=None, ge=0, le=1000)
    actual_chunk_chars: int = Field(ge=0, le=64_000)
    char_start: Optional[int] = Field(default=None, ge=0)
    char_end: Optional[int] = Field(default=None, gt=0)

    # Verified embedding token & context-window telemetry (`None` when unverified)
    measured_token_count: Optional[int] = Field(default=None, ge=0, le=1_000_000)
    token_count_status: Literal["verified", "unavailable"] = "unavailable"
    model_context_window_tokens: Optional[int] = Field(default=None, ge=1, le=1_000_000)
    runtime_num_ctx_tokens: Optional[int] = Field(default=None, ge=1, le=1_000_000)
    context_window_status: Literal["verified", "unavailable"] = "unavailable"

    # Non-conflated splitting / truncation flags
    document_chunked: bool = False
    model_context_truncated: Optional[bool] = None
    tail_outside_embedding_context: Optional[bool] = None
    retrieval_result_truncated: bool = False
    ui_display_truncated: Optional[bool] = None

    # Distinguishes completely verified telemetry from partial or unavailable metadata
    context_metadata_status: Literal["verified", "partial", "unavailable"] = "unavailable"

    @field_validator(
        "chunk_index",
        "total_chunks",
        "configured_chunk_size_chars",
        "configured_chunk_overlap_chars",
        "actual_chunk_chars",
        "char_start",
        "char_end",
        "measured_token_count",
        "model_context_window_tokens",
        "runtime_num_ctx_tokens",
        mode="before",
    )
    @classmethod
    def _validate_strict_context_ints(cls, value: Any, info: Any) -> Optional[int]:
        bounds = {
            "chunk_index": (0, 10_000, False),
            "total_chunks": (1, 10_000, False),
            "configured_chunk_size_chars": (100, 4000, True),
            "configured_chunk_overlap_chars": (0, 1000, True),
            "actual_chunk_chars": (0, 64_000, False),
            "char_start": (0, 10_000_000, True),
            "char_end": (1, 10_000_000, True),
            "measured_token_count": (0, 1_000_000, True),
            "model_context_window_tokens": (1, 1_000_000, True),
            "runtime_num_ctx_tokens": (1, 1_000_000, True),
        }
        lo, hi, allow_none = bounds[info.field_name]
        return _validate_strict_int(
            value,
            field_name=info.field_name,
            min_value=lo,
            max_value=hi,
            allow_none=allow_none,
        )

    @field_validator("document_chunked", "retrieval_result_truncated", mode="before")
    @classmethod
    def _validate_required_bools(cls, value: Any) -> bool:
        if not isinstance(value, bool):
            raise ValueError("Splitting/truncation flag must be a strict boolean")
        return value

    @field_validator("model_context_truncated", "tail_outside_embedding_context", "ui_display_truncated", mode="before")
    @classmethod
    def _validate_optional_bools(cls, value: Any) -> Optional[bool]:
        if value is None:
            return None
        if not isinstance(value, bool):
            raise ValueError("Optional truncation flag must be an explicit boolean or None")
        return value

    @model_validator(mode="after")
    def _normalize_verified_context_states(self) -> "RetrievalChunkContextMetadata":
        if self.chunk_index >= self.total_chunks:
            raise ValueError("chunk_index must be strictly less than total_chunks")
        if self.char_start is not None and self.char_end is not None and self.char_end <= self.char_start:
            raise ValueError("char_end must be strictly greater than char_start")
        if (
            self.configured_chunk_overlap_chars is not None
            and self.configured_chunk_size_chars is not None
            and self.configured_chunk_overlap_chars >= self.configured_chunk_size_chars
        ):
            raise ValueError("configured_chunk_overlap_chars must be less than configured_chunk_size_chars")

        self.document_chunked = self.total_chunks > 1
        self.token_count_status = "verified" if self.measured_token_count is not None else "unavailable"
        self.context_window_status = (
            "verified" if self.model_context_window_tokens is not None else "unavailable"
        )

        original_truncated = self.model_context_truncated
        original_tail = self.tail_outside_embedding_context

        if self.measured_token_count is not None and self.model_context_window_tokens is not None:
            effective_window = (
                min(self.model_context_window_tokens, self.runtime_num_ctx_tokens)
                if self.runtime_num_ctx_tokens is not None
                else self.model_context_window_tokens
            )
            if original_truncated is True or self.measured_token_count > effective_window:
                self.model_context_truncated = True
                self.tail_outside_embedding_context = True
            elif self.measured_token_count == effective_window:
                # Post-eval prompt_eval_count at the exact declared or runtime num_ctx ceiling
                # cannot distinguish exact fit from silent tail truncation.
                self.model_context_truncated = None
                self.tail_outside_embedding_context = True if original_tail is True else None
            else:
                self.model_context_truncated = False
                self.tail_outside_embedding_context = True if original_tail is True else False
        else:
            if original_truncated is True or original_tail is True:
                raise ValueError(
                    "Cannot claim model context truncation or tail overflow without verified "
                    "measured_token_count and model_context_window_tokens"
                )
            self.model_context_truncated = None
            self.tail_outside_embedding_context = None

        if self.token_count_status == "verified" and self.context_window_status == "verified":
            self.context_metadata_status = "verified"
        elif any(
            val is not None
            for val in (
                self.configured_chunk_size_chars,
                self.char_start,
                self.char_end,
                self.measured_token_count,
                self.model_context_window_tokens,
                self.runtime_num_ctx_tokens,
            )
        ):
            self.context_metadata_status = "partial"
        else:
            self.context_metadata_status = "unavailable"
        return self


class RAGRetrievedChunk(BaseModel):
    """Single retrieved knowledge chunk with strict source attribution and zero LLM synthesis."""

    model_config = ConfigDict(extra="forbid")

    chunk_id: str
    document_id: str
    score: float
    text: str
    source_id: str
    external_id: Optional[str] = None
    title: str
    domain: KnowledgeDomainEnum
    source_uri: Optional[str] = None
    tenant_id: Optional[str] = None
    chunk_index: int = Field(ge=0)
    total_chunks: int = Field(ge=1)
    mitre_tactics: List[str] = Field(default_factory=list)
    mitre_techniques: List[str] = Field(default_factory=list)
    ioc_refs: List[str] = Field(default_factory=list)
    tags: List[str] = Field(default_factory=list)
    collected_at: str
    source_version: Optional[str] = None
    is_expired: Optional[bool] = None
    revoked: Optional[bool] = None
    is_untrusted_data: Optional[bool] = None
    is_operational_eligible: bool = False
    operational_status_reason: Optional[str] = None
    ioc_type: Optional[str] = None
    verdict: Optional[str] = None
    collection_version: str = DEFAULT_COLLECTION_VERSION
    context_metadata: Optional[RetrievalChunkContextMetadata] = None

    @field_validator("tenant_id", mode="before")
    @classmethod
    def _validate_chunk_tenant_id(cls, value: Any) -> Optional[str]:
        return validate_strict_tenant_id(value, allow_none=True)

    @field_validator("is_expired", "revoked", "is_untrusted_data", mode="before")
    @classmethod
    def _validate_optional_bool(cls, value: Any) -> Optional[bool]:
        if value is None:
            return None
        if not isinstance(value, bool):
            raise ValueError("Operational metadata flag must be explicit boolean or None")
        return value

    @field_validator("score", mode="before")
    @classmethod
    def _validate_score(cls, value: Any) -> float:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError("Similarity score must be numeric")
        fval = float(value)
        if math.isnan(fval) or math.isinf(fval):
            raise ValueError("Similarity score must be finite")
        return fval

    @model_validator(mode="after")
    def _compute_operational_status(self) -> "RAGRetrievedChunk":
        eligible, reason = evaluate_retrieved_chunk_operational_eligibility(
            is_expired=self.is_expired,
            revoked=self.revoked,
            is_untrusted_data=self.is_untrusted_data,
            source_id=self.source_id,
            collected_at=self.collected_at,
        )
        self.is_operational_eligible = eligible
        self.operational_status_reason = reason
        if self.context_metadata is not None:
            cm = self.context_metadata
            if (
                cm.chunk_id != self.chunk_id
                or cm.document_id != self.document_id
                or cm.source_id.strip().lower() != self.source_id.strip().lower()
                or cm.chunk_index != self.chunk_index
                or cm.total_chunks != self.total_chunks
            ):
                raise ValueError(
                    "context_metadata provenance does not match parent RAGRetrievedChunk"
                )
        return self


class RAGPerDomainDiagnostic(BaseModel):
    """Sanitized per-domain status breakdown for multi-domain RAG retrieval."""

    model_config = ConfigDict(extra="forbid")

    domain: KnowledgeDomainEnum
    status: RAGRetrievalStatusEnum
    result_count: int = Field(default=0, ge=0)
    diagnostic_code: Optional[str] = Field(default=None, max_length=64)
    message: Optional[str] = Field(default=None, max_length=256)
    truncated: bool = False
    collection_name: Optional[str] = None
    collection_version: str = DEFAULT_COLLECTION_VERSION

    @field_validator("message")
    @classmethod
    def _scrub_domain_diag_msg(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        from app.core.threat_sanitization import sanitize_embedding_text

        return sanitize_embedding_text(value, preserve_multiline=False)[:256]


class RAGRetrievalResult(BaseModel):
    """
    Bounded retrieval result containing strictly source-attributed knowledge evidence.
    Never generates natural-language incident conclusions or remediation commands.
    """

    model_config = ConfigDict(extra="forbid", protected_namespaces=())

    status: RAGRetrievalStatusEnum
    collection_name: Optional[str] = None
    query_length: int = Field(default=0, ge=0)
    top_k_requested: int = Field(default=0, ge=0)
    result_count: int = Field(default=0, ge=0)
    results: List[RAGRetrievedChunk] = Field(default_factory=list)
    embedding_provider: Optional[str] = None
    embedding_model: Optional[str] = None
    diagnostic_code: Optional[str] = Field(default=None, max_length=64)
    requested_domains: List[KnowledgeDomainEnum] = Field(default_factory=list)
    domain_counts: Dict[str, int] = Field(default_factory=dict)
    per_domain_diagnostics: List[RAGPerDomainDiagnostic] = Field(default_factory=list)
    truncated: bool = False
    error_message: Optional[str] = Field(default=None, max_length=256)
    duration_ms: float = Field(default=0.0, ge=0.0)
    schema_version: str = Field(default=KNOWLEDGE_CONTRACT_SCHEMA_VERSION, max_length=16)


class KnowledgeDiagnosticsStateEnum(str, Enum):
    """Explicit operational states returned by read-only Qdrant diagnostics."""

    DISABLED = "disabled"
    UNCONFIGURED = "unconfigured"
    HEALTHY = "healthy"
    MISSING = "missing"
    MISMATCH = "mismatch"
    TIMEOUT = "timeout"
    UNAVAILABLE = "unavailable"


class KnowledgeCollectionDiagnostics(BaseModel):
    """
    Sanitized read-only collection status snapshot. Never mutates Qdrant state and never
    exposes vector arrays, point payloads, or raw telemetry.
    """

    model_config = ConfigDict(extra="forbid")

    state: KnowledgeDiagnosticsStateEnum
    diagnostic_code: str = Field(min_length=1, max_length=64)
    rag_enabled: bool
    collection_name: str
    exists: Optional[bool] = None
    expected_vector_size: int = Field(ge=1, le=4096)
    expected_distance: EmbeddingDistanceEnum
    actual_vector_size: Optional[int] = None
    actual_distance: Optional[str] = None
    points_count: Optional[int] = Field(default=None, ge=0)
    collection_version: str = DEFAULT_COLLECTION_VERSION
    message: str = Field(max_length=256)
    checked_at: str = Field(default_factory=_utc_now_iso)
    embedding_provider: Optional[str] = None

    @field_validator("message")
    @classmethod
    def _scrub_diag_message(cls, value: str) -> str:
        from app.core.threat_sanitization import sanitize_embedding_text

        return sanitize_embedding_text(value, preserve_multiline=False)[:256]


class OllamaRuntimeDiagnosticsSummary(BaseModel):
    """Sanitized read-only Ollama runtime telemetry summary."""

    model_config = ConfigDict(extra="forbid", protected_namespaces=())

    status: str = Field(min_length=1, max_length=32)
    reachable: Optional[bool] = None
    configured_model: Optional[str] = Field(default=None, max_length=128)
    available_models: List[str] = Field(default_factory=list, max_length=32)
    model_present: Optional[bool] = None
    checked_at: Optional[str] = None
    error_code: Optional[str] = Field(default=None, max_length=64)
    message: Optional[str] = Field(default=None, max_length=256)
    verified_via_live_probe: bool = False


def reconcile_context_window_bounds(
    *,
    declared_context_window_tokens: Optional[int],
    model_context_window_tokens: Optional[int],
    runtime_num_ctx_tokens: Optional[int],
    configured_num_ctx_tokens: Optional[int],
    effective_context_window_tokens: Optional[int],
) -> Tuple[Optional[int], Optional[int], Optional[int]]:
    """
    Synchronize declared/model context window aliases and compute fail-closed
    effective runtime context capacity without overstating unverified limits.
    """
    if (
        declared_context_window_tokens is not None
        and model_context_window_tokens is not None
        and declared_context_window_tokens != model_context_window_tokens
    ):
        raise ValueError(
            "declared_context_window_tokens and model_context_window_tokens conflict"
        )
    resolved_declared = (
        declared_context_window_tokens
        if declared_context_window_tokens is not None
        else model_context_window_tokens
    )
    active_runtime = (
        configured_num_ctx_tokens
        if configured_num_ctx_tokens is not None
        else runtime_num_ctx_tokens
    )
    if resolved_declared is not None and active_runtime is not None:
        upper_bound = min(resolved_declared, active_runtime)
        if effective_context_window_tokens is None:
            resolved_effective: Optional[int] = upper_bound
        else:
            if effective_context_window_tokens > upper_bound:
                raise ValueError(
                    "effective_context_window_tokens cannot exceed min(declared, runtime) capacity"
                )
            resolved_effective = effective_context_window_tokens
    else:
        if effective_context_window_tokens is not None:
            raise ValueError(
                "Cannot claim effective_context_window_tokens without both declared "
                "model context window and verified runtime/configured num_ctx bounds"
            )
        resolved_effective = None
    return resolved_declared, resolved_declared, resolved_effective


class EmbeddingCompatibilityDiagnosticsSummary(BaseModel):
    """Sanitized read-only embedding compatibility summary."""

    model_config = ConfigDict(extra="forbid", protected_namespaces=())

    status: str = Field(min_length=1, max_length=64)
    provider: Optional[str] = Field(default=None, max_length=64)
    model: Optional[str] = Field(default=None, max_length=128)
    expected_dimension: Optional[int] = Field(default=None, ge=1, le=4096)
    actual_dimension: Optional[int] = Field(default=None, ge=1, le=4096)
    observed_dimension: Optional[int] = Field(default=None, ge=1, le=4096)
    compatible: Optional[bool] = None
    diagnostic_code: Optional[str] = Field(default=None, max_length=64)
    message: Optional[str] = Field(default=None, max_length=256)
    checked_at: Optional[str] = None
    verified_via_live_probe: bool = False
    declared_context_window_tokens: Optional[int] = Field(default=None, ge=1, le=1_000_000)
    model_context_window_tokens: Optional[int] = Field(default=None, ge=1, le=1_000_000)
    runtime_num_ctx_tokens: Optional[int] = Field(default=None, ge=1, le=1_000_000)
    configured_num_ctx_tokens: Optional[int] = Field(default=None, ge=1, le=1_000_000)
    effective_context_window_tokens: Optional[int] = Field(default=None, ge=1, le=1_000_000)

    @field_validator(
        "expected_dimension",
        "actual_dimension",
        "observed_dimension",
        "declared_context_window_tokens",
        "model_context_window_tokens",
        "runtime_num_ctx_tokens",
        "configured_num_ctx_tokens",
        "effective_context_window_tokens",
        mode="before",
    )
    @classmethod
    def _validate_summary_dimensions(cls, value: Any, info: Any) -> Optional[int]:
        max_v = 4096 if "dimension" in info.field_name else 1_000_000
        return _validate_strict_int(
            value,
            field_name=info.field_name,
            min_value=1,
            max_value=max_v,
            allow_none=True,
        )

    @model_validator(mode="after")
    def _sync_actual_and_observed_dimension(self) -> "EmbeddingCompatibilityDiagnosticsSummary":
        if (
            self.actual_dimension is not None
            and self.observed_dimension is not None
            and self.actual_dimension != self.observed_dimension
        ):
            raise ValueError("actual_dimension and observed_dimension conflict")
        if self.observed_dimension is None and self.actual_dimension is not None:
            self.observed_dimension = self.actual_dimension
        elif self.actual_dimension is None and self.observed_dimension is not None:
            self.actual_dimension = self.observed_dimension
        declared_ctx, model_ctx, effective_ctx = reconcile_context_window_bounds(
            declared_context_window_tokens=self.declared_context_window_tokens,
            model_context_window_tokens=self.model_context_window_tokens,
            runtime_num_ctx_tokens=self.runtime_num_ctx_tokens,
            configured_num_ctx_tokens=self.configured_num_ctx_tokens,
            effective_context_window_tokens=self.effective_context_window_tokens,
        )
        self.declared_context_window_tokens = declared_ctx
        self.model_context_window_tokens = model_ctx
        self.effective_context_window_tokens = effective_ctx
        return self


class KnowledgeCollectionsOverview(BaseModel):
    """Read-only overview of Qdrant collections exposing sanitized names & statuses only."""

    model_config = ConfigDict(extra="forbid")

    state: KnowledgeDiagnosticsStateEnum
    diagnostic_code: str = Field(min_length=1, max_length=64)
    rag_enabled: bool
    collection_names: List[str] = Field(default_factory=list)
    collection_count: int = Field(default=0, ge=0)
    collections: List[KnowledgeCollectionDiagnostics] = Field(default_factory=list)
    message: str = Field(max_length=256)
    checked_at: str = Field(default_factory=_utc_now_iso)
    embedding_provider: Optional[str] = None
    embedding_model: Optional[str] = Field(default=None, max_length=128)
    embedding_status: Optional[str] = Field(default=None, max_length=64)
    embedding_diagnostic_code: Optional[str] = Field(default=None, max_length=64)
    embedding_dimension: Optional[int] = Field(default=None, ge=1, le=4096)
    verified_via_live_probe: Optional[bool] = None
    ollama_runtime: Optional[OllamaRuntimeDiagnosticsSummary] = None
    embedding_compatibility: Optional[EmbeddingCompatibilityDiagnosticsSummary] = None

    @field_validator("message")
    @classmethod
    def _scrub_overview_message(cls, value: str) -> str:
        from app.core.threat_sanitization import sanitize_embedding_text

        return sanitize_embedding_text(value, preserve_multiline=False)[:256]
