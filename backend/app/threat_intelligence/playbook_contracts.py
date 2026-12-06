"""
AutoSOC Phase 3 Day 52 — Curated Threat-Report & SOC Playbook Knowledge Contracts

Implements formal validation, sanitization, deterministic section-aware chunking,
offline synthetic fixtures, and Day 53 Qdrant security/provenance boundary checks
for `verified_threat_reports_playbooks` (`STRUCTURED_MARKDOWN_JSON`).

Integrates directly with DJ's canonical `app.knowledge` pipeline (`KnowledgeDocumentInput`,
`KnowledgeChunk`, `chunk_knowledge_document`, `KnowledgeIngestionService`,
`QdrantKnowledgeStore`, `RAGRetrievedChunk`), Pranjal's `MitreAttackKnowledgeBase`
(`REQ-OUTPUT-004`), and `canonicalize_ioc_record` — zero competing vector stores,
zero live web scraping, zero arbitrary external PDF parsing, and zero execution of
embedded commands or instructions.
"""

from __future__ import annotations

from enum import Enum
import hashlib
import logging
import re
from typing import Any, Dict, FrozenSet, List, Optional, Sequence, Tuple

from app.core.logging import sanitize_log_text
from app.core.threat_sanitization import (
    FORBIDDEN_KNOWLEDGE_PAYLOAD_KEYS,
    evaluate_retrieved_chunk_operational_eligibility,
    find_forbidden_knowledge_key,
)
from app.events.schemas import PYDANTIC_V2, BaseModel, Field
from app.events.validation import ValidationErrorCategory, ValidationIssue, has_unsafe_control_chars
from app.mitre.contracts import (
    normalize_mitre_tactic_id,
    normalize_mitre_technique_id,
)
from app.mitre.knowledge import MitreAttackKnowledgeBase
from app.threat_intelligence._security_utils import (
    UntrustedTextFlags,
    normalize_tag_list,
    normalize_utc_timestamp_strict,
    sanitize_untrusted_markdown_text,
    sanitize_untrusted_threat_text,
    utc_now_canonical_iso,
    validate_curated_reference_url,
)
from app.threat_intelligence.knowledge_contracts import (
    APPROVED_TI_SOURCE_BY_ID,
    CanonicalIOCRecord,
    IOCInputRecord,
    ThreatIntelSourceFormatEnum,
    canonicalize_ioc_record,
)

if PYDANTIC_V2:
    from pydantic import ConfigDict, field_validator, model_validator

logger = logging.getLogger(__name__)

PLAYBOOK_CONTRACT_SCHEMA_VERSION = "1.0.0"
PLAYBOOK_DEFAULT_SOURCE_ID = "verified_threat_reports_playbooks"
DEFAULT_COLLECTION_VERSION = "1.0.0"
DEFAULT_TENANT_ID = "default"
MAX_PLAYBOOK_DOCUMENT_BYTES = 262_144
MAX_PLAYBOOK_SECTION_BYTES = 32_768
MAX_PLAYBOOK_SECTIONS = 32
MAX_PLAYBOOK_CHUNKS = 64
DEFAULT_PLAYBOOK_CHUNK_SIZE = 800
DEFAULT_PLAYBOOK_CHUNK_OVERLAP = 100
MAX_PLAYBOOK_TITLE_LENGTH = 256
MAX_PLAYBOOK_SUMMARY_LENGTH = 2048
MAX_PLAYBOOK_REF_DESC_LENGTH = 512

_FORBIDDEN_PLAYBOOK_KEYS: FrozenSet[str] = FORBIDDEN_KNOWLEDGE_PAYLOAD_KEYS

_SAFE_PLAYBOOK_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._:-]{1,63}$")
_SAFE_SECTION_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._:-]{0,63}$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

_RAW_SECRET_DETECTION_RE: Tuple[re.Pattern[str], ...] = (
    re.compile(r"\bBearer\s+(?!\[REDACTED\])[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE),
    re.compile(r"\bBasic\s+(?!\[REDACTED\])[A-Za-z0-9+/=]{6,}", re.IGNORECASE),
    re.compile(
        r"\b(?:api_?key|access_token|refresh_token|secret_key|password|authorization)\s*[:=]\s*(?!\[REDACTED\])[^\s\"',;&]{4,}",
        re.IGNORECASE,
    ),
    re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s\"'`@]+:(?!\[REDACTED\])[^\s/@\"'`]+@"),
    re.compile(r"\b(?:sk-[A-Za-z0-9_-]{8,}|gh[pous]_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16})\b"),
)


class PlaybookCategoryEnum(str, Enum):
    """Supported document categories inside `verified_threat_reports_playbooks`."""

    SOC_TRIAGE_PLAYBOOK = "soc_triage_playbook"
    DFIR_INVESTIGATION = "dfir_investigation"
    THREAT_REPORT = "threat_report"
    DETECTION_GUIDANCE = "detection_guidance"
    VENDOR_ADVISORY = "vendor_advisory"


_CATEGORY_TO_KNOWLEDGE_DOMAIN: Dict[PlaybookCategoryEnum, str] = {
    PlaybookCategoryEnum.SOC_TRIAGE_PLAYBOOK: "threat_playbook",
    PlaybookCategoryEnum.DFIR_INVESTIGATION: "threat_playbook",
    PlaybookCategoryEnum.THREAT_REPORT: "vendor_advisory",
    PlaybookCategoryEnum.DETECTION_GUIDANCE: "detection_guidance",
    PlaybookCategoryEnum.VENDOR_ADVISORY: "vendor_advisory",
}


class TLPMarkingEnum(str, Enum):
    """Standardized TLP classification markers for curated threat reports and playbooks."""

    TLP_CLEAR = "TLP:CLEAR"
    TLP_GREEN = "TLP:GREEN"
    TLP_AMBER = "TLP:AMBER"
    TLP_AMBER_STRICT = "TLP:AMBER+STRICT"
    TLP_RED = "TLP:RED"


class PlaybookValidationStatusEnum(str, Enum):
    """Validation outcome for submitted curated threat report / playbook artifacts."""

    VALID = "valid"
    QUARANTINED = "quarantined"
    REJECTED = "rejected"


class PlaybookSanitizationStatusEnum(str, Enum):
    """Sanitization classification recorded across untrusted playbook inputs."""

    CLEAN = "clean"
    SANITIZED = "sanitized"
    SANITIZED_WITH_INJECTION_FLAGS = "sanitized_with_injection_flags"


class PlaybookValidationError(ValueError):
    """Raised when a curated threat report or playbook violates contract or security policy."""

    def __init__(self, message: str) -> None:
        super().__init__(sanitize_log_text(message, max_length=320))


def _contains_forbidden_keys_deep(obj: Any) -> Optional[str]:
    """Recursively detect forbidden raw-telemetry or credential keys via shared core helper."""
    return find_forbidden_knowledge_key(obj)


def _require_strict_int(value: Any, *, field_name: str, minimum: int, maximum: int) -> int:
    if isinstance(value, (bool, float)) or not isinstance(value, int):
        raise PlaybookValidationError(f"{field_name} must be an integer between {minimum} and {maximum}")
    if value < minimum or value > maximum:
        raise PlaybookValidationError(f"{field_name} must be between {minimum} and {maximum}")
    return value


def _merge_untrusted_flags(items: Sequence[UntrustedTextFlags]) -> UntrustedTextFlags:
    return UntrustedTextFlags(
        is_untrusted_data=True,
        html_tags_stripped=any(f.html_tags_stripped for f in items),
        script_content_stripped=any(f.script_content_stripped for f in items),
        control_chars_stripped=any(f.control_chars_stripped for f in items),
        secret_redacted=any(f.secret_redacted for f in items),
        prompt_injection_detected=any(f.prompt_injection_detected for f in items),
        injection_indicators=sorted(
            {ind for f in items for ind in f.injection_indicators}
        ),
    )


def _compute_sanitization_status(flags: UntrustedTextFlags) -> PlaybookSanitizationStatusEnum:
    if flags.prompt_injection_detected:
        return PlaybookSanitizationStatusEnum.SANITIZED_WITH_INJECTION_FLAGS
    if (
        flags.html_tags_stripped
        or flags.script_content_stripped
        or flags.control_chars_stripped
        or flags.secret_redacted
    ):
        return PlaybookSanitizationStatusEnum.SANITIZED
    return PlaybookSanitizationStatusEnum.CLEAN


# ---------------------------------------------------------------------------
# Playbook Reference, Provenance, Section & Document Contracts
# ---------------------------------------------------------------------------


class PlaybookExternalReferenceInput(BaseModel):
    """Untrusted external reference entry attached to a curated report or playbook."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    source_name: str = Field(min_length=1, max_length=128)
    reference_id: Optional[str] = Field(default=None, max_length=128)
    reference_url: str = Field(min_length=1, max_length=2048)
    reference_description: Optional[str] = Field(default=None, max_length=MAX_PLAYBOOK_REF_DESC_LENGTH)
    is_untrusted_data: bool = True


class PlaybookExternalReference(BaseModel):
    """Sanitized immutable external reference with explicit untrusted-data provenance."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    source_name: str = Field(min_length=1, max_length=128)
    reference_id: Optional[str] = Field(default=None, max_length=128)
    reference_url: str = Field(min_length=1, max_length=512)
    reference_description: Optional[str] = Field(default=None, max_length=MAX_PLAYBOOK_REF_DESC_LENGTH)
    is_untrusted_data: bool = True
    untrusted_data_flags: UntrustedTextFlags = Field(default_factory=UntrustedTextFlags)

    if PYDANTIC_V2:

        @field_validator("is_untrusted_data")
        @classmethod
        def _must_stay_untrusted(cls, value: bool) -> bool:
            if value is not True:
                raise ValueError("External reference is_untrusted_data must remain True")
            return True


class PlaybookProvenance(BaseModel):
    """Required provenance, versioning, license, and UTC timestamps for curated knowledge."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    source_id: str = Field(min_length=2, max_length=64)
    source_name: str = Field(min_length=1, max_length=128)
    source_version: str = Field(min_length=1, max_length=32)
    authoring_organization: Optional[str] = Field(default=None, max_length=128)
    published_at: Optional[str] = Field(default=None, max_length=64)
    updated_at: Optional[str] = Field(default=None, max_length=64)
    ingested_at: str = Field(min_length=10, max_length=64)
    license_info: str = Field(min_length=1, max_length=256)
    usage_constraints: Optional[str] = Field(default=None, max_length=512)
    tlp_marking: TLPMarkingEnum = TLPMarkingEnum.TLP_CLEAR
    reference_url: str = Field(min_length=1, max_length=512)
    external_references: List[PlaybookExternalReference] = Field(default_factory=list, max_length=16)

    if PYDANTIC_V2:

        @field_validator("source_version")
        @classmethod
        def _validate_version(cls, value: Any) -> str:
            if not isinstance(value, str) or has_unsafe_control_chars(value) or not value.strip():
                raise ValueError("source_version must be a non-empty safe string")
            cleaned = value.strip()
            if len(cleaned) > 32:
                raise ValueError("source_version exceeds 32 characters")
            return cleaned

        @field_validator("reference_url", mode="before")
        @classmethod
        def _validate_ref_uri(cls, value: Any) -> str:
            return validate_curated_reference_url(value, field_name="provenance.reference_url")

        @field_validator("published_at", "updated_at")
        @classmethod
        def _validate_opt_ts(cls, value: Optional[str]) -> Optional[str]:
            if value is None:
                return None
            return normalize_utc_timestamp_strict(value, field_name="provenance.timestamp")

        @field_validator("ingested_at")
        @classmethod
        def _validate_ingested_ts(cls, value: str) -> str:
            return normalize_utc_timestamp_strict(value, field_name="provenance.ingested_at")

        @model_validator(mode="after")
        def _validate_ts_order(self) -> "PlaybookProvenance":
            if self.published_at and self.updated_at and self.updated_at < self.published_at:
                raise ValueError("provenance.updated_at cannot precede published_at")
            return self


class PlaybookSectionInput(BaseModel):
    """Untrusted input structure representing one ordered section inside a playbook/report."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    section_id: str = Field(min_length=1, max_length=64)
    section_order: Any
    level: Any = 1
    parent_section_id: Optional[str] = Field(default=None, max_length=64)
    title: str = Field(min_length=1, max_length=160)
    body: str = Field(min_length=1, max_length=65_536)
    mitre_techniques: List[str] = Field(default_factory=list, max_length=16)
    is_untrusted_data: bool = True

    if PYDANTIC_V2:

        @field_validator("is_untrusted_data")
        @classmethod
        def _reject_trusted_override(cls, value: Any) -> bool:
            if value is not True:
                raise ValueError("Playbook section is_untrusted_data cannot be set to False")
            return True


class PlaybookSectionRecord(BaseModel):
    """Validated, sanitized, hierarchy-checked section preserving exact identity & order."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    section_id: str = Field(min_length=1, max_length=64)
    section_order: int = Field(ge=1)
    level: int = Field(ge=1, le=4)
    parent_section_id: Optional[str] = Field(default=None, max_length=64)
    section_path: str = Field(min_length=1, max_length=512)
    title: str = Field(min_length=1, max_length=160)
    body: str = Field(min_length=1, max_length=MAX_PLAYBOOK_SECTION_BYTES)
    mitre_techniques: List[str] = Field(default_factory=list, max_length=16)
    section_sha256: str = Field(min_length=64, max_length=64)
    is_untrusted_data: bool = True
    untrusted_data_flags: UntrustedTextFlags = Field(default_factory=UntrustedTextFlags)

    if PYDANTIC_V2:

        @field_validator("is_untrusted_data")
        @classmethod
        def _must_stay_untrusted(cls, value: bool) -> bool:
            if value is not True:
                raise ValueError("PlaybookSectionRecord is_untrusted_data must remain True")
            return True


class CuratedThreatPlaybookInput(BaseModel):
    """Structured Markdown/JSON input contract for `verified_threat_reports_playbooks`."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    playbook_id: str = Field(min_length=2, max_length=64)
    source_id: str = Field(default=PLAYBOOK_DEFAULT_SOURCE_ID, min_length=2, max_length=64)
    source_version: Optional[str] = Field(default=None, max_length=32)
    title: str = Field(min_length=1, max_length=512)
    category: PlaybookCategoryEnum = PlaybookCategoryEnum.SOC_TRIAGE_PLAYBOOK
    summary: Optional[str] = Field(default=None, max_length=4096)
    authoring_organization: Optional[str] = Field(default=None, max_length=256)
    published_at: Optional[Any] = None
    updated_at: Optional[Any] = None
    ingested_at: Optional[Any] = None
    license_info: Optional[str] = Field(default=None, max_length=256)
    usage_constraints: Optional[str] = Field(default=None, max_length=512)
    tlp_marking: TLPMarkingEnum = TLPMarkingEnum.TLP_CLEAR
    reference_url: Optional[str] = Field(default=None, max_length=2048)
    external_references: List[PlaybookExternalReferenceInput] = Field(default_factory=list, max_length=16)
    expected_content_sha256: Optional[str] = Field(default=None, max_length=64)
    mitre_tactics: List[str] = Field(default_factory=list, max_length=16)
    mitre_techniques: List[str] = Field(default_factory=list, max_length=32)
    referenced_iocs: List[Dict[str, Any]] = Field(default_factory=list, max_length=64)
    tags: List[str] = Field(default_factory=list, max_length=32)
    sections: List[PlaybookSectionInput] = Field(min_length=1, max_length=MAX_PLAYBOOK_SECTIONS)
    is_untrusted_data: bool = True
    is_synthetic_fixture: bool = False
    max_document_bytes: Any = MAX_PLAYBOOK_DOCUMENT_BYTES
    metadata: Dict[str, Any] = Field(default_factory=dict)

    if PYDANTIC_V2:

        @field_validator("is_untrusted_data")
        @classmethod
        def _reject_trusted_flag(cls, value: Any) -> bool:
            if value is not True:
                raise ValueError("Imported playbook content must always keep is_untrusted_data=True")
            return True


class CuratedThreatPlaybookRecord(BaseModel):
    """
    Canonical validated & sanitized curated threat report / SOC playbook artifact.
    Directly bridges into DJ's `KnowledgeDocumentInput` and section-aware `KnowledgeChunk`s.
    """

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    document_id: str = Field(min_length=36, max_length=36)
    playbook_id: str = Field(min_length=2, max_length=64)
    source_id: str = Field(min_length=2, max_length=64)
    source_version: str = Field(min_length=1, max_length=32)
    source_format: ThreatIntelSourceFormatEnum = ThreatIntelSourceFormatEnum.STRUCTURED_MARKDOWN_JSON
    category: PlaybookCategoryEnum
    knowledge_domain: str
    title: str = Field(min_length=1, max_length=MAX_PLAYBOOK_TITLE_LENGTH)
    summary: Optional[str] = Field(default=None, max_length=MAX_PLAYBOOK_SUMMARY_LENGTH)
    provenance: PlaybookProvenance
    content_sha256: str = Field(min_length=64, max_length=64)
    canonical_markdown: str = Field(min_length=1)
    mitre_tactics: List[str] = Field(default_factory=list, max_length=16)
    mitre_techniques: List[str] = Field(default_factory=list, max_length=32)
    referenced_iocs: List[CanonicalIOCRecord] = Field(default_factory=list, max_length=64)
    tags: List[str] = Field(default_factory=list, max_length=32)
    sections: List[PlaybookSectionRecord] = Field(min_length=1, max_length=MAX_PLAYBOOK_SECTIONS)
    validation_status: PlaybookValidationStatusEnum = PlaybookValidationStatusEnum.VALID
    sanitization_status: PlaybookSanitizationStatusEnum = PlaybookSanitizationStatusEnum.CLEAN
    is_untrusted_data: bool = True
    untrusted_data_flags: UntrustedTextFlags = Field(default_factory=UntrustedTextFlags)
    validation_warnings: List[ValidationIssue] = Field(default_factory=list)
    is_synthetic_fixture: bool = False
    schema_version: str = Field(default=PLAYBOOK_CONTRACT_SCHEMA_VERSION, max_length=16)

    if PYDANTIC_V2:

        @field_validator("is_untrusted_data")
        @classmethod
        def _must_be_untrusted(cls, value: bool) -> bool:
            if value is not True:
                raise ValueError("CuratedThreatPlaybookRecord is_untrusted_data must remain True")
            return True

    def to_knowledge_document(self, *, tenant_id: str = DEFAULT_TENANT_ID) -> Any:
        """Project validated playbook deterministically into DJ's `KnowledgeDocumentInput`."""
        from app.knowledge.contracts import (
            KnowledgeDomainEnum,
            KnowledgeDocumentInput,
            KnowledgeDocumentMetadata,
        )

        return KnowledgeDocumentInput(
            metadata=KnowledgeDocumentMetadata(
                source_id=self.source_id,
                external_id=self.playbook_id,
                title=self.title,
                domain=KnowledgeDomainEnum(self.knowledge_domain),
                source_uri=self.provenance.reference_url,
                tenant_id=tenant_id,
                mitre_tactics=list(self.mitre_tactics),
                mitre_techniques=list(self.mitre_techniques),
                ioc_refs=[ioc.canonical_value for ioc in self.referenced_iocs[:64]],
                tags=list(self.tags[:32]),
                collected_at=self.provenance.ingested_at,
                source_version=self.source_version,
                is_expired=False,
                revoked=False,
                is_untrusted_data=True,
            ),
            content=self.canonical_markdown,
        )

    def to_section_knowledge_chunks(
        self,
        *,
        tenant_id: str = DEFAULT_TENANT_ID,
        chunk_size: int = DEFAULT_PLAYBOOK_CHUNK_SIZE,
        chunk_overlap: int = DEFAULT_PLAYBOOK_CHUNK_OVERLAP,
        max_chunks: int = MAX_PLAYBOOK_CHUNKS,
        collection_version: str = DEFAULT_COLLECTION_VERSION,
    ) -> Tuple[List[Any], List["PlaybookSectionChunkMeta"]]:
        """
        Produce bounded deterministic section-preserving chunks wrapping DJ's `KnowledgeChunk`
        contract (via `app.knowledge.chunker._compute_spans`), preserving playbook `document_id`,
        `content_sha256`, section hierarchy (`section_path`), exact section identity & order,
        provenance, and `is_untrusted_data=True`.
        """
        return chunk_curated_playbook(
            self,
            tenant_id=tenant_id,
            chunk_size=chunk_size,
            chunk_overlap=chunk_overlap,
            max_chunks=max_chunks,
            collection_version=collection_version,
        )


class PlaybookSectionChunkMeta(BaseModel):
    """Per-chunk section hierarchy & provenance descriptor aligned 1:1 with `KnowledgeChunk`."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    chunk_id: str = Field(min_length=36, max_length=36)
    document_id: str = Field(min_length=36, max_length=36)
    global_chunk_index: int = Field(ge=0)
    section_id: str = Field(min_length=1, max_length=64)
    section_order: int = Field(ge=1)
    section_level: int = Field(ge=1, le=4)
    parent_section_id: Optional[str] = Field(default=None, max_length=64)
    section_path: str = Field(min_length=1, max_length=512)
    section_title: str = Field(min_length=1, max_length=160)
    section_chunk_index: int = Field(ge=0)
    section_sha256: str = Field(min_length=64, max_length=64)
    content_sha256: str = Field(min_length=64, max_length=64)
    source_id: str
    source_version: str
    is_untrusted_data: bool = True


# ---------------------------------------------------------------------------
# Validation, Section Hierarchy & Deterministic Chunking Functions
# ---------------------------------------------------------------------------


def _build_canonical_markdown(
    *,
    title: str,
    summary: Optional[str],
    sections: Sequence[PlaybookSectionRecord],
) -> str:
    parts: List[str] = [f"# {title}"]
    if summary:
        parts.append(summary)
    for sec in sections:
        heading_prefix = "#" * min(4, max(2, sec.level + 1))
        parts.append(f"{heading_prefix} [{sec.section_order}] {sec.title}\n\n{sec.body}")
    return "\n\n".join(parts).strip()


def validate_and_normalize_playbook(
    raw_input: Any,
    *,
    mitre_kb: Optional[MitreAttackKnowledgeBase] = None,
    ingested_at: Optional[str] = None,
    tenant_id: str = DEFAULT_TENANT_ID,
) -> CuratedThreatPlaybookRecord:
    """
    Validate, sanitize, and canonicalize an untrusted structured threat report / SOC playbook
    into `CuratedThreatPlaybookRecord`.

    Enforces:
      - Zero forbidden raw telemetry (`raw_payload`, `raw_event`) or credential keys
      - Required non-empty provenance (`reference_url`, `source_version`, `license_info`)
      - Strict ATT&CK technique validation against `MitreAttackKnowledgeBase` (`REQ-OUTPUT-004`)
      - Strict canonical IOC validation via `canonicalize_ioc_record` (no invented values/links)
      - Strict hierarchical section ordering (`section_order`, `level`, `parent_section_id`)
      - HTML/script neutralization, credential redaction, passive shell neutralization,
        and `is_untrusted_data=True` enforcement.
    """
    kb = mitre_kb if mitre_kb is not None else MitreAttackKnowledgeBase(load_defaults=True)

    if isinstance(raw_input, CuratedThreatPlaybookInput):
        raw_dict_check = raw_input.model_dump(mode="python")
        inp = raw_input
    elif isinstance(raw_input, dict):
        bad_key = _contains_forbidden_keys_deep(raw_input)
        if bad_key:
            raise PlaybookValidationError(
                f"Forbidden raw telemetry or credential key '{bad_key}' in playbook payload"
            )
        raw_dict_check = raw_input
        try:
            inp = CuratedThreatPlaybookInput(**raw_input)
        except Exception as exc:
            raise PlaybookValidationError(f"Playbook schema validation failed: {exc}") from exc
    else:
        raise PlaybookValidationError("Playbook input must be CuratedThreatPlaybookInput or dict")

    bad_key_after = _contains_forbidden_keys_deep(raw_dict_check)
    if bad_key_after:
        raise PlaybookValidationError(
            f"Forbidden raw telemetry or credential key '{bad_key_after}' in playbook metadata"
        )

    try:
        max_bytes = _require_strict_int(
            inp.max_document_bytes,
            field_name="max_document_bytes",
            minimum=1024,
            maximum=MAX_PLAYBOOK_DOCUMENT_BYTES,
        )

        playbook_id = str(inp.playbook_id).strip().lower()
        if has_unsafe_control_chars(playbook_id) or not _SAFE_PLAYBOOK_ID_RE.fullmatch(playbook_id):
            raise PlaybookValidationError("playbook_id must match ^[a-z0-9][a-z0-9._:-]{1,63}$")

        source_id = str(inp.source_id).strip().lower()
        if has_unsafe_control_chars(source_id) or not _SAFE_PLAYBOOK_ID_RE.fullmatch(source_id):
            raise PlaybookValidationError("source_id must match ^[a-z0-9][a-z0-9._:-]{1,63}$")

        if not inp.source_version or not inp.source_version.strip():
            raise PlaybookValidationError("Missing required provenance field 'source_version'")
        if not inp.license_info or not inp.license_info.strip():
            raise PlaybookValidationError("Missing required provenance field 'license_info'")
        if not inp.reference_url or not inp.reference_url.strip():
            raise PlaybookValidationError("Missing required provenance field 'reference_url'")

        src_spec = APPROVED_TI_SOURCE_BY_ID.get(source_id)
        source_name = src_spec.source_name if src_spec else source_id

        now_iso = normalize_utc_timestamp_strict(
            inp.ingested_at if inp.ingested_at is not None else (ingested_at or utc_now_canonical_iso()),
            field_name="ingested_at",
        )
    except PlaybookValidationError:
        raise
    except Exception as exc:
        raise PlaybookValidationError(f"Playbook provenance/header validation failed: {exc}") from exc

    collected_flags: List[UntrustedTextFlags] = []
    title_clean, title_flags = sanitize_untrusted_threat_text(
        inp.title, field_name="title", max_length=MAX_PLAYBOOK_TITLE_LENGTH
    )
    collected_flags.append(title_flags)

    summary_clean: Optional[str] = None
    if inp.summary is not None and inp.summary.strip():
        summary_clean, sum_flags = sanitize_untrusted_threat_text(
            inp.summary,
            field_name="summary",
            max_length=MAX_PLAYBOOK_SUMMARY_LENGTH,
            allow_empty=True,
        )
        collected_flags.append(sum_flags)
        if not summary_clean:
            summary_clean = None

    org_clean: Optional[str] = None
    if inp.authoring_organization is not None and inp.authoring_organization.strip():
        org_clean, org_flags = sanitize_untrusted_threat_text(
            inp.authoring_organization,
            field_name="authoring_organization",
            max_length=128,
            allow_empty=True,
        )
        collected_flags.append(org_flags)
        if not org_clean:
            org_clean = None

    license_clean, lic_flags = sanitize_untrusted_threat_text(
        inp.license_info, field_name="license_info", max_length=256
    )
    collected_flags.append(lic_flags)

    usage_clean: Optional[str] = None
    if inp.usage_constraints is not None and inp.usage_constraints.strip():
        usage_clean, usage_flags = sanitize_untrusted_threat_text(
            inp.usage_constraints, field_name="usage_constraints", max_length=512, allow_empty=True
        )
        collected_flags.append(usage_flags)
        if not usage_clean:
            usage_clean = None

    ext_refs: List[PlaybookExternalReference] = []
    for idx, ref_in in enumerate(inp.external_references):
        if ref_in.is_untrusted_data is not True:
            raise PlaybookValidationError(f"external_references[{idx}] must remain untrusted")
        ref_url = validate_curated_reference_url(
            ref_in.reference_url, field_name=f"external_references[{idx}].reference_url"
        )
        ref_src, ref_src_flags = sanitize_untrusted_threat_text(
            ref_in.source_name, field_name="reference.source_name", max_length=128
        )
        ref_desc_clean: Optional[str] = None
        ref_desc_flags = UntrustedTextFlags()
        if ref_in.reference_description and ref_in.reference_description.strip():
            ref_desc_clean, ref_desc_flags = sanitize_untrusted_threat_text(
                ref_in.reference_description,
                field_name="reference_description",
                max_length=MAX_PLAYBOOK_REF_DESC_LENGTH,
                allow_empty=True,
            )
            if not ref_desc_clean:
                ref_desc_clean = None
        merged_ref_flags = _merge_untrusted_flags([ref_src_flags, ref_desc_flags])
        collected_flags.append(merged_ref_flags)
        ext_refs.append(
            PlaybookExternalReference(
                source_name=ref_src,
                reference_id=ref_in.reference_id.strip()[:128]
                if ref_in.reference_id and not has_unsafe_control_chars(ref_in.reference_id)
                else None,
                reference_url=ref_url,
                reference_description=ref_desc_clean,
                is_untrusted_data=True,
                untrusted_data_flags=merged_ref_flags,
            )
        )

    try:
        provenance = PlaybookProvenance(
            source_id=source_id,
            source_name=source_name,
            source_version=inp.source_version.strip(),
            authoring_organization=org_clean,
            published_at=inp.published_at,
            updated_at=inp.updated_at,
            ingested_at=now_iso,
            license_info=license_clean,
            usage_constraints=usage_clean,
            tlp_marking=inp.tlp_marking,
            reference_url=inp.reference_url,
            external_references=ext_refs,
        )

        # Validate explicit ATT&CK tactics & techniques strictly via `MitreAttackKnowledgeBase` (`REQ-OUTPUT-004`)
        validated_tactics: List[str] = []
        for raw_tactic in inp.mitre_tactics:
            tac_id = normalize_mitre_tactic_id(raw_tactic)
            if tac_id not in validated_tactics:
                validated_tactics.append(tac_id)
    except PlaybookValidationError:
        raise
    except Exception as exc:
        raise PlaybookValidationError(f"Playbook provenance/tactic validation failed: {exc}") from exc

    tech_validation = kb.validate_technique_ids(
        inp.mitre_techniques,
        allow_deprecated=False,
        allow_revoked=False,
    )
    if not tech_validation.is_valid:
        raise PlaybookValidationError(
            "Invalid/hallucinated/revoked ATT&CK technique reference(s): "
            f"unknown={tech_validation.unknown_technique_ids}, "
            f"malformed={tech_validation.malformed_technique_ids}, "
            f"revoked={tech_validation.revoked_technique_ids}"
        )
    validated_techniques = list(tech_validation.valid_technique_ids)

    # Validate referenced IOCs strictly via canonical `canonicalize_ioc_record` (no invention)
    canonical_iocs: List[CanonicalIOCRecord] = []
    seen_ioc_ids = set()
    for idx, raw_ioc in enumerate(inp.referenced_iocs):
        bad_ioc_key = _contains_forbidden_keys_deep(raw_ioc)
        if bad_ioc_key:
            raise PlaybookValidationError(
                f"Forbidden key '{bad_ioc_key}' in referenced_iocs[{idx}]"
            )
        enriched_ioc = dict(raw_ioc)
        enriched_ioc.setdefault("source_id", source_id)
        enriched_ioc.setdefault("external_record_id", playbook_id)
        if "reference_url" not in enriched_ioc:
            if provenance.reference_url.startswith(("http://", "https://")):
                enriched_ioc["reference_url"] = provenance.reference_url
            else:
                http_ext_ref = next(
                    (
                        ref.reference_url
                        for ref in provenance.external_references
                        if ref.reference_url.startswith(("http://", "https://"))
                    ),
                    None,
                )
                if http_ext_ref is not None:
                    enriched_ioc["reference_url"] = http_ext_ref
        if inp.is_synthetic_fixture:
            enriched_ioc.setdefault("is_synthetic_fixture", True)
        try:
            ioc_rec = canonicalize_ioc_record(
                enriched_ioc,
                ingested_at=now_iso,
                known_mitre_techniques=kb.known_technique_ids,
                reject_unknown_mitre=True,
            )
        except Exception as exc:
            raise PlaybookValidationError(
                f"referenced_iocs[{idx}] failed canonical IOC validation: {exc}"
            ) from exc
        if ioc_rec.ioc_id not in seen_ioc_ids:
            seen_ioc_ids.add(ioc_rec.ioc_id)
            canonical_iocs.append(ioc_rec)
            collected_flags.append(ioc_rec.untrusted_data_flags)

    # Validate sections, order, hierarchy & per-section ATT&CK IDs
    if len(inp.sections) > MAX_PLAYBOOK_SECTIONS:
        raise PlaybookValidationError(
            f"Playbook section count {len(inp.sections)} exceeds limit {MAX_PLAYBOOK_SECTIONS}"
        )

    validated_sections: List[PlaybookSectionRecord] = []
    seen_section_ids: Dict[str, Tuple[int, str]] = {}
    last_order = 0
    level_stack: List[Tuple[int, str]] = []

    for idx, sec_in in enumerate(inp.sections):
        sec_id = str(sec_in.section_id).strip().lower()
        if has_unsafe_control_chars(sec_id) or not _SAFE_SECTION_ID_RE.fullmatch(sec_id):
            raise PlaybookValidationError(f"sections[{idx}].section_id invalid format")
        if sec_id in seen_section_ids:
            raise PlaybookValidationError(f"Duplicate section_id '{sec_id}'")

        sec_order = _require_strict_int(
            sec_in.section_order, field_name=f"sections[{idx}].section_order", minimum=1, maximum=10_000
        )
        if sec_order <= last_order:
            raise PlaybookValidationError(
                f"Invalid section order: section '{sec_id}' order={sec_order} must strictly follow order={last_order}"
            )
        last_order = sec_order

        level = _require_strict_int(
            sec_in.level, field_name=f"sections[{idx}].level", minimum=1, maximum=4
        )

        # Hierarchy invariant: cannot skip heading levels without an ancestor, and parent must precede child
        while level_stack and level_stack[-1][0] >= level:
            level_stack.pop()

        if sec_in.parent_section_id is not None:
            parent_id = sec_in.parent_section_id.strip().lower()
            if parent_id == sec_id or parent_id not in seen_section_ids:
                raise PlaybookValidationError(
                    f"Invalid section hierarchy for '{sec_id}': missing or forward parent_section_id '{parent_id}'"
                )
            parent_level, parent_path = seen_section_ids[parent_id]
            if parent_level >= level:
                raise PlaybookValidationError(
                    f"Invalid section hierarchy for '{sec_id}': parent level {parent_level} must be < child level {level}"
                )
        else:
            parent_id = None
            if level > 1:
                if not level_stack or level_stack[-1][0] != level - 1:
                    raise PlaybookValidationError(
                        f"Invalid section hierarchy for '{sec_id}': level={level} without level={level - 1} parent"
                    )
                parent_id = level_stack[-1][1]
            parent_path = seen_section_ids[parent_id][1] if parent_id else ""

        sec_tech_res = kb.validate_technique_ids(
            sec_in.mitre_techniques, allow_deprecated=False, allow_revoked=False
        )
        if not sec_tech_res.is_valid:
            raise PlaybookValidationError(
                f"Section '{sec_id}' contains invalid/unknown ATT&CK IDs: "
                f"{sec_tech_res.unknown_technique_ids or sec_tech_res.malformed_technique_ids}"
            )

        sec_title, st_flags = sanitize_untrusted_threat_text(
            sec_in.title, field_name=f"sections[{idx}].title", max_length=160
        )
        sec_body, sb_flags = sanitize_untrusted_markdown_text(
            sec_in.body,
            field_name=f"sections[{idx}].body",
            max_length=MAX_PLAYBOOK_SECTION_BYTES,
        )
        if len(sec_body.encode("utf-8")) > MAX_PLAYBOOK_SECTION_BYTES:
            raise PlaybookValidationError(
                f"Section '{sec_id}' exceeds MAX_PLAYBOOK_SECTION_BYTES={MAX_PLAYBOOK_SECTION_BYTES}"
            )

        sec_flags = _merge_untrusted_flags([st_flags, sb_flags])
        collected_flags.append(sec_flags)

        sec_path = f"{parent_path} > {sec_title}" if parent_path else sec_title
        if len(sec_path) > 512:
            sec_path = sec_path[:509].rstrip() + "..."
        sec_sha = hashlib.sha256(f"{sec_id}|{sec_title}|{sec_body}".encode("utf-8")).hexdigest()

        seen_section_ids[sec_id] = (level, sec_path)
        level_stack.append((level, sec_id))
        validated_sections.append(
            PlaybookSectionRecord(
                section_id=sec_id,
                section_order=sec_order,
                level=level,
                parent_section_id=parent_id,
                section_path=sec_path,
                title=sec_title,
                body=sec_body,
                mitre_techniques=list(sec_tech_res.valid_technique_ids),
                section_sha256=sec_sha,
                is_untrusted_data=True,
                untrusted_data_flags=sec_flags,
            )
        )

    canonical_md = _build_canonical_markdown(
        title=title_clean, summary=summary_clean, sections=validated_sections
    )
    encoded_bytes = canonical_md.encode("utf-8")
    if len(encoded_bytes) > max_bytes:
        raise PlaybookValidationError(
            f"Playbook content size {len(encoded_bytes)} bytes exceeds limit {max_bytes}"
        )

    from app.knowledge.contracts import compute_content_sha256, compute_deterministic_document_id

    computed_sha = compute_content_sha256(canonical_md)
    if inp.expected_content_sha256 is not None:
        exp_norm = inp.expected_content_sha256.strip().lower()
        if not _SHA256_HEX_RE.fullmatch(exp_norm) or exp_norm != computed_sha:
            raise PlaybookValidationError(
                "Content digest mismatch between expected_content_sha256 and canonical playbook content"
            )

    document_id = compute_deterministic_document_id(
        source_id=source_id,
        external_id=playbook_id,
        content_sha256=computed_sha,
        tenant_id=tenant_id,
    )
    merged_flags = _merge_untrusted_flags(collected_flags)
    sanitization_status = _compute_sanitization_status(merged_flags)
    try:
        tags = normalize_tag_list(inp.tags, field_name="tags", max_items=32)
    except Exception as exc:
        raise PlaybookValidationError(f"Playbook tag validation failed: {exc}") from exc

    warnings: List[ValidationIssue] = []
    if merged_flags.prompt_injection_detected:
        warnings.append(
            ValidationIssue(
                category=ValidationErrorCategory.INVALID_METADATA,
                field="sections",
                message=(
                    "Prompt-injection-like directives neutralized as untrusted passive data "
                    f"({','.join(merged_flags.injection_indicators)})"
                ),
                severity="warning",
            )
        )

    return CuratedThreatPlaybookRecord(
        document_id=document_id,
        playbook_id=playbook_id,
        source_id=source_id,
        source_version=provenance.source_version,
        category=inp.category,
        knowledge_domain=_CATEGORY_TO_KNOWLEDGE_DOMAIN[inp.category],
        title=title_clean,
        summary=summary_clean,
        provenance=provenance,
        content_sha256=computed_sha,
        canonical_markdown=canonical_md,
        mitre_tactics=validated_tactics,
        mitre_techniques=validated_techniques,
        referenced_iocs=canonical_iocs,
        tags=tags,
        sections=validated_sections,
        validation_status=PlaybookValidationStatusEnum.VALID,
        sanitization_status=sanitization_status,
        is_untrusted_data=True,
        untrusted_data_flags=merged_flags,
        validation_warnings=warnings,
        is_synthetic_fixture=bool(inp.is_synthetic_fixture),
    )


def chunk_curated_playbook(
    playbook: CuratedThreatPlaybookRecord,
    *,
    tenant_id: str = DEFAULT_TENANT_ID,
    chunk_size: int = DEFAULT_PLAYBOOK_CHUNK_SIZE,
    chunk_overlap: int = DEFAULT_PLAYBOOK_CHUNK_OVERLAP,
    max_chunks: int = MAX_PLAYBOOK_CHUNKS,
    collection_version: str = DEFAULT_COLLECTION_VERSION,
) -> Tuple[List[Any], List[PlaybookSectionChunkMeta]]:
    """
    Deterministic section-hierarchy chunking adapter built on top of DJ's canonical
    `app.knowledge.chunker._compute_spans` and `KnowledgeChunk` schema:
      - Preserves section hierarchy (`section_path`, `parent_section_id`, `level`)
      - Preserves exact section identity (`section_id`, `section_sha256`) and `section_order`
      - Preserves parent `document_id`, `content_sha256`, `source_version`, and `is_untrusted_data=True`
      - Bounds total chunks across all sections cleanly (`max_chunks <= 512`)
    """
    from app.knowledge.chunker import _compute_spans
    from app.knowledge.contracts import (
        KnowledgeChunk,
        KnowledgeChunkMetadata,
        KnowledgeDomainEnum,
        compute_deterministic_chunk_id,
    )
    if not isinstance(playbook, CuratedThreatPlaybookRecord):
        raise PlaybookValidationError("playbook must be a CuratedThreatPlaybookRecord")

    bounded_chunk_size = _require_strict_int(
        chunk_size, field_name="chunk_size", minimum=100, maximum=3500
    )
    bounded_overlap = _require_strict_int(
        chunk_overlap, field_name="chunk_overlap", minimum=0, maximum=bounded_chunk_size - 1
    )
    bounded_max_chunks = _require_strict_int(
        max_chunks, field_name="max_chunks", minimum=1, maximum=512
    )

    pending: List[Tuple[PlaybookSectionRecord, int, int, int, str]] = []
    doc_offset = 0
    for sec in playbook.sections:
        spans = _compute_spans(
            sec.body,
            chunk_size=bounded_chunk_size,
            chunk_overlap=bounded_overlap,
            max_chunks=bounded_max_chunks,
        )
        for sec_idx, (c_start, c_end) in enumerate(spans):
            slice_text = sec.body[c_start:c_end]
            chunk_text = f"[Section {sec.section_order} | {sec.section_path}]\n{slice_text}"
            if len(chunk_text) > 8000:
                chunk_text = chunk_text[:7997] + "..."
            span_len = max(1, c_end - c_start)
            global_start = doc_offset + c_start
            global_end = global_start + span_len
            pending.append((sec, sec_idx, global_start, global_end, chunk_text))
        doc_offset += len(sec.body) + 2

    if len(pending) > bounded_max_chunks:
        raise PlaybookValidationError(
            f"Playbook total chunk count {len(pending)} exceeds max_chunks={bounded_max_chunks}"
        )

    total_chunks = len(pending)
    chunks: List[KnowledgeChunk] = []
    section_metas: List[PlaybookSectionChunkMeta] = []

    for global_idx, (sec, sec_idx, g_start, g_end, chunk_text) in enumerate(pending):
        chunk_sha = hashlib.sha256(chunk_text.encode("utf-8")).hexdigest()
        chunk_id = compute_deterministic_chunk_id(
            document_id=playbook.document_id,
            chunk_index=global_idx,
            chunk_sha256=chunk_sha,
        )
        merged_techs = list(playbook.mitre_techniques)
        for tid in sec.mitre_techniques:
            if tid not in merged_techs and len(merged_techs) < 32:
                merged_techs.append(tid)

        meta = KnowledgeChunkMetadata(
            document_id=playbook.document_id,
            chunk_index=global_idx,
            total_chunks=total_chunks,
            char_start=g_start,
            char_end=g_end,
            chunk_sha256=chunk_sha,
            content_sha256=playbook.content_sha256,
            source_id=playbook.source_id,
            external_id=playbook.playbook_id,
            title=playbook.title,
            domain=KnowledgeDomainEnum(playbook.knowledge_domain),
            source_uri=playbook.provenance.reference_url,
            tenant_id=tenant_id,
            mitre_tactics=list(playbook.mitre_tactics),
            mitre_techniques=merged_techs,
            ioc_refs=[ioc.canonical_value for ioc in playbook.referenced_iocs[:64]],
            tags=list(playbook.tags[:32]),
            collected_at=playbook.provenance.ingested_at,
            source_version=playbook.source_version,
            is_expired=False,
            revoked=False,
            is_untrusted_data=True,
            collection_version=collection_version,
        )
        chunks.append(KnowledgeChunk(chunk_id=chunk_id, text=chunk_text, metadata=meta))
        section_metas.append(
            PlaybookSectionChunkMeta(
                chunk_id=chunk_id,
                document_id=playbook.document_id,
                global_chunk_index=global_idx,
                section_id=sec.section_id,
                section_order=sec.section_order,
                section_level=sec.level,
                parent_section_id=sec.parent_section_id,
                section_path=sec.section_path,
                section_title=sec.title,
                section_chunk_index=sec_idx,
                section_sha256=sec.section_sha256,
                content_sha256=playbook.content_sha256,
                source_id=playbook.source_id,
                source_version=playbook.source_version,
                is_untrusted_data=True,
            )
        )

    return chunks, section_metas


# ---------------------------------------------------------------------------
# Quarantined Records & Bounded Corpus Validation Service
# ---------------------------------------------------------------------------


class QuarantinedPlaybookRecord(BaseModel):
    """Secret-scrubbed quarantine record emitted when a playbook submission fails validation."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    record_index: int = Field(ge=0)
    playbook_id_preview: Optional[str] = Field(default=None, max_length=64)
    reason: str = Field(min_length=1, max_length=320)
    is_duplicate_digest: bool = False


class PlaybookCorpusBatchReport(BaseModel):
    """Deterministic audit report emitted by `CuratedPlaybookCorpusService`."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    submitted_count: int = Field(ge=0)
    accepted_count: int = Field(ge=0)
    duplicate_digest_count: int = Field(ge=0)
    quarantined_count: int = Field(ge=0)
    accepted_records: List[CuratedThreatPlaybookRecord] = Field(default_factory=list)
    quarantined_records: List[QuarantinedPlaybookRecord] = Field(default_factory=list)


class CuratedPlaybookCorpusService:
    """
    Maintains an offline deduplicated, ATT&CK-validated catalog of curated threat reports
    and SOC playbooks, rejecting duplicate `content_sha256` digests and quarantining
    invalid entries cleanly without secret leaks.
    """

    def __init__(
        self,
        *,
        mitre_kb: Optional[MitreAttackKnowledgeBase] = None,
        load_synthetic_fixtures: bool = False,
    ) -> None:
        self.mitre_kb = mitre_kb if mitre_kb is not None else MitreAttackKnowledgeBase(load_defaults=True)
        self._playbooks_by_doc_id: Dict[str, CuratedThreatPlaybookRecord] = {}
        self._seen_digests: Dict[str, str] = {}

        if load_synthetic_fixtures:
            self.ingest_playbooks(DEFAULT_SYNTHETIC_PLAYBOOK_FIXTURES)

    @property
    def count(self) -> int:
        return len(self._playbooks_by_doc_id)

    def get_by_playbook_id(self, playbook_id: str) -> Optional[CuratedThreatPlaybookRecord]:
        norm = playbook_id.strip().lower()
        for rec in self._playbooks_by_doc_id.values():
            if rec.playbook_id == norm:
                return rec
        return None

    def list_playbooks(self) -> List[CuratedThreatPlaybookRecord]:
        """Return deterministically ordered validated playbooks indexed in the corpus."""
        return sorted(
            self._playbooks_by_doc_id.values(),
            key=lambda rec: (rec.playbook_id, rec.document_id),
        )

    def ingest_playbooks(
        self,
        raw_items: Sequence[Any],
        *,
        ingested_at: Optional[str] = None,
        tenant_id: str = DEFAULT_TENANT_ID,
    ) -> PlaybookCorpusBatchReport:
        accepted: List[CuratedThreatPlaybookRecord] = []
        quarantined: List[QuarantinedPlaybookRecord] = []
        dup_count = 0

        for idx, item in enumerate(raw_items):
            preview: Optional[str] = None
            if isinstance(item, dict) and item.get("playbook_id") is not None:
                preview = sanitize_log_text(str(item.get("playbook_id")), max_length=64)
            elif isinstance(item, CuratedThreatPlaybookInput):
                preview = sanitize_log_text(item.playbook_id, max_length=64)

            try:
                rec = validate_and_normalize_playbook(
                    item,
                    mitre_kb=self.mitre_kb,
                    ingested_at=ingested_at,
                    tenant_id=tenant_id,
                )
            except Exception as exc:
                safe_reason = sanitize_log_text(str(exc), max_length=320)
                logger.warning(
                    "Quarantined curated playbook index=%s id=%s reason=%s",
                    idx,
                    preview or "-",
                    safe_reason,
                )
                quarantined.append(
                    QuarantinedPlaybookRecord(
                        record_index=idx,
                        playbook_id_preview=preview,
                        reason=safe_reason,
                        is_duplicate_digest=False,
                    )
                )
                continue

            if rec.content_sha256 in self._seen_digests:
                dup_count += 1
                existing_id = self._seen_digests[rec.content_sha256]
                reason = sanitize_log_text(
                    f"Duplicate content_sha256 digest matches already ingested playbook '{existing_id}'",
                    max_length=320,
                )
                quarantined.append(
                    QuarantinedPlaybookRecord(
                        record_index=idx,
                        playbook_id_preview=rec.playbook_id,
                        reason=reason,
                        is_duplicate_digest=True,
                    )
                )
                continue

            self._seen_digests[rec.content_sha256] = rec.playbook_id
            self._playbooks_by_doc_id[rec.document_id] = rec
            accepted.append(rec)

        return PlaybookCorpusBatchReport(
            submitted_count=len(raw_items),
            accepted_count=len(accepted),
            duplicate_digest_count=dup_count,
            quarantined_count=len(quarantined),
            accepted_records=accepted,
            quarantined_records=quarantined,
        )


# ---------------------------------------------------------------------------
# Day 53 RAG Provenance, Poisoning & Operational Filter Audit Helpers
# ---------------------------------------------------------------------------

REQUIRED_QDRANT_PROVENANCE_KEYS: FrozenSet[str] = frozenset(
    {
        "chunk_id",
        "document_id",
        "domain",
        "source_id",
        "source_version",
        "collected_at",
        "content_sha256",
        "chunk_sha256",
        "mitre_tactics",
        "mitre_techniques",
        "is_untrusted_data",
        "is_expired",
        "revoked",
        "text",
    }
)


def contains_raw_secret_pattern(text: Optional[str]) -> bool:
    """Detect whether unredacted secret or credential tokens remain present in text."""
    if not text or not isinstance(text, str):
        return False
    return any(pat.search(text) for pat in _RAW_SECRET_DETECTION_RE)


def assess_qdrant_payload_security(
    payload: Any,
    *,
    require_untrusted: bool = True,
) -> List[str]:
    """
    Verify a raw Qdrant chunk payload dictionary preserves mandatory Day 53 provenance,
    explicit trust classification (`is_untrusted_data` bool), strict expiry/revocation flags,
    and zero forbidden keys/secrets.
    When `require_untrusted=True` (default for untrusted external playbook/TI ingestion),
    verifies `is_untrusted_data` remains `True`. When `require_untrusted=False`, validates
    that `is_untrusted_data` is an explicit boolean (`True` or `False`).
    Returns an empty list when compliant, or explicit violation reasons.
    """
    violations: List[str] = []
    if not isinstance(payload, dict):
        return ["Payload is not a dictionary"]

    bad_key = _contains_forbidden_keys_deep(payload)
    if bad_key:
        violations.append(f"Forbidden raw telemetry or credential key present: {bad_key}")

    missing = sorted(k for k in REQUIRED_QDRANT_PROVENANCE_KEYS if k not in payload or payload[k] is None)
    if missing:
        violations.append(f"Missing required provenance keys: {', '.join(missing)}")

    if require_untrusted:
        if payload.get("is_untrusted_data") is not True:
            violations.append("is_untrusted_data must strictly equal boolean True")
    elif not isinstance(payload.get("is_untrusted_data"), bool):
        violations.append("is_untrusted_data must be an explicit boolean (cannot be missing or non-bool)")

    if not isinstance(payload.get("is_expired"), bool):
        violations.append("is_expired must be an explicit boolean (cannot be missing or non-bool)")

    if not isinstance(payload.get("revoked"), bool):
        violations.append("revoked must be an explicit boolean (cannot be missing or non-bool)")

    for txt_key in ("text", "title", "source_uri"):
        val = payload.get(txt_key)
        if isinstance(val, str) and contains_raw_secret_pattern(val):
            violations.append(f"Unredacted secret/credential pattern found in '{txt_key}'")

    return violations


def evaluate_retrieval_operational_status(chunk: Any) -> Tuple[bool, Optional[str]]:
    """
    Determine conservatively whether a retrieved Qdrant chunk is eligible as active
    operational intelligence rather than expired/revoked/incomplete historical evidence.
    """
    return evaluate_retrieved_chunk_operational_eligibility(
        is_expired=getattr(chunk, "is_expired", None),
        revoked=getattr(chunk, "revoked", None),
        is_untrusted_data=getattr(chunk, "is_untrusted_data", None),
        source_id=getattr(chunk, "source_id", None),
        collected_at=getattr(chunk, "collected_at", None),
    )


# ---------------------------------------------------------------------------
# Deterministic Offline Synthetic Playbook Fixtures (Defensive Only)
# ---------------------------------------------------------------------------

DEFAULT_SYNTHETIC_PLAYBOOK_FIXTURES: Tuple[Dict[str, Any], ...] = (
    {
        "playbook_id": "pb_lsass_credential_dump_t1003_001",
        "source_id": PLAYBOOK_DEFAULT_SOURCE_ID,
        "source_version": "1.0.0",
        "title": "Synthetic SOC Triage Playbook: LSASS Memory Access Investigation",
        "category": "soc_triage_playbook",
        "summary": (
            "Curated defensive triage guide for investigating suspected LSASS process access alerts "
            "(MITRE ATT&CK T1003.001) using Sysmon and Windows Security telemetry."
        ),
        "authoring_organization": "AutoSOC Detection Engineering (Synthetic QA)",
        "published_at": "2026-12-01T00:00:00Z",
        "updated_at": "2026-12-05T12:00:00Z",
        "ingested_at": "2026-12-06T00:00:00Z",
        "license_info": "Internal AutoSOC Synthetic Evaluation Corpus (CC0-1.0)",
        "usage_constraints": "Offline defensive triage validation only; non-operational fixture.",
        "tlp_marking": "TLP:CLEAR",
        "reference_url": "curated://playbooks/credential-access/t1003_001",
        "external_references": [
            {
                "source_name": "MITRE ATT&CK",
                "reference_id": "T1003.001",
                "reference_url": "https://attack.mitre.org/techniques/T1003/001/",
                "reference_description": "Official ATT&CK reference for OS Credential Dumping: LSASS Memory.",
            }
        ],
        "mitre_tactics": ["TA0006"],
        "mitre_techniques": ["T1003.001"],
        "referenced_iocs": [
            {
                "ioc_type": "file_hash",
                "value": "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                "verdict": "malicious",
                "confidence": 0.9,
                "severity": 4,
                "first_seen": "2026-12-01T00:00:00Z",
                "last_seen": "2026-12-05T12:00:00Z",
                "expires_at": "2027-06-01T00:00:00Z",
                "related_mitre_techniques": ["T1003.001"],
                "evidence_summary": "Inert synthetic empty-file SHA-256 hash fixture for LSASS rule correlation.",
            }
        ],
        "tags": ["credential_access", "lsass", "synthetic_playbook"],
        "sections": [
            {
                "section_id": "overview",
                "section_order": 1,
                "level": 1,
                "title": "Scope and Detection Signal Overview",
                "body": (
                    "Review alerts triggered on anomalous process handle access to lsass.exe with high "
                    "GrantedAccess masks. Validate whether the source binary is a signed EDR, backup, "
                    "or security agent before escalating."
                ),
                "mitre_techniques": ["T1003.001"],
            },
            {
                "section_id": "telemetry_checks",
                "section_order": 2,
                "level": 2,
                "parent_section_id": "overview",
                "title": "Telemetry Verification Steps",
                "body": (
                    "Inspect Sysmon Event ID 10 (ProcessAccess) CallTrace modules alongside Sysmon Event ID 1 "
                    "parent process creation records. Confirm integrity of SHA-256 image digests against approved software inventories."
                ),
                "mitre_techniques": ["T1003.001"],
            },
            {
                "section_id": "evidence_preservation",
                "section_order": 3,
                "level": 1,
                "title": "Evidence Preservation and Human Approval Gate",
                "body": (
                    "Preserve normalized alert metadata, raw envelope digests, and volatile host audit timelines. "
                    "Host isolation requires explicit human SOC lead authorization; no automated containment executes from this document."
                ),
                "mitre_techniques": ["T1003.001"],
            },
        ],
        "is_synthetic_fixture": True,
    },
    {
        "playbook_id": "pb_powershell_staging_t1059_001",
        "source_id": PLAYBOOK_DEFAULT_SOURCE_ID,
        "source_version": "1.0.0",
        "title": "Synthetic SOC Triage Playbook: PowerShell Script Block and Staging Review",
        "category": "soc_triage_playbook",
        "summary": (
            "Defensive investigation guide for suspicious PowerShell child-process execution and script "
            "staging alerts (T1059.001, T1105)."
        ),
        "authoring_organization": "AutoSOC Detection Engineering (Synthetic QA)",
        "published_at": "2026-12-02T00:00:00Z",
        "updated_at": "2026-12-05T15:00:00Z",
        "ingested_at": "2026-12-06T00:00:00Z",
        "license_info": "Internal AutoSOC Synthetic Evaluation Corpus (CC0-1.0)",
        "usage_constraints": "Offline defensive triage validation only; non-operational fixture.",
        "tlp_marking": "TLP:CLEAR",
        "reference_url": "curated://playbooks/execution/t1059_001",
        "external_references": [
            {
                "source_name": "MITRE ATT&CK",
                "reference_id": "T1059.001",
                "reference_url": "https://attack.mitre.org/techniques/T1059/001/",
                "reference_description": "Official ATT&CK reference for Command and Scripting Interpreter: PowerShell.",
            }
        ],
        "mitre_tactics": ["TA0002", "TA0011"],
        "mitre_techniques": ["T1059.001", "T1105"],
        "referenced_iocs": [
            {
                "ioc_type": "url",
                "value": "HTTPS://Downloads.Example.INVALID:8443/Stage2/Payload.ps1?Token=CaseSensitiveAbC",
                "verdict": "malicious",
                "confidence": 0.95,
                "severity": 5,
                "first_seen": "2026-12-04T12:00:00Z",
                "last_seen": "2026-12-05T19:45:00Z",
                "expires_at": "2027-06-01T00:00:00Z",
                "related_mitre_techniques": ["T1059.001", "T1105"],
                "evidence_summary": "Synthetic RFC 2606 .invalid URL fixture linked to T1059.001 PowerShell staging.",
            }
        ],
        "tags": ["execution", "powershell", "synthetic_playbook"],
        "sections": [
            {
                "section_id": "parent_lineage",
                "section_order": 1,
                "level": 1,
                "title": "Process Lineage Verification",
                "body": (
                    "Correlate Office or scripting host parent processes launching powershell.exe with encoded "
                    "or hidden-window arguments. Treat captured script blocks strictly as passive forensic evidence."
                ),
                "mitre_techniques": ["T1059.001"],
            },
            {
                "section_id": "network_corroboration",
                "section_order": 2,
                "level": 2,
                "parent_section_id": "parent_lineage",
                "title": "Egress Domain and Staging Corroboration",
                "body": (
                    "Check proxy, DNS, and Zeek HTTP logs near the process creation timestamp for outbound retrieval "
                    "attempts referencing untrusted external domains or staging endpoints."
                ),
                "mitre_techniques": ["T1105"],
            },
        ],
        "is_synthetic_fixture": True,
    },
    {
        "playbook_id": "tr_dns_tunneling_dga_t1071_004",
        "source_id": PLAYBOOK_DEFAULT_SOURCE_ID,
        "source_version": "1.0.0",
        "title": "Synthetic Threat Report: DNS Tunneling and DGA Beaconing Indicators",
        "category": "threat_report",
        "summary": (
            "Structured threat advisory summarizing defensive telemetry patterns associated with DNS "
            "application-layer C2 (T1071.004) and domain generation algorithms (T1568.002)."
        ),
        "authoring_organization": "AutoSOC Threat Research (Synthetic QA)",
        "published_at": "2026-12-03T00:00:00Z",
        "updated_at": "2026-12-06T00:00:00Z",
        "ingested_at": "2026-12-06T00:00:00Z",
        "license_info": "Internal AutoSOC Synthetic Evaluation Corpus (CC0-1.0)",
        "usage_constraints": "Offline threat-report validation only; uses RFC 2606/5737 synthetic indicators.",
        "tlp_marking": "TLP:GREEN",
        "reference_url": "curated://reports/c2/dns_dga_t1071_004",
        "external_references": [
            {
                "source_name": "MITRE ATT&CK",
                "reference_id": "T1071.004",
                "reference_url": "https://attack.mitre.org/techniques/T1071/004/",
                "reference_description": "ATT&CK reference for Application Layer Protocol: DNS.",
            },
            {
                "source_name": "MITRE ATT&CK",
                "reference_id": "T1568.002",
                "reference_url": "https://attack.mitre.org/techniques/T1568/002/",
                "reference_description": "ATT&CK reference for Dynamic Resolution: Domain Generation Algorithms.",
            },
        ],
        "mitre_tactics": ["TA0011"],
        "mitre_techniques": ["T1071.004", "T1568.002"],
        "referenced_iocs": [
            {
                "ioc_type": "domain",
                "value": "C2-Beacon.Example.INVALID.",
                "verdict": "malicious",
                "confidence": 0.88,
                "severity": 4,
                "first_seen": "2026-12-03T10:00:00Z",
                "last_seen": "2026-12-06T00:00:00Z",
                "expires_at": "2027-06-01T00:00:00Z",
                "related_mitre_techniques": ["T1568.002", "T1071.004"],
                "evidence_summary": "Synthetic RFC 2606 .invalid DGA beacon domain fixture.",
            },
            {
                "ioc_type": "ip",
                "value": "203.0.113.10",
                "verdict": "malicious",
                "confidence": 0.92,
                "severity": 4,
                "first_seen": "2026-12-01T08:00:00Z",
                "last_seen": "2026-12-05T14:30:00Z",
                "expires_at": "2027-06-01T00:00:00Z",
                "related_mitre_techniques": ["T1071.004"],
                "evidence_summary": "Synthetic RFC 5737 TEST-NET-3 destination relay fixture.",
            },
        ],
        "tags": ["dns_tunneling", "dga", "synthetic_report"],
        "sections": [
            {
                "section_id": "dns_anomalies",
                "section_order": 1,
                "level": 1,
                "title": "High-Entropy Subdomain and NXDOMAIN Indicators",
                "body": (
                    "Monitor Zeek DNS logs for sustained bursts of NXDOMAIN responses, unusually long TXT/NULL "
                    "query labels, and repetitive periodic beacon intervals from non-resolver internal hosts."
                ),
                "mitre_techniques": ["T1071.004", "T1568.002"],
            },
            {
                "section_id": "sensor_triage",
                "section_order": 2,
                "level": 1,
                "title": "Sensor Correlation and Containment Boundary",
                "body": (
                    "Cross-check Suricata DNS alerts with destination resolver telemetry and validate external indicator "
                    "freshness before escalating confirmed C2 infrastructure."
                ),
                "mitre_techniques": ["T1071.004"],
            },
        ],
        "is_synthetic_fixture": True,
    },
)
