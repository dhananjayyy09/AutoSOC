"""
AutoSOC Phase 3 Day 50 — Canonical MITRE ATT&CK Knowledge Contracts

Defines authoritative Pydantic models and strict format validators for Enterprise
MITRE ATT&CK tactics, techniques, sub-techniques, provenance, and shared DTOs for
DJ (Qdrant/storage coordination) and Shreyash (frontend MITRE display).

Reuses canonical ATT&CK tactic definitions from `app.detection.sigma_pipeline`.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any, Dict, FrozenSet, List, Optional, Tuple

from app.detection.sigma_pipeline import MITRE_TACTIC_TAG_TO_ID
from app.events.schemas import PYDANTIC_V2, BaseModel, Field
from app.events.validation import has_unsafe_control_chars
from app.core.threat_sanitization import (
    UntrustedTextFlags,
    normalize_tag_list,
    normalize_utc_timestamp_strict,
    sanitize_untrusted_threat_text,
    validate_http_reference_url,
)

if PYDANTIC_V2:
    from pydantic import ConfigDict, field_validator, model_validator

MITRE_TACTIC_ID_RE = re.compile(r"^TA\d{4}$")
MITRE_TECHNIQUE_ID_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")

MITRE_ENTERPRISE_TACTICS: Dict[str, Tuple[str, str]] = {
    "TA0043": ("reconnaissance", "Reconnaissance"),
    "TA0042": ("resource-development", "Resource Development"),
    "TA0001": ("initial-access", "Initial Access"),
    "TA0002": ("execution", "Execution"),
    "TA0003": ("persistence", "Persistence"),
    "TA0004": ("privilege-escalation", "Privilege Escalation"),
    "TA0005": ("defense-evasion", "Defense Evasion"),
    "TA0006": ("credential-access", "Credential Access"),
    "TA0007": ("discovery", "Discovery"),
    "TA0008": ("lateral-movement", "Lateral Movement"),
    "TA0009": ("collection", "Collection"),
    "TA0011": ("command-and-control", "Command and Control"),
    "TA0010": ("exfiltration", "Exfiltration"),
    "TA0040": ("impact", "Impact"),
}

_SLUG_TO_TACTIC_ID: Dict[str, str] = {
    **{k: v for k, v in MITRE_TACTIC_TAG_TO_ID.items()},
    **{slug: tid for tid, (slug, _name) in MITRE_ENTERPRISE_TACTICS.items()},
    **{name.lower(): tid for tid, (_slug, name) in MITRE_ENTERPRISE_TACTICS.items()},
}

DEFAULT_MITRE_SOURCE_VERSION = "16.1"
MAX_MITRE_NAME_LENGTH = 256
MAX_MITRE_DESCRIPTION_LENGTH = 4096


def normalize_mitre_technique_id(value: Any) -> str:
    """
    Validate and canonicalize an ATT&CK technique or sub-technique identifier
    (`Txxxx` or `Txxxx.xxx`), rejecting malformed strings and control characters.
    """
    if not isinstance(value, str) or has_unsafe_control_chars(value):
        raise ValueError("MITRE technique_id must be a safe non-empty string")
    cleaned = value.strip()
    if cleaned.lower().startswith("attack."):
        cleaned = cleaned[7:].strip()
    upper = cleaned.upper()
    if not MITRE_TECHNIQUE_ID_RE.fullmatch(upper):
        raise ValueError(
            f"Invalid MITRE ATT&CK technique_id '{value[:32]}'; expected Txxxx or Txxxx.xxx"
        )
    return upper


def normalize_mitre_tactic_id(value: Any) -> str:
    """
    Validate and resolve an ATT&CK Enterprise tactic identifier (`TAxxxx`) or canonical
    shortname/slug (`execution`, `initial-access`, `initial_access`, `attack.execution`).
    """
    if not isinstance(value, str) or has_unsafe_control_chars(value):
        raise ValueError("MITRE tactic must be a safe non-empty string")
    cleaned = value.strip()
    if not cleaned:
        raise ValueError("MITRE tactic must not be blank")
    if cleaned.lower().startswith("attack."):
        cleaned = cleaned[7:].strip()
    upper = cleaned.upper()
    if MITRE_TACTIC_ID_RE.fullmatch(upper):
        if upper not in MITRE_ENTERPRISE_TACTICS:
            raise ValueError(f"Unknown MITRE ATT&CK tactic ID '{upper}'")
        return upper
    slug = cleaned.lower()
    if slug in _SLUG_TO_TACTIC_ID:
        return _SLUG_TO_TACTIC_ID[slug]
    underscore_slug = slug.replace("-", "_")
    if underscore_slug in _SLUG_TO_TACTIC_ID:
        return _SLUG_TO_TACTIC_ID[underscore_slug]
    raise ValueError(f"Unknown MITRE ATT&CK tactic '{value[:48]}'")


def split_mitre_technique_id(technique_id: str) -> Tuple[str, Optional[str]]:
    """Return `(parent_technique_id, subtechnique_id)` for canonical ATT&CK IDs."""
    canon = normalize_mitre_technique_id(technique_id)
    if "." in canon:
        parent, _sub = canon.split(".", 1)
        return parent, canon
    return canon, None


def default_mitre_external_reference(technique_id: str) -> str:
    """Build canonical attack.mitre.org URL for a validated technique/sub-technique ID."""
    canon = normalize_mitre_technique_id(technique_id)
    path_id = canon.replace(".", "/")
    return f"https://attack.mitre.org/techniques/{path_id}/"


class MitreKnowledgeProvenance(BaseModel):
    """Provenance and version lineage for a MITRE ATT&CK knowledge object."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    source_id: str = Field(min_length=1, max_length=64)
    source_name: str = Field(min_length=1, max_length=128)
    external_id: str = Field(min_length=1, max_length=64)
    reference_url: str = Field(min_length=1, max_length=512)
    source_version: str = Field(min_length=1, max_length=32)
    ingested_at: str = Field(min_length=1, max_length=64)
    content_hash: str = Field(min_length=7, max_length=128)

    if PYDANTIC_V2:

        @field_validator("ingested_at")
        @classmethod
        def _val_ingested_at(cls, value: Any) -> str:
            return normalize_utc_timestamp_strict(value, field_name="provenance.ingested_at")

        @field_validator("reference_url")
        @classmethod
        def _val_ref_url(cls, value: Any) -> str:
            checked = validate_http_reference_url(value, field_name="provenance.reference_url")
            assert checked is not None
            return checked


class MitreTacticRecord(BaseModel):
    """Canonical MITRE ATT&CK Enterprise Tactic definition."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    tactic_id: str = Field(min_length=6, max_length=6)
    shortname: str = Field(min_length=1, max_length=64)
    name: str = Field(min_length=1, max_length=128)
    description: str = Field(min_length=1, max_length=MAX_MITRE_DESCRIPTION_LENGTH)
    external_reference: str = Field(min_length=1, max_length=512)
    source_version: str = Field(default=DEFAULT_MITRE_SOURCE_VERSION, min_length=1, max_length=32)

    if PYDANTIC_V2:

        @field_validator("tactic_id", mode="before")
        @classmethod
        def _val_tactic_id(cls, value: Any) -> str:
            return normalize_mitre_tactic_id(value)

        @field_validator("external_reference", mode="before")
        @classmethod
        def _val_ext_ref(cls, value: Any) -> str:
            checked = validate_http_reference_url(value, field_name="external_reference")
            assert checked is not None
            return checked


class MitreTechniqueRecord(BaseModel):
    """
    Canonical validated MITRE ATT&CK Technique or Sub-Technique knowledge record.
    Descriptions are untrusted external data sanitized before persistence or indexing.
    """

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    technique_id: str = Field(min_length=5, max_length=9)
    parent_technique_id: str = Field(min_length=5, max_length=5)
    subtechnique_id: Optional[str] = Field(default=None, min_length=9, max_length=9)
    is_subtechnique: bool = False
    tactics: List[str] = Field(min_length=1, max_length=14)
    tactic_names: List[str] = Field(default_factory=list, max_length=14)
    name: str = Field(min_length=1, max_length=MAX_MITRE_NAME_LENGTH)
    description: str = Field(min_length=1, max_length=MAX_MITRE_DESCRIPTION_LENGTH)
    external_reference: str = Field(min_length=1, max_length=512)
    source_version: str = Field(default=DEFAULT_MITRE_SOURCE_VERSION, min_length=1, max_length=32)
    deprecated: bool = False
    revoked: bool = False
    platforms: List[str] = Field(default_factory=list, max_length=16)
    data_sources: List[str] = Field(default_factory=list, max_length=64)
    related_ioc_ids: List[str] = Field(default_factory=list, max_length=256)
    related_ti_references: List[str] = Field(default_factory=list, max_length=128)
    provenance: MitreKnowledgeProvenance
    untrusted_data_flags: UntrustedTextFlags = Field(default_factory=UntrustedTextFlags)

    if PYDANTIC_V2:

        @field_validator("technique_id", "parent_technique_id", mode="before")
        @classmethod
        def _val_tech_ids(cls, value: Any) -> str:
            return normalize_mitre_technique_id(value)

        @field_validator("subtechnique_id", mode="before")
        @classmethod
        def _val_sub_id(cls, value: Any) -> Optional[str]:
            if value is None:
                return None
            return normalize_mitre_technique_id(value)

        @field_validator("tactics", mode="before")
        @classmethod
        def _val_tactics(cls, value: Any) -> List[str]:
            if not isinstance(value, (list, tuple)) or not value:
                raise ValueError("MITRE technique requires at least one valid tactic")
            deduped: List[str] = []
            seen = set()
            for item in value:
                tid = normalize_mitre_tactic_id(item)
                if tid not in seen:
                    seen.add(tid)
                    deduped.append(tid)
            return deduped

        @field_validator("external_reference", mode="before")
        @classmethod
        def _val_external_ref(cls, value: Any) -> str:
            checked = validate_http_reference_url(value, field_name="external_reference")
            assert checked is not None
            return checked

        @model_validator(mode="after")
        def _enforce_technique_invariants(self) -> "MitreTechniqueRecord":
            parent_expected, sub_expected = split_mitre_technique_id(self.technique_id)
            if self.parent_technique_id != parent_expected:
                raise ValueError(
                    f"parent_technique_id '{self.parent_technique_id}' contradicts '{self.technique_id}'"
                )
            if sub_expected is not None:
                if not self.is_subtechnique or self.subtechnique_id != sub_expected:
                    raise ValueError(
                        f"Sub-technique '{self.technique_id}' requires is_subtechnique=True and matching subtechnique_id"
                    )
            else:
                if self.is_subtechnique or self.subtechnique_id is not None:
                    raise ValueError(
                        f"Parent technique '{self.technique_id}' must not carry subtechnique_id"
                    )
            if not self.tactic_names:
                object.__setattr__(
                    self,
                    "tactic_names",
                    [MITRE_ENTERPRISE_TACTICS[t][1] for t in self.tactics if t in MITRE_ENTERPRISE_TACTICS],
                )
            return self


class MitreExternalReferenceDTO(BaseModel):
    """Canonical external reference entry aligned with frontend MITRE explorer."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    source_name: str = "mitre-attack"
    external_id: Optional[str] = None
    url: Optional[str] = None


class MitreRelatedIOCDTO(BaseModel):
    """Explicit backend-resolved IOC attribution attached to an ATT&CK technique DTO."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    ioc_id: Optional[str] = None
    ioc_type: str
    canonical_value: str
    source: Optional[str] = None
    confidence: Optional[float] = None


class MitreTacticDisplayDTO(BaseModel):
    """Canonical public API DTO for a MITRE ATT&CK tactic aligned with Shreyash UI."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    tactic_id: str
    shortname: str
    name: str
    description: str
    technique_count: int = 0
    external_reference: str
    external_references: List[MitreExternalReferenceDTO] = Field(default_factory=list)
    source_version: str = DEFAULT_MITRE_SOURCE_VERSION


class MitreTechniqueDisplayDTO(BaseModel):
    """Shared display DTO aligned with Shreyash `/mitre` UI views (read-only)."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    technique_id: str
    parent_technique_id: str
    subtechnique_id: Optional[str] = None
    is_subtechnique: bool = False
    tactics: List[str]
    tactic_names: List[str]
    name: str
    description: str
    external_reference: str
    external_references: List[MitreExternalReferenceDTO] = Field(default_factory=list)
    source_version: str
    deprecated: bool = False
    revoked: bool = False
    related_ioc_count: int = 0
    related_ioc_ids: List[str] = Field(default_factory=list)
    related_iocs: List[MitreRelatedIOCDTO] = Field(default_factory=list)
    related_ti_references: List[str] = Field(default_factory=list)
    source_id: str
    is_untrusted_data: bool = True


class MitreKnowledgeChunkContract(BaseModel):
    """
    Shared chunk & provenance projection aligned with DJ's Day 52+ Qdrant RAG pipeline.
    Pranjal defines metadata/text contracts; DJ owns Qdrant collection/embedding storage.
    """

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    chunk_id: str = Field(min_length=1, max_length=128)
    doc_type: str = Field(default="mitre_technique", min_length=1, max_length=32)
    technique_id: str
    parent_technique_id: str
    tactics: List[str]
    source_id: str
    source_version: str
    external_reference: str
    ingested_at: str
    content_sha256: str
    text: str
    is_untrusted_data: bool = True


def build_mitre_record_from_raw(
    raw_record: Dict[str, Any],
    *,
    default_source_id: str = "mitre_attack_enterprise_stix",
    default_source_name: str = "MITRE ATT&CK Enterprise",
    default_source_version: str = DEFAULT_MITRE_SOURCE_VERSION,
    default_ingested_at: str,
) -> MitreTechniqueRecord:
    """Validate and sanitize a raw MITRE technique dictionary into canonical `MitreTechniqueRecord`."""
    if not isinstance(raw_record, dict):
        raise ValueError("MITRE knowledge record must be a JSON object")

    tech_id = normalize_mitre_technique_id(raw_record.get("technique_id"))
    parent_id, sub_id = split_mitre_technique_id(tech_id)
    if raw_record.get("subtechnique_id") is not None:
        explicit_sub = normalize_mitre_technique_id(raw_record.get("subtechnique_id"))
        if explicit_sub != (sub_id or ""):
            raise ValueError(
                f"subtechnique_id '{explicit_sub}' does not match technique_id '{tech_id}'"
            )

    raw_tactics = raw_record.get("tactics") or (
        [raw_record["tactic"]] if raw_record.get("tactic") is not None else []
    )
    if not isinstance(raw_tactics, (list, tuple)) or not raw_tactics:
        raise ValueError(f"MITRE technique '{tech_id}' missing required 'tactics'")
    tactics = [normalize_mitre_tactic_id(t) for t in raw_tactics]
    tactics_dedup: List[str] = []
    for t in tactics:
        if t not in tactics_dedup:
            tactics_dedup.append(t)

    name, name_flags = sanitize_untrusted_threat_text(
        raw_record.get("name"),
        field_name="name",
        max_length=MAX_MITRE_NAME_LENGTH,
    )
    description, desc_flags = sanitize_untrusted_threat_text(
        raw_record.get("description"),
        field_name="description",
        max_length=MAX_MITRE_DESCRIPTION_LENGTH,
    )
    merged_flags = UntrustedTextFlags(
        is_untrusted_data=True,
        html_tags_stripped=name_flags.html_tags_stripped or desc_flags.html_tags_stripped,
        script_content_stripped=name_flags.script_content_stripped or desc_flags.script_content_stripped,
        control_chars_stripped=name_flags.control_chars_stripped or desc_flags.control_chars_stripped,
        secret_redacted=name_flags.secret_redacted or desc_flags.secret_redacted,
        prompt_injection_detected=name_flags.prompt_injection_detected or desc_flags.prompt_injection_detected,
        injection_indicators=sorted(
            set(name_flags.injection_indicators) | set(desc_flags.injection_indicators)
        ),
    )

    ext_ref = raw_record.get("external_reference") or default_mitre_external_reference(tech_id)
    source_id = str(raw_record.get("source_id") or default_source_id).strip()
    source_name = str(raw_record.get("source_name") or default_source_name).strip()
    source_version = str(raw_record.get("source_version") or default_source_version).strip()
    ingested_at = normalize_utc_timestamp_strict(
        raw_record.get("ingested_at") or default_ingested_at,
        field_name="ingested_at",
    )
    content_hash = "sha256:" + hashlib.sha256(
        f"{tech_id}|{source_version}|{name}|{description}".encode("utf-8")
    ).hexdigest()

    platforms = normalize_tag_list(raw_record.get("platforms") or [], field_name="platforms", max_items=16)
    data_sources = normalize_tag_list(raw_record.get("data_sources") or [], field_name="data_sources", max_items=64)
    related_iocs = normalize_tag_list(raw_record.get("related_ioc_ids") or [], field_name="related_ioc_ids", max_items=256)
    related_ti_refs: List[str] = []
    for ref in (raw_record.get("related_ti_references") or [])[:128]:
        if isinstance(ref, str) and ref.strip() and not has_unsafe_control_chars(ref):
            cleaned_ref, _ = sanitize_untrusted_threat_text(
                ref, field_name="related_ti_references", max_length=256, allow_empty=True
            )
            if cleaned_ref and cleaned_ref not in related_ti_refs:
                related_ti_refs.append(cleaned_ref)

    return MitreTechniqueRecord(
        technique_id=tech_id,
        parent_technique_id=parent_id,
        subtechnique_id=sub_id,
        is_subtechnique=(sub_id is not None),
        tactics=tactics_dedup,
        tactic_names=[MITRE_ENTERPRISE_TACTICS[t][1] for t in tactics_dedup],
        name=name,
        description=description,
        external_reference=ext_ref,
        source_version=source_version,
        deprecated=bool(raw_record.get("deprecated", False)),
        revoked=bool(raw_record.get("revoked", False)),
        platforms=platforms,
        data_sources=data_sources,
        related_ioc_ids=related_iocs,
        related_ti_references=related_ti_refs,
        provenance=MitreKnowledgeProvenance(
            source_id=source_id,
            source_name=source_name,
            external_id=str(raw_record.get("external_id") or tech_id).strip(),
            reference_url=ext_ref,
            source_version=source_version,
            ingested_at=ingested_at,
            content_hash=content_hash,
        ),
        untrusted_data_flags=merged_flags,
    )
