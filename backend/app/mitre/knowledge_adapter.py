"""
AutoSOC — Phase 3 Week 8 Day 52: Deterministic MITRE-to-Knowledge Document Adapter.

Converts validated MITRE ATT&CK Enterprise tactics and techniques into canonical
`KnowledgeDocumentInput` payloads (`domain=KnowledgeDomainEnum.MITRE_ATTACK`,
`external_id=<canonical ATT&CK ID>`) and routes them directly into DJ's existing
`KnowledgeIngestionService`.

Security & Integrity Guarantees (REQ-OUTPUT-004):
  - Validates every tactic & technique ID strictly against `MitreAttackKnowledgeBase`;
    unknown, malformed, or hallucinated IDs raise explicit `ValueError`.
  - Validates external reference URLs via `validate_http_reference_url` (blocks
    `javascript:`, `data:`, `vbscript:`, `file:`, and credentialed URLs).
  - Preserves parent/sub-technique relationships, provenance, and `source_version`
    deterministically without inventing relationships or invoking LLMs.
  - Marks all imported threat descriptions explicitly as untrusted content.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Dict, List, Optional, Sequence, Union

from pydantic import BaseModel, ConfigDict, Field

from app.core.threat_sanitization import (
    sanitize_untrusted_threat_text,
    validate_http_reference_url,
)
from app.mitre.contracts import (
    MitreTacticRecord,
    MitreTechniqueRecord,
    normalize_mitre_tactic_id,
    normalize_mitre_technique_id,
    split_mitre_technique_id,
)
from app.mitre.knowledge import MitreAttackKnowledgeBase

if TYPE_CHECKING:
    from app.knowledge.contracts import KnowledgeDocumentInput, KnowledgeIngestResult
    from app.knowledge.ingestion import KnowledgeIngestionService
    from app.threat_intelligence.feed_contracts import MITRETacticRef, MITRETechniqueRef

_DEFAULT_TENANT_ID = "default"


class MitreKnowledgeBatchIngestSummary(BaseModel):
    """Structured summary of routing validated MITRE KB records into `KnowledgeIngestionService`."""

    model_config = ConfigDict(extra="forbid")

    total_candidates: int = Field(default=0, ge=0)
    ingested_count: int = Field(default=0, ge=0)
    deduplicated_count: int = Field(default=0, ge=0)
    skipped_disabled_count: int = Field(default=0, ge=0)
    failed_count: int = Field(default=0, ge=0)
    document_ids: List[str] = Field(default_factory=list)
    results: List[Any] = Field(default_factory=list)


def _sanitize_reference_urls(
    raw_urls: Sequence[Optional[str]], *, strict: bool = False
) -> List[str]:
    """Validate and deduplicate external HTTP(S) reference URLs deterministically."""
    clean: List[str] = []
    for raw in raw_urls:
        if not raw or not isinstance(raw, str):
            continue
        try:
            validated = validate_http_reference_url(raw, field_name="mitre.external_reference")
        except ValueError:
            if strict:
                raise
            continue
        if validated and validated not in clean:
            clean.append(validated)
    return sorted(clean)


class MitreToKnowledgeAdapter:
    """
    Deterministic adapter converting validated MITRE ATT&CK tactic and technique
    records into `KnowledgeDocumentInput` objects backed by `MitreAttackKnowledgeBase`.
    """

    def __init__(self, knowledge_base: Optional[MitreAttackKnowledgeBase] = None) -> None:
        self._kb = (
            knowledge_base
            if knowledge_base is not None
            else MitreAttackKnowledgeBase(load_defaults=True)
        )

    @property
    def knowledge_base(self) -> MitreAttackKnowledgeBase:
        return self._kb

    def _resolve_validated_technique(
        self,
        technique: Union[str, MitreTechniqueRecord, "MITRETechniqueRef"],
        *,
        allow_revoked: bool = True,
        allow_deprecated: bool = True,
    ) -> MitreTechniqueRecord:
        """
        Validate any technique input strictly against `MitreAttackKnowledgeBase` (REQ-OUTPUT-004).
        Rejects unknown/hallucinated technique or tactic IDs cleanly.
        """
        if isinstance(technique, str):
            canon_id = normalize_mitre_technique_id(technique)
            rec = self._kb.get_technique(canon_id)
            if rec is None:
                raise ValueError(
                    f"Unknown MITRE ATT&CK technique '{canon_id}' rejected by REQ-OUTPUT-004"
                )
        elif hasattr(technique, "to_mitre_technique_record"):
            canon_id = normalize_mitre_technique_id(technique.technique_id)
            rec_in_kb = self._kb.get_technique(canon_id)
            if rec_in_kb is None:
                raise ValueError(
                    f"Unknown MITRE ATT&CK technique '{canon_id}' rejected by REQ-OUTPUT-004"
                )
            rec = technique.to_mitre_technique_record(
                # pyrefly: ignore[unexpected-keyword]
                source_id=rec_in_kb.provenance.source_id,
                # pyrefly: ignore[unexpected-keyword]
                source_name=rec_in_kb.provenance.source_name,
                ingested_at=rec_in_kb.provenance.ingested_at,
            )
            # Validate supplied tactics against authoritative KB record without inventing links
            for tac_id in rec.tactics:
                if self._kb.get_tactic(tac_id) is None:
                    raise ValueError(f"Unknown MITRE ATT&CK tactic '{tac_id}'")
            if set(rec.tactics) - set(rec_in_kb.tactics):
                raise ValueError(
                    f"Unverified tactic relationship supplied for technique '{canon_id}'"
                )
        elif isinstance(technique, MitreTechniqueRecord):
            canon_id = normalize_mitre_technique_id(technique.technique_id)
            rec_in_kb = self._kb.get_technique(canon_id)
            if rec_in_kb is None:
                raise ValueError(
                    f"Unknown MITRE ATT&CK technique '{canon_id}' rejected by REQ-OUTPUT-004"
                )
            for tac_id in technique.tactics:
                if self._kb.get_tactic(tac_id) is None:
                    raise ValueError(f"Unknown MITRE ATT&CK tactic '{tac_id}'")
            expected_parent, expected_sub = split_mitre_technique_id(canon_id)
            if technique.parent_technique_id != expected_parent or (
                technique.is_subtechnique and technique.subtechnique_id != expected_sub
            ):
                raise ValueError(
                    f"Inconsistent parent/sub-technique relationship for '{canon_id}'"
                )
            rec = technique
        else:
            raise TypeError(
                "technique must be a canonical ATT&CK ID string, MitreTechniqueRecord, or MITRETechniqueRef"
            )

        if rec.revoked and not allow_revoked:
            raise ValueError(f"MITRE ATT&CK technique '{rec.technique_id}' is revoked")
        if rec.deprecated and not allow_deprecated:
            raise ValueError(f"MITRE ATT&CK technique '{rec.technique_id}' is deprecated")
        return rec

    def _resolve_validated_tactic(
        self, tactic: Union[str, MitreTacticRecord, "MITRETacticRef"]
    ) -> MitreTacticRecord:
        if isinstance(tactic, str):
            canon_id = normalize_mitre_tactic_id(tactic)
            tac = self._kb.get_tactic(canon_id)
            if tac is None:
                raise ValueError(f"Unknown MITRE ATT&CK tactic '{canon_id}'")
            return tac
        if hasattr(tactic, "to_mitre_tactic_record"):
            canon_id = normalize_mitre_tactic_id(tactic.tactic_id)
            kb_tac = self._kb.get_tactic(canon_id)
            if kb_tac is None:
                raise ValueError(f"Unknown MITRE ATT&CK tactic '{canon_id}'")
            return tactic.to_mitre_tactic_record()
        if isinstance(tactic, MitreTacticRecord):
            canon_id = normalize_mitre_tactic_id(tactic.tactic_id)
            kb_tac = self._kb.get_tactic(canon_id)
            if kb_tac is None:
                raise ValueError(f"Unknown MITRE ATT&CK tactic '{canon_id}'")
            return tactic
        raise TypeError("tactic must be a tactic ID string, MitreTacticRecord, or MITRETacticRef")

    def technique_to_knowledge_document(
        self,
        technique: Union[str, MitreTechniqueRecord, "MITRETechniqueRef"],
        *,
        tenant_id: str = _DEFAULT_TENANT_ID,
        allow_revoked: bool = True,
        allow_deprecated: bool = True,
        extra_reference_urls: Sequence[Optional[str]] = (),
    ) -> "KnowledgeDocumentInput":
        """
        Convert one validated MITRE ATT&CK technique/sub-technique into `KnowledgeDocumentInput`
        with `domain=KnowledgeDomainEnum.MITRE_ATTACK` and `external_id=rec.technique_id`.
        """
        from app.knowledge.contracts import (
            KnowledgeDomainEnum,
            KnowledgeDocumentInput,
            KnowledgeDocumentMetadata,
        )

        rec = self._resolve_validated_technique(
            technique,
            allow_revoked=allow_revoked,
            allow_deprecated=allow_deprecated,
        )

        # Deterministic sorted tactics & parent/sub-technique relationship representation
        tactic_pairs: List[str] = []
        for tid in sorted(set(rec.tactics)):
            tac_obj = self._kb.get_tactic(tid)
            tname = tac_obj.name if tac_obj is not None else tid
            tactic_pairs.append(f"{tid} ({tname})")
        tactic_summary = ", ".join(tactic_pairs)

        validated_refs = _sanitize_reference_urls(
            [rec.external_reference, *extra_reference_urls]
        )
        primary_uri = validated_refs[0] if validated_refs else None

        safe_name, _ = sanitize_untrusted_threat_text(
            rec.name, field_name="mitre.name", max_length=256
        )
        safe_desc, _ = sanitize_untrusted_threat_text(
            rec.description, field_name="mitre.description", max_length=4096
        )
        platforms_sorted = sorted({p.strip() for p in rec.platforms if p and p.strip()})

        rel_lines = [
            f"Parent Technique: {rec.parent_technique_id}",
            f"Sub-Technique: {rec.subtechnique_id or 'none'}",
        ]
        if platforms_sorted:
            rel_lines.append(f"Platforms: {', '.join(platforms_sorted)}")
        if validated_refs:
            rel_lines.append(f"References: {', '.join(validated_refs)}")

        body = (
            f"MITRE ATT&CK {rec.technique_id}: {safe_name}\n"
            f"[UNTRUSTED_THREAT_INTELLIGENCE_CONTENT]\n\n"
            f"Tactics: {tactic_summary}\n"
            + "\n".join(rel_lines)
            + f"\nSource Version: {rec.source_version}\n"
            + f"Description: {safe_desc}"
        )

        extra_meta: Dict[str, Any] = {
            "mitre_object_type": "technique",
            "parent_technique_id": rec.parent_technique_id,
            "is_subtechnique": rec.is_subtechnique,
            "deprecated": rec.deprecated,
            "source_name": rec.provenance.source_name,
            "reference_urls": validated_refs,
        }
        if rec.subtechnique_id is not None:
            extra_meta["subtechnique_id"] = rec.subtechnique_id

        return KnowledgeDocumentInput(
            metadata=KnowledgeDocumentMetadata(
                source_id=rec.provenance.source_id,
                external_id=rec.technique_id,
                title=f"MITRE ATT&CK {rec.technique_id}: {safe_name}",
                domain=KnowledgeDomainEnum.MITRE_ATTACK,
                source_uri=primary_uri,
                tenant_id=tenant_id,
                mitre_tactics=sorted(set(rec.tactics)),
                mitre_techniques=sorted({rec.parent_technique_id, rec.technique_id}),
                ioc_refs=sorted(set(rec.related_ioc_ids))[:64],
                tags=platforms_sorted[:16],
                collected_at=rec.provenance.ingested_at,
                source_version=rec.source_version,
                is_expired=False,
                revoked=rec.revoked,
                is_untrusted_data=True,
            ),
            content=body,
            extra_metadata=extra_meta,
        )

    def tactic_to_knowledge_document(
        self,
        tactic: Union[str, MitreTacticRecord, "MITRETacticRef"],
        *,
        tenant_id: str = _DEFAULT_TENANT_ID,
        source_id: str = "mitre_attack_enterprise_stix",
        collected_at: str = "2026-12-06T00:00:00.000Z",
        extra_reference_urls: Sequence[Optional[str]] = (),
    ) -> "KnowledgeDocumentInput":
        """
        Convert one validated MITRE ATT&CK tactic into `KnowledgeDocumentInput`
        with `domain=KnowledgeDomainEnum.MITRE_ATTACK` and `external_id=tac.tactic_id`.
        """
        from app.knowledge.contracts import (
            KnowledgeDomainEnum,
            KnowledgeDocumentInput,
            KnowledgeDocumentMetadata,
        )

        tac = self._resolve_validated_tactic(tactic)
        validated_refs = _sanitize_reference_urls(
            [tac.external_reference, *extra_reference_urls]
        )
        primary_uri = validated_refs[0] if validated_refs else None

        safe_name, _ = sanitize_untrusted_threat_text(
            tac.name, field_name="mitre.tactic.name", max_length=128
        )
        safe_desc, _ = sanitize_untrusted_threat_text(
            tac.description or f"MITRE ATT&CK Enterprise tactic {tac.tactic_id} ({tac.shortname})",
            field_name="mitre.tactic.description",
            max_length=2000,
        )

        body = (
            f"MITRE ATT&CK Tactic {tac.tactic_id}: {safe_name} ({tac.shortname})\n"
            f"[UNTRUSTED_THREAT_INTELLIGENCE_CONTENT]\n\n"
            f"Source Version: {tac.source_version}\n"
            + (f"References: {', '.join(validated_refs)}\n" if validated_refs else "")
            + f"Description: {safe_desc}"
        )

        return KnowledgeDocumentInput(
            metadata=KnowledgeDocumentMetadata(
                source_id=source_id,
                external_id=tac.tactic_id,
                title=f"MITRE ATT&CK {tac.tactic_id}: {safe_name}",
                domain=KnowledgeDomainEnum.MITRE_ATTACK,
                source_uri=primary_uri,
                tenant_id=tenant_id,
                mitre_tactics=[tac.tactic_id],
                mitre_techniques=[],
                ioc_refs=[],
                tags=["tactic", tac.shortname],
                collected_at=collected_at,
                source_version=tac.source_version,
                is_expired=False,
                revoked=False,
                is_untrusted_data=True,
            ),
            content=body,
            extra_metadata={
                "mitre_object_type": "tactic",
                "shortname": tac.shortname,
                "reference_urls": validated_refs,
            },
        )

    def build_knowledge_documents(
        self,
        *,
        include_tactics: bool = True,
        include_techniques: bool = True,
        include_revoked: bool = False,
        technique_ids: Optional[Sequence[str]] = None,
        tactic_ids: Optional[Sequence[str]] = None,
        tenant_id: str = _DEFAULT_TENANT_ID,
    ) -> List["KnowledgeDocumentInput"]:
        """Build deterministically ordered `KnowledgeDocumentInput` documents for validated MITRE records."""
        docs: List[Any] = []
        if include_tactics:
            if tactic_ids is not None:
                target_tactics = sorted({normalize_mitre_tactic_id(t) for t in tactic_ids})
            else:
                target_tactics = sorted(self._kb.tactics.keys())
            for tid in target_tactics:
                docs.append(
                    self.tactic_to_knowledge_document(
                        tid,
                        tenant_id=tenant_id,
                        source_id="mitre_attack_enterprise_stix",
                    )
                )

        if include_techniques:
            if technique_ids is not None:
                target_techs = sorted({normalize_mitre_technique_id(t) for t in technique_ids})
                for tid in target_techs:
                    # Strictly reject unknown or hallucinated technique IDs (REQ-OUTPUT-004)
                    docs.append(
                        self.technique_to_knowledge_document(
                            tid,
                            tenant_id=tenant_id,
                            allow_revoked=include_revoked,
                        )
                    )
            else:
                all_techs = sorted(
                    self._kb.techniques.values(), key=lambda r: r.technique_id
                )
                for rec in all_techs:
                    if not include_revoked and rec.revoked:
                        continue
                    docs.append(
                        self.technique_to_knowledge_document(
                            rec,
                            tenant_id=tenant_id,
                            allow_revoked=include_revoked,
                        )
                    )
        return docs

    async def ingest_into_knowledge_service(
        self,
        knowledge_service: "KnowledgeIngestionService",
        *,
        include_tactics: bool = True,
        include_techniques: bool = True,
        include_revoked: bool = False,
        technique_ids: Optional[Sequence[str]] = None,
        tactic_ids: Optional[Sequence[str]] = None,
        tenant_id: str = _DEFAULT_TENANT_ID,
    ) -> MitreKnowledgeBatchIngestSummary:
        """
        Ingest validated MITRE knowledge documents through DJ's existing
        `KnowledgeIngestionService` (respecting `KNOWLEDGE_RAG_ENABLED` gating cleanly).
        """
        from app.knowledge.contracts import KnowledgeIngestStatusEnum

        docs = self.build_knowledge_documents(
            include_tactics=include_tactics,
            include_techniques=include_techniques,
            include_revoked=include_revoked,
            technique_ids=technique_ids,
            tactic_ids=tactic_ids,
            tenant_id=tenant_id,
        )
        summary = MitreKnowledgeBatchIngestSummary(total_candidates=len(docs))
        if not docs:
            return summary

        if not knowledge_service.enabled:
            first_res = await knowledge_service.ingest_document(docs[0])
            summary.skipped_disabled_count = len(docs)
            summary.results = [first_res]
            return summary

        for doc in docs:
            res = await knowledge_service.ingest_document(doc)
            summary.results.append(res)
            if res.document_id:
                summary.document_ids.append(res.document_id)
            if res.status == KnowledgeIngestStatusEnum.INGESTED:
                summary.ingested_count += 1
            elif res.status == KnowledgeIngestStatusEnum.DEDUPLICATED:
                summary.deduplicated_count += 1
            elif res.status == KnowledgeIngestStatusEnum.SKIPPED_DISABLED:
                summary.skipped_disabled_count += 1
            else:
                summary.failed_count += 1
        return summary
