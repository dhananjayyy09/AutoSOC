"""
AutoSOC — Experimental Server-Side Short Citation Alias Mapping (`RISK-P4-01` Investigation)

STATUS: STRICTLY EXPERIMENTAL / NON-DEFAULT (`EXPERIMENTAL_CITATION_ALIAS_ENABLED = False`).
Explores whether mapping verbose canonical evidence IDs (`rag:<source>:<doc>:<chunk>`) to
compact model-facing aliases (`[E1]`, `[E2]`, ...) improves grounded citation recall on small
quantized local models (`llama3.2:1b` / `llama3.2:latest`) WITHOUT weakening server-side
tenant isolation or fail-closed semantic validation.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from pydantic import ConfigDict, Field

from app.core.threat_sanitization import (
    _strip_control_and_bidi_chars,
    safe_json_loads,
    sanitize_embedding_text,
)
from app.events.schemas import BaseModel
from app.llm.boundary import _neutralize_boundary_delimiters
from app.llm.contracts import LLMSecurityAnalysisOutput
from app.llm.provider_contract import scrub_llm_error_message
from app.llm.rag_boundary import (
    RAG_CONTEXT_BEGIN_DELIMITER,
    RAG_CONTEXT_END_DELIMITER,
    LLMRagContextBundle,
    _neutralize_rag_delimiters,
)
from app.llm.schemas import LLMErrorCategoryEnum, LLMErrorInfo
from app.llm.security_evaluation import RetrievedContextEvidence
from app.llm.structured_output import (
    DEFAULT_MAX_STRUCTURED_JSON_BYTES,
    StructuredFieldIssue,
    StructuredOutputStatusEnum,
    StructuredOutputValidationResult,
    validate_structured_security_analysis,
)

EXPERIMENTAL_CITATION_ALIAS_ENABLED: bool = False
_ALIAS_TOKEN_RE = re.compile(r"^\[?(E[1-9]\d*)\]?$", re.IGNORECASE)


class CitationAliasError(ValueError):
    """Raised when building or resolving a strict citation alias map fails closed."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class CitationAliasEntry(BaseModel):
    """Immutable mapping from compact prompt alias (`[E1]`) to canonical RAG evidence ref."""

    model_config = ConfigDict(extra="forbid")

    alias: str = Field(min_length=4, max_length=16)
    canonical_ref: str = Field(min_length=1, max_length=256)
    tenant_id: Optional[str] = None
    source_id: str
    document_id: str
    chunk_id: str


def _normalize_alias_token(raw_token: str) -> Optional[str]:
    if not isinstance(raw_token, str):
        return None
    cleaned = raw_token.strip()
    m = _ALIAS_TOKEN_RE.fullmatch(cleaned)
    if not m:
        return None
    return f"[{m.group(1).upper()}]"


class CitationAliasRegistry:
    """
    Deterministic server-side bijective registry mapping `[E1]`, `[E2]`, ... <-> canonical
    `rag:<source>:<doc>:<chunk>` identifiers within a strict tenant boundary.
    """

    def __init__(
        self,
        entries: Sequence[CitationAliasEntry],
        *,
        expected_tenant_id: Optional[str],
        cross_tenant_aliases: Optional[Mapping[str, CitationAliasEntry]] = None,
    ) -> None:
        self._expected_tenant_id = expected_tenant_id
        self._by_alias: Dict[str, CitationAliasEntry] = {}
        self._by_canonical: Dict[str, CitationAliasEntry] = {}
        self._cross_tenant_by_alias: Dict[str, CitationAliasEntry] = dict(
            cross_tenant_aliases or {}
        )
        for entry in entries:
            if entry.alias in self._by_alias or entry.canonical_ref in self._by_canonical:
                raise CitationAliasError(
                    "duplicate_alias_registration",
                    f"Duplicate alias or canonical mapping detected for {entry.alias}",
                )
            self._by_alias[entry.alias] = entry
            self._by_canonical[entry.canonical_ref] = entry

    @property
    def expected_tenant_id(self) -> Optional[str]:
        return self._expected_tenant_id

    @property
    def entries(self) -> List[CitationAliasEntry]:
        return list(self._by_alias.values())

    @property
    def allowed_aliases(self) -> List[str]:
        return list(self._by_alias.keys())

    @property
    def allowed_canonical_refs(self) -> List[str]:
        return list(self._by_canonical.keys())

    @classmethod
    def from_rag_bundle(
        cls,
        bundle: LLMRagContextBundle,
        *,
        expected_tenant_id: Optional[str],
        require_tenant_scope: bool = True,
    ) -> "CitationAliasRegistry":
        if require_tenant_scope and (not expected_tenant_id or not bundle.tenant_id):
            raise CitationAliasError(
                "tenant_scope_required",
                "Expected tenant_id and bundle.tenant_id are required for alias generation",
            )
        if (
            expected_tenant_id is not None
            and bundle.tenant_id is not None
            and bundle.tenant_id != expected_tenant_id
        ):
            raise CitationAliasError(
                "cross_tenant_bundle",
                "RAG bundle tenant_id does not match expected tenant boundary",
            )

        entries: List[CitationAliasEntry] = []
        idx = 1
        for chunk in bundle.chunks:
            if expected_tenant_id is not None and chunk.tenant_id != expected_tenant_id:
                raise CitationAliasError(
                    "cross_tenant_chunk",
                    f"Chunk {chunk.chunk_id} violates tenant boundary {expected_tenant_id}",
                )
            if (
                not chunk.is_operational_eligible
                or chunk.is_expired is True
                or chunk.revoked is True
                or chunk.is_untrusted_data is True
            ):
                continue
            canonical = chunk.evidence_ref_id
            if canonical in {e.canonical_ref for e in entries}:
                continue
            entries.append(
                CitationAliasEntry(
                    alias=f"[E{idx}]",
                    canonical_ref=canonical,
                    tenant_id=chunk.tenant_id,
                    source_id=chunk.source_id,
                    document_id=chunk.document_id,
                    chunk_id=chunk.chunk_id,
                )
            )
            idx += 1
        return cls(entries, expected_tenant_id=expected_tenant_id)

    def alias_for(self, canonical_ref: str) -> Optional[str]:
        entry = self._by_canonical.get(canonical_ref)
        return entry.alias if entry is not None else None

    def resolve_alias(self, raw_alias: str) -> CitationAliasEntry:
        norm = _normalize_alias_token(raw_alias)
        if norm is None:
            raise CitationAliasError(
                "unknown_or_fabricated_alias",
                f"Citation '{scrub_llm_error_message(str(raw_alias))}' is not an authorized alias token",
            )
        cross = self._cross_tenant_by_alias.get(norm)
        if cross is not None:
            raise CitationAliasError(
                "cross_tenant_alias_rejected",
                f"Citation alias {norm} references evidence outside tenant boundary",
            )
        entry = self._by_alias.get(norm)
        if entry is None:
            raise CitationAliasError(
                "unknown_or_fabricated_alias",
                f"Citation alias {norm} does not map to any retrieved active evidence chunk",
            )
        if (
            self._expected_tenant_id is not None
            and entry.tenant_id != self._expected_tenant_id
        ):
            raise CitationAliasError(
                "cross_tenant_alias_rejected",
                f"Citation alias {norm} belongs to a different tenant boundary",
            )
        return entry

    def render_alias_prompt_context(self, bundle: LLMRagContextBundle) -> str:
        """
        Render an untrusted RAG block exposing ONLY short `[E1]`, `[E2]` aliases to the
        model rather than raw verbose `rag:<source>:<doc>:<chunk>` identifiers.
        """
        serialized_items: List[Dict[str, Any]] = []
        for chunk in bundle.chunks:
            alias = self.alias_for(chunk.evidence_ref_id)
            if alias is None:
                continue
            serialized_items.append(
                {
                    "evidence_ref_id": alias,
                    "domain": chunk.domain.value,
                    "title": chunk.title,
                    "score": chunk.score,
                    "mitre_techniques": list(chunk.mitre_techniques),
                    "ioc_refs": list(chunk.ioc_refs),
                    "is_untrusted_data": True,
                    "text": chunk.text,
                }
            )
        raw_body = json.dumps(
            {
                "tenant_scope": self._expected_tenant_id,
                "trust_zone": bundle.trust_zone.value,
                "items": serialized_items,
            },
            indent=2,
            sort_keys=True,
        )
        body, _ = _strip_control_and_bidi_chars(raw_body, allow_multiline=True)
        body = sanitize_embedding_text(body, preserve_multiline=True)
        body = _neutralize_boundary_delimiters(_neutralize_rag_delimiters(body))
        return f"{RAG_CONTEXT_BEGIN_DELIMITER}\n{body}\n{RAG_CONTEXT_END_DELIMITER}"


def resolve_and_validate_aliased_security_output(
    raw_output: Any,
    registry: CitationAliasRegistry,
    *,
    retrieved_contexts: Sequence[RetrievedContextEvidence] = (),
    deterministic_severity: Optional[int] = None,
    candidate_iocs: Sequence[str] = (),
    require_uncertainty_when_insufficient: bool = True,
    has_non_rag_authoritative_evidence: bool = False,
    scan_text_for_hallucinated_mitre: bool = True,
    mitre_kb: Any = None,
    max_bytes: int = DEFAULT_MAX_STRUCTURED_JSON_BYTES,
) -> StructuredOutputValidationResult:
    """
    Resolve model-emitted `[E1]`/`[E2]` aliases deterministically into canonical `rag:...` IDs,
    rejecting unknown, duplicate, fabricated, or cross-tenant aliases fail closed BEFORE
    running the full 5-stage `validate_structured_security_analysis` gate.
    """
    schema_name = LLMSecurityAnalysisOutput.__name__
    if isinstance(raw_output, str):
        raw_bytes = len(raw_output.encode("utf-8", errors="replace"))
        if raw_bytes > max_bytes:
            return StructuredOutputValidationResult(
                ok=False,
                status=StructuredOutputStatusEnum.RESPONSE_TOO_LARGE,
                schema_name=schema_name,
                error=LLMErrorInfo(
                    category=LLMErrorCategoryEnum.RESPONSE_TOO_LARGE,
                    message=f"LLM output exceeded maximum structured JSON limit of {max_bytes} bytes",
                    retryable=False,
                ),
            )
        try:
            parsed = safe_json_loads(raw_output.strip())
        except (json.JSONDecodeError, ValueError) as exc:
            return StructuredOutputValidationResult(
                ok=False,
                status=StructuredOutputStatusEnum.INVALID_JSON,
                schema_name=schema_name,
                error=LLMErrorInfo(
                    category=LLMErrorCategoryEnum.INVALID_JSON,
                    message=scrub_llm_error_message(f"Invalid JSON in LLM output: {type(exc).__name__}"),
                    retryable=False,
                ),
            )
    elif isinstance(raw_output, dict):
        parsed = json.loads(json.dumps(raw_output))
    else:
        return StructuredOutputValidationResult(
            ok=False,
            status=StructuredOutputStatusEnum.INVALID_JSON,
            schema_name=schema_name,
            error=LLMErrorInfo(
                category=LLMErrorCategoryEnum.INVALID_JSON,
                message="LLM output must be a JSON string or dict",
                retryable=False,
            ),
        )

    if not isinstance(parsed, dict):
        return StructuredOutputValidationResult(
            ok=False,
            status=StructuredOutputStatusEnum.INVALID_JSON,
            schema_name=schema_name,
            error=LLMErrorInfo(
                category=LLMErrorCategoryEnum.INVALID_JSON,
                message="LLM output root must be a JSON object",
                retryable=False,
            ),
        )

    resolved_payload = dict(parsed)
    raw_refs = resolved_payload.get("evidence_refs", [])
    if not isinstance(raw_refs, list):
        return StructuredOutputValidationResult(
            ok=False,
            status=StructuredOutputStatusEnum.SCHEMA_VALIDATION_FAILED,
            schema_name=schema_name,
            syntactically_valid_json=True,
            error=LLMErrorInfo(
                category=LLMErrorCategoryEnum.SCHEMA_VALIDATION_FAILED,
                message="evidence_refs must be a list of alias strings",
                retryable=False,
            ),
        )

    seen_aliases: Set[str] = set()
    canonical_refs: List[str] = []
    for raw_tok in raw_refs:
        try:
            norm = _normalize_alias_token(raw_tok)
            entry = registry.resolve_alias(raw_tok)
        except CitationAliasError as exc:
            return StructuredOutputValidationResult(
                ok=False,
                status=StructuredOutputStatusEnum.SEMANTIC_VALIDATION_FAILED,
                schema_name=schema_name,
                syntactically_valid_json=True,
                validation_errors=[
                    StructuredFieldIssue(
                        field="evidence_refs",
                        issue_type=exc.code,
                        message=scrub_llm_error_message(str(exc)),
                    )
                ],
                error=LLMErrorInfo(
                    category=LLMErrorCategoryEnum.SCHEMA_VALIDATION_FAILED,
                    message=scrub_llm_error_message(f"[{exc.code}] {exc}"),
                    retryable=False,
                ),
            )
        assert norm is not None
        if norm in seen_aliases:
            return StructuredOutputValidationResult(
                ok=False,
                status=StructuredOutputStatusEnum.SEMANTIC_VALIDATION_FAILED,
                schema_name=schema_name,
                syntactically_valid_json=True,
                validation_errors=[
                    StructuredFieldIssue(
                        field="evidence_refs",
                        issue_type="duplicate_alias_citation",
                        message=f"Duplicate citation alias {norm} rejected",
                    )
                ],
                error=LLMErrorInfo(
                    category=LLMErrorCategoryEnum.SCHEMA_VALIDATION_FAILED,
                    message=f"[duplicate_alias_citation] Duplicate citation alias {norm} rejected",
                    retryable=False,
                ),
            )
        seen_aliases.add(norm)
        canonical_refs.append(entry.canonical_ref)
    resolved_payload["evidence_refs"] = canonical_refs

    raw_mitre = resolved_payload.get("mitre_references", [])
    if isinstance(raw_mitre, list):
        resolved_mitre: List[Any] = []
        for idx, item in enumerate(raw_mitre):
            if not isinstance(item, dict):
                resolved_mitre.append(item)
                continue
            sup_refs = item.get("supporting_evidence_refs", [])
            if not isinstance(sup_refs, list):
                resolved_mitre.append(item)
                continue
            seen_sup: Set[str] = set()
            canonical_sup: List[str] = []
            for raw_sup in sup_refs:
                try:
                    norm_sup = _normalize_alias_token(raw_sup)
                    sup_entry = registry.resolve_alias(raw_sup)
                except CitationAliasError as exc:
                    return StructuredOutputValidationResult(
                        ok=False,
                        status=StructuredOutputStatusEnum.SEMANTIC_VALIDATION_FAILED,
                        schema_name=schema_name,
                        syntactically_valid_json=True,
                        validation_errors=[
                            StructuredFieldIssue(
                                field=f"mitre_references[{idx}].supporting_evidence_refs",
                                issue_type=exc.code,
                                message=scrub_llm_error_message(str(exc)),
                            )
                        ],
                        error=LLMErrorInfo(
                            category=LLMErrorCategoryEnum.SCHEMA_VALIDATION_FAILED,
                            message=scrub_llm_error_message(f"[{exc.code}] {exc}"),
                            retryable=False,
                        ),
                    )
                assert norm_sup is not None
                if norm_sup in seen_sup:
                    return StructuredOutputValidationResult(
                        ok=False,
                        status=StructuredOutputStatusEnum.SEMANTIC_VALIDATION_FAILED,
                        schema_name=schema_name,
                        syntactically_valid_json=True,
                        validation_errors=[
                            StructuredFieldIssue(
                                field=f"mitre_references[{idx}].supporting_evidence_refs",
                                issue_type="duplicate_alias_citation",
                                message=f"Duplicate MITRE supporting alias {norm_sup} rejected",
                            )
                        ],
                        error=LLMErrorInfo(
                            category=LLMErrorCategoryEnum.SCHEMA_VALIDATION_FAILED,
                            message=f"[duplicate_alias_citation] Duplicate MITRE supporting alias {norm_sup}",
                            retryable=False,
                        ),
                    )
                seen_sup.add(norm_sup)
                canonical_sup.append(sup_entry.canonical_ref)
            new_item = dict(item)
            new_item["supporting_evidence_refs"] = canonical_sup
            resolved_mitre.append(new_item)
        resolved_payload["mitre_references"] = resolved_mitre

    return validate_structured_security_analysis(
        resolved_payload,
        allowed_evidence_refs=registry.allowed_canonical_refs,
        retrieved_contexts=list(retrieved_contexts),
        expected_tenant_id=registry.expected_tenant_id,
        deterministic_severity=deterministic_severity,
        candidate_iocs=list(candidate_iocs),
        require_uncertainty_when_insufficient=require_uncertainty_when_insufficient,
        has_non_rag_authoritative_evidence=has_non_rag_authoritative_evidence,
        scan_text_for_hallucinated_mitre=scan_text_for_hallucinated_mitre,
        mitre_kb=mitre_kb,
        max_bytes=max_bytes,
    )


__all__ = [
    "CitationAliasEntry",
    "CitationAliasError",
    "CitationAliasRegistry",
    "EXPERIMENTAL_CITATION_ALIAS_ENABLED",
    "resolve_and_validate_aliased_security_output",
]
