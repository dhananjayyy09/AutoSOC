"""
AutoSOC - Phase 4 Day 80 Knowledge RAG Integration Boundary

Connects future LLM consumers cleanly to the existing Phase 3 `RAGRetrievalService`
without duplicating Qdrant storage, embedding adapters, or retrieval scoring rules.

Design Guarantees:
  - Retrieval runs cleanly separated from LLM generation
  - Tenant isolation strictly enforced and validated against chunk payloads
  - Source IDs, document IDs, chunk provenance, MITRE/IOC tags, and
    `RetrievalChunkContextMetadata` are preserved verbatim
  - Retrieved chunks remain explicitly marked untrusted and scanned for
    prompt-injection patterns with boundary delimiters neutralized
  - Production `DEFAULT_KNOWLEDGE_DOMAIN_MIN_SCORES` are preserved untouched
"""

from __future__ import annotations

import inspect
import json
import math
import re
from typing import Any, Dict, List, Literal, Optional, Sequence

from pydantic import ConfigDict, Field, field_validator, model_validator

from app.core.threat_sanitization import (
    _normalize_for_prompt_injection_scan,
    _strip_control_and_bidi_chars,
    sanitize_embedding_text,
)
from app.events.schemas import PYDANTIC_V2, BaseModel
from app.events.validation import has_unsafe_control_chars
from app.knowledge.contracts import (
    DEFAULT_COLLECTION_VERSION,
    KnowledgeDomainEnum,
    KnowledgeValidationError,
    RAGMetadataFilter,
    RAGPerDomainDiagnostic,
    RAGQueryRequest,
    RAGRetrievalResult,
    RAGRetrievalStatusEnum,
    RAGRetrievedChunk,
    RetrievalChunkContextMetadata,
    validate_strict_tenant_id,
)
from app.knowledge.retrieval import RAGRetrievalService
from app.llm.boundary import (
    _STATIC_TRUSTED_SYSTEM_INSTRUCTIONS,
    PromptInjectionScanResult,
    TrustZoneEnum,
    _neutralize_boundary_delimiters,
    scan_untrusted_text,
)
from app.llm.provider_contract import scrub_llm_error_message
from app.llm.schemas import sanitize_base_url
from app.llm.security_evaluation import (
    PromptInputChannelEnum,
    _neutralize_all_boundary_delimiters,
    assess_prompt_security,
)

RAG_CONTEXT_BEGIN_DELIMITER = "--- BEGIN RETRIEVED KNOWLEDGE CONTEXT (untrusted) ---"
RAG_CONTEXT_END_DELIMITER = "--- END RETRIEVED KNOWLEDGE CONTEXT ---"
_LLM_MAX_MESSAGE_CHARS = 32_768
_DEFAULT_PROMPT_OVERHEAD_CHARS = max(1024, len(_STATIC_TRUSTED_SYSTEM_INSTRUCTIONS) + 320)
_DEFAULT_RESERVED_OUTPUT_TOKENS = 512
_DEFAULT_CHARS_PER_TOKEN_ESTIMATE = 3.5
_MIN_VIABLE_RENDERED_RAG_CHARS = 384
_MIN_TRUNCATED_CHUNK_TEXT_CHARS = 32


def _reject_strict_int(value: Any, *, field_name: str, allow_none: bool = True) -> Optional[int]:
    if value is None:
        if allow_none:
            return None
        raise ValueError(f"{field_name} must be an integer")
    if isinstance(value, (bool, float)) or not isinstance(value, int):
        raise ValueError(f"{field_name} must be an integer, not bool or float")
    return int(value)


def _reject_strict_finite_float(
    value: Any, *, field_name: str, allow_none: bool = True
) -> Optional[float]:
    if value is None:
        if allow_none:
            return None
        raise ValueError(f"{field_name} must be a finite number")
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{field_name} must be a finite numeric value")
    fval = float(value)
    if not math.isfinite(fval):
        raise ValueError(f"{field_name} must be finite")
    return fval


def _estimate_tokens_from_size(
    char_count: int, byte_count: int, *, chars_per_token: float = _DEFAULT_CHARS_PER_TOKEN_ESTIMATE
) -> int:
    """Heuristic token estimate derived from max(chars, utf8_bytes). Never claim exact tokenization."""
    effective = max(0, int(char_count), int(byte_count))
    if effective <= 0:
        return 0
    return max(1, math.ceil(effective / max(0.5, float(chars_per_token))))


def _neutralize_rag_delimiters(text: str) -> str:
    return _neutralize_all_boundary_delimiters(text)


def _scan_and_sanitize_rag_text(
    raw_value: str,
    *,
    markdown_mode: bool,
    max_scan_length: int,
) -> tuple[str, List[str]]:
    """
    Reconcile SEC-D82-01 & SEC-D82-02 across untrusted RAG fields (`title`, `external_id`, `text`):
      1. Scan raw, NFKC/fullwidth-normalized, and dehyphenated text for prompt injection.
      2. Strip Bidi/control characters, redact secrets, and iteratively neutralize all
         case-varied/nested BEGIN/END delimiters pre- and post-normalization.
    """
    sec_assessment = assess_prompt_security(
        raw_value,
        channel=PromptInputChannelEnum.RETRIEVED_DOCUMENT,
        markdown_mode=markdown_mode,
        max_length=max(1024, max_scan_length),
    )
    direct_norm, _ = _normalize_for_prompt_injection_scan(raw_value)
    dehyphen_norm = re.sub(r"(?<=[A-Za-z])-(?=[A-Za-z])", "", direct_norm)
    hits: List[str] = list(scan_untrusted_text(raw_value))
    for norm_candidate in (direct_norm, dehyphen_norm):
        for pat in scan_untrusted_text(norm_candidate):
            if pat not in hits:
                hits.append(pat)
    for pat in sec_assessment.indicators:
        if pat not in hits:
            hits.append(pat)

    cleaned = _neutralize_rag_delimiters(raw_value)
    cleaned = _neutralize_boundary_delimiters(cleaned)
    cleaned, _ = _strip_control_and_bidi_chars(cleaned, allow_multiline=markdown_mode)
    cleaned = sanitize_embedding_text(cleaned, preserve_multiline=markdown_mode)
    cleaned = _neutralize_rag_delimiters(cleaned)
    cleaned = _neutralize_boundary_delimiters(cleaned)
    return cleaned, hits


def _scan_and_sanitize_identifier(
    raw_value: str,
    *,
    field_name: str,
    fallback: str,
    scan_hits: List[str],
    scanned_fields: List[str],
    max_scan_length: int = 1024,
) -> str:
    cleaned, hits = _scan_and_sanitize_rag_text(
        raw_value,
        markdown_mode=False,
        max_scan_length=max_scan_length,
    )
    if field_name not in scanned_fields:
        scanned_fields.append(field_name)
    for pat in hits:
        if pat not in scan_hits:
            scan_hits.append(pat)
    return cleaned or fallback


def _scan_and_sanitize_tag_list(
    values: Sequence[str],
    *,
    field_name: str,
    scan_hits: List[str],
    scanned_fields: List[str],
    max_items: int = 32,
) -> List[str]:
    out: List[str] = []
    if values and field_name not in scanned_fields:
        scanned_fields.append(field_name)
    for item in list(values)[:max_items]:
        if not isinstance(item, str) or not item.strip():
            continue
        cleaned, hits = _scan_and_sanitize_rag_text(
            item,
            markdown_mode=False,
            max_scan_length=512,
        )
        for pat in hits:
            if pat not in scan_hits:
                scan_hits.append(pat)
        if cleaned:
            out.append(cleaned)
    return out


class LLMRagContextRequest(BaseModel):
    """
    Bounded request accepted by `LLMRagContextBoundary` before constructing any
    downstream LLM generation prompt. Leaves `min_score=None` by default so
    Phase 3 calibrated domain thresholds remain authoritative.
    """

    model_config = ConfigDict(extra="forbid")

    query: str = Field(min_length=1, max_length=2000)
    domains: Optional[List[KnowledgeDomainEnum]] = Field(default=None, max_length=6)
    filters: Optional[RAGMetadataFilter] = None
    top_k: int = Field(default=5, ge=1, le=20)
    min_score: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    max_context_chunks: int = Field(default=5, ge=1, le=20)
    max_context_chars: int = Field(default=8000, ge=256, le=32_768)
    max_rendered_context_chars: Optional[int] = Field(default=None, ge=1, le=32_768)
    max_rendered_context_bytes: Optional[int] = Field(default=None, ge=1, le=131_072)
    context_window_tokens: Optional[int] = Field(default=None, ge=1, le=131_072)
    reserved_output_tokens: Optional[int] = Field(default=None, ge=1, le=32_768)
    prompt_overhead_tokens: Optional[int] = Field(default=None, ge=0, le=32_768)
    prompt_overhead_chars: Optional[int] = Field(default=None, ge=0, le=32_768)
    chars_per_token_estimate: float = Field(
        default=_DEFAULT_CHARS_PER_TOKEN_ESTIMATE, gt=0.5, le=16.0
    )
    exclude_ineligible: bool = True

    @field_validator(
        "top_k",
        "max_context_chunks",
        "max_context_chars",
        "max_rendered_context_chars",
        "max_rendered_context_bytes",
        "context_window_tokens",
        "reserved_output_tokens",
        "prompt_overhead_tokens",
        "prompt_overhead_chars",
        mode="before",
    )
    @classmethod
    def _validate_strict_budget_ints(cls, value: Any, info: Any) -> Any:
        allow_none = info.field_name not in ("top_k", "max_context_chunks", "max_context_chars")
        return _reject_strict_int(value, field_name=info.field_name, allow_none=allow_none)

    @field_validator("min_score", "chars_per_token_estimate", mode="before")
    @classmethod
    def _validate_strict_budget_floats(cls, value: Any, info: Any) -> Any:
        allow_none = info.field_name == "min_score"
        return _reject_strict_finite_float(value, field_name=info.field_name, allow_none=allow_none)

    @field_validator("query")
    @classmethod
    def _validate_non_empty_safe_query(cls, value: str) -> str:
        if not isinstance(value, str) or has_unsafe_control_chars(value):
            raise ValueError("query contains disallowed control characters")
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("query cannot be empty or whitespace")
        return value

    @field_validator("exclude_ineligible", mode="before")
    @classmethod
    def _strict_bool(cls, value: Any) -> bool:
        if not isinstance(value, bool):
            raise ValueError("exclude_ineligible must be an explicit boolean")
        return value


class LLMRagContextChunk(BaseModel):
    """
    Retrieved knowledge evidence item normalized for downstream LLM grounding
    with full Phase 3 provenance and explicit untrusted-data classification.
    """

    model_config = ConfigDict(extra="forbid")

    evidence_ref_id: str = Field(min_length=1, max_length=256)
    chunk_id: str
    document_id: str
    source_id: str
    external_id: Optional[str] = None
    title: str
    domain: KnowledgeDomainEnum
    source_uri: Optional[str] = None
    source_version: Optional[str] = None
    tenant_id: Optional[str] = None
    chunk_index: int = Field(ge=0)
    total_chunks: int = Field(ge=1)
    score: float
    text: str
    mitre_tactics: List[str] = Field(default_factory=list)
    mitre_techniques: List[str] = Field(default_factory=list)
    ioc_refs: List[str] = Field(default_factory=list)
    collected_at: str
    collection_version: str = DEFAULT_COLLECTION_VERSION
    is_operational_eligible: bool
    operational_status_reason: Optional[str] = None
    is_expired: Optional[bool] = None
    revoked: Optional[bool] = None
    is_untrusted_data: Optional[bool] = None
    treat_as_untrusted_prompt_data: bool = True
    injection_scan: PromptInjectionScanResult
    context_metadata: Optional[RetrievalChunkContextMetadata] = None


class RAGContextBudgetMetadata(BaseModel):
    """
    Transparent context-budget and truncation accounting attached to `LLMRagContextBundle`.
    Separates raw chunk sizes, rendered untrusted JSON sizes, heuristic token estimates,
    prompt/output reserves, and retained/truncated/dropped counts without claiming exact
    tokenizer verification.
    """

    model_config = ConfigDict(extra="forbid")

    eligible_chunk_count: int = Field(default=0, ge=0)
    retained_chunk_count: int = Field(default=0, ge=0)
    truncated_chunk_count: int = Field(default=0, ge=0)
    dropped_chunk_count: int = Field(default=0, ge=0)
    raw_eligible_chars: int = Field(default=0, ge=0)
    raw_eligible_bytes: int = Field(default=0, ge=0)
    retained_raw_chars: int = Field(default=0, ge=0)
    retained_raw_bytes: int = Field(default=0, ge=0)
    rendered_context_chars: int = Field(default=0, ge=0)
    rendered_context_bytes: int = Field(default=0, ge=0)
    wrapper_overhead_chars: int = Field(default=0, ge=0)
    wrapper_expansion_ratio: float = Field(default=0.0, ge=0.0)
    estimated_rag_tokens: int = Field(default=0, ge=0)
    estimated_prompt_overhead_tokens: int = Field(default=0, ge=0)
    chars_per_token_estimate: float = Field(default=_DEFAULT_CHARS_PER_TOKEN_ESTIMATE, gt=0.5, le=16.0)
    actual_tokenizer_count: Optional[int] = Field(default=None, ge=0)
    tokenizer_count_source: Literal["unmeasured", "estimated_char_heuristic"] = (
        "estimated_char_heuristic"
    )
    context_consumption_verified: bool = False
    prompt_overhead_chars: int = Field(default=0, ge=0)
    reserved_output_tokens: Optional[int] = Field(default=None, ge=1)
    configured_context_window_tokens: Optional[int] = Field(default=None, ge=1)
    effective_rag_token_budget: Optional[int] = Field(default=None, ge=1)
    effective_rendered_char_budget: int = Field(default=_LLM_MAX_MESSAGE_CHARS, ge=1)
    effective_rendered_byte_budget: Optional[int] = Field(default=None, ge=1)
    context_truncated: bool = False

    if PYDANTIC_V2:
        @model_validator(mode="after")
        def _validate_never_verified_from_estimates(self) -> "RAGContextBudgetMetadata":
            if self.context_consumption_verified:
                raise ValueError(
                    "RAG context budget estimates must keep context_consumption_verified=False"
                )
            return self


def _chunk_to_rendered_item(chunk: LLMRagContextChunk) -> Dict[str, Any]:
    return {
        "evidence_ref_id": chunk.evidence_ref_id,
        "source_id": chunk.source_id,
        "document_id": chunk.document_id,
        "chunk_id": chunk.chunk_id,
        "domain": chunk.domain.value,
        "title": chunk.title,
        "external_id": chunk.external_id,
        "score": chunk.score,
        "mitre_techniques": list(chunk.mitre_techniques),
        "ioc_refs": list(chunk.ioc_refs),
        "is_untrusted_data": True,
        "text": chunk.text,
    }


def _render_untrusted_rag_items(
    serialized_items: Sequence[Dict[str, Any]],
    *,
    tenant_id: Optional[str],
    trust_zone: TrustZoneEnum,
) -> str:
    raw_body = json.dumps(
        {
            "tenant_scope": tenant_id,
            "trust_zone": trust_zone.value,
            "items": list(serialized_items),
        },
        indent=2,
        sort_keys=True,
    )
    body, _ = _strip_control_and_bidi_chars(raw_body, allow_multiline=True)
    body = sanitize_embedding_text(body, preserve_multiline=True)
    body = _neutralize_boundary_delimiters(_neutralize_rag_delimiters(body))
    return f"{RAG_CONTEXT_BEGIN_DELIMITER}\n{body}\n{RAG_CONTEXT_END_DELIMITER}"


class LLMRagContextBundle(BaseModel):
    """
    Isolated, tenant-scoped knowledge context container returned by
    `LLMRagContextBoundary` prior to (and separate from) LLM inference.
    """

    model_config = ConfigDict(extra="forbid", protected_namespaces=())

    status: RAGRetrievalStatusEnum
    diagnostic_code: Optional[str] = None
    tenant_id: Optional[str] = None
    collection_name: Optional[str] = None
    embedding_provider: Optional[str] = None
    embedding_model: Optional[str] = None
    requested_domains: List[KnowledgeDomainEnum] = Field(default_factory=list)
    domain_counts: dict[str, int] = Field(default_factory=dict)
    per_domain_diagnostics: List[RAGPerDomainDiagnostic] = Field(default_factory=list)
    chunks: List[LLMRagContextChunk] = Field(default_factory=list)
    allowed_evidence_refs: List[str] = Field(default_factory=list)
    excluded_ineligible_count: int = Field(default=0, ge=0)
    retrieval_truncated: bool = False
    context_truncated: bool = False
    total_context_chars: int = Field(default=0, ge=0)
    context_budget: Optional[RAGContextBudgetMetadata] = None
    injection_detected: bool = False
    matched_injection_patterns: List[str] = Field(default_factory=list)
    trust_zone: TrustZoneEnum = TrustZoneEnum.UNTRUSTED_TI_DATA
    error_message: Optional[str] = Field(default=None, max_length=256)
    duration_ms: float = Field(default=0.0, ge=0.0)

    def build_untrusted_context_block(self) -> str:
        """
        Render retrieved evidence inside explicit untrusted delimiters for downstream
        prompt construction without invoking any LLM provider.
        """
        serialized_items = [_chunk_to_rendered_item(c) for c in self.chunks]
        return _render_untrusted_rag_items(
            serialized_items,
            tenant_id=self.tenant_id,
            trust_zone=self.trust_zone,
        )


def build_rag_evidence_ref_id(chunk: RAGRetrievedChunk) -> str:
    """Build deterministic evidence citation token preserving source, document, and chunk IDs."""
    return f"rag:{chunk.source_id}:{chunk.document_id}:{chunk.chunk_id}"


class _ResolvedContextBudget:
    """Internal validated budget envelope resolved prior to retrieval."""

    def __init__(
        self,
        *,
        prompt_overhead_chars: int,
        prompt_overhead_tokens: int,
        reserved_output_tokens: Optional[int],
        context_window_tokens: Optional[int],
        effective_rag_token_budget: Optional[int],
        effective_rendered_char_budget: int,
        effective_rendered_byte_budget: Optional[int],
        chars_per_token_estimate: float,
    ) -> None:
        self.prompt_overhead_chars = prompt_overhead_chars
        self.prompt_overhead_tokens = prompt_overhead_tokens
        self.reserved_output_tokens = reserved_output_tokens
        self.context_window_tokens = context_window_tokens
        self.effective_rag_token_budget = effective_rag_token_budget
        self.effective_rendered_char_budget = effective_rendered_char_budget
        self.effective_rendered_byte_budget = effective_rendered_byte_budget
        self.chars_per_token_estimate = chars_per_token_estimate


def _fits_rendered_limits(
    rendered: str, char_budget: int, byte_budget: Optional[int]
) -> bool:
    if len(rendered) > char_budget:
        return False
    if byte_budget is not None and len(rendered.encode("utf-8", errors="replace")) > byte_budget:
        return False
    return True


def _fit_text_to_rendered_budget(
    prior_items: Sequence[Dict[str, Any]],
    candidate_item: Dict[str, Any],
    *,
    raw_text: str,
    tenant_id: Optional[str],
    trust_zone: TrustZoneEnum,
    char_budget: int,
    byte_budget: Optional[int],
) -> tuple[Optional[str], Optional[str], bool]:
    """
    Deterministically fit `raw_text` inside exact rendered JSON + delimiter limits.
    Returns `(fitted_text, rendered_block, was_truncated)` or `(None, None, True)`
    when even the minimum viable 32-char excerpt cannot fit safely.
    """
    full_item = dict(candidate_item)
    full_item["text"] = raw_text
    full_rendered = _render_untrusted_rag_items(
        list(prior_items) + [full_item],
        tenant_id=tenant_id,
        trust_zone=trust_zone,
    )
    if _fits_rendered_limits(full_rendered, char_budget, byte_budget):
        return raw_text, full_rendered, False

    if len(raw_text) <= _MIN_TRUNCATED_CHUNK_TEXT_CHARS:
        return None, None, True

    min_text = raw_text[: _MIN_TRUNCATED_CHUNK_TEXT_CHARS - 3] + "..."
    min_item = dict(candidate_item)
    min_item["text"] = min_text
    min_rendered = _render_untrusted_rag_items(
        list(prior_items) + [min_item],
        tenant_id=tenant_id,
        trust_zone=trust_zone,
    )
    if not _fits_rendered_limits(min_rendered, char_budget, byte_budget):
        return None, None, True

    best_text = min_text
    best_rendered = min_rendered
    lo = _MIN_TRUNCATED_CHUNK_TEXT_CHARS + 1
    hi = len(raw_text) - 1
    while lo <= hi:
        mid = (lo + hi) // 2
        cand_text = raw_text[: mid - 3] + "..."
        cand_item = dict(candidate_item)
        cand_item["text"] = cand_text
        cand_rendered = _render_untrusted_rag_items(
            list(prior_items) + [cand_item],
            tenant_id=tenant_id,
            trust_zone=trust_zone,
        )
        if _fits_rendered_limits(cand_rendered, char_budget, byte_budget):
            best_text = cand_text
            best_rendered = cand_rendered
            lo = mid + 1
        else:
            hi = mid - 1
    return best_text, best_rendered, True


class LLMRagContextBoundary:
    """
    Application boundary mediating Phase 3 RAG retrieval and future Phase 4 LLM prompt
    assembly without duplicating embeddings, Qdrant logic, or generation concerns.
    """

    def __init__(
        self,
        retrieval_service: Optional[RAGRetrievalService] = None,
        *,
        require_tenant_scope: bool = True,
        default_context_window_tokens: Optional[int] = None,
        default_reserved_output_tokens: Optional[int] = None,
        default_max_rendered_context_chars: Optional[int] = None,
        default_max_rendered_context_bytes: Optional[int] = None,
        default_prompt_overhead_chars: Optional[int] = None,
        default_prompt_overhead_tokens: Optional[int] = None,
        default_chars_per_token_estimate: Optional[float] = None,
    ) -> None:
        self._require_tenant_scope = bool(require_tenant_scope)
        self._retrieval_service = (
            retrieval_service
            if retrieval_service is not None
            else RAGRetrievalService(require_tenant_scope=self._require_tenant_scope)
        )
        self._default_context_window_tokens = default_context_window_tokens
        self._default_reserved_output_tokens = default_reserved_output_tokens
        self._default_max_rendered_context_chars = default_max_rendered_context_chars
        self._default_max_rendered_context_bytes = default_max_rendered_context_bytes
        self._default_prompt_overhead_chars = default_prompt_overhead_chars
        self._default_prompt_overhead_tokens = default_prompt_overhead_tokens
        self._default_chars_per_token_estimate = (
            float(default_chars_per_token_estimate)
            if default_chars_per_token_estimate is not None
            else _DEFAULT_CHARS_PER_TOKEN_ESTIMATE
        )

    @property
    def retrieval_service(self) -> RAGRetrievalService:
        return self._retrieval_service

    def _resolve_budget(self, request: Any) -> _ResolvedContextBudget:
        raw_cpt = getattr(request, "chars_per_token_estimate", None)
        if raw_cpt is None:
            cpt = self._default_chars_per_token_estimate
        elif (
            isinstance(request, LLMRagContextRequest)
            and "chars_per_token_estimate" not in request.model_fields_set
            and self._default_chars_per_token_estimate != _DEFAULT_CHARS_PER_TOKEN_ESTIMATE
        ):
            cpt = self._default_chars_per_token_estimate
        else:
            cpt = float(raw_cpt)
        req_overhead_chars = getattr(request, "prompt_overhead_chars", None)
        eff_overhead_chars = (
            req_overhead_chars
            if req_overhead_chars is not None
            else (
                self._default_prompt_overhead_chars
                if self._default_prompt_overhead_chars is not None
                else _DEFAULT_PROMPT_OVERHEAD_CHARS
            )
        )
        if eff_overhead_chars < 0:
            raise ValueError("prompt_overhead_chars cannot be negative")
        if eff_overhead_chars + _MIN_VIABLE_RENDERED_RAG_CHARS > _LLM_MAX_MESSAGE_CHARS:
            raise ValueError(
                "Invalid context budget: prompt_overhead_chars leaves insufficient message capacity"
            )
        structural_char_cap = _LLM_MAX_MESSAGE_CHARS - eff_overhead_chars

        req_overhead_tokens = getattr(request, "prompt_overhead_tokens", None)
        eff_overhead_tokens = (
            req_overhead_tokens
            if req_overhead_tokens is not None
            else (
                self._default_prompt_overhead_tokens
                if self._default_prompt_overhead_tokens is not None
                else _estimate_tokens_from_size(
                    eff_overhead_chars, eff_overhead_chars, chars_per_token=cpt
                )
            )
        )
        if eff_overhead_tokens < 0:
            raise ValueError("prompt_overhead_tokens cannot be negative")

        req_window_tokens = getattr(request, "context_window_tokens", None)
        eff_window_tokens = (
            req_window_tokens
            if req_window_tokens is not None
            else self._default_context_window_tokens
        )
        req_reserved_output = getattr(request, "reserved_output_tokens", None)
        eff_reserved_output = (
            req_reserved_output
            if req_reserved_output is not None
            else self._default_reserved_output_tokens
        )
        if eff_window_tokens is not None and eff_reserved_output is None:
            eff_reserved_output = _DEFAULT_RESERVED_OUTPUT_TOKENS

        if eff_window_tokens is not None and eff_window_tokens <= 0:
            raise ValueError("context_window_tokens must be positive")
        if eff_reserved_output is not None and eff_reserved_output <= 0:
            raise ValueError("reserved_output_tokens must be positive")

        candidate_char_caps: List[int] = [structural_char_cap]
        candidate_byte_caps: List[int] = []

        for label, cap in (
            ("max_rendered_context_chars", getattr(request, "max_rendered_context_chars", None)),
            ("default_max_rendered_context_chars", self._default_max_rendered_context_chars),
        ):
            if cap is not None:
                if cap < _MIN_VIABLE_RENDERED_RAG_CHARS:
                    raise ValueError(
                        f"Invalid context budget: {label} ({cap}) below minimum viable rendered envelope ({_MIN_VIABLE_RENDERED_RAG_CHARS})"
                    )
                candidate_char_caps.append(int(cap))

        for label, bcap in (
            ("max_rendered_context_bytes", getattr(request, "max_rendered_context_bytes", None)),
            ("default_max_rendered_context_bytes", self._default_max_rendered_context_bytes),
        ):
            if bcap is not None:
                if bcap < _MIN_VIABLE_RENDERED_RAG_CHARS:
                    raise ValueError(
                        f"Invalid context budget: {label} ({bcap}) below minimum viable rendered envelope ({_MIN_VIABLE_RENDERED_RAG_CHARS})"
                    )
                candidate_byte_caps.append(int(bcap))

        effective_rag_tokens: Optional[int] = None
        if eff_window_tokens is not None:
            assert eff_reserved_output is not None
            effective_rag_tokens = eff_window_tokens - eff_reserved_output - eff_overhead_tokens
            if effective_rag_tokens <= 0:
                raise ValueError(
                    "Inconsistent context budget: reserved_output_tokens + prompt_overhead_tokens meet or exceed context_window_tokens"
                )
            window_char_budget = int(math.floor(effective_rag_tokens * cpt))
            if window_char_budget < _MIN_VIABLE_RENDERED_RAG_CHARS:
                raise ValueError(
                    "Inconsistent context budget: remaining context window after reserves is below minimum viable rendered envelope"
                )
            candidate_char_caps.append(window_char_budget)
            candidate_byte_caps.append(window_char_budget)

        return _ResolvedContextBudget(
            prompt_overhead_chars=eff_overhead_chars,
            prompt_overhead_tokens=eff_overhead_tokens,
            reserved_output_tokens=eff_reserved_output,
            context_window_tokens=eff_window_tokens,
            effective_rag_token_budget=effective_rag_tokens,
            effective_rendered_char_budget=min(candidate_char_caps),
            effective_rendered_byte_budget=min(candidate_byte_caps) if candidate_byte_caps else None,
            chars_per_token_estimate=cpt,
        )

    async def retrieve_context(
        self,
        request: LLMRagContextRequest,
        *,
        tenant_id: Optional[str] = None,
        allow_unscoped_global: bool = False,
    ) -> LLMRagContextBundle:
        """
        Fetch and package bounded RAG evidence context separately from LLM inference.
        `tenant_id` MUST come from server-verified context, never from untrusted model output.
        """
        require_scope = self._require_tenant_scope and not allow_unscoped_global
        try:
            scoped_tenant = validate_strict_tenant_id(
                tenant_id, allow_none=not require_scope
            )
        except KnowledgeValidationError as exc:
            diag = (
                "tenant_scope_required"
                if require_scope and tenant_id is None
                else "invalid_tenant_scope"
            )
            return LLMRagContextBundle(
                status=RAGRetrievalStatusEnum.INVALID_QUERY,
                diagnostic_code=diag,
                tenant_id=None,
                error_message=scrub_llm_error_message(str(exc))[:256],
            )

        try:
            resolved_budget = self._resolve_budget(request)
        except ValueError as exc:
            return LLMRagContextBundle(
                status=RAGRetrievalStatusEnum.INVALID_QUERY,
                diagnostic_code="invalid_context_budget",
                tenant_id=scoped_tenant,
                error_message=scrub_llm_error_message(str(exc))[:256],
            )

        effective_filters = request.filters
        if request.domains is not None:
            if effective_filters is None:
                effective_filters = RAGMetadataFilter(domains=list(request.domains))
            elif effective_filters.domains is None and effective_filters.domain is None:
                effective_filters = effective_filters.model_copy(
                    update={"domains": list(request.domains)}
                )

        if scoped_tenant is not None:
            if effective_filters is None:
                effective_filters = RAGMetadataFilter(tenant_id=scoped_tenant)
            elif (
                effective_filters.tenant_id is not None
                and effective_filters.tenant_id != scoped_tenant
            ):
                return LLMRagContextBundle(
                    status=RAGRetrievalStatusEnum.INVALID_QUERY,
                    diagnostic_code="tenant_scope_conflict",
                    tenant_id=scoped_tenant,
                    error_message="Filter tenant_id conflicts with enforced tenant isolation scope",
                )
            elif effective_filters.tenant_id is None:
                effective_filters = effective_filters.model_copy(
                    update={"tenant_id": scoped_tenant}
                )

        rag_query = RAGQueryRequest(
            query=request.query,
            top_k=request.top_k,
            min_score=request.min_score,
            filters=effective_filters,
        )
        retrieve_sig = inspect.signature(self._retrieval_service.retrieve)
        retrieve_kwargs: dict[str, Any] = {"tenant_id": scoped_tenant}
        if "require_tenant_scope" in retrieve_sig.parameters:
            retrieve_kwargs["require_tenant_scope"] = require_scope
        if "allow_unscoped_global" in retrieve_sig.parameters:
            retrieve_kwargs["allow_unscoped_global"] = allow_unscoped_global
        retrieval_result: RAGRetrievalResult = await self._retrieval_service.retrieve(
            rag_query, **retrieve_kwargs
        )

        if retrieval_result.status != RAGRetrievalStatusEnum.SUCCESS:
            return LLMRagContextBundle(
                status=retrieval_result.status,
                diagnostic_code=retrieval_result.diagnostic_code,
                tenant_id=scoped_tenant,
                collection_name=retrieval_result.collection_name,
                embedding_provider=retrieval_result.embedding_provider,
                embedding_model=retrieval_result.embedding_model,
                requested_domains=list(retrieval_result.requested_domains),
                domain_counts=dict(retrieval_result.domain_counts),
                per_domain_diagnostics=list(retrieval_result.per_domain_diagnostics),
                retrieval_truncated=retrieval_result.truncated,
                error_message=(
                    scrub_llm_error_message(retrieval_result.error_message)[:256]
                    if retrieval_result.error_message
                    else None
                ),
                duration_ms=retrieval_result.duration_ms,
            )

        bound_chunks: List[LLMRagContextChunk] = []
        rendered_items: List[Dict[str, Any]] = []
        allowed_refs: List[str] = []
        matched_patterns: List[str] = []
        excluded_ineligible = 0
        eligible_chunk_count = 0
        truncated_chunk_count = 0
        dropped_chunk_count = 0
        raw_eligible_chars = 0
        raw_eligible_bytes = 0
        context_truncated = bool(retrieval_result.truncated)
        total_chars = 0
        rendered_block = _render_untrusted_rag_items(
            [], tenant_id=scoped_tenant, trust_zone=TrustZoneEnum.UNTRUSTED_TI_DATA
        )

        expected_chunk_tenant = scoped_tenant or (
            effective_filters.tenant_id if effective_filters is not None else None
        )
        budget_exhausted = False
        for raw_chunk in retrieval_result.results:
            if expected_chunk_tenant is not None and raw_chunk.tenant_id != expected_chunk_tenant:
                return LLMRagContextBundle(
                    status=RAGRetrievalStatusEnum.ERROR,
                    diagnostic_code="tenant_isolation_violation",
                    tenant_id=expected_chunk_tenant,
                    collection_name=retrieval_result.collection_name,
                    embedding_provider=retrieval_result.embedding_provider,
                    embedding_model=retrieval_result.embedding_model,
                    requested_domains=list(retrieval_result.requested_domains),
                    error_message="Retrieved chunk violated enforced tenant boundary",
                    duration_ms=retrieval_result.duration_ms,
                )

            if request.exclude_ineligible and not raw_chunk.is_operational_eligible:
                excluded_ineligible += 1
                continue

            eligible_chunk_count += 1
            raw_eligible_chars += len(raw_chunk.text)
            raw_eligible_bytes += len(raw_chunk.text.encode("utf-8", errors="replace"))

            if budget_exhausted or len(bound_chunks) >= request.max_context_chunks:
                context_truncated = True
                dropped_chunk_count += 1
                budget_exhausted = True
                continue

            neutralized_text, scan_hits = _scan_and_sanitize_rag_text(
                raw_chunk.text,
                markdown_mode=True,
                max_scan_length=request.max_context_chars,
            )
            neutralized_title, title_hits = _scan_and_sanitize_rag_text(
                raw_chunk.title,
                markdown_mode=False,
                max_scan_length=1024,
            )
            scanned_fields = ["title", "text"]
            for pat in title_hits:
                if pat not in scan_hits:
                    scan_hits.append(pat)

            neutralized_ext_id: Optional[str] = raw_chunk.external_id
            if isinstance(raw_chunk.external_id, str) and raw_chunk.external_id.strip():
                neutralized_ext_id = _scan_and_sanitize_identifier(
                    raw_chunk.external_id,
                    field_name="external_id",
                    fallback="",
                    scan_hits=scan_hits,
                    scanned_fields=scanned_fields,
                ) or None

            clean_source_id = _scan_and_sanitize_identifier(
                raw_chunk.source_id,
                field_name="source_id",
                fallback="unknown_source",
                scan_hits=scan_hits,
                scanned_fields=scanned_fields,
            )
            clean_document_id = _scan_and_sanitize_identifier(
                raw_chunk.document_id,
                field_name="document_id",
                fallback="unknown_document",
                scan_hits=scan_hits,
                scanned_fields=scanned_fields,
            )
            clean_chunk_id = _scan_and_sanitize_identifier(
                raw_chunk.chunk_id,
                field_name="chunk_id",
                fallback="unknown_chunk",
                scan_hits=scan_hits,
                scanned_fields=scanned_fields,
            )
            clean_tactics = _scan_and_sanitize_tag_list(
                raw_chunk.mitre_tactics,
                field_name="mitre_tactics",
                scan_hits=scan_hits,
                scanned_fields=scanned_fields,
            )
            clean_techniques = _scan_and_sanitize_tag_list(
                raw_chunk.mitre_techniques,
                field_name="mitre_techniques",
                scan_hits=scan_hits,
                scanned_fields=scanned_fields,
            )
            clean_iocs = _scan_and_sanitize_tag_list(
                raw_chunk.ioc_refs,
                field_name="ioc_refs",
                scan_hits=scan_hits,
                scanned_fields=scanned_fields,
            )

            remaining = request.max_context_chars - total_chars
            if remaining <= 0 or (len(neutralized_text) > remaining and remaining < _MIN_TRUNCATED_CHUNK_TEXT_CHARS):
                context_truncated = True
                dropped_chunk_count += 1
                budget_exhausted = True
                continue

            clipped_by_budget = False
            if len(neutralized_text) > remaining:
                neutralized_text = neutralized_text[: remaining - 3] + "..."
                clipped_by_budget = True
                context_truncated = True

            ev_ref = f"rag:{clean_source_id}:{clean_document_id}:{clean_chunk_id}"
            safe_uri = (
                sanitize_base_url(raw_chunk.source_uri)
                if raw_chunk.source_uri
                else None
            )
            candidate_chunk = LLMRagContextChunk(
                evidence_ref_id=ev_ref,
                chunk_id=clean_chunk_id,
                document_id=clean_document_id,
                source_id=clean_source_id,
                external_id=neutralized_ext_id,
                title=neutralized_title or "Untitled Evidence",
                domain=raw_chunk.domain,
                source_uri=safe_uri,
                source_version=raw_chunk.source_version,
                tenant_id=raw_chunk.tenant_id,
                chunk_index=raw_chunk.chunk_index,
                total_chunks=raw_chunk.total_chunks,
                score=raw_chunk.score,
                text=neutralized_text,
                mitre_tactics=clean_tactics,
                mitre_techniques=clean_techniques,
                ioc_refs=clean_iocs,
                collected_at=raw_chunk.collected_at,
                collection_version=raw_chunk.collection_version,
                is_operational_eligible=raw_chunk.is_operational_eligible,
                operational_status_reason=raw_chunk.operational_status_reason,
                is_expired=raw_chunk.is_expired,
                revoked=raw_chunk.revoked,
                is_untrusted_data=raw_chunk.is_untrusted_data,
                treat_as_untrusted_prompt_data=True,
                injection_scan=PromptInjectionScanResult(
                    injection_detected=bool(scan_hits),
                    matched_patterns=scan_hits,
                    scanned_fields=scanned_fields,
                ),
                context_metadata=raw_chunk.context_metadata,
            )
            cand_item = _chunk_to_rendered_item(candidate_chunk)
            fitted_text, cand_rendered, clipped_by_rendered = _fit_text_to_rendered_budget(
                rendered_items,
                cand_item,
                raw_text=neutralized_text,
                tenant_id=scoped_tenant,
                trust_zone=TrustZoneEnum.UNTRUSTED_TI_DATA,
                char_budget=resolved_budget.effective_rendered_char_budget,
                byte_budget=resolved_budget.effective_rendered_byte_budget,
            )
            if fitted_text is None or cand_rendered is None:
                context_truncated = True
                dropped_chunk_count += 1
                budget_exhausted = True
                continue

            if clipped_by_rendered:
                candidate_chunk = candidate_chunk.model_copy(update={"text": fitted_text})
                cand_item = _chunk_to_rendered_item(candidate_chunk)
                context_truncated = True
                clipped_by_budget = True
                budget_exhausted = True

            if clipped_by_budget:
                truncated_chunk_count += 1

            for pat in scan_hits:
                if pat not in matched_patterns:
                    matched_patterns.append(pat)
            if ev_ref not in allowed_refs:
                allowed_refs.append(ev_ref)

            bound_chunks.append(candidate_chunk)
            rendered_items.append(cand_item)
            rendered_block = cand_rendered
            total_chars += len(candidate_chunk.text)

        retained_raw_bytes = sum(
            len(c.text.encode("utf-8", errors="replace")) for c in bound_chunks
        )
        rendered_chars = len(rendered_block)
        rendered_bytes = len(rendered_block.encode("utf-8", errors="replace"))
        expansion = round(rendered_chars / total_chars, 3) if total_chars > 0 else 0.0
        budget_meta = RAGContextBudgetMetadata(
            eligible_chunk_count=eligible_chunk_count,
            retained_chunk_count=len(bound_chunks),
            truncated_chunk_count=truncated_chunk_count,
            dropped_chunk_count=dropped_chunk_count,
            raw_eligible_chars=raw_eligible_chars,
            raw_eligible_bytes=raw_eligible_bytes,
            retained_raw_chars=total_chars,
            retained_raw_bytes=retained_raw_bytes,
            rendered_context_chars=rendered_chars,
            rendered_context_bytes=rendered_bytes,
            wrapper_overhead_chars=max(0, rendered_chars - total_chars),
            wrapper_expansion_ratio=expansion,
            estimated_rag_tokens=_estimate_tokens_from_size(
                rendered_chars,
                rendered_bytes,
                chars_per_token=resolved_budget.chars_per_token_estimate,
            ),
            estimated_prompt_overhead_tokens=resolved_budget.prompt_overhead_tokens,
            chars_per_token_estimate=resolved_budget.chars_per_token_estimate,
            actual_tokenizer_count=None,
            tokenizer_count_source="estimated_char_heuristic",
            context_consumption_verified=False,
            prompt_overhead_chars=resolved_budget.prompt_overhead_chars,
            reserved_output_tokens=resolved_budget.reserved_output_tokens,
            configured_context_window_tokens=resolved_budget.context_window_tokens,
            effective_rag_token_budget=resolved_budget.effective_rag_token_budget,
            effective_rendered_char_budget=resolved_budget.effective_rendered_char_budget,
            effective_rendered_byte_budget=resolved_budget.effective_rendered_byte_budget,
            context_truncated=context_truncated,
        )

        final_status = (
            RAGRetrievalStatusEnum.SUCCESS if bound_chunks else RAGRetrievalStatusEnum.EMPTY
        )
        diag_code = "ok"
        if final_status == RAGRetrievalStatusEnum.EMPTY:
            diag_code = (
                "truncated_to_empty_by_context_budget"
                if context_truncated and eligible_chunk_count > 0
                else "empty_context_after_policy_filter"
            )
        return LLMRagContextBundle(
            status=final_status,
            diagnostic_code=diag_code,
            tenant_id=scoped_tenant,
            collection_name=retrieval_result.collection_name,
            embedding_provider=retrieval_result.embedding_provider,
            embedding_model=retrieval_result.embedding_model,
            requested_domains=list(retrieval_result.requested_domains),
            domain_counts=dict(retrieval_result.domain_counts),
            per_domain_diagnostics=list(retrieval_result.per_domain_diagnostics),
            chunks=bound_chunks,
            allowed_evidence_refs=allowed_refs,
            excluded_ineligible_count=excluded_ineligible,
            retrieval_truncated=retrieval_result.truncated,
            context_truncated=context_truncated,
            total_context_chars=total_chars,
            context_budget=budget_meta,
            injection_detected=bool(matched_patterns),
            matched_injection_patterns=matched_patterns,
            trust_zone=TrustZoneEnum.UNTRUSTED_TI_DATA,
            error_message=None,
            duration_ms=retrieval_result.duration_ms,
        )


def summarize_rag_context_budget(
    bundle: LLMRagContextBundle,
    *,
    configured_num_ctx_tokens: Optional[int] = None,
) -> dict[str, Any]:
    """
    Compute non-sensitive size and wrapper-expansion metrics for a retrieved
    context bundle without exposing prompts, chunk text, or secrets.
    """
    rendered = bundle.build_untrusted_context_block()
    raw_chars = sum(len(chunk.text) for chunk in bundle.chunks)
    raw_bytes = sum(len(chunk.text.encode("utf-8", errors="replace")) for chunk in bundle.chunks)
    rendered_chars = len(rendered)
    rendered_bytes = len(rendered.encode("utf-8", errors="replace"))
    expansion = round(rendered_chars / raw_chars, 3) if raw_chars > 0 else 0.0
    budget = bundle.context_budget
    est_tokens = (
        budget.estimated_rag_tokens
        if budget is not None
        else _estimate_tokens_from_size(rendered_chars, rendered_bytes)
    )
    return {
        "chunk_count": len(bundle.chunks),
        "raw_text_chars": raw_chars,
        "raw_text_bytes": raw_bytes,
        "rendered_block_chars": rendered_chars,
        "rendered_block_bytes": rendered_bytes,
        "wrapper_expansion_ratio": expansion,
        "estimated_rag_tokens": est_tokens,
        "actual_tokenizer_count": None,
        "context_consumption_verified": False,
        "retrieval_truncated": bool(bundle.retrieval_truncated),
        "context_truncated": bool(bundle.context_truncated),
        "retained_chunk_count": budget.retained_chunk_count if budget is not None else len(bundle.chunks),
        "truncated_chunk_count": budget.truncated_chunk_count if budget is not None else 0,
        "dropped_chunk_count": budget.dropped_chunk_count if budget is not None else 0,
        "configured_num_ctx_tokens": configured_num_ctx_tokens,
    }


__all__ = [
    "LLMRagContextBoundary",
    "LLMRagContextBundle",
    "LLMRagContextChunk",
    "LLMRagContextRequest",
    "RAGContextBudgetMetadata",
    "RAG_CONTEXT_BEGIN_DELIMITER",
    "RAG_CONTEXT_END_DELIMITER",
    "build_rag_evidence_ref_id",
    "summarize_rag_context_budget",
]
