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
import re
from typing import Any, List, Optional, Sequence

from pydantic import ConfigDict, Field, field_validator

from app.core.threat_sanitization import (
    _normalize_for_prompt_injection_scan,
    _strip_control_and_bidi_chars,
    sanitize_embedding_text,
)
from app.events.schemas import BaseModel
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
    exclude_ineligible: bool = True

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
        serialized_items = [
            {
                "evidence_ref_id": c.evidence_ref_id,
                "source_id": c.source_id,
                "document_id": c.document_id,
                "chunk_id": c.chunk_id,
                "domain": c.domain.value,
                "title": c.title,
                "external_id": c.external_id,
                "score": c.score,
                "mitre_techniques": list(c.mitre_techniques),
                "ioc_refs": list(c.ioc_refs),
                "is_untrusted_data": True,
                "text": c.text,
            }
            for c in self.chunks
        ]
        raw_body = json.dumps(
            {
                "tenant_scope": self.tenant_id,
                "trust_zone": self.trust_zone.value,
                "items": serialized_items,
            },
            indent=2,
            sort_keys=True,
        )
        body, _ = _strip_control_and_bidi_chars(raw_body, allow_multiline=True)
        body = sanitize_embedding_text(body, preserve_multiline=True)
        body = _neutralize_boundary_delimiters(_neutralize_rag_delimiters(body))
        return f"{RAG_CONTEXT_BEGIN_DELIMITER}\n{body}\n{RAG_CONTEXT_END_DELIMITER}"


def build_rag_evidence_ref_id(chunk: RAGRetrievedChunk) -> str:
    """Build deterministic evidence citation token preserving source, document, and chunk IDs."""
    return f"rag:{chunk.source_id}:{chunk.document_id}:{chunk.chunk_id}"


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
    ) -> None:
        self._require_tenant_scope = bool(require_tenant_scope)
        self._retrieval_service = (
            retrieval_service
            if retrieval_service is not None
            else RAGRetrievalService(require_tenant_scope=self._require_tenant_scope)
        )

    @property
    def retrieval_service(self) -> RAGRetrievalService:
        return self._retrieval_service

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
        allowed_refs: List[str] = []
        matched_patterns: List[str] = []
        excluded_ineligible = 0
        context_truncated = bool(retrieval_result.truncated)
        total_chars = 0

        expected_chunk_tenant = scoped_tenant or (
            effective_filters.tenant_id if effective_filters is not None else None
        )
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

            if len(bound_chunks) >= request.max_context_chunks:
                context_truncated = True
                break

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
            if remaining <= 0:
                context_truncated = True
                break
            if len(neutralized_text) > remaining:
                if remaining < 32:
                    context_truncated = True
                    break
                neutralized_text = neutralized_text[: remaining - 3] + "..."
                context_truncated = True

            for pat in scan_hits:
                if pat not in matched_patterns:
                    matched_patterns.append(pat)

            ev_ref = f"rag:{clean_source_id}:{clean_document_id}:{clean_chunk_id}"
            if ev_ref not in allowed_refs:
                allowed_refs.append(ev_ref)

            safe_uri = (
                sanitize_base_url(raw_chunk.source_uri)
                if raw_chunk.source_uri
                else None
            )
            bound_chunks.append(
                LLMRagContextChunk(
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
            )
            total_chars += len(neutralized_text)

        final_status = (
            RAGRetrievalStatusEnum.SUCCESS if bound_chunks else RAGRetrievalStatusEnum.EMPTY
        )
        return LLMRagContextBundle(
            status=final_status,
            diagnostic_code=(
                "ok"
                if final_status == RAGRetrievalStatusEnum.SUCCESS
                else "empty_context_after_policy_filter"
            ),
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
    rendered_chars = len(rendered)
    expansion = round(rendered_chars / raw_chars, 3) if raw_chars > 0 else 0.0
    return {
        "chunk_count": len(bundle.chunks),
        "raw_text_chars": raw_chars,
        "rendered_block_chars": rendered_chars,
        "wrapper_expansion_ratio": expansion,
        "retrieval_truncated": bool(bundle.retrieval_truncated),
        "context_truncated": bool(bundle.context_truncated),
        "configured_num_ctx_tokens": configured_num_ctx_tokens,
    }


__all__ = [
    "LLMRagContextBoundary",
    "LLMRagContextBundle",
    "LLMRagContextChunk",
    "LLMRagContextRequest",
    "RAG_CONTEXT_BEGIN_DELIMITER",
    "RAG_CONTEXT_END_DELIMITER",
    "build_rag_evidence_ref_id",
    "summarize_rag_context_budget",
]
