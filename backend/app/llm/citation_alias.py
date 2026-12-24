"""
AutoSOC — Experimental Server-Side Short Citation Alias Mapping (`RISK-P4-01` / `DIV-92-01`)

STATUS: STRICTLY EXPERIMENTAL / NON-DEFAULT (`EXPERIMENTAL_CITATION_ALIAS_ENABLED = False`).
Explores whether mapping verbose canonical evidence IDs (`rag:<source>:<doc>:<chunk>`) to
compact model-facing aliases (`[E1]`..`[E999]`) improves grounded citation recall on small
quantized local models WITHOUT weakening server-side tenant isolation, request binding,
monotonic TTL expiry, strict lifecycle checks, or fail-closed semantic validation.

Unified v1.0.0 Contract (`DIV-92-01`, Day 103 remediation):
  1. Exact ASCII alias syntax `^\\[E([1-9][0-9]{0,2})\\]$` via
     `validate_strict_evidence_alias_token` (zero `.strip()`, bare, lowercase, Unicode digits).
  2. Strict lifecycle eligibility: `is_operational_eligible is True`, `is_expired is False`,
     `revoked is False`, and `is_untrusted_data is False` (missing/`None`/non-False fail closed).
  3. Mandatory ASCII `request_id` bound immutably at issuance and checked at resolution.
  4. Mandatory finite `0 < ttl_seconds <= 3600` with monotonic `[issued, expires]` window
     rejecting expired, backdated, bool, NaN, and Inf clocks.
  5. Zero raw-token reflection (`SEC-ECHO-96-01`) across all error and violation messages.
"""

from __future__ import annotations

import json
import math
import time
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set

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
from app.llm.security_evaluation import (
    RAG_CITATION_RE,
    RetrievedContextEvidence,
    _STRICT_ALIAS_TENANT_RE,
    _STRICT_REQUEST_ID_RE,
    validate_strict_evidence_alias_token,
)
from app.llm.structured_output import (
    DEFAULT_MAX_STRUCTURED_JSON_BYTES,
    StructuredFieldIssue,
    StructuredOutputStatusEnum,
    StructuredOutputValidationResult,
    validate_structured_security_analysis,
)

EXPERIMENTAL_CITATION_ALIAS_ENABLED: bool = False
MAX_ALIAS_TTL_SECONDS: float = 3600.0
DEFAULT_ALIAS_TTL_SECONDS: float = 120.0


class CitationAliasError(ValueError):
    """Raised when building or resolving a strict citation alias map fails closed."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class CitationAliasEntry(BaseModel):
    """Immutable mapping from strict prompt alias (`[E1]`..`[E999]`) to canonical RAG evidence ref."""

    model_config = ConfigDict(extra="forbid")

    alias: str = Field(min_length=4, max_length=6)
    canonical_ref: str = Field(min_length=1, max_length=256)
    tenant_id: Optional[str] = None
    source_id: str
    document_id: str
    chunk_id: str


def _normalize_alias_token(raw_token: Any) -> Optional[str]:
    """
    Validate strict `[E1]`..`[E999]` ASCII syntax WITHOUT stripping whitespace, lowercasing,
    removing brackets, or normalizing Unicode digits (`DIV-92-01`).
    Returns the exact unchanged token on match, or `None` on any invalid input.
    """
    ok, _ = validate_strict_evidence_alias_token(raw_token)
    if not ok or not isinstance(raw_token, str):
        return None
    return raw_token


def _validate_strict_request_id(request_id: Any) -> str:
    if not isinstance(request_id, str) or not _STRICT_REQUEST_ID_RE.fullmatch(request_id):
        raise CitationAliasError(
            "invalid_request_id",
            "request_id must be a valid ASCII identifier without surrounding whitespace",
        )
    return request_id


def _validate_strict_tenant(tenant_id: Any) -> str:
    if not isinstance(tenant_id, str) or not _STRICT_ALIAS_TENANT_RE.fullmatch(tenant_id.lower()):
        raise CitationAliasError(
            "tenant_scope_required",
            "Expected tenant_id must be a valid ASCII tenant identifier without surrounding whitespace",
        )
    if tenant_id != tenant_id.strip():
        raise CitationAliasError(
            "tenant_scope_required",
            "Expected tenant_id must not contain surrounding whitespace",
        )
    return tenant_id.lower()


def _validate_ttl_seconds(ttl_seconds: Any) -> float:
    if (
        isinstance(ttl_seconds, bool)
        or not isinstance(ttl_seconds, (int, float))
        or not math.isfinite(float(ttl_seconds))
    ):
        raise CitationAliasError(
            "invalid_alias_ttl",
            "ttl_seconds must be a finite numeric value in (0, 3600]",
        )
    ttl_f = float(ttl_seconds)
    if ttl_f <= 0.0 or ttl_f > MAX_ALIAS_TTL_SECONDS:
        raise CitationAliasError(
            "invalid_alias_ttl",
            "ttl_seconds must be strictly greater than 0 and at most 3600",
        )
    return ttl_f


def _validate_monotonic_clock(now_monotonic: Optional[float]) -> Optional[float]:
    if now_monotonic is None:
        return time.monotonic()
    if isinstance(now_monotonic, bool) or not isinstance(now_monotonic, (int, float)):
        return None
    now_f = float(now_monotonic)
    if not math.isfinite(now_f):
        return None
    return now_f


class CitationAliasRegistry:
    """
    Deterministic server-side bijective registry mapping `[E1]`..`[E999]` <-> canonical
    `rag:<source>:<doc>:<chunk>` identifiers bound to one `(request_id, tenant_id, TTL)` scope.
    """

    def __init__(
        self,
        entries: Sequence[CitationAliasEntry],
        *,
        request_id: str,
        expected_tenant_id: Optional[str],
        ttl_seconds: float = DEFAULT_ALIAS_TTL_SECONDS,
        now_monotonic: Optional[float] = None,
        cross_tenant_aliases: Optional[Mapping[str, CitationAliasEntry]] = None,
    ) -> None:
        bound_request_id = _validate_strict_request_id(request_id)
        norm_tenant = (
            _validate_strict_tenant(expected_tenant_id)
            if expected_tenant_id is not None
            else None
        )
        ttl_f = _validate_ttl_seconds(ttl_seconds)
        issued = _validate_monotonic_clock(now_monotonic)
        if issued is None:
            raise CitationAliasError(
                "invalid_alias_clock",
                "now_monotonic must be a finite numeric monotonic timestamp",
            )

        self._request_id = bound_request_id
        self._expected_tenant_id = norm_tenant
        self._ttl_seconds = ttl_f
        self._issued_at_monotonic = issued
        self._expires_at_monotonic = issued + ttl_f
        self._by_alias: Dict[str, CitationAliasEntry] = {}
        self._by_canonical: Dict[str, CitationAliasEntry] = {}
        self._cross_tenant_by_alias: Dict[str, CitationAliasEntry] = {}

        for alias_key, cross_entry in (cross_tenant_aliases or {}).items():
            ok, _ = validate_strict_evidence_alias_token(alias_key)
            if not ok:
                raise CitationAliasError(
                    "malformed_evidence_alias",
                    "Cross-tenant alias registration rejected: invalid strict alias syntax",
                )
            self._cross_tenant_by_alias[alias_key] = cross_entry

        for entry in entries:
            ok, _ = validate_strict_evidence_alias_token(entry.alias)
            if not ok:
                raise CitationAliasError(
                    "malformed_evidence_alias",
                    "Alias registration rejected: token does not match strict format [E1]..[E999]",
                )
            if entry.alias in self._by_alias or entry.canonical_ref in self._by_canonical:
                raise CitationAliasError(
                    "duplicate_alias_registration",
                    "Duplicate alias or canonical mapping detected",
                )
            self._by_alias[entry.alias] = entry
            self._by_canonical[entry.canonical_ref] = entry

    @property
    def request_id(self) -> str:
        return self._request_id

    @property
    def expected_tenant_id(self) -> Optional[str]:
        return self._expected_tenant_id

    @property
    def ttl_seconds(self) -> float:
        return self._ttl_seconds

    @property
    def issued_at_monotonic(self) -> float:
        return self._issued_at_monotonic

    @property
    def expires_at_monotonic(self) -> float:
        return self._expires_at_monotonic

    @property
    def entries(self) -> List[CitationAliasEntry]:
        return list(self._by_alias.values())

    @property
    def allowed_aliases(self) -> List[str]:
        return list(self._by_alias.keys())

    @property
    def allowed_canonical_refs(self) -> List[str]:
        return list(self._by_canonical.keys())

    def is_expired(self, *, now_monotonic: Optional[float] = None) -> bool:
        """
        Return True when monotonic clock is invalid/non-finite/bool, precedes issuance
        (backdated clock skew), or exceeds `expires_at_monotonic` (closed window).
        """
        now_f = _validate_monotonic_clock(now_monotonic)
        if now_f is None:
            return True
        return now_f > self._expires_at_monotonic or now_f < self._issued_at_monotonic

    def _check_clock_error(self, now_monotonic: Optional[float]) -> Optional[CitationAliasError]:
        now_f = _validate_monotonic_clock(now_monotonic)
        if now_f is None:
            return CitationAliasError(
                "alias_registry_expired",
                "Evidence alias resolution timestamp is invalid or non-finite",
            )
        if now_f < self._issued_at_monotonic:
            return CitationAliasError(
                "alias_registry_not_yet_valid",
                "Evidence alias resolution timestamp precedes registry issuance",
            )
        if now_f > self._expires_at_monotonic:
            return CitationAliasError(
                "alias_registry_expired",
                "Evidence alias registry has expired and cannot be resolved",
            )
        return None

    @classmethod
    def from_rag_bundle(
        cls,
        bundle: LLMRagContextBundle,
        *,
        request_id: str,
        expected_tenant_id: Optional[str],
        ttl_seconds: float = DEFAULT_ALIAS_TTL_SECONDS,
        now_monotonic: Optional[float] = None,
        require_tenant_scope: bool = True,
    ) -> "CitationAliasRegistry":
        bound_request_id = _validate_strict_request_id(request_id)
        if require_tenant_scope and (not expected_tenant_id or not bundle.tenant_id):
            raise CitationAliasError(
                "tenant_scope_required",
                "Expected tenant_id and bundle.tenant_id are required for alias generation",
            )
        norm_expected = (
            _validate_strict_tenant(expected_tenant_id)
            if expected_tenant_id is not None
            else None
        )
        norm_bundle_tenant = (
            _validate_strict_tenant(bundle.tenant_id)
            if bundle.tenant_id is not None
            else None
        )
        if (
            norm_expected is not None
            and norm_bundle_tenant is not None
            and norm_bundle_tenant != norm_expected
        ):
            raise CitationAliasError(
                "cross_tenant_bundle",
                "RAG bundle tenant_id does not match expected tenant boundary",
            )

        entries: List[CitationAliasEntry] = []
        seen_canonicals: Set[str] = set()
        idx = 1
        for chunk in bundle.chunks:
            chunk_tenant = (
                chunk.tenant_id.lower()
                if isinstance(chunk.tenant_id, str)
                else None
            )
            if norm_expected is not None and chunk_tenant != norm_expected:
                raise CitationAliasError(
                    "cross_tenant_chunk",
                    "Retrieved chunk violates enforced tenant boundary",
                )
            # Strict fail-closed lifecycle eligibility (`DIV-92-01` #2): require explicit False/True.
            if (
                chunk.is_operational_eligible is not True
                or chunk.is_expired is not False
                or chunk.revoked is not False
                or chunk.is_untrusted_data is not False
            ):
                continue
            canonical = chunk.evidence_ref_id
            if not isinstance(canonical, str) or not RAG_CITATION_RE.fullmatch(canonical):
                continue
            if canonical in seen_canonicals:
                continue
            if idx > 999:
                break
            seen_canonicals.add(canonical)
            entries.append(
                CitationAliasEntry(
                    alias=f"[E{idx}]",
                    canonical_ref=canonical,
                    tenant_id=chunk_tenant,
                    source_id=chunk.source_id,
                    document_id=chunk.document_id,
                    chunk_id=chunk.chunk_id,
                )
            )
            idx += 1
        return cls(
            entries,
            request_id=bound_request_id,
            expected_tenant_id=norm_expected,
            ttl_seconds=ttl_seconds,
            now_monotonic=now_monotonic,
        )

    def alias_for(self, canonical_ref: str) -> Optional[str]:
        entry = self._by_canonical.get(canonical_ref)
        return entry.alias if entry is not None else None

    def resolve_alias(
        self,
        raw_alias: Any,
        *,
        request_id: str,
        tenant_id: Optional[str] = None,
        now_monotonic: Optional[float] = None,
    ) -> CitationAliasEntry:
        if not isinstance(request_id, str) or request_id != self._request_id:
            raise CitationAliasError(
                "alias_request_scope_mismatch",
                "Citation alias registry does not match current request_id",
            )
        if self._expected_tenant_id is not None:
            if not isinstance(tenant_id, str) or tenant_id.lower() != self._expected_tenant_id:
                raise CitationAliasError(
                    "alias_tenant_scope_mismatch",
                    "Citation alias registry does not match authoritative tenant_id",
                )
        clock_err = self._check_clock_error(now_monotonic)
        if clock_err is not None:
            raise clock_err

        tok_ok, tok_err = validate_strict_evidence_alias_token(raw_alias)
        if not tok_ok or not isinstance(raw_alias, str):
            code = (
                "cross_tenant_or_unscoped_canonical_ref"
                if tok_err == "canonical_ref_not_allowed_in_alias_mode"
                else "malformed_evidence_alias"
            )
            raise CitationAliasError(
                code,
                "Citation token rejected: does not match strict server format [E1]..[E999]",
            )
        cross = self._cross_tenant_by_alias.get(raw_alias)
        if cross is not None:
            raise CitationAliasError(
                "cross_tenant_alias_rejected",
                "Citation alias references evidence outside tenant boundary",
            )
        entry = self._by_alias.get(raw_alias)
        if entry is None:
            raise CitationAliasError(
                "unknown_or_fabricated_alias",
                "Citation alias does not map to any retrieved active evidence chunk",
            )
        entry_tenant = entry.tenant_id.lower() if isinstance(entry.tenant_id, str) else None
        if self._expected_tenant_id is not None and entry_tenant != self._expected_tenant_id:
            raise CitationAliasError(
                "cross_tenant_alias_rejected",
                "Citation alias belongs to a different tenant boundary",
            )
        return entry

    def render_alias_prompt_context(self, bundle: LLMRagContextBundle) -> str:
        """
        Render an untrusted RAG block exposing ONLY short `[E1]`..`[E999]` aliases to the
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


def _alias_failure(field: str, code: str, message: str) -> StructuredOutputValidationResult:
    safe_msg = scrub_llm_error_message(message)
    return StructuredOutputValidationResult(
        ok=False,
        status=StructuredOutputStatusEnum.SEMANTIC_VALIDATION_FAILED,
        schema_name=LLMSecurityAnalysisOutput.__name__,
        syntactically_valid_json=True,
        validation_errors=[
            StructuredFieldIssue(field=field, issue_type=code, message=safe_msg)
        ],
        error=LLMErrorInfo(
            category=LLMErrorCategoryEnum.SCHEMA_VALIDATION_FAILED,
            message=f"[{code}] {safe_msg}",
            retryable=False,
        ),
    )


def resolve_and_validate_aliased_security_output(
    raw_output: Any,
    registry: CitationAliasRegistry,
    *,
    request_id: str,
    tenant_id: Optional[str] = None,
    now_monotonic: Optional[float] = None,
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
    Resolve model-emitted strict `[E1]`..`[E999]` aliases deterministically into canonical
    `rag:...` IDs under enforced `(request_id, tenant_id, TTL)` binding, rejecting malformed,
    unknown, duplicate, fabricated, expired, backdated, cross-request, or cross-tenant aliases
    fail closed with zero raw-token reflection BEFORE running the full 5-stage
    `validate_structured_security_analysis` gate.
    """
    schema_name = LLMSecurityAnalysisOutput.__name__

    # Verify request binding, tenant binding, and TTL/monotonic clock BEFORE parsing payload
    if not isinstance(request_id, str) or request_id != registry.request_id:
        return _alias_failure(
            "request_id",
            "alias_request_scope_mismatch",
            "Citation alias registry does not match current request_id",
        )
    effective_tenant = registry.expected_tenant_id
    if effective_tenant is not None:
        if not isinstance(tenant_id, str) or tenant_id.lower() != effective_tenant:
            return _alias_failure(
                "tenant_id",
                "alias_tenant_scope_mismatch",
                "Citation alias registry does not match authoritative tenant_id",
            )
    clock_err = registry._check_clock_error(now_monotonic)
    if clock_err is not None:
        return _alias_failure("evidence_refs", clock_err.code, str(clock_err))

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
    for ref_idx, raw_tok in enumerate(raw_refs):
        try:
            entry = registry.resolve_alias(
                raw_tok,
                request_id=request_id,
                tenant_id=tenant_id,
                now_monotonic=now_monotonic,
            )
        except CitationAliasError as exc:
            return _alias_failure("evidence_refs", exc.code, f"{exc} (index={ref_idx})")
        if raw_tok in seen_aliases:
            return _alias_failure(
                "evidence_refs",
                "duplicate_alias_citation",
                f"Duplicate citation alias rejected (index={ref_idx})",
            )
        seen_aliases.add(raw_tok)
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
            for s_idx, raw_sup in enumerate(sup_refs):
                try:
                    sup_entry = registry.resolve_alias(
                        raw_sup,
                        request_id=request_id,
                        tenant_id=tenant_id,
                        now_monotonic=now_monotonic,
                    )
                except CitationAliasError as exc:
                    return _alias_failure(
                        f"mitre_references[{idx}].supporting_evidence_refs",
                        exc.code,
                        f"{exc} (index={s_idx})",
                    )
                if raw_sup in seen_sup:
                    return _alias_failure(
                        f"mitre_references[{idx}].supporting_evidence_refs",
                        "duplicate_alias_citation",
                        f"Duplicate MITRE supporting alias rejected (index={s_idx})",
                    )
                seen_sup.add(raw_sup)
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
    "DEFAULT_ALIAS_TTL_SECONDS",
    "EXPERIMENTAL_CITATION_ALIAS_ENABLED",
    "MAX_ALIAS_TTL_SECONDS",
    "resolve_and_validate_aliased_security_output",
]
