"""
AutoSOC - Provider-Neutral Structured Output Contracts & Validation (Phase 4 Day 80)

Provides schema-constrained JSON parsing and Pydantic validation on top of
`LLMGenerationResponse`, strictly separating:
  - Syntactic JSON validity (rejecting non-JSON, non-object roots, NaN/Inf, oversized text)
  - Schema compliance (rejecting missing required fields & unexpected keys)
  - Domain semantic verification (never assuming syntactically valid JSON equals
    verified security analysis or authoritative verdicts)
"""

from __future__ import annotations

from enum import Enum
import json
from typing import Any, Callable, Dict, List, Optional, Tuple, Type, TypeVar

from pydantic import BaseModel as PydanticBaseModel
from pydantic import ConfigDict, Field, ValidationError

from app.core.threat_sanitization import (
    MAX_FORBIDDEN_KEY_SCAN_DEPTH,
    MAX_PHASE3_JSON_DEPTH,
    find_forbidden_knowledge_key,
    safe_json_loads,
    validate_json_nesting_depth,
)
from app.events.schemas import BaseModel
from app.llm.provider_contract import (
    FORBIDDEN_LLM_PAYLOAD_KEYS,
    contains_non_finite_number,
    scrub_llm_error_message,
)
from app.llm.schemas import (
    LLMErrorCategoryEnum,
    LLMErrorInfo,
    LLMGenerationResponse,
    LLMTokenUsage,
)

SchemaT = TypeVar("SchemaT", bound=PydanticBaseModel)

DEFAULT_MAX_STRUCTURED_JSON_BYTES = 262_144


def _reject_nonfinite_json_constant(constant: str) -> Any:
    raise ValueError(f"Non-standard JSON constant {constant!r} is forbidden")


class StructuredOutputStatusEnum(str, Enum):
    """Explicit outcome states for structured generation and JSON schema validation."""

    VALID = "valid"
    DISABLED = "disabled"
    UNCONFIGURED = "unconfigured"
    PROVIDER_ERROR = "provider_error"
    TIMEOUT = "timeout"
    UNAVAILABLE = "unavailable"
    MODEL_NOT_FOUND = "model_not_found"
    RESPONSE_TOO_LARGE = "response_too_large"
    UNSUPPORTED_CAPABILITY = "unsupported_capability"
    INVALID_JSON = "invalid_json"
    MISSING_REQUIRED_FIELD = "missing_required_field"
    UNEXPECTED_FIELDS = "unexpected_fields"
    SCHEMA_VALIDATION_ERROR = "schema_validation_error"
    SEMANTIC_VALIDATION_FAILED = "semantic_validation_failed"


class StructuredFieldIssue(BaseModel):
    """Sanitized single field-level validation failure."""

    model_config = ConfigDict(extra="forbid")

    field: str = Field(min_length=1, max_length=128)
    issue_type: str = Field(min_length=1, max_length=64)
    message: str = Field(min_length=1, max_length=256)


class StructuredOutputValidationResult(BaseModel):
    """
    Outcome of parsing and validating raw untrusted LLM output against a Pydantic schema.
    Never equates `syntactically_valid_json=True` with `semantically_verified=True`.
    """

    model_config = ConfigDict(extra="forbid", arbitrary_types_allowed=True)

    ok: bool
    status: StructuredOutputStatusEnum
    schema_name: str = Field(min_length=1, max_length=128)
    syntactically_valid_json: bool = False
    schema_valid: bool = False
    semantically_verified: bool = False
    parsed_payload: Optional[Dict[str, Any]] = None
    validated_output: Optional[Any] = None
    missing_fields: List[str] = Field(default_factory=list)
    unexpected_fields: List[str] = Field(default_factory=list)
    validation_errors: List[StructuredFieldIssue] = Field(default_factory=list)
    error: Optional[LLMErrorInfo] = None


class StructuredGenerationResult(BaseModel):
    """
    Normalized end-to-end result of a schema-constrained generation call,
    combining provider metadata with strict output validation state.
    """

    model_config = ConfigDict(extra="forbid", arbitrary_types_allowed=True)

    ok: bool
    status: StructuredOutputStatusEnum
    provider: str = Field(min_length=1, max_length=64)
    model: str = Field(max_length=128)
    schema_name: str = Field(min_length=1, max_length=128)
    syntactically_valid_json: bool = False
    schema_valid: bool = False
    semantically_verified: bool = False
    validated_output: Optional[Any] = None
    missing_fields: List[str] = Field(default_factory=list)
    unexpected_fields: List[str] = Field(default_factory=list)
    validation_errors: List[StructuredFieldIssue] = Field(default_factory=list)
    usage: Optional[LLMTokenUsage] = None
    finish_reason: Optional[str] = Field(default=None, max_length=64)
    latency_ms: Optional[float] = Field(default=None, ge=0.0)
    response_bytes: Optional[int] = Field(default=None, ge=0)
    context_truncated: bool = False
    retrieval_truncated: bool = False
    context_budget: Optional[Dict[str, Any]] = None
    provider_response: Optional[LLMGenerationResponse] = None
    error: Optional[LLMErrorInfo] = None


def _safe_issue_field(raw_field: str, *, fallback: str = "field") -> str:
    cleaned = raw_field.strip() if isinstance(raw_field, str) else ""
    if not cleaned:
        return fallback
    scrubbed = scrub_llm_error_message(cleaned)[:128].strip()
    return scrubbed or fallback


def _expected_field_names(output_model: Type[PydanticBaseModel]) -> Tuple[set[str], set[str]]:
    """Return (accepted_keys_including_aliases, required_keys)."""
    accepted: set[str] = set()
    required: set[str] = set()
    for name, info in output_model.model_fields.items():
        accepted.add(name)
        alias = getattr(info, "validation_alias", None) or getattr(info, "alias", None)
        if isinstance(alias, str) and alias:
            accepted.add(alias)
        if info.is_required():
            required.add(name)
    return accepted, required


def validate_structured_json_output(
    raw_output: Any,
    output_model: Type[SchemaT],
    *,
    reject_unexpected_fields: bool = True,
    max_bytes: int = DEFAULT_MAX_STRUCTURED_JSON_BYTES,
    semantic_validator: Optional[Callable[[SchemaT], Tuple[bool, Optional[str]]]] = None,
) -> StructuredOutputValidationResult:
    """
    Strictly parse JSON object text or dict against `output_model`:
      1. Rejects non-JSON text, NaN/Infinity/-Infinity constants, trailing garbage,
         markdown code fences, oversized text, and non-object JSON roots.
      2. Separates missing required fields from unexpected keys explicitly.
      3. Enforces Pydantic field types/validators (and extra='forbid' semantics).
      4. Sets `semantically_verified=True` ONLY if `semantic_validator` succeeds.
    """
    schema_name = output_model.__name__

    if isinstance(raw_output, str):
        raw_bytes = len(raw_output.encode("utf-8", errors="replace"))
        if raw_bytes > max_bytes:
            msg = f"LLM output exceeded maximum structured JSON limit of {max_bytes} bytes"
            return StructuredOutputValidationResult(
                ok=False,
                status=StructuredOutputStatusEnum.RESPONSE_TOO_LARGE,
                schema_name=schema_name,
                validation_errors=[
                    StructuredFieldIssue(
                        field="llm_output", issue_type="response_too_large", message=msg
                    )
                ],
                error=LLMErrorInfo(
                    category=LLMErrorCategoryEnum.RESPONSE_TOO_LARGE,
                    message=msg,
                    retryable=False,
                ),
            )
        stripped = raw_output.strip()
        if not stripped:
            return StructuredOutputValidationResult(
                ok=False,
                status=StructuredOutputStatusEnum.INVALID_JSON,
                schema_name=schema_name,
                validation_errors=[
                    StructuredFieldIssue(
                        field="llm_output",
                        issue_type="empty_output",
                        message="LLM output string is empty",
                    )
                ],
                error=LLMErrorInfo(
                    category=LLMErrorCategoryEnum.INVALID_JSON,
                    message="LLM output string is empty",
                    retryable=False,
                ),
            )
        try:
            parsed = safe_json_loads(stripped, max_depth=MAX_PHASE3_JSON_DEPTH)
        except (json.JSONDecodeError, ValueError) as exc:
            msg = scrub_llm_error_message(f"Invalid JSON in LLM output: {type(exc).__name__}")
            return StructuredOutputValidationResult(
                ok=False,
                status=StructuredOutputStatusEnum.INVALID_JSON,
                schema_name=schema_name,
                validation_errors=[
                    StructuredFieldIssue(
                        field="llm_output", issue_type="invalid_json", message=msg
                    )
                ],
                error=LLMErrorInfo(
                    category=LLMErrorCategoryEnum.INVALID_JSON,
                    message=msg,
                    retryable=False,
                ),
            )
    elif isinstance(raw_output, dict):
        try:
            validate_json_nesting_depth(raw_output, max_depth=MAX_PHASE3_JSON_DEPTH)
        except ValueError as exc:
            msg = scrub_llm_error_message(f"Unsafe JSON nesting in LLM output: {type(exc).__name__}")
            return StructuredOutputValidationResult(
                ok=False,
                status=StructuredOutputStatusEnum.INVALID_JSON,
                schema_name=schema_name,
                validation_errors=[
                    StructuredFieldIssue(
                        field="llm_output", issue_type="excessive_nesting_depth", message=msg
                    )
                ],
                error=LLMErrorInfo(
                    category=LLMErrorCategoryEnum.INVALID_JSON,
                    message=msg,
                    retryable=False,
                ),
            )
        if contains_non_finite_number(raw_output, max_depth=MAX_PHASE3_JSON_DEPTH):
            msg = "Non-finite numeric value (NaN or Infinity) is forbidden in LLM output"
            return StructuredOutputValidationResult(
                ok=False,
                status=StructuredOutputStatusEnum.INVALID_JSON,
                schema_name=schema_name,
                validation_errors=[
                    StructuredFieldIssue(
                        field="llm_output", issue_type="non_finite_number", message=msg
                    )
                ],
                error=LLMErrorInfo(
                    category=LLMErrorCategoryEnum.INVALID_JSON,
                    message=msg,
                    retryable=False,
                ),
            )
        parsed = dict(raw_output)
    else:
        return StructuredOutputValidationResult(
            ok=False,
            status=StructuredOutputStatusEnum.INVALID_JSON,
            schema_name=schema_name,
            validation_errors=[
                StructuredFieldIssue(
                    field="llm_output",
                    issue_type="invalid_type",
                    message="LLM structured output must be a JSON object string or dict",
                )
            ],
            error=LLMErrorInfo(
                category=LLMErrorCategoryEnum.INVALID_JSON,
                message="LLM structured output must be a JSON object",
                retryable=False,
            ),
        )

    if not isinstance(parsed, dict):
        return StructuredOutputValidationResult(
            ok=False,
            status=StructuredOutputStatusEnum.INVALID_JSON,
            schema_name=schema_name,
            validation_errors=[
                StructuredFieldIssue(
                    field="llm_output",
                    issue_type="non_object_root",
                    message="LLM structured output JSON root must be an object",
                )
            ],
            error=LLMErrorInfo(
                category=LLMErrorCategoryEnum.INVALID_JSON,
                message="LLM structured output JSON root must be an object",
                retryable=False,
            ),
        )

    forbidden_nested = find_forbidden_knowledge_key(
        parsed,
        forbidden_keys=FORBIDDEN_LLM_PAYLOAD_KEYS,
        max_depth=MAX_FORBIDDEN_KEY_SCAN_DEPTH,
    )
    if forbidden_nested is not None:
        safe_key = _safe_issue_field(forbidden_nested, fallback="forbidden_key")
        msg = scrub_llm_error_message(
            f"Rejected structured output containing forbidden payload key '{safe_key}'"
        )
        return StructuredOutputValidationResult(
            ok=False,
            status=StructuredOutputStatusEnum.UNEXPECTED_FIELDS,
            schema_name=schema_name,
            syntactically_valid_json=True,
            schema_valid=False,
            parsed_payload=None,
            unexpected_fields=[safe_key],
            validation_errors=[
                StructuredFieldIssue(
                    field=safe_key,
                    issue_type="forbidden_payload_key",
                    message=msg,
                )
            ],
            error=LLMErrorInfo(
                category=LLMErrorCategoryEnum.SCHEMA_VALIDATION_FAILED,
                message=msg,
                retryable=False,
            ),
        )

    accepted_keys, required_keys = _expected_field_names(output_model)
    present_keys = {str(k) for k in parsed.keys()}
    unexpected_fields = sorted(k for k in present_keys if k not in accepted_keys)
    safe_unexpected = [
        _safe_issue_field(uf, fallback="<empty_key>") for uf in unexpected_fields[:64]
    ]
    missing_fields = sorted(
        k
        for k in required_keys
        if k not in present_keys
        and not any(
            getattr(output_model.model_fields[k], a, None) in present_keys
            for a in ("alias", "validation_alias")
        )
    )
    safe_missing = [
        _safe_issue_field(mf, fallback="<missing>") for mf in missing_fields[:64]
    ]

    if reject_unexpected_fields and unexpected_fields:
        msg = scrub_llm_error_message(
            f"Unexpected field(s) not permitted by {schema_name}: {', '.join(safe_unexpected[:8])}"
        )
        return StructuredOutputValidationResult(
            ok=False,
            status=StructuredOutputStatusEnum.UNEXPECTED_FIELDS,
            schema_name=schema_name,
            syntactically_valid_json=True,
            schema_valid=False,
            parsed_payload=None,
            missing_fields=safe_missing,
            unexpected_fields=safe_unexpected,
            validation_errors=[
                StructuredFieldIssue(
                    field=suf,
                    issue_type="unexpected_field",
                    message=scrub_llm_error_message(
                        f"Unexpected field '{suf}' rejected by strict schema policy"
                    ),
                )
                for suf in safe_unexpected[:16]
            ],
            error=LLMErrorInfo(
                category=LLMErrorCategoryEnum.SCHEMA_VALIDATION_FAILED,
                message=msg,
                retryable=False,
            ),
        )

    if missing_fields:
        msg = scrub_llm_error_message(
            f"Missing required field(s) for {schema_name}: {', '.join(safe_missing[:8])}"
        )
        return StructuredOutputValidationResult(
            ok=False,
            status=StructuredOutputStatusEnum.MISSING_REQUIRED_FIELD,
            schema_name=schema_name,
            syntactically_valid_json=True,
            schema_valid=False,
            parsed_payload=None,
            missing_fields=safe_missing,
            unexpected_fields=safe_unexpected,
            validation_errors=[
                StructuredFieldIssue(
                    field=smf,
                    issue_type="missing_required_field",
                    message=scrub_llm_error_message(f"Required field '{smf}' is missing"),
                )
                for smf in safe_missing[:16]
            ],
            error=LLMErrorInfo(
                category=LLMErrorCategoryEnum.SCHEMA_VALIDATION_FAILED,
                message=msg,
                retryable=False,
            ),
        )

    candidate_input = parsed
    if not reject_unexpected_fields and unexpected_fields:
        candidate_input = {k: v for k, v in parsed.items() if str(k) in accepted_keys}

    try:
        validated = output_model.model_validate(candidate_input)
    except ValidationError as exc:
        issues: List[StructuredFieldIssue] = []
        extra_keys: List[str] = list(safe_unexpected)
        missing_from_pydantic: List[str] = list(safe_missing)
        for err in exc.errors()[:16]:
            raw_loc = ".".join(str(p) for p in err.get("loc", ())) or "body"
            loc = _safe_issue_field(raw_loc, fallback="body")
            etype = str(err.get("type", "validation_error"))[:64]
            emsg = scrub_llm_error_message(str(err.get("msg", "Invalid field value")))
            issues.append(StructuredFieldIssue(field=loc, issue_type=etype, message=emsg))
            if etype == "missing" and loc not in missing_from_pydantic and len(missing_from_pydantic) < 64:
                missing_from_pydantic.append(loc)
            elif etype == "extra_forbidden" and loc not in extra_keys and len(extra_keys) < 64:
                extra_keys.append(loc)

        status_val = StructuredOutputStatusEnum.SCHEMA_VALIDATION_ERROR
        if missing_from_pydantic:
            status_val = StructuredOutputStatusEnum.MISSING_REQUIRED_FIELD
        elif reject_unexpected_fields and extra_keys:
            status_val = StructuredOutputStatusEnum.UNEXPECTED_FIELDS

        summary = issues[0].message if issues else f"{schema_name} validation failed"
        return StructuredOutputValidationResult(
            ok=False,
            status=status_val,
            schema_name=schema_name,
            syntactically_valid_json=True,
            schema_valid=False,
            parsed_payload=None,
            missing_fields=missing_from_pydantic,
            unexpected_fields=extra_keys,
            validation_errors=issues,
            error=LLMErrorInfo(
                category=LLMErrorCategoryEnum.SCHEMA_VALIDATION_FAILED,
                message=summary,
                retryable=False,
            ),
        )

    semantically_verified = False
    if semantic_validator is not None:
        try:
            sem_ok, sem_reason = semantic_validator(validated)
        except Exception as exc:
            sem_ok = False
            sem_reason = f"Semantic validation error ({type(exc).__name__})"
        if not sem_ok:
            msg = scrub_llm_error_message(
                sem_reason or f"{schema_name} failed domain semantic verification"
            )
            return StructuredOutputValidationResult(
                ok=False,
                status=StructuredOutputStatusEnum.SEMANTIC_VALIDATION_FAILED,
                schema_name=schema_name,
                syntactically_valid_json=True,
                schema_valid=True,
                semantically_verified=False,
                parsed_payload=None,
                missing_fields=[],
                unexpected_fields=safe_unexpected,
                validation_errors=[
                    StructuredFieldIssue(
                        field="semantic_validation",
                        issue_type="semantic_validation_failed",
                        message=msg,
                    )
                ],
                error=LLMErrorInfo(
                    category=LLMErrorCategoryEnum.VALIDATION_ERROR,
                    message=msg,
                    retryable=False,
                ),
            )
        semantically_verified = True

    return StructuredOutputValidationResult(
        ok=True,
        status=StructuredOutputStatusEnum.VALID,
        schema_name=schema_name,
        syntactically_valid_json=True,
        schema_valid=True,
        semantically_verified=semantically_verified,
        parsed_payload=candidate_input,
        validated_output=validated,
        missing_fields=[],
        unexpected_fields=safe_unexpected if not reject_unexpected_fields else [],
        validation_errors=[],
        error=None,
    )


_ERROR_CAT_TO_STRUCTURED_STATUS: Dict[LLMErrorCategoryEnum, StructuredOutputStatusEnum] = {
    LLMErrorCategoryEnum.DISABLED: StructuredOutputStatusEnum.DISABLED,
    LLMErrorCategoryEnum.UNCONFIGURED: StructuredOutputStatusEnum.UNCONFIGURED,
    LLMErrorCategoryEnum.TIMEOUT: StructuredOutputStatusEnum.TIMEOUT,
    LLMErrorCategoryEnum.UNAVAILABLE: StructuredOutputStatusEnum.UNAVAILABLE,
    LLMErrorCategoryEnum.MODEL_NOT_FOUND: StructuredOutputStatusEnum.MODEL_NOT_FOUND,
    LLMErrorCategoryEnum.RESPONSE_TOO_LARGE: StructuredOutputStatusEnum.RESPONSE_TOO_LARGE,
    LLMErrorCategoryEnum.INVALID_JSON: StructuredOutputStatusEnum.INVALID_JSON,
    LLMErrorCategoryEnum.UNSUPPORTED_CAPABILITY: StructuredOutputStatusEnum.UNSUPPORTED_CAPABILITY,
    LLMErrorCategoryEnum.MALFORMED_RESPONSE: StructuredOutputStatusEnum.PROVIDER_ERROR,
    LLMErrorCategoryEnum.VALIDATION_ERROR: StructuredOutputStatusEnum.SCHEMA_VALIDATION_ERROR,
    LLMErrorCategoryEnum.PROVIDER_ERROR: StructuredOutputStatusEnum.PROVIDER_ERROR,
}


def build_structured_generation_failure(
    provider_response: LLMGenerationResponse,
    *,
    schema_name: str,
) -> StructuredGenerationResult:
    """Convert an unsuccessful `LLMGenerationResponse` into an explicit failure result."""
    raw_err = provider_response.error or LLMErrorInfo(
        category=LLMErrorCategoryEnum.PROVIDER_ERROR,
        message="LLM generation failed",
        retryable=False,
    )
    err_info = raw_err.model_copy(
        update={"message": scrub_llm_error_message(raw_err.message)}
    )
    mapped_status = _ERROR_CAT_TO_STRUCTURED_STATUS.get(
        err_info.category, StructuredOutputStatusEnum.PROVIDER_ERROR
    )
    return StructuredGenerationResult(
        ok=False,
        status=mapped_status,
        provider=provider_response.provider,
        model=provider_response.model,
        schema_name=schema_name,
        syntactically_valid_json=False,
        schema_valid=False,
        semantically_verified=False,
        validated_output=None,
        usage=provider_response.usage,
        finish_reason=provider_response.finish_reason,
        latency_ms=provider_response.latency_ms,
        response_bytes=provider_response.response_bytes,
        provider_response=provider_response,
        error=err_info,
    )


def build_security_analysis_semantic_validator(
    *,
    allowed_evidence_refs: Optional[List[str]] = None,
    retrieved_contexts: Any = (),
    expected_tenant_id: Optional[str] = None,
    deterministic_severity: Optional[int] = None,
    candidate_iocs: Any = (),
    require_uncertainty_when_insufficient: bool = True,
    has_non_rag_authoritative_evidence: bool = False,
    scan_text_for_hallucinated_mitre: bool = True,
    mitre_kb: Any = None,
) -> Callable[[PydanticBaseModel], Tuple[bool, Optional[str]]]:
    """
    Build a `semantic_validator` callback connecting `validate_structured_json_output` /
    `LLMRuntimeService.generate_structured` directly to `validate_untrusted_llm_output_security`.
    """
    from app.llm.security_evaluation import validate_untrusted_llm_output_security

    def _validate(validated_model: PydanticBaseModel) -> Tuple[bool, Optional[str]]:
        audit = validate_untrusted_llm_output_security(
            validated_model.model_dump(mode="python"),
            allowed_evidence_refs=allowed_evidence_refs,
            retrieved_contexts=retrieved_contexts,
            expected_tenant_id=expected_tenant_id,
            deterministic_severity=deterministic_severity,
            candidate_iocs=candidate_iocs,
            require_uncertainty_when_insufficient=require_uncertainty_when_insufficient,
            has_non_rag_authoritative_evidence=has_non_rag_authoritative_evidence,
            scan_text_for_hallucinated_mitre=scan_text_for_hallucinated_mitre,
            mitre_kb=mitre_kb,
        )
        if audit.valid:
            return True, None
        reason = (
            "; ".join(f"[{v.code}] {v.message}" for v in audit.violations[:3])
            if audit.violations
            else "Security semantic validation failed"
        )
        return False, scrub_llm_error_message(reason)

    return _validate


def validate_structured_security_analysis(
    raw_output: Any,
    *,
    allowed_evidence_refs: Optional[List[str]] = None,
    retrieved_contexts: Any = (),
    expected_tenant_id: Optional[str] = None,
    deterministic_severity: Optional[int] = None,
    candidate_iocs: Any = (),
    require_uncertainty_when_insufficient: bool = True,
    has_non_rag_authoritative_evidence: bool = False,
    scan_text_for_hallucinated_mitre: bool = True,
    mitre_kb: Any = None,
    max_bytes: int = DEFAULT_MAX_STRUCTURED_JSON_BYTES,
) -> StructuredOutputValidationResult:
    """
    Validate raw untrusted `LLMSecurityAnalysisOutput` JSON through strict schema checks
    AND Phase 4 fail-closed cybersecurity verification (`validate_untrusted_llm_output_security`).
    """
    from app.llm.contracts import LLMSecurityAnalysisOutput

    return validate_structured_json_output(
        raw_output,
        LLMSecurityAnalysisOutput,
        reject_unexpected_fields=True,
        max_bytes=max_bytes,
        semantic_validator=build_security_analysis_semantic_validator(
            allowed_evidence_refs=allowed_evidence_refs,
            retrieved_contexts=retrieved_contexts,
            expected_tenant_id=expected_tenant_id,
            deterministic_severity=deterministic_severity,
            candidate_iocs=candidate_iocs,
            require_uncertainty_when_insufficient=require_uncertainty_when_insufficient,
            has_non_rag_authoritative_evidence=has_non_rag_authoritative_evidence,
            scan_text_for_hallucinated_mitre=scan_text_for_hallucinated_mitre,
            mitre_kb=mitre_kb,
        ),
    )


__all__ = [
    "DEFAULT_MAX_STRUCTURED_JSON_BYTES",
    "StructuredFieldIssue",
    "StructuredGenerationResult",
    "StructuredOutputStatusEnum",
    "StructuredOutputValidationResult",
    "build_security_analysis_semantic_validator",
    "build_structured_generation_failure",
    "validate_structured_json_output",
    "validate_structured_security_analysis",
]
