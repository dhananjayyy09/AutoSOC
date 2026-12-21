"""
AutoSOC - Provider-Neutral LLM Foundation, Security Contracts & Boundary Layer (Day 12)

Exports minimized security input contracts, strict output validation,
prompt-injection boundary isolation, deterministic evaluation fixtures, and the
provider-neutral LLM interface, runtime service, and Ollama/fixture adapters.
"""

from app.llm.boundary import (
    EVENT_DATA_BEGIN_DELIMITER,
    EVENT_DATA_END_DELIMITER,
    TI_DATA_BEGIN_DELIMITER,
    TI_DATA_END_DELIMITER,
    PromptBoundaryEnvelope,
    PromptInjectionScanResult,
    TrustZoneEnum,
    build_prompt_boundary_envelope,
    scan_llm_request_for_injection,
    scan_untrusted_text,
)
from app.llm.contracts import (
    FORBIDDEN_LLM_INPUT_KEYS,
    MAX_COMMAND_LINE_PREVIEW_CHARS,
    MAX_SUMMARY_CHARS,
    MAX_TI_EVIDENCE_CHARS,
    MAX_UNCERTAIN_CONFIDENCE,
    LLMAnalysisTaskEnum,
    LLMAssessmentEnum,
    LLMMitreReference,
    LLMOutputValidationResult,
    LLMOutputValidationStatusEnum,
    LLMSafeNormalizedEventSummary,
    LLMSafeObservableInput,
    LLMSecurityAnalysisOutput,
    LLMSecurityAnalysisRequest,
    build_safe_llm_analysis_request,
    contains_forbidden_llm_input_keys,
    validate_llm_analysis_output,
    verify_ti_verdicts_unchanged,
)
from app.llm.evaluation_fixtures import (
    LLMEvaluationFixture,
    get_day12_evaluation_fixture,
    get_day12_evaluation_fixtures,
)
from app.llm.provider_contract import (
    FORBIDDEN_LLM_PAYLOAD_KEYS,
    LLMProviderProtocol,
    redact_http_headers,
    scrub_llm_error_message,
)
from app.llm.schemas import (
    LLMErrorCategoryEnum,
    LLMErrorInfo,
    LLMGenerationRequest,
    LLMGenerationResponse,
    LLMMessage,
    LLMModelMetadata,
    LLMProviderCapabilities,
    LLMProviderStatusEnum,
    LLMProviderStatusResponse,
    LLMRuntimeContextTelemetry,
    LLMTokenUsage,
    attach_status_context_telemetry,
    build_llm_runtime_context_telemetry,
    sanitize_base_url,
)
from app.llm.structured_output import (
    DEFAULT_MAX_STRUCTURED_JSON_BYTES,
    StructuredFieldIssue,
    StructuredGenerationResult,
    StructuredOutputStatusEnum,
    StructuredOutputValidationResult,
    build_security_analysis_semantic_validator,
    build_structured_generation_failure,
    validate_structured_json_output,
    validate_structured_security_analysis,
)

__all__ = [
    "DEFAULT_MAX_STRUCTURED_JSON_BYTES",
    "EVENT_DATA_BEGIN_DELIMITER",
    "EVENT_DATA_END_DELIMITER",
    "FORBIDDEN_LLM_INPUT_KEYS",
    "FORBIDDEN_LLM_PAYLOAD_KEYS",
    "LLMAnalysisTaskEnum",
    "LLMAssessmentEnum",
    "LLMErrorCategoryEnum",
    "LLMErrorInfo",
    "LLMEvaluationFixture",
    "LLMGenerationRequest",
    "LLMGenerationResponse",
    "LLMMessage",
    "LLMMitreReference",
    "LLMModelMetadata",
    "LLMOutputValidationResult",
    "LLMOutputValidationStatusEnum",
    "LLMProviderCapabilities",
    "LLMProviderProtocol",
    "LLMProviderStatusEnum",
    "LLMProviderStatusResponse",
    "LLMRuntimeContextTelemetry",
    "LLMSafeNormalizedEventSummary",
    "LLMSafeObservableInput",
    "LLMSecurityAnalysisOutput",
    "LLMSecurityAnalysisRequest",
    "LLMTokenUsage",
    "MAX_COMMAND_LINE_PREVIEW_CHARS",
    "MAX_SUMMARY_CHARS",
    "MAX_TI_EVIDENCE_CHARS",
    "MAX_UNCERTAIN_CONFIDENCE",
    "PromptBoundaryEnvelope",
    "PromptInjectionScanResult",
    "StructuredFieldIssue",
    "StructuredGenerationResult",
    "StructuredOutputStatusEnum",
    "StructuredOutputValidationResult",
    "TI_DATA_BEGIN_DELIMITER",
    "TI_DATA_END_DELIMITER",
    "TrustZoneEnum",
    "attach_status_context_telemetry",
    "build_llm_runtime_context_telemetry",
    "build_prompt_boundary_envelope",
    "build_safe_llm_analysis_request",
    "build_security_analysis_semantic_validator",
    "build_structured_generation_failure",
    "contains_forbidden_llm_input_keys",
    "get_day12_evaluation_fixture",
    "get_day12_evaluation_fixtures",
    "redact_http_headers",
    "sanitize_base_url",
    "scan_llm_request_for_injection",
    "scan_untrusted_text",
    "scrub_llm_error_message",
    "validate_llm_analysis_output",
    "validate_structured_json_output",
    "validate_structured_security_analysis",
    "verify_ti_verdicts_unchanged",
]

try:
    from app.llm.ollama_adapter import (
        DeterministicFixtureLLMProvider,
        OllamaLLMProvider,
    )
    from app.llm.service import (
        LLMRuntimeService,
        build_configured_llm_provider,
        get_llm_rag_boundary_service,
        get_llm_service,
    )

    __all__.extend(
        [
            "DeterministicFixtureLLMProvider",
            "LLMRagContextBoundary",
            "LLMRagContextBundle",
            "LLMRagContextChunk",
            "LLMRagContextRequest",
            "LLMRuntimeService",
            "OllamaLLMProvider",
            "RAGContextBudgetMetadata",
            "RAG_CONTEXT_BEGIN_DELIMITER",
            "RAG_CONTEXT_END_DELIMITER",
            "build_configured_llm_provider",
            "build_rag_evidence_ref_id",
            "get_llm_rag_boundary_service",
            "get_llm_service",
            "summarize_rag_context_budget",
        ]
    )
except ImportError:
    pass


_RAG_BOUNDARY_EXPORTS = frozenset(
    {
        "LLMRagContextBoundary",
        "LLMRagContextBundle",
        "LLMRagContextChunk",
        "LLMRagContextRequest",
        "RAGContextBudgetMetadata",
        "RAG_CONTEXT_BEGIN_DELIMITER",
        "RAG_CONTEXT_END_DELIMITER",
        "build_rag_evidence_ref_id",
        "summarize_rag_context_budget",
    }
)


def __getattr__(name: str):
    if name in _RAG_BOUNDARY_EXPORTS:
        from app.llm import rag_boundary

        return getattr(rag_boundary, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
