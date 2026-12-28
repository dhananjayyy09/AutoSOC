"""
AutoSOC — Phase 5 Week 17 Security Specialist Agents Package (Pranjal-Owned)

Provides strictly bounded, advisory-only security investigation contracts and
specialist implementations reusing Phase 1–4 cybersecurity, TI, MITRE ATT&CK,
RAG boundary, tenant isolation, and secret-redaction controls.

Never modifies `backend/app/agents/__init__.py` so DJ's orchestrator modules
integrate with zero merge conflicts.
"""

from app.agents.specialists.contracts import (
    AGENT_TO_SUPPORTED_TASK_TYPE,
    SPECIALIST_CONTRACT_SCHEMA_VERSION,
    SPECIALIST_TIMEOUT_BUDGETS_SECONDS,
    EvidenceSufficiencyStatusEnum,
    IOCIntelligenceStatusEnum,
    InvestigationSecurityContext,
    ObservedEventRecord,
    SecuritySpecialistProtocol,
    SpecialistAgentIdEnum,
    SpecialistErrorCategoryEnum,
    SpecialistErrorInfo,
    SpecialistIOCFinding,
    SpecialistMitreContextItem,
    SpecialistOutcomeStatusEnum,
    SpecialistOutputValidationResult,
    SpecialistTaskRequest,
    SpecialistTaskResponse,
    SpecialistTaskTypeEnum,
    SpecialistUntrustedInputReport,
    SuspectedBehaviorHypothesis,
    build_insufficient_evidence_response,
    build_rejected_specialist_response,
    sanitize_untrusted_specialist_text,
    validate_specialist_output,
    validate_specialist_request_security,
)

from app.agents.specialists.triage_ti_ioc import (
    AlertTriageSpecialist,
    IOCInvestigationSpecialist,
    ThreatIntelSpecialist,
)

__all__ = [
    "AGENT_TO_SUPPORTED_TASK_TYPE",
    "AlertTriageSpecialist",
    "IOCInvestigationSpecialist",
    "ThreatIntelSpecialist",
    "SPECIALIST_CONTRACT_SCHEMA_VERSION",
    "SPECIALIST_TIMEOUT_BUDGETS_SECONDS",
    "EvidenceSufficiencyStatusEnum",
    "IOCIntelligenceStatusEnum",
    "InvestigationSecurityContext",
    "ObservedEventRecord",
    "SecuritySpecialistProtocol",
    "SpecialistAgentIdEnum",
    "SpecialistErrorCategoryEnum",
    "SpecialistErrorInfo",
    "SpecialistIOCFinding",
    "SpecialistMitreContextItem",
    "SpecialistOutcomeStatusEnum",
    "SpecialistOutputValidationResult",
    "SpecialistTaskRequest",
    "SpecialistTaskResponse",
    "SpecialistTaskTypeEnum",
    "SpecialistUntrustedInputReport",
    "SuspectedBehaviorHypothesis",
    "build_insufficient_evidence_response",
    "build_rejected_specialist_response",
    "sanitize_untrusted_specialist_text",
    "validate_specialist_output",
    "validate_specialist_request_security",
]
