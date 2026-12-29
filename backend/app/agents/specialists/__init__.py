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
    MAX_SPECIALIST_OUTPUT_BYTES,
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

from app.agents.specialists.handoff_security import (
    ChainedSpecialistExecutionReport,
    DEFAULT_HANDOFF_CHAIN_TIMEOUT_SECONDS,
    HandoffSecurityVerdict,
    MAX_CHAIN_HANDOFF_STEPS,
    MAX_HANDOFF_CHAIN_TIMEOUT_SECONDS,
    MAX_HANDOFF_OUTPUT_BYTES,
    SpecialistHandoffStep,
    execute_validated_specialist_chain,
    validate_upstream_result_for_handoff,
)
from app.agents.specialists.log_hunt_mitre import (
    BoundedInvestigationQuery,
    LogAnalysisSpecialist,
    MitreContextSpecialist,
    ThreatHuntingSpecialist,
)
from app.agents.specialists.triage_ti_ioc import (
    AlertTriageSpecialist,
    IOCInvestigationSpecialist,
    ThreatIntelSpecialist,
)


def build_default_security_specialists(
    *,
    ti_registry=None,
    ti_enabled: bool = False,
    mitre_kb=None,
):
    """Return a clean read-only registry of all 6 Phase 5 security specialists for DJ's orchestrator."""
    return {
        SpecialistAgentIdEnum.TRIAGE: AlertTriageSpecialist(
            ti_registry=ti_registry,
            mitre_kb=mitre_kb,
        ),
        SpecialistAgentIdEnum.THREAT_INTEL: ThreatIntelSpecialist(
            ti_registry=ti_registry,
            ti_enabled=ti_enabled,
        ),
        SpecialistAgentIdEnum.IOC: IOCInvestigationSpecialist(
            ti_registry=ti_registry,
        ),
        SpecialistAgentIdEnum.LOG_ANALYSIS: LogAnalysisSpecialist(
            mitre_kb=mitre_kb,
        ),
        SpecialistAgentIdEnum.THREAT_HUNTING: ThreatHuntingSpecialist(
            mitre_kb=mitre_kb,
        ),
        SpecialistAgentIdEnum.MITRE_CONTEXT: MitreContextSpecialist(
            mitre_kb=mitre_kb,
        ),
    }


__all__ = [
    "AGENT_TO_SUPPORTED_TASK_TYPE",
    "AlertTriageSpecialist",
    "BoundedInvestigationQuery",
    "IOCInvestigationSpecialist",
    "LogAnalysisSpecialist",
    "MitreContextSpecialist",
    "ThreatHuntingSpecialist",
    "ThreatIntelSpecialist",
    "build_default_security_specialists",
    "ChainedSpecialistExecutionReport",
    "DEFAULT_HANDOFF_CHAIN_TIMEOUT_SECONDS",
    "HandoffSecurityVerdict",
    "MAX_CHAIN_HANDOFF_STEPS",
    "MAX_HANDOFF_CHAIN_TIMEOUT_SECONDS",
    "MAX_HANDOFF_OUTPUT_BYTES",
    "MAX_SPECIALIST_OUTPUT_BYTES",
    "SpecialistHandoffStep",
    "execute_validated_specialist_chain",
    "validate_upstream_result_for_handoff",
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
