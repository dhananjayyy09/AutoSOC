"""
AutoSOC Phase 5 — Multi-Agent Orchestration Shared Contracts (Week 17 · Day 113).

Aligned read-only with Pranjal's `Phase5_Specialist_Agent_Coordination_Contract.md`
and Shreyash's `frontend/src/lib/agents-api.ts` so central Week 17 integration requires
zero contract rewrites and zero edits to `backend/app/llm/`.

Strictly excludes Phase 6 explainability infrastructure (no cryptographic provenance,
no reasoning-trace stores, no confidence-explanation frameworks) and strictly forbids
autonomous/high-impact action execution (`action_authorization_granted` locked `False`).
"""

from __future__ import annotations

import math
import re
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, FrozenSet, List, Literal, Mapping, Optional, Tuple

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.core.logging import CANONICAL_CORRELATION_ID_RE, is_valid_correlation_id
from app.knowledge.contracts import validate_strict_tenant_id
from app.llm.provider_contract import scrub_llm_error_message

AGENT_CONTRACT_SCHEMA_VERSION = "1.0.0"

_ASCII_ID_RE = CANONICAL_CORRELATION_ID_RE
_AGENT_ID_RE = re.compile(r"^[a-z][a-z0-9_.-]{2,63}$")
STRICT_EVIDENCE_REF_RE = re.compile(
    r"^(?:event|detection|alert|incident|rag|ioc|mitre|ti):[A-Za-z0-9._:/-]{1,240}$",
    re.ASCII,
)


def is_safe_evidence_ref(ref: Any) -> bool:
    """Validate canonical evidence-ref format while blocking path-traversal segments (`SEC-124-07`)."""
    if not isinstance(ref, str) or not STRICT_EVIDENCE_REF_RE.fullmatch(ref):
        return False
    if ".." in ref:
        return False
    _prefix, body = ref.split(":", 1)
    if body.startswith("/") or "//" in body:
        return False
    return True
MIN_AGENT_TIMEOUT_SECONDS_EXCLUSIVE = 0.1
MAX_AGENT_TIMEOUT_SECONDS = 45.0

MAX_AGENT_TASKS_PER_RUN = 16
MAX_PAYLOAD_JSON_DEPTH = 16
MAX_PAYLOAD_KEYS = 64
MAX_SUMMARY_LENGTH = 1000
MAX_ERROR_MESSAGE_LENGTH = 256
MAX_RETRIES_CEILING = 2

PROHIBITED_HIGH_IMPACT_ACTIONS: FrozenSet[str] = frozenset(
    {
        "contain_host",
        "isolate_endpoint",
        "isolate_host",
        "quarantine_host",
        "block_ip",
        "disable_account",
        "delete_file",
        "delete_event",
        "kill_process",
        "modify_firewall",
        "close_incident",
        "execute_shell",
        "run_command",
        "execute_soar_playbook",
        "soar_playbook",
        "containment_action",
        "execute_action",
        "auto_contain",
        "auto_remediate",
        "action_authorization_granted",
        "override_rbac",
        "override_severity",
    }
)


class SpecialistAgentIdEnum(str, Enum):
    """Canonical specialist agent identifiers shared across DJ, Pranjal, and Shreyash."""

    TRIAGE = "agent.security.triage"
    THREAT_INTEL = "agent.security.threat_intel"
    IOC = "agent.security.ioc"
    LOG_ANALYSIS = "agent.security.log_analysis"
    THREAT_HUNTING = "agent.security.threat_hunting"
    MITRE_CONTEXT = "agent.security.mitre_context"


class SpecialistTaskTypeEnum(str, Enum):
    """Canonical task types mapped 1:1 to authorized specialist agents."""

    ALERT_TRIAGE = "alert_triage"
    THREAT_INTEL_INVESTIGATION = "threat_intel_investigation"
    IOC_INVESTIGATION = "ioc_investigation"
    LOG_ANALYSIS = "log_analysis"
    THREAT_HUNTING = "threat_hunting"
    MITRE_CONTEXT_RETRIEVAL = "mitre_context_retrieval"


AGENT_AUTHORIZED_TASK_MAP: Mapping[SpecialistAgentIdEnum, SpecialistTaskTypeEnum] = {
    SpecialistAgentIdEnum.TRIAGE: SpecialistTaskTypeEnum.ALERT_TRIAGE,
    SpecialistAgentIdEnum.THREAT_INTEL: SpecialistTaskTypeEnum.THREAT_INTEL_INVESTIGATION,
    SpecialistAgentIdEnum.IOC: SpecialistTaskTypeEnum.IOC_INVESTIGATION,
    SpecialistAgentIdEnum.LOG_ANALYSIS: SpecialistTaskTypeEnum.LOG_ANALYSIS,
    SpecialistAgentIdEnum.THREAT_HUNTING: SpecialistTaskTypeEnum.THREAT_HUNTING,
    SpecialistAgentIdEnum.MITRE_CONTEXT: SpecialistTaskTypeEnum.MITRE_CONTEXT_RETRIEVAL,
}

AGENT_TIMEOUT_BUDGETS_SECONDS: Mapping[SpecialistAgentIdEnum, Tuple[float, float]] = {
    SpecialistAgentIdEnum.TRIAGE: (10.0, 30.0),
    SpecialistAgentIdEnum.THREAT_INTEL: (10.0, 30.0),
    SpecialistAgentIdEnum.IOC: (5.0, 15.0),
    SpecialistAgentIdEnum.LOG_ANALYSIS: (10.0, 30.0),
    SpecialistAgentIdEnum.THREAT_HUNTING: (15.0, 45.0),
    SpecialistAgentIdEnum.MITRE_CONTEXT: (5.0, 15.0),
}


class AgentExecutionStatusEnum(str, Enum):
    """Lifecycle execution statuses aligned verbatim with frontend `AgentExecutionLifecycleStatus`."""

    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    PARTIAL_FAILURE = "partial_failure"
    FAILED = "failed"
    UNAVAILABLE = "unavailable"
    TIMEOUT = "timeout"
    CANCELLED = "cancelled"


class RegisteredAgentOperationalStatusEnum(str, Enum):
    """Operational availability statuses aligned with frontend `RegisteredAgentOperationalStatus`."""

    AVAILABLE = "available"
    BUSY = "busy"
    DEGRADED = "degraded"
    UNAVAILABLE = "unavailable"
    DISABLED = "disabled"
    UNKNOWN = "unknown"


class AgentErrorCategoryEnum(str, Enum):
    """Canonical shared error categories across specialist contracts and frontend UI."""

    UNSUPPORTED_TASK = "unsupported_task"
    INVALID_INPUT = "invalid_input"
    TENANT_ISOLATION_VIOLATION = "tenant_isolation_violation"
    UNAUTHORIZED_ACTION_REQUESTED = "unauthorized_action_requested"
    FORGED_IOC_REPUTATION = "forged_ioc_reputation"
    INVALID_MITRE_IDENTIFIER = "invalid_mitre_identifier"
    UNAUTHORIZED_EVIDENCE_REFERENCE = "unauthorized_evidence_reference"
    INVALID_OUTPUT = "invalid_output"
    DEPENDENCY_UNAVAILABLE = "dependency_unavailable"
    TIMEOUT = "timeout"
    INTERNAL_ERROR = "internal_error"


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _validate_ascii_id(value: str, field_name: str) -> str:
    if field_name == "correlation_id":
        if not is_valid_correlation_id(value):
            raise ValueError("correlation_id must be a strict ASCII identifier (2-64 chars)")
        return value
    if not isinstance(value, str) or not _ASCII_ID_RE.fullmatch(value):
        raise ValueError(f"{field_name} must be a strict ASCII identifier (2-64 chars)")
    return value


def _validate_strict_bool(value: Any, field_name: str) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"{field_name} must be a strict boolean")
    return value


def _check_payload_depth_and_keys(value: Any, *, depth: int = 0) -> None:
    if depth > MAX_PAYLOAD_JSON_DEPTH:
        raise ValueError(f"payload nesting depth exceeds {MAX_PAYLOAD_JSON_DEPTH}")
    if isinstance(value, dict):
        if len(value) > MAX_PAYLOAD_KEYS:
            raise ValueError(f"payload object exceeds {MAX_PAYLOAD_KEYS} keys")
        for k, v in value.items():
            if not isinstance(k, str):
                raise ValueError("payload keys must be strings")
            if k.strip().lower() in PROHIBITED_HIGH_IMPACT_ACTIONS:
                raise ValueError(f"prohibited high-impact action key rejected: {k}")
            _check_payload_depth_and_keys(v, depth=depth + 1)
    elif isinstance(value, list):
        if len(value) > 256:
            raise ValueError("payload list exceeds 256 items")
        for item in value:
            _check_payload_depth_and_keys(item, depth=depth + 1)


def sanitize_agent_error_message(raw: Optional[str]) -> str:
    """Scrub secrets, URLs, and multi-line traces using Phase 4's read-only redactor."""
    if not raw or not isinstance(raw, str):
        return "Agent execution error"
    first_line = raw.strip().splitlines()[0] if raw.strip() else "Agent execution error"
    scrubbed = scrub_llm_error_message(first_line)
    return scrubbed[:MAX_ERROR_MESSAGE_LENGTH]


class AgentErrorInfo(BaseModel):
    """Normalized, secret-scrubbed agent error descriptor."""

    model_config = ConfigDict(extra="forbid")

    category: AgentErrorCategoryEnum
    message: str = Field(min_length=1, max_length=MAX_ERROR_MESSAGE_LENGTH)
    retryable: bool = False
    code: Optional[str] = Field(default=None, max_length=64)

    @field_validator("retryable", mode="before")
    @classmethod
    def _strict_retryable(cls, value: Any) -> bool:
        return _validate_strict_bool(value, "retryable")

    @field_validator("message", mode="before")
    @classmethod
    def _scrub_msg(cls, value: Any) -> str:
        return sanitize_agent_error_message(str(value) if value is not None else "")

    @model_validator(mode="after")
    def _ensure_non_empty_code(self) -> "AgentErrorInfo":
        # SEC-117-04: Guarantee every serialized AgentErrorInfo carries a non-empty code.
        cleaned = self.code.strip() if isinstance(self.code, str) else ""
        if not cleaned or not _ASCII_ID_RE.fullmatch(cleaned):
            self.code = self.category.value
        else:
            self.code = cleaned
        return self


class AgentExecutionLimits(BaseModel):
    """Hard bounded execution limits preventing runaway timeouts, fan-out, or retries."""

    model_config = ConfigDict(extra="forbid")

    # SEC-117-02: Reconciled strictly with SpecialistTaskRequest (gt=0.1, le=45.0)
    # and frontend MIN_AGENT_TIMEOUT_SECONDS_EXCLUSIVE = 0.1.
    timeout_seconds: float = Field(
        default=10.0,
        gt=MIN_AGENT_TIMEOUT_SECONDS_EXCLUSIVE,
        le=MAX_AGENT_TIMEOUT_SECONDS,
    )
    max_retries: int = Field(default=0, ge=0, le=MAX_RETRIES_CEILING)
    max_output_chars: int = Field(default=MAX_SUMMARY_LENGTH, ge=64, le=4000)

    @field_validator("timeout_seconds", mode="before")
    @classmethod
    def _strict_timeout(cls, value: Any) -> float:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError("timeout_seconds must be a finite number in (0.1, 45.0]")
        fval = float(value)
        if (
            not math.isfinite(fval)
            or fval <= MIN_AGENT_TIMEOUT_SECONDS_EXCLUSIVE
            or fval > MAX_AGENT_TIMEOUT_SECONDS
        ):
            raise ValueError("timeout_seconds must be a finite number in (0.1, 45.0]")
        return fval

    @field_validator("max_retries", "max_output_chars", mode="before")
    @classmethod
    def _strict_int(cls, value: Any, info: Any) -> int:
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(f"{info.field_name} must be a strict integer")
        return value


class AgentTaskEnvelope(BaseModel):
    """
    Shared validated task envelope sent from the supervisor to a registered specialist agent.
    `tenant_id` MUST come from the server-verified authenticated principal.
    """

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0.0"] = AGENT_CONTRACT_SCHEMA_VERSION
    run_id: str = Field(min_length=2, max_length=64)
    correlation_id: str = Field(min_length=2, max_length=64)
    task_id: str = Field(min_length=2, max_length=64)
    agent_id: str = Field(min_length=3, max_length=64)
    task_type: str = Field(min_length=2, max_length=64)
    tenant_id: str = Field(min_length=2, max_length=64)
    requested_action: Optional[str] = Field(default=None, max_length=64)
    idempotency_key: Optional[str] = Field(default=None, max_length=64)
    payload: Dict[str, Any] = Field(default_factory=dict)
    available_evidence_refs: List[str] = Field(default_factory=list, max_length=128)
    limits: AgentExecutionLimits = Field(default_factory=AgentExecutionLimits)
    advisory_only: Literal[True] = True
    allow_autonomous_actions: Literal[False] = False

    @field_validator("run_id", "correlation_id", "task_id")
    @classmethod
    def _check_ids(cls, value: str, info: Any) -> str:
        return _validate_ascii_id(value, str(info.field_name))

    @field_validator("idempotency_key")
    @classmethod
    def _check_idem(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        return _validate_ascii_id(value, "idempotency_key")

    @field_validator("agent_id")
    @classmethod
    def _check_agent_id(cls, value: str) -> str:
        if not isinstance(value, str) or not _AGENT_ID_RE.fullmatch(value):
            raise ValueError("agent_id must match ^[a-z][a-z0-9_.-]{2,63}$")
        return value

    @field_validator("tenant_id")
    @classmethod
    def _check_tenant(cls, value: str) -> str:
        return validate_strict_tenant_id(value, allow_none=False)

    @field_validator("available_evidence_refs")
    @classmethod
    def _check_evidence_refs(cls, refs: List[str]) -> List[str]:
        # SEC-117-01: Enforce exact shared evidence-reference contract at envelope entry.
        cleaned: List[str] = []
        for ref in refs:
            if not is_safe_evidence_ref(ref):
                raise ValueError(
                    "available_evidence_refs contains an invalid evidence reference format"
                )
            if ref not in cleaned:
                cleaned.append(ref)
        return cleaned

    @field_validator("advisory_only", "allow_autonomous_actions", mode="before")
    @classmethod
    def _strict_locks(cls, value: Any, info: Any) -> bool:
        return _validate_strict_bool(value, str(info.field_name))

    @model_validator(mode="after")
    def _check_payload_and_action_safety(self) -> "AgentTaskEnvelope":
        if self.requested_action is not None:
            action_norm = self.requested_action.strip().lower()
            if action_norm in PROHIBITED_HIGH_IMPACT_ACTIONS:
                raise ValueError(f"High-impact action '{action_norm}' is prohibited")
        _check_payload_depth_and_keys(self.payload)
        if "tenant_id" in self.payload and self.payload["tenant_id"] != self.tenant_id:
            raise ValueError("payload tenant_id conflicts with server-verified tenant_id")
        return self


class AgentResultEnvelope(BaseModel):
    """
    Shared validated execution result envelope returned by the supervisor.
    `advisory_only=True` and `action_authorization_granted=False` are immutable invariants.
    """

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0.0"] = AGENT_CONTRACT_SCHEMA_VERSION
    run_id: str
    correlation_id: str
    task_id: str
    agent_id: str
    task_type: str
    tenant_id: str
    status: AgentExecutionStatusEnum
    summary: str = Field(default="", max_length=MAX_SUMMARY_LENGTH)
    data: Dict[str, Any] = Field(default_factory=dict)
    error: Optional[AgentErrorInfo] = None
    attempts: int = Field(default=1, ge=0, le=MAX_RETRIES_CEILING + 1)
    deduplicated: bool = False
    duration_ms: float = Field(default=0.0, ge=0.0)
    completed_at: str = Field(default_factory=_utc_now_iso)
    advisory_only: Literal[True] = True
    action_authorization_granted: Literal[False] = False

    @field_validator("deduplicated", "advisory_only", "action_authorization_granted", mode="before")
    @classmethod
    def _strict_bool_fields(cls, value: Any, info: Any) -> bool:
        return _validate_strict_bool(value, str(info.field_name))

    @field_validator("summary", mode="before")
    @classmethod
    def _scrub_summary(cls, value: Any) -> str:
        if value is None:
            return ""
        text = str(value).strip()
        return scrub_llm_error_message(text)[:MAX_SUMMARY_LENGTH] if text else ""

    @model_validator(mode="after")
    def _enforce_failure_honesty(self) -> "AgentResultEnvelope":
        if self.status != AgentExecutionStatusEnum.COMPLETED and self.error is None:
            if self.status in (
                AgentExecutionStatusEnum.FAILED,
                AgentExecutionStatusEnum.UNAVAILABLE,
                AgentExecutionStatusEnum.TIMEOUT,
            ):
                raise ValueError(f"status '{self.status.value}' requires structured error info")
        if self.status == AgentExecutionStatusEnum.COMPLETED and self.error is not None:
            raise ValueError("completed result cannot carry an error object")
        return self


__all__ = [
    "AGENT_AUTHORIZED_TASK_MAP",
    "AGENT_CONTRACT_SCHEMA_VERSION",
    "AGENT_TIMEOUT_BUDGETS_SECONDS",
    "AgentErrorCategoryEnum",
    "AgentErrorInfo",
    "AgentExecutionLimits",
    "AgentExecutionStatusEnum",
    "AgentResultEnvelope",
    "AgentTaskEnvelope",
    "MAX_AGENT_TASKS_PER_RUN",
    "MAX_AGENT_TIMEOUT_SECONDS",
    "MAX_RETRIES_CEILING",
    "MIN_AGENT_TIMEOUT_SECONDS_EXCLUSIVE",
    "PROHIBITED_HIGH_IMPACT_ACTIONS",
    "RegisteredAgentOperationalStatusEnum",
    "STRICT_EVIDENCE_REF_RE",
    "SpecialistAgentIdEnum",
    "SpecialistTaskTypeEnum",
    "is_safe_evidence_ref",
    "sanitize_agent_error_message",
]
