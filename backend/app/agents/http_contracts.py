"""
AutoSOC Phase 5 — Isolated HTTP API DTOs & Flat Serializers (Week 18 · Day 121).

Aligned with `docs/security/contracts/Phase5_HTTP_API_Contract_Proposal.md`
(PROVISIONAL — pending tri-party & Project Owner sign-off) and Shreyash's
`frontend/src/types/index.ts` / `frontend/src/lib/agents-api.ts`.

Strictly isolated from `backend/main.py` and `backend/app/api/v1/router.py`.
Does NOT modify `backend/app/agents/specialists/*`, `backend/app/llm/*`, or SQL migrations.
"""

from __future__ import annotations

from datetime import datetime, timezone
import math
import re
from typing import Any, Dict, List, Literal, Mapping, Optional
from urllib.parse import unquote

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.agents.communication import (
    ChainedHandoffSummary,
    MAX_HANDOFF_STEPS,
    _FORBIDDEN_HANDOFF_SECRET_KEYS,
    _POISONED_HANDOFF_IDENTITY_KEYS,
    _PROHIBITED_ACTION_TEXT_RE,
)
from app.agents.contracts import (
    AGENT_AUTHORIZED_TASK_MAP,
    AGENT_CONTRACT_SCHEMA_VERSION,
    AgentErrorCategoryEnum,
    AgentExecutionStatusEnum,
    AgentResultEnvelope,
    MAX_AGENT_TIMEOUT_SECONDS,
    MAX_PAYLOAD_JSON_DEPTH,
    MAX_PAYLOAD_KEYS,
    MAX_SUMMARY_LENGTH,
    MIN_AGENT_TIMEOUT_SECONDS_EXCLUSIVE,
    PROHIBITED_HIGH_IMPACT_ACTIONS,
    RegisteredAgentOperationalStatusEnum,
    STRICT_EVIDENCE_REF_RE,
    SpecialistAgentIdEnum,
    SpecialistTaskTypeEnum,
    is_safe_evidence_ref,
    sanitize_agent_error_message,
)
from app.agents.registry import RegisteredAgentEntry
from app.core.logging import CANONICAL_CORRELATION_ID_RE
from app.core.threat_sanitization import normalize_utc_timestamp_strict
from app.events.validation import has_unsafe_control_chars
from app.llm.provider_contract import contains_non_finite_number, scrub_llm_error_message

_ASCII_ID_RE = CANONICAL_CORRELATION_ID_RE
_INLINE_SECRET_RE = re.compile(
    r"(?:(?:api[_-]?key|secret[_-]?key|password|access_token|refresh_token)\s*[:=]\s*[^\s,;]+"
    r"|(?<![A-Za-z0-9])sk-[A-Za-z0-9_-]{8,}\b"
    r"|(?<![A-Za-z0-9])(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}\b"
    r"|(?<![A-Za-z0-9])github_pat_[A-Za-z0-9_]{20,}\b"
    r"|(?<![A-Za-z0-9])AKIA[0-9A-Z]{16}\b"
    r"|(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{35}\b"
    r"|(?<![A-Za-z0-9])xox[baprs]-[A-Za-z0-9-]{10,}\b"
    r"|(?<![A-Za-z0-9])glpat-[A-Za-z0-9_-]{12,}\b"
    r"|(?<![A-Za-z0-9])eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
    r"|\bBearer\s+[A-Za-z0-9._-]{8,}\b"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----)",
    re.IGNORECASE,
)

SpecialistOutcomeLiteral = Literal[
    "completed",
    "insufficient_evidence",
    "unavailable",
    "rejected",
    "unsupported_task",
    "timeout",
    "error",
]
EvidenceSufficiencyLiteral = Literal[
    "sufficient",
    "partial",
    "inconclusive",
    "empty",
    "unavailable",
]

_FAILURE_OUTCOMES = frozenset(
    {"unavailable", "rejected", "unsupported_task", "timeout", "error"}
)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _validate_ascii_id(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not _ASCII_ID_RE.fullmatch(value):
        raise ValueError(f"{field_name} must be a strict ASCII identifier (2-64 chars)")
    return value


_CREDENTIAL_URI_RE = re.compile(
    r"[a-z][a-z0-9+.-]{1,15}://[^\s/@:#?]*:[^\s/@#?]+@",
    re.IGNORECASE,
)
# URI-INGRESS-DELIM-131: catch passwords containing raw/decoded delimiters (` `, `#`, `/`, `?`, `\n`)
# while excluding plain `host:port/... email alice@example.com` via port lookahead.
_CREDENTIAL_URI_DELIM_AUTH_RE = re.compile(
    r"[a-z][a-z0-9+.-]{1,15}://[^\s/@:#?]*:(?!\d{1,5}(?:/|\s|$))[^@]{1,512}@",
    re.IGNORECASE,
)
_SCHEME_SEP_ENC_RE = re.compile(r"([a-z][a-z0-9+.-]{1,15})%3a%2f%2f", re.IGNORECASE)
_ENC_COLON_RE = re.compile(r"%3a", re.IGNORECASE)
_ENC_AT_RE = re.compile(r"%40", re.IGNORECASE)


_MAX_SECRET_DECODE_PASSES = 5


def _unquote_structural_uri_delims(text: str) -> str:
    """Decode only `scheme%3A%2F%2F`, `%3A`, and `%40` so delimiter-in-password URIs match `_CREDENTIAL_URI_RE`."""
    view = _SCHEME_SEP_ENC_RE.sub(r"\1://", text)
    view = _ENC_COLON_RE.sub(":", view)
    return _ENC_AT_RE.sub("@", view)


def _contains_inline_secret(text: str) -> bool:
    """
    Detect inline tokens and credential-bearing URIs across raw and bounded
    percent-decoded views (`SEC-124-02`, `SEC-127-URI-DEPTH-01`, `URI-INGRESS-DELIM-131`).
    Checks standard and delimiter-in-password views on every pass and fails closed
    if percent-decoding still mutates the input after `_MAX_SECRET_DECODE_PASSES` passes.
    """
    candidate = text
    for _ in range(_MAX_SECRET_DECODE_PASSES + 1):
        if (
            _INLINE_SECRET_RE.search(candidate)
            or _CREDENTIAL_URI_RE.search(candidate)
            or _CREDENTIAL_URI_DELIM_AUTH_RE.search(candidate)
        ):
            return True
        struct_view = _unquote_structural_uri_delims(candidate)
        if struct_view != candidate and _CREDENTIAL_URI_RE.search(struct_view):
            return True
        decoded = unquote(candidate, errors="replace")
        if decoded == candidate:
            return False
        candidate = decoded
    return True


def _validate_safe_request_text(value: str, *, field_name: str, max_length: int) -> str:
    if not isinstance(value, str) or has_unsafe_control_chars(value):
        raise ValueError(f"{field_name} contains disallowed control characters")
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(f"{field_name} must not be empty")
    if len(cleaned) > max_length:
        raise ValueError(f"{field_name} must not exceed {max_length} characters")
    if _PROHIBITED_ACTION_TEXT_RE.search(cleaned):
        raise ValueError(f"{field_name} contains a prohibited high-impact action directive")
    if _contains_inline_secret(cleaned):
        raise ValueError(f"{field_name} appears to contain credential or secret material")
    return cleaned


_EXTENDED_FORBIDDEN_ACTION_KEYS = frozenset(
    {
        "isolate_host",
        "quarantine_host",
        "close_incident",
        "delete_event",
        "execute_shell",
        "run_command",
        "soar_playbook",
        "containment_action",
        "action_authorization_granted",
    }
)


def _validate_request_payload(obj: Any, *, depth: int = 0) -> None:
    if depth > MAX_PAYLOAD_JSON_DEPTH:
        raise ValueError(f"payload nesting depth exceeds {MAX_PAYLOAD_JSON_DEPTH}")
    if isinstance(obj, float) and not math.isfinite(obj):
        raise ValueError("payload contains non-finite numeric values")
    if isinstance(obj, str):
        if has_unsafe_control_chars(obj):
            raise ValueError("payload string contains disallowed control characters")
        if _contains_inline_secret(obj):
            raise ValueError("payload string appears to contain credential or secret material")
        return
    if isinstance(obj, Mapping):
        if len(obj) > MAX_PAYLOAD_KEYS:
            raise ValueError(f"payload object exceeds {MAX_PAYLOAD_KEYS} keys")
        for raw_key, value in obj.items():
            if not isinstance(raw_key, str):
                raise ValueError("payload keys must be strings")
            norm = raw_key.strip().lower()
            if norm in _POISONED_HANDOFF_IDENTITY_KEYS or norm == "tenant_id":
                raise ValueError(
                    f"payload cannot supply server-derived identity field '{norm}'"
                )
            if (
                norm in PROHIBITED_HIGH_IMPACT_ACTIONS
                or norm in _EXTENDED_FORBIDDEN_ACTION_KEYS
                or _PROHIBITED_ACTION_TEXT_RE.search(norm)
            ):
                raise ValueError(f"prohibited high-impact action key rejected: {norm}")
            if norm in _FORBIDDEN_HANDOFF_SECRET_KEYS:
                raise ValueError("payload contains a forbidden credential key")
            _validate_request_payload(value, depth=depth + 1)
    elif isinstance(obj, list):
        if len(obj) > 256:
            raise ValueError("payload list exceeds 256 items")
        for item in obj:
            _validate_request_payload(item, depth=depth + 1)


def _scrub_optional_str(value: Any, max_length: int) -> Optional[str]:
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    return scrub_llm_error_message(cleaned)[:max_length]


def _default_untrusted_report() -> Dict[str, Any]:
    return {
        "scanned_fields_count": 0,
        "injection_detected": False,
        "attack_categories": [],
        "secret_redacted": False,
        "control_or_bidi_stripped": False,
        "delimiters_neutralized": False,
        "heuristic_only": True,
        "can_guarantee_safety": False,
        "treat_as_untrusted_data": True,
    }


class Phase5ErrorDTO(BaseModel):
    """Canonical non-null-code sanitized HTTP error descriptor (`SEC-117-04`)."""

    model_config = ConfigDict(extra="forbid")

    category: str = Field(min_length=1, max_length=64)
    code: str = Field(min_length=1, max_length=64)
    message: str = Field(min_length=1, max_length=256)
    retryable: bool = False

    @field_validator("retryable", mode="before")
    @classmethod
    def _strict_retryable(cls, value: Any) -> bool:
        if not isinstance(value, bool):
            raise ValueError("retryable must be a strict boolean")
        return value

    @field_validator("message", mode="before")
    @classmethod
    def _scrub_message(cls, value: Any) -> str:
        return sanitize_agent_error_message(str(value) if value is not None else "")

    @model_validator(mode="after")
    def _guarantee_code(self) -> "Phase5ErrorDTO":
        cleaned = self.code.strip() if isinstance(self.code, str) else ""
        if not cleaned or not _ASCII_ID_RE.fullmatch(cleaned):
            cat_clean = self.category.strip()
            self.code = cat_clean if _ASCII_ID_RE.fullmatch(cat_clean) else "internal_error"
        else:
            self.code = cleaned
        return self


class RegisteredAgentDTO(BaseModel):
    """Frozen-proposal wire DTO for `GET /api/v1/agents` (`max_timeout_seconds` mapped)."""

    model_config = ConfigDict(extra="forbid")

    agent_id: str = Field(min_length=3, max_length=64)
    display_name: str = Field(min_length=1, max_length=120)
    supported_task_type: str = Field(min_length=2, max_length=64)
    supported_task_types: List[str] = Field(default_factory=list, max_length=16)
    status: RegisteredAgentOperationalStatusEnum
    enabled: bool
    default_timeout_seconds: float = Field(
        gt=MIN_AGENT_TIMEOUT_SECONDS_EXCLUSIVE,
        le=MAX_AGENT_TIMEOUT_SECONDS,
    )
    max_timeout_seconds: float = Field(
        gt=MIN_AGENT_TIMEOUT_SECONDS_EXCLUSIVE,
        le=MAX_AGENT_TIMEOUT_SECONDS,
    )
    advisory_only: Literal[True] = True
    action_authorization_granted: Literal[False] = False
    last_checked_at: str
    diagnostic_message: Optional[str] = Field(default=None, max_length=256)


class AgentsRegistryResponseDTO(BaseModel):
    """Envelope returned by isolated `GET /api/v1/agents`."""

    model_config = ConfigDict(extra="forbid")

    agents: List[RegisteredAgentDTO]
    enabled: bool
    diagnostic_code: str = "ok"
    message: str = Field(min_length=1, max_length=256)
    checked_at: str
    correlation_id: str
    error: Optional[Phase5ErrorDTO] = None


class UntrustedInputReportDTO(BaseModel):
    """Preserves explicit heuristic non-claim semantics across HTTP serialization."""

    model_config = ConfigDict(extra="forbid")

    scanned_fields_count: int = Field(default=0, ge=0)
    injection_detected: bool = False
    attack_categories: List[str] = Field(default_factory=list, max_length=32)
    secret_redacted: bool = False
    control_or_bidi_stripped: bool = False
    delimiters_neutralized: bool = False
    heuristic_only: Literal[True] = True
    can_guarantee_safety: Literal[False] = False
    treat_as_untrusted_data: Literal[True] = True


class FlatSpecialistResultDTO(BaseModel):
    """
    Flattened `SpecialistTaskResponse`-compatible wire DTO inside `specialist_results[]`.
    Never exposes raw nested `AgentResultEnvelope.data`.
    """

    model_config = ConfigDict(extra="forbid")

    schema_version: str = AGENT_CONTRACT_SCHEMA_VERSION
    request_id: str = Field(min_length=2, max_length=64)
    investigation_id: str = Field(min_length=2, max_length=64)
    agent_id: str = Field(min_length=3, max_length=64)
    task_type: str = Field(min_length=2, max_length=64)
    tenant_id: str = Field(min_length=2, max_length=64)
    status: SpecialistOutcomeLiteral
    evidence_sufficiency: EvidenceSufficiencyLiteral
    advisory_only: Literal[True] = True
    action_authorization_granted: Literal[False] = False
    summary: Optional[str] = Field(default=None, max_length=MAX_SUMMARY_LENGTH)
    deterministic_severity: Optional[int] = Field(default=None, ge=1, le=5)
    observed_events: List[Dict[str, Any]] = Field(default_factory=list)
    suspected_behaviors: List[Dict[str, Any]] = Field(default_factory=list)
    ioc_findings: List[Dict[str, Any]] = Field(default_factory=list)
    mitre_context: List[Dict[str, Any]] = Field(default_factory=list)
    evidence_refs_used: List[str] = Field(default_factory=list)
    untrusted_input_flags: Optional[UntrustedInputReportDTO] = None
    error: Optional[Phase5ErrorDTO] = None
    duration_ms: float = Field(default=0.0, ge=0.0)
    correlation_id: str = Field(min_length=2, max_length=64)
    attempts: int = Field(default=1, ge=0)
    deduplicated: bool = False

    @model_validator(mode="after")
    def _enforce_flat_outcome_safety(self) -> "FlatSpecialistResultDTO":
        if self.status == "completed" and self.error is not None:
            raise ValueError("completed specialist result cannot carry an error")
        if self.status == "insufficient_evidence":
            # SEC-120-SERIALIZE-01: Non-error insufficient_evidence keeps scrubbed summary and
            # observed/non-confirmed IOC telemetry, but forbids error objects or fabricated claims.
            if self.error is not None:
                raise ValueError("insufficient_evidence specialist result cannot carry an error")
            self.deterministic_severity = None
            self.suspected_behaviors = []
            self.mitre_context = []
            self.ioc_findings = [
                item
                for item in self.ioc_findings
                if str(item.get("intelligence_status", "")).strip().lower() != "confirmed"
            ]
        if self.status in _FAILURE_OUTCOMES:
            self.summary = None
            self.deterministic_severity = None
            self.observed_events = []
            self.suspected_behaviors = []
            self.ioc_findings = []
            self.mitre_context = []
            self.evidence_refs_used = []
            if self.error is None:
                self.error = Phase5ErrorDTO(
                    category=AgentErrorCategoryEnum.INTERNAL_ERROR.value,
                    code=f"specialist_{self.status}",
                    message=f"Specialist ended with status '{self.status}'",
                    retryable=self.status in ("unavailable", "timeout"),
                )
        return self


_ALLOWED_HUNT_EVENT_CATEGORIES = frozenset(
    {"process", "network", "file", "registry", "auth", "alert", "unknown"}
)


class HuntQueryDTO(BaseModel):
    """
    SEC-124-01: Bounded structured threat-hunting query aligned 1:1 with
    `ThreatHuntingSpecialist` (`BoundedInvestigationQuery`).
    """

    model_config = ConfigDict(extra="forbid")

    max_events: int = Field(default=100, ge=1, le=200)
    event_categories: Optional[List[str]] = Field(default=None, max_length=7)
    source_ip: Optional[str] = Field(default=None, max_length=64)
    host: Optional[str] = Field(default=None, max_length=128)
    process: Optional[str] = Field(default=None, max_length=128)
    mitre_technique_ids: Optional[List[str]] = Field(default=None, max_length=16)
    min_severity: Optional[int] = Field(default=None, ge=1, le=5)
    start_time: Optional[str] = Field(default=None, max_length=64)
    end_time: Optional[str] = Field(default=None, max_length=64)

    @field_validator("max_events", "min_severity", mode="before")
    @classmethod
    def _val_strict_ints(cls, value: Any, info: Any) -> Any:
        if value is None:
            return None
        if isinstance(value, (bool, float)) or not isinstance(value, int):
            raise ValueError(f"{info.field_name} must be a strict integer")
        return value

    @field_validator("event_categories")
    @classmethod
    def _val_categories(cls, value: Optional[List[str]]) -> Optional[List[str]]:
        if value is None:
            return None
        out: List[str] = []
        for item in value:
            norm = str(item or "").strip().lower()
            if norm not in _ALLOWED_HUNT_EVENT_CATEGORIES:
                raise ValueError(f"Unsupported event_category '{item}'")
            if norm not in out:
                out.append(norm)
        return out

    @field_validator("source_ip", "host", "process")
    @classmethod
    def _val_safe_filters(cls, value: Optional[str], info: Any) -> Optional[str]:
        if value is None:
            return None
        max_len = 64 if info.field_name == "source_ip" else 128
        return _validate_safe_request_text(
            value, field_name=f"payload.hunt_query.{info.field_name}", max_length=max_len
        )

    @field_validator("mitre_technique_ids")
    @classmethod
    def _val_mitre_ids(cls, value: Optional[List[str]]) -> Optional[List[str]]:
        if value is None:
            return None
        return [
            _validate_safe_request_text(
                item, field_name="payload.hunt_query.mitre_technique_ids", max_length=16
            )
            for item in value
        ]

    @field_validator("start_time", "end_time")
    @classmethod
    def _val_timestamps(cls, value: Optional[str], info: Any) -> Optional[str]:
        if value is None:
            return None
        return normalize_utc_timestamp_strict(value, field_name=str(info.field_name))

    @model_validator(mode="after")
    def _val_time_order(self) -> "HuntQueryDTO":
        if self.start_time and self.end_time and self.end_time < self.start_time:
            raise ValueError("end_time cannot precede start_time")
        return self


class InvestigationPayloadDTO(BaseModel):
    """
    SEC-120-PAYLOAD-01: Strictly allowlisted structured payload sub-schema for
    `POST /api/v1/investigations` (no free-form JSON passthrough).
    """

    model_config = ConfigDict(extra="forbid")

    alert: Optional[Dict[str, Any]] = None
    events: List[Dict[str, Any]] = Field(default_factory=list, max_length=200)
    detections: List[Dict[str, Any]] = Field(default_factory=list, max_length=100)
    iocs: List[Dict[str, Any]] = Field(default_factory=list, max_length=64)
    technique_ids: List[str] = Field(default_factory=list, max_length=32)
    tactic_ids: List[str] = Field(default_factory=list, max_length=14)
    hunt_query: Optional[HuntQueryDTO] = None

    @model_validator(mode="after")
    def _validate_structured_payload(self) -> "InvestigationPayloadDTO":
        dumped = self.model_dump(exclude_none=True, exclude_unset=True)
        if contains_non_finite_number(dumped):
            raise ValueError("payload contains non-finite numeric values")
        _validate_request_payload(dumped)
        return self


class InvestigationCreateRequestDTO(BaseModel):
    """Strict request contract for isolated `POST /api/v1/investigations`."""

    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=1, max_length=160)
    summary: str = Field(min_length=1, max_length=MAX_SUMMARY_LENGTH)
    target_agents: List[SpecialistAgentIdEnum] = Field(
        min_length=1, max_length=MAX_HANDOFF_STEPS
    )
    task_type: Optional[SpecialistTaskTypeEnum] = None
    alert_id: Optional[str] = Field(default=None, max_length=64)
    incident_id: Optional[str] = Field(default=None, max_length=64)
    evidence_refs: List[str] = Field(default_factory=list, max_length=128)
    timeout_seconds: float = Field(
        default=15.0,
        gt=MIN_AGENT_TIMEOUT_SECONDS_EXCLUSIVE,
        le=MAX_AGENT_TIMEOUT_SECONDS,
    )
    idempotency_key: Optional[str] = Field(default=None, max_length=64)
    payload: InvestigationPayloadDTO = Field(default_factory=InvestigationPayloadDTO)

    @field_validator("title")
    @classmethod
    def _val_title(cls, value: str) -> str:
        return _validate_safe_request_text(value, field_name="title", max_length=160)

    @field_validator("summary")
    @classmethod
    def _val_summary(cls, value: str) -> str:
        return _validate_safe_request_text(
            value, field_name="summary", max_length=MAX_SUMMARY_LENGTH
        )

    @field_validator("target_agents")
    @classmethod
    def _val_unique_targets(
        cls, value: List[SpecialistAgentIdEnum]
    ) -> List[SpecialistAgentIdEnum]:
        if len(set(value)) != len(value):
            raise ValueError("target_agents must not contain duplicate agent identifiers")
        return value

    @field_validator("alert_id", "incident_id", "idempotency_key")
    @classmethod
    def _val_optional_ascii_id(
        cls, value: Optional[str], info: Any
    ) -> Optional[str]:
        if value is None:
            return None
        return _validate_ascii_id(value, str(info.field_name))

    @field_validator("evidence_refs")
    @classmethod
    def _val_evidence_refs(cls, refs: List[str]) -> List[str]:
        cleaned: List[str] = []
        for ref in refs:
            if not is_safe_evidence_ref(ref):
                raise ValueError(
                    "evidence_refs contains an invalid evidence reference format"
                )
            if ref not in cleaned:
                cleaned.append(ref)
        return cleaned

    @field_validator("timeout_seconds", mode="before")
    @classmethod
    def _val_timeout(cls, value: Any) -> float:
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

    @model_validator(mode="after")
    def _val_cross_fields(self) -> "InvestigationCreateRequestDTO":
        if self.task_type is not None:
            if len(self.target_agents) != 1:
                raise ValueError(
                    "explicit task_type is only permitted when targeting exactly one specialist"
                )
            expected = AGENT_AUTHORIZED_TASK_MAP[self.target_agents[0]]
            if self.task_type != expected:
                raise ValueError(
                    f"task_type '{self.task_type.value}' is not authorized for '{self.target_agents[0].value}'"
                )
        return self


class InvestigationRecordDTO(BaseModel):
    """Canonical wire DTO for investigation creation and detail retrieval."""

    model_config = ConfigDict(extra="forbid")

    investigation_id: str = Field(min_length=2, max_length=64)
    request_id: str = Field(min_length=2, max_length=64)
    correlation_id: str = Field(min_length=2, max_length=64)
    tenant_id: str = Field(min_length=2, max_length=64)
    title: str = Field(min_length=1, max_length=160)
    status: AgentExecutionStatusEnum
    advisory_only: Literal[True] = True
    action_authorization_granted: Literal[False] = False
    alert_id: Optional[str] = Field(default=None, max_length=64)
    incident_id: Optional[str] = Field(default=None, max_length=64)
    requested_agents: List[str] = Field(default_factory=list, max_length=MAX_HANDOFF_STEPS)
    specialist_results: List[FlatSpecialistResultDTO] = Field(default_factory=list)
    summary: Optional[str] = Field(default=None, max_length=MAX_SUMMARY_LENGTH)
    error: Optional[Phase5ErrorDTO] = None
    created_at: str
    updated_at: str
    completed_at: Optional[str] = None


class InvestigationListResponseDTO(BaseModel):
    """Paginated response envelope for isolated `GET /api/v1/investigations`."""

    model_config = ConfigDict(extra="forbid")

    items: List[InvestigationRecordDTO] = Field(default_factory=list)
    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=100)
    offset: int = Field(ge=0, le=10_000)
    has_more: bool
    correlation_id: str
    error: Optional[Phase5ErrorDTO] = None


def serialize_registered_agent(
    entry: RegisteredAgentEntry, *, checked_at: str
) -> RegisteredAgentDTO:
    """Map internal `RegisteredAgentEntry` (`ceiling_timeout_seconds` -> `max_timeout_seconds`)."""
    supported_list = list(entry.supported_task_types)
    primary_task = supported_list[0] if supported_list else "unknown"
    is_enabled = entry.operational_status != RegisteredAgentOperationalStatusEnum.DISABLED
    return RegisteredAgentDTO(
        agent_id=entry.agent_id,
        display_name=entry.display_name,
        supported_task_type=primary_task,
        supported_task_types=supported_list,
        status=entry.operational_status,
        enabled=is_enabled,
        default_timeout_seconds=entry.default_timeout_seconds,
        max_timeout_seconds=entry.ceiling_timeout_seconds,
        advisory_only=True,
        action_authorization_granted=False,
        last_checked_at=checked_at,
        diagnostic_message=None,
    )


def _normalize_specialist_outcome(result: AgentResultEnvelope) -> SpecialistOutcomeLiteral:
    data = result.data if isinstance(result.data, Mapping) else {}
    raw_sp_status = str(data.get("specialist_status", "")).strip().lower()
    if result.status == AgentExecutionStatusEnum.COMPLETED:
        if raw_sp_status == "insufficient_evidence":
            return "insufficient_evidence"
        return "completed"
    if result.status == AgentExecutionStatusEnum.TIMEOUT:
        return "timeout"
    if result.status == AgentExecutionStatusEnum.UNAVAILABLE:
        return "unavailable"
    if raw_sp_status in ("rejected", "unsupported_task"):
        return raw_sp_status  # type: ignore[return-value]
    if result.error is not None:
        if result.error.category == AgentErrorCategoryEnum.UNSUPPORTED_TASK:
            return "unsupported_task"
        if result.error.category in (
            AgentErrorCategoryEnum.TENANT_ISOLATION_VIOLATION,
            AgentErrorCategoryEnum.UNAUTHORIZED_ACTION_REQUESTED,
            AgentErrorCategoryEnum.FORGED_IOC_REPUTATION,
            AgentErrorCategoryEnum.INVALID_MITRE_IDENTIFIER,
            AgentErrorCategoryEnum.UNAUTHORIZED_EVIDENCE_REFERENCE,
        ):
            return "rejected"
    return "error"


def _normalize_evidence_sufficiency(
    raw_value: Any, outcome: SpecialistOutcomeLiteral
) -> EvidenceSufficiencyLiteral:
    cleaned = str(raw_value or "").strip().lower()
    if cleaned in ("sufficient", "partial", "inconclusive", "empty", "unavailable"):
        return cleaned  # type: ignore[return-value]
    if outcome == "unavailable":
        return "unavailable"
    if outcome == "insufficient_evidence":
        return "empty"
    return "empty"


def _build_error_dto(result: AgentResultEnvelope) -> Optional[Phase5ErrorDTO]:
    if result.error is None:
        return None
    raw_code = result.error.code or result.error.category.value
    return Phase5ErrorDTO(
        category=result.error.category.value,
        code=raw_code,
        message=result.error.message,
        retryable=result.error.retryable,
    )


def flatten_agent_result_envelope(
    result: AgentResultEnvelope,
) -> FlatSpecialistResultDTO:
    """
    Flatten `AgentResultEnvelope` + `.data` into `FlatSpecialistResultDTO`,
    stripping findings on failure and preserving immutable non-claim/auth locks.
    """
    if result.advisory_only is not True or result.action_authorization_granted is not False:
        raise ValueError("AgentResultEnvelope violated advisory-only authorization locks")

    data = result.data if isinstance(result.data, Mapping) else {}
    outcome = _normalize_specialist_outcome(result)
    sufficiency = _normalize_evidence_sufficiency(
        data.get("evidence_sufficiency"), outcome
    )
    is_failed = outcome in _FAILURE_OUTCOMES

    raw_flags = data.get("untrusted_input_flags")
    flags_dto: Optional[UntrustedInputReportDTO] = None
    if isinstance(raw_flags, Mapping):
        flags_dto = UntrustedInputReportDTO(
            scanned_fields_count=int(raw_flags.get("scanned_fields_count", 0))
            if isinstance(raw_flags.get("scanned_fields_count", 0), int)
            and not isinstance(raw_flags.get("scanned_fields_count", 0), bool)
            and int(raw_flags.get("scanned_fields_count", 0)) >= 0
            else 0,
            injection_detected=bool(raw_flags.get("injection_detected", False)),
            attack_categories=[
                str(c)[:64] for c in raw_flags.get("attack_categories", [])[:32]
            ]
            if isinstance(raw_flags.get("attack_categories"), list)
            else [],
            secret_redacted=bool(raw_flags.get("secret_redacted", False)),
            control_or_bidi_stripped=bool(raw_flags.get("control_or_bidi_stripped", False)),
            delimiters_neutralized=bool(raw_flags.get("delimiters_neutralized", False)),
            heuristic_only=True,
            can_guarantee_safety=False,
            treat_as_untrusted_data=True,
        )
    else:
        flags_dto = UntrustedInputReportDTO(**_default_untrusted_report())

    raw_sev = data.get("deterministic_severity")
    safe_sev = (
        raw_sev
        if not is_failed
        and isinstance(raw_sev, int)
        and not isinstance(raw_sev, bool)
        and 1 <= raw_sev <= 5
        else None
    )

    def _safe_list_dicts(key: str, cap: int) -> List[Dict[str, Any]]:
        if is_failed:
            return []
        val = data.get(key)
        if not isinstance(val, list):
            return []
        return [dict(item) for item in val[:cap] if isinstance(item, Mapping)]

    raw_refs = data.get("evidence_refs_used")
    safe_refs: List[str] = []
    if not is_failed and isinstance(raw_refs, list):
        for r in raw_refs[:256]:
            if is_safe_evidence_ref(r) and r not in safe_refs:
                safe_refs.append(r)

    return FlatSpecialistResultDTO(
        schema_version=str(data.get("schema_version") or AGENT_CONTRACT_SCHEMA_VERSION)[:32],
        request_id=result.task_id,
        investigation_id=result.run_id,
        agent_id=result.agent_id,
        task_type=result.task_type,
        tenant_id=result.tenant_id,
        status=outcome,
        evidence_sufficiency=sufficiency,
        advisory_only=True,
        action_authorization_granted=False,
        summary=None if is_failed else _scrub_optional_str(result.summary, MAX_SUMMARY_LENGTH),
        deterministic_severity=safe_sev,
        observed_events=_safe_list_dicts("observed_events", 200),
        suspected_behaviors=_safe_list_dicts("suspected_behaviors", 64),
        ioc_findings=_safe_list_dicts("ioc_findings", 128),
        mitre_context=_safe_list_dicts("mitre_context", 64),
        evidence_refs_used=safe_refs,
        untrusted_input_flags=flags_dto,
        error=_build_error_dto(result),
        duration_ms=round(max(0.0, float(result.duration_ms)), 2),
        correlation_id=result.correlation_id,
        attempts=result.attempts,
        deduplicated=result.deduplicated,
    )


def serialize_chained_handoff_to_investigation(
    chain: ChainedHandoffSummary,
    *,
    request_id: str,
    title: str,
    requested_agents: List[str],
    alert_id: Optional[str],
    incident_id: Optional[str],
    created_at: str,
) -> InvestigationRecordDTO:
    """Convert canonical `ChainedHandoffSummary` into `InvestigationRecordDTO`."""
    flat_results = [flatten_agent_result_envelope(r) for r in chain.results]
    completed_at = utc_now_iso()

    top_error: Optional[Phase5ErrorDTO] = None
    if chain.status != AgentExecutionStatusEnum.COMPLETED:
        first_err = next((r.error for r in flat_results if r.error is not None), None)
        if first_err is not None:
            top_error = first_err
        else:
            top_error = Phase5ErrorDTO(
                category=AgentErrorCategoryEnum.INTERNAL_ERROR.value,
                code=chain.halt_reason or f"investigation_{chain.status.value}",
                message=f"Investigation ended with status '{chain.status.value}'",
                retryable=chain.status
                in (AgentExecutionStatusEnum.TIMEOUT, AgentExecutionStatusEnum.UNAVAILABLE),
            )

    summary_text: Optional[str] = None
    if chain.status in (
        AgentExecutionStatusEnum.COMPLETED,
        AgentExecutionStatusEnum.PARTIAL_FAILURE,
    ):
        parts = [r.summary for r in flat_results if r.summary]
        joined = " | ".join(parts)
        summary_text = _scrub_optional_str(joined, MAX_SUMMARY_LENGTH)

    return InvestigationRecordDTO(
        investigation_id=chain.run_id,
        request_id=request_id,
        correlation_id=chain.correlation_id,
        tenant_id=chain.tenant_id,
        title=title,
        status=chain.status,
        advisory_only=True,
        action_authorization_granted=False,
        alert_id=alert_id,
        incident_id=incident_id,
        requested_agents=list(requested_agents),
        specialist_results=flat_results,
        summary=summary_text,
        error=top_error,
        created_at=created_at,
        updated_at=completed_at,
        completed_at=completed_at,
    )


__all__ = [
    "AgentsRegistryResponseDTO",
    "FlatSpecialistResultDTO",
    "HuntQueryDTO",
    "InvestigationCreateRequestDTO",
    "InvestigationListResponseDTO",
    "InvestigationPayloadDTO",
    "InvestigationRecordDTO",
    "Phase5ErrorDTO",
    "RegisteredAgentDTO",
    "UntrustedInputReportDTO",
    "flatten_agent_result_envelope",
    "serialize_chained_handoff_to_investigation",
    "serialize_registered_agent",
    "utc_now_iso",
]
