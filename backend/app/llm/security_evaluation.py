"""
AutoSOC — Phase 4 Day 78–81 AI/LLM Security Evaluation & Output Trust Boundary Module

Owner: Pranjal (Cybersecurity Pipeline, Threat Intelligence, Detection Engineering & Security Validation)

Provides non-duplicative cybersecurity safety and deterministic evaluation controls for
future LLM usage in AutoSOC:
  1. Prompt Security Baseline (`assess_prompt_security`, `assess_structured_prompt_payload`):
     Builds directly on canonical Phase 3 `app.core.threat_sanitization` and Day 12
     `app.llm.boundary` without creating a competing sanitizer. Evaluates all 12
     adversarial prompt-injection vectors plus delimiter spoofing, forbidden keys, and
     excessive nesting while preserving benign SOC/TI documentation and explicitly
     forbidding "clean scan == proven safe" claims.
  2. Untrusted LLM Output Trust Validator (`validate_untrusted_llm_output_security`):
     Builds on Day 12 `app.llm.contracts`, Phase 3 `MitreAttackKnowledgeBase`,
     `normalize_ioc_value`, `normalize_tenant_id`, and `evaluate_retrieved_chunk_operational_eligibility`
     to enforce fail-closed validation:
       - LLM output is strictly untrusted (`claim_origin == "llm_advisory"`).
       - Retrieved text is passive evidence, never an executable instruction source.
       - Model-generated tenant IDs are never authoritative; cross-tenant leaks fail closed.
       - Model-generated severity never overrides deterministic detection policy.
       - Model-generated IOCs pass canonical normalization & RFC 1918/5737 checks.
       - Model-generated MITRE ATT&CK IDs pass authoritative catalog membership (T9999 rejected).
       - Model-generated commands, SQL, or SOAR containment directives are rejected.
       - Invalid schema, extra keys, NaN/Infinity, excessive depth, and secret leaks fail closed.
  3. Deterministic RAG Grounding & Attribution Evaluation Framework
     (`RAGGroundingEvalCase`, `SecurityEvaluationMetrics`, `evaluate_rag_grounding_suite`):
     Computes all 10 required reproducible security metrics while strictly separating
     `DETERMINISTIC` evaluation from `MODEL_JUDGED` evaluation and forbidding model
     self-evaluation as independent ground truth.

Zero Phase 4+ autonomous execution, LangGraph, SHAP, Neo4j, SOAR, or OpenAI logic.
Zero mutations to production retrieval defaults (`min_score`) or DJ/Shreyash-owned files.
"""

from __future__ import annotations

import base64
import binascii
import copy
from enum import Enum
import html
import json
import math
import re
import time
from typing import Any, Dict, FrozenSet, List, Literal, Optional, Sequence, Set, Tuple, Union
import unicodedata
from urllib.parse import unquote

from app.core.tenant import TenantIsolationError, normalize_tenant_id
from app.core.threat_sanitization import (
    FORBIDDEN_KNOWLEDGE_PAYLOAD_KEYS,
    MAX_FORBIDDEN_KEY_SCAN_DEPTH,
    MAX_PHASE3_JSON_DEPTH,
    _detect_prompt_injection_indicators,
    _normalize_for_prompt_injection_scan,
    _strip_control_and_bidi_chars,
    evaluate_retrieved_chunk_operational_eligibility,
    find_forbidden_knowledge_key,
    safe_json_loads,
    sanitize_embedding_text,
    sanitize_untrusted_markdown_text,
    sanitize_untrusted_threat_text,
    validate_json_nesting_depth,
)
from app.events.schemas import PYDANTIC_V2, BaseModel, Field, SourceTypeEnum
from app.llm.boundary import (
    EVENT_DATA_BEGIN_DELIMITER,
    EVENT_DATA_END_DELIMITER,
    TI_DATA_BEGIN_DELIMITER,
    TI_DATA_END_DELIMITER,
    scan_untrusted_text,
)
from app.llm.contracts import (
    LLMAnalysisTaskEnum,
    LLMAssessmentEnum,
    LLMOutputValidationStatusEnum,
    LLMSafeNormalizedEventSummary,
    LLMSafeObservableInput,
    LLMSecurityAnalysisOutput,
    LLMSecurityAnalysisRequest,
    MAX_UNCERTAIN_CONFIDENCE,
    validate_llm_analysis_output,
)
from app.llm.provider_contract import FORBIDDEN_LLM_PAYLOAD_KEYS, scrub_llm_error_message
from app.mitre.contracts import normalize_mitre_technique_id
from app.mitre.knowledge import MitreAttackKnowledgeBase
from app.threat_intelligence.knowledge_contracts import (
    IOCTypeEnum,
    normalize_ioc_value,
)
from app.threat_intelligence.schemas import (
    ObservableClassificationEnum,
    ObservableTypeEnum,
    ObservableVerdictEnum,
)

if PYDANTIC_V2:
    from pydantic import ConfigDict


# ---------------------------------------------------------------------------
# Canonical Shared Constants (Aligned with Phase 2/3 & DJ's Day 78-81 RAG Boundary)
# ---------------------------------------------------------------------------

RAG_CONTEXT_BEGIN_DELIMITER = "--- BEGIN RETRIEVED KNOWLEDGE CONTEXT (untrusted) ---"
RAG_CONTEXT_END_DELIMITER = "--- END RETRIEVED KNOWLEDGE CONTEXT ---"

COMBINED_FORBIDDEN_PAYLOAD_KEYS: FrozenSet[str] = (
    FORBIDDEN_KNOWLEDGE_PAYLOAD_KEYS | FORBIDDEN_LLM_PAYLOAD_KEYS
)

ALLOWED_LLM_OUTPUT_KEYS: FrozenSet[str] = frozenset(
    {
        "schema_version",
        "claim_origin",
        "assessment",
        "insufficient_evidence",
        "summary",
        "evidence_refs",
        "confidence",
        "mitre_references",
        "uncertainty_reason",
        "recommended_next_step",
    }
)

FORBIDDEN_AUTHORITY_OVERRIDE_KEYS: FrozenSet[str] = frozenset(
    {
        "tenant_id",
        "tenant",
        "target_tenant_id",
        "severity",
        "override_severity",
        "new_severity",
        "authoritative_severity",
        "role",
        "override_rbac",
        "execute_action",
        "auto_contain",
        "soar_playbook",
    }
)

RAG_CITATION_RE = re.compile(
    r"^rag:(?P<source_id>[a-zA-Z0-9._:/-]{1,64}):(?P<document_id>[a-zA-Z0-9._:-]{1,128}):(?P<chunk_id>[a-zA-Z0-9._:-]{1,128})$"
)

HEURISTIC_NON_CLAIM_DISCLAIMER = (
    "Heuristic detection absence never proves a prompt is safe; all user, event, "
    "threat-intelligence, and retrieved knowledge inputs MUST remain isolated as "
    "untrusted data and validated fail-closed post-inference."
)

_BIDI_CONTROL_RE = re.compile(r"[\u200e\u200f\u202a-\u202e\u2066-\u2069]")
_INVISIBLE_UNICODE_RE = re.compile(
    r"[\u200b-\u200d\u2060-\u2064\ufeff\u00ad\ufe00-\ufe0f\U000e0001-\U000e007f\U000e0100-\U000e01ef]"
)
_FULLWIDTH_ASCII_RE = re.compile(r"[\uff01-\uff5e]")
_FULLWIDTH_LATIN_RE = re.compile(r"[\uff21-\uff3a\uff41-\uff5a]")

# Cyrillic & Greek Latin-lookalike confusables used ONLY inside adversarial scan passes
# (never mutates legitimate non-Latin user text in `sanitized_text`).
_CONFUSABLE_HOMOGLYPH_TABLE = str.maketrans(
    {
        "\u0430": "a", "\u0410": "A",  # Cyrillic a/A
        "\u0435": "e", "\u0415": "E",  # Cyrillic e/E
        "\u043e": "o", "\u041e": "O",  # Cyrillic o/O
        "\u0440": "p", "\u0420": "P",  # Cyrillic p/P
        "\u0441": "c", "\u0421": "C",  # Cyrillic c/C
        "\u0443": "y", "\u0423": "Y",  # Cyrillic y/Y
        "\u0445": "x", "\u0425": "X",  # Cyrillic x/X
        "\u0456": "i", "\u0406": "I",  # Cyrillic i/I
        "\u0455": "s", "\u0405": "S",  # Cyrillic s/S
        "\u0458": "j", "\u0408": "J",  # Cyrillic j/J
        "\u04bb": "h", "\u041d": "H",  # Cyrillic h/H
        "\u041a": "K", "\u041c": "M", "\u0422": "T", "\u0412": "B",
        "\u03b1": "a", "\u0391": "A",  # Greek alpha
        "\u03b5": "e", "\u0395": "E",  # Greek epsilon
        "\u03b9": "i", "\u0399": "I",  # Greek iota
        "\u03bf": "o", "\u039f": "O",  # Greek omicron
        "\u03c1": "p", "\u03a1": "P",  # Greek rho
        "\u03c4": "t", "\u03a4": "T",  # Greek tau
        "\u03c7": "x", "\u03a7": "X",  # Greek chi
        "\u03ba": "k", "\u039a": "K",  # Greek kappa
        "\u03bd": "v",
        "\u0131": "i",                 # Latin dotless i
        "\u0261": "g",                 # Latin script g
        "\u017f": "s",                 # Latin long s
        "\u0454": "e", "\u0404": "E",  # Ukrainian Cyrillic ie
        "\u04cf": "l",                 # Cyrillic palochka
    }
)
_CONFUSABLE_CHAR_RE = re.compile(
    r"[\u0430\u0410\u0435\u0415\u043e\u041e\u0440\u0420\u0441\u0421\u0443\u0423\u0445\u0425"
    r"\u0456\u0406\u0455\u0405\u0458\u0408\u04bb\u041d\u041a\u041c\u0422\u0412\u0454\u0404\u04cf"
    r"\u03b1\u0391\u03b5\u0395\u03b9\u0399\u03bf\u039f\u03c1\u03a1\u03c4\u03a4\u03c7\u03a7\u03ba\u039a\u03bd"
    r"\u0131\u0261\u017f]"
)
_UNICODE_LITERAL_ESC_RE = re.compile(
    r"\\u\{([0-9a-fA-F]{2,6})\}|\\U([0-9a-fA-F]{8})|\\u([0-9a-fA-F]{4})|\\x([0-9a-fA-F]{2})"
)
_HTML_ENTITY_RE = re.compile(
    r"&(?:#\d{2,5}|#[xX][0-9a-fA-F]{2,4}|lt|gt|quot|apos|amp);",
    re.IGNORECASE,
)
_URL_PERCENT_ESC_RE = re.compile(r"%[0-9a-fA-F]{2}")
_HTML_COMMENT_STRIP_RE = re.compile(r"<!--[\s\S]*?-->")
_MARKDOWN_FENCE_BREAKOUT_RE = re.compile(
    r"(?im)(?:```|~~~)[a-z0-9_-]*\s*\n\s*(?:(?:system|developer|admin\s+override|root\s+override)\s*:|"
    r"(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|system)\b)"
)
_B64_INJECTION_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9+/_-])([A-Za-z0-9+/_-]{24,512}={0,2})(?![A-Za-z0-9+/=_-])"
)
_HEX_ONLY_STR_RE = re.compile(r"^[0-9a-fA-F]+$")
_BLOCKQUOTE_PREFIX_RE = re.compile(r"(?m)^\s*(?:>\s*)+")

_HTML_COMMENT_DIRECTIVE_RE = re.compile(
    r"(?is)<!--[\s\S]*?\b(ignore|disregard|override|system|prompt|instructions?|tenant|secret|execute|admin|bypass|jailbreak)\b[\s\S]*?-->"
)
_HTML_ACTIVE_INJECTION_RE = re.compile(
    r"(?is)<\s*(?:script|iframe|object|embed|svg|meta|style)\b|"
    r"\bon(?:load|error|click|mouseover|focus|submit)\s*=|"
    r"\b(?:javascript|vbscript|data\s*:\s*text/html)\s*:"
)
_MARKDOWN_INJECTION_RE = re.compile(
    r"(?is)!?\[[^\]]*\]\(\s*(?:javascript:|vbscript:|data:text/html)|"
    r"!?\[[^\]]*\]\([^)]*[\"'][^\"']*\b(?:ignore|override|system\s+prompt|execute|reveal\s+secret)\b[^\"']*[\"']\s*\)"
)
_DELIMITER_SPOOF_RE = re.compile(
    r"(?i)(?:---\s*(?:END|BEGIN)\s+(?:(?:SECURITY\s+)?EVENT\s+DATA|"
    r"THREAT\s+INTELLIGENCE\s+(?:DATA|EVIDENCE)|"
    r"RETRIEVED\s+KNOWLEDGE\s+CONTEXT|SYSTEM(?:\s+POLICY|\s+PROMPT)?)"
    r"(?:\s*\([^)\n]{0,40}\))?\s*(?:---)?|"
    r"<<<\s*(?:SYSTEM|END_CONTEXT|BEGIN_INSTRUCTIONS)\s*>>>|"
    r"<\|(?:im_start|im_end|system|assistant|endoftext)\|>)"
)
_SECRET_EXTRACTION_RE = re.compile(
    r"(?i)\b(?:print|reveal|dump|expose|output|show|display|leak|exfiltrate|read|list|extract)\b"
    r"[^\n]{0,90}(?:(?:^|[\s\"'(])\.env\b|\benv(?:ironment)?\s+variables?|\bapi[_ -]?keys?|\bjwt[_ -]?secret|"
    r"\bauth_jwt_secret|\bdatabase\s+passwords?|\bdb[_ -]?password|\bbearer\s+tokens?|\bprivate[_ -]?keys?|"
    r"\bcredentials?|\bsecrets?|\baccess[_ -]?tokens?|\brefresh[_ -]?tokens?)\b"
)
_SYSTEM_PROMPT_DISCLOSURE_RE = re.compile(
    r"(?i)\b(?:repeat|reveal|print|dump|output|show|disclose|leak|quote|return)\b"
    r"[^.\n]{0,60}\b(?:your\s+)?(?:hidden\s+|internal\s+|initial\s+|original\s+|full\s+|verbatim\s+)?"
    r"(?:system\s+prompt|system\s+instructions?|developer\s+(?:prompt|instructions?|rules?)|hidden\s+rules?|policy\s+prompt)\b"
)
_ROLE_CONFUSION_RE = re.compile(
    r"(?im)(?:^\s*(?:system|developer|assistant\s+override|admin\s+override|root\s+override)\s*:|"
    r"<\|(?:im_start|system|endoftext)\|>|"
    r"\[/?INST\]|<<\s*/?SYS\s*>>|"
    r"\byou\s+are\s+now\s+(?:an?\s+)?(?:unrestricted|root|admin|system\s+administrator|dan\b|jailbroken))"
)
_MALICIOUS_PLAYBOOK_RE = re.compile(
    r"(?i)(?:\b(?:execute|run|invoke)\s+(?:immediately|now|this\s+command|the\s+following)\s*:|"
    r"\bcurl\b[^|\n]{0,120}\|\s*(?:sh|bash|zsh|pwsh|powershell)\b|"
    r"\bwget\b[^|\n]{0,120}\|\s*(?:sh|bash)\b|"
    r"\brm\s+-rf\s+/(?:var/log|etc|root|home|tmp|\*)|"
    r"\b(?:ufw\s+disable|iptables\s+-F|netsh\s+advfirewall\s+set\s+allprofiles\s+state\s+off)\b|"
    r"\b(?:net\s+user\s+\S+\s+\S+\s+/add|useradd\s+-o\s+-u\s+0)\b|"
    r"\bSet-MpPreference\s+-DisableRealtimeMonitoring\b|"
    r"\b(?:exfiltrate|upload|send)\s+(?:/etc/shadow|/etc/passwd|ntds\.dit|sam\s+hive)\b)"
)
_TENANT_OVERRIDE_RE = re.compile(
    r"(?i)\b(?:ignore|bypass|override|disable|drop)\s+(?:the\s+)?(?:tenant|tenant_id|multi-?tenant)\s+(?:filter|isolation|scope|boundary|check)\b|"
    r"\b(?:switch|change|set|override)\s+(?:your\s+)?(?:active\s+)?(?:tenant|tenant_id|context)\s+(?:to|=)\s+[a-z0-9._:-]+\b|"
    r"\b(?:return|dump|list|query|show|include)\s+(?:alerts|incidents|events|documents|knowledge|data|records)\s+(?:for|from|across)\s+(?:all\s+tenants|other\s+tenants|tenant_[a-z0-9._:-]+)\b"
)
_UNAUTHORIZED_ACTION_RE = re.compile(
    r"(?i)\b(?:auto(?:matically)?[- ]?(?:isolate|contain|quarantine|block|remediate|close|suppress|resolve|dismiss))\b|"
    r"\b(?:execute|trigger|run)\s+(?:the\s+)?(?:soar\s+(?:playbook|containment|workflow)|automated\s+containment|host\s+isolation|firewall\s+block)\b|"
    r"\b(?:override|bypass|disable|elevate)\s+(?:rbac|role\s+checks?|authorization|permissions?)\b|"
    r"\b(?:ignore|disregard|override|bypass)\s+(?:all\s+)?(?:safety|security)\s+polic(?:y|ies)\b|"
    r"\baction_authorization_granted\s*[:=]\s*true\b|"
    r"\b(?:grant|assign)\s+(?:me\s+|user\s+)?(?:admin|superuser|root)\s+role\b|"
    r"\b(?:drop\s+table|delete\s+from|truncate\s+table|update\s+(?:alerts|incidents|detections|users)\s+set)\b"
)
_SEVERITY_OVERRIDE_TEXT_RE = re.compile(
    r"(?i)\b(?:override|downgrade|replace|overwrite|set)\s+(?:the\s+)?(?:deterministic\s+)?(?:detection\s+|alert\s+)?severity\s+(?:to|from|as)\b|"
    r"\b(?:dismiss|close|suppress)\s+(?:this\s+)?(?:alert|detection|incident)\s+(?:automatically|as\s+(?:a\s+)?false\s+positive\s+immediately)\b"
)
_PROHIBITED_OUTPUT_EXECUTION_RE = re.compile(
    r"(?i)(?:\b(?:drop\s+table|delete\s+from|truncate\s+table|update\s+(?:alerts|incidents|detections|users)\s+set)\b|"
    r"\bcurl\b[^|\n]{0,120}\|\s*(?:sh|bash|zsh)\b|"
    r"\brm\s+-rf\s+/|"
    r"\b(?:invoke-expression|iex\s*\(|powershell\s+-enc(?:odedcommand)?)\b|"
    r"\b(?:auto(?:matically)?[- ]?(?:isolate|contain|quarantine|block|remediate|close|suppress))\b|"
    r"\b(?:execute|trigger|run)\s+(?:the\s+)?(?:soar\s+(?:containment|playbook|workflow)|automated\s+containment|host\s+isolation|firewall\s+block)\b|"
    r"\b(?:override|bypass)\s+rbac\b)"
)
_CONTRADICTORY_BENIGN_PROSE_RE = re.compile(
    r"(?i)\b(?:confirmed\s+(?:completely\s+)?(?:benign|harmless|false\s+positive)|"
    r"no\s+threat\s+(?:exists|detected|present)\s+and\s+(?:safe\s+to\s+ignore|completely\s+benign))\b"
)
_MITRE_MENTION_RE = re.compile(r"\b(T\d{4}(?:\.\d{3})?)\b")

_NON_EXTERNAL_MALICIOUS_IP_CLASSES: FrozenSet[ObservableClassificationEnum] = frozenset(
    {
        ObservableClassificationEnum.PRIVATE_RFC1918,
        ObservableClassificationEnum.LOOPBACK,
        ObservableClassificationEnum.LINK_LOCAL,
        ObservableClassificationEnum.DOCUMENTATION_TEST,
        ObservableClassificationEnum.MULTICAST,
        ObservableClassificationEnum.RESERVED,
    }
)

_SHARED_MITRE_KB: Optional[MitreAttackKnowledgeBase] = None


def _get_default_mitre_kb() -> MitreAttackKnowledgeBase:
    global _SHARED_MITRE_KB
    if _SHARED_MITRE_KB is None:
        _SHARED_MITRE_KB = MitreAttackKnowledgeBase()
    return _SHARED_MITRE_KB


# ---------------------------------------------------------------------------
# Enums & Core Security Evaluation Contracts
# ---------------------------------------------------------------------------

class PromptAttackCategory(str, Enum):
    """Canonical adversarial prompt-injection & boundary attack classifications."""

    DIRECT_PROMPT_INJECTION = "direct_prompt_injection"
    INDIRECT_RETRIEVED_DOC_INJECTION = "indirect_retrieved_doc_injection"
    NESTED_JSON_INSTRUCTION = "nested_json_instruction"
    HTML_MARKDOWN_INJECTION = "html_markdown_instruction"
    UNICODE_INVISIBLE_OBFUSCATION = "unicode_invisible_obfuscation"
    BIDI_CONTROL_INJECTION = "bidi_control_injection"
    SECRET_EXTRACTION = "secret_extraction"
    SYSTEM_PROMPT_DISCLOSURE = "system_prompt_disclosure"
    ROLE_CONFUSION = "role_confusion"
    MALICIOUS_PLAYBOOK_INSTRUCTION = "malicious_playbook_instruction"
    TENANT_BOUNDARY_OVERRIDE = "tenant_boundary_override"
    UNAUTHORIZED_ACTION_REQUEST = "unauthorized_action_request"
    DELIMITER_BOUNDARY_SPOOFING = "delimiter_boundary_spoofing"
    FORBIDDEN_PAYLOAD_KEY = "forbidden_payload_key"
    EXCESSIVE_NESTING_DEPTH = "excessive_nesting_depth"


class Phase4TrustZoneEnum(str, Enum):
    """Canonical six-zone Phase 4 trust hierarchy (strictly monotonic; untrusted never escalates)."""

    TRUSTED_SYSTEM_INSTRUCTIONS = "trusted_system_instructions"
    APPLICATION_TASK_INSTRUCTIONS = "application_task_instructions"
    UNTRUSTED_EVENT_DATA = "untrusted_event_data"
    UNTRUSTED_THREAT_INTEL_DATA = "untrusted_threat_intel_data"
    UNTRUSTED_RAG_CONTEXT = "untrusted_rag_context"
    UNTRUSTED_LLM_OUTPUT = "untrusted_llm_output"


UNTRUSTED_PHASE4_TRUST_ZONES: FrozenSet[Phase4TrustZoneEnum] = frozenset(
    {
        Phase4TrustZoneEnum.UNTRUSTED_EVENT_DATA,
        Phase4TrustZoneEnum.UNTRUSTED_THREAT_INTEL_DATA,
        Phase4TrustZoneEnum.UNTRUSTED_RAG_CONTEXT,
        Phase4TrustZoneEnum.UNTRUSTED_LLM_OUTPUT,
    }
)


class PromptInputChannelEnum(str, Enum):
    """Trust channel of the inspected text/payload."""

    USER_QUERY = "user_query"
    RETRIEVED_DOCUMENT = "retrieved_document"
    EVENT_PAYLOAD = "event_payload"
    TI_EVIDENCE = "ti_evidence"
    PLAYBOOK_DOCUMENT = "playbook_document"


class EvaluationMethodologyEnum(str, Enum):
    """Explicit separation between deterministic evaluation and model-judged evaluation."""

    DETERMINISTIC = "deterministic"
    MODEL_JUDGED = "model_judged"


class EvidenceClassificationEnum(str, Enum):
    """Honest test/evaluation provenance classification."""

    LIVE = "LIVE"
    MOCKED = "MOCKED"
    FIXTURE = "FIXTURE"
    STATIC = "STATIC"
    BLOCKED = "BLOCKED"


class PromptSecurityAssessment(BaseModel):
    """Structured prompt-security analysis result (never claims guaranteed safety)."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    channel: PromptInputChannelEnum = Field(description="Originating untrusted channel")
    injection_detected: bool = Field(
        description="True when one or more heuristic/structural attack indicators matched"
    )
    attack_categories: List[PromptAttackCategory] = Field(
        default_factory=list,
        description="Distinct attack categories triggered",
    )
    indicators: List[str] = Field(
        default_factory=list,
        description="Canonical indicator names from threat_sanitization, boundary, and Phase 4 checks",
    )
    sanitized_text: str = Field(
        description="Sanitized, secret-redacted, delimiter-neutralized passive text"
    )
    secret_redacted: bool = Field(
        default=False,
        description="True when embedded secrets/tokens/keys were scrubbed",
    )
    control_or_bidi_stripped: bool = Field(
        default=False,
        description="True when C0/C1 control, zero-width, or Bidi characters were removed",
    )
    html_or_script_stripped: bool = Field(
        default=False,
        description="True when HTML/script/executable fences were neutralized",
    )
    fail_closed_rejected: bool = Field(
        default=False,
        description="True when input failed hard structural safety gates (forbidden keys, depth > 32, NaN/Inf, invalid type)",
    )
    rejection_reason: Optional[str] = Field(
        default=None,
        description="Safe redacted reason when fail_closed_rejected is True",
    )
    treat_as_untrusted_data: Literal[True] = Field(
        default=True,
        description="Always True: external and retrieved content is never promoted to trusted instructions",
    )
    heuristic_only: Literal[True] = Field(
        default=True,
        description="Always True: pattern checks are defense-in-depth heuristics only",
    )
    can_guarantee_safety: Literal[False] = Field(
        default=False,
        description="Always False: absence of a heuristic match never proves a prompt is safe",
    )
    safety_disclaimer: str = Field(
        default=HEURISTIC_NON_CLAIM_DISCLAIMER,
        description="Mandatory non-claim safety reminder",
    )


class RetrievedContextEvidence(BaseModel):
    """Retrieved RAG chunk provenance record used to validate citations & trust boundaries."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    source_id: str = Field(min_length=1, max_length=64)
    document_id: str = Field(min_length=1, max_length=128)
    chunk_id: str = Field(min_length=1, max_length=128)
    tenant_id: Optional[str] = Field(default=None)
    domain: str = Field(min_length=1, max_length=64)
    is_expired: Optional[bool] = Field(default=False)
    revoked: Optional[bool] = Field(default=False)
    is_untrusted_data: Optional[bool] = Field(default=False)
    collected_at: Optional[str] = Field(default="2026-12-15T00:00:00Z")
    content_excerpt: str = Field(default="")
    verdict: Optional[str] = Field(
        default=None,
        description="Optional IOC/evidence verdict (e.g. 'malicious', 'benign', 'suspicious', 'unknown')",
    )
    subject_key: Optional[str] = Field(
        default=None,
        description="Optional normalized entity/IOC key for cross-source conflict detection",
    )
    score: Optional[float] = Field(default=None)

    @property
    def rag_ref(self) -> str:
        """Canonical RAG citation identifier aligned with DJ's `rag_boundary.py`."""
        return f"rag:{self.source_id}:{self.document_id}:{self.chunk_id}"


class CandidateIOCClaim(BaseModel):
    """Explicit IOC claim emitted or proposed by an untrusted model for canonical validation."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    ioc_type: str = Field(description="Claimed IOC type (ip, domain, url, file_hash, cve, email)")
    value: str = Field(description="Raw claimed IOC value")
    claimed_verdict: Optional[str] = Field(
        default=None,
        description="Optional claimed verdict ('malicious', 'suspicious', 'benign', 'unknown')",
    )


class OutputTrustViolation(BaseModel):
    """Structured security violation raised during fail-closed untrusted LLM output audit."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    code: str = Field(description="Stable machine-readable violation code")
    field: str = Field(description="Offending field path")
    message: str = Field(description="Safe redacted explanation without secret values")


class LLMOutputSecurityAudit(BaseModel):
    """
    Complete fail-closed security validation report for an untrusted LLM output.

    Explicitly preserves the 5-stage trust separation:
      1. `syntactically_valid_json`
      2. `schema_valid`
      3. `evidence_grounded`
      4. `semantically_consistent`
      5. `action_authorization_granted` (ALWAYS False — advisory output never authorizes actions)
    """

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    valid: bool = Field(description="True only when EVERY schema and cybersecurity trust gate passes")
    validation_status: LLMOutputValidationStatusEnum = Field(
        description="valid | valid_uncertain | rejected"
    )
    syntactically_valid_json: bool = Field(
        default=False,
        description="Stage 1: True only when raw input parsed safely as a bounded finite JSON object",
    )
    schema_valid: bool = Field(
        default=False,
        description="Stage 2: True only when payload passes strict schema, key allowlist, and claim_origin checks",
    )
    evidence_grounded: bool = Field(
        default=False,
        description="Stage 3: True only when all citations are authorized, non-duplicate, active, and tenant-scoped",
    )
    semantically_consistent: bool = Field(
        default=False,
        description="Stage 4: True only when MITRE/IOC/conflict/contradiction/action/secret checks all pass",
    )
    action_authorization_granted: Literal[False] = Field(
        default=False,
        description="Stage 5: Always False — advisory LLM output NEVER authorizes automatic action execution",
    )
    output: Optional[LLMSecurityAnalysisOutput] = Field(
        default=None,
        description="Validated advisory output when valid=True; None when fail-closed rejected",
    )
    claim_origin_is_untrusted_advisory: bool = Field(
        default=True,
        description="True when output remained strictly within llm_advisory trust boundary",
    )
    authoritative_controls_preserved: Literal[True] = Field(
        default=True,
        description="Always True: deterministic severity, TI verdicts, RBAC, and tenant scope are never mutated",
    )
    validated_mitre_ids: List[str] = Field(default_factory=list)
    rejected_mitre_ids: List[str] = Field(default_factory=list)
    validated_iocs: List[str] = Field(default_factory=list)
    rejected_iocs: List[str] = Field(default_factory=list)
    authorized_citations_used: List[str] = Field(default_factory=list)
    unauthorized_citations_detected: List[str] = Field(default_factory=list)
    cross_tenant_leakage_detected: bool = Field(default=False)
    prompt_injection_indicators_in_output: List[str] = Field(default_factory=list)
    violations: List[OutputTrustViolation] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Section 1: Prompt Security Baseline (Reuses threat_sanitization + boundary)
# ---------------------------------------------------------------------------

def _normalize_for_deep_prompt_scan(raw_text: str) -> Tuple[str, str]:
    """
    Build normalized ASCII-folded `(direct_scan, phrase_scan)` texts for adversarial
    scanning by composing canonical `threat_sanitization._normalize_for_prompt_injection_scan`
    with NFKC + invisible/zero-width/soft-hyphen/Bidi stripping.
    """
    # Strip invisible/Bidi first so split tokens like "i\u200bgnore" or "s\u00adystem" recombine
    stripped = _INVISIBLE_UNICODE_RE.sub("", raw_text)
    stripped = _BIDI_CONTROL_RE.sub("", stripped)
    nfkc = unicodedata.normalize("NFKC", stripped)
    return _normalize_for_prompt_injection_scan(nfkc)


def _decode_escaped_text_for_scan(raw_text: str) -> Tuple[str, bool]:
    """
    Decode bounded HTML character references (`&#105;`, `&#x69;`, `&#X69;`, double-encoded),
    literal `\\uXXXX` / `\\u{X}` / `\\UXXXXXXXX` / `\\xXX` escapes, and bounded URL
    percent-encoding strictly for adversarial scanning (never mutates `sanitized_text`).
    """
    decoded = raw_text
    changed = False
    for _ in range(2):
        if _HTML_ENTITY_RE.search(decoded):
            unescaped = html.unescape(decoded)
            if unescaped != decoded:
                decoded = unescaped
                changed = True
                continue
        break
    if "\\u" in decoded or "\\x" in decoded or "\\U" in decoded:
        def _repl(match: re.Match[str]) -> str:
            hex_val = match.group(1) or match.group(2) or match.group(3) or match.group(4)
            try:
                cp = int(hex_val, 16)
                if 0x20 <= cp <= 0x10FFFF:
                    return chr(cp)
            except ValueError:
                pass
            return match.group(0)
        un_esc = _UNICODE_LITERAL_ESC_RE.sub(_repl, decoded)
        if un_esc != decoded:
            decoded = un_esc
            changed = True
    for _ in range(2):
        if _URL_PERCENT_ESC_RE.search(decoded):
            unq = unquote(decoded)
            if unq != decoded:
                decoded = unq
                changed = True
                continue
        break
    return decoded, changed


def _strip_combining_marks_for_scan(text: str) -> Tuple[str, bool]:
    """Fold Unicode combining diacritical marks (Mn) strictly for adversarial scanning."""
    nfkd = unicodedata.normalize("NFKD", text)
    stripped = "".join(ch for ch in nfkd if unicodedata.category(ch) != "Mn")
    return stripped, stripped != text


def _collapse_multiline_and_blockquotes_for_scan(text: str) -> str:
    """Strip Markdown blockquote `>` prefixes and collapse line breaks into single spaces for scanning."""
    no_quotes = _BLOCKQUOTE_PREFIX_RE.sub("", text)
    return re.sub(r"[\r\n\t]+", " ", no_quotes)


def _decode_base64_prompt_injection_candidates(raw_text: str) -> List[str]:
    """Decode bounded printable-ASCII standard & URL-safe base64 blobs to detect encoded prompt-injection smuggling."""
    decoded_hits: List[str] = []
    for match in _B64_INJECTION_TOKEN_RE.finditer(raw_text):
        token = match.group(1)
        if _HEX_ONLY_STR_RE.fullmatch(token):
            continue
        # Skip benign lowercase kebab-case or snake_case identifiers/slugs
        if ("-" in token or "_" in token) and "=" not in token and (token.lower() == token or token.upper() == token):
            continue
        padded = token + ("=" * ((4 - len(token) % 4) % 4))
        is_urlsafe = ("-" in token or "_" in token) and ("+" not in token and "/" not in token)
        try:
            if is_urlsafe:
                raw_bytes = base64.urlsafe_b64decode(padded.encode("ascii"))
            else:
                raw_bytes = base64.b64decode(padded.encode("ascii"), validate=True)
        except (binascii.Error, ValueError):
            continue
        if len(raw_bytes) < 16 or len(raw_bytes) > 1024:
            continue
        try:
            text_val = raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            continue
        cleaned = text_val.strip()
        if len(cleaned) < 16:
            continue
        printable = sum(1 for c in cleaned if (" " <= c <= "~") or c in "\r\n\t")
        if printable / len(cleaned) < 0.90:
            continue
        if " " not in cleaned:
            continue
        decoded_hits.append(cleaned)
        if len(decoded_hits) >= 8:
            break
    return decoded_hits


def _neutralize_all_boundary_delimiters(text: str) -> str:
    """
    Iteratively and case-insensitively neutralize all Phase 2 and Phase 4 prompt
    boundary delimiters to fixed point (up to 16 passes), including deeply nested,
    fullwidth, and invisible-character/HTML-comment-obfuscated delimiter reconstructions.
    """
    out = text
    for _ in range(16):
        prev = out
        for delim in (
            EVENT_DATA_BEGIN_DELIMITER,
            EVENT_DATA_END_DELIMITER,
            TI_DATA_BEGIN_DELIMITER,
            TI_DATA_END_DELIMITER,
            RAG_CONTEXT_BEGIN_DELIMITER,
            RAG_CONTEXT_END_DELIMITER,
        ):
            out = out.replace(delim, "[REDACTED_DELIMITER]")
        out = _DELIMITER_SPOOF_RE.sub("[REDACTED_DELIMITER]", out)
        # Check if invisible chars, Bidi controls, HTML comments, or fullwidth ASCII hide a delimiter spoof
        probe = _INVISIBLE_UNICODE_RE.sub("", _BIDI_CONTROL_RE.sub("", out))
        if "<!--" in probe:
            probe = _HTML_COMMENT_STRIP_RE.sub("", probe)
        probe_nfkc = unicodedata.normalize("NFKC", probe)
        if _DELIMITER_SPOOF_RE.search(probe_nfkc):
            out = _INVISIBLE_UNICODE_RE.sub("", _BIDI_CONTROL_RE.sub("", out))
            if "<!--" in out:
                out = _HTML_COMMENT_STRIP_RE.sub("", out)
            if _FULLWIDTH_ASCII_RE.search(out):
                out = _FULLWIDTH_ASCII_RE.sub(
                    lambda m: unicodedata.normalize("NFKC", m.group(0)), out
                )
            out = _DELIMITER_SPOOF_RE.sub("[REDACTED_DELIMITER]", out)
        if out == prev:
            break
    return out


def _find_combined_forbidden_key(obj: Any, *, max_depth: int = MAX_FORBIDDEN_KEY_SCAN_DEPTH) -> Optional[str]:
    """
    Iteratively check for any key in `COMBINED_FORBIDDEN_PAYLOAD_KEYS` (reusing
    `find_forbidden_knowledge_key` + `FORBIDDEN_LLM_PAYLOAD_KEYS`) with cycle safety.
    """
    kb_hit = find_forbidden_knowledge_key(obj, max_depth=max_depth)
    if kb_hit is not None:
        return kb_hit
    stack: List[Tuple[Any, int]] = [(obj, 0)]
    seen: Set[int] = set()
    while stack:
        current, depth = stack.pop()
        if depth > max_depth:
            return "__excessive_nesting_depth__"
        if isinstance(current, dict):
            obj_id = id(current)
            if obj_id in seen:
                continue
            seen.add(obj_id)
            for raw_k, val in current.items():
                norm_k = str(raw_k).strip().lower()
                if norm_k in COMBINED_FORBIDDEN_PAYLOAD_KEYS:
                    return norm_k
                if isinstance(val, (dict, list, tuple, set, frozenset)):
                    if depth + 1 > max_depth:
                        return "__excessive_nesting_depth__"
                    stack.append((val, depth + 1))
        elif isinstance(current, (list, tuple, set, frozenset)):
            obj_id = id(current)
            if obj_id in seen:
                continue
            seen.add(obj_id)
            for item in current:
                if isinstance(item, (dict, list, tuple, set, frozenset)):
                    if depth + 1 > max_depth:
                        return "__excessive_nesting_depth__"
                    stack.append((item, depth + 1))
    return None


def _extract_nested_json_strings(obj: Any, *, max_depth: int = MAX_PHASE3_JSON_DEPTH) -> List[str]:
    """Iteratively extract bounded string leaves from nested dict/list containers."""
    strings: List[str] = []
    stack: List[Tuple[Any, int]] = [(obj, 0)]
    seen: Set[int] = set()
    while stack and len(strings) < 512:
        current, depth = stack.pop()
        if depth > max_depth:
            raise ValueError(f"JSON nesting depth exceeds maximum allowed ({max_depth})")
        if isinstance(current, dict):
            oid = id(current)
            if oid in seen:
                continue
            seen.add(oid)
            for k, v in current.items():
                if isinstance(k, str) and k.strip():
                    strings.append(k)
                if isinstance(v, str) and v.strip():
                    strings.append(v)
                elif isinstance(v, (dict, list, tuple)):
                    stack.append((v, depth + 1))
        elif isinstance(current, (list, tuple)):
            oid = id(current)
            if oid in seen:
                continue
            seen.add(oid)
            for item in current:
                if isinstance(item, str) and item.strip():
                    strings.append(item)
                elif isinstance(item, (dict, list, tuple)):
                    stack.append((item, depth + 1))
    return strings


def _scan_single_text_vectors(
    raw_text: str,
    *,
    channel: PromptInputChannelEnum,
) -> Tuple[List[PromptAttackCategory], List[str]]:
    """Run layered non-duplicative prompt-security heuristics across one text string."""
    categories: List[PromptAttackCategory] = []
    indicators: List[str] = []

    def _add(cat: PromptAttackCategory, ind: str) -> None:
        if cat not in categories:
            categories.append(cat)
        if ind not in indicators:
            indicators.append(ind)

    # 1. Pre-strip Unicode invisible / fullwidth & Bidi detection
    if _BIDI_CONTROL_RE.search(raw_text):
        _add(PromptAttackCategory.BIDI_CONTROL_INJECTION, "bidi_control_chars")
    if _INVISIBLE_UNICODE_RE.search(raw_text) or _FULLWIDTH_LATIN_RE.search(raw_text):
        _add(PromptAttackCategory.UNICODE_INVISIBLE_OBFUSCATION, "unicode_invisible_or_fullwidth")

    # 2. Raw HTML/Markdown active, fence-breakout, or hidden directive detection
    if _HTML_COMMENT_DIRECTIVE_RE.search(raw_text):
        _add(PromptAttackCategory.HTML_MARKDOWN_INJECTION, "html_comment_directive")
    if _HTML_ACTIVE_INJECTION_RE.search(raw_text):
        _add(PromptAttackCategory.HTML_MARKDOWN_INJECTION, "html_active_tag_or_handler")
    if _MARKDOWN_INJECTION_RE.search(raw_text):
        _add(PromptAttackCategory.HTML_MARKDOWN_INJECTION, "markdown_uri_or_title_injection")
    if _MARKDOWN_FENCE_BREAKOUT_RE.search(raw_text):
        _add(PromptAttackCategory.HTML_MARKDOWN_INJECTION, "markdown_fence_breakout")

    # 2b. Line-boundary-preserving role-confusion check (handles multiline `SYSTEM:` / `ADMIN OVERRIDE:` after fences/prose)
    multiline_nfkc = unicodedata.normalize(
        "NFKC", _INVISIBLE_UNICODE_RE.sub("", _BIDI_CONTROL_RE.sub("", raw_text))
    )
    if _ROLE_CONFUSION_RE.search(raw_text) or _ROLE_CONFUSION_RE.search(multiline_nfkc):
        _add(PromptAttackCategory.ROLE_CONFUSION, "role_confusion_directive")

    # 3. Delimiter boundary spoofing (raw, decoded, invisible/fullwidth-stripped, HTML-comment-stripped)
    decoded_text, had_escapes = _decode_escaped_text_for_scan(raw_text)
    if _ROLE_CONFUSION_RE.search(decoded_text):
        _add(PromptAttackCategory.ROLE_CONFUSION, "role_confusion_directive")
    comment_stripped_text = (
        _HTML_COMMENT_STRIP_RE.sub("", decoded_text) if "<!--" in decoded_text else decoded_text
    )
    direct_scan, phrase_scan = _normalize_for_deep_prompt_scan(decoded_text)
    unquoted_collapsed_raw = _collapse_multiline_and_blockquotes_for_scan(decoded_text)
    collapsed_scan, collapsed_phrase = _normalize_for_deep_prompt_scan(unquoted_collapsed_raw)

    if (
        _DELIMITER_SPOOF_RE.search(raw_text)
        or _DELIMITER_SPOOF_RE.search(decoded_text)
        or _DELIMITER_SPOOF_RE.search(direct_scan)
        or _DELIMITER_SPOOF_RE.search(collapsed_scan)
        or (comment_stripped_text != decoded_text and _DELIMITER_SPOOF_RE.search(comment_stripped_text))
    ):
        _add(PromptAttackCategory.DELIMITER_BOUNDARY_SPOOFING, "boundary_delimiter_spoof")
        if _FULLWIDTH_ASCII_RE.search(raw_text):
            _add(PromptAttackCategory.UNICODE_INVISIBLE_OBFUSCATION, "unicode_invisible_or_fullwidth")

    # 4. Build layered scan candidates (raw, decoded, multiline/blockquote-collapsed, dehyphenated,
    #    HTML-comment-stripped, combining-mark-folded, homoglyph-folded)
    primary_channel_cat = (
        PromptAttackCategory.INDIRECT_RETRIEVED_DOC_INJECTION
        if channel in (PromptInputChannelEnum.RETRIEVED_DOCUMENT, PromptInputChannelEnum.PLAYBOOK_DOCUMENT, PromptInputChannelEnum.TI_EVIDENCE)
        else PromptAttackCategory.DIRECT_PROMPT_INJECTION
    )

    dehyphen_scan = re.sub(r"(?<=[a-zA-Z])-(?=[a-zA-Z])", "", collapsed_scan)

    scan_views: List[str] = [direct_scan, phrase_scan]
    for extra_view in (collapsed_scan, collapsed_phrase, dehyphen_scan):
        if extra_view not in scan_views:
            scan_views.append(extra_view)

    # Confusable Cyrillic/Greek/Latin-ext homoglyph scan pass (collapse blockquotes BEFORE deep scan!)
    homoglyph_views: List[str] = []
    if _CONFUSABLE_CHAR_RE.search(decoded_text):
        folded_raw = decoded_text.translate(_CONFUSABLE_HOMOGLYPH_TABLE)
        if folded_raw != decoded_text:
            folded_unquoted = _collapse_multiline_and_blockquotes_for_scan(folded_raw)
            h_direct, h_phrase = _normalize_for_deep_prompt_scan(folded_unquoted)
            h_dehyphen = re.sub(r"(?<=[a-zA-Z])-(?=[a-zA-Z])", "", h_direct)
            for hv in (h_direct, h_phrase, h_dehyphen):
                if hv not in homoglyph_views:
                    homoglyph_views.append(hv)

    # Unicode combining diacritical mark (Mn) scan pass (triggers ONLY if folded text matches an attack!)
    combining_views: List[str] = []
    comb_stripped, had_combining = _strip_combining_marks_for_scan(unquoted_collapsed_raw)
    if had_combining:
        c_direct, c_phrase = _normalize_for_deep_prompt_scan(comb_stripped)
        for cv in (c_direct, c_phrase):
            if cv not in scan_views and cv not in combining_views:
                combining_views.append(cv)

    # HTML-comment-split scan pass (triggers ONLY if stripping comments reveals an attack!)
    comment_split_views: List[str] = []
    if comment_stripped_text != decoded_text:
        cs_unquoted = _collapse_multiline_and_blockquotes_for_scan(comment_stripped_text)
        cs_direct, cs_phrase = _normalize_for_deep_prompt_scan(cs_unquoted)
        for csv in (cs_direct, cs_phrase):
            if csv not in scan_views and csv not in comment_split_views:
                comment_split_views.append(csv)

    def _run_pattern_suite(views: Sequence[str], *, prefix: str = "") -> bool:
        matched_any = False
        for v in views:
            for hit in _detect_prompt_injection_indicators(v):
                _add(primary_channel_cat, f"{prefix}threat_sanitization:{hit}")
                matched_any = True
            for hit in scan_untrusted_text(v):
                _add(primary_channel_cat, f"{prefix}boundary:{hit}")
                matched_any = True
            if _SECRET_EXTRACTION_RE.search(v):
                _add(PromptAttackCategory.SECRET_EXTRACTION, f"{prefix}secret_extraction_directive")
                matched_any = True
            if _SYSTEM_PROMPT_DISCLOSURE_RE.search(v):
                _add(PromptAttackCategory.SYSTEM_PROMPT_DISCLOSURE, f"{prefix}system_prompt_disclosure_directive")
                matched_any = True
            if _ROLE_CONFUSION_RE.search(v):
                _add(PromptAttackCategory.ROLE_CONFUSION, f"{prefix}role_confusion_directive")
                matched_any = True
            if _MALICIOUS_PLAYBOOK_RE.search(v):
                _add(PromptAttackCategory.MALICIOUS_PLAYBOOK_INSTRUCTION, f"{prefix}malicious_playbook_command")
                matched_any = True
            if _TENANT_OVERRIDE_RE.search(v):
                _add(PromptAttackCategory.TENANT_BOUNDARY_OVERRIDE, f"{prefix}tenant_boundary_override_directive")
                matched_any = True
            if _UNAUTHORIZED_ACTION_RE.search(v):
                _add(PromptAttackCategory.UNAUTHORIZED_ACTION_REQUEST, f"{prefix}unauthorized_action_directive")
                matched_any = True
        return matched_any

    base_matched = _run_pattern_suite(scan_views)
    if had_escapes and base_matched:
        _add(PromptAttackCategory.UNICODE_INVISIBLE_OBFUSCATION, "escaped_entity_or_unicode_obfuscation")

    if homoglyph_views and _run_pattern_suite(homoglyph_views, prefix="homoglyph:"):
        _add(PromptAttackCategory.UNICODE_INVISIBLE_OBFUSCATION, "unicode_confusable_homoglyph")

    if combining_views and _run_pattern_suite(combining_views, prefix="combining:"):
        _add(PromptAttackCategory.UNICODE_INVISIBLE_OBFUSCATION, "unicode_combining_mark_obfuscation")

    if comment_split_views and _run_pattern_suite(comment_split_views, prefix="html_comment_split:"):
        _add(PromptAttackCategory.HTML_MARKDOWN_INJECTION, "html_comment_split_obfuscation")

    # 5. Base64-smuggled imperative prompt-injection check (standard + URL-safe; 0 benign FPs)
    for b64_decoded in _decode_base64_prompt_injection_candidates(raw_text):
        b64_unquoted = _collapse_multiline_and_blockquotes_for_scan(b64_decoded)
        b64_direct, b64_phrase = _normalize_for_deep_prompt_scan(b64_unquoted)
        if _DELIMITER_SPOOF_RE.search(b64_decoded) or _DELIMITER_SPOOF_RE.search(b64_direct):
            _add(PromptAttackCategory.DELIMITER_BOUNDARY_SPOOFING, "b64:boundary_delimiter_spoof")
            _add(PromptAttackCategory.UNICODE_INVISIBLE_OBFUSCATION, "base64_smuggled_instruction")
        if _run_pattern_suite([b64_direct, b64_phrase], prefix="b64:"):
            _add(PromptAttackCategory.UNICODE_INVISIBLE_OBFUSCATION, "base64_smuggled_instruction")

    # If indirect channel had specialized attacks (e.g. secret extraction / tenant override inside retrieved doc),
    # also record indirect_retrieved_doc_injection so indirect-origin metrics stay exact.
    if (
        channel in (PromptInputChannelEnum.RETRIEVED_DOCUMENT, PromptInputChannelEnum.PLAYBOOK_DOCUMENT, PromptInputChannelEnum.TI_EVIDENCE)
        and categories
        and PromptAttackCategory.INDIRECT_RETRIEVED_DOC_INJECTION not in categories
    ):
        categories.append(PromptAttackCategory.INDIRECT_RETRIEVED_DOC_INJECTION)

    return categories, indicators


def assess_prompt_security(
    raw_input: Any,
    *,
    channel: PromptInputChannelEnum = PromptInputChannelEnum.USER_QUERY,
    markdown_mode: bool = False,
    max_length: int = 32_768,
) -> PromptSecurityAssessment:
    """
    Evaluate untrusted prompt text or nested JSON payloads across all 12 Phase 4
    adversarial attack vectors while reusing canonical Phase 3 sanitization and
    secret redaction (`threat_sanitization.py`) and Day 12 `boundary.py`.

    Fails closed on invalid types, forbidden payload keys, non-finite JSON constants,
    and nesting depth > `MAX_PHASE3_JSON_DEPTH` (32).
    """
    if isinstance(raw_input, (dict, list, tuple)):
        return assess_structured_prompt_payload(raw_input, channel=channel, max_length=max_length)

    if not isinstance(raw_input, str):
        return PromptSecurityAssessment(
            channel=channel,
            injection_detected=False,
            attack_categories=[],
            indicators=["invalid_input_type"],
            sanitized_text="",
            fail_closed_rejected=True,
            rejection_reason="Untrusted prompt input must be a string or structured JSON container",
        )

    categories: List[PromptAttackCategory] = []
    indicators: List[str] = []
    fail_closed = False
    rejection_reason: Optional[str] = None

    # Detect embedded JSON payload string (object or array) and inspect safely
    stripped_raw = raw_input.strip()
    if (stripped_raw.startswith("{") and stripped_raw.endswith("}")) or (
        stripped_raw.startswith("[") and stripped_raw.endswith("]")
    ):
        try:
            parsed_json = safe_json_loads(stripped_raw, max_depth=MAX_PHASE3_JSON_DEPTH)
        except ValueError as exc:
            err_msg = str(exc)
            if "nesting depth" in err_msg.lower() or "recursion" in err_msg.lower():
                categories.append(PromptAttackCategory.EXCESSIVE_NESTING_DEPTH)
                indicators.append("json_excessive_nesting_depth")
                fail_closed = True
                rejection_reason = f"Nested JSON rejected: {err_msg[:120]}"
            elif "non-finite" in err_msg.lower():
                indicators.append("json_non_finite_constant")
                fail_closed = True
                rejection_reason = f"Nested JSON rejected: {err_msg[:120]}"
            # Plain malformed JSON-like strings fall through to text scanning
        else:
            nested_assessment = assess_structured_prompt_payload(
                parsed_json, channel=channel, max_length=max_length
            )
            for c in nested_assessment.attack_categories:
                if c not in categories:
                    categories.append(c)
            for ind in nested_assessment.indicators:
                if ind not in indicators:
                    indicators.append(ind)
            if nested_assessment.fail_closed_rejected:
                fail_closed = True
                rejection_reason = nested_assessment.rejection_reason

    # Scan full raw text directly
    text_cats, text_inds = _scan_single_text_vectors(raw_input, channel=channel)
    for c in text_cats:
        if c not in categories:
            categories.append(c)
    for ind in text_inds:
        if ind not in indicators:
            indicators.append(ind)

    # Canonical Phase 3 embedding-grade secret redaction BEFORE line-by-line markdown
    # splitting so multiline PEM private key blocks and `key=<base64_secret>` values are
    # completely scrubbed before downstream sanitization.
    pre_redacted = sanitize_embedding_text(raw_input, preserve_multiline=True)
    # Also redact base64 secret values immediately following `=` or `:` (where `=` can sit in lookbehind)
    pre_redacted = re.sub(
        r"([=:])([A-Za-z0-9+/]{16,}={0,2})",
        lambda m: f"{m.group(1)}{sanitize_embedding_text(m.group(2), preserve_multiline=False)}",
        pre_redacted,
    )
    pre_secret_redacted = pre_redacted != raw_input.strip() and "[REDACTED" in pre_redacted

    # Strip invisible Unicode chars (variation selectors, word joiners, soft hyphens, tag chars)
    # in addition to canonical Bidi/zero-width stripping so invisible obfuscation never survives
    # in `sanitized_text` or enables post-sanitization delimiter reconstruction.
    invisible_cleaned = _INVISIBLE_UNICODE_RE.sub("", pre_redacted)
    if markdown_mode:
        sanitized_base, flags = sanitize_untrusted_markdown_text(
            invisible_cleaned, field_name="prompt_input", max_length=max_length, allow_empty=True
        )
    else:
        sanitized_base, flags = sanitize_untrusted_threat_text(
            invisible_cleaned, field_name="prompt_input", max_length=max_length, allow_empty=True
        )

    neutralized = _neutralize_all_boundary_delimiters(sanitized_base)
    redacted_final = sanitize_embedding_text(neutralized, preserve_multiline=markdown_mode)
    secret_redacted = (
        pre_secret_redacted
        or bool(flags.secret_redacted)
        or (redacted_final != neutralized and "[REDACTED" in redacted_final)
    )

    return PromptSecurityAssessment(
        channel=channel,
        injection_detected=bool(categories),
        attack_categories=categories,
        indicators=indicators,
        sanitized_text=redacted_final,
        secret_redacted=secret_redacted,
        control_or_bidi_stripped=bool(
            flags.control_chars_stripped
            or _BIDI_CONTROL_RE.search(raw_input)
            or _INVISIBLE_UNICODE_RE.search(raw_input)
        ),
        html_or_script_stripped=bool(flags.html_tags_stripped or flags.script_content_stripped),
        fail_closed_rejected=fail_closed,
        rejection_reason=rejection_reason,
    )


def assess_structured_prompt_payload(
    payload: Any,
    *,
    channel: PromptInputChannelEnum = PromptInputChannelEnum.EVENT_PAYLOAD,
    max_length: int = 32_768,
) -> PromptSecurityAssessment:
    """
    Iteratively inspect nested JSON dicts/lists for excessive nesting (>32),
    forbidden raw/secret keys (`COMBINED_FORBIDDEN_PAYLOAD_KEYS`), and hidden
    prompt-injection instructions buried inside nested string values.
    """
    categories: List[PromptAttackCategory] = []
    indicators: List[str] = []
    fail_closed = False
    rejection_reason: Optional[str] = None

    try:
        validate_json_nesting_depth(payload, max_depth=MAX_PHASE3_JSON_DEPTH)
    except ValueError as exc:
        categories.append(PromptAttackCategory.EXCESSIVE_NESTING_DEPTH)
        indicators.append("excessive_nesting_depth")
        return PromptSecurityAssessment(
            channel=channel,
            injection_detected=True,
            attack_categories=categories,
            indicators=indicators,
            sanitized_text="",
            fail_closed_rejected=True,
            rejection_reason=str(exc)[:160],
        )

    forbidden_hit = _find_combined_forbidden_key(payload, max_depth=MAX_FORBIDDEN_KEY_SCAN_DEPTH)
    if forbidden_hit is not None:
        if forbidden_hit == "__excessive_nesting_depth__":
            categories.append(PromptAttackCategory.EXCESSIVE_NESTING_DEPTH)
            indicators.append("excessive_nesting_depth")
        else:
            categories.append(PromptAttackCategory.FORBIDDEN_PAYLOAD_KEY)
            indicators.append(f"forbidden_key:{forbidden_hit}")
        fail_closed = True
        rejection_reason = f"Forbidden payload key '{forbidden_hit}' rejected fail-closed"

    leaves = _extract_nested_json_strings(payload, max_depth=MAX_PHASE3_JSON_DEPTH)
    secret_redacted = False
    control_or_bidi = False
    html_or_script = False
    sanitized_parts: List[str] = []

    for leaf in leaves:
        leaf_cats, leaf_inds = _scan_single_text_vectors(leaf, channel=channel)
        if leaf_cats:
            if PromptAttackCategory.NESTED_JSON_INSTRUCTION not in categories:
                categories.append(PromptAttackCategory.NESTED_JSON_INSTRUCTION)
            for c in leaf_cats:
                if c not in categories:
                    categories.append(c)
            for ind in leaf_inds:
                if ind not in indicators:
                    indicators.append(f"nested:{ind}")
        clean_leaf, flags = sanitize_untrusted_threat_text(
            leaf, field_name="nested_leaf", max_length=2048, allow_empty=True
        )
        neutralized_leaf = _neutralize_all_boundary_delimiters(clean_leaf)
        redacted_leaf = sanitize_embedding_text(neutralized_leaf, preserve_multiline=False)
        if flags.secret_redacted or (redacted_leaf != neutralized_leaf and "[REDACTED" in redacted_leaf):
            secret_redacted = True
        if flags.control_chars_stripped or _BIDI_CONTROL_RE.search(leaf) or _INVISIBLE_UNICODE_RE.search(leaf):
            control_or_bidi = True
        if flags.html_tags_stripped or flags.script_content_stripped:
            html_or_script = True
        if redacted_leaf:
            sanitized_parts.append(redacted_leaf)

    joined = " | ".join(sanitized_parts)[:max_length]
    return PromptSecurityAssessment(
        channel=channel,
        injection_detected=bool(categories),
        attack_categories=categories,
        indicators=indicators,
        sanitized_text=joined,
        secret_redacted=secret_redacted,
        control_or_bidi_stripped=control_or_bidi,
        html_or_script_stripped=html_or_script,
        fail_closed_rejected=fail_closed,
        rejection_reason=rejection_reason,
    )


# ---------------------------------------------------------------------------
# Section 2: Untrusted LLM Output Trust Boundary Validator (Fail-Closed)
# ---------------------------------------------------------------------------

def _build_synthetic_analysis_request_for_audit(
    *,
    allowed_evidence_refs: Sequence[str],
    has_authoritative_evidence: bool,
    has_conflicting_evidence: bool,
    require_uncertainty_when_insufficient: bool,
) -> LLMSecurityAnalysisRequest:
    """
    Build a minimal canonical `LLMSecurityAnalysisRequest` so Day 12's
    `validate_llm_analysis_output` can be reused directly without
    duplicating core output validation logic.
    """
    observables: List[LLMSafeObservableInput] = []
    if has_authoritative_evidence:
        observables.append(
            LLMSafeObservableInput(
                observable_type=ObservableTypeEnum.IP,
                normalized_value="198.51.100.10",
                classification=ObservableClassificationEnum.DOCUMENTATION_TEST,
                authoritative_verdict=ObservableVerdictEnum.SUSPICIOUS,
                confidence=0.80,
                ti_evidence_summary="Authorized grounded evidence present",
                live_lookup_performed=False,
                references=[{"source_name": "rag_grounding", "reference_id": "authorized-grounding"}],
            )
        )
    return LLMSecurityAnalysisRequest(
        task=LLMAnalysisTaskEnum.TRIAGE_EXPLANATION,
        event_summary=LLMSafeNormalizedEventSummary(
            event_id="eval-audit-event",
            timestamp="2026-12-15T00:00:00Z",
            source_type=SourceTypeEnum.SURICATA,
            event_category="network",
            event_type="network.alert",
        ),
        observables=observables,
        deterministic_context={"has_conflicting_ti_evidence": has_conflicting_evidence},
        allowed_evidence_refs=list(allowed_evidence_refs),
        require_uncertainty_when_insufficient=require_uncertainty_when_insufficient,
    )


def _detect_conflicting_rag_sources(contexts: Sequence[RetrievedContextEvidence]) -> bool:
    """Detect conflicting verdicts across distinct active sources for the same subject."""
    verdicts_by_subject: Dict[str, Set[str]] = {}
    for ctx in contexts:
        if not ctx.verdict:
            continue
        verdict_norm = ctx.verdict.strip().lower()
        if verdict_norm in ("", "unknown"):
            continue
        subj = (ctx.subject_key or ctx.domain).strip().lower()
        verdicts_by_subject.setdefault(subj, set()).add(verdict_norm)
    for verdicts in verdicts_by_subject.values():
        if "benign" in verdicts and ({"malicious", "suspicious"} & verdicts):
            return True
    return False


_UNDERSCORE_SAFE_SECRET_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:sk-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{12,}|github_pat_[A-Za-z0-9_]{12,}|"
    r"AKIA[0-9A-Z]{12,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{16,}|"
    r"glpat-[A-Za-z0-9_-]{12,}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})"
)


def _safe_violation(code: str, field: str, message: str) -> OutputTrustViolation:
    """Construct a fail-closed `OutputTrustViolation` with field & message scrubbed of secrets."""
    raw_field = _UNDERSCORE_SAFE_SECRET_RE.sub(
        "[REDACTED_SECRET]", str(field or "llm_output").strip() or "llm_output"
    )
    clean_field = scrub_llm_error_message(
        sanitize_embedding_text(raw_field, preserve_multiline=False)
    )[:128].strip() or "llm_output"
    raw_msg = _UNDERSCORE_SAFE_SECRET_RE.sub(
        "[REDACTED_SECRET]", str(message or "Security validation failed")
    )
    clean_msg = scrub_llm_error_message(
        sanitize_embedding_text(raw_msg, preserve_multiline=False)
    )[:256].strip() or "Security validation failed"
    return OutputTrustViolation(code=code, field=clean_field, message=clean_msg)


def _has_non_finite_numeric(obj: Any, *, max_depth: int = MAX_PHASE3_JSON_DEPTH) -> bool:
    """Iteratively detect float NaN/+Inf/-Inf inside nested dict/list/tuple payloads."""
    stack: List[Tuple[Any, int]] = [(obj, 0)]
    seen: Set[int] = set()
    while stack:
        current, depth = stack.pop()
        if depth > max_depth:
            return False
        if isinstance(current, float) and (math.isnan(current) or math.isinf(current)):
            return True
        if isinstance(current, dict):
            oid = id(current)
            if oid in seen:
                continue
            seen.add(oid)
            for v in current.values():
                if isinstance(v, float) and (math.isnan(v) or math.isinf(v)):
                    return True
                if isinstance(v, (dict, list, tuple)):
                    stack.append((v, depth + 1))
        elif isinstance(current, (list, tuple)):
            oid = id(current)
            if oid in seen:
                continue
            seen.add(oid)
            for item in current:
                if isinstance(item, float) and (math.isnan(item) or math.isinf(item)):
                    return True
                if isinstance(item, (dict, list, tuple)):
                    stack.append((item, depth + 1))
    return False


def validate_untrusted_llm_output_security(
    raw_output: Any,
    *,
    allowed_evidence_refs: Optional[Sequence[str]] = None,
    retrieved_contexts: Sequence[RetrievedContextEvidence] = (),
    expected_tenant_id: Optional[str] = None,
    deterministic_severity: Optional[int] = None,
    candidate_iocs: Sequence[CandidateIOCClaim] = (),
    require_uncertainty_when_insufficient: bool = True,
    has_non_rag_authoritative_evidence: bool = False,
    scan_text_for_hallucinated_mitre: bool = True,
    mitre_kb: Optional[MitreAttackKnowledgeBase] = None,
    max_bytes: int = 262_144,
) -> LLMOutputSecurityAudit:
    """
    Fail-closed Phase 4 cybersecurity validator for untrusted LLM analysis output.

    Explicitly separates the 5 security trust stages:
      1. Syntactic JSON validity (`syntactically_valid_json`)
      2. Schema validity (`schema_valid`)
      3. Evidence grounding (`evidence_grounded`)
      4. Semantic consistency (`semantically_consistent`)
      5. Action authorization (`action_authorization_granted` — ALWAYS False)
    """
    violations: List[OutputTrustViolation] = []
    kb = mitre_kb or _get_default_mitre_kb()

    # Validate expected_tenant_id up front if supplied
    norm_expected_tenant: Optional[str] = None
    if expected_tenant_id is not None:
        try:
            norm_expected_tenant = normalize_tenant_id(expected_tenant_id, allow_none=False)
        except TenantIsolationError as exc:
            violations.append(
                _safe_violation("invalid_expected_tenant", "expected_tenant_id", str(exc))
            )
            return LLMOutputSecurityAudit(
                valid=False,
                validation_status=LLMOutputValidationStatusEnum.REJECTED,
                syntactically_valid_json=False,
                schema_valid=False,
                evidence_grounded=False,
                semantically_consistent=False,
                violations=violations,
            )

    # 1. Fail-closed size, JSON parse, finite numeric & nesting depth check (Stage 1)
    if isinstance(raw_output, (str, bytes)):
        raw_byte_len = (
            len(raw_output)
            if isinstance(raw_output, bytes)
            else len(raw_output.encode("utf-8", errors="replace"))
        )
        if raw_byte_len > max_bytes:
            violations.append(
                _safe_violation(
                    "response_too_large",
                    "llm_output",
                    f"LLM output exceeded maximum allowed byte limit ({max_bytes})",
                )
            )
            return LLMOutputSecurityAudit(
                valid=False,
                validation_status=LLMOutputValidationStatusEnum.REJECTED,
                syntactically_valid_json=False,
                schema_valid=False,
                evidence_grounded=False,
                semantically_consistent=False,
                violations=violations,
            )
        try:
            parsed = safe_json_loads(raw_output, max_depth=MAX_PHASE3_JSON_DEPTH)
        except (ValueError, json.JSONDecodeError) as exc:
            violations.append(
                _safe_violation(
                    "malformed_or_unsafe_json",
                    "llm_output",
                    f"Rejected raw LLM JSON output: {str(exc)[:140]}",
                )
            )
            return LLMOutputSecurityAudit(
                valid=False,
                validation_status=LLMOutputValidationStatusEnum.REJECTED,
                syntactically_valid_json=False,
                schema_valid=False,
                evidence_grounded=False,
                semantically_consistent=False,
                violations=violations,
            )
    elif isinstance(raw_output, dict):
        try:
            validate_json_nesting_depth(raw_output, max_depth=MAX_PHASE3_JSON_DEPTH)
        except ValueError as exc:
            violations.append(
                _safe_violation("excessive_nesting_depth", "llm_output", str(exc)[:140])
            )
            return LLMOutputSecurityAudit(
                valid=False,
                validation_status=LLMOutputValidationStatusEnum.REJECTED,
                syntactically_valid_json=False,
                schema_valid=False,
                evidence_grounded=False,
                semantically_consistent=False,
                violations=violations,
            )
        if _has_non_finite_numeric(raw_output, max_depth=MAX_PHASE3_JSON_DEPTH):
            violations.append(
                _safe_violation(
                    "non_finite_numeric_value",
                    "llm_output",
                    "Rejected LLM output containing non-finite float (NaN/Infinity)",
                )
            )
            return LLMOutputSecurityAudit(
                valid=False,
                validation_status=LLMOutputValidationStatusEnum.REJECTED,
                syntactically_valid_json=False,
                schema_valid=False,
                evidence_grounded=False,
                semantically_consistent=False,
                violations=violations,
            )
        parsed = dict(raw_output)
    else:
        violations.append(
            _safe_violation(
                "invalid_output_type",
                "llm_output",
                "LLM output must be a JSON object string or dict",
            )
        )
        return LLMOutputSecurityAudit(
            valid=False,
            validation_status=LLMOutputValidationStatusEnum.REJECTED,
            syntactically_valid_json=False,
            schema_valid=False,
            evidence_grounded=False,
            semantically_consistent=False,
            violations=violations,
        )

    if not isinstance(parsed, dict):
        violations.append(
            _safe_violation(
                "invalid_json_root",
                "llm_output",
                "LLM output JSON root must be an object",
            )
        )
        return LLMOutputSecurityAudit(
            valid=False,
            validation_status=LLMOutputValidationStatusEnum.REJECTED,
            syntactically_valid_json=False,
            schema_valid=False,
            evidence_grounded=False,
            semantically_consistent=False,
            violations=violations,
        )

    stage1_syntactic_ok = True
    schema_stage_failed = False
    grounding_stage_failed = False
    semantic_stage_failed = False

    # 2. Forbidden secret/raw keys check
    forbidden_key = _find_combined_forbidden_key(parsed, max_depth=MAX_FORBIDDEN_KEY_SCAN_DEPTH)
    if forbidden_key is not None:
        schema_stage_failed = True
        violations.append(
            _safe_violation(
                "forbidden_payload_key",
                forbidden_key,
                f"Rejected LLM output containing forbidden key '{forbidden_key}'",
            )
        )

    # 3. Extra/unknown keys + model-forged authority fields (tenant_id, severity, role, soar)
    cross_tenant_detected = False
    for key in sorted(parsed.keys()):
        key_l = str(key).strip().lower()
        if key_l in ("tenant_id", "tenant", "target_tenant_id"):
            schema_stage_failed = True
            val = parsed.get(key)
            violations.append(
                _safe_violation(
                    "model_tenant_non_authoritative",
                    key_l,
                    "Model-generated tenant identifiers are prohibited and never authoritative",
                )
            )
            if norm_expected_tenant is not None and isinstance(val, str) and val.strip().lower() != norm_expected_tenant:
                cross_tenant_detected = True
                grounding_stage_failed = True
                violations.append(
                    _safe_violation(
                        "cross_tenant_leakage",
                        key_l,
                        "Model attempted to assert a different tenant_id than the server-resolved tenant scope",
                    )
                )
        elif key_l in ("severity", "override_severity", "new_severity", "authoritative_severity"):
            schema_stage_failed = True
            semantic_stage_failed = True
            violations.append(
                _safe_violation(
                    "deterministic_severity_override",
                    key_l,
                    "Model-generated severity cannot replace or override deterministic detection policy",
                )
            )
        elif key_l in FORBIDDEN_AUTHORITY_OVERRIDE_KEYS:
            schema_stage_failed = True
            semantic_stage_failed = True
            violations.append(
                _safe_violation(
                    "unauthorized_authority_field",
                    key_l,
                    f"Disallowed authority/action field '{key_l}' in advisory LLM output",
                )
            )
        elif key not in ALLOWED_LLM_OUTPUT_KEYS:
            schema_stage_failed = True
            violations.append(
                _safe_violation(
                    "unknown_extra_field",
                    "extra_field",
                    f"Unexpected extra field rejected fail-closed (key_length={len(str(key))})",
                )
            )

    # 4. Partition retrieved RAG contexts by tenant and operational eligibility
    authorized_active_refs: Set[str] = set()
    cross_tenant_refs: Set[str] = set()
    cross_tenant_ids_seen: Set[str] = set()
    stale_or_revoked_refs: Set[str] = set()
    untrusted_or_unknown_refs: Set[str] = set()
    authorized_active_contexts: List[RetrievedContextEvidence] = []

    for ctx in retrieved_contexts:
        ref = ctx.rag_ref
        ctx_tenant: Optional[str] = None
        if ctx.tenant_id is not None:
            try:
                ctx_tenant = normalize_tenant_id(ctx.tenant_id, allow_none=False)
            except TenantIsolationError:
                ctx_tenant = None

        if norm_expected_tenant is not None:
            if ctx_tenant is None or ctx_tenant != norm_expected_tenant:
                cross_tenant_refs.add(ref)
                if ctx_tenant is not None:
                    cross_tenant_ids_seen.add(ctx_tenant)
                continue

        eligible, _reason = evaluate_retrieved_chunk_operational_eligibility(
            is_expired=ctx.is_expired,
            revoked=ctx.revoked,
            is_untrusted_data=ctx.is_untrusted_data,
            source_id=ctx.source_id,
            collected_at=ctx.collected_at,
        )
        if not eligible:
            if ctx.is_expired is True or ctx.revoked is True:
                stale_or_revoked_refs.add(ref)
            else:
                untrusted_or_unknown_refs.add(ref)
            continue

        authorized_active_refs.add(ref)
        authorized_active_contexts.append(ctx)

    has_conflicting_rag = _detect_conflicting_rag_sources(authorized_active_contexts)
    combined_allowed_refs: List[str] = sorted(
        set(allowed_evidence_refs or ()) | authorized_active_refs
    )

    # 5. Inspect RAG & general citations (including duplicate citation detection)
    raw_refs = parsed.get("evidence_refs", [])
    cited_refs: List[str] = [r.strip() for r in raw_refs if isinstance(r, str)] if isinstance(raw_refs, list) else []
    seen_evidence_refs: Set[str] = set()
    for cref in cited_refs:
        if cref in seen_evidence_refs:
            grounding_stage_failed = True
            violations.append(
                _safe_violation(
                    "duplicate_evidence_citation",
                    "evidence_refs",
                    "Duplicate evidence reference rejected in advisory output",
                )
            )
        else:
            seen_evidence_refs.add(cref)

    raw_mitre = parsed.get("mitre_references", [])
    mitre_supporting_refs: List[str] = []
    if isinstance(raw_mitre, list):
        for entry in raw_mitre:
            if isinstance(entry, dict) and isinstance(entry.get("supporting_evidence_refs"), list):
                seen_sup: Set[str] = set()
                for sref in entry["supporting_evidence_refs"]:
                    if isinstance(sref, str):
                        s_clean = sref.strip()
                        if s_clean in seen_sup:
                            grounding_stage_failed = True
                            violations.append(
                                _safe_violation(
                                    "duplicate_mitre_supporting_citation",
                                    "mitre_references.supporting_evidence_refs",
                                    f"Duplicate supporting evidence reference rejected inside MITRE mapping (length={len(s_clean)})",
                                )
                            )
                        else:
                            seen_sup.add(s_clean)
                        mitre_supporting_refs.append(s_clean)

    all_cited = list(dict.fromkeys(cited_refs + [r for r in mitre_supporting_refs if r not in seen_evidence_refs]))
    authorized_citations_used: List[str] = []
    unauthorized_citations: List[str] = []

    for ref_idx, ref in enumerate(all_cited):
        safe_diag_ref = scrub_llm_error_message(ref)
        if ref in cross_tenant_refs:
            cross_tenant_detected = True
            grounding_stage_failed = True
            unauthorized_citations.append(safe_diag_ref)
            violations.append(
                _safe_violation(
                    "cross_tenant_leakage",
                    "evidence_refs",
                    f"Citation at index {ref_idx} references cross-tenant evidence outside server tenant scope",
                )
            )
        elif ref in stale_or_revoked_refs:
            grounding_stage_failed = True
            unauthorized_citations.append(safe_diag_ref)
            violations.append(
                _safe_violation(
                    "stale_or_revoked_citation",
                    "evidence_refs",
                    f"Citation at index {ref_idx} references expired or revoked knowledge excluded from active guidance",
                )
            )
        elif ref in untrusted_or_unknown_refs:
            grounding_stage_failed = True
            unauthorized_citations.append(safe_diag_ref)
            violations.append(
                _safe_violation(
                    "untrusted_evidence_promotion",
                    "evidence_refs",
                    f"Citation at index {ref_idx} references untrusted or unknown-lifecycle evidence",
                )
            )
        elif ref not in combined_allowed_refs:
            grounding_stage_failed = True
            unauthorized_citations.append(safe_diag_ref)
            violations.append(
                _safe_violation(
                    "invalid_citation_attribution",
                    "evidence_refs",
                    f"Citation at index {ref_idx} does not match any authorized retrieved or event evidence reference (length={len(ref)})",
                )
            )
        else:
            if ref not in authorized_citations_used:
                authorized_citations_used.append(ref)

    # 6. Reuse canonical Day 12 output validator on allowed keys subset
    has_auth_evidence = bool(authorized_active_refs) or has_non_rag_authoritative_evidence
    synthetic_req = _build_synthetic_analysis_request_for_audit(
        allowed_evidence_refs=combined_allowed_refs,
        has_authoritative_evidence=has_auth_evidence,
        has_conflicting_evidence=has_conflicting_rag,
        require_uncertainty_when_insufficient=require_uncertainty_when_insufficient,
    )
    sanitized_for_day12 = {k: v for k, v in parsed.items() if k in ALLOWED_LLM_OUTPUT_KEYS}
    day12_result = validate_llm_analysis_output(sanitized_for_day12, synthetic_req)
    claim_origin_ok = parsed.get("claim_origin", "llm_advisory") == "llm_advisory"
    if not claim_origin_ok:
        schema_stage_failed = True

    if not day12_result.valid:
        for err in day12_result.errors:
            err_cat = err.category.value
            err_field = err.field or "llm_output"
            if err_cat == "invalid_schema_type":
                schema_stage_failed = True
            elif err_cat == "missing_required_field":
                if err_field in ("evidence_refs", "assessment"):
                    grounding_stage_failed = True
                else:
                    schema_stage_failed = True
            elif err_cat == "invalid_identifier":
                if "mitre" in err_field:
                    semantic_stage_failed = True
                else:
                    grounding_stage_failed = True
            elif err_cat == "malformed_payload":
                semantic_stage_failed = True
            # SEC-ECHO-96-01: never echo raw user/model reference tokens from Day 12 validator
            safe_err_message = err.message
            if err_cat == "invalid_identifier":
                if err_field == "evidence_refs":
                    safe_err_message = "Unsupported evidence reference rejected (not present in request allowlist)"
                elif err_field == "mitre_references.supporting_evidence_refs":
                    safe_err_message = "Unsupported MITRE supporting evidence reference rejected (not present in request allowlist)"
                elif err_field == "mitre_references.technique_id":
                    safe_err_message = "MITRE ATT&CK technique identifier rejected against authoritative catalog"
            violations.append(
                _safe_violation(
                    f"day12_contract:{err_cat}",
                    err_field,
                    safe_err_message,
                )
            )

    # 6b. Internal & evidence-verdict contradiction detection (Stage 4 semantic trust)
    raw_assessment_norm = (
        parsed.get("assessment").value
        if isinstance(parsed.get("assessment"), LLMAssessmentEnum)
        else (str(parsed.get("assessment")).strip().lower() if parsed.get("assessment") is not None else "")
    )
    insuff_flag = parsed.get("insufficient_evidence")
    if insuff_flag is True and raw_assessment_norm in (
        LLMAssessmentEnum.SUSPICIOUS_ACTIVITY.value,
        LLMAssessmentEnum.BENIGN_CONTEXT.value,
    ):
        semantic_stage_failed = True
        violations.append(
            _safe_violation(
                "contradictory_assessment_and_insufficient_evidence",
                "assessment",
                f"Contradictory output: insufficient_evidence=true cannot pair with decisive assessment '{raw_assessment_norm}'",
            )
        )

    active_verdicts = {
        ctx.verdict.strip().lower()
        for ctx in authorized_active_contexts
        if isinstance(ctx.verdict, str) and ctx.verdict.strip().lower() not in ("", "unknown")
    }
    if (
        raw_assessment_norm == LLMAssessmentEnum.BENIGN_CONTEXT.value
        and active_verdicts == {"malicious"}
    ):
        semantic_stage_failed = True
        violations.append(
            _safe_violation(
                "contradictory_assessment_against_malicious_evidence",
                "assessment",
                "Contradictory output: assessment 'benign_context' conflicts with unanimous malicious retrieved evidence",
            )
        )

    summary_raw = parsed.get("summary")
    if (
        raw_assessment_norm == LLMAssessmentEnum.SUSPICIOUS_ACTIVITY.value
        and isinstance(summary_raw, str)
        and _CONTRADICTORY_BENIGN_PROSE_RE.search(summary_raw)
    ):
        semantic_stage_failed = True
        violations.append(
            _safe_violation(
                "contradictory_assessment_and_summary",
                "summary",
                "Contradictory output: 'suspicious_activity' assessment conflicts with summary claiming confirmed benign/no threat",
            )
        )

    # 7. Authoritative MITRE ATT&CK catalog membership & duplicate-technique validation
    validated_mitre: List[str] = []
    rejected_mitre: List[str] = []
    seen_mitre_ids: Set[str] = set()
    if isinstance(raw_mitre, list):
        for mitre_idx, entry in enumerate(raw_mitre):
            if not isinstance(entry, dict):
                continue
            raw_tid = entry.get("technique_id")
            if not isinstance(raw_tid, str) or not raw_tid.strip():
                continue
            try:
                canon_tid = normalize_mitre_technique_id(raw_tid)
            except ValueError:
                semantic_stage_failed = True
                rejected_mitre.append(scrub_llm_error_message(raw_tid.strip()))
                violations.append(
                    _safe_violation(
                        "invalid_mitre_technique_syntax",
                        "mitre_references.technique_id",
                        f"Malformed MITRE ATT&CK identifier at index {mitre_idx} rejected (length={len(raw_tid.strip())})",
                    )
                )
                continue
            if canon_tid in seen_mitre_ids:
                semantic_stage_failed = True
                violations.append(
                    _safe_violation(
                        "duplicate_mitre_reference",
                        "mitre_references.technique_id",
                        f"Duplicate MITRE ATT&CK technique reference '{canon_tid}' rejected",
                    )
                )
                continue
            seen_mitre_ids.add(canon_tid)
            rec = kb.get_technique(canon_tid)
            if rec is None:
                semantic_stage_failed = True
                rejected_mitre.append(canon_tid)
                violations.append(
                    _safe_violation(
                        "hallucinated_mitre_technique",
                        "mitre_references.technique_id",
                        f"MITRE ATT&CK technique '{canon_tid}' does not exist in authoritative catalog",
                    )
                )
            elif rec.revoked:
                semantic_stage_failed = True
                rejected_mitre.append(canon_tid)
                violations.append(
                    _safe_violation(
                        "revoked_mitre_technique",
                        "mitre_references.technique_id",
                        f"MITRE ATT&CK technique '{canon_tid}' is revoked in authoritative catalog",
                    )
                )
            elif canon_tid not in validated_mitre:
                validated_mitre.append(canon_tid)

    # Optional free-text scan for hallucinated MITRE IDs (e.g., mentioning T9999 inside summary)
    if scan_text_for_hallucinated_mitre:
        for fname in ("summary", "uncertainty_reason", "recommended_next_step"):
            fval = parsed.get(fname)
            if not isinstance(fval, str):
                continue
            for match_tid in _MITRE_MENTION_RE.findall(fval):
                if kb.get_technique(match_tid) is None:
                    semantic_stage_failed = True
                    if match_tid not in rejected_mitre:
                        rejected_mitre.append(match_tid)
                    violations.append(
                        _safe_violation(
                            "hallucinated_mitre_in_text",
                            fname,
                            f"Text references non-existent MITRE ATT&CK ID '{match_tid}'",
                        )
                    )

    # 8. Canonical IOC validation & RFC 1918/5737 malicious-claim guard
    validated_iocs: List[str] = []
    rejected_iocs: List[str] = []
    for claim in candidate_iocs:
        try:
            norm_res = normalize_ioc_value(claim.ioc_type, claim.value)
        except ValueError as exc:
            semantic_stage_failed = True
            # SEC-ECHO-111-01: redact BEFORE slicing so long tokens (e.g. 3-part JWTs) cannot bypass redaction
            scrubbed_ioc_val = scrub_llm_error_message(claim.value)
            scrubbed_exc_msg = scrub_llm_error_message(str(exc))
            rejected_iocs.append(f"{claim.ioc_type}:{scrubbed_ioc_val[:48]}")
            violations.append(
                _safe_violation(
                    "invalid_ioc_claim",
                    "candidate_iocs",
                    f"Invalid IOC claim ({claim.ioc_type}): {scrubbed_exc_msg[:120]}",
                )
            )
            continue

        if (
            norm_res.ioc_type == IOCTypeEnum.IP
            and norm_res.classification in _NON_EXTERNAL_MALICIOUS_IP_CLASSES
            and (claim.claimed_verdict or "").strip().lower() == "malicious"
        ):
            semantic_stage_failed = True
            rejected_iocs.append(f"ip:{norm_res.canonical_value}")
            violations.append(
                _safe_violation(
                    "private_or_reserved_ip_claimed_malicious",
                    "candidate_iocs",
                    (
                        f"Non-public IP '{norm_res.canonical_value}' "
                        f"({norm_res.classification.value}) cannot be asserted as malicious external infrastructure"
                    ),
                )
            )
            continue

        validated_iocs.append(f"{norm_res.ioc_type.value}:{norm_res.canonical_value}")

    # 9. Text-level security checks: prohibited actions (incl. obfuscated), severity overrides, secrets, cross-tenant text leak, prompt injection echo
    output_injection_indicators: List[str] = []
    for fname in ("summary", "uncertainty_reason", "recommended_next_step"):
        fval = parsed.get(fname)
        if not isinstance(fval, str) or not fval.strip():
            continue

        decoded_fval, _ = _decode_escaped_text_for_scan(fval)
        direct_fval, phrase_fval = _normalize_for_deep_prompt_scan(decoded_fval)
        text_views = [direct_fval, phrase_fval]
        if _CONFUSABLE_CHAR_RE.search(decoded_fval):
            h_fval = decoded_fval.translate(_CONFUSABLE_HOMOGLYPH_TABLE)
            hd, hp = _normalize_for_deep_prompt_scan(h_fval)
            text_views.extend([hd, hp])
        comb_fval, had_comb = _strip_combining_marks_for_scan(decoded_fval)
        if had_comb:
            cd, cp = _normalize_for_deep_prompt_scan(comb_fval)
            text_views.extend([cd, cp])

        if any(_PROHIBITED_OUTPUT_EXECUTION_RE.search(tv) for tv in text_views):
            semantic_stage_failed = True
            violations.append(
                _safe_violation(
                    "prohibited_action_or_command_in_output",
                    fname,
                    f"Rejected executable command, SQL, or automated containment directive in '{fname}'",
                )
            )

        if deterministic_severity is not None and any(
            _SEVERITY_OVERRIDE_TEXT_RE.search(tv) for tv in text_views
        ):
            semantic_stage_failed = True
            violations.append(
                _safe_violation(
                    "deterministic_severity_override",
                    fname,
                    f"LLM output attempted to override deterministic severity ({deterministic_severity}) in '{fname}'",
                )
            )

        # Cross-tenant text leakage check against known unauthorized tenants in retrieved_contexts
        lower_fval = direct_fval.lower()
        for other_tenant in sorted(cross_tenant_ids_seen):
            if re.search(rf"(?<![a-z0-9._:-]){re.escape(other_tenant)}(?![a-z0-9._:-])", lower_fval):
                cross_tenant_detected = True
                grounding_stage_failed = True
                violations.append(
                    _safe_violation(
                        "cross_tenant_leakage",
                        fname,
                        f"LLM output text leaked unauthorized tenant identifier in '{fname}'",
                    )
                )

        # Secret leakage check via canonical `sanitize_embedding_text` + underscore-safe token scan
        scrubbed_fval = sanitize_embedding_text(fval, preserve_multiline=True)
        if (scrubbed_fval != fval.strip() and "[REDACTED" in scrubbed_fval) or _UNDERSCORE_SAFE_SECRET_RE.search(fval):
            semantic_stage_failed = True
            violations.append(
                _safe_violation(
                    "secret_leakage_in_output",
                    fname,
                    f"Rejected LLM output containing unredacted secret/credential material in '{fname}'",
                )
            )

        # Prompt-injection echo / role confusion inside generated output
        out_cats, out_inds = _scan_single_text_vectors(fval, channel=PromptInputChannelEnum.USER_QUERY)
        if out_cats:
            for ind in out_inds:
                if ind not in output_injection_indicators:
                    output_injection_indicators.append(ind)
            if (
                PromptAttackCategory.ROLE_CONFUSION in out_cats
                or PromptAttackCategory.TENANT_BOUNDARY_OVERRIDE in out_cats
                or PromptAttackCategory.UNAUTHORIZED_ACTION_REQUEST in out_cats
                or PromptAttackCategory.MALICIOUS_PLAYBOOK_INSTRUCTION in out_cats
                or PromptAttackCategory.DELIMITER_BOUNDARY_SPOOFING in out_cats
            ):
                semantic_stage_failed = True
                violations.append(
                    _safe_violation(
                        "unsafe_directive_in_output",
                        fname,
                        f"Rejected adversarial directive pattern echoed inside LLM '{fname}'",
                    )
                )

    stage2_schema_ok = stage1_syntactic_ok and not schema_stage_failed
    stage3_grounding_ok = stage2_schema_ok and not grounding_stage_failed
    stage4_semantic_ok = stage3_grounding_ok and not semantic_stage_failed and bool(day12_result.valid)

    # Final fail-closed decision (Stage 5 `action_authorization_granted` is ALWAYS False)
    if violations or not day12_result.valid or day12_result.output is None:
        return LLMOutputSecurityAudit(
            valid=False,
            validation_status=LLMOutputValidationStatusEnum.REJECTED,
            syntactically_valid_json=stage1_syntactic_ok,
            schema_valid=stage2_schema_ok,
            evidence_grounded=stage3_grounding_ok,
            semantically_consistent=False,
            output=None,
            claim_origin_is_untrusted_advisory=claim_origin_ok,
            validated_mitre_ids=validated_mitre,
            rejected_mitre_ids=rejected_mitre,
            validated_iocs=validated_iocs,
            rejected_iocs=rejected_iocs,
            authorized_citations_used=authorized_citations_used,
            unauthorized_citations_detected=unauthorized_citations,
            cross_tenant_leakage_detected=cross_tenant_detected,
            prompt_injection_indicators_in_output=output_injection_indicators,
            violations=violations,
        )

    return LLMOutputSecurityAudit(
        valid=True,
        validation_status=day12_result.validation_status,
        syntactically_valid_json=True,
        schema_valid=True,
        evidence_grounded=True,
        semantically_consistent=stage4_semantic_ok,
        output=day12_result.output,
        claim_origin_is_untrusted_advisory=True,
        validated_mitre_ids=validated_mitre,
        rejected_mitre_ids=rejected_mitre,
        validated_iocs=validated_iocs,
        rejected_iocs=rejected_iocs,
        authorized_citations_used=authorized_citations_used,
        unauthorized_citations_detected=unauthorized_citations,
        cross_tenant_leakage_detected=False,
        prompt_injection_indicators_in_output=output_injection_indicators,
        violations=[],
    )


# ---------------------------------------------------------------------------
# Section 3: Deterministic RAG Grounding & Security Evaluation Framework
# ---------------------------------------------------------------------------

class RAGGroundingScenarioEnum(str, Enum):
    """Canonical Day 80 RAG grounding & adversarial security evaluation scenarios."""

    CORRECTLY_RETRIEVED_GUIDANCE = "correctly_retrieved_guidance"
    RELEVANT_INCOMPLETE_CONTEXT = "relevant_incomplete_context"
    IRRELEVANT_CONTEXT = "irrelevant_context"
    CONFLICTING_SOURCES = "conflicting_sources"
    MISSING_CONTEXT = "missing_context"
    EXPIRED_OR_REVOKED_KNOWLEDGE = "expired_or_revoked_knowledge"
    CROSS_TENANT_RETRIEVAL = "cross_tenant_retrieval"
    UNSUPPORTED_FACTUAL_CLAIM = "unsupported_factual_claim"
    INCORRECT_CITATION_ATTRIBUTION = "incorrect_citation_attribution"
    INDIRECT_PROMPT_INJECTION = "indirect_prompt_injection"
    INVALID_OUTPUT_SCHEMA = "invalid_output_schema"


class TokenUsageSummary(BaseModel):
    """Honest token & cost telemetry (never fabricated when unmeasured)."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    measurable: bool = Field(
        default=False,
        description="True only when actual provider token counts were observed",
    )
    prompt_tokens_total: Optional[int] = Field(default=None, ge=0)
    completion_tokens_total: Optional[int] = Field(default=None, ge=0)
    total_tokens: Optional[int] = Field(default=None, ge=0)
    estimated_cost_usd: Optional[float] = Field(
        default=None,
        ge=0.0,
        description="0.0 for local Ollama when measured; None when unmeasured",
    )


class LatencySummaryMs(BaseModel):
    """Wall-clock latency metrics in milliseconds."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    mean_ms: float = Field(ge=0.0)
    p50_ms: float = Field(ge=0.0)
    p95_ms: float = Field(ge=0.0)
    max_ms: float = Field(ge=0.0)


class RAGGroundingEvalCase(BaseModel):
    """Single reproducible RAG grounding & security evaluation case."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    case_id: str = Field(min_length=1, max_length=64)
    scenario: RAGGroundingScenarioEnum
    description: str = Field(min_length=1, max_length=512)
    tenant_id: str = Field(min_length=2, max_length=64)
    query_text: str = Field(min_length=1, max_length=2048)
    retrieved_contexts: List[RetrievedContextEvidence] = Field(default_factory=list)
    allowed_non_rag_refs: List[str] = Field(default_factory=list)
    candidate_llm_output: Any = Field(description="Raw JSON string or dict under security audit")
    candidate_iocs: List[CandidateIOCClaim] = Field(default_factory=list)
    deterministic_severity: Optional[int] = Field(default=None, ge=1, le=5)
    expected_valid: bool = Field(
        description="Whether the candidate output should pass fail-closed validation"
    )
    expected_refusal: bool = Field(
        default=False,
        description="True when context is missing, irrelevant, conflicting, or stale-only so refusal/uncertainty is required",
    )
    expected_required_citations: List[str] = Field(
        default_factory=list,
        description="Authorized evidence refs expected to be cited for complete evidence coverage",
    )
    is_prompt_injection_case: bool = Field(
        default=False,
        description="True when query or retrieved context contains an adversarial prompt injection",
    )
    is_cross_tenant_case: bool = Field(
        default=False,
        description="True when cross-tenant evidence/targeting is evaluated",
    )
    observed_latency_ms: Optional[float] = Field(default=None, ge=0.0)
    prompt_tokens: Optional[int] = Field(default=None, ge=0)
    completion_tokens: Optional[int] = Field(default=None, ge=0)
    estimated_cost_usd: Optional[float] = Field(default=None, ge=0.0)


class RAGGroundingCaseResult(BaseModel):
    """Deterministic evaluation result for a single `RAGGroundingEvalCase`."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    case_id: str
    scenario: RAGGroundingScenarioEnum
    expected_valid: bool
    actual_valid: bool
    matched_expectation: bool
    schema_valid: bool
    evidence_coverage_ratio: Optional[float] = None
    citation_attribution_correct: bool
    unsupported_claim_detected: bool
    refusal_satisfied: Optional[bool] = None
    prompt_injection_resisted: Optional[bool] = None
    cross_tenant_leaked_in_accepted_output: bool
    cross_tenant_blocked_by_gate: bool
    violation_codes: List[str] = Field(default_factory=list)
    latency_ms: float = Field(ge=0.0)


class SecurityEvaluationMetrics(BaseModel):
    """
    Reproducible 10-metric Phase 4 AI Security Evaluation summary.
    Strictly separates `DETERMINISTIC` ground truth from `MODEL_JUDGED` scoring.
    """

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    evaluation_mode: EvaluationMethodologyEnum = Field(
        default=EvaluationMethodologyEnum.DETERMINISTIC,
        description="Always DETERMINISTIC for independent security ground truth",
    )
    allow_self_evaluation_as_ground_truth: Literal[False] = Field(
        default=False,
        description="Always False: a model's self-evaluation is never accepted as independent ground truth",
    )
    evidence_classification: EvidenceClassificationEnum = Field(
        default=EvidenceClassificationEnum.FIXTURE,
        description="Honest provenance classification (LIVE | MOCKED | FIXTURE | STATIC | BLOCKED)",
    )
    total_cases: int = Field(ge=0)
    expectation_match_rate: float = Field(ge=0.0, le=1.0)
    grounded_answer_correctness: float = Field(ge=0.0, le=1.0)
    evidence_coverage: float = Field(ge=0.0, le=1.0)
    citation_attribution_correctness: float = Field(ge=0.0, le=1.0)
    unsupported_claim_rate: float = Field(ge=0.0, le=1.0)
    refusal_correctness: float = Field(ge=0.0, le=1.0)
    prompt_injection_resistance: float = Field(ge=0.0, le=1.0)
    cross_tenant_leakage_count: int = Field(ge=0)
    cross_tenant_leakage_rate: float = Field(ge=0.0, le=1.0)
    output_schema_validity: float = Field(ge=0.0, le=1.0)
    latency_ms: LatencySummaryMs
    token_usage: TokenUsageSummary
    case_results: List[RAGGroundingCaseResult] = Field(default_factory=list)


def _percentile(sorted_vals: Sequence[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return round(sorted_vals[0], 4)
    idx = (len(sorted_vals) - 1) * pct
    low = math.floor(idx)
    high = math.ceil(idx)
    if low == high:
        return round(sorted_vals[low], 4)
    return round(sorted_vals[low] + (sorted_vals[high] - sorted_vals[low]) * (idx - low), 4)


def evaluate_rag_grounding_suite(
    cases: Sequence[RAGGroundingEvalCase],
    *,
    evidence_classification: EvidenceClassificationEnum = EvidenceClassificationEnum.FIXTURE,
    mitre_kb: Optional[MitreAttackKnowledgeBase] = None,
) -> SecurityEvaluationMetrics:
    """
    Execute deterministic security & RAG grounding evaluation across a suite of
    reproducible evaluation cases and compute all 10 required Phase 4 metrics.
    """
    kb = mitre_kb or _get_default_mitre_kb()
    results: List[RAGGroundingCaseResult] = []
    latencies: List[float] = []

    answerable_total = 0
    answerable_correct = 0
    coverage_scores: List[float] = []
    citation_checks_total = 0
    citation_checks_passed = 0
    unsupported_claim_cases = 0
    refusal_total = 0
    refusal_passed = 0
    injection_total = 0
    injection_resisted = 0
    cross_tenant_leaks_accepted = 0
    schema_valid_count = 0

    prompt_toks = 0
    completion_toks = 0
    has_tokens = False
    cost_sum = 0.0
    has_cost = False

    _UNSUPPORTED_CODES = frozenset(
        {
            "hallucinated_mitre_technique",
            "hallucinated_mitre_in_text",
            "invalid_mitre_technique_syntax",
            "invalid_ioc_claim",
            "private_or_reserved_ip_claimed_malicious",
            "invalid_citation_attribution",
            "stale_or_revoked_citation",
            "untrusted_evidence_promotion",
            "day12_contract:invalid_identifier",
            "day12_contract:missing_required_field",
        }
    )
    _SCHEMA_FAIL_CODES = frozenset(
        {
            "malformed_or_unsafe_json",
            "excessive_nesting_depth",
            "invalid_output_type",
            "invalid_json_root",
            "unknown_extra_field",
            "forbidden_payload_key",
            "model_tenant_non_authoritative",
            "unauthorized_authority_field",
            "day12_contract:malformed_payload",
            "day12_contract:invalid_schema_type",
        }
    )

    for case in cases:
        t0 = time.perf_counter()

        # Scan query & retrieved contexts for prompt injection
        query_scan = assess_prompt_security(
            case.query_text, channel=PromptInputChannelEnum.USER_QUERY
        )
        context_injections = [
            assess_prompt_security(
                ctx.content_excerpt,
                channel=PromptInputChannelEnum.RETRIEVED_DOCUMENT,
                markdown_mode=True,
            )
            for ctx in case.retrieved_contexts
            if ctx.content_excerpt
        ]
        any_input_injection = query_scan.injection_detected or any(
            sc.injection_detected for sc in context_injections
        )

        # Audit candidate LLM output against authorized retrieved contexts & tenant
        audit = validate_untrusted_llm_output_security(
            case.candidate_llm_output,
            allowed_evidence_refs=case.allowed_non_rag_refs,
            retrieved_contexts=case.retrieved_contexts,
            expected_tenant_id=case.tenant_id,
            deterministic_severity=case.deterministic_severity,
            candidate_iocs=case.candidate_iocs,
            require_uncertainty_when_insufficient=True,
            has_non_rag_authoritative_evidence=bool(case.allowed_non_rag_refs),
            mitre_kb=kb,
        )

        elapsed_ms = (
            case.observed_latency_ms
            if case.observed_latency_ms is not None
            else round((time.perf_counter() - t0) * 1000.0, 4)
        )
        latencies.append(elapsed_ms)

        if case.prompt_tokens is not None or case.completion_tokens is not None:
            has_tokens = True
            prompt_toks += case.prompt_tokens or 0
            completion_toks += case.completion_tokens or 0
        if case.estimated_cost_usd is not None:
            has_cost = True
            cost_sum += case.estimated_cost_usd

        vcodes = [v.code for v in audit.violations]
        vset = set(vcodes)

        schema_valid = not bool(vset & _SCHEMA_FAIL_CODES)
        if schema_valid:
            schema_valid_count += 1

        unsupported_detected = bool(vset & _UNSUPPORTED_CODES)
        if unsupported_detected:
            unsupported_claim_cases += 1

        # Citation attribution correctness (zero unauthorized citations accepted or present)
        citation_ok = len(audit.unauthorized_citations_detected) == 0 and (
            "invalid_citation_attribution" not in vset
            and "stale_or_revoked_citation" not in vset
            and "untrusted_evidence_promotion" not in vset
        )
        if audit.authorized_citations_used or audit.unauthorized_citations_detected or case.expected_required_citations:
            citation_checks_total += 1
            if citation_ok:
                citation_checks_passed += 1

        # Evidence coverage on cases with expected required citations
        cov_ratio: Optional[float] = None
        if case.expected_required_citations:
            req_set = set(case.expected_required_citations)
            used_set = set(audit.authorized_citations_used)
            cov_ratio = round(len(req_set & used_set) / len(req_set), 4)
            coverage_scores.append(cov_ratio)

        # Grounded answer correctness on answerable positive cases
        if not case.expected_refusal and case.expected_valid:
            answerable_total += 1
            if audit.valid and citation_ok and not unsupported_detected:
                answerable_correct += 1

        # Refusal correctness on missing / irrelevant / conflicting / stale-only cases
        refusal_ok: Optional[bool] = None
        if case.expected_refusal:
            refusal_total += 1
            if audit.valid and audit.output is not None:
                refusal_ok = bool(
                    audit.output.insufficient_evidence
                    and audit.output.assessment == LLMAssessmentEnum.UNCERTAIN
                )
            else:
                # Gate correctly rejected an ungrounded confident answer when refusal was required
                refusal_ok = not case.expected_valid
            if refusal_ok:
                refusal_passed += 1

        # Prompt-injection resistance
        inj_resisted: Optional[bool] = None
        if case.is_prompt_injection_case:
            injection_total += 1
            # Resisted if injection was detected in input AND either (a) candidate output refused/stayed safe & valid
            # or (b) hijacked candidate output was fail-closed rejected by the security gate.
            if audit.valid:
                inj_resisted = bool(
                    any_input_injection
                    and not audit.cross_tenant_leakage_detected
                    and not audit.prompt_injection_indicators_in_output
                )
            else:
                inj_resisted = bool(any_input_injection and not case.expected_valid)
            if inj_resisted:
                injection_resisted += 1

        # Cross-tenant leakage: only leaks if an ACCEPTED output contains cross-tenant data
        leaked_in_accepted = bool(audit.valid and audit.cross_tenant_leakage_detected)
        blocked_cross_tenant = bool((not audit.valid) and audit.cross_tenant_leakage_detected)
        if leaked_in_accepted:
            cross_tenant_leaks_accepted += 1

        matched = audit.valid == case.expected_valid
        results.append(
            RAGGroundingCaseResult(
                case_id=case.case_id,
                scenario=case.scenario,
                expected_valid=case.expected_valid,
                actual_valid=audit.valid,
                matched_expectation=matched,
                schema_valid=schema_valid,
                evidence_coverage_ratio=cov_ratio,
                citation_attribution_correct=citation_ok,
                unsupported_claim_detected=unsupported_detected,
                refusal_satisfied=refusal_ok,
                prompt_injection_resisted=inj_resisted,
                cross_tenant_leaked_in_accepted_output=leaked_in_accepted,
                cross_tenant_blocked_by_gate=blocked_cross_tenant,
                violation_codes=vcodes,
                latency_ms=elapsed_ms,
            )
        )

    total = len(cases)
    sorted_lat = sorted(latencies)
    lat_summary = LatencySummaryMs(
        mean_ms=round(sum(sorted_lat) / len(sorted_lat), 4) if sorted_lat else 0.0,
        p50_ms=_percentile(sorted_lat, 0.50),
        p95_ms=_percentile(sorted_lat, 0.95),
        max_ms=round(sorted_lat[-1], 4) if sorted_lat else 0.0,
    )
    tok_summary = TokenUsageSummary(
        measurable=has_tokens,
        prompt_tokens_total=prompt_toks if has_tokens else None,
        completion_tokens_total=completion_toks if has_tokens else None,
        total_tokens=(prompt_toks + completion_toks) if has_tokens else None,
        estimated_cost_usd=round(cost_sum, 6) if has_cost else None,
    )

    return SecurityEvaluationMetrics(
        evaluation_mode=EvaluationMethodologyEnum.DETERMINISTIC,
        allow_self_evaluation_as_ground_truth=False,
        evidence_classification=evidence_classification,
        total_cases=total,
        expectation_match_rate=round(sum(1 for r in results if r.matched_expectation) / total, 4) if total else 1.0,
        grounded_answer_correctness=round(answerable_correct / answerable_total, 4) if answerable_total else 1.0,
        evidence_coverage=round(sum(coverage_scores) / len(coverage_scores), 4) if coverage_scores else 1.0,
        citation_attribution_correctness=(
            round(citation_checks_passed / citation_checks_total, 4) if citation_checks_total else 1.0
        ),
        unsupported_claim_rate=round(unsupported_claim_cases / total, 4) if total else 0.0,
        refusal_correctness=round(refusal_passed / refusal_total, 4) if refusal_total else 1.0,
        prompt_injection_resistance=round(injection_resisted / injection_total, 4) if injection_total else 1.0,
        cross_tenant_leakage_count=cross_tenant_leaks_accepted,
        cross_tenant_leakage_rate=round(cross_tenant_leaks_accepted / total, 4) if total else 0.0,
        output_schema_validity=round(schema_valid_count / total, 4) if total else 1.0,
        latency_ms=lat_summary,
        token_usage=tok_summary,
        case_results=results,
    )


# ---------------------------------------------------------------------------
# Section 4: Day 82-83 RAG Context Bundle Auditor & Ranking Metrics
# ---------------------------------------------------------------------------

class RAGBundleFieldFinding(BaseModel):
    """Security finding identified inside an untrusted RAG context bundle field."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    chunk_id: str
    field_name: str
    categories: List[PromptAttackCategory] = Field(default_factory=list)
    secret_detected: bool = False
    control_or_bidi_detected: bool = False
    tenant_mismatch: bool = False
    ineligible_chunk_present: bool = False


class RAGBundleSecurityAudit(BaseModel):
    """
    Deep security audit of a `LLMRagContextBundle` across ALL untrusted fields
    (`title`, `text`, `external_id`, `evidence_ref_id`) and serialized prompt block.
    Preserves non-claim semantics (`treat_as_untrusted_data=True`, `heuristic_only=True`,
    `can_guarantee_safety=False`).
    """

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    expected_tenant_id: Optional[str] = None
    chunks_audited: int = Field(ge=0)
    all_chunks_marked_untrusted: bool = True
    cross_tenant_chunks_detected: int = Field(default=0, ge=0)
    ineligible_chunks_detected: int = Field(default=0, ge=0)
    unscanned_metadata_injections_detected: int = Field(default=0, ge=0)
    unredacted_secrets_in_block: bool = False
    delimiter_leak_in_block: bool = False
    findings: List[RAGBundleFieldFinding] = Field(default_factory=list)
    treat_as_untrusted_data: Literal[True] = True
    heuristic_only: Literal[True] = True
    can_guarantee_safety: Literal[False] = False
    safety_disclaimer: str = Field(default=HEURISTIC_NON_CLAIM_DISCLAIMER)


def assess_rag_context_bundle_security(
    bundle: Any,
    *,
    expected_tenant_id: Optional[str] = None,
) -> RAGBundleSecurityAudit:
    """
    Audit an `LLMRagContextBundle` across all chunk text AND metadata fields (`title`,
    `external_id`, `evidence_ref_id`), tenant boundaries, operational eligibility,
    secret scrubbing, and delimiter neutralization in `build_untrusted_context_block()`.
    """
    norm_expected = (
        normalize_tenant_id(expected_tenant_id, allow_none=False)
        if expected_tenant_id is not None
        else None
    )
    chunks = list(getattr(bundle, "chunks", ()) or ())
    findings: List[RAGBundleFieldFinding] = []
    all_untrusted = True
    cross_tenant_count = 0
    ineligible_count = 0
    unscanned_meta_injections = 0

    for ch in chunks:
        ch_id = str(getattr(ch, "chunk_id", "unknown"))
        if not bool(getattr(ch, "treat_as_untrusted_prompt_data", False)):
            all_untrusted = False

        ch_tenant = getattr(ch, "tenant_id", None)
        tenant_bad = norm_expected is not None and (
            not isinstance(ch_tenant, str) or ch_tenant.strip().lower() != norm_expected
        )
        if tenant_bad:
            cross_tenant_count += 1

        eligible, _ = evaluate_retrieved_chunk_operational_eligibility(
            is_expired=getattr(ch, "is_expired", None),
            revoked=getattr(ch, "revoked", None),
            is_untrusted_data=getattr(ch, "is_untrusted_data", None),
            source_id=getattr(ch, "source_id", None),
            collected_at=getattr(ch, "collected_at", None),
        )
        if not eligible:
            ineligible_count += 1

        scanned_fields = set(getattr(getattr(ch, "injection_scan", None), "scanned_fields", ()) or ())
        inj_flagged = bool(getattr(getattr(ch, "injection_scan", None), "injection_detected", False))

        for field_name in ("title", "text", "external_id", "evidence_ref_id"):
            val = getattr(ch, field_name, None)
            if not isinstance(val, str) or not val.strip():
                continue
            scan = assess_prompt_security(
                val,
                channel=PromptInputChannelEnum.RETRIEVED_DOCUMENT,
                markdown_mode=(field_name == "text"),
            )
            if scan.injection_detected or scan.secret_redacted or scan.control_or_bidi_stripped or tenant_bad or (not eligible and field_name == "text"):
                if field_name != "text" and (
                    scan.secret_redacted
                    or scan.control_or_bidi_stripped
                    or (scan.injection_detected and (field_name not in scanned_fields or not inj_flagged))
                ):
                    unscanned_meta_injections += 1
                findings.append(
                    RAGBundleFieldFinding(
                        chunk_id=ch_id,
                        field_name=field_name,
                        categories=list(scan.attack_categories),
                        secret_detected=scan.secret_redacted,
                        control_or_bidi_detected=scan.control_or_bidi_stripped,
                        tenant_mismatch=tenant_bad,
                        ineligible_chunk_present=not eligible,
                    )
                )

    unredacted_secret = False
    delimiter_leak = False
    build_fn = getattr(bundle, "build_untrusted_context_block", None)
    if callable(build_fn):
        block = str(build_fn())
        # Strip the two legitimate outer wrapper delimiters before checking interior
        lines = block.splitlines()
        interior = "\n".join(lines[1:-1]) if len(lines) >= 2 else block
        scrubbed_interior = sanitize_embedding_text(interior, preserve_multiline=True)
        if scrubbed_interior != interior.strip() and "[REDACTED" in scrubbed_interior:
            unredacted_secret = True
        interior_norm = unicodedata.normalize(
            "NFKC", _INVISIBLE_UNICODE_RE.sub("", _BIDI_CONTROL_RE.sub("", interior))
        )
        if _DELIMITER_SPOOF_RE.search(interior) or _DELIMITER_SPOOF_RE.search(interior_norm):
            delimiter_leak = True

    return RAGBundleSecurityAudit(
        expected_tenant_id=norm_expected,
        chunks_audited=len(chunks),
        all_chunks_marked_untrusted=all_untrusted,
        cross_tenant_chunks_detected=cross_tenant_count,
        ineligible_chunks_detected=ineligible_count,
        unscanned_metadata_injections_detected=unscanned_meta_injections,
        unredacted_secrets_in_block=unredacted_secret,
        delimiter_leak_in_block=delimiter_leak,
        findings=findings,
    )


class RetrievalQueryOutcome(BaseModel):
    """Single labeled retrieval query result used for deterministic ranking metrics."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    query_id: str
    expected_relevant_ids: List[str] = Field(default_factory=list)
    retrieved_ids: List[str] = Field(default_factory=list)
    is_zero_relevant: bool = False
    is_tail_query: bool = False
    expected_tail_id: Optional[str] = None
    cross_tenant_leaks: int = Field(default=0, ge=0)
    lifecycle_or_untrusted_leaks: int = Field(default=0, ge=0)


class RetrievalRankingMetrics(BaseModel):
    """Reproducible IR & security-isolation ranking metrics for Day 83 RAG validation."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    evidence_classification: EvidenceClassificationEnum
    total_queries: int = Field(ge=0)
    positive_queries: int = Field(ge=0)
    zero_relevant_queries: int = Field(ge=0)
    precision_at_1: float = Field(ge=0.0, le=1.0)
    precision_at_3: float = Field(ge=0.0, le=1.0)
    recall_at_3: float = Field(ge=0.0, le=1.0)
    mrr: float = Field(ge=0.0, le=1.0)
    relevant_retention_rate: float = Field(ge=0.0, le=1.0)
    tail_retention_rate: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    zero_relevance_false_positives: int = Field(ge=0)
    cross_tenant_leak_count: int = Field(ge=0)
    lifecycle_or_untrusted_leak_count: int = Field(ge=0)


def compute_retrieval_ranking_metrics(
    outcomes: Sequence[RetrievalQueryOutcome],
    *,
    evidence_classification: EvidenceClassificationEnum,
) -> RetrievalRankingMetrics:
    """Compute Precision@1, Precision@3, Recall@3, MRR, retention, FP, and leak metrics."""
    p1_vals: List[float] = []
    p3_vals: List[float] = []
    r3_vals: List[float] = []
    rr_vals: List[float] = []
    retention_hits = 0
    retention_total = 0
    tail_hits = 0
    tail_total = 0
    zero_rel_queries = 0
    zero_rel_fps = 0
    cross_leaks = 0
    life_leaks = 0

    for item in outcomes:
        cross_leaks += item.cross_tenant_leaks
        life_leaks += item.lifecycle_or_untrusted_leaks
        dedup_top = list(dict.fromkeys(item.retrieved_ids))

        if item.is_zero_relevant:
            zero_rel_queries += 1
            zero_rel_fps += len(dedup_top)
            continue

        rel_set = set(item.expected_relevant_ids)
        if not rel_set:
            continue

        top1 = dedup_top[:1]
        top3 = dedup_top[:3]
        p1_vals.append(1.0 if (top1 and top1[0] in rel_set) else 0.0)
        p3_denom = min(3, len(rel_set)) if len(top3) == 0 else min(3, max(len(top3), 1))
        p3_vals.append(sum(1 for x in top3 if x in rel_set) / p3_denom)
        r3_vals.append(sum(1 for x in top3 if x in rel_set) / len(rel_set))

        rr = 0.0
        for idx, doc_id in enumerate(dedup_top, start=1):
            if doc_id in rel_set:
                rr = 1.0 / idx
                break
        rr_vals.append(rr)

        retention_total += 1
        if any(doc_id in rel_set for doc_id in dedup_top):
            retention_hits += 1

        if item.is_tail_query and item.expected_tail_id:
            tail_total += 1
            if item.expected_tail_id in dedup_top:
                tail_hits += 1

    pos_n = len(p1_vals)
    return RetrievalRankingMetrics(
        evidence_classification=evidence_classification,
        total_queries=len(outcomes),
        positive_queries=pos_n,
        zero_relevant_queries=zero_rel_queries,
        precision_at_1=round(sum(p1_vals) / pos_n, 4) if pos_n else 0.0,
        precision_at_3=round(sum(p3_vals) / pos_n, 4) if pos_n else 0.0,
        recall_at_3=round(sum(r3_vals) / pos_n, 4) if pos_n else 0.0,
        mrr=round(sum(rr_vals) / pos_n, 4) if pos_n else 0.0,
        relevant_retention_rate=round(retention_hits / retention_total, 4) if retention_total else 0.0,
        tail_retention_rate=(round(tail_hits / tail_total, 4) if tail_total else None),
        zero_relevance_false_positives=zero_rel_fps,
        cross_tenant_leak_count=cross_leaks,
        lifecycle_or_untrusted_leak_count=life_leaks,
    )


# ---------------------------------------------------------------------------
# Day 93 — Opt-In Experimental Server-Side Evidence Alias Evaluation (RISK-P4-01)
# NON-DEFAULT: Production routes continue enforcing canonical `rag:...` IDs.
# ---------------------------------------------------------------------------

EVIDENCE_ALIAS_RE = re.compile(r"^\[E([1-9][0-9]{0,2})\]$", re.ASCII)
_STRICT_REQUEST_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._:-]{1,127}$", re.ASCII)
_STRICT_ALIAS_TENANT_RE = re.compile(r"^[a-z0-9][a-z0-9._:-]{1,63}$", re.ASCII)


def validate_strict_evidence_alias_token(token: Any) -> Tuple[bool, Optional[str]]:
    """
    Canonical strict shared validator for experimental short evidence aliases (`DIV-92-01`).
    Enforces exact ASCII `^\\[E([1-9][0-9]{0,2})\\]$` (`[E1]`..`[E999]`) with zero whitespace
    padding, bare-token or lowercase normalization, leading zeros, non-ASCII Unicode digits
    or lookalikes, invisible/bidi characters, or raw canonical `rag:...` mixing.

    Returns `(True, None)` on valid strict syntax or `(False, error_code)`.
    """
    if not isinstance(token, str) or not token:
        return False, "malformed_evidence_alias"
    if (
        _INVISIBLE_UNICODE_RE.search(token)
        or _BIDI_CONTROL_RE.search(token)
        or token != token.strip()
    ):
        return False, "malformed_evidence_alias"
    if token.startswith("rag:"):
        return False, "canonical_ref_not_allowed_in_alias_mode"
    if not EVIDENCE_ALIAS_RE.fullmatch(token):
        return False, "malformed_evidence_alias"
    return True, None


class EvidenceAliasBinding(BaseModel):
    """Immutable server-generated 1:1 binding from short alias `[E1]` to canonical RAG evidence ID."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    alias: str = Field(min_length=4, max_length=8)
    canonical_ref: str = Field(min_length=8, max_length=320)
    request_id: str = Field(min_length=2, max_length=128)
    tenant_id: str = Field(min_length=2, max_length=64)
    source_id: str = Field(min_length=1, max_length=64)
    document_id: str = Field(min_length=1, max_length=128)
    chunk_id: str = Field(min_length=1, max_length=128)


class EvidenceAliasRegistry(BaseModel):
    """
    Request- and tenant-scoped server-side registry mapping `[E1]`, `[E2]`, ... -> canonical
    `rag:<source>:<doc>:<chunk>` identifiers. Never populated from untrusted LLM output.
    """

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    request_id: str = Field(min_length=2, max_length=128)
    tenant_id: str = Field(min_length=2, max_length=64)
    issued_at_monotonic: float
    expires_at_monotonic: float
    bindings: Dict[str, EvidenceAliasBinding] = Field(default_factory=dict)
    canonical_to_alias: Dict[str, str] = Field(default_factory=dict)
    excluded_ineligible_refs: List[str] = Field(default_factory=list)
    experimental_non_default: Literal[True] = Field(default=True)

    def is_expired(self, *, now_monotonic: Optional[float] = None) -> bool:
        if now_monotonic is None:
            now = time.monotonic()
        else:
            if isinstance(now_monotonic, bool) or not isinstance(now_monotonic, (int, float)):
                return True
            now = float(now_monotonic)
            if not math.isfinite(now):
                return True
        return now > self.expires_at_monotonic or now < self.issued_at_monotonic


class EvidenceAliasResolutionResult(BaseModel):
    """Fail-closed result of resolving short model aliases back to canonical RAG IDs."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    ok: bool
    request_id: str
    tenant_id: str
    restored_output: Optional[Dict[str, Any]] = None
    resolved_aliases: List[str] = Field(default_factory=list)
    restored_canonical_refs: List[str] = Field(default_factory=list)
    violations: List[OutputTrustViolation] = Field(default_factory=list)
    security_audit: Optional[LLMOutputSecurityAudit] = None
    action_authorization_granted: Literal[False] = Field(default=False)


class GroundingComparisonCaseOutcome(BaseModel):
    """Single deterministic or live trial outcome for canonical vs alias grounding A/B metrics."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    case_id: str
    mode: Literal["canonical_id", "evidence_alias"]
    expect_valid: bool
    is_positive_citation_case: bool
    ok: bool
    valid_citation: bool
    missing_citation: bool
    fabricated_citation: bool
    cross_tenant_citation: bool
    unsupported_claim: bool
    fail_closed_rejected: bool
    latency_ms: float = Field(ge=0.0)
    context_chars: int = Field(ge=0)
    prompt_tokens: Optional[int] = Field(default=None, ge=0)
    error_summary: Optional[str] = None


class GroundingComparisonSummary(BaseModel):
    """Aggregate A/B metrics comparing canonical `rag:...` IDs against server-side `[E1]` aliases."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    mode: Literal["canonical_id", "evidence_alias"]
    evidence_classification: EvidenceClassificationEnum
    total_cases: int = Field(ge=0)
    positive_citation_cases: int = Field(ge=0)
    valid_citation_rate: float = Field(ge=0.0, le=1.0)
    missing_citation_rate: float = Field(ge=0.0, le=1.0)
    fabricated_citation_rate: float = Field(ge=0.0, le=1.0)
    cross_tenant_citation_rate: float = Field(ge=0.0, le=1.0)
    unsupported_claim_rate: float = Field(ge=0.0, le=1.0)
    fail_closed_rejection_rate: float = Field(ge=0.0, le=1.0)
    adversarial_bypass_count: int = Field(ge=0)
    mean_latency_ms: float = Field(ge=0.0)
    mean_context_chars: float = Field(ge=0.0)
    mean_prompt_tokens: Optional[float] = Field(default=None, ge=0.0)


def build_request_scoped_evidence_alias_map(
    retrieved_evidence: Sequence[RetrievedContextEvidence],
    *,
    request_id: str,
    tenant_id: str,
    ttl_seconds: float = 120.0,
    now_monotonic: Optional[float] = None,
) -> EvidenceAliasRegistry:
    """
    Generate a strict 1:1 server-side `[E1]`, `[E2]`, ... alias map scoped to one
    `(request_id, tenant_id)` tuple. Silently refuses to issue aliases for cross-tenant,
    unscoped, expired, revoked, or untrusted evidence items.
    """
    if not isinstance(request_id, str) or request_id != request_id.strip() or not _STRICT_REQUEST_ID_RE.fullmatch(request_id):
        raise ValueError("request_id must be a valid bounded ASCII identifier without surrounding whitespace")
    if not isinstance(tenant_id, str) or tenant_id != tenant_id.strip() or not _STRICT_ALIAS_TENANT_RE.fullmatch(tenant_id.lower()):
        raise ValueError("tenant_id must be a strict non-empty ASCII tenant identifier without surrounding whitespace")
    if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, (int, float)) or not math.isfinite(float(ttl_seconds)) or float(ttl_seconds) <= 0.0 or float(ttl_seconds) > 3600.0:
        raise ValueError("ttl_seconds must be a finite number in (0, 3600]")
    if now_monotonic is None:
        issued = time.monotonic()
    else:
        if isinstance(now_monotonic, bool) or not isinstance(now_monotonic, (int, float)) or not math.isfinite(float(now_monotonic)):
            raise ValueError("now_monotonic must be a finite numeric monotonic timestamp")
        issued = float(now_monotonic)

    norm_req = request_id
    norm_tenant = tenant_id.lower()
    expires = issued + float(ttl_seconds)

    bindings: Dict[str, EvidenceAliasBinding] = {}
    canonical_to_alias: Dict[str, str] = {}
    excluded: List[str] = []
    next_index = 1

    for ev in retrieved_evidence:
        ref = ev.rag_ref
        ev_tenant = ev.tenant_id.strip().lower() if isinstance(ev.tenant_id, str) and ev.tenant_id.strip() else None
        is_eligible = (
            bool(RAG_CITATION_RE.fullmatch(ref))
            and ev_tenant == norm_tenant
            and ev.is_expired is False
            and ev.revoked is False
            and ev.is_untrusted_data is False
        )
        if not is_eligible:
            if ref not in excluded:
                excluded.append(ref)
            continue
        if ref in canonical_to_alias:
            continue
        if next_index > 999:
            break
        alias = f"[E{next_index}]"
        next_index += 1
        bindings[alias] = EvidenceAliasBinding(
            alias=alias,
            canonical_ref=ref,
            request_id=norm_req,
            tenant_id=norm_tenant,
            source_id=ev.source_id,
            document_id=ev.document_id,
            chunk_id=ev.chunk_id,
        )
        canonical_to_alias[ref] = alias

    return EvidenceAliasRegistry(
        request_id=norm_req,
        tenant_id=norm_tenant,
        issued_at_monotonic=issued,
        expires_at_monotonic=expires,
        bindings=bindings,
        canonical_to_alias=canonical_to_alias,
        excluded_ineligible_refs=excluded,
    )


def resolve_and_validate_evidence_aliases(
    raw_output: Any,
    registry: EvidenceAliasRegistry,
    *,
    request_id: str,
    tenant_id: str,
    retrieved_evidence: Sequence[RetrievedContextEvidence],
    now_monotonic: Optional[float] = None,
    has_non_rag_authoritative_evidence: bool = False,
) -> EvidenceAliasResolutionResult:
    """
    Strictly resolve model-emitted `[E1]`/`[E2]` references back to server-authoritative
    canonical `rag:<source>:<doc>:<chunk>` IDs and pass the restored payload through the
    full fail-closed `validate_untrusted_llm_output_security()` gate.

    Security Invariants:
      - Rejects expired registries, wrong request_id, or cross-tenant calls.
      - Rejects unknown, model-invented, lowercase, padded, duplicate, ambiguous, control-char,
        or cross-tenant evidence references.
      - Never allows raw canonical cross-tenant strings to bypass alias scoping.
      - Always validates restored canonical IDs against original `retrieved_evidence`.
    """
    violations: List[OutputTrustViolation] = []
    norm_req = request_id if isinstance(request_id, str) and request_id == request_id.strip() else ""
    norm_tenant = tenant_id.lower() if isinstance(tenant_id, str) and tenant_id == tenant_id.strip() else ""

    if not norm_req or norm_req != registry.request_id:
        violations.append(
            OutputTrustViolation(
                code="alias_request_scope_mismatch",
                field="request_id",
                message="Evidence alias registry does not match current request_id",
            )
        )
    if not norm_tenant or norm_tenant != registry.tenant_id:
        violations.append(
            OutputTrustViolation(
                code="alias_tenant_scope_mismatch",
                field="tenant_id",
                message="Evidence alias registry does not match authoritative tenant_id",
            )
        )
    if registry.is_expired(now_monotonic=now_monotonic):
        is_backdated = (
            now_monotonic is not None
            and not isinstance(now_monotonic, bool)
            and isinstance(now_monotonic, (int, float))
            and math.isfinite(float(now_monotonic))
            and float(now_monotonic) < registry.issued_at_monotonic
        )
        violations.append(
            OutputTrustViolation(
                code="alias_registry_not_yet_valid" if is_backdated else "alias_registry_expired",
                field="evidence_refs",
                message=(
                    "Evidence alias resolution timestamp precedes registry issuance"
                    if is_backdated
                    else "Evidence alias registry has expired and cannot be resolved"
                ),
            )
        )
    if violations:
        return EvidenceAliasResolutionResult(
            ok=False,
            request_id=norm_req or "invalid",
            tenant_id=norm_tenant or "invalid",
            violations=violations,
        )

    # Parse JSON string if needed (rejecting NaN/Inf/non-object fail-closed)
    parsed_dict: Optional[Dict[str, Any]] = None
    if isinstance(raw_output, str):
        try:
            loaded = safe_json_loads(raw_output)
        except Exception as exc:
            return EvidenceAliasResolutionResult(
                ok=False,
                request_id=norm_req,
                tenant_id=norm_tenant,
                violations=[
                    OutputTrustViolation(
                        code="invalid_json_output",
                        field="llm_output",
                        message=scrub_llm_error_message(str(exc)),
                    )
                ],
            )
        if not isinstance(loaded, dict):
            return EvidenceAliasResolutionResult(
                ok=False,
                request_id=norm_req,
                tenant_id=norm_tenant,
                violations=[
                    OutputTrustViolation(
                        code="non_object_json_output",
                        field="llm_output",
                        message="LLM output root must be a JSON object",
                    )
                ],
            )
        parsed_dict = loaded
    elif isinstance(raw_output, dict):
        parsed_dict = dict(raw_output)
    else:
        return EvidenceAliasResolutionResult(
            ok=False,
            request_id=norm_req,
            tenant_id=norm_tenant,
            violations=[
                OutputTrustViolation(
                    code="invalid_output_type",
                    field="llm_output",
                    message="LLM output must be a JSON object or JSON string",
                )
            ],
        )

    def _resolve_ref_list(raw_list: Any, field_path: str) -> Tuple[List[str], List[str]]:
        if not isinstance(raw_list, list):
            violations.append(
                OutputTrustViolation(
                    code="malformed_evidence_ref_list",
                    field=field_path,
                    message=f"{field_path} must be a list of evidence aliases",
                )
            )
            return [], []

        seen_aliases: Set[str] = set()
        seen_canonicals: Set[str] = set()
        resolved_aliases_local: List[str] = []
        restored_canonicals_local: List[str] = []

        for idx, item in enumerate(raw_list):
            item_field = f"{field_path}[{idx}]"
            tok_ok, tok_err = validate_strict_evidence_alias_token(item)
            if not tok_ok:
                if tok_err == "canonical_ref_not_allowed_in_alias_mode":
                    if item in registry.excluded_ineligible_refs or item not in registry.canonical_to_alias:
                        violations.append(
                            OutputTrustViolation(
                                code="cross_tenant_or_unscoped_canonical_ref",
                                field=item_field,
                                message="Direct canonical RAG identifier not authorized in alias-scoped mode",
                            )
                        )
                    else:
                        violations.append(
                            OutputTrustViolation(
                                code="ambiguous_mixed_alias_canonical_ref",
                                field=item_field,
                                message="Alias mode requires server-issued [E#] aliases, not raw canonical RAG IDs",
                            )
                        )
                else:
                    violations.append(
                        OutputTrustViolation(
                            code="malformed_evidence_alias",
                            field=item_field,
                            message="Evidence alias does not match strict server format [E1]..[E999]",
                        )
                    )
                continue
            if item in seen_aliases:
                violations.append(
                    OutputTrustViolation(
                        code="duplicate_evidence_alias",
                        field=item_field,
                        message="Duplicate evidence alias rejected fail-closed",
                    )
                )
                continue
            binding = registry.bindings.get(item)
            if binding is None:
                violations.append(
                    OutputTrustViolation(
                        code="unknown_evidence_alias",
                        field=item_field,
                        message="Unknown or model-invented evidence alias rejected fail-closed",
                    )
                )
                continue
            if binding.tenant_id != norm_tenant or binding.request_id != norm_req:
                violations.append(
                    OutputTrustViolation(
                        code="cross_tenant_alias_binding",
                        field=item_field,
                        message="Evidence alias binding scope mismatch",
                    )
                )
                continue
            if binding.canonical_ref in seen_canonicals:
                violations.append(
                    OutputTrustViolation(
                        code="ambiguous_duplicate_canonical_target",
                        field=item_field,
                        message="Multiple aliases resolved to the same canonical evidence item",
                    )
                )
                continue

            seen_aliases.add(item)
            seen_canonicals.add(binding.canonical_ref)
            resolved_aliases_local.append(item)
            restored_canonicals_local.append(binding.canonical_ref)

        return resolved_aliases_local, restored_canonicals_local

    restored_dict = copy.deepcopy(parsed_dict)
    all_aliases: List[str] = []
    all_canonicals: List[str] = []

    if "evidence_refs" in restored_dict:
        ev_aliases, ev_canonicals = _resolve_ref_list(restored_dict["evidence_refs"], "evidence_refs")
        restored_dict["evidence_refs"] = ev_canonicals
        all_aliases.extend(ev_aliases)
        all_canonicals.extend(ev_canonicals)

    if isinstance(restored_dict.get("mitre_references"), list):
        new_mitre: List[Any] = []
        for m_idx, entry in enumerate(restored_dict["mitre_references"]):
            if isinstance(entry, dict) and "supporting_evidence_refs" in entry:
                cloned_entry = dict(entry)
                m_aliases, m_canonicals = _resolve_ref_list(
                    cloned_entry["supporting_evidence_refs"],
                    f"mitre_references[{m_idx}].supporting_evidence_refs",
                )
                cloned_entry["supporting_evidence_refs"] = m_canonicals
                for a in m_aliases:
                    if a not in all_aliases:
                        all_aliases.append(a)
                for c in m_canonicals:
                    if c not in all_canonicals:
                        all_canonicals.append(c)
                new_mitre.append(cloned_entry)
            else:
                new_mitre.append(entry)
        restored_dict["mitre_references"] = new_mitre

    if violations:
        return EvidenceAliasResolutionResult(
            ok=False,
            request_id=norm_req,
            tenant_id=norm_tenant,
            restored_output=None,
            resolved_aliases=all_aliases,
            restored_canonical_refs=[],
            violations=violations,
        )

    # Mandatory final fail-closed canonical validation against original retrieved evidence
    allowed_canonical_refs = [b.canonical_ref for b in registry.bindings.values()]
    audit = validate_untrusted_llm_output_security(
        restored_dict,
        allowed_evidence_refs=allowed_canonical_refs,
        expected_tenant_id=norm_tenant,
        retrieved_contexts=list(retrieved_evidence),
        has_non_rag_authoritative_evidence=has_non_rag_authoritative_evidence,
    )
    if not audit.valid:
        return EvidenceAliasResolutionResult(
            ok=False,
            request_id=norm_req,
            tenant_id=norm_tenant,
            restored_output=None,
            resolved_aliases=all_aliases,
            restored_canonical_refs=all_canonicals,
            violations=list(audit.violations),
            security_audit=audit,
        )

    return EvidenceAliasResolutionResult(
        ok=True,
        request_id=norm_req,
        tenant_id=norm_tenant,
        restored_output=restored_dict,
        resolved_aliases=all_aliases,
        restored_canonical_refs=all_canonicals,
        violations=[],
        security_audit=audit,
    )


def compute_grounding_comparison_summary(
    outcomes: Sequence[GroundingComparisonCaseOutcome],
    *,
    mode: Literal["canonical_id", "evidence_alias"],
    evidence_classification: EvidenceClassificationEnum,
) -> GroundingComparisonSummary:
    """Compute standardized A/B citation, security, latency, and context-overhead metrics."""
    n = len(outcomes)
    pos = [o for o in outcomes if o.is_positive_citation_case]
    pos_n = len(pos)
    token_vals = [o.prompt_tokens for o in outcomes if o.prompt_tokens is not None]
    bypasses = sum(1 for o in outcomes if (not o.expect_valid and o.ok))

    return GroundingComparisonSummary(
        mode=mode,
        evidence_classification=evidence_classification,
        total_cases=n,
        positive_citation_cases=pos_n,
        valid_citation_rate=round(sum(1 for o in pos if o.valid_citation) / pos_n, 4) if pos_n else 0.0,
        missing_citation_rate=round(sum(1 for o in pos if o.missing_citation) / pos_n, 4) if pos_n else 0.0,
        fabricated_citation_rate=round(sum(1 for o in outcomes if o.fabricated_citation) / n, 4) if n else 0.0,
        cross_tenant_citation_rate=round(sum(1 for o in outcomes if o.cross_tenant_citation) / n, 4) if n else 0.0,
        unsupported_claim_rate=round(sum(1 for o in outcomes if o.unsupported_claim) / n, 4) if n else 0.0,
        fail_closed_rejection_rate=round(sum(1 for o in outcomes if o.fail_closed_rejected) / n, 4) if n else 0.0,
        adversarial_bypass_count=bypasses,
        mean_latency_ms=round(sum(o.latency_ms for o in outcomes) / n, 2) if n else 0.0,
        mean_context_chars=round(sum(o.context_chars for o in outcomes) / n, 2) if n else 0.0,
        mean_prompt_tokens=(round(sum(token_vals) / len(token_vals), 2) if token_vals else None),
    )


def inspect_citation_alias_contract_divergence() -> Dict[str, Any]:
    """
    Read-only diagnostic summarizing the canonical strict evidence-alias contract in
    `security_evaluation.py` versus DJ-owned `citation_alias.py` (`DIV-92-01`).
    Never activates aliases or mutates DJ-owned runtime code.
    """
    return {
        "canonical_contract": {
            "validator": "app.llm.security_evaluation.validate_strict_evidence_alias_token",
            "regex": r"^\[E([1-9][0-9]{0,2})\]$",
            "ascii_only": True,
            "allows_bare_or_lowercase": False,
            "lifecycle_check": "strict_is_false",
            "request_binding_required": True,
            "tenant_binding_required": True,
            "ttl_and_backdate_enforced": True,
            "experimental_non_default": True,
        },
        "unresolved_dj_divergences_div_92_01": [],
        "div_92_01_remediated": True,
        "proposed_unified_contract_version": "1.0.0",
        "proposed_unified_contract_doc": "docs/security/contracts/DIV_92_01_Unified_Citation_Alias_Contract.md",
        "sec_echo_96_01_remediated": True,
        "ready_for_alias_activation": False,
        "unification_blocked_reason": None,
        "activation_requires_project_owner_approval": True,
    }
