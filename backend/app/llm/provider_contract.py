"""
AutoSOC - Provider-Neutral LLM Interface & Safety Helpers (Day 12)

Defines `LLMProviderProtocol` (runtime-checkable PEP 544 abstraction) and
sanitization helpers to guarantee no credentials, internal traces, or raw
security payloads ever leak through LLM error or status outputs.
"""

import math
import re
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Protocol, Sequence, Tuple, runtime_checkable

from app.llm.schemas import (
    LLMGenerationRequest,
    LLMGenerationResponse,
    LLMProviderCapabilities,
    LLMProviderStatusResponse,
)

FORBIDDEN_LLM_PAYLOAD_KEYS: FrozenSet[str] = frozenset(
    {
        "raw_event",
        "raw_payload",
        "raw_envelope",
        "api_key",
        "apikey",
        "secret",
        "secret_key",
        "token",
        "access_token",
        "refresh_token",
        "authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "password",
        "credentials",
        "private_key",
    }
)

_SENSITIVE_HEADER_NAMES: FrozenSet[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "x-api-key",
        "x-auth-token",
        "cookie",
        "set-cookie",
    }
)

# SEC-ECHO-111-02: match full `Authorization: Bearer/Basic/Token/Digest <cred>` before generic `key: value`
_SECRET_PATTERN_RE = re.compile(
    r"(?i)("
    r"(?:proxy-)?authorization\s*[:=]\s*(?:bearer|basic|token|digest)\s+\S+"
    r"|bearer\s+\S+"
    r"|(?:api[_-]?key|x-api-key|token|secret|password|authorization|cookie)\s*[:=]\s*[^\s,;]+"
    r")"
)
_FALLBACK_TOKEN_PREFIX_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:"
    r"sk-[A-Za-z0-9_-]{8,}|"
    r"gh[pous]_[A-Za-z0-9]{8,}|"
    r"github_pat_[A-Za-z0-9_]{8,}|"
    r"glpat-[A-Za-z0-9_-]{8,}|"
    r"npm_[A-Za-z0-9]{8,}|"
    r"A[KS]IA[0-9A-Z]{16}|"
    r"xox[baprs]-[A-Za-z0-9-]{8,}|"
    r"AIza[0-9A-Za-z_-]{12,}|"
    r"eyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}"
    r")"
)
_URL_CREDENTIALS_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^/@:\s]+:[^/@\s]+)@")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_BIDI_ZERO_WIDTH_RE = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\u00ad\ufe00-\ufe0f\U000e0001-\U000e007f\U000e0100-\U000e01ef]"
)


def redact_http_headers(headers: Optional[Mapping[str, Any]]) -> Dict[str, str]:
    """Return a header copy with authorization, cookie, and API-key headers redacted."""
    if not headers:
        return {}
    redacted: Dict[str, str] = {}
    for raw_key, raw_val in headers.items():
        key_str = _BIDI_ZERO_WIDTH_RE.sub("", _CONTROL_CHAR_RE.sub(" ", str(raw_key))).strip()[:64]
        if not key_str:
            continue
        if key_str.lower() in _SENSITIVE_HEADER_NAMES or "secret" in key_str.lower() or "token" in key_str.lower():
            redacted[key_str] = "[REDACTED]"
        else:
            redacted[key_str] = scrub_llm_error_message(str(raw_val))
    return redacted


def scrub_llm_error_message(raw_message: Optional[str], secrets: Sequence[str] = ()) -> str:
    """
    Strip URLs credentials, bearer tokens, JWTs, PEM blocks, URL-encoded/base64 secrets,
    env secret values, stack-trace newlines, and control chars from error summaries.
    Bounded to 256 characters.
    """
    if not raw_message or not isinstance(raw_message, str):
        return "LLM provider error"
    # Strip invisible/Bidi/variation-selector/tag chars BEFORE secret redaction so split
    # tokens like "s\u200bk-..." cannot bypass redaction and reassemble afterward.
    text = _BIDI_ZERO_WIDTH_RE.sub("", raw_message)
    for sec in secrets:
        if sec and len(sec) >= 4:
            norm_sec = _BIDI_ZERO_WIDTH_RE.sub("", sec)
            if norm_sec:
                text = text.replace(norm_sec, "[REDACTED]")
    text = _URL_CREDENTIALS_RE.sub(r"\1[REDACTED]@", text)
    text = _SECRET_PATTERN_RE.sub("[REDACTED]", text)
    text = _FALLBACK_TOKEN_PREFIX_RE.sub("[REDACTED]", text)
    try:
        from app.core.threat_sanitization import _EMBED_PEM_UNCLOSED_RE

        text = _EMBED_PEM_UNCLOSED_RE.sub("[REDACTED PRIVATE KEY]", text)
    except Exception:
        pass
    # Collapse newlines BEFORE single-line sanitization so multi-line tracebacks never escape
    first_line = text.splitlines()[0] if text.splitlines() else text
    try:
        from app.core.threat_sanitization import sanitize_embedding_text

        first_line = sanitize_embedding_text(first_line, preserve_multiline=False)
        first_line = re.sub(
            r"([=:])([A-Za-z0-9+/]{16,}={0,2}|[A-Za-z0-9_-]{16,}={0,2})(?![A-Za-z0-9+/=_-])",
            lambda m: f"{m.group(1)}{sanitize_embedding_text(m.group(2), preserve_multiline=False)}",
            first_line,
        )
    except Exception:
        pass
    cleaned = _BIDI_ZERO_WIDTH_RE.sub("", _CONTROL_CHAR_RE.sub(" ", first_line)).strip()
    cleaned = _FALLBACK_TOKEN_PREFIX_RE.sub("[REDACTED]", cleaned)
    if not cleaned:
        return "LLM provider error"
    return cleaned[:256]


def contains_non_finite_number(obj: Any, *, max_depth: int = 32) -> bool:
    """Iteratively detect nested NaN or Infinity floats inside parsed Python containers."""
    stack: List[Tuple[Any, int]] = [(obj, 0)]
    while stack:
        current, depth = stack.pop()
        if isinstance(current, float) and not math.isfinite(current):
            return True
        if depth > max_depth + 4:
            continue
        if isinstance(current, dict):
            for v in current.values():
                stack.append((v, depth + 1))
        elif isinstance(current, (list, tuple, set, frozenset)):
            for item in current:
                stack.append((item, depth + 1))
    return False


@runtime_checkable
class LLMProviderProtocol(Protocol):
    """
    Provider-neutral async interface implemented by local (Ollama / fixture) or
    future vetted LLM adapters without coupling services to vendor SDKs.
    """

    @property
    def provider_id(self) -> str:
        """Stable lowercase provider identifier (e.g. 'ollama', 'fixture')."""
        ...

    @property
    def model_name(self) -> str:
        """Configured model identifier (empty string if unconfigured)."""
        ...

    @property
    def capabilities(self) -> LLMProviderCapabilities:
        """Static capability metadata supported by this adapter."""
        ...

    def is_configured(self) -> bool:
        """Return True when required runtime settings (endpoint/model) are valid."""
        ...

    async def check_readiness(
        self, *, timeout_seconds: Optional[float] = None
    ) -> LLMProviderStatusResponse:
        """Inspect adapter readiness safely without exposing prompts or secrets."""
        ...

    async def generate(self, request: LLMGenerationRequest) -> LLMGenerationResponse:
        """Execute a bounded generation request and return a normalized response."""
        ...
