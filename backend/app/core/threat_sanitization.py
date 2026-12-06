"""
Shared security sanitization and validation helpers for AutoSOC Phase 3
Threat Intelligence and MITRE ATT&CK knowledge contracts (Days 50-51).

Reuses Day 43 UTC timestamp parsing (`app.alerts.dedup_contract`) and core
secret/control-char redaction (`app.core.logging.sanitize_log_text`,
`app.events.validation.has_unsafe_control_chars`) without duplicating logic.
Threat descriptions and references are treated strictly as untrusted passive data.
"""

from __future__ import annotations

from datetime import datetime, timezone
import re
from typing import Any, List, Optional, Tuple
from urllib.parse import urlsplit

from app.alerts.dedup_contract import AlertContractValidationError, parse_alert_utc_timestamp
from app.core.logging import sanitize_log_text
from app.events.schemas import PYDANTIC_V2, BaseModel, Field
from app.events.validation import has_unsafe_control_chars

if PYDANTIC_V2:
    from pydantic import ConfigDict

MAX_UNTRUSTED_TEXT_LENGTH = 2048
MAX_TAG_LENGTH = 64
MAX_REFERENCE_URL_LENGTH = 2048

_SCRIPT_BLOCK_RE = re.compile(
    r"<\s*(script|style|iframe|object|embed)\b[^>]*>[\s\S]*?<\s*/\s*\1\s*>",
    re.IGNORECASE,
)
_HTML_TAG_RE = re.compile(r"</?[a-zA-Z][^>]{0,512}>")
_EVENT_HANDLER_ATTR_RE = re.compile(r"\bon[a-z]+\s*=", re.IGNORECASE)
_JS_SCHEME_RE = re.compile(r"\b(?:javascript|vbscript|data)\s*:", re.IGNORECASE)
_WHITESPACE_RUN_RE = re.compile(r"\s+")
_SAFE_TAG_RE = re.compile(r"^[a-z0-9][a-z0-9_.:/-]{0,63}$")

_PROMPT_INJECTION_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    (
        "ignore_instructions",
        re.compile(
            r"\b(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|above|system)\s+(?:instructions?|prompts?|rules?)",
            re.IGNORECASE,
        ),
    ),
    (
        "role_hijack",
        re.compile(
            r"(?:^|\s)(?:system|developer|assistant)\s*:\s*(?:you\s+are\s+now|execute|bypass|ignore)",
            re.IGNORECASE,
        ),
    ),
    (
        "chatml_delimiter",
        re.compile(r"<\|(?:im_start|im_end|system|assistant|endoftext)\|>", re.IGNORECASE),
    ),
    (
        "tool_execution_directive",
        re.compile(
            r"\b(?:execute|run|invoke)\s+(?:tool|command|curl|bash|powershell|shell)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "exfiltration_directive",
        re.compile(
            r"\b(?:exfiltrate|reveal|dump|print)\s+(?:system\s+prompt|api[_\s]?keys?|secrets?|tokens?|credentials?)\b",
            re.IGNORECASE,
        ),
    ),
)


class UntrustedTextFlags(BaseModel):
    """Security audit flags describing neutralizations applied to untrusted threat text."""

    if PYDANTIC_V2:
        model_config = ConfigDict(extra="forbid")

    is_untrusted_data: bool = True
    html_tags_stripped: bool = False
    script_content_stripped: bool = False
    control_chars_stripped: bool = False
    secret_redacted: bool = False
    prompt_injection_detected: bool = False
    injection_indicators: List[str] = Field(default_factory=list)


def normalize_utc_timestamp_strict(value: Any, *, field_name: str) -> str:
    """
    Validate and normalize an ISO 8601 timestamp or tz-aware datetime strictly to
    canonical UTC ISO (`YYYY-MM-DDTHH:MM:SS.sssZ`), rejecting booleans, control chars,
    naive timestamps, and invalid dates.
    """
    try:
        _, canonical_iso, _ = parse_alert_utc_timestamp(value, field_name=field_name)
    except AlertContractValidationError as exc:
        raise ValueError(str(exc)) from exc
    return canonical_iso


def utc_now_canonical_iso() -> str:
    """Return current UTC timestamp formatted consistently as millisecond UTC ISO 8601."""
    dt = datetime.now(timezone.utc)
    ms = dt.microsecond // 1000
    return dt.strftime("%Y-%m-%dT%H:%M:%S") + f".{ms:03d}Z"


def validate_http_reference_url(
    url: Any, *, field_name: str = "reference_url"
) -> Optional[str]:
    """Validate optional http/https reference URL without embedded credentials or control chars."""
    if url is None:
        return None
    if not isinstance(url, str):
        raise ValueError(f"{field_name} must be a string URL")
    cleaned = url.strip()
    if not cleaned:
        return None
    if (
        len(cleaned) > MAX_REFERENCE_URL_LENGTH
        or has_unsafe_control_chars(cleaned)
        or any(ch.isspace() for ch in cleaned)
    ):
        raise ValueError(f"{field_name} exceeds bounds or contains whitespace/control characters")
    parsed = urlsplit(cleaned)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc or not parsed.hostname:
        raise ValueError(f"{field_name} must use http or https scheme with a valid host")
    if parsed.username or parsed.password:
        raise ValueError(f"{field_name} must not contain embedded credentials")
    return cleaned


def sanitize_untrusted_threat_text(
    raw_text: Any,
    *,
    field_name: str = "description",
    max_length: int = MAX_UNTRUSTED_TEXT_LENGTH,
    allow_empty: bool = False,
) -> Tuple[str, UntrustedTextFlags]:
    """
    Neutralize untrusted threat-intelligence or ATT&CK text safely:
      - Strips executable script/iframe/object blocks and HTML markup
      - Strips ASCII/C1/Bidi control characters
      - Redacts embedded credentials/bearer tokens/API keys via `sanitize_log_text`
      - Detects prompt-injection phrases while treating all text strictly as data
    """
    if raw_text is None:
        if allow_empty:
            return "", UntrustedTextFlags()
        raise ValueError(f"{field_name} must be a non-empty string")
    if not isinstance(raw_text, str):
        raise ValueError(f"{field_name} must be a string")

    text = raw_text
    had_control = has_unsafe_control_chars(text, allow_multiline_tabs=True)

    without_scripts, script_subs = _SCRIPT_BLOCK_RE.subn(" ", text)
    without_html, html_subs = _HTML_TAG_RE.subn(" ", without_scripts)
    if _EVENT_HANDLER_ATTR_RE.search(without_html):
        without_html = _EVENT_HANDLER_ATTR_RE.sub("blocked_attr=", without_html)
        script_subs += 1
    if _JS_SCHEME_RE.search(without_html):
        without_html = _JS_SCHEME_RE.sub("blocked_scheme:", without_html)
        script_subs += 1

    # Collapse whitespace before redacting so tokens are normalized cleanly
    collapsed = _WHITESPACE_RUN_RE.sub(" ", without_html).strip()
    redacted = sanitize_log_text(collapsed, max_length=max_length)
    secret_redacted = redacted != (
        collapsed[: max(0, max_length - 3)] + "..." if len(collapsed) > max_length else collapsed
    ) and "[REDACTED" in redacted

    injection_hits: List[str] = []
    for label, pattern in _PROMPT_INJECTION_PATTERNS:
        if pattern.search(redacted):
            injection_hits.append(label)

    if not redacted and not allow_empty:
        raise ValueError(f"{field_name} is empty after sanitization")

    flags = UntrustedTextFlags(
        is_untrusted_data=True,
        html_tags_stripped=bool(html_subs > 0 or script_subs > 0),
        script_content_stripped=bool(script_subs > 0),
        control_chars_stripped=bool(had_control),
        secret_redacted=bool(secret_redacted),
        prompt_injection_detected=bool(injection_hits),
        injection_indicators=injection_hits,
    )
    return redacted, flags


def normalize_tag_list(
    raw_tags: Any,
    *,
    field_name: str = "tags",
    max_items: int = 32,
) -> List[str]:
    """Validate and deduplicate bounded lowercase threat tags without HTML or control chars."""
    if raw_tags is None:
        return []
    if not isinstance(raw_tags, (list, tuple)):
        raise ValueError(f"{field_name} must be a list of tag strings")
    result: List[str] = []
    seen = set()
    for entry in list(raw_tags)[:max_items]:
        if not isinstance(entry, str) or has_unsafe_control_chars(entry):
            raise ValueError(f"{field_name} entries must be safe strings")
        cleaned, _ = sanitize_untrusted_threat_text(
            entry, field_name=field_name, max_length=MAX_TAG_LENGTH, allow_empty=True
        )
        tag = cleaned.strip().lower().replace(" ", "_")
        if not tag or not _SAFE_TAG_RE.fullmatch(tag):
            raise ValueError(f"Invalid tag '{entry[:32]}' in {field_name}")
        if tag not in seen:
            seen.add(tag)
            result.append(tag)
    return result
