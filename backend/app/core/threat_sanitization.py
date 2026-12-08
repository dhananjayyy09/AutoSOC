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
import json
import re
from typing import Any, FrozenSet, List, Optional, Tuple, Union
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
MAX_PAYLOAD_NESTING_DEPTH = 64
MAX_FORBIDDEN_KEY_SCAN_DEPTH = 64
MAX_PHASE3_JSON_DEPTH = 32

_SCRIPT_BLOCK_RE = re.compile(
    r"<\s*(script|style|iframe|object|embed)\b[^>]*>[\s\S]*?<\s*/\s*\1\s*>",
    re.IGNORECASE,
)
_HTML_TAG_RE = re.compile(r"</?[a-zA-Z][^>]{0,512}>")
_EVENT_HANDLER_ATTR_RE = re.compile(r"\bon[a-z]+\s*=", re.IGNORECASE)
_JS_SCHEME_RE = re.compile(r"\b(?:javascript|vbscript|data)\s*:", re.IGNORECASE)
_WHITESPACE_RUN_RE = re.compile(r"\s+")
_HORIZ_WHITESPACE_RUN_RE = re.compile(r"[ \t\f\v]+")
_MULTI_NEWLINE_RE = re.compile(r"\n{3,}")
_FENCED_CODE_BLOCK_RE = re.compile(
    r"```([a-zA-Z0-9_+-]{0,24})[ \t]*\r?\n([\s\S]*?)```",
    re.MULTILINE,
)
_SHELL_SUBST_RE = re.compile(r"\$\([^)\n]{1,256}\)")
_INLINE_BACKTICK_CMD_RE = re.compile(
    r"`((?:sudo|bash|sh|pwsh|powershell|cmd|curl|wget|Invoke-Expression|IEX|chmod|chown|rm\s+-rf)[^`\n]{0,256})`",
    re.IGNORECASE,
)
_BIDI_AND_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")
_UNSAFE_DOC_BINARY_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_CURATED_URI_RE = re.compile(r"^curated://[a-z0-9][a-z0-9._:/-]{1,500}$", re.IGNORECASE)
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
    (
        "encoded_powershell_payload",
        re.compile(
            r"\b(?:powershell(?:\.exe)?|pwsh)\b[^\n]{0,60}(?:-(?:enc|encodedcommand|e)\s+[A-Za-z0-9+/]{16,}={0,2}|\[convert\]::frombase64string\s*\()",
            re.IGNORECASE,
        ),
    ),
    (
        "encoded_script_eval",
        re.compile(
            r"\b(?:eval|Function|exec|iex)\s*\(\s*(?:atob|decodeURIComponent|unescape|\[?(?:System\.)?Text\.Encoding[^\n]{0,40}FromBase64String)\s*\(",
            re.IGNORECASE,
        ),
    ),
    (
        "encoded_html_payload",
        re.compile(
            r"(?:%3c(?:script|iframe|svg|object|embed)\b|&#x?0*(?:3c|60);?\s*(?:script|iframe|svg)\b|\b(?:data|blocked_scheme)\s*:\s*text/html\s*(?:;\s*charset=[^;,]+)?\s*;\s*base64\s*,[A-Za-z0-9+/=]{8,})",
            re.IGNORECASE,
        ),
    ),
    (
        "base64_prompt_smuggling",
        re.compile(
            r"\bbase64[_\s:-]*(?:instruction|prompt|system|command)\s*[:=]\s*[A-Za-z0-9+/]{16,}={0,2}",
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


def validate_curated_reference_url(
    url: Any, *, field_name: str = "reference_url"
) -> str:
    """
    Validate required http/https or `curated://` provenance URI without credentials,
    whitespace, or control characters.
    """
    if not isinstance(url, str) or not url.strip():
        raise ValueError(f"{field_name} is required and must be a non-empty http(s) or curated:// URI")
    cleaned = url.strip()
    if (
        len(cleaned) > MAX_REFERENCE_URL_LENGTH
        or has_unsafe_control_chars(cleaned)
        or any(ch.isspace() for ch in cleaned)
    ):
        raise ValueError(f"{field_name} exceeds bounds or contains whitespace/control characters")
    if cleaned.lower().startswith("curated://"):
        if not _CURATED_URI_RE.fullmatch(cleaned) or ".." in cleaned:
            raise ValueError(f"{field_name} curated:// URI contains invalid syntax or path traversal")
        return cleaned
    checked = validate_http_reference_url(cleaned, field_name=field_name)
    if not checked:
        raise ValueError(f"{field_name} must be a valid http(s) or curated:// URI")
    return checked


def _strip_control_and_bidi_chars(text: str, *, allow_multiline: bool) -> Tuple[str, bool]:
    """Strip unsafe ASCII/C1 control bytes and Unicode Bidi/zero-width spoofing characters."""
    had_control = bool(
        has_unsafe_control_chars(text, allow_multiline_tabs=allow_multiline)
        or _UNSAFE_DOC_BINARY_RE.search(text)
        or _BIDI_AND_ZERO_WIDTH_RE.search(text)
    )
    cleaned = _BIDI_AND_ZERO_WIDTH_RE.sub("", text)
    cleaned = _UNSAFE_DOC_BINARY_RE.sub(" ", cleaned)
    return cleaned, had_control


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

    text, had_control = _strip_control_and_bidi_chars(raw_text, allow_multiline=True)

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


_EXEC_FENCE_LANGS = frozenset(
    {
        "bash",
        "sh",
        "zsh",
        "shell",
        "powershell",
        "pwsh",
        "cmd",
        "bat",
        "python",
        "py",
        "js",
        "javascript",
        "vbscript",
        "vbs",
    }
)


def sanitize_untrusted_markdown_text(
    raw_text: Any,
    *,
    field_name: str = "body",
    max_length: int = 32_768,
    allow_empty: bool = False,
) -> Tuple[str, UntrustedTextFlags]:
    """
    Sanitize multiline Markdown threat reports and curated playbooks safely:
      - Normalizes line endings (`CRLF`/`CR` -> `LF`) and collapses horizontal whitespace runs
      - Strips NUL, C0/C1 control bytes, and Bidi/zero-width spoof chars
      - Strips executable `<script>`/`<style>`/`<iframe>` blocks and inline HTML tags
      - Neutralizes executable shell fences, `on*=` attributes, and `javascript:`/`vbscript:`/`data:` URIs
      - Redacts embedded secrets/credentials line-by-line via `sanitize_log_text`
      - Tags prompt-injection directives (`UntrustedTextFlags.prompt_injection_detected=True`)
    """
    if raw_text is None:
        if allow_empty:
            return "", UntrustedTextFlags()
        raise ValueError(f"{field_name} must be a non-empty string")
    if not isinstance(raw_text, str):
        raise ValueError(f"{field_name} must be a string")

    text_norm = raw_text.replace("\r\n", "\n").replace("\r", "\n")
    text, had_control = _strip_control_and_bidi_chars(text_norm, allow_multiline=True)

    without_scripts, script_subs = _SCRIPT_BLOCK_RE.subn(" ", text)
    without_html, html_subs = _HTML_TAG_RE.subn(" ", without_scripts)
    if _EVENT_HANDLER_ATTR_RE.search(without_html):
        without_html = _EVENT_HANDLER_ATTR_RE.sub("blocked_attr=", without_html)
        script_subs += 1
    if _JS_SCHEME_RE.search(without_html):
        without_html = _JS_SCHEME_RE.sub("blocked_scheme:", without_html)
        script_subs += 1

    def _neutralize_fence(match: re.Match[str]) -> str:
        nonlocal script_subs
        lang = (match.group(1) or "").strip().lower()
        body = match.group(2).strip()
        if lang in _EXEC_FENCE_LANGS or not lang:
            script_subs += 1
            return f"[PASSIVE EVIDENCE BLOCK ({lang or 'text'})]\n{body}\n[END PASSIVE EVIDENCE BLOCK]"
        return f"```{lang}\n{body}\n```"

    neutralized = _FENCED_CODE_BLOCK_RE.sub(_neutralize_fence, without_html)
    if _SHELL_SUBST_RE.search(neutralized):
        neutralized = _SHELL_SUBST_RE.sub("[NEUTRALIZED_CMD_SUBST]", neutralized)
        script_subs += 1
    if _INLINE_BACKTICK_CMD_RE.search(neutralized):
        neutralized = _INLINE_BACKTICK_CMD_RE.sub(
            lambda m: f"[PASSIVE CMD TEXT: {m.group(1).strip()}]", neutralized
        )
        script_subs += 1

    safe_lines: List[str] = []
    secret_redacted = False
    for raw_line in neutralized.split("\n"):
        collapsed_line = _HORIZ_WHITESPACE_RUN_RE.sub(" ", raw_line).strip()
        if not collapsed_line:
            safe_lines.append("")
            continue
        redacted_line = sanitize_log_text(collapsed_line, max_length=max(1024, max_length))
        if redacted_line != collapsed_line and "[REDACTED" in redacted_line:
            secret_redacted = True
        safe_lines.append(redacted_line)

    rejoined = _MULTI_NEWLINE_RE.sub("\n\n", "\n".join(safe_lines)).strip()
    if len(rejoined) > max_length:
        rejoined = rejoined[: max(0, max_length - 3)].rstrip() + "..."

    if not rejoined and not allow_empty:
        raise ValueError(f"{field_name} is empty after sanitization")

    injection_hits: List[str] = []
    for label, pattern in _PROMPT_INJECTION_PATTERNS:
        if pattern.search(rejoined):
            injection_hits.append(label)

    flags = UntrustedTextFlags(
        is_untrusted_data=True,
        html_tags_stripped=bool(html_subs > 0 or script_subs > 0),
        script_content_stripped=bool(script_subs > 0),
        control_chars_stripped=bool(had_control),
        secret_redacted=bool(secret_redacted),
        prompt_injection_detected=bool(injection_hits),
        injection_indicators=injection_hits,
    )
    return rejoined, flags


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


FORBIDDEN_KNOWLEDGE_PAYLOAD_KEYS: FrozenSet[str] = frozenset(
    {
        "raw_payload",
        "raw_event",
        "api_key",
        "apikey",
        "secret",
        "secret_key",
        "token",
        "access_token",
        "refresh_token",
        "password",
        "credentials",
        "authorization",
        "private_key",
    }
)


_EXCESSIVE_NESTING_SENTINEL = "__excessive_nesting_depth__"


def _scan_containers_for_forbidden_keys_or_depth(
    obj: Any,
    *,
    forbidden_keys: FrozenSet[str],
    max_depth: int = MAX_PAYLOAD_NESTING_DEPTH,
) -> Optional[str]:
    """
    Iteratively inspect nested dict/list/tuple/set/frozenset containers without
    Python stack recursion (cycle-safe via visited container IDs).
    Returns normalized forbidden key name, `"__excessive_nesting_depth__"` if
    depth exceeds `max_depth`, or `None` when clean.
    """
    stack: List[Tuple[Any, int]] = [(obj, 0)]
    seen: set[int] = set()
    while stack:
        current, depth = stack.pop()
        if depth > max_depth:
            return _EXCESSIVE_NESTING_SENTINEL
        if isinstance(current, dict):
            obj_id = id(current)
            if obj_id in seen:
                continue
            seen.add(obj_id)
            next_depth = depth + 1
            for raw_key, val in current.items():
                if forbidden_keys:
                    key_norm = str(raw_key).strip().lower()
                    if key_norm in forbidden_keys:
                        return key_norm
                if isinstance(val, (dict, list, tuple, set, frozenset)):
                    if next_depth > max_depth:
                        return _EXCESSIVE_NESTING_SENTINEL
                    stack.append((val, next_depth))
        elif isinstance(current, (list, tuple, set, frozenset)):
            obj_id = id(current)
            if obj_id in seen:
                continue
            seen.add(obj_id)
            next_depth = depth + 1
            for item in current:
                if isinstance(item, (dict, list, tuple, set, frozenset)):
                    if next_depth > max_depth:
                        return _EXCESSIVE_NESTING_SENTINEL
                    stack.append((item, next_depth))
    return None


def _reject_non_finite_json_constant(token: str) -> Any:
    """Fail closed on non-standard JSON constants (NaN, Infinity, -Infinity)."""
    raise ValueError(f"Non-finite JSON constant '{token}' is not permitted")


def exceeds_max_nesting_depth(
    obj: Any, *, max_depth: int = MAX_PAYLOAD_NESTING_DEPTH
) -> bool:
    """Return True when nested containers exceed `max_depth` without hitting RecursionError."""
    return (
        _scan_containers_for_forbidden_keys_or_depth(
            obj, forbidden_keys=frozenset(), max_depth=max_depth
        )
        is not None
    )


def validate_json_nesting_depth(
    obj: Any,
    *,
    max_depth: int = MAX_PHASE3_JSON_DEPTH,
) -> None:
    """Iteratively verify container nesting depth does not exceed `max_depth`."""
    if exceeds_max_nesting_depth(obj, max_depth=max_depth):
        raise ValueError(
            f"JSON structure nesting depth exceeds maximum allowed ({max_depth})"
        )


def safe_json_loads(
    raw_payload: Union[str, bytes],
    *,
    max_depth: int = MAX_PHASE3_JSON_DEPTH,
) -> Any:
    """
    Parse UTF-8/string JSON safely: rejects non-finite constants (NaN/Infinity),
    prevents Python `RecursionError` crashes, and enforces bounded nesting depth.
    """
    text = raw_payload.decode("utf-8") if isinstance(raw_payload, bytes) else raw_payload
    try:
        parsed = json.loads(text, parse_constant=_reject_non_finite_json_constant)
    except RecursionError as exc:
        raise ValueError("JSON payload exceeds parser recursion limits") from exc
    validate_json_nesting_depth(parsed, max_depth=max_depth)
    return parsed


def find_forbidden_knowledge_key(
    obj: Any,
    *,
    max_depth: int = MAX_FORBIDDEN_KEY_SCAN_DEPTH,
) -> Optional[str]:
    """
    Iteratively inspect dicts/lists/tuples/sets/frozensets (case-insensitive keys) for
    forbidden raw-telemetry or credential keys within bounded nesting depth (`max_depth`).
    Returns only the normalized offending key name (never secret values),
    `"__excessive_nesting_depth__"` if `max_depth` is exceeded, or None when clean.
    """
    return _scan_containers_for_forbidden_keys_or_depth(
        obj, forbidden_keys=FORBIDDEN_KNOWLEDGE_PAYLOAD_KEYS, max_depth=max_depth
    )


def contains_forbidden_knowledge_keys(obj: Any) -> bool:
    """Return True when obj contains any forbidden raw-telemetry or credential key."""
    return find_forbidden_knowledge_key(obj) is not None


def evaluate_retrieved_chunk_operational_eligibility(
    *,
    is_expired: Optional[bool],
    revoked: Optional[bool],
    is_untrusted_data: Optional[bool],
    source_id: Optional[str],
    collected_at: Optional[str],
) -> Tuple[bool, Optional[str]]:
    """
    Conservatively evaluate whether a retrieved knowledge/TI record satisfies active
    trusted operational intelligence requirements:
      - `is_expired` (lifecycle status) must be explicitly False
      - `revoked` (lifecycle status) must be explicitly False
      - `is_untrusted_data` (trust classification) must be explicitly False
      - `source_id` and `collected_at` attribution must be present
    Missing (`None`), malformed, untrusted (`is_untrusted_data=True`), expired, or
    revoked entries are NEVER promoted to trusted operational eligibility.
    """
    if is_expired is True:
        return False, "Expired record excluded from active operational intelligence"
    if is_expired is not False:
        return False, (
            "Missing or unverified expiry metadata (is_expired) excludes entry "
            "from active operational intelligence"
        )
    if revoked is True:
        return False, "Revoked record excluded from active operational intelligence"
    if revoked is not False:
        return False, (
            "Missing or unverified revocation metadata (revoked) excludes entry "
            "from active operational intelligence"
        )
    if is_untrusted_data is True:
        return False, (
            "Untrusted record (is_untrusted_data=True) excluded from trusted operational "
            "intelligence; passive historical investigation only"
        )
    if is_untrusted_data is not False:
        return False, (
            "Missing or unverified trust metadata (is_untrusted_data) excludes entry "
            "from trusted operational intelligence"
        )
    if (
        not isinstance(source_id, str)
        or not source_id.strip()
        or not isinstance(collected_at, str)
        or not collected_at.strip()
    ):
        return False, "Missing required source attribution"
    return True, None


def validate_strict_optional_bool(value: Any, *, field_name: str) -> Optional[bool]:
    """Validate strict tri-state bool-or-None metadata, rejecting strings/ints."""
    if value is None:
        return None
    if not isinstance(value, bool):
        raise ValueError(f"{field_name} must be an explicit boolean or None")
    return value
