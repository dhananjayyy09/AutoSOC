"""
AutoSOC Phase 5 — Week 20 · Day 132: URI Credential Redaction Audit Suite.

Evidence class: [FIXTURE]
Scope:
  - Confirms the five-pass fail-closed ingress guard in
    `app.agents.http_contracts._contains_inline_secret()` remains intact for 0x..10x
    percent-encoded credential URIs, mixed malformed encodings, partial encodings,
    and benign non-URI strings.
  - Verifies raw and empty-user credential URIs are redacted across all four
    downstream sanitizers (`sanitize_log_text`, `scrub_llm_error_message`,
    `sanitize_embedding_text`, `sanitize_agent_error_message`).
  - Characterizes the demonstrated downstream percent-encoded URI redaction gaps
    without altering existing shared redaction contracts prior to review:
      1. 1x..6x fully percent-encoded credential URIs (`%3A%2F%2F...%40`) leak
         verbatim across all four downstream sanitizers.
      2. Raw scheme with percent-encoded `@` (`://svc:pass%40host`) leaks across
         all four downstream sanitizers.
      3. Raw scheme with percent-encoded `:` (`://svc%3Apass@host`) leaks in
         `sanitize_log_text`, while the other three downstream sanitizers redact it.
"""

from __future__ import annotations

from urllib.parse import quote

import pytest

from app.agents.contracts import sanitize_agent_error_message
from app.agents.http_contracts import _MAX_SECRET_DECODE_PASSES, _contains_inline_secret
from app.core.logging import sanitize_log_text
from app.core.threat_sanitization import sanitize_embedding_text
from app.llm.provider_contract import scrub_llm_error_message

_CANARY = "D132UriAuditCanary91"
_RAW_PG_URI = "".join(["postgres", "ql://svc_audit:", _CANARY, "@db.internal:5432/autosoc"])
_EMPTY_USER_REDIS_URI = "".join(["redis", "://:", _CANARY, "@cache.internal:6379/0"])
_RAW_SCHEME_ENCODED_AT = "".join(
    ["postgres", "ql://svc_audit:", _CANARY, "%40db.internal:5432/autosoc"]
)
_RAW_SCHEME_ENCODED_COLON = "".join(
    ["postgres", "ql://svc_audit%3A", _CANARY, "@db.internal:5432/autosoc"]
)


def _encode_n(value: str, depth: int) -> str:
    out = value
    for _ in range(depth):
        out = quote(out, safe="")
    return out


def test_day132_ingress_five_pass_fail_closed_contract_preserved() -> None:
    """[FIXTURE] `http_contracts` enforces 5-pass fail-closed URI secret detection."""
    assert _MAX_SECRET_DECODE_PASSES == 5

    for depth in (0, 1, 2, 3, 5, 6, 10):
        assert _contains_inline_secret(_encode_n(_RAW_PG_URI, depth)) is True

    for variant in (
        _EMPTY_USER_REDIS_URI,
        _RAW_SCHEME_ENCODED_AT,
        _RAW_SCHEME_ENCODED_COLON,
        "".join(["postgresql%3A%2F%2Fsvc%3A", _CANARY, "%ZZ%40db.internal"]),
        "".join(["postgresql%3A%2F%2Fsvc%3A", _CANARY, "%FF%40db.internal"]),
    ):
        assert _contains_inline_secret(variant) is True

    for benign in (
        "https://example.com/status?ok=1",
        "curated://d132/alpha/playbook",
        "100%25 verified",
        "not_a_uri_%ZZ",
    ):
        assert _contains_inline_secret(benign) is False


@pytest.mark.parametrize("sample", [_RAW_PG_URI, _EMPTY_USER_REDIS_URI])
def test_day132_downstream_sanitizers_redact_raw_and_empty_user_uris(sample: str) -> None:
    """[FIXTURE] All four downstream sanitizers redact unencoded and empty-user credential URIs."""
    assert _CANARY not in sanitize_log_text(sample)
    assert _CANARY not in scrub_llm_error_message(sample)
    assert _CANARY not in sanitize_embedding_text(sample, preserve_multiline=False)
    assert _CANARY not in sanitize_agent_error_message(sample)


@pytest.mark.parametrize("depth", [1, 2, 3, 5, 6])
def test_day132_characterize_downstream_gap_percent_encoded_uris(depth: int) -> None:
    """
    [FIXTURE] CHARACTERIZATION OF DEMONSTRATED GAP (NOT A FIX):
    If a 1x..6x percent-encoded credential URI bypasses HTTP ingress, all four
    downstream sanitizers currently emit the canary verbatim. Update these
    assertions to `not in` when approved downstream percent-decode redaction lands.
    """
    encoded = _encode_n(_RAW_PG_URI, depth)
    assert _contains_inline_secret(encoded) is True

    assert _CANARY in sanitize_log_text(encoded)
    assert _CANARY in scrub_llm_error_message(encoded)
    assert _CANARY in sanitize_embedding_text(encoded, preserve_multiline=False)
    assert _CANARY in sanitize_agent_error_message(encoded)


def test_day132_characterize_downstream_gap_partial_encoded_uri_delimiters() -> None:
    """
    [FIXTURE] CHARACTERIZATION OF DEMONSTRATED GAP (NOT A FIX):
    - `%40` (encoded `@`) bypasses all four downstream sanitizers.
    - `%3A` (encoded `:`) bypasses `sanitize_log_text` only; the other three redact it.
    """
    # Encoded '@'
    assert _contains_inline_secret(_RAW_SCHEME_ENCODED_AT) is True
    assert _CANARY in sanitize_log_text(_RAW_SCHEME_ENCODED_AT)
    assert _CANARY in scrub_llm_error_message(_RAW_SCHEME_ENCODED_AT)
    assert _CANARY in sanitize_embedding_text(_RAW_SCHEME_ENCODED_AT, preserve_multiline=False)
    assert _CANARY in sanitize_agent_error_message(_RAW_SCHEME_ENCODED_AT)

    # Encoded ':'
    assert _contains_inline_secret(_RAW_SCHEME_ENCODED_COLON) is True
    assert _CANARY in sanitize_log_text(_RAW_SCHEME_ENCODED_COLON)
    assert _CANARY not in scrub_llm_error_message(_RAW_SCHEME_ENCODED_COLON)
    assert _CANARY not in sanitize_embedding_text(_RAW_SCHEME_ENCODED_COLON, preserve_multiline=False)
    assert _CANARY not in sanitize_agent_error_message(_RAW_SCHEME_ENCODED_COLON)
