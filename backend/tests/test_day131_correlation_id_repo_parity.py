"""
AutoSOC Phase 5 — Week 20 · Day 131: Repository-Wide Correlation ID Parity Audit.

Evidence class: [STATIC] / [FIXTURE]
Enforces the canonical ASCII correlation ID regex
(`^[A-Za-z0-9][A-Za-z0-9._:-]{1,63}$`, `re.ASCII`) across all discovered backend
and frontend consumers:
  - Direct shared object identity (`is`) across `logging.py`, `agents/contracts.py`,
    `agents/communication.py`, `agents/http_contracts.py`, and `endpoints/agents.py`.
  - Pattern + `re.ASCII` flag parity for `specialists/contracts.py:_STRICT_ASCII_ID_RE`
    (standalone duplicate — recommended for future import consolidation).
  - Verbatim pattern parity for `frontend/src/lib/api.ts` and `frontend/src/lib/agents-api.ts`.
  - Exact documentation of the SINGLE known divergent frontend regex outside DJ's
    ownership (`frontend/src/hooks/error-classification.ts:18`:
    `^[A-Za-z0-9._-]{1,64}$`), so any new divergence fails immediately without
    silently modifying Shreyash's file.
  - Runtime checks for valid IDs, 1-char IDs, leading punctuation, overlong IDs,
    Unicode, whitespace, control characters, safe UUID fallback, and zero echo.
"""

from __future__ import annotations

from pathlib import Path
import re
from typing import Dict

import pytest

from app.agents.communication import _ASCII_ID_RE as COMM_ASCII_ID_RE
from app.agents.contracts import _ASCII_ID_RE as CORE_ASCII_ID_RE
from app.agents.http_contracts import _ASCII_ID_RE as HTTP_ASCII_ID_RE
from app.agents.specialists.contracts import _STRICT_ASCII_ID_RE as SPECIALIST_ASCII_ID_RE
from app.api.v1.endpoints.agents import _ASCII_ID_RE as ENDPOINT_ASCII_ID_RE
from app.core.logging import (
    CANONICAL_CORRELATION_ID_RE,
    _VALID_CORRELATION_ID_RE,
    is_valid_correlation_id,
    normalize_correlation_id,
)
from app.events.kafka_contract import PipelineFailureStage, resolve_failure_route

REPO_ROOT = Path(__file__).resolve().parents[2]
CANONICAL_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._:-]{1,63}$"

_PY_CORR_RE_DEF = re.compile(
    r"(?:CORRELATION_ID_RE|ASCII_ID_RE)\s*=\s*re\.compile\(\s*r?[\"']([^\"']+)[\"']"
)
_TS_CORR_RE_DEF = re.compile(
    r"(?:VALID_CORRELATION_ID_RE|STRICT_ASCII_ID_RE)\s*=\s*/([^/\n]+)/[gimsuy]*"
)

# All active backend and frontend correlation ID definitions now match canonical regex
# (Shreyash aligned `frontend/src/hooks/error-classification.ts:18` in commit `2357e1f`).
# Any divergence anywhere in backend/app or frontend/src fails this test.
_KNOWN_DIVERGENT_DEFINITIONS: Dict[str, str] = {}


def test_day131_backend_canonical_regex_identity_and_specialist_parity() -> None:
    """[STATIC] Core backend layers share CANONICAL_CORRELATION_ID_RE; specialist copy matches exactly."""
    assert CANONICAL_CORRELATION_ID_RE.pattern == CANONICAL_PATTERN
    assert bool(CANONICAL_CORRELATION_ID_RE.flags & re.ASCII)

    assert _VALID_CORRELATION_ID_RE is CANONICAL_CORRELATION_ID_RE
    assert CORE_ASCII_ID_RE is CANONICAL_CORRELATION_ID_RE
    assert COMM_ASCII_ID_RE is CANONICAL_CORRELATION_ID_RE
    assert HTTP_ASCII_ID_RE is CANONICAL_CORRELATION_ID_RE
    assert ENDPOINT_ASCII_ID_RE is CANONICAL_CORRELATION_ID_RE

    # Standalone duplicate in specialists/contracts.py matches pattern + re.ASCII flag
    assert SPECIALIST_ASCII_ID_RE.pattern == CANONICAL_PATTERN
    assert bool(SPECIALIST_ASCII_ID_RE.flags & re.ASCII)


def test_day131_repo_wide_correlation_id_regex_scan() -> None:
    """[STATIC] Scan backend/app & frontend/src (excl. tests) for any undocumented correlation ID regex drift."""
    canonical_matches: Dict[str, str] = {}
    divergent_matches: Dict[str, str] = {}

    for base_rel in ("backend/app", "frontend/src"):
        base = REPO_ROOT / base_rel
        for path in sorted(base.rglob("*")):
            if not path.is_file() or path.suffix not in {".py", ".ts", ".tsx"}:
                continue
            rel = path.relative_to(REPO_ROOT).as_posix()
            if "__tests__" in rel or "__pycache__" in rel or "node_modules" in rel:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            regex = _PY_CORR_RE_DEF if path.suffix == ".py" else _TS_CORR_RE_DEF
            for match in regex.finditer(text):
                pat = match.group(1)
                if pat == CANONICAL_PATTERN:
                    canonical_matches[rel] = pat
                else:
                    divergent_matches[rel] = pat

    assert "backend/app/core/logging.py" in canonical_matches
    assert "backend/app/agents/specialists/contracts.py" in canonical_matches
    assert "frontend/src/lib/api.ts" in canonical_matches
    assert "frontend/src/lib/agents-api.ts" in canonical_matches
    assert divergent_matches == _KNOWN_DIVERGENT_DEFINITIONS


@pytest.mark.parametrize(
    "cid",
    [
        "ab",
        "9Z",
        "req-day131_ok.01",
        "trace:d131-ok",
        "A0:._-9",
        "z" * 64,
    ],
)
def test_day131_valid_ids_accepted_across_logging_specialist_and_kafka(cid: str) -> None:
    """[FIXTURE] Valid 2-64 char ASCII alnum-leading IDs (incl. colons) pass verbatim."""
    assert is_valid_correlation_id(cid) is True
    assert normalize_correlation_id(cid) == cid
    assert SPECIALIST_ASCII_ID_RE.fullmatch(cid) is not None

    dlq = resolve_failure_route(
        stage=PipelineFailureStage.VALIDATION,
        error_category="validation_error",
        error_summary="parity check",
        raw_payload="{}",
        source_topic="autosoc.raw.auth",
        correlation_id=cid,
    )
    assert dlq.correlation.correlation_id == cid


@pytest.mark.parametrize(
    "bad_cid",
    [
        "a",
        "0",
        ".abc",
        "-abc",
        "_abc",
        ":abc",
        "",
        "   ",
        " ab",
        "ab ",
        "a" * 65,
        "ébc",
        "req\u202e12",
        "bad\nid",
        "bad\r\nid",
        "ab\x00cd",
        "ab\x7fcd",
        "id with spaces",
        "secret=token123",
    ],
)
def test_day131_invalid_ids_rejected_with_safe_uuid_fallback_no_echo(bad_cid: str) -> None:
    """[FIXTURE] Invalid IDs fail validation and fall back to fresh 32-hex UUID without echoing input."""
    assert is_valid_correlation_id(bad_cid) is False
    assert SPECIALIST_ASCII_ID_RE.fullmatch(bad_cid) is None

    fallback = normalize_correlation_id(bad_cid)
    assert is_valid_correlation_id(fallback) is True
    assert len(fallback) == 32 and fallback.isalnum()
    if len(bad_cid.strip()) >= 3:
        assert bad_cid.strip() not in fallback

    dlq = resolve_failure_route(
        stage=PipelineFailureStage.VALIDATION,
        error_category="validation_error",
        error_summary="parity check",
        raw_payload="{}",
        source_topic="autosoc.raw.auth",
        correlation_id=bad_cid,
    )
    assert is_valid_correlation_id(dlq.correlation.correlation_id) is True
    assert len(dlq.correlation.correlation_id) == 32
    if len(bad_cid.strip()) >= 3:
        assert bad_cid.strip() not in dlq.correlation.correlation_id
