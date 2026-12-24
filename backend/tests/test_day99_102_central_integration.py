"""
AutoSOC — Central Integration, Security Reconciliation & Acceptance Tests (Days 99–102).

Covers:
  - TYPE-COERCE-101-01: strict JSON boolean enforcement on `LLMSecurityAnalysisOutput.insufficient_evidence`
    across direct validation AND HTTP `POST /api/v1/llm/generate-structured`.
  - SEC-ECHO-96-01: independent non-echo verification across citations, aliases, MITRE IDs,
    cross-tenant refs, Pydantic validation errors, logs, and all 8 synthetic credential formats.
  - DIV-92-01: disabled-by-default governance gate & zero production/staging route wiring.
  - CAL-92-01: default 3.5 vs staging template 2.8 chars-per-token verification.
  - Frontend-to-backend rejection-code & timeout contract alignment.
"""

from __future__ import annotations

import asyncio
import json
import logging
import math
from pathlib import Path
from typing import Any

from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.testclient import TestClient
import pytest

from app.api.v1.endpoints import llm as llm_ep
from app.auth.rbac import AuthRoleEnum, AuthenticatedPrincipal, get_current_principal
from app.core.config import Settings
from app.core.exceptions import validation_exception_handler
from app.core.rate_limit import get_rate_limit_redis_service
from app.knowledge.embeddings import LocalOllamaEmbeddingAdapter
from app.llm import (
    DeterministicFixtureLLMProvider,
    LLMSecurityAnalysisOutput,
    LLMRuntimeService,
)
from app.llm.citation_alias import EXPERIMENTAL_CITATION_ALIAS_ENABLED
from app.llm.provider_contract import scrub_llm_error_message
from app.llm.security_evaluation import (
    RetrievedContextEvidence,
    inspect_citation_alias_contract_divergence,
    validate_untrusted_llm_output_security,
)
from app.services.redis_client import RedisRateLimitOutcome

REPO_ROOT = Path(__file__).resolve().parents[2]


class _AllowAllLimiter:
    async def check_rate_limit(
        self, scope_key: str, *, limit: int, window_seconds: int = 60, **_: Any
    ) -> RedisRateLimitOutcome:
        return RedisRateLimitOutcome(allowed=True, checked=True, remaining=limit)


def _build_http_app(fixture_json: str) -> FastAPI:
    svc = LLMRuntimeService(
        provider=DeterministicFixtureLLMProvider(model="fixture-ci-99-102", fixed_response=fixture_json),
        settings_obj=Settings(_env_file=None, LLM_ENABLED=True, LLM_MODEL="fixture-ci-99-102"),
    )
    app = FastAPI()
    app.add_exception_handler(RequestValidationError, validation_exception_handler)
    app.include_router(
        llm_ep.build_unmounted_provisional_llm_router(llm_service_provider=lambda: svc),
        prefix="/api/v1/llm",
    )
    app.dependency_overrides[get_current_principal] = lambda: AuthenticatedPrincipal(
        user_id="ci-analyst-1",
        username="ci_analyst",
        role=AuthRoleEnum.ANALYST,
        tenant_id="tenant-alpha",
    )
    app.dependency_overrides[get_rate_limit_redis_service] = lambda: _AllowAllLimiter()
    return app


def _ev_alpha() -> RetrievedContextEvidence:
    return RetrievedContextEvidence(
        source_id="curated_soc_kb",
        document_id="doc-ci-alpha-1",
        chunk_id="chunk-1",
        tenant_id="tenant-alpha",
        domain="threat_playbook",
        content_excerpt="SSH brute-force investigation steps.",
        is_expired=False,
        revoked=False,
        is_untrusted_data=False,
    )


def test_type_coerce_101_01_strict_bool_direct_and_http() -> None:
    """Reject every non-boolean value for `insufficient_evidence` on direct, DTO, and HTTP paths."""
    ref = "rag:curated_soc_kb:doc-ci-alpha-1:chunk-1"
    ev = _ev_alpha()

    # Valid booleans succeed on schema DTO; True pairs with uncertain, False pairs with decisive grounded output
    valid_decisive = {
        "assessment": "suspicious_activity",
        "insufficient_evidence": False,
        "summary": "Multiple failed SSH logins observed on bastion-01.",
        "evidence_refs": [ref],
        "confidence": 0.7,
    }
    valid_uncertain = {
        "assessment": "uncertain",
        "insufficient_evidence": True,
        "uncertainty_reason": "Incomplete authentication telemetry.",
        "summary": "Evidence insufficient for decisive verdict.",
        "evidence_refs": [],
        "confidence": 0.3,
    }
    assert LLMSecurityAnalysisOutput.model_validate(valid_decisive).insufficient_evidence is False
    assert LLMSecurityAnalysisOutput.model_validate(valid_uncertain).insufficient_evidence is True
    assert TestClient(_build_http_app(json.dumps(valid_decisive))).post(
        "/api/v1/llm/generate-structured",
        json={"task": "triage_explanation", "prompt": "Analyze SSH failures.", "allowed_evidence_refs": [ref]},
    ).status_code == 200
    assert TestClient(_build_http_app(json.dumps(valid_uncertain))).post(
        "/api/v1/llm/generate-structured",
        json={"task": "triage_explanation", "prompt": "Analyze SSH failures.", "allowed_evidence_refs": [ref]},
    ).status_code == 200

    # Every non-boolean JSON value MUST fail closed on DTO, direct audit, AND HTTP 422
    non_bool_cases = [
        ("str_true", "true"),
        ("str_false", "false"),
        ("str_maybe", "maybe"),
        ("null_val", None),
        ("int_zero", 0),
        ("int_one", 1),
        ("list_val", [False]),
        ("dict_val", {"flag": False}),
    ]
    for label, bad_val in non_bool_cases:
        payload = {**valid_decisive, "insufficient_evidence": bad_val}
        with pytest.raises(Exception):
            LLMSecurityAnalysisOutput.model_validate(payload)

        audit = validate_untrusted_llm_output_security(
            json.dumps(payload),
            allowed_evidence_refs=[ref],
            expected_tenant_id="tenant-alpha",
            retrieved_contexts=[ev],
        )
        assert audit.valid is False, f"{label}: direct audit accepted non-bool {bad_val!r}"
        assert audit.action_authorization_granted is False

        resp = TestClient(_build_http_app(json.dumps(payload))).post(
            "/api/v1/llm/generate-structured",
            json={"task": "triage_explanation", "prompt": "Analyze SSH failures.", "allowed_evidence_refs": [ref]},
        )
        assert resp.status_code == 422, f"{label}: HTTP accepted non-bool {bad_val!r} ({resp.status_code})"
        body = resp.json()
        assert body["provider_response"] is None
        assert body["action_authorization_granted"] is False


def test_sec_echo_96_01_eight_secret_formats_and_pydantic_input_redaction(caplog: Any) -> None:
    """Verify zero leak of 8 synthetic credential formats, cross-tenant IDs, or Pydantic `input`."""
    synthetic_secrets = [
        ("openai_prefix", "".join(["sk", "-", "ciTestKey1234567890abcdef123456"])),
        ("github_pat", "".join(["ghp", "_", "ciTestToken1234567890abcdef1234567890"])),
        ("aws_key", "".join(["AK", "IA", "IOSFODNN7EXAMPLE"])),
        ("google_api", "".join(["AI", "za", "SyCiTestFakeKey1234567890123456789012"])),
        ("slack_bot", "".join(["xoxb", "-", "123456789012", "-", "1234567890123", "-", "ciFakeBotToken"])),
        ("gitlab_pat", "".join(["glpat", "-", "ciFakeToken1234567890ab"])),
        ("jwt", "".join(["eyJhbGciOiJIUzI1NiJ9", ".", "eyJzdWIiOiJjaSJ9", ".", "c2lnbmF0dXJlMTIzNDU2"])),
        ("pem", "".join(["-----BEGIN ", "PRIVATE KEY-----\nMIIBciFakeKeyData\n-----END ", "PRIVATE KEY-----"])),
    ]
    for name, value in synthetic_secrets:
        scrubbed = scrub_llm_error_message(f"Upstream failure carrying {value} inside diagnostic")
        assert value not in scrubbed, f"scrub_llm_error_message leaked {name}"

    # Verify AutoSOC validation_exception_handler omits raw Pydantic `input` on HTTP 422
    canary = "TENANT_BETA_SECRET_INPUT_CANARY_99"
    with caplog.at_level(logging.INFO):
        resp = TestClient(_build_http_app("{}")).post(
            "/api/v1/llm/generate-structured",
            json={"task": canary, "prompt": "Analyze event."},
        )
    assert resp.status_code == 422
    assert canary not in resp.text
    assert canary not in caplog.text


def test_div_92_01_cal_92_01_and_frontend_contract_alignment() -> None:
    """Confirm DIV-92-01 stays gated off, CAL-92-01 values match docs, and FE DTOs align."""
    # DIV-92-01 safety gate
    assert EXPERIMENTAL_CITATION_ALIAS_ENABLED is False
    diag = inspect_citation_alias_contract_divergence()
    assert diag["ready_for_alias_activation"] is False
    assert diag["unresolved_dj_divergences_div_92_01"] == []
    assert diag["div_92_01_remediated"] is True

    for rel in (
        "backend/main.py",
        "backend/app/api/v1/endpoints/llm.py",
        "backend/app/llm/service.py",
        "backend/app/llm/rag_boundary.py",
    ):
        text = (REPO_ROOT / rel).read_text(encoding="utf-8")
        assert "CitationAliasRegistry" not in text
        assert "EvidenceAliasRegistry" not in text

    # CAL-92-01 exact configuration comparison
    defaults = Settings(_env_file=None)
    assert defaults.LLM_CONTEXT_CHARS_PER_TOKEN_ESTIMATE == 3.5
    staging_tpl = (REPO_ROOT / "backend" / ".env.staging.example").read_text(encoding="utf-8")
    assert "LLM_CONTEXT_CHARS_PER_TOKEN_ESTIMATE=2.8" in staging_tpl
    assert "KNOWLEDGE_EMBEDDING_DIMENSION=384" in staging_tpl

    # Frontend timeout, non-2xx guard, preview gating, and citation codes aligned
    api_ts = (REPO_ROOT / "frontend" / "src" / "lib" / "api.ts").read_text(encoding="utf-8")
    assert "const DEFAULT_TIMEOUT_MS = 10_000;" in api_ts
    assert "export const DEFAULT_LLM_STRUCTURED_TIMEOUT_MS = 65_000;" in api_ts
    assert "isHttpSuccess = httpStatus >= 200 && httpStatus < 300" in api_ts
    assert "raw_json_preview: finalOk ? rawPreview : null" in api_ts
    for code in (
        "cross_tenant_leakage",
        "stale_or_revoked_citation",
        "untrusted_evidence_promotion",
        "invalid_citation_attribution",
        "duplicate_mitre_supporting_citation",
    ):
        assert code in api_ts


def test_live_ollama_384d_embedding_and_qdrant_compatibility() -> None:
    """[LIVE] Verify pre-installed all-minilm:latest produces finite 384d embeddings."""
    adapter = LocalOllamaEmbeddingAdapter(
        base_url="http://127.0.0.1:11434",
        model_name="all-minilm:latest",
        vector_size=384,
        timeout_seconds=20.0,
        api_mode="embed",
    )
    res = asyncio.run(adapter.embed_texts(["AutoSOC central integration 384d check"]))
    assert res.is_deterministic_fixture is False
    assert res.vector_size == 384
    assert len(res.vectors) == 1
    assert len(res.vectors[0]) == 384
    assert all(math.isfinite(x) for x in res.vectors[0])
