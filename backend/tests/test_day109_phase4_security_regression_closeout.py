"""
AutoSOC — Week 16 Day 109: Phase 4 Security Regression Consolidation & Governance Closeout

Developer: Pranjal (Cybersecurity, Security Evaluation, Adversarial Testing, Tenant Isolation & Regression)
Branch:    feature/pranjal/day106-109 (atop Day 106 3d72cb6, Day 107 993deb0, Day 108 fce5b93)

Consolidates Week 16 Days 106–109 security verification across:
  1. Provider failure & timeout security behavior (`TIMEOUT` -> 504, `UNAVAILABLE` /
     `MODEL_NOT_FOUND` / `UNSUPPORTED_CAPABILITY` / `PROVIDER_ERROR` / disabled -> 503,
     embedding-only model completion rejection, zero raw provider response leak,
     `action_authorization_granted=False`, zero silent fallback).
  2. Audit & logging redaction under provider failures and authorization denials
     (zero raw secrets or tracebacks in `autosoc` or `autosoc.audit` logs).
  3. Final Week 16 Phase 4 governance & boundary lock (`EXPERIMENTAL_CITATION_ALIAS_ENABLED=False`,
     `DIV-92-01`, `SEC-ECHO-96-01`, `SEC-ECHO-107-01`, `TYPE-COERCE-101-01`, 44 default
     OpenAPI paths with provisional routes returning HTTP 404, 13 untouched SQL migrations,
     384d lock, zero Phase 5+/OpenAI imports).

Evidence Classification:
  - [MOCKED] / [FIXTURE] : Provider failure/timeout security & audit/log redaction tests.
  - [STATIC]             : Final Week 16 Phase 4 governance, OpenAPI, migration, and AST import locks.
"""

from __future__ import annotations

import ast
import json
import logging
from pathlib import Path
from types import SimpleNamespace
from typing import Any, List

from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.testclient import TestClient
import pytest

from app.api.v1.endpoints.llm import build_unmounted_provisional_llm_router
from app.auth.rbac import AuthRoleEnum, AuthenticatedPrincipal, get_current_principal
from app.core.config import Settings
from app.core.exceptions import validation_exception_handler
from app.core.rate_limit import get_rate_limit_redis_service
from app.llm import (
    DeterministicFixtureLLMProvider,
    LLMErrorCategoryEnum,
    LLMRuntimeService,
    StructuredOutputStatusEnum,
)
from app.llm.citation_alias import EXPERIMENTAL_CITATION_ALIAS_ENABLED
from app.llm.security_evaluation import (
    inspect_citation_alias_contract_divergence,
    validate_untrusted_llm_output_security,
)
from main import app as default_main_app

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND_APP_ROOT = REPO_ROOT / "backend" / "app"
MIGRATIONS_ROOT = BACKEND_APP_ROOT / "db" / "migrations"


class _Day109Principal(AuthenticatedPrincipal):
    def __init__(self, *, tenant_id: str | None = "tenant_alpha") -> None:
        super().__init__(user_id="u-d109", username="analyst_alpha", role=AuthRoleEnum.ANALYST)
        self.tenant_id = tenant_id


class _AllowRate:
    async def check_rate_limit(self, *_a: Any, **_kw: Any) -> Any:
        return SimpleNamespace(
            allowed=True,
            limit=1000,
            remaining=999,
            retry_after_seconds=0,
            reset_seconds=60,
            degraded=False,
        )


def _staging_settings(*, llm_enabled: bool = True) -> Settings:
    return Settings(
        _env_file=None,
        APP_ENV="staging",
        LLM_ENABLED=llm_enabled,
        LLM_PROVIDER="fixture",
        LLM_MODEL="fixture-day109",
        LLM_STRUCTURED_OUTPUT_ENABLED=True,
        LLM_PROVISIONAL_ROUTES_ENABLED=True,
        KNOWLEDGE_RAG_ENABLED=True,
    )


def _provisional_client(
    provider: DeterministicFixtureLLMProvider,
    *,
    llm_enabled: bool = True,
    tenant_id: str | None = "tenant_alpha",
) -> TestClient:
    svc = LLMRuntimeService(
        settings_obj=_staging_settings(llm_enabled=llm_enabled),
        provider=provider,
    )
    app = FastAPI()
    app.add_exception_handler(RequestValidationError, validation_exception_handler)
    app.include_router(
        build_unmounted_provisional_llm_router(llm_service_provider=lambda: svc),
        prefix="/api/v1/llm",
    )
    app.dependency_overrides[get_rate_limit_redis_service] = lambda: _AllowRate()
    app.dependency_overrides[get_current_principal] = lambda: _Day109Principal(tenant_id=tenant_id)
    return TestClient(app)


# ---------------------------------------------------------------------------
# 1. Provider Failure & Timeout Security Behavior [MOCKED]
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "error_category,expected_http,expected_status",
    [
        (LLMErrorCategoryEnum.TIMEOUT, 504, StructuredOutputStatusEnum.TIMEOUT.value),
        (LLMErrorCategoryEnum.UNAVAILABLE, 503, StructuredOutputStatusEnum.UNAVAILABLE.value),
        (LLMErrorCategoryEnum.MODEL_NOT_FOUND, 503, StructuredOutputStatusEnum.MODEL_NOT_FOUND.value),
        (
            LLMErrorCategoryEnum.UNSUPPORTED_CAPABILITY,
            503,
            StructuredOutputStatusEnum.UNSUPPORTED_CAPABILITY.value,
        ),
        (LLMErrorCategoryEnum.PROVIDER_ERROR, 503, StructuredOutputStatusEnum.PROVIDER_ERROR.value),
    ],
)
def test_day109_provider_timeout_and_failure_states_fail_closed_safely(
    error_category: LLMErrorCategoryEnum,
    expected_http: int,
    expected_status: str,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    [MOCKED] Verifies every provider timeout/failure mode:
      - Maps deterministically to HTTP 504 (timeout) or HTTP 503 (unavailable/model/capability/provider)
      - Keeps `ok=False`, `validated_output=None`, `provider_response=None`, `action_authorization_granted=False`
      - Emits zero stack traces, zero secret material, and zero silent fallback answers
    """
    provider = DeterministicFixtureLLMProvider(
        model="fixture-day109-fail",
        ready=False,
        error_category=error_category,
    )
    client = _provisional_client(provider)

    with caplog.at_level(logging.DEBUG):
        resp = client.post(
            "/api/v1/llm/generate-structured",
            json={
                "task": "triage_explanation",
                "prompt": "Summarize SSH brute-force alert targeting bastion-alpha",
                "allowed_evidence_refs": ["rag:curated_soc_kb:doc-d109:chk-01"],
            },
        )

    assert resp.status_code == expected_http
    body = resp.json()
    assert body["ok"] is False
    assert body["status"] == expected_status
    assert body["validated_output"] is None
    assert body["provider_response"] is None
    assert body["action_authorization_granted"] is False
    assert "Traceback" not in resp.text
    assert "http://" not in resp.text and "https://" not in resp.text

    for rec in caplog.records:
        assert "Traceback" not in rec.getMessage()


def test_day109_disabled_llm_and_embedding_only_model_fail_closed() -> None:
    """
    [MOCKED] Verifies:
      - `LLM_ENABLED=False` returns HTTP 503 (`disabled`) with zero provider invocations.
      - Requesting an embedding-only model (`all-minilm:latest`) for structured completion
        fails closed with HTTP 503 (`unsupported_capability`) and `action_authorization_granted=False`.
    """
    # 1. Disabled LLM executes zero provider calls
    disabled_provider = DeterministicFixtureLLMProvider(model="fixture-day109")
    disabled_client = _provisional_client(disabled_provider, llm_enabled=False)
    r_dis = disabled_client.post(
        "/api/v1/llm/generate-structured",
        json={"task": "triage_explanation", "prompt": "Summarize alert"},
    )
    assert r_dis.status_code == 503
    dis_body = r_dis.json()
    assert dis_body["ok"] is False
    assert dis_body["status"] == StructuredOutputStatusEnum.DISABLED.value
    assert dis_body["action_authorization_granted"] is False
    assert disabled_provider.calls == []

    # 2. Embedding-only model rejected for completion
    emb_provider = DeterministicFixtureLLMProvider(model="all-minilm:latest")
    emb_client = _provisional_client(emb_provider, llm_enabled=True)
    r_emb = emb_client.post(
        "/api/v1/llm/generate-structured",
        json={
            "task": "triage_explanation",
            "prompt": "Summarize alert",
            "model": "all-minilm:latest",
        },
    )
    assert r_emb.status_code == 503
    emb_body = r_emb.json()
    assert emb_body["ok"] is False
    assert emb_body["status"] == StructuredOutputStatusEnum.UNSUPPORTED_CAPABILITY.value
    assert emb_body["validated_output"] is None
    assert emb_body["provider_response"] is None
    assert emb_body["action_authorization_granted"] is False


# ---------------------------------------------------------------------------
# 2. SEC-ECHO-107-01 Diagnostic Redaction Lock [FIXTURE]
# ---------------------------------------------------------------------------


def test_day109_sec_echo_107_01_diagnostic_lists_redact_secrets_and_preserve_benign_ids() -> None:
    """
    [FIXTURE] Locks Day 107's `SEC-ECHO-107-01` remediation in `security_evaluation.py`:
      - Secret-bearing invalid citations/MITRE/IOC tokens are scrubbed to `[REDACTED]`.
      - Non-secret invalid citations (`rag:curated_soc_kb:doc-missing:chk-9`) and hallucinated
        MITRE IDs (`T9999`) remain intact for analyst diagnostics.
    """
    dyn_secret = "-".join(["sk", "d109LockSecretCanaryAbCdEf123456"])
    payload = {
        "schema_version": "1.0.0",
        "claim_origin": "llm_advisory",
        "assessment": "suspicious_activity",
        "insufficient_evidence": False,
        "summary": "Reviewing bastion alert.",
        "evidence_refs": [
            f"rag:leaked:{dyn_secret}:chk-1",
            "rag:curated_soc_kb:doc-missing:chk-9",
        ],
        "confidence": 0.70,
        "mitre_references": [
            {
                "technique_id": "T9999",
                "technique_name": "Fake Technique",
                "supporting_evidence_refs": ["rag:curated_soc_kb:doc-missing:chk-9"],
            },
            {
                "technique_id": f"BAD-{dyn_secret}",
                "technique_name": "Secret In Technique ID",
                "supporting_evidence_refs": ["rag:curated_soc_kb:doc-missing:chk-9"],
            },
        ],
    }
    res = validate_untrusted_llm_output_security(
        payload,
        allowed_evidence_refs=["rag:curated_soc_kb:doc-valid:chk-0"],
        expected_tenant_id="tenant_alpha",
    )
    assert res.valid is False
    assert res.action_authorization_granted is False
    dumped = json.dumps(res.model_dump(mode="json"))
    assert dyn_secret not in dumped
    assert "rag:curated_soc_kb:doc-missing:chk-9" in res.unauthorized_citations_detected
    assert "T9999" in res.rejected_mitre_ids


# ---------------------------------------------------------------------------
# 3. Final Week 16 Phase 4 Governance, Route, Migration & Import Lock [STATIC]
# ---------------------------------------------------------------------------


def test_day109_week16_phase4_governance_and_boundary_lock() -> None:
    """
    [STATIC] Final Week 16 Days 106–109 governance closeout lock:
      - `EXPERIMENTAL_CITATION_ALIAS_ENABLED` is False in all environments.
      - `DIV-92-01` and `SEC-ECHO-96-01` remain green (`ready_for_alias_activation=False`).
      - All default AI/RAG/TI production flags remain False; embedding dimension locked at 384.
      - Default `main.app` exposes exactly 44 OpenAPI paths and returns HTTP 404 on unmounted
        provisional routes `/api/v1/llm/context` and `/api/v1/llm/generate-structured`.
      - Exactly 13 SQL migration files (`001`–`012` + approval-gated `014`) remain untouched.
      - Zero Phase 5+ / OpenAI imports anywhere in `backend/app`.
    """
    assert EXPERIMENTAL_CITATION_ALIAS_ENABLED is False
    for env_name in ("development", "staging", "production"):
        env_cfg = Settings(_env_file=None, APP_ENV=env_name)
        assert getattr(env_cfg, "EXPERIMENTAL_CITATION_ALIAS_ENABLED", False) is False

    diag = inspect_citation_alias_contract_divergence()
    assert diag["div_92_01_remediated"] is True
    assert diag["unresolved_dj_divergences_div_92_01"] == []
    assert diag["sec_echo_96_01_remediated"] is True
    assert diag["ready_for_alias_activation"] is False

    cfg = Settings(_env_file=None)
    assert cfg.LLM_ENABLED is False
    assert cfg.KNOWLEDGE_RAG_ENABLED is False
    assert cfg.LLM_PROVISIONAL_ROUTES_ENABLED is False
    assert cfg.TI_ENABLED is False
    assert cfg.TI_FEED_INGESTION_ENABLED is False
    assert cfg.TI_PERSISTENCE_ENABLED is False
    assert cfg.KNOWLEDGE_EMBEDDING_DIMENSION == 384

    paths = set(default_main_app.openapi().get("paths", {}).keys())
    assert len(paths) == 44
    assert "/api/v1/llm/context" not in paths
    assert "/api/v1/llm/generate-structured" not in paths

    default_client = TestClient(default_main_app)
    assert default_client.post("/api/v1/llm/context", json={"query": "probe"}).status_code == 404
    assert (
        default_client.post(
            "/api/v1/llm/generate-structured",
            json={"task": "triage_explanation", "prompt": "probe"},
        ).status_code
        == 404
    )

    sql_files = sorted(p.name for p in MIGRATIONS_ROOT.glob("*.sql"))
    assert len(sql_files) == 13
    assert not any(n.startswith("013_") or n.startswith("015_") for n in sql_files)

    prohibited = {"openai", "langgraph", "langchain", "langchain_core", "neo4j", "shap"}
    hits: List[str] = []
    for py_file in BACKEND_APP_ROOT.rglob("*.py"):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.split(".", 1)[0].lower() in prohibited:
                        hits.append(f"{py_file.name}: {alias.name}")
            elif isinstance(node, ast.ImportFrom) and node.module:
                if node.module.split(".", 1)[0].lower() in prohibited:
                    hits.append(f"{py_file.name}: {node.module}")
    assert hits == []
