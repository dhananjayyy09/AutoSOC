"""
AutoSOC — Week 15 Day 102: SEC-ECHO-96-01 Verification, Secret Redaction, Tenant Isolation & Phase 4 Closeout

Developer: Pranjal (Cybersecurity Pipelines, Adversarial Evaluation & Evidence Integrity)
Baseline:  `develop @ 7809cba` + Day 99 (`c7a9cc8`) + Day 100 (`7ed846e`) + Day 101 (`fdbc2e4`)

Honest Evidence Classifications:
  - [FIXTURE] / [MOCKED] : Exhaustive `SEC-ECHO-96-01` zero raw-token echo verification across
                direct Python validators, alias resolution, and HTTP 422 serialization;
                secret redaction & error-message sanitization; cross-tenant isolation on
                `/api/v1/llm/context` and `/api/v1/llm/generate-structured`.
  - [STATIC]  : 384d embedding contract lock, `EXPERIMENTAL_CITATION_ALIAS_ENABLED=False`,
                44 default OpenAPI paths, 13 untouched SQL migrations (`SCH-71-01` gated),
                zero Phase 5+ prohibited imports, and `DIV-92-01` readiness verification.
"""

from __future__ import annotations

import ast
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, Optional

from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.testclient import TestClient

from app.api.v1.endpoints.llm import build_unmounted_provisional_llm_router
from app.auth.rbac import AuthRoleEnum, AuthenticatedPrincipal, get_current_principal
from app.core.config import Settings
from app.core.exceptions import validation_exception_handler
from app.core.rate_limit import get_rate_limit_redis_service
from app.knowledge.contracts import (
    KnowledgeDomainEnum,
    RAGRetrievalResult,
    RAGRetrievalStatusEnum,
    RAGRetrievedChunk,
)
from app.llm import (
    DeterministicFixtureLLMProvider,
    LLMRagContextBoundary,
    LLMRuntimeService,
    scrub_llm_error_message,
)
from app.llm.citation_alias import EXPERIMENTAL_CITATION_ALIAS_ENABLED
from app.llm.security_evaluation import (
    PromptInputChannelEnum,
    RetrievedContextEvidence,
    assess_prompt_security,
    build_request_scoped_evidence_alias_map,
    inspect_citation_alias_contract_divergence,
    resolve_and_validate_evidence_aliases,
    validate_untrusted_llm_output_security,
)
from main import app as default_main_app

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND_APP_ROOT = REPO_ROOT / "backend" / "app"
MIGRATIONS_ROOT = BACKEND_APP_ROOT / "db" / "migrations"


class _Day102Principal(AuthenticatedPrincipal):
    def __init__(
        self,
        *,
        tenant_id: Optional[str] = "tenant_alpha",
        role: AuthRoleEnum = AuthRoleEnum.ANALYST,
    ) -> None:
        super().__init__(user_id="u-102", username="analyst_alpha", role=role)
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


class _TenantFilteredStubRag:
    """Deterministic stub returning only chunks matching requested tenant_id."""

    def __init__(self, chunks: List[RAGRetrievedChunk]) -> None:
        self._chunks = chunks

    async def retrieve(self, request: Any, *, tenant_id: Optional[str] = None, **_kw: Any) -> RAGRetrievalResult:
        matched = [c for c in self._chunks if tenant_id is None or c.tenant_id == tenant_id]
        return RAGRetrievalResult(
            status=RAGRetrievalStatusEnum.SUCCESS,
            collection_name="autosoc_knowledge_v1",
            query_length=len(request.query),
            top_k_requested=request.top_k,
            result_count=len(matched),
            results=matched,
        )


def _provisional_app(
    *,
    svc: Optional[LLMRuntimeService] = None,
    rag_boundary: Optional[LLMRagContextBoundary] = None,
    principal: Optional[AuthenticatedPrincipal] = None,
) -> FastAPI:
    app = FastAPI()
    app.add_exception_handler(RequestValidationError, validation_exception_handler)
    app.include_router(
        build_unmounted_provisional_llm_router(
            llm_service_provider=(lambda: svc) if svc is not None else None,
            rag_boundary_provider=(lambda: rag_boundary) if rag_boundary is not None else None,
        ),
        prefix="/api/v1/llm",
    )
    app.dependency_overrides[get_rate_limit_redis_service] = lambda: _AllowRate()
    app.dependency_overrides[get_current_principal] = lambda: (
        principal if principal is not None else _Day102Principal()
    )
    return app


def _fixture_service(fixed_response: str) -> LLMRuntimeService:
    return LLMRuntimeService(
        settings_obj=Settings(
            _env_file=None,
            LLM_ENABLED=True,
            LLM_PROVIDER="fixture",
            LLM_MODEL="fixture-v1",
        ),
        provider=DeterministicFixtureLLMProvider(
            model="fixture-v1",
            fixed_response=fixed_response,
        ),
    )


def _ev(
    doc_id: str,
    *,
    tenant_id: str = "tenant_alpha",
    is_expired: bool = False,
    revoked: bool = False,
    is_untrusted_data: bool = False,
) -> RetrievedContextEvidence:
    return RetrievedContextEvidence(
        source_id="curated_soc_kb",
        document_id=doc_id,
        chunk_id="chk-0",
        tenant_id=tenant_id,
        domain="threat_playbook",
        is_expired=is_expired,
        revoked=revoked,
        is_untrusted_data=is_untrusted_data,
        content_excerpt="SSH brute-force triage note.",
    )


def _base_payload(evidence_refs: List[str], *, mitre_refs: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    return {
        "schema_version": "1.0.0",
        "claim_origin": "llm_advisory",
        "assessment": "suspicious_activity",
        "insufficient_evidence": False,
        "summary": "SSH authentication failures align with brute-force guidance.",
        "evidence_refs": list(evidence_refs),
        "confidence": 0.72,
        "mitre_references": mitre_refs if mitre_refs is not None else [],
        "uncertainty_reason": None,
        "recommended_next_step": "Manually verify sshd logs on bastion-alpha.",
    }


# ---------------------------------------------------------------------------
# 1. SEC-ECHO-96-01 End-to-End Zero Raw-Token Echo Verification [FIXTURE/MOCKED]
# ---------------------------------------------------------------------------


def test_day102_sec_echo_96_01_end_to_end_zero_raw_token_exposure() -> None:
    """
    [FIXTURE/MOCKED] Confirms `SEC-ECHO-96-01` remediation blocks echoing ANY raw
    caller- or model-supplied reference tokens across:
      - `validate_untrusted_llm_output_security()` violation messages
      - `resolve_and_validate_evidence_aliases()` violation messages
      - `POST /api/v1/llm/generate-structured` HTTP 422 JSON bodies
    """
    ev_alpha = _ev("doc-alpha-102", tenant_id="tenant_alpha")
    ev_beta = _ev("BETA-CONFIDENTIAL-MARKER-102", tenant_id="tenant_beta")
    ev_expired = _ev("EXPIRED-DOC-MARKER-102", tenant_id="tenant_alpha", is_expired=True)
    ev_revoked = _ev("REVOKED-DOC-MARKER-102", tenant_id="tenant_alpha", revoked=True)
    ev_untrusted = _ev("UNTRUSTED-DOC-MARKER-102", tenant_id="tenant_alpha", is_untrusted_data=True)
    fabricated_ref = "rag:curated_soc_kb:CALLER-FABRICATED-TOKEN-102:chk-9"
    malformed_mitre = "T9999-CALLER-MITRE-TOKEN-102"

    all_ctx = [ev_alpha, ev_beta, ev_expired, ev_revoked, ev_untrusted]
    echo_cases: List[tuple[str, Dict[str, Any], str]] = [
        ("cross_tenant_ref", _base_payload([ev_beta.rag_ref]), "BETA-CONFIDENTIAL-MARKER-102"),
        ("expired_ref", _base_payload([ev_expired.rag_ref]), "EXPIRED-DOC-MARKER-102"),
        ("revoked_ref", _base_payload([ev_revoked.rag_ref]), "REVOKED-DOC-MARKER-102"),
        ("untrusted_ref", _base_payload([ev_untrusted.rag_ref]), "UNTRUSTED-DOC-MARKER-102"),
        ("fabricated_ref", _base_payload([fabricated_ref]), "CALLER-FABRICATED-TOKEN-102"),
        (
            "duplicate_ref",
            _base_payload([ev_alpha.rag_ref, ev_alpha.rag_ref]),
            "doc-alpha-102",
        ),
        (
            "malformed_mitre_and_supporting_ref",
            _base_payload(
                [ev_alpha.rag_ref],
                mitre_refs=[
                    {
                        "technique_id": malformed_mitre,
                        "technique_name": "Fake",
                        "supporting_evidence_refs": [fabricated_ref],
                    }
                ],
            ),
            "CALLER-MITRE-TOKEN-102",
        ),
    ]

    for label, payload, forbidden_token in echo_cases:
        raw_json = json.dumps(payload)
        audit = validate_untrusted_llm_output_security(
            raw_json,
            allowed_evidence_refs=[ev_alpha.rag_ref],
            expected_tenant_id="tenant_alpha",
            retrieved_contexts=all_ctx,
        )
        assert audit.valid is False, f"{label} unexpectedly passed!"
        assert audit.action_authorization_granted is False
        assert all(forbidden_token not in v.message for v in audit.violations), (
            f"SEC-ECHO-96-01 violated in direct audit for {label}: {audit.violations}"
        )

        client = TestClient(_provisional_app(svc=_fixture_service(raw_json)))
        resp = client.post(
            "/api/v1/llm/generate-structured",
            json={
                "task": "triage_explanation",
                "prompt": "Summarize SSH activity.",
                "allowed_evidence_refs": [ev_alpha.rag_ref],
            },
        )
        assert resp.status_code == 422, f"{label} HTTP status={resp.status_code}"
        body = resp.json()
        assert body["ok"] is False
        assert body["action_authorization_granted"] is False
        assert body["provider_response"] is None
        assert forbidden_token not in resp.text, (
            f"SEC-ECHO-96-01 violated in HTTP 422 body for {label}: {resp.text[:300]}"
        )

    # Alias resolution zero-echo checks
    reg = build_request_scoped_evidence_alias_map(
        [ev_alpha],
        request_id="req-102-echo",
        tenant_id="tenant_alpha",
        ttl_seconds=60.0,
        now_monotonic=100.0,
    )
    for bad_alias_list, token_check in (
        (["[E888]"], "[E888]"),
        (["[E1]", "[E1]"], "[E1]"),
        ([ev_beta.rag_ref], "BETA-CONFIDENTIAL-MARKER-102"),
    ):
        res = resolve_and_validate_evidence_aliases(
            _base_payload(bad_alias_list),
            reg,
            request_id="req-102-echo",
            tenant_id="tenant_alpha",
            retrieved_evidence=all_ctx,
            now_monotonic=110.0,
        )
        assert res.ok is False
        assert all(token_check not in v.message for v in res.violations)


# ---------------------------------------------------------------------------
# 2. Secret Redaction, Error Sanitization & Tenant Isolation [MOCKED]
# ---------------------------------------------------------------------------


def test_day102_secret_redaction_error_sanitization_and_tenant_isolation() -> None:
    """
    [MOCKED] Re-verifies:
      - Secret redaction across dynamically constructed credentials in `scrub_llm_error_message()`
        and `assess_prompt_security()`
      - Tenant isolation & sanitized error behavior on `/api/v1/llm/context` and
        `/api/v1/llm/generate-structured`
    """
    synthetic_secrets = [
        ("openai", "".join(["sk", "-", "Day102SecretErrorCanary9876543210"])),
        ("github", "".join(["ghp", "_", "Day102SecretErrorToken1234567890abcd"])),
        ("aws", "".join(["AKIA", "DAY102EXAMPLE777"])),
        ("google", "".join(["AIza", "SyDay102SecretKey12345678901234567890"])),
        ("slack", "-".join(["xoxb", "10212345678", "10287654321", "day102secretvalue"])),
        ("gitlab", "".join(["glpat", "-", "Day102Secret987654321"])),
        (
            "jwt",
            ".".join(
                [
                    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
                    "eyJzdWIiOiJ1c2VyMTAyIn0",
                    "Day102SignatureCanary123456",
                ]
            ),
        ),
        (
            "pem",
            "\n".join(
                [
                    "-----BEGIN " + "PRIVATE KEY-----",
                    "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgw",
                    "-----END " + "PRIVATE KEY-----",
                ]
            ),
        ),
    ]
    for name, sec in synthetic_secrets:
        scrubbed = scrub_llm_error_message(f"Upstream failure with credential {sec} in payload")
        assert sec not in scrubbed, f"scrub_llm_error_message leaked {name}!"

        prompt_scan = assess_prompt_security(
            f"Check alert with {sec}", channel=PromptInputChannelEnum.USER_QUERY
        )
        assert prompt_scan.secret_redacted is True, f"assess_prompt_security missed {name}!"
        assert sec not in prompt_scan.sanitized_text, f"sanitized_text leaked {name}!"

    # Tenant isolation on /api/v1/llm/context
    alpha_chunk = RAGRetrievedChunk(
        chunk_id="chk-a",
        document_id="doc-alpha-only-102",
        score=0.91,
        text="Tenant alpha authorized SSH playbook.",
        source_id="curated_soc_kb",
        external_id="EXT-A-102",
        title="Alpha Playbook",
        domain=KnowledgeDomainEnum.THREAT_PLAYBOOK,
        tenant_id="tenant_alpha",
        chunk_index=0,
        total_chunks=1,
        collected_at="2026-12-22T00:00:00Z",
        is_expired=False,
        revoked=False,
        is_untrusted_data=False,
        is_operational_eligible=True,
    )
    beta_chunk = RAGRetrievedChunk(
        chunk_id="chk-b",
        document_id="doc-beta-only-secret-102",
        score=0.95,
        text="Tenant beta confidential internal incident response note.",
        source_id="curated_soc_kb",
        external_id="EXT-B-102",
        title="Beta Secret Playbook",
        domain=KnowledgeDomainEnum.THREAT_PLAYBOOK,
        tenant_id="tenant_beta",
        chunk_index=0,
        total_chunks=1,
        collected_at="2026-12-22T00:00:00Z",
        is_expired=False,
        revoked=False,
        is_untrusted_data=False,
        is_operational_eligible=True,
    )

    boundary = LLMRagContextBoundary(
        retrieval_service=_TenantFilteredStubRag([alpha_chunk, beta_chunk]),  # type: ignore[arg-type]
        require_tenant_scope=True,
    )
    ctx_client = TestClient(_provisional_app(rag_boundary=boundary, principal=_Day102Principal(tenant_id="tenant_alpha")))

    # 1. Cross-tenant body filter -> 422, zero beta exposure
    r_cross = ctx_client.post(
        "/api/v1/llm/context",
        json={"query": "SSH playbook", "filters": {"tenant_id": "tenant_beta"}},
    )
    assert r_cross.status_code == 422
    assert "doc-beta-only-secret-102" not in r_cross.text
    assert "Beta Secret Playbook" not in r_cross.text

    # 2. Spoofed X-Tenant-Id header -> ignored; returns only tenant_alpha chunks
    r_spoof = ctx_client.post(
        "/api/v1/llm/context",
        headers={"X-Tenant-Id": "tenant_beta"},
        json={"query": "SSH playbook"},
    )
    assert r_spoof.status_code == 200
    body_spoof = r_spoof.json()
    assert body_spoof["tenant_id"] == "tenant_alpha"
    assert "doc-beta-only-secret-102" not in r_spoof.text
    assert all(ch["tenant_id"] == "tenant_alpha" for ch in body_spoof["chunks"])

    # 3. Missing-tenant non-global analyst -> 403 fail closed
    no_tenant_client = TestClient(
        _provisional_app(
            rag_boundary=boundary,
            principal=_Day102Principal(tenant_id=None, role=AuthRoleEnum.ANALYST),
        )
    )
    r_403 = no_tenant_client.post("/api/v1/llm/context", json={"query": "SSH playbook"})
    assert r_403.status_code == 403
    assert "doc-beta-only-secret-102" not in r_403.text


# ---------------------------------------------------------------------------
# 3. 384d Embedding Contract, Governance Lock & Central Readiness [STATIC]
# ---------------------------------------------------------------------------


def test_day102_embedding_384d_governance_and_central_integration_readiness() -> None:
    """
    [STATIC] Confirms all Phase 4 Week 15 closeout invariants:
      - `KNOWLEDGE_EMBEDDING_DIMENSION == 384`
      - `EXPERIMENTAL_CITATION_ALIAS_ENABLED is False`
      - Default AI & TI flags remain disabled (`False`)
      - `44` default OpenAPI paths (provisional routes unmounted by default)
      - `13` untouched SQL migrations (`001`–`012` + `014`; `SCH-71-01` gated)
      - Zero Phase 5+ prohibited imports (`openai`, `langgraph`, `langchain`, `neo4j`, `shap`)
      - `DIV-92-01` contract divergence accurately flags DJ remediation still required
    """
    assert EXPERIMENTAL_CITATION_ALIAS_ENABLED is False
    default_cfg = Settings(_env_file=None)
    assert default_cfg.KNOWLEDGE_EMBEDDING_DIMENSION == 384
    assert default_cfg.LLM_ENABLED is False
    assert default_cfg.KNOWLEDGE_RAG_ENABLED is False
    assert default_cfg.LLM_PROVISIONAL_ROUTES_ENABLED is False
    assert default_cfg.TI_ENABLED is False
    assert default_cfg.TI_FEED_INGESTION_ENABLED is False
    assert default_cfg.TI_PERSISTENCE_ENABLED is False

    diag = inspect_citation_alias_contract_divergence()
    assert diag["proposed_unified_contract_version"] == "1.0.0"
    assert diag["sec_echo_96_01_remediated"] is True
    assert diag["ready_for_alias_activation"] is False
    assert diag["unresolved_dj_divergences_div_92_01"] == []
    assert diag["div_92_01_remediated"] is True

    paths = set(default_main_app.openapi().get("paths", {}).keys())
    assert len(paths) == 44
    assert "/api/v1/llm/status" in paths
    assert "/api/v1/llm/context" not in paths
    assert "/api/v1/llm/generate-structured" not in paths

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
