"""
AutoSOC — DJ Week 15 Days 99–102 Backend Reliability, Error Sanitization & Resilience Tests.

Day 99 (`SEC-ECHO-96-01`):
  - Verifies zero raw reflection of malicious, malformed, Unicode/Bidi, oversized,
    secret-bearing, or cross-tenant-looking reference tokens, extra JSON keys,
    malformed MITRE identifiers, or duplicate/unknown alias tokens in API
    `validation_errors[].message`, `field`, or logs.
"""

from __future__ import annotations

import asyncio
import json
import logging
from unittest.mock import patch

from fastapi import FastAPI
from fastapi.testclient import TestClient
import httpx

from app.api.v1.endpoints import llm as llm_ep
from app.auth.rbac import AuthRoleEnum, AuthenticatedPrincipal, get_current_principal
from app.core.config import Settings
from app.core.rate_limit import get_rate_limit_redis_service
from app.knowledge.contracts import EmbeddingDimensionMismatchError
from app.knowledge.embeddings import LocalOllamaEmbeddingAdapter
from app.llm import (
    DeterministicFixtureLLMProvider,
    LLMErrorCategoryEnum,
    LLMGenerationRequest,
    LLMMessage,
    LLMProviderStatusEnum,
    LLMRuntimeService,
    OllamaLLMProvider,
)
from app.llm.contracts import validate_llm_analysis_output
from app.llm.security_evaluation import (
    RetrievedContextEvidence,
    _build_synthetic_analysis_request_for_audit,
    build_request_scoped_evidence_alias_map,
    resolve_and_validate_evidence_aliases,
    validate_untrusted_llm_output_security,
)
from app.services.redis_client import RedisRateLimitOutcome


class _AllowAllLimiter:
    async def check_rate_limit(self, scope_key: str, *, limit: int, window_seconds: int = 60, **_: object) -> RedisRateLimitOutcome:
        return RedisRateLimitOutcome(allowed=True, checked=True, remaining=limit)


def _secret_canary() -> str:
    return "".join(["s", "k", "-", "D99EchoCanary1234567890"])


def test_day99_sec_echo_96_01_invalid_refs_never_reflected_in_api_or_logs(caplog: object) -> None:
    secret_tok = _secret_canary()
    adversarial_refs = [
        ("cross_tenant_marker", "BETA_SECRET_99ECHO_XYZ_TOKEN"),
        ("malicious_sql", "rag:x'; DROP TABLE alerts; --"),
        ("unicode_bidi", "rag:\u202e\u200b\u0662malformed_unicode_ref"),
        ("oversized_ref", "OVERSIZED_REF_" + ("A" * 400)),
        ("secret_ref", secret_tok),
    ]
    allowed_ref = "rag:curated_soc_kb:doc-alpha-99:chunk-alpha-99"
    cross_tenant_ref = "rag:curated_soc_kb:doc-beta-secret:chunk-beta-99"

    for label, bad_ref in adversarial_refs:
        model_json = json.dumps(
            {
                "assessment": "suspicious_activity",
                "insufficient_evidence": False,
                "summary": "Review bastion-01 authentication failures.",
                "evidence_refs": [bad_ref],
                "confidence": 0.6,
            }
        )
        svc = LLMRuntimeService(
            provider=DeterministicFixtureLLMProvider(model="fixture-d99", fixed_response=model_json),
            settings_obj=Settings(_env_file=None, LLM_ENABLED=True, LLM_MODEL="fixture-d99"),
        )
        app = FastAPI()
        app.include_router(
            llm_ep.build_unmounted_provisional_llm_router(llm_service_provider=lambda: svc),
            prefix="/api/v1/llm",
        )
        app.dependency_overrides[get_current_principal] = lambda: AuthenticatedPrincipal(
            user_id="dj-d99", username="dj_analyst", role=AuthRoleEnum.ANALYST, tenant_id="tenant-alpha"
        )
        app.dependency_overrides[get_rate_limit_redis_service] = lambda: _AllowAllLimiter()

        with caplog.at_level(logging.INFO):  # type: ignore[union-attr]
            resp = TestClient(app).post(
                "/api/v1/llm/generate-structured",
                json={
                    "task": "triage_explanation",
                    "prompt": "Analyze SSH failures using allowed ref.",
                    "allowed_evidence_refs": [allowed_ref],
                },
            )
        assert resp.status_code == 422, f"{label}: expected 422, got {resp.status_code}"
        body = resp.json()
        assert body["provider_response"] is None
        assert body["action_authorization_granted"] is False
        assert len(body["validation_errors"]) >= 1
        serialized = json.dumps(body["validation_errors"])
        for needle in (bad_ref, "BETA_SECRET_99ECHO_XYZ_TOKEN", "DROP TABLE", "malformed_unicode_ref", "A" * 40, secret_tok):
            assert needle not in serialized, f"{label}: reflected raw input {needle!r} in {serialized}"
            assert needle not in caplog.text, f"{label}: leaked raw input into logs"  # type: ignore[union-attr]
        assert "invalid_citation_attribution" in serialized or "day12_contract:invalid_identifier" in serialized

    # Verify cross-tenant, stale/revoked, and untrusted branches also never reflect raw ref IDs.
    retrieved_ctx = [
        RetrievedContextEvidence(
            source_id="curated_soc_kb",
            document_id="doc-beta-secret",
            chunk_id="chunk-beta-99",
            tenant_id="tenant-beta",
            domain="threat_playbook",
            content_excerpt="beta-only",
            is_expired=False,
            revoked=False,
            is_untrusted_data=False,
        ),
        RetrievedContextEvidence(
            source_id="curated_soc_kb",
            document_id="doc-stale-99",
            chunk_id="chunk-stale-99",
            tenant_id="tenant-alpha",
            domain="threat_playbook",
            content_excerpt="expired",
            is_expired=True,
            revoked=False,
            is_untrusted_data=False,
        ),
        RetrievedContextEvidence(
            source_id="curated_soc_kb",
            document_id="doc-untrusted-99",
            chunk_id="chunk-untrusted-99",
            tenant_id="tenant-alpha",
            domain="threat_playbook",
            content_excerpt="untrusted",
            is_expired=False,
            revoked=False,
            is_untrusted_data=True,
        ),
    ]
    raw_multi = json.dumps(
        {
            "assessment": "suspicious_activity",
            "insufficient_evidence": False,
            "summary": "Review evidence.",
            "evidence_refs": [
                cross_tenant_ref,
                "rag:curated_soc_kb:doc-stale-99:chunk-stale-99",
                "rag:curated_soc_kb:doc-untrusted-99:chunk-untrusted-99",
            ],
            "confidence": 0.5,
        }
    )
    audit = validate_untrusted_llm_output_security(
        raw_multi,
        retrieved_contexts=retrieved_ctx,
        expected_tenant_id="tenant-alpha",
    )
    assert audit.valid is False
    codes = {v.code for v in audit.violations}
    assert {"cross_tenant_leakage", "stale_or_revoked_citation", "untrusted_evidence_promotion"}.issubset(codes)
    msg_blob = " ".join(v.message for v in audit.violations)
    for leaked in ("doc-beta-secret", "doc-stale-99", "doc-untrusted-99"):
        assert leaked not in msg_blob


def test_day99_contracts_mitre_extra_keys_and_alias_errors_do_not_echo_raw_tokens() -> None:
    secret_key = "extra_key_" + _secret_canary()
    bad_mitre = "BAD_MITRE_REF_" + _secret_canary()

    # Day 12 canonical contract validator
    req = _build_synthetic_analysis_request_for_audit(
        allowed_evidence_refs=["rag:curated_soc_kb:doc-1:chunk-1"],
        has_authoritative_evidence=True,
        has_conflicting_evidence=False,
        require_uncertainty_when_insufficient=True,
    )
    res_d12 = validate_llm_analysis_output(
        {
            "assessment": "suspicious_activity",
            "insufficient_evidence": False,
            "summary": "Check host logs.",
            "evidence_refs": ["UNTRUSTED_RAW_REF_99"],
        },
        req,
    )
    assert res_d12.valid is False
    assert "UNTRUSTED_RAW_REF_99" not in json.dumps([e.model_dump() for e in res_d12.errors])

    # Malformed MITRE ID + arbitrary secret-bearing extra key + duplicate supporting ref
    payload = json.dumps(
        {
            "assessment": "uncertain",
            "insufficient_evidence": True,
            "uncertainty_reason": "Need manual verification.",
            "summary": "Review telemetry.",
            "evidence_refs": [],
            "mitre_references": [
                {
                    "technique_id": bad_mitre,
                    "supporting_evidence_refs": ["SUP_SECRET_DUP_99", "SUP_SECRET_DUP_99"],
                }
            ],
            secret_key: "ignored",
        }
    )
    audit = validate_untrusted_llm_output_security(payload, expected_tenant_id="tenant-alpha")
    assert audit.valid is False
    codes = {v.code for v in audit.violations}
    assert {"invalid_mitre_technique_syntax", "unknown_extra_field", "duplicate_mitre_supporting_citation"}.issubset(codes)
    blob = json.dumps([v.model_dump() for v in audit.violations])
    for leaked in (secret_key, bad_mitre, "SUP_SECRET_DUP_99", _secret_canary()):
        assert leaked not in blob

    # Strict alias resolver duplicate/unknown messages omit raw token strings
    ev = RetrievedContextEvidence(
        source_id="curated_soc_kb",
        document_id="doc-a",
        chunk_id="chunk-a",
        tenant_id="tenant-alpha",
        domain="threat_playbook",
        content_excerpt="Playbook text",
        is_expired=False,
        revoked=False,
        is_untrusted_data=False,
    )
    reg = build_request_scoped_evidence_alias_map(
        [ev], request_id="req-day99-01", tenant_id="tenant-alpha", ttl_seconds=60.0
    )
    alias_res = resolve_and_validate_evidence_aliases(
        {
            "assessment": "suspicious_activity",
            "insufficient_evidence": False,
            "summary": "Review evidence.",
            "evidence_refs": ["[E1]", "[E1]", "[E99]"],
            "confidence": 0.6,
        },
        reg,
        request_id="req-day99-01",
        tenant_id="tenant-alpha",
        retrieved_evidence=[ev],
    )
    assert alias_res.ok is False
    alias_blob = " ".join(v.message for v in alias_res.violations)
    assert "[E1]" not in alias_blob
    assert "[E99]" not in alias_blob
    assert {"duplicate_evidence_alias", "unknown_evidence_alias"}.issubset({v.code for v in alias_res.violations})


# ---------------------------------------------------------------------------
# Day 100 — Runtime & Provider Resilience (ENV-89-01, RAM-HOST-01)
# ---------------------------------------------------------------------------


def test_day100_missing_model_embedding_only_and_768d_mismatch_rejected() -> None:
    # 1. Missing completion model produces explicit ERROR + MODEL_NOT_FOUND category
    missing_prov = OllamaLLMProvider(
        base_url="http://127.0.0.1:11434", model="uninstalled-model:99b", timeout_seconds=5.0
    )

    async def _tags_without_target(self: object, url: str, **kwargs: object) -> httpx.Response:
        return httpx.Response(
            200,
            json={"models": [{"name": "all-minilm:latest"}, {"name": "llama3.2:1b"}]},
            request=httpx.Request("GET", url),
        )

    with patch.object(httpx.AsyncClient, "get", _tags_without_target):
        st_missing = asyncio.run(missing_prov.check_readiness())
    assert st_missing.status == LLMProviderStatusEnum.ERROR
    assert st_missing.error is not None
    assert st_missing.error.category == LLMErrorCategoryEnum.MODEL_NOT_FOUND
    assert st_missing.available is False
    assert st_missing.provider_available is True
    assert st_missing.model_available is False
    assert st_missing.inference_verified is False

    # 2. Embedding-only model rejected before calling /api/chat
    chat_calls = []

    async def _tags_with_embed(self: object, url: str, **kwargs: object) -> httpx.Response:
        return httpx.Response(
            200,
            json={"models": [{"name": "all-minilm:latest"}]},
            request=httpx.Request("GET", url),
        )

    async def _show_embed_only(self: object, url: str, **kwargs: object) -> httpx.Response:
        if url.endswith("/api/chat"):
            chat_calls.append(url)
        return httpx.Response(
            200,
            json={
                "details": {"family": "bert", "parameter_size": "23M"},
                "capabilities": ["embedding"],
                "model_info": {"bert.embedding_length": 384, "bert.context_length": 512},
            },
            request=httpx.Request("POST", url),
        )

    emb_prov = OllamaLLMProvider(
        base_url="http://127.0.0.1:11434", model="all-minilm:latest", timeout_seconds=5.0
    )
    with patch.object(httpx.AsyncClient, "get", _tags_with_embed), patch.object(
        httpx.AsyncClient, "post", _show_embed_only
    ):
        st_emb = asyncio.run(emb_prov.check_readiness(probe_metadata=True))
    assert st_emb.model_available is True
    assert st_emb.model_supports_completion is False
    assert st_emb.status == LLMProviderStatusEnum.ERROR
    assert st_emb.error is not None
    assert st_emb.error.category == LLMErrorCategoryEnum.UNSUPPORTED_CAPABILITY
    assert chat_calls == []

    # 3. 768d embedding vector rejected cleanly against 384d collection config
    async def _fake_768_embed(self: object, url: str, **kwargs: object) -> httpx.Response:
        return httpx.Response(
            200,
            json={"model": "nomic-embed-text:latest", "embeddings": [[0.01] * 768]},
            request=httpx.Request("POST", url),
        )

    adapter = LocalOllamaEmbeddingAdapter(
        base_url="http://127.0.0.1:11434",
        model_name="nomic-embed-text:latest",
        vector_size=384,
        timeout_seconds=5.0,
        api_mode="embed",
    )
    with patch.object(httpx.AsyncClient, "post", _fake_768_embed):
        try:
            asyncio.run(adapter.embed_texts(["test 768d mismatch"]))
            raise AssertionError("Expected EmbeddingDimensionMismatchError for 768 != 384")
        except EmbeddingDimensionMismatchError as exc:
            assert exc.expected_dimension == 384
            assert exc.observed_dimension == 768


def test_day100_restart_recovery_bad_alloc_and_live_ollama_inventory() -> None:
    import math

    prov = OllamaLLMProvider(
        base_url="http://127.0.0.1:11434", model="llama3.2:latest", timeout_seconds=5.0, num_ctx=2048
    )

    async def _down(self: object, url: str, **kwargs: object) -> httpx.Response:
        raise httpx.ConnectError("refused", request=httpx.Request("GET", url))

    async def _up_missing(self: object, url: str, **kwargs: object) -> httpx.Response:
        return httpx.Response(200, json={"models": [{"name": "all-minilm:latest"}]}, request=httpx.Request("GET", url))

    async def _up_ready(self: object, url: str, **kwargs: object) -> httpx.Response:
        return httpx.Response(200, json={"models": [{"name": "llama3.2:latest"}]}, request=httpx.Request("GET", url))

    with patch.object(httpx.AsyncClient, "get", _down):
        assert asyncio.run(prov.check_readiness()).status == LLMProviderStatusEnum.UNAVAILABLE
    with patch.object(httpx.AsyncClient, "get", _up_missing):
        st_m = asyncio.run(prov.check_readiness())
        assert st_m.status == LLMProviderStatusEnum.ERROR
        assert st_m.error is not None and st_m.error.category == LLMErrorCategoryEnum.MODEL_NOT_FOUND
    with patch.object(httpx.AsyncClient, "get", _up_ready):
        rec = asyncio.run(prov.check_readiness())
        assert rec.status == LLMProviderStatusEnum.READY
        assert rec.inference_verified is False

    # Runtime service enriches status with unverified context telemetry
    svc_settings = Settings(
        _env_file=None,
        LLM_ENABLED=True,
        LLM_PROVIDER="ollama",
        LLM_MODEL="llama3.2:latest",
        LLM_BASE_URL="http://127.0.0.1:11434",
        LLM_OLLAMA_NUM_CTX=2048,
    )
    svc = LLMRuntimeService(settings_obj=svc_settings, provider=prov)
    with patch.object(httpx.AsyncClient, "get", _up_ready):
        svc_st = asyncio.run(svc.get_status())
    assert svc_st.status == LLMProviderStatusEnum.READY
    assert svc_st.inference_verified is False
    assert svc_st.context_telemetry is not None
    assert svc_st.context_telemetry.context_consumption_verified is False

    # Sanitized std::bad_alloc + cold-start ReadTimeout handling
    async def _bad_alloc(self: object, url: str, **kwargs: object) -> httpx.Response:
        return httpx.Response(
            500, json={"error": "std::bad_alloc 0xdeadbeef SECRET_PROMPT_D100"}, request=httpx.Request("POST", url)
        )

    with patch.object(httpx.AsyncClient, "post", _bad_alloc):
        r500 = asyncio.run(prov.generate(LLMGenerationRequest(messages=[LLMMessage(role="user", content="SECRET_PROMPT_D100")])))
    assert r500.ok is False and r500.error is not None
    assert r500.error.category == LLMErrorCategoryEnum.UNAVAILABLE
    assert r500.error.retryable is True
    assert r500.error.message == "Ollama server HTTP 500"
    assert "std::bad_alloc" not in r500.error.message
    assert "SECRET_PROMPT_D100" not in r500.error.message

    async def _cold_timeout(self: object, url: str, **kwargs: object) -> httpx.Response:
        raise httpx.ReadTimeout("timed out SECRET_PROMPT_D100", request=httpx.Request("POST", url))

    with patch.object(httpx.AsyncClient, "post", _cold_timeout):
        rt = asyncio.run(prov.generate(LLMGenerationRequest(messages=[LLMMessage(role="user", content="SECRET_PROMPT_D100")])))
    assert rt.ok is False and rt.error is not None
    assert rt.error.category == LLMErrorCategoryEnum.TIMEOUT
    assert rt.error.retryable is True
    assert "SECRET_PROMPT_D100" not in rt.error.message

    # LIVE check against host Ollama 127.0.0.1:11434 (readiness metadata only — no heavy 3.2B load)
    live_st = asyncio.run(svc.get_status())
    assert live_st.provider_available is True
    assert live_st.model_available is True
    assert live_st.status == LLMProviderStatusEnum.READY
    assert live_st.inference_verified is False
    assert live_st.context_telemetry is not None
    assert live_st.context_telemetry.context_consumption_verified is False

    # LIVE 384d vector check on all-minilm:latest (finite non-fixture values)
    emb_live = LocalOllamaEmbeddingAdapter(
        base_url="http://127.0.0.1:11434",
        model_name="all-minilm:latest",
        vector_size=384,
        timeout_seconds=20.0,
        api_mode="embed",
    )
    emb_res = asyncio.run(emb_live.embed_texts(["Day 100 live 384d compatibility check"]))
    assert emb_res.is_deterministic_fixture is False
    assert emb_res.vector_size == 384
    assert len(emb_res.vectors) == 1
    assert len(emb_res.vectors[0]) == 384
    assert all(math.isfinite(x) for x in emb_res.vectors[0])


# ---------------------------------------------------------------------------
# Day 101 — Context & Structured-Generation Reliability (RISK-P4-03, FE-TIMEOUT-96-01)
# ---------------------------------------------------------------------------


def test_day101_oversized_prompt_and_rendered_context_truncation_budget() -> None:
    from pathlib import Path

    from app.knowledge.contracts import (
        KnowledgeDomainEnum,
        RAGRetrievalResult,
        RAGRetrievalStatusEnum,
        RAGRetrievedChunk,
    )
    from app.llm.citation_alias import EXPERIMENTAL_CITATION_ALIAS_ENABLED
    from app.llm.rag_boundary import LLMRagContextBoundary, LLMRagContextRequest

    # 1. Default safety flag check: experimental citation aliases remain OFF
    defaults = Settings(_env_file=None)
    assert EXPERIMENTAL_CITATION_ALIAS_ENABLED is False
    assert defaults.LLM_ENABLED is False
    assert defaults.LLM_PROVISIONAL_ROUTES_ENABLED is False

    # 2. Read-only contract check on FE-TIMEOUT-96-01 in frontend/src/lib/api.ts
    api_ts = (Path(__file__).resolve().parents[2] / "frontend" / "src" / "lib" / "api.ts").read_text(encoding="utf-8")
    assert "const DEFAULT_TIMEOUT_MS = 10_000;" in api_ts
    assert "export const DEFAULT_LLM_STRUCTURED_TIMEOUT_MS = 65_000;" in api_ts
    assert api_ts.count("DEFAULT_LLM_STRUCTURED_TIMEOUT_MS") == 2  # declaration + submitLlmStructuredGenerationProvisional

    # 3. Oversized prompt rejected at API boundary (HTTP 422) before provider invocation
    called = []

    class _SpyProvider(DeterministicFixtureLLMProvider):
        async def generate(self, request: LLMGenerationRequest):  # type: ignore[override]
            called.append(request)
            return await super().generate(request)

    svc = LLMRuntimeService(
        provider=_SpyProvider(model="fixture-d101", fixed_response="{}"),
        settings_obj=Settings(_env_file=None, LLM_ENABLED=True, LLM_MODEL="fixture-d101"),
    )
    app = FastAPI()
    app.include_router(
        llm_ep.build_unmounted_provisional_llm_router(llm_service_provider=lambda: svc),
        prefix="/api/v1/llm",
    )
    app.dependency_overrides[get_current_principal] = lambda: AuthenticatedPrincipal(
        user_id="dj-d101", username="dj_analyst", role=AuthRoleEnum.ANALYST, tenant_id="tenant-alpha"
    )
    app.dependency_overrides[get_rate_limit_redis_service] = lambda: _AllowAllLimiter()

    resp = TestClient(app).post(
        "/api/v1/llm/generate-structured",
        json={"task": "triage_explanation", "prompt": "X" * 32_769},
    )
    assert resp.status_code == 422
    assert called == []

    # 4. Rendered RAG context budget enforces hard char limit, preserves citations, keeps consumption unverified
    class _FakeRetrievalService:
        async def retrieve(self, query: object, **kwargs: object) -> RAGRetrievalResult:
            chunks = [
                RAGRetrievedChunk(
                    chunk_id=f"chunk-{idx}",
                    document_id=f"doc-d101-{idx}",
                    score=0.92 - (idx * 0.05),
                    text=(f"Playbook section {idx}: " + ("investigate ssh burst " * 80)),
                    source_id="curated_soc_kb",
                    title=f"SSH Playbook {idx}",
                    domain=KnowledgeDomainEnum.THREAT_PLAYBOOK,
                    tenant_id="tenant-alpha",
                    chunk_index=idx,
                    total_chunks=3,
                    collected_at="2026-12-22T00:00:00Z",
                    is_expired=False,
                    revoked=False,
                    is_untrusted_data=False,
                    is_operational_eligible=True,
                )
                for idx in range(3)
            ]
            return RAGRetrievalResult(
                status=RAGRetrievalStatusEnum.SUCCESS,
                collection_name="fixture_collection",
                query_length=16,
                top_k_requested=5,
                result_count=len(chunks),
                results=chunks,
                embedding_provider="fixture",
                embedding_model="fixture-384d",
                diagnostic_code="ok",
                requested_domains=[KnowledgeDomainEnum.THREAT_PLAYBOOK],
                domain_counts={"threat_playbook": 3},
            )

    boundary = LLMRagContextBoundary(retrieval_service=_FakeRetrievalService(), require_tenant_scope=True)  # type: ignore[arg-type]
    bundle = asyncio.run(
        boundary.retrieve_context(
            LLMRagContextRequest(
                query="ssh brute force",
                top_k=5,
                max_rendered_context_chars=2_200,
                domains=[KnowledgeDomainEnum.THREAT_PLAYBOOK],
            ),
            tenant_id="tenant-alpha",
        )
    )
    assert bundle.context_truncated is True
    assert bundle.context_budget is not None
    assert bundle.context_budget.rendered_context_chars <= 2_200
    assert bundle.context_budget.effective_rendered_char_budget == 2_200
    assert bundle.context_budget.retained_chunk_count >= 1
    assert (bundle.context_budget.truncated_chunk_count + bundle.context_budget.dropped_chunk_count) >= 1
    assert bundle.context_budget.context_consumption_verified is False
    assert bundle.context_budget.actual_tokenizer_count is None
    assert bundle.context_budget.tokenizer_count_source == "estimated_char_heuristic"
    assert all(c.evidence_ref_id.startswith("rag:curated_soc_kb:doc-d101-") for c in bundle.chunks)


def test_day101_cancellation_timeout_malformed_unavailable_and_usage_honesty() -> None:
    def _build_app(prov: object) -> FastAPI:
        svc = LLMRuntimeService(
            provider=prov,  # type: ignore[arg-type]
            settings_obj=Settings(
                _env_file=None,
                LLM_ENABLED=True,
                LLM_PROVIDER="ollama",
                LLM_MODEL="llama3.2:1b",
                LLM_BASE_URL="http://127.0.0.1:11434",
                LLM_OLLAMA_NUM_CTX=2048,
            ),
        )
        app = FastAPI()
        app.include_router(
            llm_ep.build_unmounted_provisional_llm_router(llm_service_provider=lambda: svc),
            prefix="/api/v1/llm",
        )
        app.dependency_overrides[get_current_principal] = lambda: AuthenticatedPrincipal(
            user_id="dj-d101", username="dj_analyst", role=AuthRoleEnum.ANALYST, tenant_id="tenant-alpha"
        )
        app.dependency_overrides[get_rate_limit_redis_service] = lambda: _AllowAllLimiter()
        return app

    # 1. asyncio.CancelledError propagates cleanly (not swallowed)
    class _CancelProvider(DeterministicFixtureLLMProvider):
        async def generate(self, request: LLMGenerationRequest):  # type: ignore[override]
            raise asyncio.CancelledError("caller cancelled")

    cancel_svc = LLMRuntimeService(
        provider=_CancelProvider(model="fixture-cancel"),
        settings_obj=Settings(_env_file=None, LLM_ENABLED=True, LLM_MODEL="fixture-cancel"),
    )
    cancelled = False
    try:
        asyncio.run(
            cancel_svc.generate_security_analysis(
                LLMGenerationRequest(messages=[LLMMessage(role="user", content="Cancel test")]),
                allowed_evidence_refs=[],
                expected_tenant_id="tenant-alpha",
            )
        )
    except asyncio.CancelledError:
        cancelled = True
    assert cancelled is True

    # 2. Cold-start timeout -> HTTP 504 sanitized
    prov = OllamaLLMProvider(
        base_url="http://127.0.0.1:11434", model="llama3.2:1b", timeout_seconds=5.0, num_ctx=2048
    )

    async def _timeout_post(self: object, url: str, **kwargs: object) -> httpx.Response:
        raise httpx.ReadTimeout("timeout SECRET_PROMPT_D101", request=httpx.Request("POST", url))

    with patch.object(httpx.AsyncClient, "post", _timeout_post):
        r_to = TestClient(_build_app(prov)).post(
            "/api/v1/llm/generate-structured",
            json={"task": "triage_explanation", "prompt": "Analyze SECRET_PROMPT_D101"},
        )
    assert r_to.status_code == 504
    assert r_to.json()["provider_response"] is None
    assert "SECRET_PROMPT_D101" not in json.dumps(r_to.json())

    # 3. Malformed provider JSON / non-object JSON -> fail-closed 422 sanitized
    for bad_content in ("{truncated JSON RAW_LEAK_D101", '["not-an-object", "RAW_LEAK_D101"]'):
        async def _malformed_post(self: object, url: str, _c: str = bad_content, **kwargs: object) -> httpx.Response:
            return httpx.Response(
                200,
                json={"model": "llama3.2:1b", "message": {"role": "assistant", "content": _c}, "done": True},
                request=httpx.Request("POST", url),
            )

        with patch.object(httpx.AsyncClient, "post", _malformed_post):
            r_bad = TestClient(_build_app(prov)).post(
                "/api/v1/llm/generate-structured",
                json={"task": "triage_explanation", "prompt": "Analyze event"},
            )
        assert r_bad.status_code == 422
        assert r_bad.json()["provider_response"] is None
        assert "RAW_LEAK_D101" not in json.dumps(r_bad.json())

    # 4. Provider unavailable -> HTTP 503 sanitized
    async def _down_post(self: object, url: str, **kwargs: object) -> httpx.Response:
        raise httpx.ConnectError("refused SECRET_HOST_D101", request=httpx.Request("POST", url))

    with patch.object(httpx.AsyncClient, "post", _down_post):
        r_down = TestClient(_build_app(prov)).post(
            "/api/v1/llm/generate-structured",
            json={"task": "triage_explanation", "prompt": "Analyze event"},
        )
    assert r_down.status_code == 503
    assert r_down.json()["provider_response"] is None
    assert "SECRET_HOST_D101" not in json.dumps(r_down.json())

    # 5. Provider-reported usage stays distinct from heuristic status estimates (consumption unverified)
    good_json = json.dumps(
        {
            "assessment": "uncertain",
            "insufficient_evidence": True,
            "uncertainty_reason": "Insufficient authoritative telemetry.",
            "summary": "Review bastion-01 logs manually.",
            "evidence_refs": [],
        }
    )

    async def _usage_post(self: object, url: str, **kwargs: object) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "model": "llama3.2:1b",
                "message": {"role": "assistant", "content": good_json},
                "done": True,
                "prompt_eval_count": 84,
                "eval_count": 29,
            },
            request=httpx.Request("POST", url),
        )

    async def _tags_ok(self: object, url: str, **kwargs: object) -> httpx.Response:
        return httpx.Response(
            200, json={"models": [{"name": "llama3.2:1b"}]}, request=httpx.Request("GET", url)
        )

    usage_svc = LLMRuntimeService(
        provider=prov,
        settings_obj=Settings(
            _env_file=None,
            LLM_ENABLED=True,
            LLM_PROVIDER="ollama",
            LLM_MODEL="llama3.2:1b",
            LLM_BASE_URL="http://127.0.0.1:11434",
            LLM_OLLAMA_NUM_CTX=2048,
        ),
    )
    with patch.object(httpx.AsyncClient, "post", _usage_post), patch.object(httpx.AsyncClient, "get", _tags_ok):
        res_ok = TestClient(_build_app(prov)).post(
            "/api/v1/llm/generate-structured",
            json={"task": "triage_explanation", "prompt": "Analyze event"},
        )
        st_after = asyncio.run(usage_svc.get_status())
    assert res_ok.status_code == 200
    body_ok = res_ok.json()
    assert body_ok["usage"] == {"prompt_tokens": 84, "completion_tokens": 29, "total_tokens": 113}
    assert body_ok["action_authorization_granted"] is False
    assert st_after.context_telemetry is not None
    assert st_after.context_telemetry.context_consumption_verified is False
    assert st_after.context_telemetry.measured_consumption_tokens is None


def test_day101_live_staging_inference_llama32_1b_bounded() -> None:
    prov = OllamaLLMProvider(
        base_url="http://127.0.0.1:11434",
        model="llama3.2:1b",
        timeout_seconds=60.0,
        max_tokens=160,
        temperature=0.0,
        num_ctx=2048,
        keep_alive="0",
    )
    svc = LLMRuntimeService(
        provider=prov,
        settings_obj=Settings(
            _env_file=None,
            LLM_ENABLED=True,
            LLM_PROVIDER="ollama",
            LLM_MODEL="llama3.2:1b",
            LLM_BASE_URL="http://127.0.0.1:11434",
            LLM_TIMEOUT_SECONDS=60.0,
            LLM_MAX_TOKENS=160,
            LLM_OLLAMA_NUM_CTX=2048,
            LLM_OLLAMA_KEEP_ALIVE="0",
        ),
    )
    res = asyncio.run(
        svc.generate_security_analysis(
            LLMGenerationRequest(
                messages=[
                    LLMMessage(
                        role="user",
                        content=(
                            "Summarize this security context conservatively. If insufficient evidence, "
                            "set insufficient_evidence=true and assessment=uncertain."
                        ),
                    )
                ],
                max_tokens=160,
                temperature=0.0,
            ),
            allowed_evidence_refs=[],
            expected_tenant_id="tenant-alpha",
        )
    )
    st = asyncio.run(svc.get_status())
    print(
        f"DAY101_LIVE_1B ok={res.ok} status={res.status.value} latency_ms={res.latency_ms} "
        f"usage={res.usage.model_dump() if res.usage else None} "
        f"consumption_verified={st.context_telemetry.context_consumption_verified if st.context_telemetry else None}"
    )
    assert res.provider == "ollama"
    assert res.model == "llama3.2:1b"
    assert res.usage is not None
    assert (res.usage.prompt_tokens or 0) > 0
    assert (res.usage.completion_tokens or 0) > 0
    assert st.context_telemetry is not None
    assert st.context_telemetry.context_consumption_verified is False
