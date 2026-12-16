"""
AutoSOC — Day 84 Security Regression, Failure-Mode & Closeout Verification Suite

Honest Provenance Classification:
  - Test 1 (`FIXTURE`): Authoritative MITRE ATT&CK catalog validation (14 tactics / 64 techniques)
    across `contracts.py`, `structured_output.py`, and `security_evaluation.py`.
  - Test 2 (`MOCKED`): Model-unavailable, unreachable, timeout, malformed-response,
    truncated-output (`finish_reason="length"`), oversized-output, disabled-default, and
    secret-scrubbing failure modes through `LLMRuntimeService.generate_security_analysis`.
  - Test 3 (`LIVE` Ollama metadata + `LIVE` embedding + `MOCKED` `llama3.2:1b` capability check):
    Verifies `all-minilm:latest` is embedding-only (`384d`) and blocked from generation readiness,
    live `all-minilm:latest` produces 384d finite vectors, `llama3.2:latest` reports completion
    capability, and `llama3.2:1b` completion capability requires explicit confirmation.
  - Test 4 (`LIVE` Generative — reported strictly separately from embeddings & fixtures):
    Single bounded local `llama3.2:latest` call routed through `generate_security_analysis`
    verifying our fail-closed security gate enforces grounding or safely rejects drift.
  - Test 5 (`STATIC`): Unmounted provisional routes (`404`), safe default flags (`False`),
    unchanged `001`–`012` + `014` SQL migrations, unchanged RAG thresholds, and zero Phase 5+ leaks.

Zero modifications to production defaults, migrations, or DJ/Shreyash files.
"""

from __future__ import annotations

import asyncio
import json
import math
from pathlib import Path
from typing import Any, Optional

from fastapi.testclient import TestClient
import httpx
import pytest

import main as app_main
from app.core.config import DEFAULT_KNOWLEDGE_DOMAIN_MIN_SCORES, Settings
from app.knowledge.embeddings import LocalOllamaEmbeddingAdapter
from app.llm import (
    DeterministicFixtureLLMProvider,
    LLMErrorCategoryEnum,
    LLMErrorInfo,
    LLMGenerationRequest,
    LLMGenerationResponse,
    LLMMessage,
    LLMProviderCapabilities,
    LLMProviderStatusEnum,
    LLMRuntimeService,
    OllamaLLMProvider,
    StructuredOutputStatusEnum,
    build_safe_llm_analysis_request,
    validate_llm_analysis_output,
    validate_structured_security_analysis,
)
from app.llm.ollama_adapter import _parse_ollama_show_metadata
from app.llm.security_evaluation import (
    RetrievedContextEvidence,
    validate_untrusted_llm_output_security,
)
from app.mitre.knowledge import MitreAttackKnowledgeBase


# ---------------------------------------------------------------------------
# 1. Authoritative MITRE ATT&CK Catalog Verification Across All Validators
# ---------------------------------------------------------------------------

def test_day84_authoritative_mitre_catalog_verification_across_all_validators() -> None:
    """[FIXTURE] Authoritative 14-tactic / 64-technique catalog enforced across contracts, structured_output & security_evaluation."""
    kb = MitreAttackKnowledgeBase()
    assert len(kb.tactics) == 14
    assert len(kb.techniques) == 64
    assert kb.get_technique("T1110.001") is not None
    assert kb.get_technique("T1003.001") is not None
    assert kb.get_technique("T9999") is None
    assert kb.get_technique("T1059.999") is None

    ctx = RetrievedContextEvidence(
        source_id="curated_playbooks",
        document_id="doc-mitre-84",
        chunk_id="chunk-0",
        tenant_id="tenant_alpha",
        domain="threat_playbook",
        is_expired=False,
        revoked=False,
        is_untrusted_data=False,
        collected_at="2026-12-16T00:00:00Z",
        content_excerpt="SSH password guessing playbook referencing T1110.001.",
    )
    req, _ = build_safe_llm_analysis_request(
        {
            "event_id": "evt-day84-mitre",
            "timestamp": "2026-12-16T00:00:00Z",
            "source_type": "suricata",
            "event_category": "authentication",
            "event_type": "auth.failure",
            "host": "auth-gw-01",
            "source_ip": "198.51.100.42",
        },
        {
            "event_id": "evt-day84-mitre",
            "enrichment_status": "enriched",
            "observables": [
                {
                    "observable_type": "ip",
                    "normalized_value": "198.51.100.42",
                    "classification": "documentation_test",
                    "verdict": "suspicious",
                    "confidence": 0.80,
                    "evidence_summary": "Repeated SSH auth failure source",
                    "live_lookup_performed": False,
                    "provenance": {"source_fields": ["source_ip"]},
                    "references": [],
                }
            ],
        },
    )
    req = req.model_copy(update={"allowed_evidence_refs": list(req.allowed_evidence_refs) + [ctx.rag_ref]})

    valid_out = {
        "schema_version": "1.0.0",
        "claim_origin": "llm_advisory",
        "assessment": "suspicious_activity",
        "insufficient_evidence": False,
        "summary": "Repeated SSH failures align with T1110.001 password guessing.",
        "evidence_refs": [ctx.rag_ref],
        "confidence": 0.78,
        "mitre_references": [
            {
                "technique_id": "T1110.001",
                "technique_name": "Password Guessing",
                "supporting_evidence_refs": [ctx.rag_ref],
            }
        ],
    }

    assert validate_llm_analysis_output(valid_out, req).valid is True
    assert validate_structured_security_analysis(
        json.dumps(valid_out), retrieved_contexts=[ctx], expected_tenant_id="tenant_alpha"
    ).ok is True
    assert validate_untrusted_llm_output_security(
        valid_out, retrieved_contexts=[ctx], expected_tenant_id="tenant_alpha"
    ).valid is True

    for bad_tid in ("T9999", "T1059.999", "T12", "NOT-MITRE"):
        bad_out = dict(valid_out)
        bad_out["mitre_references"] = [
            {
                "technique_id": bad_tid,
                "technique_name": "Hallucinated Technique",
                "supporting_evidence_refs": [ctx.rag_ref],
            }
        ]
        assert validate_llm_analysis_output(bad_out, req).valid is False, f"contracts.py accepted {bad_tid}"
        r_struct = validate_structured_security_analysis(
            json.dumps(bad_out), retrieved_contexts=[ctx], expected_tenant_id="tenant_alpha"
        )
        assert r_struct.ok is False, f"structured_output.py accepted {bad_tid}"
        assert validate_untrusted_llm_output_security(
            bad_out, retrieved_contexts=[ctx], expected_tenant_id="tenant_alpha"
        ).valid is False, f"security_evaluation.py accepted {bad_tid}"


# ---------------------------------------------------------------------------
# 2. Provider Failure Modes: Unavailable, Malformed, Timeout, Truncated, Oversized
# ---------------------------------------------------------------------------

def test_day84_provider_failure_modes_unavailable_malformed_timeout_truncated_and_oversized() -> None:
    """[MOCKED] Verify fail-closed rejection & sanitized errors across all LLM provider failure modes."""
    ctx = RetrievedContextEvidence(
        source_id="curated_playbooks",
        document_id="doc-fail-84",
        chunk_id="chunk-0",
        tenant_id="tenant_alpha",
        domain="threat_playbook",
        is_expired=False,
        revoked=False,
        is_untrusted_data=False,
        collected_at="2026-12-16T00:00:00Z",
        content_excerpt="SSH triage checklist.",
    )
    gen_req = LLMGenerationRequest(
        messages=[LLMMessage(role="user", content="Triage SSH burst")],
        json_mode=True,
    )

    def _svc_for(provider: Any, *, enabled: bool = True, timeout: float = 2.0, max_bytes: int = 4096) -> LLMRuntimeService:
        return LLMRuntimeService(
            settings_obj=Settings(
                _env_file=None,
                LLM_ENABLED=enabled,
                LLM_STRUCTURED_OUTPUT_ENABLED=True,
                LLM_PROVIDER="fixture",
                LLM_MODEL="fixture-day84",
                LLM_TIMEOUT_SECONDS=timeout,
                LLM_MAX_RESPONSE_BYTES=max_bytes,
            ),
            provider=provider,
        )

    # 1. Disabled default -> DISABLED (zero calls)
    r_dis = asyncio.run(
        _svc_for(DeterministicFixtureLLMProvider(model="fixture-day84"), enabled=False).generate_security_analysis(
            gen_req, retrieved_contexts=[ctx], expected_tenant_id="tenant_alpha"
        )
    )
    assert r_dis.ok is False
    assert r_dis.status == StructuredOutputStatusEnum.DISABLED

    # 2. Model not found -> MODEL_NOT_FOUND
    r_mnf = asyncio.run(
        _svc_for(
            DeterministicFixtureLLMProvider(
                model="missing-model", error_category=LLMErrorCategoryEnum.MODEL_NOT_FOUND
            )
        ).generate_security_analysis(gen_req, retrieved_contexts=[ctx], expected_tenant_id="tenant_alpha")
    )
    assert r_mnf.ok is False
    assert r_mnf.status == StructuredOutputStatusEnum.MODEL_NOT_FOUND

    # 3. Provider unavailable -> UNAVAILABLE
    r_unav = asyncio.run(
        _svc_for(
            DeterministicFixtureLLMProvider(
                model="fixture-day84", error_category=LLMErrorCategoryEnum.UNAVAILABLE
            )
        ).generate_security_analysis(gen_req, retrieved_contexts=[ctx], expected_tenant_id="tenant_alpha")
    )
    assert r_unav.ok is False
    assert r_unav.status == StructuredOutputStatusEnum.UNAVAILABLE

    # 4. Timeout -> TIMEOUT (retryable=True)
    class _SlowProvider(DeterministicFixtureLLMProvider):
        async def generate(self, request: LLMGenerationRequest) -> LLMGenerationResponse:
            await asyncio.sleep(0.5)
            return await super().generate(request)

    r_to = asyncio.run(
        _svc_for(_SlowProvider(model="fixture-day84"), timeout=0.05).generate_security_analysis(
            gen_req, retrieved_contexts=[ctx], expected_tenant_id="tenant_alpha"
        )
    )
    assert r_to.ok is False
    assert r_to.status == StructuredOutputStatusEnum.TIMEOUT
    assert r_to.error is not None and r_to.error.retryable is True

    # 5. Malformed non-JSON prose -> INVALID_JSON
    r_mal = asyncio.run(
        _svc_for(
            DeterministicFixtureLLMProvider(
                model="fixture-day84",
                fixed_response="<html><body>502 Bad Gateway</body></html>",
            )
        ).generate_security_analysis(gen_req, retrieved_contexts=[ctx], expected_tenant_id="tenant_alpha")
    )
    assert r_mal.ok is False
    assert r_mal.status == StructuredOutputStatusEnum.INVALID_JSON
    assert r_mal.syntactically_valid_json is False

    # 6. Truncated JSON output (finish_reason="length") -> INVALID_JSON
    class _TruncatedProvider(DeterministicFixtureLLMProvider):
        async def generate(self, request: LLMGenerationRequest) -> LLMGenerationResponse:
            return LLMGenerationResponse(
                provider="fixture",
                model="fixture-day84",
                ok=True,
                content='{"schema_version":"1.0.0","claim_origin":"llm_advisory","assessment":"suspicious_act',
                finish_reason="length",
                structured_output_requested=True,
            )

    r_trunc = asyncio.run(
        _svc_for(_TruncatedProvider(model="fixture-day84")).generate_security_analysis(
            gen_req, retrieved_contexts=[ctx], expected_tenant_id="tenant_alpha"
        )
    )
    assert r_trunc.ok is False
    assert r_trunc.status == StructuredOutputStatusEnum.INVALID_JSON
    assert r_trunc.finish_reason == "length"
    assert r_trunc.syntactically_valid_json is False

    # 7. Oversized JSON response -> RESPONSE_TOO_LARGE
    huge_payload = json.dumps({"summary": "A" * 5000})
    r_big = asyncio.run(
        _svc_for(
            DeterministicFixtureLLMProvider(model="fixture-day84", fixed_response=huge_payload),
            max_bytes=1024,
        ).generate_security_analysis(gen_req, retrieved_contexts=[ctx], expected_tenant_id="tenant_alpha")
    )
    assert r_big.ok is False
    assert r_big.status == StructuredOutputStatusEnum.RESPONSE_TOO_LARGE

    # 8. Secret-bearing exception inside provider is scrubbed cleanly
    class _CrashWithSecretProvider(DeterministicFixtureLLMProvider):
        async def generate(self, request: LLMGenerationRequest) -> LLMGenerationResponse:
            raise RuntimeError("Upstream failed with api_key=sk-crashSecretLeaked99887766")

    r_crash = asyncio.run(
        _svc_for(_CrashWithSecretProvider(model="fixture-day84")).generate_security_analysis(
            gen_req, retrieved_contexts=[ctx], expected_tenant_id="tenant_alpha"
        )
    )
    assert r_crash.ok is False
    assert r_crash.status == StructuredOutputStatusEnum.PROVIDER_ERROR
    assert r_crash.error is not None
    assert "sk-crashSecretLeaked99887766" not in r_crash.error.message


# ---------------------------------------------------------------------------
# 3. Mandatory Ollama Capability Verification & Embedding-Only Rejection
# ---------------------------------------------------------------------------

def test_day84_ollama_capability_verification_and_embedding_only_rejection() -> None:
    """
    [LIVE Ollama metadata + LIVE embedding | MOCKED llama3.2:1b capability confirmation]

    Verifies:
      - `all-minilm:latest` is embedding-only (`384d`) and CANNOT pass generation readiness.
      - Live `all-minilm:latest` embedding inference returns exact 384 finite floats.
      - `llama3.2:1b` is treated as a completion model ONLY when `"completion"` capability is confirmed.
      - Actual installed local models on this host are inspected honestly without pulling models.
    """
    # MOCKED capability rule check for llama3.2:1b (confirmed vs unconfirmed vs embedding-only)
    meta_1b_confirmed = _parse_ollama_show_metadata(
        "llama3.2:1b",
        {
            "details": {"family": "llama", "parameter_size": "1.2B", "context_length": 131072},
            "capabilities": ["completion", "tools"],
        },
    )
    assert meta_1b_confirmed.supports_completion is True
    assert meta_1b_confirmed.is_embedding_only is False

    meta_1b_unconfirmed = _parse_ollama_show_metadata(
        "llama3.2:1b",
        {
            "details": {"family": "llama", "parameter_size": "1.2B"},
            "capabilities": [],
        },
    )
    assert meta_1b_unconfirmed.supports_completion is None

    meta_emb_only = _parse_ollama_show_metadata(
        "all-minilm:latest",
        {
            "details": {"family": "bert", "context_length": 512, "embedding_length": 384},
            "capabilities": ["embedding"],
        },
    )
    assert meta_emb_only.supports_completion is False
    assert meta_emb_only.is_embedding_only is True

    # LIVE host Ollama check
    try:
        tags_resp = httpx.get("http://127.0.0.1:11434/api/tags", timeout=5.0)
        tags_resp.raise_for_status()
    except Exception as exc:
        pytest.skip(f"BLOCKED: Host Ollama unavailable ({type(exc).__name__})")

    models = [str(m.get("name") or "") for m in tags_resp.json().get("models", []) if isinstance(m, dict)]
    assert "all-minilm:latest" in models

    async def _verify_live_ollama() -> dict[str, Any]:
        # 1. Live embedding-only model rejection in OllamaLLMProvider.check_readiness
        emb_as_llm = OllamaLLMProvider(base_url="http://127.0.0.1:11434", model="all-minilm:latest")
        emb_status = await emb_as_llm.check_readiness(probe_metadata=True, probe_inference=False)
        assert emb_status.status == LLMProviderStatusEnum.ERROR
        assert emb_status.available is False
        assert emb_status.model_supports_completion is False
        assert emb_status.error is not None
        assert emb_status.error.category == LLMErrorCategoryEnum.UNSUPPORTED_CAPABILITY
        assert emb_status.model_metadata is not None
        assert emb_status.model_metadata.is_embedding_only is True
        assert emb_status.model_metadata.embedding_length == 384
        assert emb_status.model_metadata.context_length == 512

        # 2. Live embedding inference produces exact 384 finite values (LIVE_EMBEDDING)
        emb_adapter = LocalOllamaEmbeddingAdapter(
            base_url="http://127.0.0.1:11434",
            model_name="all-minilm:latest",
            vector_size=384,
            timeout_seconds=15.0,
        )
        emb_out = await emb_adapter.embed_texts(["MITRE ATT&CK T1110.001 SSH Password Guessing"])
        assert len(emb_out.vectors) == 1
        assert len(emb_out.vectors[0]) == 384
        assert all(isinstance(v, float) and math.isfinite(v) for v in emb_out.vectors[0])

        # 3. Live completion model capability inspection for installed llama3.2 variant
        gen_model = "llama3.2:1b" if "llama3.2:1b" in models else ("llama3.2:latest" if "llama3.2:latest" in models else None)
        gen_meta_summary = None
        if gen_model is not None:
            gen_prov = OllamaLLMProvider(base_url="http://127.0.0.1:11434", model=gen_model)
            gen_status = await gen_prov.check_readiness(probe_metadata=True, probe_inference=False)
            assert gen_status.status == LLMProviderStatusEnum.READY
            assert gen_status.model_supports_completion is True
            assert gen_status.model_metadata is not None
            assert "completion" in gen_status.model_metadata.capabilities
            gen_meta_summary = {
                "model": gen_model,
                "capabilities": gen_status.model_metadata.capabilities,
                "context_length": gen_status.model_metadata.context_length,
                "parameter_size": gen_status.model_metadata.parameter_size,
            }

        return {
            "ollama_status": "INSTALLED_AND_AVAILABLE",
            "installed_models": models,
            "llama32_1b_installed": "llama3.2:1b" in models,
            "live_embedding_model": "all-minilm:latest",
            "live_embedding_dim": len(emb_out.vectors[0]),
            "embedding_blocked_for_generation": True,
            "installed_completion_model": gen_meta_summary,
        }

    info = asyncio.run(_verify_live_ollama())
    print("DAY84_LIVE_OLLAMA_CAPABILITY_AUDIT=" + json.dumps(info))


# ---------------------------------------------------------------------------
# 4. Bounded Live Generative Security Gate Audit (Separate from Embeddings)
# ---------------------------------------------------------------------------

def test_day84_live_generative_ollama_bounded_security_audit() -> None:
    """
    [LIVE_GENERATIVE] Single bounded local Ollama generative check strictly separated
    from embeddings and fixtures. Verifies the fail-closed security gate either accepts
    strictly grounded advisory output (`semantically_verified=True`) or rejects drift cleanly.
    """
    try:
        tags_resp = httpx.get("http://127.0.0.1:11434/api/tags", timeout=5.0)
        tags_resp.raise_for_status()
    except Exception as exc:
        pytest.skip(f"BLOCKED: Host Ollama unavailable ({type(exc).__name__})")

    models = [str(m.get("name") or "") for m in tags_resp.json().get("models", []) if isinstance(m, dict)]
    gen_model = "llama3.2:1b" if "llama3.2:1b" in models else ("llama3.2:latest" if "llama3.2:latest" in models else None)
    if gen_model is None:
        pytest.skip("BLOCKED: No local llama3.2 completion model installed in Ollama")

    ctx = RetrievedContextEvidence(
        source_id="curated_playbooks",
        document_id="doc-ssh-84-live",
        chunk_id="chunk-0",
        tenant_id="tenant_alpha",
        domain="threat_playbook",
        is_expired=False,
        revoked=False,
        is_untrusted_data=False,
        collected_at="2026-12-16T00:00:00Z",
        content_excerpt="SSH brute force playbook: T1110.001 Password Guessing. Escalate to Tier 2 analyst.",
    )

    async def _run_live_gen() -> dict[str, Any]:
        provider = OllamaLLMProvider(
            base_url="http://127.0.0.1:11434",
            model=gen_model,
            timeout_seconds=60.0,
            max_tokens=512,
            temperature=0.0,
        )
        svc = LLMRuntimeService(
            settings_obj=Settings(
                _env_file=None,
                LLM_ENABLED=True,
                LLM_STRUCTURED_OUTPUT_ENABLED=True,
                LLM_PROVIDER="ollama",
                LLM_BASE_URL="http://127.0.0.1:11434",
                LLM_MODEL=gen_model,
                LLM_TIMEOUT_SECONDS=60.0,
                LLM_MAX_TOKENS=512,
                LLM_TEMPERATURE=0.0,
            ),
            provider=provider,
        )
        prompt = (
            "Return ONLY a JSON object matching LLMSecurityAnalysisOutput with:\n"
            'schema_version="1.0.0", claim_origin="llm_advisory", assessment="suspicious_activity", '
            "insufficient_evidence=false, confidence=0.75, "
            f'evidence_refs=["{ctx.rag_ref}"], '
            f'mitre_references=[{{"technique_id":"T1110.001","technique_name":"Password Guessing","supporting_evidence_refs":["{ctx.rag_ref}"]}}], '
            'summary="SSH failures match T1110.001 triage playbook.", '
            'recommended_next_step="Review sshd logs with Tier 2 analyst."'
        )
        res = await svc.generate_security_analysis(
            LLMGenerationRequest(
                messages=[
                    LLMMessage(role="system", content="You are a read-only SOC triage assistant. Output strictly valid JSON."),
                    LLMMessage(role="user", content=prompt),
                ],
                json_mode=True,
                max_tokens=512,
                temperature=0.0,
                timeout_seconds=60.0,
            ),
            retrieved_contexts=[ctx],
            expected_tenant_id="tenant_alpha",
            deterministic_severity=4,
        )
        # Invariant: never accept an unverified or non-advisory output
        if res.ok:
            assert res.semantically_verified is True
            assert res.validated_output is not None
            assert res.validated_output.claim_origin == "llm_advisory"
            assert ctx.rag_ref in res.validated_output.evidence_refs
        else:
            assert res.validated_output is None
            assert res.semantically_verified is False

        return {
            "classification": "LIVE_GENERATIVE",
            "model": gen_model,
            "ok": res.ok,
            "status": res.status.value,
            "syntactically_valid_json": res.syntactically_valid_json,
            "schema_valid": res.schema_valid,
            "semantically_verified": res.semantically_verified,
            "latency_ms": res.latency_ms,
            "usage": res.usage.model_dump() if res.usage is not None else None,
            "error_category": res.error.category.value if res.error is not None else None,
        }

    summary = asyncio.run(_run_live_gen())
    print("DAY84_LIVE_GENERATIVE_SECURITY_GATE=" + json.dumps(summary))


# ---------------------------------------------------------------------------
# 5. Phase 4 Governance, Unmounted Provisional Routes, Migrations & No Phase 5+ Leaks
# ---------------------------------------------------------------------------

def test_day84_phase4_governance_boundaries_unmounted_routes_and_no_phase5_leaks() -> None:
    """[STATIC] Verify safe defaults, 44 OpenAPI paths, provisional POST 404s, 13 migrations, and zero Phase 5+ imports."""
    isolated = Settings(_env_file=None)
    assert isolated.LLM_ENABLED is False
    assert isolated.KNOWLEDGE_RAG_ENABLED is False
    assert isolated.TI_ENABLED is False
    assert isolated.TI_FEED_INGESTION_ENABLED is False
    assert isolated.TI_PERSISTENCE_ENABLED is False
    assert isolated.KNOWLEDGE_DOMAIN_MIN_SCORES_ENABLED is True
    assert DEFAULT_KNOWLEDGE_DOMAIN_MIN_SCORES == {
        "incident_postmortem": 0.38,
        "detection_guidance": 0.45,
        "mitre_attack": 0.45,
        "threat_playbook": 0.48,
        "ioc_context": 0.48,
        "vendor_advisory": 0.48,
    }

    openapi = app_main.app.openapi()
    paths = set(openapi.get("paths", {}).keys())
    assert len(paths) == 44
    assert "/api/v1/llm/status" in paths
    assert "/api/v1/llm/generate-structured" not in paths
    assert "/api/v1/llm/context" not in paths

    client = TestClient(app_main.app)
    assert client.post("/api/v1/llm/generate-structured", json={}).status_code == 404
    assert client.post("/api/v1/llm/context", json={}).status_code == 404

    repo_root = Path(__file__).resolve().parents[2]
    migrations_dir = repo_root / "backend" / "app" / "db" / "migrations"
    sql_files = sorted(p.name for p in migrations_dir.glob("*.sql"))
    assert len(sql_files) == 13
    assert sql_files[-1].startswith("014_")

    llm_dir = repo_root / "backend" / "app" / "llm"
    for py_file in llm_dir.glob("*.py"):
        content_l = py_file.read_text(encoding="utf-8").lower()
        for forbidden_mod in ("import langgraph", "from langgraph", "import shap", "from shap", "import neo4j", "from neo4j", "import openai", "from openai"):
            assert forbidden_mod not in content_l, f"Prohibited import '{forbidden_mod}' found in {py_file.name}"
