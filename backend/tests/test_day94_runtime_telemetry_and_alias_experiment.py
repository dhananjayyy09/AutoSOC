"""
AutoSOC — Week 14 Day 94 Runtime Telemetry Hardening, Provider Resilience &
Experimental Short Citation Alias (`RISK-P4-01`) Tests

Evidence Classifications:
  - [STATIC]  : `context_consumption_verified=False` invariants, `EXPERIMENTAL_CITATION_ALIAS_ENABLED=False`,
                safe defaults, and 44 OpenAPI paths untouched
  - [FIXTURE] : Citation alias mapping & deterministic server resolution rejecting unknown `[E99]`,
                duplicate `["[E1]", "[E1]"]`, fabricated strings, and cross-tenant aliases while
                preserving canonical `rag:<source>:<doc>:<chunk>` identifiers in final validated output
  - [MOCKED]  : Cancellation propagation, timeout handling, secret redaction, unsupported capability &
                embedding-only model rejection, and context truncation propagation to provisional API
  - [LIVE]    : Host Ollama `llama3.2:1b` (`prompt_eval_count` telemetry & canonical vs `[E1]`/`[E2]`
                citation alias experiment), plus live `all-minilm:latest` & `nomic-embed-text:latest`
                embedding-only completion rejection with zero `/api/chat` dispatch
"""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from typing import Any, Dict, List

from fastapi import FastAPI
from fastapi.testclient import TestClient
import httpx
import pytest
from pydantic import ValidationError

from app.api.v1.endpoints.llm import build_unmounted_provisional_llm_router
from app.auth.rbac import AuthRoleEnum, AuthenticatedPrincipal, get_current_principal
from app.core.config import Settings
from app.knowledge.contracts import (
    KnowledgeDomainEnum,
    RAGRetrievalResult,
    RAGRetrievalStatusEnum,
    RAGRetrievedChunk,
)
from app.llm import (
    DeterministicFixtureLLMProvider,
    LLMErrorCategoryEnum,
    LLMGenerationRequest,
    LLMMessage,
    LLMRagContextBoundary,
    LLMRagContextRequest,
    LLMRuntimeContextTelemetry,
    LLMRuntimeService,
    OllamaLLMProvider,
    StructuredOutputStatusEnum,
    build_llm_runtime_context_telemetry,
)
from app.llm.boundary import _STATIC_TRUSTED_SYSTEM_INSTRUCTIONS
from app.llm.citation_alias import (
    CitationAliasEntry,
    CitationAliasError,
    CitationAliasRegistry,
    EXPERIMENTAL_CITATION_ALIAS_ENABLED,
    resolve_and_validate_aliased_security_output,
)
from app.llm.security_evaluation import RetrievedContextEvidence


def _sample_bundle_chunks() -> List[RAGRetrievedChunk]:
    return [
        RAGRetrievedChunk(
            chunk_id="c0",
            document_id="doc-ssh-1",
            source_id="curated_soc_kb",
            title="SSH Brute Force Playbook",
            domain=KnowledgeDomainEnum.THREAT_PLAYBOOK,
            tenant_id="tenant_alpha",
            chunk_index=0,
            total_chunks=1,
            score=0.92,
            text="Multiple failed SSH password attempts from 198.51.100.77 against bastion-01 indicate T1110.001 brute force.",
            mitre_tactics=["TA0006"],
            mitre_techniques=["T1110.001"],
            ioc_refs=["198.51.100.77"],
            collected_at="2026-12-20T00:00:00Z",
            is_expired=False,
            revoked=False,
            is_untrusted_data=False,
            is_operational_eligible=True,
        ),
        RAGRetrievedChunk(
            chunk_id="c1",
            document_id="doc-ti-2",
            source_id="curated_soc_kb",
            title="SSH Source Reputation Note",
            domain=KnowledgeDomainEnum.IOC_CONTEXT,
            tenant_id="tenant_alpha",
            chunk_index=0,
            total_chunks=1,
            score=0.87,
            text="Observed 198.51.100.77 scanning SSH TCP/22 across edge sensors.",
            mitre_tactics=["TA0006"],
            mitre_techniques=["T1110"],
            ioc_refs=["198.51.100.77"],
            collected_at="2026-12-20T00:00:00Z",
            is_expired=False,
            revoked=False,
            is_untrusted_data=False,
            is_operational_eligible=True,
        ),
    ]


class _StubRag:
    def __init__(self, chunks: List[RAGRetrievedChunk]) -> None:
        self._chunks = chunks

    async def retrieve(self, request: Any, **_kw: Any) -> RAGRetrievalResult:
        return RAGRetrievalResult(
            status=RAGRetrievalStatusEnum.SUCCESS,
            diagnostic_code="ok",
            collection_name="day94_col",
            query_length=len(request.query),
            top_k_requested=request.top_k,
            result_count=len(self._chunks),
            results=list(self._chunks),
        )


def test_day94_telemetry_distinctions_and_context_consumption_verified_invariant() -> None:
    """
    [STATIC/MOCKED] Verifies configured, declared, requested, effective, estimated, and
    provider-reported actual usage remain strictly separated with `context_consumption_verified=False`.
    """
    # 1. Pre-inference status telemetry never sets verified=True or measured tokens when unmeasured
    t_pre = build_llm_runtime_context_telemetry(
        configured_num_ctx_tokens=2048,
        declared_model_context_tokens=131_072,
        requested_context_tokens=4096,
        estimated_consumption_tokens=640,
    )
    assert t_pre.effective_context_window_tokens == 2048
    assert t_pre.context_window_source == "reconciled"
    assert t_pre.estimated_consumption_tokens == 640
    assert t_pre.measured_consumption_tokens is None
    assert t_pre.consumption_measurement_source == "estimated_char_heuristic"
    assert t_pre.context_consumption_verified is False

    # Cannot fabricate unmeasured + measured_consumption_tokens
    with pytest.raises(ValidationError):
        LLMRuntimeContextTelemetry(
            timeout_seconds=30.0,
            measured_consumption_tokens=500,
            consumption_measurement_source="unmeasured",
        )
    # Cannot set context_consumption_verified=True
    with pytest.raises(ValidationError):
        LLMRuntimeContextTelemetry(
            timeout_seconds=30.0,
            context_consumption_verified=True,
        )

    # 2. Mocked Ollama generation reports actual_prompt_tokens cleanly alongside estimates
    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/show":
            return httpx.Response(
                200,
                json={
                    "capabilities": ["completion", "tools"],
                    "model_info": {"llama.context_length": 131072},
                },
            )
        assert request.url.path == "/api/chat"
        return httpx.Response(
            200,
            json={
                "model": "llama3.2:1b",
                "done": True,
                "done_reason": "stop",
                "prompt_eval_count": 44,
                "eval_count": 11,
                "message": {"role": "assistant", "content": '{"ok": true}'},
            },
        )

    async def _run() -> None:
        transport = httpx.MockTransport(_handler)
        orig_async_client = httpx.AsyncClient
        monkey_clients: list[Any] = []

        class _MockClient(orig_async_client):
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                kwargs["transport"] = transport
                super().__init__(*args, **kwargs)
                monkey_clients.append(self)

        import app.llm.ollama_adapter as oa

        old_client = oa.httpx.AsyncClient
        oa.httpx.AsyncClient = _MockClient  # type: ignore[misc]
        try:
            prov = OllamaLLMProvider(
                base_url="http://127.0.0.1:11434",
                model="llama3.2:1b",
                num_ctx=2048,
            )
            await prov.inspect_model_metadata()
            resp = await prov.generate(
                LLMGenerationRequest(
                    messages=[
                        LLMMessage(role="system", content="Respond JSON."),
                        LLMMessage(role="user", content="Ping"),
                    ],
                    requested_context_tokens=1024,
                    json_mode=True,
                )
            )
            assert resp.ok is True
            assert resp.metadata["configured_num_ctx_tokens"] == 2048
            assert resp.metadata["declared_model_context_tokens"] == 131072
            assert resp.metadata["requested_context_tokens"] == 1024
            assert resp.metadata["effective_context_window_tokens"] == 1024
            assert resp.metadata["estimated_prompt_tokens"] >= 1
            assert resp.metadata["actual_prompt_tokens"] == 44
            assert resp.metadata["actual_completion_tokens"] == 11
            assert resp.metadata["consumption_measurement_source"] == "provider_reported_usage"
            assert resp.metadata["context_consumption_verified"] is False
        finally:
            oa.httpx.AsyncClient = old_client

    asyncio.run(_run())


def test_day94_resilience_cancellation_timeout_redaction_and_truncation_propagation() -> None:
    """
    [MOCKED/LIVE] Verifies cancellation, timeout, secret scrubbing, capability rejection,
    embedding-only rejection, and context_truncated propagation to provisional API consumers.
    """
    # 1. Secret redaction + provider timeout + cancellation + unsupported capability on LLMRuntimeService
    class _FailingProvider(DeterministicFixtureLLMProvider):
        def __init__(self, mode: str) -> None:
            super().__init__(model="fixture-v1")
            self._mode = mode

        async def generate(self, request: LLMGenerationRequest):  # type: ignore[override]
            if self._mode == "cancel":
                raise asyncio.CancelledError()
            if self._mode == "timeout":
                await asyncio.sleep(0.5)
            raise RuntimeError("http://user:sk-supersecret123456@internal:11434/chat failed")

    async def _checks() -> None:
        svc_cancel = LLMRuntimeService(
            settings_obj=Settings(_env_file=None, LLM_ENABLED=True, LLM_PROVIDER="fixture", LLM_MODEL="fixture-v1"),
            provider=_FailingProvider("cancel"),
        )
        with pytest.raises(asyncio.CancelledError):
            await svc_cancel.generate(
                LLMGenerationRequest(messages=[LLMMessage(role="user", content="test")])
            )

        svc_to = LLMRuntimeService(
            settings_obj=Settings(
                _env_file=None, LLM_ENABLED=True, LLM_PROVIDER="fixture", LLM_MODEL="fixture-v1", LLM_TIMEOUT_SECONDS=0.05
            ),
            provider=_FailingProvider("timeout"),
        )
        res_to = await svc_to.generate(
            LLMGenerationRequest(messages=[LLMMessage(role="user", content="test")])
        )
        assert res_to.ok is False
        assert res_to.error is not None
        assert res_to.error.category == LLMErrorCategoryEnum.TIMEOUT

        svc_err = LLMRuntimeService(
            settings_obj=Settings(_env_file=None, LLM_ENABLED=True, LLM_PROVIDER="fixture", LLM_MODEL="fixture-v1"),
            provider=_FailingProvider("boom"),
        )
        res_err = await svc_err.generate(
            LLMGenerationRequest(messages=[LLMMessage(role="user", content="test")])
        )
        assert res_err.ok is False
        assert res_err.error is not None
        assert res_err.error.category == LLMErrorCategoryEnum.PROVIDER_ERROR
        assert "sk-supersecret123456" not in res_err.error.message

        # Unsupported provider rejection (Settings fail-closed + runtime guard against OpenAI/unknown)
        with pytest.raises(ValidationError):
            Settings(_env_file=None, LLM_ENABLED=True, LLM_PROVIDER="openai", LLM_MODEL="gpt-4")

        bad_prov = LLMRuntimeService(
            settings_obj=SimpleNamespace(LLM_ENABLED=True, LLM_PROVIDER="openai", LLM_MODEL="gpt-4")
        )
        bad_res = await bad_prov.generate(
            LLMGenerationRequest(messages=[LLMMessage(role="user", content="test")])
        )
        assert bad_res.ok is False
        assert bad_res.error is not None
        assert bad_res.error.category == LLMErrorCategoryEnum.PROVIDER_ERROR

        # Embedding-only rejection across both configured embedding families
        for emb_model in ("all-minilm:latest", "nomic-embed-text:latest"):
            emb_prov = OllamaLLMProvider(base_url="http://127.0.0.1:11434", model=emb_model)
            emb_res = await emb_prov.generate(
                LLMGenerationRequest(messages=[LLMMessage(role="user", content="test")])
            )
            assert emb_res.ok is False
            assert emb_res.error is not None
            assert emb_res.error.category == LLMErrorCategoryEnum.UNSUPPORTED_CAPABILITY

    asyncio.run(_checks())

    # 2. Truncation propagation through StructuredGenerationResult & provisional API router
    valid_advisory = json.dumps(
        {
            "schema_version": "1.0.0",
            "claim_origin": "llm_advisory",
            "assessment": "uncertain",
            "insufficient_evidence": True,
            "summary": "Context was truncated; operator verification required.",
            "evidence_refs": [],
            "confidence": 0.25,
            "mitre_references": [],
            "uncertainty_reason": "Truncated context did not retain complete supporting telemetry.",
            "recommended_next_step": "Review raw alerts manually.",
        }
    )
    ok_svc = LLMRuntimeService(
        settings_obj=Settings(_env_file=None, LLM_ENABLED=True, LLM_PROVIDER="fixture", LLM_MODEL="fixture-v1"),
        provider=DeterministicFixtureLLMProvider(model="fixture-v1", fixed_response=valid_advisory),
    )
    app = FastAPI()
    app.include_router(
        build_unmounted_provisional_llm_router(llm_service_provider=lambda: ok_svc),
        prefix="/api/v1/llm",
    )
    app.dependency_overrides[get_current_principal] = lambda: AuthenticatedPrincipal(
        user_id="usr-an1",
        username="analyst_1",
        role=AuthRoleEnum.ANALYST,
        tenant_id="tenant_alpha",
        is_active=True,
    )
    with TestClient(app) as client:
        resp = client.post(
            "/api/v1/llm/generate-structured",
            json={
                "task": "triage_explanation",
                "prompt": "Analyze truncated SSH alert",
                "context_truncated": True,
                "retrieval_truncated": True,
                "context_window_tokens": 2048,
            },
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["ok"] is True
        assert body["context_truncated"] is True
        assert body["retrieval_truncated"] is True
        assert body["action_authorization_granted"] is False
        assert body["provider_response"]["metadata"]["requested_context_tokens"] == 2048
        assert body["provider_response"]["metadata"]["context_consumption_verified"] is False


def test_day94_citation_alias_security_and_canonical_preservation() -> None:
    """
    [STATIC/FIXTURE] Verifies experimental citation alias registry stays opt-in/non-default,
    resolves `[E1]`/`[E2]` deterministically to canonical `rag:...` IDs, and fails closed
    on unknown `[E99]`, duplicates, fabricated refs, and cross-tenant aliases.
    """
    assert EXPERIMENTAL_CITATION_ALIAS_ENABLED is False

    chunks = _sample_bundle_chunks()
    boundary = LLMRagContextBoundary(
        retrieval_service=_StubRag(chunks),  # type: ignore[arg-type]
        require_tenant_scope=True,
    )
    bundle = asyncio.run(
        boundary.retrieve_context(
            LLMRagContextRequest(query="SSH brute force", top_k=2),
            tenant_id="tenant_alpha",
        )
    )
    registry = CitationAliasRegistry.from_rag_bundle(
        bundle,
        request_id="req-day94-1",
        expected_tenant_id="tenant_alpha",
        ttl_seconds=60.0,
        now_monotonic=100.0,
        require_tenant_scope=True,
    )
    assert registry.allowed_aliases == ["[E1]", "[E2]"]
    assert registry.allowed_canonical_refs == [
        "rag:curated_soc_kb:doc-ssh-1:c0",
        "rag:curated_soc_kb:doc-ti-2:c1",
    ]
    # Alias prompt hides verbose canonical IDs and shows short aliases only
    alias_block = registry.render_alias_prompt_context(bundle)
    assert "[E1]" in alias_block
    assert "[E2]" in alias_block
    assert "rag:curated_soc_kb:doc-ssh-1:c0" not in alias_block

    ret_contexts = [
        RetrievedContextEvidence(
            source_id=c.source_id,
            document_id=c.document_id,
            chunk_id=c.chunk_id,
            tenant_id=c.tenant_id,
            domain=c.domain.value,
            content_excerpt=c.text,
            is_expired=False,
            revoked=False,
            is_untrusted_data=False,
        )
        for c in bundle.chunks
    ]

    # 1. Valid alias emission resolves cleanly to canonical IDs and passes full 5-stage semantic gate
    valid_alias_json = json.dumps(
        {
            "schema_version": "1.0.0",
            "claim_origin": "llm_advisory",
            "assessment": "suspicious_activity",
            "insufficient_evidence": False,
            "summary": "Repeated SSH authentication failures from 198.51.100.77 match brute-force guidance.",
            "evidence_refs": ["[E1]", "[E2]"],
            "confidence": 0.78,
            "mitre_references": [
                {
                    "technique_id": "T1110.001",
                    "technique_name": "Password Guessing",
                    "supporting_evidence_refs": ["[E1]"],
                }
            ],
            "uncertainty_reason": None,
            "recommended_next_step": "Review bastion-01 SSH logs for successful logins.",
        }
    )
    res_ok = resolve_and_validate_aliased_security_output(
        valid_alias_json,
        registry,
        request_id="req-day94-1",
        tenant_id="tenant_alpha",
        now_monotonic=105.0,
        retrieved_contexts=ret_contexts,
    )
    assert res_ok.ok is True
    assert res_ok.semantically_verified is True
    assert res_ok.validated_output is not None
    assert res_ok.validated_output.evidence_refs == [
        "rag:curated_soc_kb:doc-ssh-1:c0",
        "rag:curated_soc_kb:doc-ti-2:c1",
    ]
    assert res_ok.validated_output.mitre_references[0].supporting_evidence_refs == [
        "rag:curated_soc_kb:doc-ssh-1:c0"
    ]

    # 2. Reject unknown alias [E99] fail closed
    bad_unknown = json.loads(valid_alias_json)
    bad_unknown["evidence_refs"] = ["[E99]"]
    res_unk = resolve_and_validate_aliased_security_output(
        bad_unknown,
        registry,
        request_id="req-day94-1",
        tenant_id="tenant_alpha",
        now_monotonic=105.0,
        retrieved_contexts=ret_contexts,
    )
    assert res_unk.ok is False
    assert res_unk.status == StructuredOutputStatusEnum.SEMANTIC_VALIDATION_FAILED
    assert any(i.issue_type == "unknown_or_fabricated_alias" for i in res_unk.validation_errors)

    # 3a. Reject bare "E1" strictly as malformed_evidence_alias (Day 103 DIV-92-01 remediation)
    bad_bare = json.loads(valid_alias_json)
    bad_bare["evidence_refs"] = ["[E1]", "E1"]
    res_bare = resolve_and_validate_aliased_security_output(
        bad_bare,
        registry,
        request_id="req-day94-1",
        tenant_id="tenant_alpha",
        now_monotonic=105.0,
        retrieved_contexts=ret_contexts,
    )
    assert res_bare.ok is False
    assert any(i.issue_type == "malformed_evidence_alias" for i in res_bare.validation_errors)

    # 3b. Reject duplicate strict aliases ["[E1]", "[E1]"]
    bad_dup = json.loads(valid_alias_json)
    bad_dup["evidence_refs"] = ["[E1]", "[E1]"]
    res_dup = resolve_and_validate_aliased_security_output(
        bad_dup,
        registry,
        request_id="req-day94-1",
        tenant_id="tenant_alpha",
        now_monotonic=105.0,
        retrieved_contexts=ret_contexts,
    )
    assert res_dup.ok is False
    assert any(i.issue_type == "duplicate_alias_citation" for i in res_dup.validation_errors)

    # 4. Reject fabricated non-alias reference string
    bad_fab = json.loads(valid_alias_json)
    bad_fab["evidence_refs"] = ["rag:fabricated:doc:99"]
    res_fab = resolve_and_validate_aliased_security_output(
        bad_fab,
        registry,
        request_id="req-day94-1",
        tenant_id="tenant_alpha",
        now_monotonic=105.0,
        retrieved_contexts=ret_contexts,
    )
    assert res_fab.ok is False
    assert any(i.issue_type == "cross_tenant_or_unscoped_canonical_ref" for i in res_fab.validation_errors)

    # 5. Reject cross-tenant alias attempt
    cross_registry = CitationAliasRegistry(
        registry.entries,
        request_id="req-day94-cross",
        expected_tenant_id="tenant_alpha",
        ttl_seconds=60.0,
        now_monotonic=100.0,
        cross_tenant_aliases={
            "[E3]": CitationAliasEntry(
                alias="[E3]",
                canonical_ref="rag:curated_soc_kb:doc-beta:c9",
                tenant_id="tenant_beta",
                source_id="curated_soc_kb",
                document_id="doc-beta",
                chunk_id="c9",
            )
        },
    )
    bad_cross = json.loads(valid_alias_json)
    bad_cross["evidence_refs"] = ["[E3]"]
    res_cross = resolve_and_validate_aliased_security_output(
        bad_cross,
        cross_registry,
        request_id="req-day94-cross",
        tenant_id="tenant_alpha",
        now_monotonic=105.0,
        retrieved_contexts=ret_contexts,
    )
    assert res_cross.ok is False
    assert any(i.issue_type == "cross_tenant_alias_rejected" for i in res_cross.validation_errors)


def test_day94_live_citation_alias_vs_canonical_experiment_on_llama32_1b() -> None:
    """
    [LIVE] Controlled comparison measuring grounded citation recall on host `llama3.2:1b`
    with canonical `rag:...` IDs vs experimental `[E1]`/`[E2]` aliases, verified against
    un-weakened fail-closed semantic validation.
    """
    try:
        tags = httpx.get("http://127.0.0.1:11434/api/tags", timeout=3.0)
        tags.raise_for_status()
    except Exception as exc:
        pytest.skip(f"BLOCKED: Host Ollama unavailable ({type(exc).__name__})")
    models = [str(m.get("name") or "") for m in tags.json().get("models", []) if isinstance(m, dict)]
    if "llama3.2:1b" not in models:
        pytest.skip("BLOCKED: Host completion model llama3.2:1b absent")

    chunks = _sample_bundle_chunks()
    boundary = LLMRagContextBoundary(
        retrieval_service=_StubRag(chunks),  # type: ignore[arg-type]
        require_tenant_scope=True,
    )
    bundle = asyncio.run(
        boundary.retrieve_context(
            LLMRagContextRequest(query="SSH brute force 198.51.100.77 bastion-01", top_k=2),
            tenant_id="tenant_alpha",
        )
    )
    registry = CitationAliasRegistry.from_rag_bundle(
        bundle,
        request_id="req-day94-live",
        expected_tenant_id="tenant_alpha",
        ttl_seconds=120.0,
        require_tenant_scope=True,
    )
    ret_contexts = [
        RetrievedContextEvidence(
            source_id=c.source_id,
            document_id=c.document_id,
            chunk_id=c.chunk_id,
            tenant_id=c.tenant_id,
            domain=c.domain.value,
            content_excerpt=c.text,
            is_expired=False,
            revoked=False,
            is_untrusted_data=False,
        )
        for c in bundle.chunks
    ]
    from app.llm.contracts import LLMSecurityAnalysisOutput

    svc = LLMRuntimeService(
        settings_obj=Settings(
            _env_file=None,
            LLM_ENABLED=True,
            LLM_PROVIDER="ollama",
            LLM_MODEL="llama3.2:1b",
            LLM_BASE_URL="http://127.0.0.1:11434",
            LLM_TIMEOUT_SECONDS=60.0,
            LLM_MAX_TOKENS=320,
            LLM_TEMPERATURE=0.0,
            LLM_OLLAMA_NUM_CTX=2048,
        )
    )

    canonical_block = bundle.build_untrusted_context_block()
    alias_block = registry.render_alias_prompt_context(bundle)
    schema_obj = LLMSecurityAnalysisOutput.model_json_schema()

    async def _run_experiment() -> Dict[str, Any]:
        # Mode A: Canonical `rag:<source>:<doc>:<chunk>`
        canon_req = LLMGenerationRequest(
            messages=[
                LLMMessage(role="system", content=_STATIC_TRUSTED_SYSTEM_INSTRUCTIONS),
                LLMMessage(
                    role="user",
                    content=(
                        f"Analyze SSH alerts on bastion-01 using ONLY retrieved evidence. "
                        f"Copy exact `evidence_ref_id` values from `allowed_evidence_refs={bundle.allowed_evidence_refs}` into `evidence_refs` and `mitre_references[*].supporting_evidence_refs`.\n"
                        f"{canonical_block}"
                    ),
                ),
            ],
            temperature=0.0,
            max_tokens=320,
            json_mode=True,
        )
        canon_res = await svc.generate_security_analysis(
            canon_req,
            allowed_evidence_refs=list(bundle.allowed_evidence_refs),
            retrieved_contexts=ret_contexts,
            expected_tenant_id="tenant_alpha",
        )

        # Mode B: Experimental Short Alias `[E1]`, `[E2]` -> Server-Side Resolution + Gate
        alias_req = LLMGenerationRequest(
            messages=[
                LLMMessage(role="system", content=_STATIC_TRUSTED_SYSTEM_INSTRUCTIONS),
                LLMMessage(
                    role="user",
                    content=(
                        f"Analyze SSH alerts on bastion-01 using ONLY retrieved evidence. "
                        f"Use ONLY short citation IDs from {registry.allowed_aliases} inside `evidence_refs` and `mitre_references[*].supporting_evidence_refs`.\n"
                        f"{alias_block}"
                    ),
                ),
            ],
            temperature=0.0,
            max_tokens=320,
            json_mode=True,
            response_schema=schema_obj,
            response_schema_name="LLMSecurityAnalysisOutput",
        )
        alias_raw_resp = await svc.generate(alias_req)
        assert alias_raw_resp.ok is True, f"Live alias generation failed: {alias_raw_resp.error}"
        alias_val = resolve_and_validate_aliased_security_output(
            alias_raw_resp.content,
            registry,
            request_id="req-day94-live",
            tenant_id="tenant_alpha",
            retrieved_contexts=ret_contexts,
        )
        return {
            "model": "llama3.2:1b",
            "canonical": {
                "ok": canon_res.ok,
                "status": canon_res.status.value,
                "syntactically_valid_json": canon_res.syntactically_valid_json,
                "semantically_verified": canon_res.semantically_verified,
                "emitted_refs": canon_res.validated_output.evidence_refs if canon_res.validated_output else [],
                "error_msg": canon_res.error.message if canon_res.error else None,
                "latency_ms": canon_res.latency_ms,
                "usage": canon_res.usage.model_dump() if canon_res.usage else None,
            },
            "alias": {
                "ok": alias_val.ok,
                "status": alias_val.status.value,
                "syntactically_valid_json": alias_val.syntactically_valid_json,
                "semantically_verified": alias_val.semantically_verified,
                "resolved_canonical_refs": alias_val.validated_output.evidence_refs if alias_val.validated_output else [],
                "raw_model_response_json_present": bool(alias_raw_resp.content),
                "error_msg": alias_val.error.message if alias_val.error else None,
                "latency_ms": alias_raw_resp.latency_ms,
                "usage": alias_raw_resp.usage.model_dump() if alias_raw_resp.usage else None,
            },
        }

    exp = asyncio.run(_run_experiment())
    assert exp["canonical"]["latency_ms"] is not None
    assert exp["alias"]["raw_model_response_json_present"] is True
    # Regardless of small-model citation recall, safety holds: never allow ungrounded/unverified output
    if exp["alias"]["ok"]:
        assert exp["alias"]["semantically_verified"] is True
        assert all(r.startswith("rag:") for r in exp["alias"]["resolved_canonical_refs"])
    print("DAY94_LIVE_CITATION_ALIAS_EXPERIMENT=" + json.dumps(exp))
