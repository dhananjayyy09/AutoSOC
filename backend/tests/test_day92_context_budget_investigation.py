"""
AutoSOC — Week 14 Day 92 Context-Budget Investigation & Baseline Measurement (RISK-P4-03)

Executed strictly BEFORE Day 93 enforcement edits to establish an empirical,
reproducible baseline separating all 9 required measurements:
  1. Raw retrieved characters and UTF-8 bytes
  2. Rendered untrusted JSON block characters and UTF-8 bytes
  3. Heuristic estimated token count (explicitly non-authoritative)
  4. Actual pre-inference tokenizer count (`None` when unsupported) / post-inference usage
  5. Trusted system + user task/delimiter prompt overhead
  6. Reserved output token budget (`max_tokens`)
  7. Configured vs declared provider context windows
  8. Effective context budget & `LLMMessage` 32,768-char / `num_ctx` overflow hazard
  9. Truncation status and retained `allowed_evidence_refs`
"""

from __future__ import annotations

import asyncio
import json
import math
from typing import Any, Dict, List

import httpx
import pytest
from pydantic import ValidationError

from app.core.config import Settings
from app.knowledge.contracts import (
    KnowledgeDomainEnum,
    RAGRetrievalResult,
    RAGRetrievalStatusEnum,
    RAGRetrievedChunk,
)
from app.llm import (
    LLMGenerationRequest,
    LLMMessage,
    LLMRagContextBoundary,
    LLMRagContextRequest,
    LLMRuntimeContextTelemetry,
    OllamaLLMProvider,
    build_llm_runtime_context_telemetry,
    summarize_rag_context_budget,
)
from app.llm.boundary import _STATIC_TRUSTED_SYSTEM_INSTRUCTIONS, _TASK_INSTRUCTIONS
from app.llm.contracts import LLMAnalysisTaskEnum


def _estimate_tokens_heuristic(text: str, *, chars_per_token: float = 3.5) -> int:
    """Conservative character/byte heuristic — explicitly NOT a verified tokenizer count."""
    if not text:
        return 0
    byte_len = len(text.encode("utf-8", errors="replace"))
    return max(1, math.ceil(max(len(text), byte_len) / chars_per_token))


def _make_sample_chunks(count: int, raw_chars_each: int) -> List[RAGRetrievedChunk]:
    domains = list(KnowledgeDomainEnum)
    chunks: List[RAGRetrievedChunk] = []
    for idx in range(count):
        prefix = f"chunk-{idx:02d} SSH brute force T1110 telemetry on bastion-01 UTF8-тест-安全: "
        pad_len = max(0, raw_chars_each - len(prefix))
        text = prefix + ("X" * pad_len)
        chunks.append(
            RAGRetrievedChunk(
                chunk_id=f"chk-{idx:02d}",
                document_id=f"doc-{idx:02d}",
                source_id="curated_soc_kb",
                external_id=f"EXT-REF-{idx:02d}",
                title=f"Curated Detection Playbook Entry #{idx:02d}",
                domain=domains[idx % len(domains)],
                tenant_id="tenant_alpha",
                chunk_index=idx,
                total_chunks=count,
                score=round(0.95 - (idx * 0.01), 3),
                text=text,
                mitre_tactics=["TA0006"],
                mitre_techniques=["T1110", "T1110.001"],
                ioc_refs=[f"198.51.100.{10 + idx}", "bastion-01.corp.local"],
                collected_at="2026-12-20T00:00:00Z",
                is_expired=False,
                revoked=False,
                is_untrusted_data=False,
                is_operational_eligible=True,
            )
        )
    return chunks


class _StaticChunkRetrievalService:
    def __init__(self, chunks: List[RAGRetrievedChunk]) -> None:
        self._chunks = chunks

    async def retrieve(self, request: Any, **_kw: Any) -> RAGRetrievalResult:
        subset = self._chunks[: request.top_k]
        return RAGRetrievalResult(
            status=RAGRetrievalStatusEnum.SUCCESS,
            diagnostic_code="ok",
            collection_name="autosoc_day92_measurement",
            query_length=len(request.query),
            top_k_requested=request.top_k,
            result_count=len(subset),
            results=subset,
        )


def test_day92_baseline_wrapper_expansion_and_message_overflow_hazard() -> None:
    """
    [FIXTURE/STATIC] Measure all 9 budget dimensions across baseline profiles and prove
    default raw-only bounds can exceed `num_ctx` and `LLMMessage` (32,768 chars).
    """
    cfg = Settings(_env_file=None)
    system_prompt = _STATIC_TRUSTED_SYSTEM_INSTRUCTIONS
    user_task_prefix = (
        f"Task={LLMAnalysisTaskEnum.TRIAGE_EXPLANATION.value}; "
        f"{_TASK_INSTRUCTIONS[LLMAnalysisTaskEnum.TRIAGE_EXPLANATION]}\n"
        "--- BEGIN UNTRUSTED ANALYST PROMPT ---\n"
        "Analyze SSH brute force attempts against bastion-01 and map MITRE evidence.\n"
        "--- END UNTRUSTED ANALYST PROMPT ---\n"
    )
    prompt_overhead_chars = len(system_prompt) + len(user_task_prefix)
    prompt_overhead_bytes = len(system_prompt.encode("utf-8")) + len(user_task_prefix.encode("utf-8"))
    prompt_overhead_est_tokens = _estimate_tokens_heuristic(system_prompt + user_task_prefix)
    reserved_output_tokens = cfg.LLM_MAX_TOKENS  # 512 default

    profiles = [
        ("P1_small_1x256", 1, 256, 1, 256, 2048),
        ("P2_compact_3x500", 3, 500, 3, 1500, 2048),
        ("P3_moderate_5x800", 5, 800, 5, 4000, 4096),
        ("P4a_default_5x1600_ctx2048", 5, 1600, 5, 8000, 2048),
        ("P4b_dense_20x400_ctx4096", 20, 400, 20, 8000, 4096),
        ("P5_max_raw_20x1600_ctx4096", 20, 1600, 20, 32768, 4096),
    ]
    rows: List[Dict[str, Any]] = []

    for label, chunk_n, raw_each, max_chunks, max_chars, sim_num_ctx in profiles:
        chunks = _make_sample_chunks(chunk_n, raw_each)
        boundary = LLMRagContextBoundary(
            retrieval_service=_StaticChunkRetrievalService(chunks),  # type: ignore[arg-type]
            require_tenant_scope=True,
        )
        bundle = asyncio.run(
            boundary.retrieve_context(
                LLMRagContextRequest(
                    query="SSH brute force bastion-01 T1110",
                    top_k=chunk_n,
                    max_context_chunks=max_chunks,
                    max_context_chars=max_chars,
                ),
                tenant_id="tenant_alpha",
            )
        )
        rendered = bundle.build_untrusted_context_block()
        raw_chars = sum(len(c.text) for c in bundle.chunks)
        raw_bytes = sum(len(c.text.encode("utf-8")) for c in bundle.chunks)
        rendered_chars = len(rendered)
        rendered_bytes = len(rendered.encode("utf-8"))
        est_rendered_tokens = _estimate_tokens_heuristic(rendered)
        effective_rag_token_budget = sim_num_ctx - reserved_output_tokens - prompt_overhead_est_tokens
        summary = summarize_rag_context_budget(bundle, configured_num_ctx_tokens=sim_num_ctx)

        full_user_msg = user_task_prefix + rendered
        exceeds_llm_message_limit = len(full_user_msg) > 32_768
        # Measure unconstrained serialized size without rendered capping to reproduce RISK-P4-03 hazard
        unconstrained_rendered = bundle.__class__.model_construct(
            tenant_id=bundle.tenant_id,
            trust_zone=bundle.trust_zone,
            chunks=[
                {
                    "evidence_ref_id": f"rag:{c.source_id}:{c.document_id}:{c.chunk_id}",
                    "source_id": c.source_id,
                    "document_id": c.document_id,
                    "chunk_id": c.chunk_id,
                    "domain": c.domain,
                    "title": c.title,
                    "external_id": c.external_id,
                    "score": c.score,
                    "mitre_techniques": list(c.mitre_techniques),
                    "ioc_refs": list(c.ioc_refs),
                    "is_untrusted_data": True,
                    "text": c.text,
                }
                for c in chunks[:max_chunks]
            ],
        )
        # Render raw-only JSON sizing directly
        unconstrained_json = json.dumps(
            {
                "tenant_scope": "tenant_alpha",
                "trust_zone": "untrusted_ti_data",
                "items": unconstrained_rendered.chunks,
            },
            indent=2,
            sort_keys=True,
        )
        unconstrained_full_msg = user_task_prefix + unconstrained_json
        unconstrained_exceeds_32k = len(unconstrained_full_msg) > 32_768
        if unconstrained_exceeds_32k:
            with pytest.raises(ValidationError):
                LLMMessage(role="user", content=unconstrained_full_msg)

        rows.append(
            {
                "profile": label,
                "chunks_retained": len(bundle.chunks),
                "evidence_refs_retained": len(bundle.allowed_evidence_refs),
                "context_truncated": bundle.context_truncated,
                "raw_chars": raw_chars,
                "raw_bytes": raw_bytes,
                "rendered_chars": rendered_chars,
                "rendered_bytes": rendered_bytes,
                "wrapper_expansion_ratio": summary["wrapper_expansion_ratio"],
                "estimated_rag_tokens": est_rendered_tokens,
                "actual_preinference_tokenizer_tokens": None,
                "prompt_overhead_chars": prompt_overhead_chars,
                "prompt_overhead_bytes": prompt_overhead_bytes,
                "prompt_overhead_est_tokens": prompt_overhead_est_tokens,
                "reserved_output_tokens": reserved_output_tokens,
                "configured_num_ctx_tokens": sim_num_ctx,
                "effective_rag_token_budget": effective_rag_token_budget,
                "exceeds_est_window_budget": est_rendered_tokens > effective_rag_token_budget,
                "exceeds_llm_message_32k_bounded": exceeds_llm_message_limit,
                "exceeds_llm_message_32k_unbounded": unconstrained_exceeds_32k,
                "context_consumption_verified": False,
            }
        )

    assert rows[0]["wrapper_expansion_ratio"] > 2.5
    # Same 8,000 raw chars across 20 smaller chunks renders almost double the wrapper overhead vs 5 chunks
    assert rows[3]["raw_chars"] == 8000
    assert rows[4]["raw_chars"] == 8000
    assert rows[4]["rendered_chars"] > rows[3]["rendered_chars"]
    assert rows[3]["exceeds_est_window_budget"] is True
    assert rows[4]["exceeds_est_window_budget"] is True
    assert rows[5]["exceeds_llm_message_32k_unbounded"] is True
    print("DAY92_BASELINE_MEASUREMENTS=" + json.dumps(rows))


def test_day92_runtime_telemetry_keeps_verified_consumption_false_on_estimates() -> None:
    """[STATIC/FIXTURE] Ensures char estimates never masquerade as verified token counts."""
    telemetry: LLMRuntimeContextTelemetry = build_llm_runtime_context_telemetry(
        configured_num_ctx_tokens=2048,
        declared_model_context_tokens=131072,
        requested_context_tokens=4096,
        max_output_tokens=512,
    )
    assert telemetry.effective_context_window_tokens == 2048
    assert telemetry.context_consumption_verified is False
    assert telemetry.rag_default_max_context_chars == 8000
    assert telemetry.max_input_message_chars == 32768


def test_day92_live_ollama_tokenizer_gap_and_json_expansion_measurement() -> None:
    """
    [LIVE] Inspect host Ollama /api/tags + /api/show and measure actual post-inference
    `prompt_eval_count` vs heuristic estimates on wrapped JSON context using llama3.2:1b.
    """
    try:
        tags = httpx.get("http://127.0.0.1:11434/api/tags", timeout=3.0)
        tags.raise_for_status()
    except Exception as exc:
        pytest.skip(f"BLOCKED: Host Ollama daemon unavailable ({type(exc).__name__})")

    models = [str(m.get("name") or "") for m in tags.json().get("models", []) if isinstance(m, dict)]
    if "llama3.2:1b" not in models or "all-minilm:latest" not in models:
        pytest.skip(f"BLOCKED: Expected host models absent (found={models})")

    show_resp = httpx.post(
        "http://127.0.0.1:11434/api/show",
        json={"name": "llama3.2:1b"},
        timeout=5.0,
    )
    show_resp.raise_for_status()
    show_data = show_resp.json()
    assert "completion" in (show_data.get("capabilities") or [])
    # Confirm /api/show returns static model metadata only, not an online pre-inference tokenize count
    assert "prompt_eval_count" not in show_data

    chunks = _make_sample_chunks(3, 500)
    boundary = LLMRagContextBoundary(
        retrieval_service=_StaticChunkRetrievalService(chunks),  # type: ignore[arg-type]
        require_tenant_scope=True,
    )
    bundle = asyncio.run(
        boundary.retrieve_context(
            LLMRagContextRequest(
                query="SSH brute force bastion-01",
                top_k=3,
                max_context_chunks=3,
                max_context_chars=1500,
            ),
            tenant_id="tenant_alpha",
        )
    )
    rendered = bundle.build_untrusted_context_block()
    raw_chars = sum(len(c.text) for c in bundle.chunks)
    rendered_chars = len(rendered)

    async def _measure_live() -> Dict[str, Any]:
        provider = OllamaLLMProvider(
            base_url="http://127.0.0.1:11434",
            model="llama3.2:1b",
            timeout_seconds=45.0,
            max_tokens=48,
            temperature=0.0,
            num_ctx=2048,
        )
        req = LLMGenerationRequest(
            messages=[
                LLMMessage(role="system", content=_STATIC_TRUSTED_SYSTEM_INSTRUCTIONS),
                LLMMessage(
                    role="user",
                    content=(
                        f"{rendered}\nReturn JSON with insufficient_evidence=true and assessment='uncertain'."
                    ),
                ),
            ],
            max_tokens=48,
            temperature=0.0,
            json_mode=True,
        )
        resp = await provider.generate(req)
        assert resp.ok is True, f"Live Ollama measure failed: {resp.error}"
        assert resp.usage is not None
        assert resp.usage.prompt_tokens is not None and resp.usage.prompt_tokens > 0
        total_input_chars = sum(len(m.content) for m in req.messages)
        chars_per_actual_token = round(total_input_chars / resp.usage.prompt_tokens, 3)
        return {
            "model": resp.model,
            "configured_num_ctx": 2048,
            "raw_rag_chars": raw_chars,
            "rendered_rag_chars": rendered_chars,
            "total_input_chars": total_input_chars,
            "heuristic_est_tokens_at_3_5": _estimate_tokens_heuristic(
                "\n".join(m.content for m in req.messages)
            ),
            "actual_prompt_eval_count": resp.usage.prompt_tokens,
            "actual_completion_eval_count": resp.usage.completion_tokens,
            "measured_chars_per_actual_token": chars_per_actual_token,
            "latency_ms": resp.latency_ms,
        }

    live_metrics = asyncio.run(_measure_live())
    assert live_metrics["rendered_rag_chars"] > live_metrics["raw_rag_chars"]
    print("DAY92_LIVE_OLLAMA_MEASUREMENT=" + json.dumps(live_metrics))
