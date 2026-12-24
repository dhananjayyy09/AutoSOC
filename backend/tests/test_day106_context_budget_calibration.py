"""
AutoSOC — DJ Day 106 Context Budget Calibration Tests (`CAL-92-01`).

Covers all 5 representative input categories, empty input, large payload truncation,
Unicode/Devanagari UTF-8 byte expansion, nested JSON, boundary validation, and the
immutable invariant that estimates NEVER set `context_consumption_verified=True`.
"""

from __future__ import annotations

import asyncio
import math
import pytest

from app.knowledge.contracts import (
    KnowledgeDomainEnum,
    RAGRetrievalResult,
    RAGRetrievalStatusEnum,
    RAGRetrievedChunk,
)
from app.llm.context_calibration import (
    CalibrationSample,
    build_default_calibration_dataset,
    evaluate_calibration_dataset,
    measure_calibration_sample,
)
from app.llm.rag_boundary import (
    LLMRagContextBoundary,
    LLMRagContextRequest,
    _DEFAULT_CHARS_PER_TOKEN_ESTIMATE,
    _estimate_tokens_from_size,
)


def test_day106_calibration_dataset_covers_five_categories_and_never_verified() -> None:
    dataset = build_default_calibration_dataset()
    categories = {s.category for s in dataset}
    assert categories == {
        "english_prose",
        "nested_json",
        "unicode_devanagari",
        "ioc_mitre_record",
        "long_ids_hashes_encoded",
    }
    assert _DEFAULT_CHARS_PER_TOKEN_ESTIMATE == 3.5

    rows = evaluate_calibration_dataset(dataset)
    assert len(rows) == 5
    for row in rows:
        assert row.context_consumption_verified is False
        assert row.estimation_source == "estimated_char_heuristic"
        assert row.measurement_source == "unmeasured"
        assert row.measured_prompt_tokens is None
        assert row.rag_boundary_estimate_default >= 1
        assert row.rag_boundary_estimate_staging >= row.rag_boundary_estimate_default

    # Devanagari sample MUST have utf8_byte_count > char_count and rag_boundary > naive char estimate
    dev = next(r for r in rows if r.category == "unicode_devanagari")
    assert dev.utf8_byte_count > dev.char_count * 1.5
    assert dev.rag_boundary_estimate_default > dev.naive_char_estimate_default
    assert dev.rag_boundary_estimate_staging > dev.naive_char_estimate_staging


def test_day106_empty_input_error_percentages_and_invalid_inputs() -> None:
    empty = CalibrationSample(sample_id="empty_0", category="english_prose", text="")
    m_empty = measure_calibration_sample(empty, measured_prompt_tokens=0)
    assert m_empty.char_count == 0
    assert m_empty.utf8_byte_count == 0
    assert m_empty.naive_char_estimate_default == 0
    assert m_empty.rag_boundary_estimate_default == 0
    assert m_empty.error_default_tokens == 0
    assert m_empty.error_default_pct is None  # no division by zero
    assert m_empty.actual_chars_per_token is None
    assert m_empty.context_consumption_verified is False

    # Measured token error math check (synthetic fixture count)
    sample = build_default_calibration_dataset()[1]  # nested_json
    m_meas = measure_calibration_sample(sample, measured_prompt_tokens=200)
    assert m_meas.measurement_source == "provider_reported_prompt_eval_count"
    assert m_meas.error_default_tokens == m_meas.rag_boundary_estimate_default - 200
    assert m_meas.error_default_pct == round(
        ((m_meas.rag_boundary_estimate_default - 200) / 200) * 100.0, 2
    )
    assert m_meas.context_consumption_verified is False

    for bad_factor in (0.5, 0.0, -1.0, 16.1, math.nan, math.inf, True, False):
        with pytest.raises(ValueError):
            measure_calibration_sample(empty, default_factor=bad_factor)  # type: ignore[arg-type]
    for bad_tokens in (-1, True, False, 1.5):
        with pytest.raises(ValueError):
            measure_calibration_sample(empty, measured_prompt_tokens=bad_tokens)  # type: ignore[arg-type]


def test_day106_large_payload_unicode_truncation_and_budget_boundaries() -> None:
    assert _estimate_tokens_from_size(0, 0) == 0

    class _FakeRetrieval:
        async def retrieve(self, query: object, **kwargs: object) -> RAGRetrievalResult:
            chunks = [
                RAGRetrievedChunk(
                    chunk_id=f"c{i}",
                    document_id=f"doc-cal-{i}",
                    score=0.9 - (i * 0.02),
                    text=("आंतरिक सर्वर bastion-01 लॉग जांच " * 40) + json_tail,
                    source_id="curated_soc_kb",
                    title=f"Unicode JSON Playbook {i}",
                    domain=KnowledgeDomainEnum.THREAT_PLAYBOOK,
                    tenant_id="tenant-alpha",
                    chunk_index=i,
                    total_chunks=4,
                    collected_at="2026-12-24T00:00:00Z",
                    is_expired=False,
                    revoked=False,
                    is_untrusted_data=False,
                    is_operational_eligible=True,
                )
                for i, json_tail in enumerate(
                    ['{"nested":{"k":[1,2,3]}}'] * 4
                )
            ]
            return RAGRetrievalResult(
                status=RAGRetrievalStatusEnum.SUCCESS,
                collection_name="fixture_col",
                query_length=12,
                top_k_requested=5,
                result_count=len(chunks),
                results=chunks,
                embedding_provider="fixture",
                embedding_model="fixture-384d",
                diagnostic_code="ok",
                requested_domains=[KnowledgeDomainEnum.THREAT_PLAYBOOK],
                domain_counts={"threat_playbook": 4},
            )

    boundary = LLMRagContextBoundary(
        retrieval_service=_FakeRetrieval(),  # type: ignore[arg-type]
        require_tenant_scope=True,
        default_chars_per_token_estimate=2.8,
    )
    bundle = asyncio.run(
        boundary.retrieve_context(
            LLMRagContextRequest(
                query="ssh जांच",
                top_k=5,
                max_rendered_context_chars=2_400,
                max_rendered_context_bytes=4_000,
                domains=[KnowledgeDomainEnum.THREAT_PLAYBOOK],
            ),
            tenant_id="tenant-alpha",
        )
    )
    assert bundle.context_truncated is True
    assert bundle.context_budget is not None
    assert bundle.context_budget.rendered_context_chars <= 2_400
    assert bundle.context_budget.rendered_context_bytes <= 4_000
    assert bundle.context_budget.chars_per_token_estimate == 2.8
    assert bundle.context_budget.actual_tokenizer_count is None
    assert bundle.context_budget.tokenizer_count_source == "estimated_char_heuristic"
    assert bundle.context_budget.context_consumption_verified is False

    # Below-minimum rendered char cap fails closed with invalid_context_budget
    bad_bundle = asyncio.run(
        boundary.retrieve_context(
            LLMRagContextRequest(query="ssh", top_k=2, max_rendered_context_chars=100),
            tenant_id="tenant-alpha",
        )
    )
    assert bad_bundle.diagnostic_code == "invalid_context_budget"
    assert bad_bundle.chunks == []
