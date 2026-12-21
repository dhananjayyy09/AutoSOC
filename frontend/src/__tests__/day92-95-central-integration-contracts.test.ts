import {
  isCitationRejectionIssueType,
  normalizeLlmRuntimeContextTelemetry,
  normalizeLlmStructuredGenerationResult,
  normalizeRagContextBudgetMetadata,
  normalizeRagRetrievalResult,
} from "@/lib/api"

describe("Days 92–95 Central Integration Contract Reconciliation", () => {
  it("recognizes all DJ, Shreyash, and Pranjal citation/alias rejection codes", () => {
    const codes = [
      // DJ citation_alias.py + Shreyash report
      "unknown_or_fabricated_alias",
      "duplicate_alias_citation",
      "cross_tenant_alias_rejected",
      "invalid_mitre_technique_syntax",
      "ungrounded_citation",
      "ungrounded_evidence_ref",
      "invalid_evidence_ref",
      "citation_rejected",
      "missing_evidence_ref",
      "unauthorized_evidence_ref",
      // Pranjal security_evaluation.py EvidenceAliasRegistry
      "unknown_evidence_alias",
      "malformed_evidence_alias",
      "duplicate_evidence_alias",
      "cross_tenant_or_unscoped_canonical_ref",
      "ambiguous_mixed_alias_canonical_ref",
      "ambiguous_duplicate_canonical_target",
      "alias_registry_expired",
      "alias_tenant_scope_mismatch",
      "alias_request_scope_mismatch",
      "cross_tenant_alias_binding",
    ]
    for (const code of codes) {
      expect(isCitationRejectionIssueType(code)).toBe(true)
    }
    expect(isCitationRejectionIssueType("benign_notice")).toBe(false)
  })

  it("rejects contradictory chunk counts and fabricated actual tokenizer counts fail-closed", () => {
    // Contradictory eligible != retained + dropped
    expect(
      normalizeRagContextBudgetMetadata({
        eligible_chunk_count: 3,
        retained_chunk_count: 2,
        dropped_chunk_count: 2,
        context_consumption_verified: false,
      })
    ).toEqual({ ok: false })

    // Cannot claim a non-null actual_tokenizer_count from unmeasured or heuristic sources
    expect(
      normalizeRagContextBudgetMetadata({
        eligible_chunk_count: 2,
        retained_chunk_count: 2,
        dropped_chunk_count: 0,
        actual_tokenizer_count: 180,
        tokenizer_count_source: "unmeasured",
        context_consumption_verified: false,
      })
    ).toEqual({ ok: false })

    expect(
      normalizeRagRetrievalResult({
        status: "success",
        results: [],
        context_budget: {
          eligible_chunk_count: 4,
          retained_chunk_count: 1,
          dropped_chunk_count: 1,
          context_consumption_verified: false,
        },
      })
    ).toBeNull()

    // Exact DJ RAGContextBudgetMetadata shape normalizes cleanly
    const ok = normalizeRagContextBudgetMetadata({
      eligible_chunk_count: 3,
      retained_chunk_count: 2,
      truncated_chunk_count: 1,
      dropped_chunk_count: 1,
      raw_eligible_chars: 4200,
      raw_eligible_bytes: 5100,
      retained_raw_chars: 2100,
      retained_raw_bytes: 2600,
      rendered_context_chars: 4100,
      rendered_context_bytes: 4280,
      wrapper_overhead_chars: 2000,
      wrapper_expansion_ratio: 1.952,
      estimated_rag_tokens: 1223,
      estimated_prompt_overhead_tokens: 300,
      chars_per_token_estimate: 3.5,
      actual_tokenizer_count: null,
      tokenizer_count_source: "estimated_char_heuristic",
      context_consumption_verified: false,
      prompt_overhead_chars: 1024,
      reserved_output_tokens: 512,
      configured_context_window_tokens: 2048,
      effective_rag_token_budget: 1236,
      effective_rendered_char_budget: 4326,
      effective_rendered_byte_budget: 4326,
      context_truncated: true,
    })
    expect(ok.ok).toBe(true)
    if (ok.ok) {
      expect(ok.value?.context_consumption_verified).toBe(false)
      expect(ok.value?.actual_tokenizer_count).toBeNull()
      expect(ok.value?.context_truncated).toBe(true)
    }
  })

  it("enforces runtime telemetry bounds and structured action-authorization fail-closed invariants", () => {
    expect(() =>
      normalizeLlmRuntimeContextTelemetry({
        configured_num_ctx_tokens: 2048,
        declared_model_context_tokens: 131072,
        effective_context_window_tokens: 4096,
        context_window_source: "reconciled",
        consumption_measurement_source: "unmeasured",
        measured_consumption_tokens: null,
        context_consumption_verified: false,
      })
    ).toThrow()

    expect(() =>
      normalizeLlmRuntimeContextTelemetry({
        configured_num_ctx_tokens: 2048,
        consumption_measurement_source: "unmeasured",
        measured_consumption_tokens: 100,
        context_consumption_verified: false,
      })
    ).toThrow()

    const rej = normalizeLlmStructuredGenerationResult(
      {
        ok: true,
        status: "valid",
        action_authorization_granted: true,
        context_budget: {
          eligible_chunk_count: 2,
          retained_chunk_count: 1,
          dropped_chunk_count: 0,
        },
      },
      200
    )
    expect(rej.ok).toBe(false)
    expect(rej.action_authorization_granted).toBe(false)
    expect(rej.parsed_output).toBeNull()
  })
})
