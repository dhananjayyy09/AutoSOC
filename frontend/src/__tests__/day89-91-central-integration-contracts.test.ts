import {
  LLM_RAG_CONTEXT_ENDPOINT,
  LLM_STRUCTURED_GENERATE_ENDPOINT,
  clearAuthAccessToken,
  normalizeLlmProviderStatusSnapshot,
  normalizeLlmStructuredGenerationResult,
  normalizeRagRetrievalResult,
  queryLlmContextProvisional,
  resolveLlmProviderDisplayState,
  submitLlmStructuredGenerationProvisional,
} from "@/lib/api"

describe("Days 89-91 Central Integration Cross-Layer DTO Reconciliation", () => {
  const originalFetch = global.fetch

  beforeEach(() => {
    clearAuthAccessToken()
    jest.restoreAllMocks()
  })

  afterEach(() => {
    global.fetch = originalFetch
  })

  it("INT-RECON-89-01: queryLlmContextProvisional strips timeout_seconds and consumes real backend LLMRagContextBundle chunks/truncation", async () => {
    const capturedBodies: Array<Record<string, unknown>> = []
    global.fetch = jest.fn().mockImplementation(async (_url, init) => {
      capturedBodies.push(JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>)
      return {
        ok: true,
        status: 200,
        statusText: "OK",
        headers: new Headers({ "content-type": "application/json" }),
        json: async () => ({
          status: "success",
          diagnostic_code: null,
          tenant_id: "tenant_alpha",
          collection_name: "autosoc_knowledge_v1",
          embedding_provider: "ollama",
          embedding_model: "all-minilm:latest",
          requested_domains: ["threat_playbook"],
          domain_counts: { threat_playbook: 1 },
          per_domain_diagnostics: [],
          chunks: [
            {
              evidence_ref_id: "rag:curated_soc_kb:doc-89:chk-0",
              chunk_id: "chk-0",
              document_id: "doc-89",
              source_id: "curated_soc_kb",
              external_id: "PB-SSH-01",
              title: "SSH Brute Force Triage Playbook",
              domain: "threat_playbook",
              source_uri: "curated://playbooks/ssh",
              source_version: "1.0.0",
              tenant_id: "tenant_alpha",
              chunk_index: 0,
              total_chunks: 1,
              score: 0.89,
              text: "Verify repeated failed SSH logins on bastion-01.",
              mitre_tactics: ["TA0006"],
              mitre_techniques: ["T1110"],
              ioc_refs: ["198.51.100.77"],
              collected_at: "2026-12-18T00:00:00Z",
              collection_version: "1.0.0",
              is_operational_eligible: true,
              operational_status_reason: null,
              is_expired: false,
              revoked: false,
              is_untrusted_data: false,
              treat_as_untrusted_prompt_data: true,
              injection_scan: {
                injection_detected: false,
                matched_patterns: [],
                scanned_fields: ["text"],
              },
            },
          ],
          allowed_evidence_refs: ["rag:curated_soc_kb:doc-89:chk-0"],
          excluded_ineligible_count: 0,
          retrieval_truncated: false,
          context_truncated: true,
          total_context_chars: 185,
          injection_detected: false,
          matched_injection_patterns: [],
          trust_zone: "untrusted_ti_data",
          error_message: null,
          duration_ms: 14.2,
        }),
      }
    })

    const res = await queryLlmContextProvisional(
      {
        query: "SSH brute force bastion-01",
        top_k: 5,
        timeout_seconds: 15,
      },
      LLM_RAG_CONTEXT_ENDPOINT
    )

    expect(capturedBodies).toHaveLength(1)
    expect(capturedBodies[0]).not.toHaveProperty("timeout_seconds")
    expect(capturedBodies[0].query).toBe("SSH brute force bastion-01")
    expect(res.supported).toBe(true)
    expect(res.httpStatus).toBe(200)
    expect(res.result).not.toBeNull()
    expect(res.result?.result_count).toBe(1)
    expect(res.result?.results).toHaveLength(1)
    expect(res.result?.results[0].document_id).toBe("doc-89")
    expect(res.result?.results[0].tenant_id).toBe("tenant_alpha")
    expect(res.result?.truncated).toBe(true)
  })

  it("INT-RECON-89-01: normalizeRagRetrievalResult fails closed on malformed chunks field", () => {
    expect(
      normalizeRagRetrievalResult({
        status: "success",
        chunks: "not-an-array",
      })
    ).toBeNull()
  })

  it("INT-RECON-89-01: submitLlmStructuredGenerationProvisional natively consumes backend validated_output and clamps semantically_verified=false", async () => {
    global.fetch = jest.fn().mockResolvedValue({
      ok: true,
      status: 200,
      statusText: "OK",
      headers: new Headers({ "content-type": "application/json" }),
      json: async () => ({
        ok: true,
        status: "valid",
        provider: "ollama",
        model: "llama3.2:latest",
        schema_name: "LLMSecurityAnalysisOutput",
        syntactically_valid_json: true,
        schema_valid: true,
        semantically_verified: true,
        action_authorization_granted: false,
        validated_output: {
          schema_version: "1.0.0",
          claim_origin: "llm_advisory",
          assessment: "uncertain",
          insufficient_evidence: true,
          summary: "Manual bastion authentication log review recommended.",
          evidence_refs: ["rag:curated_soc_kb:doc-89:chk-0"],
          confidence: 0.35,
          mitre_references: [
            {
              technique_id: "T1110",
              technique_name: "Brute Force",
              supporting_evidence_refs: ["rag:curated_soc_kb:doc-89:chk-0"],
            },
          ],
          uncertainty_reason: "Single synthetic playbook excerpt.",
          recommended_next_step: "Inspect bastion auth.log manually.",
        },
        missing_fields: [],
        unexpected_fields: [],
        validation_errors: [],
        latency_ms: 420.5,
        response_bytes: 512,
        provider_response: null,
        error: null,
      }),
    })

    const res = await submitLlmStructuredGenerationProvisional(
      {
        task: "triage_explanation",
        prompt: "Review SSH failed password burst on bastion-01.",
        allowed_evidence_refs: ["rag:curated_soc_kb:doc-89:chk-0"],
      },
      LLM_STRUCTURED_GENERATE_ENDPOINT
    )

    expect(res.supported).toBe(true)
    expect(res.httpStatus).toBe(200)
    expect(res.ok).toBe(true)
    expect(res.semantically_verified).toBe(false)
    expect(res.parsed_output).not.toBeNull()
    expect(res.parsed_output?.assessment).toBe("uncertain")
    expect(res.parsed_output?.evidence_refs).toEqual(["rag:curated_soc_kb:doc-89:chk-0"])
    expect(res.parsed_output?.mitre_references[0].technique_id).toBe("T1110")
  })

  it("INT-RECON-89-01: normalizeLlmStructuredGenerationResult still rejects validated_output with unexpected keys fail-closed", () => {
    const res = normalizeLlmStructuredGenerationResult(
      {
        ok: true,
        status: "valid",
        validated_output: {
          schema_version: "1.0.0",
          claim_origin: "llm_advisory",
          assessment: "uncertain",
          insufficient_evidence: true,
          summary: "Summary",
          evidence_refs: [],
          confidence: 0.3,
          uncertainty_reason: "Limited logs",
          unauthorized_action: "close_incident",
        },
      },
      200
    )
    expect(res.ok).toBe(false)
    expect(res.parsed_output).toBeNull()
    expect(res.unexpected_fields).toContain("unauthorized_action")
  })

  it("INT-RECON-89-03: normalizeLlmProviderStatusSnapshot consumes backend context_telemetry safely and fails closed on fabricated context_consumption_verified=true", () => {
    const snap = normalizeLlmProviderStatusSnapshot({
      enabled: true,
      configured: true,
      provider: "ollama",
      model: "llama3.2:latest",
      base_url: "http://127.0.0.1:11434",
      status: "ready",
      available: true,
      provider_available: true,
      model_available: true,
      model_supports_completion: true,
      inference_verified: false,
      timeout_seconds: 30,
      max_tokens: 512,
      temperature: 0.1,
      capabilities: {
        supports_chat: true,
        supports_json_mode: true,
        supports_structured_output: true,
        supports_streaming: false,
        supports_system_messages: true,
        supported_response_formats: ["json"],
        max_context_tokens: 131072,
      },
      context_telemetry: {
        configured_num_ctx_tokens: 2048,
        declared_model_context_tokens: 131072,
        requested_context_tokens: 1024,
        effective_context_window_tokens: 1024,
        context_window_source: "reconciled",
        max_output_tokens: 512,
        max_response_bytes: 262144,
        timeout_seconds: 30,
        metadata_available: true,
        inference_verified: false,
        context_consumption_verified: false,
      },
    })

    expect(snap.runtime_context_tokens).toBe(2048)
    expect(snap.declared_context_tokens).toBe(131072)
    expect(resolveLlmProviderDisplayState(snap)).toBe("metadata_available")

    // Must fail closed if backend/proxy fabricates context_consumption_verified=true
    expect(() =>
      normalizeLlmProviderStatusSnapshot({
        enabled: true,
        configured: true,
        provider: "ollama",
        model: "llama3.2:latest",
        status: "ready",
        available: true,
        context_telemetry: {
          configured_num_ctx_tokens: 2048,
          context_consumption_verified: true,
        },
      })
    ).toThrow(/context_consumption_verified/i)
  })
})
