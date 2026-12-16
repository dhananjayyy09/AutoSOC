import * as React from "react"
import { render, screen, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { LlmStructuredOutputPanel, RagContextPanel } from "@/features/ai-foundation"
import {
  ApiClient,
  KNOWLEDGE_RETRIEVE_ENDPOINT,
  clearAuthAccessToken,
  normalizeLlmSecurityAnalysisOutput,
  normalizeLlmStructuredGenerationResult,
  setAuthAccessToken,
} from "@/lib/api"

describe("Days 78–81 Central Cross-Layer Frontend/Backend Reconciliation", () => {
  beforeEach(() => {
    clearAuthAccessToken()
    jest.restoreAllMocks()
  })

  it("normalizes backend StructuredFieldIssue objects, schema_validation_error, and model_not_found statuses", () => {
    const schemaErr = normalizeLlmStructuredGenerationResult({
      ok: false,
      status: "schema_validation_error",
      provider: "ollama",
      model: "llama3.2:1b",
      validation_errors: [
        {
          field: "mitre_references.technique_id",
          issue_type: "invalid_identifier",
          message: "MITRE ATT&CK technique T9999 does not exist in catalog",
        },
        {
          field: "confidence",
          issue_type: "less_than_equal",
          message: "Input should be less than or equal to 1",
        },
      ],
    })
    expect(schemaErr.ok).toBe(false)
    expect(schemaErr.status).toBe("schema_validation_error")
    expect(schemaErr.validation_errors).toEqual([
      "mitre_references.technique_id: MITRE ATT&CK technique T9999 does not exist in catalog",
      "confidence: Input should be less than or equal to 1",
    ])

    const modelMissing = normalizeLlmStructuredGenerationResult({
      ok: false,
      status: "model_not_found",
      provider: "ollama",
      model: "missing-model:latest",
      error: {
        category: "model_not_found",
        message: "Configured model missing-model:latest is not available on Ollama.",
        retryable: false,
      },
    })
    expect(modelMissing.ok).toBe(false)
    expect(modelMissing.status).toBe("model_not_found")
    expect(modelMissing.error?.category).toBe("model_not_found")
  })

  it("rejects uncertain assessments carrying confidence > 0.50 in sync with backend contracts.py", () => {
    const overconfident = normalizeLlmSecurityAnalysisOutput({
      schema_version: "1.0.0",
      claim_origin: "llm_advisory",
      assessment: "uncertain",
      insufficient_evidence: true,
      summary: "Single isolated event without corroboration.",
      evidence_refs: [],
      confidence: 0.78,
      uncertainty_reason: "Corroborating telemetry absent.",
    })
    expect(overconfident.output).toBeNull()
    expect(overconfident.errors).toContain("Uncertain assessment cannot carry confidence > 0.50.")
  })

  it("renders REQ-UI-01 AI Advisory (Untrusted) badge and REQ-UI-04 chunk source_version provenance", async () => {
    const user = userEvent.setup()
    setAuthAccessToken("tok-int", 300)

    jest.spyOn(ApiClient, "request").mockImplementation(async (endpoint: string) => {
      if (endpoint === KNOWLEDGE_RETRIEVE_ENDPOINT) {
        return {
          status: "success",
          collection_name: "autosoc_knowledge_v1",
          query_length: 9,
          top_k_requested: 5,
          result_count: 1,
          truncated: false,
          requested_domains: ["mitre_attack"],
          results: [
            {
              chunk_id: "chk-mitre-1",
              document_id: "doc-mitre-1",
              source_id: "mitre-attack-stix",
              title: "MITRE T1110.001 Brute Force",
              domain: "mitre_attack",
              source_version: "16.1",
              tenant_id: "tenant-alpha",
              chunk_index: 0,
              total_chunks: 1,
              score: 0.88,
              text: "Monitor SSH authentication burst failures across bastion nodes.",
              mitre_tactics: ["TA0006"],
              mitre_techniques: ["T1110.001"],
              ioc_refs: [],
              tags: [],
              collected_at: "2026-12-15T10:00:00Z",
              is_expired: false,
              revoked: false,
              is_untrusted_data: false,
              is_operational_eligible: true,
            },
          ],
        }
      }
      throw new Error(`Unexpected endpoint: ${endpoint}`)
    })

    render(
      <div>
        <RagContextPanel />
        <LlmStructuredOutputPanel />
      </div>
    )

    expect(screen.getByText("AI Advisory (Untrusted)")).toBeInTheDocument()
    expect(screen.getByText("claim_origin: llm_advisory")).toBeInTheDocument()

    await user.type(screen.getByLabelText(/Retrieval Query/i), "T1110.001")
    await user.click(screen.getByRole("button", { name: /Retrieve Grounded Context/i }))

    const ragRegion = await screen.findByRole("region", { name: /Retrieved RAG evidence context/i })
    expect(within(ragRegion).getByText("v16.1")).toBeInTheDocument()
    expect(within(ragRegion).getByText("rag:mitre-attack-stix:doc-mitre-1:chk-mitre-1")).toBeInTheDocument()
  })
})
