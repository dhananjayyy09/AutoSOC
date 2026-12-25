import React from "react"
import { render, screen, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { AiFoundationDashboard, RagContextPanel } from "@/features/ai-foundation"
import { AuthProvider } from "@/features/auth"
import {
  ApiClient,
  ApiError,
  clearAuthAccessToken,
  setAuthAccessToken,
} from "@/lib/api"
import type { AuthUser } from "@/types"

jest.mock("next/navigation", () => ({
  usePathname: () => "/ai-foundation",
  useRouter: () => ({ replace: jest.fn(), push: jest.fn() }),
  useSearchParams: () => new URLSearchParams(),
}))

const ALPHA_USER: AuthUser = {
  user_id: "usr-d107-alpha",
  username: "analyst_alpha",
  email: "analyst_alpha@autosoc.local",
  role: "analyst",
  tenant_id: "tenant-alpha",
  is_active: true,
}

describe("Day 107 — AI Foundation Dashboard & RAG Diagnostics Separation [MOCKED / FIXTURE]", () => {
  beforeEach(() => {
    clearAuthAccessToken()
    setAuthAccessToken("tok-day107-alpha", 600)
    jest.restoreAllMocks()
  })

  afterEach(() => {
    clearAuthAccessToken()
    jest.restoreAllMocks()
  })

  it("separates RAG timeout (HTTP 504), unavailable (HTTP 503), invalid_query (HTTP 422), embedding_dimension_mismatch (error), and explicit empty retrieval", async () => {
    const user = userEvent.setup()

    const responses: Array<() => Promise<unknown>> = [
      // 1. HTTP 504 timeout -> Knowledge Retrieval Timed Out (HTTP 504) + manual retry button
      () =>
        Promise.reject(
          new ApiError(504, "Gateway Timeout", {
            detail: "Knowledge retrieval timed out waiting for vector store",
            error_code: "dependency_timeout",
          })
        ),
      // 2. HTTP 503 unavailable -> Knowledge Retrieval Unavailable (distinct from timeout!)
      () =>
        Promise.reject(
          new ApiError(503, "Service Unavailable", {
            detail: "Qdrant client is not initialized",
            error_code: "qdrant_unavailable",
          })
        ),
      // 3. HTTP 422 invalid_query -> Invalid Knowledge Retrieval Query (HTTP 422), NO retry button
      () =>
        Promise.reject(
          new ApiError(422, "Unprocessable Entity", {
            detail: "Requested tenant_id conflicts with authenticated principal tenant boundary",
            error_code: "validation_error",
          })
        ),
      // 4. 768d vs 384d embedding_dimension_mismatch (DJ Day 108) -> error banner, NO retry button
      () =>
        Promise.resolve({
          status: "error",
          diagnostic_code: "embedding_dimension_mismatch",
          collection_name: "autosoc_staging_demo_v1",
          query_length: 18,
          top_k_requested: 5,
          result_count: 0,
          results: [],
          error_message: null,
        }),
      // 5. Explicit empty retrieval -> No matching knowledge chunks (retrieval service available)
      () =>
        Promise.resolve({
          status: "empty",
          diagnostic_code: "empty_retrieval",
          collection_name: "autosoc_staging_demo_v1",
          query_length: 18,
          top_k_requested: 5,
          result_count: 0,
          results: [],
        }),
    ]

    jest.spyOn(ApiClient, "request").mockImplementation(() => {
      const next = responses.shift()
      return next ? next() : Promise.resolve({})
    })

    render(
      <AuthProvider initialUser={ALPHA_USER} initialStatus="authenticated" skipInitialCheck>
        <RagContextPanel />
      </AuthProvider>
    )

    await user.type(screen.getByLabelText(/Retrieval Query/i), "T1110 sshd brute force")

    // 1. Timeout (504) distinct from Unavailable
    await user.click(screen.getByRole("button", { name: /Retrieve Grounded Context/i }))
    expect(await screen.findByText("Knowledge Retrieval Timed Out (HTTP 504)")).toBeInTheDocument()
    expect(screen.getByText("dependency_timeout")).toBeInTheDocument()
    expect(screen.queryByText(/Knowledge Retrieval Unavailable/i)).not.toBeInTheDocument()

    // 2. Manual retry hits 503 Unavailable
    await user.click(screen.getByRole("button", { name: /Retry Retrieval/i }))
    expect(
      await screen.findByText(/Knowledge Retrieval Unavailable — Retrieval unavailable or disabled \(unavailable\)/i)
    ).toBeInTheDocument()
    expect(screen.getByText("qdrant_unavailable")).toBeInTheDocument()
    expect(screen.queryByText(/Knowledge Retrieval Timed Out/i)).not.toBeInTheDocument()

    // 3. Invalid Query (422) -> no manual retry button
    await user.click(screen.getByRole("button", { name: /Retrieve Grounded Context/i }))
    expect(await screen.findByText("Invalid Knowledge Retrieval Query (HTTP 422)")).toBeInTheDocument()
    expect(screen.queryByRole("button", { name: /Retry Retrieval/i })).not.toBeInTheDocument()

    // 4. Embedding dimension mismatch -> explicit mismatch explanation, no retry button
    await user.click(screen.getByRole("button", { name: /Retrieve Grounded Context/i }))
    expect(
      await screen.findByText(/Embedding dimension mismatch between the configured model and vector collection/i)
    ).toBeInTheDocument()
    expect(screen.getByText("embedding_dimension_mismatch")).toBeInTheDocument()
    expect(screen.queryByRole("button", { name: /Retry Retrieval/i })).not.toBeInTheDocument()

    // 5. Explicit empty retrieval
    await user.click(screen.getByRole("button", { name: /Retrieve Grounded Context/i }))
    expect(await screen.findByText("No matching knowledge chunks")).toBeInTheDocument()
    expect(
      screen.getByText(/Retrieval service is available, but backend returned zero matching chunks/i)
    ).toBeInTheDocument()
  })

  it("distinguishes retrieval availability from model context consumption and displays CAL-92-01 heuristic warning alongside truncated RAG and metadata-only provider status", async () => {
    const user = userEvent.setup()

    jest.spyOn(ApiClient, "request").mockImplementation(async (endpoint) => {
      if (endpoint.includes("/llm/status")) {
        return {
          enabled: true,
          configured: true,
          provider: "ollama",
          model: "llama3.2:1b",
          status: "ready",
          available: true,
          provider_available: true,
          model_available: true,
          model_supports_completion: true,
          inference_verified: false,
          context_telemetry: {
            configured_num_ctx_tokens: 2048,
            declared_model_context_tokens: 131072,
            requested_context_tokens: null,
            effective_context_window_tokens: 2048,
            context_window_source: "reconciled",
            max_output_tokens: 320,
            timeout_seconds: 60,
            metadata_available: true,
            inference_verified: false,
            estimated_consumption_tokens: 243,
            measured_consumption_tokens: null,
            consumption_measurement_source: "estimated_char_heuristic",
            context_consumption_verified: false,
          },
        }
      }
      if (endpoint.includes("/knowledge/retrieve")) {
        return {
          status: "success",
          collection_name: "autosoc_staging_demo_v1",
          query_length: 14,
          top_k_requested: 5,
          result_count: 1,
          context_truncated: true,
          context_budget: {
            tokenizer_count_source: "estimated_char_heuristic",
            context_window_source: "configured_num_ctx",
            context_budget_status: "truncated",
            configured_context_window_tokens: 2048,
            eligible_chunk_count: 3,
            retained_chunk_count: 1,
            truncated_chunk_count: 1,
            dropped_chunk_count: 2,
            estimated_rag_tokens: 228,
            actual_tokenizer_count: null,
            rendered_context_chars: 636,
            rendered_context_bytes: 636,
            wrapper_expansion_ratio: 1.42,
            context_truncated: true,
            context_consumption_verified: false,
          },
          results: [
            {
              chunk_id: "chk-cal-1",
              document_id: "doc-cal-1",
              source_id: "curated_soc_kb",
              title: "SSH Brute-Force Triage",
              domain: "threat_playbook",
              tenant_id: "tenant-alpha",
              chunk_index: 0,
              total_chunks: 1,
              score: 0.86,
              text: "Verify five failed SSH logins before analyst escalation.",
              mitre_tactics: ["TA0006"],
              mitre_techniques: ["T1110.001"],
              ioc_refs: [],
              tags: [],
              collected_at: "2026-12-24T00:00:00Z",
              is_expired: false,
              revoked: false,
              is_untrusted_data: false,
              is_operational_eligible: true,
            },
          ],
        }
      }
      return {}
    })

    render(
      <AuthProvider initialUser={ALPHA_USER} initialStatus="authenticated" skipInitialCheck>
        <AiFoundationDashboard />
      </AuthProvider>
    )

    // Provider available + model present, yet Inference NOT verified & Context Consumption Unverified
    const statusCard = await screen.findByRole("status", {
      name: /LLM provider operational state: Metadata Available/i,
    })
    expect(within(statusCard).getByText("Inference Unverified")).toBeInTheDocument()
    expect(within(statusCard).getByText("Model Present (Unverified)")).toBeInTheDocument()
    expect(within(statusCard).getByText("Context Consumption Unverified")).toBeInTheDocument()
    expect(
      within(statusCard).getByText(/Retrieval status reflects backend search availability only/i)
    ).toBeInTheDocument()
    expect(
      within(statusCard).getByText(/may underestimate structured JSON, IOC, or hash payloads/i)
    ).toBeInTheDocument()

    // Retrieve grounded context -> truncation warning + CAL-92-01 heuristic warning + attach citations cleanly
    await user.type(screen.getByLabelText(/Retrieval Query/i), "SSH T1110.001")
    await user.click(screen.getByRole("button", { name: /Retrieve Grounded Context/i }))

    const budgetRegion = await screen.findByRole("region", {
      name: /RAG context budget metadata/i,
    })
    expect(within(budgetRegion).getByText("Consumption: Not Verified")).toBeInTheDocument()
    expect(
      within(budgetRegion).getByText(
        /Retrieval availability does not verify model context consumption/i
      )
    ).toBeInTheDocument()
    expect(
      within(budgetRegion).getByText(/can underestimate structured JSON, IOC, or hash payloads/i)
    ).toBeInTheDocument()

    // Attaching citation populates structured-output allowlist without fabricating any other refs
    await user.click(screen.getByRole("button", { name: /Attach 1 Citation Ref\(s\)/i }))
    expect(screen.getByLabelText(/Allowed Evidence Citations/i)).toHaveValue(
      "rag:curated_soc_kb:doc-cal-1:chk-cal-1"
    )
  })
})
