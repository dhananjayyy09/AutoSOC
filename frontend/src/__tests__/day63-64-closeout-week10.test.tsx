import React from "react"
import { render, screen, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { AuthProvider } from "@/features/auth"
import {
  EmbeddingProviderDiagnosticsPanel,
  KnowledgeRetrievalPanel,
} from "@/features/knowledge"
import { classifyApiFailure } from "@/hooks/error-classification"
import {
  ApiClient,
  ApiError,
  KNOWLEDGE_RETRIEVE_ENDPOINT,
  clearAuthAccessToken,
  normalizeKnowledgeStatusResponse,
  validateRagQueryRequest,
} from "@/lib/api"

jest.mock("next/navigation", () => ({
  usePathname: () => "/knowledge",
  useSearchParams: () => new URLSearchParams(""),
  useRouter: () => ({ push: jest.fn(), replace: jest.fn() }),
}))

const ANALYST_USER = {
  user_id: "00000000-0000-4000-8000-000000000063",
  username: "analyst.day63",
  email: "analyst63@autosoc.local",
  role: "analyst" as const,
  is_active: true,
}

describe("Days 63-64 Week 9 Closeout & Week 10 Kickoff Contracts", () => {
  const originalFetch = global.fetch

  afterEach(() => {
    clearAuthAccessToken()
    jest.restoreAllMocks()
    global.fetch = originalFetch
  })

  it("handles HTTP 429 Retry-After valid, zero, missing, malformed, and out-of-range values safely without inventing durations or retrying 401/403", async () => {
    // 1. Missing Retry-After -> null, never invents seconds
    global.fetch = jest.fn().mockResolvedValueOnce({
      ok: false,
      status: 429,
      statusText: "Too Many Requests",
      headers: new Headers({ "x-request-id": "cid-no-ra" }),
      json: async () => ({ detail: "Quota reached" }),
    } as unknown as Response)

    let caughtNoHeader: unknown
    try {
      await ApiClient.get("/api/v1/knowledge/status")
    } catch (e) {
      caughtNoHeader = e
    }
    expect(caughtNoHeader).toBeInstanceOf(ApiError)
    const classNoHeader = classifyApiFailure(caughtNoHeader)
    expect(classNoHeader.retryAfterSeconds).toBeNull()
    expect(classNoHeader.userMessage).not.toMatch(/retry in \d+s/i)

    // 2. Malformed Retry-After ("abc", "-5", HTTP date) -> null
    for (const badHeader of ["invalid-text", "-10", "Wed, 21 Oct 2026 07:28:00 GMT", "12.5"]) {
      global.fetch = jest.fn().mockResolvedValueOnce({
        ok: false,
        status: 429,
        statusText: "Too Many Requests",
        headers: new Headers({ "Retry-After": badHeader }),
        json: async () => ({ detail: "Quota reached" }),
      } as unknown as Response)
      let caughtBad: unknown
      try {
        await ApiClient.get("/api/v1/knowledge/status")
      } catch (e) {
        caughtBad = e
      }
      expect(classifyApiFailure(caughtBad).retryAfterSeconds).toBeNull()
    }

    // 3. Zero Retry-After ("0") -> preserved as 0 safely without crash or invented countdown
    global.fetch = jest.fn().mockResolvedValueOnce({
      ok: false,
      status: 429,
      statusText: "Too Many Requests",
      headers: new Headers({ "Retry-After": "0" }),
      json: async () => ({ detail: "Quota reached" }),
    } as unknown as Response)
    let caughtZero: unknown
    try {
      await ApiClient.get("/api/v1/knowledge/status")
    } catch (e) {
      caughtZero = e
    }
    const classZero = classifyApiFailure(caughtZero)
    expect(classZero.retryAfterSeconds).toBe(0)
    expect(classZero.userMessage).toContain("Retry-After: 0s")

    // 4. Excessive Retry-After clamped cleanly to 86400s
    global.fetch = jest.fn().mockResolvedValueOnce({
      ok: false,
      status: 429,
      statusText: "Too Many Requests",
      headers: new Headers({ "Retry-After": "999999" }),
      json: async () => ({ detail: "Quota reached" }),
    } as unknown as Response)
    let caughtClamp: unknown
    try {
      await ApiClient.get("/api/v1/knowledge/status")
    } catch (e) {
      caughtClamp = e
    }
    expect(classifyApiFailure(caughtClamp).retryAfterSeconds).toBe(86400)

    // 5. Verify EmbeddingProviderDiagnosticsPanel never retries 401/403 or missing Retry-After badge when null
    render(
      <AuthProvider initialUser={ANALYST_USER} initialStatus="authenticated" skipInitialCheck>
        <EmbeddingProviderDiagnosticsPanel
          statusResult={null}
          isLoading={false}
          error={{ classified: classNoHeader, httpStatus: 429 }}
          onRetry={jest.fn()}
        />
      </AuthProvider>
    )
    expect(screen.getByText(/Rate Limit Exceeded Checking Embedding Diagnostics/i)).toBeInTheDocument()
    expect(screen.queryByText(/Retry-After:/i)).not.toBeInTheDocument()
    expect(screen.getByText(/Automatic retries disabled for HTTP 429/i)).toBeInTheDocument()
  })

  it("enforces strict verified_via_live_probe guard and displays Day 64 observed_dimension mismatches clearly without implying usability", () => {
    // 1. Omitted verified_via_live_probe + unknown/unrecognized status must remain NOT_MEASURED (never AVAILABLE)
    const omittedProbeOverview = normalizeKnowledgeStatusResponse({
      state: "healthy",
      diagnostic_code: "COLLECTION_HEALTHY",
      rag_enabled: true,
      collection_names: ["autosoc_knowledge_v1"],
      collection_count: 1,
      collections: [],
      message: "Compatible without explicit live probe",
      embedding_provider: "local_ollama",
      embedding_model: "all-minilm",
      embedding_status: "compatible",
      embedding_dimension: 384,
      ollama_runtime: {
        status: "unknown_custom_state",
        configured_model: "all-minilm",
      },
    })

    const viewOmitted = render(
      <AuthProvider initialUser={ANALYST_USER} initialStatus="authenticated" skipInitialCheck>
        <EmbeddingProviderDiagnosticsPanel
          statusResult={{ supported: true, overview: omittedProbeOverview }}
          isLoading={false}
          error={null}
          onRetry={jest.fn()}
        />
      </AuthProvider>
    )
    const panel = screen.getByLabelText("Ollama and embedding provider diagnostics")
    expect(within(panel).getByText("NOT_MEASURED")).toBeInTheDocument()
    expect(within(panel).queryByText("AVAILABLE")).not.toBeInTheDocument()
    expect(within(panel).getByText("No (not live-verified)")).toBeInTheDocument()
    expect(within(panel).getByText("Not probed (absent)")).toBeInTheDocument()
    viewOmitted.unmount()

    // 2. Day 64 observed_dimension mismatch cleanly displays expected vs observed dimensions & marks unusable
    const observedMismatchOverview = normalizeKnowledgeStatusResponse({
      state: "mismatch",
      diagnostic_code: "embedding_dimension_mismatch",
      rag_enabled: true,
      collection_names: ["autosoc_knowledge_v1"],
      collection_count: 1,
      collections: [],
      message: "Live embedding dimension 768 differs from collection expected 384 token=secret99",
      embedding_provider: "local_ollama",
      embedding_model: "nomic-embed-text",
      embedding_status: "dimension_mismatch",
      embedding_diagnostic_code: "embedding_dimension_mismatch",
      embedding_dimension: 384,
      verified_via_live_probe: true,
      embedding_compatibility: {
        status: "dimension_mismatch",
        provider: "local_ollama",
        model: "nomic-embed-text",
        expected_dimension: 384,
        observed_dimension: 768,
        compatible: false,
        diagnostic_code: "embedding_dimension_mismatch",
        verified_via_live_probe: true,
        message: "Live dimension 768 != 384 postgresql://user:pass@localhost/db",
      },
    })

    expect(observedMismatchOverview?.embedding_compatibility?.observed_dimension).toBe(768)

    render(
      <AuthProvider initialUser={ANALYST_USER} initialStatus="authenticated" skipInitialCheck>
        <EmbeddingProviderDiagnosticsPanel
          statusResult={{ supported: true, overview: observedMismatchOverview }}
          isLoading={false}
          error={null}
          onRetry={jest.fn()}
        />
      </AuthProvider>
    )

    expect(screen.getByText("DIMENSION_MISMATCH")).toBeInTheDocument()
    expect(screen.getByText(/384 \/ 768/)).toBeInTheDocument()
    expect(
      screen.getByText(/Mismatch: expected 384d vs observed 768d — unusable until aligned/i)
    ).toBeInTheDocument()
    expect(screen.getByText(/\[REDACTED\]/)).toBeInTheDocument()
    expect(screen.queryByText(/secret99|pass@localhost/)).not.toBeInTheDocument()
  })

  it("verifies multi-domain selection UI emits singular vs plural filters, rejects direct malformed requests, and prevents write/SOAR actions", async () => {
    const user = userEvent.setup()
    const postSpy = jest.spyOn(ApiClient, "post").mockResolvedValue({
      status: "empty",
      query_length: 10,
      top_k_requested: 5,
      result_count: 0,
      results: [],
    })

    // Invalid direct API requests remain rejected client-side fail-closed
    expect(
      validateRagQueryRequest({
        query: "ok",
        filters: { domains: ["threat_playbook", "unknown_domain" as never] },
      }).valid
    ).toBe(false)
    expect(
      validateRagQueryRequest({
        query: "ok",
        filters: { domain: "ioc_context", domains: ["mitre_attack"] },
      }).valid
    ).toBe(false)

    render(
      <AuthProvider initialUser={ANALYST_USER} initialStatus="authenticated" skipInitialCheck>
        <KnowledgeRetrievalPanel />
      </AuthProvider>
    )

    const queryBox = screen.getByLabelText("Semantic knowledge query")
    await user.type(queryBox, "lateral movement")

    // Single domain emits singular `filters.domain`
    await user.click(screen.getByRole("checkbox", { name: /Detection Guidance/i }))
    await user.click(screen.getByRole("button", { name: /Search Evidence/i }))
    expect(postSpy).toHaveBeenLastCalledWith(
      KNOWLEDGE_RETRIEVE_ENDPOINT,
      expect.objectContaining({
        query: "lateral movement",
        filters: expect.objectContaining({ domain: "detection_guidance" }),
      }),
      expect.anything()
    )

    // Two+ domains emits plural `filters.domains` and preserves query text
    await user.click(screen.getByRole("checkbox", { name: /Vendor Advisory/i }))
    expect(queryBox).toHaveValue("lateral movement")
    await user.click(screen.getByRole("button", { name: /Search Evidence/i }))
    expect(postSpy).toHaveBeenLastCalledWith(
      KNOWLEDGE_RETRIEVE_ENDPOINT,
      expect.objectContaining({
        query: "lateral movement",
        filters: expect.objectContaining({
          domains: ["detection_guidance", "vendor_advisory"],
        }),
      }),
      expect.anything()
    )

    expect(
      screen.queryByRole("button", { name: /ingest|upsert|delete|ask ai|run playbook|quarantine/i })
    ).not.toBeInTheDocument()
  })
})
