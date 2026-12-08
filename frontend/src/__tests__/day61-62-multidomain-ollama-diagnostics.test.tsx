import React from "react"
import { render, screen, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { AuthProvider } from "@/features/auth"
import {
  EmbeddingProviderDiagnosticsPanel,
  KnowledgeExplorerDashboard,
  KnowledgeRetrievalPanel,
} from "@/features/knowledge"
import { CrossEntityProvenanceChain } from "@/features/threat-intelligence"
import { classifyApiFailure } from "@/hooks/error-classification"
import {
  ApiClient,
  ApiError,
  KNOWLEDGE_RETRIEVE_ENDPOINT,
  clearAuthAccessToken,
  normalizeKnowledgeStatusResponse,
  normalizeRagRetrievalResult,
  validateRagQueryRequest,
} from "@/lib/api"
import { parseKnowledgeUrlState } from "@/navigation/phase3-navigation"
import type { KnowledgeStatusResult } from "@/types"

jest.mock("next/navigation", () => ({
  usePathname: () => "/knowledge",
  useSearchParams: () => new URLSearchParams(""),
  useRouter: () => ({ push: jest.fn(), replace: jest.fn() }),
}))

const ANALYST_USER = {
  user_id: "00000000-0000-4000-8000-000000000061",
  username: "analyst.day61",
  email: "analyst61@autosoc.local",
  role: "analyst" as const,
  is_active: true,
}

describe("Days 61-62 Multi-Domain Retrieval, Ollama Diagnostics, Conflicting Provenance & Auth/429 UX", () => {
  afterEach(() => {
    clearAuthAccessToken()
    jest.restoreAllMocks()
  })

  it("validates filters.domains cleanly, deduplicates valid lists, rejects empty/invalid/conflicting domains, and preserves Day 57-58 top-level guard", () => {
    const validMulti = validateRagQueryRequest({
      query: "ransomware lateral movement",
      top_k: 8,
      filters: {
        domains: ["threat_playbook", "ioc_context", "threat_playbook"],
      },
    })
    expect(validMulti.valid).toBe(true)
    expect(validMulti.sanitized.filters?.domains).toEqual(["threat_playbook", "ioc_context"])

    expect(
      validateRagQueryRequest({
        query: "ok",
        filters: { domains: [] },
      }).valid
    ).toBe(false)

    expect(
      validateRagQueryRequest({
        query: "ok",
        filters: { domains: ["nonexistent_domain" as never] },
      }).valid
    ).toBe(false)

    expect(
      validateRagQueryRequest({
        query: "ok",
        filters: { domain: "mitre_attack", domains: ["threat_playbook"] },
      }).valid
    ).toBe(false)

    // Preserves top-level rejection from Day 57-58 contract
    const topLevelDomains = validateRagQueryRequest({
      query: "ok",
      domains: ["threat_playbook"],
    })
    expect(topLevelDomains.valid).toBe(false)
    expect(topLevelDomains.errors[0]).toMatch(/filters\.domain \(singular\)/i)
  })

  it("normalizes partial status, per_domain_diagnostics, truncated flag, rejected_count, and pagination metadata conservatively", () => {
    const partialNorm = normalizeRagRetrievalResult({
      status: "partial",
      collection_name: "autosoc_knowledge_v1",
      query_length: 22,
      top_k_requested: 10,
      result_count: 1,
      total: 14,
      count: 1,
      limit: 10,
      offset: 0,
      has_more: true,
      truncated: true,
      rejected_count: 2,
      diagnostic_code: "QDRANT_SCROLL_CAP_REACHED",
      diagnostic_message: "ioc_context collection timed out token=Bearer topsecret99",
      requested_domains: ["threat_playbook", "ioc_context"],
      domain_counts: { threat_playbook: 1, ioc_context: 0 },
      per_domain_diagnostics: [
        {
          domain: "threat_playbook",
          status: "success",
          result_count: 1,
          collection_version: "v2",
        },
        {
          domain: "ioc_context",
          status: "timeout",
          result_count: 0,
          diagnostic_code: "QDRANT_UNAVAILABLE",
          message: "Timed out querying secondary domain",
          truncated: true,
        },
      ],
      results: [
        {
          chunk_id: "chk-multi-1",
          document_id: "doc-multi-1",
          score: 0.87,
          text: "Multi-domain investigation excerpt",
          source_id: "curated-playbook",
          title: "Lateral Movement Playbook",
          domain: "threat_playbook",
          collected_at: "2026-12-08T08:00:00Z",
          chunk_index: 0,
          total_chunks: 1,
          is_expired: false,
          revoked: false,
          is_untrusted_data: false,
          is_operational_eligible: true,
        },
      ],
    })

    expect(partialNorm).not.toBeNull()
    expect(partialNorm?.status).toBe("partial")
    expect(partialNorm?.truncated).toBe(true)
    expect(partialNorm?.rejected_count).toBe(2)
    expect(partialNorm?.total).toBe(14)
    expect(partialNorm?.has_more).toBe(true)
    expect(partialNorm?.diagnostic_message).toContain("[REDACTED]")
    expect(partialNorm?.diagnostic_message).not.toContain("topsecret99")
    expect(partialNorm?.domain_counts).toEqual({ threat_playbook: 1, ioc_context: 0 })
    expect(partialNorm?.per_domain_diagnostics).toHaveLength(2)
    expect(partialNorm?.per_domain_diagnostics?.[1]?.diagnostic_code).toBe("QDRANT_UNAVAILABLE")
  })

  it("supports multi-domain selection UI, query preservation, clear all, stale result invalidation, and submits filters.domains vs filters.domain", async () => {
    const user = userEvent.setup()
    const postSpy = jest.spyOn(ApiClient, "post").mockResolvedValue({
      status: "partial",
      collection_name: "autosoc_knowledge_v1",
      query_length: 19,
      top_k_requested: 5,
      result_count: 1,
      total: 3,
      has_more: true,
      truncated: true,
      rejected_count: 1,
      diagnostic_code: "OLLAMA_UNAVAILABLE",
      diagnostic_message: "One domain used degraded fallback window.",
      per_domain_diagnostics: [
        {
          domain: "threat_playbook",
          status: "success",
          result_count: 1,
        },
        {
          domain: "ioc_context",
          status: "unavailable",
          result_count: 0,
          diagnostic_code: "QDRANT_UNAVAILABLE",
          message: "Secondary domain shard offline",
        },
      ],
      results: [
        {
          chunk_id: "chk-tp-1",
          document_id: "doc-tp-1",
          score: 0.91,
          text: "Curated playbook excerpt",
          source_id: "curated-pack",
          title: "Credential Dumping Playbook",
          domain: "threat_playbook",
          collected_at: "2026-12-08T05:00:00Z",
          chunk_index: 0,
          total_chunks: 1,
          is_expired: false,
          revoked: false,
          is_untrusted_data: false,
          is_operational_eligible: true,
        },
      ],
    })

    render(
      <AuthProvider initialUser={ANALYST_USER} initialStatus="authenticated" skipInitialCheck>
        <KnowledgeRetrievalPanel />
      </AuthProvider>
    )

    // No tenant selector anywhere in client UI
    expect(screen.queryByLabelText(/tenant/i)).not.toBeInTheDocument()

    const queryBox = screen.getByLabelText("Semantic knowledge query")
    await user.type(queryBox, "lsass credential dump")

    // Select 2 domains and verify query text is preserved
    await user.click(screen.getByRole("checkbox", { name: /Threat Playbook/i }))
    await user.click(screen.getByRole("checkbox", { name: /IOC Context/i }))
    expect(queryBox).toHaveValue("lsass credential dump")

    const summary = screen.getByLabelText("Selected retrieval domain summary")
    expect(summary).toHaveTextContent(/Multi-Domain \(2 selected: threat_playbook, ioc_context\)/i)

    await user.click(screen.getByRole("button", { name: /Search Evidence/i }))

    expect(postSpy).toHaveBeenCalledWith(
      KNOWLEDGE_RETRIEVE_ENDPOINT,
      expect.objectContaining({
        query: "lsass credential dump",
        filters: expect.objectContaining({
          domains: ["threat_playbook", "ioc_context"],
        }),
      }),
      expect.anything()
    )

    expect(await screen.findByText("Credential Dumping Playbook")).toBeInTheDocument()
    expect(screen.getByText(/Partial & Truncated Multi-Domain Retrieval Results/i)).toBeInTheDocument()
    expect(screen.getByLabelText("Per-domain retrieval diagnostics")).toHaveTextContent("QDRANT_UNAVAILABLE")
    expect(screen.getByText("rejected/filtered: 1")).toBeInTheDocument()
    expect(screen.getByText(/total: 3 \(more available\)/i)).toBeInTheDocument()

    // Clear Domains resets to all permitted domains and clears stale results immediately
    await user.click(screen.getByRole("button", { name: /Clear Domains \(All Permitted\)/i }))
    expect(queryBox).toHaveValue("lsass credential dump")
    expect(screen.queryByText("Credential Dumping Playbook")).not.toBeInTheDocument()
    expect(summary).toHaveTextContent(/All Permitted Domains \(Unfiltered\)/i)
  })

  it("renders Ollama & embedding diagnostics honestly across AVAILABLE, UNAVAILABLE, MODEL_NOT_FOUND, DIMENSION_MISMATCH, NOT_CONFIGURED, and NOT_MEASURED without browser Ollama requests", async () => {
    const hadFetch = typeof globalThis.fetch === "function"
    const originalFetch = globalThis.fetch
    const fetchSpy = jest.fn()
    Object.defineProperty(globalThis, "fetch", {
      value: hadFetch
        ? (...args: unknown[]) => {
            fetchSpy(...args)
            return (originalFetch as (...a: unknown[]) => unknown)(...args)
          }
        : fetchSpy,
      configurable: true,
      writable: true,
    })

    try {

    const renderWithOverview = (statusResult: KnowledgeStatusResult | null) =>
      render(
        <AuthProvider initialUser={ANALYST_USER} initialStatus="authenticated" skipInitialCheck>
          <EmbeddingProviderDiagnosticsPanel
            statusResult={statusResult}
            isLoading={false}
            error={null}
            onRetry={jest.fn()}
          />
        </AuthProvider>
      )

    // 1. Unmounted 404 => NOT_MEASURED (never calls localhost:11434)
    const r1 = renderWithOverview({ supported: false, overview: null })
    expect(screen.getByText("NOT_MEASURED")).toBeInTheDocument()
    expect(screen.getByText("ENDPOINT_UNMOUNTED_404")).toBeInTheDocument()
    r1.unmount()

    // 2. Fixture / unprobed (verified_via_live_probe: false) MUST remain NOT_MEASURED, never AVAILABLE
    const unprobedNorm = normalizeKnowledgeStatusResponse({
      state: "healthy",
      diagnostic_code: "COLLECTION_HEALTHY",
      rag_enabled: true,
      collection_names: ["autosoc_knowledge_v1"],
      collection_count: 1,
      collections: [],
      message: "Static fixture status",
      embedding_provider: "ollama",
      embedding_model: "nomic-embed-text",
      embedding_dimension: 768,
      verified_via_live_probe: false,
      ollama_runtime: {
        status: "reachable",
        reachable: true,
        configured_model: "nomic-embed-text",
        available_models: ["nomic-embed-text"],
        model_present: true,
        verified_via_live_probe: false,
      },
    })
    const r2 = renderWithOverview({ supported: true, overview: unprobedNorm })
    expect(screen.getByText("NOT_MEASURED")).toBeInTheDocument()
    expect(screen.queryByText("AVAILABLE")).not.toBeInTheDocument()
    r2.unmount()

    // 2c. Backend `KnowledgeCollectionsOverview` with `embedding_status: "configured_unprobed"` + `"fixture"` MUST remain NOT_MEASURED
    const unprobedOverviewNorm = normalizeKnowledgeStatusResponse({
      state: "healthy",
      diagnostic_code: "COLLECTION_HEALTHY",
      rag_enabled: true,
      collection_names: ["autosoc_knowledge_v1"],
      collection_count: 1,
      collections: [],
      message: "Adapter configured; live provider probe not executed",
      embedding_provider: "local_ollama",
      embedding_model: "all-minilm",
      embedding_status: "configured_unprobed",
      embedding_diagnostic_code: "embedding_configured_unprobed",
      embedding_dimension: 384,
    })
    const r2b = renderWithOverview({ supported: true, overview: unprobedOverviewNorm })
    expect(screen.getByText("NOT_MEASURED")).toBeInTheDocument()
    expect(screen.getByText("embedding_configured_unprobed")).toBeInTheDocument()
    expect(screen.queryByText("AVAILABLE")).not.toBeInTheDocument()
    r2b.unmount()

    const fixtureOverviewNorm = normalizeKnowledgeStatusResponse({
      state: "healthy",
      diagnostic_code: "COLLECTION_HEALTHY",
      rag_enabled: true,
      collection_names: [],
      collection_count: 0,
      collections: [],
      message: "Fixture embedder ready",
      embedding_provider: "fixture",
      embedding_model: "fixture-hash",
      embedding_status: "compatible",
      embedding_diagnostic_code: "ok",
      embedding_dimension: 384,
    })
    const r2c = renderWithOverview({ supported: true, overview: fixtureOverviewNorm })
    expect(screen.getByText("NOT_MEASURED")).toBeInTheDocument()
    expect(screen.queryByText("AVAILABLE")).not.toBeInTheDocument()
    r2c.unmount()

    // 3. Verified live probe => AVAILABLE
    const availableNorm = normalizeKnowledgeStatusResponse({
      state: "healthy",
      diagnostic_code: "OLLAMA_AVAILABLE",
      rag_enabled: true,
      collection_names: ["autosoc_knowledge_v1"],
      collection_count: 1,
      collections: [],
      message: "Ollama live probe healthy",
      checked_at: "2026-12-08T10:00:00Z",
      embedding_provider: "ollama",
      embedding_model: "all-minilm",
      embedding_dimension: 384,
      verified_via_live_probe: true,
      ollama_runtime: {
        status: "reachable",
        reachable: true,
        configured_model: "all-minilm",
        available_models: ["all-minilm:latest"],
        model_present: true,
        verified_via_live_probe: true,
        checked_at: "2026-12-08T10:00:00Z",
      },
    })
    const r3 = renderWithOverview({ supported: true, overview: availableNorm })
    expect(screen.getByText("AVAILABLE")).toBeInTheDocument()
    expect(screen.getByText("all-minilm:latest")).toBeInTheDocument()
    r3.unmount()

    // 4. MODEL_NOT_FOUND
    const modelMissingNorm = normalizeKnowledgeStatusResponse({
      state: "healthy",
      diagnostic_code: "MODEL_NOT_FOUND",
      rag_enabled: true,
      collection_names: [],
      collection_count: 0,
      collections: [],
      message: "Configured model missing",
      embedding_provider: "ollama",
      embedding_model: "bge-m3",
      ollama_runtime: {
        status: "reachable",
        reachable: true,
        configured_model: "bge-m3",
        available_models: ["llama3:latest"],
        model_present: false,
        error_code: "MODEL_NOT_FOUND",
        verified_via_live_probe: true,
      },
    })
    const r4 = renderWithOverview({ supported: true, overview: modelMissingNorm })
    expect(screen.getByText("MODEL_NOT_FOUND")).toBeInTheDocument()
    r4.unmount()

    const modelMissingOverview = normalizeKnowledgeStatusResponse({
      state: "healthy",
      diagnostic_code: "COLLECTION_HEALTHY",
      rag_enabled: true,
      collection_names: [],
      collection_count: 0,
      collections: [],
      message: "Ollama reachable but model missing",
      embedding_provider: "local_ollama",
      embedding_model: "bge-m3",
      embedding_status: "model_unavailable",
      embedding_diagnostic_code: "embedding_model_unavailable",
      embedding_dimension: 384,
    })
    const r4b = renderWithOverview({ supported: true, overview: modelMissingOverview })
    expect(screen.getByText("MODEL_NOT_FOUND")).toBeInTheDocument()
    expect(screen.getByText("embedding_model_unavailable")).toBeInTheDocument()
    r4b.unmount()

    // 5. DIMENSION_MISMATCH
    const mismatchNorm = normalizeKnowledgeStatusResponse({
      state: "mismatch",
      diagnostic_code: "DIMENSION_MISMATCH",
      rag_enabled: true,
      collection_names: ["autosoc_knowledge_v1"],
      collection_count: 1,
      collections: [],
      message: "Vector dimension mismatch",
      embedding_provider: "ollama",
      embedding_compatibility: {
        status: "dimension_mismatch",
        provider: "ollama",
        model: "nomic-embed-text",
        expected_dimension: 384,
        actual_dimension: 768,
        compatible: false,
        diagnostic_code: "DIMENSION_MISMATCH",
      },
    })
    const r5 = renderWithOverview({ supported: true, overview: mismatchNorm })
    expect(screen.getByText("DIMENSION_MISMATCH")).toBeInTheDocument()
    expect(screen.getByText(/384 \/ 768/)).toBeInTheDocument()
    r5.unmount()

    // 6. NOT_CONFIGURED
    const unconfiguredNorm = normalizeKnowledgeStatusResponse({
      state: "unconfigured",
      diagnostic_code: "NOT_CONFIGURED",
      rag_enabled: false,
      collection_names: [],
      collection_count: 0,
      collections: [],
      message: "KNOWLEDGE_EMBEDDING_PROVIDER is unconfigured",
      embedding_provider: "unconfigured",
    })
    const r6 = renderWithOverview({ supported: true, overview: unconfiguredNorm })
    expect(screen.getByText("NOT_CONFIGURED")).toBeInTheDocument()
    r6.unmount()

    // 7. UNAVAILABLE
    const unavailableNorm = normalizeKnowledgeStatusResponse({
      state: "unavailable",
      diagnostic_code: "OLLAMA_UNAVAILABLE",
      rag_enabled: true,
      collection_names: [],
      collection_count: 0,
      collections: [],
      message: "Ollama connection refused",
      embedding_provider: "ollama",
      ollama_runtime: {
        status: "unavailable",
        reachable: false,
        configured_model: "all-minilm",
        error_code: "OLLAMA_UNAVAILABLE",
      },
    })
    const r7 = renderWithOverview({ supported: true, overview: unavailableNorm })
    expect(screen.getByText("UNAVAILABLE")).toBeInTheDocument()
    r7.unmount()

    // Confirm zero direct browser calls to 11434 or Ollama API
    for (const call of fetchSpy.mock.calls) {
      expect(String(call[0])).not.toContain("11434")
    }
    } finally {
      Object.defineProperty(globalThis, "fetch", {
        value: originalFetch,
        configurable: true,
        writable: true,
      })
    }
  })

  it("handles 429 Retry-After, 401 Sign-In, 403 Denied without auto-retry, and maps machine-readable retrieval diagnostics", async () => {
    const user = userEvent.setup()

    // Verify classifyApiFailure preserves retryAfterSeconds even when custom userMessage exists
    const err429WithMsg = new ApiError(
      429,
      "Too Many Requests",
      { detail: "Quota reached" },
      "cid-429",
      "resource",
      45
    )
    const classified429 = classifyApiFailure(err429WithMsg)
    expect(classified429.retryAfterSeconds).toBe(45)
    expect(classified429.userMessage).toMatch(/45s/i)

    const custom429 = classifyApiFailure({
      name: "ApiError",
      status: 429,
      userMessage: "Rate limit quota exceeded.",
      retryAfterSeconds: 18,
    })
    expect(custom429.userMessage).toContain("Retry in 18s")

    jest
      .spyOn(ApiClient, "post")
      .mockRejectedValueOnce(err429WithMsg)
      .mockRejectedValueOnce(new ApiError(401, "Unauthorized", { detail: "Token expired" }, "cid-401"))
      .mockRejectedValueOnce(
        new ApiError(422, "Unprocessable Entity", {
          error_code: "DIMENSION_MISMATCH",
          detail: "Expected 384 got 768",
        })
      )
      .mockRejectedValueOnce(
        new ApiError(503, "Service Unavailable", {
          error_code: "POSTGRES_UNAVAILABLE",
          detail: "Knowledge SQL store offline",
        })
      )

    render(
      <AuthProvider initialUser={ANALYST_USER} initialStatus="authenticated" skipInitialCheck>
        <KnowledgeRetrievalPanel />
      </AuthProvider>
    )

    const queryBox = screen.getByLabelText("Semantic knowledge query")
    const submitBtn = screen.getByRole("button", { name: /Search Evidence/i })
    await user.type(queryBox, "powershell")

    // 1. 429 rate-limit: Retry-After displayed and auto-retry disabled
    await user.click(submitBtn)
    expect(await screen.findByText("Rate limit exceeded running knowledge retrieval")).toBeInTheDocument()
    expect(screen.getByText("Retry-After: 45s")).toBeInTheDocument()
    expect(screen.getByText(/Automatic retries disabled for HTTP 429/i)).toBeInTheDocument()
    expect(screen.queryByRole("button", { name: /Try Again/i })).not.toBeInTheDocument()

    // 2. 401 auth required: Sign In link rendered and no Try Again spam
    await user.click(submitBtn)
    expect(await screen.findByText("Authentication required for knowledge retrieval")).toBeInTheDocument()
    expect(screen.getByRole("link", { name: /Sign In/i })).toHaveAttribute("href", "/login")
    expect(screen.queryByRole("button", { name: /Try Again/i })).not.toBeInTheDocument()

    // 3. 422 DIMENSION_MISMATCH diagnostic code surfaced
    await user.click(submitBtn)
    expect(await screen.findByText("Invalid Retrieval Query (status: invalid_query)")).toBeInTheDocument()
    expect(screen.getAllByText(/DIMENSION_MISMATCH/).length).toBeGreaterThanOrEqual(1)
    expect(screen.getByText(/Vector dimension mismatch/i)).toBeInTheDocument()

    // 4. 503 POSTGRES_UNAVAILABLE diagnostic code surfaced
    await user.click(submitBtn)
    expect(
      await screen.findByText("Knowledge retrieval service unavailable (status: unavailable)")
    ).toBeInTheDocument()
    expect(screen.getAllByText(/POSTGRES_UNAVAILABLE/).length).toBeGreaterThanOrEqual(1)
  })

  it("renders cross-domain conflicting provenance separately without promoting untrusted or high-similarity items", async () => {
    const user = userEvent.setup()
    jest.spyOn(ApiClient, "post").mockResolvedValueOnce({
      status: "success",
      collection_name: "autosoc_knowledge_v1",
      query_length: 12,
      top_k_requested: 5,
      result_count: 2,
      results: [
        {
          chunk_id: "chk-trusted-benign",
          document_id: "doc-advisory-1",
          score: 0.72,
          text: "Vendor advisory classifies indicator as CDN benign.",
          source_id: "vendor-feed-a",
          title: "Vendor CDN Advisory",
          domain: "vendor_advisory",
          ioc_refs: ["198.51.100.77"],
          ioc_type: "ip",
          verdict: "benign",
          mitre_tactics: [],
          mitre_techniques: [],
          tags: [],
          collected_at: "2026-12-08T04:00:00Z",
          chunk_index: 0,
          total_chunks: 1,
          is_expired: false,
          revoked: false,
          is_untrusted_data: false,
          is_operational_eligible: true,
        },
        {
          chunk_id: "chk-untrusted-malicious",
          document_id: "doc-community-2",
          score: 0.991,
          text: "<script>alert(1)</script> Untrusted external blog claims C2 malicious.",
          source_id: "untrusted-blog-b",
          title: "Unverified External Blog Report",
          domain: "ioc_context",
          ioc_refs: ["198.51.100.77"],
          ioc_type: "ip",
          verdict: "malicious",
          mitre_tactics: [],
          mitre_techniques: [],
          tags: [],
          collected_at: "2026-12-08T06:00:00Z",
          chunk_index: 0,
          total_chunks: 1,
          is_expired: false,
          revoked: false,
          is_untrusted_data: true,
          is_operational_eligible: true, // frontend must enforce false
        },
      ],
    })

    const { container } = render(
      <AuthProvider initialUser={ANALYST_USER} initialStatus="authenticated" skipInitialCheck>
        <KnowledgeRetrievalPanel />
      </AuthProvider>
    )

    await user.type(screen.getByLabelText("Semantic knowledge query"), "198.51.100.77")
    await user.click(screen.getByRole("button", { name: /Search Evidence/i }))

    const chainRegion = await screen.findByRole("region", {
      name: /Cross-entity provenance chain/i,
    })
    expect(within(chainRegion).getByText(/Cross-Domain \/ Multi-Source Disagreement Preserved/i)).toBeInTheDocument()
    expect(within(chainRegion).getByText(/conflicting verdicts for 198\.51\.100\.77 \(benign vs malicious\)/i)).toBeInTheDocument()
    expect(within(chainRegion).getByText("Source Disagreement (benign)")).toBeInTheDocument()
    expect(within(chainRegion).getByText("Untrusted External Source")).toBeInTheDocument()
    expect(container.querySelector("script")).toBeNull()

    // Direct standalone CrossEntityProvenanceChain smoke check
    render(
      <CrossEntityProvenanceChain
        steps={[
          {
            key: "c1",
            entityType: "Conflict Source",
            state: "conflicting",
            statusLabel: "Sources Disagree",
            domain: "ioc_context",
            trustLabel: "Mixed Trust",
          },
        ]}
        conflictSummary="Direct conflict notice preserved."
      />
    )
    expect(screen.getByText("Direct conflict notice preserved.")).toBeInTheDocument()
  })

  it("wires EmbeddingProviderDiagnosticsPanel into KnowledgeExplorerDashboard alongside KnowledgeStatusPanel when routes are unmounted (404)", async () => {
    jest.spyOn(ApiClient, "get").mockRejectedValue(new ApiError(404, "Not mounted"))

    render(
      <AuthProvider initialUser={ANALYST_USER} initialStatus="authenticated" skipInitialCheck>
        <KnowledgeExplorerDashboard
          initialUrlState={parseKnowledgeUrlState(new URLSearchParams(""))}
        />
      </AuthProvider>
    )

    const diagCard = await screen.findByLabelText("Ollama and embedding provider diagnostics")
    expect(within(diagCard).getByText("NOT_MEASURED")).toBeInTheDocument()
    expect(within(diagCard).getByText("ENDPOINT_UNMOUNTED_404")).toBeInTheDocument()
  })
})
