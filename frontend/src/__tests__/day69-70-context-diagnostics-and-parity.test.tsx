import React from "react"
import { render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { Sidebar } from "@/components/layout/sidebar"
import { TopNav } from "@/components/layout/top-nav"
import { AuthProvider, useAuth } from "@/features/auth"
import {
  EmbeddingProviderDiagnosticsPanel,
  KnowledgeDocumentDetailPanel,
} from "@/features/knowledge"
import {
  AUTH_LOGOUT_ENDPOINT,
  clearAuthAccessToken,
  hasAuthAccessToken,
  normalizeKnowledgeDocumentRecord,
  normalizeKnowledgeStatusResponse,
  setAuthAccessToken,
} from "@/lib/api"
import type { AuthUser, KnowledgeDocumentRecord } from "@/types"

jest.mock("next/navigation", () => ({
  usePathname: () => "/knowledge",
  useSearchParams: () => new URLSearchParams(""),
  useRouter: () => ({ push: jest.fn(), replace: jest.fn() }),
}))

const TENANT_ALPHA_USER: AuthUser = {
  user_id: "usr-alpha-69",
  username: "analyst_alpha",
  email: "alpha@autosoc.local",
  role: "analyst",
  tenant_id: "tenant-alpha",
  is_active: true,
}

describe("Days 69-70 Context Telemetry, Document Chunk Parity, Tenant Chrome & Logout Order", () => {
  const originalFetch = global.fetch

  afterEach(() => {
    clearAuthAccessToken()
    window.localStorage.clear()
    window.sessionStorage.clear()
    jest.restoreAllMocks()
    global.fetch = originalFetch
  })

  it("normalizes and displays 512/256/256 context telemetry honestly without confusing declared capacity with effective capacity", () => {
    // 1. Live verified 512 declared vs 256 Modelfile runtime => 256 effective
    const mismatchWindowOverview = normalizeKnowledgeStatusResponse({
      state: "healthy",
      diagnostic_code: "OK",
      rag_enabled: true,
      collection_names: ["autosoc_knowledge_v1"],
      collection_count: 1,
      collections: [],
      message: "Verified runtime context caps",
      embedding_provider: "local_ollama",
      embedding_model: "all-minilm:latest",
      embedding_status: "compatible",
      embedding_dimension: 384,
      verified_via_live_probe: true,
      ollama_runtime: {
        status: "reachable",
        reachable: true,
        configured_model: "all-minilm:latest",
        available_models: ["all-minilm:latest"],
        model_present: true,
        verified_via_live_probe: true,
      },
      embedding_compatibility: {
        status: "compatible",
        provider: "local_ollama",
        model: "all-minilm:latest",
        expected_dimension: 384,
        observed_dimension: 384,
        compatible: true,
        verified_via_live_probe: true,
        declared_context_window_tokens: 512,
        runtime_num_ctx_tokens: 256,
        configured_num_ctx_tokens: null,
      },
    })

    expect(mismatchWindowOverview?.embedding_compatibility?.declared_context_window_tokens).toBe(512)
    expect(mismatchWindowOverview?.embedding_compatibility?.runtime_num_ctx_tokens).toBe(256)
    expect(mismatchWindowOverview?.embedding_compatibility?.effective_context_window_tokens).toBe(256)

    const view1 = render(
      <EmbeddingProviderDiagnosticsPanel
        statusResult={{ supported: true, overview: mismatchWindowOverview }}
        isLoading={false}
        error={null}
        onRetry={jest.fn()}
      />
    )
    expect(screen.getByText("AVAILABLE")).toBeInTheDocument()
    const ctxSection = screen.getByLabelText("Embedding context window telemetry")
    expect(within(ctxSection).getByText("512 tokens")).toBeInTheDocument()
    expect(within(ctxSection).getAllByText("256 tokens")).toHaveLength(2)
    expect(ctxSection).toHaveTextContent(/do not imply document truncation/i)
    view1.unmount()

    // 2. Equal declared & runtime (512/512 => 512 effective)
    const equalOverview = normalizeKnowledgeStatusResponse({
      state: "healthy",
      diagnostic_code: "OK",
      rag_enabled: true,
      collection_names: [],
      collection_count: 0,
      collections: [],
      message: "Equal context window",
      embedding_provider: "local_ollama",
      embedding_model: "all-minilm:latest",
      embedding_status: "compatible",
      embedding_dimension: 384,
      verified_via_live_probe: true,
      embedding_compatibility: {
        status: "compatible",
        expected_dimension: 384,
        observed_dimension: 384,
        compatible: true,
        verified_via_live_probe: true,
        declared_context_window_tokens: 512,
        runtime_num_ctx_tokens: 512,
      },
    })
    expect(equalOverview?.embedding_compatibility?.effective_context_window_tokens).toBe(512)

    // 3. Declared 512 with missing/null runtime => NEVER equates 512 declared to effective, does not throw error
    const missingRuntimeOverview = normalizeKnowledgeStatusResponse({
      state: "healthy",
      diagnostic_code: "OK",
      rag_enabled: true,
      collection_names: [],
      collection_count: 0,
      collections: [],
      message: "Runtime num_ctx absent",
      embedding_provider: "local_ollama",
      embedding_model: "all-minilm:latest",
      embedding_status: "compatible",
      embedding_dimension: 384,
      verified_via_live_probe: true,
      embedding_compatibility: {
        status: "compatible",
        expected_dimension: 384,
        observed_dimension: 384,
        compatible: true,
        verified_via_live_probe: true,
        declared_context_window_tokens: 512,
        runtime_num_ctx_tokens: null,
      },
    })
    expect(missingRuntimeOverview?.embedding_compatibility?.effective_context_window_tokens).toBeNull()

    const view3 = render(
      <EmbeddingProviderDiagnosticsPanel
        statusResult={{ supported: true, overview: missingRuntimeOverview }}
        isLoading={false}
        error={null}
        onRetry={jest.fn()}
      />
    )
    const missingCtxSection = screen.getByLabelText("Embedding context window telemetry")
    expect(within(missingCtxSection).getByText("512 tokens")).toBeInTheDocument()
    expect(within(missingCtxSection).getByText("Unavailable (runtime unverified)")).toBeInTheDocument()
    expect(missingCtxSection).toHaveTextContent(/not treated as verified effective runtime capacity/i)
    view3.unmount()
  })

  it("rejects negative, zero, non-finite, and malformed string context telemetry fail-closed without rendering green AVAILABLE", () => {
    const poisonedOverview = normalizeKnowledgeStatusResponse({
      state: "healthy",
      diagnostic_code: "OK",
      rag_enabled: true,
      collection_names: [],
      collection_count: 0,
      collections: [],
      message: "Poisoned context telemetry",
      embedding_provider: "local_ollama",
      embedding_model: "all-minilm:latest",
      embedding_status: "compatible",
      embedding_dimension: 384,
      verified_via_live_probe: true,
      embedding_compatibility: {
        status: "compatible",
        expected_dimension: 384,
        observed_dimension: 384,
        compatible: true,
        verified_via_live_probe: true,
        declared_context_window_tokens: -512,
        runtime_num_ctx_tokens: "256",
        configured_num_ctx_tokens: Number.POSITIVE_INFINITY,
        effective_context_window_tokens: 0,
      },
    })

    expect(poisonedOverview?.embedding_compatibility?.malformed_context_telemetry).toBe(true)
    expect(poisonedOverview?.embedding_compatibility?.declared_context_window_tokens).toBeNull()
    expect(poisonedOverview?.embedding_compatibility?.runtime_num_ctx_tokens).toBeNull()
    expect(poisonedOverview?.embedding_compatibility?.effective_context_window_tokens).toBeNull()

    render(
      <EmbeddingProviderDiagnosticsPanel
        statusResult={{ supported: true, overview: poisonedOverview }}
        isLoading={false}
        error={null}
        onRetry={jest.fn()}
      />
    )

    expect(screen.getByText("NOT_MEASURED")).toBeInTheDocument()
    expect(screen.queryByText("AVAILABLE")).not.toBeInTheDocument()
    expect(screen.getByText(/MALFORMED_CONTEXT_TELEMETRY/i)).toBeInTheDocument()

    // Rejects conflicting declared/model aliases or effective_context_window_tokens claimed without runtime bound
    const ungroundedEffective = normalizeKnowledgeStatusResponse({
      state: "healthy",
      diagnostic_code: "OK",
      rag_enabled: true,
      collection_names: [],
      collection_count: 0,
      collections: [],
      message: "Ungrounded effective window",
      verified_via_live_probe: true,
      embedding_compatibility: {
        status: "compatible",
        expected_dimension: 384,
        observed_dimension: 384,
        compatible: true,
        verified_via_live_probe: true,
        declared_context_window_tokens: 512,
        runtime_num_ctx_tokens: null,
        effective_context_window_tokens: 512,
      },
    })
    expect(ungroundedEffective?.embedding_compatibility?.malformed_context_telemetry).toBe(true)
    expect(ungroundedEffective?.embedding_compatibility?.effective_context_window_tokens).toBeNull()
  })

  it("renders KnowledgeDocumentDetailPanel chunk boundaries, token counts, tail indicators, unavailable fallbacks, and inert untrusted content cleanly", () => {
    const normalizedDoc = normalizeKnowledgeDocumentRecord({
      document_id: "doc-69-parity",
      source_id: "src-curated",
      title: "Day 69 Parity Document",
      domain: "threat_playbook",
      tenant_id: "tenant-alpha",
      total_chunks: 2,
      collected_at: "2026-12-09T10:00:00Z",
      is_expired: false,
      revoked: false,
      is_untrusted_data: false,
      is_operational_eligible: true,
      chunks: [
        {
          chunk_id: "chk-1",
          document_id: "doc-69-parity",
          score: 0.92,
          text: "<script>alert('xss')</script> Verified chunk 1 text.",
          source_id: "src-curated",
          title: "Day 69 Parity Document",
          domain: "threat_playbook",
          chunk_index: 0,
          total_chunks: 2,
          collected_at: "2026-12-09T10:00:00Z",
          is_expired: false,
          revoked: false,
          is_untrusted_data: false,
          is_operational_eligible: true,
          context_metadata: {
            source_id: "src-curated",
            document_id: "doc-69-parity",
            chunk_id: "chk-1",
            chunk_index: 0,
            total_chunks: 2,
            actual_chunk_chars: 52,
            char_start: 0,
            char_end: 52,
            measured_token_count: 18,
            token_count_status: "verified",
            model_context_window_tokens: 512,
            runtime_num_ctx_tokens: 256,
            context_window_status: "verified",
            document_chunked: true,
            model_context_truncated: false,
            tail_outside_embedding_context: false,
            retrieval_result_truncated: false,
            context_metadata_status: "verified",
          },
        },
        {
          chunk_id: "chk-2",
          document_id: "doc-69-parity",
          score: 0.85,
          text: "Tail chunk missing measured token telemetry.",
          source_id: "src-curated",
          title: "Day 69 Parity Document",
          domain: "threat_playbook",
          chunk_index: 1,
          total_chunks: 2,
          collected_at: "2026-12-09T10:00:00Z",
          is_expired: false,
          revoked: false,
          is_untrusted_data: true,
          is_operational_eligible: false,
        },
      ],
      external_references: [],
    }) as KnowledgeDocumentRecord

    expect(normalizedDoc).not.toBeNull()

    render(<KnowledgeDocumentDetailPanel document={normalizedDoc} onBack={jest.fn()} />)

    const chunk1 = screen.getByLabelText("Document chunk 1")
    expect(within(chunk1).getByText(/Chunk 1 \/ 2/)).toBeInTheDocument()
    expect(within(chunk1).getByText("Span 0..52")).toBeInTheDocument()
    expect(within(chunk1).getByText("18 tokens (verified)")).toBeInTheDocument()
    expect(within(chunk1).getByText("Within effective cap (18 / 256 tokens)")).toBeInTheDocument()
    expect(document.querySelectorAll("script")).toHaveLength(0)

    const chunk2 = screen.getByLabelText("Document chunk 2")
    expect(within(chunk2).getByText(/Chunk 2 \/ 2/)).toBeInTheDocument()
    expect(within(chunk2).getByText("Last indexed chunk")).toBeInTheDocument()
    expect(within(chunk2).getByText("Unavailable (not measured)")).toBeInTheDocument()
    expect(within(chunk2).getByText("Not supplied by backend")).toBeInTheDocument()
  })

  it("displays read-only server-supplied tenant_id in Sidebar/TopNav and delivers Bearer token before clearing memory on logout", async () => {
    const user = userEvent.setup()
    setAuthAccessToken("day69-live-bearer-jwt", 3600)

    const capturedAuthHeaders: Array<string | null> = []
    global.fetch = jest.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input)
      if (url.endsWith(AUTH_LOGOUT_ENDPOINT)) {
        const hdrs = (init?.headers ?? {}) as Record<string, string>
        capturedAuthHeaders.push(hdrs.Authorization ?? hdrs.authorization ?? null)
      }
      return {
        ok: true,
        status: 200,
        statusText: "OK",
        headers: { get: () => "application/json" },
        json: async () => ({ logged_out: true, revoked_at: "2026-12-09T17:00:00Z" }),
        text: async () => JSON.stringify({ logged_out: true, revoked_at: "2026-12-09T17:00:00Z" }),
      } as unknown as Response
    }) as unknown as typeof fetch

    function Probe() {
      const { status } = useAuth()
      return <span data-testid="probe-auth-status">{status}</span>
    }

    render(
      <AuthProvider initialUser={TENANT_ALPHA_USER} initialStatus="authenticated" skipInitialCheck>
        <TopNav />
        <Sidebar />
        <Probe />
      </AuthProvider>
    )

    expect(screen.getAllByText(/tenant:\s*tenant-alpha/i)).toHaveLength(2)
    expect(screen.queryByRole("combobox", { name: /tenant/i })).not.toBeInTheDocument()

    await user.click(screen.getByRole("button", { name: /sign out/i }))
    await waitFor(() => {
      expect(capturedAuthHeaders).toEqual(["Bearer day69-live-bearer-jwt"])
    })
    expect(hasAuthAccessToken()).toBe(false)
    expect(screen.getByTestId("probe-auth-status")).toHaveTextContent("unauthenticated")
    expect(window.localStorage.length).toBe(0)
    expect(window.sessionStorage.length).toBe(0)
  })
})
