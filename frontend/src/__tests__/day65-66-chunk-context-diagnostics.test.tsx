import React from "react"
import { render, screen, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import {
  EmbeddingProviderDiagnosticsPanel,
  KnowledgeRetrievalPanel,
  classifyChunkContextAndBoundaryDiagnostics,
} from "@/features/knowledge"
import { CrossEntityProvenanceChain } from "@/features/threat-intelligence"
import {
  ApiClient,
  ApiError,
  KNOWLEDGE_RETRIEVE_ENDPOINT,
  clearAuthAccessToken,
  normalizeKnowledgeStatusResponse,
  normalizeRagRetrievalResult,
  normalizeRagRetrievedChunk,
} from "@/lib/api"
import type { RagRetrievalResultRecord, RagRetrievedChunkRecord } from "@/types"

jest.mock("next/navigation", () => ({
  usePathname: () => "/knowledge",
  useSearchParams: () => new URLSearchParams(""),
  useRouter: () => ({ push: jest.fn(), replace: jest.fn() }),
}))

describe("Days 65-66 Chunk-Context, Boundary Distinction, Compatibility & Provenance Contracts", () => {
  const originalFetch = global.fetch

  afterEach(() => {
    clearAuthAccessToken()
    jest.restoreAllMocks()
    global.fetch = originalFetch
  })

  it("fails closed on negative or out-of-range chunk_index/total_chunks so invalid chunk metadata never presents as Chunk 1 / N", () => {
    const negativeIndexChunk = normalizeRagRetrievedChunk({
      chunk_id: "chk-neg-idx",
      document_id: "doc-neg-idx",
      score: 0.91,
      text: "Sample security knowledge text.",
      domain: "threat_playbook",
      source_id: "src-curated",
      title: "Playbook Alpha",
      collected_at: "2026-04-12T00:00:00Z",
      chunk_index: -1,
      total_chunks: 3,
      is_expired: false,
      revoked: false,
      is_untrusted_data: false,
      is_operational_eligible: true,
    })

    expect(negativeIndexChunk).not.toBeNull()
    expect(negativeIndexChunk?.chunk_index).toBe(0)
    expect(negativeIndexChunk?.total_chunks).toBe(0)
    expect(negativeIndexChunk?.provenance_gaps).toContain("chunk_position")

    const overflowIndexChunk = normalizeRagRetrievedChunk({
      chunk_id: "chk-overflow-idx",
      document_id: "doc-overflow-idx",
      score: 0.88,
      text: "Overflow position chunk.",
      domain: "mitre_attack",
      source_id: "src-mitre",
      title: "Technique T1059",
      collected_at: "2026-04-12T00:00:00Z",
      chunk_index: 4,
      total_chunks: 4,
      is_expired: false,
      revoked: false,
      is_untrusted_data: false,
      is_operational_eligible: true,
    })

    expect(overflowIndexChunk).not.toBeNull()
    expect(overflowIndexChunk?.total_chunks).toBe(0)
    expect(overflowIndexChunk?.provenance_gaps).toContain("chunk_position")

    const classified = classifyChunkContextAndBoundaryDiagnostics(
      negativeIndexChunk as RagRetrievedChunkRecord,
      {
        top_k_requested: 5,
        result_count: 1,
        results: [negativeIndexChunk as RagRetrievedChunkRecord],
        truncated: false,
        embedding_provider: "ollama",
        embedding_model: "all-minilm:latest",
      }
    )
    expect(classified.documentChunking.state).toBe("unavailable")
    expect(classified.documentChunking.label).toBe("Unavailable (split metadata absent or invalid)")
    expect(classified.contextWindow.state).toBe("not_measured")
    expect(classified.contextWindow.label).toBe("Not measured by backend")
  })

  it("classifies multi-chunk splitting, absent context-window telemetry, retrieval top_k truncation, and scrollable verbatim display cleanly without estimating tokens", () => {
    const longText = `${"A".repeat(2500)} tail-marker-unmodified`
    const chunk: RagRetrievedChunkRecord = {
      chunk_id: "chk-multi-2",
      document_id: "doc-long-advisory",
      score: 0.94,
      text: longText,
      source_id: "src-vendor-adv",
      title: "Long Vendor Advisory",
      domain: "vendor_advisory",
      chunk_index: 1,
      total_chunks: 4,
      mitre_tactics: [],
      mitre_techniques: [],
      ioc_refs: [],
      tags: [],
      collected_at: "2026-04-12T00:00:00Z",
      is_expired: false,
      revoked: false,
      is_untrusted_data: false,
      is_operational_eligible: true,
    }

    const resultSummary: Pick<
      RagRetrievalResultRecord,
      | "top_k_requested"
      | "result_count"
      | "results"
      | "truncated"
      | "embedding_provider"
      | "embedding_model"
      | "per_domain_diagnostics"
    > = {
      top_k_requested: 3,
      result_count: 3,
      results: [chunk],
      truncated: true,
      embedding_provider: "ollama",
      embedding_model: "all-minilm",
      per_domain_diagnostics: [
        {
          domain: "vendor_advisory",
          status: "partial",
          result_count: 1,
          truncated: true,
        },
      ],
    }

    const diag = classifyChunkContextAndBoundaryDiagnostics(chunk, resultSummary)
    expect(diag.documentChunking.state).toBe("multi_chunk")
    expect(diag.documentChunking.label).toBe("Multi-chunk (2 of 4)")
    expect(diag.contextWindow.state).toBe("not_measured")
    expect(diag.contextWindow.label).toBe("Not measured by backend")
    expect(diag.contextWindow.detail).toContain("never estimated as tokens")
    expect(diag.contextWindow.detail).toContain("ollama/all-minilm")
    expect(diag.retrievalWindow.state).toBe("truncated")
    expect(diag.retrievalWindow.label).toBe("Backend result window truncated (top_k=3)")
    expect(diag.displayConstraint.state).toBe("scrollable_verbatim")
    expect(diag.displayConstraint.label).toBe("Scrollable viewport (verbatim)")
  })

  it("renders four separate boundary diagnostics cleanly in KnowledgeRetrievalPanel while preserving full verbatim chunk text without synthetic token estimates", async () => {
    const user = userEvent.setup()
    const verbatimTailMarker = "END_TAIL_EVIDENCE_9912"
    const longVerbatimText = `${"Semantic chunk content line. ".repeat(120)}${verbatimTailMarker}`

    const rawPayload = {
      status: "success",
      collection_name: "autosoc_knowledge_v1",
      query_length: 24,
      top_k_requested: 5,
      result_count: 2,
      truncated: false,
      embedding_provider: "ollama",
      embedding_model: "all-minilm:latest",
      duration_ms: 19.4,
      results: [
        {
          chunk_id: "chk-1",
          document_id: "doc-1",
          score: 0.95,
          text: longVerbatimText,
          source_id: "src-playbook",
          title: "Credential Dumping Guidance",
          domain: "detection_guidance",
          tenant_id: "tenant-alpha",
          chunk_index: 1,
          total_chunks: 3,
          mitre_tactics: ["credential_access"],
          mitre_techniques: ["T1003.001"],
          ioc_refs: ["198.51.100.77"],
          tags: ["lsass"],
          collected_at: "2026-04-12T00:00:00Z",
          is_expired: false,
          revoked: false,
          is_untrusted_data: false,
          is_operational_eligible: true,
          verdict: "malicious",
        },
        {
          chunk_id: "chk-2",
          document_id: "doc-2",
          score: 0.82,
          text: "Conflicting external report marking the same IP benign.",
          source_id: "src-osint-feed",
          title: "External OSINT Note",
          domain: "ioc_context",
          tenant_id: "tenant-beta",
          chunk_index: -1,
          total_chunks: 2,
          mitre_tactics: [],
          mitre_techniques: [],
          ioc_refs: ["198.51.100.77"],
          tags: [],
          collected_at: "2026-04-12T00:00:00Z",
          is_expired: false,
          revoked: false,
          is_untrusted_data: true,
          is_operational_eligible: false,
          verdict: "benign",
        },
      ],
    }

    const normalizedPreview = normalizeRagRetrievalResult(rawPayload)
    expect(normalizedPreview).not.toBeNull()
    const postSpy = jest.spyOn(ApiClient, "post").mockResolvedValueOnce(rawPayload)

    render(<KnowledgeRetrievalPanel statusEndpointSupported={true} />)

    await user.type(
      screen.getByLabelText("Semantic knowledge query"),
      "lsass credential dumping"
    )
    await user.click(screen.getByRole("button", { name: /Search Evidence/i }))

    expect(postSpy).toHaveBeenCalledWith(
      KNOWLEDGE_RETRIEVE_ENDPOINT,
      expect.objectContaining({ query: "lsass credential dumping" }),
      expect.anything()
    )

    // Summary bar includes top_k explicitly alongside returned & reported counts
    expect(await screen.findByText(/top_k:\s*5/i)).toBeInTheDocument()

    // Retrieval boundary summary explicitly stays neutral & disavows fake token estimates
    const summaryBanner = screen.getByLabelText("Retrieval and chunk context boundary summary")
    expect(summaryBanner).toHaveTextContent(/not supplied by backend/i)
    expect(summaryBanner).toHaveTextContent(/never estimated from character length/i)
    expect(summaryBanner).toHaveTextContent(/top_k=5/i)

    // Chunk cards expose 4 cleanly separated boundary cards
    const boundaryPanels = screen.getAllByLabelText("Chunk context and boundary diagnostics")
    expect(boundaryPanels).toHaveLength(2)

    expect(within(boundaryPanels[0]).getByText("Document Chunking")).toBeInTheDocument()
    expect(within(boundaryPanels[0]).getByText("Multi-chunk (2 of 3)")).toBeInTheDocument()
    expect(within(boundaryPanels[0]).getByText("Embedding Context Window")).toBeInTheDocument()
    expect(within(boundaryPanels[0]).getByText("Not measured by backend")).toBeInTheDocument()
    expect(within(boundaryPanels[0]).getByText("Retrieval top_k Cap")).toBeInTheDocument()
    expect(within(boundaryPanels[0]).getByText("Within top_k=5 cap")).toBeInTheDocument()
    expect(within(boundaryPanels[0]).getByText("Frontend Display")).toBeInTheDocument()
    expect(within(boundaryPanels[0]).getByText("Scrollable viewport (verbatim)")).toBeInTheDocument()

    // Second chunk had negative chunk_index (-1) and must fail closed as unavailable
    expect(
      within(boundaryPanels[1]).getByText("Unavailable (split metadata absent or invalid)")
    ).toBeInTheDocument()
    expect(screen.getByText("Chunk position unavailable")).toBeInTheDocument()

    // Full verbatim text including tail marker preserved without UI slicing
    expect(screen.getByText(new RegExp(verbatimTailMarker))).toBeInTheDocument()

    // Cross-domain provenance chain preserves conflicting source claims and tenant boundaries
    const provenanceSection = screen.getByLabelText("Cross-entity provenance chain")
    expect(provenanceSection).toHaveTextContent(/Conflicting claims on 198\.51\.100\.77/i)
    expect(provenanceSection).toHaveTextContent(/tenant=tenant-alpha/i)
    expect(provenanceSection).toHaveTextContent(/tenant=tenant-beta/i)
  })

  it("blocks embedding usability whenever numeric observed_dimension or actual_dimension mismatches expected_dimension even if status string omits mismatch, without probing :11434", () => {
    const fetchMock = jest.fn()
    global.fetch = fetchMock

    const ambiguousStatusOverview = normalizeKnowledgeStatusResponse({
      state: "healthy",
      diagnostic_code: "OK",
      rag_enabled: true,
      collection_names: ["autosoc_knowledge_v1"],
      collection_count: 1,
      collections: [
        {
          state: "healthy",
          diagnostic_code: "COLLECTION_READY",
          rag_enabled: true,
          collection_name: "autosoc_knowledge_v1",
          exists: true,
          expected_vector_size: 384,
          expected_distance: "cosine",
          actual_vector_size: 384,
          message: "Collection vector size 384.",
        },
      ],
      message: "Backend status payload.",
      embedding_provider: "ollama",
      embedding_model: "nomic-embed-text",
      embedding_dimension: 384,
      verified_via_live_probe: true,
      embedding_compatibility: {
        status: "compatible",
        provider: "ollama",
        model: "nomic-embed-text",
        expected_dimension: 384,
        observed_dimension: 768,
        compatible: false,
        verified_via_live_probe: true,
        message: "Live embed returned 768 dims vs collection 384 dims.",
      },
    })

    render(
      <EmbeddingProviderDiagnosticsPanel
        statusResult={{ supported: true, overview: ambiguousStatusOverview }}
        isLoading={false}
        error={null}
        onRetry={jest.fn()}
      />
    )

    expect(screen.getByText("DIMENSION_MISMATCH")).toBeInTheDocument()
    expect(screen.getByText(/observed 768d — unusable until aligned/i)).toBeInTheDocument()
    expect(screen.queryByText("AVAILABLE")).not.toBeInTheDocument()

    // Ensure zero direct browser requests to local Ollama port
    for (const call of fetchMock.mock.calls) {
      expect(String(call[0] ?? "")).not.toContain("11434")
    }
  })

  it("surfaces 429 Retry-After cleanly in KnowledgeRetrievalPanel without exposing Phase 4 automation or LLM chat controls", async () => {
    const user = userEvent.setup()
    jest.spyOn(ApiClient, "post").mockRejectedValueOnce(
      new ApiError(
        429,
        "Too Many Requests",
        { detail: "Too many retrieval requests." },
        "corr-429-rag",
        undefined,
        45
      )
    )

    render(<KnowledgeRetrievalPanel statusEndpointSupported={true} />)

    await user.type(screen.getByLabelText("Semantic knowledge query"), "credential access")
    await user.click(screen.getByRole("button", { name: /Search Evidence/i }))

    expect(await screen.findByText(/Retry-After:\s*45s/i)).toBeInTheDocument()
    expect(screen.queryByText(/Autonomous Agent/i)).not.toBeInTheDocument()
    expect(screen.queryByText(/Execute Playbook/i)).not.toBeInTheDocument()
  })

  it("keeps CrossEntityProvenanceChain conflictGroup badges isolated per record", () => {
    render(
      <CrossEntityProvenanceChain
        steps={[
          {
            key: "step-a",
            entityType: "ioc_context · src-a",
            state: "conflicting",
            statusLabel: "Source Disagreement (malicious)",
            domain: "ioc_context",
            trustLabel: "Conflicting Claim — Eligible Metadata",
            conflictGroup: "Conflicting claims on 203.0.113.10",
            identifier: "doc-a · chk-a",
          },
          {
            key: "step-b",
            entityType: "vendor_advisory · src-b",
            state: "untrusted",
            statusLabel: "Untrusted External Source",
            domain: "vendor_advisory",
            trustLabel: "Untrusted (Informational Only)",
            conflictGroup: "Conflicting claims on 203.0.113.10",
            identifier: "doc-b · chk-b",
          },
        ]}
        conflictSummary="Returned chunks span multiple trust/verdict states."
      />
    )

    expect(screen.getAllByText("Conflicting claims on 203.0.113.10")).toHaveLength(2)
    expect(screen.getByText("Source Disagreement (malicious)")).toBeInTheDocument()
    expect(screen.getByText("Untrusted External Source")).toBeInTheDocument()
  })
})
