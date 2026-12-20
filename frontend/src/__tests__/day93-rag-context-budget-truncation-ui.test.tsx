import * as React from "react"
import { render, screen, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { RagContextPanel } from "@/features/ai-foundation"
import {
  ApiClient,
  clearAuthAccessToken,
  normalizeRagContextBudgetMetadata,
  normalizeRagRetrievalResult,
  setAuthAccessToken,
} from "@/lib/api"

jest.mock("next/navigation", () => ({
  usePathname: () => "/ai-foundation",
  useRouter: () => ({ replace: jest.fn(), push: jest.fn() }),
  useSearchParams: () => new URLSearchParams(),
}))

describe("Day 93 RAG Context-Budget & Truncation UI", () => {
  beforeEach(() => {
    clearAuthAccessToken()
    jest.restoreAllMocks()
  })

  it("displays explicit truncation warning, retained/dropped counts, and separates estimated heuristic tokens from unmeasured tokenizer count", async () => {
    const user = userEvent.setup()
    setAuthAccessToken("tok-93-budget", 300)

    jest.spyOn(ApiClient, "request").mockResolvedValueOnce({
      status: "success",
      collection_name: "autosoc_knowledge_v1",
      query_length: 14,
      top_k_requested: 5,
      result_count: 2,
      retrieval_truncated: false,
      context_truncated: true,
      total_context_chars: 1120,
      context_budget: {
        eligible_chunk_count: 5,
        retained_chunk_count: 2,
        truncated_chunk_count: 1,
        dropped_chunk_count: 3,
        raw_eligible_chars: 4800,
        raw_eligible_bytes: 4900,
        retained_raw_chars: 1120,
        retained_raw_bytes: 1150,
        rendered_context_chars: 3200,
        rendered_context_bytes: 3420,
        wrapper_overhead_chars: 2080,
        wrapper_expansion_ratio: 2.55,
        estimated_rag_tokens: 915,
        estimated_prompt_overhead_tokens: 260,
        chars_per_token_estimate: 3.5,
        actual_tokenizer_count: null,
        tokenizer_count_source: "estimated_char_heuristic",
        context_consumption_verified: false,
        prompt_overhead_chars: 912,
        reserved_output_tokens: 512,
        configured_context_window_tokens: 2048,
        effective_rag_token_budget: 1236,
        effective_rendered_char_budget: 4326,
        effective_rendered_byte_budget: 4326,
        context_truncated: true,
      },
      chunks: [
        {
          evidence_ref_id: "rag:src-kb:doc-93-1:chk-0",
          chunk_id: "chk-0",
          document_id: "doc-93-1",
          source_id: "src-kb",
          title: "Bounded Playbook Excerpt",
          domain: "threat_playbook",
          tenant_id: "tenant-alpha",
          chunk_index: 0,
          total_chunks: 1,
          score: 0.91,
          text: "<script>alert(93)</script> " + "X".repeat(900),
          mitre_tactics: ["TA0006"],
          mitre_techniques: ["T1110"],
          ioc_refs: [],
          tags: [],
          collected_at: "2026-12-20T00:00:00Z",
          is_expired: false,
          revoked: false,
          is_untrusted_data: false,
          is_operational_eligible: true,
        },
      ],
    })

    const { container } = render(<RagContextPanel />)

    await user.type(screen.getByLabelText(/Retrieval Query/i), "budget truncation test")
    await user.click(screen.getByRole("button", { name: /Retrieve Grounded Context/i }))

    const warning = await screen.findByRole("alert", { name: /Context truncation warning/i })
    expect(within(warning).getByText(/Context Truncated — Partial Evidence Only/i)).toBeInTheDocument()
    expect(within(warning).getByText(/Retained 2 of 5 eligible chunk\(s\)/i)).toBeInTheDocument()
    expect(within(warning).getByText(/\(1 truncated\)/i)).toBeInTheDocument()
    expect(within(warning).getByText(/\(3 dropped\)/i)).toBeInTheDocument()

    const budgetRegion = screen.getByRole("region", { name: /RAG context budget metadata/i })
    expect(within(budgetRegion).getByText("Consumption: Not Verified")).toBeInTheDocument()
    expect(within(budgetRegion).getByText("tokenizer: estimated_char_heuristic")).toBeInTheDocument()
    expect(within(budgetRegion).getByText("~915 tokens (Estimate)")).toBeInTheDocument()
    expect(within(budgetRegion).getByText("Not measured")).toBeInTheDocument()
    expect(within(budgetRegion).getByText(/3200 chars \(3420 B\) · 2\.55x · ctx 2048 tok/i)).toBeInTheDocument()

    // Untrusted retrieved content stays strictly isolated, inert, and wrap-safe
    expect(container.querySelector("script")).toBeNull()
    expect(screen.getByText("Untrusted Excerpt")).toBeInTheDocument()
    expect(container.querySelector("pre")?.className).toContain("[overflow-wrap:anywhere]")
  })

  it("handles legacy responses without context_budget safely and still warns on retrieval_truncated=true", async () => {
    const user = userEvent.setup()
    setAuthAccessToken("tok-93-legacy", 300)

    jest
      .spyOn(ApiClient, "request")
      .mockResolvedValueOnce({
        status: "success",
        query_length: 8,
        top_k_requested: 5,
        result_count: 1,
        truncated: false,
        results: [
          {
            chunk_id: "chk-clean",
            document_id: "doc-clean",
            source_id: "src-kb",
            title: "Complete Non-Truncated Chunk",
            domain: "detection_guidance",
            chunk_index: 0,
            total_chunks: 1,
            score: 0.85,
            text: "Clean evidence.",
            mitre_tactics: [],
            mitre_techniques: [],
            ioc_refs: [],
            tags: [],
            is_expired: false,
            revoked: false,
            is_untrusted_data: false,
            is_operational_eligible: true,
          },
        ],
      })
      .mockResolvedValueOnce({
        status: "success",
        query_length: 8,
        top_k_requested: 5,
        result_count: 1,
        retrieval_truncated: true,
        results: [
          {
            chunk_id: "chk-ret-trunc",
            document_id: "doc-ret-trunc",
            source_id: "src-kb",
            title: "Retrieval Truncated Chunk",
            domain: "detection_guidance",
            chunk_index: 0,
            total_chunks: 1,
            score: 0.82,
            text: "Top-k truncated evidence.",
            mitre_tactics: [],
            mitre_techniques: [],
            ioc_refs: [],
            tags: [],
            is_expired: false,
            revoked: false,
            is_untrusted_data: false,
            is_operational_eligible: true,
          },
        ],
      })

    render(<RagContextPanel />)

    await user.type(screen.getByLabelText(/Retrieval Query/i), "legacy test")
    await user.click(screen.getByRole("button", { name: /Retrieve Grounded Context/i }))
    expect(await screen.findByText("Complete Non-Truncated Chunk")).toBeInTheDocument()
    expect(screen.queryByRole("alert", { name: /Context truncation warning/i })).not.toBeInTheDocument()
    expect(screen.queryByRole("region", { name: /RAG context budget metadata/i })).not.toBeInTheDocument()

    await user.click(screen.getByRole("button", { name: /Retrieve Grounded Context/i }))
    expect(await screen.findByRole("alert", { name: /Context truncation warning/i })).toBeInTheDocument()
  })

  it("fails closed on malformed context_budget or fabricated context_consumption_verified=true", async () => {
    const user = userEvent.setup()
    setAuthAccessToken("tok-93-bad", 300)

    expect(
      normalizeRagContextBudgetMetadata({
        eligible_chunk_count: 2,
        retained_chunk_count: 2,
        context_consumption_verified: true,
      })
    ).toEqual({ ok: false })

    expect(
      normalizeRagContextBudgetMetadata({
        dropped_chunk_count: -1,
      })
    ).toEqual({ ok: false })

    expect(
      normalizeRagRetrievalResult({
        status: "success",
        results: [],
        context_budget: {
          api_key: "sk-leaked",
        },
      })
    ).toBeNull()

    jest.spyOn(ApiClient, "request").mockResolvedValueOnce({
      status: "success",
      results: [],
      context_budget: {
        eligible_chunk_count: 3,
        context_consumption_verified: true,
      },
    })

    render(<RagContextPanel />)

    await user.type(screen.getByLabelText(/Retrieval Query/i), "malformed budget")
    await user.click(screen.getByRole("button", { name: /Retrieve Grounded Context/i }))
    expect(await screen.findByText("Malformed Knowledge Retrieval Response")).toBeInTheDocument()
  })
})
