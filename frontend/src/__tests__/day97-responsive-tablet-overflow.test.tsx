import React from "react"
import { render, screen, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { TopNav } from "@/components/layout/top-nav"
import { AiFoundationDashboard } from "@/features/ai-foundation"
import { AuthProvider } from "@/features/auth"
import { ApiClient, clearAuthAccessToken, setAuthAccessToken } from "@/lib/api"
import type { AuthUser } from "@/types"

let mockSearchParams = new URLSearchParams()

jest.mock("next/navigation", () => ({
  usePathname: () => "/ai-foundation",
  useRouter: () => ({ replace: jest.fn(), push: jest.fn() }),
  useSearchParams: () => mockSearchParams,
}))

const ALPHA_USER: AuthUser = {
  user_id: "usr-stg-alpha",
  username: "analyst_alpha",
  email: "analyst_alpha@autosoc.local",
  role: "analyst",
  tenant_id: "tenant-alpha-long-org-boundary-check",
  is_active: true,
}

describe("Day 97 — RESP-STG-768 Tablet 768px Responsive Wrapping & Containment", () => {
  beforeEach(() => {
    clearAuthAccessToken()
    jest.restoreAllMocks()
    mockSearchParams = new URLSearchParams()
  })

  afterEach(() => {
    clearAuthAccessToken()
    jest.restoreAllMocks()
  })

  it("applies min-w-0 and wrapping guards on TopNav md:block search and long tenant badge without clipping", () => {
    const { container } = render(
      <AuthProvider initialUser={ALPHA_USER} initialStatus="authenticated" skipInitialCheck>
        <TopNav onOpenMobileMenu={() => {}} />
      </AuthProvider>
    )

    const searchForm = container.querySelector('form[action="/events"]')
    expect(searchForm).not.toBeNull()
    expect(searchForm?.className).toContain("min-w-0")
    expect(searchForm?.className).toContain("md:block")

    const tenantBadge = screen.getByText(/tenant:\s*tenant-alpha-long-org-boundary-check/i)
    expect(tenantBadge.className).toContain("whitespace-normal")
    expect(tenantBadge.className).toContain("break-words")
    expect(tenantBadge.className).not.toContain("sm:whitespace-nowrap")
    expect(screen.getByRole("button", { name: /open navigation menu/i })).toBeInTheDocument()
  })

  it("enforces min-w-0, break-all, and overflow-wrap:anywhere across handoff banner, context telemetry, RAG card, and structured output card", async () => {
    const user = userEvent.setup()
    setAuthAccessToken("tok-day97-resp", 600)
    mockSearchParams = new URLSearchParams({
      alertId: "alrt-stg-01-extended-identifier-for-768px-wrapping-check",
      mitre_technique: "T1110.001",
      ioc_ref: "a".repeat(64),
      returnTo: "/alerts?alertId=alrt-stg-01",
    })

    jest.spyOn(ApiClient, "request").mockImplementation(async (endpoint) => {
      if (endpoint.includes("/llm/status")) {
        return {
          enabled: true,
          configured: true,
          provider: "ollama",
          model: "llama3.2:1b",
          base_url: "http://127.0.0.1:11434",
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
            max_output_tokens: 512,
            rag_default_max_context_chunks: 5,
            rag_default_max_context_chars: 8000,
            timeout_seconds: 60,
            metadata_available: true,
            inference_verified: false,
            estimated_consumption_tokens: 243,
            measured_consumption_tokens: 237,
            consumption_measurement_source: "provider_reported_usage",
            context_consumption_verified: false,
          },
          checked_at: "2026-12-21T14:07:11Z",
        }
      }
      if (endpoint.includes("/knowledge/retrieve")) {
        return {
          status: "success",
          collection_name: "autosoc_stg_p4_563ac7e1",
          query_length: 12,
          top_k_requested: 5,
          result_count: 1,
          context_truncated: true,
          context_budget: {
            eligible_chunk_count: 3,
            retained_chunk_count: 1,
            truncated_chunk_count: 1,
            dropped_chunk_count: 2,
            rendered_context_chars: 946,
            rendered_context_bytes: 946,
            wrapper_expansion_ratio: 6.349,
            estimated_rag_tokens: 338,
            actual_tokenizer_count: null,
            tokenizer_count_source: "estimated_char_heuristic",
            context_consumption_verified: false,
            configured_context_window_tokens: 2048,
            context_truncated: true,
          },
          results: [
            {
              chunk_id: "chk-stg-alpha-01-very-long-chunk-id-1234567890",
              document_id: "doc-stg-alpha-ssh-playbook-001",
              source_id: "mitre-stix-enterprise-v16",
              title: "T1110.001 SSH Brute Force Playbook",
              domain: "threat_playbook",
              source_version: "16.1",
              tenant_id: "tenant-alpha",
              chunk_index: 0,
              total_chunks: 1,
              score: 0.912,
              text: "Correlate repeated sshd failures with PAM logs.",
              mitre_tactics: ["TA0006"],
              mitre_techniques: ["T1110.001"],
              ioc_refs: ["b".repeat(64)],
              tags: [],
              is_expired: false,
              revoked: false,
              is_untrusted_data: false,
              is_operational_eligible: true,
            },
          ],
        }
      }
      return {
        ok: true,
        status: "valid",
        semantically_verified: false,
        action_authorization_granted: false,
        context_truncated: true,
        provider: "ollama",
        model: "llama3.2:1b",
        validated_output: {
          schema_version: "1.0.0",
          claim_origin: "llm_advisory",
          assessment: "suspicious_activity",
          insufficient_evidence: false,
          summary: "Advisory summary referencing long evidence ref.",
          evidence_refs: [
            "rag:mitre-stix-enterprise-v16:doc-stg-alpha-ssh-playbook-001:chk-stg-alpha-01-very-long-chunk-id-1234567890",
          ],
          confidence: 0.72,
          mitre_references: [],
          uncertainty_reason: null,
          recommended_next_step: "Inspect logs manually.",
        },
      }
    })

    const { container } = render(
      <AuthProvider initialUser={ALPHA_USER} initialStatus="authenticated" skipInitialCheck>
        <AiFoundationDashboard />
      </AuthProvider>
    )

    const banner = await screen.findByRole("region", {
      name: /Read-only alert or incident context handoff/i,
    })
    const alertBadge = within(banner).getByText(/alert:\s*alrt-stg-01-extended/i)
    expect(alertBadge.className).toContain("break-all")

    // Telemetry measured consumption dd wraps cleanly
    const measuredCell = await screen.findByText(/237 tokens \(provider_reported_usage\)/i)
    expect(measuredCell.className).toContain("break-words")
    expect(measuredCell.className).toContain("[overflow-wrap:anywhere]")

    // RAG fieldset and card have min-w-0
    const ragFieldset = container.querySelector("fieldset")
    expect(ragFieldset?.className).toContain("min-w-0")
    const ragCard = container.querySelector('[aria-label="Read-only RAG retrieval context"]')
    expect(ragCard?.className).toContain("min-w-0")

    // Trigger RAG retrieval and Structured generation to inspect populated elements
    await user.click(screen.getByRole("button", { name: /Retrieve Grounded Context/i }))
    await screen.findByText(/Context Truncated — Partial Evidence Only/i)
    const iocBadge = screen.getByText(new RegExp(`ioc: ${"b".repeat(64)}`))
    expect(iocBadge.className).toContain("break-all")

    await user.type(
      screen.getByLabelText(/Structured Analysis Prompt/i),
      "Summarize T1110.001."
    )
    await user.click(screen.getByRole("button", { name: /Validate Structured Request/i }))
    await screen.findByText(/Action Authorization: Denied \(Advisory Only\)/i)

    const jsonPre = container.querySelector("details pre")
    expect(jsonPre).not.toBeNull()
    expect(jsonPre?.className).toContain("max-w-full")
    expect(jsonPre?.className).toContain("[overflow-wrap:anywhere]")
  })
})
