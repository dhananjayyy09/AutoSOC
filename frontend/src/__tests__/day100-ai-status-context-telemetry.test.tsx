import React from "react"
import { render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { AiFoundationDashboard, LlmFoundationStatusPanel } from "@/features/ai-foundation"
import { AuthProvider, useAuth } from "@/features/auth"
import {
  ApiClient,
  AUTH_LOGIN_ENDPOINT,
  AUTH_LOGOUT_ENDPOINT,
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
  user_id: "usr-d100-alpha",
  username: "analyst_alpha",
  email: "analyst_alpha@autosoc.local",
  role: "analyst",
  tenant_id: "tenant-alpha",
  is_active: true,
}

const BETA_USER: AuthUser = {
  user_id: "usr-d100-beta",
  username: "analyst_beta",
  email: "analyst_beta@autosoc.local",
  role: "analyst",
  tenant_id: "tenant-beta",
  is_active: true,
}

function makeJsonResponse(status: number, body: unknown) {
  return {
    ok: status >= 200 && status < 300,
    status,
    statusText: status === 200 ? "OK" : "Error",
    headers: {
      get: (name: string) =>
        name.toLowerCase() === "content-type" ? "application/json" : null,
    },
    json: async () => body,
    text: async () => JSON.stringify(body),
  }
}

describe("Day 100 — AI Status, Context Telemetry & RAG Retrieval Status (MOCKED / FIXTURE)", () => {
  const originalFetch = global.fetch

  beforeEach(() => {
    clearAuthAccessToken()
    setAuthAccessToken("tok-day100-alpha", 600)
    jest.restoreAllMocks()
  })

  afterEach(() => {
    clearAuthAccessToken()
    jest.restoreAllMocks()
    global.fetch = originalFetch
  })

  it("never infers verified inference from status=ready alone and separates estimated vs provider-reported usage", async () => {
    jest.spyOn(ApiClient, "request").mockResolvedValue({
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
        measured_consumption_tokens: 237,
        consumption_measurement_source: "provider_reported_usage",
        context_consumption_verified: false,
      },
    })

    render(
      <AuthProvider initialUser={ALPHA_USER} initialStatus="authenticated" skipInitialCheck>
        <LlmFoundationStatusPanel ragRetrievalStatus={null} />
      </AuthProvider>
    )

    const statusRegion = await screen.findByRole("status", {
      name: /LLM provider operational state: Metadata Available/i,
    })
    expect(within(statusRegion).getByText("Inference Unverified")).toBeInTheDocument()
    expect(within(statusRegion).queryByText("Live Inference Verified")).not.toBeInTheDocument()
    expect(within(statusRegion).getByText("Consumption: Not Verified")).toBeInTheDocument()
    expect(within(statusRegion).getByText("~243 tokens (Estimate)")).toBeInTheDocument()
    expect(
      within(statusRegion).getByText("237 tokens (provider_reported_usage)")
    ).toBeInTheDocument()
    expect(within(statusRegion).getByText("Provider-Reported Usage (Measured)")).toBeInTheDocument()
    expect(within(statusRegion).getByText("Not queried in session")).toBeInTheDocument()
  })

  it("handles absent/null context telemetry and absent RAG context_budget honestly without fabricating truncation or metrics", async () => {
    const user = userEvent.setup()

    jest.spyOn(ApiClient, "request").mockImplementation(async (endpoint) => {
      if (endpoint.includes("/llm/status")) {
        return {
          enabled: true,
          configured: true,
          provider: "ollama",
          model: "llama3.2:1b",
          status: "ready",
          // Legacy/minimal payload omitting inference_verified and context_telemetry
        }
      }
      if (endpoint.includes("/knowledge/retrieve")) {
        return {
          status: "success",
          collection_name: "autosoc_knowledge_v1",
          query_length: 12,
          top_k_requested: 5,
          result_count: 1,
          // context_budget and context_truncated intentionally omitted
          results: [
            {
              chunk_id: "chk-no-budget-1",
              document_id: "doc-1",
              source_id: "mitre-stix",
              title: "T1110.001 Playbook",
              domain: "mitre_attack",
              tenant_id: "tenant-alpha",
              chunk_index: 0,
              total_chunks: 1,
              score: 0.88,
              text: "Correlate sshd logs before escalation.",
              mitre_tactics: ["TA0006"],
              mitre_techniques: ["T1110.001"],
              ioc_refs: [],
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
        action_authorization_granted: false,
        provider: "ollama",
        model: "llama3.2:1b",
        usage: { prompt_tokens: 236, completion_tokens: 55, total_tokens: 291 },
        validated_output: {
          schema_version: "1.0.0",
          claim_origin: "llm_advisory",
          assessment: "suspicious_activity",
          insufficient_evidence: false,
          summary: "Correlated SSH brute-force context.",
          evidence_refs: [],
          confidence: 0.7,
          mitre_references: [],
          uncertainty_reason: null,
          recommended_next_step: "Inspect auth logs manually.",
        },
      }
    })

    render(
      <AuthProvider initialUser={ALPHA_USER} initialStatus="authenticated" skipInitialCheck>
        <AiFoundationDashboard />
      </AuthProvider>
    )

    // Even bare status="ready" without inference_verified shows Inference Unverified
    expect(await screen.findByText("Inference Unverified")).toBeInTheDocument()
    expect(
      screen.getByText(/Detailed context window telemetry: Not reported by backend/i)
    ).toBeInTheDocument()
    expect(screen.getByText("Not queried in session")).toBeInTheDocument()

    // Execute RAG retrieval without context_budget -> updates session status, no false truncation banner
    await user.type(screen.getByLabelText(/Retrieval Query/i), "T1110 sshd triage")
    await user.click(screen.getByRole("button", { name: /Retrieve Grounded Context/i }))

    expect(await screen.findByText("success (1 chunk)")).toBeInTheDocument()
    expect(
      screen.getByText(/Context budget metadata: Not supplied by backend/i)
    ).toBeInTheDocument()
    expect(
      screen.queryByRole("alert", { name: /Context truncation warning/i })
    ).not.toBeInTheDocument()

    // Execute structured generation -> shows provider-reported usage with Context Consumption: Not Verified
    await user.type(screen.getByLabelText(/Structured Analysis Prompt/i), "Summarize T1110.001.")
    await user.click(screen.getByRole("button", { name: /Validate Structured Request/i }))

    expect(
      await screen.findByText(
        /provider-reported usage:\s*prompt 236 \/ completion 55 \/ total 291 tokens \(Context Consumption: Not Verified\)/i
      )
    ).toBeInTheDocument()
  })

  it("clears previous tenant RAG retrieval status and evidence immediately when switching tenants", async () => {
    const user = userEvent.setup()

    global.fetch = jest.fn(async (input: RequestInfo | URL) => {
      const url = String(input)
      if (url.endsWith(AUTH_LOGOUT_ENDPOINT)) {
        return makeJsonResponse(200, { status: "logged_out" })
      }
      if (url.endsWith(AUTH_LOGIN_ENDPOINT)) {
        return makeJsonResponse(200, {
          access_token: "tok-day100-beta",
          token_type: "bearer",
          expires_in: 600,
          user: BETA_USER,
        })
      }
      if (url.includes("/llm/status")) {
        return makeJsonResponse(200, {
          enabled: true,
          configured: true,
          provider: "ollama",
          model: "llama3.2:1b",
          status: "unavailable",
          provider_available: false,
          inference_verified: false,
        })
      }
      if (url.includes("/knowledge/retrieve")) {
        return makeJsonResponse(200, {
          status: "success",
          collection_name: "autosoc_knowledge_v1",
          query_length: 10,
          top_k_requested: 5,
          result_count: 1,
          context_truncated: true,
          results: [
            {
              chunk_id: "chk-alpha-secret-99",
              document_id: "doc-alpha-99",
              source_id: "alpha-kb",
              title: "Alpha Tenant Playbook",
              domain: "threat_playbook",
              tenant_id: "tenant-alpha",
              chunk_index: 0,
              total_chunks: 1,
              score: 0.91,
              text: "ALPHA_ONLY_EVIDENCE_TEXT",
              mitre_tactics: ["TA0006"],
              mitre_techniques: ["T1110.001"],
              ioc_refs: [],
              tags: [],
              is_expired: false,
              revoked: false,
              is_untrusted_data: false,
              is_operational_eligible: true,
            },
          ],
        })
      }
      return makeJsonResponse(404, { detail: "Not Found" })
    }) as unknown as typeof fetch

    function TenantSwitchDashboard() {
      const { logout, login, user: activeUser } = useAuth()
      return (
        <div>
          <span data-testid="tenant-indicator">{activeUser?.tenant_id ?? "none"}</span>
          <button type="button" onClick={() => void logout()}>
            Sign Out
          </button>
          <button
            type="button"
            onClick={() => void login({ username: "analyst_beta", password: "ValidPassword1!" })}
          >
            Sign In Beta
          </button>
          <AiFoundationDashboard />
        </div>
      )
    }

    render(
      <AuthProvider initialUser={ALPHA_USER} initialStatus="authenticated" skipInitialCheck>
        <TenantSwitchDashboard />
      </AuthProvider>
    )

    await screen.findByText("Not queried in session")
    await user.type(screen.getByLabelText(/Retrieval Query/i), "alpha sshd query")
    await user.click(screen.getByRole("button", { name: /Retrieve Grounded Context/i }))

    expect(await screen.findByText("success (1 chunk · truncated)")).toBeInTheDocument()
    expect(screen.getByText(/ALPHA_ONLY_EVIDENCE_TEXT/i)).toBeInTheDocument()

    // Sign out Alpha and sign in Beta
    await user.click(screen.getByRole("button", { name: "Sign Out" }))
    await waitFor(() => {
      expect(screen.getByTestId("tenant-indicator")).toHaveTextContent("none")
    })
    await user.click(screen.getByRole("button", { name: "Sign In Beta" }))
    await waitFor(() => {
      expect(screen.getByTestId("tenant-indicator")).toHaveTextContent("tenant-beta")
    })

    // Previous tenant RAG status and evidence MUST NOT remain
    expect(await screen.findByText("Not queried in session")).toBeInTheDocument()
    expect(screen.queryByText(/success \(1 chunk/i)).not.toBeInTheDocument()
    expect(screen.queryByText(/ALPHA_ONLY_EVIDENCE_TEXT/i)).not.toBeInTheDocument()
  })
})
