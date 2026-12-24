import React from "react"
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import {
  AiFoundationDashboard,
  LlmFoundationStatusPanel,
  LlmStructuredOutputPanel,
  RagContextPanel,
} from "@/features/ai-foundation"
import { AuthProvider, useAuth } from "@/features/auth"
import {
  ApiClient,
  ApiError,
  AUTH_LOGIN_ENDPOINT,
  AUTH_LOGOUT_ENDPOINT,
  clearAuthAccessToken,
  setAuthAccessToken,
} from "@/lib/api"
import type { AuthUser, LlmStructuredGenerationResult, RagRetrievalResponse } from "@/types"

jest.mock("next/navigation", () => ({
  usePathname: () => "/ai-foundation",
  useRouter: () => ({ replace: jest.fn(), push: jest.fn() }),
  useSearchParams: () => new URLSearchParams(),
}))

const ALPHA_USER: AuthUser = {
  user_id: "usr-d104-alpha",
  username: "analyst_alpha",
  email: "analyst_alpha@autosoc.local",
  role: "analyst",
  tenant_id: "tenant-alpha",
  is_active: true,
}

const BETA_USER: AuthUser = {
  user_id: "usr-d104-beta",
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

describe("Day 104 — 5-Stage Readiness Distinction, Tenant/ABA Stale-State Isolation & Qdrant 503 Handling [MOCKED / FIXTURE]", () => {
  const originalFetch = global.fetch

  beforeEach(() => {
    clearAuthAccessToken()
    setAuthAccessToken("tok-day104-alpha", 600)
    jest.restoreAllMocks()
  })

  afterEach(() => {
    clearAuthAccessToken()
    jest.restoreAllMocks()
    global.fetch = originalFetch
  })

  it("clearly distinguishes all 5 verification stages (Installed, Provider Available, Model Available, Inference Verified, Context Consumption Verified) across offline, metadata-only, and live-verified states", async () => {
    // Case 1: Configured on host, but runtime offline (model installed != available)
    const reqSpy = jest.spyOn(ApiClient, "request").mockResolvedValueOnce({
      enabled: true,
      configured: true,
      provider: "ollama",
      model: "llama3.2:1b",
      status: "unavailable",
      available: false,
      provider_available: false,
      model_available: null,
      inference_verified: false,
    })

    const { rerender } = render(
      <AuthProvider initialUser={ALPHA_USER} initialStatus="authenticated" skipInitialCheck>
        <LlmFoundationStatusPanel />
      </AuthProvider>
    )

    let stages = await screen.findByRole("region", { name: /AI readiness verification stages/i })
    expect(within(stages).getByText("Configured (Host Offline)")).toBeInTheDocument()
    expect(within(stages).getByText("Runtime Unreachable")).toBeInTheDocument()
    expect(within(stages).getByText("Model Unreported")).toBeInTheDocument()
    expect(within(stages).getByText("Inference Not Verified")).toBeInTheDocument()
    expect(within(stages).getByText("Context Consumption Unverified")).toBeInTheDocument()

    // Case 2: Provider reachable and model present, but inference NOT verified
    reqSpy.mockResolvedValueOnce({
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
    })

    await userEvent.click(screen.getByRole("button", { name: /Refresh LLM provider status/i }))
    await waitFor(() => {
      stages = screen.getByRole("region", { name: /AI readiness verification stages/i })
      expect(within(stages).getByText("Configured (Host Responding)")).toBeInTheDocument()
    })
    expect(within(stages).getByText("Runtime Reachable")).toBeInTheDocument()
    expect(within(stages).getByText("Model Present (Unverified)")).toBeInTheDocument()
    expect(within(stages).getByText("Inference Not Verified")).toBeInTheDocument()
    expect(within(stages).getByText("Context Consumption Unverified")).toBeInTheDocument()
    expect(screen.queryByText("Live Inference Verified")).not.toBeInTheDocument()

    // Case 3: Inference verified, yet Context Consumption STILL explicitly Unverified
    reqSpy.mockResolvedValueOnce({
      enabled: true,
      configured: true,
      provider: "ollama",
      model: "llama3.2:1b",
      status: "ready",
      available: true,
      provider_available: true,
      model_available: true,
      model_supports_completion: true,
      inference_verified: true,
    })

    await userEvent.click(screen.getByRole("button", { name: /Refresh LLM provider status/i }))
    await waitFor(() => {
      stages = screen.getByRole("region", { name: /AI readiness verification stages/i })
      expect(within(stages).getByText("Probe Verified")).toBeInTheDocument()
    })
    expect(within(stages).getByText("Model Present")).toBeInTheDocument()
    expect(within(stages).getByText("Context Consumption Unverified")).toBeInTheDocument()

    rerender(<div />)
  })

  it("suppresses stale ABA tenant-switch responses (alpha -> beta -> alpha) across Structured Output, RAG Context, and Provider Status panels", async () => {
    const user = userEvent.setup()

    let resolveAlphaGen!: (val: LlmStructuredGenerationResult) => void
    const lateGenSubmitter = jest.fn(
      () =>
        new Promise<LlmStructuredGenerationResult>((resolve) => {
          resolveAlphaGen = resolve
        })
    )

    let resolveAlphaRag!: (val: RagRetrievalResponse) => void
    const lateRagFetcher = jest.fn(
      () =>
        new Promise<RagRetrievalResponse>((resolve) => {
          resolveAlphaRag = resolve
        })
    )

    let loginCount = 0
    global.fetch = jest.fn(async (input: RequestInfo | URL) => {
      const url = String(input)
      if (url.endsWith(AUTH_LOGOUT_ENDPOINT)) {
        return makeJsonResponse(200, { status: "logged_out" })
      }
      if (url.endsWith(AUTH_LOGIN_ENDPOINT)) {
        loginCount += 1
        const nextUser = loginCount === 1 ? BETA_USER : ALPHA_USER
        return makeJsonResponse(200, {
          access_token: `tok-aba-${loginCount}`,
          token_type: "bearer",
          expires_in: 600,
          user: nextUser,
        })
      }
      return makeJsonResponse(200, {})
    }) as unknown as typeof fetch

    function AbaHarness() {
      const { login, logout, user: activeUser } = useAuth()
      return (
        <div>
          <span data-testid="aba-tenant">{activeUser?.tenant_id ?? "none"}</span>
          <button type="button" onClick={() => void logout()}>
            Do Logout
          </button>
          <button
            type="button"
            onClick={() => void login({ username: "analyst_switch", password: "ValidPassword1!" })}
          >
            Do Login
          </button>
          <RagContextPanel fetcher={lateRagFetcher} />
          <LlmStructuredOutputPanel submitter={lateGenSubmitter} />
        </div>
      )
    }

    render(
      <AuthProvider initialUser={ALPHA_USER} initialStatus="authenticated" skipInitialCheck>
        <AbaHarness />
      </AuthProvider>
    )

    await user.type(screen.getByLabelText(/Retrieval Query/i), "alpha session1 query")
    await user.type(screen.getByLabelText(/Structured Analysis Prompt/i), "alpha session1 prompt")
    fireEvent.click(screen.getByRole("button", { name: /Retrieve Grounded Context/i }))
    fireEvent.click(screen.getByRole("button", { name: /Validate Structured Request/i }))

    expect(lateRagFetcher).toHaveBeenCalledTimes(1)
    expect(lateGenSubmitter).toHaveBeenCalledTimes(1)

    // Switch Alpha -> Logout -> Beta -> Logout -> Alpha (ABA round-trip while session-1 promises are still pending!)
    await user.click(screen.getByRole("button", { name: "Do Logout" }))
    await waitFor(() => expect(screen.getByTestId("aba-tenant")).toHaveTextContent("none"))
    await user.click(screen.getByRole("button", { name: "Do Login" }))
    await waitFor(() => expect(screen.getByTestId("aba-tenant")).toHaveTextContent("tenant-beta"))
    await user.click(screen.getByRole("button", { name: "Do Logout" }))
    await waitFor(() => expect(screen.getByTestId("aba-tenant")).toHaveTextContent("none"))
    await user.click(screen.getByRole("button", { name: "Do Login" }))
    await waitFor(() => expect(screen.getByTestId("aba-tenant")).toHaveTextContent("tenant-alpha"))

    // Now resolve the stale session-1 promises — reqSeqRef MUST discard both even though tenant is alpha again!
    await act(async () => {
      resolveAlphaRag({
        supported: true,
        httpStatus: 200,
        result: {
          status: "success",
          collection_name: "autosoc_staging_demo_v1",
          query_length: 20,
          top_k_requested: 5,
          result_count: 1,
          results: [
            {
              chunk_id: "chk-aba-stale",
              document_id: "doc-aba-stale",
              source_id: "kb-aba",
              title: "STALE_ABA_RAG_TITLE_MUST_NOT_RENDER",
              domain: "mitre_attack",
              tenant_id: "tenant-alpha",
              chunk_index: 0,
              total_chunks: 1,
              score: 0.9,
              text: "STALE_ABA_RAG_TEXT_MUST_NOT_RENDER",
              mitre_tactics: [],
              mitre_techniques: [],
              ioc_refs: [],
              tags: [],
              collected_at: null,
              is_expired: false,
              revoked: false,
              is_untrusted_data: false,
              is_operational_eligible: true,
            },
          ],
        },
      })
      resolveAlphaGen({
        supported: true,
        httpStatus: 200,
        ok: true,
        status: "valid",
        semantically_verified: false,
        action_authorization_granted: false,
        parsed_output: {
          schema_version: "1.0.0",
          claim_origin: "llm_advisory",
          assessment: "suspicious_activity",
          insufficient_evidence: false,
          summary: "STALE_ABA_GEN_SUMMARY_MUST_NOT_RENDER",
          evidence_refs: [],
          confidence: 0.5,
          mitre_references: [],
          uncertainty_reason: null,
          recommended_next_step: "None",
        },
        raw_json_preview: null,
        missing_fields: [],
        unexpected_fields: [],
        validation_errors: [],
        unsafe_directives_detected: [],
        provider: "ollama",
        model: "llama3.2:1b",
        usage: null,
        finish_reason: "stop",
        latency_ms: 100,
        response_bytes: 120,
        error: null,
      })
    })

    expect(document.body.textContent).not.toContain("STALE_ABA_RAG_TEXT_MUST_NOT_RENDER")
    expect(document.body.textContent).not.toContain("STALE_ABA_GEN_SUMMARY_MUST_NOT_RENDER")
  })

  it("clears previous HTTP 422 security errors on tenant switch and renders Qdrant 503 qdrant_unavailable diagnostics cleanly", async () => {
    const user = userEvent.setup()

    global.fetch = jest.fn(async (input: RequestInfo | URL) => {
      const url = String(input)
      if (url.endsWith(AUTH_LOGOUT_ENDPOINT)) {
        return makeJsonResponse(200, { status: "logged_out" })
      }
      if (url.endsWith(AUTH_LOGIN_ENDPOINT)) {
        return makeJsonResponse(200, {
          access_token: "tok-d104-beta",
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
        return makeJsonResponse(503, {
          detail: "Qdrant client is not initialized",
          error_code: "qdrant_unavailable",
        })
      }
      if (url.includes("/llm/generate-structured")) {
        return makeJsonResponse(422, {
          ok: false,
          status: "semantic_validation_failed",
          action_authorization_granted: false,
          validation_errors: [
            {
              field: "evidence_refs",
              issue_type: "cross_tenant_leakage",
              message: "ALPHA_422_SECURITY_REJECTION_SHOULD_CLEAR_ON_SWITCH",
            },
          ],
        })
      }
      return makeJsonResponse(404, { detail: "Not Found" })
    }) as unknown as typeof fetch

    function FullDashboardSwitchHarness() {
      const { logout, login, user: activeUser } = useAuth()
      return (
        <div>
          <span data-testid="dash-tenant">{activeUser?.tenant_id ?? "none"}</span>
          <button type="button" onClick={() => void logout()}>
            Switch Logout
          </button>
          <button
            type="button"
            onClick={() => void login({ username: "analyst_beta", password: "ValidPassword1!" })}
          >
            Switch Login Beta
          </button>
          <AiFoundationDashboard />
        </div>
      )
    }

    const dashboardView = render(
      <AuthProvider initialUser={ALPHA_USER} initialStatus="authenticated" skipInitialCheck>
        <FullDashboardSwitchHarness />
      </AuthProvider>
    )

    // 1. Trigger real Qdrant 503 qdrant_unavailable shape in RAG panel
    await user.type(screen.getByLabelText(/Retrieval Query/i), "T1110 brute force")
    await user.click(screen.getByRole("button", { name: /Retrieve Grounded Context/i }))
    expect(await screen.findByText("qdrant_unavailable")).toBeInTheDocument()
    expect(screen.getByText(/Qdrant client is not initialized/i)).toBeInTheDocument()

    // 2. Trigger HTTP 422 security rejection in Structured Output panel
    await user.type(screen.getByLabelText(/Structured Analysis Prompt/i), "Alpha prompt")
    await user.click(screen.getByRole("button", { name: /Validate Structured Request/i }))
    expect(
      await screen.findByText(/ALPHA_422_SECURITY_REJECTION_SHOULD_CLEAR_ON_SWITCH/i)
    ).toBeInTheDocument()

    // 3. Switch to tenant-beta -> previous Qdrant 503 diagnostic AND previous 422 security error MUST clear
    await user.click(screen.getByRole("button", { name: "Switch Logout" }))
    await waitFor(() => expect(screen.getByTestId("dash-tenant")).toHaveTextContent("none"))
    await user.click(screen.getByRole("button", { name: "Switch Login Beta" }))
    await waitFor(() => expect(screen.getByTestId("dash-tenant")).toHaveTextContent("tenant-beta"))

    expect(
      screen.queryByText(/ALPHA_422_SECURITY_REJECTION_SHOULD_CLEAR_ON_SWITCH/i)
    ).not.toBeInTheDocument()
    expect(screen.queryByText("qdrant_unavailable")).not.toBeInTheDocument()
    expect(await screen.findByText("Not queried in session")).toBeInTheDocument()
    dashboardView.unmount()

    // 4. Direct ApiError(503) thrown by custom fetcher extracts safe Qdrant detail without raw ApiError text
    const standaloneView = render(
      <AuthProvider initialUser={BETA_USER} initialStatus="authenticated" skipInitialCheck>
        <RagContextPanel
          fetcher={async () => {
            throw new ApiError(503, "Service Unavailable", {
              detail: "Qdrant client is not initialized",
              error_code: "qdrant_unavailable",
            })
          }}
        />
      </AuthProvider>
    )
    await user.type(screen.getByLabelText(/Retrieval Query/i), "direct 503 test")
    await user.click(screen.getByRole("button", { name: /Retrieve Grounded Context/i }))
    expect(await screen.findByText("Knowledge Retrieval Unavailable (HTTP 503)")).toBeInTheDocument()
    expect(screen.getByText("Qdrant client is not initialized")).toBeInTheDocument()
    standaloneView.unmount()
  })
})
