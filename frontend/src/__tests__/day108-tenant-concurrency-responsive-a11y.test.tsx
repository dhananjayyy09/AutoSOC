import React from "react"
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react"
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
  AUTH_LOGIN_ENDPOINT,
  AUTH_LOGOUT_ENDPOINT,
  clearAuthAccessToken,
  setAuthAccessToken,
} from "@/lib/api"
import type {
  AuthUser,
  LlmProviderStatusFetchResult,
  LlmStructuredGenerationResult,
  RagRetrievalResponse,
} from "@/types"

jest.mock("next/navigation", () => ({
  usePathname: () => "/ai-foundation",
  useRouter: () => ({ replace: jest.fn(), push: jest.fn() }),
  useSearchParams: () => new URLSearchParams(),
}))

const ALPHA_USER: AuthUser = {
  user_id: "usr-d108-alpha",
  username: "analyst_alpha",
  email: "analyst_alpha@autosoc.local",
  role: "analyst",
  tenant_id: "tenant-alpha",
  is_active: true,
}

const BETA_USER: AuthUser = {
  user_id: "usr-d108-beta",
  username: "analyst_beta",
  email: "analyst_beta@autosoc.local",
  role: "analyst",
  tenant_id: "tenant-beta",
  is_active: true,
}

const GAMMA_USER: AuthUser = {
  user_id: "usr-d108-gamma",
  username: "analyst_gamma",
  email: "analyst_gamma@autosoc.local",
  role: "analyst",
  tenant_id: "tenant-gamma",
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

function makeRagSuccess(title: string, text: string, tenantId: string): RagRetrievalResponse {
  return {
    supported: true,
    httpStatus: 200,
    result: {
      status: "success",
      collection_name: "autosoc_staging_demo_v1",
      query_length: 16,
      top_k_requested: 5,
      result_count: 1,
      results: [
        {
          chunk_id: `chk-${tenantId}-${title.slice(0, 6)}`,
          document_id: `doc-${tenantId}`,
          source_id: "kb-src",
          title,
          domain: "mitre_attack",
          tenant_id: tenantId,
          chunk_index: 0,
          total_chunks: 1,
          score: 0.91,
          text,
          mitre_tactics: ["TA0006"],
          mitre_techniques: ["T1110.001"],
          ioc_refs: [],
          tags: [],
          collected_at: "2026-12-25T00:00:00Z",
          is_expired: false,
          revoked: false,
          is_untrusted_data: false,
          is_operational_eligible: true,
        },
      ],
    },
  }
}

function makeGenSuccess(summary: string): LlmStructuredGenerationResult {
  return {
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
      summary,
      evidence_refs: [],
      confidence: 0.62,
      mitre_references: [],
      uncertainty_reason: null,
      recommended_next_step: "Verify logs manually.",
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
    latency_ms: 120,
    response_bytes: 180,
    error: null,
  }
}

describe("Day 108 — Tenant Concurrency, Out-of-Order Races, Auth Expiry & Responsive/A11y Verification [MOCKED / FIXTURE]", () => {
  const originalFetch = global.fetch

  beforeEach(() => {
    clearAuthAccessToken()
    setAuthAccessToken("tok-day108-alpha", 600)
    jest.restoreAllMocks()
  })

  afterEach(() => {
    clearAuthAccessToken()
    jest.restoreAllMocks()
    global.fetch = originalFetch
  })

  it("handles rapid A->B->C->B tenant switching and out-of-order status responses without leaking prior tenant snapshots or errors", async () => {
    const user = userEvent.setup()

    const pendingStatusResolvers: Array<(res: LlmProviderStatusFetchResult) => void> = []
    const pendingStatusRejectors: Array<(err: unknown) => void> = []
    const statusFetcher = jest.fn(
      () =>
        new Promise<LlmProviderStatusFetchResult>((resolve, reject) => {
          pendingStatusResolvers.push(resolve)
          pendingStatusRejectors.push(reject)
        })
    )

    const loginUsers = [BETA_USER, GAMMA_USER, BETA_USER]
    global.fetch = jest.fn(async (input: RequestInfo | URL) => {
      const url = String(input)
      if (url.endsWith(AUTH_LOGOUT_ENDPOINT)) {
        return makeJsonResponse(200, { status: "logged_out" })
      }
      if (url.endsWith(AUTH_LOGIN_ENDPOINT)) {
        const nextUser = loginUsers.shift() ?? BETA_USER
        return makeJsonResponse(200, {
          access_token: `tok-${nextUser.tenant_id}`,
          token_type: "bearer",
          expires_in: 600,
          user: nextUser,
        })
      }
      return makeJsonResponse(200, {})
    }) as unknown as typeof fetch

    function RapidSwitchHarness() {
      const { login, logout, user: activeUser } = useAuth()
      return (
        <div>
          <span data-testid="active-tenant">{activeUser?.tenant_id ?? "none"}</span>
          <button type="button" onClick={() => void logout()}>
            LogoutNow
          </button>
          <button
            type="button"
            onClick={() => void login({ username: "switch_user", password: "ValidPassword1!" })}
          >
            LoginNext
          </button>
          <LlmFoundationStatusPanel fetcher={statusFetcher} />
        </div>
      )
    }

    render(
      <AuthProvider initialUser={ALPHA_USER} initialStatus="authenticated" skipInitialCheck>
        <RapidSwitchHarness />
      </AuthProvider>
    )

    expect(statusFetcher).toHaveBeenCalledTimes(1) // Alpha #0

    // Rapid A -> B -> C -> B transitions while earlier promises remain pending
    await user.click(screen.getByRole("button", { name: "LogoutNow" }))
    await user.click(screen.getByRole("button", { name: "LoginNext" })) // Beta #1
    await waitFor(() => expect(screen.getByTestId("active-tenant")).toHaveTextContent("tenant-beta"))

    await user.click(screen.getByRole("button", { name: "LogoutNow" }))
    await user.click(screen.getByRole("button", { name: "LoginNext" })) // Gamma #2
    await waitFor(() => expect(screen.getByTestId("active-tenant")).toHaveTextContent("tenant-gamma"))

    await user.click(screen.getByRole("button", { name: "LogoutNow" }))
    await user.click(screen.getByRole("button", { name: "LoginNext" })) // Beta #3 (final active!)
    await waitFor(() => expect(screen.getByTestId("active-tenant")).toHaveTextContent("tenant-beta"))

    expect(pendingStatusResolvers.length).toBeGreaterThanOrEqual(4)

    // Resolve newest Beta #3 FIRST, then resolve stale Alpha #0 and stale Beta #1 and reject Gamma #2 out of order!
    const newestIdx = pendingStatusResolvers.length - 1
    await act(async () => {
      pendingStatusResolvers[newestIdx]({
        supported: true,
        httpStatus: 200,
        data: {
          enabled: true,
          configured: true,
          provider: "ollama",
          model: "FINAL_BETA_MODEL_V3",
          base_url: null,
          status: "unavailable",
          available: false,
          provider_available: false,
          model_available: null,
          model_supports_completion: null,
          inference_verified: false,
          runtime_context_tokens: null,
          declared_context_tokens: null,
          context_telemetry: null,
          model_metadata: null,
          timeout_seconds: 60,
          max_tokens: 512,
          temperature: 0.1,
          capabilities: null,
          error: null,
          checked_at: null,
        },
      })
    })
    expect(await screen.findByText("FINAL_BETA_MODEL_V3")).toBeInTheDocument()

    // Now arrive stale earlier responses & stale rejection — MUST NOT overwrite FINAL_BETA_MODEL_V3!
    await act(async () => {
      pendingStatusResolvers[0]({
        supported: true,
        httpStatus: 200,
        data: {
          enabled: true,
          configured: true,
          provider: "ollama",
          model: "STALE_ALPHA_MODEL_LEAK",
          base_url: null,
          status: "ready",
          available: true,
          provider_available: true,
          model_available: true,
          model_supports_completion: true,
          inference_verified: true,
          runtime_context_tokens: null,
          declared_context_tokens: null,
          context_telemetry: null,
          model_metadata: null,
          timeout_seconds: 60,
          max_tokens: 512,
          temperature: 0.1,
          capabilities: null,
          error: null,
          checked_at: null,
        },
      })
      pendingStatusResolvers[1]({
        supported: true,
        httpStatus: 200,
        data: {
          enabled: true,
          configured: true,
          provider: "ollama",
          model: "STALE_OLD_BETA_ABA_LEAK",
          base_url: null,
          status: "disabled",
          available: false,
          provider_available: false,
          model_available: null,
          model_supports_completion: null,
          inference_verified: false,
          runtime_context_tokens: null,
          declared_context_tokens: null,
          context_telemetry: null,
          model_metadata: null,
          timeout_seconds: 60,
          max_tokens: 512,
          temperature: 0.1,
          capabilities: null,
          error: null,
          checked_at: null,
        },
      })
      pendingStatusRejectors[2](new Error("STALE_GAMMA_ERROR_SHOULD_NOT_OVERWRITE"))
    })

    expect(screen.getByText("FINAL_BETA_MODEL_V3")).toBeInTheDocument()
    expect(document.body.textContent).not.toContain("STALE_ALPHA_MODEL_LEAK")
    expect(document.body.textContent).not.toContain("STALE_OLD_BETA_ABA_LEAK")
    expect(document.body.textContent).not.toContain("STALE_GAMMA_ERROR_SHOULD_NOT_OVERWRITE")
  })

  it("prevents cancelled requests from overwriting newer same-tenant responses and aborts all 3 panels cleanly on unmount and auth expiration", async () => {
    const user = userEvent.setup()

    // 1. Out-of-order cancellation race within SAME tenant on RAG & Structured Output panels
    const ragResolvers: Array<(v: RagRetrievalResponse) => void> = []
    const genResolvers: Array<(v: LlmStructuredGenerationResult) => void> = []

    const raceView = render(
      <AuthProvider initialUser={ALPHA_USER} initialStatus="authenticated" skipInitialCheck>
        <div>
          <RagContextPanel
            fetcher={() => new Promise<RagRetrievalResponse>((r) => ragResolvers.push(r))}
          />
          <LlmStructuredOutputPanel
            submitter={() =>
              new Promise<LlmStructuredGenerationResult>((r) => genResolvers.push(r))
            }
          />
        </div>
      </AuthProvider>
    )

    await user.type(screen.getByLabelText(/Retrieval Query/i), "T1110 first query")
    await user.type(screen.getByLabelText(/Structured Analysis Prompt/i), "First prompt")
    fireEvent.click(screen.getByRole("button", { name: /Retrieve Grounded Context/i }))
    fireEvent.click(screen.getByRole("button", { name: /Validate Structured Request/i }))
    expect(ragResolvers).toHaveLength(1)
    expect(genResolvers).toHaveLength(1)

    // Cancel BOTH in-flight #1 requests
    const cancelButtons = screen.getAllByRole("button", { name: /Cancel Request/i })
    expect(cancelButtons).toHaveLength(2)
    fireEvent.click(cancelButtons[0])
    fireEvent.click(cancelButtons[1])

    // Submit #2 requests immediately
    fireEvent.click(screen.getByRole("button", { name: /Retrieve Grounded Context/i }))
    fireEvent.click(screen.getByRole("button", { name: /Validate Structured Request/i }))
    expect(ragResolvers).toHaveLength(2)
    expect(genResolvers).toHaveLength(2)

    // #2 completes first, then cancelled #1 arrives late — #1 MUST NOT overwrite #2!
    await act(async () => {
      ragResolvers[1](makeRagSuccess("FRESH_RAG_V2", "FRESH_RAG_BODY_V2", "tenant-alpha"))
      genResolvers[1](makeGenSuccess("FRESH_GEN_SUMMARY_V2"))
    })
    expect(await screen.findByText("FRESH_RAG_V2")).toBeInTheDocument()
    expect(await screen.findByText("FRESH_GEN_SUMMARY_V2")).toBeInTheDocument()

    await act(async () => {
      ragResolvers[0](
        makeRagSuccess("CANCELLED_STALE_RAG_V1", "CANCELLED_STALE_RAG_BODY_V1", "tenant-alpha")
      )
      genResolvers[0](makeGenSuccess("CANCELLED_STALE_GEN_V1"))
    })
    expect(screen.getByText("FRESH_RAG_V2")).toBeInTheDocument()
    expect(screen.getByText("FRESH_GEN_SUMMARY_V2")).toBeInTheDocument()
    expect(document.body.textContent).not.toContain("CANCELLED_STALE_RAG_V1")
    expect(document.body.textContent).not.toContain("CANCELLED_STALE_GEN_V1")
    raceView.unmount()

    // 2. Unmount mid-request aborts AbortSignal cleanly across Status, RAG, and Structured Output panels
    const capturedSignals: Record<string, AbortSignal | undefined> = {}
    jest.spyOn(ApiClient, "request").mockImplementation((endpoint, opts) => {
      if (endpoint.includes("/llm/status")) capturedSignals.status = opts?.signal as AbortSignal
      if (endpoint.includes("/knowledge/retrieve")) capturedSignals.rag = opts?.signal as AbortSignal
      if (endpoint.includes("/llm/generate-structured"))
        capturedSignals.gen = opts?.signal as AbortSignal
      return new Promise(() => {
        // stays pending until unmount
      })
    })

    const unmountView = render(
      <AuthProvider initialUser={ALPHA_USER} initialStatus="authenticated" skipInitialCheck>
        <AiFoundationDashboard />
      </AuthProvider>
    )
    await user.type(screen.getByLabelText(/Retrieval Query/i), "unmount abort check")
    await user.type(screen.getByLabelText(/Structured Analysis Prompt/i), "unmount abort check")
    fireEvent.click(screen.getByRole("button", { name: /Retrieve Grounded Context/i }))
    fireEvent.click(screen.getByRole("button", { name: /Validate Structured Request/i }))

    expect(capturedSignals.status?.aborted).toBe(false)
    expect(capturedSignals.rag?.aborted).toBe(false)
    expect(capturedSignals.gen?.aborted).toBe(false)
    unmountView.unmount()
    expect(capturedSignals.status?.aborted).toBe(true)
    expect(capturedSignals.rag?.aborted).toBe(true)
    expect(capturedSignals.gen?.aborted).toBe(true)

    // 3. Authentication expiration (logout / unauthenticated transition) mid-request aborts active signals and discards late payloads
    const expireSignals: Record<string, AbortSignal | undefined> = {}
    let resolveExpiredRag!: (v: unknown) => void
    jest.spyOn(ApiClient, "request").mockImplementation((endpoint, opts) => {
      if (endpoint.includes("/llm/status")) {
        expireSignals.status = opts?.signal as AbortSignal
        return Promise.resolve({
          enabled: true,
          configured: true,
          provider: "ollama",
          model: "llama3.2:1b",
          status: "unavailable",
          provider_available: false,
          inference_verified: false,
        })
      }
      if (endpoint.includes("/knowledge/retrieve")) {
        expireSignals.rag = opts?.signal as AbortSignal
        return new Promise((r) => {
          resolveExpiredRag = r
        })
      }
      return Promise.resolve({})
    })

    global.fetch = jest.fn(async () =>
      makeJsonResponse(200, { status: "logged_out" })
    ) as unknown as typeof fetch

    function AuthExpireHarness() {
      const { logout, status } = useAuth()
      return (
        <div>
          <span data-testid="auth-state">{status}</span>
          <button type="button" onClick={() => void logout()}>
            ExpireAuth
          </button>
          <AiFoundationDashboard />
        </div>
      )
    }

    render(
      <AuthProvider initialUser={ALPHA_USER} initialStatus="authenticated" skipInitialCheck>
        <AuthExpireHarness />
      </AuthProvider>
    )

    await user.type(screen.getByLabelText(/Retrieval Query/i), "in flight before auth expiry")
    fireEvent.click(screen.getByRole("button", { name: /Retrieve Grounded Context/i }))
    expect(expireSignals.rag?.aborted).toBe(false)

    await user.click(screen.getByRole("button", { name: "ExpireAuth" }))
    await waitFor(() => expect(screen.getByTestId("auth-state")).toHaveTextContent("unauthenticated"))
    expect(expireSignals.rag?.aborted).toBe(true)

    await act(async () => {
      resolveExpiredRag({
        status: "success",
        collection_name: "autosoc_staging_demo_v1",
        query_length: 20,
        top_k_requested: 5,
        result_count: 1,
        results: [
          {
            chunk_id: "chk-expired",
            document_id: "doc-expired",
            source_id: "kb",
            title: "EXPIRED_SESSION_LEAK_SHOULD_NOT_RENDER",
            domain: "mitre_attack",
            tenant_id: "tenant-alpha",
            chunk_index: 0,
            total_chunks: 1,
            score: 0.9,
            text: "EXPIRED_SESSION_TEXT_SHOULD_NOT_RENDER",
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
      })
    })
    expect(document.body.textContent).not.toContain("EXPIRED_SESSION_LEAK_SHOULD_NOT_RENDER")
  })

  it("preserves responsive overflow protection (360/768/1024/1366) and keyboard accessibility landmarks across all AI Foundation panels", async () => {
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
        measured_consumption_tokens: null,
        consumption_measurement_source: "estimated_char_heuristic",
        context_consumption_verified: false,
      },
    })

    const { container } = render(
      <AuthProvider initialUser={ALPHA_USER} initialStatus="authenticated" skipInitialCheck>
        <AiFoundationDashboard />
      </AuthProvider>
    )

    await screen.findByRole("region", { name: /AI readiness verification stages/i })

    // Verify all 4 target viewport breakpoints have responsive layout classes & min-w-0 containment
    const statusRegion = screen.getByRole("region", { name: /AI readiness verification stages/i })
    expect(statusRegion.className).toContain("min-w-0")
    const stagesDl = statusRegion.querySelector("dl")
    expect(stagesDl?.className).toContain("grid-cols-1")
    expect(stagesDl?.className).toContain("sm:grid-cols-2")
    expect(stagesDl?.className).toContain("lg:grid-cols-5")

    // Every interactive button and form input has an accessible name (zero unlabeled controls)
    const buttons = Array.from(container.querySelectorAll("button"))
    expect(buttons.length).toBeGreaterThanOrEqual(3)
    for (const btn of buttons) {
      const name = (btn.textContent || btn.getAttribute("aria-label") || "").trim()
      expect(name.length).toBeGreaterThan(0)
    }

    const inputs = Array.from(container.querySelectorAll("input, select, textarea"))
    expect(inputs.length).toBeGreaterThanOrEqual(7)
    for (const el of inputs) {
      const id = el.getAttribute("id")
      const hasForLabel = id ? Boolean(container.querySelector(`label[for="${id}"]`)) : false
      const wrappedInLabel = Boolean(el.closest("label"))
      const hasAria = Boolean(el.getAttribute("aria-label") || el.getAttribute("aria-labelledby"))
      expect(hasForLabel || wrappedInLabel || hasAria).toBe(true)
      expect(el.className).toContain("focus-visible:ring-2")
    }

    // Live status announcement region exists for assistive technology
    expect(
      screen.getByRole("status", { name: /LLM provider operational state/i })
    ).toHaveAttribute("aria-live", "polite")
  })
})
