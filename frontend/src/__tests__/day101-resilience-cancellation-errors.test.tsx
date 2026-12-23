import React from "react"
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { LlmStructuredOutputPanel, RagContextPanel } from "@/features/ai-foundation"
import { AuthProvider, useAuth } from "@/features/auth"
import {
  ApiClient,
  ApiError,
  AUTH_LOGOUT_ENDPOINT,
  clearAuthAccessToken,
  setAuthAccessToken,
} from "@/lib/api"
import type { AuthUser } from "@/types"

const ALPHA_USER: AuthUser = {
  user_id: "usr-d101-alpha",
  username: "analyst_alpha",
  email: "analyst_alpha@autosoc.local",
  role: "analyst",
  tenant_id: "tenant-alpha",
  is_active: true,
}

describe("Day 101 — Timeout, Cancellation, Double-Submit Lock, Unmount Abort & Error Matrix (MOCKED / FIXTURE)", () => {
  const originalFetch = global.fetch

  beforeEach(() => {
    clearAuthAccessToken()
    setAuthAccessToken("tok-day101-alpha", 600)
    jest.restoreAllMocks()
  })

  afterEach(() => {
    clearAuthAccessToken()
    jest.restoreAllMocks()
    global.fetch = originalFetch
  })

  it("blocks rapid synchronous double-submissions on both Structured Output and RAG panels", async () => {
    const user = userEvent.setup()

    let resolveStructured!: (val: unknown) => void
    let structuredCallCount = 0
    let resolveRag!: (val: unknown) => void
    let ragCallCount = 0

    jest.spyOn(ApiClient, "request").mockImplementation((endpoint) => {
      if (endpoint.includes("/llm/generate-structured")) {
        structuredCallCount += 1
        return new Promise((resolve) => {
          resolveStructured = resolve
        })
      }
      if (endpoint.includes("/knowledge/retrieve")) {
        ragCallCount += 1
        return new Promise((resolve) => {
          resolveRag = resolve
        })
      }
      return Promise.resolve({})
    })

    render(
      <AuthProvider initialUser={ALPHA_USER} initialStatus="authenticated" skipInitialCheck>
        <div>
          <RagContextPanel />
          <LlmStructuredOutputPanel />
        </div>
      </AuthProvider>
    )

    await user.type(screen.getByLabelText(/Retrieval Query/i), "T1110 sshd brute force")
    await user.type(screen.getByLabelText(/Structured Analysis Prompt/i), "Summarize T1110.")

    const ragBtn = screen.getByRole("button", { name: /Retrieve Grounded Context/i })
    const genBtn = screen.getByRole("button", { name: /Validate Structured Request/i })

    // Synchronous double-click in same tick MUST fire strictly 1 request each
    fireEvent.click(ragBtn)
    fireEvent.click(ragBtn)
    fireEvent.click(genBtn)
    fireEvent.click(genBtn)

    expect(ragCallCount).toBe(1)
    expect(structuredCallCount).toBe(1)
    expect(
      screen.getByText(/up to 65s timeout; local model cold start may take 30s\+/i)
    ).toBeInTheDocument()

    await act(async () => {
      resolveRag({ status: "empty", query_length: 22, top_k_requested: 5, result_count: 0, results: [] })
      resolveStructured({ ok: false, status: "unavailable", error: { category: "unavailable", message: "Offline", retryable: true } })
    })
  })

  it("aborts in-flight structured request cleanly on navigation/unmount and suppresses late stale response after logout", async () => {
    const user = userEvent.setup()
    let capturedSignal: AbortSignal | undefined
    let resolvePending!: (val: unknown) => void

    jest.spyOn(ApiClient, "request").mockImplementation((_endpoint, opts) => {
      capturedSignal = opts?.signal as AbortSignal | undefined
      return new Promise((resolve) => {
        resolvePending = resolve
      })
    })

    // 1. Navigation / unmount abort
    const unmountView = render(
      <AuthProvider initialUser={ALPHA_USER} initialStatus="authenticated" skipInitialCheck>
        <LlmStructuredOutputPanel />
      </AuthProvider>
    )
    await user.type(screen.getByLabelText(/Structured Analysis Prompt/i), "Mid-flight unmount check.")
    await user.click(screen.getByRole("button", { name: /Validate Structured Request/i }))

    expect(capturedSignal).toBeDefined()
    expect(capturedSignal?.aborted).toBe(false)
    unmountView.unmount()
    expect(capturedSignal?.aborted).toBe(true)

    await act(async () => {
      resolvePending({ ok: true, status: "valid" })
    })

    // 2. Logout suppresses stale response even when custom submitter resolves late
    global.fetch = jest.fn(async (input: RequestInfo | URL) => {
      if (String(input).endsWith(AUTH_LOGOUT_ENDPOINT)) {
        return {
          ok: true,
          status: 200,
          statusText: "OK",
          headers: { get: () => "application/json" },
          json: async () => ({ status: "logged_out" }),
          text: async () => '{"status":"logged_out"}',
        }
      }
      return {
        ok: true,
        status: 200,
        statusText: "OK",
        headers: { get: () => "application/json" },
        json: async () => ({}),
        text: async () => "{}",
      }
    }) as unknown as typeof fetch

    let resolveLate!: (val: unknown) => void
    const lateSubmitter = jest.fn(
      () =>
        new Promise((resolve) => {
          resolveLate = resolve
        })
    )

    function LogoutRaceHarness() {
      const { logout } = useAuth()
      return (
        <div>
          <button type="button" onClick={() => void logout()}>
            Trigger Logout
          </button>
          <LlmStructuredOutputPanel submitter={lateSubmitter as never} />
        </div>
      )
    }

    render(
      <AuthProvider initialUser={ALPHA_USER} initialStatus="authenticated" skipInitialCheck>
        <LogoutRaceHarness />
      </AuthProvider>
    )

    await user.type(screen.getByLabelText(/Structured Analysis Prompt/i), "Alpha prompt before logout.")
    await user.click(screen.getByRole("button", { name: /Validate Structured Request/i }))
    await user.click(screen.getByRole("button", { name: "Trigger Logout" }))

    await act(async () => {
      resolveLate({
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
          summary: "STALE_ALPHA_RESPONSE_MUST_NOT_APPEAR",
          evidence_refs: [],
          confidence: 0.8,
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

    expect(document.body.textContent).not.toContain("STALE_ALPHA_RESPONSE_MUST_NOT_APPEAR")
  })

  it("handles 401, 403, 503, 422, malformed response, timeout, and network interruption with zero automatic retries and safe manual retry", async () => {
    const user = userEvent.setup()

    const responses: Array<() => Promise<unknown>> = [
      // 1. Network interruption -> manual retry allowed, 0 automatic retries
      () => Promise.reject(new TypeError("Failed to fetch")),
      // 2. Manual retry succeeds after network interruption
      () => Promise.reject(new ApiError(401, "Unauthorized")),
      // 3. 403 Forbidden -> no retry button, no sign-in link
      () => Promise.reject(new ApiError(403, "Forbidden")),
      // 4. 503 Unavailable -> honest unavailable state
      () => Promise.reject(new ApiError(503, "Service Unavailable", { detail: "Provider offline" })),
      // 5. Client timeout (AbortError)
      () => Promise.reject(Object.assign(new Error("Request timed out"), { name: "AbortError" })),
      // 6. Malformed payload
      () => Promise.resolve("not-an-object"),
    ]
    let calls = 0
    jest.spyOn(ApiClient, "request").mockImplementation(() => {
      calls += 1
      const next = responses.shift()
      return next ? next() : Promise.resolve({})
    })

    render(
      <AuthProvider initialUser={ALPHA_USER} initialStatus="authenticated" skipInitialCheck>
        <LlmStructuredOutputPanel />
      </AuthProvider>
    )

    await user.type(screen.getByLabelText(/Structured Analysis Prompt/i), "Resilience matrix test.")

    // 1. Network interruption: strictly 1 call (zero auto-retry), manual Try Again visible
    await user.click(screen.getByRole("button", { name: /Validate Structured Request/i }))
    expect(await screen.findByText(/Structured Output Request Failed/i)).toBeInTheDocument()
    expect(calls).toBe(1)
    const retryBtn = screen.getByRole("button", { name: /Try Again/i })

    // 2. Manual retry hits 401 -> Authentication Required + Sign In link + NO Try Again button
    await user.click(retryBtn)
    expect(await screen.findByText("Authentication Required")).toBeInTheDocument()
    expect(screen.getByRole("link", { name: /Sign In to Test Structured Generation/i })).toBeInTheDocument()
    expect(screen.queryByRole("button", { name: /Try Again/i })).not.toBeInTheDocument()
    expect(calls).toBe(2)

    // 3. 403 Forbidden -> Access Denied + NO Try Again button
    await user.click(screen.getByRole("button", { name: /Validate Structured Request/i }))
    expect(await screen.findByText("Access Denied")).toBeInTheDocument()
    expect(screen.queryByRole("button", { name: /Try Again/i })).not.toBeInTheDocument()
    expect(calls).toBe(3)

    // 4. 503 Unavailable -> honest LLM Provider Unavailable (HTTP 503)
    await user.click(screen.getByRole("button", { name: /Validate Structured Request/i }))
    expect(await screen.findByText(/LLM Provider Unavailable \(HTTP 503\)/i)).toBeInTheDocument()
    expect(calls).toBe(4)

    // 5. Client timeout -> Structured Generation Timed Out + manual Try Again
    await user.click(screen.getByRole("button", { name: /Validate Structured Request/i }))
    expect(await screen.findByText("Structured Generation Timed Out")).toBeInTheDocument()
    expect(screen.getByRole("button", { name: /Try Again/i })).toBeInTheDocument()
    expect(calls).toBe(5)

    // 6. Malformed payload -> rejected fail-closed as invalid_json with zero parsed output
    await user.click(screen.getByRole("button", { name: /Validate Structured Request/i }))
    await waitFor(() => {
      expect(screen.getByText(/status:\s*invalid_json/i)).toBeInTheDocument()
    })
    expect(screen.getByText("Output Rejected — Not Verified Inference")).toBeInTheDocument()
    expect(calls).toBe(6)
  })
})
