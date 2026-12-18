import * as React from "react"
import { render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import {
  LlmFoundationStatusPanel,
  LlmStructuredOutputPanel,
} from "@/features/ai-foundation"
import { AuthProvider, useAuth } from "@/features/auth"
import {
  AI_PROVIDER_STATUS_ENDPOINT,
  AUTH_LOGIN_ENDPOINT,
  AUTH_LOGOUT_ENDPOINT,
  AUTH_ME_ENDPOINT,
  ApiClient,
  ApiError,
  LLM_RAG_CONTEXT_ENDPOINT,
  LLM_STRUCTURED_GENERATE_ENDPOINT,
  clearAuthAccessToken,
  hasUnsafeControlChars,
  normalizeLlmProviderStatusSnapshot,
  queryLlmContextProvisional,
  redactSensitiveText,
  setAuthAccessToken,
  submitLlmStructuredGenerationProvisional,
} from "@/lib/api"

jest.mock("next/navigation", () => ({
  usePathname: () => "/ai-foundation",
  useRouter: () => ({ replace: jest.fn(), push: jest.fn() }),
  useSearchParams: () => new URLSearchParams(),
}))

function StructuredTenantLifecycleHarness() {
  const { user, login, logout } = useAuth()
  return (
    <div>
      <span data-testid="day90-tenant">{user?.tenant_id ?? "none"}</span>
      <button type="button" onClick={() => void logout()}>
        Logout Now
      </button>
      <button
        type="button"
        onClick={() => void login({ username: "analyst_beta", password: "valid-password" })}
      >
        Switch Beta
      </button>
      <LlmFoundationStatusPanel />
      <LlmStructuredOutputPanel />
    </div>
  )
}

describe("Day 90 Controlled LLM UI State, Provisional Honesty & Cancellation", () => {
  const originalFetch = global.fetch

  beforeEach(() => {
    clearAuthAccessToken()
    jest.restoreAllMocks()
  })

  afterEach(() => {
    global.fetch = originalFetch
  })

  it("enforces SEC-D86-02 & SEC-D87-01 parity: strips invisible/variation/tag chars before redacting split & underscore-prefixed secrets", () => {
    const splitOpenAi = "Error s\u200bk-1234567890abcdef leaked"
    const splitGitHub = "Token g\u00adhp_1234567890abcdef leaked"
    const splitAws = "Key A\ufe00KIA1234567890ABCDEF leaked"
    const underscoreSecret =
      "leak_sk-1234567890 extra_ghp_1234567890abcdef my_AKIA1234567890ABCDEF tok_eyJhbGciOi.eyJzdWIiOi.c2lnbmF0dXJl"
    const benignTask = "Ref task-1234567890 stays intact"
    const tagSmuggled = "Normal\u{e0041}\u{e0100}\ufe0fText"

    expect(redactSensitiveText(splitOpenAi)).toContain("[REDACTED]")
    expect(redactSensitiveText(splitOpenAi)).not.toContain("sk-1234567890abcdef")

    expect(redactSensitiveText(splitGitHub)).toContain("[REDACTED]")
    expect(redactSensitiveText(splitGitHub)).not.toContain("ghp_1234567890abcdef")

    expect(redactSensitiveText(splitAws)).toContain("[REDACTED]")
    expect(redactSensitiveText(splitAws)).not.toContain("AKIA1234567890ABCDEF")

    const scrubbedUnderscore = redactSensitiveText(underscoreSecret)
    expect(scrubbedUnderscore).not.toContain("sk-1234567890")
    expect(scrubbedUnderscore).not.toContain("ghp_1234567890abcdef")
    expect(scrubbedUnderscore).not.toContain("AKIA1234567890ABCDEF")
    expect(scrubbedUnderscore).not.toContain("eyJhbGciOi")

    expect(redactSensitiveText(benignTask)).toBe(benignTask)
    expect(redactSensitiveText(tagSmuggled)).toBe("NormalText")
    expect(hasUnsafeControlChars(tagSmuggled)).toBe(true)

    const snapshot = normalizeLlmProviderStatusSnapshot({
      enabled: true,
      configured: true,
      provider: "ollama",
      model: "llama3.2:latest",
      status: "error",
      available: false,
      error: {
        category: "provider_error",
        message: "upstream failed leak_sk-secretkey998877 with s\u200bk-splitsecret1234",
        retryable: false,
      },
    })
    expect(snapshot.error?.message).not.toContain("secretkey998877")
    expect(snapshot.error?.message).not.toContain("splitsecret1234")
    expect(snapshot.error?.message).toContain("[REDACTED]")
  })

  it("preserves honest 404 pending-activation and 503 disabled states for provisional POST /api/v1/llm/context and /generate-structured", async () => {
    setAuthAccessToken("tok-90-prov", 300)
    const reqSpy = jest
      .spyOn(ApiClient, "request")
      .mockRejectedValueOnce(new ApiError(404, "Not Found", { detail: "Not Found" }))
      .mockRejectedValueOnce(new ApiError(404, "Not Found", { detail: "Not Found" }))
      .mockRejectedValueOnce(
        new ApiError(503, "Service Unavailable", {
          detail: {
            message: "LLM context retrieval is disabled by configuration.",
            diagnostic_code: "LLM_CONTEXT_DISABLED",
          },
        })
      )

    const ctx404 = await queryLlmContextProvisional({ query: "sshd bursts", top_k: 3 })
    expect(ctx404).toEqual({ supported: false, result: null, httpStatus: 404 })

    const gen404 = await submitLlmStructuredGenerationProvisional({
      task: "event_summary",
      prompt: "Summarize bounded sshd alert",
      max_tokens: 128,
      temperature: 0.1,
      allowed_evidence_refs: [],
      response_schema_name: "LLMSecurityAnalysisOutput",
    })
    expect(gen404.supported).toBe(false)
    expect(gen404.httpStatus).toBe(404)
    expect(gen404.parsed_output).toBeNull()
    expect(gen404.semantically_verified).toBe(false)

    const ctx503 = await queryLlmContextProvisional({ query: "sshd bursts", top_k: 3 })
    expect(ctx503.supported).toBe(true)
    expect(ctx503.httpStatus).toBe(503)
    expect(ctx503.result?.status).toBe("disabled")
    expect(ctx503.result?.diagnostic_code).toBe("LLM_CONTEXT_DISABLED")
    expect(ctx503.result?.results).toEqual([])

    expect(reqSpy.mock.calls.map((c) => c[0])).toEqual([
      LLM_RAG_CONTEXT_ENDPOINT,
      LLM_STRUCTURED_GENERATE_ENDPOINT,
      LLM_RAG_CONTEXT_ENDPOINT,
    ])
    expect(reqSpy.mock.calls.every((c) => (c[1] as { method?: string })?.method === "POST")).toBe(
      true
    )
  })

  it("supports explicit cancellation on LlmStructuredOutputPanel, clears prior results, and discards late responses", async () => {
    const user = userEvent.setup()
    setAuthAccessToken("tok-90-cancel", 300)

    const deferred: { resolve: ((value: Response) => void) | null } = { resolve: null }
    let secondSignal: AbortSignal | undefined
    let callCount = 0

    global.fetch = jest.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input.toString()
      if (!url.endsWith(LLM_STRUCTURED_GENERATE_ENDPOINT)) {
        return Promise.reject(new Error(`Unexpected URL ${url}`))
      }
      callCount += 1
      if (callCount === 1) {
        const body = {
          ok: true,
          status: "valid",
          semantically_verified: true,
          provider: "ollama",
          model: "llama3.2:latest",
          parsed_output: {
            schema_version: "1.0.0",
            claim_origin: "llm_advisory",
            assessment: "suspicious_activity",
            insufficient_evidence: false,
            summary: "Initial structured advisory summary.",
            evidence_refs: ["rag:src-kb:doc-1:chk-1", "rag:unattached:doc-9:chk-9"],
            confidence: 0.72,
            mitre_references: [],
            uncertainty_reason: null,
            recommended_next_step: "Inspect logs manually without automated actions.",
          },
        }
        return Promise.resolve({
          ok: true,
          status: 200,
          statusText: "OK",
          headers: { get: () => "application/json" },
          json: async () => body,
          text: async () => JSON.stringify(body),
        } as unknown as Response)
      }
      secondSignal = init?.signal as AbortSignal | undefined
      return new Promise<Response>((resolve) => {
        deferred.resolve = resolve
      })
    }) as unknown as typeof fetch

    render(<LlmStructuredOutputPanel attachedEvidenceRefs={["rag:src-kb:doc-1:chk-1"]} />)

    await user.type(
      screen.getByLabelText(/Structured Analysis Prompt/i),
      "Analyze verified sshd burst"
    )
    await user.click(screen.getByRole("button", { name: /Validate Structured Request/i }))

    const outputRegion = await screen.findByRole("region", {
      name: /Untrusted model generated output/i,
    })
    expect(within(outputRegion).getByText("Initial structured advisory summary.")).toBeInTheDocument()
    // Even if backend sent semantically_verified: true, UI never presents output as verified truth
    expect(screen.getByText(/Syntactic JSON Only — Untrusted Advisory/i)).toBeInTheDocument()

    const citationsRegion = screen.getByRole("region", {
      name: /Model-claimed evidence citations/i,
    })
    expect(within(citationsRegion).getByText("In Request Allowlist")).toBeInTheDocument()
    expect(within(citationsRegion).getByText("Unattached Claim")).toBeInTheDocument()

    // Trigger second request and cancel mid-flight
    await user.click(screen.getByRole("button", { name: /Validate Structured Request/i }))
    const cancelBtn = await screen.findByRole("button", { name: /Cancel Request/i })
    expect(screen.queryByText("Initial structured advisory summary.")).not.toBeInTheDocument()

    await user.click(cancelBtn)

    expect(secondSignal?.aborted).toBe(true)
    expect(
      await screen.findByText(/Structured output request cancelled\. Previous results remain cleared\./i)
    ).toBeInTheDocument()

    // Resolving the cancelled fetch later must NOT repopulate stale advisory output
    const lateBody = {
      ok: true,
      status: "valid",
      semantically_verified: false,
      provider: "ollama",
      model: "llama3.2:latest",
      parsed_output: {
        schema_version: "1.0.0",
        claim_origin: "llm_advisory",
        assessment: "uncertain",
        insufficient_evidence: true,
        summary: "Stale Cancelled Advisory Must Never Render",
        evidence_refs: [],
        confidence: 0.25,
        mitre_references: [],
        uncertainty_reason: "Cancelled",
        recommended_next_step: "None",
      },
    }
    deferred.resolve?.({
      ok: true,
      status: 200,
      statusText: "OK",
      headers: { get: () => "application/json" },
      json: async () => lateBody,
      text: async () => JSON.stringify(lateBody),
    } as unknown as Response)

    await waitFor(() => {
      expect(screen.queryByText("Stale Cancelled Advisory Must Never Render")).not.toBeInTheDocument()
      expect(screen.queryByText("Initial structured advisory summary.")).not.toBeInTheDocument()
    })
  })

  it("aborts in-flight LLM requests and purges stale state across tenant switch, logout, and unmount with zero spoof headers or :11434 calls", async () => {
    const user = userEvent.setup()
    let activeTenant: "tenant-alpha" | "tenant-beta" = "tenant-alpha"
    const recordedCalls: Array<{ url: string; headers: Record<string, string> }> = []
    const genDeferred: { resolve: ((value: Response) => void) | null } = { resolve: null }
    let genSignal: AbortSignal | undefined
    let unmountStatusSignal: AbortSignal | undefined
    let delayStatus = false

    global.fetch = jest.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input.toString()
      const headers = (init?.headers ?? {}) as Record<string, string>
      recordedCalls.push({ url, headers })

      const jsonResp = (status: number, body: unknown) =>
        ({
          ok: status >= 200 && status < 300,
          status,
          statusText: status === 200 ? "OK" : "Error",
          headers: { get: () => "application/json" },
          json: async () => body,
          text: async () => JSON.stringify(body),
        }) as unknown as Response

      if (url.endsWith(AUTH_ME_ENDPOINT)) {
        return jsonResp(200, {
          user_id: activeTenant === "tenant-alpha" ? "u-alpha" : "u-beta",
          username: activeTenant === "tenant-alpha" ? "analyst_alpha" : "analyst_beta",
          role: "analyst",
          tenant_id: activeTenant,
          is_active: true,
        })
      }
      if (url.endsWith(AUTH_LOGIN_ENDPOINT)) {
        activeTenant = "tenant-beta"
        return jsonResp(200, {
          access_token: "tok-beta-90",
          token_type: "bearer",
          expires_in: 300,
          user: {
            user_id: "u-beta",
            username: "analyst_beta",
            role: "analyst",
            tenant_id: "tenant-beta",
            is_active: true,
          },
        })
      }
      if (url.endsWith(AUTH_LOGOUT_ENDPOINT)) {
        return jsonResp(200, { status: "logged_out" })
      }
      if (url.endsWith(AI_PROVIDER_STATUS_ENDPOINT)) {
        if (delayStatus) {
          unmountStatusSignal = init?.signal as AbortSignal | undefined
          return new Promise<Response>(() => {})
        }
        return jsonResp(200, {
          enabled: false,
          configured: false,
          provider: "ollama",
          model: null,
          status: "disabled",
          available: false,
        })
      }
      if (url.endsWith(LLM_STRUCTURED_GENERATE_ENDPOINT)) {
        genSignal = init?.signal as AbortSignal | undefined
        return new Promise<Response>((resolve) => {
          genDeferred.resolve = resolve
        })
      }
      return jsonResp(404, { detail: "Not Found" })
    }) as unknown as typeof fetch

    setAuthAccessToken("tok-alpha-90", 300)

    const { unmount } = render(
      <AuthProvider>
        <StructuredTenantLifecycleHarness />
      </AuthProvider>
    )

    await waitFor(() => {
      expect(screen.getByTestId("day90-tenant")).toHaveTextContent("tenant-alpha")
    })

    // Start in-flight structured request under tenant-alpha, then switch to tenant-beta
    await user.type(
      screen.getByLabelText(/Structured Analysis Prompt/i),
      "Tenant alpha secret triage context"
    )
    await user.click(screen.getByRole("button", { name: /Validate Structured Request/i }))
    await screen.findByRole("button", { name: /Cancel Request/i })

    await user.click(screen.getByRole("button", { name: /Switch Beta/i }))
    await waitFor(() => {
      expect(screen.getByTestId("day90-tenant")).toHaveTextContent("tenant-beta")
    })
    expect(genSignal?.aborted).toBe(true)
    expect(screen.getByLabelText(/Structured Analysis Prompt/i)).toHaveValue("")

    // Resolve delayed alpha response after switch to beta — must never render
    const delayedAlphaBody = {
      ok: true,
      status: "valid",
      semantically_verified: false,
      parsed_output: {
        schema_version: "1.0.0",
        claim_origin: "llm_advisory",
        assessment: "uncertain",
        insufficient_evidence: true,
        summary: "ALPHA TENANT LEAK MUST NOT RENDER",
        evidence_refs: [],
        confidence: 0.2,
        mitre_references: [],
        uncertainty_reason: "Alpha only",
        recommended_next_step: "None",
      },
    }
    genDeferred.resolve?.({
      ok: true,
      status: 200,
      statusText: "OK",
      headers: { get: () => "application/json" },
      json: async () => delayedAlphaBody,
      text: async () => JSON.stringify(delayedAlphaBody),
    } as unknown as Response)

    await waitFor(() => {
      expect(screen.queryByText("ALPHA TENANT LEAK MUST NOT RENDER")).not.toBeInTheDocument()
    })

    // Verify leaving page (unmount) aborts an in-flight provider status refresh cleanly
    delayStatus = true
    await user.click(screen.getByRole("button", { name: /Refresh LLM provider status/i }))
    await waitFor(() => {
      expect(unmountStatusSignal).toBeDefined()
    })
    unmount()
    expect(unmountStatusSignal?.aborted).toBe(true)

    for (const call of recordedCalls) {
      expect(call.url).not.toMatch(/11434|6333/)
      const headerNames = Object.keys(call.headers).map((k) => k.toLowerCase())
      expect(headerNames).not.toContain("x-tenant-id")
      expect(headerNames).not.toContain("x-role")
      expect(headerNames).not.toContain("x-user")
    }
  })
})
