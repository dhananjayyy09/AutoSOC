import React from "react"
import { render, screen, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import {
  LlmFoundationStatusPanel,
  LlmStructuredOutputPanel,
} from "@/features/ai-foundation"
import { AuthProvider } from "@/features/auth"
import {
  ApiClient,
  ApiError,
  classifyApiFailure,
  classifyLlmProviderHttpError,
  clearAuthAccessToken,
  normalizeLlmStructuredGenerationResult,
  sanitizeProviderDiagnosticMessage,
  setAuthAccessToken,
  submitLlmStructuredGenerationProvisional,
} from "@/lib/api"
import type { AuthUser } from "@/types"

const ALPHA_USER: AuthUser = {
  user_id: "usr-d106-alpha",
  username: "analyst_alpha",
  email: "analyst_alpha@autosoc.local",
  role: "analyst",
  tenant_id: "tenant-alpha",
  is_active: true,
}

describe("Day 106 — Backend Provider Error Contract & Timeout Classification (PROVIDER-TIMEOUT-01) [MOCKED / FIXTURE]", () => {
  beforeEach(() => {
    clearAuthAccessToken()
    setAuthAccessToken("tok-day106-alpha", 600)
    jest.restoreAllMocks()
  })

  afterEach(() => {
    clearAuthAccessToken()
    jest.restoreAllMocks()
  })

  it("distinguishes 401, 403, 422, 503 unavailable/connect-timeout, 503 malformed provider JSON, 504 read-timeout, client timeout, and network errors cleanly", () => {
    const e401 = classifyLlmProviderHttpError(new ApiError(401, "Unauthorized"))
    expect(e401.kind).toBe("authentication_required")
    expect(e401.httpStatus).toBe(401)
    expect(e401.requiresSignIn).toBe(true)
    expect(e401.retryable).toBe(false)

    const e403 = classifyLlmProviderHttpError(new ApiError(403, "Forbidden"))
    expect(e403.kind).toBe("authorization_denied")
    expect(e403.httpStatus).toBe(403)
    expect(e403.requiresSignIn).toBe(false)
    expect(e403.retryable).toBe(false)

    const e422 = classifyLlmProviderHttpError(new ApiError(422, "Unprocessable Entity"))
    expect(e422.kind).toBe("validation_rejected")
    expect(e422.httpStatus).toBe(422)
    expect(e422.retryable).toBe(false)

    // DJ Day 107: ConnectTimeout / ConnectError / DNS -> HTTP 503 unavailable (retryable=true)
    const e503ConnectTimeout = classifyLlmProviderHttpError(
      new ApiError(503, "Service Unavailable", {
        error: {
          category: "unavailable",
          message: "Ollama server connection timed out after 5.0s",
          retryable: true,
        },
      })
    )
    expect(e503ConnectTimeout.kind).toBe("provider_unavailable")
    expect(e503ConnectTimeout.httpStatus).toBe(503)
    expect(e503ConnectTimeout.retryable).toBe(true)

    // DJ Day 107: Invalid provider HTTP JSON -> HTTP 503 malformed_response (retryable=false)
    const e503Malformed = classifyLlmProviderHttpError(
      new ApiError(503, "Service Unavailable", {
        error: {
          category: "malformed_response",
          message: "Invalid JSON returned from provider",
          retryable: true, // forced false fail-closed
        },
      })
    )
    expect(e503Malformed.kind).toBe("malformed_provider_response")
    expect(e503Malformed.httpStatus).toBe(503)
    expect(e503Malformed.retryable).toBe(false)

    // DJ Day 107: ReadTimeout -> HTTP 504 timeout (retryable=true)
    const e504ReadTimeout = classifyLlmProviderHttpError(new ApiError(504, "Gateway Timeout"))
    expect(e504ReadTimeout.kind).toBe("provider_timeout")
    expect(e504ReadTimeout.httpStatus).toBe(504)
    expect(e504ReadTimeout.retryable).toBe(true)

    // Client AbortError vs Network TypeError vs Malformed payload
    expect(
      classifyLlmProviderHttpError(Object.assign(new Error("Aborted"), { name: "AbortError" })).kind
    ).toBe("client_timeout")
    expect(classifyLlmProviderHttpError(new TypeError("Failed to fetch")).kind).toBe(
      "network_error"
    )
    expect(
      classifyLlmProviderHttpError(new Error("Malformed response from LLM provider")).retryable
    ).toBe(false)

    // classifyApiFailure also preserves httpStatus on 422, 503, 504
    expect(classifyApiFailure(new ApiError(422, "Unprocessable Entity")).httpStatus).toBe(422)
    expect(classifyApiFailure(new ApiError(503, "Service Unavailable")).httpStatus).toBe(503)
    expect(classifyApiFailure(new ApiError(504, "Gateway Timeout")).httpStatus).toBe(504)
  })

  it("scrubs internal service URLs, credentials, and stack traces from provider error diagnostics", () => {
    const leakyUrl = ["http://user:SUPERSECRET", "internal-ollama:11434/api/chat"].join("@")
    const scrubbedUrlMsg = sanitizeProviderDiagnosticMessage(
      `Connection refused to ${leakyUrl} while querying http://127.0.0.1:6333/collections`,
      256
    )
    expect(scrubbedUrlMsg).not.toBeNull()
    expect(scrubbedUrlMsg).not.toContain("SUPERSECRET")
    expect(scrubbedUrlMsg).not.toContain("internal-ollama:11434")
    expect(scrubbedUrlMsg).not.toContain("127.0.0.1:6333")

    const scrubbedTrace = sanitizeProviderDiagnosticMessage(
      'Traceback (most recent call last):\n  File "/app/ollama_adapter.py", line 912, in generate',
      256
    )
    expect(scrubbedTrace).toBe("Internal service error occurred.")
    expect(scrubbedTrace).not.toContain("ollama_adapter.py")

    // Incomplete/missing status fields on 503, 504, and 422 normalize deterministically
    const partial503 = normalizeLlmStructuredGenerationResult(
      {
        error: {
          category: "unavailable",
          message: `ConnectTimeout contacting ${leakyUrl}`,
          retryable: true,
        },
      },
      503
    )
    expect(partial503.ok).toBe(false)
    expect(partial503.status).toBe("unavailable")
    expect(partial503.action_authorization_granted).toBe(false)
    expect(partial503.parsed_output).toBeNull()
    expect(partial503.raw_json_preview).toBeNull()
    expect(partial503.error?.message).not.toContain("SUPERSECRET")
    expect(partial503.error?.message).not.toContain("internal-ollama:11434")

    const partial504 = normalizeLlmStructuredGenerationResult(
      {
        status: "unexpected_unknown_status_token",
        error: { category: "timeout", message: "Read timed out after 5.0s", retryable: true },
      },
      504
    )
    expect(partial504.ok).toBe(false)
    expect(partial504.status).toBe("timeout")

    const malformed503 = normalizeLlmStructuredGenerationResult(
      {
        error: {
          category: "malformed_response",
          message: "Upstream provider returned invalid JSON",
          retryable: true,
        },
      },
      503
    )
    expect(malformed503.ok).toBe(false)
    expect(malformed503.status).toBe("provider_error")
    expect(malformed503.error?.retryable).toBe(false)

    const partial422 = normalizeLlmStructuredGenerationResult(
      {
        status: "unknown_custom_status",
        raw_text: "SHOULD_NEVER_BE_EXPOSED_RAW_422",
      },
      422
    )
    expect(partial422.ok).toBe(false)
    expect(partial422.status).toBe("semantic_validation_failed")
    expect(partial422.raw_json_preview).toBeNull()
  })

  it("renders distinct 503 ConnectTimeout, 503 Malformed Provider Response, and 504 ReadTimeout states in UI with zero automatic retries", async () => {
    const user = userEvent.setup()

    let structuredCalls = 0
    const mockSequence = [
      // 1. DJ Day 107: ConnectTimeout -> HTTP 503 unavailable
      () =>
        Promise.reject(
          new ApiError(503, "Service Unavailable", {
            ok: false,
            status: "unavailable",
            action_authorization_granted: false,
            error: {
              category: "unavailable",
              message: "Ollama server connection timed out after 5.0s",
              retryable: true,
            },
          })
        ),
      // 2. DJ Day 107: ReadTimeout -> HTTP 504 timeout
      () =>
        Promise.reject(
          new ApiError(504, "Gateway Timeout", {
            ok: false,
            status: "timeout",
            action_authorization_granted: false,
            error: {
              category: "timeout",
              message: "Ollama read timed out after 60.0s",
              retryable: true,
            },
          })
        ),
      // 3. DJ Day 107: Invalid provider JSON -> HTTP 503 provider_error (malformed_response, retryable=false)
      () =>
        Promise.reject(
          new ApiError(503, "Service Unavailable", {
            ok: false,
            status: "provider_error",
            action_authorization_granted: false,
            error: {
              category: "malformed_response",
              message: "Provider returned non-JSON response",
              retryable: false,
            },
          })
        ),
    ]
    jest.spyOn(ApiClient, "request").mockImplementation(() => {
      structuredCalls += 1
      const next = mockSequence.shift()
      return next ? next() : Promise.resolve({})
    })

    const structuredView = render(
      <AuthProvider initialUser={ALPHA_USER} initialStatus="authenticated" skipInitialCheck>
        <LlmStructuredOutputPanel />
      </AuthProvider>
    )

    await user.type(
      screen.getByLabelText(/Structured Analysis Prompt/i),
      "Check connect timeout vs read timeout vs malformed provider JSON."
    )

    // 1. 503 ConnectTimeout -> LLM Provider Unavailable (HTTP 503)
    await user.click(screen.getByRole("button", { name: /Validate Structured Request/i }))
    let region = await screen.findByRole("region", { name: /Structured LLM validation result/i })
    expect(within(region).getByText("LLM Provider Unavailable (HTTP 503)")).toBeInTheDocument()
    expect(within(region).getByText("HTTP 503")).toBeInTheDocument()
    expect(within(region).getByText(/connection refused, DNS error, or connect timeout/i)).toBeInTheDocument()
    expect(structuredCalls).toBe(1)

    // 2. 504 ReadTimeout -> LLM Generation Timed Out + HTTP 504
    await user.click(screen.getByRole("button", { name: /Validate Structured Request/i }))
    region = await screen.findByRole("region", { name: /Structured LLM validation result/i })
    expect(within(region).getByText("LLM Generation Timed Out")).toBeInTheDocument()
    expect(within(region).getByText("HTTP 504")).toBeInTheDocument()
    expect(structuredCalls).toBe(2)

    // 3. 503 Malformed Provider Response -> distinct non-retryable heading
    await user.click(screen.getByRole("button", { name: /Validate Structured Request/i }))
    region = await screen.findByRole("region", { name: /Structured LLM validation result/i })
    expect(within(region).getByText("Malformed Provider Response (HTTP 503)")).toBeInTheDocument()
    expect(screen.queryByRole("button", { name: /Copy Metadata/i })).not.toBeInTheDocument()
    expect(structuredCalls).toBe(3)
    structuredView.unmount()

    // 4. LlmFoundationStatusPanel distinguishes HTTP 504 from HTTP 503 and hides Retry on 403/422/malformed
    let statusCalls = 0
    const statusQueue = [
      () => Promise.reject(new ApiError(504, "Gateway Timeout")),
      () => Promise.reject(new ApiError(403, "Forbidden")),
    ]
    jest.spyOn(ApiClient, "request").mockImplementation(() => {
      statusCalls += 1
      const next = statusQueue.shift()
      return next ? next() : Promise.resolve({})
    })

    const statusView = render(
      <AuthProvider initialUser={ALPHA_USER} initialStatus="authenticated" skipInitialCheck>
        <LlmFoundationStatusPanel />
      </AuthProvider>
    )
    expect(await screen.findByText("Provider Status Timed Out (HTTP 504)")).toBeInTheDocument()
    expect(screen.getByRole("button", { name: /Try Again/i })).toBeInTheDocument()
    expect(statusCalls).toBe(1)

    await user.click(screen.getByRole("button", { name: /Try Again/i }))
    expect(await screen.findByText("Access Denied")).toBeInTheDocument()
    expect(screen.queryByRole("button", { name: /Try Again/i })).not.toBeInTheDocument()
    expect(screen.queryByRole("link", { name: /Sign In/i })).not.toBeInTheDocument()
    expect(statusCalls).toBe(2)

    // Verify submitLlmStructuredGenerationProvisional never retries on 503/504
    let rawProvCalls = 0
    jest.spyOn(ApiClient, "request").mockImplementation(() => {
      rawProvCalls += 1
      return Promise.reject(new ApiError(504, "Gateway Timeout", { detail: "Read timed out" }))
    })
    const singleAttempt = await submitLlmStructuredGenerationProvisional({
      task: "triage_explanation",
      prompt: "Verify single attempt",
      max_tokens: 128,
      temperature: 0.0,
      allowed_evidence_refs: [],
    })
    expect(rawProvCalls).toBe(1)
    expect(singleAttempt.status).toBe("timeout")
    expect(singleAttempt.httpStatus).toBe(504)
    expect(singleAttempt.action_authorization_granted).toBe(false)
    statusView.unmount()
  })
})
