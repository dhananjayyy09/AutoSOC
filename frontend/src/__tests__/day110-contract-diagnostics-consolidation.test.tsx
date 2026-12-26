import React from "react"
import { render, screen, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import {
  LlmFoundationStatusPanel,
  LlmStructuredOutputPanel,
  RagContextPanel,
} from "@/features/ai-foundation"
import { AuthProvider } from "@/features/auth"
import {
  ApiClient,
  ApiError,
  clearAuthAccessToken,
  normalizeRagRetrievedChunk,
  setAuthAccessToken,
} from "@/lib/api"
import type { AuthUser } from "@/types"

const ALPHA_USER: AuthUser = {
  user_id: "usr-d110-alpha",
  username: "analyst_alpha",
  email: "analyst_alpha@autosoc.local",
  role: "analyst",
  tenant_id: "tenant-alpha",
  is_active: true,
}

describe("Day 110 — Consolidated Frontend Contract, 7-Class Diagnostics & Error Accessibility [MOCKED / FIXTURE]", () => {
  beforeEach(() => {
    clearAuthAccessToken()
    setAuthAccessToken("tok-day110-alpha", 600)
    jest.restoreAllMocks()
  })

  afterEach(() => {
    clearAuthAccessToken()
    jest.restoreAllMocks()
  })

  it("clearly distinguishes all 7 required states: Provider 503, Provider 504, Invalid 422, Qdrant 503, Empty RAG, Unauthorized 403, and Auth Expiry 401", async () => {
    const user = userEvent.setup()

    // 1. Structured Output Panel: 503 Unavailable vs 504 Timeout vs 422 Invalid vs 403 Unauthorized vs 401 Auth Expiry
    const structuredQueue: Array<() => Promise<unknown>> = [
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
      () =>
        Promise.reject(
          new ApiError(422, "Unprocessable Entity", {
            ok: false,
            status: "semantic_validation_failed",
            action_authorization_granted: false,
            raw_text: "DAY110_RAW_MODEL_OUTPUT_MUST_NEVER_APPEAR",
            error: {
              category: "schema_validation_failed",
              message: "Traceback (most recent call last):\n  File '/app/llm.py', line 10",
              retryable: false,
            },
            validation_errors: [
              {
                field: "uncertainty_reason",
                issue_type: "missing_required_field",
                message: "uncertainty_reason is required when insufficient_evidence is true",
              },
            ],
          })
        ),
      () => Promise.reject(new ApiError(403, "Forbidden", { detail: "Insufficient role" })),
      () => Promise.reject(new ApiError(401, "Unauthorized", { detail: "Token has expired" })),
    ]

    jest.spyOn(ApiClient, "request").mockImplementation(() => {
      const next = structuredQueue.shift()
      return next ? next() : Promise.resolve({})
    })

    const structView = render(
      <AuthProvider initialUser={ALPHA_USER} initialStatus="authenticated" skipInitialCheck>
        <LlmStructuredOutputPanel />
      </AuthProvider>
    )
    await user.type(screen.getByLabelText(/Structured Analysis Prompt/i), "Consolidated 7-state audit.")

    // 1a. Provider unavailable (503) — accessible assertive alert
    await user.click(screen.getByRole("button", { name: /Validate Structured Request/i }))
    let alertEl = await screen.findByRole("alert")
    expect(alertEl).toHaveAttribute("aria-live", "assertive")
    expect(alertEl).toHaveAttribute("aria-atomic", "true")
    expect(within(alertEl).getByText("LLM Provider Unavailable (HTTP 503)")).toBeInTheDocument()

    // 1b. Provider timeout (504)
    await user.click(screen.getByRole("button", { name: /Validate Structured Request/i }))
    alertEl = await screen.findByRole("alert")
    expect(within(alertEl).getByText("LLM Generation Timed Out")).toBeInTheDocument()
    expect(within(alertEl).getByText("HTTP 504")).toBeInTheDocument()

    // 1c. Invalid structured output (422) — zero raw text, zero stack trace, zero Copy/Preview
    await user.click(screen.getByRole("button", { name: /Validate Structured Request/i }))
    alertEl = await screen.findByRole("alert")
    expect(within(alertEl).getByText("Security / Semantic Gate Rejection")).toBeInTheDocument()
    expect(document.body.textContent).not.toContain("DAY110_RAW_MODEL_OUTPUT_MUST_NEVER_APPEAR")
    expect(document.body.textContent).not.toContain("Traceback")
    expect(screen.queryByRole("button", { name: /Copy Metadata/i })).not.toBeInTheDocument()
    expect(screen.queryByText(/Validated JSON Payload Preview/i)).not.toBeInTheDocument()

    // 1d. Unauthorized user (403) — no Retry, no Sign-In link
    await user.click(screen.getByRole("button", { name: /Validate Structured Request/i }))
    expect(await screen.findByText("Access Denied")).toBeInTheDocument()
    expect(screen.queryByRole("button", { name: /Try Again/i })).not.toBeInTheDocument()
    expect(screen.queryByRole("link", { name: /Sign In/i })).not.toBeInTheDocument()

    // 1e. Authentication expiry (401 with expired detail) — distinct from plain 401 & 403, Sign In Again link with reason=session_expired
    await user.click(screen.getByRole("button", { name: /Validate Structured Request/i }))
    expect(await screen.findByText("Authentication Expired (HTTP 401)")).toBeInTheDocument()
    expect(screen.queryByRole("button", { name: /Try Again/i })).not.toBeInTheDocument()
    expect(screen.getByRole("link", { name: /Sign In Again/i })).toHaveAttribute(
      "href",
      "/login?next=%2Fai-foundation&reason=session_expired"
    )
    structView.unmount()

    // 2. RAG Panel: Qdrant unavailable (503) vs Empty retrieval vs Auth Expiry (401)
    const ragQueue: Array<() => Promise<unknown>> = [
      () =>
        Promise.reject(
          new ApiError(503, "Service Unavailable", {
            detail: "Qdrant client is not initialized",
            error_code: "qdrant_unavailable",
          })
        ),
      () =>
        Promise.resolve({
          status: "empty",
          diagnostic_code: "empty_retrieval",
          collection_name: "autosoc_staging_demo_v1",
          query_length: 12,
          top_k_requested: 5,
          result_count: 0,
          results: [],
        }),
      () => Promise.reject(new ApiError(401, "Unauthorized", { detail: "JWT expired" })),
    ]
    jest.spyOn(ApiClient, "request").mockImplementation(() => {
      const next = ragQueue.shift()
      return next ? next() : Promise.resolve({})
    })

    const ragView = render(
      <AuthProvider initialUser={ALPHA_USER} initialStatus="authenticated" skipInitialCheck>
        <RagContextPanel />
      </AuthProvider>
    )
    await user.type(screen.getByLabelText(/Retrieval Query/i), "T1110 query")

    // 2a. Qdrant unavailable (503) with accessible Retry button & assertive alert
    await user.click(screen.getByRole("button", { name: /Retrieve Grounded Context/i }))
    const ragAlert = await screen.findByRole("alert")
    expect(ragAlert).toHaveAttribute("aria-live", "assertive")
    expect(ragAlert).toHaveAttribute("aria-atomic", "true")
    expect(within(ragAlert).getByText("qdrant_unavailable")).toBeInTheDocument()
    const retryRagBtn = within(ragAlert).getByRole("button", { name: /Retry Retrieval/i })

    // 2b. Manual retry -> Explicit empty retrieval (zero fabricated citations)
    await user.click(retryRagBtn)
    expect(await screen.findByText("No matching knowledge chunks")).toBeInTheDocument()
    expect(screen.queryByRole("button", { name: /Attach .* Citation/i })).not.toBeInTheDocument()

    // 2c. Auth expiry (401) -> Authentication Expired (HTTP 401) + Sign In Again link
    await user.click(screen.getByRole("button", { name: /Retrieve Grounded Context/i }))
    expect(await screen.findByText("Authentication Expired (HTTP 401)")).toBeInTheDocument()
    expect(screen.getByRole("link", { name: /Sign In Again/i })).toHaveAttribute(
      "href",
      "/login?next=%2Fai-foundation&reason=session_expired"
    )
    ragView.unmount()

    // 3. Status Panel: Auth expiry (401 expired) clearly separated from 403 and 504
    jest
      .spyOn(ApiClient, "request")
      .mockRejectedValueOnce(new ApiError(401, "Unauthorized", { detail: "Token expired" }))
    const statusView = render(
      <AuthProvider initialUser={ALPHA_USER} initialStatus="authenticated" skipInitialCheck>
        <LlmFoundationStatusPanel />
      </AuthProvider>
    )
    expect(await screen.findByText("Authentication Expired (HTTP 401)")).toBeInTheDocument()
    expect(screen.getByRole("link", { name: /Sign In Again/i })).toHaveAttribute(
      "href",
      "/login?next=%2Fai-foundation&reason=session_expired"
    )
    expect(screen.queryByRole("button", { name: /Try Again/i })).not.toBeInTheDocument()
    statusView.unmount()
  })

  it("handles invalid evidence metadata fail-closed (non-boolean eligibility, non-finite score, provenance gaps) without fabricating citations", () => {
    // Non-boolean is_expired or non-finite score rejected fail-closed as null
    expect(
      normalizeRagRetrievedChunk({
        chunk_id: "chk-bad-1",
        document_id: "doc-bad-1",
        text: "malformed bool",
        score: 0.8,
        is_expired: "false",
      })
    ).toBeNull()
    expect(
      normalizeRagRetrievedChunk({
        chunk_id: "chk-bad-2",
        document_id: "doc-bad-2",
        text: "nan score",
        score: Number.NaN,
      })
    ).toBeNull()

    // Missing optional provenance records explicit provenance_gaps instead of fabricating metadata
    const partial = normalizeRagRetrievedChunk({
      chunk_id: "chk-gap-1",
      document_id: "doc-gap-1",
      text: "Valid text with missing provenance metadata.",
      score: 0.77,
      is_expired: false,
      revoked: false,
      is_untrusted_data: false,
      is_operational_eligible: true,
    })
    expect(partial).not.toBeNull()
    expect(partial?.provenance_gaps).toEqual(
      expect.arrayContaining(["source_id", "title", "domain", "collected_at", "chunk_position"])
    )
    expect(partial?.collected_at).toBeNull()
  })
})
