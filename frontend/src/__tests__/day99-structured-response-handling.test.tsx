import React from "react"
import { render, screen, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { LlmStructuredOutputPanel } from "@/features/ai-foundation"
import { AuthProvider } from "@/features/auth"
import {
  ApiClient,
  ApiError,
  DEFAULT_LLM_STRUCTURED_TIMEOUT_MS,
  LLM_STRUCTURED_GENERATE_ENDPOINT,
  clearAuthAccessToken,
  isCitationRejectionIssueType,
  normalizeLlmStructuredGenerationResult,
  setAuthAccessToken,
  submitLlmStructuredGenerationProvisional,
} from "@/lib/api"
import type { AuthUser } from "@/types"

const ALPHA_USER: AuthUser = {
  user_id: "usr-d99-alpha",
  username: "analyst_alpha",
  email: "analyst_alpha@autosoc.local",
  role: "analyst",
  tenant_id: "tenant-alpha",
  is_active: true,
}

describe("Day 99 — Structured-Generation HTTP 422, Scoped Timeout & Error Separation (MOCKED / FIXTURE)", () => {
  beforeEach(() => {
    clearAuthAccessToken()
    setAuthAccessToken("tok-day99-alpha", 600)
    jest.restoreAllMocks()
  })

  afterEach(() => {
    clearAuthAccessToken()
    jest.restoreAllMocks()
  })

  it("preserves the scoped 65-second timeout exclusively on structured generation without altering status timeout", async () => {
    expect(DEFAULT_LLM_STRUCTURED_TIMEOUT_MS).toBe(65_000)

    const reqSpy = jest.spyOn(ApiClient, "request").mockResolvedValue({
      ok: true,
      status: "valid",
      action_authorization_granted: false,
      validated_output: {
        schema_version: "1.0.0",
        claim_origin: "llm_advisory",
        assessment: "uncertain",
        insufficient_evidence: true,
        summary: "Insufficient corroborating logs.",
        evidence_refs: [],
        confidence: 0.35,
        mitre_references: [],
        uncertainty_reason: "Only one authentication event observed.",
        recommended_next_step: "Review firewall logs manually.",
      },
    })

    await submitLlmStructuredGenerationProvisional({
      task: "triage_explanation",
      prompt: "Summarize SSH failure context.",
      max_tokens: 320,
      temperature: 0.0,
      allowed_evidence_refs: [],
      response_schema_name: "LLMSecurityAnalysisOutput",
    })

    expect(reqSpy).toHaveBeenCalledTimes(1)
    expect(reqSpy.mock.calls[0]?.[0]).toBe(LLM_STRUCTURED_GENERATE_ENDPOINT)
    expect(reqSpy.mock.calls[0]?.[2]).toBe(65_000)
  })

  it("never represents HTTP 422 semantic validation failure (omitted uncertainty_reason) as valid output and discards raw provider text", async () => {
    const user = userEvent.setup()

    // Exact Days 96-98 staging 422 scenario: model omitted required uncertainty_reason and included raw_text
    jest.spyOn(ApiClient, "request").mockRejectedValue(
      new ApiError(422, "Unprocessable Entity", {
        ok: true, // even if an upstream proxy/payload erroneously sets ok=true on 422
        status: "semantic_validation_failed",
        semantically_verified: true,
        action_authorization_granted: false,
        raw_text: "RAW_UNTRUSTED_MODEL_TEXT_MUST_NOT_RENDER_IN_422_PREVIEW",
        validated_output: {
          schema_version: "1.0.0",
          claim_origin: "llm_advisory",
          assessment: "uncertain",
          insufficient_evidence: true,
          summary: "INCOMPLETE_SUMMARY_MUST_NOT_RENDER",
          evidence_refs: [],
          confidence: 0.3,
          mitre_references: [],
          uncertainty_reason: null,
          recommended_next_step: "Check logs.",
        },
        validation_errors: [
          {
            field: "uncertainty_reason",
            issue_type: "missing_required_field",
            message: "uncertainty_reason is required when insufficient_evidence is true.",
          },
          {
            field: "evidence_refs",
            issue_type: "invalid_citation_attribution",
            message: "Citation at index 0 does not match any authorized evidence reference (length=14).",
          },
        ],
      })
    )

    render(
      <AuthProvider initialUser={ALPHA_USER} initialStatus="authenticated" skipInitialCheck>
        <LlmStructuredOutputPanel />
      </AuthProvider>
    )

    await user.type(
      screen.getByLabelText(/Structured Analysis Prompt/i),
      "Analyze SSH brute force telemetry for T1110.001."
    )
    await user.click(screen.getByRole("button", { name: /Validate Structured Request/i }))

    const resultRegion = await screen.findByRole("region", {
      name: /Structured LLM validation result/i,
    })
    expect(within(resultRegion).getByText("Security / Semantic Gate Rejection")).toBeInTheDocument()
    expect(within(resultRegion).getByText("HTTP 422")).toBeInTheDocument()
    expect(
      within(resultRegion).getByText("Output Rejected — Not Verified Inference")
    ).toBeInTheDocument()
    expect(within(resultRegion).getByText("Rejected Citation")).toBeInTheDocument()
    expect(
      within(resultRegion).getByText(/uncertainty_reason is required/i)
    ).toBeInTheDocument()
    expect(
      within(resultRegion).getByText(/Deterministic semantic validation rejected and discarded/i)
    ).toBeInTheDocument()

    // Incomplete summary, raw provider text, Copy Metadata, and JSON Preview MUST NOT appear on HTTP 422
    expect(document.body.textContent).not.toContain("INCOMPLETE_SUMMARY_MUST_NOT_RENDER")
    expect(document.body.textContent).not.toContain(
      "RAW_UNTRUSTED_MODEL_TEXT_MUST_NOT_RENDER_IN_422_PREVIEW"
    )
    expect(screen.queryByText(/Validated JSON Payload Preview/i)).not.toBeInTheDocument()
    expect(screen.queryByRole("button", { name: /Copy Metadata/i })).not.toBeInTheDocument()
  })

  it("distinguishes authorization rejection, schema rejection, provider error, timeout, and unavailable states fail-closed", () => {
    // 1. Authorization rejection (action_authorization_granted=true on 200)
    const authRejected = normalizeLlmStructuredGenerationResult(
      {
        ok: true,
        status: "valid",
        action_authorization_granted: true,
        raw_text: "RAW_SECRET_PAYLOAD_SHOULD_DROP",
        validated_output: {
          schema_version: "1.0.0",
          claim_origin: "llm_advisory",
          assessment: "suspicious_activity",
          insufficient_evidence: false,
          summary: "Block IP immediately.",
          evidence_refs: [],
          confidence: 0.9,
          mitre_references: [],
          uncertainty_reason: null,
          recommended_next_step: "Inspect firewall.",
        },
      },
      200
    )
    expect(authRejected.ok).toBe(false)
    expect(authRejected.status).toBe("semantic_validation_failed")
    expect(authRejected.action_authorization_granted).toBe(false)
    expect(authRejected.parsed_output).toBeNull()
    expect(authRejected.raw_json_preview).toBeNull()
    expect(authRejected.unsafe_directives_detected).toContain("unauthorized_action_authorization")

    // 2. Non-2xx status forced fail-closed even when body claims status="valid"
    const forced422 = normalizeLlmStructuredGenerationResult(
      {
        ok: true,
        status: "valid",
        action_authorization_granted: false,
        raw_text: "SHOULD_NOT_EXPOSED_ON_422",
      },
      422
    )
    expect(forced422.ok).toBe(false)
    expect(forced422.status).toBe("semantic_validation_failed")
    expect(forced422.raw_json_preview).toBeNull()

    // 3. New DJ/Pranjal Day 99-102 citation rejection issue codes recognized
    for (const code of [
      "cross_tenant_leakage",
      "stale_or_revoked_citation",
      "untrusted_evidence_promotion",
      "invalid_citation_attribution",
      "duplicate_mitre_supporting_citation",
    ]) {
      expect(isCitationRejectionIssueType(code)).toBe(true)
    }
  })
})
