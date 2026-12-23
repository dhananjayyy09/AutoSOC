import React from "react"
import { render, screen, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { LlmStructuredOutputPanel } from "@/features/ai-foundation"
import { AuthProvider } from "@/features/auth"
import {
  AI_PROVIDER_STATUS_ENDPOINT,
  ApiClient,
  ApiError,
  DEFAULT_LLM_STRUCTURED_TIMEOUT_MS,
  DEFAULT_TIMEOUT_MS,
  LLM_STRUCTURED_GENERATE_ENDPOINT,
  classifyModelEvidenceCitation,
  clearAuthAccessToken,
  fetchLlmProviderStatus,
  isCitationRejectionIssueType,
  isStrictDiv9201CitationAliasToken,
  isUnresolvedCitationAliasToken,
  normalizeLlmStructuredGenerationResult,
  sanitizeOperationalText,
  setAuthAccessToken,
  submitLlmStructuredGenerationProvisional,
  validateLlmStructuredRequestPayload,
} from "@/lib/api"
import type { AuthUser } from "@/types"

const ALPHA_USER: AuthUser = {
  user_id: "usr-d103-alpha",
  username: "analyst_alpha",
  email: "analyst_alpha@autosoc.local",
  role: "analyst",
  tenant_id: "tenant-alpha",
  is_active: true,
}

function buildSyntheticCredentials(): Record<string, string> {
  return {
    openai_like: ["sk", "synthetic", "day103", "AbCdEf123456"].join("-"),
    github_pat: ["ghp", "A1b2C3d4E5f6G7h8I9j0K1l2"].join("_"),
    aws_key: ["AKIA", "0123456789ABCDEF"].join(""),
    google_key: ["AIza", "SyDay103SyntheticKeyValue0123456789ABCD"].join(""),
    slack_token: ["xoxb", "1234567890", "abcdefghijkl"].join("-"),
    gitlab_token: ["glpat", "AbCdEfGh12345678"].join("-"),
    jwt_token: [
      "eyJhbGciOiJIUzI1NiJ9",
      "eyJzdWIiOiJ1c2VyMTAzIn0",
      "c2lnbmF0dXJlMTIzNDU2",
    ].join("."),
    pem_block: ["-----BEGIN", "PRIVATE", "KEY-----"].join(" "),
  }
}

describe("Day 103 — Frontend API & Security Contract Alignment (DIV-92-01, SEC-ECHO-96-01, HTTP Matrix) [MOCKED / FIXTURE]", () => {
  beforeEach(() => {
    clearAuthAccessToken()
    setAuthAccessToken("tok-day103-alpha", 600)
    jest.restoreAllMocks()
  })

  afterEach(() => {
    clearAuthAccessToken()
    jest.restoreAllMocks()
  })

  it("preserves DEFAULT_TIMEOUT_MS=10_000 and DEFAULT_LLM_STRUCTURED_TIMEOUT_MS=65_000 and classifies HTTP 200/401/403/422/503/504 accurately", async () => {
    expect(DEFAULT_TIMEOUT_MS).toBe(10_000)
    expect(DEFAULT_LLM_STRUCTURED_TIMEOUT_MS).toBe(65_000)

    const statusSpy = jest.spyOn(ApiClient, "request").mockResolvedValueOnce({
      enabled: true,
      configured: true,
      provider: "ollama",
      model: "llama3.2:1b",
      status: "unavailable",
      available: false,
      provider_available: false,
      inference_verified: false,
    })
    await fetchLlmProviderStatus()
    expect(statusSpy).toHaveBeenCalledWith(
      AI_PROVIDER_STATUS_ENDPOINT,
      expect.objectContaining({ method: "GET" }),
      undefined
    )

    const validPayload = {
      task: "triage_explanation" as const,
      prompt: "Analyze T1110.001 evidence strictly from attached records.",
      max_tokens: 256,
      temperature: 0.0,
      allowed_evidence_refs: ["rag:src-kb:doc-1:chk-1"],
      response_schema_name: "LLMSecurityAnalysisOutput",
    }

    // 200 Validated output
    jest.spyOn(ApiClient, "request").mockResolvedValueOnce({
      ok: true,
      status: "valid",
      semantically_verified: true,
      action_authorization_granted: false,
      validated_output: {
        schema_version: "1.0.0",
        claim_origin: "llm_advisory",
        assessment: "suspicious_activity",
        insufficient_evidence: false,
        summary: "Correlated failed SSH logins from attached record.",
        evidence_refs: ["rag:src-kb:doc-1:chk-1"],
        confidence: 0.72,
        mitre_references: [],
        uncertainty_reason: null,
        recommended_next_step: "Verify source host logs manually.",
      },
    })
    const res200 = await submitLlmStructuredGenerationProvisional(validPayload)
    expect(ApiClient.request).toHaveBeenLastCalledWith(
      LLM_STRUCTURED_GENERATE_ENDPOINT,
      expect.objectContaining({ method: "POST" }),
      65_000
    )
    expect(res200.ok).toBe(true)
    expect(res200.httpStatus).toBe(200)
    expect(res200.action_authorization_granted).toBe(false)
    expect(res200.semantically_verified).toBe(false)
    expect(res200.parsed_output).not.toBeNull()

    // 401 Authentication failure rethrows ApiError(401)
    jest.spyOn(ApiClient, "request").mockRejectedValueOnce(new ApiError(401, "Unauthorized"))
    await expect(submitLlmStructuredGenerationProvisional(validPayload)).rejects.toMatchObject({
      status: 401,
    })

    // 403 Permission denied rethrows ApiError(403)
    jest.spyOn(ApiClient, "request").mockRejectedValueOnce(new ApiError(403, "Forbidden"))
    await expect(submitLlmStructuredGenerationProvisional(validPayload)).rejects.toMatchObject({
      status: 403,
    })

    // 422 FastAPI/Pydantic `{ message, errors }` envelope (e.g., cross-tenant tenant_id conflict)
    jest.spyOn(ApiClient, "request").mockRejectedValueOnce(
      new ApiError(422, "Unprocessable Entity", {
        message: "Validation error",
        errors: [
          {
            field: "body -> tenant_id",
            message: "Requested tenant_id conflicts with authenticated principal tenant boundary",
            type: "value_error",
          },
        ],
      })
    )
    const res422FastApi = await submitLlmStructuredGenerationProvisional(validPayload)
    expect(res422FastApi.ok).toBe(false)
    expect(res422FastApi.httpStatus).toBe(422)
    expect(res422FastApi.status).toBe("schema_validation_failed")
    expect(res422FastApi.action_authorization_granted).toBe(false)
    expect(res422FastApi.parsed_output).toBeNull()
    expect(res422FastApi.raw_json_preview).toBeNull()
    expect(res422FastApi.validation_error_details).toEqual([
      {
        field: "body -> tenant_id",
        issue_type: "value_error",
        message: "Requested tenant_id conflicts with authenticated principal tenant boundary",
      },
    ])

    // 503 Service unavailable
    jest.spyOn(ApiClient, "request").mockRejectedValueOnce(
      new ApiError(503, "Service Unavailable", { detail: "Provider offline" })
    )
    const res503 = await submitLlmStructuredGenerationProvisional(validPayload)
    expect(res503.ok).toBe(false)
    expect(res503.httpStatus).toBe(503)
    expect(res503.status).toBe("unavailable")
    expect(res503.action_authorization_granted).toBe(false)
    expect(res503.parsed_output).toBeNull()
    expect(res503.raw_json_preview).toBeNull()

    // 504 Timeout
    jest.spyOn(ApiClient, "request").mockRejectedValueOnce(
      new ApiError(504, "Gateway Timeout", { detail: "Upstream provider timed out" })
    )
    const res504 = await submitLlmStructuredGenerationProvisional(validPayload)
    expect(res504.ok).toBe(false)
    expect(res504.httpStatus).toBe(504)
    expect(res504.status).toBe("timeout")
    expect(res504.action_authorization_granted).toBe(false)
    expect(res504.parsed_output).toBeNull()
    expect(res504.raw_json_preview).toBeNull()
  })

  it("enforces DIV-92-01 strict citation alias validation, rejects malformed/Unicode aliases, and recognizes all Day 103 citation rejection codes", async () => {
    const user = userEvent.setup()

    // Exact DIV-92-01 v1.0.0 syntax check (diagnostic only — never promotes client-side)
    expect(isStrictDiv9201CitationAliasToken("[E1]")).toBe(true)
    expect(isStrictDiv9201CitationAliasToken("[E999]")).toBe(true)
    for (const invalidStrict of [
      "E1",
      "[e1]",
      " [E1] ",
      "[E0]",
      "[E01]",
      "[E1000]",
      "[E\u0661]",
      "[E\uff11]",
      "rag:src-kb:doc-1:chk-1",
    ]) {
      expect(isStrictDiv9201CitationAliasToken(invalidStrict)).toBe(false)
    }

    // All strict and malformed alias-like tokens must be classified as unresolved_alias_rejected
    for (const aliasToken of [
      "[E1]",
      "[E999]",
      "E1",
      "[e1]",
      " [E1] ",
      "[E0]",
      "[E01]",
      "[E1000]",
      "[E\u0661]",
      "[E\uff11]",
    ]) {
      expect(isUnresolvedCitationAliasToken(aliasToken)).toBe(true)
      expect(classifyModelEvidenceCitation(aliasToken, [aliasToken])).toBe(
        "unresolved_alias_rejected"
      )
    }
    expect(isUnresolvedCitationAliasToken("rag:src-kb:doc-1:chk-1")).toBe(false)
    expect(
      classifyModelEvidenceCitation("rag:src-kb:doc-1:chk-1", ["rag:src-kb:doc-1:chk-1"])
    ).toBe("canonical_allowlisted")

    // All Day 103 DIV-92-01 DJ + Pranjal citation rejection issue codes recognized
    const day103IssueCodes = [
      "alias_registry_not_yet_valid",
      "alias_registry_expired",
      "alias_request_scope_mismatch",
      "alias_tenant_scope_mismatch",
      "invalid_alias_ttl",
      "invalid_alias_clock",
      "duplicate_alias_registration",
      "duplicate_evidence_citation",
      "canonical_ref_not_allowed_in_alias_mode",
      "cross_tenant_bundle",
      "cross_tenant_chunk",
      "malformed_evidence_ref_list",
      "day12_contract:invalid_identifier",
    ]
    for (const code of day103IssueCodes) {
      expect(isCitationRejectionIssueType(code)).toBe(true)
    }

    // Verify UI displays Rejected Citation badge and hides preview/copy on DIV-92-01 422 response
    jest.spyOn(ApiClient, "request").mockRejectedValueOnce(
      new ApiError(422, "Unprocessable Entity", {
        ok: false,
        status: "semantic_validation_failed",
        action_authorization_granted: false,
        raw_text: "MUST_NOT_APPEAR_DIV9201_RAW",
        validation_errors: [
          {
            field: "evidence_refs",
            issue_type: "alias_registry_not_yet_valid",
            message: "Evidence alias registry timestamp is not yet valid.",
          },
          {
            field: "evidence_refs",
            issue_type: "canonical_ref_not_allowed_in_alias_mode",
            message: "Canonical reference rejected at index 0.",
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
      "Verify DIV-92-01 rejection handling."
    )
    await user.click(screen.getByRole("button", { name: /Validate Structured Request/i }))

    const resultRegion = await screen.findByRole("region", {
      name: /Structured LLM validation result/i,
    })
    expect(within(resultRegion).getByText("Security / Semantic Gate Rejection")).toBeInTheDocument()
    expect(within(resultRegion).getAllByText("Rejected Citation")).toHaveLength(2)
    expect(within(resultRegion).getByText("alias_registry_not_yet_valid")).toBeInTheDocument()
    expect(
      within(resultRegion).getByText("canonical_ref_not_allowed_in_alias_mode")
    ).toBeInTheDocument()
    expect(document.body.textContent).not.toContain("MUST_NOT_APPEAR_DIV9201_RAW")
    expect(screen.queryByRole("button", { name: /Copy Metadata/i })).not.toBeInTheDocument()
    expect(screen.queryByText(/Validated JSON Payload Preview/i)).not.toBeInTheDocument()
  })

  it("enforces TYPE-COERCE-101-01 strict boolean checks and blocks/redacts all 8 SEC-ECHO-96-01 synthetic credential formats", () => {
    // TYPE-COERCE-101-01: all 8 non-boolean values for insufficient_evidence must fail closed
    for (const badBool of ["true", "false", "maybe", null, 0, 1, [false], { flag: false }]) {
      const res = normalizeLlmStructuredGenerationResult(
        {
          ok: true,
          status: "valid",
          action_authorization_granted: false,
          raw_text: '{"insufficient_evidence":"bad"}',
          validated_output: {
            schema_version: "1.0.0",
            claim_origin: "llm_advisory",
            assessment: "suspicious_activity",
            insufficient_evidence: badBool,
            summary: "Should be rejected by strict bool check.",
            evidence_refs: [],
            confidence: 0.4,
            mitre_references: [],
            uncertainty_reason: null,
            recommended_next_step: "Check logs.",
          },
        },
        200
      )
      expect(res.ok).toBe(false)
      expect(res.parsed_output).toBeNull()
      expect(res.raw_json_preview).toBeNull()
      expect(res.action_authorization_granted).toBe(false)
    }

    // SEC-ECHO-96-01: all 8 synthetic credential formats blocked in prompt submission AND redacted in error text
    const creds = buildSyntheticCredentials()
    for (const [label, secretVal] of Object.entries(creds)) {
      const promptCheck = validateLlmStructuredRequestPayload({
        task: "triage_explanation",
        prompt: `Inspect suspicious log line containing ${secretVal} right now.`,
        max_tokens: 128,
        temperature: 0.0,
        allowed_evidence_refs: [],
      })
      expect(promptCheck.ok).toBe(false)

      const scrubbed = sanitizeOperationalText(`Backend error leaked ${secretVal}`, 256) ?? ""
      expect(scrubbed).not.toContain(secretVal)

      const normalizedErr = normalizeLlmStructuredGenerationResult(
        {
          ok: false,
          status: "semantic_validation_failed",
          action_authorization_granted: false,
          error: {
            category: "validation_error",
            message: `Rejected ${label} value ${secretVal}`,
            retryable: false,
          },
          validation_errors: [
            {
              field: "evidence_refs",
              issue_type: "invalid_citation_attribution",
              message: `Token ${secretVal} rejected`,
            },
          ],
        },
        422
      )
      expect(normalizedErr.error?.message ?? "").not.toContain(secretVal)
      expect(normalizedErr.validation_errors.join(" ")).not.toContain(secretVal)
      expect(normalizedErr.raw_json_preview).toBeNull()
      expect(normalizedErr.parsed_output).toBeNull()
    }
  })
})
