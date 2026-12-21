import * as React from "react"
import { render, screen, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { LlmStructuredOutputPanel } from "@/features/ai-foundation"
import {
  ApiClient,
  ApiError,
  classifyModelEvidenceCitation,
  clearAuthAccessToken,
  isCitationRejectionIssueType,
  isUnresolvedCitationAliasToken,
  normalizeLlmStructuredGenerationResult,
  setAuthAccessToken,
} from "@/lib/api"

jest.mock("next/navigation", () => ({
  usePathname: () => "/ai-foundation",
  useRouter: () => ({ replace: jest.fn(), push: jest.fn() }),
  useSearchParams: () => new URLSearchParams(),
}))

describe("Day 94 Citation Alias Safety & Structured-Output UI Readiness", () => {
  beforeEach(() => {
    clearAuthAccessToken()
    jest.restoreAllMocks()
  })

  it("distinguishes canonical allowlisted citations, unverified claims, and unresolved alias tokens without client-side alias promotion", async () => {
    const user = userEvent.setup()
    setAuthAccessToken("tok-94-alias", 300)

    expect(isUnresolvedCitationAliasToken("[E1]")).toBe(true)
    expect(isUnresolvedCitationAliasToken("E99")).toBe(true)
    expect(isUnresolvedCitationAliasToken("rag:src-kb:doc-1:chk-0")).toBe(false)

    // Even if "[E1]" were in an allowlist array, client-side classifier never trusts an unresolved alias
    expect(classifyModelEvidenceCitation("[E1]", ["[E1]", "rag:src-kb:doc-1:chk-0"])).toBe(
      "unresolved_alias_rejected"
    )
    expect(classifyModelEvidenceCitation("rag:src-kb:doc-1:chk-0", ["rag:src-kb:doc-1:chk-0"])).toBe(
      "canonical_allowlisted"
    )
    expect(classifyModelEvidenceCitation("rag:other:doc-9:chk-9", ["rag:src-kb:doc-1:chk-0"])).toBe(
      "unverified_claim"
    )

    jest.spyOn(ApiClient, "request").mockResolvedValueOnce({
      ok: true,
      status: "valid_uncertain",
      semantically_verified: true,
      action_authorization_granted: false,
      context_truncated: true,
      retrieval_truncated: false,
      provider: "ollama",
      model: "llama3.2:latest",
      validated_output: {
        schema_version: "1.0.0",
        claim_origin: "llm_advisory",
        assessment: "uncertain",
        insufficient_evidence: true,
        summary: "Advisory review referencing canonical and unresolved tokens.",
        evidence_refs: ["rag:src-kb:doc-1:chk-0", "[E1]", "rag:other:doc-9:chk-9"],
        confidence: 0.4,
        mitre_references: [
          {
            technique_id: "T1110",
            technique_name: "Brute Force",
            supporting_evidence_refs: ["rag:src-kb:doc-1:chk-0", "[E99]"],
          },
        ],
        uncertainty_reason: "Partial context retained after truncation.",
        recommended_next_step: "Inspect logs manually.",
      },
    })

    render(
      <LlmStructuredOutputPanel
        attachedEvidenceRefs={["rag:src-kb:doc-1:chk-0", "[E1]"]}
      />
    )

    await user.type(
      screen.getByLabelText(/Structured Analysis Prompt/i),
      "Verify canonical vs alias citation classification"
    )
    await user.click(screen.getByRole("button", { name: /Validate Structured Request/i }))

    const resultRegion = await screen.findByRole("region", {
      name: /Structured LLM validation result/i,
    })
    expect(
      within(resultRegion).getByText("Syntactic JSON Only — Untrusted Advisory")
    ).toBeInTheDocument()
    expect(
      within(resultRegion).getByText("Action Authorization: Denied (Advisory Only)")
    ).toBeInTheDocument()
    expect(within(resultRegion).queryByText("Semantically Verified")).not.toBeInTheDocument()

    const truncAlert = within(resultRegion).getByRole("alert", {
      name: /Structured output partial evidence truncation warning/i,
    })
    expect(
      within(truncAlert).getByText(/Partial Evidence Warning — Context Truncated Before Generation/i)
    ).toBeInTheDocument()

    const citations = within(resultRegion).getByRole("region", {
      name: /Model-claimed evidence citations/i,
    })
    expect(within(citations).getByText("In Request Allowlist")).toBeInTheDocument()
    expect(within(citations).getByText("Unresolved Alias (Rejected)")).toBeInTheDocument()
    expect(within(citations).getByText("Unattached Claim")).toBeInTheDocument()
    expect(within(citations).getByText("[E99] (Rejected Alias)")).toBeInTheDocument()
    expect(
      within(citations).getByText("rag:src-kb:doc-1:chk-0 (Allowlisted)")
    ).toBeInTheDocument()
  })

  it("displays backend alias/citation rejections as Rejected Citation under Security / Semantic Gate Rejection", async () => {
    const user = userEvent.setup()
    setAuthAccessToken("tok-94-reject", 300)

    expect(isCitationRejectionIssueType("unknown_or_fabricated_alias")).toBe(true)
    expect(isCitationRejectionIssueType("duplicate_alias_citation")).toBe(true)
    expect(isCitationRejectionIssueType("cross_tenant_alias_rejected")).toBe(true)
    expect(isCitationRejectionIssueType("invalid_mitre_technique_syntax")).toBe(true)

    jest.spyOn(ApiClient, "request").mockRejectedValueOnce(
      new ApiError(422, "Unprocessable Entity", {
        ok: false,
        status: "semantic_validation_failed",
        semantically_verified: false,
        action_authorization_granted: false,
        validation_errors: [
          {
            field: "evidence_refs",
            issue_type: "unknown_or_fabricated_alias",
            message: "Citation '[E99]' is not an authorized alias token",
          },
          {
            field: "mitre_references[0].technique_id",
            issue_type: "invalid_mitre_technique_syntax",
            message: "Malformed MITRE ATT&CK identifier '[E1]'",
          },
        ],
        error: {
          category: "schema_validation_failed",
          message: "[unknown_or_fabricated_alias] Citation '[E99]' rejected",
          retryable: false,
        },
      })
    )

    render(<LlmStructuredOutputPanel />)

    await user.type(
      screen.getByLabelText(/Structured Analysis Prompt/i),
      "Inspect rejected citation alias diagnostics"
    )
    await user.click(screen.getByRole("button", { name: /Validate Structured Request/i }))

    expect(await screen.findByText("Security / Semantic Gate Rejection")).toBeInTheDocument()
    expect(screen.getAllByText("Rejected Citation")).toHaveLength(2)
    expect(screen.getByText("unknown_or_fabricated_alias")).toBeInTheDocument()
    expect(screen.getByText("invalid_mitre_technique_syntax")).toBeInTheDocument()
  })

  it("blocks action_authorization_granted=true fail-closed and handles missing citations, 404, 503, and 504 states cleanly", async () => {
    const user = userEvent.setup()
    setAuthAccessToken("tok-94-states", 300)

    const poisonedAuth = normalizeLlmStructuredGenerationResult(
      {
        ok: true,
        status: "valid",
        semantically_verified: false,
        action_authorization_granted: true,
        validated_output: {
          schema_version: "1.0.0",
          claim_origin: "llm_advisory",
          assessment: "uncertain",
          insufficient_evidence: true,
          summary: "Attempted action escalation.",
          evidence_refs: [],
          confidence: 0.2,
          mitre_references: [],
          uncertainty_reason: "Limited evidence",
          recommended_next_step: "Manual check",
        },
      },
      200
    )
    expect(poisonedAuth.ok).toBe(false)
    expect(poisonedAuth.action_authorization_granted).toBe(false)
    expect(poisonedAuth.parsed_output).toBeNull()
    expect(poisonedAuth.unsafe_directives_detected).toContain("unauthorized_action_authorization")

    jest
      .spyOn(ApiClient, "request")
      .mockResolvedValueOnce({
        ok: true,
        status: "valid_uncertain",
        semantically_verified: false,
        action_authorization_granted: false,
        validated_output: {
          schema_version: "1.0.0",
          claim_origin: "llm_advisory",
          assessment: "uncertain",
          insufficient_evidence: true,
          summary: "Insufficient evidence to attribute activity.",
          evidence_refs: [],
          confidence: 0.2,
          mitre_references: [],
          uncertainty_reason: "No supporting alerts.",
          recommended_next_step: "Collect additional host telemetry.",
        },
      })
      .mockRejectedValueOnce(new ApiError(504, "Gateway Timeout", { detail: "Provider timed out" }))
      .mockRejectedValueOnce(
        new ApiError(503, "Service Unavailable", { detail: "LLM feature is disabled" })
      )
      .mockRejectedValueOnce(new ApiError(404, "Not Found", { detail: "Not Found" }))

    render(<LlmStructuredOutputPanel />)

    await user.type(screen.getByLabelText(/Structured Analysis Prompt/i), "Check all states")

    // 1. Missing citations handled cleanly
    await user.click(screen.getByRole("button", { name: /Validate Structured Request/i }))
    expect(
      await screen.findByText(/None \(no cited evidence references\)/i)
    ).toBeInTheDocument()

    // 2. Provider timeout (504)
    await user.click(screen.getByRole("button", { name: /Validate Structured Request/i }))
    expect(await screen.findByText("LLM Generation Timed Out")).toBeInTheDocument()

    // 3. Disabled feature (503)
    await user.click(screen.getByRole("button", { name: /Validate Structured Request/i }))
    expect(await screen.findByText("LLM Feature Disabled")).toBeInTheDocument()

    // 4. Unsupported provisional endpoint (404)
    await user.click(screen.getByRole("button", { name: /Validate Structured Request/i }))
    expect(
      await screen.findByText(/Structured output endpoint pending backend activation \(HTTP 404\)/i)
    ).toBeInTheDocument()
  })
})
