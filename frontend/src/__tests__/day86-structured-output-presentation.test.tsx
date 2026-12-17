import * as React from "react"
import { render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { LlmStructuredOutputPanel } from "@/features/ai-foundation"
import {
  ApiClient,
  clearAuthAccessToken,
  normalizeLlmStructuredGenerationResult,
  setAuthAccessToken,
} from "@/lib/api"

describe("Day 86 Structured-Output Presentation & Isolation", () => {
  beforeEach(() => {
    clearAuthAccessToken()
    jest.restoreAllMocks()
  })

  it("rejects malformed non-object payloads, incomplete empty objects, and nested secret keys fail-closed", () => {
    const nonObj = normalizeLlmStructuredGenerationResult("<html>error</html>")
    expect(nonObj.ok).toBe(false)
    expect(nonObj.status).toBe("invalid_json")
    expect(nonObj.error?.category).toBe("malformed_response")

    const incomplete = normalizeLlmStructuredGenerationResult({})
    expect(incomplete.ok).toBe(false)
    expect(incomplete.status).toBe("rejected")
    expect(incomplete.validation_errors[0]).toMatch(/incomplete or lacked valid status metadata/i)

    const nestedSecret = normalizeLlmStructuredGenerationResult({
      ok: true,
      status: "valid",
      parsed_output: {
        schema_version: "1.0.0",
        claim_origin: "llm_advisory",
        assessment: "uncertain",
        insufficient_evidence: true,
        summary: "Summary text",
        evidence_refs: [],
        uncertainty_reason: "Pending",
        raw_payload: { password: "secret" },
      },
    })
    expect(nestedSecret.ok).toBe(false)
    expect(nestedSecret.status).toBe("invalid_json")
    expect(nestedSecret.parsed_output).toBeNull()
  })

  it("renders explicit empty, loading, timeout, malformed-response, and incomplete UI states", async () => {
    const user = userEvent.setup()
    setAuthAccessToken("tok-86", 300)
    const reqSpy = jest.spyOn(ApiClient, "request")

    render(<LlmStructuredOutputPanel />)

    // Initial explicit empty state
    expect(screen.getByText("No structured output validated in this session")).toBeInTheDocument()

    await user.type(screen.getByLabelText(/Structured Analysis Prompt/i), "Evaluate triage evidence.")

    // Loading state
    let resolveReq!: (v: unknown) => void
    reqSpy.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolveReq = resolve
        })
    )
    await user.click(screen.getByRole("button", { name: /Validate Structured Request/i }))
    expect(screen.getByText("Running controlled structured-output request...")).toBeInTheDocument()
    expect(screen.getByRole("button", { name: /Validating Output/i })).toBeDisabled()

    // Incomplete payload resolution renders clear fallback error inside rejection panel
    resolveReq({})
    expect(await screen.findByText("Schema / Validation Rejection")).toBeInTheDocument()
    expect(screen.getByText(/incomplete or lacked valid status metadata/i)).toBeInTheDocument()

    // Timeout state
    const abortErr = Object.assign(new Error("Request aborted"), { name: "AbortError" })
    reqSpy.mockRejectedValueOnce(abortErr)
    await user.click(screen.getByRole("button", { name: /Validate Structured Request/i }))
    expect(await screen.findByText("Structured Generation Timed Out")).toBeInTheDocument()

    // Thrown malformed response
    reqSpy.mockRejectedValueOnce(new Error("Malformed response from endpoint"))
    await user.click(screen.getByRole("button", { name: /Validate Structured Request/i }))
    expect(await screen.findByText("Malformed Structured Output Response")).toBeInTheDocument()
  })

  it("separates untrusted model output from claimed citations, escapes HTML, and provides zero autonomous actions", async () => {
    const user = userEvent.setup()
    setAuthAccessToken("tok-86", 300)

    jest.spyOn(ApiClient, "request").mockResolvedValueOnce({
      ok: true,
      status: "valid_uncertain",
      semantically_verified: false,
      provider: "ollama",
      model: "llama3.2:1b",
      parsed_output: {
        schema_version: "1.0.0",
        claim_origin: "llm_advisory",
        assessment: "uncertain",
        insufficient_evidence: true,
        summary: "<img src=x onerror=alert(1)> Advisory observation only.",
        evidence_refs: ["rag:src-1:doc-1:chk-0", "rag:unverified:fabricated:chk-9"],
        confidence: 0.35,
        mitre_references: [
          {
            technique_id: "T1110.001",
            technique_name: "Password Guessing",
            supporting_evidence_refs: ["rag:src-1:doc-1:chk-0"],
          },
        ],
        uncertainty_reason: "Corroborating telemetry absent.",
        recommended_next_step: "Inspect Alerts queue manually without automation.",
      },
    })

    render(
      <LlmStructuredOutputPanel attachedEvidenceRefs={["rag:src-1:doc-1:chk-0"]} />
    )

    // Keyboard tab order reaches prompt and submit controls cleanly
    const promptInput = screen.getByLabelText(/Structured Analysis Prompt/i)
    promptInput.focus()
    expect(promptInput).toHaveFocus()
    await user.type(promptInput, "Validate evidence distinction.")
    await user.click(screen.getByRole("button", { name: /Validate Structured Request/i }))

    const modelRegion = await screen.findByRole("region", { name: /Untrusted model generated output/i })
    expect(
      within(modelRegion).getByText(/Untrusted Model Output \(Syntactic Advisory — Not Verified Evidence\)/i)
    ).toBeInTheDocument()
    expect(within(modelRegion).getByText(/<img src=x onerror=alert\(1\)> Advisory observation only\./i)).toBeInTheDocument()
    expect(document.querySelector("img")).toBeNull()

    const evidenceRegion = screen.getByRole("region", { name: /Model-claimed evidence citations/i })
    expect(
      within(evidenceRegion).getByText(/Model-Claimed Evidence Citations \(Requires Independent Verification\)/i)
    ).toBeInTheDocument()
    expect(within(evidenceRegion).getByText("In Request Allowlist")).toBeInTheDocument()
    expect(within(evidenceRegion).getByText("Unattached Claim")).toBeInTheDocument()

    // Ensure zero autonomous execution action buttons exist
    expect(
      screen.queryByRole("button", { name: /execute|block|isolate|remediate|auto/i })
    ).not.toBeInTheDocument()

    await waitFor(() => {
      expect(screen.getByText("Syntactic JSON Only — Untrusted Advisory")).toBeInTheDocument()
    })
  })
})
