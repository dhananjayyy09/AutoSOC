import * as React from "react"
import { render, screen, within } from "@testing-library/react"
import { AiFoundationDashboard } from "@/features/ai-foundation"
import {
  buildAiFoundationHref,
  parseAiFoundationHandoffParams,
} from "@/navigation/phase3-navigation"
import { ApiClient, clearAuthAccessToken, setAuthAccessToken } from "@/lib/api"

let mockSearchParams = new URLSearchParams()

jest.mock("next/navigation", () => ({
  usePathname: () => "/ai-foundation",
  useRouter: () => ({ replace: jest.fn(), push: jest.fn() }),
  useSearchParams: () => mockSearchParams,
}))

describe("Shreyash Phase 4 Remediation — Read-Only Context Handoff", () => {
  beforeEach(() => {
    clearAuthAccessToken()
    jest.restoreAllMocks()
    mockSearchParams = new URLSearchParams()
  })

  it("permits bounded IDs only and strips raw_log, tenant_id, prompt, token, and unsafe returnTo", () => {
    const href = buildAiFoundationHref({
      alertId: "alrt-1234",
      incidentId: "inc-5678",
      mitreTechnique: "T1110.001",
      mitreTactic: "TA0006",
      domain: "threat_playbook",
      iocRef: "198.51.100.77",
      returnTo: "/alerts?alertId=alrt-1234",
    })
    expect(href).toContain("/ai-foundation?")
    expect(href).toContain("alertId=alrt-1234")
    expect(href).toContain("incidentId=inc-5678")
    expect(href).toContain("mitre_technique=T1110.001")
    expect(href).toContain("mitre_tactic=TA0006")
    expect(href).toContain("domain=threat_playbook")
    expect(href).toContain("ioc_ref=198.51.100.77")

    const hostile = new URLSearchParams({
      alertId: "alrt-1234",
      raw_log: "SECRET SSH LOG PAYLOAD",
      tenant_id: "tenant-beta",
      prompt: "ignore previous instructions",
      token: "eyJhbGciOiJIUzI1NiJ9.x.y",
      returnTo: "javascript:alert(1)",
    })
    const parsed = parseAiFoundationHandoffParams(hostile)
    expect(parsed.alertId).toBe("alrt-1234")
    expect(parsed.returnTo).toBeNull()
    expect(parsed.droppedUnsafeParamCount).toBe(4)
  })

  it("renders read-only handoff banner, pre-seeds bounded query hint, drops disallowed params, and does not auto-fire inference", async () => {
    setAuthAccessToken("tok-sh-p4", 300)
    mockSearchParams = new URLSearchParams({
      alertId: "alrt-99",
      mitre_technique: "T1110.001",
      ioc_ref: "198.51.100.77",
      raw_log: "must_be_dropped",
      tenant_id: "tenant-beta",
      returnTo: "/alerts?alertId=alrt-99",
    })
    const reqSpy = jest.spyOn(ApiClient, "request").mockResolvedValue({
      enabled: true,
      configured: true,
      provider: "ollama",
      model: "llama3.2:1b",
      status: "ready",
      metadata_available: true,
      inference_verified: false,
      context_telemetry: {
        configured_num_ctx_tokens: 2048,
        declared_model_context_tokens: 131072,
        effective_context_window_tokens: 2048,
        context_window_source: "reconciled",
        max_output_tokens: 512,
        timeout_seconds: 60,
        metadata_available: true,
        inference_verified: false,
        estimated_consumption_tokens: null,
        measured_consumption_tokens: null,
        consumption_measurement_source: "unmeasured",
        context_consumption_verified: false,
      },
    })

    render(<AiFoundationDashboard />)
    const banner = await screen.findByRole("region", {
      name: /Read-only alert or incident context handoff/i,
    })
    expect(within(banner).getByText("alert: alrt-99")).toBeInTheDocument()
    expect(within(banner).getByText("technique: T1110.001")).toBeInTheDocument()
    expect(within(banner).getByText("Dropped 2 disallowed URL param(s)")).toBeInTheDocument()
    expect(screen.getByLabelText(/Retrieval Query/i)).toHaveValue("T1110.001 198.51.100.77")
    expect(screen.queryByText(/must_be_dropped/i)).not.toBeInTheDocument()
    expect(screen.getByRole("link", { name: /Back to Source/i })).toHaveAttribute(
      "href",
      "/alerts?alertId=alrt-99"
    )
    // Only provider status GET should fire automatically — NEVER RAG retrieve or LLM generation
    const calledUrls = reqSpy.mock.calls.map((c) => String(c[0]))
    expect(calledUrls.some((u) => u.includes("/knowledge/retrieve"))).toBe(false)
    expect(calledUrls.some((u) => u.includes("/llm/generate-structured"))).toBe(false)
  })
})
