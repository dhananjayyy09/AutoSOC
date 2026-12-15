import * as React from "react"
import { render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { AiFoundationDashboard } from "@/features/ai-foundation"
import { AuthProvider, ProtectedRouteGuard, useAuth } from "@/features/auth"
import { Sidebar } from "@/components/layout/sidebar"
import {
  AI_PROVIDER_STATUS_ENDPOINT,
  AUTH_LOGIN_ENDPOINT,
  AUTH_LOGOUT_ENDPOINT,
  AUTH_ME_ENDPOINT,
  KNOWLEDGE_RETRIEVE_ENDPOINT,
  LLM_STRUCTURED_GENERATE_ENDPOINT,
  clearAuthAccessToken,
} from "@/lib/api"

const mockReplace = jest.fn()
let mockPathname = "/ai-foundation"

jest.mock("next/navigation", () => ({
  usePathname: () => mockPathname,
  useRouter: () => ({ replace: mockReplace, push: jest.fn() }),
  useSearchParams: () => new URLSearchParams(),
}))

function TenantSwitchTestHarness() {
  const { user, login, logout } = useAuth()
  return (
    <div>
      <span data-testid="active-tenant">{user?.tenant_id ?? "none"}</span>
      <button type="button" onClick={() => void logout()}>
        Trigger Logout
      </button>
      <button
        type="button"
        onClick={() => void login({ username: "analyst_beta", password: "valid-password" })}
      >
        Switch To Beta
      </button>
      <AiFoundationDashboard />
    </div>
  )
}

describe("Day 81 AI Foundation Tenant Lifecycle, Protected Route & A11y Regression", () => {
  const originalFetch = global.fetch

  beforeEach(() => {
    clearAuthAccessToken()
    mockReplace.mockReset()
    mockPathname = "/ai-foundation"
    jest.restoreAllMocks()
  })

  afterEach(() => {
    global.fetch = originalFetch
  })

  it("redirects unauthenticated visitors on /ai-foundation via ProtectedRouteGuard to /login?next=%2Fai-foundation", async () => {
    global.fetch = jest.fn().mockResolvedValueOnce({
      ok: false,
      status: 401,
      statusText: "Unauthorized",
      headers: { get: () => "application/json" },
      json: async () => ({ detail: "Unauthorized" }),
    }) as unknown as typeof fetch

    render(
      <AuthProvider>
        <ProtectedRouteGuard>
          <AiFoundationDashboard />
        </ProtectedRouteGuard>
      </AuthProvider>
    )

    await waitFor(() => {
      expect(mockReplace).toHaveBeenCalledWith("/login?next=%2Fai-foundation")
    })
  })

  it("purges AI status, RAG chunks, and structured output across logout and in-place tenant switches with zero client spoofing headers", async () => {
    const user = userEvent.setup()
    let activeTenant: "tenant-alpha" | "tenant-beta" = "tenant-alpha"
    const recordedCalls: Array<{ url: string; headers: Record<string, string> }> = []

    global.fetch = jest.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input.toString()
      const headers = (init?.headers ?? {}) as Record<string, string>
      recordedCalls.push({ url, headers })

      const jsonResp = (status: number, body: unknown) => ({
        ok: status >= 200 && status < 300,
        status,
        statusText: status === 200 ? "OK" : "Error",
        headers: { get: () => "application/json" },
        json: async () => body,
        text: async () => JSON.stringify(body),
      })

      if (url.endsWith(AUTH_ME_ENDPOINT)) {
        return jsonResp(200, {
          user_id: activeTenant === "tenant-alpha" ? "usr-a" : "usr-b",
          username: activeTenant === "tenant-alpha" ? "analyst_alpha" : "analyst_beta",
          role: "analyst",
          tenant_id: activeTenant,
          is_active: true,
        })
      }
      if (url.endsWith(AUTH_LOGIN_ENDPOINT)) {
        activeTenant = "tenant-beta"
        return jsonResp(200, {
          access_token: "beta-jwt-token",
          token_type: "bearer",
          expires_in: 900,
          user: {
            user_id: "usr-b",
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
        return jsonResp(200, {
          enabled: true,
          configured: true,
          provider: "ollama",
          model: activeTenant === "tenant-alpha" ? "llama3.2:1b" : "qwen2.5:3b",
          status: "ready",
          available: true,
        })
      }
      if (url.endsWith(KNOWLEDGE_RETRIEVE_ENDPOINT)) {
        return jsonResp(200, {
          status: "success",
          collection_name: "autosoc_knowledge_v1",
          query_length: 10,
          top_k_requested: 5,
          result_count: 1,
          results: [
            {
              chunk_id: "chk-a1",
              document_id: "doc-alpha-secret",
              source_id: "src-a",
              title: "Alpha Only Advisory",
              domain: "detection_guidance",
              tenant_id: "tenant-alpha",
              chunk_index: 0,
              total_chunks: 1,
              score: 0.9,
              text: "Tenant Alpha restricted SSH detail.",
              mitre_tactics: [],
              mitre_techniques: [],
              ioc_refs: [],
              tags: [],
              collected_at: "2026-12-15T09:00:00Z",
              is_expired: false,
              revoked: false,
              is_untrusted_data: false,
              is_operational_eligible: true,
            },
          ],
        })
      }
      if (url.endsWith(LLM_STRUCTURED_GENERATE_ENDPOINT)) {
        return jsonResp(200, {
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
            summary: "Alpha Secret Summary",
            evidence_refs: ["rag:src-a:doc-alpha-secret:chk-a1"],
            uncertainty_reason: "Alpha pending context.",
          },
        })
      }
      return jsonResp(404, {})
    }) as unknown as typeof fetch

    render(
      <AuthProvider>
        <Sidebar />
        <TenantSwitchTestHarness />
      </AuthProvider>
    )

    // Sidebar marks AI Foundation active
    const aiLink = screen.getByRole("link", { name: /^AI Foundation$/i })
    expect(aiLink).toHaveAttribute("aria-current", "page")
    expect(aiLink).toHaveAttribute("href", "/ai-foundation")

    // Populate Tenant Alpha RAG context and structured output
    await waitFor(() => expect(screen.getByTestId("active-tenant")).toHaveTextContent("tenant-alpha"))
    await waitFor(() => expect(screen.getByText("llama3.2:1b")).toBeInTheDocument())
    await user.type(screen.getByLabelText(/Retrieval Query/i), "alpha sshd")
    await user.click(screen.getByRole("button", { name: /Retrieve Grounded Context/i }))
    expect(await screen.findByText("Alpha Only Advisory")).toBeInTheDocument()

    await user.click(screen.getByRole("button", { name: /Attach 1 Citation Ref/i }))
    await user.type(screen.getByLabelText(/Structured Analysis Prompt/i), "Analyze alpha")
    await user.click(screen.getByRole("button", { name: /Validate Structured Request/i }))
    expect(await screen.findByText("Alpha Secret Summary")).toBeInTheDocument()

    // In-place tenant switch to Beta must wipe Alpha chunks, prompts, outputs, and update model
    await user.click(screen.getByRole("button", { name: /Switch To Beta/i }))
    await waitFor(() => expect(screen.getByTestId("active-tenant")).toHaveTextContent("tenant-beta"))
    await waitFor(() => expect(screen.getByText("qwen2.5:3b")).toBeInTheDocument())
    expect(screen.queryByText("Alpha Only Advisory")).not.toBeInTheDocument()
    expect(screen.queryByText("Alpha Secret Summary")).not.toBeInTheDocument()
    expect(screen.getByLabelText(/Structured Analysis Prompt/i)).toHaveValue("")
    expect(screen.getByLabelText(/Allowed Evidence Citations/i)).toHaveValue("")

    // Logout must wipe AI provider status cleanly and emit zero client spoofing headers
    await user.click(screen.getByRole("button", { name: /Trigger Logout/i }))
    await waitFor(() => expect(screen.getByTestId("active-tenant")).toHaveTextContent("none"))
    expect(screen.queryByText("qwen2.5:3b")).not.toBeInTheDocument()

    const statusCard = screen.getByLabelText("AI foundation provider status")
    expect(
      within(statusCard).getByText("LLM provider readiness has not been checked in this session.")
    ).toBeInTheDocument()

    for (const call of recordedCalls) {
      const lowerKeys = Object.keys(call.headers).map((k) => k.toLowerCase())
      expect(lowerKeys).not.toContain("x-tenant-id")
      expect(lowerKeys).not.toContain("x-role")
      expect(lowerKeys).not.toContain("x-user")
    }
  })
})
