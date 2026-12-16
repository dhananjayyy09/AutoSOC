import * as React from "react"
import { act, render, screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { AiFoundationDashboard } from "@/features/ai-foundation"
import { AuthProvider, useAuth } from "@/features/auth"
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

jest.mock("next/navigation", () => ({
  usePathname: () => "/ai-foundation",
  useRouter: () => ({ replace: mockReplace, push: jest.fn() }),
  useSearchParams: () => new URLSearchParams(),
}))

function RaceHarness() {
  const { user, login, logout } = useAuth()
  return (
    <div>
      <span data-testid="race-tenant">{user?.tenant_id ?? "none"}</span>
      <button
        type="button"
        onClick={() => void login({ username: "analyst_beta", password: "valid-password" })}
      >
        Switch Beta Race
      </button>
      <button type="button" onClick={() => void logout()}>
        Logout Race
      </button>
      <AiFoundationDashboard />
    </div>
  )
}

describe("Day 84 Tenant Stale-Response Race, Responsive & A11y Regression", () => {
  const originalFetch = global.fetch

  beforeEach(() => {
    clearAuthAccessToken()
    mockReplace.mockReset()
    jest.restoreAllMocks()
  })

  afterEach(() => {
    global.fetch = originalFetch
  })

  it("drops late-arriving tenant-alpha RAG, structured, and status responses after switching to tenant-beta", async () => {
    const user = userEvent.setup()
    let activeTenant: "tenant-alpha" | "tenant-beta" = "tenant-alpha"
    const recordedHeaders: Record<string, string>[] = []

    let resolveAlphaRag!: (res: unknown) => void
    let resolveAlphaStructured!: (res: unknown) => void

    const jsonResp = (status: number, body: unknown) => ({
      ok: status >= 200 && status < 300,
      status,
      statusText: status === 200 ? "OK" : "Error",
      headers: { get: () => "application/json" },
      json: async () => body,
      text: async () => JSON.stringify(body),
    })

    global.fetch = jest.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input.toString()
      recordedHeaders.push((init?.headers ?? {}) as Record<string, string>)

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
          access_token: "beta-jwt",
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
          model: activeTenant === "tenant-alpha" ? "alpha-model:1b" : "beta-model:3b",
          status: "ready",
          available: true,
          inference_verified: false,
        })
      }
      if (url.endsWith(KNOWLEDGE_RETRIEVE_ENDPOINT)) {
        // Delayed promise ignoring signal to test seq + latestScopeKeyRef guard
        return new Promise((resolve) => {
          resolveAlphaRag = resolve
        }) as never
      }
      if (url.endsWith(LLM_STRUCTURED_GENERATE_ENDPOINT)) {
        return new Promise((resolve) => {
          resolveAlphaStructured = resolve
        }) as never
      }
      return jsonResp(404, {})
    }) as unknown as typeof fetch

    render(
      <AuthProvider>
        <RaceHarness />
      </AuthProvider>
    )

    await waitFor(() => expect(screen.getByTestId("race-tenant")).toHaveTextContent("tenant-alpha"))
    await waitFor(() => expect(screen.getByText("alpha-model:1b")).toBeInTheDocument())

    // Start in-flight Alpha requests
    await user.type(screen.getByLabelText(/Retrieval Query/i), "alpha leak probe")
    await user.click(screen.getByRole("button", { name: /Retrieve Grounded Context/i }))
    await user.type(screen.getByLabelText(/Structured Analysis Prompt/i), "Analyze alpha")
    await user.click(screen.getByRole("button", { name: /Validate Structured Request/i }))

    // Immediately switch to Beta while Alpha promises remain unresolved
    await user.click(screen.getByRole("button", { name: /Switch Beta Race/i }))
    await waitFor(() => expect(screen.getByTestId("race-tenant")).toHaveTextContent("tenant-beta"))
    await waitFor(() => expect(screen.getByText("beta-model:3b")).toBeInTheDocument())

    // Now resolve those stale Alpha responses late
    await act(async () => {
      resolveAlphaRag(
        jsonResp(200, {
          status: "success",
          collection_name: "autosoc_knowledge_v1",
          query_length: 16,
          top_k_requested: 5,
          result_count: 1,
          results: [
            {
              chunk_id: "chk-stale-alpha",
              document_id: "doc-stale-alpha",
              source_id: "src-alpha",
              title: "STALE ALPHA LEAK",
              domain: "detection_guidance",
              tenant_id: "tenant-alpha",
              chunk_index: 0,
              total_chunks: 1,
              score: 0.99,
              text: "Confidential Alpha payload must not render in Beta.",
              mitre_tactics: [],
              mitre_techniques: [],
              ioc_refs: [],
              tags: [],
              collected_at: "2026-12-16T09:00:00Z",
              is_expired: false,
              revoked: false,
              is_untrusted_data: false,
              is_operational_eligible: true,
            },
          ],
        })
      )
      resolveAlphaStructured(
        jsonResp(200, {
          ok: true,
          status: "valid_uncertain",
          semantically_verified: false,
          provider: "ollama",
          model: "alpha-model:1b",
          parsed_output: {
            schema_version: "1.0.0",
            claim_origin: "llm_advisory",
            assessment: "uncertain",
            insufficient_evidence: true,
            summary: "STALE ALPHA STRUCTURED LEAK",
            evidence_refs: [],
            uncertainty_reason: "Stale alpha response",
          },
        })
      )
    })

    expect(screen.queryByText("STALE ALPHA LEAK")).not.toBeInTheDocument()
    expect(screen.queryByText("STALE ALPHA STRUCTURED LEAK")).not.toBeInTheDocument()

    // Verify zero client-spoofing identity headers
    for (const headers of recordedHeaders) {
      const lower = Object.keys(headers).map((h) => h.toLowerCase())
      expect(lower).not.toContain("x-tenant-id")
      expect(lower).not.toContain("x-role")
      expect(lower).not.toContain("x-user")
    }

    // Verify responsive grid & keyboard focus classes do not squeeze Analysis Task at 1366px
    const taskSelect = screen.getByLabelText(/Analysis Task/i)
    const gridWrapper = taskSelect.closest("div.grid")
    expect(gridWrapper?.className).toContain("sm:grid-cols-2")
    expect(gridWrapper?.className).not.toContain("lg:grid-cols-4")

    const checkboxes = screen.getAllByRole("checkbox")
    expect(checkboxes.length).toBeGreaterThanOrEqual(2)
    checkboxes.forEach((cb) => {
      expect(cb.className).toContain("focus-visible:ring-2")
    })

    await user.click(screen.getByRole("button", { name: /Logout Race/i }))
    await waitFor(() => expect(screen.getByTestId("race-tenant")).toHaveTextContent("none"))
    expect(screen.queryByText("beta-model:3b")).not.toBeInTheDocument()
  })
})
