import * as React from "react"
import { render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import LoginPage from "@/app/login/page"
import { AiFoundationDashboard } from "@/features/ai-foundation"
import { AuthProvider, useAuth } from "@/features/auth"
import {
  AI_PROVIDER_STATUS_ENDPOINT,
  AUTH_LOGOUT_ENDPOINT,
  AUTH_ME_ENDPOINT,
  KNOWLEDGE_RETRIEVE_ENDPOINT,
  LLM_STRUCTURED_GENERATE_ENDPOINT,
  clearAuthAccessToken,
  setAuthAccessToken,
} from "@/lib/api"

let mockPathname = "/login"

jest.mock("next/navigation", () => ({
  usePathname: () => mockPathname,
  useRouter: () => ({ replace: jest.fn(), push: jest.fn() }),
  useSearchParams: () => new URLSearchParams(),
}))

function Day88DashboardAuthHarness() {
  const { user, logout } = useAuth()
  return (
    <div>
      <span data-testid="day88-tenant">{user?.tenant_id ?? "none"}</span>
      <button type="button" onClick={() => void logout()}>
        Sign Out Harness
      </button>
      <AiFoundationDashboard />
    </div>
  )
}

describe("Day 88 Integration Closeout & FE-D84-02 Landmark Accessibility", () => {
  const originalFetch = global.fetch

  beforeEach(() => {
    clearAuthAccessToken()
    mockPathname = "/login"
    jest.restoreAllMocks()
  })

  afterEach(() => {
    global.fetch = originalFetch
  })

  it("resolves FE-D84-02 by exposing an accessible <main id='main-content'> landmark and labelled controls on /login", async () => {
    global.fetch = jest.fn(async (input: RequestInfo | URL) => {
      const url = typeof input === "string" ? input : input.toString()
      if (url.endsWith("/health")) {
        const body = { status: "ok" }
        return {
          ok: true,
          status: 200,
          statusText: "OK",
          headers: { get: () => "application/json" },
          json: async () => body,
          text: async () => JSON.stringify(body),
        } as unknown as Response
      }
      const errBody = { detail: "Not Found" }
      return {
        ok: false,
        status: 404,
        statusText: "Not Found",
        headers: { get: () => "application/json" },
        json: async () => errBody,
        text: async () => JSON.stringify(errBody),
      } as unknown as Response
    }) as unknown as typeof fetch

    const { container } = render(<LoginPage />)

    const main = await screen.findByRole("main")
    expect(main).toHaveAttribute("id", "main-content")
    expect(main).toHaveAttribute("tabindex", "-1")

    expect(screen.getByLabelText(/Username or Email/i)).toBeInTheDocument()
    expect(screen.getByLabelText(/Password/i)).toBeInTheDocument()
    expect(screen.getByRole("button", { name: /Sign In/i })).toBeEnabled()

    const interactive = container.querySelectorAll("input, button, a")
    expect(interactive.length).toBeGreaterThanOrEqual(4)
  })

  it("integrates Day 85 provider readiness, Day 86 provisional 404 handling, Day 87 disabled RAG, a11y labels, and logout purge on AiFoundationDashboard", async () => {
    const user = userEvent.setup()
    mockPathname = "/ai-foundation"
    const recordedCalls: Array<{ url: string; headers: Record<string, string> }> = []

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
          user_id: "usr-alpha-88",
          username: "analyst_alpha",
          role: "analyst",
          tenant_id: "tenant-alpha",
          is_active: true,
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
          model: "all-minilm:latest",
          status: "error",
          available: false,
          provider_available: true,
          model_available: true,
          model_supports_completion: false,
          inference_verified: false,
          error: "Selected model all-minilm:latest is embedding-only and cannot perform completion.",
          model_metadata: {
            model_name: "all-minilm:latest",
            family: "bert",
            capabilities: ["embedding"],
            supports_completion: false,
            is_embedding_only: true,
            embedding_length: 384,
            context_length: 512,
          },
        })
      }
      if (url.endsWith(KNOWLEDGE_RETRIEVE_ENDPOINT)) {
        return jsonResp(503, {
          detail: {
            message: "Knowledge RAG retrieval is disabled.",
            diagnostic_code: "KNOWLEDGE_RAG_DISABLED",
          },
        })
      }
      if (url.endsWith(LLM_STRUCTURED_GENERATE_ENDPOINT)) {
        return jsonResp(404, { detail: "Not Found" })
      }
      return jsonResp(404, { detail: "Not Found" })
    }) as unknown as typeof fetch

    setAuthAccessToken("tok-alpha-88", 300)

    const { container } = render(
      <AuthProvider>
        <Day88DashboardAuthHarness />
      </AuthProvider>
    )

    await waitFor(() => {
      expect(screen.getByTestId("day88-tenant")).toHaveTextContent("tenant-alpha")
    })

    // Day 85: embedding-only model is Unsupported Capability, never Ready
    const statusRegion = await screen.findByLabelText(/AI foundation provider status/i)
    await waitFor(() => {
      expect(within(statusRegion).getByText("Unsupported Capability")).toBeInTheDocument()
      expect(within(statusRegion).getByText("Embedding Only (Non-Generative)")).toBeInTheDocument()
      expect(within(statusRegion).queryByText("Ready")).not.toBeInTheDocument()
    })

    // Day 87: disabled RAG response via live 503 stays clearly disabled with zero chunks readout
    await user.type(screen.getByLabelText(/Retrieval Query/i), "day 88 integration triage")
    await user.click(screen.getByRole("button", { name: /Retrieve Grounded Context/i }))
    expect(await screen.findByText(/Knowledge Retrieval Disabled/i)).toBeInTheDocument()
    expect(screen.queryByText(/chunks:/i)).not.toBeInTheDocument()

    // Day 86: provisional structured output 404 shows honest unmounted status
    await user.type(
      screen.getByLabelText(/Structured Analysis Prompt/i),
      "Summarize verified sshd burst metrics"
    )
    await user.click(screen.getByRole("button", { name: /Validate Structured Request/i }))
    expect(
      await screen.findByText(/Structured output endpoint pending backend activation \(HTTP 404\)/i)
    ).toBeInTheDocument()

    // Accessibility check: zero unlabelled controls on the dashboard
    const controls = container.querySelectorAll("button, input, textarea, select")
    expect(controls.length).toBeGreaterThanOrEqual(8)
    for (const el of Array.from(controls)) {
      const ariaLabel = el.getAttribute("aria-label")?.trim()
      const labelledBy = el.getAttribute("aria-labelledby")?.trim()
      const id = el.getAttribute("id")
      const forLabel = id ? container.querySelector(`label[for="${id}"]`)?.textContent?.trim() : ""
      const wrappedLabel = el.closest("label")?.textContent?.trim()
      const text = el.textContent?.trim()
      expect(Boolean(ariaLabel || labelledBy || forLabel || wrappedLabel || text)).toBe(true)
    }

    // Sign out purges active session & RAG/structured outputs cleanly
    await user.click(screen.getByRole("button", { name: /Sign Out Harness/i }))
    await waitFor(() => {
      expect(screen.getByTestId("day88-tenant")).toHaveTextContent("none")
    })
    expect(screen.queryByText(/Knowledge Retrieval Disabled/i)).not.toBeInTheDocument()
    expect(
      screen.queryByText(/Structured output endpoint pending backend activation/i)
    ).not.toBeInTheDocument()

    for (const call of recordedCalls) {
      expect(call.url).not.toMatch(/11434/)
      const headerNames = Object.keys(call.headers).map((k) => k.toLowerCase())
      expect(headerNames).not.toContain("x-tenant-id")
      expect(headerNames).not.toContain("x-role")
      expect(headerNames).not.toContain("x-user")
    }
  })
})
