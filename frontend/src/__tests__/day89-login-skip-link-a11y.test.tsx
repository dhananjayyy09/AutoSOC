import * as React from "react"
import { render, screen } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import LoginPage from "@/app/login/page"
import { LlmFoundationStatusPanel } from "@/features/ai-foundation"
import { clearAuthAccessToken, normalizeLlmProviderStatusSnapshot } from "@/lib/api"

jest.mock("next/navigation", () => ({
  usePathname: () => "/login",
  useRouter: () => ({ replace: jest.fn(), push: jest.fn() }),
  useSearchParams: () => new URLSearchParams(),
}))

describe("Day 89 Login Accessibility (A11Y-LOGIN-01) & AI Foundation Polish", () => {
  const originalFetch = global.fetch

  beforeEach(() => {
    clearAuthAccessToken()
    jest.restoreAllMocks()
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
  })

  afterEach(() => {
    global.fetch = originalFetch
  })

  it("renders a standalone skip link as the first Tab stop on /login and moves keyboard focus cleanly to #main-content", async () => {
    const user = userEvent.setup()
    render(<LoginPage />)

    const skipLink = await screen.findByRole("link", { name: /Skip to main content/i })
    const main = screen.getByRole("main")

    expect(skipLink).toHaveAttribute("href", "#main-content")
    expect(skipLink.className).toContain("sr-only")
    expect(skipLink.className).toContain("focus:not-sr-only")
    expect(skipLink.className).toContain("focus:fixed")
    expect(main).toHaveAttribute("id", "main-content")
    expect(main).toHaveAttribute("tabindex", "-1")

    // First Tab lands on the standalone skip link
    await user.tab()
    expect(skipLink).toHaveFocus()

    // Activating the skip link transfers focus onto the main landmark
    await user.click(skipLink)
    expect(main).toHaveFocus()

    // Continuing keyboard-only navigation walks cleanly through login fields, submit, and footer links
    await user.tab()
    expect(screen.getByLabelText(/Username or Email/i)).toHaveFocus()

    await user.tab()
    expect(screen.getByLabelText(/Password/i)).toHaveFocus()

    await user.tab()
    expect(screen.getByRole("button", { name: /Sign In/i })).toHaveFocus()

    await user.tab()
    const dashboardLink = screen.getByRole("link", { name: /Return to Dashboard/i })
    expect(dashboardLink).toHaveFocus()
    expect(dashboardLink.className).toContain("focus-visible:ring-2")

    await user.tab()
    const alertsLink = screen.getByRole("link", { name: /View Alerts/i })
    expect(alertsLink).toHaveFocus()
    expect(alertsLink.className).toContain("focus-visible:ring-2")
  })

  it("preserves semantic heading hierarchy (h1 -> h2) and screen-reader labels on /login", async () => {
    const { container } = render(<LoginPage />)

    const h1 = await screen.findByRole("heading", { level: 1, name: /AutoSOC/i })
    const h2 = screen.getByRole("heading", { level: 2, name: /SOC Operator Login/i })
    expect(h1).toBeInTheDocument()
    expect(h2).toBeInTheDocument()
    expect(container.querySelectorAll("h1")).toHaveLength(1)

    const inputs = container.querySelectorAll("input")
    expect(inputs).toHaveLength(2)
    for (const input of Array.from(inputs)) {
      const id = input.getAttribute("id")
      expect(id).toBeTruthy()
      expect(container.querySelector(`label[for="${id}"]`)).not.toBeNull()
    }
  })

  it("keeps AI Foundation status panel header wrap-safe (min-w-0 flex-1) and semantically labelled", async () => {
    const { container } = render(
      <LlmFoundationStatusPanel
        autoFetch
        fetcher={async () => ({
          supported: true,
          httpStatus: 200,
          data: normalizeLlmProviderStatusSnapshot({
            enabled: false,
            configured: false,
            provider: "ollama",
            model: null,
            status: "disabled",
            available: false,
            checked_at: "2026-12-18T10:00:00Z",
          }),
        })}
      />
    )

    const statusRegion = await screen.findByRole("status", {
      name: /LLM provider operational state: Disabled/i,
    })
    expect(statusRegion).toHaveAttribute("aria-live", "polite")
    expect(container.querySelector(".min-w-0.flex-1")).not.toBeNull()
  })
})
