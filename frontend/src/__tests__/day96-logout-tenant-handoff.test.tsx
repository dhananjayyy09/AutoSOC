import React from "react"
import { render, screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import LoginPage from "@/app/login/page"
import { AiFoundationDashboard } from "@/features/ai-foundation"
import {
  AuthProvider,
  ProtectedRouteGuard,
  buildSafeLoginRedirectHref,
  sanitizePostLogoutRedirectPath,
  sanitizeSafeAuthRedirectPath,
  useAuth,
} from "@/features/auth"
import {
  ApiClient,
  AUTH_LOGIN_ENDPOINT,
  AUTH_LOGOUT_ENDPOINT,
  clearAuthAccessToken,
  setAuthAccessToken,
} from "@/lib/api"
import type { AuthUser } from "@/types"

const mockPush = jest.fn()
const mockReplace = jest.fn()
let mockPathname = "/ai-foundation"
let mockSearchParamsString = ""

jest.mock("next/navigation", () => ({
  usePathname: () => mockPathname,
  useSearchParams: () => new URLSearchParams(mockSearchParamsString),
  useRouter: () => ({ push: mockPush, replace: mockReplace }),
}))

const ALPHA_USER: AuthUser = {
  user_id: "usr-stg-alpha",
  username: "analyst_alpha",
  email: "analyst_alpha@autosoc.local",
  role: "analyst",
  tenant_id: "tenant-alpha",
  is_active: true,
}

const BETA_USER: AuthUser = {
  user_id: "usr-stg-beta",
  username: "analyst_beta",
  email: "analyst_beta@autosoc.local",
  role: "analyst",
  tenant_id: "tenant-beta",
  is_active: true,
}

function makeJsonResponse(status: number, body: unknown) {
  return {
    ok: status >= 200 && status < 300,
    status,
    statusText: status === 401 ? "Unauthorized" : "OK",
    headers: {
      get: (name: string) =>
        name.toLowerCase() === "content-type" ? "application/json" : null,
    },
    json: async () => body,
    text: async () => JSON.stringify(body),
  }
}

function LogoutGuardHarness({ label }: { label: string }) {
  const { logout } = useAuth()
  return (
    <div>
      <button type="button" onClick={() => void logout()}>
        Sign Out
      </button>
      <ProtectedRouteGuard>
        <div data-testid="protected-route-body">{label}</div>
      </ProtectedRouteGuard>
    </div>
  )
}

describe("Day 96 — UX-TENANT-HANDOFF-01 Logout/Relogin Redirect Sanitization & Tenant Isolation", () => {
  const originalFetch = global.fetch

  beforeEach(() => {
    mockPush.mockClear()
    mockReplace.mockClear()
    mockPathname = "/ai-foundation"
    mockSearchParamsString = ""
    clearAuthAccessToken()
    window.localStorage.clear()
    window.sessionStorage.clear()
  })

  afterEach(() => {
    clearAuthAccessToken()
    jest.useRealTimers()
    jest.restoreAllMocks()
    global.fetch = originalFetch
  })

  it("strips entity-specific alert handoff params on explicit Sign Out while preserving a clean /ai-foundation destination", async () => {
    const user = userEvent.setup()
    mockPathname = "/ai-foundation"
    mockSearchParamsString =
      "alertId=alrt-stg-01&mitre_technique=T1110.001&ioc_ref=198.51.100.77&domain=threat_playbook&raw_log=MUST_BE_DROPPED&tenant_id=tenant-beta&returnTo=%2Falerts%3FalertId%3Dalrt-stg-01"

    global.fetch = jest.fn(async (input: RequestInfo | URL) => {
      if (String(input).endsWith(AUTH_LOGOUT_ENDPOINT)) {
        return makeJsonResponse(200, { status: "logged_out" })
      }
      return makeJsonResponse(200, {})
    }) as unknown as typeof fetch

    render(
      <AuthProvider initialUser={ALPHA_USER} initialStatus="authenticated" skipInitialCheck>
        <LogoutGuardHarness label="Alpha Alert Handoff" />
      </AuthProvider>
    )

    expect(screen.getByTestId("protected-route-body")).toBeInTheDocument()
    await user.click(screen.getByRole("button", { name: "Sign Out" }))

    await waitFor(() => {
      expect(mockReplace).toHaveBeenCalledWith("/login?next=%2Fai-foundation")
    })
    const redirectUrl = String(mockReplace.mock.calls[0]?.[0] ?? "")
    expect(redirectUrl).not.toContain("alrt-stg-01")
    expect(redirectUrl).not.toContain("T1110.001")
    expect(redirectUrl).not.toContain("MUST_BE_DROPPED")
    expect(redirectUrl).not.toContain("tenant-beta")
    expect(redirectUrl).not.toContain("returnTo")
  })

  it("strips incident handoff and direct alert/incident detail identifiers on explicit Sign Out", async () => {
    const user = userEvent.setup()
    global.fetch = jest.fn(async () => makeJsonResponse(200, { status: "logged_out" })) as unknown as typeof fetch

    // 1. Incident handoff on /ai-foundation
    mockPathname = "/ai-foundation"
    mockSearchParamsString =
      "incidentId=inc-stg-02&mitre_tactic=TA0006&domain=incident_postmortem&returnTo=%2Fincidents%3FincidentId%3Dinc-stg-02"
    const incHandoffView = render(
      <AuthProvider initialUser={ALPHA_USER} initialStatus="authenticated" skipInitialCheck>
        <LogoutGuardHarness label="Alpha Incident Handoff" />
      </AuthProvider>
    )
    await user.click(screen.getByRole("button", { name: "Sign Out" }))
    await waitFor(() => {
      expect(mockReplace).toHaveBeenCalledWith("/login?next=%2Fai-foundation")
    })
    expect(String(mockReplace.mock.calls[0]?.[0] ?? "")).not.toContain("inc-stg-02")
    incHandoffView.unmount()

    // 2. Direct /alerts?alertId=alrt-stg-01
    mockReplace.mockClear()
    mockPathname = "/alerts"
    mockSearchParamsString = "alertId=alrt-stg-01&status=open"
    const alertView = render(
      <AuthProvider initialUser={ALPHA_USER} initialStatus="authenticated" skipInitialCheck>
        <LogoutGuardHarness label="Alert Detail View" />
      </AuthProvider>
    )
    await user.click(screen.getByRole("button", { name: "Sign Out" }))
    await waitFor(() => {
      expect(mockReplace).toHaveBeenCalledWith("/login?next=%2Falerts")
    })
    alertView.unmount()

    // 3. Direct /incidents?incidentId=inc-stg-02
    mockReplace.mockClear()
    mockPathname = "/incidents"
    mockSearchParamsString = "incidentId=inc-stg-02"
    const incidentView = render(
      <AuthProvider initialUser={ALPHA_USER} initialStatus="authenticated" skipInitialCheck>
        <LogoutGuardHarness label="Incident Detail View" />
      </AuthProvider>
    )
    await user.click(screen.getByRole("button", { name: "Sign Out" }))
    await waitFor(() => {
      expect(mockReplace).toHaveBeenCalledWith("/login?next=%2Fincidents")
    })
    incidentView.unmount()
  })

  it("ensures relogin as tenant-beta after logout lands on clean /ai-foundation without old Alpha alert/incident IDs in URL or rendered DOM", async () => {
    const user = userEvent.setup()

    // Simulate clean post-logout redirect target received by /login
    const postLogoutHref = buildSafeLoginRedirectHref(
      "/ai-foundation?alertId=alrt-stg-01&incidentId=inc-stg-02&mitre_technique=T1110.001&returnTo=%2Falerts%3FalertId%3Dalrt-stg-01",
      { explicitLogout: true }
    )
    expect(postLogoutHref).toBe("/login?next=%2Fai-foundation")

    mockPathname = "/login"
    mockSearchParamsString = postLogoutHref.split("?")[1] ?? ""

    jest.spyOn(ApiClient, "post").mockImplementation(async (endpoint) => {
      if (endpoint === AUTH_LOGIN_ENDPOINT) {
        return {
          access_token: "jwt-beta-relogin-token",
          token_type: "bearer",
          expires_in: 1800,
          user: BETA_USER,
        }
      }
      throw new Error(`Unexpected POST ${endpoint}`)
    })

    const loginView = render(<LoginPage />)
    await user.type(screen.getByLabelText("Username or Email"), "analyst_beta")
    await user.type(screen.getByLabelText("Password"), "BetaValidPass!96")
    await user.click(screen.getByRole("button", { name: /sign in/i }))

    await waitFor(() => {
      expect(mockPush).toHaveBeenCalledWith("/ai-foundation")
    })
    loginView.unmount()

    // Now render AiFoundationDashboard at the post-login destination as analyst_beta
    mockPathname = "/ai-foundation"
    mockSearchParamsString = ""
    setAuthAccessToken("jwt-beta-relogin-token", 1800)
    jest.spyOn(ApiClient, "request").mockResolvedValue({
      enabled: true,
      configured: true,
      provider: "ollama",
      model: "llama3.2:1b",
      status: "unavailable",
      provider_available: false,
      inference_verified: false,
    })

    render(
      <AuthProvider initialUser={BETA_USER} initialStatus="authenticated" skipInitialCheck>
        <AiFoundationDashboard />
      </AuthProvider>
    )

    await screen.findByText(/AI Foundation Provider Status/i)
    expect(
      screen.queryByRole("region", { name: /Read-only alert or incident context handoff/i })
    ).not.toBeInTheDocument()
    expect(document.body.textContent).not.toContain("alrt-stg-01")
    expect(document.body.textContent).not.toContain("inc-stg-02")
    expect(screen.getByLabelText(/Retrieval Query/i)).toHaveValue("")
  })

  it("preserves legitimate sanitized alert/incident destination on session expiry (401) while still stripping disallowed raw_log and tenant_id", async () => {
    mockPathname = "/ai-foundation"
    mockSearchParamsString =
      "alertId=alrt-stg-01&mitre_technique=T1110.001&raw_log=SECRET_LOG&tenant_id=tenant-beta&returnTo=%2Falerts%3FalertId%3Dalrt-stg-01"

    setAuthAccessToken("tok-expiring-alpha", 600)
    global.fetch = jest.fn(async () =>
      makeJsonResponse(401, { detail: "Token expired" })
    ) as unknown as typeof fetch

    function Trigger401Harness() {
      return (
        <div>
          <button
            type="button"
            onClick={() => {
              void ApiClient.get("/api/v1/alerts").catch(() => {})
            }}
          >
            Fetch Protected Alerts
          </button>
          <ProtectedRouteGuard>
            <div data-testid="session-active-content">Active Session</div>
          </ProtectedRouteGuard>
        </div>
      )
    }

    const user = userEvent.setup()
    render(
      <AuthProvider initialUser={ALPHA_USER} initialStatus="authenticated" skipInitialCheck>
        <Trigger401Harness />
      </AuthProvider>
    )

    expect(screen.getByTestId("session-active-content")).toBeInTheDocument()
    await user.click(screen.getByRole("button", { name: "Fetch Protected Alerts" }))

    await waitFor(() => {
      expect(mockReplace).toHaveBeenCalledTimes(1)
    })
    const expiredRedirect = String(mockReplace.mock.calls[0]?.[0] ?? "")
    const decodedNext = new URLSearchParams(expiredRedirect.split("?")[1] ?? "").get("next") ?? ""
    expect(decodedNext).toContain("/ai-foundation?")
    expect(decodedNext).toContain("alertId=alrt-stg-01")
    expect(decodedNext).toContain("mitre_technique=T1110.001")
    expect(decodedNext).toContain("returnTo=%2Falerts%3FalertId%3Dalrt-stg-01")
    expect(decodedNext).not.toContain("raw_log")
    expect(decodedNext).not.toContain("SECRET_LOG")
    expect(decodedNext).not.toContain("tenant_id")
  })

  it("rejects malicious external redirects, encoded/double-encoded tricks, control chars, malformed URLs, and nested/unsafe query params", () => {
    const hostileTargets = [
      "https://evil.example/phish",
      "http://127.0.0.1:9999/steal",
      "//evil.example/dashboard",
      "/\\evil.example",
      "/%2f%2fevil.example",
      "/%252f%252fevil.example",
      "/%5cevil.example",
      "/%255cevil.example",
      "/@evil.example",
      "/alerts/../../etc/passwd",
      "/alerts%0d%0aSet-Cookie:session=bad",
      "/alerts%00evil",
      "/%E0%A4%A",
      "javascript:alert(1)",
      "data:text/html,<script>alert(1)</script>",
      "/login?next=/dashboard",
      "/unknown-external-route?alertId=1",
    ]
    for (const target of hostileTargets) {
      expect(sanitizeSafeAuthRedirectPath(target)).toBe("/dashboard")
      expect(sanitizePostLogoutRedirectPath(target)).toBe("/dashboard")
    }

    // Nested `next`, forbidden keys, and unsafe query values are scrubbed cleanly
    const nested = sanitizeSafeAuthRedirectPath(
      "/alerts?alertId=alrt-1&next=%2F%2Fevil.example&redirect=https://evil.example&raw_log=LEAK&tenant_id=tenant-beta&token=jwt&returnTo=javascript:alert(1)&search=javascript:alert(1)"
    )
    expect(nested).toBe("/alerts?alertId=alrt-1")

    // Explicit logout also strips entity IDs while preserving safe public view params on /knowledge
    expect(
      sanitizePostLogoutRedirectPath(
        "/knowledge?domain=ioc_context&documentId=doc-alpha-9&returnTo=%2Falerts%3FalertId%3Dalrt-1"
      )
    ).toBe("/knowledge?domain=ioc_context")
  })

  it("clears stale AI handoff and state when switching tenants in-place from tenant-alpha to tenant-beta", async () => {
    mockPathname = "/ai-foundation"
    mockSearchParamsString = "alertId=alrt-stg-01&mitre_technique=T1110.001"
    setAuthAccessToken("tok-alpha-switch", 300)

    const user = userEvent.setup()
    let currentUser: AuthUser = ALPHA_USER
    global.fetch = jest.fn(async (input: RequestInfo | URL) => {
      const url = String(input)
      if (url.endsWith(AUTH_LOGOUT_ENDPOINT)) {
        return makeJsonResponse(200, { status: "logged_out" })
      }
      if (url.endsWith(AUTH_LOGIN_ENDPOINT)) {
        currentUser = BETA_USER
        return makeJsonResponse(200, {
          access_token: "tok-beta-switch",
          token_type: "bearer",
          expires_in: 600,
          user: currentUser,
        })
      }
      return makeJsonResponse(200, {
        enabled: true,
        configured: true,
        provider: "ollama",
        model: "llama3.2:1b",
        status: "unavailable",
        provider_available: false,
        inference_verified: false,
      })
    }) as unknown as typeof fetch

    function SameProviderSwitch() {
      const { logout, login, user: u } = useAuth()
      return (
        <div>
          <span data-testid="active-tenant">{u?.tenant_id ?? "none"}</span>
          <button type="button" onClick={() => void logout()}>
            Logout Alpha
          </button>
          <button
            type="button"
            onClick={() => void login({ username: "analyst_beta", password: "ValidPassword1!" })}
          >
            Login Beta
          </button>
          <AiFoundationDashboard />
        </div>
      )
    }

    const view = render(
      <AuthProvider initialUser={ALPHA_USER} initialStatus="authenticated" skipInitialCheck>
        <SameProviderSwitch />
      </AuthProvider>
    )

    expect(await screen.findByText("alert: alrt-stg-01")).toBeInTheDocument()
    expect(screen.getByTestId("active-tenant")).toHaveTextContent("tenant-alpha")

    await user.click(screen.getByRole("button", { name: "Logout Alpha" }))
    await waitFor(() => {
      expect(screen.getByTestId("active-tenant")).toHaveTextContent("none")
    })
    expect(screen.queryByText("alert: alrt-stg-01")).not.toBeInTheDocument()

    // Clear query params as explicit logout redirect would do, then login as Beta
    mockSearchParamsString = ""
    await user.click(screen.getByRole("button", { name: "Login Beta" }))
    await waitFor(() => {
      expect(screen.getByTestId("active-tenant")).toHaveTextContent("tenant-beta")
    })
    expect(screen.queryByText("alert: alrt-stg-01")).not.toBeInTheDocument()
    expect(screen.getByLabelText(/Retrieval Query/i)).toHaveValue("")
    view.unmount()
  })

  it("scrubs entity query parameters from /login URL if an already-signed-in user clicks Sign Out on LoginPage", async () => {
    const user = userEvent.setup()
    mockPathname = "/login"
    mockSearchParamsString =
      "next=%2Fai-foundation%3FalertId%3Dalrt-stg-01%26mitre_technique%3DT1110.001"
    jest.spyOn(ApiClient, "post").mockResolvedValue({ status: "logged_out" })

    render(
      <AuthProvider initialUser={ALPHA_USER} initialStatus="authenticated" skipInitialCheck>
        <LoginPage />
      </AuthProvider>
    )

    await user.click(screen.getByRole("button", { name: "Sign Out" }))
    await waitFor(() => {
      expect(mockReplace).toHaveBeenCalledWith("/login?next=%2Fai-foundation")
    })
  })
})
