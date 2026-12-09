import React from "react"
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import LoginPage from "@/app/login/page"
import {
  AuthProvider,
  ProtectedRouteGuard,
  sanitizeSafeAuthRedirectPath,
  useAuth,
} from "@/features/auth"
import { KnowledgeExplorerDashboard } from "@/features/knowledge"
import {
  ApiClient,
  ApiError,
  AUTH_LOGIN_ENDPOINT,
  AUTH_LOGOUT_ENDPOINT,
  AUTH_ME_ENDPOINT,
  clearAuthAccessToken,
  getAuthAccessTokenExpiresAtMs,
  hasAuthAccessToken,
  isAuthAccessTokenExpired,
  loginOperatorProvisional,
} from "@/lib/api"
import type { AuthUser } from "@/types"

const mockPush = jest.fn()
const mockReplace = jest.fn()
let mockPathname = "/knowledge"
let mockSearchParamsString = "domain=ioc_context"

jest.mock("next/navigation", () => ({
  usePathname: () => mockPathname,
  useSearchParams: () => new URLSearchParams(mockSearchParamsString),
  useRouter: () => ({ push: mockPush, replace: mockReplace }),
}))

const ANALYST_USER: AuthUser = {
  user_id: "00000000-0000-4000-8000-000000000067",
  username: "analyst.day67",
  email: "analyst67@autosoc.local",
  role: "analyst",
  is_active: true,
}

function makeResponse(
  status: number,
  body: unknown,
  headers: Record<string, string> = {}
): {
  ok: boolean
  status: number
  statusText: string
  headers: { get: (name: string) => string | null }
  json: () => Promise<unknown>
  text: () => Promise<string>
} {
  const map = new Map<string, string>(
    Object.entries({ "content-type": "application/json", ...headers }).map(([k, v]) => [
      k.toLowerCase(),
      v,
    ])
  )
  return {
    ok: status >= 200 && status < 300,
    status,
    statusText:
      status === 401
        ? "Unauthorized"
        : status === 403
          ? "Forbidden"
          : status === 404
            ? "Not Found"
            : status === 500
              ? "Internal Server Error"
              : "OK",
    headers: {
      get: (name: string) => map.get(name.toLowerCase()) ?? null,
    },
    json: async () => body,
    text: async () => JSON.stringify(body),
  }
}

describe("Days 67-68 Authentication Lifecycle, Login UX, Protected Routes & Phase 3 Integration", () => {
  const originalFetch = global.fetch

  beforeEach(() => {
    mockPush.mockClear()
    mockReplace.mockClear()
    mockPathname = "/knowledge"
    mockSearchParamsString = "domain=ioc_context"
    clearAuthAccessToken()
    window.localStorage.clear()
    window.sessionStorage.clear()
  })

  afterEach(() => {
    clearAuthAccessToken()
    window.localStorage.clear()
    window.sessionStorage.clear()
    jest.useRealTimers()
    jest.restoreAllMocks()
    global.fetch = originalFetch
  })

  it("sanitizes post-login redirect targets safely and blocks open redirects or /login loops", () => {
    expect(sanitizeSafeAuthRedirectPath("/knowledge?domain=ioc_context")).toBe(
      "/knowledge?domain=ioc_context"
    )
    expect(sanitizeSafeAuthRedirectPath("https://evil.example/phish")).toBe("/dashboard")
    expect(sanitizeSafeAuthRedirectPath("//evil.example")).toBe("/dashboard")
    expect(sanitizeSafeAuthRedirectPath("javascript:alert(1)")).toBe("/dashboard")
    expect(sanitizeSafeAuthRedirectPath("/login?next=/dashboard")).toBe("/dashboard")
    expect(sanitizeSafeAuthRedirectPath("/\\evil")).toBe("/dashboard")
    expect(sanitizeSafeAuthRedirectPath("   ")).toBe("/dashboard")
  })

  it("validates login form, blocks duplicate submits while in flight, rejects malformed login responses, and navigates safely on confirmed backend auth", async () => {
    const user = userEvent.setup()
    mockPathname = "/login"
    mockSearchParamsString = "next=%2Fknowledge%3Fdomain%3Dioc_context"

    // 1. Strict API validator rejects malformed empty 200 {} or blank access_token
    jest.spyOn(ApiClient, "post").mockResolvedValueOnce({})
    await expect(
      loginOperatorProvisional({ username: "analyst.day67", password: "ValidPassword1!" })
    ).rejects.toThrow(/Malformed response from login endpoint/i)
    expect(hasAuthAccessToken()).toBe(false)

    jest.spyOn(ApiClient, "post").mockResolvedValueOnce({ access_token: "   " })
    await expect(
      loginOperatorProvisional({ username: "analyst.day67", password: "ValidPassword1!" })
    ).rejects.toThrow(/Malformed access token/i)
    expect(hasAuthAccessToken()).toBe(false)

    // 2. Real LoginPage flow: missing fields, duplicate-click guard, 403/422/503, then real 200 redirect
    let resolveDelayedLogin!: (val: unknown) => void
    let postCallCount = 0
    jest.spyOn(ApiClient, "post").mockImplementation((endpoint) => {
      if (endpoint === AUTH_LOGIN_ENDPOINT) {
        postCallCount += 1
        return new Promise((resolve) => {
          resolveDelayedLogin = resolve
        })
      }
      return Promise.reject(new ApiError(404, "Not Found"))
    })

    render(<LoginPage />)

    // Empty fields rejected client-side
    await user.click(screen.getByRole("button", { name: /sign in/i }))
    expect(await screen.findByRole("alert")).toHaveTextContent(/valid operator username or email/i)
    expect(screen.getByLabelText("Username or Email")).toHaveAttribute("aria-invalid", "true")

    await user.type(screen.getByLabelText("Username or Email"), "analyst.day67")
    await user.type(screen.getByLabelText("Password"), "OperatorPass!67")

    // Double rapid click triggers strictly 1 backend call while loading
    const submitBtn = screen.getByRole("button", { name: /sign in/i })
    fireEvent.click(submitBtn)
    fireEvent.click(submitBtn)
    await waitFor(() => {
      expect(postCallCount).toBe(1)
    })
    expect(screen.getByRole("button", { name: /signing in/i })).toBeDisabled()

    await act(async () => {
      resolveDelayedLogin({
        access_token: "jwt-day67-secret-token",
        token_type: "bearer",
        expires_in: 1800,
        user: ANALYST_USER,
      })
    })

    expect(await screen.findByText(/Signed in as analyst\.day67 \(analyst\)\./i)).toBeInTheDocument()
    expect(mockPush).toHaveBeenCalledWith("/knowledge?domain=ioc_context")
    expect(hasAuthAccessToken()).toBe(true)
    expect(getAuthAccessTokenExpiresAtMs()).not.toBeNull()
    expect(window.localStorage.length).toBe(0)
    expect(window.sessionStorage.length).toBe(0)
    expect(document.body.textContent).not.toContain("jwt-day67-secret-token")
    expect(screen.getByLabelText("Password")).toHaveValue("")
  })

  it("handles 403 disabled account, 422 backend field validation, 503 unavailable, and no :11434 browser calls on LoginPage", async () => {
    const user = userEvent.setup()
    mockPathname = "/login"
    mockSearchParamsString = ""

    const loginResponses = [
      makeResponse(403, { detail: "Account disabled" }),
      makeResponse(422, {
        detail: [{ loc: ["body", "password"], msg: "Password too short" }],
      }),
      makeResponse(503, { detail: "Auth service unavailable" }),
    ]
    const fetchMock = jest.fn(async (input: RequestInfo | URL) => {
      const url = String(input)
      if (url.endsWith(AUTH_LOGIN_ENDPOINT)) {
        return loginResponses.shift() ?? makeResponse(500, { detail: "Unexpected extra login call" })
      }
      return makeResponse(200, { status: "ok", timestamp: "2026-12-09T12:00:00Z" })
    })
    global.fetch = fetchMock as unknown as typeof fetch

    render(<LoginPage />)

    await user.type(screen.getByLabelText("Username or Email"), "analyst.day67")
    await user.type(screen.getByLabelText("Password"), "ValidPass123!")

    await user.click(screen.getByRole("button", { name: /sign in/i }))
    expect(await screen.findByRole("alert")).toHaveTextContent(/HTTP 403/i)
    expect(hasAuthAccessToken()).toBe(false)

    await user.click(screen.getByRole("button", { name: /sign in/i }))
    expect(await screen.findByRole("alert")).toHaveTextContent(/Password too short/i)

    await user.click(screen.getByRole("button", { name: /sign in/i }))
    expect(await screen.findByRole("alert")).toHaveTextContent(/HTTP 503|unavailable/i)

    for (const call of fetchMock.mock.calls) {
      expect(String(call[0] ?? "")).not.toContain("11434")
    }
  })

  it("blocks protected content during checking, redirects unauthenticated users cleanly once, prevents stale /auth/me races after logout, and handles mounted vs unmounted states", async () => {
    const user = userEvent.setup()

    // 1. Checking -> 401 unauthenticated blocks protected children and redirects cleanly once
    let resolveAuthMe!: (resp: ReturnType<typeof makeResponse>) => void
    global.fetch = jest.fn(
      () =>
        new Promise((resolve) => {
          resolveAuthMe = resolve
        })
    ) as unknown as typeof fetch

    const guardedView = render(
      <AuthProvider>
        <ProtectedRouteGuard>
          <div data-testid="protected-soc-panel">Secret SOC Operations Content</div>
        </ProtectedRouteGuard>
      </AuthProvider>
    )

    expect(screen.getByText(/Verifying operator session/i)).toBeInTheDocument()
    expect(screen.queryByTestId("protected-soc-panel")).not.toBeInTheDocument()
    expect(mockReplace).not.toHaveBeenCalled()

    await act(async () => {
      resolveAuthMe(makeResponse(401, { detail: "Not authenticated" }))
    })

    expect(await screen.findByText("Authentication Required")).toBeInTheDocument()
    expect(screen.queryByTestId("protected-soc-panel")).not.toBeInTheDocument()
    await waitFor(() => {
      expect(mockReplace).toHaveBeenCalledTimes(1)
    })
    expect(mockReplace).toHaveBeenCalledWith("/login?next=%2Fknowledge%3Fdomain%3Dioc_context")
    guardedView.unmount()

    // 2. Unmounted /api/v1/auth/me (HTTP 404) shows honest non-looping status banner
    mockReplace.mockClear()
    global.fetch = jest.fn(async () =>
      makeResponse(404, { detail: "Not Found" })
    ) as unknown as typeof fetch

    const unmountedView = render(
      <AuthProvider>
        <ProtectedRouteGuard>
          <div data-testid="unmounted-child">Unmounted Shell Child</div>
        </ProtectedRouteGuard>
      </AuthProvider>
    )

    expect(await screen.findByLabelText("Authentication backend status banner")).toHaveTextContent(
      /not mounted yet \(HTTP 404\)/i
    )
    expect(screen.getByTestId("unmounted-child")).toBeInTheDocument()
    expect(mockReplace).not.toHaveBeenCalled()
    unmountedView.unmount()

    // 3. Authenticated render + Logout even when /auth/logout returns 500 + stale /auth/me race cannot revive user
    mockReplace.mockClear()
    let resolveSlowRefresh!: (resp: ReturnType<typeof makeResponse>) => void
    global.fetch = jest.fn(async (input: RequestInfo | URL) => {
      const url = String(input)
      if (url.endsWith(AUTH_ME_ENDPOINT)) {
        return new Promise((resolve) => {
          resolveSlowRefresh = resolve
        })
      }
      if (url.endsWith(AUTH_LOGOUT_ENDPOINT)) {
        return makeResponse(500, { detail: "Logout downstream error" })
      }
      return makeResponse(200, {})
    }) as unknown as typeof fetch

    function AuthSessionTestHarness() {
      const { refreshSession, logout } = useAuth()
      return (
        <div>
          <button type="button" onClick={() => void refreshSession()}>
            Refresh Identity
          </button>
          <button type="button" onClick={() => void logout()}>
            Trigger Logout
          </button>
          <ProtectedRouteGuard>
            <div data-testid="authenticated-soc-content">Protected Knowledge Workspace</div>
          </ProtectedRouteGuard>
        </div>
      )
    }

    render(
      <AuthProvider initialUser={ANALYST_USER} initialStatus="authenticated" skipInitialCheck>
        <AuthSessionTestHarness />
      </AuthProvider>
    )

    expect(screen.getByTestId("authenticated-soc-content")).toBeInTheDocument()

    // Start slow refreshSession, then click Trigger Logout while it is still pending
    await user.click(screen.getByRole("button", { name: "Refresh Identity" }))
    await user.click(screen.getByRole("button", { name: "Trigger Logout" }))

    // Now resolve the stale slow /auth/me AFTER logout — must NOT revive session!
    await act(async () => {
      resolveSlowRefresh(makeResponse(200, ANALYST_USER))
    })

    expect(hasAuthAccessToken()).toBe(false)
    expect(screen.queryByTestId("authenticated-soc-content")).not.toBeInTheDocument()
    expect(await screen.findByText("Authentication Required")).toBeInTheDocument()
    expect(mockReplace).toHaveBeenCalledWith("/login?next=%2Fknowledge%3Fdomain%3Dioc_context")
  })

  it("enforces local expires_in token expiration before dispatching protected requests", async () => {
    jest.useFakeTimers()
    jest.setSystemTime(new Date("2026-12-09T12:00:00Z"))

    const fetchMock = jest.fn(async (input: RequestInfo | URL) => {
      const url = String(input)
      if (url.endsWith(AUTH_LOGIN_ENDPOINT)) {
        return makeResponse(200, {
          access_token: "short-lived-jwt-token",
          token_type: "bearer",
          expires_in: 60,
          user: ANALYST_USER,
        })
      }
      return makeResponse(200, { status: "healthy" })
    })
    global.fetch = fetchMock as unknown as typeof fetch

    await loginOperatorProvisional({ username: "analyst.day67", password: "ValidPassword1!" })
    expect(hasAuthAccessToken()).toBe(true)
    expect(isAuthAccessTokenExpired()).toBe(false)

    // Advance clock 61 seconds past expires_in=60
    jest.advanceTimersByTime(61_000)
    expect(isAuthAccessTokenExpired()).toBe(true)

    await expect(ApiClient.get("/api/v1/knowledge/status")).rejects.toMatchObject({
      status: 401,
    })
    expect(hasAuthAccessToken()).toBe(false)
    // Only the login request hit fetch; expired request was rejected locally before sending dead token
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })

  it("attaches Bearer authorization cleanly to Knowledge Explorer API calls when authenticated and distinguishes 401 vs 403", async () => {
    const seenAuthHeaders: Array<string | null> = []
    global.fetch = jest.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input)
      const headers = (init?.headers ?? {}) as Record<string, string>
      seenAuthHeaders.push(headers.Authorization ?? null)
      if (url.endsWith(AUTH_LOGIN_ENDPOINT)) {
        return makeResponse(200, {
          access_token: "authenticated-knowledge-jwt",
          token_type: "bearer",
          expires_in: 3600,
          user: ANALYST_USER,
        })
      }
      if (url.includes("/api/v1/knowledge/status")) {
        return makeResponse(200, {
          state: "healthy",
          diagnostic_code: "OK",
          rag_enabled: true,
          collection_names: ["autosoc_knowledge_v1"],
          collection_count: 1,
          collections: [],
          message: "Collections healthy",
          verified_via_live_probe: false,
        })
      }
      if (url.includes("/api/v1/knowledge/documents")) {
        return makeResponse(403, { detail: "Insufficient role for document list" })
      }
      return makeResponse(404, { detail: "Not Found" })
    }) as unknown as typeof fetch

    await loginOperatorProvisional({ username: "analyst.day67", password: "ValidPassword1!" })

    render(
      <AuthProvider initialUser={ANALYST_USER} initialStatus="authenticated" skipInitialCheck>
        <KnowledgeExplorerDashboard />
      </AuthProvider>
    )

    expect(
      await screen.findByText(/Signed in as analyst · Read-only knowledge view/i)
    ).toBeInTheDocument()
    expect(
      await screen.findByText(/Access Denied/i)
    ).toBeInTheDocument()
    expect(hasAuthAccessToken()).toBe(true)
    expect(seenAuthHeaders).toContain("Bearer authenticated-knowledge-jwt")
  })

  it("normalizes backend tenant_id on AuthUserDTO and handles HTTP 503 unconfigured auth cleanly", async () => {
    global.fetch = jest.fn(async (input: RequestInfo | URL) => {
      const url = String(input)
      if (url.endsWith(AUTH_LOGIN_ENDPOINT)) {
        return makeResponse(200, {
          access_token: "tenant-scoped-jwt",
          token_type: "bearer",
          expires_in: 900,
          refresh_expires_in: 28800,
          user: {
            ...ANALYST_USER,
            tenant_id: "tenant-alpha",
          },
        })
      }
      return makeResponse(401, { detail: "Unauthorized" })
    }) as unknown as typeof fetch

    const res = await loginOperatorProvisional({
      username: "analyst.day67",
      password: "ValidPassword1!",
    })
    expect(res.user?.tenant_id).toBe("tenant-alpha")
    expect(res.refresh_expires_in).toBe(28800)

    clearAuthAccessToken()
    global.fetch = jest.fn(async (input: RequestInfo | URL) => {
      const url = String(input)
      if (url.endsWith(AUTH_ME_ENDPOINT)) {
        return makeResponse(401, { detail: "Authentication service is not configured" })
      }
      if (url.endsWith(AUTH_LOGIN_ENDPOINT)) {
        return makeResponse(503, { detail: "Authentication service is not configured" })
      }
      return makeResponse(404, { detail: "Not Found" })
    }) as unknown as typeof fetch

    const user = userEvent.setup()
    render(
      <AuthProvider>
        <LoginPage />
      </AuthProvider>
    )
    await user.type(screen.getByLabelText(/Username or Email/i), "analyst.day67")
    await user.type(screen.getByLabelText(/Password/i), "ValidPassword1!")
    await user.click(screen.getByRole("button", { name: /^Sign In$/i }))
    expect(
      await screen.findByText(/not configured on the backend yet \(HTTP 503\)/i)
    ).toBeInTheDocument()
  })

  it("attaches the active Bearer token to POST /api/v1/auth/logout for server revocation while clearing memory immediately", async () => {
    let logoutAuthHeader: string | null = null
    let logoutCalled = false
    global.fetch = jest.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input)
      const headers = (init?.headers ?? {}) as Record<string, string>
      if (url.endsWith(AUTH_LOGIN_ENDPOINT)) {
        return makeResponse(200, {
          access_token: "live-logout-jti-jwt",
          token_type: "bearer",
          expires_in: 900,
          user: ANALYST_USER,
        })
      }
      if (url.endsWith(AUTH_LOGOUT_ENDPOINT)) {
        logoutCalled = true
        logoutAuthHeader = headers.Authorization ?? null
        expect(hasAuthAccessToken()).toBe(false)
        return makeResponse(200, { logged_out: true, revoked_at: "2026-12-09T16:15:00Z" })
      }
      return makeResponse(200, ANALYST_USER)
    }) as unknown as typeof fetch

    function LogoutHarness() {
      const { user, login, logout } = useAuth()
      return (
        <div>
          <span data-testid="auth-user-state">{user ? user.username : "none"}</span>
          <button
            type="button"
            onClick={() => void login({ username: "analyst.day67", password: "ValidPassword1!" })}
          >
            Do Login
          </button>
          <button type="button" onClick={() => void logout()}>
            Do Logout
          </button>
        </div>
      )
    }

    const user = userEvent.setup()
    render(
      <AuthProvider skipInitialCheck>
        <LogoutHarness />
      </AuthProvider>
    )

    await user.click(screen.getByRole("button", { name: "Do Login" }))
    await waitFor(() => expect(screen.getByTestId("auth-user-state")).toHaveTextContent("analyst.day67"))
    expect(hasAuthAccessToken()).toBe(true)

    await user.click(screen.getByRole("button", { name: "Do Logout" }))
    await waitFor(() => expect(logoutCalled).toBe(true))
    expect(logoutAuthHeader).toBe("Bearer live-logout-jti-jwt")
    expect(screen.getByTestId("auth-user-state")).toHaveTextContent("none")
    expect(hasAuthAccessToken()).toBe(false)
  })
})
