import React from "react"
import { act, render, renderHook, screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { AuthProvider, useAuth } from "@/features/auth"
import { Sidebar } from "@/components/layout/sidebar"
import { AlertsDashboard, AlertDetailPanel } from "@/features/alerts"
import { IncidentsDashboard } from "@/features/incidents"
import { NormalizedEventExplorer } from "@/features/events/normalized-event-explorer"
import { PipelineStatsPanel } from "@/features/system/pipeline-stats-panel"
import { useRealtimeAlerts } from "@/hooks/use-realtime-alerts"
import {
  ApiClient,
  ApiError,
  canUserPerformAlertOrIncidentMutation,
  clearAuthAccessToken,
  fetchCurrentUserProvisional,
  hasAuthAccessToken,
  loginOperatorProvisional,
  queryEvents,
  queryNormalizedEvents,
  setAuthAccessToken,
} from "@/lib/api"
import type { AlertDetailResponse, AlertResponse, AuthUser } from "@/types"

jest.mock("next/navigation", () => ({
  usePathname: () => "/alerts",
  useSearchParams: () => new URLSearchParams(""),
  useRouter: () => ({ push: jest.fn(), replace: jest.fn() }),
}))

function makeWireAlert(overrides: Partial<AlertResponse> = {}): Record<string, unknown> {
  return {
    alert_id: "11111111-1111-4111-8111-111111111111",
    detector_id: "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001",
    detector_type: "rule_sigma",
    detector_version: "1.0.0",
    rule_name: "Encoded PowerShell Execution",
    rule_family: "sigma:windows.process_creation",
    rule_id: "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001",
    model_id: null,
    title: "Suspicious Encoded PowerShell on wkst-01",
    description: "Sigma detection matched encoded command execution.",
    severity: 4,
    confidence: 0.95,
    status: "open",
    host: "wkst-01.corp.local",
    user: "alice",
    source_type: "sysmon",
    dedup_hash: "a".repeat(64),
    dedup_window_seconds: 300,
    detection_count: 2,
    first_seen: "2026-12-06T10:00:00Z",
    last_seen: "2026-12-06T10:02:00Z",
    incident_id: "33333333-3333-4333-8333-333333333333",
    assigned_to: null,
    notes: null,
    latest_detection_result_id: "55555555-5555-4555-8555-555555555555",
    event_ids: ["22222222-2222-4222-8222-222222222222"],
    detection_result_ids: ["55555555-5555-4555-8555-555555555555"],
    evidence: [{ field: "process.command_line", value: "powershell -enc SQBFAFgA" }],
    matched_indicators: ["EncodedCommand"],
    mitre_tactics: ["TA0002"],
    mitre_techniques: ["T1059.001"],
    explanation: "Encoded PowerShell flag observed",
    metadata: {},
    created_at: "2026-12-06T10:00:01Z",
    updated_at: "2026-12-06T10:02:01Z",
    ...overrides,
  }
}

function mockFetchResponse(
  status: number,
  body: unknown,
  headers: Record<string, string> = {}
): {
  ok: boolean
  status: number
  statusText: string
  headers: { get: (k: string) => string | null }
  json: () => Promise<unknown>
  text: () => Promise<string>
} {
  const normalizedHeaders = new Map<string, string>(
    Object.entries({ "content-type": "application/json", ...headers }).map(([k, v]) => [
      k.toLowerCase(),
      v,
    ])
  )
  return {
    ok: status >= 200 && status < 300,
    status,
    statusText: status === 401 ? "Unauthorized" : status === 403 ? "Forbidden" : "OK",
    headers: {
      get: (key: string) => normalizedHeaders.get(key.toLowerCase()) ?? null,
    },
    json: async () => body,
    text: async () => JSON.stringify(body),
  }
}
function makeWireAlertDetail(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    ...makeWireAlert(),
    evidence_summary: [{ field: "process.command_line", value: "powershell -enc SQBFAFgA" }],
    linked_detection_result_ids: ["55555555-5555-4555-8555-555555555555"],
    linked_events: [],
    lifecycle_history: [],
    status_history_count: 0,
    ...overrides,
  }
}

function AuthStatusProbe() {
  const { user, status, error } = useAuth()
  return (
    <div>
      <span data-testid="auth-status">{status}</span>
      <span data-testid="auth-username">{user?.username ?? "none"}</span>
      <span data-testid="auth-error">{error ?? ""}</span>
    </div>
  )
}

describe("Day 46 Session Security: 401 Expiry vs 403 Permission Preservation (Option A)", () => {
  afterEach(() => {
    clearAuthAccessToken()
    window.localStorage.clear()
    window.sessionStorage.clear()
    jest.restoreAllMocks()
  })

  it("clears in-memory session on mid-session 401 without leaking token, while keeping Option A storage empty", async () => {
    const secretJwt = "header.payload.secret-expired-jwt-999"
    const warnSpy = jest.spyOn(console, "warn").mockImplementation(() => {})
    const errSpy = jest.spyOn(console, "error").mockImplementation(() => {})

    global.fetch = jest.fn(async (input: RequestInfo | URL) => {
      const url = String(input)
      if (url.endsWith("/api/v1/auth/login")) {
        return mockFetchResponse(200, {
          access_token: secretJwt,
          token_type: "bearer",
          user: { user_id: "usr-analyst-1", username: "analyst1", role: "analyst", is_active: true },
        })
      }
      return mockFetchResponse(
        401,
        { detail: "Token expired" },
        { "x-request-id": "req-401-exp" }
      )
    }) as unknown as typeof fetch

    const { unmount } = render(
      <AuthProvider skipInitialCheck>
        <AuthStatusProbe />
        <Sidebar />
        <AlertsDashboard enableRealtime={false} />
      </AuthProvider>
    )

    // Sign in under Option A in-memory token model
    await act(async () => {
      await loginOperatorProvisional({ username: "analyst1", password: "ValidPassword123!" })
    })
    await act(async () => {
      try {
        await fetchCurrentUserProvisional()
      } catch {
        // Expected 401 from /auth/me clears session cleanly via ApiClient listener
      }
    })

    expect(hasAuthAccessToken()).toBe(false)
    expect(screen.getByTestId("auth-status")).toHaveTextContent("unauthenticated")
    expect(screen.getByTestId("auth-username")).toHaveTextContent("none")
    expect(screen.getByTestId("auth-error")).toHaveTextContent(/HTTP 401/i)
    expect(screen.getByText("Session Expired")).toBeInTheDocument()
    expect(screen.getByRole("link", { name: /sign in to view alerts/i })).toHaveAttribute(
      "href",
      "/login?next=%2Falerts"
    )
    expect(window.localStorage.length).toBe(0)
    expect(window.sessionStorage.length).toBe(0)
    expect(document.body.textContent).not.toContain(secretJwt)

    const logsCombined = [
      ...warnSpy.mock.calls.flat().map(String),
      ...errSpy.mock.calls.flat().map(String),
    ].join(" ")
    expect(logsCombined).not.toContain(secretJwt)
    expect(logsCombined).not.toContain("ValidPassword123!")

    // Simulating hard refresh under Option A starts cleanly unauthenticated
    unmount()
    expect(hasAuthAccessToken()).toBe(false)
    render(
      <AuthProvider>
        <AuthStatusProbe />
      </AuthProvider>
    )
    await waitFor(() => {
      expect(screen.getByTestId("auth-status")).toHaveTextContent("unauthenticated")
    })
    expect(screen.getByTestId("auth-username")).toHaveTextContent("none")
  })

  it("never logs out a valid user or clears token when backend returns HTTP 403 Forbidden", async () => {
    setAuthAccessToken("valid-readonly-jwt-token")
    const readOnlyUser: AuthUser = {
      user_id: "usr-ro-46",
      username: "auditor46",
      role: "read_only",
      is_active: true,
    }

    global.fetch = jest.fn(async () =>
      mockFetchResponse(403, { detail: "Insufficient role" }, { "x-request-id": "req-403-perm" })
    ) as unknown as typeof fetch

    render(
      <AuthProvider initialUser={readOnlyUser} skipInitialCheck>
        <AuthStatusProbe />
        <Sidebar />
        <AlertsDashboard enableRealtime={false} />
        <PipelineStatsPanel enableLiveAlerts={false} />
      </AuthProvider>
    )

    expect(await screen.findByText("Access Denied")).toBeInTheDocument()
    expect(await screen.findByText(/Access denied \(HTTP 403\): your current role cannot view pipeline statistics/i)).toBeInTheDocument()
    expect(hasAuthAccessToken()).toBe(true)
    expect(screen.getByTestId("auth-status")).toHaveTextContent("authenticated")
    expect(screen.getByTestId("auth-username")).toHaveTextContent("auditor46")
    expect(screen.getAllByText("auditor46")).toHaveLength(2)
    expect(screen.getByRole("button", { name: /sign out/i })).toBeInTheDocument()
    expect(screen.queryByRole("link", { name: /sign in to view alerts/i })).not.toBeInTheDocument()
  })

  it("enforces client-side role matrix while hiding controls for read_only, service, agent, and unauthenticated users", () => {
    const matrix: Array<[AuthUser | null, boolean]> = [
      [{ user_id: "u1", username: "admin1", role: "admin", is_active: true }, true],
      [{ user_id: "u2", username: "sr1", role: "senior_analyst", is_active: true }, true],
      [{ user_id: "u3", username: "an1", role: "analyst", is_active: true }, true],
      [{ user_id: "u4", username: "ro1", role: "read_only", is_active: true }, false],
      [{ user_id: "u5", username: "svc1", role: "service", is_active: true }, false],
      [{ user_id: "u6", username: "ag1", role: "agent", is_active: true }, false],
      [{ user_id: "u7", username: "dis1", role: "admin", is_active: false }, false],
      [null, false],
    ]
    for (const [user, expected] of matrix) {
      expect(canUserPerformAlertOrIncidentMutation(user)).toBe(expected)
    }

    const serviceUser: AuthUser = {
      user_id: "u5",
      username: "svc-ingest",
      role: "service",
      is_active: true,
    }
    render(
      <AlertDetailPanel
        alert={makeWireAlertDetail() as unknown as AlertDetailResponse}
        isLoading={false}
        error={null}
        canMutate={canUserPerformAlertOrIncidentMutation(serviceUser)}
        authStatus="authenticated"
        onBack={jest.fn()}
      />
    )
    expect(screen.queryByRole("button", { name: /confirm status update/i })).not.toBeInTheDocument()
    expect(screen.getByLabelText("Alert mutation authorization notice")).toBeInTheDocument()
  })
})

describe("Day 46 Alerts 409 Auto-Refresh & Day 47 Incident Read-Only Posture", () => {
  afterEach(() => {
    jest.restoreAllMocks()
  })

  it("refreshes alert detail automatically on HTTP 409 conflict without faking optimistic status change", async () => {
    const user = userEvent.setup()
    jest.spyOn(ApiClient, "get").mockImplementation((endpoint: string) => {
      if (endpoint.startsWith("/api/v1/alerts/11111111-1111-4111-8111-111111111111")) {
        return Promise.resolve(
          makeWireAlertDetail({ status: "acknowledged", assigned_to: "other-analyst" })
        )
      }
      return Promise.resolve({
        items: [makeWireAlert()],
        count: 1,
        total: 1,
        limit: 20,
        offset: 0,
        has_more: false,
      })
    })
    jest
      .spyOn(ApiClient, "patch")
      .mockRejectedValueOnce(new ApiError(409, "Conflict", undefined, "req-409-alert"))

    const analyst: AuthUser = {
      user_id: "usr-a1",
      username: "analyst1",
      role: "analyst",
      is_active: true,
    }
    const initialDetail = makeWireAlertDetail({ status: "open" })

    const fetchDetailSpy = jest
      .fn()
      .mockResolvedValueOnce(makeWireAlertDetail({ status: "open" }))
      .mockResolvedValueOnce(
        makeWireAlertDetail({ status: "acknowledged", assigned_to: "other-analyst" })
      )

    render(
      <AlertsDashboard
        currentUser={analyst}
        enableRealtime={false}
        onFetchAlertDetail={fetchDetailSpy}
      />
    )

    await screen.findByText("Suspicious Encoded PowerShell on wkst-01")
    await user.click(screen.getByRole("button", { name: /inspect/i }))

    await waitFor(() => {
      expect(fetchDetailSpy).toHaveBeenCalledTimes(1)
    })

    await user.click(screen.getByRole("button", { name: "Acknowledged" }))
    await user.click(screen.getByRole("button", { name: /confirm status update/i }))

    expect(await screen.findByRole("alert")).toHaveTextContent(/Alert status update conflict \(HTTP 409\)/i)
    await waitFor(() => {
      expect(fetchDetailSpy).toHaveBeenCalledTimes(2)
    })
    expect(initialDetail.status).toBe("open")

    // Returning to queue must reflect server-refreshed "Acknowledged" status immediately
    await user.click(screen.getByRole("button", { name: /back to alerts/i }))
    expect(await screen.findByText("Suspicious Encoded PowerShell on wkst-01")).toBeInTheDocument()
    expect(screen.getAllByText(/^Acknowledged$/i).length).toBeGreaterThanOrEqual(1)
  })

  it("keeps IncidentsDashboard read-only with distinct 401 Sign In and 403 Access Denied states", async () => {
    const patchSpy = jest.spyOn(ApiClient, "patch")
    jest
      .spyOn(ApiClient, "get")
      .mockRejectedValueOnce(new ApiError(401, "Unauthorized"))
      .mockRejectedValueOnce(new ApiError(403, "Forbidden"))

    render(<IncidentsDashboard />)

    expect(await screen.findByText("Authentication Required")).toBeInTheDocument()
    expect(screen.getByRole("link", { name: /sign in to view incidents/i })).toHaveAttribute(
      "href",
      "/login?next=%2Fincidents"
    )

    await userEvent.setup().click(screen.getByRole("button", { name: /try again/i }))
    expect(await screen.findByText("Access Denied")).toBeInTheDocument()
    expect(screen.queryByRole("link", { name: /sign in to view incidents/i })).not.toBeInTheDocument()
    expect(patchSpy).not.toHaveBeenCalled()
  })
})

describe("Day 47 Event Explorer /api/v1/events Alignment, Cancellation & XSS Safety", () => {
  afterEach(() => {
    jest.restoreAllMocks()
  })

  it("passes AbortSignal cleanly, cancels superseded searches, neutralizes XSS command_line, and preserves queryNormalizedEvents compat", async () => {
    const user = userEvent.setup()
    const capturedSignals: AbortSignal[] = []
    const getSpy = jest.spyOn(ApiClient, "get").mockImplementation((_url, opts) => {
      if (opts?.signal) capturedSignals.push(opts.signal)
      return Promise.resolve({
        items: [
          {
            event_id: "evt-xss-1",
            ingestion_id: "ing-xss-1",
            raw_envelope_id: 2,
            timestamp: "2026-12-06T10:15:00Z",
            source_type: "sysmon",
            sensor_id: "win-01",
            event_category: "process",
            event_type: "process.create",
            host: "wkst-02.corp.local",
            domain: "evil.example.com",
            command_line: '<script>alert("xss")</script> cmd.exe /c whoami',
            severity: 4,
            normalization_status: "normalized",
            created_at: "2026-12-06T10:15:01Z",
          },
        ],
        count: 1,
        total: 1,
        limit: 20,
        offset: 0,
        has_more: false,
      })
    })

    const { unmount } = render(<NormalizedEventExplorer />)
    expect(await screen.findByText(/Cmd: <script>alert\("xss"\)<\/script>/i)).toBeInTheDocument()
    expect(document.querySelector("script")).toBeNull()
    expect(capturedSignals.length).toBeGreaterThanOrEqual(1)
    expect(capturedSignals[0]?.aborted).toBe(false)

    await user.type(screen.getByLabelText("Search command line"), "whoami")
    await user.click(screen.getByRole("button", { name: /^search$/i }))

    await waitFor(() => {
      expect(getSpy.mock.calls[getSpy.mock.calls.length - 1]?.[0]).toContain("/api/v1/events?")
      expect(getSpy.mock.calls[getSpy.mock.calls.length - 1]?.[0]).toContain("command_line=whoami")
    })
    // Prior request signal aborted automatically by useEffect cleanup
    expect(capturedSignals[0]?.aborted).toBe(true)

    // Backward compatibility helpers target their exact respective routes
    await queryEvents({ command_line: "whoami" })
    expect(getSpy.mock.calls[getSpy.mock.calls.length - 1]?.[0]).toContain("/api/v1/events?")
    await queryNormalizedEvents({ search: "whoami" })
    expect(getSpy.mock.calls[getSpy.mock.calls.length - 1]?.[0]).toContain(
      "/api/v1/events/normalized?"
    )

    const lastSignal = capturedSignals[capturedSignals.length - 1]
    unmount()
    expect(lastSignal?.aborted).toBe(true)
  })
})

describe("Day 47 Realtime Polling Burst Limit, Overlap & 401/403 Halt", () => {
  beforeEach(() => {
    jest.useFakeTimers()
  })

  afterEach(() => {
    jest.useRealTimers()
    clearAuthAccessToken()
    jest.restoreAllMocks()
  })

  it("caps multi-page burst drains at MAX_DRAIN_PAGES=5, deduplicates same-timestamp updates, and handles 403 without clearing token", async () => {
    setAuthAccessToken("active-readonly-poll-token")

    const makePage = (pageNum: number, hasMore: boolean) => ({
      items: Array.from({ length: 100 }, (_, idx) =>
        makeWireAlert({
          alert_id: `00000000-0000-4000-8000-${String(pageNum * 100 + idx).padStart(12, "0")}`,
          updated_at: "2026-12-06T12:00:00Z",
          created_at: "2026-12-06T12:00:00Z",
        })
      ),
      count: 100,
      total: 600,
      limit: 100,
      offset: pageNum * 100,
      has_more: hasMore,
    })

    const getSpy = jest
      .spyOn(ApiClient, "get")
      .mockResolvedValueOnce(makePage(0, true))
      .mockResolvedValueOnce(makePage(1, true))
      .mockResolvedValueOnce(makePage(2, true))
      .mockResolvedValueOnce(makePage(3, true))
      .mockResolvedValueOnce(makePage(4, true)) // 5th page still has has_more=true; loop stops at 5 pages!
      .mockResolvedValueOnce({
        items: [
          makeWireAlert({
            alert_id: "00000000-0000-4000-8000-000000000001",
            detection_count: 9,
            updated_at: "2026-12-06T12:00:00Z",
          }),
        ],
        count: 1,
        total: 1,
        limit: 100,
        offset: 0,
        has_more: false,
      })
      .mockRejectedValueOnce(new ApiError(403, "Forbidden"))

    const { result, unmount } = renderHook(() => useRealtimeAlerts({ baseIntervalMs: 5000 }))

    await act(async () => {
      for (let i = 0; i < 6; i += 1) {
        await Promise.resolve()
      }
    })

    // Strictly bounded to 5 pages (500 alerts max per poll cycle)
    expect(getSpy).toHaveBeenCalledTimes(5)
    expect(result.current.alerts).toHaveLength(500)
    expect(result.current.connectionState).toBe("live")
    // 2s overlap cursor before 2026-12-06T12:00:00Z -> 11:59:58.000Z
    expect(result.current.cursorSince).toBe("2026-12-06T11:59:58.000Z")

    // Next poll uses overlapped cursor & updates alert_id ...0001 in-place cleanly without duplicate row
    await act(async () => {
      jest.advanceTimersByTime(5000)
      await Promise.resolve()
      await Promise.resolve()
    })
    expect(getSpy).toHaveBeenCalledTimes(6)
    expect(result.current.alerts).toHaveLength(500)
    expect(
      result.current.alerts.find((a) => a.alert_id === "00000000-0000-4000-8000-000000000001")
        ?.detection_count
    ).toBe(9)

    // 403 Forbidden halts automatic polling without wiping valid token
    await act(async () => {
      jest.advanceTimersByTime(5000)
      await Promise.resolve()
      await Promise.resolve()
    })
    expect(getSpy).toHaveBeenCalledTimes(7)
    expect(result.current.connectionState).toBe("unauthorized")
    expect(result.current.error).toMatch(/Access denied \(HTTP 403\)/i)
    expect(hasAuthAccessToken()).toBe(true)

    await act(async () => {
      jest.advanceTimersByTime(20000)
    })
    expect(getSpy).toHaveBeenCalledTimes(7)
    unmount()
  })

  it("preserves ?since= cursor and restores live state across enabled toggles with deferInitialPoll", async () => {
    const getSpy = jest.spyOn(ApiClient, "get").mockResolvedValue({
      items: [],
      count: 0,
      total: 0,
      limit: 100,
      offset: 0,
      has_more: false,
    })

    const seededAlert = makeWireAlert({
      updated_at: "2026-12-06T12:10:00Z",
    }) as unknown as AlertResponse
    const { result, rerender, unmount } = renderHook(
      ({ enabled }: { enabled: boolean }) =>
        useRealtimeAlerts({
          enabled,
          deferInitialPoll: true,
          baseIntervalMs: 10_000,
        }),
      { initialProps: { enabled: true } }
    )

    act(() => {
      result.current.seedAlerts([seededAlert])
    })
    expect(result.current.cursorSince).toBe("2026-12-06T12:09:58.000Z")
    expect(result.current.connectionState).toBe("live")

    // Inspect alert -> disables polling temporarily; Back to Alerts -> re-enables with deferInitialPoll
    rerender({ enabled: false })
    expect(result.current.connectionState).toBe("paused")
    rerender({ enabled: true })

    expect(result.current.cursorSince).toBe("2026-12-06T12:09:58.000Z")
    expect(result.current.connectionState).toBe("live")

    await act(async () => {
      jest.advanceTimersByTime(10_000)
      await Promise.resolve()
      await Promise.resolve()
    })
    expect(getSpy).toHaveBeenCalledTimes(1)
    expect(getSpy.mock.calls[0][0]).toContain("since=2026-12-06T12%3A09%3A58.000Z")
    unmount()
  })
})
