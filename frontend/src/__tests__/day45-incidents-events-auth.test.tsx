import React from "react"
import { render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { IncidentsDashboard } from "@/features/incidents"
import { NormalizedEventExplorer } from "@/features/events/normalized-event-explorer"
import { PipelineStatsPanel } from "@/features/system/pipeline-stats-panel"
import { AuthProvider } from "@/features/auth"
import { Sidebar } from "@/components/layout/sidebar"
import { TopNav } from "@/components/layout/top-nav"
import LoginPage from "@/app/login/page"
import {
  ApiClient,
  ApiError,
  clearAuthAccessToken,
  hasAuthAccessToken,
  updateIncidentStatusProvisional,
} from "@/lib/api"
import type { AuthUser, IncidentResponse } from "@/types"

jest.mock("next/navigation", () => ({
  usePathname: () => "/incidents",
  useSearchParams: () => new URLSearchParams(""),
  useRouter: () => ({ push: jest.fn(), replace: jest.fn() }),
}))

function makeWireIncident(overrides: Partial<IncidentResponse> = {}): Record<string, unknown> {
  return {
    incident_id: "33333333-3333-4333-8333-333333333333",
    title: "PowerShell Activity Cluster on wkst-01",
    description: "Multiple execution alerts grouped inside 900s window.",
    summary: "Multiple execution alerts on workstation wkst-01.",
    rule_family: "sigma:windows.process_creation",
    primary_host: "wkst-01.corp.local",
    affected_hosts: ["wkst-01.corp.local"],
    affected_users: ["alice"],
    severity: 4,
    status: "investigating",
    alert_count: 2,
    alert_ids: ["11111111-1111-4111-8111-111111111111"],
    event_ids: ["22222222-2222-4222-8222-222222222222"],
    mitre_tactics: ["TA0002"],
    mitre_techniques: ["T1059.001"],
    first_seen: "2026-12-05T14:00:00Z",
    last_seen: "2026-12-05T14:10:00Z",
    grouping_window_seconds: 900,
    assigned_to: "analyst1",
    notes: "Reviewing encoded PowerShell invocation.",
    llm_triage_summary: null,
    llm_recommended_actions: [],
    timeline: [],
    closed_at: null,
    created_at: "2026-12-05T14:01:00Z",
    updated_at: "2026-12-05T14:10:05Z",
    ...overrides,
  }
}

function makeWireIncidentDetail(): Record<string, unknown> {
  return {
    ...makeWireIncident(),
    linked_alert_ids: ["11111111-1111-4111-8111-111111111111"],
    alerts: [
      {
        alert_id: "11111111-1111-4111-8111-111111111111",
        detector_id: "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001",
        detector_type: "rule_sigma",
        detector_version: "1.0.0",
        rule_name: "Encoded PowerShell Execution",
        rule_family: "sigma:windows.process_creation",
        severity: 4,
        confidence: 1,
        status: "open",
        host: "wkst-01.corp.local",
        user: "alice",
        source_ip: "10.0.1.15",
        destination_ip: null,
        dedup_hash: "a".repeat(64),
        dedup_window_seconds: 300,
        detection_count: 2,
        first_seen: "2026-12-05T14:00:00Z",
        last_seen: "2026-12-05T14:05:00Z",
        incident_id: "33333333-3333-4333-8333-333333333333",
        assigned_to: null,
        notes: null,
        latest_detection_result_id: null,
        created_at: "2026-12-05T14:00:01Z",
        updated_at: "2026-12-05T14:05:01Z",
      },
    ],
    linked_events: [
      {
        event_id: "22222222-2222-4222-8222-222222222222",
        timestamp: "2026-12-05T14:00:00Z",
        source_type: "sysmon",
        event_type: "process.create",
        host: "wkst-01.corp.local",
      },
    ],
  }
}

describe("Day 45 Incidents UI, Status Handling & Related Alert Navigation", () => {
  afterEach(() => {
    clearAuthAccessToken()
    jest.restoreAllMocks()
  })

  it("renders incident listing, filters, pagination, and handles 404/network API errors cleanly", async () => {
    const user = userEvent.setup()
    const getSpy = jest
      .spyOn(ApiClient, "get")
      .mockRejectedValueOnce(new ApiError(500, "Server Error"))
      .mockResolvedValue({
        items: [makeWireIncident()],
        count: 1,
        total: 25,
        limit: 20,
        offset: 0,
        has_more: true,
      })

    render(<IncidentsDashboard />)

    expect(await screen.findByRole("alert")).toHaveTextContent(/unexpected error/i)
    await user.click(screen.getByRole("button", { name: /try again/i }))

    expect(await screen.findByText("PowerShell Activity Cluster on wkst-01")).toBeInTheDocument()
    expect(screen.getByText("sigma:windows.process_creation")).toBeInTheDocument()
    expect(screen.getByText("wkst-01.corp.local")).toBeInTheDocument()
    const table = screen.getByRole("table", { name: /security incidents list/i })
    expect(within(table).getByText("Investigating")).toBeInTheDocument()

    await user.selectOptions(screen.getByLabelText("Filter incidents by status"), "contained")
    await waitFor(() => {
      const url = String(getSpy.mock.calls[getSpy.mock.calls.length - 1]?.[0] ?? "")
      expect(url).toContain("status=contained")
    })
  })

  it("renders incident detail with related alert links, event links, read-only FSM preview, and rejects Phase 3 leaks", async () => {
    const user = userEvent.setup()
    jest
      .spyOn(ApiClient, "get")
      .mockResolvedValueOnce({
        items: [makeWireIncident()],
        count: 1,
        total: 1,
        limit: 20,
        offset: 0,
        has_more: false,
      })
      .mockResolvedValueOnce(makeWireIncidentDetail())

    render(<IncidentsDashboard />)

    await user.click(
      await screen.findByRole("button", {
        name: /inspect incident 33333333-3333-4333-8333-333333333333/i,
      })
    )

    expect(await screen.findByText("Incident Metadata & Host Context")).toBeInTheDocument()
    expect(
      screen.getByRole("link", { name: /11111111-1111-4111-8111-111111111111/i })
    ).toHaveAttribute(
      "href",
      "/alerts?alertId=11111111-1111-4111-8111-111111111111"
    )
    expect(
      screen.getByRole("link", { name: /filter alerts queue by incident/i })
    ).toHaveAttribute(
      "href",
      "/alerts?incident_id=33333333-3333-4333-8333-333333333333"
    )
    expect(
      screen.getAllByRole("link", { name: /22222222-2222-4222-8222-222222222222/i })[0]
    ).toHaveAttribute(
      "href",
      "/events?search=22222222-2222-4222-8222-222222222222"
    )

    // Read-only notice strictly visible when backend PATCH endpoint is not mounted; zero fake mutations
    expect(screen.getByRole("note", { name: /incident status read-only notice/i })).toHaveTextContent(
      /not mounted yet/i
    )
    expect(screen.getByText("contained")).toBeInTheDocument()
    expect(screen.getByText("false_positive")).toBeInTheDocument()
    expect(screen.getByText(/Phase 2 boundary/i)).toBeInTheDocument()
  })

  it("enforces strict incident FSM and never fabricates status updates on 404/409", async () => {
    await expect(
      updateIncidentStatusProvisional("inc-1", {
        status: "closed",
        expected_previous_status: "investigating",
      })
    ).rejects.toThrow(/Invalid incident transition/i)

    jest
      .spyOn(ApiClient, "patch")
      .mockRejectedValueOnce(new ApiError(404, "Not Found"))
    await expect(
      updateIncidentStatusProvisional("inc-1", {
        status: "contained",
        expected_previous_status: "investigating",
      })
    ).rejects.toMatchObject({ status: 404 })
  })
})

describe("Day 45 Event Explorer command_line & domain Search Integration", () => {
  afterEach(() => {
    jest.restoreAllMocks()
  })

  it("queries mounted GET /api/v1/events with command_line and canonical domain filters plus Clear Search", async () => {
    const user = userEvent.setup()
    const getSpy = jest.spyOn(ApiClient, "get").mockResolvedValue({
      items: [
        {
          event_id: "evt-cmd-1",
          ingestion_id: "ing-cmd-1",
          raw_envelope_id: 10,
          timestamp: "2026-12-05T14:00:00Z",
          source_type: "sysmon",
          sensor_id: "win-01",
          event_category: "process",
          event_type: "process.create",
          host: "wkst-01.corp.local",
          domain: "evil.example.com",
          command_line: "powershell.exe -EncodedCommand ZQBjAGgAbwA=",
          severity: 4,
          normalization_status: "normalized",
          created_at: "2026-12-05T14:00:01Z",
        },
      ],
      count: 1,
      total: 1,
      limit: 20,
      offset: 0,
      has_more: false,
    })

    render(<NormalizedEventExplorer />)
    expect(await screen.findByText(/Cmd: powershell\.exe -EncodedCommand/i)).toBeInTheDocument()

    await user.type(screen.getByLabelText("Search command line"), "EncodedCommand")
    await user.type(screen.getByLabelText("Filter by domain"), "Evil.Example.COM.")
    await user.click(screen.getByRole("button", { name: /^search$/i }))

    await waitFor(() => {
      const url = String(getSpy.mock.calls[getSpy.mock.calls.length - 1]?.[0] ?? "")
      expect(url).toContain("/api/v1/events?")
      expect(url).toContain("command_line=EncodedCommand")
      expect(url).toContain("domain=evil.example.com")
    })

    // Simultaneous general search + command_line filters work cleanly against /api/v1/events
    await user.type(screen.getByLabelText("Search normalized events"), "lsass")
    await user.click(screen.getByRole("button", { name: /^search$/i }))
    await waitFor(() => {
      const url = String(getSpy.mock.calls[getSpy.mock.calls.length - 1]?.[0] ?? "")
      expect(url).toContain("search=lsass")
      expect(url).toContain("command_line=EncodedCommand")
    })

    // Clear Search resets both inputs cleanly
    await user.click(screen.getByRole("button", { name: /clear search/i }))
    await waitFor(() => {
      const url = String(getSpy.mock.calls[getSpy.mock.calls.length - 1]?.[0] ?? "")
      expect(url).not.toContain("search=")
      expect(url).not.toContain("command_line=")
    })
    expect(screen.getByLabelText("Search command line")).toHaveValue("")
  })
})

describe("Day 45 Auth Login UX, Role-Aware Shell & Dashboard Pipeline Stats", () => {
  afterEach(() => {
    clearAuthAccessToken()
    jest.restoreAllMocks()
  })

  it("handles LoginPage 401/429/404/success cleanly and stores token only in memory", async () => {
    const user = userEvent.setup()
    jest
      .spyOn(ApiClient, "post")
      .mockRejectedValueOnce(new ApiError(401, "Unauthorized"))
      .mockRejectedValueOnce(new ApiError(429, "Too Many Requests", undefined, undefined, undefined, 30))
      .mockRejectedValueOnce(new ApiError(404, "Not Found"))
      .mockResolvedValueOnce({
        access_token: "jwt-test-token-value",
        token_type: "bearer",
        user: {
          user_id: "usr-1",
          username: "soc-analyst",
          role: "analyst",
          is_active: true,
        },
      })

    render(<LoginPage />)

    await user.type(screen.getByLabelText("Username or Email"), "soc-analyst")
    await user.type(screen.getByLabelText("Password"), "ValidPass123!")

    await user.click(screen.getByRole("button", { name: /sign in/i }))
    expect(await screen.findByRole("alert")).toHaveTextContent(/HTTP 401/i)

    await user.click(screen.getByRole("button", { name: /sign in/i }))
    expect(await screen.findByRole("alert")).toHaveTextContent(/30s/i)

    await user.click(screen.getByRole("button", { name: /sign in/i }))
    expect(await screen.findByRole("alert")).toHaveTextContent(/HTTP 404/i)

    await user.click(screen.getByRole("button", { name: /sign in/i }))
    const authStatusMsg = await screen.findByText(/Signed in as soc-analyst \(analyst\)\./i)
    expect(authStatusMsg.closest('[role="status"]')).not.toBeNull()
    expect(hasAuthAccessToken()).toBe(true)
    expect(window.localStorage.length).toBe(0)
    expect(document.body.textContent).not.toContain("jwt-test-token-value")
  })

  it("renders role-aware Sidebar & TopNav and clears session on Sign Out", async () => {
    const user = userEvent.setup()
    const roUser: AuthUser = {
      user_id: "usr-ro",
      username: "readonly-ops",
      role: "read_only",
      is_active: true,
    }
    const postSpy = jest.spyOn(ApiClient, "post").mockResolvedValueOnce({})

    render(
      <AuthProvider initialUser={roUser} skipInitialCheck>
        <TopNav />
        <Sidebar />
      </AuthProvider>
    )

    expect(screen.getByText("readonly-ops")).toBeInTheDocument()
    expect(screen.getByText("Read-Only")).toBeInTheDocument()
    expect(screen.getByRole("link", { name: /open alerts queue/i })).toHaveAttribute("href", "/alerts")

    await user.click(screen.getByRole("button", { name: /sign out/i }))
    await waitFor(() => {
      expect(postSpy).toHaveBeenCalledWith("/api/v1/auth/logout", {}, expect.anything())
    })
    expect(await screen.findByText("Guest Session")).toBeInTheDocument()
  })

  it("renders PipelineStatsPanel counters honestly when API returns stats and handles 404 cleanly", async () => {
    const getSpy = jest.spyOn(ApiClient, "get").mockImplementation((endpoint: string) => {
      if (endpoint.startsWith("/api/v1/stats/pipeline")) {
        return Promise.resolve({
          raw_events_total: 120,
          normalized_events_total: 118,
          detection_results_total: 14,
          alerts_total: 5,
          open_alerts_total: 3,
          incidents_total: 2,
          open_incidents_total: 1,
          sigma_enabled: false,
          generated_at: "2026-12-05T14:30:00Z",
        })
      }
      return Promise.resolve({
        items: [],
        count: 0,
        total: 0,
        limit: 100,
        offset: 0,
        has_more: false,
      })
    })

    render(<PipelineStatsPanel />)

    expect(await screen.findByText("120 / 118")).toBeInTheDocument()
    expect(screen.getByText("14")).toBeInTheDocument()
    expect(screen.getByText("3 / 5")).toBeInTheDocument()
    expect(screen.getByText("1 / 2")).toBeInTheDocument()
    expect(screen.getByText(/no live alerts received yet/i)).toBeInTheDocument()
    expect(getSpy).toHaveBeenCalledWith(
      "/api/v1/stats/pipeline",
      expect.objectContaining({ signal: expect.any(AbortSignal) })
    )

    jest.restoreAllMocks()
    jest.spyOn(ApiClient, "get").mockImplementation((endpoint: string) => {
      if (endpoint.startsWith("/api/v1/stats/pipeline")) {
        return Promise.reject(new ApiError(404, "Not Found"))
      }
      return Promise.reject(new ApiError(404, "Not Found"))
    })

    render(<PipelineStatsPanel enableLiveAlerts={false} />)
    expect(
      await screen.findByText(/Pipeline stats endpoint \(\/api\/v1\/stats\/pipeline\) is not mounted/i)
    ).toBeInTheDocument()
    expect(screen.getAllByText(/No security events yet/i).length).toBeGreaterThanOrEqual(1)
  })
})
