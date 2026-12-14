import * as React from "react"
import { render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { AlertsDashboard, AlertDetailPanel } from "@/features/alerts"
import { IncidentsDashboard, IncidentDetailPanel } from "@/features/incidents"
import { AuthProvider, useAuth } from "@/features/auth"
import { TopNav } from "@/components/layout/top-nav"
import { Sidebar } from "@/components/layout/sidebar"
import { PipelineStatsPanel } from "@/features/system/pipeline-stats-panel"
import {
  AUTH_LOGIN_ENDPOINT,
  AUTH_LOGOUT_ENDPOINT,
  ApiClient,
  ApiError,
  buildAlertsQueryString,
  buildIncidentsQueryString,
  clearAuthAccessToken,
  evaluateDetections,
  normalizeAlertDetail,
  normalizeIncidentDetail,
  normalizePipelineStatsResponse,
  setAuthAccessToken,
} from "@/lib/api"
import type { AlertDetailResponse, AuthUser, IncidentDetailResponse } from "@/types"

const ANALYST_ALPHA: AuthUser = {
  user_id: "usr-alpha-71",
  username: "analyst_alpha",
  email: "alpha@autosoc.local",
  role: "analyst",
  tenant_id: "tenant-alpha",
  is_active: true,
}

const ANALYST_BETA: AuthUser = {
  user_id: "usr-beta-71",
  username: "analyst_beta",
  email: "beta@autosoc.local",
  role: "analyst",
  tenant_id: "tenant-beta",
  is_active: true,
}

function makeWireAlert(overrides: Record<string, unknown> = {}) {
  return {
    alert_id: "11111111-1111-4111-8111-111111111171",
    detector_id: "DET-AUTH-001",
    detector_type: "correlation",
    detector_version: "1.0.0",
    rule_name: "Repeated Authentication Failures per Source IP",
    title: "Brute Force Auth Burst on demo-auth-host",
    description: "5 failed sshd attempts within 300s",
    rule_family: "auth_bruteforce",
    rule_id: "DET-AUTH-001",
    model_id: null,
    severity: 4,
    confidence: 0.95,
    status: "open",
    host: "demo-auth-host",
    user: "demo_target_user",
    source_ip: "198.51.100.42",
    destination_ip: null,
    source_type: "auth",
    dedup_hash: "d".repeat(64),
    dedup_bucket: 100,
    dedup_window_seconds: 300,
    detection_count: 2,
    first_seen: "2026-12-13T10:00:00Z",
    last_seen: "2026-12-13T10:01:00Z",
    incident_id: "33333333-3333-4333-8333-333333333371",
    assigned_to: null,
    notes: null,
    latest_detection_result_id: "55555555-5555-4555-8555-555555555571",
    event_ids: ["22222222-2222-4222-8222-222222222271"],
    detection_result_ids: ["55555555-5555-4555-8555-555555555571"],
    evidence: [
      { field: "source_ip", value: "198.51.100.42", indicator: "198.51.100.42" },
    ],
    matched_indicators: ["198.51.100.42"],
    mitre_tactics: ["TA0006"],
    mitre_techniques: ["T1110"],
    explanation: "Matched 5 failed logins within 300s window.",
    metadata: {},
    created_at: "2026-12-13T10:00:05Z",
    updated_at: "2026-12-13T10:01:05Z",
    ...overrides,
  }
}

function makeWireIncident(overrides: Record<string, unknown> = {}) {
  return {
    incident_id: "33333333-3333-4333-8333-333333333371",
    title: "Auth Bruteforce Cluster on demo-auth-host",
    description: "Grouped auth failures",
    summary: "1 correlated alert across demo-auth-host within 900s",
    rule_family: "auth_bruteforce",
    primary_host: "demo-auth-host",
    affected_hosts: ["demo-auth-host"],
    affected_users: ["demo_target_user"],
    severity: 4,
    status: "new",
    alert_count: 1,
    alert_ids: ["11111111-1111-4111-8111-111111111171"],
    event_ids: ["22222222-2222-4222-8222-222222222271"],
    mitre_tactics: ["TA0006"],
    mitre_techniques: ["T1110"],
    first_seen: "2026-12-13T10:00:00Z",
    last_seen: "2026-12-13T10:01:00Z",
    grouping_window_seconds: 900,
    assigned_to: null,
    notes: null,
    llm_triage_summary: null,
    llm_recommended_actions: [],
    timeline: [
      {
        timestamp: "2026-12-13T10:00:05Z",
        event: "incident_created",
        alert_id: "11111111-1111-4111-8111-111111111171",
        detector_id: "DET-AUTH-001",
        severity: 4,
      },
    ],
    closed_at: null,
    created_at: "2026-12-13T10:00:06Z",
    updated_at: "2026-12-13T10:01:06Z",
    ...overrides,
  }
}

describe("Day 71-74 Alerts, Incidents, Provenance & Tenant UI Integration", () => {
  const originalFetch = global.fetch

  afterEach(() => {
    clearAuthAccessToken()
    jest.restoreAllMocks()
    global.fetch = originalFetch
  })

  it("deduplicates duplicate alert_id / incident_id entries cleanly across list refreshes", async () => {
    const user = userEvent.setup()
    jest.spyOn(ApiClient, "get").mockImplementation(async (path: string) => {
      if (path.startsWith("/api/v1/alerts")) {
        const dup = makeWireAlert()
        return {
          items: [dup, { ...dup }],
          count: 2,
          total: 1,
          limit: 20,
          offset: 0,
          has_more: false,
        }
      }
      if (path.startsWith("/api/v1/incidents")) {
        const dupInc = makeWireIncident()
        return {
          items: [dupInc, { ...dupInc }],
          count: 2,
          total: 1,
          limit: 20,
          offset: 0,
          has_more: false,
        }
      }
      throw new Error(`Unexpected path ${path}`)
    })

    const { unmount } = render(<AlertsDashboard currentUser={ANALYST_ALPHA} enableRealtime={false} />)
    const alertTable = await screen.findByRole("table", { name: /security alerts list/i })
    expect(within(alertTable).getAllByRole("row")).toHaveLength(2) // 1 header + 1 deduped alert row
    await user.click(screen.getByRole("button", { name: /refresh alerts/i }))
    await waitFor(() => {
      expect(within(screen.getByRole("table", { name: /security alerts list/i })).getAllByRole("row")).toHaveLength(2)
    })
    unmount()

    render(<IncidentsDashboard currentUser={ANALYST_ALPHA} />)
    const incTable = await screen.findByRole("table", { name: /security incidents list/i })
    expect(within(incTable).getAllByRole("row")).toHaveLength(2)
  })

  it("renders AlertDetailPanel rule_id/detector_version/matched_indicators, Incident timeline, and non-404 Phase 3 provenance", () => {
    const alertDetail = {
      ...makeWireAlert(),
      evidence_summary: [{ field: "source_ip", value: "198.51.100.42", indicator: "198.51.100.42" }],
      linked_detection_result_ids: ["55555555-5555-4555-8555-555555555571"],
      linked_events: [],
      lifecycle_history: [],
      status_history_count: 0,
    } as unknown as AlertDetailResponse

    const { unmount } = render(
      <AlertDetailPanel alert={alertDetail} isLoading={false} error={null} onBack={jest.fn()} />
    )

    expect(screen.getByRole("link", { name: "DET-AUTH-001" })).toHaveAttribute(
      "href",
      "/detections?rule_id=DET-AUTH-001&returnTo=%2Falerts%3FalertId%3D11111111-1111-4111-8111-111111111171"
    )
    expect(screen.getByText("Matched Indicators (1)")).toBeInTheDocument()
    expect(screen.getByRole("link", { name: /TI Lookup: 198\.51\.100\.42/i })).toHaveAttribute(
      "href",
      expect.stringContaining("/threat-intelligence?")
    )
    expect(screen.queryByText(/Phase 3 Route Unmounted \(HTTP 404\)/i)).not.toBeInTheDocument()
    expect(screen.getByRole("link", { name: "Open Knowledge Base" })).toBeInTheDocument()
    unmount()

    const incDetail = {
      ...makeWireIncident(),
      linked_alert_ids: ["11111111-1111-4111-8111-111111111171"],
      alerts: [makeWireAlert()],
      linked_events: [],
      lifecycle_history: [],
    } as unknown as IncidentDetailResponse

    render(
      <IncidentDetailPanel incident={incDetail} isLoading={false} error={null} onBack={jest.fn()} />
    )
    const timelineSection = screen.getByRole("region", { name: /incident grouping timeline/i })
    expect(within(timelineSection).getByText("incident_created")).toBeInTheDocument()
    expect(
      within(timelineSection).getByRole("link", {
        name: "11111111-1111-4111-8111-111111111171",
      })
    ).toHaveAttribute("href", "/alerts?alertId=11111111-1111-4111-8111-111111111171")
    expect(screen.queryByText(/Phase 3 Route Unmounted \(HTTP 404\)/i)).not.toBeInTheDocument()
  })

  it("surfaces detail-fetch 403/500 errors even with list seed and clears seeded records on 401", async () => {
    const user = userEvent.setup()
    jest
      .spyOn(ApiClient, "get")
      .mockResolvedValueOnce({
        items: [makeWireAlert()],
        count: 1,
        total: 1,
        limit: 20,
        offset: 0,
        has_more: false,
      })
      .mockRejectedValueOnce(new ApiError(403, "Forbidden"))
      .mockRejectedValueOnce(new ApiError(401, "Unauthorized"))

    render(<AlertsDashboard currentUser={ANALYST_ALPHA} enableRealtime={false} />)
    await user.click(
      await screen.findByRole("button", {
        name: /inspect alert 11111111-1111-4111-8111-111111111171/i,
      })
    )

    // 403 must surface a visible role="alert" banner instead of being swallowed by list seed
    const errAlert = await screen.findByRole("alert")
    expect(errAlert).toHaveTextContent(/access denied/i)

    // Retry yielding 401 clears stale seeded alert and exposes Sign In recovery link
    await user.click(screen.getByRole("button", { name: /^retry$/i }))
    expect(await screen.findByRole("link", { name: /sign in to view alert detail/i })).toHaveAttribute(
      "href",
      "/login?next=%2Falerts"
    )
    expect(screen.queryByText("Alert Identity, Host & Timestamps")).not.toBeInTheDocument()
  })

  it("clears stale tenant alerts, incidents, and stats upon logout/account switch and never emits spoofed tenant headers", async () => {
    const user = userEvent.setup()
    const capturedRequests: Array<{ url: string; headers: Record<string, string> }> = []
    setAuthAccessToken("jwt-alpha-secret", 3600)

    global.fetch = jest.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input)
      const headers = (init?.headers ?? {}) as Record<string, string>
      capturedRequests.push({ url, headers })

      if (url.endsWith(AUTH_LOGOUT_ENDPOINT)) {
        return {
          ok: true,
          status: 200,
          statusText: "OK",
          headers: { get: () => "application/json" },
          text: async () => JSON.stringify({ logged_out: true }),
          json: async () => ({ logged_out: true }),
        } as unknown as Response
      }
      if (url.endsWith(AUTH_LOGIN_ENDPOINT)) {
        return {
          ok: true,
          status: 200,
          statusText: "OK",
          headers: { get: () => "application/json" },
          text: async () =>
            JSON.stringify({
              access_token: "jwt-beta-secret",
              token_type: "bearer",
              expires_in: 3600,
              user: ANALYST_BETA,
            }),
          json: async () => ({
            access_token: "jwt-beta-secret",
            token_type: "bearer",
            expires_in: 3600,
            user: ANALYST_BETA,
          }),
        } as unknown as Response
      }
      if (url.includes("/api/v1/alerts")) {
        return {
          ok: true,
          status: 200,
          statusText: "OK",
          headers: { get: () => "application/json" },
          text: async () =>
            JSON.stringify({
              items: [makeWireAlert({ title: "Alpha Secret Alert" })],
              count: 1,
              total: 1,
              limit: 20,
              offset: 0,
              has_more: false,
            }),
          json: async () => ({}),
        } as unknown as Response
      }
      if (url.includes("/api/v1/incidents")) {
        return {
          ok: true,
          status: 200,
          statusText: "OK",
          headers: { get: () => "application/json" },
          text: async () =>
            JSON.stringify({
              items: [makeWireIncident({ title: "Alpha Secret Incident" })],
              count: 1,
              total: 1,
              limit: 20,
              offset: 0,
              has_more: false,
            }),
          json: async () => ({}),
        } as unknown as Response
      }
      if (url.includes("/api/v1/stats/pipeline")) {
        return {
          ok: true,
          status: 200,
          statusText: "OK",
          headers: { get: () => "application/json" },
          text: async () =>
            JSON.stringify({
              raw_events_total: 12,
              normalized_events_total: 12,
              failed_normalizations_total: 0,
              detection_results_total: 3,
              alerts_total: 1,
              open_alerts_total: 1,
              incidents_total: 1,
              open_incidents_total: 1,
              sigma_enabled: false,
              generated_at: "2026-12-13T10:00:00Z",
            }),
          json: async () => ({}),
        } as unknown as Response
      }
      throw new Error(`Unhandled fetch URL in test: ${url}`)
    }) as unknown as typeof fetch

    function AccountHarness() {
      const { user: authUser, logout } = useAuth()
      return (
        <div>
          <TopNav />
          <Sidebar />
          <span data-testid="active-tenant">{authUser?.tenant_id ?? "none"}</span>
          <button type="button" onClick={() => void logout()}>
            Trigger Logout
          </button>
          <AlertsDashboard enableRealtime={false} />
          <IncidentsDashboard />
          <PipelineStatsPanel enableLiveAlerts={false} />
        </div>
      )
    }

    render(
      <AuthProvider initialUser={ANALYST_ALPHA} initialStatus="authenticated" skipInitialCheck>
        <AccountHarness />
      </AuthProvider>
    )

    expect(await screen.findByText("Alpha Secret Alert")).toBeInTheDocument()
    expect(await screen.findByText("Alpha Secret Incident")).toBeInTheDocument()
    expect(screen.getAllByText(/tenant:\s*tenant-alpha/i)).toHaveLength(2)

    for (const req of capturedRequests) {
      const lowerKeys = Object.keys(req.headers).map((k) => k.toLowerCase())
      expect(lowerKeys).not.toContain("x-tenant-id")
      expect(lowerKeys).not.toContain("x-role")
      expect(lowerKeys).not.toContain("x-user")
    }

    await user.click(screen.getByRole("button", { name: "Trigger Logout" }))
    await waitFor(() => {
      expect(screen.getByTestId("active-tenant")).toHaveTextContent("none")
    })
    expect(screen.queryByText("Alpha Secret Alert")).not.toBeInTheDocument()
    expect(screen.queryByText("Alpha Secret Incident")).not.toBeInTheDocument()
    expect(window.localStorage.length).toBe(0)
    expect(window.sessionStorage.length).toBe(0)
  })

  it("reconciles backend Day 73 tenant_id, alert_orchestration, and alert audit metadata cleanly", async () => {
    const postSpy = jest.spyOn(ApiClient, "post").mockResolvedValueOnce({
      evaluated_events: 5,
      skipped_ineligible_events: 0,
      rules_executed: 4,
      matches_found: 2,
      created_count: 2,
      updated_count: 0,
      deduplicated_count: 0,
      rule_errors: [],
      detections: [
        {
          detection_id: "77777777-7777-4777-8777-777777777771",
          rule_id: "DET-AUTH-001",
          rule_name: "Repeated Authentication Failures per Source IP",
          severity: 3,
          detection_timestamp: "2026-12-13T10:00:08Z",
          first_observed_timestamp: "2026-12-13T10:00:00Z",
          last_observed_timestamp: "2026-12-13T10:00:08Z",
          matched_event_count: 5,
          matched_condition_summary: "5 failures in 300s",
          evidence_event_ids: ["22222222-2222-4222-8222-222222222271"],
          evidence_refs: [],
          status: "open",
          tenant_id: "tenant-alpha",
          created_at: "2026-12-13T10:00:08Z",
          updated_at: "2026-12-13T10:00:08Z",
        },
      ],
      alert_orchestration: {
        enabled: true,
        attempted: 2,
        alerts_created: 2,
        alerts_deduplicated: 0,
        alerts_failed: 0,
        incidents_created: 1,
      },
    })

    const evalRes = await evaluateDetections({
      rule_ids: ["DET-AUTH-001"],
      tenant_id: "tenant-alpha",
      limit: 50,
    })
    expect(postSpy).toHaveBeenCalledWith(
      "/api/v1/detections/evaluate",
      expect.objectContaining({ tenant_id: "tenant-alpha", rule_ids: ["DET-AUTH-001"], limit: 50 })
    )
    expect(evalRes.detections[0]?.tenant_id).toBe("tenant-alpha")
    expect(evalRes.alert_orchestration).toEqual({
      enabled: true,
      attempted: 2,
      alerts_created: 2,
      alerts_deduplicated: 0,
      alerts_failed: 0,
      incidents_created: 1,
    })

    const alertDetail = normalizeAlertDetail({
      ...makeWireAlert({
        tenant_id: "tenant-alpha",
        status_updated_at: "2026-12-13T10:02:00Z",
        status_updated_by: "analyst_alpha",
      }),
      evidence_summary: [{ field: "source_ip", value: "198.51.100.42", indicator: "198.51.100.42" }],
      linked_detection_result_ids: ["55555555-5555-4555-8555-555555555571"],
      linked_events: [],
      lifecycle_history: [],
      status_history_count: 0,
    })
    expect(alertDetail?.tenant_id).toBe("tenant-alpha")
    expect(alertDetail?.status_updated_at).toBe("2026-12-13T10:02:00Z")
    expect(alertDetail?.status_updated_by).toBe("analyst_alpha")

    const incDetail = normalizeIncidentDetail({
      ...makeWireIncident({ tenant_id: "tenant-alpha" }),
      linked_alert_ids: ["11111111-1111-4111-8111-111111111171"],
      alerts: [makeWireAlert({ tenant_id: "tenant-alpha" })],
      linked_events: [],
      lifecycle_history: [],
    })
    expect(incDetail?.tenant_id).toBe("tenant-alpha")
    expect(incDetail?.alerts[0]?.tenant_id).toBe("tenant-alpha")

    const stats = normalizePipelineStatsResponse({
      raw_events_total: 10,
      normalized_events_total: 10,
      failed_normalizations_total: 0,
      detection_results_total: 2,
      alerts_total: 2,
      open_alerts_total: 2,
      incidents_total: 1,
      open_incidents_total: 1,
      sigma_enabled: false,
      tenant_id: "tenant-alpha",
      generated_at: "2026-12-13T10:03:00Z",
    })
    expect(stats?.tenant_id).toBe("tenant-alpha")
    expect(buildAlertsQueryString({ tenant_id: "tenant-alpha" })).toContain("tenant_id=tenant-alpha")
    expect(buildIncidentsQueryString({ tenant_id: "tenant-alpha" })).toContain("tenant_id=tenant-alpha")
  })
})
