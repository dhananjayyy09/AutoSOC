import React from "react"
import { act, render, renderHook, screen } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { AlertDetailPanel } from "@/features/alerts"
import { AuthProvider } from "@/features/auth"
import { useRealtimeAlerts } from "@/hooks/use-realtime-alerts"
import {
  ApiClient,
  ApiError,
  buildAlertsQueryString,
  buildIncidentsQueryString,
  buildWeek7EventsQueryString,
  canUserPerformAlertOrIncidentMutation,
  clearAuthAccessToken,
  hasAuthAccessToken,
  normalizePipelineStatsResponse,
  setAuthAccessToken,
} from "@/lib/api"
import type { AlertDetailResponse, AlertResponse, AuthUser } from "@/types"

jest.mock("next/navigation", () => ({
  usePathname: () => "/alerts",
  useSearchParams: () => new URLSearchParams(""),
  useRouter: () => ({ push: jest.fn(), replace: jest.fn() }),
}))

function makeAlert(overrides: Partial<AlertResponse> = {}): AlertResponse {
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
    source_ip: null,
    destination_ip: null,
    destination_port: null,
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
    evidence: [{ field: "command_line", value: "powershell -enc SQBFAFgA" }],
    matched_indicators: ["EncodedCommand"],
    mitre_tactics: ["execution"],
    mitre_techniques: ["T1059.001"],
    explanation: "Encoded PowerShell flag observed",
    metadata: {},
    created_at: "2026-12-06T10:00:01Z",
    updated_at: "2026-12-06T10:02:01Z",
    ...overrides,
  }
}

describe("Day 48-49 Phase 2 Frontend Contract Parity & Closure Verification", () => {
  afterEach(() => {
    clearAuthAccessToken()
    jest.restoreAllMocks()
    jest.useRealTimers()
  })

  it("preserves backend PipelineStatsResponse status/severity breakdown maps while rejecting malformed counts", () => {
    const valid = normalizePipelineStatsResponse({
      raw_events_total: 120,
      normalized_events_total: 115,
      failed_normalizations_total: 5,
      detection_results_total: 18,
      alerts_total: 6,
      open_alerts_total: 3,
      alerts_by_status: { open: 3, acknowledged: 2, closed: 1 },
      alerts_by_severity: { "5": 1, "4": 3, "2": 2 },
      incidents_total: 2,
      open_incidents_total: 1,
      incidents_by_status: { new: 1, contained: 1 },
      dedup_window_seconds: 300,
      sigma_enabled: false,
      generated_at: "2026-12-06T13:00:00.000Z",
    })

    expect(valid).not.toBeNull()
    expect(valid?.failed_normalizations_total).toBe(5)
    expect(valid?.dedup_window_seconds).toBe(300)
    expect(valid?.alerts_by_status).toEqual({ open: 3, acknowledged: 2, closed: 1 })
    expect(valid?.alerts_by_severity).toEqual({ "5": 1, "4": 3, "2": 2 })
    expect(valid?.incidents_by_status).toEqual({ new: 1, contained: 1 })

    expect(
      normalizePipelineStatsResponse({ alerts_by_status: { open: -1 } })
    ).toBeNull()
    expect(
      normalizePipelineStatsResponse({ alerts_by_severity: ["not", "a", "map"] })
    ).toBeNull()
    expect(
      normalizePipelineStatsResponse({ incidents_by_status: { "bad\x00key": 1 } })
    ).toBeNull()
    expect(
      normalizePipelineStatsResponse(JSON.parse('{"alerts_by_status":{"__proto__":1}}'))
    ).toBeNull()
  })

  it("enforces exact OpenAPI query parameter allowlists across Alerts, Incidents, and Events", () => {
    const alertsQs = buildAlertsQueryString({
      status: "open",
      severity: 5,
      since: "2026-12-06T13:00:00.000Z",
      incident_id: "33333333-3333-4333-8333-333333333333",
      sort_by: "detection_count",
      ...({
        source_ip: "10.0.0.1",
        destination_ip: "198.51.100.1",
      } as Record<string, unknown>),
    })
    const alertParams = new URLSearchParams(alertsQs)
    expect(alertParams.get("status")).toBe("open")
    expect(alertParams.get("severity")).toBe("5")
    expect(alertParams.get("since")).toBe("2026-12-06T13:00:00.000Z")
    expect(alertParams.get("sort_by")).toBe("detection_count")
    expect(alertParams.has("source_ip")).toBe(false)
    expect(alertParams.has("destination_ip")).toBe(false)

    const unsupportedAlertSort = new URLSearchParams(
      buildAlertsQueryString({
        sort_by: "updated_at" as unknown as "created_at",
      })
    )
    expect(unsupportedAlertSort.has("sort_by")).toBe(false)

    const incidentsQs = buildIncidentsQueryString({
      status: "investigating",
      assigned_analyst: "alice.analyst",
      sort_by: "alert_count",
      sort_order: "desc",
    })
    const incidentParams = new URLSearchParams(incidentsQs)
    expect(incidentParams.get("status")).toBe("investigating")
    expect(incidentParams.get("assigned_analyst")).toBe("alice.analyst")
    expect(incidentParams.get("sort_by")).toBe("alert_count")

    const eventsQs = buildWeek7EventsQueryString({
      source: "sysmon",
      domain: "Evil.Example.",
      command_line: "powershell -enc SQBF",
      search: "wkst-01",
      sort_by: "timestamp",
    })
    const eventParams = new URLSearchParams(eventsQs)
    expect(eventParams.get("source")).toBe("sysmon")
    expect(eventParams.get("domain")).toBe("evil.example")
    expect(eventParams.get("command_line")).toBe("powershell -enc SQBF")
    expect(eventParams.get("search")).toBe("wkst-01")
    expect(eventParams.get("sort_by")).toBe("timestamp")

    const invalidEventSort = new URLSearchParams(
      buildWeek7EventsQueryString({
        sort_by: "nonexistent_column" as unknown as "created_at",
      })
    )
    expect(invalidEventSort.has("sort_by")).toBe(false)
  })

  it("orders realtime alerts deterministically by (updated_at DESC, alert_id ASC), backs off on 429 Retry-After, and aborts on unmount", async () => {
    jest.useFakeTimers()
    setAuthAccessToken("tok-analyst-valid")

    const olderCreatedNewlyUpdated = makeAlert({
      alert_id: "00000000-0000-4000-8000-000000000003",
      created_at: "2026-12-06T09:00:00.000Z",
      updated_at: "2026-12-06T12:00:05.000Z",
    })
    const tieB = makeAlert({
      alert_id: "00000000-0000-4000-8000-000000000002",
      created_at: "2026-12-06T11:30:00.000Z",
      updated_at: "2026-12-06T12:00:00.000Z",
    })
    const tieA = makeAlert({
      alert_id: "00000000-0000-4000-8000-000000000001",
      created_at: "2026-12-06T11:00:00.000Z",
      updated_at: "2026-12-06T12:00:00.000Z",
    })

    const observedSignals: AbortSignal[] = []
    const err429 = new ApiError(
      429,
      "Too Many Requests",
      undefined,
      "req-429-poll-1",
      "alert_lifecycle",
      12
    )

    const getSpy = jest
      .spyOn(ApiClient, "get")
      .mockImplementationOnce(async (_path, opts) => {
        if (opts?.signal) observedSignals.push(opts.signal)
        return {
          items: [tieB, tieA, olderCreatedNewlyUpdated],
          count: 3,
          total: 3,
          limit: 100,
          offset: 0,
          has_more: false,
        }
      })
      .mockImplementationOnce(async (_path, opts) => {
        if (opts?.signal) observedSignals.push(opts.signal)
        throw err429
      })
      .mockImplementationOnce(
        (_path, opts) =>
          new Promise(() => {
            if (opts?.signal) observedSignals.push(opts.signal)
          })
      )

    const { result, unmount } = renderHook(() =>
      useRealtimeAlerts({ baseIntervalMs: 5_000, maxBackoffMs: 30_000 })
    )

    await act(async () => {
      await Promise.resolve()
      await Promise.resolve()
    })

    expect(result.current.connectionState).toBe("live")
    expect(result.current.alerts.map((a) => a.alert_id)).toEqual([
      "00000000-0000-4000-8000-000000000003",
      "00000000-0000-4000-8000-000000000001",
      "00000000-0000-4000-8000-000000000002",
    ])
    expect(result.current.cursorSince).toBe("2026-12-06T12:00:03.000Z")

    await act(async () => {
      jest.advanceTimersByTime(5_000)
      await Promise.resolve()
      await Promise.resolve()
    })
    expect(result.current.connectionState).toBe("reconnecting")
    expect(result.current.nextRetryDelayMs).toBe(12_000)
    expect(result.current.error).toMatch(/429|rate limit|retry in 12s/i)
    expect(hasAuthAccessToken()).toBe(true)

    await act(async () => {
      jest.advanceTimersByTime(12_000)
      await Promise.resolve()
    })
    expect(getSpy).toHaveBeenCalledTimes(3)
    expect(observedSignals[2]?.aborted).toBe(false)

    unmount()
    expect(observedSignals[2]?.aborted).toBe(true)
  })

  it("blocks inactive principals from alert mutations and preserves Alert status on HTTP 429 throttle", async () => {
    const inactiveAdmin: AuthUser = {
      user_id: "00000000-0000-4000-8000-000000000099",
      username: "suspended.admin",
      email: "suspended@autosoc.local",
      role: "admin",
      is_active: false,
    }
    expect(canUserPerformAlertOrIncidentMutation(inactiveAdmin)).toBe(false)

    const detail: AlertDetailResponse = {
      ...makeAlert(),
      evidence_summary: [{ field: "command_line", value: "powershell -enc SQBFAFgA" }],
      linked_detection_result_ids: ["55555555-5555-4555-8555-555555555555"],
      linked_events: [],
      lifecycle_history: [],
      status_history_count: 0,
    }

    const { rerender } = render(
      <AuthProvider initialUser={inactiveAdmin} initialStatus="authenticated" skipInitialCheck>
        <AlertDetailPanel
          alert={detail}
          isLoading={false}
          error={null}
          canMutate={canUserPerformAlertOrIncidentMutation(inactiveAdmin)}
          authStatus="authenticated"
          onBack={jest.fn()}
        />
      </AuthProvider>
    )

    expect(
      screen.getByLabelText("Alert mutation authorization notice")
    ).toBeInTheDocument()
    expect(
      screen.queryByRole("group", { name: "Allowed target alert statuses" })
    ).not.toBeInTheDocument()

    const user = userEvent.setup()
    const throttledSubmit = jest
      .fn()
      .mockRejectedValue(
        new ApiError(
          429,
          "Too Many Requests",
          undefined,
          "req-429-alert-1",
          "alert_lifecycle",
          9
        )
      )

    rerender(
      <AuthProvider initialUser={inactiveAdmin} initialStatus="authenticated" skipInitialCheck>
        <AlertDetailPanel
          alert={detail}
          isLoading={false}
          error={null}
          canMutate
          authStatus="authenticated"
          onBack={jest.fn()}
          onSubmitStatusUpdate={throttledSubmit}
        />
      </AuthProvider>
    )

    await user.click(screen.getByRole("button", { name: "Acknowledged" }))
    await user.click(screen.getByRole("button", { name: "Confirm Status Update" }))

    const alertBanner = await screen.findByRole("alert")
    expect(alertBanner).toHaveTextContent(/429|rate limit|too many requests|retry/i)
    expect(screen.getByText(/req-429-alert-1/)).toBeInTheDocument()
    expect(screen.queryByText(/Status updated to Acknowledged/i)).not.toBeInTheDocument()
  })
})
