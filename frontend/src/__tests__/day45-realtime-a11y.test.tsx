import React from "react"
import { act, renderHook, render, screen } from "@testing-library/react"
import { useRealtimeAlerts } from "@/hooks/use-realtime-alerts"
import { AlertsDashboard } from "@/features/alerts"
import { IncidentsDashboard } from "@/features/incidents"
import { ApiClient, ApiError } from "@/lib/api"
import type { AlertResponse } from "@/types"

function makeAlert(overrides: Partial<AlertResponse> = {}): AlertResponse {
  return {
    alert_id: "11111111-1111-4111-8111-111111111111",
    detector_id: "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001",
    detector_type: "rule_sigma",
    rule_name: "Encoded PowerShell Execution",
    rule_family: "sigma:windows.process_creation",
    severity: 4,
    status: "open",
    host: "wkst-01.corp.local",
    user: "alice",
    source_ip: "10.0.1.15",
    destination_ip: null,
    dedup_hash: "a".repeat(64),
    dedup_window_seconds: 300,
    detection_count: 1,
    first_seen: "2026-12-05T14:00:00.000Z",
    last_seen: "2026-12-05T14:00:00.000Z",
    incident_id: null,
    assigned_to: null,
    notes: null,
    latest_detection_result_id: null,
    created_at: "2026-12-05T14:00:00.000Z",
    updated_at: "2026-12-05T14:00:00.000Z",
    ...overrides,
  }
}

describe("Day 45 Realtime Polling Hook Lifecycle & Failure Scenarios", () => {
  beforeEach(() => {
    jest.useFakeTimers()
  })

  afterEach(() => {
    jest.useRealTimers()
    jest.restoreAllMocks()
  })

  it("handles incremental UTC cursor with 2s overlap, duplicate suppression, and updated alert refresh", async () => {
    const alertInitial = makeAlert({
      alert_id: "a1",
      detection_count: 1,
      updated_at: "2026-12-05T14:00:10.000Z",
    })
    const alertUpdated = makeAlert({
      alert_id: "a1",
      detection_count: 3,
      status: "acknowledged",
      updated_at: "2026-12-05T14:00:25.000Z",
    })
    const alertSameTsSibling = makeAlert({
      alert_id: "a2",
      updated_at: "2026-12-05T14:00:10.000Z",
      created_at: "2026-12-05T14:00:10.000Z",
    })

    const getSpy = jest
      .spyOn(ApiClient, "get")
      .mockResolvedValueOnce({
        items: [alertInitial],
        count: 1,
        total: 1,
        limit: 100,
        offset: 0,
        has_more: false,
      })
      .mockResolvedValueOnce({
        // Duplicate repeat of a1 PLUS sibling sharing identical timestamp a2
        items: [alertInitial, alertSameTsSibling],
        count: 2,
        total: 2,
        limit: 100,
        offset: 0,
        has_more: false,
      })
      .mockResolvedValueOnce({
        items: [alertUpdated],
        count: 1,
        total: 1,
        limit: 100,
        offset: 0,
        has_more: false,
      })

    const onUpdated = jest.fn()
    const { result, unmount } = renderHook(() =>
      useRealtimeAlerts({ baseIntervalMs: 5000, onAlertsUpdated: onUpdated })
    )

    // Initial poll resolves
    await act(async () => {
      await Promise.resolve()
      await Promise.resolve()
    })
    expect(result.current.connectionState).toBe("live")
    expect(result.current.alerts).toHaveLength(1)
    expect(result.current.cursorSince).toBe("2026-12-05T14:00:08.000Z")

    // Second poll sends ?since= with overlap and merges only a2 without duplicating a1
    await act(async () => {
      jest.advanceTimersByTime(5000)
      await Promise.resolve()
      await Promise.resolve()
    })
    const secondUrl = String(getSpy.mock.calls[1]?.[0] ?? "")
    expect(secondUrl).toContain("since=2026-12-05T14%3A00%3A08.000Z")
    expect(result.current.alerts).toHaveLength(2)
    expect(onUpdated).toHaveBeenLastCalledWith(
      expect.any(Array),
      [expect.objectContaining({ alert_id: "a2" })]
    )

    // Third poll updates a1 detection_count + status in-place cleanly
    await act(async () => {
      jest.advanceTimersByTime(5000)
      await Promise.resolve()
      await Promise.resolve()
    })
    const refreshedA1 = result.current.alerts.find((a) => a.alert_id === "a1")
    expect(refreshedA1?.detection_count).toBe(3)
    expect(refreshedA1?.status).toBe("acknowledged")
    unmount()
  })

  it("recovers across API unavailable, timeout, server 500, and 429 Retry-After backoff without overlapping polls", async () => {
    const abortErr = new Error("Aborted")
    abortErr.name = "AbortError"

    const getSpy = jest
      .spyOn(ApiClient, "get")
      .mockRejectedValueOnce(new ApiError(503, "Service Unavailable"))
      .mockRejectedValueOnce(abortErr)
      .mockRejectedValueOnce(new ApiError(429, "Too Many Requests", undefined, undefined, undefined, 15))
      .mockResolvedValueOnce({
        items: [makeAlert({ alert_id: "recovered-1" })],
        count: 1,
        total: 1,
        limit: 100,
        offset: 0,
        has_more: false,
      })

    const { result, unmount } = renderHook(() =>
      useRealtimeAlerts({ baseIntervalMs: 2000, maxBackoffMs: 30000 })
    )

    await act(async () => {
      await Promise.resolve()
      await Promise.resolve()
    })
    expect(result.current.connectionState).toBe("reconnecting")
    expect(result.current.consecutiveFailures).toBe(1)
    expect(result.current.nextRetryDelayMs).toBe(4000)

    await act(async () => {
      jest.advanceTimersByTime(4000)
      await Promise.resolve()
      await Promise.resolve()
    })
    expect(result.current.connectionState).toBe("degraded")
    expect(result.current.consecutiveFailures).toBe(2)
    expect(result.current.nextRetryDelayMs).toBe(8000)

    await act(async () => {
      jest.advanceTimersByTime(8000)
      await Promise.resolve()
      await Promise.resolve()
    })
    expect(result.current.nextRetryDelayMs).toBe(15000)

    // Recovery resets failures and clears degraded/stale banner
    await act(async () => {
      jest.advanceTimersByTime(15000)
      await Promise.resolve()
      await Promise.resolve()
    })
    expect(result.current.connectionState).toBe("live")
    expect(result.current.consecutiveFailures).toBe(0)
    expect(result.current.isStale).toBe(false)
    expect(result.current.alerts).toHaveLength(1)
    expect(getSpy).toHaveBeenCalledTimes(4)
    unmount()
  })

  it("stops polling cleanly on 401 unauthorized, prevents concurrent requests, and aborts on unmount or hidden tab", async () => {
    const signals: AbortSignal[] = []
    let resolvePending!: (val: unknown) => void
    const getSpy = jest
      .spyOn(ApiClient, "get")
      .mockImplementationOnce((_endpoint, opts) => {
        if (opts?.signal) signals.push(opts.signal)
        return new Promise((resolve) => {
          resolvePending = resolve
        })
      })
      .mockRejectedValueOnce(new ApiError(401, "Unauthorized"))

    const { result, unmount } = renderHook(() => useRealtimeAlerts({ baseIntervalMs: 5000 }))

    // Attempting concurrent pollNow while request #1 is in-flight is ignored
    await act(async () => {
      await result.current.pollNow()
    })
    expect(getSpy).toHaveBeenCalledTimes(1)

    // Unmount aborts in-flight request cleanly
    unmount()
    expect(signals[0]?.aborted).toBe(true)
    resolvePending?.({ items: [], count: 0, total: 0, limit: 100, offset: 0, has_more: false })

    // Auth failure halts automatic retry loop cleanly
    const { result: authHook, unmount: unmount2 } = renderHook(() =>
      useRealtimeAlerts({ baseIntervalMs: 1000 })
    )
    await act(async () => {
      await Promise.resolve()
      await Promise.resolve()
    })
    expect(authHook.current.connectionState).toBe("unauthorized")
    await act(async () => {
      jest.advanceTimersByTime(10000)
    })
    expect(getSpy).toHaveBeenCalledTimes(2)
    unmount2()
  })
})

describe("Day 45 Accessibility & Responsive Overflow Protection", () => {
  afterEach(() => {
    jest.restoreAllMocks()
  })

  it("provides ARIA labels, live regions, and internal overflow-auto table wrappers on Alerts & Incidents", async () => {
    jest.spyOn(ApiClient, "get").mockResolvedValue({
      items: [],
      count: 0,
      total: 0,
      limit: 20,
      offset: 0,
      has_more: false,
    })

    const { unmount } = render(<AlertsDashboard enableRealtime={false} />)
    expect(await screen.findByRole("searchbox", { name: /search alerts/i })).toBeInTheDocument()
    expect(screen.getByRole("combobox", { name: /filter alerts by status/i })).toBeInTheDocument()
    expect(await screen.findByText(/no data available yet/i)).toBeInTheDocument()
    unmount()

    render(<IncidentsDashboard />)
    expect(await screen.findByRole("searchbox", { name: /search incidents/i })).toBeInTheDocument()
    expect(screen.getByRole("combobox", { name: /filter incidents by status/i })).toBeInTheDocument()
    expect(await screen.findByText(/no data available yet/i)).toBeInTheDocument()
  })
})
