import React from "react"
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import {
  DetectionDashboard,
  DetectionDetailPanel,
  DetectionLifecycleControls,
  DetectionLifecycleHistory,
  DetectionList,
  DetectionStatusBadge,
  getAllowedDetectionTransitions,
} from "@/features/detections"
import {
  ApiError,
  fetchDetectionById,
  fetchDetectionLifecycleHistory,
  fetchDetectionRules,
  queryDetections,
  updateDetectionStatus,
} from "@/lib/api"
import type {
  DetectionLifecycleHistoryEntry,
  DetectionLifecycleHistoryResponse,
  DetectionListResponse,
  DetectionResponse,
  DetectionRuleListResponse,
} from "@/types"

// Mocked API tests only — verifies lifecycle status rendering, status filtering,
// transition policy controls, chronological history rendering, duplicate-submission
// prevention, validation/conflict/network error handling, and dashboard refreshes
// using mocked API/HTTP responses (NOT live backend persistence or browser E2E).
jest.mock("@/lib/api", () => {
  const actual = jest.requireActual("@/lib/api")
  return {
    ...actual,
    queryDetections: jest.fn(),
    fetchDetectionById: jest.fn(),
    fetchDetectionLifecycleHistory: jest.fn(),
    updateDetectionStatus: jest.fn(),
    fetchDetectionRules: jest.fn(),
  }
})

const actualApi = jest.requireActual<typeof import("@/lib/api")>("@/lib/api")

const mockedQueryDetections = queryDetections as jest.MockedFunction<typeof queryDetections>
const mockedFetchDetectionById = fetchDetectionById as jest.MockedFunction<
  typeof fetchDetectionById
>
const mockedFetchHistory = fetchDetectionLifecycleHistory as jest.MockedFunction<
  typeof fetchDetectionLifecycleHistory
>
const mockedUpdateStatus = updateDetectionStatus as jest.MockedFunction<
  typeof updateDetectionStatus
>
const mockedFetchRules = fetchDetectionRules as jest.MockedFunction<typeof fetchDetectionRules>

const makeDetection = (overrides: Partial<DetectionResponse> = {}): DetectionResponse => ({
  detection_id: "det-day29-001",
  rule_id: "DET-AUTH-001",
  rule_name: "Repeated Authentication Failures From Source IP",
  severity: 3,
  detection_timestamp: "2026-12-02T10:15:00Z",
  first_observed_timestamp: "2026-12-02T10:10:00Z",
  last_observed_timestamp: "2026-12-02T10:15:00Z",
  matched_event_count: 5,
  source_ip: "203.0.113.55",
  destination_ip: null,
  destination_port: null,
  host: "bastion-01",
  user: "ops_admin",
  domain: null,
  matched_condition_summary: "5 auth.failure events from 203.0.113.55 within 300s",
  evidence_event_ids: ["evt-day29-a", "evt-day29-b"],
  evidence_refs: [
    {
      event_id: "evt-day29-a",
      timestamp: "2026-12-02T10:10:00Z",
      host: "bastion-01",
      event_type: "auth.failure",
    },
  ],
  status: "open",
  status_updated_at: null,
  status_updated_by: null,
  status_reason: null,
  created_at: "2026-12-02T10:15:02Z",
  updated_at: "2026-12-02T10:15:02Z",
  ...overrides,
})

const makeListResponse = (
  items: DetectionResponse[],
  overrides: Partial<DetectionListResponse> = {}
): DetectionListResponse => ({
  items,
  count: items.length,
  total: items.length,
  limit: 20,
  offset: 0,
  has_more: false,
  ...overrides,
})

const makeRulesResponse = (): DetectionRuleListResponse => ({
  items: [
    {
      rule_id: "DET-AUTH-001",
      rule_name: "Repeated Authentication Failures From Source IP",
      description: "Detects repeated auth failures.",
      severity: 3,
      enabled: true,
      rule_type: "time_window",
      target_event_types: ["auth.failure"],
      required_fields: ["event_id", "timestamp", "event_type", "source_ip"],
      matching_conditions: "count >= 5 in 300s",
      window_seconds: 300,
      threshold: 5,
    },
  ],
  count: 1,
})

describe("Day 29 — Lifecycle API Client Contract & Sorting (Mocked HTTP)", () => {
  afterEach(() => {
    jest.restoreAllMocks()
  })

  it("fetchDetectionLifecycleHistory sorts entries chronologically, preserves pagination envelope, and handles missing optional fields", async () => {
    const getSpy = jest.spyOn(actualApi.ApiClient, "get").mockResolvedValueOnce({
      detection_id: "det/id 1",
      current_status: "closed",
      items: [
        {
          history_id: "h-2",
          detection_id: "det/id 1",
          previous_status: "acknowledged",
          new_status: "closed",
          changed_at: "2026-12-02T12:00:00Z",
          actor: "sec_lead",
          reason: "Confirmed remediation",
        },
        {
          history_id: "h-1",
          detection_id: "det/id 1",
          previous_status: "open",
          new_status: "acknowledged",
          changed_at: "2026-12-02T11:00:00Z",
          actor: null,
          reason: null,
        },
      ],
      count: 2,
      total: 2,
      limit: 20,
      offset: 0,
      has_more: false,
    })

    const res = await actualApi.fetchDetectionLifecycleHistory("det/id 1")
    expect(getSpy).toHaveBeenCalledWith(
      "/api/v1/detections/det%2Fid%201/history",
      { cache: "no-store" }
    )
    expect(res.detection_id).toBe("det/id 1")
    expect(res.current_status).toBe("closed")
    expect(res.total).toBe(2)
    expect(res.limit).toBe(20)
    expect(res.offset).toBe(0)
    expect(res.has_more).toBe(false)
    expect(res.items.map((i) => i.history_id)).toEqual(["h-1", "h-2"])
    expect(res.items[0].actor).toBeNull()
    expect(res.items[0].reason).toBeNull()
    expect(res.items[1].actor).toBe("sec_lead")
  })

  it("fetchDetectionLifecycleHistory rejects malformed payloads cleanly", async () => {
    jest
      .spyOn(actualApi.ApiClient, "get")
      .mockResolvedValueOnce({ items: "bad" })
      .mockResolvedValueOnce({ items: [{ unexpected: true }], count: 1 })

    await expect(actualApi.fetchDetectionLifecycleHistory("det-1")).rejects.toThrow(
      "Malformed response from detection lifecycle history endpoint"
    )
    await expect(actualApi.fetchDetectionLifecycleHistory("det-1")).rejects.toThrow(
      "Malformed response from detection lifecycle history endpoint"
    )
  })

  it("updateDetectionStatus sends PATCH request, unwraps nested backend DetectionStatusUpdateResponse, and enforces strict 500-char reason & status rules", async () => {
    const exact500 = "R".repeat(500)
    const nestedAck = makeDetection({
      status: "acknowledged",
      status_updated_at: "2026-12-02T11:05:00Z",
      status_updated_by: null,
      status_reason: exact500,
    })
    const nestedClosed = makeDetection({
      status: "closed",
      status_updated_at: "2026-12-02T11:10:00Z",
      status_updated_by: null,
      status_reason: "Investigating brute-force origin",
    })
    const patchSpy = jest
      .spyOn(actualApi.ApiClient, "patch")
      .mockResolvedValueOnce({
        detection: nestedAck,
        previous_status: "open",
        current_status: "acknowledged",
        transitioned: true,
        idempotent: false,
        history_entry: {
          history_id: "hist-1",
          detection_id: "det-day29-001",
          previous_status: "open",
          new_status: "acknowledged",
          changed_at: "2026-12-02T11:05:00Z",
          actor: null,
          reason: exact500,
        },
      })
      .mockResolvedValueOnce({
        detection: nestedAck,
        previous_status: "acknowledged",
        current_status: "acknowledged",
        transitioned: false,
        idempotent: true,
        history_entry: null,
      })
      .mockResolvedValueOnce({
        detection: nestedClosed,
        previous_status: "acknowledged",
        current_status: "closed",
        transitioned: true,
        idempotent: false,
        history_entry: {
          history_id: "hist-2",
          detection_id: "det-day29-001",
          previous_status: "acknowledged",
          new_status: "closed",
          changed_at: "2026-12-02T11:10:00Z",
          actor: null,
          reason: "Investigating brute-force origin",
        },
      })
      .mockResolvedValueOnce(makeDetection({ status: "closed" }))

    const updatedExact500 = await actualApi.updateDetectionStatus("det-day29-001", {
      status: "acknowledged",
      reason: exact500,
    })
    expect(patchSpy).toHaveBeenNthCalledWith(1, "/api/v1/detections/det-day29-001/status", {
      status: "acknowledged",
      reason: exact500,
    })
    expect(updatedExact500.status).toBe("acknowledged")
    expect(updatedExact500.status_updated_at).toBe("2026-12-02T11:05:00Z")
    expect(updatedExact500.status_reason).toBe(exact500)

    const idempotentRepeat = await actualApi.updateDetectionStatus("det-day29-001", {
      status: "acknowledged",
    })
    expect(idempotentRepeat.status).toBe("acknowledged")

    const trimmedClosed = await actualApi.updateDetectionStatus("det-day29-001", {
      status: "closed",
      reason: "  Investigating brute-force origin  ",
    })
    expect(patchSpy).toHaveBeenNthCalledWith(3, "/api/v1/detections/det-day29-001/status", {
      status: "closed",
      reason: "Investigating brute-force origin",
    })
    expect(trimmedClosed.status).toBe("closed")

    // Flat un-wrapped response lacking `detection` envelope must fail explicitly
    await expect(
      actualApi.updateDetectionStatus("det-day29-001", { status: "closed" })
    ).rejects.toThrow("Malformed response from detection lifecycle update endpoint")

    // Reject disallowed aliases/casing and > 500 char reason without coercion or truncation
    await expect(
      actualApi.updateDetectionStatus("det-day29-001", {
        status: "new" as unknown as "open",
      })
    ).rejects.toThrow("Invalid detection lifecycle status requested")
    await expect(
      actualApi.updateDetectionStatus("det-day29-001", {
        status: "OPEN" as unknown as "open",
      })
    ).rejects.toThrow("Invalid detection lifecycle status requested")
    await expect(
      actualApi.updateDetectionStatus("det-day29-001", {
        status: "false_positive",
        reason: "x".repeat(501),
      })
    ).rejects.toThrow("Reason must not exceed 500 characters")
  })
})

describe("Day 29 — Detection Lifecycle Statuses, Filtering & Transition Policy (Mocked API)", () => {
  beforeEach(() => {
    jest.resetAllMocks()
  })

  it("renders all four required lifecycle statuses consistently with accessible labels and icons", () => {
    render(
      <div>
        <DetectionStatusBadge status="open" />
        <DetectionStatusBadge status="acknowledged" />
        <DetectionStatusBadge status="closed" />
        <DetectionStatusBadge status="false_positive" />
      </div>
    )

    expect(screen.getByLabelText("Detection status: Open")).toHaveTextContent("Open")
    expect(screen.getByLabelText("Detection status: Acknowledged")).toHaveTextContent("Acknowledged")
    expect(screen.getByLabelText("Detection status: Closed")).toHaveTextContent("Closed")
    expect(screen.getByLabelText("Detection status: False Positive")).toHaveTextContent(
      "False Positive"
    )
  })

  it("filters detection list across all four lifecycle statuses without breaking existing filters/pagination", async () => {
    const allRows = [
      makeDetection({ detection_id: "det-open", status: "open" }),
      makeDetection({ detection_id: "det-ack", status: "acknowledged" }),
      makeDetection({ detection_id: "det-cls", status: "closed" }),
      makeDetection({ detection_id: "det-fp", status: "false_positive" }),
    ]

    mockedQueryDetections
      .mockResolvedValueOnce(makeListResponse(allRows))
      .mockResolvedValueOnce(makeListResponse([allRows[3]]))

    render(<DetectionList />)
    const table = await screen.findByRole("table")
    expect(within(table).getByLabelText("Detection status: Open")).toBeInTheDocument()
    expect(within(table).getByLabelText("Detection status: Acknowledged")).toBeInTheDocument()
    expect(within(table).getByLabelText("Detection status: Closed")).toBeInTheDocument()
    expect(within(table).getByLabelText("Detection status: False Positive")).toBeInTheDocument()

    const statusSelect = screen.getByLabelText("Filter by status")
    expect(within(statusSelect).getByRole("option", { name: "Open" })).toHaveValue("open")
    expect(within(statusSelect).getByRole("option", { name: "Acknowledged" })).toHaveValue(
      "acknowledged"
    )
    expect(within(statusSelect).getByRole("option", { name: "Closed" })).toHaveValue("closed")
    expect(within(statusSelect).getByRole("option", { name: "False Positive" })).toHaveValue(
      "false_positive"
    )

    fireEvent.change(statusSelect, { target: { value: "false_positive" } })
    await waitFor(() => {
      expect(mockedQueryDetections).toHaveBeenLastCalledWith(
        expect.objectContaining({ status: "false_positive", offset: 0 })
      )
    })
  })

  it("exposes strictly allowed transition controls per current status and disallows reopening", () => {
    expect(getAllowedDetectionTransitions("open")).toEqual([
      "acknowledged",
      "closed",
      "false_positive",
    ])
    expect(getAllowedDetectionTransitions("acknowledged")).toEqual(["closed", "false_positive"])
    expect(getAllowedDetectionTransitions("closed")).toEqual([])
    expect(getAllowedDetectionTransitions("false_positive")).toEqual([])
    expect(getAllowedDetectionTransitions("unknown")).toEqual([])

    const { rerender } = render(<DetectionLifecycleControls detection={makeDetection({ status: "open" })} />)
    let targetSelect = screen.getByLabelText("Target lifecycle status")
    expect(
      within(targetSelect)
        .getAllByRole("option")
        .map((opt) => (opt as HTMLOptionElement).value)
    ).toEqual(["", "acknowledged", "closed", "false_positive"])

    rerender(<DetectionLifecycleControls detection={makeDetection({ status: "acknowledged" })} />)
    targetSelect = screen.getByLabelText("Target lifecycle status")
    expect(
      within(targetSelect)
        .getAllByRole("option")
        .map((opt) => (opt as HTMLOptionElement).value)
    ).toEqual(["", "closed", "false_positive"])

    rerender(<DetectionLifecycleControls detection={makeDetection({ status: "closed" })} />)
    expect(screen.queryByLabelText("Target lifecycle status")).not.toBeInTheDocument()
    expect(screen.getByRole("note", { name: /Terminal lifecycle state notice/i })).toHaveTextContent(
      /terminal lifecycle state.*Closed/i
    )

    rerender(<DetectionLifecycleControls detection={makeDetection({ status: "false_positive" })} />)
    expect(screen.queryByLabelText("Target lifecycle status")).not.toBeInTheDocument()
    expect(screen.getByRole("note", { name: /Terminal lifecycle state notice/i })).toHaveTextContent(
      /terminal lifecycle state.*False Positive/i
    )
  })
})

describe("Day 29 — Detection Status Updates, Loading, Duplicate Guard & Errors (Mocked API)", () => {
  beforeEach(() => {
    jest.resetAllMocks()
  })

  it("validates reason length <= 500 client-side without calling the backend", async () => {
    render(<DetectionLifecycleControls detection={makeDetection({ status: "open" })} />)

    fireEvent.change(screen.getByLabelText("Target lifecycle status"), {
      target: { value: "acknowledged" },
    })
    fireEvent.change(screen.getByLabelText("Status update reason (optional)"), {
      target: { value: "a".repeat(501) },
    })
    fireEvent.click(screen.getByRole("button", { name: /Update detection status/i }))

    expect(
      await screen.findByText(/Reason must not exceed 500 characters/i)
    ).toBeInTheDocument()
    expect(mockedUpdateStatus).not.toHaveBeenCalled()
  })

  it("blocks duplicate submissions while update request is in flight and waits for confirmation before success", async () => {
    let resolvePatch!: (value: DetectionResponse) => void
    mockedUpdateStatus.mockImplementationOnce(
      () =>
        new Promise<DetectionResponse>((resolve) => {
          resolvePatch = resolve
        })
    )
    const onUpdated = jest.fn()

    render(
      <DetectionLifecycleControls
        detection={makeDetection({ status: "open" })}
        onStatusUpdated={onUpdated}
      />
    )

    fireEvent.change(screen.getByLabelText("Target lifecycle status"), {
      target: { value: "acknowledged" },
    })
    fireEvent.change(screen.getByLabelText("Status update reason (optional)"), {
      target: { value: "Reviewing SSH brute-force logs" },
    })

    const submitBtn = screen.getByRole("button", { name: /Update detection status/i })
    fireEvent.click(submitBtn)
    fireEvent.click(submitBtn)

    expect(mockedUpdateStatus).toHaveBeenCalledTimes(1)
    expect(submitBtn).toBeDisabled()
    expect(screen.getByText(/Updating Status.../i)).toBeInTheDocument()
    expect(onUpdated).not.toHaveBeenCalled()

    await act(async () => {
      resolvePatch(
        makeDetection({
          status: "acknowledged",
          status_updated_at: "2026-12-02T10:30:00Z",
          status_updated_by: "soc_analyst",
          status_reason: "Reviewing SSH brute-force logs",
        })
      )
    })

    expect(onUpdated).toHaveBeenCalledTimes(1)
    expect(await screen.findByText(/Lifecycle status updated to Acknowledged/i)).toBeInTheDocument()
  })

  it("handles API 422 validation error, 409 conflict/duplicate transition, and network failure without optimistic mutation", async () => {
    mockedUpdateStatus
      .mockRejectedValueOnce(
        new ApiError(
          422,
          "Unprocessable Entity",
          { errors: [{ field: "status", message: "Transition closed -> open not permitted" }] },
          "cid-422-lifecycle"
        )
      )
      .mockRejectedValueOnce(
        new ApiError(409, "Conflict", undefined, "cid-409-lifecycle")
      )
      .mockRejectedValueOnce(new TypeError("Failed to fetch"))

    const onUpdated = jest.fn()
    const onRefreshRequested = jest.fn()

    render(
      <DetectionLifecycleControls
        detection={makeDetection({ status: "open" })}
        onStatusUpdated={onUpdated}
        onRefreshRequested={onRefreshRequested}
      />
    )

    fireEvent.change(screen.getByLabelText("Target lifecycle status"), {
      target: { value: "closed" },
    })
    fireEvent.click(screen.getByRole("button", { name: /Update detection status/i }))

    expect(await screen.findByText(/Status Validation Failed/i)).toBeInTheDocument()
    expect(screen.getByText(/Transition closed -> open not permitted/i)).toBeInTheDocument()
    expect(screen.getByText(/Request ID: cid-422-lifecycle/i)).toBeInTheDocument()
    expect(onUpdated).not.toHaveBeenCalled()

    fireEvent.click(screen.getByRole("button", { name: /Update detection status/i }))
    expect(await screen.findByText(/Status Update Conflict/i)).toBeInTheDocument()
    expect(screen.getByText(/Request ID: cid-409-lifecycle/i)).toBeInTheDocument()
    fireEvent.click(screen.getByRole("button", { name: /Refresh detection detail/i }))
    expect(onRefreshRequested).toHaveBeenCalledTimes(1)

    fireEvent.click(screen.getByRole("button", { name: /Update detection status/i }))
    expect(await screen.findByText(/Network Error/i)).toBeInTheDocument()
    expect(screen.getByLabelText("Detection status: Open")).toBeInTheDocument()
    expect(onUpdated).not.toHaveBeenCalled()
  })
})

describe("Day 29 — DetectionLifecycleHistory & Dashboard Refresh Integration (Mocked API)", () => {
  beforeEach(() => {
    jest.resetAllMocks()
  })

  it("renders lifecycle history entries cleanly and displays — for missing actor, reason, and timestamp fields", () => {
    const historyEntries: DetectionLifecycleHistoryEntry[] = [
      {
        history_id: "hist-1",
        detection_id: "det-day29-001",
        previous_status: "open",
        new_status: "acknowledged",
        changed_at: "2026-12-02T11:00:00Z",
        actor: "alice_sec",
        reason: "Escalated for triage",
      },
      {
        history_id: "hist-2",
        detection_id: "det-day29-001",
        previous_status: "acknowledged",
        new_status: "closed",
        changed_at: null,
        actor: null,
        reason: null,
      },
    ]

    render(
      <DetectionLifecycleHistory
        history={historyEntries}
        isLoading={false}
        error={null}
      />
    )

    expect(screen.getByText("Lifecycle History (2)")).toBeInTheDocument()
    const historyTable = screen.getByRole("table", { name: /Chronological status changes/i })
    expect(within(historyTable).getByText("2026-12-02 11:00:00 UTC")).toBeInTheDocument()
    expect(within(historyTable).getByText("alice_sec")).toBeInTheDocument()
    expect(within(historyTable).getByText("Escalated for triage")).toBeInTheDocument()
    expect(within(historyTable).getAllByText("—")).toHaveLength(3)
  })

  it("renders empty lifecycle history state honestly without fabricating initial history", () => {
    render(
      <DetectionLifecycleHistory
        history={[]}
        isLoading={false}
        error={null}
      />
    )

    expect(screen.getByText(/No lifecycle transitions recorded/i)).toBeInTheDocument()
  })

  it("shows missing last status update metadata as — in DetectionDetailPanel when backend omits optional fields", () => {
    render(
      <DetectionDetailPanel
        detection={makeDetection({
          status: "open",
          status_updated_at: null,
          status_updated_by: null,
          status_reason: null,
        })}
        isLoading={false}
        error={null}
        history={[]}
        isHistoryLoading={false}
        historyError={null}
        onBack={jest.fn()}
      />
    )

    const metaSection = screen.getByRole("region", { name: /Detection summary metadata/i })
    expect(within(metaSection).getByText("Last Status Update")).toBeInTheDocument()
    expect(within(metaSection).getByText("Status Updated By")).toBeInTheDocument()
    expect(within(metaSection).getByText("Status Reason")).toBeInTheDocument()
    expect(within(metaSection).getAllByText("—").length).toBeGreaterThanOrEqual(5)
  })

  it("completes full dashboard lifecycle update flow: inspects detection, updates status, refreshes detail/history/list", async () => {
    const initialDet = makeDetection({
      detection_id: "det-flow-99",
      status: "open",
    })
    const updatedDet = makeDetection({
      detection_id: "det-flow-99",
      status: "false_positive",
      status_updated_at: "2026-12-02T12:15:00Z",
      status_updated_by: "shreyash_sec",
      status_reason: "Authorized vulnerability scanner",
      updated_at: "2026-12-02T12:15:00Z",
    })
    const initialHistory: DetectionLifecycleHistoryResponse = { items: [], count: 0 }
    const updatedHistory: DetectionLifecycleHistoryResponse = {
      items: [
        {
          history_id: "hist-flow-1",
          detection_id: "det-flow-99",
          previous_status: "open",
          new_status: "false_positive",
          changed_at: "2026-12-02T12:15:00Z",
          actor: "shreyash_sec",
          reason: "Authorized vulnerability scanner",
        },
      ],
      count: 1,
    }

    mockedFetchRules.mockResolvedValue(makeRulesResponse())
    mockedQueryDetections
      .mockResolvedValueOnce(makeListResponse([initialDet]))
      .mockResolvedValueOnce(makeListResponse([updatedDet]))
    mockedFetchDetectionById
      .mockResolvedValueOnce(initialDet)
      .mockResolvedValueOnce(updatedDet)
    mockedFetchHistory
      .mockResolvedValueOnce(initialHistory)
      .mockResolvedValueOnce(updatedHistory)
    mockedUpdateStatus.mockResolvedValueOnce(updatedDet)

    render(<DetectionDashboard />)

    await waitFor(() => {
      expect(screen.getByTestId("kpi-open-detections")).toHaveTextContent("1")
    })

    fireEvent.click(
      await screen.findByRole("button", { name: /Inspect detection det-flow-99/i })
    )

    expect(await screen.findByText(/No lifecycle transitions recorded/i)).toBeInTheDocument()

    fireEvent.change(screen.getByLabelText("Target lifecycle status"), {
      target: { value: "false_positive" },
    })
    fireEvent.change(screen.getByLabelText("Status update reason (optional)"), {
      target: { value: "Authorized vulnerability scanner" },
    })
    fireEvent.click(screen.getByRole("button", { name: /Update detection status/i }))

    expect(
      await screen.findByText(/Lifecycle status updated to False Positive/i)
    ).toBeInTheDocument()

    // Detail, history, and dashboard list/KPIs all refreshed after update confirmation
    await waitFor(() => {
      expect(mockedFetchDetectionById).toHaveBeenCalledTimes(2)
      expect(mockedFetchHistory).toHaveBeenCalledTimes(2)
    })

    expect(await screen.findByText("Lifecycle History (1)")).toBeInTheDocument()
    const historyTable = screen.getByRole("table", { name: /Chronological status changes/i })
    expect(within(historyTable).getByText("shreyash_sec")).toBeInTheDocument()
    expect(within(historyTable).getByText("Authorized vulnerability scanner")).toBeInTheDocument()
    expect(screen.getByRole("note", { name: /Terminal lifecycle state notice/i })).toBeInTheDocument()

    fireEvent.click(screen.getByRole("button", { name: /Back to detections list/i }))
    await waitFor(() => {
      expect(screen.getByTestId("kpi-false-positive-detections")).toHaveTextContent("1")
      expect(screen.getByTestId("kpi-open-detections")).toHaveTextContent("0")
    })
  })

  it("handles missing detection (404) on status update and history loading/error retry states", async () => {
    mockedUpdateStatus.mockRejectedValueOnce(
      new ApiError(404, "Not Found", undefined, "cid-404-update")
    )

    const { rerender } = render(
      <DetectionLifecycleControls detection={makeDetection({ status: "open" })} />
    )
    fireEvent.change(screen.getByLabelText("Target lifecycle status"), {
      target: { value: "acknowledged" },
    })
    fireEvent.click(screen.getByRole("button", { name: /Update detection status/i }))
    expect(await screen.findByText(/Detection Not Found/i)).toBeInTheDocument()
    expect(screen.getByText(/Request ID: cid-404-update/i)).toBeInTheDocument()

    const onRetry = jest.fn()
    rerender(
      <DetectionLifecycleHistory
        history={[]}
        isLoading={true}
        error={null}
        onRetry={onRetry}
      />
    )
    expect(screen.getByText(/Loading detection lifecycle history/i)).toBeInTheDocument()

    rerender(
      <DetectionLifecycleHistory
        history={[]}
        isLoading={false}
        error="Backend history service unavailable"
        errorCorrelationId="cid-hist-503"
        onRetry={onRetry}
      />
    )
    expect(screen.getByText(/Unable to Load Lifecycle History/i)).toBeInTheDocument()
    expect(screen.getByText(/Request ID: cid-hist-503/i)).toBeInTheDocument()
    fireEvent.click(screen.getByRole("button", { name: /Try again/i }))
    expect(onRetry).toHaveBeenCalledTimes(1)
  })
})
