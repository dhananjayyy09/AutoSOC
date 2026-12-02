import React from "react"
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import {
  DetectionDashboard,
  DetectionDetailPanel,
  DetectionLifecycleControls,
  DetectionLifecycleHistory,
  deduplicateLifecycleHistoryEntries,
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

// Mocked API tests only — verifies Day 30 detection lifecycle frontend reliability,
// duplicate-click blocking, per-detection independence, stale-response rejection,
// envelope parsing, rollback/reconciliation, and error/pagination consistency using
// mocked HTTP/API responses (NOT live backend persistence or live browser E2E).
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
  detection_id: "det-day30-001",
  rule_id: "DET-AUTH-001",
  rule_name: "Repeated Authentication Failures From Source IP",
  severity: 4,
  detection_timestamp: "2026-12-03T01:00:00Z",
  first_observed_timestamp: "2026-12-03T00:55:00Z",
  last_observed_timestamp: "2026-12-03T01:00:00Z",
  matched_event_count: 7,
  source_ip: "198.51.100.42",
  destination_ip: null,
  destination_port: null,
  host: "auth-gateway-01",
  user: "secops_bot",
  domain: null,
  matched_condition_summary: "7 auth.failure events from 198.51.100.42 within 300s",
  evidence_event_ids: ["evt-30-a", "evt-30-b"],
  evidence_refs: [
    {
      event_id: "evt-30-a",
      timestamp: "2026-12-03T00:55:00Z",
      host: "auth-gateway-01",
      event_type: "auth.failure",
    },
  ],
  status: "open",
  status_updated_at: null,
  status_updated_by: null,
  status_reason: null,
  created_at: "2026-12-03T01:00:01Z",
  updated_at: "2026-12-03T01:00:01Z",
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
      description: "Detects repeated authentication failures.",
      severity: 4,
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

describe("Day 30 — API Response Envelope Parsing & History Deduplication (Mocked HTTP)", () => {
  afterEach(() => {
    jest.restoreAllMocks()
  })

  it("updateDetectionStatusEnvelope parses full backend envelope and validates consistency", async () => {
    const confirmedDet = makeDetection({
      detection_id: "det-day30-001",
      status: "acknowledged",
      status_updated_at: "2026-12-03T01:10:00Z",
      status_updated_by: null,
      status_reason: "Triaging auth burst",
      updated_at: "2026-12-03T01:10:00Z",
    })

    const patchSpy = jest.spyOn(actualApi.ApiClient, "patch").mockResolvedValueOnce({
      detection: confirmedDet,
      previous_status: "open",
      current_status: "acknowledged",
      transitioned: true,
      idempotent: false,
      history_entry: {
        history_id: "hist-env-1",
        detection_id: "det-day30-001",
        previous_status: "open",
        new_status: "acknowledged",
        changed_at: "2026-12-03T01:10:00Z",
        actor: null,
        reason: "Triaging auth burst",
      },
    })

    const envelope = await actualApi.updateDetectionStatusEnvelope("det-day30-001", {
      status: "acknowledged",
      reason: "Triaging auth burst",
    })

    expect(patchSpy).toHaveBeenCalledWith("/api/v1/detections/det-day30-001/status", {
      status: "acknowledged",
      reason: "Triaging auth burst",
    })
    expect(envelope.previous_status).toBe("open")
    expect(envelope.current_status).toBe("acknowledged")
    expect(envelope.transitioned).toBe(true)
    expect(envelope.idempotent).toBe(false)
    expect(envelope.detection.status).toBe("acknowledged")
    expect(envelope.history_entry?.history_id).toBe("hist-env-1")
    expect(envelope.history_entry?.actor).toBeNull()
  })

  it("updateDetectionStatus rejects inconsistent envelope fields, mismatched IDs, and over-500 reasons without truncation", async () => {
    const mismatchedStatusDet = makeDetection({ status: "closed" })
    const wrongIdDet = makeDetection({ detection_id: "other-det", status: "acknowledged" })

    jest
      .spyOn(actualApi.ApiClient, "patch")
      .mockResolvedValueOnce({
        detection: mismatchedStatusDet,
        previous_status: "open",
        current_status: "acknowledged",
        transitioned: true,
        idempotent: false,
        history_entry: null,
      })
      .mockResolvedValueOnce({
        detection: wrongIdDet,
        previous_status: "open",
        current_status: "acknowledged",
        transitioned: true,
        idempotent: false,
        history_entry: null,
      })
      .mockResolvedValueOnce({
        detection: makeDetection({ status: "acknowledged" }),
        previous_status: "open",
        current_status: "acknowledged",
        transitioned: true,
        idempotent: false,
        history_entry: { invalid: true },
      })

    await expect(
      actualApi.updateDetectionStatus("det-day30-001", { status: "acknowledged" })
    ).rejects.toThrow("Malformed response from detection lifecycle update endpoint")

    await expect(
      actualApi.updateDetectionStatus("det-day30-001", { status: "acknowledged" })
    ).rejects.toThrow("Malformed response from detection lifecycle update endpoint")

    await expect(
      actualApi.updateDetectionStatus("det-day30-001", { status: "acknowledged" })
    ).rejects.toThrow("Malformed response from detection lifecycle update endpoint")

    // Exact 501 characters (even with trailing space) must error without truncation
    await expect(
      actualApi.updateDetectionStatus("det-day30-001", {
        status: "acknowledged",
        reason: `${"a".repeat(500)} `,
      })
    ).rejects.toThrow("Reason must not exceed 500 characters")
  })

  it("fetchDetectionLifecycleHistory supports pagination query params, cross-detection rejection, and deduplication", async () => {
    const getSpy = jest.spyOn(actualApi.ApiClient, "get").mockResolvedValueOnce({
      detection_id: "det-day30-001",
      current_status: "closed",
      items: [
        {
          history_id: "hist-dup-1",
          detection_id: "det-day30-001",
          previous_status: "open",
          new_status: "acknowledged",
          changed_at: "2026-12-03T01:05:00Z",
          actor: null,
          reason: "First transition",
        },
        {
          history_id: "hist-dup-1",
          detection_id: "det-day30-001",
          previous_status: "open",
          new_status: "acknowledged",
          changed_at: "2026-12-03T01:05:00Z",
          actor: null,
          reason: "First transition",
        },
        {
          history_id: "hist-dup-2",
          detection_id: "det-day30-001",
          previous_status: "acknowledged",
          new_status: "closed",
          changed_at: "2026-12-03T01:15:00Z",
          actor: null,
          reason: "Second transition",
        },
      ],
      count: 3,
      total: 5,
      limit: 2,
      offset: 2,
      has_more: true,
    })

    const res = await actualApi.fetchDetectionLifecycleHistory("det-day30-001", {
      limit: 2,
      offset: 2,
      sort_order: "desc",
    })

    expect(getSpy).toHaveBeenCalledWith(
      "/api/v1/detections/det-day30-001/history?sort_order=desc&limit=2&offset=2",
      { cache: "no-store" }
    )
    expect(res.items.map((i) => i.history_id)).toEqual(["hist-dup-2", "hist-dup-1"])
    expect(res.total).toBe(5)
    expect(res.has_more).toBe(true)

    jest.spyOn(actualApi.ApiClient, "get").mockResolvedValueOnce({
      detection_id: "different-detection-id",
      current_status: "open",
      items: [],
      count: 0,
    })

    await expect(actualApi.fetchDetectionLifecycleHistory("det-day30-001")).rejects.toThrow(
      "Malformed response from detection lifecycle history endpoint"
    )

    jest.spyOn(actualApi.ApiClient, "get").mockResolvedValueOnce({
      detection_id: "det-day30-001",
      current_status: "open",
      items: [
        {
          history_id: "hist-foreign-1",
          detection_id: "different-detection-id",
          previous_status: "open",
          new_status: "acknowledged",
          changed_at: "2026-12-03T01:05:00Z",
          actor: null,
          reason: null,
        },
      ],
      count: 1,
    })

    await expect(actualApi.fetchDetectionLifecycleHistory("det-day30-001")).rejects.toThrow(
      "Malformed response from detection lifecycle history endpoint"
    )
  })

  it("fetchDetectionById rejects cross-detection responses and updateDetectionStatusEnvelope supports optional expected_previous_status", async () => {
    jest.spyOn(actualApi.ApiClient, "get").mockResolvedValueOnce(
      makeDetection({ detection_id: "wrong-det-id" })
    )
    await expect(actualApi.fetchDetectionById("det-day30-001")).rejects.toThrow(
      "Malformed response from detection detail endpoint"
    )

    const patchSpy = jest.spyOn(actualApi.ApiClient, "patch").mockResolvedValueOnce({
      detection: makeDetection({ detection_id: "det-day30-001", status: "closed" }),
      previous_status: "acknowledged",
      current_status: "closed",
      transitioned: true,
      idempotent: false,
      history_entry: {
        history_id: "hist-cas-1",
        detection_id: "det-day30-001",
        previous_status: "acknowledged",
        new_status: "closed",
        changed_at: "2026-12-03T01:20:00Z",
        actor: null,
        reason: "CAS close",
      },
    })

    const envRes = await actualApi.updateDetectionStatusEnvelope("det-day30-001", {
      status: "closed",
      reason: "CAS close",
      expected_previous_status: "acknowledged",
    })
    expect(patchSpy).toHaveBeenCalledWith("/api/v1/detections/det-day30-001/status", {
      status: "closed",
      reason: "CAS close",
      expected_previous_status: "acknowledged",
    })
    expect(envRes.current_status).toBe("closed")

    await expect(
      actualApi.updateDetectionStatusEnvelope("det-day30-001", {
        status: "closed",
        expected_previous_status: "new" as never,
      })
    ).rejects.toThrow("Invalid expected_previous_status requested")

    jest.spyOn(actualApi.ApiClient, "patch").mockResolvedValueOnce({
      detection: makeDetection({ detection_id: "det-day30-001", status: "closed" }),
      previous_status: "acknowledged",
      current_status: "closed",
      transitioned: true,
      idempotent: false,
      history_entry: {
        history_id: "hist-bad-status",
        detection_id: "det-day30-001",
        previous_status: "open",
        new_status: "closed",
        changed_at: "2026-12-03T01:20:00Z",
        actor: null,
        reason: null,
      },
    })

    await expect(
      actualApi.updateDetectionStatusEnvelope("det-day30-001", { status: "closed" })
    ).rejects.toThrow("Malformed response from detection lifecycle update endpoint")
  })
})

describe("Day 30 — Duplicate Clicks, Multi-Detection Independence & Error Recovery (Mocked API)", () => {
  beforeEach(() => {
    jest.resetAllMocks()
  })

  it("blocks duplicate clicks while updating and re-enables controls cleanly after 422/500 without stack leaks or losing input", async () => {
    let rejectFirst!: (err: unknown) => void
    mockedUpdateStatus
      .mockImplementationOnce(
        () =>
          new Promise<DetectionResponse>((_, reject) => {
            rejectFirst = reject
          })
      )
      .mockRejectedValueOnce(
        new ApiError(
          422,
          "Unprocessable Entity",
          { errors: [{ field: "status", message: "Invalid transition state" }] },
          "cid-422-err"
        )
      )
      .mockResolvedValueOnce(
        makeDetection({
          status: "acknowledged",
          status_updated_at: "2026-12-03T01:20:00Z",
          status_reason: "Retried after failure",
          updated_at: "2026-12-03T01:20:00Z",
        })
      )

    const det = makeDetection({ status: "open" })
    const onUpdated = jest.fn()

    render(<DetectionLifecycleControls detection={det} onStatusUpdated={onUpdated} />)

    const selectEl = screen.getByLabelText("Target lifecycle status") as HTMLSelectElement
    const reasonEl = screen.getByLabelText("Status update reason (optional)") as HTMLTextAreaElement
    const submitBtn = screen.getByRole("button", { name: /Update detection status/i })

    fireEvent.change(selectEl, { target: { value: "acknowledged" } })
    fireEvent.change(reasonEl, { target: { value: "Retried after failure" } })

    fireEvent.click(submitBtn)
    fireEvent.click(submitBtn)
    fireEvent.click(submitBtn)

    expect(mockedUpdateStatus).toHaveBeenCalledTimes(1)
    expect(submitBtn).toBeDisabled()
    expect(selectEl).toBeDisabled()
    expect(reasonEl).toBeDisabled()

    await act(async () => {
      rejectFirst(
        new ApiError(
          500,
          "Internal Server Error",
          { detail: "Traceback (most recent call last): psycopg2.OperationalError secret" },
          "cid-500-err"
        )
      )
    })

    expect(await screen.findByText("Server Error")).toBeInTheDocument()
    expect(
      screen.getByText(/The server encountered an unexpected error/i)
    ).toBeInTheDocument()
    expect(screen.queryByText(/Traceback/i)).not.toBeInTheDocument()
    expect(screen.queryByText(/psycopg2/i)).not.toBeInTheDocument()
    expect(screen.getByText(/Request ID: cid-500-err/i)).toBeInTheDocument()

    // Controls are re-enabled after failure and user input is preserved
    expect(submitBtn).not.toBeDisabled()
    expect(reasonEl.value).toBe("Retried after failure")
    expect(screen.getByLabelText("Detection status: Open")).toBeInTheDocument()

    // Next attempt returns 422 -> controls remain enabled without optimistic mutation
    fireEvent.click(submitBtn)
    expect(await screen.findByText("Status Validation Failed")).toBeInTheDocument()
    expect(screen.getByText(/Invalid transition state/i)).toBeInTheDocument()
    expect(submitBtn).not.toBeDisabled()
    expect(onUpdated).not.toHaveBeenCalled()

    // Final retry succeeds cleanly
    fireEvent.click(submitBtn)
    await waitFor(() => {
      expect(mockedUpdateStatus).toHaveBeenCalledTimes(3)
      expect(onUpdated).toHaveBeenCalledTimes(1)
    })
    expect(await screen.findByText(/Lifecycle status updated to Acknowledged/i)).toBeInTheDocument()
  }, 15000)

  it("allows two sibling controls and prop-switched controls to update multiple detections independently", async () => {
    let resolveDetA!: (val: DetectionResponse) => void
    let resolveDetB!: (val: DetectionResponse) => void

    mockedUpdateStatus
      .mockImplementationOnce(
        () =>
          new Promise<DetectionResponse>((resolve) => {
            resolveDetA = resolve
          })
      )
      .mockImplementationOnce(
        () =>
          new Promise<DetectionResponse>((resolve) => {
            resolveDetB = resolve
          })
      )

    const detA = makeDetection({ detection_id: "det-alpha", status: "open" })
    const detB = makeDetection({ detection_id: "det-beta", status: "open" })

    const { rerender } = render(
      <div>
        <div data-testid="card-alpha">
          <DetectionLifecycleControls detection={detA} />
        </div>
        <div data-testid="card-beta">
          <DetectionLifecycleControls detection={detB} />
        </div>
      </div>
    )

    const alphaCard = screen.getByTestId("card-alpha")
    const betaCard = screen.getByTestId("card-beta")

    fireEvent.change(within(alphaCard).getByLabelText("Target lifecycle status"), {
      target: { value: "acknowledged" },
    })
    fireEvent.change(within(alphaCard).getByLabelText("Status update reason (optional)"), {
      target: { value: "Alpha rationale" },
    })
    fireEvent.click(within(alphaCard).getByRole("button", { name: /Update detection status/i }))

    // Only detA is loading; detB controls remain enabled and interactive
    expect(within(alphaCard).getByText(/Updating Status.../i)).toBeInTheDocument()
    expect(within(betaCard).queryByText(/Updating Status.../i)).not.toBeInTheDocument()
    expect(within(betaCard).getByLabelText("Target lifecycle status")).not.toBeDisabled()

    fireEvent.change(within(betaCard).getByLabelText("Target lifecycle status"), {
      target: { value: "closed" },
    })
    fireEvent.click(within(betaCard).getByRole("button", { name: /Update detection status/i }))

    expect(mockedUpdateStatus).toHaveBeenCalledTimes(2)

    await act(async () => {
      resolveDetB(makeDetection({ detection_id: "det-beta", status: "closed" }))
    })
    expect(
      await within(betaCard).findByText(/Lifecycle status updated to Closed/i)
    ).toBeInTheDocument()
    expect(within(alphaCard).getByText(/Updating Status.../i)).toBeInTheDocument()

    await act(async () => {
      resolveDetA(makeDetection({ detection_id: "det-alpha", status: "acknowledged" }))
    })
    expect(
      await within(alphaCard).findByText(/Lifecycle status updated to Acknowledged/i)
    ).toBeInTheDocument()

    // Also verify single instance prop-switching isolation
    let resolvePropA!: (val: DetectionResponse) => void
    mockedUpdateStatus.mockImplementationOnce(
      () =>
        new Promise<DetectionResponse>((resolve) => {
          resolvePropA = resolve
        })
    )
    rerender(<DetectionLifecycleControls detection={detA} />)
    fireEvent.change(screen.getByLabelText("Target lifecycle status"), {
      target: { value: "closed" },
    })
    fireEvent.click(screen.getByRole("button", { name: /Update detection status/i }))
    expect(screen.getByText(/Updating Status.../i)).toBeInTheDocument()

    rerender(<DetectionLifecycleControls detection={detB} />)
    expect(screen.queryByText(/Updating Status.../i)).not.toBeInTheDocument()
    expect(screen.getByLabelText("Target lifecycle status")).not.toBeDisabled()

    await act(async () => {
      resolvePropA(makeDetection({ detection_id: "det-alpha", status: "closed" }))
    })
    expect(screen.queryByText(/Lifecycle status updated/i)).not.toBeInTheDocument()
  })

  it("drops late stale PATCH response arriving after newer external state and never truncates >500 char reason", async () => {
    let resolveStalePatch!: (val: DetectionResponse) => void
    mockedUpdateStatus.mockImplementationOnce(
      () =>
        new Promise<DetectionResponse>((resolve) => {
          resolveStalePatch = resolve
        })
    )
    const onUpdated = jest.fn()

    const initial = makeDetection({
      detection_id: "det-late-prop",
      status: "open",
      updated_at: "2026-12-03T01:00:00Z",
    })
    const newerServerProp = makeDetection({
      detection_id: "det-late-prop",
      status: "closed",
      updated_at: "2026-12-03T02:00:00Z",
    })

    const { rerender } = render(
      <DetectionLifecycleControls detection={initial} onStatusUpdated={onUpdated} />
    )

    fireEvent.change(screen.getByLabelText("Target lifecycle status"), {
      target: { value: "acknowledged" },
    })
    fireEvent.click(screen.getByRole("button", { name: /Update detection status/i }))

    // Server advances detection to closed with newer timestamp while stale PATCH is in flight
    rerender(<DetectionLifecycleControls detection={newerServerProp} onStatusUpdated={onUpdated} />)

    await act(async () => {
      resolveStalePatch(
        makeDetection({
          detection_id: "det-late-prop",
          status: "acknowledged",
          updated_at: "2026-12-03T01:05:00Z",
        })
      )
    })

    expect(onUpdated).not.toHaveBeenCalled()
    expect(screen.getByRole("note", { name: /Terminal lifecycle state notice/i })).toHaveTextContent(
      /Closed/i
    )

    // Verify no silent truncation on 501-char reason input
    rerender(<DetectionLifecycleControls detection={initial} />)
    const reasonInput = "z".repeat(501)
    const textarea = screen.getByLabelText("Status update reason (optional)") as HTMLTextAreaElement
    fireEvent.change(screen.getByLabelText("Target lifecycle status"), {
      target: { value: "closed" },
    })
    fireEvent.change(textarea, { target: { value: reasonInput } })
    expect(textarea.value).toHaveLength(501)
    expect(screen.getByText("501/500")).toBeInTheDocument()
    fireEvent.click(screen.getByRole("button", { name: /Update detection status/i }))
    expect(screen.getByText(/Reason must not exceed 500 characters \(currently 501\)/i)).toBeInTheDocument()
    expect(textarea.value).toHaveLength(501)
  })
})

describe("Day 30 — Dashboard Stale Responses, Rollback, Conflicts & History Pagination (Mocked API)", () => {
  beforeEach(() => {
    jest.resetAllMocks()
  })

  it("switches detections without displaying stale detail/history and keeps per-detection in-flight lock across Back/Inspect", async () => {
    const detA = makeDetection({ detection_id: "det-A", rule_name: "Rule Alpha", status: "open" })
    const detB = makeDetection({ detection_id: "det-B", rule_name: "Rule Beta", status: "open" })

    let resolveHistA!: (val: DetectionLifecycleHistoryResponse) => void
    let resolvePatchA!: (val: DetectionResponse) => void

    mockedFetchRules.mockResolvedValue(makeRulesResponse())
    mockedQueryDetections.mockResolvedValue(makeListResponse([detA, detB]))
    mockedFetchDetectionById.mockImplementation(async (id: string) =>
      id === "det-A" ? detA : detB
    )
    mockedFetchHistory
      .mockImplementationOnce(
        () =>
          new Promise<DetectionLifecycleHistoryResponse>((resolve) => {
            resolveHistA = resolve
          })
      )
      .mockResolvedValueOnce({
        detection_id: "det-B",
        current_status: "open",
        items: [
          {
            history_id: "hist-B-1",
            detection_id: "det-B",
            previous_status: "open",
            new_status: "acknowledged",
            changed_at: "2026-12-03T01:02:00Z",
            actor: null,
            reason: "Beta note",
          },
        ],
        count: 1,
        total: 1,
        limit: 20,
        offset: 0,
        has_more: false,
      })
      .mockResolvedValue({
        detection_id: "det-A",
        current_status: "open",
        items: [],
        count: 0,
      })

    mockedUpdateStatus.mockImplementationOnce(
      () =>
        new Promise<DetectionResponse>((resolve) => {
          resolvePatchA = resolve
        })
    )

    render(<DetectionDashboard />)

    fireEvent.click(await screen.findByRole("button", { name: /Inspect detection det-A/i }))
    expect(await screen.findByRole("heading", { name: "Rule Alpha" })).toBeInTheDocument()

    // Start slow PATCH on det-A while hist-A is still pending
    fireEvent.change(screen.getByLabelText("Target lifecycle status"), {
      target: { value: "acknowledged" },
    })
    fireEvent.click(screen.getByRole("button", { name: /Update detection status/i }))
    expect(screen.getByText(/Updating Status.../i)).toBeInTheDocument()

    // Navigate Back -> Inspect det-B before det-A PATCH or hist-A finishes
    fireEvent.click(screen.getByRole("button", { name: /Back to detections list/i }))
    fireEvent.click(await screen.findByRole("button", { name: /Inspect detection det-B/i }))

    expect(await screen.findByRole("heading", { name: "Rule Beta" })).toBeInTheDocument()
    expect(await screen.findByText("Beta note")).toBeInTheDocument()
    expect(screen.queryByText(/Updating Status.../i)).not.toBeInTheDocument()
    expect(screen.getByLabelText("Target lifecycle status")).not.toBeDisabled()

    // Late hist-A resolves while viewing det-B -> must NOT pollute det-B history
    await act(async () => {
      resolveHistA({
        detection_id: "det-A",
        current_status: "open",
        items: [
          {
            history_id: "hist-A-stale",
            detection_id: "det-A",
            previous_status: "open",
            new_status: "closed",
            changed_at: "2026-12-03T01:00:00Z",
            actor: null,
            reason: "Stale Alpha history",
          },
        ],
        count: 1,
      })
    })
    expect(screen.queryByText("Stale Alpha history")).not.toBeInTheDocument()
    expect(screen.getByText("Beta note")).toBeInTheDocument()

    // Re-inspect det-A BEFORE det-A PATCH finishes: duplicate submission stays blocked!
    fireEvent.click(screen.getByRole("button", { name: /Back to detections list/i }))
    fireEvent.click(await screen.findByRole("button", { name: /Inspect detection det-A/i }))
    expect(await screen.findByRole("heading", { name: "Rule Alpha" })).toBeInTheDocument()
    expect(screen.getByText(/Updating Status.../i)).toBeInTheDocument()
    expect(screen.getByRole("button", { name: /Update detection status/i })).toBeDisabled()

    await act(async () => {
      resolvePatchA(
        makeDetection({
          detection_id: "det-A",
          rule_name: "Rule Alpha",
          status: "acknowledged",
          updated_at: "2026-12-03T01:30:00Z",
        })
      )
    })

    expect(await screen.findByText(/Lifecycle status updated to Acknowledged/i)).toBeInTheDocument()
  }, 15000)

  it("ignores stale GET detail response returning older timestamp after confirmed PATCH", async () => {
    const staleOpenDet = makeDetection({
      detection_id: "det-race-1",
      status: "open",
      updated_at: "2026-12-03T01:00:01Z",
    })
    const confirmedAckDet = makeDetection({
      detection_id: "det-race-1",
      status: "acknowledged",
      status_updated_at: "2026-12-03T01:20:00Z",
      updated_at: "2026-12-03T01:20:00Z",
    })

    mockedFetchRules.mockResolvedValue(makeRulesResponse())
    mockedQueryDetections.mockResolvedValue(makeListResponse([staleOpenDet]))
    mockedFetchHistory.mockResolvedValue({ items: [], count: 0 })
    // Call 1 returns initial open; Call 2 (post-PATCH refresh) simulates stale cached older timestamp!
    mockedFetchDetectionById
      .mockResolvedValueOnce(staleOpenDet)
      .mockResolvedValueOnce(staleOpenDet)
    mockedUpdateStatus.mockResolvedValueOnce(confirmedAckDet)

    render(<DetectionDashboard />)
    fireEvent.click(await screen.findByRole("button", { name: /Inspect detection det-race-1/i }))
    expect(await screen.findByLabelText("Target lifecycle status")).toBeInTheDocument()

    fireEvent.change(screen.getByLabelText("Target lifecycle status"), {
      target: { value: "acknowledged" },
    })
    fireEvent.click(screen.getByRole("button", { name: /Update detection status/i }))

    expect(await screen.findByText(/Lifecycle status updated to Acknowledged/i)).toBeInTheDocument()

    const detailRegion = screen.getByLabelText("Detection detail view")
    expect(
      within(detailRegion).getAllByLabelText("Detection status: Acknowledged").length
    ).toBeGreaterThanOrEqual(1)
    expect(within(detailRegion).queryByLabelText("Detection status: Open")).not.toBeInTheDocument()
  })

  it("keeps server-confirmed PATCH state when background detail refresh fails and supports retry", async () => {
    const initialDet = makeDetection({
      detection_id: "det-bg-fail",
      status: "open",
      updated_at: "2026-12-03T01:00:01Z",
    })
    const confirmedClosed = makeDetection({
      detection_id: "det-bg-fail",
      status: "closed",
      status_updated_at: "2026-12-03T01:25:00Z",
      status_reason: "Contained",
      updated_at: "2026-12-03T01:25:00Z",
    })

    mockedFetchRules.mockResolvedValue(makeRulesResponse())
    mockedQueryDetections.mockResolvedValue(makeListResponse([initialDet]))
    mockedFetchDetectionById
      .mockResolvedValueOnce(initialDet)
      .mockRejectedValueOnce(new ApiError(500, "Internal Server Error", undefined, "cid-refresh-500"))
      .mockResolvedValueOnce(confirmedClosed)
    mockedFetchHistory
      .mockResolvedValueOnce({ items: [], count: 0 })
      .mockResolvedValueOnce({
        items: [
          {
            history_id: "hist-bg-1",
            detection_id: "det-bg-fail",
            previous_status: "open",
            new_status: "closed",
            changed_at: "2026-12-03T01:25:00Z",
            actor: null,
            reason: "Contained",
          },
        ],
        count: 1,
      })
    mockedUpdateStatus.mockResolvedValueOnce(confirmedClosed)

    render(<DetectionDashboard />)
    fireEvent.click(await screen.findByRole("button", { name: /Inspect detection det-bg-fail/i }))
    expect(await screen.findByLabelText("Target lifecycle status")).toBeInTheDocument()

    fireEvent.change(screen.getByLabelText("Target lifecycle status"), {
      target: { value: "closed" },
    })
    fireEvent.change(screen.getByLabelText("Status update reason (optional)"), {
      target: { value: "Contained" },
    })
    fireEvent.click(screen.getByRole("button", { name: /Update detection status/i }))

    expect(await screen.findByText(/Unable to refresh full detection detail/i)).toBeInTheDocument()
    expect(screen.getByText(/Request ID: cid-refresh-500/i)).toBeInTheDocument()
    expect(screen.getByRole("note", { name: /Terminal lifecycle state notice/i })).toHaveTextContent(
      /Closed/i
    )
    expect(screen.getByText("Lifecycle History (1)")).toBeInTheDocument()

    fireEvent.click(screen.getByRole("button", { name: /Retry detection detail refresh/i }))
    await waitFor(() => {
      expect(screen.queryByText(/Unable to refresh full detection detail/i)).not.toBeInTheDocument()
    })
  })

  it("handles 409 conflict without optimistic mutation and reconciles on Refresh click", async () => {
    const initialOpen = makeDetection({
      detection_id: "det-conflict-1",
      status: "open",
      updated_at: "2026-12-03T01:00:01Z",
    })
    const serverClosed = makeDetection({
      detection_id: "det-conflict-1",
      status: "closed",
      status_updated_at: "2026-12-03T01:30:00Z",
      status_reason: "Closed by another session",
      updated_at: "2026-12-03T01:30:00Z",
    })

    mockedFetchRules.mockResolvedValue(makeRulesResponse())
    mockedQueryDetections.mockResolvedValue(makeListResponse([initialOpen]))
    mockedFetchDetectionById
      .mockResolvedValueOnce(initialOpen)
      .mockResolvedValueOnce(serverClosed)
    mockedFetchHistory
      .mockResolvedValueOnce({ items: [], count: 0 })
      .mockResolvedValueOnce({
        items: [
          {
            history_id: "hist-ext-close",
            detection_id: "det-conflict-1",
            previous_status: "open",
            new_status: "closed",
            changed_at: "2026-12-03T01:30:00Z",
            actor: null,
            reason: "Closed by another session",
          },
        ],
        count: 1,
      })
    mockedUpdateStatus.mockRejectedValueOnce(
      new ApiError(409, "Conflict", { message: "Invalid lifecycle transition" }, "cid-409-recon")
    )

    render(<DetectionDashboard />)
    fireEvent.click(await screen.findByRole("button", { name: /Inspect detection det-conflict-1/i }))
    expect(await screen.findByLabelText("Target lifecycle status")).toBeInTheDocument()

    fireEvent.change(screen.getByLabelText("Target lifecycle status"), {
      target: { value: "acknowledged" },
    })
    fireEvent.click(screen.getByRole("button", { name: /Update detection status/i }))

    expect(await screen.findByText("Status Update Conflict")).toBeInTheDocument()
    expect(screen.getByText(/Request ID: cid-409-recon/i)).toBeInTheDocument()
    const detailRegion = screen.getByLabelText("Detection detail view")
    expect(
      within(detailRegion).queryByLabelText("Detection status: Acknowledged")
    ).not.toBeInTheDocument()

    fireEvent.click(screen.getByRole("button", { name: /Refresh detection detail/i }))
    expect(
      await screen.findByRole("note", { name: /Terminal lifecycle state notice/i })
    ).toHaveTextContent(/Closed/i)
    const reconciledHistoryTable = screen.getByRole("table", {
      name: /Chronological status changes/i,
    })
    expect(within(reconciledHistoryTable).getByText("Closed by another session")).toBeInTheDocument()
  })

  it("deduplicates repeated history entries, preserves nullable actor as —, supports history pagination, and preserves list pagination across Inspect/Back", async () => {
    const page1Entries: DetectionLifecycleHistoryEntry[] = Array.from({ length: 20 }, (_, i) => ({
      history_id: `hist-page1-${i}`,
      detection_id: "det-pag-1",
      previous_status: "open",
      new_status: "acknowledged",
      changed_at: `2026-12-03T01:${String(i).padStart(2, "0")}:00Z`,
      actor: null,
      reason: `Note ${i}`,
    }))
    const page2Entries: DetectionLifecycleHistoryEntry[] = [
      {
        history_id: "hist-page2-0",
        detection_id: "det-pag-1",
        previous_status: "acknowledged",
        new_status: "closed",
        changed_at: "2026-12-03T02:00:00Z",
        actor: "   ",
        reason: "Final closure",
      },
      {
        history_id: "hist-page2-0",
        detection_id: "det-pag-1",
        previous_status: "acknowledged",
        new_status: "closed",
        changed_at: "2026-12-03T02:00:00Z",
        actor: null,
        reason: "Final closure",
      },
    ]

    expect(deduplicateLifecycleHistoryEntries(page2Entries)).toHaveLength(1)

    const detPage2 = makeDetection({
      detection_id: "det-pag-1",
      rule_name: "Paginated Rule",
      status: "open",
    })

    mockedFetchRules.mockResolvedValue(makeRulesResponse())
    mockedQueryDetections
      .mockResolvedValueOnce(
        makeListResponse([makeDetection({ detection_id: "det-page1-item" })], {
          total: 25,
          limit: 20,
          offset: 0,
          has_more: true,
        })
      )
      .mockResolvedValueOnce(
        makeListResponse([detPage2], {
          total: 25,
          limit: 20,
          offset: 20,
          has_more: false,
        })
      )
      .mockResolvedValueOnce(
        makeListResponse([detPage2], {
          total: 25,
          limit: 20,
          offset: 20,
          has_more: false,
        })
      )

    mockedFetchDetectionById.mockResolvedValue(detPage2)
    mockedFetchHistory
      .mockResolvedValueOnce({
        detection_id: "det-pag-1",
        current_status: "open",
        items: page1Entries,
        count: 20,
        total: 21,
        limit: 20,
        offset: 0,
        has_more: true,
      })
      .mockResolvedValueOnce({
        detection_id: "det-pag-1",
        current_status: "closed",
        items: page2Entries,
        count: 2,
        total: 21,
        limit: 20,
        offset: 20,
        has_more: false,
      })

    render(<DetectionDashboard />)

    await screen.findByText("det-page1-item")
    fireEvent.click(screen.getByRole("button", { name: /Next detections page/i }))
    expect(await screen.findByText("det-pag-1")).toBeInTheDocument()

    fireEvent.click(screen.getByRole("button", { name: /Inspect detection det-pag-1/i }))
    expect(await screen.findByText("Lifecycle History (21)")).toBeInTheDocument()

    fireEvent.click(screen.getByRole("button", { name: /Next lifecycle history page/i }))
    await waitFor(() => {
      expect(mockedFetchHistory).toHaveBeenLastCalledWith("det-pag-1", {
        limit: 20,
        offset: 20,
      })
    })
    const historyTable = screen.getByRole("table", { name: /Chronological status changes/i })
    expect(within(historyTable).getAllByText("Final closure")).toHaveLength(1)
    expect(within(historyTable).getByText("—")).toBeInTheDocument()

    fireEvent.click(screen.getByRole("button", { name: /Back to detections list/i }))
    await waitFor(() => {
      expect(mockedQueryDetections).toHaveBeenLastCalledWith(
        expect.objectContaining({ offset: 20, limit: 20 })
      )
    })
  })

  it("renders DetectionDetailPanel refresh warning cleanly and handles empty history vs history refresh error", () => {
    const onRetry = jest.fn()
    const onRetryHistory = jest.fn()
    const det = makeDetection({ status: "acknowledged" })

    const { rerender } = render(
      <DetectionDetailPanel
        detection={det}
        isLoading={false}
        error={null}
        detailRefreshWarning="Temporary timeout while reloading detection details."
        detailRefreshWarningCorrelationId="cid-det-warn"
        history={[]}
        isHistoryLoading={false}
        historyError={null}
        onBack={jest.fn()}
        onRetry={onRetry}
        onRetryHistory={onRetryHistory}
      />
    )

    expect(screen.getByText("Unable to refresh full detection detail")).toBeInTheDocument()
    expect(screen.getByText(/Request ID: cid-det-warn/i)).toBeInTheDocument()
    expect(screen.getByText(/No lifecycle transitions recorded/i)).toBeInTheDocument()
    fireEvent.click(screen.getByRole("button", { name: /Retry detection detail refresh/i }))
    expect(onRetry).toHaveBeenCalledTimes(1)

    const entries: DetectionLifecycleHistoryEntry[] = [
      {
        history_id: "h-existing",
        detection_id: det.detection_id,
        previous_status: "open",
        new_status: "acknowledged",
        changed_at: "2026-12-03T01:05:00Z",
        actor: null,
        reason: "Preserved entry",
      },
    ]

    rerender(
      <DetectionLifecycleHistory
        history={entries}
        isLoading={false}
        error="History refresh failed cleanly"
        errorCorrelationId="cid-hist-err"
        onRetry={onRetryHistory}
      />
    )

    expect(screen.getByText("Preserved entry")).toBeInTheDocument()
    expect(screen.getByText("History refresh failed cleanly")).toBeInTheDocument()
    expect(screen.getByText(/Request ID: cid-hist-err/i)).toBeInTheDocument()
    fireEvent.click(screen.getByRole("button", { name: /Try again/i }))
    expect(onRetryHistory).toHaveBeenCalledTimes(1)
  })
})
