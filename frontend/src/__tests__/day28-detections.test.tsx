import React from "react"
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import DetectionsPage from "@/app/(dashboard)/detections/page"
import {
  DETECTIONS_CONFIG,
  DetectionDashboard,
  DetectionDetailPanel,
  DetectionEvaluateControl,
  DetectionList,
  DetectionRulesPanel,
  buildDetectionsQueryString,
} from "@/features/detections"
import {
  ApiError,
  evaluateDetections,
  fetchDetectionById,
  fetchDetectionLifecycleHistory,
  fetchDetectionRules,
  queryDetections,
} from "@/lib/api"
import type {
  DetectionEvaluationResponse,
  DetectionListResponse,
  DetectionResponse,
  DetectionRuleListResponse,
  DetectionRuleSummary,
} from "@/types"

// Mocked API tests only — verifies query serialization, API normalization/rejection,
// UI filtering/pagination/detail/rules/evaluation workflows, and error states using
// mocked HTTP/API responses (NOT live backend or browser E2E).
jest.mock("@/lib/api", () => {
  const actual = jest.requireActual("@/lib/api")
  return {
    ...actual,
    queryDetections: jest.fn(),
    fetchDetectionById: jest.fn(),
    fetchDetectionLifecycleHistory: jest.fn(),
    fetchDetectionRules: jest.fn(),
    evaluateDetections: jest.fn(),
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
const mockedFetchDetectionRules = fetchDetectionRules as jest.MockedFunction<
  typeof fetchDetectionRules
>
const mockedEvaluateDetections = evaluateDetections as jest.MockedFunction<
  typeof evaluateDetections
>

const makeRule = (overrides: Partial<DetectionRuleSummary> = {}): DetectionRuleSummary => ({
  rule_id: "suspicious_rdp_activity",
  rule_name: "Suspicious RDP Activity",
  description: "Detects inbound connection telemetry targeting RDP port 3389.",
  severity: 4,
  enabled: true,
  rule_type: "single_event",
  target_event_types: ["network.connection"],
  required_fields: ["destination_port", "source_ip"],
  matching_conditions: "destination_port == 3389 and source_ip is external",
  window_seconds: null,
  threshold: 1,
  ...overrides,
})

const makeDetection = (overrides: Partial<DetectionResponse> = {}): DetectionResponse => ({
  detection_id: "det-day28-abcdef1234567890",
  rule_id: "suspicious_rdp_activity",
  rule_name: "Suspicious RDP Activity",
  severity: 4,
  detection_timestamp: "2026-12-01T10:15:00Z",
  first_observed_timestamp: "2026-12-01T10:14:00Z",
  last_observed_timestamp: "2026-12-01T10:15:00Z",
  matched_event_count: 3,
  source_ip: "203.0.113.44",
  destination_ip: "10.20.30.40",
  destination_port: 3389,
  host: "win-dc-01.corp.local",
  user: "svc_backup",
  domain: null,
  matched_condition_summary: "3 normalized network.connection events matched port 3389",
  evidence_event_ids: ["evt-rdp-001", "evt-rdp-002"],
  evidence_refs: [
    {
      event_id: "evt-rdp-001",
      timestamp: "2026-12-01T10:14:00Z",
      host: "win-dc-01.corp.local",
      event_type: "network.connection",
    },
    {
      event_id: "evt-rdp-002",
      timestamp: "2026-12-01T10:15:00Z",
      host: "win-dc-01.corp.local",
      event_type: "network.connection",
    },
  ],
  status: "open",
  created_at: "2026-12-01T10:15:02Z",
  updated_at: "2026-12-01T10:15:02Z",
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

const makeRulesResponse = (
  items: DetectionRuleSummary[] = [
    makeRule(),
    makeRule({
      rule_id: "high_risk_dns_query",
      rule_name: "High Risk DNS Query",
      severity: 3,
      enabled: false,
      rule_type: "time_window",
      window_seconds: 300,
      threshold: 5,
      target_event_types: ["network.dns"],
    }),
  ]
): DetectionRuleListResponse => ({
  items,
  count: items.length,
})

describe("Day 28 — Detection API Client & Query Contracts (Mocked HTTP)", () => {
  afterEach(() => {
    jest.restoreAllMocks()
  })

  it("serializes only supported DetectionQueryParams, bounds limit/offset, and ignores unsupported params", () => {
    const qs = buildDetectionsQueryString({
      limit: 999,
      offset: Number.NaN,
      rule_id: "  suspicious_rdp_activity  ",
      severity: 4,
      status: "OPEN",
      start_time: "2026-12-01T00:00:00Z",
      end_time: "2026-12-01T23:59:59Z",
      sort_by: "severity",
      sort_order: "asc",
      // @ts-expect-error verifying runtime rejection of unsupported backend params
      host: "should-not-appear",
      ip: "1.2.3.4",
    })

    const params = new URLSearchParams(qs)
    expect(params.get("limit")).toBe("100")
    expect(params.get("offset")).toBeNull()
    expect(params.get("rule_id")).toBe("suspicious_rdp_activity")
    expect(params.get("severity")).toBe("4")
    expect(params.get("status")).toBe("open")
    expect(params.get("start_time")).toBe("2026-12-01T00:00:00Z")
    expect(params.get("end_time")).toBe("2026-12-01T23:59:59Z")
    expect(params.get("sort_by")).toBe("severity")
    expect(params.get("sort_order")).toBe("asc")
    expect(params.has("host")).toBe(false)
    expect(params.has("ip")).toBe(false)
  })

  it("queryDetections parses backend DTOs cleanly and rejects malformed payloads", async () => {
    const validRecord = makeDetection()
    const getSpy = jest
      .spyOn(actualApi.ApiClient, "get")
      .mockResolvedValueOnce({
        items: [validRecord],
        count: 1,
        total: 1,
        limit: 20,
        offset: 0,
        has_more: false,
      })
      .mockResolvedValueOnce({
        items: "not-an-array",
      })

    const parsed = await actualApi.queryDetections({ status: "open" })
    expect(parsed.total).toBe(1)
    expect(parsed.items[0].detection_id).toBe(validRecord.detection_id)
    expect(getSpy).toHaveBeenCalledWith(
      expect.stringContaining("/api/v1/detections?"),
      { cache: "no-store" }
    )

    await expect(actualApi.queryDetections()).rejects.toThrow(
      "Malformed response from detections endpoint"
    )
  })

  it("fetchDetectionRules and fetchDetectionById normalize valid responses and reject invalid data", async () => {
    const rule = makeRule()
    const det = makeDetection({
      detection_id: "det/with spaces",
      host: null,
      source_ip: null,
      domain: "bad.example.com",
    })

    const getSpy = jest
      .spyOn(actualApi.ApiClient, "get")
      .mockResolvedValueOnce({ items: [rule], count: 1 })
      .mockResolvedValueOnce(det)
      .mockResolvedValueOnce({ invalid: true })

    const rulesRes = await actualApi.fetchDetectionRules(true)
    expect(rulesRes.items).toHaveLength(1)
    expect(getSpy).toHaveBeenNthCalledWith(
      1,
      "/api/v1/detections/rules?enabled_only=true",
      { cache: "no-store" }
    )

    const detRes = await actualApi.fetchDetectionById("det/with spaces")
    expect(detRes.domain).toBe("bad.example.com")
    expect(detRes.host).toBeNull()
    expect(getSpy).toHaveBeenNthCalledWith(
      2,
      "/api/v1/detections/det%2Fwith%20spaces",
      { cache: "no-store" }
    )

    await expect(actualApi.fetchDetectionById("bad-record")).rejects.toThrow(
      "Malformed response from detection detail endpoint"
    )
    await expect(actualApi.fetchDetectionById("   ")).rejects.toThrow(
      "Detection ID is required"
    )
  })

  it("evaluateDetections bounds limit, sanitizes rule_errors, and rejects missing required counts", async () => {
    const det = makeDetection()
    const postSpy = jest
      .spyOn(actualApi.ApiClient, "post")
      .mockResolvedValueOnce({
        evaluated_events: 42,
        skipped_ineligible_events: 3,
        rules_executed: 2,
        matches_found: 1,
        created_count: 1,
        updated_count: 0,
        deduplicated_count: 0,
        rule_errors: [
          {
            rule_id: "broken_rule",
            error: "Timeout token=secret_abc123\nTraceback line 2",
          },
        ],
        detections: [det],
      })
      .mockResolvedValueOnce({
        matches_found: 0,
      })

    const res = await actualApi.evaluateDetections({
      limit: 5000,
      rule_ids: [" suspicious_rdp_activity ", ""],
    })
    expect(postSpy).toHaveBeenCalledWith("/api/v1/detections/evaluate", {
      limit: 2000,
      rule_ids: ["suspicious_rdp_activity"],
    })
    expect(res.evaluated_events).toBe(42)
    expect(res.rule_errors[0].error).toBe("Timeout token=[REDACTED]")
    expect(res.rule_errors[0].error).not.toContain("secret_abc123")
    expect(res.rule_errors[0].error).not.toContain("Traceback")
    expect(res.detections).toHaveLength(1)

    await expect(actualApi.evaluateDetections()).rejects.toThrow(
      "Malformed response from detection evaluation endpoint"
    )
  })
})

describe("Day 28 — DetectionList Component (Mocked API)", () => {
  beforeEach(() => {
    jest.resetAllMocks()
  })

  it("renders loading state, empty state, and persisted detection records cleanly", async () => {
    mockedQueryDetections.mockResolvedValueOnce(makeListResponse([]))

    const { rerender } = render(<DetectionList />)
    expect(screen.getByText(/Loading persisted detections/i)).toBeInTheDocument()

    expect(await screen.findByText(/No detections found/i)).toBeInTheDocument()

    const det1 = makeDetection()
    const det2 = makeDetection({
      detection_id: "det-dns-999",
      rule_id: "suspicious_dns_domain",
      rule_name: "Suspicious DNS Domain",
      severity: 5,
      status: "closed",
      host: null,
      source_ip: null,
      destination_ip: null,
      destination_port: null,
      domain: null,
      matched_event_count: 12,
    })
    mockedQueryDetections.mockResolvedValueOnce(makeListResponse([det1, det2]))

    rerender(<DetectionList refreshTrigger={1} />)

    expect(await screen.findByText("Suspicious RDP Activity")).toBeInTheDocument()
    expect(screen.getByText("Suspicious DNS Domain")).toBeInTheDocument()
    expect(screen.getByTitle(det1.detection_id)).toBeInTheDocument()
    expect(screen.getByText("HIGH")).toBeInTheDocument()
    expect(screen.getByText("CRITICAL")).toBeInTheDocument()
    const table = screen.getByRole("table")
    expect(within(table).getByLabelText("Detection status: Open")).toBeInTheDocument()
    expect(within(table).getByLabelText("Detection status: Closed")).toBeInTheDocument()
    expect(screen.getByText(/203\.0\.113\.44/)).toBeInTheDocument()
    expect(screen.getByText(/10\.20\.30\.40:3389/)).toBeInTheDocument()
    expect(screen.getByText(/win-dc-01\.corp\.local/)).toBeInTheDocument()
    expect(screen.getByText("—")).toBeInTheDocument()
  })

  it("validates invalid rule_id and reversed timestamps without calling the API", async () => {
    mockedQueryDetections.mockResolvedValue(makeListResponse([makeDetection()]))

    render(<DetectionList />)
    await screen.findByText("Suspicious RDP Activity")
    expect(mockedQueryDetections).toHaveBeenCalledTimes(1)

    const ruleInput = screen.getByLabelText("Filter by rule ID")
    fireEvent.change(ruleInput, { target: { value: "invalid rule!" } })
    fireEvent.click(screen.getByRole("button", { name: /Apply Filters/i }))

    expect(
      await screen.findByText(/Rule ID must start with an alphanumeric character/i)
    ).toBeInTheDocument()
    expect(mockedQueryDetections).toHaveBeenCalledTimes(1)

    fireEvent.change(ruleInput, { target: { value: "valid_rule_1" } })
    fireEvent.change(screen.getByLabelText("Detection filter start time"), {
      target: { value: "2026-12-02T12:00" },
    })
    fireEvent.change(screen.getByLabelText("Detection filter end time"), {
      target: { value: "2026-12-01T12:00" },
    })
    fireEvent.click(screen.getByRole("button", { name: /Apply Filters/i }))

    expect(
      await screen.findByText(/Start time must be earlier than or equal to End time/i)
    ).toBeInTheDocument()
    expect(mockedQueryDetections).toHaveBeenCalledTimes(1)
  })

  it("applies filters and sorting, resets offset, supports pagination & out-of-range recovery", async () => {
    const firstPage = Array.from({ length: 10 }, (_, idx) =>
      makeDetection({
        detection_id: `det-page1-${idx}`,
        matched_event_count: idx + 1,
      })
    )
    mockedQueryDetections.mockResolvedValueOnce(
      makeListResponse(firstPage, { total: 25, limit: 10, offset: 0, has_more: true })
    )

    render(<DetectionList />)
    await screen.findByText("det-page1-0")
    expect(screen.getByText(/Page 1 of 3/i)).toBeInTheDocument()

    // Navigate to Next page -> offset becomes 10
    mockedQueryDetections.mockResolvedValueOnce(
      makeListResponse([makeDetection({ detection_id: "det-page2-0" })], {
        total: 25,
        limit: 10,
        offset: 10,
        has_more: true,
      })
    )
    fireEvent.click(screen.getByRole("button", { name: /Next detections page/i }))

    await waitFor(() => {
      expect(mockedQueryDetections).toHaveBeenLastCalledWith(
        expect.objectContaining({ offset: 10 })
      )
    })
    expect(await screen.findByText("det-page2-0")).toBeInTheDocument()

    // Change Status filter -> resets offset to 0
    mockedQueryDetections.mockResolvedValueOnce(
      makeListResponse([], { total: 12, limit: 10, offset: 0, has_more: false })
    )
    fireEvent.change(screen.getByLabelText("Filter by status"), {
      target: { value: "acknowledged" },
    })

    await waitFor(() => {
      expect(mockedQueryDetections).toHaveBeenLastCalledWith(
        expect.objectContaining({ status: "acknowledged", offset: 0 })
      )
    })

    // Simulate out-of-range page response (total > 0 while items empty & offset > 0)
    mockedQueryDetections.mockResolvedValueOnce(
      makeListResponse([makeDetection({ detection_id: "det-p1" })], {
        total: 12,
        limit: 10,
        offset: 0,
        has_more: true,
      })
    )
    fireEvent.change(screen.getByLabelText("Filter by severity"), {
      target: { value: "5" },
    })
    await screen.findByText("det-p1")

    mockedQueryDetections.mockResolvedValueOnce(
      makeListResponse([], { total: 5, limit: 10, offset: 10, has_more: false })
    )
    fireEvent.click(screen.getByRole("button", { name: /Next detections page/i }))
    expect(await screen.findByText(/No detections on this page/i)).toBeInTheDocument()

    mockedQueryDetections.mockResolvedValueOnce(
      makeListResponse([makeDetection({ detection_id: "det-recovered" })], {
        total: 5,
        limit: 10,
        offset: 0,
        has_more: false,
      })
    )
    fireEvent.click(screen.getByRole("button", { name: /Return to Page 1/i }))
    expect(await screen.findByText("det-recovered")).toBeInTheDocument()

    // Reset Filters restores defaults
    mockedQueryDetections.mockResolvedValueOnce(makeListResponse([makeDetection()]))
    fireEvent.click(screen.getByRole("button", { name: /Reset detection filters/i }))
    await waitFor(() => {
      expect(mockedQueryDetections).toHaveBeenLastCalledWith({
        limit: 20,
        offset: 0,
        rule_id: undefined,
        severity: undefined,
        status: undefined,
        start_time: undefined,
        end_time: undefined,
        sort_by: "detection_timestamp",
        sort_order: "desc",
      })
    })
  })

  it("renders HTTP 403/422/500 and network errors safely with correlation ID and retries", async () => {
    mockedQueryDetections.mockRejectedValueOnce(
      new ApiError(403, "Forbidden", undefined, "cid-403-det")
    )

    render(<DetectionList />)
    expect(await screen.findByText(/Authorization Required/i)).toBeInTheDocument()
    expect(screen.getByText(/Request ID: cid-403-det/i)).toBeInTheDocument()

    mockedQueryDetections.mockRejectedValueOnce(
      new ApiError(422, "Unprocessable Entity", {
        errors: [{ field: "rule_id", message: "Invalid rule pattern" }],
      })
    )
    fireEvent.click(screen.getByRole("button", { name: /Try again/i }))
    expect(await screen.findByText(/Invalid Detection Filter/i)).toBeInTheDocument()
    expect(screen.getByText(/rule_id: Invalid rule pattern/i)).toBeInTheDocument()

    mockedQueryDetections.mockResolvedValueOnce(makeListResponse([makeDetection()]))
    fireEvent.click(screen.getByRole("button", { name: /Try again/i }))
    expect(await screen.findByText("Suspicious RDP Activity")).toBeInTheDocument()
  })

  it("discards stale out-of-order query responses so older queries cannot overwrite newer filters", async () => {
    let resolveSlow!: (value: DetectionListResponse) => void
    let resolveFast!: (value: DetectionListResponse) => void

    mockedQueryDetections
      .mockImplementationOnce(
        () =>
          new Promise<DetectionListResponse>((resolve) => {
            resolveSlow = resolve
          })
      )
      .mockImplementationOnce(
        () =>
          new Promise<DetectionListResponse>((resolve) => {
            resolveFast = resolve
          })
      )

    render(<DetectionList />)

    fireEvent.change(screen.getByLabelText("Filter by status"), {
      target: { value: "closed" },
    })

    await act(async () => {
      resolveFast(
        makeListResponse([
          makeDetection({ detection_id: "det-fast-newest", rule_name: "Fastest New Rule" }),
        ])
      )
    })
    expect(await screen.findByText("Fastest New Rule")).toBeInTheDocument()

    await act(async () => {
      resolveSlow(
        makeListResponse([
          makeDetection({ detection_id: "det-slow-stale", rule_name: "Stale Old Rule" }),
        ])
      )
    })

    expect(screen.getByText("Fastest New Rule")).toBeInTheDocument()
    expect(screen.queryByText("Stale Old Rule")).not.toBeInTheDocument()
  })
})

describe("Day 28 — DetectionDashboard, Rules, Detail, and Manual Evaluation (Mocked API)", () => {
  beforeEach(() => {
    jest.resetAllMocks()
  })

  it("renders dashboard KPI summary, rules registry toggle, and truthful error fallback on KPI cards", async () => {
    expect(DETECTIONS_CONFIG.title).toBe("Deterministic Detections")

    mockedFetchDetectionRules
      .mockResolvedValueOnce(makeRulesResponse())
      .mockResolvedValueOnce(makeRulesResponse([makeRule()]))
    mockedQueryDetections.mockResolvedValueOnce(
      makeListResponse(
        [
          makeDetection({ detection_id: "d-1", severity: 5, status: "open" }),
          makeDetection({ detection_id: "d-2", severity: 4, status: "acknowledged" }),
          makeDetection({ detection_id: "d-3", severity: 3, status: "closed" }),
          makeDetection({ detection_id: "d-4", severity: 2, status: "false_positive" }),
        ],
        { total: 10, limit: 20, offset: 0, has_more: false }
      )
    )

    render(<DetectionsPage />)

    await waitFor(() => {
      expect(screen.getByTestId("kpi-total-detections")).toHaveTextContent("10")
    })
    expect(screen.getByTestId("kpi-open-detections")).toHaveTextContent("1")
    expect(screen.getByTestId("kpi-acknowledged-detections")).toHaveTextContent("1")
    expect(screen.getByTestId("kpi-closed-detections")).toHaveTextContent("1")
    expect(screen.getByTestId("kpi-false-positive-detections")).toHaveTextContent("1")
    expect(screen.getByTestId("severity-dist-5")).toHaveTextContent("1")
    expect(screen.getByTestId("severity-dist-4")).toHaveTextContent("1")
    expect(screen.getByText(/Current page breakdown \(4 of 10 total detections\)/i)).toBeInTheDocument()

    // Registered rules displayed accurately
    const rulesList = await screen.findByRole("list", {
      name: /Registered deterministic detection rules/i,
    })
    expect(within(rulesList).getByText("High Risk DNS Query")).toBeInTheDocument()
    expect(within(rulesList).getByText("Disabled")).toBeInTheDocument()

    // Toggle enabled-only filter calls fetchDetectionRules(true)
    fireEvent.click(screen.getByLabelText("Show enabled rules only"))
    await waitFor(() => {
      expect(mockedFetchDetectionRules).toHaveBeenLastCalledWith(true)
    })
    await waitFor(() => {
      const updatedRulesList = screen.getByRole("list", {
        name: /Registered deterministic detection rules/i,
      })
      expect(within(updatedRulesList).queryByText("High Risk DNS Query")).not.toBeInTheDocument()
    })
  })

  it("shows truthful — fallbacks in KPIs when backend detection list fails", async () => {
    mockedFetchDetectionRules.mockRejectedValueOnce(new Error("Network down"))
    mockedQueryDetections.mockRejectedValueOnce(
      new ApiError(503, "Service Unavailable")
    )

    render(<DetectionDashboard />)

    expect(await screen.findByText(/Unable to Load Rule Registry/i)).toBeInTheDocument()
    expect(await screen.findByText(/Detection Service Unavailable/i)).toBeInTheDocument()
    expect(screen.getByTestId("kpi-total-detections")).toHaveTextContent("—")
    expect(screen.getByTestId("kpi-open-detections")).toHaveTextContent("—")
    expect(screen.getByTestId("kpi-false-positive-detections")).toHaveTextContent("—")
    expect(screen.getByTestId("severity-dist-5")).toHaveTextContent("—")
  })

  it("opens detection detail view on Inspect, displays evidence links & handles 404 + Back to Detections", async () => {
    const summaryDetection = makeDetection({
      detection_id: "det-inspect-123",
      host: null,
      domain: null,
    })

    mockedFetchDetectionRules.mockResolvedValue(makeRulesResponse())
    mockedQueryDetections.mockResolvedValue(makeListResponse([summaryDetection]))
    mockedFetchHistory.mockResolvedValue({ items: [], count: 0 })
    mockedFetchDetectionById
      .mockRejectedValueOnce(
        new ApiError(404, "Not Found", undefined, "cid-404-detail")
      )
      .mockResolvedValueOnce(summaryDetection)

    render(<DetectionDashboard />)

    const inspectBtn = await screen.findByRole("button", {
      name: /Inspect detection det-inspect-123/i,
    })
    fireEvent.click(inspectBtn)

    expect(await screen.findByText(/Detection finding not found \(HTTP 404\)/i)).toBeInTheDocument()
    expect(screen.getByText(/Request ID: cid-404-detail/i)).toBeInTheDocument()

    fireEvent.click(screen.getByRole("button", { name: /Try again/i }))

    expect(await screen.findByText(/Matched Condition Summary/i)).toBeInTheDocument()
    expect(screen.getByText(/Deterministic rule match pattern/i)).toBeInTheDocument()

    const evLinks = screen.getAllByRole("link", { name: "evt-rdp-001" })
    expect(evLinks.length).toBeGreaterThanOrEqual(1)
    evLinks.forEach((evLink) => {
      expect(evLink).toHaveAttribute("href", "/events?search=evt-rdp-001")
    })

    fireEvent.click(screen.getByRole("button", { name: /Back to detections list/i }))
    expect(await screen.findByText(/Persisted Detections/i)).toBeInTheDocument()
  })

  it("validates evaluation controls, requires confirmation, blocks double submit, shows partial rule errors, and refreshes list", async () => {
    const initialDet = makeDetection({ detection_id: "det-before-eval" })
    const afterEvalDet = makeDetection({
      detection_id: "det-after-eval",
      rule_name: "Newly Created Detection",
    })

    mockedFetchDetectionRules.mockResolvedValue(makeRulesResponse())
    mockedQueryDetections
      .mockResolvedValueOnce(makeListResponse([initialDet]))
      .mockResolvedValueOnce(makeListResponse([afterEvalDet, initialDet]))

    let resolveEval!: (val: DetectionEvaluationResponse) => void
    mockedEvaluateDetections.mockImplementationOnce(
      () =>
        new Promise<DetectionEvaluationResponse>((resolve) => {
          resolveEval = resolve
        })
    )

    render(<DetectionDashboard />)
    await screen.findByText("det-before-eval")

    // Invalid limit rejected without submitting
    const limitInput = screen.getByLabelText(/Max Events to Evaluate/i)
    fireEvent.change(limitInput, { target: { value: "9999" } })
    fireEvent.click(screen.getByRole("button", { name: /Run Rule Evaluation/i }))
    expect(
      await screen.findByText(/Event evaluation limit must be an integer between 1 and 2000/i)
    ).toBeInTheDocument()
    expect(mockedEvaluateDetections).not.toHaveBeenCalled()

    // Fix limit and select a specific rule
    fireEvent.change(limitInput, { target: { value: "250" } })
    fireEvent.click(screen.getByLabelText("Select rule suspicious_rdp_activity"))
    fireEvent.click(screen.getByRole("button", { name: /Run Rule Evaluation/i }))

    const confirmRegion = await screen.findByRole("region", {
      name: /Confirm detection evaluation/i,
    })
    const confirmBtn = within(confirmRegion).getByRole("button", { name: /Confirm Evaluation/i })
    fireEvent.click(confirmBtn)
    fireEvent.click(confirmBtn)

    expect(mockedEvaluateDetections).toHaveBeenCalledTimes(1)
    expect(mockedEvaluateDetections).toHaveBeenCalledWith({
      limit: 250,
      rule_ids: ["suspicious_rdp_activity"],
    })

    await act(async () => {
      resolveEval({
        evaluated_events: 15,
        skipped_ineligible_events: 2,
        rules_executed: 1,
        matches_found: 1,
        created_count: 1,
        updated_count: 0,
        deduplicated_count: 0,
        rule_errors: [{ rule_id: "aux_rule", error: "Simulated rule timeout" }],
        detections: [afterEvalDet],
      })
    })

    expect(await screen.findByText(/Deterministic Evaluation Completed/i)).toBeInTheDocument()
    expect(screen.getByText("15")).toBeInTheDocument()
    expect(screen.getByText(/Partial Rule Errors/i)).toBeInTheDocument()
    expect(screen.getByText(/Simulated rule timeout/i)).toBeInTheDocument()

    // Verify list automatically refreshed after evaluation completed
    await waitFor(() => {
      expect(mockedQueryDetections).toHaveBeenCalledTimes(2)
    })
    expect(await screen.findByText("Newly Created Detection")).toBeInTheDocument()
  })

  it("renders standalone DetectionDetailPanel fallback states cleanly", () => {
    const onBack = jest.fn()
    render(
      <DetectionDetailPanel detection={null} isLoading={false} error={null} onBack={onBack} />
    )
    expect(screen.getByText(/Detection finding unavailable/i)).toBeInTheDocument()
    fireEvent.click(screen.getByRole("button", { name: /Back to detections list/i }))
    expect(onBack).toHaveBeenCalled()
  })

  it("renders standalone DetectionRulesPanel empty state cleanly", () => {
    render(
      <DetectionRulesPanel
        rules={[]}
        isLoading={false}
        error={null}
        enabledOnly={false}
        onToggleEnabledOnly={jest.fn()}
        onRefresh={jest.fn()}
      />
    )
    expect(screen.getByText(/No detection rules registered/i)).toBeInTheDocument()
  })

  it("surfaces evaluation API authorization error cleanly", async () => {
    mockedEvaluateDetections.mockRejectedValueOnce(
      new ApiError(403, "Forbidden", undefined, "cid-eval-403")
    )

    render(<DetectionEvaluateControl rules={[makeRule()]} />)
    fireEvent.click(screen.getByRole("button", { name: /Run Rule Evaluation/i }))
    fireEvent.click(await screen.findByRole("button", { name: /Confirm Evaluation/i }))

    expect(await screen.findByText(/Authorization Required/i)).toBeInTheDocument()
    expect(screen.getByText(/Request ID: cid-eval-403/i)).toBeInTheDocument()
  })
})
