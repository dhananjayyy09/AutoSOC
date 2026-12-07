import React from "react"
import { fireEvent, render, screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import {
  ApiClient,
  MAX_DETECTIONS_RULE_IDS,
  evaluateDetections,
  fetchDetectionRules,
  mapNormalizedEventResponse,
  queryDetections,
} from "@/lib/api"
import { DetectionEvaluateControl } from "@/features/detections/detection-evaluate-control"
import { NormalizedEventExplorer } from "@/features/events/normalized-event-explorer"
import AlertsPage from "@/app/(dashboard)/alerts/page"
import DashboardPage from "@/app/(dashboard)/dashboard/page"
import type { DetectionRuleSummary, NormalizedEventResponse } from "@/types"

// ---------------------------------------------------------------------------
// Day 36 Week 6 Compatibility & Readiness Verification (Frontend-only / Mocked)
// Verifies confirmed Day 36 compatibility boundaries without inventing
// unapproved Week 6 detection endpoints or placeholder security results.
// ---------------------------------------------------------------------------

jest.mock("@/features/system", () => ({
  HealthCheck: () => <div data-testid="mock-health-check">Backend Status</div>,
}))

function makeRule(idx: number): DetectionRuleSummary {
  const id = `SIGMA-TEST-${String(idx).padStart(3, "0")}`
  return {
    rule_id: id,
    rule_name: `Sigma Readiness Rule ${idx}`,
    description: "Contract compatibility check",
    severity: 3,
    enabled: true,
    rule_type: "rule_sigma",
    target_event_types: ["process.create"],
    required_fields: ["process", "command_line"],
    matching_conditions: "process == powershell.exe",
    window_seconds: null,
    threshold: 1,
  }
}

describe("Day 36 Week 6 Compatibility & Detection UI Readiness", () => {
  afterEach(() => {
    jest.restoreAllMocks()
  })

  it("enforces backend MAX_DETECTIONS_RULE_IDS (32) in evaluateDetections client and UI", async () => {
    expect(MAX_DETECTIONS_RULE_IDS).toBe(32)
    const tooManyIds = Array.from({ length: 33 }, (_, i) => `RULE-${i + 1}`)

    await expect(evaluateDetections({ rule_ids: tooManyIds })).rejects.toThrow(
      /At most 32 rule IDs/i
    )

    const rules33 = Array.from({ length: 33 }, (_, i) => makeRule(i + 1))
    const postSpy = jest.spyOn(ApiClient, "post")
    render(<DetectionEvaluateControl rules={rules33} />)

    for (const rule of rules33) {
      fireEvent.click(screen.getByRole("checkbox", { name: `Select rule ${rule.rule_id}` }))
    }

    fireEvent.click(screen.getByRole("button", { name: /run rule evaluation/i }))
    expect(screen.getByRole("alert")).toHaveTextContent(/at most 32 target rules/i)
    expect(postSpy).not.toHaveBeenCalled()
  })

  it("remains forward-tolerant for Week 6 rule types, additive detection fields, and EventMetadata MITRE/alert keys", async () => {
    const getSpy = jest.spyOn(ApiClient, "get")
    getSpy
      .mockResolvedValueOnce({
        items: [makeRule(1)],
        count: 1,
      })
      .mockResolvedValueOnce({
        items: [
          {
            detection_id: "11111111-1111-4111-8111-111111111111",
            rule_id: "SIGMA-TEST-001",
            rule_name: "Sigma Readiness Rule 1",
            severity: 4,
            detection_timestamp: "2026-12-04T10:00:00Z",
            first_observed_timestamp: "2026-12-04T10:00:00Z",
            last_observed_timestamp: "2026-12-04T10:00:00Z",
            matched_event_count: 1,
            matched_condition_summary: "Encoded PowerShell",
            evidence_event_ids: ["22222222-2222-4222-8222-222222222222"],
            evidence_refs: [
              {
                event_id: "22222222-2222-4222-8222-222222222222",
                timestamp: "2026-12-04T10:00:00Z",
                host: "wkst-01.corp.local",
                event_type: "process.create",
              },
            ],
            status: "open",
            created_at: "2026-12-04T10:00:01Z",
            updated_at: "2026-12-04T10:00:01Z",
            // Additive planned Week 6 backend fields should not break Day 28–30 parsers
            detector_type: "rule_sigma",
            confidence: 1.0,
            mitre_techniques: ["T1059.001"],
          },
        ],
        count: 1,
        total: 1,
        limit: 20,
        offset: 0,
        has_more: false,
      })

    const rulesRes = await fetchDetectionRules()
    expect(rulesRes.items[0].rule_type).toBe("rule_sigma")

    const detRes = await queryDetections()
    expect(detRes.items).toHaveLength(1)
    expect(detRes.items[0].detection_id).toBe("11111111-1111-4111-8111-111111111111")

    const mappedEvt = mapNormalizedEventResponse({
      event_id: "22222222-2222-4222-8222-222222222222",
      ingestion_id: "33333333-3333-4333-8333-333333333333",
      raw_envelope_id: 42,
      timestamp: "2026-12-04T10:00:00Z",
      source_type: "sysmon",
      sensor_id: "sysmon-01",
      event_category: "process",
      event_type: "process.create",
      host: "wkst-01.corp.local",
      severity: 3,
      metadata: {
        ingest_time: "2026-12-04T10:00:01Z",
        pipeline_version: "0.2.1",
        raw_hash: "sha256:abc",
        correlation_id: "corr-day36-01",
        mitre_techniques: ["T1059.001"],
        alert_id: null,
      },
      normalization_status: "normalized",
      normalization_errors: [],
      normalization_warnings: [],
      created_at: "2026-12-04T10:00:02Z",
    } as NormalizedEventResponse)

    expect(mappedEvt.metadata.correlation_id).toBe("corr-day36-01")
    expect(mappedEvt.metadata.mitre_techniques).toEqual(["T1059.001"])
    expect(mappedEvt.metadata.alert_id).toBeNull()
  })

  it("honors initialSearch evidence deep-link query and clears cleanly via Clear Filters", async () => {
    const user = userEvent.setup()
    const getSpy = jest.spyOn(ApiClient, "get").mockResolvedValue({
      items: [],
      count: 0,
      total: 0,
      limit: 20,
      offset: 0,
      has_more: false,
    })

    render(
      <NormalizedEventExplorer initialSearch="22222222-2222-4222-8222-222222222222" />
    )

    await waitFor(() => {
      expect(getSpy).toHaveBeenCalledWith(
        expect.stringContaining("search=22222222-2222-4222-8222-222222222222"),
        expect.anything()
      )
    })

    const searchBox = screen.getByRole("searchbox", { name: /search normalized events/i })
    expect(searchBox).toHaveValue("22222222-2222-4222-8222-222222222222")

    await user.click(screen.getByRole("button", { name: /^clear filters$/i }))
    await waitFor(() => {
      const lastUrl = String(getSpy.mock.calls[getSpy.mock.calls.length - 1]?.[0] ?? "")
      expect(lastUrl).not.toContain("search=22222222")
    })
    expect(searchBox).toHaveValue("")
  })

  it("renders truthful empty states on AlertsPage and DashboardPage without fabricated alerts or detections", async () => {
    jest.spyOn(ApiClient, "get").mockImplementation(async (path: string) => {
      if (path.startsWith("/api/v1/stats/pipeline")) {
        return {
          raw_events_total: 0,
          normalized_events_total: 0,
          detection_results_total: 0,
          alerts_total: 0,
          open_alerts_total: 0,
          incidents_total: 0,
          open_incidents_total: 0,
          alerts_by_status: {},
          alerts_by_severity: {},
          incidents_by_status: {},
        }
      }
      return {
        items: [],
        count: 0,
        total: 0,
        limit: 20,
        offset: 0,
        has_more: false,
      }
    })
    const { unmount } = render(<AlertsPage />)
    expect(screen.getByText("Alerts")).toBeInTheDocument()
    expect(await screen.findByText("No data available yet")).toBeInTheDocument()
    expect(screen.queryByRole("table")).not.toBeInTheDocument()
    unmount()

    const dashboardRender = render(<DashboardPage />)
    expect(screen.getByText("Dashboard")).toBeInTheDocument()
    expect(screen.getByTestId("mock-health-check")).toBeInTheDocument()
    expect(await screen.findByText("No security events yet")).toBeInTheDocument()
    expect(await screen.findByText("live")).toBeInTheDocument()
    await waitFor(() => {
      expect(screen.getByRole("button", { name: /refresh pipeline statistics/i })).not.toBeDisabled()
    })
    dashboardRender.unmount()
  })
})
