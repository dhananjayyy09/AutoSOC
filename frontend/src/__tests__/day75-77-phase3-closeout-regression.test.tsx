import * as React from "react"
import { render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { AlertDetailPanel } from "@/features/alerts"
import { IncidentDetailPanel } from "@/features/incidents"
import { DetectionDetailPanel } from "@/features/detections/detection-detail-panel"
import { DetectionEvaluateControl } from "@/features/detections/detection-evaluate-control"
import { DetectionList } from "@/features/detections/detection-list"
import { NormalizedEventExplorer } from "@/features/events/normalized-event-explorer"
import { PipelineStatsPanel } from "@/features/system/pipeline-stats-panel"
import { AuthProvider, useAuth } from "@/features/auth"
import { Sidebar } from "@/components/layout/sidebar"
import {
  ApiClient,
  DETECTION_EVALUATE_ENDPOINT,
  clearAuthAccessToken,
  normalizeAlertDetail,
  normalizeIncidentDetail,
  normalizePipelineStatsResponse,
} from "@/lib/api"
import type {
  AlertDetailResponse,
  DetectionResponse,
  DetectionRuleSummary,
  IncidentDetailResponse,
} from "@/types"

jest.mock("next/navigation", () => ({
  usePathname: () => "/alerts",
}))

function makeAlertFixture(overrides: Partial<AlertDetailResponse> = {}): AlertDetailResponse {
  return {
    alert_id: "11111111-1111-4111-8111-111111111175",
    detector_id: "DET-AUTH-001",
    detector_type: "correlation",
    detector_version: "1.0.0",
    rule_name: "Repeated Authentication Failures per Source IP",
    title: "Brute Force Burst",
    description: "5 failed sshd attempts",
    rule_family: "det-auth",
    rule_id: "DET-AUTH-001",
    model_id: null,
    severity: 3,
    confidence: 0.67,
    status: "open",
    host: "demo-auth-host",
    user: "demo_target_user",
    source_ip: "198.51.100.42",
    destination_ip: null,
    destination_port: null,
    source_type: "syslog",
    dedup_hash: "a".repeat(64),
    dedup_bucket: 1,
    dedup_window_seconds: 300,
    detection_count: 1,
    first_seen: "2026-12-14T10:00:00Z",
    last_seen: "2026-12-14T10:01:00Z",
    incident_id: "22222222-2222-4222-8222-222222222275",
    assigned_to: null,
    notes: null,
    latest_detection_result_id: "33333333-3333-4333-8333-333333333375",
    event_ids: ["44444444-4444-4444-8444-444444444475"],
    detection_result_ids: ["33333333-3333-4333-8333-333333333375"],
    evidence: [{ field: "source_ip", value: "198.51.100.42", indicator: "198.51.100.42" }],
    matched_indicators: ["198.51.100.42"],
    mitre_tactics: ["TA0006"],
    mitre_techniques: ["T1110"],
    explanation: "5 failed logins in 300s",
    metadata: {},
    created_at: "2026-12-14T10:00:05Z",
    updated_at: "2026-12-14T10:01:05Z",
    evidence_summary: [{ field: "source_ip", value: "198.51.100.42", indicator: "198.51.100.42" }],
    linked_detection_result_ids: ["33333333-3333-4333-8333-333333333375"],
    linked_events: [],
    lifecycle_history: [],
    status_history_count: 0,
    ...overrides,
  }
}

function makeIncidentFixture(
  overrides: Partial<IncidentDetailResponse> = {}
): IncidentDetailResponse {
  return {
    incident_id: "22222222-2222-4222-8222-222222222275",
    title: "Grouped DET-AUTH Incident",
    description: "Grouped det-auth alerts",
    summary: "2 alerts on demo-auth-host",
    rule_family: "det-auth",
    primary_host: "demo-auth-host",
    affected_hosts: ["demo-auth-host"],
    affected_users: ["demo_target_user"],
    severity: 3,
    status: "new",
    alert_count: 2,
    alert_ids: ["11111111-1111-4111-8111-111111111175"],
    event_ids: ["44444444-4444-4444-8444-444444444475"],
    mitre_tactics: ["TA0006"],
    mitre_techniques: ["T1110"],
    first_seen: "2026-12-14T10:00:00Z",
    last_seen: "2026-12-14T10:01:00Z",
    grouping_window_seconds: 900,
    assigned_to: null,
    notes: null,
    llm_triage_summary: null,
    llm_recommended_actions: [],
    timeline: [
      {
        timestamp: "2026-12-14T10:00:05Z",
        event: "incident_created",
        alert_id: "11111111-1111-4111-8111-111111111175",
        detector_id: "DET-AUTH-001",
        severity: 3,
      },
    ],
    closed_at: null,
    created_at: "2026-12-14T10:00:06Z",
    updated_at: "2026-12-14T10:01:06Z",
    linked_alert_ids: ["11111111-1111-4111-8111-111111111175"],
    alerts: [],
    linked_events: [],
    lifecycle_history: [],
    ...overrides,
  }
}

describe("Days 75-77 Phase 3 Closeout DTO Parity & UI Regression", () => {
  beforeEach(() => {
    clearAuthAccessToken()
    jest.restoreAllMocks()
  })

  it("displays optional backend tenant_id cleanly in Alert, Incident, and Detection detail panels without fabricating when absent", () => {
    const { rerender } = render(
      <AlertDetailPanel
        alert={makeAlertFixture({ tenant_id: "tenant-alpha" })}
        isLoading={false}
        error={null}
        onBack={() => {}}
      />
    )
    expect(screen.getByText("Tenant Scope")).toBeInTheDocument()
    expect(screen.getByText("tenant-alpha")).toBeInTheDocument()

    rerender(
      <AlertDetailPanel
        alert={makeAlertFixture({ tenant_id: undefined })}
        isLoading={false}
        error={null}
        onBack={() => {}}
      />
    )
    expect(screen.queryByText("Tenant Scope")).not.toBeInTheDocument()

    const { rerender: rerenderInc } = render(
      <IncidentDetailPanel
        incident={makeIncidentFixture({ tenant_id: "tenant-beta" })}
        isLoading={false}
        error={null}
        onBack={() => {}}
      />
    )
    expect(screen.getByText("Tenant Scope")).toBeInTheDocument()
    expect(screen.getByText("tenant-beta")).toBeInTheDocument()

    rerenderInc(
      <IncidentDetailPanel
        incident={makeIncidentFixture({ tenant_id: null })}
        isLoading={false}
        error={null}
        onBack={() => {}}
      />
    )
    expect(screen.queryByText("Tenant Scope")).not.toBeInTheDocument()

    const detectionFixture: DetectionResponse = {
      detection_id: "55555555-5555-4555-8555-555555555575",
      rule_id: "DET-AUTH-001",
      rule_name: "Repeated Authentication Failures per Source IP",
      severity: 3,
      detection_timestamp: "2026-12-14T10:01:00Z",
      first_observed_timestamp: "2026-12-14T10:00:00Z",
      last_observed_timestamp: "2026-12-14T10:01:00Z",
      matched_event_count: 5,
      source_ip: "198.51.100.42",
      destination_ip: null,
      destination_port: null,
      host: "demo-auth-host",
      user: "demo_target_user",
      domain: null,
      matched_condition_summary: "auth.failure >= 5 in 300s",
      evidence_event_ids: ["44444444-4444-4444-8444-444444444475"],
      evidence_refs: [],
      status: "matched",
      status_updated_at: null,
      status_updated_by: null,
      status_reason: null,
      tenant_id: "tenant-alpha",
      created_at: "2026-12-14T10:01:01Z",
      updated_at: "2026-12-14T10:01:01Z",
    }

    render(<DetectionDetailPanel detection={detectionFixture} isLoading={false} error={null} onBack={() => {}} />)
    expect(screen.getByText("Tenant Scope")).toBeInTheDocument()
    expect(screen.getByText("tenant-alpha")).toBeInTheDocument()
  })

  it("renders alert_orchestration bridge summary and validated deep-links in DetectionEvaluateControl when present, and omits when null", async () => {
    const user = userEvent.setup()
    const rules: DetectionRuleSummary[] = [
      {
        rule_id: "DET-AUTH-001",
        rule_name: "Repeated Authentication Failures per Source IP",
        description: "Brute force per IP",
        severity: 3,
        enabled: true,
        rule_type: "threshold",
        target_event_types: ["auth.failure"],
        required_fields: ["source_ip"],
        matching_conditions: "count >= 5",
        window_seconds: 300,
        threshold: 5,
      },
    ]

    const postSpy = jest.spyOn(ApiClient, "post").mockImplementation(async (endpoint: string) => {
      if (endpoint === DETECTION_EVALUATE_ENDPOINT) {
        return {
          evaluated_events: 5,
          skipped_ineligible_events: 0,
          rules_executed: 1,
          matches_found: 1,
          created_count: 1,
          updated_count: 0,
          deduplicated_count: 0,
          rule_errors: [],
          detections: [],
          alert_orchestration: {
            enabled: true,
            processed_detections: 1,
            alerts_created: 1,
            alerts_deduplicated: 0,
            alerts_replayed: 0,
            alerts_failed: 0,
            incidents_created: 1,
            incidents_grouped: 0,
            incidents_failed: 0,
            items: [
              {
                rule_id: "DET-AUTH-001",
                alert_id: "11111111-1111-4111-8111-111111111175",
                incident_id: "22222222-2222-4222-8222-222222222275",
              },
              {
                rule_id: "UNSAFE",
                alert_id: "javascript:alert(1)",
                incident_id: "../etc/passwd",
              },
            ],
          },
        }
      }
      throw new Error(`Unexpected POST ${endpoint}`)
    })

    render(<DetectionEvaluateControl rules={rules} />)

    await user.click(screen.getByRole("button", { name: /Run Rule Evaluation/i }))
    await user.click(screen.getByRole("button", { name: /Confirm Evaluation/i }))

    const region = await screen.findByRole("region", {
      name: /Detection alert orchestration summary/i,
    })
    expect(within(region).getByText(/Alert Bridge Orchestration \(Executed\)/i)).toBeInTheDocument()
    expect(within(region).getByText(/Alerts created: 1/i)).toBeInTheDocument()
    expect(within(region).getByText(/Incidents created: 1/i)).toBeInTheDocument()

    const alertLink = within(region).getByRole("link", { name: /Alert \(DET-AUTH-001\)/i })
    expect(alertLink).toHaveAttribute("href", "/alerts?alertId=11111111-1111-4111-8111-111111111175")
    const incidentLink = within(region).getByRole("link", { name: /Incident 22222222/i })
    expect(incidentLink).toHaveAttribute(
      "href",
      "/incidents?incidentId=22222222-2222-4222-8222-222222222275"
    )
    expect(within(region).queryByText(/UNSAFE/i)).not.toBeInTheDocument()

    // Now test null alert_orchestration (bridge disabled): summary block must NOT be fabricated
    postSpy.mockResolvedValueOnce({
      evaluated_events: 5,
      skipped_ineligible_events: 0,
      rules_executed: 1,
      matches_found: 0,
      created_count: 0,
      updated_count: 0,
      deduplicated_count: 0,
      rule_errors: [],
      detections: [],
      alert_orchestration: null,
    })

    await user.click(screen.getByRole("button", { name: /Run Rule Evaluation/i }))
    await user.click(screen.getByRole("button", { name: /Confirm Evaluation/i }))
    await waitFor(() => {
      expect(
        screen.queryByRole("region", { name: /Detection alert orchestration summary/i })
      ).not.toBeInTheDocument()
    })
  })

  it("displays server-derived tenant badge inside PipelineStatsPanel and sets aria-current=page in Sidebar", async () => {
    jest.spyOn(ApiClient, "get").mockImplementation(async (endpoint: string) => {
      if (endpoint.startsWith("/api/v1/auth/me")) {
        return {
          user_id: "usr-alpha-75",
          username: "analyst_alpha",
          role: "analyst",
          tenant_id: "tenant-alpha",
          is_active: true,
        }
      }
      if (endpoint.startsWith("/api/v1/stats/pipeline")) {
        return {
          raw_events_total: 6,
          normalized_events_total: 6,
          failed_normalizations_total: 0,
          detection_results_total: 2,
          alerts_total: 2,
          open_alerts_total: 2,
          incidents_total: 1,
          open_incidents_total: 1,
          dedup_window_seconds: 300,
          sigma_enabled: false,
          tenant_id: "tenant-alpha",
          generated_at: "2026-12-14T10:02:00Z",
        }
      }
      throw new Error(`Unexpected GET ${endpoint}`)
    })

    render(
      <AuthProvider>
        <Sidebar />
        <PipelineStatsPanel enableLiveAlerts={false} />
      </AuthProvider>
    )

    const overviewCard = await screen.findByLabelText(/Pipeline telemetry statistics/i)
    await waitFor(() => {
      expect(within(overviewCard).getByText("tenant: tenant-alpha")).toBeInTheDocument()
    })

    const alertsNavLink = screen.getByRole("link", { name: /^Alerts$/i })
    expect(alertsNavLink).toHaveAttribute("aria-current", "page")
    const incidentsNavLink = screen.getByRole("link", { name: /^Incidents$/i })
    expect(incidentsNavLink).not.toHaveAttribute("aria-current")

    // Verify normalizer round-trip preserves tenant_id, status_updated_at/by, and rejects malformed stats
    const alertNorm = normalizeAlertDetail({
      ...makeAlertFixture(),
      tenant_id: "tenant-alpha",
      status_updated_at: "2026-12-14T10:02:00Z",
      status_updated_by: "analyst_alpha",
    })
    expect(alertNorm?.tenant_id).toBe("tenant-alpha")
    expect(alertNorm?.status_updated_at).toBe("2026-12-14T10:02:00Z")
    expect(alertNorm?.status_updated_by).toBe("analyst_alpha")

    const incNorm = normalizeIncidentDetail({
      ...makeIncidentFixture(),
      tenant_id: "tenant-beta",
    })
    expect(incNorm?.tenant_id).toBe("tenant-beta")

    const statsNorm = normalizePipelineStatsResponse({
      raw_events_total: 1,
      tenant_id: "tenant-alpha",
    })
    expect(statsNorm?.tenant_id).toBe("tenant-alpha")
    expect(statsNorm?.metrics?.tenant_id).toBeUndefined()
  })

  it("clears DetectionList and NormalizedEventExplorer cached state immediately on logout or identity switch (Workstream F)", async () => {
    const user = userEvent.setup()
    let activeTenant: "tenant-alpha" | "tenant-beta" = "tenant-alpha"

    jest.spyOn(ApiClient, "get").mockImplementation(async (endpoint: string) => {
      if (endpoint.startsWith("/api/v1/auth/me")) {
        return {
          user_id: activeTenant === "tenant-alpha" ? "usr-alpha" : "usr-beta",
          username: activeTenant === "tenant-alpha" ? "analyst_alpha" : "analyst_beta",
          role: "analyst",
          tenant_id: activeTenant,
          is_active: true,
        }
      }
      if (endpoint.startsWith("/api/v1/detections")) {
        return {
          items: [
            {
              detection_id:
                activeTenant === "tenant-alpha"
                  ? "55555555-5555-4555-8555-555555555501"
                  : "66666666-6666-4666-8666-666666666602",
              rule_id: "DET-AUTH-001",
              rule_name:
                activeTenant === "tenant-alpha"
                  ? "ALPHA_SENSITIVE_RULE"
                  : "BETA_TENANT_RULE",
              rule_version: "1.0.0",
              severity: 3,
              status: "open",
              detection_timestamp: "2026-12-14T10:01:00Z",
              description: "Test finding",
              evidence_event_ids: [],
              matched_event_count: 5,
              host: activeTenant === "tenant-alpha" ? "alpha-host" : "beta-host",
              user_name: "svc_acc",
              source_ip: "198.51.100.42",
              destination_ip: null,
              domain: null,
              mitre_tactics: ["TA0006"],
              mitre_techniques: ["T1110"],
              dedup_key: `key-${activeTenant}`,
              first_seen: "2026-12-14T10:00:00Z",
              last_seen: "2026-12-14T10:01:00Z",
              created_at: "2026-12-14T10:01:01Z",
              updated_at: "2026-12-14T10:01:01Z",
              tenant_id: activeTenant,
            },
          ],
          total: 1,
          limit: 25,
          offset: 0,
        }
      }
      if (endpoint.startsWith("/api/v1/events")) {
        return {
          items: [
            {
              event_id:
                activeTenant === "tenant-alpha"
                  ? "77777777-7777-4777-8777-777777777701"
                  : "88888888-8888-4888-8888-888888888802",
              ingestion_id: `ing-${activeTenant}`,
              raw_hash: `sha256:${"a".repeat(64)}`,
              source_type: "auth",
              sensor_id: `sensor-${activeTenant}`,
              event_category: "authentication",
              event_type: "auth.failed",
              normalization_status: "normalized",
              host: activeTenant === "tenant-alpha" ? "alpha-evt-host" : "beta-evt-host",
              user: "svc_acc",
              source_ip: "198.51.100.42",
              timestamp: "2026-12-14T10:00:00Z",
              created_at: "2026-12-14T10:00:02Z",
              metadata: { tenant_id: activeTenant },
            },
          ],
          count: 1,
          total: 1,
          limit: 25,
          offset: 0,
          has_more: false,
        }
      }
      throw new Error(`Unexpected GET ${endpoint}`)
    })
    jest.spyOn(ApiClient, "post").mockResolvedValue({ logged_out: true })

    function IdentityHarness() {
      const { refreshSession, logout } = useAuth()
      return (
        <div>
          <button type="button" onClick={() => void refreshSession()}>
            Switch Session
          </button>
          <button type="button" onClick={() => void logout()}>
            Trigger Logout
          </button>
          <DetectionList />
          <NormalizedEventExplorer />
        </div>
      )
    }

    render(
      <AuthProvider>
        <IdentityHarness />
      </AuthProvider>
    )

    expect(await screen.findByText(/ALPHA_SENSITIVE_RULE/)).toBeInTheDocument()
    expect(await screen.findByText(/alpha-evt-host/)).toBeInTheDocument()

    // Identity switch in-place: alpha rows disappear, beta rows load cleanly
    activeTenant = "tenant-beta"
    await user.click(screen.getByRole("button", { name: /Switch Session/i }))

    expect(await screen.findByText(/BETA_TENANT_RULE/)).toBeInTheDocument()
    expect(await screen.findByText(/beta-evt-host/)).toBeInTheDocument()
    expect(screen.queryByText(/ALPHA_SENSITIVE_RULE/)).not.toBeInTheDocument()
    expect(screen.queryByText(/alpha-evt-host/)).not.toBeInTheDocument()

    // Logout: beta rows are cleared immediately in-memory
    await user.click(screen.getByRole("button", { name: /Trigger Logout/i }))
    await waitFor(() => {
      expect(screen.queryByText(/BETA_TENANT_RULE/)).not.toBeInTheDocument()
      expect(screen.queryByText(/beta-evt-host/)).not.toBeInTheDocument()
    })
  })
})
