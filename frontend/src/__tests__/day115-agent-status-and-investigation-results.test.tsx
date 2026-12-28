import React from "react"
import { render, screen, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { AgentsRegistryDashboard } from "@/features/agents"
import { MultiAgentInvestigationsDashboard } from "@/features/investigations"
import { AuthProvider } from "@/features/auth"
import {
  clearAuthAccessToken,
  setAuthAccessToken,
} from "@/lib/api"
import { normalizeMultiAgentInvestigationRecord } from "@/lib/agents-api"
import type {
  AgentsRegistryFetchResult,
  AuthUser,
  MultiAgentInvestigationRecord,
} from "@/types"

const ANALYST_USER: AuthUser = {
  user_id: "usr-d115-analyst",
  username: "analyst_alpha",
  email: "analyst_alpha@autosoc.local",
  role: "analyst",
  tenant_id: "tenant-alpha",
  is_active: true,
}

const READ_ONLY_USER: AuthUser = {
  user_id: "usr-d115-viewer",
  username: "viewer_alpha",
  email: "viewer_alpha@autosoc.local",
  role: "read_only",
  tenant_id: "tenant-alpha",
  is_active: true,
}

function makeRegistrySupported(): AgentsRegistryFetchResult {
  return {
    supported: true,
    httpStatus: 200,
    enabled: true,
    diagnostic_code: null,
    message: null,
    checked_at: "2026-12-28T10:00:00Z",
    error: null,
    agents: [
      {
        agent_id: "agent.security.triage",
        display_name: "Alert Triage Specialist",
        supported_task_type: "alert_triage",
        status: "available",
        enabled: true,
        default_timeout_seconds: 10,
        max_timeout_seconds: 30,
        advisory_only: true,
        action_authorization_granted: false,
        last_checked_at: "2026-12-28T10:00:00Z",
        diagnostic_message: null,
      },
      {
        agent_id: "agent.security.threat_intel",
        display_name: "Threat Intelligence Specialist",
        supported_task_type: "threat_intel_investigation",
        status: "unavailable",
        enabled: true,
        default_timeout_seconds: null,
        max_timeout_seconds: null,
        advisory_only: true,
        action_authorization_granted: false,
        last_checked_at: null,
        diagnostic_message: "Local enrichment provider offline",
      },
    ],
  }
}

function mustNormalize(raw: Record<string, unknown>): MultiAgentInvestigationRecord {
  const res = normalizeMultiAgentInvestigationRecord(raw)
  if (!res) throw new Error("Expected fixture to normalize cleanly")
  return res
}

describe("Day 115 — Registered Agents Status, Investigation Progress & 5-State Results UI [MOCKED / FIXTURE]", () => {
  beforeEach(() => {
    clearAuthAccessToken()
    setAuthAccessToken("tok-d115-alpha", 600)
    jest.restoreAllMocks()
  })

  afterEach(() => {
    clearAuthAccessToken()
    jest.restoreAllMocks()
  })

  it("renders honest pending-backend 404 state on /agents and /investigations with submission disabled and zero fabricated records", async () => {
    const unmountedRegistry = async () => ({
      supported: false,
      httpStatus: 404,
      agents: [],
      enabled: null,
      diagnostic_code: "endpoint_unmounted",
      message: "Unmounted",
      checked_at: null,
      error: null,
    })
    const unmountedList = async () => ({
      supported: false,
      httpStatus: 404,
      items: [],
      count: 0,
      total: null,
      error: null,
    })

    render(
      <AuthProvider initialUser={ANALYST_USER} initialStatus="authenticated" skipInitialCheck>
        <MultiAgentInvestigationsDashboard
          agentsFetcher={unmountedRegistry}
          listFetcher={unmountedList}
        />
      </AuthProvider>
    )

    expect(
      await screen.findByText(/Multi-Agent Registry Endpoint Pending \(HTTP 404\)/i)
    ).toBeInTheDocument()
    expect(
      await screen.findByText(/Task Submission Unavailable — Backend Endpoint Not Mounted/i)
    ).toBeInTheDocument()
    expect(
      screen.getByText(/Investigations API Pending Backend Integration \(HTTP 404\)/i)
    ).toBeInTheDocument()
    expect(
      screen.getByRole("button", { name: /Run Advisory Investigation/i })
    ).toBeDisabled()
  })

  it("displays backend-returned registered agents accurately and restricts task submission for read_only operators", async () => {
    const supportedRegistry = async () => makeRegistrySupported()
    const emptyList = async () => ({
      supported: true,
      httpStatus: 200,
      items: [],
      count: 0,
      total: 0,
      error: null,
    })

    const agentsView = render(
      <AuthProvider initialUser={READ_ONLY_USER} initialStatus="authenticated" skipInitialCheck>
        <AgentsRegistryDashboard />
      </AuthProvider>
    )
    expect(
      screen.getByRole("link", { name: /Open Multi-Agent Investigations/i })
    ).toHaveAttribute("href", "/investigations")
    agentsView.unmount()

    render(
      <AuthProvider initialUser={READ_ONLY_USER} initialStatus="authenticated" skipInitialCheck>
        <MultiAgentInvestigationsDashboard
          agentsFetcher={supportedRegistry}
          listFetcher={emptyList}
        />
      </AuthProvider>
    )

    expect(await screen.findByText("agent.security.triage")).toBeInTheDocument()
    expect(screen.getByText("agent.security.threat_intel")).toBeInTheDocument()
    expect(screen.getByText("Local enrichment provider offline")).toBeInTheDocument()
    expect(screen.getByText("Timeout: 10s default / 30s max")).toBeInTheDocument()
    // Read-only operator sees explicit restriction & disabled submit button
    expect(
      screen.getByText(/Read-Only Role — Task Submission Restricted/i)
    ).toBeInTheDocument()
    expect(
      screen.getByRole("button", { name: /Run Advisory Investigation/i })
    ).toBeDisabled()
  })

  it("distinctly presents No Result, Empty Investigation Result, Unavailable Agent, Failed Execution, and Partially Completed Investigation without Phase 6 or autonomous action controls", async () => {
    const user = userEvent.setup()

    const noResultInv = mustNormalize({
      investigation_id: "inv-no-result",
      tenant_id: "tenant-alpha",
      title: "No Result Case",
      status: "completed",
      advisory_only: true,
      action_authorization_granted: false,
      specialist_results: [],
    })

    const emptyInv = mustNormalize({
      investigation_id: "inv-empty",
      tenant_id: "tenant-alpha",
      title: "Empty Evidence Case",
      status: "completed",
      advisory_only: true,
      action_authorization_granted: false,
      specialist_results: [
        {
          schema_version: "1.0.0",
          request_id: "req-empty",
          investigation_id: "inv-empty",
          agent_id: "agent.security.log_analysis",
          task_type: "log_analysis",
          tenant_id: "tenant-alpha",
          status: "insufficient_evidence",
          evidence_sufficiency: "empty",
          advisory_only: true,
          action_authorization_granted: false,
          summary: "No matching log records in query window.",
          observed_events: [],
          suspected_behaviors: [],
          ioc_findings: [],
          mitre_context: [],
          evidence_refs_used: [],
          duration_ms: 19,
        },
      ],
    })

    const unavailableInv = mustNormalize({
      investigation_id: "inv-unavail",
      tenant_id: "tenant-alpha",
      title: "Unavailable Specialist Case",
      status: "unavailable",
      advisory_only: true,
      action_authorization_granted: false,
      specialist_results: [
        {
          schema_version: "1.0.0",
          request_id: "req-unavail",
          investigation_id: "inv-unavail",
          agent_id: "agent.security.threat_intel",
          task_type: "threat_intel_investigation",
          tenant_id: "tenant-alpha",
          status: "unavailable",
          evidence_sufficiency: "unavailable",
          advisory_only: true,
          action_authorization_granted: false,
          error: {
            category: "dependency_unavailable",
            code: "ti_offline",
            message: "Threat intelligence dependency unavailable",
            retryable: true,
          },
          duration_ms: 8,
        },
      ],
    })

    const failedInv = mustNormalize({
      investigation_id: "inv-failed",
      tenant_id: "tenant-alpha",
      title: "Failed Specialist Case",
      status: "failed",
      advisory_only: true,
      action_authorization_granted: false,
      error: {
        category: "timeout",
        code: "specialist_timeout",
        message: "Hunting specialist exceeded timeout deadline",
        retryable: true,
      },
      specialist_results: [
        {
          schema_version: "1.0.0",
          request_id: "req-fail",
          investigation_id: "inv-failed",
          agent_id: "agent.security.threat_hunting",
          task_type: "threat_hunting",
          tenant_id: "tenant-alpha",
          status: "timeout",
          evidence_sufficiency: "unavailable",
          advisory_only: true,
          action_authorization_granted: false,
          error: {
            category: "timeout",
            code: "specialist_timeout",
            message: "Hunting specialist exceeded timeout deadline",
            retryable: true,
          },
          duration_ms: 45000,
        },
      ],
    })

    const partialInv = mustNormalize({
      investigation_id: "inv-partial",
      tenant_id: "tenant-alpha",
      title: "Partial Multi-Agent Case",
      status: "partial_failure",
      advisory_only: true,
      action_authorization_granted: false,
      specialist_results: [
        {
          schema_version: "1.0.0",
          request_id: "req-p1",
          investigation_id: "inv-partial",
          agent_id: "agent.security.triage",
          task_type: "alert_triage",
          tenant_id: "tenant-alpha",
          status: "completed",
          evidence_sufficiency: "sufficient",
          advisory_only: true,
          action_authorization_granted: false,
          summary: "Confirmed anomalous SSH brute-force events on srv-01.",
          observed_events: [
            {
              finding_kind: "observed_event",
              evidence_ref: "event:evt-900",
              event_id: "evt-900",
              tenant_id: "tenant-alpha",
              host: "srv-01",
              sanitized_summary: "14 failed SSH logins from 198.51.100.25",
            },
          ],
          suspected_behaviors: [
            {
              finding_kind: "suspected_behavior",
              hypothesis_id: "hyp-01",
              title: "Possible credential brute-force",
              description: "Repeated authentication failures within 2 minutes.",
              supporting_evidence_refs: ["event:evt-900"],
              mitre_technique_ids: ["T1110"],
              requires_human_verification: true,
            },
          ],
          ioc_findings: [
            {
              ioc_type: "ip",
              canonical_value: "198.51.100.25",
              canonical_ioc_id: "ioc-ip-1985110025",
              verdict: "unknown",
              intelligence_status: "inconclusive",
              has_source_conflict: true,
              conflict_summary: "Local cache and offline feed disagree on classification.",
              evidence_refs: ["event:evt-900"],
            },
          ],
          mitre_context: [
            {
              technique_id: "T1110",
              technique_name: "Brute Force",
              tactic_ids: ["TA0006"],
              is_subtechnique: false,
              source_version: "enterprise-15.1",
              supporting_evidence_refs: ["event:evt-900"],
            },
          ],
          evidence_refs_used: ["event:evt-900"],
          duration_ms: 112,
        },
        {
          schema_version: "1.0.0",
          request_id: "req-p2",
          investigation_id: "inv-partial",
          agent_id: "agent.security.threat_intel",
          task_type: "threat_intel_investigation",
          tenant_id: "tenant-alpha",
          status: "unavailable",
          evidence_sufficiency: "unavailable",
          advisory_only: true,
          action_authorization_granted: false,
          error: {
            category: "dependency_unavailable",
            code: "ti_offline",
            message: "TI enrichment provider offline",
            retryable: true,
          },
          duration_ms: 11,
        },
      ],
    })

    const runningInv = mustNormalize({
      investigation_id: "inv-running",
      tenant_id: "tenant-alpha",
      title: "Running Investigation Case",
      status: "running",
      advisory_only: true,
      action_authorization_granted: false,
      specialist_results: [],
    })

    render(
      <AuthProvider initialUser={ANALYST_USER} initialStatus="authenticated" skipInitialCheck>
        <MultiAgentInvestigationsDashboard
          agentsFetcher={async () => makeRegistrySupported()}
          listFetcher={async () => ({
            supported: true,
            httpStatus: 200,
            items: [noResultInv, emptyInv, unavailableInv, failedInv, partialInv, runningInv],
            count: 6,
            total: 6,
            error: null,
          })}
          detailFetcher={async () => ({
            supported: true,
            httpStatus: 200,
            investigation: partialInv,
            error: null,
          })}
        />
      </AuthProvider>
    )

    // 1. No Result
    expect(await screen.findByText("No Result Recorded")).toBeInTheDocument()

    // 2. Empty Investigation Result
    await user.click(screen.getByRole("button", { name: /Empty Evidence Case/i }))
    expect(screen.getByText("Empty Investigation Result")).toBeInTheDocument()

    // 3. Unavailable Agent
    await user.click(screen.getByRole("button", { name: /Unavailable Specialist Case/i }))
    expect(screen.getByText("Unavailable Agent")).toBeInTheDocument()

    // 4. Failed Execution
    await user.click(screen.getByRole("button", { name: /Failed Specialist Case/i }))
    expect(screen.getByText("Failed Execution")).toBeInTheDocument()

    // 5. Partially Completed Investigation + validated findings
    await user.click(screen.getByRole("button", { name: /Partial Multi-Agent Case/i }))
    expect(screen.getByText("Partially Completed Investigation")).toBeInTheDocument()
    expect(screen.getByText(/completed: 1\/2/i)).toBeInTheDocument()
    expect(screen.getByText("14 failed SSH logins from 198.51.100.25")).toBeInTheDocument()
    expect(screen.getByText("Possible credential brute-force")).toBeInTheDocument()
    expect(screen.getByText("Human Verification Required")).toBeInTheDocument()
    expect(screen.getByText("Source Conflict")).toBeInTheDocument()
    expect(screen.getByText("Brute Force")).toBeInTheDocument()
    expect(screen.getByText("TI enrichment provider offline")).toBeInTheDocument()

    // 6. Running -> manual Refresh Status transition
    await user.click(screen.getByRole("button", { name: /Running Investigation Case/i }))
    expect(screen.getByText("Investigation In Progress")).toBeInTheDocument()
    await user.click(screen.getByRole("button", { name: /Refresh Status/i }))
    expect(await screen.findByText("Partially Completed Investigation")).toBeInTheDocument()

    // 7. Strict Phase 5 guardrails: zero autonomous action buttons & zero Phase 6 explainability panels
    const activePanel = screen.getByLabelText("Active investigation details")
    expect(
      within(activePanel).queryByRole("button", {
        name: /isolate|block ip|contain|execute playbook|remediate|quarantine/i,
      })
    ).not.toBeInTheDocument()
    expect(screen.queryByText(/SHAP|Reasoning Trace|Evidence Provenance Timeline/i)).not.toBeInTheDocument()
  })
})
