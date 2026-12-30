import React from "react"
import { render, screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import {
  EXTENDED_FORBIDDEN_ACTION_KEYS,
  PROHIBITED_HIGH_IMPACT_ACTION_KEYS,
  normalizeMultiAgentInvestigationRecord,
  normalizeSpecialistTaskResult,
  validateInvestigationTaskSubmission,
} from "@/lib/agents-api"
import { MultiAgentInvestigationsDashboard } from "@/features/investigations/multi-agent-investigations-dashboard"
import type { MultiAgentInvestigationRecord } from "@/types"

const mockUseAuth = jest.fn()
jest.mock("@/features/auth", () => ({
  useAuth: () => mockUseAuth(),
}))

function baseAlphaAuth() {
  return {
    user: {
      user_id: "usr-alpha-124",
      username: "analyst_alpha",
      email: "analyst_alpha@autosoc.local",
      role: "analyst",
      tenant_id: "tenant-alpha",
    },
    status: "authenticated",
    lastUnauthenticatedReason: null,
    canMutateAlertsAndIncidents: true,
  }
}

describe("Days 124–126 — Phase 5 Staging Compatibility & SEC-120/124 Parity [MOCKED / FIXTURE]", () => {
  beforeEach(() => {
    jest.restoreAllMocks()
    mockUseAuth.mockReturnValue(baseAlphaAuth())
  })

  it("enforces all 22 canonical prohibited-action keys and rejects '..' traversal in evidence_refs (SEC-124-07)", () => {
    const unionKeys = new Set([
      ...PROHIBITED_HIGH_IMPACT_ACTION_KEYS,
      ...EXTENDED_FORBIDDEN_ACTION_KEYS,
    ])
    expect(unionKeys.size).toBe(22)

    const traversal = validateInvestigationTaskSubmission({
      title: "Traversal check",
      summary: "Attempt path traversal evidence ref.",
      target_agents: ["agent.security.triage"],
      evidence_refs: ["event:tenant-alpha/../tenant-beta/evt-1"],
    })
    expect(traversal.ok).toBe(false)

    const cleanRef = validateInvestigationTaskSubmission({
      title: "Valid evidence ref",
      summary: "Inspect factual alert telemetry.",
      target_agents: ["agent.security.triage"],
      evidence_refs: ["event:tenant-alpha/evt-100"],
    })
    expect(cleanRef.ok).toBe(true)
  })

  it("aligns normalizeSpecialistTaskResult with SEC-120-SERIALIZE-01 for insufficient_evidence", () => {
    // insufficient_evidence with non-null error must fail closed
    expect(
      normalizeSpecialistTaskResult({
        request_id: "req-ie-err",
        investigation_id: "inv-ie-err",
        agent_id: "agent.security.ioc",
        task_type: "ioc_investigation",
        status: "insufficient_evidence",
        evidence_sufficiency: "empty",
        advisory_only: true,
        action_authorization_granted: false,
        error: {
          category: "internal_error",
          code: "unexpected_err",
          message: "Should not exist",
          retryable: false,
        },
      })
    ).toBeNull()

    // Non-error insufficient_evidence strips severity, hypotheses, MITRE, and confirmed IOCs
    const normalized = normalizeSpecialistTaskResult({
      request_id: "req-ie-ok",
      investigation_id: "inv-ie-ok",
      agent_id: "agent.security.ioc",
      task_type: "ioc_investigation",
      status: "insufficient_evidence",
      evidence_sufficiency: "empty",
      advisory_only: true,
      action_authorization_granted: false,
      summary: "No corroborated threat intelligence matched.",
      deterministic_severity: 5,
      observed_events: [
        {
          evidence_ref: "event:evt-ie-1",
          event_id: "evt-ie-1",
          sanitized_summary: "Outbound DNS lookup observed.",
        },
      ],
      suspected_behaviors: [
        {
          hypothesis_id: "hyp-strip-1",
          title: "Should be stripped",
          description: "Unsupported hypothesis.",
          supporting_evidence_refs: ["event:evt-ie-1"],
        },
      ],
      mitre_context: [
        {
          technique_id: "T1071",
          technique_name: "Application Layer Protocol",
          source_version: "14.1",
        },
      ],
      ioc_findings: [
        {
          ioc_type: "domain",
          canonical_value: "confirmed.example",
          canonical_ioc_id: "ioc-confirmed",
          intelligence_status: "confirmed",
          verdict: "malicious",
        },
        {
          ioc_type: "domain",
          canonical_value: "unknown.example",
          canonical_ioc_id: "ioc-unknown",
          intelligence_status: "inconclusive",
          verdict: "unknown",
        },
      ],
    })

    expect(normalized).not.toBeNull()
    expect(normalized?.summary).toBe("No corroborated threat intelligence matched.")
    expect(normalized?.deterministic_severity).toBeNull()
    expect(normalized?.observed_events).toHaveLength(1)
    expect(normalized?.suspected_behaviors).toEqual([])
    expect(normalized?.mitre_context).toEqual([])
    expect(normalized?.ioc_findings).toHaveLength(1)
    expect(normalized?.ioc_findings[0]?.canonical_ioc_id).toBe("ioc-unknown")
  })

  it("renders HTTP 200 failed outcome banner honestly (SEC-124-03) and heuristic non-claim disclaimer on injection_detected", async () => {
    const user = userEvent.setup()
    const failedHttp200Record = normalizeMultiAgentInvestigationRecord({
      investigation_id: "inv-200-failed",
      request_id: "req-200-failed",
      correlation_id: "corr-200-fail",
      tenant_id: "tenant-alpha",
      title: "Rejected specialist execution",
      status: "failed",
      advisory_only: true,
      action_authorization_granted: false,
      requested_agents: ["agent.security.triage"],
      specialist_results: [
        {
          request_id: "req-sp-1",
          investigation_id: "inv-200-failed",
          agent_id: "agent.security.triage",
          task_type: "alert_triage",
          status: "rejected",
          evidence_sufficiency: "empty",
          advisory_only: true,
          action_authorization_granted: false,
          correlation_id: "corr-sp-1",
          untrusted_input_flags: {
            scanned_fields_count: 3,
            injection_detected: true,
            attack_categories: ["instruction_override"],
            heuristic_only: true,
            can_guarantee_safety: false,
            treat_as_untrusted_data: true,
          },
          error: {
            category: "unauthorized_evidence_reference",
            code: "unauthorized_evidence_reference",
            message: "Evidence reference rejected.",
            retryable: false,
          },
        },
      ],
      error: {
        category: "unauthorized_evidence_reference",
        code: "unauthorized_evidence_reference",
        message: "Evidence reference rejected.",
        retryable: false,
      },
    }) as MultiAgentInvestigationRecord

    render(
      <MultiAgentInvestigationsDashboard
        agentsFetcher={async () => ({
          supported: true,
          httpStatus: 200,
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
              last_checked_at: "2026-12-30T14:00:00Z",
              diagnostic_message: null,
            },
          ],
          enabled: true,
          diagnostic_code: "ok",
          message: "ok",
          checked_at: "2026-12-30T14:00:00Z",
          correlation_id: "corr-reg-124",
          error: null,
        })}
        listFetcher={async () => ({
          supported: true,
          httpStatus: 200,
          items: [],
          count: 0,
          total: 0,
          limit: 20,
          offset: 0,
          has_more: false,
          error: null,
        })}
        submitter={async () => ({
          supported: true,
          httpStatus: 200,
          ok: true,
          investigation: failedHttp200Record,
          validation_errors: [],
          accepted_async: false,
          correlation_id: "corr-200-fail",
          error: failedHttp200Record.error,
        })}
      />
    )

    await waitFor(() =>
      expect(screen.getByRole("button", { name: /Run Advisory Investigation/i })).toBeEnabled()
    )
    await user.type(screen.getByLabelText(/Investigation Title/i), "Test rejected HTTP 200")
    await user.type(
      screen.getByLabelText(/Investigation Scope Summary/i),
      "Verify honest failed status rendering on HTTP 200."
    )
    await user.click(screen.getByRole("button", { name: /Run Advisory Investigation/i }))

    expect(
      await screen.findByText(/Submission Response: Failed Execution/i)
    ).toBeInTheDocument()
    expect(screen.getByText(/heuristic-only \(cannot guarantee safety\)/i)).toBeInTheDocument()
    expect(screen.getByText(/corr:\s*corr-sp-1/i)).toBeInTheDocument()
    expect(screen.getByText(/Advisory only · no action authorization granted/i)).toBeInTheDocument()
  })
})
