import React from "react"
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { MultiAgentInvestigationsDashboard } from "@/features/investigations"
import { AuthProvider, useAuth } from "@/features/auth"
import { ApiClient, ApiError, clearAuthAccessToken, setAuthAccessToken } from "@/lib/api"
import { normalizeMultiAgentInvestigationRecord } from "@/lib/agents-api"
import type {
  AgentsRegistryFetchResult,
  AuthUser,
  MultiAgentInvestigationDetailResult,
  MultiAgentInvestigationRecord,
  MultiAgentInvestigationSubmitResult,
} from "@/types"

const ALPHA_ANALYST: AuthUser = {
  user_id: "usr-d118-alpha",
  username: "analyst_alpha",
  email: "analyst_alpha@autosoc.local",
  role: "analyst",
  tenant_id: "tenant-alpha",
  is_active: true,
}

const BETA_ANALYST: AuthUser = {
  user_id: "usr-d118-beta",
  username: "analyst_beta",
  email: "analyst_beta@autosoc.local",
  role: "analyst",
  tenant_id: "tenant-beta",
  is_active: true,
}

function makeRegistry(): AgentsRegistryFetchResult {
  return {
    supported: true,
    httpStatus: 200,
    enabled: true,
    diagnostic_code: null,
    message: null,
    checked_at: "2026-12-28T15:00:00Z",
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
        last_checked_at: "2026-12-28T15:00:00Z",
        diagnostic_message: null,
      },
      {
        agent_id: "agent.security.threat_intel",
        display_name: "Threat Intelligence Specialist",
        supported_task_type: "threat_intel_investigation",
        status: "available",
        enabled: true,
        default_timeout_seconds: 10,
        max_timeout_seconds: 30,
        advisory_only: true,
        action_authorization_granted: false,
        last_checked_at: "2026-12-28T15:00:00Z",
        diagnostic_message: null,
      },
    ],
  }
}

function mustNormalize(raw: Record<string, unknown>): MultiAgentInvestigationRecord {
  const res = normalizeMultiAgentInvestigationRecord(raw)
  if (!res) throw new Error("Fixture failed normalization")
  return res
}

describe("Day 118 — Investigation Workflow Resilience, Duplicate Lock, Stale-Response & Failure Hardening [MOCKED / FIXTURE]", () => {
  beforeEach(() => {
    clearAuthAccessToken()
    setAuthAccessToken("tok-d118-alpha", 600)
    jest.restoreAllMocks()
  })

  afterEach(() => {
    clearAuthAccessToken()
    jest.restoreAllMocks()
  })

  it("prevents duplicate submissions on rapid double-submit and supports clean manual retry on 503/504/network failure", async () => {
    const user = userEvent.setup()
    let submitCallCount = 0
    let resolveFirst: ((r: MultiAgentInvestigationSubmitResult) => void) | null = null

    const succeededInv = mustNormalize({
      investigation_id: "inv-retry-ok",
      tenant_id: "tenant-alpha",
      title: "Recovered investigation",
      status: "completed",
      advisory_only: true,
      action_authorization_granted: false,
      summary: "Completed on manual retry.",
      specialist_results: [],
    })

    const submitter = jest.fn(async (): Promise<MultiAgentInvestigationSubmitResult> => {
      submitCallCount += 1
      if (submitCallCount === 1) {
        return new Promise((resolve) => {
          resolveFirst = resolve
        })
      }
      if (submitCallCount === 2) {
        throw new TypeError("Failed to fetch")
      }
      return {
        supported: true,
        httpStatus: 200,
        ok: true,
        investigation: succeededInv,
        validation_errors: [],
        error: null,
      }
    })

    render(
      <AuthProvider initialUser={ALPHA_ANALYST} initialStatus="authenticated" skipInitialCheck>
        <MultiAgentInvestigationsDashboard
          agentsFetcher={async () => makeRegistry()}
          listFetcher={async () => ({
            supported: true,
            httpStatus: 200,
            items: [],
            count: 0,
            total: 0,
            error: null,
          })}
          submitter={submitter}
        />
      </AuthProvider>
    )

    const titleInput = await screen.findByLabelText(/Investigation Title/i)
    const summaryInput = screen.getByLabelText(/Investigation Scope Summary/i)
    const submitBtn = screen.getByRole("button", { name: /Run Advisory Investigation/i })
    await waitFor(() => expect(submitBtn).toBeEnabled())

    await user.type(titleInput, "Duplicate guard check")
    await user.type(summaryInput, "Verify synchronous double submit fires strictly once.")

    // Fire two synchronous form submissions back-to-back before React disables the button
    const form = titleInput.closest("form")!
    fireEvent.submit(form)
    fireEvent.submit(form)
    expect(submitCallCount).toBe(1)

    // First attempt returns retryable HTTP 503 -> manual Retry Submission button appears
    await act(async () => {
      resolveFirst?.({
        supported: true,
        httpStatus: 503,
        ok: false,
        investigation: null,
        validation_errors: [],
        error: {
          category: "dependency_unavailable",
          code: "agent_unavailable",
          message: "Orchestrator dependency temporarily unavailable.",
          retryable: true,
        },
      })
    })
    expect(await screen.findByText("Agent Service Unavailable (HTTP 503)")).toBeInTheDocument()

    // Manual retry #1 hits network failure -> shows Network Error with manual Retry (never empty success)
    await user.click(screen.getByRole("button", { name: /Retry Submission/i }))
    expect(await screen.findByText("Network Error")).toBeInTheDocument()

    // Manual retry #2 succeeds -> renders recovered investigation
    await user.click(screen.getByRole("button", { name: /^Retry$/i }))
    expect(await screen.findAllByText("Recovered investigation")).not.toHaveLength(0)
    expect(submitCallCount).toBe(3)
  })

  it("prevents a stale detail response from overwriting a newly selected investigation", async () => {
    const user = userEvent.setup()

    const invA = mustNormalize({
      investigation_id: "inv-A",
      tenant_id: "tenant-alpha",
      title: "Investigation Alpha One",
      status: "running",
      advisory_only: true,
      action_authorization_granted: false,
      specialist_results: [],
    })
    const invAUpdated = mustNormalize({
      investigation_id: "inv-A",
      tenant_id: "tenant-alpha",
      title: "STALE_ALPHA_ONE_COMPLETED",
      status: "completed",
      advisory_only: true,
      action_authorization_granted: false,
      summary: "STALE_SUMMARY_MUST_NOT_OVERWRITE_B",
      specialist_results: [],
    })
    const invB = mustNormalize({
      investigation_id: "inv-B",
      tenant_id: "tenant-alpha",
      title: "Investigation Alpha Two",
      status: "pending",
      advisory_only: true,
      action_authorization_granted: false,
      specialist_results: [],
    })

    let resolveSlowDetailA: ((r: MultiAgentInvestigationDetailResult) => void) | null = null
    let detailAAborted = false

    const detailFetcher = async (
      id: string,
      signal?: AbortSignal
    ): Promise<MultiAgentInvestigationDetailResult> => {
      if (id === "inv-A") {
        return new Promise((resolve) => {
          signal?.addEventListener("abort", () => {
            detailAAborted = true
          })
          resolveSlowDetailA = resolve
        })
      }
      return { supported: true, httpStatus: 200, investigation: invB, error: null }
    }

    render(
      <AuthProvider initialUser={ALPHA_ANALYST} initialStatus="authenticated" skipInitialCheck>
        <MultiAgentInvestigationsDashboard
          agentsFetcher={async () => makeRegistry()}
          listFetcher={async () => ({
            supported: true,
            httpStatus: 200,
            items: [invA, invB],
            count: 2,
            total: 2,
            error: null,
          })}
          detailFetcher={detailFetcher}
        />
      </AuthProvider>
    )

    expect(await screen.findAllByText("Investigation Alpha One")).not.toHaveLength(0)

    // Start slow refresh on Investigation A
    await user.click(screen.getByRole("button", { name: /Refresh Status/i }))

    // Immediately switch to Investigation B before A finishes
    await user.click(screen.getByRole("button", { name: /Investigation Alpha Two/i }))

    // Late resolution for Investigation A arrives -> must be aborted & ignored
    await act(async () => {
      resolveSlowDetailA?.({
        supported: true,
        httpStatus: 200,
        investigation: invAUpdated,
        error: null,
      })
    })

    expect(detailAAborted).toBe(true)
    const activePanel = screen.getByLabelText("Active investigation details")
    expect(within(activePanel).getByText("Investigation Alpha Two")).toBeInTheDocument()
    expect(within(activePanel).queryByText("STALE_ALPHA_ONE_COMPLETED")).not.toBeInTheDocument()
    expect(
      within(activePanel).queryByText("STALE_SUMMARY_MUST_NOT_OVERWRITE_B")
    ).not.toBeInTheDocument()
  })

  it("displays distinct Pending, Timed Out, Missing-Specialist Partial Failure, Malformed Response (never empty), and clears state on mid-session expiry or tenant switch", async () => {
    const user = userEvent.setup()

    const pendingInv = mustNormalize({
      investigation_id: "inv-pending-118",
      tenant_id: "tenant-alpha",
      title: "Pending Run",
      status: "pending",
      advisory_only: true,
      action_authorization_granted: false,
      specialist_results: [],
    })
    const timeoutInv = mustNormalize({
      investigation_id: "inv-timeout-118",
      tenant_id: "tenant-alpha",
      title: "Timed Out Run",
      status: "timeout",
      advisory_only: true,
      action_authorization_granted: false,
      error: {
        category: "timeout",
        message: "Specialist budget exceeded",
        retryable: true,
      },
      specialist_results: [],
    })
    const missingSpecInv = mustNormalize({
      investigation_id: "inv-missing-spec",
      correlation_id: "corr-d118-miss",
      tenant_id: "tenant-alpha",
      title: "Incomplete Specialist Run",
      status: "completed",
      advisory_only: true,
      action_authorization_granted: false,
      requested_agents: ["agent.security.triage", "agent.security.threat_intel"],
      specialist_results: [
        {
          request_id: "req-m1",
          investigation_id: "inv-missing-spec",
          agent_id: "agent.security.triage",
          task_type: "alert_triage",
          tenant_id: "tenant-alpha",
          status: "completed",
          evidence_sufficiency: "sufficient",
          advisory_only: true,
          action_authorization_granted: false,
          summary: "Triage completed.",
          observed_events: [],
          suspected_behaviors: [],
          ioc_findings: [],
          mitre_context: [],
        },
      ],
    })

    // 1. Verify malformed / unexpected lifecycle status from backend list NEVER shows "No active investigations"
    jest.spyOn(ApiClient, "request").mockImplementation(async (endpoint: string) => {
      if (endpoint.startsWith("/api/v1/agents")) {
        return { agents: [] }
      }
      return {
        items: [
          {
            investigation_id: "inv-corrupt",
            title: "Corrupt",
            status: "bogus_lifecycle_state",
            advisory_only: true,
            action_authorization_granted: false,
          },
        ],
        total: 1,
      }
    })

    const malformedView = render(
      <AuthProvider initialUser={ALPHA_ANALYST} initialStatus="authenticated" skipInitialCheck>
        <MultiAgentInvestigationsDashboard />
      </AuthProvider>
    )
    expect(await screen.findByText("Malformed Backend Response")).toBeInTheDocument()
    expect(screen.queryByText(/No active investigations/i)).not.toBeInTheDocument()
    malformedView.unmount()

    // 2. Verify Pending, Timed Out, Incomplete Missing-Specialist Partial Failure, and Session Expiry wipe
    jest.restoreAllMocks()
    jest.spyOn(ApiClient, "request").mockImplementation(async (endpoint: string) => {
      if (endpoint.startsWith("/api/v1/auth/login")) {
        return {
          access_token: "tok-d118-beta",
          token_type: "bearer",
          expires_in: 600,
          user: BETA_ANALYST,
        }
      }
      return {}
    })

    let listMode: "alpha" | "beta" = "alpha"
    function SessionExpiryHarness() {
      const { login, logout } = useAuth()
      return (
        <>
          <button
            type="button"
            onClick={() => {
              listMode = "beta"
              void login({ username: "analyst_beta", password: "ValidPassword123!" })
            }}
          >
            Switch Tenant Beta
          </button>
          <button type="button" onClick={() => void logout()}>
            Expire Session
          </button>
          <MultiAgentInvestigationsDashboard
            agentsFetcher={async () => makeRegistry()}
            listFetcher={async () => ({
              supported: true,
              httpStatus: 200,
              items: listMode === "alpha" ? [pendingInv, timeoutInv, missingSpecInv] : [],
              count: listMode === "alpha" ? 3 : 0,
              total: listMode === "alpha" ? 3 : 0,
              error: null,
            })}
          />
        </>
      )
    }

    render(
      <AuthProvider initialUser={ALPHA_ANALYST} initialStatus="authenticated" skipInitialCheck>
        <SessionExpiryHarness />
      </AuthProvider>
    )

    // Pending state
    expect(await screen.findByText("Investigation In Progress")).toBeInTheDocument()

    // Timed Out state distinctly shown
    await user.click(screen.getByRole("button", { name: /Timed Out Run/i }))
    expect(screen.getByText("Investigation Timed Out")).toBeInTheDocument()

    // Incomplete specialist run shown as Partially Completed with missing specialist ID + correlation ID
    await user.click(screen.getByRole("button", { name: /Incomplete Specialist Run/i }))
    expect(screen.getByText("Partially Completed Investigation")).toBeInTheDocument()
    expect(screen.getByText(/missing specialists: agent\.security\.threat_intel/i)).toBeInTheDocument()
    expect(screen.getByText(/correlation: corr-d118-miss/i)).toBeInTheDocument()

    // Tenant switch clears Alpha data completely
    await user.click(screen.getByRole("button", { name: /Switch Tenant Beta/i }))
    expect(await screen.findByText("No active investigations")).toBeInTheDocument()
    expect(screen.queryByText("Incomplete Specialist Run")).not.toBeInTheDocument()
    expect(screen.queryByText(/corr-d118-miss/i)).not.toBeInTheDocument()
  })

  it("handles HTTP 401 unauthenticated, 401 session expired, 403 forbidden, 422 invalid, and 504 timeout distinctly without exposing stack traces or tokens", async () => {
    const user = userEvent.setup()
    const detailQueue: Array<() => Promise<MultiAgentInvestigationDetailResult>> = [
      () =>
        Promise.reject(
          new ApiError(504, "Gateway Timeout", {
            detail: "Read timeout hitting http://127.0.0.1:11434/api/chat",
          })
        ),
      () =>
        Promise.reject(
          new ApiError(422, "Unprocessable Entity", {
            detail: "Traceback (most recent call last):\nBearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig12345678",
          })
        ),
      () => Promise.reject(new ApiError(403, "Forbidden", { detail: "RBAC denied" })),
      () => Promise.reject(new ApiError(401, "Unauthorized", { detail: "Authentication required" })),
      () => Promise.reject(new ApiError(401, "Unauthorized", { detail: "Token has expired" })),
    ]

    const inv = mustNormalize({
      investigation_id: "inv-err-matrix",
      tenant_id: "tenant-alpha",
      title: "Error Matrix Investigation",
      status: "running",
      advisory_only: true,
      action_authorization_granted: false,
      specialist_results: [],
    })

    render(
      <AuthProvider initialUser={ALPHA_ANALYST} initialStatus="authenticated" skipInitialCheck>
        <MultiAgentInvestigationsDashboard
          agentsFetcher={async () => makeRegistry()}
          listFetcher={async () => ({
            supported: true,
            httpStatus: 200,
            items: [inv],
            count: 1,
            total: 1,
            error: null,
          })}
          detailFetcher={async () => {
            const next = detailQueue.shift()
            if (!next) throw new Error("Queue exhausted")
            return next()
          }}
        />
      </AuthProvider>
    )

    const refreshBtn = await screen.findByRole("button", { name: /Refresh Status/i })

    // 504 Timeout (retryable, internal URL scrubbed)
    await user.click(refreshBtn)
    expect(await screen.findByText("Agent Execution Timed Out (HTTP 504)")).toBeInTheDocument()
    expect(document.body.textContent).not.toContain("127.0.0.1:11434")
    expect(screen.getByRole("button", { name: /^Retry$/i })).toBeInTheDocument()

    // 422 Validation rejection (non-retryable, Traceback & JWT scrubbed)
    await user.click(refreshBtn)
    expect(
      await screen.findByText("Validation / Security Gate Rejected (HTTP 422)")
    ).toBeInTheDocument()
    expect(document.body.textContent).not.toContain("Traceback")
    expect(document.body.textContent).not.toContain("sig12345678")
    expect(screen.queryByRole("button", { name: /^Retry$/i })).not.toBeInTheDocument()

    // 403 Forbidden (no Retry, no Sign-In link)
    await user.click(refreshBtn)
    expect(await screen.findByText("Access Denied (HTTP 403)")).toBeInTheDocument()
    expect(screen.queryByRole("button", { name: /^Retry$/i })).not.toBeInTheDocument()
    expect(screen.queryByRole("link", { name: /Sign In/i })).not.toBeInTheDocument()

    // 401 Plain Unauthorized (Sign In link, no Retry)
    await user.click(refreshBtn)
    expect(await screen.findByText("Authentication Required (HTTP 401)")).toBeInTheDocument()
    expect(screen.getByRole("link", { name: /^Sign In$/i })).toHaveAttribute(
      "href",
      "/login?next=%2Finvestigations"
    )
    expect(screen.queryByRole("button", { name: /^Retry$/i })).not.toBeInTheDocument()

    // 401 Session Expired (distinct Sign In Again link with reason=session_expired)
    await user.click(refreshBtn)
    expect(await screen.findByText("Authentication Expired (HTTP 401)")).toBeInTheDocument()
    expect(screen.getByRole("link", { name: /Sign In Again/i })).toHaveAttribute(
      "href",
      "/login?next=%2Finvestigations&reason=session_expired"
    )
  })
})
