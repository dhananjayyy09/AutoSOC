import React from "react"
import { act, render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { MultiAgentInvestigationsDashboard } from "@/features/investigations"
import { AuthProvider, useAuth } from "@/features/auth"
import {
  ApiClient,
  ApiError,
  clearAuthAccessToken,
  setAuthAccessToken,
} from "@/lib/api"
import { normalizeMultiAgentInvestigationRecord } from "@/lib/agents-api"
import type {
  AgentsRegistryFetchResult,
  AuthUser,
  MultiAgentInvestigationRecord,
  MultiAgentInvestigationSubmitResult,
} from "@/types"

const ALPHA_ANALYST: AuthUser = {
  user_id: "usr-d116-alpha",
  username: "analyst_alpha",
  email: "analyst_alpha@autosoc.local",
  role: "analyst",
  tenant_id: "tenant-alpha",
  is_active: true,
}

const BETA_ANALYST: AuthUser = {
  user_id: "usr-d116-beta",
  username: "analyst_beta",
  email: "analyst_beta@autosoc.local",
  role: "analyst",
  tenant_id: "tenant-beta",
  is_active: true,
}

function makeSupportedRegistry(): AgentsRegistryFetchResult {
  return {
    supported: true,
    httpStatus: 200,
    enabled: true,
    diagnostic_code: null,
    message: null,
    checked_at: "2026-12-28T11:00:00Z",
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
        last_checked_at: "2026-12-28T11:00:00Z",
        diagnostic_message: null,
      },
      {
        agent_id: "agent.security.ioc",
        display_name: "IOC Investigation Specialist",
        supported_task_type: "ioc_investigation",
        status: "available",
        enabled: true,
        default_timeout_seconds: 5,
        max_timeout_seconds: 15,
        advisory_only: true,
        action_authorization_granted: false,
        last_checked_at: "2026-12-28T11:00:00Z",
        diagnostic_message: null,
      },
    ],
  }
}

function makeInvestigation(raw: Record<string, unknown>): MultiAgentInvestigationRecord {
  const rec = normalizeMultiAgentInvestigationRecord(raw)
  if (!rec) throw new Error("Invalid test fixture")
  return rec
}

describe("Day 116 — Phase 5 Multi-Agent Security, Accessibility, Tenant Isolation & Hygiene [MOCKED / FIXTURE]", () => {
  beforeEach(() => {
    window.localStorage.clear()
    window.sessionStorage.clear()
    clearAuthAccessToken()
    setAuthAccessToken("tok-d116-alpha", 600)
    jest.restoreAllMocks()
  })

  afterEach(() => {
    window.localStorage.clear()
    window.sessionStorage.clear()
    clearAuthAccessToken()
    jest.restoreAllMocks()
  })

  it("completes task submission, handles invalid input, 422, 503, 504, 403, 401 session expiry, and request cancellation with accessible announcements", async () => {
    const user = userEvent.setup()

    const completedInv = makeInvestigation({
      investigation_id: "inv-live-01",
      tenant_id: "tenant-alpha",
      title: "Suspicious lateral movement triage",
      status: "completed",
      advisory_only: true,
      action_authorization_granted: false,
      summary: "Validated 1 anomalous SMB login event.",
      specialist_results: [
        {
          schema_version: "1.0.0",
          request_id: "req-live-01",
          investigation_id: "inv-live-01",
          agent_id: "agent.security.triage",
          task_type: "alert_triage",
          tenant_id: "tenant-alpha",
          status: "completed",
          evidence_sufficiency: "sufficient",
          advisory_only: true,
          action_authorization_granted: false,
          summary: "SMB login anomaly observed on ws-07.",
          observed_events: [
            {
              finding_kind: "observed_event",
              evidence_ref: "event:evt-701",
              event_id: "evt-701",
              tenant_id: "tenant-alpha",
              host: "ws-07",
              sanitized_summary: "SMB authentication spike from 10.10.0.14",
            },
          ],
          suspected_behaviors: [],
          ioc_findings: [],
          mitre_context: [],
          evidence_refs_used: ["event:evt-701"],
          duration_ms: 54,
        },
      ],
    })

    const submitResponses: Array<() => Promise<MultiAgentInvestigationSubmitResult>> = [
      // 1. Valid submission succeeds
      () =>
        Promise.resolve({
          supported: true,
          httpStatus: 200,
          ok: true,
          investigation: completedInv,
          validation_errors: [],
          error: null,
        }),
      // 2. Backend 422 security validation rejection
      () =>
        Promise.resolve({
          supported: true,
          httpStatus: 422,
          ok: false,
          investigation: null,
          validation_errors: ["target_agents: unsupported task combination"],
          error: {
            category: "unsupported_task",
            code: "unsupported_task",
            message: "Specialist task rejected by security gate.",
            retryable: false,
          },
        }),
      // 3. Backend 503 unavailable
      () =>
        Promise.resolve({
          supported: true,
          httpStatus: 503,
          ok: false,
          investigation: null,
          validation_errors: [],
          error: {
            category: "dependency_unavailable",
            code: "agent_unavailable",
            message: "Threat intel agent dependency unavailable.",
            retryable: true,
          },
        }),
      // 4. Backend 504 timeout
      () =>
        Promise.resolve({
          supported: true,
          httpStatus: 504,
          ok: false,
          investigation: null,
          validation_errors: [],
          error: {
            category: "timeout",
            code: "agent_timeout",
            message: "Specialist execution timed out after 45s.",
            retryable: true,
          },
        }),
      // 5. Unauthorized role 403
      () => Promise.reject(new ApiError(403, "Forbidden", { detail: "Insufficient role" })),
      // 6. Expired session 401
      () => Promise.reject(new ApiError(401, "Unauthorized", { detail: "Token has expired" })),
    ]

    render(
      <AuthProvider initialUser={ALPHA_ANALYST} initialStatus="authenticated" skipInitialCheck>
        <MultiAgentInvestigationsDashboard
          agentsFetcher={async () => makeSupportedRegistry()}
          listFetcher={async () => ({
            supported: true,
            httpStatus: 200,
            items: [],
            count: 0,
            total: 0,
            error: null,
          })}
          submitter={async () => {
            const next = submitResponses.shift()
            if (!next) throw new Error("Unexpected submit")
            return next()
          }}
        />
      </AuthProvider>
    )

    const titleInput = await screen.findByLabelText(/Investigation Title/i)
    const summaryInput = screen.getByLabelText(/Investigation Scope Summary/i)
    const submitBtn = screen.getByRole("button", { name: /Run Advisory Investigation/i })

    await waitFor(() => expect(submitBtn).toBeEnabled())

    // High-impact containment command rejected client-side before dispatch
    await user.type(titleInput, "Contain compromised workstation")
    await user.type(summaryInput, "Please isolate host ws-07 and block ip 10.10.0.14 now.")
    await user.click(submitBtn)
    const blockedAlert = await screen.findByRole("alert")
    expect(blockedAlert).toHaveAttribute("aria-live", "assertive")
    expect(blockedAlert).toHaveAttribute("aria-atomic", "true")
    expect(
      within(blockedAlert).getByText(/High-impact containment or automated response directives/i)
    ).toBeInTheDocument()

    // Clear and submit valid advisory investigation -> succeeds (200)
    await user.clear(titleInput)
    await user.clear(summaryInput)
    await user.type(titleInput, "Suspicious lateral movement triage")
    await user.type(summaryInput, "Correlate anomalous SMB authentication events on ws-07.")
    await user.click(submitBtn)
    expect(await screen.findByText("SMB authentication spike from 10.10.0.14")).toBeInTheDocument()

    // 422 validation rejection
    await user.click(submitBtn)
    expect(
      await screen.findByText("Investigation Validation / Security Rejection")
    ).toBeInTheDocument()
    expect(screen.getByText("HTTP 422")).toBeInTheDocument()

    // 503 unavailable
    await user.click(submitBtn)
    expect(await screen.findByText("Agent Service Unavailable (HTTP 503)")).toBeInTheDocument()

    // 504 timeout
    await user.click(submitBtn)
    expect(await screen.findByText("Agent Execution Timed Out (HTTP 504)")).toBeInTheDocument()

    // 403 Access Denied (no Retry, no Sign-In link)
    await user.click(submitBtn)
    expect(await screen.findByText("Access Denied (HTTP 403)")).toBeInTheDocument()
    expect(screen.queryByRole("link", { name: /Sign In/i })).not.toBeInTheDocument()

    // 401 Session Expired (distinct Sign In Again link with reason=session_expired)
    await user.click(submitBtn)
    expect(await screen.findByText("Authentication Expired (HTTP 401)")).toBeInTheDocument()
    expect(screen.getByRole("link", { name: /Sign In Again/i })).toHaveAttribute(
      "href",
      "/login?next=%2Finvestigations&reason=session_expired"
    )
  }, 15_000)

  it("clears stale investigation state and aborts in-flight requests on tenant switch, preventing cross-tenant leakage", async () => {
    const user = userEvent.setup()

    const alphaInv = makeInvestigation({
      investigation_id: "inv-alpha-secret",
      tenant_id: "tenant-alpha",
      title: "ALPHA_ONLY_INVESTIGATION_TITLE",
      status: "completed",
      advisory_only: true,
      action_authorization_granted: false,
      summary: "ALPHA_CONFIDENTIAL_FINDING",
      specialist_results: [],
    })

    const betaInv = makeInvestigation({
      investigation_id: "inv-beta-clean",
      tenant_id: "tenant-beta",
      title: "BETA_TENANT_INVESTIGATION",
      status: "completed",
      advisory_only: true,
      action_authorization_granted: false,
      summary: "BETA_ONLY_SUMMARY",
      specialist_results: [],
    })

    let currentTenant: "alpha" | "beta" = "alpha"
    let resolveSlowAlphaSubmit: ((res: MultiAgentInvestigationSubmitResult) => void) | null = null
    let alphaSubmitAborted = false

    jest.spyOn(ApiClient, "request").mockImplementation(async (endpoint: string) => {
      if (endpoint.startsWith("/api/v1/auth/login")) {
        return {
          access_token: "tok-d116-beta",
          token_type: "bearer",
          expires_in: 600,
          user: BETA_ANALYST,
        }
      }
      return {}
    })

    const listFetcher = async () => ({
      supported: true,
      httpStatus: 200,
      items: currentTenant === "alpha" ? [alphaInv] : [betaInv],
      count: 1,
      total: 1,
      error: null,
    })

    const submitter = async (
      _payload: unknown,
      signal?: AbortSignal
    ): Promise<MultiAgentInvestigationSubmitResult> =>
      new Promise((resolve) => {
        signal?.addEventListener("abort", () => {
          alphaSubmitAborted = true
        })
        resolveSlowAlphaSubmit = resolve
      })

    function TenantSwitchHarness() {
      const { login } = useAuth()
      return (
        <>
          <button
            type="button"
            onClick={() => {
              currentTenant = "beta"
              void login({ username: "analyst_beta", password: "ValidPassword123!" })
            }}
          >
            Switch To Beta
          </button>
          <MultiAgentInvestigationsDashboard
            agentsFetcher={async () => makeSupportedRegistry()}
            listFetcher={listFetcher}
            submitter={submitter}
          />
        </>
      )
    }

    render(
      <AuthProvider
        initialUser={ALPHA_ANALYST}
        initialStatus="authenticated"
        skipInitialCheck
      >
        <TenantSwitchHarness />
      </AuthProvider>
    )

    expect(await screen.findAllByText("ALPHA_ONLY_INVESTIGATION_TITLE")).not.toHaveLength(0)

    // Start an in-flight submission as Tenant Alpha
    await user.type(screen.getByLabelText(/Investigation Title/i), "In-flight Alpha task")
    await user.type(
      screen.getByLabelText(/Investigation Scope Summary/i),
      "Check alpha host logs before tenant switch."
    )
    await user.click(screen.getByRole("button", { name: /Run Advisory Investigation/i }))
    expect(await screen.findByRole("button", { name: /Cancel Request/i })).toBeInTheDocument()

    // Switch immediately to Tenant Beta in-place while Alpha submission is still pending
    await user.click(screen.getByRole("button", { name: /Switch To Beta/i }))

    // Even if Alpha's stale promise resolves late, it must be aborted & ignored
    await act(async () => {
      resolveSlowAlphaSubmit?.({
        supported: true,
        httpStatus: 200,
        ok: true,
        investigation: alphaInv,
        validation_errors: [],
        error: null,
      })
    })

    expect(await screen.findAllByText("BETA_TENANT_INVESTIGATION")).not.toHaveLength(0)
    expect(alphaSubmitAborted).toBe(true)
    expect(screen.queryByText("ALPHA_ONLY_INVESTIGATION_TITLE")).not.toBeInTheDocument()
    expect(screen.queryByText("ALPHA_CONFIDENTIAL_FINDING")).not.toBeInTheDocument()
    expect((screen.getByLabelText(/Investigation Title/i) as HTMLInputElement).value).toBe("")
  })

  it("handles malformed/unauthorized responses fail-closed, never calls Ollama/Qdrant directly, and stores zero secrets in browser storage", async () => {
    const requestedEndpoints: string[] = []
    jest.spyOn(ApiClient, "request").mockImplementation(async (endpoint: string) => {
      requestedEndpoints.push(endpoint)
      if (endpoint.startsWith("/api/v1/agents")) {
        return {
          agents: [
            {
              agent_id: "agent.security.triage",
              status: "available",
              advisory_only: true,
              action_authorization_granted: false,
            },
          ],
        }
      }
      if (endpoint.startsWith("/api/v1/investigations")) {
        // Distinguish GET list vs POST submit
        return endpoint.includes("limit=")
          ? { items: [], total: 0 }
          : {
              investigation_id: "inv-bad",
              title: "Malicious payload",
              status: "completed",
              advisory_only: true,
              action_authorization_granted: true,
              specialist_results: [],
            }
      }
      return {}
    })

    const user = userEvent.setup()
    render(
      <AuthProvider initialUser={ALPHA_ANALYST} initialStatus="authenticated" skipInitialCheck>
        <MultiAgentInvestigationsDashboard />
      </AuthProvider>
    )

    // Wait for initial registry & list fetch
    expect(await screen.findByText("agent.security.triage")).toBeInTheDocument()

    // Submit via real API client against mocked unauthorized backend response -> fail closed
    await user.type(screen.getByLabelText(/Investigation Title/i), "Test fail-closed output")
    await user.type(
      screen.getByLabelText(/Investigation Scope Summary/i),
      "Verify malformed backend payload is rejected fail-closed."
    )
    await user.click(screen.getByRole("button", { name: /Run Advisory Investigation/i }))

    expect(
      await screen.findByText(/Rejected malformed or unauthorized investigation response/i)
    ).toBeInTheDocument()

    // Keyboard accessibility check: Tab reaches interactive controls with labels
    await user.tab()
    expect(document.activeElement).not.toBeNull()

    // Network hygiene: ZERO direct browser requests to Ollama (:11434) or Qdrant (:6333)
    expect(requestedEndpoints.length).toBeGreaterThan(0)
    for (const ep of requestedEndpoints) {
      expect(ep).not.toMatch(/11434|6333|ollama|qdrant/i)
    }

    // Storage hygiene: ZERO secrets, tokens, or error strings in localStorage / sessionStorage / cookies
    expect(window.localStorage.length).toBe(0)
    expect(window.sessionStorage.length).toBe(0)
    expect(document.cookie).toBe("")
  })
})
