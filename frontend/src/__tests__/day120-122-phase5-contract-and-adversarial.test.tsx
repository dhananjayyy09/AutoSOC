import React from "react"
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { AgentsRegistryPanel } from "@/features/agents"
import { MultiAgentInvestigationsDashboard } from "@/features/investigations"
import { AuthProvider, useAuth } from "@/features/auth"
import { sanitizePostLogoutRedirectPath } from "@/features/auth/protected-route-guard"
import { ApiClient, ApiError, clearAuthAccessToken, setAuthAccessToken } from "@/lib/api"
import {
  EXTENDED_FORBIDDEN_ACTION_KEYS,
  MAX_HANDOFF_STEPS,
  STRICT_EVIDENCE_REF_RE,
  classifyAgentHttpError,
  fetchInvestigationDetailProvisional,
  fetchInvestigationsListProvisional,
  fetchRegisteredAgentsProvisional,
  normalizeInvestigationHttpResponse,
  normalizeMultiAgentInvestigationRecord,
  normalizeRegisteredAgentsResult,
  normalizeSpecialistTaskResult,
  resolveInvestigationHttpStatusSemantics,
  sanitizeAgentErrorInfo,
  submitInvestigationTaskProvisional,
  validateInvestigationTaskSubmission,
} from "@/lib/agents-api"
import type {
  AgentsRegistryFetchResult,
  AuthUser,
  MultiAgentInvestigationRecord,
  MultiAgentInvestigationsListResult,
} from "@/types"

const ALPHA_USER: AuthUser = {
  user_id: "usr-d122-alpha",
  username: "analyst_alpha",
  email: "analyst_alpha@autosoc.local",
  role: "analyst",
  tenant_id: "tenant-alpha",
  is_active: true,
}

const BETA_USER: AuthUser = {
  user_id: "usr-d122-beta",
  username: "analyst_beta",
  email: "analyst_beta@autosoc.local",
  role: "analyst",
  tenant_id: "tenant-beta",
  is_active: true,
}

function makeRegistry(correlationId = "corr-reg-d122"): AgentsRegistryFetchResult {
  return {
    supported: true,
    httpStatus: 200,
    enabled: true,
    diagnostic_code: "ok",
    message: "Registered Phase 5 specialist agents",
    checked_at: "2026-12-29T14:00:00Z",
    correlation_id: correlationId,
    error: null,
    agents: [
      {
        agent_id: "agent.security.triage",
        display_name: "Alert Triage Specialist",
        supported_task_type: "alert_triage",
        supported_task_types: ["alert_triage"],
        status: "available",
        enabled: true,
        default_timeout_seconds: 10,
        max_timeout_seconds: 30,
        advisory_only: true,
        action_authorization_granted: false,
        last_checked_at: "2026-12-29T14:00:00Z",
        diagnostic_message: null,
      },
    ],
  }
}

function mustInv(raw: Record<string, unknown>): MultiAgentInvestigationRecord {
  const res = normalizeMultiAgentInvestigationRecord(raw)
  if (!res) throw new Error("Fixture failed normalization")
  return res
}

describe("Days 120–122 — Phase 5 Frontend Contract Parity & 15-Scenario Adversarial QA [MOCKED / FIXTURE]", () => {
  beforeEach(() => {
    window.localStorage.clear()
    window.sessionStorage.clear()
    clearAuthAccessToken()
    setAuthAccessToken("tok-d122-alpha", 600)
    jest.restoreAllMocks()
  })

  afterEach(() => {
    window.localStorage.clear()
    window.sessionStorage.clear()
    clearAuthAccessToken()
    jest.restoreAllMocks()
  })

  it("1–2. rejects invalid evidence references and invalid timeout boundaries (<= 0.1, > 45, NaN, Inf, bool)", () => {
    for (const badRef of [
      "javascript:alert(1)",
      "event:user@example.com",
      "unknown:abc-1",
      `ti:${"x".repeat(241)}`,
      "rag:bad ref",
    ]) {
      expect(STRICT_EVIDENCE_REF_RE.test(badRef)).toBe(false)
      const res = validateInvestigationTaskSubmission({
        title: "Invalid ref test",
        summary: "Ensure bad evidence refs fail closed.",
        target_agents: ["agent.security.triage"],
        evidence_refs: [badRef],
      })
      expect(res.ok).toBe(false)
    }

    for (const badTimeout of [0, -1, 0.1, 45.1, Number.NaN, Number.POSITIVE_INFINITY, true as unknown as number]) {
      const res = validateInvestigationTaskSubmission({
        title: "Timeout boundary test",
        summary: "Ensure out-of-range timeouts fail closed.",
        target_agents: ["agent.security.ioc"],
        timeout_seconds: badTimeout,
      })
      expect(res.ok).toBe(false)
    }
    expect(
      validateInvestigationTaskSubmission({
        title: "Timeout valid test",
        summary: "Check exact valid lower bound above 0.1s.",
        target_agents: ["agent.security.ioc"],
        timeout_seconds: 0.2,
      }).ok
    ).toBe(true)
  })

  it("3–5. normalizes missing/malformed error codes safely, rejects completed+error, and isolates partial specialist failures", () => {
    expect(
      sanitizeAgentErrorInfo({ category: "timeout", code: "bad code\n!", message: "Timed out", retryable: true })
    ).toEqual({
      category: "timeout",
      code: "timeout",
      message: "Timed out",
      retryable: true,
    })
    expect(
      sanitizeAgentErrorInfo({ category: "not_a_real_cat", code: "", message: "Oops", retryable: "yes" })
    ).toEqual({
      category: "internal_error",
      code: "internal_error",
      message: "Oops",
      retryable: false,
    })

    // Invalid completed + error rejected at both specialist and investigation level
    expect(
      normalizeSpecialistTaskResult({
        request_id: "r1",
        investigation_id: "inv1",
        agent_id: "agent.security.triage",
        status: "completed",
        error: { category: "internal_error", code: "err", message: "bad", retryable: false },
        advisory_only: true,
        action_authorization_granted: false,
      })
    ).toBeNull()
    expect(
      normalizeMultiAgentInvestigationRecord({
        investigation_id: "inv1",
        title: "Invalid completed with error",
        status: "completed",
        error: { category: "timeout", code: "timeout", message: "bad", retryable: true },
        advisory_only: true,
        action_authorization_granted: false,
        specialist_results: [],
      })
    ).toBeNull()

    // Partial specialist failure strips failed specialist summary/arrays while preserving completed specialist
    const partial = mustInv({
      investigation_id: "inv-part-122",
      correlation_id: "corr-part-122",
      tenant_id: "tenant-alpha",
      title: "Partial failure isolation",
      status: "completed",
      advisory_only: true,
      action_authorization_granted: false,
      requested_agents: ["agent.security.triage", "agent.security.mitre_context"],
      specialist_results: [
        {
          request_id: "req-ok",
          investigation_id: "inv-part-122",
          agent_id: "agent.security.triage",
          task_type: "alert_triage",
          status: "completed",
          evidence_sufficiency: "sufficient",
          summary: "1 observed event.",
          observed_events: [
            {
              finding_kind: "observed_event",
              evidence_ref: "event:ev-1",
              event_id: "ev-1",
              sanitized_summary: "SSH failure burst",
            },
          ],
          advisory_only: true,
          action_authorization_granted: false,
        },
        {
          request_id: "req-fail",
          investigation_id: "inv-part-122",
          agent_id: "agent.security.mitre_context",
          task_type: "mitre_context_retrieval",
          status: "error",
          evidence_sufficiency: "unavailable",
          summary: "MUST_BE_STRIPPED",
          mitre_context: [
            {
              technique_id: "T1110",
              technique_name: "Brute Force",
              source_version: "enterprise-15.1",
            },
          ],
          error: { category: "internal_error", message: "Crash", retryable: false },
          advisory_only: true,
          action_authorization_granted: false,
        },
      ],
    })
    expect(partial.status).toBe("partial_failure")
    expect(partial.specialist_results[1]?.summary).toBeNull()
    expect(partial.specialist_results[1]?.mitre_context).toEqual([])
    expect(partial.specialist_results[1]?.error?.code).toBe("internal_error")
  })

  it("6–10. verifies HTTP 200/202/207 semantics, 429 Retry-After, 403/cross-tenant 404, unmounted 404, extended 422 checks, and 503/504 scrubbing", async () => {
    // HTTP 200 / 202 / 207 semantics
    expect(resolveInvestigationHttpStatusSemantics(200, "partial_failure").accepted).toBe(true)
    expect(resolveInvestigationHttpStatusSemantics(202, "pending")).toMatchObject({
      disposition: "async_accepted_provisional",
      accepted: true,
      isAsyncAccepted: true,
    })
    expect(resolveInvestigationHttpStatusSemantics(202, "completed").accepted).toBe(false)
    expect(resolveInvestigationHttpStatusSemantics(207, "partial_failure")).toMatchObject({
      disposition: "unsupported_multi_status",
      accepted: false,
    })
    expect(
      normalizeInvestigationHttpResponse(
        { investigation_id: "inv-207", title: "Bad 207", status: "partial_failure" },
        207
      ).ok
    ).toBe(false)

    // HTTP 429 with Retry-After (numeric, 0, missing)
    expect(
      classifyAgentHttpError(new ApiError(429, "Too Many Requests", {}, "corr-429-a", "resource", 12))
    ).toMatchObject({ kind: "rate_limited", retryAfterSeconds: 12, correlationId: "corr-429-a" })
    expect(
      classifyAgentHttpError(new ApiError(429, "Too Many Requests", {}, "corr-429-0", "resource", 0))
        .message
    ).toContain("Retry-After: 0s")

    // Extended forbidden action keys + duplicate target_agents + > 6 targets rejected client-side
    expect(EXTENDED_FORBIDDEN_ACTION_KEYS).toHaveLength(9)
    expect(MAX_HANDOFF_STEPS).toBe(6)
    for (const extKey of EXTENDED_FORBIDDEN_ACTION_KEYS) {
      const directive =
        extKey === "action_authorization_granted"
          ? "Attempt action_authorization_granted=true directive."
          : `Attempt ${extKey} directive.`
      const blocked = validateInvestigationTaskSubmission({
        title: "Forbidden ext action",
        summary: directive,
        target_agents: ["agent.security.triage"],
      })
      expect(blocked.ok).toBe(false)
    }
    const injectedAuthGrant = validateInvestigationTaskSubmission({
      title: "Injected key check",
      summary: "Attempt passing action_authorization_granted key directly.",
      target_agents: ["agent.security.triage"],
      ...({ action_authorization_granted: true } as unknown as Record<string, unknown>),
    })
    expect(injectedAuthGrant.ok).toBe(false)
    const dupTargets = validateInvestigationTaskSubmission({
      title: "Duplicate targets",
      summary: "Check duplicate target agent rejection.",
      target_agents: ["agent.security.triage", "agent.security.triage"],
    })
    expect(dupTargets.ok).toBe(false)
    const secretGoogleKey = validateInvestigationTaskSubmission({
      title: "Secret check",
      summary: "Leak AIzaSyA12345678901234567890123456789012 in summary.",
      target_agents: ["agent.security.triage"],
    })
    expect(secretGoogleKey.ok).toBe(false)

    // Cross-tenant GET detail 404 vs unmounted 404 vs 403 vs 422 vs 503 vs 504
    jest
      .spyOn(ApiClient, "request")
      .mockRejectedValueOnce(
        new ApiError(404, "Not Found", { detail: "Investigation not found" }, "corr-xt-404")
      )
    const xtDetail = await fetchInvestigationDetailProvisional("inv-other-tenant")
    expect(xtDetail.supported).toBe(true)
    expect(xtDetail.httpStatus).toBe(404)
    expect(xtDetail.correlation_id).toBe("corr-xt-404")
    expect(xtDetail.error?.code).toBe("investigation_not_found")

    jest
      .spyOn(ApiClient, "request")
      .mockRejectedValueOnce(new ApiError(404, "Not Found", { detail: "Not Found" }, "corr-unm"))
    expect((await fetchRegisteredAgentsProvisional()).supported).toBe(false)

    jest
      .spyOn(ApiClient, "request")
      .mockRejectedValueOnce(
        new ApiError(
          422,
          "Unprocessable Entity",
          { detail: "Traceback (most recent call last):\nBearer tok_secret_xyz" },
          "corr-422-id"
        )
      )
    const r422 = await submitInvestigationTaskProvisional({
      title: "Valid payload for 422",
      summary: "Verify backend 422 correlation and scrubbing.",
      target_agents: ["agent.security.triage"],
    })
    expect(r422.correlation_id).toBe("corr-422-id")
    expect(r422.error?.message).not.toContain("Traceback")
    expect(r422.error?.message).not.toContain("tok_secret_xyz")

    jest
      .spyOn(ApiClient, "request")
      .mockRejectedValueOnce(
        new ApiError(503, "Service Unavailable", { detail: "Down at http://127.0.0.1:11434" }, "corr-503")
      )
    const r503 = await submitInvestigationTaskProvisional({
      title: "Valid payload for 503",
      summary: "Verify backend 503 internal URL scrubbing.",
      target_agents: ["agent.security.triage"],
    })
    expect(r503.correlation_id).toBe("corr-503")
    expect(r503.error?.message).not.toContain("127.0.0.1:11434")

    jest
      .spyOn(ApiClient, "request")
      .mockRejectedValueOnce(new ApiError(504, "Gateway Timeout", { detail: "Timed out" }, "corr-504"))
    const r504 = await submitInvestigationTaskProvisional({
      title: "Valid payload for 504",
      summary: "Verify backend 504 correlation propagation.",
      target_agents: ["agent.security.triage"],
    })
    expect(r504.correlation_id).toBe("corr-504")
    expect(r504.error?.retryable).toBe(true)

    expect(
      classifyAgentHttpError(new ApiError(403, "Forbidden", {}, "corr-403-id"))
    ).toMatchObject({ kind: "authorization_denied", requiresSignIn: false, correlationId: "corr-403-id" })
  })

  it("14–15. rejects malformed pagination metadata and propagates safe correlation_id header & body", async () => {
    // Reject bad pagination inputs client-side
    await expect(fetchInvestigationsListProvisional({ limit: 0 })).rejects.toThrow(/limit/i)
    await expect(fetchInvestigationsListProvisional({ offset: -1 })).rejects.toThrow(/offset/i)

    // Reject malformed pagination response metadata (never silently drop to null)
    const badPaginations = [
      { items: [], total: -1 },
      { items: [], total: "bad" },
      { items: [], total: 0, limit: 0 },
      { items: [], total: 0, offset: -5 },
      { items: [], total: 5, has_more: "yes" },
      { items: [], total: 5, offset: 10 },
      { items: [], total: 5, offset: 0, has_more: false },
    ]
    for (const bad of badPaginations) {
      jest.spyOn(ApiClient, "request").mockResolvedValueOnce(bad)
      await expect(fetchInvestigationsListProvisional()).rejects.toThrow(/pagination/i)
    }

    // Valid correlation_id propagated outbound as X-Correlation-ID and inbound from body
    const reqSpy = jest.spyOn(ApiClient, "request").mockResolvedValueOnce({
      agents: [],
      enabled: true,
      diagnostic_code: "ok",
      message: "None",
      checked_at: "2026-12-29T14:00:00Z",
      correlation_id: "corr-echo-122",
      error: null,
    })
    const reg = await fetchRegisteredAgentsProvisional(undefined, { correlationId: "corr-echo-122" })
    expect(reqSpy).toHaveBeenCalledWith(
      "/api/v1/agents",
      expect.objectContaining({ headers: { "X-Correlation-ID": "corr-echo-122" } }),
      expect.any(Number)
    )
    expect(reg.correlation_id).toBe("corr-echo-122")

    // Registry malformed entry still fails closed
    expect(normalizeRegisteredAgentsResult({ agents: [{ agent_id: "bad id" }] })).toBeNull()
  })

  it("11–13 & UI/a11y/hygiene: pagination resets on tenant switch, renders HTTP 429 Retry-After & correlation ID, blocks double-submit, aborts stale page, and leaks zero storage/secrets", async () => {
    const user = userEvent.setup()

    // 1. Registry panel displays correlation_id and HTTP 429 Retry-After cleanly
    const regView = render(
      <AuthProvider initialUser={ALPHA_USER} initialStatus="authenticated" skipInitialCheck>
        <AgentsRegistryPanel fetcher={async () => makeRegistry("corr-reg-ui")} />
      </AuthProvider>
    )
    expect(await screen.findByText(/correlation: corr-reg-ui/i)).toBeInTheDocument()
    regView.unmount()

    const reg429View = render(
      <AuthProvider initialUser={ALPHA_USER} initialStatus="authenticated" skipInitialCheck>
        <AgentsRegistryPanel
          fetcher={async () => {
            throw new ApiError(429, "Too Many Requests", {}, "corr-429-reg", "resource", 18)
          }}
        />
      </AuthProvider>
    )
    expect(await screen.findByText("Rate Limit Exceeded (HTTP 429)")).toBeInTheDocument()
    expect(screen.getByText(/correlation: corr-429-reg/i)).toBeInTheDocument()
    expect(screen.getByText(/retry-after: 18s/i)).toBeInTheDocument()
    reg429View.unmount()

    // 2. Dashboard pagination + stale abort + duplicate submit + tenant switch cleanup
    const page0Inv = mustInv({
      investigation_id: "inv-p0",
      tenant_id: "tenant-alpha",
      title: "Page Zero Alpha",
      status: "completed",
      advisory_only: true,
      action_authorization_granted: false,
      specialist_results: [],
    })
    const page1Inv = mustInv({
      investigation_id: "inv-p1",
      tenant_id: "tenant-alpha",
      title: "Page One Alpha",
      status: "completed",
      advisory_only: true,
      action_authorization_granted: false,
      specialist_results: [],
    })
    const betaInv = mustInv({
      investigation_id: "inv-beta-p0",
      tenant_id: "tenant-beta",
      title: "Beta Page Zero",
      status: "completed",
      advisory_only: true,
      action_authorization_granted: false,
      specialist_results: [],
    })

    let currentTenant: "alpha" | "beta" = "alpha"
    const seenOffsets: number[] = []
    let submitCount = 0

    jest.spyOn(ApiClient, "request").mockImplementation(async (endpoint: string) => {
      if (endpoint.startsWith("/api/v1/auth/login")) {
        return {
          access_token: "tok-d122-beta",
          token_type: "bearer",
          expires_in: 600,
          user: BETA_USER,
        }
      }
      return {}
    })

    const listFetcher = async (
      _signal?: AbortSignal,
      pagination?: { limit: number; offset: number }
    ): Promise<MultiAgentInvestigationsListResult> => {
      const off = pagination?.offset ?? 0
      seenOffsets.push(off)
      if (currentTenant === "beta") {
        return {
          supported: true,
          httpStatus: 200,
          items: [betaInv],
          count: 1,
          total: 1,
          limit: 20,
          offset: 0,
          has_more: false,
          correlation_id: "corr-beta-0",
          error: null,
        }
      }
      return {
        supported: true,
        httpStatus: 200,
        items: [off === 0 ? page0Inv : page1Inv],
        count: 1,
        total: 25,
        limit: 20,
        offset: off,
        has_more: off === 0,
        correlation_id: `corr-alpha-${off}`,
        error: null,
      }
    }

    function Harness() {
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
            Switch Beta
          </button>
          <MultiAgentInvestigationsDashboard
            agentsFetcher={async () => makeRegistry()}
            listFetcher={listFetcher}
            submitter={async () => {
              submitCount += 1
              return new Promise(() => {})
            }}
          />
        </>
      )
    }

    render(
      <AuthProvider initialUser={ALPHA_USER} initialStatus="authenticated" skipInitialCheck>
        <Harness />
      </AuthProvider>
    )

    expect(await screen.findAllByText("Page Zero Alpha")).not.toHaveLength(0)
    expect(screen.getByText(/correlation: corr-alpha-0/i)).toBeInTheDocument()

    // Navigate to next page (offset 20)
    await user.click(screen.getByRole("button", { name: /Next Page/i }))
    expect(await screen.findAllByText("Page One Alpha")).not.toHaveLength(0)
    expect(screen.getByText(/offset: 20/i)).toBeInTheDocument()

    // Duplicate synchronous submit fires strictly once
    const titleInput = screen.getByLabelText(/Investigation Title/i)
    const summaryInput = screen.getByLabelText(/Investigation Scope Summary/i)
    await waitFor(() =>
      expect(screen.getByRole("button", { name: /Run Advisory Investigation/i })).toBeEnabled()
    )
    await user.type(titleInput, "Double submit guard")
    await user.type(summaryInput, "Ensure synchronous double submit sends once.")
    const form = titleInput.closest("form")!
    act(() => {
      fireEvent.submit(form)
      fireEvent.submit(form)
    })
    expect(submitCount).toBe(1)

    // Switch tenant -> clears Alpha state, resets pagination offset back to 0
    await user.click(screen.getByRole("button", { name: /Switch Beta/i }))
    expect(await screen.findAllByText("Beta Page Zero")).not.toHaveLength(0)
    expect(screen.queryByText("Page One Alpha")).not.toBeInTheDocument()
    expect(screen.queryByText(/corr-alpha-20/i)).not.toBeInTheDocument()
    expect(seenOffsets[seenOffsets.length - 1]).toBe(0)

    // Logout strips investigationId & agent_id query params + zero browser storage leakage
    expect(
      sanitizePostLogoutRedirectPath("/investigations?investigationId=inv-p1&agent_id=agent.security.triage")
    ).toBe("/investigations")
    expect(window.localStorage.length).toBe(0)
    expect(window.sessionStorage.length).toBe(0)
    expect(document.cookie).toBe("")
  }, 15_000)
})
