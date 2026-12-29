import { ApiClient, ApiError, clearAuthAccessToken, setAuthAccessToken } from "@/lib/api"
import {
  MAX_AGENT_TASKS_PER_RUN,
  PROHIBITED_HIGH_IMPACT_ACTION_KEYS,
  STRICT_EVIDENCE_REF_RE,
  classifyAgentHttpError,
  fetchInvestigationsListProvisional,
  normalizeMultiAgentInvestigationRecord,
  normalizeRegisteredAgentsResult,
  normalizeSpecialistTaskResult,
  sanitizeAgentErrorInfo,
  validateInvestigationTaskSubmission,
} from "@/lib/agents-api"

describe("Day 117 — Frontend & Backend Phase 5 Contract Reconciliation [STATIC / MOCKED / FIXTURE]", () => {
  beforeEach(() => {
    clearAuthAccessToken()
    setAuthAccessToken("tok-d117-alpha", 600)
    jest.restoreAllMocks()
  })

  afterEach(() => {
    clearAuthAccessToken()
    jest.restoreAllMocks()
  })

  it("enforces exact evidence-reference regex parity with Pranjal backend (ti: prefix, length 1..240, rejects @)", () => {
    expect(STRICT_EVIDENCE_REF_RE.source).toBe(
      "^(?:event|detection|alert|incident|rag|ioc|mitre|ti):[A-Za-z0-9._:/-]{1,240}$"
    )
    expect(STRICT_EVIDENCE_REF_RE.test("ti:otx/pulse-12345")).toBe(true)
    expect(STRICT_EVIDENCE_REF_RE.test(`event:${"a".repeat(240)}`)).toBe(true)
    expect(STRICT_EVIDENCE_REF_RE.test(`event:${"a".repeat(241)}`)).toBe(false)
    expect(STRICT_EVIDENCE_REF_RE.test("event:user@host.local")).toBe(false)
    expect(STRICT_EVIDENCE_REF_RE.test("javascript:alert(1)")).toBe(false)

    const validSubmission = validateInvestigationTaskSubmission({
      title: "Verify TI evidence reference",
      summary: "Correlate ti: reference against local indicator corpus.",
      target_agents: ["agent.security.threat_intel"],
      task_type: "threat_intel_investigation",
      evidence_refs: ["ti:local-feed/ind-99", "mitre:T1110"],
      timeout_seconds: 10,
      idempotency_key: "idem-d117-01",
    })
    expect(validSubmission.ok).toBe(true)
    if (validSubmission.ok) {
      expect(validSubmission.payload.idempotency_key).toBe("idem-d117-01")
    }
  })

  it("enforces strict timeout > 0.1 and <= 45.0 (DJ Gap #7) and blocks all 13 DJ PROHIBITED_HIGH_IMPACT_ACTIONS", () => {
    expect(MAX_AGENT_TASKS_PER_RUN).toBe(16)
    expect(PROHIBITED_HIGH_IMPACT_ACTION_KEYS).toHaveLength(13)

    // Strictly > 0.1 required to match Pranjal `gt=0.1`
    const atBoundary = validateInvestigationTaskSubmission({
      title: "Boundary timeout test",
      summary: "Check exact 0.1s timeout rejection.",
      target_agents: ["agent.security.ioc"],
      timeout_seconds: 0.1,
    })
    expect(atBoundary.ok).toBe(false)

    const aboveBoundary = validateInvestigationTaskSubmission({
      title: "Valid timeout test",
      summary: "Check 0.2s timeout acceptance.",
      target_agents: ["agent.security.ioc"],
      timeout_seconds: 0.2,
    })
    expect(aboveBoundary.ok).toBe(true)

    const aboveMax = validateInvestigationTaskSubmission({
      title: "Over max timeout test",
      summary: "Check 45.1s timeout rejection.",
      target_agents: ["agent.security.ioc"],
      timeout_seconds: 45.1,
    })
    expect(aboveMax.ok).toBe(false)

    // Every prohibited DJ action key must fail closed in client validation
    for (const actionKey of PROHIBITED_HIGH_IMPACT_ACTION_KEYS) {
      const blocked = validateInvestigationTaskSubmission({
        title: "Attempt prohibited directive",
        summary: `Please perform ${actionKey} on workstation ws-09.`,
        target_agents: ["agent.security.triage"],
      })
      expect(blocked.ok).toBe(false)
      if (!blocked.ok) {
        expect(blocked.blockedHighImpactAction).toBe(true)
      }
    }
  })

  it("reconciles DJ RegisteredAgentEntry fields (ceiling_timeout_seconds, operational_status, supported_task_types) and fails closed on malformed entries", () => {
    const normalized = normalizeRegisteredAgentsResult({
      correlation_id: "corr-reg-117",
      agents: [
        {
          agent_id: "agent.security.triage",
          display_name: "Alert Triage Specialist",
          supported_task_types: ["alert_triage"],
          operational_status: "available",
          default_timeout_seconds: 10.0,
          ceiling_timeout_seconds: 30.0,
          advisory_only: true,
          action_authorization_granted: false,
        },
      ],
    })
    expect(normalized).not.toBeNull()
    expect(normalized?.correlation_id).toBe("corr-reg-117")
    expect(normalized?.agents[0]?.status).toBe("available")
    expect(normalized?.agents[0]?.supported_task_type).toBe("alert_triage")
    expect(normalized?.agents[0]?.supported_task_types).toEqual(["alert_triage"])
    expect(normalized?.agents[0]?.max_timeout_seconds).toBe(30.0)

    // Unexpected operational_status must fail closed (never converted into empty agents list)
    expect(
      normalizeRegisteredAgentsResult({
        agents: [
          {
            agent_id: "agent.security.triage",
            operational_status: "invalid_magic_status",
          },
        ],
      })
    ).toBeNull()
  })

  it("reconciles DJ optional error.code fallback (Gap #11), completed+error honesty invariant, and incomplete missing-specialist downgrade", () => {
    // Optional error.code falls back deterministically to category
    const err = sanitizeAgentErrorInfo({
      category: "timeout",
      message: "Specialist exceeded deadline",
      retryable: true,
    })
    expect(err).toEqual({
      category: "timeout",
      code: "timeout",
      message: "Specialist exceeded deadline",
      retryable: true,
    })

    // Completed specialist result carrying an error object must fail closed
    expect(
      normalizeSpecialistTaskResult({
        request_id: "req-err-01",
        investigation_id: "inv-err-01",
        agent_id: "agent.security.triage",
        task_type: "alert_triage",
        status: "completed",
        evidence_sufficiency: "sufficient",
        advisory_only: true,
        action_authorization_granted: false,
        error: {
          category: "internal_error",
          code: "boom",
          message: "Should not be on completed",
          retryable: false,
        },
      })
    ).toBeNull()

    // DJ task_id/run_id + attempts/deduplicated/correlation_id metadata preserved without fabrication
    const mappedSpec = normalizeSpecialistTaskResult({
      task_id: "tsk-117-01",
      run_id: "run-117-01",
      correlation_id: "corr-117-01",
      agent_id: "agent.security.log_analysis",
      task_type: "log_analysis",
      tenant_id: "tenant-alpha",
      status: "completed",
      data: { specialist_status: "insufficient_evidence", evidence_sufficiency: "empty" },
      attempts: 2,
      deduplicated: true,
      advisory_only: true,
      action_authorization_granted: false,
    })
    expect(mappedSpec).not.toBeNull()
    expect(mappedSpec?.request_id).toBe("tsk-117-01")
    expect(mappedSpec?.investigation_id).toBe("run-117-01")
    expect(mappedSpec?.status).toBe("insufficient_evidence")
    expect(mappedSpec?.attempts).toBe(2)
    expect(mappedSpec?.deduplicated).toBe(true)

    // Incomplete investigation (requested 2 specialists, only 1 returned) NEVER displayed as fully completed
    const incomplete = normalizeMultiAgentInvestigationRecord({
      investigation_id: "inv-inc-117",
      correlation_id: "corr-inc-117",
      tenant_id: "tenant-alpha",
      title: "Two-agent triage missing TI specialist",
      status: "completed",
      advisory_only: true,
      action_authorization_granted: false,
      requested_agents: ["agent.security.triage", "agent.security.threat_intel"],
      specialist_results: [
        {
          request_id: "req-inc-1",
          investigation_id: "inv-inc-117",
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
    expect(incomplete).not.toBeNull()
    expect(incomplete?.status).toBe("partial_failure")
    expect(incomplete?.classification).toBe("partial_failure")
    expect(incomplete?.partial_failure.missing_agent_ids).toEqual([
      "agent.security.threat_intel",
    ])
  })

  it("fails closed on unexpected lifecycle status in list endpoint and classifies HTTP 429 with Retry-After", async () => {
    jest.spyOn(ApiClient, "request").mockResolvedValueOnce({
      items: [
        {
          investigation_id: "inv-bad-status",
          title: "Broken lifecycle item",
          status: "unexpected_magic_state",
          advisory_only: true,
          action_authorization_granted: false,
        },
      ],
      total: 1,
    })

    await expect(fetchInvestigationsListProvisional()).rejects.toThrow(/Malformed or unexpected/i)

    // Provisional pagination wrapper preserved faithfully when valid
    jest.spyOn(ApiClient, "request").mockResolvedValueOnce({
      items: [],
      total: 0,
      limit: 20,
      offset: 0,
      has_more: false,
      correlation_id: "corr-page-01",
    })
    const validList = await fetchInvestigationsListProvisional({ limit: 20, offset: 0 })
    expect(validList.supported).toBe(true)
    expect(validList.limit).toBe(20)
    expect(validList.offset).toBe(0)
    expect(validList.has_more).toBe(false)
    expect(validList.correlation_id).toBe("corr-page-01")

    // HTTP 429 rate-limit classification
    const rateLimited = classifyAgentHttpError(
      new ApiError(429, "Too Many Requests", { detail: "Rate limit" }, "corr-429", "resource", 30)
    )
    expect(rateLimited.kind).toBe("rate_limited")
    expect(rateLimited.httpStatus).toBe(429)
    expect(rateLimited.retryable).toBe(true)
    expect(rateLimited.retryAfterSeconds).toBe(30)
    expect(rateLimited.message).toContain("30s")
  })
})
