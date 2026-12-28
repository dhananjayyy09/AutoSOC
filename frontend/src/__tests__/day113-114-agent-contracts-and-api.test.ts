import {
  ApiClient,
  ApiError,
  clearAuthAccessToken,
  setAuthAccessToken,
} from "@/lib/api"
import {
  AGENTS_REGISTRY_ENDPOINT_PROVISIONAL,
  DEFAULT_AGENT_EXECUTION_TIMEOUT_MS,
  INVESTIGATIONS_ENDPOINT_PROVISIONAL,
  SPECIALIST_AGENT_IDS,
  SPECIALIST_AGENT_TASK_MAP,
  buildInvestigationDetailEndpointProvisional,
  classifyAgentHttpError,
  classifyInvestigationOutcome,
  computePartialFailureSummary,
  fetchInvestigationDetailProvisional,
  fetchInvestigationsListProvisional,
  fetchRegisteredAgentsProvisional,
  normalizeMultiAgentInvestigationRecord,
  normalizeRegisteredAgentsResult,
  normalizeSpecialistTaskResult,
  submitInvestigationTaskProvisional,
  validateInvestigationTaskSubmission,
} from "@/lib/agents-api"
import { sanitizePostLogoutRedirectPath } from "@/features/auth/protected-route-guard"

describe("Days 113–114 — Phase 5 Multi-Agent Typed Contracts, API Client & Fail-Closed Normalization [MOCKED / FIXTURE]", () => {
  beforeEach(() => {
    clearAuthAccessToken()
    setAuthAccessToken("tok-phase5-alpha", 600)
    jest.restoreAllMocks()
  })

  afterEach(() => {
    clearAuthAccessToken()
    jest.restoreAllMocks()
  })

  it("matches all 6 canonical Pranjal specialist agent identifiers and 1:1 task mappings", () => {
    expect(SPECIALIST_AGENT_IDS).toEqual([
      "agent.security.triage",
      "agent.security.threat_intel",
      "agent.security.ioc",
      "agent.security.log_analysis",
      "agent.security.threat_hunting",
      "agent.security.mitre_context",
    ])
    expect(SPECIALIST_AGENT_TASK_MAP).toEqual({
      "agent.security.triage": "alert_triage",
      "agent.security.threat_intel": "threat_intel_investigation",
      "agent.security.ioc": "ioc_investigation",
      "agent.security.log_analysis": "log_analysis",
      "agent.security.threat_hunting": "threat_hunting",
      "agent.security.mitre_context": "mitre_context_retrieval",
    })
    expect(DEFAULT_AGENT_EXECUTION_TIMEOUT_MS).toBe(45_000)
  })

  it("validates investigation task submissions and fails closed on mismatched tasks, secrets, forbidden keys, and high-impact action directives", () => {
    const okResult = validateInvestigationTaskSubmission({
      title: "Suspicious lateral movement triage",
      summary: "Correlate alert-42 across authentication logs and IOC telemetry.",
      target_agents: ["agent.security.triage"],
      task_type: "alert_triage",
      alert_id: "alrt-42",
      evidence_refs: ["alert:alrt-42", "event:evt-100"],
      timeout_seconds: 15,
    })
    expect(okResult.ok).toBe(true)
    if (okResult.ok) {
      expect(okResult.payload.target_agents).toEqual(["agent.security.triage"])
      expect(okResult.payload.task_type).toBe("alert_triage")
    }

    // Mismatched agent/task pair rejected fail-closed
    const mismatch = validateInvestigationTaskSubmission({
      title: "Mismatched task",
      summary: "Check IOC with triage specialist.",
      target_agents: ["agent.security.triage"],
      task_type: "ioc_investigation",
    })
    expect(mismatch.ok).toBe(false)

    // High-impact containment / autonomous action directive rejected fail-closed
    const actionAttempt = validateInvestigationTaskSubmission({
      title: "Contain compromised host",
      summary: "Please isolate host srv-01 and execute playbook block_ip immediately.",
      target_agents: ["agent.security.triage"],
    })
    expect(actionAttempt.ok).toBe(false)
    if (!actionAttempt.ok) {
      expect(actionAttempt.blockedHighImpactAction).toBe(true)
    }

    // Embedded secret token rejected fail-closed
    const secretAttempt = validateInvestigationTaskSubmission({
      title: "Inspect auth token",
      summary: "Use Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyMSJ9.abcdef123456 to query.",
      target_agents: ["agent.security.log_analysis"],
    })
    expect(secretAttempt.ok).toBe(false)

    // Invalid evidence reference syntax rejected
    const badEvidence = validateInvestigationTaskSubmission({
      title: "Bad evidence ref",
      summary: "Validate canonical evidence prefix enforcement.",
      target_agents: ["agent.security.ioc"],
      evidence_refs: ["javascript:alert(1)"],
    })
    expect(badEvidence.ok).toBe(false)

    // Path traversal investigation ID rejected
    expect(() => buildInvestigationDetailEndpointProvisional("../admin")).toThrow(
      /Invalid investigation identifier/i
    )
  })

  it("returns honest supported=false on unmounted HTTP 404/501 backend endpoints without fabricating agents or investigations", async () => {
    jest
      .spyOn(ApiClient, "request")
      .mockRejectedValue(new ApiError(404, "Not Found", { detail: "Not Found" }))

    const agentsRes = await fetchRegisteredAgentsProvisional(AGENTS_REGISTRY_ENDPOINT_PROVISIONAL)
    expect(agentsRes.supported).toBe(false)
    expect(agentsRes.httpStatus).toBe(404)
    expect(agentsRes.agents).toEqual([])

    const listRes = await fetchInvestigationsListProvisional({}, INVESTIGATIONS_ENDPOINT_PROVISIONAL)
    expect(listRes.supported).toBe(false)
    expect(listRes.httpStatus).toBe(404)
    expect(listRes.items).toEqual([])

    const detailRes = await fetchInvestigationDetailProvisional("inv-101")
    expect(detailRes.supported).toBe(false)
    expect(detailRes.investigation).toBeNull()

    const submitRes = await submitInvestigationTaskProvisional({
      title: "Investigate suspicious login",
      summary: "Run triage specialist on alert alrt-101.",
      target_agents: ["agent.security.triage"],
    })
    expect(submitRes.supported).toBe(false)
    expect(submitRes.ok).toBe(false)
    expect(submitRes.investigation).toBeNull()
  })

  it("handles HTTP 401, 403, 422, 503, and 504 distinctly and scrubs credentials, stack traces, and internal URLs", async () => {
    // 401 rethrows and classifies session expiry vs unauthenticated
    jest
      .spyOn(ApiClient, "request")
      .mockRejectedValueOnce(new ApiError(401, "Unauthorized", { detail: "Token has expired" }))
    await expect(fetchRegisteredAgentsProvisional()).rejects.toThrow(ApiError)
    const expiredErr = classifyAgentHttpError(
      new ApiError(401, "Unauthorized", { detail: "Token has expired" })
    )
    expect(expiredErr.kind).toBe("session_expired")
    expect(expiredErr.requiresSignIn).toBe(true)
    expect(expiredErr.retryable).toBe(false)

    // 403 rethrows and classifies RBAC denial without requiring re-login
    jest
      .spyOn(ApiClient, "request")
      .mockRejectedValueOnce(new ApiError(403, "Forbidden", { detail: "read_only cannot submit" }))
    await expect(
      submitInvestigationTaskProvisional({
        title: "Read only check",
        summary: "Verify read_only rejection behavior.",
        target_agents: ["agent.security.triage"],
      })
    ).rejects.toThrow(ApiError)
    const forbiddenErr = classifyAgentHttpError(new ApiError(403, "Forbidden"))
    expect(forbiddenErr.kind).toBe("authorization_denied")
    expect(forbiddenErr.requiresSignIn).toBe(false)
    expect(forbiddenErr.retryable).toBe(false)

    // 422 returns non-retryable structured validation failure with secrets/stack traces scrubbed
    jest.spyOn(ApiClient, "request").mockRejectedValueOnce(
      new ApiError(422, "Unprocessable Entity", {
        error: {
          category: "unsupported_task",
          code: "unsupported_task",
          message:
            "Traceback (most recent call last):\n  File '/app/agents.py', line 99\nBearer secret-token-12345",
          retryable: false,
        },
      })
    )
    const res422 = await submitInvestigationTaskProvisional({
      title: "Test 422 handling",
      summary: "Submit valid payload to test backend 422 rejection.",
      target_agents: ["agent.security.triage"],
    })
    expect(res422.supported).toBe(true)
    expect(res422.httpStatus).toBe(422)
    expect(res422.ok).toBe(false)
    expect(res422.error?.retryable).toBe(false)
    expect(res422.error?.message).not.toContain("Traceback")
    expect(res422.error?.message).not.toContain("secret-token-12345")

    // 503 returns retryable dependency_unavailable and scrubs internal service URLs
    jest.spyOn(ApiClient, "request").mockRejectedValueOnce(
      new ApiError(503, "Service Unavailable", {
        detail: "Failed connecting to http://127.0.0.1:11434/api/generate and http://qdrant:6333",
      })
    )
    const res503 = await submitInvestigationTaskProvisional({
      title: "Test 503 handling",
      summary: "Submit valid payload to verify 503 unavailable scrubbing.",
      target_agents: ["agent.security.threat_intel"],
    })
    expect(res503.httpStatus).toBe(503)
    expect(res503.error?.category).toBe("dependency_unavailable")
    expect(res503.error?.retryable).toBe(true)
    expect(res503.error?.message).not.toContain("127.0.0.1:11434")
    expect(res503.error?.message).not.toContain("qdrant:6333")

    // 504 returns retryable timeout state
    jest.spyOn(ApiClient, "request").mockRejectedValueOnce(
      new ApiError(504, "Gateway Timeout", {
        detail: "Specialist agent.security.threat_hunting exceeded 45s budget",
      })
    )
    const res504 = await submitInvestigationTaskProvisional({
      title: "Test 504 handling",
      summary: "Submit valid payload to verify 504 timeout classification.",
      target_agents: ["agent.security.threat_hunting"],
    })
    expect(res504.httpStatus).toBe(504)
    expect(res504.error?.category).toBe("timeout")
    expect(res504.error?.retryable).toBe(true)
  })

  it("normalizes partial failures, empty results, and fails closed on unauthorized action_authorization_granted=true or forbidden keys", () => {
    // Reject registered agent claiming action authorization
    expect(
      normalizeRegisteredAgentsResult({
        agents: [
          {
            agent_id: "agent.security.triage",
            status: "available",
            advisory_only: true,
            action_authorization_granted: true,
          },
        ],
      })
    ).toBeNull()

    // Reject specialist payload with forbidden secret key
    expect(
      normalizeSpecialistTaskResult({
        request_id: "req-1",
        investigation_id: "inv-1",
        agent_id: "agent.security.triage",
        task_type: "alert_triage",
        status: "completed",
        evidence_sufficiency: "sufficient",
        advisory_only: true,
        action_authorization_granted: false,
        api_key: "sk-must-reject",
      })
    ).toBeNull()

    // Normalize valid partial-failure investigation accurately
    const partial = normalizeMultiAgentInvestigationRecord({
      investigation_id: "inv-partial-01",
      request_id: "req-partial-01",
      tenant_id: "tenant-alpha",
      title: "Multi-specialist alert triage",
      status: "completed",
      advisory_only: true,
      action_authorization_granted: false,
      requested_agents: ["agent.security.triage", "agent.security.threat_intel"],
      specialist_results: [
        {
          schema_version: "1.0.0",
          request_id: "req-partial-01",
          investigation_id: "inv-partial-01",
          agent_id: "agent.security.triage",
          task_type: "alert_triage",
          tenant_id: "tenant-alpha",
          status: "completed",
          evidence_sufficiency: "sufficient",
          advisory_only: true,
          action_authorization_granted: false,
          summary: "Observed 1 high-severity authentication anomaly.",
          observed_events: [
            {
              finding_kind: "observed_event",
              evidence_ref: "event:evt-01",
              event_id: "evt-01",
              tenant_id: "tenant-alpha",
              sanitized_summary: "Repeated failed SSH login on host-01",
            },
          ],
          suspected_behaviors: [],
          ioc_findings: [],
          mitre_context: [],
          evidence_refs_used: ["event:evt-01"],
          duration_ms: 42,
        },
        {
          schema_version: "1.0.0",
          request_id: "req-partial-01",
          investigation_id: "inv-partial-01",
          agent_id: "agent.security.threat_intel",
          task_type: "threat_intel_investigation",
          tenant_id: "tenant-alpha",
          status: "unavailable",
          evidence_sufficiency: "unavailable",
          advisory_only: true,
          action_authorization_granted: false,
          summary: "SHOULD_BE_DROPPED_ON_UNAVAILABLE",
          error: {
            category: "dependency_unavailable",
            code: "ti_offline",
            message: "Threat intelligence enrichment provider unavailable",
            retryable: true,
          },
          duration_ms: 15,
        },
      ],
    })

    expect(partial).not.toBeNull()
    expect(partial?.status).toBe("partial_failure")
    expect(partial?.classification).toBe("partial_failure")
    expect(partial?.partial_failure.is_partial_failure).toBe(true)
    expect(partial?.partial_failure.completed_count).toBe(1)
    expect(partial?.partial_failure.unavailable_count).toBe(1)
    expect(partial?.partial_failure.unavailable_agent_ids).toEqual([
      "agent.security.threat_intel",
    ])
    // Unavailable specialist summary discarded fail-closed
    expect(partial?.specialist_results[1]?.summary).toBeNull()

    // Empty investigation vs no-result distinction
    const emptySummary = computePartialFailureSummary([], "completed")
    expect(classifyInvestigationOutcome("completed", [], emptySummary, null)).toBe("no_result")
    expect(
      classifyInvestigationOutcome("completed", [], emptySummary, "No matching evidence found.")
    ).toBe("empty_result")
    expect(classifyInvestigationOutcome("running", [], emptySummary, null)).toBe("in_progress")
  })

  it("strips investigationId and agentId query parameters on explicit Sign Out redirect", () => {
    expect(
      sanitizePostLogoutRedirectPath(
        "/investigations?investigationId=inv-alpha-01&agent_id=agent.security.triage"
      )
    ).toBe("/investigations")
    expect(sanitizePostLogoutRedirectPath("/agents?agentId=agent.security.ioc")).toBe("/agents")
  })
})
