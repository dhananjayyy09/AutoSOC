import fs from "fs"
import path from "path"
import React from "react"
import { render, screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import {
  MAX_INVESTIGATION_DETECTIONS,
  STRICT_ASCII_ID_RE,
  classifyAgentHttpError,
  containsInlineSecret,
  validateInvestigationTaskSubmission,
} from "@/lib/agents-api"
import { ApiError } from "@/lib/api"
import { classifyApiFailure } from "@/hooks/error-classification"
import { MultiAgentInvestigationsDashboard } from "@/features/investigations/multi-agent-investigations-dashboard"
import type { MultiAgentInvestigationRecord } from "@/types"

const mockUseAuth = jest.fn()
jest.mock("@/features/auth", () => ({
  useAuth: () => mockUseAuth(),
}))

const CANONICAL_CORRELATION_PATTERN = "^[A-Za-z0-9][A-Za-z0-9._:-]{1,63}$"

function authFor(userId: string, tenantId: string) {
  return {
    user: {
      user_id: userId,
      username: userId,
      email: `${userId}@autosoc.local`,
      role: "analyst",
      tenant_id: tenantId,
    },
    status: "authenticated",
    lastUnauthenticatedReason: null,
    canMutateAlertsAndIncidents: true,
  }
}

function listSourceFiles(dir: string): string[] {
  const results: string[] = []
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name)
    if (entry.isDirectory()) {
      if (entry.name === "__tests__" || entry.name === "node_modules") continue
      results.push(...listSourceFiles(full))
    } else if (/\.(ts|tsx)$/.test(entry.name)) {
      results.push(full)
    }
  }
  return results
}

describe("Days 131–133 — Optional Detections/MITRE Inputs, Correlation ID Parity & 429/504 Classification [STATIC / MOCKED / FIXTURE]", () => {
  beforeEach(() => {
    jest.restoreAllMocks()
    mockUseAuth.mockReturnValue(authFor("usr-alpha-131", "tenant-alpha"))
  })

  it("[STATIC] enforces canonical correlation ID regex across ALL frontend/src files (incl. error-classification.ts)", () => {
    const srcRoot = path.resolve(__dirname, "..")
    const files = listSourceFiles(srcRoot)
    const defRe = /(?:VALID_CORRELATION_ID_RE|STRICT_ASCII_ID_RE)\s*=\s*\/([^/\n]+)\/[gimsuy]*/g
    const found: Record<string, string> = {}
    const divergent: Record<string, string> = {}

    for (const file of files) {
      const content = fs.readFileSync(file, "utf8")
      let match: RegExpExecArray | null
      while ((match = defRe.exec(content)) !== null) {
        const rel = path.relative(srcRoot, file).replace(/\\/g, "/")
        found[rel] = match[1]
        if (match[1] !== CANONICAL_CORRELATION_PATTERN) {
          divergent[rel] = match[1]
        }
      }
    }

    expect(found["lib/api.ts"]).toBe(CANONICAL_CORRELATION_PATTERN)
    expect(found["lib/agents-api.ts"]).toBe(CANONICAL_CORRELATION_PATTERN)
    expect(found["hooks/error-classification.ts"]).toBe(CANONICAL_CORRELATION_PATTERN)
    expect(divergent).toEqual({})
  })

  it("validates correlation ID edge cases consistently across api.ts, agents-api.ts, and error-classification.ts", () => {
    const validIds = ["ab", "trace:d131-ok", "req_123.abc:01", "A".repeat(64)]
    for (const cid of validIds) {
      expect(STRICT_ASCII_ID_RE.test(cid)).toBe(true)
      const classified = classifyApiFailure(
        new ApiError(500, "Internal Server Error", { message: "err" }, cid)
      )
      expect(classified.correlationId).toBe(cid)
    }

    const invalidIds = [
      "a",
      ".leading",
      "-leading",
      "_leading",
      ":leading",
      "A".repeat(65),
      "bad unicode \u00e9",
      "crlf\r\ninjection",
      "has space",
      "path/slash",
    ]
    for (const bad of invalidIds) {
      expect(STRICT_ASCII_ID_RE.test(bad)).toBe(false)
      const classified = classifyApiFailure(
        new ApiError(500, "Internal Server Error", { message: "err" }, bad)
      )
      expect(classified.correlationId).toBeUndefined()
    }
  })

  it("validates payload.detections, technique_ids, and tactic_ids strictly and rejects tenant_id/unknown fields", () => {
    expect(MAX_INVESTIGATION_DETECTIONS).toBe(100)

    const valid = validateInvestigationTaskSubmission({
      title: "Detection triage check",
      summary: "Validate structured detection and MITRE IDs.",
      target_agents: ["agent.security.log_analysis"],
      payload: {
        detections: [
          {
            detection_id: "det-d131-01",
            rule_id: "DET-AUTH-001",
            status: "open",
            summary: "Multiple failed SSH logins detected.",
            mitre_techniques: ["T1110", "T1078.001"],
            evidence_event_ids: ["evt-101"],
          },
        ],
        technique_ids: ["T1110", "T1078.001"],
        tactic_ids: ["TA0006", "TA0001"],
      },
    })
    expect(valid.ok).toBe(true)
    if (valid.ok) {
      expect(valid.payload.payload?.detections).toHaveLength(1)
      expect(valid.payload.payload?.technique_ids).toEqual(["T1110", "T1078.001"])
      expect(valid.payload.payload?.tactic_ids).toEqual(["TA0006", "TA0001"])
    }

    // Legacy empty submission omits payload
    const legacy = validateInvestigationTaskSubmission({
      title: "Legacy check",
      summary: "No optional payload fields.",
      target_agents: ["agent.security.triage"],
    })
    expect(legacy.ok).toBe(true)
    if (legacy.ok) expect("payload" in legacy.payload).toBe(false)

    // Reject tenant_id override, unknown field, invalid MITRE format, credential URI, >100 rows
    expect(
      validateInvestigationTaskSubmission({
        title: "Det tenant spoof",
        summary: "Must reject tenant_id inside detection.",
        target_agents: ["agent.security.log_analysis"],
        payload: {
          detections: [{ detection_id: "det-1", tenant_id: "tenant-beta" } as unknown as Record<string, never>],
        },
      }).ok
    ).toBe(false)

    expect(
      validateInvestigationTaskSubmission({
        title: "Det extra field",
        summary: "Must reject unknown key inside detection.",
        target_agents: ["agent.security.log_analysis"],
        payload: {
          detections: [{ detection_id: "det-1", surprise: true } as unknown as Record<string, never>],
        },
      }).ok
    ).toBe(false)

    expect(
      validateInvestigationTaskSubmission({
        title: "Bad MITRE",
        summary: "Must reject invalid MITRE ID in detection.",
        target_agents: ["agent.security.log_analysis"],
        payload: { detections: [{ detection_id: "det-1", mitre_techniques: ["INVALID"] }] },
      }).ok
    ).toBe(false)

    expect(
      validateInvestigationTaskSubmission({
        title: "Det secret leak",
        summary: "Must reject credential URI in detection summary.",
        target_agents: ["agent.security.log_analysis"],
        payload: {
          detections: [{ detection_id: "det-1", summary: "postgresql://u:SynthPass9@db/app" }],
        },
      }).ok
    ).toBe(false)

    expect(
      validateInvestigationTaskSubmission({
        title: "Det overflow",
        summary: "Must reject >100 detection entries.",
        target_agents: ["agent.security.log_analysis"],
        payload: {
          detections: Array.from({ length: 101 }, (_, i) => ({ detection_id: `det-${i + 1}` })),
        },
      }).ok
    ).toBe(false)
  })

  it("distinguishes HTTP 429 Retry-After, HTTP 504 timeout, and ordinary HTTP 500 error cleanly", () => {
    const err429 = classifyAgentHttpError(
      new ApiError(429, "Too Many Requests", { detail: "Rate limit exceeded" }, "trace:d133-429-ok", "resource", 37)
    )
    expect(err429.kind).toBe("rate_limited")
    expect(err429.httpStatus).toBe(429)
    expect(err429.retryable).toBe(true)
    expect(err429.retryAfterSeconds).toBe(37)
    expect(err429.correlationId).toBe("trace:d133-429-ok")
    expect(err429.message).toMatch(/Wait 37s/i)

    const err504 = classifyAgentHttpError(
      new ApiError(504, "Gateway Timeout", { detail: "Execution timed out" }, "trace:d133-504-ok")
    )
    expect(err504.kind).toBe("timeout")
    expect(err504.httpStatus).toBe(504)
    expect(err504.retryable).toBe(true)
    expect(err504.correlationId).toBe("trace:d133-504-ok")

    const err500 = classifyAgentHttpError(
      new ApiError(500, "Internal Server Error", { detail: "Unexpected failure" }, "trace:d133-500-ok")
    )
    expect(err500.kind).not.toBe("rate_limited")
    expect(err500.kind).not.toBe("timeout")
    expect(err500.httpStatus).toBe(500)
    expect(err500.correlationId).toBe("trace:d133-500-ok")
  })

  it("submits optional detections, technique_ids, and tactic_ids from UI and clears them on tenant switch", async () => {
    const user = userEvent.setup()
    const captured: unknown[] = []
    const okRecord: MultiAgentInvestigationRecord = {
      investigation_id: "inv-d132-det",
      request_id: "req-d132-det",
      correlation_id: "corr-d132-det",
      tenant_id: "tenant-alpha",
      title: "Detection UI submission",
      status: "completed",
      classification: "empty_result",
      advisory_only: true,
      action_authorization_granted: false,
      alert_id: null,
      incident_id: null,
      requested_agents: ["agent.security.triage"],
      specialist_results: [],
      partial_failure: {
        is_partial_failure: false,
        total_specialists: 1,
        completed_count: 1,
        empty_count: 1,
        unavailable_count: 0,
        failed_count: 0,
        timed_out_count: 0,
        rejected_count: 0,
        failed_agent_ids: [],
        unavailable_agent_ids: [],
        missing_agent_ids: [],
      },
      summary: null,
      error: null,
      created_at: null,
      updated_at: null,
      completed_at: null,
    }

    const { rerender } = render(
      <MultiAgentInvestigationsDashboard
        agentsFetcher={async () => ({
          supported: true,
          httpStatus: 200,
          agents: [],
          enabled: true,
          diagnostic_code: "ok",
          message: "ok",
          checked_at: "2027-01-01T15:00:00Z",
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
        submitter={async (payload) => {
          captured.push(payload)
          return {
            supported: true,
            httpStatus: 200,
            ok: true,
            investigation: okRecord,
            validation_errors: [],
            accepted_async: false,
            correlation_id: "corr-d132-det",
            error: null,
          }
        }}
      />
    )

    await waitFor(() =>
      expect(screen.getByRole("button", { name: /Run Advisory Investigation/i })).toBeEnabled()
    )
    await user.type(screen.getByLabelText(/Investigation Title/i), "UI Detection Submit")
    await user.type(
      screen.getByLabelText(/Investigation Scope Summary/i),
      "Submit optional detection and MITRE inputs."
    )
    await user.click(screen.getByText(/Structured Payload Inputs/i))
    await user.click(screen.getByRole("button", { name: "Add Detection" }))
    await user.type(screen.getByLabelText("Detection 1 ID"), "det-ui-1")
    await user.type(screen.getByLabelText("Detection 1 Rule ID"), "DET-AUTH-001")
    await user.type(screen.getByLabelText("Detection 1 MITRE Techniques"), "T1110, T1078.001")
    await user.type(screen.getByLabelText("Detection 1 Evidence Event IDs"), "evt-101")
    await user.type(screen.getByLabelText("Detection 1 Summary"), "Repeated SSH auth failures.")
    await user.type(screen.getByLabelText(/Payload MITRE Technique IDs/i), "T1110")
    await user.type(screen.getByLabelText(/Payload MITRE Tactic IDs/i), "TA0006")

    await user.click(screen.getByRole("button", { name: /Run Advisory Investigation/i }))
    await waitFor(() => expect(captured).toHaveLength(1))
    expect(captured[0]).toMatchObject({
      payload: {
        detections: [
          {
            detection_id: "det-ui-1",
            rule_id: "DET-AUTH-001",
            mitre_techniques: ["T1110", "T1078.001"],
            evidence_event_ids: ["evt-101"],
            summary: "Repeated SSH auth failures.",
          },
        ],
        technique_ids: ["T1110"],
        tactic_ids: ["TA0006"],
      },
    })

    // Tenant switch clears all newly added optional fields
    mockUseAuth.mockReturnValue(authFor("usr-beta-131", "tenant-beta"))
    rerender(
      <MultiAgentInvestigationsDashboard
        agentsFetcher={async () => ({
          supported: true,
          httpStatus: 200,
          agents: [],
          enabled: true,
          diagnostic_code: "ok",
          message: "ok",
          checked_at: "2027-01-01T15:00:00Z",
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
      />
    )
    await waitFor(() =>
      expect(screen.queryByLabelText("Detection 1 ID")).not.toBeInTheDocument()
    )
    expect(screen.getByLabelText(/Payload MITRE Technique IDs/i)).toHaveValue("")
    expect(screen.getByLabelText(/Payload MITRE Tactic IDs/i)).toHaveValue("")
  }, 20_000)

  it("blocks URI-INGRESS-DELIM-131 delimiter-in-password credential URIs without benign false positives", () => {
    const canary = "Ci131FeDelimSecret99"
    const enc = (value: string, passes: number): string => {
      let out = value
      for (let i = 0; i < passes; i += 1) out = encodeURIComponent(out)
      return out
    }
    const blocked = [
      `postgresql://svc:${canary} word@db.internal:5432/autosoc`,
      enc(`postgresql://svc:${canary} word@db.internal:5432/autosoc`, 1),
      enc(`postgresql://svc:${canary}#frag@db.internal:5432/autosoc`, 1),
      enc(`postgresql://svc:${canary}/dir@db.internal:5432/autosoc`, 1),
      enc(`postgresql://svc:${canary}?x=1@db.internal:5432/autosoc`, 1),
      enc(`postgresql://svc:${canary}\nx@db.internal:5432/autosoc`, 1),
      enc(`postgresql://svc:${canary}#frag@db.internal:5432/autosoc`, 2),
      enc(`postgresql://svc:${canary}/dir@db.internal:5432/autosoc`, 3),
      enc(`postgresql://svc:${canary}?x=1@db.internal:5432/autosoc`, 4),
      enc(`postgresql://svc:päss_${canary}@db.internal:5432/autosoc`, 1),
      enc(`https://svc:${canary}#frag@example.com/a`, 1),
      enc(`https://svc:${canary} word@example.com/a`, 1),
    ]
    for (const sample of blocked) {
      expect(containsInlineSecret(sample)).toBe(true)
    }
    const allowed = [
      "https://example.com/status?ok=1",
      "curated://d131/alpha/playbook",
      "not_a_uri_%ZZ_%2_trailing",
      "100%25 verified",
      "alice@example.com",
      "postgresql://db.internal:5432/autosoc",
      "postgresql://db.internal:5432/autosoc contact alice@example.com",
      "https://example.com:8443/path email alice@example.com",
    ]
    for (const sample of allowed) {
      expect(containsInlineSecret(sample)).toBe(false)
    }
  })
})
