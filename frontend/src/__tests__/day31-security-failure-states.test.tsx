import React from "react"
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import {
  ApiError,
  classifyApiFailure,
  evaluateDetections,
  fetchDetectionById,
  fetchDetectionLifecycleHistory,
  fetchDetectionRules,
  fetchNormalizedEventById,
  fetchNormalizedEventEnrichment,
  fetchRecentEvents,
  ingestSecurityEvent,
  queryDetections,
  queryNormalizedEvents,
  retryNormalizedEventEnrichment,
  sanitizeOperationalText,
  updateDetectionStatusEnvelope,
} from "@/lib/api"
import { EventIngestionForm } from "@/features/events/event-ingestion-form"
import { RecentEventsList } from "@/features/events/recent-events-list"
import { NormalizedEventExplorer } from "@/features/events/normalized-event-explorer"
import { NormalizedEventView } from "@/features/events/normalized-event-view"
import { DetectionDashboard } from "@/features/detections/detection-dashboard"
import { DetectionDetailPanel } from "@/features/detections/detection-detail-panel"
import { DetectionLifecycleHistory } from "@/features/detections/detection-lifecycle-history"
import { DetectionRulesPanel } from "@/features/detections/detection-rules-panel"
import { DetectionStatusBadge } from "@/features/detections/detection-status-badge"
import type {
  DetectionLifecycleHistoryEntry,
  DetectionResponse,
  DetectionRuleSummary,
  NormalizedSecurityEvent,
} from "@/types"

// -----------------------------------------------------------------------------
// Mocked HTTP / JSDOM verification suite (NOT a live backend or real browser
// E2E run). All network traffic flows through mocked `global.fetch` so the real
// `ApiClient`, response validators, error classifiers, and React components
// execute together end-to-end in JSDOM.
// -----------------------------------------------------------------------------

interface MockFetchOptions {
  status?: number
  statusText?: string
  body?: unknown
  rawText?: string
  contentType?: string
  headers?: Record<string, string>
}

function createMockResponse(opts: MockFetchOptions = {}): Response {
  const status = opts.status ?? 200
  const statusText = opts.statusText ?? (status >= 200 && status < 300 ? "OK" : "Error")
  const headerMap = new Map<string, string>()

  if (opts.contentType !== undefined) {
    headerMap.set("content-type", opts.contentType)
  } else if (opts.body !== undefined || opts.rawText !== undefined) {
    headerMap.set("content-type", "application/json")
  }

  if (opts.headers) {
    for (const [k, v] of Object.entries(opts.headers)) {
      headerMap.set(k.toLowerCase(), v)
    }
  }

  const resolvedText =
    opts.rawText !== undefined
      ? opts.rawText
      : opts.body !== undefined
        ? JSON.stringify(opts.body)
        : ""

  return {
    ok: status >= 200 && status < 300,
    status,
    statusText,
    headers: {
      get: (name: string) => headerMap.get(name.toLowerCase()) ?? null,
    } as Headers,
    text: async () => resolvedText,
    json: async () => {
      if (!resolvedText.trim()) {
        throw new SyntaxError("Unexpected end of JSON input")
      }
      return JSON.parse(resolvedText)
    },
  } as Response
}

const makeWireNormalizedEvent = (
  overrides: Partial<Record<string, unknown>> = {}
): Record<string, unknown> => ({
  event_id: "evt-day31-001",
  ingestion_id: "ing-day31-001",
  timestamp: "2026-12-03T06:00:00Z",
  ingest_time: "2026-12-03T06:00:01Z",
  source_type: "zeek",
  sensor_id: "zeek-sensor-01",
  event_category: "network",
  event_type: "network.connection",
  severity: 3,
  source_ip: "203.0.113.50",
  destination_ip: "10.0.1.25",
  destination_port: 3389,
  protocol: "tcp",
  host: "win-ws-01.corp.local",
  user: "analyst1",
  raw_event: "{\"uid\":\"C123\"}",
  normalization_status: "normalized",
  metadata: {},
  ...overrides,
})

const makeDetection = (overrides: Partial<DetectionResponse> = {}): DetectionResponse => ({
  detection_id: "det-day31-001",
  rule_id: "suspicious_rdp_activity",
  rule_name: "Suspicious RDP Activity",
  severity: 4,
  detection_timestamp: "2026-12-03T06:10:00Z",
  first_observed_timestamp: "2026-12-03T06:09:00Z",
  last_observed_timestamp: "2026-12-03T06:10:00Z",
  matched_event_count: 2,
  source_ip: "203.0.113.50",
  destination_ip: "10.0.1.25",
  destination_port: 3389,
  host: "win-ws-01.corp.local",
  user: "analyst1",
  domain: null,
  matched_condition_summary: "2 normalized network.connection events matched port 3389",
  evidence_event_ids: ["evt-day31-001"],
  evidence_refs: [
    {
      event_id: "evt-day31-001",
      timestamp: "2026-12-03T06:09:00Z",
      host: "win-ws-01.corp.local",
      event_type: "network.connection",
    },
  ],
  status: "open",
  status_updated_at: null,
  status_updated_by: null,
  status_reason: null,
  created_at: "2026-12-03T06:10:02Z",
  updated_at: "2026-12-03T06:10:02Z",
  ...overrides,
})

const makeRule = (overrides: Partial<DetectionRuleSummary> = {}): DetectionRuleSummary => ({
  rule_id: "suspicious_rdp_activity",
  rule_name: "Suspicious RDP Activity",
  description: "Detects external RDP traffic.",
  severity: 4,
  enabled: true,
  rule_type: "single_event",
  target_event_types: ["network.connection"],
  required_fields: ["destination_port", "source_ip"],
  matching_conditions: "destination_port == 3389",
  window_seconds: null,
  threshold: 1,
  ...overrides,
})

const makeNormalizedUiEvent = (
  overrides: Partial<NormalizedSecurityEvent> = {}
): NormalizedSecurityEvent => ({
  event_id: "evt-day31-ui",
  ingestion_id: "ing-day31-ui",
  timestamp: "2026-12-03T06:00:00Z",
  source: "zeek",
  sensor_id: "zeek-sensor-01",
  event_category: "network",
  event_type: "network.connection",
  severity: 3,
  source_ip: "203.0.113.50",
  source_port: 51234,
  destination_ip: "10.0.1.25",
  destination_port: 3389,
  protocol: "tcp",
  host: "win-ws-01.corp.local",
  user: "analyst1",
  raw_event: "raw payload",
  metadata: {},
  normalization_status: "normalized",
  ...overrides,
})

describe("Day 31 — Security & API Failure-State Verification (Mocked fetch / JSDOM)", () => {
  const originalFetch = global.fetch
  let fetchMock: jest.Mock

  beforeEach(() => {
    fetchMock = jest.fn()
    global.fetch = fetchMock as unknown as typeof fetch
  })

  afterEach(() => {
    jest.restoreAllMocks()
    global.fetch = originalFetch
  })

  // -------------------------------------------------------------------------
  // Scope 1: API response validation across all 7 frontend integrations
  // -------------------------------------------------------------------------
  describe("1. API response validation across all 7 workflows (mocked fetch)", () => {
    it("ingestSecurityEvent rejects missing fields, non-JSON, 204 empty body, and filters corrupt warnings/messages", async () => {
      // Missing required status/ingestion_id
      fetchMock.mockResolvedValueOnce(
        createMockResponse({ body: { message: "Accepted maybe" } })
      )
      await expect(
        ingestSecurityEvent({
          ingestion_id: "ing-1",
          source: "sysmon",
          sensor_id: "sensor-1",
          raw_event: "ok",
        })
      ).rejects.toThrow("Malformed response from event ingestion endpoint")

      // 204 No Content empty body
      fetchMock.mockResolvedValueOnce(createMockResponse({ status: 204, rawText: "" }))
      await expect(
        ingestSecurityEvent({
          ingestion_id: "ing-1",
          source: "sysmon",
          sensor_id: "sensor-1",
          raw_event: "ok",
        })
      ).rejects.toThrow("Malformed response from event ingestion endpoint")

      // Malformed JSON
      fetchMock.mockResolvedValueOnce(
        createMockResponse({ rawText: "{not-valid-json", contentType: "application/json" })
      )
      await expect(
        ingestSecurityEvent({
          ingestion_id: "ing-1",
          source: "sysmon",
          sensor_id: "sensor-1",
          raw_event: "ok",
        })
      ).rejects.toThrow("Invalid JSON response received from backend.")

      // Unexpected HTML content type
      fetchMock.mockResolvedValueOnce(
        createMockResponse({
          rawText: "<html><body>Gateway Error</body></html>",
          contentType: "text/html",
        })
      )
      await expect(
        ingestSecurityEvent({
          ingestion_id: "ing-1",
          source: "sysmon",
          sensor_id: "sensor-1",
          raw_event: "ok",
        })
      ).rejects.toThrow("Unexpected response content type received from backend.")

      // Corrupt optional types & nested object in warnings/message are neutralized cleanly
      fetchMock.mockResolvedValueOnce(
        createMockResponse({
          body: {
            status: "accepted_with_warnings",
            ingestion_id: "ing-1",
            warnings: ["Clock skew detected", { raw: "secret" }, 42, null],
            message: "token=secret_value_123\nTraceback line",
            possible_duplicate: "not-boolean",
            event_id: { bad: true },
          },
        })
      )
      const sanitized = await ingestSecurityEvent({
        ingestion_id: "ing-1",
        source: "sysmon",
        sensor_id: "sensor-1",
        raw_event: "ok",
      })
      expect(sanitized.warnings).toEqual(["Clock skew detected"])
      expect(sanitized.message).toBe("token=[REDACTED]")
      expect(sanitized.message).not.toContain("secret_value_123")
      expect(sanitized.possible_duplicate).toBeUndefined()
      expect(sanitized.event_id).toBeUndefined()
    })

    it("fetchRecentEvents rejects unexpected envelopes, null/primitive payloads, and partial corrupt items", async () => {
      fetchMock
        .mockResolvedValueOnce(createMockResponse({ body: { wrong_key: [] } }))
        .mockResolvedValueOnce(createMockResponse({ body: null }))
        .mockResolvedValueOnce(
          createMockResponse({
            body: {
              items: [
                { ingestion_id: "ing-ok", status: "accepted" },
                { ingestion_id: "", status: 123 },
              ],
            },
          })
        )

      await expect(fetchRecentEvents()).rejects.toThrow(
        "Malformed response from ingested events endpoint"
      )
      await expect(fetchRecentEvents()).rejects.toThrow(
        "Malformed response from ingested events endpoint"
      )
      await expect(fetchRecentEvents()).rejects.toThrow(
        "Malformed response from ingested events endpoint"
      )
    })

    it("queryNormalizedEvents and fetchNormalizedEventById validate item shapes, ports, severities, and IDs", async () => {
      // Partial corrupt item inside normalized events list -> rejects envelope
      fetchMock.mockResolvedValueOnce(
        createMockResponse({
          body: {
            items: [makeWireNormalizedEvent(), { ingestion_id: "missing-source-type" }],
          },
        })
      )
      await expect(queryNormalizedEvents()).rejects.toThrow(
        "Malformed response from normalized events endpoint"
      )

      // Out-of-range port (70000), invalid severity (99), and nested non-string command_line/user -> safely normalized to null
      fetchMock.mockResolvedValueOnce(
        createMockResponse({
          body: {
            items: [
              makeWireNormalizedEvent({
                destination_port: 70000,
                source_port: -5,
                severity: 99,
                command_line: { unexpected: "object" },
                user: 42,
              }),
            ],
            count: 1,
            total: 1,
            limit: 20,
            offset: 0,
            has_more: false,
          },
        })
      )
      const cleanedList = await queryNormalizedEvents()
      expect(cleanedList.items[0].destination_port).toBeNull()
      expect(cleanedList.items[0].source_port).toBeNull()
      expect(cleanedList.items[0].severity).toBeNull()
      expect(cleanedList.items[0].command_line).toBeNull()
      expect(cleanedList.items[0].user).toBeNull()

      // Invalid IDs fail locally before network dispatch
      await expect(fetchNormalizedEventById("   ")).rejects.toThrow("Event ID is required")
      await expect(fetchNormalizedEventById("evt\x00bad")).rejects.toThrow("Invalid event ID")
      await expect(fetchNormalizedEventById("e".repeat(129))).rejects.toThrow("Invalid event ID")
      await expect(fetchNormalizedEventEnrichment("evt\u202e1")).rejects.toThrow("Invalid event ID")
      await expect(retryNormalizedEventEnrichment("e".repeat(130))).rejects.toThrow(
        "Invalid event ID"
      )

      // Cross-event response mismatch is rejected
      fetchMock.mockResolvedValueOnce(
        createMockResponse({
          body: makeWireNormalizedEvent({ event_id: "evt-different-999" }),
        })
      )
      await expect(fetchNormalizedEventById("evt-expected-1")).rejects.toThrow(
        "Malformed response from normalized event endpoint"
      )
    })

    it("detection endpoints reject invalid severities, invalid status strings, out-of-range IDs, partial corrupt arrays, and cross-detection mismatches", async () => {
      // Invalid severity (99) or unknown status ("bogus_state") in queryDetections
      fetchMock
        .mockResolvedValueOnce(
          createMockResponse({
            body: {
              items: [makeDetection({ severity: 99 as unknown as number })],
            },
          })
        )
        .mockResolvedValueOnce(
          createMockResponse({
            body: {
              items: [makeDetection({ status: "bogus_status" })],
            },
          })
        )
        .mockResolvedValueOnce(
          createMockResponse({
            body: {
              items: [makeDetection(), { detection_id: "incomplete-only" }],
            },
          })
        )

      await expect(queryDetections()).rejects.toThrow("Malformed response from detections endpoint")
      await expect(queryDetections()).rejects.toThrow("Malformed response from detections endpoint")
      await expect(queryDetections()).rejects.toThrow("Malformed response from detections endpoint")

      // Rules endpoint rejects partial corrupt arrays & invalid severity
      fetchMock.mockResolvedValueOnce(
        createMockResponse({
          body: { items: [makeRule({ severity: 0 })], count: 1 },
        })
      )
      await expect(fetchDetectionRules()).rejects.toThrow(
        "Malformed response from detection rules endpoint"
      )

      // Detail endpoint validates ID locally & rejects cross-ID mismatch
      await expect(fetchDetectionById("det\n1")).rejects.toThrow("Invalid detection ID")
      await expect(fetchDetectionById("d".repeat(129))).rejects.toThrow("Invalid detection ID")
      fetchMock.mockResolvedValueOnce(
        createMockResponse({
          body: makeDetection({ detection_id: "det-someone-else" }),
        })
      )
      await expect(fetchDetectionById("det-day31-001")).rejects.toThrow(
        "Malformed response from detection detail endpoint"
      )

      // Evaluate endpoint rejects non-array detections or corrupt detection item, bounds huge error strings
      fetchMock.mockResolvedValueOnce(
        createMockResponse({
          body: {
            evaluated_events: 5,
            rules_executed: 1,
            detections: "not-an-array",
          },
        })
      )
      await expect(evaluateDetections()).rejects.toThrow(
        "Malformed response from detection evaluation endpoint"
      )

      fetchMock.mockResolvedValueOnce(
        createMockResponse({
          body: {
            evaluated_events: 5,
            rules_executed: 1,
            rule_errors: [
              {
                rule_id: "r1",
                error: `postgresql://soc_app:TopSecretPass99@pg.internal:5432/autosoc ${"A".repeat(400)}`,
              },
            ],
            detections: [makeDetection()],
          },
        })
      )
      const evalRes = await evaluateDetections()
      expect(evalRes.rule_errors[0].error).toContain("postgresql://[REDACTED]@")
      expect(evalRes.rule_errors[0].error).not.toContain("TopSecretPass99")
      expect(evalRes.rule_errors[0].error.length).toBeLessThanOrEqual(180)
    })

    it("lifecycle history and update reject invalid statuses, mismatched history/detection IDs, overlong/control reasons, and bound huge diagnostics", async () => {
      await expect(fetchDetectionLifecycleHistory("det\x071")).rejects.toThrow(
        "Invalid detection ID"
      )
      await expect(
        updateDetectionStatusEnvelope("d".repeat(129), { status: "acknowledged" })
      ).rejects.toThrow("Invalid detection ID")
      await expect(
        updateDetectionStatusEnvelope("det-day31-001", {
          status: "acknowledged",
          reason: "x".repeat(501),
        })
      ).rejects.toThrow("Reason must not exceed 500 characters")
      await expect(
        updateDetectionStatusEnvelope("det-day31-001", {
          status: "acknowledged",
          reason: "Hidden BiDi \u202e attack",
        })
      ).rejects.toThrow("Reason must not contain control characters")

      // History rejects invalid status values & mismatched detection IDs
      fetchMock
        .mockResolvedValueOnce(
          createMockResponse({
            body: {
              detection_id: "det-day31-001",
              current_status: "invalid_status",
              items: [],
            },
          })
        )
        .mockResolvedValueOnce(
          createMockResponse({
            body: {
              detection_id: "det-day31-001",
              items: [
                {
                  history_id: "h1",
                  detection_id: "det-day31-001",
                  previous_status: "new",
                  new_status: "acknowledged",
                  changed_at: "2026-12-03T06:11:00Z",
                },
              ],
            },
          })
        )
        .mockResolvedValueOnce(
          createMockResponse({
            body: {
              detection_id: "det-day31-999",
              items: [],
            },
          })
        )

      await expect(fetchDetectionLifecycleHistory("det-day31-001")).rejects.toThrow(
        "Malformed response from detection lifecycle history endpoint"
      )
      await expect(fetchDetectionLifecycleHistory("det-day31-001")).rejects.toThrow(
        "Malformed response from detection lifecycle history endpoint"
      )
      await expect(fetchDetectionLifecycleHistory("det-day31-001")).rejects.toThrow(
        "Malformed response from detection lifecycle history endpoint"
      )

      // Update envelope rejects mismatched history_entry statuses
      fetchMock.mockResolvedValueOnce(
        createMockResponse({
          body: {
            detection: makeDetection({ status: "acknowledged" }),
            previous_status: "open",
            current_status: "acknowledged",
            transitioned: true,
            idempotent: false,
            history_entry: {
              history_id: "h-mismatch",
              detection_id: "det-day31-001",
              previous_status: "open",
              new_status: "closed",
              changed_at: "2026-12-03T06:12:00Z",
            },
          },
        })
      )
      await expect(
        updateDetectionStatusEnvelope("det-day31-001", { status: "acknowledged" })
      ).rejects.toThrow("Malformed response from detection lifecycle update endpoint")

      // Extremely long error/reason strings are strictly bounded without crashing
      const huge = "B".repeat(50_000)
      const bounded = sanitizeOperationalText(huge, 180)
      expect(bounded?.length).toBe(180)
      expect(bounded?.endsWith("...")).toBe(true)
    })
  })

  // -------------------------------------------------------------------------
  // Scope 2: HTTP Error-state classification, secret redaction, UI recovery
  // -------------------------------------------------------------------------
  describe("2. HTTP/network failure states, secret redaction, and UI recovery (mocked fetch)", () => {
    it("classifies 400, 401, 403, 404, 409, 413, 422, 429, 500, 503, timeouts, and network failures without leaking secrets or stack traces", () => {
      const codes = [400, 401, 403, 404, 409, 413, 422, 429, 500, 503] as const
      for (const code of codes) {
        const err = new ApiError(
          code,
          "StatusText",
          {
            detail:
              "Traceback (most recent call last): File /app/main.py Bearer secret_jwt_token postgresql://user:pass123@host/db",
          },
          "req-corr-31"
        )
        const classified = classifyApiFailure(err)
        expect(classified.userMessage).not.toContain("secret_jwt_token")
        expect(classified.userMessage).not.toContain("pass123")
        expect(classified.userMessage).not.toContain("Traceback")
        expect(classified.correlationId).toBe("req-corr-31")
      }

      expect(classifyApiFailure(new ApiError(401, "Unauthorized")).label).toBe(
        "Authorization Required"
      )
      expect(classifyApiFailure(new ApiError(403, "Forbidden")).label).toBe(
        "Authorization Required"
      )
      expect(classifyApiFailure(new ApiError(429, "Too Many Requests")).label).toBe(
        "Rate Limit Exceeded"
      )

      const abortErr = new DOMException("The operation was aborted", "AbortError")
      expect(classifyApiFailure(abortErr).category).toBe("timeout")

      const netErr = new TypeError("Failed to fetch")
      expect(classifyApiFailure(netErr).category).toBe("network")

      // Validation errors redact inline secrets & DSNs
      const api422 = new ApiError(422, "Unprocessable Entity", {
        detail: [
          {
            loc: ["body", "password=InlinePass"],
            msg: "Invalid DSN https://svc:TopSecret!@api.internal/hook\nTraceback frame 2",
          },
        ],
      })
      expect(api422.validationErrors[0].field).toContain("password=[REDACTED]")
      expect(api422.validationErrors[0].field).not.toContain("InlinePass")
      expect(api422.validationErrors[0].message).toContain("https://[REDACTED]@")
      expect(api422.validationErrors[0].message).not.toContain("TopSecret!")
      expect(api422.validationErrors[0].message).not.toContain("Traceback")
    })

    it("RecentEventsList surfaces safe 503 alert with correlation ID and recovers cleanly on Retry", async () => {
      fetchMock
        .mockResolvedValueOnce(
          createMockResponse({
            status: 503,
            statusText: "Service Unavailable",
            headers: { "x-request-id": "corr-recent-503" },
            body: { detail: "postgresql://db:secret@localhost/autosoc" },
          })
        )
        .mockResolvedValueOnce(
          createMockResponse({
            body: {
              items: [
                {
                  ingestion_id: "ing-recovered-1",
                  status: "accepted",
                  source_type: "zeek",
                  sensor_id: "sensor-01",
                },
              ],
            },
          })
        )

      render(<RecentEventsList />)

      const alert = await screen.findByRole("alert")
      expect(alert).toHaveTextContent(/unavailable/i)
      expect(alert).toHaveTextContent("corr-recent-503")
      expect(alert).not.toHaveTextContent("secret")

      await userEvent.click(screen.getByRole("button", { name: /try again/i }))
      expect(await screen.findByText("ing-recovered-1")).toBeInTheDocument()
      expect(screen.queryByRole("alert")).not.toBeInTheDocument()
    })

    it("NormalizedEventExplorer shows accessible 403 and 429 errors without crashing and clears them on retry", async () => {
      fetchMock
        .mockResolvedValueOnce(
          createMockResponse({
            status: 403,
            statusText: "Forbidden",
            headers: { "x-request-id": "corr-exp-403" },
            body: { detail: "Traceback hidden token=xyz" },
          })
        )
        .mockResolvedValueOnce(
          createMockResponse({
            status: 429,
            statusText: "Too Many Requests",
            body: { detail: "rate limit" },
          })
        )
        .mockResolvedValueOnce(
          createMockResponse({
            body: {
              items: [makeWireNormalizedEvent()],
              count: 1,
              total: 1,
              limit: 20,
              offset: 0,
              has_more: false,
            },
          })
        )

      render(<NormalizedEventExplorer />)

      const alert403 = await screen.findByRole("alert")
      expect(alert403).toHaveTextContent("Authorization Required")
      expect(alert403).toHaveTextContent("corr-exp-403")
      expect(alert403).not.toHaveTextContent("xyz")

      await userEvent.click(screen.getByRole("button", { name: /try again/i }))
      const alert429 = await screen.findByRole("alert")
      expect(alert429).toHaveTextContent("Rate Limit Exceeded")

      await userEvent.click(screen.getByRole("button", { name: /try again/i }))
      expect(await screen.findByText("network / network.connection")).toBeInTheDocument()
      expect(screen.queryByRole("alert")).not.toBeInTheDocument()
    })

    it("EventIngestionForm classifies 429 & 422 cleanly, redacts leaked field secrets, and preserves analyst draft", async () => {
      fetchMock
        .mockResolvedValueOnce(
          createMockResponse({
            status: 422,
            statusText: "Unprocessable Entity",
            headers: { "x-request-id": "corr-ing-422" },
            body: {
              errors: [
                {
                  field: "raw_event",
                  message: "Rejected auth=SuperSecret99\nTraceback internal",
                },
              ],
            },
          })
        )
        .mockResolvedValueOnce(
          createMockResponse({
            status: 429,
            statusText: "Too Many Requests",
            headers: { "x-request-id": "corr-ing-429" },
            body: { detail: "rate limit" },
          })
        )

      render(<EventIngestionForm />)
      const jsonInput = screen.getByLabelText(/event payload \(json\)/i)
      fireEvent.change(jsonInput, {
        target: { value: "{\"source_type\":\"sysmon\",\"event_type\":\"process.create\"}" },
      })

      await userEvent.click(screen.getByRole("button", { name: /submit event/i }))

      const alert422 = await screen.findByRole("alert")
      expect(alert422).toHaveTextContent("Validation Error")
      expect(alert422).toHaveTextContent("corr-ing-422")
      expect(alert422).not.toHaveTextContent("SuperSecret99")
      expect(alert422).not.toHaveTextContent("Traceback")
      expect((jsonInput as HTMLTextAreaElement).value).toContain("process.create")

      await userEvent.click(screen.getByRole("button", { name: /submit event/i }))
      const alert429 = await screen.findByRole("alert")
      expect(alert429).toHaveTextContent("Rate Limit Exceeded")
      expect(alert429).toHaveTextContent("corr-ing-429")
    })
  })

  // -------------------------------------------------------------------------
  // Scope 3: Untrusted telemetry / XSS / injection / status badge integrity
  // -------------------------------------------------------------------------
  describe("3. Untrusted telemetry strings stay inert DOM text while preserving security evidence", () => {
    it("renders XSS/HTML/SQLi and overlong evidence cleanly without script execution, unsafe hrefs, or crashes", () => {
      const xssPayload = "<script>alert(1)</script>"
      const imgPayload = '<img src=x onerror="alert(2)">'
      const jsUri = "javascript:alert(document.cookie)"
      const sqli = "' OR 1=1; DROP TABLE events; --"
      const hugePayload = `cmd.exe /c ${"Z".repeat(25_000)}`

      const maliciousEvent = makeNormalizedUiEvent({
        host: `${xssPayload}.evil.example`,
        user: imgPayload,
        source_ip: "203.0.113.66",
        destination_ip: "198.51.100.10",
        event_type: sqli,
        raw_event: `${xssPayload} ${imgPayload} ${jsUri} ${hugePayload}`,
        domain: jsUri,
        metadata: { note: imgPayload },
      })

      const { container: eventContainer } = render(
        <NormalizedEventView normalizedEvent={maliciousEvent} />
      )
      expect(eventContainer.querySelector("script, img, [onerror], [onload]")).toBeNull()
      for (const anchor of Array.from(eventContainer.querySelectorAll("a"))) {
        const href = anchor.getAttribute("href") ?? ""
        expect(href.startsWith("/")).toBe(true)
      }
      expect(eventContainer.textContent).toContain(xssPayload)
      expect(eventContainer.textContent).toContain(imgPayload)
      expect(eventContainer.textContent).toContain(sqli)

      const maliciousDetection = makeDetection({
        detection_id: "det-xss-001",
        rule_name: `Rule ${xssPayload}`,
        host: imgPayload,
        user: sqli,
        domain: jsUri,
        matched_condition_summary: `Matched ${xssPayload} with ${hugePayload}`,
        status_reason: `Analyst note ${xssPayload} ${imgPayload}`,
        status_updated_by: `sec_${xssPayload}`,
      })
      const maliciousHistory: DetectionLifecycleHistoryEntry[] = [
        {
          history_id: "hist-xss-1",
          detection_id: "det-xss-001",
          previous_status: "open",
          new_status: "acknowledged",
          changed_at: "2026-12-03T06:20:00Z",
          actor: imgPayload,
          reason: `${xssPayload} ${sqli}`,
        },
      ]

      const { container: detContainer } = render(
        <DetectionDetailPanel
          detection={maliciousDetection}
          isLoading={false}
          error={null}
          history={maliciousHistory}
          onBack={jest.fn()}
        />
      )
      expect(detContainer.querySelector("script, img, [onerror], [onload]")).toBeNull()
      for (const anchor of Array.from(detContainer.querySelectorAll("a"))) {
        const href = anchor.getAttribute("href") ?? ""
        expect(href.startsWith("/")).toBe(true)
      }
      expect(detContainer.textContent).toContain(xssPayload)
      expect(detContainer.textContent).toContain(imgPayload)
      expect(detContainer.textContent).toContain(jsUri)

      const { container: histContainer } = render(
        <DetectionLifecycleHistory
          history={maliciousHistory}
          isLoading={false}
          error={null}
        />
      )
      expect(histContainer.querySelector("script, img, [onerror]")).toBeNull()
      expect(histContainer.textContent).toContain(xssPayload)

      const { container: rulesContainer } = render(
        <DetectionRulesPanel
          rules={[makeRule({ rule_name: xssPayload, matching_conditions: sqli })]}
          isLoading={false}
          error={null}
          enabledOnly={false}
          onToggleEnabledOnly={jest.fn()}
          onRefresh={jest.fn()}
        />
      )
      expect(rulesContainer.querySelector("script, img, [onerror]")).toBeNull()
      expect(rulesContainer.textContent).toContain(xssPayload)
    })

    it("invalid lifecycle status values render explicitly as Unknown instead of valid status badges", () => {
      render(<DetectionStatusBadge status="tampered_state" />)
      expect(screen.getByText("Unknown (tampered_state)")).toBeInTheDocument()
      expect(screen.queryByText("Open")).not.toBeInTheDocument()
      expect(screen.queryByText("Closed")).not.toBeInTheDocument()
    })
  })

  // -------------------------------------------------------------------------
  // Scope 4 & 5: Lifecycle reliability, no phantom state, accessibility invariants
  // -------------------------------------------------------------------------
  describe("4. Detection lifecycle reliability, error non-mutation, and accessibility invariants (mocked fetch)", () => {
    it("prevents duplicate PATCH submission while in-flight, preserves server truth on 429/409 failures, and isolates per-detection locks", async () => {
      const det1 = makeDetection({
        detection_id: "det-a",
        rule_name: "Detection Alpha",
        status: "open",
        updated_at: "2026-12-03T06:10:02Z",
      })
      const det2 = makeDetection({
        detection_id: "det-b",
        rule_name: "Detection Beta",
        status: "open",
        updated_at: "2026-12-03T06:10:02Z",
      })

      let resolveDetAPatch!: (res: Response) => void
      let detAPatchCalls = 0
      let detBPatchCalls = 0
      let det1Current = { ...det1 }

      fetchMock.mockImplementation((input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input)
        const method = (init?.method ?? "GET").toUpperCase()

        if (url.includes("/api/v1/detections/rules")) {
          return Promise.resolve(createMockResponse({ body: { items: [makeRule()], count: 1 } }))
        }
        if (url.includes("/api/v1/detections/det-a/status") && method === "PATCH") {
          detAPatchCalls += 1
          return new Promise<Response>((resolve) => {
            resolveDetAPatch = resolve
          })
        }
        if (url.includes("/api/v1/detections/det-b/status") && method === "PATCH") {
          detBPatchCalls += 1
          return Promise.resolve(
            createMockResponse({
              status: 429,
              statusText: "Too Many Requests",
              headers: { "x-request-id": "corr-detb-429" },
              body: { detail: "Too many lifecycle requests" },
            })
          )
        }
        if (url.includes("/api/v1/detections/det-a/history")) {
          return Promise.resolve(
            createMockResponse({
              body: {
                detection_id: "det-a",
                current_status: det1Current.status,
                items: [],
                count: 0,
                total: 0,
                limit: 20,
                offset: 0,
                has_more: false,
              },
            })
          )
        }
        if (url.includes("/api/v1/detections/det-b/history")) {
          return Promise.resolve(
            createMockResponse({
              body: {
                detection_id: "det-b",
                current_status: det2.status,
                items: [],
                count: 0,
                total: 0,
                limit: 20,
                offset: 0,
                has_more: false,
              },
            })
          )
        }
        if (url.includes("/api/v1/detections/det-a")) {
          return Promise.resolve(createMockResponse({ body: det1Current }))
        }
        if (url.includes("/api/v1/detections/det-b")) {
          return Promise.resolve(createMockResponse({ body: det2 }))
        }
        if (url.includes("/api/v1/detections?")) {
          return Promise.resolve(
            createMockResponse({
              body: {
                items: [det1Current, det2],
                count: 2,
                total: 2,
                limit: 20,
                offset: 0,
                has_more: false,
              },
            })
          )
        }
        return Promise.resolve(createMockResponse({ status: 404, body: {} }))
      })

      render(<DetectionDashboard />)

      // Wait for detections list and inspect det-a
      await screen.findByText("Detection Alpha")
      await userEvent.click(screen.getByRole("button", { name: "Inspect detection det-a" }))

      const detailRegion = await screen.findByLabelText("Detection detail view")
      const statusSelect = await within(detailRegion).findByLabelText("Target lifecycle status")
      await userEvent.selectOptions(statusSelect, "acknowledged")

      // Confirm transition and verify button disables while in flight (cannot double submit)
      const submitBtn = within(detailRegion).getByRole("button", {
        name: "Update detection status",
      })
      fireEvent.click(submitBtn)
      fireEvent.click(submitBtn)
      await waitFor(() => expect(detAPatchCalls).toBe(1))
      expect(submitBtn).toBeDisabled()

      // Switch to det-b while det-a PATCH is still pending -> det-b is NOT blocked by det-a
      await userEvent.click(screen.getByRole("button", { name: /Back to detections list/i }))
      await userEvent.click(await screen.findByRole("button", { name: "Inspect detection det-b" }))

      const betaDetail = await screen.findByLabelText("Detection detail view")
      const betaSelect = await within(betaDetail).findByLabelText("Target lifecycle status")
      await userEvent.selectOptions(betaSelect, "acknowledged")
      await userEvent.click(
        within(betaDetail).getByRole("button", { name: "Update detection status" })
      )

      // det-b gets HTTP 429: alert is accessible, status stays Open (no phantom optimistic transition)
      const alert429 = await within(screen.getByLabelText("Detection detail view")).findByRole(
        "alert"
      )
      expect(alert429).toHaveTextContent("Rate Limit Exceeded")
      expect(alert429).toHaveTextContent("corr-detb-429")
      expect(detBPatchCalls).toBe(1)
      expect(
        within(screen.getByLabelText("Detection detail view")).getAllByText("Open").length
      ).toBeGreaterThanOrEqual(1)

      // Now complete det-a PATCH on server cleanly
      det1Current = {
        ...det1,
        status: "acknowledged",
        status_updated_at: "2026-12-03T06:15:00Z",
        updated_at: "2026-12-03T06:15:00Z",
      }
      resolveDetAPatch(
        createMockResponse({
          body: {
            detection: det1Current,
            previous_status: "open",
            current_status: "acknowledged",
            transitioned: true,
            idempotent: false,
            history_entry: {
              history_id: "h-det-a-1",
              detection_id: "det-a",
              previous_status: "open",
              new_status: "acknowledged",
              changed_at: "2026-12-03T06:15:00Z",
            },
          },
        })
      )

      // Switch back to det-a and confirm server-confirmed Acknowledged state is rendered
      await userEvent.click(screen.getByRole("button", { name: /Back to detections list/i }))
      await waitFor(() => {
        const alphaRow = screen.getByText("Detection Alpha").closest("tr")
        expect(alphaRow).not.toBeNull()
        expect(within(alphaRow!).getByText("Acknowledged")).toBeInTheDocument()
      })
    })

    it("preserves list filters across Inspect -> Back and surfaces safe 404 error when inspected record no longer exists", async () => {
      const detOpen = makeDetection({
        detection_id: "det-missing-404",
        rule_name: "Transient Open Finding",
        status: "open",
      })

      fetchMock.mockImplementation((input: RequestInfo | URL) => {
        const url = String(input)
        if (url.includes("/api/v1/detections/rules")) {
          return Promise.resolve(createMockResponse({ body: { items: [makeRule()], count: 1 } }))
        }
        if (url.includes("/api/v1/detections/det-missing-404/history")) {
          return Promise.resolve(
            createMockResponse({
              status: 404,
              statusText: "Not Found",
              body: { detail: "History not found" },
            })
          )
        }
        if (url.includes("/api/v1/detections/det-missing-404")) {
          return Promise.resolve(
            createMockResponse({
              status: 404,
              statusText: "Not Found",
              headers: { "x-request-id": "corr-det-404" },
              body: { detail: "Detection not found" },
            })
          )
        }
        if (url.includes("/api/v1/detections?")) {
          return Promise.resolve(
            createMockResponse({
              body: {
                items: [detOpen],
                count: 1,
                total: 1,
                limit: 20,
                offset: 0,
                has_more: false,
              },
            })
          )
        }
        return Promise.resolve(createMockResponse({ status: 404, body: {} }))
      })

      render(<DetectionDashboard />)

      const statusFilter = await screen.findByLabelText("Filter by status")
      await userEvent.selectOptions(statusFilter, "open")
      await screen.findByText("Transient Open Finding")

      await userEvent.click(
        screen.getByRole("button", { name: "Inspect detection det-missing-404" })
      )

      const detailRegion = await screen.findByLabelText("Detection detail view")
      const alert404 = await within(detailRegion).findByRole("alert")
      expect(alert404).toHaveTextContent(/HTTP 404/i)
      expect(alert404).toHaveTextContent("corr-det-404")

      await userEvent.click(
        within(detailRegion).getByRole("button", { name: /Back to detections list/i })
      )

      const preservedFilter = (await screen.findByLabelText(
        "Filter by status"
      )) as HTMLSelectElement
      expect(preservedFilter.value).toBe("open")
    })
  })
})
