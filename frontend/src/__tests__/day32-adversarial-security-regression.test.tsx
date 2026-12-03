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
  updateDetectionStatusEnvelope,
} from "@/lib/api"
import { EventIngestionForm } from "@/features/events/event-ingestion-form"
import { RecentEventsList } from "@/features/events/recent-events-list"
import { NormalizedEventExplorer } from "@/features/events/normalized-event-explorer"
import { NormalizedEventView } from "@/features/events/normalized-event-view"
import { DetectionDashboard } from "@/features/detections/detection-dashboard"
import { DetectionList } from "@/features/detections/detection-list"
import { DetectionEvaluateControl } from "@/features/detections/detection-evaluate-control"
import { DetectionDetailPanel } from "@/features/detections/detection-detail-panel"
import { DetectionLifecycleHistory } from "@/features/detections/detection-lifecycle-history"
import type {
  DetectionLifecycleHistoryEntry,
  DetectionResponse,
  DetectionRuleSummary,
  IngestedEventRecord,
  NormalizedSecurityEvent,
} from "@/types"

// -----------------------------------------------------------------------------
// Day 32 Adversarial Security & Failure-State Regression Suite
// Executed against mocked `global.fetch` in JSDOM (NOT live backend or browser
// E2E) so real `ApiClient`, validators, error classifiers, and React components
// run together under hostile payloads and failing HTTP/network conditions.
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
  event_id: "evt-day32-001",
  ingestion_id: "ing-day32-001",
  timestamp: "2026-12-03T08:00:00Z",
  ingest_time: "2026-12-03T08:00:01Z",
  source_type: "sysmon",
  sensor_id: "sysmon-sensor-01",
  event_category: "process",
  event_type: "process.create",
  severity: 4,
  source_ip: "198.51.100.12",
  destination_ip: "10.0.2.15",
  destination_port: 445,
  protocol: "tcp",
  host: "win-srv-02.corp.local",
  user: "secops",
  normalization_status: "normalized",
  metadata: {},
  ...overrides,
})

const makeDetection = (overrides: Partial<DetectionResponse> = {}): DetectionResponse => ({
  detection_id: "det-day32-0001-0001",
  rule_id: "suspicious_smb_lateral",
  rule_name: "Suspicious SMB Lateral Movement",
  severity: 4,
  detection_timestamp: "2026-12-03T08:10:00Z",
  first_observed_timestamp: "2026-12-03T08:09:00Z",
  last_observed_timestamp: "2026-12-03T08:10:00Z",
  matched_event_count: 2,
  source_ip: "198.51.100.12",
  destination_ip: "10.0.2.15",
  destination_port: 445,
  host: "win-srv-02.corp.local",
  user: "secops",
  domain: null,
  matched_condition_summary: "2 normalized process.create / SMB events on port 445",
  evidence_event_ids: ["evt-day32-001"],
  evidence_refs: [
    {
      event_id: "evt-day32-001",
      timestamp: "2026-12-03T08:09:00Z",
      host: "win-srv-02.corp.local",
      event_type: "process.create",
    },
  ],
  status: "open",
  status_updated_at: null,
  status_updated_by: null,
  status_reason: null,
  created_at: "2026-12-03T08:10:02Z",
  updated_at: "2026-12-03T08:10:02Z",
  ...overrides,
})

const makeRule = (overrides: Partial<DetectionRuleSummary> = {}): DetectionRuleSummary => ({
  rule_id: "suspicious_smb_lateral",
  rule_name: "Suspicious SMB Lateral Movement",
  description: "Detects external or lateral SMB attempts.",
  severity: 4,
  enabled: true,
  rule_type: "single_event",
  target_event_types: ["network.connection"],
  required_fields: ["destination_port"],
  matching_conditions: "destination_port == 445",
  window_seconds: null,
  threshold: 1,
  ...overrides,
})

describe("Day 32 — Adversarial Security & Failure-State Regression (Mocked fetch / JSDOM)", () => {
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
  // Section 3A: API client adversarial testing
  // -------------------------------------------------------------------------
  describe("A. API client adversarial testing", () => {
    it("rejects empty bodies, invalid JSON, unexpected primitives/envelopes, and missing fields across APIs", async () => {
      // Empty 200 text -> controlled rejection across detections and ingestion
      fetchMock.mockResolvedValueOnce(createMockResponse({ status: 200, rawText: "   " }))
      await expect(queryDetections()).rejects.toThrow("Malformed response from detections endpoint")
      fetchMock.mockResolvedValueOnce(createMockResponse({ status: 200, rawText: "   " }))
      await expect(
        ingestSecurityEvent({
          ingestion_id: "ing-empty",
          source: "sysmon",
          sensor_id: "sensor-01",
          raw_event: "{}",
        })
      ).rejects.toThrow("Malformed response from event ingestion endpoint")

      // Content-Length: 0 -> controlled rejection
      fetchMock.mockResolvedValueOnce(
        createMockResponse({
          status: 200,
          rawText: "{\"items\":[]}",
          headers: { "content-length": "0" },
        })
      )
      await expect(fetchDetectionRules()).rejects.toThrow(
        "Malformed response from detection rules endpoint"
      )

      // Truncated JSON -> controlled rejection
      fetchMock.mockResolvedValueOnce(
        createMockResponse({ rawText: "{\"items\":[{\"detection_id\":", contentType: "application/json" })
      )
      await expect(queryDetections()).rejects.toThrow("Invalid JSON response received from backend.")

      // Primitive & wrong-envelope payloads -> controlled rejection
      fetchMock
        .mockResolvedValueOnce(createMockResponse({ body: 42 }))
        .mockResolvedValueOnce(createMockResponse({ body: true }))
        .mockResolvedValueOnce(createMockResponse({ body: { wrong_envelope: [] } }))
        .mockResolvedValueOnce(createMockResponse({ body: { evaluated_events: 1 } })) // missing rules_executed

      await expect(queryNormalizedEvents()).rejects.toThrow(
        "Malformed response from normalized events endpoint"
      )
      await expect(fetchRecentEvents()).rejects.toThrow(
        "Malformed response from ingested events endpoint"
      )
      await expect(fetchDetectionRules()).rejects.toThrow(
        "Malformed response from detection rules endpoint"
      )
      await expect(evaluateDetections()).rejects.toThrow(
        "Malformed response from detection evaluation endpoint"
      )
    })

    it("strips unexpected fields and prototype-pollution JSON keys without mutating Object.prototype", async () => {
      const hostileJson = `{
        "items": [{
          "detection_id": "det-proto-1",
          "rule_id": "r1",
          "rule_name": "Rule One",
          "severity": 3,
          "status": "open",
          "admin_override": true,
          "secret_token": "sk-live-secret-999",
          "__proto__": { "polluted": "yes" }
        }],
        "count": 1,
        "total": 1
      }`

      fetchMock.mockResolvedValueOnce(
        createMockResponse({ rawText: hostileJson, contentType: "application/json" })
      )

      const res = await queryDetections()
      expect(res.items).toHaveLength(1)
      expect(({} as Record<string, unknown>).polluted).toBeUndefined()
      expect((res.items[0] as unknown as Record<string, unknown>).admin_override).toBeUndefined()
      expect((res.items[0] as unknown as Record<string, unknown>).secret_token).toBeUndefined()
    })

    it("neutralizes invalid, control-character, and overlong timestamps cleanly while handling short non-ISO timestamps safely", async () => {
      const longBadTs = "2026-".repeat(30)
      const bidiBadTs = "2026-12-03T08:00:00Z\u202e"

      fetchMock.mockResolvedValueOnce(
        createMockResponse({
          body: {
            items: [
              makeDetection({
                detection_timestamp: bidiBadTs,
                first_observed_timestamp: 12345 as unknown as string,
                last_observed_timestamp: "not-a-timestamp",
                status_updated_at: longBadTs,
                created_at: { nested: true } as unknown as string,
                updated_at: "2026-12-03T08:10:02Z",
              }),
            ],
            count: 1,
            total: 1,
          },
        })
      )

      const detections = await queryDetections()
      expect(detections.items[0].detection_timestamp).toBe("")
      expect(detections.items[0].first_observed_timestamp).toBe("")
      expect(detections.items[0].last_observed_timestamp).toBe("not-a-timestamp")
      expect(detections.items[0].status_updated_at).toBeNull()
      expect(detections.items[0].created_at).toBe("")

      // Render non-ISO timestamp safely in DetectionList without RangeError
      fetchMock.mockResolvedValueOnce(
        createMockResponse({
          body: {
            items: detections.items,
            count: 1,
            total: 1,
            limit: 20,
            offset: 0,
            has_more: false,
          },
        })
      )
      render(<DetectionList />)
      expect(await screen.findByText("Suspicious SMB Lateral Movement")).toBeInTheDocument()
      expect(screen.getByText("—")).toBeInTheDocument()
    })

    it("blocks invalid, overlong, and control-char IDs locally and clamps invalid severities/ports/statuses", async () => {
      await expect(fetchNormalizedEventById("")).rejects.toThrow("Event ID is required")
      await expect(fetchNormalizedEventById("evt\x1b[31mred")).rejects.toThrow("Invalid event ID")
      await expect(fetchNormalizedEventEnrichment("e".repeat(129))).rejects.toThrow(
        "Invalid event ID"
      )
      await expect(retryNormalizedEventEnrichment("evt\u202e9")).rejects.toThrow("Invalid event ID")
      await expect(fetchDetectionById("det\n\rid")).rejects.toThrow("Invalid detection ID")
      await expect(fetchDetectionLifecycleHistory("d".repeat(129))).rejects.toThrow(
        "Invalid detection ID"
      )
      await expect(
        updateDetectionStatusEnvelope("det\x00id", { status: "acknowledged" })
      ).rejects.toThrow("Invalid detection ID")
      expect(fetchMock).not.toHaveBeenCalled()

      // Invalid port 65536 clamped to null on detections & normalized events; invalid severity rejected on detections
      fetchMock.mockResolvedValueOnce(
        createMockResponse({
          body: {
            items: [
              makeWireNormalizedEvent({ source_port: 65536, destination_port: -1, severity: 0 }),
            ],
            count: 1,
            total: 1,
          },
        })
      )
      const norm = await queryNormalizedEvents()
      expect(norm.items[0].source_port).toBeNull()
      expect(norm.items[0].destination_port).toBeNull()
      expect(norm.items[0].severity).toBeNull()

      fetchMock.mockResolvedValueOnce(
        createMockResponse({
          body: {
            items: [makeDetection({ destination_port: 70000 })],
            count: 1,
            total: 1,
          },
        })
      )
      const detPortClamped = await queryDetections()
      expect(detPortClamped.items[0].destination_port).toBeNull()

      fetchMock.mockResolvedValueOnce(
        createMockResponse({
          body: { items: [makeDetection({ severity: 6 as unknown as number })] },
        })
      )
      await expect(queryDetections()).rejects.toThrow("Malformed response from detections endpoint")
    })

    it("omits missing or unsafe correlation IDs and classifies disconnects and AbortError timeouts", async () => {
      // Missing header & malformed control/whitespace header both produce undefined correlationId
      fetchMock.mockResolvedValueOnce(
        createMockResponse({
          status: 500,
          statusText: "Internal Server Error",
          body: { message: "Internal Server Error" },
        })
      )
      await expect(queryDetections()).rejects.toMatchObject({
        name: "ApiError",
        status: 500,
        correlationId: undefined,
      })

      fetchMock.mockResolvedValueOnce(
        createMockResponse({
          status: 502,
          statusText: "Bad Gateway",
          headers: { "x-request-id": "unsafe header value!$" },
          rawText: "gateway bad",
          contentType: "text/plain",
        })
      )
      await expect(queryDetections()).rejects.toMatchObject({
        name: "ApiError",
        status: 502,
        correlationId: undefined,
      })

      fetchMock.mockRejectedValueOnce(new TypeError("Failed to fetch"))
      let netErr: unknown
      try {
        await queryDetections()
      } catch (err) {
        netErr = err
      }
      expect(classifyApiFailure(netErr)).toMatchObject({
        category: "network",
        label: "Network Error",
      })

      fetchMock.mockRejectedValueOnce(new DOMException("Timed out", "AbortError"))
      let timeoutErr: unknown
      try {
        await evaluateDetections()
      } catch (err) {
        timeoutErr = err
      }
      expect(classifyApiFailure(timeoutErr)).toMatchObject({
        category: "timeout",
        label: "Request Timed Out",
      })
    })
  })

  // -------------------------------------------------------------------------
  // Section 3B & 5: HTTP Error Behavior & Backend Contract Compatibility
  // -------------------------------------------------------------------------
  describe("B. HTTP error behavior (400..504), redaction, and Day 31 backend contract shapes", () => {
    it("verifies Day 31 backend 413, 422, 409, 400, 401, 403, 429, 500, 502, 503, 504 classifications and redaction", () => {
      // Backend 413 RequestSizeLimitMiddleware payload (max_bytes = 262144) vs raw_payload 64 KiB
      const middleware413 = new ApiError(
        413,
        "Request Entity Too Large",
        { message: "Request payload too large", max_bytes: 262_144 },
        "req-day31-413"
      )
      expect(middleware413.userMessage).toMatch(/payload too large/i)
      expect(middleware413.userMessage).not.toContain("64 KiB")
      expect(middleware413.correlationId).toBe("req-day31-413")

      const raw64k413 = new ApiError(413, "Payload Too Large")
      expect(raw64k413.userMessage).toMatch(/64 KiB/i)

      // Backend Day 31 canonical 422 shape ({ message: "Validation error", errors: [...] })
      const backend422 = new ApiError(
        422,
        "Unprocessable Entity",
        {
          message: "Validation error",
          errors: [
            {
              field: "path -> detection_id",
              message:
                "detection_id must be a valid UUID v4 credential=LeakMe123 postgresql://u:p@db/s\nTraceback",
              type: "uuid_parsing",
            },
          ],
        },
        "req-day31-422"
      )
      expect(classifyApiFailure(backend422)).toMatchObject({
        category: "validation",
        label: "Validation Error",
        correlationId: "req-day31-422",
      })
      expect(backend422.validationErrors[0].field).toBe("path -> detection_id")
      expect(backend422.validationErrors[0].message).toContain("credential=[REDACTED]")
      expect(backend422.validationErrors[0].message).toContain("postgresql://[REDACTED]@")
      expect(backend422.validationErrors[0].message).not.toContain("LeakMe123")
      expect(backend422.validationErrors[0].message).not.toContain("Traceback")

      // 400, 401, 403, 409, 429, 500, 502, 503, 504 classifications
      expect(classifyApiFailure(new ApiError(400, "Bad Request"))).toMatchObject({
        category: "http",
        label: "HTTP 400",
      })
      expect(classifyApiFailure(new ApiError(401, "Unauthorized"))).toMatchObject({
        category: "http",
        label: "Authorization Required",
      })
      expect(classifyApiFailure(new ApiError(403, "Forbidden"))).toMatchObject({
        category: "http",
        label: "Authorization Required",
      })
      expect(classifyApiFailure(new ApiError(409, "Conflict"))).toMatchObject({
        category: "http",
        label: "HTTP 409",
      })
      expect(classifyApiFailure(new ApiError(429, "Too Many Requests"))).toMatchObject({
        category: "http",
        label: "Rate Limit Exceeded",
      })
      expect(classifyApiFailure(new ApiError(500, "Internal Server Error"))).toMatchObject({
        category: "server",
        label: "Server Error",
      })
      expect(classifyApiFailure(new ApiError(502, "Bad Gateway"))).toMatchObject({
        category: "server",
        label: "Bad Gateway",
      })
      expect(classifyApiFailure(new ApiError(503, "Service Unavailable"))).toMatchObject({
        category: "server",
        label: "Service Unavailable",
      })
      expect(classifyApiFailure(new ApiError(504, "Gateway Timeout"))).toMatchObject({
        category: "server",
        label: "Gateway Timeout",
      })
    })

    it("surfaces 502 Bad Gateway, 504 Gateway Timeout, and 401/413 alerts safely in UI with retry recovery", async () => {
      // NormalizedEventExplorer recovers from 502 -> 504 -> 200
      fetchMock
        .mockResolvedValueOnce(
          createMockResponse({
            status: 502,
            statusText: "Bad Gateway",
            headers: { "x-request-id": "corr-502-exp" },
            rawText: "<html>upstream panic sk-secret123456</html>",
            contentType: "text/html",
          })
        )
        .mockResolvedValueOnce(
          createMockResponse({
            status: 504,
            statusText: "Gateway Timeout",
            headers: { "x-request-id": "corr-504-exp" },
            body: { message: "Gateway timeout" },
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

      const { unmount: unmountExplorer } = render(<NormalizedEventExplorer />)
      const alert502 = await screen.findByRole("alert")
      expect(alert502).toHaveTextContent("Explorer Backend Unavailable")
      expect(alert502).toHaveTextContent(/bad gateway/i)
      expect(alert502).toHaveTextContent("corr-502-exp")
      expect(alert502).not.toHaveTextContent("sk-secret123456")

      await userEvent.click(screen.getByRole("button", { name: /try again/i }))
      const alert504 = await screen.findByRole("alert")
      expect(alert504).toHaveTextContent(/gateway timeout/i)
      expect(alert504).toHaveTextContent("corr-504-exp")

      await userEvent.click(screen.getByRole("button", { name: /try again/i }))
      expect(await screen.findByText("process / process.create")).toBeInTheDocument()
      unmountExplorer()

      // DetectionEvaluateControl distinguishes 502/504/401/413 cleanly
      fetchMock
        .mockResolvedValueOnce(
          createMockResponse({
            status: 504,
            statusText: "Gateway Timeout",
            headers: { "x-request-id": "corr-eval-504" },
            body: { message: "Upstream timed out" },
          })
        )
        .mockResolvedValueOnce(
          createMockResponse({
            status: 401,
            statusText: "Unauthorized",
            body: { message: "Missing token" },
          })
        )

      const { unmount: unmountEval } = render(<DetectionEvaluateControl rules={[makeRule()]} />)
      await userEvent.click(screen.getByRole("button", { name: /Run Rule Evaluation/i }))
      await userEvent.click(screen.getByRole("button", { name: /Confirm Evaluation/i }))
      const evalAlert504 = await screen.findByRole("alert")
      expect(evalAlert504).toHaveTextContent("Gateway Timeout")
      expect(evalAlert504).toHaveTextContent("corr-eval-504")

      await userEvent.click(screen.getByRole("button", { name: /Run Rule Evaluation/i }))
      await userEvent.click(screen.getByRole("button", { name: /Confirm Evaluation/i }))
      const evalAlert401 = await screen.findByRole("alert")
      expect(evalAlert401).toHaveTextContent("Authorization Required")
      unmountEval()

      // EventIngestionForm handles 413 RequestSizeLimitMiddleware cleanly while keeping draft intact
      fetchMock.mockResolvedValueOnce(
        createMockResponse({
          status: 413,
          statusText: "Payload Too Large",
          headers: { "x-request-id": "corr-form-413" },
          body: { message: "Request payload too large", max_bytes: 262_144 },
        })
      )
      render(<EventIngestionForm />)
      const jsonInput = screen.getByLabelText(/event payload \(json\)/i)
      fireEvent.change(jsonInput, {
        target: { value: "{\"source_type\":\"sysmon\",\"raw_payload\":\"ok\"}" },
      })
      await userEvent.click(screen.getByRole("button", { name: /submit event/i }))
      const formAlert = await screen.findByRole("alert")
      expect(formAlert).toHaveTextContent("Payload Too Large")
      expect(formAlert).toHaveTextContent("corr-form-413")
      expect((jsonInput as HTMLTextAreaElement).value).toContain("sysmon")
    })
  })

  // -------------------------------------------------------------------------
  // Section 3C: Untrusted content & rendering security across all 9 fields
  // -------------------------------------------------------------------------
  describe("C. Hostile telemetry rendering stays inert DOM text with bounded error output", () => {
    it("renders hostile XSS/HTML/BiDi/long strings across events, detections, history, and validation errors without execution", async () => {
      const scriptTag = "<script>window.__xss=1</script>"
      const imgOnError = "<img src=x onerror=alert(1)>"
      const svgOnLoad = "<svg onload=alert(2)>"
      const jsProto = "javascript:alert(3)"
      const longStr = "A".repeat(30_000)

      // 1. RecentEventsList (ingestion record warnings / status / ID)
      const hostileIngested: IngestedEventRecord = {
        ingestion_id: `ing-${scriptTag}`,
        event_id: `evt-${imgOnError}`,
        source_type: `src-${svgOnLoad}`,
        event_type: `evt.type.${scriptTag}`,
        sensor_id: "sensor-01",
        status: "accepted",
        timestamp: "2026-12-03T08:00:00Z",
      }
      fetchMock.mockResolvedValueOnce(createMockResponse({ body: { items: [hostileIngested] } }))
      const { container: recentContainer } = render(<RecentEventsList />)
      expect(await within(recentContainer).findByText(`ing-${scriptTag}`)).toBeInTheDocument()
      expect(recentContainer.querySelector("script, img, [onerror], [onload]")).toBeNull()

      // 2. NormalizedEventView (event name, description/command_line, host, IP/domain, user)
      const hostileNormEvent: NormalizedSecurityEvent = {
        event_id: "evt-hostile-norm",
        ingestion_id: "ing-hostile-norm",
        timestamp: "2026-12-03T08:00:00Z",
        source: "sysmon",
        event_category: "process",
        event_type: `name:${scriptTag}`,
        host: `host:${imgOnError}`,
        user: `user:${svgOnLoad}`,
        source_ip: "203.0.113.99",
        destination_ip: "198.51.100.77",
        domain: `domain:${jsProto}`,
        command_line: `cmd ${scriptTag} ${imgOnError} ${longStr}`,
        metadata: { description: `desc:${scriptTag}` },
        normalization_status: "normalized_with_warnings",
        warnings: [`warn:${imgOnError}`],
      }
      const { container: viewContainer } = render(
        <NormalizedEventView
          rawEnvelope={{
            ...hostileIngested,
            raw_payload_preview: `preview:${svgOnLoad} ${longStr}`,
          }}
          normalizedEvent={hostileNormEvent}
        />
      )
      expect(viewContainer.querySelector("script, img, [onerror], [onload]")).toBeNull()
      expect(viewContainer.textContent).toContain(`name:${scriptTag}`)
      expect(viewContainer.textContent).toContain(`host:${imgOnError}`)
      expect(viewContainer.textContent).toContain(`user:${svgOnLoad}`)
      expect(viewContainer.textContent).toContain(`domain:${jsProto}`)

      // 3. DetectionDetailPanel + DetectionLifecycleHistory (title, evidence, reason, actor)
      const hostileDetection = makeDetection({
        detection_id: "det-hostile-ui",
        rule_name: `Title:${scriptTag}`,
        host: `host:${imgOnError}`,
        user: `user:${svgOnLoad}`,
        domain: jsProto,
        matched_condition_summary: `Evidence:${scriptTag} ${imgOnError} ${longStr}`,
        evidence_refs: [
          {
            event_id: "evt-ref-1",
            timestamp: "2026-12-03T08:09:00Z",
            host: `refhost:${imgOnError}`,
            event_type: `reftype:${scriptTag}`,
          },
        ],
        status_reason: `reason:${scriptTag} ${svgOnLoad}`,
        status_updated_by: `actor:${imgOnError}`,
      })
      const hostileHistory: DetectionLifecycleHistoryEntry[] = [
        {
          history_id: "hist-hostile-1",
          detection_id: "det-hostile-ui",
          previous_status: "open",
          new_status: "acknowledged",
          changed_at: "2026-12-03T08:11:00Z",
          actor: `histactor:${scriptTag}`,
          reason: `histreason:${imgOnError} ${svgOnLoad}`,
        },
      ]
      const { container: detContainer } = render(
        <DetectionDetailPanel
          detection={hostileDetection}
          isLoading={false}
          error={null}
          history={hostileHistory}
          onBack={jest.fn()}
        />
      )
      expect(detContainer.querySelector("script, img, [onerror], [onload]")).toBeNull()
      for (const anchor of Array.from(detContainer.querySelectorAll("a"))) {
        expect((anchor.getAttribute("href") ?? "").startsWith("/")).toBe(true)
      }
      expect(detContainer.textContent).toContain(`Title:${scriptTag}`)
      expect(detContainer.textContent).toContain(`Evidence:${scriptTag}`)
      expect(detContainer.textContent).toContain(`histreason:${imgOnError}`)

      // 4. Standalone DetectionLifecycleHistory + Validation Error bounded length
      const { container: histOnly } = render(
        <DetectionLifecycleHistory history={hostileHistory} isLoading={false} error={null} />
      )
      expect(histOnly.querySelector("script, img, [onerror], [onload]")).toBeNull()

      const boundedErr = new ApiError(422, "Unprocessable Entity", {
        errors: [
          {
            field: `body -> ${scriptTag} ${longStr}`,
            message: `Bad ${imgOnError} password=HiddenSecret ${longStr}`,
          },
        ],
      })
      expect(boundedErr.validationErrors[0].field!.length).toBeLessThanOrEqual(80)
      expect(boundedErr.validationErrors[0].message.length).toBeLessThanOrEqual(160)
      expect(boundedErr.validationErrors[0].message).not.toContain("HiddenSecret")
    })
  })

  // -------------------------------------------------------------------------
  // Section 3D: Lifecycle, Stale Response, History Pagination & Navigation
  // -------------------------------------------------------------------------
  describe("D. Lifecycle concurrency, stale response rejection, pagination & navigation", () => {
    it("guards transitions against invalid status responses, 409/network failures, stale responses, and preserves filters/pagination", async () => {
      const detPage2 = makeDetection({
        detection_id: "det-day32-p2",
        rule_name: "Page 2 Detection Finding",
        status: "open",
        updated_at: "2026-12-03T08:10:02Z",
      })
      let currentDet = { ...detPage2 }
      let resolveStaleDetail!: (res: Response) => void
      let detDetailCallCount = 0
      const observedHistoryOffsets: number[] = []
      const observedListQueries: string[] = []

      fetchMock.mockImplementation((input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input)
        const method = (init?.method ?? "GET").toUpperCase()

        if (url.includes("/api/v1/detections/rules")) {
          return Promise.resolve(createMockResponse({ body: { items: [makeRule()], count: 1 } }))
        }
        if (url.includes("/api/v1/detections/det-day32-p2/status") && method === "PATCH") {
          const parsedBody = init?.body ? (JSON.parse(String(init.body)) as { status: string; reason?: string }) : { status: "acknowledged" }
          if (parsedBody.reason === "trigger-invalid-status-response") {
            return Promise.resolve(
              createMockResponse({
                body: {
                  detection: { ...currentDet, status: "tampered_invalid" },
                  previous_status: "open",
                  current_status: "tampered_invalid",
                  transitioned: true,
                  idempotent: false,
                },
              })
            )
          }
          if (parsedBody.reason === "trigger-409-conflict") {
            return Promise.resolve(
              createMockResponse({
                status: 409,
                statusText: "Conflict",
                headers: { "x-request-id": "corr-409-det" },
                body: { message: "Invalid lifecycle transition from 'open' to 'closed'" },
              })
            )
          }
          if (parsedBody.reason === "trigger-network-drop") {
            return Promise.reject(new TypeError("Failed to fetch"))
          }
          currentDet = {
            ...currentDet,
            status: parsedBody.status,
            status_updated_at: "2026-12-03T08:20:00Z",
            status_reason: parsedBody.reason ?? null,
            updated_at: "2026-12-03T08:20:00Z",
          }
          return Promise.resolve(
            createMockResponse({
              body: {
                detection: currentDet,
                previous_status: "open",
                current_status: parsedBody.status,
                transitioned: true,
                idempotent: false,
                history_entry: {
                  history_id: "h-valid-1",
                  detection_id: currentDet.detection_id,
                  previous_status: "open",
                  new_status: parsedBody.status,
                  changed_at: "2026-12-03T08:20:00Z",
                  reason: parsedBody.reason ?? null,
                },
              },
            })
          )
        }
        if (url.includes("/api/v1/detections/det-day32-p2/history")) {
          const u = new URL(url, "http://localhost")
          const offset = Number(u.searchParams.get("offset") ?? "0")
          observedHistoryOffsets.push(offset)
          return Promise.resolve(
            createMockResponse({
              body: {
                detection_id: "det-day32-p2",
                current_status: currentDet.status,
                items:
                  offset === 0
                    ? [
                        {
                          history_id: "h-p1",
                          detection_id: "det-day32-p2",
                          previous_status: "open",
                          new_status: "acknowledged",
                          changed_at: "2026-12-03T08:12:00Z",
                          reason: "Page one entry",
                        },
                      ]
                    : [
                        {
                          history_id: "h-p2",
                          detection_id: "det-day32-p2",
                          previous_status: "acknowledged",
                          new_status: "closed",
                          changed_at: "2026-12-03T08:13:00Z",
                          reason: "Page two entry",
                        },
                      ],
                count: 1,
                total: 25,
                limit: 20,
                offset,
                has_more: offset === 0,
              },
            })
          )
        }
        if (url.includes("/api/v1/detections/det-day32-p2")) {
          detDetailCallCount += 1
          if (detDetailCallCount === 2) {
            // Second detail fetch triggered via Refresh stays in-flight to test out-of-order stale response
            return new Promise<Response>((resolve) => {
              resolveStaleDetail = resolve
            })
          }
          return Promise.resolve(createMockResponse({ body: currentDet }))
        }
        if (url.includes("/api/v1/detections?")) {
          observedListQueries.push(url)
          const u = new URL(url, "http://localhost")
          const offset = Number(u.searchParams.get("offset") ?? "0")
          return Promise.resolve(
            createMockResponse({
              body: {
                items: [currentDet],
                count: 1,
                total: 25,
                limit: 20,
                offset,
                has_more: offset === 0,
              },
            })
          )
        }
        return Promise.resolve(createMockResponse({ status: 404, body: {} }))
      })

      render(<DetectionDashboard />)

      // Apply Status=open and advance to page 2 BEFORE inspecting
      await screen.findByText("Page 2 Detection Finding")
      await userEvent.selectOptions(screen.getByLabelText("Filter by status"), "open")
      await userEvent.click(await screen.findByRole("button", { name: "Next detections page" }))
      await waitFor(() =>
        expect(observedListQueries.some((q) => q.includes("status=open") && q.includes("offset=20"))).toBe(true)
      )

      // Inspect detection -> detail & history load
      await userEvent.click(screen.getByRole("button", { name: "Inspect detection det-day32-p2" }))
      const detailRegion = await screen.findByLabelText("Detection detail view")

      // History pagination: Page 1 rendered -> click Next -> Page 2 loads cleanly
      expect(await within(detailRegion).findByText("Page one entry")).toBeInTheDocument()
      await userEvent.click(within(detailRegion).getByRole("button", { name: "Next lifecycle history page" }))
      expect(await within(detailRegion).findByText("Page two entry")).toBeInTheDocument()
      expect(observedHistoryOffsets).toContain(20)

      // Invalid status response from server -> fails safely without changing Open status
      const statusSelect = await within(detailRegion).findByLabelText("Target lifecycle status")
      const reasonInput = within(detailRegion).getByLabelText(/Reason/i)

      await userEvent.selectOptions(statusSelect, "acknowledged")
      fireEvent.change(reasonInput, { target: { value: "trigger-invalid-status-response" } })
      await userEvent.click(within(detailRegion).getByRole("button", { name: "Update detection status" }))
      expect(await within(detailRegion).findByRole("alert")).toHaveTextContent(
        /malformed response|unexpected/i
      )
      expect(within(detailRegion).getAllByText("Open").length).toBeGreaterThanOrEqual(1)

      // Network failure during update -> safe network error & Open status preserved
      await userEvent.selectOptions(statusSelect, "acknowledged")
      fireEvent.change(reasonInput, { target: { value: "trigger-network-drop" } })
      await userEvent.click(within(detailRegion).getByRole("button", { name: "Update detection status" }))
      const alertNet = await within(detailRegion).findByRole("alert")
      expect(alertNet).toHaveTextContent(/Network Error|reach the server/i)
      expect(within(detailRegion).getAllByText("Open").length).toBeGreaterThanOrEqual(1)

      // Server 409 rejection -> safe conflict message & Open status preserved
      await userEvent.selectOptions(statusSelect, "closed")
      fireEvent.change(reasonInput, { target: { value: "trigger-409-conflict" } })
      await userEvent.click(within(detailRegion).getByRole("button", { name: "Update detection status" }))
      const alert409 = await within(detailRegion).findByRole("alert")
      expect(alert409).toHaveTextContent(/409|conflict/i)
      expect(alert409).toHaveTextContent("corr-409-det")

      // Genuine transition (open -> acknowledged at 08:20:00Z); post-PATCH detail GET (#2)
      // stays held via `resolveStaleDetail` so we can verify stale Open payload (08:10:02Z)
      // cannot overwrite server-confirmed Acknowledged status or block concurrent refresh
      await userEvent.selectOptions(statusSelect, "acknowledged")
      fireEvent.change(reasonInput, { target: { value: "Confirmed triage" } })
      await userEvent.click(within(detailRegion).getByRole("button", { name: "Update detection status" }))
      await waitFor(() => {
        expect(within(detailRegion).getAllByText("Acknowledged").length).toBeGreaterThanOrEqual(1)
      })

      // Late arrival of older Open GET response (08:10:02Z < 08:20:00Z) must NOT regress Acknowledged status
      expect(detDetailCallCount).toBe(2)
      resolveStaleDetail(createMockResponse({ body: detPage2 }))
      await waitFor(() => {
        expect(within(detailRegion).getAllByText("Acknowledged").length).toBeGreaterThanOrEqual(1)
      })
      expect(within(detailRegion).queryByLabelText("Detection status: Open")).not.toBeInTheDocument()

      // Back to list preserves filter (status=open) and list page offset (offset=20 -> Page 2)
      await userEvent.click(within(detailRegion).getByRole("button", { name: /Back to detections list/i }))
      expect(((await screen.findByLabelText("Filter by status")) as HTMLSelectElement).value).toBe("open")
      expect(screen.getByText(/Page 2 of/i)).toBeInTheDocument()
    })
  })
})
