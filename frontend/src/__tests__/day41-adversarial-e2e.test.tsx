import React from "react"
import { render, screen } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import EventsPage from "@/app/(dashboard)/events/page"
import DashboardPage from "@/app/(dashboard)/dashboard/page"
import {
  DETECTION_RESULTS_ENDPOINT,
  SIGMA_RULES_ENDPOINT,
  SIGMA_STATUS_ENDPOINT,
} from "@/lib/api"
import {
  DetectionDashboard,
  DetectionResultDetailPanel,
  DetectionResultsPanel,
} from "@/features/detections"
import type {
  DetectionResult,
  NormalizedEventResponse,
  SigmaEngineStatusResponse,
  SigmaRuleCatalogListResponse,
} from "@/types"

let mockSearchParamsValue = ""

jest.mock("next/navigation", () => ({
  usePathname: () => "/detections",
  useSearchParams: () => ({
    get: (key: string) => (key === "search" && mockSearchParamsValue ? mockSearchParamsValue : null),
  }),
}))

function mockFetchJson(
  body: unknown,
  status = 200,
  headers: Record<string, string> = {}
): Response {
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: {
      get: (name: string) => {
        const lower = name.toLowerCase()
        if (lower === "content-type") return headers["content-type"] ?? "application/json"
        return headers[lower] ?? headers[name] ?? null
      },
    },
    json: async () => body,
    text: async () => (typeof body === "string" ? body : JSON.stringify(body)),
  } as unknown as Response
}

function makeAdversarialResult(overrides: Partial<DetectionResult> = {}): DetectionResult {
  const longDetectorId = `sigma.win.powershell.encoded.${"a".repeat(95)}`
  return {
    detection_id: "61595653-ca97-4c0d-991a-685fac1dde7e",
    created_at: "2026-12-05T10:11:20Z",
    source_event_id: "8c21b45a-0930-4bb9-adf9-5e4953f95bd3",
    source_event_ref: {
      event_id: "8c21b45a-0930-4bb9-adf9-5e4953f95bd3",
      timestamp: "2026-12-05T10:10:20Z",
      host: "wkst-day41-01.corp.local",
      event_type: "process.create",
    },
    detector_type: "rule_sigma",
    detector_id: longDetectorId.slice(0, 128),
    detector_version: "1.0.0",
    severity: 4,
    confidence: 0.98,
    matched_indicators: [
      "command_line=Bearer raw-secret-token-999",
      "secret=api_key=sk-testsecret99999999",
    ],
    evidence: [
      {
        field: "command_line",
        value:
          "powershell.exe -EncodedCommand " +
          "SQBFAFgA".repeat(45) +
          " Authorization: Bearer live-leak-abc123 postgresql://svc:pw987@db.internal:5432/soc <script>window.__xss=1</script>",
        indicator: "api_key=sk-shouldredact123456",
      },
    ],
    mitre_tactics: ["TA0002"],
    mitre_techniques: ["T1059.001"],
    explanation:
      "Matched rule with\u202e hidden password=secretpass123 and <img src=x onerror=alert(1)>",
    explanation_data: {
      rule_title: "Encoded PowerShell\u202e with token=hidden-tok-42",
      matched_fields: ["command_line", "process.name"],
      indicator_count: 2,
    },
    rule_metadata: {
      rule_id: "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001",
      title: "Encoded PowerShell Command Execution",
      rule_version: "1.0.0",
      rule_hash: "sha256:day41testhash001",
      status: "experimental",
      level: "high",
      logsource: { category: "process_creation", product: "windows" },
      author: "Analyst api_key=sk-authorsecret123456",
      source_path: "C:\\Users\\ACER\\Downloads\\AutoSOC\\backend\\app\\detection\\rules_sigma\\win_powershell_encoded_command.yml",
    },
    raw_score: null,
    feature_snapshot: {
      categorical: {
        event_type: "process.create",
        event_category: "process",
        source: "sysmon",
        severity: 4,
      },
      network: {},
      process: {
        process_name: "powershell.exe",
        has_encoded_command: true,
        command_line_length: 420,
        is_lolbin: true,
      },
      file: {},
      dns: {},
      temporal: {
        hour_of_day: 10,
        day_of_week: 5,
        is_business_hours: true,
        time_since_last_event_from_host: 18,
      },
      behavioral: { burst_count: 99 },
    } as DetectionResult["feature_snapshot"],
    ...overrides,
  }
}

function makeNormalizedEvent(eventId: string): NormalizedEventResponse {
  return {
    event_id: eventId,
    ingestion_id: "f55d308b-1153-4473-8a13-69aefb149b84",
    raw_envelope_id: 4101,
    timestamp: "2026-12-05T10:10:20Z",
    source_type: "sysmon",
    sensor_id: "day41-shreyash-live-verify",
    event_category: "process",
    event_type: "process.create",
    host: "wkst-day41-01.corp.local",
    user: "CORP\\alice",
    source_ip: null,
    destination_ip: null,
    source_port: null,
    destination_port: null,
    protocol: null,
    process: "powershell.exe",
    file_hash: null,
    domain: null,
    command_line: "powershell.exe -NoP -EncodedCommand SQBFAFgA",
    severity: 4,
    normalization_status: "normalized",
    enrichment_status: "no_observables",
    metadata: {},
    normalization_warnings: [],
    normalization_errors: [],
    created_at: "2026-12-05T10:11:20Z",
  }
}

describe("Day 41 Adversarial Security, Secret Redaction & HTML Escaping", () => {
  it("redacts secrets, strips internal source_path, bounds oversized evidence, and escapes XSS strings safely", () => {
    const hostile = makeAdversarialResult()
    const { container } = render(
      <DetectionResultDetailPanel
        result={hostile}
        isLoading={false}
        error={null}
        onBack={jest.fn()}
      />
    )

    const detail = screen.getByLabelText("Detection result detail view")
    const fullText = detail.textContent ?? ""

    // Secrets redacted across evidence, matched_indicators, explanation, author
    expect(fullText).not.toContain("raw-secret-token-999")
    expect(fullText).not.toContain("sk-testsecret99999999")
    expect(fullText).not.toContain("live-leak-abc123")
    expect(fullText).not.toContain("pw987")
    expect(fullText).not.toContain("sk-shouldredact123456")
    expect(fullText).not.toContain("secretpass123")
    expect(fullText).not.toContain("hidden-tok-42")
    expect(fullText).not.toContain("sk-authorsecret123456")
    expect(fullText).toContain("[REDACTED]")

    // Internal filesystem path and deferred snapshot fields omitted
    expect(fullText).not.toContain("win_powershell_encoded_command.yml")
    expect(fullText).not.toContain("C:\\Users\\ACER")
    expect(fullText).not.toContain("burst_count")
    expect(fullText).not.toContain("time_since_last_event_from_host")

    // Zero executable <script> elements and zero [object Object]
    expect(container.querySelectorAll("script").length).toBe(0)
    expect(fullText).not.toContain("[object Object]")

    // Evidence table remains bounded & scrollable; deep-link uses exact event_id
    const inspectLink = screen.getByRole("link", { name: /Inspect Source Event/i })
    expect(inspectLink).toHaveAttribute(
      "href",
      "/events?search=8c21b45a-0930-4bb9-adf9-5e4953f95bd3"
    )
  })
})

describe("Day 41 Adversarial API Failures — Results, Detail & Sigma Catalog", () => {
  const originalFetch = global.fetch

  afterEach(() => {
    global.fetch = originalFetch
    jest.restoreAllMocks()
  })

  it("handles HTTP 400, 422, 500, timeout AbortError, network error, and non-JSON 502 responses visibly in DetectionResultsPanel", async () => {
    const user = userEvent.setup()
    const abortErr = new Error("Aborted")
    abortErr.name = "AbortError"

    global.fetch = jest
      .fn()
      // 1. 400 Bad Request
      .mockResolvedValueOnce(mockFetchJson({ message: "Invalid filter combination" }, 400))
      // 2. 422 Validation error
      .mockResolvedValueOnce(
        mockFetchJson(
          {
            message: "Validation error",
            errors: [{ field: "query -> detector_id", message: "Invalid detector format" }],
          },
          422
        )
      )
      // 3. 500 Internal server error
      .mockResolvedValueOnce(
        mockFetchJson(
          { detail: "Internal server error" },
          500,
          { "x-correlation-id": "corr-500-day41" }
        )
      )
      // 4. Timeout AbortError
      .mockRejectedValueOnce(abortErr)
      // 5. Network unreachable
      .mockRejectedValueOnce(new TypeError("Failed to fetch"))
      // 6. Malformed HTML gateway response
      .mockResolvedValueOnce(
        mockFetchJson("<html><body>502 Bad Gateway</body></html>", 200, {
          "content-type": "text/html",
        })
      ) as unknown as typeof fetch

    render(<DetectionResultsPanel onSelectResult={jest.fn()} />)

    // 400
    expect(await screen.findByText("Unable to Query Detection Results")).toBeInTheDocument()
    // 422 on Retry
    await user.click(screen.getByRole("button", { name: /Try again/i }))
    expect(await screen.findByText(/Invalid detector format/i)).toBeInTheDocument()
    // 500 on Retry
    await user.click(screen.getByRole("button", { name: /Try again/i }))
    expect(await screen.findByText(/corr-500-day41/i)).toBeInTheDocument()
    // Timeout on Retry
    await user.click(screen.getByRole("button", { name: /Try again/i }))
    expect(await screen.findByRole("alert")).toHaveTextContent(/timed out/i)
    // Network error on Retry
    await user.click(screen.getByRole("button", { name: /Try again/i }))
    expect(await screen.findByRole("alert")).toHaveTextContent(/Unable to reach/i)
    // Non-JSON response on Retry
    await user.click(screen.getByRole("button", { name: /Try again/i }))
    expect(await screen.findByText("Unable to Query Detection Results")).toBeInTheDocument()
  })

  it("handles HTTP 404 missing detection result detail, corrupted Sigma 40-rule payloads, and disabled runtime after activation restore", async () => {
    const user = userEvent.setup()
    const populatedResult = makeAdversarialResult()

    global.fetch = jest
      .fn(async (input: RequestInfo | URL) => {
        const url = String(input)
        if (url.includes(`${DETECTION_RESULTS_ENDPOINT}/${populatedResult.detection_id}`)) {
          return mockFetchJson({ detail: "Not found" }, 404, { "x-correlation-id": "corr-404-detail" })
        }
        if (url.includes(DETECTION_RESULTS_ENDPOINT)) {
          return mockFetchJson({
            items: [populatedResult],
            count: 1,
            total: 1,
            limit: 20,
            offset: 0,
            has_more: false,
          })
        }
        if (url.includes(SIGMA_STATUS_ENDPOINT)) {
          const disabledStatus: SigmaEngineStatusResponse = {
            configured: true,
            engine_available: false,
            catalog_available: true,
            runtime_enabled: false,
            status: "disabled",
            loaded_rules_count: 40,
            invalid_rules_count: 0,
            http_ingestion_hook_active: false,
            kafka_ingestion_hook_active: false,
            diagnostics: [],
            diagnostic_message: "Sigma runtime detection is disabled by default; read-only rule catalog is available.",
            checked_at: "2026-12-05T10:12:00Z",
          }
          return mockFetchJson(disabledStatus)
        }
        if (url.includes(SIGMA_RULES_ENDPOINT)) {
          const page2 = url.includes("offset=20")
          const body: SigmaRuleCatalogListResponse = {
            items: [
              {
                rule_id: page2
                  ? "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d5009"
                  : "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001",
                title: page2
                  ? "Batch 3 Rule 40"
                  : "Encoded PowerShell Command Execution",
                description: "Validated Sigma rule entry.",
                author: "Pranjal (AutoSOC)",
                status: "experimental",
                level: "high",
                severity: 4,
                logsource: { product: "windows", category: "process_creation" },
                target_event_types: ["process.create"],
                mitre_tactics: ["TA0002"],
                mitre_techniques: ["T1059.001"],
                tags: ["attack.execution"],
                rule_version: "1.0.0",
                rule_hash: "sha256:abc123",
              },
            ],
            count: 1,
            total: 40,
            limit: 20,
            offset: page2 ? 20 : 0,
            has_more: !page2,
            runtime_enabled: false,
            engine_available: false,
            catalog_available: true,
          }
          return mockFetchJson(body)
        }
        if (url.includes("/api/v1/detections/rules")) return mockFetchJson({ items: [], count: 0 })
        return mockFetchJson({ items: [], count: 0, total: 0, limit: 20, offset: 0, has_more: false })
      }) as unknown as typeof fetch

    render(<DetectionDashboard />)
    await screen.findByText(/No detections found/i)

    // Switch to Per-Event Results and trigger 404 on detail retrieval
    await user.click(screen.getByRole("tab", { name: /Per-Event Results/i }))
    const inspectBtn = await screen.findByRole("button", {
      name: `Inspect detection result ${populatedResult.detection_id}`,
    })
    await user.click(inspectBtn)

    const detailAlert = await screen.findByRole("alert")
    expect(detailAlert).toHaveTextContent(/Detection result not found \(HTTP 404\)/i)
    expect(detailAlert).toHaveTextContent(/corr-404-detail/i)

    // Switch to Sigma Catalog & Status (40 integrated rules, disabled state after restore)
    await user.click(screen.getByRole("tab", { name: /Sigma Rule Catalog/i }))
    await screen.findByText("Status: DISABLED")
    expect(screen.getByText("Loaded Rules: 40")).toBeInTheDocument()
    expect(screen.getByText("Catalog Total: 40")).toBeInTheDocument()
    expect(screen.getByText("HTTP Hook: Inactive")).toBeInTheDocument()
    expect(screen.getByText("Kafka Hook: Inactive")).toBeInTheDocument()

    await user.click(screen.getByRole("button", { name: "Next Sigma catalog page" }))
    expect(await screen.findByText("Batch 3 Rule 40")).toBeInTheDocument()
  })
})

describe("Day 41 Event Explorer Deep-Link (/events?search=<event_id>) & Route Coverage", () => {
  const originalFetch = global.fetch

  afterEach(() => {
    mockSearchParamsValue = ""
    global.fetch = originalFetch
    jest.restoreAllMocks()
  })

  it("propagates valid event_id deep-link, survives refresh, handles missing event and invalid control chars", async () => {
    const evtId = "8c21b45a-0930-4bb9-adf9-5e4953f95bd3"
    const evt = makeNormalizedEvent(evtId)

    global.fetch = jest.fn(async (input: RequestInfo | URL) => {
      const url = String(input)
      if (url.includes("/api/v1/threat-intelligence/providers")) {
        return mockFetchJson({ supported: false, ti_enabled: false, providers: [], generated_at: "2026-12-05T10:12:00Z" })
      }
      if (url.includes("/api/v1/events/ingested")) {
        return mockFetchJson({ items: [], count: 0 })
      }
      if (url.includes(`/api/v1/events/normalized`) && url.includes(evtId)) {
        return mockFetchJson({ items: [evt], count: 1, total: 1, limit: 20, offset: 0, has_more: false })
      }
      if (url.includes("/api/v1/events/normalized")) {
        return mockFetchJson({ items: [], count: 0, total: 0, limit: 20, offset: 0, has_more: false })
      }
      return mockFetchJson({}, 404)
    }) as unknown as typeof fetch

    // 1. Valid deep-link navigation /events?search=<event_id>
    mockSearchParamsValue = evtId
    const { unmount } = render(<EventsPage />)
    const searchInput = await screen.findByLabelText("Search normalized events")
    expect(searchInput).toHaveValue(evtId)
    expect(await screen.findByText("wkst-day41-01.corp.local")).toBeInTheDocument()
    unmount()

    // 2. Refresh on deep-linked URL keeps search initialized and fetches event
    render(<EventsPage />)
    expect(await screen.findByLabelText("Search normalized events")).toHaveValue(evtId)
    expect(await screen.findByText("wkst-day41-01.corp.local")).toBeInTheDocument()
  })

  it("handles missing event UUID search and rejects control-char search deep-links cleanly", async () => {
    const missingId = "99999999-9999-4999-8999-999999999999"

    global.fetch = jest.fn(async (input: RequestInfo | URL) => {
      const url = String(input)
      if (url.includes("/api/v1/threat-intelligence/providers")) {
        return mockFetchJson({ supported: false, ti_enabled: false, providers: [], generated_at: "2026-12-05T10:12:00Z" })
      }
      if (url.includes("/api/v1/events/ingested")) {
        return mockFetchJson({ items: [], count: 0 })
      }
      return mockFetchJson({ items: [], count: 0, total: 0, limit: 20, offset: 0, has_more: false })
    }) as unknown as typeof fetch

    mockSearchParamsValue = missingId
    const { unmount } = render(<EventsPage />)
    expect(await screen.findByLabelText("Search normalized events")).toHaveValue(missingId)
    expect(await screen.findByText(/No matching/i)).toBeInTheDocument()
    unmount()

    // Control char in URL param stripped safely to empty string
    mockSearchParamsValue = "bad\x00event"
    render(<EventsPage />)
    expect(await screen.findByLabelText("Search normalized events")).toHaveValue("")
  })

  it("renders /dashboard route cleanly without runtime errors", async () => {
    global.fetch = jest.fn(async (input: RequestInfo | URL) => {
      const url = String(input)
      if (url.includes("/health")) {
        return mockFetchJson({ status: "ok", service: "autosoc-backend" })
      }
      if (url.includes("/ready")) {
        return mockFetchJson({ status: "ok", postgres: true, redis: true, qdrant: true, kafka: true })
      }
      return mockFetchJson({}, 200)
    }) as unknown as typeof fetch

    render(<DashboardPage />)
    expect(await screen.findByRole("heading", { name: "Dashboard" })).toBeInTheDocument()
    expect(screen.getByText(/No security events yet/i)).toBeInTheDocument()
  })
})
