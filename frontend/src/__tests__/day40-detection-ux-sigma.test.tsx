import React from "react"
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { DashboardShell } from "@/components/layout/dashboard-shell"
import {
  DETECTION_RESULTS_ENDPOINT,
  SIGMA_RULES_ENDPOINT,
  SIGMA_STATUS_ENDPOINT,
} from "@/lib/api"

jest.mock("next/navigation", () => ({
  usePathname: () => "/detections",
}))
import {
  DetectionDashboard,
  DetectionResultDetailPanel,
  DetectionResultsPanel,
  SigmaCatalogPanel,
} from "@/features/detections"
import type {
  DetectionResult,
  SigmaEngineStatusResponse,
  SigmaRuleCatalogItem,
  SigmaRuleCatalogListResponse,
} from "@/types"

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
        if (lower === "content-type") return "application/json"
        return headers[lower] ?? headers[name] ?? null
      },
    },
    json: async () => body,
    text: async () => JSON.stringify(body),
  } as unknown as Response
}

function makeResultItem(index: number, overrides: Partial<DetectionResult> = {}): DetectionResult {
  const hex = String(index).padStart(4, "0")
  return {
    detection_id: `10000000-0000-4000-8000-00000000${hex}`,
    created_at: `2026-12-05T11:${String(index % 60).padStart(2, "0")}:05Z`,
    source_event_id: `20000000-0000-4000-8000-00000000${hex}`,
    source_event_ref: {
      event_id: `20000000-0000-4000-8000-00000000${hex}`,
      timestamp: `2026-12-05T11:${String(index % 60).padStart(2, "0")}:00+00:00`,
      host: `wks-soc-${index}`,
      event_type: "process.create",
    },
    detector_type: "rule_sigma",
    detector_id: `sigma_exec_rule_${index}`,
    detector_version: "1.0.0",
    severity: 4,
    confidence: 0.92,
    matched_indicators: [`command_line=re:powershell_${index}`],
    evidence: [
      {
        field: "command_line",
        value: `powershell.exe -EncodedCommand ${"A".repeat(260)}`,
        indicator: "EncodedCommand",
      },
    ],
    mitre_tactics: ["TA0002"],
    mitre_techniques: ["T1059.001"],
    explanation: `Matched rule ${index} with Authorization: Bearer topsecret123`,
    explanation_data: {
      rule_title: `Rule Title ${index}`,
      matched_fields: ["command_line"],
      indicator_count: 1,
    },
    rule_metadata: {
      rule_id: `sigma_exec_rule_${index}`,
      title: `Rule Title ${index}`,
      rule_version: "1.0.0",
      rule_hash: `sha256:hash_${hex}`,
      status: "experimental",
      level: "high",
      logsource: { product: "windows", category: "process_creation" },
      source_path: `/internal/server/rules/rule_${index}.yml`,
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
      process: { process_name: "powershell.exe", has_encoded_command: true },
      file: {},
      dns: {},
      temporal: {
        hour_of_day: 11,
        day_of_week: 5,
        is_business_hours: true,
        time_since_last_event_from_host: 120,
      },
      behavioral: { alert_burst_score: 0.99 },
    } as DetectionResult["feature_snapshot"],
    ...overrides,
  }
}

function makeSigmaRule(index: number): SigmaRuleCatalogItem {
  const num = String(index).padStart(2, "0")
  return {
    rule_id: `6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d30${num}`,
    title: `Curated Sigma Rule #${index}`,
    description: `Detects suspicious behavior pattern #${index} safely without path leaks.`,
    author: "Pranjal (AutoSOC)",
    status: "experimental",
    level: index % 2 === 0 ? "high" : "medium",
    severity: index % 2 === 0 ? 4 : 3,
    logsource: {
      product: index === 1 ? "linux" : "windows",
      category: "process_creation",
      service: "sysmon",
    },
    target_event_types: ["process.create"],
    mitre_tactics: ["TA0002"],
    mitre_techniques: [`T1059.0${num}`],
    tags: ["attack.execution"],
    rule_version: "1.0.0",
    rule_hash: `sha256:sigma_catalog_hash_${num}`,
  }
}

function makeStatusResponse(
  overrides: Partial<SigmaEngineStatusResponse> = {}
): SigmaEngineStatusResponse {
  return {
    configured: true,
    engine_available: false,
    catalog_available: true,
    runtime_enabled: false,
    status: "disabled",
    loaded_rules_count: 21,
    invalid_rules_count: 0,
    http_ingestion_hook_active: false,
    kafka_ingestion_hook_active: false,
    diagnostics: [],
    diagnostic_message:
      "Sigma runtime detection is disabled by default; read-only rule catalog is available.",
    checked_at: "2026-12-05T14:30:00Z",
    ...overrides,
  }
}

describe("Day 40 DetectionResultsPanel Pagination, Timezone Filters & Error Recovery", () => {
  const originalFetch = global.fetch

  afterEach(() => {
    global.fetch = originalFetch
    jest.restoreAllMocks()
  })

  it("displays timezone-aware UTC timestamps, supports filter validation/recovery, and handles out-of-range page reset", async () => {
    const user = userEvent.setup()
    const item1 = makeResultItem(1)
    let callCount = 0

    global.fetch = jest.fn(async (input: RequestInfo | URL) => {
      callCount += 1
      const url = String(input)

      if (callCount === 1) {
        return mockFetchJson({
          items: [item1],
          count: 1,
          total: 25,
          limit: 20,
          offset: 0,
          has_more: true,
        })
      }

      if (callCount === 2) {
        // Simulated backend 503 failure when clicking Next page
        return mockFetchJson(
          { detail: "Detection results query timed out" },
          503,
          { "x-correlation-id": "corr-dr-503" }
        )
      }

      if (url.includes("offset=20")) {
        // Out-of-range empty page with non-zero total
        return mockFetchJson({
          items: [],
          count: 0,
          total: 25,
          limit: 20,
          offset: 20,
          has_more: false,
        })
      }

      return mockFetchJson({
        items: [item1],
        count: 1,
        total: 1,
        limit: 20,
        offset: 0,
        has_more: false,
      })
    }) as unknown as typeof fetch

    render(<DetectionResultsPanel onSelectResult={jest.fn()} />)

    // Timezone-aware UTC formatted timestamp renders
    expect(await screen.findByText("2026-12-05 11:01:00 UTC")).toBeInTheDocument()
    expect(screen.getByText(/Showing 1–1 of 25 results \(Page 1 of 2\)/i)).toBeInTheDocument()

    // Invalid time range rejected client-side before fetch
    fireEvent.change(screen.getByLabelText(/Filter results from start time/i), {
      target: { value: "2026-12-05T12:00" },
    })
    fireEvent.change(screen.getByLabelText(/Filter results up to end time/i), {
      target: { value: "2026-12-05T10:00" },
    })
    await user.click(screen.getByRole("button", { name: /Apply Filters/i }))
    expect(
      screen.getByText(/Start time must be earlier than or equal to End time/i)
    ).toBeInTheDocument()

    // Clear invalid timestamps and trigger page 2 -> 503 API ErrorState (never silent empty!)
    fireEvent.change(screen.getByLabelText(/Filter results from start time/i), {
      target: { value: "" },
    })
    fireEvent.change(screen.getByLabelText(/Filter results up to end time/i), {
      target: { value: "" },
    })
    await user.click(screen.getByRole("button", { name: "Next detection results page" }))

    const alert = await screen.findByRole("alert")
    expect(alert).toHaveTextContent(/Unable to Query Detection Results/i)
    expect(alert).toHaveTextContent(/corr-dr-503/i)

    // Retry on offset=20 hits out-of-range EmptyState -> Return to Page 1 recovers cleanly
    await user.click(screen.getByRole("button", { name: /Try again/i }))
    expect(await screen.findByText("No detection results on this page")).toBeInTheDocument()
    await user.click(screen.getByRole("button", { name: "Return to Page 1" }))
    expect(await screen.findByText("wks-soc-1")).toBeInTheDocument()
  })

  it("preserves Per-Event Results filters & page offset when opening and closing DetailPanel in DetectionDashboard", async () => {
    const user = userEvent.setup()
    const item1 = makeResultItem(1)
    const item21 = makeResultItem(21)
    const observedResultUrls: string[] = []

    global.fetch = jest.fn(async (input: RequestInfo | URL) => {
      const url = String(input)
      if (url.includes(`${DETECTION_RESULTS_ENDPOINT}/${item21.detection_id}`)) {
        return mockFetchJson(item21)
      }
      if (url.includes(DETECTION_RESULTS_ENDPOINT)) {
        observedResultUrls.push(url)
        const isPage2 = url.includes("offset=20")
        return mockFetchJson({
          items: [isPage2 ? item21 : item1],
          count: 1,
          total: 21,
          limit: 20,
          offset: isPage2 ? 20 : 0,
          has_more: !isPage2,
        })
      }
      if (url.includes("/api/v1/detections/rules")) {
        return mockFetchJson({ items: [], count: 0 })
      }
      if (url.includes("/api/v1/detections")) {
        return mockFetchJson({ items: [], count: 0, total: 0, limit: 20, offset: 0, has_more: false })
      }
      return mockFetchJson({ detail: "Not found" }, 404)
    }) as unknown as typeof fetch

    render(<DetectionDashboard />)
    await screen.findByText(/No detections found/i)

    await user.click(screen.getByRole("tab", { name: /Per-Event Results/i }))
    expect(await screen.findByText("wks-soc-1")).toBeInTheDocument()

    // Navigate to Page 2
    await user.click(screen.getByRole("button", { name: "Next detection results page" }))
    expect(await screen.findByText("wks-soc-21")).toBeInTheDocument()

    // Open detail view and verify redacted explanation + UTC timestamp + truncated long evidence without [object Object]
    await user.click(
      screen.getByRole("button", { name: `Inspect detection result ${item21.detection_id}` })
    )
    const detail = await screen.findByLabelText("Detection result detail view")
    expect(detail).toHaveTextContent("2026-12-05 11:21:00 UTC")
    expect(detail).toHaveTextContent("Authorization=[REDACTED]")
    expect(detail).not.toHaveTextContent("topsecret123")
    expect(detail).not.toHaveTextContent("rule_21.yml")
    expect(detail).not.toHaveTextContent("alert_burst_score")

    // Go Back to Results -> lifted filter state preserves offset=20!
    await user.click(screen.getByRole("button", { name: /Back to detection results list/i }))
    expect(await screen.findByText("wks-soc-21")).toBeInTheDocument()
    expect(observedResultUrls[observedResultUrls.length - 1]).toContain("offset=20")
  })
})

describe("Day 40 SigmaCatalogPanel — 21-Rule Catalog, Disabled Runtime Guard & Malformed Handling", () => {
  const originalFetch = global.fetch

  afterEach(() => {
    global.fetch = originalFetch
    jest.restoreAllMocks()
  })

  it("displays populated 21-rule catalog cleanly, clarifies disabled runtime even if hooks show standby, and exposes no activation controls", async () => {
    const user = userEvent.setup()
    const allRules = Array.from({ length: 21 }, (_, idx) => makeSigmaRule(idx + 1))

    global.fetch = jest.fn(async (input: RequestInfo | URL) => {
      const url = String(input)
      if (url.includes(SIGMA_STATUS_ENDPOINT)) {
        // Deliberately test hook true + runtime_enabled false edge case to confirm UI never implies active detection
        return mockFetchJson(
          makeStatusResponse({
            http_ingestion_hook_active: true,
            kafka_ingestion_hook_active: false,
          })
        )
      }
      if (url.includes(SIGMA_RULES_ENDPOINT)) {
        const parsed = new URL(url, "http://localhost:8000")
        const offset = Number(parsed.searchParams.get("offset") ?? "0")
        const limit = Number(parsed.searchParams.get("limit") ?? "20")
        const slice = allRules.slice(offset, offset + limit)
        const body: SigmaRuleCatalogListResponse = {
          items: slice,
          count: slice.length,
          total: allRules.length,
          limit,
          offset,
          has_more: offset + slice.length < allRules.length,
          runtime_enabled: false,
          engine_available: false,
          catalog_available: true,
        }
        return mockFetchJson(body)
      }
      return mockFetchJson({ detail: "Not found" }, 404)
    }) as unknown as typeof fetch

    render(<SigmaCatalogPanel />)

    await screen.findByText("Status: DISABLED")
    const statusCard = screen.getByLabelText("Sigma engine operational status")
    expect(statusCard).toHaveTextContent("Status: DISABLED")
    expect(statusCard).toHaveTextContent("Runtime Detection: Disabled (Default)")
    expect(statusCard).toHaveTextContent("Catalog: Available")
    expect(statusCard).toHaveTextContent("Engine: Inactive")
    expect(statusCard).toHaveTextContent("Loaded Rules: 21")
    expect(statusCard).toHaveTextContent("HTTP Hook: Standby (Runtime Disabled)")
    expect(statusCard).toHaveTextContent("Kafka Hook: Inactive")
    expect(statusCard).toHaveTextContent("Checked: 2026-12-05 14:30:00 UTC")
    expect(
      within(statusCard).getByLabelText("Sigma runtime detection disabled notice")
    ).toBeInTheDocument()

    // No runtime-activation toggle/button exists
    expect(
      screen.queryByRole("button", { name: /Enable Sigma|Activate Sigma/i })
    ).not.toBeInTheDocument()
    expect(
      screen.queryByRole("switch", { name: /Sigma/i })
    ).not.toBeInTheDocument()

    // Catalog renders Page 1 (1–20 of 21) and paginates to rule #21
    const catalogCard = screen.getByLabelText("Sanitized Sigma rule catalog")
    expect(catalogCard).toHaveTextContent("Catalog Total: 21")
    expect(catalogCard).toHaveTextContent("Showing 1–20 of 21 rules (Page 1 of 2)")
    expect(catalogCard).toHaveTextContent("Curated Sigma Rule #1")

    await user.click(screen.getByRole("button", { name: "Next Sigma catalog page" }))
    expect(await screen.findByText("Curated Sigma Rule #21")).toBeInTheDocument()
    expect(catalogCard).toHaveTextContent("Showing 21–21 of 21 rules (Page 2 of 2)")
  })

  it("surfaces explicit ErrorState on malformed status/catalog payloads instead of silent empty success", async () => {
    global.fetch = jest.fn(async (input: RequestInfo | URL) => {
      const url = String(input)
      if (url.includes(SIGMA_STATUS_ENDPOINT)) {
        // Malformed status payload missing boolean flags
        return mockFetchJson({ status: "disabled", loaded_rules_count: "21" })
      }
      if (url.includes(SIGMA_RULES_ENDPOINT)) {
        // Malformed catalog item missing rule_hash
        return mockFetchJson({
          items: [{ rule_id: "broken_rule", title: "Broken", severity: 3 }],
          count: 1,
          total: 1,
          limit: 20,
          offset: 0,
          has_more: false,
        })
      }
      return mockFetchJson({}, 404)
    }) as unknown as typeof fetch

    render(<SigmaCatalogPanel />)

    await waitFor(() => {
      expect(screen.getByText("Unable to Load Sigma Status")).toBeInTheDocument()
      expect(screen.getByText("Unable to Load Sigma Catalog")).toBeInTheDocument()
    })
  })
})

describe("Day 40 Keyboard Accessibility & Partial Detail Edge Cases", () => {
  const originalFetch = global.fetch

  afterEach(() => {
    global.fetch = originalFetch
    jest.restoreAllMocks()
  })

  it("supports WAI-ARIA arrow-key navigation between workspace tabs and renders oversized/malformed detail fields safely", async () => {
    global.fetch = jest.fn(async (input: RequestInfo | URL) => {
      const url = String(input)
      if (url.includes(SIGMA_STATUS_ENDPOINT)) return mockFetchJson(makeStatusResponse())
      if (url.includes(SIGMA_RULES_ENDPOINT)) {
        return mockFetchJson({
          items: [],
          count: 0,
          total: 0,
          limit: 20,
          offset: 0,
          has_more: false,
          runtime_enabled: false,
          engine_available: false,
          catalog_available: true,
        })
      }
      if (url.includes(DETECTION_RESULTS_ENDPOINT)) {
        return mockFetchJson({ items: [], count: 0, total: 0, limit: 20, offset: 0, has_more: false })
      }
      if (url.includes("/api/v1/detections/rules")) {
        return mockFetchJson({ items: [], count: 0 })
      }
      return mockFetchJson({ items: [], count: 0, total: 0, limit: 20, offset: 0, has_more: false })
    }) as unknown as typeof fetch

    render(<DetectionDashboard />)
    await screen.findByText(/No detections found/i)
    await screen.findByText(/No detection rules registered/i)
    const legacyTab = screen.getByRole("tab", { name: /Deterministic Detections/i })
    const resultsTab = screen.getByRole("tab", { name: /Per-Event Results/i })
    const sigmaTab = screen.getByRole("tab", { name: /Sigma Rule Catalog/i })

    expect(legacyTab).toHaveAttribute("aria-controls", "detection-tabpanel-legacy")
    legacyTab.focus()
    fireEvent.keyDown(legacyTab, { key: "ArrowRight" })
    expect(resultsTab).toHaveAttribute("aria-selected", "true")
    expect(document.activeElement).toBe(resultsTab)

    fireEvent.keyDown(resultsTab, { key: "ArrowRight" })
    expect(sigmaTab).toHaveAttribute("aria-selected", "true")
    expect(document.activeElement).toBe(sigmaTab)

    fireEvent.keyDown(sigmaTab, { key: "Home" })
    expect(legacyTab).toHaveAttribute("aria-selected", "true")
    await screen.findByText(/No detections found/i)

    const hostileResult = makeResultItem(99, {
      source_event_ref: {
        event_id: "20000000-0000-4000-8000-000000000099",
        timestamp: "not-a-timestamp",
        host: "wks Bearer tok-leak-xyz",
        event_type: "process.create",
      },
      evidence: [
        {
          field: "password",
          value: { token: "sk-supersecret1234567890", raw: "postgresql://u:p@db/app" },
          indicator: "secret=abc999",
        },
      ],
    })

    render(
      <DetectionResultDetailPanel
        result={hostileResult}
        isLoading={false}
        error={null}
        onBack={jest.fn()}
      />
    )
    expect(screen.queryByText(/tok-leak-xyz/)).not.toBeInTheDocument()
    expect(screen.queryByText(/sk-supersecret1234567890/)).not.toBeInTheDocument()
    expect(screen.queryByText(/\[object Object\]/)).not.toBeInTheDocument()
  })

  it("maintains responsive DashboardShell drawer, overflow-x-auto tables, and min-w-0 Sigma cards across desktop/tablet/mobile widths", async () => {
    const user = userEvent.setup()
    const item = makeResultItem(7)
    const sigmaRule = makeSigmaRule(7)

    global.fetch = jest.fn(async (input: RequestInfo | URL) => {
      const url = String(input)
      if (url.includes(SIGMA_STATUS_ENDPOINT)) return mockFetchJson(makeStatusResponse())
      if (url.includes(SIGMA_RULES_ENDPOINT)) {
        return mockFetchJson({
          items: [sigmaRule],
          count: 1,
          total: 21,
          limit: 20,
          offset: 0,
          has_more: true,
          runtime_enabled: false,
          engine_available: false,
          catalog_available: true,
        })
      }
      if (url.includes(DETECTION_RESULTS_ENDPOINT)) {
        return mockFetchJson({
          items: [item],
          count: 1,
          total: 1,
          limit: 20,
          offset: 0,
          has_more: false,
        })
      }
      if (url.includes("/api/v1/detections/rules")) return mockFetchJson({ items: [], count: 0 })
      return mockFetchJson({ items: [], count: 0, total: 0, limit: 20, offset: 0, has_more: false })
    }) as unknown as typeof fetch

    for (const width of [1440, 768, 390]) {
      Object.defineProperty(window, "innerWidth", { writable: true, configurable: true, value: width })
      fireEvent(window, new Event("resize"))

      const { unmount } = render(
        <DashboardShell>
          <DetectionDashboard />
        </DashboardShell>
      )

      await screen.findByText(/No detections found/i)

      // Open Per-Event Results tab and check scroll-safe table container
      await user.click(screen.getByRole("tab", { name: /Per-Event Results/i }))
      const resultHost = await screen.findByText("wks-soc-7")
      const scrollWrapper = resultHost.closest(".overflow-x-auto")
      expect(scrollWrapper).not.toBeNull()

      // Open Sigma tab and confirm min-w-0 break-words card structure
      await user.click(screen.getByRole("tab", { name: /Sigma Rule Catalog/i }))
      const ruleTitle = await screen.findByText("Curated Sigma Rule #7")
      const cardItem = ruleTitle.closest("li")
      expect(cardItem?.className).toContain("min-w-0")
      expect(cardItem?.className).toContain("overflow-hidden")

      if (width === 390) {
        const navTrigger = screen.getByRole("button", { name: /open navigation menu/i })
        await user.click(navTrigger)
        expect(screen.getByRole("dialog", { name: /mobile navigation drawer/i })).toBeInTheDocument()
      }

      unmount()
    }
  })
})
