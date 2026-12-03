import React from "react"
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import {
  buildNormalizedEventsQueryString,
  hasActiveMetadataFlag,
  ingestSecurityEvent,
  mapNormalizedEventResponse,
  queryNormalizedEvents,
} from "@/lib/api"
import { EventIngestionForm } from "@/features/events/event-ingestion-form"
import { NormalizedEventExplorer } from "@/features/events/normalized-event-explorer"
import { NormalizedEventView } from "@/features/events/normalized-event-view"
import { MAX_RAW_PAYLOAD_BYTES } from "@/features/events/envelope-utils"
import type {
  IngestedEventRecord,
  NormalizedEventResponse,
  NormalizedSecurityEvent,
} from "@/types"

// -----------------------------------------------------------------------------
// Day 33 Mocked HTTP / JSDOM Regression Suite
// Tests frontend truthfulness & compatibility with the Week 5 backend contract
// (Sysmon XML-only, SourceTypeEnum explorer filters, possible_duplicate,
// raw_truncated, timestamp_future, timestamp_stale, and 64 KiB byte policy).
// NOT live backend integration or Chrome E2E.
// -----------------------------------------------------------------------------

function mockJsonResponse(body: unknown, status = 200): Response {
  const raw = JSON.stringify(body)
  return {
    ok: status >= 200 && status < 300,
    status,
    statusText: status >= 200 && status < 300 ? "OK" : "Error",
    headers: {
      get: (name: string) =>
        name.toLowerCase() === "content-type" ? "application/json" : null,
    } as Headers,
    text: async () => raw,
    json: async () => JSON.parse(raw),
  } as Response
}

const makeWireEvent = (
  overrides: Partial<Record<string, unknown>> = {}
): Record<string, unknown> => ({
  event_id: "11111111-1111-4111-8111-111111111111",
  ingestion_id: "22222222-2222-4222-8222-222222222222",
  raw_envelope_id: 1,
  timestamp: "2026-12-03T10:00:00Z",
  source_type: "sysmon",
  sensor_id: "sysmon-sensor-01",
  event_category: "process",
  event_type: "process.create",
  host: "win-ws-01.corp.local",
  user: "analyst",
  process: "powershell.exe",
  command_line: "powershell.exe -NoProfile -Command Get-Date",
  severity: 2,
  metadata: {},
  normalization_status: "normalized",
  normalization_errors: [],
  normalization_warnings: [],
  created_at: "2026-12-03T10:00:01Z",
  ...overrides,
})

const makeUiEvent = (
  overrides: Partial<NormalizedSecurityEvent> = {}
): NormalizedSecurityEvent => ({
  event_id: "11111111-1111-4111-8111-111111111111",
  ingestion_id: "22222222-2222-4222-8222-222222222222",
  timestamp: "2026-12-03T10:00:00Z",
  source: "sysmon",
  sensor_id: "sysmon-sensor-01",
  event_category: "process",
  event_type: "process.create",
  host: "win-ws-01.corp.local",
  user: "analyst",
  process: "powershell.exe",
  command_line: "powershell.exe -NoProfile -Command Get-Date",
  severity: 2,
  metadata: {},
  normalization_status: "normalized",
  ...overrides,
})

describe("Day 33 — Task A: Sysmon XML-only form label, hint, and valid placeholder", () => {
  it("labels Sysmon as XML-only, explicitly rejects Sysmon JSON in hint, and provides valid Sysmon XML with TimeCreated", async () => {
    render(<EventIngestionForm />)

    const formatSelect = screen.getByLabelText(/telemetry format/i) as HTMLSelectElement
    const sysmonOption = Array.from(formatSelect.options).find(
      (opt) => opt.value === "sysmon"
    )
    expect(sysmonOption).toBeDefined()
    expect(sysmonOption?.textContent).toBe("Sysmon (XML only)")
    expect(sysmonOption?.textContent).not.toMatch(/XML\s*\/\s*JSON/i)

    await userEvent.selectOptions(formatSelect, "sysmon")

    const hint = screen.getByText(/Sysmon JSON is not accepted/i)
    expect(hint).toHaveTextContent(/raw Sysmon XML/i)
    expect(hint).toHaveTextContent(/TimeCreated SystemTime/i)

    const textarea = screen.getByLabelText(/Raw Payload \(Sysmon \(XML only\)\)/i) as HTMLTextAreaElement
    const placeholder = textarea.placeholder
    expect(placeholder).toMatch(/^<Event[\s>]/i)
    expect(placeholder).toContain("<System>")
    expect(placeholder).toContain("<EventID>1</EventID>")
    expect(placeholder).toMatch(/<TimeCreated\s+SystemTime="\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z"\s*\/>/)
    expect(placeholder).toContain("<Computer>")
    expect(placeholder).toContain("<EventData>")
    expect(placeholder).toContain('Name="CommandLine"')
    expect(placeholder).not.toMatch(/<!DOCTYPE|<!ENTITY/i)
  })
})

describe("Day 33 — Task B: Source filter parity in NormalizedEventExplorer (Mocked fetch)", () => {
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

  it("exposes windows_event_log, auditd, and osquery filters marked Filter Only and queries exact backend contract values", async () => {
    fetchMock.mockImplementation((input: RequestInfo | URL) => {
      const url = String(input)
      const params = new URL(url, "http://localhost").searchParams
      const sourceParam = params.get("source_type")
      const items = sourceParam
        ? [
            makeWireEvent({
              event_id: null,
              source_type: sourceParam,
              normalization_status: "unsupported",
            }),
          ]
        : [makeWireEvent()]

      return Promise.resolve(
        mockJsonResponse({
          items,
          count: 1,
          total: 1,
          limit: 20,
          offset: 0,
          has_more: false,
        })
      )
    })

    render(<NormalizedEventExplorer />)
    await screen.findByText("process / process.create")

    const sourceSelect = screen.getByLabelText(/filter by source type/i) as HTMLSelectElement
    const optionEntries = Array.from(sourceSelect.options).map((o) => ({
      value: o.value,
      label: o.textContent ?? "",
    }))

    expect(optionEntries).toEqual(
      expect.arrayContaining([
        { value: "zeek", label: "Zeek (conn.log / dns.log)" },
        { value: "sysmon", label: "Sysmon" },
        { value: "suricata", label: "Suricata" },
        { value: "auth", label: "Auth" },
        { value: "windows_event_log", label: "Windows Event Log (Filter Only)" },
        { value: "auditd", label: "Auditd (Filter Only)" },
        { value: "osquery", label: "osquery (Filter Only)" },
        { value: "custom", label: "Custom" },
      ])
    )

    for (const src of ["windows_event_log", "auditd", "osquery"] as const) {
      await userEvent.selectOptions(sourceSelect, src)
      await waitFor(() => {
        const lastUrl = String(fetchMock.mock.calls[fetchMock.mock.calls.length - 1][0])
        const parsed = new URL(lastUrl, "http://localhost").searchParams
        expect(parsed.get("source_type")).toBe(src)
      })
      const qs = buildNormalizedEventsQueryString({ source_type: src })
      expect(new URLSearchParams(qs).get("source_type")).toBe(src)
    }
  })
})

describe("Day 33 — Task C & E: Duplicate badge, metadata flag typing, and missing/malformed metadata", () => {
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

  it("displays duplicate badge in Explorer rows ONLY when metadata.possible_duplicate === true", async () => {
    fetchMock.mockResolvedValueOnce(
      mockJsonResponse({
        items: [
          makeWireEvent({
            event_id: "evt-dup-true",
            host: "host-dup-true",
            metadata: { possible_duplicate: true },
          }),
          makeWireEvent({
            event_id: "evt-dup-false",
            host: "host-dup-false",
            metadata: { possible_duplicate: false },
          }),
          makeWireEvent({
            event_id: "evt-dup-absent",
            host: "host-dup-absent",
            metadata: {},
          }),
          makeWireEvent({
            event_id: "evt-dup-malformed",
            host: "host-dup-malformed",
            metadata: { possible_duplicate: "true" },
          }),
        ],
        count: 4,
        total: 4,
        limit: 20,
        offset: 0,
        has_more: false,
      })
    )

    render(<NormalizedEventExplorer />)

    const rowTrue = (await screen.findByText("host-dup-true")).closest("tr")!
    const rowFalse = screen.getByText("host-dup-false").closest("tr")!
    const rowAbsent = screen.getByText("host-dup-absent").closest("tr")!
    const rowMalformed = screen.getByText("host-dup-malformed").closest("tr")!

    expect(within(rowTrue).getByText("duplicate")).toBeInTheDocument()
    expect(within(rowFalse).queryByText("duplicate")).not.toBeInTheDocument()
    expect(within(rowAbsent).queryByText("duplicate")).not.toBeInTheDocument()
    expect(within(rowMalformed).queryByText("duplicate")).not.toBeInTheDocument()
  })

  it("renders Duplicate, Raw Payload Truncated, Future Timestamp, and Stale Timestamp independently of rawEnvelope only when true", () => {
    const { rerender } = render(
      <NormalizedEventView
        normalizedEvent={makeUiEvent({
          metadata: {
            possible_duplicate: true,
            raw_truncated: true,
            timestamp_future: true,
            timestamp_stale: true,
          },
        })}
      />
    )

    expect(
      screen.getByLabelText("Normalized event metadata possible_duplicate")
    ).toHaveTextContent("Duplicate")
    expect(
      screen.getByLabelText("Normalized event metadata raw_truncated")
    ).toHaveTextContent("Raw Payload Truncated")
    expect(screen.getByText(/raw_truncated=true/i)).toBeInTheDocument()
    expect(
      screen.getByLabelText("Normalized event metadata timestamp_future")
    ).toHaveTextContent("Future Timestamp")
    expect(
      screen.getByLabelText("Normalized event metadata timestamp_stale")
    ).toHaveTextContent("Stale Timestamp")

    // When rawEnvelope is present alongside normalizedEvent, raw_envelope badge also remains preserved
    const rawEnvelope: IngestedEventRecord = {
      ingestion_id: "22222222-2222-4222-8222-222222222222",
      status: "accepted",
      possible_duplicate: true,
    }
    rerender(
      <NormalizedEventView
        rawEnvelope={rawEnvelope}
        normalizedEvent={makeUiEvent({ metadata: { possible_duplicate: true } })}
      />
    )
    expect(screen.getByText("duplicate raw_hash")).toBeInTheDocument()
    expect(
      screen.getByLabelText("Normalized event metadata possible_duplicate")
    ).toHaveTextContent("Duplicate")

    // False, null, absent, and non-boolean strings never activate flags
    rerender(
      <NormalizedEventView
        normalizedEvent={makeUiEvent({
          metadata: {
            possible_duplicate: false,
            raw_truncated: null,
            timestamp_future: "true" as unknown as boolean,
            timestamp_stale: 1 as unknown as boolean,
          },
        })}
      />
    )
    expect(screen.queryByLabelText("Normalized event metadata flags")).not.toBeInTheDocument()
  })

  it("preserves absent duplicate flags without fabricating false and sanitizes malformed boolean metadata keys", async () => {
    const mappedAbsent = mapNormalizedEventResponse(
      makeWireEvent({ metadata: {} }) as unknown as NormalizedEventResponse
    )
    expect("possible_duplicate" in mappedAbsent.metadata).toBe(false)
    expect(hasActiveMetadataFlag(mappedAbsent.metadata, "possible_duplicate")).toBe(false)

    const mappedMalformedFlags = mapNormalizedEventResponse(
      makeWireEvent({
        metadata: {
          possible_duplicate: "true",
          raw_truncated: "yes",
          timestamp_future: 1,
          timestamp_stale: { flag: true },
        },
      }) as unknown as NormalizedEventResponse
    )
    expect(mappedMalformedFlags.metadata.possible_duplicate).toBeNull()
    expect(mappedMalformedFlags.metadata.raw_truncated).toBeNull()
    expect(mappedMalformedFlags.metadata.timestamp_future).toBeNull()
    expect(mappedMalformedFlags.metadata.timestamp_stale).toBeNull()
    expect(hasActiveMetadataFlag(mappedMalformedFlags.metadata, "possible_duplicate")).toBe(false)

    // Wire queries accept true/false boolean flags accurately
    fetchMock.mockResolvedValueOnce(
      mockJsonResponse({
        items: [
          makeWireEvent({
            metadata: { possible_duplicate: true, raw_truncated: false },
          }),
        ],
        count: 1,
        total: 1,
        limit: 20,
        offset: 0,
        has_more: false,
      })
    )
    const queried = await queryNormalizedEvents()
    expect(queried.items[0].metadata.possible_duplicate).toBe(true)
    expect(queried.items[0].metadata.raw_truncated).toBe(false)
  })
})

describe("Day 33 — Task D: Authoritative 64 KiB byte policy & raw_truncated feedback (Mocked fetch)", () => {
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

  it("shows live HTTP 422 / raw_truncated warning above 65,536 bytes, blocks client oversubmit consistently, and renders backend raw_truncated badge when returned", async () => {
    render(<EventIngestionForm />)
    await userEvent.selectOptions(screen.getByLabelText(/telemetry format/i), "sysmon")

    const textarea = screen.getByLabelText(/Raw Payload \(Sysmon \(XML only\)\)/i)
    const oversized = `<Event>${"X".repeat(MAX_RAW_PAYLOAD_BYTES)}</Event>`
    fireEvent.change(textarea, { target: { value: oversized } })

    expect(
      screen.getByText(/Current backend HTTP ingestion rejects oversized payloads with HTTP 422/i)
    ).toBeInTheDocument()

    await userEvent.click(screen.getByRole("button", { name: /submit event/i }))
    expect(await screen.findByRole("alert")).toHaveTextContent(
      /exceeding the 65,536-byte \(64 KiB\) backend limit \(POST \/api\/v1\/events\/ingest rejects oversized payloads with HTTP 422\)/i
    )
    expect(fetchMock).not.toHaveBeenCalled()

    // Also verifies ingestSecurityEvent + EventIngestionForm surface backend raw_truncated: true safely
    fetchMock.mockResolvedValueOnce(
      mockJsonResponse({
        ingestion_id: "22222222-2222-4222-8222-222222222222",
        event_id: null,
        status: "accepted_with_warnings",
        source_type: "sysmon",
        normalization_status: "normalized_with_warnings",
        possible_duplicate: false,
        raw_truncated: true,
        warnings: ["raw_payload truncated to 65536 bytes"],
      })
    )
    const validSmallXml =
      '<Event><System><EventID>1</EventID><TimeCreated SystemTime="2026-12-03T10:00:00Z"/></System></Event>'
    fireEvent.change(textarea, { target: { value: validSmallXml } })
    await userEvent.click(screen.getByRole("button", { name: /submit event/i }))

    expect(await screen.findByText("Raw Payload Truncated")).toBeInTheDocument()

    // Direct API helper preserves raw_truncated only when boolean
    fetchMock.mockResolvedValueOnce(
      mockJsonResponse({
        ingestion_id: "ing-trunc-api",
        status: "accepted_with_warnings",
        raw_truncated: true,
      })
    )
    const apiRes = await ingestSecurityEvent({
      ingestion_id: "ing-trunc-api",
      source_type: "sysmon",
      sensor_id: "sysmon-sensor-01",
      raw_payload: validSmallXml,
    })
    expect(apiRes.raw_truncated).toBe(true)
  })
})
