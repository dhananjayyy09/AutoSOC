import React from "react"
import { render, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import {
  buildNormalizedEventsQueryString,
  fetchNormalizedEventById,
  isValidUuidV4,
  mapNormalizedEventResponse,
  queryNormalizedEvents,
} from "@/lib/api"
import { NormalizedEventExplorer } from "@/features/events/normalized-event-explorer"
import { NormalizedEventView } from "@/features/events/normalized-event-view"
import type {
  NormalizedEventResponse,
  NormalizedSecurityEvent,
} from "@/types"

// -----------------------------------------------------------------------------
// Day 32 Normalized Security Event Contract & Malformed-Data Suite
// Executed against mocked `global.fetch` in JSDOM (NOT live backend or browser
// E2E). Tests all normalized schema fields, nullable fields, malformed API
// responses, metadata isolation, filter/pagination serialization, and safe
// rendering in Explorer list + NormalizedEventView detail views.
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

const makeFullWireEvent = (
  overrides: Partial<Record<string, unknown>> = {}
): Record<string, unknown> => ({
  event_id: "11111111-1111-4111-8111-111111111111",
  ingestion_id: "22222222-2222-4222-8222-222222222222",
  raw_envelope_id: 19,
  timestamp: "2026-12-03T10:00:00.000Z",
  source_type: "zeek",
  sensor_id: "zeek-sensor-edge-01",
  event_category: "network",
  event_type: "network.dns",
  host: "zeek-sensor-edge-01.corp.local",
  user: "alice",
  source_ip: "10.0.1.50",
  destination_ip: "8.8.8.8",
  source_port: 53535,
  destination_port: 53,
  protocol: "udp",
  process: "systemd-resolved",
  file_hash: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  domain: "c2.example.invalid",
  command_line: "dig @8.8.8.8 c2.example.invalid",
  severity: 4,
  metadata: {
    pipeline_version: "0.2.0",
    source_event_id: "C9xY1z2AbCdEf345",
    ingest_time: "2026-12-03T10:00:01.000Z",
    source_fields: {
      log_type: "dns",
      uid: "C9xY1z2AbCdEf345",
      query: "c2.example.invalid",
      qtype: 1,
      qtype_name: "A",
      rcode: 0,
      rcode_name: "NOERROR",
      answers: ["203.0.113.10"],
      TTLs: [300],
    },
  },
  normalization_status: "normalized",
  normalization_errors: [],
  normalization_warnings: ["Sample warning preserved"],
  enrichment_status: null,
  enrichment: null,
  created_at: "2026-12-03T10:00:02.000Z",
  ...overrides,
})

describe("Day 32 — Normalized Security Event Contract & Presentation (Mocked fetch / JSDOM)", () => {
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

  it("maps every backend NormalizedEventResponse field accurately including empty metadata and all nullable fields", async () => {
    const fullWire = makeFullWireEvent()
    fetchMock.mockResolvedValueOnce(
      mockJsonResponse({
        items: [fullWire],
        count: 1,
        total: 1,
        limit: 20,
        offset: 0,
        has_more: false,
      })
    )

    const listRes = await queryNormalizedEvents({ source_type: "zeek" })
    expect(listRes.items).toHaveLength(1)
    const evt = listRes.items[0]

    expect(evt.event_id).toBe("11111111-1111-4111-8111-111111111111")
    expect(evt.ingestion_id).toBe("22222222-2222-4222-8222-222222222222")
    expect(evt.raw_envelope_id).toBe(19)
    expect(evt.timestamp).toBe("2026-12-03T10:00:00.000Z")
    expect(evt.source).toBe("zeek")
    expect(evt.sensor_id).toBe("zeek-sensor-edge-01")
    expect(evt.event_category).toBe("network")
    expect(evt.event_type).toBe("network.dns")
    expect(evt.host).toBe("zeek-sensor-edge-01.corp.local")
    expect(evt.user).toBe("alice")
    expect(evt.source_ip).toBe("10.0.1.50")
    expect(evt.destination_ip).toBe("8.8.8.8")
    expect(evt.source_port).toBe(53535)
    expect(evt.destination_port).toBe(53)
    expect(evt.protocol).toBe("udp")
    expect(evt.process).toBe("systemd-resolved")
    expect(evt.file_hash).toBe(
      "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    )
    expect(evt.domain).toBe("c2.example.invalid")
    expect(evt.command_line).toBe("dig @8.8.8.8 c2.example.invalid")
    expect(evt.severity).toBe(4)
    expect(evt.normalization_status).toBe("normalized")
    expect(evt.warnings).toEqual(["Sample warning preserved"])
    expect((evt.metadata.source_fields as Record<string, unknown>).uid).toBe("C9xY1z2AbCdEf345")

    // Nullable failed-normalization backend shape preserves nulls & empty metadata without fabrication
    const nullableWire = makeFullWireEvent({
      event_id: null,
      timestamp: null,
      source_type: "windows_event_log",
      event_category: null,
      event_type: null,
      host: null,
      user: null,
      source_ip: null,
      destination_ip: null,
      source_port: null,
      destination_port: null,
      protocol: null,
      process: null,
      file_hash: null,
      domain: null,
      command_line: null,
      severity: null,
      metadata: {},
      normalization_status: "failed",
      normalization_errors: ["Parser failed cleanly"],
      normalization_warnings: [],
    })
    fetchMock.mockResolvedValueOnce(
      mockJsonResponse({ items: [nullableWire], count: 1, limit: 20, offset: 0, total: 1 })
    )
    const nullableRes = await queryNormalizedEvents()
    const failedEvt = nullableRes.items[0]
    expect(failedEvt.event_id).toBeNull()
    expect(failedEvt.timestamp).toBeNull()
    expect(failedEvt.source).toBe("windows_event_log")
    expect(failedEvt.event_category).toBeNull()
    expect(failedEvt.host).toBeNull()
    expect(failedEvt.source_port).toBeNull()
    expect(failedEvt.destination_port).toBeNull()
    expect(failedEvt.severity).toBeNull()
    expect(failedEvt.metadata).toEqual({})
    expect(failedEvt.normalization_status).toBe("failed")
    expect(failedEvt.errors).toEqual(["Parser failed cleanly"])
  })

  it("validates UUID v4 format and rejects missing fields, bad IDs, invalid source_type, and malformed metadata", async () => {
    expect(isValidUuidV4("11111111-1111-4111-8111-111111111111")).toBe(true)
    expect(isValidUuidV4("11111111-1111-1111-8111-111111111111")).toBe(false) // v1 rejected
    expect(isValidUuidV4("not-a-uuid")).toBe(false)

    // Pre-request identifier validation rejects whitespace, control chars, and overlong IDs locally
    await expect(fetchNormalizedEventById("id with spaces")).rejects.toThrow("Invalid event ID")
    await expect(fetchNormalizedEventById("evt\x00id")).rejects.toThrow("Invalid event ID")
    await expect(fetchNormalizedEventById("a".repeat(129))).rejects.toThrow("Invalid event ID")
    expect(fetchMock).not.toHaveBeenCalled()

    // Invalid wire payloads: bad source_type, empty string event_id, numeric event_id, malformed array/string metadata, wrong envelope
    const malformedCases = [
      { items: [makeFullWireEvent({ source_type: "unknown_rogue_parser" })] },
      { items: [makeFullWireEvent({ source_type: 123 })] },
      { items: [makeFullWireEvent({ event_id: "" })] },
      { items: [makeFullWireEvent({ event_id: 999 })] },
      { items: [makeFullWireEvent({ event_id: "id with spaces" })] },
      { items: [makeFullWireEvent({ ingestion_id: "" })] },
      { items: [makeFullWireEvent({ metadata: ["not", "an", "object"] })] },
      { items: [makeFullWireEvent({ metadata: "corrupt-metadata-string" })] },
      { unexpected_root: [] },
    ]
    for (const badBody of malformedCases) {
      fetchMock.mockResolvedValueOnce(mockJsonResponse(badBody))
      await expect(queryNormalizedEvents()).rejects.toThrow(
        "Malformed response from normalized events endpoint"
      )
    }
  })

  it("sanitizes hostile metadata keys, overlong/invalid timestamps, bad severity/ports, and deeply nested metadata", () => {
    const hostileMetadataJson = JSON.parse(`{
      "event_id": "11111111-1111-4111-8111-111111111111",
      "ingestion_id": "22222222-2222-4222-8222-222222222222",
      "raw_envelope_id": 1,
      "timestamp": "${"T".repeat(120)}",
      "source_type": "Sysmon",
      "sensor_id": "s1",
      "severity": true,
      "source_port": 70000,
      "destination_port": -1,
      "metadata": {
        "__proto__": { "polluted": true },
        "constructor": { "bad": true },
        "deep": { "a": { "b": { "c": { "d": { "e": { "f": "too-deep" } } } } } },
        "source_fields": { "CommandLine": "<script>alert(1)</script>" }
      },
      "normalization_status": "normalized",
      "normalization_errors": [],
      "normalization_warnings": [],
      "created_at": "bad\u202ets"
    }`) as NormalizedEventResponse

    const mapped = mapNormalizedEventResponse(hostileMetadataJson)
    expect(({} as Record<string, unknown>).polluted).toBeUndefined()
    expect(Object.prototype.hasOwnProperty.call(mapped.metadata, "__proto__")).toBe(false)
    expect(Object.prototype.hasOwnProperty.call(mapped.metadata, "constructor")).toBe(false)
    expect(mapped.source).toBe("sysmon")
    expect(mapped.timestamp).toBeNull()
    expect(mapped.created_at).toBeUndefined()
    expect(mapped.severity).toBeNull()
    expect(mapped.source_port).toBeNull()
    expect(mapped.destination_port).toBeNull()
    expect((mapped.metadata.source_fields as Record<string, unknown>).CommandLine).toBe(
      "<script>alert(1)</script>"
    )
  })

  it("serializes backend-compatible explorer filter and pagination params while stripping control-char inputs", () => {
    const qs = buildNormalizedEventsQueryString({
      limit: 500,
      offset: 40,
      search: "bad\u202esearch",
      source_type: "sysmon",
      normalization_status: "normalized_with_warnings",
      event_category: "process",
      event_type: "  PROCESS.CREATE ",
      severity: 5,
      host: "win-host-01",
      domain: "  SUB.EXAMPLE.COM..  ",
      ip: "198.51.100.1",
      source_ip: "10.0.0.5",
      destination_ip: "2001:db8::1",
      start_time: "2026-12-03T00:00:00Z",
      end_time: "2026-12-03T12:00:00Z",
      sort_by: "severity",
      sort_order: "asc",
    })
    const params = new URLSearchParams(qs)
    expect(params.get("limit")).toBe("100")
    expect(params.get("offset")).toBe("40")
    expect(params.has("search")).toBe(false)
    expect(params.get("source_type")).toBe("sysmon")
    expect(params.get("event_type")).toBe("process.create")
    expect(params.get("domain")).toBe("sub.example.com")
    expect(params.get("severity")).toBe("5")
    expect(params.get("sort_by")).toBe("severity")
    expect(params.get("sort_order")).toBe("asc")
  })

  it("renders event list, event detail without rawEnvelope, empty metadata, and untrusted text safely", async () => {
    const wire = makeFullWireEvent({
      host: '<img src=x onerror="alert(1)">.corp.local',
      user: "<script>alert(2)</script>",
      command_line: "powershell -enc <svg onload=alert(3)>",
      metadata: {},
    })
    fetchMock.mockResolvedValueOnce(
      mockJsonResponse({
        items: [wire],
        count: 1,
        total: 1,
        limit: 20,
        offset: 0,
        has_more: false,
      })
    )

    const onSelect = jest.fn()
    const { container: explorerContainer, unmount } = render(
      <NormalizedEventExplorer onSelectNormalizedEvent={onSelect} />
    )

    expect(await within(explorerContainer).findByText("network / network.dns")).toBeInTheDocument()
    expect(within(explorerContainer).getByText("HIGH")).toBeInTheDocument()
    expect(within(explorerContainer).getByText("2026-12-03T10:00:00.000Z")).toBeInTheDocument()
    expect(explorerContainer.querySelector("script, img, [onerror], [onload]")).toBeNull()

    await userEvent.click(within(explorerContainer).getByRole("button", { name: /Inspect normalized event/i }))
    expect(onSelect).toHaveBeenCalledTimes(1)
    const selectedEvent = onSelect.mock.calls[0][0] as NormalizedSecurityEvent
    unmount()

    // Inspecting detail directly from Explorer (no rawEnvelope) shows Ingestion ID, all normalized fields, and safe fallback on malformed props
    const { container: viewContainer, rerender } = render(
      <NormalizedEventView normalizedEvent={selectedEvent} />
    )
    const normRegion = within(viewContainer).getByRole("region", { name: "Normalized security event" })
    expect(within(normRegion).getByText("11111111-1111-4111-8111-111111111111")).toBeInTheDocument()
    expect(within(normRegion).getByText("22222222-2222-4222-8222-222222222222")).toBeInTheDocument()
    expect(within(normRegion).getByText("10.0.1.50:53535")).toBeInTheDocument()
    expect(within(normRegion).getByText("8.8.8.8:53")).toBeInTheDocument()
    expect(within(normRegion).getByText('<img src=x onerror="alert(1)">.corp.local')).toBeInTheDocument()
    expect(within(normRegion).getByText("<script>alert(2)</script>")).toBeInTheDocument()
    expect(viewContainer.querySelector("script, img, [onerror], [onload]")).toBeNull()

    // Malformed runtime props (unexpected object in host field + array metadata) fail safely without "[object Object]"
    const malformedDirectEvent: NormalizedSecurityEvent = {
      ...selectedEvent,
      host: { nested: "bad" } as unknown as string,
      metadata: ["bad-array"] as unknown as Record<string, unknown>,
    }
    rerender(<NormalizedEventView normalizedEvent={malformedDirectEvent} />)
    expect(viewContainer.textContent).not.toContain("[object Object]")
  })
})
