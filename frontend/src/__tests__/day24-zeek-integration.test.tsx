import React from "react"
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react"
import {
  EventIngestionForm,
  NormalizedEventExplorer,
  NormalizedEventView,
  buildIngestionEnvelope,
  extractZeekConnectionDetails,
} from "@/features/events"
import { ApiError, ingestSecurityEvent, queryEvents } from "@/lib/api"
import type {
  IngestedEventRecord,
  NormalizedEventListResult,
  NormalizedSecurityEvent,
} from "@/types"

// Mock API boundaries only — unit/integration UI tests against Day 24 contracts
jest.mock("@/lib/api", () => {
  const actual = jest.requireActual("@/lib/api")
  return {
    ...actual,
    ingestSecurityEvent: jest.fn(),
    queryEvents: jest.fn(),
  }
})

const mockedIngest = ingestSecurityEvent as jest.MockedFunction<typeof ingestSecurityEvent>
const mockedQueryNormalized = queryEvents as jest.MockedFunction<
  typeof queryEvents
>

const SAMPLE_ZEEK_TSV =
  "1732530000.123456\tCHhAvVGS1DHFjwGM9\t10.0.1.15\t51234\t198.51.100.42\t443\ttcp\tssl\t1.25\t512\t1024\tSF\t-\t-\t0\tShADdaFf\t6\t612\t8\t1152\t-"

function makeZeekNormalizedEvent(
  overrides: Partial<NormalizedSecurityEvent> = {}
): NormalizedSecurityEvent {
  return {
    event_id: "33333333-3333-4333-8333-333333333333",
    ingestion_id: "11111111-1111-4111-8111-111111111111",
    timestamp: "2026-11-25T10:20:00Z",
    source: "zeek",
    host: "zeek-sensor-01",
    sensor_id: "zeek-sensor-01",
    event_category: "network",
    event_type: "network.connection",
    severity: 1,
    source_ip: "10.0.1.15",
    source_port: 51234,
    destination_ip: "198.51.100.42",
    destination_port: 443,
    protocol: "tcp",
    normalization_status: "normalized",
    enrichment_status: "completed",
    metadata: {
      source_event_id: "CHhAvVGS1DHFjwGM9",
      pipeline_version: "day24-norm-v1",
      ingest_time: "2026-11-25T10:20:02Z",
      sensor_id: "zeek-sensor-01",
      raw_hash: "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
      source_fields: {
        uid: "CHhAvVGS1DHFjwGM9",
        service: "ssl",
        conn_state: "SF",
        duration: 1.25,
        orig_bytes: 512,
        resp_bytes: 1024,
        orig_pkts: 6,
        resp_pkts: 8,
      },
    },
    ...overrides,
  }
}

function makeAuthNormalizedEvent(): NormalizedSecurityEvent {
  return {
    event_id: "44444444-4444-4444-8444-444444444444",
    ingestion_id: "22222222-2222-4222-8222-222222222222",
    timestamp: "2026-11-25T10:25:00Z",
    source: "auth",
    host: "auth-gateway-01",
    sensor_id: "auth-sensor-01",
    event_category: "authentication",
    event_type: "user.login.failed",
    severity: 3,
    source_ip: "203.0.113.10",
    source_port: 54321,
    protocol: "tcp",
    user: "admin",
    process: "sshd",
    normalization_status: "normalized",
    metadata: {
      source_event_id: "sshd-1234",
      pipeline_version: "day23-auth-v1",
    },
  }
}

describe("Day 24 — Zeek conn.log Frontend Integration", () => {
  beforeEach(() => {
    jest.clearAllMocks()
  })

  it("exposes supported Zeek and integrated Day 34 sources without advertising unsupported parser options", () => {
    render(<EventIngestionForm />)
    const sourceSelect = screen.getByLabelText(/telemetry format/i) as HTMLSelectElement
    const optionValues = Array.from(sourceSelect.options).map((o) => o.value)
    const optionLabels = Array.from(sourceSelect.options).map((o) => o.text)

    expect(optionLabels).toContain("Zeek (conn, dns, http, ssl, files, weird, notice)")
    expect(optionValues).toEqual(["", "zeek", "suricata", "sysmon", "auth", "windows_event_log"])
    expect(optionValues).not.toContain("auditd")
    expect(optionValues).not.toContain("osquery")
    expect(optionValues).not.toContain("custom")
  })

  it("builds a valid ingestion envelope for Zeek TSV and prevents accidental duplicate submit", async () => {
    let resolveRequest!: (val: Awaited<ReturnType<typeof ingestSecurityEvent>>) => void
    mockedIngest.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolveRequest = resolve
        })
    )

    render(<EventIngestionForm />)
    fireEvent.change(screen.getByLabelText(/telemetry format/i), { target: { value: "zeek" } })

    const sensorInput = screen.getByLabelText(/sensor id/i) as HTMLInputElement
    expect(sensorInput.value).toBe("zeek-sensor-01")
    fireEvent.change(sensorInput, { target: { value: "zeek-edge-02" } })

    const payloadInput = screen.getByLabelText(/raw payload \(zeek conn\.log \(tsv\)\)/i)
    fireEvent.change(payloadInput, { target: { value: SAMPLE_ZEEK_TSV } })

    const submitBtn = screen.getByRole("button", { name: /submit event/i })
    fireEvent.click(submitBtn)
    // Immediate double-click while hash/API request is in flight must not enqueue a 2nd request
    fireEvent.click(submitBtn)

    await waitFor(() => {
      expect(screen.getByRole("button", { name: /submitting/i })).toHaveAttribute(
        "aria-busy",
        "true"
      )
    })
    await waitFor(() => {
      expect(mockedIngest).toHaveBeenCalledTimes(1)
    })

    const sentPayload = mockedIngest.mock.calls[0][0]
    expect(sentPayload.source_type).toBe("zeek")
    expect(sentPayload.sensor_id).toBe("zeek-edge-02")
    expect(sentPayload.raw_payload).toBe(SAMPLE_ZEEK_TSV)
    expect(String(sentPayload.raw_hash)).toMatch(/^sha256:[0-9a-f]{64}$/)
    expect(String(sentPayload.ingestion_id)).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i
    )
    expect(new Date(String(sentPayload.ingest_time)).toISOString()).toBeTruthy()

    resolveRequest({
      ingestion_id: String(sentPayload.ingestion_id),
      status: "accepted",
      source_type: "zeek",
      normalization_status: "normalized",
      enrichment_status: "enriched",
      event_id: "evt-zeek-001",
      received_at: "2026-11-25T10:20:02Z",
      warnings: [],
    })

    expect(await screen.findByText(/event accepted for ingestion/i)).toBeInTheDocument()
    expect(screen.getByText("evt-zeek-001")).toBeInTheDocument()
    expect(screen.getByText("normalized")).toBeInTheDocument()
    expect(screen.getByText("Enriched")).toBeInTheDocument()
  })

  it("validates Sensor ID and raw payload before submitting Zeek telemetry", async () => {
    render(<EventIngestionForm />)
    fireEvent.change(screen.getByLabelText(/telemetry format/i), { target: { value: "zeek" } })
    fireEvent.click(screen.getByRole("button", { name: /submit event/i }))

    expect(await screen.findByRole("alert")).toHaveTextContent(/raw zeek conn\.log payload is required/i)
    expect(mockedIngest).not.toHaveBeenCalled()

    fireEvent.change(screen.getByLabelText(/sensor id/i), { target: { value: "   " } })
    fireEvent.change(screen.getByLabelText(/raw payload/i), { target: { value: SAMPLE_ZEEK_TSV } })
    fireEvent.click(screen.getByRole("button", { name: /submit event/i }))

    expect(await screen.findByRole("alert")).toHaveTextContent(/sensor id is required/i)
    expect(mockedIngest).not.toHaveBeenCalled()
  })

  it("displays explicit non-fabricated notice for unsupported and failed normalization responses", async () => {
    mockedIngest.mockResolvedValueOnce({
      ingestion_id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
      status: "accepted_with_warnings",
      source_type: "zeek",
      normalization_status: "unsupported",
      warnings: ["Unsupported Zeek log type"],
    })

    render(<EventIngestionForm />)
    fireEvent.change(screen.getByLabelText(/telemetry format/i), { target: { value: "zeek" } })
    fireEvent.change(screen.getByLabelText(/raw payload/i), { target: { value: "weird\tlog" } })
    fireEvent.click(screen.getByRole("button", { name: /submit event/i }))

    expect(
      await screen.findByText(/event ingested — normalization unsupported/i)
    ).toBeInTheDocument()
    expect(screen.getByText(/no normalized fields were fabricated/i)).toBeInTheDocument()
    expect(screen.getByText("Unsupported Zeek log type")).toBeInTheDocument()

    mockedIngest.mockResolvedValueOnce({
      ingestion_id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
      status: "accepted_with_warnings",
      source_type: "zeek",
      normalization_status: "failed",
      warnings: ["Day 7 parser requires JSON; TSV failed"],
    })

    fireEvent.click(screen.getByRole("button", { name: /submit event/i }))
    expect(await screen.findByText(/event ingested — normalization failed/i)).toBeInTheDocument()
    expect(screen.getByText(/backend normalization failed for this payload/i)).toBeInTheDocument()
    expect(screen.getByText("Day 7 parser requires JSON; TSV failed")).toBeInTheDocument()
  })

  it("surfaces 422 validation errors and 503/network failures with Request ID", async () => {
    mockedIngest.mockRejectedValueOnce(
      new ApiError(
        422,
        "Unprocessable Entity",
        { errors: [{ field: "raw_payload", message: "Invalid Zeek field count" }] },
        "req-422-zeek"
      )
    )

    render(<EventIngestionForm />)
    fireEvent.change(screen.getByLabelText(/telemetry format/i), { target: { value: "zeek" } })
    fireEvent.change(screen.getByLabelText(/raw payload/i), { target: { value: "bad\tdata" } })
    fireEvent.click(screen.getByRole("button", { name: /submit event/i }))

    expect(await screen.findByText("Validation Error")).toBeInTheDocument()
    expect(screen.getByText(/Invalid Zeek field count/)).toBeInTheDocument()
    expect(screen.getByText(/Request ID: req-422-zeek/)).toBeInTheDocument()

    mockedIngest.mockRejectedValueOnce(
      new ApiError(503, "Service Unavailable", undefined, "req-503-zeek")
    )

    fireEvent.click(screen.getByRole("button", { name: /submit event/i }))
    expect(await screen.findByText("Service Unavailable")).toBeInTheDocument()
    expect(screen.getByText(/Request ID: req-503-zeek/)).toBeInTheDocument()
  })

  it("renders Zeek connection details, distinct origin/destination, and provenance without risk fabrication", () => {
    const rawEnvelope: IngestedEventRecord = {
      ingestion_id: "11111111-1111-4111-8111-111111111111",
      source_type: "zeek",
      sensor_id: "zeek-sensor-01",
      ingest_time: "2026-11-25T10:20:02Z",
      raw_hash: "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
      payload_size_bytes: 112,
      status: "accepted",
      raw_payload_preview: SAMPLE_ZEEK_TSV,
    }
    const zeekEvent = makeZeekNormalizedEvent()

    render(<NormalizedEventView rawEnvelope={rawEnvelope} normalizedEvent={zeekEvent} />)

    const zeekSection = screen.getByRole("region", { name: /zeek network connection details/i })
    expect(within(zeekSection).getByText("CHhAvVGS1DHFjwGM9")).toBeInTheDocument()
    expect(within(zeekSection).getByText("10.0.1.15:51234")).toBeInTheDocument()
    expect(within(zeekSection).getByText("198.51.100.42:443")).toBeInTheDocument()
    expect(within(zeekSection).getByText("512 bytes · 6 pkts")).toBeInTheDocument()
    expect(within(zeekSection).getByText("1024 bytes · 8 pkts")).toBeInTheDocument()
    expect(within(zeekSection).getByText("ssl")).toBeInTheDocument()
    expect(within(zeekSection).getByText("1.25s")).toBeInTheDocument()
    expect(within(zeekSection).getAllByText("SF").length).toBeGreaterThanOrEqual(1)

    const provenanceSection = screen.getByRole("region", { name: /normalization provenance/i })
    expect(within(provenanceSection).getByText("CHhAvVGS1DHFjwGM9")).toBeInTheDocument()
    expect(within(provenanceSection).getByText("day24-norm-v1")).toBeInTheDocument()
    expect(within(provenanceSection).getByText("zeek-sensor-01")).toBeInTheDocument()
    expect(within(provenanceSection).getByText("2026-11-25T10:20:02Z")).toBeInTheDocument()

    // Ensure no fabricated maliciousness verdict is added to Zeek connection view
    expect(screen.queryByText(/malicious/i)).not.toBeInTheDocument()
    expect(screen.queryByText(/risk score/i)).not.toBeInTheDocument()
  })

  it("renders '—' for missing or unset Zeek fields and avoids undefined/null/misleading zero values", () => {
    const partialZeek = makeZeekNormalizedEvent({
      source_port: null,
      destination_port: null,
      protocol: null,
      metadata: {
        source_fields: {
          uid: "-",
          service: "(empty)",
          conn_state: "-",
          duration: "-",
          orig_bytes: null,
          resp_bytes: "-",
          orig_pkts: undefined,
          resp_pkts: null,
        },
      },
    })

    const details = extractZeekConnectionDetails(partialZeek)
    expect(details).not.toBeNull()
    expect(details?.uid).toBeNull()
    expect(details?.service).toBeNull()
    expect(details?.connState).toBeNull()
    expect(details?.durationSeconds).toBeNull()
    expect(details?.origBytes).toBeNull()
    expect(details?.respBytes).toBeNull()

    render(<NormalizedEventView normalizedEvent={partialZeek} />)
    const zeekSection = screen.getByRole("region", { name: /zeek network connection details/i })
    expect(within(zeekSection).queryByText(/undefined/i)).not.toBeInTheDocument()
    expect(within(zeekSection).queryByText(/\bnull\b/i)).not.toBeInTheDocument()
    expect(within(zeekSection).queryByText("(empty)")).not.toBeInTheDocument()
    expect(within(zeekSection).queryByText(/0 bytes/i)).not.toBeInTheDocument()
    expect(within(zeekSection).getAllByText("—").length).toBeGreaterThanOrEqual(7)
  })

  it("keeps auth normalized rendering intact without showing Zeek connection section", () => {
    const authEvent = makeAuthNormalizedEvent()
    render(<NormalizedEventView normalizedEvent={authEvent} />)

    expect(
      screen.queryByRole("region", { name: /zeek network connection details/i })
    ).not.toBeInTheDocument()
    expect(screen.getByText("admin")).toBeInTheDocument()
    expect(screen.getByText("sshd")).toBeInTheDocument()
    expect(screen.getByText("user.login.failed")).toBeInTheDocument()
  })

  it("filters Zeek conn.log and Auth events cleanly and supports pagination in NormalizedEventExplorer", async () => {
    const zeekEvt = makeZeekNormalizedEvent()
    const authEvt = makeAuthNormalizedEvent()

    const page1: NormalizedEventListResult = {
      items: [zeekEvt],
      count: 1,
      total: 30,
      limit: 20,
      offset: 0,
      has_more: true,
    }
    const authPage: NormalizedEventListResult = {
      items: [authEvt],
      count: 1,
      total: 1,
      limit: 20,
      offset: 0,
      has_more: false,
    }

    mockedQueryNormalized.mockResolvedValue(page1)
    render(<NormalizedEventExplorer />)

    expect(await screen.findByText("10.0.1.15:51234 → 198.51.100.42:443")).toBeInTheDocument()

    const filterSelect = screen.getByLabelText(/filter by source type/i) as HTMLSelectElement
    const filterValues = Array.from(filterSelect.options).map((o) => o.value)
    expect(filterValues).toContain("zeek")
    expect(filterValues).toContain("auth")
    expect(filterValues).toContain("windows_event_log")
    expect(filterValues).toContain("auditd")
    expect(filterValues).toContain("osquery")

    // Filter by zeek
    fireEvent.change(filterSelect, { target: { value: "zeek" } })
    await waitFor(() => {
      expect(mockedQueryNormalized).toHaveBeenLastCalledWith(
        expect.objectContaining({ source_type: "zeek", offset: 0 }),
        expect.anything()
      )
    })

    // Filter by auth
    mockedQueryNormalized.mockResolvedValueOnce(authPage)
    fireEvent.change(filterSelect, { target: { value: "auth" } })
    await waitFor(() => {
      expect(mockedQueryNormalized).toHaveBeenLastCalledWith(
        expect.objectContaining({ source_type: "auth", offset: 0 }),
        expect.anything()
      )
    })
    expect(await screen.findByText(/user\.login\.failed/i)).toBeInTheDocument()

    // Reset and verify pagination
    mockedQueryNormalized.mockResolvedValueOnce(page1)
    fireEvent.change(filterSelect, { target: { value: "" } })
    await waitFor(() => {
      expect(screen.getByRole("button", { name: /next/i })).not.toBeDisabled()
    })

    mockedQueryNormalized.mockResolvedValueOnce({
      items: [authEvt],
      count: 1,
      total: 30,
      limit: 20,
      offset: 20,
      has_more: false,
    })
    fireEvent.click(screen.getByRole("button", { name: /next/i }))
    await waitFor(() => {
      expect(mockedQueryNormalized).toHaveBeenLastCalledWith(
        expect.objectContaining({ offset: 20 }),
        expect.anything()
      )
    })
  })

  it("buildIngestionEnvelope generates valid SHA-256 hash and UUID v4 metadata", async () => {
    const env = await buildIngestionEnvelope("zeek", "zeek-01", SAMPLE_ZEEK_TSV)
    expect(env.source_type).toBe("zeek")
    expect(env.sensor_id).toBe("zeek-01")
    expect(env.raw_payload).toBe(SAMPLE_ZEEK_TSV)
    expect(env.raw_hash).toMatch(/^sha256:[0-9a-f]{64}$/)
    expect(env.ingestion_id).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i
    )
  })
})
