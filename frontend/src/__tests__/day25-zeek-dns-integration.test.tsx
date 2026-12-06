import React from "react"
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react"
import {
  EventIngestionForm,
  NormalizedEventExplorer,
  NormalizedEventView,
  buildIngestionEnvelope,
  extractZeekConnectionDetails,
  extractZeekDnsDetails,
} from "@/features/events"
import { ApiError, ingestSecurityEvent, queryEvents } from "@/lib/api"
import type {
  IngestedEventRecord,
  NormalizedEventListResult,
  NormalizedSecurityEvent,
} from "@/types"

// Isolated mocked HTTP/API unit & component tests for Day 25 Zeek DNS TSV integration.
// Do not report these mocked Jest cases as live backend or browser E2E checks.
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

const SAMPLE_ZEEK_DNS_TSV = [
  "#separator \\x09",
  "#set_separator\t,",
  "#empty_field\t(empty)",
  "#unset_field\t-",
  "#path\tdns",
  "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\ttrans_id\trtt\tquery\tqclass\tqclass_name\tqtype\tqtype_name\trcode\trcode_name\tAA\tTC\tRD\tRA\tZ\tanswers\tTTLs\trejected",
  "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tcount\tinterval\tstring\tcount\tstring\tcount\tstring\tcount\tstring\tbool\tbool\tbool\tbool\tcount\tvector[string]\tvector[interval]\tbool",
  "1732530000.123456\tC9xY1z2AbCdEf345\t10.0.1.15\t53535\t10.0.0.53\t53\tudp\t41234\t0.012\tapi.example.com\t1\tC_INTERNET\t1\tA\t0\tNOERROR\tF\tF\tT\tT\t0\t93.184.216.34,93.184.216.35\t300.0,300.0\tF",
].join("\n")

function makeZeekDnsNormalizedEvent(
  overrides: Partial<NormalizedSecurityEvent> = {}
): NormalizedSecurityEvent {
  return {
    event_id: "55555555-5555-4555-8555-555555555555",
    ingestion_id: "66666666-6666-4666-8666-666666666666",
    timestamp: "2026-11-25T10:00:00Z",
    source: "zeek",
    host: "zeek-sensor-01",
    sensor_id: "zeek-sensor-01",
    event_category: "network",
    event_type: "network.dns",
    severity: 1,
    source_ip: "10.0.1.15",
    source_port: 53535,
    destination_ip: "10.0.0.53",
    destination_port: 53,
    protocol: "udp",
    domain: "api.example.com",
    normalization_status: "normalized",
    enrichment_status: "enriched",
    metadata: {
      source_event_id: "C9xY1z2AbCdEf345",
      pipeline_version: "day25-norm-v1",
      ingest_time: "2026-11-25T10:00:02Z",
      sensor_id: "zeek-sensor-01",
      raw_hash: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      source_fields: {
        log_type: "dns",
        log_format: "zeek_tsv",
        uid: "C9xY1z2AbCdEf345",
        trans_id: 41234,
        rtt: 0.012,
        qclass: 1,
        qclass_name: "C_INTERNET",
        qtype: 1,
        qtype_name: "A",
        rcode: 0,
        rcode_name: "NOERROR",
        AA: false,
        TC: false,
        RD: true,
        RA: true,
        Z: 0,
        answers: ["93.184.216.34", "93.184.216.35"],
        TTLs: [300, 300],
        rejected: false,
      },
    },
    ...overrides,
  }
}

function makeZeekConnNormalizedEvent(): NormalizedSecurityEvent {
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
    metadata: {
      source_event_id: "CHhAvVGS1DHFjwGM9",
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
    event_category: "auth",
    event_type: "auth.failure",
    severity: 2,
    source_ip: "203.0.113.10",
    source_port: 54321,
    protocol: "ssh",
    user: "admin",
    process: "sshd",
    normalization_status: "normalized",
    metadata: {
      source_event_id: "sshd-1234",
      pipeline_version: "day23-auth-v1",
    },
  }
}

describe("Day 25 — Zeek DNS TSV Frontend Integration (Mocked HTTP)", () => {
  beforeEach(() => {
    jest.clearAllMocks()
  })

  it("allows selecting Zeek DNS TSV under source_type 'zeek' and shows concise DNS TSV directive hint", () => {
    render(<EventIngestionForm />)

    fireEvent.change(screen.getByLabelText(/telemetry format/i), { target: { value: "zeek" } })
    const logTypeSelect = screen.getByLabelText(/zeek log type/i) as HTMLSelectElement
    expect(Array.from(logTypeSelect.options).map((o) => o.value)).toEqual([
      "conn",
      "dns",
      "http",
      "ssl",
      "files",
      "weird",
      "notice",
    ])

    fireEvent.change(logTypeSelect, { target: { value: "dns" } })
    expect(screen.getByLabelText(/raw payload \(zeek dns\.log \(tsv\)\)/i)).toBeInTheDocument()
    expect(screen.getByText(/expected directives: #separator/i)).toBeInTheDocument()

    // Example button populates realistic Zeek dns.log TSV sample cleanly
    fireEvent.click(screen.getByRole("button", { name: /load example dns tsv/i }))
    const textarea = screen.getByLabelText(/raw payload \(zeek dns\.log \(tsv\)\)/i) as HTMLTextAreaElement
    expect(textarea.value).toContain("#path\tdns")
    expect(textarea.value).toContain("api.example.com")
  })

  it("constructs compliant IngestionEnvelope (source_type 'zeek'), prevents duplicate submit, and renders DNS ingestion result (mocked)", async () => {
    let resolveRequest!: (val: Awaited<ReturnType<typeof ingestSecurityEvent>>) => void
    mockedIngest.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolveRequest = resolve
        })
    )

    render(<EventIngestionForm />)
    fireEvent.change(screen.getByLabelText(/telemetry format/i), { target: { value: "zeek" } })
    fireEvent.change(screen.getByLabelText(/zeek log type/i), { target: { value: "dns" } })

    const sensorInput = screen.getByLabelText(/sensor id/i) as HTMLInputElement
    expect(sensorInput.value).toBe("zeek-sensor-01")
    fireEvent.change(sensorInput, { target: { value: "zeek-dns-edge-01" } })

    const payloadInput = screen.getByLabelText(/raw payload \(zeek dns\.log \(tsv\)\)/i)
    fireEvent.change(payloadInput, { target: { value: SAMPLE_ZEEK_DNS_TSV } })

    const submitBtn = screen.getByRole("button", { name: /submit event/i })
    fireEvent.click(submitBtn)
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

    const envelope = mockedIngest.mock.calls[0][0]
    expect(Object.keys(envelope).sort()).toEqual([
      "ingest_time",
      "ingestion_id",
      "raw_hash",
      "raw_payload",
      "sensor_id",
      "source_type",
    ])
    expect(envelope.source_type).toBe("zeek")
    expect(envelope.sensor_id).toBe("zeek-dns-edge-01")
    expect(envelope.raw_payload).toBe(SAMPLE_ZEEK_DNS_TSV)
    expect(String(envelope.raw_hash)).toMatch(/^sha256:[0-9a-f]{64}$/)

    resolveRequest({
      ingestion_id: String(envelope.ingestion_id),
      status: "accepted",
      source_type: "zeek",
      normalization_status: "normalized",
      enrichment_status: "enriched",
      event_id: "evt-dns-001",
      received_at: "2026-11-25T10:00:02Z",
      warnings: [],
    })

    expect(await screen.findByText(/event accepted for ingestion/i)).toBeInTheDocument()
    expect(screen.getByText("evt-dns-001")).toBeInTheDocument()
    expect(screen.getByText("normalized")).toBeInTheDocument()
    expect(screen.getByText("Enriched")).toBeInTheDocument()
  })

  it("validates empty DNS TSV input and renders backend 422 & normalization failure honestly (mocked)", async () => {
    render(<EventIngestionForm />)
    fireEvent.change(screen.getByLabelText(/telemetry format/i), { target: { value: "zeek" } })
    fireEvent.change(screen.getByLabelText(/zeek log type/i), { target: { value: "dns" } })

    fireEvent.click(screen.getByRole("button", { name: /submit event/i }))
    expect(await screen.findByRole("alert")).toHaveTextContent(
      /raw zeek dns\.log payload is required/i
    )
    expect(mockedIngest).not.toHaveBeenCalled()

    // 422 validation failure from backend
    mockedIngest.mockRejectedValueOnce(
      new ApiError(
        422,
        "Unprocessable Entity",
        { errors: [{ field: "raw_payload", message: "Zeek DNS TSV column count mismatch" }] },
        "req-dns-422"
      )
    )
    fireEvent.change(screen.getByLabelText(/raw payload \(zeek dns\.log \(tsv\)\)/i), {
      target: { value: "#path\tdns\nbad_row" },
    })
    fireEvent.click(screen.getByRole("button", { name: /submit event/i }))

    expect(await screen.findByText("Validation Error")).toBeInTheDocument()
    expect(screen.getByText(/Zeek DNS TSV column count mismatch/)).toBeInTheDocument()
    expect(screen.getByText(/Request ID: req-dns-422/)).toBeInTheDocument()

    // Backend reports failed normalization — never pretend success
    mockedIngest.mockResolvedValueOnce({
      ingestion_id: "77777777-7777-4777-8777-777777777777",
      status: "accepted_with_warnings",
      source_type: "zeek",
      normalization_status: "failed",
      warnings: ["Unsupported Zeek TSV log type; parser rejected payload"],
    })
    fireEvent.click(screen.getByRole("button", { name: /submit event/i }))

    expect(await screen.findByText(/event ingested — normalization failed/i)).toBeInTheDocument()
    expect(
      screen.getByText(/Unsupported Zeek TSV log type; parser rejected payload/i)
    ).toBeInTheDocument()
  })

  it("renders normalized DNS details, TTLs, answers, flags, and provenance in NormalizedEventView cleanly", () => {
    const rawEnvelope: IngestedEventRecord = {
      ingestion_id: "66666666-6666-4666-8666-666666666666",
      source_type: "zeek",
      sensor_id: "zeek-sensor-01",
      ingest_time: "2026-11-25T10:00:02Z",
      raw_hash: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      payload_size_bytes: 280,
      status: "accepted",
      raw_payload_preview: "#separator \\x09\n#path\tdns\n...",
    }
    const dnsEvt = makeZeekDnsNormalizedEvent()

    expect(extractZeekConnectionDetails(dnsEvt)).toBeNull()
    const parsedDns = extractZeekDnsDetails(dnsEvt)
    expect(parsedDns).not.toBeNull()
    expect(parsedDns?.answers).toEqual(["93.184.216.34", "93.184.216.35"])
    expect(parsedDns?.ttls).toEqual([300, 300])

    render(<NormalizedEventView rawEnvelope={rawEnvelope} normalizedEvent={dnsEvt} />)

    // Pure DNS events do not show redundant Zeek conn.log byte/packet counters
    expect(
      screen.queryByRole("region", { name: /zeek network connection details/i })
    ).not.toBeInTheDocument()

    // Raw ingestion envelope remains distinct from normalized & DNS sections
    expect(screen.getByRole("region", { name: /raw ingestion envelope/i })).toBeInTheDocument()
    expect(screen.getByRole("region", { name: /normalized security event/i })).toBeInTheDocument()

    const dnsSection = screen.getByRole("region", { name: /zeek dns details/i })
    expect(within(dnsSection).getByText("api.example.com")).toBeInTheDocument()
    expect(within(dnsSection).getByText("A (1)")).toBeInTheDocument()
    expect(within(dnsSection).getByText("C_INTERNET (1)")).toBeInTheDocument()
    expect(within(dnsSection).getAllByText("NOERROR (0)").length).toBeGreaterThanOrEqual(1)
    expect(within(dnsSection).getByText("41234")).toBeInTheDocument()
    expect(within(dnsSection).getByText("udp")).toBeInTheDocument()
    expect(within(dnsSection).getByText("10.0.1.15:53535")).toBeInTheDocument()
    expect(within(dnsSection).getByText("10.0.0.53:53")).toBeInTheDocument()
    expect(within(dnsSection).getByText("0.012s")).toBeInTheDocument()
    expect(within(dnsSection).getByText("300s, 300s")).toBeInTheDocument()
    expect(within(dnsSection).getByText("93.184.216.34")).toBeInTheDocument()
    expect(within(dnsSection).getByText("93.184.216.35")).toBeInTheDocument()
    expect(within(dnsSection).getByText("AA=F")).toBeInTheDocument()
    expect(within(dnsSection).getByText("RD=T")).toBeInTheDocument()
    expect(within(dnsSection).getByText("RA=T")).toBeInTheDocument()
    expect(within(dnsSection).getByText("Z=0")).toBeInTheDocument()
    expect(within(dnsSection).getByText("rejected=F")).toBeInTheDocument()

    const provSection = screen.getByRole("region", { name: /normalization provenance/i })
    expect(within(provSection).getByText("C9xY1z2AbCdEf345")).toBeInTheDocument()
    expect(within(provSection).getByText("day25-norm-v1")).toBeInTheDocument()
    expect(
      within(provSection).getByText(
        "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
      )
    ).toBeInTheDocument()
  })

  it("handles missing answers, empty answers, and omitted DNS optional fields without fabricating flags or resolution state", () => {
    const emptyAnswersDns = makeZeekDnsNormalizedEvent({
      source_port: null,
      destination_port: null,
      metadata: {
        source_fields: {
          log_type: "dns",
          uid: "Cempty123",
          rcode: 3,
          rcode_name: "NXDOMAIN",
          answers: [],
          TTLs: "-",
        },
      },
    })

    const { rerender } = render(<NormalizedEventView normalizedEvent={emptyAnswersDns} />)
    const dnsSection = screen.getByRole("region", { name: /zeek dns details/i })
    expect(within(dnsSection).getByText("No answer records returned (0)")).toBeInTheDocument()
    expect(within(dnsSection).getAllByText("NXDOMAIN (3)").length).toBeGreaterThanOrEqual(1)
    expect(within(dnsSection).queryByText("Query Flags")).not.toBeInTheDocument()
    expect(within(dnsSection).queryByText(/resolved/i)).not.toBeInTheDocument()

    // Missing/unset answers ('-') should render '—' rather than claiming 0 returned answers
    const missingAnswersDns = makeZeekDnsNormalizedEvent({
      metadata: {
        source_fields: {
          log_type: "dns",
          uid: "Cmissing123",
          answers: "-",
        },
      },
    })
    rerender(<NormalizedEventView normalizedEvent={missingAnswersDns} />)
    const updatedSection = screen.getByRole("region", { name: /zeek dns details/i })
    expect(
      within(updatedSection).queryByText(/no answer records returned/i)
    ).not.toBeInTheDocument()
    expect(within(updatedSection).queryByText(/undefined/i)).not.toBeInTheDocument()
    expect(within(updatedSection).getAllByText("—").length).toBeGreaterThanOrEqual(6)
  })

  it("renders DNS summary in NormalizedEventExplorer alongside conn.log and auth events and preserves filters (mocked)", async () => {
    const dnsEvt = makeZeekDnsNormalizedEvent()
    const missingAnswersDnsEvt = makeZeekDnsNormalizedEvent({
      event_id: "88888888-8888-4888-8888-888888888888",
      domain: "pending.example.com",
      metadata: {
        source_fields: {
          log_type: "dns",
          qtype_name: "AAAA",
        },
      },
    })
    const connEvt = makeZeekConnNormalizedEvent()
    const authEvt = makeAuthNormalizedEvent()

    const listResult: NormalizedEventListResult = {
      items: [dnsEvt, missingAnswersDnsEvt, connEvt, authEvt],
      count: 4,
      total: 4,
      limit: 20,
      offset: 0,
      has_more: false,
    }
    mockedQueryNormalized.mockResolvedValue(listResult)

    render(<NormalizedEventExplorer />)

    // DNS row displays query, qtype, rcode, answer count, endpoints
    expect(
      await screen.findByText("api.example.com · A · NOERROR · 2 answers")
    ).toBeInTheDocument()
    expect(screen.getAllByText("10.0.1.15:53535 → 10.0.0.53:53").length).toBeGreaterThanOrEqual(1)

    // Missing answers DNS row does not fabricate 0 answers or undefined
    expect(screen.getByText("pending.example.com · AAAA")).toBeInTheDocument()

    // Connection and auth rows continue rendering normally
    expect(screen.getByText("10.0.1.15:51234 → 198.51.100.42:443")).toBeInTheDocument()
    expect(screen.getByText("auth / auth.failure")).toBeInTheDocument()

    // Filter by Zeek, Network category, and event_type network.dns
    fireEvent.change(screen.getByLabelText(/filter by source type/i), {
      target: { value: "zeek" },
    })
    await waitFor(() => {
      expect(mockedQueryNormalized).toHaveBeenLastCalledWith(
        expect.objectContaining({ source_type: "zeek", offset: 0 }),
        expect.anything()
      )
    })

    fireEvent.change(screen.getByLabelText(/filter by event category/i), {
      target: { value: "network" },
    })
    await waitFor(() => {
      expect(mockedQueryNormalized).toHaveBeenLastCalledWith(
        expect.objectContaining({ source_type: "zeek", event_category: "network", offset: 0 }),
        expect.anything()
      )
    })

    fireEvent.change(screen.getByLabelText(/filter by event type/i), {
      target: { value: "network.dns" },
    })
    fireEvent.click(screen.getByRole("button", { name: /^search$/i }))
    await waitFor(() => {
      expect(mockedQueryNormalized).toHaveBeenLastCalledWith(
        expect.objectContaining({
          source_type: "zeek",
          event_category: "network",
          event_type: "network.dns",
          offset: 0,
        }),
        expect.anything()
      )
    })
  })

  it("buildIngestionEnvelope generates valid SHA-256 and UUID v4 for Zeek DNS TSV", async () => {
    const env = await buildIngestionEnvelope("zeek", "zeek-sensor-01", SAMPLE_ZEEK_DNS_TSV)
    expect(env.source_type).toBe("zeek")
    expect(env.sensor_id).toBe("zeek-sensor-01")
    expect(env.raw_payload).toBe(SAMPLE_ZEEK_DNS_TSV)
    expect(String(env.raw_hash)).toMatch(/^sha256:[0-9a-f]{64}$/)
    expect(String(env.ingestion_id)).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i
    )
  })
})
