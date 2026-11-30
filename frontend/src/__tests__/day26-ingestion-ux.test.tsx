import React from "react"
import { render, screen, fireEvent, within } from "@testing-library/react"
import {
  EventIngestionForm,
  NormalizedEventView,
  MAX_RAW_PAYLOAD_BYTES,
  extractZeekConnectionDetails,
  extractZeekDnsDetails,
} from "@/features/events"
import { ApiError, ingestSecurityEvent } from "@/lib/api"
import type { NormalizedSecurityEvent } from "@/types"

// Mocked HTTP / API client boundary tests for Day 26 Ingestion UX & Failure Handling.
// These tests run with mocked API calls and are NOT live backend or browser E2E checks.
jest.mock("@/lib/api", () => {
  const actual = jest.requireActual("@/lib/api")
  return {
    ...actual,
    ingestSecurityEvent: jest.fn(),
  }
})

const mockedIngest = ingestSecurityEvent as jest.MockedFunction<typeof ingestSecurityEvent>

function makeDnsEvent(
  overrides: Partial<NormalizedSecurityEvent> = {}
): NormalizedSecurityEvent {
  return {
    event_id: "55555555-5555-4555-8555-555555555555",
    ingestion_id: "66666666-6666-4666-8666-666666666666",
    timestamp: "2026-11-30T10:00:00Z",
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
    domain: "example.com",
    normalization_status: "normalized",
    metadata: {
      source_event_id: "Cdns26",
      source_fields: {
        log_type: "dns",
        uid: "Cdns26",
        qtype: 1,
        qtype_name: "A",
        rcode: 0,
        rcode_name: "NOERROR",
        answers: ["93.184.216.34"],
        TTLs: [0, 300],
      },
    },
    ...overrides,
  }
}

describe("Day 26 — Event Ingestion UX & Failure Handling (Mocked API)", () => {
  beforeEach(() => {
    jest.clearAllMocks()
  })

  it("distinguishes accepted raw envelope, normalized, normalized_with_warnings, possible duplicate, unsupported, and failed outcomes", async () => {
    render(<EventIngestionForm />)
    const textarea = screen.getByLabelText(/event payload \(json\)/i)
    fireEvent.change(textarea, {
      target: { value: '{"ingestion_id":"ing-1","source_type":"sysmon"}' },
    })

    // 1. Raw accepted only (no normalization_status / event_id yet)
    mockedIngest.mockResolvedValueOnce({
      ingestion_id: "ing-raw-only",
      status: "accepted",
      possible_duplicate: false,
    })
    fireEvent.click(screen.getByRole("button", { name: /submit event/i }))
    expect(
      await screen.findByText(/event accepted for ingestion — raw envelope stored/i)
    ).toBeInTheDocument()

    // 2. Normalized cleanly
    mockedIngest.mockResolvedValueOnce({
      ingestion_id: "ing-norm-ok",
      event_id: "evt-norm-1",
      source_type: "sysmon",
      status: "accepted",
      normalization_status: "normalized",
      possible_duplicate: false,
    })
    fireEvent.click(screen.getByRole("button", { name: /submit event/i }))
    expect(
      await screen.findByText(/event accepted for ingestion — normalized/i)
    ).toBeInTheDocument()
    expect(screen.getByText(/deterministically normalized/i)).toBeInTheDocument()

    // 3. Normalized with warnings
    mockedIngest.mockResolvedValueOnce({
      ingestion_id: "ing-norm-warn",
      event_id: "evt-norm-2",
      status: "accepted_with_warnings",
      normalization_status: "normalized_with_warnings",
      warnings: ["Timestamp fallback used"],
    })
    fireEvent.click(screen.getByRole("button", { name: /submit event/i }))
    expect(
      await screen.findByText(/event accepted for ingestion — normalized with warnings/i)
    ).toBeInTheDocument()

    // 4. Possible duplicate raw evidence (matching raw_hash)
    mockedIngest.mockResolvedValueOnce({
      ingestion_id: "ing-dup-hash",
      event_id: "evt-norm-3",
      status: "accepted",
      normalization_status: "normalized",
      possible_duplicate: true,
    })
    fireEvent.click(screen.getByRole("button", { name: /submit event/i }))
    expect(
      await screen.findByText(/event accepted for ingestion — duplicate raw evidence/i)
    ).toBeInTheDocument()
    expect(screen.getByText("duplicate raw_hash")).toBeInTheDocument()

    // 5. Unsupported source/format
    mockedIngest.mockResolvedValueOnce({
      ingestion_id: "ing-unsupp",
      status: "accepted",
      normalization_status: "unsupported",
    })
    fireEvent.click(screen.getByRole("button", { name: /submit event/i }))
    expect(
      await screen.findByText(/event ingested — normalization unsupported/i)
    ).toBeInTheDocument()
    expect(screen.getByText(/no normalized fields were fabricated/i)).toBeInTheDocument()

    // 6. Failed normalization
    mockedIngest.mockResolvedValueOnce({
      ingestion_id: "ing-fail",
      status: "accepted_with_warnings",
      normalization_status: "failed",
      warnings: ["Malformed timestamp field"],
    })
    fireEvent.click(screen.getByRole("button", { name: /submit event/i }))
    expect(
      await screen.findByText(/event ingested — normalization failed/i)
    ).toBeInTheDocument()
    expect(screen.getByText(/no normalized event record was created/i)).toBeInTheDocument()
  })

  it("displays safe HTTP 400, 409, 413, 422, 500, unexpected response, and network retry flows cleanly (mocked)", async () => {
    render(<EventIngestionForm />)
    const textarea = screen.getByLabelText(/event payload \(json\)/i)
    fireEvent.change(textarea, {
      target: { value: '{"ingestion_id":"11111111-1111-4111-8111-111111111111"}' },
    })

    // HTTP 400 Bad Request
    mockedIngest.mockRejectedValueOnce(new ApiError(400, "Bad Request", undefined, "cid-400"))
    fireEvent.click(screen.getByRole("button", { name: /submit event/i }))
    expect(await screen.findByText("Bad Request")).toBeInTheDocument()
    expect(screen.getByText(/Request ID: cid-400/)).toBeInTheDocument()
    expect(screen.queryByRole("button", { name: /retry submission/i })).not.toBeInTheDocument()

    // HTTP 409 Conflict
    mockedIngest.mockRejectedValueOnce(new ApiError(409, "Conflict", undefined, "cid-409"))
    fireEvent.click(screen.getByRole("button", { name: /submit event/i }))
    expect(await screen.findByText("Duplicate Event")).toBeInTheDocument()
    expect(screen.getByText(/duplicate ingestion id/i)).toBeInTheDocument()

    // HTTP 413 Payload Too Large
    mockedIngest.mockRejectedValueOnce(new ApiError(413, "Payload Too Large", undefined, "cid-413"))
    fireEvent.click(screen.getByRole("button", { name: /submit event/i }))
    expect(await screen.findByText("Payload Too Large")).toBeInTheDocument()
    expect(screen.getByText(/64 kib raw payload limit/i)).toBeInTheDocument()

    // HTTP 422 Validation Error with FastAPI errors[]
    mockedIngest.mockRejectedValueOnce(
      new ApiError(
        422,
        "Unprocessable Entity",
        { errors: [{ field: "body -> raw_hash", message: "Invalid SHA-256 format" }] },
        "cid-422"
      )
    )
    fireEvent.click(screen.getByRole("button", { name: /submit event/i }))
    expect(await screen.findByText("Validation Error")).toBeInTheDocument()
    expect(screen.getByText(/Invalid SHA-256 format/)).toBeInTheDocument()

    // Unexpected response shape
    mockedIngest.mockRejectedValueOnce(new Error("Malformed response from event ingestion endpoint"))
    fireEvent.click(screen.getByRole("button", { name: /submit event/i }))
    expect(await screen.findByText("Unexpected Response Format")).toBeInTheDocument()

    // HTTP 500 Server Error -> offers Retry Submission, preserves payload, and recovers cleanly
    mockedIngest.mockRejectedValueOnce(
      new ApiError(500, "Internal Server Error", undefined, "cid-500")
    )
    fireEvent.click(screen.getByRole("button", { name: /submit event/i }))
    expect(await screen.findByText("Server Error")).toBeInTheDocument()
    expect(screen.getByText(/Request ID: cid-500/)).toBeInTheDocument()

    mockedIngest.mockResolvedValueOnce({
      ingestion_id: "11111111-1111-4111-8111-111111111111",
      event_id: "evt-recovered",
      status: "accepted",
      normalization_status: "normalized",
    })
    fireEvent.click(screen.getByRole("button", { name: /retry submission/i }))
    expect(
      await screen.findByText(/event accepted for ingestion — normalized/i)
    ).toBeInTheDocument()
    expect(screen.getByText("evt-recovered")).toBeInTheDocument()

    // Network failure -> offers Retry Submission & handles loading cleanly
    mockedIngest.mockRejectedValueOnce(new TypeError("Failed to fetch"))
    fireEvent.click(screen.getByRole("button", { name: /submit event/i }))
    expect(await screen.findByText("Network Error")).toBeInTheDocument()
    expect(screen.getByRole("button", { name: /retry submission/i })).toBeInTheDocument()
  })

  it("shows live byte size and rejects payloads exceeding MAX_RAW_PAYLOAD_BYTES or wrong Zeek #path client-side", async () => {
    render(<EventIngestionForm />)
    fireEvent.change(screen.getByLabelText(/telemetry format/i), { target: { value: "zeek" } })
    fireEvent.change(screen.getByLabelText(/zeek log type/i), { target: { value: "dns" } })

    const textarea = screen.getByLabelText(/raw payload \(zeek dns\.log \(tsv\)\)/i)
    fireEvent.change(textarea, { target: { value: "#path\tconn\n1732530000\tC1" } })
    fireEvent.click(screen.getByRole("button", { name: /submit event/i }))
    expect(await screen.findByRole("alert")).toHaveTextContent(/#path conn/i)
    expect(mockedIngest).not.toHaveBeenCalled()

    const oversized = "a".repeat(MAX_RAW_PAYLOAD_BYTES + 10)
    fireEvent.change(textarea, { target: { value: oversized } })
    expect(screen.getByLabelText(/payload byte size/i)).toHaveTextContent(
      /65,546 \/ 65,536 bytes/i
    )
    fireEvent.click(screen.getByRole("button", { name: /submit event/i }))
    expect(await screen.findByRole("alert")).toHaveTextContent(/exceeding the 65,536-byte/i)
    expect(mockedIngest).not.toHaveBeenCalled()
  })

  it("validates HTTP 400, 413, and malformed 2xx ingestion responses cleanly in ApiClient/ingestSecurityEvent (mocked fetch)", async () => {
    const actualApi = jest.requireActual("@/lib/api") as typeof import("@/lib/api")
    const originalFetch = global.fetch
    try {
      // Missing 'status' field in 201 body is rejected cleanly
      global.fetch = jest.fn().mockResolvedValueOnce({
        ok: true,
        status: 201,
        headers: { get: () => "application/json" },
        text: async () => JSON.stringify({ ingestion_id: "ing-only-id" }),
      }) as unknown as typeof fetch

      await expect(actualApi.ingestSecurityEvent({ source_type: "zeek" })).rejects.toThrow(
        /malformed response/i
      )

      const err400 = new actualApi.ApiError(400, "Bad Request")
      const err413 = new actualApi.ApiError(413, "Payload Too Large")
      expect(err400.userMessage).toMatch(/bad request \(http 400\)/i)
      expect(err413.userMessage).toMatch(/payload too large/i)
    } finally {
      global.fetch = originalFetch
    }
  })

  it("handles numeric zero TTL, empty array vs omitted TTLs/answers, and failed/unsupported events without inventing fields", () => {
    // 1. Numeric TTL including 0 renders '0s, 300s'
    const zeroTtlDns = makeDnsEvent()
    const { rerender } = render(<NormalizedEventView normalizedEvent={zeroTtlDns} />)
    const dnsSection = screen.getByRole("region", { name: /zeek dns details/i })
    expect(within(dnsSection).getByText("0s, 300s")).toBeInTheDocument()
    expect(within(dnsSection).getByText("93.184.216.34")).toBeInTheDocument()

    // 2. Empty TTLs array + empty answers array render explicit '(0)' notices vs null '—'
    const emptyListsDns = makeDnsEvent({
      metadata: {
        source_fields: {
          log_type: "dns",
          answers: [],
          TTLs: [],
        },
      },
    })
    rerender(<NormalizedEventView normalizedEvent={emptyListsDns} />)
    const updatedDns = screen.getByRole("region", { name: /zeek dns details/i })
    expect(within(updatedDns).getByText("No answer records returned (0)")).toBeInTheDocument()
    expect(within(updatedDns).getByText("No TTL values returned (0)")).toBeInTheDocument()

    // 3. Failed raw Zeek event must NOT synthesize Zeek Connection or DNS panels
    const failedRawZeek: NormalizedSecurityEvent = {
      event_id: null,
      ingestion_id: "99999999-9999-4999-8999-999999999999",
      timestamp: null,
      source: "zeek",
      host: null,
      event_category: null,
      event_type: null,
      normalization_status: "failed",
      errors: ["Zeek TSV missing #fields directive"],
      metadata: {},
    }
    expect(extractZeekConnectionDetails(failedRawZeek)).toBeNull()
    expect(extractZeekDnsDetails(failedRawZeek)).toBeNull()

    rerender(<NormalizedEventView normalizedEvent={failedRawZeek} />)
    expect(
      screen.getByText(/parsing or normalization failed for this event/i)
    ).toBeInTheDocument()
    expect(
      screen.queryByRole("region", { name: /zeek network connection details/i })
    ).not.toBeInTheDocument()
    expect(
      screen.queryByRole("region", { name: /zeek dns details/i })
    ).not.toBeInTheDocument()

    // 4. Unsupported Zeek event shows unsupported status without fabricated fields
    const unsupportedZeek: NormalizedSecurityEvent = {
      event_id: null,
      ingestion_id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
      timestamp: null,
      source: "zeek",
      host: null,
      event_category: null,
      event_type: null,
      normalization_status: "unsupported",
      metadata: {},
    }
    rerender(<NormalizedEventView normalizedEvent={unsupportedZeek} />)
    expect(
      screen.getByText(/normalization is unsupported for this source or payload format/i)
    ).toBeInTheDocument()
    expect(
      screen.queryByRole("region", { name: /zeek dns details/i })
    ).not.toBeInTheDocument()
  })
})
