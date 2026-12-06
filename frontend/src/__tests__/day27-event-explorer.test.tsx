import React from "react"
import { render, screen, fireEvent, waitFor } from "@testing-library/react"
import {
  NormalizedEventExplorer,
  buildNormalizedEventsQueryString,
} from "@/features/events"
import EventsPage from "@/app/(dashboard)/events/page"
import {
  ApiError,
  fetchNormalizedEventById,
  fetchNormalizedEvents,
  fetchRecentEvents,
  fetchThreatIntelProvidersStatus,
  queryEvents,
} from "@/lib/api"
import type { NormalizedEventListResult, NormalizedSecurityEvent } from "@/types"

// Mocked API tests only — verifies explorer query serialization, state handling,
// and UI integration using mocked API responses (NOT live backend or browser E2E).
jest.mock("@/lib/api", () => {
  const actual = jest.requireActual("@/lib/api")
  return {
    ...actual,
    queryEvents: jest.fn(),
    fetchNormalizedEventById: jest.fn(),
    fetchNormalizedEvents: jest.fn(),
    fetchRecentEvents: jest.fn(),
    fetchThreatIntelProvidersStatus: jest.fn(),
  }
})

const mockedQuery = queryEvents as jest.MockedFunction<typeof queryEvents>
const mockedFetchById = fetchNormalizedEventById as jest.MockedFunction<
  typeof fetchNormalizedEventById
>
const mockedFetchNormalized = fetchNormalizedEvents as jest.MockedFunction<
  typeof fetchNormalizedEvents
>
const mockedFetchRecent = fetchRecentEvents as jest.MockedFunction<typeof fetchRecentEvents>
const mockedFetchTiStatus = fetchThreatIntelProvidersStatus as jest.MockedFunction<
  typeof fetchThreatIntelProvidersStatus
>

const makeNormalizedEvent = (
  overrides: Partial<NormalizedSecurityEvent> = {}
): NormalizedSecurityEvent => ({
  event_id: "evt-day27-1",
  ingestion_id: "ing-day27-1",
  timestamp: "2026-12-01T00:10:00Z",
  source: "suricata",
  sensor_id: "suricata-edge-01",
  event_category: "alert",
  event_type: "alert.ids",
  host: "sensor-edge-01.corp.local",
  severity: 4,
  source_ip: "10.0.1.50",
  source_port: 49152,
  destination_ip: "198.51.100.88",
  destination_port: 443,
  protocol: "tls",
  domain: "c2.example.net",
  metadata: {
    source_event_id: "suricata-901",
    pipeline_version: "0.2.0",
    sensor_id: "suricata-edge-01",
    ingest_time: "2026-12-01T00:10:01Z",
    raw_hash: "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
  },
  normalization_status: "normalized",
  warnings: [],
  errors: [],
  ...overrides,
})

describe("Day 27 — Explorer Query Serialization", () => {
  it("serializes only backend-supported filters and clamps bounds without NaN or unsupported params", () => {
    const qs = buildNormalizedEventsQueryString({
      limit: 500,
      offset: Number.NaN,
      search: "  c2.example.net  ",
      source_type: "zeek",
      normalization_status: "normalized",
      event_category: "network",
      event_type: "  NETWORK.DNS ",
      severity: 3,
      start_time: "2026-12-01T00:00:00Z",
      end_time: "2026-12-01T01:00:00Z",
      sort_by: "timestamp",
      sort_order: "asc",
    })
    const params = new URLSearchParams(qs)
    expect(params.get("limit")).toBe("100")
    expect(params.get("offset")).toBeNull()
    expect(params.get("search")).toBe("c2.example.net")
    expect(params.get("source_type")).toBe("zeek")
    expect(params.get("normalization_status")).toBe("normalized")
    expect(params.get("event_category")).toBe("network")
    expect(params.get("event_type")).toBe("network.dns")
    expect(params.get("severity")).toBe("3")
    expect(params.get("start_time")).toBe("2026-12-01T00:00:00Z")
    expect(params.get("end_time")).toBe("2026-12-01T01:00:00Z")
    expect(params.get("sort_by")).toBe("timestamp")
    expect(params.get("sort_order")).toBe("asc")
    expect(params.has("host")).toBe(false)
    expect(params.has("domain")).toBe(false)

    const invalidLimitQs = buildNormalizedEventsQueryString({ limit: Number.NaN, offset: -10 })
    const invalidParams = new URLSearchParams(invalidLimitQs)
    expect(invalidParams.get("limit")).toBe("20")
    expect(invalidParams.get("offset")).toBeNull()
  })

  it("serializes structured host, canonical domain, ip, source_ip, and destination_ip filters without unsupported keys", () => {
    const qs = buildNormalizedEventsQueryString({
      limit: 25,
      offset: 50,
      host: "  FW-Edge-01.Corp.Local  ",
      domain: "  API.EXAMPLE.NET...  ",
      ip: " 192.0.2.55 ",
      source_ip: " 10.0.1.50 ",
      destination_ip: " 2001:db8::53 ",
    })
    const params = new URLSearchParams(qs)
    expect(params.get("limit")).toBe("25")
    expect(params.get("offset")).toBe("50")
    expect(params.get("host")).toBe("FW-Edge-01.Corp.Local")
    expect(params.get("domain")).toBe("api.example.net")
    expect(params.get("ip")).toBe("192.0.2.55")
    expect(params.get("source_ip")).toBe("10.0.1.50")
    expect(params.get("destination_ip")).toBe("2001:db8::53")
    expect(params.has("min_severity")).toBe(false)
    expect(params.has("raw_payload")).toBe(false)

    // Dot-only domain normalizes to empty and is omitted
    const emptyDomainQs = buildNormalizedEventsQueryString({ domain: "..." })
    expect(new URLSearchParams(emptyDomainQs).has("domain")).toBe(false)
  })
})

describe("Day 27 — NormalizedEventExplorer UX, Filters, Pagination, Errors (Mocked API)", () => {
  beforeEach(() => {
    jest.clearAllMocks()
    mockedFetchRecent.mockResolvedValue([])
    mockedFetchNormalized.mockResolvedValue([])
    mockedFetchTiStatus.mockResolvedValue({ supported: false, providers: [] })
  })

  it("supports combined filters, host/domain/IP search, page size selector, and Clear Filters reset (mocked)", async () => {
    const sample = makeNormalizedEvent()
    mockedQuery.mockResolvedValue({
      items: [sample],
      count: 1,
      total: 45,
      limit: 20,
      offset: 0,
      has_more: true,
    })

    render(<NormalizedEventExplorer />)

    expect(await screen.findByText("sensor-edge-01.corp.local")).toBeInTheDocument()
    expect(screen.getByText("c2.example.net")).toBeInTheDocument()
    expect(screen.getByText(/page 1 of 3/i)).toBeInTheDocument()

    // Apply multiple filters + search
    fireEvent.change(screen.getByLabelText(/search normalized events/i), {
      target: { value: "10.0.1.50" },
    })
    fireEvent.change(screen.getByLabelText(/filter by event type/i), {
      target: { value: "alert.ids" },
    })
    fireEvent.click(screen.getByRole("button", { name: /^search$/i }))

    fireEvent.change(screen.getByLabelText(/filter by source type/i), {
      target: { value: "suricata" },
    })
    fireEvent.change(screen.getByLabelText(/filter by normalization status/i), {
      target: { value: "normalized" },
    })
    fireEvent.change(screen.getByLabelText(/filter by event category/i), {
      target: { value: "alert" },
    })
    fireEvent.change(screen.getByLabelText(/filter by severity/i), {
      target: { value: "4" },
    })
    fireEvent.change(screen.getByLabelText(/results per page/i), {
      target: { value: "50" },
    })

    await waitFor(() => {
      expect(mockedQuery).toHaveBeenLastCalledWith(
        expect.objectContaining({
          search: "10.0.1.50",
          event_type: "alert.ids",
          source_type: "suricata",
          normalization_status: "normalized",
          event_category: "alert",
          severity: 4,
          limit: 50,
          offset: 0,
        }),
        expect.anything()
      )
    })

    // Clear Filters resets all controls back to defaults
    fireEvent.click(screen.getByRole("button", { name: /clear filters/i }))
    await waitFor(() => {
      expect(mockedQuery).toHaveBeenLastCalledWith(
        expect.objectContaining({
          limit: 20,
          offset: 0,
          search: undefined,
          source_type: undefined,
          event_category: undefined,
          severity: undefined,
          event_type: undefined,
        }),
        expect.anything()
      )
    })
  })

  it("shows live updating state during pagination/refresh and handles empty out-of-range page offset cleanly (mocked)", async () => {
    const page1: NormalizedEventListResult = {
      items: [makeNormalizedEvent()],
      count: 1,
      total: 25,
      limit: 20,
      offset: 0,
      has_more: true,
    }
    let resolvePage2!: (value: NormalizedEventListResult) => void

    mockedQuery
      .mockResolvedValueOnce(page1)
      .mockImplementationOnce(
        () =>
          new Promise((resolve) => {
            resolvePage2 = resolve
          })
      )
      .mockResolvedValueOnce(page1)

    render(<NormalizedEventExplorer />)
    await screen.findByText("sensor-edge-01.corp.local")

    fireEvent.click(screen.getByRole("button", { name: /next page/i }))
    expect(await screen.findByText(/updating normalized event results/i)).toBeInTheDocument()

    // Empty page at offset=20 displays recovery button back to page 1
    resolvePage2({
      items: [],
      count: 0,
      total: 1,
      limit: 20,
      offset: 20,
      has_more: false,
    })

    expect(await screen.findByText("No normalized events on this page")).toBeInTheDocument()
    fireEvent.click(screen.getByRole("button", { name: /return to page 1/i }))

    await waitFor(() => {
      expect(mockedQuery).toHaveBeenLastCalledWith(
        expect.objectContaining({ offset: 0 }),
        expect.anything()
      )
    })
    expect(await screen.findByText("sensor-edge-01.corp.local")).toBeInTheDocument()
  })

  it("validates search and event_type length bounds and surfaces 400, 422, 503, and timeout errors cleanly (mocked)", async () => {
    mockedQuery.mockResolvedValueOnce({
      items: [],
      count: 0,
      limit: 20,
      has_more: false,
    })

    render(<NormalizedEventExplorer />)
    await screen.findByText("No normalized events yet")

    // Client-side > 128 char search check
    fireEvent.change(screen.getByLabelText(/search normalized events/i), {
      target: { value: "x".repeat(130) },
    })
    fireEvent.click(screen.getByRole("button", { name: /^search$/i }))
    expect(await screen.findByRole("alert")).toHaveTextContent(/must not exceed 128 characters/i)

    // Backend 422 invalid filter response with field error + Request ID
    mockedQuery.mockRejectedValueOnce(
      new ApiError(
        422,
        "Unprocessable Entity",
        { errors: [{ field: "query -> event_type", message: "Invalid format" }] },
        "req-exp-422"
      )
    )
    fireEvent.change(screen.getByLabelText(/search normalized events/i), {
      target: { value: "" },
    })
    fireEvent.click(screen.getByRole("button", { name: /refresh normalized events/i }))
    expect(await screen.findByText("Invalid Explorer Filter")).toBeInTheDocument()
    expect(screen.getByText(/query -> event_type: Invalid format/i)).toBeInTheDocument()
    expect(screen.getByText(/Request ID: req-exp-422/)).toBeInTheDocument()

    // Backend 400 Bad Request
    mockedQuery.mockRejectedValueOnce(new ApiError(400, "Bad Request", undefined, "req-exp-400"))
    fireEvent.click(screen.getByRole("button", { name: /try again/i }))
    expect(await screen.findByText("Invalid Explorer Filter")).toBeInTheDocument()
    expect(screen.getByText(/HTTP 400/i)).toBeInTheDocument()

    // Backend 503 Service Unavailable
    mockedQuery.mockRejectedValueOnce(
      new ApiError(503, "Service Unavailable", undefined, "req-exp-503")
    )
    fireEvent.click(screen.getByRole("button", { name: /try again/i }))
    expect(await screen.findByText("Explorer Backend Unavailable")).toBeInTheDocument()

    // AbortError timeout
    const abortErr = new Error("Aborted")
    abortErr.name = "AbortError"
    mockedQuery.mockRejectedValueOnce(abortErr)
    fireEvent.click(screen.getByRole("button", { name: /try again/i }))
    expect(await screen.findByText("Explorer Backend Unavailable")).toBeInTheDocument()
    expect(screen.getByText(/timed out/i)).toBeInTheDocument()
  })

  it("handles 404 missing event cleanly in EventsPage detail inspection and renders detail + provenance on success (mocked)", async () => {
    const evt = makeNormalizedEvent()
    mockedQuery.mockResolvedValue({
      items: [evt],
      count: 1,
      total: 1,
      limit: 20,
      offset: 0,
      has_more: false,
    })

    mockedFetchById
      .mockRejectedValueOnce(new ApiError(404, "Not Found", undefined, "req-det-404"))
      .mockResolvedValueOnce(evt)

    render(<EventsPage />)
    const inspectBtn = await screen.findByRole("button", {
      name: /inspect normalized event evt-day27-1/i,
    })
    fireEvent.click(inspectBtn)

    expect(await screen.findByText("Unable to Load Normalized Event")).toBeInTheDocument()
    expect(screen.getByText(/evt-day27-1.*was not found \(HTTP 404\)/i)).toBeInTheDocument()
    expect(screen.getByText(/Request ID: req-det-404/)).toBeInTheDocument()

    // Retry loads full normalized record + provenance separately from missing raw envelope
    fireEvent.click(screen.getByRole("button", { name: /try again/i }))
    expect(await screen.findByText("No raw envelope attached")).toBeInTheDocument()
    expect(screen.getByRole("region", { name: /normalization provenance/i })).toBeInTheDocument()
    expect(screen.getByText("suricata-901")).toBeInTheDocument()
  })

  it("submits structured host/domain/IP filters combined with search, resets offset, validates invalid inputs, and ignores stale responses (mocked)", async () => {
    const page1Evt = makeNormalizedEvent({ host: "fw-page1" })
    const filteredEvt = makeNormalizedEvent({
      event_id: "evt-day27-filtered",
      host: "zeek-sensor-alpha",
      domain: "c2.day27.example.invalid",
      source_ip: "2001:db8::55",
      destination_ip: "198.51.100.88",
    })

    mockedQuery
      .mockResolvedValueOnce({
        items: [page1Evt],
        count: 1,
        total: 40,
        limit: 20,
        offset: 0,
        has_more: true,
      })
      .mockResolvedValueOnce({
        items: [page1Evt],
        count: 1,
        total: 40,
        limit: 20,
        offset: 20,
        has_more: false,
      })

    render(<NormalizedEventExplorer />)
    expect(await screen.findByText("fw-page1")).toBeInTheDocument()

    // Move to page 2 (offset=20) so we can verify structured filter submission resets offset=0
    fireEvent.click(screen.getByRole("button", { name: /next page/i }))
    await waitFor(() => {
      expect(mockedQuery).toHaveBeenLastCalledWith(
        expect.objectContaining({ offset: 20 }),
        expect.anything()
      )
    })

    // Client-side validation rejects invalid domain, invalid IPv4/IPv6, and overlong host without calling API
    const callsBeforeInvalid = mockedQuery.mock.calls.length

    fireEvent.change(screen.getByLabelText(/^filter by domain$/i), {
      target: { value: "..." },
    })
    fireEvent.click(screen.getByRole("button", { name: /^search$/i }))
    expect(await screen.findByRole("alert")).toHaveTextContent(/valid domain name/i)

    fireEvent.change(screen.getByLabelText(/^filter by domain$/i), {
      target: { value: "C2.DAY27.EXAMPLE.INVALID." },
    })
    fireEvent.change(screen.getByLabelText(/filter by originating ip/i), {
      target: { value: "999.999.1.1" },
    })
    fireEvent.click(screen.getByRole("button", { name: /^search$/i }))
    expect(await screen.findByRole("alert")).toHaveTextContent(
      /source ip filter must be a valid ipv4 or ipv6 address/i
    )

    fireEvent.change(screen.getByLabelText(/^filter by host$/i), {
      target: { value: "h".repeat(256) },
    })
    fireEvent.change(screen.getByLabelText(/filter by originating ip/i), {
      target: { value: "2001:0db8::55" },
    })
    fireEvent.click(screen.getByRole("button", { name: /^search$/i }))
    expect(await screen.findByRole("alert")).toHaveTextContent(/must not exceed 255 characters/i)
    expect(mockedQuery).toHaveBeenCalledTimes(callsBeforeInvalid)

    // Stale-request race check: launch a slow structured query, then immediately launch a newer structured query
    let resolveStale!: (val: NormalizedEventListResult) => void
    mockedQuery
      .mockImplementationOnce(
        () =>
          new Promise((resolve) => {
            resolveStale = resolve
          })
      )
      .mockResolvedValueOnce({
        items: [filteredEvt],
        count: 1,
        total: 1,
        limit: 20,
        offset: 0,
        has_more: false,
      })

    fireEvent.change(screen.getByLabelText(/^filter by host$/i), {
      target: { value: "  zeek-sensor-alpha  " },
    })
    fireEvent.change(screen.getByLabelText(/filter by any ip address/i), {
      target: { value: "198.51.100.88" },
    })
    fireEvent.change(screen.getByLabelText(/filter by destination ip/i), {
      target: { value: "198.51.100.88" },
    })
    fireEvent.change(screen.getByLabelText(/search normalized events/i), {
      target: { value: "c2.day27" },
    })
    fireEvent.click(screen.getByRole("button", { name: /^search$/i }))

    // Immediately trigger a second query (source_type change) before the first resolves
    fireEvent.change(screen.getByLabelText(/filter by source type/i), {
      target: { value: "suricata" },
    })

    await waitFor(() => {
      expect(mockedQuery).toHaveBeenLastCalledWith(
        expect.objectContaining({
          search: "c2.day27",
          host: "zeek-sensor-alpha",
          domain: "c2.day27.example.invalid",
          ip: "198.51.100.88",
          source_ip: "2001:0db8::55",
          destination_ip: "198.51.100.88",
          source_type: "suricata",
          offset: 0,
        }),
        expect.anything()
      )
    })
    expect(await screen.findByText("zeek-sensor-alpha")).toBeInTheDocument()

    // Resolve earlier stale response with empty items — must be ignored!
    resolveStale({
      items: [],
      count: 0,
      total: 0,
      limit: 20,
      offset: 0,
      has_more: false,
    })
    expect(screen.getByText("zeek-sensor-alpha")).toBeInTheDocument()

    // Clear Filters resets all structured inputs and shows active-filter empty state when structured filter returns 0
    mockedQuery.mockResolvedValueOnce({
      items: [],
      count: 0,
      total: 0,
      limit: 20,
      offset: 0,
      has_more: false,
    })
    fireEvent.click(screen.getByRole("button", { name: /clear filters/i }))
    await waitFor(() => {
      expect(mockedQuery).toHaveBeenLastCalledWith(
        expect.objectContaining({
          search: undefined,
          host: undefined,
          domain: undefined,
          ip: undefined,
          source_ip: undefined,
          destination_ip: undefined,
          source_type: undefined,
          offset: 0,
        }),
        expect.anything()
      )
    })
    expect(await screen.findByText("No normalized events yet")).toBeInTheDocument()
  })
})
