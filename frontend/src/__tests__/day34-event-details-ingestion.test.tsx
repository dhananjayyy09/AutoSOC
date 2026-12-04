import React from "react"
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { ingestSecurityEvent, mapNormalizedEventResponse } from "@/lib/api"
import { EventIngestionForm } from "@/features/events/event-ingestion-form"
import { NormalizedEventView } from "@/features/events/normalized-event-view"
import type {
  NormalizedEventResponse,
  NormalizedSecurityEvent,
  ZeekLogType,
} from "@/types"

// -----------------------------------------------------------------------------
// Day 34 Mocked HTTP / JSDOM Test Suite
// Validates:
//   - NormalizedEventView: Validation & Integrity Flags, Process & Identity
//     Metadata, and Source-Native Fields (metadata.source_fields)
//   - EventIngestionForm: 7 Zeek log types, Windows auth XML envelope & Linux
//     auth examples, Sysmon XML-only preservation, and unsupported-source honesty
// NOT live DB/backend execution or interactive Chrome browser E2E.
// -----------------------------------------------------------------------------

jest.mock("@/lib/api", () => {
  const actual = jest.requireActual("@/lib/api")
  return {
    ...actual,
    ingestSecurityEvent: jest.fn(),
  }
})

const mockedIngest = jest.mocked(ingestSecurityEvent)

function makeNormalizedEvent(
  overrides: Partial<NormalizedSecurityEvent> = {}
): NormalizedSecurityEvent {
  return {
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
    severity: 2,
    metadata: {},
    normalization_status: "normalized",
    ...overrides,
  }
}

function makeWireResponse(
  overrides: Partial<NormalizedEventResponse> = {}
): NormalizedEventResponse {
  return {
    event_id: "11111111-1111-4111-8111-111111111111",
    ingestion_id: "22222222-2222-4222-8222-222222222222",
    raw_envelope_id: 1,
    timestamp: "2026-12-03T10:00:00Z",
    source_type: "sysmon",
    sensor_id: "sysmon-sensor-01",
    event_category: "process",
    event_type: "process.create",
    host: "win-ws-01.corp.local",
    severity: 2,
    metadata: {},
    normalization_status: "normalized",
    normalization_errors: [],
    normalization_warnings: [],
    created_at: "2026-12-03T10:00:01Z",
    ...overrides,
  }
}

describe("Day 34 — Task A.1: Validation and Integrity Flags", () => {
  it("displays explicit true/false integrity flags accurately without showing false as an active warning", () => {
    const { rerender } = render(
      <NormalizedEventView
        normalizedEvent={makeNormalizedEvent({
          metadata: {
            possible_duplicate: true,
            raw_truncated: true,
            timestamp_future: true,
            timestamp_stale: true,
          },
        })}
      />
    )

    const panel = screen.getByRole("region", { name: "Validation and integrity flags" })
    expect(within(panel).getByText("Possible Duplicate")).toBeInTheDocument()
    expect(within(panel).getByText("Raw Truncated")).toBeInTheDocument()
    expect(within(panel).getByText("Future Timestamp")).toBeInTheDocument()
    expect(within(panel).getByText("Stale Timestamp")).toBeInTheDocument()
    expect(within(panel).getAllByText("Active Warning")).toHaveLength(4)

    // Duplicate false: renders Clear (false), never an active warning
    rerender(
      <NormalizedEventView
        normalizedEvent={makeNormalizedEvent({
          metadata: {
            possible_duplicate: false,
            raw_truncated: false,
          },
        })}
      />
    )

    const updatedPanel = screen.getByRole("region", {
      name: "Validation and integrity flags",
    })
    expect(within(updatedPanel).queryByText("Active Warning")).not.toBeInTheDocument()
    expect(within(updatedPanel).getAllByText("Clear (false)")).toHaveLength(2)
    expect(screen.queryByLabelText("Normalized event metadata flags")).not.toBeInTheDocument()
  })

  it("never infers flags from old/future timestamps or malformed values and suppresses empty section", () => {
    const mappedMalformed = mapNormalizedEventResponse(
      makeWireResponse({
        timestamp: "1999-01-01T00:00:00Z",
        metadata: {
          possible_duplicate: "true" as unknown as boolean,
          raw_truncated: 1 as unknown as boolean,
          timestamp_future: { flag: true } as unknown as boolean,
          timestamp_stale: ["yes"] as unknown as boolean,
        },
      })
    )

    const { container, rerender } = render(
      <NormalizedEventView normalizedEvent={mappedMalformed} />
    )
    expect(
      screen.queryByRole("region", { name: "Validation and integrity flags" })
    ).not.toBeInTheDocument()
    expect(screen.queryByLabelText("Normalized event metadata flags")).not.toBeInTheDocument()
    expect(container.textContent).not.toContain("[object Object]")

    // Missing duplicate/other flags: panel absent, no fabricated defaults
    rerender(
      <NormalizedEventView
        normalizedEvent={makeNormalizedEvent({
          timestamp: "2099-01-01T00:00:00Z",
          metadata: { pipeline_version: "0.2.1" },
        })}
      />
    )
    expect(
      screen.queryByRole("region", { name: "Validation and integrity flags" })
    ).not.toBeInTheDocument()
  })
})

describe("Day 34 — Task A.2: Process and Identity Metadata", () => {
  it("renders pid (including 0), parent_pid, parent_process, process_path, user_domain, hashes, and tags cleanly", () => {
    render(
      <NormalizedEventView
        normalizedEvent={makeNormalizedEvent({
          metadata: {
            pid: 0,
            parent_pid: 2048,
            parent_process: "explorer.exe",
            process_path: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            user_domain: "CORP",
            hashes: {
              sha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
              md5: "0123456789abcdef0123456789abcdef",
            },
            tags: ["lolbin", "encoded_command"],
          },
        })}
      />
    )

    const section = screen.getByRole("region", { name: "Process and identity metadata" })
    expect(within(section).getByText("0")).toBeInTheDocument()
    expect(within(section).getByText("2048")).toBeInTheDocument()
    expect(within(section).getByText("explorer.exe")).toBeInTheDocument()
    expect(
      within(section).getByText("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe")
    ).toBeInTheDocument()
    expect(within(section).getByText("CORP")).toBeInTheDocument()
    expect(
      within(section).getByText(
        "sha256: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
      )
    ).toBeInTheDocument()
    expect(within(section).getByText("md5: 0123456789abcdef0123456789abcdef")).toBeInTheDocument()
    expect(within(section).getByText("lolbin")).toBeInTheDocument()
    expect(within(section).getByText("encoded_command")).toBeInTheDocument()
  })

  it("omits missing optional process fields, suppresses empty metadata/tags, and handles nested/malformed values without [object Object]", () => {
    const { container, rerender } = render(
      <NormalizedEventView
        normalizedEvent={makeNormalizedEvent({
          metadata: {
            pid: 4120,
            tags: [],
          },
        })}
      />
    )

    const section = screen.getByRole("region", { name: "Process and identity metadata" })
    expect(within(section).getByText("4120")).toBeInTheDocument()
    expect(within(section).queryByText(/Parent Process/i)).not.toBeInTheDocument()
    expect(within(section).queryByText(/Hashes/i)).not.toBeInTheDocument()
    expect(within(section).queryByText(/Metadata Tags/i)).not.toBeInTheDocument()

    // Empty hashes + empty tags + malformed invalid fields suppress section cleanly
    rerender(
      <NormalizedEventView
        normalizedEvent={makeNormalizedEvent({
          metadata: {
            pid: -1,
            parent_pid: true as unknown as number,
            parent_process: { invalid: true } as unknown as string,
            hashes: {},
            tags: [],
          },
        })}
      />
    )
    expect(
      screen.queryByRole("region", { name: "Process and identity metadata" })
    ).not.toBeInTheDocument()

    // Nested/malformed entries inside hashes & tags serialize safely without "[object Object]"
    rerender(
      <NormalizedEventView
        normalizedEvent={makeNormalizedEvent({
          metadata: {
            hashes: { custom: { algo: "sha256", digest: "deadbeef" } as unknown as string },
            tags: ["suspicious", { nested_tag: "t1059" } as unknown as string],
          },
        })}
      />
    )
    const nestedSection = screen.getByRole("region", {
      name: "Process and identity metadata",
    })
    expect(within(nestedSection).getByText("suspicious")).toBeInTheDocument()
    expect(container.textContent).not.toContain("[object Object]")
  })
})

describe("Day 34 — Task A.3: Source-Native Fields (metadata.source_fields)", () => {
  it.each([
    [
      "Sysmon",
      "sysmon",
      {
        TerminalSessionId: 1,
        IntegrityLevel: "High",
        OriginalFileName: "PowerShell.EXE",
        CurrentDirectory: "C:\\Users\\analyst\\",
      },
      ["TerminalSessionId", "IntegrityLevel", "High", "PowerShell.EXE"],
    ],
    [
      "Suricata",
      "suricata",
      {
        in_iface: "eth0",
        flow: { pkts_toserver: 4, pkts_toclient: 2, bytes_toserver: 312 },
        alert: { signature_id: 2027863, rev: 2, signature: "ET INFO Observed DNS" },
      },
      ["in_iface", "eth0", "signature_id", "2027863", "ET INFO Observed DNS"],
    ],
    [
      "Zeek http/notice",
      "zeek",
      {
        log_type: "notice",
        note: "Scan::Port_Scan",
        actions: ["Notice::ACTION_LOG"],
        suppress_for: 3600,
      },
      ["log_type", "Scan::Port_Scan", "Notice::ACTION_LOG", "3600"],
    ],
    [
      "Windows EventLog Auth",
      "windows_event_log",
      {
        EventID: "4624",
        auth_format: "windows_event_log_xml",
        logon_type: 3,
        logon_type_name: "Network",
        WorkstationName: "JUMPBOX-01",
      },
      ["auth_format", "windows_event_log_xml", "logon_type_name", "Network", "JUMPBOX-01"],
    ],
  ])(
    "preserves %s source-native field names and structured nested/array values cleanly",
    (_label, source, sourceFields, expectedTexts) => {
      render(
        <NormalizedEventView
          normalizedEvent={makeNormalizedEvent({
            source,
            metadata: { source_fields: sourceFields },
          })}
        />
      )

      const panel = screen.getByRole("region", { name: "Source-native metadata" })
      for (const expected of expectedTexts) {
        expect(within(panel).getByText(expected)).toBeInTheDocument()
      }
      expect(panel.textContent).not.toContain("[object Object]")
    }
  )

  it("renders nested arrays of objects, unknown future fields, large values, redacted secrets, and supports keyboard collapse", async () => {
    const largeValue = "X".repeat(1500)
    const { container, rerender } = render(
      <NormalizedEventView
        normalizedEvent={makeNormalizedEvent({
          metadata: {
            source_fields: {
              future_nested_list: [{ rule: "alpha", weight: 10 }, { rule: "beta", weight: 20 }],
              unknown_future_metric_v9: "telemetry-value-ok",
              password: "PlaintextPassword99",
              CommandLine:
                "curl --password=CliSecret99 --token TokVal99 https://user:DsnPw99@api.local/x",
              oversized_blob: largeValue,
            },
          },
        })}
      />
    )

    const panel = screen.getByRole("region", { name: "Source-native metadata" })
    expect(within(panel).getByText("unknown_future_metric_v9")).toBeInTheDocument()
    expect(within(panel).getByText("telemetry-value-ok")).toBeInTheDocument()
    expect(within(panel).getByText("alpha")).toBeInTheDocument()
    expect(within(panel).getByText("beta")).toBeInTheDocument()
    expect(within(panel).getByText("5 fields")).toBeInTheDocument()

    // Secret & unredacted credential defense-in-depth
    expect(container.textContent).not.toContain("PlaintextPassword99")
    expect(container.textContent).not.toContain("CliSecret99")
    expect(container.textContent).not.toContain("TokVal99")
    expect(container.textContent).not.toContain("DsnPw99")
    expect(container.textContent).toContain("[REDACTED]")

    // Bounded preview & expand toggle for oversized values
    const expandLongBtn = within(panel).getByRole("button", { name: /show full value/i })
    await userEvent.click(expandLongBtn)
    expect(within(panel).getByText(/collapse long value/i)).toBeInTheDocument()

    // Keyboard-accessible section collapse/expand
    const toggleBtn = within(panel).getByRole("button", { name: /collapse$/i })
    expect(toggleBtn).toHaveAttribute("aria-expanded", "true")
    await userEvent.click(toggleBtn)
    expect(toggleBtn).toHaveAttribute("aria-expanded", "false")
    expect(within(panel).queryByText("unknown_future_metric_v9")).not.toBeInTheDocument()

    // Empty source_fields omits panel cleanly
    rerender(
      <NormalizedEventView
        normalizedEvent={makeNormalizedEvent({
          metadata: { source_fields: {} },
        })}
      />
    )
    expect(
      screen.queryByRole("region", { name: "Source-native metadata" })
    ).not.toBeInTheDocument()
  })
})

describe("Day 34 — Task B: EventIngestionForm Zeek 7-Log Selector, Auth Examples, and Truthfulness", () => {
  beforeEach(() => {
    jest.clearAllMocks()
  })

  it("offers all seven Zeek log types, provides realistic TSV examples, enforces path matching, and submits under source_type 'zeek'", async () => {
    render(<EventIngestionForm />)
    fireEvent.change(screen.getByLabelText(/telemetry format/i), { target: { value: "zeek" } })

    const zeekSelect = screen.getByLabelText(/zeek log type/i) as HTMLSelectElement
    const expectedTypes: ZeekLogType[] = [
      "conn",
      "dns",
      "http",
      "ssl",
      "files",
      "weird",
      "notice",
    ]
    expect(Array.from(zeekSelect.options).map((o) => o.value)).toEqual(expectedTypes)

    // Mismatch check across expanded Zeek log types
    fireEvent.change(zeekSelect, { target: { value: "http" } })
    fireEvent.change(screen.getByLabelText(/raw payload \(zeek http\.log/i), {
      target: { value: "#path\tssl\n1732530000.0" },
    })
    fireEvent.click(screen.getByRole("button", { name: /submit event/i }))
    expect(await screen.findByRole("alert")).toHaveTextContent(
      /contains '#path ssl' while zeek http\.log/i
    )
    expect(mockedIngest).not.toHaveBeenCalled()

    // Load sample HTTP TSV and submit strictly under source_type: "zeek"
    mockedIngest.mockResolvedValueOnce({
      ingestion_id: "33333333-3333-4333-8333-333333333333",
      status: "accepted",
      source_type: "zeek",
      normalization_status: "normalized",
    })

    fireEvent.click(screen.getByRole("button", { name: /load example http tsv/i }))
    const textarea = screen.getByLabelText(/raw payload \(zeek http\.log/i) as HTMLTextAreaElement
    expect(textarea.value).toContain("#path\thttp")

    fireEvent.click(screen.getByRole("button", { name: /submit event/i }))
    await waitFor(() => expect(mockedIngest).toHaveBeenCalledTimes(1))

    const sent = mockedIngest.mock.calls[0][0]
    expect(sent.source_type).toBe("zeek")
    expect(sent.raw_payload).toContain("#path\thttp")
    expect(Object.keys(sent).sort()).toEqual([
      "ingest_time",
      "ingestion_id",
      "raw_hash",
      "raw_payload",
      "sensor_id",
      "source_type",
    ])
  })

  it("promotes verified windows_event_log XML ingestion, provides Linux sshd/sudo/su examples, preserves Sysmon XML-only, and never advertises auditd/osquery", async () => {
    render(<EventIngestionForm />)

    // Only backend-verified active sources appear in Telemetry Format; auditd/osquery stay excluded
    const sourceSelect = screen.getByLabelText(/telemetry format/i) as HTMLSelectElement
    const sourceValues = Array.from(sourceSelect.options).map((o) => o.value)
    expect(sourceValues).toEqual(["", "zeek", "suricata", "sysmon", "auth", "windows_event_log"])
    expect(sourceValues).not.toContain("auditd")
    expect(sourceValues).not.toContain("osquery")
    expect(sourceValues).not.toContain("custom")

    // Windows EventLog Auth option loads realistic EventID 4624 XML and submits cleanly
    mockedIngest.mockResolvedValueOnce({
      ingestion_id: "44444444-4444-4444-8444-444444444444",
      status: "accepted",
      source_type: "windows_event_log",
      normalization_status: "normalized",
    })
    await userEvent.selectOptions(sourceSelect, "windows_event_log")
    await userEvent.click(screen.getByRole("button", { name: /load example 4624 xml/i }))
    const winXmlTextarea = screen.getByLabelText(/raw payload \(windows eventlog auth/i) as HTMLTextAreaElement
    expect(winXmlTextarea.value).toContain("<EventID>4624</EventID>")
    expect(winXmlTextarea.value).not.toMatch(/<!DOCTYPE|<!ENTITY/i)
    await userEvent.click(screen.getByRole("button", { name: /submit event/i }))
    await waitFor(() => expect(mockedIngest).toHaveBeenCalledTimes(1))
    expect(mockedIngest.mock.calls[0][0].source_type).toBe("windows_event_log")

    // Manual Envelope JSON mode also offers Windows EventLog XML example
    await userEvent.selectOptions(sourceSelect, "")
    const winBtn = screen.getByRole("button", { name: /load windows eventlog xml envelope/i })
    await userEvent.click(winBtn)
    const manualTextarea = screen.getByLabelText(/event payload \(json\)/i) as HTMLTextAreaElement
    await waitFor(() => expect(manualTextarea.value).toContain('"source_type": "windows_event_log"'))
    const parsedWinEnvelope = JSON.parse(manualTextarea.value) as Record<string, unknown>
    expect(parsedWinEnvelope.source_type).toBe("windows_event_log")
    expect(String(parsedWinEnvelope.raw_payload)).toContain("<EventID>4624</EventID>")
    expect(String(parsedWinEnvelope.raw_payload)).toContain("<TimeCreated SystemTime=")
    expect(String(parsedWinEnvelope.raw_payload)).toContain("<Computer>DC-01.corp.local</Computer>")
    expect(String(parsedWinEnvelope.raw_payload)).not.toMatch(/<!DOCTYPE|<!ENTITY/i)

    // Auth mode provides Linux sshd, sudo, su examples without exposing secrets
    await userEvent.selectOptions(sourceSelect, "auth")
    await userEvent.click(screen.getByRole("button", { name: /load sudo example/i }))
    const authTextarea = screen.getByLabelText(/raw payload \(auth log/i) as HTMLTextAreaElement
    expect(authTextarea.value).toContain("sudo[")
    expect(authTextarea.value).toContain("USER=root")

    await userEvent.click(screen.getByRole("button", { name: /load su example/i }))
    expect(authTextarea.value).toContain("pam_unix(su:session)")

    // Sysmon remains strictly XML-only
    await userEvent.selectOptions(sourceSelect, "sysmon")
    expect(screen.getByText(/sysmon json is not accepted/i)).toBeInTheDocument()
    const sysmonTextarea = screen.getByLabelText(/raw payload \(sysmon \(xml only\)\)/i) as HTMLTextAreaElement
    expect(sysmonTextarea.placeholder).toContain("<EventID>1</EventID>")
  })
})
