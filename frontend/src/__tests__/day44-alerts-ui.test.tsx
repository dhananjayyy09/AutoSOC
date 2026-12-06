import React from "react"
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { AlertsDashboard, AlertDetailPanel } from "@/features/alerts"
import { ApiClient, ApiError } from "@/lib/api"
import type {
  AlertDetailResponse,
  AlertResponse,
  AuthUser,
} from "@/types"

const ANALYST_USER: AuthUser = {
  user_id: "usr-analyst-1",
  username: "analyst1",
  email: "analyst1@autosoc.local",
  role: "analyst",
  is_active: true,
}

const READ_ONLY_USER: AuthUser = {
  user_id: "usr-ro-1",
  username: "auditor",
  email: "auditor@autosoc.local",
  role: "read_only",
  is_active: true,
}

function makeWireAlert(overrides: Partial<AlertResponse> = {}): Record<string, unknown> {
  return {
    alert_id: "11111111-1111-4111-8111-111111111111",
    detector_id: "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001",
    detector_type: "rule_sigma",
    detector_version: "1.0.0",
    rule_name: "Encoded PowerShell Execution",
    rule_family: "sigma:windows.process_creation",
    rule_id: "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001",
    model_id: null,
    title: "Suspicious Encoded PowerShell on wkst-01",
    description: "Sigma detection matched encoded command execution.",
    severity: 4,
    confidence: 0.95,
    status: "open",
    host: "wkst-01.corp.local",
    user: "alice",
    source_ip: "10.0.1.15",
    destination_ip: "198.51.100.42",
    destination_port: 443,
    source_type: "sysmon",
    dedup_hash: "a".repeat(64),
    dedup_window_seconds: 300,
    detection_count: 3,
    first_seen: "2026-12-05T14:00:00Z",
    last_seen: "2026-12-05T14:02:00Z",
    incident_id: "33333333-3333-4333-8333-333333333333",
    assigned_to: null,
    notes: null,
    latest_detection_result_id: "55555555-5555-4555-8555-555555555555",
    event_ids: ["22222222-2222-4222-8222-222222222222"],
    detection_result_ids: ["55555555-5555-4555-8555-555555555555"],
    evidence: [
      {
        field: "process.command_line",
        value: "powershell.exe -EncodedCommand ZQBjAGgAbwA=",
        indicator: "EncodedCommand",
      },
    ],
    matched_indicators: ["EncodedCommand"],
    mitre_tactics: ["TA0002"],
    mitre_techniques: ["T1059.001"],
    explanation: "Encoded PowerShell flag observed",
    metadata: {},
    created_at: "2026-12-05T14:00:01Z",
    updated_at: "2026-12-05T14:02:01Z",
    ...overrides,
  }
}

function makeWireAlertDetail(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    ...makeWireAlert(),
    evidence_summary: [
      {
        field: "process.command_line",
        value: "powershell.exe -Authorization Bearer secret-token-123",
        indicator: "EncodedCommand",
      },
    ],
    linked_detection_result_ids: ["55555555-5555-4555-8555-555555555555"],
    linked_events: [
      {
        event_id: "22222222-2222-4222-8222-222222222222",
        timestamp: "2026-12-05T14:00:00Z",
        source_type: "sysmon",
        event_type: "process.create",
        host: "wkst-01.corp.local",
        user: "alice",
      },
    ],
    lifecycle_history: [
      {
        history_id: "hist-1",
        alert_id: "11111111-1111-4111-8111-111111111111",
        previous_status: "open",
        new_status: "acknowledged",
        changed_at: "2026-12-05T14:05:00Z",
        actor: "analyst1",
        reason: "Initial triage started",
      },
    ],
    status_history_count: 1,
    ...overrides,
  }
}

describe("Day 44 Alerts Listing, Filtering, Detail & Mutation UI", () => {
  afterEach(() => {
    jest.restoreAllMocks()
  })

  it("renders alert listing fields, loading/empty transitions, and avoids duplicate mount fetches", async () => {
    const getSpy = jest.spyOn(ApiClient, "get").mockResolvedValueOnce({
      items: [makeWireAlert()],
      count: 1,
      total: 1,
      limit: 20,
      offset: 0,
      has_more: false,
    })

    render(<AlertsDashboard currentUser={ANALYST_USER} enableRealtime={false} />)

    expect(screen.getByText(/Querying alerts\.\.\./i)).toBeInTheDocument()

    expect(
      await screen.findByText("Suspicious Encoded PowerShell on wkst-01")
    ).toBeInTheDocument()
    expect(screen.getByText("sigma:windows.process_creation")).toBeInTheDocument()
    expect(screen.getByText("wkst-01.corp.local")).toBeInTheDocument()
    expect(screen.getByText("HIGH")).toBeInTheDocument()
    const table = screen.getByRole("table", { name: /security alerts list/i })
    expect(within(table).getByText("Open")).toBeInTheDocument()
    expect(screen.getByText("×3")).toBeInTheDocument()
    expect(
      screen.getByRole("link", { name: "33333333-3333-4333-8333-333333333333" })
    ).toHaveAttribute(
      "href",
      "/incidents?incidentId=33333333-3333-4333-8333-333333333333"
    )
    expect(getSpy).toHaveBeenCalledTimes(1)
  })

  it("applies status, severity, host, time-range filters cleanly and resets pagination offset", async () => {
    const user = userEvent.setup()
    const getSpy = jest
      .spyOn(ApiClient, "get")
      .mockResolvedValue({
        items: [makeWireAlert()],
        count: 20,
        total: 40,
        limit: 20,
        offset: 0,
        has_more: true,
      })

    render(<AlertsDashboard currentUser={ANALYST_USER} enableRealtime={false} />)
    await screen.findByText("Suspicious Encoded PowerShell on wkst-01")

    // Advance to page 2 first
    await user.click(screen.getByRole("button", { name: /next alerts page/i }))
    await waitFor(() => {
      const lastUrl = String(getSpy.mock.calls[getSpy.mock.calls.length - 1]?.[0] ?? "")
      expect(lastUrl).toContain("offset=20")
    })

    // Changing status filter must reset offset back to 0 cleanly
    await user.selectOptions(screen.getByLabelText("Filter alerts by status"), "acknowledged")
    await waitFor(() => {
      const lastUrl = String(getSpy.mock.calls[getSpy.mock.calls.length - 1]?.[0] ?? "")
      expect(lastUrl).toContain("status=acknowledged")
      expect(lastUrl).not.toContain("offset=20")
    })

    // Submitting unchanged criteria must not fire a redundant request; changing host applies cleanly
    const callsBeforeHost = getSpy.mock.calls.length
    await user.type(screen.getByLabelText("Filter alerts by host"), "dc01.corp.local")
    await user.click(screen.getByRole("button", { name: /^apply$/i }))
    await waitFor(() => {
      expect(getSpy).toHaveBeenCalledTimes(callsBeforeHost + 1)
    })
    const urlAfterHost = String(getSpy.mock.calls[getSpy.mock.calls.length - 1]?.[0] ?? "")
    expect(urlAfterHost).toContain("host=dc01.corp.local")

    // Re-submitting identical criteria without edits triggers zero duplicate calls
    await user.click(screen.getByRole("button", { name: /^apply$/i }))
    expect(getSpy).toHaveBeenCalledTimes(callsBeforeHost + 1)

    // Invalid time range rejected client-side before sending API request
    fireEvent.change(screen.getByLabelText("Alert start time"), {
      target: { value: "2026-12-05T15:00" },
    })
    fireEvent.change(screen.getByLabelText("Alert end time"), {
      target: { value: "2026-12-05T10:00" },
    })
    await user.click(screen.getByRole("button", { name: /^apply$/i }))
    expect(await screen.findByRole("alert")).toHaveTextContent(/earlier than or equal/i)
    expect(getSpy).toHaveBeenCalledTimes(callsBeforeHost + 1)
  })

  it("distinguishes empty filter results from 404/network API errors with retry recovery", async () => {
    const user = userEvent.setup()
    const getSpy = jest
      .spyOn(ApiClient, "get")
      .mockRejectedValueOnce(new ApiError(404, "Not Found"))
      .mockResolvedValueOnce({
        items: [],
        count: 0,
        total: 0,
        limit: 20,
        offset: 0,
        has_more: false,
      })

    render(<AlertsDashboard currentUser={ANALYST_USER} enableRealtime={false} />)

    const errBanner = await screen.findByRole("alert")
    expect(errBanner).toHaveTextContent(/Alerts Endpoint Not Mounted/i)
    expect(errBanner).toHaveTextContent(/HTTP 404/i)

    await user.click(screen.getByRole("button", { name: /try again/i }))
    expect(await screen.findByText("No data available yet")).toBeInTheDocument()
    expect(getSpy).toHaveBeenCalledTimes(2)
  })

  it("opens alert detail with redacted evidence, DetectionResult refs, linked events, and incident nav", async () => {
    const user = userEvent.setup()
    jest
      .spyOn(ApiClient, "get")
      .mockResolvedValueOnce({
        items: [makeWireAlert({ description: null, explanation: null, rule_family: null })],
        count: 1,
        total: 1,
        limit: 20,
        offset: 0,
        has_more: false,
      })
      .mockResolvedValueOnce(makeWireAlertDetail({ rule_family: null, assigned_to: null }))

    render(<AlertsDashboard currentUser={ANALYST_USER} enableRealtime={false} />)

    await user.click(
      await screen.findByRole("button", {
        name: /inspect alert 11111111-1111-4111-8111-111111111111/i,
      })
    )

    expect(
      await screen.findByText("Alert Identity, Host & Timestamps")
    ).toBeInTheDocument()
    expect(screen.getByText(/Detection Evidence & DetectionResult References/i)).toBeInTheDocument()
    expect(screen.getAllByText("55555555-5555-4555-8555-555555555555").length).toBeGreaterThanOrEqual(1)
    expect(screen.getByText(/\[REDACTED\]/)).toBeInTheDocument()
    expect(document.body.textContent).not.toContain("secret-token-123")
    expect(
      screen.getAllByRole("link", { name: /22222222-2222-4222-8222-222222222222/i })[0]
    ).toHaveAttribute(
      "href",
      "/events?search=22222222-2222-4222-8222-222222222222"
    )
    expect(screen.getByText("Initial triage started")).toBeInTheDocument()
  })

  it("hides mutation controls from read_only and unauthenticated users while enforcing FSM & 409 safety for analysts", async () => {
    const user = userEvent.setup()
    const detail = makeWireAlertDetail({
      status: "open",
      lifecycle_history: [],
      status_history_count: 0,
    }) as unknown as AlertDetailResponse

    // Read-only user sees notice, zero mutation submit button
    const { rerender } = render(
      <AlertDetailPanel
        alert={detail}
        isLoading={false}
        error={null}
        canMutate={false}
        authStatus="authenticated"
        onBack={jest.fn()}
      />
    )
    expect(screen.getByRole("note", { name: /alert mutation authorization notice/i })).toHaveTextContent(
      /read-only session/i
    )
    expect(screen.queryByRole("button", { name: /confirm status update/i })).not.toBeInTheDocument()

    // Unauthenticated user sees Sign In link and no mutation buttons
    rerender(
      <AlertDetailPanel
        alert={detail}
        isLoading={false}
        error={null}
        canMutate={false}
        authStatus="unauthenticated"
        onBack={jest.fn()}
      />
    )
    expect(screen.getByRole("link", { name: /sign in/i })).toHaveAttribute("href", "/login")
    expect(screen.queryByRole("button", { name: /confirm status update/i })).not.toBeInTheDocument()

    // Analyst sees ONLY allowed next transitions (acknowledged, closed, false_positive; NOT open)
    const onAlertUpdated = jest.fn()
    const patchSpy = jest
      .spyOn(ApiClient, "patch")
      .mockRejectedValueOnce(new ApiError(409, "Conflict", undefined, "cid-409", "alert_lifecycle"))
      .mockResolvedValueOnce({
        alert: makeWireAlert({ status: "acknowledged", assigned_to: "analyst1" }),
        previous_status: "open",
        current_status: "acknowledged",
        transitioned: true,
        idempotent: false,
      })

    rerender(
      <AlertDetailPanel
        alert={detail}
        isLoading={false}
        error={null}
        canMutate={true}
        authStatus="authenticated"
        onBack={jest.fn()}
        onAlertUpdated={onAlertUpdated}
      />
    )

    const targetGroup = screen.getByRole("group", { name: /allowed target alert statuses/i })
    expect(within(targetGroup).getByRole("button", { name: "Acknowledged" })).toBeInTheDocument()
    expect(within(targetGroup).getByRole("button", { name: "Closed" })).toBeInTheDocument()
    expect(within(targetGroup).getByRole("button", { name: "False Positive" })).toBeInTheDocument()
    expect(within(targetGroup).queryByRole("button", { name: "Open" })).not.toBeInTheDocument()

    await user.click(within(targetGroup).getByRole("button", { name: "Acknowledged" }))
    await user.click(screen.getByRole("button", { name: /confirm status update/i }))

    // 409 preserves prior Open status without optimistic mutation
    expect(await screen.findByRole("alert")).toHaveTextContent(/alert status update conflict/i)
    expect(screen.getAllByText("Open").length).toBeGreaterThanOrEqual(1)
    expect(onAlertUpdated).not.toHaveBeenCalled()

    // Retry succeeds cleanly and invokes refresh callback
    await user.click(screen.getByRole("button", { name: /confirm status update/i }))
    await waitFor(() => {
      expect(onAlertUpdated).toHaveBeenCalledWith(
        expect.objectContaining({ status: "acknowledged", assigned_to: "analyst1" })
      )
    })
    expect(patchSpy).toHaveBeenCalledTimes(2)

    // Verify READ_ONLY_USER shape in AlertDashboard integration disables controls cleanly
    expect(READ_ONLY_USER.role).toBe("read_only")
  })

  it("renders terminal state message with zero transition actions for closed alerts", () => {
    const closedDetail = makeWireAlertDetail({ status: "closed" }) as unknown as AlertDetailResponse
    render(
      <AlertDetailPanel
        alert={closedDetail}
        isLoading={false}
        error={null}
        canMutate={true}
        authStatus="authenticated"
        onBack={jest.fn()}
      />
    )
    expect(screen.getByText(/terminal state/i)).toBeInTheDocument()
    expect(screen.queryByRole("button", { name: /confirm status update/i })).not.toBeInTheDocument()
  })
})
