import React from "react"
import { fireEvent, render, screen, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { DashboardShell } from "@/components/layout/dashboard-shell"
import { NormalizedEventView } from "@/features/events/normalized-event-view"
import type { NormalizedSecurityEvent } from "@/types"

jest.mock("next/navigation", () => ({
  usePathname: () => "/events",
}))

function makeNormalizedEvent(
  overrides: Partial<NormalizedSecurityEvent> = {}
): NormalizedSecurityEvent {
  return {
    event_id: "11111111-1111-4111-8111-111111111111",
    ingestion_id: "22222222-2222-4222-8222-222222222222",
    timestamp: "2026-12-04T10:00:00Z",
    source: "windows_event_log",
    sensor_id: "win-dc-01",
    event_category: "auth",
    event_type: "auth.logon",
    host: "dc01.corp.local",
    user: "jdoe",
    source_ip: "10.0.0.15",
    destination_ip: null,
    source_port: null,
    destination_port: null,
    protocol: null,
    process: null,
    file_hash: null,
    domain: null,
    command_line: null,
    severity: 2,
    normalization_status: "normalized_with_warnings",
    enrichment_status: null,
    metadata: {},
    warnings: [],
    errors: [],
    created_at: "2026-12-04T10:00:01Z",
    ...overrides,
  }
}

describe("Day 35 DashboardShell responsiveness & keyboard accessibility", () => {
  it("provides a skip-to-main-content link, #main-content target, and accessible mobile menu drawer", async () => {
    const user = userEvent.setup()

    render(
      <DashboardShell>
        <div>Inner workspace content</div>
      </DashboardShell>
    )

    const skipLink = screen.getByRole("link", { name: /skip to main content/i })
    expect(skipLink).toHaveAttribute("href", "#main-content")

    const mainRegion = screen.getByRole("main")
    expect(mainRegion).toHaveAttribute("id", "main-content")
    expect(mainRegion).toHaveTextContent("Inner workspace content")

    const openBtn = screen.getByRole("button", { name: /open navigation menu/i })
    expect(openBtn).toHaveAttribute("aria-expanded", "false")
    expect(screen.queryByRole("dialog", { name: /mobile navigation drawer/i })).not.toBeInTheDocument()

    await user.click(openBtn)
    expect(openBtn).toHaveAttribute("aria-expanded", "true")

    const drawer = screen.getByRole("dialog", { name: /mobile navigation drawer/i })
    expect(within(drawer).getByRole("link", { name: /event ingestion/i })).toBeInTheDocument()

    fireEvent.keyDown(window, { key: "Escape" })
    expect(screen.queryByRole("dialog", { name: /mobile navigation drawer/i })).not.toBeInTheDocument()
    expect(openBtn).toHaveAttribute("aria-expanded", "false")
  })
})

describe("Day 35 NormalizedEventView metadata boundary edge cases", () => {
  it("renders raw_truncated, timestamp_future, and timestamp_stale warnings and bounded deep/long source_fields", async () => {
    const user = userEvent.setup()
    const longValue = "A".repeat(1350)

    const evt = makeNormalizedEvent({
      metadata: {
        possible_duplicate: false,
        raw_truncated: true,
        timestamp_future: true,
        timestamp_stale: true,
        source_fields: {
          long_payload: longValue,
          nested: {
            level1: {
              level2: {
                level3: {
                  level4: {
                    level5: "deep-leaf-value",
                  },
                },
              },
            },
          },
        },
      },
    })

    render(<NormalizedEventView normalizedEvent={evt} />)

    expect(
      screen.getByLabelText("Normalized event metadata raw_truncated")
    ).toHaveTextContent("Raw Payload Truncated")
    expect(
      screen.getByLabelText("Normalized event metadata timestamp_future")
    ).toHaveTextContent("Future Timestamp")
    expect(
      screen.getByLabelText("Normalized event metadata timestamp_stale")
    ).toHaveTextContent("Stale Timestamp")
    expect(screen.getByText(/65,536-byte \(64 KiB\) limit/i)).toBeInTheDocument()

    const showFullBtn = screen.getByRole("button", { name: /show full value \(1,350 chars\)/i })
    await user.click(showFullBtn)
    expect(screen.getByRole("button", { name: /collapse long value/i })).toBeInTheDocument()

    expect(screen.getByText(/"level5":"deep-leaf-value"/)).toBeInTheDocument()
    expect(document.body.textContent).not.toContain("[object Object]")
  })

  it("handles malformed or non-object metadata without crashing", () => {
    const evt = makeNormalizedEvent({
      metadata: "corrupt-metadata" as unknown as NormalizedSecurityEvent["metadata"],
    })

    render(<NormalizedEventView normalizedEvent={evt} />)
    expect(screen.getByText("Event Inspection & Normalization")).toBeInTheDocument()
    expect(screen.queryByLabelText("Validation and integrity flags")).not.toBeInTheDocument()
  })
})
