"use client"

import * as React from "react"
import { History, RefreshCw } from "lucide-react"
import { Button } from "@/components/ui/button"
import { LoadingState } from "@/components/ui/loading-state"
import { ErrorState } from "@/components/ui/error-state"
import { EmptyState } from "@/components/ui/empty-state"
import { DetectionStatusBadge } from "./detection-status-badge"
import type { DetectionLifecycleHistoryEntry } from "@/types"

interface DetectionLifecycleHistoryProps {
  history: DetectionLifecycleHistoryEntry[]
  isLoading: boolean
  error: string | null
  errorCorrelationId?: string | null
  onRetry?: () => void
}

function formatUtcTimestamp(raw?: string | null): string {
  if (!raw || typeof raw !== "string" || !raw.trim()) return "—"
  const parsed = new Date(raw)
  if (Number.isNaN(parsed.getTime())) return raw.trim()
  return parsed.toISOString().replace("T", " ").replace(/\.\d{3}Z$/, " UTC")
}

export function DetectionLifecycleHistory({
  history,
  isLoading,
  error,
  errorCorrelationId = null,
  onRetry,
}: DetectionLifecycleHistoryProps) {
  return (
    <section
      aria-label="Detection lifecycle history"
      className="space-y-3 rounded-md border bg-muted/20 p-4"
    >
      <div className="flex flex-wrap items-center justify-between gap-2 border-b pb-2">
        <div className="flex items-center gap-2">
          <History className="h-4 w-4 text-primary" aria-hidden="true" />
          <h3 className="text-sm font-semibold">
            Lifecycle History ({history.length})
          </h3>
        </div>
        {onRetry && (
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={onRetry}
            disabled={isLoading}
            aria-label="Refresh lifecycle history"
          >
            <RefreshCw
              className={`mr-1.5 h-3.5 w-3.5 ${isLoading ? "animate-spin" : ""}`}
              aria-hidden="true"
            />
            Refresh
          </Button>
        )}
      </div>

      {isLoading && history.length === 0 && (
        <LoadingState text="Loading detection lifecycle history..." className="h-[160px]" />
      )}

      {!isLoading && error && (
        <ErrorState
          title="Unable to Load Lifecycle History"
          description={error}
          correlationId={errorCorrelationId}
          onRetry={onRetry}
          className="h-[160px]"
        />
      )}

      {!isLoading && !error && history.length === 0 && (
        <EmptyState
          title="No lifecycle transitions recorded"
          description="No status changes have been recorded for this detection yet."
          icon={History}
          className="h-[160px]"
        />
      )}

      {!error && history.length > 0 && (
        <div className="space-y-2" aria-busy={isLoading}>
          {isLoading && (
            <div
              role="status"
              aria-live="polite"
              className="flex items-center gap-2 rounded border bg-background/60 px-2.5 py-1 text-xs text-muted-foreground"
            >
              <RefreshCw className="h-3 w-3 animate-spin" aria-hidden="true" />
              <span>Refreshing lifecycle history...</span>
            </div>
          )}
          <div className="overflow-auto">
            <table className="w-full text-left text-xs" aria-label="Chronological status changes">
              <thead className="border-b text-muted-foreground">
                <tr>
                  <th className="py-2 pr-3 font-medium">Changed At</th>
                  <th className="py-2 pr-3 font-medium">Previous Status</th>
                  <th className="py-2 pr-3 font-medium">New Status</th>
                  <th className="py-2 pr-3 font-medium">Actor</th>
                  <th className="py-2 font-medium">Reason</th>
                </tr>
              </thead>
              <tbody>
                {history.map((entry, idx) => (
                  <tr
                    key={entry.history_id ?? `${entry.previous_status}-${entry.new_status}-${idx}`}
                    className="border-b last:border-0"
                  >
                    <td className="whitespace-nowrap py-2 pr-3 font-mono text-muted-foreground">
                      <span title={entry.changed_at ?? undefined}>
                        {formatUtcTimestamp(entry.changed_at)}
                      </span>
                    </td>
                    <td className="py-2 pr-3">
                      <DetectionStatusBadge status={entry.previous_status} />
                    </td>
                    <td className="py-2 pr-3">
                      <DetectionStatusBadge status={entry.new_status} />
                    </td>
                    <td className="py-2 pr-3 font-mono text-foreground">
                      {entry.actor || "—"}
                    </td>
                    <td className="py-2 text-foreground break-words">
                      {entry.reason || "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </section>
  )
}
