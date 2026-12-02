"use client"

import * as React from "react"
import { AlertCircle, ChevronLeft, ChevronRight, History, RefreshCw } from "lucide-react"
import { Button } from "@/components/ui/button"
import { LoadingState } from "@/components/ui/loading-state"
import { ErrorState } from "@/components/ui/error-state"
import { EmptyState } from "@/components/ui/empty-state"
import { DetectionStatusBadge } from "./detection-status-badge"
import { deduplicateLifecycleHistoryEntries } from "@/lib/api"
import type { DetectionLifecycleHistoryEntry } from "@/types"

interface DetectionLifecycleHistoryProps {
  history: DetectionLifecycleHistoryEntry[]
  isLoading: boolean
  error: string | null
  errorCorrelationId?: string | null
  onRetry?: () => void
  totalCount?: number
  limit?: number
  offset?: number
  hasMore?: boolean
  onPageChange?: (nextOffset: number) => void
}

function formatUtcTimestamp(raw?: string | null): string {
  if (!raw || typeof raw !== "string" || !raw.trim()) return "—"
  const parsed = new Date(raw)
  if (Number.isNaN(parsed.getTime())) return raw.trim()
  return parsed.toISOString().replace("T", " ").replace(/\.\d{3}Z$/, " UTC")
}

function formatOptionalText(raw?: string | null): string {
  if (typeof raw !== "string") return "—"
  const trimmed = raw.trim()
  return trimmed ? trimmed : "—"
}

export function DetectionLifecycleHistory({
  history,
  isLoading,
  error,
  errorCorrelationId = null,
  onRetry,
  totalCount,
  limit = 20,
  offset = 0,
  hasMore = false,
  onPageChange,
}: DetectionLifecycleHistoryProps) {
  const uniqueHistory = React.useMemo(
    () => deduplicateLifecycleHistoryEntries(history),
    [history]
  )

  const pageSize = Math.max(1, limit)
  const effectiveOffset = Math.max(0, offset)
  const effectiveTotal =
    typeof totalCount === "number" && Number.isFinite(totalCount) && totalCount >= 0
      ? Math.max(totalCount, uniqueHistory.length)
      : uniqueHistory.length
  const currentPage = Math.floor(effectiveOffset / pageSize) + 1
  const totalPages = Math.max(1, Math.ceil(effectiveTotal / pageSize))
  const showingStart = uniqueHistory.length > 0 ? effectiveOffset + 1 : 0
  const showingEnd = uniqueHistory.length > 0 ? effectiveOffset + uniqueHistory.length : 0
  const showPagination = Boolean(
    onPageChange && (hasMore || effectiveOffset > 0 || effectiveTotal > pageSize)
  )

  return (
    <section
      aria-label="Detection lifecycle history"
      className="space-y-3 rounded-md border bg-muted/20 p-4"
    >
      <div className="flex flex-wrap items-center justify-between gap-2 border-b pb-2">
        <div className="flex items-center gap-2">
          <History className="h-4 w-4 text-primary" aria-hidden="true" />
          <h3 className="text-sm font-semibold">
            Lifecycle History ({effectiveTotal})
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

      {isLoading && uniqueHistory.length === 0 && (
        <LoadingState text="Loading detection lifecycle history..." className="h-[160px]" />
      )}

      {!isLoading && error && uniqueHistory.length === 0 && (
        <ErrorState
          title="Unable to Load Lifecycle History"
          description={error}
          correlationId={errorCorrelationId}
          onRetry={onRetry}
          isRetrying={isLoading}
          className="h-[160px]"
        />
      )}

      {!isLoading && !error && uniqueHistory.length === 0 && (
        <EmptyState
          title="No lifecycle transitions recorded"
          description="No status changes have been recorded for this detection yet."
          icon={History}
          className="h-[160px]"
        />
      )}

      {uniqueHistory.length > 0 && (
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

          {!isLoading && error && (
            <div
              role="alert"
              className="flex flex-wrap items-center justify-between gap-2 rounded border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
            >
              <div className="flex items-start gap-2">
                <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <div className="space-y-0.5">
                  <p className="font-medium">Unable to Load Lifecycle History</p>
                  <p>{error}</p>
                  {errorCorrelationId && (
                    <p className="font-mono break-all">Request ID: {errorCorrelationId}</p>
                  )}
                </div>
              </div>
              {onRetry && (
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={onRetry}
                  className="border-destructive/30 text-destructive hover:bg-destructive/10"
                >
                  Try again
                </Button>
              )}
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
                {uniqueHistory.map((entry, idx) => (
                  <tr
                    key={
                      entry.history_id ??
                      `${entry.detection_id}-${entry.previous_status}-${entry.new_status}-${entry.changed_at ?? idx}`
                    }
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
                      {formatOptionalText(entry.actor)}
                    </td>
                    <td className="py-2 text-foreground break-words">
                      {formatOptionalText(entry.reason)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {showPagination && onPageChange && (
            <div className="flex flex-col gap-2 border-t pt-2 text-xs text-muted-foreground sm:flex-row sm:items-center sm:justify-between">
              <div>
                Showing <span className="font-medium text-foreground">{showingStart}</span>–
                <span className="font-medium text-foreground">{showingEnd}</span> of{" "}
                <span className="font-medium text-foreground">{effectiveTotal}</span> transitions
                {" "}(Page {currentPage} of {totalPages})
              </div>
              <div className="flex items-center gap-2">
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  disabled={isLoading || effectiveOffset <= 0}
                  onClick={() => onPageChange(Math.max(0, effectiveOffset - pageSize))}
                  aria-label="Previous lifecycle history page"
                >
                  <ChevronLeft className="mr-1 h-3.5 w-3.5" aria-hidden="true" />
                  Previous
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  disabled={isLoading || !hasMore}
                  onClick={() => onPageChange(effectiveOffset + pageSize)}
                  aria-label="Next lifecycle history page"
                >
                  Next
                  <ChevronRight className="ml-1 h-3.5 w-3.5" aria-hidden="true" />
                </Button>
              </div>
            </div>
          )}
        </div>
      )}
    </section>
  )
}
