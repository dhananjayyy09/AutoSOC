"use client"

import * as React from "react"
import { ChevronLeft, ChevronRight, Eye, FilterX, Layers, RefreshCw, Search } from "lucide-react"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import { SeverityBadge } from "@/components/ui/severity-badge"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { LoadingState } from "@/components/ui/loading-state"
import { ErrorState } from "@/components/ui/error-state"
import { EmptyState } from "@/components/ui/empty-state"
import {
  formatDetectionUtcTimestamp,
  isoToDatetimeLocalInput,
  mapDetectionSeverityLevel,
  parseDatetimeLocalToUtcIso,
} from "./detection-status-badge"
import {
  ApiError,
  DEFAULT_RECENT_EVENTS_LIMIT,
  DETECTOR_ID_PATTERN,
  MAX_DETECTOR_ID_LENGTH,
  MAX_QUERY_LIMIT,
  MAX_QUERY_OFFSET,
  formatSafeDetectionEvidenceValue,
  hasUnsafeControlChars,
  isValidUuidV4,
  queryDetectionResults,
} from "@/lib/api"
import { classifyApiFailure } from "@/hooks/error-classification"
import { useAuth } from "@/features/auth"
import type {
  AuthSessionStatus,
  DetectionResult,
  DetectionResultListResponse,
  DetectionResultQueryParams,
  DetectionResultSortField,
  DetectorType,
} from "@/types"

export interface DetectionResultsFilterState {
  detector_type: "" | DetectorType
  detector_id: string
  source_event_id: string
  severity: string
  min_severity: string
  start_time: string
  end_time: string
  sort_by: DetectionResultSortField
  sort_order: "asc" | "desc"
  limit: number
  offset: number
}

export const DEFAULT_DETECTION_RESULTS_FILTERS: DetectionResultsFilterState = {
  detector_type: "",
  detector_id: "",
  source_event_id: "",
  severity: "",
  min_severity: "",
  start_time: "",
  end_time: "",
  sort_by: "created_at",
  sort_order: "desc",
  limit: DEFAULT_RECENT_EVENTS_LIMIT,
  offset: 0,
}

const DETECTOR_TYPE_OPTIONS: ReadonlyArray<{ value: "" | DetectorType; label: string }> = [
  { value: "", label: "All detector types" },
  { value: "rule_sigma", label: "Sigma Rule (rule_sigma)" },
  { value: "ml_classification", label: "ML Classification" },
  { value: "ml_anomaly", label: "ML Anomaly" },
  { value: "correlation", label: "Correlation" },
  { value: "threat_intel", label: "Threat Intelligence" },
]

const SORT_FIELD_OPTIONS: ReadonlyArray<{ value: DetectionResultSortField; label: string }> = [
  { value: "created_at", label: "Created timestamp" },
  { value: "event_timestamp", label: "Event timestamp" },
  { value: "severity", label: "Severity" },
  { value: "confidence", label: "Confidence" },
  { value: "detector_id", label: "Detector ID" },
  { value: "detector_type", label: "Detector type" },
]

function formatShortId(value: string, maxLen = 18): string {
  if (value.length <= maxLen) return value
  return `${value.slice(0, maxLen - 3)}...`
}

interface DetectionResultsPanelProps {
  selectedResultId?: string | null
  initialFilters?: DetectionResultsFilterState
  onFiltersChange?: (filters: DetectionResultsFilterState) => void
  onSelectResult: (result: DetectionResult) => void
  onResultsLoaded?: (response: DetectionResultListResponse | null, error: string | null) => void
}

export function DetectionResultsPanel({
  selectedResultId = null,
  initialFilters,
  onFiltersChange,
  onSelectResult,
  onResultsLoaded,
}: DetectionResultsPanelProps) {
  const auth = useAuth()
  const effectiveAuthStatus: AuthSessionStatus = auth.status
  const effectiveUser = auth.user
  const identityScopeKey = `${effectiveAuthStatus}:${effectiveUser?.user_id ?? ""}:${effectiveUser?.tenant_id ?? ""}`
  const [detectorIdInput, setDetectorIdInput] = React.useState(
    () => initialFilters?.detector_id ?? ""
  )
  const [sourceEventIdInput, setSourceEventIdInput] = React.useState(
    () => initialFilters?.source_event_id ?? ""
  )
  const [startLocalInput, setStartLocalInput] = React.useState(
    () => isoToDatetimeLocalInput(initialFilters?.start_time)
  )
  const [endLocalInput, setEndLocalInput] = React.useState(
    () => isoToDatetimeLocalInput(initialFilters?.end_time)
  )
  const [validationError, setValidationError] = React.useState<string | null>(null)
  const [filters, setFilters] = React.useState<DetectionResultsFilterState>(
    () => initialFilters ?? DEFAULT_DETECTION_RESULTS_FILTERS
  )
  const [response, setResponse] = React.useState<DetectionResultListResponse | null>(null)
  const [isFetching, setIsFetching] = React.useState(true)
  const [error, setError] = React.useState<string | null>(null)
  const [errorCorrelationId, setErrorCorrelationId] = React.useState<string | null>(null)
  const [refreshTick, setRefreshTick] = React.useState(0)

  const requestCounterRef = React.useRef(0)
  const isMountedRef = React.useRef(true)

  React.useEffect(() => {
    isMountedRef.current = true
    return () => {
      isMountedRef.current = false
    }
  }, [])

  const suppressPostLogoutFetchRef = React.useRef(false)
  const prevIdentityRef = React.useRef<{
    authStatus: AuthSessionStatus
    userId: string | null
    tenantId: string | null
  }>({
    authStatus: effectiveAuthStatus,
    userId: effectiveUser?.user_id ?? null,
    tenantId: effectiveUser?.tenant_id ?? null,
  })
  React.useEffect(() => {
    const prev = prevIdentityRef.current
    const nextUserId = effectiveUser?.user_id ?? null
    const nextTenantId = effectiveUser?.tenant_id ?? null
    const loggedOut =
      prev.authStatus === "authenticated" && effectiveAuthStatus === "unauthenticated"
    const switchedIdentity =
      prev.userId !== nextUserId || prev.tenantId !== nextTenantId

    prevIdentityRef.current = {
      authStatus: effectiveAuthStatus,
      userId: nextUserId,
      tenantId: nextTenantId,
    }

    if (effectiveAuthStatus === "authenticated" && nextUserId !== null) {
      suppressPostLogoutFetchRef.current = false
    } else if (loggedOut) {
      suppressPostLogoutFetchRef.current = true
    }

    if (loggedOut || (switchedIdentity && (prev.userId !== null || nextUserId !== null))) {
      requestCounterRef.current += 1
      setResponse(null)
      setError(null)
      setErrorCorrelationId(null)
    }
  }, [effectiveAuthStatus, effectiveUser?.user_id, effectiveUser?.tenant_id])

  React.useEffect(() => {
    onFiltersChange?.(filters)
  }, [filters, onFiltersChange])

  React.useEffect(() => {
    onResultsLoaded?.(response, error)
  }, [response, error, onResultsLoaded])

  React.useEffect(() => {
    if (effectiveAuthStatus === "unauthenticated" && suppressPostLogoutFetchRef.current) {
      return
    }
    let cancelled = false
    const requestId = ++requestCounterRef.current

    const parsedSeverity = filters.severity ? Number(filters.severity) : undefined
    const parsedMinSeverity = filters.min_severity ? Number(filters.min_severity) : undefined
    const queryParams: DetectionResultQueryParams = {
      limit: filters.limit,
      offset: filters.offset,
      detector_type: filters.detector_type || undefined,
      detector_id: filters.detector_id || undefined,
      source_event_id: filters.source_event_id || undefined,
      severity:
        parsedSeverity && parsedSeverity >= 1 && parsedSeverity <= 5 ? parsedSeverity : undefined,
      min_severity:
        parsedMinSeverity && parsedMinSeverity >= 1 && parsedMinSeverity <= 5
          ? parsedMinSeverity
          : undefined,
      start_time: filters.start_time || undefined,
      end_time: filters.end_time || undefined,
      sort_by: filters.sort_by,
      sort_order: filters.sort_order,
    }

    queryDetectionResults(queryParams)
      .then((res) => {
        if (cancelled || !isMountedRef.current || requestCounterRef.current !== requestId) return
        setResponse(res)
        setError(null)
        setErrorCorrelationId(null)
      })
      .catch((err) => {
        if (cancelled || !isMountedRef.current || requestCounterRef.current !== requestId) return
        setResponse(null)
        const classified = classifyApiFailure(err, "Unable to query detection results.")
        let detailMsg =
          classified.category === "network"
            ? "Unable to reach the backend detection results endpoint."
            : classified.userMessage
        if (err instanceof ApiError && err.validationErrors.length > 0) {
          const summary = err.validationErrors
            .slice(0, 2)
            .map((v) => (v.field ? `${v.field}: ${v.message}` : v.message))
            .join("; ")
          if (summary) detailMsg = `${detailMsg} (${summary})`
        }
        setError(detailMsg)
        setErrorCorrelationId(classified.correlationId ?? null)
      })
      .finally(() => {
        if (!cancelled && isMountedRef.current && requestCounterRef.current === requestId) {
          setIsFetching(false)
        }
      })

    return () => {
      cancelled = true
    }
  }, [filters, refreshTick, identityScopeKey, effectiveAuthStatus])

  const beginQueryReset = () => {
    setValidationError(null)
    setIsFetching(true)
    setError(null)
    setErrorCorrelationId(null)
  }

  const handleApplyFilters = (e: React.FormEvent) => {
    e.preventDefault()
    const trimmedDetector = detectorIdInput.trim()
    const trimmedEventId = sourceEventIdInput.trim()

    if (
      trimmedDetector &&
      (trimmedDetector.length > MAX_DETECTOR_ID_LENGTH ||
        hasUnsafeControlChars(trimmedDetector) ||
        !DETECTOR_ID_PATTERN.test(trimmedDetector))
    ) {
      setValidationError(
        `detector_id must be 1-${MAX_DETECTOR_ID_LENGTH} alphanumeric/'.'/'_'/'-'/':' characters.`
      )
      return
    }

    if (trimmedEventId && !isValidUuidV4(trimmedEventId)) {
      setValidationError("source_event_id filter must be a valid UUID v4.")
      return
    }

    const startIso = parseDatetimeLocalToUtcIso(startLocalInput)
    if (startLocalInput.trim() && !startIso) {
      setValidationError("Start time must be a valid date and time.")
      return
    }
    const endIso = parseDatetimeLocalToUtcIso(endLocalInput)
    if (endLocalInput.trim() && !endIso) {
      setValidationError("End time must be a valid date and time.")
      return
    }
    if (startIso && endIso && startIso > endIso) {
      setValidationError("Start time must be earlier than or equal to End time.")
      return
    }

    const sevNum = filters.severity ? Number(filters.severity) : null
    const minSevNum = filters.min_severity ? Number(filters.min_severity) : null
    if (sevNum !== null && minSevNum !== null && minSevNum > sevNum) {
      setValidationError("Minimum severity cannot exceed exact severity filter.")
      return
    }

    beginQueryReset()
    setFilters((prev) => ({
      ...prev,
      detector_id: trimmedDetector,
      source_event_id: trimmedEventId ? trimmedEventId.toLowerCase() : "",
      start_time: startIso ?? "",
      end_time: endIso ?? "",
      offset: 0,
    }))
  }

  const handleResetFilters = () => {
    setDetectorIdInput("")
    setSourceEventIdInput("")
    setStartLocalInput("")
    setEndLocalInput("")
    beginQueryReset()
    setFilters(DEFAULT_DETECTION_RESULTS_FILTERS)
  }

  const handleRefresh = () => {
    beginQueryReset()
    setRefreshTick((t) => t + 1)
  }

  const handleSeveritySelect = (key: "severity" | "min_severity", value: string) => {
    const nextSev = key === "severity" ? value : filters.severity
    const nextMin = key === "min_severity" ? value : filters.min_severity
    if (nextSev && nextMin && Number(nextMin) > Number(nextSev)) {
      setValidationError("Minimum severity cannot exceed exact severity filter.")
      return
    }
    beginQueryReset()
    setFilters((prev) => ({ ...prev, [key]: value, offset: 0 }))
  }

  const items = response?.items ?? []
  const total = response?.total ?? 0
  const currentOffset = response?.offset ?? filters.offset
  const currentLimit = response?.limit ?? filters.limit
  const currentPage = Math.floor(currentOffset / currentLimit) + 1
  const totalPages = Math.max(1, Math.ceil(total / currentLimit))
  const hasPrevious = !isFetching && currentOffset > 0
  const hasNext = Boolean(!isFetching && response?.has_more && currentOffset + currentLimit <= MAX_QUERY_OFFSET)
  const isOutOfRangePage = Boolean(
    !isFetching && !error && response && items.length === 0 && total > 0 && currentOffset > 0
  )

  const hasActiveFilters = Boolean(
    filters.detector_type ||
      filters.detector_id ||
      filters.source_event_id ||
      filters.severity ||
      filters.min_severity ||
      filters.start_time ||
      filters.end_time ||
      filters.sort_by !== DEFAULT_DETECTION_RESULTS_FILTERS.sort_by ||
      filters.sort_order !== DEFAULT_DETECTION_RESULTS_FILTERS.sort_order ||
      filters.limit !== DEFAULT_DETECTION_RESULTS_FILTERS.limit ||
      filters.offset > 0
  )

  return (
    <Card>
      <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div className="space-y-1">
          <CardTitle className="flex items-center gap-2 text-lg">
            <Layers className="h-4 w-4 text-primary" aria-hidden="true" />
            Per-Event Detection Results
          </CardTitle>
          <CardDescription>
            Paginated findings stored in the Week 6 detection results table (
            <code className="font-mono text-[11px]">GET /api/v1/detections/results</code>).
          </CardDescription>
        </div>
        <div className="flex items-center gap-2">
          {response && !error && (
            <Badge variant="outline" className="font-mono text-xs">
              Total: {total}
            </Badge>
          )}
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={handleRefresh}
            disabled={isFetching}
            aria-label="Refresh per-event detection results"
          >
            <RefreshCw
              className={`mr-1.5 h-3.5 w-3.5 ${isFetching ? "animate-spin" : ""}`}
              aria-hidden="true"
            />
            Refresh
          </Button>
        </div>
      </CardHeader>

      <CardContent className="space-y-4">
        <form
          onSubmit={handleApplyFilters}
          aria-label="Filter per-event detection results"
          className="grid gap-3 rounded-md border bg-muted/20 p-3 sm:grid-cols-2 lg:grid-cols-4"
        >
          <div className="space-y-1">
            <label htmlFor="dr-detector-type" className="text-xs font-medium text-muted-foreground">
              Detector Type
            </label>
            <select
              id="dr-detector-type"
              aria-label="Filter by detector type"
              value={filters.detector_type}
              onChange={(e) => {
                beginQueryReset()
                setFilters((prev) => ({
                  ...prev,
                  detector_type: e.target.value as "" | DetectorType,
                  offset: 0,
                }))
              }}
              className="w-full rounded-md border bg-background px-2.5 py-1.5 text-xs"
            >
              {DETECTOR_TYPE_OPTIONS.map((opt) => (
                <option key={opt.value || "all"} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
          </div>

          <div className="space-y-1">
            <label htmlFor="dr-detector-id" className="text-xs font-medium text-muted-foreground">
              Detector ID (max 128 chars)
            </label>
            <input
              id="dr-detector-id"
              aria-label="Filter by detector ID"
              type="text"
              maxLength={MAX_DETECTOR_ID_LENGTH}
              value={detectorIdInput}
              onChange={(e) => setDetectorIdInput(e.target.value)}
              placeholder="Sigma UUID or model ID..."
              className="w-full rounded-md border bg-background px-2.5 py-1.5 font-mono text-xs"
            />
          </div>

          <div className="space-y-1">
            <label htmlFor="dr-source-event-id" className="text-xs font-medium text-muted-foreground">
              Source Event UUID
            </label>
            <input
              id="dr-source-event-id"
              aria-label="Filter by source event ID"
              type="text"
              maxLength={64}
              value={sourceEventIdInput}
              onChange={(e) => setSourceEventIdInput(e.target.value)}
              placeholder="UUID v4..."
              className="w-full rounded-md border bg-background px-2.5 py-1.5 font-mono text-xs"
            />
          </div>

          <div className="grid grid-cols-2 gap-2">
            <div className="space-y-1">
              <label htmlFor="dr-severity" className="text-xs font-medium text-muted-foreground">
                Exact Sev
              </label>
              <select
                id="dr-severity"
                aria-label="Filter results by exact severity"
                value={filters.severity}
                onChange={(e) => handleSeveritySelect("severity", e.target.value)}
                className="w-full rounded-md border bg-background px-2 py-1.5 text-xs"
              >
                <option value="">Any</option>
                {[5, 4, 3, 2, 1].map((s) => (
                  <option key={s} value={String(s)}>
                    {s}
                  </option>
                ))}
              </select>
            </div>
            <div className="space-y-1">
              <label htmlFor="dr-min-severity" className="text-xs font-medium text-muted-foreground">
                Min Sev
              </label>
              <select
                id="dr-min-severity"
                aria-label="Filter results by minimum severity"
                value={filters.min_severity}
                onChange={(e) => handleSeveritySelect("min_severity", e.target.value)}
                className="w-full rounded-md border bg-background px-2 py-1.5 text-xs"
              >
                <option value="">Any</option>
                {[5, 4, 3, 2, 1].map((s) => (
                  <option key={s} value={String(s)}>
                    {s}+
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="grid grid-cols-2 gap-2 sm:col-span-2">
            <div className="space-y-1">
              <label htmlFor="dr-sort-by" className="text-xs font-medium text-muted-foreground">
                Sort By
              </label>
              <select
                id="dr-sort-by"
                aria-label="Sort detection results by"
                value={filters.sort_by}
                onChange={(e) => {
                  beginQueryReset()
                  setFilters((prev) => ({
                    ...prev,
                    sort_by: e.target.value as DetectionResultSortField,
                    offset: 0,
                  }))
                }}
                className="w-full rounded-md border bg-background px-2 py-1.5 text-xs"
              >
                {SORT_FIELD_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </div>
            <div className="space-y-1">
              <label htmlFor="dr-sort-order" className="text-xs font-medium text-muted-foreground">
                Order
              </label>
              <select
                id="dr-sort-order"
                aria-label="Detection results sort order"
                value={filters.sort_order}
                onChange={(e) => {
                  beginQueryReset()
                  setFilters((prev) => ({
                    ...prev,
                    sort_order: e.target.value === "asc" ? "asc" : "desc",
                    offset: 0,
                  }))
                }}
                className="w-full rounded-md border bg-background px-2 py-1.5 text-xs"
              >
                <option value="desc">Descending</option>
                <option value="asc">Ascending</option>
              </select>
            </div>
          </div>

          <div className="space-y-1">
            <label htmlFor="dr-start-time" className="text-xs font-medium text-muted-foreground">
              Start Time (Local -&gt; UTC)
            </label>
            <input
              id="dr-start-time"
              aria-label="Filter results from start time"
              type="datetime-local"
              value={startLocalInput}
              onChange={(e) => setStartLocalInput(e.target.value)}
              className="w-full rounded-md border bg-background px-2 py-1.5 text-xs"
            />
          </div>

          <div className="space-y-1">
            <label htmlFor="dr-end-time" className="text-xs font-medium text-muted-foreground">
              End Time (Local -&gt; UTC)
            </label>
            <input
              id="dr-end-time"
              aria-label="Filter results up to end time"
              type="datetime-local"
              value={endLocalInput}
              onChange={(e) => setEndLocalInput(e.target.value)}
              className="w-full rounded-md border bg-background px-2 py-1.5 text-xs"
            />
          </div>

          <div className="space-y-1">
            <label htmlFor="dr-limit" className="text-xs font-medium text-muted-foreground">
              Page Size (max {MAX_QUERY_LIMIT})
            </label>
            <select
              id="dr-limit"
              aria-label="Detection results page size"
              value={String(filters.limit)}
              onChange={(e) => {
                const nextLimit = Math.min(Math.max(Number(e.target.value) || 20, 1), MAX_QUERY_LIMIT)
                beginQueryReset()
                setFilters((prev) => ({ ...prev, limit: nextLimit, offset: 0 }))
              }}
              className="w-full rounded-md border bg-background px-2 py-1.5 text-xs"
            >
              {[10, 20, 50, 100].map((size) => (
                <option key={size} value={String(size)}>
                  {size} per page
                </option>
              ))}
            </select>
          </div>

          <div className="flex flex-wrap items-end gap-2">
            <Button type="submit" size="sm" variant="default" className="h-8" disabled={isFetching}>
              <Search className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
              Apply Filters
            </Button>
            {hasActiveFilters && (
              <Button
                type="button"
                size="sm"
                variant="outline"
                onClick={handleResetFilters}
                disabled={isFetching}
                className="h-8"
              >
                <FilterX className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
                Reset
              </Button>
            )}
          </div>
        </form>

        {validationError && (
          <p role="alert" className="rounded border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive">
            {validationError}
          </p>
        )}

        {isFetching && !response && (
          <LoadingState text="Loading per-event detection results..." className="h-[220px]" />
        )}

        {!isFetching && error && (
          <ErrorState
            title="Unable to Query Detection Results"
            description={error}
            correlationId={errorCorrelationId}
            onRetry={handleRefresh}
            isRetrying={isFetching}
            className="h-[220px]"
          />
        )}

        {isOutOfRangePage && (
          <EmptyState
            title="No detection results on this page"
            description={`Page ${currentPage} exceeds the ${total} matching detection results. Return to Page 1 to inspect available results.`}
            actionLabel="Return to Page 1"
            onAction={() => {
              beginQueryReset()
              setFilters((prev) => ({ ...prev, offset: 0 }))
            }}
            className="h-[220px]"
          />
        )}

        {!isFetching && !error && !isOutOfRangePage && items.length === 0 && (
          <EmptyState
            title={
              hasActiveFilters
                ? "No matching per-event detection results"
                : "No per-event detection results yet"
            }
            description={
              hasActiveFilters
                ? "No persisted detection_results records matched your active filters."
                : "No persisted detection_results records have been generated yet. Sigma runtime detection remains disabled by default until controlled activation."
            }
            actionLabel={hasActiveFilters ? "Reset Filters" : undefined}
            onAction={hasActiveFilters ? handleResetFilters : undefined}
            className="h-[220px]"
          />
        )}

        {!error && items.length > 0 && (
          <div className="space-y-3" aria-busy={isFetching}>
            {isFetching && (
              <div
                role="status"
                aria-live="polite"
                className="flex items-center gap-2 rounded-md border bg-muted/40 px-3 py-1.5 text-xs text-muted-foreground"
              >
                <RefreshCw className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                <span>Updating per-event detection results...</span>
              </div>
            )}

            <div className="overflow-x-auto rounded-md border">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead className="px-2.5">Detection ID</TableHead>
                    <TableHead className="px-2.5">Detector</TableHead>
                    <TableHead className="px-2.5">Type</TableHead>
                    <TableHead className="px-2.5">Severity</TableHead>
                    <TableHead className="px-2.5">Conf</TableHead>
                    <TableHead className="px-2.5">Timestamp</TableHead>
                    <TableHead className="px-2.5">Host / Event</TableHead>
                    <TableHead className="px-2.5">ATT&amp;CK</TableHead>
                    <TableHead className="px-2.5 text-right">Action</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {items.map((item) => {
                    const sevLevel = mapDetectionSeverityLevel(item.severity)
                    const isSelected = selectedResultId === item.detection_id
                    const displayTs = item.source_event_ref.timestamp || item.created_at
                    const safeHost = formatSafeDetectionEvidenceValue(
                      item.source_event_ref.host || "—",
                      80
                    )
                    const safeEventType = formatSafeDetectionEvidenceValue(
                      item.source_event_ref.event_type || "—",
                      64
                    )
                    return (
                      <TableRow
                        key={item.detection_id}
                        className={isSelected ? "bg-primary/10" : undefined}
                      >
                        <TableCell
                          className="whitespace-nowrap px-2.5 py-2.5 font-mono text-xs"
                          title={item.detection_id}
                        >
                          {formatShortId(item.detection_id, 12)}
                        </TableCell>
                        <TableCell
                          className="max-w-[140px] truncate px-2.5 py-2.5 font-mono text-xs"
                          title={item.detector_id}
                        >
                          {formatShortId(item.detector_id, 18)}
                        </TableCell>
                        <TableCell className="whitespace-nowrap px-2.5 py-2.5">
                          <Badge variant="outline" className="font-mono text-[11px]">
                            {item.detector_type}
                          </Badge>
                        </TableCell>
                        <TableCell className="whitespace-nowrap px-2.5 py-2.5">
                          {sevLevel ? (
                            <SeverityBadge level={sevLevel} />
                          ) : (
                            <Badge variant="outline">Severity {item.severity}</Badge>
                          )}
                        </TableCell>
                        <TableCell className="whitespace-nowrap px-2.5 py-2.5 font-mono text-xs">
                          {item.confidence.toFixed(2)}
                        </TableCell>
                        <TableCell
                          className="whitespace-nowrap px-2.5 py-2.5 font-mono text-xs text-muted-foreground"
                          title={displayTs}
                        >
                          {formatDetectionUtcTimestamp(displayTs)}
                        </TableCell>
                        <TableCell className="max-w-[140px] px-2.5 py-2.5 font-mono text-xs">
                          <div className="truncate" title={safeHost}>
                            {safeHost}
                          </div>
                          <div className="truncate text-[11px] text-muted-foreground" title={safeEventType}>
                            {safeEventType}
                          </div>
                        </TableCell>
                        <TableCell className="max-w-[110px] px-2.5 py-2.5 font-mono text-[11px]">
                          <span className="line-clamp-2 break-words">
                            {item.mitre_techniques.length > 0
                              ? item.mitre_techniques
                                  .slice(0, 3)
                                  .map((t) => formatSafeDetectionEvidenceValue(t, 32))
                                  .join(", ")
                              : "—"}
                          </span>
                        </TableCell>
                        <TableCell className="whitespace-nowrap px-2.5 py-2.5 text-right">
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            onClick={() => onSelectResult(item)}
                            aria-label={`Inspect detection result ${item.detection_id}`}
                          >
                            <Eye className="mr-1 h-3.5 w-3.5" aria-hidden="true" />
                            Inspect
                          </Button>
                        </TableCell>
                      </TableRow>
                    )
                  })}
                </TableBody>
              </Table>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
              <span>
                Showing {currentOffset + 1}–{currentOffset + items.length} of {total} results (Page{" "}
                {currentPage} of {totalPages})
              </span>
              <div className="flex items-center gap-2">
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  disabled={!hasPrevious}
                  onClick={() => {
                    beginQueryReset()
                    setFilters((prev) => ({
                      ...prev,
                      offset: Math.max(0, currentOffset - currentLimit),
                    }))
                  }}
                  aria-label="Previous detection results page"
                >
                  <ChevronLeft className="mr-1 h-3.5 w-3.5" aria-hidden="true" />
                  Previous
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  disabled={!hasNext}
                  onClick={() => {
                    beginQueryReset()
                    setFilters((prev) => ({
                      ...prev,
                      offset: Math.min(MAX_QUERY_OFFSET, currentOffset + currentLimit),
                    }))
                  }}
                  aria-label="Next detection results page"
                >
                  Next
                  <ChevronRight className="ml-1 h-3.5 w-3.5" aria-hidden="true" />
                </Button>
              </div>
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  )
}
