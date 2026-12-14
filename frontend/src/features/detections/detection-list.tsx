"use client"

import * as React from "react"
import { ChevronLeft, ChevronRight, Eye, FilterX, RefreshCw, Search } from "lucide-react"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import { SeverityBadge } from "@/components/ui/severity-badge"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { LoadingState } from "@/components/ui/loading-state"
import { ErrorState } from "@/components/ui/error-state"
import { EmptyState } from "@/components/ui/empty-state"
import {
  DetectionStatusBadge,
  formatDetectionUtcTimestamp,
  isoToDatetimeLocalInput,
  mapDetectionSeverityLevel,
  parseDatetimeLocalToUtcIso,
} from "./detection-status-badge"
import {
  ApiError,
  DEFAULT_RECENT_EVENTS_LIMIT,
  MAX_QUERY_LIMIT,
  MAX_QUERY_OFFSET,
  MAX_RULE_ID_LENGTH,
  hasUnsafeControlChars,
  isValidRuleId,
  queryDetections,
} from "@/lib/api"
import { classifyApiFailure } from "@/hooks/error-classification"
import { useAuth } from "@/features/auth"
import type {
  AuthSessionStatus,
  DetectionListResponse,
  DetectionQueryParams,
  DetectionResponse,
  DetectionRuleSummary,
  DetectionSortField,
  DetectionStatus,
} from "@/types"

export interface DetectionListSnapshot {
  result: DetectionListResponse | null
  isLoading: boolean
  isRefreshing: boolean
  error: string | null
}

export interface DetectionListFilterState {
  appliedRuleId: string
  severity: string
  status: string
  start_time: string
  end_time: string
  sort_by: DetectionSortField
  sort_order: "asc" | "desc"
  limit: number
  offset: number
}

interface DetectionListProps {
  refreshTrigger?: number
  selectedDetectionId?: string | null
  rules?: DetectionRuleSummary[]
  initialFilters?: DetectionListFilterState
  onFiltersChange?: (filters: DetectionListFilterState) => void
  onSelectDetection?: (detection: DetectionResponse) => void
  onListStateChange?: (snapshot: DetectionListSnapshot) => void
}

export const DEFAULT_DETECTION_LIST_FILTERS: DetectionListFilterState = {
  appliedRuleId: "",
  severity: "",
  status: "",
  start_time: "",
  end_time: "",
  sort_by: "detection_timestamp",
  sort_order: "desc",
  limit: DEFAULT_RECENT_EVENTS_LIMIT,
  offset: 0,
}

const SEVERITY_OPTIONS: ReadonlyArray<{ value: string; label: string }> = [
  { value: "", label: "All severities" },
  { value: "5", label: "5 — Critical" },
  { value: "4", label: "4 — High" },
  { value: "3", label: "3 — Medium" },
  { value: "2", label: "2 — Low" },
  { value: "1", label: "1 — Info" },
]

const STATUS_OPTIONS: ReadonlyArray<{ value: "" | DetectionStatus; label: string }> = [
  { value: "", label: "All statuses" },
  { value: "open", label: "Open" },
  { value: "acknowledged", label: "Acknowledged" },
  { value: "closed", label: "Closed" },
  { value: "false_positive", label: "False Positive" },
]

const SORT_FIELD_OPTIONS: ReadonlyArray<{ value: DetectionSortField; label: string }> = [
  { value: "detection_timestamp", label: "Detection timestamp" },
  { value: "created_at", label: "Created timestamp" },
  { value: "severity", label: "Severity" },
  { value: "matched_event_count", label: "Matched event count" },
  { value: "rule_id", label: "Rule ID" },
  { value: "status", label: "Status" },
]

function formatDestinationEndpoint(ip?: string | null, port?: number | null): string | null {
  if (!ip && (port === null || port === undefined)) return null
  if (ip && port !== null && port !== undefined) return `${ip}:${port}`
  return ip ?? `:${port}`
}

function truncateDetectionId(detectionId: string): string {
  if (detectionId.length <= 16) return detectionId
  return `${detectionId.slice(0, 12)}...`
}

export function DetectionList({
  refreshTrigger = 0,
  selectedDetectionId = null,
  rules = [],
  initialFilters,
  onFiltersChange,
  onSelectDetection,
  onListStateChange,
}: DetectionListProps) {
  const auth = useAuth()
  const effectiveAuthStatus: AuthSessionStatus = auth.status
  const effectiveUser = auth.user
  const identityScopeKey = `${effectiveAuthStatus}:${effectiveUser?.user_id ?? ""}:${effectiveUser?.tenant_id ?? ""}`
  const [ruleIdInput, setRuleIdInput] = React.useState(
    () => initialFilters?.appliedRuleId ?? ""
  )
  const [startLocalInput, setStartLocalInput] = React.useState(
    () => isoToDatetimeLocalInput(initialFilters?.start_time)
  )
  const [endLocalInput, setEndLocalInput] = React.useState(
    () => isoToDatetimeLocalInput(initialFilters?.end_time)
  )
  const [filterValidationError, setFilterValidationError] = React.useState<string | null>(null)
  const [filters, setFilters] = React.useState<DetectionListFilterState>(
    () => initialFilters ?? DEFAULT_DETECTION_LIST_FILTERS
  )
  const [result, setResult] = React.useState<DetectionListResponse | null>(null)
  const [isFetching, setIsFetching] = React.useState(true)
  const [error, setError] = React.useState<string | null>(null)
  const [errorTitle, setErrorTitle] = React.useState("Unable to Query Detections")
  const [errorCorrelationId, setErrorCorrelationId] = React.useState<string | null>(null)
  const [localRefreshTick, setLocalRefreshTick] = React.useState(0)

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
      setResult(null)
      setError(null)
      setErrorCorrelationId(null)
    }
  }, [effectiveAuthStatus, effectiveUser?.user_id, effectiveUser?.tenant_id])

  React.useEffect(() => {
    onFiltersChange?.(filters)
  }, [filters, onFiltersChange])

  React.useEffect(() => {
    onListStateChange?.({
      result,
      isLoading: isFetching && result === null,
      isRefreshing: isFetching && result !== null,
      error,
    })
  }, [result, isFetching, error, onListStateChange])

  const hasActiveFilters = Boolean(
    filters.appliedRuleId ||
      filters.severity ||
      filters.status ||
      filters.start_time ||
      filters.end_time ||
      filters.sort_by !== DEFAULT_DETECTION_LIST_FILTERS.sort_by ||
      filters.sort_order !== DEFAULT_DETECTION_LIST_FILTERS.sort_order ||
      filters.limit !== DEFAULT_DETECTION_LIST_FILTERS.limit ||
      filters.offset > 0
  )

  const buildApiParams = React.useCallback(
    (state: DetectionListFilterState): DetectionQueryParams => {
    const parsedSeverity = state.severity ? Number(state.severity) : undefined
    return {
      limit: state.limit,
      offset: state.offset,
      rule_id: state.appliedRuleId || undefined,
      severity:
        parsedSeverity && parsedSeverity >= 1 && parsedSeverity <= 5
          ? parsedSeverity
          : undefined,
      status: state.status || undefined,
      start_time: state.start_time || undefined,
      end_time: state.end_time || undefined,
      sort_by: state.sort_by,
      sort_order: state.sort_order,
    }
  }, [])

  React.useEffect(() => {
    if (effectiveAuthStatus === "unauthenticated" && suppressPostLogoutFetchRef.current) {
      return
    }
    let cancelled = false
    const requestId = ++requestCounterRef.current
    const params = buildApiParams(filters)

    queryDetections(params)
      .then((res) => {
        if (cancelled || !isMountedRef.current || requestCounterRef.current !== requestId) return
        setResult(res)
        setError(null)
        setErrorCorrelationId(null)
      })
      .catch((err) => {
        if (cancelled || !isMountedRef.current || requestCounterRef.current !== requestId) return
        setResult(null)
        const classified = classifyApiFailure(err, "Unable to load persisted detections.")
        let detailMessage =
          classified.category === "network"
            ? "Unable to reach the backend detections query endpoint."
            : classified.userMessage

        if (err instanceof ApiError && err.validationErrors.length > 0) {
          const summary = err.validationErrors
            .slice(0, 2)
            .map((item) => (item.field ? `${item.field}: ${item.message}` : item.message))
            .join("; ")
          if (summary) {
            detailMessage = `${detailMessage} (${summary})`
          }
        }

        const nextTitle =
          err instanceof ApiError && (err.status === 401 || err.status === 403)
            ? "Authorization Required"
            : err instanceof ApiError && err.status === 429
              ? "Rate Limit Exceeded"
              : err instanceof ApiError && (err.status === 400 || err.status === 422)
                ? "Invalid Detection Filter"
                : classified.category === "network" ||
                    classified.category === "timeout" ||
                    (err instanceof ApiError &&
                      (err.status === 502 || err.status === 503 || err.status === 504))
                  ? "Detection Service Unavailable"
                  : err instanceof ApiError && err.status >= 500
                    ? "Detection Query Failed"
                    : "Unable to Query Detections"

        setErrorTitle(nextTitle)
        setError(detailMessage)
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
  }, [filters, refreshTrigger, localRefreshTick, buildApiParams, identityScopeKey, effectiveAuthStatus])

  const validatePendingInputs = ():
    | { ok: true; ruleId: string; startIso: string; endIso: string }
    | { ok: false; error: string } => {
    const trimmedRuleId = ruleIdInput.trim()
    if (trimmedRuleId.length > MAX_RULE_ID_LENGTH) {
      return {
        ok: false,
        error: `Rule ID must not exceed ${MAX_RULE_ID_LENGTH} characters.`,
      }
    }
    if (trimmedRuleId && (hasUnsafeControlChars(trimmedRuleId) || !isValidRuleId(trimmedRuleId))) {
      return {
        ok: false,
        error:
          "Rule ID must start with an alphanumeric character and contain only letters, digits, underscores, hyphens, or dots.",
      }
    }

    const startIso = parseDatetimeLocalToUtcIso(startLocalInput)
    if (startLocalInput.trim() && !startIso) {
      return { ok: false, error: "Start time must be a valid date and time." }
    }
    const endIso = parseDatetimeLocalToUtcIso(endLocalInput)
    if (endLocalInput.trim() && !endIso) {
      return { ok: false, error: "End time must be a valid date and time." }
    }
    if (startIso && endIso && startIso > endIso) {
      return {
        ok: false,
        error: "Start time must be earlier than or equal to End time.",
      }
    }

    return {
      ok: true,
      ruleId: trimmedRuleId,
      startIso: startIso ?? "",
      endIso: endIso ?? "",
    }
  }

  const beginQueryStateReset = () => {
    setIsFetching(true)
    setError(null)
    setErrorTitle("Unable to Query Detections")
    setErrorCorrelationId(null)
  }

  const handleApplyFilters = (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault()
    setFilterValidationError(null)
    const validated = validatePendingInputs()
    if (!validated.ok) {
      setFilterValidationError(validated.error)
      return
    }

    beginQueryStateReset()
    setFilters((prev) => ({
      ...prev,
      appliedRuleId: validated.ruleId,
      start_time: validated.startIso,
      end_time: validated.endIso,
      offset: 0,
    }))
  }

  const handleFilterFieldChange = <K extends keyof DetectionListFilterState>(
    field: K,
    value: DetectionListFilterState[K]
  ) => {
    setFilterValidationError(null)
    const validated = validatePendingInputs()
    beginQueryStateReset()
    setFilters((prev) => ({
      ...prev,
      ...(validated.ok
        ? {
            appliedRuleId: validated.ruleId,
            start_time: validated.startIso,
            end_time: validated.endIso,
          }
        : {}),
      [field]: value,
      offset: 0,
    }))
  }

  const handleResetFilters = () => {
    setRuleIdInput("")
    setStartLocalInput("")
    setEndLocalInput("")
    setFilterValidationError(null)
    beginQueryStateReset()
    setFilters(DEFAULT_DETECTION_LIST_FILTERS)
  }

  const handleRefresh = () => {
    beginQueryStateReset()
    setLocalRefreshTick((t) => t + 1)
  }

  const pageSize = result?.limit ?? filters.limit
  const totalCount = result?.total ?? 0
  const currentPage = Math.floor(filters.offset / pageSize) + 1
  const totalPages = Math.max(1, Math.ceil(totalCount / pageSize))
  const showingStart = result && result.items.length > 0 ? result.offset + 1 : 0
  const showingEnd = result && result.items.length > 0 ? result.offset + result.items.length : 0

  const isOutOfRangePage = Boolean(
    !isFetching &&
      !error &&
      result &&
      result.items.length === 0 &&
      result.total > 0 &&
      filters.offset > 0
  )

  const canGoPrev = !isFetching && filters.offset > 0
  const canGoNext = Boolean(
    !isFetching &&
      result &&
      result.has_more &&
      filters.offset + pageSize <= MAX_QUERY_OFFSET
  )

  return (
    <Card aria-label="Persisted detections list">
      <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div className="space-y-1">
          <CardTitle className="text-lg">Persisted Detections</CardTitle>
          <CardDescription>
            Deterministic findings persisted in PostgreSQL, filtered and sorted directly by the backend detections API.
          </CardDescription>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={handleResetFilters}
            disabled={
              isFetching ||
              (!hasActiveFilters &&
                !filterValidationError &&
                !ruleIdInput &&
                !startLocalInput &&
                !endLocalInput)
            }
            aria-label="Reset detection filters"
          >
            <FilterX className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
            Reset Filters
          </Button>
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={handleRefresh}
            disabled={isFetching}
            aria-label="Refresh persisted detections"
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
        <form onSubmit={handleApplyFilters} className="space-y-3 rounded-md border bg-muted/20 p-3">
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <div className="space-y-1">
              <label htmlFor="detection-filter-rule-id" className="text-xs font-medium text-muted-foreground">
                Rule ID
              </label>
              <div className="flex items-center gap-1.5">
                <input
                  id="detection-filter-rule-id"
                  type="text"
                  list="detection-rule-id-suggestions"
                  aria-label="Filter by rule ID"
                  placeholder="e.g. suspicious_rdp_activity"
                  value={ruleIdInput}
                  onChange={(e) => {
                    setRuleIdInput(e.target.value)
                    setFilterValidationError(null)
                  }}
                  maxLength={MAX_RULE_ID_LENGTH}
                  className="h-9 w-full rounded-md border border-input bg-background px-2.5 text-xs font-mono"
                />
                {rules.length > 0 && (
                  <datalist id="detection-rule-id-suggestions">
                    {rules.map((r) => (
                      <option key={r.rule_id} value={r.rule_id}>
                        {r.rule_name}
                      </option>
                    ))}
                  </datalist>
                )}
              </div>
            </div>

            <div className="space-y-1">
              <label htmlFor="detection-filter-severity" className="text-xs font-medium text-muted-foreground">
                Severity
              </label>
              <select
                id="detection-filter-severity"
                aria-label="Filter by severity"
                value={filters.severity}
                onChange={(e) => handleFilterFieldChange("severity", e.target.value)}
                className="h-9 w-full rounded-md border border-input bg-background px-2.5 text-xs"
              >
                {SEVERITY_OPTIONS.map((opt) => (
                  <option key={opt.value || "all"} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </div>

            <div className="space-y-1">
              <label htmlFor="detection-filter-status" className="text-xs font-medium text-muted-foreground">
                Status
              </label>
              <select
                id="detection-filter-status"
                aria-label="Filter by status"
                value={filters.status}
                onChange={(e) => handleFilterFieldChange("status", e.target.value)}
                className="h-9 w-full rounded-md border border-input bg-background px-2.5 text-xs"
              >
                {STATUS_OPTIONS.map((opt) => (
                  <option key={opt.value || "all"} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </div>

            <div className="space-y-1">
              <label htmlFor="detection-filter-sort-by" className="text-xs font-medium text-muted-foreground">
                Sort By
              </label>
              <div className="flex gap-1.5">
                <select
                  id="detection-filter-sort-by"
                  aria-label="Sort detections by field"
                  value={filters.sort_by}
                  onChange={(e) =>
                    handleFilterFieldChange("sort_by", e.target.value as DetectionSortField)
                  }
                  className="h-9 w-full rounded-md border border-input bg-background px-2 text-xs"
                >
                  {SORT_FIELD_OPTIONS.map((opt) => (
                    <option key={opt.value} value={opt.value}>
                      {opt.label}
                    </option>
                  ))}
                </select>
                <select
                  aria-label="Sort order"
                  value={filters.sort_order}
                  onChange={(e) =>
                    handleFilterFieldChange("sort_order", e.target.value as "asc" | "desc")
                  }
                  className="h-9 rounded-md border border-input bg-background px-2 text-xs"
                >
                  <option value="desc">Desc</option>
                  <option value="asc">Asc</option>
                </select>
              </div>
            </div>
          </div>

          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4 lg:items-end">
            <div className="space-y-1">
              <label htmlFor="detection-filter-start" className="text-xs font-medium text-muted-foreground">
                Start Time
              </label>
              <input
                id="detection-filter-start"
                type="datetime-local"
                aria-label="Detection filter start time"
                value={startLocalInput}
                onChange={(e) => {
                  setStartLocalInput(e.target.value)
                  setFilterValidationError(null)
                }}
                className="h-9 w-full rounded-md border border-input bg-background px-2.5 text-xs"
              />
            </div>

            <div className="space-y-1">
              <label htmlFor="detection-filter-end" className="text-xs font-medium text-muted-foreground">
                End Time
              </label>
              <input
                id="detection-filter-end"
                type="datetime-local"
                aria-label="Detection filter end time"
                value={endLocalInput}
                onChange={(e) => {
                  setEndLocalInput(e.target.value)
                  setFilterValidationError(null)
                }}
                className="h-9 w-full rounded-md border border-input bg-background px-2.5 text-xs"
              />
            </div>

            <div className="space-y-1">
              <label htmlFor="detection-filter-limit" className="text-xs font-medium text-muted-foreground">
                Page Size
              </label>
              <select
                id="detection-filter-limit"
                aria-label="Detections per page"
                value={String(filters.limit)}
                onChange={(e) => {
                  const nextLimit = Math.min(Number(e.target.value) || DEFAULT_RECENT_EVENTS_LIMIT, MAX_QUERY_LIMIT)
                  handleFilterFieldChange("limit", nextLimit)
                }}
                className="h-9 w-full rounded-md border border-input bg-background px-2.5 text-xs"
              >
                <option value="10">10 per page</option>
                <option value="20">20 per page</option>
                <option value="50">50 per page</option>
                <option value="100">100 per page</option>
              </select>
            </div>

            <div className="flex justify-end">
              <Button type="submit" size="sm" disabled={isFetching} className="w-full sm:w-auto">
                <Search className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
                Apply Filters
              </Button>
            </div>
          </div>

          {filterValidationError && (
            <p role="alert" className="text-xs font-medium text-destructive">
              {filterValidationError}
            </p>
          )}
        </form>

        {isFetching && result === null && (
          <LoadingState text="Loading persisted detections..." className="h-[260px]" />
        )}

        {error && (
          <ErrorState
            title={errorTitle}
            description={error}
            correlationId={errorCorrelationId}
            onRetry={handleRefresh}
            isRetrying={isFetching}
            className="h-[260px]"
          />
        )}

        {!isFetching && !error && isOutOfRangePage && result && (
          <EmptyState
            title="No detections on this page"
            description={`Page ${currentPage} exceeds the ${result.total} matching persisted detections. Return to Page 1 to inspect available results.`}
            actionLabel="Return to Page 1"
            onAction={() => {
              beginQueryStateReset()
              setFilters((prev) => ({ ...prev, offset: 0 }))
            }}
            className="h-[260px]"
          />
        )}

        {!isFetching && !error && !isOutOfRangePage && result && result.items.length === 0 && (
          <EmptyState
            title={hasActiveFilters ? "No matching detections" : "No detections found"}
            description={
              hasActiveFilters
                ? "No persisted detections matched the active filters."
                : "No deterministic detection findings have been persisted yet. Ingest and normalize events, then trigger evaluation above."
            }
            actionLabel={hasActiveFilters ? "Reset Filters" : undefined}
            onAction={hasActiveFilters ? handleResetFilters : undefined}
            className="h-[260px]"
          />
        )}

        {!error && result && result.items.length > 0 && (
          <div className="space-y-3" aria-busy={isFetching}>
            {isFetching && (
              <div
                role="status"
                aria-live="polite"
                className="flex items-center gap-2 rounded-md border bg-muted/40 px-3 py-1.5 text-xs text-muted-foreground"
              >
                <RefreshCw className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                <span>Updating detection results...</span>
              </div>
            )}

            <div className="overflow-x-auto rounded-md border">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Detection ID</TableHead>
                    <TableHead>Rule</TableHead>
                    <TableHead>Severity</TableHead>
                    <TableHead>Status</TableHead>
                    <TableHead>Detected At</TableHead>
                    <TableHead>Matches</TableHead>
                    <TableHead>Host / Network Observables</TableHead>
                    <TableHead className="text-right">Details</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {result.items.map((det) => {
                    const severityLevel = mapDetectionSeverityLevel(det.severity)
                    const isSelected = selectedDetectionId === det.detection_id
                    const destEndpoint = formatDestinationEndpoint(
                      det.destination_ip,
                      det.destination_port
                    )

                    return (
                      <TableRow
                        key={det.detection_id}
                        data-state={isSelected ? "selected" : undefined}
                        className={
                          onSelectDetection
                            ? "cursor-pointer hover:bg-muted/50"
                            : undefined
                        }
                        onClick={onSelectDetection ? () => onSelectDetection(det) : undefined}
                      >
                        <TableCell>
                          <span
                            title={det.detection_id}
                            className="font-mono text-xs text-foreground"
                          >
                            {truncateDetectionId(det.detection_id)}
                          </span>
                        </TableCell>
                        <TableCell className="min-w-[180px]">
                          <div className="space-y-0.5">
                            <p className="text-xs font-medium text-foreground">{det.rule_name}</p>
                            <p className="font-mono text-[11px] text-muted-foreground">
                              {det.rule_id}
                            </p>
                          </div>
                        </TableCell>
                        <TableCell>
                          {severityLevel ? (
                            <SeverityBadge level={severityLevel} />
                          ) : (
                            <Badge variant="outline">Severity {det.severity}</Badge>
                          )}
                        </TableCell>
                        <TableCell>
                          <DetectionStatusBadge status={det.status} />
                        </TableCell>
                        <TableCell className="whitespace-nowrap font-mono text-xs text-muted-foreground">
                          <span title={det.detection_timestamp}>
                            {formatDetectionUtcTimestamp(det.detection_timestamp)}
                          </span>
                        </TableCell>
                        <TableCell className="font-mono text-xs font-medium">
                          {det.matched_event_count}
                        </TableCell>
                        <TableCell className="min-w-[200px] text-xs">
                          {det.host || det.source_ip || destEndpoint || det.domain ? (
                            <div className="flex flex-wrap gap-x-2 gap-y-1">
                              {det.host && (
                                <span className="font-mono text-[11px]">
                                  <span className="text-muted-foreground">Host:</span> {det.host}
                                </span>
                              )}
                              {det.source_ip && (
                                <span className="font-mono text-[11px]">
                                  <span className="text-muted-foreground">Src:</span>{" "}
                                  {det.source_ip}
                                </span>
                              )}
                              {destEndpoint && (
                                <span className="font-mono text-[11px]">
                                  <span className="text-muted-foreground">Dst:</span>{" "}
                                  {destEndpoint}
                                </span>
                              )}
                              {det.domain && (
                                <span className="font-mono text-[11px]">
                                  <span className="text-muted-foreground">Domain:</span>{" "}
                                  {det.domain}
                                </span>
                              )}
                            </div>
                          ) : (
                            <span className="text-muted-foreground">—</span>
                          )}
                        </TableCell>
                        <TableCell className="text-right">
                          <Button
                            type="button"
                            size="sm"
                            variant={isSelected ? "secondary" : "outline"}
                            onClick={(e) => {
                              e.stopPropagation()
                              onSelectDetection?.(det)
                            }}
                            aria-label={`Inspect detection ${det.detection_id}`}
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

            <div className="flex flex-col gap-2 pt-1 text-xs text-muted-foreground sm:flex-row sm:items-center sm:justify-between">
              <div>
                Showing <span className="font-medium text-foreground">{showingStart}</span>–
                <span className="font-medium text-foreground">{showingEnd}</span> of{" "}
                <span className="font-medium text-foreground">{result.total}</span> detections (Page{" "}
                {currentPage} of {totalPages})
              </div>
              <div className="flex items-center gap-2">
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  disabled={!canGoPrev}
                  onClick={() => {
                    beginQueryStateReset()
                    setFilters((prev) => ({
                      ...prev,
                      offset: Math.max(0, prev.offset - pageSize),
                    }))
                  }}
                  aria-label="Previous detections page"
                >
                  <ChevronLeft className="mr-1 h-3.5 w-3.5" aria-hidden="true" />
                  Previous
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  disabled={!canGoNext}
                  onClick={() => {
                    beginQueryStateReset()
                    setFilters((prev) => ({
                      ...prev,
                      offset: Math.min(MAX_QUERY_OFFSET, prev.offset + pageSize),
                    }))
                  }}
                  aria-label="Next detections page"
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
