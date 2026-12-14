"use client"

import * as React from "react"
import Link from "next/link"
import { ChevronLeft, ChevronRight, Eye, FilterX, RefreshCw, Search } from "lucide-react"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import { SeverityBadge } from "@/components/ui/severity-badge"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { LoadingState } from "@/components/ui/loading-state"
import { ErrorState } from "@/components/ui/error-state"
import { EmptyState } from "@/components/ui/empty-state"
import { PageContainer } from "@/components/layout/page-container"
import { useAuth } from "@/features/auth"
import { classifyApiFailure } from "@/hooks/error-classification"
import {
  ApiError,
  DEFAULT_RECENT_EVENTS_LIMIT,
  MAX_HOST_LENGTH,
  MAX_QUERY_LIMIT,
  MAX_QUERY_OFFSET,
  MAX_RULE_FAMILY_LENGTH,
  MAX_SEARCH_LENGTH,
  canUserPerformAlertOrIncidentMutation,
  fetchIncidentByIdProvisional,
  hasUnsafeControlChars,
  queryIncidentsProvisional,
  updateIncidentStatusProvisional,
} from "@/lib/api"
import {
  IncidentStatusBadge,
  formatIncidentUtcTimestamp,
  mapIncidentSeverityToLevel,
} from "./incident-status-badge"
import { IncidentDetailPanel } from "./incident-detail-panel"
import type {
  AuthSessionStatus,
  AuthUser,
  IncidentDetailResponse,
  IncidentListResponse,
  IncidentQueryParams,
  IncidentResponse,
  IncidentSortField,
  IncidentStatus,
  IncidentStatusUpdateRequest,
} from "@/types"

export const INCIDENTS_CONFIG = {
  title: "Incidents",
  description: "Confirmed security incidents escalated from alerts or manual creation.",
  emptyMessage: "No active incidents.",
} as const

export interface IncidentsFilterState {
  appliedSearch: string
  appliedHost: string
  appliedRuleFamily: string
  status: "" | IncidentStatus
  severity: string
  min_severity: string
  start_time: string
  end_time: string
  sort_by: IncidentSortField
  sort_order: "asc" | "desc"
  limit: number
  offset: number
}

export const DEFAULT_INCIDENT_FILTERS: IncidentsFilterState = {
  appliedSearch: "",
  appliedHost: "",
  appliedRuleFamily: "",
  status: "",
  severity: "",
  min_severity: "",
  start_time: "",
  end_time: "",
  sort_by: "created_at",
  sort_order: "desc",
  limit: DEFAULT_RECENT_EVENTS_LIMIT,
  offset: 0,
}

const INCIDENT_STATUS_OPTIONS: ReadonlyArray<{ value: "" | IncidentStatus; label: string }> = [
  { value: "", label: "All statuses" },
  { value: "new", label: "New" },
  { value: "investigating", label: "Investigating" },
  { value: "contained", label: "Contained" },
  { value: "closed", label: "Closed" },
  { value: "false_positive", label: "False Positive" },
]

const INCIDENT_SEVERITY_OPTIONS: ReadonlyArray<{ value: string; label: string }> = [
  { value: "", label: "All severities" },
  { value: "5", label: "5 — Critical" },
  { value: "4", label: "4 — High" },
  { value: "3", label: "3 — Medium" },
  { value: "2", label: "2 — Low" },
  { value: "1", label: "1 — Info" },
]

const INCIDENT_SORT_OPTIONS: ReadonlyArray<{ value: IncidentSortField; label: string }> = [
  { value: "created_at", label: "Created timestamp" },
  { value: "last_seen", label: "Last seen" },
  { value: "first_seen", label: "First seen" },
  { value: "severity", label: "Severity" },
  { value: "alert_count", label: "Alert count" },
  { value: "status", label: "Status" },
]

function parseDatetimeLocalToUtcIso(raw: string): string | null {
  const trimmed = raw.trim()
  if (!trimmed) return null
  const parsed = new Date(trimmed)
  return Number.isNaN(parsed.getTime()) ? null : parsed.toISOString()
}

function deduplicateIncidentsById(items: IncidentResponse[]): IncidentResponse[] {
  if (items.length <= 1) return items
  const seen = new Set<string>()
  const deduped: IncidentResponse[] = []
  for (const item of items) {
    if (seen.has(item.incident_id)) continue
    seen.add(item.incident_id)
    deduped.push(item)
  }
  return deduped
}

export interface IncidentsDashboardProps {
  initialIncidentId?: string | null
  initialStatus?: IncidentStatus | null
  onIncidentSelectedInUrl?: (incidentId: string | null) => void
  currentUser?: AuthUser | null
  authStatusOverride?: AuthSessionStatus
  enableStatusMutation?: boolean
  onQueryIncidents?: (
    params: IncidentQueryParams,
    signal?: AbortSignal
  ) => Promise<IncidentListResponse>
  onFetchIncidentDetail?: (
    incidentId: string,
    signal?: AbortSignal
  ) => Promise<IncidentDetailResponse>
  onUpdateIncidentStatus?: (
    incidentId: string,
    payload: IncidentStatusUpdateRequest
  ) => Promise<IncidentResponse>
}

export function IncidentsDashboard({
  initialIncidentId = null,
  initialStatus = null,
  onIncidentSelectedInUrl,
  currentUser,
  authStatusOverride,
  enableStatusMutation = false,
  onQueryIncidents,
  onFetchIncidentDetail,
  onUpdateIncidentStatus,
}: IncidentsDashboardProps) {
  const auth = useAuth()
  const effectiveUser = currentUser !== undefined ? currentUser : auth.user
  const effectiveAuthStatus: AuthSessionStatus =
    authStatusOverride ??
    (currentUser !== undefined
      ? currentUser
        ? "authenticated"
        : "unauthenticated"
      : auth.status)
  const canMutate = canUserPerformAlertOrIncidentMutation(effectiveUser)

  const [hostInput, setHostInput] = React.useState("")
  const [ruleFamilyInput, setRuleFamilyInput] = React.useState("")
  const [searchInput, setSearchInput] = React.useState("")
  const [startLocalInput, setStartLocalInput] = React.useState("")
  const [endLocalInput, setEndLocalInput] = React.useState("")
  const [validationError, setValidationError] = React.useState<string | null>(null)

  const [filters, setFilters] = React.useState<IncidentsFilterState>(() => ({
    ...DEFAULT_INCIDENT_FILTERS,
    status: initialStatus ?? "",
  }))
  const [result, setResult] = React.useState<IncidentListResponse | null>(null)
  const [isLoading, setIsLoading] = React.useState(true)
  const [error, setError] = React.useState<string | null>(null)
  const [errorHttpStatus, setErrorHttpStatus] = React.useState<number | null>(null)
  const [errorTitle, setErrorTitle] = React.useState("Unable to Load Incidents")
  const [errorCorrelationId, setErrorCorrelationId] = React.useState<string | null>(null)
  const [refreshTick, setRefreshTick] = React.useState(0)

  const sanitizedInitialIncidentId =
    initialIncidentId && !hasUnsafeControlChars(initialIncidentId)
      ? initialIncidentId.trim()
      : null
  const [selectionOverride, setSelectionOverride] = React.useState<{
    forInitial: string | null
    selectedId: string | null
  } | null>(null)
  const selectedIncidentId =
    selectionOverride && selectionOverride.forInitial === sanitizedInitialIncidentId
      ? selectionOverride.selectedId
      : sanitizedInitialIncidentId
  const setSelectedIncidentId = React.useCallback(
    (nextId: string | null) => {
      setSelectionOverride({
        forInitial: sanitizedInitialIncidentId,
        selectedId: nextId,
      })
    },
    [sanitizedInitialIncidentId]
  )
  const [selectedIncident, setSelectedIncident] = React.useState<IncidentDetailResponse | null>(
    null
  )
  const [loadedDetailId, setLoadedDetailId] = React.useState<string | null>(null)
  const [isDetailLoading, setIsDetailLoading] = React.useState(false)
  const [detailError, setDetailError] = React.useState<string | null>(null)
  const [detailErrorHttpStatus, setDetailErrorHttpStatus] = React.useState<number | null>(null)
  const [detailErrorTitle, setDetailErrorTitle] = React.useState("Unable to Load Incident Detail")
  const [detailErrorCorrelationId, setDetailErrorCorrelationId] = React.useState<string | null>(
    null
  )

  const isMountedRef = React.useRef(true)
  const listReqSeqRef = React.useRef(0)
  const detailReqSeqRef = React.useRef(0)

  React.useEffect(() => {
    isMountedRef.current = true
    return () => {
      isMountedRef.current = false
    }
  }, [])

  const prevInitialStatusRef = React.useRef<"" | IncidentStatus>(initialStatus ?? "")
  React.useEffect(() => {
    const nextStatus = initialStatus ?? ""
    if (prevInitialStatusRef.current === nextStatus) return
    prevInitialStatusRef.current = nextStatus
    setFilters((current) => ({
      ...current,
      status: nextStatus,
      offset: 0,
    }))
    setIsLoading(true)
    setError(null)
  }, [initialStatus])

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

    if (loggedOut || (switchedIdentity && (prev.userId !== null || nextUserId !== null))) {
      setResult(null)
      setSelectedIncident(null)
      setLoadedDetailId(null)
      setSelectionOverride(null)
      setError(null)
      setErrorHttpStatus(null)
      setDetailError(null)
      setDetailErrorHttpStatus(null)
    }
  }, [effectiveAuthStatus, effectiveUser?.user_id, effectiveUser?.tenant_id])

  const buildApiParams = React.useCallback((state: IncidentsFilterState): IncidentQueryParams => {
    const parsedSeverity = state.severity ? Number(state.severity) : undefined
    const parsedMinSeverity = state.min_severity ? Number(state.min_severity) : undefined
    return {
      limit: state.limit,
      offset: state.offset,
      ...(state.status ? { status: state.status } : {}),
      ...(parsedSeverity && parsedSeverity >= 1 && parsedSeverity <= 5
        ? { severity: parsedSeverity }
        : {}),
      ...(parsedMinSeverity && parsedMinSeverity >= 1 && parsedMinSeverity <= 5
        ? { min_severity: parsedMinSeverity }
        : {}),
      ...(state.appliedHost ? { host: state.appliedHost } : {}),
      ...(state.appliedRuleFamily ? { rule_family: state.appliedRuleFamily } : {}),
      ...(state.appliedSearch ? { search: state.appliedSearch } : {}),
      ...(state.start_time ? { start_time: state.start_time } : {}),
      ...(state.end_time ? { end_time: state.end_time } : {}),
      sort_by: state.sort_by,
      sort_order: state.sort_order,
    }
  }, [])

  React.useEffect(() => {
    const controller = new AbortController()
    const seq = ++listReqSeqRef.current
    const params = buildApiParams(filters)

    const fetcher = onQueryIncidents
      ? onQueryIncidents(params, controller.signal)
      : queryIncidentsProvisional(params, { signal: controller.signal })

    fetcher
      .then((res) => {
        if (controller.signal.aborted || !isMountedRef.current || listReqSeqRef.current !== seq) {
          return
        }
        const uniqueItems = deduplicateIncidentsById(res.items)
        setResult({
          ...res,
          items: uniqueItems,
          count: uniqueItems.length,
        })
        setError(null)
        setErrorHttpStatus(null)
        setErrorTitle("Unable to Load Incidents")
        setErrorCorrelationId(null)
      })
      .catch((err) => {
        if (controller.signal.aborted || !isMountedRef.current || listReqSeqRef.current !== seq) {
          return
        }
        setResult(null)
        setErrorHttpStatus(err instanceof ApiError ? err.status : null)
        if (err instanceof ApiError && err.status === 404) {
          setErrorTitle("Incidents Endpoint Not Mounted")
          setError(
            "The backend incidents endpoint (/api/v1/incidents) is not available yet (HTTP 404). No synthetic incidents are displayed."
          )
          setErrorCorrelationId(err.correlationId ?? null)
          return
        }
        if (err instanceof ApiError && err.status === 401) {
          setErrorTitle("Authentication Required")
          setError(err.userMessage)
          setErrorCorrelationId(err.correlationId ?? null)
          return
        }
        if (err instanceof ApiError && err.status === 403) {
          setErrorTitle("Access Denied")
          setError(err.userMessage)
          setErrorCorrelationId(err.correlationId ?? null)
          return
        }
        if (err instanceof ApiError && err.status === 429) {
          setErrorTitle("Rate Limit Exceeded")
          setError(err.userMessage)
          setErrorCorrelationId(err.correlationId ?? null)
          return
        }
        const classified = classifyApiFailure(err, "Unable to load security incidents.")
        setErrorTitle(
          classified.category === "network" || classified.category === "timeout"
            ? "Incidents Service Unavailable"
            : "Unable to Load Incidents"
        )
        setError(
          classified.category === "network"
            ? "Unable to reach the backend incidents endpoint."
            : classified.userMessage
        )
        setErrorCorrelationId(classified.correlationId ?? null)
      })
      .finally(() => {
        if (
          !controller.signal.aborted &&
          isMountedRef.current &&
          listReqSeqRef.current === seq
        ) {
          setIsLoading(false)
        }
      })

    return () => controller.abort()
  }, [filters, refreshTick, buildApiParams, onQueryIncidents])

  const loadIncidentDetail = React.useCallback(
    async (
      incidentId: string,
      seedFromList?: IncidentResponse | null,
      signal?: AbortSignal
    ) => {
      const seq = ++detailReqSeqRef.current
      if (seedFromList) {
        setSelectedIncident({
          ...seedFromList,
          linked_alert_ids: seedFromList.alert_ids ?? [],
          alerts: [],
        })
      } else {
        setSelectedIncident(null)
      }
      setIsDetailLoading(true)
      setDetailError(null)
      setDetailErrorHttpStatus(null)
      setDetailErrorTitle("Unable to Load Incident Detail")
      setDetailErrorCorrelationId(null)

      try {
        const detail = onFetchIncidentDetail
          ? await onFetchIncidentDetail(incidentId, signal)
          : await fetchIncidentByIdProvisional(incidentId, { signal })
        if (signal?.aborted || !isMountedRef.current || detailReqSeqRef.current !== seq) return
        setSelectedIncident(detail)
        setDetailError(null)
        setDetailErrorHttpStatus(null)
      } catch (err) {
        if (signal?.aborted || !isMountedRef.current || detailReqSeqRef.current !== seq) return
        const httpStatus = err instanceof ApiError ? err.status : null
        setDetailErrorHttpStatus(httpStatus)
        if (httpStatus === 401) {
          setSelectedIncident(null)
          setResult(null)
        }
        if (err instanceof ApiError && err.status === 404) {
          setDetailErrorTitle("Incident Not Found")
          setDetailError(
            `Incident '${incidentId}' was not found or GET /api/v1/incidents/{incident_id} is not mounted yet (HTTP 404).`
          )
          setDetailErrorCorrelationId(err.correlationId ?? null)
          return
        }
        const classified = classifyApiFailure(err, "Unable to load incident detail.")
        setDetailErrorTitle(
          classified.category === "network"
            ? "Incidents Service Unavailable"
            : "Unable to Load Incident Detail"
        )
        setDetailError(classified.userMessage)
        setDetailErrorCorrelationId(classified.correlationId ?? null)
      } finally {
        if (!signal?.aborted && isMountedRef.current && detailReqSeqRef.current === seq) {
          setIsDetailLoading(false)
        }
      }
    },
    [onFetchIncidentDetail]
  )

  React.useEffect(() => {
    if (!selectedIncidentId) {
      return
    }
    const controller = new AbortController()
    const seq = ++detailReqSeqRef.current
    const seed = result?.items.find((inc) => inc.incident_id === selectedIncidentId) ?? null
    const fetcher = onFetchIncidentDetail
      ? onFetchIncidentDetail(selectedIncidentId, controller.signal)
      : fetchIncidentByIdProvisional(selectedIncidentId, { signal: controller.signal })

    fetcher
      .then((detail) => {
        if (controller.signal.aborted || !isMountedRef.current || detailReqSeqRef.current !== seq) {
          return
        }
        setSelectedIncident(detail)
        setLoadedDetailId(selectedIncidentId)
        setDetailError(null)
        setDetailErrorHttpStatus(null)
        setIsDetailLoading(false)
      })
      .catch((err) => {
        if (controller.signal.aborted || !isMountedRef.current || detailReqSeqRef.current !== seq) {
          return
        }
        const httpStatus = err instanceof ApiError ? err.status : null
        setDetailErrorHttpStatus(httpStatus)
        if (httpStatus === 401) {
          setSelectedIncident(null)
          setResult(null)
        } else if (seed) {
          setSelectedIncident((prev) =>
            prev && prev.incident_id === seed.incident_id
              ? prev
              : {
                  ...seed,
                  linked_alert_ids: seed.alert_ids ?? [],
                  alerts: [],
                }
          )
        }
        setLoadedDetailId(selectedIncidentId)
        setIsDetailLoading(false)
        if (err instanceof ApiError && err.status === 404) {
          setDetailErrorTitle("Incident Not Found")
          setDetailError(
            `Incident '${selectedIncidentId}' was not found or GET /api/v1/incidents/{incident_id} is not mounted yet (HTTP 404).`
          )
          setDetailErrorCorrelationId(err.correlationId ?? null)
          return
        }
        const classified = classifyApiFailure(err, "Unable to load incident detail.")
        setDetailErrorTitle(
          classified.category === "network"
            ? "Incidents Service Unavailable"
            : "Unable to Load Incident Detail"
        )
        setDetailError(classified.userMessage)
        setDetailErrorCorrelationId(classified.correlationId ?? null)
      })

    return () => controller.abort()
  }, [selectedIncidentId]) // eslint-disable-line react-hooks/exhaustive-deps

  const handleSelectIncident = (incident: IncidentResponse) => {
    setSelectedIncidentId(incident.incident_id)
    setLoadedDetailId(null)
    setSelectedIncident({
      ...incident,
      linked_alert_ids: incident.alert_ids ?? [],
      alerts: [],
    })
    setDetailError(null)
    setIsDetailLoading(true)
    onIncidentSelectedInUrl?.(incident.incident_id)
  }

  const handleBackToList = () => {
    setSelectedIncidentId(null)
    setLoadedDetailId(null)
    setSelectedIncident(null)
    setDetailError(null)
    setIsDetailLoading(false)
    onIncidentSelectedInUrl?.(null)
  }

  const handleIncidentUpdated = (updated: IncidentResponse) => {
    setSelectedIncident((prev) =>
      prev && prev.incident_id === updated.incident_id
        ? { ...prev, ...updated }
        : {
            ...updated,
            linked_alert_ids: updated.alert_ids ?? [],
            alerts: [],
          }
    )
    setResult((prev) =>
      prev
        ? {
            ...prev,
            items: prev.items.map((item) =>
              item.incident_id === updated.incident_id ? { ...item, ...updated } : item
            ),
          }
        : prev
    )
  }

  const hasActiveFilters = Boolean(
    filters.appliedSearch ||
      filters.appliedHost ||
      filters.appliedRuleFamily ||
      filters.status ||
      filters.severity ||
      filters.min_severity ||
      filters.start_time ||
      filters.end_time ||
      filters.sort_by !== DEFAULT_INCIDENT_FILTERS.sort_by ||
      filters.sort_order !== DEFAULT_INCIDENT_FILTERS.sort_order ||
      filters.offset > 0
  )

  const handleFilterSubmit = (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault()
    setValidationError(null)

    const trimmedSearch = searchInput.trim()
    if (trimmedSearch.length > MAX_SEARCH_LENGTH) {
      setValidationError(`Search query must not exceed ${MAX_SEARCH_LENGTH} characters.`)
      return
    }
    if (trimmedSearch && hasUnsafeControlChars(trimmedSearch)) {
      setValidationError("Search query must not contain control characters.")
      return
    }

    const trimmedHost = hostInput.trim()
    if (trimmedHost.length > MAX_HOST_LENGTH) {
      setValidationError(`Host filter must not exceed ${MAX_HOST_LENGTH} characters.`)
      return
    }
    if (trimmedHost && hasUnsafeControlChars(trimmedHost)) {
      setValidationError("Host filter must not contain control characters.")
      return
    }

    const trimmedFamily = ruleFamilyInput.trim().toLowerCase()
    if (trimmedFamily.length > MAX_RULE_FAMILY_LENGTH) {
      setValidationError(
        `Rule family filter must not exceed ${MAX_RULE_FAMILY_LENGTH} characters.`
      )
      return
    }
    if (trimmedFamily && (hasUnsafeControlChars(trimmedFamily) || /\s/.test(trimmedFamily))) {
      setValidationError("Rule family must not contain whitespace or control characters.")
      return
    }

    const startIso = parseDatetimeLocalToUtcIso(startLocalInput)
    if (startLocalInput.trim() && !startIso) {
      setValidationError("Start time must be a valid date/time.")
      return
    }
    const endIso = parseDatetimeLocalToUtcIso(endLocalInput)
    if (endLocalInput.trim() && !endIso) {
      setValidationError("End time must be a valid date/time.")
      return
    }
    if (startIso && endIso && startIso > endIso) {
      setValidationError("Start time must be earlier than or equal to End time.")
      return
    }

    if (
      filters.appliedSearch === trimmedSearch &&
      filters.appliedHost === trimmedHost &&
      filters.appliedRuleFamily === trimmedFamily &&
      filters.start_time === (startIso ?? "") &&
      filters.end_time === (endIso ?? "") &&
      filters.offset === 0
    ) {
      return
    }

    setIsLoading(true)
    setError(null)
    setFilters((prev) => ({
      ...prev,
      appliedSearch: trimmedSearch,
      appliedHost: trimmedHost,
      appliedRuleFamily: trimmedFamily,
      start_time: startIso ?? "",
      end_time: endIso ?? "",
      offset: 0,
    }))
  }

  const handleSelectChange = <K extends keyof IncidentsFilterState>(
    key: K,
    value: IncidentsFilterState[K]
  ) => {
    setValidationError(null)
    const nextSeverity = key === "severity" ? String(value) : filters.severity
    const nextMinSeverity = key === "min_severity" ? String(value) : filters.min_severity
    if (nextSeverity && nextMinSeverity && Number(nextMinSeverity) > Number(nextSeverity)) {
      setValidationError("Minimum severity cannot exceed exact severity.")
      return
    }
    setIsLoading(true)
    setError(null)
    setFilters((prev) => ({
      ...prev,
      [key]: value,
      offset: key === "offset" ? (value as number) : 0,
    }))
  }

  const handleClearFilters = () => {
    setSearchInput("")
    setHostInput("")
    setRuleFamilyInput("")
    setStartLocalInput("")
    setEndLocalInput("")
    setValidationError(null)
    setIsLoading(true)
    setError(null)
    setFilters(DEFAULT_INCIDENT_FILTERS)
  }

  const handleRefresh = () => {
    setIsLoading(true)
    setError(null)
    setRefreshTick((t) => t + 1)
  }

  const items = result?.items ?? []
  const count = result?.count ?? items.length
  const total = result?.total
  const currentPage = Math.floor(filters.offset / filters.limit) + 1
  const totalPages =
    typeof total === "number" && total >= 0 ? Math.max(1, Math.ceil(total / filters.limit)) : null
  const canPrev = filters.offset > 0 && !isLoading
  const canNext =
    !isLoading &&
    Boolean(result?.has_more) &&
    filters.offset + filters.limit <= MAX_QUERY_OFFSET

  const selectClass =
    "h-9 w-full min-w-0 rounded-md border border-input bg-background px-2.5 text-xs text-foreground shadow-sm focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"

  return (
    <PageContainer title={INCIDENTS_CONFIG.title} description={INCIDENTS_CONFIG.description}>
      {selectedIncidentId ? (
        <IncidentDetailPanel
          incident={
            detailErrorHttpStatus === 401
              ? null
              : selectedIncident && selectedIncident.incident_id === selectedIncidentId
                ? selectedIncident
                : (result?.items.find((inc) => inc.incident_id === selectedIncidentId)
                    ? {
                        ...result.items.find((inc) => inc.incident_id === selectedIncidentId)!,
                        linked_alert_ids:
                          result.items.find((inc) => inc.incident_id === selectedIncidentId)!
                            .alert_ids ?? [],
                        alerts: [],
                      }
                    : null)
          }
          isLoading={
            isDetailLoading ||
            (loadedDetailId !== selectedIncidentId &&
              !(detailError && loadedDetailId === selectedIncidentId))
          }
          error={detailError}
          errorTitle={detailErrorTitle}
          errorCorrelationId={detailErrorCorrelationId}
          errorHttpStatus={detailErrorHttpStatus}
          canMutate={canMutate}
          authStatus={effectiveAuthStatus}
          enableStatusMutation={enableStatusMutation}
          onBack={handleBackToList}
          onRetry={() => {
            void loadIncidentDetail(selectedIncidentId, selectedIncident)
          }}
          onIncidentUpdated={handleIncidentUpdated}
          onSubmitStatusUpdate={onUpdateIncidentStatus ?? updateIncidentStatusProvisional}
        />
      ) : (
        <Card>
          <CardHeader className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
            <div className="space-y-1">
              <CardTitle className="text-lg">Incident Case Queue</CardTitle>
              <CardDescription>
                Correlated security incidents grouped within 900s windows by host and rule family from{" "}
                <code className="font-mono text-xs">/api/v1/incidents</code>.
              </CardDescription>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={handleClearFilters}
                disabled={
                  !hasActiveFilters &&
                  !searchInput &&
                  !hostInput &&
                  !ruleFamilyInput &&
                  !startLocalInput &&
                  !endLocalInput
                }
              >
                <FilterX className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
                Clear Filters
              </Button>
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={handleRefresh}
                disabled={isLoading}
                aria-label="Refresh incidents"
              >
                <RefreshCw
                  className={`mr-1.5 h-3.5 w-3.5 ${isLoading ? "animate-spin" : ""}`}
                  aria-hidden="true"
                />
                Refresh
              </Button>
            </div>
          </CardHeader>

          <CardContent className="space-y-4">
            {/* Filters */}
            <div className="space-y-3 rounded-md border bg-muted/20 p-3">
              <form onSubmit={handleFilterSubmit} className="space-y-2">
                <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
                  <div className="relative min-w-0 lg:col-span-2">
                    <Search
                      className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground"
                      aria-hidden="true"
                    />
                    <input
                      type="search"
                      aria-label="Search incidents"
                      placeholder="Search title, primary host, rule family, or incident ID..."
                      value={searchInput}
                      onChange={(e) => setSearchInput(e.target.value)}
                      className="h-9 w-full rounded-md border border-input bg-background pl-9 pr-3 text-sm shadow-sm focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
                    />
                  </div>
                  <input
                    type="text"
                    aria-label="Filter incidents by host"
                    placeholder="Primary host"
                    value={hostInput}
                    onChange={(e) => setHostInput(e.target.value)}
                    className={selectClass}
                  />
                  <div className="flex gap-2">
                    <input
                      type="text"
                      aria-label="Filter incidents by rule family"
                      placeholder="Rule family"
                      value={ruleFamilyInput}
                      onChange={(e) => setRuleFamilyInput(e.target.value)}
                      className={selectClass}
                    />
                    <Button type="submit" size="sm" disabled={isLoading}>
                      Apply
                    </Button>
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                  <label htmlFor="incidents-start-time">From (UTC/local):</label>
                  <input
                    id="incidents-start-time"
                    type="datetime-local"
                    aria-label="Incident start time"
                    value={startLocalInput}
                    onChange={(e) => setStartLocalInput(e.target.value)}
                    className={`${selectClass} sm:w-auto`}
                  />
                  <label htmlFor="incidents-end-time">To:</label>
                  <input
                    id="incidents-end-time"
                    type="datetime-local"
                    aria-label="Incident end time"
                    value={endLocalInput}
                    onChange={(e) => setEndLocalInput(e.target.value)}
                    className={`${selectClass} sm:w-auto`}
                  />
                </div>

                {validationError && (
                  <p role="alert" className="text-xs text-destructive">
                    {validationError}
                  </p>
                )}
              </form>

              <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-5">
                <select
                  aria-label="Filter incidents by status"
                  value={filters.status}
                  onChange={(e) =>
                    handleSelectChange("status", e.target.value as IncidentsFilterState["status"])
                  }
                  className={selectClass}
                >
                  {INCIDENT_STATUS_OPTIONS.map((opt) => (
                    <option key={opt.value || "all"} value={opt.value}>
                      {opt.label}
                    </option>
                  ))}
                </select>

                <select
                  aria-label="Filter incidents by exact severity"
                  value={filters.severity}
                  onChange={(e) => handleSelectChange("severity", e.target.value)}
                  className={selectClass}
                >
                  {INCIDENT_SEVERITY_OPTIONS.map((opt) => (
                    <option key={`exact-${opt.value || "all"}`} value={opt.value}>
                      {opt.value ? `Severity ${opt.label}` : opt.label}
                    </option>
                  ))}
                </select>

                <select
                  aria-label="Filter incidents by minimum severity"
                  value={filters.min_severity}
                  onChange={(e) => handleSelectChange("min_severity", e.target.value)}
                  className={selectClass}
                >
                  <option value="">Any Min Severity</option>
                  {INCIDENT_SEVERITY_OPTIONS.filter((o) => o.value).map((opt) => (
                    <option key={`min-${opt.value}`} value={opt.value}>
                      Min {opt.label}
                    </option>
                  ))}
                </select>

                <select
                  aria-label="Sort incidents by"
                  value={filters.sort_by}
                  onChange={(e) =>
                    handleSelectChange("sort_by", e.target.value as IncidentSortField)
                  }
                  className={selectClass}
                >
                  {INCIDENT_SORT_OPTIONS.map((opt) => (
                    <option key={opt.value} value={opt.value}>
                      Sort: {opt.label}
                    </option>
                  ))}
                </select>

                <select
                  aria-label="Incident sort order"
                  value={filters.sort_order}
                  onChange={(e) =>
                    handleSelectChange("sort_order", e.target.value as "asc" | "desc")
                  }
                  className={selectClass}
                >
                  <option value="desc">Order: Descending</option>
                  <option value="asc">Order: Ascending</option>
                </select>
              </div>
            </div>

            {/* Count & page size */}
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
              <div aria-live="polite">
                {!isLoading && error ? (
                  <span>Unable to load incident count</span>
                ) : result ? (
                  <span>
                    Showing <strong className="text-foreground">{count}</strong>{" "}
                    {count === 1 ? "incident" : "incidents"}
                    {typeof total === "number" ? (
                      <>
                        {" "}
                        of <strong className="text-foreground">{total}</strong> total
                      </>
                    ) : null}
                    {" · "}
                    {totalPages !== null
                      ? `Page ${currentPage} of ${totalPages}`
                      : `Page ${currentPage}`}
                  </span>
                ) : (
                  <span>Loading incident count...</span>
                )}
              </div>
              <div className="flex items-center gap-2">
                <label htmlFor="incidents-page-size">Per page:</label>
                <select
                  id="incidents-page-size"
                  aria-label="Incidents per page"
                  value={filters.limit}
                  onChange={(e) => handleSelectChange("limit", Number(e.target.value))}
                  className={selectClass}
                >
                  <option value={10}>10</option>
                  <option value={20}>20</option>
                  <option value={50}>50</option>
                  <option value={MAX_QUERY_LIMIT}>{MAX_QUERY_LIMIT}</option>
                </select>
              </div>
            </div>

            {/* Body */}
            <div aria-busy={isLoading} className="space-y-2">
              {isLoading && result === null && (
                <LoadingState text="Querying incidents..." className="h-[260px]" />
              )}

              {!isLoading && error && (
                <div className="space-y-3">
                  <ErrorState
                    title={errorTitle}
                    description={error}
                    correlationId={errorCorrelationId}
                    onRetry={handleRefresh}
                    className="h-[260px]"
                  />
                  {errorHttpStatus === 401 && (
                    <div className="flex justify-center">
                      <Link
                        href="/login?next=%2Fincidents"
                        className="text-xs font-medium text-primary hover:underline"
                      >
                        Sign In to View Incidents
                      </Link>
                    </div>
                  )}
                </div>
              )}

              {!isLoading && !error && items.length === 0 && filters.offset > 0 && (
                <EmptyState
                  title="No incidents on this page"
                  description="The requested page offset is beyond matching incident results."
                  actionLabel="Return to Page 1"
                  onAction={() => handleSelectChange("offset", 0)}
                  className="h-[260px]"
                />
              )}

              {!isLoading && !error && items.length === 0 && filters.offset === 0 && hasActiveFilters && (
                <EmptyState
                  title="No matching incidents"
                  description="No incidents matched your active filter criteria."
                  actionLabel="Clear Filters"
                  onAction={handleClearFilters}
                  className="h-[260px]"
                />
              )}

              {!isLoading && !error && items.length === 0 && !hasActiveFilters && (
                <EmptyState
                  title="No data available yet"
                  description={INCIDENTS_CONFIG.emptyMessage}
                  actionLabel="Refresh"
                  onAction={handleRefresh}
                  className="h-[260px]"
                />
              )}

              {!error && items.length > 0 && (
                <Table aria-label="Security incidents list">
                  <TableHeader>
                    <TableRow>
                      <TableHead>Incident</TableHead>
                      <TableHead>Host</TableHead>
                      <TableHead>Rule Family</TableHead>
                      <TableHead>Status</TableHead>
                      <TableHead>Severity</TableHead>
                      <TableHead>Alerts</TableHead>
                      <TableHead>First Seen</TableHead>
                      <TableHead>Last Seen</TableHead>
                      <TableHead>Created / Updated</TableHead>
                      <TableHead className="text-right">Action</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {items.map((incident) => {
                      const sevLevel = mapIncidentSeverityToLevel(incident.severity)
                      return (
                        <TableRow key={incident.incident_id}>
                          <TableCell className="max-w-[230px] space-y-0.5 text-xs">
                            <div className="font-medium text-foreground break-words">
                              {incident.title}
                            </div>
                            <div className="font-mono text-[11px] text-muted-foreground break-all">
                              {incident.incident_id}
                            </div>
                          </TableCell>
                          <TableCell className="font-mono text-xs whitespace-nowrap">
                            {incident.primary_host || incident.affected_hosts[0] || "—"}
                          </TableCell>
                          <TableCell className="font-mono text-xs whitespace-nowrap">
                            {incident.rule_family || "—"}
                          </TableCell>
                          <TableCell className="whitespace-nowrap">
                            <IncidentStatusBadge status={incident.status} />
                          </TableCell>
                          <TableCell className="whitespace-nowrap">
                            {sevLevel ? (
                              <SeverityBadge
                                level={sevLevel}
                                aria-label={`Severity ${incident.severity} (${sevLevel})`}
                              />
                            ) : (
                              <Badge variant="outline">Severity {incident.severity}</Badge>
                            )}
                          </TableCell>
                          <TableCell className="font-mono text-xs whitespace-nowrap">
                            {incident.alert_count}
                          </TableCell>
                          <TableCell className="font-mono text-xs whitespace-nowrap">
                            {formatIncidentUtcTimestamp(incident.first_seen)}
                          </TableCell>
                          <TableCell className="font-mono text-xs whitespace-nowrap">
                            {formatIncidentUtcTimestamp(incident.last_seen)}
                          </TableCell>
                          <TableCell className="font-mono text-[11px] whitespace-nowrap">
                            <div>C: {formatIncidentUtcTimestamp(incident.created_at)}</div>
                            <div className="text-muted-foreground">
                              U: {formatIncidentUtcTimestamp(incident.updated_at)}
                            </div>
                          </TableCell>
                          <TableCell className="text-right whitespace-nowrap">
                            <Button
                              type="button"
                              size="sm"
                              variant="ghost"
                              onClick={() => handleSelectIncident(incident)}
                              aria-label={`Inspect incident ${incident.incident_id}`}
                            >
                              <Eye className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
                              Inspect
                            </Button>
                          </TableCell>
                        </TableRow>
                      )
                    })}
                  </TableBody>
                </Table>
              )}
            </div>

            {/* Pagination */}
            <div className="flex items-center justify-between border-t pt-3">
              <span className="text-xs text-muted-foreground">
                Offset {filters.offset} · Limit {filters.limit}
              </span>
              <div className="flex items-center gap-2">
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={!canPrev}
                  onClick={() =>
                    handleSelectChange("offset", Math.max(0, filters.offset - filters.limit))
                  }
                  aria-label="Previous incidents page"
                >
                  <ChevronLeft className="mr-1 h-4 w-4" aria-hidden="true" />
                  Previous
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={!canNext}
                  onClick={() => handleSelectChange("offset", filters.offset + filters.limit)}
                  aria-label="Next incidents page"
                >
                  Next
                  <ChevronRight className="ml-1 h-4 w-4" aria-hidden="true" />
                </Button>
              </div>
            </div>
          </CardContent>
        </Card>
      )}
    </PageContainer>
  )
}
