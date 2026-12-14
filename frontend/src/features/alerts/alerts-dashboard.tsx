"use client"

import * as React from "react"
import Link from "next/link"
import {
  ChevronLeft,
  ChevronRight,
  Eye,
  FilterX,
  Pause,
  Play,
  Radio,
  RefreshCw,
  Search,
} from "lucide-react"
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
import { useRealtimeAlerts } from "@/hooks/use-realtime-alerts"
import { classifyApiFailure } from "@/hooks/error-classification"
import {
  ApiError,
  DEFAULT_RECENT_EVENTS_LIMIT,
  MAX_HOST_LENGTH,
  MAX_QUERY_LIMIT,
  MAX_QUERY_OFFSET,
  MAX_SEARCH_LENGTH,
  canUserPerformAlertOrIncidentMutation,
  fetchAlertByIdProvisional,
  hasUnsafeControlChars,
  queryAlertsProvisional,
  updateAlertStatusProvisional,
} from "@/lib/api"
import {
  AlertStatusBadge,
  formatAlertUtcTimestamp,
  mapAlertSeverityToLevel,
} from "./alert-status-badge"
import { AlertDetailPanel } from "./alert-detail-panel"
import type {
  AlertDetailResponse,
  AlertListResponse,
  AlertQueryParams,
  AlertResponse,
  AlertSortField,
  AlertStatus,
  AlertStatusUpdateRequest,
  AuthSessionStatus,
  AuthUser,
  RealtimeConnectionState,
} from "@/types"

export const ALERTS_CONFIG = {
  title: "Alerts",
  description: "Real-time security alerts requiring triage and initial analysis.",
  emptyMessage: "No alerts have been triggered.",
} as const

export interface AlertsFilterState {
  appliedSearch: string
  appliedHost: string
  appliedIncidentId: string
  status: "" | AlertStatus
  severity: string
  min_severity: string
  start_time: string
  end_time: string
  sort_by: AlertSortField
  sort_order: "asc" | "desc"
  limit: number
  offset: number
}

export const DEFAULT_ALERT_FILTERS: AlertsFilterState = {
  appliedSearch: "",
  appliedHost: "",
  appliedIncidentId: "",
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

const ALERT_STATUS_OPTIONS: ReadonlyArray<{ value: "" | AlertStatus; label: string }> = [
  { value: "", label: "All statuses" },
  { value: "open", label: "Open" },
  { value: "acknowledged", label: "Acknowledged" },
  { value: "closed", label: "Closed" },
  { value: "false_positive", label: "False Positive" },
]

const ALERT_SEVERITY_OPTIONS: ReadonlyArray<{ value: string; label: string }> = [
  { value: "", label: "All severities" },
  { value: "5", label: "5 — Critical" },
  { value: "4", label: "4 — High" },
  { value: "3", label: "3 — Medium" },
  { value: "2", label: "2 — Low" },
  { value: "1", label: "1 — Info" },
]

const ALERT_SORT_OPTIONS: ReadonlyArray<{ value: AlertSortField; label: string }> = [
  { value: "created_at", label: "Created timestamp" },
  { value: "last_seen", label: "Last seen" },
  { value: "first_seen", label: "First seen" },
  { value: "severity", label: "Severity" },
  { value: "detection_count", label: "Occurrence count" },
  { value: "status", label: "Status" },
]

function parseDatetimeLocalToUtcIso(raw: string): string | null {
  const trimmed = raw.trim()
  if (!trimmed) return null
  const parsed = new Date(trimmed)
  return Number.isNaN(parsed.getTime()) ? null : parsed.toISOString()
}

function deduplicateAlertsById(items: AlertResponse[]): AlertResponse[] {
  if (items.length <= 1) return items
  const seen = new Set<string>()
  const deduped: AlertResponse[] = []
  for (const item of items) {
    if (seen.has(item.alert_id)) continue
    seen.add(item.alert_id)
    deduped.push(item)
  }
  return deduped
}

function getRealtimeBadgeProps(state: RealtimeConnectionState): {
  label: string
  className: string
} {
  switch (state) {
    case "live":
      return {
        label: "Realtime Live",
        className: "border-emerald-500/40 bg-emerald-500/10 text-emerald-300",
      }
    case "polling":
    case "reconnecting":
      return {
        label: state === "reconnecting" ? "Reconnecting…" : "Polling…",
        className: "border-blue-500/40 bg-blue-500/10 text-blue-300",
      }
    case "degraded":
      return {
        label: "Polling Degraded",
        className: "border-amber-500/40 bg-amber-500/10 text-amber-300",
      }
    case "unauthorized":
      return {
        label: "Auth Required",
        className: "border-rose-500/40 bg-rose-500/10 text-rose-300",
      }
    case "unavailable":
      return {
        label: "Realtime Unavailable",
        className: "border-slate-500/40 bg-slate-500/10 text-slate-300",
      }
    case "paused":
    case "idle":
    default:
      return {
        label: "Polling Paused",
        className: "border-border bg-muted/40 text-muted-foreground",
      }
  }
}

export interface AlertsDashboardProps {
  initialAlertId?: string | null
  initialIncidentId?: string | null
  initialStatus?: AlertStatus | null
  onAlertSelectedInUrl?: (alertId: string | null) => void
  currentUser?: AuthUser | null
  authStatusOverride?: AuthSessionStatus
  enableRealtime?: boolean
  pollIntervalMs?: number
  onQueryAlerts?: (params: AlertQueryParams, signal?: AbortSignal) => Promise<AlertListResponse>
  onFetchAlertDetail?: (alertId: string, signal?: AbortSignal) => Promise<AlertDetailResponse>
  onUpdateAlertStatus?: (
    alertId: string,
    payload: AlertStatusUpdateRequest
  ) => Promise<AlertResponse>
}

export function AlertsDashboard({
  initialAlertId = null,
  initialIncidentId = null,
  initialStatus = null,
  onAlertSelectedInUrl,
  currentUser,
  authStatusOverride,
  enableRealtime = true,
  pollIntervalMs = 10_000,
  onQueryAlerts,
  onFetchAlertDetail,
  onUpdateAlertStatus,
}: AlertsDashboardProps) {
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

  const sanitizedInitialIncident = React.useMemo(() => {
    const trimmed = typeof initialIncidentId === "string" ? initialIncidentId.trim() : ""
    if (!trimmed || hasUnsafeControlChars(trimmed) || trimmed.length > 128) return ""
    return trimmed
  }, [initialIncidentId])

  const [hostInput, setHostInput] = React.useState("")
  const [searchInput, setSearchInput] = React.useState("")
  const [incidentIdInput, setIncidentIdInput] = React.useState(() => sanitizedInitialIncident)
  const [startLocalInput, setStartLocalInput] = React.useState("")
  const [endLocalInput, setEndLocalInput] = React.useState("")
  const [validationError, setValidationError] = React.useState<string | null>(null)

  const [filters, setFilters] = React.useState<AlertsFilterState>(() => ({
    ...DEFAULT_ALERT_FILTERS,
    appliedIncidentId: sanitizedInitialIncident,
    status: initialStatus ?? "",
  }))
  const [result, setResult] = React.useState<AlertListResponse | null>(null)
  const [isLoading, setIsLoading] = React.useState(true)
  const [error, setError] = React.useState<string | null>(null)
  const [errorHttpStatus, setErrorHttpStatus] = React.useState<number | null>(null)
  const [errorTitle, setErrorTitle] = React.useState("Unable to Load Alerts")
  const [errorCorrelationId, setErrorCorrelationId] = React.useState<string | null>(null)
  const [refreshTick, setRefreshTick] = React.useState(0)
  const [realtimeEnabled, setRealtimeEnabled] = React.useState(enableRealtime)

  const sanitizedInitialAlertId =
    initialAlertId && !hasUnsafeControlChars(initialAlertId) ? initialAlertId.trim() : null
  const [selectionOverride, setSelectionOverride] = React.useState<{
    forInitial: string | null
    selectedId: string | null
  } | null>(null)
  const selectedAlertId =
    selectionOverride && selectionOverride.forInitial === sanitizedInitialAlertId
      ? selectionOverride.selectedId
      : sanitizedInitialAlertId
  const setSelectedAlertId = React.useCallback(
    (nextId: string | null) => {
      setSelectionOverride({ forInitial: sanitizedInitialAlertId, selectedId: nextId })
    },
    [sanitizedInitialAlertId]
  )
  const [selectedAlert, setSelectedAlert] = React.useState<AlertDetailResponse | null>(null)
  const [loadedDetailId, setLoadedDetailId] = React.useState<string | null>(null)
  const [isDetailLoading, setIsDetailLoading] = React.useState(false)
  const [detailError, setDetailError] = React.useState<string | null>(null)
  const [detailErrorHttpStatus, setDetailErrorHttpStatus] = React.useState<number | null>(null)
  const [detailErrorTitle, setDetailErrorTitle] = React.useState("Unable to Load Alert Detail")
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

  const realtimeFilterParams = React.useMemo<Omit<AlertQueryParams, "limit" | "offset" | "since">>(
    () => ({
      ...(filters.status ? { status: filters.status } : {}),
      ...(filters.severity ? { severity: Number(filters.severity) } : {}),
      ...(filters.min_severity ? { min_severity: Number(filters.min_severity) } : {}),
      ...(filters.appliedHost ? { host: filters.appliedHost } : {}),
      ...(filters.appliedIncidentId ? { incident_id: filters.appliedIncidentId } : {}),
      ...(filters.appliedSearch ? { search: filters.appliedSearch } : {}),
      ...(filters.start_time ? { start_time: filters.start_time } : {}),
      ...(filters.end_time ? { end_time: filters.end_time } : {}),
      sort_by: filters.sort_by,
      sort_order: filters.sort_order,
    }),
    [filters]
  )

  const prevInitialUrlFilterRef = React.useRef({
    incidentId: sanitizedInitialIncident,
    status: initialStatus ?? "",
  })
  React.useEffect(() => {
    const prev = prevInitialUrlFilterRef.current
    const nextStatus = initialStatus ?? ""
    if (prev.incidentId === sanitizedInitialIncident && prev.status === nextStatus) {
      return
    }
    prevInitialUrlFilterRef.current = {
      incidentId: sanitizedInitialIncident,
      status: nextStatus,
    }
    setIncidentIdInput(sanitizedInitialIncident)
    setFilters((current) => ({
      ...current,
      appliedIncidentId: sanitizedInitialIncident,
      status: nextStatus,
      offset: 0,
    }))
    setIsLoading(true)
    setError(null)
  }, [sanitizedInitialIncident, initialStatus])

  const realtime = useRealtimeAlerts({
    enabled:
      realtimeEnabled &&
      !selectedAlertId &&
      filters.offset === 0 &&
      result !== null &&
      !error &&
      !onQueryAlerts,
    deferInitialPoll: true,
    baseIntervalMs: pollIntervalMs,
    filters: realtimeFilterParams,
    onAlertsUpdated: React.useCallback((merged: AlertResponse[]) => {
      setResult((prev) => {
        if (!prev) return prev
        const uniqueMerged = deduplicateAlertsById(merged)
        const sliced = uniqueMerged.slice(0, prev.limit)
        return {
          ...prev,
          items: sliced,
          count: sliced.length,
          total: Math.max(prev.total ?? sliced.length, uniqueMerged.length),
          has_more: uniqueMerged.length > prev.limit || prev.has_more,
        }
      })
    }, []),
  })

  const upsertLocalAlertRef = React.useRef(realtime.upsertLocalAlert)
  React.useEffect(() => {
    upsertLocalAlertRef.current = realtime.upsertLocalAlert
  }, [realtime.upsertLocalAlert])

  const resetRealtimeCursorRef = React.useRef(realtime.resetCursor)
  React.useEffect(() => {
    resetRealtimeCursorRef.current = realtime.resetCursor
  }, [realtime.resetCursor])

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
      setSelectedAlert(null)
      setLoadedDetailId(null)
      setSelectionOverride(null)
      setError(null)
      setErrorHttpStatus(null)
      setDetailError(null)
      setDetailErrorHttpStatus(null)
      resetRealtimeCursorRef.current()
    }
  }, [effectiveAuthStatus, effectiveUser?.user_id, effectiveUser?.tenant_id])

  const buildApiParams = React.useCallback((state: AlertsFilterState): AlertQueryParams => {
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
      ...(state.appliedIncidentId ? { incident_id: state.appliedIncidentId } : {}),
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

    const fetcher = onQueryAlerts
      ? onQueryAlerts(params, controller.signal)
      : queryAlertsProvisional(params, { signal: controller.signal })

    fetcher
      .then((res) => {
        if (controller.signal.aborted || !isMountedRef.current || listReqSeqRef.current !== seq) {
          return
        }
        const uniqueItems = deduplicateAlertsById(res.items)
        setResult({
          ...res,
          items: uniqueItems,
          count: uniqueItems.length,
        })
        setError(null)
        setErrorHttpStatus(null)
        setErrorTitle("Unable to Load Alerts")
        setErrorCorrelationId(null)
        if (filters.offset === 0) {
          realtime.seedAlerts(uniqueItems)
        }
      })
      .catch((err) => {
        if (controller.signal.aborted || !isMountedRef.current || listReqSeqRef.current !== seq) {
          return
        }
        setResult(null)
        setErrorHttpStatus(err instanceof ApiError ? err.status : null)
        if (err instanceof ApiError && err.status === 404) {
          setErrorTitle("Alerts Endpoint Not Mounted")
          setError(
            "The backend alerts endpoint (/api/v1/alerts) is not available yet (HTTP 404). No synthetic alerts are displayed."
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
        const classified = classifyApiFailure(err, "Unable to load security alerts.")
        setErrorTitle(
          classified.category === "network" || classified.category === "timeout"
            ? "Alerts Service Unavailable"
            : "Unable to Load Alerts"
        )
        setError(
          classified.category === "network"
            ? "Unable to reach the backend alerts endpoint."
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
  }, [filters, refreshTick, buildApiParams, onQueryAlerts]) // eslint-disable-line react-hooks/exhaustive-deps

  const loadAlertDetail = React.useCallback(
    async (alertId: string, seedFromList?: AlertResponse | null, signal?: AbortSignal) => {
      const seq = ++detailReqSeqRef.current
      if (seedFromList) {
        setSelectedAlert({
          ...seedFromList,
          evidence_summary: seedFromList.evidence ?? [],
          linked_detection_result_ids: seedFromList.detection_result_ids ?? [],
          status_history_count: 0,
        })
      } else {
        setSelectedAlert(null)
      }
      setIsDetailLoading(true)
      setDetailError(null)
      setDetailErrorHttpStatus(null)
      setDetailErrorTitle("Unable to Load Alert Detail")
      setDetailErrorCorrelationId(null)

      try {
        const detail = onFetchAlertDetail
          ? await onFetchAlertDetail(alertId, signal)
          : await fetchAlertByIdProvisional(alertId, { signal })
        if (signal?.aborted || !isMountedRef.current || detailReqSeqRef.current !== seq) return
        setSelectedAlert(detail)
        setDetailError(null)
        setDetailErrorHttpStatus(null)
        setResult((prev) =>
          prev
            ? {
                ...prev,
                items: prev.items.map((item) =>
                  item.alert_id === detail.alert_id ? { ...item, ...detail } : item
                ),
              }
            : prev
        )
        upsertLocalAlertRef.current(detail)
      } catch (err) {
        if (signal?.aborted || !isMountedRef.current || detailReqSeqRef.current !== seq) return
        const httpStatus = err instanceof ApiError ? err.status : null
        setDetailErrorHttpStatus(httpStatus)
        if (httpStatus === 401) {
          setSelectedAlert(null)
          setResult(null)
          resetRealtimeCursorRef.current()
        }
        if (err instanceof ApiError && err.status === 404) {
          setDetailErrorTitle("Alert Not Found")
          setDetailError(
            `Alert '${alertId}' was not found or GET /api/v1/alerts/{alert_id} is not mounted yet (HTTP 404).`
          )
          setDetailErrorCorrelationId(err.correlationId ?? null)
          return
        }
        const classified = classifyApiFailure(err, "Unable to load alert detail.")
        setDetailErrorTitle(
          err instanceof ApiError && err.status === 401
            ? "Authentication Required"
            : err instanceof ApiError && err.status === 403
              ? "Access Denied"
              : classified.category === "network"
                ? "Alerts Service Unavailable"
                : "Unable to Load Alert Detail"
        )
        setDetailError(classified.userMessage)
        setDetailErrorCorrelationId(classified.correlationId ?? null)
      } finally {
        if (!signal?.aborted && isMountedRef.current && detailReqSeqRef.current === seq) {
          setIsDetailLoading(false)
        }
      }
    },
    [onFetchAlertDetail]
  )

  const handleSelectAlert = (alert: AlertResponse) => {
    setSelectedAlertId(alert.alert_id)
    setLoadedDetailId(null)
    setSelectedAlert({
      ...alert,
      evidence_summary: alert.evidence ?? [],
      linked_detection_result_ids: alert.detection_result_ids ?? [],
      status_history_count: 0,
    })
    setDetailError(null)
    setIsDetailLoading(true)
    onAlertSelectedInUrl?.(alert.alert_id)
  }

  React.useEffect(() => {
    if (!selectedAlertId) {
      return
    }
    const controller = new AbortController()
    const seq = ++detailReqSeqRef.current
    const seed = result?.items.find((a) => a.alert_id === selectedAlertId) ?? null
    const fetcher = onFetchAlertDetail
      ? onFetchAlertDetail(selectedAlertId, controller.signal)
      : fetchAlertByIdProvisional(selectedAlertId, { signal: controller.signal })

    fetcher
      .then((detail) => {
        if (controller.signal.aborted || !isMountedRef.current || detailReqSeqRef.current !== seq) {
          return
        }
        setSelectedAlert(detail)
        setLoadedDetailId(selectedAlertId)
        setDetailError(null)
        setDetailErrorHttpStatus(null)
        setIsDetailLoading(false)
        setResult((prev) =>
          prev
            ? {
                ...prev,
                items: prev.items.map((item) =>
                  item.alert_id === detail.alert_id ? { ...item, ...detail } : item
                ),
              }
            : prev
        )
        upsertLocalAlertRef.current(detail)
      })
      .catch((err) => {
        if (controller.signal.aborted || !isMountedRef.current || detailReqSeqRef.current !== seq) {
          return
        }
        const httpStatus = err instanceof ApiError ? err.status : null
        setDetailErrorHttpStatus(httpStatus)
        if (httpStatus === 401) {
          setSelectedAlert(null)
          setResult(null)
          resetRealtimeCursorRef.current()
        } else if (seed) {
          setSelectedAlert((prev) =>
            prev && prev.alert_id === seed.alert_id
              ? prev
              : {
                  ...seed,
                  evidence_summary: seed.evidence ?? [],
                  linked_detection_result_ids: seed.detection_result_ids ?? [],
                  status_history_count: 0,
                }
          )
        }
        setLoadedDetailId(selectedAlertId)
        setIsDetailLoading(false)
        if (err instanceof ApiError && err.status === 404) {
          setDetailErrorTitle("Alert Not Found")
          setDetailError(
            `Alert '${selectedAlertId}' was not found or GET /api/v1/alerts/{alert_id} is not mounted yet (HTTP 404).`
          )
          setDetailErrorCorrelationId(err.correlationId ?? null)
          return
        }
        const classified = classifyApiFailure(err, "Unable to load alert detail.")
        setDetailErrorTitle(
          err instanceof ApiError && err.status === 401
            ? "Authentication Required"
            : err instanceof ApiError && err.status === 403
              ? "Access Denied"
              : classified.category === "network"
                ? "Alerts Service Unavailable"
                : "Unable to Load Alert Detail"
        )
        setDetailError(classified.userMessage)
        setDetailErrorCorrelationId(classified.correlationId ?? null)
      })

    return () => controller.abort()
  }, [selectedAlertId]) // eslint-disable-line react-hooks/exhaustive-deps

  const handleBackToList = () => {
    setSelectedAlertId(null)
    setLoadedDetailId(null)
    setSelectedAlert(null)
    setDetailError(null)
    setIsDetailLoading(false)
    onAlertSelectedInUrl?.(null)
  }

  const handleAlertUpdated = (updated: AlertResponse) => {
    setSelectedAlert((prev) =>
      prev && prev.alert_id === updated.alert_id
        ? {
            ...prev,
            ...updated,
          }
        : {
            ...updated,
            evidence_summary: updated.evidence ?? [],
            linked_detection_result_ids: updated.detection_result_ids ?? [],
            status_history_count: (selectedAlert?.status_history_count ?? 0) + 1,
          }
    )
    setResult((prev) =>
      prev
        ? {
            ...prev,
            items: prev.items.map((item) =>
              item.alert_id === updated.alert_id ? { ...item, ...updated } : item
            ),
          }
        : prev
    )
    realtime.upsertLocalAlert(updated)
    if (selectedAlertId === updated.alert_id && onFetchAlertDetail) {
      void loadAlertDetail(updated.alert_id)
    } else if (selectedAlertId === updated.alert_id && !onQueryAlerts) {
      void loadAlertDetail(updated.alert_id, updated)
    }
  }

  const hasActiveFilters = Boolean(
    filters.appliedSearch ||
      filters.appliedHost ||
      filters.appliedIncidentId ||
      filters.status ||
      filters.severity ||
      filters.min_severity ||
      filters.start_time ||
      filters.end_time ||
      filters.sort_by !== DEFAULT_ALERT_FILTERS.sort_by ||
      filters.sort_order !== DEFAULT_ALERT_FILTERS.sort_order ||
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

    const trimmedIncident = incidentIdInput.trim()
    if (trimmedIncident && (hasUnsafeControlChars(trimmedIncident) || /\s/.test(trimmedIncident))) {
      setValidationError("Incident ID filter must not contain spaces or control characters.")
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
      filters.severity &&
      filters.min_severity &&
      Number(filters.min_severity) > Number(filters.severity)
    ) {
      setValidationError("Minimum severity cannot exceed exact severity.")
      return
    }

    // Avoid firing duplicate request if submitted criteria match active filters identically
    if (
      filters.appliedSearch === trimmedSearch &&
      filters.appliedHost === trimmedHost &&
      filters.appliedIncidentId === trimmedIncident &&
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
      appliedIncidentId: trimmedIncident,
      start_time: startIso ?? "",
      end_time: endIso ?? "",
      offset: 0,
    }))
  }

  const handleSelectChange = <K extends keyof AlertsFilterState>(
    key: K,
    value: AlertsFilterState[K]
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
    setIncidentIdInput("")
    setStartLocalInput("")
    setEndLocalInput("")
    setValidationError(null)
    setIsLoading(true)
    setError(null)
    setFilters(DEFAULT_ALERT_FILTERS)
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

  const realtimeBadge = getRealtimeBadgeProps(realtime.connectionState)
  const selectClass =
    "h-9 w-full min-w-0 rounded-md border border-input bg-background px-2.5 text-xs text-foreground shadow-sm focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"

  return (
    <PageContainer title={ALERTS_CONFIG.title} description={ALERTS_CONFIG.description}>
      {selectedAlertId ? (
        <AlertDetailPanel
          alert={
            detailErrorHttpStatus === 401
              ? null
              : selectedAlert && selectedAlert.alert_id === selectedAlertId
                ? selectedAlert
                : (result?.items.find((a) => a.alert_id === selectedAlertId)
                    ? {
                        ...result.items.find((a) => a.alert_id === selectedAlertId)!,
                        evidence_summary:
                          result.items.find((a) => a.alert_id === selectedAlertId)!.evidence ?? [],
                        linked_detection_result_ids:
                          result.items.find((a) => a.alert_id === selectedAlertId)!
                            .detection_result_ids ?? [],
                        status_history_count: 0,
                      }
                    : null)
          }
          isLoading={
            isDetailLoading ||
            (loadedDetailId !== selectedAlertId &&
              !(detailError && loadedDetailId === selectedAlertId))
          }
          error={detailError}
          errorTitle={detailErrorTitle}
          errorCorrelationId={detailErrorCorrelationId}
          errorHttpStatus={detailErrorHttpStatus}
          canMutate={canMutate}
          authStatus={effectiveAuthStatus}
          onBack={handleBackToList}
          onRetry={() => {
            void loadAlertDetail(selectedAlertId, selectedAlert)
          }}
          onAlertUpdated={handleAlertUpdated}
          onSubmitStatusUpdate={onUpdateAlertStatus ?? updateAlertStatusProvisional}
        />
      ) : (
        <Card>
          <CardHeader className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <CardTitle className="text-lg">Alert Triage Queue</CardTitle>
                <Badge
                  variant="outline"
                  className={realtimeBadge.className}
                  aria-label={`Realtime polling status: ${realtimeBadge.label}`}
                >
                  <Radio className="mr-1 h-3 w-3" aria-hidden="true" />
                  <span>{realtimeBadge.label}</span>
                </Badge>
              </div>
              <CardDescription>
                Deduplicated security alerts from{" "}
                <code className="font-mono text-xs">/api/v1/alerts</code> with bounded filters, occurrence counts, and incremental{" "}
                <code className="font-mono text-xs">?since=</code> polling.
              </CardDescription>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {!onQueryAlerts && (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  aria-pressed={realtimeEnabled}
                  onClick={() => {
                    if (realtimeEnabled) {
                      setRealtimeEnabled(false)
                      realtime.pause()
                    } else {
                      setRealtimeEnabled(true)
                      realtime.resume()
                    }
                  }}
                >
                  {realtimeEnabled ? (
                    <>
                      <Pause className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
                      Pause Live
                    </>
                  ) : (
                    <>
                      <Play className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
                      Resume Live
                    </>
                  )}
                </Button>
              )}
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={handleClearFilters}
                disabled={
                  !hasActiveFilters &&
                  !searchInput &&
                  !hostInput &&
                  !incidentIdInput &&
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
                aria-label="Refresh alerts"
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
            {/* Non-fatal realtime degraded / stale notification */}
            {realtime.error &&
              (realtime.connectionState === "degraded" ||
                realtime.connectionState === "reconnecting") && (
                <div
                  role="status"
                  aria-live="polite"
                  className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-200"
                >
                  <span>
                    Background alert polling degraded ({realtime.error}). Existing alert rows remain preserved.
                    {typeof realtime.nextRetryDelayMs === "number"
                      ? ` Retrying in ${Math.round(realtime.nextRetryDelayMs / 1000)}s.`
                      : ""}
                  </span>
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    onClick={() => void realtime.pollNow()}
                  >
                    Retry Poll Now
                  </Button>
                </div>
              )}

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
                      aria-label="Search alerts"
                      placeholder="Search rule name, title, host, detector, or alert ID..."
                      value={searchInput}
                      onChange={(e) => setSearchInput(e.target.value)}
                      className="h-9 w-full rounded-md border border-input bg-background pl-9 pr-3 text-sm shadow-sm focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
                    />
                  </div>
                  <input
                    type="text"
                    aria-label="Filter alerts by host"
                    placeholder="Host (exact normalized)"
                    value={hostInput}
                    onChange={(e) => setHostInput(e.target.value)}
                    className={selectClass}
                  />
                  <div className="flex gap-2">
                    <input
                      type="text"
                      aria-label="Filter alerts by incident ID"
                      placeholder="Incident UUID"
                      value={incidentIdInput}
                      onChange={(e) => setIncidentIdInput(e.target.value)}
                      className={selectClass}
                    />
                    <Button type="submit" size="sm" disabled={isLoading}>
                      Apply
                    </Button>
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                  <label htmlFor="alerts-start-time">From (UTC/local):</label>
                  <input
                    id="alerts-start-time"
                    type="datetime-local"
                    aria-label="Alert start time"
                    value={startLocalInput}
                    onChange={(e) => setStartLocalInput(e.target.value)}
                    className={`${selectClass} sm:w-auto`}
                  />
                  <label htmlFor="alerts-end-time">To:</label>
                  <input
                    id="alerts-end-time"
                    type="datetime-local"
                    aria-label="Alert end time"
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
                  aria-label="Filter alerts by status"
                  value={filters.status}
                  onChange={(e) =>
                    handleSelectChange("status", e.target.value as AlertsFilterState["status"])
                  }
                  className={selectClass}
                >
                  {ALERT_STATUS_OPTIONS.map((opt) => (
                    <option key={opt.value || "all"} value={opt.value}>
                      {opt.label}
                    </option>
                  ))}
                </select>

                <select
                  aria-label="Filter alerts by exact severity"
                  value={filters.severity}
                  onChange={(e) => handleSelectChange("severity", e.target.value)}
                  className={selectClass}
                >
                  {ALERT_SEVERITY_OPTIONS.map((opt) => (
                    <option key={`exact-${opt.value || "all"}`} value={opt.value}>
                      {opt.value ? `Severity ${opt.label}` : opt.label}
                    </option>
                  ))}
                </select>

                <select
                  aria-label="Filter alerts by minimum severity"
                  value={filters.min_severity}
                  onChange={(e) => handleSelectChange("min_severity", e.target.value)}
                  className={selectClass}
                >
                  <option value="">Any Min Severity</option>
                  {ALERT_SEVERITY_OPTIONS.filter((o) => o.value).map((opt) => (
                    <option key={`min-${opt.value}`} value={opt.value}>
                      Min {opt.label}
                    </option>
                  ))}
                </select>

                <select
                  aria-label="Sort alerts by"
                  value={filters.sort_by}
                  onChange={(e) =>
                    handleSelectChange("sort_by", e.target.value as AlertSortField)
                  }
                  className={selectClass}
                >
                  {ALERT_SORT_OPTIONS.map((opt) => (
                    <option key={opt.value} value={opt.value}>
                      Sort: {opt.label}
                    </option>
                  ))}
                </select>

                <select
                  aria-label="Alert sort order"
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

            {/* Result summary + page size */}
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
              <div aria-live="polite">
                {!isLoading && error ? (
                  <span>Unable to load alert count</span>
                ) : result ? (
                  <span>
                    Showing <strong className="text-foreground">{count}</strong>{" "}
                    {count === 1 ? "alert" : "alerts"}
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
                  <span>Loading alert count...</span>
                )}
              </div>
              <div className="flex items-center gap-2">
                <label htmlFor="alerts-page-size">Per page:</label>
                <select
                  id="alerts-page-size"
                  aria-label="Alerts per page"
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
                <LoadingState text="Querying alerts..." className="h-[260px]" />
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
                        href="/login?next=%2Falerts"
                        className="text-xs font-medium text-primary hover:underline"
                      >
                        Sign In to View Alerts
                      </Link>
                    </div>
                  )}
                </div>
              )}

              {!isLoading && !error && items.length === 0 && filters.offset > 0 && (
                <EmptyState
                  title="No alerts on this page"
                  description="The requested page offset is beyond matching alert results."
                  actionLabel="Return to Page 1"
                  onAction={() => handleSelectChange("offset", 0)}
                  className="h-[260px]"
                />
              )}

              {!isLoading && !error && items.length === 0 && filters.offset === 0 && hasActiveFilters && (
                <EmptyState
                  title="No matching alerts"
                  description="No alerts matched your active filter criteria."
                  actionLabel="Clear Filters"
                  onAction={handleClearFilters}
                  className="h-[260px]"
                />
              )}

              {!isLoading && !error && items.length === 0 && !hasActiveFilters && (
                <EmptyState
                  title="No data available yet"
                  description={ALERTS_CONFIG.emptyMessage}
                  actionLabel="Refresh"
                  onAction={handleRefresh}
                  className="h-[260px]"
                />
              )}

              {!error && items.length > 0 && (
                <Table aria-label="Security alerts list">
                  <TableHeader>
                    <TableRow>
                      <TableHead>Alert / Detector</TableHead>
                      <TableHead>Rule Family</TableHead>
                      <TableHead>Host</TableHead>
                      <TableHead>Severity</TableHead>
                      <TableHead>Status</TableHead>
                      <TableHead>Occurrences</TableHead>
                      <TableHead>Event Time</TableHead>
                      <TableHead>Last Updated</TableHead>
                      <TableHead>Incident</TableHead>
                      <TableHead className="text-right">Action</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {items.map((alert) => {
                      const sevLevel = mapAlertSeverityToLevel(alert.severity)
                      return (
                        <TableRow key={alert.alert_id}>
                          <TableCell className="max-w-[240px] space-y-0.5 text-xs">
                            <div className="font-medium text-foreground break-words">
                              {alert.title || alert.rule_name}
                            </div>
                            <div className="font-mono text-[11px] text-muted-foreground break-all">
                              {alert.alert_id}
                            </div>
                            <div className="font-mono text-[11px] text-muted-foreground break-all">
                              Det: {alert.rule_id || alert.detector_id}
                            </div>
                          </TableCell>
                          <TableCell className="font-mono text-xs whitespace-nowrap">
                            {alert.rule_family || "—"}
                          </TableCell>
                          <TableCell className="font-mono text-xs whitespace-nowrap">
                            {alert.host}
                          </TableCell>
                          <TableCell className="whitespace-nowrap">
                            {sevLevel ? (
                              <SeverityBadge
                                level={sevLevel}
                                aria-label={`Severity ${alert.severity} (${sevLevel})`}
                              />
                            ) : (
                              <Badge variant="outline">Severity {alert.severity}</Badge>
                            )}
                          </TableCell>
                          <TableCell className="whitespace-nowrap">
                            <AlertStatusBadge status={alert.status} />
                          </TableCell>
                          <TableCell className="font-mono text-xs whitespace-nowrap">
                            ×{alert.detection_count}
                          </TableCell>
                          <TableCell className="font-mono text-xs whitespace-nowrap">
                            {formatAlertUtcTimestamp(alert.first_seen)}
                          </TableCell>
                          <TableCell className="font-mono text-xs whitespace-nowrap">
                            {formatAlertUtcTimestamp(alert.updated_at)}
                          </TableCell>
                          <TableCell className="font-mono text-xs whitespace-nowrap">
                            {alert.incident_id ? (
                              <Link
                                href={`/incidents?incidentId=${encodeURIComponent(alert.incident_id)}`}
                                className="text-primary hover:underline"
                              >
                                {alert.incident_id}
                              </Link>
                            ) : (
                              "—"
                            )}
                          </TableCell>
                          <TableCell className="text-right whitespace-nowrap">
                            <Button
                              type="button"
                              size="sm"
                              variant="ghost"
                              onClick={() => handleSelectAlert(alert)}
                              aria-label={`Inspect alert ${alert.alert_id}`}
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
                  aria-label="Previous alerts page"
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
                  aria-label="Next alerts page"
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
