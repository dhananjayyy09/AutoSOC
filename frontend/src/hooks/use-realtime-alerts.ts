"use client"

import * as React from "react"
import { classifyApiFailure } from "./error-classification"
import { ApiError, queryAlertsProvisional } from "@/lib/api"
import type { AlertQueryParams, AlertResponse, RealtimeConnectionState } from "@/types"

const DEFAULT_POLL_INTERVAL_MS = 5_000
const MIN_POLL_INTERVAL_MS = 1_000
const MAX_BACKOFF_INTERVAL_MS = 60_000
const CURSOR_OVERLAP_WINDOW_MS = 2_000
const MAX_DRAIN_PAGES = 5

export interface UseRealtimeAlertsOptions {
  enabled?: boolean
  deferInitialPoll?: boolean
  baseIntervalMs?: number
  maxBackoffMs?: number
  filters?: Omit<AlertQueryParams, "limit" | "offset" | "since">
  initialSinceIso?: string | null
  initialAlerts?: AlertResponse[]
  onAlertsUpdated?: (alerts: AlertResponse[], changedAlerts: AlertResponse[]) => void
}

export interface UseRealtimeAlertsResult {
  alerts: AlertResponse[]
  connectionState: RealtimeConnectionState
  isPolling: boolean
  isPaused: boolean
  isStale: boolean
  error: string | null
  errorCorrelationId: string | null
  lastPollAt: string | null
  lastSuccessAt: string | null
  cursorSince: string | null
  consecutiveFailures: number
  nextRetryDelayMs: number | null
  pause: () => void
  resume: () => void
  pollNow: () => Promise<void>
  seedAlerts: (items: AlertResponse[]) => void
  upsertLocalAlert: (updated: AlertResponse) => void
  resetCursor: () => void
}

function parseIsoMs(raw?: string | null): number | null {
  if (!raw || typeof raw !== "string" || !raw.trim()) return null
  const ms = Date.parse(raw)
  return Number.isNaN(ms) ? null : ms
}

function resolveAlertCursorMs(alert: AlertResponse): number | null {
  return (
    parseIsoMs(alert.updated_at) ??
    parseIsoMs(alert.last_seen) ??
    parseIsoMs(alert.created_at)
  )
}

function sortAlertsByNewest(items: AlertResponse[]): AlertResponse[] {
  return [...items].sort((a, b) => {
    const msA = parseIsoMs(a.created_at) ?? parseIsoMs(a.last_seen) ?? 0
    const msB = parseIsoMs(b.created_at) ?? parseIsoMs(b.last_seen) ?? 0
    if (msB !== msA) return msB - msA
    return a.alert_id.localeCompare(b.alert_id)
  })
}

function hasAlertChanged(prev: AlertResponse | undefined, next: AlertResponse): boolean {
  if (!prev) return true
  return (
    prev.updated_at !== next.updated_at ||
    prev.status !== next.status ||
    prev.detection_count !== next.detection_count ||
    prev.severity !== next.severity ||
    prev.incident_id !== next.incident_id ||
    prev.assigned_to !== next.assigned_to ||
    prev.notes !== next.notes
  )
}

function computeNextPollCursor(items: AlertResponse[], previousCursor: string | null): string | null {
  let maxMs = parseIsoMs(previousCursor)
  let foundNewMax = false
  for (const item of items) {
    const ms = resolveAlertCursorMs(item)
    if (ms !== null && (maxMs === null || ms > maxMs)) {
      maxMs = ms
      foundNewMax = true
    }
  }
  if (!foundNewMax || maxMs === null) {
    return previousCursor
  }
  // Subtract conservative 2s overlap so concurrent same-millisecond/second commits
  // are never skipped; duplicate suppression by alert_id absorbs repeats safely.
  const overlappedMs = Math.max(0, maxMs - CURSOR_OVERLAP_WINDOW_MS)
  return new Date(overlappedMs).toISOString()
}

export function useRealtimeAlerts(
  options: UseRealtimeAlertsOptions = {}
): UseRealtimeAlertsResult {
  const enabled = options.enabled ?? true
  const deferInitialPoll = options.deferInitialPoll ?? false
  const baseIntervalMs = Math.max(
    MIN_POLL_INTERVAL_MS,
    options.baseIntervalMs ?? DEFAULT_POLL_INTERVAL_MS
  )
  const maxBackoffMs = Math.max(
    baseIntervalMs,
    options.maxBackoffMs ?? MAX_BACKOFF_INTERVAL_MS
  )
  const filterKey = JSON.stringify(options.filters ?? {})

  const cursorScopeKey = `${filterKey}|${options.initialSinceIso ?? ""}`
  const [alertsState, setAlertsState] = React.useState<{
    scopeKey: string
    items: AlertResponse[]
  }>(() => ({
    scopeKey: filterKey,
    items: options.initialAlerts ? sortAlertsByNewest(options.initialAlerts) : [],
  }))
  const [connectionState, setConnectionState] = React.useState<RealtimeConnectionState>(
    enabled ? "idle" : "paused"
  )
  const [isPolling, setIsPolling] = React.useState(false)
  const [isPaused, setIsPaused] = React.useState(false)
  const [isStale, setIsStale] = React.useState(false)
  const [error, setError] = React.useState<string | null>(null)
  const [errorCorrelationId, setErrorCorrelationId] = React.useState<string | null>(null)
  const [lastPollAt, setLastPollAt] = React.useState<string | null>(null)
  const [lastSuccessAt, setLastSuccessAt] = React.useState<string | null>(null)
  const [cursorState, setCursorState] = React.useState<{
    scopeKey: string
    value: string | null
  }>(() => ({
    scopeKey: cursorScopeKey,
    value: options.initialSinceIso ?? null,
  }))
  const [consecutiveFailures, setConsecutiveFailures] = React.useState(0)
  const [nextRetryDelayMs, setNextRetryDelayMs] = React.useState<number | null>(null)

  const alerts = React.useMemo(
    () =>
      alertsState.scopeKey === filterKey
        ? alertsState.items
        : options.initialAlerts
          ? sortAlertsByNewest(options.initialAlerts)
          : [],
    [alertsState, filterKey, options.initialAlerts]
  )
  const cursorSince =
    cursorState.scopeKey === cursorScopeKey
      ? cursorState.value
      : (options.initialSinceIso ?? null)

  const setAlerts = React.useCallback(
    (nextItems: AlertResponse[]) => {
      setAlertsState({ scopeKey: filterKey, items: nextItems })
    },
    [filterKey]
  )
  const setCursorSince = React.useCallback(
    (nextCursor: string | null) => {
      setCursorState({ scopeKey: cursorScopeKey, value: nextCursor })
    },
    [cursorScopeKey]
  )

  const isMountedRef = React.useRef(true)
  const alertsMapRef = React.useRef<Map<string, AlertResponse>>(new Map())
  const cursorSinceRef = React.useRef<string | null>(options.initialSinceIso ?? null)
  const failuresRef = React.useRef(0)
  const hasSucceededRef = React.useRef(false)
  const inFlightControllerRef = React.useRef<AbortController | null>(null)
  const timerRef = React.useRef<ReturnType<typeof setTimeout> | null>(null)
  const isPausedRef = React.useRef(false)
  const enabledRef = React.useRef(enabled)
  const filtersRef = React.useRef(options.filters ?? {})
  const onUpdatedRef = React.useRef(options.onAlertsUpdated)
  const initialAlertsRef = React.useRef(options.initialAlerts)
  const connectionStateRef = React.useRef<RealtimeConnectionState>(connectionState)
  const prevCursorScopeRef = React.useRef<string>(cursorScopeKey)

  React.useEffect(() => {
    enabledRef.current = enabled
    filtersRef.current = options.filters ?? {}
    onUpdatedRef.current = options.onAlertsUpdated
    initialAlertsRef.current = options.initialAlerts
    connectionStateRef.current = connectionState
  }, [enabled, options.filters, options.onAlertsUpdated, options.initialAlerts, connectionState])

  React.useEffect(() => {
    const initialMap = new Map<string, AlertResponse>()
    if (initialAlertsRef.current) {
      for (const item of initialAlertsRef.current) {
        initialMap.set(item.alert_id, item)
      }
    }
    alertsMapRef.current = initialMap
  }, [filterKey])

  const clearScheduledTimer = React.useCallback(() => {
    if (timerRef.current !== null) {
      clearTimeout(timerRef.current)
      timerRef.current = null
    }
  }, [])

  const abortInFlight = React.useCallback(() => {
    if (inFlightControllerRef.current) {
      inFlightControllerRef.current.abort()
      inFlightControllerRef.current = null
    }
  }, [])

  React.useEffect(() => {
    isMountedRef.current = true
    return () => {
      isMountedRef.current = false
      clearScheduledTimer()
      abortInFlight()
    }
  }, [clearScheduledTimer, abortInFlight])

  const pollNowRef = React.useRef<() => Promise<void>>(async () => {})

  const scheduleNextTick = React.useCallback(
    (delayMs: number) => {
      clearScheduledTimer()
      if (!isMountedRef.current || !enabledRef.current || isPausedRef.current) return
      if (typeof document !== "undefined" && document.visibilityState === "hidden") return
      timerRef.current = setTimeout(() => {
        timerRef.current = null
        void pollNowRef.current()
      }, delayMs)
    },
    [clearScheduledTimer]
  )

  const executePoll = React.useCallback(async () => {
    if (!isMountedRef.current || !enabledRef.current || isPausedRef.current) return
    if (inFlightControllerRef.current !== null) {
      return
    }

    clearScheduledTimer()
    const controller = new AbortController()
    inFlightControllerRef.current = controller
    setIsPolling(true)
    setLastPollAt(new Date().toISOString())
    setConnectionState((prev) =>
      prev === "degraded" || prev === "reconnecting" ? "reconnecting" : "polling"
    )

    try {
      const collected: AlertResponse[] = []
      let pageOffset = 0
      const activeSince = cursorSinceRef.current ?? undefined

      for (let page = 0; page < MAX_DRAIN_PAGES; page += 1) {
        const res = await queryAlertsProvisional(
          {
            ...filtersRef.current,
            ...(activeSince ? { since: activeSince } : {}),
            limit: 100,
            offset: pageOffset,
          },
          { signal: controller.signal }
        )
        if (controller.signal.aborted || !isMountedRef.current) return
        collected.push(...res.items)
        if (!res.has_more || res.items.length === 0) break
        pageOffset += res.items.length
      }

      if (controller.signal.aborted || !isMountedRef.current) return

      const map = new Map(alertsMapRef.current)
      const changed: AlertResponse[] = []
      for (const incoming of collected) {
        const existing = map.get(incoming.alert_id)
        if (hasAlertChanged(existing, incoming)) {
          map.set(incoming.alert_id, incoming)
          changed.push(incoming)
        }
      }
      alertsMapRef.current = map

      const nextCursor = computeNextPollCursor(collected, cursorSinceRef.current)
      cursorSinceRef.current = nextCursor

      const sorted = sortAlertsByNewest(Array.from(map.values()))
      hasSucceededRef.current = true
      failuresRef.current = 0

      setAlerts(sorted)
      setCursorSince(nextCursor)
      setConsecutiveFailures(0)
      setNextRetryDelayMs(null)
      setError(null)
      setErrorCorrelationId(null)
      setIsStale(false)
      setLastSuccessAt(new Date().toISOString())
      setConnectionState("live")

      if (changed.length > 0 && onUpdatedRef.current) {
        onUpdatedRef.current(sorted, changed)
      }

      scheduleNextTick(baseIntervalMs)
    } catch (err) {
      if (controller.signal.aborted || !isMountedRef.current) return

      if (err instanceof ApiError && err.status === 401) {
        setConnectionState("unauthorized")
        setError("Authentication required (HTTP 401) for alert updates.")
        setErrorCorrelationId(err.correlationId ?? null)
        setIsStale(hasSucceededRef.current)
        setNextRetryDelayMs(null)
        return
      }

      if (err instanceof ApiError && err.status === 403) {
        setConnectionState("unauthorized")
        setError("Access denied (HTTP 403): insufficient permissions for live alert updates.")
        setErrorCorrelationId(err.correlationId ?? null)
        setIsStale(hasSucceededRef.current)
        setNextRetryDelayMs(null)
        return
      }

      if (err instanceof ApiError && err.status === 404) {
        setConnectionState("unavailable")
        setError("Alert polling endpoint (/api/v1/alerts) is not mounted on backend yet.")
        setErrorCorrelationId(err.correlationId ?? null)
        setIsStale(hasSucceededRef.current)
        setNextRetryDelayMs(null)
        return
      }

      const nextFailures = failuresRef.current + 1
      failuresRef.current = nextFailures
      const classified = classifyApiFailure(err, "Unable to poll alerts feed.")
      const backoffMs = Math.min(
        maxBackoffMs,
        baseIntervalMs * 2 ** Math.min(nextFailures, 4)
      )
      const retryMs =
        typeof classified.retryAfterSeconds === "number" && classified.retryAfterSeconds > 0
          ? Math.max(baseIntervalMs, Math.min(maxBackoffMs, classified.retryAfterSeconds * 1000))
          : backoffMs

      setConsecutiveFailures(nextFailures)
      setNextRetryDelayMs(retryMs)
      setError(classified.userMessage)
      setErrorCorrelationId(classified.correlationId ?? null)
      setIsStale(hasSucceededRef.current)
      setConnectionState(nextFailures >= 2 ? "degraded" : "reconnecting")
      scheduleNextTick(retryMs)
    } finally {
      if (inFlightControllerRef.current === controller) {
        inFlightControllerRef.current = null
      }
      if (isMountedRef.current) {
        setIsPolling(false)
      }
    }
  }, [baseIntervalMs, maxBackoffMs, clearScheduledTimer, scheduleNextTick, setAlerts, setCursorSince])

  React.useEffect(() => {
    pollNowRef.current = executePoll
  }, [executePoll])

  React.useEffect(() => {
    clearScheduledTimer()
    abortInFlight()
    if (prevCursorScopeRef.current !== cursorScopeKey) {
      prevCursorScopeRef.current = cursorScopeKey
      cursorSinceRef.current = options.initialSinceIso ?? null
    }

    if (!enabled || isPaused) {
      return
    }
    if (deferInitialPoll) {
      if (
        hasSucceededRef.current &&
        connectionStateRef.current !== "unauthorized" &&
        connectionStateRef.current !== "unavailable"
      ) {
        setConnectionState("live")
      }
      scheduleNextTick(baseIntervalMs)
      return () => {
        clearScheduledTimer()
        abortInFlight()
      }
    }
    void executePoll()
    return () => {
      clearScheduledTimer()
      abortInFlight()
    }
  }, [enabled, deferInitialPoll, baseIntervalMs, isPaused, cursorScopeKey, options.initialSinceIso, executePoll, scheduleNextTick, clearScheduledTimer, abortInFlight])

  const effectiveConnectionState: RealtimeConnectionState =
    !enabled || isPaused ? "paused" : connectionState

  React.useEffect(() => {
    if (typeof document === "undefined") return
    const handleVisibilityChange = () => {
      if (!enabledRef.current || isPausedRef.current) return
      if (document.visibilityState === "hidden") {
        clearScheduledTimer()
        abortInFlight()
        setConnectionState("paused")
      } else if (
        document.visibilityState === "visible" &&
        connectionStateRef.current !== "unauthorized" &&
        connectionStateRef.current !== "unavailable"
      ) {
        void executePoll()
      }
    }
    document.addEventListener("visibilitychange", handleVisibilityChange)
    return () => document.removeEventListener("visibilitychange", handleVisibilityChange)
  }, [clearScheduledTimer, abortInFlight, executePoll])

  const pause = React.useCallback(() => {
    isPausedRef.current = true
    setIsPaused(true)
    clearScheduledTimer()
    abortInFlight()
    setConnectionState("paused")
  }, [clearScheduledTimer, abortInFlight])

  const resume = React.useCallback(() => {
    isPausedRef.current = false
    setIsPaused(false)
    if (enabledRef.current) {
      void executePoll()
    }
  }, [executePoll])

  const pollNow = React.useCallback(async () => {
    isPausedRef.current = false
    setIsPaused(false)
    await executePoll()
  }, [executePoll])

  const seedAlerts = React.useCallback((items: AlertResponse[]) => {
    const map = new Map<string, AlertResponse>()
    for (const item of items) {
      map.set(item.alert_id, item)
    }
    alertsMapRef.current = map
    const nextCursor = computeNextPollCursor(items, null)
    cursorSinceRef.current = nextCursor
    hasSucceededRef.current = true
    failuresRef.current = 0
    setCursorSince(nextCursor)
    setAlerts(sortAlertsByNewest(items))
    setConsecutiveFailures(0)
    setNextRetryDelayMs(null)
    setError(null)
    setErrorCorrelationId(null)
    setIsStale(false)
    setLastSuccessAt(new Date().toISOString())
    setConnectionState(enabledRef.current && !isPausedRef.current ? "live" : "paused")
  }, [setAlerts, setCursorSince])

  const upsertLocalAlert = React.useCallback((updated: AlertResponse) => {
    const map = new Map(alertsMapRef.current)
    map.set(updated.alert_id, updated)
    alertsMapRef.current = map
    setAlerts(sortAlertsByNewest(Array.from(map.values())))
  }, [setAlerts])

  const resetCursor = React.useCallback(() => {
    alertsMapRef.current.clear()
    cursorSinceRef.current = null
    setCursorSince(null)
    setAlerts([])
  }, [setAlerts, setCursorSince])

  return {
    alerts,
    connectionState: effectiveConnectionState,
    isPolling,
    isPaused,
    isStale,
    error,
    errorCorrelationId,
    lastPollAt,
    lastSuccessAt,
    cursorSince,
    consecutiveFailures,
    nextRetryDelayMs,
    pause,
    resume,
    pollNow,
    seedAlerts,
    upsertLocalAlert,
    resetCursor,
  }
}
