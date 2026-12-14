"use client"

import * as React from "react"
import Link from "next/link"
import { Info, ShieldAlert } from "lucide-react"
import { PageContainer } from "@/components/layout/page-container"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { SeverityBadge } from "@/components/ui/severity-badge"
import {
  DEFAULT_DETECTION_LIST_FILTERS,
  DetectionList,
  type DetectionListFilterState,
  type DetectionListSnapshot,
} from "./detection-list"
import { DetectionDetailPanel } from "./detection-detail-panel"
import { DetectionRulesPanel } from "./detection-rules-panel"
import { DetectionEvaluateControl } from "./detection-evaluate-control"
import {
  DEFAULT_DETECTION_RESULTS_FILTERS,
  DetectionResultsPanel,
  type DetectionResultsFilterState,
} from "./detection-results-panel"
import { DetectionResultDetailPanel } from "./detection-result-detail-panel"
import { SigmaCatalogPanel } from "./sigma-catalog-panel"
import {
  classifyLifecycleSubmitError,
  type LifecycleStatusErrorState,
} from "./detection-lifecycle-controls"
import {
  getDetectionStatusPresentation,
  mapDetectionSeverityLevel,
} from "./detection-status-badge"
import {
  ApiError,
  DEFAULT_LIFECYCLE_HISTORY_LIMIT,
  deduplicateLifecycleHistoryEntries,
  fetchDetectionById,
  fetchDetectionLifecycleHistory,
  fetchDetectionResultById,
  fetchDetectionRules,
  updateDetectionStatus,
} from "@/lib/api"
import { classifyApiFailure } from "@/hooks/error-classification"
import { useAuth } from "@/features/auth"
import {
  buildDetectionsHref,
  buildReturnToLabel,
  validateSafeInternalReturnPath,
  type DetectionsUrlState,
} from "@/navigation/phase3-navigation"
import type {
  AuthSessionStatus,
  DetectionLifecycleHistoryEntry,
  DetectionResponse,
  DetectionResult,
  DetectionRuleSummary,
  DetectionStatusUpdateRequest,
} from "@/types"

type DetectionWorkspaceTab = "legacy" | "results" | "sigma"

const INITIAL_LIST_SNAPSHOT: DetectionListSnapshot = {
  result: null,
  isLoading: true,
  isRefreshing: false,
  error: null,
}

interface HistoryPaginationState {
  limit: number
  offset: number
  total: number
  hasMore: boolean
}

const INITIAL_HISTORY_PAGINATION: HistoryPaginationState = {
  limit: DEFAULT_LIFECYCLE_HISTORY_LIMIT,
  offset: 0,
  total: 0,
  hasMore: false,
}

interface ScopedLifecycleErrorEntry {
  error: LifecycleStatusErrorState
  forStatus: string
}

interface ScopedLifecycleSuccessEntry {
  message: string
  fromStatus: string
  toStatus: string
}

function parseTimestampMs(raw?: string | null): number | null {
  if (!raw || typeof raw !== "string" || !raw.trim()) return null
  const ms = Date.parse(raw)
  return Number.isNaN(ms) ? null : ms
}

export interface DetectionDashboardProps {
  initialUrlState?: DetectionsUrlState
  urlQueryKey?: string
  onUrlPathSync?: (nextHref: string) => void
}

export function DetectionDashboard({
  initialUrlState,
  urlQueryKey,
  onUrlPathSync,
}: DetectionDashboardProps = {}) {
  const auth = useAuth()
  const effectiveAuthStatus: AuthSessionStatus = auth.status
  const effectiveUser = auth.user
  const identityScopeKey = `${effectiveAuthStatus}:${effectiveUser?.user_id ?? ""}:${effectiveUser?.tenant_id ?? ""}`
  const safeReturnTo = validateSafeInternalReturnPath(initialUrlState?.returnTo ?? null)
  const [activeTab, setActiveTab] = React.useState<DetectionWorkspaceTab>(
    () => initialUrlState?.tab ?? "legacy"
  )
  const [listSnapshot, setListSnapshot] = React.useState<DetectionListSnapshot>(INITIAL_LIST_SNAPSHOT)
  const [listFilters, setListFilters] = React.useState<DetectionListFilterState>(() => ({
    ...DEFAULT_DETECTION_LIST_FILTERS,
    ...(initialUrlState?.rule_id ? { appliedRuleId: initialUrlState.rule_id } : {}),
  }))
  const [listRefreshTrigger, setListRefreshTrigger] = React.useState(0)

  const [rules, setRules] = React.useState<DetectionRuleSummary[]>([])
  const [enabledOnlyRules, setEnabledOnlyRules] = React.useState(false)
  const [isLoadingRules, setIsLoadingRules] = React.useState(true)
  const [rulesError, setRulesError] = React.useState<string | null>(null)
  const [rulesErrorCorrelationId, setRulesErrorCorrelationId] = React.useState<string | null>(null)
  const [rulesRefreshTick, setRulesRefreshTick] = React.useState(0)

  const [selectedDetectionId, setSelectedDetectionId] = React.useState<string | null>(null)
  const [selectedDetection, setSelectedDetection] = React.useState<DetectionResponse | null>(null)
  const [isDetailLoading, setIsDetailLoading] = React.useState(false)
  const [detailError, setDetailError] = React.useState<string | null>(null)
  const [detailErrorCorrelationId, setDetailErrorCorrelationId] = React.useState<string | null>(null)
  const [detailRefreshWarning, setDetailRefreshWarning] = React.useState<string | null>(null)
  const [detailRefreshWarningCorrelationId, setDetailRefreshWarningCorrelationId] = React.useState<
    string | null
  >(null)

  const [selectedHistory, setSelectedHistory] = React.useState<DetectionLifecycleHistoryEntry[]>([])
  const [isHistoryLoading, setIsHistoryLoading] = React.useState(false)
  const [historyError, setHistoryError] = React.useState<string | null>(null)
  const [historyErrorCorrelationId, setHistoryErrorCorrelationId] = React.useState<string | null>(
    null
  )
  const [historyPagination, setHistoryPagination] = React.useState<HistoryPaginationState>(
    INITIAL_HISTORY_PAGINATION
  )

  const [updatingIds, setUpdatingIds] = React.useState<Record<string, boolean>>({})
  const [lifecycleErrorById, setLifecycleErrorById] = React.useState<
    Record<string, ScopedLifecycleErrorEntry>
  >({})
  const [lifecycleSuccessById, setLifecycleSuccessById] = React.useState<
    Record<string, ScopedLifecycleSuccessEntry>
  >({})

  const [selectedResultId, setSelectedResultId] = React.useState<string | null>(null)
  const [selectedResult, setSelectedResult] = React.useState<DetectionResult | null>(null)
  const [isResultDetailLoading, setIsResultDetailLoading] = React.useState(false)
  const [resultDetailError, setResultDetailError] = React.useState<string | null>(null)
  const [resultDetailErrorCorrelationId, setResultDetailErrorCorrelationId] = React.useState<
    string | null
  >(null)
  const [resultsFilters, setResultsFilters] = React.useState<DetectionResultsFilterState>(() => ({
    ...DEFAULT_DETECTION_RESULTS_FILTERS,
    ...(initialUrlState?.detector_id ? { detector_id: initialUrlState.detector_id } : {}),
    ...(initialUrlState?.source_event_id ? { source_event_id: initialUrlState.source_event_id } : {}),
  }))

  const lastSyncedHrefRef = React.useRef<string | null>(null)
  const appliedDeepLinkKeyRef = React.useRef<string | null>(null)

  const isMountedRef = React.useRef(true)
  const rulesRequestCounterRef = React.useRef(0)
  const detailRequestCounterRef = React.useRef(0)
  const historyRequestCounterRef = React.useRef(0)
  const resultDetailRequestCounterRef = React.useRef(0)
  const activeResultIdRef = React.useRef<string | null>(null)
  const activeDetectionIdRef = React.useRef<string | null>(null)
  const selectedDetectionRef = React.useRef<DetectionResponse | null>(null)
  const historyPaginationRef = React.useRef<HistoryPaginationState>(INITIAL_HISTORY_PAGINATION)
  const inFlightUpdateTokensRef = React.useRef<Map<string, number>>(new Map())
  const latestUpdateSeqByIdRef = React.useRef<Map<string, number>>(new Map())
  const confirmedDetectionByIdRef = React.useRef<Map<string, DetectionResponse>>(new Map())

  React.useEffect(() => {
    activeDetectionIdRef.current = selectedDetectionId
  }, [selectedDetectionId])

  React.useEffect(() => {
    selectedDetectionRef.current = selectedDetection
  }, [selectedDetection])

  React.useEffect(() => {
    historyPaginationRef.current = historyPagination
  }, [historyPagination])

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
      detailRequestCounterRef.current += 1
      historyRequestCounterRef.current += 1
      resultDetailRequestCounterRef.current += 1
      activeDetectionIdRef.current = null
      activeResultIdRef.current = null
      selectedDetectionRef.current = null
      confirmedDetectionByIdRef.current.clear()
      inFlightUpdateTokensRef.current.clear()
      latestUpdateSeqByIdRef.current.clear()
      setRules([])
      setRulesError(null)
      setRulesErrorCorrelationId(null)
      setSelectedDetectionId(null)
      setSelectedDetection(null)
      setDetailError(null)
      setDetailErrorCorrelationId(null)
      setDetailRefreshWarning(null)
      setDetailRefreshWarningCorrelationId(null)
      setSelectedHistory([])
      setHistoryError(null)
      setHistoryErrorCorrelationId(null)
      setHistoryPagination(INITIAL_HISTORY_PAGINATION)
      setLifecycleErrorById({})
      setLifecycleSuccessById({})
      setSelectedResultId(null)
      setSelectedResult(null)
      setResultDetailError(null)
      setResultDetailErrorCorrelationId(null)
      setListSnapshot(INITIAL_LIST_SNAPSHOT)
    }
  }, [effectiveAuthStatus, effectiveUser?.user_id, effectiveUser?.tenant_id])

  React.useEffect(() => {
    if (effectiveAuthStatus === "unauthenticated" && suppressPostLogoutFetchRef.current) {
      return
    }
    let cancelled = false
    const requestId = ++rulesRequestCounterRef.current

    fetchDetectionRules(enabledOnlyRules)
      .then((res) => {
        if (cancelled || !isMountedRef.current || rulesRequestCounterRef.current !== requestId) {
          return
        }
        setRules(res.items)
        setRulesError(null)
        setRulesErrorCorrelationId(null)
      })
      .catch((err) => {
        if (cancelled || !isMountedRef.current || rulesRequestCounterRef.current !== requestId) {
          return
        }
        setRules([])
        const classified = classifyApiFailure(err, "Unable to load detection rules.")
        const msg =
          err instanceof ApiError && (err.status === 401 || err.status === 403)
            ? "Authorization required to inspect registered detection rules."
            : err instanceof ApiError && err.status === 429
              ? "Rate limit exceeded while loading detection rules. Please wait before retrying."
              : classified.category === "network"
                ? "Unable to reach the backend detection rules endpoint."
                : classified.userMessage
        setRulesError(msg)
        setRulesErrorCorrelationId(classified.correlationId ?? null)
      })
      .finally(() => {
        if (!cancelled && isMountedRef.current && rulesRequestCounterRef.current === requestId) {
          setIsLoadingRules(false)
        }
      })

    return () => {
      cancelled = true
    }
  }, [enabledOnlyRules, rulesRefreshTick, identityScopeKey, effectiveAuthStatus])

  const reconcileAuthoritativeDetection = React.useCallback(
    (incoming: DetectionResponse, preferIncomingOnEqualTimestamp = true): DetectionResponse => {
      const prev = confirmedDetectionByIdRef.current.get(incoming.detection_id)
      if (prev) {
        const prevMs = parseTimestampMs(prev.updated_at)
        const nextMs = parseTimestampMs(incoming.updated_at)
        if (prevMs !== null && nextMs !== null) {
          if (nextMs < prevMs) {
            return prev
          }
          if (nextMs === prevMs && !preferIncomingOnEqualTimestamp) {
            return prev
          }
        }
      }
      confirmedDetectionByIdRef.current.set(incoming.detection_id, incoming)
      return incoming
    },
    []
  )

  const loadDetectionHistory = React.useCallback(
    async (
      detectionId: string,
      clearFirst = true,
      targetOffset = 0,
      targetLimit = DEFAULT_LIFECYCLE_HISTORY_LIMIT
    ) => {
      const requestId = ++historyRequestCounterRef.current
      if (clearFirst) {
        setSelectedHistory([])
      }
      setIsHistoryLoading(true)
      setHistoryError(null)
      setHistoryErrorCorrelationId(null)

      try {
        const useDefaultQuery =
          targetOffset === 0 && targetLimit === DEFAULT_LIFECYCLE_HISTORY_LIMIT
        const historyRes = useDefaultQuery
          ? await fetchDetectionLifecycleHistory(detectionId)
          : await fetchDetectionLifecycleHistory(detectionId, {
              limit: targetLimit,
              offset: targetOffset,
            })

        if (
          !isMountedRef.current ||
          historyRequestCounterRef.current !== requestId ||
          activeDetectionIdRef.current !== detectionId
        ) {
          return
        }

        const dedupedItems = deduplicateLifecycleHistoryEntries(historyRes.items)
        const resolvedLimit = historyRes.limit ?? targetLimit
        const resolvedOffset = historyRes.offset ?? targetOffset
        const resolvedTotal = Math.max(historyRes.total ?? historyRes.count, dedupedItems.length)
        const resolvedHasMore =
          typeof historyRes.has_more === "boolean"
            ? historyRes.has_more
            : resolvedOffset + dedupedItems.length < resolvedTotal

        setSelectedHistory(dedupedItems)
        setHistoryPagination({
          limit: resolvedLimit,
          offset: resolvedOffset,
          total: resolvedTotal,
          hasMore: resolvedHasMore,
        })
      } catch (err) {
        if (
          !isMountedRef.current ||
          historyRequestCounterRef.current !== requestId ||
          activeDetectionIdRef.current !== detectionId
        ) {
          return
        }
        const classified = classifyApiFailure(err, "Unable to load lifecycle history.")
        if (err instanceof ApiError && err.status === 404) {
          setHistoryError("Lifecycle history not found for this detection (HTTP 404).")
        } else if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
          setHistoryError("Authorization required to view detection lifecycle history.")
        } else if (classified.category === "network") {
          setHistoryError("Unable to reach the backend detection history endpoint.")
        } else {
          setHistoryError(classified.userMessage)
        }
        setHistoryErrorCorrelationId(classified.correlationId ?? null)
      } finally {
        if (
          isMountedRef.current &&
          historyRequestCounterRef.current === requestId &&
          activeDetectionIdRef.current === detectionId
        ) {
          setIsHistoryLoading(false)
        }
      }
    },
    []
  )

  const loadDetectionDetailOnly = React.useCallback(
    async (detectionId: string, preserveCurrent = false) => {
      const requestId = ++detailRequestCounterRef.current
      activeDetectionIdRef.current = detectionId
      setSelectedDetectionId(detectionId)
      if (!preserveCurrent) {
        setSelectedDetection(null)
        setIsDetailLoading(true)
        setDetailError(null)
        setDetailErrorCorrelationId(null)
      }
      setDetailRefreshWarning(null)
      setDetailRefreshWarningCorrelationId(null)

      try {
        const detail = await fetchDetectionById(detectionId)
        if (
          !isMountedRef.current ||
          detailRequestCounterRef.current !== requestId ||
          activeDetectionIdRef.current !== detectionId
        ) {
          return
        }
        const reconciled = reconcileAuthoritativeDetection(detail, !preserveCurrent)
        setSelectedDetection(reconciled)
        setDetailError(null)
        setDetailErrorCorrelationId(null)
      } catch (err) {
        if (
          !isMountedRef.current ||
          detailRequestCounterRef.current !== requestId ||
          activeDetectionIdRef.current !== detectionId
        ) {
          return
        }
        const classified = classifyApiFailure(err, "Unable to load detection finding detail.")
        const errMessage =
          err instanceof ApiError && err.status === 404
            ? "Detection finding not found (HTTP 404). The requested detection ID does not exist in persisted records."
            : err instanceof ApiError && (err.status === 401 || err.status === 403)
              ? "Authorization required to view this detection finding."
              : classified.category === "network"
                ? "Unable to reach the backend detection detail endpoint."
                : classified.userMessage

        const hasVisibleCurrent =
          preserveCurrent && selectedDetectionRef.current?.detection_id === detectionId
        if (hasVisibleCurrent && !(err instanceof ApiError && err.status === 404)) {
          // Keep the last server-confirmed detection rendered on transient refresh failure.
          setDetailRefreshWarning(errMessage)
          setDetailRefreshWarningCorrelationId(classified.correlationId ?? null)
        } else {
          if (err instanceof ApiError && err.status === 404) {
            setSelectedDetection(null)
          }
          setDetailError(errMessage)
          setDetailErrorCorrelationId(classified.correlationId ?? null)
        }
      } finally {
        if (
          isMountedRef.current &&
          detailRequestCounterRef.current === requestId &&
          activeDetectionIdRef.current === detectionId
        ) {
          setIsDetailLoading(false)
        }
      }
    },
    [reconcileAuthoritativeDetection]
  )

  const loadDetectionDetail = React.useCallback(
    async (detectionId: string) => {
      detailRequestCounterRef.current += 1
      historyRequestCounterRef.current += 1
      activeDetectionIdRef.current = detectionId
      setSelectedDetectionId(detectionId)
      setSelectedDetection(null)
      setSelectedHistory([])
      setDetailError(null)
      setDetailErrorCorrelationId(null)
      setDetailRefreshWarning(null)
      setDetailRefreshWarningCorrelationId(null)
      setHistoryError(null)
      setHistoryErrorCorrelationId(null)
      setHistoryPagination(INITIAL_HISTORY_PAGINATION)

      await Promise.all([
        loadDetectionDetailOnly(detectionId, false),
        loadDetectionHistory(detectionId, true, 0, DEFAULT_LIFECYCLE_HISTORY_LIMIT),
      ])
    },
    [loadDetectionDetailOnly, loadDetectionHistory]
  )

  const handleSelectDetection = React.useCallback(
    (detection: DetectionResponse) => {
      void loadDetectionDetail(detection.detection_id)
    },
    [loadDetectionDetail]
  )

  const handleClearLifecycleFeedback = React.useCallback((detectionId: string) => {
    setLifecycleErrorById((prev) => {
      if (!(detectionId in prev)) return prev
      const next = { ...prev }
      delete next[detectionId]
      return next
    })
    setLifecycleSuccessById((prev) => {
      if (!(detectionId in prev)) return prev
      const next = { ...prev }
      delete next[detectionId]
      return next
    })
  }, [])

  const handleSubmitStatusUpdate = React.useCallback(
    async (
      detectionId: string,
      payload: DetectionStatusUpdateRequest
    ): Promise<DetectionResponse> => {
      if (inFlightUpdateTokensRef.current.has(detectionId)) {
        throw new Error("A lifecycle status update is already in progress for this detection.")
      }

      const previousDetection =
        selectedDetectionRef.current?.detection_id === detectionId
          ? selectedDetectionRef.current
          : confirmedDetectionByIdRef.current.get(detectionId)
      const requestFromStatus =
        typeof previousDetection?.status === "string"
          ? previousDetection.status.trim().toLowerCase()
          : ""

      const nextSeq = (latestUpdateSeqByIdRef.current.get(detectionId) ?? 0) + 1
      latestUpdateSeqByIdRef.current.set(detectionId, nextSeq)
      inFlightUpdateTokensRef.current.set(detectionId, nextSeq)

      setUpdatingIds((prev) => ({ ...prev, [detectionId]: true }))
      handleClearLifecycleFeedback(detectionId)

      try {
        const updatedRaw = await updateDetectionStatus(detectionId, payload)

        if (latestUpdateSeqByIdRef.current.get(detectionId) !== nextSeq) {
          return updatedRaw
        }

        const updated = reconcileAuthoritativeDetection(updatedRaw, true)
        const nextStatus =
          typeof updated.status === "string"
            ? updated.status.trim().toLowerCase()
            : payload.status
        const nextPresentation = getDetectionStatusPresentation(nextStatus)

        if (isMountedRef.current) {
          setListRefreshTrigger((prev) => prev + 1)

          if (activeDetectionIdRef.current === detectionId) {
            // Invalidate older GET detail/history requests before applying confirmed PATCH state.
            detailRequestCounterRef.current += 1
            historyRequestCounterRef.current += 1
            setSelectedDetection(updated)
            setDetailError(null)
            setDetailErrorCorrelationId(null)
            setDetailRefreshWarning(null)
            setDetailRefreshWarningCorrelationId(null)

            const currentPag = historyPaginationRef.current
            await Promise.all([
              loadDetectionDetailOnly(detectionId, true),
              loadDetectionHistory(detectionId, false, currentPag.offset, currentPag.limit),
            ])
          }

          if (
            isMountedRef.current &&
            latestUpdateSeqByIdRef.current.get(detectionId) === nextSeq
          ) {
            setLifecycleSuccessById((prev) => ({
              ...prev,
              [detectionId]: {
                message: `Lifecycle status updated to ${nextPresentation.label}.`,
                fromStatus: requestFromStatus,
                toStatus: nextStatus,
              },
            }))
          }
        }

        return updated
      } catch (err) {
        if (isMountedRef.current && latestUpdateSeqByIdRef.current.get(detectionId) === nextSeq) {
          setLifecycleErrorById((prev) => ({
            ...prev,
            [detectionId]: {
              error: classifyLifecycleSubmitError(err),
              forStatus: requestFromStatus,
            },
          }))
        }
        throw err
      } finally {
        if (inFlightUpdateTokensRef.current.get(detectionId) === nextSeq) {
          inFlightUpdateTokensRef.current.delete(detectionId)
        }
        if (isMountedRef.current) {
          setUpdatingIds((prev) => {
            if (!(detectionId in prev)) return prev
            const next = { ...prev }
            delete next[detectionId]
            return next
          })
        }
      }
    },
    [
      handleClearLifecycleFeedback,
      loadDetectionDetailOnly,
      loadDetectionHistory,
      reconcileAuthoritativeDetection,
    ]
  )

  const handleBackToDetections = React.useCallback(() => {
    detailRequestCounterRef.current += 1
    historyRequestCounterRef.current += 1
    activeDetectionIdRef.current = null
    setSelectedDetectionId(null)
    setSelectedDetection(null)
    setIsDetailLoading(false)
    setDetailError(null)
    setDetailErrorCorrelationId(null)
    setDetailRefreshWarning(null)
    setDetailRefreshWarningCorrelationId(null)
    setSelectedHistory([])
    setIsHistoryLoading(false)
    setHistoryError(null)
    setHistoryErrorCorrelationId(null)
    setHistoryPagination(INITIAL_HISTORY_PAGINATION)
  }, [])

  const handleRefreshSelectedDetailAndHistory = React.useCallback(() => {
    if (!selectedDetectionId) return
    setListRefreshTrigger((prev) => prev + 1)
    void loadDetectionDetail(selectedDetectionId)
  }, [selectedDetectionId, loadDetectionDetail])

  const handleEvaluationComplete = React.useCallback(() => {
    setListRefreshTrigger((prev) => prev + 1)
  }, [])

  const handleToggleEnabledOnly = React.useCallback((nextVal: boolean) => {
    setIsLoadingRules(true)
    setRulesError(null)
    setRulesErrorCorrelationId(null)
    setEnabledOnlyRules(nextVal)
  }, [])

  const handleRefreshRules = React.useCallback(() => {
    setIsLoadingRules(true)
    setRulesError(null)
    setRulesErrorCorrelationId(null)
    setRulesRefreshTick((t) => t + 1)
  }, [])

  const handleListStateChange = React.useCallback((snapshot: DetectionListSnapshot) => {
    setListSnapshot(snapshot)
  }, [])

  const loadDetectionResultDetail = React.useCallback(async (detectionId: string) => {
    const reqId = ++resultDetailRequestCounterRef.current
    activeResultIdRef.current = detectionId
    setSelectedResultId(detectionId)
    setSelectedResult(null)
    setIsResultDetailLoading(true)
    setResultDetailError(null)
    setResultDetailErrorCorrelationId(null)

    try {
      const detail = await fetchDetectionResultById(detectionId)
      if (
        !isMountedRef.current ||
        resultDetailRequestCounterRef.current !== reqId ||
        activeResultIdRef.current !== detectionId
      ) {
        return
      }
      setSelectedResult(detail)
      setResultDetailError(null)
      setResultDetailErrorCorrelationId(null)
    } catch (err) {
      if (
        !isMountedRef.current ||
        resultDetailRequestCounterRef.current !== reqId ||
        activeResultIdRef.current !== detectionId
      ) {
        return
      }
      const classified = classifyApiFailure(err, "Unable to load detection result detail.")
      setSelectedResult(null)
      setResultDetailError(
        err instanceof ApiError && err.status === 404
          ? "Detection result not found (HTTP 404)."
          : classified.category === "network"
            ? "Unable to reach the backend detection result detail endpoint."
            : classified.userMessage
      )
      setResultDetailErrorCorrelationId(classified.correlationId ?? null)
    } finally {
      if (
        isMountedRef.current &&
        resultDetailRequestCounterRef.current === reqId &&
        activeResultIdRef.current === detectionId
      ) {
        setIsResultDetailLoading(false)
      }
    }
  }, [])

  const handleBackToResults = React.useCallback(() => {
    resultDetailRequestCounterRef.current += 1
    activeResultIdRef.current = null
    setSelectedResultId(null)
    setSelectedResult(null)
    setIsResultDetailLoading(false)
    setResultDetailError(null)
    setResultDetailErrorCorrelationId(null)
  }, [])

  React.useEffect(() => {
    if (!initialUrlState) return
    const key = `${initialUrlState.tab}|${initialUrlState.detectionId ?? ""}|${initialUrlState.resultId ?? ""}|${initialUrlState.rule_id}`
    if (appliedDeepLinkKeyRef.current === key) return
    appliedDeepLinkKeyRef.current = key
    if (initialUrlState.detectionId) {
      void loadDetectionDetail(initialUrlState.detectionId)
    } else if (initialUrlState.tab === "results" && initialUrlState.resultId) {
      void loadDetectionResultDetail(initialUrlState.resultId)
    }
  }, [initialUrlState, loadDetectionDetail, loadDetectionResultDetail])

  React.useEffect(() => {
    if (!onUrlPathSync) return
    const nextHref = buildDetectionsHref({
      tab: activeTab,
      ruleId: initialUrlState?.rule_id || listFilters.appliedRuleId || null,
      detectorId: resultsFilters.detector_id || null,
      detectionId: selectedDetectionId,
      resultId: selectedResultId,
      returnTo: safeReturnTo,
    })
    lastSyncedHrefRef.current = nextHref
    onUrlPathSync(nextHref)
  }, [
    onUrlPathSync,
    activeTab,
    initialUrlState?.rule_id,
    listFilters.appliedRuleId,
    resultsFilters.detector_id,
    selectedDetectionId,
    selectedResultId,
    safeReturnTo,
  ])

  React.useEffect(() => {
    if (!initialUrlState || urlQueryKey === undefined) return
    const incomingHref = urlQueryKey ? `/detections?${urlQueryKey}` : "/detections"
    if (lastSyncedHrefRef.current === incomingHref) return
    setActiveTab(initialUrlState.tab)
    if (initialUrlState.detectionId) {
      void loadDetectionDetail(initialUrlState.detectionId)
    } else if (initialUrlState.tab === "results" && initialUrlState.resultId) {
      void loadDetectionResultDetail(initialUrlState.resultId)
    }
  }, [initialUrlState, urlQueryKey, loadDetectionDetail, loadDetectionResultDetail])

  const kpiMetrics = React.useMemo(() => {
    const res = listSnapshot.result
    if (listSnapshot.error || !res) {
      return {
        available: false,
        total: null as number | null,
        openCount: null as number | null,
        acknowledged: null as number | null,
        closed: null as number | null,
        falsePositive: null as number | null,
        isPartialPage: false,
        loadedCount: 0,
        severityCounts: { 5: null, 4: null, 3: null, 2: null, 1: null } as Record<
          number,
          number | null
        >,
      }
    }

    let openCount = 0
    let acknowledged = 0
    let closed = 0
    let falsePositive = 0
    const severityCounts: Record<number, number> = { 5: 0, 4: 0, 3: 0, 2: 0, 1: 0 }

    for (const item of res.items) {
      const normalizedStatus = typeof item.status === "string" ? item.status.trim().toLowerCase() : ""
      if (normalizedStatus === "open") openCount += 1
      else if (normalizedStatus === "acknowledged") acknowledged += 1
      else if (normalizedStatus === "closed") closed += 1
      else if (normalizedStatus === "false_positive") falsePositive += 1

      if (item.severity >= 1 && item.severity <= 5) {
        severityCounts[item.severity] = (severityCounts[item.severity] ?? 0) + 1
      }
    }

    return {
      available: true,
      total: res.total,
      openCount,
      acknowledged,
      closed,
      falsePositive,
      isPartialPage: res.total > res.items.length,
      loadedCount: res.items.length,
      severityCounts,
    }
  }, [listSnapshot.result, listSnapshot.error])

  const pageMetricCaption = kpiMetrics.available
    ? kpiMetrics.isPartialPage
      ? `Current page (${kpiMetrics.loadedCount} of ${kpiMetrics.total})`
      : "From loaded results"
    : listSnapshot.error
      ? "Unavailable due to query error"
      : "Awaiting backend query"

  const activeNormalizedStatus =
    typeof selectedDetection?.status === "string"
      ? selectedDetection.status.trim().toLowerCase()
      : ""
  const activeScopedError = selectedDetectionId ? lifecycleErrorById[selectedDetectionId] : undefined
  const activeLifecycleError =
    activeScopedError &&
    (!activeNormalizedStatus || activeScopedError.forStatus === activeNormalizedStatus)
      ? activeScopedError.error
      : null
  const activeScopedSuccess = selectedDetectionId
    ? lifecycleSuccessById[selectedDetectionId]
    : undefined
  const activeLifecycleSuccess =
    activeScopedSuccess &&
    (!activeNormalizedStatus ||
      activeScopedSuccess.fromStatus === activeNormalizedStatus ||
      activeScopedSuccess.toStatus === activeNormalizedStatus)
      ? activeScopedSuccess.message
      : null

  const tabButtonRefs = React.useRef<Record<DetectionWorkspaceTab, HTMLButtonElement | null>>({
    legacy: null,
    results: null,
    sigma: null,
  })

  const handleTabKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    const order: DetectionWorkspaceTab[] = ["legacy", "results", "sigma"]
    const currentIdx = order.indexOf(activeTab)
    let nextTab: DetectionWorkspaceTab | null = null
    if (e.key === "ArrowRight") nextTab = order[(currentIdx + 1) % order.length]
    else if (e.key === "ArrowLeft") nextTab = order[(currentIdx - 1 + order.length) % order.length]
    else if (e.key === "Home") nextTab = order[0]
    else if (e.key === "End") nextTab = order[order.length - 1]
    if (nextTab) {
      e.preventDefault()
      setActiveTab(nextTab)
      tabButtonRefs.current[nextTab]?.focus()
    }
  }

  return (
    <PageContainer
      title="Deterministic Detections"
      description="Inspect persisted deterministic detection findings, manage analyst triage lifecycle states, review registered rules, and run controlled evaluation."
    >
      {(safeReturnTo || (initialUrlState?.invalidParams.length ?? 0) > 0) && (
        <div className="space-y-2">
          {safeReturnTo && (
            <div className="rounded-md border bg-muted/20 px-3 py-2 text-xs">
              <Link
                href={safeReturnTo}
                className="font-medium text-primary underline-offset-4 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              >
                {buildReturnToLabel(safeReturnTo)}
              </Link>
            </div>
          )}
          {(initialUrlState?.invalidParams.length ?? 0) > 0 && (
            <div
              role="alert"
              className="rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-200"
            >
              Ignored invalid URL query parameters: {initialUrlState?.invalidParams.join(", ")}.
            </div>
          )}
        </div>
      )}

      <div
        role="tablist"
        aria-label="Detection workspace sections"
        onKeyDown={handleTabKeyDown}
        className="flex flex-wrap gap-2 border-b pb-3"
      >
        <button
          id="detection-tab-legacy"
          ref={(el) => {
            tabButtonRefs.current.legacy = el
          }}
          type="button"
          role="tab"
          aria-selected={activeTab === "legacy"}
          aria-controls="detection-tabpanel-legacy"
          onClick={() => setActiveTab("legacy")}
          className={`rounded-md border px-3 py-1.5 text-xs font-medium transition-colors ${
            activeTab === "legacy"
              ? "border-primary bg-primary/15 text-primary"
              : "border-border bg-muted/20 text-muted-foreground hover:text-foreground"
          }`}
        >
          Deterministic Detections (Day 28–29)
        </button>
        <button
          id="detection-tab-results"
          ref={(el) => {
            tabButtonRefs.current.results = el
          }}
          type="button"
          role="tab"
          aria-selected={activeTab === "results"}
          aria-controls="detection-tabpanel-results"
          onClick={() => setActiveTab("results")}
          className={`rounded-md border px-3 py-1.5 text-xs font-medium transition-colors ${
            activeTab === "results"
              ? "border-primary bg-primary/15 text-primary"
              : "border-border bg-muted/20 text-muted-foreground hover:text-foreground"
          }`}
        >
          Per-Event Results (Sigma / ML)
        </button>
        <button
          id="detection-tab-sigma"
          ref={(el) => {
            tabButtonRefs.current.sigma = el
          }}
          type="button"
          role="tab"
          aria-selected={activeTab === "sigma"}
          aria-controls="detection-tabpanel-sigma"
          onClick={() => setActiveTab("sigma")}
          className={`rounded-md border px-3 py-1.5 text-xs font-medium transition-colors ${
            activeTab === "sigma"
              ? "border-primary bg-primary/15 text-primary"
              : "border-border bg-muted/20 text-muted-foreground hover:text-foreground"
          }`}
        >
          Sigma Rule Catalog &amp; Status
        </button>
      </div>

      {activeTab === "results" && (
        <div
          id="detection-tabpanel-results"
          role="tabpanel"
          aria-labelledby="detection-tab-results"
          className="space-y-6"
        >
          {selectedResultId ? (
            <DetectionResultDetailPanel
              result={selectedResult}
              isLoading={isResultDetailLoading}
              error={resultDetailError}
              errorCorrelationId={resultDetailErrorCorrelationId}
              onBack={handleBackToResults}
              onRetry={() => {
                if (selectedResultId) {
                  void loadDetectionResultDetail(selectedResultId)
                }
              }}
            />
          ) : (
            <DetectionResultsPanel
              selectedResultId={selectedResultId}
              initialFilters={resultsFilters}
              onFiltersChange={setResultsFilters}
              onSelectResult={(item) => {
                void loadDetectionResultDetail(item.detection_id)
              }}
            />
          )}
        </div>
      )}

      {activeTab === "sigma" && (
        <div
          id="detection-tabpanel-sigma"
          role="tabpanel"
          aria-labelledby="detection-tab-sigma"
        >
          <SigmaCatalogPanel initialRuleId={initialUrlState?.rule_id ?? null} />
        </div>
      )}

      {activeTab === "legacy" && (
        <div
          id="detection-tabpanel-legacy"
          role="tabpanel"
          aria-labelledby="detection-tab-legacy"
          className="space-y-6"
        >
          <div
            role="note"
            aria-label="Deterministic detection scope notice"
            className="flex items-start gap-2.5 rounded-lg border border-blue-500/30 bg-blue-500/5 px-4 py-3 text-xs text-muted-foreground"
          >
            <Info className="mt-0.5 h-4 w-4 shrink-0 text-blue-400" aria-hidden="true" />
            <p>
              <span className="font-medium text-foreground">Deterministic rule matches only:</span>{" "}
              Findings shown here are produced by deterministic backend rules over persisted normalized
              events. They represent matched telemetry patterns rather than confirmed compromise or
              AI-assisted investigation verdicts.
            </p>
          </div>

      {/* Summary KPI Cards */}
      <section
        aria-label="Detection summary metrics"
        className="grid gap-4 sm:grid-cols-2 lg:grid-cols-5"
      >
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">Total Detections</CardTitle>
            <ShieldAlert className="h-4 w-4 text-muted-foreground" aria-hidden="true" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold" data-testid="kpi-total-detections">
              {kpiMetrics.available && kpiMetrics.total !== null ? kpiMetrics.total : "—"}
            </div>
            <p className="text-xs text-muted-foreground">
              {kpiMetrics.available
                ? "Total persisted matches for current query"
                : pageMetricCaption}
            </p>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">Open</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold text-amber-400" data-testid="kpi-open-detections">
              {kpiMetrics.available && kpiMetrics.openCount !== null ? kpiMetrics.openCount : "—"}
            </div>
            <p className="text-xs text-muted-foreground">{pageMetricCaption}</p>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">Acknowledged</CardTitle>
          </CardHeader>
          <CardContent>
            <div
              className="text-2xl font-bold text-blue-400"
              data-testid="kpi-acknowledged-detections"
            >
              {kpiMetrics.available && kpiMetrics.acknowledged !== null
                ? kpiMetrics.acknowledged
                : "—"}
            </div>
            <p className="text-xs text-muted-foreground">{pageMetricCaption}</p>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">Closed</CardTitle>
          </CardHeader>
          <CardContent>
            <div
              className="text-2xl font-bold text-emerald-400"
              data-testid="kpi-closed-detections"
            >
              {kpiMetrics.available && kpiMetrics.closed !== null ? kpiMetrics.closed : "—"}
            </div>
            <p className="text-xs text-muted-foreground">{pageMetricCaption}</p>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">False Positive</CardTitle>
          </CardHeader>
          <CardContent>
            <div
              className="text-2xl font-bold text-slate-300"
              data-testid="kpi-false-positive-detections"
            >
              {kpiMetrics.available && kpiMetrics.falsePositive !== null
                ? kpiMetrics.falsePositive
                : "—"}
            </div>
            <p className="text-xs text-muted-foreground">{pageMetricCaption}</p>
          </CardContent>
        </Card>
      </section>

      {/* Severity Distribution Strip */}
      <Card aria-label="Severity distribution summary">
        <CardHeader className="py-3">
          <div className="flex flex-col gap-1 sm:flex-row sm:items-center sm:justify-between">
            <CardTitle className="text-sm font-medium">Severity Distribution</CardTitle>
            <CardDescription className="text-xs">
              {kpiMetrics.available && kpiMetrics.isPartialPage
                ? `Current page breakdown (${kpiMetrics.loadedCount} of ${kpiMetrics.total} total detections)`
                : "Derived from loaded backend detection items"}
            </CardDescription>
          </div>
        </CardHeader>
        <CardContent className="pb-4 pt-0">
          <div className="grid grid-cols-2 gap-2 sm:grid-cols-5">
            {([5, 4, 3, 2, 1] as const).map((sev) => {
              const level = mapDetectionSeverityLevel(sev)
              const count = kpiMetrics.severityCounts[sev]
              return (
                <div
                  key={sev}
                  className="flex items-center justify-between rounded-md border bg-muted/20 px-3 py-2"
                >
                  {level ? <SeverityBadge level={level} /> : <span className="text-xs">{sev}</span>}
                  <span
                    className="font-mono text-sm font-semibold text-foreground"
                    data-testid={`severity-dist-${sev}`}
                  >
                    {kpiMetrics.available && count !== null ? count : "—"}
                  </span>
                </div>
              )
            })}
          </div>
        </CardContent>
      </Card>

      {selectedDetectionId ? (
        <DetectionDetailPanel
          detection={selectedDetection}
          isLoading={isDetailLoading}
          error={detailError}
          errorCorrelationId={detailErrorCorrelationId}
          detailRefreshWarning={detailRefreshWarning}
          detailRefreshWarningCorrelationId={detailRefreshWarningCorrelationId}
          history={selectedHistory}
          isHistoryLoading={isHistoryLoading}
          historyError={historyError}
          historyErrorCorrelationId={historyErrorCorrelationId}
          historyTotal={historyPagination.total}
          historyLimit={historyPagination.limit}
          historyOffset={historyPagination.offset}
          historyHasMore={historyPagination.hasMore}
          onBack={handleBackToDetections}
          onRetry={() => {
            if (selectedDetectionId) {
              void loadDetectionDetailOnly(
                selectedDetectionId,
                selectedDetection?.detection_id === selectedDetectionId
              )
            }
          }}
          onRetryHistory={() => {
            if (selectedDetectionId) {
              const cur = historyPaginationRef.current
              void loadDetectionHistory(selectedDetectionId, false, cur.offset, cur.limit)
            }
          }}
          onHistoryPageChange={(nextOffset) => {
            if (selectedDetectionId) {
              const cur = historyPaginationRef.current
              void loadDetectionHistory(selectedDetectionId, false, nextOffset, cur.limit)
            }
          }}
          onSubmitStatusUpdate={handleSubmitStatusUpdate}
          isUpdatingLifecycle={Boolean(updatingIds[selectedDetectionId])}
          lifecycleError={activeLifecycleError}
          lifecycleSuccessMessage={activeLifecycleSuccess}
          onClearLifecycleFeedback={handleClearLifecycleFeedback}
          onRefreshLifecycle={handleRefreshSelectedDetailAndHistory}
        />
      ) : (
        <div className="space-y-6">
          <DetectionEvaluateControl
            rules={rules}
            onEvaluationComplete={handleEvaluationComplete}
          />

          <DetectionList
            refreshTrigger={listRefreshTrigger}
            selectedDetectionId={selectedDetectionId}
            rules={rules}
            initialFilters={listFilters}
            onFiltersChange={setListFilters}
            onSelectDetection={handleSelectDetection}
            onListStateChange={handleListStateChange}
          />

          <DetectionRulesPanel
            rules={rules}
            isLoading={isLoadingRules}
            error={rulesError}
            errorCorrelationId={rulesErrorCorrelationId}
            enabledOnly={enabledOnlyRules}
            onToggleEnabledOnly={handleToggleEnabledOnly}
            onRefresh={handleRefreshRules}
          />
        </div>
      )}
        </div>
      )}
    </PageContainer>
  )
}
