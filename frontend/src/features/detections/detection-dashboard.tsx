"use client"

import * as React from "react"
import { Info, ShieldAlert } from "lucide-react"
import { PageContainer } from "@/components/layout/page-container"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { SeverityBadge } from "@/components/ui/severity-badge"
import { DetectionList, type DetectionListSnapshot } from "./detection-list"
import { DetectionDetailPanel } from "./detection-detail-panel"
import { DetectionRulesPanel } from "./detection-rules-panel"
import { DetectionEvaluateControl } from "./detection-evaluate-control"
import { mapDetectionSeverityLevel } from "./detection-status-badge"
import {
  ApiError,
  fetchDetectionById,
  fetchDetectionLifecycleHistory,
  fetchDetectionRules,
} from "@/lib/api"
import { classifyApiFailure } from "@/hooks/error-classification"
import type {
  DetectionLifecycleHistoryEntry,
  DetectionResponse,
  DetectionRuleSummary,
} from "@/types"

const INITIAL_LIST_SNAPSHOT: DetectionListSnapshot = {
  result: null,
  isLoading: true,
  isRefreshing: false,
  error: null,
}

export function DetectionDashboard() {
  const [listSnapshot, setListSnapshot] = React.useState<DetectionListSnapshot>(INITIAL_LIST_SNAPSHOT)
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

  const [selectedHistory, setSelectedHistory] = React.useState<DetectionLifecycleHistoryEntry[]>([])
  const [isHistoryLoading, setIsHistoryLoading] = React.useState(false)
  const [historyError, setHistoryError] = React.useState<string | null>(null)
  const [historyErrorCorrelationId, setHistoryErrorCorrelationId] = React.useState<string | null>(
    null
  )

  const isMountedRef = React.useRef(true)
  const rulesRequestCounterRef = React.useRef(0)
  const detailRequestCounterRef = React.useRef(0)
  const historyRequestCounterRef = React.useRef(0)

  React.useEffect(() => {
    isMountedRef.current = true
    return () => {
      isMountedRef.current = false
    }
  }, [])

  React.useEffect(() => {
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
  }, [enabledOnlyRules, rulesRefreshTick])

  const loadDetectionHistory = React.useCallback(async (detectionId: string, clearFirst = true) => {
    const requestId = ++historyRequestCounterRef.current
    if (clearFirst) {
      setSelectedHistory([])
    }
    setIsHistoryLoading(true)
    setHistoryError(null)
    setHistoryErrorCorrelationId(null)

    try {
      const historyRes = await fetchDetectionLifecycleHistory(detectionId)
      if (!isMountedRef.current || historyRequestCounterRef.current !== requestId) return
      setSelectedHistory(historyRes.items)
    } catch (err) {
      if (!isMountedRef.current || historyRequestCounterRef.current !== requestId) return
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
      if (isMountedRef.current && historyRequestCounterRef.current === requestId) {
        setIsHistoryLoading(false)
      }
    }
  }, [])

  const loadDetectionDetailOnly = React.useCallback(
    async (detectionId: string, preserveCurrent = false) => {
      const requestId = ++detailRequestCounterRef.current
      setSelectedDetectionId(detectionId)
      if (!preserveCurrent) {
        setSelectedDetection(null)
        setIsDetailLoading(true)
      }
      setDetailError(null)
      setDetailErrorCorrelationId(null)

      try {
        const detail = await fetchDetectionById(detectionId)
        if (!isMountedRef.current || detailRequestCounterRef.current !== requestId) return
        setSelectedDetection(detail)
      } catch (err) {
        if (!isMountedRef.current || detailRequestCounterRef.current !== requestId) return
        const classified = classifyApiFailure(err, "Unable to load detection finding detail.")
        if (err instanceof ApiError && err.status === 404) {
          setSelectedDetection(null)
          setDetailError(
            "Detection finding not found (HTTP 404). The requested detection ID does not exist in persisted records."
          )
        } else if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
          setDetailError("Authorization required to view this detection finding.")
        } else if (classified.category === "network") {
          setDetailError("Unable to reach the backend detection detail endpoint.")
        } else {
          setDetailError(classified.userMessage)
        }
        setDetailErrorCorrelationId(classified.correlationId ?? null)
      } finally {
        if (isMountedRef.current && detailRequestCounterRef.current === requestId) {
          setIsDetailLoading(false)
        }
      }
    },
    []
  )

  const loadDetectionDetail = React.useCallback(
    async (detectionId: string) => {
      await Promise.all([
        loadDetectionDetailOnly(detectionId, false),
        loadDetectionHistory(detectionId, true),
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

  const handleStatusUpdated = React.useCallback(
    async (updatedDetection: DetectionResponse) => {
      setListRefreshTrigger((prev) => prev + 1)
      await Promise.all([
        loadDetectionDetailOnly(updatedDetection.detection_id, true),
        loadDetectionHistory(updatedDetection.detection_id, false),
      ])
    },
    [loadDetectionDetailOnly, loadDetectionHistory]
  )

  const handleBackToDetections = React.useCallback(() => {
    detailRequestCounterRef.current += 1
    historyRequestCounterRef.current += 1
    setSelectedDetectionId(null)
    setSelectedDetection(null)
    setIsDetailLoading(false)
    setDetailError(null)
    setDetailErrorCorrelationId(null)
    setSelectedHistory([])
    setIsHistoryLoading(false)
    setHistoryError(null)
    setHistoryErrorCorrelationId(null)
  }, [])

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

  return (
    <PageContainer
      title="Deterministic Detections"
      description="Inspect persisted deterministic detection findings, manage analyst triage lifecycle states, review registered rules, and run controlled evaluation."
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
          history={selectedHistory}
          isHistoryLoading={isHistoryLoading}
          historyError={historyError}
          historyErrorCorrelationId={historyErrorCorrelationId}
          onBack={handleBackToDetections}
          onRetry={() => {
            if (selectedDetectionId) {
              void loadDetectionDetailOnly(selectedDetectionId, false)
            }
          }}
          onRetryHistory={() => {
            if (selectedDetectionId) {
              void loadDetectionHistory(selectedDetectionId, false)
            }
          }}
          onStatusUpdated={handleStatusUpdated}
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
    </PageContainer>
  )
}
