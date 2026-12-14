"use client"

import * as React from "react"
import Link from "next/link"
import { Activity, AlertCircle, Bell, ExternalLink, Radio, RefreshCw, ShieldAlert } from "lucide-react"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import { SeverityBadge } from "@/components/ui/severity-badge"
import { EmptyState } from "@/components/ui/empty-state"
import { AlertStatusBadge, formatAlertUtcTimestamp, mapAlertSeverityToLevel } from "@/features/alerts/alert-status-badge"
import { useAuth } from "@/features/auth"
import { useRealtimeAlerts } from "@/hooks/use-realtime-alerts"
import { classifyApiFailure } from "@/hooks/error-classification"
import { ApiError, fetchPipelineStatsProvisional } from "@/lib/api"
import type { AuthSessionStatus, PipelineStatsResponse } from "@/types"

interface PipelineStatsPanelProps {
  enableLiveAlerts?: boolean
}

export function PipelineStatsPanel({ enableLiveAlerts = true }: PipelineStatsPanelProps) {
  const { user, status: authStatus } = useAuth()
  const [stats, setStats] = React.useState<PipelineStatsResponse | null>(null)
  const [isLoading, setIsLoading] = React.useState(true)
  const [error, setError] = React.useState<string | null>(null)
  const [errorHttpStatus, setErrorHttpStatus] = React.useState<number | null>(null)
  const [isUnmountedEndpoint, setIsUnmountedEndpoint] = React.useState(false)
  const [refreshTick, setRefreshTick] = React.useState(0)
  const isMountedRef = React.useRef(true)
  const reqSeqRef = React.useRef(0)

  const realtime = useRealtimeAlerts({
    enabled: enableLiveAlerts,
    baseIntervalMs: 10_000,
    filters: { sort_by: "created_at", sort_order: "desc" },
  })

  const resetRealtimeRef = React.useRef(realtime.resetCursor)
  React.useEffect(() => {
    resetRealtimeRef.current = realtime.resetCursor
  }, [realtime.resetCursor])

  const prevIdentityRef = React.useRef<{
    authStatus: AuthSessionStatus
    userId: string | null
    tenantId: string | null
  }>({
    authStatus,
    userId: user?.user_id ?? null,
    tenantId: user?.tenant_id ?? null,
  })
  React.useEffect(() => {
    const prev = prevIdentityRef.current
    const nextUserId = user?.user_id ?? null
    const nextTenantId = user?.tenant_id ?? null
    const loggedOut =
      prev.authStatus === "authenticated" && authStatus === "unauthenticated"
    const switchedIdentity =
      prev.userId !== nextUserId || prev.tenantId !== nextTenantId

    prevIdentityRef.current = {
      authStatus,
      userId: nextUserId,
      tenantId: nextTenantId,
    }

    if (loggedOut || (switchedIdentity && (prev.userId !== null || nextUserId !== null))) {
      setStats(null)
      setError(null)
      setErrorHttpStatus(null)
      resetRealtimeRef.current()
    }
  }, [authStatus, user?.user_id, user?.tenant_id])

  React.useEffect(() => {
    isMountedRef.current = true
    return () => {
      isMountedRef.current = false
    }
  }, [])

  React.useEffect(() => {
    const controller = new AbortController()
    const seq = ++reqSeqRef.current

    fetchPipelineStatsProvisional({ signal: controller.signal })
      .then((res) => {
        if (controller.signal.aborted || !isMountedRef.current || reqSeqRef.current !== seq) return
        setStats(res)
        setError(null)
        setErrorHttpStatus(null)
        setIsUnmountedEndpoint(false)
      })
      .catch((err) => {
        if (controller.signal.aborted || !isMountedRef.current || reqSeqRef.current !== seq) return
        setStats(null)
        setErrorHttpStatus(err instanceof ApiError ? err.status : null)
        if (err instanceof ApiError && err.status === 404) {
          setIsUnmountedEndpoint(true)
          setError("Pipeline stats endpoint (/api/v1/stats/pipeline) is not mounted on backend yet (HTTP 404).")
          return
        }
        setIsUnmountedEndpoint(false)
        if (err instanceof ApiError && err.status === 401) {
          setError("Authentication required (HTTP 401): sign in to load live pipeline statistics.")
          return
        }
        if (err instanceof ApiError && err.status === 403) {
          setError("Access denied (HTTP 403): your current role cannot view pipeline statistics.")
          return
        }
        const classified = classifyApiFailure(err, "Unable to fetch pipeline statistics.")
        setError(classified.userMessage)
      })
      .finally(() => {
        if (!controller.signal.aborted && isMountedRef.current && reqSeqRef.current === seq) {
          setIsLoading(false)
        }
      })

    return () => controller.abort()
  }, [refreshTick])

  const hasPopulatedTelemetry = Boolean(
    stats &&
      (typeof stats.raw_events_total === "number" ? stats.raw_events_total > 0 : false)
  )

  const recentAlerts = realtime.alerts.slice(0, 5)

  return (
    <div className="space-y-6">
      <Card aria-label="Pipeline telemetry statistics">
        <CardHeader className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <CardTitle className="flex items-center gap-2 text-base">
                <Activity className="h-4 w-4 text-primary" aria-hidden="true" />
                <span>Security Pipeline Overview</span>
              </CardTitle>
              {stats?.tenant_id && (
                <Badge variant="outline" className="font-mono text-[11px]">
                  tenant: {stats.tenant_id}
                </Badge>
              )}
            </div>
            <CardDescription>
              Operational counters from{" "}
              <code className="font-mono text-xs">/api/v1/stats/pipeline</code>. Values reflect only verified backend responses.
            </CardDescription>
          </div>
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={isLoading}
            onClick={() => {
              setIsLoading(true)
              setError(null)
              setRefreshTick((t) => t + 1)
            }}
            aria-label="Refresh pipeline statistics"
          >
            <RefreshCw className={`mr-1.5 h-3.5 w-3.5 ${isLoading ? "animate-spin" : ""}`} aria-hidden="true" />
            Refresh Stats
          </Button>
        </CardHeader>

        <CardContent className="space-y-4">
          {error && (
            <div
              role={isUnmountedEndpoint ? "status" : "alert"}
              className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border bg-muted/20 px-3 py-2.5 text-xs text-muted-foreground"
            >
              <div className="flex items-start gap-2">
                <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" aria-hidden="true" />
                <span>{error}</span>
              </div>
              {errorHttpStatus === 401 && (
                <Link
                  href="/login?next=%2Fdashboard"
                  className="font-medium text-primary hover:underline"
                >
                  Sign In
                </Link>
              )}
            </div>
          )}

          {stats && typeof stats.raw_events_total === "number" && (
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <div className="rounded-md border bg-muted/20 p-3">
                <div className="text-xs text-muted-foreground">Raw / Normalized</div>
                <div className="mt-1 font-mono text-lg font-semibold">
                  {stats.raw_events_total} / {stats.normalized_events_total ?? 0}
                </div>
              </div>
              <div className="rounded-md border bg-muted/20 p-3">
                <div className="text-xs text-muted-foreground">Detection Results</div>
                <div className="mt-1 font-mono text-lg font-semibold">
                  {stats.detection_results_total ?? 0}
                </div>
              </div>
              <div className="rounded-md border bg-muted/20 p-3">
                <div className="text-xs text-muted-foreground">Open / Total Alerts</div>
                <div className="mt-1 font-mono text-lg font-semibold">
                  {stats.open_alerts_total ?? 0} / {stats.alerts_total ?? 0}
                </div>
              </div>
              <div className="rounded-md border bg-muted/20 p-3">
                <div className="text-xs text-muted-foreground">Open / Total Incidents</div>
                <div className="mt-1 font-mono text-lg font-semibold">
                  {stats.open_incidents_total ?? 0} / {stats.incidents_total ?? 0}
                </div>
              </div>
            </div>
          )}

          {!hasPopulatedTelemetry && (
            <EmptyState
              title="No security events yet"
              description="System is initializing or no events have been ingested."
              className="h-[220px]"
            />
          )}
        </CardContent>
      </Card>

      {/* Recent Live Alerts Summary Card */}
      <Card aria-label="Recent alerts live feed">
        <CardHeader className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <CardTitle className="flex items-center gap-2 text-base">
                <Bell className="h-4 w-4 text-primary" aria-hidden="true" />
                <span>Recent Alerts Feed</span>
              </CardTitle>
              <Badge variant="outline" className="font-mono text-[11px]">
                <Radio className="mr-1 h-3 w-3" aria-hidden="true" />
                <span>{realtime.connectionState}</span>
              </Badge>
            </div>
            <CardDescription>
              Incremental polling preview (<code className="font-mono text-xs">/api/v1/alerts?since=</code>) linked to Alerts and Incidents.
            </CardDescription>
          </div>
          <div className="flex items-center gap-2">
            <Link
              href="/alerts"
              className="inline-flex items-center gap-1 text-xs font-medium text-primary hover:underline"
            >
              <span>Open Alerts</span>
              <ExternalLink className="h-3 w-3" aria-hidden="true" />
            </Link>
            <Link
              href="/incidents"
              className="inline-flex items-center gap-1 text-xs font-medium text-primary hover:underline"
            >
              <span>Open Incidents</span>
              <ExternalLink className="h-3 w-3" aria-hidden="true" />
            </Link>
          </div>
        </CardHeader>
        <CardContent className="space-y-3">
          {realtime.error && (
            <div
              role="status"
              className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border bg-muted/20 px-3 py-2 text-xs text-muted-foreground"
            >
              <span>{realtime.error}</span>
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => void realtime.pollNow()}
              >
                Retry
              </Button>
            </div>
          )}

          {recentAlerts.length === 0 ? (
            <p className="py-4 text-center text-xs text-muted-foreground">
              No live alerts received yet.
            </p>
          ) : (
            <ul className="divide-y rounded-md border">
              {recentAlerts.map((alert) => {
                const sevLevel = mapAlertSeverityToLevel(alert.severity)
                return (
                  <li
                    key={alert.alert_id}
                    className="flex flex-wrap items-center justify-between gap-2 px-3 py-2.5 text-xs"
                  >
                    <div className="min-w-0 space-y-0.5">
                      <Link
                        href={`/alerts?alertId=${encodeURIComponent(alert.alert_id)}`}
                        className="font-medium text-primary hover:underline break-words"
                      >
                        {alert.title || alert.rule_name}
                      </Link>
                      <div className="font-mono text-[11px] text-muted-foreground">
                        {alert.host} · {formatAlertUtcTimestamp(alert.last_seen)} · ×
                        {alert.detection_count}
                      </div>
                    </div>
                    <div className="flex items-center gap-1.5">
                      {sevLevel && <SeverityBadge level={sevLevel} />}
                      <AlertStatusBadge status={alert.status} />
                      {alert.incident_id && (
                        <Link
                          href={`/incidents?incidentId=${encodeURIComponent(alert.incident_id)}`}
                          className="inline-flex items-center gap-0.5 rounded border px-1.5 py-0.5 font-mono text-[11px] text-primary hover:underline"
                        >
                          <ShieldAlert className="h-3 w-3" aria-hidden="true" />
                          <span>Incident</span>
                        </Link>
                      )}
                    </div>
                  </li>
                )
              })}
            </ul>
          )}
        </CardContent>
      </Card>
    </div>
  )
}
