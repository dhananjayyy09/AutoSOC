"use client"

import * as React from "react"
import Link from "next/link"
import {
  AlertCircle,
  CheckCircle2,
  Clock,
  Info,
  PauseCircle,
  RefreshCw,
  Server,
  ServerOff,
  ShieldAlert,
} from "lucide-react"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { EmptyState } from "@/components/ui/empty-state"
import { LoadingState } from "@/components/ui/loading-state"
import { StatusIndicator } from "@/components/ui/status-indicator"
import { useAuth } from "@/features/auth"
import {
  AGENTS_REGISTRY_ENDPOINT_PROVISIONAL,
  classifyAgentHttpError,
  fetchRegisteredAgentsProvisional,
  type ClassifiedAgentUiError,
} from "@/lib/agents-api"
import { isAbortError } from "@/lib/api"
import { cn } from "@/lib/utils"
import type {
  AgentsRegistryFetchResult,
  RegisteredAgentOperationalStatus,
} from "@/types"

interface AgentsRegistryPanelProps {
  endpoint?: string
  compact?: boolean
  returnPath?: "/agents" | "/investigations"
  fetcher?: (signal?: AbortSignal) => Promise<AgentsRegistryFetchResult>
  onRegistryChange?: (result: AgentsRegistryFetchResult | null) => void
}

interface AgentStatusVisual {
  label: string
  indicator: "online" | "warning" | "offline"
  badgeClass: string
  Icon: React.ComponentType<{ className?: string }>
}

const AGENT_STATUS_META: Record<RegisteredAgentOperationalStatus, AgentStatusVisual> = {
  available: {
    label: "Available",
    indicator: "online",
    badgeClass: "border-emerald-500/40 bg-emerald-500/10 text-emerald-300",
    Icon: CheckCircle2,
  },
  busy: {
    label: "Running / Busy",
    indicator: "warning",
    badgeClass: "border-sky-500/40 bg-sky-500/10 text-sky-300",
    Icon: Clock,
  },
  degraded: {
    label: "Degraded",
    indicator: "warning",
    badgeClass: "border-amber-500/40 bg-amber-500/10 text-amber-300",
    Icon: AlertCircle,
  },
  unavailable: {
    label: "Unavailable",
    indicator: "offline",
    badgeClass: "border-amber-500/40 bg-amber-500/10 text-amber-300",
    Icon: ServerOff,
  },
  disabled: {
    label: "Disabled",
    indicator: "offline",
    badgeClass: "border-slate-500/40 bg-slate-500/10 text-slate-300",
    Icon: PauseCircle,
  },
  unknown: {
    label: "Unknown",
    indicator: "offline",
    badgeClass: "border-slate-500/40 bg-slate-500/10 text-slate-300",
    Icon: Info,
  },
}

interface ScopedRegistryState {
  scopeKey: string
  completedTick: number
  result: AgentsRegistryFetchResult | null
  error: ClassifiedAgentUiError | null
}

function initialRegistryState(scopeKey: string): ScopedRegistryState {
  return {
    scopeKey,
    completedTick: -1,
    result: null,
    error: null,
  }
}

export function AgentsRegistryPanel({
  endpoint = AGENTS_REGISTRY_ENDPOINT_PROVISIONAL,
  compact = false,
  returnPath = "/agents",
  fetcher,
  onRegistryChange,
}: AgentsRegistryPanelProps) {
  const { user, status: authStatus, lastUnauthenticatedReason } = useAuth()
  const scopeKey = `${authStatus}:${user?.user_id ?? "anon"}:${user?.tenant_id ?? "none"}`
  const [prevScopeKey, setPrevScopeKey] = React.useState(scopeKey)
  const [state, setState] = React.useState<ScopedRegistryState>(() =>
    initialRegistryState(scopeKey)
  )
  const [refreshTick, setRefreshTick] = React.useState(0)

  if (scopeKey !== prevScopeKey) {
    setPrevScopeKey(scopeKey)
    setState(initialRegistryState(scopeKey))
  }

  const isMountedRef = React.useRef(true)
  const latestScopeRef = React.useRef(scopeKey)
  const reqSeqRef = React.useRef(0)
  const abortRef = React.useRef<AbortController | null>(null)
  const onRegistryChangeRef = React.useRef(onRegistryChange)
  const fetcherRef = React.useRef(fetcher)

  React.useEffect(() => {
    latestScopeRef.current = scopeKey
  }, [scopeKey])

  React.useEffect(() => {
    onRegistryChangeRef.current = onRegistryChange
  }, [onRegistryChange])

  React.useEffect(() => {
    fetcherRef.current = fetcher
  }, [fetcher])

  React.useEffect(() => {
    isMountedRef.current = true
    return () => {
      isMountedRef.current = false
      abortRef.current?.abort()
      abortRef.current = null
    }
  }, [])

  React.useEffect(() => {
    abortRef.current?.abort()
    const controller = new AbortController()
    abortRef.current = controller
    const seq = ++reqSeqRef.current
    const activeScope = scopeKey
    const activeTick = refreshTick

    const run = async () => {
      try {
        const res = fetcherRef.current
          ? await fetcherRef.current(controller.signal)
          : await fetchRegisteredAgentsProvisional(endpoint, { signal: controller.signal })
        if (
          !isMountedRef.current ||
          controller.signal.aborted ||
          reqSeqRef.current !== seq ||
          latestScopeRef.current !== activeScope
        ) {
          return
        }
        setState({
          scopeKey: activeScope,
          completedTick: activeTick,
          result: res,
          error: null,
        })
        onRegistryChangeRef.current?.(res)
      } catch (err) {
        if (
          !isMountedRef.current ||
          controller.signal.aborted ||
          isAbortError(err) ||
          reqSeqRef.current !== seq ||
          latestScopeRef.current !== activeScope
        ) {
          return
        }
        const classified = classifyAgentHttpError(
          err,
          "Unable to load registered security agents.",
          lastUnauthenticatedReason === "session_expired"
        )
        setState({
          scopeKey: activeScope,
          completedTick: activeTick,
          result: null,
          error: classified,
        })
        onRegistryChangeRef.current?.(null)
      }
    }

    void run()
    return () => {
      controller.abort()
    }
  }, [scopeKey, endpoint, refreshTick, lastUnauthenticatedReason])

  const scoped = state.scopeKey === scopeKey ? state : initialRegistryState(scopeKey)
  const isLoading = scoped.completedTick !== refreshTick
  const loginHref =
    scoped.error?.kind === "session_expired"
      ? `/login?next=${encodeURIComponent(returnPath)}&reason=session_expired`
      : `/login?next=${encodeURIComponent(returnPath)}`

  return (
    <Card aria-label="Registered security agents status" className="min-w-0">
      <CardHeader className="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
        <div className="min-w-0 space-y-1">
          <CardTitle className="flex flex-wrap items-center gap-2 text-base">
            <Server className="h-4 w-4 shrink-0 text-primary" aria-hidden="true" />
            <span>Registered Security Specialist Agents</span>
            <Badge variant="outline" className="font-mono text-[10px]">
              Advisory Only · No Action Auth
            </Badge>
          </CardTitle>
          <CardDescription className="break-words text-xs">
            Displays registered agents and operational states strictly as reported by the backend
            orchestration API.
          </CardDescription>
        </div>
        <Button
          type="button"
          variant="outline"
          size="sm"
          disabled={isLoading}
          onClick={() => setRefreshTick((t) => t + 1)}
          className="shrink-0"
        >
          <RefreshCw
            className={cn("mr-1.5 h-3.5 w-3.5", isLoading && "animate-spin")}
            aria-hidden="true"
          />
          <span>Refresh Agents</span>
        </Button>
      </CardHeader>

      <CardContent className="min-w-0 space-y-4">
        {isLoading && <LoadingState text="Checking registered security agents…" />}

        {!isLoading && scoped.error && (
          <div
            role="alert"
            aria-live="assertive"
            aria-atomic="true"
            className="space-y-2 rounded-md border border-destructive/40 bg-destructive/10 p-3 text-xs"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 font-semibold text-destructive">
                <ShieldAlert className="h-4 w-4 shrink-0" aria-hidden="true" />
                <span>{scoped.error.title}</span>
              </div>
              {scoped.error.httpStatus && (
                <Badge variant="outline" className="font-mono text-[10px]">
                  HTTP {scoped.error.httpStatus}
                </Badge>
              )}
            </div>
            <p className="break-words text-foreground/90">{scoped.error.message}</p>
            {(scoped.error.correlationId ||
              (scoped.error.kind === "rate_limited" &&
                typeof scoped.error.retryAfterSeconds === "number")) && (
              <div className="flex flex-wrap items-center gap-2 font-mono text-[10px] text-muted-foreground">
                {scoped.error.correlationId && (
                  <span>correlation: {scoped.error.correlationId}</span>
                )}
                {scoped.error.kind === "rate_limited" &&
                  typeof scoped.error.retryAfterSeconds === "number" && (
                    <span>retry-after: {scoped.error.retryAfterSeconds}s</span>
                  )}
              </div>
            )}
            <div className="flex flex-wrap items-center gap-2 pt-1">
              {scoped.error.requiresSignIn && (
                <Link
                  href={loginHref}
                  className="inline-flex h-8 items-center rounded-md bg-primary px-3 text-xs font-medium text-primary-foreground hover:bg-primary/90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                >
                  {scoped.error.kind === "session_expired" ? "Sign In Again" : "Sign In"}
                </Link>
              )}
              {scoped.error.retryable && (
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={() => setRefreshTick((t) => t + 1)}
                >
                  Retry Registry Check
                </Button>
              )}
            </div>
          </div>
        )}

        {!isLoading && !scoped.error && scoped.result && !scoped.result.supported && (
          <div
            role="status"
            aria-live="polite"
            className="space-y-2 rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-200"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 font-semibold">
                <Info className="h-4 w-4 shrink-0" aria-hidden="true" />
                <span>
                  Multi-Agent Registry Endpoint Pending (HTTP {scoped.result.httpStatus})
                </span>
              </div>
              <Badge variant="outline" className="border-amber-500/40 font-mono text-[10px] text-amber-200">
                Provisional Contract
              </Badge>
            </div>
            <p className="break-words text-amber-100/90">
              Backend route <code className="font-mono">{endpoint}</code> is not mounted yet.
              Registered specialist agent states will render automatically once DJ&apos;s Phase 5
              orchestration API is verified and enabled. Zero placeholder or fabricated agent
              statuses are displayed.
            </p>
          </div>
        )}

        {!isLoading &&
          !scoped.error &&
          scoped.result?.supported &&
          scoped.result.error && (
            <div
              role="alert"
              aria-live="assertive"
              aria-atomic="true"
              className="space-y-2 rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-200"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 font-semibold">
                  <ServerOff className="h-4 w-4 shrink-0" aria-hidden="true" />
                  <span>
                    {scoped.result.httpStatus === 504
                      ? "Agent Registry Timed Out (HTTP 504)"
                      : "Agent Registry Unavailable (HTTP 503)"}
                  </span>
                </div>
                <Badge variant="outline" className="font-mono text-[10px]">
                  {scoped.result.error.category}
                </Badge>
              </div>
              <p className="break-words">{scoped.result.error.message}</p>
              {scoped.result.error.retryable && (
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={() => setRefreshTick((t) => t + 1)}
                >
                  Retry Registry Check
                </Button>
              )}
            </div>
          )}

        {!isLoading &&
          !scoped.error &&
          scoped.result?.supported &&
          !scoped.result.error &&
          scoped.result.agents.length === 0 && (
            <EmptyState
              title="No registered agents returned"
              description={
                scoped.result.message ??
                "The backend multi-agent registry responded with zero active specialist agents."
              }
            />
          )}

        {!isLoading &&
          !scoped.error &&
          scoped.result?.supported &&
          !scoped.result.error &&
          scoped.result.agents.length > 0 && (
            <div className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
                <span>
                  Backend reported{" "}
                  <strong className="text-foreground">{scoped.result.agents.length}</strong>{" "}
                  registered specialist agent(s).
                </span>
                {(scoped.result.checked_at || scoped.result.correlation_id) && (
                  <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
                    {scoped.result.checked_at && <span>Checked: {scoped.result.checked_at}</span>}
                    {scoped.result.correlation_id && (
                      <span>· correlation: {scoped.result.correlation_id}</span>
                    )}
                  </div>
                )}
              </div>

              <div
                className={cn(
                  "grid gap-3",
                  compact ? "grid-cols-1 sm:grid-cols-2 lg:grid-cols-3" : "grid-cols-1 md:grid-cols-2 lg:grid-cols-3"
                )}
              >
                {scoped.result.agents.map((agent) => {
                  const visual = AGENT_STATUS_META[agent.status] ?? AGENT_STATUS_META.unknown
                  const StatusIcon = visual.Icon
                  return (
                    <div
                      key={agent.agent_id}
                      className="min-w-0 space-y-2 rounded-md border border-border bg-card/60 p-3 text-xs"
                    >
                      <div className="flex flex-wrap items-start justify-between gap-2">
                        <div className="min-w-0 flex-1 space-y-0.5">
                          <div className="break-words font-semibold text-foreground">
                            {agent.display_name}
                          </div>
                          <div className="break-all font-mono text-[11px] text-muted-foreground">
                            {agent.agent_id}
                          </div>
                        </div>
                        <Badge
                          variant="outline"
                          className={cn("inline-flex shrink-0 items-center gap-1 text-[10px]", visual.badgeClass)}
                        >
                          <StatusIcon className="h-3 w-3 shrink-0" aria-hidden="true" />
                          <span>{visual.label}</span>
                        </Badge>
                      </div>

                      <div className="flex flex-wrap items-center gap-1.5">
                        <StatusIndicator
                          status={visual.indicator}
                          aria-label={`Status: ${visual.label}`}
                        />
                        <Badge variant="secondary" className="font-mono text-[10px]">
                          task: {agent.supported_task_type}
                        </Badge>
                      </div>

                      {(agent.default_timeout_seconds !== null ||
                        agent.max_timeout_seconds !== null) && (
                        <div className="font-mono text-[11px] text-muted-foreground">
                          Timeout:{" "}
                          {agent.default_timeout_seconds !== null
                            ? `${agent.default_timeout_seconds}s default`
                            : "—"}
                          {agent.max_timeout_seconds !== null
                            ? ` / ${agent.max_timeout_seconds}s max`
                            : ""}
                        </div>
                      )}

                      {agent.diagnostic_message && (
                        <p className="break-words text-[11px] text-muted-foreground">
                          {agent.diagnostic_message}
                        </p>
                      )}
                    </div>
                  )
                })}
              </div>
            </div>
          )}
      </CardContent>
    </Card>
  )
}
