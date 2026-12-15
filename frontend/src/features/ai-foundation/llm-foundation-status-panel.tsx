"use client"

import * as React from "react"
import Link from "next/link"
import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  Cpu,
  Info,
  PauseCircle,
  RefreshCw,
  ServerOff,
  Settings2,
} from "lucide-react"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { ErrorState } from "@/components/ui/error-state"
import { LoadingState } from "@/components/ui/loading-state"
import { StatusIndicator } from "@/components/ui/status-indicator"
import { useAuth } from "@/features/auth"
import { classifyApiFailure } from "@/hooks/error-classification"
import {
  AI_PROVIDER_STATUS_ENDPOINT,
  ApiError,
  fetchLlmProviderStatus,
} from "@/lib/api"
import { cn } from "@/lib/utils"
import type {
  AiProviderOperationalState,
  LlmProviderStatusFetchResult,
} from "@/types"

interface LlmFoundationStatusPanelProps {
  /** Whether to fetch provider status once on mount (never polls in background). */
  autoFetch?: boolean
  endpoint?: string
  fetcher?: (signal?: AbortSignal) => Promise<LlmProviderStatusFetchResult>
  onStatusChange?: (result: LlmProviderStatusFetchResult | null) => void
}

interface StateMeta {
  label: string
  indicator: "online" | "warning" | "offline"
  badgeClass: string
  description: string
  Icon: React.ComponentType<{ className?: string }>
}

const LLM_STATE_META: Record<AiProviderOperationalState, StateMeta> = {
  ready: {
    label: "Ready",
    indicator: "online",
    badgeClass: "border-emerald-500/40 bg-emerald-500/10 text-emerald-300",
    description:
      "Local LLM runtime reachable per backend health check. Readiness does not imply automated incident analysis or autonomous action.",
    Icon: CheckCircle2,
  },
  disabled: {
    label: "Disabled",
    indicator: "offline",
    badgeClass: "border-slate-500/40 bg-slate-500/10 text-slate-300",
    description:
      "AI/LLM foundation integration is disabled in backend configuration (LLM_ENABLED=false).",
    Icon: PauseCircle,
  },
  unconfigured: {
    label: "Unconfigured",
    indicator: "offline",
    badgeClass: "border-slate-500/40 bg-slate-500/10 text-slate-300",
    description: "No local LLM provider or model identifier is configured on the backend.",
    Icon: Settings2,
  },
  unavailable: {
    label: "Unavailable",
    indicator: "warning",
    badgeClass: "border-amber-500/40 bg-amber-500/10 text-amber-300",
    description: "Configured LLM runtime is currently unreachable or degraded.",
    Icon: ServerOff,
  },
  error: {
    label: "Error",
    indicator: "offline",
    badgeClass: "border-red-500/40 bg-red-500/10 text-red-300",
    description:
      "Backend provider status check reported an operational or capability error.",
    Icon: AlertCircle,
  },
}

interface PanelErrorState {
  title: string
  message: string
  httpStatus: number | null
  correlationId?: string
}

interface ScopedStatusState {
  scopeKey: string
  completedTick: number
  result: LlmProviderStatusFetchResult | null
  panelError: PanelErrorState | null
}

function BoolStatusText({
  value,
  trueLabel = "Yes",
  falseLabel = "No",
}: {
  value: boolean | null | undefined
  trueLabel?: string
  falseLabel?: string
}) {
  if (value === true) {
    return <span className="text-emerald-300">{trueLabel}</span>
  }
  if (value === false) {
    return <span className="text-amber-300">{falseLabel}</span>
  }
  return <span className="text-muted-foreground">Not reported</span>
}

function mapStatusFailure(err: unknown): PanelErrorState {
  if (err instanceof ApiError) {
    if (err.status === 401) {
      return {
        title: "Authentication Required",
        message: "Sign in to inspect backend LLM provider readiness (HTTP 401).",
        httpStatus: 401,
        correlationId: err.correlationId,
      }
    }
    if (err.status === 403) {
      return {
        title: "Access Denied",
        message: "Your role does not permit inspecting LLM provider status (HTTP 403).",
        httpStatus: 403,
        correlationId: err.correlationId,
      }
    }
  }
  if (err instanceof Error && /Malformed response/i.test(err.message)) {
    return {
      title: "Invalid Provider Status Response",
      message: "Backend returned a malformed or unrecognizable LLM status payload.",
      httpStatus: null,
    }
  }
  const classified = classifyApiFailure(err, "Unable to fetch LLM provider operational status.")
  return {
    title:
      classified.category === "timeout"
        ? "Provider Status Request Timed Out"
        : "Unable to Check LLM Provider Status",
    message: classified.userMessage,
    httpStatus: classified.httpStatus ?? null,
    correlationId: classified.correlationId,
  }
}

export function LlmFoundationStatusPanel({
  autoFetch = true,
  endpoint = AI_PROVIDER_STATUS_ENDPOINT,
  fetcher,
  onStatusChange,
}: LlmFoundationStatusPanelProps) {
  const { user, status: authStatus } = useAuth()
  const scopeKey = `${authStatus}:${user?.user_id ?? "anon"}:${user?.tenant_id ?? "none"}`
  const [prevAuthStatus, setPrevAuthStatus] = React.useState(authStatus)
  const [signedOutAfterAuth, setSignedOutAfterAuth] = React.useState(false)
  if (authStatus !== prevAuthStatus) {
    setPrevAuthStatus(authStatus)
    if (authStatus === "authenticated") {
      setSignedOutAfterAuth(false)
    } else if (prevAuthStatus === "authenticated" && authStatus === "unauthenticated") {
      setSignedOutAfterAuth(true)
    }
  }

  const [refreshTick, setRefreshTick] = React.useState(0)
  const [manualFetchStarted, setManualFetchStarted] = React.useState(false)
  const [state, setState] = React.useState<ScopedStatusState>(() => ({
    scopeKey,
    completedTick: -1,
    result: null,
    panelError: null,
  }))

  const isMountedRef = React.useRef(true)
  const onStatusChangeRef = React.useRef(onStatusChange)
  React.useEffect(() => {
    onStatusChangeRef.current = onStatusChange
  }, [onStatusChange])

  React.useEffect(() => {
    isMountedRef.current = true
    return () => {
      isMountedRef.current = false
    }
  }, [])

  const shouldFetch = (autoFetch || manualFetchStarted) && !signedOutAfterAuth

  React.useEffect(() => {
    if (!shouldFetch) {
      onStatusChangeRef.current?.(null)
      return
    }

    const controller = new AbortController()
    const capturedScope = scopeKey
    const capturedTick = refreshTick

    Promise.resolve(
      fetcher
        ? fetcher(controller.signal)
        : fetchLlmProviderStatus(endpoint, { signal: controller.signal })
    )
      .then((next) => {
        if (controller.signal.aborted || !isMountedRef.current) return
        setState({
          scopeKey: capturedScope,
          completedTick: capturedTick,
          result: next,
          panelError: null,
        })
        onStatusChangeRef.current?.(next)
      })
      .catch((err) => {
        if (controller.signal.aborted || !isMountedRef.current) return
        setState({
          scopeKey: capturedScope,
          completedTick: capturedTick,
          result: null,
          panelError: mapStatusFailure(err),
        })
        onStatusChangeRef.current?.(null)
      })

    return () => controller.abort()
  }, [shouldFetch, scopeKey, refreshTick, endpoint, fetcher])

  const handleRefresh = () => {
    setManualFetchStarted(true)
    setRefreshTick((t) => t + 1)
  }

  const scoped = state.scopeKey === scopeKey ? state : null
  const result = scoped ? scoped.result : null
  const panelError = scoped ? scoped.panelError : null
  const isLoading = shouldFetch && (!scoped || scoped.completedTick !== refreshTick)

  const snapshot = result?.supported ? result.data : undefined
  const meta = snapshot ? LLM_STATE_META[snapshot.status] : null

  return (
    <Card className="w-full" aria-label="AI foundation provider status">
      <CardHeader className="pb-3">
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div className="space-y-1">
            <CardTitle className="flex items-center gap-2 text-base">
              <Cpu className="h-4 w-4 text-primary" aria-hidden="true" />
              <span>AI Foundation Provider Status</span>
            </CardTitle>
            <CardDescription className="text-xs">
              Backend-confirmed local LLM readiness from{" "}
              <code className="font-mono text-[11px]">{endpoint}</code>. Bounded manual check only; no automatic background polling or agent execution runs here.
            </CardDescription>
          </div>
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={handleRefresh}
            disabled={isLoading}
            aria-busy={isLoading}
            aria-label="Refresh LLM provider status"
            className="h-8 shrink-0 text-xs"
          >
            <RefreshCw
              className={cn("mr-1.5 h-3.5 w-3.5", isLoading && "animate-spin")}
              aria-hidden="true"
            />
            {isLoading ? "Checking..." : "Refresh Status"}
          </Button>
        </div>
      </CardHeader>

      <CardContent className="space-y-3">
        {!isLoading && !panelError && !result && (
          <div
            role="status"
            aria-label="LLM provider status idle"
            className="flex flex-wrap items-center justify-between gap-3 rounded-md border bg-muted/20 p-3 text-xs text-muted-foreground"
          >
            <span>LLM provider readiness has not been checked in this session.</span>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={handleRefresh}
              className="h-7 shrink-0 text-xs"
            >
              Check Provider Status
            </Button>
          </div>
        )}

        {isLoading && (
          <LoadingState text="Checking AI foundation provider status..." className="h-[150px]" />
        )}

        {!isLoading && panelError && (
          <div className="space-y-2">
            <ErrorState
              title={panelError.title}
              description={panelError.message}
              correlationId={panelError.correlationId}
              onRetry={handleRefresh}
              className="h-[150px]"
            />
            {panelError.httpStatus === 401 && (
              <div className="flex justify-center">
                <Link
                  href="/login?next=%2Fai-foundation"
                  className="text-xs font-medium text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                >
                  Sign In to Inspect AI Status
                </Link>
              </div>
            )}
          </div>
        )}

        {!isLoading && !panelError && result && !result.supported && (
          <div
            role="status"
            aria-label="LLM status endpoint unmounted"
            className="flex items-start gap-2.5 rounded-md border bg-muted/20 p-3 text-xs text-muted-foreground"
          >
            <Info className="mt-0.5 h-4 w-4 shrink-0 text-primary" aria-hidden="true" />
            <div className="space-y-0.5">
              <p className="font-medium text-foreground">
                LLM status endpoint not exposed by backend (HTTP {result.httpStatus})
              </p>
              <p>
                Provider availability will display once the backend exposes{" "}
                <code className="font-mono">{endpoint}</code>.
              </p>
            </div>
          </div>
        )}

        {!isLoading && !panelError && result?.supported && snapshot && meta && (
          <div
            role="status"
            aria-label={`LLM provider operational state: ${meta.label}`}
            className="space-y-3 rounded-md border bg-muted/20 p-3 text-xs"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <Badge
                  variant="outline"
                  className={cn("inline-flex items-center gap-1 text-[11px]", meta.badgeClass)}
                >
                  <meta.Icon className="h-3 w-3 shrink-0" aria-hidden="true" />
                  <span>{meta.label}</span>
                </Badge>
                <Badge variant="secondary" className="font-mono text-[11px]">
                  {snapshot.enabled ? "LLM Enabled" : "LLM Disabled"}
                </Badge>
                {snapshot.model_metadata?.is_embedding_only && (
                  <Badge
                    variant="outline"
                    className="border-amber-500/40 bg-amber-500/10 text-amber-300 text-[11px]"
                  >
                    <AlertTriangle className="mr-1 h-3 w-3" aria-hidden="true" />
                    Embedding-Only Model
                  </Badge>
                )}
              </div>
              <StatusIndicator status={meta.indicator} />
            </div>

            <p className="text-muted-foreground">{meta.description}</p>

            <dl className="grid grid-cols-1 gap-2 border-t pt-2.5 sm:grid-cols-2 lg:grid-cols-3">
              <div className="rounded border border-border/60 bg-background/60 px-2.5 py-1.5">
                <dt className="text-[11px] text-muted-foreground">Provider</dt>
                <dd className="font-mono text-foreground break-all">
                  {snapshot.provider || "—"}
                </dd>
              </div>
              <div className="rounded border border-border/60 bg-background/60 px-2.5 py-1.5">
                <dt className="text-[11px] text-muted-foreground">Configured Model</dt>
                <dd className="font-mono text-foreground break-all">
                  {snapshot.model || "Unconfigured"}
                </dd>
              </div>
              <div className="rounded border border-border/60 bg-background/60 px-2.5 py-1.5">
                <dt className="text-[11px] text-muted-foreground">Provider Base URL</dt>
                <dd className="font-mono text-foreground break-all">
                  {snapshot.base_url || "Not exposed"}
                </dd>
              </div>
              <div className="rounded border border-border/60 bg-background/60 px-2.5 py-1.5">
                <dt className="text-[11px] text-muted-foreground">Structured Output</dt>
                <dd className="font-mono">
                  <BoolStatusText
                    value={snapshot.capabilities?.supports_structured_output}
                    trueLabel="Supported"
                    falseLabel="Unsupported"
                  />
                </dd>
              </div>
              <div className="rounded border border-border/60 bg-background/60 px-2.5 py-1.5">
                <dt className="text-[11px] text-muted-foreground">JSON Mode</dt>
                <dd className="font-mono">
                  <BoolStatusText
                    value={snapshot.capabilities?.supports_json_mode}
                    trueLabel="Supported"
                    falseLabel="Unsupported"
                  />
                </dd>
              </div>
              <div className="rounded border border-border/60 bg-background/60 px-2.5 py-1.5">
                <dt className="text-[11px] text-muted-foreground">Completion Support</dt>
                <dd className="font-mono">
                  <BoolStatusText
                    value={snapshot.model_supports_completion}
                    trueLabel="Verified"
                    falseLabel="Not Supported"
                  />
                </dd>
              </div>
              <div className="rounded border border-border/60 bg-background/60 px-2.5 py-1.5">
                <dt className="text-[11px] text-muted-foreground">Runtime / Declared Context</dt>
                <dd className="font-mono text-foreground">
                  {snapshot.runtime_context_tokens ?? "—"} /{" "}
                  {snapshot.declared_context_tokens ??
                    snapshot.model_metadata?.context_length ??
                    "—"}
                </dd>
              </div>
              <div className="rounded border border-border/60 bg-background/60 px-2.5 py-1.5">
                <dt className="text-[11px] text-muted-foreground">Inference Probe</dt>
                <dd className="font-mono">
                  <BoolStatusText
                    value={snapshot.inference_verified}
                    trueLabel="Verified"
                    falseLabel="Not Verified"
                  />
                </dd>
              </div>
              <div className="rounded border border-border/60 bg-background/60 px-2.5 py-1.5">
                <dt className="text-[11px] text-muted-foreground">Last Health Check</dt>
                <dd className="font-mono text-foreground break-all">
                  {snapshot.checked_at || "Not reported"}
                </dd>
              </div>
            </dl>

            {snapshot.model_metadata && (
              <div className="rounded border border-border/60 bg-background/40 px-2.5 py-2 text-[11px] text-muted-foreground">
                <span className="font-medium text-foreground">Model Metadata: </span>
                <span className="font-mono">
                  {[
                    snapshot.model_metadata.family,
                    snapshot.model_metadata.parameter_size,
                    snapshot.model_metadata.quantization_level,
                    snapshot.model_metadata.format,
                  ]
                    .filter(Boolean)
                    .join(" · ") || snapshot.model_metadata.model_name}
                </span>
              </div>
            )}

            {snapshot.error && (
              <div
                role="alert"
                className="flex items-start gap-2 rounded border border-destructive/30 bg-destructive/10 px-2.5 py-2 text-xs text-destructive"
              >
                <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <div className="space-y-0.5">
                  <p className="font-mono text-[11px] font-semibold">
                    {snapshot.error.category}
                    {snapshot.error.retryable ? " (retryable)" : ""}
                  </p>
                  <p className="break-words">{snapshot.error.message}</p>
                </div>
              </div>
            )}
          </div>
        )}
      </CardContent>
    </Card>
  )
}
