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
  SearchX,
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
  resolveLlmProviderDisplayState,
} from "@/lib/api"
import { cn } from "@/lib/utils"
import type {
  LlmProviderDisplayState,
  LlmProviderStatusFetchResult,
} from "@/types"

export interface RagSessionStatusSummary {
  status: string
  truncated: boolean
  chunkCount: number
}

interface LlmFoundationStatusPanelProps {
  /** Whether to fetch provider status once on mount (never polls in background). */
  autoFetch?: boolean
  endpoint?: string
  fetcher?: (signal?: AbortSignal) => Promise<LlmProviderStatusFetchResult>
  onStatusChange?: (result: LlmProviderStatusFetchResult | null) => void
  /** Optional session-scoped RAG retrieval status driven strictly by backend responses. */
  ragRetrievalStatus?: RagSessionStatusSummary | null
}

interface StateMeta {
  label: string
  indicator: "online" | "warning" | "offline"
  badgeClass: string
  description: string
  Icon: React.ComponentType<{ className?: string }>
}

const LLM_STATE_META: Record<LlmProviderDisplayState, StateMeta> = {
  live_inference_verified: {
    label: "Live Inference Verified",
    indicator: "online",
    badgeClass: "border-emerald-500/40 bg-emerald-500/10 text-emerald-300",
    description:
      "Backend confirmed provider connectivity and executed a bounded live inference probe successfully. Does not authorize automated incident actions.",
    Icon: CheckCircle2,
  },
  metadata_available: {
    label: "Metadata Available",
    indicator: "warning",
    badgeClass: "border-sky-500/40 bg-sky-500/10 text-sky-300",
    description:
      "Provider reachability or model metadata was returned, but live inference is unverified. Do not treat metadata presence alone as live completion readiness.",
    Icon: Info,
  },
  ready: {
    label: "Ready",
    indicator: "online",
    badgeClass: "border-emerald-500/40 bg-emerald-500/10 text-emerald-300",
    description:
      "Local LLM runtime reachable per backend health check. Readiness does not prove live inference unless explicitly verified and does not imply automated incident analysis or autonomous action.",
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
  model_not_found: {
    label: "Model Not Found",
    indicator: "warning",
    badgeClass: "border-orange-500/40 bg-orange-500/10 text-orange-300",
    description:
      "Provider host responded, but the configured model is not available on the runtime.",
    Icon: SearchX,
  },
  unsupported_capability: {
    label: "Unsupported Capability",
    indicator: "warning",
    badgeClass: "border-amber-500/40 bg-amber-500/10 text-amber-300",
    description:
      "Configured model or provider lacks required completion capability (for example, an embedding-only model cannot perform generative chat completion).",
    Icon: AlertTriangle,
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
  retryable: boolean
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

function hasExpiredAuthDetail(err: ApiError): boolean {
  const data = err.data
  if (!data || typeof data !== "object" || Array.isArray(data)) return false
  const rec = data as Record<string, unknown>
  const detail =
    typeof rec.detail === "string"
      ? rec.detail
      : typeof rec.message === "string"
        ? rec.message
        : ""
  return /expired/i.test(detail)
}

function mapStatusFailure(err: unknown, isSessionExpired = false): PanelErrorState {
  if (err instanceof ApiError) {
    if (err.status === 401) {
      const expired = isSessionExpired || hasExpiredAuthDetail(err)
      return {
        title: expired ? "Authentication Expired (HTTP 401)" : "Authentication Required",
        message: expired
          ? "Your operator session expired. Sign in again to inspect backend LLM provider readiness (HTTP 401)."
          : "Sign in to inspect backend LLM provider readiness (HTTP 401).",
        httpStatus: 401,
        retryable: false,
        correlationId: err.correlationId,
      }
    }
    if (err.status === 403) {
      return {
        title: "Access Denied",
        message: "Your role does not permit inspecting LLM provider status (HTTP 403).",
        httpStatus: 403,
        retryable: false,
        correlationId: err.correlationId,
      }
    }
    if (err.status === 422) {
      return {
        title: "Invalid Provider Status Request (HTTP 422)",
        message: "Backend rejected the LLM provider status request (HTTP 422).",
        httpStatus: 422,
        retryable: false,
        correlationId: err.correlationId,
      }
    }
    if (err.status === 504) {
      return {
        title: "Provider Status Timed Out (HTTP 504)",
        message: "Provider accepted the connection but exceeded its read timeout (HTTP 504).",
        httpStatus: 504,
        retryable: true,
        correlationId: err.correlationId,
      }
    }
  }
  if (err instanceof Error && /Malformed response/i.test(err.message)) {
    return {
      title: "Invalid Provider Status Response",
      message: "Backend returned a malformed or unrecognizable LLM status payload.",
      httpStatus: null,
      retryable: false,
    }
  }
  const classified = classifyApiFailure(err, "Unable to fetch LLM provider operational status.")
  const resolvedStatus =
    err instanceof ApiError ? err.status : (classified.httpStatus ?? null)
  return {
    title:
      classified.category === "timeout"
        ? "Provider Status Request Timed Out"
        : resolvedStatus === 503
          ? "LLM Service Unavailable (HTTP 503)"
          : "Unable to Check LLM Provider Status",
    message: classified.userMessage,
    httpStatus: resolvedStatus,
    retryable:
      classified.category === "timeout" ||
      classified.category === "network" ||
      (resolvedStatus !== null && resolvedStatus >= 500),
    correlationId: classified.correlationId,
  }
}

export function LlmFoundationStatusPanel({
  autoFetch = true,
  endpoint = AI_PROVIDER_STATUS_ENDPOINT,
  fetcher,
  onStatusChange,
  ragRetrievalStatus,
}: LlmFoundationStatusPanelProps) {
  const { user, status: authStatus, lastUnauthenticatedReason } = useAuth()
  const isSessionExpired =
    authStatus === "unauthenticated" && lastUnauthenticatedReason === "session_expired"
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
  const latestScopeKeyRef = React.useRef(scopeKey)
  const latestExpiredRef = React.useRef(isSessionExpired)
  const onStatusChangeRef = React.useRef(onStatusChange)
  const inFlightRef = React.useRef(false)
  const reqSeqRef = React.useRef(0)
  React.useEffect(() => {
    latestScopeKeyRef.current = scopeKey
  }, [scopeKey])
  React.useEffect(() => {
    latestExpiredRef.current = isSessionExpired
  }, [isSessionExpired])
  React.useEffect(() => {
    onStatusChangeRef.current = onStatusChange
  }, [onStatusChange])

  React.useEffect(() => {
    isMountedRef.current = true
    return () => {
      isMountedRef.current = false
      reqSeqRef.current += 1
    }
  }, [])

  const shouldFetch = (autoFetch || manualFetchStarted) && !signedOutAfterAuth

  React.useEffect(() => {
    if (!shouldFetch) {
      reqSeqRef.current += 1
      onStatusChangeRef.current?.(null)
      return
    }

    const controller = new AbortController()
    const capturedScope = scopeKey
    const capturedTick = refreshTick
    const seq = ++reqSeqRef.current
    inFlightRef.current = true

    Promise.resolve(
      fetcher
        ? fetcher(controller.signal)
        : fetchLlmProviderStatus(endpoint, { signal: controller.signal })
    )
      .then((next) => {
        if (
          controller.signal.aborted ||
          !isMountedRef.current ||
          reqSeqRef.current !== seq ||
          latestScopeKeyRef.current !== capturedScope
        ) {
          return
        }
        inFlightRef.current = false
        setState({
          scopeKey: capturedScope,
          completedTick: capturedTick,
          result: next,
          panelError: null,
        })
        onStatusChangeRef.current?.(next)
      })
      .catch((err) => {
        if (
          controller.signal.aborted ||
          !isMountedRef.current ||
          reqSeqRef.current !== seq ||
          latestScopeKeyRef.current !== capturedScope
        ) {
          return
        }
        inFlightRef.current = false
        setState({
          scopeKey: capturedScope,
          completedTick: capturedTick,
          result: null,
          panelError: mapStatusFailure(err, latestExpiredRef.current),
        })
        onStatusChangeRef.current?.(null)
      })

    return () => {
      controller.abort()
      inFlightRef.current = false
      reqSeqRef.current += 1
    }
  }, [shouldFetch, scopeKey, refreshTick, endpoint, fetcher])

  const handleRefresh = () => {
    if (isLoading || inFlightRef.current) return
    inFlightRef.current = true
    setManualFetchStarted(true)
    setRefreshTick((t) => t + 1)
  }

  const scoped = state.scopeKey === scopeKey ? state : null
  const result = scoped ? scoped.result : null
  const panelError = scoped ? scoped.panelError : null
  const isLoading = shouldFetch && (!scoped || scoped.completedTick !== refreshTick)

  const snapshot = result?.supported ? result.data : undefined
  const displayState = snapshot ? resolveLlmProviderDisplayState(snapshot) : null
  const meta = displayState ? LLM_STATE_META[displayState] : null
  const isEmbeddingOnlyOrNoCompletion = Boolean(
    snapshot &&
      (snapshot.model_metadata?.is_embedding_only === true ||
        snapshot.model_supports_completion === false)
  )

  return (
    <Card className="min-w-0 w-full" aria-label="AI foundation provider status">
      <CardHeader className="pb-3">
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div className="min-w-0 basis-56 flex-1 space-y-1">
            <CardTitle className="flex items-center gap-2 text-base">
              <Cpu className="h-4 w-4 shrink-0 text-primary" aria-hidden="true" />
              <span className="break-words">AI Foundation Provider Status</span>
            </CardTitle>
            <CardDescription className="text-xs break-words">
              Backend-confirmed local LLM readiness from{" "}
              <code className="font-mono text-[11px] break-all">{endpoint}</code>. Bounded manual check only; no automatic background polling or agent execution runs here.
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
        {!isLoading && !panelError && !result && isSessionExpired && (
          <div
            role="alert"
            aria-live="assertive"
            aria-atomic="true"
            aria-label="LLM provider status session expired"
            className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-destructive/40 bg-destructive/10 p-3 text-xs text-destructive"
          >
            <span>
              Authentication Expired: your operator session expired. Sign in again to inspect AI foundation status.
            </span>
            <Link
              href="/login?next=%2Fai-foundation&reason=session_expired"
              className="shrink-0 rounded px-1 font-medium underline underline-offset-4 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              Sign In Again
            </Link>
          </div>
        )}

        {!isLoading && !panelError && !result && !isSessionExpired && (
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
          <LoadingState
            text="Checking AI foundation provider status..."
            className="h-auto min-h-[150px] p-4 sm:p-6"
          />
        )}

        {!isLoading && panelError && (
          <div className="space-y-2">
            <ErrorState
              title={panelError.title}
              description={panelError.message}
              correlationId={panelError.correlationId}
              onRetry={
                panelError.httpStatus === 401 ||
                panelError.httpStatus === 403 ||
                panelError.httpStatus === 422 ||
                !panelError.retryable
                  ? undefined
                  : handleRefresh
              }
              className="h-auto min-h-[150px] p-4 sm:p-6"
            />
            {panelError.httpStatus === 401 && (
              <div className="flex justify-center">
                <Link
                  href={
                    panelError.title.includes("Expired")
                      ? "/login?next=%2Fai-foundation&reason=session_expired"
                      : "/login?next=%2Fai-foundation"
                  }
                  className="rounded px-1 text-xs font-medium text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                >
                  {panelError.title.includes("Expired")
                    ? "Sign In Again"
                    : "Sign In to Inspect AI Status"}
                </Link>
              </div>
            )}
          </div>
        )}

        {!isLoading && !panelError && result && !result.supported && (
          <div
            role="status"
            aria-label="LLM status endpoint unmounted"
            className="flex min-w-0 items-start gap-2.5 rounded-md border bg-muted/20 p-3 text-xs text-muted-foreground"
          >
            <Info className="mt-0.5 h-4 w-4 shrink-0 text-primary" aria-hidden="true" />
            <div className="min-w-0 flex-1 space-y-0.5">
              <p className="font-medium text-foreground">
                LLM status endpoint not exposed by backend (HTTP {result.httpStatus})
              </p>
              <p className="break-words">
                Provider availability will display once the backend exposes{" "}
                <code className="font-mono break-all">{endpoint}</code>.
              </p>
            </div>
          </div>
        )}

        {!isLoading && !panelError && result?.supported && snapshot && meta && (
          <div
            role="status"
            aria-live="polite"
            aria-label={`LLM provider operational state: ${meta.label}`}
            className="space-y-3 rounded-md border bg-muted/20 p-3 text-xs"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex min-w-0 flex-wrap items-center gap-2">
                <Badge
                  variant="outline"
                  className={cn(
                    "inline-flex max-w-full items-center gap-1 whitespace-normal break-words text-left text-[11px]",
                    meta.badgeClass
                  )}
                >
                  <meta.Icon className="h-3 w-3 shrink-0" aria-hidden="true" />
                  <span>{meta.label}</span>
                </Badge>
                <Badge variant="secondary" className="max-w-full font-mono text-[11px]">
                  {snapshot.enabled ? "LLM Enabled" : "LLM Disabled"}
                </Badge>
                {displayState === "live_inference_verified" && (
                  <Badge
                    variant="outline"
                    className="max-w-full border-emerald-500/40 bg-emerald-500/10 text-emerald-300 text-[11px]"
                  >
                    Ready
                  </Badge>
                )}
                {(displayState === "metadata_available" ||
                  (displayState === "ready" && snapshot.inference_verified !== true)) && (
                  <Badge
                    variant="outline"
                    className="max-w-full whitespace-normal break-words text-left border-amber-500/40 bg-amber-500/10 text-amber-300 text-[11px]"
                  >
                    Inference Unverified
                  </Badge>
                )}
                {displayState === "unsupported_capability" && snapshot.status === "error" && (
                  <Badge
                    variant="outline"
                    className="max-w-full border-red-500/40 bg-red-500/10 text-red-300 text-[11px]"
                  >
                    Error
                  </Badge>
                )}
                {isEmbeddingOnlyOrNoCompletion && (
                  <Badge
                    variant="outline"
                    className="max-w-full border-amber-500/40 bg-amber-500/10 text-amber-300 text-[11px]"
                  >
                    <AlertTriangle className="mr-1 h-3 w-3 shrink-0" aria-hidden="true" />
                    Embedding-Only Model
                  </Badge>
                )}
              </div>
              <StatusIndicator status={meta.indicator} />
            </div>

            <p className="text-muted-foreground">{meta.description}</p>

            <div
              role="region"
              aria-label="AI readiness verification stages"
              className="min-w-0 space-y-1.5 rounded border border-border/60 bg-background/40 px-2.5 py-2 text-[11px]"
            >
              <div className="flex flex-wrap items-center justify-between gap-1.5">
                <span className="font-medium text-foreground">
                  Verification Stages (Installed ≠ Available ≠ Verified)
                </span>
                <span className="text-[10px] text-muted-foreground break-words">
                  Model installation never implies a fully operational AI system.
                </span>
              </div>
              <dl className="grid grid-cols-1 gap-1.5 sm:grid-cols-2 lg:grid-cols-5">
                <div className="min-w-0 rounded border border-border/50 bg-background/60 px-2 py-1">
                  <dt className="text-[10px] text-muted-foreground">1. Provider Installed</dt>
                  <dd className="font-mono text-[11px] break-words [overflow-wrap:anywhere]">
                    {!snapshot.configured ? (
                      <span className="text-muted-foreground">Provider Unconfigured</span>
                    ) : snapshot.provider_available === true ? (
                      <span className="text-emerald-300">Configured (Host Responding)</span>
                    ) : snapshot.provider_available === false ? (
                      <span className="text-amber-300">Configured (Host Offline)</span>
                    ) : (
                      <span className="text-amber-300">Configured (Host Unprobed)</span>
                    )}
                  </dd>
                </div>
                <div className="min-w-0 rounded border border-border/50 bg-background/60 px-2 py-1">
                  <dt className="text-[10px] text-muted-foreground">2. Provider Available</dt>
                  <dd className="font-mono text-[11px] break-words [overflow-wrap:anywhere]">
                    {snapshot.provider_available === true ? (
                      <span className="text-emerald-300">Runtime Reachable</span>
                    ) : snapshot.provider_available === false ? (
                      <span className="text-amber-300">Runtime Unreachable</span>
                    ) : (
                      <span className="text-muted-foreground">Availability Unreported</span>
                    )}
                  </dd>
                </div>
                <div className="min-w-0 rounded border border-border/50 bg-background/60 px-2 py-1">
                  <dt className="text-[10px] text-muted-foreground">3. Model Available</dt>
                  <dd className="font-mono text-[11px] break-words [overflow-wrap:anywhere]">
                    {snapshot.model_available === true ? (
                      isEmbeddingOnlyOrNoCompletion ? (
                        <span className="text-amber-300">Embedding-Only (No Completion)</span>
                      ) : snapshot.inference_verified === true ? (
                        <span className="text-emerald-300">Model Present</span>
                      ) : (
                        <span className="text-sky-300">Model Present (Unverified)</span>
                      )
                    ) : snapshot.model_available === false ? (
                      <span className="text-amber-300">Model Missing</span>
                    ) : (
                      <span className="text-muted-foreground">Model Unreported</span>
                    )}
                  </dd>
                </div>
                <div className="min-w-0 rounded border border-border/50 bg-background/60 px-2 py-1">
                  <dt className="text-[10px] text-muted-foreground">4. Inference Verified</dt>
                  <dd className="font-mono text-[11px] break-words [overflow-wrap:anywhere]">
                    {snapshot.inference_verified === true ? (
                      <span className="text-emerald-300">Probe Verified</span>
                    ) : snapshot.inference_verified === false ? (
                      <span className="text-amber-300">Inference Not Verified</span>
                    ) : (
                      <span className="text-amber-300">Inference Unprobed</span>
                    )}
                  </dd>
                </div>
                <div className="min-w-0 rounded border border-border/50 bg-background/60 px-2 py-1">
                  <dt className="text-[10px] text-muted-foreground">5. Context Consumption</dt>
                  <dd className="font-mono text-[11px] text-amber-300 break-words [overflow-wrap:anywhere]">
                    Context Consumption Unverified
                  </dd>
                </div>
              </dl>
            </div>

            {displayState === "metadata_available" && (
              <div
                role="note"
                className="flex items-start gap-2 rounded border border-amber-500/30 bg-amber-500/5 px-2.5 py-2 text-[11px] text-amber-200"
              >
                <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-300" aria-hidden="true" />
                <span>
                  Metadata is available, not verified live inference (<code className="font-mono">inference_verified={String(snapshot.inference_verified ?? false)}</code>). Provider is not labeled Ready until inference succeeds.
                </span>
              </div>
            )}

            {isEmbeddingOnlyOrNoCompletion && (
              <div
                role="alert"
                className="flex items-start gap-2 rounded border border-amber-500/40 bg-amber-500/10 px-2.5 py-2 text-[11px] text-amber-200"
              >
                <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-300" aria-hidden="true" />
                <span>
                  Embedding-only / non-completion models are not generation-capable and cannot run structured chat completions.
                </span>
              </div>
            )}

            <dl className="grid grid-cols-1 gap-2 border-t pt-2.5 sm:grid-cols-2 lg:grid-cols-3">
              <div className="min-w-0 rounded border border-border/60 bg-background/60 px-2.5 py-1.5">
                <dt className="text-[11px] text-muted-foreground">Provider</dt>
                <dd className="font-mono text-foreground break-all">
                  {snapshot.provider || "—"}
                </dd>
              </div>
              <div className="min-w-0 rounded border border-border/60 bg-background/60 px-2.5 py-1.5">
                <dt className="text-[11px] text-muted-foreground">Configured Model</dt>
                <dd className="font-mono text-foreground break-all">
                  {snapshot.model || (snapshot.configured ? "Not reported" : "Not configured")}
                </dd>
              </div>
              <div className="min-w-0 rounded border border-border/60 bg-background/60 px-2.5 py-1.5">
                <dt className="text-[11px] text-muted-foreground">Provider Base URL</dt>
                <dd className="font-mono text-foreground break-all">
                  {snapshot.base_url || "Not exposed"}
                </dd>
              </div>
              <div className="min-w-0 rounded border border-border/60 bg-background/60 px-2.5 py-1.5">
                <dt className="text-[11px] text-muted-foreground">Provider Reachable</dt>
                <dd className="font-mono">
                  <BoolStatusText
                    value={snapshot.provider_available}
                    trueLabel="Reachable"
                    falseLabel="Unreachable"
                  />
                </dd>
              </div>
              <div className="min-w-0 rounded border border-border/60 bg-background/60 px-2.5 py-1.5">
                <dt className="text-[11px] text-muted-foreground">Model Present</dt>
                <dd className="font-mono">
                  <BoolStatusText
                    value={snapshot.model_available}
                    trueLabel="Present"
                    falseLabel="Missing"
                  />
                </dd>
              </div>
              <div className="min-w-0 rounded border border-border/60 bg-background/60 px-2.5 py-1.5">
                <dt className="text-[11px] text-muted-foreground">Completion Support</dt>
                <dd className="font-mono">
                  <BoolStatusText
                    value={snapshot.model_supports_completion}
                    trueLabel="Verified"
                    falseLabel="Not Supported"
                  />
                </dd>
              </div>
              <div className="min-w-0 rounded border border-border/60 bg-background/60 px-2.5 py-1.5">
                <dt className="text-[11px] text-muted-foreground">Structured Output</dt>
                <dd className="font-mono">
                  {isEmbeddingOnlyOrNoCompletion ? (
                    <span className="text-amber-300">Blocked (Embedding-Only)</span>
                  ) : (
                    <BoolStatusText
                      value={snapshot.capabilities?.supports_structured_output}
                      trueLabel="Supported"
                      falseLabel="Unsupported"
                    />
                  )}
                </dd>
              </div>
              <div className="min-w-0 rounded border border-border/60 bg-background/60 px-2.5 py-1.5">
                <dt className="text-[11px] text-muted-foreground">JSON Mode</dt>
                <dd className="font-mono">
                  {isEmbeddingOnlyOrNoCompletion ? (
                    <span className="text-amber-300">Blocked (Embedding-Only)</span>
                  ) : (
                    <BoolStatusText
                      value={snapshot.capabilities?.supports_json_mode}
                      trueLabel="Supported"
                      falseLabel="Unsupported"
                    />
                  )}
                </dd>
              </div>
              <div className="min-w-0 rounded border border-border/60 bg-background/60 px-2.5 py-1.5">
                <dt className="text-[11px] text-muted-foreground">Inference Probe</dt>
                <dd className="font-mono">
                  <BoolStatusText
                    value={snapshot.inference_verified}
                    trueLabel="Verified"
                    falseLabel="Not Verified"
                  />
                </dd>
              </div>
              <div className="min-w-0 rounded border border-border/60 bg-background/60 px-2.5 py-1.5">
                <dt className="text-[11px] text-muted-foreground">Runtime / Declared Context</dt>
                <dd className="font-mono text-foreground">
                  {snapshot.runtime_context_tokens ?? "—"} /{" "}
                  {snapshot.declared_context_tokens ??
                    snapshot.model_metadata?.context_length ??
                    "—"}
                </dd>
              </div>
              <div className="min-w-0 rounded border border-border/60 bg-background/60 px-2.5 py-1.5">
                <dt className="text-[11px] text-muted-foreground">Model Role</dt>
                <dd className="font-mono">
                  {snapshot.model_metadata?.is_embedding_only === true ? (
                    <span className="text-amber-300">Embedding Only (Non-Generative)</span>
                  ) : snapshot.model_supports_completion === true ? (
                    <span className="text-emerald-300">Completion-Capable Model</span>
                  ) : snapshot.model_supports_completion === false ? (
                    <span className="text-amber-300">Non-Completion Model</span>
                  ) : (
                    <span className="text-muted-foreground">Not reported</span>
                  )}
                </dd>
              </div>
              <div className="min-w-0 rounded border border-border/60 bg-background/60 px-2.5 py-1.5">
                <dt className="text-[11px] text-muted-foreground">Last Health Check</dt>
                <dd className="font-mono text-foreground break-all">
                  {snapshot.checked_at || "Not reported"}
                </dd>
              </div>
              {ragRetrievalStatus !== undefined && (
                <div className="min-w-0 rounded border border-border/60 bg-background/60 px-2.5 py-1.5 sm:col-span-2 lg:col-span-3">
                  <dt className="text-[11px] text-muted-foreground">
                    RAG Retrieval Status (Session)
                  </dt>
                  <dd className="font-mono text-foreground break-words [overflow-wrap:anywhere]">
                    {ragRetrievalStatus === null
                      ? "Not queried in session"
                      : `${ragRetrievalStatus.status}${
                          ragRetrievalStatus.status === "success" || ragRetrievalStatus.status === "empty"
                            ? ` (${ragRetrievalStatus.chunkCount} chunk${ragRetrievalStatus.chunkCount === 1 ? "" : "s"}${
                                ragRetrievalStatus.truncated ? " · truncated" : ""
                              })`
                            : ""
                        }`}
                  </dd>
                  <p className="mt-0.5 text-[10px] text-muted-foreground break-words">
                    Retrieval status reflects backend search availability only — never verified model context consumption.
                  </p>
                </div>
              )}
            </dl>

            {snapshot.context_telemetry ? (
              <div
                role="region"
                aria-label="Context window telemetry"
                className="min-w-0 space-y-2 rounded border border-border/60 bg-background/40 px-2.5 py-2 text-[11px]"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-medium text-foreground">Context Window Telemetry</span>
                  <div className="flex max-w-full flex-wrap items-center gap-1.5">
                    <Badge
                      variant="outline"
                      className="max-w-full whitespace-normal break-all text-left font-mono text-[10px]"
                    >
                      source: {snapshot.context_telemetry.context_window_source}
                    </Badge>
                    <Badge
                      variant="outline"
                      className="max-w-full whitespace-normal break-words text-left border-amber-500/40 bg-amber-500/10 text-amber-300 text-[10px]"
                    >
                      Consumption: Not Verified
                    </Badge>
                  </div>
                </div>
                <dl className="grid grid-cols-1 gap-1.5 sm:grid-cols-2 lg:grid-cols-4">
                  <div className="min-w-0 rounded border border-border/50 bg-background/60 px-2 py-1">
                    <dt className="text-[10px] text-muted-foreground">Configured Context</dt>
                    <dd className="font-mono text-foreground break-words [overflow-wrap:anywhere]">
                      {snapshot.context_telemetry.configured_num_ctx_tokens !== null
                        ? `${snapshot.context_telemetry.configured_num_ctx_tokens} tokens`
                        : "Not configured"}
                    </dd>
                  </div>
                  <div className="min-w-0 rounded border border-border/50 bg-background/60 px-2 py-1">
                    <dt className="text-[10px] text-muted-foreground">Declared Model Context</dt>
                    <dd className="font-mono text-foreground break-words [overflow-wrap:anywhere]">
                      {snapshot.context_telemetry.declared_model_context_tokens !== null
                        ? `${snapshot.context_telemetry.declared_model_context_tokens} tokens`
                        : "Not reported"}
                    </dd>
                  </div>
                  <div className="min-w-0 rounded border border-border/50 bg-background/60 px-2 py-1">
                    <dt className="text-[10px] text-muted-foreground">Requested Context Budget</dt>
                    <dd className="font-mono text-foreground break-words [overflow-wrap:anywhere]">
                      {snapshot.context_telemetry.requested_context_tokens !== null
                        ? `${snapshot.context_telemetry.requested_context_tokens} tokens`
                        : "Not requested"}
                    </dd>
                  </div>
                  <div className="min-w-0 rounded border border-border/50 bg-background/60 px-2 py-1">
                    <dt className="text-[10px] text-muted-foreground">Effective Allowed Context</dt>
                    <dd className="font-mono text-foreground break-words [overflow-wrap:anywhere]">
                      {snapshot.context_telemetry.effective_context_window_tokens !== null
                        ? `${snapshot.context_telemetry.effective_context_window_tokens} tokens`
                        : "Unavailable"}
                    </dd>
                  </div>
                  <div className="min-w-0 rounded border border-border/50 bg-background/60 px-2 py-1">
                    <dt className="text-[10px] text-muted-foreground">Estimated Tokens (Heuristic)</dt>
                    <dd className="font-mono text-amber-300 break-words [overflow-wrap:anywhere]">
                      {snapshot.context_telemetry.estimated_consumption_tokens !== null
                        ? `~${snapshot.context_telemetry.estimated_consumption_tokens} tokens (Estimate)`
                        : "Not estimated"}
                    </dd>
                  </div>
                  <div className="min-w-0 rounded border border-border/50 bg-background/60 px-2 py-1">
                    <dt className="text-[10px] text-muted-foreground">
                      Provider-Reported Usage (Measured)
                    </dt>
                    <dd className="font-mono text-foreground break-words [overflow-wrap:anywhere]">
                      {snapshot.context_telemetry.measured_consumption_tokens !== null
                        ? `${snapshot.context_telemetry.measured_consumption_tokens} tokens (${snapshot.context_telemetry.consumption_measurement_source})`
                        : "Unmeasured"}
                    </dd>
                  </div>
                  <div className="min-w-0 rounded border border-border/50 bg-background/60 px-2 py-1">
                    <dt className="text-[10px] text-muted-foreground">Output / RAG Defaults</dt>
                    <dd className="font-mono text-foreground break-words [overflow-wrap:anywhere]">
                      {snapshot.context_telemetry.max_output_tokens !== null
                        ? `${snapshot.context_telemetry.max_output_tokens} out`
                        : "—"}
                      {snapshot.context_telemetry.rag_default_max_context_chunks !== null &&
                      snapshot.context_telemetry.rag_default_max_context_chars !== null
                        ? ` · ${snapshot.context_telemetry.rag_default_max_context_chunks} chunks / ${snapshot.context_telemetry.rag_default_max_context_chars} chars`
                        : ""}
                    </dd>
                  </div>
                  <div className="min-w-0 rounded border border-border/50 bg-background/60 px-2 py-1">
                    <dt className="text-[10px] text-muted-foreground">Consumption Verification</dt>
                    <dd className="font-mono text-amber-300 break-words">Not Verified</dd>
                  </div>
                </dl>
                <p className="text-[10px] text-muted-foreground break-words">
                  Configured, declared, or heuristic estimated context limits do not prove actual model token consumption and may underestimate structured JSON, IOC, or hash payloads.
                </p>
              </div>
            ) : (
              <div
                role="note"
                className="rounded border border-border/50 bg-background/30 px-2.5 py-1.5 text-[11px] text-muted-foreground"
              >
                Detailed context window telemetry: Not reported by backend (consumption not verified).
              </div>
            )}

            {snapshot.model_metadata && (
              <div className="space-y-1 rounded border border-border/60 bg-background/40 px-2.5 py-2 text-[11px] text-muted-foreground">
                <div>
                  <span className="font-medium text-foreground">Model Metadata: </span>
                  <span className="font-mono break-words">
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
                {(snapshot.model_metadata.capabilities.length > 0 ||
                  snapshot.model_metadata.embedding_length !== null) && (
                  <div className="flex flex-wrap gap-x-3 gap-y-1 font-mono text-[10px]">
                    {snapshot.model_metadata.capabilities.length > 0 && (
                      <span>
                        capabilities: {snapshot.model_metadata.capabilities.join(", ")}
                      </span>
                    )}
                    {snapshot.model_metadata.embedding_length !== null && (
                      <span>embedding_length: {snapshot.model_metadata.embedding_length}</span>
                    )}
                  </div>
                )}
              </div>
            )}

            {snapshot.error && (
              <div
                role="alert"
                className="flex min-w-0 items-start gap-2 rounded border border-destructive/30 bg-destructive/10 px-2.5 py-2 text-xs text-destructive"
              >
                <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <div className="min-w-0 flex-1 space-y-0.5">
                  <p className="font-mono text-[11px] font-semibold break-all">
                    {snapshot.error.category}
                    {snapshot.error.retryable ? " (retryable)" : ""}
                  </p>
                  <p className="break-words [overflow-wrap:anywhere]">{snapshot.error.message}</p>
                </div>
              </div>
            )}
          </div>
        )}
      </CardContent>
    </Card>
  )
}
