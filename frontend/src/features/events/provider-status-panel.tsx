"use client"

import * as React from "react"
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  HelpCircle,
  Info,
  PauseCircle,
  RefreshCw,
  ServerOff,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from "lucide-react"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { EmptyState } from "@/components/ui/empty-state"
import { ErrorState } from "@/components/ui/error-state"
import { LoadingState } from "@/components/ui/loading-state"
import { sanitizeFailureCategory } from "@/lib/api"
import { cn } from "@/lib/utils"
import type { ApiFailureCategory, ThreatIntelProviderStatus } from "@/types"

interface ProviderStatusPanelProps {
  providers?: ThreatIntelProviderStatus[] | null
  tiEnabled?: boolean | null
  generatedAt?: string | null
  lastSuccessAt?: string | null
  isLoading?: boolean
  error?: string | null
  errorCategory?: ApiFailureCategory | null
  errorCorrelationId?: string | null
  onRetry?: () => void
  backendSupported?: boolean
}

function isMockOrFixtureProvider(provider: ThreatIntelProviderStatus): boolean {
  if (provider.is_mock === true || provider.is_live === false) return true
  const idLower = provider.provider_id.toLowerCase()
  return (
    idLower.includes("mock") ||
    idLower.includes("fixture") ||
    idLower.includes("deterministic")
  )
}

function isNonNegativeFiniteNumber(value: unknown): value is number {
  return typeof value === "number" && Number.isFinite(value) && value >= 0
}

function getProviderErrorTitle(category: ApiFailureCategory | null | undefined): string {
  switch (category) {
    case "timeout":
      return "TI provider status request timed out"
    case "network":
      return "Network error loading TI provider status"
    case "server":
      return "Backend error loading TI provider status"
    default:
      return "Unable to load TI provider status"
  }
}

function getProviderHealthPresentation(provider: ThreatIntelProviderStatus) {
  if (!provider.enabled || provider.status.trim().toLowerCase() === "disabled") {
    return {
      label: "Disabled",
      className: "border-slate-500/40 bg-slate-500/10 text-slate-300",
      Icon: PauseCircle,
    }
  }

  switch (provider.status.trim().toLowerCase()) {
    case "healthy":
    case "ok":
    case "available":
      return {
        label: "Healthy",
        className: "border-emerald-500/40 bg-emerald-500/10 text-emerald-300",
        Icon: CheckCircle2,
      }
    case "degraded":
      return {
        label: "Degraded",
        className: "border-amber-500/40 bg-amber-500/10 text-amber-300",
        Icon: AlertTriangle,
      }
    case "rate_limited":
      return {
        label: "Rate Limited",
        className: "border-amber-500/40 bg-amber-500/10 text-amber-300",
        Icon: AlertTriangle,
      }
    case "circuit_open":
    case "unavailable":
    case "down":
      return {
        label: "Unavailable",
        className: "border-red-500/40 bg-red-500/10 text-red-300",
        Icon: ServerOff,
      }
    case "unconfigured":
      return {
        label: "Unconfigured",
        className: "border-slate-500/40 bg-slate-500/10 text-slate-300",
        Icon: PauseCircle,
      }
    case "error":
    case "failed":
      return {
        label: "Error",
        className: "border-red-500/40 bg-red-500/10 text-red-300",
        Icon: XCircle,
      }
    default: {
      const normalized = typeof provider.status === "string" ? provider.status.trim() : ""
      return {
        label: normalized ? `Unknown (${normalized})` : "Unknown",
        className: "border-slate-500/40 bg-slate-500/10 text-slate-300",
        Icon: HelpCircle,
      }
    }
  }
}

function getCircuitPresentation(circuitState: string | null | undefined) {
  const normalized = typeof circuitState === "string" ? circuitState.trim().toLowerCase() : ""
  if (!normalized) return null

  switch (normalized) {
    case "closed":
      return {
        label: "Circuit Closed",
        className: "border-emerald-500/40 bg-emerald-500/10 text-emerald-300",
        Icon: ShieldCheck,
      }
    case "half_open":
    case "half-open":
      return {
        label: "Circuit Half-Open",
        className: "border-amber-500/40 bg-amber-500/10 text-amber-300",
        Icon: AlertTriangle,
      }
    case "open":
      return {
        label: "Circuit Open",
        className: "border-red-500/40 bg-red-500/10 text-red-300",
        Icon: ShieldAlert,
      }
    default:
      return {
        label: `Circuit ${circuitState}`,
        className: "border-slate-500/40 bg-slate-500/10 text-slate-300",
        Icon: Activity,
      }
  }
}

export function ProviderStatusPanel({
  providers,
  tiEnabled,
  generatedAt,
  lastSuccessAt,
  isLoading = false,
  error = null,
  errorCategory = null,
  errorCorrelationId = null,
  onRetry,
  backendSupported,
}: ProviderStatusPanelProps) {
  const isEndpointAvailable =
    backendSupported ?? (providers !== undefined || isLoading || Boolean(error))
  const updatedTimestamp = generatedAt ?? lastSuccessAt ?? null

  return (
    <Card role="region" aria-label="Threat intelligence provider status">
      <CardHeader className="pb-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <CardTitle className="flex items-center gap-2 text-base">
              <Activity className="h-4 w-4 text-primary" aria-hidden="true" />
              Threat Intelligence Provider Status
            </CardTitle>
            <CardDescription>
              Operational readiness, circuit-breaker state, and sanitized failure telemetry for configured TI providers.
            </CardDescription>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {typeof tiEnabled === "boolean" && (
              <Badge
                variant="outline"
                className={cn(
                  "text-xs",
                  tiEnabled
                    ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                    : "border-slate-500/40 bg-slate-500/10 text-slate-300"
                )}
              >
                {tiEnabled ? "TI Enabled" : "TI Disabled"}
              </Badge>
            )}
            {Array.isArray(providers) && providers.length > 0 && (
              <Badge variant="outline" className="font-mono text-xs">
                {providers.length} configured
              </Badge>
            )}
            {updatedTimestamp && (
              <span className="font-mono text-[11px] text-muted-foreground">
                Updated: {updatedTimestamp}
                {error && lastSuccessAt && !generatedAt ? " (stale)" : ""}
              </span>
            )}
            {onRetry && isEndpointAvailable && !error && (
              <Button
                type="button"
                variant="ghost"
                size="sm"
                onClick={onRetry}
                disabled={isLoading}
                aria-label="Refresh TI provider status"
                className="h-7 px-2 text-xs text-muted-foreground hover:text-foreground"
              >
                <RefreshCw
                  className={cn("mr-1 h-3.5 w-3.5", isLoading && "animate-spin")}
                  aria-hidden="true"
                />
                {isLoading ? "Checking..." : "Refresh"}
              </Button>
            )}
          </div>
        </div>
      </CardHeader>
      <CardContent>
        {isLoading && (
          <LoadingState text="Checking TI provider operational status..." className="h-[140px]" />
        )}

        {!isLoading && error && (
          <ErrorState
            title={getProviderErrorTitle(errorCategory)}
            description={error}
            correlationId={errorCorrelationId}
            onRetry={onRetry}
            className="h-[140px]"
          />
        )}

        {!isLoading && !error && !isEndpointAvailable && (
          <div
            role="status"
            aria-label="Provider status telemetry notice"
            className="flex items-start gap-2.5 rounded-md border bg-muted/20 p-3 text-xs text-muted-foreground"
          >
            <Info className="mt-0.5 h-4 w-4 shrink-0 text-primary" aria-hidden="true" />
            <div className="space-y-0.5">
              <p className="font-medium text-foreground">
                Global provider-status endpoint not exposed by backend
              </p>
              <p>
                Provider readiness telemetry will appear here once the backend exposes a provider-status API. Per-observable lookup states and failure outcomes are shown in event enrichment details below.
              </p>
            </div>
          </div>
        )}

        {!isLoading && !error && isEndpointAvailable && (!providers || providers.length === 0) && (
          <EmptyState
            title="No TI providers reported"
            description="No threat intelligence providers were returned by the backend."
            className="h-[140px]"
          />
        )}

        {!isLoading && !error && providers && providers.length > 0 && (
          <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
            {providers.map((provider) => {
              const health = getProviderHealthPresentation(provider)
              const circuit = getCircuitPresentation(provider.circuit_breaker_state)
              const safeFailure = sanitizeFailureCategory(provider.failure_category)
              const safeErrorSummary = sanitizeFailureCategory(provider.last_error_summary)
              const safeTotalFailures = isNonNegativeFiniteNumber(provider.total_failures)
                ? provider.total_failures
                : 0

              return (
                <div
                  key={provider.provider_id}
                  role="group"
                  aria-label={`Provider status for ${provider.provider_name || provider.provider_id}`}
                  className="space-y-2 rounded-md border bg-muted/20 p-3 text-xs"
                >
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="space-y-0.5">
                      <p className="font-semibold text-foreground">
                        {provider.provider_name || provider.provider_id}
                      </p>
                      <p className="font-mono text-[11px] text-muted-foreground">
                        {provider.provider_id}
                        {provider.provider_version ? ` v${provider.provider_version}` : ""}
                      </p>
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5">
                      <Badge
                        variant="outline"
                        className={cn(
                          "inline-flex items-center gap-1 text-[11px]",
                          health.className
                        )}
                      >
                        <health.Icon className="h-3 w-3 shrink-0" aria-hidden="true" />
                        <span>{health.label}</span>
                      </Badge>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-1.5">
                    <Badge variant="outline" className="text-[11px]">
                      {provider.enabled ? "Enabled" : "Disabled"}
                    </Badge>
                    {provider.configured === false && (
                      <Badge
                        variant="outline"
                        className="border-slate-500/40 bg-slate-500/10 text-[11px] text-slate-300"
                      >
                        Not Configured
                      </Badge>
                    )}
                    {provider.is_live === true &&
                      provider.enabled !== false &&
                      provider.configured !== false &&
                      typeof provider.status === "string" &&
                      !["disabled", "unconfigured"].includes(provider.status.trim().toLowerCase()) &&
                      !isMockOrFixtureProvider(provider) && (
                        <Badge variant="outline" className="text-[11px]">
                          Live TI
                        </Badge>
                      )}
                    {isMockOrFixtureProvider(provider) && (
                      <Badge
                        variant="outline"
                        className="border-slate-500/40 bg-slate-500/10 text-[11px] text-slate-300"
                      >
                        {provider.is_live === false && provider.is_mock !== true
                          ? "Fixture / Deterministic"
                          : "Mock Fixture"}
                      </Badge>
                    )}
                    {circuit && (
                      <Badge
                        variant="outline"
                        className={cn(
                          "inline-flex items-center gap-1 text-[11px]",
                          circuit.className
                        )}
                      >
                        <circuit.Icon className="h-3 w-3 shrink-0" aria-hidden="true" />
                        <span>{circuit.label}</span>
                      </Badge>
                    )}
                    {provider.retry_exhausted && (
                      <Badge
                        variant="outline"
                        className="border-red-500/40 bg-red-500/10 text-[11px] text-red-300"
                      >
                        Retry Exhausted
                      </Badge>
                    )}
                  </div>

                  <dl className="space-y-1 text-[11px] text-muted-foreground">
                    <div className="flex items-center justify-between gap-2">
                      <dt>Last Successful Lookup</dt>
                      <dd className="font-mono text-foreground">
                        {provider.last_success_at || "—"}
                      </dd>
                    </div>
                    {provider.last_failure_at && (
                      <div className="flex items-center justify-between gap-2">
                        <dt>Last Failure</dt>
                        <dd className="font-mono text-foreground">
                          {provider.last_failure_at}
                        </dd>
                      </div>
                    )}
                    {isNonNegativeFiniteNumber(provider.consecutive_failures) && (
                      <div className="flex items-center justify-between gap-2">
                        <dt>Consecutive Failures</dt>
                        <dd className="font-mono text-foreground">{provider.consecutive_failures}</dd>
                      </div>
                    )}
                    {isNonNegativeFiniteNumber(provider.total_requests) && (
                      <div className="flex items-center justify-between gap-2">
                        <dt>Total Requests / Failures</dt>
                        <dd className="font-mono text-foreground">
                          {provider.total_requests} / {safeTotalFailures}
                        </dd>
                      </div>
                    )}
                    {isNonNegativeFiniteNumber(provider.retry_count) && (
                      <div className="flex items-center justify-between gap-2">
                        <dt>Retry Attempts</dt>
                        <dd className="font-mono text-foreground">{provider.retry_count}</dd>
                      </div>
                    )}
                    {isNonNegativeFiniteNumber(provider.cooldown_remaining_seconds) && (
                      <div className="flex items-center justify-between gap-2">
                        <dt>Cooldown Window</dt>
                        <dd className="font-mono text-foreground">
                          {provider.cooldown_remaining_seconds}s
                        </dd>
                      </div>
                    )}
                    {isNonNegativeFiniteNumber(provider.last_duration_ms) && (
                      <div className="flex items-center justify-between gap-2">
                        <dt>Last Duration</dt>
                        <dd className="font-mono text-foreground">
                          {provider.last_duration_ms}ms
                        </dd>
                      </div>
                    )}
                    {safeFailure && (
                      <div className="space-y-0.5 pt-0.5">
                        <dt>Failure Category</dt>
                        <dd className="break-words rounded border border-amber-500/30 bg-amber-500/10 px-2 py-1 font-mono text-amber-300">
                          {safeFailure}
                        </dd>
                      </div>
                    )}
                    {safeErrorSummary && (
                      <div className="space-y-0.5 pt-0.5">
                        <dt>Last Error Summary</dt>
                        <dd className="break-words rounded border border-amber-500/20 bg-background/60 px-2 py-1 font-mono text-muted-foreground">
                          {safeErrorSummary}
                        </dd>
                      </div>
                    )}
                  </dl>
                </div>
              )
            })}
          </div>
        )}
      </CardContent>
    </Card>
  )
}
