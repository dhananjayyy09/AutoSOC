"use client"

import * as React from "react"
import {
  AlertTriangle,
  Clock,
  Database,
  ExternalLink,
  RefreshCw,
  ShieldAlert,
} from "lucide-react"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { EmptyState } from "@/components/ui/empty-state"
import { ErrorState } from "@/components/ui/error-state"
import { LoadingState } from "@/components/ui/loading-state"
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table"
import { ProviderStatusPanel } from "@/features/events/provider-status-panel"
import { validateSafeExternalHttpUrl } from "@/lib/api"
import type { ClassifiedApiError } from "@/hooks/error-classification"
import type {
  ThreatIntelProvidersStatusResult,
  ThreatIntelSourceRecord,
  ThreatIntelSourcesResult,
} from "@/types"

export interface PanelApiFailure {
  classified: ClassifiedApiError
  httpStatus: number | null
}

interface KnowledgeSourceStatusPanelProps {
  sourcesResult: ThreatIntelSourcesResult | null
  isLoadingSources: boolean
  sourcesError: PanelApiFailure | null
  onRetrySources?: () => void
  onInspectSource?: (source: ThreatIntelSourceRecord) => void
  onFilterIocsBySource?: (sourceId: string) => void
  providerStatusResult: ThreatIntelProvidersStatusResult | null
  isLoadingProviders: boolean
  providersError: ClassifiedApiError | null
  onRetryProviders?: () => void
}

function getSourceStatusBadgeClass(status: string): string {
  switch (status.trim().toLowerCase()) {
    case "synced":
    case "healthy":
      return "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
    case "ingesting":
    case "idle":
      return "border-blue-500/40 bg-blue-500/10 text-blue-300"
    case "degraded":
      return "border-amber-500/40 bg-amber-500/10 text-amber-300"
    case "failed":
      return "border-red-500/40 bg-red-500/10 text-red-300"
    default:
      return "border-slate-500/40 bg-slate-500/10 text-slate-300"
  }
}

function formatSourceOriginBadge(source: ThreatIntelSourceRecord): {
  label: string
  className: string
} {
  if (source.is_mock === true || source.is_live === false) {
    return {
      label: "Fixture / Non-Live",
      className: "border-amber-500/40 bg-amber-500/10 text-amber-300",
    }
  }
  if (source.is_live === true) {
    return {
      label: "Live Feed",
      className: "border-emerald-500/40 bg-emerald-500/10 text-emerald-300",
    }
  }
  return {
    label: "Configured",
    className: "border-slate-500/40 bg-slate-500/10 text-slate-300",
  }
}

export function KnowledgeSourceStatusPanel({
  sourcesResult,
  isLoadingSources,
  sourcesError,
  onRetrySources,
  onInspectSource,
  onFilterIocsBySource,
  providerStatusResult,
  isLoadingProviders,
  providersError,
  onRetryProviders,
}: KnowledgeSourceStatusPanelProps) {
  const isSourcesPending = Boolean(!sourcesError && sourcesResult && sourcesResult.supported === false)
  const sources = sourcesResult?.items ?? []

  return (
    <div className="space-y-4">
      <Card aria-label="Knowledge and threat-intelligence sources">
        <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
          <div className="space-y-1">
            <CardTitle className="flex items-center gap-2 text-base">
              <Database className="h-4 w-4 text-primary" aria-hidden="true" />
              <span>Knowledge &amp; Threat-Intelligence Sources</span>
              {isSourcesPending && (
                <Badge
                  variant="outline"
                  className="border-amber-500/40 bg-amber-500/10 text-[11px] text-amber-300"
                >
                  Week 8 Endpoint Pending
                </Badge>
              )}
              {sourcesResult?.supported && (
                <Badge
                  variant="outline"
                  className="border-emerald-500/40 bg-emerald-500/10 text-[11px] text-emerald-300"
                >
                  Live Source Contract
                </Badge>
              )}
              {typeof sourcesResult?.ti_enabled === "boolean" && (
                <Badge variant="outline" className="font-mono text-[10px]">
                  {sourcesResult.ti_enabled ? "TI Enabled" : "TI Disabled"}
                </Badge>
              )}
              {typeof sourcesResult?.ti_persistence_enabled === "boolean" && (
                <Badge variant="outline" className="font-mono text-[10px]">
                  {sourcesResult.ti_persistence_enabled
                    ? "Persistence Enabled"
                    : "Persistence Disabled"}
                </Badge>
              )}
              {typeof sourcesResult?.ti_feed_ingestion_enabled === "boolean" && (
                <Badge variant="outline" className="font-mono text-[10px]">
                  {sourcesResult.ti_feed_ingestion_enabled
                    ? "Feed Ingestion Enabled"
                    : "Feed Ingestion Disabled"}
                </Badge>
              )}
            </CardTitle>
            <CardDescription>
              Read-only source ingestion health, validation counts, and freshness timestamps from
              configured feeds. Triggering feed ingestion stays disabled until backend ingestion
              endpoints and RBAC controls are finalized.
            </CardDescription>
          </div>
          {onRetrySources && (
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={onRetrySources}
              disabled={isLoadingSources}
              aria-label="Refresh knowledge source status"
            >
              <RefreshCw
                className={isLoadingSources ? "mr-1.5 h-3.5 w-3.5 animate-spin" : "mr-1.5 h-3.5 w-3.5"}
                aria-hidden="true"
              />
              Refresh Sources
            </Button>
          )}
        </CardHeader>

        <CardContent className="space-y-3">
          {isLoadingSources && !sourcesResult && !sourcesError && (
            <LoadingState
              text="Loading knowledge source status..."
              className="h-[140px]"
            />
          )}

          {sourcesError && (
            <ErrorState
              title={
                sourcesError.httpStatus === 401
                  ? "Authentication required for knowledge sources"
                  : sourcesError.httpStatus === 403
                    ? "Access denied viewing knowledge sources"
                    : "Unable to load knowledge source status"
              }
              description={sourcesError.classified.userMessage}
              correlationId={sourcesError.classified.correlationId}
              onRetry={onRetrySources}
            />
          )}

          {!isLoadingSources && isSourcesPending && (
            <div
              role="status"
              aria-live="polite"
              className="flex items-start gap-2.5 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2.5 text-xs text-amber-200"
            >
              <Clock className="mt-0.5 h-4 w-4 shrink-0 text-amber-300" aria-hidden="true" />
              <div className="space-y-1">
                <p className="font-medium text-foreground">
                  Dedicated Knowledge Source API Not Mounted Yet (HTTP 404)
                </p>
                <p className="text-muted-foreground">
                  <code>GET /api/v1/threat-intelligence/sources</code> is pending DJ &amp; Pranjal
                  Week 8 backend implementation. IOC counts, feed freshness, and ingestion trigger
                  controls are intentionally omitted until live backend endpoints are mounted.
                </p>
              </div>
            </div>
          )}

          {!isLoadingSources && !sourcesError && sourcesResult?.supported && sources.length === 0 && (
            <EmptyState
              title="No knowledge sources configured"
              description="The backend returned zero configured threat-intelligence feed sources."
              className="h-[150px]"
            />
          )}

          {!sourcesError && sourcesResult?.supported && sources.length > 0 && (
            <div className="overflow-x-auto">
              <Table aria-label="Configured threat-intelligence sources">
                <TableHeader>
                  <TableRow>
                    <TableHead>Source</TableHead>
                    <TableHead>Type &amp; Origin</TableHead>
                    <TableHead>Ingestion Status</TableHead>
                    <TableHead>Last Successful Ingestion</TableHead>
                    <TableHead>IOC Count</TableHead>
                    <TableHead>Validation &amp; Errors</TableHead>
                    <TableHead>Retry Status</TableHead>
                    {(onInspectSource || onFilterIocsBySource) && (
                      <TableHead className="text-right">Details</TableHead>
                    )}
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {sources.map((src) => {
                    const originBadge = formatSourceOriginBadge(src)
                    const safeUrl = validateSafeExternalHttpUrl(src.source_url)
                    return (
                      <TableRow key={src.source_id}>
                        <TableCell className="min-w-[160px] text-xs">
                          <div className="font-medium text-foreground">{src.name}</div>
                          <div className="font-mono text-[11px] text-muted-foreground">
                            {src.source_id}
                            {src.source_version ? ` · v${src.source_version}` : ""}
                          </div>
                          {src.description && (
                            <p className="mt-0.5 text-[11px] text-muted-foreground">
                              {src.description}
                            </p>
                          )}
                          {src.provenance && (
                            <p className="mt-0.5 text-[11px] text-muted-foreground">
                              Provenance: {src.provenance}
                            </p>
                          )}
                          {safeUrl ? (
                            <a
                              href={safeUrl}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="mt-1 inline-flex items-center gap-1 text-[11px] text-primary underline-offset-2 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                            >
                              <span>Source Spec</span>
                              <ExternalLink className="h-3 w-3" aria-hidden="true" />
                            </a>
                          ) : src.source_url || src.unsafe_url_blocked ? (
                            <span className="mt-1 block font-mono text-[11px] text-amber-300">
                              {src.source_url ?? "Source URL"} [Blocked Unsafe URL]
                            </span>
                          ) : null}
                        </TableCell>
                        <TableCell className="text-xs">
                          <div className="flex flex-wrap gap-1">
                            <Badge variant="outline" className="font-mono text-[11px]">
                              {src.source_type}
                            </Badge>
                            {src.data_format && (
                              <Badge variant="outline" className="font-mono text-[11px]">
                                {src.data_format}
                              </Badge>
                            )}
                            {(src.trust_tier || src.trust_level) && (
                              <Badge variant="outline" className="font-mono text-[11px]">
                                trust: {src.trust_tier ?? src.trust_level}
                              </Badge>
                            )}
                            <Badge variant="outline" className={originBadge.className}>
                              {originBadge.label}
                            </Badge>
                          </div>
                          {src.supported_ioc_types && src.supported_ioc_types.length > 0 && (
                            <div className="mt-1 flex flex-wrap gap-1">
                              {src.supported_ioc_types.map((iocType) => (
                                <Badge
                                  key={`${src.source_id}-${iocType}`}
                                  variant="outline"
                                  className="font-mono text-[10px] uppercase"
                                >
                                  {iocType}
                                </Badge>
                              ))}
                            </div>
                          )}
                        </TableCell>
                        <TableCell className="text-xs">
                          <Badge
                            variant="outline"
                            className={getSourceStatusBadgeClass(src.ingestion_status)}
                          >
                            {src.ingestion_status}
                          </Badge>
                        </TableCell>
                        <TableCell className="font-mono text-xs text-muted-foreground">
                          {src.last_successful_ingestion_at ?? "Not reported"}
                        </TableCell>
                        <TableCell className="font-mono text-xs">
                          {typeof src.ioc_count === "number" ? src.ioc_count : "Not supplied"}
                        </TableCell>
                        <TableCell className="max-w-xs text-xs">
                          {typeof src.validation_failure_count === "number" && (
                            <div className="flex items-center gap-1 font-mono text-[11px]">
                              {src.validation_failure_count > 0 ? (
                                <AlertTriangle
                                  className="h-3.5 w-3.5 text-amber-400"
                                  aria-hidden="true"
                                />
                              ) : null}
                              <span>Failures: {src.validation_failure_count}</span>
                            </div>
                          )}
                          {src.error_message && (
                            <div className="mt-1 flex items-start gap-1 rounded border border-red-500/30 bg-red-500/10 px-2 py-1 text-[11px] text-red-200">
                              <ShieldAlert className="mt-0.5 h-3 w-3 shrink-0" aria-hidden="true" />
                              <span className="break-words">{src.error_message}</span>
                            </div>
                          )}
                          {src.validation_errors && src.validation_errors.length > 0 && (
                            <ul className="mt-1 list-disc space-y-0.5 pl-4 text-[11px] text-amber-200">
                              {src.validation_errors.slice(0, 3).map((errText, errIdx) => (
                                <li key={`${src.source_id}-val-${errIdx}`} className="break-words">
                                  {errText}
                                </li>
                              ))}
                            </ul>
                          )}
                          {src.validation_failure_count === null &&
                            !src.error_message &&
                            (!src.validation_errors || src.validation_errors.length === 0) && (
                              <span className="text-muted-foreground">None reported</span>
                            )}
                        </TableCell>
                        <TableCell className="font-mono text-xs text-muted-foreground">
                          <div>{src.retry_status ?? "—"}</div>
                          {src.next_retry_at && (
                            <div className="text-[11px]">Next: {src.next_retry_at}</div>
                          )}
                        </TableCell>
                        {(onInspectSource || onFilterIocsBySource) && (
                          <TableCell className="text-right">
                            <div className="flex flex-wrap justify-end gap-1.5">
                              {onInspectSource && (
                                <Button
                                  type="button"
                                  variant="outline"
                                  size="sm"
                                  data-focus-restore-key={`source:${src.source_id}`}
                                  aria-label={`Inspect source ${src.source_id}`}
                                  onClick={() => onInspectSource(src)}
                                >
                                  Source Details
                                </Button>
                              )}
                              {onFilterIocsBySource && (
                                <Button
                                  type="button"
                                  variant="ghost"
                                  size="sm"
                                  aria-label={`Filter IOCs from ${src.source_id}`}
                                  onClick={() => onFilterIocsBySource(src.source_id)}
                                >
                                  Filter IOCs
                                </Button>
                              )}
                            </div>
                          </TableCell>
                        )}
                      </TableRow>
                    )
                  })}
                </TableBody>
              </Table>
            </div>
          )}
        </CardContent>
      </Card>

      <ProviderStatusPanel
        providers={providerStatusResult?.providers ?? null}
        tiEnabled={providerStatusResult?.ti_enabled ?? null}
        generatedAt={providerStatusResult?.generated_at ?? null}
        isLoading={isLoadingProviders}
        error={providersError?.userMessage ?? null}
        errorCategory={providersError?.category ?? null}
        errorCorrelationId={providersError?.correlationId ?? null}
        onRetry={onRetryProviders}
        backendSupported={providerStatusResult?.supported ?? true}
      />
    </div>
  )
}
