"use client"

import * as React from "react"
import Link from "next/link"
import { ArrowLeft, Database, ExternalLink, Filter, ShieldAlert } from "lucide-react"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { ErrorState } from "@/components/ui/error-state"
import { LoadingState } from "@/components/ui/loading-state"
import { validateSafeExternalHttpUrl } from "@/lib/api"
import { buildKnowledgeHref } from "@/navigation/phase3-navigation"
import type { ThreatIntelSourceRecord } from "@/types"

interface SourceDetailPanelProps {
  sourceId: string
  source: ThreatIntelSourceRecord | null
  isLoading?: boolean
  sourcesSupported?: boolean
  errorMessage?: string | null
  errorCorrelationId?: string | null
  returnTo?: string | null
  onBack: () => void
  onRetry?: () => void
  onFilterIocsBySource?: (sourceId: string) => void
}

function getOriginSummary(source: ThreatIntelSourceRecord): string {
  if (source.is_mock === true || source.is_live === false) {
    return "Fixture / Non-Live"
  }
  if (source.is_live === true) {
    return "Live Feed"
  }
  return "Configured (Origin Unknown)"
}

export function SourceDetailPanel({
  sourceId,
  source,
  isLoading = false,
  sourcesSupported = true,
  errorMessage = null,
  errorCorrelationId = null,
  returnTo = null,
  onBack,
  onRetry,
  onFilterIocsBySource,
}: SourceDetailPanelProps) {
  const headingRef = React.useRef<HTMLHeadingElement | null>(null)

  React.useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        onBack()
      }
    }
    window.addEventListener("keydown", onKeyDown)
    return () => window.removeEventListener("keydown", onKeyDown)
  }, [onBack])

  React.useEffect(() => {
    headingRef.current?.focus()
  }, [sourceId])

  const safeUrl = source ? validateSafeExternalHttpUrl(source.source_url) : null
  const knowledgeHref = buildKnowledgeHref({
    sourceId: source?.source_id ?? sourceId,
    returnTo,
  })

  return (
    <section aria-label="Threat intelligence source detail view" className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <Button type="button" variant="outline" size="sm" onClick={onBack}>
          <ArrowLeft className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
          Back to Threat Intelligence
        </Button>
        <div className="flex flex-wrap items-center gap-2">
          {source && onFilterIocsBySource && (
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => onFilterIocsBySource(source.source_id)}
            >
              <Filter className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
              Filter IOCs from Source
            </Button>
          )}
          <Link
            href={knowledgeHref}
            className="inline-flex items-center gap-1 rounded-md border border-input bg-background px-2.5 py-1.5 text-xs font-medium text-primary hover:bg-accent focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            <Database className="h-3.5 w-3.5" aria-hidden="true" />
            <span>View Knowledge Docs</span>
          </Link>
        </div>
      </div>

      <Card>
        <CardHeader className="space-y-2">
          <div className="flex flex-wrap items-center gap-2">
            <Badge variant="outline" className="font-mono text-xs">
              {source?.source_id ?? sourceId}
            </Badge>
            {source && (
              <>
                <Badge variant="outline" className="font-mono text-[11px]">
                  {source.source_type}
                </Badge>
                <Badge variant="outline" className="font-mono text-[11px]">
                  Status: {source.ingestion_status}
                </Badge>
                <Badge variant="outline" className="text-[11px]">
                  {getOriginSummary(source)}
                </Badge>
                {(source.trust_tier || source.trust_level) && (
                  <Badge variant="outline" className="font-mono text-[11px]">
                    Trust Tier: {source.trust_tier ?? source.trust_level}
                  </Badge>
                )}
              </>
            )}
          </div>
          <CardTitle ref={headingRef} tabIndex={-1} className="text-base focus:outline-none">
            {source ? source.name : `Knowledge Source: ${sourceId}`}
          </CardTitle>
          <CardDescription>
            Read-only threat-intelligence source provenance, trust tier, format metadata, and
            validation audit status. Feed ingestion controls remain disabled.
          </CardDescription>
        </CardHeader>

        <CardContent className="space-y-4 text-xs">
          {isLoading && !source && (
            <LoadingState text="Loading threat-intelligence source detail..." className="h-[140px]" />
          )}

          {!isLoading && errorMessage && (
            <ErrorState
              title="Unable to load source details"
              description={errorMessage}
              correlationId={errorCorrelationId}
              onRetry={onRetry}
              className="h-[180px]"
            />
          )}

          {!isLoading && !errorMessage && !sourcesSupported && !source && (
            <div
              role="status"
              aria-live="polite"
              className="rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2.5 text-amber-200"
            >
              Dedicated Knowledge Source API Not Mounted Yet (HTTP 404). Cannot resolve live metadata
              for source <code className="font-mono">{sourceId}</code> without fabricating records.
            </div>
          )}

          {!isLoading && !errorMessage && sourcesSupported && !source && (
            <div
              role="status"
              aria-live="polite"
              className="rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2.5 text-amber-200"
            >
              No configured knowledge source matched identifier{" "}
              <code className="font-mono">{sourceId}</code>.
            </div>
          )}

          {source && (
            <>
              <dl className="grid gap-3 rounded-md border bg-muted/20 p-3 sm:grid-cols-2 lg:grid-cols-3">
                <div>
                  <dt className="text-muted-foreground">Source ID</dt>
                  <dd className="mt-0.5 break-all font-mono text-foreground">{source.source_id}</dd>
                </div>
                <div>
                  <dt className="text-muted-foreground">Data Format</dt>
                  <dd className="mt-0.5 font-mono text-foreground">
                    {source.data_format ?? "Not supplied"}
                  </dd>
                </div>
                <div>
                  <dt className="text-muted-foreground">Trust Tier / Level</dt>
                  <dd className="mt-0.5 font-mono text-foreground">
                    {source.trust_tier ?? source.trust_level ?? "Unknown (metadata absent)"}
                  </dd>
                </div>
                <div>
                  <dt className="text-muted-foreground">Operational Status</dt>
                  <dd className="mt-0.5 font-mono text-foreground">
                    {source.operational_status ?? source.ingestion_status}
                  </dd>
                </div>
                <div>
                  <dt className="text-muted-foreground">Last Successful Ingestion</dt>
                  <dd className="mt-0.5 font-mono text-foreground">
                    {source.last_successful_ingestion_at ?? "Not reported"}
                  </dd>
                </div>
                <div>
                  <dt className="text-muted-foreground">Last Attempt</dt>
                  <dd className="mt-0.5 font-mono text-foreground">
                    {source.last_attempt_at ?? "Not reported"}
                  </dd>
                </div>
                <div>
                  <dt className="text-muted-foreground">IOC Count</dt>
                  <dd className="mt-0.5 font-mono text-foreground">
                    {typeof source.ioc_count === "number" ? source.ioc_count : "Not supplied"}
                  </dd>
                </div>
                <div>
                  <dt className="text-muted-foreground">Validation Failures</dt>
                  <dd className="mt-0.5 font-mono text-foreground">
                    {typeof source.validation_failure_count === "number"
                      ? source.validation_failure_count
                      : "Not supplied"}
                  </dd>
                </div>
                <div>
                  <dt className="text-muted-foreground">Source Version</dt>
                  <dd className="mt-0.5 font-mono text-foreground">
                    {source.source_version ?? "Not supplied"}
                  </dd>
                </div>
                <div>
                  <dt className="text-muted-foreground">Retry Status</dt>
                  <dd className="mt-0.5 font-mono text-foreground">
                    {source.retry_status ?? "—"}
                    {source.next_retry_at ? ` (Next: ${source.next_retry_at})` : ""}
                  </dd>
                </div>
                <div>
                  <dt className="text-muted-foreground">Live Network Required</dt>
                  <dd className="mt-0.5 font-mono text-foreground">
                    {typeof source.live_network_required === "boolean"
                      ? source.live_network_required
                        ? "Yes"
                        : "No"
                      : "Unknown"}
                  </dd>
                </div>
                <div>
                  <dt className="text-muted-foreground">Configured by Default</dt>
                  <dd className="mt-0.5 font-mono text-foreground">
                    {typeof source.configured_by_default === "boolean"
                      ? source.configured_by_default
                        ? "Yes"
                        : "No"
                      : "Unknown"}
                  </dd>
                </div>
              </dl>

              {source.supported_ioc_types && source.supported_ioc_types.length > 0 && (
                <div className="space-y-1">
                  <h3 className="font-semibold text-foreground">Supported IOC Types</h3>
                  <div className="flex flex-wrap gap-1.5">
                    {source.supported_ioc_types.map((t) => (
                      <Badge key={t} variant="outline" className="font-mono text-[11px] uppercase">
                        {t}
                      </Badge>
                    ))}
                  </div>
                </div>
              )}

              {source.provenance && (
                <div className="space-y-1">
                  <h3 className="font-semibold text-foreground">Provenance</h3>
                  <p className="break-words rounded border bg-muted/20 p-2.5 text-muted-foreground">
                    {source.provenance}
                  </p>
                </div>
              )}

              {source.description && (
                <div className="space-y-1">
                  <h3 className="font-semibold text-foreground">Description</h3>
                  <p className="break-words whitespace-pre-wrap rounded border bg-muted/20 p-2.5 text-foreground">
                    {source.description}
                  </p>
                </div>
              )}

              {source.error_message && (
                <div
                  role="alert"
                  className="flex items-start gap-1.5 rounded border border-red-500/30 bg-red-500/10 p-2.5 text-red-200"
                >
                  <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
                  <span className="break-words">{source.error_message}</span>
                </div>
              )}

              {source.validation_errors && source.validation_errors.length > 0 && (
                <div className="space-y-1">
                  <h3 className="font-semibold text-foreground">Recent Validation Errors</h3>
                  <ul className="list-disc space-y-1 pl-4 text-amber-200">
                    {source.validation_errors.map((errText, idx) => (
                      <li key={`src-val-${idx}`} className="break-words">
                        {errText}
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              <div className="space-y-1">
                <h3 className="font-semibold text-foreground">Source Reference URL</h3>
                {safeUrl ? (
                  <a
                    href={safeUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1 rounded font-mono text-primary underline-offset-2 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                  >
                    <span className="break-all">{safeUrl}</span>
                    <ExternalLink className="h-3 w-3 shrink-0" aria-hidden="true" />
                  </a>
                ) : source.source_url || source.unsafe_url_blocked ? (
                  <span className="font-mono text-amber-300">[Blocked unsafe reference URL]</span>
                ) : (
                  <span className="text-muted-foreground">No external URL provided.</span>
                )}
              </div>
            </>
          )}
        </CardContent>
      </Card>
    </section>
  )
}
