"use client"

import * as React from "react"
import Link from "next/link"
import { AlertTriangle, ArrowLeft, ExternalLink, ShieldAlert } from "lucide-react"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import { SeverityBadge } from "@/components/ui/severity-badge"
import { LoadingState } from "@/components/ui/loading-state"
import { ErrorState } from "@/components/ui/error-state"
import { EmptyState } from "@/components/ui/empty-state"
import { DetectionStatusBadge, mapDetectionSeverityLevel } from "./detection-status-badge"
import {
  DetectionLifecycleControls,
  type LifecycleStatusErrorState,
} from "./detection-lifecycle-controls"
import { DetectionLifecycleHistory } from "./detection-lifecycle-history"
import {
  buildDetectionsHref,
  buildKnowledgeHref,
  buildThreatIntelHref,
  extractSafeIocDeepLinkTarget,
  validateSafeRouteResourceId,
  type SafeIocDeepLinkTarget,
} from "@/navigation/phase3-navigation"
import { CrossEntityProvenanceChain } from "@/features/threat-intelligence/cross-entity-provenance-chain"
import { isValidRuleId } from "@/lib/api"
import type {
  DetectionLifecycleHistoryEntry,
  DetectionResponse,
  DetectionStatusUpdateRequest,
} from "@/types"

interface DetectionDetailPanelProps {
  detection: DetectionResponse | null
  isLoading: boolean
  error: string | null
  errorCorrelationId?: string | null
  detailRefreshWarning?: string | null
  detailRefreshWarningCorrelationId?: string | null
  history?: DetectionLifecycleHistoryEntry[]
  isHistoryLoading?: boolean
  historyError?: string | null
  historyErrorCorrelationId?: string | null
  historyTotal?: number
  historyLimit?: number
  historyOffset?: number
  historyHasMore?: boolean
  onBack: () => void
  onRetry?: () => void
  onRetryHistory?: () => void
  onHistoryPageChange?: (nextOffset: number) => void
  onStatusUpdated?: (updatedDetection: DetectionResponse) => Promise<void> | void
  onSubmitStatusUpdate?: (
    detectionId: string,
    payload: DetectionStatusUpdateRequest
  ) => Promise<DetectionResponse>
  isUpdatingLifecycle?: boolean
  lifecycleError?: LifecycleStatusErrorState | null
  lifecycleSuccessMessage?: string | null
  onClearLifecycleFeedback?: (detectionId: string) => void
  onRefreshLifecycle?: () => void
}

function DetailRow({
  label,
  value,
  mono = false,
}: {
  label: string
  value?: string | number | null
  mono?: boolean
}) {
  const displayValue =
    value !== null && value !== undefined && String(value).trim() !== ""
      ? String(value)
      : "—"
  return (
    <div className="space-y-0.5">
      <dt className="text-xs font-medium text-muted-foreground">{label}</dt>
      <dd
        className={
          mono ? "break-all font-mono text-xs text-foreground" : "text-xs text-foreground"
        }
      >
        {displayValue}
      </dd>
    </div>
  )
}

function formatDestEndpoint(ip?: string | null, port?: number | null): string | null {
  if (!ip && (port === null || port === undefined)) return null
  if (ip && port !== null && port !== undefined) return `${ip}:${port}`
  return ip ?? `:${port}`
}

export function DetectionDetailPanel({
  detection,
  isLoading,
  error,
  errorCorrelationId = null,
  detailRefreshWarning = null,
  detailRefreshWarningCorrelationId = null,
  history = [],
  isHistoryLoading = false,
  historyError = null,
  historyErrorCorrelationId = null,
  historyTotal,
  historyLimit,
  historyOffset,
  historyHasMore,
  onBack,
  onRetry,
  onRetryHistory,
  onHistoryPageChange,
  onStatusUpdated,
  onSubmitStatusUpdate,
  isUpdatingLifecycle = false,
  lifecycleError = null,
  lifecycleSuccessMessage = null,
  onClearLifecycleFeedback,
  onRefreshLifecycle,
}: DetectionDetailPanelProps) {
  const severityLevel = mapDetectionSeverityLevel(detection?.severity)

  return (
    <Card aria-label="Detection detail view">
      <CardHeader className="flex flex-col gap-3 border-b pb-4 sm:flex-row sm:items-center sm:justify-between">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={onBack}
              aria-label="Back to detections list"
            >
              <ArrowLeft className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
              Back to Detections
            </Button>
            <CardTitle className="text-lg">
              {detection ? detection.rule_name : "Detection Finding Detail"}
            </CardTitle>
          </div>
          <CardDescription>
            Deterministic rule match pattern and linked normalized-event evidence. This finding has not been evaluated by AI agents or threat intelligence.
          </CardDescription>
        </div>
        {detection && (
          <div className="flex flex-wrap items-center gap-2">
            {severityLevel ? (
              <SeverityBadge level={severityLevel} />
            ) : (
              <Badge variant="outline">Severity {detection.severity}</Badge>
            )}
            <DetectionStatusBadge status={detection.status} />
          </div>
        )}
      </CardHeader>

      <CardContent className="space-y-6 pt-6">
        {isLoading && !detection && (
          <LoadingState text="Loading detection detail record..." className="h-[260px]" />
        )}

        {!isLoading && error && !detection && (
          <ErrorState
            title="Unable to Load Detection Detail"
            description={error}
            correlationId={errorCorrelationId}
            onRetry={onRetry}
            className="h-[260px]"
          />
        )}

        {!isLoading && !error && !detection && (
          <EmptyState
            title="Detection finding unavailable"
            description="No detection record was returned for the selected detection ID."
            actionLabel="Back to Detections"
            onAction={onBack}
            className="h-[240px]"
          />
        )}

        {detection && (
          <div className="space-y-6">
            {detailRefreshWarning && (
              <div
                role="alert"
                className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-200"
              >
                <div className="flex items-start gap-2">
                  <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" aria-hidden="true" />
                  <div className="space-y-0.5">
                    <p className="font-medium">Unable to refresh full detection detail</p>
                    <p>{detailRefreshWarning}</p>
                    {detailRefreshWarningCorrelationId && (
                      <p className="font-mono break-all">
                        Request ID: {detailRefreshWarningCorrelationId}
                      </p>
                    )}
                  </div>
                </div>
                {onRetry && (
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={isLoading}
                    onClick={onRetry}
                    aria-label="Retry detection detail refresh"
                  >
                    Retry Refresh
                  </Button>
                )}
              </div>
            )}

            {/* Core Identity, Timestamps & Asset Context */}
            <section
              aria-label="Detection summary metadata"
              className="space-y-3 rounded-md border bg-muted/20 p-4"
            >
              <div className="flex items-center gap-2 border-b pb-2">
                <ShieldAlert className="h-4 w-4 text-primary" aria-hidden="true" />
                <h3 className="text-sm font-semibold">Rule Match Metadata & Assets</h3>
              </div>
              <dl className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                <div className="sm:col-span-2">
                  <DetailRow label="Detection ID" value={detection.detection_id} mono />
                </div>
                {detection.tenant_id && (
                  <DetailRow label="Tenant Scope" value={detection.tenant_id} mono />
                )}
                <DetailRow label="Rule ID" value={detection.rule_id} mono />
                <DetailRow label="Rule Name" value={detection.rule_name} />
                <DetailRow label="Matched Event Count" value={detection.matched_event_count} mono />
                <DetailRow
                  label="Detection Timestamp"
                  value={detection.detection_timestamp}
                  mono
                />
                <DetailRow
                  label="First Observed"
                  value={detection.first_observed_timestamp}
                  mono
                />
                <DetailRow
                  label="Last Observed"
                  value={detection.last_observed_timestamp}
                  mono
                />
                <DetailRow label="Host" value={detection.host} mono />
                <DetailRow label="Source IP" value={detection.source_ip} mono />
                <DetailRow
                  label="Destination"
                  value={formatDestEndpoint(detection.destination_ip, detection.destination_port)}
                  mono
                />
                <DetailRow label="User" value={detection.user} mono />
                <DetailRow label="Domain" value={detection.domain} mono />
                <DetailRow
                  label="Last Status Update"
                  value={detection.status_updated_at}
                  mono
                />
                <DetailRow label="Status Updated By" value={detection.status_updated_by} mono />
                <DetailRow label="Status Reason" value={detection.status_reason} />
                <DetailRow label="Created At" value={detection.created_at} mono />
                <DetailRow label="Updated At" value={detection.updated_at} mono />
              </dl>
              {(() => {
                const iocTargets: SafeIocDeepLinkTarget[] = [
                  detection.source_ip,
                  detection.destination_ip,
                  detection.domain,
                ]
                  .map((v) => extractSafeIocDeepLinkTarget(v))
                  .filter((v): v is SafeIocDeepLinkTarget => v !== null)
                const validRule = isValidRuleId(detection.rule_id) ? detection.rule_id : null
                if (iocTargets.length === 0 && !validRule) return null
                const returnHref = `/detections?detectionId=${encodeURIComponent(detection.detection_id)}`
                return (
                  <div className="flex flex-wrap items-center gap-2 border-t pt-3 text-xs">
                    {iocTargets.map((ioc) => (
                      <Link
                        key={`ti-${ioc.search}`}
                        href={buildThreatIntelHref({
                          search: ioc.search,
                          iocType: ioc.iocType,
                          returnTo: returnHref,
                        })}
                        className="rounded border border-border bg-background px-2 py-0.5 font-mono text-[11px] text-primary hover:bg-muted focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                      >
                        TI Lookup: {ioc.search}
                      </Link>
                    ))}
                    {validRule && (
                      <Link
                        href={buildDetectionsHref({
                          tab: "sigma",
                          ruleId: validRule,
                          returnTo: returnHref,
                        })}
                        className="font-medium text-primary underline-offset-4 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                      >
                        Open Sigma Catalog ({validRule})
                      </Link>
                    )}
                    {iocTargets[0] && (
                      <Link
                        href={buildKnowledgeHref({
                          iocRef: iocTargets[0].search,
                          returnTo: returnHref,
                        })}
                        className="font-medium text-primary underline-offset-4 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                      >
                        Related Knowledge Docs
                      </Link>
                    )}
                  </div>
                )
              })()}
            </section>

            {(() => {
              const returnHref = `/detections?detectionId=${encodeURIComponent(detection.detection_id)}`
              const validRule = isValidRuleId(detection.rule_id) ? detection.rule_id : null
              const primaryEventId =
                detection.evidence_event_ids[0] ?? detection.evidence_refs[0]?.event_id ?? null
              const safeEventId = validateSafeRouteResourceId(primaryEventId)
              const firstIoc =
                [detection.source_ip, detection.destination_ip, detection.domain]
                  .map((v) => extractSafeIocDeepLinkTarget(v))
                  .find((v): v is SafeIocDeepLinkTarget => v !== null) ?? null
              const gaps: string[] = []
              if (!validRule) gaps.push("Invalid or missing rule_id")
              if (!safeEventId) gaps.push("No linked evidence_event_ids recorded")
              if (!firstIoc) gaps.push("DetectionResponse carries rule & event IDs only (no observable IOC pivot)")
              return (
                <CrossEntityProvenanceChain
                  steps={[
                    {
                      key: "det-rule",
                      entityType: "Sigma Rule",
                      state: validRule ? "confirmed" : "incomplete_provenance",
                      statusLabel: validRule ? "Confirmed Backend ID" : "Provenance Incomplete",
                      identifier: detection.rule_id || null,
                      detail: detection.rule_name,
                      href: validRule
                        ? buildDetectionsHref({ tab: "sigma", ruleId: validRule, returnTo: returnHref })
                        : null,
                      linkLabel: "Inspect Rule in Sigma Catalog",
                    },
                    {
                      key: "det-event",
                      entityType: "Evidence Event",
                      state: safeEventId ? "confirmed" : "incomplete_provenance",
                      statusLabel: safeEventId ? "Confirmed Backend ID" : "Provenance Incomplete",
                      identifier: safeEventId,
                      detail: `${detection.evidence_event_ids.length} linked event ID(s)`,
                      href: safeEventId ? `/events?search=${encodeURIComponent(safeEventId)}` : null,
                      linkLabel: "Inspect Event in Explorer",
                    },
                    {
                      key: "det-ioc",
                      entityType: "Candidate Observable",
                      state: firstIoc ? "candidate_pivot" : "absent",
                      statusLabel: firstIoc ? "Candidate Field Value" : "Not Supplied",
                      identifier: firstIoc?.search ?? null,
                      detail: firstIoc
                        ? `Extracted from detection ${firstIoc.iocType ?? "observable"} field (not a backend TI match)`
                        : "No IP/domain indicator present on detection",
                      href: firstIoc
                        ? buildThreatIntelHref({
                            search: firstIoc.search,
                            iocType: firstIoc.iocType,
                            returnTo: returnHref,
                          })
                        : null,
                      linkLabel: "Lookup in TI",
                    },
                    {
                      key: "det-knowledge",
                      entityType: "Knowledge / Context",
                      state: firstIoc ? "candidate_pivot" : "absent",
                      statusLabel: firstIoc ? "Knowledge Lookup Pivot" : "No Observable Pivot",
                      identifier: firstIoc?.search ?? null,
                      detail: firstIoc
                        ? "Pivot to mounted Phase 3 Knowledge Explorer using detection observable."
                        : "No IP/domain identifier supplied for knowledge lookup.",
                      href: firstIoc
                        ? buildKnowledgeHref({ iocRef: firstIoc.search, returnTo: returnHref })
                        : null,
                      linkLabel: "Query Knowledge Base",
                    },
                  ]}
                  provenanceGaps={gaps}
                />
              )
            })()}

            {/* Lifecycle Triage Controls */}
            <DetectionLifecycleControls
              key={detection.detection_id}
              detection={detection}
              onStatusUpdated={onStatusUpdated}
              onSubmitUpdate={onSubmitStatusUpdate}
              isUpdating={isUpdatingLifecycle}
              externalError={lifecycleError}
              externalSuccessMessage={lifecycleSuccessMessage}
              onClearExternalFeedback={onClearLifecycleFeedback}
              onRefreshRequested={onRefreshLifecycle ?? onRetry}
              isRefreshingDetail={isLoading}
            />

            {/* Lifecycle Transition History */}
            <DetectionLifecycleHistory
              history={history}
              isLoading={isHistoryLoading}
              error={historyError}
              errorCorrelationId={historyErrorCorrelationId}
              onRetry={onRetryHistory}
              totalCount={historyTotal}
              limit={historyLimit}
              offset={historyOffset}
              hasMore={historyHasMore}
              onPageChange={onHistoryPageChange}
            />

            {/* Matched Condition Summary */}
            <section
              aria-label="Matched condition summary"
              className="space-y-2 rounded-md border bg-muted/20 p-4"
            >
              <h3 className="text-sm font-semibold">Matched Condition Summary</h3>
              <p className="rounded border bg-background p-3 font-mono text-xs text-foreground break-words">
                {detection.matched_condition_summary || "—"}
              </p>
            </section>

            {/* Evidence Event IDs & Provenance References */}
            <section
              aria-label="Linked evidence event references"
              className="space-y-3 rounded-md border bg-muted/20 p-4"
            >
              <div className="flex flex-wrap items-center justify-between gap-2 border-b pb-2">
                <h3 className="text-sm font-semibold">
                  Evidence Event References ({detection.evidence_refs.length})
                </h3>
                <Link
                  href="/events"
                  className="inline-flex items-center gap-1 text-xs font-medium text-primary hover:underline"
                >
                  <span>Open Event Explorer</span>
                  <ExternalLink className="h-3 w-3" aria-hidden="true" />
                </Link>
              </div>

              {detection.evidence_event_ids.length > 0 && (
                <div className="space-y-1">
                  <p className="text-xs font-medium text-muted-foreground">
                    Evidence Event IDs ({detection.evidence_event_ids.length})
                  </p>
                  <div className="flex flex-wrap gap-1.5">
                    {detection.evidence_event_ids.map((eventId) => (
                      <Link
                        key={eventId}
                        href={`/events?search=${encodeURIComponent(eventId)}`}
                        className="inline-flex items-center gap-1 rounded border bg-background px-2 py-0.5 font-mono text-xs text-foreground hover:border-primary"
                      >
                        <span>{eventId}</span>
                        <ExternalLink className="h-3 w-3 text-muted-foreground" aria-hidden="true" />
                      </Link>
                    ))}
                  </div>
                </div>
              )}

              {detection.evidence_refs.length > 0 ? (
                <div className="overflow-auto">
                  <table aria-label="Detection evidence references table" className="w-full text-left text-xs">
                    <thead className="border-b text-muted-foreground">
                      <tr>
                        <th className="py-2 pr-3 font-medium">Event ID</th>
                        <th className="py-2 pr-3 font-medium">Timestamp</th>
                        <th className="py-2 pr-3 font-medium">Host</th>
                        <th className="py-2 font-medium">Event Type</th>
                      </tr>
                    </thead>
                    <tbody>
                      {detection.evidence_refs.map((ref) => (
                        <tr key={ref.event_id} className="border-b last:border-0">
                          <td className="py-2 pr-3 font-mono">
                            <Link
                              href={`/events?search=${encodeURIComponent(ref.event_id)}`}
                              className="text-primary hover:underline"
                            >
                              {ref.event_id}
                            </Link>
                          </td>
                          <td className="py-2 pr-3 font-mono">{ref.timestamp || "—"}</td>
                          <td className="py-2 pr-3 font-mono">{ref.host || "—"}</td>
                          <td className="py-2 font-mono">{ref.event_type || "—"}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <p className="text-xs text-muted-foreground">
                  No structured evidence references were returned for this detection.
                </p>
              )}
            </section>
          </div>
        )}
      </CardContent>
    </Card>
  )
}
