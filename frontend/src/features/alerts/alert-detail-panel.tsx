"use client"

import * as React from "react"
import Link from "next/link"
import { ArrowLeft, BookOpen, ExternalLink, Shield, ShieldAlert } from "lucide-react"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import { SeverityBadge } from "@/components/ui/severity-badge"
import { LoadingState } from "@/components/ui/loading-state"
import { ErrorState } from "@/components/ui/error-state"
import { EmptyState } from "@/components/ui/empty-state"
import {
  formatSafeDetectionEvidenceValue,
  normalizeMitreTacticQueryParam,
  normalizeMitreTechniqueIdParam,
} from "@/lib/api"
import {
  buildAiFoundationHref,
  buildDetectionsHref,
  buildKnowledgeHref,
  buildMitreHref,
  buildThreatIntelHref,
  extractSafeIocDeepLinkTarget,
  validateSafeRouteResourceId,
  type SafeIocDeepLinkTarget,
} from "@/navigation/phase3-navigation"
import { isValidRuleId } from "@/lib/api"
import { CrossEntityProvenanceChain } from "@/features/threat-intelligence/cross-entity-provenance-chain"
import {
  AlertStatusBadge,
  formatAlertUtcTimestamp,
  mapAlertSeverityToLevel,
} from "./alert-status-badge"
import { AlertStatusControls } from "./alert-status-controls"
import type {
  AlertDetailResponse,
  AlertResponse,
  AlertStatusUpdateRequest,
  AuthSessionStatus,
} from "@/types"

interface AlertDetailPanelProps {
  alert: AlertDetailResponse | null
  isLoading: boolean
  error: string | null
  errorTitle?: string
  errorCorrelationId?: string | null
  errorHttpStatus?: number | null
  canMutate?: boolean
  authStatus?: AuthSessionStatus
  onBack: () => void
  onRetry?: () => void
  onAlertUpdated?: (updatedAlert: AlertResponse) => void
  onSubmitStatusUpdate?: (
    alertId: string,
    payload: AlertStatusUpdateRequest
  ) => Promise<AlertResponse>
}

function DetailField({
  label,
  value,
  mono = false,
}: {
  label: string
  value?: string | number | null
  mono?: boolean
}) {
  const display =
    value !== null && value !== undefined && String(value).trim() !== ""
      ? String(value)
      : "—"
  return (
    <div className="space-y-0.5">
      <dt className="text-xs font-medium text-muted-foreground">{label}</dt>
      <dd
        className={
          mono
            ? "break-all font-mono text-xs text-foreground"
            : "break-words text-xs text-foreground"
        }
      >
        {display}
      </dd>
    </div>
  )
}

export function AlertDetailPanel({
  alert,
  isLoading,
  error,
  errorTitle = "Unable to Load Alert Detail",
  errorCorrelationId = null,
  errorHttpStatus = null,
  canMutate = false,
  authStatus = "unauthenticated",
  onBack,
  onRetry,
  onAlertUpdated,
  onSubmitStatusUpdate,
}: AlertDetailPanelProps) {
  const severityLevel = mapAlertSeverityToLevel(alert?.severity)
  const evidenceItems = alert
    ? alert.evidence_summary?.length
      ? alert.evidence_summary
      : alert.evidence ?? []
    : []
  const detectionRefs = alert
    ? alert.linked_detection_result_ids?.length
      ? alert.linked_detection_result_ids
      : alert.detection_result_ids ?? []
    : []
  const eventIds = alert?.event_ids ?? []
  const linkedEvents = alert?.linked_events ?? []
  const lifecycleHistory = alert?.lifecycle_history ?? []

  return (
    <Card aria-label="Alert detail view">
      <CardHeader className="flex flex-col gap-3 border-b pb-4 sm:flex-row sm:items-center sm:justify-between">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={onBack}
              aria-label="Back to alerts list"
            >
              <ArrowLeft className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
              Back to Alerts
            </Button>
            <CardTitle className="text-lg">
              {alert ? alert.title || alert.rule_name : "Alert Detail"}
            </CardTitle>
          </div>
          <CardDescription>
            Deduplicated alert metadata, provenance references, normalized event evidence, and backend status lifecycle.
          </CardDescription>
        </div>
        {alert && (
          <div className="flex flex-wrap items-center gap-2">
            {severityLevel ? (
              <SeverityBadge
                level={severityLevel}
                aria-label={`Severity ${alert.severity} (${severityLevel})`}
              />
            ) : (
              <Badge variant="outline">Severity {alert.severity}</Badge>
            )}
            <AlertStatusBadge status={alert.status} />
            <Badge variant="secondary" className="font-mono text-xs">
              ×{alert.detection_count}
            </Badge>
          </div>
        )}
      </CardHeader>

      <CardContent className="space-y-6 pt-6">
        {isLoading && !alert && (
          <LoadingState text="Loading alert detail record..." className="h-[260px]" />
        )}

        {!isLoading && error && !alert && (
          <div className="space-y-3">
            <ErrorState
              title={errorTitle}
              description={error}
              correlationId={errorCorrelationId}
              onRetry={onRetry}
              className="h-[260px]"
            />
            {errorHttpStatus === 401 && (
              <div className="flex justify-center">
                <Link
                  href="/login?next=%2Falerts"
                  className="text-xs font-medium text-primary hover:underline"
                >
                  Sign In to View Alert Detail
                </Link>
              </div>
            )}
          </div>
        )}

        {!isLoading && error && alert && (
          <div
            role="alert"
            className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2.5 text-xs text-destructive"
          >
            <div className="space-y-0.5">
              <p className="font-medium">{errorTitle}</p>
              <p>{error}</p>
              {errorCorrelationId && (
                <p className="font-mono text-[11px]">Request ID: {errorCorrelationId}</p>
              )}
            </div>
            <div className="flex items-center gap-2">
              {errorHttpStatus === 401 && (
                <Link
                  href="/login?next=%2Falerts"
                  className="font-medium text-primary underline-offset-2 hover:underline"
                >
                  Sign In
                </Link>
              )}
              {onRetry && (
                <Button type="button" size="sm" variant="outline" onClick={onRetry}>
                  Retry
                </Button>
              )}
            </div>
          </div>
        )}

        {!isLoading && !error && !alert && (
          <EmptyState
            title="Alert record unavailable"
            description="No alert detail record was returned for the selected alert identifier."
            actionLabel="Back to Alerts"
            onAction={onBack}
            className="h-[240px]"
          />
        )}

        {alert && (
          <div className="space-y-6">
            {/* Core Metadata */}
            <section
              aria-label="Alert core metadata"
              className="space-y-3 rounded-md border bg-muted/20 p-4"
            >
              <div className="flex items-center gap-2 border-b pb-2">
                <ShieldAlert className="h-4 w-4 text-primary" aria-hidden="true" />
                <h3 className="text-sm font-semibold">Alert Identity, Host & Timestamps</h3>
              </div>

              <dl className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                <div className="sm:col-span-2">
                  <DetailField label="Alert ID" value={alert.alert_id} mono />
                </div>
                {alert.tenant_id && (
                  <DetailField label="Tenant Scope" value={alert.tenant_id} mono />
                )}
                <DetailField label="Detector ID" value={alert.detector_id} mono />
                <DetailField label="Detector Type" value={alert.detector_type} mono />
                <DetailField label="Detector Version" value={alert.detector_version} mono />
                <DetailField label="Rule Name" value={alert.rule_name} />
                <DetailField label="Rule Family" value={alert.rule_family} mono />
                <div className="space-y-0.5">
                  <dt className="text-xs font-medium text-muted-foreground">Rule ID</dt>
                  <dd className="font-mono text-xs">
                    {alert.rule_id && isValidRuleId(alert.rule_id) ? (
                      <Link
                        href={buildDetectionsHref({
                          ruleId: alert.rule_id,
                          returnTo: `/alerts?alertId=${encodeURIComponent(alert.alert_id)}`,
                        })}
                        className="inline-flex items-center gap-1 text-primary hover:underline"
                      >
                        <span className="break-all">{alert.rule_id}</span>
                        <ExternalLink className="h-3 w-3 shrink-0" aria-hidden="true" />
                      </Link>
                    ) : (
                      <span className="break-all">{alert.rule_id || "—"}</span>
                    )}
                  </dd>
                </div>
                {alert.model_id && <DetailField label="Model ID" value={alert.model_id} mono />}
                <DetailField label="Host" value={alert.host} mono />
                <DetailField label="User" value={alert.user} mono />
                <DetailField label="Source IP" value={alert.source_ip} mono />
                <DetailField
                  label="Destination"
                  value={
                    alert.destination_ip
                      ? alert.destination_port !== null && alert.destination_port !== undefined
                        ? `${alert.destination_ip}:${alert.destination_port}`
                        : alert.destination_ip
                      : null
                  }
                  mono
                />
                <DetailField label="Source Type" value={alert.source_type} mono />
                <DetailField label="Occurrence Count" value={alert.detection_count} mono />
                <DetailField
                  label="Confidence"
                  value={
                    typeof alert.confidence === "number"
                      ? `${Math.round(alert.confidence * 100)}%`
                      : null
                  }
                  mono
                />
                <DetailField label="Assigned To" value={alert.assigned_to} mono />
                <div className="space-y-0.5">
                  <dt className="text-xs font-medium text-muted-foreground">Related Incident</dt>
                  <dd className="font-mono text-xs">
                    {alert.incident_id ? (
                      <Link
                        href={`/incidents?incidentId=${encodeURIComponent(alert.incident_id)}`}
                        className="inline-flex items-center gap-1 text-primary hover:underline"
                      >
                        <span className="break-all">{alert.incident_id}</span>
                        <ExternalLink className="h-3 w-3 shrink-0" aria-hidden="true" />
                      </Link>
                    ) : (
                      "—"
                    )}
                  </dd>
                </div>
                <DetailField
                  label="First Seen (Event)"
                  value={formatAlertUtcTimestamp(alert.first_seen)}
                  mono
                />
                <DetailField
                  label="Last Seen (Event)"
                  value={formatAlertUtcTimestamp(alert.last_seen)}
                  mono
                />
                <DetailField
                  label="Created At"
                  value={formatAlertUtcTimestamp(alert.created_at)}
                  mono
                />
                <DetailField
                  label="Updated At"
                  value={formatAlertUtcTimestamp(alert.updated_at)}
                  mono
                />
                {alert.status_updated_at && (
                  <DetailField
                    label="Status Updated At"
                    value={formatAlertUtcTimestamp(alert.status_updated_at)}
                    mono
                  />
                )}
                {alert.status_updated_by && (
                  <DetailField label="Status Updated By" value={alert.status_updated_by} mono />
                )}
                <DetailField
                  label="Latest Detection Result"
                  value={alert.latest_detection_result_id}
                  mono
                />
                <DetailField
                  label="Dedup Hash"
                  value={alert.dedup_hash}
                  mono
                />
              </dl>

              {alert.description && (
                <div className="border-t pt-3">
                  <p className="text-xs font-medium text-muted-foreground">Description</p>
                  <p className="mt-1 text-xs text-foreground break-words">{alert.description}</p>
                </div>
              )}

              {alert.explanation && (
                <div className="border-t pt-3">
                  <p className="text-xs font-medium text-muted-foreground">Rule Explanation</p>
                  <p className="mt-1 rounded border bg-background p-2.5 font-mono text-xs text-foreground break-words">
                    {alert.explanation}
                  </p>
                </div>
              )}

              {(() => {
                const currentAlertHref = `/alerts?alertId=${encodeURIComponent(alert.alert_id)}`
                const safeTactics = (alert.mitre_tactics ?? []).map((tactic) => ({
                  raw: tactic,
                  safe: normalizeMitreTacticQueryParam(tactic),
                }))
                const safeTechniques = (alert.mitre_techniques ?? []).map((tech) => ({
                  raw: tech,
                  safe: normalizeMitreTechniqueIdParam(tech),
                }))
                const iocCandidates = [
                  alert.source_ip,
                  alert.destination_ip,
                  ...(alert.matched_indicators ?? []),
                  ...evidenceItems.flatMap((item) => [
                    item.indicator,
                    typeof item.value === "string" ? item.value : null,
                  ]),
                ]
                const safeIocTargets: SafeIocDeepLinkTarget[] = []
                const seenIocs = new Set<string>()
                for (const candidate of iocCandidates) {
                  const target = extractSafeIocDeepLinkTarget(candidate)
                  if (target && !seenIocs.has(target.search)) {
                    seenIocs.add(target.search)
                    safeIocTargets.push(target)
                  }
                }
                const firstSafeTech = safeTechniques.find((entry) => entry.safe !== null)?.safe ?? null
                const firstSafeTactic = safeTactics.find((entry) => entry.safe !== null)?.safe ?? null
                const firstSafeIoc = safeIocTargets[0]?.search ?? null
                const hasPivotStrip =
                  safeTactics.length > 0 ||
                  safeTechniques.length > 0 ||
                  safeIocTargets.length > 0 ||
                  Boolean(alert.latest_detection_result_id)

                if (!hasPivotStrip) return null

                return (
                  <div className="space-y-2 border-t pt-3">
                    {(safeTactics.length > 0 || safeTechniques.length > 0) && (
                      <div className="flex flex-wrap items-center gap-1.5">
                        {safeTactics.map(({ raw, safe }) =>
                          safe ? (
                            <Link
                              key={`tac-${raw}`}
                              href={buildMitreHref({ tactic: safe, returnTo: currentAlertHref })}
                              className="inline-flex items-center gap-1 rounded-md border border-primary/40 bg-primary/10 px-2 py-0.5 font-mono text-[11px] font-medium text-primary hover:bg-primary/20 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                            >
                              <Shield className="h-3 w-3" aria-hidden="true" />
                              <span>{raw}</span>
                            </Link>
                          ) : (
                            <Badge key={`tac-${raw}`} variant="secondary" className="font-mono text-[11px]">
                              {raw}
                            </Badge>
                          )
                        )}
                        {safeTechniques.map(({ raw, safe }) =>
                          safe ? (
                            <Link
                              key={`tech-${raw}`}
                              href={buildMitreHref({
                                techniqueId: safe,
                                returnTo: currentAlertHref,
                              })}
                              className="inline-flex items-center rounded-md border border-primary/40 bg-primary/10 px-2 py-0.5 font-mono text-[11px] font-medium text-primary hover:bg-primary/20 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                            >
                              {raw}
                            </Link>
                          ) : (
                            <Badge key={`tech-${raw}`} variant="outline" className="font-mono text-[11px]">
                              {raw}
                            </Badge>
                          )
                        )}
                      </div>
                    )}
                    <div className="flex flex-wrap items-center gap-2 text-xs">
                      {safeIocTargets.slice(0, 4).map((ioc) => (
                        <Link
                          key={`ti-${ioc.search}`}
                          href={buildThreatIntelHref({
                            search: ioc.search,
                            iocType: ioc.iocType,
                            mitreTechnique: firstSafeTech,
                            returnTo: currentAlertHref,
                          })}
                          className="inline-flex items-center gap-1 rounded border border-border bg-background px-2 py-0.5 font-mono text-[11px] text-primary hover:bg-muted focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                        >
                          TI Lookup: {ioc.search}
                        </Link>
                      ))}
                      {(firstSafeTech || firstSafeTactic || firstSafeIoc) && (
                        <Link
                          href={buildKnowledgeHref({
                            mitreTechnique: firstSafeTech,
                            mitreTactic: firstSafeTactic,
                            iocRef: firstSafeIoc,
                            returnTo: currentAlertHref,
                          })}
                          className="inline-flex items-center gap-1 font-medium text-primary underline-offset-4 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                        >
                          <BookOpen className="h-3.5 w-3.5" aria-hidden="true" />
                          <span>Related Knowledge Docs</span>
                        </Link>
                      )}
                      <Link
                        href={buildAiFoundationHref({
                          alertId: alert.alert_id,
                          incidentId: alert.incident_id,
                          mitreTechnique: firstSafeTech,
                          mitreTactic: firstSafeTactic,
                          iocRef: firstSafeIoc,
                          returnTo: currentAlertHref,
                        })}
                        className="inline-flex items-center gap-1 font-medium text-primary underline-offset-4 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                      >
                        <Shield className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>Investigate in AI Foundation (Advisory)</span>
                      </Link>
                      {alert.latest_detection_result_id && (
                        <Link
                          href={buildDetectionsHref({
                            tab: "results",
                            resultId: alert.latest_detection_result_id,
                            returnTo: currentAlertHref,
                          })}
                          className="inline-flex items-center gap-1 font-medium text-primary underline-offset-4 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                        >
                          <span>Inspect Latest Detection Result</span>
                          <ExternalLink className="h-3 w-3" aria-hidden="true" />
                        </Link>
                      )}
                    </div>
                  </div>
                )
              })()}
            </section>

            {(() => {
              const currentAlertHref = `/alerts?alertId=${encodeURIComponent(alert.alert_id)}`
              const safeIncidentId = validateSafeRouteResourceId(alert.incident_id)
              const primaryResultId = validateSafeRouteResourceId(
                alert.latest_detection_result_id ?? detectionRefs[0] ?? null
              )
              const primaryEventId = validateSafeRouteResourceId(
                eventIds[0] ?? linkedEvents[0]?.event_id ?? null
              )
              const firstTech =
                (alert.mitre_techniques ?? [])
                  .map((t) => normalizeMitreTechniqueIdParam(t))
                  .find((t): t is string => t !== null) ?? null
              const firstIoc =
                [
                  alert.source_ip,
                  alert.destination_ip,
                  ...(alert.matched_indicators ?? []),
                  ...evidenceItems.flatMap((i) => [i.indicator, typeof i.value === "string" ? i.value : null]),
                ]
                  .map((c) => extractSafeIocDeepLinkTarget(c))
                  .find((c): c is SafeIocDeepLinkTarget => c !== null) ?? null
              const gaps: string[] = []
              if (!primaryResultId) gaps.push("No DetectionResult ID linked to AlertResponse")
              if (!primaryEventId) gaps.push("No source event IDs linked to AlertResponse")
              if (!firstTech) gaps.push("No validated MITRE ATT&CK technique IDs returned on alert")
              return (
                <CrossEntityProvenanceChain
                  steps={[
                    {
                      key: "alert-incident",
                      entityType: "Correlated Incident",
                      state: safeIncidentId ? "confirmed" : "absent",
                      statusLabel: safeIncidentId ? "Confirmed Backend ID" : "Standalone Alert",
                      identifier: safeIncidentId,
                      detail: safeIncidentId
                        ? `Rule family: ${alert.rule_family ?? "unspecified"}`
                        : "Alert is not linked to an incident_id",
                      href: safeIncidentId
                        ? `/incidents?incidentId=${encodeURIComponent(safeIncidentId)}`
                        : null,
                      linkLabel: "Inspect Correlated Incident",
                    },
                    {
                      key: "alert-detres",
                      entityType: "DetectionResult",
                      state: primaryResultId ? "confirmed" : "incomplete_provenance",
                      statusLabel: primaryResultId ? "Confirmed Backend ID" : "Provenance Incomplete",
                      identifier: primaryResultId,
                      detail: `${detectionRefs.length} linked detection result(s)`,
                      href: primaryResultId
                        ? buildDetectionsHref({
                            tab: "results",
                            resultId: primaryResultId,
                            returnTo: currentAlertHref,
                          })
                        : null,
                      linkLabel: "Inspect DetectionResult",
                    },
                    {
                      key: "alert-event",
                      entityType: "Source Event",
                      state: primaryEventId ? "confirmed" : "incomplete_provenance",
                      statusLabel: primaryEventId ? "Confirmed Backend ID" : "Provenance Incomplete",
                      identifier: primaryEventId,
                      detail: `${Math.max(eventIds.length, linkedEvents.length)} linked source event(s)`,
                      href: primaryEventId ? `/events?search=${encodeURIComponent(primaryEventId)}` : null,
                      linkLabel: "Inspect Source Event",
                    },
                    {
                      key: "alert-phase3",
                      entityType: "Phase 3 Evidence",
                      state: firstTech || firstIoc ? "candidate_pivot" : "absent",
                      statusLabel: firstTech || firstIoc ? "Phase 3 Lookup Pivot" : "No ATT&CK / IOC Pivot",
                      identifier: firstTech ?? firstIoc?.search ?? null,
                      detail:
                        firstTech || firstIoc
                          ? "Validated ATT&CK/IOC pivot to mounted Phase 3 Knowledge & TI views"
                          : "No ATT&CK or IOC identifier extracted",
                      href:
                        firstTech || firstIoc
                          ? buildKnowledgeHref({
                              mitreTechnique: firstTech,
                              iocRef: firstIoc?.search ?? null,
                              returnTo: currentAlertHref,
                            })
                          : null,
                      linkLabel: "Open Knowledge Base",
                    },
                  ]}
                  provenanceGaps={gaps}
                />
              )
            })()}

            {/* Status Workflow Controls */}
            <AlertStatusControls
              alert={alert}
              canMutate={canMutate}
              authStatus={authStatus}
              onAlertUpdated={onAlertUpdated}
              onConflictRefresh={onRetry}
              onSubmitUpdate={onSubmitStatusUpdate}
            />

            {/* DetectionResult References & Evidence */}
            <section
              aria-label="Alert evidence and detection references"
              className="space-y-3 rounded-md border bg-muted/20 p-4"
            >
              <div className="flex flex-wrap items-center justify-between gap-2 border-b pb-2">
                <h3 className="text-sm font-semibold">
                  Detection Evidence & DetectionResult References
                </h3>
                <Link
                  href="/detections"
                  className="inline-flex items-center gap-1 text-xs font-medium text-primary hover:underline"
                >
                  <span>Open Detections</span>
                  <ExternalLink className="h-3 w-3" aria-hidden="true" />
                </Link>
              </div>

              {detectionRefs.length > 0 ? (
                <div className="space-y-1">
                  <p className="text-xs font-medium text-muted-foreground">
                    Linked DetectionResult IDs ({detectionRefs.length})
                  </p>
                  <div className="flex flex-wrap gap-1.5">
                    {detectionRefs.map((detId) => {
                      const safeDetId = validateSafeRouteResourceId(detId)
                      return safeDetId ? (
                        <Link
                          key={detId}
                          href={buildDetectionsHref({
                            tab: "results",
                            resultId: safeDetId,
                            returnTo: `/alerts?alertId=${encodeURIComponent(alert.alert_id)}`,
                          })}
                          className="inline-flex items-center gap-1 rounded border bg-background px-2 py-0.5 font-mono text-xs text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                        >
                          <span className="break-all">{detId}</span>
                          <ExternalLink className="h-3 w-3 shrink-0" aria-hidden="true" />
                        </Link>
                      ) : (
                        <span
                          key={detId}
                          className="break-all rounded border bg-background px-2 py-0.5 font-mono text-xs text-foreground"
                        >
                          {detId}
                        </span>
                      )
                    })}
                  </div>
                </div>
              ) : (
                <p className="text-xs text-muted-foreground">
                  No additional DetectionResult references attached.
                </p>
              )}

              {(alert.matched_indicators?.length ?? 0) > 0 && (
                <div className="space-y-1">
                  <p className="text-xs font-medium text-muted-foreground">
                    Matched Indicators ({alert.matched_indicators!.length})
                  </p>
                  <div className="flex flex-wrap gap-1.5">
                    {alert.matched_indicators!.map((indicator, idx) => (
                      <Badge
                        key={`${indicator}-${idx}`}
                        variant="outline"
                        className="max-w-full break-all font-mono text-[11px]"
                      >
                        {formatSafeDetectionEvidenceValue(indicator, 180)}
                      </Badge>
                    ))}
                  </div>
                </div>
              )}

              {evidenceItems.length > 0 ? (
                <div className="overflow-x-auto">
                  <table aria-label="Alert evidence summary table" className="w-full text-left text-xs">
                    <thead className="border-b text-muted-foreground">
                      <tr>
                        <th className="py-2 pr-3 font-medium">Field</th>
                        <th className="py-2 pr-3 font-medium">Observed Value</th>
                        <th className="py-2 font-medium">Indicator</th>
                      </tr>
                    </thead>
                    <tbody>
                      {evidenceItems.map((item, idx) => (
                        <tr key={`${item.field}-${idx}`} className="border-b last:border-0">
                          <td className="py-2 pr-3 font-mono">{item.field}</td>
                          <td className="py-2 pr-3 font-mono break-all">
                            {formatSafeDetectionEvidenceValue(item.value)}
                          </td>
                          <td className="py-2 font-mono">{item.indicator || "—"}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <p className="text-xs text-muted-foreground">
                  No structured evidence items were returned for this alert.
                </p>
              )}
            </section>

            {/* Linked Source Events */}
            <section
              aria-label="Alert linked event references"
              className="space-y-3 rounded-md border bg-muted/20 p-4"
            >
              <div className="flex flex-wrap items-center justify-between gap-2 border-b pb-2">
                <h3 className="text-sm font-semibold">
                  Source Event References ({Math.max(eventIds.length, linkedEvents.length)})
                </h3>
                <Link
                  href="/events"
                  className="inline-flex items-center gap-1 text-xs font-medium text-primary hover:underline"
                >
                  <span>Open Event Explorer</span>
                  <ExternalLink className="h-3 w-3" aria-hidden="true" />
                </Link>
              </div>

              {eventIds.length > 0 && (
                <div className="flex flex-wrap gap-1.5">
                  {eventIds.map((eventId) => (
                    <Link
                      key={eventId}
                      href={`/events?search=${encodeURIComponent(eventId)}`}
                      className="inline-flex items-center gap-1 rounded border bg-background px-2 py-0.5 font-mono text-xs text-primary hover:underline"
                    >
                      <span>{eventId}</span>
                      <ExternalLink className="h-3 w-3" aria-hidden="true" />
                    </Link>
                  ))}
                </div>
              )}

              {linkedEvents.length > 0 && (
                <div className="overflow-x-auto">
                  <table aria-label="Alert linked events table" className="w-full text-left text-xs">
                    <thead className="border-b text-muted-foreground">
                      <tr>
                        <th className="py-2 pr-3 font-medium">Event ID</th>
                        <th className="py-2 pr-3 font-medium">Timestamp</th>
                        <th className="py-2 pr-3 font-medium">Source</th>
                        <th className="py-2 pr-3 font-medium">Host</th>
                        <th className="py-2 font-medium">Type</th>
                      </tr>
                    </thead>
                    <tbody>
                      {linkedEvents.map((evt) => (
                        <tr key={evt.event_id} className="border-b last:border-0">
                          <td className="py-2 pr-3 font-mono">
                            <Link
                              href={`/events?search=${encodeURIComponent(evt.event_id)}`}
                              className="text-primary hover:underline"
                            >
                              {evt.event_id}
                            </Link>
                          </td>
                          <td className="py-2 pr-3 font-mono">
                            {formatAlertUtcTimestamp(evt.timestamp)}
                          </td>
                          <td className="py-2 pr-3 font-mono">{evt.source_type}</td>
                          <td className="py-2 pr-3 font-mono">{evt.host || "—"}</td>
                          <td className="py-2 font-mono">{evt.event_type || "—"}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}

              {eventIds.length === 0 && linkedEvents.length === 0 && (
                <p className="text-xs text-muted-foreground">
                  No source event references were returned for this alert.
                </p>
              )}
            </section>

            {/* Lifecycle Transition Audit Trail */}
            {lifecycleHistory.length > 0 && (
              <section
                aria-label="Alert lifecycle history"
                className="space-y-2 rounded-md border bg-muted/20 p-4"
              >
                <h3 className="text-sm font-semibold">
                  Lifecycle Transition History ({lifecycleHistory.length})
                </h3>
                <div className="overflow-x-auto">
                  <table aria-label="Alert lifecycle transition history table" className="w-full text-left text-xs">
                    <thead className="border-b text-muted-foreground">
                      <tr>
                        <th className="py-2 pr-3 font-medium">Timestamp</th>
                        <th className="py-2 pr-3 font-medium">Transition</th>
                        <th className="py-2 pr-3 font-medium">Actor</th>
                        <th className="py-2 font-medium">Reason</th>
                      </tr>
                    </thead>
                    <tbody>
                      {lifecycleHistory.map((entry) => (
                        <tr key={entry.history_id} className="border-b last:border-0">
                          <td className="py-2 pr-3 font-mono">
                            {formatAlertUtcTimestamp(entry.changed_at)}
                          </td>
                          <td className="py-2 pr-3 font-mono">
                            {entry.previous_status} → {entry.new_status}
                          </td>
                          <td className="py-2 pr-3 font-mono">{entry.actor || "—"}</td>
                          <td className="py-2 break-words">{entry.reason || "—"}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </section>
            )}
          </div>
        )}
      </CardContent>
    </Card>
  )
}
