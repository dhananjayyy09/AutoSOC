"use client"

import * as React from "react"
import Link from "next/link"
import { ArrowLeft, BookOpen, ExternalLink, Info, Shield, ShieldAlert } from "lucide-react"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import { SeverityBadge } from "@/components/ui/severity-badge"
import { LoadingState } from "@/components/ui/loading-state"
import { ErrorState } from "@/components/ui/error-state"
import { EmptyState } from "@/components/ui/empty-state"
import { AlertStatusBadge } from "@/features/alerts/alert-status-badge"
import {
  normalizeMitreTacticQueryParam,
  normalizeMitreTechniqueIdParam,
} from "@/lib/api"
import {
  buildAiFoundationHref,
  buildKnowledgeHref,
  buildMitreHref,
  buildThreatIntelHref,
  validateSafeRouteResourceId,
} from "@/navigation/phase3-navigation"
import { CrossEntityProvenanceChain } from "@/features/threat-intelligence/cross-entity-provenance-chain"
import {
  IncidentStatusBadge,
  formatIncidentUtcTimestamp,
  mapIncidentSeverityToLevel,
} from "./incident-status-badge"
import { IncidentStatusControls } from "./incident-status-controls"
import type {
  AuthSessionStatus,
  IncidentDetailResponse,
  IncidentResponse,
  IncidentStatusUpdateRequest,
} from "@/types"

interface IncidentDetailPanelProps {
  incident: IncidentDetailResponse | null
  isLoading: boolean
  error: string | null
  errorTitle?: string
  errorCorrelationId?: string | null
  errorHttpStatus?: number | null
  canMutate?: boolean
  authStatus?: AuthSessionStatus
  enableStatusMutation?: boolean
  onBack: () => void
  onRetry?: () => void
  onIncidentUpdated?: (updated: IncidentResponse) => void
  onSubmitStatusUpdate?: (
    incidentId: string,
    payload: IncidentStatusUpdateRequest
  ) => Promise<IncidentResponse>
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

export function IncidentDetailPanel({
  incident,
  isLoading,
  error,
  errorTitle = "Unable to Load Incident Detail",
  errorCorrelationId = null,
  errorHttpStatus = null,
  canMutate = false,
  authStatus = "unauthenticated",
  enableStatusMutation = false,
  onBack,
  onRetry,
  onIncidentUpdated,
  onSubmitStatusUpdate,
}: IncidentDetailPanelProps) {
  const severityLevel = mapIncidentSeverityToLevel(incident?.severity)
  const relatedAlerts = incident?.alerts ?? []
  const linkedAlertIds = incident
    ? incident.linked_alert_ids?.length
      ? incident.linked_alert_ids
      : incident.alert_ids ?? []
    : []
  const eventIds = incident?.event_ids ?? []
  const linkedEvents = incident?.linked_events ?? []
  const lifecycleHistory = incident?.lifecycle_history ?? []

  return (
    <Card aria-label="Incident detail view">
      <CardHeader className="flex flex-col gap-3 border-b pb-4 sm:flex-row sm:items-center sm:justify-between">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={onBack}
              aria-label="Back to incidents list"
            >
              <ArrowLeft className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
              Back to Incidents
            </Button>
            <CardTitle className="text-lg">
              {incident ? incident.title : "Incident Detail"}
            </CardTitle>
          </div>
          <CardDescription>
            Grouped security incident metadata, related alerts, linked events, and backend transition lifecycle.
          </CardDescription>
        </div>
        {incident && (
          <div className="flex flex-wrap items-center gap-2">
            {severityLevel ? (
              <SeverityBadge
                level={severityLevel}
                aria-label={`Severity ${incident.severity} (${severityLevel})`}
              />
            ) : (
              <Badge variant="outline">Severity {incident.severity}</Badge>
            )}
            <IncidentStatusBadge status={incident.status} />
            <Badge variant="secondary" className="font-mono text-xs">
              {incident.alert_count} {incident.alert_count === 1 ? "alert" : "alerts"}
            </Badge>
          </div>
        )}
      </CardHeader>

      <CardContent className="space-y-6 pt-6">
        {isLoading && !incident && (
          <LoadingState text="Loading incident detail record..." className="h-[260px]" />
        )}

        {!isLoading && error && !incident && (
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
                  href="/login?next=%2Fincidents"
                  className="text-xs font-medium text-primary hover:underline"
                >
                  Sign In to View Incident Detail
                </Link>
              </div>
            )}
          </div>
        )}

        {!isLoading && error && incident && (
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
                  href="/login?next=%2Fincidents"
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

        {!isLoading && !error && !incident && (
          <EmptyState
            title="Incident record unavailable"
            description="No incident record was returned for the selected incident identifier."
            actionLabel="Back to Incidents"
            onAction={onBack}
            className="h-[240px]"
          />
        )}

        {incident && (
          <div className="space-y-6">
            {/* Core Metadata */}
            <section
              aria-label="Incident summary metadata"
              className="space-y-3 rounded-md border bg-muted/20 p-4"
            >
              <div className="flex items-center gap-2 border-b pb-2">
                <ShieldAlert className="h-4 w-4 text-primary" aria-hidden="true" />
                <h3 className="text-sm font-semibold">Incident Metadata & Host Context</h3>
              </div>

              <dl className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                <div className="sm:col-span-2">
                  <DetailField label="Incident ID" value={incident.incident_id} mono />
                </div>
                {incident.tenant_id && (
                  <DetailField label="Tenant Scope" value={incident.tenant_id} mono />
                )}
                <DetailField label="Primary Host" value={incident.primary_host} mono />
                <DetailField label="Rule Family" value={incident.rule_family} mono />
                <DetailField label="Alert Count" value={incident.alert_count} mono />
                <DetailField
                  label="Grouping Window"
                  value={`${incident.grouping_window_seconds}s`}
                  mono
                />
                <DetailField label="Assigned To" value={incident.assigned_to} mono />
                <DetailField
                  label="Closed At"
                  value={formatIncidentUtcTimestamp(incident.closed_at)}
                  mono
                />
                <DetailField
                  label="First Seen"
                  value={formatIncidentUtcTimestamp(incident.first_seen)}
                  mono
                />
                <DetailField
                  label="Last Seen"
                  value={formatIncidentUtcTimestamp(incident.last_seen)}
                  mono
                />
                <DetailField
                  label="Created At"
                  value={formatIncidentUtcTimestamp(incident.created_at)}
                  mono
                />
                <DetailField
                  label="Updated At"
                  value={formatIncidentUtcTimestamp(incident.updated_at)}
                  mono
                />
                <div className="sm:col-span-2">
                  <DetailField
                    label="Affected Hosts"
                    value={
                      incident.affected_hosts.length > 0
                        ? incident.affected_hosts.join(", ")
                        : "—"
                    }
                    mono
                  />
                </div>
                <div className="sm:col-span-2">
                  <DetailField
                    label="Affected Users"
                    value={
                      incident.affected_users && incident.affected_users.length > 0
                        ? incident.affected_users.join(", ")
                        : "—"
                    }
                    mono
                  />
                </div>
              </dl>

              {(incident.description || incident.summary) && (
                <div className="border-t pt-3">
                  <p className="text-xs font-medium text-muted-foreground">Summary / Description</p>
                  <p className="mt-1 text-xs text-foreground break-words">
                    {incident.summary || incident.description}
                  </p>
                </div>
              )}

              {incident.notes && (
                <div className="border-t pt-3">
                  <p className="text-xs font-medium text-muted-foreground">Analyst Notes</p>
                  <p className="mt-1 rounded border bg-background p-2.5 text-xs text-foreground break-words">
                    {incident.notes}
                  </p>
                </div>
              )}

              {((incident.mitre_tactics?.length ?? 0) > 0 ||
                (incident.mitre_techniques?.length ?? 0) > 0) && (() => {
                const currentIncidentHref = `/incidents?incidentId=${encodeURIComponent(incident.incident_id)}`
                const safeTactics = (incident.mitre_tactics ?? []).map((tactic) => ({
                  raw: tactic,
                  safe: normalizeMitreTacticQueryParam(tactic),
                }))
                const safeTechniques = (incident.mitre_techniques ?? []).map((tech) => ({
                  raw: tech,
                  safe: normalizeMitreTechniqueIdParam(tech),
                }))
                const firstSafeTech = safeTechniques.find((e) => e.safe !== null)?.safe ?? null
                const firstSafeTactic = safeTactics.find((e) => e.safe !== null)?.safe ?? null

                return (
                  <div className="space-y-2 border-t pt-3">
                    <div className="flex flex-wrap gap-1.5">
                      {safeTactics.map(({ raw, safe }) =>
                        safe ? (
                          <Link
                            key={`tac-${raw}`}
                            href={buildMitreHref({ tactic: safe, returnTo: currentIncidentHref })}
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
                              returnTo: currentIncidentHref,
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
                    {(firstSafeTech || firstSafeTactic) && (
                      <div className="flex flex-wrap items-center gap-3 text-xs">
                        <Link
                          href={buildKnowledgeHref({
                            mitreTechnique: firstSafeTech,
                            mitreTactic: firstSafeTactic,
                            returnTo: currentIncidentHref,
                          })}
                          className="inline-flex items-center gap-1 font-medium text-primary underline-offset-4 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                        >
                          <BookOpen className="h-3.5 w-3.5" aria-hidden="true" />
                          <span>Related Knowledge Docs</span>
                        </Link>
                        {firstSafeTech && (
                          <Link
                            href={buildThreatIntelHref({
                              mitreTechnique: firstSafeTech,
                              returnTo: currentIncidentHref,
                            })}
                            className="font-medium text-primary underline-offset-4 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                          >
                            Search TI IOCs ({firstSafeTech})
                          </Link>
                        )}
                      </div>
                    )}
                  </div>
                )
              })()}
            </section>

            {(() => {
              const currentIncidentHref = `/incidents?incidentId=${encodeURIComponent(incident.incident_id)}`
              const primaryAlertId = validateSafeRouteResourceId(
                linkedAlertIds[0] ?? relatedAlerts[0]?.alert_id ?? null
              )
              const primaryEventId = validateSafeRouteResourceId(
                eventIds[0] ?? linkedEvents[0]?.event_id ?? null
              )
              const firstSafeTech =
                (incident.mitre_techniques ?? [])
                  .map((t) => normalizeMitreTechniqueIdParam(t))
                  .find((t): t is string => t !== null) ?? null
              const firstSafeTactic =
                (incident.mitre_tactics ?? [])
                  .map((t) => normalizeMitreTacticQueryParam(t))
                  .find((t): t is string => t !== null) ?? null
              const gaps: string[] = []
              if (!primaryAlertId) gaps.push("No linked alert IDs attached to IncidentResponse")
              if (!primaryEventId) gaps.push("No linked event IDs attached to IncidentResponse")
              if (!firstSafeTech && !firstSafeTactic) {
                gaps.push("No ATT&CK tactic or technique mappings returned on IncidentResponse")
              }
              return (
                <CrossEntityProvenanceChain
                  steps={[
                    {
                      key: "inc-self",
                      entityType: "Incident",
                      state: "confirmed",
                      statusLabel: "Confirmed Backend ID",
                      identifier: incident.incident_id,
                      detail: `Rule family: ${incident.rule_family ?? "unspecified"}`,
                    },
                    {
                      key: "inc-alert",
                      entityType: "Correlated Alert",
                      state: primaryAlertId ? "confirmed" : "incomplete_provenance",
                      statusLabel: primaryAlertId ? "Confirmed Backend ID" : "Provenance Incomplete",
                      identifier: primaryAlertId,
                      detail: `${Math.max(relatedAlerts.length, linkedAlertIds.length)} alert(s) grouped`,
                      href: primaryAlertId
                        ? `/alerts?alertId=${encodeURIComponent(primaryAlertId)}`
                        : null,
                      linkLabel: "Inspect Primary Alert",
                    },
                    {
                      key: "inc-event",
                      entityType: "Source Event",
                      state: primaryEventId ? "confirmed" : "incomplete_provenance",
                      statusLabel: primaryEventId ? "Confirmed Backend ID" : "Provenance Incomplete",
                      identifier: primaryEventId,
                      detail: `${Math.max(eventIds.length, linkedEvents.length)} event(s) linked`,
                      href: primaryEventId ? `/events?search=${encodeURIComponent(primaryEventId)}` : null,
                      linkLabel: "Inspect Source Event",
                    },
                    {
                      key: "inc-phase3",
                      entityType: "ATT&CK / Knowledge",
                      state: firstSafeTech || firstSafeTactic ? "candidate_pivot" : "absent",
                      statusLabel:
                        firstSafeTech || firstSafeTactic
                          ? "Phase 3 Knowledge Pivot"
                          : "No ATT&CK Mapping Supplied",
                      identifier: firstSafeTech ?? firstSafeTactic,
                      detail:
                        firstSafeTech || firstSafeTactic
                          ? "Validated ATT&CK pivot to mounted Phase 3 Knowledge & MITRE views"
                          : "IncidentResponse returned empty mitre_tactics & mitre_techniques",
                      href:
                        firstSafeTech || firstSafeTactic
                          ? buildKnowledgeHref({
                              mitreTechnique: firstSafeTech,
                              mitreTactic: firstSafeTactic,
                              returnTo: currentIncidentHref,
                            })
                          : null,
                      linkLabel: "Inspect Knowledge Context",
                    },
                  ]}
                  provenanceGaps={gaps}
                />
              )
            })()}

            {/* Phase 2 Boundary Placeholder Notice (Never fabricate AI triage) + Read-Only Phase 4 Handoff */}
            <div
              role="note"
              className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border bg-muted/20 px-3 py-2.5 text-xs text-muted-foreground"
            >
              <div className="flex items-start gap-2">
                <Info className="mt-0.5 h-4 w-4 shrink-0 text-muted-foreground" aria-hidden="true" />
                <span>
                  Phase 2 boundary: automated LLM triage summaries (<code className="font-mono">llm_triage_summary</code>) and recommended containment actions remain reserved (<code className="font-mono">null</code> / empty) until Phase 3 (Day 50+). Tenant identity is re-validated server-side on advisory pivots.
                </span>
              </div>
              <Link
                href={buildAiFoundationHref({
                  incidentId: incident.incident_id,
                  mitreTechnique:
                    (incident.mitre_techniques ?? [])
                      .map((t) => normalizeMitreTechniqueIdParam(t))
                      .find((t): t is string => t !== null) ?? null,
                  mitreTactic:
                    (incident.mitre_tactics ?? [])
                      .map((t) => normalizeMitreTacticQueryParam(t))
                      .find((t): t is string => t !== null) ?? null,
                  returnTo: `/incidents?incidentId=${encodeURIComponent(incident.incident_id)}`,
                })}
                className="inline-flex shrink-0 items-center gap-1 font-medium text-primary underline-offset-4 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              >
                <Shield className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Investigate in AI Foundation (Advisory)</span>
              </Link>
            </div>

            {/* Status Workflow Controls */}
            <IncidentStatusControls
              incident={incident}
              canMutate={canMutate}
              authStatus={authStatus}
              enableMutationControls={enableStatusMutation}
              onIncidentUpdated={onIncidentUpdated}
              onSubmitUpdate={onSubmitStatusUpdate}
            />

            {/* Related Alerts with Direct Navigation */}
            <section
              aria-label="Incident related alerts"
              className="space-y-3 rounded-md border bg-muted/20 p-4"
            >
              <div className="flex flex-wrap items-center justify-between gap-2 border-b pb-2">
                <h3 className="text-sm font-semibold">
                  Related Alerts ({Math.max(relatedAlerts.length, linkedAlertIds.length)})
                </h3>
                <Link
                  href={`/alerts?incident_id=${encodeURIComponent(incident.incident_id)}`}
                  className="inline-flex items-center gap-1 text-xs font-medium text-primary hover:underline"
                >
                  <span>Filter Alerts Queue by Incident</span>
                  <ExternalLink className="h-3 w-3" aria-hidden="true" />
                </Link>
              </div>

              {relatedAlerts.length > 0 ? (
                <div className="overflow-x-auto">
                  <table aria-label="Incident related alerts table" className="w-full text-left text-xs">
                    <thead className="border-b text-muted-foreground">
                      <tr>
                        <th className="py-2 pr-3 font-medium">Alert ID</th>
                        <th className="py-2 pr-3 font-medium">Rule Name</th>
                        <th className="py-2 pr-3 font-medium">Host</th>
                        <th className="py-2 pr-3 font-medium">Severity</th>
                        <th className="py-2 pr-3 font-medium">Status</th>
                        <th className="py-2 font-medium">Count</th>
                      </tr>
                    </thead>
                    <tbody>
                      {relatedAlerts.map((alert) => {
                        const alertSev = mapIncidentSeverityToLevel(alert.severity)
                        return (
                          <tr key={alert.alert_id} className="border-b last:border-0">
                            <td className="py-2 pr-3 font-mono">
                              <Link
                                href={`/alerts?alertId=${encodeURIComponent(alert.alert_id)}`}
                                className="inline-flex items-center gap-1 text-primary hover:underline"
                              >
                                <span>{alert.alert_id}</span>
                                <ExternalLink className="h-3 w-3" aria-hidden="true" />
                              </Link>
                            </td>
                            <td className="py-2 pr-3 break-words">
                              {alert.title || alert.rule_name}
                            </td>
                            <td className="py-2 pr-3 font-mono">{alert.host}</td>
                            <td className="py-2 pr-3">
                              {alertSev ? (
                                <SeverityBadge level={alertSev} />
                              ) : (
                                <span>Severity {alert.severity}</span>
                              )}
                            </td>
                            <td className="py-2 pr-3">
                              <AlertStatusBadge status={alert.status} />
                            </td>
                            <td className="py-2 font-mono">×{alert.detection_count}</td>
                          </tr>
                        )
                      })}
                    </tbody>
                  </table>
                </div>
              ) : linkedAlertIds.length > 0 ? (
                <div className="flex flex-wrap gap-1.5">
                  {linkedAlertIds.map((alertId) => (
                    <Link
                      key={alertId}
                      href={`/alerts?alertId=${encodeURIComponent(alertId)}`}
                      className="inline-flex items-center gap-1 rounded border bg-background px-2 py-0.5 font-mono text-xs text-primary hover:underline"
                    >
                      <span>{alertId}</span>
                      <ExternalLink className="h-3 w-3" aria-hidden="true" />
                    </Link>
                  ))}
                </div>
              ) : (
                <p className="text-xs text-muted-foreground">
                  No related alerts returned for this incident.
                </p>
              )}
            </section>

            {/* Related Events */}
            <section
              aria-label="Incident linked event references"
              className="space-y-3 rounded-md border bg-muted/20 p-4"
            >
              <div className="flex flex-wrap items-center justify-between gap-2 border-b pb-2">
                <h3 className="text-sm font-semibold">
                  Relevant Event References ({Math.max(eventIds.length, linkedEvents.length)})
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
                  <table aria-label="Incident linked events table" className="w-full text-left text-xs">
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
                            {formatIncidentUtcTimestamp(evt.timestamp)}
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
                  No linked event references returned for this incident.
                </p>
              )}
            </section>

            {/* Timeline / Audit History if provided */}
            {incident.timeline && incident.timeline.length > 0 && (
              <section
                aria-label="Incident grouping timeline"
                className="space-y-2 rounded-md border bg-muted/20 p-4"
              >
                <h3 className="text-sm font-semibold">
                  Grouping Timeline ({incident.timeline.length})
                </h3>
                <div className="overflow-x-auto">
                  <table aria-label="Incident grouping timeline table" className="w-full text-left text-xs">
                    <thead className="border-b text-muted-foreground">
                      <tr>
                        <th className="py-2 pr-3 font-medium">Timestamp</th>
                        <th className="py-2 pr-3 font-medium">Event</th>
                        <th className="py-2 pr-3 font-medium">Detector</th>
                        <th className="py-2 pr-3 font-medium">Severity</th>
                        <th className="py-2 font-medium">Alert Ref</th>
                      </tr>
                    </thead>
                    <tbody>
                      {incident.timeline.map((entry, idx) => {
                        const rawTs = typeof entry.timestamp === "string" ? entry.timestamp : null
                        const rawAction = typeof entry.event === "string" ? entry.event : "—"
                        const rawDetector = typeof entry.detector_id === "string" ? entry.detector_id : "—"
                        const rawAlertId = typeof entry.alert_id === "string" ? entry.alert_id : null
                        const safeAlertId = validateSafeRouteResourceId(rawAlertId)
                        const rawSev = typeof entry.severity === "number" ? entry.severity : null
                        return (
                          <tr key={`${rawAlertId ?? "tl"}-${idx}`} className="border-b last:border-0">
                            <td className="py-2 pr-3 font-mono whitespace-nowrap">
                              {formatIncidentUtcTimestamp(rawTs)}
                            </td>
                            <td className="py-2 pr-3 font-mono">{rawAction}</td>
                            <td className="py-2 pr-3 font-mono break-all">{rawDetector}</td>
                            <td className="py-2 pr-3 font-mono">{rawSev ?? "—"}</td>
                            <td className="py-2 font-mono">
                              {safeAlertId ? (
                                <Link
                                  href={`/alerts?alertId=${encodeURIComponent(safeAlertId)}`}
                                  className="inline-flex items-center gap-1 text-primary hover:underline"
                                >
                                  <span>{safeAlertId}</span>
                                  <ExternalLink className="h-3 w-3 shrink-0" aria-hidden="true" />
                                </Link>
                              ) : (
                                rawAlertId || "—"
                              )}
                            </td>
                          </tr>
                        )
                      })}
                    </tbody>
                  </table>
                </div>
              </section>
            )}

            {lifecycleHistory.length > 0 && (
              <section
                aria-label="Incident lifecycle history"
                className="space-y-2 rounded-md border bg-muted/20 p-4"
              >
                <h3 className="text-sm font-semibold">
                  Incident Transition History ({lifecycleHistory.length})
                </h3>
                <div className="overflow-x-auto">
                  <table aria-label="Incident lifecycle transition history table" className="w-full text-left text-xs">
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
                            {formatIncidentUtcTimestamp(entry.changed_at)}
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
