"use client"

import * as React from "react"
import Link from "next/link"
import { ArrowLeft, BookOpen, Cpu, ExternalLink, FileCode2, Shield, ShieldCheck } from "lucide-react"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import { SeverityBadge } from "@/components/ui/severity-badge"
import { LoadingState } from "@/components/ui/loading-state"
import { ErrorState } from "@/components/ui/error-state"
import { EmptyState } from "@/components/ui/empty-state"
import { formatDetectionUtcTimestamp, mapDetectionSeverityLevel } from "./detection-status-badge"
import {
  extractSafeExplanationSummary,
  extractSafeFeatureSnapshotGroups,
  extractSafeRuleProvenance,
  formatSafeDetectionEvidenceValue,
  normalizeMitreTacticQueryParam,
  normalizeMitreTechniqueIdParam,
} from "@/lib/api"
import {
  buildDetectionsHref,
  buildKnowledgeHref,
  buildMitreHref,
  buildThreatIntelHref,
  extractSafeIocDeepLinkTarget,
  validateSafeRouteResourceId,
  type SafeIocDeepLinkTarget,
} from "@/navigation/phase3-navigation"
import { CrossEntityProvenanceChain } from "@/features/threat-intelligence/cross-entity-provenance-chain"
import type { DetectionResult } from "@/types"

interface DetectionResultDetailPanelProps {
  result: DetectionResult | null
  isLoading: boolean
  error: string | null
  errorCorrelationId?: string | null
  onBack: () => void
  onRetry?: () => void
}

export function DetectionResultDetailPanel({
  result,
  isLoading,
  error,
  errorCorrelationId = null,
  onBack,
  onRetry,
}: DetectionResultDetailPanelProps) {
  const provenance = React.useMemo(
    () => (result ? extractSafeRuleProvenance(result.rule_metadata) : null),
    [result]
  )
  const explanation = React.useMemo(
    () => (result ? extractSafeExplanationSummary(result) : null),
    [result]
  )
  const snapshotGroups = React.useMemo(
    () => (result ? extractSafeFeatureSnapshotGroups(result.feature_snapshot) : []),
    [result]
  )

  const sevLevel = mapDetectionSeverityLevel(result?.severity)

  return (
    <Card aria-label="Detection result detail view">
      <CardHeader className="flex flex-col gap-3 border-b pb-4 sm:flex-row sm:items-center sm:justify-between">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={onBack}
              aria-label="Back to detection results list"
            >
              <ArrowLeft className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
              Back to Results
            </Button>
            <CardTitle className="text-lg">
              {provenance?.title || result?.detector_id || "Detection Result Detail"}
            </CardTitle>
          </div>
          <CardDescription>
            Sanitized per-event DetectionResult record showing separate rule provenance, match explanation, and deterministic feature snapshot.
          </CardDescription>
        </div>
        {result && (
          <div className="flex flex-wrap items-center gap-2">
            {sevLevel ? (
              <SeverityBadge level={sevLevel} />
            ) : (
              <Badge variant="outline">Severity {result.severity}</Badge>
            )}
            <Badge variant="outline" className="font-mono text-xs">
              {result.detector_type}
            </Badge>
            <Badge variant="outline" className="font-mono text-xs">
              Confidence {result.confidence.toFixed(2)}
            </Badge>
          </div>
        )}
      </CardHeader>

      <CardContent className="space-y-6 pt-6">
        {isLoading && !result && (
          <LoadingState text="Loading detection result detail..." className="h-[220px]" />
        )}

        {!isLoading && error && !result && (
          <ErrorState
            title="Unable to Load Detection Result"
            description={error}
            correlationId={errorCorrelationId}
            onRetry={onRetry}
            className="h-[220px]"
          />
        )}

        {!isLoading && !error && !result && (
          <EmptyState
            title="Detection result unavailable"
            description="No DetectionResult payload was returned for the selected detection ID."
            actionLabel="Back to Results"
            onAction={onBack}
            className="h-[220px]"
          />
        )}

        {result && (
          <div className="space-y-6">
            {/* Core Result & Source Event Context */}
            <section
              aria-label="Detection result summary metadata"
              className="space-y-3 rounded-md border bg-muted/20 p-4"
            >
              <div className="flex flex-wrap items-center justify-between gap-2 border-b pb-2">
                <h3 className="text-sm font-semibold">Result Identity &amp; Source Event</h3>
                <Link
                  href={`/events?search=${encodeURIComponent(result.source_event_id)}`}
                  className="inline-flex items-center gap-1 text-xs font-medium text-primary hover:underline"
                >
                  <span>Inspect Source Event</span>
                  <ExternalLink className="h-3 w-3" aria-hidden="true" />
                </Link>
              </div>
              <dl className="grid gap-3 text-xs sm:grid-cols-2 lg:grid-cols-4">
                <div className="sm:col-span-2">
                  <dt className="font-medium text-muted-foreground">Detection ID</dt>
                  <dd className="break-all font-mono">{result.detection_id}</dd>
                </div>
                <div>
                  <dt className="font-medium text-muted-foreground">Detector ID</dt>
                  <dd className="break-all font-mono">{result.detector_id}</dd>
                </div>
                <div>
                  <dt className="font-medium text-muted-foreground">Detector Version</dt>
                  <dd className="font-mono">{result.detector_version || "—"}</dd>
                </div>
                <div className="sm:col-span-2">
                  <dt className="font-medium text-muted-foreground">Source Event ID</dt>
                  <dd className="break-all font-mono">{result.source_event_id}</dd>
                </div>
                <div>
                  <dt className="font-medium text-muted-foreground">Host</dt>
                  <dd className="break-words font-mono">
                    {formatSafeDetectionEvidenceValue(result.source_event_ref.host || "—", 128)}
                  </dd>
                </div>
                <div>
                  <dt className="font-medium text-muted-foreground">Event Type</dt>
                  <dd className="break-words font-mono">
                    {formatSafeDetectionEvidenceValue(
                      result.source_event_ref.event_type || "—",
                      64
                    )}
                  </dd>
                </div>
                <div>
                  <dt className="font-medium text-muted-foreground">Event Timestamp (UTC)</dt>
                  <dd className="font-mono" title={result.source_event_ref.timestamp || undefined}>
                    {formatDetectionUtcTimestamp(result.source_event_ref.timestamp)}
                  </dd>
                </div>
                <div>
                  <dt className="font-medium text-muted-foreground">Created At (UTC)</dt>
                  <dd className="font-mono" title={result.created_at}>
                    {formatDetectionUtcTimestamp(result.created_at)}
                  </dd>
                </div>
                <div>
                  <dt className="font-medium text-muted-foreground">MITRE Tactics</dt>
                  <dd className="mt-0.5 flex flex-wrap gap-1.5 font-mono">
                    {result.mitre_tactics.length > 0
                      ? result.mitre_tactics.map((t, idx) => {
                          const safeTactic = normalizeMitreTacticQueryParam(t)
                          const label = formatSafeDetectionEvidenceValue(t, 64)
                          return safeTactic ? (
                            <Link
                              key={`${t}-${idx}`}
                              href={buildMitreHref({
                                tactic: safeTactic,
                                returnTo: `/detections?tab=results&resultId=${encodeURIComponent(result.detection_id)}`,
                              })}
                              className="inline-flex items-center gap-1 rounded border border-primary/40 bg-primary/10 px-1.5 py-0.5 text-[11px] text-primary hover:bg-primary/20 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                            >
                              <Shield className="h-3 w-3" aria-hidden="true" />
                              <span>{label}</span>
                            </Link>
                          ) : (
                            <span key={`${t}-${idx}`}>{label}</span>
                          )
                        })
                      : "—"}
                  </dd>
                </div>
                <div>
                  <dt className="font-medium text-muted-foreground">MITRE Techniques</dt>
                  <dd className="mt-0.5 flex flex-wrap gap-1.5 font-mono">
                    {result.mitre_techniques.length > 0
                      ? result.mitre_techniques.map((t, idx) => {
                          const safeTech = normalizeMitreTechniqueIdParam(t)
                          const label = formatSafeDetectionEvidenceValue(t, 64)
                          return safeTech ? (
                            <Link
                              key={`${t}-${idx}`}
                              href={buildMitreHref({
                                techniqueId: safeTech,
                                returnTo: `/detections?tab=results&resultId=${encodeURIComponent(result.detection_id)}`,
                              })}
                              className="inline-flex items-center rounded border border-primary/40 bg-primary/10 px-1.5 py-0.5 text-[11px] text-primary hover:bg-primary/20 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                            >
                              {label}
                            </Link>
                          ) : (
                            <span key={`${t}-${idx}`}>{label}</span>
                          )
                        })
                      : "—"}
                  </dd>
                </div>
              </dl>
            </section>

            {/* Strict Separation: Catalog Rule Provenance vs Event Match Explanation */}
            <div className="grid gap-4 lg:grid-cols-2">
              <section
                aria-label="Rule catalog provenance"
                className="space-y-3 rounded-md border bg-muted/20 p-4"
              >
                <div className="flex items-center gap-2 border-b pb-2">
                  <ShieldCheck className="h-4 w-4 text-primary" aria-hidden="true" />
                  <h3 className="text-sm font-semibold">Rule Provenance</h3>
                </div>
                {provenance ? (
                  <dl className="grid gap-2 text-xs">
                    <div>
                      <dt className="font-medium text-muted-foreground">Rule Title</dt>
                      <dd>{provenance.title}</dd>
                    </div>
                    <div>
                      <dt className="font-medium text-muted-foreground">Rule ID</dt>
                      <dd className="break-all font-mono">{provenance.rule_id}</dd>
                    </div>
                    <div className="grid grid-cols-2 gap-2">
                      <div>
                        <dt className="font-medium text-muted-foreground">Version</dt>
                        <dd className="font-mono">{provenance.rule_version ?? "—"}</dd>
                      </div>
                      <div>
                        <dt className="font-medium text-muted-foreground">Status / Level</dt>
                        <dd className="font-mono">
                          {provenance.status ?? "—"} / {provenance.level ?? "—"}
                        </dd>
                      </div>
                    </div>
                    <div>
                      <dt className="font-medium text-muted-foreground">Rule Hash</dt>
                      <dd className="break-all font-mono text-[11px]">
                        {provenance.rule_hash ?? "—"}
                      </dd>
                    </div>
                    {provenance.logsource && (
                      <div>
                        <dt className="font-medium text-muted-foreground">Logsource</dt>
                        <dd className="font-mono">
                          {[
                            provenance.logsource.product,
                            provenance.logsource.category,
                            provenance.logsource.service,
                          ]
                            .filter(Boolean)
                            .join(" / ") || "—"}
                        </dd>
                      </div>
                    )}
                    {provenance.author && (
                      <div>
                        <dt className="font-medium text-muted-foreground">Author</dt>
                        <dd>{provenance.author}</dd>
                      </div>
                    )}
                    {provenance.tags.length > 0 && (
                      <div className="flex flex-wrap gap-1 pt-1">
                        {provenance.tags.map((tag) => (
                          <Badge key={tag} variant="outline" className="font-mono text-[11px]">
                            {tag}
                          </Badge>
                        ))}
                      </div>
                    )}
                  </dl>
                ) : (
                  <p className="text-xs text-muted-foreground">
                    No rule catalog provenance metadata attached to this result.
                  </p>
                )}
              </section>

              <section
                aria-label="Per-event match explanation"
                className="space-y-3 rounded-md border bg-muted/20 p-4"
              >
                <div className="flex items-center gap-2 border-b pb-2">
                  <FileCode2 className="h-4 w-4 text-primary" aria-hidden="true" />
                  <h3 className="text-sm font-semibold">Per-Event Explanation</h3>
                </div>
                {explanation ? (
                  <dl className="space-y-2 text-xs">
                    {explanation.summary_text && (
                      <div>
                        <dt className="font-medium text-muted-foreground">Summary</dt>
                        <dd className="rounded border bg-background p-2 font-mono text-[11px]">
                          {explanation.summary_text}
                        </dd>
                      </div>
                    )}
                    {explanation.rule_title && (
                      <div>
                        <dt className="font-medium text-muted-foreground">Matched Rule Title</dt>
                        <dd>{explanation.rule_title}</dd>
                      </div>
                    )}
                    <div>
                      <dt className="font-medium text-muted-foreground">Matched Fields</dt>
                      <dd className="font-mono">
                        {explanation.matched_fields.length > 0
                          ? explanation.matched_fields.join(", ")
                          : "—"}
                      </dd>
                    </div>
                    {typeof explanation.indicator_count === "number" && (
                      <div>
                        <dt className="font-medium text-muted-foreground">Indicator Count</dt>
                        <dd className="font-mono">{explanation.indicator_count}</dd>
                      </div>
                    )}
                  </dl>
                ) : (
                  <p className="text-xs text-muted-foreground">
                    No per-event explanation data was recorded for this detection result.
                  </p>
                )}
              </section>
            </div>

            {/* Matched Indicators & Structured Evidence */}
            <section
              aria-label="Structured detection evidence"
              className="space-y-3 rounded-md border bg-muted/20 p-4"
            >
              <h3 className="border-b pb-2 text-sm font-semibold">
                Evidence &amp; Matched Indicators ({result.evidence.length})
              </h3>
              {result.matched_indicators.length > 0 && (() => {
                const returnHref = `/detections?tab=results&resultId=${encodeURIComponent(result.detection_id)}`
                const firstSafeTech =
                  result.mitre_techniques
                    .map((t) => normalizeMitreTechniqueIdParam(t))
                    .find((t): t is string => t !== null) ?? null
                const firstSafeIoc: SafeIocDeepLinkTarget | null =
                  result.matched_indicators
                    .map((ind) => extractSafeIocDeepLinkTarget(ind))
                    .find((t): t is SafeIocDeepLinkTarget => t !== null) ?? null

                return (
                  <div className="space-y-2">
                    <div className="flex flex-wrap gap-1.5">
                      {result.matched_indicators.map((ind, idx) => {
                        const safeTarget = extractSafeIocDeepLinkTarget(ind)
                        const label = formatSafeDetectionEvidenceValue(ind, 180)
                        return safeTarget ? (
                          <Link
                            key={`${ind}-${idx}`}
                            href={buildThreatIntelHref({
                              search: safeTarget.search,
                              iocType: safeTarget.iocType,
                              mitreTechnique: firstSafeTech,
                              returnTo: returnHref,
                            })}
                            className="inline-flex items-center rounded-md border border-primary/40 bg-primary/10 px-2 py-0.5 font-mono text-[11px] font-medium text-primary hover:bg-primary/20 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                            title={`Inspect ${safeTarget.search} in Threat Intelligence`}
                          >
                            {label}
                          </Link>
                        ) : (
                          <Badge key={`${ind}-${idx}`} variant="outline" className="font-mono text-[11px]">
                            {label}
                          </Badge>
                        )
                      })}
                    </div>
                    {(firstSafeTech || firstSafeIoc) && (
                      <Link
                        href={buildKnowledgeHref({
                          mitreTechnique: firstSafeTech,
                          iocRef: firstSafeIoc?.search ?? null,
                          returnTo: returnHref,
                        })}
                        className="inline-flex items-center gap-1 text-xs font-medium text-primary underline-offset-4 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                      >
                        <BookOpen className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>Related Knowledge Docs</span>
                      </Link>
                    )}
                  </div>
                )
              })()}
              {result.evidence.length > 0 ? (
                <div className="max-h-[420px] overflow-auto rounded-md border bg-background">
                  <table aria-label="Detection result evidence table" className="w-full text-left text-xs">
                    <thead className="sticky top-0 border-b bg-background text-muted-foreground">
                      <tr>
                        <th className="px-3 py-2 font-medium">Field</th>
                        <th className="px-3 py-2 font-medium">Observed Value</th>
                        <th className="px-3 py-2 font-medium">Indicator</th>
                      </tr>
                    </thead>
                    <tbody>
                      {result.evidence.map((item, idx) => (
                        <tr key={`${item.field}-${idx}`} className="border-b last:border-0">
                          <td className="px-3 py-2 font-mono break-all">
                            {formatSafeDetectionEvidenceValue(item.field, 128)}
                          </td>
                          <td className="px-3 py-2 font-mono break-all">
                            {formatSafeDetectionEvidenceValue(item.value, 240)}
                          </td>
                          <td className="px-3 py-2 font-mono break-all">
                            {item.indicator
                              ? formatSafeDetectionEvidenceValue(item.indicator, 180)
                              : "—"}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <p className="text-xs text-muted-foreground">
                  No structured field evidence attached to this finding.
                </p>
              )}
            </section>

            {/* Approved Deterministic Feature Snapshot */}
            <section
              aria-label="Approved feature snapshot"
              className="space-y-3 rounded-md border bg-muted/20 p-4"
            >
              <div className="flex items-center gap-2 border-b pb-2">
                <Cpu className="h-4 w-4 text-primary" aria-hidden="true" />
                <h3 className="text-sm font-semibold">Feature Snapshot</h3>
              </div>
              {snapshotGroups.length > 0 ? (
                <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-3">
                  {snapshotGroups.map((group) => (
                    <div key={group.namespace} className="rounded-md border bg-background p-3">
                      <p className="mb-2 text-xs font-semibold text-foreground">{group.label}</p>
                      <dl className="space-y-1 text-[11px]">
                        {group.entries.map((entry) => (
                          <div key={entry.key} className="flex justify-between gap-2">
                            <dt className="font-mono text-muted-foreground">{entry.key}</dt>
                            <dd className="break-all font-mono text-foreground">{entry.value}</dd>
                          </div>
                        ))}
                      </dl>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-xs text-muted-foreground">
                  No approved deterministic feature snapshot groups available for this result.
                </p>
              )}
            </section>

            {(() => {
              const returnHref = `/detections?tab=results&resultId=${encodeURIComponent(result.detection_id)}`
              const validRuleId =
                provenance?.rule_id && validateSafeRouteResourceId(provenance.rule_id)
                  ? provenance.rule_id
                  : null
              const safeEventId = validateSafeRouteResourceId(result.source_event_id)
              const firstSafeTech =
                result.mitre_techniques
                  .map((t) => normalizeMitreTechniqueIdParam(t))
                  .find((t): t is string => t !== null) ?? null
              const firstSafeIoc =
                result.matched_indicators
                  .map((ind) => extractSafeIocDeepLinkTarget(ind))
                  .find((t): t is SafeIocDeepLinkTarget => t !== null) ?? null
              const gaps: string[] = []
              if (!provenance) gaps.push("Rule catalog provenance metadata absent on DetectionResult")
              if (!firstSafeTech) gaps.push("No valid MITRE technique IDs attached to DetectionResult")
              return (
                <CrossEntityProvenanceChain
                  steps={[
                    {
                      key: "res-rule",
                      entityType: "Sigma Rule Provenance",
                      state: validRuleId ? "confirmed" : "incomplete_provenance",
                      statusLabel: validRuleId ? "Confirmed Backend ID" : "Provenance Incomplete",
                      identifier: validRuleId ?? provenance?.rule_id ?? null,
                      detail: provenance?.title ?? "Rule provenance metadata",
                      href: validRuleId
                        ? buildDetectionsHref({ tab: "sigma", ruleId: validRuleId, returnTo: returnHref })
                        : null,
                      linkLabel: "Inspect Rule in Sigma Catalog",
                    },
                    {
                      key: "res-event",
                      entityType: "Source Event",
                      state: safeEventId ? "confirmed" : "incomplete_provenance",
                      statusLabel: safeEventId ? "Confirmed Backend ID" : "Provenance Incomplete",
                      identifier: safeEventId,
                      detail: result.source_event_ref.host
                        ? formatSafeDetectionEvidenceValue(result.source_event_ref.host, 128)
                        : "Source event record",
                      href: safeEventId ? `/events?search=${encodeURIComponent(safeEventId)}` : null,
                      linkLabel: "Open Linked Source Event",
                    },
                    {
                      key: "res-attack-ioc",
                      entityType: "ATT&CK / Candidate Indicator",
                      state: firstSafeTech
                        ? "confirmed"
                        : firstSafeIoc
                          ? "candidate_pivot"
                          : "absent",
                      statusLabel: firstSafeTech
                        ? "Confirmed Backend ID"
                        : firstSafeIoc
                          ? "Candidate Indicator"
                          : "Not Supplied",
                      identifier: firstSafeTech ?? firstSafeIoc?.search ?? null,
                      detail: firstSafeIoc
                        ? `Indicator pivot: ${firstSafeIoc.search}`
                        : "Validated ATT&CK or observable pivot",
                      href: firstSafeTech
                        ? buildMitreHref({ techniqueId: firstSafeTech, returnTo: returnHref })
                        : firstSafeIoc
                          ? buildThreatIntelHref({
                              search: firstSafeIoc.search,
                              iocType: firstSafeIoc.iocType,
                              returnTo: returnHref,
                            })
                          : null,
                      linkLabel: firstSafeTech ? "Inspect in MITRE" : "Inspect in TI",
                    },
                    {
                      key: "res-knowledge",
                      entityType: "Knowledge Context",
                      state: firstSafeTech || firstSafeIoc ? "candidate_pivot" : "absent",
                      statusLabel:
                        firstSafeTech || firstSafeIoc
                          ? "Knowledge Lookup Pivot"
                          : "No Knowledge Pivot",
                      identifier: firstSafeIoc?.search ?? firstSafeTech,
                      detail:
                        firstSafeTech || firstSafeIoc
                          ? "Pivot to mounted Phase 3 Knowledge Explorer using validated finding evidence."
                          : "No ATT&CK technique or IOC reference attached for knowledge lookup.",
                      href:
                        firstSafeTech || firstSafeIoc
                          ? buildKnowledgeHref({
                              mitreTechnique: firstSafeTech,
                              iocRef: firstSafeIoc?.search ?? null,
                              returnTo: returnHref,
                            })
                          : null,
                      linkLabel: "Inspect Knowledge Context",
                    },
                  ]}
                  provenanceGaps={gaps}
                />
              )
            })()}
          </div>
        )}
      </CardContent>
    </Card>
  )
}
