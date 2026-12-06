"use client"

import * as React from "react"
import Link from "next/link"
import { ArrowLeft, BookOpen, ExternalLink, Shield } from "lucide-react"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { ThreatVerdictBadge } from "@/features/events/threat-intel-status-badge"
import {
  normalizeMitreTacticQueryParam,
  normalizeMitreTechniqueIdParam,
  validateSafeExternalHttpUrl,
} from "@/lib/api"
import {
  buildKnowledgeHref,
  buildMitreHref,
  extractSafeIocDeepLinkTarget,
  validateSafeRouteResourceId,
} from "@/navigation/phase3-navigation"
import type { KnowledgeExternalReference, ThreatIntelIocRecord } from "@/types"
import {
  ProvenanceLifecycleBadges,
  resolveLifecyclePresentation,
  resolveOperationalEligibilityPresentation,
  resolveTrustPresentation,
} from "./provenance-badges"

export interface PersistedObservableDetailItem {
  kind: "persisted_observable"
  event_id: string
  ingestion_id: string
  enrichment_id: string
  observable_type: string
  canonical_value: string
  original_value?: string | null
  classification?: string | null
  verdict?: string | null
  confidence?: number | null
  provider: string
  source_field?: string | null
  provenance_method?: string | null
  evidence_summary?: string | null
  lookup_status?: string | null
  timestamp?: string | null
  is_mock?: boolean | null
  live_lookup_performed?: boolean | null
  references: KnowledgeExternalReference[]
}

export type SelectedThreatIntelItem =
  | { kind: "ioc"; ioc: ThreatIntelIocRecord }
  | PersistedObservableDetailItem

interface IocDetailPanelProps {
  selected: SelectedThreatIntelItem | null
  requestedIocId?: string | null
  onBack: () => void
  onInspectSourceId?: (sourceId: string) => void
  onFilterBySource?: (sourceId: string) => void
  returnTo?: string | null
  isLoadingDetail?: boolean
  detailError?: string | null
  detailNotMountedNotice?: string | null
}

function formatConfidenceDisplay(
  confidence: number | null | undefined,
  verdict: string | null | undefined
): string {
  if (verdict && verdict.trim().toLowerCase() === "unknown") {
    return "Not supplied (verdict unknown)"
  }
  if (typeof confidence !== "number" || !Number.isFinite(confidence)) {
    return "Not supplied"
  }
  return `${Math.round(confidence * 100)}%`
}

export function IocDetailPanel({
  selected,
  requestedIocId = null,
  onBack,
  onInspectSourceId,
  onFilterBySource,
  returnTo = null,
  isLoadingDetail = false,
  detailError = null,
  detailNotMountedNotice = null,
}: IocDetailPanelProps) {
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
  }, [selected, requestedIocId])

  const isWeek8Ioc = selected?.kind === "ioc"
  const canonicalValue = selected
    ? isWeek8Ioc
      ? selected.ioc.canonical_value
      : selected.canonical_value
    : requestedIocId ?? "IOC Detail"
  const originalValue = selected
    ? isWeek8Ioc
      ? selected.ioc.original_value
      : selected.original_value
    : null
  const iocType = selected
    ? isWeek8Ioc
      ? selected.ioc.ioc_type
      : selected.observable_type
    : null
  const sourceLabel = selected ? (isWeek8Ioc ? selected.ioc.source : selected.provider) : null
  const verdict = selected ? (isWeek8Ioc ? selected.ioc.verdict : selected.verdict) : null
  const confidence = selected ? (isWeek8Ioc ? selected.ioc.confidence : selected.confidence) : null
  const references = selected
    ? isWeek8Ioc
      ? selected.ioc.external_references
      : selected.references
    : []

  const lifecycle = isWeek8Ioc
    ? resolveLifecyclePresentation({
        isExpired: selected.ioc.is_expired,
        revoked: selected.ioc.revoked,
        mode: "ioc",
      })
    : null
  const trust = isWeek8Ioc ? resolveTrustPresentation(selected.ioc.is_untrusted_data) : null
  const hasExplicitEligibility = Boolean(
    isWeek8Ioc &&
      (selected.ioc.is_operational_eligible !== undefined ||
        selected.ioc.is_expired === true ||
        selected.ioc.revoked === true)
  )
  const eligibility = isWeek8Ioc
    ? resolveOperationalEligibilityPresentation({
        isOperationalEligible: selected.ioc.is_operational_eligible,
        operationalStatusReason: selected.ioc.operational_status_reason,
        isExpired: selected.ioc.is_expired,
        revoked: selected.ioc.revoked,
      })
    : null

  const safeKnowledgeIocTarget = selected
    ? extractSafeIocDeepLinkTarget(canonicalValue)
    : null
  const primaryMitreTech = isWeek8Ioc
    ? selected.ioc.mitre_techniques
        .map((t) => normalizeMitreTechniqueIdParam(t))
        .find((t): t is string => t !== null) ?? null
    : null
  const relatedKnowledgeHref =
    safeKnowledgeIocTarget || primaryMitreTech
      ? buildKnowledgeHref({
          iocRef: safeKnowledgeIocTarget?.search ?? null,
          mitreTechnique: primaryMitreTech,
          returnTo,
        })
      : buildKnowledgeHref({ returnTo })

  const primarySourceId = isWeek8Ioc
    ? validateSafeRouteResourceId(
        selected.ioc.source_ids?.[0] ?? selected.ioc.provenance[0]?.source_id ?? selected.ioc.source,
        64
      )
    : null

  return (
    <section aria-label="IOC and observable detail view" className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <Button type="button" variant="outline" size="sm" onClick={onBack}>
          <ArrowLeft className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
          Back to IOC List
        </Button>

        <div className="flex flex-wrap items-center gap-3">
          {selected && !isWeek8Ioc && (
            <Link
              href={`/events?search=${encodeURIComponent(selected.canonical_value)}`}
              className="rounded text-xs font-medium text-primary underline-offset-4 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              Inspect Related Events ({selected.event_id})
            </Link>
          )}
          {selected && (
            <Link
              href={relatedKnowledgeHref}
              className="inline-flex items-center gap-1 rounded text-xs font-medium text-primary underline-offset-4 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              <BookOpen className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Related Knowledge Docs</span>
            </Link>
          )}
        </div>
      </div>

      <Card>
        <CardHeader className="space-y-2">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="min-w-0 space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                {iocType && (
                  <Badge variant="outline" className="font-mono text-xs uppercase">
                    {iocType}
                  </Badge>
                )}
                {verdict && <ThreatVerdictBadge verdict={verdict} />}
                <Badge
                  variant="outline"
                  className="border-slate-500/40 bg-slate-500/10 text-[11px]"
                >
                  {isWeek8Ioc
                    ? "Week 8 IOC Record"
                    : selected
                      ? "Persisted Event Observable"
                      : "Deep-Linked IOC Lookup"}
                </Badge>
                {isWeek8Ioc && selected.ioc.reserved_guard_applied && (
                  <Badge
                    variant="outline"
                    className="border-blue-500/40 bg-blue-500/10 text-[11px] text-blue-300"
                  >
                    Private/Reserved IP Guard
                  </Badge>
                )}
                {isWeek8Ioc && (
                  <ProvenanceLifecycleBadges
                    mode="ioc"
                    isExpired={selected.ioc.is_expired}
                    revoked={selected.ioc.revoked}
                    isUntrustedData={selected.ioc.is_untrusted_data}
                    isOperationalEligible={selected.ioc.is_operational_eligible}
                    operationalStatusReason={selected.ioc.operational_status_reason}
                    showEligibility={hasExplicitEligibility}
                  />
                )}
              </div>
              <CardTitle
                ref={headingRef}
                tabIndex={-1}
                className="break-all font-mono text-base text-foreground focus:outline-none"
              >
                {canonicalValue}
              </CardTitle>
              <CardDescription>
                {isWeek8Ioc
                  ? `IOC ID: ${selected.ioc.ioc_id} · Source: ${sourceLabel}`
                  : selected
                    ? `Enrichment ID: ${selected.enrichment_id} · Provider: ${sourceLabel}`
                    : `Requested IOC ID: ${requestedIocId ?? "—"}`}
              </CardDescription>
            </div>
          </div>
        </CardHeader>

        <CardContent className="space-y-4 text-xs">
          {isLoadingDetail && (
            <p role="status" aria-live="polite" className="text-muted-foreground">
              Refreshing authoritative detail from backend...
            </p>
          )}
          {detailNotMountedNotice && (
            <div
              role="status"
              aria-live="polite"
              className="rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-amber-200"
            >
              {detailNotMountedNotice}
            </div>
          )}
          {detailError && (
            <div
              role="alert"
              className="rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-amber-200"
            >
              {detailError}
            </div>
          )}

          {selected && (
            <>
              <dl className="grid gap-3 rounded-md border bg-muted/20 p-3 sm:grid-cols-2 lg:grid-cols-3">
                <div>
                  <dt className="text-muted-foreground">Canonical Value</dt>
                  <dd className="mt-0.5 break-all font-mono text-foreground">{canonicalValue}</dd>
                </div>
                <div>
                  <dt className="text-muted-foreground">Observed Original Value</dt>
                  <dd className="mt-0.5 break-all font-mono text-foreground">
                    {originalValue ?? canonicalValue}
                  </dd>
                </div>
                <div>
                  <dt className="text-muted-foreground">Source</dt>
                  <dd className="mt-0.5 flex flex-wrap items-center gap-2 break-words font-mono text-foreground">
                    <span>{sourceLabel}</span>
                    {isWeek8Ioc && primarySourceId && onInspectSourceId && (
                      <Button
                        type="button"
                        variant="ghost"
                        size="sm"
                        className="h-6 px-1.5 text-[11px] text-primary"
                        onClick={() => onInspectSourceId(primarySourceId)}
                      >
                        Source Details
                      </Button>
                    )}
                    {isWeek8Ioc && sourceLabel && onFilterBySource && (
                      <Button
                        type="button"
                        variant="ghost"
                        size="sm"
                        className="h-6 px-1.5 text-[11px] text-primary"
                        onClick={() => onFilterBySource(sourceLabel)}
                      >
                        Filter Source
                      </Button>
                    )}
                  </dd>
                </div>
                <div>
                  <dt className="text-muted-foreground">Confidence</dt>
                  <dd className="mt-0.5 font-mono text-foreground">
                    {formatConfidenceDisplay(confidence, verdict)}
                  </dd>
                </div>

                {isWeek8Ioc && lifecycle && trust ? (
                  <>
                    <div>
                      <dt className="text-muted-foreground">First Seen</dt>
                      <dd className="mt-0.5 font-mono text-foreground">
                        {selected.ioc.first_seen ?? "Not reported"}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-muted-foreground">Last Seen</dt>
                      <dd className="mt-0.5 font-mono text-foreground">
                        {selected.ioc.last_seen ?? "Not reported"}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-muted-foreground">Lifecycle Status</dt>
                      <dd className="mt-0.5 font-mono text-foreground">{lifecycle.label}</dd>
                    </div>
                    <div>
                      <dt className="text-muted-foreground">Expiration</dt>
                      <dd className="mt-0.5 font-mono text-foreground">
                        {selected.ioc.expires_at ?? "Not provided"} · {lifecycle.expirationSummary}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-muted-foreground">Revocation Status</dt>
                      <dd className="mt-0.5 font-mono text-foreground">
                        {lifecycle.revocationSummary}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-muted-foreground">Trust Classification</dt>
                      <dd className="mt-0.5 font-mono text-foreground">{trust.detailText}</dd>
                    </div>
                    {eligibility && (hasExplicitEligibility || trust.status === "trusted") && (
                      <div>
                        <dt className="text-muted-foreground">Operational Eligibility</dt>
                        <dd className="mt-0.5 font-mono text-foreground">
                          {eligibility.label}
                          {eligibility.reason ? ` (${eligibility.reason})` : ""}
                        </dd>
                      </div>
                    )}
                    <div>
                      <dt className="text-muted-foreground">Severity / Classification</dt>
                      <dd className="mt-0.5 font-mono text-foreground">
                        {typeof selected.ioc.severity === "number"
                          ? `Severity ${selected.ioc.severity}/5`
                          : "Severity not provided"}
                        {selected.ioc.classification ? ` · ${selected.ioc.classification}` : ""}
                      </dd>
                    </div>
                  </>
                ) : (
                  !isWeek8Ioc && (
                    <>
                      <div>
                        <dt className="text-muted-foreground">Classification / Lookup</dt>
                        <dd className="mt-0.5 font-mono text-foreground">
                          {selected.classification ?? "—"}
                          {selected.lookup_status ? ` · ${selected.lookup_status}` : ""}
                        </dd>
                      </div>
                      <div>
                        <dt className="text-muted-foreground">Enriched / Lookup Timestamp</dt>
                        <dd className="mt-0.5 font-mono text-foreground">
                          {selected.timestamp ?? "Not reported"}
                        </dd>
                      </div>
                    </>
                  )
                )}
              </dl>

              {isWeek8Ioc && (selected.ioc.source_provenance || selected.ioc.provenance.length > 0) && (
                <div className="space-y-1.5">
                  <h3 className="font-semibold text-foreground">Source Provenance</h3>
                  {selected.ioc.source_provenance && (
                    <p className="break-words rounded border bg-muted/20 p-2.5 text-muted-foreground">
                      {selected.ioc.source_provenance}
                    </p>
                  )}
                  {selected.ioc.provenance.length > 0 && (
                    <ul className="space-y-1.5">
                      {selected.ioc.provenance.map((prov, idx) => (
                        <li
                          key={`${prov.source_id}-${prov.ingested_at ?? idx}`}
                          className="rounded border bg-muted/15 px-2.5 py-2 text-[11px] text-muted-foreground"
                        >
                          <div className="flex flex-wrap items-center gap-2 font-mono text-foreground">
                            <span>{prov.source_name}</span>
                            <span>({prov.source_id})</span>
                            {prov.trust_tier && (
                              <Badge variant="outline" className="text-[10px]">
                                {prov.trust_tier}
                              </Badge>
                            )}
                            {onInspectSourceId && validateSafeRouteResourceId(prov.source_id, 64) && (
                              <Button
                                type="button"
                                variant="ghost"
                                size="sm"
                                className="h-6 px-1.5 text-[11px] text-primary"
                                onClick={() => onInspectSourceId(prov.source_id)}
                              >
                                Inspect Source
                              </Button>
                            )}
                          </div>
                          <div className="mt-0.5 break-all font-mono">
                            {prov.ingested_at ? `Ingested: ${prov.ingested_at}` : "Ingested: —"}
                            {prov.evidence_hash ? ` · ${prov.evidence_hash}` : ""}
                          </div>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              )}

              {isWeek8Ioc &&
                (selected.ioc.validation_state || selected.ioc.validation_warnings.length > 0) && (
                  <div className="space-y-1.5">
                    <h3 className="font-semibold text-foreground">Validation State &amp; Audit Notes</h3>
                    {selected.ioc.validation_state && (
                      <p className="font-mono text-muted-foreground">
                        State: {selected.ioc.validation_state}
                      </p>
                    )}
                    {selected.ioc.validation_warnings.length > 0 && (
                      <ul className="list-disc space-y-1 pl-4 text-amber-200">
                        {selected.ioc.validation_warnings.map((warn, idx) => (
                          <li key={`${warn.field ?? "warn"}-${idx}`} className="break-words">
                            {warn.field ? `[${warn.field}] ` : ""}
                            {warn.message}
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                )}

              {!isWeek8Ioc && (selected.source_field || selected.provenance_method) && (
                <div className="space-y-1">
                  <h3 className="font-semibold text-foreground">Extraction Provenance</h3>
                  <p className="break-words rounded border bg-muted/20 p-2.5 font-mono text-muted-foreground">
                    {[
                      selected.source_field ? `Fields: ${selected.source_field}` : null,
                      selected.provenance_method ? `Method: ${selected.provenance_method}` : null,
                    ]
                      .filter(Boolean)
                      .join(" · ")}
                  </p>
                </div>
              )}

              {isWeek8Ioc && selected.ioc.evidence_summary && (
                <div className="space-y-1">
                  <h3 className="font-semibold text-foreground">Related Evidence Summary</h3>
                  <p className="break-words whitespace-pre-wrap rounded border bg-muted/20 p-2.5 text-foreground">
                    {selected.ioc.evidence_summary}
                  </p>
                </div>
              )}

              {(isWeek8Ioc ? selected.ioc.description : selected.evidence_summary) && (
                <div className="space-y-1">
                  <h3 className="font-semibold text-foreground">
                    {isWeek8Ioc ? "Threat Context & Description" : "Evidence Summary"}
                  </h3>
                  <p className="break-words whitespace-pre-wrap rounded border bg-muted/20 p-2.5 text-foreground">
                    {isWeek8Ioc ? selected.ioc.description : selected.evidence_summary}
                  </p>
                </div>
              )}

              {isWeek8Ioc &&
                (selected.ioc.mitre_tactics.length > 0 ||
                  selected.ioc.mitre_techniques.length > 0) && (
                  <div className="space-y-1.5">
                    <h3 className="flex items-center gap-1.5 font-semibold text-foreground">
                      <Shield className="h-3.5 w-3.5 text-primary" aria-hidden="true" />
                      <span>Backend-Supplied MITRE ATT&amp;CK References</span>
                    </h3>
                    <div className="flex flex-wrap gap-1.5">
                      {selected.ioc.mitre_tactics.map((tac) => {
                        const validTac = normalizeMitreTacticQueryParam(tac)
                        return validTac ? (
                          <Link
                            key={tac}
                            href={buildMitreHref({ tactic: validTac, returnTo })}
                            className="inline-flex items-center rounded border px-2 py-0.5 font-mono text-[11px] text-primary hover:bg-accent focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                          >
                            Tactic: {tac}
                          </Link>
                        ) : (
                          <Badge key={tac} variant="outline" className="font-mono text-[11px]">
                            Tactic: {tac}
                          </Badge>
                        )
                      })}
                      {selected.ioc.mitre_techniques.map((tech) => {
                        const validTech = normalizeMitreTechniqueIdParam(tech)
                        return validTech ? (
                          <Link
                            key={tech}
                            href={buildMitreHref({ techniqueId: validTech, returnTo })}
                            className="inline-flex items-center rounded border px-2 py-0.5 font-mono text-[11px] text-primary hover:bg-accent focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                          >
                            {validTech}
                          </Link>
                        ) : (
                          <Badge key={tech} variant="outline" className="font-mono text-[11px]">
                            {tech}
                          </Badge>
                        )
                      })}
                    </div>
                  </div>
                )}

              {isWeek8Ioc &&
                selected.ioc.related_knowledge_document_ids &&
                selected.ioc.related_knowledge_document_ids.length > 0 && (
                  <div className="space-y-1.5">
                    <h3 className="flex items-center gap-1.5 font-semibold text-foreground">
                      <BookOpen className="h-3.5 w-3.5 text-primary" aria-hidden="true" />
                      <span>Related Knowledge Documents</span>
                    </h3>
                    <div className="flex flex-wrap gap-1.5">
                      {selected.ioc.related_knowledge_document_ids.map((docId) => {
                        const safeDocId = validateSafeRouteResourceId(docId)
                        return safeDocId ? (
                          <Link
                            key={docId}
                            href={buildKnowledgeHref({ documentId: safeDocId, returnTo })}
                            className="inline-flex items-center gap-1 rounded border px-2 py-0.5 font-mono text-[11px] text-primary hover:bg-accent focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                          >
                            <span>{safeDocId}</span>
                          </Link>
                        ) : (
                          <Badge key={docId} variant="outline" className="font-mono text-[11px]">
                            {docId}
                          </Badge>
                        )
                      })}
                    </div>
                  </div>
                )}

              {isWeek8Ioc && selected.ioc.tags.length > 0 && (
                <div className="space-y-1">
                  <h3 className="font-semibold text-foreground">Tags</h3>
                  <div className="flex flex-wrap gap-1.5">
                    {selected.ioc.tags.map((tag) => (
                      <Badge key={tag} variant="outline" className="text-[11px]">
                        {tag}
                      </Badge>
                    ))}
                  </div>
                </div>
              )}

              <div className="space-y-1.5">
                <h3 className="font-semibold text-foreground">External References</h3>
                {references.length === 0 ? (
                  <p className="text-muted-foreground">No external references reported.</p>
                ) : (
                  <ul className="space-y-1.5">
                    {references.map((ref, idx) => {
                      const safeUrl = validateSafeExternalHttpUrl(ref.reference_url)
                      return (
                        <li
                          key={`${ref.source_name}-${ref.reference_id ?? idx}`}
                          className="flex flex-wrap items-center gap-2 rounded border bg-muted/15 px-2.5 py-1.5"
                        >
                          <span className="font-medium text-foreground">{ref.source_name}</span>
                          {ref.reference_id && (
                            <span className="font-mono text-muted-foreground">
                              ({ref.reference_id})
                            </span>
                          )}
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
                          ) : ref.reference_url || ref.unsafe_url_blocked ? (
                            <span className="break-all font-mono text-amber-300">
                              [Blocked unsafe reference URL]
                            </span>
                          ) : null}
                        </li>
                      )
                    })}
                  </ul>
                )}
              </div>
            </>
          )}
        </CardContent>
      </Card>
    </section>
  )
}
