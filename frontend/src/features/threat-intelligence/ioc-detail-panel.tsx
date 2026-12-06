"use client"

import * as React from "react"
import Link from "next/link"
import { ArrowLeft, ExternalLink, Shield } from "lucide-react"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { ThreatVerdictBadge } from "@/features/events/threat-intel-status-badge"
import { validateSafeExternalHttpUrl } from "@/lib/api"
import type { KnowledgeExternalReference, ThreatIntelIocRecord } from "@/types"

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
  selected: SelectedThreatIntelItem
  onBack: () => void
  isLoadingDetail?: boolean
  detailError?: string | null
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
  onBack,
  isLoadingDetail = false,
  detailError = null,
}: IocDetailPanelProps) {
  const backButtonRef = React.useRef<HTMLButtonElement | null>(null)

  React.useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        onBack()
      }
    }
    window.addEventListener("keydown", onKeyDown)
    return () => window.removeEventListener("keydown", onKeyDown)
  }, [onBack])

  const isWeek8Ioc = selected.kind === "ioc"
  const canonicalValue = isWeek8Ioc ? selected.ioc.canonical_value : selected.canonical_value
  const originalValue = isWeek8Ioc ? selected.ioc.original_value : selected.original_value
  const iocType = isWeek8Ioc ? selected.ioc.ioc_type : selected.observable_type
  const sourceLabel = isWeek8Ioc ? selected.ioc.source : selected.provider
  const verdict = isWeek8Ioc ? selected.ioc.verdict : selected.verdict
  const confidence = isWeek8Ioc ? selected.ioc.confidence : selected.confidence
  const references = isWeek8Ioc ? selected.ioc.external_references : selected.references

  return (
    <section
      aria-label="IOC and observable detail view"
      className="space-y-4"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <Button
          ref={backButtonRef}
          type="button"
          variant="outline"
          size="sm"
          onClick={onBack}
        >
          <ArrowLeft className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
          Back to IOC List
        </Button>

        {!isWeek8Ioc && (
          <Link
            href={`/events?search=${encodeURIComponent(selected.canonical_value)}`}
            className="text-xs font-medium text-primary underline-offset-4 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            Inspect Related Events ({selected.event_id})
          </Link>
        )}
      </div>

      <Card>
        <CardHeader className="space-y-2">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="min-w-0 space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <Badge variant="outline" className="font-mono text-xs uppercase">
                  {iocType}
                </Badge>
                {verdict && <ThreatVerdictBadge verdict={verdict} />}
                <Badge
                  variant="outline"
                  className="border-slate-500/40 bg-slate-500/10 text-[11px]"
                >
                  {isWeek8Ioc ? "Week 8 IOC Record" : "Persisted Event Observable"}
                </Badge>
              </div>
              <CardTitle className="break-all font-mono text-base text-foreground">
                {canonicalValue}
              </CardTitle>
              <CardDescription>
                {isWeek8Ioc
                  ? `IOC ID: ${selected.ioc.ioc_id} · Source: ${sourceLabel}`
                  : `Enrichment ID: ${selected.enrichment_id} · Provider: ${sourceLabel}`}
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
          {detailError && (
            <div
              role="alert"
              className="rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-amber-200"
            >
              {detailError}
            </div>
          )}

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
              <dd className="mt-0.5 break-words font-mono text-foreground">{sourceLabel}</dd>
            </div>
            <div>
              <dt className="text-muted-foreground">Confidence</dt>
              <dd className="mt-0.5 font-mono text-foreground">
                {formatConfidenceDisplay(confidence, verdict)}
              </dd>
            </div>

            {isWeek8Ioc ? (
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
              </>
            ) : (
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
            )}
          </dl>

          {isWeek8Ioc && selected.ioc.source_provenance && (
            <div className="space-y-1">
              <h3 className="font-semibold text-foreground">Source Provenance</h3>
              <p className="break-words rounded border bg-muted/20 p-2.5 text-muted-foreground">
                {selected.ioc.source_provenance}
              </p>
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
                  {selected.ioc.mitre_tactics.map((tac) => (
                    <Badge key={tac} variant="outline" className="font-mono text-[11px]">
                      Tactic: {tac}
                    </Badge>
                  ))}
                  {selected.ioc.mitre_techniques.map((tech) => (
                    <Link
                      key={tech}
                      href={`/mitre?technique=${encodeURIComponent(tech)}`}
                      className="inline-flex items-center rounded border px-2 py-0.5 font-mono text-[11px] hover:bg-accent focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                    >
                      {tech}
                    </Link>
                  ))}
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
                          className="inline-flex items-center gap-1 font-mono text-primary underline-offset-2 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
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
        </CardContent>
      </Card>
    </section>
  )
}
