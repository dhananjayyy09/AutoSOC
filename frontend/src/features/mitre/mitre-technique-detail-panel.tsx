"use client"

import * as React from "react"
import Link from "next/link"
import { ArrowLeft, ExternalLink, Shield } from "lucide-react"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { validateSafeExternalHttpUrl } from "@/lib/api"
import type { MitreAttackTechniqueRecord, SigmaRuleCatalogItem } from "@/types"

interface MitreTechniqueDetailPanelProps {
  technique: MitreAttackTechniqueRecord
  matchingSigmaRules?: SigmaRuleCatalogItem[]
  onBack: () => void
}

export function MitreTechniqueDetailPanel({
  technique,
  matchingSigmaRules = [],
  onBack,
}: MitreTechniqueDetailPanelProps) {
  React.useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        onBack()
      }
    }
    window.addEventListener("keydown", onKeyDown)
    return () => window.removeEventListener("keydown", onKeyDown)
  }, [onBack])

  return (
    <section aria-label="MITRE ATT&CK technique detail" className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <Button type="button" variant="outline" size="sm" onClick={onBack}>
          <ArrowLeft className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
          Back to Techniques
        </Button>
        {technique.source_version && (
          <Badge variant="outline" className="font-mono text-[11px]">
            Source Version: {technique.source_version}
          </Badge>
        )}
      </div>

      <Card>
        <CardHeader className="space-y-2">
          <div className="flex flex-wrap items-center gap-2">
            <Badge variant="outline" className="font-mono text-xs">
              {technique.technique_id}
            </Badge>
            {technique.sub_technique_id && (
              <Badge variant="outline" className="font-mono text-xs">
                Sub-technique: {technique.sub_technique_id}
              </Badge>
            )}
            {technique.tactics.map((tactic) => (
              <Badge
                key={tactic}
                variant="outline"
                className="border-primary/40 bg-primary/10 font-mono text-[11px] text-primary"
              >
                {tactic}
              </Badge>
            ))}
            {technique.revoked === true && (
              <Badge
                variant="outline"
                className="border-red-500/40 bg-red-500/10 font-mono text-[11px] text-red-300"
              >
                Revoked
              </Badge>
            )}
            {technique.deprecated === true && (
              <Badge
                variant="outline"
                className="border-amber-500/40 bg-amber-500/10 font-mono text-[11px] text-amber-300"
              >
                Deprecated
              </Badge>
            )}
            {(technique.revoked === null || technique.deprecated === null) && (
              <Badge
                variant="outline"
                className="border-slate-500/40 bg-slate-500/10 font-mono text-[11px] text-slate-300"
              >
                Lifecycle Status Unknown
              </Badge>
            )}
            {technique.is_untrusted_data !== false ? (
              <Badge
                variant="outline"
                className="border-slate-500/40 bg-slate-500/10 text-[11px] text-slate-300"
              >
                Untrusted External Data
              </Badge>
            ) : (
              <Badge
                variant="outline"
                className="border-amber-500/40 bg-amber-500/10 text-[11px] text-amber-300"
              >
                Provenance Flag False (Verify Source)
              </Badge>
            )}
          </div>
          <CardTitle className="flex items-center gap-2 text-base">
            <Shield className="h-4 w-4 text-primary" aria-hidden="true" />
            <span>{technique.name}</span>
          </CardTitle>
          <CardDescription>
            {technique.parent_technique_id
              ? `Parent Technique: ${technique.parent_technique_id}`
              : "Authoritative MITRE ATT&CK technique record returned by backend"}
            {technique.source_provenance
              ? ` · Provenance: ${technique.source_provenance}`
              : technique.source_id
                ? ` · Source: ${technique.source_id}`
                : ""}
          </CardDescription>
        </CardHeader>

        <CardContent className="space-y-4 text-xs">
          <div className="space-y-1">
            <h3 className="font-semibold text-foreground">Description</h3>
            {technique.description ? (
              <p className="break-words whitespace-pre-wrap rounded border bg-muted/20 p-3 text-foreground">
                {technique.description}
              </p>
            ) : (
              <p className="text-muted-foreground">No description supplied by backend.</p>
            )}
          </div>

          {(technique.platforms.length > 0 || technique.data_sources.length > 0) && (
            <dl className="grid gap-3 rounded-md border bg-muted/20 p-3 sm:grid-cols-2">
              <div>
                <dt className="text-muted-foreground">Platforms</dt>
                <dd className="mt-1 flex flex-wrap gap-1">
                  {technique.platforms.length > 0 ? (
                    technique.platforms.map((platform) => (
                      <Badge key={platform} variant="outline" className="text-[11px]">
                        {platform}
                      </Badge>
                    ))
                  ) : (
                    <span className="text-muted-foreground">Not supplied</span>
                  )}
                </dd>
              </div>
              <div>
                <dt className="text-muted-foreground">Data Sources</dt>
                <dd className="mt-1 flex flex-wrap gap-1">
                  {technique.data_sources.length > 0 ? (
                    technique.data_sources.map((ds) => (
                      <Badge key={ds} variant="outline" className="font-mono text-[11px]">
                        {ds}
                      </Badge>
                    ))
                  ) : (
                    <span className="text-muted-foreground">Not supplied</span>
                  )}
                </dd>
              </div>
            </dl>
          )}

          <div className="space-y-1.5">
            <h3 className="font-semibold text-foreground">
              Backend-Attributed Related IOCs
              {typeof technique.related_ioc_count === "number"
                ? ` (${technique.related_ioc_count})`
                : ""}
            </h3>
            {technique.related_iocs.length === 0 ? (
              <p className="text-muted-foreground">
                No backend-verified related IOCs were returned for this technique.
              </p>
            ) : (
              <ul className="space-y-1.5">
                {technique.related_iocs.map((ioc, idx) => (
                  <li
                    key={`${ioc.ioc_type}-${ioc.canonical_value}-${idx}`}
                    className="flex flex-wrap items-center justify-between gap-2 rounded border bg-muted/15 px-2.5 py-1.5"
                  >
                    <div className="min-w-0 space-x-2">
                      <Badge variant="outline" className="font-mono text-[10px] uppercase">
                        {ioc.ioc_type}
                      </Badge>
                      <span className="break-all font-mono text-foreground">
                        {ioc.canonical_value}
                      </span>
                    </div>
                    <div className="flex flex-wrap items-center gap-2 text-[11px] text-muted-foreground">
                      {ioc.source && <span>Source: {ioc.source}</span>}
                      {typeof ioc.confidence === "number" && (
                        <span className="font-mono">
                          Confidence: {Math.round(ioc.confidence * 100)}%
                        </span>
                      )}
                      <Link
                        href="/threat-intelligence"
                        className="font-medium text-primary underline-offset-2 hover:underline"
                      >
                        View in TI
                      </Link>
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </div>

          <div className="space-y-1.5">
            <h3 className="font-semibold text-foreground">External References</h3>
            {technique.external_references.length === 0 ? (
              <p className="text-muted-foreground">No external references reported.</p>
            ) : (
              <ul className="space-y-1.5">
                {technique.external_references.map((ref, idx) => {
                  const safeUrl = validateSafeExternalHttpUrl(ref.url)
                  return (
                    <li
                      key={`${ref.source_name}-${ref.external_id ?? idx}`}
                      className="flex flex-wrap items-center gap-2 rounded border bg-muted/15 px-2.5 py-1.5"
                    >
                      <span className="font-medium text-foreground">{ref.source_name}</span>
                      {ref.external_id && (
                        <span className="font-mono text-muted-foreground">
                          ({ref.external_id})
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
                      ) : ref.url || ref.unsafe_url_blocked ? (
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

          {matchingSigmaRules.length > 0 && (
            <div className="space-y-1.5">
              <h3 className="font-semibold text-foreground">
                Curated Sigma Rules Citing {technique.technique_id}
              </h3>
              <ul className="space-y-1.5">
                {matchingSigmaRules.map((rule) => (
                  <li
                    key={rule.rule_id}
                    className="rounded border bg-muted/15 px-2.5 py-2"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-medium text-foreground">{rule.title}</span>
                      <Badge variant="outline" className="font-mono text-[10px]">
                        {rule.level} · {rule.status}
                      </Badge>
                    </div>
                    <p className="mt-0.5 font-mono text-[11px] text-muted-foreground">
                      {rule.rule_id}
                    </p>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </CardContent>
      </Card>
    </section>
  )
}
