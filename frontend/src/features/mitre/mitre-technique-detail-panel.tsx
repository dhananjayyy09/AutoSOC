"use client"

import * as React from "react"
import Link from "next/link"
import { ArrowLeft, BookOpen, ExternalLink, Radar, Shield } from "lucide-react"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { ErrorState } from "@/components/ui/error-state"
import { LoadingState } from "@/components/ui/loading-state"
import {
  ProvenanceLifecycleBadges,
  resolveLifecyclePresentation,
  resolveTrustPresentation,
} from "@/features/threat-intelligence/provenance-badges"
import { normalizeCanonicalIocType, validateSafeExternalHttpUrl } from "@/lib/api"
import {
  buildDetectionsHref,
  buildKnowledgeHref,
  buildReturnToLabel,
  buildThreatIntelHref,
  extractSafeIocDeepLinkTarget,
  validateSafeInternalReturnPath,
  validateSafeRouteResourceId,
} from "@/navigation/phase3-navigation"
import type { MitreAttackTechniqueRecord, SigmaRuleCatalogItem } from "@/types"

interface MitreTechniqueDetailPanelProps {
  technique: MitreAttackTechniqueRecord | null
  requestedTechniqueId?: string | null
  matchingSigmaRules?: SigmaRuleCatalogItem[]
  onBack: () => void
  onSelectTactic?: (tactic: string) => void
  returnTo?: string | null
  currentContextHref?: string | null
  isLoadingDetail?: boolean
  detailError?: string | null
  detailNotMountedNotice?: string | null
}

export function MitreTechniqueDetailPanel({
  technique,
  requestedTechniqueId = null,
  matchingSigmaRules = [],
  onBack,
  onSelectTactic,
  returnTo = null,
  currentContextHref = null,
  isLoadingDetail = false,
  detailError = null,
  detailNotMountedNotice = null,
}: MitreTechniqueDetailPanelProps) {
  const headingRef = React.useRef<HTMLDivElement | null>(null)
  const displayId = technique ? (technique.sub_technique_id ?? technique.technique_id) : requestedTechniqueId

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
    if (displayId && headingRef.current) {
      headingRef.current.focus()
    }
  }, [displayId])

  const safeReturnTo = validateSafeInternalReturnPath(returnTo)

  if (!technique) {
    return (
      <section aria-label="MITRE ATT&CK technique detail" className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <Button type="button" variant="outline" size="sm" onClick={onBack}>
            <ArrowLeft className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
            Back to Techniques
          </Button>
          {safeReturnTo && (
            <Link
              href={safeReturnTo}
              className="text-xs font-medium text-primary underline-offset-4 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              {buildReturnToLabel(safeReturnTo)}
            </Link>
          )}
        </div>

        <Card>
          <CardHeader>
            <div ref={headingRef} tabIndex={-1} className="focus:outline-none">
              <CardTitle className="flex items-center gap-2 text-base">
                <Shield className="h-4 w-4 text-primary" aria-hidden="true" />
                <span>
                  Technique Deep Link{requestedTechniqueId ? `: ${requestedTechniqueId}` : ""}
                </span>
              </CardTitle>
            </div>
            <CardDescription>
              Read-only MITRE ATT&amp;CK deep-link resolution. Context and curated Sigma mappings
              remain preserved below when the dedicated MITRE backend is unmounted.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3 text-xs">
            {isLoadingDetail ? (
              <LoadingState
                text={`Resolving MITRE technique ${requestedTechniqueId ?? ""}...`}
                className="h-[120px]"
              />
            ) : detailError ? (
              <ErrorState
                title="Unable to resolve MITRE technique detail"
                description={detailError}
                className="min-h-[120px]"
              />
            ) : (
              <div
                role="status"
                aria-live="polite"
                className="rounded-md border border-amber-500/30 bg-amber-500/10 p-3 text-amber-200"
              >
                {detailNotMountedNotice ??
                  `No MITRE technique record matching "${requestedTechniqueId ?? ""}" was found in the backend response.`}
              </div>
            )}

            {matchingSigmaRules.length > 0 && (
              <div className="space-y-1.5">
                <h3 className="font-semibold text-foreground">
                  Curated Sigma Rules Citing {requestedTechniqueId}
                </h3>
                <ul className="space-y-1.5">
                  {matchingSigmaRules.map((rule) => (
                    <li
                      key={rule.rule_id}
                      className="flex flex-wrap items-center justify-between gap-2 rounded border bg-muted/15 px-2.5 py-2"
                    >
                      <div>
                        <span className="font-medium text-foreground">{rule.title}</span>
                        <p className="mt-0.5 font-mono text-[11px] text-muted-foreground">
                          {rule.rule_id}
                        </p>
                      </div>
                      <Link
                        href={buildDetectionsHref({
                          tab: "sigma",
                          ruleId: rule.rule_id,
                          returnTo: currentContextHref,
                        })}
                        className="inline-flex items-center gap-1 font-medium text-primary underline-offset-2 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                      >
                        <Radar className="h-3 w-3" aria-hidden="true" />
                        <span>View Sigma Rule</span>
                      </Link>
                    </li>
                  ))}
                </ul>
              </div>
            )}

            {requestedTechniqueId && (
              <div className="flex flex-wrap items-center gap-3 pt-1">
                <Link
                  href={buildKnowledgeHref({
                    mitreTechnique: requestedTechniqueId,
                    returnTo: currentContextHref,
                  })}
                  className="inline-flex items-center gap-1 font-medium text-primary underline-offset-2 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                >
                  <BookOpen className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Related Knowledge Docs ({requestedTechniqueId})</span>
                </Link>
                <Link
                  href={buildThreatIntelHref({
                    mitreTechnique: requestedTechniqueId,
                    returnTo: currentContextHref,
                  })}
                  className="font-medium text-primary underline-offset-2 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                >
                  Search TI IOCs by {requestedTechniqueId}
                </Link>
              </div>
            )}
          </CardContent>
        </Card>
      </section>
    )
  }

  const lifecycle = resolveLifecyclePresentation({
    revoked: technique.revoked,
    deprecated: technique.deprecated,
    mode: "mitre",
  })
  const trust = resolveTrustPresentation(technique.is_untrusted_data)
  const effectiveId = technique.sub_technique_id ?? technique.technique_id
  const coveredIocIds = new Set(
    technique.related_iocs
      .map((item) => item.ioc_id)
      .filter((id): id is string => Boolean(id))
  )
  const extraRelatedIocIds = technique.related_ioc_ids
    .map((id) => validateSafeRouteResourceId(id))
    .filter((id): id is string => Boolean(id && !coveredIocIds.has(id)))

  return (
    <section aria-label="MITRE ATT&CK technique detail" className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <Button type="button" variant="outline" size="sm" onClick={onBack}>
            <ArrowLeft className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
            Back to Techniques
          </Button>
          {safeReturnTo && (
            <Link
              href={safeReturnTo}
              className="text-xs font-medium text-primary underline-offset-4 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              {buildReturnToLabel(safeReturnTo)}
            </Link>
          )}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Link
            href={buildKnowledgeHref({
              mitreTechnique: effectiveId,
              returnTo: currentContextHref,
            })}
            className="inline-flex items-center gap-1 rounded border border-primary/40 bg-primary/10 px-2.5 py-1 text-xs font-medium text-primary hover:bg-primary/20 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            <BookOpen className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Related Knowledge Docs</span>
          </Link>
          {technique.source_version && (
            <Badge variant="outline" className="font-mono text-[11px]">
              Source Version: {technique.source_version}
            </Badge>
          )}
        </div>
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
            {technique.tactics.map((tactic) =>
              onSelectTactic ? (
                <button
                  key={tactic}
                  type="button"
                  onClick={() => onSelectTactic(tactic)}
                  className="inline-flex items-center rounded-md border border-primary/40 bg-primary/10 px-2 py-0.5 font-mono text-[11px] font-medium text-primary hover:bg-primary/20 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                  title={`Filter MITRE matrix by tactic ${tactic}`}
                >
                  {tactic}
                </button>
              ) : (
                <Badge
                  key={tactic}
                  variant="outline"
                  className="border-primary/40 bg-primary/10 font-mono text-[11px] text-primary"
                >
                  {tactic}
                </Badge>
              )
            )}
            <ProvenanceLifecycleBadges
              revoked={technique.revoked}
              deprecated={technique.deprecated}
              isUntrustedData={technique.is_untrusted_data}
              mode="mitre"
            />
          </div>
          <div ref={headingRef} tabIndex={-1} className="focus:outline-none">
            <CardTitle className="flex items-center gap-2 text-base">
              <Shield className="h-4 w-4 text-primary" aria-hidden="true" />
              <span>{technique.name}</span>
            </CardTitle>
          </div>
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

          <dl className="grid gap-3 rounded-md border bg-muted/20 p-3 sm:grid-cols-2 lg:grid-cols-4">
            <div>
              <dt className="text-muted-foreground">Source Identifier</dt>
              <dd className="mt-0.5 break-all font-mono font-medium text-foreground">
                {technique.source_id ?? "Unknown (metadata absent)"}
              </dd>
            </div>
            <div>
              <dt className="text-muted-foreground">Source Provenance</dt>
              <dd className="mt-0.5 break-words font-medium text-foreground">
                {technique.source_provenance ?? "Unknown (metadata absent)"}
              </dd>
            </div>
            <div>
              <dt className="text-muted-foreground">Revocation &amp; Deprecation</dt>
              <dd className="mt-0.5 font-medium text-foreground">
                {lifecycle.revocationSummary} ·{" "}
                {technique.deprecated === true
                  ? "Deprecated"
                  : technique.deprecated === false
                    ? "Not Deprecated"
                    : "Deprecation Unknown"}
              </dd>
            </div>
            <div>
              <dt className="text-muted-foreground">Trust Classification</dt>
              <dd className="mt-0.5 font-medium text-foreground">{trust.detailText}</dd>
            </div>
          </dl>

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
            {technique.related_iocs.length === 0 && extraRelatedIocIds.length === 0 ? (
              <p className="text-muted-foreground">
                No backend-verified related IOCs were returned for this technique.
              </p>
            ) : (
              <ul className="space-y-1.5">
                {technique.related_iocs.map((ioc, idx) => {
                  const safeIocId = validateSafeRouteResourceId(ioc.ioc_id)
                  const safeTarget = extractSafeIocDeepLinkTarget(ioc.canonical_value)
                  const safeType = normalizeCanonicalIocType(ioc.ioc_type)
                  const tiHref = buildThreatIntelHref({
                    iocId: safeIocId,
                    search: safeIocId ? null : safeTarget?.search ?? null,
                    iocType: safeType ?? safeTarget?.iocType ?? null,
                    source: ioc.source ?? null,
                    mitreTechnique: effectiveId,
                    returnTo: currentContextHref,
                  })

                  return (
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
                        {safeIocId && (
                          <Badge variant="outline" className="font-mono text-[10px]">
                            ID: {safeIocId}
                          </Badge>
                        )}
                      </div>
                      <div className="flex flex-wrap items-center gap-2 text-[11px] text-muted-foreground">
                        {ioc.source && <span>Source: {ioc.source}</span>}
                        {typeof ioc.confidence === "number" && (
                          <span className="font-mono">
                            Confidence: {Math.round(ioc.confidence * 100)}%
                          </span>
                        )}
                        <Link
                          href={tiHref}
                          className="font-medium text-primary underline-offset-2 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                        >
                          View in TI
                        </Link>
                      </div>
                    </li>
                  )
                })}
                {extraRelatedIocIds.map((iocId) => (
                  <li
                    key={iocId}
                    className="flex flex-wrap items-center justify-between gap-2 rounded border bg-muted/15 px-2.5 py-1.5"
                  >
                    <span className="font-mono text-foreground">Related IOC ID: {iocId}</span>
                    <Link
                      href={buildThreatIntelHref({
                        iocId,
                        mitreTechnique: effectiveId,
                        returnTo: currentContextHref,
                      })}
                      className="font-medium text-primary underline-offset-2 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                    >
                      View in TI
                    </Link>
                  </li>
                ))}
              </ul>
            )}
          </div>

          {technique.related_ti_references.length > 0 && (
            <div className="space-y-1.5">
              <h3 className="font-semibold text-foreground">
                Related Threat Intelligence References ({technique.related_ti_references.length})
              </h3>
              <ul className="space-y-1">
                {technique.related_ti_references.map((refValue, idx) => {
                  const safeIoc = extractSafeIocDeepLinkTarget(refValue)
                  const safeResourceId = !safeIoc ? validateSafeRouteResourceId(refValue) : null
                  return (
                    <li
                      key={`${refValue}-${idx}`}
                      className="flex flex-wrap items-center justify-between gap-2 rounded border bg-muted/15 px-2.5 py-1.5"
                    >
                      <span className="break-all font-mono text-foreground">{refValue}</span>
                      {(safeIoc || safeResourceId) && (
                        <Link
                          href={buildThreatIntelHref({
                            search: safeIoc?.search ?? null,
                            iocType: safeIoc?.iocType ?? null,
                            sourceId: safeResourceId,
                            mitreTechnique: effectiveId,
                            returnTo: currentContextHref,
                          })}
                          className="font-medium text-primary underline-offset-2 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                        >
                          Open in TI
                        </Link>
                      )}
                    </li>
                  )
                })}
              </ul>
            </div>
          )}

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
                      <div className="flex flex-wrap items-center gap-2">
                        <Badge variant="outline" className="font-mono text-[10px]">
                          {rule.level} · {rule.status}
                        </Badge>
                        <Link
                          href={buildDetectionsHref({
                            tab: "sigma",
                            ruleId: rule.rule_id,
                            returnTo: currentContextHref,
                          })}
                          className="inline-flex items-center gap-1 font-medium text-primary underline-offset-2 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                        >
                          <Radar className="h-3 w-3" aria-hidden="true" />
                          <span>View Sigma Rule</span>
                        </Link>
                      </div>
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
