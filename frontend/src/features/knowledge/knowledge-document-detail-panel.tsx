"use client"

import * as React from "react"
import Link from "next/link"
import { ArrowLeft, BookOpen, ExternalLink, Shield } from "lucide-react"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { ErrorState } from "@/components/ui/error-state"
import { LoadingState } from "@/components/ui/loading-state"
import {
  ProvenanceLifecycleBadges,
  resolveLifecyclePresentation,
  resolveOperationalEligibilityPresentation,
  resolveTrustPresentation,
} from "@/features/threat-intelligence/provenance-badges"
import {
  normalizeMitreTacticQueryParam,
  normalizeMitreTechniqueIdParam,
  validateSafeExternalHttpUrl,
} from "@/lib/api"
import {
  buildMitreHref,
  buildReturnToLabel,
  buildThreatIntelHref,
  extractSafeIocDeepLinkTarget,
  validateSafeInternalReturnPath,
  validateSafeRouteResourceId,
} from "@/navigation/phase3-navigation"
import { CrossEntityProvenanceChain } from "@/features/threat-intelligence/cross-entity-provenance-chain"
import type { KnowledgeDocumentRecord } from "@/types"

interface KnowledgeDocumentDetailPanelProps {
  document: KnowledgeDocumentRecord | null
  requestedDocumentId?: string | null
  onBack: () => void
  onFilterBySourceId?: (sourceId: string) => void
  onRetry?: () => void
  returnTo?: string | null
  currentContextHref?: string | null
  isLoadingDetail?: boolean
  detailError?: string | null
  detailNotMountedNotice?: string | null
}

export function KnowledgeDocumentDetailPanel({
  document,
  requestedDocumentId = null,
  onBack,
  onFilterBySourceId,
  onRetry,
  returnTo = null,
  currentContextHref = null,
  isLoadingDetail = false,
  detailError = null,
  detailNotMountedNotice = null,
}: KnowledgeDocumentDetailPanelProps) {
  const headingRef = React.useRef<HTMLDivElement | null>(null)
  const displayId = document?.document_id ?? requestedDocumentId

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

  if (!document) {
    return (
      <section aria-label="Knowledge document detail" className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <Button type="button" variant="outline" size="sm" onClick={onBack}>
            <ArrowLeft className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
            Back to Knowledge Documents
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
                <BookOpen className="h-4 w-4 text-primary" aria-hidden="true" />
                <span>
                  Knowledge Document Deep Link
                  {requestedDocumentId ? `: ${requestedDocumentId}` : ""}
                </span>
              </CardTitle>
            </div>
            <CardDescription>
              Read-only curated knowledge document resolution without fabricated placeholder
              content.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3 text-xs">
            {isLoadingDetail ? (
              <LoadingState
                text={`Loading knowledge document ${requestedDocumentId ?? ""}...`}
                className="h-[130px]"
              />
            ) : detailError ? (
              <ErrorState
                title="Unable to load knowledge document detail"
                description={detailError}
                onRetry={onRetry}
                className="min-h-[120px]"
              />
            ) : (
              <div
                role="status"
                aria-live="polite"
                className="rounded-md border border-amber-500/30 bg-amber-500/10 p-3 text-amber-200"
              >
                {detailNotMountedNotice ??
                  `No knowledge document matching "${requestedDocumentId ?? ""}" was returned by the backend.`}
              </div>
            )}
          </CardContent>
        </Card>
      </section>
    )
  }

  const lifecycle = resolveLifecyclePresentation({
    isExpired: document.is_expired,
    revoked: document.revoked,
    mode: "knowledge",
  })
  const trust = resolveTrustPresentation(document.is_untrusted_data)
  const eligibility = resolveOperationalEligibilityPresentation({
    isOperationalEligible: document.is_operational_eligible,
    operationalStatusReason: document.operational_status_reason,
    isExpired: document.is_expired,
    revoked: document.revoked,
  })
  const safeSourceUri = validateSafeExternalHttpUrl(document.source_uri)
  const safeSourceId = validateSafeRouteResourceId(document.source_id, 64)

  return (
    <section aria-label="Knowledge document detail" className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <Button type="button" variant="outline" size="sm" onClick={onBack}>
            <ArrowLeft className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
            Back to Knowledge Documents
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
          {safeSourceId && onFilterBySourceId && (
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => onFilterBySourceId(safeSourceId)}
            >
              Filter Docs by Source
            </Button>
          )}
          {safeSourceId && (
            <Link
              href={buildThreatIntelHref({
                sourceId: safeSourceId,
                returnTo: currentContextHref,
              })}
              className="text-xs font-medium text-primary underline-offset-4 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              View Source in TI
            </Link>
          )}
        </div>
      </div>

      <Card>
        <CardHeader className="space-y-2">
          <div className="flex flex-wrap items-center gap-2">
            <Badge variant="outline" className="font-mono text-xs">
              {document.domain}
            </Badge>
            <Badge variant="outline" className="font-mono text-xs">
              ID: {document.document_id}
            </Badge>
            {document.source_version && (
              <Badge variant="outline" className="font-mono text-xs">
                Version: {document.source_version}
              </Badge>
            )}
            <ProvenanceLifecycleBadges
              isExpired={document.is_expired}
              revoked={document.revoked}
              isUntrustedData={document.is_untrusted_data}
              isOperationalEligible={document.is_operational_eligible}
              operationalStatusReason={document.operational_status_reason}
              mode="knowledge"
              showEligibility
            />
          </div>
          <div ref={headingRef} tabIndex={-1} className="focus:outline-none">
            <CardTitle className="flex items-center gap-2 text-base">
              <BookOpen className="h-4 w-4 text-primary" aria-hidden="true" />
              <span>{document.title}</span>
            </CardTitle>
          </div>
          <CardDescription>
            Source: {document.source_name ?? document.source_id}
            {document.provenance ? ` · Provenance: ${document.provenance}` : ""}
            {document.external_id ? ` · External ID: ${document.external_id}` : ""}
          </CardDescription>
        </CardHeader>

        <CardContent className="space-y-4 text-xs">
          <dl className="grid gap-3 rounded-md border bg-muted/20 p-3 sm:grid-cols-2 lg:grid-cols-4">
            <div>
              <dt className="text-muted-foreground">Source Identifier</dt>
              <dd className="mt-0.5 break-all font-mono font-medium text-foreground">
                {document.source_id}
              </dd>
            </div>
            <div>
              <dt className="text-muted-foreground">Provenance</dt>
              <dd className="mt-0.5 break-words font-medium text-foreground">
                {document.provenance ?? "Unknown (metadata absent)"}
              </dd>
            </div>
            <div>
              <dt className="text-muted-foreground">Expiration Status</dt>
              <dd className="mt-0.5 font-medium text-foreground">{lifecycle.expirationSummary}</dd>
            </div>
            <div>
              <dt className="text-muted-foreground">Revocation Status</dt>
              <dd className="mt-0.5 font-medium text-foreground">{lifecycle.revocationSummary}</dd>
            </div>
            <div>
              <dt className="text-muted-foreground">Trust Classification</dt>
              <dd className="mt-0.5 font-medium text-foreground">{trust.detailText}</dd>
            </div>
            <div>
              <dt className="text-muted-foreground">Operational Eligibility</dt>
              <dd className="mt-0.5 font-medium text-foreground">
                {eligibility.label}
                {eligibility.reason ? ` (${eligibility.reason})` : ""}
              </dd>
            </div>
            <div>
              <dt className="text-muted-foreground">Collected / Ingested</dt>
              <dd className="mt-0.5 font-mono text-foreground">
                {document.collected_at ?? "Not supplied"} / {document.ingested_at ?? "Not supplied"}
              </dd>
            </div>
            <div>
              <dt className="text-muted-foreground">TLP &amp; License</dt>
              <dd className="mt-0.5 font-mono text-foreground">
                {document.tlp_marking ?? "Unknown"} · {document.license_info ?? "Unknown"}
              </dd>
            </div>
            <div>
              <dt className="text-muted-foreground">Collection</dt>
              <dd className="mt-0.5 break-all font-mono text-foreground">
                {document.collection_name ?? "Not supplied"}
                {document.collection_version ? ` (${document.collection_version})` : ""}
              </dd>
            </div>
            <div className="sm:col-span-2 lg:col-span-3">
              <dt className="text-muted-foreground">Content SHA-256 Digest</dt>
              <dd className="mt-0.5 break-all font-mono text-foreground">
                {document.content_sha256 ?? "Not supplied"}
              </dd>
            </div>
          </dl>

          <div className="space-y-1">
            <h3 className="font-semibold text-foreground">Summary (Passive / Inert)</h3>
            {document.summary ? (
              <p className="break-words whitespace-pre-wrap rounded border bg-muted/20 p-3 text-foreground">
                {document.summary}
              </p>
            ) : (
              <p className="text-muted-foreground">No summary supplied by backend.</p>
            )}
          </div>

          <div className="space-y-1.5">
            <h3 className="font-semibold text-foreground">Source URI &amp; References</h3>
            <div className="space-y-1.5 rounded border bg-muted/15 p-2.5">
              {safeSourceUri ? (
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-muted-foreground">Source URI:</span>
                  <a
                    href={safeSourceUri}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1 font-mono text-primary underline-offset-2 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                  >
                    <span className="break-all">{safeSourceUri}</span>
                    <ExternalLink className="h-3 w-3 shrink-0" aria-hidden="true" />
                  </a>
                </div>
              ) : document.source_uri || document.unsafe_url_blocked ? (
                <p className="font-mono text-amber-300">[Blocked unsafe reference URL]</p>
              ) : (
                <p className="text-muted-foreground">No external source_uri supplied.</p>
              )}

              {document.curated_source_uri && (
                <p className="break-all font-mono text-[11px] text-muted-foreground">
                  Curated internal reference (non-navigable): {document.curated_source_uri}
                </p>
              )}

              {document.external_references.length > 0 && (
                <ul className="space-y-1 pt-1">
                  {document.external_references.map((ref, idx) => {
                    const safeRefUrl = validateSafeExternalHttpUrl(ref.reference_url)
                    return (
                      <li
                        key={`${ref.source_name ?? "ref"}-${ref.reference_id ?? idx}`}
                        className="flex flex-wrap items-center gap-2"
                      >
                        <span className="font-medium text-foreground">
                          {ref.source_name ?? "Reference"}
                        </span>
                        {ref.reference_id && (
                          <span className="font-mono text-muted-foreground">
                            ({ref.reference_id})
                          </span>
                        )}
                        {safeRefUrl ? (
                          <a
                            href={safeRefUrl}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="inline-flex items-center gap-1 font-mono text-primary underline-offset-2 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                          >
                            <span className="break-all">{safeRefUrl}</span>
                            <ExternalLink className="h-3 w-3 shrink-0" aria-hidden="true" />
                          </a>
                        ) : ref.reference_url || ref.unsafe_url_blocked ? (
                          <span className="font-mono text-amber-300">
                            [Blocked unsafe reference URL]
                          </span>
                        ) : null}
                      </li>
                    )
                  })}
                </ul>
              )}
            </div>
          </div>

          <div className="grid gap-4 sm:grid-cols-2">
            <div className="space-y-1.5">
              <h3 className="font-semibold text-foreground">MITRE ATT&amp;CK References</h3>
              {document.mitre_tactics.length === 0 && document.mitre_techniques.length === 0 ? (
                <p className="text-muted-foreground">No MITRE ATT&amp;CK mappings returned.</p>
              ) : (
                <div className="flex flex-wrap gap-1.5">
                  {document.mitre_tactics.map((tactic) => {
                    const safeTactic = normalizeMitreTacticQueryParam(tactic)
                    return safeTactic ? (
                      <Link
                        key={`tac-${tactic}`}
                        href={buildMitreHref({
                          tactic: safeTactic,
                          returnTo: currentContextHref,
                        })}
                        className="inline-flex items-center gap-1 rounded border border-primary/40 bg-primary/10 px-2 py-0.5 font-mono text-[11px] font-medium text-primary hover:bg-primary/20 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                      >
                        <Shield className="h-3 w-3" aria-hidden="true" />
                        <span>{tactic}</span>
                      </Link>
                    ) : (
                      <Badge key={`tac-${tactic}`} variant="secondary" className="font-mono text-[11px]">
                        {tactic}
                      </Badge>
                    )
                  })}
                  {document.mitre_techniques.map((tech) => {
                    const safeTech = normalizeMitreTechniqueIdParam(tech)
                    return safeTech ? (
                      <Link
                        key={`tech-${tech}`}
                        href={buildMitreHref({
                          techniqueId: safeTech,
                          returnTo: currentContextHref,
                        })}
                        className="inline-flex items-center gap-1 rounded border border-primary/40 bg-primary/10 px-2 py-0.5 font-mono text-[11px] font-medium text-primary hover:bg-primary/20 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                      >
                        <span>{safeTech}</span>
                      </Link>
                    ) : (
                      <Badge key={`tech-${tech}`} variant="outline" className="font-mono text-[11px]">
                        {tech}
                      </Badge>
                    )
                  })}
                </div>
              )}
            </div>

            <div className="space-y-1.5">
              <h3 className="font-semibold text-foreground">Related IOC References</h3>
              {document.ioc_refs.length === 0 ? (
                <p className="text-muted-foreground">No IOC references supplied.</p>
              ) : (
                <ul className="space-y-1">
                  {document.ioc_refs.map((iocRef, idx) => {
                    const safeIoc = extractSafeIocDeepLinkTarget(iocRef)
                    const safeIocId = !safeIoc ? validateSafeRouteResourceId(iocRef) : null
                    return (
                      <li
                        key={`${iocRef}-${idx}`}
                        className="flex flex-wrap items-center justify-between gap-2 rounded border bg-muted/15 px-2 py-1"
                      >
                        <span className="break-all font-mono text-foreground">{iocRef}</span>
                        {safeIoc || safeIocId ? (
                          <Link
                            href={buildThreatIntelHref({
                              iocId: safeIocId,
                              search: safeIoc?.search ?? null,
                              iocType: safeIoc?.iocType ?? null,
                              returnTo: currentContextHref,
                            })}
                            className="font-medium text-primary underline-offset-2 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                          >
                            Lookup in TI
                          </Link>
                        ) : null}
                      </li>
                    )
                  })}
                </ul>
              )}
            </div>
          </div>

          <div className="space-y-2">
            <h3 className="font-semibold text-foreground">
              Indexed Knowledge Chunks ({document.chunks.length}
              {typeof document.total_chunks === "number" ? ` of ${document.total_chunks}` : ""})
            </h3>
            {document.chunks.length === 0 ? (
              <p className="text-muted-foreground">
                No indexed chunk excerpts were returned with this document detail record.
              </p>
            ) : (
              <div className="space-y-2.5">
                {document.chunks.map((chunk) => {
                  const totalChunksCount =
                    typeof chunk.total_chunks === "number" && chunk.total_chunks > 0
                      ? chunk.total_chunks
                      : typeof document.total_chunks === "number" && document.total_chunks > 0
                        ? document.total_chunks
                        : null
                  const hasValidDocChunkPos =
                    !chunk.provenance_gaps?.includes("chunk_position") &&
                    Number.isInteger(chunk.chunk_index) &&
                    chunk.chunk_index >= 0 &&
                    (totalChunksCount === null || chunk.chunk_index < totalChunksCount)
                  const isLastIndexedChunk =
                    hasValidDocChunkPos &&
                    totalChunksCount !== null &&
                    totalChunksCount > 1 &&
                    chunk.chunk_index === totalChunksCount - 1

                  const cm = chunk.context_metadata ?? null
                  const charStart = cm?.char_start ?? chunk.char_start ?? null
                  const charEnd = cm?.char_end ?? chunk.char_end ?? null
                  const boundaryLabel =
                    typeof charStart === "number" &&
                    typeof charEnd === "number" &&
                    charEnd > charStart
                      ? `Span ${charStart}..${charEnd}`
                      : "Unavailable"
                  const tokenCountLabel =
                    cm && typeof cm.measured_token_count === "number"
                      ? `${cm.measured_token_count} tokens (verified)`
                      : "Unavailable (not measured)"
                  const effectiveCap =
                    cm?.model_context_window_tokens != null && cm?.runtime_num_ctx_tokens != null
                      ? Math.min(cm.model_context_window_tokens, cm.runtime_num_ctx_tokens)
                      : (cm?.runtime_num_ctx_tokens ?? cm?.model_context_window_tokens ?? null)
                  const contextStatusLabel = chunk.provenance_gaps?.includes("context_metadata")
                    ? "Unavailable (invalid context metadata)"
                    : cm?.model_context_truncated === true ||
                        cm?.tail_outside_embedding_context === true
                      ? `Context truncated (${cm.measured_token_count ?? "?"} > ${effectiveCap ?? "?"})`
                      : cm?.token_count_status === "verified" &&
                          cm?.context_window_status === "verified" &&
                          cm?.model_context_truncated === false
                        ? `Within effective cap (${cm.measured_token_count ?? "?"} / ${effectiveCap ?? "?"} tokens)`
                        : cm && cm.measured_token_count != null && effectiveCap != null
                          ? `Truncation unknown (cap saturated at ${cm.measured_token_count} tokens)`
                          : "Not supplied by backend"

                  return (
                    <div
                      key={chunk.chunk_id}
                      aria-label={`Document chunk ${hasValidDocChunkPos ? chunk.chunk_index + 1 : chunk.chunk_id}`}
                      className="space-y-2 rounded-md border bg-muted/15 p-3"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="font-mono text-[11px] text-muted-foreground">
                            {hasValidDocChunkPos
                              ? `Chunk ${chunk.chunk_index + 1}${totalChunksCount !== null ? ` / ${totalChunksCount}` : ""}`
                              : "Chunk position unavailable"}
                            {typeof chunk.score === "number" ? ` · Score: ${chunk.score.toFixed(2)}` : ""}
                            {chunk.qdrant_sync_status ? ` · Sync: ${chunk.qdrant_sync_status}` : ""}
                          </span>
                          {isLastIndexedChunk && (
                            <Badge variant="outline" className="font-mono text-[10px]">
                              Last indexed chunk
                            </Badge>
                          )}
                          {(cm?.model_context_truncated === true ||
                            cm?.tail_outside_embedding_context === true) && (
                            <Badge
                              variant="outline"
                              className="border-amber-500/40 bg-amber-500/10 font-mono text-[10px] text-amber-300"
                            >
                              Tail outside embedding context
                            </Badge>
                          )}
                        </div>
                        <ProvenanceLifecycleBadges
                          isExpired={chunk.is_expired}
                          revoked={chunk.revoked}
                          isUntrustedData={chunk.is_untrusted_data}
                          isOperationalEligible={chunk.is_operational_eligible}
                          operationalStatusReason={chunk.operational_status_reason}
                          mode="knowledge"
                          showEligibility
                          compact
                        />
                      </div>

                      {chunk.text ? (
                        <div className="space-y-1">
                          <div className="text-[10px] font-medium uppercase tracking-wider text-muted-foreground">
                            Indexed Chunk Excerpt (Untrusted Verbatim Text — Scrollable Container)
                          </div>
                          <pre className="max-h-48 overflow-y-auto whitespace-pre-wrap break-words rounded border bg-background/80 p-2.5 font-sans text-xs text-foreground">
                            {chunk.text}
                          </pre>
                        </div>
                      ) : null}

                      <dl className="grid gap-2 rounded border bg-background/60 px-2.5 py-2 text-[11px] sm:grid-cols-2 lg:grid-cols-4">
                        <div>
                          <dt className="text-muted-foreground">Chunk Boundaries</dt>
                          <dd className="break-all font-mono text-foreground">{boundaryLabel}</dd>
                        </div>
                        <div>
                          <dt className="text-muted-foreground">Measured Tokens</dt>
                          <dd className="break-words font-mono text-foreground">{tokenCountLabel}</dd>
                        </div>
                        <div>
                          <dt className="text-muted-foreground">Context Window Status</dt>
                          <dd className="break-words font-mono text-foreground">
                            {contextStatusLabel}
                          </dd>
                        </div>
                        <div>
                          <dt className="text-muted-foreground">Store &amp; Digest</dt>
                          <dd className="break-all font-mono text-foreground">
                            {[
                              chunk.qdrant_collection ?? document.collection_name ?? null,
                              chunk.embedding_model ?? null,
                              typeof chunk.vector_size === "number" ? `${chunk.vector_size}d` : null,
                              chunk.chunk_sha256 ? `sha256:${chunk.chunk_sha256.slice(0, 12)}…` : null,
                            ]
                              .filter(Boolean)
                              .join(" · ") || chunk.chunk_id}
                          </dd>
                        </div>
                      </dl>
                    </div>
                  )
                })}
              </div>
            )}
          </div>

          {(() => {
            const safeTech =
              document.mitre_techniques
                .map((t) => normalizeMitreTechniqueIdParam(t))
                .find((t): t is string => t !== null) ?? null
            const safeIoc =
              document.ioc_refs
                .map((i) => extractSafeIocDeepLinkTarget(i))
                .find((i): i is NonNullable<typeof i> => i !== null) ?? null
            const docGaps: string[] = []
            if (!document.collected_at) docGaps.push("Missing collected_at timestamp")
            if (!document.provenance) docGaps.push("Missing provenance description")
            if (!document.content_sha256) docGaps.push("Missing content_sha256 integrity digest")
            if (
              document.is_expired === null ||
              document.revoked === null ||
              document.is_untrusted_data === null
            ) {
              docGaps.push("Nullable lifecycle or trust metadata treated as not eligible")
            }
            if (document.chunks.length === 0) {
              docGaps.push("No chunk excerpts returned on detail payload")
            }
            return (
              <CrossEntityProvenanceChain
                steps={[
                  {
                    key: "kdoc-source",
                    entityType: "Source",
                    state: safeSourceId && document.collected_at ? "confirmed" : "incomplete_provenance",
                    statusLabel:
                      safeSourceId && document.collected_at
                        ? "Confirmed Backend ID"
                        : "Provenance Incomplete",
                    identifier: document.source_id,
                    detail: `${document.source_name ?? "Source"}${document.source_version ? ` v${document.source_version}` : ""}`,
                    href: safeSourceId
                      ? buildThreatIntelHref({ sourceId: safeSourceId, returnTo: currentContextHref })
                      : null,
                    linkLabel: "Inspect Source in TI (Pending 404)",
                  },
                  {
                    key: "kdoc-doc",
                    entityType: "Knowledge Document",
                    state: document.is_operational_eligible ? "confirmed" : "incomplete_provenance",
                    statusLabel: document.is_operational_eligible
                      ? "Confirmed Grounded Document"
                      : document.is_untrusted_data === true
                        ? "Untrusted External Knowledge"
                        : "Not Operationally Eligible",
                    identifier: document.document_id,
                    detail: `Domain: ${document.domain}${document.collection_version ? ` · ${document.collection_version}` : ""}`,
                  },
                  {
                    key: "kdoc-chunk",
                    entityType: "Knowledge Chunk",
                    state: document.chunks.length > 0 ? "confirmed" : "incomplete_provenance",
                    statusLabel:
                      document.chunks.length > 0 ? "Confirmed Backend ID" : "Provenance Incomplete",
                    identifier: document.chunks[0]?.chunk_id ?? null,
                    detail: `${document.chunks.length} chunk record(s) attached`,
                  },
                  {
                    key: "kdoc-pivot",
                    entityType: "ATT&CK / IOC Context",
                    state: safeTech || safeIoc ? "candidate_pivot" : "absent",
                    statusLabel: safeTech || safeIoc ? "Validated Pivot" : "Not Supplied",
                    identifier: safeTech ?? safeIoc?.search ?? null,
                    href: safeTech
                      ? buildMitreHref({ techniqueId: safeTech, returnTo: currentContextHref })
                      : safeIoc
                        ? buildThreatIntelHref({
                            search: safeIoc.search,
                            iocType: safeIoc.iocType,
                            returnTo: currentContextHref,
                          })
                        : null,
                    linkLabel: safeTech ? "Inspect in MITRE (Pending 404)" : "Inspect in TI (Pending 404)",
                  },
                ]}
                provenanceGaps={docGaps}
              />
            )
          })()}
        </CardContent>
      </Card>
    </section>
  )
}
