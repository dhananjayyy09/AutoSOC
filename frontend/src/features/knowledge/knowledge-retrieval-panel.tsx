"use client"

import * as React from "react"
import Link from "next/link"
import {
  AlertTriangle,
  BookOpen,
  CheckCircle2,
  Clock,
  ExternalLink,
  FilterX,
  Info,
  Search,
  Shield,
} from "lucide-react"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { EmptyState } from "@/components/ui/empty-state"
import { ErrorState } from "@/components/ui/error-state"
import { LoadingState } from "@/components/ui/loading-state"
import {
  ProvenanceLifecycleBadges,
  resolveOperationalEligibilityPresentation,
} from "@/features/threat-intelligence/provenance-badges"
import {
  classifyContextualApiFailure,
  type ClassifiedApiError,
} from "@/hooks/error-classification"
import {
  ApiError,
  DEFAULT_RAG_TOP_K,
  MAX_RAG_QUERY_LENGTH,
  MAX_RAG_TOP_K_CEILING,
  VALID_KNOWLEDGE_DOMAINS,
  hasUnsafeControlChars,
  normalizeMitreTacticQueryParam,
  normalizeMitreTechniqueIdParam,
  queryKnowledgeRetrieveProvisional,
  validateRagQueryRequest,
  validateSafeExternalHttpUrl,
} from "@/lib/api"
import {
  buildMitreHref,
  buildThreatIntelHref,
  extractSafeIocDeepLinkTarget,
  validateSafeRouteResourceId,
} from "@/navigation/phase3-navigation"
import type {
  KnowledgeDomain,
  RagQueryRequestPayload,
  RagRetrievalResponse,
  RagRetrievalStatus,
} from "@/types"

const RETRIEVAL_DOMAIN_OPTIONS: Array<{ value: KnowledgeDomain; label: string }> = [
  { value: "threat_playbook", label: "Threat Playbook" },
  { value: "mitre_attack", label: "MITRE ATT&CK" },
  { value: "ioc_context", label: "IOC Context" },
  { value: "incident_postmortem", label: "Incident Postmortem" },
  { value: "detection_guidance", label: "Detection Guidance" },
  { value: "vendor_advisory", label: "Vendor Advisory" },
]

const RETRIEVAL_IOC_TYPE_OPTIONS: Array<{ value: string; label: string }> = [
  { value: "", label: "All IOC Types" },
  { value: "ip", label: "IP" },
  { value: "domain", label: "Domain" },
  { value: "url", label: "URL" },
  { value: "file_hash", label: "File Hash" },
  { value: "cve", label: "CVE" },
  { value: "email", label: "Email" },
]

const RETRIEVAL_VERDICT_OPTIONS: Array<{ value: string; label: string }> = [
  { value: "", label: "All Verdicts" },
  { value: "malicious", label: "Malicious" },
  { value: "suspicious", label: "Suspicious" },
  { value: "benign", label: "Benign" },
  { value: "unknown", label: "Unknown" },
]

interface RetrievalApiFailure {
  classified: ClassifiedApiError
  httpStatus: number | null
}

interface KnowledgeRetrievalPanelProps {
  initialDomain?: "" | KnowledgeDomain
  initialSourceId?: string
  initialMitreTechnique?: string
  initialMitreTactic?: string
  initialIocRef?: string
  initialExcludeExpired?: boolean
  initialExcludeRevoked?: boolean
  initialExcludeUntrusted?: boolean
  statusEndpointSupported?: boolean | null
  currentContextHref?: string | null
  onInspectDocumentId?: (documentId: string, restoreFocusKey?: string) => void
}

function getStatusBadgeClass(status: RagRetrievalStatus): string {
  switch (status) {
    case "success":
      return "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
    case "empty":
      return "border-slate-500/40 bg-slate-500/10 text-slate-300"
    case "disabled":
    case "unconfigured":
      return "border-amber-500/40 bg-amber-500/10 text-amber-300"
    case "invalid_query":
    case "timeout":
    case "unavailable":
    case "error":
    default:
      return "border-red-500/40 bg-red-500/10 text-red-300"
  }
}

type ChunkCorrelationClassification = {
  kind:
    | "grounded_evidence"
    | "expired_or_revoked"
    | "untrusted"
    | "incomplete_provenance"
    | "unapproved"
  label: string
  className: string
}

function classifyChunkCorrelationStatus(
  chunk: RagRetrievalResponse["result"] extends infer R
    ? R extends { results: Array<infer C> }
      ? C
      : never
    : never,
  eligibilityStatus: "eligible" | "not_eligible" | "unknown"
): ChunkCorrelationClassification {
  if (chunk.revoked === true || chunk.is_expired === true) {
    return {
      kind: "expired_or_revoked",
      label: chunk.revoked === true ? "Related Knowledge Revoked (Historical Only)" : "Related Knowledge Expired (Historical Only)",
      className: "border-red-500/40 bg-red-500/10 text-red-300",
    }
  }
  if (chunk.is_untrusted_data === true) {
    return {
      kind: "untrusted",
      label: "Related Knowledge Untrusted (Informational Only)",
      className: "border-amber-500/40 bg-amber-500/10 text-amber-300",
    }
  }
  if (chunk.provenance_gaps && chunk.provenance_gaps.length > 0) {
    return {
      kind: "incomplete_provenance",
      label: `Provenance Incomplete (${chunk.provenance_gaps.join(", ")})`,
      className: "border-amber-500/40 bg-amber-500/10 text-amber-300",
    }
  }
  if (eligibilityStatus === "eligible") {
    return {
      kind: "grounded_evidence",
      label: "Grounded Evidence (Confirmed Provenance)",
      className: "border-emerald-500/40 bg-emerald-500/10 text-emerald-300",
    }
  }
  return {
    kind: "unapproved",
    label: "Provenance Unverified / Not Operationally Approved",
    className: "border-slate-500/40 bg-slate-500/10 text-slate-300",
  }
}

function describeSubmittedScope(payload: RagQueryRequestPayload): string[] {
  const parts: string[] = []
  const f = payload.filters
  parts.push(
    f?.domain
      ? `Scope: Single domain (${f.domain}) — filtered solely to this domain`
      : "Scope: Unfiltered across stored domains (single request; cross-domain comparison not supported)"
  )
  parts.push(`top_k=${payload.top_k ?? DEFAULT_RAG_TOP_K}`)
  if (typeof payload.min_score === "number") parts.push(`min_score>=${payload.min_score}`)
  if (f?.source_id) parts.push(`source_id=${f.source_id}`)
  if (f?.mitre_technique) parts.push(`technique=${f.mitre_technique}`)
  if (f?.mitre_tactic) parts.push(`tactic=${f.mitre_tactic}`)
  if (f?.ioc_ref) parts.push(`ioc_ref=${f.ioc_ref}`)
  if (f?.ioc_type) parts.push(`ioc_type=${f.ioc_type}`)
  if (f?.verdict) parts.push(`verdict=${f.verdict}`)
  parts.push(
    `guards: exp=${f?.exclude_expired === false ? "allow" : "exclude"}, rev=${
      f?.exclude_revoked === false ? "allow" : "exclude"
    }, untrusted=${f?.exclude_untrusted === true ? "exclude" : "include"}`
  )
  return parts
}

export function KnowledgeRetrievalPanel({
  initialDomain = "",
  initialSourceId = "",
  initialMitreTechnique = "",
  initialMitreTactic = "",
  initialIocRef = "",
  initialExcludeExpired = true,
  initialExcludeRevoked = true,
  initialExcludeUntrusted = false,
  statusEndpointSupported = null,
  currentContextHref = null,
  onInspectDocumentId,
}: KnowledgeRetrievalPanelProps) {
  const [queryInput, setQueryInput] = React.useState("")
  const [topKInput, setTopKInput] = React.useState(String(DEFAULT_RAG_TOP_K))
  const [minScoreInput, setMinScoreInput] = React.useState("")
  const [domainInput, setDomainInput] = React.useState<"" | KnowledgeDomain>(initialDomain)
  const [sourceIdInput, setSourceIdInput] = React.useState(initialSourceId)
  const [mitreTechInput, setMitreTechInput] = React.useState(initialMitreTechnique)
  const [mitreTacticInput, setMitreTacticInput] = React.useState(initialMitreTactic)
  const [iocRefInput, setIocRefInput] = React.useState(initialIocRef)
  const [iocTypeInput, setIocTypeInput] = React.useState("")
  const [verdictInput, setVerdictInput] = React.useState("")
  const [excludeExpired, setExcludeExpired] = React.useState(initialExcludeExpired)
  const [excludeRevoked, setExcludeRevoked] = React.useState(initialExcludeRevoked)
  const [excludeUntrusted, setExcludeUntrusted] = React.useState(initialExcludeUntrusted)

  const [validationError, setValidationError] = React.useState<string | null>(null)
  const [staleNotice, setStaleNotice] = React.useState<string | null>(null)
  const [lastSubmittedPayload, setLastSubmittedPayload] =
    React.useState<RagQueryRequestPayload | null>(null)
  const [response, setResponse] = React.useState<RagRetrievalResponse | null>(null)
  const [apiFailure, setApiFailure] = React.useState<RetrievalApiFailure | null>(null)
  const [isLoading, setIsLoading] = React.useState(false)

  const abortControllerRef = React.useRef<AbortController | null>(null)
  const isMountedRef = React.useRef(true)

  React.useEffect(() => {
    isMountedRef.current = true
    return () => {
      isMountedRef.current = false
      abortControllerRef.current?.abort()
    }
  }, [])

  const invalidateResultsForInputChange = React.useCallback(() => {
    setValidationError(null)
    if (response || apiFailure || lastSubmittedPayload) {
      abortControllerRef.current?.abort()
      setResponse(null)
      setApiFailure(null)
      setLastSubmittedPayload(null)
      setIsLoading(false)
      setStaleNotice(
        "Retrieval filters modified — previous results cleared so stale evidence is not mistaken for the updated query scope. Click Search Evidence to query again."
      )
    }
  }, [response, apiFailure, lastSubmittedPayload])

  const runRetrieval = React.useCallback(async (payload: RagQueryRequestPayload) => {
    abortControllerRef.current?.abort()
    const controller = new AbortController()
    abortControllerRef.current = controller

    setIsLoading(true)
    setResponse(null)
    setApiFailure(null)
    setStaleNotice(null)
    try {
      const res = await queryKnowledgeRetrieveProvisional(payload, { signal: controller.signal })
      if (controller.signal.aborted || !isMountedRef.current) return
      setResponse(res)
    } catch (err) {
      if (controller.signal.aborted || !isMountedRef.current) return
      setResponse(null)
      setApiFailure({
        classified: classifyContextualApiFailure(err, "resource"),
        httpStatus: err instanceof ApiError ? err.status : null,
      })
    } finally {
      if (!controller.signal.aborted && isMountedRef.current) {
        setIsLoading(false)
      }
    }
  }, [])

  const handleSubmit = (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault()

    if (
      hasUnsafeControlChars(queryInput) ||
      hasUnsafeControlChars(sourceIdInput) ||
      hasUnsafeControlChars(mitreTechInput) ||
      hasUnsafeControlChars(mitreTacticInput) ||
      hasUnsafeControlChars(iocRefInput)
    ) {
      setValidationError(
        "Retrieval query and filters must not contain control, bidirectional, or zero-width characters."
      )
      return
    }

    const parsedTopK = topKInput.trim() === "" ? DEFAULT_RAG_TOP_K : Number(topKInput.trim())
    const trimmedMinScore = minScoreInput.trim()
    const parsedMinScore = trimmedMinScore === "" ? undefined : Number(trimmedMinScore)

    const candidate: RagQueryRequestPayload = {
      query: queryInput,
      top_k: parsedTopK,
      ...(parsedMinScore !== undefined ? { min_score: parsedMinScore } : {}),
      filters: {
        ...(domainInput ? { domain: domainInput } : {}),
        ...(sourceIdInput.trim() ? { source_id: sourceIdInput.trim() } : {}),
        ...(mitreTechInput.trim() ? { mitre_technique: mitreTechInput.trim() } : {}),
        ...(mitreTacticInput.trim() ? { mitre_tactic: mitreTacticInput.trim() } : {}),
        ...(iocRefInput.trim() ? { ioc_ref: iocRefInput.trim() } : {}),
        ...(iocTypeInput ? { ioc_type: iocTypeInput } : {}),
        ...(verdictInput ? { verdict: verdictInput } : {}),
        exclude_expired: excludeExpired,
        exclude_revoked: excludeRevoked,
        exclude_untrusted: excludeUntrusted,
      },
    }

    const check = validateRagQueryRequest(candidate)
    if (!check.valid) {
      setValidationError(check.errors[0] ?? "Invalid retrieval parameters.")
      return
    }

    setValidationError(null)
    setLastSubmittedPayload(check.sanitized)
    void runRetrieval(check.sanitized)
  }

  const handleReset = () => {
    abortControllerRef.current?.abort()
    setQueryInput("")
    setTopKInput(String(DEFAULT_RAG_TOP_K))
    setMinScoreInput("")
    setDomainInput("")
    setSourceIdInput("")
    setMitreTechInput("")
    setMitreTacticInput("")
    setIocRefInput("")
    setIocTypeInput("")
    setVerdictInput("")
    setExcludeExpired(true)
    setExcludeRevoked(true)
    setExcludeUntrusted(false)
    setValidationError(null)
    setStaleNotice(null)
    setLastSubmittedPayload(null)
    setResponse(null)
    setApiFailure(null)
    setIsLoading(false)
  }

  const result = response?.result ?? null
  const isRoutePending = Boolean(
    !apiFailure &&
      ((response && response.supported === false) ||
        (!response && statusEndpointSupported === false))
  )
  const suppliedTenants = React.useMemo(
    () =>
      result
        ? Array.from(
            new Set(
              result.results
                .map((c) => c.tenant_id)
                .filter((t): t is string => Boolean(t && t.trim()))
            )
          )
        : [],
    [result]
  )
  const submittedScopeItems = React.useMemo(
    () => (lastSubmittedPayload ? describeSubmittedScope(lastSubmittedPayload) : []),
    [lastSubmittedPayload]
  )

  return (
    <Card aria-label="Read-only semantic knowledge retrieval">
      <CardHeader>
        <CardTitle className="flex flex-wrap items-center gap-2 text-base">
          <Search className="h-4 w-4 text-primary" aria-hidden="true" />
          <span>Semantic Knowledge Retrieval</span>
          <Badge variant="outline" className="font-mono text-[10px]">
            Read-Only · @provisional
          </Badge>
          {isRoutePending && (
            <Badge
              variant="outline"
              className="border-amber-500/40 bg-amber-500/10 text-[11px] text-amber-300"
            >
              Endpoint Pending (HTTP 404)
            </Badge>
          )}
          {result && (
            <Badge
              variant="outline"
              className={`font-mono text-[11px] ${getStatusBadgeClass(result.status)}`}
            >
              status: {result.status}
            </Badge>
          )}
        </CardTitle>
        <CardDescription>
          Bounded evidence lookup against <code>POST /api/v1/knowledge/retrieve</code>. Displays
          only backend-returned chunk excerpts, similarity scores, and provenance badges — never
          LLM-synthesized answers, prompt builders, or vector write actions.
        </CardDescription>
      </CardHeader>

      <CardContent className="space-y-4">
        <p className="text-[11px] text-muted-foreground">
          Metadata filters map strictly to backend <code>RAGMetadataFilter</code> (singular{" "}
          <code>domain</code>, <code>source_id</code>, <code>mitre_technique</code>,{" "}
          <code>mitre_tactic</code> <code>TAxxxx</code>, <code>ioc_ref</code>,{" "}
          <code>ioc_type</code>, <code>verdict</code>, and lifecycle/trust exclusions). Tenant
          isolation and authorization are enforced exclusively server-side; client filters never
          select or switch tenants.
        </p>

        <form
          onSubmit={handleSubmit}
          aria-label="Semantic knowledge retrieval form"
          className="space-y-3 rounded-md border bg-muted/20 p-3"
        >
          <div className="flex flex-wrap items-end gap-3">
            <label className="min-w-[220px] flex-1 space-y-1 text-xs">
              <span className="font-medium text-muted-foreground">Evidence Query</span>
              <input
                type="search"
                value={queryInput}
                onChange={(e) => {
                  invalidateResultsForInputChange()
                  setQueryInput(e.target.value.slice(0, MAX_RAG_QUERY_LENGTH))
                }}
                maxLength={MAX_RAG_QUERY_LENGTH}
                placeholder="e.g. PowerShell encoded command indicators T1059.001"
                aria-label="Semantic knowledge query"
                className="h-9 w-full rounded-md border border-input bg-background px-3 text-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              />
            </label>

            <label className="w-24 space-y-1 text-xs">
              <span className="font-medium text-muted-foreground">Top K</span>
              <input
                type="number"
                min={1}
                max={MAX_RAG_TOP_K_CEILING}
                value={topKInput}
                onChange={(e) => {
                  invalidateResultsForInputChange()
                  setTopKInput(e.target.value)
                }}
                aria-label="Retrieval top_k limit"
                className="h-9 w-full rounded-md border border-input bg-background px-2.5 font-mono text-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              />
            </label>

            <label className="w-28 space-y-1 text-xs">
              <span className="font-medium text-muted-foreground">Min Score</span>
              <input
                type="number"
                min={0}
                max={1}
                step={0.05}
                value={minScoreInput}
                onChange={(e) => {
                  invalidateResultsForInputChange()
                  setMinScoreInput(e.target.value)
                }}
                placeholder="0.0 - 1.0"
                aria-label="Minimum similarity score"
                className="h-9 w-full rounded-md border border-input bg-background px-2.5 font-mono text-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              />
            </label>
          </div>

          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
            <label className="space-y-1 text-xs">
              <span className="font-medium text-muted-foreground">Domain (Singular Filter)</span>
              <select
                aria-label="Retrieval domain filter"
                value={domainInput}
                onChange={(e) => {
                  const val = e.target.value
                  invalidateResultsForInputChange()
                  setDomainInput(
                    VALID_KNOWLEDGE_DOMAINS.has(val as KnowledgeDomain)
                      ? (val as KnowledgeDomain)
                      : ""
                  )
                }}
                className="h-9 w-full rounded-md border border-input bg-background px-2 text-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              >
                <option value="">Any Stored Domain (Unfiltered — Single Request)</option>
                {RETRIEVAL_DOMAIN_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </label>

            <label className="space-y-1 text-xs">
              <span className="font-medium text-muted-foreground">MITRE Technique</span>
              <input
                type="text"
                value={mitreTechInput}
                onChange={(e) => {
                  invalidateResultsForInputChange()
                  setMitreTechInput(e.target.value.slice(0, 16))
                }}
                placeholder="e.g. T1059.001"
                aria-label="Retrieval MITRE technique filter"
                className="h-9 w-full rounded-md border border-input bg-background px-2.5 font-mono text-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              />
            </label>

            <label className="space-y-1 text-xs">
              <span className="font-medium text-muted-foreground">MITRE Tactic</span>
              <input
                type="text"
                value={mitreTacticInput}
                onChange={(e) => {
                  invalidateResultsForInputChange()
                  setMitreTacticInput(e.target.value.slice(0, 32))
                }}
                placeholder="e.g. TA0002 or execution"
                aria-label="Retrieval MITRE tactic filter"
                className="h-9 w-full rounded-md border border-input bg-background px-2.5 font-mono text-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              />
            </label>

            <label className="space-y-1 text-xs">
              <span className="font-medium text-muted-foreground">Source ID</span>
              <input
                type="text"
                value={sourceIdInput}
                onChange={(e) => {
                  invalidateResultsForInputChange()
                  setSourceIdInput(e.target.value.slice(0, 64))
                }}
                placeholder="e.g. cisa-kev"
                aria-label="Retrieval source ID filter"
                className="h-9 w-full rounded-md border border-input bg-background px-2.5 font-mono text-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              />
            </label>

            <label className="space-y-1 text-xs">
              <span className="font-medium text-muted-foreground">IOC Ref</span>
              <input
                type="text"
                value={iocRefInput}
                onChange={(e) => {
                  invalidateResultsForInputChange()
                  setIocRefInput(e.target.value.slice(0, 256))
                }}
                placeholder="e.g. 198.51.100.1 or domain"
                aria-label="Retrieval IOC reference filter"
                className="h-9 w-full rounded-md border border-input bg-background px-2.5 font-mono text-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              />
            </label>

            <label className="space-y-1 text-xs">
              <span className="font-medium text-muted-foreground">IOC Type</span>
              <select
                aria-label="Retrieval IOC type filter"
                value={iocTypeInput}
                onChange={(e) => {
                  invalidateResultsForInputChange()
                  setIocTypeInput(e.target.value)
                }}
                className="h-9 w-full rounded-md border border-input bg-background px-2 text-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              >
                {RETRIEVAL_IOC_TYPE_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </label>

            <label className="space-y-1 text-xs">
              <span className="font-medium text-muted-foreground">Verdict</span>
              <select
                aria-label="Retrieval verdict filter"
                value={verdictInput}
                onChange={(e) => {
                  invalidateResultsForInputChange()
                  setVerdictInput(e.target.value)
                }}
                className="h-9 w-full rounded-md border border-input bg-background px-2 text-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              >
                {RETRIEVAL_VERDICT_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </label>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
            <div className="flex flex-wrap items-center gap-2">
              <label className="flex h-8 cursor-pointer items-center gap-2 rounded-md border border-input bg-background px-2.5 text-xs">
                <input
                  type="checkbox"
                  checked={excludeExpired}
                  onChange={(e) => {
                    invalidateResultsForInputChange()
                    setExcludeExpired(e.target.checked)
                  }}
                  aria-label="Retrieval exclude expired"
                  className="h-3.5 w-3.5"
                />
                <span>Exclude Expired</span>
              </label>
              <label className="flex h-8 cursor-pointer items-center gap-2 rounded-md border border-input bg-background px-2.5 text-xs">
                <input
                  type="checkbox"
                  checked={excludeRevoked}
                  onChange={(e) => {
                    invalidateResultsForInputChange()
                    setExcludeRevoked(e.target.checked)
                  }}
                  aria-label="Retrieval exclude revoked"
                  className="h-3.5 w-3.5"
                />
                <span>Exclude Revoked</span>
              </label>
              <label className="flex h-8 cursor-pointer items-center gap-2 rounded-md border border-input bg-background px-2.5 text-xs">
                <input
                  type="checkbox"
                  checked={excludeUntrusted}
                  onChange={(e) => {
                    invalidateResultsForInputChange()
                    setExcludeUntrusted(e.target.checked)
                  }}
                  aria-label="Retrieval exclude untrusted"
                  className="h-3.5 w-3.5"
                />
                <span>Exclude Untrusted</span>
              </label>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <Button type="submit" size="sm" className="h-9" disabled={isLoading}>
                <Search className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
                Search Evidence
              </Button>
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="h-9"
                onClick={handleReset}
              >
                <FilterX className="mr-1 h-3.5 w-3.5" aria-hidden="true" />
                Clear Retrieval
              </Button>
            </div>
          </div>

          {validationError && (
            <p role="alert" className="text-xs text-red-400">
              {validationError}
            </p>
          )}
        </form>

        {isLoading && (
          <LoadingState
            text="Querying /api/v1/knowledge/retrieve for evidence chunks..."
            className="h-[140px]"
          />
        )}

        {!isLoading && staleNotice && !response && !apiFailure && (
          <div
            role="status"
            aria-live="polite"
            className="flex items-start gap-2 rounded-md border border-sky-500/30 bg-sky-500/10 px-3 py-2 text-xs text-sky-200"
          >
            <Info className="mt-0.5 h-4 w-4 shrink-0 text-sky-300" aria-hidden="true" />
            <span>{staleNotice}</span>
          </div>
        )}

        {!isLoading && lastSubmittedPayload && (response || apiFailure) && (
          <div
            aria-label="Submitted retrieval query scope"
            className="flex flex-wrap items-center gap-1.5 rounded-md border bg-muted/15 px-3 py-2 text-[11px] text-muted-foreground"
          >
            <span className="font-medium text-foreground">Submitted Query Context:</span>
            <Badge variant="outline" className="max-w-full whitespace-normal break-all font-mono text-[10px]">
              query: &quot;{lastSubmittedPayload.query}&quot;
            </Badge>
            {submittedScopeItems.map((item) => (
              <Badge
                key={item}
                variant="outline"
                className="max-w-full whitespace-normal break-all font-mono text-[10px]"
              >
                {item}
              </Badge>
            ))}
          </div>
        )}

        {!isLoading && apiFailure && (
          <ErrorState
            title={
              apiFailure.httpStatus === 401
                ? "Authentication required for knowledge retrieval"
                : apiFailure.httpStatus === 403
                  ? "Access denied running knowledge retrieval"
                  : "Unable to query semantic knowledge retrieval"
            }
            description={apiFailure.classified.userMessage}
            correlationId={apiFailure.classified.correlationId}
            onRetry={
              lastSubmittedPayload ? () => void runRetrieval(lastSubmittedPayload) : undefined
            }
          />
        )}

        {!isLoading && !apiFailure && response && response.supported === false && (
          <div
            role="status"
            aria-live="polite"
            className="flex items-start gap-2.5 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2.5 text-xs text-amber-200"
          >
            <Clock className="mt-0.5 h-4 w-4 shrink-0 text-amber-300" aria-hidden="true" />
            <div className="space-y-1">
              <p className="font-medium text-foreground">
                Semantic Retrieval Endpoint Not Mounted Yet (HTTP {response.httpStatus ?? 404})
              </p>
              <p className="text-muted-foreground">
                <code>POST /api/v1/knowledge/retrieve</code> awaits DJ &amp; Project Owner backend
                router mounting. No synthetic chunks or similarity scores are generated.
              </p>
            </div>
          </div>
        )}

        {!isLoading && !apiFailure && result && (
          <>
            {(result.status === "disabled" || result.status === "unconfigured") && (
              <div
                role="status"
                aria-live="polite"
                className="flex items-start gap-2.5 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2.5 text-xs text-amber-200"
              >
                <AlertTriangle
                  className="mt-0.5 h-4 w-4 shrink-0 text-amber-300"
                  aria-hidden="true"
                />
                <div className="space-y-1">
                  <p className="font-medium text-foreground">
                    {result.status === "disabled"
                      ? "Semantic Knowledge Retrieval Disabled (status: disabled)"
                      : "Embedding / Vector Store Unconfigured (status: unconfigured)"}
                  </p>
                  <p className="text-muted-foreground">
                    {result.error_message ??
                      "Retrieval is currently inactive on the backend without fabricated fallback matches."}
                  </p>
                </div>
              </div>
            )}

            {result.status === "invalid_query" && (
              <div
                role="alert"
                className="rounded-md border border-red-500/40 bg-red-500/10 px-3 py-2.5 text-xs text-red-200"
              >
                <p className="font-medium text-foreground">
                  Invalid Retrieval Query (status: invalid_query)
                </p>
                <p className="mt-0.5 text-muted-foreground">
                  {result.error_message ?? "The backend rejected the retrieval query parameters."}
                </p>
                {response?.correlationId && (
                  <p className="mt-1 font-mono text-[11px] text-muted-foreground">
                    Correlation ID: {response.correlationId}
                  </p>
                )}
              </div>
            )}

            {(result.status === "timeout" ||
              result.status === "unavailable" ||
              result.status === "error") && (
              <ErrorState
                title={
                  result.status === "timeout"
                    ? "Knowledge retrieval timed out (status: timeout)"
                    : result.status === "unavailable"
                      ? "Knowledge retrieval service unavailable (status: unavailable)"
                      : "Knowledge retrieval failed (status: error)"
                }
                description={
                  result.error_message ??
                  "The backend could not complete semantic retrieval at this time."
                }
                correlationId={response?.correlationId ?? undefined}
                onRetry={
                  lastSubmittedPayload ? () => void runRetrieval(lastSubmittedPayload) : undefined
                }
              />
            )}

            {(result.status === "empty" ||
              (result.status === "success" && result.results.length === 0)) && (
              <EmptyState
                title="No matching knowledge chunks returned"
                description={
                  lastSubmittedPayload?.filters?.domain
                    ? `Valid query completed with 0 matching chunks inside domain '${lastSubmittedPayload.filters.domain}'. Other domains were not searched; service is active (not disabled or unavailable).`
                    : "Valid query completed with 0 matching evidence chunks for the submitted filters. This reflects an empty match, not a disabled or unavailable retrieval service."
                }
                actionLabel="Clear Retrieval"
                onAction={handleReset}
                className="min-h-[140px]"
              />
            )}

            {result.status === "success" && result.results.length > 0 && (
              <div className="space-y-3">
                <div
                  role="status"
                  aria-live="polite"
                  className="flex flex-wrap items-center gap-x-4 gap-y-1 rounded-md border bg-muted/20 px-3 py-2 text-xs text-muted-foreground"
                >
                  <span>
                    Returned{" "}
                    <strong className="font-mono text-foreground">{result.results.length}</strong>{" "}
                    of reported <strong className="font-mono text-foreground">{result.result_count}</strong>{" "}
                    evidence chunk{result.result_count === 1 ? "" : "s"}
                  </span>
                  {result.collection_name && (
                    <span className="break-all font-mono">collection: {result.collection_name}</span>
                  )}
                  {result.embedding_provider && (
                    <span className="break-all font-mono">
                      embedder: {result.embedding_provider}
                      {result.embedding_model ? `/${result.embedding_model}` : ""}
                    </span>
                  )}
                  {typeof result.duration_ms === "number" && (
                    <span className="font-mono">{result.duration_ms.toFixed(1)} ms</span>
                  )}
                </div>

                {suppliedTenants.length > 1 && (
                  <div
                    role="status"
                    aria-live="polite"
                    className="flex items-start gap-2 rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-200"
                  >
                    <AlertTriangle
                      className="mt-0.5 h-4 w-4 shrink-0 text-amber-300"
                      aria-hidden="true"
                    />
                    <span>
                      Multiple backend tenant labels returned ({suppliedTenants.join(", ")}). Results
                      keep separate per-chunk Tenant badges; client presentation does not merge or
                      override server-side tenant authorization boundaries.
                    </span>
                  </div>
                )}

                <ul aria-label="Retrieved knowledge evidence chunks" className="space-y-3">
                  {result.results.map((chunk) => {
                    const validDocId = validateSafeRouteResourceId(chunk.document_id)
                    const safeHttpUrl = validateSafeExternalHttpUrl(chunk.source_uri)
                    const requestedDomain = lastSubmittedPayload?.filters?.domain ?? null
                    const domainDiffersFromFilter = Boolean(
                      requestedDomain && chunk.domain !== requestedDomain
                    )
                    const eligibilityPresentation = resolveOperationalEligibilityPresentation({
                      isOperationalEligible: chunk.is_operational_eligible,
                      operationalStatusReason: chunk.operational_status_reason,
                      isExpired: chunk.is_expired,
                      revoked: chunk.revoked,
                      isUntrustedData: chunk.is_untrusted_data,
                    })
                    const correlationState = classifyChunkCorrelationStatus(
                      chunk,
                      eligibilityPresentation.status
                    )
                    const hasValidChunkPos =
                      chunk.total_chunks > 0 && chunk.chunk_index < chunk.total_chunks

                    return (
                      <li
                        key={chunk.chunk_id}
                        className="max-w-full space-y-2.5 overflow-hidden rounded-md border bg-background p-3.5 text-xs"
                      >
                        <div className="flex flex-wrap items-start justify-between gap-2">
                          <div className="min-w-0 flex-1 space-y-1.5">
                            <div className="flex flex-wrap items-center gap-2">
                              <h3 className="break-words text-sm font-semibold text-foreground">
                                {chunk.title}
                              </h3>
                              <Badge
                                variant="outline"
                                className="max-w-full whitespace-normal break-all font-mono text-[10px]"
                              >
                                {chunk.domain}
                              </Badge>
                              {domainDiffersFromFilter && (
                                <Badge
                                  variant="outline"
                                  className="max-w-full whitespace-normal break-words border-amber-500/40 bg-amber-500/10 font-mono text-[10px] text-amber-300"
                                >
                                  Stored domain differs from requested filter ({requestedDomain})
                                </Badge>
                              )}
                              <Badge variant="outline" className="font-mono text-[10px]">
                                Similarity {chunk.score.toFixed(3)}
                              </Badge>
                              <Badge variant="outline" className="font-mono text-[10px]">
                                {hasValidChunkPos
                                  ? `Chunk ${chunk.chunk_index + 1} / ${chunk.total_chunks}`
                                  : "Chunk position unavailable"}
                              </Badge>
                              {chunk.tenant_id && (
                                <Badge
                                  variant="outline"
                                  className="max-w-full whitespace-normal break-all border-sky-500/40 bg-sky-500/10 font-mono text-[10px] text-sky-300"
                                >
                                  Tenant: {chunk.tenant_id}
                                </Badge>
                              )}
                            </div>

                            <div className="flex flex-wrap items-center gap-1.5">
                              <Badge
                                variant="outline"
                                className={`max-w-full whitespace-normal break-words font-mono text-[10px] ${correlationState.className}`}
                              >
                                {correlationState.kind === "grounded_evidence" ? (
                                  <CheckCircle2 className="mr-1 h-3 w-3 shrink-0" aria-hidden="true" />
                                ) : (
                                  <AlertTriangle className="mr-1 h-3 w-3 shrink-0" aria-hidden="true" />
                                )}
                                {correlationState.label}
                              </Badge>
                              {chunk.ioc_type && (
                                <Badge variant="outline" className="font-mono text-[10px] uppercase">
                                  ioc_type: {chunk.ioc_type}
                                </Badge>
                              )}
                              {chunk.verdict && (
                                <Badge variant="outline" className="font-mono text-[10px]">
                                  verdict: {chunk.verdict}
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

                            {(eligibilityPresentation.reason ||
                              eligibilityPresentation.status !== "eligible") && (
                              <p className="break-words text-[11px] text-muted-foreground">
                                <span className="font-medium text-foreground">
                                  Eligibility Reason:
                                </span>{" "}
                                {eligibilityPresentation.reason ??
                                  "Incomplete trust or lifecycle metadata excludes record from operational approval."}
                                {eligibilityPresentation.status !== "eligible" &&
                                  ` Similarity score (${chunk.score.toFixed(3)}) does not grant operational approval.`}
                              </p>
                            )}
                          </div>

                          {validDocId && onInspectDocumentId && (
                            <Button
                              type="button"
                              variant="outline"
                              size="sm"
                              data-focus-restore-key={`doc-chunk:${chunk.chunk_id}`}
                              onClick={() =>
                                onInspectDocumentId(validDocId, `doc-chunk:${chunk.chunk_id}`)
                              }
                            >
                              <BookOpen className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
                              Inspect Document
                            </Button>
                          )}
                        </div>

                        <div className="space-y-1">
                          <div className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                            Retrieved Evidence Excerpt (Untrusted Verbatim Text)
                          </div>
                          <pre className="max-h-56 overflow-y-auto whitespace-pre-wrap break-words rounded border bg-muted/20 p-3 font-sans text-xs text-foreground">
                            {chunk.text}
                          </pre>
                        </div>

                        <dl className="grid gap-2 rounded border bg-muted/10 px-2.5 py-2 text-[11px] sm:grid-cols-2 lg:grid-cols-4">
                          <div>
                            <dt className="text-muted-foreground">Source &amp; Version</dt>
                            <dd className="break-all font-mono text-foreground">
                              {chunk.source_id ?? "Missing (source_id absent)"}
                              {chunk.source_version
                                ? ` (v${chunk.source_version})`
                                : " (version not supplied)"}
                            </dd>
                          </div>
                          <div>
                            <dt className="text-muted-foreground">Document ID</dt>
                            <dd className="break-all font-mono text-foreground">
                              {chunk.document_id}
                              {chunk.external_id ? ` · ext: ${chunk.external_id}` : ""}
                            </dd>
                          </div>
                          <div>
                            <dt className="text-muted-foreground">Chunk ID</dt>
                            <dd className="break-all font-mono text-foreground">{chunk.chunk_id}</dd>
                          </div>
                          <div>
                            <dt className="text-muted-foreground">Stored Domain &amp; Collection</dt>
                            <dd className="break-all font-mono text-foreground">
                              {chunk.domain}
                              {chunk.collection_version ? ` · v${chunk.collection_version}` : ""}
                            </dd>
                          </div>
                          <div>
                            <dt className="text-muted-foreground">Tenant Metadata</dt>
                            <dd className="break-all font-mono text-foreground">
                              {chunk.tenant_id ?? "Not supplied by backend"}
                            </dd>
                          </div>
                          <div>
                            <dt className="text-muted-foreground">Collected At</dt>
                            <dd className="break-all font-mono text-foreground">
                              {chunk.collected_at ?? "Not supplied (provenance incomplete)"}
                            </dd>
                          </div>
                          <div className="sm:col-span-2">
                            <dt className="text-muted-foreground">Source Reference URI</dt>
                            <dd className="break-all font-mono text-foreground">
                              {safeHttpUrl ? (
                                <a
                                  href={safeHttpUrl}
                                  target="_blank"
                                  rel="noopener noreferrer"
                                  className="inline-flex items-center gap-1 text-primary underline-offset-2 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                                >
                                  <span>{safeHttpUrl}</span>
                                  <ExternalLink className="h-3 w-3 shrink-0" aria-hidden="true" />
                                </a>
                              ) : chunk.curated_source_uri ? (
                                <code>{chunk.curated_source_uri}</code>
                              ) : chunk.unsafe_url_blocked ? (
                                <span className="text-amber-300">[Blocked Unsafe URL]</span>
                              ) : (
                                <span className="text-muted-foreground">Not supplied</span>
                              )}
                            </dd>
                          </div>
                        </dl>

                        <div className="flex flex-wrap items-center gap-1.5 rounded border border-dashed px-2.5 py-1.5 text-[11px] text-muted-foreground">
                          <span className="font-medium text-foreground">Provenance Chain:</span>
                          <span className="break-all font-mono">Chunk {chunk.chunk_id}</span>
                          <span aria-hidden="true">-&gt;</span>
                          <span className="break-all font-mono">Doc {chunk.document_id}</span>
                          <span aria-hidden="true">-&gt;</span>
                          <span className="break-all font-mono">
                            Source {chunk.source_id ?? "absent"}
                          </span>
                        </div>

                        {(chunk.mitre_techniques.length > 0 ||
                          chunk.mitre_tactics.length > 0 ||
                          chunk.ioc_refs.length > 0) && (
                          <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                            {chunk.mitre_tactics.map((tactic) => {
                              const safeTac = normalizeMitreTacticQueryParam(tactic)
                              return safeTac ? (
                                <Link
                                  key={`${chunk.chunk_id}-tac-${tactic}`}
                                  href={buildMitreHref({
                                    tactic: safeTac,
                                    returnTo: currentContextHref,
                                  })}
                                  className="inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[10px] text-primary hover:bg-accent focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                                >
                                  {safeTac}
                                </Link>
                              ) : (
                                <Badge
                                  key={`${chunk.chunk_id}-tac-${tactic}`}
                                  variant="outline"
                                  className="font-mono text-[10px]"
                                >
                                  {tactic}
                                </Badge>
                              )
                            })}

                            {chunk.mitre_techniques.map((tech) => {
                              const safeTech = normalizeMitreTechniqueIdParam(tech)
                              return safeTech ? (
                                <Link
                                  key={`${chunk.chunk_id}-tech-${tech}`}
                                  href={buildMitreHref({
                                    techniqueId: safeTech,
                                    returnTo: currentContextHref,
                                  })}
                                  className="inline-flex items-center gap-1 rounded border border-primary/40 bg-primary/10 px-1.5 py-0.5 font-mono text-[10px] text-primary hover:bg-primary/20 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                                >
                                  <Shield className="h-2.5 w-2.5" aria-hidden="true" />
                                  <span>{safeTech}</span>
                                </Link>
                              ) : (
                                <Badge
                                  key={`${chunk.chunk_id}-tech-${tech}`}
                                  variant="outline"
                                  className="font-mono text-[10px]"
                                >
                                  {tech}
                                </Badge>
                              )
                            })}

                            {chunk.ioc_refs.slice(0, 8).map((iocRef) => {
                              const target = extractSafeIocDeepLinkTarget(iocRef)
                              return target ? (
                                <Link
                                  key={`${chunk.chunk_id}-ioc-${iocRef}`}
                                  href={buildThreatIntelHref({
                                    search: target.search,
                                    iocType: target.iocType ?? null,
                                    returnTo: currentContextHref,
                                  })}
                                  className="inline-flex max-w-full items-center break-all rounded border px-1.5 py-0.5 font-mono text-[10px] text-primary hover:bg-accent focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                                >
                                  TI: {target.search}
                                </Link>
                              ) : (
                                <Badge
                                  key={`${chunk.chunk_id}-ioc-${iocRef}`}
                                  variant="outline"
                                  className="max-w-full whitespace-normal break-all font-mono text-[10px]"
                                >
                                  {iocRef}
                                </Badge>
                              )
                            })}
                          </div>
                        )}
                      </li>
                    )
                  })}
                </ul>
              </div>
            )}
          </>
        )}
      </CardContent>
    </Card>
  )
}
