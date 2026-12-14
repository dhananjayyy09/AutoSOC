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
  ShieldAlert,
} from "lucide-react"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { useAuth } from "@/features/auth"
import { EmptyState } from "@/components/ui/empty-state"
import { ErrorState } from "@/components/ui/error-state"
import { LoadingState } from "@/components/ui/loading-state"
import {
  CrossEntityProvenanceChain,
  ProvenanceLifecycleBadges,
  type ProvenanceChainStep,
  resolveOperationalEligibilityPresentation,
} from "@/features/threat-intelligence"
import {
  classifyContextualApiFailure,
  type ClassifiedApiError,
} from "@/hooks/error-classification"
import {
  ApiError,
  DEFAULT_RAG_TOP_K,
  MAX_RAG_DOMAINS,
  MAX_RAG_QUERY_LENGTH,
  MAX_RAG_TOP_K_CEILING,
  VALID_KNOWLEDGE_DOMAINS,
  hasUnsafeControlChars,
  normalizeMitreTacticQueryParam,
  normalizeMitreTechniqueIdParam,
  queryKnowledgeRetrieveProvisional,
  redactSensitiveText,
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
  AuthSessionStatus,
  KnowledgeDomain,
  RagQueryRequestPayload,
  RagRetrievalResponse,
  RagRetrievalResultRecord,
  RagRetrievalStatus,
  RagRetrievedChunkRecord,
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
  initialDomains?: KnowledgeDomain[]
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

function normalizeInitialDomainList(
  initialDomain?: "" | KnowledgeDomain,
  initialDomains?: KnowledgeDomain[]
): KnowledgeDomain[] {
  const out: KnowledgeDomain[] = []
  const seen = new Set<KnowledgeDomain>()
  const pushValid = (candidate: unknown) => {
    if (typeof candidate !== "string") return
    const norm = candidate.trim().toLowerCase()
    if (!VALID_KNOWLEDGE_DOMAINS.has(norm as KnowledgeDomain)) return
    const typed = norm as KnowledgeDomain
    if (!seen.has(typed) && out.length < MAX_RAG_DOMAINS) {
      seen.add(typed)
      out.push(typed)
    }
  }
  if (Array.isArray(initialDomains)) {
    for (const d of initialDomains) pushValid(d)
  }
  if (out.length === 0 && initialDomain) {
    pushValid(initialDomain)
  }
  return out
}

function getStatusBadgeClass(status: RagRetrievalStatus): string {
  switch (status) {
    case "success":
      return "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
    case "partial":
      return "border-amber-500/40 bg-amber-500/10 text-amber-300"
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

function describeRetrievalDiagnosticCode(code: string | null | undefined): string | null {
  if (!code) return null
  const upper = code.trim().toUpperCase()
  switch (upper) {
    case "DIMENSION_MISMATCH":
    case "EMBEDDING_DIMENSION_MISMATCH":
      return "Vector dimension mismatch: query embedding dimensions do not match the configured Qdrant collection index."
    case "MODEL_NOT_FOUND":
    case "EMBEDDING_MODEL_UNAVAILABLE":
      return "Embedding model not found: the configured Ollama model is missing on the backend runtime."
    case "OLLAMA_UNAVAILABLE":
    case "EMBEDDING_UNAVAILABLE":
      return "Ollama / embedding runtime unreachable on the backend."
    case "OLLAMA_TIMEOUT":
    case "EMBEDDING_TIMEOUT":
      return "Ollama / embedding generation timed out on the backend."
    case "QDRANT_UNAVAILABLE":
      return "Qdrant vector store unreachable on the backend."
    case "QDRANT_TIMEOUT":
      return "Qdrant vector store query timed out on the backend."
    case "POSTGRES_UNAVAILABLE":
      return "PostgreSQL curated knowledge database unavailable on the backend."
    case "QDRANT_SCROLL_CAP_REACHED":
      return "Backend bounded window cap reached; results are truncated cleanly."
    case "RAG_DISABLED":
    case "EMBEDDING_DISABLED":
      return "Knowledge RAG retrieval is disabled by backend configuration."
    case "OK":
    case "EMPTY_RETRIEVAL":
      return null
    default:
      return `Backend diagnostic code reported: ${code}`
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

export interface ChunkContextBoundaryClassification {
  documentChunking: {
    state: "multi_chunk" | "single_chunk" | "unavailable"
    label: string
    detail: string
  }
  contextWindow: {
    state: "not_measured" | "within_declared_limit" | "truncated" | "partial" | "invalid"
    label: string
    detail: string
  }
  retrievalWindow: {
    state: "truncated" | "within_limit"
    label: string
    detail: string
  }
  displayConstraint: {
    state: "scrollable_verbatim"
    label: string
    detail: string
  }
}

/**
 * Classifies the four strictly distinct boundary conditions for a retrieved chunk without
 * estimating tokens from character counts or fabricating absent backend context metadata.
 */
export function classifyChunkContextAndBoundaryDiagnostics(
  chunk: RagRetrievedChunkRecord,
  result: Pick<
    RagRetrievalResultRecord,
    | "top_k_requested"
    | "result_count"
    | "results"
    | "truncated"
    | "embedding_provider"
    | "embedding_model"
    | "per_domain_diagnostics"
  >
): ChunkContextBoundaryClassification {
  const hasValidChunkPos =
    !chunk.provenance_gaps?.includes("chunk_position") &&
    Number.isInteger(chunk.total_chunks) &&
    Number.isInteger(chunk.chunk_index) &&
    chunk.total_chunks > 0 &&
    chunk.chunk_index >= 0 &&
    chunk.chunk_index < chunk.total_chunks

  const cm = chunk.context_metadata ?? null
  const chunkConfigSuffix =
    cm?.configured_chunk_size_chars != null
      ? ` Configured chunk_size=${cm.configured_chunk_size_chars} chars${
          cm.configured_chunk_overlap_chars != null
            ? `, overlap=${cm.configured_chunk_overlap_chars} chars`
            : ""
        }.`
      : ""

  const documentChunking: ChunkContextBoundaryClassification["documentChunking"] = !hasValidChunkPos
    ? {
        state: "unavailable",
        label: "Unavailable (split metadata absent or invalid)",
        detail: "Backend chunk split metadata is absent or invalid; document chunk boundaries are not inferred.",
      }
    : chunk.total_chunks > 1
      ? {
          state: "multi_chunk",
          label: `Multi-chunk (${chunk.chunk_index + 1} of ${chunk.total_chunks})`,
          detail: `Document split by backend chunker into ${chunk.total_chunks} indexed chunks; unreturned neighbor chunks are omitted.${chunkConfigSuffix}`,
        }
      : {
          state: "single_chunk",
          label: "Single chunk (1 of 1)",
          detail: `Document contains 1 reported chunk from backend indexing.${chunkConfigSuffix}`,
        }

  const embedderParts = [result.embedding_provider, result.embedding_model].filter(
    (part): part is string => typeof part === "string" && part.trim().length > 0
  )
  const embedderSuffix = embedderParts.length > 0 ? ` (${embedderParts.join("/")})` : ""
  const embedderName = embedderParts.length > 0 ? embedderParts.join("/") : "embedding runtime"

  let contextWindow: ChunkContextBoundaryClassification["contextWindow"]
  if (chunk.provenance_gaps?.includes("context_metadata")) {
    contextWindow = {
      state: "invalid",
      label: "Unavailable (invalid backend context metadata)",
      detail: `Backend chunk context metadata${embedderSuffix} failed strict provenance or bounds validation (fail-closed; character length is never estimated as tokens).`,
    }
  } else if (cm && (cm.model_context_truncated === true || cm.tail_outside_embedding_context === true)) {
    const capDesc =
      cm.runtime_num_ctx_tokens != null &&
      cm.model_context_window_tokens != null &&
      cm.runtime_num_ctx_tokens < cm.model_context_window_tokens
        ? `${cm.runtime_num_ctx_tokens} runtime num_ctx / ${cm.model_context_window_tokens} declared`
        : `${cm.model_context_window_tokens ?? cm.runtime_num_ctx_tokens ?? "?"} tokens`
    contextWindow = {
      state: "truncated",
      label: `Context truncated (${cm.measured_token_count ?? "?"} > ${capDesc})`,
      detail: `Backend verified ${cm.measured_token_count ?? "overflow"} tokens exceeded ${embedderName} context capacity (${capDesc}); tail text fell outside the embedded vector (character length is never estimated as tokens).`,
    }
  } else if (
    cm &&
    cm.token_count_status === "verified" &&
    cm.context_window_status === "verified" &&
    cm.measured_token_count != null &&
    cm.model_context_window_tokens != null &&
    cm.model_context_truncated === false
  ) {
    if (cm.runtime_num_ctx_tokens != null) {
      const effectiveCap = Math.min(cm.model_context_window_tokens, cm.runtime_num_ctx_tokens)
      contextWindow = {
        state: "within_declared_limit",
        label: `Within effective cap (${cm.measured_token_count} / ${effectiveCap} tokens)`,
        detail: `Backend verified ${cm.measured_token_count} tokens within runtime num_ctx=${cm.runtime_num_ctx_tokens} and declared window=${cm.model_context_window_tokens} (${cm.actual_chunk_chars} chars); character length is never estimated as tokens.`,
      }
    } else {
      contextWindow = {
        state: "within_declared_limit",
        label: `Within declared window (${cm.measured_token_count} / ${cm.model_context_window_tokens} tokens; runtime num_ctx unverified)`,
        detail: `Backend verified ${cm.measured_token_count} tokens against declared ${cm.model_context_window_tokens}-token window for ${embedderName}; runtime num_ctx cap was not separately attested (character length is never estimated as tokens).`,
      }
    }
  } else if (
    cm &&
    cm.measured_token_count != null &&
    (cm.model_context_window_tokens != null || cm.runtime_num_ctx_tokens != null)
  ) {
    const capVal =
      cm.runtime_num_ctx_tokens != null && cm.model_context_window_tokens != null
        ? Math.min(cm.model_context_window_tokens, cm.runtime_num_ctx_tokens)
        : (cm.runtime_num_ctx_tokens ?? cm.model_context_window_tokens)
    contextWindow = {
      state: "partial",
      label: `Truncation unknown (cap saturated at ${cm.measured_token_count} tokens)`,
      detail: `Backend reported ${cm.measured_token_count} evaluated tokens reaching the ${capVal}-token cap${cm.model_context_window_tokens && cm.runtime_num_ctx_tokens && cm.runtime_num_ctx_tokens < cm.model_context_window_tokens ? ` (runtime num_ctx=${cm.runtime_num_ctx_tokens} vs declared ${cm.model_context_window_tokens})` : ""}; silent tail truncation cannot be disproven (never estimated from character length).`,
    }
  } else if (
    cm &&
    (cm.measured_token_count != null ||
      cm.model_context_window_tokens != null ||
      cm.runtime_num_ctx_tokens != null ||
      cm.configured_chunk_size_chars != null)
  ) {
    contextWindow = {
      state: "partial",
      label:
        cm.measured_token_count != null
          ? `Token count ${cm.measured_token_count} (window unverified)`
          : cm.model_context_window_tokens != null
            ? `Token count not measured (declared window ${cm.model_context_window_tokens})`
            : "Partial context telemetry (tokens not measured)",
      detail: `Backend supplied partial chunk context geometry${embedderSuffix} without complete token-vs-window proof; character length is never estimated as tokens.`,
    }
  } else {
    contextWindow = {
      state: "not_measured",
      label: "Not measured by backend",
      detail: `Backend retrieval contract${embedderSuffix} does not expose chunk token counts or embedding context-window truncation; character length is never estimated as tokens.`,
    }
  }

  const matchingDomainDiag = result.per_domain_diagnostics?.find(
    (d) => d.domain.toLowerCase() === chunk.domain.toLowerCase()
  )
  const domainTruncated = matchingDomainDiag?.truncated === true
  const resultTruncated = result.truncated === true || cm?.retrieval_result_truncated === true
  const isTruncated = resultTruncated || domainTruncated
  const topKValue = Number.isFinite(result.top_k_requested) ? result.top_k_requested : 0
  const returnedCount = result.results.length
  const reportedCount = Number.isFinite(result.result_count) ? result.result_count : returnedCount

  const retrievalWindow: ChunkContextBoundaryClassification["retrievalWindow"] = isTruncated
    ? {
        state: "truncated",
        label: `Backend result window truncated (top_k=${topKValue})`,
        detail: domainTruncated
          ? `Returned ${returnedCount} chunk(s) (reported ${reportedCount}); backend flagged ${chunk.domain} results truncated.`
          : `Returned ${returnedCount} chunk(s) (reported ${reportedCount}); backend capped results cleanly at top_k/diagnostic bound.`,
      }
    : {
        state: "within_limit",
        label: `Within top_k=${topKValue} cap`,
        detail: `Returned ${returnedCount} of reported ${reportedCount} chunk(s); not flagged as result-truncated by backend.`,
      }

  const displayConstraint: ChunkContextBoundaryClassification["displayConstraint"] = {
    state: "scrollable_verbatim",
    label: "Scrollable viewport (verbatim)",
    detail: "Rendered inside a scrollable max-height box; UI does not drop or slice returned chunk text.",
  }

  return {
    documentChunking,
    contextWindow,
    retrievalWindow,
    displayConstraint,
  }
}

function describeSubmittedScope(payload: RagQueryRequestPayload): string[] {
  const parts: string[] = []
  const f = payload.filters
  if (f?.domains && f.domains.length >= 2) {
    parts.push(`Scope: Multi-domain (${f.domains.join(", ")})`)
  } else if (f?.domains && f.domains.length === 1) {
    parts.push(`Scope: Single domain (${f.domains[0]}) — filtered solely to this domain`)
  } else if (f?.domain) {
    parts.push(`Scope: Single domain (${f.domain}) — filtered solely to this domain`)
  } else {
    parts.push("Scope: All permitted stored domains (unfiltered)")
  }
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

function buildCrossDomainProvenanceChainData(
  chunks: RagRetrievedChunkRecord[],
  currentContextHref: string | null
): {
  shouldRender: boolean
  steps: ProvenanceChainStep[]
  conflictSummary: string | null
  provenanceGaps: string[]
} {
  const distinctDomains = Array.from(new Set(chunks.map((c) => c.domain).filter(Boolean)))
  const distinctSources = Array.from(
    new Set(chunks.map((c) => c.source_id).filter((s): s is string => Boolean(s)))
  )

  const verdictsByIoc = new Map<string, Set<string>>()
  let eligibleCount = 0
  let untrustedOrHistoricalCount = 0
  const gapsSet = new Set<string>()

  for (const c of chunks) {
    if (c.is_operational_eligible === true && c.is_untrusted_data !== true && c.revoked !== true && c.is_expired !== true) {
      eligibleCount += 1
    } else {
      untrustedOrHistoricalCount += 1
    }
    if (c.provenance_gaps) {
      for (const gap of c.provenance_gaps) {
        gapsSet.add(`${c.chunk_id}: ${gap}`)
      }
    }
    if (c.verdict) {
      for (const ioc of c.ioc_refs) {
        const key = ioc.trim().toLowerCase()
        if (!key) continue
        const set = verdictsByIoc.get(key) ?? new Set<string>()
        set.add(c.verdict.toLowerCase())
        verdictsByIoc.set(key, set)
      }
    }
  }

  const conflictingIocs: string[] = []
  for (const [ioc, vSet] of verdictsByIoc.entries()) {
    if (vSet.size > 1) conflictingIocs.push(`${ioc} (${Array.from(vSet).join(" vs ")})`)
  }
  const hasMixedTrust = eligibleCount > 0 && untrustedOrHistoricalCount > 0
  const hasDisagreement = conflictingIocs.length > 0 || hasMixedTrust

  const shouldRender =
    chunks.length > 1 && (distinctDomains.length > 1 || distinctSources.length > 1 || hasDisagreement || untrustedOrHistoricalCount > 0)

  if (!shouldRender) {
    return { shouldRender: false, steps: [], conflictSummary: null, provenanceGaps: [] }
  }

  const steps: ProvenanceChainStep[] = chunks.slice(0, 8).map((chunk) => {
    const firstTech = chunk.mitre_techniques.map((t) => normalizeMitreTechniqueIdParam(t)).find(Boolean) ?? null
    const firstIoc = chunk.ioc_refs.map((i) => extractSafeIocDeepLinkTarget(i)).find(Boolean) ?? null
    const touchesConflictingIoc = Boolean(
      chunk.verdict &&
        chunk.ioc_refs.some((i) => (verdictsByIoc.get(i.trim().toLowerCase())?.size ?? 0) > 1)
    )
    const conflictingIocLabels = chunk.ioc_refs
      .filter((i) => (verdictsByIoc.get(i.trim().toLowerCase())?.size ?? 0) > 1)
      .slice(0, 2)

    let state: ProvenanceChainStep["state"] = "incomplete_provenance"
    let statusLabel = "Unapproved / Incomplete Provenance"
    let trustLabel = "Unapproved Provenance"

    if (chunk.is_untrusted_data === true) {
      state = "untrusted"
      statusLabel = "Untrusted External Source"
      trustLabel = "Untrusted (Informational Only)"
    } else if (touchesConflictingIoc) {
      state = "conflicting"
      statusLabel = `Source Disagreement (${chunk.verdict})`
      trustLabel =
        chunk.is_operational_eligible === true
          ? "Conflicting Claim — Eligible Metadata"
          : "Conflicting Claim — Excluded"
    } else if (chunk.revoked === true || chunk.is_expired === true) {
      state = "incomplete_provenance"
      statusLabel = chunk.revoked ? "Revoked Record" : "Expired Record"
      trustLabel = "Historical Only (Excluded)"
    } else if (chunk.is_operational_eligible === true && !(chunk.provenance_gaps && chunk.provenance_gaps.length > 0)) {
      state = "confirmed"
      statusLabel = "Eligible Provenance"
      trustLabel = "Grounded Provenance"
    }

    const detailParts = [
      `source=${chunk.source_id ?? "absent"}`,
      `similarity=${chunk.score.toFixed(3)}`,
      chunk.tenant_id ? `tenant=${chunk.tenant_id}` : null,
      chunk.verdict ? `verdict=${chunk.verdict}` : null,
      chunk.is_untrusted_data === true
        ? "similarity never elevates untrusted data"
        : chunk.collected_at
          ? `collected=${chunk.collected_at}`
          : "collected_at missing",
    ].filter((x): x is string => Boolean(x))

    return {
      key: `chain-${chunk.chunk_id}`,
      entityType: chunk.source_id ? `${chunk.domain} · ${chunk.source_id}` : `${chunk.domain} Evidence`,
      state,
      statusLabel,
      identifier: `${chunk.document_id} · ${chunk.chunk_id}`,
      domain: chunk.domain,
      trustLabel,
      conflictGroup:
        touchesConflictingIoc && conflictingIocLabels.length > 0
          ? `Conflicting claims on ${conflictingIocLabels.join(", ")}`
          : null,
      detail: detailParts.join(" · "),
      href: firstTech
        ? buildMitreHref({ techniqueId: firstTech, returnTo: currentContextHref })
        : firstIoc
          ? buildThreatIntelHref({
              search: firstIoc.search,
              iocType: firstIoc.iocType ?? null,
              returnTo: currentContextHref,
            })
          : null,
      linkLabel: firstTech ? `ATT&CK ${firstTech}` : firstIoc ? `TI ${firstIoc.search}` : null,
    }
  })

  const conflictReasons: string[] = []
  if (conflictingIocs.length > 0) {
    conflictReasons.push(`conflicting verdicts for ${conflictingIocs.slice(0, 3).join(", ")}`)
  }
  if (hasMixedTrust) {
    conflictReasons.push(
      `${eligibleCount} eligible vs ${untrustedOrHistoricalCount} untrusted/historical/incomplete record(s)`
    )
  }

  return {
    shouldRender: true,
    steps,
    conflictSummary:
      conflictReasons.length > 0
        ? `Returned chunks span multiple trust/verdict states (${conflictReasons.join("; ")}). Records are displayed separately and never merged into a single trusted chain.`
        : null,
    provenanceGaps: Array.from(gapsSet).slice(0, 8),
  }
}

export function KnowledgeRetrievalPanel({
  initialDomain = "",
  initialDomains,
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
  const auth = useAuth()
  const effectiveAuthStatus: AuthSessionStatus = auth.status
  const effectiveUser = auth.user
  const [queryInput, setQueryInput] = React.useState("")
  const [topKInput, setTopKInput] = React.useState(String(DEFAULT_RAG_TOP_K))
  const [minScoreInput, setMinScoreInput] = React.useState("")
  const [selectedDomains, setSelectedDomains] = React.useState<KnowledgeDomain[]>(() =>
    normalizeInitialDomainList(initialDomain, initialDomains)
  )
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

  const prevIdentityRef = React.useRef<{
    authStatus: AuthSessionStatus
    userId: string | null
    tenantId: string | null
  }>({
    authStatus: effectiveAuthStatus,
    userId: effectiveUser?.user_id ?? null,
    tenantId: effectiveUser?.tenant_id ?? null,
  })
  React.useEffect(() => {
    const prev = prevIdentityRef.current
    const nextUserId = effectiveUser?.user_id ?? null
    const nextTenantId = effectiveUser?.tenant_id ?? null
    const loggedOut =
      prev.authStatus === "authenticated" && effectiveAuthStatus === "unauthenticated"
    const switchedIdentity =
      prev.userId !== nextUserId || prev.tenantId !== nextTenantId

    prevIdentityRef.current = {
      authStatus: effectiveAuthStatus,
      userId: nextUserId,
      tenantId: nextTenantId,
    }

    if (loggedOut || (switchedIdentity && (prev.userId !== null || nextUserId !== null))) {
      abortControllerRef.current?.abort()
      setResponse(null)
      setApiFailure(null)
      setLastSubmittedPayload(null)
      setStaleNotice(null)
      setIsLoading(false)
    }
  }, [effectiveAuthStatus, effectiveUser?.user_id, effectiveUser?.tenant_id])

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

  const handleToggleDomain = (domain: KnowledgeDomain) => {
    if (!VALID_KNOWLEDGE_DOMAINS.has(domain)) return
    invalidateResultsForInputChange()
    setSelectedDomains((prev) => {
      if (prev.includes(domain)) {
        return prev.filter((item) => item !== domain)
      }
      if (prev.length >= MAX_RAG_DOMAINS) return prev
      return [...prev, domain]
    })
  }

  const handleClearDomains = () => {
    if (selectedDomains.length === 0) return
    invalidateResultsForInputChange()
    setSelectedDomains([])
  }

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
    const domainFilterPayload =
      selectedDomains.length === 1
        ? { domain: selectedDomains[0] }
        : selectedDomains.length >= 2
          ? { domains: selectedDomains }
          : {}

    const candidate: RagQueryRequestPayload = {
      query: queryInput,
      top_k: parsedTopK,
      ...(parsedMinScore !== undefined ? { min_score: parsedMinScore } : {}),
      filters: {
        ...domainFilterPayload,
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
    setSelectedDomains([])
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
  const effectiveDiagnosticCode = result?.diagnostic_code ?? response?.errorCode ?? null
  const diagnosticCodeExplanation = React.useMemo(
    () => describeRetrievalDiagnosticCode(effectiveDiagnosticCode),
    [effectiveDiagnosticCode]
  )
  const crossDomainChainData = React.useMemo(
    () =>
      result && (result.status === "success" || result.status === "partial") && result.results.length > 0
        ? buildCrossDomainProvenanceChainData(result.results, currentContextHref)
        : { shouldRender: false, steps: [], conflictSummary: null, provenanceGaps: [] },
    [result, currentContextHref]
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
          {effectiveDiagnosticCode && (
            <Badge variant="outline" className="font-mono text-[10px]">
              code: {effectiveDiagnosticCode}
            </Badge>
          )}
        </CardTitle>
        <CardDescription>
          Bounded multi-domain evidence lookup against <code>POST /api/v1/knowledge/retrieve</code>.
          Displays only backend-returned chunk excerpts, similarity scores, and provenance badges —
          never LLM-synthesized answers, prompt builders, or vector write actions.
        </CardDescription>
      </CardHeader>

      <CardContent className="space-y-4">
        <p className="text-[11px] text-muted-foreground">
          Metadata filters map to backend <code>RAGMetadataFilter</code> (single{" "}
          <code>filters.domain</code> or PO-approved <code>filters.domains</code> across canonical{" "}
          <code>KnowledgeDomainEnum</code>, plus <code>source_id</code>, <code>mitre_technique</code>,{" "}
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

          <fieldset
            aria-label="Retrieval domain filters"
            className="space-y-2 rounded-md border bg-background/70 p-2.5"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <legend className="text-xs font-medium text-muted-foreground">
                Knowledge Domains (Multi-Domain Scope · Max {MAX_RAG_DOMAINS})
              </legend>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                className="h-7 px-2 text-[11px]"
                onClick={handleClearDomains}
                disabled={selectedDomains.length === 0}
              >
                Clear Domains (All Permitted)
              </Button>
            </div>

            <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
              {RETRIEVAL_DOMAIN_OPTIONS.map((opt) => {
                const checked = selectedDomains.includes(opt.value)
                return (
                  <label
                    key={opt.value}
                    className={`flex h-8 cursor-pointer items-center gap-2 rounded-md border px-2.5 text-xs transition-colors ${
                      checked
                        ? "border-primary/50 bg-primary/10 text-foreground"
                        : "border-input bg-background text-muted-foreground hover:text-foreground"
                    }`}
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() => handleToggleDomain(opt.value)}
                      className="h-3.5 w-3.5"
                    />
                    <span className="truncate font-medium">{opt.label}</span>
                    <span className="ml-auto font-mono text-[10px] opacity-75">
                      {opt.value}
                    </span>
                  </label>
                )
              })}
            </div>

            <div
              aria-label="Selected retrieval domain summary"
              className="flex flex-wrap items-center gap-1.5 text-[11px] text-muted-foreground"
            >
              <Badge variant="outline" className="font-mono text-[10px] text-foreground">
                {selectedDomains.length === 0
                  ? "Selected Scope: All Permitted Domains (Unfiltered)"
                  : selectedDomains.length === 1
                    ? `Selected Scope: Single Domain (${selectedDomains[0]})`
                    : `Selected Scope: Multi-Domain (${selectedDomains.length} selected: ${selectedDomains.join(", ")})`}
              </Badge>
              {selectedDomains.length >= 2 && (
                <span>
                  Submits bounded <code>filters.domains</code> array to{" "}
                  <code>POST /api/v1/knowledge/retrieve</code> across canonical{" "}
                  <code>KnowledgeDomainEnum</code> values.
                </span>
              )}
            </div>
          </fieldset>

          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">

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
          <div className="space-y-2">
            <ErrorState
              title={
                apiFailure.httpStatus === 401
                  ? "Authentication required for knowledge retrieval"
                  : apiFailure.httpStatus === 403
                    ? "Access denied running knowledge retrieval"
                    : apiFailure.httpStatus === 429
                      ? "Rate limit exceeded running knowledge retrieval"
                      : "Unable to query semantic knowledge retrieval"
              }
              description={apiFailure.classified.userMessage}
              correlationId={apiFailure.classified.correlationId}
              onRetry={
                apiFailure.httpStatus === 401 ||
                apiFailure.httpStatus === 403 ||
                apiFailure.httpStatus === 429
                  ? undefined
                  : lastSubmittedPayload
                    ? () => void runRetrieval(lastSubmittedPayload)
                    : undefined
              }
            />
            {(apiFailure.httpStatus === 401 ||
              apiFailure.httpStatus === 403 ||
              apiFailure.httpStatus === 429) && (
              <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                <ShieldAlert className="h-3.5 w-3.5 shrink-0 text-amber-300" aria-hidden="true" />
                {apiFailure.httpStatus === 401 && (
                  <Link
                    href="/login"
                    className="inline-flex h-8 items-center rounded-md border border-input bg-background px-3 font-medium text-primary hover:bg-accent focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                  >
                    Sign In
                  </Link>
                )}
                {typeof apiFailure.classified.retryAfterSeconds === "number" && (
                  <Badge variant="outline" className="font-mono text-[10px] text-amber-300">
                    Retry-After: {apiFailure.classified.retryAfterSeconds}s
                  </Badge>
                )}
                <span>
                  Automatic retries disabled for HTTP {apiFailure.httpStatus}.
                </span>
              </div>
            )}
          </div>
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
                className="space-y-1 rounded-md border border-red-500/40 bg-red-500/10 px-3 py-2.5 text-xs text-red-200"
              >
                <div className="flex flex-wrap items-center gap-2">
                  <p className="font-medium text-foreground">
                    Invalid Retrieval Query (status: invalid_query)
                  </p>
                  {effectiveDiagnosticCode && (
                    <Badge variant="outline" className="font-mono text-[10px] text-red-200">
                      {effectiveDiagnosticCode}
                    </Badge>
                  )}
                </div>
                <p className="text-muted-foreground">
                  {result.error_message ?? "The backend rejected the retrieval query parameters."}
                </p>
                {diagnosticCodeExplanation && (
                  <p className="text-amber-200">{diagnosticCodeExplanation}</p>
                )}
                {response?.correlationId && (
                  <p className="font-mono text-[11px] text-muted-foreground">
                    Correlation ID: {response.correlationId}
                  </p>
                )}
              </div>
            )}

            {(result.status === "timeout" ||
              result.status === "unavailable" ||
              result.status === "error") && (
              <div className="space-y-2">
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
                {diagnosticCodeExplanation && (
                  <p className="rounded border border-amber-500/40 bg-amber-500/10 px-3 py-1.5 text-xs text-amber-200">
                    {diagnosticCodeExplanation}
                  </p>
                )}
              </div>
            )}

            {(result.status === "empty" ||
              ((result.status === "success" || result.status === "partial") &&
                result.results.length === 0)) && (
              <EmptyState
                title="No matching knowledge chunks returned"
                description={
                  lastSubmittedPayload?.filters?.domains &&
                  lastSubmittedPayload.filters.domains.length >= 2
                    ? `Valid query completed with 0 matching chunks across selected domains (${lastSubmittedPayload.filters.domains.join(", ")}). Service is active (not disabled or unavailable).`
                    : lastSubmittedPayload?.filters?.domain
                      ? `Valid query completed with 0 matching chunks inside domain '${lastSubmittedPayload.filters.domain}'. Other domains were not searched; service is active (not disabled or unavailable).`
                      : "Valid query completed with 0 matching evidence chunks for the submitted filters. This reflects an empty match, not a disabled or unavailable retrieval service."
                }
                actionLabel="Clear Retrieval"
                onAction={handleReset}
                className="min-h-[140px]"
              />
            )}

            {(result.status === "success" || result.status === "partial") &&
              result.results.length > 0 && (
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
                  <span className="font-mono">top_k: {result.top_k_requested}</span>
                  {typeof result.total === "number" && (
                    <span className="font-mono">
                      total: {result.total}
                      {result.has_more ? " (more available)" : ""}
                    </span>
                  )}
                  {result.collection_name && (
                    <span className="break-all font-mono">collection: {result.collection_name}</span>
                  )}
                  {result.embedding_provider && (
                    <span className="break-all font-mono">
                      embedder: {result.embedding_provider}
                      {result.embedding_model ? `/${result.embedding_model}` : ""}
                    </span>
                  )}
                  {typeof result.rejected_count === "number" && result.rejected_count > 0 && (
                    <span className="font-mono text-amber-300">
                      rejected/filtered: {result.rejected_count}
                    </span>
                  )}
                  {result.domain_counts && Object.keys(result.domain_counts).length > 0 && (
                    <span className="font-mono">
                      counts:{" "}
                      {Object.entries(result.domain_counts)
                        .map(([dom, cnt]) => `${dom}=${cnt}`)
                        .join(", ")}
                    </span>
                  )}
                  {typeof result.duration_ms === "number" && (
                    <span className="font-mono">{result.duration_ms.toFixed(1)} ms</span>
                  )}
                </div>

                {(result.status === "partial" || result.truncated) && (
                  <div
                    role="status"
                    aria-live="polite"
                    className="flex items-start gap-2 rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-200"
                  >
                    <AlertTriangle
                      className="mt-0.5 h-4 w-4 shrink-0 text-amber-300"
                      aria-hidden="true"
                    />
                    <div className="space-y-0.5">
                      <p className="font-medium text-foreground">
                        {result.status === "partial" && result.truncated
                          ? "Partial & Truncated Multi-Domain Retrieval Results"
                          : result.status === "partial"
                            ? "Partial Multi-Domain Retrieval Results"
                            : "Truncated Retrieval Result Window"}
                        {effectiveDiagnosticCode ? ` (${effectiveDiagnosticCode})` : ""}
                      </p>
                      <p className="text-muted-foreground">
                        {redactSensitiveText(
                          result.diagnostic_message ??
                            result.error_message ??
                            "One or more queried domains were incomplete, degraded, or capped at the backend diagnostic limit."
                        )}
                      </p>
                    </div>
                  </div>
                )}

                {result.per_domain_diagnostics && result.per_domain_diagnostics.length > 0 && (
                  <div
                    aria-label="Per-domain retrieval diagnostics"
                    className="space-y-1.5 rounded-md border bg-muted/15 p-2.5 text-xs"
                  >
                    <div className="font-medium text-foreground">Per-Domain Diagnostics</div>
                    <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
                      {result.per_domain_diagnostics.map((diag) => (
                        <div
                          key={`${diag.domain}-${diag.collection_name ?? "default"}`}
                          className="space-y-1 rounded border bg-background/80 p-2"
                        >
                          <div className="flex flex-wrap items-center justify-between gap-1">
                            <span className="font-mono font-medium text-foreground">
                              {diag.domain}
                            </span>
                            <Badge variant="outline" className="font-mono text-[10px]">
                              {diag.status}
                              {typeof diag.result_count === "number"
                                ? ` · ${diag.result_count}`
                                : ""}
                            </Badge>
                          </div>
                          {(diag.diagnostic_code || diag.truncated) && (
                            <div className="flex flex-wrap items-center gap-1">
                              {diag.diagnostic_code && (
                                <Badge variant="outline" className="font-mono text-[10px]">
                                  {diag.diagnostic_code}
                                </Badge>
                              )}
                              {diag.truncated && (
                                <Badge
                                  variant="outline"
                                  className="border-amber-500/40 bg-amber-500/10 font-mono text-[10px] text-amber-300"
                                >
                                  truncated
                                </Badge>
                              )}
                            </div>
                          )}
                          {diag.message && (
                            <p className="break-words text-[11px] text-muted-foreground">
                              {redactSensitiveText(diag.message)}
                            </p>
                          )}
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {(() => {
                  const ctxDiagnostics = result.results.map((c) =>
                    classifyChunkContextAndBoundaryDiagnostics(c, result)
                  )
                  const anySuppliedContext = result.results.some(
                    (c) =>
                      c.context_metadata != null || c.provenance_gaps?.includes("context_metadata")
                  )
                  const ctxTruncCount = ctxDiagnostics.filter(
                    (d) => d.contextWindow.state === "truncated"
                  ).length
                  const ctxVerifiedCount = ctxDiagnostics.filter(
                    (d) => d.contextWindow.state === "within_declared_limit"
                  ).length
                  const ctxPartialCount = ctxDiagnostics.filter(
                    (d) => d.contextWindow.state === "partial"
                  ).length
                  const ctxInvalidCount = ctxDiagnostics.filter(
                    (d) => d.contextWindow.state === "invalid"
                  ).length
                  return (
                    <div
                      aria-label="Retrieval and chunk context boundary summary"
                      className="flex items-start gap-2 rounded-md border bg-muted/15 px-3 py-2 text-xs text-muted-foreground"
                    >
                      <Info className="mt-0.5 h-4 w-4 shrink-0 text-sky-300" aria-hidden="true" />
                      <p className="break-words">
                        <span className="font-medium text-foreground">
                          Chunk Context &amp; Boundary Status:
                        </span>{" "}
                        Backend result window{" "}
                        {result.truncated === true
                          ? `was truncated at top_k=${result.top_k_requested}`
                          : `returned ${result.results.length} of ${result.result_count} reported match(es) within top_k=${result.top_k_requested}`}
                        .{" "}
                        {!anySuppliedContext ? (
                          <>
                            Per-chunk token count and embedding model context-window truncation are{" "}
                            <span className="font-mono text-foreground">not supplied by backend</span>{" "}
                            (never estimated from character length), and long chunk text scrolls verbatim in
                            its container.
                          </>
                        ) : (
                          <>
                            Backend context telemetry across {result.results.length} chunk(s):{" "}
                            <span className="font-mono text-foreground">
                              {ctxVerifiedCount} within limit, {ctxTruncCount} truncated, {ctxPartialCount} partial/saturated, {ctxInvalidCount} invalid
                            </span>{" "}
                            (never estimated from character length), and long chunk text scrolls verbatim in
                            its container.
                          </>
                        )}
                      </p>
                    </div>
                  )
                })()}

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
                    const requestedDomains =
                      lastSubmittedPayload?.filters?.domains &&
                      lastSubmittedPayload.filters.domains.length > 0
                        ? lastSubmittedPayload.filters.domains
                        : lastSubmittedPayload?.filters?.domain
                          ? [lastSubmittedPayload.filters.domain]
                          : []
                    const domainDiffersFromFilter = Boolean(
                      requestedDomains.length > 0 &&
                        !requestedDomains.includes(chunk.domain as KnowledgeDomain)
                    )
                    const requestedScopeLabel =
                      requestedDomains.length === 1
                        ? requestedDomains[0]
                        : requestedDomains.join(", ")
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
                      !chunk.provenance_gaps?.includes("chunk_position") &&
                      chunk.total_chunks > 0 &&
                      chunk.chunk_index >= 0 &&
                      chunk.chunk_index < chunk.total_chunks
                    const boundaryDiag = classifyChunkContextAndBoundaryDiagnostics(chunk, result)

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
                                  {requestedDomains.length === 1
                                    ? `Stored domain differs from requested filter (${requestedScopeLabel})`
                                    : `Stored domain (${chunk.domain}) outside requested domains (${requestedScopeLabel})`}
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
                            Retrieved Evidence Excerpt (Untrusted Verbatim Text — Scrollable Container)
                          </div>
                          <pre className="max-h-56 overflow-y-auto whitespace-pre-wrap break-words rounded border bg-muted/20 p-3 font-sans text-xs text-foreground">
                            {chunk.text}
                          </pre>
                        </div>

                        <div
                          aria-label="Chunk context and boundary diagnostics"
                          className="grid gap-2 rounded border bg-muted/15 px-2.5 py-2 text-[11px] sm:grid-cols-2 lg:grid-cols-4"
                        >
                          <div className="min-w-0 space-y-0.5">
                            <div className="font-medium text-foreground">Document Chunking</div>
                            <div className="break-words font-mono text-foreground">
                              {boundaryDiag.documentChunking.label}
                            </div>
                            <p className="break-words text-muted-foreground">
                              {boundaryDiag.documentChunking.detail}
                            </p>
                          </div>
                          <div className="min-w-0 space-y-0.5">
                            <div className="font-medium text-foreground">
                              Embedding Context Window
                            </div>
                            <div
                              className={`break-words font-mono ${
                                boundaryDiag.contextWindow.state === "truncated" ||
                                boundaryDiag.contextWindow.state === "invalid"
                                  ? "text-amber-300"
                                  : boundaryDiag.contextWindow.state === "within_declared_limit"
                                    ? "text-emerald-300"
                                    : boundaryDiag.contextWindow.state === "partial"
                                      ? "text-sky-300"
                                      : "text-foreground"
                              }`}
                            >
                              {boundaryDiag.contextWindow.label}
                            </div>
                            <p className="break-words text-muted-foreground">
                              {boundaryDiag.contextWindow.detail}
                            </p>
                          </div>
                          <div className="min-w-0 space-y-0.5">
                            <div className="font-medium text-foreground">Retrieval top_k Cap</div>
                            <div
                              className={`break-words font-mono ${
                                boundaryDiag.retrievalWindow.state === "truncated"
                                  ? "text-amber-300"
                                  : "text-foreground"
                              }`}
                            >
                              {boundaryDiag.retrievalWindow.label}
                            </div>
                            <p className="break-words text-muted-foreground">
                              {boundaryDiag.retrievalWindow.detail}
                            </p>
                          </div>
                          <div className="min-w-0 space-y-0.5">
                            <div className="font-medium text-foreground">Frontend Display</div>
                            <div className="break-words font-mono text-foreground">
                              {boundaryDiag.displayConstraint.label}
                            </div>
                            <p className="break-words text-muted-foreground">
                              {boundaryDiag.displayConstraint.detail}
                            </p>
                          </div>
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

                {crossDomainChainData.shouldRender && (
                  <CrossEntityProvenanceChain
                    title="Retrieved Multi-Source & Cross-Domain Provenance (Read-Only)"
                    description="Preserves independent source trust, lifecycle status, and domain attribution across retrieved chunks without flattening conflicting evidence."
                    steps={crossDomainChainData.steps}
                    conflictSummary={crossDomainChainData.conflictSummary}
                    provenanceGaps={crossDomainChainData.provenanceGaps}
                  />
                )}
              </div>
            )}
          </>
        )}
      </CardContent>
    </Card>
  )
}
