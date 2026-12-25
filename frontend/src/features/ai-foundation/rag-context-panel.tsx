"use client"

import * as React from "react"
import Link from "next/link"
import {
  AlertCircle,
  BookOpen,
  Check,
  Copy,
  Info,
  Search,
  ShieldAlert,
} from "lucide-react"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { EmptyState } from "@/components/ui/empty-state"
import { ErrorState } from "@/components/ui/error-state"
import { LoadingState } from "@/components/ui/loading-state"
import { useAuth } from "@/features/auth"
import { classifyApiFailure } from "@/hooks/error-classification"
import {
  ApiError,
  KNOWLEDGE_RETRIEVE_ENDPOINT,
  MAX_RAG_QUERY_LENGTH,
  MAX_RAG_TOP_K_CEILING,
  VALID_KNOWLEDGE_DOMAINS,
  buildLlmRagContextBundleFromRetrieval,
  hasUnsafeControlChars,
  queryKnowledgeRetrieveProvisional,
  sanitizeOperationalText,
  validateRagQueryRequest,
} from "@/lib/api"
import type {
  KnowledgeDomain,
  LlmRagContextBundle,
  RagQueryRequestPayload,
  RagRetrievalResponse,
} from "@/types"

interface RagContextPanelProps {
  endpoint?: string
  fetcher?: (payload: RagQueryRequestPayload) => Promise<RagRetrievalResponse>
  onAttachEvidenceRefs?: (refs: string[]) => void
  onRetrievalStatusChange?: (
    status: { status: string; truncated: boolean; chunkCount: number } | null
  ) => void
  initialQuery?: string
  initialDomain?: KnowledgeDomain | null
}

const DOMAIN_LABELS: Record<KnowledgeDomain, string> = {
  threat_playbook: "Threat Playbook",
  mitre_attack: "MITRE ATT&CK",
  ioc_context: "IOC Context",
  incident_postmortem: "Incident Postmortem",
  detection_guidance: "Detection Guidance",
  vendor_advisory: "Vendor Advisory",
}

interface ScopedRagState {
  scopeKey: string
  isLoading: boolean
  cancelled: boolean
  validationError: string | null
  requestError: { title: string; message: string; httpStatus: number | null; correlationId?: string } | null
  unmounted: boolean
  bundle: LlmRagContextBundle | null
}

function emptyRagState(scopeKey: string): ScopedRagState {
  return {
    scopeKey,
    isLoading: false,
    cancelled: false,
    validationError: null,
    requestError: null,
    unmounted: false,
    bundle: null,
  }
}

function getRagFailureBannerMeta(
  status: string,
  diagnosticCode: string | null | undefined
): {
  heading: string
  defaultMessage: string
  containerClass: string
  iconClass: string
  allowManualRetry: boolean
} {
  if (status === "timeout") {
    return {
      heading: "Knowledge Retrieval Timed Out (HTTP 504)",
      defaultMessage:
        "Knowledge retrieval exceeded its backend timeout deadline (distinct from service unavailability). Retry manually when ready.",
      containerClass: "border-amber-500/40 bg-amber-500/10 text-amber-200",
      iconClass: "text-amber-300",
      allowManualRetry: true,
    }
  }
  if (status === "invalid_query") {
    return {
      heading: "Invalid Knowledge Retrieval Query (HTTP 422)",
      defaultMessage:
        "Backend rejected the retrieval query or filter parameters. Review the query and filters before resubmitting.",
      containerClass: "border-destructive/40 bg-destructive/10 text-destructive",
      iconClass: "text-destructive",
      allowManualRetry: false,
    }
  }
  if (status === "disabled") {
    return {
      heading: "Knowledge Retrieval Disabled — Retrieval unavailable or disabled (disabled)",
      defaultMessage: "Knowledge retrieval feature is disabled on the backend.",
      containerClass: "border-amber-500/40 bg-amber-500/10 text-amber-200",
      iconClass: "text-amber-300",
      allowManualRetry: false,
    }
  }
  if (status === "unconfigured") {
    return {
      heading:
        "Knowledge Retrieval Unconfigured — Retrieval unavailable or disabled (unconfigured)",
      defaultMessage: "Knowledge retrieval provider is unconfigured.",
      containerClass: "border-amber-500/40 bg-amber-500/10 text-amber-200",
      iconClass: "text-amber-300",
      allowManualRetry: false,
    }
  }
  if (status === "error") {
    return {
      heading: "Knowledge Retrieval Failed — Retrieval unavailable or disabled (error)",
      defaultMessage:
        diagnosticCode === "embedding_dimension_mismatch"
          ? "Embedding dimension mismatch between the configured model and vector collection."
          : "Backend retrieval failed cleanly without returning fabricated records.",
      containerClass: "border-destructive/40 bg-destructive/10 text-destructive",
      iconClass: "text-destructive",
      allowManualRetry: diagnosticCode !== "embedding_dimension_mismatch",
    }
  }
  return {
    heading: "Knowledge Retrieval Unavailable — Retrieval unavailable or disabled (unavailable)",
    defaultMessage: "Backend retrieval service is currently unavailable.",
    containerClass: "border-amber-500/40 bg-amber-500/10 text-amber-200",
    iconClass: "text-amber-300",
    allowManualRetry: true,
  }
}

export function RagContextPanel({
  endpoint = KNOWLEDGE_RETRIEVE_ENDPOINT,
  fetcher,
  onAttachEvidenceRefs,
  onRetrievalStatusChange,
  initialQuery = "",
  initialDomain = null,
}: RagContextPanelProps) {
  const { user, status: authStatus, lastUnauthenticatedReason } = useAuth()
  const scopeKey = `${authStatus}:${user?.user_id ?? "anon"}:${user?.tenant_id ?? "none"}`

  const [prevScopeKey, setPrevScopeKey] = React.useState(scopeKey)
  const [queryInput, setQueryInput] = React.useState(() => initialQuery.slice(0, 200))
  const [topKInput, setTopKInput] = React.useState("5")
  const [selectedDomains, setSelectedDomains] = React.useState<KnowledgeDomain[]>(() =>
    initialDomain ? [initialDomain] : []
  )
  const [excludeIneligible, setExcludeIneligible] = React.useState(true)
  const [copiedRef, setCopiedRef] = React.useState<string | null>(null)
  const [state, setState] = React.useState<ScopedRagState>(() => emptyRagState(scopeKey))

  if (scopeKey !== prevScopeKey) {
    const hadAuthSession = prevScopeKey.startsWith("authenticated:")
    setPrevScopeKey(scopeKey)
    setState(emptyRagState(scopeKey))
    if (hadAuthSession) {
      setQueryInput("")
      setSelectedDomains([])
      setExcludeIneligible(true)
      setCopiedRef(null)
    }
  }

  const isMountedRef = React.useRef(true)
  const latestScopeKeyRef = React.useRef(scopeKey)
  const activeAbortRef = React.useRef<AbortController | null>(null)
  const inFlightRef = React.useRef(false)
  const reqSeqRef = React.useRef(0)

  React.useEffect(() => {
    latestScopeKeyRef.current = scopeKey
    return () => {
      activeAbortRef.current?.abort()
      activeAbortRef.current = null
      inFlightRef.current = false
      reqSeqRef.current += 1
    }
  }, [scopeKey])

  React.useEffect(() => {
    isMountedRef.current = true
    return () => {
      isMountedRef.current = false
      activeAbortRef.current?.abort()
      activeAbortRef.current = null
      inFlightRef.current = false
      reqSeqRef.current += 1
    }
  }, [])

  const scoped = state.scopeKey === scopeKey ? state : emptyRagState(scopeKey)

  const handleToggleDomain = (domain: KnowledgeDomain) => {
    setSelectedDomains((prev) =>
      prev.includes(domain) ? prev.filter((d) => d !== domain) : [...prev, domain]
    )
  }

  const handleCopyRef = async (refId: string) => {
    if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
      try {
        await navigator.clipboard.writeText(refId)
        if (isMountedRef.current) setCopiedRef(refId)
      } catch {
        // Non-blocking fallback when clipboard permission unavailable in test/headless browser
        if (isMountedRef.current) setCopiedRef(refId)
      }
    } else {
      setCopiedRef(refId)
    }
  }

  const handleCancel = () => {
    activeAbortRef.current?.abort()
    activeAbortRef.current = null
    inFlightRef.current = false
    reqSeqRef.current += 1
    setState({ ...emptyRagState(scopeKey), cancelled: true })
    onRetrievalStatusChange?.({ status: "cancelled", truncated: false, chunkCount: 0 })
  }

  const runRetrieveSubmit = async () => {
    if (scoped.isLoading || inFlightRef.current) return

    const trimmedQuery = queryInput.trim()
    if (!trimmedQuery) {
      setState({ ...emptyRagState(scopeKey), validationError: "Enter a semantic search query." })
      return
    }
    if (trimmedQuery.length > MAX_RAG_QUERY_LENGTH || hasUnsafeControlChars(queryInput)) {
      setState({
        ...emptyRagState(scopeKey),
        validationError: `Query must be 1–${MAX_RAG_QUERY_LENGTH} safe characters.`,
      })
      return
    }

    const parsedTopK = Number(topKInput)
    if (!Number.isInteger(parsedTopK) || parsedTopK < 1 || parsedTopK > MAX_RAG_TOP_K_CEILING) {
      setState({
        ...emptyRagState(scopeKey),
        validationError: `top_k must be an integer between 1 and ${MAX_RAG_TOP_K_CEILING}.`,
      })
      return
    }

    const filtersPayload = {
      ...(selectedDomains.length === 1 ? { domain: selectedDomains[0] } : {}),
      ...(selectedDomains.length > 1 ? { domains: selectedDomains } : {}),
      exclude_expired: excludeIneligible,
      exclude_revoked: excludeIneligible,
      exclude_untrusted: excludeIneligible,
    }
    const payload: RagQueryRequestPayload = {
      query: trimmedQuery,
      top_k: parsedTopK,
      filters: filtersPayload,
    }
    const validation = validateRagQueryRequest(payload)
    if (!validation.valid) {
      setState({
        ...emptyRagState(scopeKey),
        validationError: validation.errors.join("; ") || "Invalid retrieval query.",
      })
      return
    }
    const safePayload = validation.sanitized

    activeAbortRef.current?.abort()
    const controller = new AbortController()
    activeAbortRef.current = controller
    inFlightRef.current = true
    const seq = ++reqSeqRef.current
    const capturedScope = scopeKey

    setState({ ...emptyRagState(capturedScope), isLoading: true })

    try {
      const response = fetcher
        ? await fetcher(safePayload)
        : await queryKnowledgeRetrieveProvisional(safePayload, { signal: controller.signal })
      if (
        controller.signal.aborted ||
        !isMountedRef.current ||
        reqSeqRef.current !== seq ||
        latestScopeKeyRef.current !== capturedScope
      ) {
        return
      }
      if (!response.supported) {
        setState({ ...emptyRagState(capturedScope), unmounted: true })
        onRetrievalStatusChange?.({ status: "unmounted", truncated: false, chunkCount: 0 })
        return
      }
      if (!response.result) {
        setState({
          ...emptyRagState(capturedScope),
          requestError: {
            title: "Retrieval Response Unavailable",
            message: "Knowledge retrieval returned no normalized payload.",
            httpStatus: response.httpStatus ?? null,
            correlationId: response.correlationId ?? undefined,
          },
        })
        onRetrievalStatusChange?.({ status: "error", truncated: false, chunkCount: 0 })
        return
      }
      const bundle = buildLlmRagContextBundleFromRetrieval(response.result, {
        excludeIneligible,
      })
      setState({ ...emptyRagState(capturedScope), bundle })
      onRetrievalStatusChange?.({
        status: bundle.status,
        truncated: Boolean(bundle.context_truncated || bundle.retrieval_truncated),
        chunkCount: bundle.chunks.length,
      })
    } catch (err) {
      if (
        controller.signal.aborted ||
        !isMountedRef.current ||
        reqSeqRef.current !== seq ||
        latestScopeKeyRef.current !== capturedScope
      ) {
        return
      }
      if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
        const rawErrObj =
          err.data && typeof err.data === "object" && !Array.isArray(err.data)
            ? (err.data as Record<string, unknown>)
            : null
        const rawDetail =
          typeof rawErrObj?.detail === "string"
            ? rawErrObj.detail
            : typeof rawErrObj?.message === "string"
              ? rawErrObj.message
              : ""
        const expired401 =
          err.status === 401 &&
          (lastUnauthenticatedReason === "session_expired" || /expired/i.test(rawDetail))
        setState({
          ...emptyRagState(capturedScope),
          requestError: {
            title:
              err.status === 401
                ? expired401
                  ? "Authentication Expired (HTTP 401)"
                  : "Authentication Required"
                : "Access Denied",
            message:
              err.status === 401
                ? expired401
                  ? "Your operator session expired. Sign in again to retrieve tenant-scoped knowledge context (HTTP 401)."
                  : "Sign in to retrieve tenant-scoped knowledge context (HTTP 401)."
                : "Your role does not permit knowledge retrieval (HTTP 403).",
            httpStatus: err.status,
            correlationId: err.correlationId,
          },
        })
        onRetrievalStatusChange?.({
          status: err.status === 401 ? "unauthorized" : "forbidden",
          truncated: false,
          chunkCount: 0,
        })
        return
      }
      if (err instanceof ApiError && err.status === 503) {
        const rawErrObj =
          err.data && typeof err.data === "object" && !Array.isArray(err.data)
            ? (err.data as Record<string, unknown>)
            : null
        const rawDetail =
          typeof rawErrObj?.detail === "string"
            ? rawErrObj.detail
            : typeof rawErrObj?.message === "string"
              ? rawErrObj.message
              : null
        const safeDetail = sanitizeOperationalText(rawDetail, 256)
        setState({
          ...emptyRagState(capturedScope),
          requestError: {
            title: "Knowledge Retrieval Unavailable (HTTP 503)",
            message:
              safeDetail ||
              "Knowledge retrieval service is currently unavailable or disabled (HTTP 503).",
            httpStatus: err.status,
            correlationId: err.correlationId,
          },
        })
        onRetrievalStatusChange?.({ status: "unavailable", truncated: false, chunkCount: 0 })
        return
      }
      const isMalformed =
        err instanceof Error && /Malformed response/i.test(err.message)
      const classified = classifyApiFailure(err, "Unable to retrieve knowledge context.")
      setState({
        ...emptyRagState(capturedScope),
        requestError: {
          title: isMalformed
            ? "Malformed Knowledge Retrieval Response"
            : classified.category === "timeout"
              ? "Retrieval Timed Out"
              : "Knowledge Retrieval Failed",
          message: classified.userMessage,
          httpStatus: classified.httpStatus ?? null,
          correlationId: classified.correlationId,
        },
      })
      onRetrievalStatusChange?.({
        status: classified.category === "timeout" ? "timeout" : "error",
        truncated: false,
        chunkCount: 0,
      })
    } finally {
      if (reqSeqRef.current === seq) {
        inFlightRef.current = false
      }
    }
  }

  const handleSubmit = async (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault()
    await runRetrieveSubmit()
  }

  return (
    <Card
      className="min-w-0 w-full border-amber-500/30"
      aria-label="Read-only RAG retrieval context"
    >
      <CardHeader className="pb-3">
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div className="min-w-0 basis-56 flex-1 space-y-1">
            <CardTitle className="flex items-center gap-2 text-base">
              <BookOpen className="h-4 w-4 shrink-0 text-amber-400" aria-hidden="true" />
              <span className="break-words">Retrieved Knowledge Context (Read-Only)</span>
            </CardTitle>
            <CardDescription className="text-xs break-words">
              Fetches grounded excerpts via{" "}
              <code className="font-mono text-[11px] break-all">{endpoint}</code>. Visually separated from AI output and treated strictly as untrusted data.
            </CardDescription>
          </div>
          <Badge
            variant="outline"
            className="max-w-full shrink-0 border-amber-500/40 bg-amber-500/10 text-amber-300 text-[11px]"
          >
            Untrusted Evidence Zone
          </Badge>
        </div>
      </CardHeader>

      <CardContent className="min-w-0 space-y-4">
        <form onSubmit={(e) => void handleSubmit(e)} className="min-w-0 space-y-3" noValidate>
          <div className="grid gap-3 sm:grid-cols-4">
            <div className="min-w-0 space-y-1 sm:col-span-3">
              <label htmlFor="rag-ctx-query" className="block text-xs font-medium">
                Retrieval Query
              </label>
              <input
                id="rag-ctx-query"
                type="text"
                value={queryInput}
                onChange={(e) => setQueryInput(e.target.value)}
                placeholder="e.g. sshd failed authentication triage playbook"
                maxLength={MAX_RAG_QUERY_LENGTH}
                disabled={scoped.isLoading}
                className="flex h-9 w-full rounded-md border border-input bg-background px-3 text-xs shadow-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-50"
              />
            </div>

            <div className="min-w-0 space-y-1">
              <label htmlFor="rag-ctx-topk" className="block text-xs font-medium">
                Top K (1–{MAX_RAG_TOP_K_CEILING})
              </label>
              <input
                id="rag-ctx-topk"
                type="number"
                min={1}
                max={MAX_RAG_TOP_K_CEILING}
                value={topKInput}
                onChange={(e) => setTopKInput(e.target.value)}
                disabled={scoped.isLoading}
                className="flex h-9 w-full rounded-md border border-input bg-background px-3 font-mono text-xs shadow-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-50"
              />
            </div>
          </div>

          <fieldset className="min-w-0 space-y-1.5">
            <legend className="text-xs font-medium text-muted-foreground">
              Knowledge Domains (optional multi-domain scope)
            </legend>
            <div className="flex flex-wrap gap-2">
              {Array.from(VALID_KNOWLEDGE_DOMAINS).map((dom) => (
                <label
                  key={dom}
                  className="inline-flex cursor-pointer items-center gap-1.5 rounded border bg-muted/20 px-2 py-1 text-xs"
                >
                  <input
                    type="checkbox"
                    checked={selectedDomains.includes(dom)}
                    onChange={() => handleToggleDomain(dom)}
                    disabled={scoped.isLoading}
                    className="h-3.5 w-3.5 rounded border-input focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                  />
                  <span>{DOMAIN_LABELS[dom]}</span>
                </label>
              ))}
            </div>
          </fieldset>

          <div className="flex flex-wrap items-center justify-between gap-3">
            <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-muted-foreground">
              <input
                type="checkbox"
                checked={excludeIneligible}
                onChange={(e) => setExcludeIneligible(e.target.checked)}
                disabled={scoped.isLoading}
                className="h-3.5 w-3.5 rounded border-input focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              />
              <span>Exclude expired, revoked, and untrusted-only records</span>
            </label>

            <div className="flex flex-wrap items-center gap-2">
              <Button
                type="submit"
                size="sm"
                disabled={scoped.isLoading}
                aria-busy={scoped.isLoading}
                className="text-xs"
              >
                <Search className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
                {scoped.isLoading ? "Retrieving..." : "Retrieve Grounded Context"}
              </Button>
              {scoped.isLoading && (
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={handleCancel}
                  className="text-xs"
                >
                  Cancel Request
                </Button>
              )}
            </div>
          </div>
        </form>

        {scoped.validationError && (
          <div
            role="alert"
            className="flex items-start gap-2 rounded-md border border-destructive/40 bg-destructive/10 p-2.5 text-xs text-destructive"
          >
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
            <span>{scoped.validationError}</span>
          </div>
        )}

        {scoped.isLoading && (
          <LoadingState
            text="Retrieving grounded knowledge context..."
            className="h-auto min-h-[150px] p-4 sm:p-6"
          />
        )}

        {!scoped.isLoading && scoped.cancelled && (
          <div
            role="status"
            aria-label="Knowledge retrieval cancelled"
            className="flex items-start gap-2 rounded-md border bg-muted/20 p-3 text-xs text-muted-foreground"
          >
            <Info className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" aria-hidden="true" />
            <span>
              Knowledge retrieval request cancelled. Previous results remain cleared.
            </span>
          </div>
        )}

        {!scoped.isLoading && scoped.unmounted && (
          <div
            role="status"
            aria-label="Knowledge retrieval endpoint unmounted"
            className="flex items-start gap-2 rounded-md border bg-muted/20 p-3 text-xs text-muted-foreground"
          >
            <Info className="mt-0.5 h-4 w-4 shrink-0 text-primary" aria-hidden="true" />
            <span>
              Knowledge retrieval endpoint (<code className="font-mono">{endpoint}</code>) is not mounted on the backend yet.
            </span>
          </div>
        )}

        {!scoped.isLoading && scoped.requestError && (
          <div className="space-y-2">
            <ErrorState
              title={scoped.requestError.title}
              description={scoped.requestError.message}
              correlationId={scoped.requestError.correlationId}
              onRetry={
                scoped.requestError.httpStatus === 401 || scoped.requestError.httpStatus === 403
                  ? undefined
                  : () => void runRetrieveSubmit()
              }
              className="h-auto min-h-[140px] p-4 sm:p-6"
            />
            {scoped.requestError.httpStatus === 401 && (
              <div className="flex justify-center">
                <Link
                  href={
                    scoped.requestError.title.includes("Expired")
                      ? "/login?next=%2Fai-foundation&reason=session_expired"
                      : "/login?next=%2Fai-foundation"
                  }
                  className="rounded px-1 text-xs font-medium text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                >
                  {scoped.requestError.title.includes("Expired")
                    ? "Sign In Again"
                    : "Sign In to Retrieve Knowledge Context"}
                </Link>
              </div>
            )}
          </div>
        )}

        {!scoped.isLoading && !scoped.requestError && scoped.bundle && (
          <div className="space-y-3" role="region" aria-label="Retrieved RAG evidence context">
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border bg-muted/20 px-3 py-2 text-xs">
              <div className="flex flex-wrap items-center gap-2">
                <Badge variant="outline" className="font-mono text-[11px]">
                  status: {scoped.bundle.status}
                </Badge>
                {scoped.bundle.tenant_id && (
                  <Badge variant="outline" className="font-mono text-[11px]">
                    tenant: {scoped.bundle.tenant_id}
                  </Badge>
                )}
                {(scoped.bundle.status === "success" || scoped.bundle.status === "empty") && (
                  <span className="font-mono text-[11px] text-muted-foreground">
                    chunks: {scoped.bundle.chunks.length}
                  </span>
                )}
                {scoped.bundle.excluded_ineligible_count > 0 && (
                  <span className="font-mono text-[11px] text-amber-300">
                    filtered ineligible: {scoped.bundle.excluded_ineligible_count}
                  </span>
                )}
              </div>

              {onAttachEvidenceRefs && scoped.bundle.allowed_evidence_refs.length > 0 && (
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={() => onAttachEvidenceRefs(scoped.bundle!.allowed_evidence_refs)}
                  className="h-7 text-xs"
                >
                  Attach {scoped.bundle.allowed_evidence_refs.length} Citation Ref(s)
                </Button>
              )}
            </div>

            {scoped.bundle.status !== "success" &&
              scoped.bundle.status !== "empty" && (() => {
                const failureMeta = getRagFailureBannerMeta(
                  scoped.bundle.status,
                  scoped.bundle.diagnostic_code
                )
                return (
                  <div
                    role="alert"
                    aria-live="assertive"
                    aria-atomic="true"
                    className={`flex items-start gap-2 rounded-md border p-3 text-xs ${failureMeta.containerClass}`}
                  >
                    <ShieldAlert
                      className={`mt-0.5 h-4 w-4 shrink-0 ${failureMeta.iconClass}`}
                      aria-hidden="true"
                    />
                    <div className="min-w-0 flex-1 space-y-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <p className="font-medium">{failureMeta.heading}</p>
                        {scoped.bundle.diagnostic_code && (
                          <Badge variant="outline" className="font-mono text-[10px]">
                            {scoped.bundle.diagnostic_code}
                          </Badge>
                        )}
                      </div>
                      <p className="break-words">
                        {scoped.bundle.error_message || failureMeta.defaultMessage}
                      </p>
                      {failureMeta.allowManualRetry && (
                        <div className="pt-1">
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            disabled={scoped.isLoading}
                            onClick={() => void runRetrieveSubmit()}
                            className="h-7 text-[11px]"
                          >
                            Retry Retrieval
                          </Button>
                        </div>
                      )}
                    </div>
                  </div>
                )
              })()}

            {(scoped.bundle.status === "success" || scoped.bundle.status === "empty") &&
              (scoped.bundle.context_truncated || scoped.bundle.retrieval_truncated) && (
                <div
                  role="alert"
                  aria-label="Context truncation warning"
                  className="flex items-start gap-2 rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-200"
                >
                  <ShieldAlert
                    className="mt-0.5 h-4 w-4 shrink-0 text-amber-300"
                    aria-hidden="true"
                  />
                  <div className="min-w-0 space-y-1">
                    <p className="font-semibold">
                      Context Truncated — Partial Evidence Only
                    </p>
                    <p className="break-words text-[11px]">
                      Not all retrieved evidence fit within the active{" "}
                      {scoped.bundle.context_truncated && scoped.bundle.retrieval_truncated
                        ? "retrieval and context-window budgets"
                        : scoped.bundle.context_truncated
                          ? "model context budget"
                          : "retrieval result limit"}
                      . Do not assume omitted records were reviewed by the model.
                      {scoped.bundle.context_budget && (
                        <>
                          {" "}
                          Retained {scoped.bundle.context_budget.retained_chunk_count} of{" "}
                          {scoped.bundle.context_budget.eligible_chunk_count} eligible chunk(s)
                          {scoped.bundle.context_budget.truncated_chunk_count > 0
                            ? ` (${scoped.bundle.context_budget.truncated_chunk_count} truncated)`
                            : ""}
                          {scoped.bundle.context_budget.dropped_chunk_count > 0
                            ? ` (${scoped.bundle.context_budget.dropped_chunk_count} dropped)`
                            : ""}
                          .
                        </>
                      )}
                    </p>
                  </div>
                </div>
              )}

            {(scoped.bundle.status === "success" || scoped.bundle.status === "empty") &&
              scoped.bundle.context_budget && (
                <div
                  role="region"
                  aria-label="RAG context budget metadata"
                  className="min-w-0 space-y-2 rounded-md border border-border/70 bg-muted/20 p-2.5 text-[11px]"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-medium text-foreground">
                      Context Budget Accounting (Application Metadata)
                    </span>
                    <div className="flex max-w-full flex-wrap items-center gap-1.5">
                      <Badge
                        variant="outline"
                        className="max-w-full whitespace-normal break-all text-left font-mono text-[10px]"
                      >
                        tokenizer: {scoped.bundle.context_budget.tokenizer_count_source}
                      </Badge>
                      {scoped.bundle.context_budget.context_window_source && (
                        <Badge
                          variant="outline"
                          className="max-w-full whitespace-normal break-all text-left font-mono text-[10px]"
                        >
                          window: {scoped.bundle.context_budget.context_window_source}
                        </Badge>
                      )}
                      {scoped.bundle.context_budget.context_budget_status && (
                        <Badge
                          variant="outline"
                          className="max-w-full whitespace-normal break-all text-left font-mono text-[10px]"
                        >
                          budget: {scoped.bundle.context_budget.context_budget_status}
                        </Badge>
                      )}
                      <Badge
                        variant="outline"
                        className="max-w-full whitespace-normal break-words text-left border-amber-500/40 bg-amber-500/10 text-amber-300 text-[10px]"
                      >
                        Consumption: Not Verified
                      </Badge>
                    </div>
                  </div>
                  <dl className="grid grid-cols-1 gap-1.5 sm:grid-cols-2">
                    <div className="min-w-0 rounded border border-border/50 bg-background/60 px-2 py-1">
                      <dt className="text-[10px] text-muted-foreground">
                        Retained / Eligible Chunks
                      </dt>
                      <dd className="font-mono text-foreground break-words [overflow-wrap:anywhere]">
                        {scoped.bundle.context_budget.retained_chunk_count} /{" "}
                        {scoped.bundle.context_budget.eligible_chunk_count}
                        {scoped.bundle.context_budget.truncated_chunk_count > 0 &&
                          ` · truncated: ${scoped.bundle.context_budget.truncated_chunk_count}`}
                        {scoped.bundle.context_budget.dropped_chunk_count > 0 &&
                          ` · dropped: ${scoped.bundle.context_budget.dropped_chunk_count}`}
                      </dd>
                    </div>
                    <div className="min-w-0 rounded border border-border/50 bg-background/60 px-2 py-1">
                      <dt className="text-[10px] text-muted-foreground">
                        Estimated Context Tokens (Heuristic)
                      </dt>
                      <dd className="font-mono text-amber-300 break-words [overflow-wrap:anywhere]">
                        {scoped.bundle.context_budget.estimated_rag_tokens !== null
                          ? `~${scoped.bundle.context_budget.estimated_rag_tokens} tokens (Estimate)`
                          : "Not estimated"}
                      </dd>
                    </div>
                    <div className="min-w-0 rounded border border-border/50 bg-background/60 px-2 py-1">
                      <dt className="text-[10px] text-muted-foreground">
                        Actual Tokenizer Count
                      </dt>
                      <dd className="font-mono text-foreground break-words [overflow-wrap:anywhere]">
                        {scoped.bundle.context_budget.actual_tokenizer_count !== null
                          ? `${scoped.bundle.context_budget.actual_tokenizer_count} tokens`
                          : "Not measured"}
                      </dd>
                    </div>
                    <div className="min-w-0 rounded border border-border/50 bg-background/60 px-2 py-1">
                      <dt className="text-[10px] text-muted-foreground">
                        Rendered Context / Window Budget
                      </dt>
                      <dd className="font-mono text-foreground break-words [overflow-wrap:anywhere]">
                        {scoped.bundle.context_budget.rendered_context_chars !== null
                          ? `${scoped.bundle.context_budget.rendered_context_chars} chars`
                          : "—"}
                        {scoped.bundle.context_budget.rendered_context_bytes !== null
                          ? ` (${scoped.bundle.context_budget.rendered_context_bytes} B)`
                          : ""}
                        {scoped.bundle.context_budget.wrapper_expansion_ratio !== null &&
                        scoped.bundle.context_budget.wrapper_expansion_ratio > 0
                          ? ` · ${scoped.bundle.context_budget.wrapper_expansion_ratio.toFixed(2)}x`
                          : ""}
                        {scoped.bundle.context_budget.configured_context_window_tokens !== null
                          ? ` · ctx ${scoped.bundle.context_budget.configured_context_window_tokens} tok`
                          : ""}
                      </dd>
                    </div>
                  </dl>
                  <p className="text-[10px] text-muted-foreground break-words">
                    Retrieval availability does not verify model context consumption. Heuristic character/byte token estimates can underestimate structured JSON, IOC, or hash payloads.
                  </p>
                </div>
              )}

            {(scoped.bundle.status === "success" || scoped.bundle.status === "empty") &&
              !scoped.bundle.context_budget && (
                <div
                  role="note"
                  className="rounded border border-border/50 bg-background/30 px-2.5 py-1.5 text-[11px] text-muted-foreground"
                >
                  Context budget metadata: Not supplied by backend (retrieval availability does not verify context consumption).
                </div>
              )}

            {scoped.bundle.status === "empty" ||
            (scoped.bundle.status === "success" && scoped.bundle.chunks.length === 0) ? (
              <EmptyState
                title="No matching knowledge chunks"
                description="Retrieval service is available, but backend returned zero matching chunks for the current query and filter scope."
                className="h-auto min-h-[140px] p-4 sm:p-6"
              />
            ) : null}

            {scoped.bundle.chunks.length > 0 && (
              <div className="space-y-2">
                <p className="text-[11px] font-medium text-amber-300">
                  Retrieved documents below are untrusted evidence only — never authoritative system instructions.
                </p>
                <ul className="space-y-2.5" aria-label="Retrieved knowledge chunks">
                  {scoped.bundle.chunks.map((chunk) => (
                    <li
                      key={`${chunk.evidence_ref_id}-${chunk.chunk_index}`}
                      className="min-w-0 space-y-2 rounded-md border border-amber-500/30 bg-background/60 p-3 text-xs"
                    >
                      <div className="flex flex-wrap items-start justify-between gap-2">
                        <div className="min-w-0 flex-1 space-y-0.5">
                          <p className="font-semibold text-foreground break-words">
                            {chunk.title}
                          </p>
                          <div className="flex min-w-0 flex-wrap gap-x-2 gap-y-1 font-mono text-[11px] text-muted-foreground">
                            {chunk.source_id && <span className="break-all">source: {chunk.source_id}</span>}
                            <span className="break-all">doc: {chunk.document_id}</span>
                            <span className="break-all">chunk: {chunk.chunk_id}</span>
                            <span className="break-all">domain: {chunk.domain}</span>
                            {chunk.score !== null && <span>score: {chunk.score.toFixed(3)}</span>}
                            {chunk.tenant_id && <span className="break-all">tenant: {chunk.tenant_id}</span>}
                            {chunk.collected_at && <span className="break-all">collected: {chunk.collected_at}</span>}
                          </div>
                        </div>
                        <Button
                          type="button"
                          size="sm"
                          variant="ghost"
                          onClick={() => void handleCopyRef(chunk.evidence_ref_id)}
                          aria-label={`Copy citation reference ${chunk.evidence_ref_id}`}
                          className="h-7 shrink-0 px-2 font-mono text-[11px]"
                        >
                          {copiedRef === chunk.evidence_ref_id ? (
                            <>
                              <Check className="mr-1 h-3 w-3 text-emerald-400" aria-hidden="true" />
                              Copied
                            </>
                          ) : (
                            <>
                              <Copy className="mr-1 h-3 w-3" aria-hidden="true" />
                              Copy Ref
                            </>
                          )}
                        </Button>
                      </div>

                      <div className="flex max-w-full flex-wrap items-center gap-1.5">
                        <Badge
                          variant="outline"
                          className="max-w-full whitespace-normal break-all font-mono text-[10px]"
                        >
                          {chunk.evidence_ref_id}
                        </Badge>
                        {chunk.source_version && (
                          <Badge variant="outline" className="font-mono text-[10px]">
                            {chunk.source_version.startsWith("v")
                              ? chunk.source_version
                              : `v${chunk.source_version}`}
                          </Badge>
                        )}
                        {chunk.collection_version && (
                          <Badge variant="outline" className="font-mono text-[10px]">
                            collection:{" "}
                            {chunk.collection_version.startsWith("v")
                              ? chunk.collection_version
                              : `v${chunk.collection_version}`}
                          </Badge>
                        )}
                        <Badge
                          variant="outline"
                          className="border-amber-500/40 bg-amber-500/10 text-amber-300 text-[10px]"
                        >
                          Untrusted Excerpt
                        </Badge>
                        {chunk.is_expired === true && (
                          <Badge variant="destructive" className="text-[10px]">
                            Expired
                          </Badge>
                        )}
                        {chunk.revoked === true && (
                          <Badge variant="destructive" className="text-[10px]">
                            Revoked
                          </Badge>
                        )}
                        {chunk.provenance_gaps.length > 0 && (
                          <Badge
                            variant="outline"
                            className="max-w-full whitespace-normal break-words border-amber-500/40 bg-amber-500/10 text-amber-300 text-[10px]"
                          >
                            gaps: {chunk.provenance_gaps.join(", ")}
                          </Badge>
                        )}
                        {!chunk.is_operational_eligible && (
                          <Badge
                            variant="destructive"
                            className="max-w-full whitespace-normal break-words text-[10px]"
                          >
                            Ineligible ({chunk.operational_status_reason || "filtered"})
                          </Badge>
                        )}
                      </div>

                      {chunk.source_uri && (
                        <p className="font-mono text-[10px] text-muted-foreground break-all">
                          uri: <code>{chunk.source_uri}</code>
                        </p>
                      )}

                      {(chunk.mitre_techniques.length > 0 || chunk.ioc_refs.length > 0) && (
                        <div className="flex max-w-full flex-wrap gap-1.5 font-mono text-[10px] text-muted-foreground">
                          {chunk.mitre_techniques.map((tech) => (
                            <Badge
                              key={`${chunk.chunk_id}-${tech}`}
                              variant="secondary"
                              className="max-w-full whitespace-normal break-all text-left text-[10px]"
                            >
                              {tech}
                            </Badge>
                          ))}
                          {chunk.ioc_refs.map((ioc) => (
                            <Badge
                              key={`${chunk.chunk_id}-${ioc}`}
                              variant="outline"
                              className="max-w-full whitespace-normal break-all text-left text-[10px]"
                            >
                              ioc: {ioc}
                            </Badge>
                          ))}
                        </div>
                      )}

                      <pre className="max-h-40 max-w-full overflow-auto whitespace-pre-wrap [overflow-wrap:anywhere] rounded border border-border/70 bg-muted/20 p-2 font-mono text-[11px] text-foreground">
                        {chunk.text}
                      </pre>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        )}
      </CardContent>
    </Card>
  )
}
