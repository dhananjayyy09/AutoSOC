"use client"

import * as React from "react"
import Link from "next/link"
import {
  AlertTriangle,
  BookOpen,
  ChevronLeft,
  ChevronRight,
  Clock,
  FilterX,
  Search,
  Shield,
} from "lucide-react"
import { PageContainer } from "@/components/layout/page-container"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { EmptyState } from "@/components/ui/empty-state"
import { ErrorState } from "@/components/ui/error-state"
import { LoadingState } from "@/components/ui/loading-state"
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table"
import { useAuth } from "@/features/auth"
import { ProvenanceLifecycleBadges } from "@/features/threat-intelligence/provenance-badges"
import {
  classifyContextualApiFailure,
  type ClassifiedApiError,
} from "@/hooks/error-classification"
import {
  ApiError,
  DEFAULT_RECENT_EVENTS_LIMIT,
  MAX_SEARCH_LENGTH,
  VALID_KNOWLEDGE_DOMAINS,
  fetchKnowledgeDocumentByIdProvisional,
  fetchKnowledgeStatusProvisional,
  hasUnsafeControlChars,
  queryKnowledgeDocumentsProvisional,
  validateKnowledgeDocumentQueryParams,
} from "@/lib/api"
import {
  buildKnowledgeHref,
  buildMitreHref,
  buildReturnToLabel,
  buildThreatIntelHref,
  parseKnowledgeUrlState,
  validateSafeInternalReturnPath,
  type KnowledgeUrlState,
} from "@/navigation/phase3-navigation"
import type {
  AuthSessionStatus,
  KnowledgeDocumentRecord,
  KnowledgeDocumentSortField,
  KnowledgeDocumentsListResult,
  KnowledgeDomain,
  KnowledgeStatusResult,
} from "@/types"
import { EmbeddingProviderDiagnosticsPanel } from "./embedding-provider-diagnostics-panel"
import { KnowledgeDocumentDetailPanel } from "./knowledge-document-detail-panel"
import { KnowledgeRetrievalPanel } from "./knowledge-retrieval-panel"
import { KnowledgeStatusPanel } from "./knowledge-status-panel"

interface KnowledgeApiFailure {
  classified: ClassifiedApiError
  httpStatus: number | null
}

interface KnowledgeFilterState {
  domain: "" | KnowledgeDomain
  source_id: string
  mitre_technique: string
  mitre_tactic: string
  ioc_ref: string
  search: string
  exclude_expired: boolean
  exclude_revoked: boolean
  exclude_untrusted: boolean
  sort_by: "" | KnowledgeDocumentSortField
  sort_order: "asc" | "desc"
  limit: number
  offset: number
}

const KNOWLEDGE_SORT_OPTIONS: ReadonlyArray<{ value: KnowledgeDocumentSortField; label: string }> = [
  { value: "collected_at", label: "Collected At" },
  { value: "ingested_at", label: "Ingested At" },
  { value: "title", label: "Title" },
  { value: "domain", label: "Domain" },
  { value: "total_chunks", label: "Total Chunks" },
]

const DOMAIN_OPTIONS: Array<{ value: KnowledgeDomain; label: string }> = [
  { value: "threat_playbook", label: "Threat Playbook" },
  { value: "mitre_attack", label: "MITRE ATT&CK" },
  { value: "ioc_context", label: "IOC Context" },
  { value: "incident_postmortem", label: "Incident Postmortem" },
  { value: "detection_guidance", label: "Detection Guidance" },
  { value: "vendor_advisory", label: "Vendor Advisory" },
]

export interface KnowledgeExplorerDashboardProps {
  initialUrlState?: KnowledgeUrlState
  urlQueryKey?: string
  onUrlPathSync?: (nextHref: string) => void
  authStatusOverride?: AuthSessionStatus
}

export function KnowledgeExplorerDashboard({
  initialUrlState,
  urlQueryKey,
  onUrlPathSync,
  authStatusOverride,
}: KnowledgeExplorerDashboardProps = {}) {
  const auth = useAuth()
  const effectiveAuthStatus: AuthSessionStatus = authStatusOverride ?? auth.status
  const effectiveUser = authStatusOverride && authStatusOverride !== "authenticated" ? null : auth.user
  const identityScopeKey = `${effectiveAuthStatus}:${effectiveUser?.user_id ?? ""}:${effectiveUser?.tenant_id ?? ""}`
  const safeReturnTo = validateSafeInternalReturnPath(initialUrlState?.returnTo ?? null)

  const initialFilters = React.useMemo<KnowledgeFilterState>(
    () => ({
      domain: initialUrlState?.domain ?? "",
      source_id: initialUrlState?.source_id ?? "",
      mitre_technique: initialUrlState?.mitre_technique ?? "",
      mitre_tactic: initialUrlState?.mitre_tactic ?? "",
      ioc_ref: initialUrlState?.ioc_ref ?? "",
      search: initialUrlState?.search ?? "",
      exclude_expired: initialUrlState?.exclude_expired ?? true,
      exclude_revoked: initialUrlState?.exclude_revoked ?? true,
      exclude_untrusted: initialUrlState?.exclude_untrusted ?? false,
      sort_by: initialUrlState?.sort_by || "collected_at",
      sort_order: initialUrlState?.sort_order ?? "desc",
      limit: initialUrlState?.limit ?? DEFAULT_RECENT_EVENTS_LIMIT,
      offset: initialUrlState?.offset ?? 0,
    }),
    [initialUrlState]
  )

  const [statusResult, setStatusResult] = React.useState<KnowledgeStatusResult | null>(null)
  const [isLoadingStatus, setIsLoadingStatus] = React.useState(true)
  const [statusError, setStatusError] = React.useState<KnowledgeApiFailure | null>(null)
  const [statusTick, setStatusTick] = React.useState(0)

  const [filters, setFilters] = React.useState<KnowledgeFilterState>(() => initialFilters)
  const [sourceIdInput, setSourceIdInput] = React.useState(() => initialFilters.source_id)
  const [mitreTechInput, setMitreTechInput] = React.useState(() => initialFilters.mitre_technique)
  const [iocRefInput, setIocRefInput] = React.useState(() => initialFilters.ioc_ref)
  const [searchInput, setSearchInput] = React.useState(() => initialFilters.search)
  const [validationError, setValidationError] = React.useState<string | null>(null)

  const [documentsResult, setDocumentsResult] =
    React.useState<KnowledgeDocumentsListResult | null>(null)
  const [isLoadingDocuments, setIsLoadingDocuments] = React.useState(true)
  const [documentsError, setDocumentsError] = React.useState<KnowledgeApiFailure | null>(null)
  const [documentsTick, setDocumentsTick] = React.useState(0)

  const [detailTick, setDetailTick] = React.useState(0)
  const [requestedDocumentId, setRequestedDocumentId] = React.useState<string | null>(
    () => initialUrlState?.documentId ?? null
  )
  const [selectedDocument, setSelectedDocument] = React.useState<KnowledgeDocumentRecord | null>(
    null
  )
  const [detailLookup, setDetailLookup] = React.useState<{
    id: string
    status: "loading" | "done"
    document: KnowledgeDocumentRecord | null
    error: string | null
    missingOrUnmounted: boolean
  } | null>(null)

  const listContainerRef = React.useRef<HTMLDivElement | null>(null)
  const restoreFocusKeyRef = React.useRef<string | null>(null)
  const shouldRestoreFocusRef = React.useRef(false)
  const isMountedRef = React.useRef(true)
  const resolvedDetailKeyRef = React.useRef<string | null>(null)
  const detailReqSeqRef = React.useRef(0)
  const latestRequestedDocIdRef = React.useRef<string | null>(requestedDocumentId)

  React.useEffect(() => {
    latestRequestedDocIdRef.current = requestedDocumentId
  }, [requestedDocumentId])

  React.useEffect(() => {
    isMountedRef.current = true
    return () => {
      isMountedRef.current = false
    }
  }, [])

  const suppressPostLogoutFetchRef = React.useRef(false)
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

    if (effectiveAuthStatus === "authenticated" && nextUserId !== null) {
      suppressPostLogoutFetchRef.current = false
    } else if (loggedOut) {
      suppressPostLogoutFetchRef.current = true
    }

    if (loggedOut || (switchedIdentity && (prev.userId !== null || nextUserId !== null))) {
      resolvedDetailKeyRef.current = null
      detailReqSeqRef.current += 1
      setStatusResult(null)
      setStatusError(null)
      setDocumentsResult(null)
      setDocumentsError(null)
      setSelectedDocument(null)
      setDetailLookup(null)
    }
  }, [effectiveAuthStatus, effectiveUser?.user_id, effectiveUser?.tenant_id])

  const matchedLoadedDocument = React.useMemo(
    () =>
      requestedDocumentId
        ? documentsResult?.items.find((doc) => doc.document_id === requestedDocumentId) ?? null
        : null,
    [requestedDocumentId, documentsResult]
  )

  const effectiveSelectedDocument = React.useMemo(() => {
    if (selectedDocument && (!requestedDocumentId || selectedDocument.document_id === requestedDocumentId)) {
      return selectedDocument
    }
    if (matchedLoadedDocument) return matchedLoadedDocument
    if (requestedDocumentId && detailLookup?.id === requestedDocumentId && detailLookup.document) {
      return detailLookup.document
    }
    return null
  }, [selectedDocument, requestedDocumentId, matchedLoadedDocument, detailLookup])

  const isLoadingDetail = Boolean(
    requestedDocumentId &&
      !effectiveSelectedDocument &&
      (detailLookup?.id !== requestedDocumentId || detailLookup?.status === "loading")
  )
  const detailError =
    requestedDocumentId && detailLookup?.id === requestedDocumentId ? detailLookup.error : null
  const detailNotMountedNotice =
    requestedDocumentId && detailLookup?.id === requestedDocumentId && detailLookup.missingOrUnmounted
      ? documentsResult?.supported
        ? `Knowledge document "${requestedDocumentId}" was not found or returned HTTP 404.`
        : `Knowledge document detail endpoint (/api/v1/knowledge/documents/${requestedDocumentId}) returned HTTP 404 (not mounted yet).`
      : null

  const currentContextHref = React.useMemo(
    () =>
      buildKnowledgeHref({
        documentId: effectiveSelectedDocument?.document_id ?? requestedDocumentId,
        domain: filters.domain || null,
        sourceId: filters.source_id || null,
        mitreTechnique: filters.mitre_technique || null,
        mitreTactic: filters.mitre_tactic || null,
        iocRef: filters.ioc_ref || null,
        search: filters.search || null,
        excludeExpired: filters.exclude_expired,
        excludeRevoked: filters.exclude_revoked,
        excludeUntrusted: filters.exclude_untrusted ? true : null,
        sortBy: filters.sort_by || null,
        sortOrder: filters.sort_order,
        limit: filters.limit,
        offset: filters.offset,
      }),
    [effectiveSelectedDocument?.document_id, requestedDocumentId, filters]
  )

  React.useEffect(() => {
    if (!onUrlPathSync) return
    const nextHref = buildKnowledgeHref({
      documentId: effectiveSelectedDocument?.document_id ?? requestedDocumentId,
      domain: filters.domain || null,
      sourceId: filters.source_id || null,
      mitreTechnique: filters.mitre_technique || null,
      mitreTactic: filters.mitre_tactic || null,
      iocRef: filters.ioc_ref || null,
      search: filters.search || null,
      excludeExpired: filters.exclude_expired,
      excludeRevoked: filters.exclude_revoked,
      excludeUntrusted: filters.exclude_untrusted ? true : null,
      sortBy: filters.sort_by || null,
      sortOrder: filters.sort_order,
      limit: filters.limit,
      offset: filters.offset,
      returnTo: safeReturnTo,
    })
    onUrlPathSync(nextHref)
  }, [onUrlPathSync, effectiveSelectedDocument?.document_id, requestedDocumentId, filters, safeReturnTo])

  React.useEffect(() => {
    if (typeof window === "undefined" || !urlQueryKey) return
    const handlePopState = () => {
      const parsed = parseKnowledgeUrlState(new URLSearchParams(window.location.search))
      setFilters({
        domain: parsed.domain,
        source_id: parsed.source_id,
        mitre_technique: parsed.mitre_technique,
        mitre_tactic: parsed.mitre_tactic,
        ioc_ref: parsed.ioc_ref,
        search: parsed.search,
        exclude_expired: parsed.exclude_expired,
        exclude_revoked: parsed.exclude_revoked,
        exclude_untrusted: parsed.exclude_untrusted,
        sort_by: parsed.sort_by || "collected_at",
        sort_order: parsed.sort_order,
        limit: parsed.limit,
        offset: parsed.offset,
      })
      setSourceIdInput(parsed.source_id)
      setMitreTechInput(parsed.mitre_technique)
      setIocRefInput(parsed.ioc_ref)
      setSearchInput(parsed.search)
      if (parsed.documentId !== latestRequestedDocIdRef.current) {
        resolvedDetailKeyRef.current = null
        detailReqSeqRef.current += 1
        setSelectedDocument(null)
        setDetailLookup(null)
      }
      setRequestedDocumentId(parsed.documentId)
    }
    window.addEventListener("popstate", handlePopState)
    return () => window.removeEventListener("popstate", handlePopState)
  }, [urlQueryKey])

  React.useEffect(() => {
    if (effectiveAuthStatus === "unauthenticated" && suppressPostLogoutFetchRef.current) {
      return
    }
    const controller = new AbortController()
    fetchKnowledgeStatusProvisional({ signal: controller.signal })
      .then((res) => {
        if (controller.signal.aborted || !isMountedRef.current) return
        setStatusError(null)
        setStatusResult(res)
      })
      .catch((err) => {
        if (controller.signal.aborted || !isMountedRef.current) return
        setStatusError({
          classified: classifyContextualApiFailure(err, "resource"),
          httpStatus: err instanceof ApiError ? err.status : null,
        })
      })
      .finally(() => {
        if (!controller.signal.aborted && isMountedRef.current) {
          setIsLoadingStatus(false)
        }
      })
    return () => controller.abort()
  }, [statusTick, identityScopeKey, effectiveAuthStatus])

  React.useEffect(() => {
    if (effectiveAuthStatus === "unauthenticated" && suppressPostLogoutFetchRef.current) {
      return
    }
    const controller = new AbortController()
    queryKnowledgeDocumentsProvisional(
      {
        domain: filters.domain || undefined,
        source_id: filters.source_id || undefined,
        mitre_technique: filters.mitre_technique || undefined,
        mitre_tactic: filters.mitre_tactic || undefined,
        ioc_ref: filters.ioc_ref || undefined,
        search: filters.search || undefined,
        exclude_expired: filters.exclude_expired,
        exclude_revoked: filters.exclude_revoked,
        ...(filters.exclude_untrusted ? { exclude_untrusted: true } : {}),
        ...(filters.sort_by && filters.sort_by !== "collected_at"
          ? { sort_by: filters.sort_by }
          : {}),
        ...(filters.sort_order === "asc" ? { sort_order: "asc" } : {}),
        limit: filters.limit,
        offset: filters.offset,
      },
      { signal: controller.signal }
    )
      .then((res) => {
        if (controller.signal.aborted || !isMountedRef.current) return
        setDocumentsError(null)
        setDocumentsResult(res)
      })
      .catch((err) => {
        if (controller.signal.aborted || !isMountedRef.current) return
        setDocumentsError({
          classified: classifyContextualApiFailure(err, "resource"),
          httpStatus: err instanceof ApiError ? err.status : null,
        })
      })
      .finally(() => {
        if (!controller.signal.aborted && isMountedRef.current) {
          setIsLoadingDocuments(false)
        }
      })
    return () => controller.abort()
  }, [filters, documentsTick, identityScopeKey, effectiveAuthStatus])

  React.useEffect(() => {
    if (effectiveAuthStatus === "unauthenticated" && suppressPostLogoutFetchRef.current) {
      return
    }
    if (!requestedDocumentId) return
    if (
      selectedDocument?.document_id === requestedDocumentId ||
      matchedLoadedDocument?.document_id === requestedDocumentId
    ) {
      return
    }
    const lookupKey = `${requestedDocumentId}:${identityScopeKey}:${documentsTick}:${detailTick}`
    if (resolvedDetailKeyRef.current === lookupKey) {
      return
    }

    const seq = ++detailReqSeqRef.current
    const controller = new AbortController()
    fetchKnowledgeDocumentByIdProvisional(requestedDocumentId, { signal: controller.signal })
      .then((res) => {
        if (controller.signal.aborted || !isMountedRef.current || detailReqSeqRef.current !== seq) {
          return
        }
        resolvedDetailKeyRef.current = lookupKey
        if (!res.supported || !res.document) {
          setDetailLookup({
            id: requestedDocumentId,
            status: "done",
            document: null,
            error: null,
            missingOrUnmounted: true,
          })
          return
        }
        setDetailLookup({
          id: requestedDocumentId,
          status: "done",
          document: res.document,
          error: null,
          missingOrUnmounted: false,
        })
      })
      .catch((err) => {
        if (controller.signal.aborted || !isMountedRef.current || detailReqSeqRef.current !== seq) {
          return
        }
        resolvedDetailKeyRef.current = lookupKey
        setDetailLookup({
          id: requestedDocumentId,
          status: "done",
          document: null,
          error: classifyContextualApiFailure(err, "resource").userMessage,
          missingOrUnmounted: false,
        })
      })

    return () => controller.abort()
  }, [
    requestedDocumentId,
    selectedDocument?.document_id,
    matchedLoadedDocument?.document_id,
    documentsTick,
    detailTick,
    identityScopeKey,
    effectiveAuthStatus,
  ])

  const handleCloseDetail = () => {
    shouldRestoreFocusRef.current = true
    resolvedDetailKeyRef.current = null
    detailReqSeqRef.current += 1
    setRequestedDocumentId(null)
    setSelectedDocument(null)
    setDetailLookup(null)
  }

  React.useEffect(() => {
    if (effectiveSelectedDocument !== null || requestedDocumentId !== null || !shouldRestoreFocusRef.current) {
      return
    }
    shouldRestoreFocusRef.current = false
    const key = restoreFocusKeyRef.current
    if (!key) return
    const target = Array.from(
      listContainerRef.current?.querySelectorAll<HTMLButtonElement>("button[data-focus-restore-key]") ??
        []
    ).find((btn) => btn.dataset.focusRestoreKey === key)
    if (target) {
      target.focus()
    }
  }, [effectiveSelectedDocument, requestedDocumentId])

  const handleApplyFilters = (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault()
    if (
      hasUnsafeControlChars(searchInput) ||
      hasUnsafeControlChars(sourceIdInput) ||
      hasUnsafeControlChars(mitreTechInput) ||
      hasUnsafeControlChars(iocRefInput)
    ) {
      setValidationError("Filter fields must not contain control characters.")
      return
    }
    const validation = validateKnowledgeDocumentQueryParams({
      domain: filters.domain || undefined,
      source_id: sourceIdInput.trim() || undefined,
      mitre_technique: mitreTechInput.trim() || undefined,
      mitre_tactic: filters.mitre_tactic || undefined,
      ioc_ref: iocRefInput.trim() || undefined,
      search: searchInput.trim() || undefined,
      exclude_expired: filters.exclude_expired,
      exclude_revoked: filters.exclude_revoked,
      ...(filters.exclude_untrusted ? { exclude_untrusted: true } : {}),
      sort_by: filters.sort_by || undefined,
      sort_order: filters.sort_order,
      limit: filters.limit,
      offset: 0,
    })
    if (!validation.valid) {
      setValidationError(validation.errors[0] ?? "Invalid Knowledge query filters.")
      return
    }
    setValidationError(null)
    setIsLoadingDocuments(true)
    setFilters((prev) => ({
      ...prev,
      source_id: validation.sanitized.source_id ?? "",
      mitre_technique: validation.sanitized.mitre_technique ?? "",
      ioc_ref: validation.sanitized.ioc_ref ?? "",
      search: validation.sanitized.search ?? "",
      offset: 0,
    }))
  }

  const handleResetFilters = () => {
    setSourceIdInput("")
    setMitreTechInput("")
    setIocRefInput("")
    setSearchInput("")
    setValidationError(null)
    setIsLoadingDocuments(true)
    setFilters({
      domain: "",
      source_id: "",
      mitre_technique: "",
      mitre_tactic: "",
      ioc_ref: "",
      search: "",
      exclude_expired: true,
      exclude_revoked: true,
      exclude_untrusted: false,
      sort_by: "collected_at",
      sort_order: "desc",
      limit: DEFAULT_RECENT_EVENTS_LIMIT,
      offset: 0,
    })
  }

  const isDocumentsPending = Boolean(!documentsError && documentsResult && !documentsResult.supported)
  const documents = documentsResult?.items ?? []
  const invalidUrlParams = initialUrlState?.invalidParams ?? []

  return (
    <PageContainer
      title="Knowledge Base"
      description="Read-only curated knowledge documents, provenance lifecycle status, and Qdrant collection diagnostics."
    >
      <div ref={listContainerRef} className="space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border bg-muted/20 px-3 py-2 text-xs text-muted-foreground">
          <div className="flex flex-wrap items-center gap-3">
            <span>
              {effectiveAuthStatus === "authenticated" && auth.user
                ? `Signed in as ${auth.user.role.replace(/_/g, " ")} · Read-only knowledge view`
                : effectiveAuthStatus === "unmounted"
                  ? "Auth endpoints unmounted · Read-only knowledge diagnostics view"
                  : "Read-only Knowledge Base explorer"}
            </span>
            {safeReturnTo && (
              <Link
                href={safeReturnTo}
                className="font-medium text-primary underline-offset-4 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              >
                {buildReturnToLabel(safeReturnTo)}
              </Link>
            )}
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <Link
              href={buildThreatIntelHref({
                sourceId: filters.source_id || null,
                mitreTechnique: filters.mitre_technique || null,
                returnTo: currentContextHref,
              })}
              className="font-medium text-primary underline-offset-4 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              Threat Intelligence
            </Link>
            <Link
              href={buildMitreHref({
                techniqueId: filters.mitre_technique || null,
                tactic: filters.mitre_tactic || null,
                returnTo: currentContextHref,
              })}
              className="font-medium text-primary underline-offset-4 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              MITRE ATT&amp;CK
            </Link>
          </div>
        </div>

        {invalidUrlParams.length > 0 && (
          <div
            role="alert"
            className="rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-200"
          >
            Ignored invalid URL query parameters: {invalidUrlParams.join(", ")}.
          </div>
        )}

        <KnowledgeStatusPanel
          statusResult={statusResult}
          isLoading={isLoadingStatus}
          error={statusError}
          onRetry={() => {
            setIsLoadingStatus(true)
            setStatusError(null)
            setStatusTick((n) => n + 1)
          }}
        />

        <EmbeddingProviderDiagnosticsPanel
          statusResult={statusResult}
          isLoading={isLoadingStatus}
          error={statusError}
          onRetry={() => {
            setIsLoadingStatus(true)
            setStatusError(null)
            setStatusTick((n) => n + 1)
          }}
        />

        {effectiveSelectedDocument || requestedDocumentId ? (
          <KnowledgeDocumentDetailPanel
            document={effectiveSelectedDocument}
            requestedDocumentId={requestedDocumentId}
            onBack={handleCloseDetail}
            onFilterBySourceId={(sourceId) => {
              shouldRestoreFocusRef.current = false
              setRequestedDocumentId(null)
              setSelectedDocument(null)
              setDetailLookup(null)
              setSourceIdInput(sourceId)
              setIsLoadingDocuments(true)
              setFilters((prev) => ({ ...prev, source_id: sourceId, offset: 0 }))
            }}
            onRetry={() => {
              resolvedDetailKeyRef.current = null
              setDetailLookup((prev) =>
                requestedDocumentId
                  ? {
                      id: requestedDocumentId,
                      status: "loading",
                      document: prev?.document ?? null,
                      error: null,
                      missingOrUnmounted: false,
                    }
                  : null
              )
              setDetailTick((n) => n + 1)
            }}
            returnTo={safeReturnTo}
            currentContextHref={currentContextHref}
            isLoadingDetail={isLoadingDetail}
            detailError={detailError}
            detailNotMountedNotice={detailNotMountedNotice}
          />
        ) : null}

        <div
          hidden={Boolean(effectiveSelectedDocument || requestedDocumentId)}
          className={effectiveSelectedDocument || requestedDocumentId ? "hidden" : "space-y-6"}
        >
          <Card aria-label="Curated knowledge documents explorer">
            <CardHeader>
              <CardTitle className="flex flex-wrap items-center gap-2 text-base">
                <BookOpen className="h-4 w-4 text-primary" aria-hidden="true" />
                <span>Knowledge Documents &amp; Curated Advisories</span>
                {isDocumentsPending && (
                  <Badge
                    variant="outline"
                    className="border-amber-500/40 bg-amber-500/10 text-[11px] text-amber-300"
                  >
                    Week 8 Endpoint Pending
                  </Badge>
                )}
                {documentsResult?.supported && (
                  <Badge
                    variant="outline"
                    className="border-emerald-500/40 bg-emerald-500/10 text-[11px] text-emerald-300"
                  >
                    Live Knowledge API
                  </Badge>
                )}
              </CardTitle>
              <CardDescription>
                Inspect curated advisories, MITRE ATT&amp;CK mappings, IOC references, trust
                classifications, and operational eligibility without mutating store contents.
              </CardDescription>
            </CardHeader>

            <CardContent className="space-y-4">
              <form
                onSubmit={handleApplyFilters}
                className="flex flex-wrap items-end gap-3 rounded-md border bg-muted/20 p-3"
                aria-label="Filter knowledge documents"
              >
                <label className="w-40 space-y-1 text-xs">
                  <span className="font-medium text-muted-foreground">Domain</span>
                  <select
                    aria-label="Knowledge domain"
                    value={filters.domain}
                    onChange={(e) => {
                      const val = e.target.value
                      setIsLoadingDocuments(true)
                      setFilters((prev) => ({
                        ...prev,
                        domain: VALID_KNOWLEDGE_DOMAINS.has(val as KnowledgeDomain)
                          ? (val as KnowledgeDomain)
                          : "",
                        offset: 0,
                      }))
                    }}
                    className="h-9 w-full rounded-md border border-input bg-background px-2 text-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                  >
                    <option value="">Any Stored Domain (Unfiltered)</option>
                    {DOMAIN_OPTIONS.map((opt) => (
                      <option key={opt.value} value={opt.value}>
                        {opt.label}
                      </option>
                    ))}
                  </select>
                </label>

                <label className="w-40 space-y-1 text-xs">
                  <span className="font-medium text-muted-foreground">Source ID</span>
                  <input
                    type="text"
                    value={sourceIdInput}
                    onChange={(e) => setSourceIdInput(e.target.value.slice(0, 64))}
                    placeholder="e.g. cisa-kev"
                    aria-label="Filter by source identifier"
                    className="h-9 w-full rounded-md border border-input bg-background px-2.5 font-mono text-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                  />
                </label>

                <label className="w-36 space-y-1 text-xs">
                  <span className="font-medium text-muted-foreground">MITRE Technique</span>
                  <input
                    type="text"
                    value={mitreTechInput}
                    onChange={(e) => setMitreTechInput(e.target.value.slice(0, 16))}
                    placeholder="e.g. T1059.001"
                    aria-label="Filter by MITRE technique ID"
                    className="h-9 w-full rounded-md border border-input bg-background px-2.5 font-mono text-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                  />
                </label>

                <label className="w-40 space-y-1 text-xs">
                  <span className="font-medium text-muted-foreground">IOC Ref</span>
                  <input
                    type="text"
                    value={iocRefInput}
                    onChange={(e) => setIocRefInput(e.target.value.slice(0, MAX_SEARCH_LENGTH))}
                    placeholder="IP, domain, hash..."
                    aria-label="Filter by IOC reference"
                    className="h-9 w-full rounded-md border border-input bg-background px-2.5 font-mono text-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                  />
                </label>

                <label className="min-w-[180px] flex-1 space-y-1 text-xs">
                  <span className="font-medium text-muted-foreground">Search</span>
                  <div className="relative">
                    <Search
                      className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-muted-foreground"
                      aria-hidden="true"
                    />
                    <input
                      type="search"
                      value={searchInput}
                      onChange={(e) =>
                        setSearchInput(e.target.value.slice(0, MAX_SEARCH_LENGTH))
                      }
                      placeholder="Title, summary, advisory ID..."
                      aria-label="Search knowledge documents"
                      className="h-9 w-full rounded-md border border-input bg-background pl-8 pr-3 text-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                    />
                  </div>
                </label>

                <label className="flex h-9 cursor-pointer items-center gap-2 rounded-md border border-input bg-background px-2.5 text-xs">
                  <input
                    type="checkbox"
                    checked={filters.exclude_expired}
                    onChange={(e) => {
                      setIsLoadingDocuments(true)
                      setFilters((prev) => ({
                        ...prev,
                        exclude_expired: e.target.checked,
                        offset: 0,
                      }))
                    }}
                    aria-label="Exclude expired knowledge documents"
                    className="h-3.5 w-3.5"
                  />
                  <span>Exclude Expired</span>
                </label>

                <label className="flex h-9 cursor-pointer items-center gap-2 rounded-md border border-input bg-background px-2.5 text-xs">
                  <input
                    type="checkbox"
                    checked={filters.exclude_revoked}
                    onChange={(e) => {
                      setIsLoadingDocuments(true)
                      setFilters((prev) => ({
                        ...prev,
                        exclude_revoked: e.target.checked,
                        offset: 0,
                      }))
                    }}
                    aria-label="Exclude revoked knowledge documents"
                    className="h-3.5 w-3.5"
                  />
                  <span>Exclude Revoked</span>
                </label>

                <label className="flex h-9 cursor-pointer items-center gap-2 rounded-md border border-input bg-background px-2.5 text-xs">
                  <input
                    type="checkbox"
                    checked={filters.exclude_untrusted}
                    onChange={(e) => {
                      setIsLoadingDocuments(true)
                      setFilters((prev) => ({
                        ...prev,
                        exclude_untrusted: e.target.checked,
                        offset: 0,
                      }))
                    }}
                    aria-label="Exclude untrusted knowledge documents"
                    className="h-3.5 w-3.5"
                  />
                  <span>Exclude Untrusted</span>
                </label>

                <label className="w-36 space-y-1 text-xs">
                  <span className="font-medium text-muted-foreground">Sort By</span>
                  <select
                    aria-label="Sort knowledge documents by field"
                    value={filters.sort_by}
                    onChange={(e) => {
                      setIsLoadingDocuments(true)
                      setFilters((prev) => ({
                        ...prev,
                        sort_by: e.target.value as "" | KnowledgeDocumentSortField,
                        offset: 0,
                      }))
                    }}
                    className="h-9 w-full rounded-md border border-input bg-background px-2 text-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                  >
                    {KNOWLEDGE_SORT_OPTIONS.map((opt) => (
                      <option key={opt.value} value={opt.value}>
                        {opt.label}
                      </option>
                    ))}
                  </select>
                </label>

                <label className="w-32 space-y-1 text-xs">
                  <span className="font-medium text-muted-foreground">Order</span>
                  <select
                    aria-label="Knowledge sort order"
                    value={filters.sort_order}
                    onChange={(e) => {
                      setIsLoadingDocuments(true)
                      setFilters((prev) => ({
                        ...prev,
                        sort_order: e.target.value === "asc" ? "asc" : "desc",
                        offset: 0,
                      }))
                    }}
                    className="h-9 w-full rounded-md border border-input bg-background px-2 text-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                  >
                    <option value="desc">Newest First</option>
                    <option value="asc">Oldest First</option>
                  </select>
                </label>

                <Button type="submit" size="sm" className="h-9">
                  Apply
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  className="h-9"
                  onClick={handleResetFilters}
                >
                  <FilterX className="mr-1 h-3.5 w-3.5" aria-hidden="true" />
                  Reset
                </Button>

                {validationError && (
                  <p role="alert" className="w-full text-xs text-red-400">
                    {validationError}
                  </p>
                )}
              </form>

              {documentsError && (
                <div className="space-y-2">
                  <ErrorState
                    title="Unable to load knowledge documents"
                    description={documentsError.classified.userMessage}
                    correlationId={documentsError.classified.correlationId}
                    onRetry={
                      documentsError.httpStatus === 401 ||
                      documentsError.httpStatus === 403 ||
                      documentsError.httpStatus === 429
                        ? undefined
                        : () => {
                            setIsLoadingDocuments(true)
                            setDocumentsError(null)
                            setDocumentsTick((n) => n + 1)
                          }
                    }
                  />
                  {(documentsError.httpStatus === 401 ||
                    documentsError.httpStatus === 403 ||
                    documentsError.httpStatus === 429) && (
                    <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                      {documentsError.httpStatus === 401 && (
                        <Link
                          href="/login"
                          className="inline-flex h-8 items-center rounded-md border border-input bg-background px-3 font-medium text-primary hover:bg-accent focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                        >
                          Sign In
                        </Link>
                      )}
                      {typeof documentsError.classified.retryAfterSeconds === "number" && (
                        <Badge variant="outline" className="font-mono text-[10px] text-amber-300">
                          Retry-After: {documentsError.classified.retryAfterSeconds}s
                        </Badge>
                      )}
                      <span>
                        Automatic retries disabled for HTTP {documentsError.httpStatus}.
                      </span>
                    </div>
                  )}
                </div>
              )}

              {isLoadingDocuments && !documentsResult && !documentsError && (
                <LoadingState
                  text="Loading knowledge documents from /api/v1/knowledge/documents..."
                  className="h-[150px]"
                />
              )}

              {isDocumentsPending && (
                <div
                  role="status"
                  aria-live="polite"
                  className="flex items-start gap-2.5 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2.5 text-xs text-amber-200"
                >
                  <Clock className="mt-0.5 h-4 w-4 shrink-0 text-amber-300" aria-hidden="true" />
                  <div className="space-y-1">
                    <p className="font-medium text-foreground">
                      Knowledge Documents Endpoint Not Mounted Yet (HTTP 404)
                    </p>
                    <p className="text-muted-foreground">
                      <code>GET /api/v1/knowledge/documents</code> is awaiting Week 8 backend route
                      mounting. Filter context in the URL remains preserved without displaying
                      fabricated knowledge articles.
                    </p>
                  </div>
                </div>
              )}

              {!isLoadingDocuments &&
                !documentsError &&
                documentsResult?.supported &&
                documents.length === 0 && (
                  <EmptyState
                    title="No knowledge documents matched"
                    description="No curated advisories or playbooks matched the current filters."
                    actionLabel="Reset Filters"
                    onAction={handleResetFilters}
                    className="h-[140px]"
                  />
                )}

              {!documentsError && documentsResult?.supported && documentsResult.truncated && (
                <div
                  role="status"
                  aria-live="polite"
                  className="flex items-start gap-2 rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-200"
                >
                  <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-300" aria-hidden="true" />
                  <div className="space-y-0.5">
                    <p className="font-medium text-foreground">
                      Bounded Diagnostic Window Reached
                      {documentsResult.diagnostic_code ? ` (${documentsResult.diagnostic_code})` : ""}
                    </p>
                    <p className="text-muted-foreground">
                      {documentsResult.diagnostic_message ??
                        "The backend returned a bounded subset of matching documents at its diagnostic safety cap without scanning the entire collection; refine filters to inspect narrower slices."}
                    </p>
                  </div>
                </div>
              )}

              {!documentsError && documentsResult?.supported && documents.length > 0 && (
                <>
                  <div className="overflow-x-auto">
                    <Table aria-label="Knowledge documents table">
                      <TableHeader>
                        <TableRow>
                          <TableHead>Document</TableHead>
                          <TableHead>Domain</TableHead>
                          <TableHead>Source</TableHead>
                          <TableHead>Lifecycle &amp; Trust</TableHead>
                          <TableHead>ATT&amp;CK / IOCs</TableHead>
                          <TableHead className="text-right">Detail</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {documents.map((doc) => (
                          <TableRow key={doc.document_id}>
                            <TableCell className="max-w-[280px] text-xs">
                              <div className="font-medium text-foreground">{doc.title}</div>
                              <div className="mt-0.5 truncate font-mono text-[11px] text-muted-foreground">
                                {doc.document_id}
                              </div>
                            </TableCell>
                            <TableCell>
                              <Badge variant="outline" className="font-mono text-[10px]">
                                {doc.domain}
                              </Badge>
                            </TableCell>
                            <TableCell className="text-xs">
                              <div className="font-medium text-foreground">
                                {doc.source_name ?? doc.source_id}
                              </div>
                              {doc.source_version && (
                                <div className="font-mono text-[11px] text-muted-foreground">
                                  v{doc.source_version}
                                </div>
                              )}
                            </TableCell>
                            <TableCell>
                              <ProvenanceLifecycleBadges
                                isExpired={doc.is_expired}
                                revoked={doc.revoked}
                                isUntrustedData={doc.is_untrusted_data}
                                isOperationalEligible={doc.is_operational_eligible}
                                operationalStatusReason={doc.operational_status_reason}
                                mode="knowledge"
                                showEligibility
                                compact
                              />
                            </TableCell>
                            <TableCell className="font-mono text-[11px] text-muted-foreground">
                              <div className="inline-flex items-center gap-1">
                                <Shield className="h-3 w-3" aria-hidden="true" />
                                <span>{doc.mitre_techniques.length} tech</span>
                              </div>
                              <div>{doc.ioc_refs.length} IOCs</div>
                            </TableCell>
                            <TableCell className="text-right">
                              <Button
                                type="button"
                                variant="outline"
                                size="sm"
                                data-focus-restore-key={doc.document_id}
                                onClick={() => {
                                  restoreFocusKeyRef.current = doc.document_id
                                  shouldRestoreFocusRef.current = false
                                  setRequestedDocumentId(doc.document_id)
                                  setSelectedDocument(doc)
                                }}
                              >
                                Inspect
                              </Button>
                            </TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  </div>

                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
                    <span>
                      Showing {documents.length} of {documentsResult.total} documents
                    </span>
                    <div className="flex items-center gap-2">
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        disabled={filters.offset === 0 || isLoadingDocuments}
                        onClick={() => {
                          setIsLoadingDocuments(true)
                          setFilters((prev) => ({
                            ...prev,
                            offset: Math.max(0, prev.offset - prev.limit),
                          }))
                        }}
                      >
                        <ChevronLeft className="mr-1 h-3.5 w-3.5" aria-hidden="true" />
                        Previous
                      </Button>
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        disabled={!documentsResult.has_more || isLoadingDocuments}
                        onClick={() => {
                          setIsLoadingDocuments(true)
                          setFilters((prev) => ({
                            ...prev,
                            offset: prev.offset + prev.limit,
                          }))
                        }}
                      >
                        Next
                        <ChevronRight className="ml-1 h-3.5 w-3.5" aria-hidden="true" />
                      </Button>
                    </div>
                  </div>
                </>
              )}
            </CardContent>
          </Card>

          <KnowledgeRetrievalPanel
            initialDomain={filters.domain}
            initialSourceId={filters.source_id}
            initialMitreTechnique={filters.mitre_technique}
            initialMitreTactic={filters.mitre_tactic}
            initialIocRef={filters.ioc_ref}
            initialExcludeExpired={filters.exclude_expired}
            initialExcludeRevoked={filters.exclude_revoked}
            initialExcludeUntrusted={filters.exclude_untrusted}
            statusEndpointSupported={statusResult?.supported ?? null}
            currentContextHref={currentContextHref}
            onInspectDocumentId={(docId, restoreKey) => {
              restoreFocusKeyRef.current = restoreKey ?? docId
              shouldRestoreFocusRef.current = false
              resolvedDetailKeyRef.current = null
              const preloaded = documentsResult?.items.find((d) => d.document_id === docId) ?? null
              setSelectedDocument(preloaded)
              setRequestedDocumentId(docId)
            }}
          />
        </div>
      </div>
    </PageContainer>
  )
}
