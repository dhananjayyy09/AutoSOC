"use client"

import * as React from "react"
import Link from "next/link"
import {
  ArrowLeft,
  BookOpen,
  BrainCircuit,
  ChevronLeft,
  ChevronRight,
  Clock,
  FilterX,
  RefreshCw,
  Search,
  ShieldAlert,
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
import { ThreatVerdictBadge } from "@/features/events/threat-intel-status-badge"
import { classifyContextualApiFailure, isAbortError, type ClassifiedApiError } from "@/hooks/error-classification"
import {
  DEFAULT_RECENT_EVENTS_LIMIT,
  MAX_SEARCH_LENGTH,
  ApiError,
  fetchThreatIntelIocByIdProvisional,
  fetchThreatIntelProvidersStatus,
  hasUnsafeControlChars,
  normalizeMitreTechniqueIdParam,
  queryEventEnrichments,
  queryThreatIntelIocsProvisional,
  queryThreatIntelSourcesProvisional,
  validateSafeExternalHttpUrl,
  validateThreatIntelIocQueryParams,
} from "@/lib/api"
import {
  buildKnowledgeHref,
  buildMitreHref,
  buildReturnToLabel,
  buildThreatIntelHref,
  extractSafeIocDeepLinkTarget,
  parseThreatIntelUrlState,
  type ThreatIntelUrlState,
} from "@/navigation/phase3-navigation"
import type {
  AuthSessionStatus,
  CanonicalEnrichmentStatus,
  EventEnrichmentListResult,
  EventEnrichmentRecord,
  ThreatIntelIocListResult,
  ThreatIntelIocRecord,
  ThreatIntelIocSortField,
  ThreatIntelProvidersStatusResult,
  ThreatIntelSourcesResult,
} from "@/types"
import {
  IocDetailPanel,
  type PersistedObservableDetailItem,
  type SelectedThreatIntelItem,
} from "./ioc-detail-panel"
import {
  KnowledgeSourceStatusPanel,
  type PanelApiFailure,
} from "./knowledge-source-status-panel"
import { ProvenanceLifecycleBadges } from "./provenance-badges"
import { SourceDetailPanel } from "./source-detail-panel"

interface IocFilterState {
  ioc_type: string
  source: string
  verdict: string
  mitre_technique: string
  search: string
  exclude_expired: boolean
  exclude_revoked: boolean
  exclude_untrusted: boolean
  sort_by: "" | ThreatIntelIocSortField
  sort_order: "asc" | "desc"
  limit: number
  offset: number
}

const DEFAULT_IOC_FILTERS: IocFilterState = {
  ioc_type: "",
  source: "",
  verdict: "",
  mitre_technique: "",
  search: "",
  exclude_expired: false,
  exclude_revoked: false,
  exclude_untrusted: false,
  sort_by: "last_seen",
  sort_order: "desc",
  limit: DEFAULT_RECENT_EVENTS_LIMIT,
  offset: 0,
}

const IOC_SORT_OPTIONS: ReadonlyArray<{ value: "" | ThreatIntelIocSortField; label: string }> = [
  { value: "last_seen", label: "Last Seen" },
  { value: "first_seen", label: "First Seen" },
  { value: "confidence", label: "Confidence" },
  { value: "severity", label: "Severity" },
  { value: "canonical_value", label: "Canonical IOC" },
  { value: "created_at", label: "Created At" },
]

const IOC_TYPE_OPTIONS: ReadonlyArray<{ value: string; label: string }> = [
  { value: "", label: "All IOC types" },
  { value: "ip", label: "IP Address" },
  { value: "domain", label: "Domain" },
  { value: "url", label: "URL" },
  { value: "file_hash", label: "File Hash" },
  { value: "email", label: "Email" },
  { value: "cve", label: "CVE" },
]

const IOC_VERDICT_OPTIONS: ReadonlyArray<{ value: string; label: string }> = [
  { value: "", label: "All verdicts" },
  { value: "malicious", label: "Malicious" },
  { value: "suspicious", label: "Suspicious" },
  { value: "benign", label: "Benign" },
  { value: "unknown", label: "Unknown" },
]

const ENRICHMENT_STATUS_OPTIONS: ReadonlyArray<{
  value: "" | CanonicalEnrichmentStatus
  label: string
}> = [
  { value: "", label: "All statuses" },
  { value: "enriched", label: "Enriched" },
  { value: "enriched_partial", label: "Enriched Partial" },
  { value: "no_observables", label: "No Observables" },
  { value: "skipped", label: "Skipped" },
  { value: "failed", label: "Failed" },
]

function projectPersistedObservables(
  records: EventEnrichmentRecord[]
): PersistedObservableDetailItem[] {
  const rows: PersistedObservableDetailItem[] = []
  for (const rec of records) {
    for (const obs of rec.observables) {
      const provObj =
        obs.provenance && typeof obs.provenance === "object" ? obs.provenance : null
      const sourceField =
        obs.source_field ||
        (provObj?.source_fields && provObj.source_fields.length > 0
          ? provObj.source_fields.join(", ")
          : null)
      const verdict = obs.verdict ?? null
      const safeConfidence =
        verdict?.toLowerCase() === "unknown"
          ? null
          : typeof obs.confidence === "number" &&
              Number.isFinite(obs.confidence) &&
              obs.confidence >= 0 &&
              obs.confidence <= 1
            ? obs.confidence
            : null
      rows.push({
        kind: "persisted_observable",
        event_id: rec.event_id,
        ingestion_id: rec.ingestion_id,
        enrichment_id: rec.enrichment_id,
        observable_type: obs.observable_type || "unknown",
        canonical_value: obs.normalized_value ?? obs.observable,
        original_value: obs.original_value ?? null,
        classification: obs.classification ?? null,
        verdict,
        confidence: safeConfidence,
        provider: obs.provider ?? rec.provider,
        source_field: sourceField,
        provenance_method: provObj?.method ?? null,
        evidence_summary: obs.evidence_summary ?? provObj?.evidence ?? null,
        lookup_status: obs.lookup_status ?? null,
        timestamp: obs.lookup_timestamp ?? obs.enriched_at ?? rec.enriched_at ?? rec.created_at,
        is_mock: obs.is_mock ?? null,
        live_lookup_performed: obs.live_lookup_performed ?? rec.live_lookup_performed,
        references: (obs.references ?? []).map((ref) => ({
          source_name: ref.source_name,
          reference_id: ref.reference_id ?? null,
          reference_url: validateSafeExternalHttpUrl(ref.reference_url),
        })),
      })
    }
  }
  return rows
}

function renderRoleSummaryText(status: AuthSessionStatus, role: string | null | undefined): string {
  if (status === "authenticated" && role) {
    return `Authenticated (${role.replace(/_/g, " ")}) · Read-only TI/IOC exploration`
  }
  if (status === "unmounted") {
    return "Authentication endpoints unmounted · Read-only open TI diagnostics mode"
  }
  return "Unauthenticated session · Read-only mode"
}

export interface ThreatIntelDashboardProps {
  authStatusOverride?: AuthSessionStatus
  initialUrlState?: ThreatIntelUrlState
  urlQueryKey?: string
  onUrlPathSync?: (nextHref: string) => void
}

export function ThreatIntelDashboard({
  authStatusOverride,
  initialUrlState,
  urlQueryKey,
  onUrlPathSync,
}: ThreatIntelDashboardProps = {}) {
  const auth = useAuth()
  const effectiveAuthStatus: AuthSessionStatus = authStatusOverride ?? auth.status
  const effectiveUser = authStatusOverride && authStatusOverride !== "authenticated" ? null : auth.user
  const identityScopeKey = `${effectiveAuthStatus}:${effectiveUser?.user_id ?? ""}:${effectiveUser?.tenant_id ?? ""}`
  const effectiveRole = effectiveUser?.role ?? null
  const safeReturnTo = initialUrlState?.returnTo ?? null

  const initialIocFilters = React.useMemo<IocFilterState>(
    () => ({
      ioc_type: initialUrlState?.ioc_type ?? "",
      source: initialUrlState?.source ?? "",
      verdict: initialUrlState?.verdict ?? "",
      mitre_technique: initialUrlState?.mitre_technique ?? "",
      search: initialUrlState?.search ?? "",
      exclude_expired: initialUrlState?.exclude_expired ?? false,
      exclude_revoked: initialUrlState?.exclude_revoked ?? false,
      exclude_untrusted: initialUrlState?.exclude_untrusted ?? false,
      sort_by: initialUrlState?.sort_by || "last_seen",
      sort_order: initialUrlState?.sort_order ?? "desc",
      limit: initialUrlState?.limit ?? DEFAULT_RECENT_EVENTS_LIMIT,
      offset: initialUrlState?.offset ?? 0,
    }),
    [initialUrlState]
  )

  const [providerStatusResult, setProviderStatusResult] =
    React.useState<ThreatIntelProvidersStatusResult | null>(null)
  const [isLoadingProviders, setIsLoadingProviders] = React.useState(true)
  const [providersError, setProvidersError] = React.useState<ClassifiedApiError | null>(null)
  const [providersTick, setProvidersTick] = React.useState(0)

  const [sourcesResult, setSourcesResult] = React.useState<ThreatIntelSourcesResult | null>(null)
  const [isLoadingSources, setIsLoadingSources] = React.useState(true)
  const [sourcesError, setSourcesError] = React.useState<PanelApiFailure | null>(null)
  const [sourcesTick, setSourcesTick] = React.useState(0)

  const [iocSearchInput, setIocSearchInput] = React.useState(() => initialIocFilters.search)
  const [iocSourceInput, setIocSourceInput] = React.useState(() => initialIocFilters.source)
  const [iocMitreInput, setIocMitreInput] = React.useState(() => initialIocFilters.mitre_technique)
  const [iocValidationError, setIocValidationError] = React.useState<string | null>(null)
  const [iocFilters, setIocFilters] = React.useState<IocFilterState>(() => initialIocFilters)
  const [iocsResult, setIocsResult] = React.useState<ThreatIntelIocListResult | null>(null)
  const [isLoadingIocs, setIsLoadingIocs] = React.useState(true)
  const [iocsError, setIocsError] = React.useState<PanelApiFailure | null>(null)
  const [iocsTick, setIocsTick] = React.useState(0)

  const [enrichmentStatusFilter, setEnrichmentStatusFilter] = React.useState<
    "" | CanonicalEnrichmentStatus
  >("")
  const [enrichmentOffset, setEnrichmentOffset] = React.useState(0)
  const [enrichmentsResult, setEnrichmentsResult] =
    React.useState<EventEnrichmentListResult | null>(null)
  const [isLoadingEnrichments, setIsLoadingEnrichments] = React.useState(true)
  const [enrichmentsError, setEnrichmentsError] = React.useState<PanelApiFailure | null>(null)
  const [enrichmentsTick, setEnrichmentsTick] = React.useState(0)

  const [selectedSourceId, setSelectedSourceId] = React.useState<string | null>(
    () => initialUrlState?.sourceId ?? null
  )
  const [requestedIocId, setRequestedIocId] = React.useState<string | null>(
    () => initialUrlState?.iocId ?? null
  )
  const [selectedItem, setSelectedItem] = React.useState<SelectedThreatIntelItem | null>(null)
  const [detailLookup, setDetailLookup] = React.useState<{
    iocId: string
    status: "loading" | "done"
    ioc: ThreatIntelIocRecord | null
    error: string | null
    notMountedNotice: string | null
  } | null>(null)

  const listContainerRef = React.useRef<HTMLDivElement | null>(null)
  const restoreFocusKeyRef = React.useRef<string | null>(null)
  const shouldRestoreFocusRef = React.useRef(false)
  const isMountedRef = React.useRef(true)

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
      setProviderStatusResult(null)
      setProvidersError(null)
      setSourcesResult(null)
      setSourcesError(null)
      setIocsResult(null)
      setIocsError(null)
      setEnrichmentsResult(null)
      setEnrichmentsError(null)
      setSelectedItem(null)
      setDetailLookup(null)
    }
  }, [effectiveAuthStatus, effectiveUser?.user_id, effectiveUser?.tenant_id])

  const effectiveSelectedItem = React.useMemo<SelectedThreatIntelItem | null>(() => {
    if (selectedItem) {
      if (selectedItem.kind === "persisted_observable") return selectedItem
      if (
        requestedIocId &&
        detailLookup?.iocId === requestedIocId &&
        detailLookup.ioc
      ) {
        return { kind: "ioc", ioc: detailLookup.ioc }
      }
      return selectedItem
    }
    if (requestedIocId && detailLookup?.iocId === requestedIocId && detailLookup.ioc) {
      return { kind: "ioc", ioc: detailLookup.ioc }
    }
    return null
  }, [selectedItem, requestedIocId, detailLookup])

  const isLoadingDetail = Boolean(
    requestedIocId &&
      ((detailLookup?.iocId === requestedIocId && detailLookup.status === "loading") ||
        (!selectedItem && detailLookup?.iocId !== requestedIocId))
  )
  const detailError =
    requestedIocId && detailLookup?.iocId === requestedIocId ? detailLookup.error : null
  const detailNotMountedNotice =
    requestedIocId && detailLookup?.iocId === requestedIocId
      ? detailLookup.notMountedNotice
      : null

  const currentContextHref = React.useMemo(
    () =>
      buildThreatIntelHref({
        iocId:
          effectiveSelectedItem?.kind === "ioc"
            ? effectiveSelectedItem.ioc.ioc_id
            : requestedIocId,
        sourceId: selectedSourceId,
        iocType: iocFilters.ioc_type || null,
        source: iocFilters.source || null,
        verdict: iocFilters.verdict || null,
        mitreTechnique: iocFilters.mitre_technique || null,
        search: iocFilters.search || null,
        excludeExpired: iocFilters.exclude_expired ? true : null,
        excludeRevoked: iocFilters.exclude_revoked ? true : null,
        excludeUntrusted: iocFilters.exclude_untrusted ? true : null,
        sortBy: iocFilters.sort_by,
        sortOrder: iocFilters.sort_order,
        limit: iocFilters.limit,
        offset: iocFilters.offset,
      }),
    [effectiveSelectedItem, requestedIocId, selectedSourceId, iocFilters]
  )

  React.useEffect(() => {
    if (!onUrlPathSync) return
    const nextHref = buildThreatIntelHref({
      iocId:
        effectiveSelectedItem?.kind === "ioc"
          ? effectiveSelectedItem.ioc.ioc_id
          : requestedIocId,
      sourceId: selectedSourceId,
      iocType: iocFilters.ioc_type || null,
      source: iocFilters.source || null,
      verdict: iocFilters.verdict || null,
      mitreTechnique: iocFilters.mitre_technique || null,
      search: iocFilters.search || null,
      excludeExpired: iocFilters.exclude_expired ? true : null,
      excludeRevoked: iocFilters.exclude_revoked ? true : null,
      excludeUntrusted: iocFilters.exclude_untrusted ? true : null,
      sortBy: iocFilters.sort_by,
      sortOrder: iocFilters.sort_order,
      limit: iocFilters.limit,
      offset: iocFilters.offset,
      returnTo: safeReturnTo,
    })
    onUrlPathSync(nextHref)
  }, [
    onUrlPathSync,
    effectiveSelectedItem,
    requestedIocId,
    selectedSourceId,
    iocFilters,
    safeReturnTo,
  ])

  React.useEffect(() => {
    if (typeof window === "undefined" || !urlQueryKey) return
    const handlePopState = () => {
      const parsed = parseThreatIntelUrlState(new URLSearchParams(window.location.search))
      setIocFilters({
        ioc_type: parsed.ioc_type,
        source: parsed.source,
        verdict: parsed.verdict,
        mitre_technique: parsed.mitre_technique,
        search: parsed.search,
        exclude_expired: parsed.exclude_expired,
        exclude_revoked: parsed.exclude_revoked,
        exclude_untrusted: parsed.exclude_untrusted,
        sort_by: parsed.sort_by || "last_seen",
        sort_order: parsed.sort_order,
        limit: parsed.limit,
        offset: parsed.offset,
      })
      setIocSearchInput(parsed.search)
      setIocSourceInput(parsed.source)
      setIocMitreInput(parsed.mitre_technique)
      setSelectedSourceId(parsed.sourceId)
      setRequestedIocId(parsed.iocId)
      if (!parsed.iocId) {
        setSelectedItem(null)
        setDetailLookup(null)
      }
    }
    window.addEventListener("popstate", handlePopState)
    return () => window.removeEventListener("popstate", handlePopState)
  }, [urlQueryKey])

  React.useEffect(() => {
    if (effectiveAuthStatus === "unauthenticated" && suppressPostLogoutFetchRef.current) {
      return
    }
    let cancelled = false
    fetchThreatIntelProvidersStatus()
      .then((res) => {
        if (cancelled || !isMountedRef.current) return
        setProvidersError(null)
        setProviderStatusResult(res)
      })
      .catch((err) => {
        if (cancelled || !isMountedRef.current) return
        setProvidersError(classifyContextualApiFailure(err, "resource"))
      })
      .finally(() => {
        if (!cancelled && isMountedRef.current) {
          setIsLoadingProviders(false)
        }
      })
    return () => {
      cancelled = true
    }
  }, [providersTick, identityScopeKey, effectiveAuthStatus])

  React.useEffect(() => {
    if (effectiveAuthStatus === "unauthenticated" && suppressPostLogoutFetchRef.current) {
      return
    }
    const controller = new AbortController()
    queryThreatIntelSourcesProvisional({ limit: 50 }, { signal: controller.signal })
      .then((res) => {
        if (controller.signal.aborted || !isMountedRef.current) return
        setSourcesError(null)
        setSourcesResult(res)
      })
      .catch((err) => {
        if (controller.signal.aborted || !isMountedRef.current) return
        setSourcesError({
          classified: classifyContextualApiFailure(err, "resource"),
          httpStatus: err instanceof ApiError ? err.status : null,
        })
      })
      .finally(() => {
        if (!controller.signal.aborted && isMountedRef.current) {
          setIsLoadingSources(false)
        }
      })
    return () => controller.abort()
  }, [sourcesTick, identityScopeKey, effectiveAuthStatus])

  React.useEffect(() => {
    if (effectiveAuthStatus === "unauthenticated" && suppressPostLogoutFetchRef.current) {
      return
    }
    const controller = new AbortController()
    queryThreatIntelIocsProvisional(
      {
        ioc_type: iocFilters.ioc_type || undefined,
        source: iocFilters.source || undefined,
        verdict: iocFilters.verdict || undefined,
        mitre_technique: iocFilters.mitre_technique || undefined,
        search: iocFilters.search || undefined,
        ...(iocFilters.exclude_expired ? { exclude_expired: true } : {}),
        ...(iocFilters.exclude_revoked ? { exclude_revoked: true } : {}),
        ...(iocFilters.exclude_untrusted ? { exclude_untrusted: true } : {}),
        sort_by: iocFilters.sort_by || undefined,
        sort_order: iocFilters.sort_order,
        limit: iocFilters.limit,
        offset: iocFilters.offset,
      },
      { signal: controller.signal }
    )
      .then((res) => {
        if (controller.signal.aborted || !isMountedRef.current) return
        setIocsError(null)
        setIocsResult(res)
      })
      .catch((err) => {
        if (controller.signal.aborted || !isMountedRef.current) return
        setIocsError({
          classified: classifyContextualApiFailure(err, "resource"),
          httpStatus: err instanceof ApiError ? err.status : null,
        })
      })
      .finally(() => {
        if (!controller.signal.aborted && isMountedRef.current) {
          setIsLoadingIocs(false)
        }
      })
    return () => controller.abort()
  }, [iocFilters, iocsTick, identityScopeKey, effectiveAuthStatus])

  React.useEffect(() => {
    if (effectiveAuthStatus === "unauthenticated" && suppressPostLogoutFetchRef.current) {
      return
    }
    const controller = new AbortController()
    queryEventEnrichments(
      {
        limit: DEFAULT_RECENT_EVENTS_LIMIT,
        offset: enrichmentOffset,
        enrichment_status: enrichmentStatusFilter || undefined,
        sort_order: "desc",
      },
      { signal: controller.signal }
    )
      .then((res) => {
        if (controller.signal.aborted || !isMountedRef.current) return
        setEnrichmentsError(null)
        setEnrichmentsResult(res)
      })
      .catch((err) => {
        if (controller.signal.aborted || !isMountedRef.current) return
        setEnrichmentsError({
          classified: classifyContextualApiFailure(err, "resource"),
          httpStatus: err instanceof ApiError ? err.status : null,
        })
      })
      .finally(() => {
        if (!controller.signal.aborted && isMountedRef.current) {
          setIsLoadingEnrichments(false)
        }
      })
    return () => controller.abort()
  }, [enrichmentStatusFilter, enrichmentOffset, enrichmentsTick, identityScopeKey, effectiveAuthStatus])

  // Deep-link IOC detail resolution (`?iocId=...`)
  React.useEffect(() => {
    if (effectiveAuthStatus === "unauthenticated" && suppressPostLogoutFetchRef.current) {
      return
    }
    const deepLinkedId = requestedIocId
    if (!deepLinkedId || selectedItem) return
    const controller = new AbortController()
    fetchThreatIntelIocByIdProvisional(deepLinkedId, { signal: controller.signal })
      .then((detail) => {
        if (controller.signal.aborted || !isMountedRef.current) return
        if (detail.supported && detail.ioc) {
          setDetailLookup({
            iocId: deepLinkedId,
            status: "done",
            ioc: detail.ioc,
            error: null,
            notMountedNotice: null,
          })
        } else {
          setDetailLookup({
            iocId: deepLinkedId,
            status: "done",
            ioc: null,
            error: null,
            notMountedNotice: `Authoritative IOC detail returned HTTP 404 for '${deepLinkedId}' (record not found or IOC detail endpoint not mounted yet).`,
          })
        }
      })
      .catch((err) => {
        if (controller.signal.aborted || !isMountedRef.current) return
        if (isAbortError(err)) {
          setDetailLookup({
            iocId: deepLinkedId,
            status: "done",
            ioc: null,
            error: "IOC detail lookup timed out.",
            notMountedNotice: null,
          })
          return
        }
        const classified = classifyContextualApiFailure(err, "resource")
        setDetailLookup({
          iocId: deepLinkedId,
          status: "done",
          ioc: null,
          error: classified.userMessage,
          notMountedNotice: null,
        })
      })
    return () => controller.abort()
  }, [requestedIocId, selectedItem, effectiveAuthStatus])

  const triggerProvidersRefresh = () => {
    setIsLoadingProviders(true)
    setProvidersError(null)
    setProvidersTick((n) => n + 1)
  }

  const triggerSourcesRefresh = () => {
    setIsLoadingSources(true)
    setSourcesError(null)
    setSourcesTick((n) => n + 1)
  }

  const triggerIocsRefresh = () => {
    setIsLoadingIocs(true)
    setIocsError(null)
    setIocsTick((n) => n + 1)
  }

  const triggerEnrichmentsRefresh = () => {
    setIsLoadingEnrichments(true)
    setEnrichmentsError(null)
    setEnrichmentsTick((n) => n + 1)
  }

  const handleApplyIocFilters = (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault()
    if (
      hasUnsafeControlChars(iocSearchInput) ||
      hasUnsafeControlChars(iocSourceInput) ||
      hasUnsafeControlChars(iocMitreInput)
    ) {
      setIocValidationError("Filter values must not contain control characters.")
      return
    }
    const candidateMitre = iocMitreInput.trim()
    const normalizedMitre = candidateMitre
      ? normalizeMitreTechniqueIdParam(candidateMitre)
      : undefined
    if (candidateMitre && !normalizedMitre) {
      setIocValidationError(
        "MITRE technique filter must match ATT&CK ID format (e.g. T1059 or T1059.001)."
      )
      return
    }
    const check = validateThreatIntelIocQueryParams({
      ioc_type: iocFilters.ioc_type || undefined,
      verdict: iocFilters.verdict || undefined,
      source: iocSourceInput.trim() || undefined,
      mitre_technique: normalizedMitre,
      search: iocSearchInput.trim() || undefined,
      ...(iocFilters.exclude_expired ? { exclude_expired: true } : {}),
      ...(iocFilters.exclude_revoked ? { exclude_revoked: true } : {}),
      ...(iocFilters.exclude_untrusted ? { exclude_untrusted: true } : {}),
      sort_by: iocFilters.sort_by || undefined,
      sort_order: iocFilters.sort_order,
      limit: iocFilters.limit,
      offset: 0,
    })
    if (!check.valid) {
      setIocValidationError(check.errors[0] ?? "Invalid IOC query filters.")
      return
    }
    setIocValidationError(null)
    setIsLoadingIocs(true)
    setIocsError(null)
    setIocFilters((prev) => ({
      ...prev,
      search: iocSearchInput.trim().slice(0, MAX_SEARCH_LENGTH),
      source: iocSourceInput.trim().slice(0, 128),
      mitre_technique: normalizedMitre ?? "",
      offset: 0,
    }))
  }

  const handleResetIocFilters = () => {
    setIocSearchInput("")
    setIocSourceInput("")
    setIocMitreInput("")
    setIocValidationError(null)
    setIsLoadingIocs(true)
    setIocsError(null)
    setIocFilters(DEFAULT_IOC_FILTERS)
  }

  const handleFilterBySource = (sourceId: string) => {
    const safeSource = sourceId.trim().slice(0, 128)
    setSelectedSourceId(null)
    setRequestedIocId(null)
    setSelectedItem(null)
    setDetailLookup(null)
    setIocSourceInput(safeSource)
    setIocValidationError(null)
    setIsLoadingIocs(true)
    setIocsError(null)
    setIocFilters((prev) => ({
      ...prev,
      source: safeSource,
      offset: 0,
    }))
  }

  const handleCloseDetail = () => {
    shouldRestoreFocusRef.current = true
    setSelectedSourceId(null)
    setRequestedIocId(null)
    setSelectedItem(null)
    setDetailLookup(null)
  }

  React.useEffect(() => {
    if (effectiveSelectedItem !== null || requestedIocId !== null || selectedSourceId !== null || !shouldRestoreFocusRef.current) {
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
  }, [effectiveSelectedItem, requestedIocId, selectedSourceId])

  const handleSelectWeek8Ioc = async (ioc: ThreatIntelIocRecord) => {
    restoreFocusKeyRef.current = `ioc:${ioc.ioc_id}`
    shouldRestoreFocusRef.current = false
    setSelectedSourceId(null)
    setRequestedIocId(ioc.ioc_id)
    setSelectedItem({ kind: "ioc", ioc })
    setDetailLookup({
      iocId: ioc.ioc_id,
      status: "loading",
      ioc,
      error: null,
      notMountedNotice: null,
    })
    try {
      const detail = await fetchThreatIntelIocByIdProvisional(ioc.ioc_id)
      if (!isMountedRef.current) return
      if (detail.supported && detail.ioc) {
        setDetailLookup({
          iocId: ioc.ioc_id,
          status: "done",
          ioc: detail.ioc,
          error: null,
          notMountedNotice: null,
        })
      } else {
        setDetailLookup({
          iocId: ioc.ioc_id,
          status: "done",
          ioc,
          error:
            "Authoritative IOC detail returned HTTP 404 (record not found or detail route unmounted). Displaying list summary.",
          notMountedNotice: null,
        })
      }
    } catch (err) {
      if (!isMountedRef.current) return
      if (isAbortError(err)) {
        setDetailLookup({
          iocId: ioc.ioc_id,
          status: "done",
          ioc,
          error: "IOC detail lookup timed out. Displaying list summary.",
          notMountedNotice: null,
        })
        return
      }
      const classified = classifyContextualApiFailure(err, "resource")
      setDetailLookup({
        iocId: ioc.ioc_id,
        status: "done",
        ioc,
        error: classified.userMessage,
        notMountedNotice: null,
      })
    }
  }

  const persistedObservables = React.useMemo(
    () => projectPersistedObservables(enrichmentsResult?.items ?? []),
    [enrichmentsResult]
  )

  const selectedSourceRecord = React.useMemo(
    () =>
      selectedSourceId
        ? sourcesResult?.items.find((s) => s.source_id === selectedSourceId) ?? null
        : null,
    [selectedSourceId, sourcesResult]
  )

  const iocs = iocsResult?.items ?? []
  const isIocsPending = Boolean(!iocsError && iocsResult && iocsResult.supported === false)
  const isInspectingIoc = Boolean(effectiveSelectedItem || requestedIocId)
  const isInspectingSource = Boolean(!isInspectingIoc && selectedSourceId)

  return (
    <PageContainer
      title="Threat Intelligence"
      description="Configured knowledge sources, IOC repository, and persisted observable enrichment context."
    >
      <div ref={listContainerRef} className="space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border bg-muted/20 px-3 py-2 text-xs text-muted-foreground">
          <div className="flex flex-wrap items-center gap-3">
            {safeReturnTo && (
              <Link
                href={safeReturnTo}
                className="inline-flex items-center gap-1 rounded font-medium text-primary underline-offset-4 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              >
                <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{buildReturnToLabel(safeReturnTo)}</span>
              </Link>
            )}
            <span>{renderRoleSummaryText(effectiveAuthStatus, effectiveRole)}</span>
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <Link
              href={buildMitreHref({
                technique: iocFilters.mitre_technique || null,
                returnTo: currentContextHref,
              })}
              className="rounded font-medium text-primary underline-offset-4 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              MITRE ATT&amp;CK Explorer
            </Link>
            <Link
              href={buildKnowledgeHref({
                sourceId: iocFilters.source || null,
                mitreTechnique: iocFilters.mitre_technique || null,
                iocRef: extractSafeIocDeepLinkTarget(iocFilters.search)?.search ?? null,
                returnTo: currentContextHref,
              })}
              className="inline-flex items-center gap-1 rounded font-medium text-primary underline-offset-4 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              <BookOpen className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Knowledge Base</span>
            </Link>
            {effectiveAuthStatus === "unauthenticated" && (
              <Link
                href="/login?next=%2Fthreat-intelligence"
                className="rounded font-medium text-primary underline-offset-4 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              >
                Sign In
              </Link>
            )}
          </div>
        </div>

        {initialUrlState && initialUrlState.invalidParams.length > 0 && (
          <div
            role="alert"
            className="rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-200"
          >
            Ignored invalid or unsafe URL query parameter(s):{" "}
            <span className="font-mono">{initialUrlState.invalidParams.join(", ")}</span>.
          </div>
        )}

        {isInspectingIoc ? (
          <IocDetailPanel
            selected={effectiveSelectedItem}
            requestedIocId={requestedIocId}
            onBack={handleCloseDetail}
            onInspectSourceId={(srcId) => {
              setSelectedItem(null)
              setRequestedIocId(null)
              setDetailLookup(null)
              setSelectedSourceId(srcId)
            }}
            onFilterBySource={handleFilterBySource}
            returnTo={currentContextHref}
            isLoadingDetail={isLoadingDetail}
            detailError={detailError}
            detailNotMountedNotice={detailNotMountedNotice}
          />
        ) : isInspectingSource && selectedSourceId ? (
          <SourceDetailPanel
            sourceId={selectedSourceId}
            source={selectedSourceRecord}
            isLoading={isLoadingSources}
            sourcesSupported={sourcesResult?.supported ?? false}
            errorMessage={sourcesError?.classified.userMessage ?? null}
            errorCorrelationId={sourcesError?.classified.correlationId ?? null}
            returnTo={currentContextHref}
            onBack={handleCloseDetail}
            onRetry={triggerSourcesRefresh}
            onFilterIocsBySource={handleFilterBySource}
          />
        ) : (
          <>
            <KnowledgeSourceStatusPanel
              sourcesResult={sourcesResult}
              isLoadingSources={isLoadingSources}
              sourcesError={sourcesError}
              onRetrySources={triggerSourcesRefresh}
              onInspectSource={(src) => {
                restoreFocusKeyRef.current = `source:${src.source_id}`
                shouldRestoreFocusRef.current = false
                setSelectedSourceId(src.source_id)
              }}
              onFilterIocsBySource={handleFilterBySource}
              providerStatusResult={providerStatusResult}
              isLoadingProviders={isLoadingProviders}
              providersError={providersError}
              onRetryProviders={triggerProvidersRefresh}
            />

            <Card aria-label="Threat intelligence IOC explorer">
              <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                <div className="space-y-1">
                  <CardTitle className="flex flex-wrap items-center gap-2 text-base">
                    <BrainCircuit className="h-4 w-4 text-primary" aria-hidden="true" />
                    <span>IOC Corpus Explorer</span>
                    {isIocsPending && (
                      <Badge
                        variant="outline"
                        className="border-amber-500/40 bg-amber-500/10 text-[11px] text-amber-300"
                      >
                        Week 8 Endpoint Pending
                      </Badge>
                    )}
                    {iocsResult?.supported && (
                      <Badge
                        variant="outline"
                        className="border-emerald-500/40 bg-emerald-500/10 text-[11px] text-emerald-300"
                      >
                        Live IOC Feed
                      </Badge>
                    )}
                  </CardTitle>
                  <CardDescription>
                    Canonical indicators of compromise returned by{" "}
                    <code>/api/v1/threat-intelligence/iocs</code> with source provenance, confidence,
                    timestamps, and backend-supplied MITRE ATT&amp;CK links.
                  </CardDescription>
                </div>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={triggerIocsRefresh}
                  disabled={isLoadingIocs}
                >
                  <RefreshCw
                    className={isLoadingIocs ? "mr-1.5 h-3.5 w-3.5 animate-spin" : "mr-1.5 h-3.5 w-3.5"}
                    aria-hidden="true"
                  />
                  Refresh IOCs
                </Button>
              </CardHeader>

              <CardContent className="space-y-4">
                {(iocsResult?.supported || iocsError || isIocsPending) && (
                  <form
                    onSubmit={handleApplyIocFilters}
                    className="grid gap-3 rounded-md border bg-muted/20 p-3 sm:grid-cols-2 lg:grid-cols-4"
                    aria-label="Filter IOC records"
                  >
                    <label className="space-y-1 text-xs">
                      <span className="font-medium text-muted-foreground">Search Canonical IOC</span>
                      <div className="relative">
                        <Search
                          className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-muted-foreground"
                          aria-hidden="true"
                        />
                        <input
                          type="search"
                          value={iocSearchInput}
                          onChange={(e) =>
                            setIocSearchInput(e.target.value.slice(0, MAX_SEARCH_LENGTH))
                          }
                          placeholder="IP, domain, hash, URL, or CVE..."
                          aria-label="Search IOC canonical value"
                          className="h-9 w-full rounded-md border border-input bg-background pl-8 pr-3 text-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                        />
                      </div>
                    </label>

                    <label className="space-y-1 text-xs">
                      <span className="font-medium text-muted-foreground">Source Filter</span>
                      <input
                        type="text"
                        value={iocSourceInput}
                        onChange={(e) => setIocSourceInput(e.target.value.slice(0, 128))}
                        placeholder="e.g. misp_json_feed"
                        aria-label="Filter by IOC source"
                        className="h-9 w-full rounded-md border border-input bg-background px-2.5 text-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                      />
                    </label>

                    <label className="space-y-1 text-xs">
                      <span className="font-medium text-muted-foreground">MITRE Technique</span>
                      <input
                        type="text"
                        value={iocMitreInput}
                        onChange={(e) => setIocMitreInput(e.target.value.slice(0, 24))}
                        placeholder="e.g. T1059.001"
                        aria-label="Filter by MITRE technique ID"
                        className="h-9 w-full rounded-md border border-input bg-background px-2.5 font-mono text-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                      />
                    </label>

                    <label className="space-y-1 text-xs">
                      <span className="font-medium text-muted-foreground">IOC Type</span>
                      <select
                        aria-label="Filter by IOC type"
                        value={iocFilters.ioc_type}
                        onChange={(e) =>
                          setIocFilters((prev) => ({
                            ...prev,
                            ioc_type: e.target.value,
                            offset: 0,
                          }))
                        }
                        className="h-9 w-full rounded-md border border-input bg-background px-2.5 text-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                      >
                        {IOC_TYPE_OPTIONS.map((opt) => (
                          <option key={opt.value} value={opt.value}>
                            {opt.label}
                          </option>
                        ))}
                      </select>
                    </label>

                    <label className="space-y-1 text-xs">
                      <span className="font-medium text-muted-foreground">Verdict</span>
                      <select
                        aria-label="Filter by IOC verdict"
                        value={iocFilters.verdict}
                        onChange={(e) =>
                          setIocFilters((prev) => ({
                            ...prev,
                            verdict: e.target.value,
                            offset: 0,
                          }))
                        }
                        className="h-9 w-full rounded-md border border-input bg-background px-2.5 text-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                      >
                        {IOC_VERDICT_OPTIONS.map((opt) => (
                          <option key={opt.value} value={opt.value}>
                            {opt.label}
                          </option>
                        ))}
                      </select>
                    </label>

                    <label className="space-y-1 text-xs">
                      <span className="font-medium text-muted-foreground">Sort By</span>
                      <select
                        aria-label="Sort IOCs by field"
                        value={iocFilters.sort_by}
                        onChange={(e) =>
                          setIocFilters((prev) => ({
                            ...prev,
                            sort_by: e.target.value as "" | ThreatIntelIocSortField,
                            offset: 0,
                          }))
                        }
                        className="h-9 w-full rounded-md border border-input bg-background px-2.5 text-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                      >
                        {IOC_SORT_OPTIONS.map((opt) => (
                          <option key={opt.value} value={opt.value}>
                            {opt.label}
                          </option>
                        ))}
                      </select>
                    </label>

                    <label className="space-y-1 text-xs">
                      <span className="font-medium text-muted-foreground">Sort Order</span>
                      <select
                        aria-label="IOC sort direction"
                        value={iocFilters.sort_order}
                        onChange={(e) =>
                          setIocFilters((prev) => ({
                            ...prev,
                            sort_order: e.target.value === "asc" ? "asc" : "desc",
                            offset: 0,
                          }))
                        }
                        className="h-9 w-full rounded-md border border-input bg-background px-2.5 text-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                      >
                        <option value="desc">Newest / Highest First</option>
                        <option value="asc">Oldest / Lowest First</option>
                      </select>
                    </label>

                    <div className="flex flex-wrap items-center gap-3 sm:col-span-2 lg:col-span-4">
                      <label className="flex h-8 cursor-pointer items-center gap-2 rounded-md border border-input bg-background px-2.5 text-xs">
                        <input
                          type="checkbox"
                          checked={iocFilters.exclude_expired}
                          onChange={(e) => {
                            setIsLoadingIocs(true)
                            setIocFilters((prev) => ({
                              ...prev,
                              exclude_expired: e.target.checked,
                              offset: 0,
                            }))
                          }}
                          aria-label="Exclude expired IOCs"
                          className="h-3.5 w-3.5"
                        />
                        <span>Exclude Expired</span>
                      </label>
                      <label className="flex h-8 cursor-pointer items-center gap-2 rounded-md border border-input bg-background px-2.5 text-xs">
                        <input
                          type="checkbox"
                          checked={iocFilters.exclude_revoked}
                          onChange={(e) => {
                            setIsLoadingIocs(true)
                            setIocFilters((prev) => ({
                              ...prev,
                              exclude_revoked: e.target.checked,
                              offset: 0,
                            }))
                          }}
                          aria-label="Exclude revoked IOCs"
                          className="h-3.5 w-3.5"
                        />
                        <span>Exclude Revoked</span>
                      </label>
                      <label className="flex h-8 cursor-pointer items-center gap-2 rounded-md border border-input bg-background px-2.5 text-xs">
                        <input
                          type="checkbox"
                          checked={iocFilters.exclude_untrusted}
                          onChange={(e) => {
                            setIsLoadingIocs(true)
                            setIocFilters((prev) => ({
                              ...prev,
                              exclude_untrusted: e.target.checked,
                              offset: 0,
                            }))
                          }}
                          aria-label="Exclude untrusted IOCs"
                          className="h-3.5 w-3.5"
                        />
                        <span>Exclude Untrusted</span>
                      </label>
                    </div>

                    <div className="flex flex-wrap items-end gap-2">
                      <Button type="submit" size="sm" className="h-9">
                        Apply
                      </Button>
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        className="h-9"
                        onClick={handleResetIocFilters}
                      >
                        <FilterX className="mr-1 h-3.5 w-3.5" aria-hidden="true" />
                        Reset
                      </Button>
                    </div>

                    {iocValidationError && (
                      <p role="alert" className="text-xs text-red-400 sm:col-span-2 lg:col-span-4">
                        {iocValidationError}
                      </p>
                    )}
                  </form>
                )}

                {isLoadingIocs && !iocsResult && !iocsError && (
                  <LoadingState text="Loading IOC repository..." className="h-[160px]" />
                )}

                {iocsError && (
                  <ErrorState
                    title={
                      iocsError.httpStatus === 401
                        ? "Authentication required for IOC explorer"
                        : iocsError.httpStatus === 403
                          ? "Access denied viewing IOC repository"
                          : "Unable to load IOC repository"
                    }
                    description={iocsError.classified.userMessage}
                    correlationId={iocsError.classified.correlationId}
                    onRetry={triggerIocsRefresh}
                  />
                )}

                {!isLoadingIocs && isIocsPending && (
                  <div
                    role="status"
                    aria-live="polite"
                    className="flex items-start gap-2.5 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2.5 text-xs text-amber-200"
                  >
                    <Clock className="mt-0.5 h-4 w-4 shrink-0 text-amber-300" aria-hidden="true" />
                    <div className="space-y-1">
                      <p className="font-medium text-foreground">
                        Dedicated Week 8 IOC Endpoint Not Mounted Yet (HTTP 404)
                      </p>
                      <p className="text-muted-foreground">
                        <code>GET /api/v1/threat-intelligence/iocs</code> is awaiting DJ &amp;
                        Pranjal Week 8 implementation. Real persisted observables extracted from
                        ingested events remain inspectable below.
                      </p>
                    </div>
                  </div>
                )}

                {!isLoadingIocs && !iocsError && iocsResult?.supported && iocs.length === 0 && (
                  <EmptyState
                    title="No matching IOCs found"
                    description="No threat-intelligence IOCs matched the active filter criteria."
                    actionLabel="Reset Filters"
                    onAction={handleResetIocFilters}
                    className="h-[160px]"
                  />
                )}

                {!iocsError && iocsResult?.supported && iocs.length > 0 && (
                  <>
                    <div className="overflow-x-auto">
                      <Table aria-label="Threat intelligence IOC list">
                        <TableHeader>
                          <TableRow>
                            <TableHead>Type</TableHead>
                            <TableHead>Canonical IOC &amp; Lifecycle/Trust</TableHead>
                            <TableHead>Source</TableHead>
                            <TableHead>Verdict &amp; Confidence</TableHead>
                            <TableHead>First / Last Seen</TableHead>
                            <TableHead>MITRE Refs</TableHead>
                            <TableHead className="text-right">Detail</TableHead>
                          </TableRow>
                        </TableHeader>
                        <TableBody>
                          {iocs.map((ioc) => (
                            <TableRow key={ioc.ioc_id}>
                              <TableCell className="font-mono text-xs uppercase">
                                {ioc.ioc_type}
                              </TableCell>
                              <TableCell className="max-w-xs space-y-1 break-all font-mono text-xs">
                                <div>{ioc.canonical_value}</div>
                                <ProvenanceLifecycleBadges
                                  mode="ioc"
                                  isExpired={ioc.is_expired}
                                  revoked={ioc.revoked}
                                  isUntrustedData={ioc.is_untrusted_data}
                                  compact
                                />
                              </TableCell>
                              <TableCell className="text-xs">
                                <button
                                  type="button"
                                  onClick={() => handleFilterBySource(ioc.source)}
                                  className="rounded text-left text-primary underline-offset-2 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                                >
                                  {ioc.source}
                                </button>
                              </TableCell>
                              <TableCell className="text-xs">
                                <div className="flex flex-wrap items-center gap-1.5">
                                  {ioc.verdict && <ThreatVerdictBadge verdict={ioc.verdict} />}
                                  {typeof ioc.confidence === "number" &&
                                    ioc.verdict?.toLowerCase() !== "unknown" && (
                                      <span className="font-mono text-[11px] text-muted-foreground">
                                        {Math.round(ioc.confidence * 100)}%
                                      </span>
                                    )}
                                  {typeof ioc.severity === "number" && (
                                    <Badge variant="outline" className="font-mono text-[10px]">
                                      Severity {ioc.severity}/5
                                    </Badge>
                                  )}
                                </div>
                              </TableCell>
                              <TableCell className="font-mono text-[11px] text-muted-foreground">
                                <div>First: {ioc.first_seen ?? "—"}</div>
                                <div>Last: {ioc.last_seen ?? "—"}</div>
                                {ioc.expires_at && <div>Exp: {ioc.expires_at}</div>}
                              </TableCell>
                              <TableCell className="text-xs">
                                {ioc.mitre_techniques.length > 0 ? (
                                  <div className="flex flex-wrap gap-1">
                                    {ioc.mitre_techniques.slice(0, 3).map((tech) => {
                                      const validTech = normalizeMitreTechniqueIdParam(tech)
                                      return validTech ? (
                                        <Link
                                          key={`${ioc.ioc_id}-${tech}`}
                                          href={buildMitreHref({
                                            technique: validTech,
                                            returnTo: currentContextHref,
                                          })}
                                          className="inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[10px] text-primary hover:bg-accent focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                                        >
                                          {validTech}
                                        </Link>
                                      ) : (
                                        <Badge
                                          key={`${ioc.ioc_id}-${tech}`}
                                          variant="outline"
                                          className="font-mono text-[10px]"
                                        >
                                          {tech}
                                        </Badge>
                                      )
                                    })}
                                  </div>
                                ) : (
                                  <span className="text-muted-foreground">—</span>
                                )}
                              </TableCell>
                              <TableCell className="text-right">
                                <Button
                                  type="button"
                                  variant="outline"
                                  size="sm"
                                  data-focus-restore-key={`ioc:${ioc.ioc_id}`}
                                  onClick={() => handleSelectWeek8Ioc(ioc)}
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
                        Showing {iocs.length} of {iocsResult.total} IOCs (Offset{" "}
                        {iocFilters.offset})
                      </span>
                      <div className="flex items-center gap-2">
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          disabled={iocFilters.offset === 0 || isLoadingIocs}
                          onClick={() =>
                            setIocFilters((prev) => ({
                              ...prev,
                              offset: Math.max(0, prev.offset - prev.limit),
                            }))
                          }
                        >
                          <ChevronLeft className="mr-1 h-3.5 w-3.5" aria-hidden="true" />
                          Previous
                        </Button>
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          disabled={!iocsResult.has_more || isLoadingIocs}
                          onClick={() =>
                            setIocFilters((prev) => ({
                              ...prev,
                              offset: prev.offset + prev.limit,
                            }))
                          }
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

            <Card aria-label="Persisted event observable enrichments">
              <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                <div className="space-y-1">
                  <CardTitle className="flex flex-wrap items-center gap-2 text-base">
                    <ShieldAlert className="h-4 w-4 text-primary" aria-hidden="true" />
                    <span>Persisted Event Observables</span>
                    <Badge
                      variant="outline"
                      className="border-emerald-500/40 bg-emerald-500/10 text-[11px] text-emerald-300"
                    >
                      Live Backend Route (/api/v1/events/enrichments)
                    </Badge>
                  </CardTitle>
                  <CardDescription>
                    Real observables persisted in PostgreSQL from event normalization &amp;
                    enrichment records, strictly displaying backend provenance and verdicts.
                  </CardDescription>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <select
                    aria-label="Filter persisted enrichments by status"
                    value={enrichmentStatusFilter}
                    onChange={(e) => {
                      setEnrichmentStatusFilter(
                        e.target.value as "" | CanonicalEnrichmentStatus
                      )
                      setEnrichmentOffset(0)
                    }}
                    className="h-8 rounded-md border border-input bg-background px-2 text-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                  >
                    {ENRICHMENT_STATUS_OPTIONS.map((opt) => (
                      <option key={opt.value} value={opt.value}>
                        {opt.label}
                      </option>
                    ))}
                  </select>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    onClick={triggerEnrichmentsRefresh}
                    disabled={isLoadingEnrichments}
                  >
                    <RefreshCw
                      className={
                        isLoadingEnrichments
                          ? "mr-1.5 h-3.5 w-3.5 animate-spin"
                          : "mr-1.5 h-3.5 w-3.5"
                      }
                      aria-hidden="true"
                    />
                    Refresh
                  </Button>
                </div>
              </CardHeader>

              <CardContent className="space-y-3">
                {isLoadingEnrichments && !enrichmentsResult && !enrichmentsError && (
                  <LoadingState
                    text="Loading persisted observable enrichments..."
                    className="h-[140px]"
                  />
                )}

                {enrichmentsError && (
                  <ErrorState
                    title="Unable to load persisted event enrichments"
                    description={enrichmentsError.classified.userMessage}
                    correlationId={enrichmentsError.classified.correlationId}
                    onRetry={triggerEnrichmentsRefresh}
                  />
                )}

                {!isLoadingEnrichments &&
                  !enrichmentsError &&
                  persistedObservables.length === 0 && (
                    <EmptyState
                      title="No persisted event observables found"
                      description="Ingest and enrich security events or adjust filters to inspect extracted IP, domain, URL, and file-hash observables."
                      className="h-[140px]"
                    />
                  )}

                {!enrichmentsError && persistedObservables.length > 0 && (
                  <>
                    <div className="overflow-x-auto">
                      <Table aria-label="Persisted observables from event enrichments">
                        <TableHeader>
                          <TableRow>
                            <TableHead>Type</TableHead>
                            <TableHead>Canonical Observable</TableHead>
                            <TableHead>Classification / Verdict</TableHead>
                            <TableHead>Provider &amp; Provenance</TableHead>
                            <TableHead>Timestamp</TableHead>
                            <TableHead className="text-right">Detail</TableHead>
                          </TableRow>
                        </TableHeader>
                        <TableBody>
                          {persistedObservables.map((obs, idx) => (
                            <TableRow
                              key={`${obs.enrichment_id}-${obs.observable_type}-${obs.canonical_value}-${idx}`}
                            >
                              <TableCell className="font-mono text-xs uppercase">
                                {obs.observable_type}
                              </TableCell>
                              <TableCell className="max-w-xs break-all font-mono text-xs">
                                {obs.canonical_value}
                              </TableCell>
                              <TableCell className="text-xs">
                                <div className="flex flex-wrap items-center gap-1">
                                  {obs.classification && (
                                    <Badge variant="outline">{obs.classification}</Badge>
                                  )}
                                  {obs.verdict && <ThreatVerdictBadge verdict={obs.verdict} />}
                                </div>
                              </TableCell>
                              <TableCell className="text-xs">
                                <div className="font-mono">{obs.provider}</div>
                                {obs.source_field && (
                                  <div className="font-mono text-[11px] text-muted-foreground">
                                    field: {obs.source_field}
                                  </div>
                                )}
                              </TableCell>
                              <TableCell className="font-mono text-[11px] text-muted-foreground">
                                {obs.timestamp ?? "—"}
                              </TableCell>
                              <TableCell className="text-right">
                                <Button
                                  type="button"
                                  variant="outline"
                                  size="sm"
                                  aria-label={`Inspect observable ${obs.canonical_value}`}
                                  data-focus-restore-key={`obs:${obs.enrichment_id}:${obs.canonical_value}`}
                                  onClick={() => {
                                    restoreFocusKeyRef.current = `obs:${obs.enrichment_id}:${obs.canonical_value}`
                                    shouldRestoreFocusRef.current = false
                                    setSelectedItem(obs)
                                  }}
                                >
                                  Inspect Observable
                                </Button>
                              </TableCell>
                            </TableRow>
                          ))}
                        </TableBody>
                      </Table>
                    </div>

                    {enrichmentsResult && (
                      <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
                        <span>
                          Enrichment batches: {enrichmentsResult.count} / {enrichmentsResult.total}{" "}
                          (Offset {enrichmentOffset})
                        </span>
                        <div className="flex items-center gap-2">
                          <Button
                            type="button"
                            variant="outline"
                            size="sm"
                            disabled={enrichmentOffset === 0 || isLoadingEnrichments}
                            onClick={() =>
                              setEnrichmentOffset((prev) =>
                                Math.max(0, prev - DEFAULT_RECENT_EVENTS_LIMIT)
                              )
                            }
                          >
                            Previous
                          </Button>
                          <Button
                            type="button"
                            variant="outline"
                            size="sm"
                            disabled={!enrichmentsResult.has_more || isLoadingEnrichments}
                            onClick={() =>
                              setEnrichmentOffset((prev) => prev + DEFAULT_RECENT_EVENTS_LIMIT)
                            }
                          >
                            Next
                          </Button>
                        </div>
                      </div>
                    )}
                  </>
                )}
              </CardContent>
            </Card>
          </>
        )}
      </div>
    </PageContainer>
  )
}
