"use client"

import * as React from "react"
import Link from "next/link"
import {
  ChevronLeft,
  ChevronRight,
  Clock,
  ExternalLink,
  FilterX,
  RefreshCw,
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
import {
  classifyContextualApiFailure,
  type ClassifiedApiError,
} from "@/hooks/error-classification"
import {
  ApiError,
  DEFAULT_RECENT_EVENTS_LIMIT,
  MAX_SEARCH_LENGTH,
  fetchSigmaRules,
  hasUnsafeControlChars,
  queryMitreTacticsProvisional,
  queryMitreTechniquesProvisional,
  validateMitreTechniqueQueryParams,
  validateSafeExternalHttpUrl,
} from "@/lib/api"
import type {
  AuthSessionStatus,
  MitreAttackTacticRecord,
  MitreAttackTechniqueRecord,
  MitreTacticsListResult,
  MitreTechniquesListResult,
  SigmaRuleCatalogItem,
  SigmaRuleCatalogListResponse,
} from "@/types"
import { MitreTechniqueDetailPanel } from "./mitre-technique-detail-panel"

interface MitreApiFailure {
  classified: ClassifiedApiError
  httpStatus: number | null
}

interface SigmaDerivedTechniqueRow {
  techniqueId: string
  tactics: string[]
  rules: SigmaRuleCatalogItem[]
}

function buildSigmaDerivedCoverage(rules: SigmaRuleCatalogItem[]): {
  tactics: string[]
  techniques: SigmaDerivedTechniqueRow[]
} {
  const tacticSet = new Set<string>()
  const techMap = new Map<
    string,
    { tactics: Set<string>; rules: SigmaRuleCatalogItem[] }
  >()

  for (const rule of rules) {
    for (const tac of rule.mitre_tactics) {
      if (tac.trim()) tacticSet.add(tac.trim())
    }
    for (const rawTech of rule.mitre_techniques) {
      const tech = rawTech.trim()
      if (!tech) continue
      const existing = techMap.get(tech) ?? { tactics: new Set<string>(), rules: [] }
      for (const tac of rule.mitre_tactics) {
        if (tac.trim()) existing.tactics.add(tac.trim())
      }
      existing.rules.push(rule)
      techMap.set(tech, existing)
    }
  }

  const techniques: SigmaDerivedTechniqueRow[] = Array.from(techMap.entries())
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([techniqueId, data]) => ({
      techniqueId,
      tactics: Array.from(data.tactics).sort((a, b) => a.localeCompare(b)),
      rules: data.rules,
    }))

  return {
    tactics: Array.from(tacticSet).sort((a, b) => a.localeCompare(b)),
    techniques,
  }
}

export interface MitreExplorerDashboardProps {
  initialTechniqueId?: string | null
  authStatusOverride?: AuthSessionStatus
}

export function MitreExplorerDashboard({
  initialTechniqueId = null,
  authStatusOverride,
}: MitreExplorerDashboardProps = {}) {
  const auth = useAuth()
  const effectiveAuthStatus: AuthSessionStatus = authStatusOverride ?? auth.status

  const safeInitialSearch =
    initialTechniqueId && !hasUnsafeControlChars(initialTechniqueId)
      ? initialTechniqueId.trim().slice(0, MAX_SEARCH_LENGTH)
      : ""

  const [selectedTactic, setSelectedTactic] = React.useState<string>("")
  const [searchInput, setSearchInput] = React.useState<string>(safeInitialSearch)
  const [appliedSearch, setAppliedSearch] = React.useState<string>(safeInitialSearch)
  const [includeSubtechniques, setIncludeSubtechniques] = React.useState<boolean>(true)
  const [sourceVersionInput, setSourceVersionInput] = React.useState<string>("")
  const [appliedSourceVersion, setAppliedSourceVersion] = React.useState<string>("")
  const [validationError, setValidationError] = React.useState<string | null>(
    initialTechniqueId && hasUnsafeControlChars(initialTechniqueId)
      ? "Ignored invalid control characters in URL technique filter."
      : null
  )
  const [offset, setOffset] = React.useState(0)

  const [tacticsResult, setTacticsResult] = React.useState<MitreTacticsListResult | null>(null)
  const [isLoadingTactics, setIsLoadingTactics] = React.useState(true)
  const [tacticsError, setTacticsError] = React.useState<MitreApiFailure | null>(null)

  const [techniquesResult, setTechniquesResult] =
    React.useState<MitreTechniquesListResult | null>(null)
  const [isLoadingTechniques, setIsLoadingTechniques] = React.useState(true)
  const [techniquesError, setTechniquesError] = React.useState<MitreApiFailure | null>(null)

  const [sigmaCatalog, setSigmaCatalog] = React.useState<SigmaRuleCatalogListResponse | null>(null)
  const [isLoadingSigma, setIsLoadingSigma] = React.useState(true)
  const [sigmaError, setSigmaError] = React.useState<MitreApiFailure | null>(null)

  const [selectedTechnique, setSelectedTechnique] =
    React.useState<MitreAttackTechniqueRecord | null>(null)
  const [refreshTick, setRefreshTick] = React.useState(0)
  const listContainerRef = React.useRef<HTMLDivElement | null>(null)
  const restoreFocusTechKeyRef = React.useRef<string | null>(null)
  const shouldRestoreFocusRef = React.useRef(false)

  const isMountedRef = React.useRef(true)
  React.useEffect(() => {
    isMountedRef.current = true
    return () => {
      isMountedRef.current = false
    }
  }, [])

  React.useEffect(() => {
    const controller = new AbortController()
    queryMitreTacticsProvisional({ signal: controller.signal })
      .then((res) => {
        if (controller.signal.aborted || !isMountedRef.current) return
        setTacticsError(null)
        setTacticsResult(res)
      })
      .catch((err) => {
        if (controller.signal.aborted || !isMountedRef.current) return
        setTacticsError({
          classified: classifyContextualApiFailure(err, "resource"),
          httpStatus: err instanceof ApiError ? err.status : null,
        })
      })
      .finally(() => {
        if (!controller.signal.aborted && isMountedRef.current) {
          setIsLoadingTactics(false)
        }
      })
    return () => controller.abort()
  }, [refreshTick])

  React.useEffect(() => {
    const controller = new AbortController()
    queryMitreTechniquesProvisional(
      {
        tactic: selectedTactic || undefined,
        search: appliedSearch || undefined,
        include_subtechniques: includeSubtechniques,
        source_version: appliedSourceVersion || undefined,
        limit: DEFAULT_RECENT_EVENTS_LIMIT,
        offset,
      },
      { signal: controller.signal }
    )
      .then((res) => {
        if (controller.signal.aborted || !isMountedRef.current) return
        setTechniquesError(null)
        setTechniquesResult(res)
      })
      .catch((err) => {
        if (controller.signal.aborted || !isMountedRef.current) return
        setTechniquesError({
          classified: classifyContextualApiFailure(err, "resource"),
          httpStatus: err instanceof ApiError ? err.status : null,
        })
      })
      .finally(() => {
        if (!controller.signal.aborted && isMountedRef.current) {
          setIsLoadingTechniques(false)
        }
      })
    return () => controller.abort()
  }, [selectedTactic, appliedSearch, includeSubtechniques, appliedSourceVersion, offset, refreshTick])

  React.useEffect(() => {
    let cancelled = false
    fetchSigmaRules({ limit: 100, offset: 0 })
      .then((res) => {
        if (cancelled || !isMountedRef.current) return
        setSigmaError(null)
        setSigmaCatalog(res)
      })
      .catch((err) => {
        if (cancelled || !isMountedRef.current) return
        setSigmaError({
          classified: classifyContextualApiFailure(err, "resource"),
          httpStatus: err instanceof ApiError ? err.status : null,
        })
      })
      .finally(() => {
        if (!cancelled && isMountedRef.current) {
          setIsLoadingSigma(false)
        }
      })
    return () => {
      cancelled = true
    }
  }, [refreshTick])

  const triggerMatrixRefresh = () => {
    setIsLoadingTactics(true)
    setIsLoadingTechniques(true)
    setIsLoadingSigma(true)
    setTacticsError(null)
    setTechniquesError(null)
    setSigmaError(null)
    setRefreshTick((n) => n + 1)
  }

  const sigmaCoverage = React.useMemo(
    () => buildSigmaDerivedCoverage(sigmaCatalog?.items ?? []),
    [sigmaCatalog]
  )

  const filteredSigmaTechniques = React.useMemo(() => {
    return sigmaCoverage.techniques.filter((entry) => {
      if (selectedTactic && !entry.tactics.some((t) => t.toLowerCase() === selectedTactic.toLowerCase())) {
        return false
      }
      if (appliedSearch) {
        const needle = appliedSearch.toLowerCase()
        const matchedTech = entry.techniqueId.toLowerCase().includes(needle)
        const matchedRule = entry.rules.some(
          (r) =>
            r.title.toLowerCase().includes(needle) || r.rule_id.toLowerCase().includes(needle)
        )
        return matchedTech || matchedRule
      }
      return true
    })
  }, [sigmaCoverage.techniques, selectedTactic, appliedSearch])

  const handleApplySearch = (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault()
    if (hasUnsafeControlChars(searchInput) || hasUnsafeControlChars(sourceVersionInput)) {
      setValidationError("Search and source version inputs must not contain control characters.")
      return
    }
    const validation = validateMitreTechniqueQueryParams({
      search: searchInput.trim() || undefined,
      source_version: sourceVersionInput.trim() || undefined,
      include_subtechniques: includeSubtechniques,
    })
    if (!validation.valid) {
      setValidationError(validation.errors[0] ?? "Invalid MITRE query parameters.")
      return
    }
    setValidationError(null)
    setOffset(0)
    setAppliedSearch(searchInput.trim().slice(0, MAX_SEARCH_LENGTH))
    setAppliedSourceVersion(sourceVersionInput.trim())
  }

  const handleResetFilters = () => {
    setSelectedTactic("")
    setSearchInput("")
    setAppliedSearch("")
    setIncludeSubtechniques(true)
    setSourceVersionInput("")
    setAppliedSourceVersion("")
    setValidationError(null)
    setOffset(0)
  }

  const handleCloseTechniqueDetail = () => {
    shouldRestoreFocusRef.current = true
    setSelectedTechnique(null)
  }

  React.useEffect(() => {
    if (selectedTechnique !== null || !shouldRestoreFocusRef.current) return
    shouldRestoreFocusRef.current = false
    const key = restoreFocusTechKeyRef.current
    if (!key) return
    const target = Array.from(
      listContainerRef.current?.querySelectorAll<HTMLButtonElement>("button[data-focus-restore-key]") ??
        []
    ).find((btn) => btn.dataset.focusRestoreKey === key)
    if (target) {
      target.focus()
    }
  }, [selectedTechnique])

  const isTacticsPending = Boolean(!tacticsError && tacticsResult && !tacticsResult.supported)
  const isTechniquesPending = Boolean(
    !techniquesError && techniquesResult && !techniquesResult.supported
  )
  const isMitrePending = isTacticsPending || isTechniquesPending
  const tactics: MitreAttackTacticRecord[] = tacticsResult?.items ?? []
  const techniques: MitreAttackTechniqueRecord[] = techniquesResult?.items ?? []
  const matrixVersion = techniquesResult?.source_version ?? tacticsResult?.source_version ?? null

  const matchingRulesForSelected = React.useMemo(() => {
    if (!selectedTechnique || !sigmaCatalog) return []
    const needleId = (
      selectedTechnique.sub_technique_id ?? selectedTechnique.technique_id
    ).toLowerCase()
    const parentId = selectedTechnique.technique_id.toLowerCase()
    return sigmaCatalog.items.filter((rule) =>
      rule.mitre_techniques.some((t) => {
        const tl = t.toLowerCase()
        return tl === needleId || tl === parentId
      })
    )
  }, [selectedTechnique, sigmaCatalog])

  return (
    <PageContainer
      title="MITRE ATT&CK"
      description="Tactics, techniques, sub-techniques, backend-attributed IOC links, and curated Sigma ATT&CK coverage."
    >
      <div ref={listContainerRef} className="space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border bg-muted/20 px-3 py-2 text-xs text-muted-foreground">
          <span>
            {effectiveAuthStatus === "authenticated" && auth.user
              ? `Signed in as ${auth.user.role.replace(/_/g, " ")} · Read-only ATT&CK explorer`
              : effectiveAuthStatus === "unmounted"
                ? "Auth endpoints unmounted · Read-only ATT&CK view"
                : "Read-only MITRE ATT&CK explorer"}
          </span>
          {matrixVersion && (
            <Badge variant="outline" className="font-mono text-[11px]">
              ATT&amp;CK Version: {matrixVersion}
            </Badge>
          )}
        </div>

        {selectedTechnique ? (
          <MitreTechniqueDetailPanel
            technique={selectedTechnique}
            matchingSigmaRules={matchingRulesForSelected}
            onBack={handleCloseTechniqueDetail}
          />
        ) : (
          <>
            <Card aria-label="MITRE ATT&CK tactics and techniques explorer">
              <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                <div className="space-y-1">
                  <CardTitle className="flex items-center gap-2 text-base">
                    <Shield className="h-4 w-4 text-primary" aria-hidden="true" />
                    <span>ATT&amp;CK Matrix &amp; Technique Explorer</span>
                    {isMitrePending && (
                      <Badge
                        variant="outline"
                        className="border-amber-500/40 bg-amber-500/10 text-[11px] text-amber-300"
                      >
                        Week 8 Endpoint Pending
                      </Badge>
                    )}
                    {techniquesResult?.supported && (
                      <Badge
                        variant="outline"
                        className="border-emerald-500/40 bg-emerald-500/10 text-[11px] text-emerald-300"
                      >
                        Live ATT&amp;CK API
                      </Badge>
                    )}
                  </CardTitle>
                  <CardDescription>
                    Structured tactic navigation and technique explorer grounded strictly in backend
                    responses. No synthetic tactic hierarchies or inferred IOC mappings are built
                    client-side.
                  </CardDescription>
                </div>

                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={triggerMatrixRefresh}
                  disabled={isLoadingTactics || isLoadingTechniques || isLoadingSigma}
                >
                  <RefreshCw
                    className={
                      isLoadingTactics || isLoadingTechniques || isLoadingSigma
                        ? "mr-1.5 h-3.5 w-3.5 animate-spin"
                        : "mr-1.5 h-3.5 w-3.5"
                    }
                    aria-hidden="true"
                  />
                  Refresh Matrix
                </Button>
              </CardHeader>

              <CardContent className="space-y-4">
                {tacticsError && (
                  <ErrorState
                    title={
                      tacticsError.httpStatus === 401
                        ? "Authentication required for MITRE ATT&CK tactics"
                        : tacticsError.httpStatus === 403
                          ? "Access denied viewing MITRE ATT&CK tactics"
                          : "Unable to load MITRE ATT&CK tactics"
                    }
                    description={tacticsError.classified.userMessage}
                    correlationId={tacticsError.classified.correlationId}
                    onRetry={triggerMatrixRefresh}
                  />
                )}

                {techniquesError && (
                  <ErrorState
                    title={
                      techniquesError.httpStatus === 401
                        ? "Authentication required for MITRE ATT&CK techniques"
                        : techniquesError.httpStatus === 403
                          ? "Access denied viewing MITRE ATT&CK techniques"
                          : "Unable to load MITRE ATT&CK techniques"
                    }
                    description={techniquesError.classified.userMessage}
                    correlationId={techniquesError.classified.correlationId}
                    onRetry={triggerMatrixRefresh}
                  />
                )}

                {isMitrePending && (
                  <div
                    role="status"
                    aria-live="polite"
                    className="flex items-start gap-2.5 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2.5 text-xs text-amber-200"
                  >
                    <Clock className="mt-0.5 h-4 w-4 shrink-0 text-amber-300" aria-hidden="true" />
                    <div className="space-y-1">
                      <p className="font-medium text-foreground">
                        Dedicated MITRE Knowledge API Not Mounted Yet (HTTP 404)
                      </p>
                      <p className="text-muted-foreground">
                        <code>GET /api/v1/mitre/tactics</code> and{" "}
                        <code>GET /api/v1/mitre/techniques</code> await DJ &amp; Pranjal Week 8
                        implementation. Curated Sigma rule ATT&amp;CK mappings from mounted{" "}
                        <code>/api/v1/detections/rules/sigma</code> are shown below without
                        inventing unverified technique definitions.
                      </p>
                    </div>
                  </div>
                )}

                <form
                  onSubmit={handleApplySearch}
                  className="flex flex-wrap items-end gap-3 rounded-md border bg-muted/20 p-3"
                  aria-label="Filter MITRE ATT&CK techniques"
                >
                  <label className="min-w-[200px] flex-1 space-y-1 text-xs">
                    <span className="font-medium text-muted-foreground">
                      Search Technique ID or Name
                    </span>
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
                        placeholder="e.g. T1059.001 or PowerShell..."
                        aria-label="Search MITRE techniques"
                        className="h-9 w-full rounded-md border border-input bg-background pl-8 pr-3 text-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                      />
                    </div>
                  </label>
                  <label className="w-36 space-y-1 text-xs">
                    <span className="font-medium text-muted-foreground">Source Version</span>
                    <input
                      type="text"
                      value={sourceVersionInput}
                      onChange={(e) => setSourceVersionInput(e.target.value.slice(0, 32))}
                      placeholder="e.g. 16.1"
                      aria-label="Filter by MITRE source version"
                      className="h-9 w-full rounded-md border border-input bg-background px-2.5 font-mono text-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                    />
                  </label>
                  <label className="flex h-9 cursor-pointer items-center gap-2 rounded-md border border-input bg-background px-3 text-xs">
                    <input
                      type="checkbox"
                      checked={includeSubtechniques}
                      onChange={(e) => {
                        setIncludeSubtechniques(e.target.checked)
                        setOffset(0)
                      }}
                      aria-label="Include sub-techniques"
                      className="h-3.5 w-3.5"
                    />
                    <span>Include Sub-techniques</span>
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

                {tacticsResult?.supported && tactics.length > 0 && (
                  <div className="space-y-2">
                    <h3 className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                      Tactics ({tactics.length})
                    </h3>
                    <div
                      role="group"
                      aria-label="MITRE ATT&CK tactic navigation"
                      className="flex flex-wrap gap-2"
                    >
                      <Button
                        type="button"
                        size="sm"
                        variant={selectedTactic === "" ? "default" : "outline"}
                        aria-pressed={selectedTactic === ""}
                        onClick={() => {
                          setSelectedTactic("")
                          setOffset(0)
                        }}
                      >
                        All Tactics
                      </Button>
                      {tactics.map((tac) => {
                        const key = tac.short_name || tac.tactic_id
                        const active = selectedTactic.toLowerCase() === key.toLowerCase()
                        return (
                          <Button
                            key={tac.tactic_id}
                            type="button"
                            size="sm"
                            variant={active ? "default" : "outline"}
                            aria-pressed={active}
                            onClick={() => {
                              setSelectedTactic(key)
                              setOffset(0)
                            }}
                          >
                            <span>{tac.name}</span>
                            {typeof tac.technique_count === "number" && (
                              <span className="ml-1.5 font-mono text-[11px] opacity-80">
                                ({tac.technique_count})
                              </span>
                            )}
                          </Button>
                        )
                      })}
                    </div>
                  </div>
                )}

                {isLoadingTechniques && !techniquesResult && !techniquesError && (
                  <LoadingState
                    text="Loading MITRE ATT&CK techniques..."
                    className="h-[160px]"
                  />
                )}

                {!isLoadingTechniques &&
                  !techniquesError &&
                  techniquesResult?.supported &&
                  techniques.length === 0 && (
                    <EmptyState
                      title="No MITRE techniques matched"
                      description="No techniques or sub-techniques matched your tactic/search filter."
                      actionLabel="Reset Filters"
                      onAction={handleResetFilters}
                      className="h-[150px]"
                    />
                  )}

                {!techniquesError && techniquesResult?.supported && techniques.length > 0 && (
                  <>
                    <div className="overflow-x-auto">
                      <Table aria-label="MITRE ATT&CK techniques table">
                        <TableHeader>
                          <TableRow>
                            <TableHead>Technique ID</TableHead>
                            <TableHead>Name</TableHead>
                            <TableHead>Tactics</TableHead>
                            <TableHead>Related IOCs</TableHead>
                            <TableHead>Reference</TableHead>
                            <TableHead className="text-right">Detail</TableHead>
                          </TableRow>
                        </TableHeader>
                        <TableBody>
                          {techniques.map((tech) => {
                            const primaryRef = tech.external_references[0]
                            const safeRefUrl = primaryRef
                              ? validateSafeExternalHttpUrl(primaryRef.url)
                              : null
                            const displayId = tech.sub_technique_id ?? tech.technique_id

                            return (
                              <TableRow key={`${tech.technique_id}-${tech.sub_technique_id ?? "root"}`}>
                                <TableCell className="font-mono text-xs">
                                  <div>{displayId}</div>
                                  {tech.revoked === true && (
                                    <Badge
                                      variant="outline"
                                      className="mt-1 border-red-500/40 bg-red-500/10 text-[10px] text-red-300"
                                    >
                                      Revoked
                                    </Badge>
                                  )}
                                  {tech.deprecated === true && (
                                    <Badge
                                      variant="outline"
                                      className="mt-1 border-amber-500/40 bg-amber-500/10 text-[10px] text-amber-300"
                                    >
                                      Deprecated
                                    </Badge>
                                  )}
                                  {(tech.revoked === null || tech.deprecated === null) && (
                                    <Badge
                                      variant="outline"
                                      className="mt-1 border-slate-500/40 bg-slate-500/10 text-[10px] text-slate-300"
                                    >
                                      Lifecycle Status Unknown
                                    </Badge>
                                  )}
                                </TableCell>
                                <TableCell className="text-xs font-medium text-foreground">
                                  <div>{tech.name}</div>
                                  {tech.platforms.length > 0 && (
                                    <div className="mt-0.5 text-[11px] font-normal text-muted-foreground">
                                      Platforms: {tech.platforms.slice(0, 3).join(", ")}
                                    </div>
                                  )}
                                </TableCell>
                                <TableCell className="text-xs">
                                  <div className="flex flex-wrap gap-1">
                                    {tech.tactics.map((t) => (
                                      <Badge
                                        key={`${displayId}-${t}`}
                                        variant="outline"
                                        className="font-mono text-[10px]"
                                      >
                                        {t}
                                      </Badge>
                                    ))}
                                  </div>
                                </TableCell>
                                <TableCell className="font-mono text-xs">
                                  {tech.related_ioc_count ?? tech.related_iocs.length}
                                </TableCell>
                                <TableCell className="text-xs">
                                  {safeRefUrl ? (
                                    <a
                                      href={safeRefUrl}
                                      target="_blank"
                                      rel="noopener noreferrer"
                                      className="inline-flex items-center gap-1 text-primary underline-offset-2 hover:underline"
                                    >
                                      <span>{primaryRef.source_name}</span>
                                      <ExternalLink className="h-3 w-3" aria-hidden="true" />
                                    </a>
                                  ) : primaryRef?.url || primaryRef?.unsafe_url_blocked ? (
                                    <span className="font-mono text-[11px] text-amber-300">
                                      [Unsafe URL blocked]
                                    </span>
                                  ) : (
                                    <span className="text-muted-foreground">—</span>
                                  )}
                                </TableCell>
                                <TableCell className="text-right">
                                  <Button
                                    type="button"
                                    variant="outline"
                                    size="sm"
                                    data-focus-restore-key={displayId}
                                    onClick={() => {
                                      restoreFocusTechKeyRef.current = displayId
                                      shouldRestoreFocusRef.current = false
                                      setSelectedTechnique(tech)
                                    }}
                                  >
                                    Inspect
                                  </Button>
                                </TableCell>
                              </TableRow>
                            )
                          })}
                        </TableBody>
                      </Table>
                    </div>

                    <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
                      <span>
                        Showing {techniques.length} of {techniquesResult.total} techniques
                      </span>
                      <div className="flex items-center gap-2">
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          disabled={offset === 0 || isLoadingTechniques}
                          onClick={() =>
                            setOffset((prev) => Math.max(0, prev - DEFAULT_RECENT_EVENTS_LIMIT))
                          }
                        >
                          <ChevronLeft className="mr-1 h-3.5 w-3.5" aria-hidden="true" />
                          Previous
                        </Button>
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          disabled={!techniquesResult.has_more || isLoadingTechniques}
                          onClick={() => setOffset((prev) => prev + DEFAULT_RECENT_EVENTS_LIMIT)}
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

            <Card aria-label="Curated Sigma rule ATT&CK mappings">
              <CardHeader>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <CardTitle className="flex items-center gap-2 text-base">
                    <span>Curated Sigma Catalog ATT&amp;CK Tags</span>
                    <Badge
                      variant="outline"
                      className="border-emerald-500/40 bg-emerald-500/10 text-[11px] text-emerald-300"
                    >
                      Live Backend Route (/api/v1/detections/rules/sigma)
                    </Badge>
                  </CardTitle>
                  <Link
                    href="/detections"
                    className="text-xs font-medium text-primary underline-offset-4 hover:underline"
                  >
                    Open Full Sigma Catalog
                  </Link>
                </div>
                <CardDescription>
                  Read-only technique and tactic tags declared inside AutoSOC curated Sigma YAML
                  detection rules. Displayed verbatim from the backend without inferring external
                  descriptions or IOC associations.
                </CardDescription>
              </CardHeader>

              <CardContent className="space-y-4">
                {isLoadingSigma && !sigmaCatalog && !sigmaError && (
                  <LoadingState
                    text="Loading Sigma rule ATT&CK mappings..."
                    className="h-[140px]"
                  />
                )}

                {sigmaError && (
                  <ErrorState
                    title="Unable to load Sigma ATT&CK coverage"
                    description={sigmaError.classified.userMessage}
                    correlationId={sigmaError.classified.correlationId}
                    onRetry={triggerMatrixRefresh}
                  />
                )}

                {!isLoadingSigma && !sigmaError && sigmaCoverage.tactics.length > 0 && (
                  <div className="space-y-2">
                    <h3 className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                      Tactics Declared Across Loaded Rules ({sigmaCoverage.tactics.length})
                    </h3>
                    <div
                      role="group"
                      aria-label="Filter Sigma ATT&CK coverage by tactic"
                      className="flex flex-wrap gap-1.5"
                    >
                      <Button
                        type="button"
                        size="sm"
                        variant={selectedTactic === "" ? "default" : "outline"}
                        aria-pressed={selectedTactic === ""}
                        onClick={() => setSelectedTactic("")}
                      >
                        All Tactics
                      </Button>
                      {sigmaCoverage.tactics.map((tactic) => {
                        const active = selectedTactic.toLowerCase() === tactic.toLowerCase()
                        return (
                          <Button
                            key={tactic}
                            type="button"
                            size="sm"
                            variant={active ? "default" : "outline"}
                            aria-pressed={active}
                            onClick={() => setSelectedTactic(tactic)}
                          >
                            {tactic}
                          </Button>
                        )
                      })}
                    </div>
                  </div>
                )}

                {!isLoadingSigma &&
                  !sigmaError &&
                  filteredSigmaTechniques.length === 0 && (
                    <EmptyState
                      title="No Sigma ATT&CK mappings matched"
                      description="No loaded Sigma detection rules declare ATT&CK tags matching the current filter."
                      className="h-[130px]"
                    />
                  )}

                {!sigmaError && filteredSigmaTechniques.length > 0 && (
                  <div className="overflow-x-auto">
                    <Table aria-label="Sigma rule ATT&CK technique coverage">
                      <TableHeader>
                        <TableRow>
                          <TableHead>Technique ID</TableHead>
                          <TableHead>Declared Tactics</TableHead>
                          <TableHead>Mapped Sigma Rules</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {filteredSigmaTechniques.map((row) => (
                          <TableRow key={row.techniqueId}>
                            <TableCell className="font-mono text-xs">{row.techniqueId}</TableCell>
                            <TableCell className="text-xs">
                              <div className="flex flex-wrap gap-1">
                                {row.tactics.length > 0 ? (
                                  row.tactics.map((tac) => (
                                    <Badge
                                      key={`${row.techniqueId}-${tac}`}
                                      variant="outline"
                                      className="font-mono text-[10px]"
                                    >
                                      {tac}
                                    </Badge>
                                  ))
                                ) : (
                                  <span className="text-muted-foreground">—</span>
                                )}
                              </div>
                            </TableCell>
                            <TableCell className="text-xs">
                              <ul className="space-y-1">
                                {row.rules.map((r) => (
                                  <li key={r.rule_id} className="flex flex-wrap items-center gap-1.5">
                                    <span className="font-medium text-foreground">{r.title}</span>
                                    <Badge variant="outline" className="font-mono text-[10px]">
                                      {r.level}
                                    </Badge>
                                  </li>
                                ))}
                              </ul>
                            </TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  </div>
                )}
              </CardContent>
            </Card>
          </>
        )}
      </div>
    </PageContainer>
  )
}
