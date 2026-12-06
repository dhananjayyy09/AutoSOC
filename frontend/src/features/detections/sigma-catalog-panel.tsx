"use client"

import * as React from "react"
import Link from "next/link"
import { BookMarked, BookOpen, ChevronLeft, ChevronRight, FilterX, Info, RefreshCw, Search, Shield } from "lucide-react"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import { SeverityBadge } from "@/components/ui/severity-badge"
import { LoadingState } from "@/components/ui/loading-state"
import { ErrorState } from "@/components/ui/error-state"
import { EmptyState } from "@/components/ui/empty-state"
import { formatDetectionUtcTimestamp, mapDetectionSeverityLevel } from "./detection-status-badge"
import {
  DEFAULT_RECENT_EVENTS_LIMIT,
  MAX_QUERY_LIMIT,
  MAX_QUERY_OFFSET,
  MAX_SIGMA_FILTER_TOKEN_LENGTH,
  SIGMA_FILTER_TOKEN_PATTERN,
  fetchSigmaEngineStatus,
  fetchSigmaRules,
  hasUnsafeControlChars,
  normalizeMitreTechniqueIdParam,
} from "@/lib/api"
import { buildKnowledgeHref, buildMitreHref } from "@/navigation/phase3-navigation"
import { classifyApiFailure } from "@/hooks/error-classification"
import type {
  SigmaEngineStatusResponse,
  SigmaRuleCatalogListResponse,
  SigmaRuleCatalogQueryParams,
  SigmaRuleLevel,
} from "@/types"

export interface SigmaCatalogFilterState {
  level: "" | SigmaRuleLevel
  status: string
  product: string
  category: string
  service: string
  limit: number
  offset: number
}

export const DEFAULT_SIGMA_CATALOG_FILTERS: SigmaCatalogFilterState = {
  level: "",
  status: "",
  product: "",
  category: "",
  service: "",
  limit: DEFAULT_RECENT_EVENTS_LIMIT,
  offset: 0,
}

const SIGMA_LEVEL_OPTIONS: ReadonlyArray<{ value: "" | SigmaRuleLevel; label: string }> = [
  { value: "", label: "All levels" },
  { value: "critical", label: "Critical" },
  { value: "high", label: "High" },
  { value: "medium", label: "Medium" },
  { value: "low", label: "Low" },
  { value: "informational", label: "Informational" },
]

function statusBadgeStyle(status: string): string {
  switch (status) {
    case "ready":
      return "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
    case "degraded":
      return "border-amber-500/40 bg-amber-500/10 text-amber-300"
    case "unavailable":
      return "border-red-500/40 bg-red-500/10 text-red-300"
    default:
      return "border-slate-500/40 bg-slate-500/10 text-slate-300"
  }
}

export function SigmaCatalogPanel({
  initialRuleId = null,
}: {
  initialRuleId?: string | null
} = {}) {
  const [statusInput, setStatusInput] = React.useState("")
  const [productInput, setProductInput] = React.useState("")
  const [categoryInput, setCategoryInput] = React.useState("")
  const [serviceInput, setServiceInput] = React.useState("")
  const [validationError, setValidationError] = React.useState<string | null>(null)

  const [filters, setFilters] = React.useState<SigmaCatalogFilterState>(
    DEFAULT_SIGMA_CATALOG_FILTERS
  )
  const [catalog, setCatalog] = React.useState<SigmaRuleCatalogListResponse | null>(null)
  const [engineStatus, setEngineStatus] = React.useState<SigmaEngineStatusResponse | null>(null)
  const [isLoadingCatalog, setIsLoadingCatalog] = React.useState(true)
  const [isLoadingStatus, setIsLoadingStatus] = React.useState(true)
  const [catalogError, setCatalogError] = React.useState<string | null>(null)
  const [catalogErrorCorrelationId, setCatalogErrorCorrelationId] = React.useState<string | null>(
    null
  )
  const [statusError, setStatusError] = React.useState<string | null>(null)
  const [statusErrorCorrelationId, setStatusErrorCorrelationId] = React.useState<string | null>(
    null
  )
  const [statusRefreshTick, setStatusRefreshTick] = React.useState(0)
  const [catalogRefreshTick, setCatalogRefreshTick] = React.useState(0)

  const statusCounterRef = React.useRef(0)
  const catalogCounterRef = React.useRef(0)
  const isMountedRef = React.useRef(true)

  React.useEffect(() => {
    isMountedRef.current = true
    return () => {
      isMountedRef.current = false
    }
  }, [])

  React.useEffect(() => {
    let cancelled = false
    const reqId = ++statusCounterRef.current

    fetchSigmaEngineStatus()
      .then((res) => {
        if (cancelled || !isMountedRef.current || statusCounterRef.current !== reqId) return
        setEngineStatus(res)
        setStatusError(null)
        setStatusErrorCorrelationId(null)
      })
      .catch((err) => {
        if (cancelled || !isMountedRef.current || statusCounterRef.current !== reqId) return
        setEngineStatus(null)
        const classified = classifyApiFailure(err, "Unable to load Sigma engine status.")
        setStatusError(
          classified.category === "network"
            ? "Unable to reach the backend Sigma status endpoint."
            : classified.userMessage
        )
        setStatusErrorCorrelationId(classified.correlationId ?? null)
      })
      .finally(() => {
        if (!cancelled && isMountedRef.current && statusCounterRef.current === reqId) {
          setIsLoadingStatus(false)
        }
      })

    return () => {
      cancelled = true
    }
  }, [statusRefreshTick])

  React.useEffect(() => {
    let cancelled = false
    const reqId = ++catalogCounterRef.current

    const queryParams: SigmaRuleCatalogQueryParams = {
      level: filters.level || undefined,
      status: filters.status || undefined,
      product: filters.product || undefined,
      category: filters.category || undefined,
      service: filters.service || undefined,
      limit: filters.limit,
      offset: filters.offset,
    }

    fetchSigmaRules(queryParams)
      .then((res) => {
        if (cancelled || !isMountedRef.current || catalogCounterRef.current !== reqId) return
        setCatalog(res)
        setCatalogError(null)
        setCatalogErrorCorrelationId(null)
      })
      .catch((err) => {
        if (cancelled || !isMountedRef.current || catalogCounterRef.current !== reqId) return
        setCatalog(null)
        const classified = classifyApiFailure(err, "Unable to load Sigma rule catalog.")
        setCatalogError(
          classified.category === "network"
            ? "Unable to reach the backend Sigma catalog endpoint."
            : classified.userMessage
        )
        setCatalogErrorCorrelationId(classified.correlationId ?? null)
      })
      .finally(() => {
        if (!cancelled && isMountedRef.current && catalogCounterRef.current === reqId) {
          setIsLoadingCatalog(false)
        }
      })

    return () => {
      cancelled = true
    }
  }, [filters, catalogRefreshTick])

  const beginCatalogQueryReset = () => {
    setValidationError(null)
    setIsLoadingCatalog(true)
    setCatalogError(null)
    setCatalogErrorCorrelationId(null)
  }

  const handleApplyFilters = (e: React.FormEvent) => {
    e.preventDefault()
    const tokenFields = [
      ["status", statusInput],
      ["product", productInput],
      ["category", categoryInput],
      ["service", serviceInput],
    ] as const

    for (const [name, raw] of tokenFields) {
      const cleaned = raw.trim().toLowerCase()
      if (!cleaned) continue
      if (
        cleaned.length > MAX_SIGMA_FILTER_TOKEN_LENGTH ||
        hasUnsafeControlChars(cleaned) ||
        !SIGMA_FILTER_TOKEN_PATTERN.test(cleaned)
      ) {
        setValidationError(
          `${name} filter must be 1-${MAX_SIGMA_FILTER_TOKEN_LENGTH} alphanumeric/'.'/'_'/'-' characters.`
        )
        return
      }
    }

    beginCatalogQueryReset()
    setFilters((prev) => ({
      ...prev,
      status: statusInput.trim().toLowerCase(),
      product: productInput.trim().toLowerCase(),
      category: categoryInput.trim().toLowerCase(),
      service: serviceInput.trim().toLowerCase(),
      offset: 0,
    }))
  }

  const handleResetFilters = () => {
    setStatusInput("")
    setProductInput("")
    setCategoryInput("")
    setServiceInput("")
    beginCatalogQueryReset()
    setFilters(DEFAULT_SIGMA_CATALOG_FILTERS)
  }

  const handleRefreshAll = () => {
    setIsLoadingStatus(true)
    setStatusError(null)
    setStatusErrorCorrelationId(null)
    beginCatalogQueryReset()
    setStatusRefreshTick((t) => t + 1)
    setCatalogRefreshTick((t) => t + 1)
  }

  const items = catalog?.items ?? []
  const total = catalog?.total ?? 0
  const currentOffset = catalog?.offset ?? filters.offset
  const currentLimit = catalog?.limit ?? filters.limit
  const currentPage = Math.floor(currentOffset / currentLimit) + 1
  const totalPages = Math.max(1, Math.ceil(total / currentLimit))
  const hasPrevious = !isLoadingCatalog && currentOffset > 0
  const hasNext = Boolean(
    !isLoadingCatalog && catalog?.has_more && currentOffset + currentLimit <= MAX_QUERY_OFFSET
  )
  const isOutOfRangePage = Boolean(
    !isLoadingCatalog && !catalogError && catalog && items.length === 0 && total > 0 && currentOffset > 0
  )

  const runtimeDisabled = Boolean(
    (engineStatus && !engineStatus.runtime_enabled) ||
      (!engineStatus && catalog && !catalog.runtime_enabled)
  )

  const hasActiveFilters = Boolean(
    filters.level ||
      filters.status ||
      filters.product ||
      filters.category ||
      filters.service ||
      filters.limit !== DEFAULT_SIGMA_CATALOG_FILTERS.limit ||
      filters.offset > 0
  )

  const formatHookStatus = (active: boolean, runtimeEnabled: boolean): string => {
    if (!runtimeEnabled) {
      return active ? "Standby (Runtime Disabled)" : "Inactive"
    }
    return active ? "Active" : "Inactive"
  }

  return (
    <div className="space-y-6">
      {/* Read-Only Sigma Engine Status Card */}
      <Card aria-label="Sigma engine operational status">
        <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div className="space-y-1">
            <CardTitle className="flex items-center gap-2 text-lg">
              <Shield className="h-4 w-4 text-primary" aria-hidden="true" />
              Sigma Engine Operational Status
            </CardTitle>
            <CardDescription>
              Read-only diagnostics (
              <code className="font-mono text-[11px]">GET /api/v1/detections/rules/sigma/status</code>
              ). Inspecting status does not activate runtime detection.
            </CardDescription>
          </div>
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={handleRefreshAll}
            disabled={isLoadingStatus || isLoadingCatalog}
            aria-label="Refresh Sigma catalog and status"
          >
            <RefreshCw
              className={`mr-1.5 h-3.5 w-3.5 ${
                isLoadingStatus || isLoadingCatalog ? "animate-spin" : ""
              }`}
              aria-hidden="true"
            />
            Refresh
          </Button>
        </CardHeader>
        <CardContent aria-busy={isLoadingStatus}>
          {isLoadingStatus && !engineStatus && (
            <LoadingState text="Checking read-only Sigma operational status..." className="h-[140px]" />
          )}

          {!isLoadingStatus && statusError && (
            <ErrorState
              title="Unable to Load Sigma Status"
              description={statusError}
              correlationId={statusErrorCorrelationId}
              onRetry={handleRefreshAll}
              isRetrying={isLoadingStatus}
              className="h-[160px]"
            />
          )}

          {!statusError && engineStatus && (
            <div className="space-y-3 text-xs">
              {!engineStatus.runtime_enabled && (
                <div
                  role="note"
                  aria-label="Sigma runtime detection disabled notice"
                  className="flex items-start gap-2 rounded-md border border-slate-500/30 bg-slate-500/10 px-3 py-2 text-xs text-muted-foreground"
                >
                  <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-slate-300" aria-hidden="true" />
                  <p>
                    <span className="font-medium text-foreground">
                      Runtime detection is disabled ({engineStatus.status.toUpperCase()}):
                    </span>{" "}
                    An available rule catalog or hook check does not activate event-time Sigma scanning.
                  </p>
                </div>
              )}

              <div className="flex flex-wrap items-center gap-2">
                <Badge variant="outline" className={statusBadgeStyle(engineStatus.status)}>
                  Status: {engineStatus.status.toUpperCase()}
                </Badge>
                <Badge variant="outline">
                  Runtime Detection: {engineStatus.runtime_enabled ? "Enabled" : "Disabled (Default)"}
                </Badge>
                <Badge variant="outline">
                  Catalog: {engineStatus.catalog_available ? "Available" : "Unavailable"}
                </Badge>
                <Badge variant="outline">
                  Engine: {engineStatus.engine_available ? "Available" : "Inactive"}
                </Badge>
                <Badge variant="outline">
                  Loaded Rules: {engineStatus.loaded_rules_count}
                </Badge>
                <Badge variant="outline">
                  Invalid Rules: {engineStatus.invalid_rules_count}
                </Badge>
                <Badge variant="outline">
                  HTTP Hook:{" "}
                  {formatHookStatus(
                    engineStatus.http_ingestion_hook_active,
                    engineStatus.runtime_enabled
                  )}
                </Badge>
                <Badge variant="outline">
                  Kafka Hook:{" "}
                  {formatHookStatus(
                    engineStatus.kafka_ingestion_hook_active,
                    engineStatus.runtime_enabled
                  )}
                </Badge>
              </div>
              <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-muted-foreground">
                {engineStatus.diagnostic_message ? (
                  <p className="break-words">{engineStatus.diagnostic_message}</p>
                ) : (
                  <span />
                )}
                <span className="font-mono" title={engineStatus.checked_at}>
                  Checked: {formatDetectionUtcTimestamp(engineStatus.checked_at)}
                </span>
              </div>
              {engineStatus.diagnostics.length > 0 && (
                <ul className="space-y-1 rounded border bg-muted/20 p-2">
                  {engineStatus.diagnostics.map((diag, idx) => (
                    <li key={`${diag.source_name}-${idx}`} className="break-words font-mono text-[11px]">
                      [{diag.error_type}] {diag.source_name}: {diag.message}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}
        </CardContent>
      </Card>

      {/* Sanitized Sigma Rule Catalog */}
      <Card aria-label="Sanitized Sigma rule catalog">
        <CardHeader className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
          <div className="space-y-1">
            <CardTitle className="flex items-center gap-2 text-lg">
              <BookMarked className="h-4 w-4 text-primary" aria-hidden="true" />
              Curated Sigma Rule Catalog
            </CardTitle>
            <CardDescription>
              Read-only sanitized metadata (
              <code className="font-mono text-[11px]">GET /api/v1/detections/rules/sigma</code>)
              excluding internal filesystem paths and raw YAML.
            </CardDescription>
          </div>
          {catalog && !catalogError && (
            <div className="flex flex-wrap items-center gap-2">
              {runtimeDisabled && (
                <Badge variant="outline" className="border-slate-500/40 bg-slate-500/10 font-mono text-xs text-slate-300">
                  Runtime: Disabled
                </Badge>
              )}
              <Badge variant="outline" className="font-mono text-xs">
                Catalog Total: {total}
              </Badge>
            </div>
          )}
        </CardHeader>

        <CardContent className="space-y-4">
          <form
            onSubmit={handleApplyFilters}
            aria-label="Filter Sigma rule catalog"
            className="grid gap-3 rounded-md border bg-muted/20 p-3 sm:grid-cols-2 lg:grid-cols-7"
          >
            <div className="space-y-1">
              <label htmlFor="sigma-level" className="text-xs font-medium text-muted-foreground">
                Level
              </label>
              <select
                id="sigma-level"
                aria-label="Filter Sigma rules by level"
                value={filters.level}
                onChange={(e) => {
                  beginCatalogQueryReset()
                  setFilters((prev) => ({
                    ...prev,
                    level: e.target.value as "" | SigmaRuleLevel,
                    offset: 0,
                  }))
                }}
                className="w-full rounded-md border bg-background px-2 py-1.5 text-xs"
              >
                {SIGMA_LEVEL_OPTIONS.map((opt) => (
                  <option key={opt.value || "all"} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </div>

            <div className="space-y-1">
              <label htmlFor="sigma-product" className="text-xs font-medium text-muted-foreground">
                Product
              </label>
              <input
                id="sigma-product"
                aria-label="Filter Sigma rules by product"
                type="text"
                maxLength={MAX_SIGMA_FILTER_TOKEN_LENGTH}
                value={productInput}
                onChange={(e) => setProductInput(e.target.value)}
                placeholder="windows, linux..."
                className="w-full rounded-md border bg-background px-2 py-1.5 font-mono text-xs"
              />
            </div>

            <div className="space-y-1">
              <label htmlFor="sigma-category" className="text-xs font-medium text-muted-foreground">
                Category
              </label>
              <input
                id="sigma-category"
                aria-label="Filter Sigma rules by category"
                type="text"
                maxLength={MAX_SIGMA_FILTER_TOKEN_LENGTH}
                value={categoryInput}
                onChange={(e) => setCategoryInput(e.target.value)}
                placeholder="process_creation..."
                className="w-full rounded-md border bg-background px-2 py-1.5 font-mono text-xs"
              />
            </div>

            <div className="space-y-1">
              <label htmlFor="sigma-service" className="text-xs font-medium text-muted-foreground">
                Service
              </label>
              <input
                id="sigma-service"
                aria-label="Filter Sigma rules by service"
                type="text"
                maxLength={MAX_SIGMA_FILTER_TOKEN_LENGTH}
                value={serviceInput}
                onChange={(e) => setServiceInput(e.target.value)}
                placeholder="sysmon, sudo..."
                className="w-full rounded-md border bg-background px-2 py-1.5 font-mono text-xs"
              />
            </div>

            <div className="space-y-1">
              <label htmlFor="sigma-status" className="text-xs font-medium text-muted-foreground">
                Rule Status
              </label>
              <input
                id="sigma-status"
                aria-label="Filter Sigma rules by status"
                type="text"
                maxLength={MAX_SIGMA_FILTER_TOKEN_LENGTH}
                value={statusInput}
                onChange={(e) => setStatusInput(e.target.value)}
                placeholder="experimental..."
                className="w-full rounded-md border bg-background px-2 py-1.5 font-mono text-xs"
              />
            </div>

            <div className="space-y-1">
              <label htmlFor="sigma-limit" className="text-xs font-medium text-muted-foreground">
                Page Size
              </label>
              <select
                id="sigma-limit"
                aria-label="Sigma catalog page size"
                value={String(filters.limit)}
                onChange={(e) => {
                  const nextLimit = Math.min(
                    Math.max(Number(e.target.value) || 20, 1),
                    MAX_QUERY_LIMIT
                  )
                  beginCatalogQueryReset()
                  setFilters((prev) => ({ ...prev, limit: nextLimit, offset: 0 }))
                }}
                className="w-full rounded-md border bg-background px-2 py-1.5 text-xs"
              >
                {[10, 20, 50, 100].map((size) => (
                  <option key={size} value={String(size)}>
                    {size} per page
                  </option>
                ))}
              </select>
            </div>

            <div className="flex flex-wrap items-end gap-2">
              <Button type="submit" size="sm" variant="default" className="h-8" disabled={isLoadingCatalog}>
                <Search className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
                Apply
              </Button>
              {hasActiveFilters && (
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={handleResetFilters}
                  disabled={isLoadingCatalog}
                  className="h-8"
                >
                  <FilterX className="mr-1 h-3.5 w-3.5" aria-hidden="true" />
                  Reset
                </Button>
              )}
            </div>
          </form>

          {validationError && (
            <p role="alert" className="rounded border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive">
              {validationError}
            </p>
          )}

          {isLoadingCatalog && !catalog && (
            <LoadingState text="Loading Sigma rule catalog..." className="h-[220px]" />
          )}

          {!isLoadingCatalog && catalogError && (
            <ErrorState
              title="Unable to Load Sigma Catalog"
              description={catalogError}
              correlationId={catalogErrorCorrelationId}
              onRetry={handleRefreshAll}
              isRetrying={isLoadingCatalog}
              className="h-[220px]"
            />
          )}

          {isOutOfRangePage && (
            <EmptyState
              title="No Sigma rules on this page"
              description={`Page ${currentPage} exceeds the ${total} matching Sigma rules. Return to Page 1 to inspect the catalog.`}
              actionLabel="Return to Page 1"
              onAction={() => {
                beginCatalogQueryReset()
                setFilters((prev) => ({ ...prev, offset: 0 }))
              }}
              className="h-[220px]"
            />
          )}

          {!isLoadingCatalog && !catalogError && !isOutOfRangePage && items.length === 0 && (
            <EmptyState
              title="No matching Sigma rules"
              description={
                catalog && !catalog.catalog_available
                  ? "Sigma rule catalog is currently unavailable."
                  : "No curated Sigma rules matched the active catalog filters."
              }
              actionLabel={hasActiveFilters ? "Reset Filters" : undefined}
              onAction={hasActiveFilters ? handleResetFilters : undefined}
              className="h-[220px]"
            />
          )}

          {!catalogError && items.length > 0 && (
            <div className="space-y-3" aria-busy={isLoadingCatalog}>
              {isLoadingCatalog && (
                <div
                  role="status"
                  aria-live="polite"
                  className="flex items-center gap-2 rounded-md border bg-muted/40 px-3 py-1.5 text-xs text-muted-foreground"
                >
                  <RefreshCw className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                  <span>Updating Sigma rule catalog...</span>
                </div>
              )}

              <ul aria-label="Curated Sigma rules" className="grid gap-3 md:grid-cols-2">
                {items.map((rule) => {
                  const sevLevel = mapDetectionSeverityLevel(rule.severity)
                  const logsourceParts = [
                    rule.logsource.product,
                    rule.logsource.category,
                    rule.logsource.service,
                  ]
                    .filter(Boolean)
                    .join(" / ")

                  const isHighlightedRule =
                    Boolean(initialRuleId) && rule.rule_id === initialRuleId
                  const firstSafeTech =
                    rule.mitre_techniques
                      .map((tech) => normalizeMitreTechniqueIdParam(tech))
                      .find((tech): tech is string => tech !== null) ?? null
                  const sigmaReturnHref = isHighlightedRule
                    ? `/detections?tab=sigma&rule_id=${encodeURIComponent(rule.rule_id)}`
                    : "/detections?tab=sigma"

                  return (
                    <li
                      key={rule.rule_id}
                      className={`min-w-0 space-y-2 overflow-hidden rounded-md border p-3 text-xs ${
                        isHighlightedRule
                          ? "border-primary/60 bg-primary/10"
                          : "bg-muted/20"
                      }`}
                    >
                      <div className="flex flex-wrap items-start justify-between gap-2">
                        <div className="min-w-0 flex-1 space-y-0.5">
                          <p className="break-words text-sm font-semibold text-foreground">
                            {rule.title}
                          </p>
                          <p className="break-all font-mono text-[11px] text-muted-foreground">
                            {rule.rule_id}
                          </p>
                        </div>
                        <div className="flex shrink-0 flex-wrap items-center gap-1.5">
                          {sevLevel ? (
                            <SeverityBadge level={sevLevel} />
                          ) : (
                            <Badge variant="outline">{rule.level}</Badge>
                          )}
                          <Badge variant="outline" className="font-mono text-[11px]">
                            {rule.status}
                          </Badge>
                        </div>
                      </div>

                      <p className="break-words text-muted-foreground">{rule.description}</p>

                      <div className="space-y-1 border-t pt-2 text-[11px] text-muted-foreground">
                        <div className="flex flex-wrap gap-3">
                          <span className="font-mono">Logsource: {logsourceParts || "—"}</span>
                          <span className="font-mono">Version: {rule.rule_version}</span>
                        </div>
                        <p className="break-all font-mono">Hash: {rule.rule_hash}</p>
                        {(rule.mitre_techniques.length > 0 || rule.tags.length > 0) && (
                          <div className="flex flex-wrap items-center gap-1 pt-1">
                            {rule.mitre_techniques.map((tech) => {
                              const safeTech = normalizeMitreTechniqueIdParam(tech)
                              return safeTech ? (
                                <Link
                                  key={tech}
                                  href={buildMitreHref({
                                    techniqueId: safeTech,
                                    returnTo: sigmaReturnHref,
                                  })}
                                  className="inline-flex items-center rounded border border-primary/40 bg-primary/10 px-1.5 py-0.5 font-mono text-[10px] font-medium text-primary hover:bg-primary/20 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                                >
                                  {tech}
                                </Link>
                              ) : (
                                <Badge key={tech} variant="outline" className="font-mono text-[10px]">
                                  {tech}
                                </Badge>
                              )
                            })}
                            {rule.tags.slice(0, 4).map((tag) => (
                              <Badge key={tag} variant="outline" className="font-mono text-[10px]">
                                {tag}
                              </Badge>
                            ))}
                            {firstSafeTech && (
                              <Link
                                href={buildKnowledgeHref({
                                  mitreTechnique: firstSafeTech,
                                  returnTo: sigmaReturnHref,
                                })}
                                className="ml-1 inline-flex items-center gap-1 font-medium text-primary underline-offset-2 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                              >
                                <BookOpen className="h-3 w-3" aria-hidden="true" />
                                <span>Knowledge Docs</span>
                              </Link>
                            )}
                          </div>
                        )}
                      </div>
                    </li>
                  )
                })}
              </ul>

              <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
                <span>
                  Showing {currentOffset + 1}–{currentOffset + items.length} of {total} rules (Page{" "}
                  {currentPage} of {totalPages})
                </span>
                <div className="flex items-center gap-2">
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={!hasPrevious}
                    onClick={() => {
                      beginCatalogQueryReset()
                      setFilters((prev) => ({
                        ...prev,
                        offset: Math.max(0, currentOffset - currentLimit),
                      }))
                    }}
                    aria-label="Previous Sigma catalog page"
                  >
                    <ChevronLeft className="mr-1 h-3.5 w-3.5" aria-hidden="true" />
                    Previous
                  </Button>
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={!hasNext}
                    onClick={() => {
                      beginCatalogQueryReset()
                      setFilters((prev) => ({
                        ...prev,
                        offset: Math.min(MAX_QUERY_OFFSET, currentOffset + currentLimit),
                      }))
                    }}
                    aria-label="Next Sigma catalog page"
                  >
                    Next
                    <ChevronRight className="ml-1 h-3.5 w-3.5" aria-hidden="true" />
                  </Button>
                </div>
              </div>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  )
}
