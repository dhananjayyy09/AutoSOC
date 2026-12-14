"use client"

import * as React from "react"
import { ChevronLeft, ChevronRight, Eye, FilterX, RefreshCw, Search } from "lucide-react"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import { SeverityBadge } from "@/components/ui/severity-badge"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { LoadingState } from "@/components/ui/loading-state"
import { ErrorState } from "@/components/ui/error-state"
import { EmptyState } from "@/components/ui/empty-state"
import { NormalizationStatusBadge } from "./normalization-status-badge"
import { EnrichmentStatusBadge } from "./enrichment-status-badge"
import { extractZeekDnsDetails } from "./envelope-utils"
import {
  ApiError,
  DEFAULT_RECENT_EVENTS_LIMIT,
  MAX_DOMAIN_LENGTH,
  MAX_EVENT_TYPE_LENGTH,
  MAX_HOST_LENGTH,
  MAX_IP_LENGTH,
  MAX_QUERY_LIMIT,
  MAX_QUERY_OFFSET,
  MAX_SEARCH_LENGTH,
  hasActiveMetadataFlag,
  queryEvents,
} from "@/lib/api"
import { classifyApiFailure } from "@/hooks/error-classification"
import { useAuth } from "@/features/auth"
import type {
  AuthSessionStatus,
  EventCategory,
  NormalizedEventListResult,
  NormalizedEventSortField,
  NormalizedSecurityEvent,
  SecurityEventSource,
  SeverityLevel,
  Week7EventQueryParams,
} from "@/types"

interface NormalizedEventExplorerProps {
  refreshTrigger?: number
  selectedEventKey?: string | null
  initialSearch?: string
  onSelectNormalizedEvent?: (event: NormalizedSecurityEvent) => void
}

interface FilterState {
  appliedSearch: string
  appliedCommandLine: string
  appliedEventType: string
  appliedHost: string
  appliedDomain: string
  appliedIp: string
  appliedSourceIp: string
  appliedDestinationIp: string
  source_type: string
  normalization_status: string
  event_category: string
  severity: string
  start_time: string
  end_time: string
  sort_by: NormalizedEventSortField
  sort_order: "asc" | "desc"
  limit: number
  offset: number
}

const EVENT_TYPE_REGEX = /^[a-z0-9_]+(\.[a-z0-9_]+)*$/
const UNSAFE_CONTROL_CHAR_REGEX =
  /[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/

function isValidIpv4Literal(value: string): boolean {
  if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(value)) return false
  const octets = value.split(".")
  return octets.every((part) => {
    if (part.length > 1 && part.startsWith("0")) return false
    const n = Number(part)
    return Number.isInteger(n) && n >= 0 && n <= 255
  })
}

function isValidIpLiteral(value: string): boolean {
  if (!value || value.length > MAX_IP_LENGTH || /\s/.test(value)) return false
  if (isValidIpv4Literal(value)) return true
  if (!value.includes(":") || value.includes("/") || value.includes("%")) return false

  const doubleColonParts = value.split("::")
  if (doubleColonParts.length > 2) return false

  const leftRaw = doubleColonParts[0] ? doubleColonParts[0].split(":") : []
  const rightRaw =
    doubleColonParts.length === 2 && doubleColonParts[1]
      ? doubleColonParts[1].split(":")
      : []

  if (
    (doubleColonParts[0] !== "" && leftRaw.some((g) => g.length === 0)) ||
    (doubleColonParts.length === 2 &&
      doubleColonParts[1] !== "" &&
      rightRaw.some((g) => g.length === 0))
  ) {
    return false
  }

  let hextetCount = 0
  const allGroups = [...leftRaw, ...rightRaw]
  for (let i = 0; i < allGroups.length; i += 1) {
    const group = allGroups[i]
    const isLast = i === allGroups.length - 1
    if (isLast && group.includes(".")) {
      if (!isValidIpv4Literal(group)) return false
      hextetCount += 2
    } else if (/^[0-9a-fA-F]{1,4}$/.test(group)) {
      hextetCount += 1
    } else {
      return false
    }
  }

  return doubleColonParts.length === 2 ? hextetCount < 8 : hextetCount === 8
}

const DEFAULT_FILTERS: FilterState = {
  appliedSearch: "",
  appliedCommandLine: "",
  appliedEventType: "",
  appliedHost: "",
  appliedDomain: "",
  appliedIp: "",
  appliedSourceIp: "",
  appliedDestinationIp: "",
  source_type: "",
  normalization_status: "",
  event_category: "",
  severity: "",
  start_time: "",
  end_time: "",
  sort_by: "created_at",
  sort_order: "desc",
  limit: DEFAULT_RECENT_EVENTS_LIMIT,
  offset: 0,
}

const SOURCE_OPTIONS: { value: SecurityEventSource; label: string }[] = [
  { value: "zeek", label: "Zeek (conn.log / dns.log)" },
  { value: "sysmon", label: "Sysmon" },
  { value: "suricata", label: "Suricata" },
  { value: "auth", label: "Auth" },
  { value: "windows_event_log", label: "Windows Event Log" },
  { value: "auditd", label: "Auditd (Filter Only)" },
  { value: "osquery", label: "osquery (Filter Only)" },
  { value: "custom", label: "Custom" },
]

const STATUS_OPTIONS = [
  { value: "normalized", label: "Normalized" },
  { value: "normalized_with_warnings", label: "Normalized with Warnings" },
  { value: "failed", label: "Normalization Failed" },
  { value: "unsupported", label: "Unsupported Source" },
]

const CATEGORY_OPTIONS: { value: EventCategory; label: string }[] = [
  { value: "process", label: "Process" },
  { value: "network", label: "Network" },
  { value: "file", label: "File" },
  { value: "registry", label: "Registry" },
  { value: "auth", label: "Auth" },
  { value: "alert", label: "Alert" },
  { value: "unknown", label: "Unknown" },
]

const SEVERITY_OPTIONS = [
  { value: "1", label: "1 - INFO" },
  { value: "2", label: "2 - LOW" },
  { value: "3", label: "3 - MEDIUM" },
  { value: "4", label: "4 - HIGH" },
  { value: "5", label: "5 - CRITICAL" },
]

function mapNumericSeverity(severity: number | null | undefined): SeverityLevel | null {
  switch (severity) {
    case 1:
      return "INFO"
    case 2:
      return "LOW"
    case 3:
      return "MEDIUM"
    case 4:
      return "HIGH"
    case 5:
      return "CRITICAL"
    default:
      return null
  }
}

export function getNormalizedEventKey(evt: NormalizedSecurityEvent): string {
  return evt.event_id ?? `ing:${evt.ingestion_id}`
}

export function NormalizedEventExplorer({
  refreshTrigger = 0,
  selectedEventKey = null,
  initialSearch = "",
  onSelectNormalizedEvent,
}: NormalizedEventExplorerProps) {
  const auth = useAuth()
  const effectiveAuthStatus: AuthSessionStatus = auth.status
  const effectiveUser = auth.user
  const identityScopeKey = `${effectiveAuthStatus}:${effectiveUser?.user_id ?? ""}:${effectiveUser?.tenant_id ?? ""}`
  const sanitizedInitialSearch = React.useMemo(() => {
    const trimmed = typeof initialSearch === "string" ? initialSearch.trim() : ""
    if (!trimmed || UNSAFE_CONTROL_CHAR_REGEX.test(trimmed)) return ""
    return trimmed.slice(0, MAX_SEARCH_LENGTH)
  }, [initialSearch])

  const [searchInput, setSearchInput] = React.useState(() => sanitizedInitialSearch)
  const [commandLineInput, setCommandLineInput] = React.useState("")
  const [eventTypeInput, setEventTypeInput] = React.useState("")
  const [hostInput, setHostInput] = React.useState("")
  const [domainInput, setDomainInput] = React.useState("")
  const [ipInput, setIpInput] = React.useState("")
  const [sourceIpInput, setSourceIpInput] = React.useState("")
  const [destinationIpInput, setDestinationIpInput] = React.useState("")
  const [startLocalInput, setStartLocalInput] = React.useState("")
  const [endLocalInput, setEndLocalInput] = React.useState("")
  const [filterValidationError, setFilterValidationError] = React.useState<string | null>(null)
  const [filters, setFilters] = React.useState<FilterState>(() =>
    sanitizedInitialSearch
      ? { ...DEFAULT_FILTERS, appliedSearch: sanitizedInitialSearch }
      : DEFAULT_FILTERS
  )
  const [result, setResult] = React.useState<NormalizedEventListResult | null>(null)
  const [isLoading, setIsLoading] = React.useState(true)
  const [error, setError] = React.useState<string | null>(null)
  const [errorTitle, setErrorTitle] = React.useState<string>("Unable to Query Normalized Events")
  const [errorCorrelationId, setErrorCorrelationId] = React.useState<string | null>(null)
  const [localRefreshTick, setLocalRefreshTick] = React.useState(0)
  const requestCounterRef = React.useRef(0)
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
      requestCounterRef.current += 1
      setResult(null)
      setError(null)
      setErrorCorrelationId(null)
    }
  }, [effectiveAuthStatus, effectiveUser?.user_id, effectiveUser?.tenant_id])

  const hasActiveFilters = Boolean(
    filters.appliedSearch ||
      filters.appliedCommandLine ||
      filters.appliedEventType ||
      filters.appliedHost ||
      filters.appliedDomain ||
      filters.appliedIp ||
      filters.appliedSourceIp ||
      filters.appliedDestinationIp ||
      filters.source_type ||
      filters.normalization_status ||
      filters.event_category ||
      filters.severity ||
      filters.start_time ||
      filters.end_time ||
      filters.sort_by !== DEFAULT_FILTERS.sort_by ||
      filters.sort_order !== DEFAULT_FILTERS.sort_order ||
      filters.offset > 0
  )

  const buildApiParams = React.useCallback((state: FilterState): Week7EventQueryParams => {
    const parsedSeverity = state.severity ? Number(state.severity) : undefined
    return {
      limit: state.limit,
      offset: state.offset,
      search: state.appliedSearch || undefined,
      command_line: state.appliedCommandLine || undefined,
      event_type: state.appliedEventType || undefined,
      host: state.appliedHost || undefined,
      domain: state.appliedDomain || undefined,
      ip: state.appliedIp || undefined,
      source_ip: state.appliedSourceIp || undefined,
      destination_ip: state.appliedDestinationIp || undefined,
      source_type: state.source_type || undefined,
      normalization_status: state.normalization_status || undefined,
      event_category: state.event_category || undefined,
      severity:
        parsedSeverity && parsedSeverity >= 1 && parsedSeverity <= 5
          ? parsedSeverity
          : undefined,
      start_time: state.start_time || undefined,
      end_time: state.end_time || undefined,
      sort_by: state.sort_by,
      sort_order: state.sort_order,
    }
  }, [])

  React.useEffect(() => {
    if (effectiveAuthStatus === "unauthenticated" && suppressPostLogoutFetchRef.current) {
      return
    }
    const controller = new AbortController()
    const requestId = ++requestCounterRef.current
    const params = buildApiParams(filters)

    queryEvents(params, { signal: controller.signal })
      .then((res) => {
        if (controller.signal.aborted || !isMountedRef.current || requestCounterRef.current !== requestId) return
        setResult(res)
        setError(null)
        setErrorTitle("Unable to Query Normalized Events")
        setErrorCorrelationId(null)
      })
      .catch((err) => {
        if (controller.signal.aborted || !isMountedRef.current || requestCounterRef.current !== requestId) return
        setResult(null)
        const classified = classifyApiFailure(err, "Unable to load normalized events.")
        let detailMessage =
          classified.category === "network"
            ? "Unable to reach the backend event explorer endpoint."
            : classified.userMessage
        if (err instanceof ApiError && err.validationErrors.length > 0) {
          const summary = err.validationErrors
            .slice(0, 2)
            .map((item) => (item.field ? `${item.field}: ${item.message}` : item.message))
            .join("; ")
          if (summary) {
            detailMessage = `${detailMessage} (${summary})`
          }
        }
        const nextTitle =
          err instanceof ApiError && err.status === 401
            ? "Authentication Required"
            : err instanceof ApiError && err.status === 403
              ? "Authorization Required"
              : err instanceof ApiError && err.status === 429
                ? "Rate Limit Exceeded"
                : err instanceof ApiError && (err.status === 400 || err.status === 422)
                  ? "Invalid Explorer Filter"
                  : classified.category === "network" ||
                      classified.category === "timeout" ||
                      (err instanceof ApiError &&
                        (err.status === 502 || err.status === 503 || err.status === 504))
                    ? "Explorer Backend Unavailable"
                    : "Unable to Query Normalized Events"
        setErrorTitle(nextTitle)
        setError(detailMessage)
        setErrorCorrelationId(classified.correlationId ?? null)
      })
      .finally(() => {
        if (!controller.signal.aborted && isMountedRef.current && requestCounterRef.current === requestId) {
          setIsLoading(false)
        }
      })

    return () => controller.abort()
  }, [filters, refreshTrigger, localRefreshTick, buildApiParams, identityScopeKey, effectiveAuthStatus])

  const handleRefresh = () => {
    setIsLoading(true)
    setError(null)
    setErrorTitle("Unable to Query Normalized Events")
    setErrorCorrelationId(null)
    setLocalRefreshTick((t) => t + 1)
  }

  const toUtcIsoOrNull = (localValue: string): string | null => {
    const trimmed = localValue.trim()
    if (!trimmed) return null
    const parsed = new Date(trimmed)
    if (Number.isNaN(parsed.getTime())) return null
    return parsed.toISOString()
  }

  const handleSearchSubmit = (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault()
    setFilterValidationError(null)

    const trimmedSearch = searchInput.trim()
    const trimmedCommandLine = commandLineInput.trim()
    if (trimmedSearch.length > MAX_SEARCH_LENGTH) {
      setFilterValidationError(
        `Search query must not exceed ${MAX_SEARCH_LENGTH} characters.`
      )
      return
    }
    if (trimmedSearch && UNSAFE_CONTROL_CHAR_REGEX.test(trimmedSearch)) {
      setFilterValidationError("Search query must not contain control characters.")
      return
    }
    if (trimmedCommandLine.length > MAX_SEARCH_LENGTH) {
      setFilterValidationError(
        `Command-line search must not exceed ${MAX_SEARCH_LENGTH} characters.`
      )
      return
    }
    if (trimmedCommandLine && UNSAFE_CONTROL_CHAR_REGEX.test(trimmedCommandLine)) {
      setFilterValidationError("Command-line search must not contain control characters.")
      return
    }

    const cleanedEventType = eventTypeInput.trim().toLowerCase()
    if (cleanedEventType.length > MAX_EVENT_TYPE_LENGTH) {
      setFilterValidationError(
        `Event Type must not exceed ${MAX_EVENT_TYPE_LENGTH} characters.`
      )
      return
    }
    if (cleanedEventType && !EVENT_TYPE_REGEX.test(cleanedEventType)) {
      setFilterValidationError(
        "Event Type must use lowercase dot-notation (e.g. alert.ids or process.create)."
      )
      return
    }

    const trimmedHost = hostInput.trim()
    if (trimmedHost.length > MAX_HOST_LENGTH) {
      setFilterValidationError(
        `Host filter must not exceed ${MAX_HOST_LENGTH} characters.`
      )
      return
    }
    if (trimmedHost && UNSAFE_CONTROL_CHAR_REGEX.test(trimmedHost)) {
      setFilterValidationError("Host filter must not contain control characters.")
      return
    }

    const rawDomain = domainInput.trim()
    let canonicalDomain = ""
    if (rawDomain) {
      if (UNSAFE_CONTROL_CHAR_REGEX.test(rawDomain) || /\s/.test(rawDomain)) {
        setFilterValidationError("Domain filter must not contain whitespace or control characters.")
        return
      }
      canonicalDomain = rawDomain.replace(/\.+$/, "").toLowerCase()
      if (
        !canonicalDomain ||
        canonicalDomain === "-" ||
        canonicalDomain === "(empty)" ||
        canonicalDomain.length > MAX_DOMAIN_LENGTH
      ) {
        setFilterValidationError("Domain filter must be a valid domain name.")
        return
      }
    }

    const trimmedIp = ipInput.trim()
    if (trimmedIp && !isValidIpLiteral(trimmedIp)) {
      setFilterValidationError("IP filter must be a valid IPv4 or IPv6 address.")
      return
    }

    const trimmedSourceIp = sourceIpInput.trim()
    if (trimmedSourceIp && !isValidIpLiteral(trimmedSourceIp)) {
      setFilterValidationError("Source IP filter must be a valid IPv4 or IPv6 address.")
      return
    }

    const trimmedDestIp = destinationIpInput.trim()
    if (trimmedDestIp && !isValidIpLiteral(trimmedDestIp)) {
      setFilterValidationError("Destination IP filter must be a valid IPv4 or IPv6 address.")
      return
    }

    const startIso = toUtcIsoOrNull(startLocalInput)
    if (startLocalInput.trim() && !startIso) {
      setFilterValidationError("Start time must be a valid date/time.")
      return
    }

    const endIso = toUtcIsoOrNull(endLocalInput)
    if (endLocalInput.trim() && !endIso) {
      setFilterValidationError("End time must be a valid date/time.")
      return
    }

    if (startIso && endIso && startIso > endIso) {
      setFilterValidationError("Start time must be earlier than or equal to End time.")
      return
    }

    const nextStart = startIso ?? ""
    const nextEnd = endIso ?? ""
    if (
      !error &&
      filters.offset === 0 &&
      filters.appliedSearch === trimmedSearch &&
      filters.appliedCommandLine === trimmedCommandLine &&
      filters.appliedEventType === cleanedEventType &&
      filters.appliedHost === trimmedHost &&
      filters.appliedDomain === canonicalDomain &&
      filters.appliedIp === trimmedIp &&
      filters.appliedSourceIp === trimmedSourceIp &&
      filters.appliedDestinationIp === trimmedDestIp &&
      filters.start_time === nextStart &&
      filters.end_time === nextEnd
    ) {
      return
    }

    setIsLoading(true)
    setError(null)
    setFilters((prev) => ({
      ...prev,
      appliedSearch: trimmedSearch,
      appliedCommandLine: trimmedCommandLine,
      appliedEventType: cleanedEventType,
      appliedHost: trimmedHost,
      appliedDomain: canonicalDomain,
      appliedIp: trimmedIp,
      appliedSourceIp: trimmedSourceIp,
      appliedDestinationIp: trimmedDestIp,
      start_time: nextStart,
      end_time: nextEnd,
      offset: 0,
    }))
  }

  const handleClearSearch = () => {
    setSearchInput("")
    setCommandLineInput("")
    setFilterValidationError(null)
    if (filters.appliedSearch || filters.appliedCommandLine || filters.offset > 0 || error) {
      setIsLoading(true)
      setError(null)
      setFilters((prev) => ({
        ...prev,
        appliedSearch: "",
        appliedCommandLine: "",
        offset: 0,
      }))
    }
  }

  const handleClearFilters = () => {
    setSearchInput("")
    setCommandLineInput("")
    setEventTypeInput("")
    setHostInput("")
    setDomainInput("")
    setIpInput("")
    setSourceIpInput("")
    setDestinationIpInput("")
    setStartLocalInput("")
    setEndLocalInput("")
    setFilterValidationError(null)
    setIsLoading(true)
    setError(null)
    setFilters(DEFAULT_FILTERS)
  }

  const handleFilterChange = <K extends keyof FilterState>(key: K, value: FilterState[K]) => {
    setFilterValidationError(null)
    setIsLoading(true)
    setError(null)
    setFilters((prev) => ({
      ...prev,
      [key]: value,
      offset: key === "offset" ? (value as number) : 0,
    }))
  }

  const items = result?.items ?? []
  const count = result?.count ?? items.length
  const total = result?.total
  const currentPage = Math.floor(filters.offset / filters.limit) + 1
  const totalPages =
    typeof total === "number" && total >= 0 ? Math.max(1, Math.ceil(total / filters.limit)) : null
  const canPrev = filters.offset > 0 && !isLoading
  const canNext =
    !isLoading &&
    Boolean(result?.has_more) &&
    filters.offset + filters.limit <= MAX_QUERY_OFFSET

  const selectClass =
    "h-9 w-full min-w-0 rounded-md border border-input bg-background px-2.5 text-xs text-foreground shadow-sm focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"

  return (
    <Card>
      <CardHeader className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
        <div className="space-y-1">
          <CardTitle className="text-lg">Normalized Event Explorer</CardTitle>
          <CardDescription>
            Search, filter, sort, and inspect normalized security events persisted in PostgreSQL.
          </CardDescription>
        </div>
        <div className="flex items-center gap-2">
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={handleClearFilters}
            disabled={
              !hasActiveFilters &&
              !searchInput &&
              !commandLineInput &&
              !eventTypeInput &&
              !hostInput &&
              !domainInput &&
              !ipInput &&
              !sourceIpInput &&
              !destinationIpInput &&
              !startLocalInput &&
              !endLocalInput
            }
          >
            <FilterX className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
            Clear Filters
          </Button>
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={handleRefresh}
            disabled={isLoading}
            aria-label="Refresh normalized events"
          >
            <RefreshCw
              className={`mr-1.5 h-3.5 w-3.5 ${isLoading ? "animate-spin" : ""}`}
              aria-hidden="true"
            />
            Refresh
          </Button>
        </div>
      </CardHeader>

      <CardContent className="space-y-4">
        {/* Search & Filter Controls */}
        <div className="space-y-3 rounded-md border bg-muted/20 p-3">
          <form onSubmit={handleSearchSubmit} className="space-y-2">
            <div className="flex flex-col gap-2 sm:flex-row">
              <div className="relative min-w-0 flex-1">
                <Search
                  className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground"
                  aria-hidden="true"
                />
                <input
                  type="search"
                  aria-label="Search normalized events"
                  placeholder="Search host, domain, source/dest IP, event type, process, or ID..."
                  value={searchInput}
                  onChange={(e) => setSearchInput(e.target.value)}
                  className="h-9 w-full rounded-md border border-input bg-background pl-9 pr-3 text-sm shadow-sm focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
                />
              </div>
              <div className="flex flex-wrap gap-2">
                <input
                  type="text"
                  aria-label="Search command line"
                  placeholder="Command line (e.g. powershell -EncodedCommand)"
                  value={commandLineInput}
                  onChange={(e) => setCommandLineInput(e.target.value)}
                  className="h-9 min-w-[220px] flex-1 rounded-md border border-input bg-background px-3 text-xs shadow-sm focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
                />
                <input
                  type="text"
                  aria-label="Filter by event type"
                  placeholder="Event type (e.g. alert.ids)"
                  value={eventTypeInput}
                  onChange={(e) => setEventTypeInput(e.target.value)}
                  className="h-9 rounded-md border border-input bg-background px-3 text-xs shadow-sm focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring sm:w-48"
                />
                <Button type="submit" size="sm" disabled={isLoading}>
                  Search
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={
                    isLoading ||
                    (!searchInput &&
                      !commandLineInput &&
                      !filters.appliedSearch &&
                      !filters.appliedCommandLine)
                  }
                  onClick={handleClearSearch}
                  aria-label="Clear search"
                >
                  Clear Search
                </Button>
              </div>
            </div>
            <p className="text-[11px] text-muted-foreground">
              Queries mounted <code className="font-mono">GET /api/v1/events</code> with PG GIN FTS + substring <code className="font-mono">command_line=</code>, canonical <code className="font-mono">domain=</code>, and cross-field <code className="font-mono">search=</code>.
            </p>
            <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-5">
              <input
                type="text"
                aria-label="Filter by host"
                placeholder="Host (exact)"
                value={hostInput}
                onChange={(e) => setHostInput(e.target.value)}
                className={selectClass}
              />
              <input
                type="text"
                aria-label="Filter by domain"
                placeholder="Domain (exact FQDN)"
                value={domainInput}
                onChange={(e) => setDomainInput(e.target.value)}
                className={selectClass}
              />
              <input
                type="text"
                aria-label="Filter by any IP address"
                placeholder="Any IP (src or dst)"
                value={ipInput}
                onChange={(e) => setIpInput(e.target.value)}
                className={selectClass}
              />
              <input
                type="text"
                aria-label="Filter by originating IP"
                placeholder="Originating IP (source_ip)"
                value={sourceIpInput}
                onChange={(e) => setSourceIpInput(e.target.value)}
                className={selectClass}
              />
              <input
                type="text"
                aria-label="Filter by destination IP"
                placeholder="Destination IP"
                value={destinationIpInput}
                onChange={(e) => setDestinationIpInput(e.target.value)}
                className={selectClass}
              />
            </div>
            <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
              <label htmlFor="explorer-start-time">From (UTC/local):</label>
              <input
                id="explorer-start-time"
                type="datetime-local"
                aria-label="Start time"
                value={startLocalInput}
                onChange={(e) => setStartLocalInput(e.target.value)}
                className={`${selectClass} sm:w-auto`}
              />
              <label htmlFor="explorer-end-time">To:</label>
              <input
                id="explorer-end-time"
                type="datetime-local"
                aria-label="End time"
                value={endLocalInput}
                onChange={(e) => setEndLocalInput(e.target.value)}
                className={`${selectClass} sm:w-auto`}
              />
            </div>
            {filterValidationError && (
              <p role="alert" className="text-xs text-destructive">
                {filterValidationError}
              </p>
            )}
          </form>

          <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-6">
            <select
              aria-label="Filter by source type"
              value={filters.source_type}
              onChange={(e) => handleFilterChange("source_type", e.target.value)}
              className={selectClass}
            >
              <option value="">All Sources</option>
              {SOURCE_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>

            <select
              aria-label="Filter by normalization status"
              value={filters.normalization_status}
              onChange={(e) => handleFilterChange("normalization_status", e.target.value)}
              className={selectClass}
            >
              <option value="">All Norm. Statuses</option>
              {STATUS_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>

            <select
              aria-label="Filter by event category"
              value={filters.event_category}
              onChange={(e) => handleFilterChange("event_category", e.target.value)}
              className={selectClass}
            >
              <option value="">All Categories</option>
              {CATEGORY_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>

            <select
              aria-label="Filter by severity"
              value={filters.severity}
              onChange={(e) => handleFilterChange("severity", e.target.value)}
              className={selectClass}
            >
              <option value="">All Severities</option>
              {SEVERITY_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>

            <select
              aria-label="Sort normalized events by"
              value={filters.sort_by}
              onChange={(e) =>
                handleFilterChange("sort_by", e.target.value as FilterState["sort_by"])
              }
              className={selectClass}
            >
              <option value="created_at">Sort: Created At</option>
              <option value="timestamp">Sort: Event Time</option>
              <option value="severity">Sort: Severity</option>
              <option value="source_type">Sort: Source Type</option>
              <option value="event_category">Sort: Category</option>
              <option value="normalization_status">Sort: Norm. Status</option>
            </select>

            <select
              aria-label="Sort order"
              value={filters.sort_order}
              onChange={(e) =>
                handleFilterChange("sort_order", e.target.value as FilterState["sort_order"])
              }
              className={selectClass}
            >
              <option value="desc">Order: Newest / High First</option>
              <option value="asc">Order: Oldest / Low First</option>
            </select>
          </div>
        </div>

        {/* Result Count & Page Size */}
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
          <div aria-live="polite">
            {!isLoading && error ? (
              <span>Unable to load event count</span>
            ) : result ? (
              <span>
                Showing <strong className="text-foreground">{count}</strong>{" "}
                {count === 1 ? "event" : "events"}
                {typeof total === "number" ? (
                  <>
                    {" "}
                    of <strong className="text-foreground">{total}</strong> total
                  </>
                ) : null}
                {" · "}
                {totalPages !== null ? `Page ${currentPage} of ${totalPages}` : `Page ${currentPage}`}
              </span>
            ) : (
              <span>Querying normalized events...</span>
            )}
          </div>
          <div className="flex items-center gap-2">
            <label htmlFor="explorer-page-size">Per page:</label>
            <select
              id="explorer-page-size"
              aria-label="Results per page"
              value={filters.limit}
              onChange={(e) => handleFilterChange("limit", Number(e.target.value))}
              className={selectClass}
            >
              <option value={10}>10</option>
              <option value={20}>20</option>
              <option value={50}>50</option>
              <option value={MAX_QUERY_LIMIT}>{MAX_QUERY_LIMIT}</option>
            </select>
          </div>
        </div>

        {/* Content Area */}
        <div aria-busy={isLoading} className="space-y-2">
          {isLoading && result !== null && (
            <div
              role="status"
              aria-live="polite"
              className="rounded-md border border-border/60 bg-muted/30 px-3 py-1.5 text-xs text-muted-foreground"
            >
              Updating normalized event results...
            </div>
          )}

          {isLoading && result === null && (
            <LoadingState text="Querying normalized security events..." className="h-[260px]" />
          )}

          {!isLoading && error && (
            <ErrorState
              title={errorTitle}
              description={error}
              correlationId={errorCorrelationId}
              onRetry={handleRefresh}
              className="h-[260px]"
            />
          )}

          {!isLoading && !error && items.length === 0 && filters.offset > 0 && (
            <EmptyState
              title="No normalized events on this page"
              description="The requested page offset is beyond the matching results."
              actionLabel="Return to Page 1"
              onAction={() => handleFilterChange("offset", 0)}
              className="h-[260px]"
            />
          )}

          {!isLoading && !error && items.length === 0 && filters.offset === 0 && hasActiveFilters && (
            <EmptyState
              title="No matching normalized events"
              description="No normalized events matched your current search or filter criteria."
              actionLabel="Clear Filters"
              onAction={handleClearFilters}
              className="h-[260px]"
            />
          )}

          {!isLoading && !error && items.length === 0 && !hasActiveFilters && (
            <EmptyState
              title="No normalized events yet"
              description="Submit a security event envelope above to persist and normalize it."
              className="h-[260px]"
            />
          )}

        {!error && items.length > 0 && (
          <Table aria-label="Normalized security events explorer">
            <TableHeader>
              <TableRow>
                <TableHead>Event Time</TableHead>
                <TableHead>Source</TableHead>
                <TableHead>Category / Type</TableHead>
                <TableHead>Host</TableHead>
                <TableHead>Severity</TableHead>
                <TableHead>Normalization</TableHead>
                <TableHead>Enrichment</TableHead>
                {onSelectNormalizedEvent && <TableHead className="text-right">Details</TableHead>}
              </TableRow>
            </TableHeader>
            <TableBody>
              {items.map((evt) => {
                const key = getNormalizedEventKey(evt)
                const isSelected = selectedEventKey === key
                const sevLevel = mapNumericSeverity(evt.severity)
                const categoryAndType =
                  [evt.event_category, evt.event_type].filter(Boolean).join(" / ") || "—"
                const originEndpoint = evt.source_ip
                  ? `${evt.source_ip}${evt.source_port !== null && evt.source_port !== undefined ? `:${evt.source_port}` : ""}`
                  : null
                const destEndpoint = evt.destination_ip
                  ? `${evt.destination_ip}${evt.destination_port !== null && evt.destination_port !== undefined ? `:${evt.destination_port}` : ""}`
                  : null
                const endpointSummary =
                  originEndpoint && destEndpoint
                    ? `${originEndpoint} → ${destEndpoint}`
                    : originEndpoint || destEndpoint || null
                const dnsDetails = extractZeekDnsDetails(evt)
                const dnsSummaryParts = dnsDetails
                  ? [
                      dnsDetails.query,
                      dnsDetails.qtypeName ??
                        (dnsDetails.qtype !== null ? `qtype:${dnsDetails.qtype}` : null),
                      dnsDetails.rcodeName ??
                        (dnsDetails.rcode !== null ? `rcode:${dnsDetails.rcode}` : null),
                      dnsDetails.hasAnswersField
                        ? `${dnsDetails.answers.length} ${
                            dnsDetails.answers.length === 1 ? "answer" : "answers"
                          }`
                        : null,
                    ].filter((part): part is string => Boolean(part))
                  : []
                const dnsSummary = dnsSummaryParts.length > 0 ? dnsSummaryParts.join(" · ") : null

                return (
                  <TableRow key={key} data-state={isSelected ? "selected" : undefined}>
                    <TableCell className="font-mono text-xs">
                      {evt.timestamp || evt.created_at || "—"}
                    </TableCell>
                    <TableCell className="font-mono text-xs">{evt.source || "—"}</TableCell>
                    <TableCell className="text-xs">
                      <div>{categoryAndType}</div>
                      {dnsSummary && (
                        <div className="font-mono text-[11px] text-foreground/90">
                          {dnsSummary}
                        </div>
                      )}
                      {!dnsSummary && evt.domain && (
                        <div className="font-mono text-[11px] text-foreground/90">
                          {evt.domain}
                        </div>
                      )}
                      {endpointSummary && (
                        <div className="font-mono text-[11px] text-muted-foreground">
                          {endpointSummary}
                        </div>
                      )}
                      {evt.command_line && (
                        <div className="font-mono text-[11px] text-foreground/80 break-all">
                          Cmd:{" "}
                          {evt.command_line.length > 96
                            ? `${evt.command_line.slice(0, 96)}…`
                            : evt.command_line}
                        </div>
                      )}
                    </TableCell>
                    <TableCell className="font-mono text-xs">{evt.host || "—"}</TableCell>
                    <TableCell>
                      {sevLevel ? (
                        <SeverityBadge level={sevLevel} />
                      ) : (
                        <span className="text-xs text-muted-foreground">—</span>
                      )}
                    </TableCell>
                    <TableCell>
                      <div className="flex flex-wrap items-center gap-1.5">
                        <NormalizationStatusBadge status={evt.normalization_status} />
                        {hasActiveMetadataFlag(evt.metadata, "possible_duplicate") && (
                          <Badge
                            variant="outline"
                            className="border-amber-500/40 text-amber-300"
                          >
                            duplicate
                          </Badge>
                        )}
                      </div>
                    </TableCell>
                    <TableCell>
                      {(evt.enrichment_status ?? evt.enrichment?.status) ? (
                        <EnrichmentStatusBadge
                          status={evt.enrichment_status ?? evt.enrichment?.status}
                        />
                      ) : (
                        <span className="text-xs text-muted-foreground">—</span>
                      )}
                    </TableCell>
                    {onSelectNormalizedEvent && (
                      <TableCell className="text-right">
                        <Button
                          type="button"
                          variant={isSelected ? "secondary" : "ghost"}
                          size="sm"
                          onClick={() => onSelectNormalizedEvent(evt)}
                          aria-pressed={isSelected}
                          aria-label={`Inspect normalized event ${key}`}
                        >
                          <Eye className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
                          {isSelected ? "Selected" : "Inspect"}
                        </Button>
                      </TableCell>
                    )}
                  </TableRow>
                )
              })}
            </TableBody>
          </Table>
        )}
        </div>

        {/* Pagination Controls */}
        <div className="flex items-center justify-between border-t pt-3">
          <span className="text-xs text-muted-foreground">
            Offset {filters.offset} · Limit {filters.limit}
          </span>
          <div className="flex items-center gap-2">
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={!canPrev}
              onClick={() =>
                handleFilterChange("offset", Math.max(0, filters.offset - filters.limit))
              }
              aria-label="Previous page"
            >
              <ChevronLeft className="mr-1 h-4 w-4" aria-hidden="true" />
              Previous
            </Button>
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={!canNext}
              onClick={() => handleFilterChange("offset", filters.offset + filters.limit)}
              aria-label="Next page"
            >
              Next
              <ChevronRight className="ml-1 h-4 w-4" aria-hidden="true" />
            </Button>
          </div>
        </div>
      </CardContent>
    </Card>
  )
}
