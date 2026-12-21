import {
  DEFAULT_RECENT_EVENTS_LIMIT,
  MAX_QUERY_LIMIT,
  MAX_QUERY_OFFSET,
  MAX_SEARCH_LENGTH,
  VALID_KNOWLEDGE_DOC_SORT_FIELDS,
  VALID_KNOWLEDGE_DOMAINS,
  VALID_TI_IOC_SORT_FIELDS,
  VALID_TI_IOC_VERDICTS,
  hasUnsafeControlChars,
  isValidDetectorId,
  isValidRuleId,
  isValidUuidV4,
  normalizeCanonicalIocType,
  normalizeMitreTacticQueryParam,
  normalizeMitreTechniqueIdParam,
  validateSafeExternalHttpUrl,
} from "@/lib/api"
import type {
  KnowledgeDocumentSortField,
  KnowledgeDomain,
  ThreatIntelIocSortField,
  ThreatIntelIocType,
  ThreatIntelVerdict,
} from "@/types"

const SAFE_ROUTE_RESOURCE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$/
const UNSAFE_SCHEME_PREFIX_RE = /^(?:javascript|data|vbscript|file):/i
const SOURCE_VERSION_PARAM_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,31}$/

const IPV4_LITERAL_RE =
  /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/
const IPV6_CANDIDATE_RE = /^[0-9a-fA-F:]{2,45}$/
const DOMAIN_LITERAL_RE =
  /^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}\.?$/
const HASH_PREFIXED_RE = /^(?:(?:md5|sha1|sha256|sha512):)?([0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}|[0-9a-fA-F]{128})$/i
const CVE_LITERAL_RE = /^CVE-\d{4}-\d{4,7}$/i
const EMAIL_LITERAL_RE = /^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+$/
const INLINE_SECRET_PATTERN_RE =
  /(?:bearer\s+[a-z0-9\-._~+/]+=*|basic\s+[a-z0-9+/=]{6,}|(?:api_?key|access_token|refresh_token|secret_key|password|authorization)\s*[:=]|\bsk-[a-z0-9_-]{8,}|\bgh[pous]_[a-z0-9]{16,}|\bAKIA[0-9A-Z]{16}\b)/i

const ALLOWED_INTERNAL_RETURN_PATHS: ReadonlySet<string> = new Set([
  "/dashboard",
  "/events",
  "/detections",
  "/alerts",
  "/incidents",
  "/threat-intelligence",
  "/mitre",
  "/knowledge",
])

const ALLOWED_RETURN_QUERY_KEYS: ReadonlySet<string> = new Set([
  "tab",
  "view",
  "alertId",
  "incidentId",
  "incident_id",
  "detectionId",
  "resultId",
  "rule_id",
  "detector_id",
  "source_event_id",
  "iocId",
  "sourceId",
  "documentId",
  "technique",
  "techniqueId",
  "tactic",
  "ioc_type",
  "source",
  "source_id",
  "verdict",
  "mitre_technique",
  "mitre_tactic",
  "ioc_ref",
  "domain",
  "search",
  "sort_by",
  "sort_order",
  "source_version",
  "include_subtechniques",
  "include_deprecated",
  "exclude_expired",
  "exclude_revoked",
  "exclude_untrusted",
  "status",
  "severity",
  "limit",
  "offset",
])

const FORBIDDEN_URL_PARAM_KEYS: ReadonlySet<string> = new Set([
  "raw_payload",
  "raw_event",
  "token",
  "access_token",
  "refresh_token",
  "api_key",
  "apikey",
  "secret",
  "secret_key",
  "password",
  "credentials",
  "authorization",
  "private_key",
  "__proto__",
  "constructor",
  "prototype",
])

export interface SearchParamReader {
  get(name: string): string | null
}

/**
 * Validates a route/query resource ID (IOC ID, source ID, document ID, alert/incident ID).
 * Rejects control chars, whitespace, HTML delimiters, path traversal (`..`, `/`, `\`), and unsafe URL schemes.
 */
export function validateSafeRouteResourceId(
  rawValue: unknown,
  maxLength = 128
): string | null {
  if (typeof rawValue !== "string") return null
  const trimmed = rawValue.trim()
  if (!trimmed || trimmed.length > maxLength || hasUnsafeControlChars(trimmed)) {
    return null
  }
  if (UNSAFE_SCHEME_PREFIX_RE.test(trimmed) || trimmed.includes("..")) {
    return null
  }
  if (/[<>"'`\\/\s?#]/.test(trimmed)) {
    return null
  }
  if (!SAFE_ROUTE_RESOURCE_ID_RE.test(trimmed)) {
    return null
  }
  return trimmed
}

/**
 * Validates a bounded search token suitable for URL query parameters.
 * Rejects control characters, angle brackets, overly long values, and credential patterns.
 */
export function validateSafeUrlSearchToken(
  rawValue: unknown,
  maxLength = MAX_SEARCH_LENGTH
): string | null {
  if (typeof rawValue !== "string") return null
  const trimmed = rawValue.trim()
  if (!trimmed || trimmed.length > maxLength || hasUnsafeControlChars(trimmed)) {
    return null
  }
  if (UNSAFE_SCHEME_PREFIX_RE.test(trimmed) || /[<>"'`]/.test(trimmed)) {
    return null
  }
  if (INLINE_SECRET_PATTERN_RE.test(trimmed)) {
    return null
  }
  return trimmed
}

export interface SafeIocDeepLinkTarget {
  search: string
  iocType?: ThreatIntelIocType
}

/**
 * Validates a backend-supplied indicator or observable string before turning it into a read-only
 * `/threat-intelligence` deep link. Rejects raw command lines, multi-token blobs, and secrets.
 */
export function extractSafeIocDeepLinkTarget(
  rawIndicator: unknown
): SafeIocDeepLinkTarget | null {
  if (typeof rawIndicator !== "string") return null
  const trimmed = rawIndicator.trim()
  if (!trimmed || trimmed.length > MAX_SEARCH_LENGTH || hasUnsafeControlChars(trimmed)) {
    return null
  }
  if (INLINE_SECRET_PATTERN_RE.test(trimmed) || /\s/.test(trimmed)) {
    return null
  }

  let candidate = trimmed
  const eqIdx = trimmed.indexOf("=")
  if (eqIdx > 0) {
    const keyPart = trimmed.slice(0, eqIdx).trim().toLowerCase()
    const valPart = trimmed.slice(eqIdx + 1).trim()
    if (
      keyPart === "command_line" ||
      keyPart === "raw_payload" ||
      keyPart === "raw_event" ||
      keyPart === "re" ||
      !valPart
    ) {
      return null
    }
    if (
      ["ip", "src_ip", "dst_ip", "source_ip", "destination_ip", "domain", "host", "url", "hash", "file_hash", "sha256", "md5", "sha1", "cve", "email", "ioc"].includes(
        keyPart
      )
    ) {
      candidate = valPart
    } else {
      return null
    }
  }

  if (candidate.startsWith("re:") || /[<>"'`]/.test(candidate)) {
    return null
  }

  if (IPV4_LITERAL_RE.test(candidate) || (candidate.includes(":") && IPV6_CANDIDATE_RE.test(candidate))) {
    return { search: candidate, iocType: "ip" }
  }
  if (HASH_PREFIXED_RE.test(candidate)) {
    return { search: candidate.toLowerCase(), iocType: "file_hash" }
  }
  if (CVE_LITERAL_RE.test(candidate)) {
    return { search: candidate.toUpperCase(), iocType: "cve" }
  }
  if (EMAIL_LITERAL_RE.test(candidate)) {
    return { search: candidate.toLowerCase(), iocType: "email" }
  }
  if (DOMAIN_LITERAL_RE.test(candidate)) {
    return { search: candidate.replace(/\.+$/, "").toLowerCase(), iocType: "domain" }
  }
  const safeHttp = validateSafeExternalHttpUrl(candidate)
  if (safeHttp && safeHttp.length <= MAX_SEARCH_LENGTH && !safeHttp.includes("?")) {
    return { search: safeHttp, iocType: "url" }
  }
  return null
}

/**
 * Validates and sanitizes an internal return URL (`returnTo`) so cross-route back navigation
 * preserves allowlisted filters & pagination while blocking open redirects and secret/payload leaks.
 */
export function validateSafeInternalReturnPath(rawReturnTo: unknown): string | null {
  if (typeof rawReturnTo !== "string") return null
  const trimmed = rawReturnTo.trim()
  if (
    !trimmed ||
    trimmed.length > 512 ||
    hasUnsafeControlChars(trimmed) ||
    !trimmed.startsWith("/") ||
    trimmed.startsWith("//") ||
    trimmed.includes("\\") ||
    /[<>"'`]/.test(trimmed)
  ) {
    return null
  }

  try {
    const parsed = new URL(trimmed, "https://autosoc.internal")
    if (parsed.origin !== "https://autosoc.internal") {
      return null
    }
    if (!ALLOWED_INTERNAL_RETURN_PATHS.has(parsed.pathname)) {
      return null
    }
    const cleanParams = new URLSearchParams()
    for (const [key, value] of parsed.searchParams.entries()) {
      const lowerKey = key.trim().toLowerCase()
      if (FORBIDDEN_URL_PARAM_KEYS.has(lowerKey) || !ALLOWED_RETURN_QUERY_KEYS.has(key)) {
        continue
      }
      const safeVal = validateSafeUrlSearchToken(value, MAX_SEARCH_LENGTH)
      if (safeVal) {
        cleanParams.set(key, safeVal)
      }
    }
    const qs = cleanParams.toString()
    return qs ? `${parsed.pathname}?${qs}` : parsed.pathname
  } catch {
    return null
  }
}

export function buildReturnToLabel(safeReturnPath: string): string {
  const basePath = safeReturnPath.split("?")[0] ?? ""
  switch (basePath) {
    case "/alerts":
      return "Back to Alerts"
    case "/incidents":
      return "Back to Incidents"
    case "/detections":
      return "Back to Detections"
    case "/events":
      return "Back to Event Explorer"
    case "/threat-intelligence":
      return "Back to Threat Intelligence"
    case "/mitre":
      return "Back to MITRE ATT&CK"
    case "/knowledge":
      return "Back to Knowledge Base"
    case "/dashboard":
      return "Back to Dashboard"
    default:
      return "Back to Previous View"
  }
}

function parseStrictUrlLimit(raw: string | null): { value: number; valid: boolean } {
  if (raw === null || raw.trim() === "") return { value: DEFAULT_RECENT_EVENTS_LIMIT, valid: true }
  if (!/^\d+$/.test(raw.trim())) return { value: DEFAULT_RECENT_EVENTS_LIMIT, valid: false }
  const n = Number(raw.trim())
  if (!Number.isInteger(n) || n < 1 || n > MAX_QUERY_LIMIT) {
    return { value: DEFAULT_RECENT_EVENTS_LIMIT, valid: false }
  }
  return { value: n, valid: true }
}

function parseStrictUrlOffset(raw: string | null): { value: number; valid: boolean } {
  if (raw === null || raw.trim() === "") return { value: 0, valid: true }
  if (!/^\d+$/.test(raw.trim())) return { value: 0, valid: false }
  const n = Number(raw.trim())
  if (!Number.isInteger(n) || n < 0 || n > MAX_QUERY_OFFSET) {
    return { value: 0, valid: false }
  }
  return { value: n, valid: true }
}

function parseStrictUrlBoolean(
  raw: string | null,
  defaultValue: boolean
): { value: boolean; valid: boolean } {
  if (raw === null || raw.trim() === "") return { value: defaultValue, valid: true }
  const norm = raw.trim().toLowerCase()
  if (norm === "true") return { value: true, valid: true }
  if (norm === "false") return { value: false, valid: true }
  return { value: defaultValue, valid: false }
}

export interface ThreatIntelUrlState {
  iocId: string | null
  sourceId: string | null
  ioc_type: "" | ThreatIntelIocType
  source: string
  verdict: "" | ThreatIntelVerdict
  mitre_technique: string
  search: string
  exclude_expired: boolean
  exclude_revoked: boolean
  exclude_untrusted: boolean
  sort_by: "" | ThreatIntelIocSortField
  sort_order: "asc" | "desc"
  limit: number
  offset: number
  returnTo: string | null
  invalidParams: string[]
}

export function parseThreatIntelUrlState(params: SearchParamReader | null): ThreatIntelUrlState {
  const invalidParams: string[] = []
  const rawIocId = params?.get("iocId") ?? null
  const iocId = rawIocId ? validateSafeRouteResourceId(rawIocId) : null
  if (rawIocId && !iocId) invalidParams.push("iocId")

  const rawSourceId = params?.get("sourceId") ?? null
  const sourceId = rawSourceId ? validateSafeRouteResourceId(rawSourceId, 64) : null
  if (rawSourceId && !sourceId) invalidParams.push("sourceId")

  const rawIocType = params?.get("ioc_type") ?? null
  const parsedIocType = rawIocType ? normalizeCanonicalIocType(rawIocType) : null
  if (rawIocType && !parsedIocType) invalidParams.push("ioc_type")

  const rawSource = params?.get("source") ?? null
  const source = rawSource ? validateSafeUrlSearchToken(rawSource, 128) ?? "" : ""
  if (rawSource && !source) invalidParams.push("source")

  const rawVerdict = params?.get("verdict")?.trim().toLowerCase() ?? ""
  const verdict =
    rawVerdict && VALID_TI_IOC_VERDICTS.has(rawVerdict as ThreatIntelVerdict)
      ? (rawVerdict as ThreatIntelVerdict)
      : ""
  if (rawVerdict && !verdict) invalidParams.push("verdict")

  const rawMitre = params?.get("mitre_technique") ?? null
  const mitreTechnique = rawMitre ? normalizeMitreTechniqueIdParam(rawMitre) ?? "" : ""
  if (rawMitre && !mitreTechnique) invalidParams.push("mitre_technique")

  const rawSearch = params?.get("search") ?? params?.get("ioc") ?? null
  const search = rawSearch ? validateSafeUrlSearchToken(rawSearch, MAX_SEARCH_LENGTH) ?? "" : ""
  if (rawSearch && !search) invalidParams.push("search")

  const rawSortBy = params?.get("sort_by")?.trim().toLowerCase() ?? ""
  const sortBy: "" | ThreatIntelIocSortField = rawSortBy
    ? VALID_TI_IOC_SORT_FIELDS.has(rawSortBy as ThreatIntelIocSortField)
      ? (rawSortBy as ThreatIntelIocSortField)
      : "last_seen"
    : "last_seen"
  if (rawSortBy && !VALID_TI_IOC_SORT_FIELDS.has(rawSortBy as ThreatIntelIocSortField)) {
    invalidParams.push("sort_by")
  }

  const rawSortOrder = params?.get("sort_order")?.trim().toLowerCase() ?? ""
  const sortOrder: "asc" | "desc" =
    rawSortOrder === "asc" ? "asc" : "desc"
  if (rawSortOrder && rawSortOrder !== "asc" && rawSortOrder !== "desc") {
    invalidParams.push("sort_order")
  }

  const expCheck = parseStrictUrlBoolean(params?.get("exclude_expired") ?? null, false)
  if (!expCheck.valid) invalidParams.push("exclude_expired")

  const revCheck = parseStrictUrlBoolean(params?.get("exclude_revoked") ?? null, false)
  if (!revCheck.valid) invalidParams.push("exclude_revoked")

  const untrustedCheck = parseStrictUrlBoolean(params?.get("exclude_untrusted") ?? null, false)
  if (!untrustedCheck.valid) invalidParams.push("exclude_untrusted")

  const limitCheck = parseStrictUrlLimit(params?.get("limit") ?? null)
  if (!limitCheck.valid) invalidParams.push("limit")

  const offsetCheck = parseStrictUrlOffset(params?.get("offset") ?? null)
  if (!offsetCheck.valid) invalidParams.push("offset")

  const rawReturnTo = params?.get("returnTo") ?? null
  const returnTo = rawReturnTo ? validateSafeInternalReturnPath(rawReturnTo) : null
  if (rawReturnTo && !returnTo) invalidParams.push("returnTo")

  return {
    iocId,
    sourceId,
    ioc_type: parsedIocType ?? "",
    source,
    verdict,
    mitre_technique: mitreTechnique,
    search,
    exclude_expired: expCheck.value,
    exclude_revoked: revCheck.value,
    exclude_untrusted: untrustedCheck.value,
    sort_by: sortBy,
    sort_order: sortOrder,
    limit: limitCheck.value,
    offset: offsetCheck.value,
    returnTo,
    invalidParams,
  }
}

export interface MitreUrlState {
  techniqueId: string | null
  tactic: string
  search: string
  source_version: string
  include_subtechniques: boolean
  include_deprecated: boolean
  exclude_revoked: boolean
  limit: number
  offset: number
  returnTo: string | null
  invalidParams: string[]
}

export function parseMitreUrlState(params: SearchParamReader | null): MitreUrlState {
  const invalidParams: string[] = []
  const rawTechId = params?.get("techniqueId") ?? null
  const techniqueId = rawTechId ? normalizeMitreTechniqueIdParam(rawTechId) : null
  if (rawTechId && !techniqueId) invalidParams.push("techniqueId")

  const rawTactic = params?.get("tactic") ?? null
  const tactic = rawTactic ? normalizeMitreTacticQueryParam(rawTactic) ?? "" : ""
  if (rawTactic && !tactic) invalidParams.push("tactic")

  const rawSearch = params?.get("search") ?? params?.get("technique") ?? null
  const search = rawSearch ? validateSafeUrlSearchToken(rawSearch, MAX_SEARCH_LENGTH) ?? "" : ""
  if (rawSearch && !search) invalidParams.push("search")

  const rawVersion = params?.get("source_version")?.trim() ?? ""
  const sourceVersion =
    rawVersion && SOURCE_VERSION_PARAM_RE.test(rawVersion) ? rawVersion : ""
  if (rawVersion && !sourceVersion) invalidParams.push("source_version")

  const incCheck = parseStrictUrlBoolean(params?.get("include_subtechniques") ?? null, true)
  if (!incCheck.valid) invalidParams.push("include_subtechniques")

  const incDepCheck = parseStrictUrlBoolean(params?.get("include_deprecated") ?? null, false)
  if (!incDepCheck.valid) invalidParams.push("include_deprecated")

  const excRevCheck = parseStrictUrlBoolean(params?.get("exclude_revoked") ?? null, true)
  if (!excRevCheck.valid) invalidParams.push("exclude_revoked")

  const limitCheck = parseStrictUrlLimit(params?.get("limit") ?? null)
  if (!limitCheck.valid) invalidParams.push("limit")

  const offsetCheck = parseStrictUrlOffset(params?.get("offset") ?? null)
  if (!offsetCheck.valid) invalidParams.push("offset")

  const rawReturnTo = params?.get("returnTo") ?? null
  const returnTo = rawReturnTo ? validateSafeInternalReturnPath(rawReturnTo) : null
  if (rawReturnTo && !returnTo) invalidParams.push("returnTo")

  return {
    techniqueId,
    tactic,
    search,
    source_version: sourceVersion,
    include_subtechniques: incCheck.value,
    include_deprecated: incDepCheck.value,
    exclude_revoked: excRevCheck.value,
    limit: limitCheck.value,
    offset: offsetCheck.value,
    returnTo,
    invalidParams,
  }
}

export interface KnowledgeUrlState {
  documentId: string | null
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
  returnTo: string | null
  invalidParams: string[]
}

export function parseKnowledgeUrlState(params: SearchParamReader | null): KnowledgeUrlState {
  const invalidParams: string[] = []
  const rawDocId = params?.get("documentId") ?? null
  const documentId = rawDocId ? validateSafeRouteResourceId(rawDocId, 128) : null
  if (rawDocId && !documentId) invalidParams.push("documentId")

  const rawDomain = params?.get("domain")?.trim().toLowerCase() ?? ""
  const domain =
    rawDomain && VALID_KNOWLEDGE_DOMAINS.has(rawDomain as KnowledgeDomain)
      ? (rawDomain as KnowledgeDomain)
      : ""
  if (rawDomain && !domain) invalidParams.push("domain")

  const rawSourceId = params?.get("source_id") ?? params?.get("source") ?? null
  const sourceId = rawSourceId ? validateSafeRouteResourceId(rawSourceId, 64)?.toLowerCase() ?? "" : ""
  if (rawSourceId && !sourceId) invalidParams.push("source_id")

  const rawTech = params?.get("mitre_technique") ?? null
  const mitreTechnique = rawTech ? normalizeMitreTechniqueIdParam(rawTech) ?? "" : ""
  if (rawTech && !mitreTechnique) invalidParams.push("mitre_technique")

  const rawTactic = params?.get("mitre_tactic") ?? null
  const mitreTactic = rawTactic ? normalizeMitreTacticQueryParam(rawTactic) ?? "" : ""
  if (rawTactic && !mitreTactic) invalidParams.push("mitre_tactic")

  const rawIocRef = params?.get("ioc_ref") ?? params?.get("ioc") ?? null
  const iocRef = rawIocRef ? validateSafeUrlSearchToken(rawIocRef, MAX_SEARCH_LENGTH) ?? "" : ""
  if (rawIocRef && !iocRef) invalidParams.push("ioc_ref")

  const rawSearch = params?.get("search") ?? null
  const search = rawSearch ? validateSafeUrlSearchToken(rawSearch, MAX_SEARCH_LENGTH) ?? "" : ""
  if (rawSearch && !search) invalidParams.push("search")

  const expCheck = parseStrictUrlBoolean(params?.get("exclude_expired") ?? null, true)
  if (!expCheck.valid) invalidParams.push("exclude_expired")

  const revCheck = parseStrictUrlBoolean(params?.get("exclude_revoked") ?? null, true)
  if (!revCheck.valid) invalidParams.push("exclude_revoked")

  const untrustedCheck = parseStrictUrlBoolean(params?.get("exclude_untrusted") ?? null, false)
  if (!untrustedCheck.valid) invalidParams.push("exclude_untrusted")

  const rawSortBy = params?.get("sort_by")?.trim().toLowerCase() ?? ""
  const sortBy: "" | KnowledgeDocumentSortField = rawSortBy
    ? VALID_KNOWLEDGE_DOC_SORT_FIELDS.has(rawSortBy)
      ? (rawSortBy as KnowledgeDocumentSortField)
      : "collected_at"
    : "collected_at"
  if (rawSortBy && !VALID_KNOWLEDGE_DOC_SORT_FIELDS.has(rawSortBy)) {
    invalidParams.push("sort_by")
  }

  const rawSortOrder = params?.get("sort_order")?.trim().toLowerCase() ?? ""
  const sortOrder: "asc" | "desc" = rawSortOrder === "asc" ? "asc" : "desc"
  if (rawSortOrder && rawSortOrder !== "asc" && rawSortOrder !== "desc") {
    invalidParams.push("sort_order")
  }

  const limitCheck = parseStrictUrlLimit(params?.get("limit") ?? null)
  if (!limitCheck.valid) invalidParams.push("limit")

  const offsetCheck = parseStrictUrlOffset(params?.get("offset") ?? null)
  if (!offsetCheck.valid) invalidParams.push("offset")

  const rawReturnTo = params?.get("returnTo") ?? null
  const returnTo = rawReturnTo ? validateSafeInternalReturnPath(rawReturnTo) : null
  if (rawReturnTo && !returnTo) invalidParams.push("returnTo")

  return {
    documentId,
    domain,
    source_id: sourceId,
    mitre_technique: mitreTechnique,
    mitre_tactic: mitreTactic,
    ioc_ref: iocRef,
    search,
    exclude_expired: expCheck.value,
    exclude_revoked: revCheck.value,
    exclude_untrusted: untrustedCheck.value,
    sort_by: sortBy,
    sort_order: sortOrder,
    limit: limitCheck.value,
    offset: offsetCheck.value,
    returnTo,
    invalidParams,
  }
}

export interface DetectionsUrlState {
  tab: "legacy" | "results" | "sigma"
  rule_id: string
  detector_id: string
  source_event_id: string
  detectionId: string | null
  resultId: string | null
  returnTo: string | null
  invalidParams: string[]
}

export function parseDetectionsUrlState(params: SearchParamReader | null): DetectionsUrlState {
  const invalidParams: string[] = []
  const rawTab = params?.get("tab")?.trim().toLowerCase() ?? ""
  const tab: "legacy" | "results" | "sigma" =
    rawTab === "results" || rawTab === "sigma" || rawTab === "legacy" ? rawTab : "legacy"
  if (rawTab && rawTab !== "results" && rawTab !== "sigma" && rawTab !== "legacy") {
    invalidParams.push("tab")
  }

  const rawRuleId = params?.get("rule_id") ?? null
  const ruleId = rawRuleId && isValidRuleId(rawRuleId) ? rawRuleId.trim() : ""
  if (rawRuleId && !ruleId) invalidParams.push("rule_id")

  const rawDetectorId = params?.get("detector_id") ?? null
  const detectorId = rawDetectorId && isValidDetectorId(rawDetectorId) ? rawDetectorId.trim() : ""
  if (rawDetectorId && !detectorId) invalidParams.push("detector_id")

  const rawEventId = params?.get("source_event_id") ?? null
  const sourceEventId = rawEventId && isValidUuidV4(rawEventId) ? rawEventId.trim().toLowerCase() : ""
  if (rawEventId && !sourceEventId) invalidParams.push("source_event_id")

  const rawDetId = params?.get("detectionId") ?? null
  const detectionId = rawDetId ? validateSafeRouteResourceId(rawDetId) : null
  if (rawDetId && !detectionId) invalidParams.push("detectionId")

  const rawResultId = params?.get("resultId") ?? null
  const resultId = rawResultId ? validateSafeRouteResourceId(rawResultId) : null
  if (rawResultId && !resultId) invalidParams.push("resultId")

  const rawReturnTo = params?.get("returnTo") ?? null
  const returnTo = rawReturnTo ? validateSafeInternalReturnPath(rawReturnTo) : null
  if (rawReturnTo && !returnTo) invalidParams.push("returnTo")

  return {
    tab,
    rule_id: ruleId,
    detector_id: detectorId,
    source_event_id: sourceEventId,
    detectionId,
    resultId,
    returnTo,
    invalidParams,
  }
}

export function buildThreatIntelHref(opts: {
  iocId?: string | null
  sourceId?: string | null
  iocType?: string | null
  source?: string | null
  verdict?: string | null
  mitreTechnique?: string | null
  search?: string | null
  excludeExpired?: boolean | null
  excludeRevoked?: boolean | null
  excludeUntrusted?: boolean | null
  sortBy?: ThreatIntelIocSortField | "" | null
  sortOrder?: "asc" | "desc" | null
  limit?: number | null
  offset?: number | null
  returnTo?: string | null
} = {}): string {
  const sp = new URLSearchParams()
  const safeIocId = validateSafeRouteResourceId(opts.iocId)
  if (safeIocId) sp.set("iocId", safeIocId)
  const safeSourceId = validateSafeRouteResourceId(opts.sourceId, 64)
  if (safeSourceId) sp.set("sourceId", safeSourceId)
  const safeIocType = normalizeCanonicalIocType(opts.iocType)
  if (safeIocType) sp.set("ioc_type", safeIocType)
  const safeSource = validateSafeUrlSearchToken(opts.source, 128)
  if (safeSource) sp.set("source", safeSource)
  if (opts.verdict && VALID_TI_IOC_VERDICTS.has(opts.verdict as ThreatIntelVerdict)) {
    sp.set("verdict", opts.verdict)
  }
  const safeTech = normalizeMitreTechniqueIdParam(opts.mitreTechnique)
  if (safeTech) sp.set("mitre_technique", safeTech)
  const safeSearch = validateSafeUrlSearchToken(opts.search, MAX_SEARCH_LENGTH)
  if (safeSearch) sp.set("search", safeSearch)
  if (opts.excludeExpired === true) sp.set("exclude_expired", "true")
  if (opts.excludeRevoked === true) sp.set("exclude_revoked", "true")
  if (opts.excludeUntrusted === true) sp.set("exclude_untrusted", "true")
  if (opts.sortBy && VALID_TI_IOC_SORT_FIELDS.has(opts.sortBy as ThreatIntelIocSortField)) {
    sp.set("sort_by", opts.sortBy)
  }
  if (opts.sortOrder === "asc" || opts.sortOrder === "desc") {
    sp.set("sort_order", opts.sortOrder)
  }
  if (typeof opts.limit === "number" && Number.isInteger(opts.limit) && opts.limit > 0 && opts.limit <= MAX_QUERY_LIMIT && opts.limit !== DEFAULT_RECENT_EVENTS_LIMIT) {
    sp.set("limit", String(opts.limit))
  }
  if (typeof opts.offset === "number" && Number.isInteger(opts.offset) && opts.offset > 0 && opts.offset <= MAX_QUERY_OFFSET) {
    sp.set("offset", String(opts.offset))
  }
  const safeReturn = validateSafeInternalReturnPath(opts.returnTo)
  if (safeReturn) sp.set("returnTo", safeReturn)
  const qs = sp.toString()
  return qs ? `/threat-intelligence?${qs}` : "/threat-intelligence"
}

export function buildMitreHref(opts: {
  technique?: string | null
  techniqueId?: string | null
  tactic?: string | null
  search?: string | null
  sourceVersion?: string | null
  includeSubtechniques?: boolean | null
  includeDeprecated?: boolean | null
  excludeRevoked?: boolean | null
  limit?: number | null
  offset?: number | null
  returnTo?: string | null
} = {}): string {
  const sp = new URLSearchParams()
  const safeTechId = normalizeMitreTechniqueIdParam(opts.techniqueId)
  if (safeTechId) sp.set("techniqueId", safeTechId)
  const safeTactic = normalizeMitreTacticQueryParam(opts.tactic)
  if (safeTactic) sp.set("tactic", safeTactic)
  const safeTechFilter = normalizeMitreTechniqueIdParam(opts.technique)
  if (safeTechFilter) sp.set("technique", safeTechFilter)
  const safeSearch = validateSafeUrlSearchToken(opts.search, MAX_SEARCH_LENGTH)
  if (safeSearch && safeSearch !== safeTechFilter) sp.set("search", safeSearch)
  if (opts.sourceVersion && SOURCE_VERSION_PARAM_RE.test(opts.sourceVersion.trim())) {
    sp.set("source_version", opts.sourceVersion.trim())
  }
  if (typeof opts.includeSubtechniques === "boolean" && !opts.includeSubtechniques) {
    sp.set("include_subtechniques", "false")
  }
  if (opts.includeDeprecated === true) {
    sp.set("include_deprecated", "true")
  }
  if (opts.excludeRevoked === false) {
    sp.set("exclude_revoked", "false")
  }
  if (typeof opts.offset === "number" && Number.isInteger(opts.offset) && opts.offset > 0 && opts.offset <= MAX_QUERY_OFFSET) {
    sp.set("offset", String(opts.offset))
  }
  const safeReturn = validateSafeInternalReturnPath(opts.returnTo)
  if (safeReturn) sp.set("returnTo", safeReturn)
  const qs = sp.toString()
  return qs ? `/mitre?${qs}` : "/mitre"
}

export function buildKnowledgeHref(opts: {
  documentId?: string | null
  domain?: KnowledgeDomain | "" | null
  sourceId?: string | null
  mitreTechnique?: string | null
  mitreTactic?: string | null
  iocRef?: string | null
  search?: string | null
  excludeExpired?: boolean | null
  excludeRevoked?: boolean | null
  excludeUntrusted?: boolean | null
  sortBy?: KnowledgeDocumentSortField | "" | null
  sortOrder?: "asc" | "desc" | null
  limit?: number | null
  offset?: number | null
  returnTo?: string | null
} = {}): string {
  const sp = new URLSearchParams()
  const safeDocId = validateSafeRouteResourceId(opts.documentId)
  if (safeDocId) sp.set("documentId", safeDocId)
  if (opts.domain && VALID_KNOWLEDGE_DOMAINS.has(opts.domain as KnowledgeDomain)) {
    sp.set("domain", opts.domain)
  }
  const safeSourceId = validateSafeRouteResourceId(opts.sourceId, 64)
  if (safeSourceId) sp.set("source_id", safeSourceId.toLowerCase())
  const safeTech = normalizeMitreTechniqueIdParam(opts.mitreTechnique)
  if (safeTech) sp.set("mitre_technique", safeTech)
  const safeTactic = normalizeMitreTacticQueryParam(opts.mitreTactic)
  if (safeTactic) sp.set("mitre_tactic", safeTactic)
  const safeIocRef = validateSafeUrlSearchToken(opts.iocRef, MAX_SEARCH_LENGTH)
  if (safeIocRef) sp.set("ioc_ref", safeIocRef)
  const safeSearch = validateSafeUrlSearchToken(opts.search, MAX_SEARCH_LENGTH)
  if (safeSearch) sp.set("search", safeSearch)
  if (opts.excludeExpired === false) sp.set("exclude_expired", "false")
  if (opts.excludeRevoked === false) sp.set("exclude_revoked", "false")
  if (opts.excludeUntrusted === true) sp.set("exclude_untrusted", "true")
  if (opts.sortBy && VALID_KNOWLEDGE_DOC_SORT_FIELDS.has(opts.sortBy) && opts.sortBy !== "collected_at") {
    sp.set("sort_by", opts.sortBy)
  }
  if (opts.sortOrder === "asc") {
    sp.set("sort_order", "asc")
  }
  if (typeof opts.limit === "number" && Number.isInteger(opts.limit) && opts.limit > 0 && opts.limit <= MAX_QUERY_LIMIT && opts.limit !== DEFAULT_RECENT_EVENTS_LIMIT) {
    sp.set("limit", String(opts.limit))
  }
  if (typeof opts.offset === "number" && Number.isInteger(opts.offset) && opts.offset > 0 && opts.offset <= MAX_QUERY_OFFSET) {
    sp.set("offset", String(opts.offset))
  }
  const safeReturn = validateSafeInternalReturnPath(opts.returnTo)
  if (safeReturn) sp.set("returnTo", safeReturn)
  const qs = sp.toString()
  return qs ? `/knowledge?${qs}` : "/knowledge"
}

export function buildDetectionsHref(opts: {
  tab?: "legacy" | "results" | "sigma" | null
  ruleId?: string | null
  detectorId?: string | null
  detectionId?: string | null
  resultId?: string | null
  returnTo?: string | null
} = {}): string {
  const sp = new URLSearchParams()
  if (opts.tab === "results" || opts.tab === "sigma") sp.set("tab", opts.tab)
  if (opts.ruleId && isValidRuleId(opts.ruleId)) sp.set("rule_id", opts.ruleId.trim())
  if (opts.detectorId && isValidDetectorId(opts.detectorId)) sp.set("detector_id", opts.detectorId.trim())
  const safeDetId = validateSafeRouteResourceId(opts.detectionId)
  if (safeDetId) sp.set("detectionId", safeDetId)
  const safeResultId = validateSafeRouteResourceId(opts.resultId)
  if (safeResultId) sp.set("resultId", safeResultId)
  const safeReturn = validateSafeInternalReturnPath(opts.returnTo)
  if (safeReturn) sp.set("returnTo", safeReturn)
  const qs = sp.toString()
  return qs ? `/detections?${qs}` : "/detections"
}

export interface AiFoundationHandoffContext {
  alertId: string | null
  incidentId: string | null
  mitreTechnique: string | null
  mitreTactic: string | null
  domain: KnowledgeDomain | null
  iocRef: string | null
  returnTo: string | null
  droppedUnsafeParamCount: number
}

const AI_FOUNDATION_ALLOWED_HANDOFF_KEYS = new Set([
  "alertId",
  "incidentId",
  "mitre_technique",
  "mitre_tactic",
  "domain",
  "ioc_ref",
  "returnTo",
])

/**
 * Builds a bounded, read-only deep link from Alerts/Incidents into `/ai-foundation`.
 * Never places raw logs, event payloads, prompts, tenant IDs, or tokens in URLs.
 */
export function buildAiFoundationHref(opts: {
  alertId?: string | null
  incidentId?: string | null
  mitreTechnique?: string | null
  mitreTactic?: string | null
  domain?: KnowledgeDomain | "" | null
  iocRef?: string | null
  returnTo?: string | null
} = {}): string {
  const sp = new URLSearchParams()
  const safeAlertId = validateSafeRouteResourceId(opts.alertId, 64)
  if (safeAlertId) sp.set("alertId", safeAlertId)
  const safeIncidentId = validateSafeRouteResourceId(opts.incidentId, 64)
  if (safeIncidentId) sp.set("incidentId", safeIncidentId)
  const safeTech = normalizeMitreTechniqueIdParam(opts.mitreTechnique)
  if (safeTech) sp.set("mitre_technique", safeTech)
  const safeTactic = normalizeMitreTacticQueryParam(opts.mitreTactic)
  if (safeTactic) sp.set("mitre_tactic", safeTactic)
  if (opts.domain && VALID_KNOWLEDGE_DOMAINS.has(opts.domain as KnowledgeDomain)) {
    sp.set("domain", opts.domain)
  }
  const safeIocRef = validateSafeUrlSearchToken(opts.iocRef, 128)
  if (safeIocRef) sp.set("ioc_ref", safeIocRef)
  const safeReturn = validateSafeInternalReturnPath(opts.returnTo)
  if (safeReturn) sp.set("returnTo", safeReturn)
  const qs = sp.toString()
  return qs ? `/ai-foundation?${qs}` : "/ai-foundation"
}

/**
 * Strictly parses read-only `/ai-foundation` handoff parameters, dropping any
 * unknown, oversized, raw-payload, or tenant-spoofing query parameters fail-closed.
 */
export function parseAiFoundationHandoffParams(
  searchParams: { get(name: string): string | null; forEach?(cb: (val: string, key: string) => void): void } | null | undefined
): AiFoundationHandoffContext {
  if (!searchParams) {
    return {
      alertId: null,
      incidentId: null,
      mitreTechnique: null,
      mitreTactic: null,
      domain: null,
      iocRef: null,
      returnTo: null,
      droppedUnsafeParamCount: 0,
    }
  }
  let droppedUnsafeParamCount = 0
  if (typeof searchParams.forEach === "function") {
    searchParams.forEach((_val, key) => {
      if (!AI_FOUNDATION_ALLOWED_HANDOFF_KEYS.has(key)) {
        droppedUnsafeParamCount += 1
      }
    })
  }
  const rawDomain = searchParams.get("domain")
  const domain =
    rawDomain && VALID_KNOWLEDGE_DOMAINS.has(rawDomain as KnowledgeDomain)
      ? (rawDomain as KnowledgeDomain)
      : null
  return {
    alertId: validateSafeRouteResourceId(searchParams.get("alertId"), 64),
    incidentId: validateSafeRouteResourceId(searchParams.get("incidentId"), 64),
    mitreTechnique: normalizeMitreTechniqueIdParam(searchParams.get("mitre_technique")),
    mitreTactic: normalizeMitreTacticQueryParam(searchParams.get("mitre_tactic")),
    domain,
    iocRef: validateSafeUrlSearchToken(searchParams.get("ioc_ref"), 128),
    returnTo: validateSafeInternalReturnPath(searchParams.get("returnTo")),
    droppedUnsafeParamCount,
  }
}
