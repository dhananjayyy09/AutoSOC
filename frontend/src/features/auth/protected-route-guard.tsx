"use client"

import * as React from "react"
import Link from "next/link"
import { usePathname, useRouter, useSearchParams } from "next/navigation"
import { Lock, ShieldAlert } from "lucide-react"
import { Card, CardContent, CardFooter, CardHeader, CardTitle } from "@/components/ui/card"
import { ErrorState } from "@/components/ui/error-state"
import { LoadingState } from "@/components/ui/loading-state"
import { useAuth } from "@/features/auth/auth-context"
import { hasUnsafeControlChars } from "@/lib/api"
import { validateSafeInternalReturnPath } from "@/navigation/phase3-navigation"

const ALLOWED_AUTH_REDIRECT_PATHS = new Set([
  "/dashboard",
  "/events",
  "/detections",
  "/alerts",
  "/incidents",
  "/investigations",
  "/threat-intelligence",
  "/threat-hunting",
  "/mitre",
  "/knowledge",
  "/ai-foundation",
  "/agents",
  "/audit",
  "/settings",
])

/** Sensitive, secret-bearing, tenant-spoofing, or open-redirect query keys dropped on ALL auth redirects. */
const FORBIDDEN_AUTH_REDIRECT_QUERY_KEYS = new Set([
  "next",
  "redirect",
  "redirect_uri",
  "redirect_url",
  "callback",
  "continue",
  "url",
  "raw_log",
  "raw_payload",
  "payload",
  "prompt",
  "system_prompt",
  "tenant_id",
  "tenant",
  "token",
  "access_token",
  "refresh_token",
  "id_token",
  "jwt",
  "secret",
  "password",
  "passwd",
  "api_key",
  "apikey",
  "authorization",
  "cookie",
  "credentials",
  "session",
  "session_id",
])

/** Entity-specific, alert/incident/handoff, search, and return-path query keys stripped on explicit Sign Out. */
const ENTITY_AND_HANDOFF_QUERY_KEYS = new Set([
  "alertid",
  "alert_id",
  "incidentid",
  "incident_id",
  "investigationid",
  "investigation_id",
  "agentid",
  "agent_id",
  "detectionid",
  "detection_id",
  "resultid",
  "result_id",
  "eventid",
  "event_id",
  "documentid",
  "document_id",
  "iocid",
  "ioc_id",
  "sourceid",
  "source_id",
  "ioc_ref",
  "ioc",
  "mitre_technique",
  "mitre_tactic",
  "rule_id",
  "detector_id",
  "search",
  "q",
  "returnto",
  "return_to",
  "source",
  "verdict",
  "ioc_type",
  "status",
  "severity",
  "tab",
  "offset",
  "limit",
  "sort_by",
  "sort_order",
  "exclude_expired",
  "exclude_revoked",
  "exclude_untrusted",
  "include_subtechniques",
  "include_deprecated",
  "source_version",
])

/** Non-entity public view keys allowed to survive explicit logout on non-handoff routes (e.g. /knowledge?domain=ioc_context). */
const SAFE_POST_LOGOUT_VIEW_QUERY_KEYS = new Set(["domain"])

const ENCODED_CONTROL_CHAR_RE = /%(?:0[0-9a-f]|1[0-9a-f]|7f)/i
const UNSAFE_SCHEME_PREFIX_RE = /^\s*(?:javascript|data|vbscript|file|blob|https?):/i
const SAFE_QUERY_KEY_RE = /^[a-zA-Z0-9_.-]{1,64}$/

function containsEncodedRedirectTrick(raw: string): boolean {
  if (ENCODED_CONTROL_CHAR_RE.test(raw) || UNSAFE_SCHEME_PREFIX_RE.test(raw)) {
    return true
  }
  let currentPath = raw.split(/[?#]/)[0] ?? ""
  for (let pass = 0; pass < 3; pass += 1) {
    if (
      hasUnsafeControlChars(currentPath) ||
      currentPath.startsWith("//") ||
      currentPath.startsWith("/\\") ||
      currentPath.includes("\\") ||
      currentPath.includes("..") ||
      currentPath.includes("://") ||
      currentPath.includes("@") ||
      UNSAFE_SCHEME_PREFIX_RE.test(currentPath)
    ) {
      return true
    }
    let decodedPath: string
    try {
      decodedPath = decodeURIComponent(currentPath)
    } catch {
      return true
    }
    if (decodedPath === currentPath) break
    currentPath = decodedPath.split(/[?#]/)[0] ?? ""
  }
  return (
    hasUnsafeControlChars(currentPath) ||
    currentPath.startsWith("//") ||
    currentPath.startsWith("/\\") ||
    currentPath.includes("\\") ||
    currentPath.includes("..") ||
    currentPath.includes("://") ||
    currentPath.includes("@") ||
    UNSAFE_SCHEME_PREFIX_RE.test(currentPath)
  )
}

function isSafeAuthRedirectQueryValue(value: string): boolean {
  const trimmed = value.trim()
  if (
    !trimmed ||
    trimmed.length > 256 ||
    hasUnsafeControlChars(value) ||
    /[<>"'`]/.test(value) ||
    ENCODED_CONTROL_CHAR_RE.test(value) ||
    UNSAFE_SCHEME_PREFIX_RE.test(trimmed) ||
    trimmed.startsWith("//") ||
    trimmed.startsWith("\\\\") ||
    trimmed.includes("\\")
  ) {
    return false
  }
  let current = trimmed
  for (let pass = 0; pass < 2; pass += 1) {
    if (!/%[0-9a-f]{2}/i.test(current)) break
    let decoded: string
    try {
      decoded = decodeURIComponent(current)
    } catch {
      return false
    }
    if (
      hasUnsafeControlChars(decoded) ||
      /[<>"'`]/.test(decoded) ||
      UNSAFE_SCHEME_PREFIX_RE.test(decoded) ||
      decoded.trim().startsWith("//") ||
      decoded.includes("\\")
    ) {
      return false
    }
    if (decoded === current) break
    current = decoded
  }
  return true
}

export interface SanitizeAuthRedirectOptions {
  /**
   * When true (explicit operator Sign Out), strip all entity-specific alert/incident/handoff
   * query parameters and strip all query parameters from `/ai-foundation` so previous-tenant
   * entity identifiers are never retained in `/login?next=...` across logout/relogin.
   */
  stripEntityContext?: boolean
}

/**
 * Validates post-login / unauthenticated `next` targets strictly to allowlisted relative internal
 * routes, rejecting open redirects, encoded redirect tricks, unsafe schemes, control characters,
 * malformed URLs, `/login` redirect loops, and unsafe or sensitive query parameters.
 */
export function sanitizeSafeAuthRedirectPath(
  raw: string | null | undefined,
  options: SanitizeAuthRedirectOptions = {}
): string {
  const trimmed = typeof raw === "string" ? raw.trim() : ""
  if (
    !trimmed ||
    trimmed.length > 512 ||
    hasUnsafeControlChars(trimmed) ||
    !trimmed.startsWith("/") ||
    trimmed.startsWith("//") ||
    trimmed.includes("\\") ||
    /[<>"'`]/.test(trimmed) ||
    containsEncodedRedirectTrick(trimmed)
  ) {
    return "/dashboard"
  }
  try {
    const parsed = new URL(trimmed, "https://autosoc.internal")
    if (
      parsed.origin !== "https://autosoc.internal" ||
      parsed.username !== "" ||
      parsed.password !== ""
    ) {
      return "/dashboard"
    }
    if (parsed.pathname === "/login" || parsed.pathname.startsWith("/login/")) {
      return "/dashboard"
    }
    if (!ALLOWED_AUTH_REDIRECT_PATHS.has(parsed.pathname)) {
      return "/dashboard"
    }

    const stripEntityContext = Boolean(options.stripEntityContext)
    // On explicit Sign Out from /ai-foundation, ALL query parameters represent transient
    // alert/incident/IOC handoff state and must be dropped cleanly.
    if (stripEntityContext && parsed.pathname === "/ai-foundation") {
      return "/ai-foundation"
    }

    const cleanParams = new URLSearchParams()
    for (const [key, value] of parsed.searchParams.entries()) {
      const lowerKey = key.trim().toLowerCase()
      if (!SAFE_QUERY_KEY_RE.test(key) || FORBIDDEN_AUTH_REDIRECT_QUERY_KEYS.has(lowerKey)) {
        continue
      }
      if (stripEntityContext) {
        if (
          ENTITY_AND_HANDOFF_QUERY_KEYS.has(lowerKey) ||
          !SAFE_POST_LOGOUT_VIEW_QUERY_KEYS.has(lowerKey)
        ) {
          continue
        }
      }
      if (lowerKey === "returnto" || lowerKey === "return_to") {
        const safeReturn = validateSafeInternalReturnPath(value)
        if (safeReturn) {
          cleanParams.set(key, safeReturn)
        }
        continue
      }
      if (!isSafeAuthRedirectQueryValue(value)) {
        continue
      }
      cleanParams.set(key, value.trim())
    }

    const qs = cleanParams.toString()
    return qs ? `${parsed.pathname}?${qs}` : parsed.pathname
  } catch {
    return "/dashboard"
  }
}

/**
 * Sanitizes the post-logout destination when an operator explicitly triggers Sign Out,
 * stripping all entity-specific alert/incident/handoff/search parameters while retaining
 * only a validated, safe internal route (and safe non-entity category params where applicable).
 */
export function sanitizePostLogoutRedirectPath(raw: string | null | undefined): string {
  return sanitizeSafeAuthRedirectPath(raw, { stripEntityContext: true })
}

/** Builds a safe `/login?next=...` href honoring explicit logout entity-stripping semantics. */
export function buildSafeLoginRedirectHref(
  rawTarget: string | null | undefined,
  options: { explicitLogout?: boolean } = {}
): string {
  const safeNext = sanitizeSafeAuthRedirectPath(rawTarget, {
    stripEntityContext: Boolean(options.explicitLogout),
  })
  return `/login?next=${encodeURIComponent(safeNext)}`
}

export function ProtectedRouteGuard({ children }: { children: React.ReactNode }) {
  const router = useRouter()
  const pathname = usePathname()
  const searchParams = useSearchParams()
  const { user, status, lastUnauthenticatedReason, error, refreshSession } = useAuth()
  const lastRedirectRef = React.useRef<string | null>(null)

  const serializedSearch = searchParams?.toString() ?? ""
  const currentTarget = serializedSearch ? `${pathname}?${serializedSearch}` : pathname || "/dashboard"
  const isExplicitLogout = lastUnauthenticatedReason === "explicit_logout"
  const loginHref = buildSafeLoginRedirectHref(currentTarget, {
    explicitLogout: isExplicitLogout,
  })

  React.useEffect(() => {
    if (status === "authenticated") {
      lastRedirectRef.current = null
      return
    }
    if (status === "unauthenticated") {
      if (lastRedirectRef.current === loginHref) return
      lastRedirectRef.current = loginHref
      router.replace(loginHref)
    }
  }, [status, loginHref, router])

  if (status === "checking") {
    return (
      <div className="flex min-h-screen items-center justify-center bg-background p-6">
        <LoadingState
          text="Verifying operator session…"
          className="max-w-md"
        />
      </div>
    )
  }

  if (status === "unauthenticated") {
    return (
      <div className="flex min-h-screen items-center justify-center bg-background p-6">
        <Card className="w-full max-w-md" aria-label="Authentication required redirect notice">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-lg">
              <Lock className="h-5 w-5 text-amber-400" aria-hidden="true" />
              <span>Authentication Required</span>
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-2 text-sm text-muted-foreground">
            <p>
              {error ?? "Your operator session is unauthenticated or expired. Redirecting to sign-in…"}
            </p>
          </CardContent>
          <CardFooter>
            <Link
              href={loginHref}
              className="inline-flex h-9 items-center justify-center rounded-md bg-primary px-4 text-sm font-medium text-primary-foreground hover:bg-primary/90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              Continue to Sign In
            </Link>
          </CardFooter>
        </Card>
      </div>
    )
  }

  if (status === "error") {
    return (
      <div className="flex min-h-screen items-center justify-center bg-background p-6">
        <div className="w-full max-w-lg space-y-4">
          <ErrorState
            title="Session Verification Failed"
            description={error ?? "Unable to verify operator authentication status with the backend."}
            onRetry={() => void refreshSession()}
          />
          <div className="text-center">
            <Link
              href={loginHref}
              className="text-xs font-medium text-primary underline-offset-2 hover:underline"
            >
              Open Sign-In Page
            </Link>
          </div>
        </div>
      </div>
    )
  }

  if (status === "unmounted") {
    return (
      <div className="flex min-h-screen flex-col">
        <div
          role="status"
          aria-label="Authentication backend status banner"
          className="flex flex-wrap items-center justify-between gap-2 border-b border-amber-500/30 bg-amber-500/10 px-4 py-2 text-xs text-amber-200"
        >
          <div className="flex items-center gap-2">
            <ShieldAlert className="h-4 w-4 shrink-0 text-amber-300" aria-hidden="true" />
            <span>
              Backend authentication endpoints (<code className="font-mono">/api/v1/auth/*</code>)
              are not mounted yet (HTTP 404). Protected API endpoints enforce HTTP 401 server-side.
            </span>
          </div>
          <Link
            href={loginHref}
            className="font-medium text-amber-100 underline underline-offset-2 hover:text-white"
          >
            Sign-In Status
          </Link>
        </div>
        <div className="min-h-0 flex-1">{children}</div>
      </div>
    )
  }

  if (!user) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-background p-6">
        <LoadingState
          text="Verifying operator session…"
          className="max-w-md"
        />
      </div>
    )
  }

  return <>{children}</>
}
