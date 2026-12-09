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

/**
 * Validates post-login / unauthenticated `next` targets strictly to relative internal routes,
 * rejecting open redirects, unsafe schemes, control characters, and `/login` redirect loops.
 */
export function sanitizeSafeAuthRedirectPath(raw: string | null | undefined): string {
  const trimmed = typeof raw === "string" ? raw.trim() : ""
  if (
    !trimmed ||
    trimmed.length > 512 ||
    hasUnsafeControlChars(trimmed) ||
    !trimmed.startsWith("/") ||
    trimmed.startsWith("//") ||
    trimmed.includes("\\") ||
    /[<>"'`]/.test(trimmed)
  ) {
    return "/dashboard"
  }
  try {
    const parsed = new URL(trimmed, "https://autosoc.internal")
    if (parsed.origin !== "https://autosoc.internal") {
      return "/dashboard"
    }
    if (parsed.pathname === "/login" || parsed.pathname.startsWith("/login/")) {
      return "/dashboard"
    }
    return `${parsed.pathname}${parsed.search}`
  } catch {
    return "/dashboard"
  }
}

export function ProtectedRouteGuard({ children }: { children: React.ReactNode }) {
  const router = useRouter()
  const pathname = usePathname()
  const searchParams = useSearchParams()
  const { user, status, error, refreshSession } = useAuth()
  const lastRedirectRef = React.useRef<string | null>(null)

  const serializedSearch = searchParams?.toString() ?? ""
  const currentTarget = serializedSearch ? `${pathname}?${serializedSearch}` : pathname || "/dashboard"
  const safeNext = sanitizeSafeAuthRedirectPath(currentTarget)
  const loginHref = `/login?next=${encodeURIComponent(safeNext)}`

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
