"use client"

import * as React from "react"
import Link from "next/link"
import { useRouter, useSearchParams } from "next/navigation"
import { Activity, AlertCircle, CheckCircle2, Loader2 } from "lucide-react"
import { Button } from "@/components/ui/button"
import {
  Card,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
} from "@/components/ui/card"
import { HealthCheck } from "@/components/health-check"
import {
  AuthProvider,
  buildSafeLoginRedirectHref,
  sanitizeSafeAuthRedirectPath,
  useAuth,
} from "@/features/auth"
import { classifyApiFailure } from "@/hooks/error-classification"
import { ApiError, hasUnsafeControlChars } from "@/lib/api"

function LoginFormContent() {
  const router = useRouter()
  const searchParams = useSearchParams()
  const nextTarget = sanitizeSafeAuthRedirectPath(searchParams?.get("next"))
  const { user, status: authStatus, error: authError, login, logout } = useAuth()

  const [identifier, setIdentifier] = React.useState("")
  const [password, setPassword] = React.useState("")
  const [validationError, setValidationError] = React.useState<string | null>(null)
  const [submitError, setSubmitError] = React.useState<{
    message: string
    correlationId?: string
  } | null>(null)
  const [isSubmitting, setIsSubmitting] = React.useState(false)
  const [signedInMessage, setSignedInMessage] = React.useState<string | null>(null)
  const submitLockRef = React.useRef(false)

  const handleSubmit = async (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault()
    if (isSubmitting || submitLockRef.current) return

    setValidationError(null)
    setSubmitError(null)
    setSignedInMessage(null)

    const trimmedIdentifier = identifier.trim()
    if (!trimmedIdentifier || trimmedIdentifier.length > 255 || hasUnsafeControlChars(trimmedIdentifier)) {
      setValidationError("Enter a valid operator username or email address.")
      return
    }
    if (!password || password.includes("\x00") || password.length > 256) {
      setValidationError("Enter a valid password (1-256 characters).")
      return
    }

    submitLockRef.current = true
    setIsSubmitting(true)
    try {
      const payload = trimmedIdentifier.includes("@")
        ? { email: trimmedIdentifier, password }
        : { username: trimmedIdentifier, password }
      const loggedIn = await login(payload)
      setPassword("")
      setSignedInMessage(
        loggedIn
          ? `Signed in as ${loggedIn.username || loggedIn.email || loggedIn.user_id} (${loggedIn.role}${loggedIn.tenant_id ? ` · ${loggedIn.tenant_id}` : ""}).`
          : "Authentication succeeded."
      )
      router.push(nextTarget)
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        setSubmitError({
          message: "Invalid username/email or password (HTTP 401).",
          correlationId: err.correlationId,
        })
      } else if (err instanceof ApiError && err.status === 403) {
        setSubmitError({
          message: "Access denied (HTTP 403): account is disabled or lacks operator permission.",
          correlationId: err.correlationId,
        })
      } else if (err instanceof ApiError && err.status === 404) {
        setSubmitError({
          message:
            "Authentication endpoint (/api/v1/auth/login) is not mounted on the backend yet (HTTP 404).",
          correlationId: err.correlationId,
        })
      } else if (err instanceof ApiError && err.status === 503) {
        setSubmitError({
          message:
            "Authentication service is mounted but not configured on the backend yet (HTTP 503).",
          correlationId: err.correlationId,
        })
      } else if (err instanceof ApiError && err.status === 422) {
        const firstFieldErr = err.validationErrors[0]
        setSubmitError({
          message: firstFieldErr
            ? `Invalid login payload (${firstFieldErr.field ? `${firstFieldErr.field}: ` : ""}${firstFieldErr.message}).`
            : "Submitted credentials failed backend validation (HTTP 422).",
          correlationId: err.correlationId,
        })
      } else {
        const classified = classifyApiFailure(err, "Unable to sign in. Please try again.")
        setSubmitError({
          message: classified.userMessage,
          correlationId: classified.correlationId,
        })
      }
    } finally {
      submitLockRef.current = false
      setIsSubmitting(false)
    }
  }

  return (
    <>
      <a
        href="#main-content"
        onClick={() => {
          if (typeof document !== "undefined") {
            document.getElementById("main-content")?.focus()
          }
        }}
        className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-50 focus:rounded-md focus:bg-primary focus:px-3 focus:py-2 focus:text-sm focus:font-medium focus:text-primary-foreground focus:outline-none focus:ring-2 focus:ring-ring focus:ring-offset-2"
      >
        Skip to main content
      </a>
      <main
        id="main-content"
        tabIndex={-1}
        className="flex min-h-screen flex-col items-center justify-center bg-background p-4 focus:outline-none focus-visible:ring-2 focus-visible:ring-ring/60"
      >
        <div className="mb-8 flex items-center gap-2 text-primary">
          <Activity className="h-10 w-10" aria-hidden="true" />
          <h1 className="text-3xl font-bold tracking-tight">AutoSOC</h1>
        </div>

      <Card className="w-full max-w-md">
        <CardHeader className="space-y-1 text-center">
          <CardTitle className="text-2xl font-bold">SOC Operator Login</CardTitle>
          <CardDescription>
            Sign in with backend credentials (<code className="font-mono text-xs">POST /api/v1/auth/login</code>) to access triage workflows.
          </CardDescription>
        </CardHeader>

        <form onSubmit={handleSubmit} noValidate>
          <CardContent className="space-y-4">
            <div className="space-y-2">
              <label
                htmlFor="login-identifier"
                className="text-sm font-medium leading-none"
              >
                Username or Email
              </label>
              <input
                id="login-identifier"
                type="text"
                autoComplete="username"
                aria-invalid={Boolean(validationError)}
                aria-describedby={validationError ? "login-validation-error" : undefined}
                disabled={isSubmitting}
                value={identifier}
                onChange={(e) => setIdentifier(e.target.value)}
                placeholder="operator@autosoc.local"
                className="flex h-10 w-full rounded-md border border-input bg-background px-3 py-2 text-sm ring-offset-background placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 disabled:cursor-not-allowed disabled:opacity-50"
              />
            </div>
            <div className="space-y-2">
              <label
                htmlFor="login-password"
                className="text-sm font-medium leading-none"
              >
                Password
              </label>
              <input
                id="login-password"
                type="password"
                autoComplete="current-password"
                aria-invalid={Boolean(validationError)}
                aria-describedby={validationError ? "login-validation-error" : undefined}
                disabled={isSubmitting}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="flex h-10 w-full rounded-md border border-input bg-background px-3 py-2 text-sm ring-offset-background placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 disabled:cursor-not-allowed disabled:opacity-50"
              />
            </div>

            {authStatus === "unmounted" && !submitError && (
              <div
                role="status"
                className="rounded-md border border-border bg-muted/30 px-3 py-2 text-xs text-muted-foreground"
              >
                Backend authentication endpoints (<code className="font-mono">/api/v1/auth/*</code>) are not mounted yet (HTTP 404). Sessions stay Option A in-memory once enabled.
              </div>
            )}

            {authStatus === "unauthenticated" && authError && !submitError && (
              <div
                role="alert"
                className="rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-200"
              >
                {authError}
              </div>
            )}

            {validationError && (
              <p id="login-validation-error" role="alert" className="text-xs text-destructive">
                {validationError}
              </p>
            )}

            {submitError && (
              <div
                role="alert"
                className="flex items-start gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
              >
                <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
                <div className="space-y-0.5">
                  <p>{submitError.message}</p>
                  {submitError.correlationId && (
                    <p className="font-mono text-[11px]">Request ID: {submitError.correlationId}</p>
                  )}
                </div>
              </div>
            )}

            {(signedInMessage || user) && (
              <div
                role="status"
                aria-live="polite"
                className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-300"
              >
                <div className="flex items-center gap-2">
                  <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
                  <span>
                    {signedInMessage ||
                      `Active session: ${user?.username || user?.email} (${user?.role}${user?.tenant_id ? ` · ${user.tenant_id}` : ""}).`}
                  </span>
                </div>
                {user && (
                  <div className="flex items-center gap-2">
                    <Link
                      href={nextTarget}
                      className="rounded px-1 font-medium text-emerald-100 underline underline-offset-2 hover:text-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                    >
                      Continue
                    </Link>
                    <Button
                      type="button"
                      variant="ghost"
                      size="sm"
                      className="h-6 px-2 text-xs text-emerald-100 hover:bg-emerald-500/20"
                      onClick={() => {
                        setSignedInMessage(null)
                        const rawNext = searchParams?.get("next")
                        if (rawNext) {
                          router.replace(
                            buildSafeLoginRedirectHref(rawNext, { explicitLogout: true })
                          )
                        }
                        void logout()
                      }}
                    >
                      Sign Out
                    </Button>
                  </div>
                )}
              </div>
            )}
          </CardContent>

          <CardFooter className="flex flex-col gap-3">
            <Button type="submit" className="w-full" disabled={isSubmitting}>
              {isSubmitting && (
                <Loader2 className="mr-1.5 h-4 w-4 animate-spin" aria-hidden="true" />
              )}
              {isSubmitting ? "Signing In…" : "Sign In"}
            </Button>
            <div className="flex items-center justify-between gap-2 text-xs text-muted-foreground w-full">
              <Link
                href="/dashboard"
                className="rounded px-1 hover:text-foreground hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              >
                Return to Dashboard
              </Link>
              <Link
                href="/alerts"
                className="rounded px-1 hover:text-foreground hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              >
                View Alerts
              </Link>
            </div>
          </CardFooter>
        </form>
      </Card>

      <div className="mt-8">
        <HealthCheck />
      </div>
      </main>
    </>
  )
}

export default function LoginPage() {
  return (
    <AuthProvider skipInitialCheck>
      <React.Suspense
        fallback={
          <>
            <a
              href="#main-content"
              className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-50 focus:rounded-md focus:bg-primary focus:px-3 focus:py-2 focus:text-sm focus:font-medium focus:text-primary-foreground focus:outline-none focus:ring-2 focus:ring-ring focus:ring-offset-2"
            >
              Skip to main content
            </a>
            <main
              id="main-content"
              tabIndex={-1}
              className="min-h-screen bg-background focus:outline-none"
            />
          </>
        }
      >
        <LoginFormContent />
      </React.Suspense>
    </AuthProvider>
  )
}
