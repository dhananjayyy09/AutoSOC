"use client"

import * as React from "react"
import { classifyApiFailure } from "@/hooks/error-classification"
import {
  ApiError,
  canUserPerformAlertOrIncidentMutation,
  clearAuthAccessToken,
  fetchCurrentUserProvisional,
  loginOperatorProvisional,
  logoutOperatorProvisional,
  subscribeToUnauthorizedResponses,
} from "@/lib/api"
import type { AuthSessionStatus, AuthUser, LoginRequest } from "@/types"

export interface AuthContextValue {
  user: AuthUser | null
  status: AuthSessionStatus
  error: string | null
  isLoading: boolean
  canMutateAlertsAndIncidents: boolean
  refreshSession: () => Promise<void>
  login: (payload: LoginRequest) => Promise<AuthUser | null>
  logout: () => Promise<void>
}

const DEFAULT_AUTH_CONTEXT: AuthContextValue = {
  user: null,
  status: "unauthenticated",
  error: null,
  isLoading: false,
  canMutateAlertsAndIncidents: false,
  refreshSession: async () => {},
  login: async () => null,
  logout: async () => {},
}

const AuthContext = React.createContext<AuthContextValue>(DEFAULT_AUTH_CONTEXT)
const AuthPresenceContext = React.createContext(false)

interface AuthProviderProps {
  children: React.ReactNode
  initialUser?: AuthUser | null
  initialStatus?: AuthSessionStatus
  skipInitialCheck?: boolean
}

export function AuthProvider(props: AuthProviderProps) {
  const hasParentProvider = React.useContext(AuthPresenceContext)
  if (hasParentProvider && props.initialUser === undefined && props.initialStatus === undefined) {
    return <>{props.children}</>
  }
  return <AuthProviderInner {...props} />
}

function AuthProviderInner({
  children,
  initialUser = null,
  initialStatus,
  skipInitialCheck = false,
}: AuthProviderProps) {
  const [user, setUser] = React.useState<AuthUser | null>(initialUser)
  const [status, setStatus] = React.useState<AuthSessionStatus>(
    initialStatus ?? (initialUser ? "authenticated" : skipInitialCheck ? "unauthenticated" : "checking")
  )
  const [error, setError] = React.useState<string | null>(null)
  const [isLoading, setIsLoading] = React.useState<boolean>(
    !initialUser && !skipInitialCheck && initialStatus === undefined
  )
  const isMountedRef = React.useRef(true)
  const requestSeqRef = React.useRef(0)
  const userRef = React.useRef<AuthUser | null>(user)

  React.useEffect(() => {
    userRef.current = user
  }, [user])

  React.useEffect(() => {
    isMountedRef.current = true
    return () => {
      isMountedRef.current = false
    }
  }, [])

  React.useEffect(() => {
    return subscribeToUnauthorizedResponses(({ hadAccessToken, endpoint }) => {
      if (!isMountedRef.current) return
      // HTTP 401 from login endpoint represents invalid credentials, not an active session expiry
      if (endpoint.startsWith("/api/v1/auth/login")) return
      if (hadAccessToken || userRef.current !== null) {
        setUser(null)
        setStatus("unauthenticated")
        setError("Your session has expired or was rejected (HTTP 401). Please sign in again.")
      }
    })
  }, [])

  const resolveAuthFailure = React.useCallback((err: unknown): {
    status: AuthSessionStatus
    message: string
    preserveUser: boolean
  } => {
    if (err instanceof ApiError) {
      if (err.status === 401) {
        clearAuthAccessToken()
        return {
          status: "unauthenticated",
          message: "Authentication required (HTTP 401). Sign in to access protected triage controls.",
          preserveUser: false,
        }
      }
      if (err.status === 403) {
        // HTTP 403 Forbidden must NEVER clear a valid operator session/token
        return {
          status: userRef.current ? "authenticated" : "error",
          message: "Access denied (HTTP 403): insufficient permissions for identity check.",
          preserveUser: Boolean(userRef.current),
        }
      }
      if (err.status === 404) {
        return {
          status: "unmounted",
          message: "Backend authentication endpoints (/api/v1/auth/*) are not mounted yet.",
          preserveUser: false,
        }
      }
    }
    const classified = classifyApiFailure(err, "Unable to verify session identity.")
    return {
      status: "error",
      message: classified.userMessage,
      preserveUser: false,
    }
  }, [])

  const refreshSession = React.useCallback(async () => {
    const seq = ++requestSeqRef.current
    setIsLoading(true)
    setError(null)
    try {
      const profile = await fetchCurrentUserProvisional()
      if (!isMountedRef.current || requestSeqRef.current !== seq) return
      setUser(profile)
      setStatus("authenticated")
      setError(null)
    } catch (err) {
      if (!isMountedRef.current || requestSeqRef.current !== seq) return
      const outcome = resolveAuthFailure(err)
      if (!outcome.preserveUser) {
        setUser(null)
      }
      setStatus(outcome.status)
      setError(outcome.status === "unauthenticated" || outcome.status === "unmounted" ? null : outcome.message)
    } finally {
      if (isMountedRef.current && requestSeqRef.current === seq) {
        setIsLoading(false)
      }
    }
  }, [resolveAuthFailure])

  React.useEffect(() => {
    if (skipInitialCheck || initialUser) return
    const controller = new AbortController()
    const seq = ++requestSeqRef.current
    fetchCurrentUserProvisional({ signal: controller.signal })
      .then((profile) => {
        if (!isMountedRef.current || requestSeqRef.current !== seq) return
        setUser(profile)
        setStatus("authenticated")
        setError(null)
      })
      .catch((err) => {
        if (!isMountedRef.current || controller.signal.aborted || requestSeqRef.current !== seq) return
        const outcome = resolveAuthFailure(err)
        if (!outcome.preserveUser) {
          setUser(null)
        }
        setStatus(outcome.status)
        setError(null)
      })
      .finally(() => {
        if (isMountedRef.current && !controller.signal.aborted && requestSeqRef.current === seq) {
          setIsLoading(false)
        }
      })
    return () => controller.abort()
  }, [skipInitialCheck, initialUser, resolveAuthFailure])

  const login = React.useCallback(async (payload: LoginRequest): Promise<AuthUser | null> => {
    setIsLoading(true)
    setError(null)
    try {
      const response = await loginOperatorProvisional(payload)
      const resolvedUser = response.user ?? (await fetchCurrentUserProvisional())
      if (!isMountedRef.current) return resolvedUser
      setUser(resolvedUser)
      setStatus("authenticated")
      setError(null)
      return resolvedUser
    } catch (err) {
      if (isMountedRef.current) {
        if (err instanceof ApiError && err.status === 401) {
          setError("Invalid username/email or password (HTTP 401).")
          setStatus("unauthenticated")
        } else if (err instanceof ApiError && err.status === 404) {
          setError("Authentication endpoint (/api/v1/auth/login) is not mounted on the backend yet (HTTP 404).")
          setStatus("unmounted")
        } else {
          const classified = classifyApiFailure(err, "Sign-in failed. Please try again.")
          setError(classified.userMessage)
          setStatus("error")
        }
      }
      throw err
    } finally {
      if (isMountedRef.current) {
        setIsLoading(false)
      }
    }
  }, [])

  const logout = React.useCallback(async () => {
    setIsLoading(true)
    try {
      await logoutOperatorProvisional()
    } catch {
      // Token cleared in finally inside logoutOperatorProvisional; fail gracefully
    } finally {
      clearAuthAccessToken()
      if (isMountedRef.current) {
        setUser(null)
        setStatus("unauthenticated")
        setError(null)
        setIsLoading(false)
      }
    }
  }, [])

  const value = React.useMemo<AuthContextValue>(
    () => ({
      user,
      status,
      error,
      isLoading,
      canMutateAlertsAndIncidents: canUserPerformAlertOrIncidentMutation(user),
      refreshSession,
      login,
      logout,
    }),
    [user, status, error, isLoading, refreshSession, login, logout]
  )

  return (
    <AuthPresenceContext.Provider value={true}>
      <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
    </AuthPresenceContext.Provider>
  )
}

export function useAuth(): AuthContextValue {
  return React.useContext(AuthContext)
}
