import * as React from "react"
import type { ApiErrorContext, ApiFailureCategory, AsyncState, RequestStatus } from "@/types"
import { classifyApiFailure } from "./error-classification"

export interface UseApiRequestOptions {
  errorContext?: ApiErrorContext
}

// ---------------------------------------------------------------------------
// useApiRequest – generic data-fetching hook for feature components.
//
// Features:
//   - Provides consistent loading / success / error lifecycle
//   - Cancels superseded or unmounted in-flight requests via AbortController
//   - Sanitizes error messages & contextualizes HTTP 409 conflicts safely
//   - Does NOT auto-fetch on mount — call execute() explicitly
// ---------------------------------------------------------------------------

export function useApiRequest<T>(
  fetcher: (signal?: AbortSignal) => Promise<T>,
  options: UseApiRequestOptions = {}
): AsyncState<T> & { execute: () => Promise<void>; reset: () => void } {
  const [status, setStatus] = React.useState<RequestStatus>("idle")
  const [data, setData] = React.useState<T | null>(null)
  const [error, setError] = React.useState<string | null>(null)
  const [errorCategory, setErrorCategory] = React.useState<ApiFailureCategory | null>(null)
  const [errorCorrelationId, setErrorCorrelationId] = React.useState<string | null>(null)
  const [retryAfterSeconds, setRetryAfterSeconds] = React.useState<number | null>(null)
  const [isConflict, setIsConflict] = React.useState(false)
  const [lastSuccessAt, setLastSuccessAt] = React.useState<string | null>(null)
  const isMountedRef = React.useRef(true)
  const requestCounterRef = React.useRef(0)
  const abortControllerRef = React.useRef<AbortController | null>(null)
  const errorContext = options.errorContext

  React.useEffect(() => {
    isMountedRef.current = true
    return () => {
      isMountedRef.current = false
      abortControllerRef.current?.abort()
    }
  }, [])

  const reset = React.useCallback(() => {
    abortControllerRef.current?.abort()
    abortControllerRef.current = null
    requestCounterRef.current += 1
    setStatus("idle")
    setData(null)
    setError(null)
    setErrorCategory(null)
    setErrorCorrelationId(null)
    setRetryAfterSeconds(null)
    setIsConflict(false)
    setLastSuccessAt(null)
  }, [])

  const execute = React.useCallback(async () => {
    if (!isMountedRef.current) return
    abortControllerRef.current?.abort()
    const controller = new AbortController()
    abortControllerRef.current = controller
    const requestId = ++requestCounterRef.current

    setStatus("loading")
    setError(null)
    setErrorCategory(null)
    setErrorCorrelationId(null)
    setRetryAfterSeconds(null)
    setIsConflict(false)

    try {
      const result = await fetcher(controller.signal)
      if (!isMountedRef.current || requestCounterRef.current !== requestId) return
      setData(result)
      setStatus("success")
      setLastSuccessAt(new Date().toISOString())
    } catch (err) {
      if (!isMountedRef.current || requestCounterRef.current !== requestId) return
      const classified = classifyApiFailure(err, undefined, errorContext)
      setStatus("error")
      setData(null)
      setError(classified.userMessage)
      setErrorCategory(classified.category)
      setErrorCorrelationId(classified.correlationId ?? null)
      setRetryAfterSeconds(classified.retryAfterSeconds ?? null)
      setIsConflict(Boolean(classified.isConflict))
    } finally {
      if (abortControllerRef.current === controller) {
        abortControllerRef.current = null
      }
    }
  }, [errorContext, fetcher])

  return {
    status,
    data,
    error,
    errorCategory,
    errorCorrelationId,
    retryAfterSeconds,
    isConflict,
    lastSuccessAt,
    execute,
    reset,
  }
}
