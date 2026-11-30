import * as React from "react"
import type { ApiFailureCategory, AsyncState, RequestStatus } from "@/types"
import { classifyApiFailure } from "./error-classification"

// ---------------------------------------------------------------------------
// useApiRequest – generic data-fetching hook for feature components.
//
// Usage:
//   const { status, data, error, execute } = useApiRequest(fetchAlerts)
//
// Features:
//   - Provides consistent loading / success / error lifecycle
//   - Prevents state updates after unmount
//   - Sanitizes error messages so raw API errors are never shown to users
//   - Does NOT auto-fetch on mount — call execute() explicitly
// ---------------------------------------------------------------------------

export function useApiRequest<T>(
  fetcher: () => Promise<T>
): AsyncState<T> & { execute: () => Promise<void> } {
  const [status, setStatus] = React.useState<RequestStatus>("idle")
  const [data, setData] = React.useState<T | null>(null)
  const [error, setError] = React.useState<string | null>(null)
  const [errorCategory, setErrorCategory] = React.useState<ApiFailureCategory | null>(null)
  const [errorCorrelationId, setErrorCorrelationId] = React.useState<string | null>(null)
  const [lastSuccessAt, setLastSuccessAt] = React.useState<string | null>(null)
  const isMountedRef = React.useRef(true)
  const requestCounterRef = React.useRef(0)

  React.useEffect(() => {
    isMountedRef.current = true
    return () => {
      isMountedRef.current = false
    }
  }, [])

  const execute = React.useCallback(async () => {
    if (!isMountedRef.current) return
    const requestId = ++requestCounterRef.current

    setStatus("loading")
    setError(null)
    setErrorCategory(null)
    setErrorCorrelationId(null)

    try {
      const result = await fetcher()
      if (!isMountedRef.current || requestCounterRef.current !== requestId) return
      setData(result)
      setStatus("success")
      setLastSuccessAt(new Date().toISOString())
    } catch (err) {
      if (!isMountedRef.current || requestCounterRef.current !== requestId) return
      const classified = classifyApiFailure(err)
      setStatus("error")
      setData(null)
      setError(classified.userMessage)
      setErrorCategory(classified.category)
      setErrorCorrelationId(classified.correlationId ?? null)
    }
  }, [fetcher])

  return { status, data, error, errorCategory, errorCorrelationId, lastSuccessAt, execute }
}
