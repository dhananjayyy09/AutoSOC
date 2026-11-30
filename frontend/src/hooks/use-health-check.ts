import * as React from "react"
import { checkHealth } from "@/lib/api"
import { classifyApiFailure } from "./error-classification"
import type { ApiFailureCategory } from "@/types"

export function useHealthCheck(intervalMs?: number) {
  const [status, setStatus] = React.useState<"loading" | "connected" | "unavailable">("loading")
  const [isRetrying, setIsRetrying] = React.useState(false)
  const [errorMessage, setErrorMessage] = React.useState<string | null>(null)
  const [errorCategory, setErrorCategory] = React.useState<ApiFailureCategory | null>(null)
  const [errorCorrelationId, setErrorCorrelationId] = React.useState<string | null>(null)
  const [lastSuccessAt, setLastSuccessAt] = React.useState<string | null>(null)
  const [isStale, setIsStale] = React.useState(false)
  const isMountedRef = React.useRef(true)
  const requestCounterRef = React.useRef(0)
  const hasSucceededRef = React.useRef(false)
  const isRetryingRef = React.useRef(false)

  React.useEffect(() => {
    isMountedRef.current = true
    return () => {
      isMountedRef.current = false
    }
  }, [])

  const applyHealthOutcome = React.useCallback(
    (res: { status: "connected" | "unavailable"; error?: unknown }) => {
      if (res.status === "connected") {
        hasSucceededRef.current = true
        setStatus("connected")
        setErrorMessage(null)
        setErrorCategory(null)
        setErrorCorrelationId(null)
        setLastSuccessAt(new Date().toISOString())
        setIsStale(false)
        return
      }
      setStatus("unavailable")
      setIsStale(hasSucceededRef.current)
      if (res.error !== undefined) {
        const classified = classifyApiFailure(
          res.error,
          "Backend liveness endpoint returned an unexpected response."
        )
        setErrorMessage(classified.userMessage)
        setErrorCategory(classified.category)
        setErrorCorrelationId(classified.correlationId ?? null)
      } else {
        setErrorMessage(null)
        setErrorCategory(null)
        setErrorCorrelationId(null)
      }
    },
    []
  )

  const performCheck = React.useCallback(async () => {
    const requestId = ++requestCounterRef.current
    try {
      const res = await checkHealth()
      if (!isMountedRef.current || requestCounterRef.current !== requestId) return
      applyHealthOutcome(res)
    } catch (err) {
      if (!isMountedRef.current || requestCounterRef.current !== requestId) return
      applyHealthOutcome({ status: "unavailable", error: err })
    }
  }, [applyHealthOutcome])

  const retry = React.useCallback(async () => {
    if (!isMountedRef.current || isRetryingRef.current) return
    isRetryingRef.current = true
    setIsRetrying(true)
    setStatus("loading")
    setErrorMessage(null)
    setErrorCategory(null)
    setErrorCorrelationId(null)
    try {
      await performCheck()
    } finally {
      isRetryingRef.current = false
      if (isMountedRef.current) {
        setIsRetrying(false)
      }
    }
  }, [performCheck])

  React.useEffect(() => {
    const requestId = ++requestCounterRef.current
    checkHealth()
      .then((res) => {
        if (isMountedRef.current && requestCounterRef.current === requestId) {
          applyHealthOutcome(res)
        }
      })
      .catch((err) => {
        if (isMountedRef.current && requestCounterRef.current === requestId) {
          applyHealthOutcome({ status: "unavailable", error: err })
        }
      })
  }, [applyHealthOutcome])

  React.useEffect(() => {
    if (intervalMs && status === "connected") {
      const interval = setInterval(performCheck, intervalMs)
      return () => clearInterval(interval)
    }
  }, [intervalMs, status, performCheck])

  return {
    status,
    isRetrying,
    retry,
    errorMessage,
    errorCategory,
    errorCorrelationId,
    lastSuccessAt,
    isStale,
  }
}
