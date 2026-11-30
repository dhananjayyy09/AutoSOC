import * as React from "react"
import { checkReadiness } from "@/lib/api"
import { classifyApiFailure } from "./error-classification"
import type { ApiFailureCategory, ReadinessResult, ReadinessState, ReadinessResponse } from "@/types"

export function useReadiness(intervalMs?: number) {
  const [state, setState] = React.useState<"loading" | ReadinessState>("loading")
  const [data, setData] = React.useState<ReadinessResponse | undefined>(undefined)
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

  const applyReadinessOutcome = React.useCallback((res: ReadinessResult) => {
    setState(res.state)
    setData(res.data)
    if (res.state === "ready" || res.state === "degraded") {
      hasSucceededRef.current = true
      setLastSuccessAt(new Date().toISOString())
      setIsStale(false)
      setErrorMessage(null)
      setErrorCategory(null)
      setErrorCorrelationId(null)
      return
    }

    setIsStale(hasSucceededRef.current)
    if (res.error !== undefined) {
      const classified = classifyApiFailure(
        res.error,
        "Backend readiness endpoint returned an unexpected response."
      )
      setErrorMessage(classified.userMessage)
      setErrorCategory(classified.category)
      setErrorCorrelationId(classified.correlationId ?? null)
    } else {
      setErrorMessage(null)
      setErrorCategory(null)
      setErrorCorrelationId(null)
    }
  }, [])

  const performCheck = React.useCallback(async () => {
    const requestId = ++requestCounterRef.current
    try {
      const res = await checkReadiness()
      if (!isMountedRef.current || requestCounterRef.current !== requestId) return
      applyReadinessOutcome(res)
    } catch (err) {
      if (!isMountedRef.current || requestCounterRef.current !== requestId) return
      applyReadinessOutcome({ state: "unavailable", error: err })
    }
  }, [applyReadinessOutcome])

  const retry = React.useCallback(async () => {
    if (!isMountedRef.current || isRetryingRef.current) return
    isRetryingRef.current = true
    setIsRetrying(true)
    setState("loading")
    setData(undefined)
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
    checkReadiness()
      .then((res) => {
        if (isMountedRef.current && requestCounterRef.current === requestId) {
          applyReadinessOutcome(res)
        }
      })
      .catch((err) => {
        if (isMountedRef.current && requestCounterRef.current === requestId) {
          applyReadinessOutcome({ state: "unavailable", error: err })
        }
      })
  }, [applyReadinessOutcome])

  React.useEffect(() => {
    if (intervalMs && (state === "ready" || state === "degraded")) {
      const interval = setInterval(performCheck, intervalMs)
      return () => clearInterval(interval)
    }
  }, [intervalMs, state, performCheck])

  return {
    state,
    data,
    isRetrying,
    retry,
    errorMessage,
    errorCategory,
    errorCorrelationId,
    lastSuccessAt,
    isStale,
  }
}
