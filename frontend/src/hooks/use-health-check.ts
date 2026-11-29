import * as React from "react"
import { checkHealth } from "@/lib/api"

export function useHealthCheck(intervalMs?: number) {
  const [status, setStatus] = React.useState<"loading" | "connected" | "unavailable">("loading")
  const [isRetrying, setIsRetrying] = React.useState(false)
  const isMountedRef = React.useRef(true)
  const requestCounterRef = React.useRef(0)

  React.useEffect(() => {
    isMountedRef.current = true
    return () => {
      isMountedRef.current = false
    }
  }, [])

  const performCheck = React.useCallback(async () => {
    const requestId = ++requestCounterRef.current
    try {
      const res = await checkHealth()
      if (!isMountedRef.current || requestCounterRef.current !== requestId) return
      setStatus(res.status === "connected" ? "connected" : "unavailable")
    } catch {
      if (!isMountedRef.current || requestCounterRef.current !== requestId) return
      setStatus("unavailable")
    }
  }, [])

  const retry = React.useCallback(async () => {
    if (!isMountedRef.current) return
    setIsRetrying(true)
    setStatus("loading")
    try {
      await performCheck()
    } finally {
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
          setStatus(res.status === "connected" ? "connected" : "unavailable")
        }
      })
      .catch(() => {
        if (isMountedRef.current && requestCounterRef.current === requestId) {
          setStatus("unavailable")
        }
      })
  }, [])

  React.useEffect(() => {
    if (intervalMs && status === "connected") {
      const interval = setInterval(performCheck, intervalMs)
      return () => clearInterval(interval)
    }
  }, [intervalMs, status, performCheck])

  return { status, isRetrying, retry }
}
