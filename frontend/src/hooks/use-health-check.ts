import * as React from "react"
import { checkHealth } from "@/lib/api"

export function useHealthCheck(intervalMs?: number) {
  const [status, setStatus] = React.useState<"loading" | "connected" | "unavailable">("loading")
  const [isRetrying, setIsRetrying] = React.useState(false)
  const isMountedRef = React.useRef(true)

  React.useEffect(() => {
    isMountedRef.current = true
    return () => {
      isMountedRef.current = false
    }
  }, [])

  const performCheck = React.useCallback(async () => {
    const res = await checkHealth()
    if (!isMountedRef.current) return
    setStatus(res.status === "connected" ? "connected" : "unavailable")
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
    checkHealth()
      .then((res) => {
        if (isMountedRef.current) {
          setStatus(res.status === "connected" ? "connected" : "unavailable")
        }
      })
      .catch(() => {
        if (isMountedRef.current) {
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
