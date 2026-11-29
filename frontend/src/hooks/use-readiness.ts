import * as React from "react"
import { checkReadiness } from "@/lib/api"
import type { ReadinessState, ReadinessResponse } from "@/types"

export function useReadiness(intervalMs?: number) {
  const [state, setState] = React.useState<"loading" | ReadinessState>("loading")
  const [data, setData] = React.useState<ReadinessResponse | undefined>(undefined)
  const [isRetrying, setIsRetrying] = React.useState(false)
  const isMountedRef = React.useRef(true)

  React.useEffect(() => {
    isMountedRef.current = true
    return () => {
      isMountedRef.current = false
    }
  }, [])

  const performCheck = React.useCallback(async () => {
    try {
      const res = await checkReadiness()
      if (!isMountedRef.current) return
      setState(res.state)
      setData(res.data)
    } catch {
      if (!isMountedRef.current) return
      setState("unavailable")
      setData(undefined)
    }
  }, [])

  const retry = React.useCallback(async () => {
    if (!isMountedRef.current) return
    setIsRetrying(true)
    setState("loading")
    setData(undefined)
    try {
      await performCheck()
    } finally {
      if (isMountedRef.current) {
        setIsRetrying(false)
      }
    }
  }, [performCheck])

  React.useEffect(() => {
    checkReadiness()
      .then((res) => {
        if (isMountedRef.current) {
          setState(res.state)
          setData(res.data)
        }
      })
      .catch(() => {
        if (isMountedRef.current) {
          setState("unavailable")
          setData(undefined)
        }
      })
  }, [])

  React.useEffect(() => {
    if (intervalMs && (state === "ready" || state === "degraded")) {
      const interval = setInterval(performCheck, intervalMs)
      return () => clearInterval(interval)
    }
  }, [intervalMs, state, performCheck])

  return { state, data, isRetrying, retry }
}
