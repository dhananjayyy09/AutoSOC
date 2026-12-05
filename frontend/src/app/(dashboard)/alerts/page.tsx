"use client"

import * as React from "react"
import { useSearchParams } from "next/navigation"
import { AlertsDashboard } from "@/features/alerts"
import type { AlertStatus } from "@/types"

const ALLOWED_URL_STATUSES = new Set<AlertStatus>([
  "open",
  "acknowledged",
  "closed",
  "false_positive",
])

function AlertsPageContent() {
  const searchParams = useSearchParams()
  const rawAlertId = searchParams?.get("alertId") ?? null
  const rawIncidentId = searchParams?.get("incident_id") ?? searchParams?.get("incidentId") ?? null
  const rawStatus = searchParams?.get("status")?.trim().toLowerCase() ?? ""
  const initialStatus = ALLOWED_URL_STATUSES.has(rawStatus as AlertStatus)
    ? (rawStatus as AlertStatus)
    : null

  const [urlOverride, setUrlOverride] = React.useState<{
    forQuery: string | null
    value: string | null
  } | null>(null)

  const activeAlertId =
    urlOverride && urlOverride.forQuery === rawAlertId ? urlOverride.value : rawAlertId

  React.useEffect(() => {
    if (typeof window === "undefined") return
    const onPopState = () => {
      const nextParams = new URLSearchParams(window.location.search)
      setUrlOverride({ forQuery: rawAlertId, value: nextParams.get("alertId") })
    }
    window.addEventListener("popstate", onPopState)
    return () => window.removeEventListener("popstate", onPopState)
  }, [rawAlertId])

  const handleAlertSelectedInUrl = React.useCallback(
    (alertId: string | null) => {
      setUrlOverride({ forQuery: rawAlertId, value: alertId })
      if (typeof window === "undefined") return
      const nextParams = new URLSearchParams(window.location.search)
      if (alertId) {
        nextParams.set("alertId", alertId)
      } else {
        nextParams.delete("alertId")
      }
      const qs = nextParams.toString()
      window.history.pushState(null, "", qs ? `/alerts?${qs}` : "/alerts")
    },
    [rawAlertId]
  )

  return (
    <AlertsDashboard
      initialAlertId={activeAlertId}
      initialIncidentId={rawIncidentId}
      initialStatus={initialStatus}
      onAlertSelectedInUrl={handleAlertSelectedInUrl}
    />
  )
}

export default function AlertsPage() {
  return (
    <React.Suspense fallback={<AlertsDashboard enableRealtime={false} />}>
      <AlertsPageContent />
    </React.Suspense>
  )
}
