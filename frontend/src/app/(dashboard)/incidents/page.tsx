"use client"

import * as React from "react"
import { useSearchParams } from "next/navigation"
import { IncidentsDashboard } from "@/features/incidents"
import type { IncidentStatus } from "@/types"

const ALLOWED_URL_INCIDENT_STATUSES = new Set<IncidentStatus>([
  "new",
  "investigating",
  "contained",
  "closed",
  "false_positive",
])

function IncidentsPageContent() {
  const searchParams = useSearchParams()
  const rawIncidentId = searchParams?.get("incidentId") ?? null
  const rawStatus = searchParams?.get("status")?.trim().toLowerCase() ?? ""
  const initialStatus = ALLOWED_URL_INCIDENT_STATUSES.has(rawStatus as IncidentStatus)
    ? (rawStatus as IncidentStatus)
    : null

  const [urlOverride, setUrlOverride] = React.useState<{
    forQuery: string | null
    value: string | null
  } | null>(null)

  const activeIncidentId =
    urlOverride && urlOverride.forQuery === rawIncidentId ? urlOverride.value : rawIncidentId

  React.useEffect(() => {
    if (typeof window === "undefined") return
    const onPopState = () => {
      const nextParams = new URLSearchParams(window.location.search)
      setUrlOverride({ forQuery: rawIncidentId, value: nextParams.get("incidentId") })
    }
    window.addEventListener("popstate", onPopState)
    return () => window.removeEventListener("popstate", onPopState)
  }, [rawIncidentId])

  const handleIncidentSelectedInUrl = React.useCallback(
    (incidentId: string | null) => {
      setUrlOverride({ forQuery: rawIncidentId, value: incidentId })
      if (typeof window === "undefined") return
      const nextParams = new URLSearchParams(window.location.search)
      if (incidentId) {
        nextParams.set("incidentId", incidentId)
      } else {
        nextParams.delete("incidentId")
      }
      const qs = nextParams.toString()
      window.history.pushState(null, "", qs ? `/incidents?${qs}` : "/incidents")
    },
    [rawIncidentId]
  )

  return (
    <IncidentsDashboard
      initialIncidentId={activeIncidentId}
      initialStatus={initialStatus}
      onIncidentSelectedInUrl={handleIncidentSelectedInUrl}
    />
  )
}

export default function IncidentsPage() {
  return (
    <React.Suspense fallback={<IncidentsDashboard />}>
      <IncidentsPageContent />
    </React.Suspense>
  )
}
