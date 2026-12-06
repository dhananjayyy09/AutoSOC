"use client"

import * as React from "react"
import { useSearchParams } from "next/navigation"
import { ThreatIntelDashboard } from "@/features/threat-intelligence"
import { parseThreatIntelUrlState } from "@/navigation/phase3-navigation"

function ThreatIntelPageContent() {
  const searchParams = useSearchParams()
  const serializedParams = searchParams?.toString() ?? ""
  const initialUrlState = React.useMemo(
    () => parseThreatIntelUrlState(new URLSearchParams(serializedParams)),
    [serializedParams]
  )

  const handleUrlPathSync = React.useCallback((nextHref: string) => {
    if (typeof window === "undefined") return
    const currentHref = `${window.location.pathname}${window.location.search}`
    if (currentHref !== nextHref) {
      window.history.replaceState(null, "", nextHref)
    }
  }, [])

  return (
    <ThreatIntelDashboard
      initialUrlState={initialUrlState}
      urlQueryKey={serializedParams}
      onUrlPathSync={handleUrlPathSync}
    />
  )
}

export default function ThreatIntelPage() {
  return (
    <React.Suspense fallback={<ThreatIntelDashboard />}>
      <ThreatIntelPageContent />
    </React.Suspense>
  )
}
