"use client"

import * as React from "react"
import { useSearchParams } from "next/navigation"
import { MitreExplorerDashboard } from "@/features/mitre"
import { parseMitreUrlState } from "@/navigation/phase3-navigation"

function MitrePageContent() {
  const searchParams = useSearchParams()
  const serializedParams = searchParams?.toString() ?? ""
  const initialUrlState = React.useMemo(
    () => parseMitreUrlState(new URLSearchParams(serializedParams)),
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
    <MitreExplorerDashboard
      initialUrlState={initialUrlState}
      urlQueryKey={serializedParams}
      onUrlPathSync={handleUrlPathSync}
    />
  )
}

export default function MitrePage() {
  return (
    <React.Suspense fallback={<MitreExplorerDashboard />}>
      <MitrePageContent />
    </React.Suspense>
  )
}
