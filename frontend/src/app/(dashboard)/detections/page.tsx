"use client"

import * as React from "react"
import { useSearchParams } from "next/navigation"
import { DetectionDashboard } from "@/features/detections"
import { parseDetectionsUrlState } from "@/navigation/phase3-navigation"

function DetectionsPageContent() {
  const searchParams = useSearchParams()
  const serializedParams = searchParams?.toString() ?? ""
  const initialUrlState = React.useMemo(
    () => parseDetectionsUrlState(new URLSearchParams(serializedParams)),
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
    <DetectionDashboard
      initialUrlState={initialUrlState}
      urlQueryKey={serializedParams}
      onUrlPathSync={handleUrlPathSync}
    />
  )
}

export default function DetectionsPage() {
  return (
    <React.Suspense fallback={<DetectionDashboard />}>
      <DetectionsPageContent />
    </React.Suspense>
  )
}
