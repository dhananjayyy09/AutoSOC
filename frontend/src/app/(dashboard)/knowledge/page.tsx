"use client"

import * as React from "react"
import { useSearchParams } from "next/navigation"
import { KnowledgeExplorerDashboard } from "@/features/knowledge"
import { parseKnowledgeUrlState } from "@/navigation/phase3-navigation"

function KnowledgePageContent() {
  const searchParams = useSearchParams()
  const serializedParams = searchParams?.toString() ?? ""
  const initialUrlState = React.useMemo(
    () => parseKnowledgeUrlState(new URLSearchParams(serializedParams)),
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
    <KnowledgeExplorerDashboard
      initialUrlState={initialUrlState}
      urlQueryKey={serializedParams}
      onUrlPathSync={handleUrlPathSync}
    />
  )
}

export default function KnowledgePage() {
  return (
    <React.Suspense fallback={<KnowledgeExplorerDashboard />}>
      <KnowledgePageContent />
    </React.Suspense>
  )
}
