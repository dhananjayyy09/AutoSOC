"use client"

import * as React from "react"
import { useSearchParams } from "next/navigation"
import { MitreExplorerDashboard } from "@/features/mitre"

function MitrePageContent() {
  const searchParams = useSearchParams()
  const rawTech = searchParams?.get("technique") ?? null
  return <MitreExplorerDashboard initialTechniqueId={rawTech} />
}

export default function MitrePage() {
  return (
    <React.Suspense fallback={<MitreExplorerDashboard />}>
      <MitrePageContent />
    </React.Suspense>
  )
}
