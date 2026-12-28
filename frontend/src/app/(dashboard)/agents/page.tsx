import * as React from "react"
import { PageContainer } from "@/components/layout/page-container"
import { AgentsRegistryDashboard } from "@/features/agents"

export default function AgentsPage() {
  return (
    <PageContainer
      title="AI Agents"
      description="Inspect registered security specialist agents and backend-reported execution availability."
    >
      <React.Suspense fallback={null}>
        <AgentsRegistryDashboard />
      </React.Suspense>
    </PageContainer>
  )
}
