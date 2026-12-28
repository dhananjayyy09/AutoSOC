import * as React from "react"
import { PageContainer } from "@/components/layout/page-container"
import { INVESTIGATIONS_CONFIG, MultiAgentInvestigationsDashboard } from "@/features/investigations"

export default function InvestigationsPage() {
  return (
    <PageContainer
      title={INVESTIGATIONS_CONFIG.title}
      description={INVESTIGATIONS_CONFIG.description}
    >
      <React.Suspense fallback={null}>
        <MultiAgentInvestigationsDashboard />
      </React.Suspense>
    </PageContainer>
  )
}
