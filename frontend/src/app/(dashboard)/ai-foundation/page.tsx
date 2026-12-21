import * as React from "react"
import { PageContainer } from "@/components/layout/page-container"
import { AiFoundationDashboard } from "@/features/ai-foundation"

export default function AiFoundationPage() {
  return (
    <PageContainer
      title="AI & LLM Foundation"
      description="Inspect local LLM runtime readiness, retrieval-grounded context (read-only), and bounded structured-output validation."
    >
      <React.Suspense fallback={null}>
        <AiFoundationDashboard />
      </React.Suspense>
    </PageContainer>
  )
}
