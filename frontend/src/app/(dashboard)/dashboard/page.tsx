import { PageContainer } from "@/components/layout/page-container"
import { HealthCheck } from "@/features/system"
import { PipelineStatsPanel } from "@/features/system/pipeline-stats-panel"

export default function DashboardPage() {
  return (
    <PageContainer
      title="Dashboard"
      description="High-level overview of security posture, active threats, and system health."
    >
      <div className="grid gap-6 lg:grid-cols-12">
        <div className="lg:col-span-5">
          <HealthCheck />
        </div>
        <div className="lg:col-span-7">
          <PipelineStatsPanel />
        </div>
      </div>
    </PageContainer>
  )
}
