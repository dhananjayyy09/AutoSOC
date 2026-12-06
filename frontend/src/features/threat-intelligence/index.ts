/**
 * Threat Intelligence Feature Module
 * AutoSOC Phase 3 Week 8 – Knowledge Sources, IOCs & Persisted Observables
 */
import type {
  ThreatIntelIndicator,
  ThreatIndicatorType,
  SeverityLevel,
  ThreatIntelSourceRecord,
  ThreatIntelIocRecord,
  ThreatIntelIocType,
} from "@/types"

export type {
  ThreatIntelIndicator,
  ThreatIndicatorType,
  SeverityLevel,
  ThreatIntelSourceRecord,
  ThreatIntelIocRecord,
  ThreatIntelIocType,
}

export { KnowledgeSourceStatusPanel } from "./knowledge-source-status-panel"
export { IocDetailPanel } from "./ioc-detail-panel"
export type {
  PersistedObservableDetailItem,
  SelectedThreatIntelItem,
} from "./ioc-detail-panel"
export { ThreatIntelDashboard } from "./threat-intel-dashboard"
export type { ThreatIntelDashboardProps } from "./threat-intel-dashboard"

export const THREAT_INTEL_CONFIG = {
  title: "Threat Intelligence",
  description: "Configured knowledge sources, IOC repository, and persisted observable enrichment context.",
  emptyMessage: "No intelligence feeds configured.",
} as const
