/**
 * Investigations Feature Module
 * AutoSOC Phase 1 Foundation + Phase 5 Multi-Agent Investigation Workflow
 */
import type { Investigation, InvestigationStatus } from "@/types";

export type { Investigation, InvestigationStatus };
export { MultiAgentInvestigationsDashboard } from "./multi-agent-investigations-dashboard";

export const INVESTIGATIONS_CONFIG = {
  title: "Investigations",
  description: "Deep-dive analysis of security events, evidence collection, and multi-agent correlation.",
  emptyMessage: "No active investigations.",
} as const;
