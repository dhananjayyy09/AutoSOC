export const THREAT_INTEL_CONFIG = {
  title: "Threat Intelligence",
  description: "Manage external IOC feeds, reputation scores, and enrichment sources.",
  emptyMessage: "No intelligence feeds configured.",
} as const

export * from "./knowledge-source-status-panel"
export * from "./ioc-detail-panel"
export * from "./source-detail-panel"
export * from "./provenance-badges"
export * from "./cross-entity-provenance-chain"
export * from "./threat-intel-dashboard"
