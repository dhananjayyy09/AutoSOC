/**
 * Incidents Feature Module
 * AutoSOC Week 7 Days 44-45 - Incident Queue, Detail View & Status Workflow
 */
export {
  DEFAULT_INCIDENT_FILTERS,
  INCIDENTS_CONFIG,
  IncidentsDashboard,
  type IncidentsDashboardProps,
  type IncidentsFilterState,
} from "./incidents-dashboard";
export { IncidentDetailPanel } from "./incident-detail-panel";
export {
  IncidentStatusControls,
  type IncidentStatusControlsProps,
} from "./incident-status-controls";
export {
  IncidentStatusBadge,
  formatIncidentUtcTimestamp,
  getIncidentStatusPresentation,
  mapIncidentSeverityToLevel,
} from "./incident-status-badge";
export type {
  Incident,
  IncidentDetailResponse,
  IncidentResponse,
  IncidentStatus,
  SeverityLevel,
} from "@/types";
