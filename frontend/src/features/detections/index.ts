export { DetectionDashboard } from "./detection-dashboard";
export {
  DetectionList,
  DEFAULT_DETECTION_LIST_FILTERS,
  type DetectionListSnapshot,
  type DetectionListFilterState,
} from "./detection-list";
export { DetectionDetailPanel } from "./detection-detail-panel";
export {
  DetectionLifecycleControls,
  classifyLifecycleSubmitError,
  type LifecycleStatusErrorState,
} from "./detection-lifecycle-controls";
export { DetectionLifecycleHistory } from "./detection-lifecycle-history";
export { DetectionRulesPanel } from "./detection-rules-panel";
export { DetectionEvaluateControl } from "./detection-evaluate-control";
export {
  ALLOWED_DETECTION_TRANSITIONS,
  DAY29_LIFECYCLE_STATUSES,
  DetectionStatusBadge,
  getAllowedDetectionTransitions,
  getDetectionStatusPresentation,
  mapDetectionSeverityLevel,
} from "./detection-status-badge";
export {
  DETECTIONS_ENDPOINT,
  DETECTION_RULES_ENDPOINT,
  DETECTION_EVALUATE_ENDPOINT,
  DETECTION_STATUS_ENDPOINT_SUFFIX,
  DETECTION_HISTORY_ENDPOINT_SUFFIX,
  DEFAULT_LIFECYCLE_HISTORY_LIMIT,
  MAX_RULE_ID_LENGTH,
  DEFAULT_DETECTIONS_EVALUATE_LIMIT,
  MAX_DETECTIONS_EVALUATE_LIMIT,
  MAX_DETECTION_STATUS_REASON_LENGTH,
  buildDetectionsQueryString,
  buildDetectionLifecycleHistoryQueryString,
  deduplicateLifecycleHistoryEntries,
  fetchDetectionRules,
  queryDetections,
  fetchDetectionById,
  fetchDetectionLifecycleHistory,
  updateDetectionStatus,
  updateDetectionStatusEnvelope,
  evaluateDetections,
} from "@/lib/api";

export const DETECTIONS_CONFIG = {
  title: "Deterministic Detections",
  description:
    "Inspect persisted deterministic detection findings, review registered rules, manage lifecycle statuses, and evaluate normalized telemetry.",
} as const;
