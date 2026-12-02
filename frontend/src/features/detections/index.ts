export { DetectionDashboard } from "./detection-dashboard";
export { DetectionList, type DetectionListSnapshot } from "./detection-list";
export { DetectionDetailPanel } from "./detection-detail-panel";
export { DetectionRulesPanel } from "./detection-rules-panel";
export { DetectionEvaluateControl } from "./detection-evaluate-control";
export {
  DetectionStatusBadge,
  getDetectionStatusPresentation,
  mapDetectionSeverityLevel,
} from "./detection-status-badge";
export {
  DETECTIONS_ENDPOINT,
  DETECTION_RULES_ENDPOINT,
  DETECTION_EVALUATE_ENDPOINT,
  MAX_RULE_ID_LENGTH,
  DEFAULT_DETECTIONS_EVALUATE_LIMIT,
  MAX_DETECTIONS_EVALUATE_LIMIT,
  buildDetectionsQueryString,
  fetchDetectionRules,
  queryDetections,
  fetchDetectionById,
  evaluateDetections,
} from "@/lib/api";

export const DETECTIONS_CONFIG = {
  title: "Deterministic Detections",
  description:
    "Inspect persisted deterministic detection findings, review registered rules, and evaluate normalized telemetry.",
} as const;
