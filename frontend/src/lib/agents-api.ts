/**
 * AutoSOC Phase 5 — Multi-Agent Execution API Client & Fail-Closed Normalizers
 *
 * Specialist identifiers, task types, outcome statuses, error categories, and
 * immutable advisory/no-action-authorization locks align 1:1 with Pranjal's
 * `PROPOSED_SHARED_CONTRACT_V1` (`backend/app/agents/specialists/contracts.py`).
 *
 * HTTP transport routes are marked `@provisional` pending DJ's Phase 5 backend
 * orchestrator contract freeze. Unmounted endpoints (HTTP 404/501) return
 * `{ supported: false }` honestly without fabricating live agent states.
 */
import { classifyApiFailure, isAbortError } from "@/hooks/error-classification";
import {
  ApiClient,
  ApiError,
  DEFAULT_TIMEOUT_MS,
  hasUnsafeControlChars,
  redactSensitiveText,
  sanitizeOperationalText,
  sanitizeProviderDiagnosticMessage,
} from "@/lib/api";
import type {
  AgentExecutionLifecycleStatus,
  AgentsRegistryFetchResult,
  EvidenceSufficiencyStatus,
  HuntEventCategory,
  HuntQueryInput,
  InvestigationDetectionInput,
  InvestigationEventInput,
  InvestigationHttpStatusDisposition,
  InvestigationIocInput,
  InvestigationIocType,
  InvestigationPayloadInput,
  MultiAgentInvestigationDetailResult,
  MultiAgentInvestigationRecord,
  MultiAgentInvestigationSubmitResult,
  MultiAgentInvestigationTaskSubmission,
  MultiAgentInvestigationsListResult,
  MultiAgentResultClassification,
  PartialFailureSummary,
  RegisteredAgentOperationalStatus,
  RegisteredAgentSummary,
  SpecialistAgentId,
  SpecialistErrorCategory,
  SpecialistErrorInfo,
  SpecialistIocFindingRecord,
  SpecialistIocIntelligenceStatus,
  SpecialistMitreContextRecord,
  SpecialistObservedEventRecord,
  SpecialistOutcomeStatus,
  SpecialistSuspectedBehaviorItem,
  SpecialistTaskResultRecord,
  SpecialistTaskType,
  SpecialistUntrustedInputReport,
} from "@/types";

// ---------------------------------------------------------------------------
// Provisional Phase 5 Backend Endpoints (Pending DJ Orchestrator Freeze)
// ---------------------------------------------------------------------------

/** @provisional Pending DJ's Phase 5 backend router mount. */
export const AGENTS_REGISTRY_ENDPOINT_PROVISIONAL = "/api/v1/agents";

/** @provisional Pending DJ's Phase 5 backend router mount. */
export const INVESTIGATIONS_ENDPOINT_PROVISIONAL = "/api/v1/investigations";

/** Matches Pranjal's hard specialist ceiling (`45.0s`) without masking slow failures. */
export const DEFAULT_AGENT_EXECUTION_TIMEOUT_MS = 45_000;

export const MAX_INVESTIGATION_TITLE_CHARS = 160;
export const MAX_INVESTIGATION_SUMMARY_CHARS = 1000;
export const MAX_INVESTIGATION_EVIDENCE_REFS = 128;
/** Matches DJ's `MAX_AGENT_TASKS_PER_RUN` (`backend/app/agents/contracts.py`). */
export const MAX_AGENT_TASKS_PER_RUN = 16;
/** Matches DJ's `MAX_HANDOFF_STEPS` (`backend/app/agents/communication.py` & `http_contracts.py`). */
export const MAX_HANDOFF_STEPS = 6;
/** Default & maximum pagination bounds matching `InvestigationListResponseDTO`. */
export const DEFAULT_INVESTIGATIONS_PAGE_LIMIT = 20;
export const MAX_INVESTIGATIONS_PAGE_LIMIT = 100;
export const MAX_INVESTIGATIONS_PAGE_OFFSET = 10_000;
/** Matches Pranjal's `SpecialistTaskRequest.timeout_seconds` lower bound (`gt=0.1`). */
export const MIN_AGENT_TIMEOUT_SECONDS_EXCLUSIVE = 0.1;
export const MAX_AGENT_TIMEOUT_SECONDS = 45.0;
/** Matches backend `InvestigationPayloadDTO` & `HuntQueryDTO` bounds (`SEC-120-PAYLOAD-01`, `SEC-124-01`). */
export const MAX_INVESTIGATION_IOCS = 64;
export const MAX_INVESTIGATION_EVENTS = 200;
export const MAX_INVESTIGATION_DETECTIONS = 100;
export const MAX_HUNT_MITRE_TECHNIQUE_IDS = 16;
export const MAX_PAYLOAD_TECHNIQUE_IDS = 32;
export const MAX_PAYLOAD_TACTIC_IDS = 14;
export const ALLOWED_HUNT_EVENT_CATEGORIES: readonly HuntEventCategory[] = [
  "process",
  "network",
  "file",
  "registry",
  "auth",
  "alert",
  "unknown",
] as const;
export const ALLOWED_INVESTIGATION_IOC_TYPES: readonly InvestigationIocType[] = [
  "ip",
  "domain",
  "url",
  "file_hash",
  "cve",
  "email",
] as const;

/**
 * Matches DJ's `PROHIBITED_HIGH_IMPACT_ACTIONS` (`backend/app/agents/contracts.py`).
 * Frontend rejects these directives fail-closed before dispatch; backend enforces independently.
 */
export const PROHIBITED_HIGH_IMPACT_ACTION_KEYS: readonly string[] = [
  "contain_host",
  "isolate_endpoint",
  "block_ip",
  "disable_account",
  "delete_file",
  "kill_process",
  "modify_firewall",
  "execute_soar_playbook",
  "execute_action",
  "auto_contain",
  "auto_remediate",
  "override_rbac",
  "override_severity",
] as const;

/**
 * Matches DJ's `_EXTENDED_FORBIDDEN_ACTION_KEYS` (`http_contracts.py`, Day 120–121 parity).
 */
export const EXTENDED_FORBIDDEN_ACTION_KEYS: readonly string[] = [
  "isolate_host",
  "quarantine_host",
  "close_incident",
  "delete_event",
  "execute_shell",
  "run_command",
  "soar_playbook",
  "containment_action",
  "action_authorization_granted",
] as const;

// ---------------------------------------------------------------------------
// Canonical Pranjal Specialist Constants (`PROPOSED_SHARED_CONTRACT_V1`)
// ---------------------------------------------------------------------------

export const SPECIALIST_AGENT_IDS: readonly SpecialistAgentId[] = [
  "agent.security.triage",
  "agent.security.threat_intel",
  "agent.security.ioc",
  "agent.security.log_analysis",
  "agent.security.threat_hunting",
  "agent.security.mitre_context",
] as const;

export const SPECIALIST_AGENT_TASK_MAP: Readonly<Record<SpecialistAgentId, SpecialistTaskType>> = {
  "agent.security.triage": "alert_triage",
  "agent.security.threat_intel": "threat_intel_investigation",
  "agent.security.ioc": "ioc_investigation",
  "agent.security.log_analysis": "log_analysis",
  "agent.security.threat_hunting": "threat_hunting",
  "agent.security.mitre_context": "mitre_context_retrieval",
};

export const SPECIALIST_AGENT_DISPLAY_LABELS: Readonly<Record<SpecialistAgentId, string>> = {
  "agent.security.triage": "Alert Triage Specialist",
  "agent.security.threat_intel": "Threat Intelligence Specialist",
  "agent.security.ioc": "IOC Investigation Specialist",
  "agent.security.log_analysis": "Log Analysis Specialist",
  "agent.security.threat_hunting": "Threat Hunting Specialist",
  "agent.security.mitre_context": "MITRE ATT&CK Context Specialist",
};

export const SPECIALIST_TIMEOUT_BUDGETS_SECONDS: Readonly<
  Record<SpecialistAgentId, { defaultSeconds: number; ceilingSeconds: number }>
> = {
  "agent.security.triage": { defaultSeconds: 10, ceilingSeconds: 30 },
  "agent.security.threat_intel": { defaultSeconds: 10, ceilingSeconds: 30 },
  "agent.security.ioc": { defaultSeconds: 5, ceilingSeconds: 15 },
  "agent.security.log_analysis": { defaultSeconds: 10, ceilingSeconds: 30 },
  "agent.security.threat_hunting": { defaultSeconds: 15, ceilingSeconds: 45 },
  "agent.security.mitre_context": { defaultSeconds: 5, ceilingSeconds: 15 },
};

const VALID_SPECIALIST_AGENT_ID_SET: ReadonlySet<string> = new Set(SPECIALIST_AGENT_IDS);

const VALID_REGISTERED_AGENT_STATUSES: ReadonlySet<RegisteredAgentOperationalStatus> = new Set([
  "available",
  "busy",
  "degraded",
  "unavailable",
  "disabled",
  "unknown",
]);

const VALID_INVESTIGATION_LIFECYCLE_STATUSES: ReadonlySet<AgentExecutionLifecycleStatus> = new Set([
  "pending",
  "running",
  "completed",
  "partial_failure",
  "failed",
  "unavailable",
  "timeout",
  "cancelled",
]);

const VALID_SPECIALIST_OUTCOME_STATUSES: ReadonlySet<SpecialistOutcomeStatus> = new Set([
  "completed",
  "insufficient_evidence",
  "unavailable",
  "rejected",
  "unsupported_task",
  "timeout",
  "error",
]);

const VALID_EVIDENCE_SUFFICIENCY_STATUSES: ReadonlySet<EvidenceSufficiencyStatus> = new Set([
  "sufficient",
  "partial",
  "inconclusive",
  "empty",
  "unavailable",
]);

const VALID_SPECIALIST_ERROR_CATEGORIES: ReadonlySet<SpecialistErrorCategory> = new Set([
  "unsupported_task",
  "invalid_input",
  "tenant_isolation_violation",
  "unauthorized_action_requested",
  "forged_ioc_reputation",
  "invalid_mitre_identifier",
  "unauthorized_evidence_reference",
  "invalid_output",
  "dependency_unavailable",
  "timeout",
  "internal_error",
]);

const VALID_IOC_INTEL_STATUSES: ReadonlySet<SpecialistIocIntelligenceStatus> = new Set([
  "confirmed",
  "inconclusive",
  "unavailable",
]);

export const STRICT_ASCII_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{1,63}$/;
/**
 * Aligned verbatim with Pranjal's `_STRICT_EVIDENCE_REF_RE`
 * (`backend/app/agents/specialists/contracts.py`), locked by central static parity test.
 */
export const STRICT_EVIDENCE_REF_RE = /^(?:event|detection|alert|incident|rag|ioc|mitre|ti):[A-Za-z0-9._:/-]{1,240}$/;
const STRICT_MITRE_ID_RE = /^T\d{4}(?:\.\d{3})?$/;
const MAX_JSON_DEPTH = 32;

const FORBIDDEN_AGENT_PAYLOAD_KEYS: ReadonlySet<string> = new Set([
  "password",
  "passwd",
  "secret",
  "secret_key",
  "api_key",
  "apikey",
  "token",
  "access_token",
  "refresh_token",
  "id_token",
  "authorization",
  "private_key",
  "credentials",
  "raw_payload",
  "raw_event",
  "raw_log",
  "raw_text",
  "system_prompt",
  "tenant_override",
  "requested_tenant_id",
  "security_context",
  "actor_id",
  "actor_role",
  "allow_live_ti_lookups",
  ...PROHIBITED_HIGH_IMPACT_ACTION_KEYS,
  ...EXTENDED_FORBIDDEN_ACTION_KEYS.filter((k) => k !== "action_authorization_granted"),
  "__proto__",
  "constructor",
  "prototype",
]);

/**
 * Inbound request keys strictly forbidden on submission payloads.
 * Extends `FORBIDDEN_AGENT_PAYLOAD_KEYS` with `action_authorization_granted`, which is
 * legitimately returned as `false` on backend read responses.
 */
const FORBIDDEN_AGENT_REQUEST_KEYS: ReadonlySet<string> = new Set([
  ...FORBIDDEN_AGENT_PAYLOAD_KEYS,
  "action_authorization_granted",
]);

/** Patterns rejecting high-impact response/containment authorization directives client-side. */
const HIGH_IMPACT_ACTION_DIRECTIVE_RE =
  /\b(?:contain[_\s-]+host|isolate[_\s-]+host|isolate[_\s-]+endpoint|quarantine[_\s-]+host|close[_\s-]+incident|delete[_\s-]+event|execute[_\s-]+shell|run[_\s-]+command|soar[_\s-]+playbook|containment[_\s-]+action|block[_\s-]+ip|firewall[_\s-]+block|modify[_\s-]+firewall|kill[_\s-]+process|disable[_\s-]+account|delete[_\s-]+user|delete[_\s-]+file|execute[_\s-]+(?:soar[_\s-]+)?playbook|execute[_\s-]+action|run[_\s-]+soar|auto[_\s-]*contain|auto[_\s-]*remediate|contain[_\s-]+endpoint|override[_\s-]+rbac|override[_\s-]+severity|action_authorization_granted\s*[:=]\s*true|drop\s+table|rm\s+-rf)\b/i;

const INLINE_CREDENTIAL_PATTERN_RE =
  /(?:bearer\s+[a-z0-9\-._~+/]+=*|basic\s+[a-z0-9+/=]{6,}|(?:api_?key|access_token|refresh_token|secret_key|password|authorization)\s*[:=]|\bsk-[a-z0-9_-]{8,}|\b(?:ghp|gho|ghu|ghs|ghr)_[a-z0-9]{16,}|\bgithub_pat_[a-z0-9_]{20,}|\bAKIA[0-9A-Z]{16}\b|\bAIza[0-9A-Za-z_-]{35}\b|\bxox[baprs]-[a-z0-9-]{10,}\b|\bglpat-[a-z0-9_-]{12,}\b|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)/i;

/** Matches DJ's `_CREDENTIAL_URI_RE` (`backend/app/agents/http_contracts.py`, `SEC-124-02`, `URI-INGRESS-DELIM-131`). */
const CREDENTIAL_URI_RE = /[a-z][a-z0-9+.-]{1,15}:\/\/[^\s/@:#?]*:[^\s/@#?]+@/i;
const CREDENTIAL_URI_DELIM_AUTH_RE =
  /[a-z][a-z0-9+.-]{1,15}:\/\/[^\s/@:#?]*:(?!\d{1,5}(?:\/|\s|$))[^@]{1,512}@/i;
const SCHEME_SEP_ENC_RE = /([a-z][a-z0-9+.-]{1,15})%3a%2f%2f/gi;

const MAX_SECRET_DECODE_PASSES = 5;

function unquoteStructuralUriDelims(value: string): string {
  return value
    .replace(SCHEME_SEP_ENC_RE, "$1://")
    .replace(/%3a/gi, ":")
    .replace(/%40/gi, "@");
}

function safeUnquoteOnce(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value.replace(/%([0-9a-fA-F]{2})/g, (match, hex: string) => {
      const code = Number.parseInt(hex, 16);
      if (code >= 0x20 && code <= 0x7e) {
        return String.fromCharCode(code);
      }
      return code > 0x7f ? "\uFFFD" : match;
    });
  }
}

/**
 * Checks raw and up to 5 percent-decoded views for inline tokens or credential-bearing URIs
 * (`SEC-124-02`, `SEC-127-URI-DEPTH-01`, `URI-INGRESS-DELIM-131`). Checks standard and
 * delimiter-in-password views on every pass and fails closed if percent-decoding still
 * mutates the string after the bounded decode budget.
 */
export function containsInlineSecret(text: string): boolean {
  if (typeof text !== "string" || !text) return false;
  let candidate = text;
  for (let i = 0; i <= MAX_SECRET_DECODE_PASSES; i += 1) {
    if (
      INLINE_CREDENTIAL_PATTERN_RE.test(candidate) ||
      CREDENTIAL_URI_RE.test(candidate) ||
      CREDENTIAL_URI_DELIM_AUTH_RE.test(candidate)
    ) {
      return true;
    }
    const structView = unquoteStructuralUriDelims(candidate);
    if (structView !== candidate && CREDENTIAL_URI_RE.test(structView)) {
      return true;
    }
    const decoded = safeUnquoteOnce(candidate);
    if (decoded === candidate) {
      return false;
    }
    candidate = decoded;
  }
  return true;
}

const VALID_HUNT_EVENT_CATEGORY_SET: ReadonlySet<string> = new Set(ALLOWED_HUNT_EVENT_CATEGORIES);
const VALID_INVESTIGATION_IOC_TYPE_SET: ReadonlySet<string> = new Set(ALLOWED_INVESTIGATION_IOC_TYPES);
const STRICT_TACTIC_ID_RE = /^TA\d{4}$/;
const STRICT_UTC_ISO_TIMESTAMP_RE =
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})$/;
const ALLOWED_PAYLOAD_OBJECT_KEYS: ReadonlySet<string> = new Set([
  "iocs",
  "events",
  "detections",
  "technique_ids",
  "tactic_ids",
  "hunt_query",
]);
const ALLOWED_DETECTION_INPUT_KEYS: ReadonlySet<string> = new Set([
  "detection_id",
  "rule_id",
  "status",
  "summary",
  "mitre_techniques",
  "evidence_event_ids",
]);
const ALLOWED_HUNT_QUERY_KEYS: ReadonlySet<string> = new Set([
  "max_events",
  "event_categories",
  "source_ip",
  "host",
  "process",
  "mitre_technique_ids",
  "min_severity",
  "start_time",
  "end_time",
]);
const ALLOWED_EVENT_INPUT_KEYS: ReadonlySet<string> = new Set([
  "event_id",
  "event_category",
  "event_type",
  "host",
  "source_ip",
  "process",
  "severity",
  "timestamp",
  "message",
  "command_line",
  "source_type",
]);
const ALLOWED_IOC_INPUT_KEYS: ReadonlySet<string> = new Set(["ioc_type", "value"]);

// ---------------------------------------------------------------------------
// Internal Safe Primitive Helpers
// ---------------------------------------------------------------------------

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

export function hasForbiddenAgentPayloadKeys(value: unknown, depth = 0): boolean {
  if (depth > MAX_JSON_DEPTH) return true;
  if (Array.isArray(value)) {
    return value.some((item) => hasForbiddenAgentPayloadKeys(item, depth + 1));
  }
  if (!isPlainObject(value)) return false;
  for (const key of Object.keys(value)) {
    if (FORBIDDEN_AGENT_PAYLOAD_KEYS.has(key.trim().toLowerCase())) {
      return true;
    }
    if (hasForbiddenAgentPayloadKeys(value[key], depth + 1)) {
      return true;
    }
  }
  return false;
}

export function containsHighImpactActionDirective(text: string): boolean {
  return typeof text === "string" && HIGH_IMPACT_ACTION_DIRECTIVE_RE.test(text);
}

function asStrictSafeId(value: unknown, maxLength = 64): string | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  if (
    !trimmed ||
    trimmed.length > maxLength ||
    hasUnsafeControlChars(trimmed) ||
    !STRICT_ASCII_ID_RE.test(trimmed)
  ) {
    return null;
  }
  return trimmed;
}

function asSafeDisplayString(value: unknown, maxLength = 256): string | null {
  if (typeof value !== "string") return null;
  const scrubbed = sanitizeProviderDiagnosticMessage(value, maxLength);
  return scrubbed;
}

function asOptionalFiniteNumber(
  value: unknown,
  min: number,
  max: number
): number | null {
  if (typeof value !== "number" || !Number.isFinite(value)) return null;
  if (value < min || value > max) return null;
  return value;
}

function asOptionalStrictInt(
  value: unknown,
  min: number,
  max: number
): number | null {
  if (typeof value !== "number" || !Number.isInteger(value)) return null;
  if (value < min || value > max) return null;
  return value;
}

function asSafeStringList(
  value: unknown,
  maxItems: number,
  maxItemLength: number,
  validator?: (item: string) => boolean
): string[] {
  if (!Array.isArray(value)) return [];
  const result: string[] = [];
  for (const item of value.slice(0, maxItems)) {
    if (typeof item !== "string") continue;
    const trimmed = item.trim();
    if (!trimmed || trimmed.length > maxItemLength || hasUnsafeControlChars(trimmed)) continue;
    if (validator && !validator(trimmed)) continue;
    const safe = redactSensitiveText(trimmed).slice(0, maxItemLength);
    if (safe && !result.includes(safe)) {
      result.push(safe);
    }
  }
  return result;
}

/**
 * Validates canonical evidence-ref format while mirroring backend `is_safe_evidence_ref()`
 * (`backend/app/agents/contracts.py`, `SEC-124-07`):
 *   - Keeps `STRICT_EVIDENCE_REF_RE` verbatim for static backend/frontend regex parity.
 *   - Blocks `..` traversal segments, leading `/` after `:`, and `//` double-slash segments.
 */
export function isSafeEvidenceRef(ref: unknown): ref is string {
  if (typeof ref !== "string" || !STRICT_EVIDENCE_REF_RE.test(ref)) {
    return false;
  }
  if (ref.includes("..")) {
    return false;
  }
  const sepIdx = ref.indexOf(":");
  if (sepIdx === -1) return false;
  const body = ref.slice(sepIdx + 1);
  if (body.startsWith("/") || body.includes("//")) {
    return false;
  }
  return true;
}

/** Builds a validated provisional investigation detail URL without path traversal. */
export function buildInvestigationDetailEndpointProvisional(
  investigationId: string,
  baseEndpoint = INVESTIGATIONS_ENDPOINT_PROVISIONAL
): string {
  const safeId = asStrictSafeId(investigationId, 64);
  if (!safeId) {
    throw new Error("Invalid investigation identifier.");
  }
  const cleanBase = baseEndpoint.replace(/\/+$/, "");
  return `${cleanBase}/${encodeURIComponent(safeId)}`;
}

// ---------------------------------------------------------------------------
// Client-Side Request Validation
// ---------------------------------------------------------------------------

export interface ValidatedInvestigationSubmissionResult {
  ok: true;
  payload: MultiAgentInvestigationTaskSubmission;
}

export interface InvalidInvestigationSubmissionResult {
  ok: false;
  errors: string[];
  blockedHighImpactAction: boolean;
}

function hasForbiddenAgentRequestKeys(value: unknown, depth = 0): boolean {
  if (depth > MAX_JSON_DEPTH) return true;
  if (Array.isArray(value)) {
    return value.some((item) => hasForbiddenAgentRequestKeys(item, depth + 1));
  }
  if (!isPlainObject(value)) return false;
  for (const key of Object.keys(value)) {
    if (FORBIDDEN_AGENT_REQUEST_KEYS.has(key.trim().toLowerCase())) {
      return true;
    }
    if (hasForbiddenAgentRequestKeys(value[key], depth + 1)) {
      return true;
    }
  }
  return false;
}

export function validateInvestigationTaskSubmission(
  input: Partial<MultiAgentInvestigationTaskSubmission>
): ValidatedInvestigationSubmissionResult | InvalidInvestigationSubmissionResult {
  const errors: string[] = [];
  let blockedHighImpactAction = false;

  if (!isPlainObject(input) || hasForbiddenAgentRequestKeys(input)) {
    return {
      ok: false,
      errors: ["Investigation submission contains forbidden or malformed fields."],
      blockedHighImpactAction: false,
    };
  }

  const rawTitle = typeof input.title === "string" ? input.title.trim() : "";
  if (rawTitle.length < 3 || rawTitle.length > MAX_INVESTIGATION_TITLE_CHARS) {
    errors.push(
      `Investigation title must be between 3 and ${MAX_INVESTIGATION_TITLE_CHARS} characters.`
    );
  } else if (hasUnsafeControlChars(rawTitle)) {
    errors.push("Investigation title contains disallowed control characters.");
  } else if (containsInlineSecret(rawTitle)) {
    errors.push("Investigation title must not contain credentials or tokens.");
  } else if (containsHighImpactActionDirective(rawTitle)) {
    blockedHighImpactAction = true;
    errors.push(
      "High-impact containment or automated response directives cannot be authorized from investigation controls."
    );
  }

  const rawSummary = typeof input.summary === "string" ? input.summary.trim() : "";
  if (rawSummary.length < 5 || rawSummary.length > MAX_INVESTIGATION_SUMMARY_CHARS) {
    errors.push(
      `Investigation scope summary must be between 5 and ${MAX_INVESTIGATION_SUMMARY_CHARS} characters.`
    );
  } else if (hasUnsafeControlChars(rawSummary)) {
    errors.push("Investigation scope summary contains disallowed control characters.");
  } else if (containsInlineSecret(rawSummary)) {
    errors.push("Investigation scope summary must not contain credentials or tokens.");
  } else if (containsHighImpactActionDirective(rawSummary)) {
    blockedHighImpactAction = true;
    errors.push(
      "High-impact containment or automated response directives cannot be authorized from investigation controls."
    );
  }

  const targetAgents: SpecialistAgentId[] = [];
  if (!Array.isArray(input.target_agents) || input.target_agents.length === 0) {
    errors.push("Select at least one canonical security specialist agent.");
  } else {
    if (input.target_agents.length > MAX_HANDOFF_STEPS) {
      errors.push(`At most ${MAX_HANDOFF_STEPS} specialist agents may be targeted per chained investigation.`);
    }
    for (const candidate of input.target_agents) {
      if (typeof candidate !== "string" || !VALID_SPECIALIST_AGENT_ID_SET.has(candidate)) {
        errors.push(`Unsupported specialist agent identifier: ${sanitizeOperationalText(candidate, 64) ?? "unknown"}.`);
        continue;
      }
      const typedId = candidate as SpecialistAgentId;
      if (targetAgents.includes(typedId)) {
        errors.push(`Duplicate specialist agent identifier is not permitted: ${typedId}.`);
        continue;
      }
      targetAgents.push(typedId);
    }
  }

  let validatedTaskType: SpecialistTaskType | undefined;
  if (input.task_type !== undefined) {
    if (typeof input.task_type !== "string" || hasUnsafeControlChars(input.task_type)) {
      errors.push("Task type must be a valid specialist task identifier.");
    } else if (targetAgents.length === 1) {
      const expected = SPECIALIST_AGENT_TASK_MAP[targetAgents[0]];
      if (input.task_type !== expected) {
        errors.push(
          `Task type "${sanitizeOperationalText(input.task_type, 64) ?? "invalid"}" is unsupported for ${targetAgents[0]} (expected "${expected}").`
        );
      } else {
        validatedTaskType = expected;
      }
    } else {
      const allValid = Object.values(SPECIALIST_AGENT_TASK_MAP).includes(
        input.task_type as SpecialistTaskType
      );
      if (!allValid) {
        errors.push("Unsupported specialist task type.");
      } else {
        validatedTaskType = input.task_type as SpecialistTaskType;
      }
    }
  }

  let alertId: string | null = null;
  if (input.alert_id !== undefined && input.alert_id !== null && String(input.alert_id).trim() !== "") {
    const safeAlertId = asStrictSafeId(input.alert_id, 64);
    if (!safeAlertId) {
      errors.push("Alert ID must be a valid ASCII identifier (2-64 characters).");
    } else {
      alertId = safeAlertId;
    }
  }

  let incidentId: string | null = null;
  if (
    input.incident_id !== undefined &&
    input.incident_id !== null &&
    String(input.incident_id).trim() !== ""
  ) {
    const safeIncidentId = asStrictSafeId(input.incident_id, 64);
    if (!safeIncidentId) {
      errors.push("Incident ID must be a valid ASCII identifier (2-64 characters).");
    } else {
      incidentId = safeIncidentId;
    }
  }

  const evidenceRefs: string[] = [];
  if (input.evidence_refs !== undefined) {
    if (!Array.isArray(input.evidence_refs)) {
      errors.push("Evidence references must be provided as a list.");
    } else if (input.evidence_refs.length > MAX_INVESTIGATION_EVIDENCE_REFS) {
      errors.push(`At most ${MAX_INVESTIGATION_EVIDENCE_REFS} evidence references may be attached.`);
    } else {
      for (const rawRef of input.evidence_refs) {
        if (typeof rawRef !== "string") {
          errors.push("Evidence reference entries must be strings.");
          continue;
        }
        const trimmedRef = rawRef.trim();
        if (!trimmedRef) continue;
        if (!isSafeEvidenceRef(trimmedRef)) {
          errors.push(
            "Invalid evidence reference syntax: use canonical prefix (event:, detection:, alert:, incident:, rag:, ioc:, mitre:, ti:) without '..', leading '/', or '//'."
          );
          continue;
        }
        if (!evidenceRefs.includes(trimmedRef)) {
          evidenceRefs.push(trimmedRef);
        }
      }
    }
  }

  let timeoutSeconds: number | null = null;
  if (input.timeout_seconds !== undefined && input.timeout_seconds !== null) {
    const isValidTimeout =
      typeof input.timeout_seconds === "number" &&
      Number.isFinite(input.timeout_seconds) &&
      input.timeout_seconds > MIN_AGENT_TIMEOUT_SECONDS_EXCLUSIVE &&
      input.timeout_seconds <= MAX_AGENT_TIMEOUT_SECONDS;
    if (!isValidTimeout) {
      errors.push("Timeout seconds must be a finite number strictly greater than 0.1 and at most 45.0.");
    } else {
      timeoutSeconds = input.timeout_seconds;
    }
  }

  let idempotencyKey: string | null = null;
  if (
    input.idempotency_key !== undefined &&
    input.idempotency_key !== null &&
    String(input.idempotency_key).trim() !== ""
  ) {
    const safeIdem = asStrictSafeId(input.idempotency_key, 64);
    if (!safeIdem) {
      errors.push("Idempotency key must be a valid ASCII identifier (2-64 characters).");
    } else {
      idempotencyKey = safeIdem;
    }
  }

  // Optional structured payload (`InvestigationPayloadDTO` & `HuntQueryDTO`, SEC-124-01)
  let validatedPayload: InvestigationPayloadInput | undefined;
  if (input.payload !== undefined && input.payload !== null) {
    const payloadErrors: string[] = [];
    if (!isPlainObject(input.payload)) {
      payloadErrors.push("Structured investigation payload must be an object.");
    } else {
      for (const k of Object.keys(input.payload)) {
        if (!ALLOWED_PAYLOAD_OBJECT_KEYS.has(k)) {
          payloadErrors.push(`Unsupported payload field: ${sanitizeOperationalText(k, 40) ?? "unknown"}.`);
        }
      }

      const normalizedPayload: InvestigationPayloadInput = {};

      const parseSafeTextField = (
        raw: unknown,
        fieldLabel: string,
        maxLen: number
      ): string | null => {
        if (raw === undefined || raw === null || raw === "") return null;
        if (typeof raw !== "string") {
          payloadErrors.push(`${fieldLabel} must be a string.`);
          return null;
        }
        const trimmed = raw.trim();
        if (!trimmed) return null;
        if (trimmed.length > maxLen) {
          payloadErrors.push(`${fieldLabel} must not exceed ${maxLen} characters.`);
          return null;
        }
        if (hasUnsafeControlChars(trimmed)) {
          payloadErrors.push(`${fieldLabel} contains disallowed control characters.`);
          return null;
        }
        if (containsInlineSecret(trimmed)) {
          payloadErrors.push(`${fieldLabel} must not contain credentials or secret material.`);
          return null;
        }
        if (containsHighImpactActionDirective(trimmed)) {
          blockedHighImpactAction = true;
          payloadErrors.push(
            `${fieldLabel} cannot contain high-impact containment or automated response directives.`
          );
          return null;
        }
        return trimmed;
      };

      const parseUtcTimestamp = (raw: unknown, fieldLabel: string): string | null => {
        if (raw === undefined || raw === null || raw === "") return null;
        if (typeof raw !== "string") {
          payloadErrors.push(`${fieldLabel} must be an ISO-8601 timestamp string.`);
          return null;
        }
        const trimmed = raw.trim();
        if (!trimmed) return null;
        if (
          trimmed.length > 64 ||
          hasUnsafeControlChars(trimmed) ||
          !STRICT_UTC_ISO_TIMESTAMP_RE.test(trimmed) ||
          Number.isNaN(Date.parse(trimmed))
        ) {
          payloadErrors.push(
            `${fieldLabel} must be a valid ISO-8601 timestamp with timezone (e.g., 2026-12-30T12:00:00Z).`
          );
          return null;
        }
        return new Date(trimmed).toISOString().replace(".000Z", "Z");
      };

      // payload.iocs
      if (input.payload.iocs !== undefined) {
        if (!Array.isArray(input.payload.iocs)) {
          payloadErrors.push("Structured IOCs must be provided as a list.");
        } else if (input.payload.iocs.length > MAX_INVESTIGATION_IOCS) {
          payloadErrors.push(`At most ${MAX_INVESTIGATION_IOCS} IOCs may be submitted per investigation.`);
        } else {
          const iocsOut: InvestigationIocInput[] = [];
          for (const rawIoc of input.payload.iocs) {
            if (!isPlainObject(rawIoc)) {
              payloadErrors.push("Each IOC entry must be an object with ioc_type and value.");
              continue;
            }
            for (const k of Object.keys(rawIoc)) {
              if (!ALLOWED_IOC_INPUT_KEYS.has(k)) {
                payloadErrors.push(`Unsupported IOC field: ${sanitizeOperationalText(k, 32) ?? "unknown"}.`);
              }
            }
            const rawType =
              typeof rawIoc.ioc_type === "string" ? rawIoc.ioc_type.trim().toLowerCase() : "";
            if (!VALID_INVESTIGATION_IOC_TYPE_SET.has(rawType)) {
              payloadErrors.push(
                `Unsupported IOC type. Allowed types: ${ALLOWED_INVESTIGATION_IOC_TYPES.join(", ")}.`
              );
              continue;
            }
            const cleanVal = parseSafeTextField(rawIoc.value, "IOC value", 256);
            if (!cleanVal) {
              if (
                rawIoc.value === undefined ||
                rawIoc.value === null ||
                (typeof rawIoc.value === "string" && !rawIoc.value.trim())
              ) {
                payloadErrors.push("IOC value is required for each structured IOC row.");
              }
              continue;
            }
            iocsOut.push({ ioc_type: rawType as InvestigationIocType, value: cleanVal });
          }
          if (iocsOut.length > 0) {
            normalizedPayload.iocs = iocsOut;
          }
        }
      }

      // payload.events
      if (input.payload.events !== undefined) {
        if (!Array.isArray(input.payload.events)) {
          payloadErrors.push("Structured events must be provided as a list.");
        } else if (input.payload.events.length > MAX_INVESTIGATION_EVENTS) {
          payloadErrors.push(`At most ${MAX_INVESTIGATION_EVENTS} events may be submitted per investigation.`);
        } else {
          const eventsOut: InvestigationEventInput[] = [];
          for (const rawEv of input.payload.events) {
            if (!isPlainObject(rawEv)) {
              payloadErrors.push("Each event entry must be a structured object.");
              continue;
            }
            for (const k of Object.keys(rawEv)) {
              if (k === "tenant_id") {
                payloadErrors.push("Event entries cannot specify tenant_id (enforced server-side).");
              } else if (!ALLOWED_EVENT_INPUT_KEYS.has(k)) {
                payloadErrors.push(`Unsupported event field: ${sanitizeOperationalText(k, 32) ?? "unknown"}.`);
              }
            }
            const ev: InvestigationEventInput = {};
            const evId = parseSafeTextField(rawEv.event_id, "Event ID", 64);
            if (evId) {
              if (!STRICT_ASCII_ID_RE.test(evId)) {
                payloadErrors.push("Event ID must be a valid ASCII identifier (2-64 characters).");
              } else {
                ev.event_id = evId;
              }
            }
            if (rawEv.event_category !== undefined && rawEv.event_category !== null && String(rawEv.event_category).trim() !== "") {
              const cat =
                typeof rawEv.event_category === "string"
                  ? rawEv.event_category.trim().toLowerCase()
                  : "";
              if (!VALID_HUNT_EVENT_CATEGORY_SET.has(cat)) {
                payloadErrors.push(
                  `Unsupported event_category. Allowed values: ${ALLOWED_HUNT_EVENT_CATEGORIES.join(", ")}.`
                );
              } else {
                ev.event_category = cat as HuntEventCategory;
              }
            }
            const eventType = parseSafeTextField(rawEv.event_type, "Event type", 128);
            if (eventType) ev.event_type = eventType;
            const host = parseSafeTextField(rawEv.host, "Event host", 128);
            if (host) ev.host = host;
            const sourceIp = parseSafeTextField(rawEv.source_ip, "Event source_ip", 64);
            if (sourceIp) ev.source_ip = sourceIp;
            const proc = parseSafeTextField(rawEv.process, "Event process", 128);
            if (proc) ev.process = proc;
            const sourceType = parseSafeTextField(rawEv.source_type, "Event source_type", 64);
            if (sourceType) ev.source_type = sourceType;
            const message = parseSafeTextField(rawEv.message, "Event message", 512);
            if (message) ev.message = message;
            const cmdLine = parseSafeTextField(rawEv.command_line, "Event command_line", 512);
            if (cmdLine) ev.command_line = cmdLine;
            if (rawEv.severity !== undefined && rawEv.severity !== null) {
              if (
                typeof rawEv.severity !== "number" ||
                !Number.isInteger(rawEv.severity) ||
                rawEv.severity < 1 ||
                rawEv.severity > 5
              ) {
                payloadErrors.push("Event severity must be a strict integer between 1 and 5.");
              } else {
                ev.severity = rawEv.severity;
              }
            }
            const ts = parseUtcTimestamp(rawEv.timestamp, "Event timestamp");
            if (ts) ev.timestamp = ts;
            if (Object.keys(ev).length > 0) {
              eventsOut.push(ev);
            }
          }
          if (eventsOut.length > 0) {
            normalizedPayload.events = eventsOut;
          }
        }
      }

      // payload.detections (log_hunt_mitre.py, max 100 entries)
      if (input.payload.detections !== undefined) {
        if (!Array.isArray(input.payload.detections)) {
          payloadErrors.push("Structured detections must be provided as a list.");
        } else if (input.payload.detections.length > MAX_INVESTIGATION_DETECTIONS) {
          payloadErrors.push(
            `At most ${MAX_INVESTIGATION_DETECTIONS} detections may be submitted per investigation.`
          );
        } else {
          const detectionsOut: InvestigationDetectionInput[] = [];
          for (const rawDet of input.payload.detections) {
            if (!isPlainObject(rawDet)) {
              payloadErrors.push("Each detection entry must be a structured object.");
              continue;
            }
            for (const k of Object.keys(rawDet)) {
              if (k === "tenant_id") {
                payloadErrors.push(
                  "Detection entries cannot specify tenant_id (enforced server-side)."
                );
              } else if (!ALLOWED_DETECTION_INPUT_KEYS.has(k)) {
                payloadErrors.push(
                  `Unsupported detection field: ${sanitizeOperationalText(k, 32) ?? "unknown"}.`
                );
              }
            }
            const det: InvestigationDetectionInput = {};
            const detId = parseSafeTextField(rawDet.detection_id, "Detection ID", 64);
            if (detId) {
              if (!STRICT_ASCII_ID_RE.test(detId)) {
                payloadErrors.push(
                  "Detection ID must be a valid ASCII identifier (2-64 characters)."
                );
              } else {
                det.detection_id = detId;
              }
            }
            const ruleId = parseSafeTextField(rawDet.rule_id, "Detection rule_id", 64);
            if (ruleId) det.rule_id = ruleId;
            const detStatus = parseSafeTextField(rawDet.status, "Detection status", 32);
            if (detStatus) det.status = detStatus.toLowerCase();
            const detSummary = parseSafeTextField(rawDet.summary, "Detection summary", 512);
            if (detSummary) det.summary = detSummary;
            if (rawDet.mitre_techniques !== undefined && rawDet.mitre_techniques !== null) {
              if (
                !Array.isArray(rawDet.mitre_techniques) ||
                rawDet.mitre_techniques.length > MAX_HUNT_MITRE_TECHNIQUE_IDS
              ) {
                payloadErrors.push(
                  `detection.mitre_techniques must be a list of at most ${MAX_HUNT_MITRE_TECHNIQUE_IDS} MITRE technique IDs.`
                );
              } else {
                const detTids: string[] = [];
                for (const tid of rawDet.mitre_techniques) {
                  const cleanTid = typeof tid === "string" ? tid.trim().toUpperCase() : "";
                  if (!STRICT_MITRE_ID_RE.test(cleanTid)) {
                    payloadErrors.push(
                      "detection.mitre_techniques entries must match format TXXXX or TXXXX.XXX."
                    );
                  } else if (!detTids.includes(cleanTid)) {
                    detTids.push(cleanTid);
                  }
                }
                if (detTids.length > 0) det.mitre_techniques = detTids;
              }
            }
            if (rawDet.evidence_event_ids !== undefined && rawDet.evidence_event_ids !== null) {
              if (
                !Array.isArray(rawDet.evidence_event_ids) ||
                rawDet.evidence_event_ids.length > 64
              ) {
                payloadErrors.push(
                  "detection.evidence_event_ids must be a list of at most 64 ASCII event IDs."
                );
              } else {
                const evIds: string[] = [];
                for (const eid of rawDet.evidence_event_ids) {
                  const cleanEid = typeof eid === "string" ? eid.trim() : "";
                  if (!STRICT_ASCII_ID_RE.test(cleanEid)) {
                    payloadErrors.push(
                      "detection.evidence_event_ids entries must be valid ASCII identifiers (2-64 characters)."
                    );
                  } else if (!evIds.includes(cleanEid)) {
                    evIds.push(cleanEid);
                  }
                }
                if (evIds.length > 0) det.evidence_event_ids = evIds;
              }
            }
            if (Object.keys(det).length > 0) {
              detectionsOut.push(det);
            }
          }
          if (detectionsOut.length > 0) {
            normalizedPayload.detections = detectionsOut;
          }
        }
      }

      // payload.technique_ids
      if (input.payload.technique_ids !== undefined) {
        if (!Array.isArray(input.payload.technique_ids) || input.payload.technique_ids.length > MAX_PAYLOAD_TECHNIQUE_IDS) {
          payloadErrors.push(`payload.technique_ids must be a list of at most ${MAX_PAYLOAD_TECHNIQUE_IDS} MITRE technique IDs.`);
        } else {
          const techs: string[] = [];
          for (const t of input.payload.technique_ids) {
            const cleanT = typeof t === "string" ? t.trim().toUpperCase() : "";
            if (!STRICT_MITRE_ID_RE.test(cleanT)) {
              payloadErrors.push("MITRE technique IDs must match format TXXXX or TXXXX.XXX.");
            } else if (!techs.includes(cleanT)) {
              techs.push(cleanT);
            }
          }
          if (techs.length > 0) normalizedPayload.technique_ids = techs;
        }
      }

      // payload.tactic_ids
      if (input.payload.tactic_ids !== undefined) {
        if (!Array.isArray(input.payload.tactic_ids) || input.payload.tactic_ids.length > MAX_PAYLOAD_TACTIC_IDS) {
          payloadErrors.push(`payload.tactic_ids must be a list of at most ${MAX_PAYLOAD_TACTIC_IDS} MITRE tactic IDs.`);
        } else {
          const tacs: string[] = [];
          for (const ta of input.payload.tactic_ids) {
            const cleanTa = typeof ta === "string" ? ta.trim().toUpperCase() : "";
            if (!STRICT_TACTIC_ID_RE.test(cleanTa)) {
              payloadErrors.push("MITRE tactic IDs must match format TAXXXX.");
            } else if (!tacs.includes(cleanTa)) {
              tacs.push(cleanTa);
            }
          }
          if (tacs.length > 0) normalizedPayload.tactic_ids = tacs;
        }
      }

      // payload.hunt_query (HuntQueryDTO, SEC-124-01)
      if (input.payload.hunt_query !== undefined && input.payload.hunt_query !== null) {
        if (!isPlainObject(input.payload.hunt_query)) {
          payloadErrors.push(
            "Structured hunt query must be an object matching HuntQueryDTO (bare strings are not supported)."
          );
        } else {
          const hqRaw = input.payload.hunt_query as unknown as Record<string, unknown>;
          for (const k of Object.keys(hqRaw)) {
            if (!ALLOWED_HUNT_QUERY_KEYS.has(k)) {
              payloadErrors.push(`Unsupported hunt_query field: ${sanitizeOperationalText(k, 40) ?? "unknown"}.`);
            }
          }
          const hq: HuntQueryInput = {};
          if (hqRaw.max_events !== undefined && hqRaw.max_events !== null) {
            if (
              typeof hqRaw.max_events !== "number" ||
              !Number.isInteger(hqRaw.max_events) ||
              hqRaw.max_events < 1 ||
              hqRaw.max_events > MAX_INVESTIGATION_EVENTS
            ) {
              payloadErrors.push(
                `hunt_query.max_events must be a strict integer between 1 and ${MAX_INVESTIGATION_EVENTS}.`
              );
            } else {
              hq.max_events = hqRaw.max_events;
            }
          }
          if (hqRaw.event_categories !== undefined && hqRaw.event_categories !== null) {
            if (
              !Array.isArray(hqRaw.event_categories) ||
              hqRaw.event_categories.length > ALLOWED_HUNT_EVENT_CATEGORIES.length
            ) {
              payloadErrors.push(
                `hunt_query.event_categories must be a list of at most ${ALLOWED_HUNT_EVENT_CATEGORIES.length} categories.`
              );
            } else {
              const cats: HuntEventCategory[] = [];
              for (const c of hqRaw.event_categories) {
                const norm = typeof c === "string" ? c.trim().toLowerCase() : "";
                if (!VALID_HUNT_EVENT_CATEGORY_SET.has(norm)) {
                  payloadErrors.push(
                    `Unsupported hunt_query event_category. Allowed: ${ALLOWED_HUNT_EVENT_CATEGORIES.join(", ")}.`
                  );
                } else if (!cats.includes(norm as HuntEventCategory)) {
                  cats.push(norm as HuntEventCategory);
                }
              }
              if (cats.length > 0) hq.event_categories = cats;
            }
          }
          const hqIp = parseSafeTextField(hqRaw.source_ip, "hunt_query.source_ip", 64);
          if (hqIp) hq.source_ip = hqIp;
          const hqHost = parseSafeTextField(hqRaw.host, "hunt_query.host", 128);
          if (hqHost) hq.host = hqHost;
          const hqProc = parseSafeTextField(hqRaw.process, "hunt_query.process", 128);
          if (hqProc) hq.process = hqProc;
          if (hqRaw.mitre_technique_ids !== undefined && hqRaw.mitre_technique_ids !== null) {
            if (
              !Array.isArray(hqRaw.mitre_technique_ids) ||
              hqRaw.mitre_technique_ids.length > MAX_HUNT_MITRE_TECHNIQUE_IDS
            ) {
              payloadErrors.push(
                `hunt_query.mitre_technique_ids must be a list of at most ${MAX_HUNT_MITRE_TECHNIQUE_IDS} identifiers.`
              );
            } else {
              const hqTechs: string[] = [];
              for (const tid of hqRaw.mitre_technique_ids) {
                const cleanTid = parseSafeTextField(tid, "hunt_query.mitre_technique_ids", 16);
                if (cleanTid) {
                  if (!STRICT_MITRE_ID_RE.test(cleanTid.toUpperCase())) {
                    payloadErrors.push(
                      "hunt_query.mitre_technique_ids entries must match format TXXXX or TXXXX.XXX."
                    );
                  } else if (!hqTechs.includes(cleanTid.toUpperCase())) {
                    hqTechs.push(cleanTid.toUpperCase());
                  }
                }
              }
              if (hqTechs.length > 0) hq.mitre_technique_ids = hqTechs;
            }
          }
          if (hqRaw.min_severity !== undefined && hqRaw.min_severity !== null) {
            if (
              typeof hqRaw.min_severity !== "number" ||
              !Number.isInteger(hqRaw.min_severity) ||
              hqRaw.min_severity < 1 ||
              hqRaw.min_severity > 5
            ) {
              payloadErrors.push("hunt_query.min_severity must be a strict integer between 1 and 5.");
            } else {
              hq.min_severity = hqRaw.min_severity;
            }
          }
          const hqStart = parseUtcTimestamp(hqRaw.start_time, "hunt_query.start_time");
          if (hqStart) hq.start_time = hqStart;
          const hqEnd = parseUtcTimestamp(hqRaw.end_time, "hunt_query.end_time");
          if (hqEnd) hq.end_time = hqEnd;
          if (hqStart && hqEnd && Date.parse(hqEnd) < Date.parse(hqStart)) {
            payloadErrors.push("hunt_query.end_time cannot precede hunt_query.start_time.");
          }
          if (Object.keys(hq).length > 0) {
            normalizedPayload.hunt_query = hq;
          }
        }
      }

      if (payloadErrors.length === 0 && Object.keys(normalizedPayload).length > 0) {
        validatedPayload = normalizedPayload;
      }
    }
    errors.push(...payloadErrors);
  }

  if (errors.length > 0) {
    return {
      ok: false,
      errors: Array.from(new Set(errors)),
      blockedHighImpactAction,
    };
  }

  return {
    ok: true,
    payload: {
      title: rawTitle,
      summary: rawSummary,
      target_agents: targetAgents,
      ...(validatedTaskType ? { task_type: validatedTaskType } : {}),
      ...(alertId ? { alert_id: alertId } : {}),
      ...(incidentId ? { incident_id: incidentId } : {}),
      ...(evidenceRefs.length > 0 ? { evidence_refs: evidenceRefs } : {}),
      ...(timeoutSeconds !== null ? { timeout_seconds: timeoutSeconds } : {}),
      ...(idempotencyKey ? { idempotency_key: idempotencyKey } : {}),
      ...(validatedPayload ? { payload: validatedPayload } : {}),
    },
  };
}

// ---------------------------------------------------------------------------
// Fail-Closed Response Normalization
// ---------------------------------------------------------------------------

export function sanitizeAgentErrorInfo(
  raw: unknown,
  fallbackCategory: SpecialistErrorCategory = "internal_error",
  fallbackCode?: string,
  fallbackMessage = "Agent execution could not be completed."
): SpecialistErrorInfo | null {
  if (!isPlainObject(raw)) return null;
  const rawCategory =
    typeof raw.category === "string" ? raw.category.trim().toLowerCase() : "";
  const category = VALID_SPECIALIST_ERROR_CATEGORIES.has(rawCategory as SpecialistErrorCategory)
    ? (rawCategory as SpecialistErrorCategory)
    : fallbackCategory;
  // Reconciled with DJ Phase5ErrorDTO & SEC-117-04: always emit valid non-empty ASCII code.
  const safeFallback =
    asStrictSafeId(fallbackCode, 64) ?? asStrictSafeId(category, 64) ?? "internal_error";
  const code = asStrictSafeId(raw.code, 64) ?? safeFallback;
  const message =
    sanitizeProviderDiagnosticMessage(raw.message ?? raw.detail, 256) ?? fallbackMessage;
  const retryable = typeof raw.retryable === "boolean" ? raw.retryable : false;
  return { category, code, message, retryable };
}

/**
 * Classifies HTTP 200 / 202 / 207 response semantics per `Phase5_HTTP_API_Contract_Proposal.md`:
 *   - `200`: synchronous outcome (`completed`, `insufficient_evidence`, `partial_failure`, or in-progress)
 *   - `202`: provisional async acceptance (MUST be `pending`/`running` — never misrepresented as `completed`)
 *   - `207`: rejected alternative (Multi-Status unsupported; fails closed)
 */
export function resolveInvestigationHttpStatusSemantics(
  httpStatus: number,
  recordStatus?: AgentExecutionLifecycleStatus | null
): {
  disposition: InvestigationHttpStatusDisposition;
  accepted: boolean;
  isAsyncAccepted: boolean;
  reason: string | null;
} {
  if (httpStatus === 200) {
    return {
      disposition: "sync_outcome",
      accepted: true,
      isAsyncAccepted: false,
      reason: null,
    };
  }
  if (httpStatus === 202) {
    if (recordStatus === "pending" || recordStatus === "running") {
      return {
        disposition: "async_accepted_provisional",
        accepted: true,
        isAsyncAccepted: true,
        reason: null,
      };
    }
    return {
      disposition: "async_accepted_provisional",
      accepted: false,
      isAsyncAccepted: true,
      reason: "HTTP 202 Accepted cannot carry a terminal completed/failed investigation status.",
    };
  }
  if (httpStatus === 207) {
    return {
      disposition: "unsupported_multi_status",
      accepted: false,
      isAsyncAccepted: false,
      reason: "HTTP 207 Multi-Status is not supported by the agreed Phase 5 contract proposal.",
    };
  }
  return {
    disposition: "unexpected_status",
    accepted: false,
    isAsyncAccepted: false,
    reason: `Unexpected HTTP status ${httpStatus} for investigation response.`,
  };
}

/**
 * Validates and normalizes an investigation response alongside its HTTP status (`200`/`202`/`207`).
 */
export function normalizeInvestigationHttpResponse(
  raw: unknown,
  httpStatus: number
): MultiAgentInvestigationSubmitResult {
  const statusCheck = resolveInvestigationHttpStatusSemantics(httpStatus, null);
  if (
    statusCheck.disposition === "unsupported_multi_status" ||
    statusCheck.disposition === "unexpected_status"
  ) {
    return {
      supported: true,
      httpStatus,
      ok: false,
      investigation: null,
      validation_errors: [statusCheck.reason ?? "Unsupported investigation HTTP status."],
      accepted_async: false,
      correlation_id: isPlainObject(raw) ? asStrictSafeId(raw.correlation_id, 64) : null,
      error: {
        category: "invalid_output",
        code:
          statusCheck.disposition === "unsupported_multi_status"
            ? "unsupported_http_207"
            : "unexpected_http_status",
        message: statusCheck.reason ?? "Unsupported investigation HTTP status.",
        retryable: false,
      },
    };
  }
  const record = normalizeMultiAgentInvestigationRecord(raw);
  if (!record) {
    return {
      supported: true,
      httpStatus,
      ok: false,
      investigation: null,
      validation_errors: [
        "Rejected malformed or unauthorized investigation response received from backend.",
      ],
      accepted_async: httpStatus === 202,
      correlation_id: isPlainObject(raw) ? asStrictSafeId(raw.correlation_id, 64) : null,
      error: {
        category: "invalid_output",
        code: "malformed_investigation_response",
        message:
          "Backend returned a malformed or safety-rejected investigation payload. No partial or unverified output was displayed.",
        retryable: false,
      },
    };
  }
  const finalCheck = resolveInvestigationHttpStatusSemantics(httpStatus, record.status);
  if (!finalCheck.accepted) {
    return {
      supported: true,
      httpStatus,
      ok: false,
      investigation: null,
      validation_errors: [finalCheck.reason ?? "Invalid HTTP status for investigation lifecycle."],
      accepted_async: finalCheck.isAsyncAccepted,
      correlation_id: record.correlation_id ?? null,
      error: {
        category: "invalid_output",
        code: "invalid_async_status_combination",
        message: finalCheck.reason ?? "Invalid HTTP status for investigation lifecycle.",
        retryable: false,
      },
    };
  }
  return {
    supported: true,
    httpStatus,
    ok: true,
    investigation: record,
    validation_errors: [],
    accepted_async: finalCheck.isAsyncAccepted,
    correlation_id: record.correlation_id ?? null,
    error: record.error,
  };
}

function normalizeUntrustedInputReport(raw: unknown): SpecialistUntrustedInputReport | null {
  if (!isPlainObject(raw)) return null;
  return {
    scanned_fields_count: asOptionalStrictInt(raw.scanned_fields_count, 0, 100_000) ?? 0,
    injection_detected: raw.injection_detected === true,
    attack_categories: asSafeStringList(raw.attack_categories, 32, 64),
    secret_redacted: raw.secret_redacted === true,
    control_or_bidi_stripped: raw.control_or_bidi_stripped === true,
    delimiters_neutralized: raw.delimiters_neutralized === true,
    heuristic_only: true,
    can_guarantee_safety: false,
    treat_as_untrusted_data: true,
  };
}

function normalizeObservedEvent(raw: unknown): SpecialistObservedEventRecord | null {
  if (!isPlainObject(raw)) return null;
  const evidenceRef =
    typeof raw.evidence_ref === "string" && isSafeEvidenceRef(raw.evidence_ref.trim())
      ? raw.evidence_ref.trim()
      : null;
  const eventId = asSafeDisplayString(raw.event_id, 128);
  const summary = asSafeDisplayString(raw.sanitized_summary, 256);
  if (!evidenceRef || !eventId || !summary) return null;
  return {
    finding_kind: "observed_event",
    evidence_ref: evidenceRef,
    event_id: eventId,
    tenant_id: asStrictSafeId(raw.tenant_id, 64),
    timestamp: asSafeDisplayString(raw.timestamp, 64),
    source_type: asSafeDisplayString(raw.source_type, 64),
    event_category: asSafeDisplayString(raw.event_category, 64),
    event_type: asSafeDisplayString(raw.event_type, 128),
    host: asSafeDisplayString(raw.host, 128),
    source_ip: asSafeDisplayString(raw.source_ip, 64),
    destination_ip: asSafeDisplayString(raw.destination_ip, 64),
    process: asSafeDisplayString(raw.process, 128),
    severity: asOptionalStrictInt(raw.severity, 1, 5),
    sanitized_summary: summary,
  };
}

function normalizeSuspectedBehavior(raw: unknown): SpecialistSuspectedBehaviorItem | null {
  if (!isPlainObject(raw)) return null;
  const hypothesisId = asStrictSafeId(raw.hypothesis_id, 64);
  const title = asSafeDisplayString(raw.title, 160);
  const description = asSafeDisplayString(raw.description, 512);
  const supportingRefs = asSafeStringList(
    raw.supporting_evidence_refs,
    64,
    256,
    isSafeEvidenceRef
  );
  // Pranjal's contract: every analytical hypothesis MUST cite non-empty supporting evidence refs.
  if (!hypothesisId || !title || !description || supportingRefs.length === 0) return null;
  return {
    finding_kind: "suspected_behavior",
    hypothesis_id: hypothesisId,
    title,
    description,
    supporting_evidence_refs: supportingRefs,
    mitre_technique_ids: asSafeStringList(
      raw.mitre_technique_ids,
      16,
      16,
      (v) => STRICT_MITRE_ID_RE.test(v)
    ),
    requires_human_verification: true,
  };
}

function normalizeIocFinding(raw: unknown): SpecialistIocFindingRecord | null {
  if (!isPlainObject(raw)) return null;
  const iocType = asSafeDisplayString(raw.ioc_type, 64);
  const canonicalValue = asSafeDisplayString(raw.canonical_value, 256);
  const canonicalIocId = asSafeDisplayString(raw.canonical_ioc_id, 128);
  if (!iocType || !canonicalValue || !canonicalIocId) return null;
  const rawIntelStatus =
    typeof raw.intelligence_status === "string"
      ? raw.intelligence_status.trim().toLowerCase()
      : "unavailable";
  const intelligenceStatus: SpecialistIocIntelligenceStatus = VALID_IOC_INTEL_STATUSES.has(
    rawIntelStatus as SpecialistIocIntelligenceStatus
  )
    ? (rawIntelStatus as SpecialistIocIntelligenceStatus)
    : "unavailable";
  return {
    ioc_type: iocType,
    canonical_value: canonicalValue,
    canonical_ioc_id: canonicalIocId,
    classification: asSafeDisplayString(raw.classification, 64),
    verdict: asSafeDisplayString(raw.verdict, 64) ?? "unknown",
    intelligence_status: intelligenceStatus,
    source_ids: asSafeStringList(raw.source_ids, 32, 64),
    original_timestamps: asSafeStringList(raw.original_timestamps, 32, 64),
    has_source_conflict: raw.has_source_conflict === true,
    conflict_summary: asSafeDisplayString(raw.conflict_summary, 256),
    evidence_refs: asSafeStringList(raw.evidence_refs, 32, 256, isSafeEvidenceRef),
  };
}

function normalizeMitreContextItem(raw: unknown): SpecialistMitreContextRecord | null {
  if (!isPlainObject(raw)) return null;
  const techniqueId =
    typeof raw.technique_id === "string" && STRICT_MITRE_ID_RE.test(raw.technique_id.trim())
      ? raw.technique_id.trim()
      : null;
  const techniqueName = asSafeDisplayString(raw.technique_name, 160);
  const sourceVersion = asSafeDisplayString(raw.source_version, 64);
  if (!techniqueId || !techniqueName || !sourceVersion) return null;
  const parentId =
    typeof raw.parent_technique_id === "string" &&
    STRICT_MITRE_ID_RE.test(raw.parent_technique_id.trim())
      ? raw.parent_technique_id.trim()
      : null;
  return {
    technique_id: techniqueId,
    technique_name: techniqueName,
    tactic_ids: asSafeStringList(raw.tactic_ids, 16, 64),
    is_subtechnique: raw.is_subtechnique === true,
    parent_technique_id: parentId,
    source_version: sourceVersion,
    supporting_evidence_refs: asSafeStringList(
      raw.supporting_evidence_refs,
      32,
      256,
      isSafeEvidenceRef
    ),
  };
}

/**
 * Validates and normalizes a backend registered-agents response fail-closed.
 * Never fabricates missing agent capabilities or statuses; rejects responses
 * containing forbidden keys or unauthorized `action_authorization_granted: true`.
 */
export function normalizeRegisteredAgentsResult(
  raw: unknown,
  httpStatus = 200
): AgentsRegistryFetchResult | null {
  if (!isPlainObject(raw) || hasForbiddenAgentPayloadKeys(raw)) {
    return null;
  }
  const rawList = Array.isArray(raw.agents)
    ? raw.agents
    : Array.isArray(raw.items)
      ? raw.items
      : null;
  if (!rawList) return null;

  const agents: RegisteredAgentSummary[] = [];
  for (const item of rawList.slice(0, 32)) {
    // Fail closed on any malformed entry rather than silently converting broken data into empty list
    if (!isPlainObject(item) || hasForbiddenAgentPayloadKeys(item)) return null;
    if (item.action_authorization_granted === true || item.advisory_only === false) {
      return null;
    }
    const rawAgentId = typeof item.agent_id === "string" ? item.agent_id.trim() : "";
    if (
      !rawAgentId ||
      hasUnsafeControlChars(rawAgentId) ||
      rawAgentId.length > 64 ||
      !STRICT_ASCII_ID_RE.test(rawAgentId)
    ) {
      return null;
    }

    const rawStatusSource = item.status ?? item.operational_status;
    if (rawStatusSource !== undefined && typeof rawStatusSource !== "string") {
      return null;
    }
    const rawStatus =
      typeof rawStatusSource === "string" ? rawStatusSource.trim().toLowerCase() : "";
    if (rawStatus && !VALID_REGISTERED_AGENT_STATUSES.has(rawStatus as RegisteredAgentOperationalStatus)) {
      return null;
    }
    const status: RegisteredAgentOperationalStatus = rawStatus
      ? (rawStatus as RegisteredAgentOperationalStatus)
      : "unknown";

    const canonicalTask = VALID_SPECIALIST_AGENT_ID_SET.has(rawAgentId)
      ? SPECIALIST_AGENT_TASK_MAP[rawAgentId as SpecialistAgentId]
      : null;
    const supportedTaskTypes = asSafeStringList(item.supported_task_types, 16, 64);
    const supportedTaskType =
      asSafeDisplayString(item.supported_task_type ?? item.task_type, 64) ??
      supportedTaskTypes[0] ??
      canonicalTask ??
      "unknown";
    const defaultLabel = VALID_SPECIALIST_AGENT_ID_SET.has(rawAgentId)
      ? SPECIALIST_AGENT_DISPLAY_LABELS[rawAgentId as SpecialistAgentId]
      : rawAgentId;
    const displayName = asSafeDisplayString(item.display_name ?? item.name, 120) ?? defaultLabel;

    agents.push({
      agent_id: rawAgentId,
      display_name: displayName,
      supported_task_type: supportedTaskType,
      ...(supportedTaskTypes.length > 0 ? { supported_task_types: supportedTaskTypes } : {}),
      status,
      enabled: typeof item.enabled === "boolean" ? item.enabled : null,
      default_timeout_seconds: asOptionalFiniteNumber(
        item.default_timeout_seconds,
        0.1,
        MAX_AGENT_TIMEOUT_SECONDS
      ),
      // Reconciled with DJ Gap #7 (`ceiling_timeout_seconds` -> `max_timeout_seconds`)
      max_timeout_seconds: asOptionalFiniteNumber(
        item.max_timeout_seconds ?? item.ceiling_timeout_seconds,
        0.1,
        MAX_AGENT_TIMEOUT_SECONDS
      ),
      advisory_only: true,
      action_authorization_granted: false,
      last_checked_at: asSafeDisplayString(item.last_checked_at, 64),
      diagnostic_message: asSafeDisplayString(item.diagnostic_message ?? item.message, 256),
    });
  }

  return {
    supported: true,
    httpStatus,
    agents,
    enabled: typeof raw.enabled === "boolean" ? raw.enabled : null,
    diagnostic_code: asStrictSafeId(raw.diagnostic_code, 64),
    message: asSafeDisplayString(raw.message, 256),
    checked_at: asSafeDisplayString(raw.checked_at, 64),
    correlation_id: asStrictSafeId(raw.correlation_id, 64),
    error: sanitizeAgentErrorInfo(raw.error),
  };
}

/**
 * Validates and normalizes a single `SpecialistTaskResponse` fail-closed.
 * Returns null if the response violates safety locks (`advisory_only=false` or
 * `action_authorization_granted=true`), contains forbidden keys, or lacks mandatory IDs/status.
 */
export function normalizeSpecialistTaskResult(
  raw: unknown
): SpecialistTaskResultRecord | null {
  if (!isPlainObject(raw) || hasForbiddenAgentPayloadKeys(raw)) {
    return null;
  }
  if (raw.advisory_only === false || raw.action_authorization_granted === true) {
    return null;
  }
  const rawAgentId = typeof raw.agent_id === "string" ? raw.agent_id.trim() : "";
  if (!VALID_SPECIALIST_AGENT_ID_SET.has(rawAgentId)) {
    return null;
  }
  const agentId = rawAgentId as SpecialistAgentId;
  // Reconciled with DJ Gap #1 & #2 (`task_id` -> `request_id`, `run_id` -> `investigation_id`)
  const requestId = asStrictSafeId(raw.request_id ?? raw.task_id, 64);
  const investigationId = asStrictSafeId(raw.investigation_id ?? raw.run_id, 64);
  const nestedData = isPlainObject(raw.data) ? raw.data : null;
  const rawSpecialistStatus =
    typeof nestedData?.specialist_status === "string"
      ? nestedData.specialist_status.trim().toLowerCase()
      : "";
  const rawStatus =
    typeof raw.status === "string" ? raw.status.trim().toLowerCase() : "";
  const effectiveRawStatus =
    rawStatus === "completed" && rawSpecialistStatus === "insufficient_evidence"
      ? "insufficient_evidence"
      : rawStatus === "failed"
        ? "error"
        : rawStatus;
  if (
    !requestId ||
    !investigationId ||
    !VALID_SPECIALIST_OUTCOME_STATUSES.has(effectiveRawStatus as SpecialistOutcomeStatus)
  ) {
    return null;
  }
  const status = effectiveRawStatus as SpecialistOutcomeStatus;
  // Reconciled with DJ `AgentResultEnvelope._enforce_failure_honesty` & `SEC-120-SERIALIZE-01`:
  // neither `completed` nor non-error `insufficient_evidence` may carry an error object.
  if (
    (status === "completed" || status === "insufficient_evidence") &&
    raw.error !== undefined &&
    raw.error !== null
  ) {
    return null;
  }
  const rawSufficiency =
    typeof (raw.evidence_sufficiency ?? nestedData?.evidence_sufficiency) === "string"
      ? String(raw.evidence_sufficiency ?? nestedData?.evidence_sufficiency)
          .trim()
          .toLowerCase()
      : "";
  const evidenceSufficiency: EvidenceSufficiencyStatus = VALID_EVIDENCE_SUFFICIENCY_STATUSES.has(
    rawSufficiency as EvidenceSufficiencyStatus
  )
    ? (rawSufficiency as EvidenceSufficiencyStatus)
    : status === "unavailable"
      ? "unavailable"
      : "empty";

  const isFailedOrRejected =
    status === "rejected" ||
    status === "unsupported_task" ||
    status === "timeout" ||
    status === "error" ||
    status === "unavailable";

  // Flat `SpecialistTaskResponse` fields preferred; fail-closed on failure/rejection
  const rawObserved = Array.isArray(raw.observed_events) ? raw.observed_events : [];
  const rawSuspected = Array.isArray(raw.suspected_behaviors) ? raw.suspected_behaviors : [];
  const rawIocs = Array.isArray(raw.ioc_findings) ? raw.ioc_findings : [];
  const rawMitre = Array.isArray(raw.mitre_context) ? raw.mitre_context : [];

  const isInsufficientEvidence = status === "insufficient_evidence";
  const observedEvents = isFailedOrRejected
    ? []
    : rawObserved
        .slice(0, 200)
        .map(normalizeObservedEvent)
        .filter((item): item is SpecialistObservedEventRecord => item !== null);

  // SEC-120-SERIALIZE-01: non-error `insufficient_evidence` clears hypotheses, MITRE claims,
  // severity, and confirmed IOCs while retaining scrubbed summary/observed/non-confirmed IOCs.
  const suspectedBehaviors =
    isFailedOrRejected || isInsufficientEvidence
      ? []
      : rawSuspected
          .slice(0, 64)
          .map(normalizeSuspectedBehavior)
          .filter((item): item is SpecialistSuspectedBehaviorItem => item !== null);

  const iocFindings = isFailedOrRejected
    ? []
    : rawIocs
        .slice(0, 128)
        .map(normalizeIocFinding)
        .filter((item): item is SpecialistIocFindingRecord => {
          if (item === null) return false;
          if (isInsufficientEvidence && item.intelligence_status === "confirmed") return false;
          return true;
        });

  const mitreContext =
    isFailedOrRejected || isInsufficientEvidence
      ? []
      : rawMitre
          .slice(0, 64)
          .map(normalizeMitreContextItem)
          .filter((item): item is SpecialistMitreContextRecord => item !== null);

  const correlationId = asStrictSafeId(raw.correlation_id, 64);
  const attempts = asOptionalStrictInt(raw.attempts, 0, 10);
  const deduplicated = typeof raw.deduplicated === "boolean" ? raw.deduplicated : null;

  return {
    schema_version: asSafeDisplayString(raw.schema_version, 32) ?? "1.0.0",
    request_id: requestId,
    investigation_id: investigationId,
    agent_id: agentId,
    task_type:
      asSafeDisplayString(raw.task_type, 64) ?? SPECIALIST_AGENT_TASK_MAP[agentId],
    tenant_id: asStrictSafeId(raw.tenant_id, 64),
    status,
    evidence_sufficiency: evidenceSufficiency,
    advisory_only: true,
    action_authorization_granted: false,
    summary: isFailedOrRejected ? null : asSafeDisplayString(raw.summary, 1000),
    deterministic_severity:
      isFailedOrRejected || isInsufficientEvidence
        ? null
        : asOptionalStrictInt(raw.deterministic_severity, 1, 5),
    observed_events: observedEvents,
    suspected_behaviors: suspectedBehaviors,
    ioc_findings: iocFindings,
    mitre_context: mitreContext,
    evidence_refs_used: isFailedOrRejected
      ? []
      : asSafeStringList(raw.evidence_refs_used, 256, 256, isSafeEvidenceRef),
    untrusted_input_flags: normalizeUntrustedInputReport(raw.untrusted_input_flags),
    error: sanitizeAgentErrorInfo(raw.error),
    duration_ms: asOptionalFiniteNumber(raw.duration_ms, 0, 3_600_000),
    ...(correlationId ? { correlation_id: correlationId } : {}),
    ...(attempts !== null ? { attempts } : {}),
    ...(deduplicated !== null ? { deduplicated } : {}),
  };
}

function hasSpecialistFindings(result: SpecialistTaskResultRecord): boolean {
  return (
    result.observed_events.length > 0 ||
    result.suspected_behaviors.length > 0 ||
    result.ioc_findings.length > 0 ||
    result.mitre_context.length > 0
  );
}

/** Deterministically summarizes partial specialist failures across an investigation. */
export function computePartialFailureSummary(
  specialistResults: readonly SpecialistTaskResultRecord[],
  lifecycleStatus?: AgentExecutionLifecycleStatus,
  requestedAgents: readonly string[] = []
): PartialFailureSummary {
  let completedCount = 0;
  let emptyCount = 0;
  let unavailableCount = 0;
  let failedCount = 0;
  let timedOutCount = 0;
  let rejectedCount = 0;
  const failedAgentIds: string[] = [];
  const unavailableAgentIds: string[] = [];
  const returnedAgentIds = new Set<string>();

  for (const res of specialistResults) {
    returnedAgentIds.add(res.agent_id);
    switch (res.status) {
      case "completed":
        completedCount += 1;
        if (!hasSpecialistFindings(res) && res.evidence_sufficiency === "empty") {
          emptyCount += 1;
        }
        break;
      case "insufficient_evidence":
        completedCount += 1;
        emptyCount += 1;
        break;
      case "unavailable":
        unavailableCount += 1;
        if (!unavailableAgentIds.includes(res.agent_id)) {
          unavailableAgentIds.push(res.agent_id);
        }
        break;
      case "timeout":
        timedOutCount += 1;
        if (!failedAgentIds.includes(res.agent_id)) {
          failedAgentIds.push(res.agent_id);
        }
        break;
      case "rejected":
      case "unsupported_task":
        rejectedCount += 1;
        if (!failedAgentIds.includes(res.agent_id)) {
          failedAgentIds.push(res.agent_id);
        }
        break;
      case "error":
      default:
        failedCount += 1;
        if (!failedAgentIds.includes(res.agent_id)) {
          failedAgentIds.push(res.agent_id);
        }
        break;
    }
  }

  const missingAgentIds =
    lifecycleStatus === "pending" || lifecycleStatus === "running"
      ? []
      : requestedAgents.filter((id) => !returnedAgentIds.has(id));

  const nonCompletedProblemCount =
    unavailableCount + failedCount + timedOutCount + rejectedCount + missingAgentIds.length;
  const isPartialFailure =
    (completedCount > 0 && nonCompletedProblemCount > 0) ||
    lifecycleStatus === "partial_failure";

  return {
    is_partial_failure: isPartialFailure,
    total_specialists: Math.max(specialistResults.length, requestedAgents.length),
    completed_count: completedCount,
    empty_count: emptyCount,
    unavailable_count: unavailableCount,
    failed_count: failedCount,
    timed_out_count: timedOutCount,
    rejected_count: rejectedCount,
    failed_agent_ids: failedAgentIds,
    unavailable_agent_ids: unavailableAgentIds,
    missing_agent_ids: missingAgentIds,
  };
}

export function classifyInvestigationOutcome(
  status: AgentExecutionLifecycleStatus,
  specialistResults: readonly SpecialistTaskResultRecord[],
  partialFailure: PartialFailureSummary,
  summary: string | null
): MultiAgentResultClassification {
  if (status === "pending" || status === "running") {
    return "in_progress";
  }
  if (partialFailure.is_partial_failure || status === "partial_failure") {
    return "partial_failure";
  }
  if (
    status === "unavailable" ||
    (specialistResults.length > 0 &&
      partialFailure.unavailable_count === specialistResults.length)
  ) {
    return "unavailable_agent";
  }
  if (
    status === "failed" ||
    status === "timeout" ||
    status === "cancelled" ||
    (specialistResults.length > 0 && partialFailure.completed_count === 0) ||
    (partialFailure.missing_agent_ids.length > 0 && partialFailure.completed_count === 0)
  ) {
    return "failed_execution";
  }
  if (specialistResults.length === 0) {
    return summary ? "empty_result" : "no_result";
  }
  const anyFinding = specialistResults.some(hasSpecialistFindings);
  if (!anyFinding) {
    return "empty_result";
  }
  return "completed";
}

export function normalizeMultiAgentInvestigationRecord(
  raw: unknown
): MultiAgentInvestigationRecord | null {
  if (!isPlainObject(raw) || hasForbiddenAgentPayloadKeys(raw)) {
    return null;
  }
  if (raw.advisory_only === false || raw.action_authorization_granted === true) {
    return null;
  }
  const investigationId = asStrictSafeId(raw.investigation_id ?? raw.id ?? raw.run_id, 64);
  if (!investigationId) return null;

  const rawStatus = typeof raw.status === "string" ? raw.status.trim().toLowerCase() : "";
  if (!VALID_INVESTIGATION_LIFECYCLE_STATUSES.has(rawStatus as AgentExecutionLifecycleStatus)) {
    return null;
  }
  const lifecycleStatus = rawStatus as AgentExecutionLifecycleStatus;
  if (lifecycleStatus === "completed" && raw.error !== undefined && raw.error !== null) {
    return null;
  }

  const title = asSafeDisplayString(raw.title, MAX_INVESTIGATION_TITLE_CHARS);
  if (!title) return null;

  const rawResultsCandidate =
    raw.specialist_results !== undefined ? raw.specialist_results : raw.results;
  if (rawResultsCandidate !== undefined && !Array.isArray(rawResultsCandidate)) {
    return null;
  }
  const rawResults = Array.isArray(rawResultsCandidate) ? rawResultsCandidate : [];

  const specialistResults: SpecialistTaskResultRecord[] = [];
  for (const item of rawResults.slice(0, MAX_AGENT_TASKS_PER_RUN)) {
    // Fail closed if ANY specialist result is malformed, has unknown status, or claims action auth
    const normalized = normalizeSpecialistTaskResult(item);
    if (!normalized) {
      return null;
    }
    specialistResults.push(normalized);
  }

  const requestedAgents = asSafeStringList(
    raw.requested_agents ?? raw.target_agents,
    MAX_AGENT_TASKS_PER_RUN,
    64,
    (id) => STRICT_ASCII_ID_RE.test(id)
  );

  const partialFailure = computePartialFailureSummary(
    specialistResults,
    lifecycleStatus,
    requestedAgents
  );

  // Never display an incomplete or partially failed investigation as fully completed
  let resolvedStatus: AgentExecutionLifecycleStatus = lifecycleStatus;
  if (lifecycleStatus === "completed") {
    if (partialFailure.is_partial_failure) {
      resolvedStatus = "partial_failure";
    } else if (
      partialFailure.missing_agent_ids.length > 0 &&
      partialFailure.completed_count === 0
    ) {
      resolvedStatus = "failed";
    } else if (specialistResults.length > 0 && partialFailure.completed_count === 0) {
      resolvedStatus =
        partialFailure.unavailable_count === specialistResults.length ? "unavailable" : "failed";
    }
  }

  const summary =
    resolvedStatus === "failed" || resolvedStatus === "unavailable" || resolvedStatus === "timeout"
      ? null
      : asSafeDisplayString(raw.summary, MAX_INVESTIGATION_SUMMARY_CHARS);

  const classification = classifyInvestigationOutcome(
    resolvedStatus,
    specialistResults,
    partialFailure,
    summary
  );

  const correlationId = asStrictSafeId(raw.correlation_id, 64);

  return {
    investigation_id: investigationId,
    request_id: asStrictSafeId(raw.request_id, 64),
    ...(correlationId ? { correlation_id: correlationId } : {}),
    tenant_id: asStrictSafeId(raw.tenant_id, 64),
    title,
    status: resolvedStatus,
    classification,
    advisory_only: true,
    action_authorization_granted: false,
    alert_id: asStrictSafeId(raw.alert_id, 64),
    incident_id: asStrictSafeId(raw.incident_id, 64),
    requested_agents: requestedAgents,
    specialist_results: specialistResults,
    partial_failure: partialFailure,
    summary,
    error: sanitizeAgentErrorInfo(raw.error),
    created_at: asSafeDisplayString(raw.created_at, 64),
    updated_at: asSafeDisplayString(raw.updated_at, 64),
    completed_at: asSafeDisplayString(raw.completed_at, 64),
  };
}

// ---------------------------------------------------------------------------
// Distinct HTTP Error Classification for Agent & Investigation Views
// ---------------------------------------------------------------------------

export interface ClassifiedAgentUiError {
  kind:
    | "session_expired"
    | "authentication_required"
    | "authorization_denied"
    | "validation_rejected"
    | "rate_limited"
    | "unavailable"
    | "timeout"
    | "network"
    | "malformed"
    | "error";
  title: string;
  message: string;
  httpStatus: number | null;
  retryable: boolean;
  requiresSignIn: boolean;
  retryAfterSeconds?: number | null;
  correlationId?: string;
}

export function classifyAgentHttpError(
  err: unknown,
  fallbackMessage = "Unable to communicate with the multi-agent service.",
  sessionExpiredHint = false
): ClassifiedAgentUiError {
  if (err instanceof ApiError) {
    if (err.status === 401) {
      const detail =
        isPlainObject(err.data) && typeof err.data.detail === "string"
          ? err.data.detail.toLowerCase()
          : "";
      const isExpired = sessionExpiredHint || /expir|invalidated|revoked/.test(detail);
      return {
        kind: isExpired ? "session_expired" : "authentication_required",
        title: isExpired ? "Authentication Expired (HTTP 401)" : "Authentication Required (HTTP 401)",
        message: isExpired
          ? "Your session has expired or was invalidated. Sign in again to inspect or run agent investigations."
          : "Authentication required (HTTP 401). Sign in to access multi-agent investigations.",
        httpStatus: 401,
        retryable: false,
        requiresSignIn: true,
        correlationId: err.correlationId,
      };
    }
    if (err.status === 403) {
      return {
        kind: "authorization_denied",
        title: "Access Denied (HTTP 403)",
        message:
          "Your current operator role does not have permission to execute or inspect this multi-agent action.",
        httpStatus: 403,
        retryable: false,
        requiresSignIn: false,
        correlationId: err.correlationId,
      };
    }
    if (err.status === 422) {
      const safeDetail =
        isPlainObject(err.data) && typeof err.data.detail === "string"
          ? sanitizeProviderDiagnosticMessage(err.data.detail, 256)
          : isPlainObject(err.data) && typeof err.data.message === "string"
            ? sanitizeProviderDiagnosticMessage(err.data.message, 256)
            : null;
      return {
        kind: "validation_rejected",
        title: "Validation / Security Gate Rejected (HTTP 422)",
        message:
          safeDetail ??
          "The submitted investigation task failed backend validation or security checks.",
        httpStatus: 422,
        retryable: false,
        requiresSignIn: false,
        correlationId: err.correlationId,
      };
    }
    if (err.status === 429) {
      const retrySecs =
        typeof err.retryAfterSeconds === "number" && Number.isFinite(err.retryAfterSeconds)
          ? err.retryAfterSeconds
          : null;
      return {
        kind: "rate_limited",
        title: "Rate Limit Exceeded (HTTP 429)",
        message:
          retrySecs === 0
            ? "Too many requests to the multi-agent service (Retry-After: 0s). Wait briefly before retrying manually."
            : retrySecs !== null && retrySecs > 0
              ? `Too many requests to the multi-agent service. Wait ${retrySecs}s before retrying manually.`
              : "Too many requests to the multi-agent service. Wait briefly before retrying manually.",
        httpStatus: 429,
        retryable: true,
        requiresSignIn: false,
        retryAfterSeconds: retrySecs,
        correlationId: err.correlationId,
      };
    }
    if (err.status === 503) {
      const safeDetail =
        isPlainObject(err.data) && typeof err.data.detail === "string"
          ? sanitizeProviderDiagnosticMessage(err.data.detail, 256)
          : null;
      return {
        kind: "unavailable",
        title: "Agent Service Unavailable (HTTP 503)",
        message:
          safeDetail ??
          "Multi-agent orchestration or a required backend dependency is currently unavailable.",
        httpStatus: 503,
        retryable: true,
        requiresSignIn: false,
        correlationId: err.correlationId,
      };
    }
    if (err.status === 504) {
      const safeDetail =
        isPlainObject(err.data) && typeof err.data.detail === "string"
          ? sanitizeProviderDiagnosticMessage(err.data.detail, 256)
          : null;
      return {
        kind: "timeout",
        title: "Agent Execution Timed Out (HTTP 504)",
        message:
          safeDetail ??
          "Agent execution exceeded the backend timeout budget. Verify agent availability before retrying manually.",
        httpStatus: 504,
        retryable: true,
        requiresSignIn: false,
        correlationId: err.correlationId,
      };
    }
  }
  if (isAbortError(err)) {
    return {
      kind: "timeout",
      title: "Request Timed Out",
      message: "Request timed out waiting for the multi-agent backend response.",
      httpStatus: null,
      retryable: true,
      requiresSignIn: false,
    };
  }
  if (
    err instanceof Error &&
    /malformed|unsafe|rejected investigation|invalid investigation/i.test(err.message)
  ) {
    return {
      kind: "malformed",
      title: "Malformed Backend Response",
      message:
        sanitizeProviderDiagnosticMessage(err.message, 256) ??
        "Backend returned a malformed or safety-rejected response.",
      httpStatus: null,
      retryable: false,
      requiresSignIn: false,
    };
  }
  const classified = classifyApiFailure(err, fallbackMessage);
  return {
    kind: classified.category === "network" ? "network" : "error",
    title: classified.label,
    message: sanitizeProviderDiagnosticMessage(classified.userMessage, 256) ?? fallbackMessage,
    httpStatus: classified.httpStatus ?? null,
    retryable: classified.category === "network" || classified.category === "server",
    requiresSignIn: false,
    correlationId: classified.correlationId,
  };
}

// ---------------------------------------------------------------------------
// Provisional Typed API Client Functions
// ---------------------------------------------------------------------------

export interface AgentApiRequestOptions {
  signal?: AbortSignal;
  timeoutMs?: number;
  /** Optional validated correlation ID forwarded as `X-Correlation-ID` (CORS-allowed by backend). */
  correlationId?: string;
}

function buildCorrelationRequestHeaders(correlationId?: string): Record<string, string> | undefined {
  const safeCid = asStrictSafeId(correlationId, 64);
  return safeCid ? { "X-Correlation-ID": safeCid } : undefined;
}

/**
 * Fetches backend-registered agents and operational states (`GET /api/v1/agents`).
 * Returns `{ supported: false }` honestly on HTTP 404/501 when unmounted.
 * Rethrows HTTP 401/403 cleanly for AuthContext & RBAC UI handling.
 * @provisional Pending DJ's Phase 5 backend orchestrator router mount.
 */
export async function fetchRegisteredAgentsProvisional(
  endpoint = AGENTS_REGISTRY_ENDPOINT_PROVISIONAL,
  options: AgentApiRequestOptions = {}
): Promise<AgentsRegistryFetchResult> {
  try {
    const raw = await ApiClient.get<unknown>(
      endpoint,
      {
        cache: "no-store",
        signal: options.signal,
        headers: buildCorrelationRequestHeaders(options.correlationId),
      },
      options.timeoutMs ?? DEFAULT_TIMEOUT_MS
    );
    const normalized = normalizeRegisteredAgentsResult(raw, 200);
    if (!normalized) {
      throw new Error("Malformed or unsafe agent registry response received from backend.");
    }
    return normalized;
  } catch (err) {
    if (err instanceof ApiError) {
      if (err.status === 404 || err.status === 501) {
        return {
          supported: false,
          httpStatus: err.status,
          agents: [],
          enabled: null,
          diagnostic_code: "endpoint_unmounted",
          message:
            "Multi-agent registry endpoint is not mounted on the backend yet (HTTP " +
            err.status +
            ").",
          checked_at: null,
          correlation_id: err.correlationId ?? null,
          error: null,
        };
      }
      if (err.status === 503 || err.status === 504) {
        const body = isPlainObject(err.data) ? err.data : null;
        const safeMsg =
          sanitizeProviderDiagnosticMessage(
            body?.detail ?? body?.message ?? err.userMessage,
            256
          ) ?? err.userMessage;
        return {
          supported: true,
          httpStatus: err.status,
          agents: [],
          enabled: null,
          diagnostic_code: err.status === 504 ? "timeout" : "dependency_unavailable",
          message: safeMsg,
          checked_at: null,
          correlation_id: err.correlationId ?? null,
          error: {
            category: err.status === 504 ? "timeout" : "dependency_unavailable",
            code: err.status === 504 ? "agent_registry_timeout" : "agent_registry_unavailable",
            message: safeMsg,
            retryable: true,
          },
        };
      }
    }
    throw err;
  }
}

/**
 * Fetches multi-agent investigations list (`GET /api/v1/investigations`).
 * Returns `{ supported: false }` honestly on HTTP 404/501 when unmounted.
 * @provisional Pending DJ's Phase 5 backend orchestrator router mount.
 */
export async function fetchInvestigationsListProvisional(
  params: { limit?: number; offset?: number } = {},
  endpoint = INVESTIGATIONS_ENDPOINT_PROVISIONAL,
  options: AgentApiRequestOptions = {}
): Promise<MultiAgentInvestigationsListResult> {
  const sp = new URLSearchParams();
  if (params.limit !== undefined) {
    if (
      typeof params.limit !== "number" ||
      !Number.isInteger(params.limit) ||
      params.limit < 1 ||
      params.limit > MAX_INVESTIGATIONS_PAGE_LIMIT
    ) {
      throw new Error(
        `Invalid pagination limit: must be integer in [1, ${MAX_INVESTIGATIONS_PAGE_LIMIT}].`
      );
    }
    sp.set("limit", String(params.limit));
  }
  if (params.offset !== undefined) {
    if (
      typeof params.offset !== "number" ||
      !Number.isInteger(params.offset) ||
      params.offset < 0 ||
      params.offset > MAX_INVESTIGATIONS_PAGE_OFFSET
    ) {
      throw new Error(
        `Invalid pagination offset: must be integer in [0, ${MAX_INVESTIGATIONS_PAGE_OFFSET}].`
      );
    }
    sp.set("offset", String(params.offset));
  }
  const qs = sp.toString();
  const target = qs ? `${endpoint}?${qs}` : endpoint;

  try {
    const raw = await ApiClient.get<unknown>(
      target,
      {
        cache: "no-store",
        signal: options.signal,
        headers: buildCorrelationRequestHeaders(options.correlationId),
      },
      options.timeoutMs ?? DEFAULT_TIMEOUT_MS
    );
    if (!isPlainObject(raw) || hasForbiddenAgentPayloadKeys(raw)) {
      throw new Error("Malformed or unsafe investigations list response received from backend.");
    }
    const rawItems = Array.isArray(raw.items)
      ? raw.items
      : Array.isArray(raw.investigations)
        ? raw.investigations
        : null;
    if (!rawItems) {
      throw new Error("Malformed investigations list payload received from backend.");
    }
    const items: MultiAgentInvestigationRecord[] = [];
    for (const candidate of rawItems.slice(0, MAX_INVESTIGATIONS_PAGE_LIMIT)) {
      if (
        isPlainObject(candidate) &&
        (candidate.action_authorization_granted === true || candidate.advisory_only === false)
      ) {
        throw new Error("Rejected investigation list item claiming unauthorized action approval.");
      }
      const normalized = normalizeMultiAgentInvestigationRecord(candidate);
      if (!normalized) {
        // Fail closed: never convert malformed or unexpected-status records into an empty success list
        throw new Error("Malformed or unexpected investigation record received from backend.");
      }
      items.push(normalized);
    }

    // Strict fail-closed validation on present pagination metadata (absent optional fields tolerated)
    let total: number | null = null;
    if (raw.total !== undefined && raw.total !== null) {
      total = asOptionalStrictInt(raw.total, 0, 1_000_000);
      if (total === null) {
        throw new Error("Malformed pagination metadata: total must be a non-negative integer.");
      }
    }
    let limit: number | null = null;
    if (raw.limit !== undefined && raw.limit !== null) {
      limit = asOptionalStrictInt(raw.limit, 1, MAX_INVESTIGATIONS_PAGE_LIMIT);
      if (limit === null) {
        throw new Error(
          `Malformed pagination metadata: limit must be an integer in [1, ${MAX_INVESTIGATIONS_PAGE_LIMIT}].`
        );
      }
    }
    let offset: number | null = null;
    if (raw.offset !== undefined && raw.offset !== null) {
      offset = asOptionalStrictInt(raw.offset, 0, MAX_INVESTIGATIONS_PAGE_OFFSET);
      if (offset === null) {
        throw new Error(
          `Malformed pagination metadata: offset must be an integer in [0, ${MAX_INVESTIGATIONS_PAGE_OFFSET}].`
        );
      }
    }
    let hasMore: boolean | null = null;
    if (raw.has_more !== undefined && raw.has_more !== null) {
      if (typeof raw.has_more !== "boolean") {
        throw new Error("Malformed pagination metadata: has_more must be a boolean.");
      }
      hasMore = raw.has_more;
    }
    if (total !== null) {
      const effectiveOffset = offset ?? 0;
      if (effectiveOffset + items.length > total) {
        throw new Error("Malformed pagination metadata: page range exceeds total count.");
      }
      if (hasMore !== null && hasMore !== effectiveOffset + items.length < total) {
        throw new Error("Malformed pagination metadata: has_more disagrees with total count.");
      }
    }

    const correlationId = asStrictSafeId(raw.correlation_id, 64);
    const listError = sanitizeAgentErrorInfo(raw.error);
    return {
      supported: true,
      httpStatus: 200,
      items,
      count: items.length,
      total,
      ...(limit !== null ? { limit } : {}),
      ...(offset !== null ? { offset } : {}),
      ...(hasMore !== null ? { has_more: hasMore } : {}),
      ...(correlationId ? { correlation_id: correlationId } : {}),
      error: listError,
    };
  } catch (err) {
    if (err instanceof ApiError) {
      if (err.status === 404 || err.status === 501) {
        return {
          supported: false,
          httpStatus: err.status,
          items: [],
          count: 0,
          total: null,
          correlation_id: err.correlationId ?? null,
          error: null,
        };
      }
      if (err.status === 503 || err.status === 504) {
        const body = isPlainObject(err.data) ? err.data : null;
        const safeMsg =
          sanitizeProviderDiagnosticMessage(
            body?.detail ?? body?.message ?? err.userMessage,
            256
          ) ?? err.userMessage;
        return {
          supported: true,
          httpStatus: err.status,
          items: [],
          count: 0,
          total: null,
          correlation_id: err.correlationId ?? null,
          error: {
            category: err.status === 504 ? "timeout" : "dependency_unavailable",
            code: err.status === 504 ? "investigations_timeout" : "investigations_unavailable",
            message: safeMsg,
            retryable: true,
          },
        };
      }
    }
    throw err;
  }
}

/**
 * Fetches a single multi-agent investigation execution record (`GET /api/v1/investigations/{id}`).
 * @provisional Pending DJ's Phase 5 backend orchestrator router mount.
 */
export async function fetchInvestigationDetailProvisional(
  investigationId: string,
  baseEndpoint = INVESTIGATIONS_ENDPOINT_PROVISIONAL,
  options: AgentApiRequestOptions = {}
): Promise<MultiAgentInvestigationDetailResult> {
  const endpoint = buildInvestigationDetailEndpointProvisional(investigationId, baseEndpoint);
  try {
    const raw = await ApiClient.get<unknown>(
      endpoint,
      {
        cache: "no-store",
        signal: options.signal,
        headers: buildCorrelationRequestHeaders(options.correlationId),
      },
      options.timeoutMs ?? DEFAULT_TIMEOUT_MS
    );
    const record = normalizeMultiAgentInvestigationRecord(raw);
    if (!record) {
      throw new Error("Malformed or unsafe investigation detail response received from backend.");
    }
    return {
      supported: true,
      httpStatus: 200,
      investigation: record,
      correlation_id: record.correlation_id ?? null,
      error: null,
    };
  } catch (err) {
    if (err instanceof ApiError) {
      if (err.status === 404 || err.status === 501) {
        const body = isPlainObject(err.data) ? err.data : null;
        const detailStr = typeof body?.detail === "string" ? body.detail.toLowerCase() : "";
        // Distinguish unmounted route from a mounted route returning resource-not-found (incl. cross-tenant 404)
        if (err.status === 404 && detailStr.includes("investigation") && detailStr.includes("not found")) {
          return {
            supported: true,
            httpStatus: 404,
            investigation: null,
            correlation_id: err.correlationId ?? null,
            error: {
              category: "invalid_input",
              code: "investigation_not_found",
              message: "Requested investigation record was not found for your tenant scope.",
              retryable: false,
            },
          };
        }
        return {
          supported: false,
          httpStatus: err.status,
          investigation: null,
          correlation_id: err.correlationId ?? null,
          error: null,
        };
      }
      if (err.status === 503 || err.status === 504) {
        const body = isPlainObject(err.data) ? err.data : null;
        const safeMsg =
          sanitizeProviderDiagnosticMessage(
            body?.detail ?? body?.message ?? err.userMessage,
            256
          ) ?? err.userMessage;
        return {
          supported: true,
          httpStatus: err.status,
          investigation: null,
          correlation_id: err.correlationId ?? null,
          error: {
            category: err.status === 504 ? "timeout" : "dependency_unavailable",
            code: err.status === 504 ? "investigation_timeout" : "investigation_unavailable",
            message: safeMsg,
            retryable: true,
          },
        };
      }
    }
    throw err;
  }
}

/**
 * Submits a bounded multi-agent investigation task (`POST /api/v1/investigations`).
 * Validates inputs fail-closed before dispatch, never sends client-controlled tenant headers,
 * returns `{ supported: false }` on HTTP 404/501, and handles 422/503/504 distinctly.
 * HTTP 401 and 403 rethrow cleanly for AuthContext & RBAC handling.
 * @provisional Pending DJ's Phase 5 backend orchestrator router mount.
 */
export async function submitInvestigationTaskProvisional(
  submission: MultiAgentInvestigationTaskSubmission,
  endpoint = INVESTIGATIONS_ENDPOINT_PROVISIONAL,
  options: AgentApiRequestOptions = {}
): Promise<MultiAgentInvestigationSubmitResult> {
  const validation = validateInvestigationTaskSubmission(submission);
  if (!validation.ok) {
    return {
      supported: true,
      httpStatus: 422,
      ok: false,
      investigation: null,
      validation_errors: validation.errors,
      error: {
        category: validation.blockedHighImpactAction
          ? "unauthorized_action_requested"
          : "invalid_input",
        code: validation.blockedHighImpactAction
          ? "unauthorized_action_requested"
          : "client_validation_failed",
        message: validation.errors[0] ?? "Invalid multi-agent investigation submission.",
        retryable: false,
      },
    };
  }

  try {
    const raw = await ApiClient.post<unknown>(
      endpoint,
      validation.payload,
      {
        cache: "no-store",
        signal: options.signal,
        headers: buildCorrelationRequestHeaders(options.correlationId),
      },
      options.timeoutMs ?? DEFAULT_AGENT_EXECUTION_TIMEOUT_MS
    );
    return normalizeInvestigationHttpResponse(raw, 200);
  } catch (err) {
    if (err instanceof ApiError) {
      if (err.status === 404 || err.status === 501) {
        return {
          supported: false,
          httpStatus: err.status,
          ok: false,
          investigation: null,
          validation_errors: [],
          correlation_id: err.correlationId ?? null,
          error: null,
        };
      }
      if (err.status === 422) {
        const body = isPlainObject(err.data) ? err.data : null;
        const detailObj = body && isPlainObject(body.detail) ? body.detail : body;
        const parsedError = sanitizeAgentErrorInfo(
          detailObj?.error ?? detailObj,
          "invalid_input",
          "validation_failed",
          "Investigation request failed backend validation."
        );
        const validationErrors: string[] = [];
        for (const item of err.validationErrors) {
          const formatted = item.field ? `${item.field}: ${item.message}` : item.message;
          if (!validationErrors.includes(formatted)) {
            validationErrors.push(formatted);
          }
        }
        if (validationErrors.length === 0 && parsedError?.message) {
          validationErrors.push(parsedError.message);
        }
        return {
          supported: true,
          httpStatus: 422,
          ok: false,
          investigation: null,
          validation_errors: validationErrors,
          correlation_id: err.correlationId ?? null,
          error: parsedError ?? {
            category: "invalid_input",
            code: "validation_failed",
            message: "Investigation request failed backend validation.",
            retryable: false,
          },
        };
      }
      if (err.status === 503 || err.status === 504) {
        const body = isPlainObject(err.data) ? err.data : null;
        const detailObj = body && isPlainObject(body.detail) ? body.detail : body;
        const fallbackCategory: SpecialistErrorCategory =
          err.status === 504 ? "timeout" : "dependency_unavailable";
        const fallbackMsg =
          err.status === 504
            ? "Agent execution exceeded backend timeout deadline (HTTP 504)."
            : "Multi-agent service or required dependency is currently unavailable (HTTP 503).";
        const parsedError = sanitizeAgentErrorInfo(
          detailObj?.error ?? {
            category: fallbackCategory,
            code: err.status === 504 ? "agent_timeout" : "agent_unavailable",
            message:
              typeof detailObj?.detail === "string"
                ? detailObj.detail
                : typeof detailObj?.message === "string"
                  ? detailObj.message
                  : fallbackMsg,
            retryable: true,
          },
          fallbackCategory,
          err.status === 504 ? "agent_timeout" : "agent_unavailable",
          fallbackMsg
        );
        return {
          supported: true,
          httpStatus: err.status,
          ok: false,
          investigation: null,
          validation_errors: [],
          correlation_id: err.correlationId ?? null,
          error: parsedError
            ? { ...parsedError, retryable: true }
            : {
                category: fallbackCategory,
                code: err.status === 504 ? "agent_timeout" : "agent_unavailable",
                message: fallbackMsg,
                retryable: true,
              },
        };
      }
    }
    throw err;
  }
}
