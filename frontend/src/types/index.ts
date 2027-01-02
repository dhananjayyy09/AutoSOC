// ---------------------------------------------------------------------------
// AutoSOC – shared frontend types
// Single source of truth for all domain and system types.
// Do NOT define types in feature or component files — import from here.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// System and health types
// ---------------------------------------------------------------------------

/** Security severity levels used across the platform. */
export type SeverityLevel = "INFO" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

/** Status of a backend health/liveness check. */
export type HealthStatus = "loading" | "connected" | "unavailable";

/** Infrastructure readiness state for each known service. */
export interface InfrastructureReadiness {
  postgres: boolean;
  redis: boolean;
  qdrant: boolean;
  kafka: boolean;
}

/** Conceptual readiness state for the platform. */
export type ReadinessState = "ready" | "degraded" | "unavailable";

/** Raw readiness response from GET /ready – matches backend contract exactly. */
export interface ReadinessResponse {
  status: "ok" | "degraded" | string;
  postgres: boolean;
  redis: boolean;
  qdrant: boolean;
  kafka: boolean;
}

/** Structured readiness result returned by checkReadiness(). */
export interface ReadinessResult {
  state: ReadinessState;
  data?: ReadinessResponse;
  error?: unknown;
}

/** Health endpoint response shape (GET /health). */
export interface HealthCheckResponse {
  status: string;
  service: string;
}

/** System information response shape (GET /api/v1/system/info).
 * Authoritative response contract from AutoSOC API v1 system endpoint.
 */
export interface SystemInfoResponse {
  project_name: string;
  version: string;
  api_version: string;
  environment: string;
}

// ---------------------------------------------------------------------------
// AI / LLM Provider Operational Status Contracts (Day 12)
// Provisional isolated contract pending DJ's Day 12 backend status route/schema.
// ---------------------------------------------------------------------------

/** Operational readiness states for the configured AI/LLM provider. */
export type AiProviderOperationalState =
  | "disabled"
  | "unconfigured"
  | "ready"
  | "unavailable"
  | "error";

/** Sanitized operational metadata for the configured AI/LLM provider. */
export interface AiProviderStatus {
  provider: string | null;
  model: string | null;
  status: AiProviderOperationalState;
  enabled: boolean | null;
  configured: boolean | null;
  message: string | null;
  checked_at: string | null;
}

/** Envelope separating unsupported (404/501) Day 12 endpoint responses from errors. */
export interface AiProviderStatusResult {
  supported: boolean;
  data?: AiProviderStatus;
}

/** Generic API response wrapper for future paginated or enveloped endpoints. */
export interface ApiResponse<T = unknown> {
  data: T;
  message?: string;
}

// ---------------------------------------------------------------------------
// Security Event Ingestion Contracts (Day 6)
// Aligned with backend/app/events/schemas.py & core/exceptions.py
// ---------------------------------------------------------------------------

/** Supported telemetry source systems (SourceTypeEnum). */
export type SecurityEventSource =
  | "sysmon"
  | "zeek"
  | "suricata"
  | "auth"
  | "windows_event_log"
  | "auditd"
  | "osquery"
  | "custom";

/** Sources backed by active deterministic backend parsers. */
export type SupportedParserSource =
  | "zeek"
  | "suricata"
  | "sysmon"
  | "auth"
  | "windows_event_log";

/** Supported Zeek log sub-formats submitted under source_type "zeek". */
export type ZeekLogType =
  | "conn"
  | "dns"
  | "http"
  | "ssl"
  | "files"
  | "weird"
  | "notice";

/** Normalized Zeek connection fields extracted safely from event + metadata.source_fields. */
export interface ZeekConnectionDetails {
  uid: string | null;
  origIp: string | null;
  origPort: number | null;
  respIp: string | null;
  respPort: number | null;
  protocol: string | null;
  service: string | null;
  connState: string | null;
  durationSeconds: number | null;
  origBytes: number | null;
  respBytes: number | null;
  origPkts: number | null;
  respPkts: number | null;
}

/** Optional DNS header/response flags parsed from Zeek dns.log source_fields. */
export interface ZeekDnsQueryFlags {
  aa: boolean | null;
  tc: boolean | null;
  rd: boolean | null;
  ra: boolean | null;
  z: number | null;
  rejected: boolean | null;
}

/** Normalized Zeek DNS telemetry extracted safely from event + metadata.source_fields. */
export interface ZeekDnsDetails {
  uid: string | null;
  query: string | null;
  qtype: number | null;
  qtypeName: string | null;
  qclass: number | null;
  qclassName: string | null;
  rcode: number | null;
  rcodeName: string | null;
  origIp: string | null;
  origPort: number | null;
  respIp: string | null;
  respPort: number | null;
  protocol: string | null;
  transId: number | null;
  rttSeconds: number | null;
  answers: string[];
  hasAnswersField: boolean;
  ttls: number[];
  hasTtlsField: boolean;
  queryFlags: ZeekDnsQueryFlags;
  hasAnyQueryFlag: boolean;
}

/** Structured field validation error item returned by FastAPI 422 handler. */
export interface BackendValidationErrorItem {
  field?: string;
  message: string;
  type?: string;
}

/** Arbitrary JSON object payload submitted to the ingestion endpoint. */
export type EventIngestionRequest = Record<string, unknown>;

/** Response returned after submitting a security event for ingestion. */
export interface EventIngestionResponse {
  ingestion_id: string;
  event_id?: string | null;
  status: string;
  normalization_status?: NormalizationStatus | null;
  enrichment_status?: EnrichmentStatus | null;
  source?: string;
  source_type?: SecurityEventSource | string;
  possible_duplicate?: boolean;
  raw_truncated?: boolean;
  received_at?: string;
  warnings?: string[];
  event_type?: string;
  ingest_time?: string;
  timestamp?: string;
  message?: string;
}

/** Recent ingested event record returned by GET /api/v1/events/ingested. */
export interface IngestedEventRecord {
  ingestion_id: string;
  event_id?: string | null;
  source?: string;
  source_type?: SecurityEventSource | string;
  sensor_id?: string;
  event_type?: string;
  timestamp?: string;
  ingest_time?: string;
  raw_hash?: string;
  payload_size_bytes?: number;
  raw_payload_preview?: string;
  possible_duplicate?: boolean;
  received_at?: string;
  status: string;
}

/** Envelope shapes supported by GET /api/v1/events/ingested. */
export interface RecentEventsEnvelope {
  events?: IngestedEventRecord[];
  items?: IngestedEventRecord[];
  count?: number;
  limit?: number;
  total?: number;
}

// ---------------------------------------------------------------------------
// Normalized Security Event Contracts (Day 7)
// Aligned with backend/app/events/schemas.py & validation.py
// ---------------------------------------------------------------------------

/** High-level event category taxonomy (EventCategoryEnum). */
export type EventCategory =
  | "process"
  | "network"
  | "file"
  | "registry"
  | "auth"
  | "alert"
  | "unknown";

/** Normalized transport/application protocol (ProtocolEnum). */
export type EventProtocol =
  | "tcp"
  | "udp"
  | "icmp"
  | "dns"
  | "http"
  | "tls"
  | "smtp"
  | "ftp"
  | "ssh"
  | "rdp"
  | "smb"
  | "other";

/**
 * Known ingestion/normalization lifecycle statuses from backend contracts.
 * Unknown string values are also accepted for forward compatibility.
 */
export type PersistedNormalizationStatus =
  | "normalized"
  | "normalized_with_warnings"
  | "failed"
  | "unsupported";

export type NormalizationStatus =
  | "accepted"
  | "accepted_with_warnings"
  | "rejected"
  | PersistedNormalizationStatus
  | (string & {});

/** Allowlisted sort columns matching backend/app/events/query_contract.py. */
export type NormalizedEventSortField =
  | "created_at"
  | "timestamp"
  | "severity"
  | "source_type"
  | "event_category"
  | "normalization_status";

/**
 * Raw enrichment wire contract returned inside NormalizedEventResponse and
 * `/api/v1/events/normalized/{event_id}/enrichment` (matches backend EventEnrichmentResponse).
 * Normalized at the API boundary into EventEnrichmentContext for presentation components.
 */
export interface EventEnrichmentWireResponse {
  enrichment_id: string;
  event_id: string;
  ingestion_id: string;
  provider: string;
  provider_version: string;
  enrichment_status: EnrichmentStatus;
  live_lookup_performed: boolean;
  observable_count: number;
  observables: Record<string, unknown>[];
  context?: EventEnrichmentContextSections | null;
  enrichment_data?: {
    observable_count?: number;
    observables?: Record<string, unknown>[];
    context?: EventEnrichmentContextSections | null;
  } | null;
  provenance: EventEnrichmentProvenance;
  warnings: string[];
  errors: string[];
  attempt_count: number;
  enriched_at?: string | null;
  created_at: string;
  updated_at: string;
}

/**
 * Backend wire contract for GET /api/v1/events/normalized and /normalized/{event_id}.
 * Matches backend/app/events/api_schemas.py NormalizedEventResponse (omits raw payloads).
 */
export interface NormalizedEventResponse {
  event_id: string | null;
  ingestion_id: string;
  raw_envelope_id: number;
  timestamp: string | null;
  source_type: SecurityEventSource | string;
  sensor_id: string;
  event_category: EventCategory | string | null;
  event_type: string | null;
  host: string | null;
  user?: string | null;
  source_ip?: string | null;
  destination_ip?: string | null;
  source_port?: number | null;
  destination_port?: number | null;
  protocol?: EventProtocol | string | null;
  process?: string | null;
  file_hash?: string | null;
  domain?: string | null;
  command_line?: string | null;
  severity?: number | null;
  metadata: NormalizedEventMetadata;
  normalization_status: NormalizationStatus;
  normalization_errors: string[];
  normalization_warnings: string[];
  enrichment_status?: string | null;
  enrichment?: EventEnrichmentWireResponse | EventEnrichmentContext | null;
  created_at: string;
}

/** Bounded list envelope returned by GET /api/v1/events/normalized. */
export interface NormalizedEventsEnvelope {
  items: NormalizedEventResponse[];
  count: number;
  limit: number;
  total?: number;
  offset?: number;
  has_more?: boolean;
}

/** Query parameters for the Normalized Event Explorer (Day 8). */
export interface NormalizedEventsQueryParams {
  limit?: number;
  offset?: number;
  search?: string;
  source_type?: SecurityEventSource | string;
  normalization_status?: PersistedNormalizationStatus | string;
  event_category?: EventCategory | string;
  event_type?: string;
  severity?: number;
  host?: string;
  domain?: string;
  ip?: string;
  source_ip?: string;
  destination_ip?: string;
  start_time?: string;
  end_time?: string;
  sort_by?: NormalizedEventSortField;
  sort_order?: "asc" | "desc";
}

/** Normalized result returned by queryNormalizedEvents(). */
export interface NormalizedEventListResult {
  items: NormalizedSecurityEvent[];
  count: number;
  limit: number;
  total?: number;
  offset?: number;
  has_more: boolean;
}

// ---------------------------------------------------------------------------
// Security Enrichment Context Contracts (Day 9 Reconciled)
// Canonical enrichment structures aligned with backend/app/events/enrichment_contract.py
// ---------------------------------------------------------------------------

/** Canonical enrichment status enum matching backend EnrichmentStatusEnum. */
export type CanonicalEnrichmentStatus =
  | "enriched"
  | "enriched_partial"
  | "no_observables"
  | "skipped"
  | "failed";

export type EnrichmentStatus =
  | CanonicalEnrichmentStatus
  | "partial"
  | "not_enriched"
  | (string & {});

/** Per-observable provenance metadata returned by canonical Day 9 enrichers. */
export interface ObservableProvenance {
  source_event_id?: string | null;
  ingestion_id?: string;
  source_fields?: string[];
  original_values?: string[];
  provider?: string;
  provider_version?: string;
  method?: string;
  evidence?: string;
  live_lookup_performed?: boolean;
}

/** Lookup lifecycle statuses returned by TI provider integrations (Day 10-11). */
export type ThreatIntelLookupStatus =
  | "not_queried"
  | "offline_only"
  | "pending"
  | "completed"
  | "success"
  | "found"
  | "cache_hit"
  | "no_result"
  | "no_data"
  | "timeout"
  | "provider_unavailable"
  | "unavailable"
  | "rate_limited"
  | "retry_exhausted"
  | "circuit_open"
  | "circuit_breaker_open"
  | "provider_disabled"
  | "invalid_observable"
  | "failed"
  | "invalid_response"
  | "malformed_response"
  | "unsupported"
  | "unsupported_observable"
  | "skipped"
  | "skipped_limit"
  | (string & {});

/** Operational health states for TI providers (Day 11). */
export type ThreatIntelProviderHealthStatus =
  | "healthy"
  | "degraded"
  | "rate_limited"
  | "circuit_open"
  | "unavailable"
  | "disabled"
  | "unconfigured"
  | (string & {});

/** Circuit-breaker states for external TI providers (Day 11). */
export type ThreatIntelCircuitState =
  | "closed"
  | "open"
  | "half_open"
  | (string & {});

/** Safe operational status record for a configured TI provider (Day 11). */
export interface ThreatIntelProviderStatus {
  provider_id: string;
  provider_name?: string | null;
  provider_version?: string | null;
  enabled: boolean;
  configured?: boolean | null;
  status: ThreatIntelProviderHealthStatus;
  circuit_breaker_state?: ThreatIntelCircuitState | null;
  consecutive_failures?: number | null;
  total_requests?: number | null;
  total_failures?: number | null;
  last_success_at?: string | null;
  last_failure_at?: string | null;
  failure_category?: string | null;
  cooldown_remaining_seconds?: number | null;
  last_error_summary?: string | null;
  is_live?: boolean | null;
  is_mock?: boolean | null;
  last_duration_ms?: number | null;
  retry_count?: number | null;
  retry_exhausted?: boolean | null;
}

/** Envelope returned by fetchThreatIntelProvidersStatus() (Day 11). */
export interface ThreatIntelProvidersStatusResult {
  supported: boolean;
  ti_enabled?: boolean;
  policy?: Record<string, unknown> | null;
  providers: ThreatIntelProviderStatus[];
  generated_at?: string | null;
}

/** Reference link/record supplied by a TI provider. */
export interface ObservableReference {
  source_name: string;
  reference_id?: string | null;
  reference_url?: string | null;
}

/** Extracted observable and its deterministic + TI enrichment context. */
export interface EventObservableEnrichment {
  observable: string;
  normalized_value?: string;
  original_value?: string | null;
  observable_type: string;
  classification?: string | null;
  verdict?: string | null;
  provider?: string | null;
  source_field?: string | null;
  enriched_at?: string | null;
  lookup_status?: ThreatIntelLookupStatus | null;
  lookup_timestamp?: string | null;
  evidence_summary?: string | null;
  confidence?: number | null;
  cached?: boolean | null;
  live_lookup_performed?: boolean | null;
  is_mock?: boolean | null;
  processing_duration_ms?: number | null;
  error_category?: string | null;
  failure_category?: string | null;
  retry_count?: number | null;
  retry_exhausted?: boolean | null;
  references?: ObservableReference[];
  tags?: string[];
  provenance?: ObservableProvenance | string | null;
  context?: Record<string, unknown>;
}

/** Deterministic network & IP boundary context derived from normalized endpoints. */
export interface NetworkEnrichmentContext {
  is_internal_src?: boolean | null;
  is_internal_dst?: boolean | null;
  is_external_to_internal?: boolean | null;
  src_ip_version?: number | null;
  dst_ip_version?: number | null;
  dst_port_well_known?: boolean | null;
  geo?: Record<string, unknown> | null;
}

/** Deterministic structural attributes for domain, hash, and command indicators. */
export interface IndicatorEnrichmentContext {
  domain_length?: number | null;
  domain_tld?: string | null;
  subdomain_count?: number | null;
  has_file_hash?: boolean;
  file_hash_algorithm?: string | null;
  has_command_line?: boolean;
  command_line_length?: number | null;
}

/** Future threat-intel placeholder/provider section. */
export interface ThreatIntelContext {
  status?: ThreatIntelLookupStatus | null;
  provider?: string | null;
  lookup_timestamp?: string | null;
  cached?: boolean | null;
  live_lookup_performed?: boolean | null;
  confidence?: number | null;
  evidence_summary?: string | null;
  ip_score?: number | null;
  ip_categories?: string[];
  domain_score?: number | null;
  hash_known_malware?: boolean | null;
  sources?: string[];
  providers_queried?: string[];
  cache_hits?: number;
  live_lookups?: number;
  max_confidence?: number | null;
}

/** Event-level enrichment context sections attached alongside observables[]. */
export interface EventEnrichmentContextSections {
  network?: NetworkEnrichmentContext;
  indicators?: IndicatorEnrichmentContext;
  threat_intel?: ThreatIntelContext | null;
}

/** Event-level enrichment provenance record. */
export interface EventEnrichmentProvenance {
  pipeline_version?: string;
  provider?: string;
  provider_version?: string;
  live_lookup_performed?: boolean;
  enriched_fields?: string[];
  source_event_id?: string;
  source_ingestion_id?: string;
}

/** Enrichment summary & derived context attached to a normalized event or /enrichment response. */
export interface EventEnrichmentContext {
  enrichment_id?: string | null;
  status?: EnrichmentStatus | null;
  provider?: string | null;
  provider_version?: string | null;
  live_lookup_performed?: boolean | null;
  observable_count?: number;
  enriched_at?: string | null;
  attempt_count?: number;
  observables?: EventObservableEnrichment[];
  context?: EventEnrichmentContextSections | null;
  provenance?: EventEnrichmentProvenance | null;
  warnings?: string[];
  errors?: string[];
  providers?: string[];
}

/** Structured normalization/operational metadata flags aligned with backend EventMetadata. */
export interface NormalizedEventMetadata extends Record<string, unknown> {
  ingest_time?: string | null;
  pipeline_version?: string | null;
  raw_hash?: string | null;
  sensor_id?: string | null;
  source_event_id?: string | null;
  correlation_id?: string | null;
  source_severity?: string | number | null;
  raw_truncated?: boolean | null;
  possible_duplicate?: boolean | null;
  timestamp_future?: boolean | null;
  timestamp_stale?: boolean | null;
  mitre_techniques?: string[] | null;
  alert_id?: string | null;
  pid?: number | null;
  parent_pid?: number | null;
  parent_process?: string | null;
  process_path?: string | null;
  user_domain?: string | null;
  hashes?: Record<string, string> | null;
  tags?: string[] | null;
  source_fields?: Record<string, unknown> | null;
}

/**
 * Authoritative Normalized Security Event Model (v0.2.0).
 * Used across NormalizedEventView and tests (raw_event optional when omitted by safe API).
 */
export interface NormalizedSecurityEvent {
  // Core identification & classification fields (null when normalization failed/unsupported)
  event_id: string | null;
  ingestion_id: string;
  raw_envelope_id?: number;
  timestamp: string | null;
  source: SecurityEventSource | string;
  event_category: EventCategory | string | null;
  event_type: string | null;
  host: string | null;
  severity?: number | null;
  raw_event?: string | null;
  metadata: NormalizedEventMetadata;

  // Optional fields (null when absent)
  user?: string | null;
  source_ip?: string | null;
  destination_ip?: string | null;
  source_port?: number | null;
  destination_port?: number | null;
  protocol?: EventProtocol | string | null;
  process?: string | null;
  file_hash?: string | null;
  domain?: string | null;
  command_line?: string | null;

  // Lifecycle metadata from retrieval endpoints
  normalization_status?: NormalizationStatus;
  sensor_id?: string | null;
  warnings?: string[];
  errors?: string[];
  enrichment_status?: string | null;
  enrichment?: EventEnrichmentContext | null;
  created_at?: string;
}

// ---------------------------------------------------------------------------
// Generic async request state
// Used by useApiRequest hook for feature components.
// ---------------------------------------------------------------------------

/** Lifecycle state for an asynchronous data request. */
export type RequestStatus = "idle" | "loading" | "success" | "error";

/** Normalized failure categories surfaced safely in operational diagnostics. */
export type ApiFailureCategory =
  | "timeout"
  | "network"
  | "validation"
  | "server"
  | "http"
  | "unknown";

/** Semantic context for HTTP 409 and operational failure formatting. */
export type ApiErrorContext =
  | "ingestion"
  | "detection_lifecycle"
  | "alert_lifecycle"
  | "incident_lifecycle"
  | "resource";

/** Shaped state for any async request. */
export interface AsyncState<T> {
  status: RequestStatus;
  data: T | null;
  error: string | null;
  errorCategory?: ApiFailureCategory | null;
  errorCorrelationId?: string | null;
  retryAfterSeconds?: number | null;
  isConflict?: boolean;
  lastSuccessAt?: string | null;
}

/** High-level UI display state derived consistently across loading/error/empty/ready views. */
export type AsyncUiViewState = "idle" | "loading" | "error" | "empty" | "ready";

// ---------------------------------------------------------------------------
// Security Domain Contracts (Day 43 Alignment)
// ---------------------------------------------------------------------------

/**
 * Canonical backend alert lifecycle statuses aligned with
 * `backend/app/detection/schemas.py::AlertStatusEnum` and
 * `backend/app/alerts/schemas.py::AlertStatusEnum`.
 * Endpoint wiring (`/api/v1/alerts*`) remains pending Day 44+ approval.
 */
export type AlertStatus = "open" | "acknowledged" | "closed" | "false_positive";

/** Alias emphasizing backend lifecycle transition equivalence for alerts. */
export type AlertLifecycleStatus = AlertStatus;

/** Allowlisted sortable fields matching `backend/app/alerts/schemas.py::AlertSortFieldEnum`. */
export type AlertSortField =
  | "created_at"
  | "first_seen"
  | "last_seen"
  | "severity"
  | "detection_count"
  | "status";

/**
 * Single canonical Week 7 persisted Alert API response (`snake_case`, numeric
 * severity `1..5`, finite confidence `0..1`) aligned 1:1 with
 * `backend/app/alerts/schemas.py::AlertResponse`.
 * @provisional Contract reconciled on Day 43; REST endpoints not yet mounted.
 */
export interface AlertResponse {
  alert_id: string;
  detector_id: string;
  detector_type: DetectorType;
  detector_version?: string;
  rule_name: string;
  title?: string | null;
  description?: string | null;
  rule_family: string | null;
  rule_id?: string | null;
  model_id?: string | null;
  severity: number;
  confidence?: number;
  status: AlertStatus;
  host: string;
  user: string | null;
  source_ip: string | null;
  destination_ip: string | null;
  destination_port?: number | null;
  source_type?: SecurityEventSource | string | null;
  dedup_hash: string;
  dedup_bucket?: number | null;
  dedup_window_seconds: number;
  detection_count: number;
  first_seen: string;
  last_seen: string;
  incident_id: string | null;
  assigned_to: string | null;
  notes: string | null;
  latest_detection_result_id: string | null;
  event_ids?: string[];
  detection_result_ids?: string[];
  evidence?: DetectionEvidenceItem[];
  matched_indicators?: string[];
  mitre_tactics?: string[];
  mitre_techniques?: string[];
  explanation?: string | null;
  metadata?: Record<string, unknown>;
  tenant_id?: string | null;
  status_updated_at?: string | null;
  status_updated_by?: string | null;
  created_at: string;
  updated_at: string;
}

/** Single canonical Alert domain model alias aligned with `AlertResponse`. */
export type Alert = AlertResponse;

/**
 * Sanitized summary of a normalized security event linked to an Alert or Incident
 * (`backend/app/alerts/schemas.py::AlertLinkedEventSummary`).
 */
export interface AlertLinkedEventSummary {
  event_id: string;
  timestamp?: string | null;
  source_type: SecurityEventSource | string;
  event_type?: string | null;
  host?: string | null;
  user?: string | null;
  source_ip?: string | null;
  destination_ip?: string | null;
  destination_port?: number | null;
}

/**
 * Immutable audit record of an Alert status transition
 * (`backend/app/alerts/schemas.py::AlertLifecycleHistoryEntry`).
 */
export interface AlertLifecycleHistoryEntry {
  history_id: string;
  alert_id: string;
  previous_status: AlertStatus;
  new_status: AlertStatus;
  changed_at: string;
  actor?: string | null;
  reason?: string | null;
}

/**
 * Canonical expanded Alert detail response (`backend/app/alerts/schemas.py::AlertDetailResponse`).
 * @provisional REST endpoints not yet implemented on backend.
 */
export interface AlertDetailResponse extends AlertResponse {
  evidence_summary: DetectionEvidenceItem[];
  linked_detection_result_ids: string[];
  linked_events?: AlertLinkedEventSummary[];
  lifecycle_history?: AlertLifecycleHistoryEntry[];
  status_history_count: number;
}

/**
 * Validated query parameters matching `backend/app/alerts/schemas.py::AlertQueryParams`
 * (`extra="forbid"`), including incremental `?since=` cursor.
 */
export interface AlertQueryParams {
  limit?: number;
  offset?: number;
  status?: AlertStatus;
  severity?: number;
  min_severity?: number;
  host?: string;
  rule_id?: string;
  detector_id?: string;
  rule_family?: string;
  incident_id?: string;
  assigned_to?: string;
  since?: string;
  start_time?: string;
  end_time?: string;
  search?: string;
  sort_by?: AlertSortField;
  sort_order?: "asc" | "desc";
  tenant_id?: string;
}

/**
 * Bounded paginated list envelope planned for GET /api/v1/alerts.
 * @provisional Backend endpoint not yet implemented.
 */
export interface AlertListResponse<TAlert = AlertResponse> {
  items: TAlert[];
  count: number;
  total?: number;
  limit: number;
  offset: number;
  has_more: boolean;
}

/**
 * Request payload planned for alert lifecycle updates (`PATCH /api/v1/alerts/{alert_id}/status`).
 * @provisional Backend endpoint not yet mounted.
 */
export interface AlertStatusUpdateRequest {
  status: AlertLifecycleStatus;
  expected_previous_status?: AlertLifecycleStatus | null;
  reason?: string | null;
  assigned_to?: string | null;
  notes?: string | null;
}

/**
 * Canonical response envelope (`backend/app/alerts/schemas.py::AlertStatusUpdateResponse`).
 * @provisional Backend endpoint not yet mounted.
 */
export interface AlertStatusUpdateResponse {
  alert: AlertResponse;
  previous_status: AlertLifecycleStatus;
  current_status: AlertLifecycleStatus;
  transitioned: boolean;
  idempotent: boolean;
  history_entry?: AlertLifecycleHistoryEntry | null;
}

/** Allowlisted sortable fields matching `backend/app/incidents/schemas.py::IncidentSortFieldEnum`. */
export type IncidentSortField =
  | "created_at"
  | "first_seen"
  | "last_seen"
  | "severity"
  | "alert_count"
  | "status";

/**
 * Canonical incident lifecycle statuses aligned with `backend/app/incidents/schemas.py::IncidentStatusEnum`
 * (`new -> investigating -> contained -> closed` and `investigating -> false_positive`).
 * @provisional Pending Day 44+ route implementation.
 */
export type IncidentStatus =
  | "new"
  | "investigating"
  | "contained"
  | "closed"
  | "false_positive";

/**
 * Single canonical Week 7 Incident API response (`snake_case`, numeric severity `1..5`)
 * aligned 1:1 with `backend/app/incidents/schemas.py::IncidentResponse`.
 * Phase 3 placeholders (`llm_triage_summary`, `llm_recommended_actions`) stay null / empty.
 * @provisional Contract reconciled on Day 43; REST routes not yet mounted.
 */
export interface IncidentResponse {
  incident_id: string;
  title: string;
  description: string | null;
  summary?: string | null;
  rule_family: string | null;
  primary_host: string | null;
  affected_hosts: string[];
  affected_users?: string[];
  severity: number;
  status: IncidentStatus;
  alert_count: number;
  alert_ids?: string[];
  event_ids?: string[];
  mitre_tactics?: string[];
  mitre_techniques?: string[];
  first_seen: string;
  last_seen: string;
  grouping_window_seconds: number;
  assigned_to: string | null;
  notes: string | null;
  llm_triage_summary?: string | null;
  llm_recommended_actions?: string[];
  timeline?: Record<string, unknown>[];
  tenant_id?: string | null;
  closed_at?: string | null;
  created_at: string;
  updated_at: string;
}

/** Single canonical Incident domain model alias aligned with `IncidentResponse`. */
export type Incident = IncidentResponse;

/**
 * Immutable audit record of an Incident status transition
 * (`backend/app/incidents/schemas.py::IncidentLifecycleHistoryEntry`).
 */
export interface IncidentLifecycleHistoryEntry {
  history_id: string;
  incident_id: string;
  previous_status: IncidentStatus;
  new_status: IncidentStatus;
  changed_at: string;
  actor?: string | null;
  reason?: string | null;
}

/**
 * Canonical expanded Incident detail response (`backend/app/incidents/schemas.py::IncidentDetailResponse`).
 * @provisional REST routes not yet mounted.
 */
export interface IncidentDetailResponse extends IncidentResponse {
  linked_alert_ids: string[];
  alerts: AlertResponse[];
  linked_events?: AlertLinkedEventSummary[];
  lifecycle_history?: IncidentLifecycleHistoryEntry[];
}

/**
 * Validated query parameters planned for GET /api/v1/incidents.
 * @provisional Pending Day 44+ route wiring.
 */
export interface IncidentQueryParams {
  limit?: number;
  offset?: number;
  status?: IncidentStatus;
  severity?: number;
  min_severity?: number;
  rule_family?: string;
  host?: string;
  assigned_to?: string;
  assigned_analyst?: string;
  start_time?: string;
  end_time?: string;
  search?: string;
  sort_by?: IncidentSortField;
  sort_order?: "asc" | "desc";
  tenant_id?: string;
}

/**
 * Request payload planned for PATCH /api/v1/incidents/{incident_id}/status.
 * @provisional Backend endpoint not yet mounted.
 */
export interface IncidentStatusUpdateRequest {
  status: IncidentStatus;
  expected_previous_status?: IncidentStatus | null;
  reason?: string | null;
  assigned_to?: string | null;
  notes?: string | null;
}

/**
 * Canonical response envelope (`backend/app/incidents/schemas.py::IncidentStatusUpdateResponse`).
 * @provisional Backend endpoint not yet mounted.
 */
export interface IncidentStatusUpdateResponse {
  incident: IncidentResponse;
  previous_status: IncidentStatus;
  current_status: IncidentStatus;
  transitioned: boolean;
  idempotent: boolean;
  history_entry?: IncidentLifecycleHistoryEntry | null;
}

/**
 * Bounded paginated list envelope planned for GET /api/v1/incidents.
 * @provisional Backend endpoint not yet implemented.
 */
export interface IncidentListResponse<TIncident = IncidentResponse> {
  items: TIncident[];
  count: number;
  total?: number;
  limit: number;
  offset: number;
  has_more: boolean;
}

/**
 * Pipeline throughput statistics contract planned for GET /api/v1/stats/pipeline.
 * Matches `backend/app/alerts/schemas.py::PipelineStatsResponse` alongside optional generic `metrics`.
 * @provisional Backend route not yet mounted.
 */
export interface PipelineStatsResponse {
  raw_events_total?: number;
  normalized_events_total?: number;
  failed_normalizations_total?: number;
  detection_results_total?: number;
  alerts_total?: number;
  open_alerts_total?: number;
  alerts_by_status?: Record<string, number>;
  alerts_by_severity?: Record<string, number>;
  incidents_total?: number;
  open_incidents_total?: number;
  incidents_by_status?: Record<string, number>;
  dedup_window_seconds?: number;
  sigma_enabled?: boolean;
  tenant_id?: string | null;
  generated_at?: string | null;
  status?: string;
  metrics?: Record<string, number>;
}

/**
 * Canonical RBAC role names derived from `docs/security/security-baseline.md` §3.1.
 * @provisional Backend `app/auth/` module is not yet implemented.
 */
export type AuthRole =
  | "admin"
  | "senior_analyst"
  | "analyst"
  | "read_only"
  | "service"
  | "agent";

/**
 * Provisional authenticated operator/service identity contract based on
 * `docs/security/security-baseline.md` §3.1 & §8.2 and `docs/database/initial-data-model.md`.
 * @provisional Backend auth endpoints and response schema not yet implemented.
 */
export interface AuthUser {
  user_id: string;
  username?: string | null;
  email?: string | null;
  role: AuthRole;
  tenant_id?: string | null;
  is_active?: boolean;
}

/** Authentication status for UI authorization-aware rendering. */
export type AuthSessionStatus =
  | "checking"
  | "authenticated"
  | "unauthenticated"
  | "unmounted"
  | "error";

/** Provisional operator sign-in request payload (`POST /api/v1/auth/login`). */
export interface LoginRequest {
  username?: string;
  email?: string;
  password: string;
}

/** Provisional operator sign-in response envelope (`POST /api/v1/auth/login`). */
export interface LoginResponse {
  access_token?: string | null;
  token_type?: string | null;
  expires_in?: number | null;
  refresh_expires_in?: number | null;
  user?: AuthUser | null;
}

/** Realtime alert polling connection state indicator. */
export type RealtimeConnectionState =
  | "idle"
  | "polling"
  | "live"
  | "paused"
  | "reconnecting"
  | "degraded"
  | "unauthorized"
  | "unavailable";

/**
 * Week 7 search/filter query contract for event querying across current
 * `GET /api/v1/events/normalized` (`source_type`, `search`) and upcoming
 * `GET /api/v1/events` (`source`, FTS `command_line`/`domain` extensions).
 * @provisional Root `/api/v1/events` route and `command_line` filter param await DJ confirmation.
 */
export interface Week7EventQueryParams extends NormalizedEventsQueryParams {
  source?: SecurityEventSource | string;
  command_line?: string;
}

/** Investigation lifecycle status values. */
export type InvestigationStatus = "active" | "completed" | "archived";

/** Investigation domain model — reflects planned backend Investigation schema. */
export interface Investigation {
  id: string;
  title: string;
  incidentId?: string;
  status: InvestigationStatus;
  findingsCount: number;
  leadAnalyst?: string;
  createdAt: string;
}

/** Threat intelligence indicator type values. */
export type ThreatIndicatorType = "ip" | "domain" | "hash" | "url";

/** Threat intelligence indicator domain model. */
export interface ThreatIntelIndicator {
  id: string;
  type: ThreatIndicatorType;
  value: string;
  confidence: number;
  severity: SeverityLevel;
  source: string;
  tags: string[];
}

/** Threat hunting campaign status values. */
export type HuntingCampaignStatus = "draft" | "running" | "completed";

/** Threat hunting campaign domain model. */
export interface HuntingCampaign {
  id: string;
  name: string;
  query: string;
  status: HuntingCampaignStatus;
  findingsCount: number;
  createdAt: string;
}

// ---------------------------------------------------------------------------
// Deterministic Detection & Lifecycle Contracts (Day 28–29)
// Aligned with backend/app/detection/contracts.py & Day 29 lifecycle assumptions
// ---------------------------------------------------------------------------

/** Canonical Day 29 detection lifecycle statuses. */
export type DetectionLifecycleStatus = "open" | "acknowledged" | "closed" | "false_positive";

/** Lifecycle status of deterministic detection findings. */
export type DetectionStatus = DetectionLifecycleStatus;

/** Supported deterministic evaluation modes (DetectionRuleTypeEnum). */
export type DetectionRuleType = "single_event" | "time_window";

/** Allowlisted sortable detection columns (DetectionSortField). */
export type DetectionSortField =
  | "created_at"
  | "detection_timestamp"
  | "severity"
  | "matched_event_count"
  | "rule_id"
  | "status";

/** Lightweight normalized-event provenance reference attached to a detection. */
export interface DetectionEvidenceRef {
  event_id: string;
  timestamp: string;
  host: string;
  event_type: string;
}

/** Safe API representation of a registered deterministic detection rule. */
export interface DetectionRuleSummary {
  rule_id: string;
  rule_name: string;
  description: string;
  severity: number;
  enabled: boolean;
  rule_type: DetectionRuleType | (string & {});
  target_event_types: string[];
  required_fields: string[];
  matching_conditions: string;
  window_seconds?: number | null;
  threshold: number;
}

/** Envelope returned by GET /api/v1/detections/rules. */
export interface DetectionRuleListResponse {
  items: DetectionRuleSummary[];
  count: number;
}

/** Safe API representation of a persisted detection finding (DetectionResponse). */
export interface DetectionResponse {
  detection_id: string;
  rule_id: string;
  rule_name: string;
  severity: number;
  detection_timestamp: string;
  first_observed_timestamp: string;
  last_observed_timestamp: string;
  matched_event_count: number;
  source_ip?: string | null;
  destination_ip?: string | null;
  destination_port?: number | null;
  host?: string | null;
  user?: string | null;
  domain?: string | null;
  matched_condition_summary: string;
  evidence_event_ids: string[];
  evidence_refs: DetectionEvidenceRef[];
  status: DetectionStatus | (string & {});
  status_updated_at?: string | null;
  status_updated_by?: string | null;
  status_reason?: string | null;
  tenant_id?: string | null;
  created_at: string;
  updated_at: string;
}

/** Chronological audit entry from GET /api/v1/detections/{detection_id}/history. */
export interface DetectionLifecycleHistoryEntry {
  history_id?: string | null;
  detection_id: string;
  previous_status: DetectionStatus | (string & {});
  new_status: DetectionStatus | (string & {});
  changed_at?: string | null;
  actor?: string | null;
  reason?: string | null;
}

/** Response envelope from GET /api/v1/detections/{detection_id}/history. */
export interface DetectionLifecycleHistoryResponse {
  detection_id?: string;
  current_status?: DetectionStatus | (string & {});
  items: DetectionLifecycleHistoryEntry[];
  count: number;
  total?: number;
  limit?: number;
  offset?: number;
  has_more?: boolean;
}

/** Validated query parameters accepted by GET /api/v1/detections/{detection_id}/history. */
export interface DetectionLifecycleHistoryQueryParams {
  sort_order?: "asc" | "desc";
  limit?: number;
  offset?: number;
}

/** Request payload accepted by PATCH /api/v1/detections/{detection_id}/status. */
export interface DetectionStatusUpdateRequest {
  status: DetectionLifecycleStatus;
  reason?: string | null;
  expected_previous_status?: DetectionLifecycleStatus | null;
}

/** Response envelope returned by PATCH /api/v1/detections/{detection_id}/status. */
export interface DetectionStatusUpdateResponse {
  detection: DetectionResponse;
  previous_status: DetectionStatus | (string & {});
  current_status: DetectionStatus | (string & {});
  transitioned: boolean;
  idempotent: boolean;
  history_entry: DetectionLifecycleHistoryEntry | null;
}

/** Bounded, paginated list returned by GET /api/v1/detections. */
export interface DetectionListResponse {
  items: DetectionResponse[];
  count: number;
  total: number;
  limit: number;
  offset: number;
  has_more: boolean;
}

/** Validated query parameters accepted by GET /api/v1/detections. */
export interface DetectionQueryParams {
  limit?: number;
  offset?: number;
  rule_id?: string;
  severity?: number;
  status?: DetectionStatus | string;
  start_time?: string;
  end_time?: string;
  sort_by?: DetectionSortField;
  sort_order?: "asc" | "desc";
  tenant_id?: string;
}

/** Request payload accepted by POST /api/v1/detections/evaluate. */
export interface DetectionEvaluationRequest {
  start_time?: string | null;
  end_time?: string | null;
  rule_ids?: string[] | null;
  tenant_id?: string | null;
  limit?: number;
}

/** Sanitized summary when an isolated rule fails during evaluation. */
export interface DetectionRuleErrorSummary {
  rule_id: string;
  error: string;
}

/** Summary returned by POST /api/v1/detections/evaluate. */
export interface DetectionEvaluationResponse {
  evaluated_events: number;
  skipped_ineligible_events: number;
  rules_executed: number;
  matches_found: number;
  created_count: number;
  updated_count: number;
  deduplicated_count: number;
  rule_errors: DetectionRuleErrorSummary[];
  detections: DetectionResponse[];
  alert_orchestration?: Record<string, unknown> | null;
}

// ---------------------------------------------------------------------------
// Week 6 Foundation Contracts: Feature Extraction & Per-Event DetectionResult
// Aligned with backend/app/events/schemas.py (EventFeatures) and
// backend/app/detection/schemas.py (DetectionResult & DetectorTypeEnum).
// Internal pipeline DTOs only — no dedicated HTTP API endpoints exposed yet.
// ---------------------------------------------------------------------------

/** Categorical features derived from validated normalized event metadata (EventFeatures.categorical). */
export interface CategoricalFeatures {
  event_type: string;
  event_category: EventCategory | string;
  source: SecurityEventSource | string;
  protocol?: EventProtocol | string | null;
  severity: number;
  is_internal_src?: boolean | null;
  is_internal_dst?: boolean | null;
}

/** Network-boundary and port features (EventFeatures.network). */
export interface NetworkFeatures {
  src_ip_private?: boolean | null;
  dst_ip_private?: boolean | null;
  dst_port_well_known?: boolean | null;
  dst_port_suspicious?: boolean | null;
  geo_country_src?: string | null;
  geo_country_dst?: string | null;
  is_external_to_internal?: boolean | null;
}

/** Process execution features excluding historical host baselines (EventFeatures.process). */
export interface ProcessFeatures {
  process_name?: string | null;
  has_encoded_command?: boolean | null;
  command_line_length?: number | null;
  parent_child_suspicious?: boolean | null;
  is_lolbin?: boolean | null;
}

/** File indicator features derived from hash and path metadata (EventFeatures.file). */
export interface FileFeatures {
  has_hash?: boolean | null;
  hash_known_malware?: boolean | null;
  file_extension?: string | null;
}

/** DNS domain structure and Shannon entropy features (EventFeatures.dns). */
export interface DnsFeatures {
  domain_length?: number | null;
  subdomain_count?: number | null;
  tld?: string | null;
  domain_entropy?: number | null;
}

/** Event UTC calendar/clock features excluding inter-event intervals (EventFeatures.temporal). */
export interface TemporalFeatures {
  hour_of_day?: number | null;
  day_of_week?: number | null;
  is_business_hours?: boolean | null;
}

/**
 * Structured deterministic feature set produced by backend FeatureExtractorProtocol.
 * Excludes deferred behavioral.* and temporal.time_since_last_event_from_host fields.
 */
export interface EventFeatures {
  categorical: CategoricalFeatures;
  network: NetworkFeatures;
  process: ProcessFeatures;
  file: FileFeatures;
  dns: DnsFeatures;
  temporal: TemporalFeatures;
}

/** Detection mechanism enumeration aligned with backend DetectorTypeEnum. */
export type DetectorType =
  | "rule_sigma"
  | "ml_classification"
  | "ml_anomaly"
  | "correlation"
  | "threat_intel";

/** Structured evidence entry inside DetectionResult.evidence (backend EvidenceItem). */
export interface DetectionEvidenceItem {
  field: string;
  value: unknown;
  indicator?: string | null;
}

/** Structured logsource scope for a Sigma detection rule (backend SigmaLogsourceSpec). */
export interface SigmaLogsourceSpec {
  category?: string | null;
  product?: string | null;
  service?: string | null;
}

/**
 * Per-event Sigma match explanation emitted in `DetectionResult.explanation_data`.
 * Kept strictly separate from rule catalog provenance (`rule_metadata`) per Day 37 contract.
 */
export interface SigmaExplanationData {
  rule_title: string;
  matched_fields: string[];
  indicator_count: number;
}

/**
 * Compact rule catalog provenance emitted by `build_sigma_rule_metadata()` into
 * `DetectionResult.rule_metadata` without duplicating `explanation_data`.
 */
export interface SigmaRuleCatalogMetadata {
  title: string;
  rule_id: string;
  rule_version: string;
  rule_hash: string;
  status: string;
  level: string;
  logsource: SigmaLogsourceSpec;
  author?: string;
  tags?: string[];
  target_event_types?: string[];
  source_path?: string;
}

/**
 * Canonical per-event detection result emitted by Week 6 Sigma evaluation and
 * reconstructed by backend `to_detection_result_dto()`.
 * Note: DB `detection_results.detector_id` allows up to 128 chars (unlike Day 28 `rule_id` 64-char limit).
 */
export interface DetectionResult {
  detection_id: string;
  created_at: string;
  source_event_id: string;
  source_event_ref: DetectionEvidenceRef;
  detector_type: DetectorType;
  detector_id: string;
  detector_version: string;
  severity: number;
  confidence: number;
  matched_indicators: string[];
  evidence: DetectionEvidenceItem[];
  mitre_tactics: string[];
  mitre_techniques: string[];
  explanation?: string | null;
  explanation_data?: SigmaExplanationData | Record<string, unknown> | null;
  rule_metadata?: SigmaRuleCatalogMetadata | Record<string, unknown> | null;
  raw_score?: number | null;
  feature_snapshot?: EventFeatures | Record<string, unknown> | null;
}

/** Presentation state for a verified backend metadata boolean integrity flag (Day 34). */
export interface NormalizedIntegrityFlagState {
  flag: "possible_duplicate" | "raw_truncated" | "timestamp_future" | "timestamp_stale";
  label: string;
  active: boolean;
  description: string;
}

/** Extracted hash entry inside process/file identity metadata (Day 34). */
export interface ProcessHashEntry {
  algorithm: string;
  digest: string;
}

/** Extracted process and identity metadata fields from NormalizedEventMetadata (Day 34). */
export interface ProcessAndIdentityMetadata {
  pid: number | null;
  parentPid: number | null;
  parentProcess: string | null;
  processPath: string | null;
  userDomain: string | null;
  hashes: ProcessHashEntry[];
  tags: string[];
}

/** Top-level entry inside metadata.source_fields for structured presentation (Day 34). */
export interface SourceNativeEntry {
  key: string;
  value: unknown;
}

/**
 * Approved deterministic EventFeatures namespace identifiers aligned with
 * backend FeatureExtractorProtocol (excludes deferred behavioral namespaces).
 */
export type EventFeatureNamespace =
  | "categorical"
  | "network"
  | "process"
  | "file"
  | "dns"
  | "temporal";

/**
 * Safe presentation projection of `DetectionResult.rule_metadata` (`SigmaRuleCatalogMetadata`).
 * Explicitly omits internal backend `source_path` and never merges `explanation_data` fields.
 */
export interface SafeRuleProvenance {
  title: string;
  rule_id: string;
  rule_version?: string;
  rule_hash?: string;
  status?: string;
  level?: string;
  logsource?: SigmaLogsourceSpec;
  author?: string;
  tags: string[];
  target_event_types: string[];
}

/**
 * Safe presentation projection of `DetectionResult.explanation_data` (`SigmaExplanationData`).
 * Strictly separated from `rule_metadata` (`rule_hash`, `logsource`, `rule_version`, `source_path`).
 */
export interface SafeExplanationSummary {
  summary_text?: string;
  rule_title?: string;
  matched_fields: string[];
  indicator_count?: number;
}

/** Bounded key-value entry derived from a validated `EventFeatures` snapshot namespace. */
export interface SafeFeatureSnapshotEntry {
  key: string;
  value: string;
}

  // ---------------------------------------------------------------------------
  // Day 39 Read-Only DetectionResult List, Sigma Catalog & Status API Contracts
  // Aligned strictly with backend/app/detection/contracts.py
  // ---------------------------------------------------------------------------

/** Allowlisted sortable columns on GET /api/v1/detections/results. */
export type DetectionResultSortField =
  | "created_at"
  | "event_timestamp"
  | "severity"
  | "confidence"
  | "detector_id"
  | "detector_type";

/** Validated query parameters accepted by GET /api/v1/detections/results. */
export interface DetectionResultQueryParams {
  limit?: number;
  offset?: number;
  source_event_id?: string;
  detector_id?: string;
  detector_type?: DetectorType;
  severity?: number;
  min_severity?: number;
  start_time?: string;
  end_time?: string;
  sort_by?: DetectionResultSortField;
  sort_order?: "asc" | "desc";
}

/** Bounded, paginated list returned by GET /api/v1/detections/results. */
export interface DetectionResultListResponse {
  items: DetectionResult[];
  count: number;
  total: number;
  limit: number;
  offset: number;
  has_more: boolean;
}

/** Canonical Sigma severity levels accepted by GET /api/v1/detections/rules/sigma. */
export type SigmaRuleLevel =
  | "informational"
  | "low"
  | "medium"
  | "high"
  | "critical";

/** Validated query parameters accepted by GET /api/v1/detections/rules/sigma. */
export interface SigmaRuleCatalogQueryParams {
  level?: SigmaRuleLevel | string;
  status?: string;
  product?: string;
  category?: string;
  service?: string;
  limit?: number;
  offset?: number;
}

/**
 * Sanitized, read-only Sigma rule catalog entry returned by
 * GET /api/v1/detections/rules/sigma (omits source_path and raw YAML).
 */
export interface SigmaRuleCatalogItem {
  rule_id: string;
  title: string;
  description: string;
  author?: string | null;
  status: string;
  level: string;
  severity: number;
  logsource: SigmaLogsourceSpec;
  target_event_types: string[];
  mitre_tactics: string[];
  mitre_techniques: string[];
  tags: string[];
  rule_version: string;
  rule_hash: string;
}

/** Bounded, paginated catalog envelope returned by GET /api/v1/detections/rules/sigma. */
export interface SigmaRuleCatalogListResponse {
  items: SigmaRuleCatalogItem[];
  count: number;
  total: number;
  limit: number;
  offset: number;
  has_more: boolean;
  runtime_enabled: boolean;
  engine_available: boolean;
  catalog_available: boolean;
}

/** Operational status enum returned by GET /api/v1/detections/rules/sigma/status. */
export type SigmaEngineStatusValue =
  | "disabled"
  | "ready"
  | "degraded"
  | "unavailable";

/** Sanitized Sigma rule load diagnostic without internal paths or secrets. */
export interface SigmaDiagnosticIssueSummary {
  source_name: string;
  error_type: string;
  message: string;
}

/**
 * Read-only operational status snapshot returned by
 * GET /api/v1/detections/rules/sigma/status.
 */
export interface SigmaEngineStatusResponse {
  configured: boolean;
  engine_available: boolean;
  catalog_available: boolean;
  runtime_enabled: boolean;
  status: SigmaEngineStatusValue | (string & {});
  loaded_rules_count: number;
  invalid_rules_count: number;
  http_ingestion_hook_active: boolean;
  kafka_ingestion_hook_active: boolean;
  diagnostics: SigmaDiagnosticIssueSummary[];
  diagnostic_message?: string | null;
  checked_at: string;
}

/** Grouped safe display projection of a validated `EventFeatures` snapshot namespace. */
export interface SafeFeatureSnapshotGroup {
  namespace: EventFeatureNamespace;
  label: string;
  entries: SafeFeatureSnapshotEntry[];
}

// ---------------------------------------------------------------------------
// Phase 3 / Week 8 — Threat Intelligence, IOCs & MITRE ATT&CK Contracts (Day 50-51)
// ---------------------------------------------------------------------------

/** Validated query parameters accepted by mounted `GET /api/v1/events/enrichments`. */
export interface EventEnrichmentListQueryParams {
  limit?: number;
  offset?: number;
  enrichment_status?: CanonicalEnrichmentStatus | string;
  provider?: string;
  sort_order?: "asc" | "desc";
}

/** Normalized record returned by mounted `GET /api/v1/events/enrichments`. */
export interface EventEnrichmentRecord {
  enrichment_id: string;
  event_id: string;
  ingestion_id: string;
  provider: string;
  provider_version: string;
  enrichment_status: EnrichmentStatus | string;
  live_lookup_performed: boolean;
  observable_count: number;
  observables: EventObservableEnrichment[];
  context?: EventEnrichmentContextSections | null;
  provenance?: EventEnrichmentProvenance | null;
  warnings: string[];
  errors: string[];
  attempt_count: number;
  enriched_at?: string | null;
  created_at: string;
  updated_at?: string | null;
}

/** Paginated list result normalized from mounted `GET /api/v1/events/enrichments`. */
export interface EventEnrichmentListResult {
  items: EventEnrichmentRecord[];
  count: number;
  total: number;
  limit: number;
  offset: number;
  has_more: boolean;
}

/**
 * Operational / ingestion states for Week 8 Knowledge & TI Sources.
 * @provisional Pending DJ/Pranjal Week 8 `/api/v1/threat-intelligence/sources` backend endpoint.
 */
export type KnowledgeSourceIngestionStatus =
  | "idle"
  | "ingesting"
  | "synced"
  | "healthy"
  | "degraded"
  | "failed"
  | "disabled"
  | "unconfigured"
  | (string & {});

/**
 * Normalized external provenance metadata for a Threat Intelligence IOC record.
 * Aligned with backend `IOCSourceProvenance`.
 */
export interface ThreatIntelIocProvenanceRecord {
  source_id: string;
  source_name: string;
  source_category?: string | null;
  trust_tier?: string | null;
  feed_batch_id?: string | null;
  external_record_id?: string | null;
  reference_url?: string | null;
  unsafe_url_blocked?: boolean;
  ingested_at?: string | null;
  evidence_hash?: string | null;
}

/** Validation audit issue attached by backend IOC canonicalization (`ValidationIssue`). */
export interface ThreatIntelValidationWarning {
  category?: string | null;
  field?: string | null;
  message: string;
  severity?: string | null;
}

/**
 * Metadata and ingestion status for a configured Threat Intelligence / Knowledge source.
 * Counts and timestamps remain nullable so UI never fabricates metrics.
 * Aligned with backend `ThreatIntelSourceStatusDTO` & `ThreatIntelSourceMetadata`.
 * @provisional Route path pending DJ/Pranjal Week 8 backend mount.
 */
export interface ThreatIntelSourceRecord {
  source_id: string;
  name: string;
  source_type: string;
  trust_tier?: string | null;
  trust_level?: string | null;
  data_format?: string | null;
  operational_status?: string | null;
  ingestion_status: KnowledgeSourceIngestionStatus;
  configured_by_default?: boolean | null;
  live_network_required?: boolean | null;
  enabled?: boolean | null;
  is_live?: boolean | null;
  is_mock?: boolean | null;
  supported_ioc_types?: ThreatIntelIocType[];
  provenance?: string | null;
  last_successful_ingestion_at?: string | null;
  last_attempt_at?: string | null;
  ioc_count?: number | null;
  validation_failure_count?: number | null;
  validation_errors?: string[];
  error_message?: string | null;
  retry_status?: string | null;
  next_retry_at?: string | null;
  source_version?: string | null;
  source_url?: string | null;
  unsafe_url_blocked?: boolean;
  description?: string | null;
}

/** Query parameters for provisional `GET /api/v1/threat-intelligence/sources`. */
export interface ThreatIntelSourcesQueryParams {
  limit?: number;
  offset?: number;
}

/**
 * Paginated response envelope returned by provisional `/api/v1/threat-intelligence/sources`.
 * `supported: false` when backend returns HTTP 404/501 (not yet mounted).
 * @provisional Pending DJ/Pranjal Week 8 backend implementation.
 */
export interface ThreatIntelSourcesResult {
  supported: boolean;
  items: ThreatIntelSourceRecord[];
  count: number;
  total: number;
  limit: number;
  offset: number;
  has_more: boolean;
  generated_at?: string | null;
  ti_enabled?: boolean | null;
  ti_feed_ingestion_enabled?: boolean | null;
  ti_persistence_enabled?: boolean | null;
}

/** Canonical IOC types aligned 1:1 with reconciled backend `IOCTypeEnum`. */
export type ThreatIntelIocType =
  | "ip"
  | "domain"
  | "url"
  | "file_hash"
  | "email"
  | "cve";

/** Reputation verdicts supported for IOC & observable records (`ObservableVerdictEnum`). */
export type ThreatIntelVerdict = "unknown" | "benign" | "suspicious" | "malicious";

/** Supported sort fields for provisional Week 8 IOC query endpoints. */
export type ThreatIntelIocSortField =
  | "last_seen"
  | "first_seen"
  | "confidence"
  | "canonical_value"
  | "severity"
  | "created_at";

/** Validated query parameters planned for provisional `GET /api/v1/threat-intelligence/iocs`. */
export interface ThreatIntelIocQueryParams {
  ioc_type?: ThreatIntelIocType | ThreatIndicatorType | "ipv4" | "ipv6" | string;
  source?: string;
  source_id?: string;
  verdict?: ThreatIntelVerdict | string;
  mitre_technique?: string;
  search?: string;
  exclude_expired?: boolean;
  exclude_revoked?: boolean;
  exclude_untrusted?: boolean;
  sort_by?: ThreatIntelIocSortField;
  sort_order?: "asc" | "desc";
  limit?: number;
  offset?: number;
}

/** External or source reference attached to an IOC or MITRE ATT&CK record. */
export interface KnowledgeExternalReference {
  source_name: string;
  reference_id?: string | null;
  reference_url?: string | null;
  unsafe_url_blocked?: boolean;
}

/**
 * Normalized Week 8 IOC / indicator record aligned with backend `CanonicalIOCRecord` / `IOCDetailDTO`.
 * Confidence stays strictly `null` unless supplied as finite `[0.0, 1.0]` with evidence.
 * @provisional Route path pending DJ/Pranjal Week 8 backend mount.
 */
export interface ThreatIntelIocRecord {
  ioc_id: string;
  ioc_type: ThreatIntelIocType;
  canonical_value: string;
  original_value?: string | null;
  original_values: string[];
  source: string;
  source_ids?: string[];
  source_provenance?: string | null;
  provenance: ThreatIntelIocProvenanceRecord[];
  verdict?: ThreatIntelVerdict | null;
  confidence?: number | null;
  severity?: number | null;
  classification?: string | null;
  first_seen?: string | null;
  last_seen?: string | null;
  expires_at?: string | null;
  is_expired?: boolean | null;
  revoked?: boolean | null;
  is_private_or_reserved?: boolean | null;
  reserved_guard_applied?: boolean;
  is_untrusted_data?: boolean | null;
  is_operational_eligible?: boolean | null;
  operational_status_reason?: string | null;
  is_synthetic_fixture?: boolean;
  validation_state?: string | null;
  validation_warnings: ThreatIntelValidationWarning[];
  mitre_tactics: string[];
  mitre_techniques: string[];
  related_knowledge_document_ids?: string[];
  tags: string[];
  description?: string | null;
  evidence_summary?: string | null;
  external_references: KnowledgeExternalReference[];
  is_mock?: boolean | null;
  created_at?: string | null;
  updated_at?: string | null;
}

/** Paginated response returned by provisional `GET /api/v1/threat-intelligence/iocs`. */
export interface ThreatIntelIocListResult {
  supported: boolean;
  items: ThreatIntelIocRecord[];
  count: number;
  total: number;
  limit: number;
  offset: number;
  has_more: boolean;
}

/** Single IOC detail result returned by provisional `GET /api/v1/threat-intelligence/iocs/{ioc_id}`. */
export interface ThreatIntelIocDetailResult {
  supported: boolean;
  ioc: ThreatIntelIocRecord | null;
}

/** External reference link entry for a MITRE ATT&CK tactic or technique. */
export interface MitreExternalReference {
  source_name: string;
  external_id?: string | null;
  url?: string | null;
  unsafe_url_blocked?: boolean;
}

/** Related IOC reference returned explicitly by the backend MITRE API (never fabricated client-side). */
export interface MitreRelatedIocRef {
  ioc_id?: string | null;
  ioc_type: ThreatIntelIocType;
  canonical_value: string;
  source?: string | null;
  confidence?: number | null;
}

/**
 * Canonical MITRE ATT&CK tactic record aligned with backend `MitreTacticDisplayDTO`.
 * @provisional Route path pending DJ/Pranjal Week 8 backend mount.
 */
export interface MitreAttackTacticRecord {
  tactic_id: string;
  short_name?: string | null;
  shortname?: string | null;
  name: string;
  description?: string | null;
  technique_count?: number | null;
  source_version?: string | null;
  external_references: MitreExternalReference[];
}

/**
 * Canonical MITRE ATT&CK technique / sub-technique record aligned with backend `MitreTechniqueDisplayDTO`.
 * @provisional Route path pending DJ/Pranjal Week 8 backend mount.
 */
export interface MitreAttackTechniqueRecord {
  technique_id: string;
  sub_technique_id?: string | null;
  subtechnique_id?: string | null;
  parent_technique_id?: string | null;
  is_subtechnique?: boolean;
  name: string;
  description?: string | null;
  tactics: string[];
  tactic_names?: string[];
  platforms: string[];
  data_sources: string[];
  source_version?: string | null;
  deprecated: boolean | null;
  revoked: boolean | null;
  source_id?: string | null;
  source_provenance?: string | null;
  is_untrusted_data: boolean | null;
  external_references: MitreExternalReference[];
  related_ioc_count?: number | null;
  related_ioc_ids: string[];
  related_iocs: MitreRelatedIocRef[];
  related_ti_references: string[];
}

/** Query filters planned for provisional `GET /api/v1/mitre/techniques`. */
export interface MitreTechniqueQueryParams {
  tactic?: string;
  technique_id?: string;
  sub_technique_id?: string;
  subtechnique_id?: string;
  search?: string;
  include_subtechniques?: boolean;
  include_deprecated?: boolean;
  exclude_revoked?: boolean;
  source_version?: string;
  limit?: number;
  offset?: number;
}

/** Response envelope returned by provisional `GET /api/v1/mitre/tactics`. */
export interface MitreTacticsListResult {
  supported: boolean;
  items: MitreAttackTacticRecord[];
  count: number;
  total: number;
  source_version?: string | null;
}

/** Paginated response envelope returned by provisional `GET /api/v1/mitre/techniques`. */
export interface MitreTechniquesListResult {
  supported: boolean;
  items: MitreAttackTechniqueRecord[];
  count: number;
  total: number;
  limit: number;
  offset: number;
  has_more: boolean;
  source_version?: string | null;
}

/** Detail response returned by provisional `GET /api/v1/mitre/techniques/{technique_id}`. */
export interface MitreTechniqueDetailResult {
  supported: boolean;
  technique: MitreAttackTechniqueRecord | null;
}

/**
 * Knowledge / Qdrant RAG collection status aligned with backend `KnowledgeCollectionStatus`.
 * @provisional Pending DJ Week 8 `/api/v1/knowledge/status` backend endpoint freeze.
 */
export type RagRetrievalStatus =
  | "success"
  | "partial"
  | "empty"
  | "disabled"
  | "unconfigured"
  | "invalid_query"
  | "timeout"
  | "unavailable"
  | "error";

/** Canonical Ollama / Embedding Provider diagnostic UI states (read-only). */
export type OllamaDiagnosticUiState =
  | "AVAILABLE"
  | "UNAVAILABLE"
  | "MODEL_NOT_FOUND"
  | "DIMENSION_MISMATCH"
  | "NOT_CONFIGURED"
  | "NOT_MEASURED";

/** Backend `OllamaRuntimeStatusEnum` (`backend/app/knowledge/embeddings.py`). */
export type OllamaRuntimeStatus =
  | "reachable"
  | "timeout"
  | "unavailable"
  | "invalid_url"
  | "malformed_response";

/** Backend `EmbeddingCompatibilityStatusEnum` (`backend/app/knowledge/embeddings.py`). */
export type EmbeddingCompatibilityStatus =
  | "disabled"
  | "unconfigured"
  | "configured_unprobed"
  | "compatible"
  | "model_unavailable"
  | "dimension_mismatch"
  | "timeout"
  | "unavailable"
  | "error";

/** Optional backend-supplied Ollama runtime diagnostic telemetry (never fabricated client-side). */
export interface OllamaRuntimeDiagnosticsRecord {
  status?: OllamaRuntimeStatus | string | null;
  reachable?: boolean | null;
  configured_model?: string | null;
  available_models?: string[];
  model_present?: boolean | null;
  checked_at?: string | null;
  error_code?: string | null;
  message?: string | null;
  verified_via_live_probe?: boolean | null;
}

/** Optional backend-supplied embedding dimension/provider compatibility telemetry. */
export interface EmbeddingCompatibilityDiagnosticsRecord {
  status?: EmbeddingCompatibilityStatus | string | null;
  provider?: string | null;
  model?: string | null;
  expected_dimension?: number | null;
  actual_dimension?: number | null;
  observed_dimension?: number | null;
  compatible?: boolean | null;
  diagnostic_code?: string | null;
  message?: string | null;
  checked_at?: string | null;
  verified_via_live_probe?: boolean | null;
  declared_context_window_tokens?: number | null;
  model_context_window_tokens?: number | null;
  runtime_num_ctx_tokens?: number | null;
  configured_num_ctx_tokens?: number | null;
  effective_context_window_tokens?: number | null;
  malformed_context_telemetry?: boolean;
}

export interface KnowledgeCollectionStatusRecord {
  collection_name: string;
  exists: boolean;
  created: boolean;
  vector_size: number;
  distance: "cosine" | "dot" | "euclid" | string;
  points_count?: number | null;
  collection_version?: string | null;
  checked_at?: string | null;
  knowledge_rag_enabled?: boolean | null;
  embedding_provider?: string | null;
}

/** Typed chunk-level context-window and truncation metadata aligned with backend `RetrievalChunkContextMetadata`. */
export interface RetrievalChunkContextMetadataRecord {
  source_id: string;
  document_id: string;
  chunk_id: string;
  chunk_index: number;
  total_chunks: number;
  configured_chunk_size_chars?: number | null;
  configured_chunk_overlap_chars?: number | null;
  actual_chunk_chars: number;
  char_start?: number | null;
  char_end?: number | null;
  measured_token_count?: number | null;
  token_count_status: "verified" | "unavailable";
  model_context_window_tokens?: number | null;
  runtime_num_ctx_tokens?: number | null;
  context_window_status: "verified" | "unavailable";
  document_chunked: boolean;
  model_context_truncated: boolean | null;
  tail_outside_embedding_context: boolean | null;
  retrieval_result_truncated: boolean;
  ui_display_truncated?: boolean | null;
  context_metadata_status: "verified" | "partial" | "unavailable";
}

/** @provisional Knowledge retrieved chunk DTO aligned with backend `RAGRetrievedChunk`. */
export interface RagRetrievedChunkRecord {
  chunk_id: string;
  document_id: string;
  score: number;
  text: string;
  source_id: string | null;
  external_id?: string | null;
  title: string;
  domain: string;
  source_uri?: string | null;
  curated_source_uri?: string | null;
  unsafe_url_blocked?: boolean;
  tenant_id?: string | null;
  collection_version?: string | null;
  chunk_index: number;
  total_chunks: number;
  mitre_tactics: string[];
  mitre_techniques: string[];
  ioc_refs: string[];
  tags: string[];
  collected_at: string | null;
  source_version?: string | null;
  is_expired: boolean | null;
  revoked: boolean | null;
  is_untrusted_data: boolean | null;
  is_operational_eligible?: boolean | null;
  operational_status_reason?: string | null;
  ioc_type?: string | null;
  verdict?: string | null;
  provenance_gaps?: string[];
  context_metadata?: RetrievalChunkContextMetadataRecord | null;
}

/** Per-domain retrieval status/failure summary when returned by multi-domain backend retrieval. */
export interface RagPerDomainDiagnosticRecord {
  domain: KnowledgeDomain | string;
  status: RagRetrievalStatus | string;
  result_count?: number | null;
  diagnostic_code?: string | null;
  message?: string | null;
  truncated?: boolean | null;
  collection_name?: string | null;
  collection_version?: string | null;
}

/** @provisional Knowledge retrieval result DTO aligned with backend `RAGRetrievalResult`. */
export interface RagRetrievalResultRecord {
  status: RagRetrievalStatus;
  collection_name?: string | null;
  query_length: number;
  top_k_requested: number;
  result_count: number;
  results: RagRetrievedChunkRecord[];
  embedding_provider?: string | null;
  embedding_model?: string | null;
  error_message?: string | null;
  diagnostic_code?: string | null;
  diagnostic_message?: string | null;
  truncated?: boolean | null;
  retrieval_truncated?: boolean | null;
  context_truncated?: boolean | null;
  total_context_chars?: number | null;
  context_budget?: RagContextBudgetMetadata | null;
  rejected_count?: number | null;
  requested_domains?: string[] | null;
  domain_counts?: Record<string, number>;
  per_domain_diagnostics?: RagPerDomainDiagnosticRecord[];
  count?: number | null;
  total?: number | null;
  limit?: number | null;
  offset?: number | null;
  has_more?: boolean | null;
  duration_ms?: number | null;
  schema_version?: string | null;
}

/**
 * Bounded metadata filters aligned 1:1 with backend `RAGMetadataFilter` (`contracts.py`, `extra="forbid"`).
 * Single-domain queries emit `filters.domain`; multi-domain queries (>= 2 domains) emit `filters.domains`.
 */
export interface RagMetadataFilterPayload {
  domain?: KnowledgeDomain | null;
  domains?: KnowledgeDomain[] | null;
  source_id?: string | null;
  tenant_id?: string | null;
  document_id?: string | null;
  mitre_technique?: string | null;
  mitre_tactic?: string | null;
  ioc_ref?: string | null;
  ioc_type?: ThreatIntelIocType | string | null;
  verdict?: ThreatIntelVerdict | string | null;
  exclude_expired?: boolean;
  exclude_revoked?: boolean;
  exclude_untrusted?: boolean;
}

/**
 * Bounded semantic retrieval query contract aligned 1:1 with backend `RAGQueryRequest`
 * (`backend/app/knowledge/contracts.py`, `extra="forbid"`).
 * @provisional Pending DJ Week 9 `/api/v1/knowledge/retrieve` route mount.
 */
export interface RagQueryRequestPayload {
  query: string;
  top_k?: number;
  min_score?: number | null;
  filters?: RagMetadataFilterPayload | null;
  timeout_seconds?: number | null;
}

/**
 * Response envelope returned by `queryKnowledgeRetrieveProvisional` (`POST /api/v1/knowledge/retrieve`).
 * @provisional Pending DJ Week 9 `/api/v1/knowledge/retrieve` route mount.
 */
export interface RagRetrievalResponse {
  supported: boolean;
  result: RagRetrievalResultRecord | null;
  httpStatus?: number;
  errorCode?: string | null;
  correlationId?: string | null;
  retryAfterSeconds?: number | null;
}

/** Read-only Qdrant diagnostics states aligned with backend `KnowledgeDiagnosticsStateEnum`. */
export type KnowledgeDiagnosticsState =
  | "disabled"
  | "unconfigured"
  | "healthy"
  | "missing"
  | "mismatch"
  | "timeout"
  | "unavailable";

/** Knowledge domains aligned with backend `KnowledgeDomainEnum`. */
export type KnowledgeDomain =
  | "threat_playbook"
  | "mitre_attack"
  | "ioc_context"
  | "incident_postmortem"
  | "detection_guidance"
  | "vendor_advisory";

/**
 * Sanitized read-only collection diagnostics snapshot aligned with `KnowledgeCollectionDiagnostics`.
 * @provisional Pending DJ Week 8 `/api/v1/knowledge/status` backend route mount.
 */
export interface KnowledgeCollectionDiagnosticsRecord {
  state: KnowledgeDiagnosticsState;
  diagnostic_code: string;
  rag_enabled: boolean | null;
  collection_name: string;
  exists: boolean | null;
  expected_vector_size: number;
  expected_distance: string;
  actual_vector_size?: number | null;
  actual_distance?: string | null;
  points_count?: number | null;
  collection_version?: string | null;
  message: string;
  checked_at?: string | null;
  embedding_provider?: string | null;
}

/**
 * Read-only collections overview aligned with `KnowledgeCollectionsOverview`.
 * @provisional Pending DJ Week 8 `/api/v1/knowledge/status` backend route mount.
 */
export interface KnowledgeCollectionsOverviewRecord {
  state: KnowledgeDiagnosticsState;
  diagnostic_code: string;
  rag_enabled: boolean | null;
  collection_names: string[];
  collection_count: number;
  collections: KnowledgeCollectionDiagnosticsRecord[];
  message: string;
  checked_at?: string | null;
  embedding_provider?: string | null;
  embedding_model?: string | null;
  embedding_status?: string | null;
  embedding_diagnostic_code?: string | null;
  embedding_dimension?: number | null;
  verified_via_live_probe?: boolean | null;
  ollama_runtime?: OllamaRuntimeDiagnosticsRecord | null;
  embedding_compatibility?: EmbeddingCompatibilityDiagnosticsRecord | null;
}

/** Result envelope returned by provisional `GET /api/v1/knowledge/status`. */
export interface KnowledgeStatusResult {
  supported: boolean;
  overview: KnowledgeCollectionsOverviewRecord | null;
}

/** Supported sort fields for provisional `GET /api/v1/knowledge/documents`. */
export type KnowledgeDocumentSortField =
  | "collected_at"
  | "ingested_at"
  | "title"
  | "domain"
  | "total_chunks";

/** Validated query parameters planned for provisional `GET /api/v1/knowledge/documents`. */
export interface KnowledgeDocumentQueryParams {
  domain?: KnowledgeDomain | string;
  source_id?: string;
  tenant_id?: string;
  mitre_technique?: string;
  mitre_tactic?: string;
  ioc_ref?: string;
  search?: string;
  exclude_expired?: boolean;
  exclude_revoked?: boolean;
  exclude_untrusted?: boolean;
  sort_by?: KnowledgeDocumentSortField | string;
  sort_order?: "asc" | "desc";
  limit?: number;
  offset?: number;
}

/**
 * Unified chunk view item supporting both retrieved RAG excerpts (`RAGRetrievedChunk`)
 * and SQL-to-Qdrant reconciliation summaries (`KnowledgeChunkReconciliationRecord`).
 * @provisional Pending DJ/Pranjal `/api/v1/knowledge/documents*` route mount.
 */
export interface KnowledgeDocumentChunkItem {
  chunk_id: string;
  document_id: string;
  chunk_index: number;
  score?: number | null;
  text?: string | null;
  source_id?: string | null;
  external_id?: string | null;
  title?: string | null;
  domain?: string | null;
  source_uri?: string | null;
  curated_source_uri?: string | null;
  unsafe_url_blocked?: boolean;
  total_chunks?: number | null;
  mitre_tactics: string[];
  mitre_techniques: string[];
  ioc_refs: string[];
  tags: string[];
  collected_at?: string | null;
  source_version?: string | null;
  char_start?: number | null;
  char_end?: number | null;
  chunk_sha256?: string | null;
  qdrant_collection?: string | null;
  collection_version?: string | null;
  embedding_provider?: string | null;
  embedding_model?: string | null;
  vector_size?: number | null;
  qdrant_sync_status?: string | null;
  is_expired: boolean | null;
  revoked: boolean | null;
  is_untrusted_data: boolean | null;
  is_operational_eligible?: boolean | null;
  operational_status_reason?: string | null;
  ioc_type?: string | null;
  verdict?: string | null;
  provenance_gaps?: string[];
  context_metadata?: RetrievalChunkContextMetadataRecord | null;
}

/**
 * Normalized knowledge document / curated advisory record aligned with `KnowledgeDocumentInput`,
 * `CuratedThreatPlaybookRecord`, `KnowledgeDocumentReadDTO`, and `knowledge_documents` Day 53 frozen schema.
 * @provisional Pending DJ/Pranjal `/api/v1/knowledge/documents*` route mount.
 */
export interface KnowledgeDocumentRecord {
  document_id: string;
  tenant_id?: string | null;
  source_id: string;
  source_name?: string | null;
  external_id?: string | null;
  title: string;
  domain: KnowledgeDomain | string;
  source_uri?: string | null;
  curated_source_uri?: string | null;
  unsafe_url_blocked?: boolean;
  source_version?: string | null;
  collection_name?: string | null;
  collection_version?: string | null;
  content_sha256?: string | null;
  total_chunks?: number | null;
  mitre_tactics: string[];
  mitre_techniques: string[];
  ioc_refs: string[];
  tags: string[];
  summary?: string | null;
  provenance?: string | null;
  tlp_marking?: string | null;
  license_info?: string | null;
  collected_at?: string | null;
  ingested_at?: string | null;
  is_expired: boolean | null;
  revoked: boolean | null;
  is_untrusted_data: boolean | null;
  is_operational_eligible?: boolean | null;
  operational_status_reason?: string | null;
  chunks: KnowledgeDocumentChunkItem[];
  external_references: KnowledgeExternalReference[];
}

/** Paginated list response returned by provisional `GET /api/v1/knowledge/documents`. */
export interface KnowledgeDocumentsListResult {
  supported: boolean;
  items: KnowledgeDocumentRecord[];
  count: number;
  total: number;
  limit: number;
  offset: number;
  has_more: boolean;
  truncated?: boolean;
  diagnostic_code?: string | null;
  diagnostic_message?: string | null;
}

/** Single knowledge document detail response from provisional `GET /api/v1/knowledge/documents/{document_id}`. */
export interface KnowledgeDocumentDetailResult {
  supported: boolean;
  document: KnowledgeDocumentRecord | null;
}

// ---------------------------------------------------------------------------
// Phase 4 — AI & LLM Foundation Contracts (Week 12, Days 78–81)
// Aligned with backend/app/llm/{schemas.py,contracts.py,structured_output.py,rag_boundary.py}
// ---------------------------------------------------------------------------

/** Sanitized error metadata returned by local LLM runtime services. */
export interface LlmErrorInfo {
  category: string;
  message: string;
  retryable: boolean;
}

/** Sanitized local model capability and context metadata returned by backend inspection. */
export interface LlmModelMetadata {
  model_name: string;
  family: string | null;
  format: string | null;
  parameter_size: string | null;
  quantization_level: string | null;
  context_length: number | null;
  embedding_length: number | null;
  capabilities: string[];
  supports_completion: boolean | null;
  is_embedding_only: boolean;
}

/** Declared capabilities supported by the configured backend LLM adapter. */
export interface LlmProviderCapabilities {
  supports_chat: boolean;
  supports_json_mode: boolean;
  supports_structured_output: boolean;
  supports_streaming: boolean;
  supports_system_messages: boolean;
  supported_response_formats: string[];
  max_context_tokens: number | null;
}

export type LlmContextWindowSource =
  | "unconfigured"
  | "configured_num_ctx"
  | "model_metadata"
  | "requested"
  | "reconciled";

export type LlmConsumptionMeasurementSource =
  | "unmeasured"
  | "estimated_char_heuristic"
  | "provider_reported_usage";

/**
 * Sanitized runtime context-window telemetry attached to `LLMProviderStatusResponse`
 * (`backend/app/llm/schemas.py:LLMRuntimeContextTelemetry`).
 */
export interface LlmRuntimeContextTelemetry {
  configured_num_ctx_tokens: number | null;
  declared_model_context_tokens: number | null;
  requested_context_tokens: number | null;
  effective_context_window_tokens: number | null;
  context_window_source: LlmContextWindowSource;
  max_input_message_chars: number | null;
  max_messages_per_request: number | null;
  max_output_tokens: number | null;
  max_response_bytes: number | null;
  rag_default_max_context_chunks: number | null;
  rag_default_max_context_chars: number | null;
  rag_max_context_chars_limit: number | null;
  timeout_seconds: number | null;
  metadata_available: boolean;
  inference_verified: boolean;
  estimated_consumption_tokens: number | null;
  measured_consumption_tokens: number | null;
  consumption_measurement_source: LlmConsumptionMeasurementSource;
  context_consumption_verified: false;
}

/** Full Phase 4 Day 78–92 provider operational readiness snapshot (`GET /api/v1/llm/status`). */
export interface LlmProviderStatusSnapshot {
  enabled: boolean;
  configured: boolean;
  provider: string;
  model: string | null;
  base_url: string | null;
  status: AiProviderOperationalState;
  available: boolean;
  provider_available: boolean | null;
  model_available: boolean | null;
  model_supports_completion: boolean | null;
  inference_verified: boolean | null;
  runtime_context_tokens: number | null;
  declared_context_tokens: number | null;
  context_telemetry?: LlmRuntimeContextTelemetry | null;
  model_metadata: LlmModelMetadata | null;
  timeout_seconds: number | null;
  max_tokens: number | null;
  temperature: number | null;
  capabilities: LlmProviderCapabilities | null;
  error: LlmErrorInfo | null;
  checked_at: string | null;
}

/** UI display operational taxonomy separating missing models, metadata-only readiness, and unsupported capabilities. */
export type LlmProviderDisplayState =
  | AiProviderOperationalState
  | "model_not_found"
  | "metadata_available"
  | "live_inference_verified"
  | "unsupported_capability";

/** Envelope separating unsupported endpoints (`404`/`501`) from structured provider snapshots. */
export interface LlmProviderStatusFetchResult {
  supported: boolean;
  httpStatus: number;
  data?: LlmProviderStatusSnapshot;
}

/** Explicit bounded analysis task allowed on structured LLM foundation requests. */
export type LlmAnalysisTask =
  | "event_summary"
  | "triage_explanation"
  | "threat_intel_synthesis";

/** Advisory assessment categories produced by untrusted LLM structured outputs. */
export type LlmAssessment =
  | "benign_context"
  | "suspicious_activity"
  | "uncertain";

/** Structured output validation outcomes from `backend/app/llm/structured_output.py`. */
export type LlmStructuredOutputStatus =
  | "valid"
  | "valid_uncertain"
  | "rejected"
  | "disabled"
  | "unconfigured"
  | "unavailable"
  | "model_not_found"
  | "timeout"
  | "invalid_json"
  | "missing_required_field"
  | "unexpected_fields"
  | "schema_validation_error"
  | "schema_validation_failed"
  | "semantic_validation_failed"
  | "response_too_large"
  | "unsupported_capability"
  | "provider_error";

/** ATT&CK technique reference emitted in advisory output tied to evidence refs. */
export interface LlmMitreReference {
  technique_id: string;
  technique_name: string;
  supporting_evidence_refs: string[];
}

/** Strict structured output schema matching `LLMSecurityAnalysisOutput`. */
export interface LlmSecurityAnalysisOutput {
  schema_version: string;
  claim_origin: "llm_advisory";
  assessment: LlmAssessment;
  insufficient_evidence: boolean;
  summary: string;
  evidence_refs: string[];
  confidence: number | null;
  mitre_references: LlmMitreReference[];
  uncertainty_reason: string | null;
  recommended_next_step: string | null;
}

/** Token usage accounting reported by an LLM provider when available. */
export interface LlmTokenUsage {
  prompt_tokens: number | null;
  completion_tokens: number | null;
  total_tokens: number | null;
}

/** Bounded request payload for provisional structured-output validation endpoints. */
export interface LlmStructuredGenerationRequestPayload {
  task: LlmAnalysisTask;
  prompt: string;
  model?: string | null;
  max_tokens?: number;
  temperature?: number;
  allowed_evidence_refs?: string[];
  response_schema_name?: string;
}

/** Backend `StructuredFieldIssue` validation failure item. */
export interface LlmStructuredFieldIssue {
  field: string;
  issue_type: string;
  message: string;
}

/** UI citation trust classification preventing client-side alias promotion. */
export type LlmCitationClassification =
  | "canonical_allowlisted"
  | "unresolved_alias_rejected"
  | "unverified_claim";

/** Normalized result for provisional structured LLM verification calls. */
export interface LlmStructuredGenerationResult {
  supported: boolean;
  httpStatus: number;
  ok: boolean;
  status: LlmStructuredOutputStatus;
  semantically_verified: boolean;
  action_authorization_granted?: false;
  parsed_output: LlmSecurityAnalysisOutput | null;
  raw_json_preview: string | null;
  missing_fields: string[];
  unexpected_fields: string[];
  validation_errors: string[];
  validation_error_details?: LlmStructuredFieldIssue[];
  unsafe_directives_detected: string[];
  provider: string | null;
  model: string | null;
  usage: LlmTokenUsage | null;
  finish_reason: string | null;
  latency_ms: number | null;
  response_bytes: number | null;
  context_truncated?: boolean;
  retrieval_truncated?: boolean;
  context_budget?: RagContextBudgetMetadata | null;
  error: LlmErrorInfo | null;
}

/** Read-only retrieval context item aligned with `LLMRagContextChunk` (`rag_boundary.py`). */
export interface LlmRagContextChunk {
  evidence_ref_id: string;
  chunk_id: string;
  document_id: string;
  source_id: string | null;
  external_id: string | null;
  title: string;
  domain: KnowledgeDomain | string;
  source_uri: string | null;
  source_version: string | null;
  tenant_id: string | null;
  chunk_index: number;
  total_chunks: number;
  score: number | null;
  text: string;
  mitre_tactics: string[];
  mitre_techniques: string[];
  ioc_refs: string[];
  collected_at: string | null;
  collection_version: string | null;
  is_operational_eligible: boolean;
  operational_status_reason: string | null;
  is_expired: boolean | null;
  revoked: boolean | null;
  is_untrusted_data: boolean | null;
  treat_as_untrusted_prompt_data: true;
  provenance_gaps: string[];
}

export type RagTokenizerCountSource = "unmeasured" | "estimated_char_heuristic";

/**
 * Bounded context-budget and truncation accounting aligned with backend
 * `RAGContextBudgetMetadata` (`backend/app/llm/rag_boundary.py`).
 */
export interface RagContextBudgetMetadata {
  eligible_chunk_count: number;
  retained_chunk_count: number;
  truncated_chunk_count: number;
  dropped_chunk_count: number;
  raw_eligible_chars: number | null;
  raw_eligible_bytes: number | null;
  retained_raw_chars: number | null;
  retained_raw_bytes: number | null;
  rendered_context_chars: number | null;
  rendered_context_bytes: number | null;
  wrapper_overhead_chars: number | null;
  wrapper_expansion_ratio: number | null;
  estimated_rag_tokens: number | null;
  estimated_prompt_overhead_tokens: number | null;
  chars_per_token_estimate: number | null;
  actual_tokenizer_count: number | null;
  tokenizer_count_source: RagTokenizerCountSource;
  context_consumption_verified: false;
  prompt_overhead_chars: number | null;
  reserved_output_tokens: number | null;
  configured_context_window_tokens: number | null;
  effective_rag_token_budget: number | null;
  effective_rendered_char_budget: number | null;
  effective_rendered_byte_budget: number | null;
  context_window_source: LlmContextWindowSource | null;
  context_budget_status: string | null;
  context_truncated: boolean;
}

/** Read-only RAG context bundle kept visually/structurally separate from LLM output. */
export interface LlmRagContextBundle {
  status: RagRetrievalStatus;
  diagnostic_code: string | null;
  tenant_id: string | null;
  collection_name: string | null;
  requested_domains: Array<KnowledgeDomain | string>;
  chunks: LlmRagContextChunk[];
  allowed_evidence_refs: string[];
  excluded_ineligible_count: number;
  retrieval_truncated: boolean;
  context_truncated: boolean;
  total_context_chars?: number | null;
  context_budget?: RagContextBudgetMetadata | null;
  trust_zone: "untrusted_ti_data";
  error_message: string | null;
}

/**
 * Phase 5 — Multi-Agent System Contracts (Week 17–18, Days 113–123)
 * Reconciled read-only against:
 *   - Pranjal's `backend/app/agents/specialists/contracts.py` (`PROPOSED_SHARED_CONTRACT_V1`)
 *   - DJ's `backend/app/agents/{contracts,lifecycle,registry,integration}.py` and
 *     `origin/feature/dj/day120-123` (`Phase5_HTTP_API_Contract_Proposal.md`, `http_contracts.py`)
 *
 * See `docs/security/contracts/Phase5_Frontend_API_Compatibility.md`.
 * HTTP transport routes and response wrappers remain explicitly marked `@provisional`
 * while Phase 5 backend HTTP routes remain unmounted (`DEFAULT_OPENAPI_PATHS=44`).
 */

/** Canonical Phase 5 security specialist agent identifiers (`SpecialistAgentIdEnum`). */
export type SpecialistAgentId =
  | "agent.security.triage"
  | "agent.security.threat_intel"
  | "agent.security.ioc"
  | "agent.security.log_analysis"
  | "agent.security.threat_hunting"
  | "agent.security.mitre_context";

/** Canonical 1:1 supported task types per specialist agent (`SpecialistTaskTypeEnum`). */
export type SpecialistTaskType =
  | "alert_triage"
  | "threat_intel_investigation"
  | "ioc_investigation"
  | "log_analysis"
  | "threat_hunting"
  | "mitre_context_retrieval";

/** Operational availability state reported by backend for a registered agent. */
export type RegisteredAgentOperationalStatus =
  | "available"
  | "busy"
  | "degraded"
  | "unavailable"
  | "disabled"
  | "unknown";

/** Parent multi-agent investigation execution lifecycle status. */
export type AgentExecutionLifecycleStatus =
  | "pending"
  | "running"
  | "completed"
  | "partial_failure"
  | "failed"
  | "unavailable"
  | "timeout"
  | "cancelled";

/** Specialist task outcome statuses (`SpecialistOutcomeStatusEnum`). */
export type SpecialistOutcomeStatus =
  | "completed"
  | "insufficient_evidence"
  | "unavailable"
  | "rejected"
  | "unsupported_task"
  | "timeout"
  | "error";

/** Evidence sufficiency indicators without fabricated certainty (`EvidenceSufficiencyStatusEnum`). */
export type EvidenceSufficiencyStatus =
  | "sufficient"
  | "partial"
  | "inconclusive"
  | "empty"
  | "unavailable";

/** Shared sanitized specialist error categories (`SpecialistErrorCategoryEnum`). */
export type SpecialistErrorCategory =
  | "unsupported_task"
  | "invalid_input"
  | "tenant_isolation_violation"
  | "unauthorized_action_requested"
  | "forged_ioc_reputation"
  | "invalid_mitre_identifier"
  | "unauthorized_evidence_reference"
  | "invalid_output"
  | "dependency_unavailable"
  | "timeout"
  | "internal_error";

/** Authoritative IOC intelligence status (`IOCIntelligenceStatusEnum`). */
export type SpecialistIocIntelligenceStatus =
  | "confirmed"
  | "inconclusive"
  | "unavailable";

/** High-level frontend classification distinguishing no result, empty, unavailable, failed, and partial completion. */
export type MultiAgentResultClassification =
  | "no_result"
  | "in_progress"
  | "empty_result"
  | "unavailable_agent"
  | "failed_execution"
  | "partial_failure"
  | "completed";

/** Sanitized error payload surfaced by specialists or orchestration (`SpecialistErrorInfo`). */
export interface SpecialistErrorInfo {
  category: SpecialistErrorCategory | string;
  code: string;
  message: string;
  retryable: boolean;
}

/** Heuristic untrusted-input telemetry (`SpecialistUntrustedInputReport`). */
export interface SpecialistUntrustedInputReport {
  scanned_fields_count: number;
  injection_detected: boolean;
  attack_categories: string[];
  secret_redacted: boolean;
  control_or_bidi_stripped: boolean;
  delimiters_neutralized: boolean;
  heuristic_only: true;
  can_guarantee_safety: false;
  treat_as_untrusted_data: true;
}

/** Factual telemetry record directly observed in task input (`ObservedEventRecord`). */
export interface SpecialistObservedEventRecord {
  finding_kind: "observed_event";
  evidence_ref: string;
  event_id: string;
  tenant_id: string | null;
  timestamp: string | null;
  source_type: string | null;
  event_category: string | null;
  event_type: string | null;
  host: string | null;
  source_ip: string | null;
  destination_ip: string | null;
  process: string | null;
  severity: number | null;
  sanitized_summary: string;
}

/** Analytical suspected behavior item requiring human verification (`SuspectedBehaviorHypothesis`). */
export interface SpecialistSuspectedBehaviorItem {
  finding_kind: "suspected_behavior";
  hypothesis_id: string;
  title: string;
  description: string;
  supporting_evidence_refs: string[];
  mitre_technique_ids: string[];
  requires_human_verification: true;
}

/** Canonical IOC finding returned by TI/IOC specialists (`SpecialistIOCFinding`). */
export interface SpecialistIocFindingRecord {
  ioc_type: string;
  canonical_value: string;
  canonical_ioc_id: string;
  classification: string | null;
  verdict: string;
  intelligence_status: SpecialistIocIntelligenceStatus;
  source_ids: string[];
  original_timestamps: string[];
  has_source_conflict: boolean;
  conflict_summary: string | null;
  evidence_refs: string[];
}

/** Authoritative ATT&CK context record returned by MITRE specialist (`SpecialistMitreContextItem`). */
export interface SpecialistMitreContextRecord {
  technique_id: string;
  technique_name: string;
  tactic_ids: string[];
  is_subtechnique: boolean;
  parent_technique_id: string | null;
  source_version: string;
  supporting_evidence_refs: string[];
}

/** Validated specialist task execution result (`SpecialistTaskResponse`). */
export interface SpecialistTaskResultRecord {
  schema_version: string;
  request_id: string;
  investigation_id: string;
  agent_id: SpecialistAgentId;
  task_type: SpecialistTaskType | string;
  tenant_id: string | null;
  status: SpecialistOutcomeStatus;
  evidence_sufficiency: EvidenceSufficiencyStatus;
  advisory_only: true;
  action_authorization_granted: false;
  summary: string | null;
  deterministic_severity: number | null;
  observed_events: SpecialistObservedEventRecord[];
  suspected_behaviors: SpecialistSuspectedBehaviorItem[];
  ioc_findings: SpecialistIocFindingRecord[];
  mitre_context: SpecialistMitreContextRecord[];
  evidence_refs_used: string[];
  untrusted_input_flags: SpecialistUntrustedInputReport | null;
  error: SpecialistErrorInfo | null;
  duration_ms: number | null;
  /** @provisional Optional orchestrator correlation ID when supplied in HTTP serializer. */
  correlation_id?: string | null;
  /** @provisional Optional bounded execution attempt count (`AgentResultEnvelope.attempts`). */
  attempts?: number | null;
  /** @provisional Optional idempotency deduplication flag (`AgentResultEnvelope.deduplicated`). */
  deduplicated?: boolean | null;
}

/**
 * Backend-reported registered agent record.
 * Reconciled with DJ's `RegisteredAgentEntry` (`ceiling_timeout_seconds` -> `max_timeout_seconds`,
 * `operational_status` -> `status`).
 * @provisional Pending DJ's Phase 5 `/api/v1/agents` orchestrator contract freeze.
 */
export interface RegisteredAgentSummary {
  agent_id: SpecialistAgentId | string;
  display_name: string;
  supported_task_type: SpecialistTaskType | string;
  /** @provisional Optional full task-type list aligned with `RegisteredAgentEntry.supported_task_types`. */
  supported_task_types?: string[];
  status: RegisteredAgentOperationalStatus;
  enabled: boolean | null;
  default_timeout_seconds: number | null;
  max_timeout_seconds: number | null;
  advisory_only: true;
  action_authorization_granted: false;
  last_checked_at: string | null;
  diagnostic_message: string | null;
}

/**
 * Envelope returned by provisional `GET /api/v1/agents`.
 * @provisional Pending DJ's Phase 5 backend orchestration endpoint mount.
 */
export interface AgentsRegistryFetchResult {
  supported: boolean;
  httpStatus: number;
  agents: RegisteredAgentSummary[];
  enabled: boolean | null;
  diagnostic_code: string | null;
  message: string | null;
  checked_at: string | null;
  /** @provisional Optional correlation ID echoed from `X-Correlation-ID` or response body. */
  correlation_id?: string | null;
  error: SpecialistErrorInfo | null;
}

/** Deterministic summary of partial failures across specialist agent outputs. */
export interface PartialFailureSummary {
  is_partial_failure: boolean;
  total_specialists: number;
  completed_count: number;
  empty_count: number;
  unavailable_count: number;
  failed_count: number;
  timed_out_count: number;
  rejected_count: number;
  failed_agent_ids: string[];
  unavailable_agent_ids: string[];
  /** Requested specialist agent IDs absent from returned specialist results (incomplete run). */
  missing_agent_ids: string[];
}

/**
 * Bounded multi-agent investigation execution record.
 * External field `investigation_id` maps 1:1 to internal `AgentTaskEnvelope.run_id`.
 * @provisional Pending DJ's Phase 5 `/api/v1/investigations` backend orchestration contract freeze.
 */
export interface MultiAgentInvestigationRecord {
  investigation_id: string;
  request_id: string | null;
  /** @provisional Optional orchestrator correlation ID (`X-Correlation-ID` / `run.correlation_id`). */
  correlation_id?: string | null;
  tenant_id: string | null;
  title: string;
  status: AgentExecutionLifecycleStatus;
  classification: MultiAgentResultClassification;
  advisory_only: true;
  action_authorization_granted: false;
  alert_id: string | null;
  incident_id: string | null;
  requested_agents: string[];
  specialist_results: SpecialistTaskResultRecord[];
  partial_failure: PartialFailureSummary;
  summary: string | null;
  error: SpecialistErrorInfo | null;
  created_at: string | null;
  updated_at: string | null;
  completed_at: string | null;
}

/** Allowed `HuntQueryDTO.event_categories` matching `backend/app/agents/http_contracts.py`. */
export type HuntEventCategory =
  | "process"
  | "network"
  | "file"
  | "registry"
  | "auth"
  | "alert"
  | "unknown";

/** Allowed canonical Phase 3/5 IOC types matching `IOCTypeEnum`. */
export type InvestigationIocType =
  | "ip"
  | "domain"
  | "url"
  | "file_hash"
  | "cve"
  | "email";

/** Structured IOC entry matching `ThreatIntelSpecialist` (`payload.iocs[]`). */
export interface InvestigationIocInput {
  ioc_type: InvestigationIocType;
  value: string;
}

/**
 * Bounded structured security event entry matching `log_hunt_mitre.py` (`payload.events[]`).
 * Never includes client-controlled `tenant_id`.
 */
export interface InvestigationEventInput {
  event_id?: string;
  event_category?: HuntEventCategory;
  event_type?: string;
  host?: string;
  source_ip?: string;
  process?: string;
  severity?: number;
  timestamp?: string;
  message?: string;
  command_line?: string;
  source_type?: string;
}

/**
 * Structured threat-hunting query aligned 1:1 with backend `HuntQueryDTO`
 * (`backend/app/agents/http_contracts.py`, `SEC-124-01`).
 */
export interface HuntQueryInput {
  max_events?: number;
  event_categories?: HuntEventCategory[];
  source_ip?: string | null;
  host?: string | null;
  process?: string | null;
  mitre_technique_ids?: string[] | null;
  min_severity?: number | null;
  start_time?: string | null;
  end_time?: string | null;
}

/**
 * Bounded structured detection entry matching `log_hunt_mitre.py` (`payload.detections[]`).
 * Never includes client-controlled `tenant_id`.
 */
export interface InvestigationDetectionInput {
  detection_id?: string;
  rule_id?: string;
  status?: string;
  summary?: string;
  mitre_techniques?: string[];
  evidence_event_ids?: string[];
}

/**
 * Allowlisted structured investigation payload aligned with `InvestigationPayloadDTO`
 * (`extra="forbid"`, `SEC-120-PAYLOAD-01`).
 */
export interface InvestigationPayloadInput {
  iocs?: InvestigationIocInput[];
  events?: InvestigationEventInput[];
  detections?: InvestigationDetectionInput[];
  technique_ids?: string[];
  tactic_ids?: string[];
  hunt_query?: HuntQueryInput | null;
}

/**
 * Bounded multi-agent investigation submission payload (client -> backend).
 * Never carries client-controlled tenant headers or containment/action directives.
 * @provisional Pending DJ's Phase 5 orchestrator API freeze.
 */
export interface MultiAgentInvestigationTaskSubmission {
  title: string;
  summary: string;
  target_agents: SpecialistAgentId[];
  task_type?: SpecialistTaskType;
  alert_id?: string | null;
  incident_id?: string | null;
  evidence_refs?: string[];
  /** Strictly > 0.1 and <= 45.0 seconds to match Pranjal's `SpecialistTaskRequest.timeout_seconds`. */
  timeout_seconds?: number | null;
  /** @provisional Optional bounded ASCII idempotency key aligned with `AgentTaskEnvelope.idempotency_key`. */
  idempotency_key?: string | null;
  /** Optional typed structured payload (`InvestigationPayloadDTO`). Omitted when empty. */
  payload?: InvestigationPayloadInput;
}

/**
 * Result envelope for provisional `GET /api/v1/investigations`.
 * @provisional Pagination wrapper (`items`/`total`/`limit`/`offset`/`has_more`) pending freeze.
 */
export interface MultiAgentInvestigationsListResult {
  supported: boolean;
  httpStatus: number;
  items: MultiAgentInvestigationRecord[];
  count: number;
  total: number | null;
  /** @provisional Optional pagination limit echoed by backend when mounted. */
  limit?: number | null;
  /** @provisional Optional pagination offset echoed by backend when mounted. */
  offset?: number | null;
  /** @provisional Optional pagination continuation flag echoed by backend when mounted. */
  has_more?: boolean | null;
  /** @provisional Optional correlation ID echoed from backend. */
  correlation_id?: string | null;
  error: SpecialistErrorInfo | null;
}

/**
 * Result envelope for provisional `GET /api/v1/investigations/{investigation_id}`.
 * @provisional Pending DJ's Phase 5 backend router mount.
 */
export interface MultiAgentInvestigationDetailResult {
  supported: boolean;
  httpStatus: number;
  investigation: MultiAgentInvestigationRecord | null;
  /** @provisional Optional correlation ID echoed from backend. */
  correlation_id?: string | null;
  error: SpecialistErrorInfo | null;
}

/**
 * Result envelope for provisional `POST /api/v1/investigations`.
 * @provisional `200` synchronous (`completed`/`insufficient_evidence`/`partial_failure`);
 *   `202` reserved strictly for future async queue ADR; `207` rejected alternative.
 */
export interface MultiAgentInvestigationSubmitResult {
  supported: boolean;
  httpStatus: number;
  ok: boolean;
  investigation: MultiAgentInvestigationRecord | null;
  validation_errors: string[];
  /** @provisional True only when backend explicitly responds HTTP 202 (future async mode). */
  accepted_async?: boolean;
  /** @provisional Optional correlation ID echoed from backend header or JSON body. */
  correlation_id?: string | null;
  error: SpecialistErrorInfo | null;
}

/** Explicit disposition for HTTP 200 / 202 / 207 investigation response semantics. */
export type InvestigationHttpStatusDisposition =
  | "sync_outcome"
  | "async_accepted_provisional"
  | "unsupported_multi_status"
  | "unexpected_status";
