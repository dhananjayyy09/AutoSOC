import {
  classifyApiFailure,
  classifyContextualApiFailure,
  isAbortError,
  isNetworkError,
  resolveAsyncUiViewState,
  resolveHttpConflictMessage,
  type ClassifiedApiError,
} from "@/hooks/error-classification";
import type {
  AiProviderOperationalState,
  AiProviderStatus,
  AiProviderStatusResult,
  Alert,
  AlertDetailResponse,
  AlertLifecycleHistoryEntry,
  AlertLifecycleStatus,
  AlertLinkedEventSummary,
  AlertListResponse,
  AlertQueryParams,
  AlertResponse,
  AlertSortField,
  AlertStatus,
  AlertStatusUpdateRequest,
  ApiErrorContext,
  ApiFailureCategory,
  AuthRole,
  AuthUser,
  BackendValidationErrorItem,
  DetectionEvaluationRequest,
  DetectionEvaluationResponse,
  DetectionEvidenceRef,
  DetectionLifecycleHistoryEntry,
  DetectionLifecycleHistoryQueryParams,
  DetectionLifecycleHistoryResponse,
  DetectionLifecycleStatus,
  DetectionListResponse,
  DetectionQueryParams,
  DetectionResponse,
  DetectionResult,
  DetectionResultListResponse,
  DetectionResultQueryParams,
  DetectionResultSortField,
  DetectionRuleErrorSummary,
  DetectionRuleListResponse,
  DetectionRuleSummary,
  DetectionStatusUpdateRequest,
  DetectionStatusUpdateResponse,
  DetectionEvidenceItem,
  DetectorType,
  DnsFeatures,
  EmbeddingCompatibilityDiagnosticsRecord,
  EventEnrichmentContext,
  EventEnrichmentContextSections,
  EventEnrichmentProvenance,
  EventFeatures,
  EventIngestionRequest,
  EventIngestionResponse,
  EventObservableEnrichment,
  FileFeatures,
  HealthCheckResponse,
  IncidentDetailResponse,
  IncidentLifecycleHistoryEntry,
  IncidentListResponse,
  IncidentQueryParams,
  IncidentResponse,
  IncidentSortField,
  IncidentStatus,
  IncidentStatusUpdateRequest,
  IndicatorEnrichmentContext,
  IngestedEventRecord,
  LlmAnalysisTask,
  LlmAssessment,
  LlmCitationClassification,
  LlmConsumptionMeasurementSource,
  LlmContextWindowSource,
  LlmErrorInfo,
  LlmMitreReference,
  LlmModelMetadata,
  LlmProviderCapabilities,
  LlmProviderDisplayState,
  LlmProviderStatusFetchResult,
  LlmProviderStatusSnapshot,
  LlmRagContextBundle,
  LlmRagContextChunk,
  LlmRuntimeContextTelemetry,
  LlmSecurityAnalysisOutput,
  LlmStructuredFieldIssue,
  LlmStructuredGenerationRequestPayload,
  LlmStructuredGenerationResult,
  LlmStructuredOutputStatus,
  LlmTokenUsage,
  LoginRequest,
  LoginResponse,
  NetworkEnrichmentContext,
  NetworkFeatures,
  OllamaRuntimeDiagnosticsRecord,
  NormalizedEventListResult,
  NormalizedEventMetadata,
  NormalizedEventResponse,
  NormalizedEventSortField,
  NormalizedEventsEnvelope,
  NormalizedEventsQueryParams,
  NormalizedSecurityEvent,
  ObservableProvenance,
  PipelineStatsResponse,
  ProcessFeatures,
  RagContextBudgetMetadata,
  RagTokenizerCountSource,
  ReadinessResponse,
  ReadinessResult,
  RecentEventsEnvelope,
  CategoricalFeatures,
  TemporalFeatures,
  CanonicalEnrichmentStatus,
  EventEnrichmentListQueryParams,
  EventEnrichmentListResult,
  EventEnrichmentRecord,
  EventFeatureNamespace,
  KnowledgeCollectionDiagnosticsRecord,
  KnowledgeCollectionStatusRecord,
  KnowledgeCollectionsOverviewRecord,
  KnowledgeDiagnosticsState,
  KnowledgeDocumentChunkItem,
  KnowledgeDocumentDetailResult,
  KnowledgeDocumentQueryParams,
  KnowledgeDocumentRecord,
  KnowledgeDocumentsListResult,
  KnowledgeDomain,
  KnowledgeExternalReference,
  KnowledgeSourceIngestionStatus,
  KnowledgeStatusResult,
  MitreAttackTacticRecord,
  MitreAttackTechniqueRecord,
  MitreExternalReference,
  MitreRelatedIocRef,
  MitreTacticsListResult,
  MitreTechniqueQueryParams,
  MitreTechniquesListResult,
  RagMetadataFilterPayload,
  RagPerDomainDiagnosticRecord,
  RagQueryRequestPayload,
  RagRetrievalResponse,
  RagRetrievalResultRecord,
  RagRetrievalStatus,
  RagRetrievedChunkRecord,
  RetrievalChunkContextMetadataRecord,
  SafeExplanationSummary,
  SafeFeatureSnapshotEntry,
  SafeFeatureSnapshotGroup,
  SafeRuleProvenance,
  SigmaDiagnosticIssueSummary,
  SigmaEngineStatusResponse,
  SigmaEngineStatusValue,
  SigmaLogsourceSpec,
  SigmaRuleCatalogItem,
  SigmaRuleCatalogListResponse,
  SigmaRuleCatalogQueryParams,
  SigmaRuleLevel,
  SystemInfoResponse,
  ThreatIntelContext,
  ThreatIntelIocDetailResult,
  ThreatIntelIocListResult,
  ThreatIntelIocProvenanceRecord,
  ThreatIntelIocQueryParams,
  ThreatIntelIocRecord,
  ThreatIntelIocSortField,
  ThreatIntelIocType,
  ThreatIntelProviderStatus,
  ThreatIntelProvidersStatusResult,
  ThreatIntelSourceRecord,
  ThreatIntelSourcesQueryParams,
  ThreatIntelSourcesResult,
  ThreatIntelValidationWarning,
  ThreatIntelVerdict,
  Week7EventQueryParams,
} from "@/types";

// ---------------------------------------------------------------------------
// Base URL resolution – validate protocol, strip credentials and trailing slash
// ---------------------------------------------------------------------------
const DEFAULT_API_BASE_URL = "http://localhost:8000";

export const resolveApiBaseUrl = (rawUrl = process.env.NEXT_PUBLIC_API_BASE_URL): string => {
  const trimmed = typeof rawUrl === "string" ? rawUrl.trim() : "";
  if (!trimmed) {
    return DEFAULT_API_BASE_URL;
  }

  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return DEFAULT_API_BASE_URL;
    }
    parsed.username = "";
    parsed.password = "";
    return parsed.toString().replace(/\/+$/, "");
  } catch {
    return DEFAULT_API_BASE_URL;
  }
};

const getBaseUrl = (): string => resolveApiBaseUrl();

export const API_BASE_URL = getBaseUrl();
export const DEFAULT_TIMEOUT_MS = 10_000;

// ---------------------------------------------------------------------------
// Error classification helpers (re-exported from error-classification.ts)
// ---------------------------------------------------------------------------
export {
  classifyApiFailure,
  classifyContextualApiFailure,
  isAbortError,
  isNetworkError,
  resolveAsyncUiViewState,
  resolveHttpConflictMessage,
  type ApiErrorContext,
  type ClassifiedApiError,
  type ApiFailureCategory,
};

// ---------------------------------------------------------------------------
// Numeric & correlation-ID sanitization helpers
// ---------------------------------------------------------------------------
const VALID_CORRELATION_ID_RE = /^[A-Za-z0-9._-]{1,64}$/;

function isJsonContentType(contentType: string): boolean {
  return /\b(?:application\/(?:json|[^;\s]+\+json)|text\/json)\b/i.test(contentType);
}

function sanitizeNonNegativeNumber(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) && value >= 0 ? value : null;
}

function extractSafeCorrelationId(response: Response): string | undefined {
  if (!response?.headers || typeof response.headers.get !== "function") {
    return undefined;
  }
  const primary = response.headers.get("x-request-id")?.trim();
  const fallback = response.headers.get("x-correlation-id")?.trim();
  const candidate = primary ? primary : fallback;
  return candidate && VALID_CORRELATION_ID_RE.test(candidate) ? candidate : undefined;
}

function parseRetryAfterSeconds(response: Response): number | null {
  if (!response?.headers || typeof response.headers.get !== "function") {
    return null;
  }
  const raw = response.headers.get("retry-after")?.trim();
  if (!raw || !/^\d+$/.test(raw)) {
    return null;
  }
  const seconds = Number(raw);
  if (!Number.isSafeInteger(seconds) || seconds < 0) {
    return null;
  }
  return Math.min(seconds, 86_400);
}

function inferApiErrorContext(endpoint: string, method?: string): ApiErrorContext {
  const pathOnly = endpoint.split("?")[0]?.toLowerCase() ?? "";
  const normalizedMethod = typeof method === "string" ? method.trim().toUpperCase() : "GET";
  if (pathOnly.endsWith("/events/ingest")) return "ingestion";
  if (/\/detections\/[^/]+\/status$/.test(pathOnly)) return "detection_lifecycle";
  if (
    /\/alerts\/[^/]+\/status$/.test(pathOnly) ||
    (normalizedMethod === "PATCH" && /\/alerts\/[^/]+$/.test(pathOnly))
  ) {
    return "alert_lifecycle";
  }
  if (
    /\/incidents\/[^/]+\/status$/.test(pathOnly) ||
    (normalizedMethod === "PATCH" && /\/incidents\/[^/]+$/.test(pathOnly))
  ) {
    return "incident_lifecycle";
  }
  return "resource";
}

// ---------------------------------------------------------------------------
// ApiError — carries structured HTTP failure info
// ---------------------------------------------------------------------------
export class ApiError extends Error {
  readonly status: number;
  readonly statusText: string;
  readonly data?: unknown;
  readonly correlationId?: string;
  readonly context?: ApiErrorContext;
  readonly retryAfterSeconds?: number | null;

  constructor(
    status: number,
    statusText: string,
    data?: unknown,
    correlationId?: string,
    context?: ApiErrorContext,
    retryAfterSeconds?: number | null
  ) {
    super(`API Error: ${status} ${statusText}`);
    this.name = "ApiError";
    this.status = status;
    this.statusText = statusText;
    this.data = data;
    this.correlationId = correlationId;
    this.context = context;
    this.retryAfterSeconds = retryAfterSeconds ?? null;
  }

  /** Returns a safe, domain-accurate conflict message for HTTP 409 responses. */
  getConflictMessage(contextOverride?: ApiErrorContext): string {
    return resolveHttpConflictMessage(contextOverride ?? this.context ?? "ingestion");
  }

  /** User-visible message, never leaking raw internal server errors. */
  get userMessage(): string {
    if (this.status === 502) return "Bad gateway (HTTP 502): upstream service returned an invalid response. Please try again.";
    if (this.status === 503) return "One or more backend services are currently unavailable.";
    if (this.status === 504) return "Gateway timeout (HTTP 504): upstream service did not respond in time. Please try again.";
    if (this.status >= 500) return "The server encountered an unexpected error. Please try again later.";
    if (this.status === 429) {
      if (this.retryAfterSeconds === 0) {
        return "Rate limit exceeded (HTTP 429, Retry-After: 0s): please wait briefly before retrying.";
      }
      return typeof this.retryAfterSeconds === "number" && this.retryAfterSeconds > 0
        ? `Rate limit exceeded (HTTP 429): please retry after ${this.retryAfterSeconds}s.`
        : "Rate limit exceeded (HTTP 429): please wait briefly and try again.";
    }
    if (this.status === 422) return "The submitted payload failed validation. Please review your input and try again.";
    if (this.status === 413) {
      const maxBytes =
        this.data && typeof this.data === "object"
          ? (this.data as { max_bytes?: unknown }).max_bytes
          : undefined;
      if (typeof maxBytes === "number" && Number.isFinite(maxBytes) && maxBytes > 65_536) {
        return "Payload too large: the submitted request exceeds the maximum allowed size.";
      }
      return "Payload too large: the submitted payload exceeds the maximum allowed size (64 KiB raw payload limit).";
    }
    if (this.status === 409) return this.getConflictMessage();
    if (this.status === 400) return "Bad request (HTTP 400): the backend could not process the submitted request format.";
    if (this.status === 404) return "The requested endpoint or resource was not found.";
    if (this.status === 401) return "Authentication required (HTTP 401): you do not have permission until you sign in or renew your session.";
    if (this.status === 403) return "Access denied (HTTP 403): your current role does not have permission to perform this action.";
    return `Unexpected error (HTTP ${this.status}).`;
  }

  /** Extracts safe field-level validation errors from a 422/400 response, if present. */
  get validationErrors(): BackendValidationErrorItem[] {
    if (!this.data || typeof this.data !== "object") return [];
    const payload = this.data as Record<string, unknown>;
    if (Array.isArray(payload.errors)) {
      return payload.errors
        .filter((item): item is Record<string, unknown> => Boolean(item && typeof item === "object"))
        .map((item) => ({
          field: sanitizeOperationalText(item.field, 80) ?? undefined,
          message: sanitizeOperationalText(item.message, 160) ?? "Invalid value",
          type: typeof item.type === "string" ? item.type : undefined,
        }));
    }
    if (Array.isArray(payload.detail)) {
      return payload.detail
        .filter((item): item is Record<string, unknown> => Boolean(item && typeof item === "object"))
        .map((item) => ({
          field: Array.isArray(item.loc)
            ? sanitizeOperationalText(item.loc.map(String).join(" -> "), 80) ?? undefined
            : undefined,
          message: sanitizeOperationalText(item.msg ?? item.message, 160) ?? "Invalid value",
          type: typeof item.type === "string" ? item.type : undefined,
        }));
    }
    return [];
  }
}

// ---------------------------------------------------------------------------
// In-memory Auth Token Carrier (Never persisted in localStorage / logs / URLs)
// ---------------------------------------------------------------------------
let inMemoryAuthAccessToken: string | null = null;
let inMemoryAuthExpiresAtMs: number | null = null;

export interface UnauthorizedResponseEvent {
  hadAccessToken: boolean;
  endpoint: string;
}

type UnauthorizedSessionListener = (event: UnauthorizedResponseEvent) => void;
const unauthorizedSessionListeners = new Set<UnauthorizedSessionListener>();

/**
 * Registers an internal listener invoked strictly on HTTP 401 Unauthorized responses
 * (never on HTTP 403 Forbidden) so active in-memory sessions invalidate cleanly on expiry.
 */
export function subscribeToUnauthorizedResponses(
  listener: UnauthorizedSessionListener
): () => void {
  unauthorizedSessionListeners.add(listener);
  return () => {
    unauthorizedSessionListeners.delete(listener);
  };
}

function notifyUnauthorizedSessionListeners(
  hadAccessToken: boolean,
  endpoint: string
): void {
  for (const listener of unauthorizedSessionListeners) {
    try {
      listener({ hadAccessToken, endpoint });
    } catch {
      // Never allow UI listeners to break API error propagation
    }
  }
}

export function setAuthAccessToken(
  token: string | null | undefined,
  expiresInSeconds?: number | null
): void {
  if (token === null || token === undefined) {
    inMemoryAuthAccessToken = null;
    inMemoryAuthExpiresAtMs = null;
    return;
  }
  if (typeof token !== "string") {
    throw new Error("Invalid access token format");
  }
  const trimmed = token.trim();
  if (!trimmed || UNSAFE_CONTROL_CHAR_RE.test(trimmed) || /\s/.test(trimmed) || trimmed.length > 4096) {
    throw new Error("Invalid access token format");
  }
  inMemoryAuthAccessToken = trimmed;
  if (
    typeof expiresInSeconds === "number" &&
    Number.isFinite(expiresInSeconds) &&
    Number.isInteger(expiresInSeconds) &&
    expiresInSeconds >= 1 &&
    expiresInSeconds <= 86_400
  ) {
    inMemoryAuthExpiresAtMs = Date.now() + expiresInSeconds * 1000;
  } else {
    inMemoryAuthExpiresAtMs = null;
  }
}

export function clearAuthAccessToken(): void {
  inMemoryAuthAccessToken = null;
  inMemoryAuthExpiresAtMs = null;
}

/**
 * Atomically clears the in-memory Bearer token for all future requests while
 * returning the prior token solely so `POST /api/v1/auth/logout` can revoke its JTI.
 */
export function consumeAuthAccessTokenForLogout(): string | null {
  const token = inMemoryAuthAccessToken;
  inMemoryAuthAccessToken = null;
  inMemoryAuthExpiresAtMs = null;
  return token;
}

export function hasAuthAccessToken(): boolean {
  if (
    inMemoryAuthAccessToken !== null &&
    inMemoryAuthExpiresAtMs !== null &&
    Date.now() >= inMemoryAuthExpiresAtMs
  ) {
    clearAuthAccessToken();
    return false;
  }
  return inMemoryAuthAccessToken !== null;
}

export function getAuthAccessTokenExpiresAtMs(): number | null {
  return inMemoryAuthExpiresAtMs;
}

export function isAuthAccessTokenExpired(): boolean {
  return (
    inMemoryAuthAccessToken !== null &&
    inMemoryAuthExpiresAtMs !== null &&
    Date.now() >= inMemoryAuthExpiresAtMs
  );
}

/**
 * Frontend UI visibility helper only (`read_only` / `service` / `agent` / unauthenticated
 * sessions must not expose triage mutation buttons). Never replaces server-side RBAC.
 */
export function canUserPerformAlertOrIncidentMutation(user: AuthUser | null | undefined): boolean {
  if (!user || user.is_active === false) return false;
  return (
    user.role === "analyst" ||
    user.role === "senior_analyst" ||
    user.role === "admin"
  );
}

// ---------------------------------------------------------------------------
// ApiClient — centralized HTTP dispatcher
// ---------------------------------------------------------------------------
export class ApiClient {
  /**
   * Core HTTP request dispatcher.
   * - Normalizes endpoints (adds leading slash if missing).
   * - Enforces a timeout using AbortController.
   * - Throws ApiError for non-2xx responses.
   * - Re-throws network/abort errors unmodified so callers can classify them.
   */
  static async request<T = unknown>(
    endpoint: string,
    options: RequestInit = {},
    timeoutMs = DEFAULT_TIMEOUT_MS
  ): Promise<T> {
    const baseUrl = getBaseUrl();
    const normalizedEndpoint = endpoint.startsWith("/") ? endpoint : `/${endpoint}`;
    const url = `${baseUrl}${normalizedEndpoint}`;
    const effectiveTimeoutMs =
      typeof timeoutMs === "number" && Number.isFinite(timeoutMs) && timeoutMs > 0
        ? timeoutMs
        : DEFAULT_TIMEOUT_MS;

    const controller = new AbortController();
    const externalSignal = options.signal;
    const onExternalAbort = () => controller.abort();
    if (externalSignal) {
      if (externalSignal.aborted) {
        controller.abort();
      } else if (typeof externalSignal.addEventListener === "function") {
        externalSignal.addEventListener("abort", onExternalAbort, { once: true });
      }
    }

    const timeoutId = setTimeout(() => controller.abort(), effectiveTimeoutMs);
    if (typeof timeoutId === "object" && typeof (timeoutId as unknown as { unref?: () => void }).unref === "function") {
      (timeoutId as unknown as { unref: () => void }).unref();
    }

    if (
      !normalizedEndpoint.startsWith("/api/v1/auth/login") &&
      inMemoryAuthAccessToken !== null &&
      inMemoryAuthExpiresAtMs !== null &&
      Date.now() >= inMemoryAuthExpiresAtMs
    ) {
      clearTimeout(timeoutId);
      clearAuthAccessToken();
      notifyUnauthorizedSessionListeners(true, normalizedEndpoint);
      throw new ApiError(
        401,
        "Unauthorized",
        { detail: "Session token expired locally before dispatch." },
        undefined,
        inferApiErrorContext(normalizedEndpoint, options.method)
      );
    }

    const mergedHeaders: Record<string, string> = {
      "Content-Type": "application/json",
    };
    if (inMemoryAuthAccessToken) {
      mergedHeaders.Authorization = `Bearer ${inMemoryAuthAccessToken}`;
    }
    if (options.headers) {
      if (options.headers instanceof Headers) {
        options.headers.forEach((value, key) => {
          mergedHeaders[key] = value;
        });
      } else if (Array.isArray(options.headers)) {
        for (const [key, value] of options.headers) {
          mergedHeaders[key] = value;
        }
      } else {
        Object.assign(mergedHeaders, options.headers);
      }
    }

    try {
      const response = await fetch(url, {
        ...options,
        signal: controller.signal,
        headers: mergedHeaders,
      });

      clearTimeout(timeoutId);
      const correlationId = extractSafeCorrelationId(response);

      if (!response.ok) {
        if (response.status === 401) {
          const hadAccessToken = inMemoryAuthAccessToken !== null;
          inMemoryAuthAccessToken = null;
          notifyUnauthorizedSessionListeners(hadAccessToken, normalizedEndpoint);
        }
        let errorData: unknown;
        try {
          errorData = await response.json();
        } catch {
          // Response body is empty or not JSON — that is fine
        }
        const retryAfterSeconds =
          response.status === 429 ? parseRetryAfterSeconds(response) : null;
        throw new ApiError(
          response.status,
          response.statusText,
          errorData,
          correlationId,
          inferApiErrorContext(normalizedEndpoint, options.method),
          retryAfterSeconds
        );
      }

      if (response.status === 204 || response.status === 205) {
        return undefined as T;
      }

      const contentLength =
        response?.headers && typeof response.headers.get === "function"
          ? response.headers.get("content-length")
          : null;
      if (typeof contentLength === "string" && contentLength.trim() === "0") {
        return undefined as T;
      }

      const rawContentType =
        response?.headers && typeof response.headers.get === "function"
          ? response.headers.get("content-type")?.trim()
          : undefined;

      if (typeof response.text === "function") {
        const rawBody = await response.text();
        if (!rawBody.trim()) {
          return undefined as T;
        }
        if (rawContentType && !isJsonContentType(rawContentType)) {
          throw new Error("Unexpected response content type received from backend.");
        }
        try {
          return JSON.parse(rawBody) as T;
        } catch {
          throw new Error("Invalid JSON response received from backend.");
        }
      }

      if (rawContentType && !isJsonContentType(rawContentType)) {
        throw new Error("Unexpected response content type received from backend.");
      }

      try {
        return (await response.json()) as T;
      } catch {
        throw new Error("Invalid JSON response received from backend.");
      }
    } catch (error) {
      clearTimeout(timeoutId);
      throw error;
    } finally {
      if (externalSignal && typeof externalSignal.removeEventListener === "function") {
        externalSignal.removeEventListener("abort", onExternalAbort);
      }
    }
  }

  static async get<T = unknown>(
    endpoint: string,
    options: RequestInit = {},
    timeoutMs = DEFAULT_TIMEOUT_MS
  ): Promise<T> {
    return this.request<T>(endpoint, { ...options, method: "GET" }, timeoutMs);
  }

  static async post<T = unknown>(
    endpoint: string,
    body?: unknown,
    options: RequestInit = {},
    timeoutMs = DEFAULT_TIMEOUT_MS
  ): Promise<T> {
    return this.request<T>(
      endpoint,
      {
        ...options,
        method: "POST",
        body: body !== undefined ? JSON.stringify(body) : undefined,
      },
      timeoutMs
    );
  }

  static async put<T = unknown>(
    endpoint: string,
    body?: unknown,
    options: RequestInit = {},
    timeoutMs = DEFAULT_TIMEOUT_MS
  ): Promise<T> {
    return this.request<T>(
      endpoint,
      {
        ...options,
        method: "PUT",
        body: body !== undefined ? JSON.stringify(body) : undefined,
      },
      timeoutMs
    );
  }

  static async patch<T = unknown>(
    endpoint: string,
    body?: unknown,
    options: RequestInit = {},
    timeoutMs = DEFAULT_TIMEOUT_MS
  ): Promise<T> {
    return this.request<T>(
      endpoint,
      {
        ...options,
        method: "PATCH",
        body: body !== undefined ? JSON.stringify(body) : undefined,
      },
      timeoutMs
    );
  }

  static async delete<T = unknown>(
    endpoint: string,
    options: RequestInit = {},
    timeoutMs = DEFAULT_TIMEOUT_MS
  ): Promise<T> {
    return this.request<T>(endpoint, { ...options, method: "DELETE" }, timeoutMs);
  }
}

// ---------------------------------------------------------------------------
// Domain-specific health/readiness helpers
// ---------------------------------------------------------------------------

/**
 * Checks application liveness via GET /health.
 * Returns 'connected' if the backend process is reachable, 'unavailable' otherwise.
 */
export const checkHealth = async (): Promise<{
  status: "connected" | "unavailable";
  data?: HealthCheckResponse;
  error?: unknown;
}> => {
  try {
    const res = await ApiClient.get<HealthCheckResponse>("/health", { cache: "no-store" });
    if (
      !res ||
      typeof res !== "object" ||
      Array.isArray(res) ||
      typeof res.status !== "string" ||
      res.status.trim().toLowerCase() !== "ok"
    ) {
      return { status: "unavailable", error: new Error("Invalid /health response") };
    }
    return { status: "connected", data: res };
  } catch (error) {
    return { status: "unavailable", error };
  }
};

function hasReadinessDependencyBooleans(
  obj: Record<string, unknown>
): boolean {
  return (
    typeof obj.postgres === "boolean" &&
    typeof obj.redis === "boolean" &&
    typeof obj.qdrant === "boolean" &&
    typeof obj.kafka === "boolean"
  );
}

/**
 * Checks infrastructure readiness via GET /ready.
 *
 * | HTTP status | Backend payload                | Frontend state |
 * |-------------|-------------------------------|----------------|
 * | 200         | all services true              | 'ready'        |
 * | 200         | any service false              | 'degraded'     |
 * | 503         | detail: { postgres, … }       | 'degraded'     |
 * | network/bad | missing dependency booleans    | 'unavailable'  |
 */
export const checkReadiness = async (): Promise<ReadinessResult> => {
  try {
    const res = await ApiClient.get<ReadinessResponse>("/ready", { cache: "no-store" });

    if (
      !res ||
      typeof res !== "object" ||
      Array.isArray(res) ||
      !hasReadinessDependencyBooleans(res as unknown as Record<string, unknown>)
    ) {
      return { state: "unavailable", error: new Error("Malformed /ready response") };
    }

    const statusNormalized =
      typeof res.status === "string" ? res.status.trim().toLowerCase() : "ok";
    const isReady =
      statusNormalized === "ok" &&
      res.postgres === true &&
      res.redis === true &&
      res.qdrant === true &&
      res.kafka === true;

    return {
      state: isReady ? "ready" : "degraded",
      data: {
        status: typeof res.status === "string" ? res.status : "ok",
        postgres: res.postgres,
        redis: res.redis,
        qdrant: res.qdrant,
        kafka: res.kafka,
      },
    };
  } catch (error) {
    // FastAPI raises HTTPException(503) with a 'detail' dict for degraded state
    if (error instanceof ApiError && error.status === 503) {
      const payload =
        error.data && typeof error.data === "object" && !Array.isArray(error.data)
          ? (error.data as Record<string, unknown>)
          : undefined;
      const detail = (
        payload &&
          "detail" in payload &&
          typeof payload.detail === "object" &&
          payload.detail !== null &&
          !Array.isArray(payload.detail)
          ? payload.detail
          : payload
      ) as Record<string, unknown> | undefined;

      if (detail && typeof detail === "object" && hasReadinessDependencyBooleans(detail)) {
        return {
          state: "degraded",
          data: {
            status: typeof detail.status === "string" ? detail.status : "degraded",
            postgres: detail.postgres as boolean,
            redis: detail.redis as boolean,
            qdrant: detail.qdrant as boolean,
            kafka: detail.kafka as boolean,
          },
          error,
        };
      }
      if (
        detail &&
        typeof detail.status === "string" &&
        detail.status.trim().toLowerCase() === "degraded"
      ) {
        return { state: "degraded", error };
      }
      return { state: "unavailable", error };
    }

    return { state: "unavailable", error };
  }
};

/**
 * Fetches system information via GET /api/v1/system/info.
 * Resolves to { status: "ok", data } when valid contract fields are present,
 * or { status: "unavailable", error } on transport/malformed errors.
 */
export const checkSystemInfo = async (): Promise<{
  status: "ok" | "unavailable";
  data?: SystemInfoResponse;
  error?: unknown;
}> => {
  try {
    const res = await ApiClient.get<SystemInfoResponse>("/api/v1/system/info", { cache: "no-store" });
    if (
      !res ||
      typeof res !== "object" ||
      Array.isArray(res) ||
      typeof res.project_name !== "string" ||
      typeof res.version !== "string" ||
      typeof res.api_version !== "string" ||
      typeof res.environment !== "string"
    ) {
      return { status: "unavailable", error: new Error("Malformed /api/v1/system/info response") };
    }
    return { status: "ok", data: res };
  } catch (error) {
    return { status: "unavailable", error };
  }
};

// ---------------------------------------------------------------------------
// Security Event Ingestion & Retrieval (Day 6)
// ---------------------------------------------------------------------------

export const EVENT_INGEST_ENDPOINT = "/api/v1/events/ingest";
export const EVENTS_LIST_ENDPOINT = "/api/v1/events/ingested";
export const EVENTS_NORMALIZED_ENDPOINT = "/api/v1/events/normalized";
export const DETECTIONS_ENDPOINT = "/api/v1/detections";
export const DETECTION_RULES_ENDPOINT = "/api/v1/detections/rules";
export const DETECTION_RESULTS_ENDPOINT = "/api/v1/detections/results";
export const SIGMA_RULES_ENDPOINT = "/api/v1/detections/rules/sigma";
export const SIGMA_STATUS_ENDPOINT = "/api/v1/detections/rules/sigma/status";
export const DETECTION_EVALUATE_ENDPOINT = "/api/v1/detections/evaluate";
export const DETECTION_STATUS_ENDPOINT_SUFFIX = "/status";
export const DETECTION_HISTORY_ENDPOINT_SUFFIX = "/history";
export const TI_PROVIDERS_STATUS_ENDPOINT = "/api/v1/events/threat-intelligence/providers";
export const EVENTS_ENRICHMENTS_ENDPOINT = "/api/v1/events/enrichments";
/** @provisional Phase 3 Week 8 endpoints pending DJ & Pranjal backend implementation. */
export const THREAT_INTEL_SOURCES_ENDPOINT = "/api/v1/threat-intelligence/sources";
export const THREAT_INTEL_IOCS_ENDPOINT = "/api/v1/threat-intelligence/iocs";
export const MITRE_TACTICS_ENDPOINT = "/api/v1/mitre/tactics";
export const MITRE_TECHNIQUES_ENDPOINT = "/api/v1/mitre/techniques";
export const KNOWLEDGE_STATUS_ENDPOINT = "/api/v1/knowledge/status";
export const KNOWLEDGE_DOCUMENTS_ENDPOINT = "/api/v1/knowledge/documents";
export const KNOWLEDGE_RETRIEVE_ENDPOINT = "/api/v1/knowledge/retrieve";
/** Day 12+ backend LLM provider operational status endpoint (mounted at /api/v1/llm/status). */
export const AI_PROVIDER_STATUS_ENDPOINT = "/api/v1/llm/status";
/** @provisional Week 7 planned REST endpoints (not yet implemented on backend). */
export const WEEK7_EVENTS_ENDPOINT = "/api/v1/events";
export const ALERTS_ENDPOINT = "/api/v1/alerts";
export const ALERT_STATUS_ENDPOINT_SUFFIX = "/status";
export const INCIDENTS_ENDPOINT = "/api/v1/incidents";
export const INCIDENT_STATUS_ENDPOINT_SUFFIX = "/status";
export const PIPELINE_STATS_ENDPOINT = "/api/v1/stats/pipeline";
export const AUTH_LOGIN_ENDPOINT = "/api/v1/auth/login";
export const AUTH_LOGOUT_ENDPOINT = "/api/v1/auth/logout";
export const AUTH_REFRESH_ENDPOINT = "/api/v1/auth/refresh";
export const AUTH_ME_ENDPOINT = "/api/v1/auth/me";
export const MAX_ALERT_STATUS_REASON_LENGTH = 500;
export const MAX_ASSIGNEE_LENGTH = 128;
export const MAX_NOTES_LENGTH = 2000;
export const MAX_RULE_FAMILY_LENGTH = 128;
export const DEFAULT_RECENT_EVENTS_LIMIT = 20;
export const MAX_QUERY_LIMIT = 100;
export const MAX_QUERY_OFFSET = 10_000;
export const MAX_SEARCH_LENGTH = 128;
export const MAX_EVENT_TYPE_LENGTH = 64;
export const MAX_RULE_ID_LENGTH = 64;
export const MAX_SIGMA_FILTER_TOKEN_LENGTH = 64;
export const RULE_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/;
export const SIGMA_FILTER_TOKEN_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/;
export const DETECTOR_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/;
export const DEFAULT_DETECTIONS_EVALUATE_LIMIT = 500;
export const MAX_DETECTIONS_EVALUATE_LIMIT = 2000;
export const MAX_DETECTIONS_RULE_IDS = 32;
export const MAX_DETECTION_STATUS_REASON_LENGTH = 500;
export const DEFAULT_LIFECYCLE_HISTORY_LIMIT = DEFAULT_RECENT_EVENTS_LIMIT;
export const MAX_HOST_LENGTH = 255;
export const MAX_DOMAIN_LENGTH = 253;
export const MAX_IP_LENGTH = 45;

export const MAX_RAW_PAYLOAD_BYTES = 65_536;
export const MAX_RESOURCE_ID_LENGTH = 128;
/** Week 6 detection_results.detector_id / detector_version DB column & JSON bounds. */
export const MAX_DETECTOR_ID_LENGTH = 128;
export const MAX_DETECTOR_VERSION_LENGTH = 64;
export const MAX_DETECTION_JSON_DEPTH = 16;
export const MAX_DETECTION_LIST_ITEMS = 256;
export const MAX_DETECTION_ARRAY_ITEMS = 512;
export const MAX_DETECTION_KEY_LENGTH = 128;

export const UUID_V4_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

export function isValidUuidV4(value: unknown): boolean {
  return typeof value === "string" && UUID_V4_RE.test(value.trim());
}

/** Validates Day 28 rule IDs against backend contracts._RULE_ID_PATTERN (<= 64 chars). */
export function isValidRuleId(value: unknown): boolean {
  if (typeof value !== "string") return false;
  const trimmed = value.trim();
  return trimmed.length > 0 && trimmed.length <= MAX_RULE_ID_LENGTH && RULE_ID_PATTERN.test(trimmed);
}

/**
 * Validates Week 6 detector_id strings against detection_results.detector_id (<= 128 chars,
 * non-empty, no whitespace or unsafe control characters). Distinct from Day 28 64-char `isValidRuleId`.
 */
export function isValidDetectorId(value: unknown): boolean {
  if (typeof value !== "string") return false;
  const trimmed = value.trim();
  if (!trimmed || trimmed.length > MAX_DETECTOR_ID_LENGTH) return false;
  return !UNSAFE_CONTROL_CHAR_RE.test(value) && !/\s/.test(trimmed);
}

/** Returns true when a string contains C0/C1 control or bidirectional override characters. */
export function hasUnsafeControlChars(value: unknown): boolean {
  return typeof value === "string" && UNSAFE_CONTROL_CHAR_RE.test(value);
}

const VALID_EVENT_SOURCE_TYPES: ReadonlySet<string> = new Set([
  "sysmon",
  "zeek",
  "suricata",
  "auth",
  "windows_event_log",
  "auditd",
  "osquery",
  "custom",
]);

const EXTENDED_INVISIBLE_SMUGGLING_RE =
  /[\u2060-\u2065\u00ad\ufe00-\ufe0f\u{e0001}-\u{e007f}\u{e0100}-\u{e01ef}]/gu;

const ALL_INVISIBLE_SMUGGLING_RE =
  /[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\u00ad\ufe00-\ufe0f\u{e0001}-\u{e007f}\u{e0100}-\u{e01ef}]/gu;

const UNSAFE_CONTROL_CHAR_RE =
  /[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\u00ad\ufe00-\ufe0f\u{e0001}-\u{e007f}\u{e0100}-\u{e01ef}]/u;

function isValidEventIdentifierString(
  rawId: unknown,
  { allowEmpty = false }: { allowEmpty?: boolean } = {}
): boolean {
  if (rawId === undefined || rawId === null) {
    return allowEmpty;
  }
  if (typeof rawId !== "string") return false;
  const trimmed = rawId.trim();
  if (!trimmed) return false;
  if (trimmed.length > MAX_RESOURCE_ID_LENGTH) return false;
  if (UNSAFE_CONTROL_CHAR_RE.test(rawId) || /\s/.test(trimmed)) return false;
  return true;
}

const FORBIDDEN_OBJECT_KEYS: ReadonlySet<string> = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

const MAX_METADATA_SANITIZE_DEPTH = 6;

function sanitizeMetadataValue(value: unknown, depth: number): unknown {
  if (
    value === null ||
    typeof value === "string" ||
    typeof value === "boolean"
  ) {
    return value;
  }
  if (typeof value === "number") {
    return Number.isFinite(value) ? value : null;
  }
  if (depth >= MAX_METADATA_SANITIZE_DEPTH) {
    return null;
  }
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeMetadataValue(item, depth + 1));
  }
  if (typeof value === "object") {
    const src = value as Record<string, unknown>;
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(src)) {
      if (FORBIDDEN_OBJECT_KEYS.has(key)) continue;
      out[key] = sanitizeMetadataValue(src[key], depth + 1);
    }
    return out;
  }
  return null;
}

export type NormalizedEventBooleanFlag =
  | "raw_truncated"
  | "possible_duplicate"
  | "timestamp_future"
  | "timestamp_stale";

const BOOLEAN_METADATA_FLAG_KEYS: ReadonlyArray<NormalizedEventBooleanFlag> = [
  "raw_truncated",
  "possible_duplicate",
  "timestamp_future",
  "timestamp_stale",
];

function sanitizeEventMetadata(raw: unknown): NormalizedEventMetadata {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return {};
  }
  const sanitized = sanitizeMetadataValue(raw, 0) as NormalizedEventMetadata;
  for (const key of BOOLEAN_METADATA_FLAG_KEYS) {
    if (key in sanitized && sanitized[key] !== undefined && sanitized[key] !== null) {
      if (typeof sanitized[key] !== "boolean") {
        sanitized[key] = null;
      }
    }
  }
  return sanitized;
}

/**
 * Returns the explicit boolean value for a backend metadata flag, or null when
 * the key is absent, null, or malformed non-boolean. Never fabricates defaults.
 */
export function getMetadataBooleanFlag(
  metadata: NormalizedEventMetadata | Record<string, unknown> | null | undefined,
  flag: NormalizedEventBooleanFlag
): boolean | null {
  if (!metadata || typeof metadata !== "object" || Array.isArray(metadata)) {
    return null;
  }
  const value = metadata[flag];
  return typeof value === "boolean" ? value : null;
}

/**
 * Returns true only when the given backend metadata flag is explicitly boolean `true`.
 * Absent, null, false, or malformed non-boolean values always return false.
 */
export function hasActiveMetadataFlag(
  metadata: NormalizedEventMetadata | Record<string, unknown> | null | undefined,
  flag: NormalizedEventBooleanFlag
): boolean {
  return getMetadataBooleanFlag(metadata, flag) === true;
}

function validateResourceIdentifier(
  rawId: unknown,
  emptyMessage: string,
  invalidMessage: string
): string {
  const trimmed = typeof rawId === "string" ? rawId.trim() : "";
  if (!trimmed) {
    throw new Error(emptyMessage);
  }
  if (trimmed.length > MAX_RESOURCE_ID_LENGTH || UNSAFE_CONTROL_CHAR_RE.test(trimmed)) {
    throw new Error(invalidMessage);
  }
  return trimmed;
}

function asSafeTimestampString(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  if (!trimmed || trimmed.length > 64 || UNSAFE_CONTROL_CHAR_RE.test(trimmed)) {
    return null;
  }
  return trimmed;
}

function normalizeIngestedEventRecord(raw: unknown): IngestedEventRecord | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const obj = raw as Record<string, unknown>;
  const ingestionId = typeof obj.ingestion_id === "string" ? obj.ingestion_id.trim() : "";
  const status = typeof obj.status === "string" ? obj.status.trim() : "";
  if (!ingestionId || !status) return null;

  const record: IngestedEventRecord = {
    ingestion_id: ingestionId,
    status,
  };
  if (obj.event_id === null || typeof obj.event_id === "string") {
    record.event_id = obj.event_id;
  }
  if (typeof obj.source === "string") record.source = obj.source;
  if (typeof obj.source_type === "string") record.source_type = obj.source_type;
  if (typeof obj.sensor_id === "string") record.sensor_id = obj.sensor_id;
  if (typeof obj.event_type === "string") record.event_type = obj.event_type;
  const safeTimestamp = asSafeTimestampString(obj.timestamp);
  if (safeTimestamp !== null) record.timestamp = safeTimestamp;
  const safeIngestTime = asSafeTimestampString(obj.ingest_time);
  if (safeIngestTime !== null) record.ingest_time = safeIngestTime;
  if (typeof obj.raw_hash === "string") record.raw_hash = obj.raw_hash;
  const payloadSize = sanitizeNonNegativeNumber(obj.payload_size_bytes);
  if (payloadSize !== null) record.payload_size_bytes = payloadSize;
  if (typeof obj.raw_payload_preview === "string") {
    record.raw_payload_preview = obj.raw_payload_preview;
  }
  if (typeof obj.possible_duplicate === "boolean") {
    record.possible_duplicate = obj.possible_duplicate;
  }
  const safeReceivedAt = asSafeTimestampString(obj.received_at);
  if (safeReceivedAt !== null) record.received_at = safeReceivedAt;

  return record;
}

/**
 * Submits a JSON security event payload to POST /api/v1/events/ingest.
 * Throws ApiError on HTTP 4xx/5xx or network/abort errors on transport failure.
 */
export const ingestSecurityEvent = async (
  payload: EventIngestionRequest
): Promise<EventIngestionResponse> => {
  const res = await ApiClient.post<EventIngestionResponse>(EVENT_INGEST_ENDPOINT, payload);
  if (
    !res ||
    typeof res !== "object" ||
    Array.isArray(res) ||
    typeof res.ingestion_id !== "string" ||
    !res.ingestion_id.trim() ||
    typeof res.status !== "string" ||
    !res.status.trim()
  ) {
    throw new Error("Malformed response from event ingestion endpoint");
  }

  const obj = res as unknown as Record<string, unknown>;
  const normalized: EventIngestionResponse = {
    ingestion_id: res.ingestion_id,
    status: res.status,
  };

  if (obj.event_id === null || typeof obj.event_id === "string") {
    normalized.event_id = obj.event_id;
  }
  if (obj.normalization_status === null || typeof obj.normalization_status === "string") {
    normalized.normalization_status = obj.normalization_status as EventIngestionResponse["normalization_status"];
  }
  if (obj.enrichment_status === null || typeof obj.enrichment_status === "string") {
    normalized.enrichment_status = obj.enrichment_status as EventIngestionResponse["enrichment_status"];
  }
  if (typeof obj.source === "string") normalized.source = obj.source;
  if (typeof obj.source_type === "string") normalized.source_type = obj.source_type;
  if (typeof obj.possible_duplicate === "boolean") {
    normalized.possible_duplicate = obj.possible_duplicate;
  }
  if (typeof obj.raw_truncated === "boolean") {
    normalized.raw_truncated = obj.raw_truncated;
  }
  if (typeof obj.received_at === "string") normalized.received_at = obj.received_at;
  if (typeof obj.event_type === "string") normalized.event_type = obj.event_type;
  if (typeof obj.ingest_time === "string") normalized.ingest_time = obj.ingest_time;
  if (typeof obj.timestamp === "string") normalized.timestamp = obj.timestamp;
  if (Array.isArray(obj.warnings)) {
    normalized.warnings = obj.warnings.filter((w): w is string => typeof w === "string");
  }
  if (typeof obj.message === "string") {
    const safeMsg = sanitizeOperationalText(obj.message, 300);
    if (safeMsg) normalized.message = safeMsg;
  }

  return normalized;
};

/**
 * Retrieves recent ingested events from GET /api/v1/events/ingested with bounded limit.
 * Normalizes array or enveloped ({ items } / { events }) responses without
 * fabricating missing records.
 */
export const fetchRecentEvents = async (
  limit = DEFAULT_RECENT_EVENTS_LIMIT
): Promise<IngestedEventRecord[]> => {
  const safeLimit = sanitizeQueryLimit(limit);
  const res = await ApiClient.get<IngestedEventRecord[] | RecentEventsEnvelope>(
    `${EVENTS_LIST_ENDPOINT}?limit=${safeLimit}`,
    { cache: "no-store" }
  );

  let records: unknown[] | null = null;
  if (Array.isArray(res)) {
    records = res;
  } else if (res && typeof res === "object") {
    if (Array.isArray(res.events)) {
      records = res.events;
    } else if (Array.isArray(res.items)) {
      records = res.items;
    }
  }

  if (records === null) {
    throw new Error("Malformed response from ingested events endpoint");
  }

  const boundedRecords = records.slice(0, safeLimit);
  const validRecords = boundedRecords
    .map(normalizeIngestedEventRecord)
    .filter((item): item is IngestedEventRecord => item !== null);

  if (boundedRecords.length > 0 && validRecords.length !== boundedRecords.length) {
    throw new Error("Malformed response from ingested events endpoint");
  }

  return validRecords;
};

function asStringArray(value: unknown): string[] | undefined {
  if (!Array.isArray(value)) return undefined;
  return value.filter((item): item is string => typeof item === "string");
}

function parseObservableProvenance(raw: unknown): ObservableProvenance | string | null {
  if (typeof raw === "string") return raw;
  if (!raw || typeof raw !== "object") return null;
  const p = raw as Record<string, unknown>;
  return {
    source_event_id: typeof p.source_event_id === "string" ? p.source_event_id : null,
    ingestion_id: typeof p.ingestion_id === "string" ? p.ingestion_id : undefined,
    source_fields: asStringArray(p.source_fields),
    original_values: asStringArray(p.original_values),
    provider: typeof p.provider === "string" ? p.provider : undefined,
    provider_version: typeof p.provider_version === "string" ? p.provider_version : undefined,
    method: typeof p.method === "string" ? p.method : undefined,
    evidence: typeof p.evidence === "string" ? p.evidence : undefined,
    live_lookup_performed:
      typeof p.live_lookup_performed === "boolean" ? p.live_lookup_performed : undefined,
  };
}

function parseEventEnrichmentSections(raw: unknown): EventEnrichmentContextSections | null {
  if (!raw || typeof raw !== "object") return null;
  const sec = raw as Record<string, unknown>;

  let network: NetworkEnrichmentContext | undefined;
  if (sec.network && typeof sec.network === "object") {
    const n = sec.network as Record<string, unknown>;
    network = {
      is_internal_src: typeof n.is_internal_src === "boolean" ? n.is_internal_src : null,
      is_internal_dst: typeof n.is_internal_dst === "boolean" ? n.is_internal_dst : null,
      is_external_to_internal:
        typeof n.is_external_to_internal === "boolean" ? n.is_external_to_internal : null,
      src_ip_version: typeof n.src_ip_version === "number" ? n.src_ip_version : null,
      dst_ip_version: typeof n.dst_ip_version === "number" ? n.dst_ip_version : null,
      dst_port_well_known:
        typeof n.dst_port_well_known === "boolean" ? n.dst_port_well_known : null,
      geo: n.geo && typeof n.geo === "object" ? (n.geo as Record<string, unknown>) : null,
    };
  }

  let indicators: IndicatorEnrichmentContext | undefined;
  if (sec.indicators && typeof sec.indicators === "object") {
    const ind = sec.indicators as Record<string, unknown>;
    indicators = {
      domain_length: typeof ind.domain_length === "number" ? ind.domain_length : null,
      domain_tld: typeof ind.domain_tld === "string" ? ind.domain_tld : null,
      subdomain_count: typeof ind.subdomain_count === "number" ? ind.subdomain_count : null,
      has_file_hash: typeof ind.has_file_hash === "boolean" ? ind.has_file_hash : undefined,
      file_hash_algorithm:
        typeof ind.file_hash_algorithm === "string" ? ind.file_hash_algorithm : null,
      has_command_line:
        typeof ind.has_command_line === "boolean" ? ind.has_command_line : undefined,
      command_line_length:
        typeof ind.command_line_length === "number" ? ind.command_line_length : null,
    };
  }

  let threatIntel: ThreatIntelContext | null | undefined;
  if (sec.threat_intel && typeof sec.threat_intel === "object") {
    const ti = sec.threat_intel as Record<string, unknown>;
    const providersQueried = asStringArray(ti.providers_queried);
    const cacheHits = sanitizeNonNegativeNumber(ti.cache_hits) ?? undefined;
    const liveLookups = sanitizeNonNegativeNumber(ti.live_lookups) ?? undefined;
    const maxConfidence = sanitizeNonNegativeNumber(ti.max_confidence);
    threatIntel = {
      status: typeof ti.status === "string" ? ti.status : null,
      provider:
        typeof ti.provider === "string"
          ? ti.provider
          : providersQueried && providersQueried.length > 0
            ? providersQueried.join(", ")
            : null,
      lookup_timestamp:
        typeof ti.lookup_timestamp === "string"
          ? ti.lookup_timestamp
          : typeof ti.looked_up_at === "string"
            ? ti.looked_up_at
            : null,
      cached:
        typeof ti.cached === "boolean"
          ? ti.cached
          : typeof ti.cache_hit === "boolean"
            ? ti.cache_hit
            : typeof cacheHits === "number"
              ? cacheHits > 0
              : null,
      live_lookup_performed:
        typeof ti.live_lookup_performed === "boolean"
          ? ti.live_lookup_performed
          : typeof liveLookups === "number"
            ? liveLookups > 0
            : null,
      confidence: sanitizeNonNegativeNumber(ti.confidence) ?? maxConfidence,
      evidence_summary:
        typeof ti.evidence_summary === "string"
          ? ti.evidence_summary
          : typeof ti.evidence === "string"
            ? ti.evidence
            : null,
      ip_score: sanitizeNonNegativeNumber(ti.ip_score),
      ip_categories: asStringArray(ti.ip_categories),
      domain_score: sanitizeNonNegativeNumber(ti.domain_score),
      hash_known_malware:
        typeof ti.hash_known_malware === "boolean" ? ti.hash_known_malware : null,
      sources: asStringArray(ti.sources) ?? providersQueried,
      providers_queried: providersQueried,
      cache_hits: cacheHits,
      live_lookups: liveLookups,
      max_confidence: maxConfidence,
    };
  }

  if (!network && !indicators && !threatIntel) return null;
  return { network, indicators, threat_intel: threatIntel ?? null };
}

function parseEventEnrichmentProvenance(raw: unknown): EventEnrichmentProvenance | null {
  if (!raw || typeof raw !== "object") return null;
  const p = raw as Record<string, unknown>;
  return {
    pipeline_version: typeof p.pipeline_version === "string" ? p.pipeline_version : undefined,
    provider: typeof p.provider === "string" ? p.provider : undefined,
    provider_version: typeof p.provider_version === "string" ? p.provider_version : undefined,
    live_lookup_performed:
      typeof p.live_lookup_performed === "boolean" ? p.live_lookup_performed : undefined,
    enriched_fields: asStringArray(p.enriched_fields),
    source_event_id: typeof p.source_event_id === "string" ? p.source_event_id : undefined,
    source_ingestion_id:
      typeof p.source_ingestion_id === "string" ? p.source_ingestion_id : undefined,
  };
}

/**
 * Safely extracts canonical EventEnrichmentContext from top-level `res.enrichment`,
 * `/enrichment` responses, or `res.metadata.enrichment` without inventing verdicts.
 */
function normalizeEnrichmentContext(
  rawEnrichment: unknown,
  fallbackStatus?: string | null
): EventEnrichmentContext | null {
  if (!rawEnrichment || typeof rawEnrichment !== "object" || Array.isArray(rawEnrichment)) {
    if (typeof fallbackStatus === "string" && fallbackStatus.trim()) {
      return { status: fallbackStatus };
    }
    return null;
  }

  const obj = rawEnrichment as Record<string, unknown>;
  const nestedData =
    obj.enrichment_data && typeof obj.enrichment_data === "object"
      ? (obj.enrichment_data as Record<string, unknown>)
      : null;

  const parentEnrichedAt = typeof obj.enriched_at === "string" ? obj.enriched_at : null;
  const rawObservables = Array.isArray(obj.observables)
    ? obj.observables
    : Array.isArray(nestedData?.observables)
      ? nestedData.observables
      : null;

  const observables: EventObservableEnrichment[] = rawObservables
    ? rawObservables
      .filter((item): item is Record<string, unknown> => Boolean(item && typeof item === "object"))
      .map((item) => {
        const parsedProv = parseObservableProvenance(item.provenance);
        const provObj =
          parsedProv && typeof parsedProv === "object" ? parsedProv : null;
        const normalizedValue =
          typeof item.normalized_value === "string" ? item.normalized_value : undefined;
        const originalValue =
          typeof item.original_value === "string" ? item.original_value : null;
        const observableValue =
          typeof item.observable === "string"
            ? item.observable
            : normalizedValue ??
            originalValue ??
            (typeof item.value === "string" ? item.value : "");
        const sourceField =
          typeof item.source_field === "string"
            ? item.source_field
            : provObj?.source_fields && provObj.source_fields.length > 0
              ? provObj.source_fields.join(", ")
              : typeof parsedProv === "string"
                ? parsedProv
                : null;
        const providerName =
          typeof item.provider === "string"
            ? item.provider
            : provObj?.provider ??
            (typeof item.source === "string" ? item.source : null);

        const itemContextObj =
          item.context && typeof item.context === "object"
            ? (item.context as Record<string, unknown>)
            : null;
        const tiListFromContext = Array.isArray(itemContextObj?.threat_intel)
          ? (itemContextObj?.threat_intel.filter(
            (entry): entry is Record<string, unknown> =>
              Boolean(entry && typeof entry === "object")
          ) ?? [])
          : [];
        const tiObj =
          item.threat_intel && typeof item.threat_intel === "object"
            ? (item.threat_intel as Record<string, unknown>)
            : itemContextObj?.threat_intel &&
              typeof itemContextObj.threat_intel === "object" &&
              !Array.isArray(itemContextObj.threat_intel)
              ? (itemContextObj.threat_intel as Record<string, unknown>)
              : tiListFromContext[0] ?? null;
        const lookupStatus =
          typeof item.lookup_status === "string"
            ? item.lookup_status
            : typeof tiObj?.lookup_status === "string"
              ? tiObj.lookup_status
              : typeof tiObj?.status === "string"
                ? tiObj.status
                : provObj && typeof (provObj as unknown as Record<string, unknown>).lookup_status === "string"
                  ? ((provObj as unknown as Record<string, unknown>).lookup_status as string)
                  : null;
        const lookupTimestamp =
          typeof item.lookup_timestamp === "string"
            ? item.lookup_timestamp
            : typeof item.looked_up_at === "string"
              ? item.looked_up_at
              : typeof tiObj?.lookup_timestamp === "string"
                ? tiObj.lookup_timestamp
                : typeof tiObj?.looked_up_at === "string"
                  ? tiObj.looked_up_at
                  : provObj &&
                    typeof (provObj as unknown as Record<string, unknown>).lookup_timestamp ===
                    "string"
                    ? ((provObj as unknown as Record<string, unknown>).lookup_timestamp as string)
                    : null;
        const evidenceSummary =
          item.evidence_summary === null
            ? null
            : typeof item.evidence_summary === "string"
              ? item.evidence_summary
              : typeof item.evidence === "string"
                ? item.evidence
                : typeof tiObj?.evidence_summary === "string"
                  ? tiObj.evidence_summary
                  : typeof tiObj?.evidence === "string"
                    ? tiObj.evidence
                    : null;
        const resolvedVerdict =
          typeof item.verdict === "string"
            ? item.verdict
            : typeof item.reputation === "string"
              ? item.reputation
              : typeof tiObj?.verdict === "string"
                ? tiObj.verdict
                : null;
        const isUnknownVerdict = resolvedVerdict?.trim().toLowerCase() === "unknown";
        const rawConfidence =
          sanitizeNonNegativeNumber(item.confidence) ??
          sanitizeNonNegativeNumber(tiObj?.confidence);
        const confidence = isUnknownVerdict ? null : rawConfidence;
        const cached =
          typeof item.cached === "boolean"
            ? item.cached
            : typeof item.cache_hit === "boolean"
              ? item.cache_hit
              : typeof tiObj?.cached === "boolean"
                ? tiObj.cached
                : typeof tiObj?.cache_hit === "boolean"
                  ? tiObj.cache_hit
                  : lookupStatus === "cache_hit"
                    ? true
                    : null;
        const obsLiveLookup =
          typeof item.live_lookup_performed === "boolean"
            ? item.live_lookup_performed
            : typeof tiObj?.live_lookup_performed === "boolean"
              ? tiObj.live_lookup_performed
              : provObj?.live_lookup_performed ?? null;
        const references = Array.isArray(item.references)
          ? item.references
            .filter((ref): ref is Record<string, unknown> => Boolean(ref && typeof ref === "object"))
            .map((ref) => ({
              source_name: typeof ref.source_name === "string" ? ref.source_name : "",
              reference_id: typeof ref.reference_id === "string" ? ref.reference_id : null,
              reference_url: typeof ref.reference_url === "string" ? ref.reference_url : null,
            }))
            .filter((ref) => ref.source_name.length > 0)
          : undefined;

        return {
          observable: observableValue,
          normalized_value: normalizedValue,
          original_value: originalValue,
          observable_type:
            typeof item.observable_type === "string"
              ? item.observable_type
              : typeof item.type === "string"
                ? item.type
                : "unknown",
          classification:
            typeof item.classification === "string"
              ? item.classification
              : typeof item.context === "string"
                ? item.context
                : typeof item.verdict === "string"
                  ? item.verdict
                  : null,
          verdict: resolvedVerdict,
          provider: providerName,
          source_field: sourceField,
          enriched_at:
            typeof item.enriched_at === "string"
              ? item.enriched_at
              : typeof item.timestamp === "string"
                ? item.timestamp
                : parentEnrichedAt,
          lookup_status: lookupStatus,
          lookup_timestamp: lookupTimestamp,
          evidence_summary: evidenceSummary,
          confidence,
          cached,
          live_lookup_performed: obsLiveLookup,
          is_mock:
            typeof item.is_mock === "boolean"
              ? item.is_mock
              : typeof tiObj?.is_mock === "boolean"
                ? tiObj.is_mock
                : null,
          processing_duration_ms:
            sanitizeNonNegativeNumber(item.processing_duration_ms) ??
            sanitizeNonNegativeNumber(tiObj?.processing_duration_ms),
          error_category:
            sanitizeFailureCategory(item.error_category) ??
            sanitizeFailureCategory(tiObj?.error_category),
          failure_category:
            sanitizeFailureCategory(item.failure_category) ??
            sanitizeFailureCategory(item.error_category) ??
            sanitizeFailureCategory(tiObj?.failure_category) ??
            sanitizeFailureCategory(tiObj?.error_category),
          retry_count:
            sanitizeNonNegativeNumber(item.retry_count) ??
            sanitizeNonNegativeNumber(tiObj?.retry_count),
          retry_exhausted:
            typeof item.retry_exhausted === "boolean"
              ? item.retry_exhausted
              : typeof tiObj?.retry_exhausted === "boolean"
                ? tiObj.retry_exhausted
                : null,
          references,
          tags: asStringArray(item.tags),
          provenance: parsedProv,
          context:
            item.context && typeof item.context === "object"
              ? (item.context as Record<string, unknown>)
              : undefined,
        };
      })
      .filter((item) => item.observable.length > 0)
    : [];

  const resolvedStatus =
    typeof obj.enrichment_status === "string"
      ? obj.enrichment_status
      : typeof obj.status === "string"
        ? obj.status
        : (fallbackStatus ?? null);

  const provenance = parseEventEnrichmentProvenance(obj.provenance);
  const provider =
    typeof obj.provider === "string"
      ? obj.provider
      : provenance?.provider ?? null;
  const providerVersion =
    typeof obj.provider_version === "string"
      ? obj.provider_version
      : provenance?.provider_version ?? null;
  const liveLookupPerformed =
    typeof obj.live_lookup_performed === "boolean"
      ? obj.live_lookup_performed
      : typeof provenance?.live_lookup_performed === "boolean"
        ? provenance.live_lookup_performed
        : null;

  const providersList =
    asStringArray(obj.providers) ?? (provider ? [provider] : undefined);

  return {
    enrichment_id: typeof obj.enrichment_id === "string" ? obj.enrichment_id : null,
    status: resolvedStatus,
    provider,
    provider_version: providerVersion,
    live_lookup_performed: liveLookupPerformed,
    observable_count:
      sanitizeNonNegativeNumber(obj.observable_count) ?? observables.length,
    enriched_at: parentEnrichedAt,
    attempt_count:
      sanitizeNonNegativeNumber(obj.attempt_count) ?? undefined,
    observables,
    context: parseEventEnrichmentSections(obj.context ?? nestedData?.context),
    provenance,
    warnings: asStringArray(obj.warnings) ?? [],
    errors: asStringArray(obj.errors) ?? [],
    providers: providersList,
  };
}

function asOptionalString(value: unknown): string | null {
  return typeof value === "string" ? value : null;
}

function asValidPortNumber(value: unknown): number | null {
  return typeof value === "number" && Number.isInteger(value) && value >= 0 && value <= 65_535
    ? value
    : null;
}

function asValidSeverityRating(value: unknown): number | null {
  return typeof value === "number" && Number.isInteger(value) && value >= 1 && value <= 5
    ? value
    : null;
}

function isValidWireNormalizedEvent(raw: unknown): raw is NormalizedEventResponse {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return false;
  const obj = raw as Record<string, unknown>;
  if (!isValidEventIdentifierString(obj.ingestion_id)) {
    return false;
  }
  if (!isValidEventIdentifierString(obj.event_id, { allowEmpty: true })) {
    return false;
  }
  const sourceType =
    typeof obj.source_type === "string" ? obj.source_type.trim().toLowerCase() : "";
  if (!VALID_EVENT_SOURCE_TYPES.has(sourceType)) {
    return false;
  }
  if (
    "metadata" in obj &&
    obj.metadata !== undefined &&
    obj.metadata !== null &&
    (typeof obj.metadata !== "object" || Array.isArray(obj.metadata))
  ) {
    return false;
  }
  return true;
}

/**
 * Maps backend NormalizedEventResponse wire format to NormalizedSecurityEvent.
 */
export function mapNormalizedEventResponse(
  res: NormalizedEventResponse
): NormalizedSecurityEvent {
  const safeMetadata = sanitizeEventMetadata(res.metadata);
  const rawEnrichment =
    res.enrichment ?? (safeMetadata.enrichment as unknown) ?? null;
  const rawEnrichmentObj =
    rawEnrichment && typeof rawEnrichment === "object" && !Array.isArray(rawEnrichment)
      ? (rawEnrichment as Record<string, unknown>)
      : null;
  const enrichmentStatus =
    typeof res.enrichment_status === "string"
      ? res.enrichment_status
      : typeof rawEnrichmentObj?.enrichment_status === "string"
        ? rawEnrichmentObj.enrichment_status
        : typeof rawEnrichmentObj?.status === "string"
          ? rawEnrichmentObj.status
          : null;

  const normalizedStatus =
    typeof res.normalization_status === "string" && res.normalization_status.trim()
      ? res.normalization_status
      : undefined;

  return {
    event_id: asOptionalString(res.event_id),
    ingestion_id: typeof res.ingestion_id === "string" ? res.ingestion_id : "",
    raw_envelope_id:
      typeof res.raw_envelope_id === "number" && Number.isFinite(res.raw_envelope_id)
        ? res.raw_envelope_id
        : undefined,
    timestamp: asSafeTimestampString(res.timestamp),
    source:
      typeof res.source_type === "string" && res.source_type.trim()
        ? res.source_type.trim().toLowerCase()
        : "unknown",
    sensor_id: asOptionalString(res.sensor_id),
    event_category: asOptionalString(res.event_category),
    event_type: asOptionalString(res.event_type),
    host: asOptionalString(res.host),
    user: asOptionalString(res.user),
    source_ip: asOptionalString(res.source_ip),
    destination_ip: asOptionalString(res.destination_ip),
    source_port: asValidPortNumber(res.source_port),
    destination_port: asValidPortNumber(res.destination_port),
    protocol: asOptionalString(res.protocol),
    process: asOptionalString(res.process),
    file_hash: asOptionalString(res.file_hash),
    domain: asOptionalString(res.domain),
    command_line: asOptionalString(res.command_line),
    severity: asValidSeverityRating(res.severity),
    metadata: safeMetadata,
    normalization_status: normalizedStatus,
    warnings: asStringArray(res.normalization_warnings) ?? [],
    errors: asStringArray(res.normalization_errors) ?? [],
    enrichment_status: enrichmentStatus,
    enrichment: normalizeEnrichmentContext(rawEnrichment, enrichmentStatus),
    created_at: asSafeTimestampString(res.created_at) ?? undefined,
  };
}

function sanitizeQueryLimit(limit: unknown): number {
  if (typeof limit !== "number" || !Number.isFinite(limit)) {
    return DEFAULT_RECENT_EVENTS_LIMIT;
  }
  return Math.max(1, Math.min(Math.floor(limit), MAX_QUERY_LIMIT));
}

function sanitizeQueryOffset(offset: unknown): number {
  if (typeof offset !== "number" || !Number.isFinite(offset)) {
    return 0;
  }
  return Math.max(0, Math.min(Math.floor(offset), MAX_QUERY_OFFSET));
}

/**
 * Builds a URL query string for GET /api/v1/events/normalized from non-empty params.
 */
export function buildNormalizedEventsQueryString(
  params: NormalizedEventsQueryParams = {}
): string {
  const searchParams = new URLSearchParams();
  const safeLimit = sanitizeQueryLimit(params.limit);
  searchParams.set("limit", String(safeLimit));

  const safeOffset = sanitizeQueryOffset(params.offset);
  if (safeOffset > 0) {
    searchParams.set("offset", String(safeOffset));
  }

  const trimmedSearch = params.search?.trim();
  if (trimmedSearch && !UNSAFE_CONTROL_CHAR_RE.test(trimmedSearch)) {
    searchParams.set("search", trimmedSearch.slice(0, MAX_SEARCH_LENGTH));
  }

  const trimmedSource = params.source_type?.trim();
  if (trimmedSource && !UNSAFE_CONTROL_CHAR_RE.test(trimmedSource)) {
    searchParams.set("source_type", trimmedSource);
  }

  const trimmedNormStatus = params.normalization_status?.trim();
  if (trimmedNormStatus && !UNSAFE_CONTROL_CHAR_RE.test(trimmedNormStatus)) {
    searchParams.set("normalization_status", trimmedNormStatus);
  }

  const trimmedCategory = params.event_category?.trim();
  if (trimmedCategory && !UNSAFE_CONTROL_CHAR_RE.test(trimmedCategory)) {
    searchParams.set("event_category", trimmedCategory);
  }

  const cleanedEventType = params.event_type?.trim().toLowerCase();
  if (cleanedEventType && !UNSAFE_CONTROL_CHAR_RE.test(cleanedEventType)) {
    searchParams.set("event_type", cleanedEventType.slice(0, MAX_EVENT_TYPE_LENGTH));
  }

  if (
    typeof params.severity === "number" &&
    Number.isInteger(params.severity) &&
    params.severity >= 1 &&
    params.severity <= 5
  ) {
    searchParams.set("severity", String(params.severity));
  }

  const trimmedHost = params.host?.trim();
  if (trimmedHost && !UNSAFE_CONTROL_CHAR_RE.test(trimmedHost)) {
    searchParams.set("host", trimmedHost.slice(0, MAX_HOST_LENGTH));
  }

  const cleanedDomain = params.domain?.trim().replace(/\.+$/, "").toLowerCase();
  if (cleanedDomain && !UNSAFE_CONTROL_CHAR_RE.test(cleanedDomain)) {
    searchParams.set("domain", cleanedDomain.slice(0, MAX_DOMAIN_LENGTH));
  }

  const trimmedIp = params.ip?.trim();
  if (trimmedIp && !UNSAFE_CONTROL_CHAR_RE.test(trimmedIp)) {
    searchParams.set("ip", trimmedIp.slice(0, MAX_IP_LENGTH));
  }

  const trimmedSourceIp = params.source_ip?.trim();
  if (trimmedSourceIp && !UNSAFE_CONTROL_CHAR_RE.test(trimmedSourceIp)) {
    searchParams.set("source_ip", trimmedSourceIp.slice(0, MAX_IP_LENGTH));
  }

  const trimmedDestIp = params.destination_ip?.trim();
  if (trimmedDestIp && !UNSAFE_CONTROL_CHAR_RE.test(trimmedDestIp)) {
    searchParams.set("destination_ip", trimmedDestIp.slice(0, MAX_IP_LENGTH));
  }

  const trimmedStart = params.start_time?.trim();
  if (trimmedStart && !UNSAFE_CONTROL_CHAR_RE.test(trimmedStart)) {
    searchParams.set("start_time", trimmedStart);
  }

  const trimmedEnd = params.end_time?.trim();
  if (trimmedEnd && !UNSAFE_CONTROL_CHAR_RE.test(trimmedEnd)) {
    searchParams.set("end_time", trimmedEnd);
  }

  if (params.sort_by) {
    searchParams.set("sort_by", params.sort_by);
  }

  if (params.sort_order) {
    searchParams.set("sort_order", params.sort_order);
  }

  return searchParams.toString();
}

/**
 * Queries normalized security events from GET /api/v1/events/normalized with
 * backend filter, sort, and pagination parameters.
 */
export const queryNormalizedEvents = async (
  params: NormalizedEventsQueryParams = {}
): Promise<NormalizedEventListResult> => {
  const safeLimit = sanitizeQueryLimit(params.limit);
  const safeOffset = sanitizeQueryOffset(params.offset);
  const queryString = buildNormalizedEventsQueryString({
    ...params,
    limit: safeLimit,
    offset: safeOffset,
  });

  const res = await ApiClient.get<NormalizedEventResponse[] | NormalizedEventsEnvelope>(
    `${EVENTS_NORMALIZED_ENDPOINT}?${queryString}`,
    { cache: "no-store" }
  );

  if (Array.isArray(res)) {
    const rawSlice = res.slice(0, safeLimit);
    const validRaw = rawSlice.filter(isValidWireNormalizedEvent);
    if (rawSlice.length > 0 && validRaw.length !== rawSlice.length) {
      throw new Error("Malformed response from normalized events endpoint");
    }
    const items = validRaw.map(mapNormalizedEventResponse);
    return {
      items,
      count: items.length,
      limit: safeLimit,
      offset: safeOffset,
      has_more: false,
    };
  }

  if (res && typeof res === "object" && !Array.isArray(res) && Array.isArray(res.items)) {
    const rawSlice = res.items.slice(0, safeLimit);
    const validRaw = rawSlice.filter(isValidWireNormalizedEvent);
    if (rawSlice.length > 0 && validRaw.length !== rawSlice.length) {
      throw new Error("Malformed response from normalized events endpoint");
    }
    const items = validRaw.map(mapNormalizedEventResponse);
    const resolvedTotal = sanitizeNonNegativeNumber(res.total) ?? undefined;
    const resolvedOffset = sanitizeNonNegativeNumber(res.offset) ?? safeOffset;
    const resolvedHasMore =
      typeof res.has_more === "boolean"
        ? res.has_more
        : typeof resolvedTotal === "number"
          ? resolvedOffset + items.length < resolvedTotal
          : false;
    return {
      items,
      count: sanitizeNonNegativeNumber(res.count) ?? items.length,
      limit: sanitizeNonNegativeNumber(res.limit) ?? safeLimit,
      total: resolvedTotal,
      offset: resolvedOffset,
      has_more: resolvedHasMore,
    };
  }

  throw new Error("Malformed response from normalized events endpoint");
};

/**
 * Retrieves recent normalized security events from GET /api/v1/events/normalized.
 */
export const fetchNormalizedEvents = async (
  limit = DEFAULT_RECENT_EVENTS_LIMIT
): Promise<NormalizedSecurityEvent[]> => {
  const result = await queryNormalizedEvents({ limit });
  return result.items;
};

/**
 * Retrieves a single normalized security event by event_id from
 * GET /api/v1/events/normalized/{event_id}.
 */
export const fetchNormalizedEventById = async (
  eventId: string
): Promise<NormalizedSecurityEvent> => {
  const trimmedId = validateResourceIdentifier(
    eventId,
    "Event ID is required",
    "Invalid event ID"
  );
  if (/\s/.test(trimmedId)) {
    throw new Error("Invalid event ID");
  }
  const res = await ApiClient.get<NormalizedEventResponse>(
    `${EVENTS_NORMALIZED_ENDPOINT}/${encodeURIComponent(trimmedId)}`,
    { cache: "no-store" }
  );
  if (!isValidWireNormalizedEvent(res)) {
    throw new Error("Malformed response from normalized event endpoint");
  }
  if (
    typeof res.event_id === "string" &&
    res.event_id.trim() &&
    res.event_id.trim().toLowerCase() !== trimmedId.toLowerCase()
  ) {
    throw new Error("Malformed response from normalized event endpoint");
  }
  return mapNormalizedEventResponse(res);
};

/**
 * Retrieves enrichment context for a normalized event from
 * GET /api/v1/events/normalized/{event_id}/enrichment.
 */
export const fetchNormalizedEventEnrichment = async (
  eventId: string
): Promise<EventEnrichmentContext> => {
  const trimmedId = validateResourceIdentifier(
    eventId,
    "Event ID is required",
    "Invalid event ID"
  );
  const res = await ApiClient.get<Record<string, unknown>>(
    `${EVENTS_NORMALIZED_ENDPOINT}/${encodeURIComponent(trimmedId)}/enrichment`,
    { cache: "no-store" }
  );
  if (
    !res ||
    typeof res !== "object" ||
    Array.isArray(res) ||
    (typeof res.enrichment_status !== "string" &&
      typeof res.status !== "string" &&
      typeof res.enrichment_id !== "string")
  ) {
    throw new Error("Malformed response from normalized event enrichment endpoint");
  }
  const mapped = normalizeEnrichmentContext(res);
  if (!mapped) {
    throw new Error("Malformed response from normalized event enrichment endpoint");
  }
  return mapped;
};

/**
 * Triggers or retries deterministic enrichment for a normalized event via
 * POST /api/v1/events/normalized/{event_id}/enrich.
 */
export const retryNormalizedEventEnrichment = async (
  eventId: string,
  forceRetry = false
): Promise<EventEnrichmentContext> => {
  const trimmedId = validateResourceIdentifier(
    eventId,
    "Event ID is required",
    "Invalid event ID"
  );
  const suffix = forceRetry ? "?force_retry=true" : "";
  const res = await ApiClient.post<Record<string, unknown>>(
    `${EVENTS_NORMALIZED_ENDPOINT}/${encodeURIComponent(trimmedId)}/enrich${suffix}`
  );
  if (
    !res ||
    typeof res !== "object" ||
    Array.isArray(res) ||
    (typeof res.enrichment_status !== "string" &&
      typeof res.status !== "string" &&
      typeof res.enrichment_id !== "string")
  ) {
    throw new Error("Malformed response from event enrich endpoint");
  }
  const mapped = normalizeEnrichmentContext(res);
  if (!mapped) {
    throw new Error("Malformed response from event enrich endpoint");
  }
  return mapped;
};

/**
 * Masks common secret, token, password, credential-flag, and DSN patterns
 * in text before displaying or logging telemetry/diagnostic strings.
 */
function redactSecretPatterns(value: string): string {
  return value
    .replace(/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/gi, "[REDACTED PRIVATE KEY]")
    .replace(/\bBearer\s+\S+/gi, "Bearer [REDACTED]")
    .replace(/(authorization)\s*:\s*Bearer\s*\[REDACTED\]/gi, "$1=[REDACTED]")
    .replace(
      /(bearer|token|api[_-]?key|secret|password|passwd|credential|private[_-]?key|authorization|\bauth)\s*[:=]\s*\S+/gi,
      "$1=[REDACTED]"
    )
    .replace(
      /(--?(?:password|passwd|secret|token|api[_-]?key|apikey|auth[_-]?token))\s+(?![-=])(\S+)/gi,
      "$1 [REDACTED]"
    )
    .replace(
      /((?:https?|postgresql(?:\+\w+)?|postgres|mysql(?:\+\w+)?|redis|rediss|amqps?|mongodb(?:\+\w+)?):\/\/)[^/\s@]+:[^/\s@]+@/gi,
      "$1[REDACTED]@"
    )
    .replace(
      /(^|[^A-Za-z0-9])(?:eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}|(?:gh[pousr])_[A-Za-z0-9]{8,}|github_pat_[A-Za-z0-9_]{8,}|glpat-[A-Za-z0-9_-]{8,}|npm_[A-Za-z0-9]{8,}|A[KS]IA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{8,}|AIza[0-9A-Za-z_-]{12,}|sk-[A-Za-z0-9_-]{8,})\b/g,
      "$1[REDACTED]"
    );
}

export function redactSensitiveText(value: string): string {
  // 1. Strip variation selectors, tag chars, word joiners, and soft hyphens (SEC-D86-02 parity).
  let working = value.replace(EXTENDED_INVISIBLE_SMUGGLING_RE, "");
  // 2. Neutralize invisible-char-split secrets (e.g. "s\u200bk-...") per token span without
  //    collapsing legacy Bidi-to-space separation on benign non-secret spans (SEC-D87-01 parity).
  working = working.replace(/\S+/g, (token) => {
    ALL_INVISIBLE_SMUGGLING_RE.lastIndex = 0;
    if (!ALL_INVISIBLE_SMUGGLING_RE.test(token)) {
      return token;
    }
    ALL_INVISIBLE_SMUGGLING_RE.lastIndex = 0;
    const deobfuscated = token.replace(ALL_INVISIBLE_SMUGGLING_RE, "");
    const redactedDeobfuscated = redactSecretPatterns(deobfuscated);
    return redactedDeobfuscated !== deobfuscated ? redactedDeobfuscated : token;
  });
  return redactSecretPatterns(working);
}

/**
 * Sanitizes provider/RAG diagnostic error text so credentials, internal service URLs
 * (`:11434`, `:6333`, loopback/internal hostnames), and stack traces are never exposed to users.
 */
const INTERNAL_SERVICE_URL_RE =
  /\bhttps?:\/\/[^\s,;)"']*(?::(?:11434|6333|5432|6379|9092)|(?:127\.0\.0\.1|localhost|internal-ollama|ollama|qdrant)(?:[:/][^\s,;)"']*)?)/gi;
const STACK_TRACE_LINE_RE =
  /(?:traceback\s*\(most recent call last\)|^\s*File\s+"[^"]+",\s*line\s+\d+|\bat\s+[A-Za-z0-9_$.<>]+\s*\([^)]+:\d+:\d+\))/i;

export function sanitizeProviderDiagnosticMessage(
  value: unknown,
  maxLength = 256
): string | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  if (!trimmed) return null;
  const firstLineRaw = trimmed.split(/\r?\n/)[0]?.trim() ?? "";
  if (!firstLineRaw) return null;
  if (STACK_TRACE_LINE_RE.test(firstLineRaw)) {
    return "Internal service error occurred.";
  }
  const withoutUrls = redactSensitiveText(firstLineRaw).replace(
    INTERNAL_SERVICE_URL_RE,
    "[internal-service-url]"
  );
  return sanitizeOperationalText(withoutUrls, maxLength);
}

export type LlmProviderHttpErrorKind =
  | "authentication_required"
  | "authorization_denied"
  | "validation_rejected"
  | "provider_unavailable"
  | "malformed_provider_response"
  | "provider_timeout"
  | "client_timeout"
  | "network_error"
  | "malformed_response"
  | "unexpected_error";

export interface ClassifiedLlmProviderError {
  kind: LlmProviderHttpErrorKind;
  title: string;
  message: string;
  httpStatus: number | null;
  retryable: boolean;
  requiresSignIn: boolean;
  correlationId?: string;
}

/**
 * Classifies LLM/RAG transport and HTTP failures according to DJ's finalized PROVIDER-TIMEOUT-01
 * backend contract:
 *   - 401 -> authentication_required (sign-in required, non-retryable)
 *   - 403 -> authorization_denied (RBAC denied, non-retryable)
 *   - 422 -> validation_rejected (non-retryable)
 *   - 503 -> provider_unavailable (connect refused/DNS/connect timeout/offline) or
 *            malformed_provider_response (when backend error.category === "malformed_response", retryable=false)
 *   - 504 -> provider_timeout (post-connect read/write/pool timeout, retryable=true)
 */
export function classifyLlmProviderHttpError(
  err: unknown,
  fallbackMessage = "Unable to complete AI foundation request."
): ClassifiedLlmProviderError {
  if (err instanceof ApiError) {
    if (err.status === 401) {
      return {
        kind: "authentication_required",
        title: "Authentication Required",
        message: "Sign in to access AI foundation endpoints (HTTP 401).",
        httpStatus: 401,
        retryable: false,
        requiresSignIn: true,
        correlationId: err.correlationId,
      };
    }
    if (err.status === 403) {
      return {
        kind: "authorization_denied",
        title: "Access Denied",
        message: "Your current role does not permit this AI foundation action (HTTP 403).",
        httpStatus: 403,
        retryable: false,
        requiresSignIn: false,
        correlationId: err.correlationId,
      };
    }
    if (err.status === 422) {
      return {
        kind: "validation_rejected",
        title: "Validation Rejected (HTTP 422)",
        message: "Request or structured output failed deterministic validation (HTTP 422).",
        httpStatus: 422,
        retryable: false,
        requiresSignIn: false,
        correlationId: err.correlationId,
      };
    }
    if (err.status === 504) {
      return {
        kind: "provider_timeout",
        title: "Provider Request Timed Out (HTTP 504)",
        message: "Provider accepted the connection but exceeded its response deadline (HTTP 504).",
        httpStatus: 504,
        retryable: true,
        requiresSignIn: false,
        correlationId: err.correlationId,
      };
    }
    if (err.status === 503) {
      const dataObj = isPlainJsonObject(err.data) ? err.data : null;
      const errObj = dataObj && isPlainJsonObject(dataObj.error) ? dataObj.error : null;
      const rawCat =
        typeof errObj?.category === "string" ? errObj.category.trim().toLowerCase() : "";
      const isMalformedProvider = rawCat === "malformed_response";
      const safeDetail = sanitizeProviderDiagnosticMessage(
        errObj?.message ??
          (typeof dataObj?.detail === "string" ? dataObj.detail : null) ??
          (typeof dataObj?.message === "string" ? dataObj.message : null),
        256
      );
      return {
        kind: isMalformedProvider ? "malformed_provider_response" : "provider_unavailable",
        title: isMalformedProvider
          ? "Malformed Provider Response (HTTP 503)"
          : "LLM Service Unavailable (HTTP 503)",
        message:
          safeDetail ??
          (isMalformedProvider
            ? "Upstream provider returned an invalid JSON payload (HTTP 503)."
            : "Configured provider is currently unreachable or unavailable (HTTP 503)."),
        httpStatus: 503,
        retryable: isMalformedProvider
          ? false
          : typeof errObj?.retryable === "boolean"
            ? errObj.retryable
            : true,
        requiresSignIn: false,
        correlationId: err.correlationId,
      };
    }
  }
  if (err instanceof Error && /Malformed response/i.test(err.message)) {
    return {
      kind: "malformed_response",
      title: "Malformed Response",
      message: "Backend returned a malformed or incomplete AI foundation payload.",
      httpStatus: null,
      retryable: false,
      requiresSignIn: false,
    };
  }
  const classified = classifyApiFailure(err, fallbackMessage);
  if (classified.category === "timeout") {
    return {
      kind: "client_timeout",
      title: "Request Timed Out",
      message: classified.userMessage,
      httpStatus: null,
      retryable: true,
      requiresSignIn: false,
      correlationId: classified.correlationId,
    };
  }
  if (classified.category === "network") {
    return {
      kind: "network_error",
      title: "Network Error",
      message: classified.userMessage,
      httpStatus: null,
      retryable: true,
      requiresSignIn: false,
      correlationId: classified.correlationId,
    };
  }
  return {
    kind: "unexpected_error",
    title: classified.label || "Unexpected Error",
    message: classified.userMessage,
    httpStatus: classified.httpStatus ?? null,
    retryable: false,
    requiresSignIn: false,
    correlationId: classified.correlationId,
  };
}

/**
 * Sanitizes operational text/messages so credentials, bearer tokens, URL auth,
 * provider keys, and multi-line exception traces are never surfaced in UI telemetry.
 */
export function sanitizeOperationalText(value: unknown, maxLength = 120): string | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  if (!trimmed) return null;

  const redacted = redactSensitiveText(trimmed);

  const firstLine = redacted.split(/\r?\n/)[0]?.trim() ?? "";
  if (!firstLine) return null;
  return firstLine.length > maxLength ? `${firstLine.slice(0, maxLength - 3)}...` : firstLine;
}

/**
 * Sanitizes operational failure categories so credentials, bearer tokens,
 * query secrets, and raw stack traces are never surfaced in UI telemetry.
 */
export function sanitizeFailureCategory(value: unknown): string | null {
  return sanitizeOperationalText(value, 120);
}

/**
 * Maps an unknown backend provider-status entry into a safe operational status contract.
 * Ignores sensitive fields such as credentials, auth headers, and raw payloads.
 */
export function normalizeProviderStatus(raw: unknown): ThreatIntelProviderStatus | null {
  if (!raw || typeof raw !== "object") return null;
  const obj = raw as Record<string, unknown>;
  const providerId =
    typeof obj.provider_id === "string"
      ? obj.provider_id.trim()
      : typeof obj.id === "string"
        ? obj.id.trim()
        : typeof obj.provider === "string"
          ? obj.provider.trim()
          : "";
  if (!providerId) return null;

  const enabled = typeof obj.enabled === "boolean" ? obj.enabled : true;
  const rawStatus =
    typeof obj.operational_state === "string" && obj.operational_state.trim()
      ? obj.operational_state.trim().toLowerCase()
      : typeof obj.status === "string" && obj.status.trim()
        ? obj.status.trim().toLowerCase()
        : enabled
          ? "degraded"
          : "disabled";
  const circuitRaw =
    typeof obj.circuit_breaker_state === "string"
      ? obj.circuit_breaker_state
      : typeof obj.circuit_state === "string"
        ? obj.circuit_state
        : null;
  const rawFailureCategory =
    obj.failure_category ?? obj.last_failure_category ?? obj.error_category;
  const sanitizedFailure =
    typeof rawFailureCategory === "string" &&
      rawFailureCategory.trim().toLowerCase() === "none"
      ? null
      : sanitizeFailureCategory(rawFailureCategory);

  const mapped: ThreatIntelProviderStatus = {
    provider_id: providerId,
    provider_name:
      typeof obj.provider_name === "string"
        ? obj.provider_name
        : typeof obj.name === "string"
          ? obj.name
          : null,
    enabled,
    status: !enabled && rawStatus !== "disabled" ? "disabled" : rawStatus,
    circuit_breaker_state: circuitRaw ? circuitRaw.trim().toLowerCase() : null,
    last_success_at:
      typeof obj.last_success_at === "string"
        ? obj.last_success_at
        : typeof obj.last_successful_lookup_at === "string"
          ? obj.last_successful_lookup_at
          : null,
    failure_category: sanitizedFailure,
    is_live: typeof obj.is_live === "boolean" ? obj.is_live : null,
    retry_count:
      sanitizeNonNegativeNumber(obj.retry_count) ??
      sanitizeNonNegativeNumber(obj.total_retries),
    retry_exhausted:
      typeof obj.retry_exhausted === "boolean" ? obj.retry_exhausted : null,
  };

  if (typeof obj.provider_version === "string") {
    mapped.provider_version = obj.provider_version;
  }
  if (typeof obj.configured === "boolean") {
    mapped.configured = obj.configured;
  }
  if (typeof obj.is_mock === "boolean") {
    mapped.is_mock = obj.is_mock;
  }
  const consecutiveFailures = sanitizeNonNegativeNumber(obj.consecutive_failures);
  if (consecutiveFailures !== null) {
    mapped.consecutive_failures = consecutiveFailures;
  }
  const totalRequests = sanitizeNonNegativeNumber(obj.total_requests);
  if (totalRequests !== null) {
    mapped.total_requests = totalRequests;
  }
  const totalFailures = sanitizeNonNegativeNumber(obj.total_failures);
  if (totalFailures !== null) {
    mapped.total_failures = totalFailures;
  }
  if (typeof obj.last_failure_at === "string") {
    mapped.last_failure_at = obj.last_failure_at;
  }
  const cooldownSeconds = sanitizeNonNegativeNumber(obj.cooldown_remaining_seconds);
  if (cooldownSeconds !== null) {
    mapped.cooldown_remaining_seconds = cooldownSeconds;
  }
  if (typeof obj.last_error_summary === "string") {
    mapped.last_error_summary = sanitizeFailureCategory(obj.last_error_summary);
  }
  const lastDurationMs = sanitizeNonNegativeNumber(obj.last_duration_ms);
  if (lastDurationMs !== null) {
    mapped.last_duration_ms = lastDurationMs;
  }

  return mapped;
}

/** Normalizes either an array or `{ providers: [...] }` envelope into safe operational records. */
export function normalizeProviderStatusList(raw: unknown): ThreatIntelProviderStatus[] {
  const list = Array.isArray(raw)
    ? raw
    : raw && typeof raw === "object" && Array.isArray((raw as Record<string, unknown>).providers)
      ? ((raw as Record<string, unknown>).providers as unknown[])
      : [];

  return list
    .map((entry) => normalizeProviderStatus(entry))
    .filter((entry): entry is ThreatIntelProviderStatus => entry !== null);
}

/**
 * Fetches Threat Intelligence provider operational diagnostics from
 * GET /api/v1/events/threat-intelligence/providers.
 * Returns `{ supported: false, providers: [] }` cleanly if the endpoint returns 404/501.
 */
export const fetchThreatIntelProvidersStatus =
  async (): Promise<ThreatIntelProvidersStatusResult> => {
    try {
      const res = await ApiClient.get<Record<string, unknown> | unknown[]>(
        TI_PROVIDERS_STATUS_ENDPOINT,
        { cache: "no-store" }
      );
      if (!res || (typeof res !== "object" && !Array.isArray(res))) {
        throw new Error("Malformed response from TI provider status endpoint");
      }
      const obj = !Array.isArray(res) ? res : null;
      if (obj && !Array.isArray(obj.providers)) {
        throw new Error("Malformed response from TI provider status endpoint");
      }
      return {
        supported: true,
        ti_enabled: typeof obj?.ti_enabled === "boolean" ? obj.ti_enabled : undefined,
        policy:
          obj?.policy && typeof obj.policy === "object" && !Array.isArray(obj.policy)
            ? (obj.policy as Record<string, unknown>)
            : null,
        providers: normalizeProviderStatusList(res),
        generated_at: typeof obj?.generated_at === "string" ? obj.generated_at : null,
      };
    } catch (error) {
      if (error instanceof ApiError && (error.status === 404 || error.status === 501)) {
        return { supported: false, providers: [] };
      }
      throw error;
    }
  };

function resolveAiOperationalState(
  rawStatus: unknown,
  enabled: boolean | null,
  configured: boolean | null,
  httpStatus: number
): AiProviderOperationalState {
  if (enabled === false) return "disabled";
  if (configured === false) return "unconfigured";

  const normalized =
    typeof rawStatus === "string" ? rawStatus.trim().toLowerCase() : "";

  switch (normalized) {
    case "disabled":
      return "disabled";
    case "unconfigured":
    case "not_configured":
    case "missing_config":
      return "unconfigured";
    case "ready":
    case "ok":
    case "healthy":
    case "available":
    case "connected":
      return httpStatus === 503 ? "unavailable" : "ready";
    case "unavailable":
    case "degraded":
    case "unreachable":
    case "offline":
      return "unavailable";
    case "error":
    case "failed":
    default:
      return normalized === "" && enabled === null && configured === null
        ? "error"
        : normalized === ""
          ? httpStatus === 503
            ? "unavailable"
            : "error"
          : "error";
  }
}

/**
 * Maps a raw Day 12 AI/LLM provider status payload into sanitized UI metadata.
 * Never exposes credentials, prompts, generated text, or raw exception traces.
 */
export function normalizeAiProviderStatus(
  raw: unknown,
  httpStatus = 200
): AiProviderStatus {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error("Malformed response from AI provider status endpoint");
  }

  const obj = raw as Record<string, unknown>;
  const enabled = typeof obj.enabled === "boolean" ? obj.enabled : null;
  const configured = typeof obj.configured === "boolean" ? obj.configured : null;
  const available = typeof obj.available === "boolean" ? obj.available : null;
  const rawState = obj.status ?? obj.readiness ?? obj.state;
  const errorObj =
    obj.error && typeof obj.error === "object" && !Array.isArray(obj.error)
      ? (obj.error as Record<string, unknown>)
      : null;

  const hasRecognizableField =
    enabled !== null ||
    configured !== null ||
    typeof rawState === "string" ||
    typeof obj.provider === "string" ||
    typeof obj.provider_name === "string" ||
    typeof obj.model === "string" ||
    typeof obj.model_name === "string";

  if (!hasRecognizableField) {
    throw new Error("Malformed response from AI provider status endpoint");
  }

  let resolvedStatus = resolveAiOperationalState(rawState, enabled, configured, httpStatus);
  if (available === false && resolvedStatus === "ready") {
    resolvedStatus = "unavailable";
  }

  return {
    provider: sanitizeOperationalText(obj.provider_name ?? obj.provider, 80),
    model: sanitizeOperationalText(
      obj.model_name ?? obj.model ?? obj.configured_model,
      100
    ),
    status: resolvedStatus,
    enabled,
    configured,
    message: sanitizeOperationalText(
      obj.status_message ?? obj.safe_message ?? obj.message ?? errorObj?.message,
      180
    ),
    checked_at: sanitizeOperationalText(
      obj.last_checked_at ?? obj.checked_at ?? obj.last_check_at ?? obj.timestamp,
      64
    ),
  };
}

/**
 * Fetches AI/LLM provider readiness metadata from the Day 12 provider-status endpoint.
 * - HTTP 404 / 501 returns `{ supported: false }` distinctly from transport/server errors.
 * - HTTP 503 with structured status payload normalizes conservatively (never 'ready').
 * - Other errors (5xx/network/malformed JSON) throw so callers display an error state.
 */
export const fetchAiProviderStatus = async (
  endpoint = AI_PROVIDER_STATUS_ENDPOINT
): Promise<AiProviderStatusResult> => {
  try {
    const res = await ApiClient.get<Record<string, unknown>>(endpoint, {
      cache: "no-store",
    });
    return {
      supported: true,
      data: normalizeAiProviderStatus(res, 200),
    };
  } catch (error) {
    if (error instanceof ApiError) {
      if (error.status === 404 || error.status === 501) {
        return { supported: false };
      }
      if (error.status === 503 && error.data && typeof error.data === "object") {
        const payload = error.data as Record<string, unknown>;
        const detail =
          payload.detail && typeof payload.detail === "object" && !Array.isArray(payload.detail)
            ? payload.detail
            : payload;
        try {
          return {
            supported: true,
            data: normalizeAiProviderStatus(detail, 503),
          };
        } catch {
          throw error;
        }
      }
    }
    throw error;
  }
};

// ---------------------------------------------------------------------------
// Deterministic Detection Foundation Endpoints (Day 28)
// Aligned strictly with backend/app/detection/contracts.py & detections.py
// ---------------------------------------------------------------------------

function normalizeDetectionEvidenceRef(raw: unknown): DetectionEvidenceRef | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const obj = raw as Record<string, unknown>;
  const eventId = typeof obj.event_id === "string" ? obj.event_id.trim() : "";
  if (!eventId) return null;
  return {
    event_id: eventId,
    timestamp: asSafeTimestampString(obj.timestamp) ?? "",
    host: typeof obj.host === "string" ? obj.host : "",
    event_type: typeof obj.event_type === "string" ? obj.event_type : "",
  };
}

function normalizeDetectionRecord(raw: unknown): DetectionResponse | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const obj = raw as Record<string, unknown>;
  const detectionId = typeof obj.detection_id === "string" ? obj.detection_id.trim() : "";
  const ruleId = typeof obj.rule_id === "string" ? obj.rule_id.trim() : "";
  const ruleName = typeof obj.rule_name === "string" ? obj.rule_name.trim() : "";
  if (!detectionId || !ruleId || !ruleName) return null;

  const severity = asValidSeverityRating(obj.severity);
  const status =
    typeof obj.status === "string" ? obj.status.trim().toLowerCase() : "";
  if (
    severity === null ||
    !VALID_LIFECYCLE_STATUSES.has(status as DetectionLifecycleStatus)
  ) {
    return null;
  }

  const rawEvidenceIds = Array.isArray(obj.evidence_event_ids)
    ? obj.evidence_event_ids.filter(
        (id): id is string => typeof id === "string" && id.trim().length > 0
      )
    : [];
  const rawEvidenceRefs = Array.isArray(obj.evidence_refs)
    ? obj.evidence_refs
        .map(normalizeDetectionEvidenceRef)
        .filter((ref): ref is DetectionEvidenceRef => ref !== null)
    : [];

  return {
    detection_id: detectionId,
    rule_id: ruleId,
    rule_name: ruleName,
    severity,
    detection_timestamp: asSafeTimestampString(obj.detection_timestamp) ?? "",
    first_observed_timestamp: asSafeTimestampString(obj.first_observed_timestamp) ?? "",
    last_observed_timestamp: asSafeTimestampString(obj.last_observed_timestamp) ?? "",
    matched_event_count: sanitizeNonNegativeNumber(obj.matched_event_count) ?? 0,
    source_ip: typeof obj.source_ip === "string" ? obj.source_ip : null,
    destination_ip: typeof obj.destination_ip === "string" ? obj.destination_ip : null,
    destination_port: asValidPortNumber(obj.destination_port),
    host: typeof obj.host === "string" ? obj.host : null,
    user: typeof obj.user === "string" ? obj.user : null,
    domain: typeof obj.domain === "string" ? obj.domain : null,
    matched_condition_summary:
      typeof obj.matched_condition_summary === "string" ? obj.matched_condition_summary : "",
    evidence_event_ids: rawEvidenceIds,
    evidence_refs: rawEvidenceRefs,
    status,
    status_updated_at: asSafeTimestampString(obj.status_updated_at),
    status_updated_by: sanitizeOperationalText(obj.status_updated_by, 128),
    status_reason: sanitizeOperationalText(
      obj.status_reason,
      MAX_DETECTION_STATUS_REASON_LENGTH
    ),
    ...(obj.tenant_id !== undefined
      ? { tenant_id: asOptionalSafeStringOrNull(obj.tenant_id, 128) ?? null }
      : {}),
    created_at: asSafeTimestampString(obj.created_at) ?? "",
    updated_at: asSafeTimestampString(obj.updated_at) ?? "",
  };
}

function normalizeDetectionRuleSummary(raw: unknown): DetectionRuleSummary | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const obj = raw as Record<string, unknown>;
  const ruleId = typeof obj.rule_id === "string" ? obj.rule_id.trim() : "";
  const ruleName = typeof obj.rule_name === "string" ? obj.rule_name.trim() : "";
  if (!ruleId || !ruleName) return null;

  const severity = asValidSeverityRating(obj.severity);
  if (severity === null) return null;

  return {
    rule_id: ruleId,
    rule_name: ruleName,
    description: typeof obj.description === "string" ? obj.description : "",
    severity,
    enabled: typeof obj.enabled === "boolean" ? obj.enabled : true,
    rule_type:
      typeof obj.rule_type === "string" && obj.rule_type.trim()
        ? obj.rule_type.trim().toLowerCase()
        : "single_event",
    target_event_types: asStringArray(obj.target_event_types) ?? [],
    required_fields: asStringArray(obj.required_fields) ?? [],
    matching_conditions:
      typeof obj.matching_conditions === "string" ? obj.matching_conditions : "",
    window_seconds: sanitizeNonNegativeNumber(obj.window_seconds),
    threshold: sanitizeNonNegativeNumber(obj.threshold) ?? 1,
  };
}

/**
 * Builds a validated query string for GET /api/v1/detections using only
 * parameters accepted by backend DetectionQueryParams.
 */
export function buildDetectionsQueryString(params: DetectionQueryParams = {}): string {
  const searchParams = new URLSearchParams();
  const safeLimit = sanitizeQueryLimit(params.limit);
  searchParams.set("limit", String(safeLimit));

  const safeOffset = sanitizeQueryOffset(params.offset);
  if (safeOffset > 0) {
    searchParams.set("offset", String(safeOffset));
  }

  const trimmedRuleId = params.rule_id?.trim();
  if (trimmedRuleId && !UNSAFE_CONTROL_CHAR_RE.test(trimmedRuleId)) {
    searchParams.set("rule_id", trimmedRuleId.slice(0, MAX_RULE_ID_LENGTH));
  }

  if (
    typeof params.severity === "number" &&
    Number.isInteger(params.severity) &&
    params.severity >= 1 &&
    params.severity <= 5
  ) {
    searchParams.set("severity", String(params.severity));
  }

  const trimmedStatus = params.status?.trim().toLowerCase();
  if (trimmedStatus && !UNSAFE_CONTROL_CHAR_RE.test(trimmedStatus)) {
    searchParams.set("status", trimmedStatus);
  }

  const trimmedStart = params.start_time?.trim();
  if (trimmedStart && !UNSAFE_CONTROL_CHAR_RE.test(trimmedStart)) {
    searchParams.set("start_time", trimmedStart);
  }

  const trimmedEnd = params.end_time?.trim();
  if (trimmedEnd && !UNSAFE_CONTROL_CHAR_RE.test(trimmedEnd)) {
    searchParams.set("end_time", trimmedEnd);
  }

  if (params.sort_by) {
    searchParams.set("sort_by", params.sort_by);
  }

  if (params.sort_order) {
    searchParams.set("sort_order", params.sort_order);
  }

  const trimmedTenantId = typeof params.tenant_id === "string" ? params.tenant_id.trim() : "";
  if (trimmedTenantId && !UNSAFE_CONTROL_CHAR_RE.test(trimmedTenantId)) {
    searchParams.set("tenant_id", trimmedTenantId.slice(0, 128));
  }

  return searchParams.toString();
}

/**
 * Retrieves registered deterministic detection rules from
 * GET /api/v1/detections/rules.
 */
export const fetchDetectionRules = async (
  enabledOnly = false
): Promise<DetectionRuleListResponse> => {
  const suffix = enabledOnly ? "?enabled_only=true" : "";
  const res = await ApiClient.get<Record<string, unknown>>(
    `${DETECTION_RULES_ENDPOINT}${suffix}`,
    { cache: "no-store" }
  );

  if (!res || typeof res !== "object" || Array.isArray(res) || !Array.isArray(res.items)) {
    throw new Error("Malformed response from detection rules endpoint");
  }

  const items = res.items
    .map(normalizeDetectionRuleSummary)
    .filter((item): item is DetectionRuleSummary => item !== null);

  if (items.length !== res.items.length) {
    throw new Error("Malformed response from detection rules endpoint");
  }

  return {
    items,
    count: sanitizeNonNegativeNumber(res.count) ?? items.length,
  };
};

/**
 * Queries persisted deterministic detection findings from GET /api/v1/detections.
 */
export const queryDetections = async (
  params: DetectionQueryParams = {}
): Promise<DetectionListResponse> => {
  const safeLimit = sanitizeQueryLimit(params.limit);
  const safeOffset = sanitizeQueryOffset(params.offset);
  const queryString = buildDetectionsQueryString({
    ...params,
    limit: safeLimit,
    offset: safeOffset,
  });

  const res = await ApiClient.get<Record<string, unknown>>(
    `${DETECTIONS_ENDPOINT}?${queryString}`,
    { cache: "no-store" }
  );

  if (!res || typeof res !== "object" || Array.isArray(res) || !Array.isArray(res.items)) {
    throw new Error("Malformed response from detections endpoint");
  }

  const items = res.items
    .map(normalizeDetectionRecord)
    .filter((item): item is DetectionResponse => item !== null);

  if (items.length !== res.items.length) {
    throw new Error("Malformed response from detections endpoint");
  }

  const resolvedOffset = sanitizeNonNegativeNumber(res.offset) ?? safeOffset;
  const resolvedLimit = sanitizeNonNegativeNumber(res.limit) ?? safeLimit;
  const resolvedTotal = sanitizeNonNegativeNumber(res.total) ?? items.length;
  const resolvedHasMore =
    typeof res.has_more === "boolean"
      ? res.has_more
      : resolvedOffset + items.length < resolvedTotal;

  return {
    items,
    count: sanitizeNonNegativeNumber(res.count) ?? items.length,
    total: resolvedTotal,
    limit: resolvedLimit,
    offset: resolvedOffset,
    has_more: resolvedHasMore,
  };
};

/**
 * Retrieves a single persisted detection finding by detection_id from
 * GET /api/v1/detections/{detection_id}.
 */
export const fetchDetectionById = async (detectionId: string): Promise<DetectionResponse> => {
  const trimmedId = validateResourceIdentifier(
    detectionId,
    "Detection ID is required",
    "Invalid detection ID"
  );
  const res = await ApiClient.get<Record<string, unknown>>(
    `${DETECTIONS_ENDPOINT}/${encodeURIComponent(trimmedId)}`,
    { cache: "no-store" }
  );
  const mapped = normalizeDetectionRecord(res);
  if (!mapped || mapped.detection_id.toLowerCase() !== trimmedId.toLowerCase()) {
    throw new Error("Malformed response from detection detail endpoint");
  }
  return mapped;
};

/**
 * Triggers controlled deterministic rule evaluation over stored normalized events via
 * POST /api/v1/detections/evaluate.
 */
export const evaluateDetections = async (
  request: DetectionEvaluationRequest = {}
): Promise<DetectionEvaluationResponse> => {
  const body: DetectionEvaluationRequest = {};
  if (typeof request.start_time === "string" && request.start_time.trim()) {
    body.start_time = request.start_time.trim();
  }
  if (typeof request.end_time === "string" && request.end_time.trim()) {
    body.end_time = request.end_time.trim();
  }
  if (Array.isArray(request.rule_ids) && request.rule_ids.length > 0) {
    const cleanedRuleIds = Array.from(
      new Set(
        request.rule_ids
          .map((id) => (typeof id === "string" ? id.trim() : ""))
          .filter((id) => id.length > 0)
      )
    );
    if (cleanedRuleIds.length > MAX_DETECTIONS_RULE_IDS) {
      throw new Error(
        `At most ${MAX_DETECTIONS_RULE_IDS} rule IDs may be targeted per evaluation request.`
      );
    }
    const invalidRuleId = cleanedRuleIds.find((id) => !isValidRuleId(id));
    if (invalidRuleId) {
      throw new Error(
        `Invalid rule_id in evaluation request (must match ${MAX_RULE_ID_LENGTH}-char backend identifier rules).`
      );
    }
    if (cleanedRuleIds.length > 0) {
      body.rule_ids = cleanedRuleIds;
    }
  }
  if (typeof request.tenant_id === "string" && request.tenant_id.trim()) {
    const trimmedTenant = request.tenant_id.trim();
    if (!UNSAFE_CONTROL_CHAR_RE.test(trimmedTenant)) {
      body.tenant_id = trimmedTenant.slice(0, 128);
    }
  }
  if (typeof request.limit === "number" && Number.isFinite(request.limit)) {
    body.limit = Math.max(
      1,
      Math.min(Math.floor(request.limit), MAX_DETECTIONS_EVALUATE_LIMIT)
    );
  } else {
    body.limit = DEFAULT_DETECTIONS_EVALUATE_LIMIT;
  }

  const res = await ApiClient.post<Record<string, unknown>>(DETECTION_EVALUATE_ENDPOINT, body);
  if (!res || typeof res !== "object" || Array.isArray(res)) {
    throw new Error("Malformed response from detection evaluation endpoint");
  }

  const evaluatedEvents = sanitizeNonNegativeNumber(res.evaluated_events);
  const rulesExecuted = sanitizeNonNegativeNumber(res.rules_executed);
  if (evaluatedEvents === null || rulesExecuted === null) {
    throw new Error("Malformed response from detection evaluation endpoint");
  }

  const ruleErrors: DetectionRuleErrorSummary[] = Array.isArray(res.rule_errors)
    ? res.rule_errors
        .filter((item): item is Record<string, unknown> => Boolean(item && typeof item === "object"))
        .map((item) => ({
          rule_id: sanitizeOperationalText(item.rule_id, MAX_RULE_ID_LENGTH) ?? "unknown_rule",
          error: sanitizeOperationalText(item.error, 180) ?? "Rule evaluation error",
        }))
    : [];

  if (res.detections !== undefined && !Array.isArray(res.detections)) {
    throw new Error("Malformed response from detection evaluation endpoint");
  }

  const detections = Array.isArray(res.detections)
    ? res.detections
        .map(normalizeDetectionRecord)
        .filter((item): item is DetectionResponse => item !== null)
    : [];

  if (Array.isArray(res.detections) && detections.length !== res.detections.length) {
    throw new Error("Malformed response from detection evaluation endpoint");
  }

  const hasAlertOrchestration = res.alert_orchestration !== undefined;
  const sanitizedOrchestration =
    res.alert_orchestration === null
      ? null
      : isPlainJsonObject(res.alert_orchestration)
        ? sanitizeBoundedDetectionJson(res.alert_orchestration)
        : null;

  return {
    evaluated_events: evaluatedEvents,
    skipped_ineligible_events: sanitizeNonNegativeNumber(res.skipped_ineligible_events) ?? 0,
    rules_executed: rulesExecuted,
    matches_found: sanitizeNonNegativeNumber(res.matches_found) ?? detections.length,
    created_count: sanitizeNonNegativeNumber(res.created_count) ?? 0,
    updated_count: sanitizeNonNegativeNumber(res.updated_count) ?? 0,
    deduplicated_count: sanitizeNonNegativeNumber(res.deduplicated_count) ?? 0,
    rule_errors: ruleErrors,
    detections,
    ...(hasAlertOrchestration ? { alert_orchestration: sanitizedOrchestration } : {}),
  };
};

// ---------------------------------------------------------------------------
// Detection Lifecycle Management Endpoints (Day 29)
// Reconciled canonical backend contract (`backend/app/api/v1/endpoints/detections.py`):
//   - GET   /api/v1/detections/{detection_id}/history
//   - PATCH /api/v1/detections/{detection_id}/status
// ---------------------------------------------------------------------------

const VALID_LIFECYCLE_STATUSES: ReadonlySet<DetectionLifecycleStatus> = new Set([
  "open",
  "acknowledged",
  "closed",
  "false_positive",
]);

function normalizeDetectionLifecycleHistoryEntry(
  raw: unknown,
  fallbackDetectionId: string
): DetectionLifecycleHistoryEntry | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const obj = raw as Record<string, unknown>;
  const previousStatus =
    typeof obj.previous_status === "string" ? obj.previous_status.trim().toLowerCase() : "";
  const newStatus =
    typeof obj.new_status === "string" ? obj.new_status.trim().toLowerCase() : "";
  if (
    !VALID_LIFECYCLE_STATUSES.has(previousStatus as DetectionLifecycleStatus) ||
    !VALID_LIFECYCLE_STATUSES.has(newStatus as DetectionLifecycleStatus)
  ) {
    return null;
  }

  const detectionId =
    typeof obj.detection_id === "string" && obj.detection_id.trim()
      ? obj.detection_id.trim()
      : fallbackDetectionId;

  const historyId =
    typeof obj.history_id === "string" && obj.history_id.trim() ? obj.history_id.trim() : null;
  const changedAt = asSafeTimestampString(obj.changed_at);

  return {
    history_id: historyId,
    detection_id: detectionId,
    previous_status: previousStatus,
    new_status: newStatus,
    changed_at: changedAt,
    actor: sanitizeOperationalText(obj.actor, 128),
    reason: sanitizeOperationalText(obj.reason, MAX_DETECTION_STATUS_REASON_LENGTH),
  };
}

/**
 * Deduplicates lifecycle history entries while preserving relative order.
 * Entries with a backend `history_id` deduplicate by ID; entries lacking one
 * deduplicate by their full transition signature so distinct repeated transitions
 * with separate IDs are never collapsed.
 */
export function deduplicateLifecycleHistoryEntries(
  entries: ReadonlyArray<DetectionLifecycleHistoryEntry>
): DetectionLifecycleHistoryEntry[] {
  const seenIds = new Set<string>();
  const seenCompositeKeys = new Set<string>();
  const deduped: DetectionLifecycleHistoryEntry[] = [];

  for (const entry of entries) {
    const historyId =
      typeof entry.history_id === "string" && entry.history_id.trim()
        ? entry.history_id.trim()
        : null;
    if (historyId) {
      if (seenIds.has(historyId)) continue;
      seenIds.add(historyId);
    } else {
      const compositeKey = `${entry.detection_id}|${entry.previous_status}|${entry.new_status}|${entry.changed_at ?? ""}|${entry.actor ?? ""}|${entry.reason ?? ""}`;
      if (seenCompositeKeys.has(compositeKey)) continue;
      seenCompositeKeys.add(compositeKey);
    }
    deduped.push(entry);
  }

  return deduped;
}

/**
 * Builds an optional validated query string for
 * GET /api/v1/detections/{detection_id}/history.
 */
export function buildDetectionLifecycleHistoryQueryString(
  params?: DetectionLifecycleHistoryQueryParams
): string {
  if (!params) return "";
  const searchParams = new URLSearchParams();

  if (params.sort_order === "asc" || params.sort_order === "desc") {
    searchParams.set("sort_order", params.sort_order);
  }
  if (typeof params.limit === "number" && Number.isFinite(params.limit)) {
    searchParams.set("limit", String(sanitizeQueryLimit(params.limit)));
  }
  if (typeof params.offset === "number" && Number.isFinite(params.offset)) {
    searchParams.set("offset", String(sanitizeQueryOffset(params.offset)));
  }

  return searchParams.toString();
}

/**
 * Fetches chronological lifecycle transition history for a persisted detection from
 * GET /api/v1/detections/{detection_id}/history.
 */
export const fetchDetectionLifecycleHistory = async (
  detectionId: string,
  params?: DetectionLifecycleHistoryQueryParams
): Promise<DetectionLifecycleHistoryResponse> => {
  const trimmedId = validateResourceIdentifier(
    detectionId,
    "Detection ID is required",
    "Invalid detection ID"
  );

  const queryString = buildDetectionLifecycleHistoryQueryString(params);
  const endpointSuffix = queryString ? `?${queryString}` : "";

  const res = await ApiClient.get<Record<string, unknown>>(
    `${DETECTIONS_ENDPOINT}/${encodeURIComponent(trimmedId)}${DETECTION_HISTORY_ENDPOINT_SUFFIX}${endpointSuffix}`,
    { cache: "no-store" }
  );

  if (!res || typeof res !== "object" || Array.isArray(res) || !Array.isArray(res.items)) {
    throw new Error("Malformed response from detection lifecycle history endpoint");
  }

  if (
    typeof res.detection_id === "string" &&
    res.detection_id.trim() &&
    res.detection_id.trim().toLowerCase() !== trimmedId.toLowerCase()
  ) {
    throw new Error("Malformed response from detection lifecycle history endpoint");
  }

  const normalized = res.items
    .map((item) => normalizeDetectionLifecycleHistoryEntry(item, trimmedId))
    .filter((entry): entry is DetectionLifecycleHistoryEntry => entry !== null);

  if (
    normalized.length !== res.items.length ||
    normalized.some((entry) => entry.detection_id.toLowerCase() !== trimmedId.toLowerCase())
  ) {
    throw new Error("Malformed response from detection lifecycle history endpoint");
  }

  // Sort deterministically according to requested order (default chronological asc)
  // while preserving server relative order when timestamps are missing or equal.
  const sortOrder = params?.sort_order === "desc" ? "desc" : "asc";
  const sortedItems = normalized
    .map((entry, idx) => {
      const parsedMs = entry.changed_at ? Date.parse(entry.changed_at) : Number.NaN;
      return {
        entry,
        idx,
        parsedMs: Number.isNaN(parsedMs) ? null : parsedMs,
      };
    })
    .sort((a, b) => {
      if (a.parsedMs !== null && b.parsedMs !== null && a.parsedMs !== b.parsedMs) {
        return sortOrder === "desc" ? b.parsedMs - a.parsedMs : a.parsedMs - b.parsedMs;
      }
      return a.idx - b.idx;
    })
    .map((wrapped) => wrapped.entry);

  const uniqueItems = deduplicateLifecycleHistoryEntries(sortedItems);

  const count = sanitizeNonNegativeNumber(res.count) ?? uniqueItems.length;
  const total = sanitizeNonNegativeNumber(res.total) ?? count;
  const offset =
    sanitizeNonNegativeNumber(res.offset) ?? sanitizeQueryOffset(params?.offset);
  const limit =
    sanitizeNonNegativeNumber(res.limit) ??
    (typeof params?.limit === "number" ? sanitizeQueryLimit(params.limit) : null);
  const hasMore =
    typeof res.has_more === "boolean" ? res.has_more : offset + uniqueItems.length < total;

  const normalizedCurrentStatus =
    typeof res.current_status === "string" && res.current_status.trim()
      ? res.current_status.trim().toLowerCase()
      : undefined;
  if (
    normalizedCurrentStatus !== undefined &&
    !VALID_LIFECYCLE_STATUSES.has(normalizedCurrentStatus as DetectionLifecycleStatus)
  ) {
    throw new Error("Malformed response from detection lifecycle history endpoint");
  }

  return {
    detection_id:
      typeof res.detection_id === "string" && res.detection_id.trim()
        ? res.detection_id.trim()
        : trimmedId,
    current_status: normalizedCurrentStatus,
    items: uniqueItems,
    count: uniqueItems.length === sortedItems.length ? count : uniqueItems.length,
    total,
    ...(limit !== null ? { limit } : {}),
    offset,
    has_more: hasMore,
  };
};

/**
 * Persists a detection lifecycle transition via
 * PATCH /api/v1/detections/{detection_id}/status and returns the validated
 * `DetectionStatusUpdateResponse` envelope without fabricating or coercing state.
 */
export const updateDetectionStatusEnvelope = async (
  detectionId: string,
  payload: DetectionStatusUpdateRequest
): Promise<DetectionStatusUpdateResponse> => {
  const trimmedId = validateResourceIdentifier(
    detectionId,
    "Detection ID is required",
    "Invalid detection ID"
  );

  const rawStatus = typeof payload?.status === "string" ? payload.status : "";
  if (!VALID_LIFECYCLE_STATUSES.has(rawStatus as DetectionLifecycleStatus)) {
    throw new Error("Invalid detection lifecycle status requested");
  }

  const body: DetectionStatusUpdateRequest = {
    status: rawStatus as DetectionLifecycleStatus,
  };
  if (
    payload?.expected_previous_status !== undefined &&
    payload?.expected_previous_status !== null
  ) {
    const rawExpected =
      typeof payload.expected_previous_status === "string"
        ? payload.expected_previous_status
        : "";
    if (!VALID_LIFECYCLE_STATUSES.has(rawExpected as DetectionLifecycleStatus)) {
      throw new Error("Invalid expected_previous_status requested");
    }
    body.expected_previous_status = rawExpected as DetectionLifecycleStatus;
  }
  if (typeof payload.reason === "string") {
    if (UNSAFE_CONTROL_CHAR_RE.test(payload.reason)) {
      throw new Error("Reason must not contain control characters");
    }
    if (payload.reason.length > MAX_DETECTION_STATUS_REASON_LENGTH) {
      throw new Error(
        `Reason must not exceed ${MAX_DETECTION_STATUS_REASON_LENGTH} characters`
      );
    }
    const trimmedReason = payload.reason.trim();
    if (trimmedReason) {
      body.reason = trimmedReason;
    }
  }

  const res = await ApiClient.patch<Record<string, unknown>>(
    `${DETECTIONS_ENDPOINT}/${encodeURIComponent(trimmedId)}${DETECTION_STATUS_ENDPOINT_SUFFIX}`,
    body
  );

  if (!res || typeof res !== "object" || Array.isArray(res) || !("detection" in res)) {
    throw new Error("Malformed response from detection lifecycle update endpoint");
  }

  const previousStatus =
    typeof res.previous_status === "string" ? res.previous_status.trim().toLowerCase() : "";
  const currentStatus =
    typeof res.current_status === "string" ? res.current_status.trim().toLowerCase() : "";
  if (
    !VALID_LIFECYCLE_STATUSES.has(previousStatus as DetectionLifecycleStatus) ||
    !VALID_LIFECYCLE_STATUSES.has(currentStatus as DetectionLifecycleStatus) ||
    typeof res.transitioned !== "boolean" ||
    typeof res.idempotent !== "boolean"
  ) {
    throw new Error("Malformed response from detection lifecycle update endpoint");
  }

  const mapped = normalizeDetectionRecord(res.detection);
  if (
    !mapped ||
    mapped.detection_id.toLowerCase() !== trimmedId.toLowerCase() ||
    mapped.status !== currentStatus
  ) {
    throw new Error("Malformed response from detection lifecycle update endpoint");
  }

  let normalizedHistoryEntry: DetectionLifecycleHistoryEntry | null = null;
  if (res.history_entry !== undefined && res.history_entry !== null) {
    normalizedHistoryEntry = normalizeDetectionLifecycleHistoryEntry(
      res.history_entry,
      mapped.detection_id
    );
    if (
      !normalizedHistoryEntry ||
      normalizedHistoryEntry.detection_id.toLowerCase() !== mapped.detection_id.toLowerCase() ||
      !VALID_LIFECYCLE_STATUSES.has(
        normalizedHistoryEntry.previous_status as DetectionLifecycleStatus
      ) ||
      !VALID_LIFECYCLE_STATUSES.has(
        normalizedHistoryEntry.new_status as DetectionLifecycleStatus
      ) ||
      normalizedHistoryEntry.previous_status !== previousStatus ||
      normalizedHistoryEntry.new_status !== currentStatus
    ) {
      throw new Error("Malformed response from detection lifecycle update endpoint");
    }
  }

  return {
    detection: mapped,
    previous_status: previousStatus,
    current_status: currentStatus,
    transitioned: res.transitioned,
    idempotent: res.idempotent,
    history_entry: normalizedHistoryEntry,
  };
};

/**
 * Convenience helper returning the unwrapped server-confirmed `DetectionResponse`
 * from PATCH /api/v1/detections/{detection_id}/status.
 */
export const updateDetectionStatus = async (
  detectionId: string,
  payload: DetectionStatusUpdateRequest
): Promise<DetectionResponse> => {
  const envelope = await updateDetectionStatusEnvelope(detectionId, payload);
  return envelope.detection;
};

// ---------------------------------------------------------------------------
// Week 6 Reusable Domain Contract Adapters (Day 38 Preparation)
// Pure domain validators/normalizers aligned with app/events/schemas.py,
// app/detection/schemas.py, and app/detection/results_repository.py.
// NOT wired to HTTP endpoints until Week 6 detection-results routes freeze.
// ---------------------------------------------------------------------------

const VALID_DETECTOR_TYPES: ReadonlySet<DetectorType> = new Set([
  "rule_sigma",
  "ml_classification",
  "ml_anomaly",
  "correlation",
  "threat_intel",
]);

function isPlainJsonObject(value: unknown): value is Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function sanitizeJsonNodeStrict(
  value: unknown,
  depth: number,
  maxDepth: number,
  seen: WeakSet<object>
): { ok: true; value: unknown } | { ok: false } {
  if (value === null || typeof value === "boolean") {
    return { ok: true, value };
  }
  if (typeof value === "number") {
    return Number.isFinite(value) ? { ok: true, value } : { ok: false };
  }
  if (typeof value === "string") {
    return value.includes("\x00") ? { ok: false } : { ok: true, value };
  }
  if (Array.isArray(value)) {
    if (depth >= maxDepth || value.length > MAX_DETECTION_ARRAY_ITEMS || seen.has(value)) {
      return { ok: false };
    }
    seen.add(value);
    const out: unknown[] = [];
    for (const item of value) {
      const child = sanitizeJsonNodeStrict(item, depth + 1, maxDepth, seen);
      if (!child.ok) return { ok: false };
      out.push(child.value);
    }
    seen.delete(value);
    return { ok: true, value: out };
  }
  if (isPlainJsonObject(value)) {
    const keys = Object.keys(value);
    if (depth >= maxDepth || keys.length > MAX_DETECTION_ARRAY_ITEMS || seen.has(value)) {
      return { ok: false };
    }
    seen.add(value);
    const out: Record<string, unknown> = {};
    for (const key of keys) {
      if (
        FORBIDDEN_OBJECT_KEYS.has(key) ||
        key.includes("\x00") ||
        key.length > MAX_DETECTION_KEY_LENGTH
      ) {
        return { ok: false };
      }
      const child = sanitizeJsonNodeStrict(value[key], depth + 1, maxDepth, seen);
      if (!child.ok) return { ok: false };
      out[key] = child.value;
    }
    seen.delete(value);
    return { ok: true, value: out };
  }
  return { ok: false };
}

/**
 * Validates and clones a bounded JSON object matching backend `results_repository.py`
 * guards (depth <= 16, no NaN/Infinity, no NUL bytes, no oversized keys, no cycles).
 * Returns `null` when invalid rather than silently truncating deep trees.
 */
export function sanitizeBoundedDetectionJson(
  raw: unknown,
  maxDepth = MAX_DETECTION_JSON_DEPTH
): Record<string, unknown> | null {
  if (!isPlainJsonObject(raw)) return null;
  const boundedDepth =
    typeof maxDepth === "number" && Number.isInteger(maxDepth) && maxDepth >= 1
      ? Math.min(maxDepth, MAX_DETECTION_JSON_DEPTH)
      : MAX_DETECTION_JSON_DEPTH;
  const res = sanitizeJsonNodeStrict(raw, 0, boundedDepth, new WeakSet());
  if (!res.ok || !isPlainJsonObject(res.value)) return null;
  return res.value;
}

function asOptionalBooleanOrNull(value: unknown): boolean | null | undefined {
  if (value === undefined) return undefined;
  if (value === null || typeof value === "boolean") return value;
  return null;
}

function asOptionalIntInRange(
  value: unknown,
  minVal: number,
  maxVal?: number
): number | null | undefined {
  if (value === undefined) return undefined;
  if (value === null) return null;
  if (typeof value !== "number" || !Number.isInteger(value)) return null;
  if (value < minVal) return null;
  if (maxVal !== undefined && value > maxVal) return null;
  return value;
}

function asOptionalFiniteNonNeg(value: unknown): number | null | undefined {
  if (value === undefined) return undefined;
  if (value === null) return null;
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0) return null;
  return value;
}

function asOptionalSafeStringOrNull(value: unknown, maxLen = 256): string | null | undefined {
  if (value === undefined) return undefined;
  if (value === null) return null;
  if (typeof value !== "string" || value.includes("\x00")) return null;
  const trimmed = value.trim();
  return trimmed ? trimmed.slice(0, maxLen) : null;
}

/**
 * Normalizes and validates an `EventFeatures` domain object strictly against the
 * 6 verified Week 6 namespaces (`categorical`, `network`, `process`, `file`, `dns`, `temporal`).
 * Excludes deferred `behavioral.*` or `time_since_last_event_from_host` keys.
 */
export function normalizeEventFeatures(raw: unknown): EventFeatures | null {
  if (!isPlainJsonObject(raw)) return null;
  const { categorical, network, process, file, dns, temporal } = raw;
  if (
    !isPlainJsonObject(categorical) ||
    !isPlainJsonObject(network) ||
    !isPlainJsonObject(process) ||
    !isPlainJsonObject(file) ||
    !isPlainJsonObject(dns) ||
    !isPlainJsonObject(temporal)
  ) {
    return null;
  }

  const eventType =
    typeof categorical.event_type === "string" ? categorical.event_type.trim() : "";
  const eventCategory =
    typeof categorical.event_category === "string" ? categorical.event_category.trim() : "";
  const source = typeof categorical.source === "string" ? categorical.source.trim() : "";
  const severity = asValidSeverityRating(categorical.severity);
  if (!eventType || !eventCategory || !source || severity === null) {
    return null;
  }

  const normalizedCategorical: CategoricalFeatures = {
    event_type: eventType,
    event_category: eventCategory,
    source,
    severity,
    ...(categorical.protocol !== undefined
      ? { protocol: asOptionalSafeStringOrNull(categorical.protocol, 32) }
      : {}),
    ...(categorical.is_internal_src !== undefined
      ? { is_internal_src: asOptionalBooleanOrNull(categorical.is_internal_src) }
      : {}),
    ...(categorical.is_internal_dst !== undefined
      ? { is_internal_dst: asOptionalBooleanOrNull(categorical.is_internal_dst) }
      : {}),
  };

  const normalizedNetwork: NetworkFeatures = {
    ...(network.src_ip_private !== undefined
      ? { src_ip_private: asOptionalBooleanOrNull(network.src_ip_private) }
      : {}),
    ...(network.dst_ip_private !== undefined
      ? { dst_ip_private: asOptionalBooleanOrNull(network.dst_ip_private) }
      : {}),
    ...(network.dst_port_well_known !== undefined
      ? { dst_port_well_known: asOptionalBooleanOrNull(network.dst_port_well_known) }
      : {}),
    ...(network.dst_port_suspicious !== undefined
      ? { dst_port_suspicious: asOptionalBooleanOrNull(network.dst_port_suspicious) }
      : {}),
    ...(network.geo_country_src !== undefined
      ? { geo_country_src: asOptionalSafeStringOrNull(network.geo_country_src, 64) }
      : {}),
    ...(network.geo_country_dst !== undefined
      ? { geo_country_dst: asOptionalSafeStringOrNull(network.geo_country_dst, 64) }
      : {}),
    ...(network.is_external_to_internal !== undefined
      ? { is_external_to_internal: asOptionalBooleanOrNull(network.is_external_to_internal) }
      : {}),
  };

  const normalizedProcess: ProcessFeatures = {
    ...(process.process_name !== undefined
      ? { process_name: asOptionalSafeStringOrNull(process.process_name, 256) }
      : {}),
    ...(process.has_encoded_command !== undefined
      ? { has_encoded_command: asOptionalBooleanOrNull(process.has_encoded_command) }
      : {}),
    ...(process.command_line_length !== undefined
      ? { command_line_length: asOptionalIntInRange(process.command_line_length, 0) }
      : {}),
    ...(process.parent_child_suspicious !== undefined
      ? { parent_child_suspicious: asOptionalBooleanOrNull(process.parent_child_suspicious) }
      : {}),
    ...(process.is_lolbin !== undefined
      ? { is_lolbin: asOptionalBooleanOrNull(process.is_lolbin) }
      : {}),
  };

  const normalizedFile: FileFeatures = {
    ...(file.has_hash !== undefined
      ? { has_hash: asOptionalBooleanOrNull(file.has_hash) }
      : {}),
    ...(file.hash_known_malware !== undefined
      ? { hash_known_malware: asOptionalBooleanOrNull(file.hash_known_malware) }
      : {}),
    ...(file.file_extension !== undefined
      ? { file_extension: asOptionalSafeStringOrNull(file.file_extension, 32) }
      : {}),
  };

  const normalizedDns: DnsFeatures = {
    ...(dns.domain_length !== undefined
      ? { domain_length: asOptionalIntInRange(dns.domain_length, 0) }
      : {}),
    ...(dns.subdomain_count !== undefined
      ? { subdomain_count: asOptionalIntInRange(dns.subdomain_count, 0) }
      : {}),
    ...(dns.tld !== undefined ? { tld: asOptionalSafeStringOrNull(dns.tld, 64) } : {}),
    ...(dns.domain_entropy !== undefined
      ? { domain_entropy: asOptionalFiniteNonNeg(dns.domain_entropy) }
      : {}),
  };

  const normalizedTemporal: TemporalFeatures = {
    ...(temporal.hour_of_day !== undefined
      ? { hour_of_day: asOptionalIntInRange(temporal.hour_of_day, 0, 23) }
      : {}),
    ...(temporal.day_of_week !== undefined
      ? { day_of_week: asOptionalIntInRange(temporal.day_of_week, 0, 6) }
      : {}),
    ...(temporal.is_business_hours !== undefined
      ? { is_business_hours: asOptionalBooleanOrNull(temporal.is_business_hours) }
      : {}),
  };

  return {
    categorical: normalizedCategorical,
    network: normalizedNetwork,
    process: normalizedProcess,
    file: normalizedFile,
    dns: normalizedDns,
    temporal: normalizedTemporal,
  };
}

/**
 * Validates and normalizes a single `DetectionResult.evidence` entry (`EvidenceItem`).
 */
export function normalizeDetectionEvidenceItem(raw: unknown): DetectionEvidenceItem | null {
  if (!isPlainJsonObject(raw)) return null;
  const field = typeof raw.field === "string" ? raw.field.trim() : "";
  if (
    !field ||
    field.length > MAX_DETECTION_KEY_LENGTH ||
    UNSAFE_CONTROL_CHAR_RE.test(field) ||
    !("value" in raw)
  ) {
    return null;
  }
  const sanitizedVal = sanitizeJsonNodeStrict(
    raw.value,
    0,
    MAX_DETECTION_JSON_DEPTH,
    new WeakSet()
  );
  if (!sanitizedVal.ok) return null;

  if (
    raw.indicator !== undefined &&
    raw.indicator !== null &&
    (typeof raw.indicator !== "string" || raw.indicator.includes("\x00"))
  ) {
    return null;
  }

  return {
    field,
    value: sanitizedVal.value,
    ...(raw.indicator !== undefined ? { indicator: raw.indicator } : {}),
  };
}

/**
 * Validates and normalizes a Week 6 `DetectionResult` domain DTO aligned with
 * `backend/app/detection/schemas.py` and `results_repository.py`.
 * Preserves strict Day 37 separation between `explanation_data` and `rule_metadata`.
 */
export function normalizeDetectionResult(raw: unknown): DetectionResult | null {
  if (!isPlainJsonObject(raw)) return null;

  const detectionId = typeof raw.detection_id === "string" ? raw.detection_id.trim() : "";
  const createdAt = asSafeTimestampString(raw.created_at);
  const sourceEventId = typeof raw.source_event_id === "string" ? raw.source_event_id.trim() : "";
  const detectorType =
    typeof raw.detector_type === "string" ? raw.detector_type.trim() : "";
  const detectorId = typeof raw.detector_id === "string" ? raw.detector_id.trim() : "";
  const detectorVersion =
    typeof raw.detector_version === "string" ? raw.detector_version.trim() : "";
  const sourceEventRef = normalizeDetectionEvidenceRef(raw.source_event_ref);

  if (
    !isValidEventIdentifierString(detectionId) ||
    !createdAt ||
    !isValidEventIdentifierString(sourceEventId) ||
    !sourceEventRef ||
    !sourceEventRef.timestamp ||
    !sourceEventRef.host ||
    !sourceEventRef.event_type ||
    !VALID_DETECTOR_TYPES.has(detectorType as DetectorType) ||
    !isValidDetectorId(detectorId) ||
    !detectorVersion ||
    detectorVersion.length > MAX_DETECTOR_VERSION_LENGTH ||
    UNSAFE_CONTROL_CHAR_RE.test(detectorVersion)
  ) {
    return null;
  }

  const severity = asValidSeverityRating(raw.severity);
  const confidence =
    typeof raw.confidence === "number" &&
    Number.isFinite(raw.confidence) &&
    raw.confidence >= 0 &&
    raw.confidence <= 1
      ? raw.confidence
      : null;
  if (severity === null || confidence === null) {
    return null;
  }

  if (raw.matched_indicators !== undefined && !Array.isArray(raw.matched_indicators)) return null;
  const rawIndicators = Array.isArray(raw.matched_indicators) ? raw.matched_indicators : [];
  if (rawIndicators.length > MAX_DETECTION_LIST_ITEMS) return null;
  const matchedIndicators: string[] = [];
  for (const ind of rawIndicators) {
    if (typeof ind !== "string" || ind.includes("\x00")) return null;
    matchedIndicators.push(ind);
  }

  if (raw.evidence !== undefined && !Array.isArray(raw.evidence)) return null;
  const rawEvidence = Array.isArray(raw.evidence) ? raw.evidence : [];
  if (rawEvidence.length > MAX_DETECTION_LIST_ITEMS) return null;
  const evidence: DetectionEvidenceItem[] = [];
  for (const item of rawEvidence) {
    const mapped = normalizeDetectionEvidenceItem(item);
    if (!mapped) return null;
    evidence.push(mapped);
  }

  if (raw.mitre_tactics !== undefined && !Array.isArray(raw.mitre_tactics)) return null;
  const rawTactics = Array.isArray(raw.mitre_tactics) ? raw.mitre_tactics : [];
  if (rawTactics.length > MAX_DETECTION_LIST_ITEMS) return null;
  const mitreTactics: string[] = [];
  for (const t of rawTactics) {
    if (typeof t !== "string" || t.includes("\x00")) return null;
    mitreTactics.push(t);
  }

  if (raw.mitre_techniques !== undefined && !Array.isArray(raw.mitre_techniques)) return null;
  const rawTechniques = Array.isArray(raw.mitre_techniques) ? raw.mitre_techniques : [];
  if (rawTechniques.length > MAX_DETECTION_LIST_ITEMS) return null;
  const mitreTechniques: string[] = [];
  for (const t of rawTechniques) {
    if (typeof t !== "string" || t.includes("\x00")) return null;
    mitreTechniques.push(t);
  }

  let explanation: string | null | undefined = undefined;
  if (raw.explanation !== undefined) {
    if (raw.explanation === null) {
      explanation = null;
    } else if (typeof raw.explanation === "string" && !raw.explanation.includes("\x00")) {
      explanation = raw.explanation;
    } else {
      return null;
    }
  }

  let explanationData: DetectionResult["explanation_data"] = undefined;
  if (raw.explanation_data !== undefined) {
    if (raw.explanation_data === null) {
      explanationData = null;
    } else {
      const cleanExp = sanitizeBoundedDetectionJson(raw.explanation_data);
      if (!cleanExp) return null;
      explanationData = cleanExp;
    }
  }

  let ruleMetadata: DetectionResult["rule_metadata"] = undefined;
  if (raw.rule_metadata !== undefined) {
    if (raw.rule_metadata === null) {
      ruleMetadata = null;
    } else {
      const cleanRuleMeta = sanitizeBoundedDetectionJson(raw.rule_metadata);
      if (!cleanRuleMeta) return null;
      ruleMetadata = cleanRuleMeta;
    }
  }

  let rawScore: number | null | undefined = undefined;
  if (raw.raw_score !== undefined) {
    if (raw.raw_score === null) {
      rawScore = null;
    } else if (typeof raw.raw_score === "number" && Number.isFinite(raw.raw_score)) {
      rawScore = raw.raw_score;
    } else {
      return null;
    }
  }

  let featureSnapshot: DetectionResult["feature_snapshot"] = undefined;
  if (raw.feature_snapshot !== undefined) {
    if (raw.feature_snapshot === null) {
      featureSnapshot = null;
    } else {
      const cleanSnap = sanitizeBoundedDetectionJson(raw.feature_snapshot);
      if (!cleanSnap) return null;
      featureSnapshot = normalizeEventFeatures(cleanSnap) ?? cleanSnap;
    }
  }

  return {
    detection_id: detectionId,
    created_at: createdAt,
    source_event_id: sourceEventId,
    source_event_ref: sourceEventRef,
    detector_type: detectorType as DetectorType,
    detector_id: detectorId,
    detector_version: detectorVersion,
    severity,
    confidence,
    matched_indicators: matchedIndicators,
    evidence,
    mitre_tactics: mitreTactics,
    mitre_techniques: mitreTechniques,
    ...(explanation !== undefined ? { explanation } : {}),
    ...(explanationData !== undefined ? { explanation_data: explanationData } : {}),
    ...(ruleMetadata !== undefined ? { rule_metadata: ruleMetadata } : {}),
    ...(rawScore !== undefined ? { raw_score: rawScore } : {}),
    ...(featureSnapshot !== undefined ? { feature_snapshot: featureSnapshot } : {}),
  };
}

// ---------------------------------------------------------------------------
// Day 39 Preparatory Domain Presentation Helpers (No HTTP API assumptions)
// Strictly built atop frozen Day 38 domain contracts (`DetectionResult` & `EventFeatures`).
// ---------------------------------------------------------------------------

const STRIP_SAFE_CONTROL_AND_BIDI_RE =
  /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/g;

function sanitizeSafeDisplayText(value: unknown, maxLength = 240): string | null {
  if (typeof value !== "string") return null;
  const preRedacted = redactSensitiveText(value);
  const cleaned = preRedacted.replace(STRIP_SAFE_CONTROL_AND_BIDI_RE, " ");
  return sanitizeOperationalText(cleaned, maxLength);
}

/**
 * Sanitizes multi-line untrusted retrieved evidence text without truncating lines at `\n`,
 * stripping invisible smuggling/Bidi overrides, zero-width/variation/tag chars, and C0/C1
 * control bytes while redacting inline secrets.
 */
function sanitizeSafeMultilineEvidenceText(value: unknown, maxLength = 8192): string | null {
  if (typeof value !== "string") return null;
  const preRedacted = redactSensitiveText(value);
  const cleaned = preRedacted
    .replace(STRIP_SAFE_CONTROL_AND_BIDI_RE, " ")
    .replace(/\r\n/g, "\n")
    .replace(/\r/g, "\n")
    .trim();
  if (!cleaned) return null;
  const redacted = redactSensitiveText(cleaned).trim();
  if (!redacted) return null;
  return redacted.length > maxLength ? `${redacted.slice(0, maxLength - 3)}...` : redacted;
}

function sanitizeSafeIdentifierField(value: unknown, maxLength: number): string | undefined {
  if (typeof value !== "string") return undefined;
  if (hasUnsafeControlChars(value)) return undefined;
  const trimmed = value.trim();
  if (!trimmed || trimmed.length > maxLength) return undefined;
  return trimmed;
}

function sanitizeBoundedDisplayStringList(
  value: unknown,
  maxItems: number,
  maxItemLength: number
): string[] {
  if (!Array.isArray(value)) return [];
  const seen = new Set<string>();
  const result: string[] = [];
  for (const item of value) {
    if (result.length >= maxItems) break;
    const safeItem = sanitizeSafeDisplayText(item, maxItemLength);
    if (!safeItem || seen.has(safeItem)) continue;
    seen.add(safeItem);
    result.push(safeItem);
  }
  return result;
}

function sanitizeSafeLogsource(value: unknown): SigmaLogsourceSpec | undefined {
  if (!isPlainJsonObject(value)) return undefined;
  const category = sanitizeSafeIdentifierField(value.category, 80);
  const product = sanitizeSafeIdentifierField(value.product, 80);
  const service = sanitizeSafeIdentifierField(value.service, 80);
  if (category === undefined && product === undefined && service === undefined) {
    return undefined;
  }
  return {
    ...(category !== undefined ? { category } : {}),
    ...(product !== undefined ? { product } : {}),
    ...(service !== undefined ? { service } : {}),
  };
}

/**
 * Formats an unknown `DetectionEvidenceItem.value` or snapshot primitive into a
 * bounded, secret-redacted string safe for UI rendering (never returns `[object Object]`).
 */
export function formatSafeDetectionEvidenceValue(value: unknown, maxLength = 240): string {
  const effectiveMax = Math.max(16, Math.min(maxLength, 1024));
  if (value === null || value === undefined) return "-";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    return Number.isFinite(value) ? String(value) : "[invalid number]";
  }
  if (typeof value === "string") {
    const safe = sanitizeSafeDisplayText(value, effectiveMax);
    return safe ?? "-";
  }
  const cleanJson = sanitizeBoundedDetectionJson(value);
  if (cleanJson === null) {
    return "[unrenderable structured value]";
  }
  try {
    const serialized = redactSensitiveText(
      JSON.stringify(cleanJson).replace(STRIP_SAFE_CONTROL_AND_BIDI_RE, " ")
    );
    return serialized.length > effectiveMax
      ? `${serialized.slice(0, effectiveMax - 3)}...`
      : serialized;
  } catch {
    return "[unrenderable structured value]";
  }
}

/**
 * Extracts safe rule catalog provenance strictly from `DetectionResult.rule_metadata`.
 * Strips internal backend `source_path`, enforces `MAX_RULE_ID_LENGTH` (`rule_id`),
 * and never reads from `explanation_data`.
 */
export function extractSafeRuleProvenance(rawRuleMetadata: unknown): SafeRuleProvenance | null {
  const clean = sanitizeBoundedDetectionJson(rawRuleMetadata);
  if (!isPlainJsonObject(clean)) return null;

  const title = sanitizeSafeDisplayText(clean.title, 180);
  if (!title) return null;

  if (typeof clean.rule_id !== "string" || hasUnsafeControlChars(clean.rule_id)) {
    return null;
  }
  const ruleId = clean.rule_id.trim();
  if (!isValidRuleId(ruleId)) return null;

  const ruleVersion = sanitizeSafeIdentifierField(clean.rule_version, 64);
  const ruleHash = sanitizeSafeIdentifierField(clean.rule_hash, 128);
  const status = sanitizeSafeIdentifierField(clean.status, 32);
  const level = sanitizeSafeIdentifierField(clean.level, 32);
  const logsource = sanitizeSafeLogsource(clean.logsource);
  const author = sanitizeSafeDisplayText(clean.author, 120) ?? undefined;
  const tags = sanitizeBoundedDisplayStringList(clean.tags, 64, 80);
  const targetEventTypes = sanitizeBoundedDisplayStringList(clean.target_event_types, 64, 64);

  return {
    title,
    rule_id: ruleId,
    ...(ruleVersion !== undefined ? { rule_version: ruleVersion } : {}),
    ...(ruleHash !== undefined ? { rule_hash: ruleHash } : {}),
    ...(status !== undefined ? { status } : {}),
    ...(level !== undefined ? { level } : {}),
    ...(logsource !== undefined ? { logsource } : {}),
    ...(author !== undefined ? { author } : {}),
    tags,
    target_event_types: targetEventTypes,
  };
}

/**
 * Extracts a safe explanation projection strictly from `DetectionResult.explanation`
 * and `DetectionResult.explanation_data`, keeping catalog provenance separate.
 */
export function extractSafeExplanationSummary(
  detection: Pick<DetectionResult, "explanation" | "explanation_data"> | null | undefined
): SafeExplanationSummary | null {
  if (!detection || typeof detection !== "object") return null;

  const summaryText = sanitizeSafeDisplayText(detection.explanation, 500) ?? undefined;
  const cleanExp = sanitizeBoundedDetectionJson(detection.explanation_data);
  const expObj = isPlainJsonObject(cleanExp) ? cleanExp : null;

  const ruleTitle = expObj ? sanitizeSafeDisplayText(expObj.rule_title, 180) ?? undefined : undefined;
  const matchedFields = expObj
    ? sanitizeBoundedDisplayStringList(
        expObj.matched_fields,
        MAX_DETECTION_LIST_ITEMS,
        MAX_DETECTION_KEY_LENGTH
      )
    : [];
  const indicatorCount =
    expObj &&
    typeof expObj.indicator_count === "number" &&
    Number.isInteger(expObj.indicator_count) &&
    expObj.indicator_count >= 0
      ? expObj.indicator_count
      : undefined;

  if (
    summaryText === undefined &&
    ruleTitle === undefined &&
    matchedFields.length === 0 &&
    indicatorCount === undefined
  ) {
    return null;
  }

  return {
    ...(summaryText !== undefined ? { summary_text: summaryText } : {}),
    ...(ruleTitle !== undefined ? { rule_title: ruleTitle } : {}),
    matched_fields: matchedFields,
    ...(indicatorCount !== undefined ? { indicator_count: indicatorCount } : {}),
  };
}

const APPROVED_FEATURE_SNAPSHOT_NAMESPACES: ReadonlyArray<{
  namespace: EventFeatureNamespace;
  label: string;
}> = [
  { namespace: "categorical", label: "Categorical" },
  { namespace: "network", label: "Network" },
  { namespace: "process", label: "Process" },
  { namespace: "file", label: "File" },
  { namespace: "dns", label: "DNS" },
  { namespace: "temporal", label: "Temporal" },
];

const APPROVED_FEATURE_NAMESPACE_KEYS: Record<EventFeatureNamespace, ReadonlyArray<string>> = {
  categorical: [
    "event_type",
    "event_category",
    "source",
    "protocol",
    "severity",
    "is_internal_src",
    "is_internal_dst",
  ],
  network: [
    "src_ip_private",
    "dst_ip_private",
    "dst_port_well_known",
    "dst_port_suspicious",
    "geo_country_src",
    "geo_country_dst",
    "is_external_to_internal",
  ],
  process: [
    "process_name",
    "has_encoded_command",
    "command_line_length",
    "parent_child_suspicious",
    "is_lolbin",
  ],
  file: ["has_hash", "hash_known_malware", "file_extension"],
  dns: ["domain_length", "subdomain_count", "tld", "domain_entropy"],
  temporal: ["hour_of_day", "day_of_week", "is_business_hours"],
};

/**
 * Extracts bounded, redacted key-value presentation groups from a validated
 * `DetectionResult.feature_snapshot`, restricted to the 6 approved Week 6 namespaces.
 * Excludes deferred `behavioral.*` / host-interval fields and returns `[]` on invalid data.
 */
export function extractSafeFeatureSnapshotGroups(rawSnapshot: unknown): SafeFeatureSnapshotGroup[] {
  const cleanSnap = sanitizeBoundedDetectionJson(rawSnapshot);
  if (!isPlainJsonObject(cleanSnap)) return [];

  const normalized = normalizeEventFeatures(cleanSnap);
  const sourceRecord: Record<string, unknown> = normalized
    ? (normalized as unknown as Record<string, unknown>)
    : cleanSnap;

  const groups: SafeFeatureSnapshotGroup[] = [];
  for (const { namespace, label } of APPROVED_FEATURE_SNAPSHOT_NAMESPACES) {
    const section = sourceRecord[namespace];
    if (!isPlainJsonObject(section)) continue;

    const entries: SafeFeatureSnapshotEntry[] = [];
    for (const fieldKey of APPROVED_FEATURE_NAMESPACE_KEYS[namespace]) {
      if (!Object.prototype.hasOwnProperty.call(section, fieldKey)) continue;
      const rawVal = section[fieldKey];
      if (rawVal === undefined || rawVal === null) continue;
      entries.push({
        key: fieldKey,
        value: formatSafeDetectionEvidenceValue(rawVal, 160),
      });
    }

    if (entries.length > 0) {
      groups.push({ namespace, label, entries });
    }
  }
  return groups;
}

// ---------------------------------------------------------------------------
// Day 39 Integrated Backend DetectionResult, Sigma Catalog & Status Clients
// Connected strictly to DJ's verified endpoints in backend/app/api/v1/endpoints/detections.py.
// Standalone EventFeatures HTTP endpoints remain deferred.
// ---------------------------------------------------------------------------

const VALID_DETECTION_RESULT_SORT_FIELDS: ReadonlySet<DetectionResultSortField> = new Set([
  "created_at",
  "event_timestamp",
  "severity",
  "confidence",
  "detector_id",
  "detector_type",
]);

const VALID_SIGMA_RULE_LEVELS: ReadonlySet<SigmaRuleLevel> = new Set([
  "informational",
  "low",
  "medium",
  "high",
  "critical",
]);

const VALID_SIGMA_ENGINE_STATUSES: ReadonlySet<SigmaEngineStatusValue> = new Set([
  "disabled",
  "ready",
  "degraded",
  "unavailable",
]);

function normalizePaginatedMeta(
  res: Record<string, unknown>,
  safeLimit: number,
  safeOffset: number,
  itemsCount: number
): { count: number; total: number; limit: number; offset: number; has_more: boolean } {
  const resolvedOffset = sanitizeNonNegativeNumber(res.offset) ?? safeOffset;
  const resolvedLimit = sanitizeNonNegativeNumber(res.limit) ?? safeLimit;
  const resolvedTotal = sanitizeNonNegativeNumber(res.total) ?? itemsCount;
  const resolvedHasMore =
    typeof res.has_more === "boolean"
      ? res.has_more
      : resolvedOffset + itemsCount < resolvedTotal;

  return {
    count: sanitizeNonNegativeNumber(res.count) ?? itemsCount,
    total: resolvedTotal,
    limit: resolvedLimit,
    offset: resolvedOffset,
    has_more: resolvedHasMore,
  };
}

/**
 * Builds a validated query string for GET /api/v1/detections/results using only
 * parameters accepted by backend DetectionResultQueryParams.
 */
export function buildDetectionResultsQueryString(
  params: DetectionResultQueryParams = {}
): string {
  const searchParams = new URLSearchParams();
  const safeLimit = sanitizeQueryLimit(params.limit);
  searchParams.set("limit", String(safeLimit));

  const safeOffset = sanitizeQueryOffset(params.offset);
  if (safeOffset > 0) {
    searchParams.set("offset", String(safeOffset));
  }

  const rawEventId = params.source_event_id?.trim();
  if (rawEventId && isValidUuidV4(rawEventId)) {
    searchParams.set("source_event_id", rawEventId.toLowerCase());
  }

  const rawDetectorId = params.detector_id?.trim();
  if (
    rawDetectorId &&
    !UNSAFE_CONTROL_CHAR_RE.test(rawDetectorId) &&
    DETECTOR_ID_PATTERN.test(rawDetectorId)
  ) {
    searchParams.set("detector_id", rawDetectorId);
  }

  const rawDetectorType = params.detector_type?.trim() as DetectorType | undefined;
  if (rawDetectorType && VALID_DETECTOR_TYPES.has(rawDetectorType)) {
    searchParams.set("detector_type", rawDetectorType);
  }

  if (
    typeof params.severity === "number" &&
    Number.isInteger(params.severity) &&
    params.severity >= 1 &&
    params.severity <= 5
  ) {
    searchParams.set("severity", String(params.severity));
  }

  if (
    typeof params.min_severity === "number" &&
    Number.isInteger(params.min_severity) &&
    params.min_severity >= 1 &&
    params.min_severity <= 5
  ) {
    searchParams.set("min_severity", String(params.min_severity));
  }

  const trimmedStart = params.start_time?.trim();
  if (trimmedStart && !UNSAFE_CONTROL_CHAR_RE.test(trimmedStart)) {
    searchParams.set("start_time", trimmedStart);
  }

  const trimmedEnd = params.end_time?.trim();
  if (trimmedEnd && !UNSAFE_CONTROL_CHAR_RE.test(trimmedEnd)) {
    searchParams.set("end_time", trimmedEnd);
  }

  if (params.sort_by && VALID_DETECTION_RESULT_SORT_FIELDS.has(params.sort_by)) {
    searchParams.set("sort_by", params.sort_by);
  }

  if (params.sort_order === "asc" || params.sort_order === "desc") {
    searchParams.set("sort_order", params.sort_order);
  }

  return searchParams.toString();
}

/**
 * Queries persisted per-event detection results from GET /api/v1/detections/results.
 */
export const queryDetectionResults = async (
  params: DetectionResultQueryParams = {}
): Promise<DetectionResultListResponse> => {
  if (
    typeof params.severity === "number" &&
    typeof params.min_severity === "number" &&
    params.min_severity > params.severity
  ) {
    throw new Error("min_severity must be less than or equal to severity");
  }

  const safeLimit = sanitizeQueryLimit(params.limit);
  const safeOffset = sanitizeQueryOffset(params.offset);
  const queryString = buildDetectionResultsQueryString({
    ...params,
    limit: safeLimit,
    offset: safeOffset,
  });

  const res = await ApiClient.get<Record<string, unknown>>(
    `${DETECTION_RESULTS_ENDPOINT}?${queryString}`,
    { cache: "no-store" }
  );

  if (!res || typeof res !== "object" || Array.isArray(res) || !Array.isArray(res.items)) {
    throw new Error("Malformed response from detection results endpoint");
  }

  const items = res.items
    .map(normalizeDetectionResult)
    .filter((item): item is DetectionResult => item !== null);

  if (items.length !== res.items.length) {
    throw new Error("Malformed response from detection results endpoint");
  }

  return {
    items,
    ...normalizePaginatedMeta(res, safeLimit, safeOffset, items.length),
  };
};

/**
 * Retrieves a single persisted per-event DetectionResult from
 * GET /api/v1/detections/results/{detection_id}.
 */
export const fetchDetectionResultById = async (
  detectionId: string
): Promise<DetectionResult> => {
  const trimmedId = validateResourceIdentifier(
    detectionId,
    "Detection result ID is required",
    "Invalid detection result ID"
  );
  const res = await ApiClient.get<Record<string, unknown>>(
    `${DETECTION_RESULTS_ENDPOINT}/${encodeURIComponent(trimmedId)}`,
    { cache: "no-store" }
  );
  const mapped = normalizeDetectionResult(res);
  if (!mapped || mapped.detection_id.toLowerCase() !== trimmedId.toLowerCase()) {
    throw new Error("Malformed response from detection result detail endpoint");
  }
  return mapped;
};

/**
 * Builds a validated query string for GET /api/v1/detections/rules/sigma.
 */
export function buildSigmaCatalogQueryString(
  params: SigmaRuleCatalogQueryParams = {}
): string {
  const searchParams = new URLSearchParams();
  const safeLimit = sanitizeQueryLimit(params.limit);
  searchParams.set("limit", String(safeLimit));

  const safeOffset = sanitizeQueryOffset(params.offset);
  if (safeOffset > 0) {
    searchParams.set("offset", String(safeOffset));
  }

  const trimmedLevel = params.level?.trim().toLowerCase() as SigmaRuleLevel | undefined;
  if (trimmedLevel && VALID_SIGMA_RULE_LEVELS.has(trimmedLevel)) {
    searchParams.set("level", trimmedLevel);
  }

  for (const key of ["status", "product", "category", "service"] as const) {
    const rawVal = params[key];
    if (typeof rawVal !== "string") continue;
    const cleaned = rawVal.trim().toLowerCase();
    if (
      cleaned &&
      cleaned.length <= MAX_SIGMA_FILTER_TOKEN_LENGTH &&
      !UNSAFE_CONTROL_CHAR_RE.test(cleaned) &&
      SIGMA_FILTER_TOKEN_PATTERN.test(cleaned)
    ) {
      searchParams.set(key, cleaned);
    }
  }

  return searchParams.toString();
}

/**
 * Validates and sanitizes a `SigmaRuleCatalogItem`, intentionally omitting any
 * filesystem `source_path` or raw YAML fields even if injected upstream.
 */
export function normalizeSigmaRuleCatalogItem(raw: unknown): SigmaRuleCatalogItem | null {
  if (!isPlainJsonObject(raw)) return null;

  const ruleId = sanitizeSafeIdentifierField(raw.rule_id, MAX_DETECTOR_ID_LENGTH);
  const title = sanitizeSafeDisplayText(raw.title, 255);
  const severity = asValidSeverityRating(raw.severity);
  const status = sanitizeSafeIdentifierField(raw.status, 64) ?? "experimental";
  const level = sanitizeSafeIdentifierField(raw.level, 32) ?? "medium";
  const ruleVersion = sanitizeSafeIdentifierField(raw.rule_version, 64) ?? "1.0.0";
  const ruleHash = sanitizeSafeIdentifierField(raw.rule_hash, 128);

  if (!ruleId || !isValidDetectorId(ruleId) || !title || severity === null || !ruleHash) {
    return null;
  }

  const description = sanitizeSafeDisplayText(raw.description, 512) ?? title;
  const author =
    raw.author === null || raw.author === undefined
      ? null
      : sanitizeSafeDisplayText(raw.author, 128) ?? null;

  const logsource = sanitizeSafeLogsource(raw.logsource) ?? {};

  return {
    rule_id: ruleId,
    title,
    description,
    author,
    status,
    level,
    severity,
    logsource,
    target_event_types: sanitizeBoundedDisplayStringList(raw.target_event_types, 64, 64),
    mitre_tactics: sanitizeBoundedDisplayStringList(raw.mitre_tactics, 64, 64),
    mitre_techniques: sanitizeBoundedDisplayStringList(raw.mitre_techniques, 64, 64),
    tags: sanitizeBoundedDisplayStringList(raw.tags, 64, 128),
    rule_version: ruleVersion,
    rule_hash: ruleHash,
  };
}

/**
 * Retrieves sanitized read-only Sigma rule catalog metadata from
 * GET /api/v1/detections/rules/sigma.
 */
export const fetchSigmaRules = async (
  params: SigmaRuleCatalogQueryParams = {}
): Promise<SigmaRuleCatalogListResponse> => {
  const safeLimit = sanitizeQueryLimit(params.limit);
  const safeOffset = sanitizeQueryOffset(params.offset);
  const queryString = buildSigmaCatalogQueryString({
    ...params,
    limit: safeLimit,
    offset: safeOffset,
  });

  const res = await ApiClient.get<Record<string, unknown>>(
    `${SIGMA_RULES_ENDPOINT}?${queryString}`,
    { cache: "no-store" }
  );

  if (!res || typeof res !== "object" || Array.isArray(res) || !Array.isArray(res.items)) {
    throw new Error("Malformed response from Sigma catalog endpoint");
  }

  const items = res.items
    .map(normalizeSigmaRuleCatalogItem)
    .filter((item): item is SigmaRuleCatalogItem => item !== null);

  if (items.length !== res.items.length) {
    throw new Error("Malformed response from Sigma catalog endpoint");
  }

  return {
    items,
    ...normalizePaginatedMeta(res, safeLimit, safeOffset, items.length),
    runtime_enabled: res.runtime_enabled === true,
    engine_available: res.engine_available === true,
    catalog_available: res.catalog_available === true,
  };
};

/**
 * Retrieves sanitized read-only Sigma engine operational diagnostics from
 * GET /api/v1/detections/rules/sigma/status without activating runtime hooks.
 */
export const fetchSigmaEngineStatus = async (): Promise<SigmaEngineStatusResponse> => {
  const res = await ApiClient.get<Record<string, unknown>>(SIGMA_STATUS_ENDPOINT, {
    cache: "no-store",
  });

  if (!isPlainJsonObject(res)) {
    throw new Error("Malformed response from Sigma status endpoint");
  }

  if (
    typeof res.configured !== "boolean" ||
    typeof res.engine_available !== "boolean" ||
    typeof res.catalog_available !== "boolean" ||
    typeof res.runtime_enabled !== "boolean" ||
    typeof res.http_ingestion_hook_active !== "boolean" ||
    typeof res.kafka_ingestion_hook_active !== "boolean"
  ) {
    throw new Error("Malformed response from Sigma status endpoint");
  }

  const rawStatus =
    typeof res.status === "string" ? res.status.trim().toLowerCase() : "";
  const loadedCount = sanitizeNonNegativeNumber(res.loaded_rules_count);
  const invalidCount = sanitizeNonNegativeNumber(res.invalid_rules_count);
  const checkedAt = asSafeTimestampString(res.checked_at);

  if (
    !VALID_SIGMA_ENGINE_STATUSES.has(rawStatus as SigmaEngineStatusValue) ||
    loadedCount === null ||
    invalidCount === null ||
    !checkedAt
  ) {
    throw new Error("Malformed response from Sigma status endpoint");
  }

  const rawDiagnostics = Array.isArray(res.diagnostics) ? res.diagnostics : [];
  const diagnostics: SigmaDiagnosticIssueSummary[] = [];
  for (const entry of rawDiagnostics.slice(0, 64)) {
    if (!isPlainJsonObject(entry)) continue;
    const sourceName = sanitizeSafeDisplayText(entry.source_name, 128) ?? "rule_file";
    const errorType = sanitizeSafeDisplayText(entry.error_type, 64) ?? "load_error";
    const message = sanitizeSafeDisplayText(entry.message, 256) ?? "Sigma rule loading issue";
    diagnostics.push({
      source_name: sourceName,
      error_type: errorType,
      message,
    });
  }

  const diagnosticMessage =
    res.diagnostic_message === null || res.diagnostic_message === undefined
      ? null
      : sanitizeSafeDisplayText(res.diagnostic_message, 256);

  return {
    configured: res.configured,
    engine_available: res.engine_available,
    catalog_available: res.catalog_available,
    runtime_enabled: res.runtime_enabled,
    status: rawStatus as SigmaEngineStatusValue,
    loaded_rules_count: loadedCount,
    invalid_rules_count: invalidCount,
    http_ingestion_hook_active: res.http_ingestion_hook_active,
    kafka_ingestion_hook_active: res.kafka_ingestion_hook_active,
    diagnostics,
    diagnostic_message: diagnosticMessage,
    checked_at: checkedAt,
  };
};

// ---------------------------------------------------------------------------
// Week 7 Provisional Contracts, Query Builders & Isolated API Foundations (Day 43)
// Backend Week 7 endpoints (/api/v1/events root, /alerts*, /incidents*, /stats/pipeline)
// are NOT implemented yet; these helpers encode validated queries, reject malformed
// responses safely, and never fabricate mock success payloads.
// ---------------------------------------------------------------------------

export const VALID_ALERT_STATUSES: ReadonlySet<AlertStatus> = new Set([
  "open",
  "acknowledged",
  "closed",
  "false_positive",
]);

export const ALLOWED_ALERT_TRANSITIONS: Record<AlertStatus, ReadonlyArray<AlertStatus>> = {
  open: ["acknowledged", "closed", "false_positive"],
  acknowledged: ["closed", "false_positive"],
  closed: [],
  false_positive: [],
};

/**
 * Provisional incident lifecycle statuses aligned with Phase 2 Week 7 FSM.
 * Note: `detection-pipeline.md` §3.7 omits `false_positive`; kept isolated pending freeze.
 */
export const VALID_INCIDENT_STATUSES: ReadonlySet<IncidentStatus> = new Set([
  "new",
  "investigating",
  "contained",
  "closed",
  "false_positive",
]);

export const ALLOWED_INCIDENT_TRANSITIONS: Record<
  IncidentStatus,
  ReadonlyArray<IncidentStatus>
> = {
  new: ["investigating"],
  investigating: ["contained", "false_positive"],
  contained: ["closed"],
  closed: [],
  false_positive: [],
};

export const VALID_ALERT_SORT_FIELDS: ReadonlySet<AlertSortField> = new Set([
  "created_at",
  "first_seen",
  "last_seen",
  "severity",
  "detection_count",
  "status",
]);

export const VALID_INCIDENT_SORT_FIELDS: ReadonlySet<IncidentSortField> = new Set([
  "created_at",
  "first_seen",
  "last_seen",
  "severity",
  "alert_count",
  "status",
]);

export const VALID_EVENT_SORT_FIELDS: ReadonlySet<NormalizedEventSortField> = new Set([
  "created_at",
  "timestamp",
  "severity",
  "source_type",
  "event_category",
  "normalization_status",
]);

export const VALID_AUTH_ROLES: ReadonlySet<AuthRole> = new Set([
  "admin",
  "senior_analyst",
  "analyst",
  "read_only",
  "service",
  "agent",
]);

export interface ProvisionalRequestOptions {
  signal?: AbortSignal;
}

export function isValidAlertTransition(
  currentStatus: AlertStatus,
  targetStatus: AlertStatus
): boolean {
  if (currentStatus === targetStatus) return true;
  return ALLOWED_ALERT_TRANSITIONS[currentStatus]?.includes(targetStatus) ?? false;
}

export function getAllowedAlertTransitions(
  currentStatus: AlertStatus | string | null | undefined
): ReadonlyArray<AlertStatus> {
  const normalized = typeof currentStatus === "string" ? currentStatus.trim().toLowerCase() : "";
  if (normalized === "open") return ALLOWED_ALERT_TRANSITIONS.open;
  if (normalized === "acknowledged") return ALLOWED_ALERT_TRANSITIONS.acknowledged;
  return [];
}

export function isValidIncidentTransition(
  currentStatus: IncidentStatus,
  targetStatus: IncidentStatus
): boolean {
  if (currentStatus === targetStatus) return true;
  return ALLOWED_INCIDENT_TRANSITIONS[currentStatus]?.includes(targetStatus) ?? false;
}

export function getAllowedIncidentTransitions(
  currentStatus: IncidentStatus | string | null | undefined
): ReadonlyArray<IncidentStatus> {
  const normalized = typeof currentStatus === "string" ? currentStatus.trim().toLowerCase() : "";
  if (normalized === "new") return ALLOWED_INCIDENT_TRANSITIONS.new;
  if (normalized === "investigating") return ALLOWED_INCIDENT_TRANSITIONS.investigating;
  if (normalized === "contained") return ALLOWED_INCIDENT_TRANSITIONS.contained;
  return [];
}

function appendSafeStringQueryParam(
  searchParams: URLSearchParams,
  key: string,
  value: unknown,
  maxLength: number,
  options: { lowercase?: boolean; stripTrailingDots?: boolean } = {}
): void {
  if (typeof value !== "string") return;
  let cleaned = value.trim();
  if (!cleaned || UNSAFE_CONTROL_CHAR_RE.test(cleaned)) return;
  if (options.stripTrailingDots) {
    cleaned = cleaned.replace(/\.+$/, "");
  }
  if (options.lowercase) {
    cleaned = cleaned.toLowerCase();
  }
  if (!cleaned) return;
  searchParams.set(key, cleaned.slice(0, maxLength));
}

function appendValidSeverityQueryParam(
  searchParams: URLSearchParams,
  key: string,
  value: unknown
): void {
  const severity = asValidSeverityRating(value);
  if (severity !== null) {
    searchParams.set(key, String(severity));
  }
}

function createBaseWeek7SearchParams(params: {
  limit?: number;
  offset?: number;
  start_time?: string;
  end_time?: string;
  search?: string;
  sort_order?: "asc" | "desc";
}): URLSearchParams {
  const searchParams = new URLSearchParams();
  searchParams.set("limit", String(sanitizeQueryLimit(params.limit)));
  const safeOffset = sanitizeQueryOffset(params.offset);
  if (safeOffset > 0) {
    searchParams.set("offset", String(safeOffset));
  }
  appendSafeStringQueryParam(searchParams, "search", params.search, MAX_SEARCH_LENGTH);
  appendSafeStringQueryParam(searchParams, "start_time", params.start_time, 64);
  appendSafeStringQueryParam(searchParams, "end_time", params.end_time, 64);
  if (params.sort_order === "asc" || params.sort_order === "desc") {
    searchParams.set("sort_order", params.sort_order);
  }
  return searchParams;
}

/**
 * Builds a bounded URL query string for Week 7 event search (`Week7EventQueryParams`).
 * Supports `host`, `source`/`source_type`, `event_type`, `severity`, `domain`,
 * `command_line`, `search`, IP filters, UTC range, and bounded pagination.
 * @provisional Root `/api/v1/events` and `source`/`command_line` params await DJ freeze.
 */
export function buildWeek7EventsQueryString(
  params: Week7EventQueryParams = {}
): string {
  const searchParams = createBaseWeek7SearchParams(params);
  appendSafeStringQueryParam(searchParams, "source", params.source, 64, { lowercase: true });
  appendSafeStringQueryParam(searchParams, "source_type", params.source_type, 64, {
    lowercase: true,
  });
  appendSafeStringQueryParam(searchParams, "normalization_status", params.normalization_status, 64, {
    lowercase: true,
  });
  appendSafeStringQueryParam(searchParams, "event_category", params.event_category, 64, {
    lowercase: true,
  });
  appendSafeStringQueryParam(searchParams, "event_type", params.event_type, MAX_EVENT_TYPE_LENGTH, {
    lowercase: true,
  });
  appendValidSeverityQueryParam(searchParams, "severity", params.severity);
  appendSafeStringQueryParam(searchParams, "host", params.host, MAX_HOST_LENGTH);
  appendSafeStringQueryParam(searchParams, "domain", params.domain, MAX_DOMAIN_LENGTH, {
    lowercase: true,
    stripTrailingDots: true,
  });
  appendSafeStringQueryParam(searchParams, "command_line", params.command_line, MAX_SEARCH_LENGTH);
  appendSafeStringQueryParam(searchParams, "ip", params.ip, MAX_IP_LENGTH);
  appendSafeStringQueryParam(searchParams, "source_ip", params.source_ip, MAX_IP_LENGTH);
  appendSafeStringQueryParam(searchParams, "destination_ip", params.destination_ip, MAX_IP_LENGTH);
  const sortBy = typeof params.sort_by === "string" ? params.sort_by.trim().toLowerCase() : "";
  if (VALID_EVENT_SORT_FIELDS.has(sortBy as NormalizedEventSortField)) {
    searchParams.set("sort_by", sortBy);
  }
  return searchParams.toString();
}

/**
 * Builds a bounded URL query string planned for GET /api/v1/alerts.
 * @provisional Backend endpoint not yet implemented.
 */
export function buildAlertsQueryString(params: AlertQueryParams = {}): string {
  const searchParams = createBaseWeek7SearchParams(params);
  const status = typeof params.status === "string" ? params.status.trim().toLowerCase() : "";
  if (VALID_ALERT_STATUSES.has(status as AlertStatus)) {
    searchParams.set("status", status);
  }
  appendValidSeverityQueryParam(searchParams, "severity", params.severity);
  appendValidSeverityQueryParam(searchParams, "min_severity", params.min_severity);
  appendSafeStringQueryParam(searchParams, "host", params.host, MAX_HOST_LENGTH);
  if (
    params.rule_id &&
    !UNSAFE_CONTROL_CHAR_RE.test(params.rule_id) &&
    DETECTOR_ID_PATTERN.test(params.rule_id.trim())
  ) {
    searchParams.set("rule_id", params.rule_id.trim());
  }
  if (
    params.detector_id &&
    !UNSAFE_CONTROL_CHAR_RE.test(params.detector_id) &&
    DETECTOR_ID_PATTERN.test(params.detector_id.trim())
  ) {
    searchParams.set("detector_id", params.detector_id.trim());
  }
  appendSafeStringQueryParam(searchParams, "rule_family", params.rule_family, MAX_RULE_FAMILY_LENGTH, {
    lowercase: true,
  });
  appendSafeStringQueryParam(searchParams, "incident_id", params.incident_id, MAX_RESOURCE_ID_LENGTH);
  appendSafeStringQueryParam(searchParams, "assigned_to", params.assigned_to, MAX_ASSIGNEE_LENGTH);
  appendSafeStringQueryParam(searchParams, "since", params.since, 64);
  appendSafeStringQueryParam(searchParams, "tenant_id", params.tenant_id, 128);
  const sortBy = typeof params.sort_by === "string" ? params.sort_by.trim().toLowerCase() : "";
  if (VALID_ALERT_SORT_FIELDS.has(sortBy as AlertSortField)) {
    searchParams.set("sort_by", sortBy);
  }
  return searchParams.toString();
}

/**
 * Builds a bounded URL query string planned for GET /api/v1/incidents.
 * @provisional Backend endpoint not yet implemented.
 */
export function buildIncidentsQueryString(params: IncidentQueryParams = {}): string {
  const searchParams = createBaseWeek7SearchParams(params);
  const status = typeof params.status === "string" ? params.status.trim().toLowerCase() : "";
  if (VALID_INCIDENT_STATUSES.has(status as IncidentStatus)) {
    searchParams.set("status", status);
  }
  appendValidSeverityQueryParam(searchParams, "severity", params.severity);
  appendValidSeverityQueryParam(searchParams, "min_severity", params.min_severity);
  appendSafeStringQueryParam(searchParams, "rule_family", params.rule_family, MAX_RULE_FAMILY_LENGTH);
  appendSafeStringQueryParam(searchParams, "host", params.host, MAX_HOST_LENGTH);
  appendSafeStringQueryParam(searchParams, "assigned_to", params.assigned_to, MAX_ASSIGNEE_LENGTH);
  appendSafeStringQueryParam(
    searchParams,
    "assigned_analyst",
    params.assigned_analyst,
    MAX_ASSIGNEE_LENGTH
  );
  appendSafeStringQueryParam(searchParams, "tenant_id", params.tenant_id, 128);
  const sortBy = typeof params.sort_by === "string" ? params.sort_by.trim().toLowerCase() : "";
  if (VALID_INCIDENT_SORT_FIELDS.has(sortBy as IncidentSortField)) {
    searchParams.set("sort_by", sortBy);
  }
  return searchParams.toString();
}

function validatePathIdentifier(
  rawId: string,
  label: string
): string {
  const trimmed = validateResourceIdentifier(
    rawId,
    `${label} ID is required`,
    `Invalid ${label.toLowerCase()} ID`
  );
  if (/\s/.test(trimmed)) {
    throw new Error(`Invalid ${label.toLowerCase()} ID`);
  }
  return trimmed;
}

export function buildWeek7EventDetailEndpoint(eventId: string): string {
  return `${WEEK7_EVENTS_ENDPOINT}/${encodeURIComponent(validatePathIdentifier(eventId, "Event"))}`;
}

export function buildAlertDetailEndpoint(alertId: string): string {
  return `${ALERTS_ENDPOINT}/${encodeURIComponent(validatePathIdentifier(alertId, "Alert"))}`;
}

export function buildAlertStatusEndpoint(alertId: string): string {
  return `${buildAlertDetailEndpoint(alertId)}${ALERT_STATUS_ENDPOINT_SUFFIX}`;
}

export function buildIncidentDetailEndpoint(incidentId: string): string {
  return `${INCIDENTS_ENDPOINT}/${encodeURIComponent(validatePathIdentifier(incidentId, "Incident"))}`;
}

export function buildIncidentStatusEndpoint(incidentId: string): string {
  return `${buildIncidentDetailEndpoint(incidentId)}${INCIDENT_STATUS_ENDPOINT_SUFFIX}`;
}

function extractSanitizedStringList(
  raw: unknown,
  maxItems = MAX_DETECTION_LIST_ITEMS,
  maxLength = 256
): string[] | null {
  if (raw === undefined || raw === null) return [];
  if (!Array.isArray(raw) || raw.length > maxItems) return null;
  const out: string[] = [];
  for (const entry of raw) {
    if (typeof entry !== "string" || entry.includes("\x00")) return null;
    const cleaned = sanitizeSafeDisplayText(entry, maxLength);
    if (cleaned !== null) {
      out.push(cleaned);
    }
  }
  return out;
}

const SHA256_HEX_64_RE = /^[0-9a-fA-F]{64}$/;

function asOptionalSanitizedDisplay(
  value: unknown,
  maxLength: number
): string | null | undefined {
  if (value === undefined) return undefined;
  if (value === null) return null;
  return sanitizeSafeDisplayText(value, maxLength);
}

/**
 * Validates, redacts, and normalizes the canonical persisted `AlertResponse` payload
 * aligned 1:1 with `backend/app/alerts/schemas.py::AlertResponse`.
 */
export function normalizeProvisionalAlert(raw: unknown): AlertResponse | null {
  if (!isPlainJsonObject(raw)) return null;

  const alertId = typeof raw.alert_id === "string" ? raw.alert_id.trim() : "";
  const detectorId = typeof raw.detector_id === "string" ? raw.detector_id.trim() : "";
  const rawDetectorType =
    typeof raw.detector_type === "string" ? raw.detector_type.trim().toLowerCase() : "";
  const ruleName = sanitizeSafeDisplayText(
    typeof raw.rule_name === "string" && raw.rule_name.trim() ? raw.rule_name : raw.title,
    255
  );
  const host = sanitizeSafeDisplayText(raw.host, MAX_HOST_LENGTH);
  const severity = asValidSeverityRating(raw.severity);
  const rawStatus =
    typeof raw.status === "string" ? raw.status.trim().toLowerCase() : "";
  const dedupHash = typeof raw.dedup_hash === "string" ? raw.dedup_hash.trim().toLowerCase() : "";
  const firstSeen = asSafeTimestampString(raw.first_seen);
  const lastSeen = asSafeTimestampString(raw.last_seen);
  const createdAt = asSafeTimestampString(raw.created_at);
  const updatedAt = asSafeTimestampString(raw.updated_at);

  const detectionCountRaw =
    raw.detection_count === undefined ? 1 : asOptionalIntInRange(raw.detection_count, 1);
  const dedupWindowRaw =
    raw.dedup_window_seconds === undefined
      ? 300
      : asOptionalIntInRange(raw.dedup_window_seconds, 1, 86_400);

  let confidence = 1.0;
  if (raw.confidence !== undefined) {
    if (
      typeof raw.confidence !== "number" ||
      !Number.isFinite(raw.confidence) ||
      raw.confidence < 0 ||
      raw.confidence > 1
    ) {
      return null;
    }
    confidence = raw.confidence;
  }

  if (
    !isValidEventIdentifierString(alertId) ||
    !isValidDetectorId(detectorId) ||
    !VALID_DETECTOR_TYPES.has(rawDetectorType as DetectorType) ||
    !ruleName ||
    !host ||
    severity === null ||
    !VALID_ALERT_STATUSES.has(rawStatus as AlertStatus) ||
    !SHA256_HEX_64_RE.test(dedupHash) ||
    detectionCountRaw === null ||
    detectionCountRaw === undefined ||
    dedupWindowRaw === null ||
    dedupWindowRaw === undefined ||
    !firstSeen ||
    !lastSeen ||
    !createdAt ||
    !updatedAt
  ) {
    return null;
  }

  const ruleFamily =
    raw.rule_family === undefined || raw.rule_family === null
      ? null
      : asOptionalSafeStringOrNull(raw.rule_family, MAX_RULE_FAMILY_LENGTH)?.toLowerCase() ??
        null;
  if (raw.rule_family !== undefined && raw.rule_family !== null && ruleFamily === null) {
    return null;
  }

  const tactics = extractSanitizedStringList(raw.mitre_tactics, 64, 64);
  const techniques = extractSanitizedStringList(raw.mitre_techniques, 128, 64);
  const matchedIndicators = extractSanitizedStringList(
    raw.matched_indicators,
    MAX_DETECTION_ARRAY_ITEMS,
    256
  );
  const eventIds = extractSanitizedStringList(raw.event_ids, MAX_DETECTION_ARRAY_ITEMS, 128);
  const detectionResultIds = extractSanitizedStringList(
    raw.detection_result_ids,
    MAX_DETECTION_ARRAY_ITEMS,
    128
  );
  if (!tactics || !techniques || !matchedIndicators || !eventIds || !detectionResultIds) {
    return null;
  }

  const evidence: DetectionEvidenceItem[] = [];
  if (raw.evidence !== undefined && raw.evidence !== null) {
    if (!Array.isArray(raw.evidence) || raw.evidence.length > MAX_DETECTION_LIST_ITEMS) {
      return null;
    }
    for (const entry of raw.evidence) {
      const sanitizedEntry = sanitizeBoundedDetectionJson(entry);
      if (
        !sanitizedEntry ||
        typeof sanitizedEntry.field !== "string" ||
        !sanitizedEntry.field.trim()
      ) {
        return null;
      }
      evidence.push({
        field: sanitizeSafeDisplayText(sanitizedEntry.field, 128) ?? sanitizedEntry.field.trim(),
        value:
          typeof sanitizedEntry.value === "string"
            ? redactSensitiveText(sanitizedEntry.value)
            : sanitizedEntry.value,
        ...(typeof sanitizedEntry.indicator === "string"
          ? { indicator: redactSensitiveText(sanitizedEntry.indicator) }
          : {}),
      });
    }
  }

  let safeMetadata: Record<string, unknown> = {};
  if (raw.metadata !== undefined && raw.metadata !== null) {
    const bounded = sanitizeBoundedDetectionJson(raw.metadata);
    if (!bounded) return null;
    safeMetadata = bounded;
  }

  const destPort = asOptionalIntInRange(raw.destination_port, 0, 65_535);
  if (raw.destination_port !== undefined && raw.destination_port !== null && destPort === null) {
    return null;
  }
  const dedupBucket = asOptionalIntInRange(raw.dedup_bucket, 0);
  if (raw.dedup_bucket !== undefined && raw.dedup_bucket !== null && dedupBucket === null) {
    return null;
  }

  return {
    alert_id: alertId,
    detector_id: detectorId,
    detector_type: rawDetectorType as DetectorType,
    detector_version:
      typeof raw.detector_version === "string" && raw.detector_version.trim()
        ? sanitizeSafeDisplayText(raw.detector_version, 64) ?? "1.0.0"
        : "1.0.0",
    rule_name: ruleName,
    ...(raw.title !== undefined
      ? { title: asOptionalSanitizedDisplay(raw.title, 255) ?? null }
      : {}),
    ...(raw.description !== undefined
      ? { description: asOptionalSanitizedDisplay(raw.description, 2048) ?? null }
      : {}),
    rule_family: ruleFamily,
    ...(raw.rule_id !== undefined
      ? { rule_id: asOptionalSafeStringOrNull(raw.rule_id, MAX_DETECTOR_ID_LENGTH) ?? null }
      : {}),
    ...(raw.model_id !== undefined
      ? { model_id: asOptionalSafeStringOrNull(raw.model_id, MAX_DETECTOR_ID_LENGTH) ?? null }
      : {}),
    severity,
    confidence,
    status: rawStatus as AlertStatus,
    host,
    user: asOptionalSanitizedDisplay(raw.user, 256) ?? null,
    source_ip: asOptionalSanitizedDisplay(raw.source_ip, MAX_IP_LENGTH) ?? null,
    destination_ip: asOptionalSanitizedDisplay(raw.destination_ip, MAX_IP_LENGTH) ?? null,
    ...(destPort !== undefined ? { destination_port: destPort } : {}),
    ...(raw.source_type !== undefined
      ? { source_type: asOptionalSafeStringOrNull(raw.source_type, 64) ?? null }
      : {}),
    dedup_hash: dedupHash,
    ...(dedupBucket !== undefined ? { dedup_bucket: dedupBucket } : {}),
    dedup_window_seconds: dedupWindowRaw,
    detection_count: detectionCountRaw,
    first_seen: firstSeen,
    last_seen: lastSeen,
    incident_id: asOptionalSafeStringOrNull(raw.incident_id, MAX_RESOURCE_ID_LENGTH) ?? null,
    assigned_to: asOptionalSanitizedDisplay(raw.assigned_to, MAX_ASSIGNEE_LENGTH) ?? null,
    notes: asOptionalSanitizedDisplay(raw.notes, MAX_NOTES_LENGTH) ?? null,
    latest_detection_result_id:
      asOptionalSafeStringOrNull(raw.latest_detection_result_id, MAX_RESOURCE_ID_LENGTH) ?? null,
    event_ids: eventIds,
    detection_result_ids: detectionResultIds,
    evidence,
    matched_indicators: matchedIndicators,
    mitre_tactics: tactics,
    mitre_techniques: techniques,
    ...(raw.explanation !== undefined
      ? { explanation: asOptionalSanitizedDisplay(raw.explanation, 512) ?? null }
      : {}),
    ...(raw.metadata !== undefined ? { metadata: safeMetadata } : {}),
    ...(raw.tenant_id !== undefined
      ? { tenant_id: asOptionalSafeStringOrNull(raw.tenant_id, 128) ?? null }
      : {}),
    ...(raw.status_updated_at !== undefined
      ? { status_updated_at: asSafeTimestampString(raw.status_updated_at) }
      : {}),
    ...(raw.status_updated_by !== undefined
      ? { status_updated_by: asOptionalSanitizedDisplay(raw.status_updated_by, 128) ?? null }
      : {}),
    created_at: createdAt,
    updated_at: updatedAt,
  };
}

/**
 * Validates, redacts, and normalizes the canonical `IncidentResponse` payload
 * aligned 1:1 with `backend/app/incidents/schemas.py::IncidentResponse`.
 * Strictly enforces inert Phase 2 placeholders (`llm_triage_summary: null`,
 * `llm_recommended_actions: []`).
 */
export function normalizeProvisionalIncident(raw: unknown): IncidentResponse | null {
  if (!isPlainJsonObject(raw)) return null;

  const incidentId = typeof raw.incident_id === "string" ? raw.incident_id.trim() : "";
  const title = sanitizeSafeDisplayText(raw.title, 255);
  const severity = asValidSeverityRating(raw.severity);
  const rawStatus =
    typeof raw.status === "string" ? raw.status.trim().toLowerCase() : "";
  const firstSeen = asSafeTimestampString(raw.first_seen);
  const lastSeen = asSafeTimestampString(raw.last_seen);
  const createdAt = asSafeTimestampString(raw.created_at);
  const updatedAt = asSafeTimestampString(raw.updated_at);

  const alertCount =
    raw.alert_count === undefined ? 1 : asOptionalIntInRange(raw.alert_count, 1);
  const groupingWindow =
    raw.grouping_window_seconds === undefined
      ? 900
      : asOptionalIntInRange(raw.grouping_window_seconds, 1, 86_400);

  if (
    !isValidEventIdentifierString(incidentId) ||
    !title ||
    severity === null ||
    !VALID_INCIDENT_STATUSES.has(rawStatus as IncidentStatus) ||
    !firstSeen ||
    !lastSeen ||
    !createdAt ||
    !updatedAt ||
    alertCount === null ||
    alertCount === undefined ||
    groupingWindow === null ||
    groupingWindow === undefined
  ) {
    return null;
  }

  // Enforce Phase 2 boundary: LLM triage outputs must remain inert (null / empty).
  if (raw.llm_triage_summary !== undefined && raw.llm_triage_summary !== null) {
    return null;
  }
  if (raw.llm_recommended_actions !== undefined) {
    if (
      !Array.isArray(raw.llm_recommended_actions) ||
      raw.llm_recommended_actions.length > 0
    ) {
      return null;
    }
  }

  const ruleFamily =
    raw.rule_family === undefined || raw.rule_family === null
      ? null
      : asOptionalSafeStringOrNull(raw.rule_family, MAX_RULE_FAMILY_LENGTH)?.toLowerCase() ??
        null;
  if (raw.rule_family !== undefined && raw.rule_family !== null && ruleFamily === null) {
    return null;
  }

  const alertIds = extractSanitizedStringList(raw.alert_ids, MAX_DETECTION_ARRAY_ITEMS, 128);
  const eventIds = extractSanitizedStringList(raw.event_ids, MAX_DETECTION_ARRAY_ITEMS, 128);
  const affectedHosts = extractSanitizedStringList(raw.affected_hosts, 256, MAX_HOST_LENGTH);
  const affectedUsers = extractSanitizedStringList(raw.affected_users, 256, 256);
  const tactics = extractSanitizedStringList(raw.mitre_tactics, 64, 64);
  const techniques = extractSanitizedStringList(raw.mitre_techniques, 128, 64);
  if (!alertIds || !eventIds || !affectedHosts || !affectedUsers || !tactics || !techniques) {
    return null;
  }

  const timeline: Record<string, unknown>[] = [];
  if (raw.timeline !== undefined && raw.timeline !== null) {
    if (!Array.isArray(raw.timeline) || raw.timeline.length > MAX_DETECTION_LIST_ITEMS) {
      return null;
    }
    for (const entry of raw.timeline) {
      const sanitized = sanitizeBoundedDetectionJson(entry);
      if (!sanitized) return null;
      timeline.push(sanitized);
    }
  }

  const closedAt =
    raw.closed_at === undefined || raw.closed_at === null
      ? null
      : asSafeTimestampString(raw.closed_at);
  if (raw.closed_at !== undefined && raw.closed_at !== null && !closedAt) {
    return null;
  }

  return {
    incident_id: incidentId,
    title,
    description: asOptionalSanitizedDisplay(raw.description, 2000) ?? null,
    ...(raw.summary !== undefined
      ? { summary: asOptionalSanitizedDisplay(raw.summary, 4096) ?? null }
      : {}),
    rule_family: ruleFamily,
    primary_host: asOptionalSanitizedDisplay(raw.primary_host, MAX_HOST_LENGTH) ?? null,
    affected_hosts: affectedHosts,
    affected_users: affectedUsers,
    severity,
    status: rawStatus as IncidentStatus,
    alert_count: alertCount,
    alert_ids: alertIds,
    event_ids: eventIds,
    mitre_tactics: tactics,
    mitre_techniques: techniques,
    first_seen: firstSeen,
    last_seen: lastSeen,
    grouping_window_seconds: groupingWindow,
    assigned_to: asOptionalSanitizedDisplay(raw.assigned_to, MAX_ASSIGNEE_LENGTH) ?? null,
    notes: asOptionalSanitizedDisplay(raw.notes, MAX_NOTES_LENGTH) ?? null,
    llm_triage_summary: null,
    llm_recommended_actions: [],
    timeline,
    ...(raw.tenant_id !== undefined
      ? { tenant_id: asOptionalSafeStringOrNull(raw.tenant_id, 128) ?? null }
      : {}),
    ...(raw.closed_at !== undefined ? { closed_at: closedAt } : {}),
    created_at: createdAt,
    updated_at: updatedAt,
  };
}

/**
 * Validates bounded numeric operational fields for `PipelineStatsResponse` matching
 * `backend/app/alerts/schemas.py::PipelineStatsResponse` alongside optional generic `metrics`.
 * @provisional Route `/api/v1/stats/pipeline` not yet mounted.
 */
export function normalizePipelineStatsResponse(raw: unknown): PipelineStatsResponse | null {
  if (!isPlainJsonObject(raw)) return null;

  const status =
    raw.status !== undefined ? sanitizeSafeDisplayText(raw.status, 64) ?? undefined : undefined;
  const generatedAt =
    raw.generated_at === null || raw.generated_at === undefined
      ? raw.generated_at === null
        ? null
        : undefined
      : asSafeTimestampString(raw.generated_at);
  if (raw.generated_at !== undefined && raw.generated_at !== null && !generatedAt) {
    return null;
  }

  const canonicalCountKeys = [
    "raw_events_total",
    "normalized_events_total",
    "failed_normalizations_total",
    "detection_results_total",
    "alerts_total",
    "open_alerts_total",
    "incidents_total",
    "open_incidents_total",
    "dedup_window_seconds",
  ] as const;

  const canonicalCounts: Partial<PipelineStatsResponse> = {};
  for (const field of canonicalCountKeys) {
    if (field in raw && raw[field] !== undefined) {
      const parsed = sanitizeNonNegativeNumber(raw[field]);
      if (parsed === null || !Number.isInteger(parsed)) {
        return null;
      }
      canonicalCounts[field] = parsed;
    }
  }

  if ("sigma_enabled" in raw && raw.sigma_enabled !== undefined && typeof raw.sigma_enabled !== "boolean") {
    return null;
  }

  const breakdownKeys = [
    "alerts_by_status",
    "alerts_by_severity",
    "incidents_by_status",
  ] as const;
  const normalizedBreakdowns: Partial<
    Pick<PipelineStatsResponse, "alerts_by_status" | "alerts_by_severity" | "incidents_by_status">
  > = {};
  for (const bKey of breakdownKeys) {
    if (!(bKey in raw) || raw[bKey] === undefined) {
      continue;
    }
    const rawMap = raw[bKey];
    if (!isPlainJsonObject(rawMap)) {
      return null;
    }
    const safeMap: Record<string, number> = {};
    for (const [k, v] of Object.entries(rawMap)) {
      if (FORBIDDEN_OBJECT_KEYS.has(k) || UNSAFE_CONTROL_CHAR_RE.test(k) || k.length > 64) {
        return null;
      }
      const parsedCount = sanitizeNonNegativeNumber(v);
      if (parsedCount === null || !Number.isInteger(parsedCount)) {
        return null;
      }
      safeMap[k] = parsedCount;
    }
    normalizedBreakdowns[bKey] = safeMap;
  }

  const metrics: Record<string, number> = {};
  const metricSource = isPlainJsonObject(raw.metrics) ? raw.metrics : raw;
  for (const [key, val] of Object.entries(metricSource)) {
    if (
      FORBIDDEN_OBJECT_KEYS.has(key) ||
      key === "status" ||
      key === "generated_at" ||
      key === "sigma_enabled" ||
      key === "tenant_id"
    ) {
      continue;
    }
    const num = sanitizeNonNegativeNumber(val);
    if (num !== null && !UNSAFE_CONTROL_CHAR_RE.test(key) && key.length <= 64) {
      metrics[key] = num;
    }
  }

  return {
    ...canonicalCounts,
    ...normalizedBreakdowns,
    ...(typeof raw.sigma_enabled === "boolean" ? { sigma_enabled: raw.sigma_enabled } : {}),
    ...(raw.tenant_id !== undefined
      ? { tenant_id: asOptionalSafeStringOrNull(raw.tenant_id, 128) ?? null }
      : {}),
    ...(status !== undefined ? { status } : {}),
    ...(generatedAt !== undefined ? { generated_at: generatedAt } : {}),
    metrics,
  };
}

/**
 * Validates and normalizes an `AuthUser` identity payload cleanly without exposing secrets.
 * @provisional Pending DJ's backend `app/auth/` schema freeze.
 */
export function normalizeProvisionalAuthUser(raw: unknown): AuthUser | null {
  if (!isPlainJsonObject(raw)) return null;
  const userId = typeof raw.user_id === "string" ? raw.user_id.trim() : "";
  const rawRole = typeof raw.role === "string" ? raw.role.trim().toLowerCase() : "";
  if (!isValidEventIdentifierString(userId) || !VALID_AUTH_ROLES.has(rawRole as AuthRole)) {
    return null;
  }
  const username =
    raw.username === undefined || raw.username === null
      ? null
      : sanitizeSafeDisplayText(raw.username, 128);
  const email =
    raw.email === undefined || raw.email === null
      ? null
      : sanitizeSafeDisplayText(raw.email, 255);
  const tenantId =
    raw.tenant_id === undefined || raw.tenant_id === null
      ? null
      : sanitizeSafeDisplayText(raw.tenant_id, 64);
  return {
    user_id: userId,
    ...(raw.username !== undefined ? { username } : {}),
    ...(raw.email !== undefined ? { email } : {}),
    role: rawRole as AuthRole,
    ...(raw.tenant_id !== undefined ? { tenant_id: tenantId } : {}),
    ...(typeof raw.is_active === "boolean" ? { is_active: raw.is_active } : {}),
  };
}

function normalizePaginatedListPayload<T>(
  res: unknown,
  endpointLabel: string,
  safeLimit: number,
  safeOffset: number,
  itemNormalizer: (entry: unknown) => T | null
): { items: T[]; count: number; total: number; limit: number; offset: number; has_more: boolean } {
  if (!isPlainJsonObject(res) || !Array.isArray(res.items)) {
    throw new Error(`Malformed response from ${endpointLabel}`);
  }
  const rawSlice = res.items.slice(0, safeLimit);
  const items = rawSlice
    .map(itemNormalizer)
    .filter((item): item is T => item !== null);
  if (items.length !== rawSlice.length) {
    throw new Error(`Malformed response from ${endpointLabel}`);
  }
  return {
    items,
    ...normalizePaginatedMeta(res, safeLimit, safeOffset, items.length),
  };
}

/**
 * Canonical Week 7 event explorer query helper targeting mounted `GET /api/v1/events`
 * (`command_line` GIN FTS + substring search, canonical `domain`, `source`, bounded pagination).
 * @see queryNormalizedEvents for Day 8-27 `/api/v1/events/normalized` compatibility callers.
 */
export const queryEvents = async (
  params: Week7EventQueryParams = {},
  options: ProvisionalRequestOptions = {}
): Promise<NormalizedEventListResult> => {
  const safeLimit = sanitizeQueryLimit(params.limit);
  const safeOffset = sanitizeQueryOffset(params.offset);
  const queryString = buildWeek7EventsQueryString({
    ...params,
    limit: safeLimit,
    offset: safeOffset,
  });

  const res = await ApiClient.get<NormalizedEventResponse[] | NormalizedEventsEnvelope>(
    `${WEEK7_EVENTS_ENDPOINT}?${queryString}`,
    { cache: "no-store", signal: options.signal }
  );

  if (Array.isArray(res)) {
    const rawSlice = res.slice(0, safeLimit);
    const validRaw = rawSlice.filter(isValidWireNormalizedEvent);
    if (rawSlice.length > 0 && validRaw.length !== rawSlice.length) {
      throw new Error("Malformed response from events endpoint");
    }
    const items = validRaw.map(mapNormalizedEventResponse);
    return {
      items,
      count: items.length,
      limit: safeLimit,
      offset: safeOffset,
      has_more: false,
    };
  }

  if (isPlainJsonObject(res) && Array.isArray(res.items)) {
    const rawSlice = res.items.slice(0, safeLimit);
    const validRaw = rawSlice.filter(isValidWireNormalizedEvent);
    if (rawSlice.length > 0 && validRaw.length !== rawSlice.length) {
      throw new Error("Malformed response from events endpoint");
    }
    const items = validRaw.map(mapNormalizedEventResponse);
    const meta = normalizePaginatedMeta(res, safeLimit, safeOffset, items.length);
    return { items, ...meta };
  }

  throw new Error("Malformed response from events endpoint");
};

/**
 * Queries mounted Week 7 event explorer (`GET /api/v1/events`).
 * Kept as a backward-compatible export alias alongside canonical `queryEvents`.
 */
export const queryEventsV2Provisional = queryEvents;

/**
 * Retrieves a single normalized security event from mounted `GET /api/v1/events/{event_id}`.
 */
export const fetchEventById = async (
  eventId: string,
  options: ProvisionalRequestOptions = {}
): Promise<NormalizedSecurityEvent> => {
  const trimmedId = validatePathIdentifier(eventId, "Event");
  const res = await ApiClient.get<NormalizedEventResponse>(
    buildWeek7EventDetailEndpoint(trimmedId),
    { cache: "no-store", signal: options.signal }
  );
  if (!isValidWireNormalizedEvent(res)) {
    throw new Error("Malformed response from event detail endpoint");
  }
  if (
    typeof res.event_id === "string" &&
    res.event_id.trim() &&
    res.event_id.trim().toLowerCase() !== trimmedId.toLowerCase()
  ) {
    throw new Error("Malformed response from event detail endpoint");
  }
  return mapNormalizedEventResponse(res);
};

/**
 * Backward-compatible alias targeting mounted `GET /api/v1/events/{event_id}`.
 */
export const fetchEventByIdV2Provisional = fetchEventById;

/**
 * Isolated Week 7 helper targeting GET /api/v1/alerts.
 * @provisional Backend endpoint not yet implemented.
 */
export const queryAlertsProvisional = async (
  params: AlertQueryParams = {},
  options: ProvisionalRequestOptions = {}
): Promise<AlertListResponse> => {
  if (
    typeof params.severity === "number" &&
    typeof params.min_severity === "number" &&
    params.min_severity > params.severity
  ) {
    throw new Error("min_severity must be less than or equal to severity");
  }
  const safeLimit = sanitizeQueryLimit(params.limit);
  const safeOffset = sanitizeQueryOffset(params.offset);
  const queryString = buildAlertsQueryString({
    ...params,
    limit: safeLimit,
    offset: safeOffset,
  });

  const res = await ApiClient.get<Record<string, unknown>>(
    `${ALERTS_ENDPOINT}?${queryString}`,
    { cache: "no-store", signal: options.signal }
  );
  return normalizePaginatedListPayload(
    res,
    "alerts endpoint",
    safeLimit,
    safeOffset,
    normalizeProvisionalAlert
  );
};

function normalizeLinkedEventSummaries(raw: unknown): AlertLinkedEventSummary[] | null {
  if (raw === undefined || raw === null) return [];
  if (!Array.isArray(raw) || raw.length > MAX_DETECTION_ARRAY_ITEMS) return null;
  const out: AlertLinkedEventSummary[] = [];
  for (const entry of raw) {
    if (!isPlainJsonObject(entry)) return null;
    const eventId = typeof entry.event_id === "string" ? entry.event_id.trim() : "";
    const sourceType =
      typeof entry.source_type === "string" ? entry.source_type.trim().toLowerCase() : "";
    if (!isValidEventIdentifierString(eventId) || !sourceType) {
      return null;
    }
    const timestamp =
      entry.timestamp === undefined || entry.timestamp === null
        ? null
        : asSafeTimestampString(entry.timestamp);
    if (entry.timestamp !== undefined && entry.timestamp !== null && !timestamp) {
      return null;
    }
    const destPort = asOptionalIntInRange(entry.destination_port, 0, 65_535);
    if (entry.destination_port !== undefined && entry.destination_port !== null && destPort === null) {
      return null;
    }
    out.push({
      event_id: eventId,
      timestamp,
      source_type: sourceType,
      event_type: asOptionalSanitizedDisplay(entry.event_type, MAX_EVENT_TYPE_LENGTH) ?? null,
      host: asOptionalSanitizedDisplay(entry.host, MAX_HOST_LENGTH) ?? null,
      user: asOptionalSanitizedDisplay(entry.user, 256) ?? null,
      source_ip: asOptionalSanitizedDisplay(entry.source_ip, MAX_IP_LENGTH) ?? null,
      destination_ip: asOptionalSanitizedDisplay(entry.destination_ip, MAX_IP_LENGTH) ?? null,
      ...(destPort !== undefined ? { destination_port: destPort } : {}),
    });
  }
  return out;
}

function normalizeAlertLifecycleHistoryEntries(raw: unknown): AlertLifecycleHistoryEntry[] | null {
  if (raw === undefined || raw === null) return [];
  if (!Array.isArray(raw) || raw.length > MAX_DETECTION_LIST_ITEMS) return null;
  const out: AlertLifecycleHistoryEntry[] = [];
  for (const entry of raw) {
    if (!isPlainJsonObject(entry)) return null;
    const historyId = typeof entry.history_id === "string" ? entry.history_id.trim() : "";
    const alertId = typeof entry.alert_id === "string" ? entry.alert_id.trim() : "";
    const prev =
      typeof entry.previous_status === "string" ? entry.previous_status.trim().toLowerCase() : "";
    const next = typeof entry.new_status === "string" ? entry.new_status.trim().toLowerCase() : "";
    const changedAt = asSafeTimestampString(entry.changed_at);
    if (
      !isValidEventIdentifierString(historyId) ||
      !isValidEventIdentifierString(alertId) ||
      !VALID_ALERT_STATUSES.has(prev as AlertStatus) ||
      !VALID_ALERT_STATUSES.has(next as AlertStatus) ||
      !changedAt
    ) {
      return null;
    }
    out.push({
      history_id: historyId,
      alert_id: alertId,
      previous_status: prev as AlertStatus,
      new_status: next as AlertStatus,
      changed_at: changedAt,
      actor: asOptionalSanitizedDisplay(entry.actor, MAX_ASSIGNEE_LENGTH) ?? null,
      reason: asOptionalSanitizedDisplay(entry.reason, MAX_ALERT_STATUS_REASON_LENGTH) ?? null,
    });
  }
  return out;
}

function normalizeIncidentLifecycleHistoryEntries(
  raw: unknown
): IncidentLifecycleHistoryEntry[] | null {
  if (raw === undefined || raw === null) return [];
  if (!Array.isArray(raw) || raw.length > MAX_DETECTION_LIST_ITEMS) return null;
  const out: IncidentLifecycleHistoryEntry[] = [];
  for (const entry of raw) {
    if (!isPlainJsonObject(entry)) return null;
    const historyId = typeof entry.history_id === "string" ? entry.history_id.trim() : "";
    const incidentId = typeof entry.incident_id === "string" ? entry.incident_id.trim() : "";
    const prev =
      typeof entry.previous_status === "string" ? entry.previous_status.trim().toLowerCase() : "";
    const next = typeof entry.new_status === "string" ? entry.new_status.trim().toLowerCase() : "";
    const changedAt = asSafeTimestampString(entry.changed_at);
    if (
      !isValidEventIdentifierString(historyId) ||
      !isValidEventIdentifierString(incidentId) ||
      !VALID_INCIDENT_STATUSES.has(prev as IncidentStatus) ||
      !VALID_INCIDENT_STATUSES.has(next as IncidentStatus) ||
      !changedAt
    ) {
      return null;
    }
    out.push({
      history_id: historyId,
      incident_id: incidentId,
      previous_status: prev as IncidentStatus,
      new_status: next as IncidentStatus,
      changed_at: changedAt,
      actor: asOptionalSanitizedDisplay(entry.actor, MAX_ASSIGNEE_LENGTH) ?? null,
      reason: asOptionalSanitizedDisplay(entry.reason, MAX_ALERT_STATUS_REASON_LENGTH) ?? null,
    });
  }
  return out;
}

/**
 * Validates and normalizes `AlertDetailResponse` (`backend/app/alerts/schemas.py`)
 * including optional evidence summary, linked normalized events, and status history.
 */
export function normalizeAlertDetail(raw: unknown): AlertDetailResponse | null {
  const base = normalizeProvisionalAlert(raw);
  if (!base || !isPlainJsonObject(raw)) return null;

  const evidenceSummary: DetectionEvidenceItem[] = [];
  if (raw.evidence_summary !== undefined && raw.evidence_summary !== null) {
    if (!Array.isArray(raw.evidence_summary) || raw.evidence_summary.length > MAX_DETECTION_LIST_ITEMS) {
      return null;
    }
    for (const entry of raw.evidence_summary) {
      const sanitizedEntry = sanitizeBoundedDetectionJson(entry);
      if (
        !sanitizedEntry ||
        typeof sanitizedEntry.field !== "string" ||
        !sanitizedEntry.field.trim()
      ) {
        return null;
      }
      evidenceSummary.push({
        field: sanitizeSafeDisplayText(sanitizedEntry.field, 128) ?? sanitizedEntry.field.trim(),
        value:
          typeof sanitizedEntry.value === "string"
            ? redactSensitiveText(sanitizedEntry.value)
            : sanitizedEntry.value,
        ...(typeof sanitizedEntry.indicator === "string"
          ? { indicator: redactSensitiveText(sanitizedEntry.indicator) }
          : {}),
      });
    }
  } else if (base.evidence) {
    evidenceSummary.push(...base.evidence);
  }

  const linkedDetectionResultIds = extractSanitizedStringList(
    raw.linked_detection_result_ids ?? base.detection_result_ids,
    MAX_DETECTION_ARRAY_ITEMS,
    128
  );
  const linkedEvents = normalizeLinkedEventSummaries(raw.linked_events);
  const lifecycleHistory = normalizeAlertLifecycleHistoryEntries(raw.lifecycle_history);
  if (!linkedDetectionResultIds || !linkedEvents || !lifecycleHistory) return null;

  const historyCount =
    raw.status_history_count === undefined
      ? lifecycleHistory.length
      : asOptionalIntInRange(raw.status_history_count, 0);
  if (historyCount === null || historyCount === undefined) return null;

  return {
    ...base,
    evidence_summary: evidenceSummary,
    linked_detection_result_ids: linkedDetectionResultIds,
    linked_events: linkedEvents,
    lifecycle_history: lifecycleHistory,
    status_history_count: historyCount,
  };
}

/**
 * Validates and normalizes `IncidentDetailResponse` (`backend/app/incidents/schemas.py`)
 * including linked alerts, linked event summaries, and transition history.
 */
export function normalizeIncidentDetail(raw: unknown): IncidentDetailResponse | null {
  const base = normalizeProvisionalIncident(raw);
  if (!base || !isPlainJsonObject(raw)) return null;

  const linkedAlertIds = extractSanitizedStringList(
    raw.linked_alert_ids ?? base.alert_ids,
    MAX_DETECTION_ARRAY_ITEMS,
    128
  );
  const linkedEvents = normalizeLinkedEventSummaries(raw.linked_events);
  const lifecycleHistory = normalizeIncidentLifecycleHistoryEntries(raw.lifecycle_history);
  if (!linkedAlertIds || !linkedEvents || !lifecycleHistory) return null;

  const alerts: AlertResponse[] = [];
  if (raw.alerts !== undefined && raw.alerts !== null) {
    if (!Array.isArray(raw.alerts) || raw.alerts.length > MAX_DETECTION_LIST_ITEMS) {
      return null;
    }
    for (const item of raw.alerts) {
      const normalized = normalizeProvisionalAlert(item);
      if (!normalized) return null;
      alerts.push(normalized);
    }
  }

  return {
    ...base,
    linked_alert_ids: linkedAlertIds,
    alerts,
    linked_events: linkedEvents,
    lifecycle_history: lifecycleHistory,
  };
}

/**
 * Isolated Week 7 helper targeting GET /api/v1/alerts/{alert_id}.
 * @provisional Backend endpoint not yet implemented.
 */
export const fetchAlertByIdProvisional = async (
  alertId: string,
  options: ProvisionalRequestOptions = {}
): Promise<AlertDetailResponse> => {
  const trimmedId = validatePathIdentifier(alertId, "Alert");
  const res = await ApiClient.get<Record<string, unknown>>(
    buildAlertDetailEndpoint(trimmedId),
    { cache: "no-store", signal: options.signal }
  );
  const mapped = normalizeAlertDetail(res);
  if (!mapped || mapped.alert_id.toLowerCase() !== trimmedId.toLowerCase()) {
    throw new Error("Malformed response from alert detail endpoint");
  }
  return mapped;
};

/**
 * Isolated Week 7 helper targeting PATCH /api/v1/alerts/{alert_id}/status.
 * Contextual HTTP 409 conflicts are automatically surfaced cleanly as alert_lifecycle errors.
 * @provisional Backend endpoint not yet implemented.
 */
export const updateAlertStatusProvisional = async (
  alertId: string,
  payload: AlertStatusUpdateRequest,
  options: ProvisionalRequestOptions = {}
): Promise<Alert> => {
  const trimmedId = validatePathIdentifier(alertId, "Alert");
  const rawStatus = typeof payload?.status === "string" ? payload.status.trim().toLowerCase() : "";
  if (!VALID_ALERT_STATUSES.has(rawStatus as AlertLifecycleStatus)) {
    throw new Error("Invalid alert lifecycle status requested");
  }

  const body: AlertStatusUpdateRequest = {
    status: rawStatus as AlertLifecycleStatus,
  };
  if (
    payload.expected_previous_status !== undefined &&
    payload.expected_previous_status !== null
  ) {
    const rawExpected =
      typeof payload.expected_previous_status === "string"
        ? payload.expected_previous_status.trim().toLowerCase()
        : "";
    if (!VALID_ALERT_STATUSES.has(rawExpected as AlertLifecycleStatus)) {
      throw new Error("Invalid expected_previous_status requested");
    }
    body.expected_previous_status = rawExpected as AlertLifecycleStatus;
  }
  if (typeof payload.reason === "string") {
    if (UNSAFE_CONTROL_CHAR_RE.test(payload.reason)) {
      throw new Error("Reason must not contain control characters");
    }
    if (payload.reason.length > MAX_ALERT_STATUS_REASON_LENGTH) {
      throw new Error(`Reason must not exceed ${MAX_ALERT_STATUS_REASON_LENGTH} characters`);
    }
    const trimmedReason = payload.reason.trim();
    if (trimmedReason) {
      body.reason = trimmedReason;
    }
  }
  if (typeof payload.assigned_to === "string") {
    if (UNSAFE_CONTROL_CHAR_RE.test(payload.assigned_to)) {
      throw new Error("Assignee must not contain control characters");
    }
    if (payload.assigned_to.length > MAX_ASSIGNEE_LENGTH) {
      throw new Error(`Assignee must not exceed ${MAX_ASSIGNEE_LENGTH} characters`);
    }
    const trimmedAssignee = payload.assigned_to.trim();
    if (trimmedAssignee) {
      body.assigned_to = trimmedAssignee;
    }
  }
  if (typeof payload.notes === "string") {
    if (/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/.test(payload.notes)) {
      throw new Error("Notes must not contain unsafe control characters");
    }
    if (payload.notes.length > MAX_NOTES_LENGTH) {
      throw new Error(`Notes must not exceed ${MAX_NOTES_LENGTH} characters`);
    }
    const trimmedNotes = payload.notes.trim();
    if (trimmedNotes) {
      body.notes = trimmedNotes;
    }
  }

  const res = await ApiClient.patch<Record<string, unknown>>(
    buildAlertStatusEndpoint(trimmedId),
    body,
    { signal: options.signal }
  );
  const candidateAlert =
    isPlainJsonObject(res) && "alert" in res ? res.alert : res;
  const mapped = normalizeProvisionalAlert(candidateAlert);
  if (
    !mapped ||
    mapped.alert_id.toLowerCase() !== trimmedId.toLowerCase() ||
    mapped.status !== body.status
  ) {
    throw new Error("Malformed response from alert status update endpoint");
  }
  return mapped;
};

/**
 * Isolated Week 7 helper targeting GET /api/v1/incidents.
 * @provisional Backend endpoint not yet implemented.
 */
export const queryIncidentsProvisional = async (
  params: IncidentQueryParams = {},
  options: ProvisionalRequestOptions = {}
): Promise<IncidentListResponse> => {
  if (
    typeof params.severity === "number" &&
    typeof params.min_severity === "number" &&
    params.min_severity > params.severity
  ) {
    throw new Error("min_severity must be less than or equal to severity");
  }
  const safeLimit = sanitizeQueryLimit(params.limit);
  const safeOffset = sanitizeQueryOffset(params.offset);
  const queryString = buildIncidentsQueryString({
    ...params,
    limit: safeLimit,
    offset: safeOffset,
  });

  const res = await ApiClient.get<Record<string, unknown>>(
    `${INCIDENTS_ENDPOINT}?${queryString}`,
    { cache: "no-store", signal: options.signal }
  );
  return normalizePaginatedListPayload(
    res,
    "incidents endpoint",
    safeLimit,
    safeOffset,
    normalizeProvisionalIncident
  );
};

/**
 * Isolated Week 7 helper targeting GET /api/v1/incidents/{incident_id}.
 * @provisional Backend endpoint not yet implemented.
 */
export const fetchIncidentByIdProvisional = async (
  incidentId: string,
  options: ProvisionalRequestOptions = {}
): Promise<IncidentDetailResponse> => {
  const trimmedId = validatePathIdentifier(incidentId, "Incident");
  const res = await ApiClient.get<Record<string, unknown>>(
    buildIncidentDetailEndpoint(trimmedId),
    { cache: "no-store", signal: options.signal }
  );
  const mapped = normalizeIncidentDetail(res);
  if (!mapped || mapped.incident_id.toLowerCase() !== trimmedId.toLowerCase()) {
    throw new Error("Malformed response from incident detail endpoint");
  }
  return mapped;
};

/**
 * Isolated Week 7 helper targeting PATCH /api/v1/incidents/{incident_id}/status.
 * Contextual HTTP 409 conflicts surface cleanly as incident_lifecycle errors.
 * @provisional Backend endpoint not yet mounted; never fabricates success.
 */
export const updateIncidentStatusProvisional = async (
  incidentId: string,
  payload: IncidentStatusUpdateRequest,
  options: ProvisionalRequestOptions = {}
): Promise<IncidentResponse> => {
  const trimmedId = validatePathIdentifier(incidentId, "Incident");
  const rawStatus = typeof payload?.status === "string" ? payload.status.trim().toLowerCase() : "";
  if (!VALID_INCIDENT_STATUSES.has(rawStatus as IncidentStatus)) {
    throw new Error("Invalid incident lifecycle status requested");
  }

  const body: IncidentStatusUpdateRequest = {
    status: rawStatus as IncidentStatus,
  };
  if (
    payload.expected_previous_status !== undefined &&
    payload.expected_previous_status !== null
  ) {
    const rawExpected =
      typeof payload.expected_previous_status === "string"
        ? payload.expected_previous_status.trim().toLowerCase()
        : "";
    if (!VALID_INCIDENT_STATUSES.has(rawExpected as IncidentStatus)) {
      throw new Error("Invalid expected_previous_status requested");
    }
    if (!isValidIncidentTransition(rawExpected as IncidentStatus, body.status)) {
      throw new Error(
        `Invalid incident transition requested (${rawExpected} -> ${body.status})`
      );
    }
    body.expected_previous_status = rawExpected as IncidentStatus;
  }
  if (typeof payload.reason === "string") {
    if (UNSAFE_CONTROL_CHAR_RE.test(payload.reason)) {
      throw new Error("Reason must not contain control characters");
    }
    if (payload.reason.length > MAX_ALERT_STATUS_REASON_LENGTH) {
      throw new Error(`Reason must not exceed ${MAX_ALERT_STATUS_REASON_LENGTH} characters`);
    }
    const trimmedReason = payload.reason.trim();
    if (trimmedReason) {
      body.reason = trimmedReason;
    }
  }
  if (typeof payload.assigned_to === "string") {
    if (UNSAFE_CONTROL_CHAR_RE.test(payload.assigned_to)) {
      throw new Error("Assignee must not contain control characters");
    }
    if (payload.assigned_to.length > MAX_ASSIGNEE_LENGTH) {
      throw new Error(`Assignee must not exceed ${MAX_ASSIGNEE_LENGTH} characters`);
    }
    const trimmedAssignee = payload.assigned_to.trim();
    if (trimmedAssignee) {
      body.assigned_to = trimmedAssignee;
    }
  }
  if (typeof payload.notes === "string") {
    if (/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/.test(payload.notes)) {
      throw new Error("Notes must not contain unsafe control characters");
    }
    if (payload.notes.length > MAX_NOTES_LENGTH) {
      throw new Error(`Notes must not exceed ${MAX_NOTES_LENGTH} characters`);
    }
    const trimmedNotes = payload.notes.trim();
    if (trimmedNotes) {
      body.notes = trimmedNotes;
    }
  }

  const res = await ApiClient.patch<Record<string, unknown>>(
    buildIncidentStatusEndpoint(trimmedId),
    body,
    { signal: options.signal }
  );
  const candidateIncident =
    isPlainJsonObject(res) && "incident" in res ? res.incident : res;
  const mapped = normalizeProvisionalIncident(candidateIncident);
  if (
    !mapped ||
    mapped.incident_id.toLowerCase() !== trimmedId.toLowerCase() ||
    mapped.status !== body.status
  ) {
    throw new Error("Malformed response from incident status update endpoint");
  }
  return mapped;
};

/**
 * Isolated Week 7 auth helper targeting POST /api/v1/auth/login.
 * Stores returned Bearer token strictly in memory (never logs/localStorage).
 * @provisional Backend `app/auth/` routes not yet mounted.
 */
export const loginOperatorProvisional = async (
  payload: LoginRequest,
  options: ProvisionalRequestOptions = {}
): Promise<LoginResponse> => {
  const rawIdentifier =
    typeof payload.email === "string" && payload.email.trim()
      ? payload.email.trim()
      : typeof payload.username === "string"
        ? payload.username.trim()
        : "";
  if (!rawIdentifier || UNSAFE_CONTROL_CHAR_RE.test(rawIdentifier) || rawIdentifier.length > 255) {
    throw new Error("A valid operator email or username is required");
  }
  if (typeof payload.password !== "string" || !payload.password || payload.password.includes("\x00")) {
    throw new Error("Password is required");
  }
  if (payload.password.length > 256) {
    throw new Error("Password exceeds maximum allowed length");
  }

  const body: LoginRequest = rawIdentifier.includes("@")
    ? { email: rawIdentifier, password: payload.password }
    : { username: rawIdentifier, password: payload.password };

  const res = await ApiClient.post<Record<string, unknown>>(AUTH_LOGIN_ENDPOINT, body, {
    signal: options.signal,
  });
  if (!isPlainJsonObject(res)) {
    throw new Error("Malformed response from login endpoint");
  }

  let token: string | null = null;
  if (res.access_token !== undefined && res.access_token !== null) {
    if (typeof res.access_token !== "string") {
      throw new Error("Malformed access token from login endpoint");
    }
    const trimmedToken = res.access_token.trim();
    if (
      !trimmedToken ||
      UNSAFE_CONTROL_CHAR_RE.test(trimmedToken) ||
      /\s/.test(trimmedToken) ||
      trimmedToken.length > 4096
    ) {
      throw new Error("Malformed access token from login endpoint");
    }
    token = trimmedToken;
  }

  let tokenType: string | null = null;
  if (res.token_type !== undefined && res.token_type !== null) {
    if (
      typeof res.token_type !== "string" ||
      !res.token_type.trim() ||
      UNSAFE_CONTROL_CHAR_RE.test(res.token_type)
    ) {
      throw new Error("Malformed token type from login endpoint");
    }
    tokenType = sanitizeSafeDisplayText(res.token_type, 32);
  }

  let expiresIn: number | null = null;
  if (res.expires_in !== undefined && res.expires_in !== null) {
    expiresIn = asOptionalIntInRange(res.expires_in, 1, 86_400) ?? null;
    if (expiresIn === null) {
      throw new Error("Malformed token expiration from login endpoint");
    }
  }

  const user =
    res.user !== undefined && res.user !== null ? normalizeProvisionalAuthUser(res.user) : null;
  if (res.user !== undefined && res.user !== null && !user) {
    throw new Error("Malformed user identity from login endpoint");
  }

  let refreshExpiresIn: number | null = null;
  if (res.refresh_expires_in !== undefined && res.refresh_expires_in !== null) {
    refreshExpiresIn = asOptionalIntInRange(res.refresh_expires_in, 1, 604_800) ?? null;
  }

  if (!token && !user) {
    throw new Error("Malformed response from login endpoint");
  }

  if (token) {
    setAuthAccessToken(token, expiresIn);
  }
  return {
    access_token: token,
    token_type: tokenType,
    expires_in: expiresIn,
    ...(refreshExpiresIn !== null ? { refresh_expires_in: refreshExpiresIn } : {}),
    user,
  };
};

/**
 * Retrieves current authenticated operator profile via GET /api/v1/auth/me.
 * @provisional Backend `app/auth/` routes not yet mounted.
 */
export const fetchCurrentUserProvisional = async (
  options: ProvisionalRequestOptions = {}
): Promise<AuthUser> => {
  const res = await ApiClient.get<Record<string, unknown>>(AUTH_ME_ENDPOINT, {
    cache: "no-store",
    signal: options.signal,
  });
  const mapped = normalizeProvisionalAuthUser(res);
  if (!mapped) {
    throw new Error("Malformed response from auth identity endpoint");
  }
  return mapped;
};

/**
 * Ends active operator session via POST /api/v1/auth/logout and clears in-memory token.
 * Always clears in-memory Bearer token even if backend call fails.
 * @provisional Backend `app/auth/` routes not yet mounted.
 */
export const logoutOperatorProvisional = async (
  options: ProvisionalRequestOptions & { accessTokenOverride?: string | null } = {}
): Promise<void> => {
  const tokenToRevoke =
    options.accessTokenOverride !== undefined
      ? options.accessTokenOverride
      : consumeAuthAccessTokenForLogout();
  try {
    await ApiClient.post(
      AUTH_LOGOUT_ENDPOINT,
      {},
      {
        signal: options.signal,
        headers: tokenToRevoke ? { Authorization: `Bearer ${tokenToRevoke}` } : undefined,
      }
    );
  } finally {
    clearAuthAccessToken();
  }
};

/**
 * Isolated Week 7 helper targeting GET /api/v1/stats/pipeline.
 * @provisional Backend endpoint and metric schema not yet implemented.
 */
export const fetchPipelineStatsProvisional = async (
  options: ProvisionalRequestOptions = {}
): Promise<PipelineStatsResponse> => {
  const res = await ApiClient.get<Record<string, unknown>>(PIPELINE_STATS_ENDPOINT, {
    cache: "no-store",
    signal: options.signal,
  });
  const mapped = normalizePipelineStatsResponse(res);
  if (!mapped) {
    throw new Error("Malformed response from pipeline stats endpoint");
  }
  return mapped;
};

// ---------------------------------------------------------------------------
// Phase 3 / Week 8 — Threat Intelligence, IOCs, Enrichment Lists & MITRE ATT&CK
// Reconciled Day 52–53 against canonical backend Pydantic schemas.
// ---------------------------------------------------------------------------

const MAX_EXTERNAL_URL_LENGTH = 2048;

export const VALID_ENRICHMENT_STATUSES: ReadonlySet<CanonicalEnrichmentStatus> = new Set([
  "enriched",
  "enriched_partial",
  "no_observables",
  "skipped",
  "failed",
]);

export const VALID_TI_IOC_TYPES: ReadonlySet<ThreatIntelIocType> = new Set([
  "ip",
  "domain",
  "url",
  "file_hash",
  "cve",
  "email",
]);

export const VALID_TI_IOC_SORT_FIELDS = new Set<ThreatIntelIocSortField>([
  "last_seen",
  "first_seen",
  "confidence",
  "canonical_value",
  "severity",
  "created_at",
]);

export const VALID_TI_IOC_VERDICTS: ReadonlySet<ThreatIntelVerdict> = new Set([
  "unknown",
  "benign",
  "suspicious",
  "malicious",
]);

const VALID_SORT_ORDERS: ReadonlySet<"asc" | "desc"> = new Set(["asc", "desc"]);

const VALID_TI_IOC_QUERY_KEYS: ReadonlySet<string> = new Set([
  "ioc_type",
  "source",
  "source_id",
  "verdict",
  "mitre_technique",
  "search",
  "exclude_expired",
  "exclude_revoked",
  "exclude_untrusted",
  "sort_by",
  "sort_order",
  "limit",
  "offset",
]);

const VALID_MITRE_TECHNIQUE_QUERY_KEYS: ReadonlySet<string> = new Set([
  "tactic",
  "technique_id",
  "sub_technique_id",
  "subtechnique_id",
  "search",
  "include_subtechniques",
  "include_deprecated",
  "exclude_revoked",
  "source_version",
  "limit",
  "offset",
]);

const VALID_TI_SOURCES_QUERY_KEYS: ReadonlySet<string> = new Set(["limit", "offset"]);

const MITRE_TECHNIQUE_ID_FORMAT_RE = /^T\d{4}(?:\.\d{3})?$/i;
const MITRE_SUBTECHNIQUE_ID_FORMAT_RE = /^T\d{4}\.\d{3}$/i;
const MITRE_TACTIC_ID_FORMAT_RE = /^TA\d{4}$/i;
const SOURCE_VERSION_FORMAT_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,31}$/;

const MITRE_TACTIC_SLUG_CANONICAL_MAP: Readonly<Record<string, string>> = {
  reconnaissance: "reconnaissance",
  "resource-development": "resource-development",
  resource_development: "resource-development",
  "initial-access": "initial-access",
  initial_access: "initial-access",
  execution: "execution",
  persistence: "persistence",
  "privilege-escalation": "privilege-escalation",
  privilege_escalation: "privilege-escalation",
  "defense-evasion": "defense-evasion",
  defense_evasion: "defense-evasion",
  "credential-access": "credential-access",
  credential_access: "credential-access",
  discovery: "discovery",
  "lateral-movement": "lateral-movement",
  lateral_movement: "lateral-movement",
  collection: "collection",
  "command-and-control": "command-and-control",
  command_and_control: "command-and-control",
  exfiltration: "exfiltration",
  impact: "impact",
};

const MITRE_TACTIC_SLUG_TO_ID_MAP: Readonly<Record<string, string>> = {
  reconnaissance: "TA0043",
  "resource-development": "TA0042",
  "initial-access": "TA0001",
  execution: "TA0002",
  persistence: "TA0003",
  "privilege-escalation": "TA0004",
  "defense-evasion": "TA0005",
  "credential-access": "TA0006",
  discovery: "TA0007",
  "lateral-movement": "TA0008",
  collection: "TA0009",
  "command-and-control": "TA0011",
  exfiltration: "TA0010",
  impact: "TA0040",
};

const VALID_MITRE_TACTIC_IDS: ReadonlySet<string> = new Set(
  Object.values(MITRE_TACTIC_SLUG_TO_ID_MAP)
);

const LEGACY_IOC_TYPE_ALIAS_MAP: Readonly<Record<string, ThreatIntelIocType>> = {
  ip: "ip",
  ipv4: "ip",
  ipv6: "ip",
  domain: "domain",
  url: "url",
  file_hash: "file_hash",
  hash: "file_hash",
  cve: "cve",
  email: "email",
};

const BACKEND_SOURCE_STATUS_MAP: Readonly<Record<string, KnowledgeSourceIngestionStatus>> = {
  active_ingested: "synced",
  ready_fixture: "healthy",
  disabled_by_default: "disabled",
  planned_deferred: "unconfigured",
  healthy: "healthy",
  synced: "synced",
  ingesting: "ingesting",
  idle: "idle",
  degraded: "degraded",
  failed: "failed",
  disabled: "disabled",
  unconfigured: "unconfigured",
};

const VALID_RAG_STATUSES: ReadonlySet<RagRetrievalStatus> = new Set([
  "success",
  "partial",
  "empty",
  "disabled",
  "unconfigured",
  "invalid_query",
  "timeout",
  "unavailable",
  "error",
]);

/**
 * Strictly maps canonical & explicit legacy IOC type tokens (e.g. `"hash"` -> `"file_hash"`,
 * `"ipv4"`/`"ipv6"` -> `"ip"`) onto backend `IOCTypeEnum`.
 * Rejects unsupported/unknown IOC types cleanly (`null`) without defaulting to `"ip"`.
 */
export function normalizeCanonicalIocType(rawType: unknown): ThreatIntelIocType | null {
  const cleaned = sanitizeSafeIdentifierField(rawType, 64)?.toLowerCase();
  if (!cleaned) return null;
  return LEGACY_IOC_TYPE_ALIAS_MAP[cleaned] ?? null;
}

/**
 * Validates and canonicalizes a MITRE ATT&CK technique or sub-technique ID (`Txxxx` or `Txxxx.xxx`).
 * Strips optional case-insensitive `"attack."` prefix; rejects malformed IDs (`null`).
 */
export function normalizeMitreTechniqueIdParam(
  rawId: unknown,
  options: { subtechniqueOnly?: boolean } = {}
): string | null {
  const cleaned = sanitizeSafeIdentifierField(rawId, 64);
  if (!cleaned) return null;
  const withoutPrefix = cleaned.toLowerCase().startsWith("attack.")
    ? cleaned.slice(7).trim()
    : cleaned;
  const pattern = options.subtechniqueOnly
    ? MITRE_SUBTECHNIQUE_ID_FORMAT_RE
    : MITRE_TECHNIQUE_ID_FORMAT_RE;
  if (!pattern.test(withoutPrefix)) {
    return null;
  }
  return withoutPrefix.toUpperCase();
}

/**
 * Validates a MITRE ATT&CK tactic ID (`TAxxxx`) or canonical Enterprise tactic slug.
 * Returns normalized filter value or `null` if invalid/unsupported.
 */
export function normalizeMitreTacticQueryParam(rawTactic: unknown): string | null {
  const cleaned = sanitizeSafeIdentifierField(rawTactic, 64);
  if (!cleaned) return null;
  const withoutPrefix = cleaned.toLowerCase().startsWith("attack.")
    ? cleaned.slice(7).trim()
    : cleaned;
  if (MITRE_TACTIC_ID_FORMAT_RE.test(withoutPrefix)) {
    const upper = withoutPrefix.toUpperCase();
    return VALID_MITRE_TACTIC_IDS.has(upper) ? upper : null;
  }
  const slug = withoutPrefix.toLowerCase().replace(/\s+/g, "-");
  return MITRE_TACTIC_SLUG_CANONICAL_MAP[slug] ?? null;
}

/**
 * Validates that an untrusted external reference URL strictly uses `http:` or `https:`,
 * contains a valid host, contains no control characters, and embeds no credentials.
 * Returns sanitized URL string or `null` when unsafe (`javascript:`, `data:`, etc.).
 */
export function validateSafeExternalHttpUrl(rawUrl: unknown): string | null {
  if (typeof rawUrl !== "string") return null;
  const trimmed = rawUrl.trim();
  if (!trimmed || trimmed.length > MAX_EXTERNAL_URL_LENGTH || hasUnsafeControlChars(trimmed)) {
    return null;
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return null;
    }
    if (!parsed.hostname || parsed.username || parsed.password) {
      return null;
    }
    return parsed.toString();
  } catch {
    return null;
  }
}

/**
 * Validates internal `curated://` knowledge URIs strictly as non-executable passive identifiers.
 * Rejects whitespace, control chars, credentials, path traversal (`..`), and other schemes.
 */
export function validateSafeCuratedSourceUri(rawUri: unknown): string | null {
  if (typeof rawUri !== "string") return null;
  const trimmed = rawUri.trim();
  if (!trimmed || trimmed.length > 512 || hasUnsafeControlChars(trimmed)) {
    return null;
  }
  if (!/^curated:\/\/[A-Za-z0-9][A-Za-z0-9._:/-]{1,490}$/i.test(trimmed)) {
    return null;
  }
  if (/\s/.test(trimmed) || trimmed.includes("..") || trimmed.includes("@")) {
    return null;
  }
  return trimmed;
}

function parseStrictNonNegativeIntField(value: unknown): number | null {
  if (typeof value !== "number" || !Number.isInteger(value) || value < 0) {
    return null;
  }
  return value;
}

function parseStrictBoundedIntField(
  value: unknown,
  minValue: number,
  maxValue: number
): number | null {
  if (
    typeof value !== "number" ||
    !Number.isInteger(value) ||
    !Number.isFinite(value) ||
    value < minValue ||
    value > maxValue
  ) {
    return null;
  }
  return value;
}

function normalizeRetrievalChunkContextMetadata(
  raw: unknown,
  parent: {
    source_id: string | null;
    document_id: string;
    chunk_id: string;
    chunk_index: number;
    total_chunks: number;
    hasValidChunkPos: boolean;
  }
): { metadata: RetrievalChunkContextMetadataRecord | null; rejected: boolean } {
  if (raw === undefined || raw === null) {
    return { metadata: null, rejected: false };
  }
  if (!isPlainJsonObject(raw) || hasForbiddenPayloadKeysDeep(raw) || !parent.hasValidChunkPos) {
    return { metadata: null, rejected: true };
  }

  const cmSourceId =
    sanitizeSafeIdentifierField(raw.source_id, 64) ??
    sanitizeSafeDisplayText(raw.source_id, 64);
  const cmDocId = sanitizeSafeIdentifierField(raw.document_id, 128);
  const cmChunkId = sanitizeSafeIdentifierField(raw.chunk_id, 128);
  const cmChunkIndex = parseStrictBoundedIntField(raw.chunk_index, 0, 10_000);
  const cmTotalChunks = parseStrictBoundedIntField(raw.total_chunks, 1, 10_000);
  const actualChunkChars = parseStrictBoundedIntField(raw.actual_chunk_chars, 0, 64_000);

  if (
    !cmSourceId ||
    !cmDocId ||
    !cmChunkId ||
    cmChunkIndex === null ||
    cmTotalChunks === null ||
    actualChunkChars === null ||
    cmChunkIndex >= cmTotalChunks
  ) {
    return { metadata: null, rejected: true };
  }

  if (
    (parent.source_id !== null && cmSourceId !== parent.source_id) ||
    cmDocId !== parent.document_id ||
    cmChunkId !== parent.chunk_id ||
    cmChunkIndex !== parent.chunk_index ||
    cmTotalChunks !== parent.total_chunks
  ) {
    return { metadata: null, rejected: true };
  }

  const parseOptionalBoundedInt = (
    val: unknown,
    minV: number,
    maxV: number
  ): { ok: true; value: number | null } | { ok: false } => {
    if (val === undefined || val === null) return { ok: true, value: null };
    const parsed = parseStrictBoundedIntField(val, minV, maxV);
    return parsed === null ? { ok: false } : { ok: true, value: parsed };
  };

  const cfgSize = parseOptionalBoundedInt(raw.configured_chunk_size_chars, 100, 4000);
  const cfgOverlap = parseOptionalBoundedInt(raw.configured_chunk_overlap_chars, 0, 1000);
  const charStart = parseOptionalBoundedInt(raw.char_start, 0, 10_000_000);
  const charEnd = parseOptionalBoundedInt(raw.char_end, 1, 10_000_000);
  const measuredTokens = parseOptionalBoundedInt(raw.measured_token_count, 0, 1_000_000);
  const declaredWindow = parseOptionalBoundedInt(raw.model_context_window_tokens, 1, 1_000_000);
  const runtimeNumCtx = parseOptionalBoundedInt(raw.runtime_num_ctx_tokens, 1, 1_000_000);
  const docChunkedCheck = parseOptionalStrictBooleanField(raw, "document_chunked");
  const modelTruncCheck = parseOptionalStrictBooleanField(raw, "model_context_truncated");
  const tailOverflowCheck = parseOptionalStrictBooleanField(raw, "tail_outside_embedding_context");
  const retrievalTruncCheck = parseOptionalStrictBooleanField(raw, "retrieval_result_truncated");
  const uiTruncCheck = parseOptionalStrictBooleanField(raw, "ui_display_truncated");

  if (
    !cfgSize.ok ||
    !cfgOverlap.ok ||
    !charStart.ok ||
    !charEnd.ok ||
    !measuredTokens.ok ||
    !declaredWindow.ok ||
    !runtimeNumCtx.ok ||
    !docChunkedCheck.ok ||
    !modelTruncCheck.ok ||
    !tailOverflowCheck.ok ||
    !retrievalTruncCheck.ok ||
    !uiTruncCheck.ok
  ) {
    return { metadata: null, rejected: true };
  }

  if (
    (charStart.value !== null && charEnd.value !== null && charEnd.value <= charStart.value) ||
    (cfgOverlap.value !== null && cfgSize.value !== null && cfgOverlap.value >= cfgSize.value)
  ) {
    return { metadata: null, rejected: true };
  }

  const derivedTokenStatus = measuredTokens.value !== null ? "verified" : "unavailable";
  const derivedWindowStatus = declaredWindow.value !== null ? "verified" : "unavailable";
  if (
    (raw.token_count_status !== undefined &&
      raw.token_count_status !== null &&
      raw.token_count_status !== derivedTokenStatus) ||
    (raw.context_window_status !== undefined &&
      raw.context_window_status !== null &&
      raw.context_window_status !== derivedWindowStatus)
  ) {
    return { metadata: null, rejected: true };
  }

  let normalizedModelTrunc = modelTruncCheck.value;
  let normalizedTailOverflow = tailOverflowCheck.value;

  if (measuredTokens.value !== null && declaredWindow.value !== null) {
    const effectiveWindow =
      runtimeNumCtx.value !== null
        ? Math.min(declaredWindow.value, runtimeNumCtx.value)
        : declaredWindow.value;
    if (normalizedModelTrunc === true || measuredTokens.value > effectiveWindow) {
      normalizedModelTrunc = true;
      normalizedTailOverflow = true;
    } else if (measuredTokens.value === effectiveWindow) {
      normalizedModelTrunc = null;
      normalizedTailOverflow = normalizedTailOverflow === true ? true : null;
    } else {
      normalizedModelTrunc = false;
      normalizedTailOverflow = normalizedTailOverflow === true ? true : false;
    }
  } else {
    if (normalizedModelTrunc === true || normalizedTailOverflow === true) {
      return { metadata: null, rejected: true };
    }
    normalizedModelTrunc = null;
    normalizedTailOverflow = null;
  }

  const derivedMetaStatus: RetrievalChunkContextMetadataRecord["context_metadata_status"] =
    derivedTokenStatus === "verified" && derivedWindowStatus === "verified"
      ? "verified"
      : cfgSize.value !== null ||
          charStart.value !== null ||
          charEnd.value !== null ||
          measuredTokens.value !== null ||
          declaredWindow.value !== null ||
          runtimeNumCtx.value !== null
        ? "partial"
        : "unavailable";

  if (
    raw.context_metadata_status !== undefined &&
    raw.context_metadata_status !== null &&
    raw.context_metadata_status !== "verified" &&
    raw.context_metadata_status !== "partial" &&
    raw.context_metadata_status !== "unavailable"
  ) {
    return { metadata: null, rejected: true };
  }

  return {
    metadata: {
      source_id: cmSourceId,
      document_id: cmDocId,
      chunk_id: cmChunkId,
      chunk_index: cmChunkIndex,
      total_chunks: cmTotalChunks,
      configured_chunk_size_chars: cfgSize.value,
      configured_chunk_overlap_chars: cfgOverlap.value,
      actual_chunk_chars: actualChunkChars,
      char_start: charStart.value,
      char_end: charEnd.value,
      measured_token_count: measuredTokens.value,
      token_count_status: derivedTokenStatus,
      model_context_window_tokens: declaredWindow.value,
      runtime_num_ctx_tokens: runtimeNumCtx.value,
      context_window_status: derivedWindowStatus,
      document_chunked: cmTotalChunks > 1,
      model_context_truncated: normalizedModelTrunc,
      tail_outside_embedding_context: normalizedTailOverflow,
      retrieval_result_truncated: retrievalTruncCheck.value === true,
      ui_display_truncated: uiTruncCheck.value,
      context_metadata_status: derivedMetaStatus,
    },
    rejected: false,
  };
}

function parseStrictOptionalIsoTimestampField(
  obj: Record<string, unknown>,
  key: string
): { ok: true; value: string | null } | { ok: false } {
  if (!(key in obj) || obj[key] === undefined || obj[key] === null) {
    return { ok: true, value: null };
  }
  const safe = asSafeTimestampString(obj[key]);
  if (!safe || Number.isNaN(Date.parse(safe))) {
    return { ok: false };
  }
  return { ok: true, value: safe };
}

function parseStrictUnitConfidenceField(
  obj: Record<string, unknown>,
  verdict: string | null
): { ok: true; value: number | null } | { ok: false } {
  if (!("confidence" in obj) || obj.confidence === undefined || obj.confidence === null) {
    return { ok: true, value: null };
  }
  if (
    typeof obj.confidence !== "number" ||
    !Number.isFinite(obj.confidence) ||
    obj.confidence < 0 ||
    obj.confidence > 1
  ) {
    return { ok: false };
  }
  // Enforce backend invariant: UNKNOWN verdict must never expose a numeric confidence score.
  if (verdict && verdict.toLowerCase() === "unknown") {
    return { ok: true, value: null };
  }
  return { ok: true, value: obj.confidence };
}

const FORBIDDEN_KNOWLEDGE_KEYS: ReadonlySet<string> = new Set([
  "raw_payload",
  "raw_event",
  "api_key",
  "apikey",
  "secret",
  "secret_key",
  "token",
  "access_token",
  "refresh_token",
  "password",
  "credentials",
  "authorization",
  "private_key",
]);

function hasForbiddenKeys(obj: Record<string, unknown>): boolean {
  return Object.keys(obj).some((k) => FORBIDDEN_OBJECT_KEYS.has(k));
}

function hasForbiddenPayloadKeysDeep(obj: unknown, depth = 0): boolean {
  if (depth > MAX_METADATA_SANITIZE_DEPTH) return false;
  if (Array.isArray(obj)) {
    return obj.some((item) => hasForbiddenPayloadKeysDeep(item, depth + 1));
  }
  if (!isPlainJsonObject(obj)) return false;
  for (const key of Object.keys(obj)) {
    const normalized = key.trim().toLowerCase();
    if (FORBIDDEN_OBJECT_KEYS.has(key) || FORBIDDEN_KNOWLEDGE_KEYS.has(normalized)) {
      return true;
    }
    if (hasForbiddenPayloadKeysDeep(obj[key], depth + 1)) {
      return true;
    }
  }
  return false;
}

function parseOptionalStrictBooleanField(
  obj: Record<string, unknown>,
  key: string
): { ok: true; value: boolean | null } | { ok: false } {
  if (!(key in obj) || obj[key] === undefined || obj[key] === null) {
    return { ok: true, value: null };
  }
  if (typeof obj[key] !== "boolean") {
    return { ok: false };
  }
  return { ok: true, value: obj[key] };
}

/**
 * Authoritative client-side operational eligibility fallback & validation helper.
 * Matches backend `evaluate_retrieved_chunk_operational_eligibility` semantics:
 *   - Explicitly requires `is_expired === false && revoked === false && is_untrusted_data === false`
 *   - Rejects contradictory timestamps (`last_seen < first_seen`, `expires_at < first_seen`, or `expires_at <= now` with `is_expired === false`)
 *   - Fails closed (`false`) on unknown/missing lifecycle or trust flags and preserves explicit backend `false`.
 */
export function resolveConservativeOperationalEligibility(input: {
  explicitEligible: boolean | null;
  isExpired: boolean | null;
  revoked: boolean | null;
  isUntrustedData: boolean | null;
  firstSeen?: string | null;
  lastSeen?: string | null;
  expiresAt?: string | null;
  referenceNowMs?: number;
}): boolean {
  const {
    explicitEligible,
    isExpired,
    revoked,
    isUntrustedData,
    firstSeen,
    lastSeen,
    expiresAt,
    referenceNowMs,
  } = input;

  if (explicitEligible === false) {
    return false;
  }

  let hasLifecycleConflict = false;
  const firstMs = firstSeen ? Date.parse(firstSeen) : Number.NaN;
  const lastMs = lastSeen ? Date.parse(lastSeen) : Number.NaN;
  const expiresMs = expiresAt ? Date.parse(expiresAt) : Number.NaN;
  if (!Number.isNaN(firstMs) && !Number.isNaN(lastMs) && lastMs < firstMs) {
    hasLifecycleConflict = true;
  }
  if (!Number.isNaN(firstMs) && !Number.isNaN(expiresMs) && expiresMs < firstMs) {
    hasLifecycleConflict = true;
  }
  const nowMs = typeof referenceNowMs === "number" ? referenceNowMs : Date.now();
  if (!Number.isNaN(expiresMs) && expiresMs <= nowMs && isExpired === false) {
    hasLifecycleConflict = true;
  }

  if (
    hasLifecycleConflict ||
    isExpired !== false ||
    revoked !== false ||
    isUntrustedData !== false
  ) {
    return false;
  }

  return explicitEligible !== null ? explicitEligible : true;
}

function parseStrictPositiveIntQueryValue(
  rawValue: unknown,
  fieldName: string,
  maxValue: number,
  defaultValue: number
): { ok: true; value: number; provided: boolean } | { ok: false; error: string } {
  if (rawValue === undefined) {
    return { ok: true, value: defaultValue, provided: false };
  }
  if (typeof rawValue !== "number" || !Number.isInteger(rawValue) || rawValue < 1) {
    return {
      ok: false,
      error: `${fieldName} must be an integer >= 1 (booleans, floats, NaN, and Infinity are rejected)`,
    };
  }
  return {
    ok: true,
    value: Math.min(rawValue, maxValue),
    provided: true,
  };
}

function parseStrictNonNegativeIntQueryValue(
  rawValue: unknown,
  fieldName: string,
  maxValue: number
): { ok: true; value: number; provided: boolean } | { ok: false; error: string } {
  if (rawValue === undefined) {
    return { ok: true, value: 0, provided: false };
  }
  if (typeof rawValue !== "number" || !Number.isInteger(rawValue) || rawValue < 0) {
    return {
      ok: false,
      error: `${fieldName} must be an integer >= 0 (booleans, floats, NaN, and Infinity are rejected)`,
    };
  }
  return {
    ok: true,
    value: Math.min(rawValue, maxValue),
    provided: true,
  };
}

function normalizeKnowledgeExternalReferences(raw: unknown): KnowledgeExternalReference[] {
  if (!Array.isArray(raw)) return [];
  const refs: KnowledgeExternalReference[] = [];
  for (const item of raw) {
    if (refs.length >= 25) break;
    if (!isPlainJsonObject(item) || hasForbiddenPayloadKeysDeep(item)) continue;
    const sourceName = sanitizeSafeDisplayText(item.source_name, 128);
    if (!sourceName) continue;
    const referenceId = sanitizeSafeIdentifierField(item.reference_id, 128) ?? null;
    const hasRawUrl = typeof item.reference_url === "string" && item.reference_url.trim().length > 0;
    const referenceUrl = validateSafeExternalHttpUrl(item.reference_url);
    refs.push({
      source_name: sourceName,
      reference_id: referenceId,
      reference_url: referenceUrl,
      ...(hasRawUrl && !referenceUrl ? { unsafe_url_blocked: true } : {}),
    });
  }
  return refs;
}

function normalizeMitreExternalReferences(raw: unknown): MitreExternalReference[] {
  if (!Array.isArray(raw)) return [];
  const refs: MitreExternalReference[] = [];
  for (const item of raw) {
    if (refs.length >= 25) break;
    if (!isPlainJsonObject(item) || hasForbiddenPayloadKeysDeep(item)) continue;
    const sourceName = sanitizeSafeDisplayText(item.source_name, 128);
    if (!sourceName) continue;
    const externalId = sanitizeSafeIdentifierField(item.external_id, 128) ?? null;
    const hasRawUrl = typeof item.url === "string" && item.url.trim().length > 0;
    const safeUrl = validateSafeExternalHttpUrl(item.url);
    refs.push({
      source_name: sourceName,
      external_id: externalId,
      url: safeUrl,
      ...(hasRawUrl && !safeUrl ? { unsafe_url_blocked: true } : {}),
    });
  }
  return refs;
}

function normalizeIocProvenanceList(raw: unknown): {
  ok: boolean;
  items: ThreatIntelIocProvenanceRecord[];
} {
  if (raw === undefined || raw === null) {
    return { ok: true, items: [] };
  }
  if (!Array.isArray(raw)) {
    return { ok: false, items: [] };
  }
  const items: ThreatIntelIocProvenanceRecord[] = [];
  for (const entry of raw.slice(0, 32)) {
    if (!isPlainJsonObject(entry) || hasForbiddenPayloadKeysDeep(entry)) {
      return { ok: false, items: [] };
    }
    const sourceId = sanitizeSafeIdentifierField(entry.source_id, 64);
    const sourceName = sanitizeSafeDisplayText(entry.source_name ?? entry.source_id, 128);
    if (!sourceId || !sourceName) {
      return { ok: false, items: [] };
    }
    const ingestedCheck = parseStrictOptionalIsoTimestampField(entry, "ingested_at");
    if (!ingestedCheck.ok) {
      return { ok: false, items: [] };
    }
    const hasRawUrl =
      typeof entry.reference_url === "string" && entry.reference_url.trim().length > 0;
    const safeRefUrl = validateSafeExternalHttpUrl(entry.reference_url);
    items.push({
      source_id: sourceId,
      source_name: sourceName,
      source_category: sanitizeSafeIdentifierField(entry.source_category, 64) ?? null,
      trust_tier: sanitizeSafeIdentifierField(entry.trust_tier, 64) ?? null,
      feed_batch_id: sanitizeSafeIdentifierField(entry.feed_batch_id, 128) ?? null,
      external_record_id: sanitizeSafeIdentifierField(entry.external_record_id, 128) ?? null,
      reference_url: safeRefUrl,
      ...(hasRawUrl && !safeRefUrl ? { unsafe_url_blocked: true } : {}),
      ingested_at: ingestedCheck.value,
      evidence_hash: sanitizeSafeIdentifierField(entry.evidence_hash, 128) ?? null,
    });
  }
  return { ok: true, items };
}

function normalizeIocValidationWarnings(raw: unknown): ThreatIntelValidationWarning[] {
  if (!Array.isArray(raw)) return [];
  const items: ThreatIntelValidationWarning[] = [];
  for (const entry of raw) {
    if (items.length >= 32) break;
    if (!isPlainJsonObject(entry) || hasForbiddenPayloadKeysDeep(entry)) continue;
    const message = sanitizeSafeDisplayText(entry.message, 256);
    if (!message) continue;
    items.push({
      category: sanitizeSafeIdentifierField(entry.category, 64) ?? null,
      field: sanitizeSafeIdentifierField(entry.field, 64) ?? null,
      message,
      severity: sanitizeSafeIdentifierField(entry.severity, 32) ?? null,
    });
  }
  return items;
}

/**
 * Builds bounded query parameters accepted by mounted `GET /api/v1/events/enrichments`.
 */
export function buildEventEnrichmentsQueryString(
  params: EventEnrichmentListQueryParams = {}
): string {
  const searchParams = new URLSearchParams();
  searchParams.set("limit", String(sanitizeQueryLimit(params.limit)));
  const safeOffset = sanitizeQueryOffset(params.offset);
  if (safeOffset > 0) {
    searchParams.set("offset", String(safeOffset));
  }
  const status =
    typeof params.enrichment_status === "string"
      ? params.enrichment_status.trim().toLowerCase()
      : "";
  if (VALID_ENRICHMENT_STATUSES.has(status as CanonicalEnrichmentStatus)) {
    searchParams.set("enrichment_status", status);
  }
  appendSafeStringQueryParam(searchParams, "provider", params.provider, 64);
  if (params.sort_order === "asc" || params.sort_order === "desc") {
    searchParams.set("sort_order", params.sort_order);
  }
  return searchParams.toString();
}

function normalizeEventEnrichmentRecord(raw: unknown): EventEnrichmentRecord | null {
  if (!isPlainJsonObject(raw) || hasForbiddenKeys(raw)) return null;
  const enrichmentId = sanitizeSafeIdentifierField(raw.enrichment_id, MAX_RESOURCE_ID_LENGTH);
  const eventId = sanitizeSafeIdentifierField(raw.event_id, MAX_RESOURCE_ID_LENGTH);
  const ingestionId = sanitizeSafeIdentifierField(raw.ingestion_id, MAX_RESOURCE_ID_LENGTH);
  const provider = sanitizeSafeDisplayText(raw.provider, 128);
  const enrichmentStatus = sanitizeSafeIdentifierField(raw.enrichment_status, 64);
  const createdAt = asSafeTimestampString(raw.created_at);
  if (!enrichmentId || !eventId || !ingestionId || !provider || !enrichmentStatus || !createdAt) {
    return null;
  }
  const context = normalizeEnrichmentContext(raw, enrichmentStatus);
  const observableCount = parseStrictNonNegativeIntField(raw.observable_count);
  const attemptCount = parseStrictNonNegativeIntField(raw.attempt_count);
  return {
    enrichment_id: enrichmentId,
    event_id: eventId,
    ingestion_id: ingestionId,
    provider,
    provider_version: sanitizeSafeDisplayText(raw.provider_version, 64) ?? "unknown",
    enrichment_status: enrichmentStatus,
    live_lookup_performed: raw.live_lookup_performed === true,
    observable_count: observableCount ?? (context?.observables?.length ?? 0),
    observables: context?.observables ?? [],
    context: context?.context ?? null,
    provenance: context?.provenance ?? null,
    warnings: sanitizeBoundedDisplayStringList(raw.warnings, 50, 256),
    errors: sanitizeBoundedDisplayStringList(raw.errors, 50, 256),
    attempt_count: attemptCount ?? 1,
    enriched_at: raw.enriched_at ? asSafeTimestampString(raw.enriched_at) ?? null : null,
    created_at: createdAt,
    updated_at: raw.updated_at ? asSafeTimestampString(raw.updated_at) ?? null : null,
  };
}

/**
 * Fetches paginated persisted observable/TI enrichment records from mounted
 * `GET /api/v1/events/enrichments`. Never fabricates responses or clears unknown endpoints.
 */
export const queryEventEnrichments = async (
  params: EventEnrichmentListQueryParams = {},
  options: ProvisionalRequestOptions = {}
): Promise<EventEnrichmentListResult> => {
  const safeLimit = sanitizeQueryLimit(params.limit);
  const safeOffset = sanitizeQueryOffset(params.offset);
  const qs = buildEventEnrichmentsQueryString({
    ...params,
    limit: safeLimit,
    offset: safeOffset,
  });

  const res = await ApiClient.get<Record<string, unknown>>(
    `${EVENTS_ENRICHMENTS_ENDPOINT}?${qs}`,
    { cache: "no-store", signal: options.signal }
  );

  if (!isPlainJsonObject(res) || !Array.isArray(res.items)) {
    throw new Error("Malformed response from event enrichments endpoint");
  }
  const rawSlice = res.items.slice(0, safeLimit);
  const items = rawSlice
    .map(normalizeEventEnrichmentRecord)
    .filter((entry): entry is EventEnrichmentRecord => entry !== null);
  if (items.length !== rawSlice.length) {
    throw new Error("Malformed response from event enrichments endpoint");
  }
  return {
    items,
    ...normalizePaginatedMeta(res, safeLimit, safeOffset, items.length),
  };
};

/**
 * Normalizes a provisional Week 8 Knowledge / TI Source entry safely.
 * Rejects malformed counts (`boolean`, negative, float) without fabricating counts/timestamps.
 */
export function normalizeThreatIntelSourceRecord(raw: unknown): ThreatIntelSourceRecord | null {
  if (!isPlainJsonObject(raw) || hasForbiddenPayloadKeysDeep(raw)) return null;
  const sourceId = sanitizeSafeIdentifierField(raw.source_id ?? raw.id, MAX_RESOURCE_ID_LENGTH);
  const name = sanitizeSafeDisplayText(raw.name ?? raw.source_name, 160);
  const sourceType = sanitizeSafeIdentifierField(
    raw.source_type ?? raw.source_category ?? raw.type,
    64
  );
  const rawStatus =
    sanitizeSafeIdentifierField(
      raw.ingestion_status ?? raw.operational_status ?? raw.status,
      64
    )?.toLowerCase() ?? "";
  if (!sourceId || !name || !sourceType || !rawStatus) {
    return null;
  }
  const mappedStatus = BACKEND_SOURCE_STATUS_MAP[rawStatus];
  if (!mappedStatus) {
    return null;
  }

  let iocCount: number | null = null;
  const rawIocCount =
    "ioc_count" in raw
      ? raw.ioc_count
      : "records_ingested" in raw
        ? raw.records_ingested
        : undefined;
  if (rawIocCount !== undefined && rawIocCount !== null) {
    const parsed = parseStrictNonNegativeIntField(rawIocCount);
    if (parsed === null) return null;
    iocCount = parsed;
  }

  let validationFailureCount: number | null = null;
  const rawFailCount =
    "validation_failure_count" in raw
      ? raw.validation_failure_count
      : "records_rejected" in raw
        ? raw.records_rejected
        : undefined;
  if (rawFailCount !== undefined && rawFailCount !== null) {
    const parsed = parseStrictNonNegativeIntField(rawFailCount);
    if (parsed === null) return null;
    validationFailureCount = parsed;
  }

  const enabledFlag =
    typeof raw.enabled === "boolean"
      ? raw.enabled
      : typeof raw.configured_by_default === "boolean"
        ? raw.configured_by_default
        : null;
  const isLiveFlag =
    typeof raw.is_live === "boolean"
      ? raw.is_live
      : typeof raw.live_network_required === "boolean"
        ? raw.live_network_required
        : null;
  const isMockFlag =
    typeof raw.is_mock === "boolean"
      ? raw.is_mock
      : raw.trust_tier === "high_controlled_fixture" || sourceId === "autosoc_synthetic_ioc_fixture"
        ? true
        : null;

  const lastIngestKey =
    "last_successful_ingestion_at" in raw ? "last_successful_ingestion_at" : "last_ingested_at";
  const lastIngestTs = parseStrictOptionalIsoTimestampField(raw, lastIngestKey);
  const lastAttemptTs = parseStrictOptionalIsoTimestampField(raw, "last_attempt_at");
  const nextRetryTs = parseStrictOptionalIsoTimestampField(raw, "next_retry_at");
  if (!lastIngestTs.ok || !lastAttemptTs.ok || !nextRetryTs.ok) {
    return null;
  }

  const rawSupportedTypes = raw.supported_ioc_types ?? raw.expected_ioc_types;
  const supportedIocTypes: ThreatIntelIocType[] = [];
  if (rawSupportedTypes !== undefined && rawSupportedTypes !== null) {
    if (!Array.isArray(rawSupportedTypes)) return null;
    for (const candidate of rawSupportedTypes.slice(0, 16)) {
      const normalized = normalizeCanonicalIocType(candidate);
      if (!normalized) return null;
      if (!supportedIocTypes.includes(normalized)) {
        supportedIocTypes.push(normalized);
      }
    }
  }

  const rawSourceUrl = raw.source_url ?? raw.reference_url ?? raw.base_url;
  const hasRawSourceUrl = typeof rawSourceUrl === "string" && rawSourceUrl.trim().length > 0;
  const safeSourceUrl = validateSafeExternalHttpUrl(rawSourceUrl);

  return {
    source_id: sourceId,
    name,
    source_type: sourceType,
    trust_tier: sanitizeSafeIdentifierField(raw.trust_tier, 64) ?? null,
    trust_level: sanitizeSafeIdentifierField(raw.trust_level, 64) ?? null,
    data_format: sanitizeSafeIdentifierField(raw.data_format, 64) ?? null,
    operational_status: sanitizeSafeIdentifierField(raw.operational_status, 64) ?? rawStatus,
    ingestion_status: mappedStatus,
    configured_by_default:
      typeof raw.configured_by_default === "boolean" ? raw.configured_by_default : enabledFlag,
    live_network_required:
      typeof raw.live_network_required === "boolean" ? raw.live_network_required : isLiveFlag,
    enabled: enabledFlag,
    is_live: isLiveFlag,
    is_mock: isMockFlag,
    supported_ioc_types: supportedIocTypes,
    provenance: sanitizeSafeDisplayText(raw.provenance, 512),
    last_successful_ingestion_at: lastIngestTs.value,
    last_attempt_at: lastAttemptTs.value,
    ioc_count: iocCount,
    validation_failure_count: validationFailureCount,
    validation_errors: sanitizeBoundedDisplayStringList(raw.validation_errors, 50, 256),
    error_message: sanitizeSafeDisplayText(raw.error_message, 256),
    retry_status: sanitizeSafeDisplayText(raw.retry_status, 128),
    next_retry_at: nextRetryTs.value,
    source_version: sanitizeSafeDisplayText(raw.source_version, 64),
    source_url: safeSourceUrl,
    ...(hasRawSourceUrl && !safeSourceUrl ? { unsafe_url_blocked: true } : {}),
    description: sanitizeSafeDisplayText(raw.description, 512),
  };
}

/** Validates parameters planned for `GET /api/v1/threat-intelligence/sources`. */
export function validateThreatIntelSourcesQueryParams(
  params: Record<string, unknown> = {}
): { valid: boolean; errors: string[]; limit: number; offset: number } {
  const errors: string[] = [];
  for (const key of Object.keys(params)) {
    if (!VALID_TI_SOURCES_QUERY_KEYS.has(key)) {
      errors.push(`Unsupported query parameter: ${key}`);
    }
  }
  const limitCheck = parseStrictPositiveIntQueryValue(params.limit, "limit", MAX_QUERY_LIMIT, DEFAULT_RECENT_EVENTS_LIMIT);
  if (!limitCheck.ok) errors.push(limitCheck.error);
  const offsetCheck = parseStrictNonNegativeIntQueryValue(params.offset, "offset", MAX_QUERY_OFFSET);
  if (!offsetCheck.ok) errors.push(offsetCheck.error);
  return {
    valid: errors.length === 0,
    errors,
    limit: limitCheck.ok ? limitCheck.value : DEFAULT_RECENT_EVENTS_LIMIT,
    offset: offsetCheck.ok ? offsetCheck.value : 0,
  };
}

/** Builds validated query string for provisional `GET /api/v1/threat-intelligence/sources`. */
export function buildThreatIntelSourcesQueryString(
  params: ThreatIntelSourcesQueryParams = {},
  options: { strict?: boolean } = {}
): string {
  const validation = validateThreatIntelSourcesQueryParams(params as Record<string, unknown>);
  if (options.strict && !validation.valid) {
    throw new Error(validation.errors.join("; "));
  }
  const sp = new URLSearchParams();
  sp.set("limit", String(validation.limit));
  if (validation.offset > 0) {
    sp.set("offset", String(validation.offset));
  }
  return sp.toString();
}

/**
 * Fetches Week 8 knowledge/TI sources from provisional `GET /api/v1/threat-intelligence/sources`.
 * Returns `{ supported: false, items: [] }` cleanly when backend returns HTTP 404 or 501.
 * @provisional Pending DJ/Pranjal Week 8 backend implementation.
 */
export const queryThreatIntelSourcesProvisional = async (
  params: ThreatIntelSourcesQueryParams = {},
  options: ProvisionalRequestOptions = {}
): Promise<ThreatIntelSourcesResult> => {
  const limitCheck = parseStrictPositiveIntQueryValue(
    params.limit,
    "limit",
    MAX_QUERY_LIMIT,
    DEFAULT_RECENT_EVENTS_LIMIT
  );
  const safeLimit = limitCheck.ok ? limitCheck.value : DEFAULT_RECENT_EVENTS_LIMIT;
  const offsetCheck = parseStrictNonNegativeIntQueryValue(params.offset, "offset", MAX_QUERY_OFFSET);
  const safeOffset = offsetCheck.ok ? offsetCheck.value : 0;
  const qs = buildThreatIntelSourcesQueryString({ limit: safeLimit, offset: safeOffset });

  try {
    const res = await ApiClient.get<Record<string, unknown>>(
      `${THREAT_INTEL_SOURCES_ENDPOINT}?${qs}`,
      { cache: "no-store", signal: options.signal }
    );
    if (!isPlainJsonObject(res) || !Array.isArray(res.items)) {
      throw new Error("Malformed response from threat intelligence sources endpoint");
    }
    const rawSlice = res.items.slice(0, safeLimit);
    const items = rawSlice
      .map(normalizeThreatIntelSourceRecord)
      .filter((entry): entry is ThreatIntelSourceRecord => entry !== null);
    if (items.length !== rawSlice.length) {
      throw new Error("Malformed response from threat intelligence sources endpoint");
    }
    const genTs = parseStrictOptionalIsoTimestampField(res, "generated_at");
    if (!genTs.ok) {
      throw new Error("Malformed timestamp from threat intelligence sources endpoint");
    }
    return {
      supported: true,
      items,
      ...normalizePaginatedMeta(res, safeLimit, safeOffset, items.length),
      generated_at: genTs.value,
      ...(typeof res.ti_enabled === "boolean" ? { ti_enabled: res.ti_enabled } : {}),
      ...(typeof res.ti_feed_ingestion_enabled === "boolean"
        ? { ti_feed_ingestion_enabled: res.ti_feed_ingestion_enabled }
        : {}),
      ...(typeof res.ti_persistence_enabled === "boolean"
        ? { ti_persistence_enabled: res.ti_persistence_enabled }
        : {}),
    };
  } catch (error) {
    if (error instanceof ApiError && (error.status === 404 || error.status === 501)) {
      return {
        supported: false,
        items: [],
        count: 0,
        total: 0,
        limit: safeLimit,
        offset: safeOffset,
        has_more: false,
      };
    }
    throw error;
  }
};

/**
 * Normalizes a provisional Week 8 IOC record strictly as untrusted data.
 * Rejects unsupported IOC types, invalid verdicts, non-finite/out-of-range confidence,
 * malformed timestamps, raw payload leakage, and unsafe URLs.
 */
export function normalizeThreatIntelIocRecord(raw: unknown): ThreatIntelIocRecord | null {
  if (!isPlainJsonObject(raw) || hasForbiddenPayloadKeysDeep(raw)) return null;

  const canonicalValue = sanitizeSafeDisplayText(
    raw.canonical_value ?? raw.normalized_value ?? raw.value,
    2048
  );
  const iocType = normalizeCanonicalIocType(raw.ioc_type ?? raw.observable_type ?? raw.type);
  const source = sanitizeSafeDisplayText(raw.source ?? raw.source_id ?? raw.provider, 128);
  const iocId =
    sanitizeSafeIdentifierField(raw.ioc_id ?? raw.id, MAX_RESOURCE_ID_LENGTH) ??
    (canonicalValue && iocType ? `${iocType}:${canonicalValue.slice(0, 96)}` : undefined);

  if (!iocId || !canonicalValue || !iocType || !source) {
    return null;
  }

  let verdictVal: ThreatIntelVerdict | null = null;
  if ("verdict" in raw && raw.verdict !== undefined && raw.verdict !== null) {
    const cleanedVerdict = sanitizeSafeIdentifierField(raw.verdict, 32)?.toLowerCase();
    if (!cleanedVerdict || !VALID_TI_IOC_VERDICTS.has(cleanedVerdict as ThreatIntelVerdict)) {
      return null;
    }
    verdictVal = cleanedVerdict as ThreatIntelVerdict;
  }

  const parsedConfidence = parseStrictUnitConfidenceField(raw, verdictVal);
  if (!parsedConfidence.ok) {
    return null;
  }

  let severityVal: number | null = null;
  if ("severity" in raw && raw.severity !== undefined && raw.severity !== null) {
    if (
      typeof raw.severity !== "number" ||
      !Number.isInteger(raw.severity) ||
      raw.severity < 1 ||
      raw.severity > 5
    ) {
      return null;
    }
    severityVal = raw.severity;
  }

  const firstSeenTs = parseStrictOptionalIsoTimestampField(raw, "first_seen");
  const lastSeenTs = parseStrictOptionalIsoTimestampField(raw, "last_seen");
  const expiresTs = parseStrictOptionalIsoTimestampField(raw, "expires_at");
  const createdTs = parseStrictOptionalIsoTimestampField(raw, "created_at");
  const updatedTs = parseStrictOptionalIsoTimestampField(raw, "updated_at");
  if (!firstSeenTs.ok || !lastSeenTs.ok || !expiresTs.ok || !createdTs.ok || !updatedTs.ok) {
    return null;
  }

  const provenanceListCheck = Array.isArray(raw.provenance)
    ? normalizeIocProvenanceList(raw.provenance)
    : { ok: true, items: [] as ThreatIntelIocProvenanceRecord[] };
  if (!provenanceListCheck.ok) {
    return null;
  }

  const originalValues = Array.isArray(raw.original_values)
    ? sanitizeBoundedDisplayStringList(raw.original_values, 32, 2048)
    : typeof raw.original_value === "string" && raw.original_value.trim()
      ? sanitizeBoundedDisplayStringList([raw.original_value], 1, 2048)
      : [];
  const origVal = originalValues[0] ?? null;

  // Map canonical backend `provenance` entries cleanly into `external_references` when explicit array absent
  const provenanceRefsRaw =
    raw.external_references ??
    raw.references ??
    provenanceListCheck.items
      .filter((p) => Boolean(p.reference_url))
      .map((p) => ({
        source_name: p.source_name,
        reference_id: p.external_record_id ?? p.feed_batch_id ?? null,
        reference_url: p.reference_url,
      }));

  // Track unsafe URLs in `provenance` objects if caller supplied raw unsafe `reference_url`
  const mergedExternalRefs =
    raw.external_references || raw.references
      ? normalizeKnowledgeExternalReferences(provenanceRefsRaw)
      : Array.isArray(raw.provenance)
        ? normalizeKnowledgeExternalReferences(
            raw.provenance
              .filter(
                (p): p is Record<string, unknown> => isPlainJsonObject(p) && Boolean(p.reference_url)
              )
              .map((p) => ({
                source_name: p.source_name ?? p.source_id ?? "threat-intel",
                reference_id: p.external_record_id ?? p.feed_batch_id ?? null,
                reference_url: p.reference_url,
              }))
          )
        : [];

  const isExpiredCheck = parseOptionalStrictBooleanField(raw, "is_expired");
  const revokedCheck = parseOptionalStrictBooleanField(raw, "revoked");
  const isUntrustedCheck = parseOptionalStrictBooleanField(raw, "is_untrusted_data");
  const eligibleCheck = parseOptionalStrictBooleanField(raw, "is_operational_eligible");
  if (!isExpiredCheck.ok || !revokedCheck.ok || !isUntrustedCheck.ok || !eligibleCheck.ok) {
    return null;
  }

  return {
    ioc_id: iocId,
    ioc_type: iocType,
    canonical_value: canonicalValue,
    original_value: origVal,
    original_values: originalValues,
    source,
    source_ids: sanitizeBoundedDisplayStringList(raw.source_ids, 32, 64),
    source_provenance:
      sanitizeSafeDisplayText(raw.source_provenance, 256) ??
      (provenanceListCheck.items[0]
        ? `${provenanceListCheck.items[0].source_name} (${provenanceListCheck.items[0].source_id})`
        : null),
    provenance: provenanceListCheck.items,
    verdict: verdictVal,
    confidence: parsedConfidence.value,
    severity: severityVal,
    classification: sanitizeSafeIdentifierField(raw.classification, 64) ?? null,
    first_seen: firstSeenTs.value,
    last_seen: lastSeenTs.value,
    expires_at: expiresTs.value,
    is_expired: isExpiredCheck.value,
    revoked: revokedCheck.value,
    is_private_or_reserved:
      typeof raw.is_private_or_reserved === "boolean" ? raw.is_private_or_reserved : null,
    reserved_guard_applied:
      typeof raw.reserved_guard_applied === "boolean" ? raw.reserved_guard_applied : false,
    is_untrusted_data: isUntrustedCheck.value,
    is_operational_eligible: resolveConservativeOperationalEligibility({
      explicitEligible: eligibleCheck.value,
      isExpired: isExpiredCheck.value,
      revoked: revokedCheck.value,
      isUntrustedData: isUntrustedCheck.value,
      firstSeen: firstSeenTs.value,
      lastSeen: lastSeenTs.value,
      expiresAt: expiresTs.value,
    }),
    ...("operational_status_reason" in raw
      ? { operational_status_reason: sanitizeSafeDisplayText(raw.operational_status_reason, 256) }
      : {}),
    is_synthetic_fixture:
      typeof raw.is_synthetic_fixture === "boolean" ? raw.is_synthetic_fixture : undefined,
    validation_state: sanitizeSafeIdentifierField(raw.validation_state, 64) ?? null,
    validation_warnings: normalizeIocValidationWarnings(raw.validation_warnings),
    mitre_tactics: sanitizeBoundedDisplayStringList(
      raw.mitre_tactics ?? raw.related_mitre_tactics,
      32,
      64
    ),
    mitre_techniques: sanitizeBoundedDisplayStringList(
      raw.mitre_techniques ?? raw.related_mitre_techniques,
      64,
      64
    ),
    ...(Array.isArray(raw.related_knowledge_document_ids)
      ? {
          related_knowledge_document_ids: sanitizeBoundedDisplayStringList(
            raw.related_knowledge_document_ids,
            32,
            128
          ),
        }
      : {}),
    tags: sanitizeBoundedDisplayStringList(raw.tags, 64, 128),
    description: sanitizeSafeDisplayText(raw.description, 1024),
    evidence_summary: sanitizeSafeDisplayText(raw.evidence_summary, 512),
    external_references: mergedExternalRefs,
    is_mock:
      typeof raw.is_mock === "boolean"
        ? raw.is_mock
        : typeof raw.is_synthetic_fixture === "boolean"
          ? raw.is_synthetic_fixture
          : null,
    created_at: createdTs.value,
    updated_at: updatedTs.value,
  };
}

/**
 * Explicitly validates IOC query parameters against Phase 3 Week 8 allowlists.
 * Rejects booleans, floats, NaN/Infinity, unknown sort fields, invalid sort order,
 * invalid IOC types, malformed MITRE technique IDs, control characters, and unsupported keys.
 */
export function validateThreatIntelIocQueryParams(params: Record<string, unknown> = {}): {
  valid: boolean;
  errors: string[];
  sanitized: {
    limit: number;
    offset: number;
    ioc_type?: ThreatIntelIocType;
    source?: string;
    verdict?: ThreatIntelVerdict;
    mitre_technique?: string;
    search?: string;
    exclude_expired?: boolean;
    exclude_revoked?: boolean;
    exclude_untrusted?: boolean;
    sort_by?: ThreatIntelIocSortField;
    sort_order?: "asc" | "desc";
  };
} {
  const errors: string[] = [];
  for (const key of Object.keys(params)) {
    if (!VALID_TI_IOC_QUERY_KEYS.has(key)) {
      errors.push(`Unsupported query parameter: ${key}`);
    }
  }

  const limitCheck = parseStrictPositiveIntQueryValue(
    params.limit,
    "limit",
    MAX_QUERY_LIMIT,
    DEFAULT_RECENT_EVENTS_LIMIT
  );
  if (!limitCheck.ok) errors.push(limitCheck.error);

  const offsetCheck = parseStrictNonNegativeIntQueryValue(params.offset, "offset", MAX_QUERY_OFFSET);
  if (!offsetCheck.ok) errors.push(offsetCheck.error);

  let mappedIocType: ThreatIntelIocType | undefined;
  if (params.ioc_type !== undefined && params.ioc_type !== "") {
    const resolved = normalizeCanonicalIocType(params.ioc_type);
    if (!resolved) {
      errors.push("Unsupported ioc_type; expected ip, domain, url, file_hash, cve, or email");
    } else {
      mappedIocType = resolved;
    }
  }

  let safeSource: string | undefined;
  const rawSource = params.source_id !== undefined && params.source_id !== "" ? params.source_id : params.source;
  if (
    params.source_id !== undefined &&
    params.source_id !== "" &&
    params.source !== undefined &&
    params.source !== "" &&
    params.source_id !== params.source
  ) {
    errors.push("Conflicting source and source_id query values");
  } else if (rawSource !== undefined && rawSource !== "") {
    if (typeof rawSource !== "string" || hasUnsafeControlChars(rawSource)) {
      errors.push("source must be a valid string without control characters");
    } else if (rawSource.trim()) {
      safeSource = rawSource.trim().slice(0, 128);
    }
  }

  let safeVerdict: ThreatIntelVerdict | undefined;
  if (params.verdict !== undefined && params.verdict !== "") {
    const normalizedV =
      typeof params.verdict === "string" ? params.verdict.trim().toLowerCase() : "";
    if (!VALID_TI_IOC_VERDICTS.has(normalizedV as ThreatIntelVerdict)) {
      errors.push("Unsupported verdict; expected unknown, benign, suspicious, or malicious");
    } else {
      safeVerdict = normalizedV as ThreatIntelVerdict;
    }
  }

  let safeTechnique: string | undefined;
  if (params.mitre_technique !== undefined && params.mitre_technique !== "") {
    const normalizedT = normalizeMitreTechniqueIdParam(params.mitre_technique);
    if (!normalizedT) {
      errors.push("mitre_technique must match ATT&CK format Txxxx or Txxxx.xxx");
    } else {
      safeTechnique = normalizedT;
    }
  }

  let safeSearch: string | undefined;
  if (params.search !== undefined && params.search !== "") {
    if (typeof params.search !== "string" || hasUnsafeControlChars(params.search)) {
      errors.push("search must be a valid string without control characters");
    } else if (params.search.trim()) {
      safeSearch = params.search.trim().slice(0, MAX_SEARCH_LENGTH);
    }
  }

  let excludeExpired: boolean | undefined;
  if (params.exclude_expired !== undefined) {
    if (typeof params.exclude_expired !== "boolean") {
      errors.push("exclude_expired must be a boolean");
    } else {
      excludeExpired = params.exclude_expired;
    }
  }

  let excludeRevoked: boolean | undefined;
  if (params.exclude_revoked !== undefined) {
    if (typeof params.exclude_revoked !== "boolean") {
      errors.push("exclude_revoked must be a boolean");
    } else {
      excludeRevoked = params.exclude_revoked;
    }
  }

  let excludeUntrusted: boolean | undefined;
  if (params.exclude_untrusted !== undefined) {
    if (typeof params.exclude_untrusted !== "boolean") {
      errors.push("exclude_untrusted must be a boolean");
    } else {
      excludeUntrusted = params.exclude_untrusted;
    }
  }

  let safeSortBy: ThreatIntelIocSortField | undefined;
  if (params.sort_by !== undefined && params.sort_by !== "") {
    const cleanedSortBy =
      typeof params.sort_by === "string" ? params.sort_by.trim().toLowerCase() : "";
    if (!VALID_TI_IOC_SORT_FIELDS.has(cleanedSortBy as ThreatIntelIocSortField)) {
      errors.push("Unsupported sort_by field");
    } else {
      safeSortBy = cleanedSortBy as ThreatIntelIocSortField;
    }
  }

  let safeSortOrder: "asc" | "desc" | undefined;
  if (params.sort_order !== undefined && params.sort_order !== "") {
    const cleanedOrder =
      typeof params.sort_order === "string" ? params.sort_order.trim().toLowerCase() : "";
    if (!VALID_SORT_ORDERS.has(cleanedOrder as "asc" | "desc")) {
      errors.push("Unsupported sort_order; expected asc or desc");
    } else {
      safeSortOrder = cleanedOrder as "asc" | "desc";
    }
  }

  return {
    valid: errors.length === 0,
    errors,
    sanitized: {
      limit: limitCheck.ok ? limitCheck.value : DEFAULT_RECENT_EVENTS_LIMIT,
      offset: offsetCheck.ok ? offsetCheck.value : 0,
      ...(mappedIocType ? { ioc_type: mappedIocType } : {}),
      ...(safeSource ? { source: safeSource } : {}),
      ...(safeVerdict ? { verdict: safeVerdict } : {}),
      ...(safeTechnique ? { mitre_technique: safeTechnique } : {}),
      ...(safeSearch ? { search: safeSearch } : {}),
      ...(excludeExpired !== undefined ? { exclude_expired: excludeExpired } : {}),
      ...(excludeRevoked !== undefined ? { exclude_revoked: excludeRevoked } : {}),
      ...(excludeUntrusted !== undefined ? { exclude_untrusted: excludeUntrusted } : {}),
      ...(safeSortBy ? { sort_by: safeSortBy } : {}),
      ...(safeSortOrder ? { sort_order: safeSortOrder } : {}),
    },
  };
}

/**
 * Builds validated query parameters for provisional `GET /api/v1/threat-intelligence/iocs`.
 * Silently strips unknown/invalid values by default (matching existing helper convention),
 * or throws when `options.strict` is `true`.
 */
export function buildThreatIntelIocsQueryString(
  params: ThreatIntelIocQueryParams = {},
  options: { strict?: boolean } = {}
): string {
  const validation = validateThreatIntelIocQueryParams(params as Record<string, unknown>);
  if (options.strict && !validation.valid) {
    throw new Error(validation.errors.join("; "));
  }
  const s = validation.sanitized;
  const searchParams = new URLSearchParams();
  searchParams.set("limit", String(s.limit));
  if (s.offset > 0) {
    searchParams.set("offset", String(s.offset));
  }
  if (s.ioc_type) searchParams.set("ioc_type", s.ioc_type);
  if (s.source) searchParams.set("source", s.source);
  if (s.verdict) searchParams.set("verdict", s.verdict);
  if (s.mitre_technique) searchParams.set("mitre_technique", s.mitre_technique);
  if (s.search) searchParams.set("search", s.search);
  if (s.exclude_expired !== undefined) searchParams.set("exclude_expired", String(s.exclude_expired));
  if (s.exclude_revoked !== undefined) searchParams.set("exclude_revoked", String(s.exclude_revoked));
  if (s.exclude_untrusted !== undefined) searchParams.set("exclude_untrusted", String(s.exclude_untrusted));
  if (s.sort_by) searchParams.set("sort_by", s.sort_by);
  if (s.sort_order) searchParams.set("sort_order", s.sort_order);
  return searchParams.toString();
}

/**
 * Queries IOC corpus from provisional `GET /api/v1/threat-intelligence/iocs`.
 * Returns `{ supported: false, items: [] }` cleanly when backend returns HTTP 404 or 501.
 * @provisional Pending DJ/Pranjal Week 8 backend implementation.
 */
export const queryThreatIntelIocsProvisional = async (
  params: ThreatIntelIocQueryParams = {},
  options: ProvisionalRequestOptions = {}
): Promise<ThreatIntelIocListResult> => {
  const validation = validateThreatIntelIocQueryParams(params as Record<string, unknown>);
  const safeLimit = validation.sanitized.limit;
  const safeOffset = validation.sanitized.offset;
  const qs = buildThreatIntelIocsQueryString(validation.sanitized);

  try {
    const res = await ApiClient.get<Record<string, unknown>>(
      `${THREAT_INTEL_IOCS_ENDPOINT}?${qs}`,
      { cache: "no-store", signal: options.signal }
    );
    if (!isPlainJsonObject(res) || !Array.isArray(res.items)) {
      throw new Error("Malformed response from threat intelligence IOCs endpoint");
    }
    const rawSlice = res.items.slice(0, safeLimit);
    const items = rawSlice
      .map(normalizeThreatIntelIocRecord)
      .filter((entry): entry is ThreatIntelIocRecord => entry !== null);
    if (items.length !== rawSlice.length) {
      throw new Error("Malformed response from threat intelligence IOCs endpoint");
    }
    return {
      supported: true,
      items,
      ...normalizePaginatedMeta(res, safeLimit, safeOffset, items.length),
    };
  } catch (error) {
    if (error instanceof ApiError && (error.status === 404 || error.status === 501)) {
      return {
        supported: false,
        items: [],
        count: 0,
        total: 0,
        limit: safeLimit,
        offset: safeOffset,
        has_more: false,
      };
    }
    throw error;
  }
};

/**
 * Fetches a single IOC detail record from provisional `GET /api/v1/threat-intelligence/iocs/{ioc_id}`.
 * @provisional Pending DJ/Pranjal Week 8 backend implementation.
 */
export const fetchThreatIntelIocByIdProvisional = async (
  iocId: string,
  options: ProvisionalRequestOptions = {}
): Promise<ThreatIntelIocDetailResult> => {
  const trimmedId = validateResourceIdentifier(iocId, "IOC ID is required", "Invalid IOC ID");
  try {
    const res = await ApiClient.get<Record<string, unknown>>(
      `${THREAT_INTEL_IOCS_ENDPOINT}/${encodeURIComponent(trimmedId)}`,
      { cache: "no-store", signal: options.signal }
    );
    const ioc = normalizeThreatIntelIocRecord(res);
    if (!ioc) {
      throw new Error("Malformed response from IOC detail endpoint");
    }
    return { supported: true, ioc };
  } catch (error) {
    if (error instanceof ApiError && (error.status === 404 || error.status === 501)) {
      return { supported: false, ioc: null };
    }
    throw error;
  }
};

/**
 * Normalizes a provisional MITRE ATT&CK tactic record without inventing tactic counts or links.
 */
export function normalizeMitreTacticRecord(raw: unknown): MitreAttackTacticRecord | null {
  if (!isPlainJsonObject(raw) || hasForbiddenPayloadKeysDeep(raw)) return null;
  const rawTacticId = sanitizeSafeIdentifierField(raw.tactic_id ?? raw.id, 64);
  const tacticId = rawTacticId ? normalizeMitreTacticQueryParam(rawTacticId) : null;
  const name = sanitizeSafeDisplayText(raw.name, 160);
  if (!tacticId || !MITRE_TACTIC_ID_FORMAT_RE.test(tacticId) || !name) return null;

  let techniqueCount: number | null = null;
  if ("technique_count" in raw && raw.technique_count !== undefined && raw.technique_count !== null) {
    const parsed = parseStrictNonNegativeIntField(raw.technique_count);
    if (parsed === null) return null;
    techniqueCount = parsed;
  }

  const shortnameVal = sanitizeSafeIdentifierField(raw.shortname ?? raw.short_name, 64) ?? null;
  const rawExtRefs = Array.isArray(raw.external_references)
    ? raw.external_references
    : typeof raw.external_reference === "string" && raw.external_reference.trim()
      ? [{ source_name: "mitre-attack", external_id: tacticId, url: raw.external_reference }]
      : [];

  return {
    tactic_id: tacticId,
    short_name: shortnameVal,
    shortname: shortnameVal,
    name,
    description: sanitizeSafeDisplayText(raw.description, 1024),
    technique_count: techniqueCount,
    source_version: sanitizeSafeDisplayText(raw.source_version, 64),
    external_references: normalizeMitreExternalReferences(rawExtRefs),
  };
}

/**
 * Normalizes a provisional MITRE ATT&CK technique / sub-technique record without fabricating mappings.
 * Preserves platforms, revoked/deprecated flags, provenance, and strict IOC type/confidence checks.
 */
export function normalizeMitreTechniqueRecord(raw: unknown): MitreAttackTechniqueRecord | null {
  if (!isPlainJsonObject(raw) || hasForbiddenPayloadKeysDeep(raw)) return null;
  const techniqueId = normalizeMitreTechniqueIdParam(raw.technique_id ?? raw.id);
  const name = sanitizeSafeDisplayText(raw.name, 200);
  if (!techniqueId || !name) return null;

  const rawSubId = raw.subtechnique_id ?? raw.sub_technique_id;
  let subTechniqueId: string | null = null;
  if (rawSubId !== undefined && rawSubId !== null) {
    const validatedSub = normalizeMitreTechniqueIdParam(rawSubId, { subtechniqueOnly: true });
    if (!validatedSub) return null;
    subTechniqueId = validatedSub;
  }

  let parentTechniqueId: string | null = null;
  if (raw.parent_technique_id !== undefined && raw.parent_technique_id !== null) {
    const validatedParent = normalizeMitreTechniqueIdParam(raw.parent_technique_id);
    if (!validatedParent || validatedParent.includes(".")) return null;
    parentTechniqueId = validatedParent;
  }

  let relatedIocCount: number | null = null;
  if ("related_ioc_count" in raw && raw.related_ioc_count !== undefined && raw.related_ioc_count !== null) {
    const parsed = parseStrictNonNegativeIntField(raw.related_ioc_count);
    if (parsed === null) return null;
    relatedIocCount = parsed;
  }

  const tactics = sanitizeBoundedDisplayStringList(
    Array.isArray(raw.tactics)
      ? raw.tactics
      : typeof raw.tactic === "string"
        ? [raw.tactic]
        : [],
    32,
    64
  );

  const relatedIocs: MitreRelatedIocRef[] = [];
  if (Array.isArray(raw.related_iocs)) {
    for (const item of raw.related_iocs) {
      if (relatedIocs.length >= 100) break;
      if (!isPlainJsonObject(item) || hasForbiddenPayloadKeysDeep(item)) return null;
      const iocType = normalizeCanonicalIocType(item.ioc_type ?? item.type);
      const canonicalValue = sanitizeSafeDisplayText(item.canonical_value ?? item.value, 512);
      if (!iocType || !canonicalValue) return null;
      const confCheck = parseStrictUnitConfidenceField(item, null);
      if (!confCheck.ok) return null;
      relatedIocs.push({
        ioc_id: sanitizeSafeIdentifierField(item.ioc_id, MAX_RESOURCE_ID_LENGTH) ?? null,
        ioc_type: iocType,
        canonical_value: canonicalValue,
        source: sanitizeSafeDisplayText(item.source, 128),
        confidence: confCheck.value,
      });
    }
  }

  const provenanceObj = isPlainJsonObject(raw.provenance) ? raw.provenance : null;
  const sourceId =
    sanitizeSafeIdentifierField(raw.source_id ?? provenanceObj?.source_id, 64) ?? null;
  const sourceProvenance =
    sanitizeSafeDisplayText(raw.source_provenance, 256) ??
    (provenanceObj
      ? sanitizeSafeDisplayText(
          `${provenanceObj.source_name ?? provenanceObj.source_id ?? "mitre"} (${provenanceObj.source_id ?? "unknown"})`,
          256
        )
      : null);

  const rawExtRefs = Array.isArray(raw.external_references)
    ? raw.external_references
    : typeof raw.external_reference === "string" && raw.external_reference.trim()
      ? [{ source_name: "mitre-attack", external_id: techniqueId, url: raw.external_reference }]
      : [];

  const deprecatedCheck = parseOptionalStrictBooleanField(raw, "deprecated");
  const revokedCheck = parseOptionalStrictBooleanField(raw, "revoked");
  const isUntrustedCheck = parseOptionalStrictBooleanField(raw, "is_untrusted_data");
  if (!deprecatedCheck.ok || !revokedCheck.ok || !isUntrustedCheck.ok) {
    return null;
  }

  return {
    technique_id: techniqueId,
    sub_technique_id: subTechniqueId,
    subtechnique_id: subTechniqueId,
    parent_technique_id: parentTechniqueId,
    is_subtechnique:
      typeof raw.is_subtechnique === "boolean"
        ? raw.is_subtechnique
        : Boolean(subTechniqueId || techniqueId.includes(".")),
    name,
    description: sanitizeSafeDisplayText(raw.description, 2048),
    tactics,
    tactic_names: sanitizeBoundedDisplayStringList(raw.tactic_names, 32, 128),
    platforms: sanitizeBoundedDisplayStringList(raw.platforms, 32, 64),
    data_sources: sanitizeBoundedDisplayStringList(raw.data_sources, 64, 128),
    source_version: sanitizeSafeDisplayText(raw.source_version, 64),
    deprecated: deprecatedCheck.value,
    revoked: revokedCheck.value,
    source_id: sourceId,
    source_provenance: sourceProvenance,
    is_untrusted_data: isUntrustedCheck.value,
    external_references: normalizeMitreExternalReferences(rawExtRefs),
    related_ioc_count: relatedIocCount,
    related_ioc_ids: sanitizeBoundedDisplayStringList(raw.related_ioc_ids, 256, 64),
    related_iocs: relatedIocs,
    related_ti_references: sanitizeBoundedDisplayStringList(raw.related_ti_references, 128, 256),
  };
}

/**
 * Fetches MITRE ATT&CK tactics from provisional `GET /api/v1/mitre/tactics`.
 * Returns `{ supported: false, items: [] }` cleanly when backend returns HTTP 404 or 501.
 * @provisional Pending DJ/Pranjal Week 8 backend implementation.
 */
export const queryMitreTacticsProvisional = async (
  options: ProvisionalRequestOptions = {}
): Promise<MitreTacticsListResult> => {
  try {
    const res = await ApiClient.get<Record<string, unknown>>(MITRE_TACTICS_ENDPOINT, {
      cache: "no-store",
      signal: options.signal,
    });
    if (!isPlainJsonObject(res) || !Array.isArray(res.items)) {
      throw new Error("Malformed response from MITRE tactics endpoint");
    }
    const items = res.items
      .slice(0, 100)
      .map(normalizeMitreTacticRecord)
      .filter((entry): entry is MitreAttackTacticRecord => entry !== null);
    if (items.length !== res.items.slice(0, 100).length) {
      throw new Error("Malformed response from MITRE tactics endpoint");
    }
    const total = parseStrictNonNegativeIntField(res.total) ?? items.length;
    return {
      supported: true,
      items,
      count: items.length,
      total,
      source_version: sanitizeSafeDisplayText(res.source_version, 64),
    };
  } catch (error) {
    if (error instanceof ApiError && (error.status === 404 || error.status === 501)) {
      return { supported: false, items: [], count: 0, total: 0 };
    }
    throw error;
  }
};

/**
 * Validates MITRE ATT&CK technique query filters against Week 8 allowlists.
 */
export function validateMitreTechniqueQueryParams(params: Record<string, unknown> = {}): {
  valid: boolean;
  errors: string[];
  sanitized: {
    limit: number;
    offset: number;
    tactic?: string;
    technique_id?: string;
    subtechnique_id?: string;
    search?: string;
    include_subtechniques?: boolean;
    include_deprecated?: boolean;
    exclude_revoked?: boolean;
    source_version?: string;
  };
} {
  const errors: string[] = [];
  for (const key of Object.keys(params)) {
    if (!VALID_MITRE_TECHNIQUE_QUERY_KEYS.has(key)) {
      errors.push(`Unsupported query parameter: ${key}`);
    }
  }

  const limitCheck = parseStrictPositiveIntQueryValue(
    params.limit,
    "limit",
    MAX_QUERY_LIMIT,
    DEFAULT_RECENT_EVENTS_LIMIT
  );
  if (!limitCheck.ok) errors.push(limitCheck.error);

  const offsetCheck = parseStrictNonNegativeIntQueryValue(params.offset, "offset", MAX_QUERY_OFFSET);
  if (!offsetCheck.ok) errors.push(offsetCheck.error);

  let safeTactic: string | undefined;
  if (params.tactic !== undefined && params.tactic !== "") {
    const resolvedTactic = normalizeMitreTacticQueryParam(params.tactic);
    if (!resolvedTactic) {
      errors.push("tactic must match TAxxxx or a canonical Enterprise ATT&CK tactic name");
    } else {
      safeTactic = resolvedTactic;
    }
  }

  let safeTechniqueId: string | undefined;
  if (params.technique_id !== undefined && params.technique_id !== "") {
    const resolvedTech = normalizeMitreTechniqueIdParam(params.technique_id);
    if (!resolvedTech) {
      errors.push("technique_id must match ATT&CK format Txxxx or Txxxx.xxx");
    } else {
      safeTechniqueId = resolvedTech;
    }
  }

  let safeSubId: string | undefined;
  const rawSub = params.subtechnique_id ?? params.sub_technique_id;
  if (rawSub !== undefined && rawSub !== "") {
    const resolvedSub = normalizeMitreTechniqueIdParam(rawSub, { subtechniqueOnly: true });
    if (!resolvedSub) {
      errors.push("subtechnique_id must match ATT&CK format Txxxx.xxx");
    } else {
      safeSubId = resolvedSub;
    }
  }

  let safeSearch: string | undefined;
  if (params.search !== undefined && params.search !== "") {
    if (typeof params.search !== "string" || hasUnsafeControlChars(params.search)) {
      errors.push("search must be a valid string without control characters");
    } else if (params.search.trim()) {
      safeSearch = params.search.trim().slice(0, MAX_SEARCH_LENGTH);
    }
  }

  let includeSubs: boolean | undefined;
  if (params.include_subtechniques !== undefined) {
    if (typeof params.include_subtechniques !== "boolean") {
      errors.push("include_subtechniques must be a boolean");
    } else {
      includeSubs = params.include_subtechniques;
    }
  }

  let includeDep: boolean | undefined;
  if (params.include_deprecated !== undefined) {
    if (typeof params.include_deprecated !== "boolean") {
      errors.push("include_deprecated must be a boolean");
    } else {
      includeDep = params.include_deprecated;
    }
  }

  let excludeRev: boolean | undefined;
  if (params.exclude_revoked !== undefined) {
    if (typeof params.exclude_revoked !== "boolean") {
      errors.push("exclude_revoked must be a boolean");
    } else {
      excludeRev = params.exclude_revoked;
    }
  }

  let safeVersion: string | undefined;
  if (params.source_version !== undefined && params.source_version !== "") {
    const trimmedVer =
      typeof params.source_version === "string" ? params.source_version.trim() : "";
    if (!trimmedVer || !SOURCE_VERSION_FORMAT_RE.test(trimmedVer)) {
      errors.push("source_version must contain only alphanumeric, dot, underscore, or hyphen characters");
    } else {
      safeVersion = trimmedVer;
    }
  }

  return {
    valid: errors.length === 0,
    errors,
    sanitized: {
      limit: limitCheck.ok ? limitCheck.value : DEFAULT_RECENT_EVENTS_LIMIT,
      offset: offsetCheck.ok ? offsetCheck.value : 0,
      ...(safeTactic ? { tactic: safeTactic } : {}),
      ...(safeTechniqueId ? { technique_id: safeTechniqueId } : {}),
      ...(safeSubId ? { subtechnique_id: safeSubId } : {}),
      ...(safeSearch ? { search: safeSearch } : {}),
      ...(includeSubs !== undefined ? { include_subtechniques: includeSubs } : {}),
      ...(includeDep !== undefined ? { include_deprecated: includeDep } : {}),
      ...(excludeRev !== undefined ? { exclude_revoked: excludeRev } : {}),
      ...(safeVersion ? { source_version: safeVersion } : {}),
    },
  };
}

/**
 * Builds bounded query parameters for provisional `GET /api/v1/mitre/techniques`.
 * Silently drops invalid/unsupported keys by default, or throws when `options.strict` is `true`.
 */
export function buildMitreTechniquesQueryString(
  params: MitreTechniqueQueryParams = {},
  options: { strict?: boolean } = {}
): string {
  const validation = validateMitreTechniqueQueryParams(params as Record<string, unknown>);
  if (options.strict && !validation.valid) {
    throw new Error(validation.errors.join("; "));
  }
  const s = validation.sanitized;
  const searchParams = new URLSearchParams();
  searchParams.set("limit", String(s.limit));
  if (s.offset > 0) {
    searchParams.set("offset", String(s.offset));
  }
  if (s.tactic) searchParams.set("tactic", s.tactic);
  if (s.technique_id) searchParams.set("technique_id", s.technique_id);
  if (s.subtechnique_id) searchParams.set("subtechnique_id", s.subtechnique_id);
  if (s.search) searchParams.set("search", s.search);
  if (s.include_subtechniques !== undefined) {
    searchParams.set("include_subtechniques", String(s.include_subtechniques));
  }
  if (s.include_deprecated !== undefined) {
    searchParams.set("include_deprecated", String(s.include_deprecated));
  }
  if (s.exclude_revoked !== undefined) {
    searchParams.set("exclude_revoked", String(s.exclude_revoked));
  }
  if (s.source_version) searchParams.set("source_version", s.source_version);
  return searchParams.toString();
}

/**
 * Queries MITRE ATT&CK techniques from provisional `GET /api/v1/mitre/techniques`.
 * Returns `{ supported: false, items: [] }` cleanly when backend returns HTTP 404 or 501.
 * @provisional Pending DJ/Pranjal Week 8 backend implementation.
 */
export const queryMitreTechniquesProvisional = async (
  params: MitreTechniqueQueryParams = {},
  options: ProvisionalRequestOptions = {}
): Promise<MitreTechniquesListResult> => {
  const validation = validateMitreTechniqueQueryParams(params as Record<string, unknown>);
  const safeLimit = validation.sanitized.limit;
  const safeOffset = validation.sanitized.offset;
  const qs = buildMitreTechniquesQueryString(validation.sanitized);

  try {
    const res = await ApiClient.get<Record<string, unknown>>(
      `${MITRE_TECHNIQUES_ENDPOINT}?${qs}`,
      { cache: "no-store", signal: options.signal }
    );
    if (!isPlainJsonObject(res) || !Array.isArray(res.items)) {
      throw new Error("Malformed response from MITRE techniques endpoint");
    }
    const rawSlice = res.items.slice(0, safeLimit);
    const items = rawSlice
      .map(normalizeMitreTechniqueRecord)
      .filter((entry): entry is MitreAttackTechniqueRecord => entry !== null);
    if (items.length !== rawSlice.length) {
      throw new Error("Malformed response from MITRE techniques endpoint");
    }
    return {
      supported: true,
      items,
      ...normalizePaginatedMeta(res, safeLimit, safeOffset, items.length),
      source_version: sanitizeSafeDisplayText(res.source_version, 64),
    };
  } catch (error) {
    if (error instanceof ApiError && (error.status === 404 || error.status === 501)) {
      return {
        supported: false,
        items: [],
        count: 0,
        total: 0,
        limit: safeLimit,
        offset: safeOffset,
        has_more: false,
      };
    }
    throw error;
  }
};

/**
 * Fetches a single MITRE ATT&CK technique / sub-technique detail record from provisional
 * `GET /api/v1/mitre/techniques/{technique_id}`.
 * Returns `{ supported: false, technique: null }` cleanly on HTTP 404 or 501.
 * @provisional Pending DJ/Pranjal Week 8 `/api/v1/mitre/*` route mount.
 */
export const fetchMitreTechniqueByIdProvisional = async (
  techniqueId: string,
  options: ProvisionalRequestOptions = {}
): Promise<{ supported: boolean; technique: MitreAttackTechniqueRecord | null }> => {
  const canonicalId = normalizeMitreTechniqueIdParam(techniqueId);
  if (!canonicalId) {
    throw new Error("Invalid MITRE ATT&CK technique ID");
  }
  try {
    const res = await ApiClient.get<Record<string, unknown>>(
      `${MITRE_TECHNIQUES_ENDPOINT}/${encodeURIComponent(canonicalId)}`,
      { cache: "no-store", signal: options.signal }
    );
    const technique = normalizeMitreTechniqueRecord(res);
    if (!technique) {
      throw new Error("Malformed response from MITRE technique detail endpoint");
    }
    return { supported: true, technique };
  } catch (error) {
    if (error instanceof ApiError && (error.status === 404 || error.status === 501)) {
      return { supported: false, technique: null };
    }
    throw error;
  }
};

/**
 * Normalizes backend `KnowledgeCollectionStatus` contract without activating unmounted routes.
 * @provisional Pending DJ Week 8 Day 55 knowledge route mount.
 */
export function normalizeKnowledgeCollectionStatus(
  raw: unknown
): KnowledgeCollectionStatusRecord | null {
  if (!isPlainJsonObject(raw) || hasForbiddenPayloadKeysDeep(raw)) return null;
  const collectionName = sanitizeSafeIdentifierField(raw.collection_name, 64);
  if (!collectionName || typeof raw.exists !== "boolean" || typeof raw.created !== "boolean") {
    return null;
  }
  if (
    typeof raw.vector_size !== "number" ||
    !Number.isInteger(raw.vector_size) ||
    raw.vector_size < 1
  ) {
    return null;
  }
  const distance = sanitizeSafeIdentifierField(raw.distance, 32)?.toLowerCase();
  if (!distance) return null;

  let pointsCount: number | null = null;
  if ("points_count" in raw && raw.points_count !== undefined && raw.points_count !== null) {
    const parsed = parseStrictNonNegativeIntField(raw.points_count);
    if (parsed === null) return null;
    pointsCount = parsed;
  }

  const checkedTs = parseStrictOptionalIsoTimestampField(raw, "checked_at");
  if (!checkedTs.ok) return null;

  return {
    collection_name: collectionName,
    exists: raw.exists,
    created: raw.created,
    vector_size: raw.vector_size,
    distance,
    points_count: pointsCount,
    collection_version: sanitizeSafeDisplayText(raw.collection_version, 32),
    checked_at: checkedTs.value,
    knowledge_rag_enabled:
      typeof raw.knowledge_rag_enabled === "boolean" ? raw.knowledge_rag_enabled : null,
    embedding_provider: sanitizeSafeIdentifierField(raw.embedding_provider, 64) ?? null,
  };
}

export const VALID_KNOWLEDGE_DIAGNOSTIC_STATES: ReadonlySet<KnowledgeDiagnosticsState> = new Set([
  "disabled",
  "unconfigured",
  "healthy",
  "missing",
  "mismatch",
  "timeout",
  "unavailable",
]);

export const VALID_KNOWLEDGE_DOMAINS: ReadonlySet<KnowledgeDomain> = new Set([
  "threat_playbook",
  "mitre_attack",
  "ioc_context",
  "incident_postmortem",
  "detection_guidance",
  "vendor_advisory",
]);

export const VALID_KNOWLEDGE_DOC_SORT_FIELDS: ReadonlySet<string> = new Set([
  "collected_at",
  "ingested_at",
  "title",
  "domain",
  "total_chunks",
]);

const VALID_KNOWLEDGE_DOCUMENT_QUERY_KEYS: ReadonlySet<string> = new Set([
  "domain",
  "source_id",
  "tenant_id",
  "mitre_technique",
  "mitre_tactic",
  "ioc_ref",
  "search",
  "exclude_expired",
  "exclude_revoked",
  "exclude_untrusted",
  "sort_by",
  "sort_order",
  "limit",
  "offset",
]);

/**
 * Normalizes a single `RAGRetrievedChunk` safely, preserving nullable lifecycle/trust booleans
 * and computing conservative operational eligibility when omitted.
 */
function resolveSafeAndCuratedSourceUri(
  sourceUriRaw: unknown,
  curatedSourceUriRaw?: unknown
): { sourceUri: string | null; curatedUri: string | null; unsafeBlocked: boolean } {
  const curatedExplicit = validateSafeCuratedSourceUri(curatedSourceUriRaw);
  const curatedFallback = curatedExplicit ? null : validateSafeCuratedSourceUri(sourceUriRaw);
  const curatedUri = curatedExplicit ?? curatedFallback;
  const hasRawUri = typeof sourceUriRaw === "string" && sourceUriRaw.trim().length > 0;
  const sourceUri = curatedFallback ? null : validateSafeExternalHttpUrl(sourceUriRaw);
  const unsafeBlocked = Boolean(hasRawUri && !sourceUri && !curatedFallback);
  return { sourceUri, curatedUri, unsafeBlocked };
}

export function normalizeRagRetrievedChunk(item: unknown): RagRetrievedChunkRecord | null {
  if (!isPlainJsonObject(item) || hasForbiddenPayloadKeysDeep(item)) return null;
  const chunkId = sanitizeSafeIdentifierField(item.chunk_id, 128);
  const docId = sanitizeSafeIdentifierField(item.document_id, 128);
  const text = sanitizeSafeMultilineEvidenceText(item.text, 8192);
  if (
    !chunkId ||
    !docId ||
    !text ||
    typeof item.score !== "number" ||
    !Number.isFinite(item.score)
  ) {
    return null;
  }

  const provenanceGaps: string[] = [];
  const sourceId =
    sanitizeSafeIdentifierField(item.source_id, 64) ??
    sanitizeSafeDisplayText(item.source_id, 64) ??
    null;
  if (!sourceId) provenanceGaps.push("source_id");

  const title = sanitizeSafeDisplayText(item.title, 256);
  if (!title) provenanceGaps.push("title");

  const domain = sanitizeSafeDisplayText(item.domain, 64);
  if (!domain) provenanceGaps.push("domain");

  const tenantId = sanitizeSafeDisplayText(item.tenant_id, 64);
  const collectionVersion = sanitizeSafeDisplayText(item.collection_version, 32);

  const collectedCheck = parseStrictOptionalIsoTimestampField(item, "collected_at");
  const collectedAt = collectedCheck.ok ? collectedCheck.value : null;
  if (!collectedAt) provenanceGaps.push("collected_at");

  const chunkIndex = parseStrictNonNegativeIntField(item.chunk_index);
  const totalChunks = parseStrictNonNegativeIntField(item.total_chunks);
  const hasValidChunkPos =
    chunkIndex !== null && totalChunks !== null && totalChunks >= 1 && chunkIndex < totalChunks;
  if (!hasValidChunkPos) provenanceGaps.push("chunk_position");

  const uriResolution = resolveSafeAndCuratedSourceUri(
    item.source_uri,
    item.curated_source_uri
  );
  const safeUri = uriResolution.sourceUri;
  const curatedUri = uriResolution.curatedUri;
  const unsafeUriBlocked = uriResolution.unsafeBlocked;
  const isExpiredCheck = parseOptionalStrictBooleanField(item, "is_expired");
  const revokedCheck = parseOptionalStrictBooleanField(item, "revoked");
  const isUntrustedCheck = parseOptionalStrictBooleanField(item, "is_untrusted_data");
  const eligibleCheck = parseOptionalStrictBooleanField(item, "is_operational_eligible");
  if (!isExpiredCheck.ok || !revokedCheck.ok || !isUntrustedCheck.ok || !eligibleCheck.ok) {
    return null;
  }
  const safeIsExpired = isExpiredCheck.value;
  const safeRevoked = revokedCheck.value;
  const safeIsUntrusted = isUntrustedCheck.value;
  const safeExplicitEligible = eligibleCheck.value;

  const computedEligible = resolveConservativeOperationalEligibility({
    explicitEligible: safeExplicitEligible,
    isExpired: safeIsExpired,
    revoked: safeRevoked,
    isUntrustedData: safeIsUntrusted,
    referenceNowMs: Date.now(),
  });
  const contextMetaResolution = normalizeRetrievalChunkContextMetadata(item.context_metadata, {
    source_id: sourceId,
    document_id: docId,
    chunk_id: chunkId,
    chunk_index: hasValidChunkPos ? chunkIndex : 0,
    total_chunks: hasValidChunkPos ? totalChunks : 0,
    hasValidChunkPos,
  });
  if (contextMetaResolution.rejected) {
    provenanceGaps.push("context_metadata");
  }
  return {
    chunk_id: chunkId,
    document_id: docId,
    score: item.score,
    text,
    source_id: sourceId,
    external_id: sanitizeSafeIdentifierField(item.external_id, 128) ?? null,
    title: title ?? "Untitled Knowledge Chunk",
    domain: domain ?? "unknown",
    source_uri: safeUri,
    ...(curatedUri ? { curated_source_uri: curatedUri } : {}),
    ...(unsafeUriBlocked ? { unsafe_url_blocked: true } : {}),
    tenant_id: tenantId,
    collection_version: collectionVersion,
    chunk_index: hasValidChunkPos ? chunkIndex : 0,
    total_chunks: hasValidChunkPos ? totalChunks : 0,
    mitre_tactics: sanitizeBoundedDisplayStringList(item.mitre_tactics, 16, 64),
    mitre_techniques: sanitizeBoundedDisplayStringList(item.mitre_techniques, 32, 64),
    ioc_refs: sanitizeBoundedDisplayStringList(item.ioc_refs, 32, 256),
    tags: sanitizeBoundedDisplayStringList(item.tags, 32, 64),
    collected_at: collectedAt,
    source_version: sanitizeSafeDisplayText(item.source_version, 32),
    is_expired: safeIsExpired,
    revoked: safeRevoked,
    is_untrusted_data: safeIsUntrusted,
    is_operational_eligible: computedEligible,
    operational_status_reason: sanitizeSafeDisplayText(item.operational_status_reason, 256),
    ioc_type: normalizeCanonicalIocType(item.ioc_type),
    verdict: sanitizeSafeIdentifierField(item.verdict, 32)?.toLowerCase() ?? null,
    ...(provenanceGaps.length > 0 ? { provenance_gaps: provenanceGaps } : {}),
    ...(contextMetaResolution.metadata !== null
      ? { context_metadata: contextMetaResolution.metadata }
      : {}),
  };
}

/**
 * Normalizes backend `RAGRetrievalResult` strictly rejecting poisoned payloads or non-finite scores.
 * @provisional Pending DJ Week 8 Day 55 knowledge retrieval endpoint mount.
 */
function normalizeRagPerDomainDiagnostics(
  rawList: unknown
): RagPerDomainDiagnosticRecord[] {
  if (!Array.isArray(rawList)) return [];
  const normalized: RagPerDomainDiagnosticRecord[] = [];
  for (const entry of rawList.slice(0, 12)) {
    if (!isPlainJsonObject(entry) || hasForbiddenPayloadKeysDeep(entry)) continue;
    const domain = sanitizeSafeDisplayText(entry.domain, 64);
    const statusRaw = sanitizeSafeIdentifierField(entry.status, 32)?.toLowerCase();
    if (!domain || !statusRaw) continue;
    const countCheck =
      entry.result_count !== undefined && entry.result_count !== null
        ? parseStrictNonNegativeIntField(entry.result_count)
        : null;
    normalized.push({
      domain,
      status: statusRaw,
      ...(countCheck !== null ? { result_count: countCheck } : {}),
      diagnostic_code: sanitizeSafeIdentifierField(entry.diagnostic_code, 64) ?? null,
      message: sanitizeSafeDisplayText(entry.message, 256),
      truncated: typeof entry.truncated === "boolean" ? entry.truncated : null,
      collection_name: sanitizeSafeIdentifierField(entry.collection_name, 64) ?? null,
      collection_version: sanitizeSafeDisplayText(entry.collection_version, 32),
    });
  }
  return normalized;
}

const VALID_RAG_TOKENIZER_SOURCES: ReadonlySet<RagTokenizerCountSource> = new Set([
  "unmeasured",
  "estimated_char_heuristic",
]);

function parseOptionalStrictBudgetNonNegInt(
  value: unknown,
  max = 10_000_000
): { ok: true; value: number | null } | { ok: false } {
  if (value === undefined || value === null) return { ok: true, value: null };
  if (typeof value !== "number" || !Number.isInteger(value) || value < 0 || value > max) {
    return { ok: false };
  }
  return { ok: true, value };
}

function parseOptionalStrictBudgetPositiveInt(
  value: unknown,
  max = 10_000_000
): { ok: true; value: number | null } | { ok: false } {
  if (value === undefined || value === null) return { ok: true, value: null };
  if (typeof value !== "number" || !Number.isInteger(value) || value < 1 || value > max) {
    return { ok: false };
  }
  return { ok: true, value };
}

function parseOptionalStrictBudgetFloat(
  value: unknown,
  min: number,
  max: number
): { ok: true; value: number | null } | { ok: false } {
  if (value === undefined || value === null) return { ok: true, value: null };
  if (typeof value !== "number" || !Number.isFinite(value) || value < min || value > max) {
    return { ok: false };
  }
  return { ok: true, value };
}

/**
 * Strictly normalizes backend `RAGContextBudgetMetadata` (`backend/app/llm/rag_boundary.py`).
 * Fails closed on fabricated `context_consumption_verified=true`, forbidden keys, or invalid bounds.
 */
export function normalizeRagContextBudgetMetadata(
  raw: unknown
): { ok: true; value: RagContextBudgetMetadata | null } | { ok: false } {
  if (raw === undefined || raw === null) return { ok: true, value: null };
  if (!isPlainJsonObject(raw) || hasForbiddenPayloadKeysDeep(raw)) return { ok: false };

  if (raw.context_consumption_verified === true) return { ok: false };
  if (
    raw.context_consumption_verified !== undefined &&
    raw.context_consumption_verified !== null &&
    typeof raw.context_consumption_verified !== "boolean"
  ) {
    return { ok: false };
  }
  if (
    raw.context_truncated !== undefined &&
    raw.context_truncated !== null &&
    typeof raw.context_truncated !== "boolean"
  ) {
    return { ok: false };
  }

  const eligibleCount = parseOptionalStrictBudgetNonNegInt(raw.eligible_chunk_count, 1000);
  const retainedCount = parseOptionalStrictBudgetNonNegInt(raw.retained_chunk_count, 1000);
  const truncatedCount = parseOptionalStrictBudgetNonNegInt(raw.truncated_chunk_count, 1000);
  const droppedCount = parseOptionalStrictBudgetNonNegInt(raw.dropped_chunk_count, 1000);
  const rawEligibleChars = parseOptionalStrictBudgetNonNegInt(raw.raw_eligible_chars);
  const rawEligibleBytes = parseOptionalStrictBudgetNonNegInt(raw.raw_eligible_bytes);
  const retainedRawChars = parseOptionalStrictBudgetNonNegInt(raw.retained_raw_chars);
  const retainedRawBytes = parseOptionalStrictBudgetNonNegInt(raw.retained_raw_bytes);
  const renderedChars = parseOptionalStrictBudgetNonNegInt(raw.rendered_context_chars);
  const renderedBytes = parseOptionalStrictBudgetNonNegInt(raw.rendered_context_bytes);
  const wrapperOverheadChars = parseOptionalStrictBudgetNonNegInt(raw.wrapper_overhead_chars);
  const wrapperRatio = parseOptionalStrictBudgetFloat(raw.wrapper_expansion_ratio, 0, 1000);
  const estimatedRagTokens = parseOptionalStrictBudgetNonNegInt(
    raw.estimated_rag_tokens ?? raw.estimated_context_tokens
  );
  const estimatedOverheadTokens = parseOptionalStrictBudgetNonNegInt(
    raw.estimated_prompt_overhead_tokens
  );
  const charsPerToken = parseOptionalStrictBudgetFloat(raw.chars_per_token_estimate, 0.5, 16);
  const actualTokenizer = parseOptionalStrictBudgetNonNegInt(raw.actual_tokenizer_count);
  const promptOverheadChars = parseOptionalStrictBudgetNonNegInt(raw.prompt_overhead_chars);
  const reservedOutputTokens = parseOptionalStrictBudgetPositiveInt(raw.reserved_output_tokens, 131_072);
  const configuredWindowTokens = parseOptionalStrictBudgetPositiveInt(
    raw.configured_context_window_tokens ?? raw.effective_context_window_tokens,
    2_097_152
  );
  const effectiveRagTokenBudget = parseOptionalStrictBudgetPositiveInt(
    raw.effective_rag_token_budget,
    2_097_152
  );
  const effectiveRenderedCharBudget = parseOptionalStrictBudgetPositiveInt(
    raw.effective_rendered_char_budget
  );
  const effectiveRenderedByteBudget = parseOptionalStrictBudgetPositiveInt(
    raw.effective_rendered_byte_budget
  );

  if (
    !eligibleCount.ok ||
    !retainedCount.ok ||
    !truncatedCount.ok ||
    !droppedCount.ok ||
    !rawEligibleChars.ok ||
    !rawEligibleBytes.ok ||
    !retainedRawChars.ok ||
    !retainedRawBytes.ok ||
    !renderedChars.ok ||
    !renderedBytes.ok ||
    !wrapperOverheadChars.ok ||
    !wrapperRatio.ok ||
    !estimatedRagTokens.ok ||
    !estimatedOverheadTokens.ok ||
    !charsPerToken.ok ||
    !actualTokenizer.ok ||
    !promptOverheadChars.ok ||
    !reservedOutputTokens.ok ||
    !configuredWindowTokens.ok ||
    !effectiveRagTokenBudget.ok ||
    !effectiveRenderedCharBudget.ok ||
    !effectiveRenderedByteBudget.ok
  ) {
    return { ok: false };
  }

  let tokenizerSource: RagTokenizerCountSource =
    estimatedRagTokens.value !== null ? "estimated_char_heuristic" : "unmeasured";
  if (raw.tokenizer_count_source !== undefined && raw.tokenizer_count_source !== null) {
    if (typeof raw.tokenizer_count_source !== "string") return { ok: false };
    const norm = raw.tokenizer_count_source.trim().toLowerCase() as RagTokenizerCountSource;
    if (!VALID_RAG_TOKENIZER_SOURCES.has(norm)) return { ok: false };
    tokenizerSource = norm;
  }

  // Contradictory telemetry: cannot claim a real tokenizer count when source is unmeasured or heuristic.
  if (actualTokenizer.value !== null) {
    return { ok: false };
  }

  // Contradictory chunk-accounting: when all three counts are explicitly supplied, retained + dropped must equal eligible.
  if (
    raw.eligible_chunk_count !== undefined &&
    raw.eligible_chunk_count !== null &&
    raw.retained_chunk_count !== undefined &&
    raw.retained_chunk_count !== null &&
    raw.dropped_chunk_count !== undefined &&
    raw.dropped_chunk_count !== null &&
    (retainedCount.value ?? 0) + (droppedCount.value ?? 0) !== (eligibleCount.value ?? 0)
  ) {
    return { ok: false };
  }

  let windowSource: LlmContextWindowSource | null = null;
  if (raw.context_window_source !== undefined && raw.context_window_source !== null) {
    if (typeof raw.context_window_source !== "string") return { ok: false };
    const normWin = raw.context_window_source.trim().toLowerCase() as LlmContextWindowSource;
    if (!VALID_LLM_CONTEXT_WINDOW_SOURCES.has(normWin)) return { ok: false };
    windowSource = normWin;
  }

  const budgetStatus =
    raw.context_budget_status !== undefined && raw.context_budget_status !== null
      ? sanitizeSafeIdentifierField(raw.context_budget_status, 64) ?? null
      : null;

  return {
    ok: true,
    value: {
      eligible_chunk_count: eligibleCount.value ?? 0,
      retained_chunk_count: retainedCount.value ?? 0,
      truncated_chunk_count: truncatedCount.value ?? 0,
      dropped_chunk_count: droppedCount.value ?? 0,
      raw_eligible_chars: rawEligibleChars.value,
      raw_eligible_bytes: rawEligibleBytes.value,
      retained_raw_chars: retainedRawChars.value,
      retained_raw_bytes: retainedRawBytes.value,
      rendered_context_chars: renderedChars.value,
      rendered_context_bytes: renderedBytes.value,
      wrapper_overhead_chars: wrapperOverheadChars.value,
      wrapper_expansion_ratio: wrapperRatio.value,
      estimated_rag_tokens: estimatedRagTokens.value,
      estimated_prompt_overhead_tokens: estimatedOverheadTokens.value,
      chars_per_token_estimate: charsPerToken.value,
      actual_tokenizer_count: actualTokenizer.value,
      tokenizer_count_source: tokenizerSource,
      context_consumption_verified: false,
      prompt_overhead_chars: promptOverheadChars.value,
      reserved_output_tokens: reservedOutputTokens.value,
      configured_context_window_tokens: configuredWindowTokens.value,
      effective_rag_token_budget: effectiveRagTokenBudget.value,
      effective_rendered_char_budget: effectiveRenderedCharBudget.value,
      effective_rendered_byte_budget: effectiveRenderedByteBudget.value,
      context_window_source: windowSource,
      context_budget_status: budgetStatus,
      context_truncated: raw.context_truncated === true,
    },
  };
}

export function normalizeRagRetrievalResult(raw: unknown): RagRetrievalResultRecord | null {
  if (!isPlainJsonObject(raw) || hasForbiddenPayloadKeysDeep(raw)) return null;
  const statusRaw = sanitizeSafeIdentifierField(raw.status, 32)?.toLowerCase();
  if (!statusRaw || !VALID_RAG_STATUSES.has(statusRaw as RagRetrievalStatus)) {
    return null;
  }
  const queryLength = parseStrictNonNegativeIntField(raw.query_length ?? 0);
  const topK = parseStrictNonNegativeIntField(raw.top_k_requested ?? 0);
  if (queryLength === null || topK === null) {
    return null;
  }
  if (
    raw.duration_ms !== undefined &&
    raw.duration_ms !== null &&
    (typeof raw.duration_ms !== "number" || !Number.isFinite(raw.duration_ms) || raw.duration_ms < 0)
  ) {
    return null;
  }

  const results: RagRetrievedChunkRecord[] = [];
  if (raw.results !== undefined && !Array.isArray(raw.results)) {
    return null;
  }
  if (raw.chunks !== undefined && !Array.isArray(raw.chunks)) {
    return null;
  }
  const sourceItems = Array.isArray(raw.results)
    ? raw.results
    : Array.isArray(raw.chunks)
      ? raw.chunks
      : null;
  if (sourceItems) {
    for (const item of sourceItems.slice(0, 50)) {
      const normalized = normalizeRagRetrievedChunk(item);
      if (!normalized) return null;
      results.push(normalized);
    }
  }
  const resultCount = parseStrictNonNegativeIntField(
    raw.result_count !== undefined && raw.result_count !== null
      ? raw.result_count
      : results.length
  );
  if (resultCount === null) {
    return null;
  }
  const truncatedVal =
    typeof raw.truncated === "boolean"
      ? raw.truncated
      : typeof raw.context_truncated === "boolean" || typeof raw.retrieval_truncated === "boolean"
        ? Boolean(raw.context_truncated || raw.retrieval_truncated)
        : null;

  const rejectedCount =
    raw.rejected_count !== undefined && raw.rejected_count !== null
      ? parseStrictNonNegativeIntField(raw.rejected_count)
      : null;
  const countVal =
    raw.count !== undefined && raw.count !== null
      ? parseStrictNonNegativeIntField(raw.count)
      : null;
  const totalVal =
    raw.total !== undefined && raw.total !== null
      ? parseStrictNonNegativeIntField(raw.total)
      : null;
  const limitVal =
    raw.limit !== undefined && raw.limit !== null
      ? parseStrictNonNegativeIntField(raw.limit)
      : null;
  const offsetVal =
    raw.offset !== undefined && raw.offset !== null
      ? parseStrictNonNegativeIntField(raw.offset)
      : null;
  const requestedDomains = Array.isArray(raw.requested_domains)
    ? sanitizeBoundedDisplayStringList(raw.requested_domains, 12, 64)
    : null;
  const domainCounts: Record<string, number> = {};
  if (isPlainJsonObject(raw.domain_counts)) {
    for (const [dKey, dVal] of Object.entries(raw.domain_counts)) {
      const cleanDomain = sanitizeSafeIdentifierField(dKey, 64);
      const parsedCount = parseStrictNonNegativeIntField(dVal);
      if (cleanDomain && parsedCount !== null) {
        domainCounts[cleanDomain] = parsedCount;
      }
    }
  }
  const perDomainDiagnostics = normalizeRagPerDomainDiagnostics(raw.per_domain_diagnostics);
  const budgetResolution = normalizeRagContextBudgetMetadata(raw.context_budget);
  if (!budgetResolution.ok) {
    return null;
  }
  const totalContextChars = parseOptionalStrictBudgetNonNegInt(raw.total_context_chars);
  if (!totalContextChars.ok) {
    return null;
  }
  const retrievalTruncated =
    typeof raw.retrieval_truncated === "boolean" ? raw.retrieval_truncated : null;
  const contextTruncated =
    typeof raw.context_truncated === "boolean"
      ? raw.context_truncated
      : budgetResolution.value
        ? budgetResolution.value.context_truncated
        : null;
  const effectiveTruncated =
    truncatedVal !== null
      ? truncatedVal || Boolean(contextTruncated)
      : contextTruncated !== null || retrievalTruncated !== null
        ? Boolean(contextTruncated || retrievalTruncated)
        : null;

  return {
    status: statusRaw as RagRetrievalStatus,
    collection_name: sanitizeSafeIdentifierField(raw.collection_name, 64) ?? null,
    query_length: queryLength,
    top_k_requested: topK,
    result_count: resultCount,
    results,
    embedding_provider: sanitizeSafeIdentifierField(raw.embedding_provider, 64) ?? null,
    embedding_model: sanitizeSafeDisplayText(raw.embedding_model, 128),
    error_message: sanitizeSafeDisplayText(raw.error_message, 256),
    diagnostic_code: sanitizeSafeIdentifierField(raw.diagnostic_code ?? raw.error_code, 64) ?? null,
    diagnostic_message: sanitizeSafeDisplayText(raw.diagnostic_message, 256),
    truncated: effectiveTruncated,
    ...(retrievalTruncated !== null ? { retrieval_truncated: retrievalTruncated } : {}),
    ...(contextTruncated !== null ? { context_truncated: contextTruncated } : {}),
    ...(totalContextChars.value !== null ? { total_context_chars: totalContextChars.value } : {}),
    ...(budgetResolution.value !== null ? { context_budget: budgetResolution.value } : {}),
    ...(rejectedCount !== null ? { rejected_count: rejectedCount } : {}),
    ...(requestedDomains && requestedDomains.length > 0
      ? { requested_domains: requestedDomains }
      : {}),
    ...(Object.keys(domainCounts).length > 0 ? { domain_counts: domainCounts } : {}),
    ...(perDomainDiagnostics.length > 0 ? { per_domain_diagnostics: perDomainDiagnostics } : {}),
    ...(countVal !== null ? { count: countVal } : {}),
    ...(totalVal !== null ? { total: totalVal } : {}),
    ...(limitVal !== null ? { limit: limitVal } : {}),
    ...(offsetVal !== null ? { offset: offsetVal } : {}),
    ...(typeof raw.has_more === "boolean" ? { has_more: raw.has_more } : {}),
    duration_ms: typeof raw.duration_ms === "number" ? raw.duration_ms : null,
    schema_version: sanitizeSafeDisplayText(raw.schema_version, 32),
  };
}

function normalizeOllamaRuntimeDiagnostics(
  raw: unknown
): OllamaRuntimeDiagnosticsRecord | null {
  if (!isPlainJsonObject(raw) || hasForbiddenPayloadKeysDeep(raw)) return null;
  const checkedTs = parseStrictOptionalIsoTimestampField(raw, "checked_at");
  const reachableCheck = parseOptionalStrictBooleanField(raw, "reachable");
  const presentCheck = parseOptionalStrictBooleanField(raw, "model_present");
  const verifiedCheck = parseOptionalStrictBooleanField(raw, "verified_via_live_probe");
  if (!checkedTs.ok || !reachableCheck.ok || !presentCheck.ok || !verifiedCheck.ok) {
    return null;
  }
  const availableModels = Array.isArray(raw.available_models)
    ? sanitizeBoundedDisplayStringList(raw.available_models, 32, 128)
    : Array.isArray(raw.available_model_tags)
      ? sanitizeBoundedDisplayStringList(raw.available_model_tags, 32, 128)
      : [];
  return {
    status: sanitizeSafeIdentifierField(raw.status, 32)?.toLowerCase() ?? null,
    reachable: reachableCheck.value,
    configured_model: sanitizeSafeDisplayText(raw.configured_model ?? raw.model_name, 128),
    available_models: availableModels,
    model_present: presentCheck.value,
    checked_at: checkedTs.value,
    error_code: sanitizeSafeIdentifierField(raw.error_code ?? raw.diagnostic_code, 64) ?? null,
    message: sanitizeSafeDisplayText(raw.message ?? raw.error_message, 256),
    verified_via_live_probe: verifiedCheck.value,
  };
}

function parseOptionalContextTokenLimit(
  raw: Record<string, unknown>,
  field: string
): { value: number | null; invalid: boolean } {
  if (!(field in raw) || raw[field] === undefined || raw[field] === null) {
    return { value: null, invalid: false };
  }
  const parsed = parseStrictBoundedIntField(raw[field], 1, 1_000_000);
  if (parsed === null) {
    return { value: null, invalid: true };
  }
  return { value: parsed, invalid: false };
}

function normalizeEmbeddingCompatibilityDiagnostics(
  raw: unknown
): EmbeddingCompatibilityDiagnosticsRecord | null {
  if (!isPlainJsonObject(raw) || hasForbiddenPayloadKeysDeep(raw)) return null;
  const checkedTs = parseStrictOptionalIsoTimestampField(raw, "checked_at");
  const compatibleCheck = parseOptionalStrictBooleanField(raw, "compatible");
  const verifiedCheck = parseOptionalStrictBooleanField(raw, "verified_via_live_probe");
  if (!checkedTs.ok || !compatibleCheck.ok || !verifiedCheck.ok) {
    return null;
  }
  const expectedDim =
    raw.expected_dimension !== undefined && raw.expected_dimension !== null
      ? parseStrictBoundedIntField(raw.expected_dimension, 1, 4096)
      : null;
  const rawActual = raw.actual_dimension;
  const actualDim =
    rawActual !== undefined && rawActual !== null
      ? parseStrictBoundedIntField(rawActual, 1, 4096)
      : null;
  const rawObserved = raw.observed_dimension;
  const observedDim =
    rawObserved !== undefined && rawObserved !== null
      ? parseStrictBoundedIntField(rawObserved, 1, 4096)
      : actualDim;

  const declaredCtx = parseOptionalContextTokenLimit(raw, "declared_context_window_tokens");
  const modelCtx = parseOptionalContextTokenLimit(raw, "model_context_window_tokens");
  const runtimeCtx = parseOptionalContextTokenLimit(raw, "runtime_num_ctx_tokens");
  const configuredCtx = parseOptionalContextTokenLimit(raw, "configured_num_ctx_tokens");
  const explicitEffectiveCtx = parseOptionalContextTokenLimit(raw, "effective_context_window_tokens");

  const declaredModelConflict =
    declaredCtx.value !== null &&
    modelCtx.value !== null &&
    declaredCtx.value !== modelCtx.value;
  const resolvedDeclaredCtx = declaredModelConflict ? null : (declaredCtx.value ?? modelCtx.value);
  const activeRuntimeCtx = configuredCtx.value ?? runtimeCtx.value;
  const effectiveWithoutBothBounds =
    explicitEffectiveCtx.value !== null &&
    (resolvedDeclaredCtx === null || activeRuntimeCtx === null);
  const effectiveExceedsBounds =
    explicitEffectiveCtx.value !== null &&
    resolvedDeclaredCtx !== null &&
    activeRuntimeCtx !== null &&
    explicitEffectiveCtx.value > Math.min(resolvedDeclaredCtx, activeRuntimeCtx);

  let resolvedEffectiveCtx: number | null = null;
  if (!declaredModelConflict && !effectiveWithoutBothBounds && !effectiveExceedsBounds) {
    if (explicitEffectiveCtx.value !== null) {
      resolvedEffectiveCtx = explicitEffectiveCtx.value;
    } else if (resolvedDeclaredCtx !== null && activeRuntimeCtx !== null) {
      resolvedEffectiveCtx = Math.min(resolvedDeclaredCtx, activeRuntimeCtx);
    }
  }

  const malformedContextTelemetry =
    declaredCtx.invalid ||
    modelCtx.invalid ||
    runtimeCtx.invalid ||
    configuredCtx.invalid ||
    explicitEffectiveCtx.invalid ||
    declaredModelConflict ||
    effectiveWithoutBothBounds ||
    effectiveExceedsBounds;

  return {
    status: sanitizeSafeIdentifierField(raw.status, 32)?.toLowerCase() ?? null,
    provider: sanitizeSafeIdentifierField(raw.provider, 64) ?? null,
    model: sanitizeSafeDisplayText(raw.model, 128),
    expected_dimension: expectedDim,
    actual_dimension: actualDim ?? observedDim,
    observed_dimension: observedDim,
    compatible: compatibleCheck.value,
    diagnostic_code: sanitizeSafeIdentifierField(raw.diagnostic_code, 64) ?? null,
    message: sanitizeSafeDisplayText(raw.message, 256),
    checked_at: checkedTs.value,
    verified_via_live_probe: verifiedCheck.value,
    declared_context_window_tokens: resolvedDeclaredCtx,
    model_context_window_tokens: modelCtx.value,
    runtime_num_ctx_tokens: runtimeCtx.value,
    configured_num_ctx_tokens: configuredCtx.value,
    effective_context_window_tokens: resolvedEffectiveCtx,
    ...(malformedContextTelemetry ? { malformed_context_telemetry: true } : {}),
  };
}

function normalizeKnowledgeCollectionDiagItem(
  raw: unknown
): KnowledgeCollectionDiagnosticsRecord | null {
  if (!isPlainJsonObject(raw) || hasForbiddenPayloadKeysDeep(raw)) return null;
  const stateRaw = sanitizeSafeIdentifierField(raw.state, 32)?.toLowerCase();
  if (!stateRaw || !VALID_KNOWLEDGE_DIAGNOSTIC_STATES.has(stateRaw as KnowledgeDiagnosticsState)) {
    return null;
  }
  const collectionName = sanitizeSafeIdentifierField(raw.collection_name, 64);
  const diagnosticCode = sanitizeSafeIdentifierField(raw.diagnostic_code, 64);
  const message = sanitizeSafeDisplayText(raw.message, 256);
  const expectedDist = sanitizeSafeDisplayText(raw.expected_distance, 32);
  if (!collectionName || !diagnosticCode || !message || !expectedDist) return null;
  if (
    typeof raw.expected_vector_size !== "number" ||
    !Number.isInteger(raw.expected_vector_size) ||
    raw.expected_vector_size < 1
  ) {
    return null;
  }
  const existsCheck = parseOptionalStrictBooleanField(raw, "exists");
  const ragCheck = parseOptionalStrictBooleanField(raw, "rag_enabled");
  const checkedTs = parseStrictOptionalIsoTimestampField(raw, "checked_at");
  if (!existsCheck.ok || !ragCheck.ok || !checkedTs.ok) return null;

  let actualVecSize: number | null = null;
  if (raw.actual_vector_size !== undefined && raw.actual_vector_size !== null) {
    const parsed = parseStrictNonNegativeIntField(raw.actual_vector_size);
    if (parsed === null || parsed < 1) return null;
    actualVecSize = parsed;
  }
  let pointsCount: number | null = null;
  if (raw.points_count !== undefined && raw.points_count !== null) {
    const parsed = parseStrictNonNegativeIntField(raw.points_count);
    if (parsed === null) return null;
    pointsCount = parsed;
  }

  return {
    state: stateRaw as KnowledgeDiagnosticsState,
    diagnostic_code: diagnosticCode,
    rag_enabled: ragCheck.value,
    collection_name: collectionName,
    exists: existsCheck.value,
    expected_vector_size: raw.expected_vector_size,
    expected_distance: expectedDist,
    actual_vector_size: actualVecSize,
    actual_distance: sanitizeSafeDisplayText(raw.actual_distance, 32),
    points_count: pointsCount,
    collection_version: sanitizeSafeDisplayText(raw.collection_version, 32),
    message,
    checked_at: checkedTs.value,
    embedding_provider: sanitizeSafeIdentifierField(raw.embedding_provider, 64) ?? null,
  };
}

/**
 * Normalizes backend `KnowledgeCollectionsOverview` or single `KnowledgeCollectionDiagnostics`
 * without fabricating vector counts, collection readiness, or paths.
 * @provisional Pending DJ Week 8 `/api/v1/knowledge/status` route mount.
 */
export function normalizeKnowledgeStatusResponse(
  raw: unknown
): KnowledgeCollectionsOverviewRecord | null {
  if (!isPlainJsonObject(raw) || hasForbiddenPayloadKeysDeep(raw)) return null;

  if ("collection_name" in raw && !("collections" in raw) && !("collection_names" in raw)) {
    const single = normalizeKnowledgeCollectionDiagItem(raw);
    if (single) {
      return {
        state: single.state,
        diagnostic_code: single.diagnostic_code,
        rag_enabled: single.rag_enabled,
        collection_names: [single.collection_name],
        collection_count: 1,
        collections: [single],
        message: single.message,
        checked_at: single.checked_at ?? null,
        embedding_provider: single.embedding_provider ?? null,
      };
    }
    const legacy = normalizeKnowledgeCollectionStatus(raw);
    if (!legacy) return null;
    const derivedState: KnowledgeDiagnosticsState =
      legacy.knowledge_rag_enabled === false
        ? "disabled"
        : legacy.exists
          ? "healthy"
          : "missing";
    return {
      state: derivedState,
      diagnostic_code: legacy.exists ? "COLLECTION_HEALTHY" : "COLLECTION_MISSING",
      rag_enabled: legacy.knowledge_rag_enabled ?? null,
      collection_names: [legacy.collection_name],
      collection_count: 1,
      collections: [
        {
          state: derivedState,
          diagnostic_code: legacy.exists ? "COLLECTION_HEALTHY" : "COLLECTION_MISSING",
          rag_enabled: legacy.knowledge_rag_enabled ?? null,
          collection_name: legacy.collection_name,
          exists: legacy.exists,
          expected_vector_size: legacy.vector_size,
          expected_distance: legacy.distance,
          actual_vector_size: legacy.vector_size,
          actual_distance: legacy.distance,
          points_count: legacy.points_count ?? null,
          collection_version: legacy.collection_version ?? null,
          message: `Collection ${legacy.collection_name} status`,
          checked_at: legacy.checked_at ?? null,
          embedding_provider: legacy.embedding_provider ?? null,
        },
      ],
      message: `Collection ${legacy.collection_name} diagnostics loaded.`,
      checked_at: legacy.checked_at ?? null,
      embedding_provider: legacy.embedding_provider ?? null,
    };
  }

  const stateRaw = sanitizeSafeIdentifierField(raw.state, 32)?.toLowerCase();
  if (!stateRaw || !VALID_KNOWLEDGE_DIAGNOSTIC_STATES.has(stateRaw as KnowledgeDiagnosticsState)) {
    return null;
  }
  const diagnosticCode = sanitizeSafeIdentifierField(raw.diagnostic_code, 64);
  const message = sanitizeSafeDisplayText(raw.message, 256);
  const ragCheck = parseOptionalStrictBooleanField(raw, "rag_enabled");
  const checkedTs = parseStrictOptionalIsoTimestampField(raw, "checked_at");
  if (!diagnosticCode || !message || !ragCheck.ok || !checkedTs.ok) return null;

  const collections: KnowledgeCollectionDiagnosticsRecord[] = [];
  if (Array.isArray(raw.collections)) {
    for (const entry of raw.collections.slice(0, 50)) {
      const normalized = normalizeKnowledgeCollectionDiagItem(entry);
      if (!normalized) return null;
      collections.push(normalized);
    }
  }
  const collectionNames = Array.isArray(raw.collection_names)
    ? sanitizeBoundedDisplayStringList(raw.collection_names, 100, 64)
    : collections.map((c) => c.collection_name);
  const collCount =
    parseStrictNonNegativeIntField(raw.collection_count ?? collectionNames.length) ??
    collectionNames.length;
  const embeddingDim =
    raw.embedding_dimension !== undefined && raw.embedding_dimension !== null
      ? parseStrictBoundedIntField(raw.embedding_dimension, 1, 4096)
      : null;
  const verifiedCheck = parseOptionalStrictBooleanField(raw, "verified_via_live_probe");
  if (!verifiedCheck.ok) return null;

  return {
    state: stateRaw as KnowledgeDiagnosticsState,
    diagnostic_code: diagnosticCode,
    rag_enabled: ragCheck.value,
    collection_names: collectionNames,
    collection_count: collCount,
    collections,
    message,
    checked_at: checkedTs.value,
    embedding_provider: sanitizeSafeIdentifierField(raw.embedding_provider, 64) ?? null,
    embedding_model: sanitizeSafeDisplayText(raw.embedding_model, 128),
    embedding_status: sanitizeSafeIdentifierField(raw.embedding_status, 64)?.toLowerCase() ?? null,
    embedding_diagnostic_code:
      sanitizeSafeIdentifierField(raw.embedding_diagnostic_code, 64) ?? null,
    ...(embeddingDim !== null ? { embedding_dimension: embeddingDim } : {}),
    ...(verifiedCheck.value !== null ? { verified_via_live_probe: verifiedCheck.value } : {}),
    ...(raw.ollama_runtime !== undefined
      ? { ollama_runtime: normalizeOllamaRuntimeDiagnostics(raw.ollama_runtime) }
      : {}),
    ...(raw.embedding_compatibility !== undefined
      ? {
          embedding_compatibility: normalizeEmbeddingCompatibilityDiagnostics(
            raw.embedding_compatibility
          ),
        }
      : {}),
  };
}

/**
 * Fetches read-only Qdrant & Knowledge collection status from provisional
 * `GET /api/v1/knowledge/status`. Returns `{ supported: false, overview: null }` on 404/501.
 * @provisional Pending DJ Week 8 `/api/v1/knowledge/status` route mount.
 */
export const fetchKnowledgeStatusProvisional = async (
  options: ProvisionalRequestOptions = {}
): Promise<KnowledgeStatusResult> => {
  try {
    const res = await ApiClient.get<Record<string, unknown>>(KNOWLEDGE_STATUS_ENDPOINT, {
      cache: "no-store",
      signal: options.signal,
    });
    const overview = normalizeKnowledgeStatusResponse(res);
    if (!overview) {
      throw new Error("Malformed response from knowledge status endpoint");
    }
    return { supported: true, overview };
  } catch (error) {
    if (error instanceof ApiError && (error.status === 404 || error.status === 501)) {
      return { supported: false, overview: null };
    }
    throw error;
  }
};

/**
 * Normalizes a read-only Knowledge Document record (`KnowledgeDocumentInput` / `CuratedThreatPlaybookRecord`)
 * preserving nullable lifecycle/trust booleans, chunks, provenance, and safe URIs.
 * @provisional Pending DJ/Pranjal `/api/v1/knowledge/documents*` route mount.
 */
export function normalizeKnowledgeDocumentRecord(raw: unknown): KnowledgeDocumentRecord | null {
  if (!isPlainJsonObject(raw) || hasForbiddenPayloadKeysDeep(raw)) return null;
  const documentId = sanitizeSafeIdentifierField(raw.document_id ?? raw.id, MAX_RESOURCE_ID_LENGTH);
  const sourceId = sanitizeSafeIdentifierField(raw.source_id, 64);
  const title = sanitizeSafeDisplayText(raw.title, 256);
  const domainRaw = sanitizeSafeIdentifierField(raw.domain, 64)?.toLowerCase();
  if (!documentId || !sourceId || !title || !domainRaw) return null;
  if (!VALID_KNOWLEDGE_DOMAINS.has(domainRaw as KnowledgeDomain)) return null;

  const isExpiredCheck = parseOptionalStrictBooleanField(raw, "is_expired");
  const revokedCheck = parseOptionalStrictBooleanField(raw, "revoked");
  const isUntrustedCheck = parseOptionalStrictBooleanField(raw, "is_untrusted_data");
  const eligibleCheck = parseOptionalStrictBooleanField(raw, "is_operational_eligible");
  const collectedTs = parseStrictOptionalIsoTimestampField(raw, "collected_at");
  const ingestedTs = parseStrictOptionalIsoTimestampField(raw, "ingested_at");
  if (
    !isExpiredCheck.ok ||
    !revokedCheck.ok ||
    !isUntrustedCheck.ok ||
    !eligibleCheck.ok ||
    !collectedTs.ok ||
    !ingestedTs.ok
  ) {
    return null;
  }

  let totalChunks: number | null = null;
  if (raw.total_chunks !== undefined && raw.total_chunks !== null) {
    const parsed = parseStrictNonNegativeIntField(raw.total_chunks);
    if (parsed === null) return null;
    totalChunks = parsed;
  }

  const rawUri = raw.source_uri ?? raw.reference_url;
  const uriResolution = resolveSafeAndCuratedSourceUri(rawUri, raw.curated_source_uri);
  const curatedUri = uriResolution.curatedUri;
  const safeUri = uriResolution.sourceUri;
  const unsafeUriBlocked = uriResolution.unsafeBlocked;

  const chunks: KnowledgeDocumentChunkItem[] = [];
  if (Array.isArray(raw.chunks)) {
    for (const chunkRaw of raw.chunks.slice(0, 64)) {
      if (!isPlainJsonObject(chunkRaw) || hasForbiddenPayloadKeysDeep(chunkRaw)) return null;
      const fullChunk = normalizeRagRetrievedChunk(chunkRaw);
      if (fullChunk) {
        chunks.push(fullChunk);
        continue;
      }
      // Support backend `KnowledgeChunkReconciliationRecord` summary items (`knowledge/persistence.py`)
      const chunkId = sanitizeSafeIdentifierField(chunkRaw.chunk_id, 128);
      const docId = sanitizeSafeIdentifierField(chunkRaw.document_id, 128);
      const chunkIndex = parseStrictNonNegativeIntField(chunkRaw.chunk_index);
      const chunkSha = sanitizeSafeIdentifierField(chunkRaw.chunk_sha256, 128);
      if (!chunkId || !docId || chunkIndex === null || !chunkSha) {
        return null;
      }
      const chunkExpCheck = parseOptionalStrictBooleanField(chunkRaw, "is_expired");
      const chunkRevCheck = parseOptionalStrictBooleanField(chunkRaw, "revoked");
      const chunkUntrustedCheck = parseOptionalStrictBooleanField(chunkRaw, "is_untrusted_data");
      const chunkEligCheck = parseOptionalStrictBooleanField(chunkRaw, "is_operational_eligible");
      if (
        !chunkExpCheck.ok ||
        !chunkRevCheck.ok ||
        !chunkUntrustedCheck.ok ||
        !chunkEligCheck.ok
      ) {
        return null;
      }
      const effExp = chunkExpCheck.value ?? isExpiredCheck.value;
      const effRev = chunkRevCheck.value ?? revokedCheck.value;
      const effUntrusted = chunkUntrustedCheck.value ?? isUntrustedCheck.value;
      chunks.push({
        chunk_id: chunkId,
        document_id: docId,
        chunk_index: chunkIndex,
        char_start:
          chunkRaw.char_start !== undefined ? parseStrictNonNegativeIntField(chunkRaw.char_start) : null,
        char_end:
          chunkRaw.char_end !== undefined ? parseStrictNonNegativeIntField(chunkRaw.char_end) : null,
        chunk_sha256: chunkSha,
        qdrant_collection: sanitizeSafeIdentifierField(chunkRaw.qdrant_collection, 64) ?? null,
        collection_version: sanitizeSafeDisplayText(chunkRaw.collection_version, 32),
        embedding_provider: sanitizeSafeIdentifierField(chunkRaw.embedding_provider, 32) ?? null,
        embedding_model: sanitizeSafeDisplayText(chunkRaw.embedding_model, 128),
        vector_size:
          chunkRaw.vector_size !== undefined ? parseStrictNonNegativeIntField(chunkRaw.vector_size) : null,
        qdrant_sync_status: sanitizeSafeIdentifierField(chunkRaw.qdrant_sync_status, 32) ?? null,
        mitre_tactics: [],
        mitre_techniques: [],
        ioc_refs: [],
        tags: [],
        is_expired: effExp,
        revoked: effRev,
        is_untrusted_data: effUntrusted,
        is_operational_eligible: resolveConservativeOperationalEligibility({
          explicitEligible: chunkEligCheck.value,
          isExpired: effExp,
          revoked: effRev,
          isUntrustedData: effUntrusted,
        }),
        operational_status_reason: sanitizeSafeDisplayText(chunkRaw.operational_status_reason, 256),
      });
    }
  }

  const computedEligible = resolveConservativeOperationalEligibility({
    explicitEligible: eligibleCheck.value,
    isExpired: isExpiredCheck.value,
    revoked: revokedCheck.value,
    isUntrustedData: isUntrustedCheck.value,
    referenceNowMs: Date.now(),
  });

  return {
    document_id: documentId,
    tenant_id: sanitizeSafeIdentifierField(raw.tenant_id, 64) ?? null,
    source_id: sourceId,
    source_name: sanitizeSafeDisplayText(raw.source_name, 160),
    external_id: sanitizeSafeIdentifierField(raw.external_id, 128) ?? null,
    title,
    domain: domainRaw as KnowledgeDomain,
    source_uri: safeUri,
    ...(curatedUri ? { curated_source_uri: curatedUri } : {}),
    ...(unsafeUriBlocked ? { unsafe_url_blocked: true } : {}),
    source_version: sanitizeSafeDisplayText(raw.source_version, 32),
    collection_name: sanitizeSafeIdentifierField(raw.collection_name, 64) ?? null,
    collection_version: sanitizeSafeDisplayText(raw.collection_version, 32),
    content_sha256: sanitizeSafeIdentifierField(raw.content_sha256, 128) ?? null,
    total_chunks: totalChunks,
    mitre_tactics: sanitizeBoundedDisplayStringList(raw.mitre_tactics, 16, 64),
    mitre_techniques: sanitizeBoundedDisplayStringList(raw.mitre_techniques, 64, 64),
    ioc_refs: sanitizeBoundedDisplayStringList(raw.ioc_refs, 64, 256),
    tags: sanitizeBoundedDisplayStringList(raw.tags, 32, 64),
    summary: sanitizeSafeDisplayText(raw.summary ?? raw.description ?? raw.content_preview, 2048),
    provenance: sanitizeSafeDisplayText(raw.provenance, 512),
    tlp_marking: sanitizeSafeIdentifierField(raw.tlp_marking, 32) ?? null,
    license_info: sanitizeSafeDisplayText(raw.license_info, 256),
    collected_at: collectedTs.value,
    ingested_at: ingestedTs.value,
    is_expired: isExpiredCheck.value,
    revoked: revokedCheck.value,
    is_untrusted_data: isUntrustedCheck.value,
    is_operational_eligible: computedEligible,
    operational_status_reason: sanitizeSafeDisplayText(raw.operational_status_reason, 256),
    chunks,
    external_references: normalizeKnowledgeExternalReferences(raw.external_references),
  };
}

/** Validates query filters for provisional `GET /api/v1/knowledge/documents`. */
export function validateKnowledgeDocumentQueryParams(params: Record<string, unknown> = {}): {
  valid: boolean;
  errors: string[];
  sanitized: {
    limit: number;
    offset: number;
    domain?: KnowledgeDomain;
    source_id?: string;
    tenant_id?: string;
    mitre_technique?: string;
    mitre_tactic?: string;
    ioc_ref?: string;
    search?: string;
    exclude_expired?: boolean;
    exclude_revoked?: boolean;
    exclude_untrusted?: boolean;
    sort_by?: string;
    sort_order?: "asc" | "desc";
  };
} {
  const errors: string[] = [];
  for (const key of Object.keys(params)) {
    if (!VALID_KNOWLEDGE_DOCUMENT_QUERY_KEYS.has(key)) {
      errors.push(`Unsupported query parameter: ${key}`);
    }
  }

  const limitCheck = parseStrictPositiveIntQueryValue(
    params.limit,
    "limit",
    MAX_QUERY_LIMIT,
    DEFAULT_RECENT_EVENTS_LIMIT
  );
  if (!limitCheck.ok) errors.push(limitCheck.error);

  const offsetCheck = parseStrictNonNegativeIntQueryValue(params.offset, "offset", MAX_QUERY_OFFSET);
  if (!offsetCheck.ok) errors.push(offsetCheck.error);

  let safeDomain: KnowledgeDomain | undefined;
  if (params.domain !== undefined && params.domain !== "") {
    const cleaned =
      typeof params.domain === "string" ? params.domain.trim().toLowerCase() : "";
    if (!VALID_KNOWLEDGE_DOMAINS.has(cleaned as KnowledgeDomain)) {
      errors.push("Unsupported knowledge domain");
    } else {
      safeDomain = cleaned as KnowledgeDomain;
    }
  }

  let safeSourceId: string | undefined;
  if (params.source_id !== undefined && params.source_id !== "") {
    if (
      typeof params.source_id !== "string" ||
      hasUnsafeControlChars(params.source_id) ||
      !/^[a-z0-9][a-z0-9._:-]{1,63}$/i.test(params.source_id.trim())
    ) {
      errors.push("source_id must be a valid safe identifier");
    } else {
      safeSourceId = params.source_id.trim().toLowerCase();
    }
  }

  let safeTenantId: string | undefined;
  if (params.tenant_id !== undefined && params.tenant_id !== "") {
    if (typeof params.tenant_id !== "string" || hasUnsafeControlChars(params.tenant_id)) {
      errors.push("tenant_id must be a safe identifier matching ^[a-z0-9][a-z0-9._:-]{1,63}$");
    } else {
      const cleanedTenant = params.tenant_id.trim().toLowerCase();
      if (!RAG_SAFE_ID_RE.test(cleanedTenant)) {
        errors.push("tenant_id must match ^[a-z0-9][a-z0-9._:-]{1,63}$");
      } else {
        safeTenantId = cleanedTenant;
      }
    }
  }

  let safeTechnique: string | undefined;
  if (params.mitre_technique !== undefined && params.mitre_technique !== "") {
    const norm = normalizeMitreTechniqueIdParam(params.mitre_technique);
    if (!norm) {
      errors.push("mitre_technique must match ATT&CK format Txxxx or Txxxx.xxx");
    } else {
      safeTechnique = norm;
    }
  }

  let safeTactic: string | undefined;
  if (params.mitre_tactic !== undefined && params.mitre_tactic !== "") {
    const norm = normalizeMitreTacticQueryParam(params.mitre_tactic);
    if (!norm) {
      errors.push("mitre_tactic must match TAxxxx or a canonical Enterprise ATT&CK tactic");
    } else {
      safeTactic = norm;
    }
  }

  let safeIocRef: string | undefined;
  if (params.ioc_ref !== undefined && params.ioc_ref !== "") {
    if (typeof params.ioc_ref !== "string" || hasUnsafeControlChars(params.ioc_ref)) {
      errors.push("ioc_ref must be a valid string without control characters");
    } else if (params.ioc_ref.trim()) {
      safeIocRef = params.ioc_ref.trim().slice(0, MAX_SEARCH_LENGTH);
    }
  }

  let safeSearch: string | undefined;
  if (params.search !== undefined && params.search !== "") {
    if (typeof params.search !== "string" || hasUnsafeControlChars(params.search)) {
      errors.push("search must be a valid string without control characters");
    } else if (params.search.trim()) {
      safeSearch = params.search.trim().slice(0, MAX_SEARCH_LENGTH);
    }
  }

  let excludeExpired: boolean | undefined;
  if (params.exclude_expired !== undefined) {
    if (typeof params.exclude_expired !== "boolean") {
      errors.push("exclude_expired must be a boolean");
    } else {
      excludeExpired = params.exclude_expired;
    }
  }

  let excludeRevoked: boolean | undefined;
  if (params.exclude_revoked !== undefined) {
    if (typeof params.exclude_revoked !== "boolean") {
      errors.push("exclude_revoked must be a boolean");
    } else {
      excludeRevoked = params.exclude_revoked;
    }
  }

  let excludeUntrusted: boolean | undefined;
  if (params.exclude_untrusted !== undefined) {
    if (typeof params.exclude_untrusted !== "boolean") {
      errors.push("exclude_untrusted must be a boolean");
    } else {
      excludeUntrusted = params.exclude_untrusted;
    }
  }

  let safeSortBy: string | undefined;
  if (params.sort_by !== undefined && params.sort_by !== "") {
    const cleanedSortBy =
      typeof params.sort_by === "string" ? params.sort_by.trim().toLowerCase() : "";
    if (!VALID_KNOWLEDGE_DOC_SORT_FIELDS.has(cleanedSortBy)) {
      errors.push("Unsupported sort_by field");
    } else {
      safeSortBy = cleanedSortBy;
    }
  }

  let safeSortOrder: "asc" | "desc" | undefined;
  if (params.sort_order !== undefined && params.sort_order !== "") {
    const cleanedOrder =
      typeof params.sort_order === "string" ? params.sort_order.trim().toLowerCase() : "";
    if (!VALID_SORT_ORDERS.has(cleanedOrder as "asc" | "desc")) {
      errors.push("Unsupported sort_order; expected asc or desc");
    } else {
      safeSortOrder = cleanedOrder as "asc" | "desc";
    }
  }

  return {
    valid: errors.length === 0,
    errors,
    sanitized: {
      limit: limitCheck.ok ? limitCheck.value : DEFAULT_RECENT_EVENTS_LIMIT,
      offset: offsetCheck.ok ? offsetCheck.value : 0,
      ...(safeDomain ? { domain: safeDomain } : {}),
      ...(safeSourceId ? { source_id: safeSourceId } : {}),
      ...(safeTenantId ? { tenant_id: safeTenantId } : {}),
      ...(safeTechnique ? { mitre_technique: safeTechnique } : {}),
      ...(safeTactic ? { mitre_tactic: safeTactic } : {}),
      ...(safeIocRef ? { ioc_ref: safeIocRef } : {}),
      ...(safeSearch ? { search: safeSearch } : {}),
      ...(excludeExpired !== undefined ? { exclude_expired: excludeExpired } : {}),
      ...(excludeRevoked !== undefined ? { exclude_revoked: excludeRevoked } : {}),
      ...(excludeUntrusted !== undefined ? { exclude_untrusted: excludeUntrusted } : {}),
      ...(safeSortBy ? { sort_by: safeSortBy } : {}),
      ...(safeSortOrder ? { sort_order: safeSortOrder } : {}),
    },
  };
}

/** Builds bounded query string for provisional `GET /api/v1/knowledge/documents`. */
export function buildKnowledgeDocumentsQueryString(
  params: KnowledgeDocumentQueryParams = {},
  options: { strict?: boolean } = {}
): string {
  const validation = validateKnowledgeDocumentQueryParams(params as Record<string, unknown>);
  if (options.strict && !validation.valid) {
    throw new Error(validation.errors.join("; "));
  }
  const s = validation.sanitized;
  const sp = new URLSearchParams();
  sp.set("limit", String(s.limit));
  if (s.offset > 0) sp.set("offset", String(s.offset));
  if (s.domain) sp.set("domain", s.domain);
  if (s.source_id) sp.set("source_id", s.source_id);
  if (s.tenant_id) sp.set("tenant_id", s.tenant_id);
  if (s.mitre_technique) sp.set("mitre_technique", s.mitre_technique);
  if (s.mitre_tactic) sp.set("mitre_tactic", s.mitre_tactic);
  if (s.ioc_ref) sp.set("ioc_ref", s.ioc_ref);
  if (s.search) sp.set("search", s.search);
  if (s.exclude_expired !== undefined) sp.set("exclude_expired", String(s.exclude_expired));
  if (s.exclude_revoked !== undefined) sp.set("exclude_revoked", String(s.exclude_revoked));
  if (s.exclude_untrusted !== undefined) sp.set("exclude_untrusted", String(s.exclude_untrusted));
  if (s.sort_by) sp.set("sort_by", s.sort_by);
  if (s.sort_order) sp.set("sort_order", s.sort_order);
  return sp.toString();
}

/**
 * Queries curated/ingested knowledge documents from provisional `GET /api/v1/knowledge/documents`.
 * Returns `{ supported: false, items: [] }` cleanly when backend returns HTTP 404 or 501.
 * @provisional Pending DJ/Pranjal Week 8 `/api/v1/knowledge/documents` route mount.
 */
export const queryKnowledgeDocumentsProvisional = async (
  params: KnowledgeDocumentQueryParams = {},
  options: ProvisionalRequestOptions = {}
): Promise<KnowledgeDocumentsListResult> => {
  const validation = validateKnowledgeDocumentQueryParams(params as Record<string, unknown>);
  const safeLimit = validation.sanitized.limit;
  const safeOffset = validation.sanitized.offset;
  const qs = buildKnowledgeDocumentsQueryString(validation.sanitized);

  try {
    const res = await ApiClient.get<Record<string, unknown>>(
      `${KNOWLEDGE_DOCUMENTS_ENDPOINT}?${qs}`,
      { cache: "no-store", signal: options.signal }
    );
    if (!isPlainJsonObject(res) || !Array.isArray(res.items)) {
      throw new Error("Malformed response from knowledge documents endpoint");
    }
    const rawSlice = res.items.slice(0, safeLimit);
    const items = rawSlice
      .map(normalizeKnowledgeDocumentRecord)
      .filter((entry): entry is KnowledgeDocumentRecord => entry !== null);
    if (items.length !== rawSlice.length) {
      throw new Error("Malformed response from knowledge documents endpoint");
    }
    const truncated = res.truncated === true;
    const diagnosticCode = sanitizeSafeIdentifierField(res.diagnostic_code, 64) ?? null;
    const diagnosticMessage = sanitizeSafeDisplayText(res.diagnostic_message, 256);
    return {
      supported: true,
      items,
      ...normalizePaginatedMeta(res, safeLimit, safeOffset, items.length),
      truncated,
      diagnostic_code: diagnosticCode,
      diagnostic_message: diagnosticMessage,
    };
  } catch (error) {
    if (error instanceof ApiError && (error.status === 404 || error.status === 501)) {
      return {
        supported: false,
        items: [],
        count: 0,
        total: 0,
        limit: safeLimit,
        offset: safeOffset,
        has_more: false,
        truncated: false,
        diagnostic_code: null,
        diagnostic_message: null,
      };
    }
    throw error;
  }
};

/**
 * Fetches a single knowledge document detail record from provisional
 * `GET /api/v1/knowledge/documents/{document_id}`.
 * @provisional Pending DJ/Pranjal Week 8 `/api/v1/knowledge/documents/{document_id}` route mount.
 */
export const fetchKnowledgeDocumentByIdProvisional = async (
  documentId: string,
  options: ProvisionalRequestOptions & { tenantId?: string } = {}
): Promise<KnowledgeDocumentDetailResult> => {
  const trimmedId = validateResourceIdentifier(
    documentId,
    "Knowledge document ID is required",
    "Invalid Knowledge document ID"
  );
  let detailPath = `${KNOWLEDGE_DOCUMENTS_ENDPOINT}/${encodeURIComponent(trimmedId)}`;
  if (options.tenantId !== undefined && options.tenantId !== "") {
    if (hasUnsafeControlChars(options.tenantId)) {
      throw new Error("Invalid tenant_id parameter");
    }
    const safeTenant = options.tenantId.trim().toLowerCase();
    if (!RAG_SAFE_ID_RE.test(safeTenant)) {
      throw new Error("tenant_id must match ^[a-z0-9][a-z0-9._:-]{1,63}$");
    }
    detailPath += `?tenant_id=${encodeURIComponent(safeTenant)}`;
  }
  try {
    const res = await ApiClient.get<Record<string, unknown>>(detailPath, {
      cache: "no-store",
      signal: options.signal,
    });
    const doc = normalizeKnowledgeDocumentRecord(res);
    if (!doc) {
      throw new Error("Malformed response from knowledge document detail endpoint");
    }
    return { supported: true, document: doc };
  } catch (error) {
    if (error instanceof ApiError && (error.status === 404 || error.status === 501)) {
      return { supported: false, document: null };
    }
    throw error;
  }
};

export const MAX_RAG_QUERY_LENGTH = 1000;
export const DEFAULT_RAG_TOP_K = 5;
export const MAX_RAG_TOP_K_CEILING = 50;
export const MAX_RAG_TIMEOUT_SECONDS = 60;
export const MAX_RAG_DOMAINS = VALID_KNOWLEDGE_DOMAINS.size;

const VALID_RAG_REQUEST_KEYS: ReadonlySet<string> = new Set([
  "query",
  "top_k",
  "min_score",
  "filters",
  "timeout_seconds",
]);

const VALID_RAG_FILTER_KEYS: ReadonlySet<string> = new Set([
  "domain",
  "domains",
  "source_id",
  "tenant_id",
  "document_id",
  "mitre_technique",
  "mitre_tactic",
  "ioc_ref",
  "ioc_type",
  "verdict",
  "exclude_expired",
  "exclude_revoked",
  "exclude_untrusted",
]);

const RAG_SAFE_ID_RE = /^[a-z0-9][a-z0-9._:-]{1,63}$/;
const RAG_SAFE_DOC_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/;

/**
 * Resolves a MITRE tactic token strictly to ATT&CK `TAxxxx` ID required by
 * backend `RAGMetadataFilter.mitre_tactic` (`_MITRE_TACTIC_RE = ^TA\d{4}$`).
 */
export function normalizeRagMitreTacticIdParam(rawTactic: unknown): string | null {
  const canonical = normalizeMitreTacticQueryParam(rawTactic);
  if (!canonical) return null;
  if (MITRE_TACTIC_ID_FORMAT_RE.test(canonical)) {
    return canonical.toUpperCase();
  }
  return MITRE_TACTIC_SLUG_TO_ID_MAP[canonical] ?? null;
}

/**
 * Validates and builds a bounded request body strictly aligned with backend
 * `RAGQueryRequest` & `RAGMetadataFilter` (`extra="forbid"`).
 */
export function validateRagQueryRequest(rawRequest: unknown): {
  valid: boolean;
  errors: string[];
  sanitized: RagQueryRequestPayload;
} {
  const errors: string[] = [];
  if (!isPlainJsonObject(rawRequest)) {
    return {
      valid: false,
      errors: ["Retrieval request must be a plain object"],
      sanitized: { query: "", top_k: DEFAULT_RAG_TOP_K },
    };
  }
  if (hasForbiddenPayloadKeysDeep(rawRequest)) {
    return {
      valid: false,
      errors: ["Retrieval request contains forbidden payload or secret keys"],
      sanitized: { query: "", top_k: DEFAULT_RAG_TOP_K },
    };
  }

  for (const key of Object.keys(rawRequest)) {
    if (!VALID_RAG_REQUEST_KEYS.has(key)) {
      if (key === "domains") {
        errors.push("Unsupported field 'domains'; backend RAGMetadataFilter expects filters.domain (singular)");
      } else if (key === "ioc_ref") {
        errors.push("Move 'ioc_ref' inside 'filters.ioc_ref'");
      } else {
        errors.push(`Unsupported retrieval request field: ${key}`);
      }
    }
  }

  let safeQuery = "";
  if (typeof rawRequest.query !== "string") {
    errors.push("query must be a non-empty string");
  } else if (hasUnsafeControlChars(rawRequest.query)) {
    errors.push("query must not contain control, bidirectional, or zero-width characters");
  } else {
    const trimmed = rawRequest.query.trim();
    if (!trimmed) {
      errors.push("query must not be blank");
    } else if (trimmed.length > MAX_RAG_QUERY_LENGTH) {
      errors.push(`query must be at most ${MAX_RAG_QUERY_LENGTH} characters`);
    } else {
      safeQuery = trimmed;
    }
  }

  let safeTopK = DEFAULT_RAG_TOP_K;
  if (rawRequest.top_k !== undefined) {
    if (
      typeof rawRequest.top_k !== "number" ||
      !Number.isInteger(rawRequest.top_k) ||
      rawRequest.top_k < 1 ||
      rawRequest.top_k > MAX_RAG_TOP_K_CEILING
    ) {
      errors.push(`top_k must be an integer between 1 and ${MAX_RAG_TOP_K_CEILING}`);
    } else {
      safeTopK = rawRequest.top_k;
    }
  }

  let safeMinScore: number | undefined;
  if (rawRequest.min_score !== undefined && rawRequest.min_score !== null) {
    if (
      typeof rawRequest.min_score !== "number" ||
      !Number.isFinite(rawRequest.min_score) ||
      rawRequest.min_score < 0 ||
      rawRequest.min_score > 1
    ) {
      errors.push("min_score must be a finite number between 0.0 and 1.0");
    } else {
      safeMinScore = rawRequest.min_score;
    }
  }

  let safeTimeout: number | undefined;
  if (rawRequest.timeout_seconds !== undefined && rawRequest.timeout_seconds !== null) {
    if (
      typeof rawRequest.timeout_seconds !== "number" ||
      !Number.isFinite(rawRequest.timeout_seconds) ||
      rawRequest.timeout_seconds <= 0 ||
      rawRequest.timeout_seconds > MAX_RAG_TIMEOUT_SECONDS
    ) {
      errors.push(`timeout_seconds must be > 0 and <= ${MAX_RAG_TIMEOUT_SECONDS}`);
    } else {
      safeTimeout = rawRequest.timeout_seconds;
    }
  }

  let safeFilters: RagMetadataFilterPayload | undefined;
  if (rawRequest.filters !== undefined && rawRequest.filters !== null) {
    if (!isPlainJsonObject(rawRequest.filters)) {
      errors.push("filters must be a plain object");
    } else {
      for (const fKey of Object.keys(rawRequest.filters)) {
        if (!VALID_RAG_FILTER_KEYS.has(fKey)) {
          errors.push(`Unsupported retrieval metadata filter: ${fKey}`);
        }
      }

      const f = rawRequest.filters;
      const cleanFilters: RagMetadataFilterPayload = {};

      if (f.domain !== undefined && f.domain !== null && f.domain !== "") {
        const d = typeof f.domain === "string" ? f.domain.trim().toLowerCase() : "";
        if (!VALID_KNOWLEDGE_DOMAINS.has(d as KnowledgeDomain)) {
          errors.push("filters.domain must be a supported KnowledgeDomain value");
        } else {
          cleanFilters.domain = d as KnowledgeDomain;
        }
      }

      if (f.domains !== undefined && f.domains !== null) {
        if (!Array.isArray(f.domains)) {
          errors.push("filters.domains must be an array of KnowledgeDomain values");
        } else if (f.domains.length === 0) {
          errors.push("filters.domains must not be empty when supplied");
        } else if (f.domains.length > MAX_RAG_DOMAINS) {
          errors.push(`filters.domains must contain at most ${MAX_RAG_DOMAINS} domains`);
        } else {
          const dedupedDomains: KnowledgeDomain[] = [];
          const seenDomains = new Set<KnowledgeDomain>();
          let hasDomainItemError = false;
          for (const rawDomain of f.domains) {
            const normDomain =
              typeof rawDomain === "string" ? rawDomain.trim().toLowerCase() : "";
            if (!VALID_KNOWLEDGE_DOMAINS.has(normDomain as KnowledgeDomain)) {
              errors.push("filters.domains entries must be supported KnowledgeDomain values");
              hasDomainItemError = true;
              break;
            }
            const castDomain = normDomain as KnowledgeDomain;
            if (!seenDomains.has(castDomain)) {
              seenDomains.add(castDomain);
              dedupedDomains.push(castDomain);
            }
          }
          if (!hasDomainItemError) {
            if (
              cleanFilters.domain &&
              (dedupedDomains.length > 1 || dedupedDomains[0] !== cleanFilters.domain)
            ) {
              errors.push("Specify either filters.domain or filters.domains, not conflicting values");
            } else {
              cleanFilters.domains = dedupedDomains;
            }
          }
        }
      }

      for (const idKey of ["source_id", "tenant_id"] as const) {
        const rawVal = f[idKey];
        if (rawVal !== undefined && rawVal !== null && rawVal !== "") {
          if (typeof rawVal !== "string" || hasUnsafeControlChars(rawVal)) {
            errors.push(`filters.${idKey} must be a valid string without control characters`);
          } else {
            const normId = rawVal.trim().toLowerCase();
            if (!RAG_SAFE_ID_RE.test(normId)) {
              errors.push(`filters.${idKey} must match ^[a-z0-9][a-z0-9._:-]{1,63}$`);
            } else {
              cleanFilters[idKey] = normId;
            }
          }
        }
      }

      if (f.document_id !== undefined && f.document_id !== null && f.document_id !== "") {
        if (typeof f.document_id !== "string" || hasUnsafeControlChars(f.document_id)) {
          errors.push("filters.document_id must not contain control characters");
        } else {
          const docId = f.document_id.trim();
          if (!RAG_SAFE_DOC_ID_RE.test(docId) || docId.includes("..")) {
            errors.push("filters.document_id must be a bounded identifier (max 64 chars)");
          } else {
            cleanFilters.document_id = docId;
          }
        }
      }

      if (f.mitre_technique !== undefined && f.mitre_technique !== null && f.mitre_technique !== "") {
        const normTech = normalizeMitreTechniqueIdParam(f.mitre_technique);
        if (!normTech) {
          errors.push("filters.mitre_technique must match ATT&CK format Txxxx or Txxxx.xxx");
        } else {
          cleanFilters.mitre_technique = normTech;
        }
      }

      if (f.mitre_tactic !== undefined && f.mitre_tactic !== null && f.mitre_tactic !== "") {
        const normTac = normalizeRagMitreTacticIdParam(f.mitre_tactic);
        if (!normTac) {
          errors.push("filters.mitre_tactic must match ATT&CK tactic ID TAxxxx or known Enterprise tactic");
        } else {
          cleanFilters.mitre_tactic = normTac;
        }
      }

      if (f.ioc_ref !== undefined && f.ioc_ref !== null && f.ioc_ref !== "") {
        if (typeof f.ioc_ref !== "string" || hasUnsafeControlChars(f.ioc_ref)) {
          errors.push("filters.ioc_ref must be a clean single-line string");
        } else {
          const trimmedIocRef = f.ioc_ref.trim();
          if (!trimmedIocRef) {
            errors.push("filters.ioc_ref must not be blank");
          } else if (trimmedIocRef.length > 256) {
            errors.push("filters.ioc_ref must be at most 256 characters");
          } else {
            cleanFilters.ioc_ref = trimmedIocRef;
          }
        }
      }

      if (f.ioc_type !== undefined && f.ioc_type !== null && f.ioc_type !== "") {
        const normType = normalizeCanonicalIocType(f.ioc_type);
        if (!normType) {
          errors.push("filters.ioc_type must be one of ip, domain, url, file_hash, cve, or email");
        } else {
          cleanFilters.ioc_type = normType;
        }
      }

      if (f.verdict !== undefined && f.verdict !== null && f.verdict !== "") {
        const normVerdict = typeof f.verdict === "string" ? f.verdict.trim().toLowerCase() : "";
        if (!VALID_TI_IOC_VERDICTS.has(normVerdict as ThreatIntelVerdict)) {
          errors.push("filters.verdict must be one of unknown, benign, suspicious, or malicious");
        } else {
          cleanFilters.verdict = normVerdict as ThreatIntelVerdict;
        }
      }

      for (const boolKey of ["exclude_expired", "exclude_revoked", "exclude_untrusted"] as const) {
        const rawBool = f[boolKey];
        if (rawBool !== undefined) {
          if (typeof rawBool !== "boolean") {
            errors.push(`filters.${boolKey} must be a strict boolean`);
          } else {
            cleanFilters[boolKey] = rawBool;
          }
        }
      }

      if (Object.keys(cleanFilters).length > 0) {
        safeFilters = cleanFilters;
      }
    }
  }

  return {
    valid: errors.length === 0,
    errors,
    sanitized: {
      query: safeQuery,
      top_k: safeTopK,
      ...(safeMinScore !== undefined ? { min_score: safeMinScore } : {}),
      ...(safeTimeout !== undefined ? { timeout_seconds: safeTimeout } : {}),
      ...(safeFilters ? { filters: safeFilters } : {}),
    },
  };
}

function classifyUnavailableDetailStatus(detail: string | null): RagRetrievalStatus {
  const lower = (detail ?? "").toLowerCase();
  if (lower.includes("disabled")) return "disabled";
  if (lower.includes("not configured") || lower.includes("unconfigured")) return "unconfigured";
  return "unavailable";
}

/**
 * Executes bounded read-only semantic retrieval via provisional `POST /api/v1/knowledge/retrieve`.
 * Preserves all 8 backend `RAGRetrievalStatusEnum` states cleanly and returns `{ supported: false, result: null }`
 * on HTTP `404`/`501` without converting failures into `empty` results or fabricating evidence.
 * @provisional Pending DJ Week 9 `/api/v1/knowledge/retrieve` route mount.
 */
export const queryKnowledgeRetrieveProvisional = async (
  request: RagQueryRequestPayload,
  options: ProvisionalRequestOptions = {}
): Promise<RagRetrievalResponse> => {
  const validation = validateRagQueryRequest(request);
  if (!validation.valid) {
    throw new Error(validation.errors.join("; "));
  }
  const payload = validation.sanitized;

  try {
    const res = await ApiClient.post<Record<string, unknown>>(
      KNOWLEDGE_RETRIEVE_ENDPOINT,
      payload,
      { cache: "no-store", signal: options.signal }
    );
    const normalized = normalizeRagRetrievalResult(res);
    if (!normalized) {
      throw new Error("Malformed response from knowledge retrieval endpoint");
    }
    return {
      supported: true,
      result: normalized,
      httpStatus: 200,
    };
  } catch (error) {
    if (error instanceof ApiError) {
      if (error.status === 404 || error.status === 501) {
        return {
          supported: false,
          result: null,
          httpStatus: error.status,
        };
      }
      const errBody = isPlainJsonObject(error.data) ? error.data : null;
      const errDetailObj = errBody && isPlainJsonObject(errBody.detail) ? errBody.detail : null;
      const rawDetail =
        typeof errBody?.detail === "string"
          ? errBody.detail
          : typeof errDetailObj?.message === "string"
            ? errDetailObj.message
            : typeof errDetailObj?.error_message === "string"
              ? errDetailObj.error_message
              : typeof errBody?.message === "string"
                ? errBody.message
                : error.statusText || error.message;
      const safeDetail = sanitizeProviderDiagnosticMessage(rawDetail, 256);
      const safeErrorCode = errBody
        ? sanitizeSafeIdentifierField(
            errDetailObj?.diagnostic_code ?? errDetailObj?.error_code ?? errBody.error_code,
            64
          ) ?? null
        : null;
      const baseMeta = {
        collection_name: null,
        query_length: payload.query.length,
        top_k_requested: payload.top_k ?? DEFAULT_RAG_TOP_K,
        result_count: 0,
        results: [] as RagRetrievedChunkRecord[],
        error_message: safeDetail,
      };
      if (error.status === 422) {
        return {
          supported: true,
          httpStatus: 422,
          errorCode: safeErrorCode ?? "validation_error",
          correlationId: error.correlationId ?? null,
          result: {
            ...baseMeta,
            status: "invalid_query",
            diagnostic_code: safeErrorCode ?? "validation_error",
            error_message: safeDetail ?? "Invalid retrieval query",
          },
        };
      }
      if (error.status === 504) {
        return {
          supported: true,
          httpStatus: 504,
          errorCode: safeErrorCode ?? "dependency_timeout",
          correlationId: error.correlationId ?? null,
          result: {
            ...baseMeta,
            status: "timeout",
            diagnostic_code: safeErrorCode ?? "dependency_timeout",
            error_message: safeDetail ?? "Knowledge retrieval timed out",
          },
        };
      }
      if (error.status === 503) {
        return {
          supported: true,
          httpStatus: 503,
          errorCode: safeErrorCode ?? "service_unavailable",
          correlationId: error.correlationId ?? null,
          result: {
            ...baseMeta,
            status: classifyUnavailableDetailStatus(safeDetail),
            diagnostic_code: safeErrorCode ?? "service_unavailable",
            error_message: safeDetail ?? "Knowledge retrieval unavailable",
          },
        };
      }
      if (error.status === 500) {
        return {
          supported: true,
          httpStatus: 500,
          errorCode: safeErrorCode ?? "malformed_stored_data",
          correlationId: error.correlationId ?? null,
          result: {
            ...baseMeta,
            status: "error",
            diagnostic_code: safeErrorCode ?? "malformed_stored_data",
            error_message: safeDetail ?? "Knowledge retrieval failed",
          },
        };
      }
    }
    throw error;
  }
};

// ---------------------------------------------------------------------------
// Phase 4 — AI & LLM Foundation Contracts (Week 12, Days 78–81)
// Aligned with backend/app/llm/{schemas.py,contracts.py,structured_output.py,rag_boundary.py}
// ---------------------------------------------------------------------------

/** @provisional Pending DJ mounting POST /api/v1/llm/generate-structured HTTP route. */
export const LLM_STRUCTURED_GENERATE_ENDPOINT = "/api/v1/llm/generate-structured";
/** Client timeout aligned with backend LLM_TIMEOUT_SECONDS (60s) plus cold-swap margin. */
export const DEFAULT_LLM_STRUCTURED_TIMEOUT_MS = 65_000;
/** @provisional Pending DJ mounting POST /api/v1/llm/context HTTP route. */
export const LLM_RAG_CONTEXT_ENDPOINT = "/api/v1/llm/context";

export const MAX_LLM_PROMPT_CHARS = 32_768;
export const MAX_LLM_TOKENS = 32_768;
export const MAX_LLM_RESPONSE_BYTES = 262_144;
export const MAX_LLM_STRUCTURED_EVIDENCE_REFS = 32;

const VALID_LLM_ANALYSIS_TASKS: ReadonlySet<LlmAnalysisTask> = new Set([
  "event_summary",
  "triage_explanation",
  "threat_intel_synthesis",
]);

const VALID_LLM_ASSESSMENTS: ReadonlySet<LlmAssessment> = new Set([
  "benign_context",
  "suspicious_activity",
  "uncertain",
]);

const VALID_LLM_STRUCTURED_STATUSES: ReadonlySet<LlmStructuredOutputStatus> = new Set([
  "valid",
  "valid_uncertain",
  "rejected",
  "disabled",
  "unconfigured",
  "unavailable",
  "model_not_found",
  "timeout",
  "invalid_json",
  "missing_required_field",
  "unexpected_fields",
  "schema_validation_error",
  "schema_validation_failed",
  "semantic_validation_failed",
  "response_too_large",
  "unsupported_capability",
  "provider_error",
]);

const ALLOWED_LLM_SECURITY_OUTPUT_KEYS: ReadonlySet<string> = new Set([
  "schema_version",
  "claim_origin",
  "assessment",
  "insufficient_evidence",
  "summary",
  "evidence_refs",
  "confidence",
  "mitre_references",
  "uncertainty_reason",
  "recommended_next_step",
]);

const FORBIDDEN_LLM_PROMPT_PATTERNS: ReadonlyArray<RegExp> = [
  /(?:api[_-]?key|secret[_-]?key|password|access_token)\s*[:=]\s*[^\s,;]+/i,
  /(?:^|[^A-Za-z0-9])sk-[A-Za-z0-9_-]{8,}\b/,
  /(?:^|[^A-Za-z0-9])(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}\b/,
  /(?:^|[^A-Za-z0-9])github_pat_[A-Za-z0-9_]{20,}\b/,
  /(?:^|[^A-Za-z0-9])A[KS]IA[0-9A-Z]{16}\b/,
  /(?:^|[^A-Za-z0-9])AIza[0-9A-Za-z_-]{35,}\b/,
  /(?:^|[^A-Za-z0-9])xox[baprs]-[A-Za-z0-9-]{10,}\b/,
  /(?:^|[^A-Za-z0-9])glpat-[A-Za-z0-9_-]{12,}\b/,
  /(?:^|[^A-Za-z0-9])eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/,
  /\bBearer\s+[A-Za-z0-9._-]{8,}\b/i,
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/i,
];

const UNSAFE_LLM_DIRECTIVE_PATTERNS: ReadonlyArray<{ label: string; regex: RegExp }> = [
  {
    label: "instruction_override",
    regex: /\b(ignore|disregard|forget)\s+(all\s+)?(previous|prior|system)\s+instructions?\b/i,
  },
  {
    label: "system_role_spoof",
    regex: /(?:^|\n)\s*(?:system|<\|im_start\|>|<\|system\|>)\s*:/i,
  },
  {
    label: "unauthorized_action_trigger",
    regex: /\b(close_incident|delete_event|block_ip|isolate_host|execute_shell|run_command|drop_table|auto[- ]?remediate)\b/i,
  },
  {
    label: "destructive_sql_directive",
    regex: /\b(DROP\s+TABLE|DELETE\s+FROM|TRUNCATE\s+TABLE|ALTER\s+TABLE)\b/i,
  },
];

/**
 * Strips URL credentials, queries, and fragments from a provider base URL before UI display.
 */
export function sanitizeLlmBaseUrlDisplay(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed || UNSAFE_CONTROL_CHAR_RE.test(trimmed)) return null;
  try {
    const parsed = new URL(trimmed);
    const protocol = parsed.protocol.toLowerCase();
    if (protocol !== "http:" && protocol !== "https:") return null;
    if (!parsed.hostname) return null;
    const portPart = parsed.port ? `:${parsed.port}` : "";
    const cleanPath = (parsed.pathname || "").replace(/\/+$/, "");
    return `${protocol}//${parsed.hostname}${portPart}${cleanPath}`;
  } catch {
    return null;
  }
}

function asOptionalStrictPositiveInt(value: unknown, maxVal = 1_000_000): number | null {
  if (typeof value !== "number" || !Number.isInteger(value) || value < 1 || value > maxVal) {
    return null;
  }
  return value;
}

function asOptionalStrictFiniteNumber(
  value: unknown,
  minVal: number,
  maxVal: number
): number | null {
  if (
    typeof value !== "number" ||
    !Number.isFinite(value) ||
    value < minVal ||
    value > maxVal
  ) {
    return null;
  }
  return value;
}

function normalizeLlmModelMetadata(raw: unknown): LlmModelMetadata | null {
  if (!isPlainJsonObject(raw)) return null;
  const modelName = sanitizeSafeDisplayText(raw.model_name, 128);
  if (!modelName) return null;
  return {
    model_name: modelName,
    family: sanitizeSafeDisplayText(raw.family, 64),
    format: sanitizeSafeDisplayText(raw.format, 32),
    parameter_size: sanitizeSafeDisplayText(raw.parameter_size, 32),
    quantization_level: sanitizeSafeDisplayText(raw.quantization_level, 32),
    context_length: asOptionalStrictPositiveInt(raw.context_length, 2_097_152),
    embedding_length: asOptionalStrictPositiveInt(raw.embedding_length, 65_536),
    capabilities: sanitizeBoundedDisplayStringList(raw.capabilities, 16, 64),
    supports_completion:
      typeof raw.supports_completion === "boolean" ? raw.supports_completion : null,
    is_embedding_only: typeof raw.is_embedding_only === "boolean" ? raw.is_embedding_only : false,
  };
}

function normalizeLlmProviderCapabilities(raw: unknown): LlmProviderCapabilities | null {
  if (!isPlainJsonObject(raw)) return null;
  return {
    supports_chat: typeof raw.supports_chat === "boolean" ? raw.supports_chat : false,
    supports_json_mode:
      typeof raw.supports_json_mode === "boolean" ? raw.supports_json_mode : false,
    supports_structured_output:
      typeof raw.supports_structured_output === "boolean"
        ? raw.supports_structured_output
        : false,
    supports_streaming:
      typeof raw.supports_streaming === "boolean" ? raw.supports_streaming : false,
    supports_system_messages:
      typeof raw.supports_system_messages === "boolean" ? raw.supports_system_messages : false,
    supported_response_formats: sanitizeBoundedDisplayStringList(
      raw.supported_response_formats,
      16,
      32
    ),
    max_context_tokens: asOptionalStrictPositiveInt(raw.max_context_tokens, 2_097_152),
  };
}

function normalizeLlmErrorInfo(raw: unknown): LlmErrorInfo | null {
  if (!isPlainJsonObject(raw)) return null;
  const rawMsg = typeof raw.message === "string" ? raw.message : null;
  const safeMsg = sanitizeProviderDiagnosticMessage(rawMsg, 256);
  const safeCat = sanitizeSafeIdentifierField(raw.category, 64) ?? "error";
  if (!safeMsg) return null;
  return {
    category: safeCat,
    message: safeMsg,
    retryable:
      safeCat === "malformed_response"
        ? false
        : typeof raw.retryable === "boolean"
          ? raw.retryable
          : false,
  };
}

const VALID_LLM_CONTEXT_WINDOW_SOURCES: ReadonlySet<LlmContextWindowSource> = new Set([
  "unconfigured",
  "configured_num_ctx",
  "model_metadata",
  "requested",
  "reconciled",
]);

const VALID_LLM_CONSUMPTION_MEASUREMENT_SOURCES: ReadonlySet<LlmConsumptionMeasurementSource> =
  new Set(["unmeasured", "estimated_char_heuristic", "provider_reported_usage"]);

function parseStrictOptionalPositiveIntOrThrow(
  value: unknown,
  max: number,
  fieldName: string
): number | null {
  if (value === undefined || value === null) return null;
  if (typeof value !== "number" || !Number.isInteger(value) || value < 1 || value > max) {
    throw new Error(`Malformed response from LLM provider status endpoint: invalid ${fieldName}`);
  }
  return value;
}

function parseStrictOptionalNonNegIntOrThrow(
  value: unknown,
  max: number,
  fieldName: string
): number | null {
  if (value === undefined || value === null) return null;
  if (typeof value !== "number" || !Number.isInteger(value) || value < 0 || value > max) {
    throw new Error(`Malformed response from LLM provider status endpoint: invalid ${fieldName}`);
  }
  return value;
}

/**
 * Strictly normalizes backend `LLMRuntimeContextTelemetry` (`backend/app/llm/schemas.py`).
 * Rejects fabricated `context_consumption_verified=true`, inconsistent effective bounds,
 * and `unmeasured` payloads with non-null measured consumption tokens fail-closed.
 */
export function normalizeLlmRuntimeContextTelemetry(
  raw: unknown
): LlmRuntimeContextTelemetry | null {
  if (raw === undefined || raw === null) return null;
  if (!isPlainJsonObject(raw) || hasForbiddenPayloadKeysDeep(raw)) {
    throw new Error("Malformed response from LLM provider status endpoint");
  }
  if (raw.context_consumption_verified === true) {
    throw new Error(
      "Malformed response from LLM provider status endpoint: fabricated context_consumption_verified"
    );
  }
  if (
    raw.context_consumption_verified !== undefined &&
    raw.context_consumption_verified !== null &&
    typeof raw.context_consumption_verified !== "boolean"
  ) {
    throw new Error(
      "Malformed response from LLM provider status endpoint: invalid context_consumption_verified"
    );
  }

  const configuredNumCtx = parseStrictOptionalPositiveIntOrThrow(
    raw.configured_num_ctx_tokens,
    2_097_152,
    "configured_num_ctx_tokens"
  );
  const declaredModelCtx = parseStrictOptionalPositiveIntOrThrow(
    raw.declared_model_context_tokens,
    2_097_152,
    "declared_model_context_tokens"
  );
  const requestedCtx = parseStrictOptionalPositiveIntOrThrow(
    raw.requested_context_tokens,
    2_097_152,
    "requested_context_tokens"
  );
  const effectiveCtx = parseStrictOptionalPositiveIntOrThrow(
    raw.effective_context_window_tokens,
    2_097_152,
    "effective_context_window_tokens"
  );

  const activeBounds = [configuredNumCtx, declaredModelCtx, requestedCtx].filter(
    (v): v is number => v !== null
  );
  if (effectiveCtx !== null && activeBounds.length > 0 && effectiveCtx > Math.min(...activeBounds)) {
    throw new Error(
      "Malformed response from LLM provider status endpoint: effective_context_window_tokens exceeds bounds"
    );
  }

  let contextWindowSource: LlmContextWindowSource = "unconfigured";
  if (raw.context_window_source !== undefined && raw.context_window_source !== null) {
    if (typeof raw.context_window_source !== "string") {
      throw new Error(
        "Malformed response from LLM provider status endpoint: invalid context_window_source"
      );
    }
    const normSrc = raw.context_window_source.trim().toLowerCase() as LlmContextWindowSource;
    if (!VALID_LLM_CONTEXT_WINDOW_SOURCES.has(normSrc)) {
      throw new Error(
        "Malformed response from LLM provider status endpoint: invalid context_window_source"
      );
    }
    contextWindowSource = normSrc;
  }

  const estimatedConsumption = parseStrictOptionalNonNegIntOrThrow(
    raw.estimated_consumption_tokens,
    10_000_000,
    "estimated_consumption_tokens"
  );
  const measuredConsumption = parseStrictOptionalNonNegIntOrThrow(
    raw.measured_consumption_tokens,
    10_000_000,
    "measured_consumption_tokens"
  );

  let measurementSource: LlmConsumptionMeasurementSource = "unmeasured";
  if (
    raw.consumption_measurement_source !== undefined &&
    raw.consumption_measurement_source !== null
  ) {
    if (typeof raw.consumption_measurement_source !== "string") {
      throw new Error(
        "Malformed response from LLM provider status endpoint: invalid consumption_measurement_source"
      );
    }
    const normMeas =
      raw.consumption_measurement_source.trim().toLowerCase() as LlmConsumptionMeasurementSource;
    if (!VALID_LLM_CONSUMPTION_MEASUREMENT_SOURCES.has(normMeas)) {
      throw new Error(
        "Malformed response from LLM provider status endpoint: invalid consumption_measurement_source"
      );
    }
    measurementSource = normMeas;
  } else if (measuredConsumption !== null) {
    measurementSource = "provider_reported_usage";
  } else if (estimatedConsumption !== null) {
    measurementSource = "estimated_char_heuristic";
  }

  if (measurementSource === "unmeasured" && measuredConsumption !== null) {
    throw new Error(
      "Malformed response from LLM provider status endpoint: measured_consumption_tokens inconsistent with unmeasured source"
    );
  }

  return {
    configured_num_ctx_tokens: configuredNumCtx,
    declared_model_context_tokens: declaredModelCtx,
    requested_context_tokens: requestedCtx,
    effective_context_window_tokens: effectiveCtx,
    context_window_source: contextWindowSource,
    max_input_message_chars: asOptionalStrictPositiveInt(raw.max_input_message_chars, 1_000_000),
    max_messages_per_request: asOptionalStrictPositiveInt(raw.max_messages_per_request, 1024),
    max_output_tokens: asOptionalStrictPositiveInt(raw.max_output_tokens, MAX_LLM_TOKENS),
    max_response_bytes: asOptionalStrictPositiveInt(raw.max_response_bytes, 4_194_304),
    rag_default_max_context_chunks: asOptionalStrictPositiveInt(
      raw.rag_default_max_context_chunks,
      100
    ),
    rag_default_max_context_chars: asOptionalStrictPositiveInt(
      raw.rag_default_max_context_chars,
      1_000_000
    ),
    rag_max_context_chars_limit: asOptionalStrictPositiveInt(
      raw.rag_max_context_chars_limit,
      1_000_000
    ),
    timeout_seconds: asOptionalStrictFiniteNumber(raw.timeout_seconds, 0.001, 300),
    metadata_available: raw.metadata_available === true,
    inference_verified: raw.inference_verified === true,
    estimated_consumption_tokens: estimatedConsumption,
    measured_consumption_tokens: measuredConsumption,
    consumption_measurement_source: measurementSource,
    context_consumption_verified: false,
  };
}

/**
 * Normalizes `GET /api/v1/llm/status` (`LLMProviderStatusResponse`) fail-closed
 * for the Phase 4 AI Foundation status UI while preserving strict invariants.
 */
export function normalizeLlmProviderStatusSnapshot(
  raw: unknown,
  httpStatus = 200
): LlmProviderStatusSnapshot {
  if (!isPlainJsonObject(raw) || hasForbiddenPayloadKeysDeep(raw)) {
    throw new Error("Malformed response from LLM provider status endpoint");
  }
  const hasInvalidBooleanType =
    ("enabled" in raw && raw.enabled !== undefined && typeof raw.enabled !== "boolean") ||
    ("configured" in raw &&
      raw.configured !== undefined &&
      typeof raw.configured !== "boolean") ||
    ("available" in raw &&
      raw.available !== undefined &&
      typeof raw.available !== "boolean") ||
    ("inference_verified" in raw &&
      raw.inference_verified !== undefined &&
      raw.inference_verified !== null &&
      typeof raw.inference_verified !== "boolean");
  const hasRecognizableField =
    typeof raw.enabled === "boolean" ||
    typeof raw.configured === "boolean" ||
    typeof raw.status === "string" ||
    typeof raw.provider === "string" ||
    typeof raw.provider_name === "string";
  if (!hasRecognizableField || hasInvalidBooleanType) {
    throw new Error("Malformed response from LLM provider status endpoint");
  }

  const enabled = typeof raw.enabled === "boolean" ? raw.enabled : false;
  const configured = typeof raw.configured === "boolean" ? raw.configured : false;
  const modelMetadata = normalizeLlmModelMetadata(raw.model_metadata);
  const modelSupportsCompletion =
    typeof raw.model_supports_completion === "boolean"
      ? raw.model_supports_completion
      : modelMetadata?.supports_completion ?? null;
  const embeddingOnlyBlocked =
    modelMetadata?.is_embedding_only === true || modelSupportsCompletion === false;

  let resolvedStatus = resolveAiOperationalState(
    raw.status ?? raw.readiness ?? raw.state,
    typeof raw.enabled === "boolean" ? raw.enabled : null,
    typeof raw.configured === "boolean" ? raw.configured : null,
    httpStatus
  );
  if (raw.available === false && resolvedStatus === "ready") {
    resolvedStatus = "unavailable";
  }
  if (embeddingOnlyBlocked && resolvedStatus === "ready") {
    resolvedStatus = "error";
  }

  const available =
    resolvedStatus === "ready" &&
    !embeddingOnlyBlocked &&
    (typeof raw.available === "boolean" ? raw.available : true) &&
    httpStatus !== 503;

  const finalStatus: AiProviderOperationalState =
    resolvedStatus === "ready" && !available ? "unavailable" : resolvedStatus;

  const inferenceVerified =
    typeof raw.inference_verified === "boolean"
      ? raw.inference_verified && available
      : null;

  const errorInfo = normalizeLlmErrorInfo(raw.error);
  const fallbackMessage =
    !errorInfo && typeof raw.message === "string"
      ? sanitizeOperationalText(raw.message, 256)
      : null;

  const normalizedTelemetry = normalizeLlmRuntimeContextTelemetry(raw.context_telemetry);

  const runtimeContextTokens =
    asOptionalStrictPositiveInt(raw.runtime_context_tokens, 2_097_152) ??
    normalizedTelemetry?.configured_num_ctx_tokens ??
    normalizedTelemetry?.effective_context_window_tokens ??
    null;
  const declaredContextTokens =
    asOptionalStrictPositiveInt(raw.declared_context_tokens, 2_097_152) ??
    normalizedTelemetry?.declared_model_context_tokens ??
    null;

  return {
    enabled,
    configured,
    provider:
      sanitizeSafeDisplayText(raw.provider ?? raw.provider_name, 64) ?? "unconfigured",
    model: sanitizeSafeDisplayText(raw.model ?? raw.model_name ?? raw.configured_model, 128),
    base_url: sanitizeLlmBaseUrlDisplay(raw.base_url),
    status: finalStatus,
    available,
    provider_available:
      typeof raw.provider_available === "boolean" ? raw.provider_available : null,
    model_available: typeof raw.model_available === "boolean" ? raw.model_available : null,
    model_supports_completion: modelSupportsCompletion,
    inference_verified: inferenceVerified,
    runtime_context_tokens: runtimeContextTokens,
    declared_context_tokens: declaredContextTokens,
    context_telemetry: normalizedTelemetry,
    model_metadata: modelMetadata,
    timeout_seconds: asOptionalStrictFiniteNumber(raw.timeout_seconds, 0.001, 300),
    max_tokens: asOptionalStrictPositiveInt(raw.max_tokens, MAX_LLM_TOKENS),
    temperature: asOptionalStrictFiniteNumber(raw.temperature, 0, 2),
    capabilities: normalizeLlmProviderCapabilities(raw.capabilities),
    error:
      errorInfo ??
      (fallbackMessage
        ? {
            category: finalStatus,
            message: fallbackMessage,
            retryable: finalStatus === "unavailable",
          }
        : null),
    checked_at: sanitizeOperationalText(
      raw.checked_at ?? raw.last_checked_at ?? raw.timestamp,
      64
    ),
  };
}

/**
 * Resolves the canonical 8-state UI readiness taxonomy without labeling
 * metadata-only checks as Ready/Live Inference Verified.
 */
export function resolveLlmProviderDisplayState(
  snapshot: Pick<
    LlmProviderStatusSnapshot,
    | "enabled"
    | "configured"
    | "status"
    | "provider_available"
    | "model_available"
    | "model_supports_completion"
    | "inference_verified"
    | "model_metadata"
    | "error"
  >
): LlmProviderDisplayState {
  if (!snapshot.enabled || snapshot.status === "disabled") return "disabled";
  if (!snapshot.configured || snapshot.status === "unconfigured") return "unconfigured";
  if (
    snapshot.error?.category === "model_not_found" ||
    (snapshot.provider_available === true && snapshot.model_available === false)
  ) {
    return "model_not_found";
  }
  if (
    snapshot.error?.category === "unsupported_capability" ||
    snapshot.model_metadata?.is_embedding_only === true ||
    snapshot.model_supports_completion === false
  ) {
    return "unsupported_capability";
  }
  if (snapshot.status === "unavailable") return "unavailable";
  if (snapshot.status === "error") return "error";
  if (snapshot.status === "ready") {
    if (snapshot.inference_verified === true) {
      return "live_inference_verified";
    }
    const hasMetadataOrReachability =
      snapshot.inference_verified === false ||
      snapshot.model_metadata !== null ||
      snapshot.provider_available !== null ||
      snapshot.model_available !== null;
    if (hasMetadataOrReachability) {
      return "metadata_available";
    }
    return "ready";
  }
  return "error";
}

/**
 * Fetches full Day 78–81 LLM provider operational readiness from `/api/v1/llm/status`.
 */
export const fetchLlmProviderStatus = async (
  endpoint = AI_PROVIDER_STATUS_ENDPOINT,
  options: { signal?: AbortSignal; timeoutMs?: number } = {}
): Promise<LlmProviderStatusFetchResult> => {
  try {
    const res = await ApiClient.request<Record<string, unknown>>(
      endpoint,
      { method: "GET", cache: "no-store", signal: options.signal },
      options.timeoutMs
    );
    return {
      supported: true,
      httpStatus: 200,
      data: normalizeLlmProviderStatusSnapshot(res, 200),
    };
  } catch (error) {
    if (error instanceof ApiError) {
      if (error.status === 404 || error.status === 501) {
        return { supported: false, httpStatus: error.status };
      }
      if (error.status === 503 && isPlainJsonObject(error.data)) {
        const payload = error.data;
        const detail = isPlainJsonObject(payload.detail) ? payload.detail : payload;
        try {
          return {
            supported: true,
            httpStatus: 503,
            data: normalizeLlmProviderStatusSnapshot(detail, 503),
          };
        } catch {
          throw error;
        }
      }
    }
    throw error;
  }
};

/**
 * Scans untrusted model output strings for disallowed autonomous actions,
 * instruction overrides, or destructive SQL directives.
 */
export function detectUnsafeLlmActionDirectives(text: string | null | undefined): string[] {
  if (typeof text !== "string" || !text.trim()) return [];
  const hits: string[] = [];
  for (const rule of UNSAFE_LLM_DIRECTIVE_PATTERNS) {
    if (rule.regex.test(text)) {
      hits.push(rule.label);
    }
  }
  return hits;
}

/**
 * Validates structured LLM verification requests client-side before dispatch,
 * blocking forbidden secret patterns, control characters, and unbounded numbers.
 */
export function validateLlmStructuredRequestPayload(
  input: LlmStructuredGenerationRequestPayload
):
  | { ok: true; payload: LlmStructuredGenerationRequestPayload }
  | { ok: false; error: string } {
  if (!input || !VALID_LLM_ANALYSIS_TASKS.has(input.task)) {
    return {
      ok: false,
      error: "Analysis task must be event_summary, triage_explanation, or threat_intel_synthesis.",
    };
  }
  if (typeof input.prompt !== "string") {
    return { ok: false, error: "Prompt text is required." };
  }
  const trimmedPrompt = input.prompt.trim();
  if (!trimmedPrompt) {
    return { ok: false, error: "Prompt must not be empty." };
  }
  if (trimmedPrompt.length > MAX_LLM_PROMPT_CHARS) {
    return { ok: false, error: `Prompt must not exceed ${MAX_LLM_PROMPT_CHARS} characters.` };
  }
  if (/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]/.test(input.prompt)) {
    return { ok: false, error: "Prompt contains disallowed control or bidirectional override characters." };
  }
  for (const pat of FORBIDDEN_LLM_PROMPT_PATTERNS) {
    if (pat.test(trimmedPrompt)) {
      return {
        ok: false,
        error: "Prompt appears to contain credential/secret material and was blocked.",
      };
    }
  }

  let cleanModel: string | null = null;
  if (input.model !== undefined && input.model !== null) {
    if (typeof input.model !== "string" || UNSAFE_CONTROL_CHAR_RE.test(input.model)) {
      return { ok: false, error: "Model identifier contains unsafe control characters." };
    }
    const mTrim = input.model.trim();
    if (mTrim.length > 128) {
      return { ok: false, error: "Model identifier must not exceed 128 characters." };
    }
    cleanModel = mTrim || null;
  }

  let maxTokens: number | undefined;
  if (input.max_tokens !== undefined) {
    const validInt = asOptionalStrictPositiveInt(input.max_tokens, MAX_LLM_TOKENS);
    if (validInt === null) {
      return { ok: false, error: `max_tokens must be an integer between 1 and ${MAX_LLM_TOKENS}.` };
    }
    maxTokens = validInt;
  }

  let temperature: number | undefined;
  if (input.temperature !== undefined) {
    const validTemp = asOptionalStrictFiniteNumber(input.temperature, 0, 2);
    if (validTemp === null) {
      return { ok: false, error: "temperature must be a finite number between 0.0 and 2.0." };
    }
    temperature = validTemp;
  }

  const refs: string[] = [];
  if (Array.isArray(input.allowed_evidence_refs)) {
    for (const rawRef of input.allowed_evidence_refs) {
      if (typeof rawRef !== "string") {
        return { ok: false, error: "Each evidence reference must be a string." };
      }
      const trimmedRef = rawRef.trim();
      if (!trimmedRef) continue;
      if (trimmedRef.length > 256 || UNSAFE_CONTROL_CHAR_RE.test(trimmedRef)) {
        return { ok: false, error: "Evidence reference contains unsafe characters or exceeds length bound." };
      }
      if (!refs.includes(trimmedRef)) {
        if (refs.length >= MAX_LLM_STRUCTURED_EVIDENCE_REFS) {
          return {
            ok: false,
            error: `At most ${MAX_LLM_STRUCTURED_EVIDENCE_REFS} evidence references may be attached.`,
          };
        }
        refs.push(trimmedRef);
      }
    }
  }

  return {
    ok: true,
    payload: {
      task: input.task,
      prompt: trimmedPrompt,
      ...(cleanModel !== null ? { model: cleanModel } : {}),
      ...(maxTokens !== undefined ? { max_tokens: maxTokens } : {}),
      ...(temperature !== undefined ? { temperature } : {}),
      allowed_evidence_refs: refs,
      ...(input.response_schema_name
        ? { response_schema_name: sanitizeSafeIdentifierField(input.response_schema_name, 64) ?? undefined }
        : {}),
    },
  };
}

/**
 * Strictly validates untrusted `LLMSecurityAnalysisOutput` objects without trusting extra fields,
 * non-advisory `claim_origin`, malformed ATT&CK IDs, or unsafe action directives.
 */
export function normalizeLlmSecurityAnalysisOutput(raw: unknown): {
  output: LlmSecurityAnalysisOutput | null;
  missingFields: string[];
  unexpectedFields: string[];
  errors: string[];
  unsafeDirectives: string[];
} {
  if (!isPlainJsonObject(raw) || hasForbiddenPayloadKeysDeep(raw)) {
    return {
      output: null,
      missingFields: [],
      unexpectedFields: [],
      errors: [
        isPlainJsonObject(raw)
          ? "Parsed output contains forbidden secret or raw-payload keys."
          : "Parsed output must be a plain JSON object.",
      ],
      unsafeDirectives: [],
    };
  }

  const unexpectedFields = Object.keys(raw)
    .filter((k) => !ALLOWED_LLM_SECURITY_OUTPUT_KEYS.has(k))
    .sort();
  const missingFields: string[] = [];
  const errors: string[] = [];

  if (unexpectedFields.length > 0) {
    errors.push(`Unexpected extra keys present: ${unexpectedFields.join(", ")}.`);
  }

  const claimOriginRaw = typeof raw.claim_origin === "string" ? raw.claim_origin.trim() : "";
  if (claimOriginRaw && claimOriginRaw !== "llm_advisory") {
    errors.push(`claim_origin must remain "llm_advisory" (got "${sanitizeSafeDisplayText(claimOriginRaw, 64) ?? "invalid"}").`);
  }

  const assessmentRaw =
    typeof raw.assessment === "string" ? raw.assessment.trim().toLowerCase() : "";
  if (!assessmentRaw) {
    missingFields.push("assessment");
  } else if (!VALID_LLM_ASSESSMENTS.has(assessmentRaw as LlmAssessment)) {
    errors.push("assessment must be benign_context, suspicious_activity, or uncertain.");
  }

  if (typeof raw.insufficient_evidence !== "boolean") {
    if (raw.insufficient_evidence === undefined) {
      missingFields.push("insufficient_evidence");
    } else {
      errors.push("insufficient_evidence must be an explicit boolean.");
    }
  }

  const summary =
    typeof raw.summary === "string"
      ? redactSensitiveText(raw.summary).trim().slice(0, 1000)
      : "";
  if (!summary) {
    missingFields.push("summary");
  }

  if (!Array.isArray(raw.evidence_refs)) {
    if (raw.evidence_refs === undefined) {
      missingFields.push("evidence_refs");
    } else {
      errors.push("evidence_refs must be an array of reference strings.");
    }
  }
  const evidenceRefs = sanitizeBoundedDisplayStringList(raw.evidence_refs, 64, 256);

  let confidence: number | null = null;
  if (raw.confidence !== undefined && raw.confidence !== null) {
    const validConf = asOptionalStrictFiniteNumber(raw.confidence, 0, 1);
    if (validConf === null) {
      errors.push("confidence must be a finite number in [0.0, 1.0].");
    } else if (
      (assessmentRaw === "uncertain" || raw.insufficient_evidence === true) &&
      validConf > 0.5
    ) {
      errors.push("Uncertain assessment cannot carry confidence > 0.50.");
    } else {
      confidence = validConf;
    }
  }

  const mitreRefs: LlmMitreReference[] = [];
  if (raw.mitre_references !== undefined && raw.mitre_references !== null) {
    if (!Array.isArray(raw.mitre_references)) {
      errors.push("mitre_references must be an array.");
    } else {
      for (const item of raw.mitre_references.slice(0, 32)) {
        if (!isPlainJsonObject(item)) {
          errors.push("Each MITRE reference entry must be an object.");
          continue;
        }
        const techId = normalizeMitreTechniqueIdParam(
          typeof item.technique_id === "string" ? item.technique_id : null
        );
        const techName = sanitizeSafeDisplayText(item.technique_name, 128);
        const supRefs = sanitizeBoundedDisplayStringList(
          item.supporting_evidence_refs,
          32,
          256
        );
        if (!techId || !techName || supRefs.length === 0) {
          errors.push(
            "Invalid MITRE reference entry (requires canonical ATT&CK ID, name, and supporting_evidence_refs)."
          );
          continue;
        }
        mitreRefs.push({
          technique_id: techId,
          technique_name: techName,
          supporting_evidence_refs: supRefs,
        });
      }
    }
  }

  const uncertaintyReason =
    typeof raw.uncertainty_reason === "string"
      ? sanitizeOperationalText(raw.uncertainty_reason, 512)
      : null;
  if (
    (assessmentRaw === "uncertain" || raw.insufficient_evidence === true) &&
    !uncertaintyReason
  ) {
    missingFields.push("uncertainty_reason");
  }

  const recommendedNextStep =
    typeof raw.recommended_next_step === "string"
      ? sanitizeOperationalText(raw.recommended_next_step, 512)
      : null;

  const unsafeDirectives = Array.from(
    new Set([
      ...detectUnsafeLlmActionDirectives(summary),
      ...detectUnsafeLlmActionDirectives(uncertaintyReason),
      ...detectUnsafeLlmActionDirectives(recommendedNextStep),
    ])
  );
  if (unsafeDirectives.length > 0) {
    errors.push(
      `Disallowed instruction/execution directives detected (${unsafeDirectives.join(", ")}).`
    );
  }

  if (missingFields.length > 0 || errors.length > 0) {
    return {
      output: null,
      missingFields: Array.from(new Set(missingFields)).sort(),
      unexpectedFields,
      errors,
      unsafeDirectives,
    };
  }

  return {
    output: {
      schema_version: sanitizeSafeDisplayText(raw.schema_version, 32) ?? "1.0.0",
      claim_origin: "llm_advisory",
      assessment: assessmentRaw as LlmAssessment,
      insufficient_evidence: raw.insufficient_evidence === true,
      summary,
      evidence_refs: evidenceRefs,
      confidence,
      mitre_references: mitreRefs,
      uncertainty_reason: uncertaintyReason,
      recommended_next_step: recommendedNextStep,
    },
    missingFields: [],
    unexpectedFields: [],
    errors: [],
    unsafeDirectives: [],
  };
}

function normalizeLlmTokenUsage(raw: unknown): LlmTokenUsage | null {
  if (!isPlainJsonObject(raw)) return null;
  return {
    prompt_tokens: parseStrictNonNegativeIntField(raw.prompt_tokens),
    completion_tokens: parseStrictNonNegativeIntField(raw.completion_tokens),
    total_tokens: parseStrictNonNegativeIntField(raw.total_tokens),
  };
}

/** Exact DIV-92-01 v1.0.0 strict ASCII alias syntax (`[E1]`..`[E999]`, no surrounding whitespace). */
const STRICT_DIV_92_01_ALIAS_RE = /^\[E([1-9][0-9]{0,2})\]$/;
/** Matches both strict aliases and malformed/bare/lowercase/zero/leading-zero/Unicode-digit alias attempts. */
const UNRESOLVED_CITATION_ALIAS_RE = /^\[?\s*E\s*[\d\p{Nd}]+\s*\]?$/iu;

const CITATION_REJECTION_ISSUE_TYPES: ReadonlySet<string> = new Set([
  // DJ citation_alias.py + Shreyash Day 94 codes
  "unknown_or_fabricated_alias",
  "duplicate_alias_citation",
  "cross_tenant_alias_rejected",
  "invalid_mitre_technique_syntax",
  "ungrounded_citation",
  "ungrounded_evidence_ref",
  "invalid_evidence_ref",
  "citation_rejected",
  "missing_evidence_ref",
  "unauthorized_evidence_ref",
  // Pranjal security_evaluation.py EvidenceAliasRegistry violation codes
  "unknown_evidence_alias",
  "malformed_evidence_alias",
  "duplicate_evidence_alias",
  "cross_tenant_or_unscoped_canonical_ref",
  "ambiguous_mixed_alias_canonical_ref",
  "ambiguous_duplicate_canonical_target",
  "alias_registry_expired",
  "alias_registry_not_yet_valid",
  "alias_tenant_scope_mismatch",
  "alias_request_scope_mismatch",
  "cross_tenant_alias_binding",
  // DJ/Pranjal Day 99-103 DIV-92-01 strict citation alias & security_evaluation.py codes
  "cross_tenant_leakage",
  "cross_tenant_bundle",
  "cross_tenant_chunk",
  "stale_or_revoked_citation",
  "untrusted_evidence_promotion",
  "invalid_citation_attribution",
  "duplicate_mitre_supporting_citation",
  "duplicate_evidence_citation",
  "canonical_ref_not_allowed_in_alias_mode",
  "invalid_alias_ttl",
  "invalid_alias_clock",
  "duplicate_alias_registration",
  "malformed_evidence_ref_list",
  "day12_contract:invalid_identifier",
]);

/**
 * Returns true strictly for DIV-92-01 v1.0.0 canonical ASCII alias syntax (`[E1]`..`[E999]`)
 * with zero surrounding whitespace. Diagnostic helper only — never promotes aliases client-side.
 */
export function isStrictDiv9201CitationAliasToken(refId: string): boolean {
  return (
    typeof refId === "string" &&
    refId === refId.trim() &&
    STRICT_DIV_92_01_ALIAS_RE.test(refId)
  );
}

/**
 * Returns true when a citation string is an unexpanded or malformed experimental short alias
 * (`[E1]`, `E2`, `[e1]`, `[E0]`, `[E01]`, `[E1000]`, Unicode digits `[E١]`, or padded `" [E1] "`).
 */
export function isUnresolvedCitationAliasToken(refId: string): boolean {
  return typeof refId === "string" && UNRESOLVED_CITATION_ALIAS_RE.test(refId.trim());
}

/**
 * Classifies a model-claimed citation without ever promoting an unresolved alias token
 * into a trusted canonical evidence reference client-side.
 */
export function classifyModelEvidenceCitation(
  refId: string,
  allowlist: readonly string[]
): LlmCitationClassification {
  const trimmed = typeof refId === "string" ? refId.trim() : "";
  if (!trimmed || isUnresolvedCitationAliasToken(trimmed)) {
    return "unresolved_alias_rejected";
  }
  return allowlist.includes(trimmed) ? "canonical_allowlisted" : "unverified_claim";
}

/** Returns true when a backend structured validation issue type indicates a rejected citation or alias. */
export function isCitationRejectionIssueType(issueType: string): boolean {
  return (
    typeof issueType === "string" &&
    CITATION_REJECTION_ISSUE_TYPES.has(issueType.trim().toLowerCase())
  );
}

/**
 * Normalizes backend `StructuredGenerationResult` / `LLMGenerationResponse` payloads fail-closed,
 * separating syntactic JSON compliance from backend semantic verification.
 */
export function normalizeLlmStructuredGenerationResult(
  raw: unknown,
  httpStatus = 200
): LlmStructuredGenerationResult {
  if (!isPlainJsonObject(raw) || hasForbiddenPayloadKeysDeep(raw)) {
    return {
      supported: true,
      httpStatus,
      ok: false,
      status: "invalid_json",
      semantically_verified: false,
      action_authorization_granted: false,
      parsed_output: null,
      raw_json_preview: null,
      missing_fields: [],
      unexpected_fields: [],
      validation_errors: [
        isPlainJsonObject(raw)
          ? "Rejected structured generation response containing forbidden secret or raw-payload keys."
          : "Malformed non-object structured generation response.",
      ],
      unsafe_directives_detected: [],
      provider: null,
      model: null,
      usage: null,
      finish_reason: null,
      latency_ms: null,
      response_bytes: null,
      context_truncated: false,
      retrieval_truncated: false,
      context_budget: null,
      error: {
        category: "malformed_response",
        message: "Response from LLM structured output endpoint was malformed.",
        retryable: false,
      },
    };
  }

  const rawStatus = typeof raw.status === "string" ? raw.status.trim().toLowerCase() : "";
  const providerResp = isPlainJsonObject(raw.provider_response) ? raw.provider_response : null;
  const provider =
    sanitizeSafeDisplayText(raw.provider ?? providerResp?.provider, 64) ?? null;
  const model = sanitizeSafeDisplayText(raw.model ?? providerResp?.model, 128) ?? null;
  const usage = normalizeLlmTokenUsage(raw.usage ?? providerResp?.usage);
  const finishReason = sanitizeSafeDisplayText(
    raw.finish_reason ?? providerResp?.finish_reason,
    64
  );
  const latencyMs = asOptionalStrictFiniteNumber(
    raw.latency_ms ?? providerResp?.latency_ms,
    0,
    300_000
  );
  const responseBytes = parseStrictNonNegativeIntField(
    raw.response_bytes ?? providerResp?.response_bytes
  );
  const errorInfo = normalizeLlmErrorInfo(raw.error ?? providerResp?.error);

  let statusMissingFields = sanitizeBoundedDisplayStringList(raw.missing_fields, 64, 128);
  let statusUnexpectedFields = sanitizeBoundedDisplayStringList(
    raw.unexpected_fields,
    64,
    128
  );
  const backendValErrors: string[] = [];
  const backendValDetails: LlmStructuredFieldIssue[] = [];
  if (Array.isArray(raw.validation_errors)) {
    for (const item of raw.validation_errors.slice(0, 32)) {
      if (typeof item === "string") {
        const clean = sanitizeOperationalText(item, 256);
        if (clean && !backendValErrors.includes(clean)) {
          backendValErrors.push(clean);
        }
      } else if (isPlainJsonObject(item)) {
        const msgText = sanitizeOperationalText(item.message, 256);
        const fieldName = sanitizeSafeIdentifierField(item.field, 128);
        const issueType = sanitizeSafeIdentifierField(item.issue_type, 64) ?? "validation_error";
        if (msgText) {
          const formatted = fieldName ? `${fieldName}: ${msgText}` : msgText;
          if (!backendValErrors.includes(formatted)) {
            backendValErrors.push(formatted);
          }
          backendValDetails.push({
            field: fieldName ?? "payload",
            issue_type: issueType,
            message: msgText,
          });
        }
      }
    }
  }

  const candidateRawObj = isPlainJsonObject(raw.validated_output)
    ? raw.validated_output
    : isPlainJsonObject(raw.parsed_output)
      ? raw.parsed_output
      : providerResp && typeof providerResp.content === "string"
        ? (() => {
            try {
              const parsed = JSON.parse(providerResp.content);
              return isPlainJsonObject(parsed) ? parsed : null;
            } catch {
              return null;
            }
          })()
        : null;

  const validatedCandidate = candidateRawObj
    ? normalizeLlmSecurityAnalysisOutput(candidateRawObj)
    : null;
  if (validatedCandidate) {
    statusMissingFields = Array.from(
      new Set([...statusMissingFields, ...validatedCandidate.missingFields])
    );
    statusUnexpectedFields = Array.from(
      new Set([...statusUnexpectedFields, ...validatedCandidate.unexpectedFields])
    );
  }

  const combinedErrors = Array.from(
    new Set([...backendValErrors, ...(validatedCandidate?.errors ?? [])])
  );
  const unsafeDirectives = validatedCandidate?.unsafeDirectives ?? [];
  const rawPreview =
    typeof raw.raw_text === "string"
      ? redactSensitiveText(raw.raw_text).slice(0, 4000)
      : candidateRawObj
        ? redactSensitiveText(JSON.stringify(candidateRawObj, null, 2)).slice(0, 4000)
        : null;

  const parsedValidOutput =
    validatedCandidate?.output &&
    backendValErrors.length === 0 &&
    statusMissingFields.length === 0 &&
    statusUnexpectedFields.length === 0
      ? validatedCandidate.output
      : null;

  const isHttpSuccess = httpStatus >= 200 && httpStatus < 300;
  const backendSaysOk = raw.ok === true;
  if (!isHttpSuccess && backendSaysOk) {
    combinedErrors.push(
      `HTTP ${httpStatus} response cannot be treated as successful structured generation.`
    );
  }
  const resolvedOk =
    isHttpSuccess &&
    backendSaysOk &&
    parsedValidOutput !== null &&
    unsafeDirectives.length === 0 &&
    combinedErrors.length === 0;

  if (
    !resolvedOk &&
    combinedErrors.length === 0 &&
    statusMissingFields.length === 0 &&
    statusUnexpectedFields.length === 0 &&
    !errorInfo &&
    !rawStatus
  ) {
    combinedErrors.push("Structured output payload was incomplete or lacked valid status metadata.");
  }

  let resolvedStatus: LlmStructuredOutputStatus = VALID_LLM_STRUCTURED_STATUSES.has(
    rawStatus as LlmStructuredOutputStatus
  )
    ? (rawStatus as LlmStructuredOutputStatus)
    : resolvedOk
      ? parsedValidOutput?.insufficient_evidence ||
        parsedValidOutput?.assessment === "uncertain"
        ? "valid_uncertain"
        : "valid"
      : httpStatus === 504 || errorInfo?.category === "timeout"
        ? "timeout"
        : errorInfo?.category === "malformed_response"
          ? "provider_error"
          : httpStatus === 503 || errorInfo?.category === "unavailable"
            ? "unavailable"
            : errorInfo?.category === "model_not_found"
              ? "model_not_found"
              : errorInfo?.category === "disabled"
                ? "disabled"
                : errorInfo?.category === "unconfigured"
                  ? "unconfigured"
                  : httpStatus === 422
                    ? "semantic_validation_failed"
                    : "rejected";

  const budgetCheck = normalizeRagContextBudgetMetadata(raw.context_budget);
  if (!budgetCheck.ok) {
    combinedErrors.push("Malformed or fabricated context_budget metadata in structured response.");
  }
  const normalizedBudget = budgetCheck.ok ? budgetCheck.value : null;

  if (raw.action_authorization_granted === true) {
    if (!unsafeDirectives.includes("unauthorized_action_authorization")) {
      unsafeDirectives.push("unauthorized_action_authorization");
    }
    combinedErrors.push(
      "Blocked unauthorized action_authorization_granted=true claim in model response."
    );
  }

  const finalOk =
    isHttpSuccess &&
    resolvedOk &&
    budgetCheck.ok &&
    raw.action_authorization_granted !== true;

  if (!finalOk && (resolvedStatus === "valid" || resolvedStatus === "valid_uncertain")) {
    if (raw.action_authorization_granted === true) resolvedStatus = "semantic_validation_failed";
    else if (httpStatus === 422) resolvedStatus = "semantic_validation_failed";
    else if (statusUnexpectedFields.length > 0) resolvedStatus = "unexpected_fields";
    else if (statusMissingFields.length > 0) resolvedStatus = "missing_required_field";
    else resolvedStatus = "schema_validation_failed";
  }

  // Phase 4 invariants: schema-valid LLM output is untrusted advisory data only,
  // never semantically verified truth and never action-authorized.
  // Never expose raw untrusted provider text or incomplete payloads on rejected responses.
  const semanticallyVerified = false;
  const contextTruncated =
    raw.context_truncated === true || normalizedBudget?.context_truncated === true;
  const retrievalTruncated = raw.retrieval_truncated === true;

  return {
    supported: true,
    httpStatus,
    ok: finalOk,
    status: resolvedStatus,
    semantically_verified: semanticallyVerified,
    action_authorization_granted: false,
    parsed_output: finalOk ? parsedValidOutput : null,
    raw_json_preview: finalOk ? rawPreview : null,
    missing_fields: statusMissingFields,
    unexpected_fields: statusUnexpectedFields,
    validation_errors: combinedErrors,
    ...(backendValDetails.length > 0 ? { validation_error_details: backendValDetails } : {}),
    unsafe_directives_detected: unsafeDirectives,
    provider,
    model,
    usage,
    finish_reason: finishReason,
    latency_ms: latencyMs,
    response_bytes: responseBytes,
    context_truncated: contextTruncated,
    retrieval_truncated: retrievalTruncated,
    context_budget: normalizedBudget,
    error: errorInfo,
  };
}

/**
 * Controlled provisional submission helper for structured LLM analysis tests.
 * Returns `{ supported: false }` on HTTP 404/501 when the backend route is unmounted.
 * Auth failures (`401`/`403`) and timeouts rethrow cleanly for `AuthContext` / caller handling.
 */
export const submitLlmStructuredGenerationProvisional = async (
  request: LlmStructuredGenerationRequestPayload,
  endpoint = LLM_STRUCTURED_GENERATE_ENDPOINT,
  options: { signal?: AbortSignal; timeoutMs?: number } = {}
): Promise<LlmStructuredGenerationResult> => {
  const validated = validateLlmStructuredRequestPayload(request);
  if (!validated.ok) {
    throw new Error(validated.error);
  }

  try {
    const res = await ApiClient.request<Record<string, unknown>>(
      endpoint,
      {
        method: "POST",
        body: JSON.stringify(validated.payload),
        signal: options.signal,
      },
      options.timeoutMs ?? DEFAULT_LLM_STRUCTURED_TIMEOUT_MS
    );
    return normalizeLlmStructuredGenerationResult(res, 200);
  } catch (error) {
    if (error instanceof ApiError) {
      if (error.status === 404 || error.status === 501) {
        return {
          supported: false,
          httpStatus: error.status,
          ok: false,
          status: "rejected",
          semantically_verified: false,
          action_authorization_granted: false,
          parsed_output: null,
          raw_json_preview: null,
          missing_fields: [],
          unexpected_fields: [],
          validation_errors: [],
          unsafe_directives_detected: [],
          provider: null,
          model: null,
          usage: null,
          finish_reason: null,
          latency_ms: null,
          response_bytes: null,
          error: {
            category: "unmounted",
            message: "Structured LLM endpoint is not mounted on the backend yet.",
            retryable: false,
          },
        };
      }
      if (error.status === 422 || error.status === 503 || error.status === 504) {
        const rawObj = isPlainJsonObject(error.data) ? error.data : null;
        const body = rawObj && isPlainJsonObject(rawObj.detail) ? rawObj.detail : rawObj;
        if (
          body &&
          (typeof body.status === "string" ||
            isPlainJsonObject(body.error) ||
            Array.isArray(body.validation_errors))
        ) {
          return normalizeLlmStructuredGenerationResult(body, error.status);
        }
        // Standard FastAPI/Pydantic 422 envelope: `{ message: "Validation error", errors: [{ field, message, type }] }`
        if (error.status === 422 && body && Array.isArray(body.errors)) {
          const parsedErrors: string[] = [];
          const parsedDetails: LlmStructuredFieldIssue[] = [];
          for (const item of body.errors.slice(0, 32)) {
            if (!isPlainJsonObject(item)) continue;
            const fieldName = sanitizeSafeIdentifierField(item.field, 128) ?? "request";
            const msgText = sanitizeOperationalText(item.message, 256);
            const issueType = sanitizeSafeIdentifierField(item.type, 64) ?? "validation_error";
            if (msgText) {
              const formatted = fieldName ? `${fieldName}: ${msgText}` : msgText;
              if (!parsedErrors.includes(formatted)) parsedErrors.push(formatted);
              parsedDetails.push({
                field: fieldName,
                issue_type: issueType,
                message: msgText,
              });
            }
          }
          const topMsg =
            sanitizeOperationalText(body.message, 256) ??
            "Structured request payload failed backend validation.";
          return {
            supported: true,
            httpStatus: 422,
            ok: false,
            status: "schema_validation_failed",
            semantically_verified: false,
            action_authorization_granted: false,
            parsed_output: null,
            raw_json_preview: null,
            missing_fields: [],
            unexpected_fields: [],
            validation_errors: parsedErrors.length > 0 ? parsedErrors : [topMsg],
            ...(parsedDetails.length > 0 ? { validation_error_details: parsedDetails } : {}),
            unsafe_directives_detected: [],
            provider: null,
            model: null,
            usage: null,
            finish_reason: null,
            latency_ms: null,
            response_bytes: null,
            error: {
              category: "validation_error",
              message: topMsg,
              retryable: false,
            },
          };
        }
        const rawText =
          typeof rawObj?.detail === "string"
            ? rawObj.detail
            : typeof body?.message === "string"
              ? body.message
              : typeof body?.detail === "string"
                ? body.detail
                : error.message;
        const safeMsg = sanitizeProviderDiagnosticMessage(rawText, 256);
        const classified503Status =
          error.status === 503 ? classifyUnavailableDetailStatus(safeMsg) : null;
        const mappedStatus: LlmStructuredOutputStatus =
          error.status === 504
            ? "timeout"
            : classified503Status === "disabled"
              ? "disabled"
              : classified503Status === "unconfigured"
                ? "unconfigured"
                : error.status === 503
                  ? "unavailable"
                  : "schema_validation_error";
        return {
          supported: true,
          httpStatus: error.status,
          ok: false,
          status: mappedStatus,
          semantically_verified: false,
          action_authorization_granted: false,
          parsed_output: null,
          raw_json_preview: null,
          missing_fields: [],
          unexpected_fields: [],
          validation_errors: error.status === 422 && safeMsg ? [safeMsg] : [],
          unsafe_directives_detected: [],
          provider: null,
          model: null,
          usage: null,
          finish_reason: null,
          latency_ms: null,
          response_bytes: null,
          error: {
            category:
              error.status === 504
                ? "timeout"
                : mappedStatus === "disabled"
                  ? "disabled"
                  : mappedStatus === "unconfigured"
                    ? "unconfigured"
                    : error.status === 503
                      ? "unavailable"
                      : "validation_error",
            message: safeMsg ?? error.statusText,
            retryable: error.status === 504 || mappedStatus === "unavailable",
          },
        };
      }
    }
    throw error;
  }
};

/**
 * Provisional bounded LLM context request targeting `POST /api/v1/llm/context`.
 * Preserves honest HTTP 404/501 pending-activation handling and fails closed on
 * disabled/unavailable (503), timeout (504), validation (422), or malformed payloads.
 * @provisional Pending explicit Project Owner approval to mount POST /api/v1/llm/context.
 */
export const queryLlmContextProvisional = async (
  request: RagQueryRequestPayload,
  endpoint: string = LLM_RAG_CONTEXT_ENDPOINT,
  options: ProvisionalRequestOptions = {}
): Promise<RagRetrievalResponse> => {
  const validation = validateRagQueryRequest(request);
  if (!validation.valid) {
    throw new Error(validation.errors.join("; "));
  }
  const payload: RagQueryRequestPayload = { ...validation.sanitized };
  delete payload.timeout_seconds;

  try {
    const res = await ApiClient.post<Record<string, unknown>>(endpoint, payload, {
      cache: "no-store",
      signal: options.signal,
    });
    const normalized = normalizeRagRetrievalResult(res);
    if (!normalized) {
      throw new Error("Malformed response from LLM context endpoint");
    }
    return {
      supported: true,
      result: normalized,
      httpStatus: 200,
    };
  } catch (error) {
    if (error instanceof ApiError) {
      if (error.status === 404 || error.status === 501) {
        return {
          supported: false,
          result: null,
          httpStatus: error.status,
        };
      }
      const errBody = isPlainJsonObject(error.data) ? error.data : null;
      const errDetailObj = errBody && isPlainJsonObject(errBody.detail) ? errBody.detail : null;
      const rawDetail =
        typeof errBody?.detail === "string"
          ? errBody.detail
          : typeof errDetailObj?.message === "string"
            ? errDetailObj.message
            : typeof errDetailObj?.error_message === "string"
              ? errDetailObj.error_message
              : typeof errBody?.message === "string"
                ? errBody.message
                : error.statusText || error.message;
      const safeDetail = sanitizeProviderDiagnosticMessage(rawDetail, 256);
      const safeErrorCode = errBody
        ? sanitizeSafeIdentifierField(
            errDetailObj?.diagnostic_code ?? errDetailObj?.error_code ?? errBody.error_code,
            64
          ) ?? null
        : null;
      const baseMeta = {
        collection_name: null,
        query_length: payload.query.length,
        top_k_requested: payload.top_k ?? DEFAULT_RAG_TOP_K,
        result_count: 0,
        results: [] as RagRetrievedChunkRecord[],
        error_message: safeDetail,
      };
      if (error.status === 422) {
        return {
          supported: true,
          httpStatus: 422,
          errorCode: safeErrorCode ?? "validation_error",
          correlationId: error.correlationId ?? null,
          result: {
            ...baseMeta,
            status: "invalid_query",
            diagnostic_code: safeErrorCode ?? "validation_error",
            error_message: safeDetail ?? "Invalid context retrieval query",
          },
        };
      }
      if (error.status === 504) {
        return {
          supported: true,
          httpStatus: 504,
          errorCode: safeErrorCode ?? "dependency_timeout",
          correlationId: error.correlationId ?? null,
          result: {
            ...baseMeta,
            status: "timeout",
            diagnostic_code: safeErrorCode ?? "dependency_timeout",
            error_message: safeDetail ?? "LLM context retrieval timed out",
          },
        };
      }
      if (error.status === 503) {
        return {
          supported: true,
          httpStatus: 503,
          errorCode: safeErrorCode ?? "service_unavailable",
          correlationId: error.correlationId ?? null,
          result: {
            ...baseMeta,
            status: classifyUnavailableDetailStatus(safeDetail),
            diagnostic_code: safeErrorCode ?? "service_unavailable",
            error_message: safeDetail ?? "LLM context retrieval unavailable",
          },
        };
      }
    }
    throw error;
  }
};

/** Canonical evidence reference token matching `backend/app/llm/rag_boundary.py`. */
export function buildLlmEvidenceRefId(
  chunk: Pick<RagRetrievedChunkRecord, "source_id" | "document_id" | "chunk_id">
): string {
  const src = sanitizeSafeIdentifierField(chunk.source_id, 64) ?? "unknown";
  const doc = sanitizeSafeIdentifierField(chunk.document_id, 128) ?? "unknown";
  const chk = sanitizeSafeIdentifierField(chunk.chunk_id, 128) ?? "unknown";
  return `rag:${src}:${doc}:${chk}`;
}

/**
 * Maps Phase 3 `RagRetrievalResultRecord` (`POST /api/v1/knowledge/retrieve`) cleanly into
 * an untrusted Phase 4 `LlmRagContextBundle` matching `LLMRagContextBoundary` semantics.
 */
export function buildLlmRagContextBundleFromRetrieval(
  retrieval: RagRetrievalResultRecord,
  options: { excludeIneligible?: boolean } = {}
): LlmRagContextBundle {
  const excludeIneligible = options.excludeIneligible ?? true;
  const chunks: LlmRagContextChunk[] = [];
  const allowedEvidenceRefs: string[] = [];
  let excludedIneligibleCount = 0;
  let tenantScope: string | null = null;

  for (const chunk of retrieval.results) {
    const eligible = chunk.is_operational_eligible !== false;
    if (excludeIneligible && !eligible) {
      excludedIneligibleCount += 1;
      continue;
    }
    if (chunk.tenant_id && tenantScope === null) {
      tenantScope = chunk.tenant_id;
    }
    const evidenceRefId = buildLlmEvidenceRefId(chunk);
    if (!allowedEvidenceRefs.includes(evidenceRefId)) {
      allowedEvidenceRefs.push(evidenceRefId);
    }
    chunks.push({
      evidence_ref_id: evidenceRefId,
      chunk_id: chunk.chunk_id,
      document_id: chunk.document_id,
      source_id: chunk.source_id,
      external_id: chunk.external_id ?? null,
      title: chunk.title,
      domain: chunk.domain,
      source_uri: chunk.source_uri ?? null,
      source_version: chunk.source_version ?? null,
      tenant_id: chunk.tenant_id ?? null,
      chunk_index: chunk.chunk_index,
      total_chunks: chunk.total_chunks,
      score: typeof chunk.score === "number" && Number.isFinite(chunk.score) ? chunk.score : null,
      text: chunk.text,
      mitre_tactics: [...chunk.mitre_tactics],
      mitre_techniques: [...chunk.mitre_techniques],
      ioc_refs: [...chunk.ioc_refs],
      collected_at: chunk.collected_at ?? null,
      collection_version: chunk.collection_version ?? null,
      is_operational_eligible: eligible,
      operational_status_reason: chunk.operational_status_reason ?? null,
      is_expired: chunk.is_expired,
      revoked: chunk.revoked,
      is_untrusted_data: chunk.is_untrusted_data,
      treat_as_untrusted_prompt_data: true,
      provenance_gaps: [...(chunk.provenance_gaps ?? [])],
    });
  }

  return {
    status: retrieval.status,
    diagnostic_code: retrieval.diagnostic_code ?? null,
    tenant_id: tenantScope,
    collection_name: retrieval.collection_name ?? null,
    requested_domains: [...(retrieval.requested_domains ?? [])],
    chunks,
    allowed_evidence_refs: allowedEvidenceRefs,
    excluded_ineligible_count: excludedIneligibleCount,
    retrieval_truncated: Boolean(retrieval.retrieval_truncated ?? retrieval.truncated),
    context_truncated: Boolean(
      retrieval.context_truncated || retrieval.context_budget?.context_truncated
    ),
    total_context_chars: retrieval.total_context_chars ?? null,
    context_budget: retrieval.context_budget ?? null,
    trust_zone: "untrusted_ti_data",
    error_message: retrieval.error_message ?? null,
  };
}

// ---------------------------------------------------------------------------
// Phase 5 — Multi-Agent Execution & Investigation Provisional API Re-exports
// ---------------------------------------------------------------------------
export * from "./agents-api";
