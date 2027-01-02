import type {
  ApiErrorContext,
  ApiFailureCategory,
  AsyncState,
  AsyncUiViewState,
} from "@/types";

export interface ClassifiedApiError {
  category: ApiFailureCategory;
  label: string;
  userMessage: string;
  correlationId?: string;
  retryAfterSeconds?: number | null;
  httpStatus?: number | null;
  isConflict?: boolean;
}

// Canonical ASCII correlation ID contract aligned with backend `app.core.logging.CANONICAL_CORRELATION_ID_RE` (`SEC-124-05`).
const VALID_CORRELATION_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{1,63}$/;
const VALID_API_ERROR_CONTEXTS: ReadonlySet<ApiErrorContext> = new Set([
  "ingestion",
  "detection_lifecycle",
  "alert_lifecycle",
  "incident_lifecycle",
  "resource",
]);

/** True when the error is from an AbortController timeout or manual abort. */
export function isAbortError(err: unknown): err is DOMException {
  if (!err || typeof err !== "object") return false;
  const name = (err as { name?: unknown }).name;
  return name === "AbortError" && (typeof DOMException === "undefined" || err instanceof DOMException || err instanceof Error);
}

/** True when the error is a network-level failure (no HTTP response received). */
export function isNetworkError(err: unknown): boolean {
  if (isAbortError(err)) return true;
  if (err instanceof TypeError && err.message.toLowerCase().includes("fetch")) return true;
  return false;
}

interface HttpLikeError {
  status: number;
  userMessage?: string;
  correlationId?: string;
  context?: ApiErrorContext;
  retryAfterSeconds?: number | null;
}

function asHttpLikeError(err: unknown): HttpLikeError | null {
  if (!err || typeof err !== "object") return null;
  const candidate = err as {
    name?: unknown;
    status?: unknown;
    userMessage?: unknown;
    correlationId?: unknown;
    context?: unknown;
    retryAfterSeconds?: unknown;
  };
  if (candidate.name === "ApiError" && typeof candidate.status === "number") {
    const rawCid =
      typeof candidate.correlationId === "string" ? candidate.correlationId.trim() : "";
    const context =
      typeof candidate.context === "string" &&
      VALID_API_ERROR_CONTEXTS.has(candidate.context as ApiErrorContext)
        ? (candidate.context as ApiErrorContext)
        : undefined;
    const retryAfter =
      typeof candidate.retryAfterSeconds === "number" &&
      Number.isFinite(candidate.retryAfterSeconds) &&
      candidate.retryAfterSeconds >= 0
        ? candidate.retryAfterSeconds
        : undefined;
    return {
      status: candidate.status,
      userMessage: typeof candidate.userMessage === "string" ? candidate.userMessage : undefined,
      correlationId: VALID_CORRELATION_ID_RE.test(rawCid) ? rawCid : undefined,
      context,
      retryAfterSeconds: retryAfter,
    };
  }
  return null;
}

/**
 * Returns a safe, domain-accurate user message for HTTP 409 Conflict responses
 * instead of leaking ingestion-only copy onto Alert, Incident, or Detection workflows.
 */
export function resolveHttpConflictMessage(context: ApiErrorContext = "resource"): string {
  switch (context) {
    case "ingestion":
      return "Duplicate ingestion ID: an event envelope with this ingestion_id already exists.";
    case "detection_lifecycle":
      return "Detection status update conflict (HTTP 409): the detection status changed concurrently or the requested transition is invalid. Refresh to inspect the latest server state.";
    case "alert_lifecycle":
      return "Alert status update conflict (HTTP 409): the alert status changed concurrently or the requested transition is invalid. Refresh to inspect the latest server state.";
    case "incident_lifecycle":
      return "Incident status update conflict (HTTP 409): the incident status changed concurrently or the requested transition is invalid. Refresh to inspect the latest server state.";
    case "resource":
    default:
      return "Resource conflict (HTTP 409): the request conflicts with current backend state. Refresh and try again.";
  }
}

/**
 * Derives a consistent loading/empty/error/ready view state from AsyncState<T>.
 */
export function resolveAsyncUiViewState<T>(
  state: AsyncState<T>,
  hasItems: (data: T) => boolean
): AsyncUiViewState {
  if (state.status === "loading") return "loading";
  if (state.status === "error") return "error";
  if (state.status === "success" && state.data !== null) {
    return hasItems(state.data) ? "ready" : "empty";
  }
  return "idle";
}

/**
 * Classifies transport, timeout, validation, and HTTP errors into safe analyst-facing
 * diagnostic labels and messages without leaking internal exception details.
 */
export function classifyApiFailure(
  err: unknown,
  fallbackMessage = "An unexpected error occurred. Please try again.",
  contextOverride?: ApiErrorContext
): ClassifiedApiError {
  if (isAbortError(err)) {
    return {
      category: "timeout",
      label: "Request Timed Out",
      userMessage: "Request timed out waiting for the backend service. Please try again.",
    };
  }

  if (isNetworkError(err)) {
    return {
      category: "network",
      label: "Network Error",
      userMessage: "Unable to reach the server. Check your network connection.",
    };
  }

  const httpErr = asHttpLikeError(err);
  if (httpErr) {
    if (httpErr.status === 409) {
      const effectiveContext = contextOverride ?? httpErr.context;
      const resolvedMessage =
        effectiveContext !== undefined
          ? resolveHttpConflictMessage(effectiveContext)
          : httpErr.userMessage ?? resolveHttpConflictMessage("resource");
      return {
        category: "http",
        label: "HTTP 409",
        httpStatus: 409,
        userMessage: resolvedMessage,
        correlationId: httpErr.correlationId,
        isConflict: true,
      };
    }
    if (httpErr.status === 422) {
      return {
        category: "validation",
        label: "Validation Error",
        httpStatus: 422,
        userMessage:
          httpErr.userMessage ??
          "The submitted payload failed validation. Please review your input and try again.",
        correlationId: httpErr.correlationId,
      };
    }
    if (httpErr.status === 429) {
      const retrySeconds =
        typeof httpErr.retryAfterSeconds === "number" &&
        Number.isFinite(httpErr.retryAfterSeconds) &&
        httpErr.retryAfterSeconds >= 0
          ? httpErr.retryAfterSeconds
          : null;
      const retryHint =
        retrySeconds === 0
          ? " Retry-After: 0s (retry allowed after brief pause)."
          : retrySeconds !== null
            ? ` Retry in ${retrySeconds}s.`
            : "";
      const baseMsg =
        httpErr.userMessage ??
        "Too many requests (HTTP 429). Please wait briefly and try again.";
      const hasRetryInterval = /retry\s*(after|in)\s*:?\s*\d+/i.test(baseMsg);
      return {
        category: "http",
        label: "Rate Limit Exceeded",
        httpStatus: 429,
        userMessage: retryHint && !hasRetryInterval ? `${baseMsg}${retryHint}` : baseMsg,
        correlationId: httpErr.correlationId,
        retryAfterSeconds: retrySeconds,
      };
    }
    if (httpErr.status === 401 || httpErr.status === 403) {
      return {
        category: "http",
        label: "Authorization Required",
        httpStatus: httpErr.status,
        userMessage:
          httpErr.userMessage ?? "You do not have permission to perform this action.",
        correlationId: httpErr.correlationId,
      };
    }
    if (httpErr.status >= 500) {
      const serverLabel =
        httpErr.status === 502
          ? "Bad Gateway"
          : httpErr.status === 503
            ? "Service Unavailable"
            : httpErr.status === 504
              ? "Gateway Timeout"
              : "Server Error";
      return {
        category: "server",
        label: serverLabel,
        httpStatus: httpErr.status,
        userMessage:
          httpErr.userMessage ??
          "The server encountered an unexpected error. Please try again later.",
        correlationId: httpErr.correlationId,
      };
    }
    return {
      category: "http",
      label: `HTTP ${httpErr.status}`,
      httpStatus: httpErr.status,
      userMessage: httpErr.userMessage ?? `Unexpected error (HTTP ${httpErr.status}).`,
      correlationId: httpErr.correlationId,
    };
  }

  return {
    category: "unknown",
    label: "Unexpected Error",
    userMessage: fallbackMessage,
  };
}

/**
 * Convenience helper for callers with an explicit domain workflow context.
 */
export function classifyContextualApiFailure(
  err: unknown,
  context: ApiErrorContext,
  fallbackMessage = "An unexpected error occurred. Please try again."
): ClassifiedApiError {
  return classifyApiFailure(err, fallbackMessage, context);
}
