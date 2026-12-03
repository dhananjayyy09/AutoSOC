import type { ApiFailureCategory } from "@/types";

export interface ClassifiedApiError {
  category: ApiFailureCategory;
  label: string;
  userMessage: string;
  correlationId?: string;
}

const VALID_CORRELATION_ID_RE = /^[A-Za-z0-9._-]{1,64}$/;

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
}

function asHttpLikeError(err: unknown): HttpLikeError | null {
  if (!err || typeof err !== "object") return null;
  const candidate = err as {
    name?: unknown;
    status?: unknown;
    userMessage?: unknown;
    correlationId?: unknown;
  };
  if (candidate.name === "ApiError" && typeof candidate.status === "number") {
    const rawCid =
      typeof candidate.correlationId === "string" ? candidate.correlationId.trim() : "";
    return {
      status: candidate.status,
      userMessage: typeof candidate.userMessage === "string" ? candidate.userMessage : undefined,
      correlationId: VALID_CORRELATION_ID_RE.test(rawCid) ? rawCid : undefined,
    };
  }
  return null;
}

/**
 * Classifies transport, timeout, validation, and HTTP errors into safe analyst-facing
 * diagnostic labels and messages without leaking internal exception details.
 */
export function classifyApiFailure(
  err: unknown,
  fallbackMessage = "An unexpected error occurred. Please try again."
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
    if (httpErr.status === 422) {
      return {
        category: "validation",
        label: "Validation Error",
        userMessage:
          httpErr.userMessage ??
          "The submitted payload failed validation. Please review your input and try again.",
        correlationId: httpErr.correlationId,
      };
    }
    if (httpErr.status === 429) {
      return {
        category: "http",
        label: "Rate Limit Exceeded",
        userMessage:
          httpErr.userMessage ??
          "Too many requests (HTTP 429). Please wait briefly and try again.",
        correlationId: httpErr.correlationId,
      };
    }
    if (httpErr.status === 401 || httpErr.status === 403) {
      return {
        category: "http",
        label: "Authorization Required",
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
        userMessage:
          httpErr.userMessage ??
          "The server encountered an unexpected error. Please try again later.",
        correlationId: httpErr.correlationId,
      };
    }
    return {
      category: "http",
      label: `HTTP ${httpErr.status}`,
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
