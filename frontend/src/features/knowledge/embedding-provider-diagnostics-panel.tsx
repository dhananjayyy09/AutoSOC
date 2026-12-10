"use client"

import * as React from "react"
import Link from "next/link"
import { AlertTriangle, CheckCircle2, Clock, Cpu, RefreshCw, ShieldAlert } from "lucide-react"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { LoadingState } from "@/components/ui/loading-state"
import type { ClassifiedApiError } from "@/hooks/error-classification"
import { redactSensitiveText } from "@/lib/api"
import type {
  EmbeddingCompatibilityDiagnosticsRecord,
  KnowledgeCollectionsOverviewRecord,
  KnowledgeStatusResult,
  OllamaDiagnosticUiState,
} from "@/types"

interface EmbeddingContextTelemetryView {
  declaredContextTokens: number | null
  runtimeNumCtxTokens: number | null
  configuredNumCtxTokens: number | null
  effectiveContextTokens: number | null
  malformedContextTelemetry: boolean
  contextSummaryNote: string
}

interface DiagnosticsFailure {
  classified: ClassifiedApiError
  httpStatus: number | null
}

interface EmbeddingProviderDiagnosticsPanelProps {
  statusResult: KnowledgeStatusResult | null
  isLoading: boolean
  error: DiagnosticsFailure | null
  onRetry: () => void
}

interface ResolvedEmbeddingDiagnostics {
  state: OllamaDiagnosticUiState
  provider: string
  configuredModel: string
  availableModels: string[]
  expectedDimension: number | null
  actualDimension: number | null
  reachableLabel: string
  verifiedLiveProbeLabel: string
  compatibilityStatusLabel: string
  compatibleLabel: string
  checkedAt: string | null
  probeModeLabel: string
  diagnosticCode: string | null
  detailMessage: string
  contextTelemetry: EmbeddingContextTelemetryView
}

function isValidPositiveTokenInt(value: unknown): value is number {
  return (
    typeof value === "number" &&
    Number.isFinite(value) &&
    Number.isInteger(value) &&
    value >= 1 &&
    value <= 1_000_000
  )
}

function resolveEmbeddingContextTelemetry(
  comp: EmbeddingCompatibilityDiagnosticsRecord | null
): EmbeddingContextTelemetryView {
  if (!comp) {
    return {
      declaredContextTokens: null,
      runtimeNumCtxTokens: null,
      configuredNumCtxTokens: null,
      effectiveContextTokens: null,
      malformedContextTelemetry: false,
      contextSummaryNote:
        "Model and runtime context-window telemetry unavailable from backend. Effective runtime capacity is not assumed.",
    }
  }

  const malformed = comp.malformed_context_telemetry === true
  const rawDeclared = comp.declared_context_window_tokens ?? comp.model_context_window_tokens ?? null
  const declared = isValidPositiveTokenInt(rawDeclared) ? rawDeclared : null
  const runtime = isValidPositiveTokenInt(comp.runtime_num_ctx_tokens)
    ? comp.runtime_num_ctx_tokens
    : null
  const configured = isValidPositiveTokenInt(comp.configured_num_ctx_tokens)
    ? comp.configured_num_ctx_tokens
    : null
  const activeRuntime = configured ?? runtime
  const explicitEffective = isValidPositiveTokenInt(comp.effective_context_window_tokens)
    ? comp.effective_context_window_tokens
    : null

  let effective: number | null = null
  if (!malformed) {
    if (explicitEffective !== null) {
      effective = Math.min(
        explicitEffective,
        declared ?? explicitEffective,
        activeRuntime ?? explicitEffective
      )
    } else if (declared !== null && activeRuntime !== null) {
      effective = Math.min(declared, activeRuntime)
    }
  }

  let contextSummaryNote: string
  if (malformed) {
    contextSummaryNote =
      "Backend context telemetry contained malformed or out-of-range values and was rejected fail-closed."
  } else if (declared !== null && activeRuntime !== null && effective !== null) {
    if (effective < declared) {
      contextSummaryNote = `Runtime context (${activeRuntime} tokens) is lower than declared model max (${declared} tokens); effective embedding capacity is ${effective} tokens. Context limits describe capacity only and do not imply document truncation.`
    } else {
      contextSummaryNote = `Effective embedding context matches runtime and declared capacity (${effective} tokens). Capacity limits remain distinct from document chunking and retrieval top_k.`
    }
  } else if (declared !== null && activeRuntime === null) {
    contextSummaryNote = `Declared model max is ${declared} tokens, but runtime num_ctx telemetry is unavailable; declared context is not treated as verified effective runtime capacity.`
  } else if (declared === null && activeRuntime !== null) {
    contextSummaryNote = `Runtime num_ctx is ${activeRuntime} tokens, while declared model context metadata was not supplied; effective model-vs-runtime bound remains unverified.`
  } else {
    contextSummaryNote =
      "Backend did not return declared model context or runtime num_ctx telemetry."
  }

  return {
    declaredContextTokens: malformed ? null : declared,
    runtimeNumCtxTokens: malformed ? null : runtime,
    configuredNumCtxTokens: malformed ? null : configured,
    effectiveContextTokens: effective,
    malformedContextTelemetry: malformed,
    contextSummaryNote,
  }
}

function getOllamaUiBadgeClass(state: OllamaDiagnosticUiState): string {
  switch (state) {
    case "AVAILABLE":
      return "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
    case "MODEL_NOT_FOUND":
    case "DIMENSION_MISMATCH":
    case "NOT_MEASURED":
      return "border-amber-500/40 bg-amber-500/10 text-amber-300"
    case "NOT_CONFIGURED":
      return "border-slate-500/40 bg-slate-500/10 text-slate-300"
    case "UNAVAILABLE":
    default:
      return "border-red-500/40 bg-red-500/10 text-red-300"
  }
}

/**
 * Resolves Ollama & embedding provider state strictly from backend diagnostics.
 * Never contacts `127.0.0.1:11434` directly and never promotes fixture/unprobed payloads to `AVAILABLE`.
 */
export function resolveEmbeddingDiagnosticsView(
  statusResult: KnowledgeStatusResult | null
): ResolvedEmbeddingDiagnostics {
  const compForCtx = statusResult?.supported ? (statusResult.overview?.embedding_compatibility ?? null) : null
  const contextTelemetry = resolveEmbeddingContextTelemetry(compForCtx)
  const core = resolveCoreEmbeddingDiagnostics(statusResult, contextTelemetry)
  return {
    ...core,
    contextTelemetry,
  }
}

function resolveCoreEmbeddingDiagnostics(
  statusResult: KnowledgeStatusResult | null,
  contextTelemetry: EmbeddingContextTelemetryView
): Omit<ResolvedEmbeddingDiagnostics, "contextTelemetry"> {
  if (!statusResult || !statusResult.supported || !statusResult.overview) {
    return {
      state: "NOT_MEASURED",
      provider: "Not supplied (endpoint unmounted)",
      configuredModel: "Not supplied",
      availableModels: [],
      expectedDimension: null,
      actualDimension: null,
      reachableLabel: "Unknown (Not probed)",
      verifiedLiveProbeLabel: "No (false / unmounted)",
      compatibilityStatusLabel: "not_measured",
      compatibleLabel: "Unknown / Not measured",
      checkedAt: null,
      probeModeLabel: "Unprobed — /api/v1/knowledge/status returned HTTP 404 or no payload",
      diagnosticCode: statusResult && !statusResult.supported ? "ENDPOINT_UNMOUNTED_404" : null,
      detailMessage:
        "Backend Phase 3 diagnostics route (/api/v1/knowledge/status) is not mounted yet. Browser clients never probe local Ollama directly; runtime status remains NOT_MEASURED.",
    }
  }

  const overview: KnowledgeCollectionsOverviewRecord = statusResult.overview
  const ollama = overview.ollama_runtime ?? null
  const comp = overview.embedding_compatibility ?? null
  const provider =
    comp?.provider ??
    overview.embedding_provider ??
    "unconfigured"
  const configuredModel =
    comp?.model ??
    ollama?.configured_model ??
    overview.embedding_model ??
    "Not configured"
  const availableModels = ollama?.available_models ?? []
  const expectedDimension =
    comp?.expected_dimension ??
    overview.embedding_dimension ??
    overview.collections[0]?.expected_vector_size ??
    null
  const actualDimension =
    comp?.observed_dimension ??
    comp?.actual_dimension ??
    overview.collections[0]?.actual_vector_size ??
    null
  const checkedAt =
    comp?.checked_at ??
    ollama?.checked_at ??
    overview.checked_at ??
    null
  const embeddingStatus = overview.embedding_status?.toLowerCase() ?? null
  const compatibilityStatusLabel =
    comp?.status ?? embeddingStatus ?? overview.state ?? "not_measured"
  const anyVerifiedTrue =
    ollama?.verified_via_live_probe === true ||
    comp?.verified_via_live_probe === true ||
    overview.verified_via_live_probe === true
  const verifiedLiveProbeLabel =
    ollama?.verified_via_live_probe === false ||
    comp?.verified_via_live_probe === false ||
    overview.verified_via_live_probe === false
      ? "No (verified_via_live_probe: false)"
      : anyVerifiedTrue
        ? "Yes (verified_via_live_probe: true)"
        : "No (not live-verified)"
  const reachableLabel =
    ollama?.reachable === true
      ? "Reachable (true)"
      : ollama?.reachable === false
        ? "Unreachable (false)"
        : "Not probed (absent)"
  const codeCandidates = [
    comp?.diagnostic_code,
    ollama?.error_code,
    overview.embedding_diagnostic_code,
    overview.diagnostic_code,
  ]
    .filter((c): c is string => Boolean(c))
    .map((c) => c.toUpperCase())
  const primaryCode =
    comp?.diagnostic_code ??
    ollama?.error_code ??
    overview.embedding_diagnostic_code ??
    overview.diagnostic_code ??
    null

  const hasNumericDimensionMismatch =
    (typeof expectedDimension === "number" &&
      typeof actualDimension === "number" &&
      expectedDimension !== actualDimension) ||
    (typeof expectedDimension === "number" &&
      typeof comp?.actual_dimension === "number" &&
      expectedDimension !== comp.actual_dimension) ||
    (typeof comp?.actual_dimension === "number" &&
      typeof comp?.observed_dimension === "number" &&
      comp.actual_dimension !== comp.observed_dimension)

  const hasDimensionMismatch =
    hasNumericDimensionMismatch ||
    comp?.status === "dimension_mismatch" ||
    embeddingStatus === "dimension_mismatch" ||
    overview.state === "mismatch" ||
    overview.collections.some((c) => c.state === "mismatch") ||
    codeCandidates.some((c) => c.includes("DIMENSION_MISMATCH"))

  if (hasDimensionMismatch) {
    return {
      state: "DIMENSION_MISMATCH",
      provider,
      configuredModel,
      availableModels,
      expectedDimension,
      actualDimension,
      reachableLabel,
      verifiedLiveProbeLabel,
      compatibilityStatusLabel,
      compatibleLabel:
        typeof expectedDimension === "number" && typeof actualDimension === "number"
          ? `Incompatible (Mismatch: expected ${expectedDimension}d vs observed ${actualDimension}d — unusable until aligned)`
          : "Incompatible (Dimension mismatch — model unusable until dimensions align)",
      checkedAt,
      probeModeLabel:
        comp?.verified_via_live_probe === true || overview.verified_via_live_probe === true
          ? "Verified via live backend probe"
          : "Reported by backend compatibility check",
      diagnosticCode: primaryCode ?? "DIMENSION_MISMATCH",
      detailMessage: redactSensitiveText(
        comp?.message ??
          overview.message ??
          "Configured embedding vector dimension does not match the Qdrant collection schema."
      ),
    }
  }

  const hasModelNotFound =
    ollama?.model_present === false ||
    comp?.status === "model_unavailable" ||
    embeddingStatus === "model_unavailable" ||
    codeCandidates.some(
      (c) => c.includes("MODEL_NOT_FOUND") || c.includes("EMBEDDING_MODEL_UNAVAILABLE")
    )

  if (hasModelNotFound) {
    return {
      state: "MODEL_NOT_FOUND",
      provider,
      configuredModel,
      availableModels,
      expectedDimension,
      actualDimension,
      reachableLabel,
      verifiedLiveProbeLabel,
      compatibilityStatusLabel,
      compatibleLabel: "Incompatible (Model not installed in Ollama)",
      checkedAt,
      probeModeLabel:
        ollama?.verified_via_live_probe === true || comp?.verified_via_live_probe === true
          ? "Verified via live backend Ollama probe"
          : "Reported by backend diagnostic",
      diagnosticCode: primaryCode ?? "MODEL_NOT_FOUND",
      detailMessage: redactSensitiveText(
        ollama?.message ??
          comp?.message ??
          overview.message ??
          `Configured Ollama model '${configuredModel}' was not reported in backend Ollama tags.`
      ),
    }
  }

  const isNotConfigured =
    overview.rag_enabled === false ||
    overview.state === "disabled" ||
    overview.state === "unconfigured" ||
    provider.toLowerCase() === "unconfigured" ||
    comp?.status === "disabled" ||
    comp?.status === "unconfigured" ||
    embeddingStatus === "disabled" ||
    embeddingStatus === "unconfigured" ||
    codeCandidates.some((c) => c.includes("NOT_CONFIGURED") || c.includes("UNCONFIGURED") || c.includes("DISABLED"))

  if (isNotConfigured) {
    return {
      state: "NOT_CONFIGURED",
      provider,
      configuredModel,
      availableModels,
      expectedDimension,
      actualDimension,
      reachableLabel,
      verifiedLiveProbeLabel,
      compatibilityStatusLabel,
      compatibleLabel: "Disabled / Unconfigured",
      checkedAt,
      probeModeLabel:
        comp?.verified_via_live_probe === true || overview.verified_via_live_probe === true
          ? "Backend configuration state confirmed"
          : "Configuration state only (no live embedding probe)",
      diagnosticCode: primaryCode ?? "NOT_CONFIGURED",
      detailMessage: redactSensitiveText(
        comp?.message ??
          overview.message ??
          "Knowledge RAG or embedding provider is currently unconfigured/disabled on the backend."
      ),
    }
  }

  const isUnavailable =
    ollama?.status === "unavailable" ||
    ollama?.status === "timeout" ||
    ollama?.status === "invalid_url" ||
    ollama?.status === "malformed_response" ||
    ollama?.reachable === false ||
    comp?.status === "unavailable" ||
    comp?.status === "timeout" ||
    comp?.status === "error" ||
    embeddingStatus === "unavailable" ||
    embeddingStatus === "timeout" ||
    embeddingStatus === "error" ||
    overview.state === "unavailable" ||
    overview.state === "timeout" ||
    codeCandidates.some((c) => c.includes("OLLAMA_UNAVAILABLE") || c.includes("TIMEOUT"))

  if (isUnavailable) {
    return {
      state: "UNAVAILABLE",
      provider,
      configuredModel,
      availableModels,
      expectedDimension,
      actualDimension,
      reachableLabel,
      verifiedLiveProbeLabel,
      compatibilityStatusLabel,
      compatibleLabel: "Unavailable (Runtime unreachable or timed out)",
      checkedAt,
      probeModeLabel:
        ollama?.verified_via_live_probe === true || comp?.verified_via_live_probe === true
          ? "Live backend probe attempted (failed)"
          : "Backend runtime unavailable",
      diagnosticCode: primaryCode ?? "OLLAMA_UNAVAILABLE",
      detailMessage: redactSensitiveText(
        ollama?.message ??
          comp?.message ??
          overview.message ??
          "Backend could not reach the configured embedding/Ollama runtime."
      ),
    }
  }

  const isFixtureProvider = provider.toLowerCase() === "fixture"
  const explicitlyUnprobed =
    isFixtureProvider ||
    comp?.verified_via_live_probe === false ||
    ollama?.verified_via_live_probe === false ||
    overview.verified_via_live_probe === false ||
    comp?.status === "configured_unprobed" ||
    embeddingStatus === "configured_unprobed" ||
    codeCandidates.some((c) => c.includes("NOT_MEASURED") || c.includes("UNPROBED"))

  // Strict guarantee: unknown or omitted verified_via_live_probe (or malformed context telemetry)
  // never promotes to AVAILABLE.
  const liveProbeVerified =
    !explicitlyUnprobed &&
    !contextTelemetry.malformedContextTelemetry &&
    ((ollama?.verified_via_live_probe === true &&
      ollama?.reachable === true &&
      ollama?.model_present !== false) ||
      (comp?.verified_via_live_probe === true &&
        comp?.status === "compatible" &&
        comp?.compatible === true) ||
      (overview.verified_via_live_probe === true &&
        overview.state === "healthy" &&
        provider.toLowerCase() !== "unconfigured" &&
        (embeddingStatus === null || embeddingStatus === "compatible")))

  if (!liveProbeVerified) {
    return {
      state: "NOT_MEASURED",
      provider,
      configuredModel,
      availableModels,
      expectedDimension,
      actualDimension,
      reachableLabel,
      verifiedLiveProbeLabel,
      compatibilityStatusLabel,
      compatibleLabel:
        contextTelemetry.malformedContextTelemetry
          ? "Not Measured (Malformed Backend Context Telemetry Rejected)"
          : isFixtureProvider
            ? "Not Measured (Deterministic Fixture Provider Only)"
            : explicitlyUnprobed
              ? "Not Measured (Configured Only — No Live Probe Executed)"
              : "Not Measured (Live Ollama Probe Absent)",
      checkedAt,
      probeModeLabel: contextTelemetry.malformedContextTelemetry
        ? "Context telemetry validation rejected invalid fields fail-closed"
        : isFixtureProvider
          ? "Deterministic test fixture provider (not a live Ollama runtime)"
          : explicitlyUnprobed
            ? "Configured / unprobed metadata only (no live Ollama probe)"
            : "Backend /api/v1/knowledge/status omitted live Ollama runtime probe telemetry",
      diagnosticCode: contextTelemetry.malformedContextTelemetry
        ? "MALFORMED_CONTEXT_TELEMETRY"
        : primaryCode ?? "LIVE_PROBE_NOT_MEASURED",
      detailMessage: contextTelemetry.malformedContextTelemetry
        ? "Backend compatibility response included invalid context token telemetry; provider usability is not verified."
        : redactSensitiveText(
            comp?.message ??
              ollama?.message ??
              "Backend status did not confirm a live embedding runtime probe. Fixture or configuration metadata is never promoted to AVAILABLE."
          ),
    }
  }

  return {
    state: "AVAILABLE",
    provider,
    configuredModel,
    availableModels,
    expectedDimension,
    actualDimension,
    reachableLabel,
    verifiedLiveProbeLabel,
    compatibilityStatusLabel,
    compatibleLabel: "Compatible (Verified via live probe)",
    checkedAt,
    probeModeLabel: "Verified via live backend Ollama/embedding probe",
    diagnosticCode: primaryCode ?? "OLLAMA_AVAILABLE",
    detailMessage: redactSensitiveText(
      ollama?.message ??
        comp?.message ??
        overview.message ??
        "Backend confirmed Ollama runtime and embedding dimensions via live probe."
    ),
  }
}

export function EmbeddingProviderDiagnosticsPanel({
  statusResult,
  isLoading,
  error,
  onRetry,
}: EmbeddingProviderDiagnosticsPanelProps) {
  const view = React.useMemo(
    () => resolveEmbeddingDiagnosticsView(statusResult),
    [statusResult]
  )

  return (
    <Card aria-label="Ollama and embedding provider diagnostics">
      <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div className="space-y-1">
          <CardTitle className="flex flex-wrap items-center gap-2 text-base">
            <Cpu className="h-4 w-4 text-primary" aria-hidden="true" />
            <span>Ollama &amp; Embedding Provider Diagnostics</span>
            {!error && (
              <Badge
                variant="outline"
                className={`font-mono text-[11px] ${getOllamaUiBadgeClass(view.state)}`}
              >
                {view.state}
              </Badge>
            )}
            {!error &&
              view.diagnosticCode &&
              view.diagnosticCode.toUpperCase() !== view.state && (
                <Badge variant="outline" className="font-mono text-[10px]">
                  {view.diagnosticCode}
                </Badge>
              )}
          </CardTitle>
          <CardDescription>
            Read-only embedding runtime, configured model, and vector-dimension compatibility
            supplied by backend diagnostics. Browser clients never connect directly to local Ollama
            ports or infer availability without a live backend probe.
          </CardDescription>
        </div>

        <Button
          type="button"
          variant="outline"
          size="sm"
          onClick={onRetry}
          disabled={isLoading || error?.httpStatus === 401 || error?.httpStatus === 403}
        >
          <RefreshCw
            className={isLoading ? "mr-1.5 h-3.5 w-3.5 animate-spin" : "mr-1.5 h-3.5 w-3.5"}
            aria-hidden="true"
          />
          Refresh Embedding Status
        </Button>
      </CardHeader>

      <CardContent className="space-y-3 text-xs">
        {isLoading && !statusResult && !error && (
          <LoadingState
            text="Checking backend embedding and Ollama diagnostics..."
            className="h-[100px]"
          />
        )}

        {error && (
          <div
            role="alert"
            className="flex flex-col gap-2 rounded-md border border-red-500/40 bg-red-500/10 px-3 py-2.5 text-red-200"
          >
            <div className="flex flex-wrap items-center gap-2 font-medium text-foreground">
              <ShieldAlert className="h-4 w-4 shrink-0 text-red-300" aria-hidden="true" />
              <span>
                {error.httpStatus === 401
                  ? "Authentication Required for Embedding Diagnostics (HTTP 401)"
                  : error.httpStatus === 403
                    ? "Access Denied Viewing Embedding Diagnostics (HTTP 403)"
                    : error.httpStatus === 429
                      ? "Rate Limit Exceeded Checking Embedding Diagnostics (HTTP 429)"
                      : "Embedding Diagnostics Request Failed"}
              </span>
              {typeof error.classified.retryAfterSeconds === "number" && (
                <Badge variant="outline" className="font-mono text-[10px] text-amber-300">
                  Retry-After: {error.classified.retryAfterSeconds}s
                </Badge>
              )}
            </div>
            <p className="break-words text-muted-foreground">{error.classified.userMessage}</p>
            {error.classified.correlationId && (
              <p className="font-mono text-[11px] text-muted-foreground">
                Request ID: {error.classified.correlationId}
              </p>
            )}
            <div className="flex flex-wrap items-center gap-2 pt-0.5">
              {error.httpStatus === 401 && (
                <Link
                  href="/login"
                  className="inline-flex h-8 items-center rounded-md border border-input bg-background px-3 font-medium text-primary hover:bg-accent focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                >
                  Sign In
                </Link>
              )}
              {(error.httpStatus === 401 || error.httpStatus === 403 || error.httpStatus === 429) && (
                <span className="text-[11px] text-muted-foreground">
                  Automatic retries disabled for HTTP {error.httpStatus}.
                </span>
              )}
            </div>
          </div>
        )}

        {!error && (
          <>
            <dl className="grid gap-3 rounded-md border bg-muted/20 p-3 sm:grid-cols-2 lg:grid-cols-4">
              <div>
                <dt className="text-muted-foreground">Configured Provider</dt>
                <dd className="mt-0.5 break-all font-mono font-medium text-foreground">
                  {view.provider}
                </dd>
              </div>
              <div>
                <dt className="text-muted-foreground">Configured Model</dt>
                <dd className="mt-0.5 break-all font-mono font-medium text-foreground">
                  {view.configuredModel}
                </dd>
              </div>
              <div>
                <dt className="text-muted-foreground">Dimensions (Expected / Observed)</dt>
                <dd className="mt-0.5 font-mono font-medium text-foreground">
                  {typeof view.expectedDimension === "number" ? view.expectedDimension : "—"} /{" "}
                  {typeof view.actualDimension === "number" ? view.actualDimension : "—"}
                </dd>
              </div>
              <div>
                <dt className="text-muted-foreground">Last Checked (UTC)</dt>
                <dd className="mt-0.5 break-all font-mono text-foreground">
                  {view.checkedAt ?? "Not supplied"}
                </dd>
              </div>
              <div>
                <dt className="text-muted-foreground">Provider Reachable</dt>
                <dd className="mt-0.5 font-mono text-foreground">{view.reachableLabel}</dd>
              </div>
              <div>
                <dt className="text-muted-foreground">Live Probe Verified</dt>
                <dd className="mt-0.5 font-mono text-foreground">{view.verifiedLiveProbeLabel}</dd>
              </div>
              <div className="sm:col-span-2">
                <dt className="text-muted-foreground">Compatibility Status</dt>
                <dd className="mt-0.5 font-mono text-foreground">
                  {view.compatibilityStatusLabel}
                </dd>
              </div>
            </dl>

            <section
              aria-label="Embedding context window telemetry"
              className="space-y-2 rounded-md border bg-muted/15 p-3"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="font-medium text-foreground">
                  Model &amp; Runtime Context Window Telemetry
                </h3>
                <Badge variant="outline" className="font-mono text-[10px]">
                  Capacity Metadata Only
                </Badge>
              </div>
              <dl className="grid gap-3 sm:grid-cols-3">
                <div>
                  <dt className="text-muted-foreground">Declared Model Context</dt>
                  <dd className="mt-0.5 font-mono font-medium text-foreground">
                    {view.contextTelemetry.declaredContextTokens !== null
                      ? `${view.contextTelemetry.declaredContextTokens} tokens`
                      : "Unavailable"}
                  </dd>
                </div>
                <div>
                  <dt className="text-muted-foreground">Runtime Configured Context</dt>
                  <dd className="mt-0.5 font-mono font-medium text-foreground">
                    {view.contextTelemetry.configuredNumCtxTokens !== null
                      ? `${view.contextTelemetry.configuredNumCtxTokens} tokens (override${
                          view.contextTelemetry.runtimeNumCtxTokens !== null
                            ? `, Modelfile ${view.contextTelemetry.runtimeNumCtxTokens}`
                            : ""
                        })`
                      : view.contextTelemetry.runtimeNumCtxTokens !== null
                        ? `${view.contextTelemetry.runtimeNumCtxTokens} tokens`
                        : "Unavailable"}
                  </dd>
                </div>
                <div>
                  <dt className="text-muted-foreground">Effective Context Window</dt>
                  <dd className="mt-0.5 font-mono font-medium text-foreground">
                    {view.contextTelemetry.effectiveContextTokens !== null
                      ? `${view.contextTelemetry.effectiveContextTokens} tokens`
                      : view.contextTelemetry.declaredContextTokens !== null
                        ? "Unavailable (runtime unverified)"
                        : "Unavailable"}
                  </dd>
                </div>
              </dl>
              <p className="break-words text-[11px] text-muted-foreground">
                {view.contextTelemetry.contextSummaryNote}
              </p>
            </section>

            <div className="flex flex-wrap items-center gap-2 rounded-md border bg-muted/15 px-3 py-2">
              {view.state === "AVAILABLE" ? (
                <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-300" aria-hidden="true" />
              ) : view.state === "UNAVAILABLE" ? (
                <AlertTriangle className="h-4 w-4 shrink-0 text-red-300" aria-hidden="true" />
              ) : (
                <Clock className="h-4 w-4 shrink-0 text-amber-300" aria-hidden="true" />
              )}
              <div className="min-w-0 flex-1 space-y-0.5">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-medium text-foreground">{view.compatibleLabel}</span>
                  <span className="font-mono text-[11px] text-muted-foreground">
                    [{view.probeModeLabel}]
                  </span>
                </div>
                <p className="break-words text-muted-foreground">{view.detailMessage}</p>
              </div>
            </div>

            {view.availableModels.length > 0 && (
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="font-medium text-muted-foreground">
                  Backend-Reported Ollama Model Tags:
                </span>
                {view.availableModels.map((tag) => (
                  <Badge key={tag} variant="outline" className="font-mono text-[10px]">
                    {tag}
                  </Badge>
                ))}
              </div>
            )}
          </>
        )}
      </CardContent>
    </Card>
  )
}
