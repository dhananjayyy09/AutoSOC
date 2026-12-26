"use client"

import * as React from "react"
import Link from "next/link"
import {
  AlertCircle,
  AlertTriangle,
  Check,
  Copy,
  FileJson,
  Info,
  Send,
  ShieldAlert,
} from "lucide-react"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { EmptyState } from "@/components/ui/empty-state"
import { ErrorState } from "@/components/ui/error-state"
import { LoadingState } from "@/components/ui/loading-state"
import { useAuth } from "@/features/auth"
import { classifyApiFailure } from "@/hooks/error-classification"
import {
  ApiError,
  LLM_STRUCTURED_GENERATE_ENDPOINT,
  MAX_LLM_PROMPT_CHARS,
  MAX_LLM_TOKENS,
  classifyModelEvidenceCitation,
  isCitationRejectionIssueType,
  submitLlmStructuredGenerationProvisional,
  validateLlmStructuredRequestPayload,
} from "@/lib/api"
import type {
  LlmAnalysisTask,
  LlmProviderStatusSnapshot,
  LlmStructuredGenerationRequestPayload,
  LlmStructuredGenerationResult,
  LlmStructuredOutputStatus,
} from "@/types"

function getStructuredOutcomeBannerMeta(
  status: LlmStructuredOutputStatus,
  unsafeDirectives: readonly string[] = [],
  errorCategory?: string | null
): {
  title: string
  recoveryHint: string
  containerClass: string
  textClass: string
} {
  if (unsafeDirectives.includes("unauthorized_action_authorization")) {
    return {
      title: "Security / Semantic Gate Rejection",
      recoveryHint:
        "Authorization rejected: model output attempted unauthorized action approval and was discarded. Advisory output cannot authorize operational actions.",
      containerClass: "border-destructive/40 bg-destructive/10",
      textClass: "text-destructive",
    }
  }
  switch (status) {
    case "model_not_found":
      return {
        title: "Configured Model Not Found",
        recoveryHint:
          "Confirm the configured completion model in Provider Status above before retrying manually.",
        containerClass: "border-orange-500/40 bg-orange-500/10",
        textClass: "text-orange-200",
      }
    case "disabled":
      return {
        title: "LLM Feature Disabled",
        recoveryHint:
          "LLM generation is disabled on the backend. No inference request was executed.",
        containerClass: "border-slate-500/40 bg-slate-500/10",
        textClass: "text-slate-200",
      }
    case "unconfigured":
      return {
        title: "LLM Provider Unconfigured",
        recoveryHint:
          "Configure a supported local completion provider on the backend before retrying.",
        containerClass: "border-slate-500/40 bg-slate-500/10",
        textClass: "text-slate-200",
      }
    case "unavailable":
      return {
        title: "LLM Provider Unavailable (HTTP 503)",
        recoveryHint:
          "The local LLM provider could not be reached (connection refused, DNS error, or connect timeout). Check Provider Status above and retry manually when available.",
        containerClass: "border-amber-500/40 bg-amber-500/10",
        textClass: "text-amber-200",
      }
    case "timeout":
      return {
        title: "LLM Generation Timed Out",
        recoveryHint:
          "Provider accepted the connection but exceeded its read/inference deadline (HTTP 504 / 65s client window). Verify provider status before retrying manually.",
        containerClass: "border-amber-500/40 bg-amber-500/10",
        textClass: "text-amber-200",
      }
    case "unsupported_capability":
      return {
        title: "Unsupported Model Capability",
        recoveryHint:
          "Configured model does not support structured chat completions (e.g., embedding-only model).",
        containerClass: "border-amber-500/40 bg-amber-500/10",
        textClass: "text-amber-200",
      }
    case "response_too_large":
    case "provider_error":
      return errorCategory === "malformed_response"
        ? {
            title: "Malformed Provider Response (HTTP 503)",
            recoveryHint:
              "Upstream provider returned an invalid or non-JSON HTTP response (not retryable automatically). Incomplete output was discarded.",
            containerClass: "border-destructive/40 bg-destructive/10",
            textClass: "text-destructive",
          }
        : {
            title: "Provider Execution Failure",
            recoveryHint:
              "Provider execution failed or exceeded safe response bounds. Incomplete output was discarded.",
            containerClass: "border-destructive/40 bg-destructive/10",
            textClass: "text-destructive",
          }
    case "semantic_validation_failed":
      return {
        title: "Security / Semantic Gate Rejection",
        recoveryHint:
          "Deterministic semantic validation rejected and discarded this model response (not successful inference). Refine your prompt or verify attached evidence references before retrying manually.",
        containerClass: "border-destructive/40 bg-destructive/10",
        textClass: "text-destructive",
      }
    default:
      return {
        title: "Schema / Validation Rejection",
        recoveryHint:
          "Model output did not satisfy the required structured schema (e.g., omitted required fields) and was discarded rather than rendered as valid inference.",
        containerClass: "border-destructive/40 bg-destructive/10",
        textClass: "text-destructive",
      }
  }
}

interface LlmStructuredOutputPanelProps {
  endpoint?: string
  providerSnapshot?: LlmProviderStatusSnapshot | null
  attachedEvidenceRefs?: string[]
  submitter?: (
    payload: LlmStructuredGenerationRequestPayload
  ) => Promise<LlmStructuredGenerationResult>
}

interface ScopedStructuredState {
  scopeKey: string
  isLoading: boolean
  cancelled: boolean
  validationError: string | null
  transportError: {
    title: string
    message: string
    httpStatus: number | null
    correlationId?: string
  } | null
  result: LlmStructuredGenerationResult | null
}

function emptyStructuredState(scopeKey: string): ScopedStructuredState {
  return {
    scopeKey,
    isLoading: false,
    cancelled: false,
    validationError: null,
    transportError: null,
    result: null,
  }
}

export function LlmStructuredOutputPanel({
  endpoint = LLM_STRUCTURED_GENERATE_ENDPOINT,
  providerSnapshot = null,
  attachedEvidenceRefs,
  submitter,
}: LlmStructuredOutputPanelProps) {
  const { user, status: authStatus, lastUnauthenticatedReason } = useAuth()
  const scopeKey = `${authStatus}:${user?.user_id ?? "anon"}:${user?.tenant_id ?? "none"}`

  const [prevScopeKey, setPrevScopeKey] = React.useState(scopeKey)
  const [prevAttachedKey, setPrevAttachedKey] = React.useState(
    (attachedEvidenceRefs ?? []).join(",")
  )

  const [task, setTask] = React.useState<LlmAnalysisTask>("triage_explanation")
  const [modelInput, setModelInput] = React.useState("")
  const [maxTokensInput, setMaxTokensInput] = React.useState("512")
  const [temperatureInput, setTemperatureInput] = React.useState("0.1")
  const [promptInput, setPromptInput] = React.useState("")
  const [evidenceRefsInput, setEvidenceRefsInput] = React.useState(() =>
    (attachedEvidenceRefs ?? []).join(", ")
  )
  const [copiedMetadata, setCopiedMetadata] = React.useState(false)
  const [state, setState] = React.useState<ScopedStructuredState>(() =>
    emptyStructuredState(scopeKey)
  )

  if (scopeKey !== prevScopeKey) {
    const hadAuthSession = prevScopeKey.startsWith("authenticated:")
    setPrevScopeKey(scopeKey)
    setState(emptyStructuredState(scopeKey))
    if (hadAuthSession) {
      setPromptInput("")
      setModelInput("")
      setEvidenceRefsInput("")
      setCopiedMetadata(false)
    }
  }

  const nextAttachedKey = (attachedEvidenceRefs ?? []).join(",")
  if (nextAttachedKey !== prevAttachedKey) {
    setPrevAttachedKey(nextAttachedKey)
    if (nextAttachedKey) {
      setEvidenceRefsInput((attachedEvidenceRefs ?? []).join(", "))
    }
  }

  const isMountedRef = React.useRef(true)
  const latestScopeKeyRef = React.useRef(scopeKey)
  const activeAbortRef = React.useRef<AbortController | null>(null)
  const inFlightRef = React.useRef(false)
  const reqSeqRef = React.useRef(0)

  React.useEffect(() => {
    latestScopeKeyRef.current = scopeKey
    return () => {
      activeAbortRef.current?.abort()
      activeAbortRef.current = null
      inFlightRef.current = false
      reqSeqRef.current += 1
    }
  }, [scopeKey])

  React.useEffect(() => {
    isMountedRef.current = true
    return () => {
      isMountedRef.current = false
      activeAbortRef.current?.abort()
      activeAbortRef.current = null
      inFlightRef.current = false
      reqSeqRef.current += 1
    }
  }, [])

  const scoped = state.scopeKey === scopeKey ? state : emptyStructuredState(scopeKey)

  const handleCopyMetadata = async (text: string) => {
    if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
      try {
        await navigator.clipboard.writeText(text)
      } catch {
        // Non-blocking fallback
      }
    }
    if (isMountedRef.current) setCopiedMetadata(true)
  }

  const handleCancel = () => {
    activeAbortRef.current?.abort()
    activeAbortRef.current = null
    inFlightRef.current = false
    reqSeqRef.current += 1
    setCopiedMetadata(false)
    setState({ ...emptyStructuredState(scopeKey), cancelled: true })
  }

  const runStructuredSubmit = async () => {
    if (scoped.isLoading || inFlightRef.current) return

    const parsedMaxTokens = Number(maxTokensInput)
    const parsedTemp = Number(temperatureInput)
    const refs = evidenceRefsInput
      .split(/[\s,]+/)
      .map((s) => s.trim())
      .filter(Boolean)

    const candidatePayload: LlmStructuredGenerationRequestPayload = {
      task,
      prompt: promptInput,
      ...(modelInput.trim() ? { model: modelInput.trim() } : {}),
      max_tokens: parsedMaxTokens,
      temperature: parsedTemp,
      allowed_evidence_refs: refs,
      response_schema_name: "LLMSecurityAnalysisOutput",
    }

    const validated = validateLlmStructuredRequestPayload(candidatePayload)
    if (!validated.ok) {
      setState({ ...emptyStructuredState(scopeKey), validationError: validated.error })
      return
    }

    activeAbortRef.current?.abort()
    const controller = new AbortController()
    activeAbortRef.current = controller
    inFlightRef.current = true
    const seq = ++reqSeqRef.current
    const capturedScope = scopeKey

    setCopiedMetadata(false)
    setState({ ...emptyStructuredState(capturedScope), isLoading: true })

    try {
      const result = submitter
        ? await submitter(validated.payload)
        : await submitLlmStructuredGenerationProvisional(validated.payload, endpoint, {
            signal: controller.signal,
          })
      if (
        controller.signal.aborted ||
        !isMountedRef.current ||
        reqSeqRef.current !== seq ||
        latestScopeKeyRef.current !== capturedScope
      ) {
        return
      }
      setState({ ...emptyStructuredState(capturedScope), result })
    } catch (err) {
      if (
        controller.signal.aborted ||
        !isMountedRef.current ||
        reqSeqRef.current !== seq ||
        latestScopeKeyRef.current !== capturedScope
      ) {
        return
      }
      if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
        const rawErrObj =
          err.data && typeof err.data === "object" && !Array.isArray(err.data)
            ? (err.data as Record<string, unknown>)
            : null
        const rawDetail =
          typeof rawErrObj?.detail === "string"
            ? rawErrObj.detail
            : typeof rawErrObj?.message === "string"
              ? rawErrObj.message
              : ""
        const expired401 =
          err.status === 401 &&
          (lastUnauthenticatedReason === "session_expired" || /expired/i.test(rawDetail))
        setState({
          ...emptyStructuredState(capturedScope),
          transportError: {
            title:
              err.status === 401
                ? expired401
                  ? "Authentication Expired (HTTP 401)"
                  : "Authentication Required"
                : "Access Denied",
            message:
              err.status === 401
                ? expired401
                  ? "Your operator session expired. Sign in again to submit structured AI validation requests (HTTP 401)."
                  : "Sign in to submit structured AI validation requests (HTTP 401)."
                : "Your role does not permit structured AI validation requests (HTTP 403).",
            httpStatus: err.status,
            correlationId: err.correlationId,
          },
        })
        return
      }
      const isMalformed = err instanceof Error && /Malformed response/i.test(err.message)
      const classified = classifyApiFailure(
        err,
        "Unable to complete structured output request."
      )
      setState({
        ...emptyStructuredState(capturedScope),
        transportError: {
          title: isMalformed
            ? "Malformed Structured Output Response"
            : classified.category === "timeout"
              ? "Structured Generation Timed Out"
              : "Structured Output Request Failed",
          message: isMalformed
            ? "Backend returned a malformed or unrecognizable structured output payload."
            : classified.userMessage,
          httpStatus: isMalformed ? null : (classified.httpStatus ?? null),
          correlationId: classified.correlationId,
        },
      })
    } finally {
      if (reqSeqRef.current === seq) {
        inFlightRef.current = false
      }
    }
  }

  const handleSubmit = async (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault()
    await runStructuredSubmit()
  }

  const outcomeBanner = scoped.result
    ? getStructuredOutcomeBannerMeta(
        scoped.result.status,
        scoped.result.unsafe_directives_detected,
        scoped.result.error?.category ?? null
      )
    : null
  const isModelEmbeddingBlocked = Boolean(
    providerSnapshot &&
      (providerSnapshot.model_metadata?.is_embedding_only === true ||
        providerSnapshot.model_supports_completion === false)
  )

  return (
    <Card className="min-w-0 w-full border-primary/30" aria-label="Structured LLM output verification">
      <CardHeader className="pb-3">
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div className="min-w-0 basis-60 flex-1 space-y-1">
            <CardTitle className="flex items-center gap-2 text-base">
              <FileJson className="h-4 w-4 shrink-0 text-primary" aria-hidden="true" />
              <span className="break-words">Structured Output Contract Bench</span>
            </CardTitle>
            <CardDescription className="text-xs break-words">
              Controlled{" "}
              <code className="font-mono text-[11px] break-all">LLMSecurityAnalysisOutput</code>{" "}
              request validator targeting provisional{" "}
              <code className="font-mono text-[11px] break-all">{endpoint}</code>. Model responses remain untrusted advisory output—never verified security truth and never auto-executed.
            </CardDescription>
          </div>
          <div className="flex max-w-full flex-wrap items-center gap-1.5">
            <Badge
              variant="outline"
              className="max-w-full whitespace-normal break-words text-left border-amber-500/40 bg-amber-500/10 text-amber-300 text-[11px]"
            >
              AI Advisory (Untrusted)
            </Badge>
            <Badge
              variant="outline"
              className="max-w-full whitespace-normal break-all text-left font-mono text-[11px]"
            >
              claim_origin: llm_advisory
            </Badge>
          </div>
        </div>
      </CardHeader>

      <CardContent className="min-w-0 space-y-4">
        {providerSnapshot && !providerSnapshot.enabled && (
          <div
            role="note"
            className="flex items-start gap-2 rounded-md border bg-muted/20 p-2.5 text-xs text-muted-foreground"
          >
            <Info className="mt-0.5 h-4 w-4 shrink-0 text-primary" aria-hidden="true" />
            <span>
              Backend reports LLM provider currently disabled (<code className="font-mono">status: {providerSnapshot.status}</code>). Submissions will fail closed or report unmounted until enabled on the server.
            </span>
          </div>
        )}
        {providerSnapshot?.enabled && isModelEmbeddingBlocked && (
          <div
            role="alert"
            className="flex items-start gap-2 rounded-md border border-amber-500/40 bg-amber-500/10 p-2.5 text-xs text-amber-200"
          >
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-300" aria-hidden="true" />
            <span>
              Active backend model (<code className="font-mono">{providerSnapshot.model ?? "unconfigured"}</code>) is embedding-only and cannot generate structured chat completions unless a valid completion model is used.
            </span>
          </div>
        )}

        <form onSubmit={(e) => void handleSubmit(e)} className="min-w-0 space-y-3" noValidate>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="min-w-0 space-y-1">
              <label htmlFor="llm-structured-task" className="block text-xs font-medium">
                Analysis Task
              </label>
              <select
                id="llm-structured-task"
                value={task}
                onChange={(e) => setTask(e.target.value as LlmAnalysisTask)}
                disabled={scoped.isLoading}
                className="flex h-9 w-full rounded-md border border-input bg-background px-2.5 text-xs shadow-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-50"
              >
                <option value="triage_explanation">triage_explanation</option>
                <option value="event_summary">event_summary</option>
                <option value="threat_intel_synthesis">threat_intel_synthesis</option>
              </select>
            </div>

            <div className="min-w-0 space-y-1">
              <label htmlFor="llm-structured-model" className="block text-xs font-medium">
                Model Override (Optional)
              </label>
              <input
                id="llm-structured-model"
                type="text"
                value={modelInput}
                onChange={(e) => setModelInput(e.target.value)}
                placeholder={providerSnapshot?.model || "backend default"}
                maxLength={128}
                disabled={scoped.isLoading}
                className="flex h-9 w-full rounded-md border border-input bg-background px-2.5 font-mono text-xs shadow-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-50"
              />
            </div>

            <div className="min-w-0 space-y-1">
              <label htmlFor="llm-structured-max-tokens" className="block text-xs font-medium">
                Max Tokens (1–{MAX_LLM_TOKENS})
              </label>
              <input
                id="llm-structured-max-tokens"
                type="number"
                min={1}
                max={MAX_LLM_TOKENS}
                value={maxTokensInput}
                onChange={(e) => setMaxTokensInput(e.target.value)}
                disabled={scoped.isLoading}
                className="flex h-9 w-full rounded-md border border-input bg-background px-2.5 font-mono text-xs shadow-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-50"
              />
            </div>

            <div className="min-w-0 space-y-1">
              <label htmlFor="llm-structured-temperature" className="block text-xs font-medium">
                Temperature (0.0–2.0)
              </label>
              <input
                id="llm-structured-temperature"
                type="number"
                step="0.1"
                min={0}
                max={2}
                value={temperatureInput}
                onChange={(e) => setTemperatureInput(e.target.value)}
                disabled={scoped.isLoading}
                className="flex h-9 w-full rounded-md border border-input bg-background px-2.5 font-mono text-xs shadow-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-50"
              />
            </div>
          </div>

          <div className="space-y-1">
            <label htmlFor="llm-structured-prompt" className="block text-xs font-medium">
              Structured Analysis Prompt
            </label>
            <textarea
              id="llm-structured-prompt"
              rows={3}
              value={promptInput}
              onChange={(e) => setPromptInput(e.target.value)}
              maxLength={MAX_LLM_PROMPT_CHARS}
              placeholder="Summarize only facts backed by cited evidence refs; set uncertain=true if insufficient."
              disabled={scoped.isLoading}
              className="flex w-full rounded-md border border-input bg-background p-2.5 text-xs shadow-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-50"
            />
          </div>

          <div className="space-y-1">
            <label htmlFor="llm-structured-evidence-refs" className="block text-xs font-medium">
              Allowed Evidence Citations (Optional comma/space-separated allowlist)
            </label>
            <input
              id="llm-structured-evidence-refs"
              type="text"
              value={evidenceRefsInput}
              onChange={(e) => setEvidenceRefsInput(e.target.value)}
              placeholder="rag:src-mitre:doc-1:chk-1"
              disabled={scoped.isLoading}
              className="flex h-9 w-full rounded-md border border-input bg-background px-2.5 font-mono text-xs shadow-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-50"
            />
          </div>

          <div className="flex flex-wrap items-center justify-end gap-2">
            <Button
              type="submit"
              size="sm"
              disabled={scoped.isLoading}
              aria-busy={scoped.isLoading}
              className="text-xs"
            >
              <Send className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
              {scoped.isLoading ? "Validating Output..." : "Validate Structured Request"}
            </Button>
            {scoped.isLoading && (
              <Button
                type="button"
                size="sm"
                variant="outline"
                onClick={handleCancel}
                className="text-xs"
              >
                Cancel Request
              </Button>
            )}
          </div>
        </form>

        {!scoped.isLoading &&
          !scoped.cancelled &&
          !scoped.transportError &&
          !scoped.result &&
          !scoped.validationError && (
            <EmptyState
              title="No structured output validated in this session"
              description="Submit a bounded analysis prompt to inspect schema validation and untrusted advisory output."
              className="h-auto min-h-[120px] p-4 sm:p-5"
            />
          )}

        {!scoped.isLoading && scoped.cancelled && (
          <div
            role="status"
            aria-label="Structured output request cancelled"
            className="flex items-start gap-2 rounded-md border bg-muted/20 p-3 text-xs text-muted-foreground"
          >
            <Info className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" aria-hidden="true" />
            <span>
              Structured output request cancelled. Previous results remain cleared.
            </span>
          </div>
        )}

        {scoped.validationError && (
          <div
            role="alert"
            className="flex items-start gap-2 rounded-md border border-destructive/40 bg-destructive/10 p-2.5 text-xs text-destructive"
          >
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
            <span>{scoped.validationError}</span>
          </div>
        )}

        {scoped.isLoading && (
          <div className="space-y-1.5">
            <LoadingState
              text="Running controlled structured-output request..."
              className="h-auto min-h-[150px] p-4 sm:p-6"
            />
            <p className="text-center text-[11px] text-muted-foreground">
              Bounded up to 65s timeout; local model cold start may take 30s+. Use Cancel Request above to abort.
            </p>
          </div>
        )}

        {!scoped.isLoading && scoped.transportError && (
          <div className="space-y-2">
            <ErrorState
              title={scoped.transportError.title}
              description={scoped.transportError.message}
              correlationId={scoped.transportError.correlationId}
              onRetry={
                scoped.transportError.httpStatus === 401 ||
                scoped.transportError.httpStatus === 403 ||
                scoped.transportError.httpStatus === 422 ||
                scoped.transportError.title === "Malformed Structured Output Response"
                  ? undefined
                  : () => void runStructuredSubmit()
              }
              className="h-auto min-h-[140px] p-4 sm:p-6"
            />
            {scoped.transportError.httpStatus === 401 && (
              <div className="flex justify-center">
                <Link
                  href={
                    scoped.transportError.title.includes("Expired")
                      ? "/login?next=%2Fai-foundation&reason=session_expired"
                      : "/login?next=%2Fai-foundation"
                  }
                  className="rounded px-1 text-xs font-medium text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                >
                  {scoped.transportError.title.includes("Expired")
                    ? "Sign In Again"
                    : "Sign In to Test Structured Generation"}
                </Link>
              </div>
            )}
          </div>
        )}

        {!scoped.isLoading && !scoped.transportError && scoped.result && !scoped.result.supported && (
          <div
            role="status"
            aria-label="Structured generation endpoint unmounted"
            className="flex min-w-0 items-start gap-2.5 rounded-md border bg-muted/20 p-3 text-xs text-muted-foreground"
          >
            <Info className="mt-0.5 h-4 w-4 shrink-0 text-primary" aria-hidden="true" />
            <div className="min-w-0 flex-1 space-y-0.5">
              <p className="font-medium text-foreground">
                Structured output endpoint pending backend activation (HTTP {scoped.result.httpStatus})
              </p>
              <p className="break-words">
                Backend currently exposes <code className="font-mono break-all">/api/v1/llm/status</code>;{" "}
                <code className="font-mono break-all">{endpoint}</code> returned HTTP {scoped.result.httpStatus}. Zero model results were fabricated.
              </p>
            </div>
          </div>
        )}

        {!scoped.isLoading && !scoped.transportError && scoped.result?.supported && (
          <div
            role="region"
            aria-label="Structured LLM validation result"
            className="min-w-0 space-y-3 rounded-md border bg-muted/20 p-3 text-xs"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex min-w-0 flex-wrap items-center gap-2">
                <Badge
                  variant={scoped.result.ok ? "outline" : "destructive"}
                  className="max-w-full whitespace-normal break-words text-left font-mono text-[11px]"
                >
                  status: {scoped.result.status}
                </Badge>
                {scoped.result.ok ? (
                  <Badge
                    variant="outline"
                    className="max-w-full whitespace-normal break-words text-left border-amber-500/40 bg-amber-500/10 text-amber-300 text-[11px]"
                  >
                    Syntactic JSON Only — Untrusted Advisory
                  </Badge>
                ) : (
                  <Badge
                    variant="destructive"
                    className="max-w-full whitespace-normal break-words text-left text-[11px]"
                  >
                    Output Rejected — Not Verified Inference
                  </Badge>
                )}
                <Badge
                  variant="outline"
                  className="max-w-full whitespace-normal break-words text-left border-slate-500/40 bg-slate-500/10 text-slate-300 text-[10px]"
                >
                  Action Authorization: Denied (Advisory Only)
                </Badge>
              </div>

              {scoped.result.ok && scoped.result.parsed_output && (
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={() =>
                    void handleCopyMetadata(
                      JSON.stringify(
                        {
                          provider: scoped.result?.provider,
                          model: scoped.result?.model,
                          status: scoped.result?.status,
                          parsed_output: scoped.result?.parsed_output,
                        },
                        null,
                        2
                      )
                    )
                  }
                  className="h-7 text-[11px]"
                >
                  {copiedMetadata ? (
                    <>
                      <Check className="mr-1 h-3 w-3 text-emerald-400" aria-hidden="true" />
                      Copied JSON
                    </>
                  ) : (
                    <>
                      <Copy className="mr-1 h-3 w-3" aria-hidden="true" />
                      Copy Metadata
                    </>
                  )}
                </Button>
              )}
            </div>

            {(scoped.result.context_truncated || scoped.result.retrieval_truncated) && (
              <div
                role="alert"
                aria-label="Structured output partial evidence truncation warning"
                className="flex items-start gap-2 rounded border border-amber-500/40 bg-amber-500/10 p-2.5 text-amber-200"
              >
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-300" aria-hidden="true" />
                <div className="min-w-0 space-y-0.5">
                  <p className="font-semibold">
                    Partial Evidence Warning — Context Truncated Before Generation
                  </p>
                  <p className="text-[11px] break-words">
                    Retrieved evidence was truncated prior to generation. Validate omitted alerts, detections, and knowledge chunks independently.
                  </p>
                </div>
              </div>
            )}

            {scoped.result.unsafe_directives_detected.length > 0 && (
              <div
                role="alert"
                className="flex items-start gap-2 rounded border border-destructive/40 bg-destructive/10 p-2.5 text-destructive"
              >
                <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
                <span>
                  Unsafe execution or override directive blocked:{" "}
                  <code className="font-mono">
                    {scoped.result.unsafe_directives_detected.join(", ")}
                  </code>
                </span>
              </div>
            )}

            {(!scoped.result.ok ||
              scoped.result.validation_errors.length > 0 ||
              (scoped.result.validation_error_details?.length ?? 0) > 0 ||
              scoped.result.missing_fields.length > 0 ||
              scoped.result.unexpected_fields.length > 0 ||
              scoped.result.error) && (
              <div
                role="alert"
                aria-live="assertive"
                aria-atomic="true"
                className={`space-y-1.5 rounded border p-2.5 ${outcomeBanner?.containerClass ?? "border-destructive/40 bg-destructive/10"} ${outcomeBanner?.textClass ?? "text-destructive"}`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <p className="font-semibold">
                    {outcomeBanner?.title ?? "Schema / Validation Rejection"}
                  </p>
                  {scoped.result.httpStatus !== 200 && (
                    <Badge variant="outline" className="font-mono text-[10px]">
                      HTTP {scoped.result.httpStatus}
                    </Badge>
                  )}
                </div>
                {scoped.result.error && (
                  <p className="font-mono text-[11px] break-words">
                    [{scoped.result.error.category}] {scoped.result.error.message}
                  </p>
                )}
                {scoped.result.missing_fields.length > 0 && (
                  <p className="font-mono text-[11px] break-words">
                    Missing fields: {scoped.result.missing_fields.join(", ")}
                  </p>
                )}
                {scoped.result.unexpected_fields.length > 0 && (
                  <p className="font-mono text-[11px] break-words">
                    Unexpected extra fields: {scoped.result.unexpected_fields.join(", ")}
                  </p>
                )}
                {scoped.result.validation_error_details &&
                scoped.result.validation_error_details.length > 0 ? (
                  <ul className="space-y-1 text-[11px]" aria-label="Backend structured field issues">
                    {scoped.result.validation_error_details.map((issue, idx) => (
                      <li
                        key={`field-issue-${idx}`}
                        className="flex min-w-0 flex-wrap items-center gap-1.5 rounded border border-destructive/20 bg-background/40 px-2 py-1"
                      >
                        <code className="font-mono font-semibold break-all">{issue.field}</code>
                        <Badge
                          variant="outline"
                          className="max-w-full whitespace-normal break-all text-left font-mono text-[10px]"
                        >
                          {issue.issue_type}
                        </Badge>
                        {isCitationRejectionIssueType(issue.issue_type) && (
                          <Badge variant="destructive" className="text-[10px]">
                            Rejected Citation
                          </Badge>
                        )}
                        <span className="min-w-0 break-words [overflow-wrap:anywhere]">
                          {issue.message}
                        </span>
                      </li>
                    ))}
                  </ul>
                ) : (
                  scoped.result.validation_errors.length > 0 ? (
                    <ul className="ml-4 list-disc space-y-0.5 text-[11px]">
                      {scoped.result.validation_errors.map((errMsg, idx) => (
                        <li key={`val-err-${idx}`}>{errMsg}</li>
                      ))}
                    </ul>
                  ) : (
                    scoped.result.missing_fields.length === 0 &&
                    scoped.result.unexpected_fields.length === 0 &&
                    !scoped.result.error && (
                      <p className="text-[11px]">
                        Backend rejected or returned an incomplete structured-output response without details.
                      </p>
                    )
                  )
                )}
                {outcomeBanner?.recoveryHint && (
                  <p className="border-t border-current/15 pt-1.5 text-[11px] opacity-90 break-words">
                    {outcomeBanner.recoveryHint}
                  </p>
                )}
              </div>
            )}

            {scoped.result.parsed_output && (
              <div className="min-w-0 space-y-3">
                <div
                  role="region"
                  aria-label="Untrusted model generated output"
                  className="min-w-0 space-y-2.5 rounded border border-border/70 bg-background/60 p-3"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border/50 pb-1.5">
                    <span className="min-w-0 text-[11px] font-semibold text-amber-300 break-words">
                      {scoped.result.semantically_verified
                        ? "Semantically Checked Advisory Claim — Confirm Against Authoritative Telemetry"
                        : "Untrusted Model Output (Syntactic Advisory — Not Verified Evidence)"}
                    </span>
                    <div className="flex max-w-full flex-wrap items-center gap-1.5">
                      <Badge
                        variant="secondary"
                        className="max-w-full whitespace-normal break-all text-left font-mono text-[11px]"
                      >
                        assessment: {scoped.result.parsed_output.assessment}
                      </Badge>
                      <Badge
                        variant="outline"
                        className="max-w-full whitespace-normal break-all text-left font-mono text-[11px]"
                      >
                        insufficient_evidence: {String(scoped.result.parsed_output.insufficient_evidence)}
                      </Badge>
                      {scoped.result.parsed_output.confidence !== null && (
                        <Badge
                          variant="outline"
                          className="max-w-full whitespace-normal break-all text-left font-mono text-[11px]"
                        >
                          confidence: {Math.round(scoped.result.parsed_output.confidence * 100)}%
                        </Badge>
                      )}
                    </div>
                  </div>

                  <div>
                    <p className="text-[11px] font-medium text-muted-foreground">
                      Advisory Summary (Plain Text)
                    </p>
                    <p className="mt-1 whitespace-pre-wrap break-words text-xs text-foreground">
                      {scoped.result.parsed_output.summary}
                    </p>
                  </div>

                  {scoped.result.parsed_output.uncertainty_reason && (
                    <div>
                      <p className="text-[11px] font-medium text-amber-300">Uncertainty Reason</p>
                      <p className="mt-0.5 break-words text-xs text-foreground">
                        {scoped.result.parsed_output.uncertainty_reason}
                      </p>
                    </div>
                  )}

                  {scoped.result.parsed_output.recommended_next_step && (
                    <div>
                      <p className="text-[11px] font-medium text-muted-foreground">
                        Read-Only Analyst Note (Non-Executable)
                      </p>
                      <p className="mt-0.5 break-words text-xs text-foreground">
                        {scoped.result.parsed_output.recommended_next_step}
                      </p>
                    </div>
                  )}
                </div>

                <div
                  role="region"
                  aria-label="Model-claimed evidence citations"
                  className="space-y-2 rounded border border-dashed border-border/70 bg-muted/10 p-3"
                >
                  <p className="text-[11px] font-medium text-muted-foreground">
                    Model-Claimed Evidence Citations (Requires Independent Verification)
                  </p>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="text-[11px] text-muted-foreground">Cited Evidence Refs:</span>
                    {scoped.result.parsed_output.evidence_refs.length > 0 ? (
                      scoped.result.parsed_output.evidence_refs.map((refId) => {
                        const citationClass = classifyModelEvidenceCitation(
                          refId,
                          attachedEvidenceRefs ?? []
                        )
                        return (
                          <span key={refId} className="inline-flex max-w-full flex-wrap items-center gap-1">
                            <Badge
                              variant="outline"
                              className="max-w-full whitespace-normal break-all font-mono text-[10px]"
                            >
                              {refId}
                            </Badge>
                            <Badge
                              variant={
                                citationClass === "unresolved_alias_rejected"
                                  ? "destructive"
                                  : "outline"
                              }
                              className={
                                citationClass === "canonical_allowlisted"
                                  ? "border-sky-500/40 bg-sky-500/10 text-sky-300 text-[10px]"
                                  : citationClass === "unresolved_alias_rejected"
                                    ? "text-[10px]"
                                    : "border-amber-500/40 bg-amber-500/10 text-amber-300 text-[10px]"
                              }
                            >
                              {citationClass === "canonical_allowlisted"
                                ? "In Request Allowlist"
                                : citationClass === "unresolved_alias_rejected"
                                  ? "Unresolved Alias (Rejected)"
                                  : "Unattached Claim"}
                            </Badge>
                          </span>
                        )
                      })
                    ) : (
                      <span className="text-[11px] text-muted-foreground">
                        None (no cited evidence references)
                      </span>
                    )}
                  </div>

                  {scoped.result.parsed_output.mitre_references.length > 0 && (
                    <div className="space-y-1.5">
                      <span className="block text-[11px] text-muted-foreground">
                        Model-Claimed MITRE ATT&CK Refs (Verify Against Authoritative KB):
                      </span>
                      <div className="flex flex-wrap items-center gap-1.5">
                        {scoped.result.parsed_output.mitre_references.map((m) => (
                          <div
                            key={m.technique_id}
                            className="inline-flex max-w-full flex-wrap items-center gap-1 rounded border border-border/50 bg-background/40 px-2 py-1"
                          >
                            <Badge
                              variant="secondary"
                              className="max-w-full whitespace-normal break-words text-left font-mono text-[10px]"
                            >
                              {m.technique_id} — {m.technique_name}
                            </Badge>
                            {(m.supporting_evidence_refs ?? []).map((supRef) => {
                              const supClass = classifyModelEvidenceCitation(
                                supRef,
                                attachedEvidenceRefs ?? []
                              )
                              return (
                                <Badge
                                  key={`${m.technique_id}-${supRef}`}
                                  variant={
                                    supClass === "unresolved_alias_rejected"
                                      ? "destructive"
                                      : "outline"
                                  }
                                  className="max-w-full whitespace-normal break-all font-mono text-[10px]"
                                >
                                  {supRef}
                                  {supClass === "unresolved_alias_rejected"
                                    ? " (Rejected Alias)"
                                    : supClass === "canonical_allowlisted"
                                      ? " (Allowlisted)"
                                      : " (Unverified)"}
                                </Badge>
                              )
                            })}
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              </div>
            )}

            {scoped.result.ok && scoped.result.parsed_output && scoped.result.raw_json_preview && (
              <details className="min-w-0 rounded border border-border/60 bg-background/40 p-2">
                <summary className="cursor-pointer rounded px-1 py-0.5 text-[11px] font-medium text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring">
                  Validated JSON Payload Preview
                </summary>
                <pre className="mt-2 max-h-48 max-w-full overflow-auto whitespace-pre-wrap [overflow-wrap:anywhere] font-mono text-[11px] text-foreground">
                  {scoped.result.raw_json_preview}
                </pre>
              </details>
            )}

            <div className="flex min-w-0 flex-wrap gap-3 font-mono text-[11px] text-muted-foreground">
              {scoped.result.provider && <span className="break-all">provider: {scoped.result.provider}</span>}
              {scoped.result.model && <span className="break-all">model: {scoped.result.model}</span>}
              {scoped.result.latency_ms !== null && (
                <span>latency: {Math.round(scoped.result.latency_ms)}ms</span>
              )}
              {scoped.result.response_bytes !== null && (
                <span>bytes: {scoped.result.response_bytes}</span>
              )}
              {scoped.result.usage?.total_tokens !== null &&
                scoped.result.usage?.total_tokens !== undefined && (
                  <span>tokens: {scoped.result.usage.total_tokens}</span>
                )}
              {scoped.result.usage &&
                (scoped.result.usage.prompt_tokens !== null ||
                  scoped.result.usage.completion_tokens !== null ||
                  scoped.result.usage.total_tokens !== null) && (
                  <span className="break-words">
                    provider-reported usage:{" "}
                    {scoped.result.usage.prompt_tokens !== null
                      ? `prompt ${scoped.result.usage.prompt_tokens}`
                      : "prompt —"}
                    {" / "}
                    {scoped.result.usage.completion_tokens !== null
                      ? `completion ${scoped.result.usage.completion_tokens}`
                      : "completion —"}
                    {" / "}
                    {scoped.result.usage.total_tokens !== null
                      ? `total ${scoped.result.usage.total_tokens}`
                      : "total —"}{" "}
                    tokens (Context Consumption: Not Verified)
                  </span>
                )}
              {scoped.result.context_budget?.estimated_rag_tokens !== null &&
                scoped.result.context_budget?.estimated_rag_tokens !== undefined && (
                  <span className="break-words text-amber-300">
                    estimated context: ~{scoped.result.context_budget.estimated_rag_tokens} tokens (Estimate)
                  </span>
                )}
            </div>

            <div className="flex items-start gap-2 rounded border border-amber-500/30 bg-amber-500/5 px-2.5 py-1.5 text-[11px] text-muted-foreground">
              <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-400" aria-hidden="true" />
              <span>
                Structured JSON schema compliance does not verify factual correctness; validate all claims against authoritative alerts, detections, and TI records.
              </span>
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  )
}
