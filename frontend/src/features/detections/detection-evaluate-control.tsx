"use client"

import * as React from "react"
import Link from "next/link"
import { AlertCircle, CheckCircle2, ExternalLink, Loader2, Play, ShieldAlert } from "lucide-react"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import {
  ApiError,
  DEFAULT_DETECTIONS_EVALUATE_LIMIT,
  MAX_DETECTIONS_EVALUATE_LIMIT,
  MAX_DETECTIONS_RULE_IDS,
  evaluateDetections,
} from "@/lib/api"
import { validateSafeRouteResourceId } from "@/navigation/phase3-navigation"
import { classifyApiFailure } from "@/hooks/error-classification"
import type {
  BackendValidationErrorItem,
  DetectionEvaluationRequest,
  DetectionEvaluationResponse,
  DetectionRuleSummary,
} from "@/types"

interface DetectionEvaluateControlProps {
  rules: DetectionRuleSummary[]
  onEvaluationComplete?: (response: DetectionEvaluationResponse) => void
}

interface EvaluationErrorState {
  title: string
  message: string
  correlationId?: string
  fieldErrors?: BackendValidationErrorItem[]
}

export function DetectionEvaluateControl({
  rules,
  onEvaluationComplete,
}: DetectionEvaluateControlProps) {
  const [startLocal, setStartLocal] = React.useState("")
  const [endLocal, setEndLocal] = React.useState("")
  const [selectedRuleIds, setSelectedRuleIds] = React.useState<string[]>([])
  const [limitInput, setLimitInput] = React.useState(String(DEFAULT_DETECTIONS_EVALUATE_LIMIT))
  const [confirming, setConfirming] = React.useState(false)
  const [isEvaluating, setIsEvaluating] = React.useState(false)
  const [validationError, setValidationError] = React.useState<string | null>(null)
  const [evalError, setEvalError] = React.useState<EvaluationErrorState | null>(null)
  const [evalResult, setEvalResult] = React.useState<DetectionEvaluationResponse | null>(null)

  const isEvaluatingRef = React.useRef(false)
  const isMountedRef = React.useRef(true)

  React.useEffect(() => {
    isMountedRef.current = true
    return () => {
      isMountedRef.current = false
    }
  }, [])

  const enabledRules = React.useMemo(() => rules.filter((r) => r.enabled), [rules])

  const parseUtcIsoOrNull = (val: string): string | null => {
    const trimmed = val.trim()
    if (!trimmed) return null
    const parsed = new Date(trimmed)
    return Number.isNaN(parsed.getTime()) ? null : parsed.toISOString()
  }

  const validateAndBuildRequest = ():
    | { ok: true; request: DetectionEvaluationRequest }
    | { ok: false; error: string } => {
    const startIso = parseUtcIsoOrNull(startLocal)
    if (startLocal.trim() && !startIso) {
      return { ok: false, error: "Start time must be a valid date and time." }
    }
    const endIso = parseUtcIsoOrNull(endLocal)
    if (endLocal.trim() && !endIso) {
      return { ok: false, error: "End time must be a valid date and time." }
    }
    if (startIso && endIso && startIso > endIso) {
      return { ok: false, error: "Start time must be earlier than or equal to End time." }
    }

    const parsedLimit = Number(limitInput.trim())
    if (
      !Number.isInteger(parsedLimit) ||
      parsedLimit < 1 ||
      parsedLimit > MAX_DETECTIONS_EVALUATE_LIMIT
    ) {
      return {
        ok: false,
        error: `Event evaluation limit must be an integer between 1 and ${MAX_DETECTIONS_EVALUATE_LIMIT}.`,
      }
    }

    if (selectedRuleIds.length > MAX_DETECTIONS_RULE_IDS) {
      return {
        ok: false,
        error: `Select at most ${MAX_DETECTIONS_RULE_IDS} target rules per evaluation request (or leave unchecked to run all enabled rules).`,
      }
    }

    const req: DetectionEvaluationRequest = { limit: parsedLimit }
    if (startIso) req.start_time = startIso
    if (endIso) req.end_time = endIso
    if (selectedRuleIds.length > 0) req.rule_ids = selectedRuleIds

    return { ok: true, request: req }
  }

  const handleToggleRuleId = (ruleId: string) => {
    setSelectedRuleIds((prev) =>
      prev.includes(ruleId) ? prev.filter((id) => id !== ruleId) : [...prev, ruleId]
    )
    setConfirming(false)
    setValidationError(null)
  }

  const handlePrepareEvaluation = (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault()
    if (isEvaluating || isEvaluatingRef.current) return
    setValidationError(null)
    setEvalError(null)

    const validation = validateAndBuildRequest()
    if (!validation.ok) {
      setConfirming(false)
      setValidationError(validation.error)
      return
    }
    setConfirming(true)
  }

  const handleConfirmEvaluation = async () => {
    if (isEvaluating || isEvaluatingRef.current) return
    setValidationError(null)
    setEvalError(null)

    const validation = validateAndBuildRequest()
    if (!validation.ok) {
      setConfirming(false)
      setValidationError(validation.error)
      return
    }

    isEvaluatingRef.current = true
    setIsEvaluating(true)
    setConfirming(false)
    setEvalResult(null)

    try {
      const response = await evaluateDetections(validation.request)
      if (!isMountedRef.current) return
      setEvalResult(response)
      onEvaluationComplete?.(response)
    } catch (err) {
      if (!isMountedRef.current) return
      if (err instanceof ApiError) {
        setEvalError({
          title:
            err.status === 422
              ? "Evaluation Validation Error"
              : err.status === 401 || err.status === 403
                ? "Authorization Required"
                : err.status === 429
                  ? "Rate Limit Exceeded"
                  : err.status === 502
                    ? "Bad Gateway"
                    : err.status === 503
                      ? "Service Unavailable"
                      : err.status === 504
                        ? "Gateway Timeout"
                        : err.status >= 500
                          ? "Server Error"
                          : `Evaluation Failed (HTTP ${err.status})`,
          message: err.userMessage,
          correlationId: err.correlationId,
          fieldErrors: err.validationErrors.length > 0 ? err.validationErrors : undefined,
        })
      } else {
        const classified = classifyApiFailure(
          err,
          "An unexpected error occurred while evaluating detections."
        )
        setEvalError({
          title: classified.label,
          message: classified.userMessage,
          correlationId: classified.correlationId,
        })
      }
    } finally {
      isEvaluatingRef.current = false
      if (isMountedRef.current) {
        setIsEvaluating(false)
      }
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-lg">
          <Play className="h-4 w-4 text-primary" aria-hidden="true" />
          Manual Deterministic Evaluation
        </CardTitle>
        <CardDescription>
          Explicitly evaluate stored normalized events against enabled deterministic rules on demand. No automatic or continuous evaluation runs in the background.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <form onSubmit={handlePrepareEvaluation} className="space-y-4" noValidate>
          <div className="grid gap-3 sm:grid-cols-3">
            <div className="space-y-1.5">
              <label htmlFor="eval-start-time" className="block text-xs font-medium">
                Start Time (Optional)
              </label>
              <input
                id="eval-start-time"
                type="datetime-local"
                value={startLocal}
                onChange={(e) => {
                  setStartLocal(e.target.value)
                  setConfirming(false)
                  setValidationError(null)
                }}
                disabled={isEvaluating}
                className="flex h-9 w-full rounded-md border border-input bg-background px-2.5 text-xs shadow-sm focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:opacity-50"
              />
            </div>

            <div className="space-y-1.5">
              <label htmlFor="eval-end-time" className="block text-xs font-medium">
                End Time (Optional)
              </label>
              <input
                id="eval-end-time"
                type="datetime-local"
                value={endLocal}
                onChange={(e) => {
                  setEndLocal(e.target.value)
                  setConfirming(false)
                  setValidationError(null)
                }}
                disabled={isEvaluating}
                className="flex h-9 w-full rounded-md border border-input bg-background px-2.5 text-xs shadow-sm focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:opacity-50"
              />
            </div>

            <div className="space-y-1.5">
              <label htmlFor="eval-event-limit" className="block text-xs font-medium">
                Max Events to Evaluate (1–{MAX_DETECTIONS_EVALUATE_LIMIT})
              </label>
              <input
                id="eval-event-limit"
                type="number"
                min={1}
                max={MAX_DETECTIONS_EVALUATE_LIMIT}
                value={limitInput}
                onChange={(e) => {
                  setLimitInput(e.target.value)
                  setConfirming(false)
                  setValidationError(null)
                }}
                disabled={isEvaluating}
                className="flex h-9 w-full rounded-md border border-input bg-background px-2.5 font-mono text-xs shadow-sm focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:opacity-50"
              />
            </div>
          </div>

          {enabledRules.length > 0 && (
            <div className="space-y-1.5">
              <p className="text-xs font-medium text-muted-foreground">
                Target Rules (leave unchecked to run all enabled rules; max {MAX_DETECTIONS_RULE_IDS} explicit selections)
              </p>
              <div className="flex max-h-40 flex-wrap gap-2 overflow-y-auto pr-1">
                {enabledRules.map((rule) => {
                  const checked = selectedRuleIds.includes(rule.rule_id)
                  return (
                    <label
                      key={rule.rule_id}
                      className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border bg-muted/20 px-2.5 py-1 text-xs"
                    >
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => handleToggleRuleId(rule.rule_id)}
                        disabled={isEvaluating}
                        aria-label={`Select rule ${rule.rule_id}`}
                        className="h-3.5 w-3.5 rounded border border-input"
                      />
                      <span className="font-mono text-[11px]">{rule.rule_id}</span>
                    </label>
                  )
                })}
              </div>
            </div>
          )}

          {validationError && (
            <div
              role="alert"
              className="flex items-start gap-2 rounded-md border border-destructive/30 bg-destructive/10 p-2.5 text-xs text-destructive"
            >
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
              <span>{validationError}</span>
            </div>
          )}

          {!confirming ? (
            <Button type="submit" disabled={isEvaluating} aria-busy={isEvaluating}>
              {isEvaluating ? (
                <>
                  <Loader2 className="mr-2 h-4 w-4 animate-spin" aria-hidden="true" />
                  Evaluating...
                </>
              ) : (
                <>
                  <Play className="mr-2 h-4 w-4" aria-hidden="true" />
                  Run Rule Evaluation
                </>
              )}
            </Button>
          ) : (
            <div
              role="region"
              aria-label="Confirm detection evaluation"
              className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-200"
            >
              <div className="flex items-start gap-2">
                <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-amber-300" aria-hidden="true" />
                <span>
                  Evaluate up to <strong>{limitInput}</strong> stored normalized events using{" "}
                  <strong>
                    {selectedRuleIds.length > 0
                      ? `${selectedRuleIds.length} selected rule(s)`
                      : "all enabled deterministic rules"}
                  </strong>
                  ?
                </span>
              </div>
              <div className="flex items-center gap-2">
                <Button
                  type="button"
                  size="sm"
                  onClick={() => void handleConfirmEvaluation()}
                  disabled={isEvaluating}
                  aria-busy={isEvaluating}
                >
                  Confirm Evaluation
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => setConfirming(false)}
                  disabled={isEvaluating}
                >
                  Cancel
                </Button>
              </div>
            </div>
          )}
        </form>

        {evalError && (
          <div
            role="alert"
            aria-live="assertive"
            className="space-y-2 rounded-md border border-destructive/30 bg-destructive/10 p-3 text-xs text-destructive"
          >
            <div className="flex items-start gap-2">
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
              <div className="space-y-1">
                <p className="font-medium">{evalError.title}</p>
                <p>{evalError.message}</p>
                {evalError.correlationId && (
                  <p className="font-mono break-all">Request ID: {evalError.correlationId}</p>
                )}
              </div>
            </div>
            {evalError.fieldErrors && (
              <ul className="ml-6 list-disc space-y-0.5">
                {evalError.fieldErrors.map((errItem, idx) => (
                  <li key={`${errItem.field ?? "field"}-${idx}`}>
                    {errItem.field ? (
                      <span className="font-mono font-semibold">{errItem.field}: </span>
                    ) : null}
                    {errItem.message}
                  </li>
                ))}
              </ul>
            )}
          </div>
        )}

        {evalResult && (
          <div
            role="status"
            aria-live="polite"
            className="space-y-3 rounded-md border border-emerald-500/30 bg-emerald-500/10 p-3 text-xs text-emerald-200"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 font-medium text-emerald-300">
                <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
                <span>Deterministic Evaluation Completed</span>
              </div>
              {evalResult.rule_errors.length > 0 && (
                <Badge variant="outline" className="border-amber-500/40 text-amber-300">
                  {evalResult.rule_errors.length} rule error(s)
                </Badge>
              )}
            </div>

            <dl className="grid grid-cols-2 gap-2 sm:grid-cols-4 lg:grid-cols-7">
              <div className="rounded bg-background/40 p-2">
                <dt className="text-[11px] text-muted-foreground">Evaluated Events</dt>
                <dd className="font-mono text-sm font-semibold text-foreground">
                  {evalResult.evaluated_events}
                </dd>
              </div>
              <div className="rounded bg-background/40 p-2">
                <dt className="text-[11px] text-muted-foreground">Skipped Ineligible</dt>
                <dd className="font-mono text-sm font-semibold text-foreground">
                  {evalResult.skipped_ineligible_events}
                </dd>
              </div>
              <div className="rounded bg-background/40 p-2">
                <dt className="text-[11px] text-muted-foreground">Rules Executed</dt>
                <dd className="font-mono text-sm font-semibold text-foreground">
                  {evalResult.rules_executed}
                </dd>
              </div>
              <div className="rounded bg-background/40 p-2">
                <dt className="text-[11px] text-muted-foreground">Matches Found</dt>
                <dd className="font-mono text-sm font-semibold text-foreground">
                  {evalResult.matches_found}
                </dd>
              </div>
              <div className="rounded bg-background/40 p-2">
                <dt className="text-[11px] text-muted-foreground">Created</dt>
                <dd className="font-mono text-sm font-semibold text-foreground">
                  {evalResult.created_count}
                </dd>
              </div>
              <div className="rounded bg-background/40 p-2">
                <dt className="text-[11px] text-muted-foreground">Updated</dt>
                <dd className="font-mono text-sm font-semibold text-foreground">
                  {evalResult.updated_count}
                </dd>
              </div>
              <div className="rounded bg-background/40 p-2">
                <dt className="text-[11px] text-muted-foreground">Deduplicated</dt>
                <dd className="font-mono text-sm font-semibold text-foreground">
                  {evalResult.deduplicated_count}
                </dd>
              </div>
            </dl>

            {evalResult.alert_orchestration && (() => {
              const orch = evalResult.alert_orchestration
              const numVal = (k: string): number | null =>
                typeof orch[k] === "number" && Number.isFinite(orch[k] as number)
                  ? (orch[k] as number)
                  : null
              const alertsCreated = numVal("alerts_created")
              const alertsDedup = numVal("alerts_deduplicated")
              const alertsReplayed = numVal("alerts_replayed")
              const alertsFailed = numVal("alerts_failed")
              const incidentsCreated = numVal("incidents_created")
              const incidentsGrouped = numVal("incidents_grouped")
              const incidentsFailed = numVal("incidents_failed")
              const rawItems = Array.isArray(orch.items) ? orch.items : []
              const linkedRecords = rawItems
                .filter(
                  (entry): entry is Record<string, unknown> =>
                    Boolean(entry && typeof entry === "object" && !Array.isArray(entry))
                )
                .slice(0, 8)
                .map((entry) => ({
                  ruleId: typeof entry.rule_id === "string" ? entry.rule_id : null,
                  alertId: validateSafeRouteResourceId(
                    typeof entry.alert_id === "string" ? entry.alert_id : null
                  ),
                  incidentId: validateSafeRouteResourceId(
                    typeof entry.incident_id === "string" ? entry.incident_id : null
                  ),
                }))
                .filter((r) => r.alertId !== null || r.incidentId !== null)

              return (
                <div
                  role="region"
                  aria-label="Detection alert orchestration summary"
                  className="space-y-2 rounded border border-border/70 bg-background/50 p-2.5 text-foreground"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-medium">
                      Alert Bridge Orchestration (
                      {orch.enabled === false ? "Disabled" : "Executed"})
                    </span>
                    {((alertsFailed ?? 0) > 0 || (incidentsFailed ?? 0) > 0) && (
                      <Badge variant="destructive" className="text-[11px]">
                        {(alertsFailed ?? 0) + (incidentsFailed ?? 0)} failure(s)
                      </Badge>
                    )}
                  </div>
                  <div className="flex flex-wrap gap-3 font-mono text-[11px] text-muted-foreground">
                    {alertsCreated !== null && <span>Alerts created: {alertsCreated}</span>}
                    {alertsDedup !== null && <span>Deduplicated: {alertsDedup}</span>}
                    {alertsReplayed !== null && <span>Replayed: {alertsReplayed}</span>}
                    {incidentsCreated !== null && <span>Incidents created: {incidentsCreated}</span>}
                    {incidentsGrouped !== null && <span>Grouped: {incidentsGrouped}</span>}
                  </div>
                  {linkedRecords.length > 0 && (
                    <div className="flex flex-wrap items-center gap-2 pt-1 text-[11px]">
                      {linkedRecords.map((rec, idx) => (
                        <React.Fragment key={`orch-link-${idx}`}>
                          {rec.alertId && (
                            <Link
                              href={`/alerts?alertId=${encodeURIComponent(rec.alertId)}`}
                              className="inline-flex items-center gap-1 rounded border border-primary/40 bg-primary/10 px-2 py-0.5 font-mono text-primary hover:bg-primary/20 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                            >
                              <span>
                                Alert {rec.ruleId ? `(${rec.ruleId})` : rec.alertId.slice(0, 8)}
                              </span>
                              <ExternalLink className="h-3 w-3" aria-hidden="true" />
                            </Link>
                          )}
                          {rec.incidentId && (
                            <Link
                              href={`/incidents?incidentId=${encodeURIComponent(rec.incidentId)}`}
                              className="inline-flex items-center gap-1 rounded border border-primary/40 bg-primary/10 px-2 py-0.5 font-mono text-primary hover:bg-primary/20 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                            >
                              <span>Incident {rec.incidentId.slice(0, 8)}</span>
                              <ExternalLink className="h-3 w-3" aria-hidden="true" />
                            </Link>
                          )}
                        </React.Fragment>
                      ))}
                    </div>
                  )}
                </div>
              )
            })()}

            {evalResult.rule_errors.length > 0 && (
              <div
                role="alert"
                className="space-y-1 rounded border border-amber-500/40 bg-amber-500/10 p-2.5 text-amber-200"
              >
                <p className="font-medium text-amber-300">
                  Partial Rule Errors (other rules completed normally):
                </p>
                <ul className="ml-4 list-disc space-y-0.5">
                  {evalResult.rule_errors.map((errEntry, idx) => (
                    <li key={`${errEntry.rule_id}-${idx}`}>
                      <span className="font-mono font-semibold">{errEntry.rule_id}: </span>
                      <span>{errEntry.error}</span>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        )}
      </CardContent>
    </Card>
  )
}
