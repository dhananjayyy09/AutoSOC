"use client"

import * as React from "react"
import Link from "next/link"
import { AlertCircle, CheckCircle2, Loader2, Lock } from "lucide-react"
import { Button } from "@/components/ui/button"
import { classifyContextualApiFailure } from "@/hooks/error-classification"
import {
  ApiError,
  MAX_ALERT_STATUS_REASON_LENGTH,
  MAX_ASSIGNEE_LENGTH,
  MAX_NOTES_LENGTH,
  getAllowedAlertTransitions,
  updateAlertStatusProvisional,
} from "@/lib/api"
import { AlertStatusBadge, getAlertStatusPresentation } from "./alert-status-badge"
import type {
  AlertResponse,
  AlertStatus,
  AlertStatusUpdateRequest,
  AuthSessionStatus,
} from "@/types"

const UNSAFE_CONTROL_CHAR_REGEX =
  /[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/
const UNSAFE_MULTILINE_REGEX =
  /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/

export interface AlertStatusControlsProps {
  alert: AlertResponse
  canMutate: boolean
  authStatus?: AuthSessionStatus
  onAlertUpdated?: (updatedAlert: AlertResponse) => void
  onConflictRefresh?: () => void
  onSubmitUpdate?: (
    alertId: string,
    payload: AlertStatusUpdateRequest
  ) => Promise<AlertResponse>
}

export function AlertStatusControls({
  alert,
  canMutate,
  authStatus = "unauthenticated",
  onAlertUpdated,
  onConflictRefresh,
  onSubmitUpdate,
}: AlertStatusControlsProps) {
  const alertId = alert.alert_id
  const allowedTargets = React.useMemo(
    () => getAllowedAlertTransitions(alert.status),
    [alert.status]
  )

  const formScopeKey = `${alert.alert_id}:${alert.status}:${alert.assigned_to ?? ""}:${alert.notes ?? ""}`
  const [draft, setDraft] = React.useState<{
    scopeKey: string
    target: AlertStatus | ""
    reason: string
    assignedTo: string
    notes: string
    validationError: string | null
  }>({
    scopeKey: formScopeKey,
    target: "",
    reason: "",
    assignedTo: alert.assigned_to ?? "",
    notes: alert.notes ?? "",
    validationError: null,
  })
  const [submitErrorState, setSubmitErrorState] = React.useState<{
    alertId: string
    error: { message: string; correlationId?: string } | null
  }>({
    alertId,
    error: null,
  })
  const [isSubmitting, setIsSubmitting] = React.useState(false)
  const [successMessage, setSuccessMessage] = React.useState<string | null>(null)
  const inFlightRef = React.useRef(false)
  const isMountedRef = React.useRef(true)

  const selectedTarget = draft.scopeKey === formScopeKey ? draft.target : ""
  const reason = draft.scopeKey === formScopeKey ? draft.reason : ""
  const assignedTo =
    draft.scopeKey === formScopeKey ? draft.assignedTo : (alert.assigned_to ?? "")
  const notes = draft.scopeKey === formScopeKey ? draft.notes : (alert.notes ?? "")
  const validationError = draft.scopeKey === formScopeKey ? draft.validationError : null
  const submitError = submitErrorState.alertId === alertId ? submitErrorState.error : null

  const updateDraft = React.useCallback(
    (patch: Partial<Omit<typeof draft, "scopeKey">>) => {
      setDraft((prev) => {
        const base =
          prev.scopeKey === formScopeKey
            ? prev
            : {
                scopeKey: formScopeKey,
                target: "" as AlertStatus | "",
                reason: "",
                assignedTo: alert.assigned_to ?? "",
                notes: alert.notes ?? "",
                validationError: null,
              }
        return { ...base, ...patch }
      })
    },
    [formScopeKey, alert.assigned_to, alert.notes]
  )

  const setSelectedTarget = (target: AlertStatus | "") => updateDraft({ target })
  const setReason = (nextReason: string) => updateDraft({ reason: nextReason })
  const setAssignedTo = (nextAssignee: string) => updateDraft({ assignedTo: nextAssignee })
  const setNotes = (nextNotes: string) => updateDraft({ notes: nextNotes })
  const setValidationError = (nextErr: string | null) =>
    updateDraft({ validationError: nextErr })
  const setSubmitError = (nextErr: { message: string; correlationId?: string } | null) =>
    setSubmitErrorState({ alertId, error: nextErr })

  React.useEffect(() => {
    isMountedRef.current = true
    return () => {
      isMountedRef.current = false
    }
  }, [])

  const handleSubmit = async (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault()
    if (!canMutate || inFlightRef.current || isSubmitting) return

    setValidationError(null)
    setSubmitError(null)
    setSuccessMessage(null)

    if (!selectedTarget || !allowedTargets.includes(selectedTarget)) {
      setValidationError("Select a valid target alert status transition.")
      return
    }

    if (reason && UNSAFE_CONTROL_CHAR_REGEX.test(reason)) {
      setValidationError("Reason must not contain control characters.")
      return
    }
    if (reason.trim().length > MAX_ALERT_STATUS_REASON_LENGTH) {
      setValidationError(
        `Reason must not exceed ${MAX_ALERT_STATUS_REASON_LENGTH} characters.`
      )
      return
    }
    if (assignedTo && UNSAFE_CONTROL_CHAR_REGEX.test(assignedTo)) {
      setValidationError("Assignee must not contain control characters.")
      return
    }
    if (assignedTo.trim().length > MAX_ASSIGNEE_LENGTH) {
      setValidationError(`Assignee must not exceed ${MAX_ASSIGNEE_LENGTH} characters.`)
      return
    }
    if (notes && UNSAFE_MULTILINE_REGEX.test(notes)) {
      setValidationError("Notes must not contain unsafe control characters.")
      return
    }
    if (notes.trim().length > MAX_NOTES_LENGTH) {
      setValidationError(`Notes must not exceed ${MAX_NOTES_LENGTH} characters.`)
      return
    }

    const payload: AlertStatusUpdateRequest = {
      status: selectedTarget,
      expected_previous_status: alert.status,
      ...(reason.trim() ? { reason: reason.trim() } : {}),
      ...(assignedTo.trim() ? { assigned_to: assignedTo.trim() } : {}),
      ...(notes.trim() ? { notes: notes.trim() } : {}),
    }

    inFlightRef.current = true
    setIsSubmitting(true)
    try {
      const submitFn = onSubmitUpdate ?? updateAlertStatusProvisional
      const updated = await submitFn(alertId, payload)
      if (!isMountedRef.current) return
      setSelectedTarget("")
      setReason("")
      setSuccessMessage(
        `Status updated to ${getAlertStatusPresentation(updated.status).label}.`
      )
      onAlertUpdated?.(updated)
    } catch (err) {
      if (!isMountedRef.current) return
      if (err instanceof ApiError && err.status === 404) {
        setSubmitError({
          message:
            "Alert status update endpoint is not mounted on the backend yet (HTTP 404). Previous status preserved.",
          correlationId: err.correlationId,
        })
      } else if (err instanceof ApiError && err.status === 401) {
        setSubmitError({
          message:
            "Your session has expired or is unauthorized (HTTP 401). Sign in again to update alert status.",
          correlationId: err.correlationId,
        })
      } else if (err instanceof ApiError && err.status === 403) {
        setSubmitError({
          message:
            "Access denied (HTTP 403): your current role cannot modify alert triage status.",
          correlationId: err.correlationId,
        })
      } else {
        const classified = classifyContextualApiFailure(
          err,
          "alert_lifecycle",
          "Unable to update alert status."
        )
        setSubmitError({
          message: classified.userMessage,
          correlationId: classified.correlationId,
        })
        if (err instanceof ApiError && err.status === 409) {
          onConflictRefresh?.()
        }
      }
    } finally {
      inFlightRef.current = false
      if (isMountedRef.current) {
        setIsSubmitting(false)
      }
    }
  }

  return (
    <section
      aria-label="Alert lifecycle status controls"
      className="space-y-4 rounded-md border bg-muted/20 p-4"
    >
      <div className="flex flex-wrap items-center justify-between gap-2 border-b pb-2">
        <div className="space-y-0.5">
          <h3 className="text-sm font-semibold">Alert Triage & Status Workflow</h3>
          <p className="text-xs text-muted-foreground">
            Backend-enforced transitions: open → acknowledged | closed | false_positive; acknowledged → closed | false_positive.
          </p>
        </div>
        <AlertStatusBadge status={alert.status} />
      </div>

      {!canMutate && (
        <div
          role="note"
          aria-label="Alert mutation authorization notice"
          className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border bg-background px-3 py-2.5 text-xs text-muted-foreground"
        >
          <div className="flex items-center gap-2">
            <Lock className="h-4 w-4 shrink-0 text-amber-400" aria-hidden="true" />
            <span>
              {authStatus === "authenticated"
                ? "Read-only session: alert status mutation controls require Analyst role or higher and backend RBAC enforcement."
                : authStatus === "unmounted"
                  ? "Mutation controls are hidden: backend authentication & RBAC endpoints (/api/v1/auth/*) are required to authorize triage updates."
                  : "Sign in as an authorized Analyst to update alert triage status."}
            </span>
          </div>
          {authStatus !== "authenticated" && (
            <Link
              href="/login"
              className="font-medium text-primary underline-offset-2 hover:underline"
            >
              Sign In
            </Link>
          )}
        </div>
      )}

      {canMutate && allowedTargets.length === 0 && (
        <p className="text-xs text-muted-foreground">
          Alert is in a terminal state (<span className="font-mono">{alert.status}</span>). No further status transitions are permitted.
        </p>
      )}

      {canMutate && allowedTargets.length > 0 && (
        <form onSubmit={handleSubmit} className="space-y-3" noValidate>
          <div className="space-y-1.5">
            <span className="text-xs font-medium text-muted-foreground">
              Allowed Next Status
            </span>
            <div className="flex flex-wrap gap-2" role="group" aria-label="Allowed target alert statuses">
              {allowedTargets.map((target) => {
                const { label } = getAlertStatusPresentation(target)
                const isSelected = selectedTarget === target
                return (
                  <Button
                    key={target}
                    type="button"
                    size="sm"
                    variant={isSelected ? "default" : "outline"}
                    disabled={isSubmitting}
                    aria-pressed={isSelected}
                    onClick={() => {
                      setValidationError(null)
                      setSubmitError(null)
                      setSuccessMessage(null)
                      setSelectedTarget(target)
                    }}
                  >
                    {label}
                  </Button>
                )
              })}
            </div>
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <div className="space-y-1">
              <label
                htmlFor={`alert-assignee-${alertId}`}
                className="text-xs font-medium text-muted-foreground"
              >
                Assigned Analyst (optional)
              </label>
              <input
                id={`alert-assignee-${alertId}`}
                type="text"
                maxLength={MAX_ASSIGNEE_LENGTH}
                value={assignedTo}
                disabled={isSubmitting}
                onChange={(e) => setAssignedTo(e.target.value)}
                placeholder="e.g. analyst1"
                className="h-9 w-full rounded-md border border-input bg-background px-3 text-xs shadow-sm focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
              />
            </div>

            <div className="space-y-1">
              <label
                htmlFor={`alert-reason-${alertId}`}
                className="text-xs font-medium text-muted-foreground"
              >
                Transition Reason (optional)
              </label>
              <input
                id={`alert-reason-${alertId}`}
                type="text"
                maxLength={MAX_ALERT_STATUS_REASON_LENGTH}
                value={reason}
                disabled={isSubmitting}
                onChange={(e) => setReason(e.target.value)}
                placeholder="Document justification for audit log"
                className="h-9 w-full rounded-md border border-input bg-background px-3 text-xs shadow-sm focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
              />
            </div>
          </div>

          <div className="space-y-1">
            <label
              htmlFor={`alert-notes-${alertId}`}
              className="text-xs font-medium text-muted-foreground"
            >
              Triage Notes (optional)
            </label>
            <textarea
              id={`alert-notes-${alertId}`}
              rows={2}
              maxLength={MAX_NOTES_LENGTH}
              value={notes}
              disabled={isSubmitting}
              onChange={(e) => setNotes(e.target.value)}
              placeholder="Analyst triage notes..."
              className="w-full rounded-md border border-input bg-background px-3 py-2 text-xs shadow-sm focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
            />
          </div>

          {validationError && (
            <p role="alert" className="text-xs text-destructive">
              {validationError}
            </p>
          )}

          {submitError && (
            <div
              role="alert"
              className="flex items-start gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
            >
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
              <div className="space-y-0.5">
                <p>{submitError.message}</p>
                {submitError.correlationId && (
                  <p className="font-mono text-[11px]">Request ID: {submitError.correlationId}</p>
                )}
              </div>
            </div>
          )}

          {successMessage && (
            <div
              role="status"
              aria-live="polite"
              className="flex items-center gap-2 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-300"
            >
              <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>{successMessage}</span>
            </div>
          )}

          <div className="flex justify-end">
            <Button type="submit" size="sm" disabled={isSubmitting || !selectedTarget}>
              {isSubmitting && (
                <Loader2 className="mr-1.5 h-3.5 w-3.5 animate-spin" aria-hidden="true" />
              )}
              {isSubmitting ? "Updating Status…" : "Confirm Status Update"}
            </Button>
          </div>
        </form>
      )}
    </section>
  )
}
