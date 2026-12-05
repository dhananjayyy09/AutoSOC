"use client"

import * as React from "react"
import { AlertCircle, CheckCircle2, Info, Loader2, Lock } from "lucide-react"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import { classifyContextualApiFailure } from "@/hooks/error-classification"
import {
  ApiError,
  MAX_ALERT_STATUS_REASON_LENGTH,
  MAX_ASSIGNEE_LENGTH,
  MAX_NOTES_LENGTH,
  getAllowedIncidentTransitions,
  updateIncidentStatusProvisional,
} from "@/lib/api"
import { IncidentStatusBadge, getIncidentStatusPresentation } from "./incident-status-badge"
import type {
  AuthSessionStatus,
  IncidentResponse,
  IncidentStatus,
  IncidentStatusUpdateRequest,
} from "@/types"

const UNSAFE_CONTROL_CHAR_REGEX =
  /[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/
const UNSAFE_MULTILINE_REGEX =
  /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/

export interface IncidentStatusControlsProps {
  incident: IncidentResponse
  canMutate?: boolean
  authStatus?: AuthSessionStatus
  /**
   * Incident mutation endpoints (PATCH /api/v1/incidents/{incident_id}/status) are
   * pending Day 46 backend implementation. Defaults to read-only FSM display unless
   * an explicit handler/enabled flag is provided.
   */
  enableMutationControls?: boolean
  onIncidentUpdated?: (updatedIncident: IncidentResponse) => void
  onSubmitUpdate?: (
    incidentId: string,
    payload: IncidentStatusUpdateRequest
  ) => Promise<IncidentResponse>
}

export function IncidentStatusControls({
  incident,
  canMutate = false,
  authStatus = "unauthenticated",
  enableMutationControls = false,
  onIncidentUpdated,
  onSubmitUpdate,
}: IncidentStatusControlsProps) {
  const incidentId = incident.incident_id
  const allowedTargets = React.useMemo(
    () => getAllowedIncidentTransitions(incident.status),
    [incident.status]
  )

  const formScopeKey = `${incident.incident_id}:${incident.status}:${incident.assigned_to ?? ""}:${incident.notes ?? ""}`
  const [draft, setDraft] = React.useState<{
    scopeKey: string
    target: IncidentStatus | ""
    reason: string
    assignedTo: string
    notes: string
    validationError: string | null
    submitError: { message: string; correlationId?: string } | null
  }>({
    scopeKey: formScopeKey,
    target: "",
    reason: "",
    assignedTo: incident.assigned_to ?? "",
    notes: incident.notes ?? "",
    validationError: null,
    submitError: null,
  })
  const [isSubmitting, setIsSubmitting] = React.useState(false)
  const [successMessage, setSuccessMessage] = React.useState<string | null>(null)
  const inFlightRef = React.useRef(false)
  const isMountedRef = React.useRef(true)

  const selectedTarget = draft.scopeKey === formScopeKey ? draft.target : ""
  const reason = draft.scopeKey === formScopeKey ? draft.reason : ""
  const assignedTo =
    draft.scopeKey === formScopeKey ? draft.assignedTo : (incident.assigned_to ?? "")
  const notes = draft.scopeKey === formScopeKey ? draft.notes : (incident.notes ?? "")
  const validationError = draft.scopeKey === formScopeKey ? draft.validationError : null
  const submitError = draft.scopeKey === formScopeKey ? draft.submitError : null

  const updateDraft = React.useCallback(
    (patch: Partial<Omit<typeof draft, "scopeKey">>) => {
      setDraft((prev) => {
        const base =
          prev.scopeKey === formScopeKey
            ? prev
            : {
                scopeKey: formScopeKey,
                target: "" as IncidentStatus | "",
                reason: "",
                assignedTo: incident.assigned_to ?? "",
                notes: incident.notes ?? "",
                validationError: null,
                submitError: null,
              }
        return { ...base, ...patch }
      })
    },
    [formScopeKey, incident.assigned_to, incident.notes]
  )

  const setSelectedTarget = (target: IncidentStatus | "") => updateDraft({ target })
  const setReason = (nextReason: string) => updateDraft({ reason: nextReason })
  const setAssignedTo = (nextAssignee: string) => updateDraft({ assignedTo: nextAssignee })
  const setNotes = (nextNotes: string) => updateDraft({ notes: nextNotes })
  const setValidationError = (nextErr: string | null) =>
    updateDraft({ validationError: nextErr })
  const setSubmitError = (nextErr: { message: string; correlationId?: string } | null) =>
    updateDraft({ submitError: nextErr })

  React.useEffect(() => {
    isMountedRef.current = true
    return () => {
      isMountedRef.current = false
    }
  }, [])

  const interactiveEnabled = Boolean(enableMutationControls && canMutate)

  const handleSubmit = async (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault()
    if (!interactiveEnabled || inFlightRef.current || isSubmitting) return

    setValidationError(null)
    setSubmitError(null)
    setSuccessMessage(null)

    if (!selectedTarget || !allowedTargets.includes(selectedTarget)) {
      setValidationError("Select a valid next incident status transition.")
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

    const payload: IncidentStatusUpdateRequest = {
      status: selectedTarget,
      expected_previous_status: incident.status,
      ...(reason.trim() ? { reason: reason.trim() } : {}),
      ...(assignedTo.trim() ? { assigned_to: assignedTo.trim() } : {}),
      ...(notes.trim() ? { notes: notes.trim() } : {}),
    }

    inFlightRef.current = true
    setIsSubmitting(true)
    try {
      const submitFn = onSubmitUpdate ?? updateIncidentStatusProvisional
      const updated = await submitFn(incidentId, payload)
      if (!isMountedRef.current) return
      setSelectedTarget("")
      setReason("")
      setSuccessMessage(
        `Incident status updated to ${getIncidentStatusPresentation(updated.status).label}.`
      )
      onIncidentUpdated?.(updated)
    } catch (err) {
      if (!isMountedRef.current) return
      if (err instanceof ApiError && err.status === 404) {
        setSubmitError({
          message:
            "Incident status endpoint (PATCH /api/v1/incidents/{incident_id}/status) is not mounted on backend yet (HTTP 404). Previous status preserved.",
          correlationId: err.correlationId,
        })
      } else {
        const classified = classifyContextualApiFailure(
          err,
          "incident_lifecycle",
          "Unable to update incident status."
        )
        setSubmitError({
          message: classified.userMessage,
          correlationId: classified.correlationId,
        })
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
      aria-label="Incident lifecycle status controls"
      className="space-y-4 rounded-md border bg-muted/20 p-4"
    >
      <div className="flex flex-wrap items-center justify-between gap-2 border-b pb-2">
        <div className="space-y-0.5">
          <h3 className="text-sm font-semibold">Incident Status Lifecycle</h3>
          <p className="text-xs text-muted-foreground">
            Backend-approved FSM: new → investigating → contained → closed; investigating → false_positive.
          </p>
        </div>
        <IncidentStatusBadge status={incident.status} />
      </div>

      {/* Read-only FSM transition summary */}
      <div className="flex flex-wrap items-center gap-2 text-xs">
        <span className="font-medium text-muted-foreground">Allowed Next States:</span>
        {allowedTargets.length > 0 ? (
          allowedTargets.map((nextState) => (
            <Badge key={nextState} variant="outline" className="font-mono text-[11px]">
              {nextState}
            </Badge>
          ))
        ) : (
          <span className="text-muted-foreground">
            Terminal state (<span className="font-mono">{incident.status}</span>)
          </span>
        )}
      </div>

      {!enableMutationControls && (
        <div
          role="note"
          aria-label="Incident status read-only notice"
          className="flex items-start gap-2 rounded-md border border-border bg-background px-3 py-2.5 text-xs text-muted-foreground"
        >
          <Info className="mt-0.5 h-4 w-4 shrink-0 text-blue-400" aria-hidden="true" />
          <span>
            Read-only incident lifecycle view: backend mutation route{" "}
            <code className="font-mono">PATCH /api/v1/incidents/{incidentId}/status</code> and RBAC enforcement are not mounted yet. No status updates are simulated client-side.
          </span>
        </div>
      )}

      {enableMutationControls && !canMutate && (
        <div
          role="note"
          aria-label="Incident mutation authorization notice"
          className="flex items-center gap-2 rounded-md border border-border bg-background px-3 py-2.5 text-xs text-muted-foreground"
        >
          <Lock className="h-4 w-4 shrink-0 text-amber-400" aria-hidden="true" />
          <span>
            {authStatus === "authenticated"
              ? "Read-only session: incident lifecycle mutations require Analyst role or higher."
              : "Sign in as an authorized Analyst to modify incident status."}
          </span>
        </div>
      )}

      {interactiveEnabled && allowedTargets.length > 0 && (
        <form onSubmit={handleSubmit} className="space-y-3" noValidate>
          <div className="flex flex-wrap gap-2" role="group" aria-label="Allowed target incident statuses">
            {allowedTargets.map((target) => {
              const { label } = getIncidentStatusPresentation(target)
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

          <div className="grid gap-3 sm:grid-cols-2">
            <div className="space-y-1">
              <label
                htmlFor={`incident-assignee-${incidentId}`}
                className="text-xs font-medium text-muted-foreground"
              >
                Assigned Analyst (optional)
              </label>
              <input
                id={`incident-assignee-${incidentId}`}
                type="text"
                maxLength={MAX_ASSIGNEE_LENGTH}
                value={assignedTo}
                disabled={isSubmitting}
                onChange={(e) => setAssignedTo(e.target.value)}
                placeholder="e.g. senior_analyst"
                className="h-9 w-full rounded-md border border-input bg-background px-3 text-xs shadow-sm focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
              />
            </div>

            <div className="space-y-1">
              <label
                htmlFor={`incident-reason-${incidentId}`}
                className="text-xs font-medium text-muted-foreground"
              >
                Transition Reason (optional)
              </label>
              <input
                id={`incident-reason-${incidentId}`}
                type="text"
                maxLength={MAX_ALERT_STATUS_REASON_LENGTH}
                value={reason}
                disabled={isSubmitting}
                onChange={(e) => setReason(e.target.value)}
                placeholder="Document investigation decision"
                className="h-9 w-full rounded-md border border-input bg-background px-3 text-xs shadow-sm focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
              />
            </div>
          </div>

          <div className="space-y-1">
            <label
              htmlFor={`incident-notes-${incidentId}`}
              className="text-xs font-medium text-muted-foreground"
            >
              Investigation Notes (optional)
            </label>
            <textarea
              id={`incident-notes-${incidentId}`}
              rows={2}
              maxLength={MAX_NOTES_LENGTH}
              value={notes}
              disabled={isSubmitting}
              onChange={(e) => setNotes(e.target.value)}
              placeholder="Analyst notes..."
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
              {isSubmitting ? "Updating Status…" : "Update Incident Status"}
            </Button>
          </div>
        </form>
      )}
    </section>
  )
}
