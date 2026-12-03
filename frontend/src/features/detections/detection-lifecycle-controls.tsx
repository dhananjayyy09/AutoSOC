"use client"

import * as React from "react"
import { AlertCircle, CheckCircle2, Loader2, RefreshCw } from "lucide-react"
import { Button } from "@/components/ui/button"
import {
  DetectionStatusBadge,
  getAllowedDetectionTransitions,
  getDetectionStatusPresentation,
} from "./detection-status-badge"
import {
  ApiError,
  MAX_DETECTION_STATUS_REASON_LENGTH,
  updateDetectionStatus,
} from "@/lib/api"
import { classifyApiFailure } from "@/hooks/error-classification"
import type {
  BackendValidationErrorItem,
  DetectionLifecycleStatus,
  DetectionResponse,
  DetectionStatusUpdateRequest,
} from "@/types"

export interface LifecycleStatusErrorState {
  title: string
  message: string
  correlationId?: string
  fieldErrors?: BackendValidationErrorItem[]
  isConflictOrMissing?: boolean
}

interface DetectionLifecycleControlsProps {
  detection: DetectionResponse
  onStatusUpdated?: (updatedDetection: DetectionResponse) => Promise<void> | void
  onSubmitUpdate?: (
    detectionId: string,
    payload: DetectionStatusUpdateRequest
  ) => Promise<DetectionResponse>
  isUpdating?: boolean
  externalError?: LifecycleStatusErrorState | null
  externalSuccessMessage?: string | null
  onClearExternalFeedback?: (detectionId: string) => void
  onRefreshRequested?: () => void
  isRefreshingDetail?: boolean
}

interface ScopedTargetStatus {
  value: DetectionLifecycleStatus | ""
  forStatus: string
}

interface ScopedValidationError {
  message: string
  forStatus: string
}

interface ScopedSubmitError {
  error: LifecycleStatusErrorState
  forStatus: string
}

interface ScopedSuccessFeedback {
  message: string
  fromStatus: string
  toStatus: string
}

const UNSAFE_CONTROL_CHAR_REGEX =
  /[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/

function parseTimestampMs(raw?: string | null): number | null {
  if (!raw || typeof raw !== "string" || !raw.trim()) return null
  const ms = Date.parse(raw)
  return Number.isNaN(ms) ? null : ms
}

/**
 * Classifies lifecycle update errors into safe, analyst-facing diagnostic messages
 * without exposing raw stack traces, tracebacks, or database internals.
 */
export function classifyLifecycleSubmitError(err: unknown): LifecycleStatusErrorState {
  if (err instanceof ApiError) {
    if (err.status === 409) {
      return {
        title: "Status Update Conflict",
        message:
          "A conflicting or duplicate status update was rejected by the backend (HTTP 409). Refresh to inspect the latest persisted status.",
        correlationId: err.correlationId,
        fieldErrors: err.validationErrors.length > 0 ? err.validationErrors : undefined,
        isConflictOrMissing: true,
      }
    }
    if (err.status === 404) {
      return {
        title: "Detection Not Found",
        message:
          "The detection could not be found in backend storage (HTTP 404). It may no longer exist.",
        correlationId: err.correlationId,
        isConflictOrMissing: true,
      }
    }
    if (err.status === 400 || err.status === 422) {
      return {
        title: "Status Validation Failed",
        message: err.userMessage,
        correlationId: err.correlationId,
        fieldErrors: err.validationErrors.length > 0 ? err.validationErrors : undefined,
      }
    }
    if (err.status === 401 || err.status === 403) {
      return {
        title: "Authorization Required",
        message: err.userMessage,
        correlationId: err.correlationId,
      }
    }
    if (err.status === 429) {
      return {
        title: "Rate Limit Exceeded",
        message: err.userMessage,
        correlationId: err.correlationId,
      }
    }
    if (err.status === 502 || err.status === 503 || err.status === 504) {
      return {
        title:
          err.status === 502
            ? "Bad Gateway"
            : err.status === 504
              ? "Gateway Timeout"
              : "Service Unavailable",
        message: err.userMessage,
        correlationId: err.correlationId,
      }
    }
    if (err.status >= 500) {
      return {
        title: "Server Error",
        message: "The server encountered an unexpected error. Please try again later.",
        correlationId: err.correlationId,
      }
    }
    return {
      title: `Update Failed (HTTP ${err.status})`,
      message: err.userMessage,
      correlationId: err.correlationId,
      fieldErrors: err.validationErrors.length > 0 ? err.validationErrors : undefined,
    }
  }

  const classified = classifyApiFailure(err, "Unable to update detection lifecycle status.")
  return {
    title: classified.label,
    message: classified.userMessage,
    correlationId: classified.correlationId,
  }
}

export function DetectionLifecycleControls({
  detection,
  onStatusUpdated,
  onSubmitUpdate,
  isUpdating: externalUpdating = false,
  externalError = null,
  externalSuccessMessage = null,
  onClearExternalFeedback,
  onRefreshRequested,
  isRefreshingDetail = false,
}: DetectionLifecycleControlsProps) {
  const detectionId = detection.detection_id
  const normalizedCurrentStatus =
    typeof detection.status === "string" ? detection.status.trim().toLowerCase() : ""
  const allowedTargets = React.useMemo(
    () => getAllowedDetectionTransitions(normalizedCurrentStatus),
    [normalizedCurrentStatus]
  )
  const currentPresentation = getDetectionStatusPresentation(normalizedCurrentStatus)

  const [targetStatusById, setTargetStatusById] = React.useState<
    Record<string, ScopedTargetStatus>
  >({})
  const [reasonInputById, setReasonInputById] = React.useState<Record<string, string>>({})
  const [validationErrorById, setValidationErrorById] = React.useState<
    Record<string, ScopedValidationError>
  >({})
  const [submitErrorById, setSubmitErrorById] = React.useState<
    Record<string, ScopedSubmitError>
  >({})
  const [successFeedbackById, setSuccessFeedbackById] = React.useState<
    Record<string, ScopedSuccessFeedback>
  >({})
  const [localUpdatingById, setLocalUpdatingById] = React.useState<Record<string, boolean>>({})

  const inFlightTokenByIdRef = React.useRef<Map<string, number>>(new Map())
  const latestRequestSeqByIdRef = React.useRef<Map<string, number>>(new Map())
  const latestKnownUpdatedAtByIdRef = React.useRef<Map<string, number>>(new Map())
  const isMountedRef = React.useRef(true)
  const activeDetectionIdRef = React.useRef(detectionId)

  React.useEffect(() => {
    activeDetectionIdRef.current = detectionId
    const propMs = parseTimestampMs(detection.updated_at)
    if (propMs !== null) {
      const prevMs = latestKnownUpdatedAtByIdRef.current.get(detectionId)
      if (prevMs === undefined || propMs > prevMs) {
        latestKnownUpdatedAtByIdRef.current.set(detectionId, propMs)
      }
    }
  }, [detectionId, detection.updated_at])

  React.useEffect(() => {
    isMountedRef.current = true
    return () => {
      isMountedRef.current = false
    }
  }, [])

  const targetEntry = targetStatusById[detectionId]
  const targetStatus: DetectionLifecycleStatus | "" =
    targetEntry &&
    targetEntry.forStatus === normalizedCurrentStatus &&
    targetEntry.value !== "" &&
    allowedTargets.includes(targetEntry.value)
      ? targetEntry.value
      : ""

  const reasonInput = reasonInputById[detectionId] ?? ""
  const reasonLength = reasonInput.length

  const validationEntry = validationErrorById[detectionId]
  const validationError =
    validationEntry && validationEntry.forStatus === normalizedCurrentStatus
      ? validationEntry.message
      : null

  const submitEntry = submitErrorById[detectionId]
  const localSubmitError =
    submitEntry && submitEntry.forStatus === normalizedCurrentStatus ? submitEntry.error : null
  const submitError = externalError ?? localSubmitError

  const successEntry = successFeedbackById[detectionId]
  const localSuccessMessage =
    successEntry &&
    (successEntry.fromStatus === normalizedCurrentStatus ||
      successEntry.toStatus === normalizedCurrentStatus)
      ? successEntry.message
      : null
  const successMessage = externalSuccessMessage ?? localSuccessMessage

  const isUpdating = Boolean(externalUpdating || localUpdatingById[detectionId])

  const clearFeedbackForDetection = (id: string) => {
    onClearExternalFeedback?.(id)
    setValidationErrorById((prev) => {
      if (!(id in prev)) return prev
      const next = { ...prev }
      delete next[id]
      return next
    })
    setSubmitErrorById((prev) => {
      if (!(id in prev)) return prev
      const next = { ...prev }
      delete next[id]
      return next
    })
    setSuccessFeedbackById((prev) => {
      if (!(id in prev)) return prev
      const next = { ...prev }
      delete next[id]
      return next
    })
  }

  const validateSubmission = ():
    | { ok: true; status: DetectionLifecycleStatus; reason?: string }
    | { ok: false; error: string } => {
    if (!targetStatus || !allowedTargets.includes(targetStatus)) {
      return {
        ok: false,
        error: "Select a valid target lifecycle status before submitting.",
      }
    }
    if (reasonInput.length > MAX_DETECTION_STATUS_REASON_LENGTH) {
      return {
        ok: false,
        error: `Reason must not exceed ${MAX_DETECTION_STATUS_REASON_LENGTH} characters (currently ${reasonInput.length}).`,
      }
    }
    if (reasonInput && UNSAFE_CONTROL_CHAR_REGEX.test(reasonInput)) {
      return {
        ok: false,
        error: "Reason must not contain control characters.",
      }
    }
    const trimmedReason = reasonInput.trim()
    return {
      ok: true,
      status: targetStatus,
      reason: trimmedReason || undefined,
    }
  }

  const handleSubmit = async (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault()

    const requestDetectionId = detectionId
    const requestFromStatus = normalizedCurrentStatus

    if (
      externalUpdating ||
      localUpdatingById[requestDetectionId] ||
      inFlightTokenByIdRef.current.has(requestDetectionId)
    ) {
      return
    }

    clearFeedbackForDetection(requestDetectionId)

    const validation = validateSubmission()
    if (!validation.ok) {
      setValidationErrorById((prev) => ({
        ...prev,
        [requestDetectionId]: { message: validation.error, forStatus: requestFromStatus },
      }))
      return
    }

    const nextSeq = (latestRequestSeqByIdRef.current.get(requestDetectionId) ?? 0) + 1
    latestRequestSeqByIdRef.current.set(requestDetectionId, nextSeq)
    inFlightTokenByIdRef.current.set(requestDetectionId, nextSeq)

    setLocalUpdatingById((prev) => ({ ...prev, [requestDetectionId]: true }))

    try {
      const payload: DetectionStatusUpdateRequest = {
        status: validation.status,
        reason: validation.reason,
      }
      const updated = onSubmitUpdate
        ? await onSubmitUpdate(requestDetectionId, payload)
        : await updateDetectionStatus(requestDetectionId, payload)

      if (latestRequestSeqByIdRef.current.get(requestDetectionId) !== nextSeq) {
        return
      }
      if (updated.detection_id !== requestDetectionId) {
        throw new Error("Mismatched detection record received from status update.")
      }

      const incomingMs = parseTimestampMs(updated.updated_at)
      const knownMs = latestKnownUpdatedAtByIdRef.current.get(requestDetectionId)
      if (incomingMs !== null && knownMs !== undefined && incomingMs < knownMs) {
        // Reject stale older response that arrived after a newer server state.
        return
      }
      if (incomingMs !== null) {
        latestKnownUpdatedAtByIdRef.current.set(requestDetectionId, incomingMs)
      }

      if (onStatusUpdated && isMountedRef.current && activeDetectionIdRef.current === requestDetectionId) {
        await onStatusUpdated(updated)
      }

      if (!isMountedRef.current || latestRequestSeqByIdRef.current.get(requestDetectionId) !== nextSeq) {
        return
      }

      const nextStatus =
        typeof updated.status === "string" ? updated.status.trim().toLowerCase() : validation.status
      const nextPresentation = getDetectionStatusPresentation(nextStatus)

      setTargetStatusById((prev) => {
        if (!(requestDetectionId in prev)) return prev
        const next = { ...prev }
        delete next[requestDetectionId]
        return next
      })
      setReasonInputById((prev) => {
        if (!(requestDetectionId in prev)) return prev
        const next = { ...prev }
        delete next[requestDetectionId]
        return next
      })
      setSuccessFeedbackById((prev) => ({
        ...prev,
        [requestDetectionId]: {
          message: `Lifecycle status updated to ${nextPresentation.label}.`,
          fromStatus: requestFromStatus,
          toStatus: nextStatus,
        },
      }))
    } catch (err) {
      if (
        !isMountedRef.current ||
        latestRequestSeqByIdRef.current.get(requestDetectionId) !== nextSeq
      ) {
        return
      }
      setSubmitErrorById((prev) => ({
        ...prev,
        [requestDetectionId]: {
          error: classifyLifecycleSubmitError(err),
          forStatus: requestFromStatus,
        },
      }))
    } finally {
      if (inFlightTokenByIdRef.current.get(requestDetectionId) === nextSeq) {
        inFlightTokenByIdRef.current.delete(requestDetectionId)
      }
      if (isMountedRef.current) {
        setLocalUpdatingById((prev) => {
          if (!(requestDetectionId in prev)) return prev
          const next = { ...prev }
          delete next[requestDetectionId]
          return next
        })
      }
    }
  }

  return (
    <section
      aria-label="Detection lifecycle controls"
      className="space-y-3 rounded-md border bg-muted/20 p-4"
    >
      <div className="flex flex-wrap items-center justify-between gap-2 border-b pb-2">
        <div className="space-y-0.5">
          <h3 className="text-sm font-semibold">Lifecycle Triage Controls</h3>
          <p className="text-xs text-muted-foreground">
            Updates are persisted synchronously to the backend API without optimistic state changes.
          </p>
        </div>
        <div className="flex items-center gap-2 text-xs text-muted-foreground">
          <span>Current:</span>
          <DetectionStatusBadge status={detection.status} />
        </div>
      </div>

      {allowedTargets.length === 0 ? (
        <div
          role="note"
          aria-label="Terminal lifecycle state notice"
          className="rounded-md border border-muted bg-background/60 p-3 text-xs text-muted-foreground"
        >
          {normalizedCurrentStatus === "closed" || normalizedCurrentStatus === "false_positive" ? (
            <span>
              This detection is in a terminal lifecycle state (
              <strong className="text-foreground">{currentPresentation.label}</strong>). No
              further status transitions or reopening actions are supported.
            </span>
          ) : (
            <span>
              Status transitions are unavailable for status{" "}
              <strong className="font-mono text-foreground">
                {normalizedCurrentStatus || "unknown"}
              </strong>
              . Supported transitions begin from <span className="font-mono">open</span> or{" "}
              <span className="font-mono">acknowledged</span>.
            </span>
          )}
        </div>
      ) : (
        <form onSubmit={(e) => void handleSubmit(e)} className="space-y-3" noValidate>
          <fieldset disabled={isUpdating} className="space-y-3">
            <legend className="sr-only">Update detection lifecycle status</legend>

            <div className="grid gap-3 sm:grid-cols-2">
              <div className="space-y-1.5">
                <label
                  htmlFor="lifecycle-target-status"
                  className="block text-xs font-medium text-muted-foreground"
                >
                  Target Lifecycle Status
                </label>
                <select
                  id="lifecycle-target-status"
                  aria-label="Target lifecycle status"
                  value={targetStatus}
                  onChange={(e) => {
                    const nextTarget = e.target.value as DetectionLifecycleStatus | ""
                    setTargetStatusById((prev) => ({
                      ...prev,
                      [detectionId]: { value: nextTarget, forStatus: normalizedCurrentStatus },
                    }))
                    clearFeedbackForDetection(detectionId)
                  }}
                  className="h-9 w-full rounded-md border border-input bg-background px-2.5 text-xs focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:opacity-50"
                >
                  <option value="">Select new status...</option>
                  {allowedTargets.map((nextStatus) => {
                    const pres = getDetectionStatusPresentation(nextStatus)
                    return (
                      <option key={nextStatus} value={nextStatus}>
                        {pres.label}
                      </option>
                    )
                  })}
                </select>
              </div>

              <div className="flex flex-col justify-end">
                <Button
                  type="submit"
                  size="sm"
                  disabled={isUpdating || !targetStatus}
                  aria-busy={isUpdating}
                  aria-label="Update detection status"
                  className="w-full sm:w-auto"
                >
                  {isUpdating ? (
                    <>
                      <Loader2 className="mr-1.5 h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                      Updating Status...
                    </>
                  ) : (
                    <span>Update Status</span>
                  )}
                </Button>
              </div>
            </div>

            <div className="space-y-1">
              <div className="flex items-center justify-between">
                <label
                  htmlFor="lifecycle-update-reason"
                  className="text-xs font-medium text-muted-foreground"
                >
                  Reason (Optional)
                </label>
                <span
                  className={`font-mono text-[11px] ${
                    reasonLength > MAX_DETECTION_STATUS_REASON_LENGTH
                      ? "font-semibold text-destructive"
                      : "text-muted-foreground"
                  }`}
                >
                  {reasonLength}/{MAX_DETECTION_STATUS_REASON_LENGTH}
                </span>
              </div>
              <textarea
                id="lifecycle-update-reason"
                aria-label="Status update reason (optional)"
                rows={2}
                value={reasonInput}
                onChange={(e) => {
                  const val = e.target.value
                  setReasonInputById((prev) => ({ ...prev, [detectionId]: val }))
                  clearFeedbackForDetection(detectionId)
                }}
                placeholder="Optional triage rationale or analyst note (max 500 characters)"
                className="w-full rounded-md border border-input bg-background px-2.5 py-2 text-xs shadow-sm focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:opacity-50"
              />
            </div>
          </fieldset>

          {validationError && (
            <div
              role="alert"
              className="flex items-start gap-2 rounded-md border border-destructive/30 bg-destructive/10 p-2.5 text-xs text-destructive"
            >
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
              <span>{validationError}</span>
            </div>
          )}
        </form>
      )}

      {submitError && (
        <div
          role="alert"
          aria-live="assertive"
          className="space-y-2 rounded-md border border-destructive/30 bg-destructive/10 p-3 text-xs text-destructive"
        >
          <div className="flex items-start justify-between gap-2">
            <div className="flex items-start gap-2">
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
              <div className="space-y-1">
                <p className="font-medium">{submitError.title}</p>
                <p>{submitError.message}</p>
                {submitError.correlationId && (
                  <p className="font-mono break-all">Request ID: {submitError.correlationId}</p>
                )}
              </div>
            </div>
            {submitError.isConflictOrMissing && onRefreshRequested && (
              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={isRefreshingDetail}
                onClick={onRefreshRequested}
                aria-label="Refresh detection detail"
                className="shrink-0 border-destructive/30 text-destructive hover:bg-destructive/10"
              >
                <RefreshCw
                  className={`mr-1 h-3 w-3 ${isRefreshingDetail ? "animate-spin" : ""}`}
                  aria-hidden="true"
                />
                Refresh
              </Button>
            )}
          </div>
          {submitError.fieldErrors && (
            <ul className="ml-6 list-disc space-y-0.5">
              {submitError.fieldErrors.map((item, idx) => (
                <li key={`${item.field ?? "field"}-${idx}`}>
                  {item.field ? <span className="font-mono font-semibold">{item.field}: </span> : null}
                  {item.message}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}

      {successMessage && (
        <div
          role="status"
          aria-live="polite"
          className="flex items-center gap-2 rounded-md border border-emerald-500/30 bg-emerald-500/10 p-2.5 text-xs text-emerald-300"
        >
          <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{successMessage}</span>
        </div>
      )}
    </section>
  )
}
