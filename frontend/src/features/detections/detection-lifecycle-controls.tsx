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
} from "@/types"

interface DetectionLifecycleControlsProps {
  detection: DetectionResponse
  onStatusUpdated?: (updatedDetection: DetectionResponse) => Promise<void> | void
  onRefreshRequested?: () => void
}

interface StatusUpdateErrorState {
  title: string
  message: string
  correlationId?: string
  fieldErrors?: BackendValidationErrorItem[]
  isConflictOrMissing?: boolean
}

const UNSAFE_CONTROL_CHAR_REGEX =
  /[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/

export function DetectionLifecycleControls({
  detection,
  onStatusUpdated,
  onRefreshRequested,
}: DetectionLifecycleControlsProps) {
  const normalizedCurrentStatus =
    typeof detection.status === "string" ? detection.status.trim().toLowerCase() : ""
  const allowedTargets = React.useMemo(
    () => getAllowedDetectionTransitions(normalizedCurrentStatus),
    [normalizedCurrentStatus]
  )
  const currentPresentation = getDetectionStatusPresentation(normalizedCurrentStatus)

  const [targetStatus, setTargetStatus] = React.useState<DetectionLifecycleStatus | "">("")
  const [reasonInput, setReasonInput] = React.useState("")
  const [validationError, setValidationError] = React.useState<string | null>(null)
  const [isUpdating, setIsUpdating] = React.useState(false)
  const [submitError, setSubmitError] = React.useState<StatusUpdateErrorState | null>(null)
  const [successMessage, setSuccessMessage] = React.useState<string | null>(null)

  const isSubmittingRef = React.useRef(false)
  const isMountedRef = React.useRef(true)
  const activeDetectionIdRef = React.useRef(detection.detection_id)

  React.useEffect(() => {
    activeDetectionIdRef.current = detection.detection_id
  }, [detection.detection_id])

  React.useEffect(() => {
    isMountedRef.current = true
    return () => {
      isMountedRef.current = false
    }
  }, [])

  const trimmedReasonLength = reasonInput.trim().length

  const validateSubmission = ():
    | { ok: true; status: DetectionLifecycleStatus; reason?: string }
    | { ok: false; error: string } => {
    if (!targetStatus || !allowedTargets.includes(targetStatus)) {
      return {
        ok: false,
        error: "Select a valid target lifecycle status before submitting.",
      }
    }
    const trimmedReason = reasonInput.trim()
    if (trimmedReason.length > MAX_DETECTION_STATUS_REASON_LENGTH) {
      return {
        ok: false,
        error: `Reason must not exceed ${MAX_DETECTION_STATUS_REASON_LENGTH} characters (currently ${trimmedReason.length}).`,
      }
    }
    if (trimmedReason && UNSAFE_CONTROL_CHAR_REGEX.test(trimmedReason)) {
      return {
        ok: false,
        error: "Reason must not contain control characters.",
      }
    }
    return {
      ok: true,
      status: targetStatus,
      reason: trimmedReason || undefined,
    }
  }

  const handleSubmit = async (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault()
    if (isUpdating || isSubmittingRef.current) return

    setValidationError(null)
    setSubmitError(null)
    setSuccessMessage(null)

    const validation = validateSubmission()
    if (!validation.ok) {
      setValidationError(validation.error)
      return
    }

    const requestDetectionId = detection.detection_id
    isSubmittingRef.current = true
    setIsUpdating(true)

    try {
      const updated = await updateDetectionStatus(requestDetectionId, {
        status: validation.status,
        reason: validation.reason,
      })

      if (!isMountedRef.current || activeDetectionIdRef.current !== requestDetectionId) {
        return
      }

      if (onStatusUpdated) {
        await onStatusUpdated(updated)
      }

      if (!isMountedRef.current || activeDetectionIdRef.current !== requestDetectionId) {
        return
      }

      const nextPresentation = getDetectionStatusPresentation(updated.status)
      setTargetStatus("")
      setReasonInput("")
      setSuccessMessage(`Lifecycle status updated to ${nextPresentation.label}.`)
    } catch (err) {
      if (!isMountedRef.current || activeDetectionIdRef.current !== requestDetectionId) {
        return
      }
      if (err instanceof ApiError) {
        if (err.status === 409) {
          setSubmitError({
            title: "Status Update Conflict",
            message:
              "A conflicting or duplicate status update was rejected by the backend (HTTP 409). Refresh to inspect the latest persisted status.",
            correlationId: err.correlationId,
            fieldErrors: err.validationErrors.length > 0 ? err.validationErrors : undefined,
            isConflictOrMissing: true,
          })
        } else if (err.status === 404) {
          setSubmitError({
            title: "Detection Not Found",
            message:
              "The detection could not be found in backend storage (HTTP 404). It may no longer exist.",
            correlationId: err.correlationId,
            isConflictOrMissing: true,
          })
        } else {
          setSubmitError({
            title:
              err.status === 400 || err.status === 422
                ? "Status Validation Failed"
                : err.status === 401 || err.status === 403
                  ? "Authorization Required"
                  : err.status === 503
                    ? "Service Unavailable"
                    : err.status >= 500
                      ? "Server Error"
                      : `Update Failed (HTTP ${err.status})`,
            message: err.userMessage,
            correlationId: err.correlationId,
            fieldErrors: err.validationErrors.length > 0 ? err.validationErrors : undefined,
          })
        }
      } else {
        const classified = classifyApiFailure(
          err,
          "Unable to update detection lifecycle status."
        )
        setSubmitError({
          title: classified.label,
          message: classified.userMessage,
          correlationId: classified.correlationId,
        })
      }
    } finally {
      isSubmittingRef.current = false
      if (isMountedRef.current) {
        setIsUpdating(false)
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
                    setTargetStatus(e.target.value as DetectionLifecycleStatus | "")
                    setValidationError(null)
                    setSubmitError(null)
                    setSuccessMessage(null)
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
                    trimmedReasonLength > MAX_DETECTION_STATUS_REASON_LENGTH
                      ? "text-destructive font-semibold"
                      : "text-muted-foreground"
                  }`}
                >
                  {trimmedReasonLength}/{MAX_DETECTION_STATUS_REASON_LENGTH}
                </span>
              </div>
              <textarea
                id="lifecycle-update-reason"
                aria-label="Status update reason (optional)"
                rows={2}
                value={reasonInput}
                onChange={(e) => {
                  setReasonInput(e.target.value)
                  setValidationError(null)
                  setSubmitError(null)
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
                onClick={onRefreshRequested}
                aria-label="Refresh detection detail"
                className="shrink-0 border-destructive/30 text-destructive hover:bg-destructive/10"
              >
                <RefreshCw className="mr-1 h-3 w-3" aria-hidden="true" />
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
