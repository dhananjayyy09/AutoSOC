"use client"

import * as React from "react"
import Link from "next/link"
import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  Clock,
  Info,
  Loader2,
  Lock,
  RefreshCw,
  Search,
  Send,
  ServerOff,
  ShieldAlert,
  XCircle,
} from "lucide-react"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { EmptyState } from "@/components/ui/empty-state"
import { LoadingState } from "@/components/ui/loading-state"
import { AgentsRegistryPanel } from "@/features/agents"
import { useAuth } from "@/features/auth"
import {
  AGENTS_REGISTRY_ENDPOINT_PROVISIONAL,
  ALLOWED_HUNT_EVENT_CATEGORIES,
  ALLOWED_INVESTIGATION_IOC_TYPES,
  DEFAULT_INVESTIGATIONS_PAGE_LIMIT,
  INVESTIGATIONS_ENDPOINT_PROVISIONAL,
  MAX_INVESTIGATION_SUMMARY_CHARS,
  MAX_INVESTIGATION_TITLE_CHARS,
  SPECIALIST_AGENT_DISPLAY_LABELS,
  SPECIALIST_AGENT_IDS,
  SPECIALIST_AGENT_TASK_MAP,
  classifyAgentHttpError,
  fetchInvestigationDetailProvisional,
  fetchInvestigationsListProvisional,
  isSafeEvidenceRef,
  submitInvestigationTaskProvisional,
  validateInvestigationTaskSubmission,
  type ClassifiedAgentUiError,
} from "@/lib/agents-api"
import { isAbortError } from "@/lib/api"
import { cn } from "@/lib/utils"
import type {
  AgentExecutionLifecycleStatus,
  AgentsRegistryFetchResult,
  HuntEventCategory,
  HuntQueryInput,
  InvestigationDetectionInput,
  InvestigationEventInput,
  InvestigationIocInput,
  InvestigationIocType,
  InvestigationPayloadInput,
  MultiAgentInvestigationDetailResult,
  MultiAgentInvestigationRecord,
  MultiAgentInvestigationSubmitResult,
  MultiAgentInvestigationTaskSubmission,
  MultiAgentInvestigationsListResult,
  MultiAgentResultClassification,
  SpecialistAgentId,
  SpecialistOutcomeStatus,
  SpecialistTaskResultRecord,
} from "@/types"

interface MultiAgentInvestigationsDashboardProps {
  agentsEndpoint?: string
  investigationsEndpoint?: string
  agentsFetcher?: (signal?: AbortSignal) => Promise<AgentsRegistryFetchResult>
  listFetcher?: (
    signal?: AbortSignal,
    pagination?: { limit: number; offset: number }
  ) => Promise<MultiAgentInvestigationsListResult>
  detailFetcher?: (
    investigationId: string,
    signal?: AbortSignal
  ) => Promise<MultiAgentInvestigationDetailResult>
  submitter?: (
    payload: MultiAgentInvestigationTaskSubmission,
    signal?: AbortSignal
  ) => Promise<MultiAgentInvestigationSubmitResult>
}

interface StatusBadgeMeta {
  label: string
  className: string
}

const LIFECYCLE_STATUS_BADGE: Record<AgentExecutionLifecycleStatus, StatusBadgeMeta> = {
  pending: {
    label: "Pending",
    className: "border-slate-500/40 bg-slate-500/10 text-slate-300",
  },
  running: {
    label: "Running",
    className: "border-sky-500/40 bg-sky-500/10 text-sky-300",
  },
  completed: {
    label: "Completed",
    className: "border-emerald-500/40 bg-emerald-500/10 text-emerald-300",
  },
  partial_failure: {
    label: "Partial Failure",
    className: "border-amber-500/40 bg-amber-500/10 text-amber-300",
  },
  failed: {
    label: "Failed",
    className: "border-red-500/40 bg-red-500/10 text-red-300",
  },
  unavailable: {
    label: "Unavailable",
    className: "border-amber-500/40 bg-amber-500/10 text-amber-300",
  },
  timeout: {
    label: "Timed Out",
    className: "border-amber-500/40 bg-amber-500/10 text-amber-300",
  },
  cancelled: {
    label: "Cancelled",
    className: "border-slate-500/40 bg-slate-500/10 text-slate-300",
  },
}

const SPECIALIST_STATUS_BADGE: Record<SpecialistOutcomeStatus, StatusBadgeMeta> = {
  completed: {
    label: "Completed",
    className: "border-emerald-500/40 bg-emerald-500/10 text-emerald-300",
  },
  insufficient_evidence: {
    label: "Insufficient Evidence",
    className: "border-slate-500/40 bg-slate-500/10 text-slate-200",
  },
  unavailable: {
    label: "Unavailable",
    className: "border-amber-500/40 bg-amber-500/10 text-amber-300",
  },
  rejected: {
    label: "Rejected",
    className: "border-red-500/40 bg-red-500/10 text-red-300",
  },
  unsupported_task: {
    label: "Unsupported Task",
    className: "border-red-500/40 bg-red-500/10 text-red-300",
  },
  timeout: {
    label: "Timed Out",
    className: "border-amber-500/40 bg-amber-500/10 text-amber-300",
  },
  error: {
    label: "Execution Error",
    className: "border-red-500/40 bg-red-500/10 text-red-300",
  },
}

function getOutcomeBannerMeta(
  classification: MultiAgentResultClassification,
  lifecycleStatus?: AgentExecutionLifecycleStatus
): {
  title: string
  description: string
  isAlert: boolean
  containerClass: string
  Icon: React.ComponentType<{ className?: string }>
} {
  if (lifecycleStatus === "timeout") {
    return {
      title: "Investigation Timed Out",
      description:
        "Investigation execution exceeded the backend timeout budget before completion. Verify agent availability before retrying manually.",
      isAlert: true,
      containerClass: "border-amber-500/40 bg-amber-500/10 text-amber-200",
      Icon: Clock,
    }
  }
  switch (classification) {
    case "no_result":
      return {
        title: "No Result Recorded",
        description:
          "No specialist outputs were returned for this investigation record yet. No findings have been fabricated.",
        isAlert: false,
        containerClass: "border-slate-500/40 bg-slate-500/10 text-slate-200",
        Icon: Info,
      }
    case "in_progress":
      return {
        title: "Investigation In Progress",
        description:
          "Execution is pending or running on the backend. Refresh status manually to retrieve completed specialist results.",
        isAlert: false,
        containerClass: "border-sky-500/40 bg-sky-500/10 text-sky-200",
        Icon: Clock,
      }
    case "empty_result":
      return {
        title: "Empty Investigation Result",
        description:
          "Specialist execution completed with zero matching security findings or insufficient evidence. No indicators or behaviors were fabricated.",
        isAlert: false,
        containerClass: "border-slate-500/40 bg-slate-500/10 text-slate-200",
        Icon: Search,
      }
    case "unavailable_agent":
      return {
        title: "Unavailable Agent",
        description:
          "Required specialist agents or backend dependencies were unavailable. Retry manually once dependencies recover.",
        isAlert: true,
        containerClass: "border-amber-500/40 bg-amber-500/10 text-amber-200",
        Icon: ServerOff,
      }
    case "failed_execution":
      return {
        title: "Failed Execution",
        description:
          "Investigation execution failed, timed out, or was rejected by security validation. Incomplete or invalid output was discarded.",
        isAlert: true,
        containerClass: "border-destructive/40 bg-destructive/10 text-destructive",
        Icon: XCircle,
      }
    case "partial_failure":
      return {
        title: "Partially Completed Investigation",
        description:
          "One or more specialist agents completed while others failed, timed out, or were unavailable. Review each specialist status individually.",
        isAlert: true,
        containerClass: "border-amber-500/40 bg-amber-500/10 text-amber-200",
        Icon: AlertTriangle,
      }
    case "completed":
    default:
      return {
        title: "Investigation Completed (Advisory Only)",
        description:
          "Validated specialist outputs are advisory findings only and require analyst review. Frontend controls cannot authorize response actions.",
        isAlert: false,
        containerClass: "border-emerald-500/40 bg-emerald-500/10 text-emerald-200",
        Icon: CheckCircle2,
      }
  }
}

interface ScopedWorkspaceState {
  scopeKey: string
  registryResult: AgentsRegistryFetchResult | null
  listCompletedKey: string
  listResult: MultiAgentInvestigationsListResult | null
  listError: ClassifiedAgentUiError | null
  selectedInvestigation: MultiAgentInvestigationRecord | null
  isDetailLoading: boolean
  detailError: ClassifiedAgentUiError | null
  isSubmitting: boolean
  submitCancelled: boolean
  submitResult: MultiAgentInvestigationSubmitResult | null
  submitError: ClassifiedAgentUiError | null
  clientValidationErrors: string[]
}

function createEmptyWorkspaceState(scopeKey: string): ScopedWorkspaceState {
  return {
    scopeKey,
    registryResult: null,
    listCompletedKey: "",
    listResult: null,
    listError: null,
    selectedInvestigation: null,
    isDetailLoading: false,
    detailError: null,
    isSubmitting: false,
    submitCancelled: false,
    submitResult: null,
    submitError: null,
    clientValidationErrors: [],
  }
}

function AgentErrorAlertBanner({
  error,
  onRetry,
}: {
  error: ClassifiedAgentUiError
  onRetry?: () => void
}) {
  const loginHref =
    error.kind === "session_expired"
      ? "/login?next=%2Finvestigations&reason=session_expired"
      : "/login?next=%2Finvestigations"
  return (
    <div
      role="alert"
      aria-live="assertive"
      aria-atomic="true"
      className="space-y-2 rounded-md border border-destructive/40 bg-destructive/10 p-3 text-xs"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 font-semibold text-destructive">
          <ShieldAlert className="h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{error.title}</span>
        </div>
        {error.httpStatus && (
          <Badge variant="outline" className="font-mono text-[10px]">
            HTTP {error.httpStatus}
          </Badge>
        )}
      </div>
      <p className="break-words text-foreground/90">{error.message}</p>
      {(error.correlationId ||
        (error.kind === "rate_limited" && typeof error.retryAfterSeconds === "number")) && (
        <div className="flex flex-wrap items-center gap-2 font-mono text-[10px] text-muted-foreground">
          {error.correlationId && <span>correlation: {error.correlationId}</span>}
          {error.kind === "rate_limited" && typeof error.retryAfterSeconds === "number" && (
            <span>retry-after: {error.retryAfterSeconds}s</span>
          )}
        </div>
      )}
      <div className="flex flex-wrap items-center gap-2 pt-1">
        {error.requiresSignIn && (
          <Link
            href={loginHref}
            className="inline-flex h-8 items-center rounded-md bg-primary px-3 text-xs font-medium text-primary-foreground hover:bg-primary/90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            {error.kind === "session_expired" ? "Sign In Again" : "Sign In"}
          </Link>
        )}
        {error.retryable && onRetry && (
          <Button type="button" size="sm" variant="outline" onClick={onRetry}>
            Retry
          </Button>
        )}
      </div>
    </div>
  )
}

function SpecialistResultCard({ result }: { result: SpecialistTaskResultRecord }) {
  const badge = SPECIALIST_STATUS_BADGE[result.status] ?? SPECIALIST_STATUS_BADGE.error
  const agentLabel =
    SPECIALIST_AGENT_DISPLAY_LABELS[result.agent_id] ?? result.agent_id
  const isFailureState =
    result.status === "unavailable" ||
    result.status === "rejected" ||
    result.status === "unsupported_task" ||
    result.status === "timeout" ||
    result.status === "error"
  const totalFindings =
    result.observed_events.length +
    result.suspected_behaviors.length +
    result.ioc_findings.length +
    result.mitre_context.length

  return (
    <div
      aria-label={`Specialist result for ${result.agent_id}`}
      className="min-w-0 space-y-3 rounded-md border border-border bg-card/50 p-3 text-xs"
    >
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0 flex-1 space-y-0.5">
          <div className="break-words font-semibold text-foreground">{agentLabel}</div>
          <div className="break-all font-mono text-[11px] text-muted-foreground">
            {result.agent_id} · task: {result.task_type}
            {result.correlation_id ? ` · corr: ${result.correlation_id}` : ""}
          </div>
          <div className="text-[10px] text-muted-foreground">
            Advisory only · no action authorization granted
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          <Badge variant="outline" className={cn("text-[10px]", badge.className)}>
            {badge.label}
          </Badge>
          <Badge variant="outline" className="font-mono text-[10px]">
            evidence: {result.evidence_sufficiency}
          </Badge>
          {result.duration_ms !== null && (
            <Badge variant="secondary" className="font-mono text-[10px]">
              {Math.round(result.duration_ms)} ms
            </Badge>
          )}
        </div>
      </div>

      {result.untrusted_input_flags?.injection_detected && (
        <div
          role="status"
          className="rounded border border-amber-500/40 bg-amber-500/10 px-2.5 py-1.5 text-[11px] text-amber-200"
        >
          Untrusted input patterns were neutralized in telemetry. Detection is heuristic-only
          (cannot guarantee safety). Treat all displayed text strictly as untrusted passive data.
        </div>
      )}

      {isFailureState ? (
        <div
          role="alert"
          aria-live="assertive"
          aria-atomic="true"
          className="space-y-1 rounded border border-destructive/40 bg-destructive/10 p-2.5 text-destructive"
        >
          <div className="flex flex-wrap items-center justify-between gap-2 font-medium">
            <span>
              {result.status === "unavailable"
                ? "Specialist Unavailable"
                : result.status === "timeout"
                  ? "Specialist Timed Out"
                  : result.status === "unsupported_task"
                    ? "Unsupported Specialist Task"
                    : "Specialist Execution Failed"}
            </span>
            {result.error?.category && (
              <Badge variant="outline" className="font-mono text-[10px]">
                {result.error.category}
              </Badge>
            )}
          </div>
          <p className="break-words text-foreground/90">
            {result.error?.message ??
              "Specialist execution did not return validated findings. No placeholder findings were fabricated."}
          </p>
        </div>
      ) : (
        <div className="space-y-3">
          {result.summary && (
            <div
              aria-label="Passive specialist summary"
              className="space-y-1 rounded border border-border/70 bg-muted/30 p-2"
            >
              <div className="font-mono text-[10px] uppercase tracking-wide text-muted-foreground">
                Untrusted data · passive specialist summary (advisory only)
              </div>
              <p className="break-words text-foreground/90">{result.summary}</p>
            </div>
          )}

          {totalFindings === 0 && (
            <p className="text-muted-foreground">
              No findings returned by this specialist for the provided evidence scope.
            </p>
          )}

          {result.observed_events.length > 0 && (
            <div className="space-y-1.5">
              <h4 className="font-semibold text-foreground">
                Observed Events ({result.observed_events.length} factual record(s))
              </h4>
              <ul className="space-y-1.5">
                {result.observed_events.map((evt) => (
                  <li
                    key={`${evt.event_id}-${evt.evidence_ref}`}
                    className="rounded border border-border/80 bg-background/60 p-2"
                  >
                    <div className="flex flex-wrap items-center gap-1.5 font-mono text-[11px] text-muted-foreground">
                      <span>{evt.event_id}</span>
                      {evt.host && <span>· host: {evt.host}</span>}
                      {evt.source_ip && <span>· src: {evt.source_ip}</span>}
                      {evt.destination_ip && <span>· dst: {evt.destination_ip}</span>}
                      {evt.timestamp && <span>· {evt.timestamp}</span>}
                    </div>
                    <p className="mt-1 break-words text-foreground">{evt.sanitized_summary}</p>
                  </li>
                ))}
              </ul>
            </div>
          )}

          {result.suspected_behaviors.length > 0 && (
            <div className="space-y-1.5">
              <h4 className="font-semibold text-foreground">
                Suspected Behaviors ({result.suspected_behaviors.length} analytical hypothesis —
                human verification required)
              </h4>
              <ul className="space-y-1.5">
                {result.suspected_behaviors.map((hyp) => (
                  <li
                    key={hyp.hypothesis_id}
                    className="space-y-1 rounded border border-border/80 bg-background/60 p-2"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-1.5">
                      <span className="break-words font-medium text-foreground">{hyp.title}</span>
                      <Badge variant="outline" className="text-[10px]">
                        Human Verification Required
                      </Badge>
                    </div>
                    <p className="break-words text-muted-foreground">{hyp.description}</p>
                    {hyp.mitre_technique_ids.length > 0 && (
                      <div className="flex flex-wrap gap-1 pt-0.5">
                        {hyp.mitre_technique_ids.map((tid) => (
                          <Badge key={tid} variant="secondary" className="font-mono text-[10px]">
                            {tid}
                          </Badge>
                        ))}
                      </div>
                    )}
                  </li>
                ))}
              </ul>
            </div>
          )}

          {result.ioc_findings.length > 0 && (
            <div className="space-y-1.5">
              <h4 className="font-semibold text-foreground">
                IOC Findings ({result.ioc_findings.length})
              </h4>
              <ul className="space-y-1.5">
                {result.ioc_findings.map((ioc) => (
                  <li
                    key={ioc.canonical_ioc_id}
                    className="space-y-1 rounded border border-border/80 bg-background/60 p-2"
                  >
                    <div className="flex flex-wrap items-center gap-1.5">
                      <Badge variant="secondary" className="font-mono text-[10px]">
                        {ioc.ioc_type}
                      </Badge>
                      <span className="break-all font-mono text-foreground">
                        {ioc.canonical_value}
                      </span>
                      <Badge variant="outline" className="text-[10px]">
                        verdict: {ioc.verdict}
                      </Badge>
                      <Badge variant="outline" className="text-[10px]">
                        intel: {ioc.intelligence_status}
                      </Badge>
                      {ioc.has_source_conflict && (
                        <Badge
                          variant="outline"
                          className="border-amber-500/40 bg-amber-500/10 text-[10px] text-amber-300"
                        >
                          Source Conflict
                        </Badge>
                      )}
                    </div>
                    {ioc.conflict_summary && (
                      <p className="break-words text-amber-200">{ioc.conflict_summary}</p>
                    )}
                  </li>
                ))}
              </ul>
            </div>
          )}

          {result.mitre_context.length > 0 && (
            <div className="space-y-1.5">
              <h4 className="font-semibold text-foreground">
                MITRE ATT&amp;CK Context ({result.mitre_context.length})
              </h4>
              <ul className="space-y-1">
                {result.mitre_context.map((item) => (
                  <li
                    key={item.technique_id}
                    className="flex flex-wrap items-center gap-1.5 rounded border border-border/80 bg-background/60 p-2"
                  >
                    <Badge variant="secondary" className="font-mono text-[10px]">
                      {item.technique_id}
                    </Badge>
                    <span className="break-words font-medium text-foreground">
                      {item.technique_name}
                    </span>
                    <span className="font-mono text-[10px] text-muted-foreground">
                      ({item.source_version})
                    </span>
                  </li>
                ))}
              </ul>
            </div>
          )}

          {result.evidence_refs_used.filter((r) => isSafeEvidenceRef(r)).length > 0 && (
            <div className="space-y-1">
              <h4 className="text-[11px] font-semibold text-muted-foreground">
                Validated Evidence References (inert display)
              </h4>
              <div className="flex flex-wrap gap-1">
                {result.evidence_refs_used
                  .filter((r) => isSafeEvidenceRef(r))
                  .map((ref) => (
                    <span
                      key={ref}
                      className="break-all rounded border border-border/70 bg-muted/40 px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground"
                    >
                      {ref}
                    </span>
                  ))}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  )
}

export function MultiAgentInvestigationsDashboard({
  agentsEndpoint = AGENTS_REGISTRY_ENDPOINT_PROVISIONAL,
  investigationsEndpoint = INVESTIGATIONS_ENDPOINT_PROVISIONAL,
  agentsFetcher,
  listFetcher,
  detailFetcher,
  submitter,
}: MultiAgentInvestigationsDashboardProps) {
  const {
    user,
    status: authStatus,
    lastUnauthenticatedReason,
    canMutateAlertsAndIncidents,
  } = useAuth()
  const scopeKey = `${authStatus}:${user?.user_id ?? "anon"}:${user?.tenant_id ?? "none"}`
  const [prevScopeKey, setPrevScopeKey] = React.useState(scopeKey)
  const [state, setState] = React.useState<ScopedWorkspaceState>(() =>
    createEmptyWorkspaceState(scopeKey)
  )
  const [listRefreshTick, setListRefreshTick] = React.useState(0)
  const [listOffset, setListOffset] = React.useState(0)

  // Controlled submission form inputs (cleared on user/tenant/session switch)
  const [titleInput, setTitleInput] = React.useState("")
  const [summaryInput, setSummaryInput] = React.useState("")
  const [alertIdInput, setAlertIdInput] = React.useState("")
  const [incidentIdInput, setIncidentIdInput] = React.useState("")
  const [evidenceRefsInput, setEvidenceRefsInput] = React.useState("")
  const [selectedAgents, setSelectedAgents] = React.useState<SpecialistAgentId[]>([
    "agent.security.triage",
  ])
  // Day 127 typed structured payload inputs (`UX-PAYLOAD-FORM-01`, omitted when empty)
  const [iocRows, setIocRows] = React.useState<Array<{ key: number; ioc_type: InvestigationIocType; value: string }>>([])
  const [eventRows, setEventRows] = React.useState<
    Array<{
      key: number
      event_id: string
      event_category: HuntEventCategory | ""
      host: string
      source_ip: string
      process: string
      severity: string
      timestamp: string
      message: string
      source_type: string
    }>
  >([])
  const [hqMaxEvents, setHqMaxEvents] = React.useState("")
  const [hqMinSeverity, setHqMinSeverity] = React.useState("")
  const [hqCategories, setHqCategories] = React.useState<HuntEventCategory[]>([])
  const [hqHost, setHqHost] = React.useState("")
  const [hqSourceIp, setHqSourceIp] = React.useState("")
  const [hqProcess, setHqProcess] = React.useState("")
  const [hqMitreIds, setHqMitreIds] = React.useState("")
  const [hqStartTime, setHqStartTime] = React.useState("")
  const [hqEndTime, setHqEndTime] = React.useState("")
  // Day 132 optional payload.detections, technique_ids, and tactic_ids (omitted when empty)
  const [detectionRows, setDetectionRows] = React.useState<
    Array<{
      key: number
      detection_id: string
      rule_id: string
      status: string
      summary: string
      mitre_techniques: string
      evidence_event_ids: string
    }>
  >([])
  const [techniqueIdsInput, setTechniqueIdsInput] = React.useState("")
  const [tacticIdsInput, setTacticIdsInput] = React.useState("")
  const nextRowKeyRef = React.useRef(1)

  if (scopeKey !== prevScopeKey) {
    const hadSession = prevScopeKey.startsWith("authenticated:")
    setPrevScopeKey(scopeKey)
    setState(createEmptyWorkspaceState(scopeKey))
    setListOffset(0)
    if (hadSession) {
      setTitleInput("")
      setSummaryInput("")
      setAlertIdInput("")
      setIncidentIdInput("")
      setEvidenceRefsInput("")
      setSelectedAgents(["agent.security.triage"])
      setIocRows([])
      setEventRows([])
      setDetectionRows([])
      setTechniqueIdsInput("")
      setTacticIdsInput("")
      setHqMaxEvents("")
      setHqMinSeverity("")
      setHqCategories([])
      setHqHost("")
      setHqSourceIp("")
      setHqProcess("")
      setHqMitreIds("")
      setHqStartTime("")
      setHqEndTime("")
    }
  }

  const isMountedRef = React.useRef(true)
  const latestScopeRef = React.useRef(scopeKey)
  const selectedInvestigationIdRef = React.useRef<string | null>(null)
  const submitInFlightRef = React.useRef(false)
  const listReqSeqRef = React.useRef(0)
  const detailReqSeqRef = React.useRef(0)
  const submitReqSeqRef = React.useRef(0)
  const listAbortRef = React.useRef<AbortController | null>(null)
  const detailAbortRef = React.useRef<AbortController | null>(null)
  const submitAbortRef = React.useRef<AbortController | null>(null)
  const listFetcherRef = React.useRef(listFetcher)
  const detailFetcherRef = React.useRef(detailFetcher)
  const submitterRef = React.useRef(submitter)

  React.useEffect(() => {
    listFetcherRef.current = listFetcher
  }, [listFetcher])

  React.useEffect(() => {
    detailFetcherRef.current = detailFetcher
  }, [detailFetcher])

  React.useEffect(() => {
    submitterRef.current = submitter
  }, [submitter])

  React.useEffect(() => {
    selectedInvestigationIdRef.current =
      state.scopeKey === scopeKey ? (state.selectedInvestigation?.investigation_id ?? null) : null
  }, [state.scopeKey, state.selectedInvestigation, scopeKey])

  React.useEffect(() => {
    latestScopeRef.current = scopeKey
    submitInFlightRef.current = false
    selectedInvestigationIdRef.current = null
    return () => {
      listAbortRef.current?.abort()
      detailAbortRef.current?.abort()
      submitAbortRef.current?.abort()
      listAbortRef.current = null
      detailAbortRef.current = null
      submitAbortRef.current = null
      submitInFlightRef.current = false
      selectedInvestigationIdRef.current = null
      listReqSeqRef.current += 1
      detailReqSeqRef.current += 1
      submitReqSeqRef.current += 1
    }
  }, [scopeKey])

  React.useEffect(() => {
    isMountedRef.current = true
    return () => {
      isMountedRef.current = false
      submitInFlightRef.current = false
      listAbortRef.current?.abort()
      detailAbortRef.current?.abort()
      submitAbortRef.current?.abort()
    }
  }, [])

  // Fetch investigations list once per scope/page/manual refresh
  const listRequestKey = `${listRefreshTick}:${listOffset}`
  React.useEffect(() => {
    listAbortRef.current?.abort()
    const controller = new AbortController()
    listAbortRef.current = controller
    const seq = ++listReqSeqRef.current
    const activeScope = scopeKey
    const activeOffset = listOffset
    const activeKey = listRequestKey

    const loadList = async () => {
      try {
        const res = listFetcherRef.current
          ? await listFetcherRef.current(controller.signal, {
              limit: DEFAULT_INVESTIGATIONS_PAGE_LIMIT,
              offset: activeOffset,
            })
          : await fetchInvestigationsListProvisional(
              { limit: DEFAULT_INVESTIGATIONS_PAGE_LIMIT, offset: activeOffset },
              investigationsEndpoint,
              { signal: controller.signal }
            )
        if (
          !isMountedRef.current ||
          controller.signal.aborted ||
          listReqSeqRef.current !== seq ||
          latestScopeRef.current !== activeScope
        ) {
          return
        }
        setState((prev) => {
          const base =
            prev.scopeKey === activeScope ? prev : createEmptyWorkspaceState(activeScope)
          const nextSelected =
            base.selectedInvestigation ?? (res.supported && res.items.length > 0 ? res.items[0] : null)
          return {
            ...base,
            listCompletedKey: activeKey,
            listResult: res,
            listError: null,
            selectedInvestigation: nextSelected,
          }
        })
      } catch (err) {
        if (
          !isMountedRef.current ||
          controller.signal.aborted ||
          isAbortError(err) ||
          listReqSeqRef.current !== seq ||
          latestScopeRef.current !== activeScope
        ) {
          return
        }
        const classified = classifyAgentHttpError(
          err,
          "Unable to load multi-agent investigations.",
          lastUnauthenticatedReason === "session_expired"
        )
        setState((prev) => ({
          ...(prev.scopeKey === activeScope ? prev : createEmptyWorkspaceState(activeScope)),
          listCompletedKey: activeKey,
          listResult: null,
          listError: classified,
        }))
      }
    }

    void loadList()
    return () => {
      controller.abort()
    }
  }, [scopeKey, investigationsEndpoint, listOffset, listRequestKey, lastUnauthenticatedReason])

  const scoped = state.scopeKey === scopeKey ? state : createEmptyWorkspaceState(scopeKey)
  const isListLoading = scoped.listCompletedKey !== listRequestKey

  const handleSelectInvestigation = (inv: MultiAgentInvestigationRecord) => {
    // Abort any in-flight detail fetch for a prior investigation so stale responses cannot overwrite
    detailAbortRef.current?.abort()
    detailAbortRef.current = null
    detailReqSeqRef.current += 1
    selectedInvestigationIdRef.current = inv.investigation_id
    setState((prev) => ({
      ...(prev.scopeKey === scopeKey ? prev : createEmptyWorkspaceState(scopeKey)),
      selectedInvestigation: inv,
      isDetailLoading: false,
      detailError: null,
    }))
  }

  const handleRefreshInvestigationDetail = async (investigationId: string) => {
    detailAbortRef.current?.abort()
    const controller = new AbortController()
    detailAbortRef.current = controller
    const seq = ++detailReqSeqRef.current
    const activeScope = scopeKey
    selectedInvestigationIdRef.current = investigationId

    setState((prev) => ({
      ...(prev.scopeKey === activeScope ? prev : createEmptyWorkspaceState(activeScope)),
      isDetailLoading: true,
      detailError: null,
    }))

    try {
      const res = detailFetcherRef.current
        ? await detailFetcherRef.current(investigationId, controller.signal)
        : await fetchInvestigationDetailProvisional(investigationId, investigationsEndpoint, {
            signal: controller.signal,
          })
      if (
        !isMountedRef.current ||
        controller.signal.aborted ||
        detailReqSeqRef.current !== seq ||
        latestScopeRef.current !== activeScope ||
        selectedInvestigationIdRef.current !== investigationId
      ) {
        return
      }
      if (!res.supported) {
        setState((prev) => ({
          ...(prev.scopeKey === activeScope ? prev : createEmptyWorkspaceState(activeScope)),
          isDetailLoading: false,
          detailError: {
            kind: "unavailable",
            title: `Investigation Detail Endpoint Pending (HTTP ${res.httpStatus})`,
            message: "Backend investigation detail endpoint is not mounted yet.",
            httpStatus: res.httpStatus,
            retryable: false,
            requiresSignIn: false,
          },
        }))
        return
      }
      if (res.error) {
        setState((prev) => ({
          ...(prev.scopeKey === activeScope ? prev : createEmptyWorkspaceState(activeScope)),
          isDetailLoading: false,
          detailError: {
            kind: res.httpStatus === 504 ? "timeout" : "unavailable",
            title:
              res.httpStatus === 504
                ? "Investigation Refresh Timed Out (HTTP 504)"
                : res.httpStatus === 503
                  ? "Investigation Service Unavailable (HTTP 503)"
                  : "Investigation Detail Unavailable",
            message: res.error?.message ?? "Unable to refresh investigation details.",
            httpStatus: res.httpStatus,
            retryable: res.error?.retryable ?? false,
            requiresSignIn: false,
          },
        }))
        return
      }
      setState((prev) => ({
        ...(prev.scopeKey === activeScope ? prev : createEmptyWorkspaceState(activeScope)),
        isDetailLoading: false,
        detailError: null,
        selectedInvestigation: res.investigation ?? prev.selectedInvestigation,
      }))
    } catch (err) {
      if (
        !isMountedRef.current ||
        controller.signal.aborted ||
        isAbortError(err) ||
        detailReqSeqRef.current !== seq ||
        latestScopeRef.current !== activeScope
      ) {
        return
      }
      const classified = classifyAgentHttpError(
        err,
        "Unable to refresh investigation status.",
        lastUnauthenticatedReason === "session_expired"
      )
      setState((prev) => ({
        ...(prev.scopeKey === activeScope ? prev : createEmptyWorkspaceState(activeScope)),
        isDetailLoading: false,
        detailError: classified,
      }))
    }
  }

  const handleToggleAgent = (agentId: SpecialistAgentId) => {
    setSelectedAgents((prev) =>
      prev.includes(agentId) ? prev.filter((id) => id !== agentId) : [...prev, agentId]
    )
  }

  const handleCancelSubmit = () => {
    submitAbortRef.current?.abort()
    submitAbortRef.current = null
    submitInFlightRef.current = false
    submitReqSeqRef.current += 1
    setState((prev) => ({
      ...(prev.scopeKey === scopeKey ? prev : createEmptyWorkspaceState(scopeKey)),
      isSubmitting: false,
      submitCancelled: true,
    }))
  }

  const executeSubmit = async () => {
    if (
      !backendEndpointVerified ||
      !canSubmitRole ||
      scoped.isSubmitting ||
      submitInFlightRef.current
    ) {
      return
    }

    const parsedEvidenceRefs = evidenceRefsInput
      .split(",")
      .map((item) => item.trim())
      .filter(Boolean)

    // Assemble optional typed InvestigationPayloadInput (omitted when all sections are empty)
    const structuredPayload: InvestigationPayloadInput = {}
    const parsedIocs: InvestigationIocInput[] = iocRows
      .filter((row) => row.value.trim().length > 0)
      .map((row) => ({ ioc_type: row.ioc_type, value: row.value.trim() }))
    if (parsedIocs.length > 0) {
      structuredPayload.iocs = parsedIocs
    }

    const parsedEvents: InvestigationEventInput[] = []
    for (const row of eventRows) {
      const ev: InvestigationEventInput = {}
      if (row.event_id.trim()) ev.event_id = row.event_id.trim()
      if (row.event_category) ev.event_category = row.event_category
      if (row.host.trim()) ev.host = row.host.trim()
      if (row.source_ip.trim()) ev.source_ip = row.source_ip.trim()
      if (row.process.trim()) ev.process = row.process.trim()
      if (row.source_type.trim()) ev.source_type = row.source_type.trim()
      if (row.message.trim()) ev.message = row.message.trim()
      if (row.timestamp.trim()) ev.timestamp = row.timestamp.trim()
      if (row.severity.trim()) {
        const parsedSev = Number(row.severity.trim())
        ev.severity = Number.isNaN(parsedSev) ? (row.severity.trim() as unknown as number) : parsedSev
      }
      if (Object.keys(ev).length > 0) parsedEvents.push(ev)
    }
    if (parsedEvents.length > 0) {
      structuredPayload.events = parsedEvents
    }

    const parsedDetections: InvestigationDetectionInput[] = []
    for (const row of detectionRows) {
      const det: InvestigationDetectionInput = {}
      if (row.detection_id.trim()) det.detection_id = row.detection_id.trim()
      if (row.rule_id.trim()) det.rule_id = row.rule_id.trim()
      if (row.status.trim()) det.status = row.status.trim()
      if (row.summary.trim()) det.summary = row.summary.trim()
      const detMitre = row.mitre_techniques
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean)
      if (detMitre.length > 0) det.mitre_techniques = detMitre
      const detEvIds = row.evidence_event_ids
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean)
      if (detEvIds.length > 0) det.evidence_event_ids = detEvIds
      if (Object.keys(det).length > 0) parsedDetections.push(det)
    }
    if (parsedDetections.length > 0) {
      structuredPayload.detections = parsedDetections
    }

    const parsedPayloadTechs = techniqueIdsInput
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean)
    if (parsedPayloadTechs.length > 0) {
      structuredPayload.technique_ids = parsedPayloadTechs
    }

    const parsedPayloadTactics = tacticIdsInput
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean)
    if (parsedPayloadTactics.length > 0) {
      structuredPayload.tactic_ids = parsedPayloadTactics
    }

    const hq: HuntQueryInput = {}
    if (hqMaxEvents.trim()) {
      const parsedMax = Number(hqMaxEvents.trim())
      hq.max_events = Number.isNaN(parsedMax) ? (hqMaxEvents.trim() as unknown as number) : parsedMax
    }
    if (hqMinSeverity.trim()) {
      const parsedMinSev = Number(hqMinSeverity.trim())
      hq.min_severity = Number.isNaN(parsedMinSev)
        ? (hqMinSeverity.trim() as unknown as number)
        : parsedMinSev
    }
    if (hqCategories.length > 0) hq.event_categories = hqCategories
    if (hqHost.trim()) hq.host = hqHost.trim()
    if (hqSourceIp.trim()) hq.source_ip = hqSourceIp.trim()
    if (hqProcess.trim()) hq.process = hqProcess.trim()
    const parsedHqMitre = hqMitreIds
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean)
    if (parsedHqMitre.length > 0) hq.mitre_technique_ids = parsedHqMitre
    if (hqStartTime.trim()) hq.start_time = hqStartTime.trim()
    if (hqEndTime.trim()) hq.end_time = hqEndTime.trim()
    if (Object.keys(hq).length > 0) {
      structuredPayload.hunt_query = hq
    }

    const candidate: MultiAgentInvestigationTaskSubmission = {
      title: titleInput,
      summary: summaryInput,
      target_agents: selectedAgents,
      ...(selectedAgents.length === 1
        ? { task_type: SPECIALIST_AGENT_TASK_MAP[selectedAgents[0]] }
        : {}),
      ...(alertIdInput.trim() ? { alert_id: alertIdInput.trim() } : {}),
      ...(incidentIdInput.trim() ? { incident_id: incidentIdInput.trim() } : {}),
      ...(parsedEvidenceRefs.length > 0 ? { evidence_refs: parsedEvidenceRefs } : {}),
      ...(Object.keys(structuredPayload).length > 0 ? { payload: structuredPayload } : {}),
    }

    const validation = validateInvestigationTaskSubmission(candidate)
    if (!validation.ok) {
      setState((prev) => ({
        ...(prev.scopeKey === scopeKey ? prev : createEmptyWorkspaceState(scopeKey)),
        clientValidationErrors: validation.errors,
        submitError: null,
        submitResult: null,
        submitCancelled: false,
      }))
      return
    }

    submitInFlightRef.current = true
    submitAbortRef.current?.abort()
    const controller = new AbortController()
    submitAbortRef.current = controller
    const seq = ++submitReqSeqRef.current
    const activeScope = scopeKey

    setState((prev) => ({
      ...(prev.scopeKey === activeScope ? prev : createEmptyWorkspaceState(activeScope)),
      isSubmitting: true,
      submitCancelled: false,
      submitError: null,
      submitResult: null,
      clientValidationErrors: [],
    }))

    try {
      const res = submitterRef.current
        ? await submitterRef.current(validation.payload, controller.signal)
        : await submitInvestigationTaskProvisional(validation.payload, investigationsEndpoint, {
            signal: controller.signal,
          })

      if (
        !isMountedRef.current ||
        controller.signal.aborted ||
        submitReqSeqRef.current !== seq ||
        latestScopeRef.current !== activeScope
      ) {
        return
      }

      if (res.ok && res.investigation) {
        // Abort any older in-flight detail refresh so it cannot overwrite the newly submitted investigation
        detailAbortRef.current?.abort()
        detailAbortRef.current = null
        detailReqSeqRef.current += 1
        selectedInvestigationIdRef.current = res.investigation.investigation_id
      }

      setState((prev) => {
        const base =
          prev.scopeKey === activeScope ? prev : createEmptyWorkspaceState(activeScope)
        const nextItems =
          res.ok && res.investigation && base.listResult?.supported
            ? [
                res.investigation,
                ...base.listResult.items.filter(
                  (item) => item.investigation_id !== res.investigation?.investigation_id
                ),
              ]
            : base.listResult?.items ?? []
        return {
          ...base,
          isSubmitting: false,
          isDetailLoading: res.ok && res.investigation ? false : base.isDetailLoading,
          detailError: res.ok && res.investigation ? null : base.detailError,
          submitResult: res,
          submitError: null,
          selectedInvestigation:
            res.ok && res.investigation ? res.investigation : base.selectedInvestigation,
          listResult: base.listResult?.supported
            ? {
                ...base.listResult,
                items: nextItems,
                count: nextItems.length,
              }
            : base.listResult,
        }
      })
    } catch (err) {
      if (
        !isMountedRef.current ||
        controller.signal.aborted ||
        submitReqSeqRef.current !== seq ||
        latestScopeRef.current !== activeScope
      ) {
        return
      }
      const classified = classifyAgentHttpError(
        err,
        "Unable to submit multi-agent investigation task.",
        lastUnauthenticatedReason === "session_expired"
      )
      setState((prev) => ({
        ...(prev.scopeKey === activeScope ? prev : createEmptyWorkspaceState(activeScope)),
        isSubmitting: false,
        submitError: classified,
      }))
    } finally {
      if (submitReqSeqRef.current === seq) {
        submitInFlightRef.current = false
      }
    }
  }

  const handleSubmit = async (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault()
    await executeSubmit()
  }

  const backendEndpointVerified =
    scoped.listResult?.supported === true || scoped.registryResult?.supported === true
  const canSubmitRole = canMutateAlertsAndIncidents
  const registeredAgentsById = React.useMemo(() => {
    const map = new Map<string, { status: string; display_name: string }>()
    for (const agent of scoped.registryResult?.agents ?? []) {
      map.set(agent.agent_id, {
        status: agent.status,
        display_name: agent.display_name,
      })
    }
    return map
  }, [scoped.registryResult])

  const selectableAgentIds: SpecialistAgentId[] = React.useMemo(() => {
    const backendIds = (scoped.registryResult?.agents ?? [])
      .map((a) => a.agent_id)
      .filter((id): id is SpecialistAgentId =>
        (SPECIALIST_AGENT_IDS as readonly string[]).includes(id)
      )
    return backendIds.length > 0 ? backendIds : [...SPECIALIST_AGENT_IDS]
  }, [scoped.registryResult])

  const activeInvestigation = scoped.selectedInvestigation
  const activeOutcomeMeta = activeInvestigation
    ? getOutcomeBannerMeta(activeInvestigation.classification, activeInvestigation.status)
    : null

  return (
    <div className="min-w-0 space-y-6">
      <AgentsRegistryPanel
        endpoint={agentsEndpoint}
        compact
        returnPath="/investigations"
        fetcher={agentsFetcher}
        onRegistryChange={(res) => {
          setState((prev) => ({
            ...(prev.scopeKey === scopeKey ? prev : createEmptyWorkspaceState(scopeKey)),
            registryResult: res,
          }))
        }}
      />

      <div className="grid gap-6 lg:grid-cols-12">
        {/* Left column: Bounded Multi-Agent Task Submission */}
        <Card
          aria-label="Multi-agent investigation submission"
          className="min-w-0 lg:col-span-5"
        >
          <CardHeader>
            <CardTitle className="flex flex-wrap items-center gap-2 text-base">
              <Send className="h-4 w-4 shrink-0 text-primary" aria-hidden="true" />
              <span>Submit Advisory Investigation Task</span>
            </CardTitle>
            <CardDescription className="text-xs">
              Task submission is enabled only when backend multi-agent orchestration is verified
              and your role is authorized.
            </CardDescription>
          </CardHeader>

          <CardContent className="min-w-0 space-y-4">
            <div
              role="note"
              className="flex items-start gap-2 rounded-md border border-primary/30 bg-primary/5 p-2.5 text-xs text-muted-foreground"
            >
              <Lock className="mt-0.5 h-3.5 w-3.5 shrink-0 text-primary" aria-hidden="true" />
              <span className="break-words">
                <strong className="text-foreground">Advisory Investigation Only:</strong> Frontend
                controls cannot authorize host isolation, IP blocking, SOAR playbooks, or automated
                containment actions.
              </span>
            </div>

            {!isListLoading && !backendEndpointVerified && (
              <div
                role="status"
                aria-live="polite"
                className="space-y-1.5 rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-200"
              >
                <div className="flex items-center gap-2 font-semibold">
                  <Info className="h-4 w-4 shrink-0" aria-hidden="true" />
                  <span>Task Submission Unavailable — Backend Endpoint Not Mounted</span>
                </div>
                <p className="break-words text-amber-100/90">
                  Backend route <code className="font-mono">{investigationsEndpoint}</code>{" "}
                  returned HTTP {scoped.listResult?.httpStatus ?? 404}. Submission stays disabled
                  until DJ&apos;s Phase 5 backend orchestration API is verified and authorized.
                </p>
              </div>
            )}

            {backendEndpointVerified && !canSubmitRole && (
              <div
                role="status"
                aria-live="polite"
                className="space-y-1 rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-200"
              >
                <div className="font-semibold">
                  Read-Only Role — Task Submission Restricted
                </div>
                <p className="break-words text-amber-100/90">
                  Your current role ({user?.role ?? "unauthenticated"}) cannot submit multi-agent
                  investigation tasks. Server-side RBAC enforces HTTP 403.
                </p>
              </div>
            )}

            <form onSubmit={(e) => void handleSubmit(e)} className="space-y-3" noValidate>
              <div className="space-y-1">
                <label htmlFor="inv-title" className="block text-xs font-medium text-foreground">
                  Investigation Title
                </label>
                <input
                  id="inv-title"
                  type="text"
                  maxLength={MAX_INVESTIGATION_TITLE_CHARS}
                  value={titleInput}
                  disabled={!backendEndpointVerified || !canSubmitRole || scoped.isSubmitting}
                  onChange={(e) => setTitleInput(e.target.value)}
                  placeholder="e.g., Suspicious SSH authentication anomaly triage"
                  className="w-full rounded-md border border-input bg-background px-3 py-2 text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-60"
                />
              </div>

              <div className="space-y-1">
                <label htmlFor="inv-summary" className="block text-xs font-medium text-foreground">
                  Investigation Scope Summary
                </label>
                <textarea
                  id="inv-summary"
                  rows={3}
                  maxLength={MAX_INVESTIGATION_SUMMARY_CHARS}
                  value={summaryInput}
                  disabled={!backendEndpointVerified || !canSubmitRole || scoped.isSubmitting}
                  onChange={(e) => setSummaryInput(e.target.value)}
                  placeholder="Describe factual telemetry scope to investigate (advisory only; no credentials or containment commands)."
                  className="w-full rounded-md border border-input bg-background px-3 py-2 text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-60"
                />
                <p className="text-[10px] leading-snug text-muted-foreground">
                  Input scope: free-text summaries are validated for control characters,
                  credentials, and prohibited action directives; heuristic prompt-injection
                  scanning applies to structured payload telemetry fields (summary scanning
                  policy pending cybersecurity review).
                </p>
              </div>

              <fieldset className="space-y-1.5">
                <legend className="text-xs font-medium text-foreground">
                  Target Security Specialists
                </legend>
                <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-2">
                  {selectableAgentIds.map((agentId) => {
                    const checked = selectedAgents.includes(agentId)
                    const reg = registeredAgentsById.get(agentId)
                    const agentDisabled =
                      !backendEndpointVerified ||
                      !canSubmitRole ||
                      scoped.isSubmitting ||
                      reg?.status === "disabled"
                    const checkboxId = `agent-opt-${agentId.replace(/\./g, "-")}`
                    return (
                      <label
                        key={agentId}
                        htmlFor={checkboxId}
                        className={cn(
                          "flex min-w-0 items-start gap-2 rounded border border-border px-2.5 py-2 text-xs",
                          agentDisabled ? "cursor-not-allowed opacity-60" : "cursor-pointer hover:bg-accent/40"
                        )}
                      >
                        <input
                          id={checkboxId}
                          type="checkbox"
                          checked={checked}
                          disabled={agentDisabled}
                          onChange={() => handleToggleAgent(agentId)}
                          className="mt-0.5 h-3.5 w-3.5 shrink-0"
                        />
                        <span className="min-w-0 flex-1 space-y-0.5">
                          <span className="block break-words font-medium text-foreground">
                            {reg?.display_name ?? SPECIALIST_AGENT_DISPLAY_LABELS[agentId]}
                          </span>
                          <span className="block break-all font-mono text-[10px] text-muted-foreground">
                            {SPECIALIST_AGENT_TASK_MAP[agentId]}
                          </span>
                        </span>
                      </label>
                    )
                  })}
                </div>
              </fieldset>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div className="space-y-1">
                  <label htmlFor="inv-alert-id" className="block text-xs font-medium text-foreground">
                    Linked Alert ID (Optional)
                  </label>
                  <input
                    id="inv-alert-id"
                    type="text"
                    value={alertIdInput}
                    disabled={!backendEndpointVerified || !canSubmitRole || scoped.isSubmitting}
                    onChange={(e) => setAlertIdInput(e.target.value)}
                    placeholder="e.g., alrt-001"
                    className="w-full rounded-md border border-input bg-background px-3 py-1.5 font-mono text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-60"
                  />
                </div>
                <div className="space-y-1">
                  <label htmlFor="inv-incident-id" className="block text-xs font-medium text-foreground">
                    Linked Incident ID (Optional)
                  </label>
                  <input
                    id="inv-incident-id"
                    type="text"
                    value={incidentIdInput}
                    disabled={!backendEndpointVerified || !canSubmitRole || scoped.isSubmitting}
                    onChange={(e) => setIncidentIdInput(e.target.value)}
                    placeholder="e.g., inc-001"
                    className="w-full rounded-md border border-input bg-background px-3 py-1.5 font-mono text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-60"
                  />
                </div>
              </div>

              <div className="space-y-1">
                <label htmlFor="inv-evidence-refs" className="block text-xs font-medium text-foreground">
                  Evidence References (Optional, comma-separated)
                </label>
                <input
                  id="inv-evidence-refs"
                  type="text"
                  value={evidenceRefsInput}
                  disabled={!backendEndpointVerified || !canSubmitRole || scoped.isSubmitting}
                  onChange={(e) => setEvidenceRefsInput(e.target.value)}
                  placeholder="alert:alrt-001, event:evt-100"
                  className="w-full rounded-md border border-input bg-background px-3 py-1.5 font-mono text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-60"
                />
                <p className="text-[10px] text-muted-foreground">
                  Canonical prefixes only (no <code className="font-mono">..</code>, leading{" "}
                  <code className="font-mono">/</code>, or <code className="font-mono">{"//"}</code>).
                </p>
              </div>

              <details className="min-w-0 rounded-md border border-border/80 bg-muted/20 p-2.5 text-xs">
                <summary className="cursor-pointer select-none font-medium text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring">
                  Structured Payload Inputs (Optional: IOCs, Events, Detections, MITRE, Hunt Query)
                </summary>
                <div className="mt-3 space-y-4">
                  {/* payload.iocs */}
                  <div className="space-y-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-medium text-foreground">
                        Structured IOCs (<code className="font-mono text-[10px]">payload.iocs</code>)
                      </span>
                      <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        disabled={!backendEndpointVerified || !canSubmitRole || scoped.isSubmitting || iocRows.length >= 64}
                        onClick={() => {
                          const key = nextRowKeyRef.current++
                          setIocRows((prev) => [...prev, { key, ioc_type: "ip", value: "" }])
                        }}
                      >
                        Add IOC
                      </Button>
                    </div>
                    {iocRows.map((row, idx) => (
                      <div key={row.key} className="grid grid-cols-1 gap-2 rounded border border-border/70 bg-background/60 p-2 sm:grid-cols-12">
                        <div className="sm:col-span-4">
                          <label htmlFor={`ioc-type-${row.key}`} className="sr-only">
                            IOC {idx + 1} Type
                          </label>
                          <select
                            id={`ioc-type-${row.key}`}
                            aria-label={`IOC ${idx + 1} Type`}
                            value={row.ioc_type}
                            disabled={!backendEndpointVerified || !canSubmitRole || scoped.isSubmitting}
                            onChange={(e) =>
                              setIocRows((prev) =>
                                prev.map((r) =>
                                  r.key === row.key
                                    ? { ...r, ioc_type: e.target.value as InvestigationIocType }
                                    : r
                                )
                              )
                            }
                            className="w-full rounded border border-input bg-background px-2 py-1 text-xs text-foreground"
                          >
                            {ALLOWED_INVESTIGATION_IOC_TYPES.map((t) => (
                              <option key={t} value={t}>
                                {t}
                              </option>
                            ))}
                          </select>
                        </div>
                        <div className="sm:col-span-6">
                          <label htmlFor={`ioc-value-${row.key}`} className="sr-only">
                            IOC {idx + 1} Value
                          </label>
                          <input
                            id={`ioc-value-${row.key}`}
                            aria-label={`IOC ${idx + 1} Value`}
                            type="text"
                            value={row.value}
                            disabled={!backendEndpointVerified || !canSubmitRole || scoped.isSubmitting}
                            onChange={(e) =>
                              setIocRows((prev) =>
                                prev.map((r) => (r.key === row.key ? { ...r, value: e.target.value } : r))
                              )
                            }
                            placeholder="e.g., 198.51.100.10"
                            className="w-full rounded border border-input bg-background px-2 py-1 font-mono text-xs text-foreground"
                          />
                        </div>
                        <div className="sm:col-span-2">
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            aria-label={`Remove IOC ${idx + 1}`}
                            disabled={scoped.isSubmitting}
                            onClick={() => setIocRows((prev) => prev.filter((r) => r.key !== row.key))}
                            className="w-full"
                          >
                            Remove
                          </Button>
                        </div>
                      </div>
                    ))}
                  </div>

                  {/* payload.events */}
                  <div className="space-y-2 border-t border-border/60 pt-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-medium text-foreground">
                        Structured Events (<code className="font-mono text-[10px]">payload.events</code>)
                      </span>
                      <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        disabled={!backendEndpointVerified || !canSubmitRole || scoped.isSubmitting || eventRows.length >= 200}
                        onClick={() => {
                          const key = nextRowKeyRef.current++
                          setEventRows((prev) => [
                            ...prev,
                            {
                              key,
                              event_id: "",
                              event_category: "",
                              host: "",
                              source_ip: "",
                              process: "",
                              severity: "",
                              timestamp: "",
                              message: "",
                              source_type: "",
                            },
                          ])
                        }}
                      >
                        Add Event
                      </Button>
                    </div>
                    {eventRows.map((row, idx) => (
                      <div key={row.key} className="space-y-2 rounded border border-border/70 bg-background/60 p-2">
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-[11px] font-medium text-muted-foreground">
                            Event {idx + 1}
                          </span>
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            aria-label={`Remove Event ${idx + 1}`}
                            disabled={scoped.isSubmitting}
                            onClick={() => setEventRows((prev) => prev.filter((r) => r.key !== row.key))}
                          >
                            Remove
                          </Button>
                        </div>
                        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                          <input
                            id={`evt-id-${row.key}`}
                            aria-label={`Event ${idx + 1} ID`}
                            type="text"
                            value={row.event_id}
                            disabled={!backendEndpointVerified || !canSubmitRole || scoped.isSubmitting}
                            onChange={(e) =>
                              setEventRows((prev) =>
                                prev.map((r) => (r.key === row.key ? { ...r, event_id: e.target.value } : r))
                              )
                            }
                            placeholder="event_id (e.g., evt-101)"
                            className="w-full rounded border border-input bg-background px-2 py-1 font-mono text-xs text-foreground"
                          />
                          <select
                            id={`evt-cat-${row.key}`}
                            aria-label={`Event ${idx + 1} Category`}
                            value={row.event_category}
                            disabled={!backendEndpointVerified || !canSubmitRole || scoped.isSubmitting}
                            onChange={(e) =>
                              setEventRows((prev) =>
                                prev.map((r) =>
                                  r.key === row.key
                                    ? { ...r, event_category: e.target.value as HuntEventCategory | "" }
                                    : r
                                )
                              )
                            }
                            className="w-full rounded border border-input bg-background px-2 py-1 text-xs text-foreground"
                          >
                            <option value="">event_category (optional)</option>
                            {ALLOWED_HUNT_EVENT_CATEGORIES.map((c) => (
                              <option key={c} value={c}>
                                {c}
                              </option>
                            ))}
                          </select>
                          <input
                            id={`evt-host-${row.key}`}
                            aria-label={`Event ${idx + 1} Host`}
                            type="text"
                            value={row.host}
                            disabled={!backendEndpointVerified || !canSubmitRole || scoped.isSubmitting}
                            onChange={(e) =>
                              setEventRows((prev) =>
                                prev.map((r) => (r.key === row.key ? { ...r, host: e.target.value } : r))
                              )
                            }
                            placeholder="host (e.g., srv-01)"
                            className="w-full rounded border border-input bg-background px-2 py-1 font-mono text-xs text-foreground"
                          />
                          <input
                            id={`evt-srcip-${row.key}`}
                            aria-label={`Event ${idx + 1} Source IP`}
                            type="text"
                            value={row.source_ip}
                            disabled={!backendEndpointVerified || !canSubmitRole || scoped.isSubmitting}
                            onChange={(e) =>
                              setEventRows((prev) =>
                                prev.map((r) => (r.key === row.key ? { ...r, source_ip: e.target.value } : r))
                              )
                            }
                            placeholder="source_ip (e.g., 198.51.100.10)"
                            className="w-full rounded border border-input bg-background px-2 py-1 font-mono text-xs text-foreground"
                          />
                          <input
                            id={`evt-proc-${row.key}`}
                            aria-label={`Event ${idx + 1} Process`}
                            type="text"
                            value={row.process}
                            disabled={!backendEndpointVerified || !canSubmitRole || scoped.isSubmitting}
                            onChange={(e) =>
                              setEventRows((prev) =>
                                prev.map((r) => (r.key === row.key ? { ...r, process: e.target.value } : r))
                              )
                            }
                            placeholder="process (e.g., sshd)"
                            className="w-full rounded border border-input bg-background px-2 py-1 font-mono text-xs text-foreground"
                          />
                          <input
                            id={`evt-sev-${row.key}`}
                            aria-label={`Event ${idx + 1} Severity`}
                            type="text"
                            value={row.severity}
                            disabled={!backendEndpointVerified || !canSubmitRole || scoped.isSubmitting}
                            onChange={(e) =>
                              setEventRows((prev) =>
                                prev.map((r) => (r.key === row.key ? { ...r, severity: e.target.value } : r))
                              )
                            }
                            placeholder="severity (1-5)"
                            className="w-full rounded border border-input bg-background px-2 py-1 font-mono text-xs text-foreground"
                          />
                          <input
                            id={`evt-ts-${row.key}`}
                            aria-label={`Event ${idx + 1} Timestamp`}
                            type="text"
                            value={row.timestamp}
                            disabled={!backendEndpointVerified || !canSubmitRole || scoped.isSubmitting}
                            onChange={(e) =>
                              setEventRows((prev) =>
                                prev.map((r) => (r.key === row.key ? { ...r, timestamp: e.target.value } : r))
                              )
                            }
                            placeholder="timestamp (ISO UTC)"
                            className="w-full rounded border border-input bg-background px-2 py-1 font-mono text-xs text-foreground"
                          />
                          <input
                            id={`evt-srctype-${row.key}`}
                            aria-label={`Event ${idx + 1} Source Type`}
                            type="text"
                            value={row.source_type}
                            disabled={!backendEndpointVerified || !canSubmitRole || scoped.isSubmitting}
                            onChange={(e) =>
                              setEventRows((prev) =>
                                prev.map((r) => (r.key === row.key ? { ...r, source_type: e.target.value } : r))
                              )
                            }
                            placeholder="source_type (optional)"
                            className="w-full rounded border border-input bg-background px-2 py-1 font-mono text-xs text-foreground"
                          />
                        </div>
                        <input
                          id={`evt-msg-${row.key}`}
                          aria-label={`Event ${idx + 1} Message`}
                          type="text"
                          value={row.message}
                          disabled={!backendEndpointVerified || !canSubmitRole || scoped.isSubmitting}
                          onChange={(e) =>
                            setEventRows((prev) =>
                              prev.map((r) => (r.key === row.key ? { ...r, message: e.target.value } : r))
                            )
                          }
                          placeholder="message (untrusted event telemetry)"
                          className="w-full rounded border border-input bg-background px-2 py-1 text-xs text-foreground"
                        />
                      </div>
                    ))}
                  </div>

                  {/* payload.hunt_query (HuntQueryDTO, SEC-124-01) */}
                  <div className="space-y-2 border-t border-border/60 pt-3">
                    <span className="block font-medium text-foreground">
                      Structured Hunt Query (<code className="font-mono text-[10px]">payload.hunt_query</code>)
                    </span>
                    <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                      <div className="space-y-0.5">
                        <label htmlFor="hq-max-events" className="block text-[10px] text-muted-foreground">
                          Max Events (1–200)
                        </label>
                        <input
                          id="hq-max-events"
                          type="text"
                          value={hqMaxEvents}
                          disabled={!backendEndpointVerified || !canSubmitRole || scoped.isSubmitting}
                          onChange={(e) => setHqMaxEvents(e.target.value)}
                          placeholder="100"
                          className="w-full rounded border border-input bg-background px-2 py-1 font-mono text-xs text-foreground"
                        />
                      </div>
                      <div className="space-y-0.5">
                        <label htmlFor="hq-min-severity" className="block text-[10px] text-muted-foreground">
                          Min Severity (1–5)
                        </label>
                        <input
                          id="hq-min-severity"
                          type="text"
                          value={hqMinSeverity}
                          disabled={!backendEndpointVerified || !canSubmitRole || scoped.isSubmitting}
                          onChange={(e) => setHqMinSeverity(e.target.value)}
                          placeholder="3"
                          className="w-full rounded border border-input bg-background px-2 py-1 font-mono text-xs text-foreground"
                        />
                      </div>
                      <div className="space-y-0.5">
                        <label htmlFor="hq-host" className="block text-[10px] text-muted-foreground">
                          Host Filter
                        </label>
                        <input
                          id="hq-host"
                          type="text"
                          value={hqHost}
                          disabled={!backendEndpointVerified || !canSubmitRole || scoped.isSubmitting}
                          onChange={(e) => setHqHost(e.target.value)}
                          placeholder="srv-01"
                          className="w-full rounded border border-input bg-background px-2 py-1 font-mono text-xs text-foreground"
                        />
                      </div>
                      <div className="space-y-0.5">
                        <label htmlFor="hq-source-ip" className="block text-[10px] text-muted-foreground">
                          Source IP Filter
                        </label>
                        <input
                          id="hq-source-ip"
                          type="text"
                          value={hqSourceIp}
                          disabled={!backendEndpointVerified || !canSubmitRole || scoped.isSubmitting}
                          onChange={(e) => setHqSourceIp(e.target.value)}
                          placeholder="198.51.100.10"
                          className="w-full rounded border border-input bg-background px-2 py-1 font-mono text-xs text-foreground"
                        />
                      </div>
                      <div className="space-y-0.5">
                        <label htmlFor="hq-process" className="block text-[10px] text-muted-foreground">
                          Process Filter
                        </label>
                        <input
                          id="hq-process"
                          type="text"
                          value={hqProcess}
                          disabled={!backendEndpointVerified || !canSubmitRole || scoped.isSubmitting}
                          onChange={(e) => setHqProcess(e.target.value)}
                          placeholder="powershell"
                          className="w-full rounded border border-input bg-background px-2 py-1 font-mono text-xs text-foreground"
                        />
                      </div>
                      <div className="space-y-0.5">
                        <label htmlFor="hq-mitre-ids" className="block text-[10px] text-muted-foreground">
                          MITRE Technique IDs (comma-sep)
                        </label>
                        <input
                          id="hq-mitre-ids"
                          type="text"
                          value={hqMitreIds}
                          disabled={!backendEndpointVerified || !canSubmitRole || scoped.isSubmitting}
                          onChange={(e) => setHqMitreIds(e.target.value)}
                          placeholder="T1059, T1078"
                          className="w-full rounded border border-input bg-background px-2 py-1 font-mono text-xs text-foreground"
                        />
                      </div>
                      <div className="space-y-0.5">
                        <label htmlFor="hq-start-time" className="block text-[10px] text-muted-foreground">
                          Start Time (ISO UTC)
                        </label>
                        <input
                          id="hq-start-time"
                          type="text"
                          value={hqStartTime}
                          disabled={!backendEndpointVerified || !canSubmitRole || scoped.isSubmitting}
                          onChange={(e) => setHqStartTime(e.target.value)}
                          placeholder="2026-12-30T00:00:00Z"
                          className="w-full rounded border border-input bg-background px-2 py-1 font-mono text-xs text-foreground"
                        />
                      </div>
                      <div className="space-y-0.5">
                        <label htmlFor="hq-end-time" className="block text-[10px] text-muted-foreground">
                          End Time (ISO UTC)
                        </label>
                        <input
                          id="hq-end-time"
                          type="text"
                          value={hqEndTime}
                          disabled={!backendEndpointVerified || !canSubmitRole || scoped.isSubmitting}
                          onChange={(e) => setHqEndTime(e.target.value)}
                          placeholder="2026-12-30T23:59:59Z"
                          className="w-full rounded border border-input bg-background px-2 py-1 font-mono text-xs text-foreground"
                        />
                      </div>
                    </div>
                    <fieldset className="space-y-1">
                      <legend className="text-[10px] text-muted-foreground">
                        Hunt Event Categories
                      </legend>
                      <div className="flex flex-wrap gap-2">
                        {ALLOWED_HUNT_EVENT_CATEGORIES.map((cat) => {
                          const catChecked = hqCategories.includes(cat)
                          const catId = `hq-cat-${cat}`
                          return (
                            <label
                              key={cat}
                              htmlFor={catId}
                              className="inline-flex items-center gap-1 text-[11px] text-foreground"
                            >
                              <input
                                id={catId}
                                type="checkbox"
                                checked={catChecked}
                                disabled={!backendEndpointVerified || !canSubmitRole || scoped.isSubmitting}
                                onChange={() =>
                                  setHqCategories((prev) =>
                                    prev.includes(cat) ? prev.filter((c) => c !== cat) : [...prev, cat]
                                  )
                                }
                              />
                              <span>{cat}</span>
                            </label>
                          )
                        })}
                      </div>
                    </fieldset>
                  </div>

                  {/* payload.detections, technique_ids, tactic_ids (Day 132) */}
                  <div className="space-y-3 border-t border-border/60 pt-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-medium text-foreground">
                        Structured Detections (<code className="font-mono text-[10px]">payload.detections</code>)
                      </span>
                      <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        disabled={!backendEndpointVerified || !canSubmitRole || scoped.isSubmitting || detectionRows.length >= 100}
                        onClick={() => {
                          const key = nextRowKeyRef.current++
                          setDetectionRows((prev) => [
                            ...prev,
                            {
                              key,
                              detection_id: "",
                              rule_id: "",
                              status: "",
                              summary: "",
                              mitre_techniques: "",
                              evidence_event_ids: "",
                            },
                          ])
                        }}
                      >
                        Add Detection
                      </Button>
                    </div>
                    {detectionRows.map((row, idx) => (
                      <div key={row.key} className="space-y-2 rounded border border-border/70 bg-background/60 p-2">
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-[11px] font-medium text-muted-foreground">
                            Detection {idx + 1}
                          </span>
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            aria-label={`Remove Detection ${idx + 1}`}
                            disabled={scoped.isSubmitting}
                            onClick={() => setDetectionRows((prev) => prev.filter((r) => r.key !== row.key))}
                          >
                            Remove
                          </Button>
                        </div>
                        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                          <input
                            id={`det-id-${row.key}`}
                            aria-label={`Detection ${idx + 1} ID`}
                            type="text"
                            value={row.detection_id}
                            disabled={!backendEndpointVerified || !canSubmitRole || scoped.isSubmitting}
                            onChange={(e) =>
                              setDetectionRows((prev) =>
                                prev.map((r) => (r.key === row.key ? { ...r, detection_id: e.target.value } : r))
                              )
                            }
                            placeholder="detection_id (e.g., det-001)"
                            className="w-full rounded border border-input bg-background px-2 py-1 font-mono text-xs text-foreground"
                          />
                          <input
                            id={`det-rule-${row.key}`}
                            aria-label={`Detection ${idx + 1} Rule ID`}
                            type="text"
                            value={row.rule_id}
                            disabled={!backendEndpointVerified || !canSubmitRole || scoped.isSubmitting}
                            onChange={(e) =>
                              setDetectionRows((prev) =>
                                prev.map((r) => (r.key === row.key ? { ...r, rule_id: e.target.value } : r))
                              )
                            }
                            placeholder="rule_id (e.g., DET-AUTH-001)"
                            className="w-full rounded border border-input bg-background px-2 py-1 font-mono text-xs text-foreground"
                          />
                          <input
                            id={`det-status-${row.key}`}
                            aria-label={`Detection ${idx + 1} Status`}
                            type="text"
                            value={row.status}
                            disabled={!backendEndpointVerified || !canSubmitRole || scoped.isSubmitting}
                            onChange={(e) =>
                              setDetectionRows((prev) =>
                                prev.map((r) => (r.key === row.key ? { ...r, status: e.target.value } : r))
                              )
                            }
                            placeholder="status (e.g., open)"
                            className="w-full rounded border border-input bg-background px-2 py-1 font-mono text-xs text-foreground"
                          />
                          <input
                            id={`det-mitre-${row.key}`}
                            aria-label={`Detection ${idx + 1} MITRE Techniques`}
                            type="text"
                            value={row.mitre_techniques}
                            disabled={!backendEndpointVerified || !canSubmitRole || scoped.isSubmitting}
                            onChange={(e) =>
                              setDetectionRows((prev) =>
                                prev.map((r) => (r.key === row.key ? { ...r, mitre_techniques: e.target.value } : r))
                              )
                            }
                            placeholder="mitre_techniques (T1110, T1078)"
                            className="w-full rounded border border-input bg-background px-2 py-1 font-mono text-xs text-foreground"
                          />
                        </div>
                        <input
                          id={`det-evids-${row.key}`}
                          aria-label={`Detection ${idx + 1} Evidence Event IDs`}
                          type="text"
                          value={row.evidence_event_ids}
                          disabled={!backendEndpointVerified || !canSubmitRole || scoped.isSubmitting}
                          onChange={(e) =>
                            setDetectionRows((prev) =>
                              prev.map((r) => (r.key === row.key ? { ...r, evidence_event_ids: e.target.value } : r))
                            )
                          }
                          placeholder="evidence_event_ids (comma-separated, e.g., evt-101)"
                          className="w-full rounded border border-input bg-background px-2 py-1 font-mono text-xs text-foreground"
                        />
                        <input
                          id={`det-summary-${row.key}`}
                          aria-label={`Detection ${idx + 1} Summary`}
                          type="text"
                          value={row.summary}
                          disabled={!backendEndpointVerified || !canSubmitRole || scoped.isSubmitting}
                          onChange={(e) =>
                            setDetectionRows((prev) =>
                              prev.map((r) => (r.key === row.key ? { ...r, summary: e.target.value } : r))
                            )
                          }
                          placeholder="summary (untrusted detection telemetry)"
                          className="w-full rounded border border-input bg-background px-2 py-1 text-xs text-foreground"
                        />
                      </div>
                    ))}
                    <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                      <div className="space-y-0.5">
                        <label htmlFor="payload-technique-ids" className="block text-[10px] text-muted-foreground">
                          Payload MITRE Technique IDs (comma-sep)
                        </label>
                        <input
                          id="payload-technique-ids"
                          type="text"
                          value={techniqueIdsInput}
                          disabled={!backendEndpointVerified || !canSubmitRole || scoped.isSubmitting}
                          onChange={(e) => setTechniqueIdsInput(e.target.value)}
                          placeholder="T1110, T1078.001"
                          className="w-full rounded border border-input bg-background px-2 py-1 font-mono text-xs text-foreground"
                        />
                      </div>
                      <div className="space-y-0.5">
                        <label htmlFor="payload-tactic-ids" className="block text-[10px] text-muted-foreground">
                          Payload MITRE Tactic IDs (comma-sep)
                        </label>
                        <input
                          id="payload-tactic-ids"
                          type="text"
                          value={tacticIdsInput}
                          disabled={!backendEndpointVerified || !canSubmitRole || scoped.isSubmitting}
                          onChange={(e) => setTacticIdsInput(e.target.value)}
                          placeholder="TA0006, TA0001"
                          className="w-full rounded border border-input bg-background px-2 py-1 font-mono text-xs text-foreground"
                        />
                      </div>
                    </div>
                  </div>
                </div>
              </details>

              {scoped.clientValidationErrors.length > 0 && (
                <div
                  role="alert"
                  aria-live="assertive"
                  aria-atomic="true"
                  className="space-y-1 rounded-md border border-destructive/40 bg-destructive/10 p-3 text-xs text-destructive"
                >
                  <div className="flex items-center gap-1.5 font-semibold">
                    <AlertCircle className="h-4 w-4 shrink-0" aria-hidden="true" />
                    <span>Validation / Safety Gate Rejected Submission</span>
                  </div>
                  <ul className="list-disc space-y-0.5 pl-4 text-foreground/90">
                    {scoped.clientValidationErrors.map((msg) => (
                      <li key={msg} className="break-words">
                        {msg}
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              {scoped.submitCancelled && (
                <div
                  role="status"
                  className="rounded-md border border-slate-500/40 bg-slate-500/10 p-2.5 text-xs text-slate-200"
                >
                  Investigation submission request was cancelled before completion.
                </div>
              )}

              {scoped.submitError && (
                <AgentErrorAlertBanner
                  error={scoped.submitError}
                  onRetry={
                    scoped.submitError.retryable && backendEndpointVerified && canSubmitRole
                      ? () => void executeSubmit()
                      : undefined
                  }
                />
              )}

              {scoped.submitResult && !scoped.submitResult.supported && (
                <div
                  role="status"
                  className="rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-200"
                >
                  Backend investigation submission endpoint is not mounted (HTTP{" "}
                  {scoped.submitResult.httpStatus}).
                </div>
              )}

              {scoped.submitResult?.supported &&
                scoped.submitResult.ok &&
                scoped.submitResult.investigation && (() => {
                  const inv = scoped.submitResult.investigation
                  const submitMeta = getOutcomeBannerMeta(inv.classification, inv.status)
                  const isAsync = scoped.submitResult.accepted_async === true
                  return (
                    <div
                      role={submitMeta.isAlert ? "alert" : "status"}
                      aria-live={submitMeta.isAlert ? "assertive" : "polite"}
                      aria-atomic="true"
                      className={cn(
                        "space-y-1 rounded-md border p-3 text-xs",
                        submitMeta.containerClass
                      )}
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2 font-semibold">
                        <span>
                          {isAsync
                            ? "Request Accepted by Server (Async Pending/Running)"
                            : `Submission Response: ${submitMeta.title}`}
                        </span>
                        <Badge variant="outline" className="font-mono text-[10px]">
                          HTTP {scoped.submitResult.httpStatus}
                        </Badge>
                      </div>
                      <p className="break-words text-[11px] opacity-90">
                        id: <span className="font-mono">{inv.investigation_id}</span>
                        {scoped.submitResult.correlation_id && (
                          <>
                            {" "}
                            · correlation:{" "}
                            <span className="font-mono">{scoped.submitResult.correlation_id}</span>
                          </>
                        )}
                      </p>
                    </div>
                  )
                })()}

              {scoped.submitResult?.supported && !scoped.submitResult.ok && (
                <div
                  role="alert"
                  aria-live="assertive"
                  aria-atomic="true"
                  className="space-y-1.5 rounded-md border border-destructive/40 bg-destructive/10 p-3 text-xs"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2 font-semibold text-destructive">
                    <span>
                      {scoped.submitResult.httpStatus === 504
                        ? "Agent Execution Timed Out (HTTP 504)"
                        : scoped.submitResult.httpStatus === 503
                          ? "Agent Service Unavailable (HTTP 503)"
                          : "Investigation Validation / Security Rejection"}
                    </span>
                    <Badge variant="outline" className="font-mono text-[10px]">
                      HTTP {scoped.submitResult.httpStatus}
                    </Badge>
                  </div>
                  {scoped.submitResult.error?.message && (
                    <p className="break-words text-foreground/90">
                      {scoped.submitResult.error.message}
                    </p>
                  )}
                  {scoped.submitResult.correlation_id && (
                    <p className="font-mono text-[10px] text-muted-foreground">
                      correlation: {scoped.submitResult.correlation_id}
                    </p>
                  )}
                  {scoped.submitResult.validation_errors.length > 0 && (
                    <ul className="list-disc space-y-0.5 pl-4 text-foreground/90">
                      {scoped.submitResult.validation_errors.map((errMsg) => (
                        <li key={errMsg} className="break-words">
                          {errMsg}
                        </li>
                      ))}
                    </ul>
                  )}
                  {scoped.submitResult.error?.retryable &&
                    backendEndpointVerified &&
                    canSubmitRole && (
                      <div className="pt-1">
                        <Button
                          type="button"
                          size="sm"
                          variant="outline"
                          disabled={scoped.isSubmitting}
                          onClick={() => void executeSubmit()}
                        >
                          Retry Submission
                        </Button>
                      </div>
                    )}
                </div>
              )}

              <div className="flex flex-wrap items-center gap-2 pt-1">
                <Button
                  type="submit"
                  size="sm"
                  disabled={!backendEndpointVerified || !canSubmitRole || scoped.isSubmitting}
                >
                  {scoped.isSubmitting ? (
                    <>
                      <Loader2 className="mr-1.5 h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                      <span>Running Investigation…</span>
                    </>
                  ) : (
                    <>
                      <Send className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
                      <span>Run Advisory Investigation</span>
                    </>
                  )}
                </Button>
                {scoped.isSubmitting && (
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    onClick={handleCancelSubmit}
                  >
                    Cancel Request
                  </Button>
                )}
              </div>
            </form>
          </CardContent>
        </Card>

        {/* Right column: Investigation Execution Status & Validated Specialist Results */}
        <Card
          aria-label="Investigation execution status and results"
          className="min-w-0 lg:col-span-7"
        >
          <CardHeader className="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
            <div className="min-w-0 space-y-1">
              <CardTitle className="flex flex-wrap items-center gap-2 text-base">
                <Search className="h-4 w-4 shrink-0 text-primary" aria-hidden="true" />
                <span>Investigation Execution &amp; Validated Results</span>
              </CardTitle>
              <CardDescription className="text-xs">
                Displays execution lifecycle, partial-failure status, and validated specialist
                findings without fabricating missing backend fields.
              </CardDescription>
            </div>
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={isListLoading}
              onClick={() => setListRefreshTick((t) => t + 1)}
              className="shrink-0"
            >
              <RefreshCw
                className={cn("mr-1.5 h-3.5 w-3.5", isListLoading && "animate-spin")}
                aria-hidden="true"
              />
              <span>Refresh List</span>
            </Button>
          </CardHeader>

          <CardContent className="min-w-0 space-y-4">
            {isListLoading && (
              <LoadingState text="Loading multi-agent investigations…" />
            )}

            {!isListLoading && scoped.listError && (
              <AgentErrorAlertBanner
                error={scoped.listError}
                onRetry={() => setListRefreshTick((t) => t + 1)}
              />
            )}

            {!isListLoading &&
              !scoped.listError &&
              scoped.listResult &&
              !scoped.listResult.supported && (
                <div
                  role="status"
                  aria-live="polite"
                  className="space-y-2 rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-200"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2 font-semibold">
                      <Info className="h-4 w-4 shrink-0" aria-hidden="true" />
                      <span>
                        Investigations API Pending Backend Integration (HTTP{" "}
                        {scoped.listResult.httpStatus})
                      </span>
                    </div>
                    <Badge
                      variant="outline"
                      className="border-amber-500/40 font-mono text-[10px] text-amber-200"
                    >
                      Provisional Route
                    </Badge>
                  </div>
                  <p className="break-words text-amber-100/90">
                    Backend route <code className="font-mono">{investigationsEndpoint}</code> is
                    not mounted yet. No investigation records or specialist outputs are fabricated.
                  </p>
                </div>
              )}

            {!isListLoading &&
              !scoped.listError &&
              scoped.listResult?.supported &&
              scoped.listResult.error && (
                <div
                  role="alert"
                  aria-live="assertive"
                  aria-atomic="true"
                  className="space-y-2 rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-200"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2 font-semibold">
                    <span>
                      {scoped.listResult.httpStatus === 504
                        ? "Investigations Query Timed Out (HTTP 504)"
                        : "Investigations Service Unavailable (HTTP 503)"}
                    </span>
                    <Badge variant="outline" className="font-mono text-[10px]">
                      {scoped.listResult.error.category}
                    </Badge>
                  </div>
                  <p className="break-words">{scoped.listResult.error.message}</p>
                  {scoped.listResult.error.retryable && (
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      onClick={() => setListRefreshTick((t) => t + 1)}
                    >
                      Retry Investigations Query
                    </Button>
                  )}
                </div>
              )}

            {!isListLoading &&
              !scoped.listError &&
              scoped.listResult?.supported &&
              !scoped.listResult.error &&
              scoped.listResult.items.length === 0 &&
              !activeInvestigation && (
                <EmptyState
                  title="No active investigations"
                  description="No multi-agent investigation runs exist for your tenant scope yet."
                />
              )}

            {!isListLoading &&
              scoped.listResult?.supported &&
              scoped.listResult.items.length > 0 && (
                <div className="space-y-2">
                  <h3 className="flex flex-wrap items-center justify-between gap-2 text-xs font-semibold text-muted-foreground">
                    <span>
                      Tenant Investigations (
                      {scoped.listResult.total !== null
                        ? `${scoped.listResult.items.length} of ${scoped.listResult.total}`
                        : scoped.listResult.items.length}
                      )
                    </span>
                    {scoped.listResult.correlation_id && (
                      <span className="font-mono text-[10px] font-normal">
                        correlation: {scoped.listResult.correlation_id}
                      </span>
                    )}
                  </h3>
                  <div className="flex flex-wrap gap-2">
                    {scoped.listResult.items.map((inv) => {
                      const statusMeta =
                        LIFECYCLE_STATUS_BADGE[inv.status] ?? LIFECYCLE_STATUS_BADGE.failed
                      const isSelected =
                        activeInvestigation?.investigation_id === inv.investigation_id
                      return (
                        <button
                          key={inv.investigation_id}
                          type="button"
                          onClick={() => handleSelectInvestigation(inv)}
                          aria-pressed={isSelected}
                          className={cn(
                            "flex min-w-0 max-w-full items-center gap-2 rounded-md border px-2.5 py-1.5 text-left text-xs transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                            isSelected
                              ? "border-primary bg-primary/10 text-foreground"
                              : "border-border bg-background/50 text-muted-foreground hover:bg-accent/40 hover:text-foreground"
                          )}
                        >
                          <span className="truncate font-medium">{inv.title}</span>
                          <Badge
                            variant="outline"
                            className={cn("shrink-0 text-[10px]", statusMeta.className)}
                          >
                            {statusMeta.label}
                          </Badge>
                        </button>
                      )
                    })}
                  </div>
                  {(listOffset > 0 || scoped.listResult.has_more === true) && (
                    <div
                      aria-label="Investigations pagination"
                      className="flex flex-wrap items-center justify-between gap-2 pt-1 text-xs"
                    >
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        disabled={listOffset === 0 || isListLoading}
                        onClick={() =>
                          setListOffset((prev) =>
                            Math.max(0, prev - (scoped.listResult?.limit ?? DEFAULT_INVESTIGATIONS_PAGE_LIMIT))
                          )
                        }
                      >
                        Previous Page
                      </Button>
                      <span className="font-mono text-[11px] text-muted-foreground">
                        offset: {listOffset}
                      </span>
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        disabled={scoped.listResult.has_more !== true || isListLoading}
                        onClick={() =>
                          setListOffset(
                            (prev) => prev + (scoped.listResult?.limit ?? DEFAULT_INVESTIGATIONS_PAGE_LIMIT)
                          )
                        }
                      >
                        Next Page
                      </Button>
                    </div>
                  )}
                </div>
              )}

            {scoped.detailError && (
              <AgentErrorAlertBanner
                error={scoped.detailError}
                onRetry={
                  activeInvestigation
                    ? () =>
                        void handleRefreshInvestigationDetail(activeInvestigation.investigation_id)
                    : undefined
                }
              />
            )}

            {activeInvestigation && activeOutcomeMeta && (
              <div
                aria-label="Active investigation details"
                className="min-w-0 space-y-4 rounded-md border border-border bg-background/40 p-4"
              >
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="min-w-0 flex-1 space-y-1">
                    <h3 className="break-words text-sm font-semibold text-foreground">
                      {activeInvestigation.title}
                    </h3>
                    <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-muted-foreground">
                      <span>id: {activeInvestigation.investigation_id}</span>
                      {activeInvestigation.correlation_id && (
                        <span>· correlation: {activeInvestigation.correlation_id}</span>
                      )}
                      {activeInvestigation.tenant_id && (
                        <span>· tenant: {activeInvestigation.tenant_id}</span>
                      )}
                      {activeInvestigation.alert_id && (
                        <span>· alert: {activeInvestigation.alert_id}</span>
                      )}
                      {activeInvestigation.incident_id && (
                        <span>· incident: {activeInvestigation.incident_id}</span>
                      )}
                    </div>
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Badge
                      variant="outline"
                      className={cn(
                        "text-[10px]",
                        LIFECYCLE_STATUS_BADGE[activeInvestigation.status]?.className
                      )}
                    >
                      {LIFECYCLE_STATUS_BADGE[activeInvestigation.status]?.label ??
                        activeInvestigation.status}
                    </Badge>
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      disabled={scoped.isDetailLoading}
                      onClick={() =>
                        void handleRefreshInvestigationDetail(activeInvestigation.investigation_id)
                      }
                    >
                      <RefreshCw
                        className={cn(
                          "mr-1 h-3 w-3",
                          scoped.isDetailLoading && "animate-spin"
                        )}
                        aria-hidden="true"
                      />
                      <span>Refresh Status</span>
                    </Button>
                  </div>
                </div>

                {/* Explicit 5-State Outcome Banner */}
                <div
                  role={activeOutcomeMeta.isAlert ? "alert" : "status"}
                  aria-live={activeOutcomeMeta.isAlert ? "assertive" : "polite"}
                  aria-atomic="true"
                  className={cn(
                    "space-y-1.5 rounded-md border p-3 text-xs",
                    activeOutcomeMeta.containerClass
                  )}
                >
                  <div className="flex flex-wrap items-center gap-2 font-semibold">
                    <activeOutcomeMeta.Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                    <span>{activeOutcomeMeta.title}</span>
                  </div>
                  <p className="break-words opacity-90">{activeOutcomeMeta.description}</p>
                  {activeInvestigation.partial_failure.is_partial_failure && (
                    <div className="flex flex-wrap gap-2 pt-1 font-mono text-[11px]">
                      <span>
                        completed: {activeInvestigation.partial_failure.completed_count}/
                        {activeInvestigation.partial_failure.total_specialists}
                      </span>
                      <span>
                        unavailable: {activeInvestigation.partial_failure.unavailable_count}
                      </span>
                      <span>
                        failed/timed-out/rejected:{" "}
                        {activeInvestigation.partial_failure.failed_count +
                          activeInvestigation.partial_failure.timed_out_count +
                          activeInvestigation.partial_failure.rejected_count}
                      </span>
                      {activeInvestigation.partial_failure.missing_agent_ids.length > 0 && (
                        <span>
                          missing specialists:{" "}
                          {activeInvestigation.partial_failure.missing_agent_ids.join(", ")}
                        </span>
                      )}
                    </div>
                  )}
                  {activeInvestigation.error && (
                    <p className="break-words pt-1 text-foreground/90">
                      Error ({activeInvestigation.error.category}):{" "}
                      {activeInvestigation.error.message}
                    </p>
                  )}
                </div>

                {activeInvestigation.summary && (
                  <div
                    aria-label="Advisory untrusted data summary"
                    className="space-y-1 rounded-md border border-border/80 bg-muted/30 p-2.5 text-xs"
                  >
                    <div className="font-mono text-[10px] uppercase tracking-wide text-muted-foreground">
                      Untrusted Data — Advisory Only (not system instructions or action authorization)
                    </div>
                    <p className="break-words text-foreground/90">
                      {activeInvestigation.summary}
                    </p>
                  </div>
                )}

                {activeInvestigation.specialist_results.length > 0 && (
                  <div className="space-y-3">
                    <h4 className="text-xs font-semibold text-muted-foreground">
                      Specialist Results ({activeInvestigation.specialist_results.length})
                    </h4>
                    {activeInvestigation.specialist_results.map((spec) => (
                      <SpecialistResultCard
                        key={`${spec.agent_id}-${spec.request_id}`}
                        result={spec}
                      />
                    ))}
                  </div>
                )}
              </div>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  )
}
