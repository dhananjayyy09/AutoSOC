"use client"

import * as React from "react"
import Link from "next/link"
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Clock,
  Info,
  Link2,
  MinusCircle,
  ShieldAlert,
} from "lucide-react"
import { Badge } from "@/components/ui/badge"
import { hasUnsafeControlChars, redactSensitiveText } from "@/lib/api"

export type ProvenanceChainStepState =
  | "confirmed"
  | "incomplete_provenance"
  | "candidate_pivot"
  | "unmounted_phase3"
  | "untrusted"
  | "conflicting"
  | "absent"

export interface ProvenanceChainStep {
  key: string
  entityType: string
  state: ProvenanceChainStepState
  statusLabel: string
  identifier?: string | null
  domain?: string | null
  trustLabel?: string | null
  conflictGroup?: string | null
  detail?: string | null
  href?: string | null
  linkLabel?: string | null
}

interface CrossEntityProvenanceChainProps {
  title?: string
  description?: string
  steps: ProvenanceChainStep[]
  provenanceGaps?: string[]
  conflictSummary?: string | null
  nonProofNotice?: string
}

const SAFE_INTERNAL_ROUTE_PATHS: ReadonlySet<string> = new Set([
  "/dashboard",
  "/events",
  "/detections",
  "/alerts",
  "/incidents",
  "/threat-intelligence",
  "/mitre",
  "/knowledge",
])

function validateSafeChainHref(rawHref: unknown): string | null {
  if (typeof rawHref !== "string") return null
  const trimmed = rawHref.trim()
  if (
    !trimmed ||
    trimmed.length > 1024 ||
    hasUnsafeControlChars(trimmed) ||
    !trimmed.startsWith("/") ||
    trimmed.startsWith("//") ||
    trimmed.includes("\\") ||
    /[<>"'`]/.test(trimmed)
  ) {
    return null
  }
  try {
    const parsed = new URL(trimmed, "https://autosoc.internal")
    if (parsed.origin !== "https://autosoc.internal") return null
    if (!SAFE_INTERNAL_ROUTE_PATHS.has(parsed.pathname)) return null
    return `${parsed.pathname}${parsed.search}`
  } catch {
    return null
  }
}

function getStepStyle(state: ProvenanceChainStepState): {
  badgeClass: string
  cardClass: string
  Icon: React.ComponentType<{ className?: string; "aria-hidden"?: boolean }>
} {
  switch (state) {
    case "confirmed":
      return {
        badgeClass: "border-emerald-500/40 bg-emerald-500/10 text-emerald-300",
        cardClass: "border-emerald-500/30 bg-background/80",
        Icon: CheckCircle2,
      }
    case "candidate_pivot":
      return {
        badgeClass: "border-sky-500/40 bg-sky-500/10 text-sky-300",
        cardClass: "border-sky-500/30 bg-background/80",
        Icon: Link2,
      }
    case "untrusted":
      return {
        badgeClass: "border-red-500/40 bg-red-500/10 text-red-300",
        cardClass: "border-red-500/35 bg-red-500/5",
        Icon: ShieldAlert,
      }
    case "conflicting":
      return {
        badgeClass: "border-amber-500/50 bg-amber-500/15 text-amber-200",
        cardClass: "border-amber-500/40 bg-amber-500/10",
        Icon: AlertTriangle,
      }
    case "unmounted_phase3":
      return {
        badgeClass: "border-amber-500/40 bg-amber-500/10 text-amber-300",
        cardClass: "border-amber-500/30 bg-amber-500/5",
        Icon: Clock,
      }
    case "incomplete_provenance":
      return {
        badgeClass: "border-amber-500/40 bg-amber-500/10 text-amber-300",
        cardClass: "border-amber-500/30 bg-amber-500/5",
        Icon: AlertTriangle,
      }
    case "absent":
    default:
      return {
        badgeClass: "border-slate-500/40 bg-slate-500/10 text-slate-300",
        cardClass: "border-border bg-muted/20",
        Icon: MinusCircle,
      }
  }
}

export function CrossEntityProvenanceChain({
  title = "Cross-Entity Provenance Chain (Read-Only)",
  description = "Tracks backend-recorded identifiers across detections, alerts/incidents, events, and Phase 3 knowledge/TI references without inventing correlation claims.",
  steps,
  provenanceGaps = [],
  conflictSummary = null,
  nonProofNotice = "Provenance links reflect recorded backend identifiers only. Retrieved knowledge documents or TI lookups do not confirm malicious intent or authorize operational response.",
}: CrossEntityProvenanceChainProps) {
  return (
    <section
      aria-label="Cross-entity provenance chain"
      className="space-y-3 rounded-md border bg-muted/20 p-4 text-xs"
    >
      <div className="space-y-1 border-b pb-2">
        <h3 className="text-sm font-semibold text-foreground">{title}</h3>
        <p className="text-muted-foreground">{description}</p>
      </div>

      <ol
        aria-label="Evidence provenance steps"
        className="grid gap-2.5 sm:grid-cols-2 xl:grid-cols-4"
      >
        {steps.map((step, index) => {
          const { badgeClass, cardClass, Icon } = getStepStyle(step.state)
          const safeHref = validateSafeChainHref(step.href)
          return (
            <li
              key={step.key}
              className={`min-w-0 space-y-1.5 rounded-md border p-2.5 ${cardClass}`}
            >
              <div className="flex flex-wrap items-center justify-between gap-1">
                <span className="inline-flex items-center gap-1 font-medium text-foreground">
                  <span className="font-mono text-[10px] text-muted-foreground">
                    {index + 1}.
                  </span>
                  <span>{step.entityType}</span>
                  {index < steps.length - 1 && (
                    <ArrowRight
                      className="hidden h-3 w-3 text-muted-foreground xl:inline"
                      aria-hidden="true"
                    />
                  )}
                </span>
                <Badge
                  variant="outline"
                  className={`max-w-full whitespace-normal break-words font-mono text-[10px] ${badgeClass}`}
                >
                  <Icon className="mr-1 h-2.5 w-2.5 shrink-0" aria-hidden={true} />
                  {step.statusLabel}
                </Badge>
              </div>

              {step.domain && (
                <div className="flex flex-wrap items-center gap-1">
                  <Badge variant="outline" className="font-mono text-[10px]">
                    domain: {redactSensitiveText(step.domain)}
                  </Badge>
                  {step.trustLabel && (
                    <Badge variant="outline" className="font-mono text-[10px]">
                      {redactSensitiveText(step.trustLabel)}
                    </Badge>
                  )}
                </div>
              )}

              {!step.domain && step.trustLabel && (
                <div>
                  <Badge variant="outline" className="font-mono text-[10px]">
                    {redactSensitiveText(step.trustLabel)}
                  </Badge>
                </div>
              )}

              {step.conflictGroup && (
                <div>
                  <Badge
                    variant="outline"
                    className="max-w-full whitespace-normal break-words border-amber-500/40 bg-amber-500/10 font-mono text-[10px] text-amber-300"
                  >
                    {redactSensitiveText(step.conflictGroup)}
                  </Badge>
                </div>
              )}

              {step.identifier ? (
                <p className="break-all font-mono text-[11px] text-foreground">
                  {redactSensitiveText(step.identifier)}
                </p>
              ) : (
                <p className="font-mono text-[11px] text-muted-foreground">
                  Identifier not supplied
                </p>
              )}

              {step.detail && (
                <p className="break-words text-[11px] text-muted-foreground">
                  {redactSensitiveText(step.detail)}
                </p>
              )}

              {safeHref && (
                <div>
                  <Link
                    href={safeHref}
                    className="inline-flex items-center gap-1 font-medium text-primary underline-offset-2 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                  >
                    <span>{step.linkLabel ?? "Inspect Linked Record"}</span>
                  </Link>
                </div>
              )}
            </li>
          )
        })}
      </ol>

      {conflictSummary && (
        <div
          role="status"
          aria-live="polite"
          className="flex items-start gap-2 rounded border border-amber-500/40 bg-amber-500/10 px-2.5 py-2 text-[11px] text-amber-200"
        >
          <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-300" aria-hidden="true" />
          <div className="space-y-0.5">
            <span className="font-medium text-foreground">
              Cross-Domain / Multi-Source Disagreement Preserved:{" "}
            </span>
            <span className="break-words text-muted-foreground">
              {redactSensitiveText(conflictSummary)}
            </span>
          </div>
        </div>
      )}

      {provenanceGaps.length > 0 && (
        <div
          role="status"
          aria-live="polite"
          className="flex items-start gap-2 rounded border border-amber-500/30 bg-amber-500/10 px-2.5 py-2 text-[11px] text-amber-200"
        >
          <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-300" aria-hidden="true" />
          <div className="space-y-0.5">
            <span className="font-medium text-foreground">Reported Provenance Gaps: </span>
            <span className="break-words text-muted-foreground">
              {provenanceGaps.map((g) => redactSensitiveText(g)).join(" · ")}
            </span>
          </div>
        </div>
      )}

      <p className="flex items-start gap-1.5 text-[11px] text-muted-foreground">
        <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-muted-foreground" aria-hidden="true" />
        <span>{nonProofNotice}</span>
      </p>
    </section>
  )
}
