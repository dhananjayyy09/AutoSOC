"use client"

import * as React from "react"
import Link from "next/link"
import { useSearchParams } from "next/navigation"
import { ArrowLeft, Info } from "lucide-react"
import { useAuth } from "@/features/auth"
import { Badge } from "@/components/ui/badge"
import { parseAiFoundationHandoffParams } from "@/navigation/phase3-navigation"
import {
  LlmFoundationStatusPanel,
  type RagSessionStatusSummary,
} from "./llm-foundation-status-panel"
import { RagContextPanel } from "./rag-context-panel"
import { LlmStructuredOutputPanel } from "./llm-structured-output-panel"
import type { LlmProviderStatusSnapshot } from "@/types"

export function AiFoundationDashboard() {
  const { user, status: authStatus } = useAuth()
  const searchParams = useSearchParams()
  const scopeKey = `${authStatus}:${user?.user_id ?? "anon"}:${user?.tenant_id ?? "none"}`
  const [prevScopeKey, setPrevScopeKey] = React.useState(scopeKey)
  const [providerSnapshot, setProviderSnapshot] =
    React.useState<LlmProviderStatusSnapshot | null>(null)
  const [attachedEvidenceRefs, setAttachedEvidenceRefs] = React.useState<string[]>([])
  const [ragRetrievalStatus, setRagRetrievalStatus] =
    React.useState<RagSessionStatusSummary | null>(null)
  const [dismissedHandoffScope, setDismissedHandoffScope] = React.useState<string | null>(null)

  if (scopeKey !== prevScopeKey) {
    const hadAuthSession = prevScopeKey.startsWith("authenticated:")
    setPrevScopeKey(scopeKey)
    if (hadAuthSession) {
      setProviderSnapshot(null)
      setAttachedEvidenceRefs([])
      setRagRetrievalStatus(null)
      setDismissedHandoffScope(scopeKey)
    }
  }

  const handoff = React.useMemo(
    () => parseAiFoundationHandoffParams(searchParams),
    [searchParams]
  )
  const hasHandoffContext =
    dismissedHandoffScope !== scopeKey &&
    Boolean(
      handoff.alertId ||
        handoff.incidentId ||
        handoff.mitreTechnique ||
        handoff.mitreTactic ||
        handoff.domain ||
        handoff.iocRef
    )

  const seededQuery = hasHandoffContext
    ? [handoff.mitreTechnique, handoff.mitreTactic, handoff.iocRef]
        .filter((v): v is string => Boolean(v))
        .join(" ")
    : ""

  return (
    <div className="min-w-0 space-y-6">
      {hasHandoffContext && (
        <div
          role="region"
          aria-label="Read-only alert or incident context handoff"
          className="flex min-w-0 flex-wrap items-start justify-between gap-2 rounded-md border border-primary/30 bg-primary/5 px-3 py-2.5 text-xs"
        >
          <div className="min-w-0 flex-1 space-y-1.5">
            <div className="flex flex-wrap items-center gap-1.5 font-medium text-foreground">
              <Info className="h-3.5 w-3.5 shrink-0 text-primary" aria-hidden="true" />
              <span className="break-words">
                Read-Only Context Handoff (Advisory — Tenant Re-Validated Server-Side)
              </span>
            </div>
            <div className="flex max-w-full flex-wrap items-center gap-1.5">
              {handoff.alertId && (
                <Badge
                  variant="outline"
                  className="max-w-full whitespace-normal break-all text-left font-mono text-[10px]"
                >
                  alert: {handoff.alertId}
                </Badge>
              )}
              {handoff.incidentId && (
                <Badge
                  variant="outline"
                  className="max-w-full whitespace-normal break-all text-left font-mono text-[10px]"
                >
                  incident: {handoff.incidentId}
                </Badge>
              )}
              {handoff.mitreTechnique && (
                <Badge
                  variant="outline"
                  className="max-w-full whitespace-normal break-all text-left font-mono text-[10px]"
                >
                  technique: {handoff.mitreTechnique}
                </Badge>
              )}
              {handoff.mitreTactic && (
                <Badge
                  variant="outline"
                  className="max-w-full whitespace-normal break-all text-left font-mono text-[10px]"
                >
                  tactic: {handoff.mitreTactic}
                </Badge>
              )}
              {handoff.iocRef && (
                <Badge
                  variant="outline"
                  className="max-w-full whitespace-normal break-all text-left font-mono text-[10px]"
                >
                  ioc: {handoff.iocRef}
                </Badge>
              )}
              {handoff.droppedUnsafeParamCount > 0 && (
                <Badge
                  variant="outline"
                  className="max-w-full whitespace-normal break-words text-left border-amber-500/40 bg-amber-500/10 text-amber-300 text-[10px]"
                >
                  Dropped {handoff.droppedUnsafeParamCount} disallowed URL param(s)
                </Badge>
              )}
            </div>
          </div>
          {handoff.returnTo && (
            <Link
              href={handoff.returnTo}
              className="inline-flex shrink-0 items-center gap-1 font-medium text-primary underline-offset-4 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Back to Source</span>
            </Link>
          )}
        </div>
      )}

      <LlmFoundationStatusPanel
        ragRetrievalStatus={ragRetrievalStatus}
        onStatusChange={(res) =>
          setProviderSnapshot(res?.supported && res.data ? res.data : null)
        }
      />

      <div className="grid gap-6 lg:grid-cols-12">
        <div className="min-w-0 lg:col-span-6">
          <RagContextPanel
            key={`rag-${scopeKey}`}
            initialQuery={seededQuery}
            initialDomain={hasHandoffContext ? handoff.domain : null}
            onAttachEvidenceRefs={(refs) => setAttachedEvidenceRefs(refs)}
            onRetrievalStatusChange={(nextStatus) => setRagRetrievalStatus(nextStatus)}
          />
        </div>
        <div className="min-w-0 lg:col-span-6">
          <LlmStructuredOutputPanel
            key={`llm-${scopeKey}`}
            providerSnapshot={providerSnapshot}
            attachedEvidenceRefs={attachedEvidenceRefs}
          />
        </div>
      </div>
    </div>
  )
}
