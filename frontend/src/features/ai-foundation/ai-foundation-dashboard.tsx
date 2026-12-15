"use client"

import * as React from "react"
import { useAuth } from "@/features/auth"
import { LlmFoundationStatusPanel } from "./llm-foundation-status-panel"
import { RagContextPanel } from "./rag-context-panel"
import { LlmStructuredOutputPanel } from "./llm-structured-output-panel"
import type { LlmProviderStatusSnapshot } from "@/types"

export function AiFoundationDashboard() {
  const { user, status: authStatus } = useAuth()
  const scopeKey = `${authStatus}:${user?.user_id ?? "anon"}:${user?.tenant_id ?? "none"}`
  const [prevScopeKey, setPrevScopeKey] = React.useState(scopeKey)
  const [providerSnapshot, setProviderSnapshot] =
    React.useState<LlmProviderStatusSnapshot | null>(null)
  const [attachedEvidenceRefs, setAttachedEvidenceRefs] = React.useState<string[]>([])

  if (scopeKey !== prevScopeKey) {
    const hadAuthSession = prevScopeKey.startsWith("authenticated:")
    setPrevScopeKey(scopeKey)
    if (hadAuthSession) {
      setProviderSnapshot(null)
      setAttachedEvidenceRefs([])
    }
  }

  return (
    <div className="space-y-6">
      <LlmFoundationStatusPanel
        onStatusChange={(res) =>
          setProviderSnapshot(res?.supported && res.data ? res.data : null)
        }
      />

      <div className="grid gap-6 lg:grid-cols-12">
        <div className="min-w-0 lg:col-span-6">
          <RagContextPanel
            onAttachEvidenceRefs={(refs) => setAttachedEvidenceRefs(refs)}
          />
        </div>
        <div className="min-w-0 lg:col-span-6">
          <LlmStructuredOutputPanel
            providerSnapshot={providerSnapshot}
            attachedEvidenceRefs={attachedEvidenceRefs}
          />
        </div>
      </div>
    </div>
  )
}
