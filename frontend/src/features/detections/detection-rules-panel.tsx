"use client"

import * as React from "react"
import { BookOpen, RefreshCw } from "lucide-react"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import { SeverityBadge } from "@/components/ui/severity-badge"
import { LoadingState } from "@/components/ui/loading-state"
import { ErrorState } from "@/components/ui/error-state"
import { EmptyState } from "@/components/ui/empty-state"
import { mapDetectionSeverityLevel } from "./detection-status-badge"
import type { DetectionRuleSummary } from "@/types"

interface DetectionRulesPanelProps {
  rules: DetectionRuleSummary[]
  isLoading: boolean
  error: string | null
  errorCorrelationId?: string | null
  enabledOnly: boolean
  onToggleEnabledOnly: (nextVal: boolean) => void
  onRefresh: () => void
}

export function DetectionRulesPanel({
  rules,
  isLoading,
  error,
  errorCorrelationId = null,
  enabledOnly,
  onToggleEnabledOnly,
  onRefresh,
}: DetectionRulesPanelProps) {
  return (
    <Card>
      <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div className="space-y-1">
          <CardTitle className="flex items-center gap-2 text-lg">
            <BookOpen className="h-4 w-4 text-primary" aria-hidden="true" />
            Deterministic Rule Registry
          </CardTitle>
          <CardDescription>
            Registered backend rules returned by the detection engine registry.
          </CardDescription>
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-muted-foreground">
            <input
              type="checkbox"
              aria-label="Show enabled rules only"
              checked={enabledOnly}
              onChange={(e) => onToggleEnabledOnly(e.target.checked)}
              disabled={isLoading}
              className="h-4 w-4 rounded border border-input bg-background"
            />
            <span>Enabled only</span>
          </label>
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={onRefresh}
            disabled={isLoading}
            aria-label="Refresh detection rules"
          >
            <RefreshCw
              className={`mr-1.5 h-3.5 w-3.5 ${isLoading ? "animate-spin" : ""}`}
              aria-hidden="true"
            />
            Refresh
          </Button>
        </div>
      </CardHeader>
      <CardContent>
        {isLoading && rules.length === 0 && (
          <LoadingState text="Loading registered detection rules..." className="h-[180px]" />
        )}

        {!isLoading && error && (
          <ErrorState
            title="Unable to Load Rule Registry"
            description={error}
            correlationId={errorCorrelationId}
            onRetry={onRefresh}
            className="h-[180px]"
          />
        )}

        {!isLoading && !error && rules.length === 0 && (
          <EmptyState
            title="No detection rules registered"
            description="No deterministic detection rules matched the current registry filter."
            className="h-[180px]"
          />
        )}

        {!error && rules.length > 0 && (
          <ul aria-label="Registered deterministic detection rules" className="grid gap-3 md:grid-cols-2">
            {rules.map((rule) => {
              const sevLevel = mapDetectionSeverityLevel(rule.severity)
              return (
                <li
                  key={rule.rule_id}
                  className="space-y-2 rounded-md border bg-muted/20 p-3 text-xs"
                >
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="space-y-0.5">
                      <p className="text-sm font-semibold text-foreground">{rule.rule_name}</p>
                      <p className="font-mono text-[11px] text-muted-foreground">{rule.rule_id}</p>
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5">
                      {sevLevel ? (
                        <SeverityBadge level={sevLevel} />
                      ) : (
                        <Badge variant="outline">Severity {rule.severity}</Badge>
                      )}
                      <Badge variant="outline" className="font-mono text-[11px]">
                        {rule.rule_type}
                      </Badge>
                      <Badge
                        variant="outline"
                        className={
                          rule.enabled
                            ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                            : "border-muted-foreground/40 text-muted-foreground"
                        }
                      >
                        {rule.enabled ? "Enabled" : "Disabled"}
                      </Badge>
                    </div>
                  </div>
                  {rule.description && (
                    <p className="text-muted-foreground">{rule.description}</p>
                  )}
                  <div className="space-y-1 border-t pt-2">
                    {rule.matching_conditions && (
                      <p className="font-mono text-[11px] text-foreground/90">
                        Condition: {rule.matching_conditions}
                      </p>
                    )}
                    <div className="flex flex-wrap gap-3 text-[11px] text-muted-foreground">
                      <span>
                        Threshold: <strong className="text-foreground">{rule.threshold}</strong>
                      </span>
                      {typeof rule.window_seconds === "number" && (
                        <span>
                          Window: <strong className="text-foreground">{rule.window_seconds}s</strong>
                        </span>
                      )}
                      {rule.target_event_types.length > 0 && (
                        <span className="font-mono">
                          Targets: {rule.target_event_types.join(", ")}
                        </span>
                      )}
                    </div>
                  </div>
                </li>
              )
            })}
          </ul>
        )}
      </CardContent>
    </Card>
  )
}
