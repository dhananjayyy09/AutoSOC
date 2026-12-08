"use client"

import * as React from "react"
import Link from "next/link"
import { Clock, Database, RefreshCw } from "lucide-react"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { EmptyState } from "@/components/ui/empty-state"
import { ErrorState } from "@/components/ui/error-state"
import { LoadingState } from "@/components/ui/loading-state"
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table"
import type { ClassifiedApiError } from "@/hooks/error-classification"
import type { KnowledgeDiagnosticsState, KnowledgeStatusResult } from "@/types"

interface KnowledgeStatusFailure {
  classified: ClassifiedApiError
  httpStatus: number | null
}

interface KnowledgeStatusPanelProps {
  statusResult: KnowledgeStatusResult | null
  isLoading: boolean
  error: KnowledgeStatusFailure | null
  onRetry: () => void
}

function getDiagnosticStateBadgeClass(state: KnowledgeDiagnosticsState): string {
  switch (state) {
    case "healthy":
      return "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
    case "disabled":
    case "unconfigured":
      return "border-slate-500/40 bg-slate-500/10 text-slate-300"
    case "missing":
    case "mismatch":
    case "timeout":
      return "border-amber-500/40 bg-amber-500/10 text-amber-300"
    case "unavailable":
    default:
      return "border-red-500/40 bg-red-500/10 text-red-300"
  }
}

export function KnowledgeStatusPanel({
  statusResult,
  isLoading,
  error,
  onRetry,
}: KnowledgeStatusPanelProps) {
  const isPending = Boolean(!error && statusResult && !statusResult.supported)
  const overview = statusResult?.overview ?? null

  return (
    <Card aria-label="Knowledge store and Qdrant diagnostics">
      <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div className="space-y-1">
          <CardTitle className="flex flex-wrap items-center gap-2 text-base">
            <Database className="h-4 w-4 text-primary" aria-hidden="true" />
            <span>Vector Store &amp; Curated Knowledge Diagnostics</span>
            {isPending && (
              <Badge
                variant="outline"
                className="border-amber-500/40 bg-amber-500/10 text-[11px] text-amber-300"
              >
                Week 8 Endpoint Pending
              </Badge>
            )}
            {statusResult?.supported && overview && (
              <Badge
                variant="outline"
                className={`font-mono text-[11px] ${getDiagnosticStateBadgeClass(overview.state)}`}
              >
                State: {overview.state}
              </Badge>
            )}
          </CardTitle>
          <CardDescription>
            Read-only Qdrant collection health and embedding dimensions reported by{" "}
            <code>/api/v1/knowledge/status</code>. No vector writes, ingestion triggers, or LLM
            prompts are exposed here.
          </CardDescription>
        </div>

        <Button
          type="button"
          variant="outline"
          size="sm"
          onClick={onRetry}
          disabled={isLoading}
        >
          <RefreshCw
            className={isLoading ? "mr-1.5 h-3.5 w-3.5 animate-spin" : "mr-1.5 h-3.5 w-3.5"}
            aria-hidden="true"
          />
          Refresh Status
        </Button>
      </CardHeader>

      <CardContent className="space-y-4">
        {isLoading && !statusResult && !error && (
          <LoadingState
            text="Checking /api/v1/knowledge/status diagnostics..."
            className="h-[110px]"
          />
        )}

        {error && (
          <div className="space-y-2">
            <ErrorState
              title={
                error.httpStatus === 401
                  ? "Authentication required for knowledge store diagnostics"
                  : error.httpStatus === 403
                    ? "Access denied viewing knowledge store diagnostics"
                    : "Unable to load knowledge store diagnostics"
              }
              description={error.classified.userMessage}
              correlationId={error.classified.correlationId}
              onRetry={
                error.httpStatus === 401 || error.httpStatus === 403 || error.httpStatus === 429
                  ? undefined
                  : onRetry
              }
            />
            {(error.httpStatus === 401 ||
              error.httpStatus === 403 ||
              error.httpStatus === 429) && (
              <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                {error.httpStatus === 401 && (
                  <Link
                    href="/login"
                    className="inline-flex h-8 items-center rounded-md border border-input bg-background px-3 font-medium text-primary hover:bg-accent focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                  >
                    Sign In
                  </Link>
                )}
                {typeof error.classified.retryAfterSeconds === "number" && (
                  <Badge variant="outline" className="font-mono text-[10px] text-amber-300">
                    Retry-After: {error.classified.retryAfterSeconds}s
                  </Badge>
                )}
                <span>Automatic retries disabled for HTTP {error.httpStatus}.</span>
              </div>
            )}
          </div>
        )}

        {isPending && (
          <div
            role="status"
            aria-live="polite"
            className="flex items-start gap-2.5 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2.5 text-xs text-amber-200"
          >
            <Clock className="mt-0.5 h-4 w-4 shrink-0 text-amber-300" aria-hidden="true" />
            <div className="space-y-1">
              <p className="font-medium text-foreground">
                Knowledge Status Endpoint Not Mounted Yet (HTTP 404)
              </p>
              <p className="text-muted-foreground">
                <code>GET /api/v1/knowledge/status</code> is not mounted on the backend yet.
                Collection diagnostics remain disabled until DJ &amp; Pranjal complete Week 8 route
                mounting.
              </p>
            </div>
          </div>
        )}

        {!error && statusResult?.supported && !overview && (
          <EmptyState
            title="No knowledge store diagnostics returned"
            description="The backend responded without collection diagnostic details."
            className="h-[110px]"
          />
        )}

        {!error && statusResult?.supported && overview && (
          <div className="space-y-4 text-xs">
            <dl className="grid gap-3 rounded-md border bg-muted/20 p-3 sm:grid-cols-2 lg:grid-cols-4">
              <div>
                <dt className="text-muted-foreground">Diagnostic Code</dt>
                <dd className="mt-0.5 break-all font-mono font-medium text-foreground">
                  {overview.diagnostic_code}
                </dd>
              </div>
              <div>
                <dt className="text-muted-foreground">RAG Mode</dt>
                <dd className="mt-0.5 font-medium text-foreground">
                  {overview.rag_enabled === true
                    ? "Enabled"
                    : overview.rag_enabled === false
                      ? "Disabled"
                      : "Unknown"}
                </dd>
              </div>
              <div>
                <dt className="text-muted-foreground">Embedding Provider</dt>
                <dd className="mt-0.5 font-mono font-medium text-foreground">
                  {overview.embedding_provider ?? "Not supplied"}
                </dd>
              </div>
              <div>
                <dt className="text-muted-foreground">Checked At</dt>
                <dd className="mt-0.5 font-mono text-foreground">
                  {overview.checked_at ?? "Not supplied"}
                </dd>
              </div>
            </dl>

            <p className="rounded border bg-muted/15 px-3 py-2 text-muted-foreground">
              {overview.message}
            </p>

            {overview.collections.length === 0 ? (
              <EmptyState
                title="No Qdrant collections reported"
                description="No collection telemetry entries were supplied in overview.collections."
                className="h-[100px]"
              />
            ) : (
              <div className="overflow-x-auto">
                <Table aria-label="Knowledge store collections diagnostics">
                  <TableHeader>
                    <TableRow>
                      <TableHead>Collection</TableHead>
                      <TableHead>State</TableHead>
                      <TableHead>Exists</TableHead>
                      <TableHead>Expected Vector / Metric</TableHead>
                      <TableHead>Actual Vector / Metric</TableHead>
                      <TableHead>Points</TableHead>
                      <TableHead>Version</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {overview.collections.map((col) => (
                      <TableRow key={col.collection_name}>
                        <TableCell className="font-mono text-xs font-medium">
                          {col.collection_name}
                        </TableCell>
                        <TableCell>
                          <Badge
                            variant="outline"
                            className={`font-mono text-[10px] ${getDiagnosticStateBadgeClass(col.state)}`}
                          >
                            {col.state}
                          </Badge>
                        </TableCell>
                        <TableCell className="font-mono text-xs">
                          {col.exists === true ? "Yes" : col.exists === false ? "No" : "Unknown"}
                        </TableCell>
                        <TableCell className="font-mono text-xs">
                          {col.expected_vector_size} · {col.expected_distance}
                        </TableCell>
                        <TableCell className="font-mono text-xs">
                          {typeof col.actual_vector_size === "number"
                            ? col.actual_vector_size
                            : "—"}{" "}
                          · {col.actual_distance ?? "—"}
                        </TableCell>
                        <TableCell className="font-mono text-xs">
                          {typeof col.points_count === "number" ? col.points_count : "Not supplied"}
                        </TableCell>
                        <TableCell className="font-mono text-xs">
                          {col.collection_version ?? "Not supplied"}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
            )}
          </div>
        )}
      </CardContent>
    </Card>
  )
}
