"use client"

import * as React from "react"
import Link from "next/link"
import {
  BookOpen,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Cpu,
  FileCode2,
  Globe,
  Layers,
  Network,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from "lucide-react"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { SeverityBadge } from "@/components/ui/severity-badge"
import { LoadingState } from "@/components/ui/loading-state"
import { ErrorState } from "@/components/ui/error-state"
import { EmptyState } from "@/components/ui/empty-state"
import { NormalizationStatusBadge } from "./normalization-status-badge"
import { EnrichmentContextPanel } from "./enrichment-context-panel"
import {
  extractNormalizedIntegrityFlags,
  extractProcessAndIdentityMetadata,
  extractSourceNativeEntries,
  extractZeekConnectionDetails,
  extractZeekDnsDetails,
  isSensitiveSourceFieldKey,
} from "./envelope-utils"
import { hasActiveMetadataFlag, normalizeMitreTechniqueIdParam, redactSensitiveText } from "@/lib/api"
import {
  buildKnowledgeHref,
  buildMitreHref,
  buildThreatIntelHref,
  extractSafeIocDeepLinkTarget,
  type SafeIocDeepLinkTarget,
} from "@/navigation/phase3-navigation"
import type {
  IngestedEventRecord,
  NormalizedSecurityEvent,
  SeverityLevel,
  SourceNativeEntry,
} from "@/types"

interface NormalizedEventViewProps {
  rawEnvelope?: IngestedEventRecord | null
  normalizedEvent?: NormalizedSecurityEvent | null
  isLoading?: boolean
  error?: string | null
  errorCorrelationId?: string | null
  onRetry?: () => void
  onRetryEnrichment?: (eventId: string) => void
  isRetryingEnrichment?: boolean
  retryEnrichmentError?: string | null
}

function mapNumericSeverity(severity: number | null | undefined): SeverityLevel | null {
  if (typeof severity !== "number" || Number.isNaN(severity)) return null
  switch (severity) {
    case 1:
      return "INFO"
    case 2:
      return "LOW"
    case 3:
      return "MEDIUM"
    case 4:
      return "HIGH"
    case 5:
      return "CRITICAL"
    default:
      return null
  }
}

function formatEndpoint(ip?: string | null, port?: number | null): string {
  if (!ip && (port === null || port === undefined)) return "—"
  if (ip && port !== null && port !== undefined) return `${ip}:${port}`
  return ip ?? `:${port}`
}

function FieldRow({ label, value, mono = false }: { label: string; value?: string | number | null; mono?: boolean }) {
  const displayValue =
    typeof value === "string"
      ? value !== ""
        ? value
        : "—"
      : typeof value === "number" && Number.isFinite(value)
        ? String(value)
        : "—"
  return (
    <div className="space-y-0.5">
      <dt className="text-xs font-medium text-muted-foreground">{label}</dt>
      <dd className={mono ? "font-mono text-xs break-all text-foreground" : "text-xs text-foreground"}>
        {displayValue}
      </dd>
    </div>
  )
}

function formatZeekTraffic(bytes: number | null, packets: number | null): string | null {
  const parts: string[] = []
  if (bytes !== null) parts.push(`${bytes} bytes`)
  if (packets !== null) parts.push(`${packets} pkts`)
  return parts.length > 0 ? parts.join(" · ") : null
}

function formatCodeAndName(code: number | null, name: string | null): string | null {
  if (name && code !== null) return `${name} (${code})`
  if (name) return name
  if (code !== null) return String(code)
  return null
}

function readMetadataText(
  metadata: Record<string, unknown> | null | undefined,
  key: string
): string | null {
  if (!metadata || typeof metadata !== "object" || Array.isArray(metadata)) return null
  const val = metadata[key]
  if (typeof val === "string") {
    const trimmed = val.trim()
    return trimmed.length > 0 ? trimmed : null
  }
  if (typeof val === "number" && Number.isFinite(val)) {
    return String(val)
  }
  return null
}

const MAX_SOURCE_STRING_PREVIEW = 1200
const MAX_SOURCE_NESTED_DEPTH = 4

function safeFallbackSerialize(value: unknown): string {
  try {
    const serialized = JSON.stringify(value)
    return serialized ? redactSensitiveText(serialized) : "null"
  } catch {
    return "[unserializable]"
  }
}

function ExpandableSourceText({ text }: { text: string }) {
  const [showFull, setShowFull] = React.useState(false)
  const needsTruncate = text.length > MAX_SOURCE_STRING_PREVIEW
  const visible = needsTruncate && !showFull ? `${text.slice(0, MAX_SOURCE_STRING_PREVIEW)}…` : text

  if (!needsTruncate && text.length < 160 && !text.includes("\n")) {
    return <span className="font-mono text-xs break-all text-foreground">{text}</span>
  }

  return (
    <div className="space-y-1">
      <div className="max-h-36 overflow-y-auto rounded border bg-background/70 p-2 font-mono text-xs whitespace-pre-wrap break-all text-foreground">
        {visible}
      </div>
      {needsTruncate && (
        <Button
          type="button"
          variant="ghost"
          size="sm"
          onClick={() => setShowFull((prev) => !prev)}
          className="h-6 px-2 text-[11px]"
        >
          {showFull
            ? "Collapse long value"
            : `Show full value (${text.length.toLocaleString()} chars)`}
        </Button>
      )}
    </div>
  )
}

function SourceFieldValue({
  fieldKey,
  value,
  depth = 0,
}: {
  fieldKey: string
  value: unknown
  depth?: number
}) {
  if (isSensitiveSourceFieldKey(fieldKey)) {
    return <span className="font-mono text-xs text-muted-foreground">[REDACTED]</span>
  }

  if (value === null || value === undefined) {
    return <span className="font-mono text-xs text-muted-foreground">null</span>
  }
  if (typeof value === "boolean") {
    return <span className="font-mono text-xs text-foreground">{value ? "true" : "false"}</span>
  }
  if (typeof value === "number") {
    return (
      <span className="font-mono text-xs text-foreground">
        {Number.isFinite(value) ? String(value) : "null"}
      </span>
    )
  }
  if (typeof value === "string") {
    if (value === "") {
      return <span className="font-mono text-xs italic text-muted-foreground">(empty)</span>
    }
    return <ExpandableSourceText text={redactSensitiveText(value)} />
  }

  if (depth >= MAX_SOURCE_NESTED_DEPTH) {
    return <ExpandableSourceText text={safeFallbackSerialize(value)} />
  }

  if (Array.isArray(value)) {
    if (value.length === 0) {
      return <span className="font-mono text-xs text-muted-foreground">[]</span>
    }
    const allPrimitive = value.every(
      (item) =>
        item === null ||
        typeof item === "string" ||
        typeof item === "number" ||
        typeof item === "boolean"
    )
    if (allPrimitive) {
      return (
        <div className="flex flex-wrap gap-1.5">
          {value.map((item, idx) => (
            <Badge
              key={`${fieldKey}-${idx}`}
              variant="secondary"
              className="max-w-full font-mono text-xs whitespace-normal break-all"
            >
              {item === null
                ? "null"
                : typeof item === "string"
                  ? redactSensitiveText(item) || '""'
                  : String(item)}
            </Badge>
          ))}
        </div>
      )
    }
    return (
      <div className="space-y-1.5 border-l border-border/60 pl-3">
        {value.map((item, idx) => (
          <div key={`${fieldKey}-item-${idx}`} className="rounded border border-border/50 bg-background/40 p-2">
            <span className="mb-1 block font-mono text-[11px] text-muted-foreground">
              [{idx}]
            </span>
            <SourceFieldValue fieldKey={fieldKey} value={item} depth={depth + 1} />
          </div>
        ))}
      </div>
    )
  }

  if (typeof value === "object") {
    const record = value as Record<string, unknown>
    const keys = Object.keys(record)
    if (keys.length === 0) {
      return <span className="font-mono text-xs text-muted-foreground">{"{}"}</span>
    }
    return (
      <dl className="space-y-2 border-l border-border/60 pl-3">
        {keys.map((childKey) => (
          <div key={childKey} className="space-y-0.5 min-w-0">
            <dt className="font-mono text-[11px] font-medium break-all text-muted-foreground">
              {childKey}
            </dt>
            <dd className="min-w-0">
              <SourceFieldValue fieldKey={childKey} value={record[childKey]} depth={depth + 1} />
            </dd>
          </div>
        ))}
      </dl>
    )
  }

  return <span className="font-mono text-xs text-muted-foreground">—</span>
}

function SourceNativeMetadataSection({ entries }: { entries: SourceNativeEntry[] }) {
  const [isExpanded, setIsExpanded] = React.useState(true)
  const contentId = React.useId()

  if (entries.length === 0) {
    return null
  }

  return (
    <section
      aria-label="Source-native metadata"
      className="space-y-3 rounded-md border bg-muted/20 p-4"
    >
      <div className="flex flex-wrap items-center justify-between gap-2 border-b pb-2">
        <div className="flex flex-wrap items-center gap-2">
          <Terminal className="h-4 w-4 text-primary" aria-hidden="true" />
          <h3 className="text-sm font-semibold">Source-Native Fields</h3>
          <Badge variant="outline" className="font-mono text-xs">
            {entries.length} {entries.length === 1 ? "field" : "fields"}
          </Badge>
        </div>
        <Button
          type="button"
          variant="ghost"
          size="sm"
          aria-expanded={isExpanded}
          aria-controls={contentId}
          onClick={() => setIsExpanded((prev) => !prev)}
          className="h-7 px-2 text-xs"
        >
          {isExpanded ? (
            <>
              <ChevronDown className="mr-1 h-3.5 w-3.5" aria-hidden="true" />
              Collapse
            </>
          ) : (
            <>
              <ChevronRight className="mr-1 h-3.5 w-3.5" aria-hidden="true" />
              Expand
            </>
          )}
        </Button>
      </div>

      {isExpanded && (
        <div id={contentId} className="max-h-96 overflow-y-auto pr-1">
          <dl className="grid gap-3 sm:grid-cols-2">
            {entries.map((entry) => {
              const isWideValue =
                (typeof entry.value === "object" && entry.value !== null) ||
                (typeof entry.value === "string" && entry.value.length > 80)
              return (
                <div
                  key={entry.key}
                  className={isWideValue ? "sm:col-span-2 space-y-1 min-w-0" : "space-y-0.5 min-w-0"}
                >
                  <dt className="font-mono text-xs font-medium break-all text-muted-foreground">
                    {entry.key}
                  </dt>
                  <dd className="min-w-0">
                    <SourceFieldValue fieldKey={entry.key} value={entry.value} />
                  </dd>
                </div>
              )
            })}
          </dl>
        </div>
      )}
    </section>
  )
}

export function NormalizedEventView({
  rawEnvelope,
  normalizedEvent,
  isLoading = false,
  error = null,
  errorCorrelationId = null,
  onRetry,
  onRetryEnrichment,
  isRetryingEnrichment = false,
  retryEnrichmentError = null,
}: NormalizedEventViewProps) {
  if (!rawEnvelope && !normalizedEvent && !isLoading && !error) {
    return (
      <Card>
        <CardHeader>
          <CardTitle className="text-lg">Event Inspection & Normalization</CardTitle>
          <CardDescription>
            Compare raw ingestion evidence against normalized security event fields.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <EmptyState
            title="No event selected"
            description="Select an ingested event from Recent Ingestions to inspect its raw envelope and normalization status."
            className="h-[220px]"
          />
        </CardContent>
      </Card>
    )
  }

  const severityLevel = mapNumericSeverity(normalizedEvent?.severity)
  const effectiveStatus = normalizedEvent?.normalization_status ?? rawEnvelope?.status

  return (
    <Card>
      <CardHeader className="space-y-1">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <CardTitle className="text-lg">Event Inspection & Normalization</CardTitle>
          <div className="flex flex-wrap items-center gap-3">
            {rawEnvelope && (
              <div className="flex items-center gap-1.5">
                <span className="text-xs font-medium text-muted-foreground">Ingestion:</span>
                <Badge
                  variant="outline"
                  aria-label={`Ingestion status: ${typeof rawEnvelope.status === "string" && rawEnvelope.status.trim() ? rawEnvelope.status : "unknown"}`}
                >
                  {typeof rawEnvelope.status === "string" && rawEnvelope.status.trim()
                    ? rawEnvelope.status
                    : "unknown"}
                </Badge>
              </div>
            )}
            <div className="flex items-center gap-1.5">
              <span className="text-xs font-medium text-muted-foreground">Normalization:</span>
              <NormalizationStatusBadge
                status={effectiveStatus}
                warnings={normalizedEvent?.warnings}
                errors={normalizedEvent?.errors}
              />
            </div>
          </div>
        </div>
        <CardDescription>
          Raw ingestion evidence is kept separate from normalized schema fields.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-6">
        <div className="grid gap-6 lg:grid-cols-2">
          {/* Raw Ingestion Evidence */}
        <section aria-label="Raw ingestion envelope" className="min-w-0 space-y-3 rounded-md border bg-muted/20 p-4">
          <div className="flex items-center justify-between gap-2 border-b pb-2">
            <h3 className="flex items-center gap-2 text-sm font-semibold">
              <FileCode2 className="h-4 w-4 text-muted-foreground" aria-hidden="true" />
              Raw Ingestion Envelope
            </h3>
            {rawEnvelope?.possible_duplicate && (
              <Badge variant="outline" className="border-amber-500/40 text-amber-300">
                duplicate raw_hash
              </Badge>
            )}
          </div>

          {rawEnvelope ? (
            <div className="space-y-3">
              <dl className="grid gap-3 sm:grid-cols-2">
                <FieldRow label="Ingestion ID" value={rawEnvelope.ingestion_id} mono />
                <FieldRow label="Source Type" value={rawEnvelope.source_type ?? rawEnvelope.source} mono />
                <FieldRow label="Sensor ID" value={rawEnvelope.sensor_id} mono />
                <FieldRow
                  label="Received / Ingest Time"
                  value={rawEnvelope.received_at ?? rawEnvelope.ingest_time ?? rawEnvelope.timestamp}
                  mono
                />
                <FieldRow label="Raw Hash" value={rawEnvelope.raw_hash} mono />
                <FieldRow
                  label="Payload Size"
                  value={
                    typeof rawEnvelope.payload_size_bytes === "number"
                      ? `${rawEnvelope.payload_size_bytes} bytes`
                      : null
                  }
                />
              </dl>

              <div className="space-y-1">
                <p className="text-xs font-medium text-muted-foreground">Raw Payload Preview</p>
                <pre className="max-h-40 overflow-auto whitespace-pre-wrap break-all rounded-md border bg-background p-2.5 font-mono text-xs text-foreground">
                  {rawEnvelope.raw_payload_preview ?? "No raw payload preview returned."}
                </pre>
              </div>
            </div>
          ) : (
            <EmptyState
              title="No raw envelope attached"
              description="Raw envelope metadata was not included for this record."
              className="h-[180px]"
            />
          )}
        </section>

        {/* Normalized Security Event */}
        <section aria-label="Normalized security event" className="min-w-0 space-y-3 rounded-md border bg-muted/20 p-4">
          <div className="flex items-center justify-between gap-2 border-b pb-2">
            <h3 className="flex items-center gap-2 text-sm font-semibold">
              <Layers className="h-4 w-4 text-primary" aria-hidden="true" />
              Normalized Event Representation
            </h3>
            {severityLevel && <SeverityBadge level={severityLevel} />}
          </div>

          {isLoading && (
            <LoadingState text="Loading normalized event data..." className="h-[220px]" />
          )}

          {!isLoading && error && (
            <ErrorState
              title="Unable to Load Normalized Event"
              description={error}
              correlationId={errorCorrelationId}
              onRetry={onRetry}
              className="h-[220px]"
            />
          )}

          {!isLoading && !error && !normalizedEvent && (
            <EmptyState
              title="Normalized event not available yet"
              description="This event is persisted as a raw envelope. No normalized record was returned for this ingestion ID."
              className="h-[220px]"
            />
          )}

          {!isLoading && !error && normalizedEvent && (() => {
            const isDuplicate = hasActiveMetadataFlag(normalizedEvent.metadata, "possible_duplicate")
            const isRawTruncated = hasActiveMetadataFlag(normalizedEvent.metadata, "raw_truncated")
            const isTimestampFuture = hasActiveMetadataFlag(normalizedEvent.metadata, "timestamp_future")
            const isTimestampStale = hasActiveMetadataFlag(normalizedEvent.metadata, "timestamp_stale")
            const hasActiveMetaFlags =
              isDuplicate || isRawTruncated || isTimestampFuture || isTimestampStale

            return (
              <div className="space-y-3">
              {hasActiveMetaFlags && (
                <div
                  aria-label="Normalized event metadata flags"
                  className="flex flex-wrap items-center gap-1.5"
                >
                  {isDuplicate && (
                    <Badge
                      variant="outline"
                      aria-label="Normalized event metadata possible_duplicate"
                      className="border-amber-500/40 text-amber-300"
                    >
                      Duplicate
                    </Badge>
                  )}
                  {isRawTruncated && (
                    <Badge
                      variant="outline"
                      aria-label="Normalized event metadata raw_truncated"
                      className="border-amber-500/40 text-amber-300"
                    >
                      Raw Payload Truncated
                    </Badge>
                  )}
                  {isTimestampFuture && (
                    <Badge
                      variant="outline"
                      aria-label="Normalized event metadata timestamp_future"
                      className="border-amber-500/40 text-amber-300"
                    >
                      Future Timestamp
                    </Badge>
                  )}
                  {isTimestampStale && (
                    <Badge
                      variant="outline"
                      aria-label="Normalized event metadata timestamp_stale"
                      className="border-amber-500/40 text-amber-300"
                    >
                      Stale Timestamp
                    </Badge>
                  )}
                </div>
              )}
              {isRawTruncated && (
                <div
                  role="status"
                  className="rounded-md border border-amber-500/40 bg-amber-500/10 p-2.5 text-xs text-amber-200"
                >
                  Backend metadata indicates raw_truncated=true: stored raw telemetry exceeded the 65,536-byte (64 KiB) limit and may be truncated.
                </div>
              )}
              {(normalizedEvent.normalization_status === "failed" ||
                normalizedEvent.normalization_status === "unsupported" ||
                normalizedEvent.normalization_status === "rejected") && (
                <div
                  role="status"
                  className={
                    normalizedEvent.normalization_status === "unsupported"
                      ? "rounded-md border border-amber-500/40 bg-amber-500/10 p-2.5 text-xs text-amber-200"
                      : "rounded-md border border-red-500/40 bg-red-500/10 p-2.5 text-xs text-red-200"
                  }
                >
                  {normalizedEvent.normalization_status === "unsupported"
                    ? "Normalization is unsupported for this source or payload format. Unpopulated fields remain unset (—) without fabricated defaults."
                    : normalizedEvent.normalization_status === "rejected"
                      ? "This event payload was rejected during normalization. Unpopulated fields remain unset (—)."
                      : "Parsing or normalization failed for this event. Unpopulated fields remain unset (—) cleanly without fabricated values."}
                </div>
              )}
              <dl className="grid gap-3 sm:grid-cols-2">
              <FieldRow label="Event ID" value={normalizedEvent.event_id} mono />
              {!rawEnvelope && (
                <FieldRow label="Ingestion ID" value={normalizedEvent.ingestion_id} mono />
              )}
              <FieldRow label="Event Timestamp" value={normalizedEvent.timestamp} mono />
              <FieldRow label="Source Type" value={normalizedEvent.source} mono />
              <FieldRow label="Host / Sensor" value={normalizedEvent.host ?? normalizedEvent.sensor_id} mono />
              <FieldRow label="Event Category" value={normalizedEvent.event_category} />
              <FieldRow label="Event Type" value={normalizedEvent.event_type} mono />
              <FieldRow
                label="Source Address"
                value={formatEndpoint(normalizedEvent.source_ip, normalizedEvent.source_port)}
                mono
              />
              <FieldRow
                label="Destination Address"
                value={formatEndpoint(normalizedEvent.destination_ip, normalizedEvent.destination_port)}
                mono
              />
              <FieldRow label="Protocol" value={normalizedEvent.protocol} mono />
              <FieldRow label="User" value={normalizedEvent.user} mono />
              <FieldRow label="Process" value={normalizedEvent.process} mono />
              <FieldRow label="Domain" value={normalizedEvent.domain} mono />
              <div className="sm:col-span-2">
                <FieldRow label="File Hash" value={normalizedEvent.file_hash} mono />
              </div>
              {normalizedEvent.command_line && (
                <div className="sm:col-span-2 space-y-1">
                  <dt className="text-xs font-medium text-muted-foreground">Command Line</dt>
                  <dd>
                    <pre className="max-h-24 overflow-auto whitespace-pre-wrap break-all rounded-md border bg-background p-2 font-mono text-xs text-foreground">
                      {normalizedEvent.command_line}
                    </pre>
                  </dd>
                </div>
              )}
              </dl>
              </div>
            )
          })()}
        </section>
        </div>

        {!isLoading && !error && normalizedEvent && (() => {
          const zeekDetails = extractZeekConnectionDetails(normalizedEvent)
          const dnsDetails = extractZeekDnsDetails(normalizedEvent)
          const meta =
            normalizedEvent.metadata &&
            typeof normalizedEvent.metadata === "object" &&
            !Array.isArray(normalizedEvent.metadata)
              ? normalizedEvent.metadata
              : null
          const sourceEventId = readMetadataText(meta, "source_event_id")
          const pipelineVersion = readMetadataText(meta, "pipeline_version")
          const ingestTime = readMetadataText(meta, "ingest_time") ?? rawEnvelope?.ingest_time ?? null
          const provenanceSensorId = readMetadataText(meta, "sensor_id") ?? normalizedEvent.sensor_id ?? null
          const provenanceRawHash = readMetadataText(meta, "raw_hash") ?? rawEnvelope?.raw_hash ?? null
          const integrityFlags = extractNormalizedIntegrityFlags(meta)
          const processIdentity = extractProcessAndIdentityMetadata(meta)
          const sourceNativeEntries = extractSourceNativeEntries(meta)
          const hasProvenance = Boolean(
            zeekDetails || dnsDetails || sourceEventId || pipelineVersion || ingestTime || provenanceSensorId || provenanceRawHash
          )

          const dnsFlagBadges: string[] = []
          if (dnsDetails?.hasAnyQueryFlag) {
            if (dnsDetails.queryFlags.aa !== null) dnsFlagBadges.push(`AA=${dnsDetails.queryFlags.aa ? "T" : "F"}`)
            if (dnsDetails.queryFlags.tc !== null) dnsFlagBadges.push(`TC=${dnsDetails.queryFlags.tc ? "T" : "F"}`)
            if (dnsDetails.queryFlags.rd !== null) dnsFlagBadges.push(`RD=${dnsDetails.queryFlags.rd ? "T" : "F"}`)
            if (dnsDetails.queryFlags.ra !== null) dnsFlagBadges.push(`RA=${dnsDetails.queryFlags.ra ? "T" : "F"}`)
            if (dnsDetails.queryFlags.z !== null) dnsFlagBadges.push(`Z=${dnsDetails.queryFlags.z}`)
            if (dnsDetails.queryFlags.rejected !== null) dnsFlagBadges.push(`rejected=${dnsDetails.queryFlags.rejected ? "T" : "F"}`)
          }

          return (
            <>
              {dnsDetails && (
                <section
                  aria-label="Zeek DNS details"
                  className="space-y-3 rounded-md border bg-muted/20 p-4"
                >
                  <div className="flex items-center justify-between gap-2 border-b pb-2">
                    <h3 className="flex items-center gap-2 text-sm font-semibold">
                      <Globe className="h-4 w-4 text-primary" aria-hidden="true" />
                      Zeek DNS Query & Response Details
                    </h3>
                    {(dnsDetails.rcodeName || dnsDetails.rcode !== null) && (
                      <Badge variant="outline" className="font-mono text-xs">
                        {formatCodeAndName(dnsDetails.rcode, dnsDetails.rcodeName)}
                      </Badge>
                    )}
                  </div>
                  <dl className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                    <div className="sm:col-span-2">
                      <FieldRow label="DNS Query" value={dnsDetails.query} mono />
                    </div>
                    <FieldRow
                      label="Query Type"
                      value={formatCodeAndName(dnsDetails.qtype, dnsDetails.qtypeName)}
                      mono
                    />
                    <FieldRow
                      label="Query Class"
                      value={formatCodeAndName(dnsDetails.qclass, dnsDetails.qclassName)}
                      mono
                    />
                    <FieldRow
                      label="Response Code"
                      value={formatCodeAndName(dnsDetails.rcode, dnsDetails.rcodeName)}
                      mono
                    />
                    <FieldRow label="Transaction ID" value={dnsDetails.transId} mono />
                    <FieldRow label="Protocol" value={dnsDetails.protocol} mono />
                    <FieldRow label="Connection UID" value={dnsDetails.uid} mono />
                    <FieldRow
                      label="Origin (orig)"
                      value={formatEndpoint(dnsDetails.origIp, dnsDetails.origPort)}
                      mono
                    />
                    <FieldRow
                      label="Destination (resp)"
                      value={formatEndpoint(dnsDetails.respIp, dnsDetails.respPort)}
                      mono
                    />
                    <FieldRow
                      label="RTT"
                      value={dnsDetails.rttSeconds !== null ? `${dnsDetails.rttSeconds}s` : null}
                      mono
                    />
                    <FieldRow
                      label="TTLs"
                      value={
                        dnsDetails.ttls.length > 0
                          ? dnsDetails.ttls.map((ttl) => `${ttl}s`).join(", ")
                          : dnsDetails.hasTtlsField
                            ? "No TTL values returned (0)"
                            : null
                      }
                      mono
                    />
                    <div className="sm:col-span-2 lg:col-span-4 space-y-1">
                      <dt className="text-xs font-medium text-muted-foreground">Answers</dt>
                      <dd className="text-xs text-foreground">
                        {dnsDetails.answers.length > 0 ? (
                          <div className="flex flex-wrap gap-1.5">
                            {dnsDetails.answers.map((answer, idx) => (
                              <Badge
                                key={`${answer}-${idx}`}
                                variant="secondary"
                                className="font-mono text-xs break-all"
                              >
                                {answer}
                              </Badge>
                            ))}
                          </div>
                        ) : dnsDetails.hasAnswersField ? (
                          <span className="text-muted-foreground">
                            No answer records returned (0)
                          </span>
                        ) : (
                          <span>—</span>
                        )}
                      </dd>
                    </div>
                    {dnsFlagBadges.length > 0 && (
                      <div className="sm:col-span-2 lg:col-span-4 space-y-1">
                        <dt className="text-xs font-medium text-muted-foreground">Query Flags</dt>
                        <dd className="flex flex-wrap gap-1.5">
                          {dnsFlagBadges.map((flagText) => (
                            <Badge
                              key={flagText}
                              variant="outline"
                              className="font-mono text-xs"
                            >
                              {flagText}
                            </Badge>
                          ))}
                        </dd>
                      </div>
                    )}
                  </dl>
                </section>
              )}

              {zeekDetails && (
                <section
                  aria-label="Zeek network connection details"
                  className="space-y-3 rounded-md border bg-muted/20 p-4"
                >
                  <div className="flex items-center justify-between gap-2 border-b pb-2">
                    <h3 className="flex items-center gap-2 text-sm font-semibold">
                      <Network className="h-4 w-4 text-primary" aria-hidden="true" />
                      Zeek Network Connection Details
                    </h3>
                    {zeekDetails.connState && (
                      <Badge variant="outline" className="font-mono text-xs">
                        {zeekDetails.connState}
                      </Badge>
                    )}
                  </div>
                  <dl className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                    <FieldRow label="Connection UID" value={zeekDetails.uid} mono />
                    <FieldRow label="Protocol" value={zeekDetails.protocol} mono />
                    <FieldRow label="Service" value={zeekDetails.service} mono />
                    <FieldRow label="Connection State" value={zeekDetails.connState} mono />
                    <FieldRow
                      label="Duration"
                      value={zeekDetails.durationSeconds !== null ? `${zeekDetails.durationSeconds}s` : null}
                      mono
                    />
                    <FieldRow
                      label="Origin (orig)"
                      value={formatEndpoint(zeekDetails.origIp, zeekDetails.origPort)}
                      mono
                    />
                    <FieldRow
                      label="Destination (resp)"
                      value={formatEndpoint(zeekDetails.respIp, zeekDetails.respPort)}
                      mono
                    />
                    <FieldRow
                      label="Origin Volume"
                      value={formatZeekTraffic(zeekDetails.origBytes, zeekDetails.origPkts)}
                      mono
                    />
                    <FieldRow
                      label="Destination Volume"
                      value={formatZeekTraffic(zeekDetails.respBytes, zeekDetails.respPkts)}
                      mono
                    />
                  </dl>
                </section>
              )}

              {integrityFlags.length > 0 && (
                <section
                  aria-label="Validation and integrity flags"
                  className="space-y-3 rounded-md border bg-muted/20 p-4"
                >
                  <div className="flex items-center gap-2 border-b pb-2">
                    <ShieldAlert className="h-4 w-4 text-primary" aria-hidden="true" />
                    <h3 className="text-sm font-semibold">Validation & Integrity Flags</h3>
                  </div>
                  <dl className="grid gap-3 sm:grid-cols-2">
                    {integrityFlags.map((item) => (
                      <div
                        key={item.flag}
                        className="flex flex-col gap-1 rounded border border-border/60 bg-background/50 p-2.5"
                      >
                        <dt className="flex items-center justify-between gap-2 text-xs font-medium text-muted-foreground">
                          <span>{item.label}</span>
                          {item.active ? (
                            <Badge
                              variant="outline"
                              className="border-amber-500/40 text-amber-300"
                            >
                              Active Warning
                            </Badge>
                          ) : (
                            <Badge
                              variant="outline"
                              className="border-border text-muted-foreground"
                            >
                              <CheckCircle2 className="mr-1 h-3 w-3" aria-hidden="true" />
                              Clear (false)
                            </Badge>
                          )}
                        </dt>
                        <dd className="space-y-0.5 text-xs text-foreground">
                          <span className="block font-mono text-[11px] text-muted-foreground">
                            metadata.{item.flag} = {item.active ? "true" : "false"}
                          </span>
                          <span className="block">{item.description}</span>
                        </dd>
                      </div>
                    ))}
                  </dl>
                </section>
              )}

              {processIdentity && (
                <section
                  aria-label="Process and identity metadata"
                  className="space-y-3 rounded-md border bg-muted/20 p-4"
                >
                  <div className="flex items-center gap-2 border-b pb-2">
                    <Cpu className="h-4 w-4 text-primary" aria-hidden="true" />
                    <h3 className="text-sm font-semibold">Process & Identity Metadata</h3>
                  </div>
                  <dl className="grid gap-3 sm:grid-cols-2">
                    {processIdentity.pid !== null && (
                      <FieldRow label="Process ID (PID)" value={processIdentity.pid} mono />
                    )}
                    {processIdentity.parentPid !== null && (
                      <FieldRow label="Parent Process ID (PPID)" value={processIdentity.parentPid} mono />
                    )}
                    {processIdentity.parentProcess !== null && (
                      <FieldRow label="Parent Process" value={processIdentity.parentProcess} mono />
                    )}
                    {processIdentity.userDomain !== null && (
                      <FieldRow label="User Domain" value={processIdentity.userDomain} mono />
                    )}
                    {processIdentity.processPath !== null && (
                      <div className="sm:col-span-2">
                        <FieldRow label="Process Path" value={processIdentity.processPath} mono />
                      </div>
                    )}
                    {processIdentity.hashes.length > 0 && (
                      <div className="sm:col-span-2 space-y-1">
                        <dt className="text-xs font-medium text-muted-foreground">Hashes</dt>
                        <dd className="flex flex-wrap gap-1.5">
                          {processIdentity.hashes.map((entry) => (
                            <Badge
                              key={entry.algorithm}
                              variant="secondary"
                              className="max-w-full font-mono text-xs whitespace-normal break-all"
                            >
                              {entry.algorithm}: {entry.digest}
                            </Badge>
                          ))}
                        </dd>
                      </div>
                    )}
                    {processIdentity.tags.length > 0 && (
                      <div className="sm:col-span-2 space-y-1">
                        <dt className="text-xs font-medium text-muted-foreground">Metadata Tags</dt>
                        <dd className="flex flex-wrap gap-1.5">
                          {processIdentity.tags.map((tag, idx) => (
                            <Badge
                              key={`${tag}-${idx}`}
                              variant="outline"
                              className="max-w-full font-mono text-xs whitespace-normal break-all"
                            >
                              {tag}
                            </Badge>
                          ))}
                        </dd>
                      </div>
                    )}
                  </dl>
                </section>
              )}

              <SourceNativeMetadataSection entries={sourceNativeEntries} />

              {hasProvenance && (
                <section
                  aria-label="Normalization provenance"
                  className="space-y-3 rounded-md border bg-muted/20 p-4"
                >
                  <div className="flex items-center gap-2 border-b pb-2">
                    <ShieldCheck className="h-4 w-4 text-primary" aria-hidden="true" />
                    <h3 className="text-sm font-semibold">Normalization Provenance</h3>
                  </div>
                  <dl className="grid gap-3 sm:grid-cols-2">
                    <FieldRow label="Source Event ID" value={sourceEventId} mono />
                    <FieldRow label="Pipeline Version" value={pipelineVersion} mono />
                    <FieldRow label="Provenance Sensor ID" value={provenanceSensorId} mono />
                    <FieldRow label="Ingest Timestamp" value={ingestTime} mono />
                    <div className="sm:col-span-2">
                      <FieldRow label="Provenance Raw Hash" value={provenanceRawHash} mono />
                    </div>
                  </dl>
                </section>
              )}

              {(() => {
                const iocTargets: SafeIocDeepLinkTarget[] = []
                const seenIocs = new Set<string>()
                const candidates = [
                  normalizedEvent.source_ip,
                  normalizedEvent.destination_ip,
                  dnsDetails?.query ?? null,
                  ...(processIdentity?.hashes.map((entry) => entry.digest) ?? []),
                ]
                for (const val of candidates) {
                  const safe = extractSafeIocDeepLinkTarget(val)
                  if (safe && !seenIocs.has(safe.search)) {
                    seenIocs.add(safe.search)
                    iocTargets.push(safe)
                  }
                }
                const metaMitre = Array.isArray(normalizedEvent.metadata?.mitre_techniques)
                  ? (normalizedEvent.metadata.mitre_techniques as unknown[])
                      .map((entry) =>
                        typeof entry === "string" ? normalizeMitreTechniqueIdParam(entry) : null
                      )
                      .filter((entry): entry is string => entry !== null)
                  : []
                if (iocTargets.length === 0 && metaMitre.length === 0) return null
                const eventReturnTo = normalizedEvent.event_id
                  ? `/events?search=${encodeURIComponent(normalizedEvent.event_id)}`
                  : "/events"

                return (
                  <section
                    aria-label="Phase 3 threat intelligence and MITRE lookups"
                    className="space-y-2 rounded-md border bg-muted/20 p-4"
                  >
                    <h3 className="text-sm font-semibold">Phase 3 Knowledge &amp; TI Pivots</h3>
                    <div className="flex flex-wrap items-center gap-2 text-xs">
                      {iocTargets.slice(0, 6).map((ioc) => (
                        <Link
                          key={`ev-ti-${ioc.search}`}
                          href={buildThreatIntelHref({
                            search: ioc.search,
                            iocType: ioc.iocType,
                            returnTo: eventReturnTo,
                          })}
                          className="rounded border border-border bg-background px-2 py-0.5 font-mono text-[11px] text-primary hover:bg-muted focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                        >
                          TI Lookup: {ioc.search}
                        </Link>
                      ))}
                      {metaMitre.map((techId) => (
                        <Link
                          key={`ev-mitre-${techId}`}
                          href={buildMitreHref({
                            techniqueId: techId,
                            returnTo: eventReturnTo,
                          })}
                          className="inline-flex items-center gap-1 rounded border border-primary/40 bg-primary/10 px-2 py-0.5 font-mono text-[11px] text-primary hover:bg-primary/20 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                        >
                          <Shield className="h-3 w-3" aria-hidden="true" />
                          <span>MITRE {techId}</span>
                        </Link>
                      ))}
                      {(iocTargets[0] || metaMitre[0]) && (
                        <Link
                          href={buildKnowledgeHref({
                            iocRef: iocTargets[0]?.search ?? null,
                            mitreTechnique: metaMitre[0] ?? null,
                            returnTo: eventReturnTo,
                          })}
                          className="inline-flex items-center gap-1 font-medium text-primary underline-offset-4 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                        >
                          <BookOpen className="h-3.5 w-3.5" aria-hidden="true" />
                          <span>Related Knowledge Docs</span>
                        </Link>
                      )}
                    </div>
                  </section>
                )
              })()}
            </>
          )
        })()}

        {!isLoading && !error && normalizedEvent && (
          <EnrichmentContextPanel
            enrichment={normalizedEvent.enrichment}
            enrichmentStatus={normalizedEvent.enrichment_status}
            onRetryEnrichment={
              onRetryEnrichment && normalizedEvent.event_id
                ? () => onRetryEnrichment(normalizedEvent.event_id!)
                : undefined
            }
            isRetryingEnrichment={isRetryingEnrichment}
            retryEnrichmentError={retryEnrichmentError}
          />
        )}
      </CardContent>
    </Card>
  )
}
