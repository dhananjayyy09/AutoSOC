import * as React from "react"
import { CheckCircle2, Eye, HelpCircle, ShieldAlert, Slash } from "lucide-react"
import { Badge } from "@/components/ui/badge"
import { cn } from "@/lib/utils"
import type { DetectionLifecycleStatus, DetectionStatus, SeverityLevel } from "@/types"

interface DetectionStatusPresentation {
  label: string
  className: string
  Icon: React.ComponentType<{ className?: string }>
}

export const DAY29_LIFECYCLE_STATUSES: ReadonlyArray<DetectionLifecycleStatus> = [
  "open",
  "acknowledged",
  "closed",
  "false_positive",
]

export const ALLOWED_DETECTION_TRANSITIONS: Record<
  DetectionLifecycleStatus,
  ReadonlyArray<DetectionLifecycleStatus>
> = {
  open: ["acknowledged", "closed", "false_positive"],
  acknowledged: ["closed", "false_positive"],
  closed: [],
  false_positive: [],
}

export function getAllowedDetectionTransitions(
  currentStatus: DetectionStatus | string | null | undefined
): ReadonlyArray<DetectionLifecycleStatus> {
  const normalized = typeof currentStatus === "string" ? currentStatus.trim().toLowerCase() : ""
  if (normalized === "open") return ALLOWED_DETECTION_TRANSITIONS.open
  if (normalized === "acknowledged") return ALLOWED_DETECTION_TRANSITIONS.acknowledged
  return []
}

export function getDetectionStatusPresentation(
  status: DetectionStatus | string | null | undefined
): DetectionStatusPresentation {
  const normalized = typeof status === "string" ? status.trim().toLowerCase() : ""

  switch (normalized) {
    case "open":
      return {
        label: "Open",
        className: "border-amber-500/40 bg-amber-500/10 text-amber-300",
        Icon: ShieldAlert,
      }
    case "acknowledged":
      return {
        label: "Acknowledged",
        className: "border-blue-500/40 bg-blue-500/10 text-blue-300",
        Icon: Eye,
      }
    case "closed":
      return {
        label: "Closed",
        className: "border-emerald-500/40 bg-emerald-500/10 text-emerald-300",
        Icon: CheckCircle2,
      }
    case "false_positive":
      return {
        label: "False Positive",
        className: "border-slate-500/40 bg-slate-500/10 text-slate-300",
        Icon: Slash,
      }
    default:
      return {
        label: normalized ? `Unknown (${status})` : "Unknown",
        className: "border-muted-foreground/40 bg-muted/40 text-muted-foreground",
        Icon: HelpCircle,
      }
  }
}

export function mapDetectionSeverityLevel(severity: number | null | undefined): SeverityLevel | null {
  if (typeof severity !== "number" || !Number.isFinite(severity)) return null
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

export function formatDetectionUtcTimestamp(raw?: string | null): string {
  if (!raw || typeof raw !== "string" || !raw.trim()) return "—"
  const parsed = new Date(raw)
  if (Number.isNaN(parsed.getTime())) return raw.trim()
  return parsed.toISOString().replace("T", " ").replace(/\.\d{3}Z$/, " UTC")
}

export function isoToDatetimeLocalInput(iso?: string): string {
  if (!iso || typeof iso !== "string" || !iso.trim()) return ""
  const parsed = new Date(iso)
  if (Number.isNaN(parsed.getTime())) return ""
  const pad = (n: number) => String(n).padStart(2, "0")
  return `${parsed.getFullYear()}-${pad(parsed.getMonth() + 1)}-${pad(parsed.getDate())}T${pad(parsed.getHours())}:${pad(parsed.getMinutes())}`
}

export function parseDatetimeLocalToUtcIso(raw: string): string | null {
  const trimmed = raw.trim()
  if (!trimmed) return null
  const parsed = new Date(trimmed)
  return Number.isNaN(parsed.getTime()) ? null : parsed.toISOString()
}

export function DetectionStatusBadge({
  status,
  className,
}: {
  status: DetectionStatus | string | null | undefined
  className?: string
}) {
  const { label, className: toneClass, Icon } = getDetectionStatusPresentation(status)
  return (
    <Badge
      variant="outline"
      className={cn("inline-flex items-center gap-1.5 font-medium", toneClass, className)}
      aria-label={`Detection status: ${label}`}
    >
      <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
      <span>{label}</span>
    </Badge>
  )
}
