import * as React from "react"
import { CheckCircle2, Eye, HelpCircle, ShieldAlert, Slash } from "lucide-react"
import { Badge } from "@/components/ui/badge"
import { cn } from "@/lib/utils"
import type { AlertStatus, SeverityLevel } from "@/types"

export interface AlertStatusPresentation {
  label: string
  className: string
  Icon: React.ComponentType<{ className?: string }>
}

export function getAlertStatusPresentation(
  status: AlertStatus | string | null | undefined
): AlertStatusPresentation {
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
        label: normalized ? `Unknown (${normalized})` : "Unknown",
        className: "border-muted-foreground/40 bg-muted/40 text-muted-foreground",
        Icon: HelpCircle,
      }
  }
}

export function mapAlertSeverityToLevel(severity: number | null | undefined): SeverityLevel | null {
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

export function formatAlertUtcTimestamp(raw?: string | null): string {
  if (!raw || typeof raw !== "string" || !raw.trim()) return "—"
  const parsed = new Date(raw)
  if (Number.isNaN(parsed.getTime())) return raw.trim()
  return parsed.toISOString().replace("T", " ").replace(/\.\d{3}Z$/, " UTC")
}

export function AlertStatusBadge({
  status,
  className,
}: {
  status: AlertStatus | string | null | undefined
  className?: string
}) {
  const { label, className: badgeClasses, Icon } = getAlertStatusPresentation(status)
  return (
    <Badge
      variant="outline"
      className={cn("inline-flex items-center gap-1 font-medium whitespace-nowrap", badgeClasses, className)}
      aria-label={`Alert status: ${label}`}
    >
      <Icon className="h-3 w-3" aria-hidden="true" />
      <span>{label}</span>
    </Badge>
  )
}
