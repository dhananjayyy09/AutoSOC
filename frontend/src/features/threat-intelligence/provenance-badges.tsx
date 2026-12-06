"use client"

import * as React from "react"
import { Badge } from "@/components/ui/badge"

export type LifecycleStatusKind = "active" | "expired" | "revoked" | "deprecated" | "unknown"
export type TrustStatusKind = "trusted" | "untrusted" | "unknown"
export type OperationalEligibilityKind = "eligible" | "not_eligible" | "unknown"

export interface LifecyclePresentation {
  status: LifecycleStatusKind
  label: string
  ariaLabel: string
  className: string
  secondaryLabels: string[]
  expirationSummary: string
  revocationSummary: string
}

export interface TrustPresentation {
  status: TrustStatusKind
  primaryLabel: string
  ariaLabel: string
  className: string
  detailText: string
  includePassiveUntrustedChip: boolean
}

export interface OperationalEligibilityPresentation {
  status: OperationalEligibilityKind
  label: string
  ariaLabel: string
  className: string
  reason: string | null
}

/**
 * Resolves lifecycle status independently of trust classification (`is_untrusted_data`).
 * Never infers missing expiration, revocation, or deprecation flags as active/false.
 */
export function resolveLifecyclePresentation(input: {
  isExpired?: boolean | null
  revoked?: boolean | null
  deprecated?: boolean | null
  mode?: "ioc" | "mitre" | "knowledge"
}): LifecyclePresentation {
  const { isExpired, revoked, deprecated, mode = "knowledge" } = input

  const secondaryLabels: string[] = []
  if (revoked === true) {
    if (isExpired === true) secondaryLabels.push("Expired")
    if (deprecated === true) secondaryLabels.push("Deprecated")
  } else if (isExpired === true && deprecated === true) {
    secondaryLabels.push("Deprecated")
  }

  const expirationSummary =
    isExpired === true
      ? "Expired"
      : isExpired === false
        ? "Active (Not Expired)"
        : "Unknown (metadata absent)"

  const revocationSummary =
    revoked === true
      ? "Revoked"
      : revoked === false
        ? "Active (Not Revoked)"
        : "Unknown (metadata absent)"

  if (revoked === true) {
    return {
      status: "revoked",
      label: "Revoked",
      ariaLabel: "Lifecycle status: Revoked",
      className: "border-red-500/40 bg-red-500/10 text-red-300",
      secondaryLabels,
      expirationSummary,
      revocationSummary,
    }
  }

  if (isExpired === true) {
    return {
      status: "expired",
      label: "Expired",
      ariaLabel: "Lifecycle status: Expired",
      className: "border-amber-500/40 bg-amber-500/10 text-amber-300",
      secondaryLabels,
      expirationSummary,
      revocationSummary,
    }
  }

  if (deprecated === true) {
    return {
      status: "deprecated",
      label: "Deprecated",
      ariaLabel: "Lifecycle status: Deprecated",
      className: "border-amber-500/40 bg-amber-500/10 text-amber-300",
      secondaryLabels,
      expirationSummary,
      revocationSummary,
    }
  }

  const isExplicitlyActive =
    mode === "mitre"
      ? revoked === false && deprecated === false
      : isExpired === false && revoked === false

  if (isExplicitlyActive) {
    return {
      status: "active",
      label: "Active",
      ariaLabel: "Lifecycle status: Active",
      className: "border-emerald-500/40 bg-emerald-500/10 text-emerald-300",
      secondaryLabels,
      expirationSummary,
      revocationSummary,
    }
  }

  return {
    status: "unknown",
    label: "Lifecycle Status Unknown",
    ariaLabel: "Lifecycle status: Unknown (metadata absent)",
    className: "border-slate-500/40 bg-slate-500/10 text-slate-300",
    secondaryLabels,
    expirationSummary,
    revocationSummary,
  }
}

/**
 * Resolves trust classification (`is_untrusted_data`) separately from lifecycle status.
 * `is_untrusted_data === false` is displayed cleanly as Trusted Provenance and NEVER interpreted
 * as expired, invalid, or automatically operationally eligible.
 */
export function resolveTrustPresentation(
  isUntrustedData: boolean | null | undefined
): TrustPresentation {
  if (isUntrustedData === false) {
    return {
      status: "trusted",
      primaryLabel: "Trusted Provenance",
      ariaLabel: "Trust status: Trusted provenance (is_untrusted_data=false)",
      className: "border-sky-500/40 bg-sky-500/10 text-sky-300",
      detailText: "Trusted (is_untrusted_data=false)",
      includePassiveUntrustedChip: false,
    }
  }

  if (isUntrustedData === true) {
    return {
      status: "untrusted",
      primaryLabel: "Untrusted External Data",
      ariaLabel: "Trust status: Untrusted external data (is_untrusted_data=true)",
      className: "border-slate-500/40 bg-slate-500/10 text-slate-300",
      detailText: "Untrusted (is_untrusted_data=true)",
      includePassiveUntrustedChip: false,
    }
  }

  return {
    status: "unknown",
    primaryLabel: "Trust Status Unknown",
    ariaLabel: "Trust status: Unknown (treated passively as untrusted external data)",
    className: "border-slate-500/40 bg-slate-500/10 text-slate-300",
    detailText: "Unknown (metadata absent · rendered passively)",
    includePassiveUntrustedChip: true,
  }
}

/**
 * Resolves operational eligibility conservatively without ever inferring eligibility from
 * `is_untrusted_data === false`.
 */
export function resolveOperationalEligibilityPresentation(input: {
  isOperationalEligible?: boolean | null
  operationalStatusReason?: string | null
  isExpired?: boolean | null
  revoked?: boolean | null
  isUntrustedData?: boolean | null
}): OperationalEligibilityPresentation {
  const {
    isOperationalEligible,
    operationalStatusReason,
    isExpired,
    revoked,
    isUntrustedData,
  } = input

  if (revoked === true || isExpired === true || isUntrustedData === true) {
    return {
      status: "not_eligible",
      label: "Not Operationally Eligible",
      ariaLabel: "Operational eligibility: Not eligible due to lifecycle or trust state",
      className: "border-amber-500/40 bg-amber-500/10 text-amber-300",
      reason:
        operationalStatusReason ??
        (revoked === true
          ? "Record is revoked"
          : isExpired === true
            ? "Record is expired"
            : "Untrusted external record excluded from trusted operational intelligence"),
    }
  }

  if (isOperationalEligible === true) {
    if (isExpired === null || revoked === null || isUntrustedData === null) {
      return {
        status: "not_eligible",
        label: "Not Operationally Eligible",
        ariaLabel: "Operational eligibility: Not eligible due to incomplete lifecycle or trust metadata",
        className: "border-amber-500/40 bg-amber-500/10 text-amber-300",
        reason:
          operationalStatusReason ??
          "Missing or unverified lifecycle/trust metadata excludes entry from trusted operational intelligence",
      }
    }
    return {
      status: "eligible",
      label: "Operationally Eligible",
      ariaLabel: "Operational eligibility: Eligible",
      className: "border-emerald-500/40 bg-emerald-500/10 text-emerald-300",
      reason: operationalStatusReason ?? null,
    }
  }

  if (isOperationalEligible === false) {
    return {
      status: "not_eligible",
      label: "Not Operationally Eligible",
      ariaLabel: "Operational eligibility: Not eligible",
      className: "border-amber-500/40 bg-amber-500/10 text-amber-300",
      reason: operationalStatusReason ?? "Marked ineligible by backend policy",
    }
  }

  return {
    status: "unknown",
    label: "Eligibility Unknown",
    ariaLabel: "Operational eligibility: Unknown (metadata absent)",
    className: "border-slate-500/40 bg-slate-500/10 text-slate-300",
    reason: operationalStatusReason ?? null,
  }
}

export function ProvenanceLifecycleBadges({
  isExpired,
  revoked,
  deprecated,
  isUntrustedData,
  isOperationalEligible,
  operationalStatusReason,
  mode = "knowledge",
  showEligibility = false,
  compact = false,
}: {
  isExpired?: boolean | null
  revoked?: boolean | null
  deprecated?: boolean | null
  isUntrustedData?: boolean | null
  isOperationalEligible?: boolean | null
  operationalStatusReason?: string | null
  mode?: "ioc" | "mitre" | "knowledge"
  showEligibility?: boolean
  compact?: boolean
}) {
  const lifecycle = resolveLifecyclePresentation({
    isExpired,
    revoked,
    deprecated,
    mode,
  })
  const trust = resolveTrustPresentation(isUntrustedData)
  const eligibility = showEligibility
    ? resolveOperationalEligibilityPresentation({
        isOperationalEligible,
        operationalStatusReason,
        isExpired,
        revoked,
        isUntrustedData,
      })
    : null

  const sizeClass = compact ? "text-[10px]" : "text-[11px]"

  return (
    <div className="flex flex-wrap items-center gap-1.5">
      <Badge
        variant="outline"
        aria-label={lifecycle.ariaLabel}
        className={`font-mono ${sizeClass} ${lifecycle.className}`}
      >
        {lifecycle.label}
      </Badge>
      {lifecycle.secondaryLabels.map((sec) => (
        <Badge
          key={sec}
          variant="outline"
          aria-label={`Secondary lifecycle status: ${sec}`}
          className={`font-mono ${sizeClass} border-amber-500/40 bg-amber-500/10 text-amber-300`}
        >
          {sec}
        </Badge>
      ))}
      <Badge
        variant="outline"
        aria-label={trust.ariaLabel}
        className={`${sizeClass} ${trust.className}`}
      >
        {trust.primaryLabel}
      </Badge>
      {trust.includePassiveUntrustedChip && (
        <Badge
          variant="outline"
          aria-label="Passive rendering safeguard: Untrusted External Data"
          className={`${sizeClass} border-slate-500/40 bg-slate-500/10 text-slate-300`}
        >
          Untrusted External Data
        </Badge>
      )}
      {eligibility && (
        <Badge
          variant="outline"
          aria-label={eligibility.ariaLabel}
          className={`font-mono ${sizeClass} ${eligibility.className}`}
        >
          {eligibility.label}
        </Badge>
      )}
    </div>
  )
}
