"use client"

import * as React from "react"
import Link from "next/link"
import { ArrowRight, ShieldCheck } from "lucide-react"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { AgentsRegistryPanel } from "./agents-registry-panel"

export function AgentsRegistryDashboard() {
  return (
    <div className="min-w-0 space-y-6">
      <AgentsRegistryPanel returnPath="/agents" />

      <Card aria-label="Multi-agent investigation handoff" className="min-w-0">
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <ShieldCheck className="h-4 w-4 shrink-0 text-primary" aria-hidden="true" />
            <span>Advisory Investigation Workflow</span>
          </CardTitle>
          <CardDescription className="text-xs">
            Specialist security agents execute strictly in read-only advisory mode and never
            authorize containment, isolation, or automated response actions.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <Link
            href="/investigations"
            className="inline-flex h-9 items-center gap-1.5 rounded-md border border-border bg-background px-3 text-xs font-medium text-foreground hover:bg-accent focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            <span>Open Multi-Agent Investigations</span>
            <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
          </Link>
        </CardContent>
      </Card>
    </div>
  )
}
