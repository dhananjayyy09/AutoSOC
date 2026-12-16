"use client"

import * as React from "react"
import Link from "next/link"
import { usePathname } from "next/navigation"
import { 
  Shield, 
  LayoutDashboard, 
  FileInput,
  Radar,
  Bell, 
  ShieldAlert, 
  Search, 
  BrainCircuit,
  BookOpen,
  Cpu,
  Crosshair,
  Server,
  Activity,
  FileText,
  LogIn,
  LogOut,
  Settings
} from "lucide-react"
import { cn } from "@/lib/utils"
import { useAuth } from "@/features/auth"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"

const navigation = [
  { name: "Dashboard", href: "/dashboard", icon: LayoutDashboard },
  { name: "Event Ingestion", href: "/events", icon: FileInput },
  { name: "Detections", href: "/detections", icon: Radar },
  { name: "Alerts", href: "/alerts", icon: Bell },
  { name: "Incidents", href: "/incidents", icon: ShieldAlert },
  { name: "Investigations", href: "/investigations", icon: Search },
  { name: "Threat Intelligence", href: "/threat-intelligence", icon: BrainCircuit },
  { name: "Threat Hunting", href: "/threat-hunting", icon: Crosshair },
  { name: "MITRE ATT&CK", href: "/mitre", icon: Shield },
  { name: "Knowledge Base", href: "/knowledge", icon: BookOpen },
  { name: "AI Foundation", href: "/ai-foundation", icon: Cpu },
  { name: "Agents", href: "/agents", icon: Server },
  { name: "Audit Logs", href: "/audit", icon: FileText },
  { name: "Settings", href: "/settings", icon: Settings },
]

interface SidebarProps {
  className?: string
  onNavigate?: () => void
}

export function Sidebar({ className, onNavigate }: SidebarProps) {
  const pathname = usePathname()
  const { user, status, error, logout } = useAuth()
  const displayName = user?.username || user?.email || "Guest Session"
  const initials = (displayName.slice(0, 2) || "GS").toUpperCase()
  const roleLabel = user
    ? user.role.replace(/_/g, " ")
    : status === "unmounted"
      ? "Auth Not Mounted"
      : status === "checking"
        ? "Checking Session…"
        : status === "unauthenticated" && error
          ? "Session Expired"
          : "Unauthenticated"

  return (
    <div className={cn("flex h-full w-64 flex-col border-r bg-sidebar text-sidebar-foreground", className)}>
      <div className="flex h-16 items-center border-b px-6">
        <Link href="/" onClick={onNavigate} className="flex items-center gap-2 font-bold tracking-tight text-lg text-primary">
          <Activity className="h-6 w-6" />
          <span>AutoSOC</span>
        </Link>
      </div>
      <div className="flex-1 overflow-auto py-4">
        <nav aria-label="Sidebar navigation" className="grid gap-1 px-4">
          {navigation.map((item) => {
            const isActive = Boolean(
              pathname && (pathname === item.href || pathname.startsWith(`${item.href}/`))
            )
            return (
              <Link
                key={item.name}
                href={item.href}
                onClick={onNavigate}
                aria-current={isActive ? "page" : undefined}
                className={cn(
                  "flex items-center gap-3 rounded-md px-3 py-2 text-sm font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                  isActive 
                    ? "bg-primary/10 text-primary" 
                    : "text-muted-foreground hover:bg-sidebar-hover hover:text-foreground"
                )}
              >
                <item.icon className={cn("h-4 w-4", isActive ? "text-primary" : "text-muted-foreground")} />
                {item.name}
              </Link>
            )
          })}
        </nav>
      </div>
      <div className="border-t p-4">
        <div className="space-y-2 rounded-md px-2 py-2 text-sm text-muted-foreground">
          <div className="flex items-center gap-3">
            <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full bg-muted">
              <span className="text-xs font-bold text-foreground">{initials}</span>
            </div>
            <div className="flex min-w-0 flex-1 flex-col">
              <span className="truncate font-medium text-foreground">{displayName}</span>
              <span className="text-xs capitalize">{roleLabel}</span>
              {user?.tenant_id && (
                <span className="truncate font-mono text-[10px] text-muted-foreground">
                  tenant: {user.tenant_id}
                </span>
              )}
            </div>
            {user?.role === "read_only" && (
              <Badge variant="outline" className="text-[10px]">
                Read-Only
              </Badge>
            )}
          </div>
          <div className="flex items-center">
            {user ? (
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="w-full justify-start text-xs"
                onClick={() => void logout()}
                aria-label="Sign out"
              >
                <LogOut className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
                Sign Out
              </Button>
            ) : (
              <Link
                href="/login"
                onClick={onNavigate}
                className="inline-flex w-full items-center gap-1.5 rounded-md border border-border px-2.5 py-1.5 text-xs font-medium text-foreground hover:bg-sidebar-hover"
              >
                <LogIn className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Sign In</span>
              </Link>
            )}
          </div>
        </div>
      </div>
    </div>
  )
}
