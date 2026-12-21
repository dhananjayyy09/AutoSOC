"use client"

import * as React from "react"
import Link from "next/link"
import { Bell, Menu, Search } from "lucide-react"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import { useAuth } from "@/features/auth"
import { MAX_SEARCH_LENGTH, hasUnsafeControlChars } from "@/lib/api"

interface TopNavProps {
  onOpenMobileMenu?: () => void
  mobileMenuOpen?: boolean
}

export function TopNav({ onOpenMobileMenu, mobileMenuOpen = false }: TopNavProps) {
  const { user } = useAuth()
  const [quickQuery, setQuickQuery] = React.useState("")

  const handleQuickSearch = (e: React.FormEvent<HTMLFormElement>) => {
    const trimmed = quickQuery.trim()
    if (!trimmed || hasUnsafeControlChars(trimmed)) {
      e.preventDefault()
    }
  }

  return (
    <header className="flex min-h-16 items-center justify-between gap-2 border-b bg-background px-3 py-2 sm:px-4 lg:px-6">
      <div className="flex min-w-0 flex-1 items-center gap-3 sm:gap-4">
        {onOpenMobileMenu && (
          <Button
            type="button"
            variant="ghost"
            size="icon"
            onClick={onOpenMobileMenu}
            className="shrink-0 lg:hidden"
            aria-label="Open navigation menu"
            aria-expanded={mobileMenuOpen}
            aria-controls="mobile-navigation-drawer"
          >
            <Menu className="h-5 w-5" aria-hidden="true" />
          </Button>
        )}
        <form
          action="/events"
          method="get"
          onSubmit={handleQuickSearch}
          className="relative hidden min-w-0 w-full max-w-md md:block"
        >
          <Search
            className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground"
            aria-hidden="true"
          />
          <input
            type="search"
            name="search"
            value={quickQuery}
            onChange={(e) => setQuickQuery(e.target.value.slice(0, MAX_SEARCH_LENGTH))}
            aria-label="Global quick search to event explorer"
            placeholder="Search events, hosts, domains, or IPs..."
            className="h-9 w-full rounded-md border border-input bg-background pl-9 pr-4 text-sm shadow-sm transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          />
        </form>
      </div>
      <div className="flex min-w-0 shrink-0 items-center gap-2 sm:gap-3">
        {user ? (
          <div className="inline-flex min-w-0 flex-wrap items-center justify-end gap-1.5">
            <Badge variant="outline" className="capitalize whitespace-nowrap">
              {user.role.replace(/_/g, " ")}
            </Badge>
            {user.tenant_id && (
              <Badge
                variant="outline"
                className="max-w-full whitespace-normal break-words text-left font-mono text-[11px] leading-tight text-muted-foreground lg:whitespace-nowrap"
                title={`tenant: ${user.tenant_id}`}
              >
                tenant: {user.tenant_id}
              </Badge>
            )}
          </div>
        ) : (
          <Link
            href="/login"
            className="text-xs font-medium text-muted-foreground hover:text-foreground"
          >
            Sign In
          </Link>
        )}
        <Link
          href="/alerts"
          aria-label="Open alerts queue"
          className="relative inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-md text-muted-foreground hover:bg-accent hover:text-accent-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
        >
          <Bell className="h-5 w-5" aria-hidden="true" />
          <span className="sr-only">Alerts notifications</span>
        </Link>
      </div>
    </header>
  )
}
