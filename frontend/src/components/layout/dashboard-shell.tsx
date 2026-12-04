"use client"

import * as React from "react"
import { usePathname } from "next/navigation"
import { X } from "lucide-react"
import { Sidebar } from "@/components/layout/sidebar"
import { TopNav } from "@/components/layout/top-nav"
import { Button } from "@/components/ui/button"

export function DashboardShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname()
  const [openForPathname, setOpenForPathname] = React.useState<string | null>(null)
  const mobileMenuOpen = openForPathname === pathname

  React.useEffect(() => {
    if (!mobileMenuOpen) return
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        setOpenForPathname(null)
      }
    }
    window.addEventListener("keydown", handleKeyDown)
    return () => window.removeEventListener("keydown", handleKeyDown)
  }, [mobileMenuOpen])

  return (
    <div className="relative flex h-screen w-full overflow-hidden bg-background">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-50 focus:rounded-md focus:bg-primary focus:px-3 focus:py-2 focus:text-sm focus:font-medium focus:text-primary-foreground focus:outline-none focus:ring-2 focus:ring-ring"
      >
        Skip to main content
      </a>

      <div className="hidden lg:flex lg:shrink-0">
        <Sidebar />
      </div>

      {mobileMenuOpen && (
        <div
          id="mobile-navigation-drawer"
          role="dialog"
          aria-modal="true"
          aria-label="Mobile navigation drawer"
          className="fixed inset-0 z-40 flex lg:hidden"
        >
          <div
            className="fixed inset-0 bg-background/80 backdrop-blur-sm"
            aria-hidden="true"
            onClick={() => setOpenForPathname(null)}
          />
          <div className="relative z-10 flex h-full w-64 max-w-[85vw] flex-col bg-sidebar shadow-xl">
            <div className="absolute right-2 top-3 z-20">
              <Button
                type="button"
                variant="ghost"
                size="icon"
                onClick={() => setOpenForPathname(null)}
                aria-label="Close navigation menu"
              >
                <X className="h-4 w-4" aria-hidden="true" />
              </Button>
            </div>
            <Sidebar className="w-full" onNavigate={() => setOpenForPathname(null)} />
          </div>
        </div>
      )}

      <div className="flex min-w-0 flex-1 flex-col overflow-hidden">
        <TopNav
          onOpenMobileMenu={() => setOpenForPathname(pathname)}
          mobileMenuOpen={mobileMenuOpen}
        />
        <main
          id="main-content"
          tabIndex={-1}
          className="min-w-0 flex-1 overflow-y-auto focus:outline-none"
        >
          {children}
        </main>
      </div>
    </div>
  )
}
