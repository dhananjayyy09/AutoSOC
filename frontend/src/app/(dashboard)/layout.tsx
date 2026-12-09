import * as React from "react"
import { AuthProvider, ProtectedRouteGuard } from "@/features/auth"
import { DashboardShell } from "@/components/layout/dashboard-shell"
import { LoadingState } from "@/components/ui/loading-state"

export default function DashboardLayout({
  children,
}: {
  children: React.ReactNode
}) {
  return (
    <AuthProvider>
      <React.Suspense
        fallback={
          <div className="flex min-h-screen items-center justify-center bg-background p-6">
            <LoadingState
              text="Verifying operator session…"
              className="max-w-md"
            />
          </div>
        }
      >
        <ProtectedRouteGuard>
          <DashboardShell>{children}</DashboardShell>
        </ProtectedRouteGuard>
      </React.Suspense>
    </AuthProvider>
  )
}
