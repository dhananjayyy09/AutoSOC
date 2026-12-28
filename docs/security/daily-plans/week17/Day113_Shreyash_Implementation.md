# Day 113 — Existing Frontend Architecture & Agent Contract Audit (Shreyash)

- **Phase / Week:** Phase 5 — Multi-Agent System | Week 17 | Day 113
- **Branch:** `feature/shreyash/day113-116` (from verified `develop @ 12bb5aa32d05b81f087d9fd17c9fd2c6935e8a48`, reconciliation commit `131f519df453212b25a43bedde3671e69b148a3c`)
- **Status:** `COMPLETED`

---

## 1. Existing Frontend Architecture & Route Audit

| Audited Artifact | Current State on `develop @ 12bb5aa` | Phase 5 Integration Decision |
|---|---|---|
| `frontend/src/app/(dashboard)/investigations/page.tsx` | Phase 1 placeholder (`PageContainer` + `EmptyState` using `INVESTIGATIONS_CONFIG`) | Host minimal multi-agent investigation workflow (`MultiAgentInvestigationsDashboard`) inside existing `PageContainer` + `Suspense`, preserving route path and `INVESTIGATIONS_CONFIG` export |
| `frontend/src/app/(dashboard)/agents/page.tsx` | Phase 1 placeholder (`PageContainer` + `EmptyState`) | Host read-only registered agents & execution status view (`AgentsRegistryDashboard`) inside existing `PageContainer` |
| `frontend/src/features/investigations/index.ts` | Exports `Investigation`, `InvestigationStatus`, `INVESTIGATIONS_CONFIG` (asserted by `features.test.ts`) | Preserve existing exports intact; re-export new Phase 5 workflow components |
| `frontend/src/components/layout/sidebar.tsx` | Already links `/investigations` and `/agents`; enforces active-state and logout controls | Preserve verbatim — no dashboard redesign or route replacement |
| `frontend/src/app/(dashboard)/layout.tsx` & `protected-route-guard.tsx` | Wraps both `/investigations` and `/agents` in `AuthProvider` + `ProtectedRouteGuard` + `DashboardShell`; both routes are already in `ALLOWED_AUTH_REDIRECT_PATHS` | Extend `ENTITY_AND_HANDOFF_QUERY_KEYS` on Day 114 with `investigationid`, `investigation_id`, `agentid`, `agent_id` so explicit logout strips investigation IDs from `/login?next=...` |
| `frontend/src/lib/api.ts` | Centralized `ApiClient` with in-memory Bearer token, `AbortController` timeouts, `ApiError`, `401` session listener, `redactSensitiveText`, `sanitizeProviderDiagnosticMessage`, `hasUnsafeControlChars` | Reuse `ApiClient`, `ApiError`, and sanitizers via a clean modular `frontend/src/lib/agents-api.ts` re-exported from `@/lib/api` |
| `frontend/src/components/ui/*` | Reusable `Card`, `Badge`, `Button`, `EmptyState`, `ErrorState`, `LoadingState`, `StatusIndicator`, `Table` | Reuse directly to match existing dark SOC design system without visual redesign |
| `frontend/src/__tests__/day54-55-navigation-security-a11y.test.tsx` | Asserts `validateSafeInternalReturnPath("/agents") === null` | Keep `phase3-navigation.ts` allowlist untouched so all Phase 3 security tests remain green |

---

## 2. DJ & Pranjal Contract Coordination Record

### A. Pranjal Specialist Contract (`origin/feature/pranjal/day113-116 @ 6d29e02`, Read-Only Verified)
Aligned 1:1 with `docs/security/contracts/Phase5_Specialist_Agent_Coordination_Contract.md` and `backend/app/agents/specialists/contracts.py` (`PROPOSED_SHARED_CONTRACT_V1`):
- **6 Canonical Agent IDs -> Supported Task Types (1:1 locked):**
  - `agent.security.triage` -> `alert_triage` (`10s` default / `30s` ceiling)
  - `agent.security.threat_intel` -> `threat_intel_investigation` (`10s` / `30s`)
  - `agent.security.ioc` -> `ioc_investigation` (`5s` / `15s`)
  - `agent.security.log_analysis` -> `log_analysis` (`10s` / `30s`)
  - `agent.security.threat_hunting` -> `threat_hunting` (`15s` / `45s`)
  - `agent.security.mitre_context` -> `mitre_context_retrieval` (`5s` / `15s`)
- **Specialist Outcomes (`SpecialistOutcomeStatus`):** `completed | insufficient_evidence | unavailable | rejected | unsupported_task | timeout | error`
- **Evidence Sufficiency (`EvidenceSufficiencyStatus`):** `sufficient | partial | inconclusive | empty | unavailable`
- **Error Categories (`SpecialistErrorCategory`):** `unsupported_task | invalid_input | tenant_isolation_violation | unauthorized_action_requested | forged_ioc_reputation | invalid_mitre_identifier | unauthorized_evidence_reference | invalid_output | dependency_unavailable | timeout | internal_error`
- **Immutable Safety Locks:** `advisory_only: true`, `action_authorization_granted: false`.

### B. Unresolved DJ Backend Dependencies (Explicitly Recorded)
`feature/dj/day113-116` has not been pushed yet and `backend/app/api/v1/router.py` on `develop @ 12bb5aa` exposes no `/api/v1/agents*` or `/api/v1/investigations*` routes. The following contract items remain **`@provisional`** pending DJ's Phase 5 orchestrator API freeze:
1. Exact HTTP route paths (`GET /api/v1/agents`, `GET/POST /api/v1/investigations`, `GET /api/v1/investigations/{investigation_id}`).
2. Exact top-level envelope keys for registered agents list, investigation creation response, and investigation status polling/refresh response.
3. Exact HTTP status mapping for partial specialist failure (`200` with `status: "partial_failure"` vs `207`) and async vs sync submission (`200` vs `202`).
4. Pagination/limit bounds and recommended manual refresh vs bounded polling policy.
5. Backend RBAC role matrix (`analyst`, `senior_analyst`, `admin` allowed to submit; `read_only` -> `HTTP 403`).

---

## 3. Day 113 Deliverables Completed

- Added full Phase 5 TypeScript contracts to [`frontend/src/types/index.ts`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/types/index.ts):
  - `SpecialistAgentId`, `SpecialistTaskType`, `RegisteredAgentOperationalStatus`, `AgentExecutionLifecycleStatus`, `SpecialistOutcomeStatus`, `EvidenceSufficiencyStatus`, `SpecialistErrorCategory`, `SpecialistIocIntelligenceStatus`, `MultiAgentResultClassification`
  - `SpecialistErrorInfo`, `SpecialistUntrustedInputReport`, `SpecialistObservedEventRecord`, `SpecialistSuspectedBehaviorItem`, `SpecialistIocFindingRecord`, `SpecialistMitreContextRecord`, `SpecialistTaskResultRecord`
  - `RegisteredAgentSummary`, `AgentsRegistryFetchResult`, `PartialFailureSummary`, `MultiAgentInvestigationRecord`, `MultiAgentInvestigationTaskSubmission`, `MultiAgentInvestigationsListResult`, `MultiAgentInvestigationDetailResult`, `MultiAgentInvestigationSubmitResult`
- Verified `npx tsc --noEmit` exits cleanly (`0`) after type additions.
