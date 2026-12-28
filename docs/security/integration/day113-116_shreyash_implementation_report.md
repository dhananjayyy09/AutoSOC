# AutoSOC Phase 5 — Shreyash Implementation Report (Days 113–116)
## Week 17 · Multi-Agent Frontend Integration

- **Project:** AutoSOC — An Explainable Multi-Agent AI Platform for Autonomous Security Operations and Threat Hunting
- **Phase / Week / Project Days:** Phase 5 — Multi-Agent System | **Week 17** | **Days 113–116** *(Immutable 36-week / 11-phase roadmap preserved; Phase 6 explainability and Days 117–118 are NOT started)*
- **Owner / Role:** **Shreyash** *(Frontend Engineering, API Integration, Workflow Presentation, Accessibility, Security & Browser QA)*
- **Feature Branch:** `feature/shreyash/day113-116`
- **Verified Phase 4 Baseline:** `develop` / `origin/develop @ 12bb5aa32d05b81f087d9fd17c9fd2c6935e8a48` (`merge: integrate Day 110-112 into develop`), incorporating starting baseline `40ac4c5`, developer merges `eb1e378` (DJ), `70860e4` (Pranjal), `ac61365` (Shreyash), and **final central reconciliation commit `131f519df453212b25a43bedde3671e69b148a3c`** (`test(integration): reconcile AutoSOC Phase 4 Days 110-112`, decision `ACCEPTED_WITH_DOCUMENTED_LIMITATIONS`)
- **Weekly Plan & Daily Reports:**
  - [`docs/security/weekly-plans/Week17_Shreyash_Daily_Plan.md`](file:///c:/Users/ACER/Downloads/AutoSoc/docs/security/weekly-plans/Week17_Shreyash_Daily_Plan.md)
  - [`docs/security/daily-plans/week17/Day113_Shreyash_Implementation.md`](file:///c:/Users/ACER/Downloads/AutoSoc/docs/security/daily-plans/week17/Day113_Shreyash_Implementation.md)
  - [`docs/security/daily-plans/week17/Day114_Shreyash_Implementation.md`](file:///c:/Users/ACER/Downloads/AutoSoc/docs/security/daily-plans/week17/Day114_Shreyash_Implementation.md)
  - [`docs/security/daily-plans/week17/Day115_Shreyash_Implementation.md`](file:///c:/Users/ACER/Downloads/AutoSoc/docs/security/daily-plans/week17/Day115_Shreyash_Implementation.md)
  - [`docs/security/daily-plans/week17/Day116_Shreyash_Implementation.md`](file:///c:/Users/ACER/Downloads/AutoSoc/docs/security/daily-plans/week17/Day116_Shreyash_Implementation.md)
- **Final Status:** **`SHREYASH_COMPLETE_WITH_DOCUMENTED_BACKEND_DEPENDENCIES`**

---

## 1. Scope Completed

### Day 113 — Frontend Architecture Audit & Typed Phase 5 Contracts (`ac705c0`)
- Verified the accepted Phase 4 baseline (`develop @ 12bb5aa`, reconciliation commit `131f519`) and inspected Pranjal's pushed `origin/feature/pranjal/day113-116 @ 6d29e02` coordination contract (`docs/security/contracts/Phase5_Specialist_Agent_Coordination_Contract.md` and `backend/app/agents/specialists/contracts.py`, read-only).
- Audited `/investigations`, `/agents`, sidebar navigation, `AuthProvider`, `ProtectedRouteGuard`, `ApiClient`, reusable UI components, and existing route/security tests (`features.test.ts`, `day54-55-navigation-security-a11y.test.tsx`).
- Added strictly typed Phase 5 DTOs in `frontend/src/types/index.ts` covering canonical specialist identifiers (`SpecialistAgentId`), task types (`SpecialistTaskType`), execution lifecycle statuses (`AgentExecutionLifecycleStatus`), specialist outcome statuses (`SpecialistOutcomeStatus`), evidence sufficiency (`EvidenceSufficiencyStatus`), error categories (`SpecialistErrorCategory`), partial failure summaries (`PartialFailureSummary`), and validated finding records (`SpecialistObservedEventRecord`, `SpecialistSuspectedBehaviorItem`, `SpecialistIocFindingRecord`, `SpecialistMitreContextRecord`).

### Day 114 — Typed Multi-Agent API Client & Fail-Closed Normalization (`44b59c1`, `f39d63f`)
- Implemented [`frontend/src/lib/agents-api.ts`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/lib/agents-api.ts) with a clean one-way dependency on `ApiClient`/`ApiError`/sanitizers in `frontend/src/lib/api.ts`:
  - Configurable `@provisional` endpoints (`GET /api/v1/agents`, `GET/POST /api/v1/investigations`, `GET /api/v1/investigations/{id}`) returning `{ supported: false, httpStatus: 404 | 501 }` honestly when unmounted.
  - Strict client-side submission validator (`validateInvestigationTaskSubmission`) enforcing canonical 6-agent IDs, 1:1 agent-to-task matching, canonical evidence reference syntax, credential rejection, forbidden-key rejection, and high-impact containment/SOAR directive blocking.
  - Strict fail-closed normalizers rejecting `action_authorization_granted=true`, `advisory_only=false`, forbidden keys, and malformed responses while scrubbing credentials, stack traces, and internal service URLs.
  - Distinct classification of `401` (session expiry vs unauthenticated), `403` (RBAC denial without clearing session), `404`/`501` (unmounted), `422` (non-retryable validation/security rejection), `503` (retryable unavailable), and `504` (retryable timeout).
- Hardened `protected-route-guard.tsx` to strip `investigationid`, `investigation_id`, `agentid`, and `agent_id` query parameters on explicit Sign Out.
- Added contract and normalization suite `day113-114-agent-contracts-and-api.test.ts`.

### Day 115 — Agent Execution Status & Multi-Agent Investigation Results UI (`4267e03`)
- Built [`AgentsRegistryPanel`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/features/agents/agents-registry-panel.tsx) and [`AgentsRegistryDashboard`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/features/agents/agents-dashboard.tsx) mounted on existing `/agents`, rendering backend-reported registered agents strictly when returned and honest `HTTP 404` pending notices when unmounted.
- Built [`MultiAgentInvestigationsDashboard`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/features/investigations/multi-agent-investigations-dashboard.tsx) mounted on existing `/investigations` (preserving `INVESTIGATIONS_CONFIG` and route structure):
  - Gates task submission strictly on verified backend availability (`supported === true`) and authorized role (`analyst`, `senior_analyst`, `admin`; `read_only` restricted).
  - Displays execution lifecycle progress (`pending`, `running`, `completed`, `partial_failure`, `failed`, `unavailable`, `timeout`, `cancelled`) with manual refresh and `AbortController` request cancellation.
  - Explicitly distinguishes **No Result Recorded**, **Empty Investigation Result**, **Unavailable Agent**, **Failed Execution**, and **Partially Completed Investigation**.
  - Renders validated specialist findings without fabricating missing fields, without any high-impact containment/action controls, and without Phase 6 explainability features (no reasoning traces, confidence charts, evidence provenance timelines, or SHAP).
  - Clears all investigation state, selections, errors, and form inputs on user, tenant, or session switch while aborting in-flight requests.
- Added UI workflow suite `day115-agent-status-and-investigation-results.test.tsx`.

### Day 116 — Security, Accessibility, Live Staging Browser QA & Full Regression *(Day 116 Commit)*
- Added [`day116-multi-agent-security-a11y-tenant.test.tsx`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/__tests__/day116-multi-agent-security-a11y-tenant.test.tsx) verifying complete submission, `401`/`403`/`422`/`503`/`504`, partial failure, empty/malformed fail-closed rejection, in-place tenant switching + in-flight request abort, keyboard focus, `aria-live="assertive"` alerts, zero direct Ollama/Qdrant calls, and zero storage/cookie leakage.
- Resolved a circular re-export TDZ error surfaced by the full 94-suite uncached Jest run (`jest.requireActual("@/lib/api")` in 11 legacy suites) by keeping `agents-api.ts -> api.ts` strictly one-way (leaving `frontend/src/lib/api.ts` untouched).
- Created reusable unintercepted Edge CDP browser E2E script [`staging-phase5-investigations-agents-e2e.cjs`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/scripts/staging-phase5-investigations-agents-e2e.cjs) and verified live staging `/agents` and `/investigations` routes across 8 responsive/a11y viewports.

---

## 2. Files Modified (`develop..HEAD`)

| File | Category | Purpose |
|---|---|---|
| [`frontend/src/types/index.ts`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/types/index.ts) | Modified | Added Phase 5 multi-agent & investigation TypeScript contracts aligned with Pranjal `PROPOSED_SHARED_CONTRACT_V1` |
| [`frontend/src/lib/agents-api.ts`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/lib/agents-api.ts) | Created | Typed provisional multi-agent API client, input validator, fail-closed normalizers, and HTTP error classifier |
| [`frontend/src/features/auth/protected-route-guard.tsx`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/features/auth/protected-route-guard.tsx) | Modified | Added `investigationid`, `investigation_id`, `agentid`, `agent_id` to explicit Sign Out query-strip allowlist |
| [`frontend/src/features/agents/agents-registry-panel.tsx`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/features/agents/agents-registry-panel.tsx) | Created | Backend-driven registered agents status panel with honest `404` pending state and tenant/session reset |
| [`frontend/src/features/agents/agents-dashboard.tsx`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/features/agents/agents-dashboard.tsx) | Created | `/agents` route view wrapping `AgentsRegistryPanel` and advisory link to `/investigations` |
| [`frontend/src/features/agents/index.ts`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/features/agents/index.ts) | Created | Agents feature barrel export |
| [`frontend/src/features/investigations/multi-agent-investigations-dashboard.tsx`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/features/investigations/multi-agent-investigations-dashboard.tsx) | Created | Bounded multi-agent investigation submission, execution progress, 5-state outcome distinction, and validated specialist results |
| [`frontend/src/features/investigations/index.ts`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/features/investigations/index.ts) | Modified | Re-exported `MultiAgentInvestigationsDashboard` while preserving `INVESTIGATIONS_CONFIG` |
| [`frontend/src/app/(dashboard)/agents/page.tsx`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/app/(dashboard)/agents/page.tsx) | Modified | Mounted `AgentsRegistryDashboard` inside existing `PageContainer` |
| [`frontend/src/app/(dashboard)/investigations/page.tsx`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/app/(dashboard)/investigations/page.tsx) | Modified | Mounted `MultiAgentInvestigationsDashboard` inside existing `PageContainer` |
| [`frontend/src/__tests__/day113-114-agent-contracts-and-api.test.ts`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/__tests__/day113-114-agent-contracts-and-api.test.ts) | Created | Day 113–114 typed contract, validation, normalization, error-class, and logout stripping tests |
| [`frontend/src/__tests__/day115-agent-status-and-investigation-results.test.tsx`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/__tests__/day115-agent-status-and-investigation-results.test.tsx) | Created | Day 115 registered agents, RBAC gating, 5-state results, and Phase 5 guardrail tests |
| [`frontend/src/__tests__/day116-multi-agent-security-a11y-tenant.test.tsx`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/__tests__/day116-multi-agent-security-a11y-tenant.test.tsx) | Created | Day 116 security, auth expiry/RBAC, timeout/unavailable, tenant switching, a11y, and storage/network hygiene tests |
| [`frontend/scripts/staging-phase5-investigations-agents-e2e.cjs`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/scripts/staging-phase5-investigations-agents-e2e.cjs) | Created | Unintercepted Edge CDP live staging browser E2E script for `/agents` and `/investigations` |
| [`docs/security/weekly-plans/Week17_Shreyash_Daily_Plan.md`](file:///c:/Users/ACER/Downloads/AutoSoc/docs/security/weekly-plans/Week17_Shreyash_Daily_Plan.md) | Created | Week 17 Shreyash daily plan |
| [`docs/security/daily-plans/week17/Day113..116_Shreyash_Implementation.md`](file:///c:/Users/ACER/Downloads/AutoSoc/docs/security/daily-plans/week17/Day113_Shreyash_Implementation.md) | Created | Four daily implementation reports (Days 113, 114, 115, 116) |
| [`docs/security/integration/day113-116_shreyash_implementation_report.md`](file:///c:/Users/ACER/Downloads/AutoSoc/docs/security/integration/day113-116_shreyash_implementation_report.md) | Created | This consolidated implementation report |

*(Protected files check: `0` modifications to `ChangeLog.md`, `Decisions.md`, `Flow.md`, `backend/`, or `frontend/src/lib/api.ts`.)*

---

## 3. UI & API Behavior Summary

- **Unmounted Backend (`HTTP 404`/`501`):** Both `/agents` and `/investigations` surface explicit `"Endpoint Pending (HTTP 404)"` notices, disable task submission, and show zero fabricated agents or investigations.
- **Role-Based Access Control:** Authenticated `analyst`, `senior_analyst`, and `admin` operators can submit only when the backend endpoint is verified (`supported === true`); `read_only` operators see an explicit restriction notice with submission disabled, and backend `HTTP 403` renders `"Access Denied (HTTP 403)"` without invalidating the active session or displaying Retry/Sign-In controls.
- **Session Expiry (`HTTP 401`):** Distinguished cleanly from unauthenticated state and `HTTP 403`; surfaces `"Authentication Expired (HTTP 401)"` with `Sign In Again` linking to `/login?next=...&reason=session_expired` and zero Retry button.
- **Execution & Outcome States:** Distinguishes `No Result Recorded`, `Investigation In Progress` (`pending`/`running`), `Empty Investigation Result`, `Unavailable Agent` (`503`/offline dependency), `Failed Execution` (`failed`/`timeout`/`rejected`/`unsupported_task`/`error`), `Partially Completed Investigation` (per-specialist breakdown showing completed counts alongside unavailable/failed specialist cards), and `Investigation Completed (Advisory Only)`.
- **Fail-Closed Safety & Phase Boundaries:** Rejects `action_authorization_granted: true`, `advisory_only: false`, forbidden payload keys, embedded credentials, and containment directives client- and response-side; contains zero autonomous action controls and zero Phase 6 explainability panels.

---

## 4. Tests & Exact Results

| Verification Gate | Working Dir | Exact Command | Exit | Exact Result | Evidence Class |
|---|---|---|---:|---|---|
| TypeScript | `frontend/` | `npx tsc --noEmit` | `0` | `0` errors | `STATIC` |
| ESLint | `frontend/` | `npm run lint` | `0` | `0` errors, `0` warnings | `STATIC` |
| Focused Phase 5 Suites (`task-4831`) | `frontend/` | `npm test -- --runInBand src/__tests__/day113-114-agent-contracts-and-api.test.ts src/__tests__/day115-agent-status-and-investigation-results.test.tsx src/__tests__/day116-multi-agent-security-a11y-tenant.test.tsx` | `0` | **`3/3` suites, `12/12` tests passed** (`15.144 s`) | `MOCKED` / `FIXTURE` |
| Full Uncached Regression (`task-4856`) | `frontend/` | `npm test -- --runInBand --no-cache` | `0` | **`94/94` suites, `678/678` tests passed** (`0` failed, `0` skipped, `0` snapshots, `165.96 s`; **`+3` suites / `+12` tests** over `91/91` / `666/666`) | `MOCKED` / `FIXTURE` |
| Production Next.js Build (`task-4856`) | `frontend/` | `npm run build` (`http://localhost:8000`) | `0` | `Next.js 16.4.6` Turbopack, compiled `3.6s`, TS `13.7s`, **`19/19` static routes** (`936ms`) | `STATIC` |
| Live Staging Browser E2E (`task-4839`) | repo root | `staging-phase5-investigations-agents-e2e.cjs` (`fetchInterceptionUsed=false`) | `0` | **`DAY116_LIVE_E2E_EXIT=0`** (honest `404` on `/agents` & `/investigations`, submit disabled, logout param stripping, Alpha->Beta switch, `read_only`, `8/8` viewports, `0` hygiene errors) | **`LIVE`** |

---

## 5. Live Browser Evidence (`task-4839`, `EVIDENCE_CLASS: "LIVE"`, `fetchInterceptionUsed: false`)

Executed unintercepted against real FastAPI (`127.0.0.1:18000`) and built Next.js (`127.0.0.1:13000`) using Microsoft Edge headless CDP (`:9222`):
- **Unauthenticated guard & Login:** Navigating to `/agents` redirected to `/login`; `analyst_alpha` `POST /api/v1/auth/login` returned **`HTTP 200`** and landed on `/agents`.
- **`/agents` Honest `HTTP 404`:** Real backend `GET /api/v1/agents` returned **`HTTP 404`**; UI rendered `"Multi-Agent Registry Endpoint Pending (HTTP 404)"` with `hasNoFabricatedAgents=true` and `hasAdvisoryLockCopy=true`.
- **`/investigations` Honest `HTTP 404`:** Real backend `GET /api/v1/investigations` returned **`HTTP 404`**; UI rendered `"Task Submission Unavailable — Backend Endpoint Not Mounted"` and `"Investigations API Pending Backend Integration (HTTP 404)"`, `submitButtonDisabled=true`, `hasAdvisorySafetyNotice=true`, `hasNoPhase6Explainability=true`.
- **Logout Entity Stripping & Tenant Switch:** Explicit Sign Out from `/investigations?investigationId=inv-alpha-99&agent_id=agent.security.triage` called `POST /api/v1/auth/logout` (**`HTTP 200`**), stripped query parameters cleanly to `/login?next=%2Finvestigations`, and `analyst_beta` relogin showed `tenant: tenant-beta` with `hasStaleAlphaTenant=false` and `hasStaleInvestigationParam=false`.
- **Read-Only Role (`viewer_alpha`):** Logged in (`HTTP 200`), displayed `Read-Only` badge, and kept `Run Advisory Investigation` disabled.
- **Note on Scope:** Live multi-agent task execution (`200`/`422`/`503`/`504`/partial-failure) is **`BLOCKED`** live until DJ mounts the Phase 5 backend endpoints; those flows are verified via `MOCKED`/`FIXTURE` Jest tests and clearly separated from `LIVE` browser evidence.

---

## 6. Accessibility & Security Checks

- **Responsive & Accessibility (`LIVE` across `8/8` viewports + `MOCKED` Jest):**
  - `/agents` (`360×800`, `768×1024`, `1024×768`, `1366×768`): `4/4` `docOverflowX=false`, `mainOverflowX=false`, `textContainerOverflowCount=0`, `hasMainLandmark=true`, `h1Count=1`, `hasSkipLink=true`, `unlabeledButtonCount=0`, `unlabeledInputCount=0`.
  - `/investigations` (`360×800`, `768×1024`, `1024×768`, `1366×768`): `4/4` `docOverflowX=false`, `mainOverflowX=false`, `textContainerOverflowCount=0`, `hasMainLandmark=true`, `h1Count=1`, `hasSkipLink=true`, `unlabeledButtonCount=0`, `unlabeledInputCount=0`.
  - Dynamic error/rejection alerts expose `role="alert" aria-live="assertive" aria-atomic="true"`; pending/progress notices expose `role="status" aria-live="polite"`; keyboard `Tab` focus traversal verified live (`keyboardFocusedTag="A"`) and in Jest.
- **Security & Hygiene (`LIVE` + `MOCKED`):**
  - `localStorageLen = 0`, `sessionStorageLen = 0`, `documentCookieLen = 0`.
  - `directBrowserCallsToOllama11434 = 0`, `directBrowserCallsToQdrant6333 = 0`, `spoofedHeaderCount = 0`, `consoleErrorCount = 0`, `pageErrorCount = 0`.
  - Zero raw credentials, stack traces, internal service URLs, or autonomous action authorization controls exposed.

---

## 7. Known Limitations

1. **DJ Backend Phase 5 Endpoints Unmounted (`BLOCKED` live):** `GET /api/v1/agents`, `GET/POST /api/v1/investigations`, and `GET /api/v1/investigations/{investigation_id}` do not yet exist on `develop @ 12bb5aa` (return real `HTTP 404`). Live end-to-end execution of registered agents, valid `200` submissions, partial specialist failures, `422` specialist rejections, and `503`/`504` specialist execution errors awaits DJ's backend orchestration branch merge and contract freeze.
2. **Provisional Envelope Alignment:** Exact DJ JSON keys for agent registry pagination, async vs sync submission (`200` vs `202`), and partial-failure HTTP status (`200` vs `207`) will require final parity check once DJ pushes `feature/dj/day113-116`.

---

## 8. Git Branch & Commit Record

- **Feature Branch:** `feature/shreyash/day113-116` (branched from verified `develop @ 12bb5aa`, reconciliation commit `131f519`; `develop` and `main` untouched)
- **Commits on `feature/shreyash/day113-116`:**
  - Day 113: `ac705c0` — `docs(frontend): define phase 5 week 17 plan and multi-agent frontend contracts`
  - Day 114: `44b59c1` — `feat(frontend): implement typed multi-agent api client and workflow foundation`
  - Day 114 (Git ignore fix): `f39d63f` — `chore(frontend): track agents-api module under ignored lib path`
  - Day 115: `4267e03` — `feat(frontend): build agent status and multi-agent investigation views`
  - Day 116: *(final Day 116 verification, circular-import fix, E2E script, and closeout reports commit — recorded in `git log` and handover summary)*

---

## 9. Unresolved Backend Dependencies

| Dependency | Owner | Current Status | Frontend Handling |
|---|---|---|---|
| Phase 5 route paths & router mounting (`/api/v1/agents`, `/api/v1/investigations`, `/api/v1/investigations/{id}`) | DJ | Not mounted on `develop @ 12bb5aa` | Configurable `@provisional` endpoint constants; honest `HTTP 404` pending UI; submission disabled |
| Agent registry status schema & enabled/disabled flags | DJ | Awaiting `feature/dj/day113-116` | Flexible fail-closed normalizer accepting `{ agents }` or `{ items }` without fabricating missing fields |
| Orchestrator investigation envelope, pagination & partial-failure HTTP mapping | DJ + Pranjal | Specialist DTO aligned with Pranjal `PROPOSED_SHARED_CONTRACT_V1`; orchestrator wrapper provisional | Normalizes `specialist_results` / `results`, computes `PartialFailureSummary`, enforces immutable `advisory_only=true` / `action_authorization_granted=false` |
| Backend RBAC enforcement (`analyst`/`senior_analyst`/`admin` vs `read_only` `403`) | DJ | Pending route mount | UI restricts `read_only` controls and handles server `HTTP 403` distinctly without clearing session |

---

## 10. Advisory Next-Work Recommendation (`Days 117–118` — ADVISORY ONLY, NOT STARTED)

*(Based on the remaining Phase 5 Multi-Agent System roadmap and actual backend state; **DO NOT begin Days 117–118 without authorization**.)*

1. **Day 117 (Advisory) — Live Backend Orchestrator Contract Reconciliation:** Once DJ's Phase 5 backend orchestration branch (`feature/dj/day113-116`) and Pranjal's specialists (`feature/pranjal/day113-116`) are centrally integrated, reconcile `frontend/src/lib/agents-api.ts` and `frontend/src/types/index.ts` against the mounted OpenAPI schema (exact URL paths, pagination/polling semantics, `200`/`202`/`207` status mapping, and RBAC `403` behavior) and add safe cross-route read-only deep links from `/alerts` and `/incidents` to `/investigations?alertId=...` / `incidentId=...`.
2. **Day 118 (Advisory) — Live End-to-End Multi-Agent Browser Verification:** Extend `frontend/scripts/staging-phase5-investigations-agents-e2e.cjs` against the live mounted backend to execute real unintercepted browser verification of registered specialist discovery (`200`), bounded task submission (`200`/`202`), status progression (`pending` -> `running` -> `completed` / `partial_failure`), real `403` restricted-user rejection, real `422` specialist validation rejection, real `503`/`504` dependency degradation, and cross-tenant isolation between live tenant investigations—still strictly within Phase 5 boundaries (zero Phase 6 explainability or autonomous response controls).
