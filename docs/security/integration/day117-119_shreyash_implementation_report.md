# AutoSOC Phase 5 — Shreyash Implementation Report (Days 117–119)
## Week 17 · Frontend Contract Reconciliation, Failure-State Hardening & Integration Readiness

---

## 1. Developer & Responsibilities

- **Project:** AutoSOC — An Explainable Multi-Agent AI Platform for Autonomous Security Operations and Threat Hunting
- **Phase / Week / Project Days:** Phase 5 — Multi-Agent System | **Week 17** | **Days 117–119** *(Immutable 36-week / 11-phase roadmap preserved; Phase 6 Explainability and Days 120–123 are NOT started)*
- **Developer:** **Shreyash**
- **Ownership:** Frontend Engineering, Typed API Client, Multi-Agent UI, Investigation Workflow, Authentication & Protected Routes, Accessibility, Responsive Design, and Browser QA
- **Final Status:** **`SHREYASH_COMPLETE_WITH_DOCUMENTED_BACKEND_DEPENDENCIES`**

---

## 2. Verified Baseline SHA

Verified via read-only Git preflight before branching:

| Check | Exact Command | Result |
|---|---|---|
| Accepted Days 113–116 integration HEAD (`develop` / `origin/develop`) | `git rev-parse develop origin/develop` | `f964e7ecb69833e951eea1fafb31ca3053b336c9` (`merge: integrate Day 113-116 into develop`) |
| Central reconciliation commit in ancestry | `git merge-base --is-ancestor 439f71f8f1dd6e14160b39e347fc6dc65e57a6a8 f964e7ecb69833e951eea1fafb31ca3053b336c9` | **`True`** (`439f71f`: `fix(integration): wire real specialist adapter and reconcile Days 113-116 contracts`) |
| Later central documentation commit in ancestry | `git show --stat c8def73b040752bad02c85df954080f3f0df31c9` | Verified (`docs(integration): record Phase 5 Days 113-117 central integration reports`) |
| Phase 4 accepted closeout ancestry | `git merge-base --is-ancestor 131f519df453212b25a43bedde3671e69b148a3c f964e7ecb69833e951eea1fafb31ca3053b336c9` | **`True`** (`131f519`: `test(integration): reconcile AutoSOC Phase 4 Days 110-112`) |
| Shreyash Days 113–116 work in ancestry | `git merge-base --is-ancestor 252bc8756dbf1d830fc77903fd4e2690be9d3b19 f964e7ecb69833e951eea1fafb31ca3053b336c9` | **`True`** (`252bc87`) |
| DJ Days 117–119 reference inspected (read-only) | `git show origin/feature/dj/day117-119:docs/security/contracts/Phase5_Route_Readiness_And_Contract_Reconciliation.md` | Verified `7a496069081631660add75127a41de6b4ca58654` (`CONTRACT_RECONCILIATION_RECORDED_ROUTES_UNMOUNTED`) |
| Working tree preflight | `git status --short --branch` | Clean (`0` dirty, `0` untracked files) |

---

## 3. Branch & Final Commit SHA

- **Implementation Branch:** `feature/shreyash/day117-119` (created cleanly from verified `f964e7ecb69833e951eea1fafb31ca3053b336c9`; `develop` and `main` untouched)
- **Previous Branch:** `feature/shreyash/day113-116 @ 252bc87` (preserved intact)
- **Final Branch HEAD SHA:** *(recorded in `git rev-parse HEAD` immediately upon commit and reported in final completion summary)*

---

## 4. Day 117 Work — Frontend & Backend Contract Reconciliation

1. Audited `frontend/src/types/index.ts`, `frontend/src/lib/agents-api.ts`, DJ's integrated `backend/app/agents/{contracts,lifecycle,registry,integration}.py`, Pranjal's `backend/app/agents/specialists/contracts.py`, `Phase5_Central_Integration_Days113-117_Report.md`, and DJ's read-only Day 117 reconciliation record (`origin/feature/dj/day117-119:docs/security/contracts/Phase5_Route_Readiness_And_Contract_Reconciliation.md`).
2. Reconciled all frontend DTOs and normalizers against DJ's 11-point contract matrix without fabricating live backend routes or inventing HTTP status semantics:
   - Exported `STRICT_EVIDENCE_REF_RE` (`^(?:event|detection|alert|incident|rag|ioc|mitre|ti):[A-Za-z0-9._:/-]{1,240}$`) and verified parity against backend's `test_frontend_backend_evidence_ref_regex_parity_static` (`PASSED`).
   - Enforced strict `timeout_seconds > 0.1 && timeout_seconds <= 45.0` (`MIN_AGENT_TIMEOUT_SECONDS_EXCLUSIVE = 0.1`, `MAX_AGENT_TIMEOUT_SECONDS = 45.0`) so `0.1` is rejected consistently with Pranjal's `SpecialistTaskRequest(gt=0.1, le=45.0)`.
   - Reconciled DJ `RegisteredAgentEntry` naming (`ceiling_timeout_seconds -> max_timeout_seconds`, `operational_status -> status`, `supported_task_types` array).
   - Reconciled DJ `AgentErrorInfo` optional `code` via deterministic fallback `code = raw.code ?? category`.
   - Reconciled DJ `AgentResultEnvelope._enforce_failure_honesty` invariant: any `"completed"` specialist or investigation carrying a non-null `error` fails closed (`null`).
   - Added `@provisional` markers and optional non-fabricated support for `correlation_id`, `idempotency_key`, `attempts`, `deduplicated`, `missing_agent_ids`, and provisional list pagination (`limit`, `offset`, `has_more`).
   - Exported `PROHIBITED_HIGH_IMPACT_ACTION_KEYS` and expanded `HIGH_IMPACT_ACTION_DIRECTIVE_RE` to block all 13 keys from DJ's `PROHIBITED_HIGH_IMPACT_ACTIONS`.
   - Added distinct `HTTP 429` (`rate_limited`, honoring `Retry-After`) and `malformed` classifications in `classifyAgentHttpError()`.
3. Added contract reconciliation suite [`frontend/src/__tests__/day117-contract-reconciliation.test.ts`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/__tests__/day117-contract-reconciliation.test.ts).

---

## 5. Day 118 Work — Investigation Workflow & Failure-State Hardening

1. **Duplicate Submission Lock:** Added synchronous `submitInFlightRef` guard in `MultiAgentInvestigationsDashboard.executeSubmit()` preventing duplicate submissions from synchronous double-clicks or repeated Enter presses prior to React re-render.
2. **Stale-Response & Newer-Selection Protection:** Added `handleSelectInvestigation()` and `selectedInvestigationIdRef` so switching investigations or completing a newer submission immediately aborts any in-flight `detailAbortRef` request and drops stale detail responses for older investigation IDs.
3. **Fail-Closed Malformed / Unexpected-Status Integrity (Never Turning Failure into Empty Success):**
   - Tightened `normalizeRegisteredAgentsResult()` to return `null` on any malformed entry or unexpected `operational_status` instead of silently dropping entries into `agents: []`.
   - Tightened `normalizeMultiAgentInvestigationRecord()` to return `null` if any nested specialist result is malformed or carries an unexpected status, and to downgrade `status: "completed"` to `"partial_failure"` / `"failed"` whenever `requested_agents` has unreturned specialists (`missing_agent_ids.length > 0`).
   - Tightened `fetchInvestigationsListProvisional()` to throw a safe malformed-response error (rendered as `Malformed Backend Response`) rather than silently converting malformed or unexpected-lifecycle items into an empty `"No active investigations"` view.
4. **Contract-Supported Manual Retry & Distinct 11-State Presentation:**
   - Added explicit `"Investigation Timed Out"` outcome banner distinct from generic `"Failed Execution"`, plus `"missing specialists: ..."` and `"correlation: ..."` display when present.
   - Exposed manual `"Retry Submission"` / `"Retry"` buttons strictly on retryable transient errors (`503`, `504`, `429`, network, client timeout) and never on `401` (`Sign In` / `Sign In Again`), `403` (`Access Denied`), `404` (unmounted), `422` (validation rejection), or malformed payloads.
5. Added full 16-scenario workflow hardening suite [`frontend/src/__tests__/day118-workflow-failure-hardening.test.tsx`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/__tests__/day118-workflow-failure-hardening.test.tsx).

---

## 6. Day 119 Work — Regression, Browser QA & Integration Readiness

1. Updated [`frontend/scripts/staging-phase5-investigations-agents-e2e.cjs`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/scripts/staging-phase5-investigations-agents-e2e.cjs) (`fetchInterceptionUsed: false`) to explicitly report `liveBackendInvestigationExecution: "BLOCKED"` and `liveExecutionBlocker` whenever Phase 5 routes return `HTTP 404`, preventing honest-`404` UI checks from ever being misread as successful live backend investigation execution.
2. Executed all required verification gates: TypeScript (`tsc --noEmit`), ESLint (`npm run lint`), focused 5-suite Phase 5 Jest (`21/21`), full uncached 96-suite Jest (`687/687`), backend static evidence-ref regex parity (`1/1`), clean default `:8000` Next.js production build (`19/19` static routes), and live unintercepted Edge CDP browser QA (`8/8` viewports).
3. Updated [`docs/security/weekly-plans/Week17_Shreyash_Daily_Plan.md`](file:///c:/Users/ACER/Downloads/AutoSoc/docs/security/weekly-plans/Week17_Shreyash_Daily_Plan.md) and compiled this consolidated implementation report with traceability matrix and detailed Days 120–123 advisory recommendations.

---

## 7. Frontend Contract Changes

- **Reconciled & Frozen Semantics (Aligned 1:1 with Backend):** 6 `SpecialistAgentId`, 6 `SpecialistTaskType`, 8 `AgentExecutionLifecycleStatus`, 7 `SpecialistOutcomeStatus`, 6 `RegisteredAgentOperationalStatus`, 5 `EvidenceSufficiencyStatus`, 11 `SpecialistErrorCategory`, 3 `SpecialistIocIntelligenceStatus`, `STRICT_EVIDENCE_REF_RE` (`ti:` + max `240`, no `@`), strict timeout `(0.1, 45.0]`, `MAX_AGENT_TASKS_PER_RUN = 16`, 13 `PROHIBITED_HIGH_IMPACT_ACTION_KEYS`, `advisory_only: true`, `action_authorization_granted: false`, completed-cannot-carry-error invariant, and optional `error.code -> category` fallback.
- **Explicitly `@provisional` Pending Backend Route Freeze:** Route paths (`/api/v1/agents`, `/api/v1/investigations`, `/api/v1/investigations/{id}`), sync vs async HTTP status (`200` vs `202`), partial-failure HTTP status (`200` vs `207`), pagination wrapper (`items`/`total`/`limit`/`offset`/`has_more`), `correlation_id` body echo vs header-only `X-Correlation-ID`, `idempotency_key` request field, and optional `attempts`/`deduplicated` response fields.

---

## 8. Investigation Workflow Changes

- Synchronous double-submit protection (`submitInFlightRef`) in addition to React disabled button state.
- Immediate cancellation of stale detail refreshes (`detailAbortRef.abort()` + `selectedInvestigationIdRef` check) upon selecting another investigation or completing a new submission.
- Manual `"Retry Submission"` strictly gated to retryable transient failures (`503`, `504`, `429`, network, client timeout).
- Distinct presentation of all 11 required UI states: Pending, Running, Completed, Failed, Partially Completed (including missing requested specialists), Timed Out, Unavailable, Unauthorized (`401`), Forbidden (`403`), Invalid Request (`422`), and Session Expired (`401` with `reason=session_expired`).

---

## 9. Agent Status & Result Changes

- `normalizeRegisteredAgentsResult()` accepts DJ's `operational_status`, `ceiling_timeout_seconds`, and `supported_task_types` without fabricating absent values and fails closed on any unexpected operational status or malformed entry.
- Incomplete investigations (requested specialists missing from `specialist_results`) are downgraded to `partial_failure` / `failed` and display exact `missing specialists: ...` metadata instead of false `"Completed"` status.
- Failed/unavailable/rejected/timed-out specialist outputs always discard findings fail-closed and surface sanitized `SpecialistErrorInfo` only.

---

## 10. Files Created & Modified (`develop..HEAD`)

| File | Action | Purpose |
|---|---|---|
| [`frontend/src/types/index.ts`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/types/index.ts) | Modified | Reconciled Phase 5 DTOs (`missing_agent_ids`, `supported_task_types`, `correlation_id`, `idempotency_key`, `attempts`, `deduplicated`, provisional pagination) with explicit `@provisional` markers |
| [`frontend/src/lib/agents-api.ts`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/lib/agents-api.ts) | Modified | Reconciled timeout `> 0.1`, DJ registry/error/honesty invariants, 13 prohibited actions, missing-specialist downgrade, fail-closed list/registry parsing, and HTTP `429`/`malformed` error classes |
| [`frontend/src/features/investigations/multi-agent-investigations-dashboard.tsx`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/features/investigations/multi-agent-investigations-dashboard.tsx) | Modified | Added synchronous duplicate-submit lock, stale-detail abort guard, distinct Timed Out banner, missing-specialist display, correlation ID display, and contract-supported manual retry |
| [`frontend/src/__tests__/day117-contract-reconciliation.test.ts`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/__tests__/day117-contract-reconciliation.test.ts) | Created | Day 117 contract parity & fail-closed reconciliation test suite (`5` tests) |
| [`frontend/src/__tests__/day118-workflow-failure-hardening.test.tsx`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/__tests__/day118-workflow-failure-hardening.test.tsx) | Created | Day 118 duplicate submission, stale response, all 11 UI states, `401`/`403`/`422`/`503`/`504`, malformed response, and tenant-switch test suite (`4` tests) |
| [`frontend/scripts/staging-phase5-investigations-agents-e2e.cjs`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/scripts/staging-phase5-investigations-agents-e2e.cjs) | Modified | Added explicit `liveBackendInvestigationExecution: "BLOCKED"` and `liveExecutionBlocker` classification when Phase 5 routes return `HTTP 404` |
| [`docs/security/weekly-plans/Week17_Shreyash_Daily_Plan.md`](file:///c:/Users/ACER/Downloads/AutoSoc/docs/security/weekly-plans/Week17_Shreyash_Daily_Plan.md) | Modified | Updated Week 17 status table to record Days 117–119 completion |
| [`docs/security/integration/day117-119_shreyash_implementation_report.md`](file:///c:/Users/ACER/Downloads/AutoSoc/docs/security/integration/day117-119_shreyash_implementation_report.md) | Created | This single consolidated Days 117–119 implementation report (zero separate daily report files created) |

---

## 11. Cross-Developer Contract Decisions (Aligned Read-Only with DJ `7a49606` & Pranjal `6d29e02`)

| Contract Point | DJ Backend | Pranjal Specialists | Shreyash Frontend (Days 117–119) | Freeze Status |
|---|---|---|---|---|
| Task / Investigation IDs | `task_id` / `run_id` mapped via adapter | `request_id` / `investigation_id` | Canonical `request_id` / `investigation_id` with defensive `task_id`/`run_id` read tolerance | Pending HTTP DTO freeze |
| 6 Agent IDs & Task Types | `SpecialistAgentIdEnum` / `AGENT_AUTHORIZED_TASK_MAP` | Identical 6 IDs & 6 tasks | Exact 1:1 match (`SPECIALIST_AGENT_IDS`, `SPECIALIST_AGENT_TASK_MAP`) | **Aligned** |
| Evidence-Ref Regex | Parity-tested in `test_day113_117_central_integration.py` | `_STRICT_EVIDENCE_REF_RE` (`ti:`, `1..240`, no `@`) | `STRICT_EVIDENCE_REF_RE` exact verbatim match (`1/1` pytest passed) | **Aligned** |
| Timeout Bounds & Registry Fields | `ceiling_timeout_seconds`, `operational_status` | `gt=0.1, le=45.0` | Enforces `> 0.1 && <= 45.0`; maps `ceiling_timeout_seconds -> max_timeout_seconds`, `operational_status -> status` | Pending HTTP DTO freeze |
| Error Structure (`error.code`) | `AgentErrorInfo.code: Optional[str]` | `SpecialistErrorInfo.code: str` | Deterministic fallback `code = raw.code ?? category` | Pending HTTP DTO freeze |
| Specialist Result Shape | Nested `.data` internally; serializer to flatten | Flat `SpecialistTaskResponse` | Expects flat `SpecialistTaskResponse` in `specialist_results[]`; rejects `completed + error` | Pending HTTP serializer freeze |
| Partial Failure & Incomplete Runs | `InvestigationRunSummary` (`partial_failure`) | Per-specialist outcome + sufficiency | `PartialFailureSummary` + `missing_agent_ids`; incomplete run never shown as `completed` | Pending `200` vs `207` HTTP freeze |
| HTTP Status & Pagination | Unmounted (`404`); `require_rate_limited_roles` planned (`401`/`403`/`429`) | N/A | Distinct `401`/`403`/`404`/`422`/`429`/`503`/`504`; provisional `items`/`total`/`limit`/`offset`/`has_more` | Pending PO approval + freeze |

---

## 12. Exact Commands & Test Results

| Verification Gate | Working Dir | Exact Command | Exit | Exact Result | Evidence Class |
|---|---|---|---:|---|---|
| TypeScript (`task-4920`) | `frontend/` | `npx tsc --noEmit` | `0` | `0` errors | `STATIC` |
| ESLint (`task-4920`) | `frontend/` | `npm run lint` | `0` | `0` errors, `0` warnings | `STATIC` |
| Focused Phase 5 Jest (`task-4920`) | `frontend/` | `npm test -- --runInBand src/__tests__/day113-114-agent-contracts-and-api.test.ts src/__tests__/day115-agent-status-and-investigation-results.test.tsx src/__tests__/day116-multi-agent-security-a11y-tenant.test.tsx src/__tests__/day117-contract-reconciliation.test.ts src/__tests__/day118-workflow-failure-hardening.test.tsx` | `0` | **`5/5` suites, `21/21` tests passed** (`26.695 s`; `+2` suites / `+9` tests vs `12/12` historical) | `STATIC` / `MOCKED` / `FIXTURE` |
| Full Uncached Jest (`task-4925`) | `frontend/` | `npm test -- --runInBand --no-cache` | `0` | **`96/96` suites, `687/687` tests passed** (`0` failed, `0` skipped, `194.46 s`; `+2` suites / `+9` tests vs `94/94` / `678/678` historical) | `MOCKED` / `FIXTURE` |
| Production Next.js Build (`task-4925`) | `frontend/` | `npm run build` (`http://localhost:8000`) | `0` | `Next.js 16.4.6` Turbopack, compiled `3.4s`, TS `5.3s`, **`19/19` static routes** (`919ms`) | `STATIC` |
| Staging Next.js Build (`task-4920`) | `frontend/` | `$env:NEXT_PUBLIC_API_BASE_URL="http://127.0.0.1:18000"; npm run build` | `0` | **`19/19` static routes** | `STATIC` |
| Backend Static Regex Parity (`task-4925`) | `backend/` | `.\.venv\Scripts\python.exe -m pytest tests/test_day113_117_central_integration.py -k "test_frontend_backend_evidence_ref_regex_parity_static" -v --tb=short` | `0` | **`1 passed`** (`10.89 s`) | `STATIC` |
| Live Staging Browser E2E (`task-4920`) | repo root | `staging-phase5-investigations-agents-e2e.cjs` (`fetchInterceptionUsed=false`) | `0` | **`D119_LIVE_E2E_EXIT=0`** (`LIVE` honest-`404`/auth/logout/tenant/RBAC/`8/8` viewports/hygiene; `liveBackendInvestigationExecution="BLOCKED"`) | **`LIVE`** *(UI resilience)* / **`BLOCKED`** *(backend execution)* |

---

## 13. Browser Verification Evidence (`task-4920`, `fetchInterceptionUsed: false`)

Executed unintercepted against real FastAPI (`127.0.0.1:18000`) and freshly built Next.js (`127.0.0.1:13000`) via Microsoft Edge headless CDP (`:9222`):
- **Verified `LIVE` (Frontend & Auth Resilience Only):**
  - Unauthenticated `/agents` redirected to `/login`; `analyst_alpha` `POST /api/v1/auth/login` -> **`HTTP 200`** -> landed on `/agents`.
  - Real backend `GET /api/v1/agents` -> **`HTTP 404`**; UI rendered `"Multi-Agent Registry Endpoint Pending (HTTP 404)"` with `hasNoFabricatedAgents=true` and `hasAdvisoryLockCopy=true`.
  - Real backend `GET /api/v1/investigations` -> **`HTTP 404`**; UI rendered `"Task Submission Unavailable — Backend Endpoint Not Mounted"` and `"Investigations API Pending Backend Integration (HTTP 404)"`, `submitButtonDisabled=true`, `hasAdvisorySafetyNotice=true`, `hasNoPhase6Explainability=true`.
  - Explicit Sign Out from `/investigations?investigationId=inv-alpha-99&agent_id=agent.security.triage` called `POST /api/v1/auth/logout` (**`HTTP 200`**), stripped entity query params to `/login?next=%2Finvestigations`, and `analyst_beta` relogin displayed `tenant: tenant-beta` with `hasStaleAlphaTenant=false` and `hasStaleInvestigationParam=false`.
  - `viewer_alpha` (`read_only`) logged in (`HTTP 200`), displayed `Read-Only` badge, and kept `Run Advisory Investigation` disabled.
- **Explicitly Classified `BLOCKED` (NOT Claimed as Live Integration):**
  - `liveBackendInvestigationExecution: "BLOCKED"` — live backend investigation submission (`200`/`202`), real specialist status updates, live partial/total failures, real `403` submission denial, and live cross-tenant investigation retrieval remain blocked because Phase 5 HTTP routes are unmounted.

---

## 14. Accessibility & Responsive Evidence (`task-4920` `LIVE` + `task-4925` `MOCKED`)

- **All 8 Responsive Viewports (`LIVE`, `fetchInterceptionUsed=false`):**
  - `/agents` (`360×800`, `768×1024`, `1024×768`, `1366×768`): `4/4` `docOverflowX=false`, `mainOverflowX=false`, `textContainerOverflowCount=0`, `hasMainLandmark=true`, `h1Count=1`, `hasSkipLink=true`, `unlabeledButtonCount=0`, `unlabeledInputCount=0`.
  - `/investigations` (`360×800`, `768×1024`, `1024×768`, `1366×768`): `4/4` `docOverflowX=false`, `mainOverflowX=false`, `textContainerOverflowCount=0`, `hasMainLandmark=true`, `h1Count=1`, `hasSkipLink=true`, `unlabeledButtonCount=0`, `unlabeledInputCount=0`.
- **Keyboard & Assistive-Tech Semantics:** `Tab` focus traversal confirmed live (`keyboardFocusedTag="A"`) and in Jest; all error/rejection/timeout/partial-failure banners expose `role="alert" aria-live="assertive" aria-atomic="true"`; pending/in-progress notices expose `role="status" aria-live="polite"`.

---

## 15. Security & Tenant-Isolation Results (`LIVE` + `MOCKED`)

- **Browser Storage & Network Hygiene (`LIVE` `task-4920` & `MOCKED` `day116`):** `localStorageLen=0`, `sessionStorageLen=0`, `documentCookieLen=0`, `directBrowserCallsToOllama11434=0`, `directBrowserCallsToQdrant6333=0`, `spoofedHeaderCount=0`, `consoleErrorCount=0`, `pageErrorCount=0`.
- **Tenant & Session Isolation:** Switching `analyst_alpha -> analyst_beta` clears investigation lists, selected investigation details, correlation IDs, errors, and form inputs immediately, aborts in-flight requests (`AbortController`), and strips `investigationId`/`agent_id` from post-logout redirects.
- **Fail-Closed Safety & Redaction:** All 13 DJ `PROHIBITED_HIGH_IMPACT_ACTIONS` blocked client-side; responses claiming `action_authorization_granted: true`, `advisory_only: false`, or `completed + error` rejected fail-closed; credentials, JWTs, stack traces, and internal URLs (`127.0.0.1:11434`, `qdrant:6333`) scrubbed from all error copy.

---

## 16. Unresolved API Dependencies & Prerequisites for Live E2E

Live frontend-to-backend investigation execution requires ALL of the following before mounting routes:
1. **Cross-Team OpenAPI DTO Freeze (DJ + Pranjal + Shreyash):** Freeze flat `specialist_results[]` serialization, `max_timeout_seconds`, non-null `error.code`, `correlation_id` body vs header, `200`/`202`/`207` HTTP codes, pagination wrapper, and `admin` tenant-scope requirement.
2. **Project Owner Approval:** Approve expanding `DEFAULT_OPENAPI_PATHS=44` and introducing a default-`False` route feature flag (e.g., `AGENTS_ROUTES_ENABLED`).
3. **Persistence / Single-Worker ADR:** Decide in-memory single-worker staging vs Redis/SQL persistence (Migration `014` remains approval-gated).
4. **RBAC, Rate Limiting & Validation Wiring:** Attach `require_rate_limited_roles` (`READ_ACCESS_ROLES` on `GET`, `ANALYST_OR_HIGHER_ROLES` on `POST`), `build_security_context_from_principal()`, and tenant ownership checks (`404` on cross-tenant `GET /{id}`).

---

## 17. Governance Audit (`STATIC`)

- **Protected Docs (`ChangeLog.md`, `Decisions.md`, `Flow.md`):** `0` changes (`PROTECTED_DIFF=` empty).
- **Backend / SQL Migrations (`backend/`):** `0` changes; Migration `014` untouched and unexecuted.
- **Prohibited Integrations:** Zero OpenAI, LangGraph, LangChain, SHAP, Neo4j, Phase 6 explainability, autonomous containment controls, or production AI enablement.
- **Git Hygiene:** Work confined strictly to `feature/shreyash/day117-119`; zero amend/force-push/reset/branch deletion/merge into `develop` or `main`; zero secrets or `.env` files committed.

---

## 18. Limitation-to-Test Traceability Matrix

*(Statuses strictly limited to `RESOLVED`, `PARTIALLY RESOLVED`, or `BLOCKED`.)*

| Original Limitation | Root Cause | Files Modified | Implementation Change | Regression Test | Exact Command / Result | Live Verification Evidence | Final Status |
|---|---|---|---|---|---|---|---|
| Unmounted Phase 5 backend routes (`/api/v1/agents`, `/api/v1/investigations`) | No backend routers mounted; awaiting DTO freeze, persistence ADR & PO approval (`DEFAULT_OPENAPI_PATHS=44`) | `staging-phase5-investigations-agents-e2e.cjs` | Kept routes honestly unmounted; labeled `liveBackendInvestigationExecution: "BLOCKED"` on `404` | `day113-114`, `day115`, `staging-phase5-investigations-agents-e2e.cjs` | `task-4920`: `D119_LIVE_E2E_EXIT=0` (`404` honest UI); Jest `96/96` `687/687` | Live FastAPI returned `404` on `/api/v1/agents` & `/api/v1/investigations` (`BLOCKED` execution) | `BLOCKED` |
| Provisional API envelope (`items`/`limit`/`offset`/`has_more`, `correlation_id`, `idempotency_key`) | Backend HTTP serializer not frozen yet | `frontend/src/types/index.ts`, `frontend/src/lib/agents-api.ts` | Explicitly tagged `@provisional`; added non-fabricating normalization for pagination & `correlation_id` | `day117-contract-reconciliation.test.ts` | `task-4920`: `5/5` suites `21/21` passed; `task-4925`: `96/96` `687/687` | Mocked/fixture only (`BLOCKED` live until router mount) | `PARTIALLY RESOLVED` |
| Frontend/backend DTO parity (`ceiling_timeout_seconds`, `operational_status`, `timeout > 0.1`, optional `error.code`, `completed + error`) | Subtle naming & bound drifts between DJ `registry.py`/`contracts.py`, Pranjal `gt=0.1`, and Shreyash DTOs | `frontend/src/types/index.ts`, `frontend/src/lib/agents-api.ts` | Aligned timeout `> 0.1 && <= 45.0`, mapped `ceiling_timeout_seconds`/`operational_status`, defaulted `error.code -> category`, rejected `completed + error` | `day117-contract-reconciliation.test.ts` | `task-4920`: `5/5` `21/21` passed; `task-4925`: `96/96` `687/687` | Verified `STATIC`/`MOCKED`/`FIXTURE`; live serializer pending mount | `PARTIALLY RESOLVED` |
| HTTP status semantics (`200`/`202`/`207`, `401`/`403`/`404`/`422`/`429`/`503`/`504`) | `200`/`202`/`207` unfrozen; `429` rate-limit class previously unmapped in `agents-api.ts` | `frontend/src/lib/agents-api.ts`, `multi-agent-investigations-dashboard.tsx` | Added `HTTP 429` (`Retry-After`) & `malformed` classes; preserved distinct `401`/`403`/`404`/`422`/`503`/`504` without inventing `202`/`207` semantics | `day117-contract-reconciliation.test.ts`, `day118-workflow-failure-hardening.test.tsx` | `task-4920`: `21/21` passed; `task-4925`: `687/687` passed | `404` & `200` auth `LIVE`; `403`/`422`/`429`/`503`/`504` investigation routes `BLOCKED` live | `PARTIALLY RESOLVED` |
| Partial-failure & incomplete-run representation | Requested specialists missing from `specialist_results` could previously stay labeled `completed` | `frontend/src/types/index.ts`, `frontend/src/lib/agents-api.ts`, `multi-agent-investigations-dashboard.tsx` | Added `missing_agent_ids`, downgraded incomplete `completed` runs to `partial_failure`/`failed`, rendered missing specialist IDs | `day117-contract-reconciliation.test.ts`, `day118-workflow-failure-hardening.test.tsx` | `task-4920`: `21/21` passed; `task-4925`: `687/687` passed | `MOCKED`/`FIXTURE` verified; live multi-specialist execution `BLOCKED` | `PARTIALLY RESOLVED` |
| Evidence-reference regex parity | Historical Day 113–116 drift resolved in `439f71f`; needed frontend export & unit lock | `frontend/src/lib/agents-api.ts`, `day117-contract-reconciliation.test.ts` | Exported `STRICT_EVIDENCE_REF_RE` (`ti:`, `1..240`, no `@`) and added frontend + backend parity checks | `day117-contract-reconciliation.test.ts`, `test_frontend_backend_evidence_ref_regex_parity_static` | `task-4925`: backend `1 passed` (`10.89s`) + Jest `687/687` passed | Verified `STATIC` across both codebases | `RESOLVED` |
| Tenant switching, stale detail responses & logout param leakage | Switching selected investigation mid-refresh did not abort in-flight detail fetch | `multi-agent-investigations-dashboard.tsx`, `day118-workflow-failure-hardening.test.tsx` | Added `handleSelectInvestigation` aborting `detailAbortRef` + `selectedInvestigationIdRef` check; re-verified Alpha->Beta switch & logout stripping | `day116`, `day118`, `staging-phase5-investigations-agents-e2e.cjs` | `task-4920`: `D119_LIVE_E2E_EXIT=0`; `task-4925`: `687/687` passed | `LIVE` logout param strip + Alpha->Beta switch (`task-4920`); in-flight abort `MOCKED` | `RESOLVED` |
| Session expiry during investigation | Need distinct mid-workflow `401` expiry vs plain `401` vs `403` handling | `day118-workflow-failure-hardening.test.tsx` | Verified `Authentication Expired (HTTP 401)` + `Sign In Again` (`/login?next=%2Finvestigations&reason=session_expired`), zero Retry, state cleared on logout | `day116`, `day118` | `task-4920`: `21/21` passed; `task-4925`: `687/687` passed | `MOCKED` on `/investigations`; live wall-clock expiry verified on `/ai-foundation` in Day 111 | `RESOLVED` |
| Duplicate submission race & malformed-list-as-empty failure | Rapid double-submit before re-render could fire twice; malformed list/registry items were skipped into `[]` | `frontend/src/lib/agents-api.ts`, `multi-agent-investigations-dashboard.tsx` | Added synchronous `submitInFlightRef` lock; failed closed on malformed/unexpected-status items in list, detail & registry normalizers | `day117-contract-reconciliation.test.ts`, `day118-workflow-failure-hardening.test.tsx` | `task-4920`: `21/21` passed; `task-4925`: `687/687` passed | Verified `MOCKED`/`FIXTURE` | `RESOLVED` |
| Live browser investigation execution (`200`/`422`/`503`/`504`/partial failure) | Blocked by unmounted Phase 5 backend HTTP routes | `staging-phase5-investigations-agents-e2e.cjs` | Added explicit `BLOCKED` status + blocker reason in E2E output | `staging-phase5-investigations-agents-e2e.cjs` | `task-4920`: `D119_LIVE_E2E_EXIT=0` (`liveBackendInvestigationExecution="BLOCKED"`) | **`BLOCKED`** live pending approved route mount | `BLOCKED` |

---

## 19. Detailed Advisory Recommendation for the Next Four Project Days (Days 120–123)

> **STRICT ADVISORY-ONLY NOTICE:** Days 120–123 have **NOT** been started. Zero Day 120–123 implementation code, prompts, daily plan files, or branches have been created. Wait for explicit Project Owner authorization before beginning the next batch. All recommendations remain strictly inside **Phase 5 — Multi-Agent System** (Week 18); **Phase 6 Explainability** (`SHAP`, reasoning traces, cryptographic provenance timelines), `Neo4j`, `LangGraph`, `OpenAI`, and autonomous containment controls remain strictly excluded.

### Day 120 — Formal Phase 5 HTTP Contract Freeze, Persistence ADR & Route-Mounting Approval Gate

1. **Objective & Expected Outcome:** Resolve every remaining open item in DJ's 11-point reconciliation table and produce a tri-party frozen Phase 5 HTTP OpenAPI contract + storage ADR so Project Owner sign-off can authorize flag-gated staging routes (`AGENTS_ROUTES_ENABLED`, default `False`).
2. **Detailed Implementation Tasks:**
   - Freeze exact JSON request/response schemas for `GET /api/v1/agents`, `GET /api/v1/investigations`, `POST /api/v1/investigations`, and `GET /api/v1/investigations/{investigation_id}`.
   - Decide sync (`200` with `status="partial_failure"` on partial specialist failure) vs async (`202` + `GET /{id}` polling) semantics, `admin` explicit tenant requirement, `X-Correlation-ID` header + body echo, flat `specialist_results[]` serialization, `max_timeout_seconds`, non-null `error.code`, and pagination wrapper (`items`, `total`, `limit`, `offset`, `has_more`).
   - Document single-worker in-memory vs Redis/SQL durability ADR (explicitly keeping Migration `014` gated unless separately approved).
   - Define HTTP-layer adversarial security test criteria (`401`/`403`/`404`/`422`/`429`/`503`/`504`, cross-tenant `404`, action-auth rejection).
3. **Developer-Wise Responsibilities:**
   - **DJ:** Author frozen Phase 5 HTTP Pydantic DTOs + serializer specification + persistence/feature-flag ADR (`AGENTS_ROUTES_ENABLED=False` default) and request Project Owner approval.
   - **Pranjal:** Audit frozen HTTP DTOs for specialist output validation preservation, cross-tenant leakage, secret redaction (`SEC-ECHO-111-01`/`02`), and untrusted-input boundaries; sign off security criteria.
   - **Shreyash:** Verify frozen HTTP DTOs against `frontend/src/types/index.ts` and `frontend/src/lib/agents-api.ts`; document exact zero-drift field mapping and any UI adjustments needed (e.g., pagination controls or `202` status notice).
4. **Technical Implementation Approach:** Contract-first specification (`docs/security/contracts/`) backed by Pydantic v2 strict schemas (`extra="forbid"`) and static parity tests — zero routes mounted on default `main.app` until sign-off.
5. **Expected Files & Modules Affected:** `docs/security/contracts/Phase5_HTTP_API_Frozen_Contract.md` (new), `backend/app/agents/api_schemas.py` (new DTOs only, no router mounted yet), `frontend/src/types/index.ts` (parity comments/types if adjusted).
6. **Dependencies & Prerequisites:** Central integration of Days 117–119 (`feature/dj/day117-119`, `feature/pranjal/day117-119`, `feature/shreyash/day117-119`) accepted.
7. **Cross-Developer Coordination Required:** Mandatory 3-way sign-off across DJ, Pranjal, and Shreyash plus explicit Project Owner approval to add a default-`False` route flag for isolated staging.
8. **Required Tests & Verification Evidence:** Static Pydantic schema unit tests (`compileall`, `pytest`), TypeScript `npx tsc --noEmit`, governance audit confirming `DEFAULT_OPENAPI_PATHS=44` and all default flags `False`.
9. **Acceptance Criteria:** Zero unresolved items in the 11-point contract matrix; frozen contract doc signed off; persistence decision documented; Project Owner gate explicitly recorded.
10. **Risks, Blockers & Mitigation:** Scope creep into Phase 6 explainability fields or SQL DDL — mitigate by restricting DTOs strictly to validated Phase 5 specialist outcomes and deferring SQL tables to an explicit approved migration ADR.
11. **Estimated Complexity:** Medium.
12. **Expected Deliverables:** Frozen Phase 5 HTTP Contract spec, storage/flag ADR, validated Pydantic API schemas, and tri-party sign-off record.

### Day 121 — Flag-Gated Phase 5 Backend Routers, Flat Specialist Serializer & Frontend Client Alignment

1. **Objective & Expected Outcome:** Implement flag-gated (`AGENTS_ROUTES_ENABLED=False` by default) FastAPI routers `/api/v1/agents` and `/api/v1/investigations*` wired to the reconciled 6-specialist broker with RBAC + rate limiting, and align the frontend API client & operational cross-route deep links (`alerts`/`incidents` → `/investigations`).
2. **Detailed Implementation Tasks:**
   - Implement `backend/app/api/v1/endpoints/agents.py` and `investigations.py` gated behind `settings.AGENTS_ROUTES_ENABLED` (`False` by default so default `main.app` keeps `DEFAULT_OPENAPI_PATHS=44`), attaching `require_rate_limited_roles` (`READ_ACCESS_ROLES` on `GET`, `ANALYST_OR_HIGHER_ROLES` on `POST`), `build_security_context_from_principal()`, `X-Correlation-ID` headers, and strict cross-tenant `404` on `GET /api/v1/investigations/{id}`.
   - Implement the flat `AgentResultEnvelope -> SpecialistTaskResponse` HTTP serializer guaranteeing non-null `error.code`, `max_timeout_seconds`, `advisory_only=True`, and `action_authorization_granted=False`.
   - Reconcile `frontend/src/lib/agents-api.ts` and `MultiAgentInvestigationsDashboard` with the exact frozen OpenAPI schema (removing `@provisional` drift where frozen, adding safe pagination & optional read-only deep links from `/alerts` and `/incidents` to `/investigations?alertId=...` / `incidentId=...` stripped on explicit Sign Out).
   - Author HTTP-layer ASGI contract & RBAC tests covering `200`/`401`/`403`/`404`/`422`/`429`/`503`/`504`.
3. **Developer-Wise Responsibilities:**
   - **DJ:** Implement flag-gated routers, flat serializer, RBAC/rate-limit wiring, and ASGI backend tests; prove default `main.app` still returns `404` and `44` paths when `AGENTS_ROUTES_ENABLED=False`.
   - **Pranjal:** Verify HTTP serializer preserves `validate_specialist_output()` fail-closed guarantees, strips findings on failure/rejection, and never leaks cross-tenant data or secrets in HTTP error payloads.
   - **Shreyash:** Align `agents-api.ts` + `MultiAgentInvestigationsDashboard` with frozen DTOs, add safe read-only alert/incident deep-link prefill on `/investigations` (never auto-submitting on load), and expand Jest unit tests.
4. **Technical Implementation Approach:** Reuse existing `app.auth.rbac`, `app.core.rate_limit`, `_phase3_common` helpers, and `build_integrated_specialist_broker()`; zero changes to `backend/app/llm/` or SQL migrations.
5. **Expected Files & Modules Affected:** `backend/app/core/config.py` (new default-`False` flag), `backend/app/api/v1/endpoints/{agents,investigations}.py` (new), `backend/app/api/v1/router.py` (conditional flag-gated mount), `backend/tests/test_day121_phase5_http_routes.py`, `frontend/src/lib/agents-api.ts`, `frontend/src/features/investigations/multi-agent-investigations-dashboard.tsx`, `frontend/src/__tests__/day121-*.test.tsx`.
6. **Dependencies & Prerequisites:** Day 120 frozen contract + Project Owner approval of `AGENTS_ROUTES_ENABLED` flag.
7. **Cross-Developer Coordination Required:** DJ shares exact OpenAPI JSON snapshot (`AGENTS_ROUTES_ENABLED=True` in test) with Pranjal and Shreyash immediately upon router draft.
8. **Required Tests & Verification Evidence:** Backend `pytest` ASGI tests (`401`/`403`/`404`/`422`/`429`/`503`/`504` + default-off `404` check), Frontend `tsc`/`lint`/focused Jest.
9. **Acceptance Criteria:** Default app unchanged (`44` paths, `404` when flag `False`); flag-enabled test app serves real 6-specialist advisory investigations with strict RBAC, tenant isolation, flat JSON parity, and passing frontend tests.
10. **Risks, Blockers & Mitigation:** Multi-worker memory drift with in-memory store — enforce `--workers 1` in staging until a persistent store ADR is approved.
11. **Estimated Complexity:** High.
12. **Expected Deliverables:** Flag-gated Phase 5 routers, flat serializer, aligned frontend client/deep-links, and passing ASGI + Jest contract suites.

### Day 122 — HTTP & Chained-Handoff Adversarial Security Validation, Rate-Limit UX & Infra Verification

1. **Objective & Expected Outcome:** Stress-test the flag-gated HTTP endpoints and chained specialist handoffs (`execute_chained_handoff`) against adversarial security attacks, cross-tenant probing, secret exfiltration, and dependency degradation (`503`/`504`/`429`), while completing frontend error/rate-limit/accessibility regression tests.
2. **Detailed Implementation Tasks:**
   - Run adversarial HTTP + chained-handoff security test suite: poisoned intermediate specialist output passed into downstream specialist, forged IOC verdicts, prompt/log injection over HTTP JSON, cross-tenant `GET /api/v1/investigations/{other_tenant_id}` (`404`), `read_only` `POST` (`403`), tenant-override payload/header injection, and 10-format secret redaction across HTTP error responses and logs.
   - Verify frontend `HTTP 429` (`Retry-After` banner + manual retry), `503`/`504` controlled timeout degradation, partial-failure rendering of real serialized backend payloads, and keyboard/screen-reader accessibility on new pagination/deep-link controls.
   - Re-verify live Docker infrastructure (`verify.py` `4/4`) and, if host RAM and Ollama `:11434` permit, run bounded live Qdrant + `all-minilm` retrieval with specialist agents (honestly documenting `RAM-HOST-01` / stopped Ollama if still constrained).
3. **Developer-Wise Responsibilities:**
   - **Pranjal:** Lead HTTP + chained-handoff adversarial test suite (`test_day122_phase5_http_and_handoff_security.py`), validating zero bypasses and zero secret/tenant leakage.
   - **DJ:** Resolve any security/serialization defects discovered by Pranjal; verify rate-limiting headers (`Retry-After`, `X-Correlation-ID`), controlled timeout server `504` behavior, and Docker/Qdrant collection integrity.
   - **Shreyash:** Add Jest coverage for `HTTP 429` UI handling, real serialized partial-failure fixtures exported from DJ's backend tests, alert/incident deep-link sanitization, and responsive/a11y regressions.
4. **Technical Implementation Approach:** Use FastAPI `TestClient` / `httpx.AsyncClient` with `AGENTS_ROUTES_ENABLED=True` in isolated test fixtures plus real controlled local timeout sockets (never mocking security validation gates).
5. **Expected Files & Modules Affected:** `backend/tests/test_day122_phase5_http_and_handoff_security.py` (new), `frontend/src/__tests__/day122-phase5-http-parity-and-429.test.tsx` (new), targeted fixes in endpoints or `multi-agent-investigations-dashboard.tsx` if defects surface.
6. **Dependencies & Prerequisites:** Day 121 flag-gated routers and flat serializer completed.
7. **Cross-Developer Coordination Required:** Pranjal exports anonymized real backend JSON fixtures (completed, partial failure, `422`, `503`, `504`, `429`) for Shreyash's parity tests; DJ fixes any surfaced HTTP boundary defects before Day 123 E2E.
8. **Required Tests & Verification Evidence:** Passing adversarial backend suite, zero secret leaks (`SEC-ECHO`), zero cross-tenant leaks, passing frontend Jest + `tsc` + `lint`, `verify.py` `4/4`.
9. **Acceptance Criteria:** All adversarial HTTP and chained-handoff scenarios fail closed; `Retry-After` and `X-Correlation-ID` exposed cleanly; zero regressions in Phase 3–4 security suites.
10. **Risks, Blockers & Mitigation:** Local Ollama/RAM constraints (`RAM-HOST-01`) — keep deterministic specialist verification unblocked and classify any live `3.2B` LLM test separately as `BLOCKED` if `< 3 GB` free RAM.
11. **Estimated Complexity:** Medium–High.
12. **Expected Deliverables:** Passing HTTP & chained-handoff security test suite, verified frontend `429`/fixture parity tests, and infrastructure health log.

### Day 123 — Unintercepted Live Staging Multi-Agent Browser E2E, Full Regression & Week 18 Checkpoint

1. **Objective & Expected Outcome:** Replace the current `BLOCKED` live browser execution status with genuine unintercepted (`fetchInterceptionUsed=false`) live staging Edge CDP browser E2E proof across all 10 browser verification workflows against the flag-enabled staging backend, complete full backend + frontend regressions, and produce the unified Week 18 central integration checkpoint report.
2. **Detailed Implementation Tasks:**
   - Extend `frontend/scripts/staging-phase5-investigations-agents-e2e.cjs` (keeping `fetchInterceptionUsed=false`) to execute against isolated staging FastAPI (`AGENTS_ROUTES_ENABLED=True`, `--workers 1`, `:18000`) + built Next.js (`:13000`): (1) Alpha login (`200`), (2) `GET /api/v1/agents` (`200`, 6 real registered specialists), (3) `POST /api/v1/investigations` (`200`/`202`), (4) live status progression & flat specialist result rendering, (5) partial-failure presentation, (6) total-failure / `422` validation rejection, (7) `viewer_alpha` `read_only` `403` rejection, (8) explicit Sign Out stripping entity params & `analyst_beta` cross-tenant isolation (zero Alpha investigations visible), (9) wall-clock `60s` session expiry (`401`), and (10) `8/8` responsive/a11y viewports + storage/network hygiene (`0` Ollama/Qdrant/storage/console errors).
   - Run full backend Phase 5 + Phase 3–4 regression suites, full uncached frontend Jest regression, `npx tsc --noEmit`, `npm run lint`, default `:8000` `npm run build`, and full governance audit (`DEFAULT_OPENAPI_PATHS=44`, all default flags `False`).
   - Compile central Days 120–123 integration & verification checkpoint report with honest `LIVE` vs `BLOCKED` classification.
3. **Developer-Wise Responsibilities:**
   - **Shreyash:** Lead live unintercepted Edge CDP browser E2E execution, `8/8` responsive/a11y verification, full frontend regression (`tsc`, `lint`, Jest, `next build`), and Shreyash closeout report.
   - **DJ:** Operate isolated staging FastAPI (`--workers 1`), run full backend + infrastructure + governance audits, verify protected Qdrant collections remain untouched, and lead Week 18 central integration checkpoint.
   - **Pranjal:** Audit live browser network captures & backend responses to sign off zero secret leakage, zero cross-tenant visibility, immutable `advisory_only=True` / `action_authorization_granted=False`, and zero Phase 6 leakage.
4. **Technical Implementation Approach:** Sequential low-RAM staging run on isolated ports (`18000`/`13000`/`9225`), cleaning up all child processes and temporary profiles strictly in `finally`, then restoring default `http://localhost:8000` Next.js build.
5. **Expected Files & Modules Affected:** `frontend/scripts/staging-phase5-investigations-agents-e2e.cjs`, developer closeout reports, and `docs/security/integration/Phase5_Central_Integration_Days120-123_Report.md` (future central report).
6. **Dependencies & Prerequisites:** Days 120–122 completed and all adversarial/contract gates green.
7. **Cross-Developer Coordination Required:** Synchronized staging verification window and joint sign-off on formal Week 18 acceptance decision.
8. **Required Tests & Verification Evidence:** Unintercepted `LIVE` Edge CDP JSON report (`liveBackendInvestigationExecution="VERIFIED_LIVE"`), full uncached Jest, `tsc`, `lint`, `next build`, backend Phase 5 + Phase 3–4 pytest, `verify.py` `4/4`, and `GOVERNANCE_AUDIT=PASS`.
9. **Acceptance Criteria:** End-to-end live staging multi-agent flow verified without fetch interception (`0` cross-tenant leaks, `0` console/page/hygiene errors, `8/8` viewports); default production app remains safe (`44` paths, all default flags `False`); all regressions green.
10. **Risks, Blockers & Mitigation:** Low-RAM contention between Edge + Next.js + FastAPI + Ollama — run deterministic specialist backend first (zero `3.2B` model loaded) so live multi-agent API+UI verification succeeds reliably within `< 2 GB` free RAM, keeping `3.2B` LLM probes separately hardware-guarded.
11. **Estimated Complexity:** Medium–High.
12. **Expected Deliverables:** Verified live staging E2E harness & evidence log, complete regression outputs, and Week 18 formal integration report.

---

### Four-Day Sequencing Analysis (Days 120–123)

- **Overall Implementation Sequence:** `Day 120 (Tri-Party Contract Freeze + Storage ADR + PO Gate)` → `Day 121 (Flag-Gated Routers + Flat Serializer + Frontend Client Alignment)` → `Day 122 (HTTP & Chained-Handoff Adversarial Security + 429/Parity Regression)` → `Day 123 (Unintercepted Live Staging Browser E2E + Full Regression + Week 18 Checkpoint)`.
- **Dependencies Between Consecutive Days:**
  - Day 121 strictly depends on Day 120's frozen HTTP DTOs and Project Owner approval of `AGENTS_ROUTES_ENABLED=False`.
  - Day 122's HTTP adversarial tests depend on Day 121's flag-gated routers (chained in-process adversarial tests can begin right after Day 120).
  - Day 123's unintercepted live browser E2E strictly depends on Days 121–122 passing cleanly with zero open security defects.
- **Integration Checkpoints:**
  - *Checkpoint 1 (End of Day 120):* Frozen OpenAPI contract + ADR signed by DJ, Pranjal, Shreyash + Project Owner route-flag approval.
  - *Checkpoint 2 (End of Day 121):* Default `main.app` still `44` paths / `404`; flag-enabled ASGI tests green across `200`/`401`/`403`/`404`/`422`/`429`/`503`/`504`; frontend client aligned.
  - *Checkpoint 3 (End of Day 122):* Zero adversarial HTTP or chained-handoff bypasses; zero secret/tenant leaks; frontend `429` & real-fixture parity tests green.
  - *Checkpoint 4 (End of Day 123):* Unintercepted live staging browser E2E passes; full backend + frontend regressions green; formal Week 18 acceptance decision issued.
- **Shared Contract Decisions Required (Day 120 Gate):** Flat `specialist_results[]` serializer, `ceiling_timeout_seconds -> max_timeout_seconds`, non-null `error.code`, `admin` explicit tenant requirement, `X-Correlation-ID` body vs header, sync (`200`) vs async (`202`) & partial-failure (`200` vs `207`) HTTP status codes, and pagination wrapper (`items`, `total`, `limit`, `offset`, `has_more`).
- **Critical-Path Tasks:** Day 120 PO approval + DTO freeze → Day 121 flag-gated routers + flat serializer → Day 123 live unintercepted browser E2E.
- **Tasks That Can Run in Parallel:**
  - On Day 121: once DJ publishes the frozen OpenAPI stub, Shreyash's `agents-api.ts` alignment/deep-links and Pranjal's security verification checklist run in parallel with DJ's router implementation.
  - On Day 122: Pranjal's chained/HTTP adversarial tests, Shreyash's `429`/fixture/a11y Jest tests, and DJ's infra/timeout checks run in parallel.
- **Tasks That Must Wait for Approval or Prerequisites:** Mounting any route on default `main.app`, changing `DEFAULT_OPENAPI_PATHS=44`, executing Migration `014` or adding Migration `015+`, pulling Ollama models, enabling production AI, or starting any Phase 6 explainability work.
- **Mandatory Roadmap Work vs Optional Improvements:**
  - *Mandatory (Phase 5 Roadmap):* Frozen multi-agent HTTP contract, flag-gated RBAC/rate-limited advisory routers, chained-handoff adversarial validation, and unintercepted live staging E2E verification.
  - *Optional Improvements (Deferrable):* Redis-backed `IdempotencyLedger` adapter for multi-worker staging and SQL investigation persistence (requires separate Migration `015+` ADR and PO approval).
- **Expected Final Outcome After Day 123:** End-to-end verified, live-staging-tested Phase 5 multi-agent investigation API and frontend (`Frontend → Authenticated/RBAC/Rate-Limited API → Supervisor/Broker → 6 Real Specialists → Output Gate → Flat Response → UI`), closing the `UNMOUNTED-PHASE5-ROUTES-01` and live browser execution blockers in isolated staging while preserving all `False` production safety defaults and strict Phase 5 boundaries.
