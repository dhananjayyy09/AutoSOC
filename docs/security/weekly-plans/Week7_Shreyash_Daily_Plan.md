# AutoSOC — Week 7 Daily Implementation Plan (Shreyash: Next.js Frontend, TypeScript Contracts, UX & Browser E2E)

**Document Status:** `IN_PROGRESS — DAY 44–45 COMPLETE ON feature/shreyash/day44-45 (PENDING BACKEND ROUTE MOUNT)`
**Owner:** Shreyash *(Next.js App Router, TypeScript Contracts, API Client, Dashboard/Events/Alerts/Incidents/Auth UX, Responsive & Accessible UI, Jest + Real Browser E2E)*
**Phase:** Phase 2 — Security Data Layer *(Week 7, Days 43–49)*
**Target Baseline:** Branch `feature/shreyash/day44-45` from `develop` (`ae71479`, merged Day 43 baseline)
**Scope Notice:** Covers Shreyash-owned frontend contracts, API integration, UI components, accessibility, responsive layout, and frontend/browser tests. Never invent unimplemented backend endpoints, never store secrets in client logs, and do **not** implement Phase 3 UI workflows (LLM chat/auto-remediation execution, attack graph, live TI config UI beyond placeholder/Phase 2 boundaries).

---

## Gate Prerequisite Before Day 43 Code Changes
Per [Week7_Implementation_Plan.md](file:///C:/Users/ACER/Downloads/AutoSOC/docs/security/weekly-plans/Week7_Implementation_Plan.md) Â§1.3, Week 7 code awaits maintainer formal acceptance (`Formally Accepted? Yes`) of Week 6 (`a4edfb5`, reconciling Edge Chromium vs Chrome DevTools browser verification policy). **Day 43 conducts contract alignment and real-time transport confirmation only.**

---

## Day 43 â€” Day 42 Acceptance Alignment, Real-Time Protocol Lock & TypeScript Contract Audit

### Daily Objectives
1. **Real-Time Protocol Confirmation with DJ:**
   - Evaluate UX latency, reconnect behavior, auth ticket handling (`WS` pre-accept ticket vs standard `Bearer` polling headers), and hidden-tab throttling:
     - **If Incremental REST Polling (`/api/v1/alerts?since=<utc_iso>`):** Default interval `3sâ€“5s`, pause/backoff via `document.visibilityState`, manual Refresh trigger, deterministic cursor deduplication by `alert_id`.
     - **If WebSocket (`/ws/alerts`) Confirmed:** Obtain short-lived single-use WS ticket (`POST /api/v1/auth/ws-ticket`) right before `new WebSocket(...)` (never embed persistent JWT in URL!), handle disconnect/backoff, and run `?since=` catch-up query on open/reconnect.
2. **Audit & Prepare Contract Reconciliation in `frontend/src/types/index.ts`:**
   - Identify breaking discrepancies in existing Phase 1 draft types (`L722â€“752`):
     - Replace draft `AlertStatus` (`"open" | "investigating" | "resolved" | "false_positive"`) with authoritative Week 7 enum: `"open" | "acknowledged" | "closed" | "false_positive"`.
     - Replace draft `IncidentStatus` (`"open" | "triaged" | "contained" | "resolved" | "closed"`) with authoritative Week 7 enum: `"new" | "investigating" | "contained" | "closed" | "false_positive"`.
     - Reconcile `Alert`, `Incident`, `PipelineStats`, and `AuthSession` TypeScript contracts to match DJ's snake_case backend payloads (numeric `severity: 1..5` + safe badge formatter, `dedup_hash`, `count`, `rule_family`, `event_ids`, `detection_result_ids`, `first_seen_at`, `last_seen_at`, `timeline`, nullable `llm_triage_summary`, `llm_recommended_actions`).
3. **Check Existing Test Compatibility:** Audit existing Day 6â€“42 frontend test files (`src/__tests__/`) to confirm updating `Alert` / `Incident` / `AlertStatus` / `IncidentStatus` introduces zero unexpected failures across the 432-test baseline.

### Acceptance Criteria
- Written agreement with DJ & Pranjal on Alert/Incident/Stats/Auth DTOs, RBAC frontend behavior (`Read-Only` read-only banners/disabled mutation controls), and confirmed real-time protocol.

### Day 43 Execution & Gate-Hold Audit Report *(Read-Only â€” Hard Gate Triggered)*
1. **Git Preflight:**
   - **Repo Root / Branch / HEAD:** `C:/Users/ACER/Downloads/AutoSOC` | `develop` (`origin/develop`) at `a4edfb5` (`merge: integrate AutoSOC Day 42`, merging `509ba25` `origin/integration/day42`; ancestors `fefa483`, `c221c45`, `feb0be4`). Note: `origin/feature/pranjal/day43` also points to `a4edfb5`; stale `feature/dj/day42` is at `96c3e0d` and `feature/shreyash/day42` is at `feb0be4`.
   - **Working Tree / Stashes:** `git diff --stat` and `git diff --cached --stat` are empty (`MERGE_HEAD` = `False`, `rebase-merge` = `False`); `git ls-files --others --exclude-standard` lists only the four Week 7 draft planning files (`docs/security/weekly-plans/Week7_*.md`). Preserved existing stashes `stash@{0}` (`develop`) and `stash@{1}` (`feature/shreyash/day2-frontend`).
2. **Week 6 Acceptance Status:** **`NOT FORMALLY ACCEPTED` (Hard Gate Triggered).** Although `509ba25` merged into `develop` (`a4edfb5`), [day42_integration_report.md](file:///C:/Users/ACER/Downloads/AutoSOC/docs/security/integration/day42_integration_report.md) Â§15 explicitly records `Formally Accepted? No` and `Chrome DevTools: BLOCKED`, and Week 7 planning docs remain `DRAFT â€” BLOCKED_PENDING_WEEK6_ACCEPTANCE`. Per Day 43 Section 1 Hard Gate, **only read-only inspection and verification were performed; zero Week 7 frontend features were implemented.**
3. **Existing Components Inspected (Reusable Inventory):**
   - **Shell & Layout:** [dashboard-shell.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/components/layout/dashboard-shell.tsx), [sidebar.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/components/layout/sidebar.tsx) (already routes `/alerts`, `/incidents`, `/events`, `/detections`, `/dashboard`; static `SOC Operator / Level 1 Analyst` card), [top-nav.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/components/layout/top-nav.tsx) (unwired search input + static notification bell icon).
   - **UI Primitives & Pages:** [severity-badge.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/components/ui/severity-badge.tsx), [loading-state.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/components/ui/loading-state.tsx), [error-state.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/components/ui/error-state.tsx), [empty-state.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/components/ui/empty-state.tsx), [table.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/components/ui/table.tsx), [health-check.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/components/health-check.tsx). Route pages [alerts/page.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/app/(dashboard)/alerts/page.tsx), [incidents/page.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/app/(dashboard)/incidents/page.tsx), [dashboard/page.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/app/(dashboard)/dashboard/page.tsx), and [login/page.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/app/login/page.tsx) are currently static stubs.
   - **Events & Detections Modules:** [events/page.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/app/(dashboard)/events/page.tsx), [normalized-event-explorer.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/events/normalized-event-explorer.tsx) (URL `?search=` hydration, IP/domain/source/category/severity/time filters, bounded pagination `limit 1..100`, `offset 0..10000`), [normalized-event-view.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/events/normalized-event-view.tsx), [detection-dashboard.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/detections/detection-dashboard.tsx), [detection-results-panel.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/detections/detection-results-panel.tsx), [detection-result-detail-panel.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/detections/detection-result-detail-panel.tsx), [sigma-catalog-panel.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/detections/sigma-catalog-panel.tsx), [detection-lifecycle-controls.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/detections/detection-lifecycle-controls.tsx), and [detection-status-badge.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/detections/detection-status-badge.tsx) (reusable pattern for alert/incident lifecycle controls, `409` conflict recovery, and UTC timestamp formatting).
   - **API Client & Request Hooks:** [api.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/lib/api.ts) (`ApiClient`, `ApiError` handling `400`/`401`/`403`/`404`/`409`/`413`/`422`/`429`/`5xx`, `redactSensitiveText`, `sanitizeOperationalText`, `sanitizeBoundedDetectionJson`), [use-api-request.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/hooks/use-api-request.ts) (unmount/stale-request safe async hook), [error-classification.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/hooks/error-classification.ts). Note: `ApiError.userMessage` for HTTP `409` currently hardcodes a duplicate `ingestion_id` message and will require context-aware status conflict messaging for Alert/Incident transitions.
4. **API Contracts Reviewed:**
   - Verified zero backend Week 7 routes (`/api/v1/alerts*`, `/api/v1/incidents*`, `/api/v1/stats/pipeline`, `/api/v1/auth*`, `/ws/alerts`, or root `/api/v1/events`) exist yet in [router.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/app/api/v1/router.py) or [events.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/app/api/v1/endpoints/events.py) (`app/alerts/`, `app/incidents/`, `app/auth/`, `app/audit/` are empty stubs).
   - Verified critical contract mismatches between [frontend/src/types/index.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/types/index.ts#L722-L752) Phase 1 drafts and backend contracts: `AlertStatus` draft uses `"open" | "investigating" | "resolved" | "false_positive"` vs backend `AlertStatusEnum` `"open" | "acknowledged" | "closed" | "false_positive"`; `IncidentStatus` draft uses `"open" | "triaged" | "contained" | "resolved" | "closed"` vs Week 7 FSM `"new" | "investigating" | "contained" | "closed" | "false_positive"`; draft `Alert`/`Incident` types use camelCase + string severities instead of AutoSOC's standard `snake_case` + numeric `severity (1..5)`.
5. **Coordination with DJ & Pranjal (Pending Formal Freeze):**
   - **With DJ:** Freeze Week 7 REST endpoints (including `/api/v1/events` + `/api/v1/events/{event_id}` alongside preserved `/api/v1/events/normalized*`), `snake_case` response/error DTOs, `401`/`403`/`409`/`422`/`429` (`Retry-After`) semantics, GIN full-text `command_line`/`domain` search parameters, and `auth`/Bearer vs CSRF session behavior before modifying `src/types/index.ts` or `src/lib/api.ts`.
   - **With Pranjal:** Lock canonical `derive_rule_family()` resolution (needed because [sigma_engine.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/app/detection/sigma_engine.py#L950) stores 36-char Sigma UUIDs in `detector_id`), dedup timestamp fallback (`event_timestamp -> source_event_ref.timestamp -> created_at`), `min_severity_to_alert`, and MITRE/explanation redaction guarantees.
6. **Real-Time Protocol Decision (`Pending DJ + Pranjal Confirmation`):**
   - No live real-time decision is locked in code yet (`GET /api/v1/alerts` and `/ws/alerts` do not exist). Frontend assessment recommends **authenticated incremental REST polling (`GET /api/v1/alerts?since=<utc_iso>` with `?since=` cursor dedup & tab-visibility throttling) as the required baseline**, enabling `WS /api/v1/ws/alerts` only if DJ confirms pre-accept single-use Redis WS tickets (`POST /api/v1/auth/ws-ticket` + strict `Origin` validation, no URL JWT tokens) and Redis Pub/Sub backfill compatibility.
7. **UI Foundation Completed:** **None (Read-Only Gate Hold)** â€” Zero Week 7 frontend code, components, types, API client methods, or placeholder mocks added.
8. **Files Changed:**
   - **Modified Tracked Files:** `0` (`git diff --stat` empty; `frontend/` and `backend/` completely untouched).
   - **Documentation Updated:** [Week7_Shreyash_Daily_Plan.md](file:///C:/Users/ACER/Downloads/AutoSOC/docs/security/weekly-plans/Week7_Shreyash_Daily_Plan.md) (untracked draft updated with this Day 43 read-only preflight/audit record).
9. **Tests & Exact Verification Results (Week 6 Baseline Check on `develop @ a4edfb5`):**
   - `npx tsc --noEmit`: **PASS** (exit `0`).
   - `npm run lint` (`eslint`): **PASS** (exit `0`).
   - `npx jest --runInBand`: **PASS** (`38/38` suites passed, `432/432` tests passed, `0` snapshots, `79.079 s`).
   - `npm run build` (`next build`, Next.js `16.4.6` Turbopack): **PASS** (exit `0`, `17/17` static pages generated cleanly).
10. **Browser Verification Status:** **Not executed on Day 43** (no Week 7 UI changes made under hard gate). Host binary check confirmed Google Chrome (`chrome.exe`) is absent on host (`False` across standard install paths), while Microsoft Edge (`msedge.exe`) is present (`True`); therefore host Chrome DevTools remains unavailable and Edge Chromium CDP stays distinct when browser verification resumes.
11. **Limitations:** Formal Week 6 maintainer acceptance missing; Week 7 backend endpoints, database schemas, Auth/RBAC middleware, and real-time alert transport remain unimplemented; `alert_id` vs `event_id` deep-link routes cannot be tested end-to-end until Week 7 backend contracts freeze.
12. **Day 44 Advisory Recommendation *(Do Not Start Until Gate Unblocked)*:**
    - First obtain maintainer Week 6 closeout sign-off (`day42_integration_report.md` Â§15 `Formally Accepted? Yes`) and resolve the Edge vs Chrome browser policy, then cut fresh `feature/shreyash/day43` / `feature/shreyash/day44` branches from `develop` (`a4edfb5`).
    - Lock DJ/Pranjal/Shreyash Day 43 ADRs (`Alert`/`Incident`/`Stats`/`Auth` `snake_case` DTOs, canonical `AlertStatus`/`IncidentStatus`, `rule_family`, and `?since=` vs `/ws/alerts` transport) **before** updating `frontend/src/types/index.ts`, adding sanitized `src/lib/api.ts` methods, or replacing `/alerts`, `/incidents`, `/dashboard`, and `/login` stubs.

### Day 43 Implementation Report *(Week 6 Accepted — Frontend Contracts & API Integration Foundations)*
1. **Verified Baseline & Git State:** Started atop `develop...origin/develop` (`fb35941`, `merge: integrate AutoSOC Day 43` atop Day 42 `a4edfb5`), with `feature/shreyash/day43` already present at `fe52069`. During the session, a parallel workspace action checked out `feature/dj/day43` (`fb35941`) and added DJ's proposed Day 43 backend contract files (`backend/app/alerts/schemas.py`, `backend/app/incidents/schemas.py`, `dedup_contract.py`, `_contract_utils.py`, `Week7_DJ_Daily_Plan.md`). All branches, stashes (`stash@{0}`, `stash@{1}`), and DJ's backend/planning files were preserved completely untouched; zero commits or pushes occurred.
2. **Contracts Implemented & Reconciliation Status (`frontend/src/types/index.ts`):**
   - **Aligned With Backend (`backend/app/detection/schemas.py` & DJ's `PROPOSED_PENDING_CROSS_DEVELOPER_SIGN_OFF` schemas):**
     - `AlertStatus` (`"open" | "acknowledged" | "closed" | "false_positive"`), `AlertLifecycleStatus`, `Alert` (`snake_case`, numeric `severity: 1..5`, nullable `rule_id`/`model_id`/`user`/`source_ip`/`destination_ip`/`assigned_to`/`explanation`), `AlertSortField`, `AlertQueryParams` (including `incident_id`, `sort_by`, and planned realtime `since` cursor), `AlertListResponse`, and `AlertStatusUpdateRequest` (supporting `status`, `expected_previous_status`, `reason`, `assigned_to`, `notes`). Retired conflicting Phase 1 draft values (`"investigating"`, `"resolved"`).
     - Added DJ's proposed Week 7 DTO mirrors marked `@provisional`: `AlertResponse`, `AlertDetailResponse`, `AlertStatusUpdateResponse`, `IncidentSortField`, `IncidentResponse`, `IncidentDetailResponse`, `IncidentStatusUpdateRequest`, `IncidentStatusUpdateResponse`, and updated `PipelineStatsResponse` to explicitly type DJ's 7 counter fields (`raw_events_total`, `normalized_events_total`, `detection_results_total`, `alerts_total`, `open_alerts_total`, `incidents_total`, `open_incidents_total`, `sigma_enabled`, `generated_at`) alongside bounded generic `metrics`.
     - Reconciled `IncidentStatus` (`"new" | "investigating" | "contained" | "closed" | "false_positive"`) and `ALLOWED_INCIDENT_TRANSITIONS` (`new -> investigating`, `investigating -> contained | false_positive`, `contained -> closed`) cleanly with DJ's `backend/app/incidents/schemas.py`.
   - **Provisional / Unresolved Pending Day 44 Cross-Developer ADR Lock & Backend Implementation:**
     - Earlier `Incident` (`detection-pipeline.md` §3.7 `assigned_analyst`, `llm_triage_summary`, `timeline`) vs DJ's `IncidentResponse` (`rule_family`, `primary_host`, `assigned_to`, `grouping_window_seconds`); Alert `PATCH /api/v1/alerts/{id}` docstring vs `/status` route suffix; live `DetectorType` (`"rule_sigma"` etc.) vs Week 7 `rule_family` derivation; `AuthRole`/`AuthUser` (`backend/app/auth/` empty); and `Week7EventQueryParams` root `/api/v1/events` + FTS `command_line` filter (live backend exposes `/api/v1/events/normalized`).
     - Added `ApiErrorContext` and extended `AsyncState<T>` / `AsyncUiViewState`.
3. **API Client Foundations & Error Handling (`frontend/src/lib/api.ts`, `error-classification.ts`, `use-api-request.ts`):**
   - Added contextual HTTP `409` handling (`ApiError.context`, `ApiError.getConflictMessage()`, `inferApiErrorContext()` matching both `PATCH /{id}` and `/{id}/status` for alerts/incidents, `resolveHttpConflictMessage()`, `classifyContextualApiFailure()`) preventing `"Duplicate ingestion ID"` copy from leaking onto `alert_lifecycle`, `incident_lifecycle`, `detection_lifecycle`, or general `resource` `409` conflicts while keeping legacy `ingestSecurityEvent` / `new ApiError(409, ...)` compatibility intact.
   - Added HTTP `429 Retry-After` parsing (`retryAfterSeconds`), `AbortController` cancellation for superseded/unmounted calls + `reset()` in `useApiRequest`, and `resolveAsyncUiViewState`.
   - Implemented Week 7 endpoint constants (`WEEK7_EVENTS_ENDPOINT`, `ALERTS_ENDPOINT`, `INCIDENTS_ENDPOINT`, `INCIDENT_STATUS_ENDPOINT_SUFFIX`, `PIPELINE_STATS_ENDPOINT`), transition validators (`ALLOWED_ALERT_TRANSITIONS`, `ALLOWED_INCIDENT_TRANSITIONS`), allowlisted sort sets (`VALID_ALERT_SORT_FIELDS`, `VALID_INCIDENT_SORT_FIELDS`), bounded query builders (`buildWeek7EventsQueryString`, `buildAlertsQueryString`, `buildIncidentsQueryString`), safe resource path builders (`buildIncidentStatusEndpoint` etc.), bounded domain normalizers (`normalizeProvisionalAlert`, `normalizeProvisionalIncident`, `normalizePipelineStatsResponse` rejecting booleans for counts, `normalizeProvisionalAuthUser`), and isolated `@provisional` HTTP wrappers (`queryEventsV2Provisional`, `fetchEventByIdV2Provisional`, `queryAlertsProvisional`, `fetchAlertByIdProvisional`, `updateAlertStatusProvisional`, `queryIncidentsProvisional`, `fetchIncidentByIdProvisional`, `fetchPipelineStatsProvisional`) propagating real errors cleanly.
4. **Search / Filter Contracts & Realtime Decision Status:**
   - Query builders enforce bounded `limit` (`1..100`), bounded `offset` (`0..10000`), `MAX_SEARCH_LENGTH = 128`, domain canonicalization, control-character rejection, integer severity (`1..5`), and strict status/sort enum checks.
   - **Realtime Protocol Decision:** Still **unconfirmed by team ADR** (matching DJ's Day 43 ADR item #4). Continue recommending **authenticated incremental REST polling (`/api/v1/alerts?since=<utc_iso>`)** as Week 7 baseline (with `?since=` cursor dedup, tab-visibility backoff, and cancellation via `AbortSignal`; `/ws/alerts` viable only with pre-accept single-use Redis WS ticket auth and `?since=` catch-up). Zero polling loops or WebSocket runtimes were implemented.
5. **Files Changed (Shreyash Scope):**
   - [frontend/src/types/index.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/types/index.ts)
   - [frontend/src/hooks/error-classification.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/hooks/error-classification.ts)
   - [frontend/src/hooks/use-api-request.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/hooks/use-api-request.ts)
   - [frontend/src/lib/api.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/lib/api.ts)
   - [frontend/src/__tests__/day43-week7-contracts.test.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/__tests__/day43-week7-contracts.test.ts) *(new)*
   - [docs/security/weekly-plans/Week7_Shreyash_Daily_Plan.md](file:///C:/Users/ACER/Downloads/AutoSOC/docs/security/weekly-plans/Week7_Shreyash_Daily_Plan.md)
6. **Tests & Exact Verification Results:**
   - `npx tsc --noEmit`: **PASS** (`exit 0`).
   - `npm run lint` (`eslint`): **PASS** (`exit 0`, 0 errors, 0 warnings).
   - Focused Jest (`npx jest src/__tests__/day43-week7-contracts.test.ts --no-cache`): **PASS** (`1/1` suite, `13/13` tests passed, `0` failed, `0` skipped, `9.278 s`).
   - Full Jest (`npx jest --runInBand`): **PASS** (`39/39` suites, `445/445` tests passed, `0` failed, `0` skipped, `0` snapshots, `86.947 s`).
   - Production build (`npm run build`, Next.js `16.4.6` Turbopack): **PASS** (`exit 0`, `17/17` static pages generated cleanly).
7. **Browser Verification Evidence:**
   - **Browser Used:** Headless **Microsoft Edge Chromium `Edg/158.0.4370.45`** via CDP against `next start` (`127.0.0.1:3099`). Google Chrome (`chrome.exe`) is not installed on host, so Chrome-specific DevTools verification remains unavailable and is reported distinctly from Edge Chromium.
   - **Checks Passed (`0` uncaught runtime exceptions):** `15/15` viewport checks (`1440×900` desktop, `768×1024` tablet, `390×844` mobile across `/dashboard`, `/events`, `/detections`, `/alerts`, `/incidents` -> `scrollWidth === innerWidth`, `overflowPx: 0`), keyboard `Tab` focus on `#main-content` skip link with visible `2px` focus ring, WAI-ARIA `[role="tab"]` `ArrowRight` switching to `Per-Event Results (Sigma / ML)`, honest `role="alert"` error banners when backend `8000` is stopped (`Try Again` buttons) + honest `/alerts` & `/incidents` empty states, URL `?search=demo-day43-probe` hydration, and `history.back()` / `history.forward()` / `Page.reload()` persistence.
8. **Limitations & Blockers:** Backend Week 7 endpoints (`/api/v1/events` root alias, `/alerts*`, `/incidents*`, `/stats/pipeline`, `/auth*`, `/ws/alerts`), DB migrations `010+`, RBAC/rate-limit middleware, and Day 44 cross-developer contract sign-off (`PROPOSED_PENDING_CROSS_DEVELOPER_SIGN_OFF` across DJ/Pranjal/Shreyash) remain open.
9. **Day 44 Advisory *(Do Not Start Automatically)*:** Lock the open Day 43 ADRs (`Alert`/`AlertResponse` & `Incident`/`IncidentResponse` convergence, `PATCH /alerts/{id}` vs `/alerts/{id}/status`, `rule_family`, `?since=` vs `/ws/alerts`, Auth/RBAC middleware) with DJ and Pranjal, finalize `api.ts` contracts once routes mount, and proceed to Day 44–45 `/login`, GIN FTS `/events` search, and `/alerts` triage queue integration without advancing into Phase 3 scope.

---

## Day 44 â€” TypeScript Contracts, API Client Methods, Sanitizers & Auth Session Scaffolding

### Daily Objectives
1. **Authoritative Types (`frontend/src/types/index.ts`):**
   - Update `AlertStatus`, `Alert`, `AlertListResponse`, `AlertStatusUpdateRequest`, `IncidentStatus`, `Incident`, `IncidentListResponse`, `IncidentStatusUpdateRequest`, `PipelineStatsResponse`, `AuthUser`, `AuthRole` (`"admin" | "senior_analyst" | "analyst" | "read_only" | "service"`), `LoginRequest`, `LoginResponse`, and real-time connection state types (`"live" | "polling" | "reconnecting" | "degraded" | "unauthorized"`).
2. **API Client & Bounded Sanitizers (`frontend/src/lib/api.ts`):**
   - Add client functions preserving existing `ApiError` / `classifyApiFailure` / `redactSensitiveText` / `sanitizeOperationalText` safety guarantees:
     - Auth: `loginOperator`, `refreshAuthSession`, `logoutOperator`, `fetchCurrentUser` (+ Bearer header injector without storing raw tokens in component logs or URLs).
     - Events (compatible with both `/api/v1/events` & `/api/v1/events/normalized`): support dedicated FTS parameters (`command_line` / `search`, `domain`, `host`, `source`, `source_ip`, `destination_ip`, `severity`, `start_time`, `end_time`).
     - Alerts: `fetchAlerts`, `fetchAlertsSince`, `fetchAlertById`, `updateAlertStatus` (+ client-side valid status transition & length/UUID validators matching backend bounds).
     - Incidents: `fetchIncidents`, `fetchIncidentById`, `updateIncidentStatus`.
     - Pipeline Stats: `fetchPipelineStats`.
   - Reuse existing Day 38â€“39 bounded JSON/text sanitizers so malicious alert `title`, `description`, `command_line`, or `domain` values are safely redacted and bounded.
3. **Contract Unit Tests (`src/__tests__/day44-week7-contracts.test.ts`):** Test client validation, malformed payload normalization, secret redaction, `401`/`403`/`409`/`422`/`429` (`Retry-After`) error classification, and transition map guards.

### Acceptance Criteria
- Zero TypeScript errors, all new client contracts + sanitizers covered by passing Jest tests without modifying Week 6 detection panels unnecessarily.

### Day 44 Execution & Gate-Hold Audit Report *(Read-Only — Hard Gate Triggered)*
1. **Acceptance Gate Verdict & Evidence:** **`BLOCKED — READ-ONLY INSPECTION ONLY` (`DRAFT — BLOCKED_PENDING_WEEK6_ACCEPTANCE`)**. All six Day 44 pre-implementation gate conditions remain unmet on `develop`:
   - **Week 6 formal acceptance & approved baseline:** Missing. [day42_integration_report.md](file:///C:/Users/ACER/Downloads/AutoSOC/docs/security/integration/day42_integration_report.md) (§15) still records `Formally Accepted? No` and `Chrome DevTools: BLOCKED`; [Week7_Implementation_Plan.md](file:///C:/Users/ACER/Downloads/AutoSOC/docs/security/weekly-plans/Week7_Implementation_Plan.md) remains `DRAFT — BLOCKED_PENDING_WEEK6_ACCEPTANCE`. No newer formal acceptance commit or maintainer sign-off exists in `git log`, `docs/`, or `docs/security/integration/`.
   - **DJ Day 43 report & backend Week 7 contracts:** Missing. [Week7_DJ_Daily_Plan.md](file:///C:/Users/ACER/Downloads/AutoSOC/docs/security/weekly-plans/Week7_DJ_Daily_Plan.md) has no Day 43 report, no `feature/dj/day43` branch exists locally or on `origin`, `backend/app/alerts/__init__.py`, `incidents/__init__.py`, `auth/__init__.py`, and `audit/__init__.py` remain empty, `backend/app/db/migrations/` stops at `009`, `backend/requirements.txt` contains no auth/JWT/rate-limit packages, and [router.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/app/api/v1/router.py) exposes zero `/api/v1/alerts*`, `/api/v1/incidents*`, `/api/v1/stats/pipeline`, `/api/v1/auth*`, `/ws/alerts`, or root `/api/v1/events` routes.
   - **Alert & Incident DTO freeze / Canonical statuses / Auth & error contracts / Real-time ADR:** Unfrozen and unresolved. [Week7_Pranjal_Daily_Plan.md](file:///C:/Users/ACER/Downloads/AutoSOC/docs/security/weekly-plans/Week7_Pranjal_Daily_Plan.md) (commit `eeb0d77`) explicitly flags unresolved `rule_family` collision (`6d4a8e21-8f2c` across all 40 Sigma UUIDs), empty `app/auth/__init__.py` RBAC blocker, and unresolved `AlertStatusEnum` vs `frontend/src/types/index.ts` enum naming conflicts. [architecture-decisions.md](file:///C:/Users/ACER/Downloads/AutoSOC/docs/architecture/architecture-decisions.md) contains no Week 7 ADRs, and neither `/api/v1/alerts?since=` nor `/ws/alerts` has joint confirmation.
2. **Repository Root, Branch, HEAD & Baseline:**
   - **Root:** `C:/Users/ACER/Downloads/AutoSOC`
   - **Current Branch / Upstream / HEAD:** `develop...origin/develop` at `fb35941` (`merge: integrate AutoSOC Day 43`, integrating `4d421ab` `origin/integration/day43`, merging `7d042ca` / `eeb0d77` Pranjal Day 43 and `fe52069` Shreyash Day 43 atop `a4edfb5` Day 42).
   - **Code Parity Verified (`a4edfb5..fb35941`):** `git diff --stat a4edfb5..fb35941 -- backend/ frontend/src/` is empty (`0` backend or frontend source changes during Day 43). Working tree prior to updating this report was completely clean; stashes `stash@{0}` and `stash@{1}` remain intact.
3. **Frozen API Contracts Used:** **None** — Zero Week 7 API contracts are frozen. Verified that `PipelineStatsResponse`, `AuthUser`, `AuthRole`, `AlertListResponse`, and `IncidentListResponse` do not exist in [frontend/src/types/index.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/types/index.ts), while lines `724–752` still contain conflicting Phase 1 camelCase drafts (`AlertStatus = "open" | "investigating" | "resolved" | "false_positive"`, `IncidentStatus = "open" | "triaged" | "contained" | "resolved" | "closed"`). Per Section 2 and Section 4 rules, no contracts were guessed or modified.
4. **Files Changed:**
   - **Modified Files:** `docs/security/weekly-plans/Week7_Shreyash_Daily_Plan.md` only (this Day 44 read-only gate-hold report).
   - **Untouched:** `0` changes to `frontend/` source/types/API client/tests/dependencies/config, `0` changes to `backend/`, `0` changes to `ChangeLog.md`, `Decisions.md`, `Flow.md`, the roadmap, or DJ's/Pranjal's daily plans.
5. **Tests & Exact Verification Results (Untouched Baseline on `develop @ fb35941`):**
   - `npx tsc --noEmit`: **PASS** (exit `0`).
   - `npm run lint` (`eslint`): **PASS** (exit `0`).
   - `npx jest --runInBand`: **PASS** (`38/38` suites passed, `432/432` tests passed, `0` failed, `0` skipped, `0` snapshots, `80.963 s`).
   - `npm run build` (`next build`, Next.js `16.4.6` Turbopack): **PASS** (exit `0`, `17/17` static routes compiled and prerendered cleanly).
6. **Browser Verification Status:** **Not executed** — Hard-gated read-only inspection made zero UI or client changes. (Prior host binary audit confirmed `chrome.exe` absent and Edge `msedge.exe` present on this workstation.)
7. **Limitations & Unresolved Dependencies:**
   - Missing formal Week 6 maintainer acceptance and browser E2E sign-off decision (`day42_integration_report.md` §15).
   - Missing DJ Day 43 schema/API/Auth/RBAC/CSRF/Rate-Limit deliverables and empty `backend/app/{alerts,incidents,auth,audit}` packages.
   - Missing joint ADR locks across DJ, Pranjal, and Shreyash for snake_case `Alert`/`Incident`/`Stats`/`Auth` DTOs, `AlertStatus`/`IncidentStatus`, Sigma `rule_family`, contextual HTTP `409` semantics, and real-time alert protocol (`?since=` vs `/ws/alerts`).
8. **Git Safety Confirmation:** Did not create `feature/shreyash/day44` (accepted baseline unavailable), touched zero code or other developers' files, kept `stash@{0}` / `stash@{1}` intact, and performed zero commits, merges, resets, cleans, force-pushes, or remote pushes.
9. **Day 45 Advisory Recommendation *(Blocked Pending Gate & Contract Freeze)*:**
   - Obtain formal Week 6 closeout approval from the maintainer and publish DJ/Pranjal/Shreyash joint ADRs covering backend DTOs, canonical `AlertStatus`/`IncidentStatus`, `rule_family` derivation, Auth/RBAC + HTTP `401`/`403`/`409`/`422`/`429` error contracts, and confirmed real-time transport (`?since=` baseline vs ticketed `/ws/alerts`).
   - Only after the gate clears: cut `feature/shreyash/day44` (or `day45`) from the formally accepted `develop` baseline, reconcile `frontend/src/types/index.ts` + bounded sanitized client helpers & contextual `409` handling in `frontend/src/lib/api.ts` + contract tests (Day 44 backlog) before advancing into Day 45 `/login` role shell and GIN FTS `/events` search integration.

---

## Combined Day 44 & Day 45 — Alerts UI, Incidents UI, Events Search Upgrade, Auth/Shell, Dashboard Stats & Realtime Polling

### Combined Plan, Tasks, Dependencies & Backend Gates
- **Baseline:** Accepted Day 43 `develop` (`ae71479`), preserving canonical `snake_case` DTOs (`AlertResponse`, `AlertDetailResponse`, `IncidentResponse`, `IncidentDetailResponse`, `PipelineStatsResponse`), `AlertStatus` (`open | acknowledged | closed | false_positive`), `IncidentStatus` (`new | investigating | contained | closed | false_positive`), strict FSMs, query builders, and all existing `445` tests.
- **Day 44 Tasks (Alerts Workflow UI):**
  1. Build `frontend/src/features/alerts/` (`AlertStatusBadge`, `AlertStatusControls`, `AlertDetailPanel`, `AlertsDashboard`, barrel export) and wire `src/app/(dashboard)/alerts/page.tsx`.
  2. Support URL sync (`?alertId=`, `?incident_id=`, `?status=`), `status`/`severity`/`min_severity`/`host`/`incident_id`/UTC range/`search`/sort filters, bounded pagination (`offset` reset on filter change), occurrence count (`×N`), linked `event_ids`, redacted evidence, related `incident_id` deep-link, lifecycle history, strict FSM transition buttons (no optimistic status flip, in-flight lock, `409` recovery), and fail-closed RBAC gating (`analyst`+ only; `read_only` and unauthenticated/404-auth hide controls cleanly).
- **Day 45 Tasks (Incidents, Events, Realtime, Auth & Dashboard):**
  1. Build `frontend/src/features/incidents/` (`IncidentStatusBadge`, `IncidentStatusControls`, `IncidentDetailPanel`, `IncidentsDashboard`, barrel export) and wire `src/app/(dashboard)/incidents/page.tsx` with related alert links (`/alerts?alertId=...`, `/alerts?incident_id=...`), event links (`/events?search=...`), Phase 2 boundary notes (`llm_triage_summary: null`, `llm_recommended_actions: []`), and honest read-only FSM notice until `PATCH /api/v1/incidents/{incident_id}/status` mounts.
  2. Upgrade `frontend/src/features/events/normalized-event-explorer.tsx` with `command_line` search mapped cleanly to live `/api/v1/events/normalized` (`search=` + exact `domain=`, rejecting unknown `?command_line=` conflicts via Clear Search & inline validation) plus compact row command-line preview.
  3. Implement `frontend/src/hooks/use-realtime-alerts.ts` (`GET /api/v1/alerts?since=<utc_iso>`, 2s overlap cursor + bounded page drain, dedup/in-place merge by `alert_id`, `AbortController`, no overlapping polls, exponential backoff + `Retry-After`, visibility pause/resume, clean halt on `401`/`403`/`404`).
  4. Build `frontend/src/features/auth/` (`AuthProvider` at `src/app/layout.tsx` + nested test safety, in-memory Bearer token only), accessible `/login` (`app/login/page.tsx` with SPA `useRouter().push()` redirect preserving in-memory session), role-aware `Sidebar`/`TopNav`, and `PipelineStatsPanel` + `Recent Alerts Feed` on `/dashboard` (keeping truthful `"No security events yet"` empty state on zero raw events).
- **Backend Dependency Status Gate on `develop @ ae71479`:** Committed `develop @ ae71479` `backend/app/api/v1/router.py` mounts only `system`, `events`, `detections`, `llm`; Week 7 REST routes remain isolated behind `@provisional` helpers without faking success or Phase 3 behavior. *(Note: during this session, a parallel DJ session checked out `feature/dj/day44-45` at `ae71479` in the shared workspace and added uncommitted `backend/` Week 7 changes; Shreyash's frontend verification ran strictly against the `ae71479` contract/offline state and CDP fixture responses without modifying or testing DJ's concurrent uncommitted backend edits.)*

### Acceptance Criteria
- Zero TypeScript errors, zero ESLint errors/warnings (`react-hooks/refs`, `react-hooks/set-state-in-effect`), clean Next.js production build, 100% Jest pass rate across baseline + new Day 44–45 suites, real Chromium responsive/accessibility/offline/interactive CDP checks passing, and full limitation-to-test traceability documented.

### Verification Commands
```powershell
Set-Location c:\Users\ACER\Downloads\AutoSOC\frontend
npx tsc --noEmit
npm run lint
npx jest --runInBand
npm run build
```

### Combined Day 44–45 Implementation & Verification Report

1. **Git State & Branch:** Cut `feature/shreyash/day44-45` cleanly from `develop` (`ae71479`, Day 43 baseline). During execution, a parallel workspace session checked out `feature/dj/day44-45` (also at `ae71479`) in the shared working copy alongside Shreyash's uncommitted `frontend/` and `Week7_Shreyash_Daily_Plan.md` changes. Preserved `develop`, `feature/shreyash/day44-45`, `feature/dj/day44-45`, stashes (`stash@{0}`, `stash@{1}`), DJ's backend/planning files, Pranjal's plan, and protected root docs completely untouched; zero commits or pushes made (`git diff --check` exit `0`).
2. **Files Created & Modified (Shreyash Frontend + Docs Scope):**
   - **Contracts & API Client:** [types/index.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/types/index.ts), [lib/api.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/lib/api.ts) (`AuthSessionStatus`, `LoginRequest`, `LoginResponse`, `RealtimeConnectionState`, `AlertLinkedEventSummary`, `AlertLifecycleHistoryEntry`, `IncidentLifecycleHistoryEntry`, in-memory bearer token injector/helpers, `updateIncidentStatusProvisional`, `loginOperatorProvisional`, `fetchCurrentUserProvisional`, `logoutOperatorProvisional`, `normalizeAlertDetail`, `normalizeIncidentDetail`).
   - **Auth & Shell Navigation:** [auth-context.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/auth/auth-context.tsx), [features/auth/index.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/auth/index.ts), [app/layout.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/app/layout.tsx), [app/(dashboard)/layout.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/app/(dashboard)/layout.tsx), [sidebar.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/components/layout/sidebar.tsx), [top-nav.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/components/layout/top-nav.tsx), [app/login/page.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/app/login/page.tsx).
   - **Realtime & Dashboard:** [use-realtime-alerts.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/hooks/use-realtime-alerts.ts), [pipeline-stats-panel.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/system/pipeline-stats-panel.tsx), [features/system/index.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/system/index.ts), [app/(dashboard)/dashboard/page.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/app/(dashboard)/dashboard/page.tsx).
   - **Alerts UI (`/alerts`):** [alert-status-badge.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/alerts/alert-status-badge.tsx), [alert-status-controls.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/alerts/alert-status-controls.tsx), [alert-detail-panel.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/alerts/alert-detail-panel.tsx), [alerts-dashboard.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/alerts/alerts-dashboard.tsx), [features/alerts/index.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/alerts/index.ts), [app/(dashboard)/alerts/page.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/app/(dashboard)/alerts/page.tsx).
   - **Incidents UI (`/incidents`):** [incident-status-badge.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/incidents/incident-status-badge.tsx), [incident-status-controls.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/incidents/incident-status-controls.tsx), [incident-detail-panel.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/incidents/incident-detail-panel.tsx), [incidents-dashboard.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/incidents/incidents-dashboard.tsx), [features/incidents/index.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/incidents/index.ts), [app/(dashboard)/incidents/page.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/app/(dashboard)/incidents/page.tsx).
   - **Events Search Upgrade (`/events`):** [normalized-event-explorer.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/events/normalized-event-explorer.tsx).
   - **Test Suites:** [day36-week6-readiness.test.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/__tests__/day36-week6-readiness.test.tsx) *(updated `/alerts` readiness check for async empty state & zero fabricated table rows)*, [day44-alerts-ui.test.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/__tests__/day44-alerts-ui.test.tsx) *(new)*, [day45-incidents-events-auth.test.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/__tests__/day45-incidents-events-auth.test.tsx) *(new)*, [day45-realtime-a11y.test.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/__tests__/day45-realtime-a11y.test.tsx) *(new)*.
3. **Verification Results (Post-Final-Edit):**
   - `npx tsc --noEmit`: **PASS** (`exit 0`).
   - `npm run lint` (`eslint` with React 19 `react-hooks/refs` & `react-hooks/set-state-in-effect` rules): **PASS** (`exit 0`, `0` errors, `0` warnings).
   - `npx jest --runInBand`: **PASS** (`42/42` test suites, `462/462` tests passed, `0` failed, `0` skipped, `108.424 s`).
   - `npm run build` (`next build` Next.js `16.4.6` Turbopack): **PASS** (`exit 0`, `17/17` static pages generated cleanly).
   - **Real Browser CDP E2E Verification (`Microsoft Edge Chromium Edg/158.0.4370.45` against `next start`):**
     - **Offline Backend Phase A (`18/18` viewport × route checks):** `1440×900`, `768×1024`, `390×844` across `/login`, `/dashboard`, `/events`, `/detections`, `/alerts`, `/incidents` showed `0` uncaught page exceptions and `maxOverflowPx: 0` (`scrollWidth <= innerWidth`), honest error/status banners, mobile menu drawer open + `Escape` close, and visible `Tab` skip-link focus.
     - **Interactive CDP Fetch Phase B (`localhost:8000` API fixtures):** Verified `/login` in-memory Bearer auth + SPA `useRouter().push("/dashboard")` preserving session into `/dashboard` (`42 / 42` telemetry, zero `localStorage`/`sessionStorage` token storage, zero body leaks), `/events` `command_line` + `domain` query mapping (`GET /api/v1/events/normalized?...&search=EncodedCommand&domain=c2.bad.example&...`) + Clear Search, `/alerts` row count badge (`×3`) -> Alert Detail -> `Acknowledged` transition sending `PATCH /api/v1/alerts/{id}/status` with `Authorization: Bearer ...` -> `history.back()` to `/alerts`, and `/incidents` -> Incident Detail with related alert link, events link, Phase 2 `llm_triage_summary: null` notice, and read-only incident lifecycle notice.
     - **Honest Browser Binary Limitation:** Google Chrome (`chrome.exe`) is absent on this Windows workstation, so Chrome DevTools could not run with Google Chrome binary; Edge Chromium (`msedge.exe` `158.0.4370.45`) was verified instead, and Phase B API states used CDP `Fetch` route interception because backend Week 7 routes are not mounted yet.

4. **Limitation-to-Test Traceability Matrix:**

| Limitation / Contract Gap | Frontend Enforcement & UX Safeguard | Verified Evidence (`Tests` & `CDP`) |
| --- | --- | --- |
| `/api/v1/alerts*` unmounted on `develop @ ae71479` (`HTTP 404`) | `AlertsDashboard` surfaces honest `404` / unavailable state + Retry without fake rows; `useRealtimeAlerts` stops retrying on `404`. | `day44-alerts-ui.test.tsx`, `day45-realtime-a11y.test.tsx`, Edge CDP Phase A |
| `/api/v1/incidents*` & `PATCH /incidents/{id}/status` unmounted (`HTTP 404`) | `IncidentStatusControls` defaults to read-only FSM preview (`enableMutationControls=false`) noticing unmounted route; provisional helper still propagates `404`/`409`. | `day45-incidents-events-auth.test.tsx`, Edge CDP Phase A & B |
| `/api/v1/events/normalized` rejects unknown `?command_line=` (`422 extra="forbid"`) | `NormalizedEventExplorer` maps command-line queries to `search=` alongside `domain=` exact filter; blocks dual non-empty search vs command_line conflict. | `day45-incidents-events-auth.test.tsx`, `normalized-event-explorer.test.tsx`, Edge CDP Phase B |
| `/api/v1/auth/*` unmounted & no backend RBAC/refresh cookies yet | In-memory bearer token only (no `localStorage`/`sessionStorage`), SPA `useRouter().push()` via root `<AuthProvider>`, mutation controls fail closed (hidden) when unauthenticated or `read_only`. | `day44-alerts-ui.test.tsx`, `day45-incidents-events-auth.test.tsx`, Edge CDP Phase B |
| `/api/v1/stats/pipeline` unmounted (`404`) or `0` raw events | `PipelineStatsPanel` displays clean `404` status banner and retains `"No security events yet"` empty state unless `raw_events_total > 0`. | `day36-week6-readiness.test.tsx`, `day45-incidents-events-auth.test.tsx`, Edge CDP Phase A & B |
| Phase 2 boundary (`llm_triage_summary`, `/ws/alerts`) out of scope | Normalizer rejects non-null LLM outputs; Incident detail shows read-only Phase 2 notice; `?since=` polling only (no WebSocket stubs). | `day43-week7-contracts.test.ts`, `day45-incidents-events-auth.test.tsx`, Edge CDP Phase B |
| Host `chrome.exe` absent; Edge `msedge.exe` present | Executed CDP verification via `msedge.exe` `Edg/158.0.4370.45`; documented distinction explicitly without claiming Chrome binary pass. | `edge_cdp_day44_45.mjs` output (`Edg/158.0.4370.45`, `0` exceptions) |

5. **Day 46–47 Advisory Recommendation *(Do Not Start Automatically)*:**
   - Once DJ mounts `/api/v1/auth/*`, `/api/v1/alerts*`, `/api/v1/incidents*`, `/api/v1/stats/pipeline`, and GIN FTS `/api/v1/events`, remove `@provisional` markers after verifying exact live wire payloads (especially `PATCH /alerts/{id}` vs `/alerts/{id}/status`, `source_type` vs `source`, and CSRF/refresh-cookie contract if backend enables cookie sessions alongside Bearer), enable `IncidentStatusControls` mutation flow when backend RBAC is enforced, and run Day 49 live full-stack browser E2E (`Chrome` on Linux/CI or approved `msedge` CDP).

---

## Day 46 — Live Backend Integration & End-to-End Wiring Check *(Future — Do Not Start Before Day 46 Prompt)*

### Daily Objectives
1. **Build Alerts Feature Components (`frontend/src/features/alerts/`):**
   - `AlertsDashboard` / `AlertsTable`: Server-paginated, filterable table (`status`, `severity`, `min_severity`, `host`, `rule_family`, `start_time`, `end_time`, `search`), displaying deduplicated `count` pill (e.g. `Ã—5`), `rule_family`, `severity` badge, `host`, `status` badge, MITRE badges, `first_seen_at` / `last_seen_at`, without horizontal desktop clipping (`px-2.5` / `overflow-x-auto` lessons from Day 42!).
   - `AlertDetailPanel`: Shows full deduplicated alert context (`host`, `user`, `source_ip`, `destination_ip`, redacted `explanation`, MITRE tactics/techniques), clickable linked `event_ids` deep-linking straight to `/events?search=<event_id>`, detection result count, and `alert_lifecycle_history` audit trail (reusing `DetectionLifecycleControls` visual clarity).
   - **RBAC-Aware Mutation Controls:** Allowed status buttons (`Acknowledge`, `Close`, `False Positive`) matching `open -> acknowledged -> closed|false_positive`, visibly disabled/hidden for `read_only` users with explanatory tooltip, plus conflict recovery (`409` reloads latest server status cleanly).
2. **Wire `frontend/src/app/(dashboard)/alerts/page.tsx`:** Replace Day 1 `EmptyState` stub with full `AlertsDashboard` respecting loading, empty, degraded, unauthorized, and error states.
3. **Jest Component Suite:** Full RTL/Jest tests for filters, pagination boundaries, dedup count rendering, deep-links, RBAC disabled states, and status update success/conflict failures.

### Acceptance Criteria
- `/alerts` passes Jest, `tsc`, and `eslint` with zero horizontal overflow issues or status enum mismatches.

---

## Day 47 â€” `/incidents` Case Management, `/dashboard` Pipeline Stats & Live Alert Feed

### Daily Objectives
1. **Build Incidents Feature Components (`frontend/src/features/incidents/`, `app/(dashboard)/incidents/page.tsx`):**
   - `IncidentsDashboard` & `IncidentDetailPanel`: Server-paginated incident queue filtered by `status` (`new | investigating | contained | closed | false_positive`), `severity`, `host`, `rule_family`.
   - Detail view displays `affected_hosts`, `affected_users`, grouped `alert_ids` links (navigating/selecting linked Alerts cleanly), `mitre_tactics` / `mitre_techniques`, chronological `timeline`, Phase 3 placeholder notice where `llm_triage_summary` is `null` (*explicitly truthfulness-first â€” never fabricate AI summaries!*), and role-gated lifecycle buttons (`Start Investigation`, `Contain`, `Close`, `Mark False Positive`) per Day 43 FSM.
2. **Real-Time Alert Subscription Hook (`frontend/src/hooks/use-realtime-alerts.ts`):**
   - Implement transport confirmed on Day 43 (incremental `?since=` polling **or** WebSocket `/ws/alerts` via single-use `ws-ticket` + `?since=` reconnect catch-up), featuring live status pill (`Live`, `Polling`, `Reconnecting`, `Offline`), automatic tab-visibility pausing/catching up, zero duplicate alerts on reconnect, and clean unmount cleanup.
3. **Upgrade `/dashboard` (`frontend/src/app/(dashboard)/dashboard/page.tsx`):**
   - Keep `HealthCheck`, add `PipelineStatsPanel` (`GET /api/v1/stats/pipeline` â€” ingested, normalized, detections, active alerts, active incidents) and a bounded `Recent Live Alerts` widget linking straight into `/alerts` and `/incidents`.

### Acceptance Criteria
- `/incidents`, `/dashboard`, and real-time hook pass Jest tests covering live alert insertion, WS/poll drop recovery, `null` LLM triage truthfulness, and multi-status transitions.

---

## Day 48 â€” Adversarial UI Security, Accessibility (WCAG) & Responsive Layout Hardening

### Daily Objectives
1. **Adversarial Frontend Security Suite (`src/__tests__/day48-week7-adversarial.test.tsx`):**
   - Verify XSS/HTML injection payloads inside alert `title`, `explanation`, incident `summary`, `command_line`, `domain`, and `user` render safely as escaped React text nodes (`querySelector('script') === null`).
   - Verify aborted fetches (`AbortError`), stale race responses when switching alert/incident rows rapidly, `401` session expiration, `403` RBAC refusal, `429 + Retry-After` throttling banners, and malformed JSON payloads never crash the React tree.
   - Verify secret tokens (`Bearer`, `sk-`, URLs with credentials) remain masked in UI operational alerts/errors.
2. **Responsive & Accessibility Sweep:**
   - Verify keyboard-only navigation (`Tab`, `Enter`, `Escape`, ARIA labels, `aria-live="polite"` on live alert feed updates, focus-visible outlines, contrasting status badges) across `/login`, `/dashboard`, `/events`, `/alerts`, `/incidents`.
   - Fix any desktop (`1440Ã—900`), tablet (`768Ã—1024`), or mobile (`390Ã—844`) clipping/horizontal overflow regressions ahead of Day 49 browser E2E.

### Acceptance Criteria
- Zero TypeScript/ESLint errors; production `next build` passes cleanly; adversarial & accessibility Jest suites 100% green.

---

## Day 49 â€” Interactive Live Browser E2E & Week 7 Frontend Closeout

### Daily Objectives
1. **Full Live Stack Browser E2E Verification (`Chrome DevTools` / approved Chromium CDP per Day 42 gate resolution):**
   - Start live Docker Compose (`Postgres`, `Redis`, `Kafka`, `Qdrant`), FastAPI backend (`SIGMA_DETECTION_ENABLED="true"` strictly scoped for synthetic E2E step, then restored to `"false"`), and Next.js server (`npm run build && npm run start`).
   - Verify in a real browser session:
     1. `/login` sign-in as `analyst` vs `read_only` (confirm `read_only` cannot mutate alerts/incidents).
     2. `/events` full-text `command_line` & `domain` search + `/events?search=<event_id>` deep-link.
     3. Ingest synthetic event matching Sigma rule -> observe real-time Alert appear on `/dashboard` & `/alerts` with incremented `count` on duplicate replay.
     4. Acknowledge / triage Alert -> open grouped Incident on `/incidents` -> advance status `new -> investigating -> contained -> closed` -> refresh browser and verify PostgreSQL persistence.
     5. Desktop (`1440Ã—900`), tablet (`768Ã—1024`), and mobile (`390Ã—844`) zero-page-overflow checks, browser Back/Forward history, offline recovery banner, and zero console errors / uncaught page errors.
     6. Restore `SIGMA_DETECTION_ENABLED=False` and confirm `/detections` status banner returns accurately to `disabled`.
2. **Closeout Checklist:** Deliver verified Jest totals, `tsc`/`eslint`/`next build` logs, and browser E2E screenshot/assertion evidence for `integration/day49`.

### Acceptance Criteria
- Live browser E2E passes cleanly across desktop/tablet/mobile and desktop RBAC/triage journeys; zero console/runtime errors; all Day 1â€“49 frontend Jest tests pass cleanly.
