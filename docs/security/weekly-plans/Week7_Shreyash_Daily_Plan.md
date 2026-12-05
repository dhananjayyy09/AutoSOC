# AutoSOC â€” Week 7 Daily Implementation Plan (Shreyash: Next.js Frontend, TypeScript Contracts, UX & Browser E2E)

**Document Status:** `DRAFT â€” BLOCKED_PENDING_WEEK6_ACCEPTANCE`
**Owner:** Shreyash *(Next.js App Router, TypeScript Contracts, API Client, Dashboard/Events/Alerts/Incidents/Auth UX, Responsive & Accessible UI, Jest + Real Browser E2E)*
**Phase:** Phase 2 â€” Security Data Layer *(Week 7, Days 43â€“49)*
**Target Baseline:** Branch `feature/shreyash/day43` from `develop` (`a4edfb5` â€” *do NOT branch from stale `feature/shreyash/day42` `feb0be4`*)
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

---

## Day 45 â€” `/login` Auth UX, Role-Aware Shell & `/events` Full-Text Search Upgrade

### Daily Objectives
1. **Authentication & Role Context (`frontend/src/features/auth/`, `app/login/page.tsx`, `components/layout/sidebar.tsx`, `top-nav.tsx`):**
   - Replace `(Authentication is not implemented yet)` stub in `app/login/page.tsx` with functional, accessible login form bound to `/api/v1/auth/login`, handling invalid credentials (`401`), lockout/rate-limit backoff (`429 + Retry-After`), safe redirect after login, and session restoration.
   - Replace hardcoded `SOC Operator / Level 1 Analyst` footer in `sidebar.tsx` with authenticated operator identity + role badge + clean Logout button; display explicit `Read-Only` mode indicator when signed in as `read_only`.
   - Preserve smooth degraded UX when backend requires auth (`401` redirects or prompts inline sign-in cleanly without uncaught Promise rejections).
2. **Event Explorer Search Upgrade (`frontend/src/features/events/normalized-event-explorer.tsx`, `app/(dashboard)/events/page.tsx`):**
   - Expose clear filter controls for `command_line` / full-text search, `domain`, `source_ip`, `destination_ip`, `host`, `source_type`, `event_type`, `severity`, and UTC time range backed by DJ's GIN-indexed `/api/v1/events` (or `/normalized`) endpoint.
   - Preserve existing `/events?search=<event_id>` deep-link hydration verified in Days 36â€“42.

### Acceptance Criteria
- Login flow, role badge display, `429` error state, and `/events` search/deep-link UX pass mocked RTL/Jest tests cleanly.

---

## Day 46 â€” `/alerts` Triage Queue, Linked-Event Inspector & Status Workflow UI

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
