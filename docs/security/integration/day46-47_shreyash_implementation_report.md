# AutoSOC Day 46–47 Frontend & Live Integration Implementation Report

**Author:** Shreyash (Frontend Lead & Full-Stack Integration Engineer)  
**Phase & Week:** Phase 2 — Security Data Layer (`Week 7: Alert, Incident, Search and Realtime Integration`)  
**Phase Boundary Notice:** All work strictly remains within Phase 2 (`Weeks 4–7`, `Days 22–49`). No Phase 3 agentic investigation, SOAR, graph, LLM triage, or WebSocket features were introduced.

---

## 1. Actual Branch and HEAD

- **Repository Root:** `C:\Users\ACER\Downloads\AutoSOC`
- **Current Branch:** `feature/shreyash/day46-47`
- **HEAD Commit:** `3d6627a` (`merge: integrate AutoSOC Day 44-45`, fast-forwarded / branched cleanly from integrated `develop` / `origin/develop`)
- **Working Tree State:** All Day 46–47 changes remain **uncommitted** on `feature/shreyash/day46-47` in accordance with safety safeguards (`no commits`, `no pushes`, `no merges`, `no destructive resets`).

---

## 2. Starting Baseline

- **Accepted Baseline Verified:** `develop` and `origin/develop` aligned at `3d6627a` (integrating Day 44–45 branch work `9049b44` `origin/integration/day44-45`, `6b71e3d`, `f82309c`).
- **Baseline Backend APIs Inspected (`backend/app/api/v1/router.py`):**
  - Mounted: `/system`, `/events` (`GET /api/v1/events`, `GET /api/v1/events/{event_id}`, plus compatibility `/events/normalized*`, `/events/ingest`, `/events/ingested`, `/events/enrichments`), `/detections`, `/alerts` (`GET`, `GET /{alert_id}`, `PATCH /{alert_id}/status`), `/incidents` (`GET`, `GET /{incident_id}`), `/stats` (`GET /api/v1/stats/pipeline`), `/llm`.
  - Unmounted (`404`): `/api/v1/auth/*` (`login`, `logout`, `refresh`, `me`), `/ws/*` (WebSockets), `PATCH /api/v1/incidents/{id}/status`.
  - Fail-closed default RBAC (`backend/app/auth/rbac.py`): `get_token_verifier()` returns `None` by default, causing `/api/v1/alerts`, `/api/v1/incidents`, and `/api/v1/stats/pipeline` to return HTTP `401` (`{"detail":"Authentication required"}`) when unauthenticated or lacking an approved verifier.

---

## 3. Files Created and Modified

### Created Files (`2`)
- [`frontend/src/__tests__/day46-47-auth-events-integration.test.tsx`](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/__tests__/day46-47-auth-events-integration.test.tsx) — Integration & security Jest tests covering Option A memory-only storage, `401` expiry token wipe vs. `403` session preservation, client role matrix, Alerts `409` auto-refresh, Incidents read-only + `401`/`403`, `/api/v1/events` `command_line=` + `AbortController` cancellation + XSS escaping, and `useRealtimeAlerts` `MAX_DRAIN_PAGES = 5` + `-2s` overlap + `403` halt.
- [`docs/security/integration/day46-47_shreyash_implementation_report.md`](file:///C:/Users/ACER/Downloads/AutoSOC/docs/security/integration/day46-47_shreyash_implementation_report.md) — This implementation & verification report.

### Modified Frontend Application Files (`11`)
1. [`frontend/src/lib/api.ts`](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/lib/api.ts) — Separated `ApiError.userMessage` messages for `401` vs. `403` (keeping `/permission/i` compatibility on `401` for Day 19 contracts while explicitly distinguishing `"Authentication required (HTTP 401)"` vs. `"Access denied (HTTP 403)"`); added `UnauthorizedResponseEvent` / `subscribeToUnauthorizedResponses()` firing strictly on HTTP `401` (clears `inMemoryAuthAccessToken`; never clears on `403`); exported canonical `queryEvents` and `fetchEventById` targeting `GET /api/v1/events` & `/events/{event_id}` alongside `queryEventsV2Provisional` / `fetchEventByIdV2Provisional` aliases while preserving `queryNormalizedEvents` & `fetchNormalizedEventById`.
2. [`frontend/src/features/auth/auth-context.tsx`](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/auth/auth-context.tsx) — Subscribed `AuthProviderInner` to `subscribeToUnauthorizedResponses()` so mid-session HTTP `401` (outside `/api/v1/auth/login`) resets auth state and clears `inMemoryAuthAccessToken`; updated `resolveAuthFailure()` so HTTP `403` never wipes the valid in-memory token or logs out the authenticated user.
3. [`frontend/src/components/layout/sidebar.tsx`](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/components/layout/sidebar.tsx) — Displays `"Session Expired"` indicator when `status === "unauthenticated" && error`.
4. [`frontend/src/app/login/page.tsx`](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/app/login/page.tsx) — Renders honest `"Authentication endpoint (/api/v1/auth/login) is not mounted on the backend yet (HTTP 404)."` notice when `status === "unmounted"`, plus session-expired notice when redirected after `401`.
5. [`frontend/src/features/alerts/alert-status-controls.tsx`](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/alerts/alert-status-controls.tsx) — Added `onConflictRefresh` callback invoked on HTTP `409`, explicit `401`/`403` submit error banners, and decoupled `submitErrorState` (scoped by `alertId`) from `draft.scopeKey` so auto-refreshing `alert.status` after `409` preserves the conflict alert banner.
6. [`frontend/src/features/alerts/alert-detail-panel.tsx`](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/alerts/alert-detail-panel.tsx) — Passed `onRetry` through to `AlertStatusControls` `onConflictRefresh`.
7. [`frontend/src/features/alerts/alerts-dashboard.tsx`](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/alerts/alerts-dashboard.tsx) — Separated `errorHttpStatus === 401` (`"Authentication Required"` + `<Link href="/login?next=%2Falerts">Sign In to View Alerts</Link>`) vs. `403` (`"Access Denied"`), updated `detailErrorTitle` similarly, and updated `loadAlertDetail()` to sync refreshed `detail` into queue `result` and `upsertLocalAlertRef` so queue status matches detail immediately after `409` recovery.
8. [`frontend/src/features/incidents/incidents-dashboard.tsx`](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/incidents/incidents-dashboard.tsx) — Added `Link` import and separated `401` (`"Authentication Required"` + `<Link href="/login?next=%2Fincidents">`) vs. `403` (`"Access Denied"`), keeping `enableStatusMutation = false`.
9. [`frontend/src/features/system/pipeline-stats-panel.tsx`](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/system/pipeline-stats-panel.tsx) — Distinguished `401` (`Sign In` CTA to `/login?next=%2Fdashboard`) vs. `403` permission errors.
10. [`frontend/src/features/events/normalized-event-explorer.tsx`](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/events/normalized-event-explorer.tsx) — Switched explorer queries to `queryEvents(params, { signal: controller.signal })` with `AbortController` cleanup cancellation, added `appliedCommandLine` passing real `command_line=` & canonical `domain=` alongside `search=`, updated helper copy, and distinguished `401` (`"Authentication Required"`) while preserving `"Authorization Required"` heading for Day 31 compatibility on `403`.
11. [`frontend/src/hooks/use-realtime-alerts.ts`](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/hooks/use-realtime-alerts.ts) — Separated `401` vs. `403` halt messages (`403` leaves in-memory token intact), preserved `?since=` cursor across detail/queue `enabled` toggles (`prevCursorScopeRef` checking `cursorScopeKey` rather than resetting cursor whenever `selectedAlertId` changes), and restored `"live"` connection state when `deferInitialPoll` re-arms after successful initial `seedAlerts`.

### Updated Existing Frontend Tests (`9`)
- [`frontend/src/__tests__/day23-live-integration.test.tsx`](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/__tests__/day23-live-integration.test.tsx)
- [`frontend/src/__tests__/day24-zeek-integration.test.tsx`](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/__tests__/day24-zeek-integration.test.tsx)
- [`frontend/src/__tests__/day25-zeek-dns-integration.test.tsx`](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/__tests__/day25-zeek-dns-integration.test.tsx)
- [`frontend/src/__tests__/day27-event-explorer.test.tsx`](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/__tests__/day27-event-explorer.test.tsx)
- [`frontend/src/__tests__/day41-adversarial-e2e.test.tsx`](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/__tests__/day41-adversarial-e2e.test.tsx)
- [`frontend/src/__tests__/day45-incidents-events-auth.test.tsx`](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/__tests__/day45-incidents-events-auth.test.tsx)
- [`frontend/src/__tests__/enrichment-context.test.tsx`](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/__tests__/enrichment-context.test.tsx)
- [`frontend/src/__tests__/events-ingestion.test.tsx`](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/__tests__/events-ingestion.test.tsx)
- [`frontend/src/__tests__/normalized-event-explorer.test.tsx`](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/__tests__/normalized-event-explorer.test.tsx)

### Updated Planning Documentation (`1`)
- [`docs/security/weekly-plans/Week7_Shreyash_Daily_Plan.md`](file:///C:/Users/ACER/Downloads/AutoSOC/docs/security/weekly-plans/Week7_Shreyash_Daily_Plan.md) (only Shreyash's daily plan updated; DJ's plan, Pranjal's plan, `Week7_Implementation_Plan.md`, `ChangeLog.md`, `Decisions.md`, `Flow.md`, and `backend/` remain completely untouched).

---

## 4. Authentication Integration Status

- **Option A Maintained Truthfully:** Access tokens (`inMemoryAuthAccessToken`) live strictly in module memory. `localStorage` and `sessionStorage` are never written or read (`length === 0` verified in live browser tests).
- **Unmounted `/api/v1/auth/*` Handling:** Against unmodified backend `develop` (`3d6627a`), `POST /api/v1/auth/login` and `GET /api/v1/auth/me` return HTTP `404` (`{"message":"Not found"}`). The `/login` UI transitions honestly to `"unmounted"` and explains `"Authentication endpoint (/api/v1/auth/login) is not mounted on the backend yet (HTTP 404)."` with request ID, without fabricating tokens or mocking success.
- **Hard Browser Reload Behavior:** Reloading the browser intentionally drops the in-memory Option A bearer token cleanly, causing protected routes (`/alerts`, `/incidents`, `/dashboard` pipeline stats) to fail closed with HTTP `401` (`"Authentication Required"`) rather than retaining stale local state. Option B cookie-backed refresh remains blocked pending Decision `#1` and Decision `#3`.

---

## 5. Session Security Behavior

- **Strict `401` vs. `403` Separation:**
  - Inside `ApiClient.request` (`frontend/src/lib/api.ts`), any HTTP `401` clears `inMemoryAuthAccessToken` and notifies subscribers via `subscribeToUnauthorizedResponses` (ignoring `/api/v1/auth/login` failures). `AuthProviderInner` clears the active `user`, marks the session unauthenticated with an expiry message, and surfaces `"Session Expired"` in the sidebar.
  - Any HTTP `403 Forbidden` leaves `inMemoryAuthAccessToken` and the active `AuthContext` user intact, showing `"Access Denied (HTTP 403)"` without logging out valid operators.
- **Zero Secret Leakage & Fail-Closed Handling:** Raw bearer tokens and credentials are never serialized into Web Storage, error banners, or DOM text; UI error sanitization strips secrets before display.

---

## 6. Role-Aware Navigation and Authorization UX

- Verified across `admin`, `senior_analyst`, `analyst`, `read_only`, `service`, `agent`, inactive (`is_active: false`), expired (`401`), and unauthenticated states:
  - `canUserPerformAlertOrIncidentMutation` enables alert triage transitions exclusively for active `analyst`, `senior_analyst`, and `admin` principals.
  - `read_only`, `service`, `agent`, and unauthenticated sessions see Alert triage mutation buttons hidden alongside `[aria-label="Alert mutation authorization notice"]` without client-side spoofing.
  - `401` views expose explicit `<Link href="/login?next=...">` actions (`/alerts`, `/incidents`, `/dashboard`, `/events`), whereas `403` views display permission refusal guidance with no session reset.

---

## 7. Alert API Integration

- Integrated cleanly against `GET /api/v1/alerts`, `GET /api/v1/alerts/{alert_id}`, and `PATCH /api/v1/alerts/{alert_id}/status` (`open | acknowledged | closed | false_positive`, numeric severity `1..5`, bounded filters omitting deprecated `source_ip`/`destination_ip`).
- **Optimistic Concurrency Control (`409 Conflict`):** `AlertStatusControls` sends `expected_previous_status`; on HTTP `409`, `onConflictRefresh` triggers `loadAlertDetail()`, refreshes the panel (`AlertDetailPanel`), syncs the queue row (`AlertsDashboard`), removes stale allowed transitions (`Acknowledged` disappears once refreshed), and preserves the `409` conflict alert banner rather than resetting error state on prop update.

---

## 8. Incident API Integration

- Integrated cleanly against `GET /api/v1/incidents` and `GET /api/v1/incidents/{incident_id}` (`new | investigating | contained | closed | false_positive`, `900s` grouping window, `llm_triage_summary: null`, `llm_recommended_actions: []`).
- **Strict Read-Only Enforcement:** `enableStatusMutation` remains `false`; UI renders explicit notice `"Read-only incident lifecycle view: backend mutation route PATCH /api/v1/incidents/{id}/status and RBAC enforcement are not mounted yet. No status updates are simulated client-side."` Alongside deep-links to related alerts (`/alerts?alertId=...`, `/alerts?incident_id=...`) and linked events (`/events?search=...`).

---

## 9. Event Explorer Route Alignment

- `NormalizedEventExplorer` now queries mounted `GET /api/v1/events` via `queryEvents` (`Week7EventQueryParams`), passing backend-supported `command_line=`, canonical `domain=`, and simultaneous cross-field `search=` parameters together.
- `AbortController` cancels superseded in-flight event searches and component unmount requests cleanly.
- XSS payloads (e.g. `<script>window.__xss=1</script>`) render strictly as inert text nodes.
- Backward-compatibility exports `queryNormalizedEvents` and `fetchNormalizedEventById` (`/api/v1/events/normalized*`) remain intact for legacy Day 23–27 callers and tests.

---

## 10. Realtime Polling Results

- `useRealtimeAlerts` uses REST `GET /api/v1/alerts?since=<utc_iso>` with `-2s` (`CURSOR_OVERLAP_WINDOW_MS = 2_000`) overlap, deterministic `(updated_at, alert_id)` deduplication/ordering, `MAX_DRAIN_PAGES = 5` burst cap (`100` items/page), `pollIntervalMs = 10_000` default on `/alerts`, and tab visibility pause/resume.
- Fixed live-discovered edge case where toggling `enabled` (`Inspect` -> `Back to Alerts`) wiped `cursorSinceRef` and left the badge displaying `"Polling Paused"` during the initial `deferInitialPoll` interval.
- Both `401` and `403` halt automatic retries cleanly while only `401` triggers token wipe. WebSockets remain completely disabled/unmounted.

---

## 11. Pipeline Stats Integration

- `PipelineStatsPanel` queries `GET /api/v1/stats/pipeline` (returning `raw_events_total`, `normalized_events_total`, `detection_results_total`, `open_alerts_total`, `alerts_total`, `open_incidents_total`, `incidents_total`, and `sigma_enabled`), renders fail-closed `401` Sign In CTA when unauthenticated, `403` Access Denied for unauthorized roles, and live metrics (`42 / 2`, `8`, `2 / 2`, `1 / 1` verified under Mode B alongside `HealthCheck`).

---

## 12. Browser Verification Results

> **Important Browser Environment Note:** Google Chrome (`chrome.exe`) is **not installed** on this workstation. All live browser verification ran natively against **Microsoft Edge Chromium `158.0.4370.61`** over Chrome DevTools Protocol (CDP) against the real production `npm run build` / `npx next start` server (`http://localhost:3000`) with **zero browser `Fetch` interception mocks**.

### Mode A — Unmodified Real FastAPI Backend (`uvicorn main:app`) + Built Next.js + Edge CDP
- Direct HTTP smoke checks against unmodified `http://localhost:8000`:
  - `GET /health` -> `200` (`{"status":"ok","service":"autosoc-backend"}`)
  - `GET /api/v1/alerts` -> `401` (`{"detail":"Authentication required"}`)
  - `GET /api/v1/incidents` -> `401` (`{"detail":"Authentication required"}`)
  - `GET /api/v1/stats/pipeline` -> `401` (`{"detail":"Authentication required"}`)
  - `POST /api/v1/auth/login` -> `404` (`{"message":"Not found"}`)
  - `GET /api/v1/events?command_line=powershell` -> `500` (`PostgreSQL` stopped locally; handled cleanly without frontend crash)
- Browser checks verified: `/login` form submit displays `404` unmounted notice; `/dashboard` renders `401` CTA alongside live `HealthCheck`; `/alerts` renders `"Authentication Required"` + `/login` CTA + `"Polling Paused"`; `/incidents` & `/events` render cleanly; desktop (`1440×900`), tablet (`768×1024`), and mobile (`390×844`) all reported `scrollWidth === clientWidth`; keyboard `Tab` landed on `"Skip to main content"` (`matchesFocusVisible: true`); `0` `Runtime.exceptionThrown` and `0` React console errors.

### Mode B — Isolated Scratch-Only FastAPI Harness (`day46_47_mode_b_harness.py`) + Built Next.js + Edge CDP
Because local PostgreSQL/Redis/Docker services are offline and `/api/v1/auth/*` is unmounted (`404`) on `develop`, an isolated test-only FastAPI launcher importing `create_app()` with dependency overrides (leaving all repository backend files untouched) verified all interactive workflows against real HTTP requests (`ALL_PASSED`, `1m02s`, `0` runtime exceptions, `0` React console errors):
1. **`/login` & `/dashboard` (`analyst`):** Real login redirects cleanly to `/dashboard`; `localStorage.length === 0`, `sessionStorage.length === 0`; `PipelineStatsPanel` displays `42 / 2`, `Open / Total Alerts`.
2. **`/alerts` Authorized Transition (`200`):** Opened Alert `11111111-...`, verified `[REDACTED]` explanation, transitioned `open -> acknowledged` -> HTTP `200`, `"Status updated to Acknowledged."`, and `open → acknowledged` history row.
3. **`/alerts` OCC `409 Conflict` & Auto-Refresh:** Advanced Alert `22222222-...` server-side while UI held stale `open`, submitted transition -> FastAPI returned HTTP `409`, UI preserved conflict banner and refreshed alert state cleanly to `acknowledged`.
4. **Realtime `?since=` Polling:** Emitted alert `11111111-...1999`, verified `"Realtime Live"` badge, verified `GET /api/v1/alerts?...since=...` poll request, and observed `"Realtime Polled Lateral Movement Alert"` render dynamically.
5. **`/incidents` Read-Only & Links:** Verified `Incident Case Queue`, detail view, Phase 2 `llm_triage_summary=null` boundary text, read-only notice, absence of mutation controls, linked alert `<a href="/alerts?alertId=...">`, and direct backend `PATCH /api/v1/incidents/{id}/status` returning `404`.
6. **`/events` Search & XSS:** Executed filtered `GET /api/v1/events?limit=20&sort_order=desc&domain=evil.example&command_line=powershell&sort_by=created_at`, verified benign event filtered out, verified XSS `<script>window.__xss=1</script>` remained undefined globally, and exercised rapid query submission cancellation.
7. **Browser `window.history.back()`:** Navigated `/events -> /incidents` and confirmed `window.history.back()` returned cleanly to `/events`.
8. **Authorized vs. Unauthorized (`read_only`):** Logged in as `bob.viewer` (`read_only`), confirmed `/alerts` renders data while hiding `[role="group"][aria-label="Allowed target alert statuses"]` and rendering `[aria-label="Alert mutation authorization notice"]`; direct `PATCH /api/v1/alerts/{id}/status` as `read_only` returned HTTP `403`.
9. **Hard Reload:** `Page.reload({ ignoreCache: true })` cleared Option A in-memory token cleanly -> `/alerts` failed closed `401` (`Authentication Required`).
10. **Mid-Session `401` Expiry:** Expired token server-side (`expiring` user), clicked `Refresh` -> FastAPI returned `401`, clearing session cleanly (`"Session Expired"` + `"Authentication Required"`).
11. **Keyboard, Drawer & Viewports:** Mobile navigation menu (`#mobile-navigation-drawer`) opened cleanly and closed via `Escape`; `Tab` focused `"Skip to main content"` (`#main-content`); `1440×900`, `768×1024`, and `390×844` all reported `0px` horizontal overflow.

---

## 13. Responsive and Accessibility Results

- **Viewports Verified Live (Mode A & Mode B):**
  - Desktop (`1440×900`): `scrollWidth = 1440`, `clientWidth = 1440` (`0px` overflow)
  - Tablet (`768×1024`): `scrollWidth = 768`, `clientWidth = 768` (`0px` overflow)
  - Mobile (`390×844`): `scrollWidth = 390`, `clientWidth = 390` (`0px` overflow)
- **Keyboard & ARIA:** First `Tab` reaches `"Skip to main content"` (`<a href="#main-content">`) with computed `:focus-visible` box-shadow ring (`rgb(59, 130, 246) 0px 0px 0px 2px`); mobile menu toggle exposes `aria-label="Open navigation menu"`, `aria-expanded`, `aria-controls="mobile-navigation-drawer"`, and closes cleanly on `Escape`; status & error regions announce via `role="status"` / `role="alert"` and `aria-live="polite"`.

---

## 14. Full Test Results (Executed Post-Final-Edit)

| Check / Suite | Command | Outcome | Notes |
|---|---|---|---|
| **TypeScript** | `npx tsc --noEmit` | **Exit `0`** | Zero errors after final edit |
| **ESLint** | `npm run lint` | **Exit `0`** | `0` errors, `0` warnings after final edit |
| **Production Build** | `npm run build` | **Exit `0`** | Next.js `16.4.6` Turbopack, `17/17` static pages compiled cleanly |
| **Full Jest Suite** | `npx jest --runInBand` | **43/43 suites, 469/469 passed** (`83.724 s`, `0` skipped) | Pre-existing async `act(...)` console warnings in `day36-week6-readiness.test.tsx` only |
| **Focused Day 43–47 Jest** | `npx jest day43..day46-47 --runInBand` | **5/5 suites, 37/37 passed** (`18.826 s`) | Covers Day 43 contracts, Alerts, Incidents/Auth, Realtime/A11y, Day 46–47 |
| **Standalone Day 46–47 Jest** | `npx jest day46-47-auth-events-integration.test.tsx` | **1/1 suite, 7/7 passed** (`6.079 s`) | Dedicated Day 46–47 auth/409/events/polling suite |
| **Backend Day 43 Contracts** | `pytest backend/tests/test_day43_week7_contracts.py` | **62 passed** (`7.78 s`) | Unmodified repo |
| **Backend Day 44–45 Security** | `pytest test_day44_detection_to_alert_security.py test_day45_incident_rule_family_and_security.py` | **11 passed** (`14.43 s`) | Unmodified repo |
| **Backend Day 44–45 API** | `pytest backend/tests/test_day44_45_alerts_incidents_api.py` | **1 passed, 6 skipped** (`36.86 s`) | `6` DB tests skipped because PostgreSQL is offline locally |
| **Backend Day 44–45 Central** | `pytest test_day44_45_central_integration.py -k mapper` | **1 passed, 2 deselected** (`8.27 s`) | `2` PG E2E tests not run because PostgreSQL/Docker are offline |
| **Git Hygiene** | `git diff --check` | Clean (no trailing whitespace/conflict errors) | Run before final handoff |

---

## 15. Backend Dependencies

- Authenticated `/api/v1/auth/login`, `/api/v1/auth/me`, `/api/v1/auth/logout` (and `/api/v1/auth/refresh` if Option B ratified) routes remain unmounted in `backend/app/api/v1/router.py`.
- Pluggable server-side `TokenVerifierProtocol` (`backend/app/auth/rbac.py`) currently returns `None` (fails closed `401` by design until Auth ADR lands).
- Incident lifecycle mutation endpoint (`PATCH /api/v1/incidents/{incident_id}/status`) remains unmounted in `backend/app/api/v1/endpoints/incidents.py`.
- Live PostgreSQL (`12–15+`), Redis, Kafka, and Qdrant services are required for full unmodified DB-backed E2E (`events`, `alerts`, `incidents`, `stats/pipeline`).

---

## 16. Pending Project-Owner Decisions

Per [`docs/security/integration/day44-45_integration_report.md`](file:///C:/Users/ACER/Downloads/AutoSOC/docs/security/integration/day44-45_integration_report.md), Decisions `#1`–`#10` remain `PENDING_USER_DECISION`, with the following directly gating Day 48–49 UI wiring:
- **Decision `#1`:** Target `/api/v1/auth/*` contract & concrete JWT/session verifier.
- **Decision `#2`:** Whether to expose `PATCH /api/v1/incidents/{incident_id}/status` in Week 7 or defer incident mutations until Phase 2 acceptance/Phase 3.
- **Decision `#3`:** Token session persistence policy (**Option A** in-memory only vs. **Option B** HttpOnly refresh cookie + `/api/v1/auth/refresh`).
- **Decision `#5`:** Confirm REST `?since=` polling as final Week 7 realtime mechanism (versus adding `/ws/alerts` ticket auth later).

---

## 17. Remaining Limitations

1. **Google Chrome Binary Absent:** Only Microsoft Edge `158.0.4370.61` was present on this workstation; Chrome-branded binary execution could not be verified locally.
2. **Local Infrastructure Services Offline:** `backend/verify.py` confirmed PostgreSQL, Redis, Qdrant, and Kafka offline and Docker Desktop unavailable on this host. Consequently, `6` PostgreSQL API tests and `2` isolated PostgreSQL E2E tests could not run locally, and Mode B used a scratch-only in-memory FastAPI dependency harness rather than a live PostgreSQL database.
3. **Auth Endpoints Unmounted (`404`):** Until Decisions `#1` and `#3` land on backend `develop`, real operator login against an unmodified backend returns `404` and fails closed cleanly.
4. **Jest Console Warnings:** Pre-existing non-failing React `act(...)` warnings remain emitted in `day36-week6-readiness.test.tsx` when `PipelineStatsPanel` background poll errors resolve during unrelated readiness assertions.

---

## 18. Day 48–49 Advisory Recommendation (Strictly Within Phase 2)

1. **Day 48 Recommendation — Owner Decision Convergence & Adversarial Hardening:**
   - Lock Project-Owner Decisions **`#1`, `#2`, `#3`, and `#5`**: wire the real backend `TokenVerifierProtocol` + `POST /api/v1/auth/{login,logout,me}` (and `/refresh` + HttpOnly cookies if **Option B** is selected; otherwise ratify **Option A** explicitly for Week 7 closeout), and either mount `PATCH /api/v1/incidents/{incident_id}/status` cleanly or formally keep Incidents read-only for Week 7 closeout.
   - Complete Shreyash's Day 48 adversarial UI & security sweep (`429 Retry-After` banners, malformed JSON/XSS stress tests across all Week 7 routes, plus resolving or wrapping `day36-week6-readiness.test.tsx` `act(...)` noise if helpful).
2. **Day 49 Recommendation — Live Docker/PostgreSQL Closeout E2E (`integration/day49`):**
   - Bring up Docker Compose (`PostgreSQL`, `Redis`, `Kafka`, `Qdrant`), run the full `pytest` integration suites (`test_day44_45_alerts_incidents_api.py` & `test_day44_45_central_integration.py`) against live PostgreSQL, and execute a full unmodified-backend interactive browser E2E (`login -> ingest -> Sigma detection -> Alert -> Incident -> Event Explorer -> reload persistence`), ensuring `SIGMA_DETECTION_ENABLED` is explicitly restored to `False` at closeout before cutting Phase 2 Week 7 acceptance (`Day 49`).
