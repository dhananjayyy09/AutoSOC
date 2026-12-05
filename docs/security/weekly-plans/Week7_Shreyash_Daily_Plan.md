# AutoSOC — Week 7 Daily Implementation Plan (Shreyash: Frontend & Visualization)

**Status:** `DRAFT — BLOCKED_PENDING_WEEK6_ACCEPTANCE`  
**Owner:** Shreyash (Frontend Architecture, Event/Alert/Incident UI, Search/Realtime UX, Accessibility & Browser E2E)  
**Roadmap Position:** Phase 2 — Security Data Layer | Week 7 (Days 43–49): Alert, Incident, Search and Realtime Integration  
**Verified Starting Baseline (Pending Formal Week 6 Acceptance):** `develop` / `origin/develop` at `a4edfb5` (`merge: integrate AutoSOC Day 42`, promoting `integration/day42` `509ba25`)  
**Master Reference:** [Week7_Implementation_Plan.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/weekly-plans/Week7_Implementation_Plan.md)

---

## Day 42 Acceptance Gate Dependency
Before creating `feature/shreyash/day43` or modifying frontend components/types: verify maintainer formal Week 6 acceptance, specifically resolving or explicitly accepting the Day 42 Chrome DevTools `BLOCKED` status recorded in [day42_integration_report.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/integration/day42_integration_report.md#L202-L214) and aligning Section 16 to `509ba25` / `a4edfb5`.

---

## Existing Frontend Audit Summary
- **Reusable Pages & UI Building Blocks (`frontend/src`):**
  - Navigation: [sidebar.tsx](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/frontend/src/components/layout/sidebar.tsx) already routes `/dashboard`, `/events`, `/detections`, `/alerts`, `/incidents`, `/login`.
  - Shared primitives: `PageContainer`, `Card`, `Table` (`overflow-x-auto` internal scroll wrapper pattern), `SeverityBadge`, `Badge`, `EmptyState`, `ErrorState`, `LoadingState`, `useApiRequest`, `classifyApiFailure`, and [detection-results-panel.tsx](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/frontend/src/features/detections/detection-results-panel.tsx) / [normalized-event-explorer.tsx](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/frontend/src/features/events/normalized-event-explorer.tsx).
- **Incomplete / Mismatched Areas Discovered:**
  1. [app/(dashboard)/alerts/page.tsx](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/frontend/src/app/(dashboard)/alerts/page.tsx) & [features/alerts/index.ts](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/frontend/src/features/alerts/index.ts) render static Phase 1 empty placeholders.
  2. [app/(dashboard)/incidents/page.tsx](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/frontend/src/app/(dashboard)/incidents/page.tsx) & [features/incidents/index.ts](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/frontend/src/features/incidents/index.ts) render static Phase 1 empty placeholders.
  3. [app/(dashboard)/dashboard/page.tsx](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/frontend/src/app/(dashboard)/dashboard/page.tsx) renders only `HealthCheck` + hardcoded `"No security events yet"` empty card — needs real Week 7 `/api/v1/stats/pipeline` telemetry card & recent alerts summary.
  4. [types/index.ts#L724-L752](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/frontend/src/types/index.ts#L724-L752) has stale Phase 1 `AlertStatus` (`"open" | "investigating" | "resolved" | "false_positive"`) and `IncidentStatus` (`"open" | "triaged" | "contained" | "resolved" | "closed"`) that **do not match** Week 7 lifecycle (`new -> investigating -> contained -> closed` + `investigating -> false_positive`) or backend [AlertStatusEnum](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/schemas.py#L92-L97).
  5. [login/page.tsx](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/frontend/src/app/login/page.tsx) explicitly notes authentication is unimplemented; Week 7 RBAC integration requires handling `401`/`403`/`429` cleanly in `lib/api.ts` & UI without inventing backend auth contracts.
  6. Day 42 open UI note: `Catalog Total: 40` badge inside [sigma-catalog-panel.tsx#L421-L430](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/frontend/src/features/detections/sigma-catalog-panel.tsx#L421-L430) wraps on `768×1024` tablet width.

---

## Daily Schedule (Days 43–49)

### Day 43 — Acceptance Gate, API Contract Review, Type Audit & Realtime Protocol Sign-Off
- **Objective:** Align all frontend TypeScript models, error handling (`401`/`403`/`429`), and real-time lifecycle expectations with DJ's backend specification before writing UI components.
- **Tasks:**
  1. Confirm Day 42 formal acceptance gate closure and create `feature/shreyash/day43` from approved `develop` (`a4edfb5`+).
  2. Audit [types/index.ts](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/frontend/src/types/index.ts) and [lib/api.ts](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/frontend/src/lib/api.ts) alongside DJ's Week 7 OpenAPI draft: flag all mismatches on `Alert`, `AlertStatus`, `Incident`, `IncidentStatus` (`new -> investigating -> contained -> closed`, `investigating -> false_positive`), pagination envelopes, and `PipelineStatsResponse`.
  3. Co-sign DJ's Real-Time Delivery Decision Record (`/ws/alerts` vs `/api/v1/alerts?since=<timestamp>`), specifying client reconnect backoff, duplicate notification suppression (`alert_id + updated_at/count`), visibility pause/resume, and error banners.
  4. Audit RBAC UX impact (`Read-Only` disabling or 403 error message handling on status updates, auth token header attachment in `lib/api.ts` if scoped).
- **Dependencies:** Week 6 gate clearance; DJ Day 43 OpenAPI & realtime ADR.
- **Deliverables:** Countersigned API contract + UI state/wireframe checklist in `Week7_Shreyash_Daily_Plan.md`.
- **Tests / Acceptance:** Zero invented response fields; TypeScript baseline still builds cleanly.
- **Explicit Exclusions:** Building `/alerts` or `/incidents` pages before Day 44 contract freeze.

### Day 44 — Shared Types (`types/index.ts`) & API Client Layer (`lib/api.ts`)
- **Objective:** Update TypeScript domain models, query parameter builders, and defensive fetch wrappers matching DJ's frozen Day 43 contract.
- **Tasks:**
  1. Update `Alert`, `AlertStatus`, `AlertDetailResponse`, `AlertListResponse`, `Incident`, `IncidentStatus`, `IncidentDetailResponse`, `IncidentListResponse`, `PipelineStatsResponse`, and canonical `/api/v1/events` filter parameters (`source`, `severity`, `host`, `event_type`, `start_time`, `end_time`, `search`, `limit`, `offset`) in [types/index.ts](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/frontend/src/types/index.ts).
  2. Implement defensive API functions + runtime payload guards in [lib/api.ts](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/frontend/src/lib/api.ts) (`fetchAlerts`, `fetchAlertById`, `updateAlertStatus`, `fetchIncidents`, `fetchIncidentById`, `updateIncidentStatus`, `fetchEventsV1` alongside preserved `fetchNormalizedEvents`, `fetchPipelineStats`), classifying HTTP `401`, `403`, `409` (invalid transition), and `429` (`Retry-After`) cleanly via `classifyApiFailure`.
  3. Add unit contract tests (`day44-week7-contracts.test.ts`).
- **Dependencies:** Frozen Day 43 DJ OpenAPI contract.
- **Deliverables:** Updated `types/index.ts`, `lib/api.ts`, `src/__tests__/day44-week7-contracts.test.ts`.
- **Tests / Acceptance:** `tsc --noEmit`, `eslint`, and Jest contract tests pass; malformed API shapes rejected safely without uncaught errors.
- **Explicit Exclusions:** Realtime UI hooks or unagreed fields (`llm_triage_summary` writes).

### Day 45 — `/alerts` List, Filter, Detail & Status Mutation UI
- **Objective:** Replace the Phase 1 `/alerts` placeholder with a complete, accessible, responsive Security Alerts workspace backed by `/api/v1/alerts*`.
- **Tasks:**
  1. Build modular components under `frontend/src/features/alerts/`:
     - `alerts-panel.tsx`: bounded filter bar (`status`, `severity`, `host`, time range, page size `<= 100`), internal `overflow-x-auto` table (`count` dedup badge, `detector_id`/`title`, host, severity, timestamps, MITRE tags), loading/empty/error/403/429 states.
     - `alert-detail-panel.tsx`: linked normalized `event_ids` deep-links to `/events?search=<event_id>`, redacted evidence items, user/IP enrichment summary, and status mutation controls (`PATCH /api/v1/alerts/{alert_id}/status`) enforcing valid transitions and RBAC feedback.
  2. Wire [app/(dashboard)/alerts/page.tsx](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/frontend/src/app/(dashboard)/alerts/page.tsx) & `features/alerts/index.ts` and write component tests (`day45-alerts-ui.test.tsx`).
- **Dependencies:** Day 44 types/API client + DJ Day 45 `/api/v1/alerts*` endpoints.
- **Deliverables:** `features/alerts/*`, updated `alerts/page.tsx`, `src/__tests__/day45-alerts-ui.test.tsx`.
- **Tests / Acceptance:** Jest tests verify filtering, pagination, `PATCH /status` optimistic/refreshed state, `403`/`409`/`429` errors, secret redaction rendering, keyboard focus.
- **Risks:** Layout overflow on tablet/mobile -> wrap table strictly inside `overflow-x-auto` & enforce `whitespace-nowrap`/`max-w` bounds per Day 42 patterns.
- **Explicit Exclusions:** Live WebSocket/polling stream (Day 48).

### Day 46 — `/incidents` List, Grouping View, Lifecycle UI & Canonical `/events` Filters
- **Objective:** Implement the `/incidents` triage workspace and extend Event Explorer search/filter controls to match Week 7 search requirements.
- **Tasks:**
  1. Build `frontend/src/features/incidents/`:
     - `incidents-panel.tsx`: incident list with `rule_family`, host, alert count, 15-min window timestamps, and status badges (`new`, `investigating`, `contained`, `closed`, `false_positive`).
     - `incident-detail-panel.tsx`: linked Alerts list (clickable to `/alerts?alertId=...` or inline drill-down), linked normalized events summary, and allowed-transition status buttons (`new -> investigating -> contained -> closed`, `investigating -> false_positive`, hiding/disabling illegal transitions + handling 409/403 cleanly).
  2. Wire [app/(dashboard)/incidents/page.tsx](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/frontend/src/app/(dashboard)/incidents/page.tsx) and update [normalized-event-explorer.tsx](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/frontend/src/features/events/normalized-event-explorer.tsx) / `/events` for Week 7 FTS search on `command_line` and `domain` plus `source`, `host`, `event_type`, time-range, `severity` filters.
  3. Add Jest test suite (`day46-incidents-and-search-ui.test.tsx`).
- **Dependencies:** Day 44 client layer; DJ Day 46 FTS & incident grouping logic.
- **Deliverables:** `features/incidents/*`, updated `incidents/page.tsx` & `events` search UI, `src/__tests__/day46-incidents-and-search-ui.test.tsx`.
- **Tests / Acceptance:** Transition state machine guards tested in UI + FTS query inputs serialized properly with bounded limits.
- **Explicit Exclusions:** Attack graphs, LLM incident summaries (read-only null placeholder max), SOAR response buttons.

### Day 47 — `/dashboard` Pipeline Stats Widget & Cross-Navigation Flow
- **Objective:** Integrate live `/api/v1/stats/pipeline` visualization into `/dashboard` and wire seamless drill-down links across Week 7 workflows.
- **Tasks:**
  1. Build `features/system/pipeline-stats-panel.tsx` (bounded metrics cards for ingested events, normalized vs failed counts, detection results, active alerts by severity/status, open incidents, plus stale/degraded state handling) and integrate into [dashboard/page.tsx](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/frontend/src/app/(dashboard)/dashboard/page.tsx) alongside `HealthCheck`.
  2. Verify cross-links across `Dashboard -> Detections -> Alerts -> Incidents -> Events` (preserving URL query params cleanly across Back/Forward & Refresh).
  3. Audit accessible ARIA roles, contrast, and keyboard navigation (`Tab`, `Enter`, `Escape` on drawers/panels).
- **Dependencies:** DJ Day 47 `/api/v1/stats/pipeline` and `/api/v1/incidents*`.
- **Deliverables:** `pipeline-stats-panel.tsx`, updated `dashboard/page.tsx`, `src/__tests__/day47-dashboard-navigation.test.tsx`.
- **Tests / Acceptance:** Dashboard handles loading, API offline, partial readiness, and live stats cleanly in Jest.
- **Explicit Exclusions:** Realtime push stream (Day 48).

### Day 48 — Real-Time Alert Updates Integration & UI Resilience
- **Objective:** Implement frontend real-time alert subscription/polling strictly following the Day 43 ADR and resolve responsive polish items cleanly.
- **Tasks:**
  1. Implement `hooks/use-realtime-alerts.ts` (connecting cleanly to `/ws/alerts` *or* `/api/v1/alerts?since=...` per frozen ADR — with reconnect backoff, `alert_id` deduplication/in-place count updates, tab visibility handling, pause/resume toggle, clean unmount teardown, and connection-status badge `Live | Reconnecting | Degraded` on `/alerts` & `/dashboard`).
  2. Optionally fix Day 42 open minor UI issue (`shrink-0 whitespace-nowrap` on `Catalog Total` badge in `sigma-catalog-panel.tsx`) without altering Day 42 functional contracts.
  3. Add unit & mock-socket/timer tests (`day48-realtime-alerts-ui.test.tsx`) validating duplicate update collapse, reconnect recovery, and zero console errors on socket drop / 429 backoff.
- **Dependencies:** DJ Day 48 realtime backend; Day 45 `/alerts` UI.
- **Deliverables:** `hooks/use-realtime-alerts.ts`, `/alerts` & `/dashboard` realtime integration, `src/__tests__/day48-realtime-alerts-ui.test.tsx`.
- **Tests / Acceptance:** No memory leaks or duplicate alert rows on burst updates; clean degradation banner on disconnect.
- **Explicit Exclusions:** Implementing fallback protocol in parallel unless explicitly approved in Day 43 ADR.

### Day 49 — Full Frontend Regression, Chrome/Edge Browser E2E & Accessibility Closeout
- **Objective:** Run complete frontend static checks, Jest suite, production Next.js build, and live interactive browser E2E + responsive validation for Week 7 closeout.
- **Tasks:**
  1. Run `npx tsc --noEmit`, `npm run lint`, full `npm test -- --watchAll=false --runInBand`, and `npm run build` cleanly on the integrated backend + frontend stack.
  2. Execute interactive browser E2E (`Chrome DevTools` with `chrome://inspect/#remote-debugging` enabled; record browser identity explicitly and never substitute undocumented claims) across `/dashboard`, `/events`, `/detections`, `/alerts`, `/incidents` covering: live alert intake -> dedup count increment -> realtime UI appearance -> status update -> incident grouping & lifecycle transition -> FTS `command_line`/`domain` search -> responsive checks (`1440×900`, `768×1024`, `390×844`, `scrollWidth <= innerWidth`, internal table scroll, zero console/page errors).
  3. Update `Week7_Shreyash_Daily_Plan.md` closeout notes with exact measured results and remaining limitations (if any).
- **Dependencies:** Integrated Day 49 backend candidate & live Chrome DevTools session.
- **Deliverables:** E2E test evidence + Day 49 closeout notes ready for central integration.
- **Acceptance:** `tsc`, `eslint`, all Jest tests, `next build`, and live browser responsive/accessibility checks pass with zero console errors or out-of-scope features.
