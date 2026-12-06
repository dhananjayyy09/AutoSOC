# AutoSOC — Week 8 Shreyash Implementation Plan (Frontend, Threat Intelligence & MITRE ATT&CK)

- **Document Status:** `DAY 50–51 COMPLETED ON feature/shreyash/day50-51 | DAYS 52–56 PLANNED (NOT STARTED)`
- **Owner:** Shreyash *(Next.js Frontend, TypeScript Contracts, Threat Intelligence Visualization, MITRE ATT&CK Explorer, Accessibility & Testing)*
- **Roadmap Phase / Week:** Phase 3 — Threat Intelligence and Knowledge Layer | Week 8, Days 50–56 *(Days 50–51 Executed; Days 52–56 Planned Upcoming Schedule)*
- **Baseline Verified:** `develop` / `origin/develop` at `fe20e93a49574fdfdeb02f256d1f0343c6a99daa` (`fe20e93`, `merge: integrate AutoSOC Day 48-49` atop `71c17c6`). *(Note: prompt reference `e78fc80` does not exist in Git; `fe20e93` is the actual accepted baseline.)*
- **Daily Implementation Records:**
  - [Day50_Shreyash_Implementation.md](file:///C:/Users/ACER/Downloads/AutoSOC/docs/security/daily-plans/week8/Day50_Shreyash_Implementation.md) *(Completed)*
  - [Day51_Shreyash_Implementation.md](file:///C:/Users/ACER/Downloads/AutoSOC/docs/security/daily-plans/week8/Day51_Shreyash_Implementation.md) *(Completed)*
  - `Day52`–`Day56` daily records will be created only as those days are executed.

---

## 1. Phase 3 and Week 8 Objectives

- **Phase 3 Theme (Weeks 8–11, Days 50–77):** Threat Intelligence and Knowledge Layer.
- **Week 8 Frontend Objective:**
  - **Days 50–51 (Completed):** Establish typed Phase 3 frontend API contracts and sanitized normalizers for Threat Intelligence sources, IOC records (`ip`, `domain`, `url`, `file_hash`, etc.), observable enrichment provenance, and MITRE ATT&CK tactics/techniques without fabricating backend endpoints, scores, counts, or freshness; upgrade [`/threat-intelligence`](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/app/(dashboard)/threat-intelligence/page.tsx) and [`/mitre`](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/app/(dashboard)/mitre/page.tsx) against:
    1. Live mounted backend contracts already in `fe20e93` (`GET /api/v1/events/threat-intelligence/providers`, `GET /api/v1/events/enrichments`, `GET /api/v1/detections/rules/sigma`).
    2. Explicit `@provisional` Phase 3 Week 8 API boundaries (`GET /api/v1/threat-intelligence/sources`, `GET /api/v1/threat-intelligence/iocs`, `GET /api/v1/threat-intelligence/iocs/{ioc_id}`, `GET /api/v1/mitre/tactics`, `GET /api/v1/mitre/techniques`) clearly flagged as pending DJ/Pranjal backend implementation when `404`/`501`.
  - **Days 52–56 (Planned):** Reconcile `@provisional` contracts against DJ and Pranjal's merged Week 8 backend endpoints, wire live TI/IOC and MITRE exploration, add read-only deep links from existing Phase 2 routes (`/alerts`, `/incidents`, `/detections`, `/events`), complete security/accessibility hardening, and deliver verified Week 8 central integration ready for Week 9 (`Days 57–63`).
- **Phase Boundaries Enforced:** Zero Phase 4 LLM triage summaries/recommended actions/reasoning timelines, zero Phase 5 multi-agent or SOAR controls, zero SHAP plots, and zero Neo4j attack graphs across the entire Week 8 (`Days 50–56`) schedule.

---

## 2. Week 8 Day-by-Day Schedule (Days 50–56)

### Day 50 — Threat Intelligence UX and API Contract Foundation `[COMPLETED]`
1. Complete Git preflight (`develop @ fe20e93`) and Week 8 documentation structure (`Week8_Shreyash_Daily_Plan.md`, `Day50_Shreyash_Implementation.md`, `Day51_Shreyash_Implementation.md`).
2. Audit existing App Router pages (`/threat-intelligence`, `/mitre`, `/investigations`, `/agents`, `/alerts`, `/incidents`, `/detections`, `/events`), reusable components (`ProviderStatusPanel`, `EnrichmentContextPanel`, `SigmaCatalogPanel`, `Table`, `Badge`, `LoadingState`, `ErrorState`, `EmptyState`), auth context (`useAuth`), and [api.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/lib/api.ts) / [types/index.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/types/index.ts).
3. Coordinate contract alignment with DJ and Pranjal across TI sources, IOC list/detail DTOs, observable types/canonical values, source provenance, confidence/timestamps, MITRE ATT&CK tactics/techniques/sub-techniques, related IOC refs, source ingestion status/validation errors, and bounded pagination/filtering/sorting.
4. Add Phase 3 TypeScript contracts, `queryEventEnrichments()` for mounted `GET /api/v1/events/enrichments`, `@provisional` Week 8 TI/IOC/MITRE query helpers + normalizers, and strict external URL validator (`http:` / `https:` only) in `types/index.ts` and `lib/api.ts`.

### Day 51 — Implement Phase 3 Knowledge UI Foundation & Verify `[COMPLETED]`
1. Build reusable TI/IOC & Knowledge Source Status components (`frontend/src/features/threat-intelligence/`):
   - Knowledge Source Status & Provider Overview (`KnowledgeSourceStatusPanel`), distinguishing live `/api/v1/events/threat-intelligence/providers` vs pending `/api/v1/threat-intelligence/sources` with zero ingestion-trigger buttons.
   - IOC & Persisted Observable Explorer + Detail Panel (`ThreatIntelDashboard`, `IocDetailPanel`) showing IOC type, canonical value, source/provenance, timestamps, confidence only when supplied, MITRE references when returned, pagination/filtering, and safe external links.
2. Build MITRE ATT&CK Explorer components (`frontend/src/features/mitre/`):
   - Tactic navigation (`aria-pressed`), technique/sub-technique list, accessible Technique Detail panel (tactic, `technique_id`, `sub_technique_id`, `name`, `description`, `source_version`, safe external reference links, backend-supplied related IOCs, and mounted Sigma rule ATT&CK mappings from `GET /api/v1/detections/rules/sigma`).
3. Update `/threat-intelligence` and `/mitre` App Router pages (`page.tsx`) preserving role-aware session visibility (`useAuth`) and fail-closed `401`/`403`/`404`/`409`/`429`/`503` semantics.
4. Implement comprehensive Jest tests (`src/__tests__/day50-51-threat-intel-mitre.test.tsx`), run full Jest, `npx tsc --noEmit`, `npm run lint`, `npm run build`, and headless Edge Chromium CDP verification, separating mocked tests from live backend checks.

### Day 52 — Contract Reconciliation & Extended Query Controls `[PLANNED — NOT STARTED]`
1. Reconcile `@provisional` Phase 3 TypeScript DTOs, field mappings, and API path contracts in [types/index.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/types/index.ts) and [api.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/lib/api.ts) against DJ and Pranjal's merged Week 8 backend OpenAPI/Pydantic schemas once available on `develop` or the approved integration branch.
2. Align extended query allowlists and filter controls (bounded `limit`/`offset`, `source`, `ioc_type`, `mitre_technique`, `sort_by`, `sort_order`, `include_subtechniques`, `source_version`), canonical confidence semantics (`null` when `unknown`), source provenance rules, and validation error formats.
3. Confirm fail-closed HTTP error parity (`401`, `403`, `404`, `409`, `422`, `429`, `503`) and confirm whether any admin-only ingestion status or manual trigger endpoints are intentionally out of scope or RBAC-gated before exposing UI affordances.
4. Update contract unit tests to assert strict rejection of drifted or malformed backend fields without silent fallback defaults.

### Day 53 — Live Backend Integration (`/threat-intelligence` & `/mitre`) `[PLANNED — NOT STARTED]`
1. Wire [`/threat-intelligence`](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/app/(dashboard)/threat-intelligence/page.tsx) (`KnowledgeSourceStatusPanel`, `ThreatIntelDashboard`, `IocDetailPanel`) cleanly to DJ's live mounted TI source status, paginated IOC search, and IOC detail endpoints, removing pending HTTP `404` notices only after live endpoints return `200 OK` on verified schemas.
2. Wire [`/mitre`](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/app/(dashboard)/mitre/page.tsx) (`MitreExplorerDashboard`, `MitreTechniqueDetailPanel`) cleanly to live MITRE Enterprise tactics, techniques/sub-techniques, and backend-supplied related IOCs alongside live Sigma ATT&CK mappings (`GET /api/v1/detections/rules/sigma`).
3. Verify partial-degradation handling so an outage or `429`/`503` on one panel (e.g. IOC corpus or TI source health) never breaks live mounted panels (e.g. event enrichment provenance or Sigma mappings).
4. Execute live full-stack browser (Edge/Chrome CDP) E2E verification against running Postgres/Redis/Qdrant/Kafka + seeded TI & MITRE fixtures, capturing screenshots and network/console evidence.

### Day 54 — Read-Only Cross-Route Intelligence & ATT&CK Deep-Linking `[PLANNED — NOT STARTED]`
1. Connect existing Phase 2 operational views (`/alerts`, `/incidents`, `/detections`, `/events`) with read-only deep links into [`/mitre`](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/app/(dashboard)/mitre/page.tsx) (e.g., technique filter query parameter) and [`/threat-intelligence`](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/app/(dashboard)/threat-intelligence/page.tsx) (observable/IOC lookup filter), strictly populated from backend-returned `mitre_techniques`, `matched_indicators`, and persisted observables.
2. Validate and sanitize deep-link query parameters client-side (`technique_id`, `ioc`, `ioc_type`, `source`) so tampered, oversized, or non-matching URL parameters fail safely into clear empty/invalid-filter feedback without throwing or forging backend correlations.
3. Preserve return-to-context UX, Option A in-memory auth session state across route transitions, and strict Phase 3 boundaries (zero LLM triage narrative cards, zero automated response buttons, zero Phase 5 attack graphs).
4. Add route-transition and deep-link Jest tests covering `/alerts`, `/incidents`, `/detections`, and `/events` handoffs into `/mitre` and `/threat-intelligence`.

### Day 55 — Week 8 Security, Adversarial Input & Accessibility Hardening `[PLANNED — NOT STARTED]`
1. Expand adversarial Jest test coverage across Phase 3 views for XSS/HTML/script payloads in IOC values, descriptions, provenance strings, MITRE descriptions, and validation errors, verifying strictly inert rendering and secret/control-character redaction.
2. Verify external reference URL blocking (`javascript:`, `data:`, `vbscript:`, `file:`, credentialed URLs, malformed hosts) and fail-closed session/RBAC handling (`401`/`403`/`409`/`429`/`503`) across both standalone routes and deep-linked entry points.
3. Run responsive overflow and layout QA sweeps at `1440px` (desktop), `768px` (tablet), and `390px` (mobile) ensuring zero horizontal scrollbar, readable tables/cards, and usable filter/pagination controls.
4. Perform complete keyboard navigation and screen-reader semantics audit (`Tab`/`Shift+Tab`, visible `:focus-visible` indicators, `Escape`/Back focus restoration from detail drawers/panels, `aria-pressed` states, `aria-live` status feedback, and `<table>` heading associations).

### Day 56 — Week 8 Central Integration, Final Regression & Week 9 Handoff `[PLANNED — NOT STARTED]`
1. Reconcile Shreyash's Week 8 frontend branch with DJ and Pranjal's merged backend and evaluation branches during Week 8 central integration, resolving contract or UI drift cleanly without reverting accepted Phase 2 contracts (`/alerts`, `/incidents`, `/events`, `/detections`, `/pipeline`).
2. Execute full post-integration static, unit, build, and browser verification gates on the integrated repository state:
   - `npx tsc --noEmit` (`0` errors)
   - `npm run lint` (`0` errors, `0` warnings)
   - Full Jest suite (`0` failures; separating mocked suites cleanly from live checks)
   - `npm run build` (`Next.js` production build clean)
   - Live full-stack Chrome/Edge CDP verification covering Week 7 core regression + Week 8 TI/IOC/MITRE + deep-link operator workflows with zero console/page errors and zero failed unexpected network calls.
3. Document Week 8 closure report / Day 56 verification results and prepare clean handoff into **Week 9 (`Days 57–63`, Phase 3 Knowledge Layer continuation — Qdrant semantic/vector threat knowledge exploration)** without initiating Phase 4 LLM features.

---

## 3. UI and API Acceptance Criteria

- Live mounted endpoints (`GET /api/v1/events/threat-intelligence/providers`, `GET /api/v1/events/enrichments`, `GET /api/v1/detections/rules/sigma`) integrate via strictly bounded query/response normalizers.
- Pending Week 8 Phase 3 endpoints (`/api/v1/threat-intelligence/sources`, `/api/v1/threat-intelligence/iocs*`, `/api/v1/mitre/tactics`, `/api/v1/mitre/techniques`) return structured `{ supported: false }` on HTTP `404`/`501` without faking success, fabricating IOC counts/scores/timestamps, or mapping IOCs to techniques without backend evidence.
- Non-404 errors (`401`, `403`, `409`, `422`, `429`, `500`, `503`, timeout/network) surface honest contextual error banners via `classifyContextualApiFailure` with retry/sign-in actions as appropriate, preserving auth state except where existing `ApiClient` `401` expiry rules apply.
- No manual feed-ingestion trigger buttons appear anywhere in the UI until DJ confirms ingestion endpoints and RBAC authorization.
- Cross-route deep links planned for Day 54 must render strictly from backend-supplied `mitre_techniques`, `matched_indicators`, and persisted observables (`GET /api/v1/events/enrichments`), validating all URL query params cleanly before filtering.

---

## 4. Accessibility and Security Requirements

- **Security:** Treat IOC values, descriptions, provenance evidence, and validation errors strictly as inert text; zero `dangerouslySetInnerHTML`; strip/redact secrets and control characters; block `javascript:`, `data:`, `vbscript:`, `file:`, and credentialed URLs from becoming clickable `<a href>` links; preserve Option A in-memory auth and role-based session visibility.
- **Accessibility & UX:** Semantic headings (`h1`/`h2`/`h3`), ARIA landmarks, labeled filters, accessible `<table>` markup (`TableHeader`/`TableHead`), keyboard focusable controls with visible focus rings, `Escape`/Back exit from detail views returning focus cleanly, and zero horizontal overflow on `1440px`, `768px`, and `390px` viewports.

---

## 5. Dependencies on DJ and Pranjal

| Team Member | Week 8 Contract / Endpoint Dependency | Current Repository Status (`develop @ fe20e93`) |
|---|---|---|
| **DJ (Backend Architecture & DB)** | Mount Phase 3 Week 8 endpoints (`GET /api/v1/threat-intelligence/sources`, `GET /api/v1/threat-intelligence/iocs`, `GET /api/v1/threat-intelligence/iocs/{ioc_id}`, `GET /api/v1/mitre/tactics`, `GET /api/v1/mitre/techniques`), confirm pagination/sort query param allowlists, error schemas (`404`/`422`/`429`/`503`), and auth enforcement parity once Decision `#6` is implemented. | **Pending** — Existing mounted endpoints verified: `/api/v1/events/threat-intelligence/providers`, `/api/v1/events/enrichments`, `/api/v1/detections/rules/sigma`. |
| **Pranjal (TI, IOC & MITRE Evaluation)** | Confirm canonical IOC types (`ip`, `domain`, `url`, `file_hash`, `email`, `cve`), confidence semantics (`null` when `unknown` vs `[0.0, 1.0]`), MITRE tactic/technique/sub-technique DTOs (`mitre/__init__.py` currently empty), source provenance rules, and validation error disposition formats. | **Pending** — Existing canonical observable enrichment schemas verified in `backend/app/threat_intelligence/schemas.py` & `provider_contract.py`. |

---

## 6. Tests and Verification Plan

- **Unit & UI Tests (Jest):** New `frontend/src/__tests__/day50-51-threat-intel-mitre.test.tsx` covering IOC list/detail, source attribution, MITRE tactic navigation & technique detail, loading/empty/error/pending states, `401`/`403`/`503` handling, malformed payload rejection, XSS script-payload inertness, `javascript:`/`data:` vs `https:` URL validation, and keyboard/responsive interactions.
- **Regression & Static:** Week 7 Jest regression suites + full Jest suite, `npx tsc --noEmit`, `npm run lint`, `npm run build`.
- **Browser E2E:** Edge Chromium CDP inspection of `/threat-intelligence` and `/mitre` separated strictly into live unmodified backend (`fe20e93`) vs mocked/test views.

---

## 7. Actual Completed Work *(Days 50–51 Only — Days 52–56 Not Started)*

- **Branch & Baseline:** Created `feature/shreyash/day50-51` cleanly atop accepted Phase 2 `develop` (`fe20e93a49574fdfdeb02f256d1f0343c6a99daa`, `merge: integrate AutoSOC Day 48-49`). Zero commits, pushes, or merges executed.
- **Week 8 Planning Docs Created:** [Week8_Shreyash_Daily_Plan.md](file:///C:/Users/ACER/Downloads/AutoSOC/docs/security/weekly-plans/Week8_Shreyash_Daily_Plan.md), [Day50_Shreyash_Implementation.md](file:///C:/Users/ACER/Downloads/AutoSOC/docs/security/daily-plans/week8/Day50_Shreyash_Implementation.md), [Day51_Shreyash_Implementation.md](file:///C:/Users/ACER/Downloads/AutoSOC/docs/security/daily-plans/week8/Day51_Shreyash_Implementation.md).
- **Phase 3 Contracts & API Boundary (`frontend/src/types/index.ts`, `frontend/src/lib/api.ts`):**
  - Added mounted `queryEventEnrichments` / `buildEventEnrichmentsQueryString` targeting `GET /api/v1/events/enrichments`.
  - Added `@provisional` Phase 3 Week 8 contracts and bounded normalizers (`ThreatIntelSourceRecord`, `ThreatIntelIocRecord`, `MitreAttackTacticRecord`, `MitreAttackTechniqueRecord`, `queryThreatIntelSourcesProvisional`, `queryThreatIntelIocsProvisional`, `fetchThreatIntelIocByIdProvisional`, `queryMitreTacticsProvisional`, `queryMitreTechniquesProvisional`) returning `{ supported: false }` on HTTP `404`/`501` without fabricating metrics.
  - Added strict `validateSafeExternalHttpUrl()` permitting only `http:` / `https:` links without embedded credentials or control chars and surfacing `unsafe_url_blocked` flags cleanly.
- **Knowledge, IOC & MITRE UI Components & Routes (`frontend/src/`):**
  - Created `features/threat-intelligence/`: `KnowledgeSourceStatusPanel`, `IocDetailPanel`, `ThreatIntelDashboard`, and updated `/threat-intelligence`.
  - Created `features/mitre/`: `MitreTechniqueDetailPanel`, `MitreExplorerDashboard`, `index.ts`, and updated `/mitre` cleanly with curated live Sigma rule ATT&CK mappings from `GET /api/v1/detections/rules/sigma` and pending `HTTP 404` notices for `/api/v1/mitre/*`.
- **Verification Observed:**
  - `npx tsc --noEmit`: Exit `0` (`0` errors)
  - `npm run lint`: Exit `0` (`0` errors, `0` warnings)
  - Focused Day 50–51 + Week 7 Jest (`7` suites): `7/7` suites, `49/49` tests passed
  - Full Jest (`45` suites): `45/45` suites, `481/481` tests passed
  - `npm run build` (`Next.js 16.4.6` Turbopack): Exit `0`, `17/17` static pages generated
  - Live Unmodified Backend + Edge Chromium `Edg/158.0.4370.61` CDP (`backend/verify.py` `4/4` `OK`): Exit `0`, `0` runtime exceptions, `0` console errors, `0` viewport overflow on `1440`/`768`/`390`.

---

## 8. Execution Gates & Week 9 Handoff Rules *(Days 52–56 Advisory / Upcoming Only — Do Not Implement Until Assigned)*

1. **Contract Gate (Before Day 52–53 Implementation):** Do not remove `@provisional` markers or `404`/`501` pending fallbacks until DJ and Pranjal's Week 8 backend endpoints are merged, schema-verified, and tested live against PostgreSQL/Qdrant.
2. **Deep-Link Scope Gate (Day 54):** Keep cross-linking between `/alerts`, `/incidents`, `/detections`, `/events` and `/mitre` / `/threat-intelligence` strictly read-only, grounded in backend evidence without inventing client-side correlations.
3. **Phase Boundary & Week 9 Transition (Day 56 -> Day 57):** After Week 8 central integration verification passes on Day 56, Week 9 (`Days 57–63`) continues Phase 3 — Threat Intelligence and Knowledge Layer (e.g., Qdrant semantic/vector knowledge retrieval & threat context views) while keeping Phase 4 LLM triage/reasoning UI and Phase 5 multi-agent/SOAR/attack-graph features out of scope.
