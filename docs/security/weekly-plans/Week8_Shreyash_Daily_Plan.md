# AutoSOC — Week 8 Shreyash Implementation Plan (Frontend, Threat Intelligence & MITRE ATT&CK)

- **Document Status:** `COMPLETED_FOR_REVIEW — DAY 50–51 EXECUTED ON feature/shreyash/day50-51`
- **Owner:** Shreyash *(Next.js Frontend, TypeScript Contracts, Threat Intelligence Visualization, MITRE ATT&CK Explorer, Accessibility & Testing)*
- **Roadmap Phase / Week:** Phase 3 — Threat Intelligence and Knowledge Layer | Week 8, Days 50–56 *(Current Assignment: Days 50–51; Phase 2 Days 22–49 Formally Accepted at `develop` @ `fe20e93`)*
- **Baseline Verified:** `develop` / `origin/develop` at `fe20e93a49574fdfdeb02f256d1f0343c6a99daa` (`fe20e93`, `merge: integrate AutoSOC Day 48-49` atop `71c17c6`). *(Note: prompt reference `e78fc80` does not exist in Git; `fe20e93` is the actual accepted baseline.)*
- **Daily Implementation Records:**
  - [Day50_Shreyash_Implementation.md](file:///C:/Users/ACER/Downloads/AutoSOC/docs/security/daily-plans/week8/Day50_Shreyash_Implementation.md)
  - [Day51_Shreyash_Implementation.md](file:///C:/Users/ACER/Downloads/AutoSOC/docs/security/daily-plans/week8/Day51_Shreyash_Implementation.md)

---

## 1. Phase 3 and Week 8 Objectives

- **Phase 3 Theme (Weeks 8–11, Days 50–77):** Threat Intelligence and Knowledge Layer.
- **Week 8 Frontend Objective:**
  - Establish typed Phase 3 frontend API contracts and sanitized normalizers for Threat Intelligence sources, IOC records (`ip`, `domain`, `url`, `file_hash`, etc.), observable enrichment provenance, and MITRE ATT&CK tactics/techniques without fabricating backend endpoints, scores, counts, or freshness.
  - Upgrade existing stub routes ([`/threat-intelligence`](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/app/(dashboard)/threat-intelligence/page.tsx) and [`/mitre`](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/app/(dashboard)/mitre/page.tsx)) into usable, accessible, XSS-safe operator UIs grounded strictly in:
    1. Live mounted backend contracts already in `fe20e93` (`GET /api/v1/events/threat-intelligence/providers`, `GET /api/v1/events/enrichments`, `GET /api/v1/detections/rules/sigma`).
    2. Explicit `@provisional` Phase 3 Week 8 API boundaries (`GET /api/v1/threat-intelligence/sources`, `GET /api/v1/threat-intelligence/iocs`, `GET /api/v1/threat-intelligence/iocs/{ioc_id}`, `GET /api/v1/mitre/tactics`, `GET /api/v1/mitre/techniques`) clearly flagged as pending DJ/Pranjal backend implementation when `404`/`501`.
- **Phase Boundaries Enforced:** Zero Phase 4 LLM triage summaries/recommended actions/reasoning timelines, zero Phase 5 multi-agent or SOAR controls, zero SHAP plots, and zero Neo4j attack graphs.

---

## 2. Day 50 and Day 51 Tasks

### Day 50 — Threat Intelligence UX and API Contract Foundation
1. Complete Git preflight (`develop @ fe20e93`) and Week 8 documentation structure (`Week8_Shreyash_Daily_Plan.md`, `Day50_Shreyash_Implementation.md`, `Day51_Shreyash_Implementation.md`).
2. Audit existing App Router pages (`/threat-intelligence`, `/mitre`, `/investigations`, `/agents`, `/alerts`, `/incidents`, `/detections`, `/events`), reusable components (`ProviderStatusPanel`, `EnrichmentContextPanel`, `SigmaCatalogPanel`, `Table`, `Badge`, `LoadingState`, `ErrorState`, `EmptyState`), auth context (`useAuth`), and [api.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/lib/api.ts) / [types/index.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/types/index.ts).
3. Coordinate contract alignment with DJ and Pranjal across TI sources, IOC list/detail DTOs, observable types/canonical values, source provenance, confidence/timestamps, MITRE ATT&CK tactics/techniques/sub-techniques, related IOC refs, source ingestion status/validation errors, and bounded pagination/filtering/sorting.
4. Add Phase 3 TypeScript contracts, `queryEventEnrichments()` for mounted `GET /api/v1/events/enrichments`, `@provisional` Week 8 TI/IOC/MITRE query helpers + normalizers, and strict external URL validator (`http:` / `https:` only) in `types/index.ts` and `lib/api.ts`.

### Day 51 — Implement Phase 3 Knowledge UI Foundation & Verify
1. Build reusable TI/IOC & Knowledge Source Status components (`frontend/src/features/threat-intelligence/`):
   - Knowledge Source Status & Provider Overview (`KnowledgeSourceStatusPanel`), distinguishing live `/api/v1/events/threat-intelligence/providers` vs pending `/api/v1/threat-intelligence/sources` with zero ingestion-trigger buttons.
   - IOC & Persisted Observable Explorer + Detail Panel (`ThreatIntelDashboard`, `IocDetailPanel`) showing IOC type, canonical value, source/provenance, timestamps, confidence only when supplied, MITRE references when returned, pagination/filtering, and safe external links.
2. Build MITRE ATT&CK Explorer components (`frontend/src/features/mitre/`):
   - Tactic navigation (`aria-pressed`), technique/sub-technique list, accessible Technique Detail panel (tactic, `technique_id`, `sub_technique_id`, `name`, `description`, `source_version`, safe external reference links, backend-supplied related IOCs, and mounted Sigma rule ATT&CK mappings from `GET /api/v1/detections/rules/sigma`).
3. Update `/threat-intelligence` and `/mitre` App Router pages (`page.tsx`) preserving role-aware session visibility (`useAuth`) and fail-closed `401`/`403`/`404`/`409`/`429`/`503` semantics.
4. Implement comprehensive Jest tests (`src/__tests__/day50-51-threat-intel-mitre.test.tsx`), run full Jest, `npx tsc --noEmit`, `npm run lint`, `npm run build`, and headless Edge Chromium CDP verification, separating mocked tests from live backend checks.

---

## 3. UI and API Acceptance Criteria

- Live mounted endpoints (`GET /api/v1/events/threat-intelligence/providers`, `GET /api/v1/events/enrichments`, `GET /api/v1/detections/rules/sigma`) integrate via strictly bounded query/response normalizers.
- Pending Week 8 Phase 3 endpoints (`/api/v1/threat-intelligence/sources`, `/api/v1/threat-intelligence/iocs*`, `/api/v1/mitre/tactics`, `/api/v1/mitre/techniques`) return structured `{ supported: false }` on HTTP `404`/`501` without faking success, fabricating IOC counts/scores/timestamps, or mapping IOCs to techniques without backend evidence.
- Non-404 errors (`401`, `403`, `409`, `422`, `429`, `500`, `503`, timeout/network) surface honest contextual error banners via `classifyContextualApiFailure` with retry/sign-in actions as appropriate, preserving auth state except where existing `ApiClient` `401` expiry rules apply.
- No manual feed-ingestion trigger buttons appear anywhere in the UI until DJ confirms ingestion endpoints and RBAC authorization.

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

## 7. Actual Completed Work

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

## 8. Advisory Recommendation for Day 52–53 *(Advisory Only — Do Not Implement)*

1. Reconcile `@provisional` Phase 3 Week 8 TypeScript DTOs and endpoints in `frontend/src/types/index.ts` and `frontend/src/lib/api.ts` against DJ & Pranjal's merged Week 8 backend endpoints once pushed to `develop`.
2. Connect `/threat-intelligence` IOC filtering/pagination and `/mitre` full Enterprise tactic/technique explorer live against DJ's mounted PostgreSQL/Qdrant endpoints, adding live E2E CDP verification once backend seed data is available.
3. Evaluate read-only cross-linking between Alerts/Incidents/Detections (`mitre_techniques`, `matched_indicators`) and `/threat-intelligence` + `/mitre` deep links without stepping into Phase 4 LLM triage/reasoning UI.
