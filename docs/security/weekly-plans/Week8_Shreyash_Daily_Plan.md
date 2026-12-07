# AutoSOC — Week 8 Shreyash Implementation Plan (Frontend, Threat Intelligence & MITRE ATT&CK)

- **Document Status:** `DAY 50–56 COMPLETE ON DEVELOP (PHASE 3 ROUTES UNMOUNTED AT 404 PENDING BACKEND ROUTER MOUNT & DOCKER RUNTIME)`
- **Owner:** Shreyash *(Next.js Frontend, TypeScript Contracts, Threat Intelligence Visualization, MITRE ATT&CK Explorer, Knowledge Base, Accessibility & Testing)*
- **Roadmap Phase / Week:** Phase 3 — Threat Intelligence and Knowledge Layer | Week 8, Days 50–56 *(Days 50–55 Executed; Day 56 Central Integration & Closure Planned)*
- **Baseline Verified:** `develop` / `origin/develop` at `c1aebd0` (`merge: integrate AutoSOC Day 52-53`, treating Day 52–53 as `CONDITIONALLY_READY_FOR_ACCEPTANCE`)
- **Daily / Integration Implementation Records:**
  - [Day50_Shreyash_Implementation.md](file:///C:/Users/ACER/Downloads/AutoSOC/docs/security/daily-plans/week8/Day50_Shreyash_Implementation.md) *(Completed)*
  - [Day51_Shreyash_Implementation.md](file:///C:/Users/ACER/Downloads/AutoSOC/docs/security/daily-plans/week8/Day51_Shreyash_Implementation.md) *(Completed)*
  - [day52-53_shreyash_implementation_report.md](file:///C:/Users/ACER/Downloads/AutoSOC/docs/security/integration/day52-53_shreyash_implementation_report.md) *(Day 52–53 Combined Implementation Report)*
  - [day54-55_shreyash_implementation_report.md](file:///C:/Users/ACER/Downloads/AutoSOC/docs/security/integration/day54-55_shreyash_implementation_report.md) *(Day 54–55 Implementation Report)*
  - [day56_shreyash_implementation_report.md](file:///C:/Users/ACER/Downloads/AutoSOC/docs/security/integration/day56_shreyash_implementation_report.md) *(Day 56 Week 8 Integration & Closeout Report)*

---

## 1. Phase 3 and Week 8 Objectives

- **Phase 3 Theme (Weeks 8–11, Days 50–77):** Threat Intelligence and Knowledge Layer.
- **Week 8 Frontend Objective:**
  - **Days 50–51 (Completed):** Establish typed Phase 3 frontend API contracts and sanitized normalizers for Threat Intelligence sources, IOC records (`ip`, `domain`, `url`, `file_hash`, etc.), observable enrichment provenance, and MITRE ATT&CK tactics/techniques without fabricating backend endpoints, scores, counts, or freshness; upgrade [`/threat-intelligence`](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/app/(dashboard)/threat-intelligence/page.tsx) and [`/mitre`](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/app/(dashboard)/mitre/page.tsx) against:
    1. Live mounted backend contracts already in `fe20e93` (`GET /api/v1/events/threat-intelligence/providers`, `GET /api/v1/events/enrichments`, `GET /api/v1/detections/rules/sigma`).
    2. Explicit `@provisional` Phase 3 Week 8 API boundaries (`GET /api/v1/threat-intelligence/sources`, `GET /api/v1/threat-intelligence/iocs`, `GET /api/v1/threat-intelligence/iocs/{ioc_id}`, `GET /api/v1/mitre/tactics`, `GET /api/v1/mitre/techniques`) clearly flagged as pending DJ/Pranjal backend implementation when `404`/`501`.
  - **Days 52–53 (Executed — Conditional Live Integration):** Reconcile `@provisional` TypeScript contracts against merged Day 50–51 backend schemas in `develop @ 33064e4`, tighten bounded query validation/allowlists, verify FastAPI OpenAPI readiness (`30` mounted routes; no TI/MITRE/Knowledge routes mounted yet), harden partial degradation/timeouts/focus restoration across `/threat-intelligence` and `/mitre`, and keep genuine `404` pending states honest without fabricating data.
  - **Days 54–55 (Executed — Read-Only Cross-Route Knowledge Navigation & Security/Accessibility Hardening):** Delivered [phase3-navigation.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/navigation/phase3-navigation.ts), Knowledge Base UI ([`/knowledge`](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/app/(dashboard)/knowledge/page.tsx)), TI source/IOC deep linking, MITRE ATT&CK deep linking & cross-route links from `/alerts`, `/incidents`, `/detections`, and `/events`, separated Lifecycle (`Active`/`Expired`/`Revoked`/`Deprecated`/`Lifecycle Status Unknown`) vs Trust (`Trusted Provenance` for `is_untrusted_data=false`, `Untrusted External Data`, `Trust Status Unknown`) vs Operational Eligibility (`ProvenanceLifecycleBadges`), deep recursive forbidden-key blocking, `curated://` passive handling, and verified full Jest (`48/48` suites, `499/499` tests), ESLint (`0` errors, `0` warnings), `next build` (`18/18` routes), and headless Edge CDP checks.
  - **Day 56 (Completed):** Reconciled Week 8 frontend TypeScript DTOs, allowlists (`domain` + `total_chunks`, TI `severity`, `fetchMitreTechniqueByIdProvisional`, `ThreatIntelSourcesListResponse` runtime flags), and filter/sort/URL controls; passed `tsc --noEmit` (`0`), `eslint` (`0` errors/`0` warnings), full Jest (`50/50` suites, `517/517` mocked tests), `next build` (`18/18` routes), and 5-viewport headless Edge CDP verification; delivered central DJ/Pranjal closeout handoff & advisory Week 9 (`Days 57–58`) recommendations in [day56_shreyash_implementation_report.md](file:///C:/Users/ACER/Downloads/AutoSOC/docs/security/integration/day56_shreyash_implementation_report.md).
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

### Day 52 — Contract Reconciliation & Extended Query Controls `[COMPLETED — BRANCH feature/shreyash/day52-53]`
- **Objective:** Align provisional frontend Phase 3 DTOs with merged canonical backend schemas (`backend/app/threat_intelligence/knowledge_contracts.py`, `feed_contracts.py`, `backend/app/mitre/contracts.py`, `backend/app/knowledge/contracts.py`) and enforce bounded query parameter allowlists without removing `@provisional` markers before routes mount.
- **Actual Implementation:**
  1. **TypeScript Contracts Reconciled ([frontend/src/types/index.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/types/index.ts)):**
     - Tightened `ThreatIntelIocType` to canonical `"ip" | "domain" | "url" | "file_hash" | "email" | "cve"`, added `ThreatIntelIocProvenanceRecord`, `ThreatIntelValidationWarning`, `ThreatIntelIocSortField`, `ThreatIntelSourcesQueryParams`, extended `ThreatIntelSourceRecord` (`trust_tier`, `trust_level`, `data_format`, `operational_status`, `supported_ioc_types`, `provenance`, `unsafe_url_blocked`), extended `ThreatIntelIocRecord` (`original_values`, `provenance`, `classification`, `is_synthetic_fixture`, `validation_state`, `validation_warnings`), extended `MitreAttackTechniqueRecord` (`platforms`, `data_sources`, `deprecated`, `revoked`, `source_id`, `source_provenance`, `is_untrusted_data`, `related_ioc_count`, `related_ioc_ids`, `related_ti_references`), extended `MitreTechniqueQueryParams` (`source_version`), and added provisional Knowledge diagnostics/RAG contracts (`KnowledgeCollectionStatusRecord`, `RagRetrievedChunkRecord`, `RagRetrievalResultRecord`).
  2. **Strict Normalizers & Query Allowlists ([frontend/src/lib/api.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/lib/api.ts)):**
     - Fixed `normalizeCanonicalIocType`: explicitly maps `"hash" -> "file_hash"` and `"ipv4"/"ipv6" -> "ip"`, and **rejects** unknown IOC types cleanly (`null`) instead of passing arbitrary strings through or defaulting to `"ip"`.
     - Added strict optional ISO timestamp parsing, verdict allowlist checks, finite `[0.0, 1.0]` confidence with `null` preserved on unknown verdicts, `severity` (`1..5`), secret-redacted validation warnings, unsafe source URL tracking (`unsafe_url_blocked`), MITRE `Txxxx`/`Txxxx.xxx` and `TAxxxx` format validation, and Knowledge status/RAG payload normalizers (`normalizeKnowledgeCollectionStatus`, `normalizeRagRetrievalResult`).
     - Added explicit query validators (`validateThreatIntelIocQueryParams`, `validateMitreTechniqueQueryParams`, `validateThreatIntelSourcesQueryParams`, `normalizeMitreTechniqueIdParam`, `normalizeMitreTacticQueryParam`) rejecting booleans, floats, `NaN`, `Infinity`, unknown sort fields, invalid sort orders, invalid technique IDs, unsupported IOC types, invalid `source_version`, non-boolean `include_subtechniques`, and unsupported query keys.
- **Dependencies:** DJ & Pranjal Day 52–53 backend branches / OpenAPI route freeze (none present yet beyond `develop @ 33064e4`).

### Day 53 — Conditional Live Backend Integration & Degradation Handling `[COMPLETED — ROUTES UNMOUNTED / HONEST PENDING STATE PRESERVED]`
- **Objective:** Inspect FastAPI route registration & OpenAPI schema cleanly; wire live endpoints only if genuinely mounted and verified, or maintain honest `{ supported: false }` pending states, strengthen partial panel degradation, timeout visibility, and keyboard focus restoration.
- **Actual Implementation:**
  1. **Endpoint Readiness Gate Audited (`OpenAPI 3.1.0`):** Inspected `backend/main.py` (`app.openapi()` -> `30` registered paths). Confirmed `GET /api/v1/events/threat-intelligence/providers`, `GET /api/v1/events/enrichments`, and `GET /api/v1/detections/rules/sigma` remain mounted, while **all** Phase 3 Week 8 candidate routes (`/api/v1/threat-intelligence/*`, `/api/v1/threat-intel/*`, `/api/v1/mitre/*`, `/api/v1/knowledge/*`) remain unmounted (`404`). Preserved `@provisional` flags and HTTP `404`/`501` pending notices honestly without fabricating data or ingestion actions.
  2. **UI Controls, Timeout & Partial-Degradation Fixes ([threat-intel-dashboard.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/threat-intelligence/threat-intel-dashboard.tsx), [knowledge-source-status-panel.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/threat-intelligence/knowledge-source-status-panel.tsx), [ioc-detail-panel.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/threat-intelligence/ioc-detail-panel.tsx), [mitre-explorer-dashboard.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/mitre/mitre-explorer-dashboard.tsx), [mitre-technique-detail-panel.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/mitre/mitre-technique-detail-panel.tsx)):**
     - Fixed request timeout handling across both dashboards: stopped ignoring `AbortError` when `controller.signal.aborted === false` so backend request timeouts surface explicit `ErrorState` diagnostics instead of silent blanks.
     - Exposed validated IOC `source`, `mitre_technique`, `sort_by`, `sort_order` controls and MITRE `source_version` + `include_subtechniques` controls with inline validation alerts.
     - Rendered source `trust_tier`/`data_format`/`supported_ioc_types`/`provenance`/`[Blocked Unsafe URL]`, IOC `expires_at`/`Expired`/`Private/Reserved IP Guard`/provenance/validation warnings, and MITRE `Revoked`/`Deprecated`/`Platforms`/`Data Sources`/`Untrusted External Data` badges strictly from backend fields.
     - Separated `tacticsError` vs `techniquesError` vs `sigmaError` in `MitreExplorerDashboard` and surfaced non-blocking HTTP `404` notices when IOC detail lookup misses; replaced detached DOM button refs with deterministic `data-focus-restore-key` focus restoration after `Escape`/Back.
- **Tests & Limitations:**
  - Added [day52-53-contracts-degradation.test.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/__tests__/day52-53-contracts-degradation.test.tsx) (`7` mocked integration/contract tests); full suite `46/46` suites (`489/489` tests), `npx tsc --noEmit` (`0`), `npm run lint` (`0`), `npm run build` (`17/17`) passed.
  - Docker services (`Postgres`, `Redis`, `Qdrant`, `Kafka`) were stopped locally (`npipe:////./pipe/dockerDesktopLinuxEngine` absent); unmodified FastAPI `uvicorn` + `next start` + Edge `Edg/158.0.4370.61` CDP verified `OpenAPI` `404` pending banners, `/providers` `200`, `/rules/sigma` `200`, `/enrichments` `500` clean degraded banner, zero horizontal overflow (`1440`/`768`/`390`), and zero runtime exceptions. Full DB-backed live E2E remains blocked pending Docker runtime & DJ/Pranjal Week 8 endpoint mount.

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

### Day 56 — Week 8 Central Integration, Final Regression & Week 9 Handoff `[COMPLETED]`
1. Reconcile Shreyash's Week 8 frontend contracts & UI with integrated backend schemas (`develop @ 0b94258`) and shared uncommitted backend persistence updates (`KnowledgeDocumentSortField` `domain` + `total_chunks`, TI `severity` + `created_at`, `ThreatIntelSourcesListResponse` runtime flags, `GET /api/v1/mitre/techniques/{technique_id}`, `include_deprecated`/`exclude_revoked`/`exclude_untrusted` UI & URL sync, and `MitreExplorerDashboard` `useEffect` dependency fix).
2. Add [day56-week8-reconciliation-security.test.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/__tests__/day56-week8-reconciliation-security.test.tsx) (`5/5` mocked tests) and verify full post-final-edit gates:
   - `npx tsc --noEmit` (`0` errors)
   - `npm run lint` (`0` errors, `0` warnings)
   - Full sequential Jest (`npx jest --runInBand --no-cache`, `50/50` suites, `517/517` mocked tests passed)
   - `npm run build` (`Next.js 16.4.6` Turbopack, `18/18` static pages)
   - Live unmodified `uvicorn` (`127.0.0.1:8000`) + built `next start` (`localhost:3000`) via headless Microsoft Edge (`Edg/158.0.4370.61`) CDP across `12` route states and `35` viewport measurements (`1440×900`, `1024×768`, `768×1024`, `390×844`, `360×800`): `0` runtime exceptions, `0` console errors, `0` horizontal overflow, `0` `/api/v1/threat-intel/*` requests.
3. Document Week 8 closure report / Day 56 verification results and prepare clean handoff into **Week 9 (`Days 57–63`, Phase 3 Knowledge Layer continuation — Qdrant semantic/vector threat knowledge exploration)** in [day56_shreyash_implementation_report.md](file:///C:/Users/ACER/Downloads/AutoSOC/docs/security/integration/day56_shreyash_implementation_report.md) without initiating Day 57–58 implementation or Phase 4 LLM features.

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

| Team Member | Week 8 Contract / Endpoint Dependency | Current Repository Status (`develop @ 33064e4`) |
|---|---|---|
| **DJ (Backend Architecture & DB)** | Freeze canonical Week 8 endpoint naming (`/api/v1/threat-intelligence/*` vs `/api/v1/threat-intel/*` & `/api/v1/knowledge/mitre/techniques`, `/api/v1/knowledge/status`, `POST /api/v1/knowledge/retrieve`), mount endpoints atop DB/Qdrant, confirm pagination/sort query allowlists, error schemas (`404`/`422`/`429`/`503`), and auth parity relative to Decision `#6`/`#7`. | **Unmounted on `develop @ 33064e4`** — `app/threat_intelligence/feed_contracts.py` & `app/knowledge/` contracts merged cleanly; HTTP router still mounts only `30` routes (`/events/threat-intelligence/providers`, `/events/enrichments`, `/detections/rules/sigma`). |
| **Pranjal (TI, IOC & MITRE Evaluation)** | Confirm final endpoint payload bindings for canonical `CanonicalIOCRecord`/`IOCDetailDTO`, `ThreatIntelSourceStatusDTO`, `MitreTacticDisplayDTO`/`MitreTechniqueDisplayDTO` (`mitre/knowledge.py`), playbook validation contracts (`verified_threat_reports_playbooks`), and Qdrant retrieval security evaluation. | **Contracts Reconciled in Backend Modules (`33064e4`); HTTP Delivery Pending** — Canonical IOC, MITRE ATT&CK, sanitization, and `REQ-OUTPUT-004` validators verified in `knowledge_contracts.py`, `feed_adapter.py`, `mitre/contracts.py`, `mitre/knowledge.py`. |

---

## 6. Tests and Verification Plan

- **Unit & UI Tests (Jest):** New `frontend/src/__tests__/day50-51-threat-intel-mitre.test.tsx` covering IOC list/detail, source attribution, MITRE tactic navigation & technique detail, loading/empty/error/pending states, `401`/`403`/`503` handling, malformed payload rejection, XSS script-payload inertness, `javascript:`/`data:` vs `https:` URL validation, and keyboard/responsive interactions.
- **Regression & Static:** Week 7 Jest regression suites + full Jest suite, `npx tsc --noEmit`, `npm run lint`, `npm run build`.
- **Browser E2E:** Edge Chromium CDP inspection of `/threat-intelligence` and `/mitre` separated strictly into live unmodified backend (`fe20e93`) vs mocked/test views.

---

## 7. Actual Completed Work *(Days 50–56 Executed)*

- **Day 50–51 (`develop @ 33064e4`):** Created [Week8_Shreyash_Daily_Plan.md](file:///C:/Users/ACER/Downloads/AutoSOC/docs/security/weekly-plans/Week8_Shreyash_Daily_Plan.md), [Day50_Shreyash_Implementation.md](file:///C:/Users/ACER/Downloads/AutoSOC/docs/security/daily-plans/week8/Day50_Shreyash_Implementation.md), [Day51_Shreyash_Implementation.md](file:///C:/Users/ACER/Downloads/AutoSOC/docs/security/daily-plans/week8/Day51_Shreyash_Implementation.md); implemented Phase 3 contracts & `/threat-intelligence` + `/mitre` UI foundation.
- **Day 52–53 (`feature/shreyash/day52-53` atop `develop @ 33064e4`):**
  - Reconciled [types/index.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/types/index.ts) and [lib/api.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/lib/api.ts) (`normalizeCanonicalIocType` strict rejection, legacy `"hash" -> "file_hash"` & `"ipv4"/"ipv6" -> "ip"`, source provenance & trust/format fields, IOC provenance/warnings/expiration/classification, MITRE platforms/revoked/deprecated/provenance, Knowledge/RAG normalizers, and explicit bounded query validators).
  - Upgraded `KnowledgeSourceStatusPanel`, `IocDetailPanel`, `ThreatIntelDashboard`, `MitreTechniqueDetailPanel`, and `MitreExplorerDashboard` with extended query controls, true partial degradation, timeout `ErrorState` rendering, and deterministic focus restoration on `Escape`/Back.
  - Added [day52-53-contracts-degradation.test.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/__tests__/day52-53-contracts-degradation.test.tsx) (`7` mocked tests in `1` suite) and [day52-53_shreyash_implementation_report.md](file:///C:/Users/ACER/Downloads/AutoSOC/docs/security/integration/day52-53_shreyash_implementation_report.md).
- **Day 54–55 (`feature/shreyash/day54-55` atop `develop @ c1aebd0`):**
  - Added [phase3-navigation.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/navigation/phase3-navigation.ts) (strict ID, MITRE, IOC, open-redirect, secret-param, and `returnTo` validators) outside Python-ignored `lib/` directory.
  - Added Knowledge Base Explorer (`/knowledge`) with `KnowledgeStatusPanel`, `KnowledgeDocumentDetailPanel`, `KnowledgeExplorerDashboard`, and [sidebar.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/components/layout/sidebar.tsx) navigation entry.
  - Added shared [provenance-badges.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/threat-intelligence/provenance-badges.tsx) (`ProvenanceLifecycleBadges`, cleanly separating Lifecycle from Trust `is_untrusted_data=false -> Trusted Provenance` and Operational Eligibility) plus `SourceDetailPanel` and URL deep-link sync across `/threat-intelligence`, `/mitre`, `/knowledge`, and `/detections` (`Suspense` + `popstate` + async lookup state).
  - Wired read-only Phase 3 deep links from `/alerts`, `/incidents`, `/detections` (Detections detail, Results detail, Sigma catalog), and `/events` (Normalized Event & Enrichment Context), rejecting raw command lines / unsafe values from query strings.
  - Hardened [lib/api.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/lib/api.ts) (`hasForbiddenPayloadKeysDeep`, `resolveSafeAndCuratedSourceUri`, canonical `/api/v1/knowledge/*` & `/api/v1/threat-intelligence/*` & `/api/v1/mitre/*` contracts) and heading/table accessibility (`<h1>`, `<h2>`, `<th scope="col">`, `:focus-visible`).
  - Added [day54-55-navigation-security-a11y.test.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/__tests__/day54-55-navigation-security-a11y.test.tsx) and [day54-55_shreyash_implementation_report.md](file:///C:/Users/ACER/Downloads/AutoSOC/docs/security/integration/day54-55_shreyash_implementation_report.md).
  - **Verification Observed After Final Edit:**
    - `npx tsc --noEmit`: Exit `0` (`0` errors)
    - `npm run lint` (`eslint`): Exit `0` (`0` errors, `0` warnings)
    - Full Jest (`48` suites, `npx jest --runInBand --no-cache`): `48/48` suites, `499/499` tests passed (`114.825 s`, mocked API tests)
    - `npm run build` (`Next.js 16.4.6` Turbopack): Exit `0`, `18/18` static pages generated (including `/knowledge`)
    - Live unmodified `uvicorn main:app` (`127.0.0.1:8000`) + `next start` (`localhost:3000`) via headless Microsoft Edge (`Edg/158.0.4370.61`) CDP: `0` runtime exceptions, `0` horizontal overflow at `1440x900`, `768x1024`, and `390x844`; verified live `200` on mounted routes (`/events/threat-intelligence/providers`, `/events/enrichments`, `/detections/rules/sigma*`, `/events*`), genuine `401` on `/alerts` & `/incidents`, and genuine `404` pending handling on `/threat-intelligence/*`, `/mitre/*`, `/knowledge/*`.
- **Day 56 (`develop @ 0b94258` + workspace reconciliation):**
  - Reconciled [types/index.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/types/index.ts), [lib/api.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/lib/api.ts), [phase3-navigation.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/navigation/phase3-navigation.ts), [knowledge-source-status-panel.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/threat-intelligence/knowledge-source-status-panel.tsx), [threat-intel-dashboard.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/threat-intelligence/threat-intel-dashboard.tsx), [mitre-explorer-dashboard.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/mitre/mitre-explorer-dashboard.tsx), and [knowledge-explorer-dashboard.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/knowledge/knowledge-explorer-dashboard.tsx) (`KnowledgeDocumentSortField` 5-field allowlist, `fetchMitreTechniqueByIdProvisional`, source boolean flags, TI `severity` UI/sort & `exclude_*` controls, MITRE `include_deprecated`/`exclude_revoked` UI & `useEffect` deps fix, Knowledge `exclude_untrusted`/`sort_by`/`sort_order`).
  - Added [day56-week8-reconciliation-security.test.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/__tests__/day56-week8-reconciliation-security.test.tsx) (`5/5` mocked tests) and published [day56_shreyash_implementation_report.md](file:///C:/Users/ACER/Downloads/AutoSOC/docs/security/integration/day56_shreyash_implementation_report.md).
  - Verified after final edit: `npx tsc --noEmit` (`0`), `npm run lint` (`0` errors, `0` warnings), full sequential Jest (`50/50` suites, `517/517` mocked tests in `135.091 s`), `npm run build` (`18/18` static pages), and live `uvicorn` + `next start` headless Edge (`Edg/158.0.4370.61`) CDP (`12` route states, `35` viewport checks across `1440×900`, `1024×768`, `768×1024`, `390×844`, `360×800`, `0` runtime/console errors, `0` horizontal overflow, `0` `/api/v1/threat-intel/*` requests).

---

## 8. Execution Gates & Week 9 Handoff Rules *(Day 56 Advisory / Upcoming Only — Do Not Implement Until Assigned)*

1. **Contract & Endpoint Gate (Before Removing Pending `404` Banners):** Keep `@provisional` markers and `404`/`501` pending fallbacks until DJ & Pranjal mount live PostgreSQL/Qdrant Phase 3 routes (`/api/v1/threat-intelligence/*`, `/api/v1/mitre/*`, `/api/v1/knowledge/*`) on the FastAPI router (`backend/app/api/v1/router.py`).
2. **Day 56 Verification Gate:** Complete central Week 8 integration check against mounted backend endpoints once DJ/Pranjal branches are integrated, verifying live non-empty TI/MITRE/Knowledge detail views without mocks.
3. **Phase Boundary & Week 9 Transition (Day 56 -> Day 57):** After Week 8 central integration verification passes on Day 56, Week 9 (`Days 57–63`) continues Phase 3 — Threat Intelligence and Knowledge Layer (e.g., Qdrant semantic/vector knowledge retrieval & threat context views) while keeping Phase 4 LLM triage/reasoning UI and Phase 5 multi-agent/SOAR/attack-graph features out of scope.
