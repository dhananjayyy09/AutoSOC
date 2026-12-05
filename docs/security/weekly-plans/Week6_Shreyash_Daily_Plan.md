# AutoSOC â€” Week 6 Daily Implementation Plan (Shreyash: Frontend)

**Owner:** Shreyash (Senior Frontend Engineer â€” Next.js, TypeScript, Tailwind, Dashboard UX, API Integration & Frontend Testing)
**Roadmap Position:** Phase 2 â€” Security Data Layer | Week 6: Feature Extraction and Rule-Based Detection (Sigma)
**Authoritative References:** [phase2-implementation-plan.md](file:///c:/Users/ACER/Downloads/AutoSOC/docs/security/phase2-implementation-plan.md), [security-data-contract.md](file:///c:/Users/ACER/Downloads/AutoSOC/docs/security/security-data-contract.md), [Week5_Shreyash_Daily_Plan.md](file:///c:/Users/ACER/Downloads/AutoSOC/docs/security/weekly-plans/Week5_Shreyash_Daily_Plan.md)
**Verified Baseline:** `develop` (`56087d6`, promoting `integration/day35` `5d89dfc`)
**Active Branch:** `feature/shreyash/day36`
**Scope Notice:** This document tracks **Shreyash's** frontend compatibility, Detection UI readiness, dashboard stability, and verification work across Days 36â€“42. Pranjal's feature-extraction/Sigma detection engine and DJ's backend storage/API/infra work appear strictly as external interface dependencies. Week 6 excludes ML-based detection UI, AI-agent investigation UI, and fabricated alert/detection data.

---

## 1. Day 36 (Week 6, Day 1) â€” Week 6 Foundation & Frontend Compatibility (Completed)

### Objective
Audit and confirm frontend compatibility with existing Week 5 normalized event contracts while preparing safe integration boundaries for evolving Week 6 Feature Extraction (`EventFeatures`) and Sigma Rule-Based Detection (`DetectionResult`) contractsâ€”without exposing speculative or unapproved UI fields.

### Shreyash Workstream Tasks Completed (`VERIFIED`)
1. **Frontendâ€“Backend Compatibility Audit:**
   - Audited [types/index.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/types/index.ts), [api.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/lib/api.ts), [normalized-event-view.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/events/normalized-event-view.tsx), [normalized-event-explorer.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/events/normalized-event-explorer.tsx), [detection-dashboard.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/detections/detection-dashboard.tsx), [detection-evaluate-control.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/detections/detection-evaluate-control.tsx), [detection-detail-panel.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/detections/detection-detail-panel.tsx), [alerts/page.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/app/(dashboard)/alerts/page.tsx), and [dashboard/page.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/app/(dashboard)/dashboard/page.tsx) against backend [contracts.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/app/detection/contracts.py), [schemas.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/app/events/schemas.py), and [security-data-contract.md](file:///C:/Users/ACER/Downloads/AutoSOC/docs/security/security-data-contract.md) Â§4â€“5.
2. **Confirmed Compatibility Fixes Implemented (Strictly Within Confirmed Backend Contracts):**
   - Aligned `NormalizedEventMetadata` in [types/index.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/types/index.ts) with existing backend `EventMetadata` fields (`correlation_id`, `mitre_techniques`, `alert_id`) without rendering speculative UI panels before Week 6/7 population.
   - Aligned `evaluateDetections` in [api.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/lib/api.ts) and [detection-evaluate-control.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/detections/detection-evaluate-control.tsx) with backend `MAX_EVALUATION_RULE_IDS = 32` (`MAX_DETECTIONS_RULE_IDS = 32` client validation + scrollable target-rule chip container `max-h-40 overflow-y-auto` ready for 20â€“50 Week 6 Sigma rules).
   - Fixed `/events?search=<event_id>` evidence deep-linking between [detection-detail-panel.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/detections/detection-detail-panel.tsx) and [normalized-event-explorer.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/events/normalized-event-explorer.tsx) via `initialSearch` + `React.Suspense` `useSearchParams` bridge in [events/page.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/app/(dashboard)/events/page.tsx) while preserving clean static generation and JSDOM compatibility.
3. **Detection UI Readiness Assessment (Coordination Inputs for DJ & Pranjal):**
   - Confirmed existing `normalizeDetectionRecord` safely ignores additive fields (`detector_type`, `detector_version`, `confidence`, `evidence[]`, `mitre_tactics[]`, `mitre_techniques[]`, `explanation`, `feature_snapshot`) without breaking Day 28â€“30 views.
   - Identified coordination items needed before UI exposure: (a) finalized `rule_id` character syntax if Sigma UUIDs/slugs exceed `[A-Za-z0-9_.-]{1,64}`, (b) whether Week 6 extends `GET /api/v1/detections` (`DetectionResponse`) vs exposes `/api/v1/detections/results` (`DetectionResult`), and (c) sanitization/size caps on `feature_snapshot` / `explanation_data`.
4. **Day 36 Automated & Manual Verification:**
   - Created [day36-week6-readiness.test.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/__tests__/day36-week6-readiness.test.tsx) and verified TypeScript, ESLint, full serial & parallel Jest, production `next build`, SSR route responses, and live Edge Chromium E2E + responsive/keyboard accessibility.

### Day 36 Acceptance Criteria
- Verified Day 35 baseline (`56087d6` / `5d89dfc`); isolated cleanly on `feature/shreyash/day36`.
- Zero invented Week 6 endpoints, zero placeholder alert/detection data, zero ML UI.
- All confirmed compatibility fixes tested; full Jest, `tsc --noEmit`, `npm run lint`, `npm run build`, SSR, and responsive/accessibility checks pass.

### Day 36 Explicit Out-of-Scope Items
- Speculative `DetectionResult` / Sigma / `EventFeatures` UI panels before backend DTO freeze.
- ML classification/anomaly views, SHAP visualizations, Alert generation tables (`/alerts` stays empty state), or AI agent investigation UI.

---

## 2. Day 37 (Week 6, Day 2) â€” Backend Contract Alignment & Type Definitions *(Completed â€” Domain Contracts Confirmed; HTTP Envelopes Deferred)*

- **Verified Baseline:** `develop` (`3f6fffa`, merging `integration/day36` `a6a482a`); branch `feature/shreyash/day37` (`f97f5f1`), reconciled on `integration/day37`.
- **Backend Inspection & Central Reconciliation Findings:**
  - Verified domain Pydantic models on `3f6fffa` and reconciled Day 37 metadata contract cleanly across [events/schemas.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/app/events/schemas.py#L356-L410) (`EventFeatures`, `CategoricalFeatures`, `NetworkFeatures`, `ProcessFeatures`, `FileFeatures`, `DnsFeatures`, `TemporalFeatures`) and [detection/schemas.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/app/detection/schemas.py#L83-L138) (`DetectorTypeEnum`, `EvidenceItem`, `SourceEventRef`, `DetectionResult` with optional nullable `rule_metadata`).
  - Recorded **still-unresolved HTTP API contracts** deferred to Day 38+: (1) no HTTP endpoint or list envelope yet for `EventFeatures`, (2) no HTTP endpoint or `DetectionResultListResponse` yet for `detection_results` (including whether `ingestion_id`/`event_timestamp` or 128-char `detector_id` vs 64-char `MAX_RULE_ID_LENGTH` will be exposed), and (3) `SigmaRuleMetadata` ([sigma_pipeline.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/app/detection/sigma_pipeline.py#L203-L223)) is not yet unified into `DetectionRuleSummary` / `DetectionRuleTypeEnum` (`contracts.py`).
- **Shreyash Workstream Tasks Completed:**
  - Added strictly aligned Week 6 TypeScript interfaces in [types/index.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/types/index.ts#L971-L1083): `CategoricalFeatures`, `NetworkFeatures`, `ProcessFeatures`, `FileFeatures`, `DnsFeatures`, `TemporalFeatures`, `EventFeatures`, `DetectorType`, `DetectionEvidenceItem`, and `DetectionResult` (reusing `DetectionEvidenceRef` for `source_event_ref`, including optional nullable `rule_metadata?: Record<string, unknown> | null` matching reconciled backend `DetectionResult`, excluding deferred `behavioral.*` and `time_since_last_event_from_host`).
  - Exported `RULE_ID_PATTERN` (`/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/`) and `isValidRuleId()` in [api.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/lib/api.ts#L546-L572) matching backend `contracts.py` (`MAX_RULE_ID_LENGTH = 64`), with zero unapproved HTTP API functions.
  - Added contract test suite [day37-week6-contracts.test.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/__tests__/day37-week6-contracts.test.ts) (`4` tests + `@ts-expect-error` negative type assertions).
- **Verification Evidence:** `npx tsc --noEmit` (`exit 0`), `npm run lint` (`exit 0`, 0 errors), focused Jest `day37-week6-contracts.test.ts` (`4/4 passed`), full serial Jest `npx jest --runInBand` (`33/33` suites, `397/397` tests), `npm run build` (`17/17` static pages generated).
- **Explicit Out of Scope:** Any Day 38+ UI panels, `DetectionResult` tables, Sigma rule lists, `EventFeatures` visualizations, ML detection fields, or fabricated HTTP API wrappers.

---

## 3. Day 38 (Week 6, Day 3) â€” Contract Audit, Domain Adapters & API Boundary Validation *(Completed â€” Unresolved HTTP Envelopes Still Deferred)*

- **Verified Baseline:** `develop` (`03f6d64`, promoting `integration/day37` `697c95d`); active branch `feature/shreyash/day38`.
- **Backend Endpoint & Contract Audit:**
  - Verified all live v1 HTTP routes ([events.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/app/api/v1/endpoints/events.py), [detections.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/app/api/v1/endpoints/detections.py)) and confirmed all 4 Day 37 unresolved backend API gaps remain unchanged: (1) no HTTP route/envelope for `EventFeatures`, (2) no HTTP route or `DetectionResultListResponse` for `detection_results`, (3) DB `detection_results.detector_id` (`VARCHAR(128)`) vs Day 28 HTTP `rule_id` (`MAX_RULE_ID_LENGTH = 64` / `_RULE_ID_PATTERN`), and (4) `SigmaRuleMetadata` not yet unified into `DetectionRuleSummary` / `DetectionRuleTypeEnum`.
- **Shreyash Workstream Tasks Completed:**
  - Refined [types/index.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/types/index.ts#L1059-L1120) with `SigmaLogsourceSpec`, `SigmaExplanationData`, and `SigmaRuleCatalogMetadata` matching backend `sigma_pipeline.py` / `sigma_engine.py`, strictly preserving non-duplicative separation between `explanation_data` (per-event explanation) and `rule_metadata` (catalog provenance).
  - Hardened [api.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/lib/api.ts) on existing endpoints (`buildDetectionsQueryString` control-char guards, `evaluateDetections` `isValidRuleId` pre-check + constant reuse), added explicit `MAX_DETECTOR_ID_LENGTH = 128` / `isValidDetectorId()` distinct from 64-char `isValidRuleId()`, and prepared pure reusable Week 6 domain adapters (`sanitizeBoundedDetectionJson` with `depth=16` parity, `normalizeEventFeatures`, `normalizeDetectionEvidenceItem`, `normalizeDetectionResult`) without exposing speculative HTTP endpoints.
  - Deduplicated rule ID filter regex/control-char checks in [detection-list.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/detections/detection-list.tsx) via shared `@/lib/api` helpers while keeping Day 28â€“36 UI behavior, empty `/alerts` state, and responsive layouts intact.
  - Added [day38-week6-alignment.test.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/__tests__/day38-week6-alignment.test.ts) covering contract validation, `64` vs `128` identifier boundaries, nesting depth (`16` vs `17`) & cycle/non-finite rejection, existing endpoint error handling, and shared UI filter validation.
- **Explicit Out of Scope:** Speculative HTTP wrappers (`fetchDetectionResults`, `fetchEventFeatures`), unbacked Sigma UI screens, fabricated alerts/data, ML/behavioral fields, and changing `MAX_RULE_ID_LENGTH` from `64`.

---

## 4. Day 39 (Week 6, Day 4) â€” Backend Contract Audit, Safe Domain Preparation & Central UI Integration *(Integrated on `integration/day39`)*

- **Verified Baseline:** `develop` / `origin/develop` at `e332d62` -> integrated on `integration/day39` alongside DJ (`1fbf22a`) and Pranjal (`26ce820`).
- **Two-Stage Day 39 Progression:**
  - **Stage A (Shreyash feature branch `feature/shreyash/day39`, `23efbe2`):** Audited `e332d62` prior to DJ's backend merge, intentionally withheld speculative HTTP calls, and delivered pure domain safety types (`EventFeatureNamespace`, `SafeRuleProvenance`, `SafeExplanationSummary`, `SafeFeatureSnapshotEntry`, `SafeFeatureSnapshotGroup`) and sanitization/extraction helpers (`extractSafeRuleProvenance`, `extractSafeExplanationSummary`, `formatSafeDetectionEvidenceValue`, `extractSafeFeatureSnapshotGroups`) in [types/index.ts](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/frontend/src/types/index.ts) and [api.ts](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/frontend/src/lib/api.ts).
  - **Stage B (Central Integration Reconciliation on `integration/day39`):** Now that DJ's 4 read-only endpoints and Pranjal's `21`-rule Sigma pack landed, reconciled route/redaction conflicts cleanly (preserving `GET /api/v1/detections/rules/sigma/status` and `matched_indicators` secret redaction), added verified TypeScript DTOs and client functions (`queryDetectionResults`, `fetchDetectionResultById`, `fetchSigmaRules`, `fetchSigmaEngineStatus`), and integrated `DetectionResultsPanel`, `DetectionResultDetailPanel`, and `SigmaCatalogPanel` into tabbed `DetectionDashboard` views without disrupting Day 28â€“32 mount behavior or introducing standalone `EventFeatures` endpoints.
- **Verification Coverage:** Updated [day38-week6-alignment.test.ts](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/frontend/src/__tests__/day38-week6-alignment.test.ts), [day39-contract-dependency-readiness.test.ts](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/frontend/src/__tests__/day39-contract-dependency-readiness.test.ts), and added [day39-central-integration.test.tsx](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/frontend/src/__tests__/day39-central-integration.test.tsx) alongside [frontend-architecture.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/frontend/frontend-architecture.md).

---

## 5. Day 40 (Week 6, Day 5) â€” Detection Results UX Hardening, Sigma Status Verification & Integration *(Completed on `feature/shreyash/day40`)*

- **Verified Baseline:** `develop` / `origin/develop` at `0cc505b` (`merge: integrate AutoSOC Day 39`, promoting `integration/day39` `980fe16`); active branch `feature/shreyash/day40`.
- **Shreyash Workstream Tasks Completed:**
  - Consolidated timezone-aware UTC timestamp formatting and `datetime-local` conversion helpers (`formatDetectionUtcTimestamp`, `isoToDatetimeLocalInput`, `parseDatetimeLocalToUtcIso`) in [detection-status-badge.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/detections/detection-status-badge.tsx) and removed duplicates from [detection-list.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/detections/detection-list.tsx).
  - Strengthened [detection-results-panel.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/detections/detection-results-panel.tsx) with `start_time`/`end_time` filtering and range validation, UTC timestamp column, lifted `initialFilters`/`onFiltersChange` sync, refreshing status banner, out-of-range page `"Return to Page 1"` recovery, and table cell overflow truncation.
  - Hardened [detection-result-detail-panel.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/detections/detection-result-detail-panel.tsx) with UTC timestamp display, field-level secret/control-char redaction via `formatSafeDetectionEvidenceValue`, and bounded scrollable evidence tables (`max-h-[420px]`).
  - Strengthened [sigma-catalog-panel.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/detections/sigma-catalog-panel.tsx) with an explicit disabled-runtime callout banner (`runtime_enabled === false`), hook standby indicators that never imply active detection when disabled, catalog/engine availability and checked-at badges, page size selection (`10/20/50/100`), out-of-range recovery, and `min-w-0 break-words` card overflow safety without adding any activation toggle.
  - Updated [detection-dashboard.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/detections/detection-dashboard.tsx) to preserve `Per-Event Results` filters and pagination across detail open/close and added WAI-ARIA `ArrowLeft`/`ArrowRight`/`Home`/`End` keyboard navigation with `aria-controls` / `aria-labelledby`.
  - Added [day40-detection-ux-sigma.test.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/__tests__/day40-detection-ux-sigma.test.tsx) and verified live backend contracts (`GET /api/v1/detections/rules/sigma`, `/rules/sigma/status`, `/results`, `/results/{id}`, `/events/normalized`, `/ready`) against Docker PostgreSQL/Redis/Kafka/Qdrant (`SIGMA_DETECTION_ENABLED=False`). Reconciled cleanly on `integration/day40` alongside Pranjal's Batch 2 expansion (`31` total curated rules).
- **Live Browser Check Limitation:** Interactive `chrome_devtools` browser verification could not connect because Google Chrome remote debugging (`DevToolsActivePort`) was not active on host; live API/PostgreSQL behavior and responsive (`1440`/`768`/`390`) React DOM rendering were verified separately.

---

## 6. Day 41 (Week 6, Day 6) â€” Adversarial Security, Controlled Live Opt-In Ingestion & Route Verification *(Completed on `feature/shreyash/day41`)*

- **Verified Baseline:** `develop` / `origin/develop` at `1957973` (`merge: integrate AutoSOC Day 40`, promoting `integration/day40` `a04cb62` / `42d3c5a`, `31` curated Sigma rules); active branch `feature/shreyash/day41`.
- **Controlled Opt-In Live Verification (Isolated Localhost Environment Only):**
  - Confirmed default disabled state (`SIGMA_DETECTION_ENABLED=False`, `status="disabled"`, `http_ingestion_hook_active=false`, `kafka_ingestion_hook_active=false`, `loaded_rules_count=31`).
  - Verified temporary controlled opt-in startup (`SIGMA_DETECTION_ENABLED="true"` scoped to a single uvicorn test process without changing `.env`/defaults): `status="ready"`, both hooks active (`true`), ingested synthetic Sysmon encoded PowerShell event with embedded bearer secret (`POST /api/v1/events/ingest` -> `201`), verified persisted `DetectionResult` (`GET /api/v1/detections/results` & `/results/{detection_id}` with secret redacted and zero `raw_payload`/`source_path`/`behavioral` leaks), verified `/api/v1/events/normalized?search=<event_id>`, and confirmed live Next.js SSR HTTP `200` on `/`, `/dashboard`, `/detections`, `/events`, and `/events?search=<event_id>`.
  - Restored `SIGMA_DETECTION_ENABLED=False`, restarted FastAPI normally, confirmed both ingestion hooks returned to `false` (`status="disabled"`), and cleanly stopped temporary servers.
- **Adversarial & Deep-Link Test Coverage:**
  - Added [day41-adversarial-e2e.test.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/__tests__/day41-adversarial-e2e.test.tsx) testing HTTP `400`/`404`/`422`/`500`/`AbortError`/network/malformed-HTML failures, secret/token/DSN redaction, internal path stripping, XSS escaping, bounded evidence scrolling, `/events?search=<event_id>` deep-link propagation, refresh, missing UUID, control-char rejection, and `/dashboard` rendering. Reconciled cleanly on `integration/day41` against Pranjal's `40`-rule Batch 3 catalog (`6163725`) and DJ's Day 41 concurrency hardening (`7294a5e`).
- **Interactive Chrome Limitation:** Genuine `chrome_devtools` browser connection remained unavailable (`ENOENT ... DevToolsActivePort`); live API/SSR verification and mocked JSDOM/RTL tests are reported strictly separately.

---

## 7. Day 42 (Week 6, Day 7) â€” Final Week 6 Frontend Verification & Closeout *(Completed on `feature/shreyash/day42`)*

- **Verified Baseline:** `develop` / `origin/develop` at `96c3e0d` (`merge: integrate AutoSOC Day 41`, promoting `integration/day41` `758d256` / `393b6b8`, `40` curated Sigma rules); active branch `feature/shreyash/day42`.
- **Day 42 Fixes & Verification:**
  - Fixed desktop (`1440Ã—900`) `Action` (`Inspect`) button horizontal clipping inside [detection-results-panel.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/detections/detection-results-panel.tsx) by tightening column padding (`px-2.5`) and identifier display bounds, and replaced literal markdown backticks with `<code>` spans in [detection-results-panel.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/detections/detection-results-panel.tsx) and [sigma-catalog-panel.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/detections/sigma-catalog-panel.tsx).
  - Verified live Chromium (`Edg/158.0.4370.45`) CDP E2E in an isolated temporary profile across `/`, `/dashboard`, `/detections`, `/events`, and `/events?search=<event_id>` (including browser Back/Forward/Refresh, `ArrowRight` keyboard tab navigation, desktop `1440Ã—900` / tablet `768Ã—1024` / mobile `390Ã—844` layout measurements, offline `ERR_CONNECTION_REFUSED` error recovery, `40`-rule catalog pagination `1â€“20` & `21â€“40`, and controlled opt-in synthetic ingestion -> redacted detail -> event deep-link), then restored `SIGMA_DETECTION_ENABLED=False` and confirmed both hooks inactive.
  - Note: Google Chrome (`chrome.exe`) itself is not installed on the host (`%LocalAppData%\Google\Chrome` / `DevToolsActivePort` absent), so Google Chrome-specific `chrome_devtools` MCP remains unavailable.

---

## 8. Advisory Week 7 Frontend Dependencies *(Not Started)*

- Week 7 introduces Alert Generation and Redis-backed alert deduplication atop persisted Week 6 detection outputs.
- Keep `/alerts` empty/deferred until backend Week 7 Alert APIs, Alert lifecycle DTOs, and deduplication fields are implemented and frozen.
