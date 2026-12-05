# AutoSOC — Week 6 Daily Implementation Plan (Shreyash: Frontend)

**Owner:** Shreyash (Senior Frontend Engineer — Next.js, TypeScript, Tailwind, Dashboard UX, API Integration & Frontend Testing)
**Roadmap Position:** Phase 2 — Security Data Layer | Week 6: Feature Extraction and Rule-Based Detection (Sigma)
**Authoritative References:** [phase2-implementation-plan.md](file:///c:/Users/ACER/Downloads/AutoSOC/docs/security/phase2-implementation-plan.md), [security-data-contract.md](file:///c:/Users/ACER/Downloads/AutoSOC/docs/security/security-data-contract.md), [Week5_Shreyash_Daily_Plan.md](file:///c:/Users/ACER/Downloads/AutoSOC/docs/security/weekly-plans/Week5_Shreyash_Daily_Plan.md)
**Verified Baseline:** `develop` (`56087d6`, promoting `integration/day35` `5d89dfc`)
**Active Branch:** `feature/shreyash/day36`
**Scope Notice:** This document tracks **Shreyash's** frontend compatibility, Detection UI readiness, dashboard stability, and verification work across Days 36–42. Pranjal's feature-extraction/Sigma detection engine and DJ's backend storage/API/infra work appear strictly as external interface dependencies. Week 6 excludes ML-based detection UI, AI-agent investigation UI, and fabricated alert/detection data.

---

## 1. Day 36 (Week 6, Day 1) — Week 6 Foundation & Frontend Compatibility (Completed)

### Objective
Audit and confirm frontend compatibility with existing Week 5 normalized event contracts while preparing safe integration boundaries for evolving Week 6 Feature Extraction (`EventFeatures`) and Sigma Rule-Based Detection (`DetectionResult`) contracts—without exposing speculative or unapproved UI fields.

### Shreyash Workstream Tasks Completed (`VERIFIED`)
1. **Frontend–Backend Compatibility Audit:**
   - Audited [types/index.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/types/index.ts), [api.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/lib/api.ts), [normalized-event-view.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/events/normalized-event-view.tsx), [normalized-event-explorer.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/events/normalized-event-explorer.tsx), [detection-dashboard.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/detections/detection-dashboard.tsx), [detection-evaluate-control.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/detections/detection-evaluate-control.tsx), [detection-detail-panel.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/detections/detection-detail-panel.tsx), [alerts/page.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/app/(dashboard)/alerts/page.tsx), and [dashboard/page.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/app/(dashboard)/dashboard/page.tsx) against backend [contracts.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/app/detection/contracts.py), [schemas.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/app/events/schemas.py), and [security-data-contract.md](file:///C:/Users/ACER/Downloads/AutoSOC/docs/security/security-data-contract.md) §4–5.
2. **Confirmed Compatibility Fixes Implemented (Strictly Within Confirmed Backend Contracts):**
   - Aligned `NormalizedEventMetadata` in [types/index.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/types/index.ts) with existing backend `EventMetadata` fields (`correlation_id`, `mitre_techniques`, `alert_id`) without rendering speculative UI panels before Week 6/7 population.
   - Aligned `evaluateDetections` in [api.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/lib/api.ts) and [detection-evaluate-control.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/detections/detection-evaluate-control.tsx) with backend `MAX_EVALUATION_RULE_IDS = 32` (`MAX_DETECTIONS_RULE_IDS = 32` client validation + scrollable target-rule chip container `max-h-40 overflow-y-auto` ready for 20–50 Week 6 Sigma rules).
   - Fixed `/events?search=<event_id>` evidence deep-linking between [detection-detail-panel.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/detections/detection-detail-panel.tsx) and [normalized-event-explorer.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/events/normalized-event-explorer.tsx) via `initialSearch` + `React.Suspense` `useSearchParams` bridge in [events/page.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/app/(dashboard)/events/page.tsx) while preserving clean static generation and JSDOM compatibility.
3. **Detection UI Readiness Assessment (Coordination Inputs for DJ & Pranjal):**
   - Confirmed existing `normalizeDetectionRecord` safely ignores additive fields (`detector_type`, `detector_version`, `confidence`, `evidence[]`, `mitre_tactics[]`, `mitre_techniques[]`, `explanation`, `feature_snapshot`) without breaking Day 28–30 views.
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

## 2. Day 37 (Week 6, Day 2) — Backend Contract Alignment & Type Definitions *(Completed — Domain Contracts Confirmed; HTTP Envelopes Deferred)*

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

## 3. Day 38 (Week 6, Day 3) — Contract Audit, Domain Adapters & API Boundary Validation *(Completed — Unresolved HTTP Envelopes Still Deferred)*

- **Verified Baseline:** `develop` (`03f6d64`, promoting `integration/day37` `697c95d`); active branch `feature/shreyash/day38`.
- **Backend Endpoint & Contract Audit:**
  - Verified all live v1 HTTP routes ([events.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/app/api/v1/endpoints/events.py), [detections.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/app/api/v1/endpoints/detections.py)) and confirmed all 4 Day 37 unresolved backend API gaps remain unchanged: (1) no HTTP route/envelope for `EventFeatures`, (2) no HTTP route or `DetectionResultListResponse` for `detection_results`, (3) DB `detection_results.detector_id` (`VARCHAR(128)`) vs Day 28 HTTP `rule_id` (`MAX_RULE_ID_LENGTH = 64` / `_RULE_ID_PATTERN`), and (4) `SigmaRuleMetadata` not yet unified into `DetectionRuleSummary` / `DetectionRuleTypeEnum`.
- **Shreyash Workstream Tasks Completed:**
  - Refined [types/index.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/types/index.ts#L1059-L1120) with `SigmaLogsourceSpec`, `SigmaExplanationData`, and `SigmaRuleCatalogMetadata` matching backend `sigma_pipeline.py` / `sigma_engine.py`, strictly preserving non-duplicative separation between `explanation_data` (per-event explanation) and `rule_metadata` (catalog provenance).
  - Hardened [api.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/lib/api.ts) on existing endpoints (`buildDetectionsQueryString` control-char guards, `evaluateDetections` `isValidRuleId` pre-check + constant reuse), added explicit `MAX_DETECTOR_ID_LENGTH = 128` / `isValidDetectorId()` distinct from 64-char `isValidRuleId()`, and prepared pure reusable Week 6 domain adapters (`sanitizeBoundedDetectionJson` with `depth=16` parity, `normalizeEventFeatures`, `normalizeDetectionEvidenceItem`, `normalizeDetectionResult`) without exposing speculative HTTP endpoints.
  - Deduplicated rule ID filter regex/control-char checks in [detection-list.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/detections/detection-list.tsx) via shared `@/lib/api` helpers while keeping Day 28–36 UI behavior, empty `/alerts` state, and responsive layouts intact.
  - Added [day38-week6-alignment.test.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/__tests__/day38-week6-alignment.test.ts) covering contract validation, `64` vs `128` identifier boundaries, nesting depth (`16` vs `17`) & cycle/non-finite rejection, existing endpoint error handling, and shared UI filter validation.
- **Explicit Out of Scope:** Speculative HTTP wrappers (`fetchDetectionResults`, `fetchEventFeatures`), unbacked Sigma UI screens, fabricated alerts/data, ML/behavioral fields, and changing `MAX_RULE_ID_LENGTH` from `64`.

---

## 4. Day 39 (Week 6, Day 4) — Backend Contract Audit & Safe Domain Preparation *(HTTP/UI Blocked on Unfrozen Backend; Domain Prep Completed)*

- **Verified Baseline:** `develop` / `origin/develop` at `e332d62` (promoting `integration/day38` `249e43c`); active branch `feature/shreyash/day39`.
- **Backend Dependency Preflight Result (Blocked):**
  - Inspected `backend/app/api/v1/endpoints/detections.py`, local/remote Git branches (`feature/dj/day39` and `feature/pranjal/day39` absent), and `backend/app/detection/rules_sigma/` (unchanged 9 curated rules).
  - Confirmed DJ's read-only detection result and Sigma catalog HTTP endpoints (`GET /api/v1/detections/results`, `GET /api/v1/detections/results/{detection_id}`, `GET /api/v1/detections/rules/sigma`) and Pranjal's expanded Day 39 Sigma rule batch are **not yet implemented or frozen**.
  - Per strict non-invention policy, Day 39 HTTP fetchers (`fetchDetectionResults`, `fetchDetectionResultById`, `fetchSigmaRules`), pagination/catalog DTOs, and unbacked `/detections` Sigma UI panels were intentionally withheld.
- **Safe Preparatory Work Completed:**
  - Added typed UI-ready safety projections in [types/index.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/types/index.ts): `EventFeatureNamespace`, `SafeRuleProvenance`, `SafeExplanationSummary`, `SafeFeatureSnapshotEntry`, and `SafeFeatureSnapshotGroup`.
  - Implemented pure domain-only presentation helpers in [api.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/lib/api.ts) strictly atop Day 38 domain contracts: `extractSafeRuleProvenance` (strips internal `source_path`, enforces `64`-char `rule_id`, keeps `rule_metadata` separate from `explanation_data`), `extractSafeExplanationSummary`, `formatSafeDetectionEvidenceValue` (secret/token redaction and structured JSON fallback preventing `[object Object]`), and `extractSafeFeatureSnapshotGroups` (approved 6 deterministic namespaces only, rejecting deferred `behavioral.*` keys, cycles, non-finite numbers, and nesting depth `> 16`).
  - Added [day39-contract-dependency-readiness.test.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/__tests__/day39-contract-dependency-readiness.test.ts) verifying anti-drift absence of speculative Day 39 endpoints, live Day 28 endpoint/UI regression, and Day 39 domain helper safety guarantees.
  - Updated [frontend-architecture.md](file:///C:/Users/ACER/Downloads/AutoSOC/docs/frontend/frontend-architecture.md) documenting verified endpoints vs backend-blocked Day 39 items.

---

## 5. Advisory Week 6 Plan (Days 40–42 — Planned, Not Implemented)

> **Advisory Notice:** Tasks below (including deferred Day 39 HTTP/UI integration of `DetectionResult` & Sigma Catalog panels) remain gated on DJ and Pranjal freezing backend HTTP API routes/DTOs for `GET /api/v1/detections/results`, `GET /api/v1/detections/results/{detection_id}`, `GET /api/v1/detections/rules/sigma`, `EventFeatures`, `detector_id` (`128`-char) vs `rule_id` (`64`-char) filter rules, and expanded Sigma rules. Do not implement speculative fields or endpoints prior to backend agreement.

### Deferred Day 39 Integration Carryover / Day 40 Target — Sigma Rule Registry, Detection Result UI & Scale `[BLOCKED UNTIL BACKEND FREEZE]`
- **Objective:** Once DJ and Pranjal freeze the read-only detection result and Sigma catalog HTTP endpoints, wire [api.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/lib/api.ts) to the frozen response DTOs and surface `SafeRuleProvenance`, `SafeExplanationSummary`, `formatSafeDetectionEvidenceValue`, and `SafeFeatureSnapshotGroup` inside `/detections` without cluttering Day 29 lifecycle controls.
- **Tasks:** Add frozen DTO mappers, update `DetectionRulesPanel`, `DetectionList`, and `DetectionDetailPanel`, verify `/events?search=<event_id>` cross-links, and confirm responsive desktop/tablet/mobile behavior across 20–50+ Sigma rules.
- **Expected Targets:** `frontend/src/types/index.ts`, `frontend/src/lib/api.ts`, `frontend/src/features/detections/*.tsx`.
- **Dependencies:** DJ's Day 39 backend HTTP routes/schemas and Pranjal's expanded Sigma rule catalog merged or frozen on `develop`.
- **Acceptance Criteria:** Clean rendering for both legacy Day 28 deterministic rules and Week 6 Sigma rules; secret/control-char safety maintained; zero horizontal overflow at `1440×900`, `768×1024`, `390×844`.
- **Verification:** Component RTL Jest tests + `npm run build` + keyboard/responsive inspection.
- **Out of Scope:** Alert generation workflow (`/alerts`, Week 7), AI agent triage views (Phase 3+), custom Sigma rule YAML authoring unless explicitly added to backend scope.

### Day 41 (Week 6, Day 6) — Week 6 Security, Failure-State & Adversarial Browser Testing `[PLANNED]`
- **Objective:** Stress-test Week 6 Sigma/feature-snapshot frontend paths against hostile strings, oversized evidence arrays, 422/429/503 API errors, and concurrent lifecycle updates.
- **Tasks:** Add adversarial tests for XSS/control chars in Sigma titles/descriptions/MITRE IDs, malformed `feature_snapshot` nesting depth, rule-error partial results (`rule_errors[]`), and browser console/network hygiene.
- **Expected Targets:** `frontend/src/__tests__/day41-*.test.tsx`, Edge/Chrome Playwright checks.
- **Dependencies:** Live or mock-verified Week 6 backend endpoints.
- **Acceptance Criteria:** Zero unhandled exceptions, zero `[object Object]`, zero raw HTML/script execution, accurate error surfacing.
- **Verification:** Full Jest (`--runInBand` & `--maxWorkers=2`) + Playwright failure-state checks.
- **Out of Scope:** Penetration testing outside frontend boundary.

### Day 42 (Week 6, Day 7) — Final Week 6 Frontend Verification & Closeout `[PLANNED]`
- **Objective:** Perform end-to-end Week 6 verification across `/`, `/dashboard`, `/events`, `/detections`, `/alerts` against the integrated Week 6 backend stack (`PostgreSQL`, `Redis`, `Qdrant`, `Kafka`, `FastAPI`).
- **Tasks:** Verify all live ingestion -> normalization -> Sigma detection evaluation -> lifecycle triage -> evidence deep-link -> `/events` inspection flows end-to-end; capture desktop/tablet/mobile screenshots; update `Week6_Shreyash_Daily_Plan.md` closeout status ahead of Week 7 (Alert Generation).
- **Expected Targets:** `docs/security/weekly-plans/Week6_Shreyash_Daily_Plan.md`, verified feature branch for central Week 6 integration.
- **Dependencies:** Integrated DJ & Pranjal Week 6 backend branches.
- **Acceptance Criteria:** `tsc --noEmit`, `eslint`, serial & parallel Jest, `npm run build`, SSR HTTP `200`, and live browser E2E pass with documented limitations (if any).
- **Verification:** Full verification matrix & Week 6 closure report.
- **Out of Scope:** Week 7 Alert Generation / Alert Deduplication implementation.
