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

- **Verified Baseline:** `develop` (`3f6fffa`, merging `integration/day36` `a6a482a`); active branch `feature/shreyash/day37` (uncommitted).
- **Backend Inspection Findings:**
  - Verified domain Pydantic models already implemented on `3f6fffa`: [events/schemas.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/app/events/schemas.py#L356-L410) (`EventFeatures`, `CategoricalFeatures`, `NetworkFeatures`, `ProcessFeatures`, `FileFeatures`, `DnsFeatures`, `TemporalFeatures`) via [features.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/app/events/features.py#L479-L587), and [detection/schemas.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/app/detection/schemas.py#L83-L137) (`DetectorTypeEnum`, `EvidenceItem`, `SourceEventRef`, `DetectionResult`) via [result_service.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/app/detection/result_service.py#L127-L147) & [sigma_engine.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/app/detection/sigma_engine.py#L528-L559).
  - Recorded **unresolved / blocked API contracts** (no Day 37 DJ/Pranjal branches exist yet in local or `origin`; no speculative types added): (1) no HTTP endpoint or list envelope yet for `EventFeatures`, (2) no HTTP endpoint or `DetectionResultListResponse` yet for `detection_results` (including whether DB-only `rule_metadata`/`ingestion_id`/`event_timestamp` or 128-char `detector_id` vs 64-char `MAX_RULE_ID_LENGTH` will be exposed), and (3) `SigmaRuleMetadata` ([sigma_pipeline.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/app/detection/sigma_pipeline.py#L203-L223)) is not yet unified into `DetectionRuleSummary` / `DetectionRuleTypeEnum` (`contracts.py`).
- **Shreyash Workstream Tasks Completed:**
  - Added strictly aligned Week 6 TypeScript interfaces in [types/index.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/types/index.ts#L971-L1081): `CategoricalFeatures`, `NetworkFeatures`, `ProcessFeatures`, `FileFeatures`, `DnsFeatures`, `TemporalFeatures`, `EventFeatures`, `DetectorType`, `DetectionEvidenceItem`, and `DetectionResult` (reusing `DetectionEvidenceRef` for `source_event_ref`, preserving existing normalized-event & Day 28 contracts, excluding deferred `behavioral.*` and `time_since_last_event_from_host`).
  - Exported `RULE_ID_PATTERN` (`/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/`) and `isValidRuleId()` in [api.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/lib/api.ts#L546-L572) matching backend `contracts.py` (`MAX_RULE_ID_LENGTH = 64`), with zero unapproved HTTP API functions.
  - Added contract test suite [day37-week6-contracts.test.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/__tests__/day37-week6-contracts.test.ts) (`4` tests + `@ts-expect-error` negative type assertions).
- **Verification Evidence:** `npx tsc --noEmit` (`exit 0`), `npm run lint` (`exit 0`, 0 errors), focused Jest `day37-week6-contracts.test.ts` (`4/4 passed`), full serial Jest `npx jest --runInBand` (`33/33` suites, `397/397` tests), `npm run build` (`17/17` static pages generated).
- **Explicit Out of Scope:** Any Day 38+ UI panels, `DetectionResult` tables, Sigma rule lists, `EventFeatures` visualizations, ML detection fields, or fabricated HTTP API wrappers.

---

## 3. Advisory Week 6 Plan (Days 38–42 — Planned, Not Implemented)

> **Advisory Notice:** Tasks for Days 38–42 below depend on Pranjal and DJ freezing backend HTTP API routes/DTOs for `EventFeatures`, `DetectionResult`, and Sigma rule summaries (`DetectionRuleSummary` vs `SigmaRuleMetadata`). Do not implement speculative fields or endpoints prior to backend agreement.

### Day 38 (Week 6, Day 3) — Detection & Rule Wire Validation (`api.ts`) `[PLANNED]`
- **Objective:** Implement defensive runtime validation and sanitization in `api.ts` for stabilized Week 6 detection and Sigma rule responses.
- **Tasks:** Extend `normalizeDetectionRecord`, `normalizeDetectionRuleSummary`, and query builders (`detector_type`, `confidence` bounds `[0, 1]`, MITRE arrays, structured `evidence[]`, optional bounded `feature_snapshot` / `explanation`); add host/MITRE/detector query filters only if backed by `query_contract.py` / `contracts.py`.
- **Expected Targets:** `frontend/src/lib/api.ts`, `frontend/src/__tests__/day38-*.test.tsx`.
- **Dependencies:** DJ finalized FastAPI routes (`/api/v1/detections*` or updated `DetectionResponse`).
- **Acceptance Criteria:** Malformed confidence/MITRE/evidence fields rejected or sanitized cleanly; Day 28–30 compatibility preserved.
- **Verification:** Jest wire validation + adversarial malformed response tests.
- **Out of Scope:** Speculative client-side rule matching or ML probability calibration.

### Day 39 (Week 6, Day 4) — Sigma Rule Registry & Detection Result UI `[PLANNED]`
- **Objective:** Surface verified Sigma rule metadata (`detector_type`, MITRE ATT&CK badges, `confidence`, structured `evidence[]`, read-only `explanation` & collapsible bounded `feature_snapshot`) inside `/detections` without cluttering Day 29 lifecycle controls.
- **Tasks:** Update `DetectionRulesPanel`, `DetectionList`, and `DetectionDetailPanel` using existing dark-theme Card/Badge/Table primitives and bounded recursive renderers.
- **Expected Targets:** `frontend/src/features/detections/*.tsx`.
- **Dependencies:** Days 37–38 approved contracts & `api.ts` parsers.
- **Acceptance Criteria:** Clean rendering for both legacy Day 28 deterministic rules and Week 6 Sigma rules; secret/control-char safety maintained.
- **Verification:** Component RTL Jest tests + `npm run build` + keyboard/responsive inspection.
- **Out of Scope:** Alert generation workflow (`/alerts`, Week 7), AI agent triage views (Phase 3+).

### Day 40 (Week 6, Day 5) — Multi-Rule Scale, Deep-Linking & Filter Polish `[PLANNED]`
- **Objective:** Ensure `/detections` and `/events` remain responsive and ergonomic with 20–50+ Sigma rules and cross-linked normalized event evidence.
- **Tasks:** Verify filter/pagination behavior across 20–50 rules; refine target-rule selection UX in `DetectionEvaluateControl` (still enforcing backend `MAX_EVALUATION_RULE_IDS` cleanly); verify evidence cross-links `/events?search=<event_id>` with desktop/tablet/mobile viewports.
- **Expected Targets:** `frontend/src/features/detections/detection-evaluate-control.tsx`, `detection-list.tsx`, layout tests.
- **Dependencies:** Seeded multi-rule Sigma registry from Pranjal/DJ.
- **Acceptance Criteria:** Zero horizontal overflow at `1440×900`, `768×1024`, `390×844`; all filters remain keyboard accessible.
- **Verification:** Serial/parallel Jest + viewport DOM measurements.
- **Out of Scope:** Custom Sigma rule YAML authoring/editing UI unless explicitly added to backend scope.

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
