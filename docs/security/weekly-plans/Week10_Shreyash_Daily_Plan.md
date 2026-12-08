# AutoSOC — Week 10 Shreyash Weekly & Daily Implementation Plan (Knowledge Boundary Diagnostics, Provenance Integrity & Gate-Aware Phase 3 Hardening)

- **Document Status:** `DAYS 64–66 COMPLETED | DAYS 67–68 DETAILED EXECUTION PLAN (GATE-AWARE) | DAYS 69–70 PROPOSED CLOSEOUT`
- **Owner:** Shreyash *(Frontend Architecture, Next.js Dashboard, TypeScript API Contracts, Knowledge & Threat-Intel Visualization, Accessibility & Browser QA)*
- **Roadmap Phase / Week:** Phase 3 — Threat Intelligence and Knowledge Layer (`Weeks 8–11`, Days `50–77`; Immutable 36-Week / 11-Phase Roadmap) | **Week 10 (`Days 64–70`)**
- **Current Integrated Baseline:** `develop` tracking `origin/develop` at `3d711b1374ae1b09a82d73480c9363b609abc2f2` (`merge: integrate AutoSOC Day 63-64`)
- **Active Day 65–66 Branch:** `feature/shreyash/day65-66` at `ab12654` (`feat: implement Day 65-66 Shreyash tasks`)
- **Prior Week Plan (Untouched):** [Week9_Shreyash_Daily_Plan.md](file:///c:/Users/ACER/Downloads/AutoSoc/docs/security/weekly-plans/Week9_Shreyash_Daily_Plan.md) *(Week 9 Days 57–63 closed)*
- **Week 10 Implementation Reports:**
  - Day 64: [Day64_Shreyash_Implementation_Report.md](file:///c:/Users/ACER/Downloads/AutoSoc/docs/security/integration/Day64_Shreyash_Implementation_Report.md)
  - Days 65–66: [Day65-66_Shreyash_Implementation_Report.md](file:///c:/Users/ACER/Downloads/AutoSoc/docs/security/integration/Day65-66_Shreyash_Implementation_Report.md)

---

## 1. Week 10 Weekly Overview, Roadmap Boundary & Dependency Gates

- **Confirmed Week Position:** Within Phase 3 (`Weeks 8–11`, Days `50–77`), Week 9 closed on Day 63, **Week 10 spans `Days 64–70`**, and Week 11 (`Days 71–77`) closes Phase 3.
- **Immutable Phase 3 Boundaries Enforced All Week:**
  - Strictly zero Phase 4/5 features: no LLM narrative synthesis, AI chat, prompt builders, LangGraph/multi-agent panels, ML/SHAP scoring, Neo4j attack graphs, OpenAI client calls, automated containment/SOAR buttons, or vector upsert/delete UI.
  - Zero synthetic token counts estimated from character length (`ctx != chars / 4`), zero unprobed/fixture promotion to `AVAILABLE`, and zero direct browser requests to local Ollama (`11434`), Qdrant (`6333`), Redis (`6379`), or PostgreSQL (`5432`).
- **Week 10 Weekly Objectives (`Days 64–70`):**
  1. **Days 64 (`[COMPLETED]`):** Align `observed_dimension` compatibility diagnostics, preserve strict `verified_via_live_probe` fail-closed guards, and confirm Week 9-to-Week 10 handoff cleanly.
  2. **Days 65–66 (`[COMPLETED]`):** Audit DJ/Pranjal `develop @ 3d711b1` contracts & host Ollama (`all-minilm:latest`, `384d`, `512`-token context), deliver honest four-way chunk-context & truncation boundary distinction in `KnowledgeRetrievalPanel`, fix fail-closed invalid chunk positions in `normalizeRagRetrievedChunk`, enforce numeric dimension-mismatch blocking in `EmbeddingProviderDiagnosticsPanel`, and add per-step conflict/tenant isolation badges in `CrossEntityProvenanceChain`.
  3. **Days 67–68 (`[DETAILED PLAN — EXECUTE WITH PREFLIGHT GATE CHECK]`):** Reconcile any newly merged DJ/Pranjal Day 65–66 backend fields, unify Document Detail & Knowledge Status multi-collection diagnostics, complete cross-route Phase 3 deep-link & focus-restoration hardening, and execute **Track B** items (`Decision #6` signed-in E2E, read-only correlation DTOs, offline STIX bundle badges) **only if** PO/backend activate them.
  4. **Days 69–70 (`[PROPOSED WEEK 10 CLOSEOUT]`):** Execute full Week 10 cross-module static/security/accessibility/Edge CDP regression across all `6` responsive viewports, reconcile DTOs against Week 10 backend head, and publish the Week 10 Closeout & Week 11 Final Phase 3 Handoff Report.

### Week 10 Weekly Gate Matrix (Track A vs Gate-Dependent Track B)

| Gate / Backend Prerequisite | Current Status on `3d711b1` | Track A (Do Regardless) | Track B (Unlock Only When Backend + PO Ready) |
|---|---|---|---|
| `POST /api/v1/auth/login` (`Decision #6` / `013`) | Unmounted (`HTTP 404`) | Keep `/login` honest `@provisional`; maintain live `401`/`404` boundary tests | Wire signed-in auth token lifecycle + switch Edge CDP suites to `LIVE_BROWSER_LIVE_API` authenticated E2E |
| Chunk context/token HTTP fields (`contracts.py`) | Absent (`chunk_index`, `total_chunks`, `truncated` only) | Render `Not measured by backend` (zero char-to-token estimation); extend 4-way distinction to Document Detail | Bind backend-supplied token counts, `context_window_limit`, `tail_truncated`, or character offsets cleanly |
| `observed_dimension` on mismatch exception (`embeddings.py`) | Populated when adapter runs; exception path omits integer | Enforce numeric `expectedDimension !== actualDimension` mismatch guard + `DIMENSION_MISMATCH` banner | Surface backend mismatch exception integer directly without changing fail-closed blocking |
| `/api/v1/threat-intelligence/correlation` (`router.py`) | Unmounted (`HTTP 404`, Python-only service) | Harden `CrossEntityProvenanceChain` conflict/tenant/gap displays on existing routes | Bind read-only correlation DTOs into `/threat-intelligence`, `/alerts`, `/detections`, `/knowledge` |
| Offline STIX verification provenance (`L-37`) | Deferred / external feed polling disabled | Verify existing unsafe-scheme & untrusted-feed quarantine presentation | Render signature/hash/quarantine status badges without adding live feed poll triggers |

---

## 2. Week 10 Detailed Day-by-Day Schedule (`Days 64–70`)

### Day 64 (Week 10, Day 1) — `observed_dimension` Compatibility UX & Read-Only Preservation `[COMPLETED]`
- **Objective:** Align embedding compatibility contracts and diagnostics UI cleanly with backend `observed_dimension` / `actual_dimension` mismatch reporting while preserving multi-domain retrieval, provenance isolation, and fail-closed unauthenticated boundaries.
- **Tasks Completed:**
  1. Added `observed_dimension?: number | null` to `EmbeddingCompatibilityDiagnosticsRecord` in [types/index.ts](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/types/index.ts) and normalized `observed_dimension` / `actual_dimension` in [lib/api.ts](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/lib/api.ts).
  2. Updated [embedding-provider-diagnostics-panel.tsx](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/features/knowledge/embedding-provider-diagnostics-panel.tsx) to show `Dimensions (Expected / Observed)` alongside live probe verification and explicit `DIMENSION_MISMATCH` blocking.
  3. Added Jest coverage in [day63-64-closeout-week10.test.tsx](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/__tests__/day63-64-closeout-week10.test.tsx), passed `tsc`/`lint`/`jest`/`build`, and verified Microsoft Edge CDP.
- **Deliverable:** [Day64_Shreyash_Implementation_Report.md](file:///c:/Users/ACER/Downloads/AutoSoc/docs/security/integration/Day64_Shreyash_Implementation_Report.md).

---

### Days 65–66 (Week 10, Days 2–3) — Chunk-Context Four-Way Distinction, Fail-Closed Bounds & Provenance Isolation `[COMPLETED]`
- **Objective:** Audit DJ/Pranjal backend contracts on `develop @ 3d711b1` (`router.py` at `40` routes; local Ollama `all-minilm:latest` `384d`/`512`-token context inspected read-only) and expose honest chunk-context/boundary diagnostics without inventing unmounted HTTP contracts.
- **Tasks Completed:**
  1. Verified DJ's `RAGRetrievedChunk` / `RAGRetrievalResult` expose `chunk_index`, `total_chunks`, `top_k_requested`, `result_count`, `truncated`, `per_domain_diagnostics` (and zero token/tail-truncation HTTP fields yet) and confirmed `/api/v1/threat-intelligence/correlation` remains `404`.
  2. Added `classifyChunkContextAndBoundaryDiagnostics` in [knowledge-retrieval-panel.tsx](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/features/knowledge/knowledge-retrieval-panel.tsx) (re-exported in [index.ts](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/features/knowledge/index.ts)) separating four distinct conditions cleanly:
     - **Document Chunking:** `Multi-chunk (X of Y)`, `Single chunk (1 of 1)`, vs `Unavailable (split metadata absent or invalid)`.
     - **Embedding Context Window:** Neutral `Not measured by backend` status (never treats absent backend metadata as an error; never estimates tokens from characters).
     - **Retrieval `top_k` Cap:** Surfaced `top_k: N` in the summary bar and separated backend `truncated: true` from `Within top_k=N cap`.
     - **Frontend Display:** `Scrollable viewport (verbatim)` with `max-h-56 overflow-y-auto` preserving full chunk text verbatim.
  3. Hardened `normalizeRagRetrievedChunk` in [lib/api.ts](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/lib/api.ts) so invalid/negative/overflow `chunk_index` values zero `total_chunks: 0` alongside `chunk_position` in `provenance_gaps` (eliminating false `Chunk 1 / N` display).
  4. Strengthened `hasNumericDimensionMismatch` (`expectedDimension !== actualDimension`) in [embedding-provider-diagnostics-panel.tsx](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/features/knowledge/embedding-provider-diagnostics-panel.tsx) so mismatched dimensions never present as `AVAILABLE`.
  5. Added per-step `conflictGroup` badges in [cross-entity-provenance-chain.tsx](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/features/threat-intelligence/cross-entity-provenance-chain.tsx) and propagated conflict groups + `tenant=<id>` details without merging conflicting claims.
  6. Verified [day65-66-chunk-context-diagnostics.test.tsx](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/__tests__/day65-66-chunk-context-diagnostics.test.tsx), full sequential Jest (`55/55` suites, `544/544` tests), `tsc`, `eslint`, `next build` (`18` routes), and live + simulated Edge CDP across `6` viewports (`0` horizontal overflow, `0` `:11434` calls, `0` errors).
- **Deliverable:** [Day65-66_Shreyash_Implementation_Report.md](file:///c:/Users/ACER/Downloads/AutoSoc/docs/security/integration/Day65-66_Shreyash_Implementation_Report.md).

---

### Days 67–68 (Week 10, Days 4–5) — Document Detail Boundary Parity, Multi-Collection Alignment & Gate-Dependent Integration `[READY FOR EXECUTION]`

- **Objective:** Reconcile frontend UX with any newly landed Day 65–66 DJ/Pranjal backend contracts, align chunk-boundary semantics between retrieval results and document inspection, verify multi-collection vector compatibility parity, harden Phase 3 cross-route navigation/focus UX, and execute PO-gated integrations (`Track B`) strictly if approved.

#### Day 67 — Backend Preflight Sync, Document Detail Chunk Parity & Multi-Collection Diagnostics
1. **Preflight & OpenAPI/Contract Check (Mandatory First Step):**
   - Inspect latest `develop` commits from DJ/Pranjal, `backend/app/api/v1/router.py`, `backend/app/knowledge/contracts.py`, and `backend/app/threat_intelligence/`.
   - Confirm status of each Week 10 gate: `POST /api/v1/auth/login` (`404` vs mounted), new `RAGRetrievedChunk` token/truncation/offset fields, `/api/v1/threat-intelligence/correlation`, `observed_dimension` enrichment, and offline STIX bundle verification metadata.
   - Check local Ollama availability read-only (`127.0.0.1:11434/api/tags`) without pulling or altering models.
2. **Track A.1 — Conditional Backend Field Binding (`contracts.py` Parity Only):**
   - Only if DJ exposed real measured chunk token counts, `context_window_limit`, `tail_truncated`, or character span offsets (`char_start`/`char_end`), add strictly validated nullable DTO properties in [types/index.ts](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/types/index.ts) and [lib/api.ts](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/lib/api.ts) and update `classifyChunkContextAndBoundaryDiagnostics` while retaining `Not measured by backend` whenever fields are omitted/`null`.
3. **Track A.2 — `KnowledgeDocumentDetailPanel` Chunk & Boundary Parity:**
   - Audit chunk rendering inside [knowledge-document-detail-panel.tsx](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/features/knowledge/knowledge-document-detail-panel.tsx) so document chunks display consistent split/boundary disclosures (`Document Chunking`, `Context Window` honest absent-vs-measured status, `Scrollable viewport (verbatim)`), fail closed on negative/out-of-range chunk indices, and enforce identical untrusted text inertness.
   - Audit focus round-trip (`onInspectDocumentId(docId, restoreFocusKey)` -> closing/resetting detail view restores keyboard focus to the exact `data-focus-restore-key` chunk trigger button inside `KnowledgeRetrievalPanel`).
4. **Track A.3 — Multi-Collection Vector & Compatibility Consistency:**
   - Reconcile [knowledge-status-panel.tsx](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/features/knowledge/knowledge-status-panel.tsx) and [embedding-provider-diagnostics-panel.tsx](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/features/knowledge/embedding-provider-diagnostics-panel.tsx) so multi-collection `overview.collections[]` mismatches (`actual_vector_size !== expected_vector_size`, missing collection, mixed collection states) propagate clearly and cannot be masked by an aggregate `"healthy"` status on another collection.

#### Day 68 — Cross-Route Provenance Navigation, Track B Gate Execution & Comprehensive Edge Verification
1. **Track A.4 — Cross-Route Phase 3 Deep-Link & Filter Sync Hardening:**
   - Audit `/threat-intelligence` $\leftrightarrow$ `/mitre` $\leftrightarrow$ `/knowledge` round-trips in [phase3-navigation.ts](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/navigation/phase3-navigation.ts) and [knowledge-explorer-dashboard.tsx](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/features/knowledge/knowledge-explorer-dashboard.tsx): ensure `returnTo` stays strictly relative internal-only, invalid `TAxxxx`/`Txxxx` params trigger explicit non-blocking warnings rather than silent drops, and multi-domain filter states + `page`/`offset` URL behavior avoid duplicate fetches or stale detail drawers.
2. **Track A.5 — Keyboard, Screen-Reader & Dense-Viewport Polish:**
   - Audit tab order, Escape behavior, `aria-live` state transitions (`401`/`403`/`429 Retry-After`/`empty`/`partial`), and word/line wrapping for `128`-char IDs, multi-line verbatim chunks, and conflicting provenance cards down to `360×800`.
3. **Track B — Gate-Dependent Work (Execute Strictly Only If Approved & Mounted):**
   - *Gate B1 (`/api/v1/auth/login` mounted under Decision `#6`):* Wire real login submission & signed-in session validation cleanly, keep fail-closed handling for expired tokens/`401`/`403`, and execute signed-in **`LIVE_BROWSER_LIVE_API`** end-to-end Edge CDP tests against live `/knowledge`, `/threat-intelligence`, and `/mitre`.
   - *Gate B2 (`ReadOnlyThreatCorrelationService` HTTP endpoint mounted):* Wire typed correlation DTOs + conflict-preserving cards inside `CrossEntityProvenanceChain` and linked Phase 2/3 detail views with zero client confidence fabrication.
   - *Gate B3 (`L-37` offline STIX provenance fields exposed):* Render read-only signature/digest/quarantine badges (`verified` vs `unverified`/`quarantined`) in TI/Knowledge views with zero external polling buttons.
4. **Verification & Deliverables (`Day67-68`):**
   - Add Jest suite `frontend/src/__tests__/day67-68-document-parity-navigation.test.tsx`.
   - Run `npx tsc --noEmit`, `npm run lint`, focused + full sequential `npx jest --runInBand --no-cache`, `npm run build`, and classified Edge CDP QA (`LIVE_BROWSER_LIVE_API` + `LIVE_BROWSER_SIMULATED_API`, all `6` viewports, `0` console/page errors, `0` `:11434` calls, `LISTENING_AFTER_CLEANUP=0`).
   - Publish `docs/security/integration/Day67-68_Shreyash_Implementation_Report.md`.

- **Affected Modules (Days 67–68):** `frontend/src/types/index.ts`, `frontend/src/lib/api.ts`, `frontend/src/navigation/phase3-navigation.ts`, `frontend/src/features/knowledge/{knowledge-document-detail-panel.tsx,knowledge-status-panel.tsx,embedding-provider-diagnostics-panel.tsx,knowledge-explorer-dashboard.tsx,knowledge-retrieval-panel.tsx}`, `frontend/src/features/threat-intelligence/`, `frontend/src/__tests__/day67-68-document-parity-navigation.test.tsx`.
- **Acceptance Criteria (Days 67–68):** `0` TS errors, `0` ESLint warnings/errors, `100%` Jest pass (`0` skipped), clean production `next build`, `0px` horizontal overflow across `1440×900`, `1280×800`, `1024×768`, `768×1024`, `390×844`, and `360×800`, zero unverified `/api/v1/auth/login` workarounds if still `404`, and `LISTENING_AFTER_CLEANUP=0`.

---

### Days 69–70 (Week 10, Days 6–7) — Week 10 Security/Accessibility Audit, Central Integration Prep & Week 11 Handoff `[PROPOSED]`
- **Day 69 — Pre-Integration Cross-Module Audit & Adversarial Frontend QA:**
  - Verify full Phase 3 DTO parity against Week 10 backend head (`router.py` OpenAPI paths, `contracts.py`, `CORSMiddleware` headers, error codes).
  - Run adversarial frontend security sweeps (XSS/bidi/control-char payloads across document titles, chunks, source URIs, IOC refs, ATT&CK tactics, and collection messages; `429 Retry-After`, `504` timeout, `503` unconfigured, `401`/`403`, prototype-pollution key rejection) across `/knowledge`, `/threat-intelligence`, `/mitre`, `/alerts`, `/detections`, and `/incidents`.
- **Day 70 — Week 10 Closeout & Week 11 (`Days 71–77`) Final Phase 3 Handoff:**
  - Consolidate Week 10 test evidence (`LIVE_BROWSER_LIVE_API` vs `LIVE_BROWSER_SIMULATED_API`), document any remaining PO-gated items carrying into Week 11 (the final week of Phase 3), and prepare `Week11_Shreyash_Daily_Plan.md` + `Day69-70_Shreyash_Implementation_Report.md`.

---

## 3. Approval Gates & Non-Negotiable Frontend Constraints

- **Auth Mount Boundary:** Keep `/api/v1/auth/login` `@provisional` (`404` handled cleanly on `/login` without fake sessions, default passwords, or hardcoded bearer tokens) until PO authorizes route activation.
- **No Unfounded Backend Assumptions:** Only bind HTTP fields present in verified backend code/OpenAPI (`contracts.py` / `router.py`); absent fields remain explicitly `"Not supplied by backend"` / `"Not measured by backend"`.
- **Browser-to-Provider Prohibition:** Frontend never calls Ollama (`11434`), Qdrant (`6333`), Redis (`6379`), or Postgres directly; all diagnostics originate from authenticated FastAPI responses.
- **Verification Integrity Standard:** Continue explicit separation of `LIVE_BROWSER_LIVE_API`, `LIVE_BROWSER_SIMULATED_API` (`Fetch.enable`), `UNIT_OR_COMPONENT_TEST`, and `AUTOMATED_BUILD_OR_STATIC_CHECK` in every verification report, and preserve clean port teardown (`LISTENING_AFTER_CLEANUP=0`).
