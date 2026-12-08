# AutoSOC — Week 10 Shreyash Daily Plan (Knowledge Diagnostics Reconciliation, Bounded Semantic UX & PO-Gated Readiness)

- **Document Status:** `DAY 64 COMPLETED | DAYS 65–70 PLANNED / PROPOSAL PENDING GRANULAR ROADMAP CONFIRMATION`
- **Owner:** Shreyash *(Frontend Architecture, Next.js Dashboard, Visualization, UX, Accessibility & Browser QA)*
- **Roadmap Phase / Week:** Phase 3 — Threat Intelligence and Knowledge Layer (`Weeks 8–11`, Days `50–77`; Immutable 36-Week / 11-Phase Roadmap) | **Week 10 (`Days 64–70`)**
- **Integrated Baseline Inspected:** `develop` / `origin/develop` at `61489fe` (`merge: integrate AutoSOC Day 61-62`), following Week 9 Day 63 closeout ([Day63_Shreyash_Implementation_Report.md](file:///C:/Users/ACER/Downloads/AutoSOC/docs/security/integration/Day63_Shreyash_Implementation_Report.md))
- **Prior Week Plan:** [Week9_Shreyash_Daily_Plan.md](file:///C:/Users/ACER/Downloads/AutoSOC/docs/security/weekly-plans/Week9_Shreyash_Daily_Plan.md) *(Week 9 Days 57–63 closed)*
- **Day 64 Implementation Report:** [Day64_Shreyash_Implementation_Report.md](file:///C:/Users/ACER/Downloads/AutoSOC/docs/security/integration/Day64_Shreyash_Implementation_Report.md)

---

## 1. Roadmap Boundary & Ambiguity Note

- **Confirmed Week Position:** Within Phase 3 (`Weeks 8–11`, Days `50–77`), Week 9 spans `Days 57–63` (closed on Day 63) and Week 10 spans `Days 64–70` (beginning on Day 64).
- **Recorded Roadmap Ambiguity:** No pre-existing `Week10_*` daily plan files (`Week10_DJ_Daily_Plan.md`, `Week10_Pranjal_Daily_Plan.md`, or `Week10_Shreyash_Daily_Plan.md`) or detailed day-by-day Week 10 task breakdown existed in the repository prior to Day 64. Only high-level Phase 3 deliverables, `Day61-62_Central_Integration_Report.md §27`, and documented deferred items (`L-36`, `L-37`, `L-44`–`L-48`) define the immediate Week 10 boundary.
- **Policy Followed:** Do not invent speculative Phase 3 or Phase 4/5 frontend features. Ground Day 64 strictly in integrated `develop` contracts (`observed_dimension` compatibility diagnostics and read-only multi-domain/provenance preservation) and capture Days 65–70 as **proposals** aligned with existing backend/PO gates.
- **Phase Boundaries Enforced:** Strictly zero LLM narrative synthesis, AI chat, prompt builders, LangGraph/agent orchestration, SHAP explanations, Neo4j attack graphs, OpenAI calls, automatic containment/SOAR buttons, or unapproved `/api/v1/auth/login` workarounds.

---

## 2. Week 10 Shreyash Schedule (`Days 64–70`)

### Day 64 (Project Week 10, Day 1) — `observed_dimension` Compatibility UX & Read-Only Preservation `[COMPLETED]`
- **Objective:** Align frontend embedding compatibility contracts and diagnostics UI cleanly with backend `observed_dimension` / `actual_dimension` mismatch reporting while preserving multi-domain retrieval, provenance isolation, and fail-closed unauthenticated boundaries.
- **Tasks:**
  1. Add `observed_dimension?: number | null` to `EmbeddingCompatibilityDiagnosticsRecord` in [types/index.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/types/index.ts) and normalize `observed_dimension` / `actual_dimension` cleanly in [lib/api.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/lib/api.ts) (`normalizeEmbeddingCompatibilityDiagnostics`).
  2. Update [embedding-provider-diagnostics-panel.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/knowledge/embedding-provider-diagnostics-panel.tsx) to display `Dimensions (Expected / Observed)` alongside `Provider Reachable`, `Live Probe Verified`, and `Compatibility Status`, ensuring `DIMENSION_MISMATCH` explicitly states expected vs observed dimensions and warns that mismatched models are unusable until dimensions match.
  3. Preserve multi-domain retrieval controls (`filters.domain` vs `filters.domains`), per-domain diagnostics, partial/truncation indicators, conflicting cross-domain provenance separation, and unmounted `/api/v1/auth/login` (`404`) honesty.
  4. Verify via dedicated Jest suite [day63-64-closeout-week10.test.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/__tests__/day63-64-closeout-week10.test.tsx), full `tsc`/`lint`/`jest`/`build`, and classified Microsoft Edge CDP checks.
- **Affected Modules:** `frontend/src/types/index.ts`, `frontend/src/lib/api.ts`, `frontend/src/features/knowledge/embedding-provider-diagnostics-panel.tsx`, `frontend/src/__tests__/day63-64-closeout-week10.test.tsx`.
- **Deliverables:** Aligned `observed_dimension` UI, `Week10_Shreyash_Daily_Plan.md`, and [Day64_Shreyash_Implementation_Report.md](file:///C:/Users/ACER/Downloads/AutoSOC/docs/security/integration/Day64_Shreyash_Implementation_Report.md).

### Days 65–66 — Proposed: Knowledge Chunk Window Calibration & Correlation Provenance Ergonomics `[PROPOSED — PENDING PO/BACKEND COORDINATION]`
- **Proposed Objective:** Expose any backend-added chunk token-limit / long-document truncation diagnostics (`512`-token context cap noted on `all-minilm`) and optional read-only correlation metadata if DJ/Pranjal extend read-only HTTP schemas during Week 10.
- **Proposed Tasks:**
  1. Display chunk context truncation metadata (`diagnostic_code`, `chunk_index` / `total_chunks`, bounded match explanations) without client-side relevance reranking.
  2. Wire real `ReadOnlyThreatCorrelationService` HTTP contract DTOs **only if** DJ mounts a dedicated correlation endpoint during Week 10; otherwise preserve explicit recorded-ID provenance chains.
- **Dependencies:** Backend Week 10 `observed_dimension` freeze, Pranjal `all-minilm` long-chunk evaluation calibration, and PO coordination.

### Days 67–68 — Proposed: Signed-In Browser E2E Verification *(Gate-Dependent)* & MITRE/STIX Read-Only Metadata `[PROPOSED — GATED BY PO APPROVAL]`
- **Proposed Objective:** If PO authorizes `Decision #6` (`/api/v1/auth/login` mounting) and/or `014+` TI/Knowledge persistence + offline STIX catalog ingestion (`L-36`, `L-37`), transition simulated Edge CDP suites (`L-44`–`L-48`) to `LIVE_BROWSER_LIVE_API` signed-in workflows.
- **Dependencies:** Explicit PO approval for `/api/v1/auth/login`, Migration `013`/`014+`, and signed STIX catalog schemas.

### Days 69–70 — Proposed: Week 10 Accessibility, Security Fuzzing & Central Integration Closeout `[PROPOSED]`
- **Proposed Objective:** Reconcile all Week 10 frontend DTOs, execute exhaustive security/accessibility regression across 5+ responsive viewports, and prepare Week 11 handoff.

---

## 3. Approval Gates & Constraints (Shreyash Frontend)

- **Auth Mount Boundary:** Keep `/api/v1/auth/login` `@provisional` (`404` handled cleanly on `/login` without fake sessions or insecure token storage) until PO authorizes route activation.
- **Browser-to-Provider Prohibition:** Frontend never calls Ollama (`11434`), Qdrant (`6333`), Redis (`6379`), or Postgres directly; all diagnostics originate from authenticated FastAPI responses.
- **Browser QA Standard:** Continue explicit `LIVE_BROWSER_LIVE_API`, `LIVE_BROWSER_SIMULATED_API`, `UNIT_OR_COMPONENT_TEST`, and `AUTOMATED_BUILD_OR_STATIC_CHECK` labeling on all browser and unit reports.
