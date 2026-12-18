# AutoSOC — Week 13 Shreyash Daily Implementation Plan (Phase 4: AI / LLM Foundation)

- **Document Classification:** `PROPOSED` Week 13 Frontend Plan aligned with the `ORIGINAL` 36-Week / 11-Phase AutoSOC Roadmap (`Phase 4: Weeks 12–16`)
- **Developer:** Shreyash *(Frontend Architecture, AI Foundation Dashboard, API Integration, Accessibility & Browser QA)*
- **Roadmap Window:** Week 13 (`Days 85–91`)
  - **Active Execution Scope:** **Days 85–88** (`PROPOSED` implementation batch)
  - **Subsequent Window (Planning Only — DO NOT IMPLEMENT):** **Days 89–91** (`ADVISORY ONLY`)
- **Verified Baseline:** Integrated `develop` / `origin/develop` @ `c6afb295ca0eb2def45bd43ada45c44d04f75d93` (`merge: integrate Day 82-84 into develop`), incorporating central integration `origin/integration/day82-84` @ `40922f8` (`ACCEPTED_WITH_DOCUMENTED_LIMITATIONS`)
- **Working Feature Branch:** `feature/shreyash/day85-88`
- **Prior Week Plan (Untouched):** [`Week12_Shreyash_Daily_Plan.md`](file:///c:/Users/ACER/Downloads/AutoSoc/docs/security/weekly-plans/Week12_Shreyash_Daily_Plan.md)
- **Prior Reports Verified During Preflight:**
  - [`Day82-84_Shreyash_Implementation_Report.md`](file:///c:/Users/ACER/Downloads/AutoSoc/docs/security/integration/Day82-84_Shreyash_Implementation_Report.md)
  - [`Day82-84_Central_Integration_Verification_Report.md`](file:///c:/Users/ACER/Downloads/AutoSoc/docs/security/integration/Day82-84_Central_Integration_Verification_Report.md)
  - [`Day82-84_Frontend_Contract_Verification.md`](file:///c:/Users/ACER/Downloads/AutoSoc/docs/security/integration/Day82-84_Frontend_Contract_Verification.md)
  - [`Day82-84_Final_Limitation_Register.md`](file:///c:/Users/ACER/Downloads/AutoSoc/docs/security/integration/Day82-84_Final_Limitation_Register.md)

---

## 1. Roadmap Governance & Non-Negotiable Scope Boundaries (`Days 85–91`)

- **Allowed Phase 4 Frontend Scope (`Days 85–88`):** Hardening [`LlmFoundationStatusPanel`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/features/ai-foundation/llm-foundation-status-panel.tsx), [`LlmStructuredOutputPanel`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/features/ai-foundation/llm-structured-output-panel.tsx), [`RagContextPanel`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/features/ai-foundation/rag-context-panel.tsx), [`api.ts`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/lib/api.ts), [`types/index.ts`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/types/index.ts), and resolving open minor accessibility defect `FE-D84-02` on [`login/page.tsx`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/app/login/page.tsx).
- **Strict Exclusions:** Zero Phase 5 multi-agent orchestration UI (`LangGraph`), zero Phase 6 explainability (`SHAP`), zero Neo4j graph views, zero OpenAI integration, zero autonomous response/SOAR action controls, zero direct browser calls to `http://127.0.0.1:11434`, and zero client-controlled `X-Tenant-Id`/`X-Role`/`X-User` headers.
- **Unmounted / Disabled Defaults Preserved:** `LLM_ENABLED=False` and `KNOWLEDGE_RAG_ENABLED=False` remain untouched; `POST /api/v1/llm/generate-structured` and `POST /api/v1/llm/context` remain `@provisional` (`HTTP 404` when unmounted).
- **Protected Artifacts Untouched:** `ChangeLog.md`, `Decisions.md`, `Flow.md`, `backend/`, and other developers' weekly plans remain untouched.

---

## 2. Week 13 Implementation Plan (`Days 85–88` — Execution Scope)

### Day 85 — Provider Status and Readiness UI `[COMPLETED]`
- **Classification:** `PROPOSED`
- **Objective:** Ensure `LlmFoundationStatusPanel` and `api.ts` strictly distinguish all 8 backend operational/capability conditions (`Disabled`, `Unconfigured`, `Unavailable`, `Model Not Found`, `Metadata Available`, `Live Inference Verified`, `Unsupported Capability`, `Error`), never labeling a provider `Ready` solely because metadata exists, clearly separating completion models from embedding-only models, and scrubbing secrets fail-closed.
- **Dependencies:** `GET /api/v1/llm/status` (`LLMProviderStatusResponse`, `schemas.py` lines `345–348` invariants).
- **Target Files:**
  - `frontend/src/types/index.ts` (`LlmProviderDisplayState` expanded with `metadata_available`, `live_inference_verified`, `unsupported_capability`)
  - `frontend/src/lib/api.ts` (`resolveLlmProviderDisplayState`, `hasForbiddenPayloadKeysDeep` in `normalizeLlmProviderStatusSnapshot`, extended `redactSensitiveText` patterns)
  - `frontend/src/features/ai-foundation/llm-foundation-status-panel.tsx`
  - `frontend/src/__tests__/day82-ai-dashboard-runtime-status.test.tsx` *(aligned to non-misleading `"Metadata Available"` assertion)*
  - `frontend/src/__tests__/day85-provider-status-readiness.test.tsx` *(new)*
- **Verification Commands:**
  ```powershell
  Set-Location frontend; npx tsc --noEmit; npm run lint; npm test -- --runInBand
  ```
- **Acceptance Criteria:** Unknown/malformed statuses degrade safely (`Error`, `available: false`); metadata without `inference_verified=true` never shows a `Ready` label; embedding-only models always block generative capabilities; secrets (`Bearer`, `sk-`, `ghp_`, `AKIA`, JWT, PEM) scrubbed or rejected.
- **Risks & Mitigation:** Keep companion backend `Error` status pill on `error` + `unsupported_capability` responses where Day 79 suites assert `"Error"` text so legacy regression coverage stays 100% green without weakening tests.
- **End-of-Day Git Procedure:** `git commit -m "feat(frontend): improve Day 85 AI provider status"` -> `git push -u origin feature/shreyash/day85-88`.

---

### Day 86 — Structured-Output Presentation `[COMPLETED]`
- **Classification:** `PROPOSED`
- **Objective:** Harden `LlmStructuredOutputPanel` and structured response normalization for explicit empty/loading/timeout/validation-error states, malformed/incomplete payloads, escaped untrusted text, and unambiguous visual separation between untrusted model output and verified evidence/request allowlists.
- **Dependencies:** Backend Python contracts `LLMSecurityAnalysisOutput`, `StructuredGenerationResult`, `StructuredFieldIssue`; HTTP route `/api/v1/llm/generate-structured` remains `@provisional` (`404`).
- **Target Files:**
  - `frontend/src/lib/api.ts` (`hasForbiddenPayloadKeysDeep` guard on `parsed_output`, malformed/incomplete detection)
  - `frontend/src/features/ai-foundation/llm-structured-output-panel.tsx`
  - `frontend/src/__tests__/day86-structured-output-presentation.test.tsx` *(new)*
- **Verification Commands:**
  ```powershell
  Set-Location frontend; npx tsc --noEmit; npm run lint; npm test -- --runInBand
  ```
- **Acceptance Criteria:** Empty idle state before submission; malformed/incomplete rejections explain cause even when detail arrays are empty; `Untrusted Model Output (Syntactic Advisory — Not Verified Evidence)` visually separated from `Model-Claimed Evidence Citations` (`In Request Allowlist` vs `Unattached / Unverified Claim`); zero executable buttons or raw HTML rendering; keyboard & ARIA semantics preserved.
- **End-of-Day Git Procedure:** `git commit -m "feat(frontend): harden Day 86 structured output UI"` -> `git push origin feature/shreyash/day85-88`.

---

### Day 87 — RAG and Retrieval UI Hardening `[COMPLETED]`
- **Classification:** `PROPOSED`
- **Objective:** Harden `RagContextPanel` so disabled (`503`) / failed retrieval never mimics success or empty results, support explicit in-flight request cancellation, guarantee stale data purges cleanly across logout during an in-flight request, cancellation, and tenant switch, protect layout on long unbroken excerpts/hostile inputs, and display provenance strictly from API fields.
- **Dependencies:** Mounted `POST /api/v1/knowledge/retrieve` (`RAGRetrievalResult`), fail-closed `require_tenant_scope=True` on backend (`40922f8`), server-derived JWT tenant session.
- **Target Files:**
  - `frontend/src/lib/api.ts` (strict array validation when `raw.results` is present in `normalizeRagRetrievalResult`)
  - `frontend/src/features/ai-foundation/rag-context-panel.tsx` (`Cancel Request` button, cancelled status state, disabled vs failure header clarity, suppressing `chunks:` count on disabled/error statuses, `<pre>` word-wrap/overflow hardening, provenance only when supplied)
  - `frontend/src/__tests__/day87-rag-retrieval-hardening.test.tsx` *(new)*
- **Required Tests Covered:** Disabled retrieval (`503`), empty results, failed requests (`500`/`timeout`), tenant switching (`alpha -> beta`), logout during an in-flight request, explicit user request cancellation, malformed DTOs (`NaN` score / forbidden keys / invalid types), long unbroken excerpts + hostile text/scripts/Bidi overrides, and omitted optional provenance fields.
- **Verification Commands:**
  ```powershell
  Set-Location frontend; npx tsc --noEmit; npm run lint; npm test -- --runInBand
  ```
- **End-of-Day Git Procedure:** `git commit -m "feat(frontend): harden Day 87 RAG retrieval state"` -> `git push origin feature/shreyash/day85-88`.

---

### Day 88 — Frontend Integration, `/login` A11y Fix & Regression Closeout `[COMPLETED_WITH_DOCUMENTED_LIMITATIONS]`
- **Classification:** `PROPOSED`
- **Objective:** Resolve open Day 82–84 minor accessibility item `FE-D84-02` (`<main id="main-content">` landmark on `/login`), execute full TypeScript, ESLint, Jest (`--no-cache`), Next.js production build, live/simulated Edge CDP browser QA (mobile `360x800`, tablet `768x1024`, desktop `1366x768`), verify host Ollama status and clean Git hygiene, and publish `Day85-88_Shreyash_Implementation_Report.md`.
- **Target Files:**
  - `frontend/src/app/login/page.tsx` (`FE-D84-02`)
  - `frontend/src/__tests__/day88-integration-closeout-a11y.test.tsx` *(new)*
  - `docs/planning/week13/Shreyash_Week13_Daily_Plan.md`
  - `docs/security/integration/Day85-88_Shreyash_Implementation_Report.md` *(new)*
- **Verification Commands:**
  ```powershell
  Set-Location frontend; npx tsc --noEmit; npm run lint; npm test -- --runInBand --no-cache; npm run build
  ```
- **Acceptance Criteria:** `0` TypeScript/ESLint errors, full Jest pass, clean Next.js build, verified Edge CDP matrix (`LIVE_BROWSER_LIVE_API` + clearly labeled `LIVE_BROWSER_SIMULATED_API`), `0` direct browser `:11434` calls, `0` spoof headers, `0` console/page errors, clean server teardown.
- **End-of-Day Git Procedure:** `git commit -m "test(frontend): complete Day 88 regression and closeout"` -> `git push origin feature/shreyash/day85-88`.

---

## 3. Days 89–91 Execution Summary *(Week 13 Closeout — Executed under Project Owner Day 89–91 Authorization)*

- **Day 89 (`[COMPLETED]` — `5870c38`):** Resolved `A11Y-LOGIN-01` by adding standalone `Skip to main content` link targeting `#main-content` (with zero layout shift, focus transfer, `<h1>AutoSOC</h1>`, and visible focus rings on footer links) in [`login/page.tsx`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/app/login/page.tsx), added `min-w-0 flex-1` wrapping polish in [`llm-foundation-status-panel.tsx`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/features/ai-foundation/llm-foundation-status-panel.tsx) & [`rag-context-panel.tsx`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/features/ai-foundation/rag-context-panel.tsx), and added [`day89-login-skip-link-a11y.test.tsx`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/__tests__/day89-login-skip-link-a11y.test.tsx) (`5/5` focused suites, `21/21` tests, `tsc=0`, `lint=0`).
- **Day 90 (`[COMPLETED]` — `989a537`):** Confirmed `POST /api/v1/llm/context` and `POST /api/v1/llm/generate-structured` remain unmounted (`404`) and `LLM_ENABLED=False`; added provisional `queryLlmContextProvisional` helper, aligned frontend secret redaction & extended invisible-character handling with central `99d8fe5` (`SEC-D86-02`/`SEC-D87-01`), clamped `semantically_verified=false` in [`api.ts`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/lib/api.ts) and [`llm-structured-output-panel.tsx`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/features/ai-foundation/llm-structured-output-panel.tsx), added explicit `Cancel Request` & cleared cancellation state on `LlmStructuredOutputPanel`, and added [`day90-llm-controlled-state-cancellation.test.tsx`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/__tests__/day90-llm-controlled-state-cancellation.test.tsx) (`11/11` Phase 4 suites, `36/36` tests, `tsc=0`, `lint=0`).
- **Day 91 (`[COMPLETED_WITH_DOCUMENTED_LIMITATIONS]`):** Preserved legacy Bidi spacing compatibility in `redactSensitiveText` / `sanitizeSafeDisplayText` (`day39` & `day56` intact without weakening assertions), verified full static/build/test gate (`npx tsc --noEmit` Exit `0`, `npm run lint` Exit `0`, `npm test -- --runInBand --no-cache` **`73/73` suites, `609/609` tests passed**, `npm run build` **`19/19` static routes**), completed live + simulated Microsoft Edge CDP QA (`task-3838`, `0` console/page errors, `0px` overflow at `360x800`/`768x1024`/`1366x768`, live keyboard skip-link verified, `0` `:11434`/`:6333` calls, `0` spoof headers, clean teardown), and published [`Day89-91_Shreyash_Frontend_Closeout_Report.md`](file:///c:/Users/ACER/Downloads/AutoSoc/docs/security/integration/Day89-91_Shreyash_Frontend_Closeout_Report.md).

---

## 4. Daily Completion Records *(Updated Daily)*

### Day 85 Completion Record (`[COMPLETED]`)
- **Completed Tasks:** Expanded `LlmProviderDisplayState` and `resolveLlmProviderDisplayState` across all 8 distinct states (`disabled`, `unconfigured`, `unavailable`, `model_not_found`, `metadata_available`, `live_inference_verified`, `unsupported_capability`, `error`), prevented metadata-only checks (`inference_verified !== true`) from showing `Ready` or green `online` indicators, added an explicit API-driven `Model Role` readout (`Completion-Capable Model` vs `Embedding Only (Non-Generative)` vs `Not reported`), added deep forbidden-key checking in `normalizeLlmProviderStatusSnapshot` and extended `redactSensitiveText` (`ghp_`, `AKIA`, JWT, PEM), updated [`day82-ai-dashboard-runtime-status.test.tsx`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/__tests__/day82-ai-dashboard-runtime-status.test.tsx), and added [`day85-provider-status-readiness.test.tsx`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/__tests__/day85-provider-status-readiness.test.tsx).
- **Commands & Results (`STATIC` + `MOCKED`):**
  - `npx tsc --noEmit`: Exit `0` (`STATIC`)
  - `npm run lint`: Exit `0` (`0` errors, `0` warnings, `STATIC`)
  - `npm test -- --runInBand`: **`68/68` suites, `592/592` tests passed**, `0` snapshots (`139.113 s`, `MOCKED`)
- **Commit / Push Verification:** `ba08d5d` committed cleanly on `feature/shreyash/day85-88` (`feat(frontend): improve Day 85 AI provider status`) and pushed via `git push -u origin feature/shreyash/day85-88`.
- **Blockers / Carry-Forward:** Proceeding to Day 86 structured-output presentation hardening.

### Day 86 Completion Record (`[COMPLETED]`)
- **Completed Tasks:** Added initial empty idle state (`EmptyState`), `hasForbiddenPayloadKeysDeep` + incomplete payload checks in `normalizeLlmSecurityAnalysisOutput` & `normalizeLlmStructuredGenerationResult`, `"Malformed Structured Output Response"` error mapping, visual/semantic separation between `Untrusted Model Output (Syntactic Advisory — Not Verified Evidence)` and `Model-Claimed Evidence Citations` (`In Request Allowlist` vs `Unattached Claim`), explicit incomplete rejection messaging when backend detail arrays are empty, and [`day86-structured-output-presentation.test.tsx`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/__tests__/day86-structured-output-presentation.test.tsx).
- **Commands & Results (`STATIC` + `MOCKED`):**
  - `npx tsc --noEmit`: Exit `0` (`STATIC`)
  - `npm run lint`: Exit `0` (`0` errors, `0` warnings, `STATIC`)
  - `npm test -- --runInBand`: **`69/69` suites, `595/595` tests passed**, `0` snapshots (`141.222 s`, `MOCKED`)
- **Commit / Push Verification:** `2f8dc80` committed cleanly on `feature/shreyash/day85-88` (`feat(frontend): harden Day 86 structured output UI`) and pushed to `origin/feature/shreyash/day85-88`.
- **Blockers / Carry-Forward:** Proceeding to Day 87 RAG and retrieval UI hardening.

### Day 87 Completion Record (`[COMPLETED]`)
- **Completed Tasks:** Updated `normalizeRagRetrievalResult` in [`api.ts`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/lib/api.ts) to reject non-array `results` payloads fail-closed; hardened [`rag-context-panel.tsx`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/features/ai-foundation/rag-context-panel.tsx) with explicit `Cancel Request` (`AbortController` + stale-sequence guard), synchronous cancelled status banner, distinct `Knowledge Retrieval Disabled` / `Knowledge Retrieval Unconfigured` / `Knowledge Retrieval Failed` messaging, suppressed `chunks:` counts on disabled/error statuses, `"Malformed Knowledge Retrieval Response"` error title mapping, and `<pre>`/`<li>` overflow wrapping (`[overflow-wrap:anywhere]`); added [`day87-rag-retrieval-hardening.test.tsx`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/__tests__/day87-rag-retrieval-hardening.test.tsx).
- **Commands & Results (`STATIC` + `MOCKED`):**
  - `npx tsc --noEmit`: Exit `0` (`STATIC`)
  - `npm run lint`: Exit `0` (`0` errors, `0` warnings, `STATIC`)
  - `npm test -- --runInBand`: **`70/70` suites, `600/600` tests passed**, `0` snapshots (`160.872 s`, `MOCKED`)
- **Commit / Push Verification:** `ecbd877` committed cleanly on `feature/shreyash/day85-88` (`feat(frontend): harden Day 87 RAG retrieval state`) and pushed to `origin/feature/shreyash/day85-88`.
- **Blockers / Carry-Forward:** Proceeding to Day 88 integration regression, `/login` `<main>` landmark fix (`FE-D84-02`), Next.js production build, Edge CDP QA, and closeout report.

### Day 88 Completion Record (`[COMPLETED_WITH_DOCUMENTED_LIMITATIONS]`)
- **Completed Tasks:** Wrapped [`login/page.tsx`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/app/login/page.tsx) container and `<Suspense>` fallback in `<main id="main-content" tabIndex={-1}>` resolving minor Day 82–84 landmark defect `FE-D84-02`; added [`day88-integration-closeout-a11y.test.tsx`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/__tests__/day88-integration-closeout-a11y.test.tsx); executed full post-final-edit static/uncached Jest/Next.js build gate (`task-3672`); executed live + simulated Microsoft Edge CDP browser verification (`task-3690`) against live FastAPI `:8000` and built Next.js `:3000` with clean listener teardown; completed [`Day85-88_Shreyash_Implementation_Report.md`](file:///c:/Users/ACER/Downloads/AutoSoc/docs/security/integration/Day85-88_Shreyash_Implementation_Report.md).
- **Commands & Results (`STATIC` + `MOCKED` + `LIVE_BROWSER_LIVE_API` + `LIVE_BROWSER_SIMULATED_API`):**
  - `npx tsc --noEmit`: Exit `0` (`STATIC`)
  - `npm run lint`: Exit `0` (`0` errors, `0` warnings, `STATIC`)
  - `npm test -- --runInBand --no-cache`: **`71/71` suites, `602/602` tests passed**, `0` snapshots (`157.035 s`, `MOCKED`)
  - `npm run build`: Exit `0` (`Next.js 16.4.6 Turbopack`, `19/19` static routes prerendered in `1106ms`, `STATIC`)
  - Edge CDP Harness (`task-3690`, Exit `0`, `51s`): `LIVE_BROWSER_LIVE_API` verified `hasMainLandmark: true` on `/login` (`1366x768` & `360x800`), unauthenticated `/ai-foundation` redirect, `tenant-alpha` login & in-memory token lifecycle (`localStorage=0`, `sessionStorage=0`, `cookie=0`), live disabled LLM state, live provisional `404`, live RAG `503` disabled without fake `chunks:` count, logout + `tenant-beta` isolation, `0` direct `:11434` browser calls, `0` client spoof headers; `LIVE_BROWSER_SIMULATED_API` verified `Model Not Found`, `422` DTO `less_than_equal`, `Unsupported Capability` + `Embedding Only (Non-Generative)`, `Metadata Available` without any `Ready` pill, explicit RAG `Cancel Request` & cleared state, RAG provenance + `Untrusted Model Output` separation, `Live Inference Verified`, `0` horizontal overflow & `0` badge overflows across `360x800` / `768x1024` / `1366x768`, and `0` console/page errors; `POST_CHECK_PORTS:` empty.
- **Documented Limitations:** `POST /api/v1/llm/generate-structured` & `POST /api/v1/llm/context` remain `@provisional` (`HTTP 404`), `LLM_ENABLED=False` & `KNOWLEDGE_RAG_ENABLED=False` defaults remain preserved, local Windows Ollama holds only `all-minilm:latest` (embedding-only), and Day 89–91 remain `ADVISORY ONLY` (unimplemented).
- **Commit / Push Verification:** Committed on `feature/shreyash/day85-88` (`test(frontend): complete Day 88 regression and closeout`) and pushed to `origin/feature/shreyash/day85-88`.
