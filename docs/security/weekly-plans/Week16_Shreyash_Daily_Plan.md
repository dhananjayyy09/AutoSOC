# AutoSOC — Week 16 Shreyash Weekly & Daily Implementation Plan (Phase 4: AI / LLM Foundation)

- **Project:** AutoSOC — An Explainable Multi-Agent AI Platform for Autonomous Security Operations and Threat Hunting
- **Phase & Week:** Phase 4 — AI / LLM Foundation (`Weeks 12–16`, `Days 78–112`) | **Week 16, Days 106–112** *(Immutable 36-week / 11-phase roadmap preserved; Phase 4 ends Day 112; Phase 5 is NOT authorized)*
- **Developer / Owner:** Shreyash *(Frontend Architecture, Dashboard, API Integration, Visualization, Responsive Behavior & Browser E2E)*
- **Feature Branches:**
  - Days 106–109: `feature/shreyash/day106-109` *(merged into `develop @ 40ac4c5` via `integration/day106-109 @ 55d7e52` + `a0ae63f`)*
  - Days 110–112: `feature/shreyash/day110-112` *(branched cleanly from `develop` / `origin/develop @ 40ac4c5ce9d1a4f53f8523a451743c6cc1d2b7bf`)*
- **Prior Weekly Plans Preserved (Untouched):** [`Week15_Shreyash_Daily_Plan.md`](file:///c:/Users/ACER/Downloads/AutoSoc/docs/security/weekly-plans/Week15_Shreyash_Daily_Plan.md). DJ's (`Week16_DJ_Daily_Plan.md`) and Pranjal's plans remain untouched.
- **Read-Only Backend Coordination (`STATIC`):** Inspected `origin/feature/dj/day106-109` (`3747a2d`) strictly read-only confirming DJ's finalized `PROVIDER-TIMEOUT-01` HTTP error mapping (`ConnectError`/`gaierror`/`ConnectTimeout` -> `503` `unavailable` `retryable=True`; `ReadTimeout`/`TimeoutException` -> `504` `timeout` `retryable=True`; invalid provider JSON -> `503` `malformed_response` `retryable=False`; malformed model output -> `422` `retryable=False`), `CAL-92-01` calibration findings (heuristic estimates underestimate high-entropy ASCII/JSON by up to `-57.81%`, `context_consumption_verified=False` permanently), and Day 108 Qdrant lifespan / empty / `embedding_dimension_mismatch` / truncation diagnostics.

---

## 1. Governance & Scope Boundaries

- Work strictly on `feature/shreyash/day106-109`; zero commits/pushes/merges to `develop`, `main`, or integration branches; zero force-pushes.
- Zero modifications to `ChangeLog.md`, `Decisions.md`, `Flow.md`, `backend/`, approval-gated SQL migrations, or DJ/Pranjal files.
- Zero production AI activation, zero OpenAI integration, zero unapproved model downloads, zero Phase 5 functionality, zero direct browser calls to Ollama (`:11434`) or Qdrant (`:6333`), zero secrets in `localStorage`/`sessionStorage`/`document.cookie`.
- Strict evidence honesty: separate `STATIC`, `MOCKED`, `FIXTURE`, `LIVE`, and `BLOCKED`; never represent mocked network interception or Jest results as live browser verification.

---

## 2. Week 16 Active Execution Schedule (Days 106–109)

### Day 106 — Backend Error Contract & Frontend Reliability (`PROVIDER-TIMEOUT-01`) `[COMPLETED]`
- **Objective:** Align frontend API error normalization and safe diagnostics with DJ's finalized provider timeout and failure classification (`401`, `403`, `422`, `503` unavailable / connect-timeout / malformed provider JSON, `504` read timeout) without inventing unsupported error codes or leaking credentials, raw provider output, stack traces, or internal service URLs.
- **Exact Source Files:** `frontend/src/lib/api.ts`, `frontend/src/features/ai-foundation/llm-foundation-status-panel.tsx`, `frontend/src/features/ai-foundation/llm-structured-output-panel.tsx`, `frontend/src/__tests__/day106-provider-error-contract.test.tsx`.
- **Verification Commands:** `npx tsc --noEmit`, `npm run lint`, focused Day 106 + Day 103 + Day 101 + Day 99 + Day 94 + Day 79 Jest suites.
- **Commit Target:** `fix(frontend): align provider error handling`

### Day 107 — AI Foundation Dashboard & RAG Diagnostics `[COMPLETED]`
- **Objective:** Refine AI Foundation status, structured-output, and RAG panels so `timeout` (`HTTP 504`) and `invalid_query` (`HTTP 422`) are visually and semantically distinct from `unavailable` (`HTTP 503`), retrieval availability is clearly distinguished from actual context consumption (including `CAL-92-01` heuristic warning), `embedding_dimension_mismatch` and `qdrant_unavailable` diagnostics render cleanly, and empty retrieval remains an explicit empty state.
- **Exact Source Files:** `frontend/src/features/ai-foundation/rag-context-panel.tsx`, `frontend/src/features/ai-foundation/llm-foundation-status-panel.tsx`, `frontend/src/features/ai-foundation/llm-structured-output-panel.tsx`, `frontend/src/__tests__/day107-ai-foundation-rag-diagnostics.test.tsx`.
- **Verification Commands:** `npx tsc --noEmit`, `npm run lint`, focused Day 107 + Day 104 + Day 100 + Day 93 + Day 92 + Day 87 + Day 85 Jest suites.
- **Commit Target:** `feat(frontend): improve ai foundation diagnostics`

### Day 108 — Tenant Concurrency, Auth Expiration & Responsive/A11y Verification `[COMPLETED]`
- **Objective:** Verify rapid tenant switching (`A -> B -> C -> B`), A-to-B-to-A switching, out-of-order responses within the same tenant, component unmount mid-request, cancellation not overwritten by stale arrival, failed tenant-scoped retrieval isolation, authentication expiration (`authenticated -> unauthenticated` / `401`) mid-request, plus responsive layout (`360px`, `768px`, `1024px`, `1366px`) and accessibility checks.
- **Exact Source Files:** `frontend/src/__tests__/day108-tenant-concurrency-responsive-a11y.test.tsx` (plus any verified concurrency/a11y fix if exposed).
- **Verification Commands:** `npx tsc --noEmit`, `npm run lint`, focused Day 108 + Day 104 + Day 101 + Day 97 + Day 96 + Day 90 + Day 89 + Day 84 + Day 81 Jest suites.
- **Commit Target:** `test(frontend): verify tenant concurrency and responsive behavior`

### Day 109 — Live Browser E2E, Full Frontend Regression, Production Build & Report Consolidation `[COMPLETED_WITH_DOCUMENTED_LIMITATIONS]`
- **Objective:** Execute complete unintercepted live staging browser E2E (`staging-ai-foundation-e2e.cjs` + restricted `read_only` RBAC `HTTP 403` live check where host RAM safely allows without loading local LLM), honestly mark hardware/service-blocked live cases as `BLOCKED`, run complete `npx tsc --noEmit`, `npm run lint`, `npm test -- --runInBand --no-cache`, and `npm run build`, and consolidate [`docs/security/integration/day106-109_shreyash_implementation_report.md`](file:///c:/Users/ACER/Downloads/AutoSoc/docs/security/integration/day106-109_shreyash_implementation_report.md).
- **Exact Source Files:** `docs/security/integration/day106-109_shreyash_implementation_report.md`, `docs/security/weekly-plans/Week16_Shreyash_Daily_Plan.md`.
- **Commit Target:** `test(frontend): consolidate phase four browser verification`

---

## 3. Week 16 Final Closeout Schedule (Days 110–112 — Authorized Implementation Window)

### Day 110 — Frontend Contract & Diagnostics Consolidation `[COMPLETED]`
- **Objective:** Audit integrated Days 106–109 backend contracts (`ollama_adapter.py`, `endpoints/llm.py`, `endpoints/knowledge.py`, `auth/service.py`), confirm distinction across all 7 error/diagnostic classes (Provider unavailable `503`, Provider timeout `504`, Invalid structured output `422`, Qdrant unavailable `503`, Empty retrieval, Unauthorized user `403`, Authentication expiry `401`), strengthen error-state accessibility (`aria-live="assertive"`, `aria-atomic="true"`, explicit `Authentication Expired (HTTP 401)` / `Session Expired` distinction), verify invalid evidence metadata handling, and add `day110-contract-diagnostics-consolidation.test.tsx`.
- **Commit Target:** `feat(frontend): implement day 110 work`

### Day 111 — Live Browser E2E & RAG Verification `[COMPLETED_WITH_DOCUMENTED_LIMITATIONS]`
- **Objective:** Execute unintercepted live staging browser verification across Auth/RBAC (`200`, `read_only` `403`, real wall-clock expired JWT `session_expired` -> `/login?reason=session_expired`, logout cleanup, tenant switching), Provider (`503` unavailable/connection refusal, real FastAPI -> browser `HTTP 504` against a controlled stalling loopback upstream socket documented transparently, plus honestly marked `BLOCKED` real-model `200`/`422`), and RAG (`503` Qdrant unavailable live, plus honestly marked `BLOCKED` live Qdrant `200`/`empty`/dimension mismatch).
- **Commit Target:** `test(frontend): implement day 111 live browser e2e verification`

### Day 112 — Full Frontend Regression, Build, Responsive/A11y & Final Phase 4 Report `[COMPLETED_WITH_DOCUMENTED_LIMITATIONS]`
- **Objective:** Run `npx tsc --noEmit`, `npm run lint`, `npm test -- --runInBand --no-cache`, `npm run build`, verify responsive behavior across all 8 viewports, accessibility, storage/network hygiene, and finalize [`docs/security/integration/day110-112_shreyash_implementation_report.md`](file:///c:/Users/ACER/Downloads/AutoSoc/docs/security/integration/day110-112_shreyash_implementation_report.md).
- **Commit Target:** `test(frontend): complete day 112 regression and phase four closeout evidence`

---

## 4. Advisory Only — Potential Phase 5 Frontend Work *(NOT AUTHORIZED — DO NOT IMPLEMENT)*

- Explainability views.
- Evidence provenance panels.
- Decision-chain visualization.
- Audit timeline interfaces.

---

## 5. Daily Execution & Verification Log (Days 106–112)

- **Preflight (`STATIC` + `LIVE`, `task-4510`):** Verified `develop` == `origin/develop @ cf32022` (ancestor `22b650b` confirmed), clean tree, branched `feature/shreyash/day106-109`. Read-only audit of `origin/feature/dj/day106-109 @ 3747a2d` confirmed DJ's finalized `PROVIDER-TIMEOUT-01` (`503` vs `504`), `CAL-92-01` calibration, and Day 108 Qdrant diagnostics. Host runtime: `903.6 MB` free physical RAM / `7,484.8 MB` total (`15,408.3 MB` free virtual), Ollama `INSTALLED_BUT_UNAVAILABLE` (`0.40.21`, `:11434` down), Qdrant `:6333` down, all ports free.
- **Day 106 Completion (`[COMPLETED]`, `46ec1c0`, `task-4545`):** Aligned `frontend/src/lib/api.ts`, `frontend/src/hooks/error-classification.ts`, `llm-foundation-status-panel.tsx`, and `llm-structured-output-panel.tsx` with DJ's `PROVIDER-TIMEOUT-01` error contract (`401`/`403`/`422`/`503` ConnectError+DNS+ConnectTimeout+malformed_response/`504` ReadTimeout), added `sanitizeProviderDiagnosticMessage()` stripping internal service URLs (`:11434`, `:6333`), credentials, and stack traces, fixed missing-status `503`/`504`/`422` normalization, added `day106-provider-error-contract.test.tsx`, verified `tsc=0`, `lint=0`, and `8/8` focused Jest suites (`40/40` tests, `20.811 s`, `MOCKED`/`FIXTURE`), committed `46ec1c0`, and pushed to `origin/feature/shreyash/day106-109`.
- **Day 107 Completion (`[COMPLETED]`, `7a9c47a`, `task-4561`):** Separated RAG `timeout` (`HTTP 504`, `dependency_timeout`), `invalid_query` (`HTTP 422`), `unavailable` (`HTTP 503`, `qdrant_unavailable`), `embedding_dimension_mismatch`, and explicit `empty` (`empty_retrieval`) states in `rag-context-panel.tsx`, added explicit retrieval-availability vs model-consumption & `CAL-92-01` heuristic underestimation disclosures across `rag-context-panel.tsx` and `llm-foundation-status-panel.tsx`, added `day107-ai-foundation-rag-diagnostics.test.tsx`, verified `tsc=0`, `lint=0`, and `7/7` focused Jest suites (`22/22` tests, `16.826 s`, `MOCKED`/`FIXTURE`), committed `7a9c47a`, and pushed to `origin/feature/shreyash/day106-109`.
- **Day 108 Completion (`[COMPLETED]`, `46eaa39`, `task-4572`):** Added `day108-tenant-concurrency-responsive-a11y.test.tsx` verifying rapid `A->B->C->B` tenant switching, out-of-order status responses & rejections, same-tenant cancellation race (cancelled `#1` never overwrites `#2`), unmount `AbortSignal` propagation across all 3 AI Foundation panels, auth expiration (`authenticated -> unauthenticated`) mid-request abort & late-payload discard, responsive grid/overflow protection (`360`/`768`/`1024`/`1366`), and accessible button/input labeling & `aria-live` semantics (`tsc=0`, `lint=0`, `9/9` focused Jest suites / `28/28` tests passed in `22.939 s`, `MOCKED`/`FIXTURE`), committed `46eaa39`, and pushed to `origin/feature/shreyash/day106-109`.
- **Day 109 Completion (`[COMPLETED_WITH_DOCUMENTED_LIMITATIONS]`, `34ece5e`, `task-4584`, `task-4596`, `task-4601`):** Executed unintercepted live staging browser E2E (`fetchInterceptionUsed=false`, `1,955.5 MB` free RAM before / `1,676.0 MB` after) verifying `CANONICAL_E2E_EXIT=0` (Auth `200`, Status `200`, Qdrant `503`, Offline Ollama `503` `actionAuthorizationGranted=false`, tenant handoff/relogin isolation, `8/8` responsive viewports `360`/`768`/`1024`/`1366` zero overflow, `0` console/page/hygiene errors) AND `READONLY_403_E2E_EXIT=0` (real `viewer_alpha` `read_only` `POST /api/v1/llm/generate-structured` -> `LIVE HTTP 403`, `Access Denied`, zero Retry button, zero console/page errors); honestly recorded live real-model `200`/`422`, live Qdrant `200`/`empty`, and live provider read-timeout `504` as `BLOCKED` (Ollama `INSTALLED_BUT_UNAVAILABLE`, Qdrant down); verified full frontend regression (`npx tsc --noEmit` Exit `0`, `npm run lint` Exit `0` with `0` warnings, `12/12` focused suites `38/38` passed, complete uncached Jest **`90/90` suites / `664/664` tests passed** in `196.181 s`, default `npm run build` Exit `0` with **`19/19` static routes**); consolidated [`day106-109_shreyash_implementation_report.md`](file:///c:/Users/ACER/Downloads/AutoSoc/docs/security/integration/day106-109_shreyash_implementation_report.md).
- **Day 110 Completion (`[COMPLETED]`, `ec3a91f`, `task-4660`):** Branched `feature/shreyash/day110-112` from verified `develop @ 40ac4c5` (`merge: integrate Day 106-109 into develop`), audited integrated backend contracts (`ollama_adapter.py`, `endpoints/llm.py`, `endpoints/knowledge.py`, `auth/service.py`), added explicit `Authentication Expired (HTTP 401)` / `session_expired` distinction and assertive error-state accessibility (`aria-live="assertive"`, `aria-atomic="true"`, `disabled={scoped.isLoading}` on Retry Retrieval) across `llm-foundation-status-panel.tsx`, `rag-context-panel.tsx`, and `llm-structured-output-panel.tsx`, added `day110-contract-diagnostics-consolidation.test.tsx`, verified `tsc=0`, `lint=0`, and `7/7` focused Jest suites (`19/19` tests, `20.645 s`, `MOCKED`/`FIXTURE`), committed `ec3a91f`, and pushed to `origin/feature/shreyash/day110-112`.
- **Day 111 Completion (`[COMPLETED_WITH_DOCUMENTED_LIMITATIONS]`, `59093ce`, `task-4672`, `task-4685`):** Added reusable unintercepted Edge CDP script [`frontend/scripts/staging-provider-timeout-and-auth-expiry-e2e.cjs`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/scripts/staging-provider-timeout-and-auth-expiry-e2e.cjs) (`LINT_EXIT=0`) and executed 2-phase unintercepted live staging verification (`DAY111_LIVE_SUITE_EXIT=0`, `fetchInterceptionUsed=false`, `1,904.2 MB` free RAM pre-run / `1,205.7 MB` post-run): Phase 1 (`CANONICAL_503_TENANT_VIEWPORTS_EXIT=0`) verified Auth `200`, Status `200`, Qdrant `503` (`7 ms`), offline Ollama `503` (`2,633 ms`, `actionAuthorizationGranted=false`), alert/incident Sign Out tenant switching, `8/8` responsive viewports (`360`/`768`/`1024`/`1366`) zero overflow, and keyboard skip link; Phase 2 (`RBAC403_TIMEOUT504_EXPIRY60S_EXIT=0`) verified live `read_only` RBAC `HTTP 403` (`9 ms`), live FastAPI->browser `HTTP 504` `ReadTimeout` (`1,816 ms`, `actionAuthorizationGranted=false`, `providerResponseIsNull=true`, `leaksInternalUrlInError=false` against controlled stalling loopback `:18434`), and genuine 60-second wall-clock JWT expiry (automatic `/login?next=%2Fai-foundation` redirect, `showsExpiredMessage=true`, `retainsStale504Output=false`, `expiredTokenBackendMeStatus=401`), with `0` console/page/storage/network hygiene errors. Real-model `200`/`422` and live Qdrant `200`/`empty`/dimension-mismatch remain honestly documented as `BLOCKED` (Ollama `INSTALLED_BUT_UNAVAILABLE`, Qdrant `:6333` down), committed `59093ce`, and pushed to `origin/feature/shreyash/day110-112`.
- **Day 112 Completion (`[COMPLETED_WITH_DOCUMENTED_LIMITATIONS]`, `task-4695`):** Executed complete Day 112 verification gates — `npx tsc --noEmit` Exit `0` (`STATIC`), `npm run lint` Exit `0` (`0` warnings, `STATIC`), complete uncached Jest regression (`npm test -- --runInBand --no-cache`: **`91/91` suites, `666/666` tests passed**, `0` failed, `0` skipped, `166.422 s`, `MOCKED`/`FIXTURE`), default production Next.js build (`npm run build`: Exit `0`, **`19/19` static routes**, `STATIC`), verified `PROTECTED_DIFF=` empty, and finalized [`day110-112_shreyash_implementation_report.md`](file:///c:/Users/ACER/Downloads/AutoSoc/docs/security/integration/day110-112_shreyash_implementation_report.md).
