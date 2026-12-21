# AutoSOC — Week 14 Shreyash Daily Implementation Plan (Phase 4: AI / LLM Foundation)

- **Project:** AutoSOC — An Explainable Multi-Agent AI Platform for Autonomous Security Operations and Threat Hunting
- **Phase & Week:** Phase 4 — AI / LLM Foundation | **Week 14 (Days 92–98)**
- **Developer:** Shreyash *(Frontend Architecture, AI Foundation Dashboard, API Integration, Accessibility, Responsive QA & Browser Verification)*
- **Active Execution Window:** **Days 92–95** *(Days 96–98 are Advisory Planning Only — DO NOT implement Days 96–98 here)*
- **Feature Branch:** `feature/shreyash/day92-95`
- **Verified Baseline:** `develop` / `origin/develop` @ `f8f5c56` (`merge: integrate Day 89-91 into develop`, cleanly including central reconciliation `70778a8` and `Day 89–91` feature merges `70442cc`, `4a1576e`, `c9915e0`)
- **Prior Baseline Verified:** `74/74` Jest suites (`614/614` tests), `0` TypeScript errors, `0` ESLint errors/warnings, `19/19` Next.js production routes, `A11Y-LOGIN-01` closed.
- **Cross-Layer Contract Coordination (Read-Only Verified):**
  - Mounted Backend (`develop @ f8f5c56`): `GET /api/v1/llm/status` (`LLMProviderStatusResponse` with `context_telemetry: LLMRuntimeContextTelemetry`), `POST /api/v1/knowledge/retrieve` (`RAGRetrievalResult`, disabled `503` when `KNOWLEDGE_RAG_ENABLED=False`).
  - Provisional Unmounted Backend (`HTTP 404` on `main.app`): `POST /api/v1/llm/context` (`LLMRagContextBundle`), `POST /api/v1/llm/generate-structured` (`StructuredGenerationResult`).
  - Coordinated Read-Only with `origin/feature/dj/day92-95` (`605aaa7`): optional `estimated_consumption_tokens`, `measured_consumption_tokens`, `consumption_measurement_source` on `LLMRuntimeContextTelemetry`; `RAGContextBudgetMetadata` (`context_budget`) on `LLMRagContextBundle` and `StructuredGenerationResult`; `context_truncated` / `retrieval_truncated` propagation; strictly experimental non-default `citation_alias.py` (`EXPERIMENTAL_CITATION_ALIAS_ENABLED=False`).

---

## 1. Governance & Scope Boundaries (Immutable 36-Week Roadmap)

- **Strict Exclusions:** Zero OpenAI integration, zero Phase 5 multi-agent orchestration / LangGraph UI, zero Phase 6 SHAP/explainability UI, zero Neo4j views, zero SOAR or autonomous action execution controls, zero unauthorized endpoint activation or backend flag edits, zero SQL migrations/DDL, zero direct browser requests to Ollama (`:11434`) or Qdrant (`:6333`), zero edits to `ChangeLog.md`, `Decisions.md`, `Flow.md`, `backend/`, or sibling developer plans.
- **Truthfulness Invariants:** Never equate estimated tokens with measured consumption; always enforce `context_consumption_verified === false` fail-closed; never present schema-valid JSON as semantically verified truth; never display `action_authorization_granted=true` from model output; never convert unresolved citation aliases (`[E1]`, `[E99]`) client-side into trusted citations.

---

## 2. Active Execution Schedule (Days 92–95)

### Day 92 — Context Telemetry & Provider Status UI `[COMPLETED]`
- **Task Classification:** `CARRY-FORWARD` (`INT-RECON-89-03` telemetry surfacing) + `PROPOSED` (Phase 4 Week 14 runtime context telemetry UI)
- **Objective:** Surface full backend-supplied `context_telemetry` in [`LlmFoundationStatusPanel`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/features/ai-foundation/llm-foundation-status-panel.tsx) and normalize all optional/nullable fields safely in [`types/index.ts`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/types/index.ts) and [`api.ts`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/lib/api.ts), strictly separating configured/declared/requested/effective context bounds, consumption verification (`Not Verified`), and estimated vs measured consumption.
- **Backend Dependency / Contract:** `GET /api/v1/llm/status` (`LLMProviderStatusResponse.context_telemetry`: `configured_num_ctx_tokens`, `declared_model_context_tokens`, `requested_context_tokens`, `effective_context_window_tokens`, `context_window_source`, `max_output_tokens`, `max_response_bytes`, `rag_default_max_context_chunks`, `rag_default_max_context_chars`, `timeout_seconds`, `metadata_available`, `inference_verified`, `estimated_consumption_tokens`, `measured_consumption_tokens`, `consumption_measurement_source`, `context_consumption_verified: false`).
- **Expected Files & Deliverables:**
  - `frontend/src/types/index.ts` (`LlmRuntimeContextTelemetry`, `LlmContextWindowSource`, `LlmConsumptionMeasurementSource`, `context_telemetry` on `LlmProviderStatusSnapshot`)
  - `frontend/src/lib/api.ts` (`normalizeLlmRuntimeContextTelemetry`, fail-closed invariant checks in `normalizeLlmProviderStatusSnapshot`)
  - `frontend/src/features/ai-foundation/llm-foundation-status-panel.tsx` (Context Telemetry grid & honest unavailable/not-verified states)
  - `frontend/src/__tests__/day92-context-telemetry-ui.test.tsx` *(new)*
- **Inspection & Verification Commands:**
  ```powershell
  Set-Location frontend; npx tsc --noEmit; npm run lint; npm test -- --runInBand src/__tests__/day92-context-telemetry-ui.test.tsx src/__tests__/day89-91-central-integration-contracts.test.ts src/__tests__/day85-provider-status-readiness.test.tsx src/__tests__/day82-ai-dashboard-runtime-status.test.tsx
  ```
- **Acceptance Criteria:** Displays configured, declared, requested, and effective allowed context with `context_window_source`; clearly labels `Consumption: Not Verified`; separates estimated heuristic tokens from provider-reported usage; displays honest unavailable/not-reported states when omitted; rejects `context_consumption_verified: true`, invalid bounds (`effective > min`), and `unmeasured` with non-null measured tokens fail-closed.
- **Risks & Mitigation:** Preserve backward compatibility with legacy status fixtures omitting `context_telemetry` so existing Day 79–91 tests stay 100% green.
- **Daily Git Commands:**
  ```powershell
  git status --short; git diff --check; git diff --stat
  git add -f -- frontend/src/lib/api.ts
  git add -- frontend/src/types/index.ts frontend/src/features/ai-foundation/llm-foundation-status-panel.tsx frontend/src/__tests__/day92-context-telemetry-ui.test.tsx docs/development/plans/week-14/Shreyash_Week14_Daily_Implementation_Plan.md
  git commit -m "feat: implement AutoSOC Day 92 frontend work"
  git push -u origin feature/shreyash/day92-95
  ```

---

### Day 93 — RAG Context-Budget & Truncation UI `[COMPLETED]`
- **Task Classification:** `ORIGINAL` (Phase 4 RAG context boundaries) + `PROPOSED` (context-budget & truncation UX)
- **Objective:** Normalize and display backend-supplied RAG context-budget metadata (`RAGContextBudgetMetadata` / `context_budget`, `retrieval_truncated`, `context_truncated`, `total_context_chars`) in [`RagContextPanel`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/features/ai-foundation/rag-context-panel.tsx) and [`api.ts`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/lib/api.ts) with an explicit truncation warning, distinct estimated vs measured token presentation, accurate chunk/evidence counts, and safe handling of missing/malformed/legacy fields.
- **Backend Dependency / Contract:** Mounted `POST /api/v1/knowledge/retrieve` (`RAGRetrievalResult`) + provisional unmounted `POST /api/v1/llm/context` (`LLMRagContextBundle` with optional `context_budget: RAGContextBudgetMetadata`, `retrieval_truncated`, `context_truncated`, `total_context_chars`).
- **Expected Files & Deliverables:**
  - `frontend/src/types/index.ts` (`RagContextBudgetMetadata`, optional `context_budget`, `retrieval_truncated`, `context_truncated`, `total_context_chars` on `RagRetrievalResultRecord` & `LlmRagContextBundle`)
  - `frontend/src/lib/api.ts` (`normalizeRagContextBudgetMetadata`, preserved budget metadata in `normalizeRagRetrievalResult` and `buildLlmRagContextBundleFromRetrieval`)
  - `frontend/src/features/ai-foundation/rag-context-panel.tsx` (Truncation warning banner, Context Budget summary separating estimated vs measured counts, retained/truncated/dropped counts, safe narrow-viewport wrapping)
  - `frontend/src/__tests__/day93-rag-context-budget-truncation-ui.test.tsx` *(new)*
- **Inspection & Verification Commands:**
  ```powershell
  Set-Location frontend; npx tsc --noEmit; npm run lint; npm test -- --runInBand src/__tests__/day93-rag-context-budget-truncation-ui.test.tsx src/__tests__/day87-rag-retrieval-hardening.test.tsx src/__tests__/day89-91-central-integration-contracts.test.ts src/__tests__/day80-structured-output-rag-ui.test.tsx
  ```
- **Acceptance Criteria:** Explicit warning whenever `context_truncated` or `retrieval_truncated` is true; estimated heuristic tokens clearly marked as estimates (`Consumption: Not Verified`) while `actual_tokenizer_count: null` shows `"Not measured"`; retained/eligible/truncated/dropped counts rendered accurately without implying all retrieved evidence reached the model; untrusted excerpts stay isolated and escaped; malformed `context_budget` or `context_consumption_verified: true` fails closed safely; zero horizontal overflow on long text.
- **Risks & Mitigation:** Handle both current `develop` payloads (no `context_budget` field) and DJ's Day 93 `RAGContextBudgetMetadata` payloads seamlessly.
- **Daily Git Commands:**
  ```powershell
  git status --short; git diff --check; git diff --stat
  git add -f -- frontend/src/lib/api.ts
  git add -- frontend/src/types/index.ts frontend/src/features/ai-foundation/rag-context-panel.tsx frontend/src/__tests__/day93-rag-context-budget-truncation-ui.test.tsx docs/development/plans/week-14/Shreyash_Week14_Daily_Implementation_Plan.md
  git commit -m "feat: implement AutoSOC Day 93 frontend work"
  git push
  ```

---

### Day 94 — Citation Alias & Structured-Output UI Readiness `[COMPLETED]`
- **Task Classification:** `CARRY-FORWARD` (`RISK-P4-01` experimental alias safety) + `ORIGINAL` (Phase 4 structured-output validation UX)
- **Objective:** Harden [`LlmStructuredOutputPanel`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/features/ai-foundation/llm-structured-output-panel.tsx) and [`api.ts`](file:///c:/Users/ACER/Downloads/AutoSoc/frontend/src/lib/api.ts) to enforce `action_authorization_granted = false`, surface `context_truncated` / `retrieval_truncated` warnings on structured outputs, display canonical backend-validated citations vs unverified model claims, treat unresolved alias tokens (`[E1]`, `[E99]`) strictly as rejected/unverified (never converting client-side), highlight backend citation rejection issue codes (`unknown_or_fabricated_alias`, `duplicate_alias_citation`, `cross_tenant_alias_rejected`, `invalid_mitre_technique_syntax`), and cover all 9 structured-output UI states cleanly.
- **Backend Dependency / Contract:** Provisional unmounted `POST /api/v1/llm/generate-structured` (`StructuredGenerationResult` with `validated_output`, `action_authorization_granted=False`, `validation_errors`, optional `context_truncated`, `retrieval_truncated`, `context_budget`); experimental server-side `backend/app/llm/citation_alias.py` (`EXPERIMENTAL_CITATION_ALIAS_ENABLED = False`).
- **Expected Files & Deliverables:**
  - `frontend/src/types/index.ts` (`action_authorization_granted: false`, `context_truncated`, `retrieval_truncated`, `context_budget` on `LlmStructuredGenerationResult`)
  - `frontend/src/lib/api.ts` (fail-closed `action_authorization_granted: false` clamp, `context_truncated`/`retrieval_truncated`/`context_budget` normalization, `isUnresolvedCitationAliasToken` helper)
  - `frontend/src/features/ai-foundation/llm-structured-output-panel.tsx` (`Action Authorization: Denied (Advisory Only)` badge, canonical vs unresolved-alias vs unverified citation classification across `evidence_refs` & `mitre_references`, citation-rejection diagnostic callout, truncation warning banner, missing-evidence handling)
  - `frontend/src/__tests__/day94-citation-alias-structured-output-ui.test.tsx` *(new)*
- **Inspection & Verification Commands:**
  ```powershell
  Set-Location frontend; npx tsc --noEmit; npm run lint; npm test -- --runInBand src/__tests__/day94-citation-alias-structured-output-ui.test.tsx src/__tests__/day90-llm-controlled-state-cancellation.test.tsx src/__tests__/day86-structured-output-presentation.test.tsx src/__tests__/day83-ai-trust-validation-states.test.tsx src/__tests__/day89-91-central-integration-contracts.test.ts
  ```
- **Acceptance Criteria:** Unresolved `[E1]`/`[E99]` tokens NEVER convert into trusted citations; backend citation rejections display clearly as rejected; missing citation references handled without crashes; `semantically_verified` stays `false` and `action_authorization_granted` stays `false`; all 9 structured-output states (validated, schema-invalid, security-rejected, missing evidence, timeout, unavailable, cancelled, unsupported 404, disabled) verified.
- **Daily Git Commands:**
  ```powershell
  git status --short; git diff --check; git diff --stat
  git add -f -- frontend/src/lib/api.ts
  git add -- frontend/src/types/index.ts frontend/src/features/ai-foundation/llm-structured-output-panel.tsx frontend/src/__tests__/day94-citation-alias-structured-output-ui.test.tsx docs/development/plans/week-14/Shreyash_Week14_Daily_Implementation_Plan.md
  git commit -m "feat: implement AutoSOC Day 94 frontend work"
  git push
  ```

---

### Day 95 — Full Frontend Regression, Production Build & Live Browser QA `[COMPLETED_WITH_DOCUMENTED_LIMITATIONS]`
- **Task Classification:** `ORIGINAL` (Phase 4 Week 14 verification) + `CARRY-FORWARD` (reproducing & extending `74/74` suites / `614/614` tests baseline)
- **Objective:** Run full TypeScript, ESLint, uncached Jest (`--runInBand --no-cache`), Next.js production build, live + explicitly separated simulated Microsoft Edge CDP browser verification across `360×800`, `768×1024`, and `1366×768` viewports against real FastAPI `:8000` and built Next.js `:3000`, verify zero console/page errors, zero horizontal overflow, zero Web Storage secrets, zero spoofed headers, zero direct `:11434`/`:6333` browser calls, and publish [`Day92-95_Shreyash_Frontend_Implementation_Report.md`](file:///c:/Users/ACER/Downloads/AutoSoc/docs/security/integration/Day92-95_Shreyash_Frontend_Implementation_Report.md).
- **Verification Commands:**
  ```powershell
  Set-Location frontend; npx tsc --noEmit; npm run lint; npm test -- --runInBand --no-cache; npm run build
  ```
- **Expected Files & Deliverables:**
  - `docs/development/plans/week-14/Shreyash_Week14_Daily_Implementation_Plan.md` *(updated with completion logs)*
  - `docs/security/integration/Day92-95_Shreyash_Frontend_Implementation_Report.md` *(new)*
- **Daily Git Commands:**
  ```powershell
  git status --short; git diff --check; git diff --stat
  git add -- docs/development/plans/week-14/Shreyash_Week14_Daily_Implementation_Plan.md docs/security/integration/Day92-95_Shreyash_Frontend_Implementation_Report.md
  git commit -m "feat: implement AutoSOC Day 95 frontend work"
  git push
  ```

---

## 3. Advisory Plan for Days 96–98 *(PLANNING ONLY — DO NOT IMPLEMENT NOW)*

- **Day 96 (`PROPOSED` / `ADVISORY ONLY` — Controlled Staging Activation UI Verification):** Following explicit Project Owner authorization to mount `POST /api/v1/llm/context` and `POST /api/v1/llm/generate-structured` in staging with a completion-capable Ollama model, verify live enabled-mode context telemetry, real truncation banners, and rate-limit (`429 Retry-After`) handling without browser fetch interception.
- **Day 97 (`PROPOSED` / `ADVISORY ONLY` — Read-Only Cross-Route Alert/Incident to AI Foundation Context Handoff):** Add sanitized, read-only query-parameter handoff of alert/incident IDs and allowlisted evidence references into `/ai-foundation` while keeping zero raw payloads in URLs and zero autonomous remediation controls.
- **Day 98 (`ORIGINAL` / `ADVISORY ONLY` — Week 14 Central Cross-Layer Integration & Phase 4 Readiness QA):** Coordinate full-stack regression across DJ's Week 14 backend changes, Pranjal's Week 14 security/grounding suite, and Shreyash's frontend/browser QA prior to Week 15 planning.

---

## 4. Daily Completion & Verification Log *(Updated Daily)*

### Day 92 Completion Record (`[COMPLETED]`)
- **Completed:** Added `LlmRuntimeContextTelemetry`, `LlmContextWindowSource`, and `LlmConsumptionMeasurementSource` in `frontend/src/types/index.ts`; implemented fail-closed `normalizeLlmRuntimeContextTelemetry` in `frontend/src/lib/api.ts`; rendered Context Window Telemetry panel in `LlmFoundationStatusPanel` distinguishing configured/declared/requested/effective bounds, `context_window_source`, `Consumption: Not Verified`, and estimated vs provider-reported consumption; added `day92-context-telemetry-ui.test.tsx`.
- **Verification (`task-3909`):** `npx tsc --noEmit` Exit `0` (`STATIC`), `npm run lint` Exit `0` (`STATIC`), focused 5 provider/contract Jest suites **`5/5` passed (`17/17` tests, `16.188 s`, `MOCKED`)**.
- **Git:** `d72040e` committed on `feature/shreyash/day92-95` (`feat: implement AutoSOC Day 92 frontend work`) and pushed via `git push -u origin feature/shreyash/day92-95`.

### Day 93 Completion Record (`[COMPLETED]`)
- **Completed:** Added `RagContextBudgetMetadata` and `RagTokenizerCountSource` in `frontend/src/types/index.ts`; implemented fail-closed `normalizeRagContextBudgetMetadata` and truncation/budget propagation across `normalizeRagRetrievalResult` & `buildLlmRagContextBundleFromRetrieval` in `frontend/src/lib/api.ts`; added explicit `Context Truncated — Partial Evidence Only` alert and `Context Budget Accounting (Application Metadata)` region in `RagContextPanel`; added `day93-rag-context-budget-truncation-ui.test.tsx`.
- **Verification (`task-3933`):** `npx tsc --noEmit` Exit `0` (`STATIC`), `npm run lint` Exit `0` (`STATIC`), focused 4 RAG/contract Jest suites **`4/4` passed (`16/16` tests, `16.74 s`, `MOCKED`)**.
- **Git:** `25200a3` committed on `feature/shreyash/day92-95` (`feat: implement AutoSOC Day 93 frontend work`) and pushed via `git push`.

### Day 94 Completion Record (`[COMPLETED]`)
- **Completed:** Added `LlmCitationClassification`, `action_authorization_granted?: false`, `context_truncated`, `retrieval_truncated`, and `context_budget` to `LlmStructuredGenerationResult` in `frontend/src/types/index.ts`; implemented `isUnresolvedCitationAliasToken`, `classifyModelEvidenceCitation`, `isCitationRejectionIssueType`, and fail-closed `action_authorization_granted=false` clamping in `frontend/src/lib/api.ts`; updated `LlmStructuredOutputPanel` with `Action Authorization: Denied (Advisory Only)` badge, `Partial Evidence Warning — Context Truncated Before Generation`, `Security / Semantic Gate Rejection` + `Rejected Citation` diagnostics, and canonical vs unresolved-alias vs unverified citation classification across `evidence_refs` and `mitre_references`; added `day94-citation-alias-structured-output-ui.test.tsx`.
- **Verification (`task-3962`):** `npx tsc --noEmit` Exit `0` (`STATIC`), `npm run lint` Exit `0` (`STATIC`), focused 5 structured/contract Jest suites **`5/5` passed (`18/18` tests, `17.769 s`, `MOCKED`)**.
- **Git:** `f1a5fa9` committed on `feature/shreyash/day92-95` (`feat: implement AutoSOC Day 94 frontend work`) and pushed via `git push`.

### Day 95 Completion Record (`[COMPLETED_WITH_DOCUMENTED_LIMITATIONS]`)
- **Completed:** Executed full Day 95 frontend static, uncached Jest, Next.js production build, and headless Microsoft Edge CDP live + simulated browser QA; published [`Day92-95_Shreyash_Frontend_Implementation_Report.md`](file:///c:/Users/ACER/Downloads/AutoSoc/docs/security/integration/Day92-95_Shreyash_Frontend_Implementation_Report.md) with all 17 required sections, strict `LIVE`/`MOCKED`/`FIXTURE`/`STATIC`/`BLOCKED` evidence classification, and advisory-only Days 96–98 recommendations.
- **Verification:**
  - `task-3974`: `npx tsc --noEmit` Exit `0` (`STATIC`), `npm run lint` Exit `0` (`STATIC`), `npm test -- --runInBand --no-cache` **`77/77` suites / `624/624` tests passed** (`0` failed, `0` skipped, `181.557 s`, `MOCKED`; `+3` suites / `+10` tests over `74/74` / `614/614` Day 89–91 baseline), `npm run build` Exit `0` (`19/19` static routes, `STATIC`).
  - `task-4012`: Headless Microsoft Edge CDP (`HARNESS_EXIT=0`, `54 s`, `0` console errors, `0` page errors, `0` horizontal/badge overflow across `360×800`, `768×1024`, and `1366×768`, `0` direct browser calls to `:11434` or `:6333`, `0` Web Storage/cookie secrets, `0` spoofed headers, clean `tenant-alpha` → `tenant-beta` switch, live `Context Window Telemetry` + `404` + `503`, plus explicitly separated simulated telemetry/truncation/alias-rejection/cancellation flows, and clean `:3000`/`:8000`/`:9222` teardown).
  - Local Ollama host check: `INSTALLED_BUT_UNAVAILABLE` (`0.40.21` CLI present, daemon stopped / `http://127.0.0.1:11434/api/tags` unreachable; zero models pulled).
- **Git:** Committed on `feature/shreyash/day92-95` (`feat: implement AutoSOC Day 95 frontend work`) and pushed via `git push`.
