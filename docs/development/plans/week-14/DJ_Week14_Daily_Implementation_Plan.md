# AutoSOC — Week 14 Daily Implementation Plan (DJ: Phase 4 AI / LLM Foundation)

- **Owner:** DJ *(Backend Architecture, LLM Provider Abstraction, Runtime Telemetry, RAG Context Boundary, Integration & DevOps)*
- **Phase / Roadmap Position:** Phase 4 — AI / LLM Foundation (`Week 14`, `Days 92–98` within the immutable 36-week / 11-phase AutoSOC roadmap)
- **Active Execution Batch:** Days 92–95 (`feature/dj/day92-95`)
- **Advisory Planning Batch:** Days 96–98 (`ADVISORY ONLY` — must NOT be implemented during Days 92–95)
- **Verified Starting Baseline:** `develop` / `origin/develop` @ `f8f5c56` (`merge: integrate Day 89-91 into develop`, incorporating `origin/integration/day89-91 @ 70778a8` cleanly with zero uncommitted leftovers)
- **Task Classifications:**
  - `ORIGINAL` — Phase 4 roadmap continuation tasks (end-to-end readiness, provider reliability, bounded context & prompt contracts, Phase 1–4 regression protection).
  - `CARRY-FORWARD` — Open findings and approval gates carried forward from Days 89–91 closeout (`RISK-P4-03`, `RISK-P4-01`, `ENV-89-01`, `GOV-89-01`, `SCH-71-01`).
  - `PROPOSED` — Newly scoped engineering design/remediation tasks within Phase 4 for `RISK-P4-03` (bounded rendered RAG context & prompt/output reservation), telemetry honesty hardening, and `RISK-P4-01` experimental citation alias evaluation.
- **Governance & Exclusions:**
  - Zero OpenAI integration.
  - Zero Phase 5 multi-agent orchestration (`LangGraph`), zero Phase 6 explainability (`SHAP`), zero Neo4j or SOAR/automated containment.
  - Zero SQL migrations or DDL changes (`13` untouched files `001`–`012` + `014`).
  - Zero unauthorized mounting of provisional routes (`44` OpenAPI paths preserved; `POST /api/v1/llm/context` & `POST /api/v1/llm/generate-structured` remain `HTTP 404`).
  - Preserve disabled defaults (`LLM_ENABLED=False`, `KNOWLEDGE_RAG_ENABLED=False`, `TI_*=False`, `SIGMA_DETECTION_ENABLED=False`, `KNOWLEDGE_EMBEDDING_DIMENSION=384`, unmodified `DEFAULT_KNOWLEDGE_DOMAIN_MIN_SCORES`).
  - Never edit `ChangeLog.md`, `Decisions.md`, `Flow.md`, `develop`, `main`, or sibling developer branches/plans.

---

## 1. Week 14 Master Schedule (`Days 92–98`)

| Day | Title & Execution Scope | Classification | Target Branch & Commit Discipline | Status |
|---|---|---|---|---|
| **Day 92** | Context-Budget Investigation, Measurement & Design (`RISK-P4-03`) | `CARRY-FORWARD` + `PROPOSED` | `feature/dj/day92-95` — Daily commit `feat: implement AutoSOC Day 92 backend work` (`a9f952a`) | `COMPLETED` |
| **Day 93** | Bounded Rendered RAG Context Enforcement | `PROPOSED` + `ORIGINAL` | `feature/dj/day92-95` — Daily commit `feat: implement AutoSOC Day 93 backend work` (`a176db7`) | `COMPLETED` |
| **Day 94** | Runtime Telemetry Honesty, Provider Resilience & Citation Alias Experiment (`RISK-P4-01`) | `PROPOSED` + `CARRY-FORWARD` | `feature/dj/day92-95` — Daily commit `feat: implement AutoSOC Day 94 backend work` (`e5fed30`) | `COMPLETED` |
| **Day 95** | Full Phase 1–4 Backend Regression, Infra/Ollama Audit & Days 92–95 Closeout | `ORIGINAL` + `CARRY-FORWARD` | `feature/dj/day92-95` — Daily commit `feat: implement AutoSOC Day 95 backend work` | `COMPLETED` |
| **Day 96** | Cross-Layer Central Reconciliation & API Consumer Alignment | `PROPOSED` *(Advisory Only)* | Separate authorized window — **DO NOT IMPLEMENT** | `ADVISORY_ONLY` |
| **Day 97** | Experimental Citation Alias Security Audit & PO Gate Preparation (`GATE-P4-01`) | `PROPOSED` + `CARRY-FORWARD` *(Advisory Only)* | Separate authorized window — **DO NOT IMPLEMENT** | `ADVISORY_ONLY` |
| **Day 98** | Week 14 Closeout & Phase 4 Readiness Review | `ORIGINAL` *(Advisory Only)* | Separate authorized window — **DO NOT IMPLEMENT** | `ADVISORY_ONLY` |

---

## 2. Carry-Forward Dependencies & Risk Baseline (From `Day89-91`)

| ID | Origin | Summary & Impact on Days 92–95 | Handling Strategy |
|---|---|---|---|
| **`RISK-P4-03`** | Days 89–91 Evaluation | `LLMRagContextBundle.build_untrusted_context_block()` JSON provenance wrapper expands raw chunk text `2.52×–3.46×` (8,000 raw chars -> ~18k–20k rendered chars), risking CPU timeouts (`90s`) or silent overflow inside `num_ctx=4096`. | Measure all 9 budget dimensions first (Day 92), then enforce bounded rendered-block limits + overhead/output reservation without losing evidence attribution or breaking DTOs (Day 93). |
| **`RISK-P4-01`** | Days 89–91 Live Eval | Small local quantized completion models (`3.2B` / `1.2B`) often omit long `rag:<source>:<doc>:<chunk>` IDs on positive triage, causing safe fail-closed `semantic_validation_failed`. | Build an isolated, non-default experimental server-side `[E1]`/`[E2]` citation alias mapper & validator and benchmark live vs canonical recall (Day 94) without weakening fail-closed gates. |
| **`ENV-89-01`** | Integration Host Diff | Integration host Ollama `0.40.22` currently holds `all-minilm:latest` (`384d`), `nomic-embed-text:latest` (`768d`), and `llama3.2:1b` (`1.2B`), whereas `llama3.2:latest` (`3.2B`) is absent. | Never pull models without approval; run live tests against installed `llama3.2:1b` & `all-minilm:latest` while recording any absent-model skips honestly as `BLOCKED`. |
| **`GOV-89-01` / `GATE-P4-01`** | Governance Gate | `POST /api/v1/llm/context` and `POST /api/v1/llm/generate-structured` remain unmounted (`HTTP 404`) pending explicit Project Owner sign-off. | Keep routes unmounted; verify all contracts on `build_unmounted_provisional_llm_router()` and service boundaries. |
| **`SCH-71-01`** | Phase 3 DB Proposal | Migration `013` / native SQL tenant DDL remains approval-gated (`13` files `001`–`012` + `014` preserved). | Zero SQL/DDL modifications. |

---

## 3. Detailed Execution Plan — Active Window (`Days 92–95`)

### Day 92 — Context-Budget Investigation, Measurement & Design (`CARRY-FORWARD` + `PROPOSED`)

- **Objective:** Quantify `RISK-P4-03` end-to-end across raw inputs, JSON wrapper rendering, heuristic token estimation, prompt overhead, output reservation, and provider windows BEFORE changing production enforcement logic.
- **Dependencies / Prerequisites:**
  - Verified clean checkout of `feature/dj/day92-95` from `develop @ f8f5c56`.
  - Healthy local Docker stack (`backend/verify.py` 4/4) and live host Ollama (`127.0.0.1:11434/api/tags` + `/api/show`).
- **Modules Audited (Read-Only on Day 92):**
  - `backend/app/llm/rag_boundary.py` (`LLMRagContextBoundary`, `LLMRagContextBundle.build_untrusted_context_block`, `summarize_rag_context_budget`)
  - `backend/app/llm/boundary.py` (`_STATIC_TRUSTED_SYSTEM_INSTRUCTIONS`, `_TASK_INSTRUCTIONS`)
  - `backend/app/llm/schemas.py` (`LLMMessage` 32,768-char cap, `LLMRuntimeContextTelemetry`, `build_llm_runtime_context_telemetry`)
  - `backend/app/llm/service.py` (`LLMRuntimeService.get_status`, `.generate`, `.generate_structured`, `.generate_security_analysis`)
  - `backend/app/llm/ollama_adapter.py` (`OllamaLLMProvider`, `options["num_ctx"]`, `prompt_eval_count`, `eval_count`)
  - `backend/app/api/v1/endpoints/llm.py` (`build_unmounted_provisional_llm_router`)
- **Tasks:**
  1. Run Git preflight, Ollama CLI/API (`/api/tags`, `/api/show`), and `backend/verify.py`.
  2. Write reproducible Day 92 measurement test suite `backend/tests/test_day92_context_budget_investigation.py` + reproducible memo `docs/security/evaluation/Day92_RAG_Context_Budget_Analysis.md` measuring separately:
     - Raw retrieved characters & UTF-8 bytes
     - Rendered untrusted block characters & UTF-8 bytes (`wrapper_expansion_ratio`)
     - Heuristic estimated tokens (never equated to exact tokenizer tokens)
     - Actual tokenizer count availability (`None` pre-inference for Ollama; post-inference `prompt_eval_count` only when emitted)
     - System + user prompt framing overhead (chars/bytes/estimated tokens)
     - Reserved output budget (`max_tokens`)
     - Configured provider context window (`LLM_OLLAMA_NUM_CTX` / `num_ctx`) & declared model context
     - Effective context budget & overflow hazard (showing default `8,000` raw chars exceeding safe `LLMMessage.content` / `num_ctx` budgets)
     - Truncation status & retained evidence identifiers under baseline boundary
  3. Commit and push Day 92 analysis and baseline tests before starting Day 93 implementation.
- **Exact Commands (PowerShell):**
  ```powershell
  Set-Location backend
  ..\.venv\Scripts\python.exe verify.py
  ..\.venv\Scripts\python.exe -m compileall -q app main.py tests
  ..\.venv\Scripts\python.exe -m pytest tests/test_day92_context_budget_investigation.py -v -s --tb=short
  git status --short
  git diff --check
  git add docs/development/plans/week-14/DJ_Week14_Daily_Implementation_Plan.md docs/security/evaluation/Day92_RAG_Context_Budget_Analysis.md backend/tests/test_day92_context_budget_investigation.py
  git commit -m "feat: implement AutoSOC Day 92 backend work"
  git push -u origin feature/dj/day92-95
  ```
- **Deliverables & Acceptance Criteria:**
  - Week 14 plan covering Days 92–98 committed cleanly.
  - Reproducible measurements across all 9 metrics pass (`FIXTURE` + `LIVE` Ollama metadata), clearly separating char estimates from tokenizer counts.
  - Zero production files altered prematurely on Day 92.

---

### Day 93 — Bounded Rendered RAG Context Enforcement (`PROPOSED` + `ORIGINAL`)

- **Objective:** Implement deterministic rendered-context bounding, prompt/output reservation, evidence-attribution retention, and invalid/inconsistent budget rejection inside `LLMRagContextBoundary` while preserving existing defaults, thresholds, and DTO contracts.
- **Dependencies / Prerequisites:** Day 92 measurement baseline (`Day92_RAG_Context_Budget_Analysis.md`).
- **Expected Files:**
  - `backend/app/llm/rag_boundary.py` *(rendered budget calculation & deterministic incremental block truncation)*
  - `backend/app/llm/__init__.py` *(exports)*
  - `backend/tests/test_day93_bounded_rag_context.py` *(new)*
- **Tasks:**
  1. Add optional budget parameters to `LLMRagContextRequest` and `LLMRagContextBoundary` (`max_rendered_context_chars`, `context_window_tokens`, `reserved_output_tokens`, `prompt_overhead_tokens`, `prompt_overhead_chars`, `chars_per_token_estimate`) with strict validation (no `bool`/`float` ints, no `NaN`/`Inf`, no negative sizes, reject inconsistent budgets where `reserved_output_tokens + prompt_overhead_tokens >= context_window_tokens` or explicit rendered ceiling cannot hold minimum envelope + 1 minimal evidence ref).
  2. Do **NOT** replace `LLMRagContextRequest` defaults (`max_context_chars=8000`, `max_context_chunks=5`) or `DEFAULT_KNOWLEDGE_DOMAIN_MIN_SCORES`; keep experimental `2,500–4,000` / `6,000` figures advisory/opt-in while enforcing a hard structural safety ceiling so rendered blocks never exceed safe prompt limits (`LLMMessage.content` `32_768` minus prompt framing).
  3. Enforce incremental rendered-block measurement during chunk assembly so both full block JSON wrapper characters/bytes and retained `text` fit deterministically inside the effective rendered budget; truncate mid-chunk safely at UTF-8 scalar boundaries while keeping `evidence_ref_id`, `chunk_id`, `document_id`, `source_id`, `title`, and `tenant_id` intact.
  4. Never drop eligible retrieved evidence silently: set `context_truncated=True`, populate `context_budget` / truncation counters (`retained_chunk_count`, `truncated_chunk_count`, `dropped_chunk_count`, `rendered_context_chars`, `rendered_context_bytes`, `estimated_rendered_tokens`, `actual_tokenizer_count=None`), and preserve `treat_as_untrusted_prompt_data=True` and tenant isolation (`tenant_id`).
  5. Verify compatibility with `frontend/src/lib/api.ts::normalizeRagRetrievalResult`, Day 89 provisional router, Day 90 tests, and Day 92 investigation metrics.
- **Exact Commands (PowerShell):**
  ```powershell
  Set-Location backend
  ..\.venv\Scripts\python.exe -m compileall -q app main.py tests
  ..\.venv\Scripts\python.exe -m pytest tests/test_day93_bounded_rag_context.py tests/test_day92_context_budget_investigation.py tests/test_day90_context_window_telemetry.py tests/test_day90_context_window_truncation_grounding.py tests/test_day87_rag_boundary_tenant_hardening.py -v --tb=short
  git status --short
  git diff --check
  git add backend/app/llm/rag_boundary.py backend/app/llm/__init__.py backend/tests/test_day93_bounded_rag_context.py
  git commit -m "feat: implement AutoSOC Day 93 backend work"
  git push
  ```
- **Deliverables & Acceptance Criteria:**
  - `len(bundle.build_untrusted_context_block())` never exceeds effective rendered budget (`max_rendered_context_chars` / window budget / prompt envelope cap).
  - Prompt overhead + output reserve are explicitly accounted for and inconsistent budgets fail closed (`INVALID_QUERY` / `ValidationError`).
  - Zero regressions in Day 90 truncation/grounding or Phase 3 strict-tenant retrieval suites.

---

### Day 94 — Runtime Telemetry Honesty, Provider Resilience & Citation Alias Experiment (`PROPOSED` + `CARRY-FORWARD`)

- **Objective:** Harden configured/declared/requested/effective vs estimated/measured consumption telemetry (`context_consumption_verified=False`), verify provider failure/cancellation/redaction/capability paths, propagate RAG truncation metadata to API/service consumers, and evaluate experimental `[E1]`/`[E2]` citation aliasing for `RISK-P4-01`.
- **Dependencies / Prerequisites:** Day 93 bounded RAG context implementation.
- **Expected Files:**
  - `backend/app/llm/schemas.py` *(distinct budget & consumption source metadata keeping `context_consumption_verified=False`)*
  - `backend/app/llm/service.py` & `backend/app/llm/ollama_adapter.py` *(generation/status telemetry separation + optional RAG truncation metadata attachment without breaking existing DTOs)*
  - `backend/app/api/v1/endpoints/llm.py` *(provisional `/generate-structured` / `/context` truncation metadata propagation & optional strict context budget validation while keeping routes unmounted `404`)*
  - `backend/app/llm/citation_alias.py` *(experimental, opt-in, non-default `[E1]`/`[E2]` server-side resolver for `RISK-P4-01`)*
  - `backend/app/llm/__init__.py`
  - `backend/tests/test_day94_runtime_telemetry_and_alias_experiment.py` *(new)*
- **Tasks:**
  1. Audit and extend `LLMRuntimeContextTelemetry` / `LLMGenerationResponse.metadata` so every layer explicitly distinguishes:
     - `configured_num_ctx_tokens`
     - `declared_model_context_tokens`
     - `requested_context_tokens`
     - `effective_context_window_tokens`
     - `estimated_prompt_tokens` / `estimated_context_tokens` (`consumption_measurement_source="estimated_char_heuristic"` | `"provider_reported_usage"` | `"unmeasured"`)
     - `actual_prompt_tokens` / `actual_completion_tokens` (populated post-inference ONLY when provider reports `prompt_eval_count`/`eval_count`)
     - `context_consumption_verified=False` invariant strictly preserved unless an independent reliable verification oracle exists.
  2. Verify provider resilience: `asyncio.CancelledError` propagation, provider timeouts (`504`/`TIMEOUT`), sanitized error messages, secret redaction (`scrub_llm_error_message`), unsupported capability rejection, and embedding-only model rejection (`all-minilm:latest`, `nomic-embed-text:latest` -> `UNSUPPORTED_CAPABILITY`, zero `/api/chat` traffic).
  3. Propagate bounded RAG truncation flags/summary cleanly across `LLMRuntimeService.generate_security_analysis` and unmounted provisional `/api/v1/llm/context` & `/api/v1/llm/generate-structured` metadata without altering active `LLM_ENABLED=False` defaults or `44` OpenAPI paths.
  4. Implement & benchmark opt-in `citation_alias.py` (`build_citation_alias_map`, `resolve_citation_aliases_in_output`) in `test_day94_runtime_telemetry_and_alias_experiment.py`:
     - Map canonical `rag:...` IDs deterministically to `[E1]`, `[E2]`, ...
     - Verify unknown (`[E99]`), duplicate (`["[E1]", "[E1]"]`), fabricated, and cross-tenant aliases fail closed
     - Preserve canonical `rag:...` IDs in resolved final output passed into `validate_untrusted_llm_output_security`
     - Benchmark canonical vs `[E1]`/`[E2]` recall live on `llama3.2:1b` (`LIVE`) and document whether promoting to default is justified (do NOT change production defaults).
- **Exact Commands (PowerShell):**
  ```powershell
  Set-Location backend
  ..\.venv\Scripts\python.exe -m compileall -q app main.py tests
  ..\.venv\Scripts\python.exe -m pytest tests/test_day94_runtime_telemetry_and_alias_experiment.py tests/test_day89_llm_endpoint_readiness.py tests/test_day85_provider_readiness_hardening.py tests/test_day89_91_central_integration.py -v -s --tb=short
  git status --short
  git diff --check
  git add backend/app/llm/schemas.py backend/app/llm/service.py backend/app/llm/ollama_adapter.py backend/app/llm/citation_alias.py backend/app/llm/__init__.py backend/app/api/v1/endpoints/llm.py backend/tests/test_day94_runtime_telemetry_and_alias_experiment.py
  git commit -m "feat: implement AutoSOC Day 94 backend work"
  git push
  ```
- **Deliverables & Acceptance Criteria:**
  - `context_consumption_verified=False` holds across all status and runtime payloads.
  - All timeout, cancellation, secret-scrubbing, capability-rejection, and truncation-propagation checks pass.
  - Citation alias experiment produces reproducible `LIVE` + `FIXTURE` numbers without weakening fail-closed validation or changing production defaults.

---

### Day 95 — Full Regression, Infrastructure Verification & Days 92–95 Closeout (`ORIGINAL` + `CARRY-FORWARD`)

- **Objective:** Run complete Phase 1–4 backend regression, `compileall`, `verify.py`, Ollama/Qdrant compatibility probes, static governance checks, and publish `docs/security/integration/Day92-95_DJ_Implementation_Report.md`.
- **Dependencies / Prerequisites:** Days 92–94 committed cleanly on `feature/dj/day92-95`.
- **Expected Deliverables:**
  - Updated `docs/development/plans/week-14/DJ_Week14_Daily_Implementation_Plan.md` *(completion statuses, commits, metrics)*
  - `docs/security/integration/Day92-95_DJ_Implementation_Report.md`
- **Exact Commands (PowerShell):**
  ```powershell
  Set-Location backend
  ..\.venv\Scripts\python.exe -m compileall -q app main.py tests
  ..\.venv\Scripts\python.exe verify.py
  ollama --version
  ollama list
  Invoke-RestMethod -Uri "http://127.0.0.1:11434/api/tags" -Method Get
  Invoke-RestMethod -Uri "http://127.0.0.1:6333/collections" -Method Get
  ..\.venv\Scripts\python.exe -m pytest tests/test_day92_context_budget_investigation.py tests/test_day93_bounded_rag_context.py tests/test_day94_runtime_telemetry_and_alias_experiment.py -v --tb=short
  ..\.venv\Scripts\python.exe -m pytest tests/ -q --tb=short
  git status --short
  git diff --check
  git add docs/development/plans/week-14/DJ_Week14_Daily_Implementation_Plan.md docs/security/integration/Day92-95_DJ_Implementation_Report.md
  git commit -m "feat: implement AutoSOC Day 95 backend work"
  git push
  ```
- **Acceptance Criteria:**
  - Zero regressions introduced across Phase 1–4 (`tests/`), `compileall` Exit `0`, `verify.py` Exit `0`, clean Qdrant collections `[]`.
  - All 15 required sections in `Day92-95_DJ_Implementation_Report.md` backed by observed `LIVE`/`MOCKED`/`FIXTURE`/`STATIC`/`BLOCKED` evidence.
  - All four daily commits (`Day 92`, `Day 93`, `Day 94`, `Day 95`) committed and pushed to `origin/feature/dj/day92-95`.

---

## 4. Advisory Plan — Subsequent Week 14 Days (`Days 96–98`) `[ADVISORY ONLY — DO NOT IMPLEMENT]`

> **Governance Lock:** Days 96–98 below remain strictly advisory and MUST NOT be implemented during the Days 92–95 execution window.

### Day 96 — Cross-Layer Contract Alignment & Central Integration Prep `[PROPOSED — ADVISORY ONLY]`
- **Objective:** Coordinate DJ's new rendered-context budget metadata and telemetry distinctions with Shreyash (`frontend/src/lib/api.ts`, AI Foundation panels) and Pranjal (security/grounding evaluation) ahead of Week 14 central integration.
- **Prerequisites:** Days 92–95 accepted baseline; frontend DTO parity review.
- **Verification Scope:** Cross-layer DTO tests, unmounted provisional router schema parity, zero client-side Ollama calls.

### Day 97 — Citation Alias Promotion Review & Project Owner Gate Readiness `[PROPOSED + CARRY-FORWARD — ADVISORY ONLY]`
- **Objective:** Present `RISK-P4-01` experimental citation alias findings, `RISK-P4-03` default threshold tuning recommendations, and `GATE-P4-01` (mounting `/api/v1/llm/context` and `/api/v1/llm/generate-structured`) to Project Owner for formal approval or deferral.
- **Prerequisites:** Day 94–95 experimental data and central security evaluation sign-off from Pranjal.

### Day 98 — Week 14 Central Integration & Phase 4 Gate Closeout `[ORIGINAL — ADVISORY ONLY]`
- **Objective:** Execute full central integration across backend, cybersecurity, and frontend feature branches; verify live full-stack Chrome CDP, Docker, Ollama, and Phase 1–4 regression ahead of Phase 4 transition/Week 15 planning without starting Phase 5 work.
- **Prerequisites:** Completed feature branches from DJ, Pranjal, and Shreyash.

---

## 5. Week 14 Execution Ledger & Daily Commit Tracking

| Day | Status | Primary Deliverables | Commit Hash | Push Status | Notes / Carry-Forward |
|---|---|---|---|---|---|
| **Day 92** | `COMPLETED` | `DJ_Week14_Daily_Implementation_Plan.md`, `Day92_RAG_Context_Budget_Analysis.md`, `test_day92_context_budget_investigation.py` | `a9f952a` | `Pushed` (`origin/feature/dj/day92-95`) | `3/3` baseline + live `llama3.2:1b` probe (`3.997` chars/tok) before code changes |
| **Day 93** | `COMPLETED` | `rag_boundary.py`, `__init__.py`, `test_day93_bounded_rag_context.py`, updated `test_day92_*` | `a176db7` | `Pushed` (`origin/feature/dj/day92-95`) | Enforced rendered block cap, prompt/output reserve, Duck-Type `_resolve_budget`; `33/33` focused PASS |
| **Day 94** | `COMPLETED` | `schemas.py`, `ollama_adapter.py`, `structured_output.py`, `service.py`, `llm.py`, `citation_alias.py`, `test_day94_runtime_telemetry_and_alias_experiment.py` | `e5fed30` | `Pushed` (`origin/feature/dj/day92-95`) | Telemetry measurement-source hardening, `context_truncated` propagation, opt-in alias experiment; `26/26` PASS |
| **Day 95** | `COMPLETED` | `DJ_Week14_Daily_Implementation_Plan.md`, `Day92-95_DJ_Implementation_Report.md`, full `tests/` regression | *(Staged Day 95 commit)* | *(Final Day 95 push pending commit)* | `12/12` Days 92–94 PASS; `1,484` PASS / `1` transient cold-swap timeout (`5/5` standalone PASS) / `4` `llama3.2:latest` BLOCKED skips |
