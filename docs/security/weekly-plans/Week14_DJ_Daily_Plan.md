# AutoSOC — Week 14 DJ Daily Plan (`Days 92–98`)

- **Owner:** DJ *(Backend Architecture, LLM Provider Abstraction, Runtime Telemetry, Staging Configuration, Environment Reliability & DevOps)*
- **Phase / Roadmap Position:** Phase 4 — AI / LLM Foundation (`Week 14`, `Days 92–98` within the immutable 36-week / 11-phase AutoSOC roadmap)
- **Active Execution Branch (`Days 96–98`):** `feature/dj/day96-98` (created cleanly from `develop @ e503a4564a684e519fb51a617e61a999ecdfb2d4`, which integrates Days 92–95 and Phase 4 remediation)
- **Prior Plan Preserved:** `docs/development/plans/week-14/DJ_Week14_Daily_Implementation_Plan.md` (untouched; Days 92–95 summary retained below)
- **Immutable Boundaries:**
  - Zero Phase 5+ implementation (`LangGraph`, `SHAP`, `Neo4j`, autonomous SOAR/containment).
  - Zero OpenAI / LangChain integration.
  - Zero production AI activation or `EXPERIMENTAL_CITATION_ALIAS_ENABLED` activation.
  - Zero SQL migrations or DDL changes (`001–012` and `014` preserved; `SCH-71-01` gated).
  - Zero edits to `ChangeLog.md`, `Decisions.md`, `Flow.md`, `develop`, `main`, or sibling developer plans/branches.
  - Staging AI activation authorized strictly on isolated staging environments only.

---

## 1. Preserved Days 92–95 Summary (`CARRY-FORWARD` Baseline)

| Day | Status | Primary Deliverables | Prior Commit / Ref | Carry-Forward Notes |
|---|---|---|---|---|
| **Day 92** | `COMPLETED` | `DJ_Week14_Daily_Implementation_Plan.md`, `Day92_RAG_Context_Budget_Analysis.md`, `test_day92_context_budget_investigation.py` | `a9f952a` *(in `develop @ e503a45`)* | Measured wrapper expansion & `RISK-P4-03` baseline before implementation |
| **Day 93** | `COMPLETED` | `rag_boundary.py`, `__init__.py`, `test_day93_bounded_rag_context.py` | `a176db7` *(in `develop @ e503a45`)* | Bounded rendered RAG char/byte caps + prompt/output reserve |
| **Day 94** | `COMPLETED` | `schemas.py`, `ollama_adapter.py`, `structured_output.py`, `service.py`, `llm.py`, `citation_alias.py`, `test_day94_runtime_telemetry_and_alias_experiment.py` | `e5fed30` *(in `develop @ e503a45`)* | Telemetry honesty (`context_consumption_verified=False`), non-default alias experiment (`RISK-P4-01`) |
| **Day 95** | `COMPLETED` | `Day92-95_DJ_Implementation_Report.md`, central integration & Phase 4 remediation (`60a02ed`, `82a9f96`, `985c9d8`, `e503a45`) | `e503a45` (`origin/develop`) | Provisional staging routes (`44` default vs `46` staging), `GAP-D92-02` telemetry hook, `CAL-92-01` calibration (`2.8` staging / `3.5` default) |

---

## 2. Active Window: Days 96–98 Execution Plan

### Day 96 — Backend & Staging Runtime Audit (`ORIGINAL` + `CARRY-FORWARD`)

- **Objective:** Audit provisional route mounting, safe defaults, production guards, `backend/.env.staging.example`, `LLMRagContextBoundary`, `CAL-92-01` estimator decision, pre-inference `assess_prompt_security()` telemetry, and provider-reported token telemetry; add focused verification tests if any audit gap lacks automated coverage.
- **Dependencies & Relevant Files:**
  - `backend/app/core/config.py`
  - `backend/app/api/v1/endpoints/llm.py`
  - `backend/main.py`
  - `backend/app/llm/rag_boundary.py`
  - `backend/app/llm/citation_alias.py`
  - `backend/.env.staging.example`
  - `backend/tests/test_phase4_dj_remediation.py`
  - `backend/tests/test_day96_98_dj_staging_and_resilience.py` *(if justified by uncovered gaps)*
- **Exact Tasks:**
  1. Verify Ollama (`0.40.25`) + installed models (`all-minilm:latest` 384d, `llama3.2:1b`, `nomic-embed-text:latest` 768d) + Docker `verify.py` (`4/4` OK) + host RAM / `OLLAMA_*` env vars.
  2. Audit safe defaults (`Settings(_env_file=None)`) and production guard (`APP_ENV=production` rejects `LLM_PROVISIONAL_ROUTES_ENABLED=True` even alongside staging flags).
  3. Audit `backend/.env.staging.example` via automated parsing (`CORS_ALLOW_ORIGINS` JSON array, zero invalid strict-bool strings, isolated `KAFKA_CONSUMER_GROUP_ID`, zero real secrets/credentials).
  4. Audit `CAL-92-01` evidence and explicitly document keeping default `3.5` vs `2.8` staging override (no blind default change).
  5. Verify `assess_prompt_security()` telemetry emits zero raw prompts/secrets and never weakens post-inference gates.
  6. Verify staging routes mount (`46`) only when authorized staging flags are enabled, while default exposes `44` (`404` on provisional routes).
- **Commands (PowerShell):**
  ```powershell
  Set-Location backend
  ..\.venv\Scripts\python.exe -m compileall -q app main.py tests
  ..\.venv\Scripts\python.exe -m pytest --collect-only -q
  ..\.venv\Scripts\python.exe -m pytest tests/test_phase4_dj_remediation.py -v --tb=short
  ```
- **Deliverables & Acceptance Criteria:**
  - `docs/security/weekly-plans/Week14_DJ_Daily_Plan.md` created and committed.
  - Automated validation of `.env.staging.example`, defaults, production guards, and telemetry redaction passing.
  - Daily commit & push to `origin/feature/dj/day96-98`.

---

### Day 97 — Runtime Resilience & Environment Isolation (`CARRY-FORWARD` + `PROPOSED`)

- **Objective:** Investigate `ENV-35-01` non-destructively (zero deletion of `autosoc_db` / Kafka / Redis / Qdrant data), verify whether Day 35 `duplicate_idempotent` failures stem from hardcoded IDs or concurrent consumers, harden/verify Ollama `std::bad_alloc` HTTP `500` sanitization, temporary PG/Ollama outage recovery, timeout handling, token-usage honesty (`context_consumption_verified=False`), and clean staging teardown.
- **Dependencies & Relevant Files:**
  - `backend/tests/test_day35_week5_verification.py` *(inspect non-destructively; use unique generated IDs only if justified without weakening assertions)*
  - `backend/app/llm/ollama_adapter.py`
  - `backend/app/llm/service.py`
  - `backend/app/api/v1/endpoints/llm.py`
  - `backend/app/core/lifespan.py` / `backend/app/api/health.py`
  - `backend/tests/test_day96_98_dj_staging_and_resilience.py`
- **Exact Tasks:**
  1. Read-only `autosoc_db` check for `day35-*` rows (zero deletes/updates) + inspect `test_day35_week5_verification.py` hardcoded identifiers and live Kafka consumer group behavior.
  2. Test/verify Ollama HTTP `500` carrying `std::bad_alloc` + sensitive marker/memory details -> sanitized `ERROR`/`UNAVAILABLE` response and HTTP `503` (zero stack traces, memory internals, prompts, or secrets leaked).
  3. Test/verify timeout handling (`TimeoutException` -> `TIMEOUT` / `504` or `503` sanitized, no prompt leak) and provider-reported usage (`prompt_eval_count`/`eval_count`) vs estimated usage keeping `context_consumption_verified=False`.
  4. Verify temporary PostgreSQL/Ollama unavailability and recovery in readiness/status paths without terminating unrelated host services.
  5. Confirm ephemeral staging shutdown leaves unrelated Docker/Ollama processes untouched and Qdrant `collections: []`.
- **Commands (PowerShell):**
  ```powershell
  Set-Location backend
  ..\.venv\Scripts\python.exe -m pytest tests/test_day96_98_dj_staging_and_resilience.py -v --tb=short
  ..\.venv\Scripts\python.exe -m pytest tests/test_day35_week5_verification.py -v --tb=short
  ```
- **Deliverables & Acceptance Criteria:**
  - Reproducible `ENV-35-01` root-cause evidence (and non-weakening isolation fix if code-owned).
  - Automated `std::bad_alloc`, timeout, redaction, and outage-recovery verification passing.
  - Daily commit & push to `origin/feature/dj/day96-98`.

---

### Day 98 — Backend Closeout, Regression & Evidence Report (`ORIGINAL`)

- **Objective:** Execute final DJ-owned Phase 4 and cross-phase regression checks, verify governance/migration/import invariants, classify all evidence (`LIVE`, `MOCKED`, `FIXTURE`, `STATIC`, `BLOCKED`), and publish `docs/security/integration/Phase4_DJ_Days96-98_Remediation_Report.md`.
- **Dependencies & Relevant Files:**
  - All DJ-owned Phase 4 tests (`test_phase4_dj_remediation.py`, `test_day92_context_budget_investigation.py`, `test_day93_bounded_rag_context.py`, `test_day94_runtime_telemetry_and_alias_experiment.py`, `test_day96_98_dj_staging_and_resilience.py`, `test_day92_95_central_integration.py`)
  - Cross-phase suites (`test_day34_redis_kafka_runtime.py`, `test_day75_77_env_isolation_and_bridge_closeout.py`)
  - `docs/security/integration/Phase4_DJ_Days96-98_Remediation_Report.md`
- **Commands (PowerShell):**
  ```powershell
  Set-Location backend
  ..\.venv\Scripts\python.exe -m compileall -q app main.py tests
  ..\.venv\Scripts\python.exe -m pytest tests/test_day34_redis_kafka_runtime.py tests/test_day75_77_env_isolation_and_bridge_closeout.py tests/test_phase4_dj_remediation.py tests/test_day92_context_budget_investigation.py tests/test_day93_bounded_rag_context.py tests/test_day94_runtime_telemetry_and_alias_experiment.py tests/test_day96_98_dj_staging_and_resilience.py -v --tb=short
  ```
- **Deliverables & Acceptance Criteria:**
  - Zero changes to migrations `001–012` / `014`, `ChangeLog.md`, `Decisions.md`, `Flow.md`, or prohibited imports.
  - Complete report with exact SHAs, commands, exit codes, skips, failures, and final status (`DJ_REMEDIATION_COMPLETE_WITH_DOCUMENTED_LIMITATIONS` expected while `llama3.2:latest` and `SCH-71-01` remain gated).
  - Daily commit & push to `origin/feature/dj/day96-98`.

---

## 3. Carry-Forward Risks & Blockers

| ID | Description | Status Entering Day 96 |
|---|---|---|
| `CAL-92-01` | `3.5` default chars/tok underestimates JSON-heavy & Devanagari payloads vs `2.8` staging override | Re-evaluate Day 96; keep conservative decision documented |
| `ENV-35-01` | Legacy `test_day35_week5_verification.py` live-Kafka `duplicate_idempotent` failures | Investigate non-destructively Day 97 |
| `RAM-HOST-01` | 8 GB host `std::bad_alloc` when multiple Ollama models load simultaneously (`OLLAMA_MAX_LOADED_MODELS=1` not persisted in user env) | Verify fail-closed handling Day 97 |
| `ENV-89-01` | `llama3.2:latest` absent on Windows host (no unapproved pull) | Record as `BLOCKED` |
| `SCH-71-01` | Native SQL `tenant_id` DDL gated on Project Owner approval | Untouched |
| `DIV-92-01` / `RISK-P4-01` | Experimental citation aliases disabled pending unification & constrained decoding | Keep disabled |

---

## 4. Daily Commit & Execution Ledger

| Day | Status | Deliverables | Commit SHA | Push Status |
|---|---|---|---|---|
| **Day 96** | `COMPLETED` | `Week14_DJ_Daily_Plan.md`, Day 96 staging/defaults/telemetry tests in `test_day96_98_dj_staging_and_resilience.py` (`3/3` + `test_phase4_dj_remediation.py` `4/4`) | `e766933` | `Pushed` (`origin/feature/dj/day96-98`) |
| **Day 97** | `COMPLETED` | `ENV-35-01` verified (`DAY35_SENSOR_ROWS=0`; `3/3` live-Kafka pass with no host consumer), `std::bad_alloc` / timeout / recovery tests (`6/6` pass) | `f088479` | `Pushed` (`origin/feature/dj/day96-98`) |
| **Day 98** | `COMPLETED` | `41/41` closeout regression (`compileall` Exit `0`), governance audit, `Phase4_DJ_Days96-98_Remediation_Report.md` | *(this Day 98 commit)* | *(pushed to `origin/feature/dj/day96-98`)* |

---

## 5. Advisory Next Steps *(Days 99+ — DO NOT IMPLEMENT NOW)*

- Central integration engineer can reconcile `feature/dj/day96-98`, `feature/pranjal/day96-98`, and `feature/shreyash/day96-98` in a dedicated integration window after independent review.
- Persist `OLLAMA_MAX_LOADED_MODELS=1` / `OLLAMA_NUM_PARALLEL=1` on 8 GB dev/staging Windows hosts if dual-model staging runs continue.
- Seek explicit Project Owner sign-off before changing `LLM_CONTEXT_CHARS_PER_TOKEN_ESTIMATE` application default, pulling `llama3.2:latest`, enabling production flags, unifying/enabling citation aliases, or executing `SCH-71-01` DDL.
