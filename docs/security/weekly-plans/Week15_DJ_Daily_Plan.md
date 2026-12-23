# AutoSOC — Week 15 DJ Daily Plan (`Days 99–102`)

- **Owner:** DJ *(Backend Architecture, API Contracts, LLM Runtime, Provider Integration, Infrastructure & Backend Reliability)*
- **Phase / Roadmap Position:** Phase 4 — AI / LLM Foundation (`Week 15`, `Days 99–102` within the immutable 36-week / 11-phase AutoSOC roadmap)
- **Active Feature Branch:** `feature/dj/day99-102` (branched cleanly from `develop` / `origin/develop @ 7809cbac42dbac46562b15fa0926b690c6a055d5`, which integrates Days 96–98 including `065ae76`)
- **Prior Weekly Plans Preserved:** `docs/security/weekly-plans/Week14_DJ_Daily_Plan.md` (untouched; Days 92–98 history preserved)
- **Immutable Boundaries:**
  - Zero Phase 5+ implementation (`LangGraph`, `SHAP`, `Neo4j`, autonomous SOAR/containment).
  - Zero OpenAI integration.
  - Zero production AI activation or `EXPERIMENTAL_CITATION_ALIAS_ENABLED` activation.
  - Zero SQL migrations or DDL changes (`13` untouched SQL files `001–012` + `014`).
  - Zero edits to `ChangeLog.md`, `Decisions.md`, `Flow.md`, `develop`, `main`, or sibling developer plans.
  - Zero unapproved model pulls or Qdrant collection dimension/data changes (existing `autosoc_staging_demo_v1` preserved untouched).

---

## 1. Preserved Prior History Summary (`CARRY-FORWARD` Baseline)

| Window | Status | Key Delivered Baseline | Ref |
|---|---|---|---|
| **Week 14, Days 92–95** | `COMPLETED` | Rendered RAG budget, telemetry honesty (`context_consumption_verified=False`), non-default alias experiment (`RISK-P4-01`), Phase 4 remediation (`44` default vs `46` staging routes, `GAP-D92-02`, `CAL-92-01`) | `e503a45` |
| **Week 14, Days 96–98** | `COMPLETED` | `.env.staging.example` validation, `std::bad_alloc` `500`->`503` sanitization, `ENV-35-01` host-consumer proof (`3/3` pass), central integration (`FE-TIMEOUT-96-01` `65_000 ms`, live staging `BROWSER_E2E_EXIT=0`, `SEC-ECHO-96-01` opened) | `7809cba` |

---

## 2. Active Window: Days 99–102 Detailed Plan

### Day 99 — Central Error Sanitization (`SEC-ECHO-96-01`)

- **Objective:** Inspect every validation and error-serialization path in `backend/app/llm/` and `backend/app/api/v1/endpoints/llm.py`, eliminate raw untrusted reference/identifier/extra-key reflection in API error messages (`validation_errors[].message`), preserve actionable diagnostic categories & indexes, and verify logs do not reintroduce raw values.
- **Dependencies & Relevant Files:**
  - `backend/app/llm/security_evaluation.py` (`cross_tenant_leakage`, `stale_or_revoked_citation`, `untrusted_evidence_promotion`, `invalid_citation_attribution`, `invalid_mitre_technique_syntax`, `unknown_extra_field`, `duplicate_evidence_alias`, `unknown_evidence_alias`)
  - `backend/app/llm/contracts.py` (`validate_llm_analysis_output` `INVALID_IDENTIFIER` message)
  - `backend/app/api/v1/endpoints/llm.py` (scrubbing `validation_errors[].field` alongside `message`)
  - `backend/tests/test_day99_102_dj_week15_reliability.py` *(new)*
- **Commands (PowerShell):**
  ```powershell
  Set-Location backend
  ..\.venv\Scripts\python.exe -m compileall -q app main.py tests
  ..\.venv\Scripts\python.exe -m pytest tests/test_day99_102_dj_week15_reliability.py -k "day99" -v --tb=short
  ```
- **Deliverables & Acceptance Criteria:**
  - Malicious, malformed, Unicode/Bidi, oversized, secret-bearing, and cross-tenant-looking reference tokens are never reflected in `validation_errors[].message`, `field`, or logs.
  - Legitimate validation rejections (`422`, violation codes, field indexes) remain intact.
  - Committed and pushed to `origin/feature/dj/day99-102`.

---

### Day 100 — Runtime & Provider Resilience (`ENV-89-01`, `RAM-HOST-01`)

- **Objective:** Audit live Ollama `0.40.25` inventory (all 4 installed models incl. `llama3.2:latest` now present on disk without pulling!), verify live 384d embedding output compatibility, verify explicit status for missing/incompatible models, verify bounded concurrency (`OLLAMA_MAX_LOADED_MODELS=1`, `OLLAMA_NUM_PARALLEL=1`) on the 8 GB host (`486 MB` free), and verify sanitized errors, timeouts, cold-start handling, and recovery after restart.
- **Dependencies & Relevant Files:**
  - `backend/app/llm/ollama_adapter.py`
  - `backend/app/llm/service.py`
  - `backend/app/knowledge/embeddings.py`
  - `backend/tests/test_day99_102_dj_week15_reliability.py`
- **Commands (PowerShell):**
  ```powershell
  ollama --version
  ollama list
  Invoke-RestMethod http://127.0.0.1:11434/api/tags
  Set-Location backend
  ..\.venv\Scripts\python.exe verify.py
  ..\.venv\Scripts\python.exe -m pytest tests/test_day99_102_dj_week15_reliability.py -k "day100" -v --tb=short
  ```
- **Deliverables & Acceptance Criteria:**
  - `all-minilm:latest` produces live finite 384d vectors; `nomic-embed-text:latest` (768d) rejected cleanly for 384d collections.
  - Missing model -> explicit `MODEL_NOT_FOUND` status/actionable message; embedding-only model for chat -> `UNSUPPORTED_CAPABILITY`; HTTP `500` `std::bad_alloc` -> sanitized `503`; restart recovery verified (`UNAVAILABLE` -> `READY`).
  - Committed and pushed to `origin/feature/dj/day99-102`.

---

### Day 101 — Context & Structured-Generation Reliability (`RISK-P4-03`, `FE-TIMEOUT-96-01`)

- **Objective:** Verify `DEFAULT_LLM_STRUCTURED_TIMEOUT_MS = 65_000` remains aligned with backend `LLM_TIMEOUT_SECONDS = 60.0` while keeping provider-status timeout independent (`DEFAULT_TIMEOUT_MS = 10_000`); verify rendered context budgeting, truncation, oversized inputs, cancellation (`CancelledError`), cold start, timeout, malformed provider output, provider unavailability, and honest `context_consumption_verified=False` telemetry; run live isolated staging verification against `llama3.2:1b` (and `llama3.2:latest` if RAM permits).
- **Dependencies & Relevant Files:**
  - `frontend/src/lib/api.ts` *(read-only verification of `65_000` vs `10_000`)*
  - `backend/app/llm/rag_boundary.py`
  - `backend/app/llm/service.py`
  - `backend/app/llm/schemas.py`
  - `backend/tests/test_day99_102_dj_week15_reliability.py`
- **Commands (PowerShell):**
  ```powershell
  Set-Location backend
  ..\.venv\Scripts\python.exe -m pytest tests/test_day99_102_dj_week15_reliability.py -k "day101" -v -s --tb=short
  ```
- **Deliverables & Acceptance Criteria:**
  - Oversized input, truncation, cancellation, cold-start timeout, malformed output, and unavailable-provider tests all pass fail-closed.
  - Provider-reported usage (`prompt_eval_count`/`eval_count`) stays distinct from estimated char heuristics, with `context_consumption_verified=False`.
  - Experimental citation aliases remain `False`.
  - Committed and pushed to `origin/feature/dj/day99-102`.

---

### Day 102 — Integration Readiness, Regression & Report

- **Objective:** Re-run focused Phase 4 backend suites and applicable Phase 1–3 regression suites (incl. Day 34, Day 35 live-Kafka, Day 75–77, Days 92–98, and Day 99–101), confirm tenant isolation, fail-closed defaults, zero migration/restricted-doc/prohibited-import drift, and publish `docs/security/integration/Phase4_DJ_Days99-102_Report.md`.
- **Commands (PowerShell):**
  ```powershell
  Set-Location backend
  ..\.venv\Scripts\python.exe -m compileall -q app main.py tests
  ..\.venv\Scripts\python.exe -m pytest -q -rs --tb=short ...
  ```
- **Deliverables & Acceptance Criteria:**
  - Exact passed/failed/skipped/blocked counts recorded honestly with `LIVE`/`MOCKED`/`FIXTURE`/`STATIC`/`BLOCKED` labels.
  - `docs/security/integration/Phase4_DJ_Days99-102_Report.md` complete with daily SHAs and clear unresolved list for central integration.
  - Committed and pushed to `origin/feature/dj/day99-102`.

---

## 3. Daily Execution Ledger

| Day | Status | Primary Deliverables | Commit SHA | Push Status |
|---|---|---|---|---|
| **Day 99** | `COMPLETED` | `Week15_DJ_Daily_Plan.md`, `SEC-ECHO-96-01` remediation across `security_evaluation.py` (8 reflection sites) / `contracts.py` / `endpoints/llm.py`, Day 99 tests (`2 passed in 24.26s`, prior 16/16 security tests passed) | `dbc3945` | Pushed `origin/feature/dj/day99-102` |
| **Day 100** | `COMPLETED` | Ollama `0.40.25` 4-model audit (`llama3.2:latest` present on disk, `ENV-89-01` resolved), live 384d `all-minilm:latest` finite non-fixture vector check, missing/embed-only/768d/`std::bad_alloc`/timeout/recovery tests (`2 passed in 40.48s`) | `9d34a7a` | Pushed `origin/feature/dj/day99-102` |
| **Day 101** | `COMPLETED` | `FE-TIMEOUT-96-01` read-only alignment (`10_000 ms` vs `65_000 ms`), `RISK-P4-03` oversized/rendered-budget/truncation/cancellation/504/422/503/usage-honesty tests, live bounded `llama3.2:1b` (`keep_alive=0`, `35344.65 ms`, `49+29=78` tokens, `consumption_verified=False`, `3 passed in 72.23s`) | `df72711` | Pushed `origin/feature/dj/day99-102` |
| **Day 102** | `COMPLETED` | `compileall` Exit `0`, `verify.py` `4/4` OK, Batch A `54 passed`, Batch B `10 passed` (`3` deselected), Batch C `3 passed` (`13` deselected), governance/SQL/import audit (`44` default OpenAPI paths, all flags `False`, `13` untouched SQL migrations), `Phase4_DJ_Days99-102_Report.md` | *(this Day 102 commit)* | Pushed on Day 102 completion |

### Day 102 Verification Summary

- `backend/app/db/migrations/`: `13` SQL files (`001–012` + `014_add_sch71_01_native_tenant_id_columns.sql`), zero edits.
- Default safety flags (`Settings(_env_file=None)`): all `False` (including `EXPERIMENTAL_CITATION_ALIAS_ENABLED=False` in `app.llm.citation_alias`).
- `DEFAULT_OPENAPI_PATHS=44`; provisional endpoints unmounted by default; `PROHIBITED_IMPORTS=[]`; `autosoc_staging_demo_v1` Qdrant collection preserved untouched.
- Final DJ window status: **`DJ_COMPLETE_WITH_DOCUMENTED_LIMITATIONS`** (`RAM-HOST-01`, `DIV-92-01`, `SCH-71-01`, `CAL-92-01`, deferred live `test_day97` `3.2B` probes, and omitted broader legacy Phase 1–2 suites documented in `docs/security/integration/Phase4_DJ_Days99-102_Report.md`).

---

## 4. Risks & Advisory Continuity (`Days 103–105` — `DO NOT IMPLEMENT NOW`)

- **Risks:** `RAM-HOST-01` (`258–806 MB` free RAM observed on 8 GB host when Docker + OS run alongside Ollama; `3.2B` `llama3.2:latest` live load deferred), `DIV-92-01` (alias registry unification pending coordinated review with Pranjal), `SCH-71-01` (DDL gated), `CAL-92-01` (default `3.5` vs staging `2.8`).
- **Advisory Days 103–105 (not authorized here):** Re-run live `test_day97` `3.2B` adversarial probes on a host with >=4 GB free RAM, coordinate citation-alias unification (`DIV-92-01`) with Pranjal, evaluate broader Phase 1–2 legacy regression suites, and continue Phase 4 runtime/provider compatibility assessment.

---

## 5. Preserved Continuation Window: Days 103–105 (`feature/dj/day103-105`)

- **Authorized Baseline:** `develop` / `origin/develop @ af35cceefd51f56ee6cff6427b0cede10c865bed` (integrating `integration/day99-102 @ 9f1c59e` including `a2c560a` and `TYPE-COERCE-101-01` fix).
- **Daily Objectives:**
  - **Day 103:** Complete all five `DIV-92-01` requirements + raw-token redaction (`citation_alias.py:186` and all sibling error strings) inside `backend/app/llm/citation_alias.py`; add `backend/tests/test_day103_citation_alias_strict_contract.py` and `Phase4_DJ_Day103_Report.md`.
  - **Day 104:** Update `inspect_citation_alias_contract_divergence()` + the 4 divergence-locking tests (`test_day99`, `test_day96`, `test_phase4_pranjal_remediation`, `test_day94`) + `test_day92_95_central_integration.py` caller signatures; investigate Qdrant HTTP `503` using an isolated temporary collection (never modifying `autosoc_staging_demo_v1`); investigate `CAL-92-01` (`3.5` vs `2.8` against live Ollama `prompt_eval_count`); publish `Phase4_DJ_Day104_Report.md`.
  - **Day 105:** Execute full Phase 1–4 regression + `SEC-ECHO-96-01` + `DIV-92-01` + TTL/cross-request/lifecycle/Qdrant isolated checks + governance audit; publish `Phase4_DJ_Day105_Report.md`.
- **Immutable Safety Flags:** `EXPERIMENTAL_CITATION_ALIAS_ENABLED=False`, `LLM_ENABLED=False`, `LLM_PROVISIONAL_ROUTES_ENABLED=False`, `KNOWLEDGE_RAG_ENABLED=False`; zero DDL/migrations; zero edits to `ChangeLog.md`/`Decisions.md`/`Flow.md`/`autosoc_staging_demo_v1`.

| Day | Status | Primary Deliverables | Commit SHA |
|---|---|---|---|
| **Day 103** | `COMPLETED` | `citation_alias.py` strict v1.0.0 contract, `test_day103_citation_alias_strict_contract.py` (`4/4` pass), `Phase4_DJ_Day103_Report.md` | `d1d6e2b` |
| **Day 104** | `COMPLETED` | Security/alias test migration (`7` files), `security_evaluation.py` diagnostic update, isolated Qdrant `503` RCA (`qdrant_client_uninitialized` proven + `autosoc_staging_demo_v1` intact), live `CAL-92-01` calibration, `Phase4_DJ_Day104_Report.md` (`28 passed, 3 deselected`) | `ae648c2` |
| **Day 105** | `COMPLETED` | `compileall` Exit `0`, `verify.py` `4/4` OK, central `4/4` (incl. LIVE 384d), 39-file Phase 1–4 non-live regression `269 passed` (`46` deselected), Day 35 live Kafka `3/3`, governance audit, `Phase4_DJ_Day105_Report.md` | *(this Day 105 commit)* |
