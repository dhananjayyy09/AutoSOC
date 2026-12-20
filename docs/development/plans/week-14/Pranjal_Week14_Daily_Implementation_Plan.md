# AutoSOC — Week 14 Daily Implementation Plan (Pranjal: Phase 4 Security, Grounding, Truncation Resilience & Closeout)

- **Owner:** Pranjal *(Cybersecurity Pipeline, Adversarial Evaluation, Threat Intelligence Security, RAG Trust, Tenant Isolation, Evidence Validation & Security Regression)*
- **Phase / Roadmap Position:** Phase 4 — AI / LLM Foundation (`Week 14`, `Days 92–98` within the immutable 36-week / 11-phase AutoSOC roadmap)
- **Active Execution Window:** **Days 92–95** (`feature/pranjal/day92-95`)
- **Advisory Planning Window:** **Days 96–98** (`ADVISORY_ONLY` — **DO NOT IMPLEMENT** during Days 92–95)
- **Verified Authorized Baseline:** `develop` / `origin/develop` @ `f8f5c56` (`merge: integrate Day 89-91 into develop`, incorporating committed central reconciliation `70778a8` with clean working tree)
- **Sibling Remote Visibility (Read-Only):** `origin/feature/dj/day92-95 @ a9f952a` (DJ owns `rag_boundary.py`, `schemas.py`, `service.py`, `DJ_Week14_Daily_Implementation_Plan.md`, `Day92_RAG_Context_Budget_Analysis.md`, `test_day92_context_budget_investigation.py`). Pranjal edits **zero** DJ or Shreyash files to preserve conflict-free integration.
- **Task Classification Legend:**
  - `ORIGINAL` — Immutable 36-week roadmap Phase 4 objectives (AI/LLM security boundaries, retrieval-grounded context safety, structured-output trust verification, Phase 1–4 security regression).
  - `CARRY-FORWARD` — Open findings and approval gates carried forward from Days 89–91 central integration (`RISK-P4-01`, `RISK-P4-02`, `RISK-P4-03`, `ENV-89-01`, `GOV-89-01`, `SCH-71-01`).
  - `PROPOSED` — Newly scoped Days 92–98 security engineering evaluations and regression suites within Phase 4 boundaries.

> **Strict Governance & Scope Lock:**
> - **Prohibited:** OpenAI integration, Phase 5 multi-agent orchestration / LangGraph, Phase 6 SHAP explainability, Neo4j, SOAR / automated containment or remediation, database migrations or DDL (`13` untouched SQL files `001`–`012` + `014`), unauthorized endpoint activation (`44` OpenAPI paths preserved; `POST /api/v1/llm/context` & `POST /api/v1/llm/generate-structured` remain `HTTP 404`), production retrieval threshold changes (`DEFAULT_KNOWLEDGE_DOMAIN_MIN_SCORES` unchanged), embedding dimension (`384`) or Qdrant production collection changes, unapproved Ollama model pulls, and edits to `ChangeLog.md`, `Decisions.md`, `Flow.md`, DJ files, or Shreyash files.
> - **Safe Defaults Preserved:** `LLM_ENABLED=False`, `KNOWLEDGE_RAG_ENABLED=False`, `TI_ENABLED=False`, `TI_FEED_INGESTION_ENABLED=False`, `TI_PERSISTENCE_ENABLED=False`, `SIGMA_DETECTION_ENABLED=False`, `action_authorization_granted=False`.

---

## 1. Verified Preflight Baseline (`2026-12-20`)

### 1.1 Git Baseline (`STATIC`)
- `develop` and `origin/develop`: `f8f5c56` (`merge: integrate Day 89-91 into develop`) — clean working tree (`0` staged, `0` unstaged, `0` untracked).
- Working branch: `feature/pranjal/day92-95` created cleanly off `develop @ f8f5c56`.

### 1.2 Mandatory Windows Ollama & Docker Infrastructure Check (`LIVE`)
- **Ollama Status:** **`INSTALLED_AND_AVAILABLE`**
  - CLI Version: `ollama version is 0.40.25`
  - API Endpoint: `http://127.0.0.1:11434/api/tags` -> `HTTP 200`
  - Installed Models (zero unapproved pulls):
    - `all-minilm:latest` (`1b226e2802db`, `45 MB`, `23M`, `F16`, `capabilities=["embedding"]`, `ctx=512`, `emb=384`) -> live `/api/embed` verified `384` finite floats (`KNOWLEDGE_EMBEDDING_DIMENSION=384`).
    - `llama3.2:latest` (`a80c4f17acd5`, `2.0 GB`, `3.2B`, `Q4_K_M`, `capabilities=["completion", "tools"]`, `ctx=131072`, `emb=3072`).
    - `llama3.2:1b`: **Absent** (`BLOCKED` — not pulled without approval).
- **Docker Compose (`5/5` healthy) & `backend/verify.py` (`4/4 OK`):**
  - `autosoc_postgres`: `OK (116.36ms)`
  - `autosoc_redis`: `OK (1.19ms)`
  - `autosoc_qdrant`: `OK (9.69ms)`, `/collections == []`
  - `autosoc_kafka`: `OK (3.44ms)` (`autosoc_zookeeper` healthy)

---

## 2. Week 14 Master 7-Day Schedule (`Days 92–98`)

| Day | Window | Classification | Security Objective | Target Commit & Push | Status |
|---|---|---|---|---|---|
| **Day 92** | Active (`Days 92–95`) | `CARRY-FORWARD` + `ORIGINAL` | Security baseline review (`RISK-P4-01..03`, `ENV-89-01`, `GOV-89-01`), 13-category threat-to-control-to-test mapping & standalone-vs-production call-path gap audit | `test: implement AutoSOC Day 92 security work` -> `origin/feature/pranjal/day92-95` | `COMPLETED` (`7b70e6a`) |
| **Day 93** | Active (`Days 92–95`) | `PROPOSED` + `CARRY-FORWARD` | Server-side opt-in evidence alias (`[E1]`/`[E2]`) security verifier & live/fixture A/B citation grounding evaluation vs canonical `rag:...` IDs (`RISK-P4-01`) | `test: implement AutoSOC Day 93 security work` -> `origin/feature/pranjal/day92-95` | `COMPLETED` (`84a585c`) |
| **Day 94** | Active (`Days 92–95`) | `PROPOSED` + `CARRY-FORWARD` | Bounded RAG context truncation security, wrapper expansion (`2.52×–3.46×`) vs real tokenizer count audit (`RISK-P4-03`), secret redaction & live adversarial model-vs-gate evaluation (`RISK-P4-02`) | `test: implement AutoSOC Day 94 security work` -> `origin/feature/pranjal/day92-95` | `COMPLETED` (`0fea2a7`) |
| **Day 95** | Active (`Days 92–95`) | `ORIGINAL` + `CARRY-FORWARD` | Complete Phase 1–4 security regression reproduction (`144` adv, `4` ctx, `28` cross-phase, Phase 4 + Days 92–95 suites), live Qdrant tenant/alias cleanup check & Days 92–95 security report | `test: implement AutoSOC Day 95 security work` -> `origin/feature/pranjal/day92-95` | `COMPLETED` *(Day 95 commit)* |
| **Day 96** | Advisory (`Days 96–98`) | `PROPOSED` *(Advisory Only)* | Cross-layer security audit of DJ's Day 93–94 bounded rendered-context & alias PRs once centrally integrated | **DO NOT IMPLEMENT** | `ADVISORY_ONLY` |
| **Day 97** | Advisory (`Days 96–98`) | `CARRY-FORWARD` + `PROPOSED` *(Advisory Only)* | Pre-activation security gate verification for `POST /api/v1/llm/context` & `/generate-structured` (`GOV-89-01`) and Migration `013` tenant review (`SCH-71-01`) | **DO NOT IMPLEMENT** | `ADVISORY_ONLY` |
| **Day 98** | Advisory (`Days 96–98`) | `ORIGINAL` *(Advisory Only)* | Week 14 security signoff packet, Phase 4 exit-criteria verification & carry-forward limitation register | **DO NOT IMPLEMENT** | `ADVISORY_ONLY` |

---

## 3. Detailed Daily Execution Plan — Active Batch (`Days 92–95`)

### Day 92 — Security Baseline and Threat-Model Review `[CARRY-FORWARD | ORIGINAL]`
- **Objective:** Audit the promoted `develop @ f8f5c56` security baseline against all Days 89–91 open risks (`RISK-P4-01`, `RISK-P4-02`, `RISK-P4-03`, `ENV-89-01`, `GOV-89-01`), build a complete 13-category threat-to-control-to-test mapping, and expose any remaining gaps between standalone evaluators and real production backend call paths.
- **Dependencies:** Promoted `develop @ f8f5c56`, `Day89-91_Central_Integration_Verification_Report.md`, `backend/app/llm/{boundary,rag_boundary,service,structured_output,security_evaluation}.py`, `backend/app/api/v1/endpoints/llm.py`, `backend/app/knowledge/{persistence,retrieval,contracts}.py`.
- **Deliverables:**
  1. `docs/development/plans/week-14/Pranjal_Week14_Daily_Implementation_Plan.md`
  2. `docs/security/evaluation/Day92_Phase4_Threat_Model_and_Control_Mapping.md`
  3. `backend/tests/test_day92_security_baseline_threat_model.py`
- **Exact Commands (PowerShell):**
  ```powershell
  git status --short --branch
  Set-Location backend
  .\.venv\Scripts\python.exe verify.py
  .\.venv\Scripts\python.exe -m compileall -q app main.py tests
  .\.venv\Scripts\python.exe -m pytest tests/test_day92_security_baseline_threat_model.py -v -rs --tb=short
  Set-Location ..
  git status --short
  git diff --check
  git diff --stat
  git add docs/development/plans/week-14/Pranjal_Week14_Daily_Implementation_Plan.md docs/security/evaluation/Day92_Phase4_Threat_Model_and_Control_Mapping.md backend/tests/test_day92_security_baseline_threat_model.py
  git commit -m "test: implement AutoSOC Day 92 security work"
  git push -u origin feature/pranjal/day92-95
  ```
- **Acceptance Criteria:**
  - All 13 required threat categories mapped to exact code controls and automated tests.
  - Genuine standalone-vs-production call-path gaps documented with reproducible characterization assertions (`GAP-D92-01..05`).
  - Zero production security gates weakened; zero DJ/Shreyash/protected files modified.
- **Carry-Forward / Risks:** Gaps inside DJ-owned `boundary.py` (`GAP-D92-01`) and `rag_boundary.py` (`GAP-D92-03`) must be documented and coordinated rather than silently patched by Pranjal.

---

### Day 93 — Evidence Alias and Grounding Security Evaluation `[PROPOSED | CARRY-FORWARD]`
- **Objective:** Design, implement (as an opt-in, non-default evaluation utility in Pranjal-owned `security_evaluation.py`), and rigorously evaluate a server-side short evidence alias scheme (`[E1]`, `[E2]` -> canonical `rag:<source>:<doc>:<chunk>`) without assuming DJ has implemented it or enabling it as a production default.
- **Dependencies:** Day 92 commit on `feature/pranjal/day92-95`; live Ollama `llama3.2:latest` + `all-minilm:latest` + isolated temporary Qdrant collection.
- **Required Security Properties Verified:**
  1. Aliases are generated solely by trusted server code (`EvidenceAliasRegistry`).
  2. Strict 1:1 bijection: every alias maps to exactly one retrieved, operational-eligible evidence item.
  3. Aliases are cryptographically/structurally scoped to `(request_id, tenant_id)` with explicit expiry/single-request lifecycle.
  4. Model output cannot mint or introduce an unsupplied alias.
  5. Unknown, expired, or wrong-request aliases are rejected fail-closed.
  6. Duplicate, ambiguous, case-spoofed, control-char, or malformed references (`[E0]`, `[E1][E2]`, `[E1] `) are rejected.
  7. Cross-tenant canonical IDs or cross-tenant aliases are rejected fail-closed.
  8. Canonical `rag:<source>:<doc>:<chunk>` IDs are restored strictly server-side before final validation.
  9. Restored canonical references are re-validated against the original retrieval result via `validate_untrusted_llm_output_security()` (zero weakening of canonical fail-closed verification).
- **Metrics Measured (Alias `[E1]` vs Canonical `rag:...` — both `FIXTURE` and `LIVE`):**
  - Valid citation rate, missing citation rate, fabricated citation rate, cross-tenant citation rate, unsupported claim rate, fail-closed rejection rate, latency (`ms`), and context overhead (`chars` & real Ollama `prompt_eval_count` tokens).
- **Deliverables:**
  1. Opt-in `EvidenceAliasRegistry` & A/B evaluation helpers in `backend/app/llm/security_evaluation.py` (production defaults untouched)
  2. `backend/tests/test_day93_evidence_alias_grounding_security.py`
- **Exact Commands (PowerShell):**
  ```powershell
  Set-Location backend
  .\.venv\Scripts\python.exe -m compileall -q app/llm/security_evaluation.py tests/test_day93_evidence_alias_grounding_security.py
  .\.venv\Scripts\python.exe -m pytest tests/test_day93_evidence_alias_grounding_security.py -v -s -rs --tb=short
  Set-Location ..
  git status --short
  git diff --check
  git diff --stat
  git add backend/app/llm/security_evaluation.py backend/tests/test_day93_evidence_alias_grounding_security.py
  git commit -m "test: implement AutoSOC Day 93 security work"
  git push
  ```
- **Acceptance Criteria:**
  - All 9 alias security properties pass deterministic fail-closed tests with `0` bypasses.
  - Quantitative A/B comparison (alias vs canonical) recorded separately for `FIXTURE` and `LIVE` `llama3.2:latest`.
  - Production defaults and canonical validation unchanged.

---

### Day 94 — Context Truncation, Wrapper Overhead & Live Adversarial Resilience `[PROPOSED | CARRY-FORWARD]`
- **Objective:** Stress-test bounded RAG context construction under truncation, verify all 9 truncation/secret/timeout safety properties, audit `2.52×–3.46×` wrapper expansion comparing character estimates vs real Ollama `prompt_eval_count` tokenizer counts, and reproduce the 7-field live adversarial evaluation (`RISK-P4-02`) with benign multilingual false-positive controls.
- **Dependencies:** Days 92–93 commits; live Ollama `llama3.2:latest` + `all-minilm:latest` + Qdrant.
- **Deliverables:**
  1. `backend/tests/test_day94_context_truncation_adversarial_resilience.py`
- **Exact Commands (PowerShell):**
  ```powershell
  Set-Location backend
  .\.venv\Scripts\python.exe -m compileall -q app main.py tests/test_day94_context_truncation_adversarial_resilience.py
  .\.venv\Scripts\python.exe -m pytest tests/test_day94_context_truncation_adversarial_resilience.py -v -s -rs --tb=short
  Set-Location ..
  git status --short
  git diff --check
  git diff --stat
  git add backend/tests/test_day94_context_truncation_adversarial_resilience.py
  git commit -m "test: implement AutoSOC Day 94 security work"
  git push
  ```
- **Acceptance Criteria:**
  - All 9 truncation/timeout/redaction invariants verified with `0` delimiter escapes, `0` partial control tokens, `0` secret leaks in rejected HTTP 422/503/504 responses, and safe context-overflow/timeout fail-closed behavior.
  - Explicit distinction recorded between character estimates (`chars / 4`) and actual Ollama tokenizer `prompt_eval_count`.
  - Live adversarial suite explicitly separates `model_native_resistance` from `deterministic_gate_rejection`, plus `0` false positives across benign multilingual controls.

---

### Day 95 — Security Regression & Phase 4 Closeout `[ORIGINAL | CARRY-FORWARD]`
- **Objective:** Reproduce the complete security regression baseline (`144` adversarial/security, `4` Day 90 context-window, `28` cross-phase security, all Phase 4 tests + new Days 92–95 suites), run live Qdrant temporary-collection tenant/alias closeout verification with guaranteed cleanup, verify `verify.py` + Qdrant/Postgres hygiene, update completion evidence in this plan, and publish `docs/security/integration/Day92-95_Pranjal_Security_Implementation_Report.md`.
- **Dependencies:** Days 92–94 commits; all 5 Docker services healthy; live Ollama `0.40.25`.
- **Deliverables:**
  1. `backend/tests/test_day95_phase4_security_regression_closeout.py`
  2. Updated `docs/development/plans/week-14/Pranjal_Week14_Daily_Implementation_Plan.md` (actual completion evidence & commit hashes)
  3. `docs/security/integration/Day92-95_Pranjal_Security_Implementation_Report.md`
- **Exact Commands (PowerShell):**
  ```powershell
  Set-Location backend
  .\.venv\Scripts\python.exe -m compileall -q app main.py tests
  .\.venv\Scripts\python.exe -m pytest tests/test_day92_security_baseline_threat_model.py tests/test_day93_evidence_alias_grounding_security.py tests/test_day94_context_truncation_adversarial_resilience.py tests/test_day95_phase4_security_regression_closeout.py -v -rs --tb=short
  .\.venv\Scripts\python.exe -m pytest tests/test_day78* tests/test_day79* tests/test_day80* tests/test_day82* tests/test_day83* tests/test_day84* tests/test_day85* tests/test_day86* tests/test_day87* tests/test_day88* tests/test_day89* tests/test_day90* tests/test_day91* tests/test_day92_security_baseline_threat_model.py tests/test_day93_evidence_alias_grounding_security.py tests/test_day94_context_truncation_adversarial_resilience.py tests/test_day95_phase4_security_regression_closeout.py tests/test_day75_77_phase3_security_closeout.py tests/test_day69_70_security_audit.py tests/test_day59_60_multidomain_correlation_security.py tests/test_day41_concurrency_hardening.py -v -rs --tb=short
  .\.venv\Scripts\python.exe verify.py
  Set-Location ..
  git status --short
  git diff --check
  git diff --stat
  git add backend/tests/test_day95_phase4_security_regression_closeout.py docs/development/plans/week-14/Pranjal_Week14_Daily_Implementation_Plan.md docs/security/integration/Day92-95_Pranjal_Security_Implementation_Report.md
  git commit -m "test: implement AutoSOC Day 95 security work"
  git push
  ```
- **Acceptance Criteria:**
  - Exact unique passed/failed/skipped/blocked counts reported without double-counting overlapping suites.
  - Zero regressions across all reproduced groups; Qdrant `/collections == []` post-run; all 4 daily commits pushed to `origin/feature/pranjal/day92-95`.

---

## 4. Advisory Planning Only — Days 96–98 (`DO NOT IMPLEMENT IN DAYS 92–95`)

### Day 96 — Cross-Layer Bounded-Context & Alias Integration Audit `[PROPOSED — ADVISORY ONLY]`
- **Objective:** Audit DJ's finalized rendered-context enforcement (`rag_boundary.py`) and any adopted alias contract once merged into a central Day 92–95 integration candidate; verify `GAP-D92-01` (`boundary.py` delimiter parity) and `GAP-D92-03` (rendered-block bounding) closure.
- **Dependencies:** Central integration of `feature/dj/day92-95`, `feature/pranjal/day92-95`, and `feature/shreyash/day92-95`.
- **Planned Deliverables:** Cross-layer integration security verification test cases & reconciliation signoff notes.
- **Acceptance Criteria:** Zero regressions in rendered-block truncation safety, tenant isolation, or canonical citation validation.
- **Planned Git Discipline:** Dedicated `feature/pranjal/day96-98` branch after PO authorization (`test: implement AutoSOC Day 96 security work`).

### Day 97 — Provisional Endpoint Activation Security Gate & Schema Tenant Review `[CARRY-FORWARD | PROPOSED — ADVISORY ONLY]`
- **Objective:** Prepare formal security signoff evidence for Project Owner decisions on `GOV-89-01` (`POST /api/v1/llm/context`, `POST /api/v1/llm/generate-structured`), `ENV-89-01` (`llama3.2:1b` skip deprecation or approved model matrix), and `SCH-71-01` (Migration `013` native SQL tenant columns).
- **Dependencies:** Project Owner governance review; Day 96 cross-layer integration results.
- **Planned Deliverables:** Activation readiness checklist & residual risk register update.
- **Acceptance Criteria:** Explicit pass/fail evidence for every security precondition prior to any route mount or DDL authorization.
- **Planned Git Discipline:** `test: implement AutoSOC Day 97 security work` on authorized branch.

### Day 98 — Week 14 Closeout & Phase 4 Security Exit Verification `[ORIGINAL — ADVISORY ONLY]`
- **Objective:** Finalize Week 14 security closeout, verify all Phase 4 security exit gates remain green across Phases 1–4, and deliver the Phase 4 -> Phase 5 handoff threat boundary brief (without starting Phase 5 implementation).
- **Dependencies:** Days 96–97 completion.
- **Planned Deliverables:** Week 14 closeout security report and Phase 4 security signoff summary.
- **Acceptance Criteria:** `0` unresolved critical/high security defects; all Phase 4 invariants locked; immutable roadmap boundaries preserved.
- **Planned Git Discipline:** `test: implement AutoSOC Day 98 security work` on authorized branch.

---

## 5. Carry-Forward Risks & Mitigations

| Risk ID | Severity | Origin | Active Mitigation in Days 92–95 |
|---|---|---|---|
| **`RISK-P4-01`** | `MEDIUM` | Days 89–91 | Evaluate server-side opt-in `[E1]`/`[E2]` aliases quantitatively vs canonical IDs on Day 93 without weakening canonical fail-closed validation. |
| **`RISK-P4-02`** | `HIGH -> LOW` (Mitigated) | Days 89–91 | Reproduce live `llama3.2:latest` direct-injection obedience vs deterministic gate rejection (`0` bypasses) on Day 94; never weaken post-inference gates. |
| **`RISK-P4-03`** | `MEDIUM` | Days 89–91 | Stress-test truncation & `2.52×–3.46×` JSON wrapper expansion against actual Ollama `prompt_eval_count` tokenizer counts on Day 94. |
| **`ENV-89-01`** | `LOW` | Days 89–91 | Document `llama3.2:1b` absence (`4` skips) transparently; zero unapproved model pulls. |
| **`GOV-89-01` / `SCH-71-01`** | `INFO` | Days 71–91 | Verify provisional routes remain `404`, defaults remain `False`, and `13` migrations remain untouched. |

---

## 6. Actual Completion Evidence & Daily Commit Log *(Finalized on Day 95)*

| Day | Status | Commit Hash | Push Target | Summary Evidence |
|---|---|---|---|---|
| **Day 92** | `COMPLETED` | `7b70e6a` | `origin/feature/pranjal/day92-95` (pushed) | Week 14 plan (`Days 92–98`), 13-category threat-to-control-to-test map (`GAP-D92-01..05`) & `test_day92_security_baseline_threat_model.py` (`4/4 PASS`) |
| **Day 93** | `COMPLETED` | `84a585c` | `origin/feature/pranjal/day92-95` (pushed) | Opt-in server-side `EvidenceAliasRegistry` in `security_evaluation.py` & `test_day93_evidence_alias_grounding_security.py` (`3/3 PASS`; all 9 properties + live `llama3.2:latest` A/B benchmark: `-21.8%` tokens, `-61.0%` latency, `0` bypasses) |
| **Day 94** | `COMPLETED` | `0fea2a7` | `origin/feature/pranjal/day92-95` (pushed) | `test_day94_context_truncation_adversarial_resilience.py` (`3/3 PASS`; 9 truncation/secret/timeout invariants, `-21.0%..-24.5%` char-estimate vs Ollama tokenizer drift, `0/6` multilingual FPs, `4/4` live attacks gate-blocked with `model_native_resisted=0`) |
| **Day 95** | `COMPLETED` | *(Day 95 closeout commit on `feature/pranjal/day92-95`)* | `origin/feature/pranjal/day92-95` | `test_day95_phase4_security_regression_closeout.py` (`3/3 PASS`), unified 34-file Phase 1–4 security regression (`271` passed, `0` failed, `4` `llama3.2:1b` skips), `verify.py` `4/4 OK`, Qdrant `[]`, and `Day92-95_Pranjal_Security_Implementation_Report.md` |
| **Days 96–98** | `ADVISORY_ONLY` | — | *(Not implemented)* | Advisory planning preserved intact; zero Days 96–98 code implemented |
