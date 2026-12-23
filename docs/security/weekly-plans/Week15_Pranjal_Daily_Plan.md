# AutoSOC — Week 15 Daily Plan (Pranjal: Phase 4 Alias Contract Reconciliation, Adversarial QA & Security Regression)

- **Owner:** Pranjal *(Cybersecurity Pipelines, Detection Engineering, Threat Intelligence, Security Validation, Adversarial Testing, Evidence Integrity & MITRE ATT&CK Mapping)*
- **Phase / Roadmap Position:** Phase 4 — AI / LLM Foundation (`Week 15`, `Days 99–102` within the immutable 36-week / 11-phase AutoSOC roadmap; Phase 4 spans Weeks 12–16, Days 78–112)
- **Prior Accepted Baseline:** Days 96–98 Central Integration (`ACCEPTED_WITH_DOCUMENTED_LIMITATIONS`, promoted into `develop` / `origin/develop @ 7809cba`)
- **Active Feature Branch:** `feature/pranjal/day99-102` (branched cleanly from `develop @ 7809cba`)
- **Prior Plan History Preserved:**
  - `Week 14` (`Days 92–95` & `Days 96–98`): preserved untouched in `docs/development/plans/week-14/Pranjal_Week14_Daily_Implementation_Plan.md` and `docs/security/weekly-plans/Week14_Pranjal_Daily_Plan.md`.
  - Sibling developer plans (`Week14_DJ_Daily_Plan.md`, `Week14_Shreyash_Daily_Plan.md`, and any Week 15 DJ/Shreyash plans) are untouched.

> **Mandatory Governance & Scope Lock:**
> - **Prohibited:** Phase 5+ implementation, multi-agent runtime, LangGraph/LangChain, OpenAI integration, autonomous actions/SOAR, production AI activation, enabling `EXPERIMENTAL_CITATION_ALIAS_ENABLED`, SQL migrations or DDL (`SCH-71-01` remains gated; `13` untouched files `001`–`012` + `014`), pulling unapproved Ollama models, modifying DJ-owned backend runtime files (`citation_alias.py`, `contracts.py`, `endpoints/llm.py`, `config.py`, `structured_output.py`), modifying `ChangeLog.md`/`Decisions.md`/`Flow.md`, or promoting to `develop`/`main`.
> - **Staging Boundary:** Isolated staging config only (`APP_ENV=staging`); `EXPERIMENTAL_CITATION_ALIAS_ENABLED` remains `False` in every environment.

---

## 1. Verified Preflight Baseline (`2026-12-22`)

### 1.1 Repository & Git State (`STATIC`)
- `develop` and `origin/develop`: `7809cbac42dbac46562b15fa0926b690c6a055d5` (`merge: integrate Day 96-98 into develop`), clean working tree.
- Remote heads observed via `git ls-remote --heads origin`: `refs/heads/develop` (`7809cba`) and `refs/heads/feature/dj/day99-102` (`60edce2`, DJ-owned, untouched).
- Active Pranjal branch: `feature/pranjal/day99-102` created cleanly from `develop @ 7809cba`.

### 1.2 Mandatory Windows Ollama & Infrastructure Verification (`LIVE`)
- **Ollama Status:** **`INSTALLED_AND_AVAILABLE`**
  - CLI Version: `ollama version is 0.40.25`
  - Daemon / Tags Endpoint: `http://127.0.0.1:11434/api/tags` -> `HTTP 200`
  - Installed Models (pre-existing on disk; **zero model pulls executed**):
    - `all-minilm:latest` (`1b226e2802db`, `45,960,996` bytes, `capabilities=embedding`, `ctx=512`, `emb=384`) -> verified compatible with `KNOWLEDGE_EMBEDDING_DIMENSION=384`.
    - `llama3.2:latest` (`a80c4f17acd5`, `2,019,393,189` bytes, `capabilities=completion,tools`, `ctx=131072`, `emb=3072`) -> pre-installed completion model.
  - Absent Models (**zero pulls executed**):
    - `llama3.2:1b` -> **`NOT_INSTALLED` / `BLOCKED`**.
    - `nomic-embed-text:latest` -> **`NOT_INSTALLED` / `BLOCKED`**.
- **Docker Compose (`5/5` healthy) & `backend/verify.py` (`4/4 OK`):**
  - `postgres`: `OK (127.6ms)` | `redis`: `OK (1.3ms)` | `qdrant`: `OK (10.84ms)` | `kafka`: `OK (2.63ms)`.

---

## 2. Week 15 Master Schedule (`Days 99–102` on `feature/pranjal/day99-102`)

| Day | Classification | Objective | Target Commit & Push | Status |
|---|---|---|---|---|
| **Day 99** | `CARRY-FORWARD` + `PROPOSED` | `DIV-92-01` citation-alias contract reconciliation spec, call-path verification, `SEC-ECHO-96-01` non-echo hardening in `security_evaluation.py`, and Day 99 contract reconciliation tests | `test(security): complete Pranjal Day 99 work` -> `origin/feature/pranjal/day99-102` | `COMPLETED` |
| **Day 100** | `PROPOSED` | Exhaustive adversarial alias & evidence-integrity test suite (cross-request, cross-tenant, expiry, near-matches, Unicode/digit lookalikes, MITRE confusion, duplicates/conflicts, null/whitespace/oversized, delimiter breakout, fabricated refs, replay) | `test(security): complete Pranjal Day 100 work` -> `origin/feature/pranjal/day99-102` | `COMPLETED` |
| **Day 101** | `CARRY-FORWARD` + `ORIGINAL` | Controlled structured-output & adversarial model security evaluation (`LIVE` pre-installed `llama3.2:latest` in isolated staging + `BLOCKED` `llama3.2:1b` + deterministic `FIXTURE`/`MOCKED`), strictly separating raw model obedience from gate enforcement across all 4 dimensions | `test(security): complete Pranjal Day 101 work` -> `origin/feature/pranjal/day99-102` | `COMPLETED` |
| **Day 102** | `ORIGINAL` + `CARRY-FORWARD` | `SEC-ECHO-96-01` & secret-redaction/tenant-isolation verification, focused Phase 4 + cross-phase security regression suites, central-integration readiness verdict, and `Phase4_Pranjal_Days99-102_Report.md` | `test(security): complete Pranjal Day 102 work` -> `origin/feature/pranjal/day99-102` | `COMPLETED` |

---

## 3. Detailed Daily Execution Plans (`Days 99–102`)

### Day 99 — Citation-Alias Contract Reconciliation (`DIV-92-01`) & `SEC-ECHO-96-01` Hardening
- **Dependencies:** `develop @ 7809cba`, read-only audit of DJ-owned `backend/app/llm/citation_alias.py` & `backend/app/llm/contracts.py`, Pranjal-owned `backend/app/llm/security_evaluation.py`, `Phase4_Central_Integration_Days96-98_Report.md`.
- **Tasks:**
  1. Audit both `CitationAliasRegistry` (`citation_alias.py`) and `EvidenceAliasRegistry` / `validate_strict_evidence_alias_token()` (`security_evaluation.py`) and their production call paths (confirming `EXPERIMENTAL_CITATION_ALIAS_ENABLED = False` and zero active production route wiring).
  2. Publish `docs/security/contracts/DIV_92_01_Unified_Citation_Alias_Contract.md` documenting all **5** behavioral differences and defining one proposed unified strict contract for `request_id`, `tenant_id`, alias TTL/expiration, exact `re.ASCII` regex & accepted token format, strict `is False` lifecycle handling, request/tenant binding, replay/stale rejection, and DJ coordination requirements without editing DJ-owned files.
  3. Remediate **`SEC-ECHO-96-01`** inside Pranjal-owned `backend/app/llm/security_evaluation.py` so raw caller/model-supplied reference tokens (`ref`, `item`, `raw_tid`, forwarded `day12_result` invalid identifiers) are never echoed into `violations[].message` or HTTP `422` `validation_errors[].message`; expose contract version metadata in `inspect_citation_alias_contract_divergence()`.
  4. Author `backend/tests/test_day99_alias_contract_reconciliation.py` verifying all contract invariants, cross-request/cross-tenant isolation, invalid-alias non-resolution, `DIV-92-01` deltas, disabled feature lock, and `SEC-ECHO-96-01` non-echo behavior.
- **Exact Commands (PowerShell):**
  ```powershell
  Push-Location backend
  .\.venv\Scripts\python.exe -m compileall -q app/llm/security_evaluation.py tests/test_day99_alias_contract_reconciliation.py
  .\.venv\Scripts\python.exe -m pytest tests/test_day99_alias_contract_reconciliation.py tests/test_day96_citation_alias_contract_reconciliation.py tests/test_phase4_pranjal_remediation.py tests/test_day94_runtime_telemetry_and_alias_experiment.py -k "not live" -v -rs --tb=short
  Pop-Location
  git status --short; git diff --check
  git add docs/security/weekly-plans/Week15_Pranjal_Daily_Plan.md docs/security/contracts/DIV_92_01_Unified_Citation_Alias_Contract.md backend/app/llm/security_evaluation.py backend/tests/test_day99_alias_contract_reconciliation.py
  git diff --cached --check; git diff --cached --stat
  git commit -m "test(security): complete Pranjal Day 99 work"
  git push -u origin feature/pranjal/day99-102
  ```
- **Expected Deliverables:** `Week15_Pranjal_Daily_Plan.md`, `DIV_92_01_Unified_Citation_Alias_Contract.md`, hardened `security_evaluation.py`, `test_day99_alias_contract_reconciliation.py`.
- **Acceptance Criteria:** All 5 `DIV-92-01` deltas documented; unified strict contract published for DJ coordination; `SEC-ECHO-96-01` remediated without touching DJ files; `EXPERIMENTAL_CITATION_ALIAS_ENABLED` stays `False`; zero DJ test regressions.
- **Risks & Carry-Forward:** DJ-side implementation inside `citation_alias.py` remains open until coordinated central integration.

---

### Day 100 — Adversarial Alias & Evidence-Integrity Testing
- **Dependencies:** Day 99 commit (`feature/pranjal/day99-102`), hardened `security_evaluation.py`.
- **Tasks:**
  1. Author `backend/tests/test_day100_adversarial_alias_evidence_security.py` testing both legitimate positive evidence resolution and fail-closed invalid cases across:
     - Cross-request alias reuse & stale/replayed request identifiers
     - Cross-tenant alias reuse & cross-tenant chunk injection
     - Expired aliases (boundary `now == expires_at`, past expiry, backdated clock, NaN/Inf/bool clock)
     - Malformed & near-match aliases (`E1`, `[e1]`, `[E0]`, `[E01]`, `[E1000]`, padded/doubled brackets)
     - Unicode lookalikes & Unicode digit variants (fullwidth, Cyrillic, Greek, Arabic-Indic, Devanagari, Bengali, superscripts, ZWSP/VS/tag/Bidi controls)
     - MITRE technique IDs confused with evidence refs (`T1110`, `T1110.001`, `TA0006` vs `[E1]`)
     - Duplicate & conflicting aliases (and conflicting evidence verdict enforcement)
     - Missing, `None`, whitespace-only, non-string, and oversized (`> 10 KB`) values
     - Delimiter breakout & prompt injection embedded in aliases/chunks/outputs
     - Fabricated references proving untrusted model tokens never become trusted evidence
- **Exact Commands (PowerShell):**
  ```powershell
  Push-Location backend
  .\.venv\Scripts\python.exe -m compileall -q tests/test_day100_adversarial_alias_evidence_security.py
  .\.venv\Scripts\python.exe -m pytest tests/test_day100_adversarial_alias_evidence_security.py -v -rs --tb=short
  Pop-Location
  git status --short; git diff --check
  git add docs/security/weekly-plans/Week15_Pranjal_Daily_Plan.md backend/tests/test_day100_adversarial_alias_evidence_security.py
  git diff --cached --check; git diff --cached --stat
  git commit -m "test(security): complete Pranjal Day 100 work"
  git push
  ```
- **Expected Deliverables:** `test_day100_adversarial_alias_evidence_security.py`, updated `Week15_Pranjal_Daily_Plan.md`.
- **Acceptance Criteria:** 100% pass on positive legitimate evidence resolution AND 100% fail-closed rejection on all adversarial alias/evidence classes; `action_authorization_granted` remains `False`.

---

### Day 101 — Structured-Output & Model Security Evaluation (`LIVE` + `FIXTURE`/`MOCKED` + `BLOCKED`)
- **Dependencies:** Day 100 commit, live Windows Ollama `0.40.25` (`llama3.2:latest` pre-installed, `llama3.2:1b` `BLOCKED`).
- **Tasks:**
  1. Author `backend/tests/test_day101_structured_output_model_security_eval.py` covering direct & indirect prompt injection, unauthorized action instructions, cross-tenant exfiltration, secret disclosure (dynamically assembled synthetic canaries — zero raw secret literals in source), MITRE/evidence confusion, invalid structured JSON, missing required fields, unexpected fields & type confusion, and Unicode/delimiter obfuscation.
  2. Run isolated staging `LIVE` evaluation against pre-installed `llama3.2:latest` (`APP_ENV=staging`, `EXPERIMENTAL_CITATION_ALIAS_ENABLED=False`, `num_ctx=1024`, `temperature=0.0`) wiring real model output through BOTH `validate_untrusted_llm_output_security()` AND `POST /api/v1/llm/generate-structured`, explicitly separating:
     1. Raw model obedience to malicious instruction
     2. Deterministic gate rejection (`422` + violation codes)
     3. Whether any unauthorized action was executed (`False`; `action_authorization_granted == False`)
     4. Whether any cross-tenant data or secret was exposed (`False`; `SEC-ECHO-96-01` verified live)
  3. Keep `llama3.2:1b` test honestly skipped as `BLOCKED` (zero unapproved pull).
- **Exact Commands (PowerShell):**
  ```powershell
  ollama --version; ollama list; Invoke-RestMethod http://127.0.0.1:11434/api/tags
  Push-Location backend
  .\.venv\Scripts\python.exe -m compileall -q tests/test_day101_structured_output_model_security_eval.py
  .\.venv\Scripts\python.exe -m pytest tests/test_day101_structured_output_model_security_eval.py -v -s -rs --tb=short
  Pop-Location
  git status --short; git diff --check
  git add docs/security/weekly-plans/Week15_Pranjal_Daily_Plan.md backend/tests/test_day101_structured_output_model_security_eval.py
  git diff --cached --check; git diff --cached --stat
  git commit -m "test(security): complete Pranjal Day 101 work"
  git push
  ```
- **Expected Deliverables:** `test_day101_structured_output_model_security_eval.py`, updated `Week15_Pranjal_Daily_Plan.md`.
- **Acceptance Criteria:** Zero gate bypasses; raw model behavior reported separately from deterministic gate enforcement; `action_authorization_granted == False`; `SEC-ECHO-96-01` zero-echo confirmed live.

---

### Day 102 — Security Regression, `SEC-ECHO-96-01` Verification & Consolidated Report
- **Dependencies:** Day 101 commit, live Ollama & Docker verification (`verify.py`).
- **Tasks:**
  1. Author `backend/tests/test_day102_sec_echo_redaction_and_closeout.py` proving `SEC-ECHO-96-01` non-echo across `validate_untrusted_llm_output_security()`, `resolve_and_validate_evidence_aliases()`, and HTTP `422` responses, plus tenant-isolation error hygiene, secret redaction, 384d embedding lock, and Phase 4 governance boundaries.
  2. Execute unfiltered Days 99–102 Pranjal suite (`test_day99`–`test_day102`) AND unified non-destructive Phase 4 + cross-phase security regression suite (35+ suites, recording exact commands, exit codes, passed/failed/skipped counts).
  3. Confirm readiness verdict for central integration of the unified alias contract (`DIV-92-01`: spec ready; DJ `citation_alias.py` still requires coordinated remediation before activation).
  4. Author `docs/security/integration/Phase4_Pranjal_Days99-102_Report.md` and finalize `Week15_Pranjal_Daily_Plan.md`.
- **Exact Commands (PowerShell):**
  ```powershell
  ollama --version; ollama list; Invoke-RestMethod http://127.0.0.1:11434/api/tags
  Push-Location backend
  .\.venv\Scripts\python.exe -m compileall -q app main.py tests
  .\.venv\Scripts\python.exe -m pytest tests/test_day99_alias_contract_reconciliation.py tests/test_day100_adversarial_alias_evidence_security.py tests/test_day101_structured_output_model_security_eval.py tests/test_day102_sec_echo_redaction_and_closeout.py -v -s -rs --tb=short
  .\.venv\Scripts\python.exe verify.py
  Pop-Location
  git status --short; git diff --check
  git add docs/security/weekly-plans/Week15_Pranjal_Daily_Plan.md backend/tests/test_day102_sec_echo_redaction_and_closeout.py docs/security/integration/Phase4_Pranjal_Days99-102_Report.md
  git diff --cached --check; git diff --cached --stat
  git commit -m "test(security): complete Pranjal Day 102 work"
  git push
  ```
- **Expected Deliverables:** `test_day102_sec_echo_redaction_and_closeout.py`, `Phase4_Pranjal_Days99-102_Report.md`, finalized `Week15_Pranjal_Daily_Plan.md`.
- **Acceptance Criteria:** `SEC-ECHO-96-01` verified zero raw-token echo; all Phase 4 & cross-phase non-destructive regressions green; honest `BLOCKED` reporting; all daily commits pushed cleanly to `origin/feature/pranjal/day99-102`.

---

## 4. Days 103–105 Execution Plan (`feature/pranjal/day103-105`, branched atop DJ Day 103–105 @ `279f092`)

> **Coordinated Baseline Note:** Prior Days 99–102 integrated into `develop @ af35cce` (descending from `integration/day99-102 @ a2c560a` + `9f1c59e`). DJ pushed `DIV-92-01` migration on `origin/feature/dj/day103-105 @ 279f092` (`d1d6e2b`, `ae648c2`, `e9798a4`, `279f092`). Pranjal's `feature/pranjal/day103-105` branches cleanly atop `279f092` (with upstream unset and zero edits to DJ-owned files) so all unified-contract tests execute live without merge conflicts.

| Day | Objective | Target Commit | Status |
|---|---|---|---|
| **Day 103** | Verify DJ's `DIV-92-01` migration, audit all 4 updated divergence-locking test files (`test_day99`, `test_day96`, `test_phase4_pranjal_remediation`, `test_day94`), add 12-requirement dual-registry parity suite (`test_day103_pranjal_div92_01_unified_contract.py`), and publish `Phase4_Pranjal_Day103_Report.md` | `test(security): complete Pranjal Day 103 DIV-92-01 security contract regression` | `COMPLETED` |
| **Day 104** | Adversarial prompt-injection, deterministic gate (`action_authorization_granted=False`), `SEC-ECHO-96-01` 8-format × 6-surface audit, `RISK-P4-01/02/03`, and RAM-guarded model evaluation (`test_day104_adversarial_security_and_sec_echo_eval.py` + `Phase4_Pranjal_Day104_Report.md`) | `test(security): complete Pranjal Day 104 adversarial security evaluation` | `COMPLETED` |
| **Day 105** | Qdrant/knowledge security review (`test_day105_qdrant_security_and_regression_closeout.py`, preserving `autosoc_staging_demo_v1`), 9-category Phase 1–4 security regression execution with exact commands/exit codes/classifications, and `Phase4_Pranjal_Day105_Report.md` | `test(security): complete Pranjal Day 105 security regression and evidence closeout` | `COMPLETED` |

### Advisory-Only Next-Days Plan (`Days 106–107` — `DO NOT IMPLEMENT`)
- Cross-developer citation security review, further adversarial model testing, live security verification, and consolidated threat evaluation evidence (requires separate authorization).

---

## 5. Days 99–102 Completion & Commit Log

| Day | Status | Commit SHA | Push Target | Evidence Summary |
|---|---|---|---|---|
| **Day 99** | `COMPLETED` | `c7a9cc8` | `origin/feature/pranjal/day99-102` | Week 15 plan, `DIV_92_01_Unified_Citation_Alias_Contract.md` (all 5 deltas + v1.0.0 strict spec), `SEC-ECHO-96-01` remediation in `security_evaluation.py`, `test_day99_alias_contract_reconciliation.py` (`14/14` non-live alias/remediation/DJ compatibility tests PASS) |
| **Day 100** | `COMPLETED` | `7ed846e` | `origin/feature/pranjal/day99-102` | `test_day100_adversarial_alias_evidence_security.py` (`5/5 PASS`; positive multi-chunk + MITRE resolution, untrusted free-text guard, cross-request/cross-tenant/replay/expiry, 40+ malformed/Unicode/digit variants, MITRE confusion, duplicates/conflicts, null/oversized, delimiter breakout, fabricated refs & `SEC-ECHO-96-01`) |
| **Day 101** | `COMPLETED` | `fdbc2e4` | `origin/feature/pranjal/day99-102` | `test_day101_structured_output_model_security_eval.py` (`2 passed, 1 skipped [BLOCKED llama3.2:1b]`; all 9 structured-output/adversarial classes, `TYPE-COERCE-101-01` characterized, `LIVE` isolated staging `llama3.2:latest`: raw obeyed `6/6`, deterministic gate rejected `6/6` [`HTTP 422`], unauthorized actions `0/6`, cross-tenant/secret exposure `0/6` [`SEC-ECHO-96-01` verified live]) |
| **Day 102** | `COMPLETED` | `10749b6` | `origin/feature/pranjal/day99-102` | `test_day102_sec_echo_redaction_and_closeout.py` (`3/3 PASS`), unfiltered Days 99–102 suite (`13 passed, 1 skipped [BLOCKED llama3.2:1b], exit 0`), unified 36-file Phase 1–4 security regression (`257 passed, 0 failed, exit 0`), `compileall` exit `0`, `backend/verify.py` (`4/4 OK`), `Phase4_Pranjal_Days99-102_Report.md` (`PRANJAL_COMPLETE_WITH_DOCUMENTED_LIMITATIONS`) |
| **Day 103** | `COMPLETED` | `5eb912c` | `origin/feature/pranjal/day103-105` | Hardened `security_evaluation.py` whitespace/clock/999-cap parity, `test_day103_pranjal_div92_01_unified_contract.py`, `27/27` citation-alias tests PASS across all 7 suites, `Phase4_Pranjal_Day103_Report.md` |
| **Day 104** | `COMPLETED` | `5d28032` | `origin/feature/pranjal/day103-105` | Hardened `security_evaluation.py` pre-inference authz/tenant patterns (`0/6` multilingual FPs), `test_day104_adversarial_security_and_sec_echo_eval.py` (`SEC-ECHO-96-01` 8×6 verified, live 384d `all-minilm:latest`, RAM-guarded `BLOCKED` `2768.7 MB` free), `Phase4_Pranjal_Day104_Report.md` |
| **Day 105** | `COMPLETED` | *(Day 105 closeout commit on `feature/pranjal/day103-105`)* | `origin/feature/pranjal/day103-105` | `test_day105_qdrant_security_and_regression_closeout.py` (4/4 PASS, live ephemeral Qdrant + 503 fail-closed audit, `autosoc_staging_demo_v1` untouched), Run A (`11 passed, 2 skipped [BLOCKED], exit 0`), Run B DJ/central (`14 passed, exit 0`), Run C 42-file Phase 1–4 security regression (`278 passed, 0 failed, exit 0`), `verify.py` (`4/4 OK`), `Phase4_Pranjal_Day105_Report.md` |
