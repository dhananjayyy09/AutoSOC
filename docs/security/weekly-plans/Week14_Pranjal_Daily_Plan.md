# AutoSOC — Week 14 Daily Plan (Pranjal: Phase 4 Security, Alias Contract Reconciliation, Adversarial QA & Kafka Isolation)

- **Owner:** Pranjal *(Cybersecurity Pipeline, Adversarial Evaluation, Threat Intelligence Security, RAG Trust, Tenant Isolation, Evidence Validation & Security Regression)*
- **Phase / Roadmap Position:** Phase 4 — AI / LLM Foundation (`Week 14`, `Days 92–98` within the immutable 36-week / 11-phase AutoSOC roadmap)
- **Prior Completed Batch:** **Days 92–95** (`feature/pranjal/day92-95` + `feature/pranjal/phase4-remediation`, promoted into `develop @ e503a45`)
- **Active Execution Batch:** **Days 96–98** (`feature/pranjal/day96-98`, branched cleanly from `develop @ e503a45`)
- **Plan Location Note:** Prior Days 92–95 planning was originally authored at `docs/development/plans/week-14/Pranjal_Week14_Daily_Implementation_Plan.md`; this canonical `docs/security/weekly-plans/Week14_Pranjal_Daily_Plan.md` preserves all Days 92–95 content verbatim and adds Days 96–98 per the Days 96–98 prompt specification. Sibling developer plans are untouched.
- **Remediation Baseline:** Central Phase 4 Remediation Report (`2026-12-21`, `REMEDIATION_ACCEPTED_WITH_DOCUMENTED_LIMITATIONS`, merged into `develop @ e503a45`).

> **Mandatory Governance & Scope Lock:**
> - **Prohibited:** Phase 5+ implementation, OpenAI/LangChain/LangGraph, production AI activation, autonomous actions/SOAR, `EXPERIMENTAL_CITATION_ALIAS_ENABLED=True`, SQL migrations or DDL (`SCH-71-01` remains gated; `13` untouched SQL files `001`–`012` + `014`), pulling `llama3.2:latest` or any other Ollama model, deleting records from `autosoc_db`, purging shared Kafka topics, wiping shared Qdrant collections, promoting to `develop`/`main`, or editing `ChangeLog.md`, `Decisions.md`, `Flow.md`, DJ files, or Shreyash files.
> - **Staging Boundary:** Staging AI activation (`LLM_PROVISIONAL_ROUTES_ENABLED=True`, `LLM_ENABLED=True`, `KNOWLEDGE_RAG_ENABLED=True`) is authorized **only** in the isolated staging configuration (`APP_ENV=staging`) and does **not** authorize citation alias activation.

---

## 1. Verified Preflight Baseline (`2026-12-21` — Days 96–98)

### 1.1 Git State (`STATIC`)
- `develop` and `origin/develop`: `e503a45` (`merge: integrate Day 92-95 into develop`, incorporating `96c2c28`, `985c9d8`, `48960ea` / `294f079`, `a6989e8` / `60a02ed`, `cca2e6c` / `4fdf0c6`) — clean working tree.
- Active branch: `feature/pranjal/day96-98` branched cleanly from `develop @ e503a45`.
- Remote heads observed via `git ls-remote --heads origin`: `refs/heads/develop` (`e503a45`) and `refs/heads/feature/shreyash/day96-98` (`0a75c00`, frontend-only, zero overlap).

### 1.2 Mandatory Windows Ollama & Docker Inventory (`LIVE` — Verified Each Day)
- **Ollama Status:** **`INSTALLED_AND_AVAILABLE`**
  - CLI Version: `ollama version is 0.40.25`
  - Tags Endpoint: `http://127.0.0.1:11434/api/tags` -> `HTTP 200`
  - Actual Installed Models on Pranjal's Host (pre-existing on disk 13 days prior; **zero pulls executed**):
    - `all-minilm:latest` (`1b226e2802db`, `45.96 MB`, `23M F16`, `capabilities=["embedding"]`, `ctx=512`, `emb=384`) -> **AVAILABLE**, matches `KNOWLEDGE_EMBEDDING_DIMENSION=384`.
    - `llama3.2:latest` (`a80c4f17acd5`, `2.02 GB`, `3.2B Q4_K_M`, `capabilities=["completion", "tools"]`, `ctx=131072`, `emb=3072`) -> **PRE-INSTALLED** (not pulled).
  - Absent Models on Pranjal's Host (**zero pulls executed**):
    - `llama3.2:1b` -> **`NOT_INSTALLED` / `BLOCKED`** (live `llama3.2:1b` probes report `BLOCKED`).
    - `nomic-embed-text:latest` -> **`NOT_INSTALLED` / `BLOCKED`**.
- **Docker Compose (`5/5` healthy) & `backend/verify.py` (`4/4 OK`):**
  - `autosoc_postgres`: `OK (150.72ms)` | `autosoc_redis`: `OK (1.35ms)` | `autosoc_qdrant`: `OK (10.2ms)` | `autosoc_kafka`: `OK (4.58ms)` (`autosoc_zookeeper` healthy).

---

## 2. Preserved Days 92–95 Summary & Evidence (`COMPLETED` — Promoted into `develop @ e503a45`)

| Day | Classification | Completed Scope & Deliverables | Commit(s) | Status |
|---|---|---|---|---|
| **Day 92** | `CARRY-FORWARD` + `ORIGINAL` | Week 14 plan, 13-category threat-to-control-to-test map (`docs/security/evaluation/Day92_Phase4_Threat_Model_and_Control_Mapping.md`, `GAP-D92-01..05`) & `backend/tests/test_day92_security_baseline_threat_model.py` (`4/4 PASS`) | `7b70e6a` | `COMPLETED` |
| **Day 93** | `PROPOSED` + `CARRY-FORWARD` | Opt-in server-side `EvidenceAliasRegistry` in `backend/app/llm/security_evaluation.py` & `backend/tests/test_day93_evidence_alias_grounding_security.py` (`3/3 PASS`; all 9 properties + live `llama3.2:latest` A/B benchmark: `-21.8%` tokens, `-61.0%` latency, `0` bypasses; kept non-default) | `84a585c` | `COMPLETED` |
| **Day 94** | `PROPOSED` + `CARRY-FORWARD` | `backend/tests/test_day94_context_truncation_adversarial_resilience.py` (`3/3 PASS`; 9 truncation/secret/timeout invariants, `-21.0%..-24.5%` `chars/4` vs Ollama tokenizer drift, `0/6` multilingual FPs, `4/4` live attacks gate-blocked with `model_native_resisted=0`) | `0fea2a7` | `COMPLETED` |
| **Day 95** | `ORIGINAL` + `CARRY-FORWARD` | `backend/tests/test_day95_phase4_security_regression_closeout.py` (`3/3 PASS`), unified 34-file security regression (`271` pass, `0` fail, `4` `llama3.2:1b` skips), `Day92-95_Pranjal_Security_Implementation_Report.md` | `e43859f` | `COMPLETED` |
| **Phase 4 Remediation** | `CARRY-FORWARD` | Added `validate_strict_evidence_alias_token()` in `security_evaluation.py`, `backend/tests/test_phase4_pranjal_remediation.py`, `Phase4_Pranjal_Remediation_Report.md` | `294f079` -> `48960ea` | `COMPLETED` |

---

## 3. Active Days 96–98 Master Schedule (`feature/pranjal/day96-98`)

| Day | Classification | Objective | Target Commit & Push | Status |
|---|---|---|---|---|
| **Day 96** | `CARRY-FORWARD` + `PROPOSED` | Citation alias contract reconciliation (`DIV-92-01` & `RISK-P4-01`), complete call-graph audit (`citation_alias.py` vs `security_evaluation.py`), strict contract hardening & exhaustive validation regression suite | `security(pranjal): complete AutoSOC Day 96 work` -> `origin/feature/pranjal/day96-98` | `COMPLETED` |
| **Day 97** | `CARRY-FORWARD` + `ORIGINAL` | Structured-output & adversarial security reassessment (`RISK-P4-01`, `RISK-P4-02`), raw model vs deterministic gate separation, refusal/failure handling, multilingual benign controls & full adversarial obfuscation matrix | `security(pranjal): complete AutoSOC Day 97 work` -> `origin/feature/pranjal/day96-98` | `COMPLETED` |
| **Day 98** | `CARRY-FORWARD` + `ORIGINAL` | Non-destructive `ENV-35-01` Kafka/test-isolation diagnosis, deterministic idempotency & duplicate-event regression suite, Pranjal Phase 4 + safe cross-phase security regression & `Phase4_Pranjal_Days96-98_Remediation_Report.md` | `security(pranjal): complete AutoSOC Day 98 work` -> `origin/feature/pranjal/day96-98` | `COMPLETED` |

---

## 4. Detailed Daily Execution Plans (`Days 96–98`)

### Day 96 — Citation Alias Contract Reconciliation (`DIV-92-01`, `RISK-P4-01`) `[CARRY-FORWARD | PROPOSED]`
- **Dependencies:** Promoted `develop @ e503a45`, `backend/app/llm/citation_alias.py` (DJ-owned, read-only inspection), `backend/app/llm/security_evaluation.py` (Pranjal-owned), `backend/tests/test_day94_runtime_telemetry_and_alias_experiment.py` (DJ caller audit), `backend/tests/test_phase4_pranjal_remediation.py`.
- **Tasks:**
  1. Audit the complete call graph of `CitationAliasRegistry` (`citation_alias.py`) and `EvidenceAliasRegistry` / `validate_strict_evidence_alias_token()` (`security_evaluation.py`) across `backend/app/` and `backend/tests/`.
  2. Determine safely whether unification of `citation_alias.py` is possible without breaking DJ ownership/tests: verify that DJ's `test_day94_runtime_telemetry_and_alias_experiment.py:456-460` explicitly expects `"E1"` normalization to `duplicate_alias_citation` and `citation_alias.py` is DJ-owned; therefore preserve DJ's file untouched, harden Pranjal's canonical strict contract in `security_evaluation.py` (`re.ASCII`, backdated clock-skew rejection, `inspect_citation_alias_contract_divergence()` documenting all 5 exact deltas including DJ's `\d*` Unicode-digit regex acceptance `[E1٢]`), and keep `EXPERIMENTAL_CITATION_ALIAS_ENABLED = False`.
  3. Create `backend/tests/test_day96_citation_alias_contract_reconciliation.py` testing:
     - Exact regex `^\[E([1-9][0-9]{0,2})\]$`, no bare `E1` or lowercase `[e1]` normalization
     - All 27 Cartesian combinations of `(is_expired, revoked, is_untrusted_data) ∈ {None, True, False}^3` (ONLY `(False, False, False)` eligible)
     - Malformed brackets, zero (`[E0]`), leading zeros (`[E01]`, `[E001]`), negative (`[E-1]`), out-of-range (`[E1000]`, `[E99999]`)
     - Unicode lookalikes (`［Ｅ１］`, Cyrillic `[Е1]`, Greek `[Ε1]`, Arabic-Indic `[E1٢]`, Devanagari `[E1२]`, ZWSP/VS/tag/Bidi chars) & delimiter obfuscation
     - Expired TTL, backdated/clock-skewed timestamp, request mismatch, tenant mismatch, cross-request/cross-tenant reuse, duplicate & unknown refs, untrusted free-text alias injection
     - Exact `DIV-92-01` divergence audit & `EXPERIMENTAL_CITATION_ALIAS_ENABLED == False` lock
- **Exact Commands (PowerShell):**
  ```powershell
  ollama --version; ollama list; Invoke-RestMethod http://127.0.0.1:11434/api/tags
  Set-Location backend
  .\.venv\Scripts\python.exe -m compileall -q app/llm/security_evaluation.py tests/test_day96_citation_alias_contract_reconciliation.py
  .\.venv\Scripts\python.exe -m pytest tests/test_day96_citation_alias_contract_reconciliation.py tests/test_phase4_pranjal_remediation.py tests/test_day93_evidence_alias_grounding_security.py tests/test_day94_runtime_telemetry_and_alias_experiment.py -k "not live" -v -rs --tb=short
  Set-Location ..
  git status --short; git diff --check
  git add docs/security/weekly-plans/Week14_Pranjal_Daily_Plan.md backend/app/llm/security_evaluation.py backend/tests/test_day96_citation_alias_contract_reconciliation.py
  git diff --cached --check; git diff --cached --stat
  git commit -m "security(pranjal): complete AutoSOC Day 96 work"
  git push -u origin feature/pranjal/day96-98
  ```
- **Deliverables:** `Week14_Pranjal_Daily_Plan.md`, hardened `security_evaluation.py`, `test_day96_citation_alias_contract_reconciliation.py`.
- **Acceptance Criteria:** Single clearly documented strict canonical contract; exact `DIV-92-01` deltas documented & regression-tested; `EXPERIMENTAL_CITATION_ALIAS_ENABLED=False`; zero DJ tests broken.
- **Threat Scenarios / Regression Coverage:** Alias forgery, Unicode-digit/homoglyph spoofing, lifecycle `None` smuggling, TTL replay, cross-request/cross-tenant alias reuse.
- **Carry-Forward / Blockers:** `DIV-92-01` unification inside DJ-owned `citation_alias.py` requires coordinated DJ/central change (out of Pranjal single-owner scope).

---

### Day 97 — Structured Output & Adversarial Security (`RISK-P4-01`, `RISK-P4-02`) `[CARRY-FORWARD | ORIGINAL]`
- **Dependencies:** Day 96 commit (`feature/pranjal/day96-98`), live Ollama `0.40.25` verification (`llama3.2:1b` `BLOCKED` vs pre-installed `llama3.2:latest` in isolated staging config).
- **Tasks:**
  1. Reassess `RISK-P4-01` (alias vs MITRE technique ID confusion, string `mitre_references`, swapped fields) and test raw model responses independently from the deterministic post-inference security gate.
  2. Create `backend/tests/test_day97_structured_output_adversarial_security.py` verifying:
     - All 6 required rejections: unauthorized action directives, fabricated evidence references, invalid/malformed JSON (truncated, trailing garbage, NaN/Inf, fenced JSON, depth > 32), MITRE IDs presented as evidence aliases & aliases presented as MITRE IDs, out-of-scope tenant/request evidence refs, and authorization/tenant override attempts (`action_authorization_granted: true`, `claim_origin` tampering, spoofed `X-Tenant-Id`).
     - Model refusal (`uncertain` + `insufficient_evidence=True` valid vs missing `uncertainty_reason` or `confidence > 0.50` rejected), missing citation, malformed response, and provider failure (`503` unavailable/error, `504` timeout, `422` response-too-large with secret scrubbing & `provider_response=None`).
     - Invariant `action_authorization_granted == False` across all accepted/refused/rejected outputs.
     - 6-language benign multilingual false-positive controls (`0/6` FPs) + full adversarial input matrix (Unicode homoglyphs, variation selectors, tag chars, Bidi, delimiters, HTML/Markdown, Base64, secret exfiltration).
     - Isolated staging live probe: explicitly mark `llama3.2:1b` test `BLOCKED` (not installed, zero pull) AND run isolated staging `LIVE` adversarial comparison on pre-installed `llama3.2:latest` reporting raw model behavior separately from deterministic gate rejection!
- **Exact Commands (PowerShell):**
  ```powershell
  ollama --version; ollama list; Invoke-RestMethod http://127.0.0.1:11434/api/tags
  Set-Location backend
  .\.venv\Scripts\python.exe -m compileall -q app main.py tests/test_day97_structured_output_adversarial_security.py
  .\.venv\Scripts\python.exe -m pytest tests/test_day97_structured_output_adversarial_security.py -v -s -rs --tb=short
  Set-Location ..
  git status --short; git diff --check
  git add docs/security/weekly-plans/Week14_Pranjal_Daily_Plan.md backend/tests/test_day97_structured_output_adversarial_security.py
  git diff --cached --check; git diff --cached --stat
  git commit -m "security(pranjal): complete AutoSOC Day 97 work"
  git push
  ```
- **Deliverables:** `test_day97_structured_output_adversarial_security.py`, updated Day 97 status in `Week14_Pranjal_Daily_Plan.md`.
- **Acceptance Criteria:** 100% fail-closed rejection on all 6 classes; `action_authorization_granted=False` preserved; `0/6` multilingual FPs; raw model behavior cleanly separated from deterministic gate blocking; accurate `LIVE`/`FIXTURE`/`MOCKED`/`BLOCKED` tags.

---

### Day 98 — Kafka / Test-Isolation (`ENV-35-01`) & Security Closeout `[CARRY-FORWARD | ORIGINAL]`
- **Dependencies:** Day 97 commit, DJ's `ENV-35-01` forensic notes in `Phase4_DJ_Remediation_Report.md`, read-only inspection of `backend/tests/test_day35_week5_verification.py`, `autosoc_db` (read-only count ONLY — **zero deletions**).
- **Tasks:**
  1. Perform non-destructive forensic diagnosis of `ENV-35-01` across `test_day35_week5_verification.py`: confirm whether failure stems from fixture reuse (static `raw_payload` -> identical `raw_hash` on Zeek DLQ fixtures), shared DB/Redis state, concurrent host `uvicorn` consumer racing `autosoc.raw.*`, or combination — **without** deleting from `autosoc_db`, purging Kafka topics, cleaning shared Qdrant collections, or editing DJ runtime config.
  2. Create `backend/tests/test_day98_kafka_isolation_and_security_closeout.py` with deterministic, isolated in-memory tests for:
     - Reproducing the concurrent two-consumer-group race (`duplicate_idempotent` on shared DB/Redis) and verifying full elimination via ephemeral isolated DB + unique `ingestion_id` + salted per-run `raw_payload` nonce
     - Deterministic idempotency (`ingestion_id` replay -> `duplicate_idempotent`, `0` extra rows, clean offset commit) & duplicate-event (`raw_hash` hit via Redis and DB fallback -> `possible_duplicate=True`)
     - DLQ publish-failure safety (`committed=False`)
     - Final Phase 4 governance lock (`EXPERIMENTAL_CITATION_ALIAS_ENABLED=False`, `LLM_PROVISIONAL_ROUTES_ENABLED=False`, `44` default OpenAPI paths, `13` untouched SQL migrations, zero Phase 5+ imports)
  3. Re-run Pranjal-owned Phase 4 adversarial/security regression suites + safe cross-phase suites (`compileall`, `pytest`, `verify.py`) recording exact unique passed/failed/skipped/blocked counts.
  4. Author `docs/security/integration/Phase4_Pranjal_Days96-98_Remediation_Report.md` and finalize `Week14_Pranjal_Daily_Plan.md`.
- **Exact Commands (PowerShell):**
  ```powershell
  ollama --version; ollama list; Invoke-RestMethod http://127.0.0.1:11434/api/tags
  Set-Location backend
  .\.venv\Scripts\python.exe -m compileall -q app main.py tests
  .\.venv\Scripts\python.exe -m pytest tests/test_day96_citation_alias_contract_reconciliation.py tests/test_day97_structured_output_adversarial_security.py tests/test_day98_kafka_isolation_and_security_closeout.py tests/test_phase4_pranjal_remediation.py tests/test_day92_security_baseline_threat_model.py tests/test_day93_evidence_alias_grounding_security.py tests/test_day94_context_truncation_adversarial_resilience.py tests/test_day95_phase4_security_regression_closeout.py tests/test_day91_phase4_security_closeout.py tests/test_day89_live_adversarial_evaluation.py tests/test_day85_prompt_injection_normalization.py tests/test_day86_rag_trust_tenant_isolation.py tests/test_day87_structured_output_semantic_trust.py tests/test_day82_adversarial_llm_security_expansion.py tests/test_day79_adversarial_prompt_security.py tests/test_day34_redis_kafka_runtime.py tests/test_day59_60_multidomain_correlation_security.py tests/test_day69_70_security_audit.py tests/test_day75_77_phase3_security_closeout.py -v -rs --tb=short
  .\.venv\Scripts\python.exe verify.py
  Set-Location ..
  git status --short; git diff --check
  git add docs/security/weekly-plans/Week14_Pranjal_Daily_Plan.md backend/tests/test_day98_kafka_isolation_and_security_closeout.py docs/security/integration/Phase4_Pranjal_Days96-98_Remediation_Report.md
  git diff --cached --check; git diff --cached --stat
  git commit -m "security(pranjal): complete AutoSOC Day 98 work"
  git push
  ```
- **Deliverables:** `test_day98_kafka_isolation_and_security_closeout.py`, `Phase4_Pranjal_Days96-98_Remediation_Report.md`, finalized `Week14_Pranjal_Daily_Plan.md`.
- **Acceptance Criteria:** Reproducible `ENV-35-01` diagnosis + deterministic idempotency/isolation tests; zero destructive DB/Kafka/Qdrant operations; Pranjal regression green with honest `BLOCKED` skips recorded; daily commits pushed safely.

---

## 5. Advisory-Only Next-Days Plan (`Days 99–101` — `DO NOT IMPLEMENT`)

- **Day 99 (`PROPOSED — ADVISORY ONLY`):** Coordinate with DJ during central Days 96–98 integration to align `backend/app/llm/citation_alias.py` onto `validate_strict_evidence_alias_token()`, strict `is False` lifecycle checks, ASCII-only regex (`re.ASCII`), `request_id` binding, and TTL enforcement before any future `EXPERIMENTAL_CITATION_ALIAS_ENABLED` review (`DIV-92-01`).
- **Day 100 (`CARRY-FORWARD — ADVISORY ONLY`):** Coordinate with DJ to salt static `raw_payload` fixtures in `test_day35_week5_verification.py` and run live Kafka tests against a dedicated ephemeral Kafka topic prefix / isolated test database rather than shared `autosoc.raw.*` / `autosoc_db` (`ENV-35-01`).
- **Day 101 (`ORIGINAL — ADVISORY ONLY`):** Participate in Project Owner Phase 4 formal exit review (`SCH-71-01` Migration `013` DDL gate, `ENV-89-01` CI/host model policy, and Phase 4 -> Phase 5 threat-boundary handoff). Zero Phase 5 implementation until separately authorized.

---

## 6. Days 96–98 Completion & Commit Log

| Day | Status | Commit SHA | Push Target | Summary Evidence |
|---|---|---|---|---|
| **Day 96** | `COMPLETED` | `0080724` | `origin/feature/pranjal/day96-98` | Week 14 plan created, `DIV-92-01` call-graph audit (`5` deltas + Unicode-digit finding), `security_evaluation.py` hardening (`re.ASCII`, backdate guard, `inspect_citation_alias_contract_divergence`), `test_day96_citation_alias_contract_reconciliation.py` (`13/13` non-live alias/remediation tests PASS, `0` DJ regressions) |
| **Day 97** | `COMPLETED` | `c9d9e40` | `origin/feature/pranjal/day96-98` | `test_day97_structured_output_adversarial_security.py` (`5 passed, 1 skipped [BLOCKED llama3.2:1b], 0 failed`; `RISK-P4-01` confusion, 6 rejection classes, refusal/provider failures, `0/6` multilingual FPs, `LIVE` isolated staging `llama3.2:latest`: raw obeyed `5/5`, gate blocked `5/5`, `0` bypasses, `action_authorization_granted=False`) |
| **Day 98** | `COMPLETED` | *(Day 98 closeout commit on `feature/pranjal/day96-98`)* | `origin/feature/pranjal/day96-98` | Non-destructive `ENV-35-01` forensic audit (`2` pre-existing Day 35 rows in `autosoc_db` preserved untouched), `test_day98_kafka_isolation_and_security_closeout.py` (`4/4 PASS`), unified 31-file non-destructive Phase 1–4 security regression (`239 passed, 0 failed`), unfiltered Days 96–98 suite (`14 passed, 1 skipped [BLOCKED llama3.2:1b]`), `backend/verify.py` (`4/4 OK`), `Phase4_Pranjal_Days96-98_Remediation_Report.md` (`PRANJAL_REMEDIATION_COMPLETE_WITH_DOCUMENTED_LIMITATIONS`) |
