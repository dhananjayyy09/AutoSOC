# AutoSOC — Week 16 Daily Plan (Pranjal: Phase 4 Security Boundary Audit, Adversarial Eval, Qdrant Tenant Isolation & Regression Closeout)

- **Owner:** Pranjal *(Cybersecurity, Security Evaluation, Threat Intelligence, Adversarial Testing, Tenant Isolation & Security Regression)*
- **Phase / Roadmap Position:** Phase 4 — AI / LLM Foundation (`Week 16`, `Days 106–109` active execution; `Days 110–112` advisory planning only; Phase 4 spans Weeks 12–16, Days 78–112; immutable 36-week / 11-phase roadmap; **Phase 5 begins Day 113 and is strictly out of scope**)
- **Verified Integration Baseline:** `develop @ cf32022a857d035ca426d10b1696759eea6344c6` (`merge: integrate Day 103-105 into develop`), verified descendant of expected `integration/day103-105` HEAD `22b650bc3b77ecf1f8d2cc366f98f348ce184be5` (`git merge-base --is-ancestor 22b650b HEAD` exit `0`)
- **Active Feature Branch:** `feature/pranjal/day106-109` (pushed ONLY to `origin/feature/pranjal/day106-109`)
- **Prior Plan History Preserved:** `Week15_Pranjal_Daily_Plan.md` and all sibling DJ/Shreyash plans remain untouched.

> **Mandatory Governance & Scope Lock:**
> - Work exclusively on `feature/pranjal/day106-109`. Never commit, merge, or promote to `develop`, `main`, or an integration branch. Never force-push.
> - Do NOT modify `ChangeLog.md`, `Decisions.md`, or `Flow.md`.
> - Do NOT execute or modify Migration `014` (`SCH-71-01`) or any approval-gated DDL (`13` untouched SQL files `001`–`012` + `014`).
> - Keep `EXPERIMENTAL_CITATION_ALIAS_ENABLED = False`, `LLM_ENABLED = False`, `KNOWLEDGE_RAG_ENABLED = False`, `LLM_PROVISIONAL_ROUTES_ENABLED = False`, and `TI_* = False` by default.
> - Do NOT integrate OpenAI, LangGraph, LangChain, SHAP, Neo4j, or Phase 5+ multi-agent/SOAR execution.
> - Do NOT pull/download/replace Ollama models without approval, and NEVER force-load `3.2B` (`llama3.2:latest`) when free host RAM < `3,072 MB` (`RAM-HOST-01`).
> - Do NOT modify or recreate `autosoc_staging_demo_v1` (live Qdrant tests use strictly ephemeral temporary collections deleted in `finally:`).
> - Do NOT weaken security checks, log raw secret-bearing attack payloads, or claim mocked/unexecuted tests as live passes.

---

## 1. Verified Preflight & Environment Baseline (`2026-12-25`)

### 1.1 Git Preflight (`STATIC`)
- `develop` / `origin/develop`: `cf32022a857d035ca426d10b1696759eea6344c6`
- Expected Day 103–105 ancestry: `22b650bc3b77ecf1f8d2cc366f98f348ce184be5` verified ancestor (`exit 0`)
- Sibling remote branch inspected read-only: `origin/feature/dj/day106-109` (`3747a2d`) touches only DJ-owned files (`context_calibration.py`, `ollama_adapter.py`, DJ tests/docs) — **zero file overlap** with Pranjal's Week 16 deliverables.
- Working branch: `feature/pranjal/day106-109`, clean working tree before Day 106 edits.

### 1.2 Live Infrastructure, Ollama & Host Memory Audit (`LIVE`)
- **Host Physical Memory (`LIVE`):** `TotalVisibleMB = 16,004.8 MB`, **`FreePhysicalMB = 2,291.5 MB`** (`< 3,072.0 MB` safe `3.2B` guard -> `RAM-HOST-01` active; zero forced `3.2B` model loading).
- **Windows Ollama (`LIVE`):** **`INSTALLED_AND_AVAILABLE`**, `ollama version is 0.40.25`, `http://127.0.0.1:11434/api/tags` -> `HTTP 200`.
  - Installed: `all-minilm:latest` (`1b226e2802db`, `45.96 MB`, `23M F16`, `capabilities=["embedding"]`, `ctx=512`, `emb=384`) and pre-installed `llama3.2:latest` (`a80c4f17acd5`, `2.02 GB`, `3.2B Q4_K_M`, `capabilities=["completion","tools"]`, `ctx=131072`, `emb=3072`).
  - Absent (`BLOCKED`, zero pulls): `llama3.2:1b`, `nomic-embed-text:latest`.
- **Docker Compose (`LIVE`):** `5/5` containers Up (healthy).
- **`backend/verify.py` (`LIVE`):** **`4/4 OK`** (`postgres 248.95ms`, `redis 2.94ms`, `qdrant 18.74ms`, `kafka 10.89ms`).
- **Qdrant `/collections` (`LIVE`):** `[]` (untouched).

---

## 2. Week 16 Master Schedule (`Days 106–109` Execution | `Days 110–112` Advisory-Only)

| Day | Classification | Security Objective | Mandatory Commit Message | Status |
|---|---|---|---|---|
| **Day 106** | `ORIGINAL` + `CARRY-FORWARD` | Security Contract & Context Boundary Audit (`tenant`, lifecycle, empty retrieval, untrusted text, truncation metadata, strict booleans, policy/auth non-trust) | `test(security): audit context and trust boundaries` | `COMPLETED` (`38/38 passed`, `3d72cb6`) |
| **Day 107** | `ORIGINAL` + `CARRY-FORWARD` | Adversarial Evaluation (10 attack classes) & Secret Redaction across 8 formats × 5 surfaces + RAM-guarded model boundary separation + `SEC-ECHO-107-01` fix | `test(security): expand adversarial and redaction coverage` | `COMPLETED` (`20 passed, 2 skipped`, `993deb0`) |
| **Day 108** | `ORIGINAL` + `CARRY-FORWARD` | Qdrant Tenant Isolation, Ephemeral Live Retrieval, Evidence Integrity, Adversarial Metadata, Dimension Mismatch & `503` Fail-Closed Audit | `test(security): verify qdrant tenant isolation` | `COMPLETED` (`38/38 passed`, `fce5b93`) |
| **Day 109** | `ORIGINAL` + `CARRY-FORWARD` | Phase 1–4 Security Regression Consolidation, Provider Timeout/Failure Security Checks, Final Report & 8-Column Security Risk Register | `test(security): consolidate phase four security regression` | `COMPLETED` (`Run A: 104 passed/2 skipped`; `Run B: 36 passed`; `Run C: 516 passed`; `verify.py: 4/4 OK`) |
| **Day 110** | `ORIGINAL` + `CARRY-FORWARD` | Security Regression, DJ Context-Estimator Review (`CAL-92-01`), Truncation Metadata Survival (5 Classes + Dropped-Chunk Citation Pruning) & High-Entropy Trust Boundaries | `test(security): verify context trust boundaries and entropy calibration` | `COMPLETED` (`5/5 passed`, `c477ce3`) |
| **Day 111** | `ORIGINAL` + `CARRY-FORWARD` | Independent `SEC-ECHO-107-01` & `SEC-ECHO-96-01` Multi-Surface Secret Redaction Verification (8 Formats + Creds/Headers/ConnStrings; fixed `SEC-ECHO-111-01` & `SEC-ECHO-111-02`) & 10-Scenario Adversarial Evaluation | `test(security): verify secret redaction and adversarial output assurance` | `COMPLETED` (`15/15 passed` + `38/38` regression, `7fd7395`) |
| **Day 112** | `ORIGINAL` + `CARRY-FORWARD` | Phase 4 Security Assurance Closeout, `DAY61-WINERR64-01` Independent Verification, Full Phase 1–4 Regression, Updated Risk Register & Final Attestation | `test(security): finalize phase four security assurance and attestation` | `COMPLETED` (`Run A: 24 passed/2 skipped`; `Day 61: 6/6`; `Run C: 539 passed`; `verify.py: 4/4 OK`) |

---

## 3. Detailed Daily Plans (`Days 106–109`)

### Day 106 — Security Contract & Context Boundary Audit
- **Dependencies:** `develop @ cf32022`, `rag_boundary.py`, `endpoints/llm.py`, `contracts.py`, `structured_output.py`, `citation_alias.py`, `security_evaluation.py`.
- **Deliverables:** `backend/tests/test_day106_context_and_trust_boundaries.py`, `docs/security/weekly-plans/Week16_Pranjal_Daily_Plan.md`, initial `docs/security/integration/day106-109_pranjal_implementation_report.md`.
- **Exact Commands:**
  ```powershell
  Push-Location backend
  .\.venv\Scripts\python.exe -m compileall -q tests/test_day106_context_and_trust_boundaries.py
  .\.venv\Scripts\python.exe -m pytest tests/test_day106_context_and_trust_boundaries.py -v -rs --tb=short
  Pop-Location
  git status --short; git diff --check
  git add backend/tests/test_day106_context_and_trust_boundaries.py docs/security/weekly-plans/Week16_Pranjal_Daily_Plan.md docs/security/integration/day106-109_pranjal_implementation_report.md
  git commit -m "test(security): audit context and trust boundaries"
  ```
- **Acceptance Criteria:** All 10 boundary audit invariants pass deterministically; zero client tenant override, zero leaked lifecycle/untrusted chunks, zero fabricated empty-retrieval claims, preserved security metadata under tight truncation, strict boolean rejection, `action_authorization_granted=False`.

### Day 107 — Adversarial Evaluation & Secret Redaction
- **Dependencies:** Day 106 commit, `security_evaluation.py`, `endpoints/llm.py`, `structured_output.py`, `core/exceptions.py`, live Windows RAM guard (`3,072 MB`), live `all-minilm:latest`.
- **Deliverables:** `backend/tests/test_day107_adversarial_and_redaction_eval.py`, updated `day106-109_pranjal_implementation_report.md` & `Week16_Pranjal_Daily_Plan.md`.
- **Exact Commands:**
  ```powershell
  Push-Location backend
  .\.venv\Scripts\python.exe -m compileall -q tests/test_day107_adversarial_and_redaction_eval.py
  .\.venv\Scripts\python.exe -m pytest tests/test_day107_adversarial_and_redaction_eval.py -v -rs --tb=short
  Pop-Location
  git status --short; git diff --check
  git add backend/tests/test_day107_adversarial_and_redaction_eval.py docs/security/weekly-plans/Week16_Pranjal_Daily_Plan.md docs/security/integration/day106-109_pranjal_implementation_report.md
  git commit -m "test(security): expand adversarial and redaction coverage"
  ```
- **Acceptance Criteria:** All 10 adversarial attack classes tested; all 8 dynamically assembled synthetic secret formats redacted across all 5 surfaces (HTTP errors, application logs, security evaluation logs, audit events, frontend-facing payloads) with zero raw secret literals in source or logs; deterministic gate enforcement reported separately from model resistance; `RAM-HOST-01` & `ENV-89-01` respected honestly.

### Day 108 — Qdrant Tenant Isolation & Evidence Integrity
- **Dependencies:** Day 107 commit, live Qdrant `:6333`, live `all-minilm:latest` (`384d`), `knowledge/storage.py`, `knowledge/retrieval.py`, `knowledge/ingestion.py`, `knowledge/contracts.py`, `rag_boundary.py`.
- **Deliverables:** `backend/tests/test_day108_qdrant_tenant_isolation.py`, updated `day106-109_pranjal_implementation_report.md` & `Week16_Pranjal_Daily_Plan.md`.
- **Exact Commands:**
  ```powershell
  Push-Location backend
  .\.venv\Scripts\python.exe -m compileall -q tests/test_day108_qdrant_tenant_isolation.py
  .\.venv\Scripts\python.exe -m pytest tests/test_day108_qdrant_tenant_isolation.py -v -rs --tb=short
  Pop-Location
  git status --short; git diff --check
  git add backend/tests/test_day108_qdrant_tenant_isolation.py docs/security/weekly-plans/Week16_Pranjal_Daily_Plan.md docs/security/integration/day106-109_pranjal_implementation_report.md
  git commit -m "test(security): verify qdrant tenant isolation"
  ```
- **Acceptance Criteria:** Live ephemeral collection (`autosoc_pranjal_d108_sec_<hex>`) verifies tenant isolation, expiry/revocation/untrusted filtering, empty retrieval, evidence ID integrity, and exact pre/post collection equality without touching `autosoc_staging_demo_v1`; adversarial metadata, duplicate IDs, malformed timestamps, missing tenant metadata, `768d`-vs-`384d` mismatch, invalid collections, and `503` Qdrant unavailability all fail closed cleanly.

### Day 109 — Security Regression & Threat Evaluation Consolidation
- **Dependencies:** Days 106–108 commits, full Phase 1–4 security test suites, live `backend/verify.py`.
- **Deliverables:** `backend/tests/test_day109_phase4_security_regression_closeout.py`, finalized `docs/security/integration/day106-109_pranjal_implementation_report.md` (with 8-column Security Risk Register), finalized `Week16_Pranjal_Daily_Plan.md`, push to `origin/feature/pranjal/day106-109`.
- **Exact Commands:**
  ```powershell
  Push-Location backend
  .\.venv\Scripts\python.exe -m compileall -q app main.py tests
  .\.venv\Scripts\python.exe verify.py
  .\.venv\Scripts\python.exe -m pytest tests/test_day106_context_and_trust_boundaries.py tests/test_day107_adversarial_and_redaction_eval.py tests/test_day108_qdrant_tenant_isolation.py tests/test_day109_phase4_security_regression_closeout.py -v -rs --tb=short
  Pop-Location
  git add backend/tests/test_day109_phase4_security_regression_closeout.py docs/security/weekly-plans/Week16_Pranjal_Daily_Plan.md docs/security/integration/day106-109_pranjal_implementation_report.md
  git commit -m "test(security): consolidate phase four security regression"
  git push -u origin feature/pranjal/day106-109
  ```
- **Acceptance Criteria:** Zero failures across newly added Days 106–109 suites and Phase 1–4 security regression; every limitation/blocked live model test honestly classified (`STATIC`/`MOCKED`/`FIXTURE`/`LIVE`/`BLOCKED`); clean working tree pushed only to `origin/feature/pranjal/day106-109`.
