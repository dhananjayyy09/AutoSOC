# AutoSOC Phase 4 — DJ Day 103 Implementation Report (`DIV-92-01` Strict Citation Alias Contract)

- **Developer / Role:** DJ *(Architecture, Backend Engineering, AI/LLM Integration, Security Logic, Citation Alias Runtime & Reliability)*
- **Roadmap Position:** Phase 4 — AI / LLM Foundation (`Week 15`, `Day 103`, immutable 36-week / 11-phase roadmap)
- **Feature Branch:** `feature/dj/day103-105` (branched from `develop` / `origin/develop @ af35cceefd51f56ee6cff6427b0cede10c865bed`, which descends directly from `integration/day99-102 @ 9f1c59e` and `a2c560a`)
- **Feature Flag State:** `EXPERIMENTAL_CITATION_ALIAS_ENABLED = False` *(unchanged; zero production or staging route wiring)*
- **Status:** **`COMPLETED`** *(coordinated updates to the 4 pre-existing divergence-locking test files and `inspect_citation_alias_contract_divergence()` are scoped to Day 104 per plan)*

---

## 1. Scope & Changes Delivered (`STATIC`)

Modified [citation_alias.py](file:///C:/Users/ALG/Documents/vs%20code/pro/autosoc/backend/app/llm/citation_alias.py) to enforce all five `DIV-92-01` v1.0.0 contract invariants and eliminate raw-token reflection (`SEC-ECHO-96-01`):

1. **Strict ASCII Alias Syntax (`DIV-92-01` #1 & #2):** Removed `_ALIAS_TOKEN_RE` (`re.IGNORECASE`, non-ASCII `\d*`) and removed `.strip()` normalization from `_normalize_alias_token()`; all syntax checks now delegate directly to `app.llm.security_evaluation.validate_strict_evidence_alias_token()` (`^\[E([1-9][0-9]{0,2})\]$`, `re.ASCII`, `[E1]`..`[E999]` only). Tightened `CitationAliasEntry.alias` bounds to `min_length=4, max_length=6`.
2. **Strict Lifecycle Eligibility (`DIV-92-01` #3):** Updated `CitationAliasRegistry.from_rag_bundle()` from `is True` exclusion checks to explicit fail-closed requirements: `is_operational_eligible is True`, `is_expired is False`, `revoked is False`, and `is_untrusted_data is False`, plus `RAG_CITATION_RE.fullmatch(canonical)` and cap `<= 999`.
3. **Immutable Request Binding (`DIV-92-01` #4):** Added mandatory strict ASCII `request_id` validation (`_STRICT_REQUEST_ID_RE`, no surrounding whitespace) on `CitationAliasRegistry.__init__()`, `from_rag_bundle()`, `resolve_alias()`, and `resolve_and_validate_aliased_security_output()`, rejecting cross-request reuse with `alias_request_scope_mismatch`.
4. **Finite Monotonic TTL & Expiry (`DIV-92-01` #5):** Enforced `0 < ttl_seconds <= 3600` (rejecting `bool`, `NaN`, `Inf`, `<= 0`, `> 3600`), immutable `issued_at_monotonic` / `expires_at_monotonic`, `is_expired(now_monotonic=...)`, backdated clock-skew rejection (`alias_registry_not_yet_valid`), expired rejection (`alias_registry_expired`), and non-finite/`bool` clock fail-closed handling.
5. **Raw-Token Redaction (`SEC-ECHO-96-01`, line `186` + all sibling messages):** Removed raw `{raw_alias}`, `{norm}`, `{norm_sup}`, `{entry.alias}`, `{chunk.chunk_id}`, and `{expected_tenant_id}` interpolation from every exception and `StructuredFieldIssue` message in `citation_alias.py`, substituting static descriptions and positional indexes (`index={ref_idx}` / `index={s_idx}`).

Added [test_day103_citation_alias_strict_contract.py](file:///C:/Users/ALG/Documents/vs%20code/pro/autosoc/backend/tests/test_day103_citation_alias_strict_contract.py) covering strict syntax, lifecycle exclusion, request/tenant binding, TTL/expiry/clock skew, cross-request reuse, and zero raw-token reflection.

---

## 2. Verification Evidence (`FIXTURE` / `STATIC`)

| Command (from `backend/`) | Exit | Result | Evidence Class |
|---|---:|---|---|
| `..\.venv\Scripts\python.exe -m py_compile app/llm/citation_alias.py tests/test_day103_citation_alias_strict_contract.py` | `0` | PASS | `STATIC` |
| `..\.venv\Scripts\python.exe -m pytest tests/test_day103_citation_alias_strict_contract.py -v --tb=short` | `0` | `4 passed, 0 failed` *(run post-fix; see Day 103 commit note)* | `FIXTURE` |

*Note on initial Day 103 test run (`task-16246`):* `3 passed, 1 failed` because test canary `"E1"` matched the literal format hint `[E1]..[E999]`; updated the bare-token canary to `"E42"` (no production code weakening).

---

## 3. Handoff to Day 104

1. Update `inspect_citation_alias_contract_divergence()` in `backend/app/llm/security_evaluation.py` and the 4 divergence-locking / legacy-signature tests (`test_day99`, `test_day96`, `test_phase4_pranjal_remediation`, `test_day94`) plus `test_day92_95_central_integration.py`.
2. Diagnose Qdrant HTTP `503` using an isolated temporary collection (preserving `autosoc_staging_demo_v1`).
3. Measure `CAL-92-01` (`3.5` vs `2.8` chars/token) against live Ollama `prompt_eval_count` without claiming verified consumption.

# AutoSOC Phase 4 — DJ Day 104 Implementation Report (Security Integration, Qdrant `503` RCA & `CAL-92-01` Calibration)

- **Developer / Role:** DJ *(Architecture, Backend Engineering, AI/LLM Integration, Security Logic, Citation Alias Runtime & Reliability)*
- **Roadmap Position:** Phase 4 — AI / LLM Foundation (`Week 15`, `Day 104`, immutable 36-week / 11-phase roadmap)
- **Feature Branch:** `feature/dj/day103-105` (prior Day 103 commit: `d1d6e2b`)
- **Feature Flag State:** `EXPERIMENTAL_CITATION_ALIAS_ENABLED = False`, `LLM_ENABLED = False`, `KNOWLEDGE_RAG_ENABLED = False`, `LLM_PROVISIONAL_ROUTES_ENABLED = False` *(unchanged)*
- **Status:** **`COMPLETED`**

---

## 1. Coordinated Security & Test Reconciliation (`DIV-92-01` — `STATIC` / `FIXTURE`)

Updated `inspect_citation_alias_contract_divergence()` in [security_evaluation.py](file:///C:/Users/ALG/Documents/vs%20code/pro/autosoc/backend/app/llm/security_evaluation.py) to reflect Day 103 unification (`unresolved_dj_divergences_div_92_01: []`, `div_92_01_remediated: True`, `ready_for_alias_activation: False`, `activation_requires_project_owner_approval: True`, `EXPERIMENTAL_CITATION_ALIAS_ENABLED=False` with zero production/staging route wiring).

Updated all 7 affected test files to preserve legitimate legacy coverage while enforcing the unified strict v1.0.0 contract:
1. [test_day99_alias_contract_reconciliation.py](file:///C:/Users/ALG/Documents/vs%20code/pro/autosoc/backend/tests/test_day99_alias_contract_reconciliation.py) — asserts `deltas == []`, `div_92_01_remediated is True`, `dj_normalize_alias_token` rejects bare/lowercase/padded/Unicode-digit tokens, and `hasattr(CitationAliasRegistry, "is_expired")`.
2. [test_day96_citation_alias_contract_reconciliation.py](file:///C:/Users/ALG/Documents/vs%20code/pro/autosoc/backend/tests/test_day96_citation_alias_contract_reconciliation.py) — asserts DJ now rejects all 6 malformed token variants and excludes `None` lifecycle flags (`allowed_aliases == []`) with `request_id`/`ttl_seconds`/`now_monotonic`.
3. [test_phase4_pranjal_remediation.py](file:///C:/Users/ALG/Documents/vs%20code/pro/autosoc/backend/tests/test_phase4_pranjal_remediation.py) — asserts strict `is False` parity (`allowed_aliases == []`) and passes explicit scope/clock args.
4. [test_day94_runtime_telemetry_and_alias_experiment.py](file:///C:/Users/ALG/Documents/vs%20code/pro/autosoc/backend/tests/test_day94_runtime_telemetry_and_alias_experiment.py) — passes explicit `request_id`/`tenant_id`/`ttl_seconds`/`now_monotonic`, asserts bare `"E1"` fails as `malformed_evidence_alias`, retains duplicate-alias check on `["[E1]", "[E1]"]`, and asserts fabricated canonical refs fail as `cross_tenant_or_unscoped_canonical_ref`.
5. [test_day92_95_central_integration.py](file:///C:/Users/ALG/Documents/vs%20code/pro/autosoc/backend/tests/test_day92_95_central_integration.py) — passes explicit scope/clock args.
6. [test_day102_sec_echo_redaction_and_closeout.py](file:///C:/Users/ALG/Documents/vs%20code/pro/autosoc/backend/tests/test_day102_sec_echo_redaction_and_closeout.py) — asserts `unresolved_dj_divergences_div_92_01 == []` and `div_92_01_remediated is True`.
7. [test_day99_102_central_integration.py](file:///C:/Users/ALG/Documents/vs%20code/pro/autosoc/backend/tests/test_day99_102_central_integration.py) — asserts `unresolved_dj_divergences_div_92_01 == []` and `div_92_01_remediated is True`.

---

## 2. Qdrant HTTP `503` Root-Cause Investigation (`LIVE` — `autosoc_staging_demo_v1` Preserved Untouched)

### 2.1 Reproduced Failure (`task-16279`)
- `GET /api/v1/knowledge/status` (`HTTP 200`): `{"state":"unconfigured","diagnostic_code":"qdrant_client_uninitialized","message":"Qdrant service client is uninitialized"}`
- `POST /api/v1/knowledge/retrieve` (`HTTP 503`): `{"detail":"Qdrant client is not initialized","error_code":"qdrant_unavailable"}`
- `POST /api/v1/llm/context` (`HTTP 503`): `{"detail":"Qdrant client is not initialized","error_code":"qdrant_unavailable"}`

### 2.2 Root Cause
The Days 99–102 central staging API script (`task-16210`) instantiated `TestClient(stg_app)` **without** entering FastAPI's lifespan context (`with TestClient(stg_app) as c:`), so `QdrantService.connect()` never ran and `qdrant_service.client` remained `None`. **Qdrant itself, `all-minilm:latest` (384d), and `autosoc_staging_demo_v1` (`status: green`, `points_count: 1`, `size: 384`, `distance: Cosine`, `tenant-alpha`, valid lifecycle payload) were healthy.**

### 2.3 Isolated Collection & Connected Verification (`task-16287`, Exit `0`)
1. **Temporary isolated collection `autosoc_dj104_qdrant_probe_tmp` (`384d` Cosine, real `all-minilm:latest` embeddings, connected `QdrantService`):**
   - `tenant-alpha`: `{"status": "success", "diag": "ok", "count": 1, "score": 0.86390364, "err": null}`
   - `tenant-beta`: `{"status": "empty", "diag": "empty_retrieval", "count": 0, "err": null}` *(zero cross-tenant leakage)*
   - Deleted cleanly in `finally:` (`ISO_TMP_DELETED=True`).
2. **Read-only verification of untouched `autosoc_staging_demo_v1` (connected `QdrantService`):**
   - `tenant-alpha`: `{"status": "success", "diag": "ok", "count": 1, "score": 0.7583263, "err": null}`
   - `tenant-beta`: `{"status": "empty", "diag": "empty_retrieval", "count": 0, "err": null}`
3. **Post-check:** `GET http://127.0.0.1:6333/collections` -> `[{"name": "autosoc_staging_demo_v1"}]`.

---

## 3. `CAL-92-01` Live Token-Estimation Calibration (`LIVE` — `llama3.2:1b`, `keep_alive=0`, `num_predict=1`)

| Sample | Chars | UTF-8 Bytes | Actual `prompt_eval_count` | Actual Chars/Token | Est @ `3.5` (Err) | Est @ `2.8` (Err) | `context_consumption_verified` |
|---|---:|---:|---:|---:|---:|---:|---|
| `english_prose` | `260` | `260` | **`72`** | **`3.611`** | `75` (`+3`) | `93` (`+21`) | `False` |
| `rag_json_wrapper` | `636` | `636` | **`239`** | **`2.661`** | `182` (`-57`) | `228` (`-11`) | `False` |
| `devanagari_utf8` | `173` | `431` | **`115`** | **`1.504`** | `50` (`-65`) | `62` (`-53`) | `False` |
| `mixed_ioc_mitre_json` | `261` | `261` | **`152`** | **`1.717`** | `75` (`-77`) | `94` (`-58`) | `False` |

**Finding:** Default `3.5` chars/token underestimates JSON-wrapped RAG by `57` tokens (`23.8%`), Devanagari UTF-8 by `65` tokens (`56.5%`), and hash/IOC/MITRE JSON by `77` tokens (`50.7%`). Even staging `2.8` chars/token underestimates all three non-English-prose samples (`-11`, `-53`, `-58`). **Neither estimate equals verified consumption** — `context_consumption_verified` MUST remain `False`, and default `config.py` (`3.5`) was intentionally left unchanged pending Project Owner calibration policy approval (advisory: consider a conservative JSON/Unicode-aware factor `<= 1.8–2.0` or UTF-8 byte heuristic for worst-case budget reservations).


# AutoSOC Phase 4 — DJ Day 105 Regression Verification & Closeout Report (`Days 103–105`)

- **Developer / Role:** DJ *(Architecture, Backend Engineering, AI/LLM Integration, Security Logic, Citation Alias Runtime & Central Backend Reliability)*
- **Roadmap Position:** Phase 4 — AI / LLM Foundation (`Week 15`, `Days 103–105`, immutable 36-week / 11-phase roadmap; Days 103–105 do NOT declare Phase 4 complete)
- **Feature Branch:** `feature/dj/day103-105` (branched cleanly from `develop` / `origin/develop @ af35cceefd51f56ee6cff6427b0cede10c865bed`, which integrates `integration/day99-102 @ 9f1c59e` and `a2c560a`)
- **Daily Reports:** [Phase4_DJ_Day103_Report.md](file:///C:/Users/ALG/Documents/vs%20code/pro/autosoc/docs/security/integration/Phase4_DJ_Day103_Report.md) | [Phase4_DJ_Day104_Report.md](file:///C:/Users/ALG/Documents/vs%20code/pro/autosoc/docs/security/integration/Phase4_DJ_Day104_Report.md) | this report
- **Final Status:** **`DJ_COMPLETE_WITH_DOCUMENTED_LIMITATIONS`**

---

## 1. Daily Commit & Push Ledger (`feature/dj/day103-105`)

| Day | Scope | Commit SHA | Push Status |
|---|---|---|---|
| **Day 103** | `DIV-92-01` 5 requirements + `citation_alias.py:186` raw-token redaction, `test_day103_citation_alias_strict_contract.py` (`4/4` pass), `Phase4_DJ_Day103_Report.md` | `d1d6e2b` | Pushed `origin/feature/dj/day103-105` |
| **Day 104** | `inspect_citation_alias_contract_divergence()` update, 7 reconciled alias test files (`28 passed, 3 deselected`), Qdrant `503` RCA + isolated collection probe, live `CAL-92-01` calibration, `Phase4_DJ_Day104_Report.md` | `ae648c2` | Pushed `origin/feature/dj/day103-105` |
| **Day 105** | Full 39-file Phase 1–4 regression (`269 passed`), central `4/4` (incl. LIVE 384d), Day 35 live Kafka `3/3`, governance audit, `Week15_DJ_Daily_Plan.md`, `Phase4_DJ_Day105_Report.md` | *(this Day 105 commit)* | Pushed on Day 105 completion |

*Note:* `develop`, `main`, and `integration/day99-102` were never modified or pushed to.

---

## 2. Day 105 Verification Matrix (`task-16311`, Exit `0`, `5m33s`)

| Check / Suite | Working Dir | Command | Exit | Result | Evidence Class |
|---|---|---|---:|---|---|
| Python compile | `backend/` | `..\.venv\Scripts\python.exe -m compileall -q app main.py tests` | `0` | PASS | `STATIC` |
| Infrastructure health | `backend/` | `..\.venv\Scripts\python.exe verify.py` | `0` | `4/4` OK (PG `398.45ms`, Redis `2.34ms`, Qdrant `81.22ms`, Kafka `23.6ms`) | `LIVE` |
| Central integration (unfiltered) | `backend/` | `pytest tests/test_day99_102_central_integration.py -v -rs --tb=short` | `0` | **`4 passed, 0 failed`** (`23.49s`) | `LIVE` (384d) + `MOCKED` + `FIXTURE` + `STATIC` |
| Full 39-file Phase 1–4 regression | `backend/` | `pytest <39 files> -k "not live and not live_staging" -rs --tb=short -q` | `0` | **`269 passed, 0 failed, 0 skipped, 46 deselected, 37 warnings`** (`197.17s`, `MISSING_FILES=` empty) | `MOCKED` + `FIXTURE` + `STATIC` |
| Day 35 live Kafka | `backend/` | `pytest tests/test_day35_week5_verification.py -k "live_kafka" -rs --tb=short -q` | `0` | **`3 passed, 0 failed, 13 deselected`** (`59.70s`) | `LIVE` |
| Heavy `3.2B` adversarial probes (`day97`/`day101`) | `backend/` | Deferred (RAM guard: `750 MB` free / `7,880 MB` total) | — | **`BLOCKED`** | `BLOCKED` (`RAM-HOST-01`) |

*Included inside the 39-file run:* `test_day103_citation_alias_strict_contract.py` (`4/4` covering malformed aliases, Unicode digits, whitespace, missing `request_id`, expired/backdated TTL, invalid lifecycle states, cross-request reuse, zero raw-token reflection), all 4 reconciled alias-contract files (`test_day99`, `test_day96`, `test_phase4_pranjal_remediation`, `test_day94`), `test_day100`, `test_day101` (non-live), `test_day102` (`SEC-ECHO-96-01` & secret redaction), `test_day99_102_dj_week15_reliability.py`, and Phase 1–3 security suites.

---

## 3. Governance & Security Attestation (`STATIC` + `LIVE`)

- **Default Safety Flags (`Settings(_env_file=None)`):** ALL `False` (`LLM_ENABLED`, `LLM_PROVISIONAL_ROUTES_ENABLED`, `KNOWLEDGE_RAG_ENABLED`, `TI_ENABLED`, `TI_FEED_INGESTION_ENABLED`, `TI_PERSISTENCE_ENABLED`, `SIGMA_DETECTION_ENABLED`, `WEEK7_ALERT_ORCHESTRATION_ENABLED`, `DETERMINISTIC_ALERT_BRIDGE_ENABLED`, `EXPERIMENTAL_CITATION_ALIAS_ENABLED`).
- **`DIV-92-01` Diagnostic (`inspect_citation_alias_contract_divergence()`):** `unresolved_dj_divergences_div_92_01: []`, `div_92_01_remediated: true`, `sec_echo_96_01_remediated: true`, `ready_for_alias_activation: false`, `activation_requires_project_owner_approval: true`.
- **OpenAPI Surface:** `DEFAULT_OPENAPI_PATHS=44`, `PROVISIONAL_MOUNTED=[]`.
- **Prohibited Imports (`openai`, `langchain`, `langgraph`, `shap`, `neo4j`):** `[]`.
- **SQL Migrations (`backend/app/db/migrations/`):** `13` untouched SQL files (`001–012`, `014`); zero diffs vs `develop`.
- **Protected Docs (`ChangeLog.md`, `Decisions.md`, `Flow.md`):** Zero diffs vs `develop`.
- **Qdrant Collections (`LIVE`):** `[{"name":"autosoc_staging_demo_v1"}]` preserved untouched (temp probe collection `autosoc_dj104_qdrant_probe_tmp` deleted cleanly).
- **Zero unapproved model pulls or replacements.**

---

## 4. Summary of Findings & Remaining Limitations

- **`DIV-92-01`:** **`RESOLVED` (in code & tests; remains disabled)** — all 5 behavioral deltas and `citation_alias.py:186` raw-token echo remediated; `EXPERIMENTAL_CITATION_ALIAS_ENABLED` remains `False` with zero route wiring pending Project Owner authorization.
- **Qdrant HTTP `503`:** **`ROOT_CAUSE_PROVEN` (`qdrant_client_uninitialized`)** — caused solely by calling `TestClient(stg_app)` without entering FastAPI lifespan (`QdrantService.connect()`). With a connected client, both isolated `autosoc_dj104_qdrant_probe_tmp` (`score=0.8639` alpha, `0` beta) and untouched `autosoc_staging_demo_v1` (`score=0.7583` alpha, `0` beta) succeeded with zero cross-tenant leakage.
- **`CAL-92-01`:** **`OPEN_CALIBRATION_FINDING`** — default `3.5` chars/token underestimated RAG JSON (`-57` tokens), Devanagari UTF-8 (`-65`), and IOC/MITRE JSON (`-77`); staging `2.8` underestimated them by `-11`, `-53`, and `-58`. `context_consumption_verified` remains `False`; default `3.5` unchanged pending Project Owner approval.
- **`RAM-HOST-01` (`BLOCKED`):** `750 MB` free / `7,880 MB` total; live `3.2B` `llama3.2:latest` adversarial probes (`test_day97`, `test_day101`) remain deferred.
- **`SCH-71-01` (`OPEN_GATED`):** Migration `014` remains unexecuted and approval-gated.
- **Legacy Suites:** Full `1,480+` Phase 1–2 backend suite and frontend Jest/E2E suites were not re-executed inside this DJ-only backend Days 103–105 branch.

---

### Recommended Day-by-Day Breakdown (`Days 106–109`)

#### **Day 106 — Context Budget Policy & Provider Error Semantics (`CAL-92-01` + `504` vs `503`)**
- **Why now:** Day 104 live `llama3.2:1b` measurements proved default `3.5` chars/token underestimates RAG JSON by `-57` tokens (`23.8%`), Devanagari UTF-8 by `-65` (`56.5%`), and IOC/MITRE JSON by `-77` (`50.7%`); even staging `2.8` underestimated all three (`-11`, `-53`, `-58`).
- **DJ:**
  - Propose/implement an opt-in, tested conservative budget estimator (e.g., UTF-8 byte-aware + JSON-density-aware or conservative `<= 1.8–2.0` chars/token **only with Project Owner approval**) while keeping **`context_consumption_verified=False`** permanently unless a real tokenizer is measured.
  - Measure `CAL-92-01` on `llama3.2:latest` too (if RAM allows) to confirm whether both models share the same tokenizer ratio.
  - Separate connect timeout vs read timeout in `OllamaLLMProvider` (or document explicitly) so a closed loopback port on Windows classifies consistently (`503` unavailable vs `504` timeout) instead of hitting `504` at `2.0s`.
- **Pranjal:** Independently verify the updated `citation_alias.py` (`DIV-92-01` closure) with fresh adversarial cases (boundary `[E999]` vs `[E1000]`, clock-skew fuzzing, cross-request replay, empty `request_id`, raw-token echo in exception strings).
- **Shreyash:** Ensure frontend context-budget / telemetry UI clearly renders conservative/worst-case byte-or-token estimates as **heuristics (`Not Verified`)** and surfaces Qdrant `qdrant_client_uninitialized` cleanly as a distinct diagnostic state rather than generic network failure.

#### **Day 107 — Lifespan-Backed Staging RAG + Real-Model Live Verification**
- **Why now:** Day 104 proved `autosoc_staging_demo_v1` is completely healthy (`score=0.7583` alpha, `0` beta) and the earlier `503` was strictly missing FastAPI lifespan (`QdrantService.connect()`). Also add a startup readiness check so misconfigured/uninitialized Qdrant fails visibly in staging smoke tests.
- **DJ:**
  - Build a reproducible, read-only staging smoke harness that starts FastAPI via real lifespan (`with TestClient(app) as c:` or isolated `uvicorn`) and verifies: `401` → `login 200` → `403` RBAC → `GET /api/v1/llm/status` → `POST /api/v1/knowledge/retrieve` (`SUCCESS`, `tenant-alpha` hits, `tenant-beta` empty) → `POST /api/v1/llm/context` (bounded + truncated + `context_consumption_verified=False`) → `POST /api/v1/llm/generate-structured` (live `200` uncertain + live `422` rejected, `authz=False`, `provider_response=None`).
  - Document a low-RAM staging runbook (`OLLAMA_MAX_LOADED_MODELS=1`, `OLLAMA_NUM_PARALLEL=1`, `keep_alive=0`, single-service sequencing) for `RAM-HOST-01`.
- **Pranjal:** Re-run the blocked live **`llama3.2:latest` 6-probe (`test_day101`)** and **5-probe (`test_day97`)** adversarial matrices on a host with `>= 4 GB` free RAM *(do not force on `< 1 GB` free)* — plus live `llama3.2:1b` comparison so both installed models have up-to-date raw-vs-gate tables.
- **Shreyash:** Run unintercepted `staging-ai-foundation-e2e.cjs` against the **lifespan-backed** isolated staging backend (so Qdrant returns real `SUCCESS`, not `503`) verifying live **HTTP `200`**, live **real-model HTTP `422`** (confirming preview/copy hidden), and live **RAG truncation + tenant switch reset** across all 4 viewports (`360`, `768`, `1024`, `1366`).

#### **Day 108 — Provider-Neutral Contract Audit, Phase 4 Exit Readiness & `SCH-71-01` Decision Package**
- **Why now:** Phase 4 is the AI/LLM Foundation — verify that swapping Ollama for another non-OpenAI provider requires zero domain/service rewrites, and prepare clean decision memos for Project Owner review on Day 110–112.
- **DJ:**
  - Audit `LLMProviderProtocol`, `OllamaLLMProvider`, `LLMRuntimeService`, `LLMRagContextBoundary`, and structured-output validators for zero vendor leakage and strict fail-closed error normalization.
  - Check the legacy `httpx` deprecation warnings (`37` warnings in `test_day59_60` and `test_day75_77`) — clean up only if low-risk and scoped.
  - Prepare a **Project Owner Decision Memo** (no DDL executed!) summarizing: (a) `SCH-71-01` Migration `014` readiness/rollback plan, (b) `CAL-92-01` policy choice, (c) whether `EXPERIMENTAL_CITATION_ALIAS_ENABLED` stays `False` entering Phase 5, and (d) staging vs production AI gate checklist.
- **Pranjal:** Run a consolidated **Phase 4 Threat-Model Re-Audit** mapping every Phase 4 risk (`RISK-P4-01/02/03`, `SEC-ECHO-96-01`, `DIV-92-01`, `TYPE-COERCE-101-01`, `CAL-92-01`) to executed tests, live evidence, and residual risk; confirm zero bypasses across all 8 secret formats, Unicode/Bidi obfuscation, and multi-tenant boundaries.
- **Shreyash:** Final accessibility/keyboard/contrast/empty-error-loading audit across `/ai-foundation`, `/knowledge`, and `/login` handoffs; verify zero direct browser calls to `:11434` / `:6333`, zero secrets in Web Storage/cookies, and clean `422`/`503`/`504`/`401`/`403` states.

#### **Day 109 — Full-System Cross-Phase Regression Dry Run (Pre-Closeout Gate)**
- **Why now:** Don't wait until Day 112 to discover a Phase 1–2 regression (we haven't run the full `1,480+` backend suite since before Days 99–102!).
- **DJ:** Run the **entire** backend test suite (Phase 1 + Phase 2 + Phase 3 + Phase 4, incl. Day 41 standalone concurrency & Day 35 live Kafka with host `:8000` stopped) — record exact passed/failed/skipped/blocked counts, no omissions. Fix only verified regressions.
- **Pranjal:** Re-verify `DIV-92-01` + `SEC-ECHO-96-01` + `TYPE-COERCE-101-01` in one clean closeout security suite and confirm zero drift in prohibited imports, migrations (`13` SQL files), default flags (`False`), and OpenAPI (`44` default / `46` staging).
- **Shreyash:** Re-run `tsc`, `lint`, uncached full Jest (`85+` suites), and both default + staging `next build`, verifying clean teardown of all staging ports.

---

### Keep Strictly Out of Scope During Days 106–109
- No **Phase 5** work (no LangGraph, multi-agent supervisor, autonomous triage, SHAP, Neo4j, or SOAR).
- No **OpenAI** integration.
- No **production AI activation**, no enabling **`EXPERIMENTAL_CITATION_ALIAS_ENABLED`**, and no executing **Migration `014` (`SCH-71-01`)** without explicit Project Owner sign-off.
- No unapproved model pulls and no modifying/deleting `autosoc_staging_demo_v1`.
- No edits to `ChangeLog.md`, `Decisions.md`, or `Flow.md` outside formal closeout.

### Why This Sequence Works Best
- **Days 106–109** retire the last real engineering/evidence gaps (`CAL-92-01`, `504` vs `503`, lifespan-backed RAG + live browser `200`/`422`, `3.2B` probes, full `1,480+` regression).
- **Days 110–112** stay clean for final Week 16 central integration, Phase 4 Closeout Report, and Project Owner acceptance gate into Phase 5.

If you want, I can draft the ready-to-paste **DJ Days 106–109 prompt** or **Week 16 DJ daily plan (`Week16_DJ_Daily_Plan.md`)** next.