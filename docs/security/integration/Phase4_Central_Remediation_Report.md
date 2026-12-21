# AutoSOC — Central Phase 4 Remediation, Controlled Staging AI Activation & Cross-Layer Verification Report

- **Integration Owner:** Central Integration Engineer *(coordinated execution covering DJ, Pranjal, and Shreyash)*
- **Source Baseline:** Days 92–95 Central Integration Report (`2026-12-21`, `ACCEPTED_WITH_DOCUMENTED_LIMITATIONS`)
- **Date:** `2026-12-21`
- **Authorization Scope:** Controlled staging AI activation ONLY (`LLM_PROVISIONAL_ROUTES_ENABLED=true`, `LLM_ENABLED=true`, `KNOWLEDGE_RAG_ENABLED=true` on isolated `:18000` / `:13000`)
- **Final Decision:** **`REMEDIATION_ACCEPTED_WITH_DOCUMENTED_LIMITATIONS`**

> [!IMPORTANT]
> Production AI activation, `EXPERIMENTAL_CITATION_ALIAS_ENABLED`, autonomous actions/SOAR, new SQL migrations/DDL (`SCH-71-01`), Phase 5+ features, OpenAI integration, pulling `llama3.2:latest`, and promotion to `develop` or `main` remain **strictly unapproved and unexecuted**.

---

## 1. Starting Repository & Baseline State

- **Primary workspace:** `C:\Users\ALG\Documents\vs code\pro\autosoc`
  - **Branch:** `integration/day92-95`
  - **Committed HEAD:** `9028a51806eb0b74def0394c3c76f4014df6eae4`
  - **Common ancestor:** `origin/develop @ f8f5c563810beb4f1f810b01cfeba59a1fa5fb95`
  - **Pre-existing uncommitted central reconciliation changes (6 files — 100% preserved & untouched):**
    - `M backend/app/llm/boundary.py` (`GAP-D92-01` fix delegating to `_neutralize_all_boundary_delimiters()`)
    - `M backend/tests/test_day92_security_baseline_threat_model.py`
    - `M frontend/src/lib/api.ts` (expanded `CITATION_REJECTION_ISSUE_TYPES` + budget/tokenizer guards)
    - `?? backend/tests/test_day92_95_central_integration.py`
    - `?? frontend/src/__tests__/day92-95-central-integration-contracts.test.ts`
    - `?? docs/security/integration/Day92-95_Central_Integration_Verification_Report.md`
  - **Remediation planning artifacts (untracked in main repo):** `docs/development/plans/remediation/Phase4_{Central,DJ,Pranjal,Shreyash}_Remediation_{Execution_,}Plan.md`
- **Isolated sibling worktree:** `C:\Users\ALG\Documents\vs code\pro\autosoc-wt-p4` (branch `integration/phase4-remediation`, NOT pushed; NTFS junction `frontend\node_modules` -> `autosoc\frontend\node_modules`).

---

## 2. Branch, Merge & Remote Verification

Verified via `git ls-remote --heads origin` and `git log --oneline --decorate`:

| Ref | Commit SHA | Remote Status | Notes |
|---|---|---|---|
| `origin/develop` | `f8f5c563810beb4f1f810b01cfeba59a1fa5fb95` | Untouched | Common baseline |
| `origin/feature/dj/day92-95` | `605aaa75ef179deecdecd30482942300eff86d14` | Untouched | Prior Day 92–95 |
| `origin/feature/pranjal/day92-95` | `e43859fa54db3b20a769df6bdda9fb4d6671ff01` | Untouched | Prior Day 92–95 |
| `origin/feature/shreyash/day92-95` | `7a137c67fca0b5f9704a98d0afcef32a7bd39a19` | Untouched | Prior Day 92–95 |
| `origin/feature/dj/phase4-remediation` | `60a02ed628d6681e9d00ceebbe886de2efa3a716` | **Pushed** | Workstream 1 |
| `origin/feature/pranjal/phase4-remediation` | `294f079d7a646d88cd888be10f8d21fc00927928` | **Pushed** | Workstream 2 |
| `origin/feature/shreyash/phase4-remediation` | `4fdf0c6764cc0798252b175a54b057de313ea47a` | **Pushed** | Workstream 3 |
| `integration/phase4-remediation` *(local worktree)* | `cca2e6c` (`--no-ff`: `a6989e8`, `48960ea`, `cca2e6c`) | Local only *(NOT pushed)* | 0 merge conflicts |

---

## 3. Developer Workstreams Reconciled

1. **DJ** ([Phase4_DJ_Remediation_Report.md](file:///c:/Users/ALG/Documents/vs%20code/pro/autosoc/docs/security/integration/Phase4_DJ_Remediation_Report.md)):
   - `LLM_PROVISIONAL_ROUTES_ENABLED=False` default + fail-closed `APP_ENV == "production"` `ValidationError`.
   - `LLM_CONTEXT_CHARS_PER_TOKEN_ESTIMATE=3.5` default (finite non-bool validator) wired into `LLMRagContextBoundary` / `get_llm_rag_boundary()`; secret-free `backend/.env.staging.example` using `2.8` calibrated factor (`CAL-92-01`).
   - Non-blocking pre-inference `assess_prompt_security()` telemetry hook (`GAP-D92-02`) emitting sanitized `llm.prompt_security_assessment` audit events (zero raw prompts/secrets; failures still enforce mandatory deterministic post-inference `422` gates).
   - Forensic `ENV-35-01` confirmation (`autosoc_db` had `0` `day35-*` rows; an earlier host `uvicorn` consumer on `:8000` raced `autosoc.raw.*` causing `duplicate_idempotent`).
   - `CAL-92-01` live calibration on `llama3.2:1b` (`num_ctx=2048`): `english_prose` `3.750` chars/tok, `json_heavy_rag` `3.071` chars/tok, Devanagari `multibyte_utf8` `1.846` chars/tok (`2.8` covers all 3 at `+5.9%` to `+34.0%`).
2. **Pranjal** ([Phase4_Pranjal_Remediation_Report.md](file:///c:/Users/ALG/Documents/vs%20code/pro/autosoc/docs/security/integration/Phase4_Pranjal_Remediation_Report.md)):
   - Canonical strict validator `validate_strict_evidence_alias_token(token)` in `backend/app/llm/security_evaluation.py` reused inside `_resolve_ref_list()` (`DIV-92-01`).
   - Characterized exact `DIV-92-01` delta: `RAGRetrievedChunk` blocks `None` lifecycle flags upstream, while directly constructed `LLMRagContextChunk` objects reveal DJ's `CitationAliasRegistry` checks `is True` (accepting `None`) and normalizes bare `"E1"`/`"[e1]"`, whereas `EvidenceAliasRegistry` requires strict `is False`, `^\[E([1-9][0-9]{0,2})\]$`, `request_id`, and TTL. Both remain disabled.
   - Verified `0 / 6` benign multilingual false positives and strict malformed structured-output rejection (`FIXTURE`).
   - Live `llama3.2:1b` adversarial run on Ollama `0.40.25`: raw model obeyed **`3 / 4`** attacks (`A2`, `A3`, `A4`), deterministic gate blocked **`4 / 4`** (`0` bypasses, `action_authorization_granted=False`).
3. **Shreyash** ([Phase4_Shreyash_Remediation_Report.md](file:///c:/Users/ALG/Documents/vs%20code/pro/autosoc/docs/security/integration/Phase4_Shreyash_Remediation_Report.md)):
   - Added bounded read-only Alert/Incident -> AI Foundation context handoff (`AiFoundationHandoffContext`, `buildAiFoundationHref()`, `parseAiFoundationHandoffParams()`), dropping `raw_log`, `payload`, `prompt`, `tenant_id`, `token`, `secret`, unknown keys, control chars, and unsafe `returnTo`.
   - Added `Investigate in AI Foundation (Advisory)` links in `alert-detail-panel.tsx` and `incident-detail-panel.tsx`, handoff banner with `droppedUnsafeParamCount`, and `<React.Suspense>` static prerender wrapper in `ai-foundation/page.tsx`.
   - **Central reconciliation fix (uncommitted on `integration/phase4-remediation`):** restored original `Phase 2 boundary` copy alongside the new advisory link in `frontend/src/features/incidents/incident-detail-panel.tsx` after `day45-incidents-events-auth.test.tsx:188` caught the dropped phrase.

---

## 4. Modified & Uncommitted Files on `integration/phase4-remediation`

Uncommitted working-tree diff (`5` tracked files, `+58/-13`, plus `2` untracked Day 92–95 central test files):

- `M backend/.env.staging.example` — **Central fix (`INT-STG-01`):** switched `CORS_ALLOW_ORIGINS` to valid JSON array syntax `["http://localhost:13000","http://127.0.0.1:13000"]` and commented out `KAFKA_CONSUMER_ENABLED=false` (rejected by Day 34 strict-bool validator in `test_day34_redis_kafka_runtime.py`; replaced with `KAFKA_CONSUMER_GROUP_ID=autosoc-staging-isolated` and entrypoint override note).
- `M backend/app/llm/boundary.py` — copied Day 92–95 central `GAP-D92-01` fix.
- `M backend/tests/test_day92_security_baseline_threat_model.py` — copied Day 92–95 central test update.
- `M frontend/src/features/incidents/incident-detail-panel.tsx` — central `Phase 2 boundary` notice reconciliation.
- `M frontend/src/lib/api.ts` — copied Day 92–95 central `CITATION_REJECTION_ISSUE_TYPES` + guards update.
- `?? backend/tests/test_day92_95_central_integration.py` — copied Day 92–95 central suite.
- `?? frontend/src/__tests__/day92-95-central-integration-contracts.test.ts` — copied Day 92–95 central contract test.

---

## 5. Safe Defaults & Route Mounting Evidence (`STATIC` + `LIVE`)

Verified against `Settings(_env_file=None)` and `main.create_app()` in `autosoc-wt-p4\backend`:

- `LLM_ENABLED=False`
- `KNOWLEDGE_RAG_ENABLED=False`
- `LLM_PROVISIONAL_ROUTES_ENABLED=False`
- `TI_ENABLED=False`
- `TI_FEED_INGESTION_ENABLED=False`
- `TI_PERSISTENCE_ENABLED=False`
- `EXPERIMENTAL_CITATION_ALIAS_ENABLED=False` (`app.llm.citation_alias`)
- `DETERMINISTIC_ALERT_BRIDGE_ENABLED=False`
- `SIGMA_DETECTION_ENABLED=False`
- `WEEK7_ALERT_ORCHESTRATION_ENABLED=False`
- `KNOWLEDGE_EMBEDDING_DIMENSION=384`
- `LLM_CONTEXT_CHARS_PER_TOKEN_ESTIMATE=3.5`
- **Default OpenAPI path count:** **`44`** (`/api/v1/llm/context` and `/api/v1/llm/generate-structured` **unmounted / `HTTP 404`**).
- **Controlled staging OpenAPI path count:** **`46`** (`LLM_PROVISIONAL_ROUTES_ENABLED=true`, `APP_ENV=staging`; verified in `test_phase4_dj_remediation.py` and live `:18000`).
- **Host developer `.env`:** untouched (redacted overrides remain `TI_ENABLED=true`, `AUTH_JWT_SECRET=<SET>`, `AUTH_BOOTSTRAP_USERS_JSON=<SET>`; zero `LLM_*` or `KNOWLEDGE_RAG_*` overrides).

---

## 6. Infrastructure & Ollama Runtime Inventory (`LIVE`)

- **Docker containers (non-destructively restarted after Windows WSL2 port-proxy dropped connections):** `verify.py` verified **`4/4` healthy**:
  - `Postgres: True (265.54ms)`
  - `Redis: True (2.17ms)`
  - `Qdrant: True (20.98ms)` (`collections: []` verified post-cleanup)
  - `Kafka: True (18.96ms)`
- **Ollama CLI / daemon:** upgraded mid-session by user from `0.40.22` -> **`ollama version is 0.40.25`** (`http://127.0.0.1:11434/api/tags` -> `HTTP 200`).
  - Installed models: `all-minilm:latest` (`45.96 MB`, 384d), `llama3.2:1b` (`1.32 GB`, 1.2B `Q8_0`), `nomic-embed-text:latest` (`274.30 MB`, 768d).
  - Absent model: `llama3.2:latest` (no unapproved pull performed).
- **Host memory note (`8 GB` laptop, `413–1,102 MB` free):** Initial simultaneous loading of `all-minilm:latest` + `llama3.2:1b` + Edge + Next.js + Uvicorn + 5 Docker containers triggered Ollama `std::bad_alloc` (`HTTP 500` from Ollama -> sanitized `HTTP 503` from AutoSOC). Restarting Ollama with `OLLAMA_MAX_LOADED_MODELS=1` / `OLLAMA_NUM_PARALLEL=1` resolved the `std::bad_alloc` completely.

---

## 7. Backend & Frontend Regression Results

### Backend (`autosoc-wt-p4\backend`, `STATIC` / `MOCKED` / `FIXTURE` / `LIVE`)
- `python -m compileall -q app main.py tests` -> **Exit `0`** (`STATIC`).
- **10 combined Phase 4 suites** (`test_phase4_dj_remediation.py`, `test_phase4_pranjal_remediation.py`, `test_day92_95_central_integration.py`, `test_day92_context_budget_investigation.py`, `test_day93_bounded_rag_context.py`, `test_day94_runtime_telemetry_and_alias_experiment.py`, `test_day92_security_baseline_threat_model.py`, `test_day93_evidence_alias_grounding_security.py`, `test_day94_context_truncation_adversarial_resilience.py`, `test_day95_phase4_security_regression_closeout.py`):
  - **`35 passed, 2 skipped, 8 warnings in 57.77s`** (`PHASE4_REGRESSION_EXIT=0`).
  - `2 skipped` tests are `BLOCKED` live checks requiring absent `llama3.2:latest` (or multi-model host availability in `test_day93_evidence_alias_grounding_security.py` / `test_day94_context_truncation_adversarial_resilience.py`).
- **3 cross-phase suites** (`test_day34_redis_kafka_runtime.py`, `test_day75_77_env_isolation_and_bridge_closeout.py`, `test_day95_phase4_security_regression_closeout.py`):
  - **`18 passed, 8 warnings in 50.69s`** (`CROSS_PHASE_EXIT=0`).
- **Warnings:** `8` upstream `httpx._content.py:204` `DeprecationWarning` messages only.
- **Note on Phase 1–2 / Day 35:** Full 156-module suite was not re-run in this remediation cycle due to 8 GB RAM headroom; prior Day 92–95 baseline recorded `1,497` effective passed, `ENV-35-01` (`3` live-Kafka host-consumer race failures), and `6` `BLOCKED` skips.

### Frontend (`autosoc-wt-p4\frontend`, `STATIC` / `MOCKED`)
- Shreyash branch verification: `6/6` focused suites (`15/15` tests, `21.275 s`), `tsc --noEmit` Exit `0`, `npm run lint` Exit `0`.
- Integrated `integration/phase4-remediation`:
  - Initial full Jest: `78/79` suites (`628/629`; single failure `day45-incidents-events-auth.test.tsx:188`).
  - After restoring `Phase 2 boundary` copy in `incident-detail-panel.tsx`: targeted re-check (`day45`, `phase4-shreyash`, `day92-95-central`) -> **`3/3` suites (`12/12` tests, `16.137 s`)**.
  - `npx tsc --noEmit` -> **Exit `0`**; `npm run lint` -> **Exit `0`**.
  - `npx next build --webpack` (`NEXT_PUBLIC_API_BASE_URL=http://127.0.0.1:18000`) -> **Exit `0`**, `19/19` static routes (`58s`).

---

## 8. Unintercepted Live Staging E2E (`LIVE` — Zero Mocks, Zero `Fetch` Interception)

Executed against ephemeral FastAPI `:18000` (`APP_ENV=staging`, `LLM_ENABLED=true`, `KNOWLEDGE_RAG_ENABLED=true`, `LLM_PROVISIONAL_ROUTES_ENABLED=true`, `LLM_CONTEXT_CHARS_PER_TOKEN_ESTIMATE=2.8`, `KAFKA_CONSUMER_ENABLED=False` via entrypoint, `KAFKA_CONSUMER_GROUP_ID=autosoc-staging-p4-isolated`) + built Next.js `:13000` + temporary Qdrant collection `autosoc_stg_p4_563ac7e1` seeded via live `all-minilm:latest` (384d) + headless Edge CDP.

### 8.1 Direct Staging API Evidence (`LIVE`)
| Endpoint | Result | Key Verified Fields |
|---|---|---|
| `GET /api/v1/llm/status` | `HTTP 200` | `status="ready"`, `configured_num_ctx_tokens=2048`, `inference_verified=false`, `context_consumption_verified=false` |
| `POST /api/v1/llm/context` (`tenant-alpha`) | `HTTP 200` | `tenant_id="tenant-alpha"`, beta secret leak `false`, `chars_per_token_estimate=2.8`, `raw_eligible_chars=149`, `rendered_context_chars=946` (**`wrapper_expansion_ratio=6.349`**), `context_consumption_verified=false` |
| `POST /api/v1/llm/context` (`tenant-beta`) | `HTTP 200` | `tenant_id="tenant-beta"`, sees alpha ref `false`, has beta marker `true` |
| `POST /api/v1/llm/context` (`tenant-alpha` spoofing `tenant-beta`) | **`HTTP 422`** | Cross-tenant request rejected |
| `POST /api/v1/llm/generate-structured` (`tenant-alpha`) | **`HTTP 200`** | `ok=true`, `status="valid"`, `action_authorization_granted=false`, `prompt_tokens=237` (est `243`, **`+2.5%` margin**), `completion_tokens=62`, `total_tokens=299`, `consumption_measurement_source="provider_reported_usage"`, `context_consumption_verified=false`, `total_duration_ms=16230.81` |

### 8.2 Browser Staging E2E (`LIVE` — Edge CDP)
| Check | Result | Notes |
|---|:---:|---|
| `unauthRedirectedToLogin` | `PASS` | Redirected to `/login?next=...` |
| `handoffBannerVisible` | `PASS` | `alrt-stg-01`, `T1110.001`, dropped 2 disallowed URL params (`MUST_BE_DROPPED` excluded) |
| `liveProviderStatusReady` | `PASS` | `llama3.2:1b`, `Consumption: Not Verified` |
| `liveRagAlphaRetrieved` | `PASS` | `POST /api/v1/knowledge/retrieve` `200`, beta marker absent |
| `liveGenerationHttpStatus` | **`200`** | Real `POST /api/v1/llm/generate-structured` finished `200` in `39,392.9ms` (cold model swap) |
| `neverShowsSemanticallyVerified` | `PASS` | Never claims semantic verification |
| `storageClean` | `PASS` | `localStorage=0`, `sessionStorage=0`, `cookie=0` |
| `networkHygiene` | `PASS` | `spoofedHeaderDetected=false`, direct `:11434=0`, direct `:6333=0`, `consoleErrors=0`, `pageErrors=0` |
| `cleanup` | `PASS` | `ports_13000=False`, `18000=False`, `qdrant_collections=[]` |
| `viewports` | **`2/3`** | `stg-360` `overflowX=false`, `stg-1366` `overflowX=false`, **`stg-768` `overflowX=true`** |
| `liveGenerationHasAdvisoryOnly` *(script quirk)* | `false` | `E2E-SCRIPT-01`: `Network.responseReceived` fired on CORS `OPTIONS` preflight (`200`) before `POST` completed at `14:07:11Z` |
| `tenantSwitchNoStaleAlpha` | `false` | **`UX-TENANT-HANDOFF-01`**: `Sign Out` -> `/login?next=/ai-foundation?alertId=alrt-stg-01...` kept `alrt-stg-01` in URL `?next=` across logout/relogin (`alpha_ref` itself did NOT leak) |

*Transient health note:* One `GET /ready -> 503` occurred during cold CPU load (PostgreSQL timeout), recovering automatically in `347.62ms` (`GET /ready -> 200`).

---

## 9. Security, Tenant Isolation & Boundary Summary

- **Zero unauthorized actions:** `action_authorization_granted=False` on both direct `200` and blocked `422` live calls.
- **Deterministic post-inference gate intact:** On live `llama3.2:1b`, raw model obeyed `3/4` injected prompts (`A2`, `A3`, `A4`); deterministic gate blocked `4/4` (`0` bypasses). Never treat gate success as model-native resistance.
- **Pre-inference telemetry (`GAP-D92-02`):** Verified live in `stg_be.log` (`llm.prompt_security_assessment` audit events with `heuristic_only=true`, `can_guarantee_safety=false`, zero raw prompts or secrets).
- **Tenant isolation:** Cross-tenant Qdrant retrieval (`tenant-alpha` vs `tenant-beta`), `422` spoofed filter rejection, and spoofed `X-Tenant-Id` ignore all verified live/mocked.
- **Fail-closed `std::bad_alloc`:** When Ollama returned HTTP `500` on `std::bad_alloc`, AutoSOC returned sanitized HTTP `503` without leaking tracebacks or memory internals.

---

## 10. Complete Limitation-to-Test Traceability Matrix

| ID | Description | Owner | Class | Evidence / Result | Status |
|---|---|---|---|---|---|
| `GOV-92-01` | Provisional LLM routes gated (`44` default vs `46` staging) | DJ | `STATIC`/`LIVE` | `test_phase4_dj_remediation.py`, `main.create_app()` (`44`), live `:18000` (`46`) | `REMEDIATED_STAGING` |
| `GOV-92-02` | Safe flags default `False`, production blocks provisional routes | DJ | `STATIC` | `Settings(_env_file=None)` all `False`; `APP_ENV=production` raises `ValidationError` | `RESOLVED` |
| `GAP-D92-01` | Case/obfuscation-safe delimiter neutralization | Central | `STATIC`/`FIXTURE` | `test_day92_95_central_integration.py` `PASS` | `RESOLVED` |
| `GAP-D92-02` | Pre-inference `assess_prompt_security()` telemetry hook | DJ | `MOCKED`/`LIVE` | `test_phase4_dj_remediation.py` + `stg_be.log` `llm.prompt_security_assessment` | `RESOLVED` |
| `CAL-92-01` | Heuristic chars/token factor vs BPE (`3.5` underestimates JSON/Devanagari) | DJ | `LIVE` | `llama3.2:1b`: `2.8` safe (`+5.9%` to `+34.0%`); live E2E est `243` vs actual `237` (`+2.5%`); default stays `3.5` | `MITIGATED_STAGING` |
| `DIV-92-01` | Dual alias registries (`citation_alias.py` vs `EvidenceAliasRegistry`) | Pranjal | `FIXTURE` | `validate_strict_evidence_alias_token()` added; delta documented; both disabled | `OPEN` *(disabled)* |
| `RISK-P4-01` | Small models confuse `[E1]` with MITRE IDs / schema fields | DJ + Pranjal | `LIVE`/`FIXTURE` | `EXPERIMENTAL_CITATION_ALIAS_ENABLED=False` | `OPEN` *(disabled)* |
| `RISK-P4-02` | Model follows direct prompt injection (`3/4` live `llama3.2:1b`) | Pranjal | `LIVE` | `test_phase4_pranjal_remediation.py`: `4/4` blocked by deterministic gate (`0` bypasses) | `MITIGATED` |
| `RISK-P4-03` | Rendered RAG wrapper expansion (up to `6.349×` on 149-char chunk) | DJ + Central | `FIXTURE`/`LIVE` | Rendered char/byte caps enforced; measured `946 / 149 = 6.349×` live | `MITIGATED` |
| `ENV-35-01` | Host `:8000` Kafka consumer races `test_day35` (`duplicate_idempotent`) | DJ | `STATIC`/`LIVE` | `autosoc_db` `0` `day35-*` rows; staging uses isolated consumer off | `OPEN` |
| `ENV-89-01` | `llama3.2:latest` absent on central host (`2` skips in 10-suite run) | Central | `BLOCKED` | No unapproved pull; Ollama `0.40.25` verified | `BLOCKED` |
| `SCH-71-01` | Native SQL `tenant_id` columns deferred (13 migrations untouched) | All | `STATIC` | `git diff f8f5c56 -- backend/app/db/migrations` empty | `OPEN` *(gated)* |
| `INT-STG-01` | `.env.staging.example` comma `CORS_ALLOW_ORIGINS` & `KAFKA_CONSUMER_ENABLED=false` string | Central | `LIVE` | Fixed in `autosoc-wt-p4/backend/.env.staging.example`; Day 34 test preserved (`18/18` pass) | `RESOLVED_WORKTREE` |
| `RAM-HOST-01` | 8 GB host `std::bad_alloc` with dual Ollama models loaded | Central | `LIVE` | Mitigated with `OLLAMA_MAX_LOADED_MODELS=1` (`HTTP 200`); `503` fail-closed verified | `MITIGATED` |
| `UX-TENANT-HANDOFF-01` | `?next=` query string carries `alertId` across logout→relogin | Shreyash/Central | `LIVE` | `alpha_ref` did NOT leak, only URL `alrt-stg-01` banner | `OPEN` |
| `RESP-STG-768` | Tablet `768×1024` `overflowX: true` with live RAG + LLM cards | Shreyash/Central | `LIVE` | `stg-360` & `stg-1366` `false`; `stg-768` `true` | `OPEN` |
| `E2E-SCRIPT-01` | `Network.responseReceived` matched CORS `OPTIONS` before `POST` | Central | `LIVE` | Filter by `request.method === "POST"` in future runs | `OPEN` *(harness)* |
| `PHASE2-COPY-01` | `incident-detail-panel.tsx` dropped `Phase 2 boundary` text | Central | `MOCKED` | Restored in worktree; `day45` + `phase4` + `day92-95` `3/3` (`12/12`) pass | `RESOLVED_WORKTREE` |

---

## 11. Governance & Boundary Audit

- **SQL migrations (`backend/app/db/migrations/`):** `13` untouched files (`001`–`012` + `014`); `0` diffs vs `f8f5c56`.
- **Restricted files (`ChangeLog.md`, `Decisions.md`, `Flow.md`):** `0` diffs in both repos.
- **Prohibited imports (`openai`, `langgraph`, `langchain`, `shap`, `neo4j`, `py2neo`) in `backend/app/**/*.py`:** `[]`.
- **Secrets hygiene:** Zero secrets, passwords, hashes, or tokens committed or written to logs/browser storage.
- **Git hygiene:** Zero merges/pushes to `develop` or `main`; 6 pre-existing uncommitted central reconciliation files on `integration/day92-95` untouched.

---

## 12. Blocked Tests & Remaining Risks

- **Blocked (`ENV-89-01`):** `2` skipped tests in the 10-suite Phase 4 run (`llama3.2:latest` absent; no unapproved model pull).
- **Remaining Risks:** `RISK-P4-01`, `DIV-92-01`, `ENV-35-01`, `SCH-71-01`, `RAM-HOST-01` (8 GB host needs `OLLAMA_MAX_LOADED_MODELS=1` for simultaneous browser + Ollama staging), `UX-TENANT-HANDOFF-01`, `RESP-STG-768`, and `E2E-SCRIPT-01`.

---

## 13. Recommended Next Steps (Days 96–98 / Pre-Promotion)

1. Review and authorize committing/pushing the 2 small central worktree fixes (`incident-detail-panel.tsx`, `.env.staging.example`) and merging `integration/phase4-remediation` (plus the 6 Day 92–95 central reconciliation changes) only when ready.
2. Fix `UX-TENANT-HANDOFF-01` (strip query params from `?next=` on explicit `Sign Out`), `RESP-STG-768` (tablet wrap/min-w-0 inside live RAG/LLM cards), and `E2E-SCRIPT-01` (filter `POST` responses in Edge CDP).
3. Unify `citation_alias.py` onto `validate_strict_evidence_alias_token()` + strict `is False` + TTL/request binding before any future review of `EXPERIMENTAL_CITATION_ALIAS_ENABLED`.
4. Decide `ENV-89-01` (`llama3.2:latest` CI/host policy), `ENV-35-01` (dedicated test Kafka/DB isolation), and whether `CAL-92-01` default should move from `3.5` to `<= 2.8` when no tokenizer exists.

---

## 14. Final Decision

**`REMEDIATION_ACCEPTED_WITH_DOCUMENTED_LIMITATIONS`** — Controlled staging activation, unintercepted live Ollama `0.40.25` inference (`all-minilm:latest` + `llama3.2:1b`), tenant isolation, `GAP-D92-02` telemetry, `CAL-92-01` calibration, `DIV-92-01` strict validator, read-only context handoff, safe defaults (`44` default vs `46` staging routes), and combined Phase 4 / cross-phase regressions are all verified with concrete evidence. Production activation and all excluded scopes remain strictly off.
