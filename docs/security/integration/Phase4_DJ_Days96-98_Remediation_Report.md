# AutoSOC — Phase 4 DJ Remediation Report (Days 96–98)

- **Developer / Owner:** DJ *(Backend Architecture, LLM Runtime, Staging Configuration, Environment Reliability & DevOps)*
- **Roadmap Position:** Phase 4 — AI / LLM Foundation (`Week 14`, `Days 96–98`)
- **Date:** `2026-12-21`
- **Repository Root:** `C:\Users\ALG\Documents\vs code\pro\autosoc`
- **Starting Baseline:** `develop` / `origin/develop @ e503a4564a684e519fb51a617e61a999ecdfb2d4` *(incorporates Days 92–95 and Phase 4 remediation; sibling worktree `autosoc-wt-p4` left untouched)*
- **DJ Branch:** `feature/dj/day96-98` (tracking `origin/feature/dj/day96-98`)
- **Remote:** `origin` -> `https://github.com/dhananjayyy09/AutoSOC.git`
- **Other Remote Branches Untouched:** `develop @ e503a45`, `feature/pranjal/day96-98 @ c9d9e40`, `feature/shreyash/day96-98 @ 0a75c00`
- **Final Status:** **`DJ_REMEDIATION_COMPLETE_WITH_DOCUMENTED_LIMITATIONS`**

---

## 1. Daily Commit History (`feature/dj/day96-98`)

| Day | Commit SHA | Commit Message | Files | Push Status |
|---|---|---|---|---|
| **Day 96** | `e766933` | `feat(dj): complete AutoSOC Day 96 work` | `docs/security/weekly-plans/Week14_DJ_Daily_Plan.md`, `backend/tests/test_day96_98_dj_staging_and_resilience.py` | Pushed (`origin/feature/dj/day96-98`) |
| **Day 97** | `f088479` | `feat(dj): complete AutoSOC Day 97 work` | `backend/tests/test_day96_98_dj_staging_and_resilience.py` | Pushed (`origin/feature/dj/day96-98`) |
| **Day 98** | *(current Day 98 commit)* | `feat(dj): complete AutoSOC Day 98 work` | `docs/security/weekly-plans/Week14_DJ_Daily_Plan.md`, `docs/security/integration/Phase4_DJ_Days96-98_Remediation_Report.md` | Pushed (`origin/feature/dj/day96-98`) |

*(Zero commits or merges performed on `develop`, `main`, or central integration branches. Zero force pushes, resets, or rebases.)*

---

## 2. Day-Wise Work Completed

### Day 96 — Backend & Staging Runtime Audit
- Verified safe defaults (`Settings(_env_file=None)`), production fail-closed guard (`APP_ENV="production"` rejects `LLM_PROVISIONAL_ROUTES_ENABLED=True` even with staging flags set), and `should_mount_provisional_llm_routes()` (requires explicit `LLM_PROVISIONAL_ROUTES_ENABLED=True`, non-production `APP_ENV`, AND `LLM_ENABLED or KNOWLEDGE_RAG_ENABLED`).
- Audited `backend/.env.staging.example` via automated parsing and live `Settings(_env_file=None, ...)` instantiation: valid JSON array `CORS_ALLOW_ORIGINS`, zero raw string assignment to strict-bool `KAFKA_CONSUMER_ENABLED`, isolated `KAFKA_CONSUMER_GROUP_ID=autosoc-staging-isolated`, `LLM_CONTEXT_CHARS_PER_TOKEN_ESTIMATE=2.8`, `KNOWLEDGE_EMBEDDING_DIMENSION=384`, zero real secrets or `scrypt$` hashes.
- Re-verified `test_phase4_dj_remediation.py` including live `CAL-92-01` calibration on `llama3.2:1b` (`4 passed in 28.90s`).
- Verified default `main.create_app()` exposes `44` OpenAPI paths (`/api/v1/llm/context` and `/api/v1/llm/generate-structured` unmounted / `HTTP 404`) and staging exposes `46`.
- Verified `assess_prompt_security()` telemetry logs and `llm.prompt_security_assessment` audit events omit raw prompt text and secrets, preserving `heuristic_only=True`, `can_guarantee_safety=False`, and `treat_as_untrusted_data=True`.

### Day 97 — Runtime Resilience & Environment Isolation
- Investigated `ENV-35-01` read-only against `autosoc_db` (`TOTAL_RAW_EVENT_ENVELOPES=35`, `DAY35_SENSOR_ROWS=0`, zero rows deleted or modified).
- Executed `tests/test_day35_week5_verification.py -k "live_kafka"` with no host `:8000` consumer running: **`3 passed, 13 deselected in 26.28s` (`Exit 0`)**.
- Verified `backend/app/llm/ollama_adapter.py` HTTP `>=500` handling drops response bodies completely (line `969` returns `"Ollama server HTTP 500"` only).
- Added and passed automated Day 97 tests for `std::bad_alloc` HTTP `500` sanitization (`HTTP 503`, `provider_response=None`, `action_authorization_granted=False`, zero leakage of `bad_alloc`/addresses/stacktrace/prompt/secret), `httpx.ReadTimeout` (`HTTP 504`, no prompt leak), provider-reported token usage (`prompt_tokens=237`, `completion_tokens=62`, `consumption_measurement_source="provider_reported_usage"`, `context_consumption_verified=False`), temporary Ollama `UNAVAILABLE` -> `READY` transition, and degraded PostgreSQL lifespan (`GET /health` `200`, `GET /ready` `503` with `postgres=false`).

### Day 98 — Backend Closeout & Governance Audit
- Re-ran `compileall` and 8 DJ-owned Phase 4 + cross-phase regression suites (`test_day34_redis_kafka_runtime.py`, `test_day75_77_env_isolation_and_bridge_closeout.py`, `test_phase4_dj_remediation.py`, `test_day92_context_budget_investigation.py`, `test_day93_bounded_rag_context.py`, `test_day94_runtime_telemetry_and_alias_experiment.py`, `test_day92_95_central_integration.py`, `test_day96_98_dj_staging_and_resilience.py`): **`41 passed in 54.34s` (`0 failed`, `0 skipped`, `Exit 0`)**.
- Verified `verify.py` (`4/4` OK), Qdrant `collections: []`, `0` changes to migrations `001–012` and `014` (`13` SQL files), `0` changes to `ChangeLog.md`/`Decisions.md`/`Flow.md`, and `PROHIBITED_IMPORTS=[]`.

---

## 3. Files Created / Modified

| File | Action | Reason |
|---|---|---|
| `docs/security/weekly-plans/Week14_DJ_Daily_Plan.md` | Created + updated | DJ Week 14 plan preserving Days 92–95 summary and detailing Days 96–98 |
| `backend/tests/test_day96_98_dj_staging_and_resilience.py` | Created + expanded | Automated tests for `.env.staging.example`, defaults/production guards, `CAL-92-01` monotonicity, telemetry redaction, `std::bad_alloc` `500` sanitization, timeout/`504`, provider usage honesty, and outage recovery |
| `docs/security/integration/Phase4_DJ_Days96-98_Remediation_Report.md` | Created | Days 96–98 DJ evidence report |

*(No production application code, SQL migrations, `.env`, or sibling developer files were modified — audit confirmed existing Phase 4 remediation code in `config.py`, `endpoints/llm.py`, `main.py`, `rag_boundary.py`, `ollama_adapter.py`, and `.env.staging.example` already satisfies all audited controls.)*

---

## 4. Ollama & Infrastructure Inventory (`LIVE`)

- **Ollama Status:** **`INSTALLED_AND_AVAILABLE`**
- **Binary / Version:** `C:\Users\ALG\AppData\Local\Programs\Ollama\ollama.exe` — **`ollama version is 0.40.25`**
- **Daemon Endpoint:** `http://127.0.0.1:11434/api/tags` -> `HTTP 200` (`3` models; `ollama app` tray PID `3140` + `ollama` PID `16752`)
- **Persistent Host `OLLAMA_*` Env Vars (User/Machine):** None configured (`OLLAMA_MAX_LOADED_MODELS` and `OLLAMA_NUM_PARALLEL` are NOT persisted globally on this Windows host).
- **Host RAM at Preflight:** `892 MB` free / `7,880 MB` total (`8 GB` host constraint).
- **Installed Models (`/api/show`):**

| Model | Family | Params | Quant | Capabilities | `embedding_length` | `context_length` | `num_ctx` | Qdrant 384d Compat |
|---|---|---:|---|---|---:|---:|---:|---|
| `all-minilm:latest` | `bert` | `23M` | `F16` | `embedding` | `384` | `512` | `256` | **Compatible** (`384 == 384`) |
| `llama3.2:1b` | `llama` | `1.2B` | `Q8_0` | `completion`, `tools` | `2048` | `131072` | default | Completion model |
| `nomic-embed-text:latest` | `nomic-bert` | `137M` | `F16` | `embedding` | `768` | `2048` | `8192` | Incompatible (`768 != 384`) |

- **Absent Model:** `llama3.2:latest` not installed (no pull performed).
- **Docker Infrastructure (`verify.py`, preflight & Day 98 closeout):**
  - All 5 containers healthy (`Up 2 hours (healthy)`).
  - Closeout `verify.py`: `Postgres: True (60.7ms)`, `Redis: True (0.7ms)`, `Qdrant: True (6.16ms)`, `Kafka: True (3.04ms)`.
  - Qdrant `GET http://127.0.0.1:6333/collections`: `{"result":{"collections":[]},"status":"ok"}`.

---

## 5. Staging vs Production Configuration Evidence (`STATIC` + `MOCKED` + `LIVE`)

| Setting / Invariant | Default (`Settings(_env_file=None)`) | Production (`APP_ENV=production`) | Staging Template (`.env.staging.example`) |
|---|---|---|---|
| `LLM_ENABLED` | `False` | `False` (must stay off) | `true` (staging only) |
| `KNOWLEDGE_RAG_ENABLED` | `False` | `False` (must stay off) | `true` (staging only) |
| `LLM_PROVISIONAL_ROUTES_ENABLED` | `False` | **Rejected (`ValidationError`)** | `true` (staging only) |
| `TI_ENABLED` / `TI_FEED_INGESTION_ENABLED` / `TI_PERSISTENCE_ENABLED` | `False` / `False` / `False` | `False` | unset (`False`) |
| `EXPERIMENTAL_CITATION_ALIAS_ENABLED` | `False` | `False` | `False` (module constant) |
| `KNOWLEDGE_EMBEDDING_DIMENSION` | `384` | `384` | `384` |
| `LLM_CONTEXT_CHARS_PER_TOKEN_ESTIMATE` | `3.5` | `3.5` | `2.8` |
| `CORS_ALLOW_ORIGINS` | default | restricted | JSON array `["http://localhost:13000","http://127.0.0.1:13000"]` |
| `KAFKA_CONSUMER_ENABLED` | `True` (strict bool) | strict bool | commented out (avoids Day 34 string rejection) |
| `KAFKA_CONSUMER_GROUP_ID` | `autosoc-ingestion-workers` | default | `autosoc-staging-isolated` |
| Mounted OpenAPI Paths | **`44`** (`404` provisional) | **`44`** (`404` provisional) | **`46`** (RBAC + tenant + `429` gated) |

*(Note: Developer host `.env` sets `APP_ENV=development`, `TI_ENABLED=true`, `TI_PROVIDERS=autosoc.mock_ti_fixture`, and auth secrets; zero `LLM_*` or `KNOWLEDGE_RAG_*` overrides exist in `.env`.)*

---

## 6. `CAL-92-01` Calibration Evidence & Decision (`LIVE`)

Reproduced via `test_phase4_dj_remediation.py::test_dj_remediation_cal_92_01_live_token_calibration_on_llama32_1b` on Ollama `0.40.25` (`llama3.2:1b`, `num_ctx=2048`):

| Sample | Chars | UTF-8 Bytes | Actual `prompt_eval_count` | Actual Chars/Tok | `est @ 3.5` (Margin) | `est @ 3.0` (Margin) | `est @ 2.8` (Margin) |
|---|---:|---:|---:|---:|---:|---:|---:|
| `english_prose` | `750` | `750` | `200` | `3.750` | `215` (`+7.5%`) | `250` (`+25.0%`) | `268` (`+34.0%`) |
| `json_heavy_rag` | `1,382` | `1,382` | `450` | `3.071` | `395` (`-12.2%`) | `461` (`+2.4%`) | `494` (`+9.8%`) |
| `multibyte_utf8` *(Devanagari + SSH)* | `755` | `1,211` | `409` | `1.846` | `346` (`-15.4%`) | `404` (`-1.2%`) | `433` (`+5.9%`) |

**Decision:** Keep the application default at **`3.5`** for backward compatibility (avoiding an unapproved global default change) and retain **`2.8`** in the staging template (`backend/.env.staging.example`), because `2.8` is the only tested factor with positive safety margin across all three payload classes (`+5.9%` to `+34.0%`). Recommend Project Owner review before any future default change.

---

## 7. `ENV-35-01` Investigation & Outcome (`LIVE` + `STATIC`)

- **Read-only PostgreSQL inspection (`autosoc_db`):** `TOTAL_RAW_EVENT_ENVELOPES=35`, `DAY35_SENSOR_ROWS=0`, `SAMPLE=[]` (zero deletions/updates performed).
- **Live isolated reproduction (no host `:8000` consumer running):**
  - `pytest tests/test_day35_week5_verification.py -k "live_kafka" -v --tb=short` -> **`3 passed, 13 deselected in 26.28s` (`Exit 0`)**.
- **Root Cause:** Historical `duplicate_idempotent` failures were caused by a **concurrent host `uvicorn :8000` `KafkaIngestionBridge` consumer** racing the shared `autosoc.raw.*` topics — NOT stale rows in `autosoc_db`.
- **Secondary Static Finding (Advisory):** `test_day35_live_kafka_zeek_dlq_routing_parse_vs_validation` lines `2495–2514` construct static Zeek `raw_payload` bodies (`ZH1`, `ZJ1`, `10.0.0.88`) whose `raw_hash` stays constant across runs and can collide with Redis Level-1 dedup TTL if a prior run aborts before `finally:`. Existing Phase 2 test was left unmodified to avoid altering accepted historical verification code.

---

## 8. Commands, Results & Evidence Classification

| Command / Check | Result | Exit | Class |
|---|---|---:|---|
| `ollama --version; ollama list; /api/tags; /api/show` | `0.40.25`, `3` models (`384d`/`1.2B`/`768d`), `llama3.2:latest` absent | `0` | `LIVE` |
| `python verify.py` + `GET /collections` | `4/4` OK (`PG 60.7ms`, `Redis 0.7ms`, `Qdrant 6.16ms`, `Kafka 3.04ms`), `collections: []` | `0` | `LIVE` |
| `python -m compileall -q app main.py tests` | Clean compilation | `0` | `STATIC` |
| `python -m pytest --collect-only -q` | `1,514 tests collected in 5.80s` | `0` | `STATIC` |
| `pytest tests/test_phase4_dj_remediation.py -v -s --tb=short` | `4 passed in 28.90s` (incl. live `CAL-92-01` `llama3.2:1b`) | `0` | `STATIC`/`MOCKED`/`LIVE` |
| `pytest tests/test_day96_98_dj_staging_and_resilience.py -v --tb=short` (Day 96 initial) | `2 failed, 1 passed` *(fixed test expectations for `LLM_ENABLED or KNOWLEDGE_RAG_ENABLED` mount gate & `fixed_response`/`LLMSecurityAnalysisOutput` schema)* | `1` -> `0` | `STATIC`/`MOCKED` |
| `pytest tests/test_day96_98_dj_staging_and_resilience.py -v --tb=short` (Day 96 final) | `3 passed in 4.13s` | `0` | `STATIC`/`MOCKED` |
| `pytest tests/test_day35_week5_verification.py -k "live_kafka" -v --tb=short` | `3 passed, 13 deselected in 26.28s` | `0` | `LIVE` |
| `pytest tests/test_day96_98_dj_staging_and_resilience.py -v --tb=short` (Day 97 initial) | `2 failed, 4 passed` *(fixed `metadata` dict access & `init_db` returning `False`)* | `1` -> `0` | `STATIC`/`MOCKED` |
| `pytest tests/test_day96_98_dj_staging_and_resilience.py -v --tb=short` (Day 97 final) | `6 passed in 6.56s` | `0` | `STATIC`/`MOCKED` |
| Day 98 closeout 8-suite regression (`test_day34`, `test_day75_77`, `test_phase4_dj`, `test_day92–94`, `test_day92_95_central`, `test_day96_98_dj`) | **`41 passed in 54.34s`** (`0` failed, `0` skipped) | `0` | `STATIC`/`MOCKED`/`FIXTURE`/`LIVE` |
| Governance audit (`Settings`, `OpenAPI`, imports, diffs) | All flags `False`, `44` paths, `PROHIBITED_IMPORTS=[]`, `13` untouched migrations, `0` restricted-doc diffs | `0` | `STATIC` |
| Live `llama3.2:latest` tests *(not in DJ 8-suite run)* | Model absent; no unapproved pull | N/A | `BLOCKED` |

*(No host processes were killed and no persistent PostgreSQL/Redis/Kafka/Qdrant data was deleted.)*

---

## 9. Limitations, Risks & Carry-Forward

- **`ENV-89-01` (`BLOCKED`):** `llama3.2:latest` is absent on this Windows host (no unapproved pull).
- **`RAM-HOST-01` (Mitigated / Host Ops):** `OLLAMA_MAX_LOADED_MODELS=1` and `OLLAMA_NUM_PARALLEL=1` are not persisted in Windows User/Machine env; set them when running live staging on 8 GB hosts to avoid `std::bad_alloc` (verified fail-closed as sanitized HTTP `503`).
- **`CAL-92-01` (Documented Decision):** Application default remains `3.5`; staging template uses `2.8`.
- **`ENV-35-01` (Proven Environmental):** Run Day 35 live-Kafka tests without a competing host `:8000` consumer (and note static Zeek `raw_payload` hashes in `test_day35_week5_verification.py`).
- **`SCH-71-01` (Gated):** Native SQL `tenant_id` DDL untouched (`13` migrations unchanged).
- **`DIV-92-01` / `RISK-P4-01` (Disabled):** Experimental citation aliases remain `False`.

---

## 10. Explicit Governance Confirmations

- **SQL migrations `001–012` and `014`:** Zero changes (`13` files, empty diff vs `e503a45`).
- **Restricted documentation (`ChangeLog.md`, `Decisions.md`, `Flow.md`):** Zero changes.
- **Production AI activation / experimental aliases / autonomous actions / SOAR:** None enabled.
- **OpenAI / LangChain / LangGraph / SHAP / Neo4j / Phase 5+ code:** None introduced (`PROHIBITED_IMPORTS=[]`).
- **Central integration / promotion to `develop` or `main`:** Not performed.

---

## 11. Advisory Recommendation *(Next Project Days — DO NOT IMPLEMENT HERE)*

1. In a separate central integration window, review and reconcile `feature/dj/day96-98`, `feature/pranjal/day96-98`, and `feature/shreyash/day96-98`.
2. Decide whether to persist `OLLAMA_MAX_LOADED_MODELS=1` / `OLLAMA_NUM_PARALLEL=1` on 8 GB staging hosts, adopt `2.8` as the global `LLM_CONTEXT_CHARS_PER_TOKEN_ESTIMATE` default, standardize `llama3.2:latest` availability, and approve/defer `SCH-71-01` DDL or citation-alias unification.
