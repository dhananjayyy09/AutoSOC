# AutoSOC — DJ Implementation Report (`Phase 5 · Week 20 · Days 127–130`)

## 1. Executive Summary

- **Developer / Ownership:** DJ — Backend Architecture, Orchestration, AI Infrastructure and DevOps
- **Phase / Week / Window:** Phase 5 — Multi-Agent System · Week 20 · Days 127–130 *(strictly bounded; Days 131+ and Phase 6 NOT started)*
- **Branch:** `feature/dj/day127-130`
- **Verified Baseline:** `develop` / `origin/develop @ cbdccaaa396600aacd3b438bdfce07eb6c41ab80` *(contains `integration/day124-126 @ 3e596da` and central reconciliation `b3a0d53`)*
- **Week 20 Standalone Daily Plan (4+3 Cadence):** [Week20_DJ_Daily_Plan.md](../weekly-plans/Week20_DJ_Daily_Plan.md) — originally committed at **`e3ee036d2a9ab85aceee8c6aeacbc49c4119437c`**, moved unmodified to `docs/security/weekly-plans/Week20_DJ_Daily_Plan.md` *(added post-implementation without rewriting Git history; see Section 16 for honest deviation tracking)*
- **Outcomes:**
  - **Day 127 (`SEC-124-05` — `RESOLVED`):** Unified correlation ID validation under one canonical compiled regex (`CANONICAL_CORRELATION_ID_RE = ^[A-Za-z0-9][A-Za-z0-9._:-]{1,63}$`, `re.ASCII`, control-char and surrounding-whitespace rejected) shared by `logging.py`, `RequestLoggingMiddleware`, `contracts.py`, `communication.py`, `http_contracts.py`, `endpoints/agents.py`, and Kafka DLQ contracts.
  - **Day 128 (`ADR-P5-IDEM-002`):** Reproduced the real single-process concurrent duplicate race in `IdempotencyLedger` (`calls=2`, `deduplicated=[False, False]` across an `await` yield) plus transient-failure caching, and published standalone ADR [Phase5_Idempotency_Concurrency_ADR.md](../architecture/Phase5_Idempotency_Concurrency_ADR.md) comparing Option A (improved single-process in-flight `asyncio.Future` coalescing) vs Option B (approval-gated Redis / PostgreSQL `015+`). **Zero persistence implementation, zero DDL, Migration `014` untouched.**
  - **Day 129 (`RAM-HOST-01`):** Documented host RAM / model resource budgets (`>= 3,584 MB` / 3.5 GB free RAM target for `llama3.2:latest`) and added stdlib-only read-only preflight utility [check_model_readiness.py](../../../backend/scripts/check_model_readiness.py) that classifies blocked models as `BLOCKED` (exit `2` under `--require-ready`) and never claims live inference from `/api/tags` metadata.
  - **Day 130 (Regression, Governance & Handover):** All backend syntax, focused Day 127–129 + Phase 1 tests (`65 passed`), 25 Phase 5 suites (`239 passed, 8 deselected`), 3 Phase 1–2 suites (`16 passed`), 37 Phase 3–4 suites (`226 passed, 3 skipped, 25 deselected`), governance checks (`44` default paths, `6/6` `404` probes, `11/11` defaults `False`, `22/22` action parity, single canonical scheduler, `0` prohibited/network imports, `0` protected-file diffs) passed with exit `0`.
- **Report Separation:** Dedicated strictly to DJ; separate from Pranjal and Shreyash reports.

---

## 2. Verified Baseline and Branch Details

- **Pre-edit Working Tree:** Clean (`## develop...origin/develop`), zero staged/unstaged/untracked changes. Preserved stashes (`stash@{0..2}`) and earlier unrelated branch `security/google-api-key-remediation @ 689c889` untouched.
- **Actual Baseline vs Historical Note:** `develop` / `origin/develop` was already promoted to `cbdccaaa396600aacd3b438bdfce07eb6c41ab80` (merging `integration/day124-126 @ 3e596da`!). `feature/dj/day127-130` was created directly from `cbdccaaa396600aacd3b438bdfce07eb6c41ab80`.
- **Remote Check:** No pre-existing `feature/dj/day127-130` branch existed locally or on `origin`.
- **Prior `SEC-124-01..07` Baseline Context:** Reviewed [day124-126_central_integration_report.md](./day124-126_central_integration_report.md): `SEC-124-01/02/04/06/07` were already `RESOLVED`, `SEC-124-03` was `ACCEPTED_LIMITATION`, and `SEC-124-05` was `PARTIALLY_RESOLVED` (addressed in Day 127 below).

---

## 3. Day-Wise Implementation Details

### Day 127 — Correlation ID Contract Alignment (`SEC-124-05`)
- Audited every correlation ID site across `backend/app/`: `core/logging.py`, `core/exceptions.py` (`RequestLoggingMiddleware`), `api/v1/endpoints/agents.py`, `agents/contracts.py`, `agents/communication.py`, `agents/http_contracts.py`, `events/kafka_bridge.py`, and `events/kafka_contract.py`.
- Defined `CANONICAL_CORRELATION_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{1,63}$", re.ASCII)` (keeping `_VALID_CORRELATION_ID_RE` alias) and `is_valid_correlation_id()` in `backend/app/core/logging.py`.
- Wired the exact same compiled regex object into `agents/contracts.py`, `agents/communication.py`, `agents/http_contracts.py`, and `api/v1/endpoints/agents.py`.
- Preserved existing Phase 1–5 HTTP contract semantics (`normalize_correlation_id` replaces invalid headers safely with a fresh 32-char UUID4 hex without echoing untrusted values; `AgentTaskEnvelope` raises `ValidationError` without echoing untrusted values).
- **Compatibility Implications Documented:**
  - *Stricter rejections (intentional `SEC-124-05` closure):* 1-character IDs (`"a"`), leading punctuation (`".bad"`, `"-bad"`, `"_bad"`, `":bad"`), non-ASCII Unicode (`"ébc"`, `"req-αβ"`, `"\u202e"`), trailing newlines (`"ab\n"`), and surrounding spaces (`" ab "`) are now rejected and replaced with a UUID4 hex in `logging.py` / middleware (matching `AgentTaskEnvelope`).
  - *Relaxation aligning with Phase 5:* ASCII colon `:` is now accepted after the leading alphanumeric character (e.g. `"trace:d127-01"`), matching `AgentTaskEnvelope`, `specialists/contracts.py`, and frontend `STRICT_ASCII_ID_RE`. Zero existing Phase 1–4 tests relied on rejecting `:` or accepting 1-char/leading-punctuation IDs.

### Day 128 — Idempotency Concurrency Assessment & ADR (`ADR-P5-IDEM-002`)
- Audited `IdempotencyLedger` (`backend/app/agents/communication.py:93`) and `AgentCommunicationBroker.dispatch_task()` (`communication.py:508–555`).
- Added characterization suite `backend/tests/test_day128_idempotency_concurrency.py` reproducing sequential dedup, the concurrent `await`-yield duplicate race (`calls=2`, `deduplicated=[False, False]`), tenant isolation, LRU eviction, `LEDGER-TRUTHY-118`, unconditional caching of retryable `UNAVAILABLE` failures, and chained partial-failure replay.
- Authored standalone ADR `docs/security/architecture/Phase5_Idempotency_Concurrency_ADR.md` (`ADR-P5-IDEM-002`) comparing Option A (improved single-process in-flight `asyncio.Future` coalescing + failure-caching policy + TTL) vs Option B1 (Redis `SET NX PX` lease, fail-closed `503`) vs Option B2 (PostgreSQL Migration `015+`, blocked by `SCH-71-01`).
- **Explicit Confirmation:** No Redis/PostgreSQL persistence implemented, no DDL created, Migration `014` untouched.

### Day 129 — Model Execution Environment & Infrastructure Readiness (`RAM-HOST-01`)
- Inspected host resources and live Ollama `:11434` (`/api/tags`, `/api/version`) read-only without downloading models, running inference, or changing flags (`backend/app/llm/` untouched).
- Documented reproducible free-RAM resource targets accounting for weights, KV cache, OS, and Docker services (`>= 3,584 MB` / 3.5 GB for `llama3.2:latest`, `>= 2,560 MB` for `llama3.2:1b`, `>= 1,024 MB` for `nomic-embed-text:latest`, `>= 512 MB` for `all-minilm:latest`).
- Added stdlib-only read-only preflight CLI `backend/scripts/check_model_readiness.py` supporting `--base-url`, `--model`, and `--require-ready` (exit code `2` when any requested model is `BLOCKED`).
- Added mocked unit tests `backend/tests/test_day129_model_readiness_preflight.py` verifying unreachable daemon, low RAM, missing model, missing telemetry, sufficient RAM (`METADATA_READY_UNVERIFIED`, `inference_verified=False`), and CLI exit code `2`.

### Day 130 — Backend Regression, Governance, Documentation & Handover
- Executed `compileall`, focused Day 127–129 + Phase 1 tests, 25 Phase 5 suites (`-k "not live"`), 3 Phase 1–2 suites, 37 Phase 3–4 suites (`-k "not live"`), live read-only readiness probes, governance checks, and staging vs default route-mounting verification (Section 10).
- Prepared this standalone implementation report, committed cleanly on `feature/dj/day127-130`, and pushed to `origin/feature/dj/day127-130`.

---

## 4. Files Created and Modified

**Modified (5 files — Day 127):**
- `backend/app/core/logging.py`
- `backend/app/agents/contracts.py`
- `backend/app/agents/communication.py`
- `backend/app/agents/http_contracts.py`
- `backend/app/api/v1/endpoints/agents.py`

**Created (5 files across Days 127–129 + this report):**
- `backend/tests/test_day127_correlation_id_contract.py` *(Day 127)*
- `backend/tests/test_day128_idempotency_concurrency.py` *(Day 128)*
- `docs/security/architecture/Phase5_Idempotency_Concurrency_ADR.md` *(Day 128)*
- `backend/scripts/check_model_readiness.py` *(Day 129)*
- `backend/tests/test_day129_model_readiness_preflight.py` *(Day 129)*
- `docs/security/integration/day127-130_DJ_implementation_report.md` *(Day 130 — this file)*

Zero edits to `frontend/`, `backend/app/llm/`, `backend/app/agents/specialists/`, `backend/app/db/migrations/`, `backend/requirements.txt`, `ChangeLog.md`, `Decisions.md`, or `Flow.md`.

---

## 5. Commit SHAs (`feature/dj/day127-130`)

| Day | Commit SHA | Summary | Diff Stat |
|---|---|---|---|
| Baseline | `cbdccaaa396600aacd3b438bdfce07eb6c41ab80` | `merge: integrate Day 124-126 into develop` | — |
| Day 127 | `8a89d2d9689191d99c1769172434467bb605243b` | `fix(core): align canonical correlation ID contract across middleware and Phase 5 (Day 127 / SEC-124-05)` | `6 files, +304/-11` |
| Day 128 | `e96b8b354aa7bdb280bec681f7580ea11091cd8f` | `docs(phase5): add idempotency concurrency ADR and race characterization tests (Day 128)` | `2 files, +404` |
| Day 129 | `27c76bb1a3d9fc3bd25524c04a236a92e073cd29` | `feat(infra): add read-only Ollama model and host RAM readiness preflight (Day 129)` | `2 files, +366` |
| Day 130 | `47980851b3ecfe75b9e421000369c3861a80e854` | `docs(phase5): record DJ Day 127-130 implementation report` | `1 file, +245` |
| Week 20 Plan | `e3ee036d2a9ab85aceee8c6aeacbc49c4119437c` | `docs(phase5): add standalone Week 20 DJ 4+3 daily plan (Days 127-133)` | `1 file, +275` |
| Report Addendum | *(addendum commit recorded in final reply)* | `docs(phase5): link Week 20 DJ daily plan and add completion/deviation tracking` | `1 file` |

---

## 6. Correlation ID Contract Changes and Regression Evidence

- **Single Canonical Definition:** `backend/app/core/logging.py` exports `CANONICAL_CORRELATION_ID_RE` (`^[A-Za-z0-9][A-Za-z0-9._:-]{1,63}$`, `re.ASCII`) and `is_valid_correlation_id()`.
- **Verified Identity Across All Layers (`test_day127_single_canonical_regex_shared_across_layers`):** `_VALID_CORRELATION_ID_RE`, `contracts._ASCII_ID_RE`, `communication._ASCII_ID_RE`, `http_contracts._ASCII_ID_RE`, and `endpoints/agents._ASCII_ID_RE` are all the exact same compiled regex object (`is` identity).
- **Regression Matrix (`test_day127_correlation_id_contract.py` — all passed):**
  - 1-char (`"a"`, `"0"`, `"Z"`): replaced with 32-hex UUID in logging/middleware; `ValidationError` in `AgentTaskEnvelope` without echoing input.
  - Leading punctuation (`".abc"`, `"-abc"`, `"_abc"`, `":abc"`, `"."`, `"-"`): replaced in logging/middleware; `ValidationError` in DTO.
  - Valid alphanumeric (`"ab"`, `"9z"`, `"req-day16-001"`, `"corr_ci-124.ok"`, `"trace:abc-123"`, `"A0:b._-9"`): preserved verbatim across logging, `RequestLoggingMiddleware`, `AgentTaskEnvelope`, staging HTTP (`X-Request-ID == X-Correlation-ID == body.correlation_id`), and Kafka `resolve_failure_route().correlation.correlation_id`.
  - Max length (`"a" * 64`): accepted verbatim across all layers.
  - Overlong (`"a" * 65`, `"req-" + "x" * 120`): replaced / rejected without echo.
  - Empty / whitespace (`None`, `""`, `"   "`, `"\t"`, `" ab"`, `"ab "`, `" ab "`): replaced / rejected.
  - Unicode / control / malformed (`"ab\n"`, `"\rab"`, `"bad\nid"`, `"bad\r\nid"`, `"ab\x00cd"`, `"ab\x7fcd"`, `"ébc"`, `"req-αβ"`, `"req\u202e12"`, `"id with spaces"`, `"../evil"`, `"req/slash"`, `"<script>alert(1)</script>"`, `"req?a=1"`): replaced / rejected (including raw ASGI scope bytes bypassing `httpx`'s ASCII header encoder!).
- **`SEC-124-05` Final Disposition:** **`RESOLVED`** on `feature/dj/day127-130`.

---

## 7. Idempotency Concurrency Assessment

- **Sequential replay:** `calls == 1`, `deduplicated == [False, True]`, `task_id` / `correlation_id` updated on replay.
- **Concurrent duplicate race (`asyncio.gather` across `await` yield):** **Reproduced** (`both_entered=True`, `calls == 2`, `deduplicated == [False, False]`, `len(ledger) == 1`). No single-flight lock exists today.
- **Tenant isolation & LRU cap:** `(tenant-alpha, k1)`, `(tenant-beta, k1)`, `(tenant-gamma, k1)` isolated; `max_entries=2` evicts oldest; caller-injected empty ledger preserved (`LEDGER-TRUTHY-118`).
- **Failure caching behavior:** `self._ledger.put(...)` caches retryable `UNAVAILABLE` outcomes unconditionally (`u1.status == u2.status == UNAVAILABLE`, `u2.deduplicated == True`, `unavail_calls == 1`). In chained runs (`idem-chain`), step 0 `COMPLETED` and step 1 `UNAVAILABLE` both replay from cache (`step0_calls=1`, `step1_calls=1`).
- **Non-claim:** Zero restart durability, zero distributed guarantee, strictly `--workers 1`.

---

## 8. ADR Content and Recommendation (`ADR-P5-IDEM-002`)

Full standalone ADR: [Phase5_Idempotency_Concurrency_ADR.md](../architecture/Phase5_Idempotency_Concurrency_ADR.md).
- **Option A (Recommended Short-Term for `--workers 1` Staging):** Per-key bounded `_inflight: dict[tuple[str, str], asyncio.Future]` leader-follower coalescing (`asyncio.shield()` for waiters, guaranteed `finally:` cleanup on cancellation/exception) plus explicit non-caching of retryable `TIMEOUT`/`UNAVAILABLE` outcomes and optional TTL. Zero DDL, zero external failure modes, strictly single-process.
- **Option B1 (Approval-Gated Multi-Worker Staging):** Redis `SET NX PX` lease + TTL payload cache with fail-closed `HTTP 503` on Redis outage and `model_validate_json()` re-validation on read (volatile; no SQL DDL).
- **Option B2 (Approval-Gated Production / Compliance):** PostgreSQL `Migration 015+` with `UNIQUE (tenant_id, idempotency_key)` and durable `agent_investigations` tables (blocked by `SCH-71-01` / Migration `014`).
- **Trade-Off:** Adopt Option A in the next authorized window for `--workers 1` staging; defer B1/B2 until explicit Project Owner authorization.

---

## 9. Model Infrastructure Readiness Findings (`RAM-HOST-01`)

Live read-only preflight executed on host **`DJ` (`Windows-10-10.0.26300-SP0`)**, Ollama **`0.40.26`** (`http://127.0.0.1:11434`), `RAM_TOTAL_MB = 7,879.9 MB`:

| Model | Role | Reported Disk Size | Min Free RAM Target | Installed | Observed Free RAM | Preflight Status | `inference_verified` |
|---|---|---:|---:|---|---:|---|---|
| `all-minilm:latest` | embedding (`384d`, `F16`, `23M`) | `43.8 MB` | `512.0 MB` | Yes | `813.1 MB` | **`METADATA_READY_UNVERIFIED`** | **`false`** |
| `nomic-embed-text:latest` | embedding (`768d`, `F16`, `137M`) | `261.6 MB` | `1,024.0 MB` | Yes | `813.1 MB` | **`BLOCKED`** (`RAM-HOST-01`) | **`false`** |
| `llama3.2:1b` | completion (`Q8_0`, `1.2B`) | `1,259.9 MB` | `2,560.0 MB` | Yes | `813.1 MB` | **`BLOCKED`** (`RAM-HOST-01`) | **`false`** |
| `llama3.2:latest` | completion (`Q4_K_M`, `3.2B`) | `1,925.8 MB` | `3,584.0 MB` (3.5 GB) | Yes | `813.1 MB` (`829.8 MB`) | **`BLOCKED`** (`RAM-HOST-01`) | **`false`** |

- **`inference_executed`:** `false` (no model downloads, no forced loads, no LLM inference claimed).
- **`--model llama3.2:latest --require-ready`:** Returned `overall_status: "BLOCKED"` with **exit code `2`**.
- **Reproducible Model-Test Host Requirement:** Dedicated host or reclaimed memory window with **`>= 3,584 MB` (3.5 GB) free physical RAM** for `llama3.2:latest` (recommended host spec: `>= 16 GB` total RAM when running Docker Postgres/Redis/Qdrant/Kafka + Next.js + Ollama concurrently), `>= 2,560 MB` free for `llama3.2:1b`, `>= 1,024 MB` free for `nomic-embed-text:latest`.

---

## 10. Exact Testing Commands and Results *(Host: `DJ`, Single Host Only)*

| Task | Exact Command (PowerShell, `PYTHONPATH=backend`, `.venv\Scripts\python.exe`) | Selection | Result | Duration | Exit Code |
|---|---|---|---|---:|---:|
| Compile | `python -m compileall -q backend\app backend\main.py backend\scripts backend\tests` | Full backend + scripts + tests | Clean | <5s | **`0`** |
| Initial focused attempt (`task-17847`) | `pytest test_day127... test_phase1_observability_day16... ...` | Collection check | `1` collection error (`build_dead_letter_event` import name; fixed to `resolve_failure_route`) | `8.75s` | **`2`** |
| Second focused attempt (`task-17859`) | `pytest test_day127... test_day128... test_day129... test_phase1_observability_day16... test_phase1_reliability_day19...` | 5 suites | `9 failed, 56 passed` (`dlq.correlation.correlation_id`, non-ASCII httpx header, test counter reuse before `u1`; all 3 test-only issues fixed) | `28.87s` | **`1`** |
| **Final focused (`task-17871`)** | `pytest backend/tests/test_day127_correlation_id_contract.py backend/tests/test_day128_idempotency_concurrency.py backend/tests/test_day129_model_readiness_preflight.py backend/tests/test_phase1_observability_day16.py backend/tests/test_phase1_reliability_day19.py -q --tb=short` | 5 suites | **`65 passed, 0 failed`** | `14.72s` | **`0`** |
| **All Phase 5 (`task-17871`)** | `pytest $p5 -k "not live" -q --tb=short` (`test_day113..test_day129`) | **25 suites** | **`239 passed, 8 deselected, 0 failed`** | `77.58s` | **`0`** |
| **Phase 1–2 (`task-17878`)** | `pytest test_core.py test_phase1_hardening_day17.py test_phase1_reliability_day18.py -q --tb=short` | 3 suites | **`16 passed, 0 failed`** | `32.72s` | **`0`** |
| **Phase 3–4 (`task-17878`)** | `pytest $p34 -k "not live" -q --tb=short` (`test_day90..test_day112`) | **37 suites** | **`226 passed, 3 skipped, 25 deselected, 0 failed`** | `80.33s` | **`0`** |
| Live preflight (matrix) (`task-17859`) | `python backend/scripts/check_model_readiness.py` | 4 configured models | `PARTIAL_BLOCKED` (`all-minilm` metadata only; 3 models `BLOCKED`) | <3s | **`0`** |
| Live preflight (gated 3.2B) (`task-17859`) | `python backend/scripts/check_model_readiness.py --model llama3.2:latest --require-ready` | `llama3.2:latest` | **`BLOCKED`** (`829.8 < 3584.0 MB`) | <3s | **`2`** |
| Governance & route audit (`task-17872`) | Inline Python audit + `git diff --name-only` + `git diff --check` | Default + staging + static | `PASS` (see Section 12) | `15s` | **`0`** |

*(Skipped/deselected counts are NEVER counted as passed. Zero teardown errors occurred across all final runs. Not combined with any other host's counts.)*

---

## 11. Test Classification and Environment Details

- **Environment:** Host `DJ`, `Windows-10-10.0.26300-SP0`, Python `3.11.7` (`.venv`), `pytest 7.4.2`, `RAM_TOTAL_MB=7879.9`, `RAM_FREE_MB=551.0–829.8` during run, Ollama `0.40.26` listening on `:11434`.
- **`STATIC`:** `compileall`, single regex object identity test, governance/import/parity/migration checks, default `44` OpenAPI paths, `git diff --check`.
- **`MOCKED`:** `test_day128_idempotency_concurrency.py` (all 4 tests), `test_day129_model_readiness_preflight.py` (all 5 tests), fault-injection tests inside Phase 5 suites.
- **`FIXTURE`:** `test_day127_correlation_id_contract.py` (middleware + ASGI scope + staging router + `AgentTaskEnvelope` + Kafka DLQ contract), Phase 1–5 non-live regression suites.
- **`CONTROLLED_LOCAL_SERVER`:** Not re-run separately in this batch (all `-k "not live"` selections; Day 124–126 central run previously verified on `cbdccaa` parent `3e596da`).
- **`LIVE`:** Read-only `check_model_readiness.py` HTTP `GET /api/tags` + `/api/version` + Win32 RAM telemetry (`inference_executed=false`). **Zero live LLM inference claimed.**
- **`BLOCKED`:** `nomic-embed-text:latest` (`813.1 < 1,024 MB`), `llama3.2:1b` (`813.1 < 2,560 MB`), `llama3.2:latest` (`813.1 < 3,584 MB`), and all `8` deselected Phase 5 `live` items (`test_day116_live_ephemeral_qdrant...`, `test_day124_s07[event_allow_live_ti]`, 6 `test_day125` items).

---

## 12. Security and Governance Verification (`task-17872`)

- **Default `main.app` OpenAPI paths:** **`44`** (`6/6` protected probes — `GET /agents`, `GET /investigations`, `POST /investigations`, `GET /investigations/inv-d130`, `POST /llm/context`, `POST /llm/generate-structured` — all returned **`HTTP 404`**).
- **Staging-only route gate:** `{'staging_on': True, 'staging_off': False, 'dev_on': False, 'test_on': False}`. Staging mounts **`47` unique paths** (`DELTA=['/api/v1/agents', '/api/v1/investigations', '/api/v1/investigations/{investigation_id}']`).
- **Code defaults (`Settings(_env_file=None)` + `citation_alias.py:61`):** **`11/11` `False`** (`CODE_DEFAULTS_ALL_FALSE=True`).
- **Migrations:** `13` untouched files (`001–012` + `014_add_sch71_01_native_tenant_id_columns.sql`; zero `015+`, zero DDL).
- **MITRE catalog:** `14` tactics / `64` techniques.
- **Imports & scheduler:** `PROHIBITED_IMPORTS=[]`, `SPECIALIST_NET_IMPORTS=[]`, `SCHEDULER_DEFS=['communication.py']`.
- **Prohibited-action parity:** `22/22` (`ACTION_KEYS_PARITY= 22 22 True`).
- **Authorization locks:** `advisory_only=True` and `action_authorization_granted=False` untouched.
- **Protected files diff:** Empty across `ChangeLog.md`, `Decisions.md`, `Flow.md`, `backend/app/db/migrations/`, `backend/app/llm/`, `backend/requirements.txt`. `DIFF_CHECK_EXIT=0`.

---

## 13. Limitations and Unresolved Findings

1. **`RAM-HOST-01` (Active):** Central host free RAM (`551.0–829.8 MB / 7,879.9 MB`) blocks `nomic-embed-text:latest` (`768d`), `llama3.2:1b`, and `llama3.2:latest` (`3.2B`). No live LLM inference was executed or claimed.
2. **`IdempotencyLedger` Concurrency & Durability (Documented):** Reproducible concurrent `await`-yield race (`calls=2`), unconditional caching of retryable `UNAVAILABLE` failures, zero restart durability, and `--workers 1` constraint remain in baseline code pending authorization to implement `ADR-P5-IDEM-002` Option A (or gated Option B1/B2).
3. **`SCH-71-01` (Migration `014`):** Remains approval-gated and untouched.
4. **Deselected `live` Tests:** `8` Phase 5 `live`-matched items and `25` deselected + `3` skipped Phase 3–4 items were not executed in this batch.
5. **Pre-existing Host `.env` Override (`ENV-71-01`):** Repo-root `.env` retains `TI_ENABLED=true` outside code defaults (`False`).
6. **Frontend & Security Tracks:** Shreyash and Pranjal deliverables for Days 127–130 are outside DJ's scope and remain for central integration.

---

## 14. Git Push Status

- **Target Branch:** `feature/dj/day127-130` → `origin/feature/dj/day127-130` (authorized feature branch only; `develop` and `main` untouched, zero force-push).
- **Status:** Report written prior to final commit and push; exact final report commit SHA and `git ls-remote` confirmation are recorded in the final handover reply.

---

## 15. Next-Batch Recommendations *(Advisory Only — Days 131+ NOT Started)*

### Recommendation 1 — Implement `ADR-P5-IDEM-002` Option A (In-Flight Single-Flight Lock + Failure-Caching Policy)
- **Problem / Opportunity:** Concurrent duplicate requests race inside `dispatch_task()` (`calls=2`), and transient `UNAVAILABLE` failures stay cached until LRU eviction.
- **Repository Evidence:** `backend/app/agents/communication.py:508–555`, `backend/tests/test_day128_idempotency_concurrency.py`, `docs/security/architecture/Phase5_Idempotency_Concurrency_ADR.md`.
- **Technical Rationale:** Bounded per-key `asyncio.Future` coalescing with `asyncio.shield()` eliminates duplicate execution in `--workers 1` staging with zero DDL or Redis outage risk, while skipping caching of retryable `TIMEOUT`/`UNAVAILABLE` prevents stuck retries.
- **Dependencies:** Project Owner approval of `ADR-P5-IDEM-002` Option A; coordination with Pranjal for cancellation/poisoning tests.
- **Risks:** Subtle cancellation/deadlock bugs if `_inflight` cleanup misses an exception path; must stay single-event-loop only.
- **Suggested Deliverable:** Updated `IdempotencyLedger` + `dispatch_task()`, updated `test_day128_idempotency_concurrency.py` verifying `calls == 1` under `asyncio.gather` and retryable-error non-caching.
- **Acceptance Criteria:** Concurrent duplicates execute once (`deduplicated=[False, True]`), cancelled waiters do not cancel leaders, retryable `503`/`504` are not permanently cached, `--workers 1` constraint preserved.
- **Required Ownership:** DJ (implementation), Pranjal (adversarial race/cancellation review).

### Recommendation 2 — Dedicated `>= 16 GB` Model Verification Window & CI Preflight Gate
- **Problem / Opportunity:** `RAM-HOST-01` continues to block `llama3.2:1b` and `llama3.2:latest` live completion benchmarking on the 7.8 GB host.
- **Repository Evidence:** `backend/scripts/check_model_readiness.py` live output (`813.1–829.8 MB` free; exit `2` with `--require-ready`).
- **Technical Rationale:** Running `check_model_readiness.py --require-ready` before live inference suites avoids OOM crashes and cleanly separates `BLOCKED` infrastructure gaps from code defects.
- **Dependencies:** Project Owner provisioning of a `>= 16 GB` host (or freeing `>= 3.5 GB` RAM) and model-parity alignment across developer machines (`ENV-89-01`).
- **Risks:** Live latency/token-budget tuning may differ between `1b` (`Q8_0`) and `3.2B` (`Q4_K_M`).
- **Suggested Deliverable:** Recorded live inference benchmark report (`llama3.2:1b` and `llama3.2:latest`) gated behind `check_model_readiness.py --require-ready`.
- **Acceptance Criteria:** Actual completion latency, context usage, structured-output pass rate, and exit code `0` captured on a host meeting `>= 3,584 MB` free RAM.
- **Required Ownership:** DJ (host/preflight + runtime benchmark), Pranjal (security/hallucination eval on live outputs).

### Recommendation 3 — Frontend Structured Payload & Evidence-Ref Parity Alignment
- **Problem / Opportunity:** UI lacks optional typed `payload.iocs` / `payload.technique_ids` / `HuntQueryDTO` inputs (`UX-PAYLOAD-FORM-01`), and `agents-api.ts::isSafeEvidenceRef()` checks `..` without mirroring backend's leading-`/` and `//` rejections.
- **Repository Evidence:** `backend/app/agents/http_contracts.py` (`HuntQueryDTO`), `backend/app/agents/contracts.py` (`is_safe_evidence_ref`), `frontend/src/lib/agents-api.ts:365`, `day124-126_central_integration_report.md` Section 18.
- **Technical Rationale:** Completing DTO parity in the UI allows analysts to exercise real `HuntQueryDTO` filtering and closes subtle client/server ref-validation drift while keeping `STRICT_EVIDENCE_REF_RE` verbatim.
- **Dependencies:** Frozen `HuntQueryDTO` schema (`b3a0d53`) and `CANONICAL_CORRELATION_ID_RE` (`8a89d2d`).
- **Risks:** Overly complex form could regress `360x800` responsive layouts or accessibility labels.
- **Suggested Deliverable:** Optional bounded UI fields + mirrored `isSafeEvidenceRef()` check + Jest and Edge CDP E2E assertions.
- **Acceptance Criteria:** Zero overflow on `8/8` viewports, `422` asserted on invalid refs/bare-string `hunt_query`, full uncached Jest green.
- **Required Ownership:** Shreyash (frontend), DJ (contract support), Pranjal (negative security review).

### Recommendation 4 — Approval-Gated Multi-Worker Persistence Decision (`ADR-P5-PERSIST-001` / `SCH-71-01`)
- **Problem / Opportunity:** In-memory `InMemoryInvestigationStore` (`--workers 1`) loses records on restart, blocking multi-worker staging and production readiness.
- **Repository Evidence:** `docs/security/architecture/Phase5_Persistence_ADR.md`, `docs/security/architecture/Phase5_Idempotency_Concurrency_ADR.md`, `backend/app/db/migrations/014_add_sch71_01_native_tenant_id_columns.sql`.
- **Technical Rationale:** Formal Project Owner sign-off deciding Option B1 (Redis) vs Option B2 (PostgreSQL `015+`) unblocks Phase 5 horizontal scaling without unapproved DDL drift.
- **Dependencies:** Project Owner decision on `SCH-71-01` (Migration `014`) and retention/encryption policy.
- **Risks:** Implementing persistence before approval violates immutable governance gates.
- **Suggested Deliverable:** Signed ADR decision record authorizing (or explicitly deferring) Option B1 or Option B2 for a future window.
- **Acceptance Criteria:** Written Project Owner decision with explicit rollback, failure (`503`), and tenant-isolation requirements.
- **Required Ownership:** Project Owner (approval), DJ (architecture), Pranjal (tenant/secret-at-rest security review).

---

## 16. Week 20 Daily Plan Tracking, Deferrals, Deviations & Updated Days 131–133 Recommendations

- **Plan Document Path:** `docs/security/weekly-plans/Week20_DJ_Daily_Plan.md` *(exact byte-for-byte rename from `docs/security/integration/Week20_DJ_Daily_Plan.md`)*
- **Plan Commit SHA:** **`e3ee036d2a9ab85aceee8c6aeacbc49c4119437c`** *(original plan file preserved verbatim; not rewritten)*

### 16.1 Planned vs Actual Status

| Day / Item | Planned Scope | Status | Evidence / Commit |
|---|---|---|---|
| **Day 127** | Canonical correlation ID contract alignment (`SEC-124-05`) | **COMPLETED** | `8a89d2d` (`65/65` focused, `239` Phase 5, `16` Phase 1–2, `226` Phase 3–4, exit `0`) |
| **Day 128** | Idempotency concurrency race reproduction & `ADR-P5-IDEM-002` | **COMPLETED** | `e96b8b3` (`test_day128_idempotency_concurrency.py` + standalone ADR; zero persistence/DDL) |
| **Day 129** | Model execution environment audit & read-only preflight (`RAM-HOST-01`) | **COMPLETED** | `27c76bb` (`check_model_readiness.py`; `all-minilm` metadata only; `768d`/`1b`/`3.2B` `BLOCKED` exit `2`) |
| **Day 130** | Regression, governance, route-mounting audit, report & push | **COMPLETED** | `4798085` + `task-17871`/`17872`/`17878` (all final exits `0`; `44` default / `47` staging) |
| **Day 131** | `ADR-P5-IDEM-002` Option A in-flight lock + retryable-error non-caching | **DEFERRED (Advisory Only)** | Not authorized; zero branch/code created |
| **Day 132** | `>= 3.5 GB` free-RAM live `1b`/`3.2B` benchmarks + `UX-PAYLOAD-FORM-01` / `SUMMARY-INJ-UX-01` backend support | **DEFERRED (Advisory Only)** | Blocked on `RAM-HOST-01` & Project Owner authorization |
| **Day 133** | Persistence decision gate (`ADR-P5-PERSIST-001` / `SCH-71-01`) & Week 20 closeout prep | **DEFERRED (Advisory Only)** | Approval-gated; Migration `014` untouched |

### 16.2 Deviations From Plan & Evidence-Based Reasons

1. **Plan Chronology Deviation:** The Week 20 standalone 4+3 plan prompt arrived **after** DJ's Days 127–130 implementation and report commits (`8a89d2d`, `e96b8b3`, `27c76bb`, `4798085`) were already committed and pushed on `feature/dj/day127-130`. Because Git governance forbids rebasing or history rewriting, `Week20_DJ_Daily_Plan.md` was committed transparently on top (`e3ee036`) without altering earlier commits.
2. **Test-Only Corrections During Verification (`task-17847` / `task-17859`):** Initial test drafts referenced `build_dead_letter_event` instead of `resolve_failure_route`, accessed `dlq.correlation_id` instead of `dlq.correlation.correlation_id`, sent non-ASCII bytes via `httpx` client headers (moved to raw ASGI scope check), and reused `_s1` counter before `u1`. Zero production defects occurred; all fixed and re-verified green in `task-17871` (`65 passed, exit 0`).
3. **Host Live-Model Deferral:** `nomic-embed-text:latest`, `llama3.2:1b`, and `llama3.2:latest` remained `BLOCKED` (`813.1–829.8 MB` free vs `1,024` / `2,560` / `3,584 MB` targets) rather than attempting unsafe OOM loads.

### 16.3 Updated Advisory Recommendations for Days 131–133 *(NOT Started)*

1. **Day 131 (DJ + Pranjal review):** After Project Owner sign-off on `ADR-P5-IDEM-002` Option A, implement bounded `_inflight` `asyncio.Future` coalescing with `asyncio.shield()` and stop permanently caching retryable `TIMEOUT`/`UNAVAILABLE` outcomes (preserving `--workers 1` scope and `(tenant_id, idempotency_key)` isolation).
2. **Day 132 (DJ + Pranjal + Shreyash):** Gate live `1b`/`3.2B` benchmarks strictly behind `backend/scripts/check_model_readiness.py --require-ready` on a `>= 16 GB` host (`>= 3,584 MB` free RAM); finalize `SUMMARY-INJ-UX-01` policy and support Shreyash's optional `HuntQueryDTO` / `payload.iocs` UI fields and `isSafeEvidenceRef()` leading-`/`/`//` parity.
3. **Day 133 (Project Owner + DJ + Pranjal + Shreyash):** Record formal decision on `ADR-P5-PERSIST-001` / `ADR-P5-IDEM-002` (Option B1 Redis vs B2 PostgreSQL `015+` / `SCH-71-01` vs remaining on Option A), complete full Week 20 regressions, and prepare Week 20 central integration without starting Phase 6.
