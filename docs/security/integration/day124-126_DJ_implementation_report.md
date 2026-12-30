# AutoSOC — Phase 5 · Week 19 · Days 124–126 DJ Implementation Report

- **Owner:** DJ *(Backend Architecture, API Architecture, Orchestration, Persistence Architecture & DevOps)*
- **Phase / Week / Window:** Phase 5 — Multi-Agent System (`Weeks 17–22`) | **Week 19 · Days 124–126**
- **Feature Branch:** `feature/dj/day124-126` *(pushed only to `origin/feature/dj/day124-126`; **NOT** merged into `develop` or `main`)*
- **Verified Starting Baseline:** `integration/day120-123` / `origin/integration/day120-123 @ f00fb2028413d1d733a43bc0dafb8492a74279d1` *(confirmed clean merge into `develop @ b61f4e39bc7dc023dfda9c5e77c5b5ba54110bd9` with zero file diff; all 4 distinct Day 120–123 reports preserved)*
- **Status:** **`SUBMITTED_FOR_CENTRAL_INTEGRATION`** *(Days 127–130 and Phase 6 are **NOT** started and **NOT** authorized.)*

---

## 1. Day-Wise Implementation Details

### Day 124 — Isolated Staging-Only Route Mounting
- **Tightened fail-closed mounting gate (`backend/app/api/v1/endpoints/agents.py`):** Changed `should_mount_phase5_agent_routes()` from `app_env != "production"` to strict **`app_env == "staging"`** (in addition to `flag is True`). Accidental `AGENTS_ROUTES_ENABLED=True` in `development`, `testing`, or `production` can **never** mount Phase 5 routes.
- **Router-scoped shared `IdempotencyLedger` (`backend/app/agents/integration.py` + `backend/app/api/v1/endpoints/agents.py`):** Caught a real pre-live defect where `_default_broker_factory()` built a fresh empty `IdempotencyLedger()` on every `POST /api/v1/investigations`, preventing cross-request HTTP idempotency deduplication. Added optional `idempotency_ledger` parameter to `build_integrated_specialist_broker()` and instantiated one router-scoped Option A `IdempotencyLedger(max_entries=1024)` inside `build_unmounted_phase5_agents_router()`.
- **Minimal app-factory hook (`backend/main.py`):** Added backwards-compatible optional `settings_override: Optional[Any] = None` to `create_app()` (default `None` → global `settings`, zero mutation of module-level `settings` or `main.app`). Connected `should_mount_phase5_agent_routes(active_settings)` strictly mirroring the existing `should_mount_provisional_llm_routes(active_settings)` staging pattern.
- **Staging template (`backend/.env.staging.example`):** Documented `AGENTS_ROUTES_ENABLED=false` (safe default; set `true` only via isolated `APP_ENV=staging` process environment).
- **New dual-app test suite (`backend/tests/test_day124_staging_route_mounting.py`):** Proves `default`, `development+flag`, `testing+flag`, `production+flag`, and `staging+flag=False` all remain at `44` OpenAPI paths / `6/6` `HTTP 404`, while explicit `APP_ENV=staging` + `AGENTS_ROUTES_ENABLED=True` mounts exact `4` Phase 5 operations (`47` unique OpenAPI paths) without affecting `main.app` (`44` paths). Uses real HS256 JWTs (`LocalJwtTokenVerifier` + `create_signed_jwt`), tests RBAC, explicit `admin` tenant rule, shared ledger deduplication, strict `InvestigationPayloadDTO`, 22-key prohibited-action blocking, real partial failure + downstream skip, real `503` all-unavailable, and mocked `504` timeout.

### Day 125 — Live HTTP & Backend Integration Verification
- Launched a **real isolated `uvicorn main:app --host 127.0.0.1 --port 18001 --workers 1` subprocess** with process-scoped env vars (`APP_ENV=staging`, `AGENTS_ROUTES_ENABLED=true`, `LLM_PROVISIONAL_ROUTES_ENABLED=false`, `LLM_ENABLED=false`, `KNOWLEDGE_RAG_ENABLED=false`, `TI_ENABLED=false`, `WEEK7_RATE_LIMIT_ENABLED=true`, `KAFKA_CONSUMER_GROUP_ID=autosoc-staging-day125-isolated`, ephemeral CSPRNG `AUTH_JWT_SECRET`, and ephemeral scrypt `AUTH_BOOTSTRAP_USERS_JSON`). Zero edits to `.env` or shared databases.
- Executed **10/10 real TCP HTTP scenarios via `httpx`** (no mocks on HTTP, JWT, RBAC, broker, or specialists): `staging_openapi_paths`, `unauth_401`, `real_staging_logins` (`5/5` scrypt logins in `1.64s`), `get_agents_live`, `rbac_and_admin_missing_tenant_403`, `live_post_and_idempotency` (`p2_dedup=[True, True]`), `pagination_cross_tenant_404_and_ro_get`, `live_partial_failure_and_skip` (`['insufficient_evidence', 'unavailable']`, MITRE skipped), `live_all_unavailable_503`, and `live_422_and_secret_non_echo` (`8/8` `422`s, zero synthetic secret echo).
- Confirmed port `18001` released (`PORT_18001_FREE=True`) and temp log cleaned (`TEMP_LOG_EXISTS=False`).

### Day 126 — Backend Regression, Governance Audit & Handover
- Ran full compilation, all **19** Phase 5 backend suites (caught and fixed a real `NameError` in `build_default_specialist_broker()` from an unintended extra replacement in `integration.py`), **17** Phase 3–4 regression suites, live `verify.py`, read-only Qdrant/Ollama/RAM checks, and full governance lock audit.
- Produced this developer-specific report and pushed `feature/dj/day124-126` only (no merge to `develop`/`main`).

---

## 2. Files Created and Modified (`feature/dj/day124-126` vs `f00fb20`)

| Commit | File | Summary |
|---|---|---|
| `2d2a9b1` | `backend/main.py` | Optional `settings_override` on `create_app()` + staging-only `should_mount_phase5_agent_routes(active_settings)` mount |
| `2d2a9b1` | `backend/app/api/v1/endpoints/agents.py` | Strict `app_env == "staging"` gate + router-scoped shared `IdempotencyLedger` |
| `2d2a9b1` | `backend/app/agents/integration.py` | Optional `idempotency_ledger` parameter on `build_integrated_specialist_broker()` |
| `2d2a9b1` | `backend/.env.staging.example` | Documented safe default `AGENTS_ROUTES_ENABLED=false` |
| `2d2a9b1` | `backend/tests/test_day124_staging_route_mounting.py` *(new)* | Dual-app staging-vs-default mounting, real HS256 JWT, RBAC, ledger, partial failure, `503`, `422`, mocked `504` |
| *(this report commit)* | `docs/security/integration/day124-126_DJ_implementation_report.md` *(new)* | DJ Days 124–126 handover report |

**Untouched Protected & Teammate Paths (`git diff --stat f00fb20 HEAD` empty):** `ChangeLog.md`, `Decisions.md`, `Flow.md`, `backend/app/db/migrations/`, `backend/app/llm/`, `backend/app/agents/specialists/`, `backend/app/api/v1/router.py`, `backend/requirements.txt`, `frontend/`.

---

## 3. Defects Caught & Fixed During Execution

1. **Per-request fresh `IdempotencyLedger` (Day 124 code inspection):** `_default_broker_factory()` created a new empty ledger per `POST`. Fixed by injecting a single router-scoped `IdempotencyLedger` via `build_integrated_specialist_broker(..., idempotency_ledger=active_ledger)`. Verified live in Day 125 (`p2_dedup=[True, True]`).
2. **Extra replacement in `build_default_specialist_broker()` (Day 126 regression `task-17635`):** `edit_file` matched both `build_default_specialist_broker()` and `build_integrated_specialist_broker()`, causing `2` `NameError` failures in `test_day116_orchestration_integration.py` (`127 passed, 2 failed`). Reverted line `201` in `build_default_specialist_broker()`; re-verified cleanly (`task-17649`: `17 passed in 23.81s`).
3. **Initial Day 125 script runs (retained honestly):**
   - `task-17617` / `task-17621`: `httpx.ReadTimeout` on `POST /api/v1/auth/login` when `uvicorn` used `stdout=PIPE`/`stderr=PIPE` (resolved immediately by redirecting child logs to a temp file; `READY in 3.2s`, `5/5` logins in `1.64s`).
   - `task-17628`: `9/10` passed; `live_partial_failure_and_skip` checked `s0 == "completed"` whereas real `AlertTriageSpecialist` returned `"insufficient_evidence"` with no events/alert payload. Updated assertion to accept `("completed", "insufficient_evidence")` and reran cleanly (`task-17634`: **`10/10` passed**; only trailing temp-log `unlink` threw `WinError 32` while child exited — temp file deleted and port `18001` verified free afterward).

---

## 4. Exact Test Commands, Exit Codes, Counts & Evidence Classifications

- **Host:** Windows (`win32`), Python `3.11.7`, pytest `7.4.2`, RAM `7,879.9 MB` total / **`370.8–392.1 MB` free (`RAM-HOST-01` severely active)**. Deselected tests are **NEVER** counted as passed.

| Check / Command | Exit | Result | Skipped / Deselected | Duration | Evidence Class |
|---|---:|---|---|---:|---|
| `compileall -q app main.py tests` (post-fix `task-17649`) | `0` | Clean bytecode compile | — | `<2s` | `STATIC` |
| Initial `task-17594`: `pytest test_day124 test_day121 test_day120_123_central_integration` | `2` | `ImportError` (`issue_access_token` → `create_signed_jwt`) | — | `8.01s` | `STATIC` *(retained)* |
| `task-17605`: same 3 files | `1` | `13 passed, 2 failed` (`47` unique paths vs `48` ops; TI needs `iocs` to return `unavailable`) | `0` | `18.17s` | `FIXTURE`/`MOCKED` *(retained)* |
| `task-17611`: same 3 files | `0` | **`15 passed`** | `0` | `13.51s` | `STATIC`/`FIXTURE`/`MOCKED` |
| **Day 125 Live Staging HTTP (`task-17634`)**: real `uvicorn --workers 1` `:18001` + `httpx` | `1` *(teardown `WinError 32` only)* | **`10/10` assertions PASSED** (`READY in 3.2s`, `5/5` logins `1.64s`, `47` paths, `401`/`403`/`404`/`422`/`503`/`partial_failure`/idempotency/dual correlation headers/secret non-echo) | `0` | `48s` | **`LIVE`** *(HTTP/JWT/RBAC/broker/specialists)* |
| **All 19 Phase 5 Suites (`task-17635`, pre-revert)** | `1` | `127 passed, 2 failed` (`build_default_specialist_broker` `NameError`) | `1` deselected (`test_day116_live_...`) | `73.04s` | `STATIC`/`MOCKED`/`FIXTURE` |
| **Post-Fix Retest (`task-17649`)**: `test_day116_orchestration_integration.py` + `test_day124` + `test_day121` + `test_day120_123_central_integration` | `0` | **`17 passed`** *(combined 19 Phase 5 suites: **`129 passed, 1 deselected, 0 failed`**)* | `0` | `23.81s` | `STATIC`/`MOCKED`/`FIXTURE` |
| **17 Phase 3–4 Regression Suites (`task-17636`)** | `0` | **`154 passed, 18 deselected, 5 warnings`** *(pre-existing `httpx._content.py:204` warnings)* | `18` deselected (live/3B/1B/staging) | `86.34s` | `STATIC`/`MOCKED`/`FIXTURE`/`CONTROLLED_LOCAL_SERVER` |
| `verify.py` (`task-17637`) | `0` | `Postgres: OK (214.22ms)`, `Redis: OK (1.88ms)`, `Qdrant: OK (44.12ms)`, `Kafka: OK (9.61ms)` | — | `<5s` | **`LIVE`** |
| Qdrant `/collections` read-only (`task-17637`) | `0` | `['autosoc_pranjal_day60_db64d514', 'autosoc_staging_demo_v1']` intact | — | `<1s` | **`LIVE`** |
| Ollama `/api/tags` read-only (`task-17637`) | `0` | `['llama3.2:latest', 'all-minilm:latest', 'llama3.2:1b', 'nomic-embed-text:latest']` | Inference/embed skipped (`392.1 MB` free) | `<5s` | `LIVE` (metadata only) / **`BLOCKED`** (live embed/LLM) |
| Live `504` timeout via real `uvicorn` | — | Verified via `MOCKED` fault-injection broker inside `test_day124` (`status=504`, `error.code="timeout"`) | — | — | `MOCKED` |

---

## 5. Default vs Isolated Staging Route Verification

| Configuration | `APP_ENV` | `AGENTS_ROUTES_ENABLED` | OpenAPI Paths | `GET /agents` | `GET /investigations` | `POST /investigations` | `GET /investigations/{id}` | Provisional LLM Routes |
|---|---|---|---:|---:|---:|---:|---:|---:|
| **Default `main.app`** | `development` | `False` | **`44`** | `404` | `404` | `404` | `404` | `404` (`2/2`) |
| **Accidental flag in dev** | `development` | `True` | **`44`** | `404` | `404` | `404` | `404` | `404` |
| **Accidental flag in test** | `testing` | `True` | **`44`** | `404` | `404` | `404` | `404` | `404` |
| **Production attempt** | `production` | `True` | Blocked by `Settings` validator & gate (`False`) | — | — | — | — | — |
| **Staging flag off** | `staging` | `False` | **`44`** | `404` | `404` | `404` | `404` | `404` |
| **Explicit isolated staging** | **`staging`** | **`True`** | **`47`** (`4` Phase 5 ops) | **`200`** *(auth)* | **`200`** *(tenant)* | **`200`/`503`/`422`** | **`200`/`404`** | `404` (still off unless enabled) |

---

## 6. Security & Governance Audit (`task-17637`, `PASS`)

- **Default OpenAPI Paths:** `44` unchanged; **`6/6` default probes `HTTP 404`**.
- **Code Default Flags (`Settings(_env_file=None)` + `citation_alias`):** **`11/11` `False`** (including `AGENTS_ROUTES_ENABLED=False`). Host `.env` carries pre-existing `TI_ENABLED=True` (`ENV-71-01`); remaining `9/10` host `.env` flags `False` (including `AGENTS_ROUTES_ENABLED=False`).
- **SQL Migrations:** `13` untouched files (`001–012` + unexecuted `014`). Zero Migration `015+`.
- **Prohibited Dependencies & Network Imports:** `PROH_IMPORTS=[]`, `SPEC_NET_IMPORTS=[]`.
- **Offline MITRE Catalog:** `14` tactics / `64` curated techniques.
- **Invariants:** `advisory_only=True`, `action_authorization_granted=False`, `heuristic_only=True`, `can_guarantee_safety=False`, `treat_as_untrusted_data=True`.
- **Canonical Scheduler & Strict Payload:** `communication.py:execute_chained_handoff` remains sole scheduler; `InvestigationPayloadDTO(extra="forbid")` & 22-key prohibited-action parity preserved.
- **Git Hygiene:** `git diff --check f00fb20` exit `0`; zero edits to protected files or teammate modules.

---

## 7. Blockers, Limitations & Dependencies

- **`RAM-HOST-01` (`370.8–392.1 MB` free / `7,879.9 MB` total):** Live Ollama/Qdrant embedding & `3.2B` tests remain **`BLOCKED`** on this host (no model pulls or forced loads performed).
- **In-memory single-process persistence (Option A):** Isolated staging must run `--workers 1`; restarts clear investigation history and idempotency ledger (`ADR-P5-PERSIST-001` Option B Redis / Option C SQL `015+` remain deferred).
- **No async queue (`202`) introduced:** All staging execution remains synchronous bounded `200`/`503`/`504`.
- **Browser E2E coordination:** DJ verified backend HTTP directly via `httpx`; unintercepted Edge CDP browser E2E against `APP_ENV=staging` + `AGENTS_ROUTES_ENABLED=true` belongs to Shreyash's cycle / central integration.
- **Pranjal security coordination:** Independent HTTP-level adversarial audit against live staging endpoints belongs to Pranjal / central integration.
- **`SCH-71-01` (Migration `014`):** Unexecuted, approval-gated.
- **`ENV-71-01`:** Local host `.env` sets `TI_ENABLED=True` (code default remains `False`).

---

## 8. Advisory-Only Recommendations for Days 127–130 *(NOT Started / NOT Authorized)*

> **Days 127–130 have NOT been started and are NOT authorized.**

1. **Day 127 (Advisory):** Coordinate Pranjal's live HTTP adversarial suite + Shreyash's unintercepted Edge CDP browser E2E against the now-mountable isolated staging backend (`APP_ENV=staging`, `AGENTS_ROUTES_ENABLED=true`, `--workers 1`).
2. **Day 128 (Advisory):** Fix the `temp`-log teardown timing in the standalone staging smoke harness if converted into a reusable script, and optionally decide `ADR-P5-PERSIST-001` (Option B Redis idempotency + TTL run cache for multi-worker staging).
3. **Day 129–130 (Advisory):** Run live ephemeral Qdrant + `all-minilm:latest` tests on a RAM-sufficient host, execute full cross-team central integration checkpoint for Week 19, and keep Phase 6 strictly unstarted until Phase 5 completes.
