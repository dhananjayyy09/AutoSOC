# AutoSOC — Week 7 Daily Implementation Plan (DJ: Backend, Database & Infrastructure)

**Status:** `DRAFT — BLOCKED_PENDING_WEEK6_ACCEPTANCE`  
**Owner:** DJ (Backend Architecture, PostgreSQL, Redis, FastAPI, Security Controls & Reliability)  
**Roadmap Position:** Phase 2 — Security Data Layer | Week 7 (Days 43–49): Alert, Incident, Search and Realtime Integration  
**Verified Starting Baseline (Pending Formal Week 6 Acceptance):** `develop` / `origin/develop` at `a4edfb5` (`merge: integrate AutoSOC Day 42`, promoting `integration/day42` `509ba25`)  
**Master Reference:** [Week7_Implementation_Plan.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/weekly-plans/Week7_Implementation_Plan.md)

---

## Day 42 Acceptance Gate Dependency
Before cutting `feature/dj/day43` or writing any code/migration: verify formal maintainer Week 6 acceptance (resolving or accepting the Day 42 host Chrome DevTools block and refreshing [day42_integration_report.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/integration/day42_integration_report.md)).

---

## Existing Backend Audit Summary
- **Reuse:** [redis_client.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/services/redis_client.py) fail-open connection/diagnostics patterns; [lifecycle.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/lifecycle.py) validation patterns; [events/repository.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/events/repository.py) (`query_normalized_events`) and [query_contract.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/events/query_contract.py); [detection/results_repository.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/results_repository.py) JSON/UUID/redaction guards.
- **Gaps Found:** `backend/app/alerts/__init__.py`, `incidents/__init__.py`, `auth/__init__.py`, `audit/__init__.py` are empty stubs; [main.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/main.py) lacks auth, RBAC, CSRF, and rate limiting; `normalized_events` has no GIN full-text index on `command_line` and `domain`; no `/api/v1/alerts`, `/api/v1/incidents`, `/api/v1/stats/pipeline`, or canonical `/api/v1/events` routes exist.

---

## Daily Schedule (Days 43–49)

### Day 43 — Acceptance Gate, Contracts, Auth/RBAC Architecture & Realtime ADR
- **Objective:** Establish verified Week 7 database, REST/OpenAPI, security middleware, and real-time delivery architecture without premature implementation.
- **Tasks:**
  1. Confirm Day 42 formal acceptance gate closure and create `feature/dj/day43` from approved `develop` (`a4edfb5`+).
  2. Audit `backend/app/auth/__init__.py`, `main.py`, and [security-baseline.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/security-baseline.md#L37-L160) to freeze minimal Phase 2 JWT + RBAC (`admin`, `senior_analyst`, `analyst`, `read_only`, `api_service`, `agent`), Redis rate limiting (`REQ-RATE-002` `HTTP 429` + `Retry-After`), and CSRF/Bearer threat-model specs (`REQ-INPUT-012`).
  3. Reconcile `rule_family` extraction (`first two segments of detector_id namespace`, coordinating with Pranjal on Sigma UUID prefix `6d4a8e21-8f2c` vs `DET-*` IDs) and freeze Alert (`open/acknowledged/closed/false_positive` vs `investigating`) & Incident (`new -> investigating -> contained -> closed` + `investigating -> false_positive`) schemas.
  4. Author Real-Time Delivery Decision Record (WebSocket `/ws/alerts` vs polling `GET /api/v1/alerts?since=...`) covering auth pre-accept/request, reconnect backoff, dedup, fail-open delivery, ordering, and testing; obtain Pranjal & Shreyash sign-off.
- **Dependencies:** Maintainer Week 6 gate sign-off; Pranjal semantic alignment; Shreyash UI contract confirmation.
- **Deliverables:** Week 7 backend contract & schema spec, real-time ADR, auth/RBAC/rate-limit design note.
- **Tests / Acceptance:** Zero code changes beyond planning/spec docs if gate pending; written sign-off from Pranjal & Shreyash on API & realtime protocol.
- **Explicit Exclusions:** Writing migrations, alert tables, endpoints, or realtime handlers before Day 44.

### Day 44 — Migration `010`, Alert/Incident Models & Redis Deduplication Store
- **Objective:** Implement durable PostgreSQL `alerts`/`incidents` schema parity (`Migration 010`) and Redis + PostgreSQL non-atomic deduplication core.
- **Tasks:**
  1. Create `backend/app/db/migrations/010_create_alerts_and_incidents.sql` (`alerts`, `incidents`, link table `alert_detection_results` / `alert_events` or normalized join preserving `ON DELETE RESTRICT` + `uq_alerts_dedup_hash`, nullable-safe columns matching ORM in `app/alerts/models.py` & `app/incidents/models.py`, updated `_init_db_schema()`).
  2. Implement `sha256(detector_id + host + floor(timestamp / dedup_window_seconds))` deduplication in `app/alerts/dedup.py` using Redis `{autosoc:alert:dedup:<hash> -> alert_id}` (`EX = dedup_window_seconds`) + atomic PostgreSQL `INSERT ... ON CONFLICT (dedup_hash)` increment/recovery fallback when Redis is unavailable or stale.
  3. Implement minimal `app/auth/` JWT verification, role dependency helpers (`require_roles(...)`), and Redis sliding-window/fixed-window rate-limiter middleware (`REQ-RATE-002` returning `429` + `Retry-After`) configurable cleanly for existing health/readiness probes.
- **Dependencies:** Frozen Day 43 contracts + Pranjal timestamp fallback specification.
- **Deliverables:** `010_create_alerts_and_incidents.sql`, `app/alerts/models.py`, `app/alerts/dedup.py`, `app/incidents/models.py`, `app/auth/` module, unit/PG schema tests (`test_day44_alert_dedup_schema.py`).
- **Tests / Acceptance:** SQLite DDL parity + live PostgreSQL `_init_db_schema()` idempotency; duplicate hash increments `count`; Redis down / flushed cache still deduplicates cleanly via PostgreSQL `uq_alerts_dedup_hash` without 500s.
- **Risks:** Redis-to-PG drift when cache entry expires or PG commit fails -> mitigate with PG `dedup_hash` unique key & post-commit best-effort Redis `SET EX`.
- **Explicit Exclusions:** Incident grouping worker, REST endpoints, FTS indexes, Phase 3 logic.

### Day 45 — Alert Creation Service & `/api/v1/alerts*` Endpoints
- **Objective:** Connect persisted `detection_results` to alert creation and expose filtered, RBAC-protected Alert REST endpoints.
- **Tasks:**
  1. Implement `app/alerts/repository.py` and `app/alerts/service.py` converting eligible `DetectionResultRecord` rows (joining `NormalizedEvent` via `normalized_event_row_id` for `user`, `source_ip`, `destination_ip`, `destination_port`) into deduplicated alerts; preserve `SIGMA_DETECTION_ENABLED = False` runtime safety.
  2. Implement `app/api/v1/endpoints/alerts.py` and wire into `api/v1/router.py`:
     - `GET /api/v1/alerts` (filters: `status`, `severity`, `host`, `start_time`, `end_time`, pagination `limit`/`offset`, parameterized queries).
     - `GET /api/v1/alerts/{alert_id}` (includes linked normalized event summaries).
     - `PATCH /api/v1/alerts/{alert_id}/status` (`Analyst`+ role check `REQ-RBAC-001/002`, CSRF/Bearer validation `REQ-INPUT-012`, audit/redacted error logging).
- **Dependencies:** Day 44 schema & auth primitives; Pranjal semantic mapping vectors.
- **Deliverables:** `app/alerts/repository.py`, `service.py`, `schemas.py`, `app/api/v1/endpoints/alerts.py`, Day 45 tests (`test_day45_alerts_api_and_pipeline.py`).
- **Tests / Acceptance:** Concurrent duplicate bursts produce 1 alert row with accurate `count`; `Read-Only` role blocked (`403`) on `PATCH /status`, `Analyst` allowed (`200`), unauthenticated blocked (`401`); no raw payloads or secrets leaked.
- **Explicit Exclusions:** Incident auto-grouping (Day 46), WebSocket/polling push (Day 48).

### Day 46 — Incident Grouping, Lifecycle Validation, Canonical `/events` & GIN FTS (`Migration 011`)
- **Objective:** Implement Phase 2 incident grouping/lifecycle and upgrade PostgreSQL search with GIN full-text indexing.
- **Tasks:**
  1. Implement `app/incidents/lifecycle.py`, `repository.py`, and `service.py`: group alerts matching same `host`, `15-minute` window, and agreed `rule_family` (`new -> investigating -> contained -> closed` + `investigating -> false_positive`), rejecting invalid state transitions with explicit 409/422 structured errors.
  2. Create `backend/app/db/migrations/011_add_fts_search_indexes.sql` adding GIN `to_tsvector('simple', coalesce(...))` expression indexes on `normalized_events(command_line)` and `normalized_events(domain)` (preserving existing B-tree & `metadata` GIN indexes cleanly).
  3. Add canonical `GET /api/v1/events` and `GET /api/v1/events/{event_id}` aliases/handlers atop [events/repository.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/events/repository.py) supporting `source` + `source_type`, `host`, `event_type`, time range, `severity`, FTS (`command_line` / `domain` via parameterized `websearch_to_tsquery` / `plainto_tsquery`), and bounded pagination without breaking `/api/v1/events/normalized`.
- **Dependencies:** Day 45 alert service; Pranjal grouping/FTS test cases.
- **Deliverables:** `app/incidents/*`, `011_add_fts_search_indexes.sql`, updated `events/query_contract.py` + `events/repository.py` + `endpoints/events.py`, `test_day46_incidents_and_fts.py`.
- **Tests / Acceptance:** Explain/query plan & live PG FTS match for `command_line` & `domain`; 15-min grouping boundary & invalid transition tests pass.
- **Explicit Exclusions:** Advanced cross-host attack correlation, attack graphs, Elasticsearch/OpenSearch.

### Day 47 — Incident REST APIs, Pipeline Stats & Cross-Route Security Hardening
- **Objective:** Expose Incident and Pipeline Statistics endpoints and complete uniform RBAC, parameter validation, and rate limiting.
- **Tasks:**
  1. Implement `app/api/v1/endpoints/incidents.py` (`GET /api/v1/incidents`, `GET /api/v1/incidents/{incident_id}` returning linked alerts & normalized events, `PATCH /api/v1/incidents/{incident_id}/status` aligned with lifecycle rules & `Analyst`+ RBAC).
  2. Implement `app/api/v1/endpoints/stats.py` (`GET /api/v1/stats/pipeline` returning bounded SQL counts/rates: raw envelopes, normalized/failed counts, detection results, open/total alerts, incidents by status/severity).
  3. Audit RBAC, rate-limit `429 + Retry-After`, pagination max caps (`limit >= 1, <= 100`), and log sanitization across all Week 7 and normalized-event routes.
- **Dependencies:** Day 46 incident/FTS backend.
- **Deliverables:** `endpoints/incidents.py`, `endpoints/stats.py`, router updates, `test_day47_incidents_stats_rbac.py`.
- **Tests / Acceptance:** Valid/invalid query params, 401/403/429 enforcement, and bounded query counts verified on live PostgreSQL.
- **Explicit Exclusions:** Real-time channel code (Day 48).

### Day 48 — Agreed Real-Time Delivery Implementation & E2E Flow Verification
- **Objective:** Implement the single Day 43 approved real-time alert delivery channel and test end-to-end latency and failure isolation.
- **Tasks:**
  1. Implement *either* authenticated `WS /api/v1/ws/alerts` (validating JWT before `.accept()`, Redis pub/sub / local broadcast, safe client disconnect cleanup, heartbeat) *or* incremental `GET /api/v1/alerts?since=<utc_iso>` with deterministic high-watermark paging (`updated_at, id`), strictly matching the Day 43 ADR.
  2. Coordinate optional `autosoc.alerts` Kafka event notification only if included in frozen ADR; keep alert dispatch fail-open so DB commits never revert if broadcast fails.
  3. Execute full backend -> frontend realtime integration test with Shreyash and failure-injection tests (`Redis down`, dropped WS socket, duplicate notification suppression).
- **Dependencies:** Day 43 ADR; Days 45–47 backend APIs; Shreyash UI client hook.
- **Deliverables:** Realtime endpoint/broadcaster (`app/alerts/realtime.py` or incremental query module), `test_day48_realtime_delivery.py`.
- **Tests / Acceptance:** Unauthenticated WS rejected pre-accept (if WS); alert arrives within latency budget; fail-open under broker/socket errors.
- **Explicit Exclusions:** Implementing both WS and polling simultaneously; Phase 3 agent pushes.

### Day 49 — Full Backend Regression, Security Verification & Week 7 Integration Readiness
- **Objective:** Verify zero regressions across Days 1–49 and prepare clean evidence for Day 49 central integration.
- **Tasks:**
  1. Run `compileall`, [verify.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/verify.py), full backend pytest suite (running live Kafka suites sequentially without an external conflicting Uvicorn consumer), concurrency bursts (`asyncio.gather` on PG/Redis), and PostgreSQL `001`–`011` schema parity checks.
  2. Confirm `SIGMA_DETECTION_ENABLED` default stays `False`, secrets/tokens never appear in logs or `/alerts`/`/incidents`/`/events` responses, and `Week7_DJ_Daily_Plan.md` verification log is current.
- **Dependencies:** All Day 44–48 backend & Pranjal suites.
- **Deliverables:** Clean `feature/dj/day49` candidate + `test_day49_week7_verification.py`.
- **Acceptance:** Zero failures/skips in isolated & full runs; zero Phase 3/out-of-scope drift.
