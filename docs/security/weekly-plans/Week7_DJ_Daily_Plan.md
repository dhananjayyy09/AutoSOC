# AutoSOC â€” Week 7 Daily Implementation Plan (DJ: Backend Infrastructure, Storage, API, Security & Realtime)

**Document Status:** `DRAFT â€” BLOCKED_PENDING_WEEK6_ACCEPTANCE`
**Owner:** DJ *(Backend Infrastructure, PostgreSQL/Redis/Kafka, FastAPI Endpoints, Auth/RBAC, Rate Limiting, Realtime Delivery)*
**Phase:** Phase 2 â€” Security Data Layer *(Week 7, Days 43â€“49)*
**Target Baseline:** Branch `feature/dj/day43` from `develop` (`a4edfb5` â€” *do NOT branch from stale `feature/dj/day42` `96c3e0d`*)
**Scope Notice:** Covers DJ-owned infrastructure, schema, service orchestration, security controls, and backend APIs. Pure detection-to-alert semantic mappings belong to Pranjal; frontend UI/UX belongs to Shreyash. Do **not** start Phase 3 (Day 50+) features (LLM triage execution, Qdrant RAG, ML scoring, Neo4j, live TI APIs, automated SOAR).

---

## Gate Prerequisite Before Day 43 Code Changes
Per [Week7_Implementation_Plan.md](file:///C:/Users/ACER/Downloads/AutoSOC/docs/security/weekly-plans/Week7_Implementation_Plan.md) Â§1.3, Week 7 implementation branches wait until maintainer sign-off records `Formally Accepted? Yes` for Week 6 (`a4edfb5`, Chrome/Edge browser sign-off resolved). **Day 43 starts with design, ADRs, and interface freeze only.**

---

## Day 43 â€” Gate Sign-Off, Architecture Decision Records & Schema/API Freeze

### Daily Objectives
1. **Formal Gate & Baseline Sync:** Participate in Week 6 closeout sign-off on `develop` (`a4edfb5`) and create fresh `feature/dj/day43` only after gate confirmation.
2. **Real-Time Delivery ADR (`phase2-implementation-plan.md` Â§Real-Time Alert Delivery):**
   - Review latency, Redis state, auth, and reconnect complexity with Shreyash & Pranjal:
     - **Option A (Recommended Week 7 Baseline):** Authenticated incremental REST polling via `GET /api/v1/alerts?since=<utc_iso>` (with configurable client interval, `ETag`/cursor support, and standard Bearer RBAC).
     - **Option B (If Explicitly Confirmed with Shreyash on Day 43):** Authenticated WebSocket `WS /api/v1/ws/alerts` + Redis Pub/Sub (`autosoc:ws:alerts`) + mandatory pre-accept Redis single-use ticket (`POST /api/v1/auth/ws-ticket`) + `GET /api/v1/alerts?since=` initial/reconnect backfill.
3. **Security & Compatibility ADR (`REQ-RBAC-001/002`, `REQ-AUTH-*`, `REQ-INPUT-012`, `REQ-RATE-001/002/005`):**
   - Lock Auth mechanism (`JWT` + `bcrypt`/PBKDF2 password hashing, roles: `read_only`, `analyst`, `senior_analyst`, `admin`, `service`), pinned dependency additions in `backend/requirements.txt` (`PyJWT`, password hash library), and **zero regression strategy** for existing 903 Day 6â€“42 tests.
   - Lock CSRF model (`Authorization: Bearer` header-only API auth documented against `REQ-INPUT-012`, or explicit `SameSite=Strict` + `X-CSRF-Token` validation if auth cookies are used).
   - Lock Redis sliding-window/token-bucket rate limiter limits (`10/min` on `/auth/login` & `/auth/refresh`, `1000/min` authenticated API) + fail-open/fallback policy on Redis outage.
4. **Data & API Contract Freeze:**
   - Reconcile `alerts` + `incidents` snake_case API DTOs, canonical `AlertStatus` (`open | acknowledged | closed | false_positive`) and `IncidentStatus` (`new | investigating | contained | closed | false_positive`), Pranjal's `derive_rule_family()` resolution for UUID Sigma `detector_id`, `MIN_SEVERITY_TO_ALERT` config default (`1` vs `2`), and `/api/v1/events` root route alias compatibility.

### Dependencies
- Pranjal sign-off on `rule_family`, dedup key fallback (`source_event_ref.host`, `event_timestamp -> created_at`), and `min_severity_to_alert`.
- Shreyash sign-off on snake_case Alert/Incident DTOs and real-time protocol choice.

### Deliverables
- Finalized schema & API contract specification (ready for Day 44 Migrations `010+` and `backend/app/auth/`, `app/alerts/`, `app/incidents/`).

### Acceptance Criteria
- All three developers sign off on identical API paths, status enums, RBAC role matrix, and real-time delivery protocol before Day 44 implementation begins.

---

## Day 44 â€” Database Migrations (`010+`), ORM Models & Search Indexes

### Daily Objectives
1. **Alerts Schema (`Migration 010_create_alerts.sql` + `app/alerts/models.py`):**
   - Create `alerts` (`id`, `alert_id` UUID unique, `dedup_hash` char(64) unique, `dedup_bucket_start` TIMESTAMPTZ, `dedup_window_seconds` int, `count` int >= 1, `detector_type`, `detector_id`, `rule_family`, `rule_id`, `model_id`, `title`, `description`, `severity` CHECK `1..5`, `host`, `user_name`, `source_ip`, `destination_ip`, `mitre_tactics` JSONB, `mitre_techniques` JSONB, `event_ids` JSONB, `detection_result_ids` JSONB, `status` CHECK `('open','acknowledged','closed','false_positive')`, `assigned_to`, `explanation`, `alert_metadata` JSONB, `first_seen_at`, `last_seen_at`, `status_updated_at`, `status_updated_by`, `created_at`, `updated_at`) + `alert_detection_links` / `alert_lifecycle_history` (mirroring Day 28â€“30 append-only pattern with `ON DELETE RESTRICT` integrity).
2. **Incidents Schema (`Migration 011_create_incidents.sql` + `app/incidents/models.py`):**
   - Create `incidents` (`id`, `incident_id` UUID unique, `grouping_key` varchar(255), `window_bucket` bigint, `title`, `summary`, `severity` CHECK `1..5`, `status` CHECK `('new','investigating','contained','closed','false_positive')`, `rule_family`, `primary_host`, `affected_hosts` JSONB, `affected_users` JSONB, `alert_ids` JSONB, `mitre_tactics` JSONB, `mitre_techniques` JSONB, `assigned_analyst`, `llm_triage_summary` NULLABLE, `llm_recommended_actions` JSONB default `'[]'`, `timeline` JSONB, `first_alert_at`, `last_alert_at`, `closed_at`, `created_at`, `updated_at`), `incident_alerts` join/uniqueness constraint (`UNIQUE (alert_id)` or FK relation), and `incident_lifecycle_history`.
3. **Auth, Audit & Full-Text Search Indexes (`Migration 012+`):**
   - Create `users` (UUID `user_id`, `username`, `email` unique, `hashed_password`, `role` CHECK `('admin','senior_analyst','analyst','read_only','service')`, `is_active`, `failed_login_attempts`, `locked_until`, `created_at`, `updated_at`) + `audit_logs` (append-only security audit log matching `security-baseline.md` Â§8.2: `audit_id`, `timestamp`, `event_type`, `actor_user_id`, `actor_username`, `actor_role`, `actor_ip`, `resource_type`, `resource_id`, `action`, `outcome`, `correlation_id`, `details`).
   - Add PostgreSQL GIN full-text index(es) on `normalized_events`: `idx_normalized_events_command_line_fts` (`USING GIN (to_tsvector('simple', COALESCE(command_line, '')))`) and `idx_normalized_events_domain_fts` (`USING GIN (to_tsvector('simple', COALESCE(domain, '')))`), plus verify composite/index coverage on `alerts` (`created_at`, `status`, `severity`, `host`, `last_seen_at`) and `incidents` (`created_at`, `status`, `host`, `grouping_key`).
4. **Schema Sync Parity:** Register new ORM models cleanly in `backend/app/db/session.py` (`_init_db_schema`) alongside idempotent PostgreSQL DDL execution.

### Acceptance Criteria
- Clean-start and upgrade-from-Day-42 PostgreSQL instances execute Migrations `001`â€“`012+` and `_init_db_schema()` idempotently with zero errors and 100% ORM/DDL parity.

---

## Day 45 â€” Alert Deduplication, Incident Grouping, Auth/RBAC, Audit & Rate Limiting Services

### Daily Objectives
1. **Redis Level-3 Alert Deduplication + PostgreSQL Atomic Fallback (`app/alerts/dedup.py`, `repository.py`, `service.py`):**
   - Add Redis atomic lookup/write helpers on `RedisService` (`autosoc:dedup:alert:<sha256_hash>`, storing `alert_id`, TTL = `dedup_window_seconds` configurable default `300s`).
   - On Redis cache hit: atomically increment `alerts.count`, merge bounded unique `event_ids`/`detection_result_ids`, update `last_seen_at`, refresh highest severity if applicable.
   - On Redis miss OR Redis outage/timeout: run PostgreSQL savepoint/atomic upsert (`INSERT ... ON CONFLICT (dedup_hash) DO UPDATE ...`) so **no duplicate alerts ever persist even when Redis is offline or flushed**, then best-effort cache-warm Redis `{dedup_hash -> alert_id}` without breaking persistence on Redis error.
   - Support enrichment hydration (`user_name`, `source_ip`, `destination_ip`, `host`) cleanly via `NormalizedEvent` FK lookup.
2. **Incident Correlation Service (`app/incidents/service.py`, `repository.py`):**
   - Correlate incoming Alerts by **(same `host`, same `rule_family`, within `900s` (`15-minute`) window)** against open/non-terminal Incidents (`status IN ('new', 'investigating')`).
   - Attach alert to matching active incident, roll up `severity = max(...)`, `affected_hosts`, `affected_users`, `mitre_tactics`, `mitre_techniques`, and append bounded `timeline` entry; handle concurrent grouping races safely with DB unique active cluster constraints / savepoint retries.
   - Enforce incident status FSM (`new -> investigating -> contained -> closed`; `investigating -> false_positive`; idempotent self-transition or documented conflict `409`).
3. **Auth, RBAC, Audit & Rate-Limiting Core (`app/auth/`, `app/audit/`, `app/core/`):**
   - Implement password verification, short-lived JWT issue/verify/logout revocation list in Redis (`autosoc:auth:revoked:<jti>`), `get_current_user` + `require_roles(...)` dependencies (`REQ-RBAC-001`, `REQ-RBAC-002`, `REQ-AUTHZ-001`).
   - Implement Redis-backed sliding-window rate limiter returning HTTP `429` + `Retry-After` (`REQ-RATE-001..005`).
   - Implement append-only `AuditService` logging login success/failure, authz denials, and alert/incident mutations with `X-Request-ID` correlation ID (`REQ-AUDIT-001..003`).
4. **Full-Text Search Repository Upgrade (`app/events/repository.py`, `query_contract.py`):**
   - Add parameterized FTS (`plainto_tsquery` / `websearch_to_tsquery('simple', ...)`) support leveraging the new GIN indexes for `command_line` and `domain` searches without breaking existing `search` contract behavior.

### Dependencies
- Pranjal's `derive_rule_family()`, dedup hash calculation, and Alert field-extraction contracts from Day 44.

### Acceptance Criteria
- Unit & Postgres/Redis integration tests prove: duplicate bucket increments `alert.count` (`count=2`), Redis outage still preserves single-alert uniqueness via PG `UNIQUE (dedup_hash)`, two same-host/same-family alerts inside 15 min group into 1 Incident, RBAC rejects `read_only` mutations cleanly, and FTS queries remain strictly parameterized.

---

## Day 46 â€” Week 7 REST APIs (`/events`, `/alerts`, `/incidents`, `/stats/pipeline`, `/auth`)

### Daily Objectives
1. **Auth Endpoints (`app/api/v1/endpoints/auth.py`):**
   - `POST /api/v1/auth/login` (rate-limited `10/min/IP` + lockout/backoff after 5 consecutive failures per `REQ-AUTH-006`)
   - `POST /api/v1/auth/refresh`, `POST /api/v1/auth/logout`, `GET /api/v1/auth/me`
   - Optional `POST /api/v1/auth/ws-ticket` (if Option B WebSocket approved on Day 43).
2. **Events Route Compatibility (`app/api/v1/endpoints/events.py`):**
   - Mount `GET /api/v1/events` and `GET /api/v1/events/{event_id}` (registered cleanly **after** static `/ingest`, `/ingested`, `/normalized`, `/enrichments`, `/threat-intelligence/providers`) sharing full validation, FTS filters (`command_line`, `domain`, `host`, `source`, `event_type`, `source_ip`, `destination_ip`, `severity`, `start_time`, `end_time`, `search`), pagination bounds (`limit` `1..100`, `offset` `0..10000`), and `/api/v1/events/normalized*` backward compatibility.
3. **Alerts & Incidents Endpoints (`app/api/v1/endpoints/alerts.py`, `incidents.py`):**
   - `GET /api/v1/alerts` (filters: `status`, `severity`, `min_severity`, `host`, `detector_id`, `rule_family`, `start_time`, `end_time`, `since`, `search`, deterministic sort & bounded pagination).
   - `GET /api/v1/alerts/{alert_id}` (returns enriched Alert + linked normalized event summaries + lifecycle history).
   - `PATCH /api/v1/alerts/{alert_id}/status` (requires `Analyst`+ role; enforces valid status transition `open -> acknowledged -> closed|false_positive`, `acknowledged -> closed|false_positive`, records `alert_lifecycle_history` & `audit_logs`, returns `409 Conflict` on illegal transition or concurrent conflict).
   - `GET /api/v1/incidents`, `GET /api/v1/incidents/{incident_id}` (returns Incident with linked Alerts, linked Events, affected hosts/users, timeline, lifecycle history), and `PATCH /api/v1/incidents/{incident_id}/status` (`Analyst`/`Senior Analyst`+ authorization per policy, `new -> investigating -> contained -> closed` & `investigating -> false_positive`).
4. **Pipeline Throughput Stats (`app/api/v1/endpoints/stats.py`):**
   - `GET /api/v1/stats/pipeline` returning bounded, aggregated PostgreSQL/Redis operational counts (raw envelopes, normalized events, detection results, open/critical alerts, open incidents, recent throughput metrics, window counts) â€” zero raw payloads, read-only `Read-Only` role permitted.
5. **Global Wire-up (`app/api/v1/router.py`, `main.py`):** Enforce `reject_unknown_query_params`, UUID path validation (`422` / `404`), secret-free error handling, `CORSMiddleware` methods (`PATCH`/`POST`/`GET`/`OPTIONS`), and rate-limit middleware/dependencies across API v1.

### Acceptance Criteria
- Every Week 7 endpoint (`phase2-implementation-plan.md` Week 7 table + `/auth/*`) passes contract validation, pagination bounds (`limit=0` -> `422`), RBAC enforcement (`401`/`403`), rate limit (`429` + `Retry-After`), and sanitized JSON serialization.

---

## Day 47 â€” End-to-End Pipeline Hook Chain & Real-Time Alert Delivery

### Daily Objectives
1. **Detection -> Alert -> Incident Pipeline Hook Integration:**
   - Attach `AlertGenerationService` + `IncidentGroupingService` cleanly downstream of `DetectionResultPipelineService.process_normalized_event()` (in HTTP `POST /api/v1/events/ingest` background/post-persist detection hook **and** `KafkaIngestionBridge`) with strict fault isolation (Alert/Incident error never rolls back `raw_event_envelopes`, `normalized_events`, or `detection_results`).
   - Add an idempotent internal service method/admin endpoint (or startup/backfill utility) for processing unlinked historical `detection_results` if needed during controlled testing, while keeping `SIGMA_DETECTION_ENABLED = False` by default in `.env` / `Settings`.
   - Optionally publish lightweight sanitized alert-notification payloads to Kafka topic `autosoc.alerts` (`KafkaTopic.ALERTS`) if enabled/configured, failing open safely when Kafka is unavailable.
2. **Real-Time Alert Channel (`GET /api/v1/alerts?since=` + Confirmed Protocol):**
   - Verify high-precision monotonic/tie-broken `?since=` incremental polling semantics (inclusive/exclusive timestamp boundary + `alert_id` tie-breaker so rapid same-millisecond alerts are never skipped or duplicated).
   - **If Option B WebSocket was locked on Day 43:** Implement `WS /api/v1/ws/alerts` with pre-accept single-use Redis ticket validation (`REQ-RBAC` + `Origin` check), Redis Pub/Sub subscriber fan-out triggered after PostgreSQL Alert commit, ping/pong heartbeat, bounded connection registry, and clean shutdown teardown in `backend/app/core/lifespan.py`.

### Dependencies
- Shreyash consuming `/api/v1/alerts?since=` (and WS ticket/socket if Option B chosen).

### Acceptance Criteria
- Controlled end-to-end flow (`POST /api/v1/events/ingest` or Kafka message -> normalized -> Sigma `DetectionResult` -> deduplicated `Alert` -> grouped `Incident` -> delivered via confirmed real-time channel) works end-to-end with zero regression to default `SIGMA_DETECTION_ENABLED = False`.

---

## Day 48 â€” Adversarial Concurrency, Performance & Security Verification

### Daily Objectives
1. **Concurrency & Failure Injection Suite:**
   - Test simultaneous duplicate-bucket detections hitting PostgreSQL + Redis concurrently -> assert exactly `1` `Alert` with accurate `count = N` and `event_ids` preserved.
   - Test Redis connection drop mid-burst -> assert PostgreSQL fallback prevents duplicate alerts and recovers cleanly on Redis reconnect.
   - Test concurrent incident grouping -> assert active 15-minute same-host/same-family alerts cluster into `1` Incident cleanly.
   - Test RBAC privilege boundary (`read_only` denied `403` on all `PATCH`/`POST` mutations), brute-force `/auth/login` rate limit `429` + `Retry-After`, expired/revoked token `401`, WebSocket unauthenticated rejection before accept (if WS active).
2. **PostgreSQL Query Plan & Index Audit:**
   - Run `EXPLAIN ANALYZE` against live PostgreSQL on `/api/v1/events` (`command_line` FTS, `domain` FTS, `source_ip`, `host`, time range), `/api/v1/alerts`, and `/api/v1/incidents` confirming GIN / B-tree index usage and absence of SQL string interpolation.
3. **Lifespan & Regression Check:** Run repeated FastAPI startup/shutdown lifespan checks verifying zero leaked Redis Pub/Sub or DB tasks, plus all Day 6â€“48 backend suites.

### Acceptance Criteria
- All concurrency, outage recovery, RBAC, rate-limit, FTS plan, and Day 6â€“48 regression tests pass cleanly with zero leaked credentials or internal traces.

---

## Day 49 â€” Week 7 Integration Reconciliation & Phase 2 Closeout Verification

### Daily Objectives
1. **Cross-Branch Reconciliation:** Integrate `feature/dj/day49`, `feature/pranjal/day49`, and `feature/shreyash/day49` into candidate `integration/day49` cleanly (no direct commits to `develop`/`main`).
2. **Live Multi-Container Verification:** Validate full Docker Compose stack (`postgres`, `redis`, `kafka`, `zookeeper`, `qdrant`) + backend FastAPI + Next.js production build end-to-end, confirming `/health`, `/ready`, Migrations `001â€“012+`, default `SIGMA_DETECTION_ENABLED=False` rollback safety, controlled opt-in alert/incident generation, and live browser UI telemetry.
3. **Phase 2 Closure Readiness Package:** Assemble evidence-based Week 7 Integration & Phase 2 Closure Report covering all Weeks 4â€“7 gates before requesting maintainer promotion prior to Day 50 (Phase 3 start).

### Acceptance Criteria
- Zero failing/skipped backend or frontend checks; clean Git history; live full-stack & browser E2E evidence recorded accurately; maintainer sign-off checklist prepared for Day 50 Phase 3 kickoff.

---

## Day 44 — Read-Only Gate Verification & Audit Report *(Hard Gate Triggered)*

> **Execution Result:** **`BLOCKED_PENDING_WEEK6_ACCEPTANCE`** (plus unresolved Day 43 cross-developer ADRs).
>
> **Implementation Authorized?** **No** — Read-only inspection and verification only; zero branches created and zero application code, migrations (`010+`), APIs, tests, or runtime settings modified.

### 1. Acceptance Gate Result & Evidence
- **Gate Verdict:** **`BLOCKED_PENDING_WEEK6_ACCEPTANCE`** + unresolved Day 43 frozen contracts.
- **Verified Missing Gate Conditions:**
  1. **Formal Week 6 Maintainer Acceptance Absent:** [day42_integration_report.md](file:///c:/Users/ACER/Downloads/AutoSOC/docs/security/integration/day42_integration_report.md#L211-L213) Section 15 continues to state **`Formally Accepted? No`** (`Ready for Formal Acceptance?: Conditionally Ready`, Chrome DevTools host E2E `BLOCKED`, `DevToolsActivePort` missing). No maintainer acceptance sign-off record exists atop `a4edfb5` (`develop` Day 42) or `fb35941` (`develop` Day 43).
  2. **All Week 7 Plans Remain Blocked Drafts:** [Week7_Implementation_Plan.md](file:///c:/Users/ACER/Downloads/AutoSOC/docs/security/weekly-plans/Week7_Implementation_Plan.md), [Week7_DJ_Daily_Plan.md](file:///c:/Users/ACER/Downloads/AutoSOC/docs/security/weekly-plans/Week7_DJ_Daily_Plan.md), [Week7_Pranjal_Daily_Plan.md](file:///c:/Users/ACER/Downloads/AutoSOC/docs/security/weekly-plans/Week7_Pranjal_Daily_Plan.md), and [Week7_Shreyash_Daily_Plan.md](file:///c:/Users/ACER/Downloads/AutoSOC/docs/security/weekly-plans/Week7_Shreyash_Daily_Plan.md) all explicitly retain **`BLOCKED_PENDING_WEEK6_ACCEPTANCE`**. Pranjal and Shreyash both halted at Day 43 read-only audits without signing off implementation branches.
  3. **Unresolved Day 43 ADRs / Contract Freezes:** No committed or signed-off Day 43 ADR exists yet for:
     - `AlertStatus` / `IncidentStatus` and snake_case DTO alignment between `schemas.py` (`open|acknowledged|closed|false_positive`) and [frontend/src/types/index.ts](file:///c:/Users/ACER/Downloads/AutoSOC/frontend/src/types/index.ts#L724-L751) (`open|investigating|resolved|false_positive`).
     - `derive_rule_family()` resolution for curated Sigma UUID `detector_id`s sharing `6d4a8e21-8f2c-*`.
     - Host sentinel (`"unknown"`) vs rejection policy and nullable `event_timestamp` precedence (`event_timestamp -> source_event_ref["timestamp"] -> created_at`) + `MIN_SEVERITY_TO_ALERT`.
     - Real-time protocol confirmation (`GET /api/v1/alerts?since=` baseline vs pre-accept ticketed `WS /api/v1/ws/alerts` + Redis Pub/Sub).
     - Auth/RBAC (`backend/app/auth/` & `backend/app/audit/` empty stubs, zero JWT/hash dependencies in [backend/requirements.txt](file:///c:/Users/ACER/Downloads/AutoSOC/backend/requirements.txt)), CSRF model, Redis rate limiting, and `903`-test legacy compatibility policy.

### 2. Repository Root, Branch, HEAD & Baseline
- **Repository Root:** `C:/Users/ACER/Downloads/AutoSOC`
- **Current Branch & `HEAD`:** `develop` tracking `origin/develop` at `fb35941` (`merge: integrate AutoSOC Day 43`), merging `4d421ab` (`origin/integration/day43`; Pranjal `eeb0d77 -> 7d042ca` and Shreyash `fe52069`) atop `a4edfb5` (`merge: integrate AutoSOC Day 42` / `509ba25`).
- **Working Tree & Stashes Before Edit:** Clean working tree (`git diff --stat`, `git diff --cached --stat`, `git diff --name-only --diff-filter=U` all empty; `.git/MERGE_HEAD = False`, `.git/REBASE_HEAD = False`, `.git/CHERRY_PICK_HEAD = False`). Preserved `stash@{0}` and `stash@{1}` plus historical refs (`feature/dj/day42`, `feature/shreyash/day42`, `feature/shreyash/day43`).

### 3. Files Changed
- **Only modified file:** [Week7_DJ_Daily_Plan.md](file:///c:/Users/ACER/Downloads/AutoSOC/docs/security/weekly-plans/Week7_DJ_Daily_Plan.md) (this Day 44 gate audit entry).
- **Zero other modifications:** `backend/`, `frontend/`, migrations, tests, runtime configs, `Week7_Implementation_Plan.md`, `Week7_Pranjal_Daily_Plan.md`, `Week7_Shreyash_Daily_Plan.md`, `ChangeLog.md`, `Decisions.md`, `Flow.md`, and `phase2-implementation-plan.md` remain completely untouched.

### 4. Migration & Schema Inspection Details *(Read-Only — No Migrations Created)*
- Existing SQL migration directory contains only `001` through `009` ([migrations](file:///c:/Users/ACER/Downloads/AutoSOC/backend/app/db/migrations)); Migrations `010`, `011`, and `012` were **not** created.
- Live PostgreSQL schema query returned strictly the `6` Week 4–6 tables: `['detection_lifecycle_history', 'detection_results', 'detections', 'event_enrichments', 'normalized_events', 'raw_event_envelopes']`.
- `Settings(_env_file=None).SIGMA_DETECTION_ENABLED` remains `False`.

### 5. Commands & Verification Results *(Read-Only Baseline Checks)*
- `docker compose ps` -> Exit `0`; all 5 containers (`autosoc_kafka`, `autosoc_postgres`, `autosoc_qdrant`, `autosoc_redis`, `autosoc_zookeeper`) running and `(healthy)`.
- `backend\.venv\Scripts\python.exe backend\verify.py` -> Exit `0`; `Postgres: True (186.28ms)`, `Redis: True (1.49ms)`, `Qdrant: True (61.64ms)`, `Kafka: True (6.98ms)`.
- `backend\.venv\Scripts\python.exe -m compileall -q backend\app backend\main.py backend\tests` -> Exit `0`.
- Default flag + PG schema inline Python check -> Exit `0`; `DEFAULT_SIGMA_ENABLED= False`, `PG_TABLES= ['detection_lifecycle_history', 'detection_results', 'detections', 'event_enrichments', 'normalized_events', 'raw_event_envelopes']`.
- `backend\.venv\Scripts\python.exe -m pytest backend\tests\test_day42_week6_verification.py -q -rs --tb=short` -> Exit `0`, **`49 passed in 73.36s (0:01:13)`**, `0` failed, `0` skipped.

### 6. Limitations & Unresolved Dependencies
- Maintainer formal Week 6 closeout sign-off (`day42_integration_report.md` §15 `Formally Accepted? Yes` and Chrome vs Edge CDP acceptance) has not yet been recorded.
- Day 43 cross-developer contract freezes (DTOs/enums, `rule_family`, host/timestamp resolution, real-time protocol, and Auth/RBAC/rate-limit ADR) remain unresolved and must precede any Migration `010`–`012` implementation.

### 7. Git Safety Confirmation
- Zero commits (`git commit`), zero pushes (`git push`), zero new branches (`feature/dj/day44` was **not** created), zero branch promotions, zero resets/cleanups, and zero stash modifications occurred.

### 8. Day 45 Advisory Recommendation *(Advisory Only — Do Not Execute Until Unblocked)*
1. **Unblock Week 6 Gate:** Maintainer records formal Week 6 acceptance against `develop` (clearing browser CDP acceptance), updating the `DRAFT — BLOCKED_PENDING_WEEK6_ACCEPTANCE` status across Week 7 planning docs.
2. **Execute Deferred Day 43 ADR & Contract Freeze First:** Cut clean Day 43/44 branches off verified `develop` (`fb35941` / post-gate HEAD) and ratify the frozen contracts across DJ, Pranjal, and Shreyash (`AlertStatus`, `IncidentStatus`, `derive_rule_family()`, host/timestamp precedence, `?since=` vs `/ws/alerts`, and Auth/RBAC backward-compatibility policy).
3. **Then Proceed to Deferred Day 44 Database Foundation Before Day 45 Runtime:** Implement `Migration 010` (`alerts`), `Migration 011` (`incidents` + FTS indexes), and `Migration 012` (`users`/`audit_logs` + GIN FTS on `command_line`/`domain`) with ORM/schema parity tests prior to building Day 45 `AlertGenerator` / Redis deduplication runtime logic.

---

## Day 43 — Week 7 Safe Backend & Database Foundation *(Executed Post-Week 6 Acceptance)*

> **Execution Baseline:** Branched cleanly as `feature/dj/day43` from `develop` (`fb35941`), which carries zero backend/frontend code diff atop formally accepted Week 6 baseline `a4edfb5` (`merge: integrate AutoSOC Day 42`). The earlier Day 44 read-only gate section above is preserved untouched as historical evidence.
>
> **Scope Guardrails Enforced:** Implemented only safe, pure Day 43 DTO contracts, FSM transition helpers, canonical normalization/dedup hash utilities, unit tests, and the SQL migration blueprint below. Zero speculative `.sql` migrations, runtime dedup/grouping loops, FastAPI Week 7 routes, WebSocket/polling handlers, or non-DJ doc edits were introduced.

### 1. Proposed Canonical Backend Contracts Implemented *(Pending Cross-Developer Sign-Off)*
- **Shared Validation Primitives ([`_contract_utils.py`](file:///c:/Users/ACER/Downloads/AutoSOC/backend/app/alerts/_contract_utils.py)):** Extracted bounded string checks (`clean_bounded_text`), boolean-for-int guards (`reject_boolean_int_fields`), query normalization (`pre_normalize_query_dict`), strict canonical lowercase status payload enforcement (`validate_strict_canonical_status_payload`), UUID v4 filter canonicalization (`validate_optional_uuid_v4`), UTC ISO 8601 range checks (`validate_utc_time_range`), and generic FSM lookup (`is_valid_fsm_transition`).
- **Alert Contracts ([`app/alerts/schemas.py`](file:///c:/Users/ACER/Downloads/AutoSOC/backend/app/alerts/schemas.py), [`app/alerts/__init__.py`](file:///c:/Users/ACER/Downloads/AutoSOC/backend/app/alerts/__init__.py)):**
  - Status tag: `ALERT_CONTRACT_STATUS = "PROPOSED_PENDING_CROSS_DEVELOPER_SIGN_OFF"`.
  - Re-exports Week 6 `AlertStatusEnum` (`open`, `acknowledged`, `closed`, `false_positive`) and legacy `Alert` from [`app/detection/schemas.py`](file:///c:/Users/ACER/Downloads/AutoSOC/backend/app/detection/schemas.py), and derives `ALERT_ALLOWED_TRANSITIONS`, `is_valid_alert_transition`, and `get_allowed_alert_next_statuses` directly from [`app/detection/contracts.py`](file:///c:/Users/ACER/Downloads/AutoSOC/backend/app/detection/contracts.py) `ALLOWED_STATUS_TRANSITIONS`.
  - Defines strict `ConfigDict(extra="forbid")` DTOs: `AlertDedupInput`, `AlertResponse`, `AlertDetailResponse`, `AlertListResponse`, `AlertQueryParams`, `AlertSortFieldEnum`, `AlertStatusUpdateRequest`, `AlertStatusUpdateResponse`, and `PipelineStatsResponse`.
- **Pure Normalization & Dedup Contract ([`app/alerts/dedup_contract.py`](file:///c:/Users/ACER/Downloads/AutoSOC/backend/app/alerts/dedup_contract.py)):**
  - `normalize_alert_host(value, *, allow_unknown_sentinel=False)`: trims whitespace, lowercases, strips trailing FQDN dot, rejects >255 chars, control chars, internal whitespace, `|`, and placeholder sentinels (`-`, `(empty)`, `null`, `none`, `n/a`, `na`, `unset`, `unknown`) by default (`allow_unknown_sentinel=True` opts in strictly for `"unknown"` only).
  - `normalize_canonical_detector_id(value)`: lowercases 36-char Sigma UUIDs while preserving exact uppercase rule codes such as `DET-AUTH-001` within `_DETECTOR_ID_PATTERN`.
  - `parse_utc_epoch_seconds(value)` & `resolve_detection_timestamp_strict(candidate_timestamps)`: rejects missing, naive, bool, numeric, or pre-epoch inputs and obeys explicit caller-supplied precedence without hardcoding an unapproved fallback order internally.
  - `compute_alert_dedup_bucket` (`floor(utc_epoch_seconds / dedup_window_seconds)`, default `300s`), `compute_alert_dedup_hash` (`sha256(f"{canonical_detector_id}|{canonical_host}|{bucket}")`), and `build_alert_dedup_redis_key` (`autosoc:dedup:alert:<sha256>`).
- **Incident Contracts & FSM Helpers ([`app/incidents/schemas.py`](file:///c:/Users/ACER/Downloads/AutoSOC/backend/app/incidents/schemas.py), [`app/incidents/__init__.py`](file:///c:/Users/ACER/Downloads/AutoSOC/backend/app/incidents/__init__.py)):**
  - Status tag: `INCIDENT_CONTRACT_STATUS = "PROPOSED_PENDING_CROSS_DEVELOPER_SIGN_OFF"`, `INCIDENT_GROUPING_WINDOW_SECONDS = 900`.
  - Defines `IncidentStatusEnum` (`new`, `investigating`, `contained`, `closed`, `false_positive`), `INCIDENT_ALLOWED_TRANSITIONS` (`new -> investigating`, `investigating -> contained | false_positive`, `contained -> closed`, terminal `closed` / `false_positive`), `is_valid_incident_transition`, `get_allowed_incident_next_statuses`, `IncidentResponse`, `IncidentDetailResponse`, `IncidentListResponse`, `IncidentQueryParams`, `IncidentSortFieldEnum`, `IncidentStatusUpdateRequest`, and `IncidentStatusUpdateResponse`.

### 2. Concrete Database Migration & Index Blueprint *(Blueprint Only — Not Applied Yet)*
Pending ADR sign-off, Week 7 migrations will extend [`backend/app/db/migrations`](file:///c:/Users/ACER/Downloads/AutoSOC/backend/app/db/migrations) after `009_create_detection_results.sql` cleanly using `SERIAL PRIMARY KEY`, UUID v4 `VARCHAR(36)` identifiers, `TIMESTAMPTZ` UTC timestamps, and `ON DELETE RESTRICT` provenance retention:
1. **`010_create_alerts.sql` (`alerts` + detection-to-alert audit mapping):**
   - Core columns: `id SERIAL PRIMARY KEY`, `alert_id VARCHAR(36) UNIQUE NOT NULL`, `detector_id VARCHAR(128) NOT NULL`, `detector_type VARCHAR(32) NOT NULL`, `rule_name VARCHAR(255) NOT NULL`, `rule_family VARCHAR(128)`, `severity INTEGER NOT NULL CHECK (severity BETWEEN 1 AND 5)`, `status VARCHAR(32) NOT NULL` (frozen enum CHECK constraint), `host VARCHAR(255) NOT NULL`, `source_ip VARCHAR(45)`, `destination_ip VARCHAR(45)`, `user_name TEXT`, `dedup_hash CHAR(64) NOT NULL`, `dedup_window_seconds INTEGER NOT NULL DEFAULT 300 CHECK (dedup_window_seconds BETWEEN 1 AND 86400)`, `detection_count INTEGER NOT NULL DEFAULT 1 CHECK (detection_count >= 1)`, `first_seen TIMESTAMPTZ NOT NULL`, `last_seen TIMESTAMPTZ NOT NULL`, `incident_id VARCHAR(36)`, `assigned_to VARCHAR(128)`, `notes TEXT`, `latest_detection_result_id VARCHAR(36) REFERENCES detection_results(detection_id) ON DELETE RESTRICT`, `created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`, `updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`.
   - Dedup concurrency invariant: `UNIQUE (dedup_hash)` backing atomic PostgreSQL `INSERT ... ON CONFLICT (dedup_hash) DO UPDATE SET detection_count = alerts.detection_count + 1, last_seen = GREATEST(alerts.last_seen, EXCLUDED.last_seen), severity = GREATEST(alerts.severity, EXCLUDED.severity), latest_detection_result_id = EXCLUDED.latest_detection_result_id, updated_at = NOW()`.
   - Query indexes: `(status, severity DESC, created_at DESC, id DESC)`, `(host, last_seen DESC)`, `(detector_id)`, `(incident_id)`, `(assigned_to)`.
2. **`011_create_incidents.sql` (`incidents` + FK attachment to `alerts`):**
   - Core columns: `id SERIAL PRIMARY KEY`, `incident_id VARCHAR(36) UNIQUE NOT NULL`, `title VARCHAR(255) NOT NULL`, `description TEXT`, `rule_family VARCHAR(128) NOT NULL`, `primary_host VARCHAR(255) NOT NULL`, `affected_hosts JSONB NOT NULL DEFAULT '[]'::jsonb`, `severity INTEGER NOT NULL CHECK (severity BETWEEN 1 AND 5)`, `status VARCHAR(32) NOT NULL CHECK (status IN ('new', 'investigating', 'contained', 'closed', 'false_positive'))`, `alert_count INTEGER NOT NULL DEFAULT 1 CHECK (alert_count >= 1)`, `first_seen TIMESTAMPTZ NOT NULL`, `last_seen TIMESTAMPTZ NOT NULL`, `grouping_window_seconds INTEGER NOT NULL DEFAULT 900 CHECK (grouping_window_seconds >= 1)`, `grouping_key CHAR(64) NOT NULL`, `assigned_to VARCHAR(128)`, `notes TEXT`, `created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`, `updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`.
   - Foreign-key binding (applied after `incidents` table creation to avoid dependency ordering errors): `ALTER TABLE alerts ADD CONSTRAINT fk_alerts_incident FOREIGN KEY (incident_id) REFERENCES incidents(incident_id) ON DELETE SET NULL`.
   - Query indexes: `UNIQUE (grouping_key)` for bounded 900s grouping buckets, `(status, severity DESC, last_seen DESC, id DESC)`, `(primary_host)`, `(rule_family)`.
3. **`012_add_week7_fts_and_auth_audit.sql` (Full-Text Search GIN & Conditional Auth/Audit):**
   - GIN indexes using `'simple'` text-search configuration (avoids stemming corruption on hostnames, FQDNs, domains, paths, and CLI flags) over verified [`002_create_normalized_events.sql`](file:///c:/Users/ACER/Downloads/AutoSOC/backend/app/db/migrations/002_create_normalized_events.sql) text columns (`to_tsvector('simple', COALESCE(command_line, ''))`, `domain`, `process`, `host`, `user_name`) plus `alerts (rule_name, notes)` and `incidents (title, description, notes)`.
   - Conditional `users` & `audit_logs` tables gated behind Auth/RBAC ADR resolution.
4. **Redis + PostgreSQL Consistency Guarantee:**
   - Redis key `autosoc:dedup:alert:<sha256>` (TTL `dedup_window_seconds`) serves purely as a non-authoritative fast-path cache hint. PostgreSQL `UNIQUE (dedup_hash)` transactional upserts remain authoritative across Redis eviction, flush, network faults, and concurrent workers.

### 3. Unresolved Decisions & Alternatives Pending Team Sign-Off
1. **`AlertStatusEnum` & `IncidentStatusEnum` Reconciliation *(Owners: DJ + Shreyash)*:**
   - *Option A (Recommended):* Keep backend `open | acknowledged | closed | false_positive` for Alerts (preserving Week 5/6 `detections` DB `CHECK` constraints) and `new | investigating | contained | closed | false_positive` for Incidents; update `frontend/src/types/index.ts`.
   - *Option B:* Unify Alerts under `new | investigating | ...` via DB constraint migration (high schema churn).
2. **`rule_family` Derivation for Sigma UUIDs vs Deterministic IDs *(Owners: Pranjal + DJ)*:**
   - *Option A (Recommended):* Derive `rule_family` explicitly from curated Sigma `rule_metadata` tags/category or explicit family table before falling back safely for `DET-*` codes; reject ambiguous prefix splitting across shared `6d4a8e21-8f2c-*` UUIDs.
   - *Option B:* Require explicit `family` metadata key on every Sigma rule file and default unmapped rules to `detector_id`.
3. **Host Sentinel `"unknown"` & Nullable `event_timestamp` Precedence *(Owners: Pranjal + DJ)*:**
   - *Option A (Recommended):* Reject `"unknown"` hosts for dedup hashing (or key each detection uniquely per `detection_id` instead of coalescing across unknown hosts) and ratify strict order `detection_results.event_timestamp -> normalized_events.event_timestamp -> created_at`.
   - *Option B:* Opt-in `allow_unknown_sentinel=True` (risks cross-asset false merging).
4. **Realtime Transport Selection *(Owners: DJ + Shreyash)*:**
   - *Option A:* Ship incremental `GET /api/v1/alerts?since=` polling first, then add ticketed `WS /api/v1/ws/alerts` + Redis Pub/Sub.
   - *Option B:* Require WebSocket on initial Week 7 API release alongside REST fallback.
5. **Auth/RBAC & Rate-Limiting Scope *(Owners: DJ + Maintainer + Shreyash)*:**
   - Decide whether JWT auth (`python-jose` / `passlib` or stdlib/PyJWT) ships with opt-out legacy compatibility on existing ingestion/events/detection routes or hard enforcement.

### 4. Verification Status & Artifacts
- New contract test module: [`test_day43_week7_contracts.py`](file:///c:/Users/ACER/Downloads/AutoSOC/backend/tests/test_day43_week7_contracts.py) — `55 passed, 0 failed, 0 skipped`.
- Combined Week 6 + Day 43 regression (`test_day36_detection_results_foundation.py`, `test_day39_detection_results_sigma_api.py`, `test_day42_week6_verification.py`, `test_day43_week7_contracts.py`) — `118 passed, 0 failed, 0 skipped`.
- Bytecode compilation (`python -m compileall -q backend\app backend\main.py backend\tests`) & live infra check (`backend\verify.py`: Postgres, Redis, Qdrant, Kafka all `True`) exited `0`; `git diff --check` exited `0`.
- Existing Week 6 baseline behavior preserved (`Settings(_env_file=None).SIGMA_DETECTION_ENABLED is False`; no speculative `/api/v1/alerts`, `/api/v1/incidents`, `/api/v1/stats/pipeline`, or `/api/v1/auth` routes mounted).

### 5. Day 44 Recommended Next Steps *(Advisory Only)*
1. Hold joint contract freeze review across DJ, Pranjal, and Shreyash to sign off the 5 open ADRs above.
2. Implement and verify SQL migrations `010`, `011`, and GIN FTS indexes (`012`) along with SQLAlchemy ORM models and schema parity tests.
3. Implement failure-isolated `AlertGenerator` (calling `dedup_contract.py` + PostgreSQL atomic upsert + non-blocking Redis hint) without risking Week 6 ingestion/detection commits.
