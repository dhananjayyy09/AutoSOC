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
