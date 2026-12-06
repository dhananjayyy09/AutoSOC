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

## Day 46 — Authentication Readiness, RBAC/Audit Hardening & Rate Limiting (`VERIFIED — Approval-Gated Readiness`)

### Daily Objectives
1. **Authentication Architecture & DTO/Service Readiness (`app/auth/contracts.py`, `app/auth/service.py` — `/api/v1/auth/*` UNMOUNTED Pending Decision #6):**
   - Preserve fail-closed `get_token_verifier() -> None` (`HTTP 401`) and keep production `/api/v1/auth/*` routes and Migration `013` (`users`, `audit_logs`) **unmounted/unapplied** until the project owner approves Decision #6 (`Local JWT + password hashing` vs `External OIDC/JWKS`) and Decision #10 (`HttpOnly` refresh vs in-memory token).
   - Provide frontend-aligned request/response DTO contracts (`AuthLoginRequest`, `AuthLoginResponse`, `AuthRefreshRequest`, `AuthLogoutResponse`, `AuthUserDTO`), `MIGRATION_013_SPEC` schema blueprint, fail-closed `UnconfiguredAuthService`, and `build_unmounted_auth_router` for isolated contract testing (`POST /login` & `/refresh` `10/min` IP rate limit, `logout`, `me`).
2. **RBAC, Audit Redaction & Fault-Isolation Hardening (`app/auth/rbac.py`, `app/audit/logger.py`, `app/core/rate_limit.py`):**
   - Enforce strict server-side principal identity validation (`is_active=True`, bounded whitespace/control-char-free `user_id`/`username`, verified `AuthRoleEnum`, ignoring `X-Role`/`X-User`).
   - Add sensitive-key redaction (`password`, `refresh_token`, `access_token`, `jwt_secret`, `token`, `authorization`, etc.) and disallowed raw telemetry/evidence omission (`raw_payload`, `command_line`, `evidence`, `matched_indicators`, `feature_snapshot`) inside `build_audit_event_record`.
   - Wrap RBAC, rate-limit, and Alert/Incident lifecycle audit calls with `safe_emit_audit_event` so audit sink failures never bypass `HTTP 401`, `HTTP 403`, or `HTTP 429`.
   - Add per-IP fixed-window Redis rate limiter helper `enforce_ip_rate_limit` (`WEEK7_AUTH_RATE_LIMIT_PER_MINUTE = 10`, returning `429 + Retry-After` and failing open on Redis unavailability).
3. **Incident Mutation Gate Preserved (`app/api/v1/endpoints/incidents.py`):**
   - Preserve read-only `/api/v1/incidents` and `/api/v1/incidents/{incident_id}` (`PATCH /api/v1/incidents/{incident_id}/status` remains unmounted pending Decision #8 approval).

### Acceptance Criteria
- Unauthenticated or forged-header requests fail closed `HTTP 401`; audit sink failure never weakens `401`/`403`/`429`; credentials and telemetry payloads never leak in audit JSON; `/api/v1/auth/*`, Migration `013`, and `PATCH /api/v1/incidents/{id}/status` remain safely withheld pending owner sign-off.

---

## Day 47 — Staged Event Auth Rollout & Gated Alert/Incident Orchestration (`VERIFIED — Gated Off by Default`)

### Daily Objectives
1. **Gated Detection -> Alert -> Incident Runtime Orchestration (`app/alerts/orchestrator.py`, `app/detection/result_service.py`, `app/detection/sigma_factory.py`, `app/events/kafka_bridge.py`, `app/events/ingestion_service.py`):**
   - Implement `AlertIncidentOrchestrationService` strictly downstream of committed `DetectionResultRecord`s using existing `AlertService` (`detection_result_to_alert_candidate` single mapping source) and `IncidentService`, gated behind **`WEEK7_ALERT_ORCHESTRATION_ENABLED = False`** and **`SIGMA_DETECTION_ENABLED = False`**.
   - Snapshot ORM attributes and re-hydrate `NormalizedEvent` cleanly before downstream hook execution so `AsyncSession(expire_on_commit=True)` commits inside enrichment/detection/alerting never trigger `MissingGreenlet` or roll back `RawEventEnvelope`, `NormalizedEvent`, or `DetectionResultRecord` state on downstream Alert/Incident failures.
   - Expose optional `build_kafka_ingestion_bridge_from_settings(...)` while leaving global `kafka_ingestion_bridge` (`detection_hook=None`) disabled by default.
2. **Staged Event Route Authentication Readiness (`AUTH_ENFORCE_EVENT_ROUTES`, `app/core/rate_limit.py`, `app/api/v1/endpoints/events.py`):**
   - Gate all `/api/v1/events*` routes behind configurable **`AUTH_ENFORCE_EVENT_ROUTES: bool = False`** (`get_event_auth_enforced`): Compatibility mode (`False`) preserves all Day 27–45 behavior; Enforced mode (`True`) fails closed `401`, restricts `POST /api/v1/events/ingest` to `INGESTION_ROLES` (`admin | service | agent`), restricts `POST /normalized/{id}/enrich` to `ENRICHMENT_WRITE_ROLES`, and enforces `READ_ACCESS_ROLES` + Redis rate limiting across read routes.
3. **PG GIN FTS & Wire Alignment Check:** Verify live PostgreSQL `'simple'` GIN FTS (`command_line`, `domain`/`search`), bounded pagination (`422` out-of-range), and preserved `X-01` Alert filter validation (`source_ip` rejected `422`).

### Dependencies
- Unratified Decisions `#1–#10` remain configurable without silent policy lock-in; runtime activation flags remain `False` by default.

### Acceptance Criteria
- Day 46–47 verification suite (`test_day46_47_auth_orchestration_events.py`) verifies compatibility + enforced `/events*` modes, RBAC/audit/rate-limit failure isolation, auth DTO/route readiness, and isolated PostgreSQL end-to-end Ingestion -> Normalization -> Sigma -> DetectionResult -> Alert -> Incident orchestration with zero failures.

---

## Day 48 — Adversarial Concurrency, Performance & Security Verification (`VERIFIED`)

### Daily Objectives
1. **Concurrency & Failure Injection Suite:**
   - Verified concurrent duplicate-bucket detections hitting live PostgreSQL (`ALERT_DEDUP_WINDOW_SECONDS=300`) during simulated Redis outage -> asserted strictly `1` created `Alert` (`4` deduplicated, `detection_count=5`, `5` `alert_detection_links`), zero duplicates on concurrent replay burst, followed by live Redis recovery, post-commit cache warming/repair with TTL `1..300s`, and clean cross-bucket separation.
   - Verified RBAC privilege boundaries (`401` on `get_token_verifier() -> None`, spoofed headers ignored, inactive/whitespace principals rejected, staged `AUTH_ENFORCE_EVENT_ROUTES=True` enforcement vs `False` compatibility, `read_only` -> `403`), live Redis fixed-window `429 + Retry-After` (`1..60s`) + Redis-outage fail-open, and sanitized/fault-isolated audit emission (`[REDACTED]` & `[OMITTED_SENSITIVE_FIELD]`).
   - Verified pre-test Kafka consumer-group inspection (`autosoc-ingestion-workers`) and isolated-topic live broker produce -> manual commit after PG durability -> `duplicate_idempotent` replay -> `autosoc.errors.ingestion` DLQ routing on an ephemeral topic (`autosoc.test.day48.raw.*`) and isolated ephemeral PG DB.
2. **PostgreSQL Query Plan & Index Audit:**
   - Executed parameterized `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)` against live isolated PostgreSQL (`260` `normalized_events`, `40` `alerts`, `20` `incidents` post-`ANALYZE`): confirmed all 4 Migration `012` GIN FTS indexes and `idx_incidents_active_cluster` exist (`indisvalid=true`); observed automatic default planner `Bitmap Heap Scan` on `idx_normalized_events_command_line_fts` (`0.073ms`) and `idx_normalized_events_domain_fts` (`0.051ms`), `enable_seqscan=off` `Bitmap Heap Scan` on `idx_alerts_search_fts` (`0.066ms`) and `idx_incidents_search_fts` (`0.053ms`), `Seq Scan` (`3.823ms`) on the repository `OR`-combined FTS+`ILIKE` predicate, SQLi resistance, `100%_safe` LIKE wildcard escaping, `422` boundary validation, and deterministic `(updated_at ASC, alert_id ASC)` `?since=` cursor ordering.
3. **Clean-Environment Verification Run:** Implemented [test_day48_49_phase2_closure_verification.py](file:///c:/Users/ALG/Documents/vs%20code/pro/autosoc/backend/tests/test_day48_49_phase2_closure_verification.py) (`4/4` passed) leaving `autosoc_db` and shared Redis/Kafka state unpolluted.

### Acceptance Criteria
- All Day 48 isolated PostgreSQL `EXPLAIN ANALYZE`, Redis outage/recovery TTL repair, isolated live Kafka, RBAC/audit/rate-limit, and schema/default invariant checks pass cleanly (`4/4`).

---

## Day 49 — Week 7 Integration Reconciliation & Phase 2 Closeout Verification (`VERIFIED — Conditionally Ready Pending Owner Decisions & Central Closure`)

### Daily Objectives
1. **Backend Stabilization & Isolation Reconciliation:** Inspected accepted Day 46–47 services, repositories, routes, ORM models, migrations `001`–`012`, and configuration defaults (`feature/dj/day48-49` branched cleanly from `develop` `7a5fdfa`), preserving all 10 pending project-owner decisions and safe opt-in flags (`SIGMA_DETECTION_ENABLED=False`, `WEEK7_ALERT_ORCHESTRATION_ENABLED=False`, `AUTH_ENFORCE_EVENT_ROUTES=False`).
2. **Live Multi-Container & Complete Backend Verification:** Validated Docker Compose stack (`postgres`, `redis`, `qdrant`, `kafka`, `zookeeper`), `backend/verify.py` (`Postgres: True`, `Redis: True`, `Qdrant: True`, `Kafka: True`), `autosoc_db` strictly at the 12 canonical Phase 2 tables (`0` `users`/`audit_logs` tables, `0` orphaned test DBs), authorized clean-broker Day 35 run (`autosoc-ingestion-workers` `Empty` / `0` members -> `16/16`), Day 46–47 focus suites (`18/18`), Day 48–49 closure suite (`4/4`), and complete backend `pytest` suite (`1,008 passed in 1481.52s`, `0` failed, `0` skipped), followed by clean Uvicorn restart on `127.0.0.1:8000`.
3. **Phase 2 DJ Closure Evidence Package:** Recorded reproducible verification evidence, Kafka pre-test isolation protocol, pending decision dependencies, and Day 50 advisory in [day48-49_dj_implementation_report.md](file:///c:/Users/ALG/Documents/vs%20code/pro/autosoc/docs/security/integration/day48-49_dj_implementation_report.md).

### Acceptance Criteria
- Zero failing or skipped backend tests (`1,008/1,008 passed`), `compileall` and `git diff --check` clean, live infrastructure healthy, and honest backend closure status recorded as **`CONDITIONALLY_READY_FOR_PHASE2_CENTRAL_CLOSURE`** pending maintainer Decisions `#1–#10`, frontend/Pranjal central reconciliation, and formal Phase 2 sign-off before Day 50.

---

## Day 43 Execution Log, Unified Contract Freeze & Database Implementation Plan

- **Integration State:** Resolved Day 43 merge conflicts across `develop` (`2c252ec`, combining Pranjal Day 43 and DJ Day 43 foundation `fb35941`) and `origin/feature/shreyash/day43` (`3747bad`, aligning `frontend/src/types/index.ts`, `frontend/src/lib/api.ts`, and DJ's shared `backend/app/alerts/` + `backend/app/incidents/` contracts).
- **Historical Context Preserved:** Prior pre-acceptance read-only Day 44 gate-audit notes existed on the upstream Day 43 draft prior to maintainer Week 6 acceptance; post-acceptance work implemented only pure contracts, validation helpers, unit tests, and database design without creating `.sql` migrations (`010+`), ORM tables, or API endpoints.
- **Safety Invariants Preserved:** `SIGMA_DETECTION_ENABLED: bool = False` in `backend/app/core/config.py` (line 478), PostgreSQL migrations `001`-`009` unmodified, no runtime Alert/Incident/Stats/Auth routers mounted in `backend/app/api/v1/router.py`, and pre-existing branches/stashes (`stash@{0}`, `stash@{1}`) untouched.

### 1. Reconciled Day 43 Backend Deliverables

| File | Purpose | Scope Boundary |
|---|---|---|
| `backend/app/alerts/_contract_utils.py` | Shared internal query normalization, bounded free-text checks (`clean_bounded_text`), boolean-int rejection, UUID v4 filter checks, UTC range enforcement, dual-enum sort validation, severity bound checks, and strict status coercion guards. | Pure validation primitives only; no I/O or routes. |
| `backend/app/alerts/dedup_contract.py` | Unified `normalize_alert_host` (lower/trim/FQDN dot strip, control-char/`|`/`whitespace rejection, `UNTRUSTED_HOST_SENTINELS`/`SENTINEL_HOST_VALUES` handling with optional `fallback_ref_host` or `allow_unknown_sentinel=True`), `normalize_canonical_detector_id`, strict UTC timestamp parsing/resolution (`parse_utc_epoch_seconds`, `parse_alert_utc_timestamp`, `resolve_alert_timestamp`, `resolve_detection_timestamp_strict`), `compute_alert_dedup_bucket`, `compute_alert_dedup_hash`, and `build_alert_dedup_redis_key`. | Zero PG, Redis, or Kafka I/O. |
| `backend/app/alerts/schemas.py` & `backend/app/alerts/__init__.py` | Unified canonical DTOs aligned with `frontend/src/types/index.ts` (`AlertResponse`, `AlertDetailResponse`, `AlertSortFieldEnum`, `PipelineStatsResponse`) alongside preserved Stage-2 contracts (`AlertContractResponse`, `AlertLinkedEventSummary`, `AlertLifecycleHistoryEntry`, `PipelineThroughputStatsResponse`, `AlertSortField`), `AlertDedupInput`, unified `AlertQueryParams` (incl. `since`, `incident_id`, `assigned_to`, `rule_family`, `rule_id`), `AlertStatusUpdateRequest`, `AlertStatusUpdateResponse`, and `ALERT_ALLOWED_TRANSITIONS` derived from `app.detection.contracts.ALLOWED_STATUS_TRANSITIONS`. | Pure DTO/FSM contract layer; routes not mounted. |
| `backend/app/incidents/schemas.py` & `backend/app/incidents/__init__.py` | Unified canonical Incident DTOs aligned with `frontend/src/types/index.ts` (`IncidentResponse`, `IncidentDetailResponse`, `IncidentSortFieldEnum`) alongside preserved `IncidentContractResponse` (with reserved `llm_triage_summary=None` & `llm_recommended_actions=[]`), `IncidentContractDetailResponse`, `IncidentLifecycleHistoryEntry`, `IncidentSortField`, `IncidentStatusEnum` (`new`, `investigating`, `contained`, `closed`, `false_positive`), `INCIDENT_ALLOWED_TRANSITIONS` (`new -> investigating -> contained -> closed` and `investigating -> false_positive`), and `is_within_incident_grouping_window` (`900s`). | Pure contract layer; zero grouping runtime or Phase 3 execution. |
| `backend/tests/test_day43_week7_contracts.py` | Unified contract test suite covering host/detector normalization, sentinel rejection, UTC timestamp precedence & strict resolution, dedup bucket math & hashes, Alert/Incident FSM transitions, coercion rejection, 15m window boundary checks, query parameter validation, and Week 6 / disabled-Sigma non-regression. | Unit/contract tests only; zero skipped assertions. |

### 2. Cross-Developer Contract Freeze Matrix (Post-Merge Status)

| Topic | Merge Status | Details & Decisions Needed Before Day 44 Runtime/DB Code |
|---|---|---|
| Canonical `AlertResponse`, `AlertDetailResponse`, `IncidentResponse`, `IncidentDetailResponse`, `PipelineStatsResponse` | **Backend + Frontend Aligned** | Aligned across `backend/app/alerts/schemas.py`, `backend/app/incidents/schemas.py`, and `frontend/src/types/index.ts` (Shreyash `3747bad`). |
| Alert & Incident status enums / FSMs | **Backend + Frontend Aligned** | `frontend/src/types/index.ts` retired Phase 1 draft values (`"investigating"`, `"resolved"`, `"triaged"`) and now matches backend `AlertStatusEnum` (`open`, `acknowledged`, `closed`, `false_positive`) and `IncidentStatusEnum` (`new`, `investigating`, `contained`, `closed`, `false_positive`). |
| Dedup hash delimiter (`+` vs `|`) | **Open ADR (Lock Before `010`)** | Both streams were preserved cleanly during Day 43 merge (`build_alert_dedup_hash` concatenates `detector_id + host + bucket`; `compute_alert_dedup_hash` uses `f"{detector_id}|{host}|{bucket}"` to avoid boundary collisions). Freeze one canonical formula with Pranjal before creating `010_create_alerts.sql`. |
| `rule_family` derivation for Sigma UUIDs | **Open ADR (Deferred)** | All 40 Sigma rules share UUID `detector_id`s (`6d4a8e21-8f2c-*`); `rule_family` stays `Optional[str] = None` until DJ & Pranjal lock metadata/logsource derivation (`derive_rule_family()`). |
| `MIN_SEVERITY_TO_ALERT` & Sentinel `"unknown"` policy | **Open ADR (Deferred)** | Confirm promotion floor (`1` vs `2`) and whether missing/sentinel `"unknown"` hosts reject, quarantine ungrouped, or opt in via `allow_unknown_sentinel=True`, plus ratify timestamp fallback order (`detection_results.event_timestamp -> normalized_events.event_timestamp -> created_at`). |
| Real-time delivery protocol | **Open ADR (Deferred)** | `AlertQueryParams.since` supports baseline incremental polling (`GET /api/v1/alerts?since=...`); confirm polling baseline vs ticketed `WS /api/v1/ws/alerts` + Redis Pub/Sub backfill with Shreyash & Pranjal before mounting routes. |
| Auth / RBAC / Rate-Limiting / CSRF rollout | **Open ADR (Deferred)** | `backend/app/auth/__init__.py` and `backend/app/audit/__init__.py` are empty packages and v1 routers currently mount without auth dependencies; freeze test/backward-compatibility strategy so Day 6-42 test suites stay green. |

### 3. Planned PostgreSQL Database Blueprint (`010-012`, Deferred Until Contract Freeze)

All migrations will follow `backend/app/db/migrations/001`-`009` idempotent DDL patterns (`CREATE TABLE IF NOT EXISTS`, `DO $$ BEGIN IF NOT EXISTS ...` constraint guards, explicit `CHECK` constraints, `ON DELETE RESTRICT` provenance FKs, and `lower(host)` lookup indexes):

1. **`010_create_alerts.sql` (`alerts` + `alert_detection_links` + `alert_lifecycle_history`):**
   - Stores deduplicated alerts keyed by `alert_id` (UUID) and `UNIQUE (dedup_hash)` (`CHAR(64)`), `dedup_bucket` (`>= 0`), `dedup_window_seconds` (`DEFAULT 300`, `1..86400`), atomic `detection_count` / `count` (`>= 1`), `detector_type`, `detector_id`, `rule_family` (nullable until UUID ADR locks), `severity` (`1..5`), `status` (`open`, `acknowledged`, `closed`, `false_positive`), canonical `host`, network/user enrichment fields, JSONB MITRE/evidence/linked IDs, `incident_id`, `assigned_to`, `notes`, `first_seen` / `last_seen`, and audit timestamps.
   - `alert_detection_links` links `alert_id -> alerts(alert_id) ON DELETE RESTRICT` and `detection_result_id -> detection_results(result_id) ON DELETE RESTRICT` with unique link constraint preventing duplicate promotion of a detection result.
   - **Redis-to-PostgreSQL Non-Atomic Consistency Design:** Redis `autosoc:dedup:alert:<sha256>` (`TTL = dedup_window_seconds`) serves purely as an optional fast-path cache hint; PostgreSQL `INSERT INTO alerts ... ON CONFLICT (dedup_hash) DO UPDATE` provides ACID durability across Redis flush/restart/eviction, and Kafka offsets commit only after durable PG commit.
2. **`011_create_incidents.sql` (`incidents` + `incident_alerts` + `incident_lifecycle_history`):**
   - Stores grouped incidents keyed by `incident_id` (UUID), canonical `primary_host`, `rule_family`, `grouping_window_seconds` (`DEFAULT 900`), bounded `severity` (`1..5`), `status` (`new`, `investigating`, `contained`, `closed`, `false_positive`), `alert_count` (`>= 1`), reserved Phase 3 columns (`llm_triage_summary` default `NULL`, `llm_recommended_actions` `'[]'::jsonb`), `timeline` JSONB, and audit timestamps.
   - `incident_alerts` enforces `ON DELETE RESTRICT` FKs and `UNIQUE (alert_id)`; active cluster index on `(lower(primary_host), rule_family, last_seen DESC) WHERE status IN ('new', 'investigating')` supports row-locked (`SELECT ... FOR UPDATE`) 15-minute window grouping.
3. **`012_add_week7_fts_and_auth_audit.sql` (`users` + `audit_logs` + `'simple'` GIN FTS indexes):**
   - Adds `users` and append-only `audit_logs` (gated behind Auth ADR lock) and GIN full-text search indexes (`to_tsvector('simple', coalesce(...))`) on `normalized_events` (`command_line`, `domain`, `process`, `host`), `alerts`, and `incidents`, queried exclusively via SQLAlchemy parameterized `plainto_tsquery` / `websearch_to_tsquery`.

### 4. Day 44 Advisory Sequence

1. Hold cross-developer contract freeze across DJ, Pranjal, and Shreyash to ratify the 5 open Week 7 ADRs (`rule_family`, dedup hash delimiter, `MIN_SEVERITY_TO_ALERT` + sentinel host/timestamp precedence, real-time transport, and Auth/RBAC compatibility).
2. Implement migrations `010`, `011`, and `012` + SQLAlchemy ORM models, parity tests, and failure-isolated `AlertGenerator` / incident grouping repositories.

---

## Days 44–45 Combined Implementation Plan *(Active Execution — `feature/dj/day44-45` from `ae71479`)*

> **Phase Constraint:** Phase 2 Week 7 only (Days 44–45 atop accepted Day 43 baseline `ae71479`). Zero Phase 3 features (`LLM triage`, `Qdrant RAG`, `ML scoring`, `Neo4j`, live TI feeds, automated containment/SOAR, Elasticsearch/OpenSearch).

### A. Explicit Implementation Sequence & Dependencies
1. **Day 44 Database & Persistence Foundation (Migrations `010`–`012` + ORM + Config + Redis):**
   - Verify `001`–`009` schema parity & preserve Day 43 canonical contracts (`sha256` delimiter-free concatenation, `autosoc:dedup:alert:<hash>`, `derive_rule_family()`, host/timestamp precedence).
   - Create `010_create_alerts.sql` (`alerts`, `alert_detection_links` with `UNIQUE (detection_result_id)` replay idempotency, `alert_lifecycle_history`), `011_create_incidents.sql` (`incidents`, `alerts.incident_id` FK, `incident_alerts` with `UNIQUE (alert_id)`, `incident_lifecycle_history`), and `012_add_week7_search_and_fts_indexes.sql` (GIN FTS `'simple'` indexes on `normalized_events.command_line` & `domain`, plus `alerts` & `incidents` search vectors).
   - Register SQLAlchemy 2.0 models (`app/alerts/models.py`, `app/incidents/models.py`) on `Base` cleanly inside `app/db/session.py` (`_init_db_schema`), add bounded Week 7 config settings (`ALERT_DEDUP_WINDOW_SECONDS`, `ALERT_MIN_SEVERITY`, `INCIDENT_GROUPING_WINDOW_SECONDS`, `INCIDENT_GROUPING_ANCHOR_POLICY`, `ALERT_ALLOW_UNKNOWN_HOST_SENTINEL`), and add fail-open `RedisService` alert dedup cache methods (`autosoc:dedup:alert:<hash>`).
2. **Day 45 Alert & Incident Services, FTS Search, Auth/RBAC Interface & REST Endpoints:**
   - Implement `AlertService` + PostgreSQL atomic `ON CONFLICT (dedup_hash)` upsert + `alert_detection_links` replay protection + Redis fail-open fallback + `AlertLifecycleHistoryRecord` FSM transitions + `?since=` cursor polling (`updated_at >= since`, monotonic `(updated_at, alert_id)` tie-breaker).
   - Implement `IncidentGroupingService` + transaction-serialized `(host, rule_family, 900s)` window clustering (reversible `fixed_first_seen` vs `sliding_last_seen` anchor policy) + active/terminal state isolation (`contained`/`closed`/`false_positive` never re-merged).
   - Implement fail-closed `app/auth/rbac.py` dependencies (`AuthRoleEnum`, `get_current_principal`, `require_roles` — zero fake auth bypass, no unapproved JWT packages) & sanitized `app/audit/logger.py`.
   - Add parameterized FTS filtering (`command_line` + `domain`/`command_line` via `?search=`, alongside exact canonical `domain` and `source` filters) in `app/events/repository.py` & `query_contract.py`, and expose REST endpoints: `GET /api/v1/events`, `GET /api/v1/events/{event_id}`, `GET /api/v1/alerts`, `GET /api/v1/alerts/{alert_id}`, `PATCH /api/v1/alerts/{alert_id}/status`, `GET /api/v1/incidents`, `GET /api/v1/incidents/{incident_id}`, and `GET /api/v1/stats/pipeline`.

### B. Acceptance Criteria & Verification Plan
- Live PostgreSQL executes `001`–`012` idempotently with full ORM/DDL, FK (`ON DELETE RESTRICT`), `UNIQUE (detection_result_id)`, `UNIQUE (dedup_hash)`, and GIN FTS index verification.
- Focused Day 44–45 suites verify Alert dedup hits/misses/replays, Incident grouping boundaries (`<= 900s` vs `>= 901s`, terminal non-merge), Redis outage fallback, PG rollback/concurrency, RBAC (`401`/`403` enforcement), HTTP REST validation/pagination/sorting/`?since=` cursor/filtering, and full backend `pytest` regression (`0` failures, `0` skipped, `git diff --check` exit `0`).
- Verification results and policy decision table (`7` policies) recorded below upon completion.

### C. Policy Decision Record (Day 44–45 Explicit Contracts)

| # | Policy Area | Frozen Decision & Config Default | Implementation & Reversibility Rationale |
|---|---|---|---|
| **1** | **Minimum Alert Severity** | `ALERT_MIN_SEVERITY = 2` (`1..5` bounded integer; `bool`/`float` rejected) | Aligns with Sigma `low=2`, `medium=3`, `high=4`, `critical=5`; suppresses `informational=1` noise by default while remaining env/config tunable (`AlertService(min_severity_to_alert=...)`). |
| **2** | **Sentinel / Missing Host** | `ALERT_ALLOW_UNKNOWN_HOST_SENTINEL = False` | Enforces `normalize_event_host` precedence (`normalized_event.host` -> `source_event_ref.host`) and rejects blank or placeholder values (`unknown`, `none`, `null`, `n/a`, `localhost`-only fallback disabled) to prevent cross-host alert collapse. |
| **3** | **Severity & Field Aggregation** | `max(severity)`, `max(confidence)`, monotonic `detection_count`, `min(first_seen)`, `max(last_seen)` | Bounded deduplicated evidence (`<= 256`) and linked ID arrays (`<= 512`) inside `app.alerts.repository._apply_candidate_hit_to_record`, with secret redaction via `redact_sensitive_text` before DB storage. |
| **4** | **`DetectionResult` Replay Idempotency** | PostgreSQL `UNIQUE (detection_result_id)` on `alert_detection_links` + `UNIQUE (alert_id)` on `incident_alerts` | Guarantees Kafka/HTTP redeliveries never double-count `detection_count` or create orphan duplicate alerts/incidents; Redis `autosoc:dedup:alert:<hash>` acts purely as an optional TTL optimization cache. |
| **5** | **Incident Grouping Window & Anchor** | `INCIDENT_GROUPING_WINDOW_SECONDS = 900`, `INCIDENT_GROUPING_ANCHOR_POLICY = "fixed_first_seen"` | Correlates `(lower(primary_host), rule_family, 900s)` strictly across active (`new`, `investigating`) incidents under `pg_advisory_xact_lock` + `FOR UPDATE`; terminal incidents (`contained`, `closed`, `false_positive`) never absorb new alerts; reversible to `"sliding_last_seen"` via config. |
| **6** | **Realtime Alert Delivery & Cursor** | Incremental REST polling `GET /api/v1/alerts?since=<utc_iso>` sorted `(updated_at ASC, alert_id ASC)`, `ALERT_POLLING_CURSOR_OVERLAP_SECONDS = 0` | Inclusive `updated_at >= since` predicate + secondary `alert_id ASC` tie-breaker prevents lost same-timestamp updates across reconnects while deferring WebSocket (`/ws/alerts`) & ticket auth to joint ADR. |
| **7** | **Auth/RBAC, CSRF & Rate Limit** | Fail-closed `app.auth.rbac` (`get_token_verifier()` default `None` -> HTTP `401`) + Redis `check_rate_limit` (`WEEK7_RATE_LIMIT_ENABLED = True`, `WEEK7_RATE_LIMIT_PER_MINUTE = 1000`) | Rejects spoofed headers (`X-Role`); enforces `READ_ACCESS_ROLES` on `/api/v1/alerts*`, `/api/v1/incidents*`, `/api/v1/stats/pipeline` and `ANALYST_OR_HIGHER_ROLES` (`403` for `read_only`) on `PATCH /api/v1/alerts/{alert_id}/status`; leaves `/api/v1/events*` backward-compatible pending Day 46 Auth ADR (`users`/`audit_logs` DDL + approved PyPI JWT/password libraries); rate limiter returns `429 + Retry-After` and fails open cleanly on Redis outage. |

### D. Manual Rollback Runbook (Migrations `010`–`012`)

> Forward SQL migrations remain strictly additive (`CREATE TABLE IF NOT EXISTS`, `CREATE INDEX IF NOT EXISTS`). If an operator must manually revert Days 44–45 schema changes in reverse dependency order, run inside an explicit reviewed DBA transaction:
> ```sql
> -- 1. Roll back Migration 012 GIN FTS indexes
> DROP INDEX IF EXISTS idx_incidents_search_fts;
> DROP INDEX IF EXISTS idx_alerts_search_fts;
> DROP INDEX IF EXISTS idx_normalized_events_domain_fts;
> DROP INDEX IF EXISTS idx_normalized_events_command_line_fts;
>
> -- 2. Roll back Migration 011 Incident tables & alerts.incident_id FK
> DROP TABLE IF EXISTS incident_lifecycle_history;
> DROP TABLE IF EXISTS incident_alerts;
> ALTER TABLE IF EXISTS alerts DROP CONSTRAINT IF EXISTS fk_alerts_incident_id;
> DROP TABLE IF EXISTS incidents;
>
> -- 3. Roll back Migration 010 Alert tables
> DROP TABLE IF EXISTS alert_lifecycle_history;
> DROP TABLE IF EXISTS alert_detection_links;
> DROP TABLE IF EXISTS alerts;
> ```

### E. Historical Milestone Guard Adjustments

To reflect the planned Day 44–45 Week 7 database and router milestones without weakening Phase 2 Week 4–6 invariants, only three pre-milestone negative/exact-set guards in prior test files were updated:
1. `backend/tests/test_phase2_kafka_and_migration_day23.py`: extended checked forward SQL migration list to include `010_create_alerts.sql`, `011_create_incidents.sql`, and `012_add_week7_search_and_fts_indexes.sql`.
2. `backend/tests/test_day42_week6_verification.py`: changed Week 6 exact table/migration set equalities (`==`) to subset assertions (`.issubset(...)`) and shifted negative Phase 3 ORM table checks to `investigations` / `attack_graphs` while preserving all Week 4–6 column/constraint checks.
3. `backend/tests/test_day43_week7_contracts.py`: updated `forbidden_prefix` to `("/api/v1/auth", "/ws/alerts")` since Week 7 `/api/v1/alerts*`, `/api/v1/incidents*`, and `/api/v1/stats/pipeline` are now intentionally mounted in Day 45.

### F. Limitation-to-Test Traceability Matrix & Day 46–47 Advisory

| Requirement / Risk Area | Verification Coverage (`backend/tests/test_day44_45_alerts_incidents_api.py`) |
|---|---|
| DDL `010`–`012` idempotency, ORM parity, `CHECK` constraints, `ON DELETE RESTRICT`, & 4 GIN FTS indexes | `test_day44_migrations_010_to_012_orm_and_live_pg_parity` |
| Alert min severity, sentinel host rejection, 300s dedup hit/miss, max severity, replay idempotency, & lifecycle FSM | `test_day45_alert_dedup_replay_escalation_and_lifecycle_live_pg` |
| Concurrent dedup race serialization & Redis outage PostgreSQL ACID fallback | `test_day45_concurrent_dedup_and_redis_outage_fallback_live_pg` |
| Incident `(host, rule_family, 900s)` grouping, boundary split, terminal non-merge, lifecycle FSM, & advisory-lock concurrency | `test_day45_incident_grouping_boundaries_families_terminal_and_concurrency` |
| All 8 Week 7 REST routes, fail-closed `401`, `read_only` -> `403`, `409`/`422`, SQLi parameterization, `?since=` polling, & `429 + Retry-After` | `test_day45_rest_endpoints_fts_rbac_polling_and_rate_limit_live_pg` |
| PostgreSQL outage transaction rollback & sanitized HTTP `500` without secret leakage | `test_day45_postgres_failure_rollback_and_sanitized_500` |
| Identical-timestamp `?since=` `(updated_at ASC, alert_id ASC)` tie-breaking, PG `EXPLAIN` GIN index plans, corrupt Redis cache tolerance, & audit secret redaction | `test_day45_fts_plan_polling_tiebreak_audit_and_corrupt_redis_live_pg` |

**Day 46–47 Advisory:**
1. **Day 46 (Cross-Developer Contract & Auth ADR Lock + API/Triage Integration):** Confirm Auth/RBAC token issuance (`/api/v1/auth/*`, approved `PyJWT`/hashing packages, `users` + `audit_logs` DDL) with Pranjal & Shreyash, align incident status endpoint exposure if required by `/incidents` triage views, and integrate Shreyash's `/events`, `/alerts`, and `/dashboard` polling UI against the Day 45 endpoints (`Authorization: Bearer` + `?since=` cursor).
2. **Day 47 (Pipeline Hook Wiring & Realtime Verification):** Wire `AlertService` + `IncidentService` onto `DetectionResultPipelineService` inside failure-isolated post-detection hooks (preserving Week 6 `SIGMA_DETECTION_ENABLED = False` default and raw/normalized/detection isolation on both HTTP ingest and Kafka bridge), verify benign corpus emits zero alerts, and coordinate Week 7 realtime polling / incident triage QA with Pranjal & Shreyash.
