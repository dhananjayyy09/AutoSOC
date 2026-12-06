# AutoSOC — Day 44–45 Central Integration & Verification Report

- **Role:** Central Integration Engineer & Technical Reviewer  
- **Project:** AutoSOC — Explainable Multi-Agent AI Platform for Autonomous Security Operations and Threat Hunting  
- **Phase / Week / Days:** Phase 2 — Security Data Layer | Week 7, Days 44–45 *(Phase 2 closes Day 49; Phase 3 starts Day 50)*  
- **Evaluated Integration Branch & HEAD:** `integration/day44-45` @ `6b71e3d` (`merge: Shreyash Day 44-45`) + uncommitted central integration reconciliations  
- **Accepted Baseline:** `ae71479` (`develop`, `origin/develop`, `origin/integration/day44-45` — `merge: integrate Day 43 feature branches`)  
- **Final Integration Status:** **`CONDITIONALLY_READY_FOR_ACCEPTANCE`**

---

## 1. Executive Summary

Combined Day 44–45 contributions across backend/persistence/APIs (DJ's scope executed temporarily by Shreyash due to DJ's usage limits — verified cleanly as an authorized workload adjustment rather than an ownership or isolation defect), cybersecurity detection/mapping/grouping semantics (Pranjal), and operator UI/realtime polling/auth shell (Shreyash) have been centrally reviewed, reconciled, and verified across PostgreSQL, Redis, Qdrant, Kafka, FastAPI, Next.js, and live Microsoft Edge Chromium `158.0.4370.61`.

During integration, we identified and safely reconciled **3 cross-stack code/test mismatches** without altering Day 43 accepted wire contracts or silently deciding pending project-owner policies:
1. **Reconciled duplicate DetectionResult-to-Alert logic (`PR-06` / §4.3):** Refactored [service.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/alerts/service.py) (`AlertService.build_candidate`) to delegate validation, host-conflict tracking, ML `model_id` / rule `rule_id` separation, secret/path scrubbing (`source_path` basename normalization), and canonical delimiter-free `dedup_hash` calculation directly to Pranjal's authoritative [mapper.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/alerts/mapper.py) (`detection_result_to_alert_candidate`), removing redundant sanitization helpers (`+54/-181` lines).
2. **Reconciled Incident grouping window & severity helpers:** Updated [repository.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/incidents/repository.py) (`group_alert_into_incident`) to reuse [grouping.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/incidents/grouping.py) (`aggregate_incident_severity`) and enforce the identical `FIXED_FIRST_SEEN` total cluster span guard `(max(last_seen, alert_ts) - min(first_seen, alert_first_seen)) <= window_seconds`.
3. **Reconciled Frontend/Backend `AlertQueryParams` mismatch & live fail-closed posture guard:** Removed unbacked `source_ip` / `destination_ip` filters from frontend [index.ts](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/frontend/src/types/index.ts#L849-L872) (`AlertQueryParams`) and [api.ts](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/frontend/src/lib/api.ts#L4222-L4256) (`buildAlertsQueryString`) where backend `extra="forbid"` would have emitted HTTP `422`, and updated pre-merge assertion [test_day45_incident_rule_family_and_security.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/tests/test_day45_incident_rule_family_and_security.py#L551-L580) to assert mounted `/api/v1/alerts`, `/api/v1/incidents`, and `/api/v1/stats/pipeline` fail closed with HTTP `401` while `/api/v1/auth`, `/ws`, and `PATCH /api/v1/incidents` remain unmounted.

All verification gates ran **after final edits** with zero failures and zero skips: **`986/986`** backend pytest tests pass (`3` new cross-stack integration tests against **isolated ephemeral PostgreSQL databases** included), **`42/42` Jest suites (`462/462` tests)** pass, `npx tsc --noEmit` / `npm run lint` / `npm run build` (`17/17` static pages) pass, and live Edge Chromium `158.0.4370.61` E2E checks pass across both the unmodified fail-closed backend and an isolated-DB authenticated full-stack test harness. Day 44–45 is **`CONDITIONALLY_READY_FOR_ACCEPTANCE`**: all implemented Phase 2 Week 7 components verify cleanly, while live production authentication routes (`DJ-02`), `get_token_verifier()` (`DJ-01`), Incident mutation policy (`DJ-03`), and `10` explicit project-owner policy decisions remain pending ratification before Week 7 acceptance sign-off.

---

## 2. Integration Scope

- **In Scope (Phase 2 — Week 7, Days 44–45):**
  - Migrations `010_create_alerts.sql`, `011_create_incidents.sql`, `012_add_week7_search_and_fts_indexes.sql`, ORM parity, replay & deduplication persistence, GIN `'simple'` FTS indexing.
  - Pure `DetectionResult -> Alert` mapping (`app/alerts/mapper.py`), deterministic Incident grouping & severity aggregation (`app/incidents/grouping.py`), and database-backed `AlertService` / `IncidentService`.
  - Fail-closed RBAC dependency interfaces (`app/auth/rbac.py`), Redis rate limiting (`app/core/rate_limit.py`), redacted structured audit logging (`app/audit/logger.py`), and REST endpoints (`/api/v1/events*`, `/api/v1/alerts*`, `/api/v1/incidents*`, `/api/v1/stats/pipeline`).
  - Frontend Alerts dashboard/detail/status controls, Incidents read-only queue/detail, Event Explorer search, Pipeline Stats panel, Login/AuthContext shell, role-aware navigation, and REST `?since=` polling hook (`use-realtime-alerts.ts`).
  - Cross-stack E2E verification (`Scenarios A–G`) using **isolated ephemeral PostgreSQL databases**.
- **Explicitly Preserved Out of Scope:** Phase 3 agentic triage/SOAR (`llm_triage_summary=None`, `llm_recommended_actions=[]`), Elasticsearch/OpenSearch, OpenAI integration, WebSockets (`/ws`), unapproved edits to `ChangeLog.md` / `Decisions.md` / `Flow.md` / `rules_sigma/*.yml` / developer daily plans, and silent ratification of unresolved policy decisions.

---

## 3. Repository & Git Preflight

- **Repository Root:** `C:/Users/ASUS Vivobook/Desktop/AutoSoc`
- **Current Branch & HEAD:** `integration/day44-45` @ `6b71e3d` (`origin/integration/day44-45` remains at `ae71479`, ahead by `4` integration merge/feature commits; **no pushes, commits, resets, or `develop`/`main` merges performed**).
- **Pre-Reconciliation Working Tree:** Clean (`0` modified files, `0` untracked files, `0` merge conflicts).
- **Cumulative Merged Scope (`ae71479..6b71e3d`):**
  - `872261f` (`origin/feature/pranjal/day44-45`, merged at `e308ca6`): `8` disjoint files (`backend/app/alerts/__init__.py`, `backend/app/alerts/mapper.py`, `backend/app/incidents/__init__.py`, `backend/app/incidents/grouping.py`, `backend/tests/test_day44_detection_to_alert_security.py`, `backend/tests/test_day45_incident_rule_family_and_security.py`, `docs/security/weekly-plans/Week7_Pranjal_Daily_Plan.md`, `docs/security/integration/day44_45_pranjal_implementation_report.md`).
  - `f82309c` (`origin/feature/shreyash/day44-45`, merged at `6b71e3d`): `62` disjoint files containing DJ's backend/migrations/tests (`38` files changed + test/plan updates) and Shreyash's frontend (`24` files changed + `Week7_Shreyash_Daily_Plan.md` + `Week7_DJ_Daily_Plan.md`).
- **Protected Assets Untouched:** `ChangeLog.md`, `Decisions.md`, `Flow.md`, `backend/app/detection/rules_sigma/*.yml`, `Week7_*_Daily_Plan.md` (zero local edits post-`6b71e3d`).

---

## 4. Actual Branch & Commit Information

| Ref | Commit Hash | Summary | Relation to `ae71479` |
|---|---|---|---|
| `develop` / `origin/develop` / `origin/integration/day44-45` | `ae71479` | `merge: integrate Day 43 feature branches` | Baseline (0 ahead) |
| `feature/pranjal/day44-45` / `origin/feature/pranjal/day44-45` | `872261f` | `feat: implement Day 44-45 Pranjal tasks` | Clean descendant of `ae71479` (`8` files) |
| Merged Pranjal commit | `e308ca6` | `merge: Pranjal Day 44-45` | Ancestor on `integration/day44-45` |
| `origin/feature/shreyash/day44-45` | `f82309c` | `feat: implement Day 44-45 Shreyash tasks` (includes DJ scope) | Clean descendant of `ae71479` (`62` files) |
| **`integration/day44-45` (`HEAD`)** | **`6b71e3d`** | `merge: Shreyash Day 44-45` | Combined clean merge of `e308ca6` + `f82309c` (`70` files total) |

---

## 5. Files Inspected and Files Modified During Integration

### Modified / Created Uncommitted Central Integration Files (`6` total; recoverable in working tree)
1. [backend/app/alerts/service.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/alerts/service.py) — Replaced duplicate extraction/validation/sanitization/dedup code in `AlertService.build_candidate` with delegation to `detection_result_to_alert_candidate`; removed redundant `_sanitize_evidence_list`; preserved `host_conflict_detected`/`host_mismatch`, `source_path` basename, `logsource`, and `level` inside `alert_metadata`, and populated ML `model_id` / `rule_id=None` cleanly (`+54/-181` lines).
2. [backend/app/incidents/repository.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/incidents/repository.py) — Reused `aggregate_incident_severity` from `app.incidents.grouping` and aligned `FIXED_FIRST_SEEN` candidate selection with `grouping.py`'s full-span check `(max(inc_last, alert_ts) - min(inc_first, alert_first_dt)) <= float(window_seconds)` plus SQLite naive-timestamp normalization (`+38/-10` lines).
3. [backend/tests/test_day45_incident_rule_family_and_security.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/tests/test_day45_incident_rule_family_and_security.py) — Updated pre-merge route-absence assertion (`line 554`) to verify mounted routes (`/api/v1/alerts*`, `/api/v1/incidents*`, `/api/v1/stats/pipeline`) fail closed with HTTP `401` under forged/missing auth headers while `/api/v1/auth`, `/ws`, and `PATCH /api/v1/incidents` remain unmounted (`+29/-3` lines).
4. [backend/tests/test_day44_45_central_integration.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/tests/test_day44_45_central_integration.py) — **New** cross-stack test suite verifying isolated ephemeral PG fresh + Phase 2 upgrade migrations (`001`–`012`), `AlertService` vs `mapper.py` parity (Sigma, ML, host conflict, invalid input rejection), and full Scenarios A–F through live ingestion/Sigma/Alert/Incident/REST/RBAC/audit.
5. [frontend/src/types/index.ts](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/frontend/src/types/index.ts#L849-L872) — Removed unbacked `source_ip` and `destination_ip` fields from `AlertQueryParams` to align 1:1 with backend [backend/app/alerts/schemas.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/alerts/schemas.py#L340-L364) (`extra="forbid"`).
6. [frontend/src/lib/api.ts](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/frontend/src/lib/api.ts#L4222-L4256) — Removed `source_ip` and `destination_ip` serialization from `buildAlertsQueryString` preventing HTTP `422` errors against `GET /api/v1/alerts`.
7. [docs/security/integration/day44-45_integration_report.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/integration/day44-45_integration_report.md) — This integration verification report.

*(Key additional inspected repository artifacts: [main.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/main.py), [router.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/api/v1/router.py), [alerts.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/api/v1/endpoints/alerts.py), [incidents.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/api/v1/endpoints/incidents.py), [events.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/api/v1/endpoints/events.py), [stats.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/api/v1/endpoints/stats.py), [rbac.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/auth/rbac.py), [rate_limit.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/core/rate_limit.py), [logger.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/audit/logger.py), [exceptions.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/core/exceptions.py), [redis_client.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/services/redis_client.py), [session.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/db/session.py), [alerts/repository.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/alerts/repository.py), [alerts/models.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/alerts/models.py), [incidents/models.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/incidents/models.py), [events/query_contract.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/events/query_contract.py), [events/repository.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/events/repository.py), [alerts-dashboard.tsx](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/frontend/src/features/alerts/alerts-dashboard.tsx), [alert-status-controls.tsx](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/frontend/src/features/alerts/alert-status-controls.tsx), [incidents-dashboard.tsx](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/frontend/src/features/incidents/incidents-dashboard.tsx), [incident-status-controls.tsx](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/frontend/src/features/incidents/incident-status-controls.tsx), [normalized-event-explorer.tsx](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/frontend/src/features/events/normalized-event-explorer.tsx), [pipeline-stats-panel.tsx](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/frontend/src/features/system/pipeline-stats-panel.tsx), [auth-context.tsx](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/frontend/src/features/auth/auth-context.tsx), [use-realtime-alerts.ts](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/frontend/src/hooks/use-realtime-alerts.ts), [010_create_alerts.sql](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/db/migrations/010_create_alerts.sql), [011_create_incidents.sql](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/db/migrations/011_create_incidents.sql), [012_add_week7_search_and_fts_indexes.sql](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/db/migrations/012_add_week7_search_and_fts_indexes.sql).)*

---

## 6. Backend Integration Results

- **Bytecode Compilation (`python -m compileall -q app tests`):** **Exit `0`**.
- **Single-Source-of-Truth Mapping Reconciliation:** `AlertService.build_candidate` produces byte-for-byte identical `dedup_hash`, `dedup_bucket`, `rule_family`, canonical `host`, `rule_id`/`model_id`, `title`, `description`, `severity`, `confidence`, context fields, redacted `evidence`/`matched_indicators`/`explanation`, and `host_conflict_detected` / `host_mismatch` metadata as `detection_result_to_alert_candidate`.
- **Exception Handlers (`backend/main.py` + `app/core/exceptions.py`):** Confirmed `InvalidAlertTransitionError` and `InvalidIncidentTransitionError` both bind to `invalid_detection_transition_handler` -> HTTP `409 Conflict` with sanitized `X-Request-ID`; `AlertPersistenceError` / `IncidentPersistenceError` -> sanitized `500 {"message": "Internal Server Error"}` + DB rollback.
- **Full Backend Regression (`pytest -q -rs --tb=short`):** **`986 passed in 985.91s (0:16:25)`**, `0` failed, `0` skipped.
- **Legacy Test Review (`git diff ae71479..6b71e3d`):** Confirmed changes to `test_phase2_kafka_and_migration_day23.py` (added `010`–`012` SQL files to non-destructive DDL checks), `test_day42_week6_verification.py` (subset check on Week 6 tables + Phase 3 absence guard), `test_day43_week7_contracts.py` (removed `/alerts`, `/incidents`, `/stats/pipeline` from unmounted list while retaining `/auth` & `/ws`), and `day36-week6-readiness.test.tsx` (single `ApiClient.get` empty-page mock for live-fetch AlertsPage) preserve all core assertions cleanly without weakening invariants.

---

## 7. Frontend Integration Results

- **TypeScript (`npx tsc --noEmit`):** **Exit `0`**.
- **ESLint (`npm run lint`):** **Exit `0`** (`0` errors, `0` warnings).
- **Production Next.js Build (`npm run build`):** **Exit `0`** (`Next.js 16.4.6`, compiled cleanly, `17/17` static pages generated including `/`, `/alerts`, `/dashboard`, `/events`, `/incidents`, `/login`).
- **Full Jest Suite (`npm test -- --runInBand --no-cache`):** **`42 passed, 42 total` suites; `462 passed, 462 total` tests (`156.718 s`)**, `0` failed, `0` skipped.
- **Focused Week 7 Contracts & UI (`day43-week7-contracts.test.ts`, `day44-alerts-ui.test.tsx`, `day45-incidents-events-auth.test.tsx`, `day45-realtime-a11y.test.tsx`):** **`4 passed` suites / `30 passed` tests (`35.392 s`)**.
- **Component & API Parity Notes:**
  - `AlertsDashboard` filters (`status`, `severity`, `min_severity`, `host`, `incident_id`, `search`, `start_time`, `end_time`, `sort_by`, `sort_order`, `limit`, `offset`) and `AlertQueryParams` match backend `extra="forbid"` 1:1 after `X-01` reconciliation.
  - `NormalizedEventExplorer` routes queries to `/api/v1/events/normalized` mapping UI command-line input to `?search=` (`day45-incidents-events-auth.test.tsx` asserted behavior), while standalone helper `queryEventsV2Provisional` targets mounted `GET /api/v1/events` (`?command_line=` GIN FTS). Aligning `NormalizedEventExplorer` to `/api/v1/events?command_line=` remains a clean UX follow-up once `/events` auth policy (`DJ-04`) is finalized.

---

## 8. Database Migration Results (`010`–`012`)

Executed cleanly against **two isolated ephemeral PostgreSQL databases** (developer `autosoc_db` never destructively altered, both ephemeral DBs dropped cleanly in `finally:`):
1. **Fresh Database (`001`–`012` sequentially + idempotent repeat of `010`–`012`):**
   - Verified all `12` tables (`raw_event_envelopes`, `normalized_events`, `event_enrichments`, `detections`, `detection_lifecycle_history`, `detection_results`, `alerts`, `alert_detection_links`, `alert_lifecycle_history`, `incidents`, `incident_alerts`, `incident_lifecycle_history`).
   - Verified unique constraints (`uq_alerts_alert_id`, `uq_alerts_dedup_hash`, `uq_adl_detection_result_id`, `uq_alh_alert_prev_status`, `uq_incidents_incident_id`, `uq_incident_alerts_alert_id`, `uq_ilh_incident_prev_status`), FKs (`fk_alerts_latest_detection_result`, `fk_alerts_incident_id`), CHECK constraints (`severity` 1..5 rejecting `9` via live PG `IntegrityError`), and all `4` `'simple'` GIN FTS indexes (`idx_normalized_events_command_line_fts`, `idx_normalized_events_domain_fts`, `idx_alerts_search_fts`, `idx_incidents_search_fts` verified with `enable_seqscan = off` `EXPLAIN` plans in `test_day45_fts_plan_polling_tiebreak_audit_and_corrupt_redis_live_pg`).
2. **Existing Phase 2 Database Upgrade (`001`–`009` -> seed `RawEventEnvelope`/`NormalizedEvent`/`DetectionResultRecord` -> `010`–`012`):**
   - Zero data loss; pre-existing `detection_results` row linked into new `AlertRecord` (`created`), and `ON DELETE RESTRICT` cleanly blocked deleting the referenced `detection_results` row (`IntegrityError`).

---

## 9. Alert Deduplication & Replay Protection Results

- **Formula Preserved:** Exact Day 43 delimiter-free `sha256(detector_id + host + floor(timestamp / 300))`, Redis key `autosoc:dedup:alert:<hash>`, TTL `300s`.
- **PostgreSQL Authoritative Guarantees (`test_day44_45_alerts_incidents_api.py` + `test_day44_45_central_integration.py`):**
  - Replay of identical `detection_id` hits `alert_detection_links` (`UNIQUE(detection_result_id)`), returns `disposition="replayed"`, leaves `detection_count=1` untouched, and repairs missing Redis cache keys after commit.
  - Distinct detections sharing `(detector_id, host, 300s bucket)` coalesce atomically via PostgreSQL `INSERT ... ON CONFLICT (dedup_hash) DO NOTHING` + `FOR UPDATE`, incrementing `detection_count`, expanding `[first_seen, last_seen]`, and computing `max(severity)` / `max(confidence)`.
  - Detections across different hosts, different detectors, or adjacent 300s buckets (`14:04:00Z` vs `14:05:00Z`) never collide.
  - Concurrent `asyncio.gather` bursts (`4` distinct + `1` replay) with **simulated broken Redis** (`ConnectionError`/`TimeoutError`) and **corrupt Redis values** (`"not-a-valid-uuid-junk"`) produce exactly `1` PostgreSQL Alert with `detection_count == 4` and zero duplicate rows.
  - Sentinel hosts (`"unknown"`, `""`, `"-"` etc.) are rejected cleanly (`skipped_invalid_input`), never collapsing into a global `"unknown"` bucket; below-threshold detections (`severity=1` under `min_severity_to_alert=2`) return `skipped_below_severity` while upstream `DetectionResult` stays persisted.

---

## 10. Incident Grouping & Lifecycle Results

- **Correlation Criteria Verified (`incidents/repository.py` reconciled with `incidents/grouping.py`):**
  - Groups active (`new` | `investigating`) Incidents matching `(normalized_host, canonical_rule_family, 900s)`.
  - Preserves distinct rule families on the same host (verified 40 Sigma YAML rules -> `16` deterministic semantic families; UUID prefixes never conflated).
  - Enforces inclusive `+900s` boundary (`10:00:00Z` + `10:15:00Z` -> `grouped`; `+901s` `10:15:01Z` -> `created` new Incident) AND out-of-order total cluster span `max(last_seen, alert_ts) - min(first_seen, alert_first) <= 900s` under `FIXED_FIRST_SEEN`.
  - Enforces monotonic `aggregate_incident_severity` (`max(existing, incoming)`) and `pg_advisory_xact_lock` serialization across concurrent multi-worker grouping.
  - Preserves Phase 2 inert AI fields (`llm_triage_summary=None`, `llm_recommended_actions=[]`).
  - Terminal/frozen protection verified: `contained`, `closed`, and `false_positive` incidents never re-open or accept late alert merges.
  - `IncidentService.update_status` + `incident_lifecycle_history` verified at DB/service layer (`new -> investigating -> contained -> closed` + invalid transition `new -> closed` `InvalidIncidentTransitionError`); REST mutation remains intentionally unmounted (`DJ-03`).

---

## 11. Authentication, Authorization & API Security Results

- **Default Runtime Fail-Closed Posture (`app/auth/rbac.py`):** `get_token_verifier()` returns `None` by default; requests lacking a valid verifier (even with forged `Authorization: Bearer ...` or `X-Role: admin` headers) fail closed with **HTTP `401`** across all `6` Week 7 protected routes (`GET /api/v1/alerts`, `GET /api/v1/alerts/{id}`, `PATCH /api/v1/alerts/{id}/status`, `GET /api/v1/incidents`, `GET /api/v1/incidents/{id}`, `GET /api/v1/stats/pipeline`).
- **RBAC Enforcement (verified with test `TokenVerifierProtocol` override):** `read_only` receives `200` on GET routes and **`403 Forbidden`** on `PATCH /api/v1/alerts/{id}/status`; `analyst` receives **`200`** with `status_updated_by` populated from verified `principal.username`.
- **Rate Limiting (`app/core/rate_limit.py`):** Exceeded limit returns **HTTP `429`** with integer `Retry-After` header; Redis outage fails open cleanly without crashing handlers.
- **Audit Logging (`app/audit/logger.py`):** Emits structured JSON records (`authz.deny`, `data.update` / `alert_status_transition`) with correlation IDs and verified secret redaction (`Bearer AuditLeakToken77` redacted cleanly); PostgreSQL `audit_logs` table persistence remains deferred (`DJ-02`).
- **Day 27 Compatibility (`DJ-04`):** `/api/v1/events/ingest`, `/ingested`, `/normalized`, `/normalized/{id}`, `/enrichments`, `/threat-intelligence/providers`, plus Week 7 `/api/v1/events` & `/api/v1/events/{id}`, remain unauthenticated (`200`/`201`) pending Day 46 rollout decision.

---

## 12. REST API Contract Verification

| Endpoint | Methods Mounted | Auth Posture (Default Runtime) | Verified Query / Wire Alignment |
|---|---|---|---|
| `/api/v1/events/ingest` | `POST` (`201`) | Unauthenticated (Day 27) | `IngestionEnvelope` -> normalizes, enriches, runs optional `DetectionHook`. |
| `/api/v1/events/normalized` & `/{id}` | `GET` (`200`) | Unauthenticated (Day 27) | Backward-compatible Day 27 contract + `plainto_tsquery` PG FTS inside `search`. |
| `/api/v1/events` & `/{id}` | `GET` (`200`) | Unauthenticated | Supports `source` alias, dedicated GIN FTS `command_line`, `domain`, unknown-key `422`. |
| `/api/v1/alerts` | `GET` (`200`) | **Fail-closed `401`** (`READ_ACCESS_ROLES`) | Aligned 1:1 with FE `AlertQueryParams` after removing FE `source_ip`/`destination_ip` (`X-01`). |
| `/api/v1/alerts/{alert_id}` | `GET` (`200`) | **Fail-closed `401`** (`READ_ACCESS_ROLES`) | Returns `AlertDetailResponse` (`linked_events`, `lifecycle_history`, `evidence_summary`). |
| `/api/v1/alerts/{alert_id}/status` | `PATCH` (`200`/`409`) | **Fail-closed `401`**, `403` for `read_only` | Validates `AlertStatusUpdateRequest` (`extra="forbid"`), OCC `expected_previous_status` -> `409`. |
| `/api/v1/incidents` & `/{incident_id}` | `GET` (`200`) | **Fail-closed `401`** (`READ_ACCESS_ROLES`) | Read-only queue & `IncidentDetailResponse` (`alerts`, `linked_events`, `llm_*` inert). |
| `PATCH /api/v1/incidents/{id}/status` | **Not mounted (`405`/`404`)** | N/A | Reconciled with FE read-only notice (`SH-03`) until `DJ-03` is approved. |
| `/api/v1/stats/pipeline` | `GET` (`200`) | **Fail-closed `401`** (`READ_ACCESS_ROLES`) | Live SQL aggregate counts (`raw`, `normalized`, `failed`, `detections`, `alerts`, `incidents`). |
| `/api/v1/auth/*`, `/ws/*` | **Not mounted (`404`)** | N/A | Confirmed absent; FE `/login` renders honest unmounted `404` guidance. |

---

## 13. Realtime Polling Verification (`GET /api/v1/alerts?since=`)

Verified in [alerts/repository.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/alerts/repository.py), [use-realtime-alerts.ts](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/frontend/src/hooks/use-realtime-alerts.ts), Jest `day45-realtime-a11y.test.tsx`, `test_day44_45_alerts_incidents_api.py`, and Edge Chromium E2E:
- **Cursor Semantics & Tie-Breaking:** Queries `updated_at >= since` sorted deterministically by `(updated_at ASC, alert_id ASC)` so identical-second updates never skip records.
- **Overlap & Deduplication:** Frontend backs cursor by `CURSOR_OVERLAP_WINDOW_MS = 2_000`, drains up to `MAX_DRAIN_PAGES = 5` (`500` items), merges updates into `Map<alert_id, AlertResponse>`, and triggers `onAlertsUpdated` only on real state changes.
- **Resilience:** Aborts in-flight requests via `AbortController` on filter change/unmount, pauses on `document.visibilityState === "hidden"`, applies exponential retry backoff (`base * 2^n`, capped `60s`, honoring `429 Retry-After`), halts retries cleanly on `401`/`403`/`404` (`unauthorized`/`unavailable`), and preserves REST polling without WebSockets.

---

## 14. Live End-to-End Scenario Results (`Scenarios A–G`)

- **Scenario A (Benign Synthetic Event):** Sysmon `explorer.exe` XML ingested via `POST /api/v1/events/ingest` with isolated `SIGMA_DETECTION_ENABLED=True` runtime hook -> `normalization_status="normalized"` -> `0` detections -> `0` alerts -> `0` incidents; `GET /api/v1/stats/pipeline` returned exact `{raw=1, norm=1, det=0, alerts=0, inc=0}`.
- **Scenario B (Malicious Synthetic Event):** Sysmon PowerShell `-EncodedCommand ZQBjAGgAbwA= --password CentralSecret99` ingested via live pipeline -> matched Sigma rule `6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001` -> persisted scrubbed Alert (`sigma:windows.process_creation`) & Incident (`status="new"`, `llm_triage_summary=None`, `llm_recommended_actions=[]`) -> retrieved cleanly via `GET /api/v1/events?command_line=EncodedCommand`, `/alerts`, `/incidents/{id}` with zero secret leakage.
- **Scenario C (Replay Idempotency):** Re-processed identical `DetectionResultRecord` after deleting Redis dedup key -> `disposition="replayed"`, `detection_count` preserved, Redis cache repaired automatically.
- **Scenario D (Bucket Dedup & Boundary):** Same `(detector_id, host)` inside `300s` bucket (`+120s`) with `redis_cache=None` -> `disposition="deduplicated"`, `detection_count=2`, `severity=max(4,5)=5`; next bucket (`14:05:00Z`) -> distinct second Alert created (`alert_count=2` on Incident).
- **Scenario E (Incident Grouping & Span):** Out-of-order alert (`13:49:59Z`) creating total span `901s > 900s` against `[14:01:00Z, 14:05:00Z]` split into a separate Incident cleanly; cross-family (`zeek.dns`), cross-host, and terminal (`contained`/`closed`) non-reopen checks all passed.
- **Scenario F (Authorization & Audit):** Unauthenticated -> `401`; `read_only` PATCH -> `403` (`authz.deny` audit logged); `analyst` PATCH -> `200` (`alert_status_transition` audit logged); stale OCC `expected_previous_status="open"` -> `409`; `AuditLeakToken77` absent from audit logs; Day 27 `/events/normalized` returned `200`.
- **Scenario G (Live Browser UI Flow):** Executed in Microsoft Edge Chromium `158.0.4370.61` across BOTH Phase 1 (unmodified default backend -> fail-closed `401` on `/alerts`/`/incidents`/`/stats/pipeline`, `404` on `/login`, `200` on `/events` & `/health`, keyboard Tab focus rings, `0px` overflow desktop/mobile) and Phase 2 (isolated ephemeral PG + test-verifier harness -> live `/login`, `/dashboard` live stats & polling, `/alerts` list/detail/`PATCH /status`, related `/incidents` deep-link read-only notice, hard reload clearing in-memory token `SH-04`, `/events`, `0` console exceptions).

---

## 15. Regression & Security Results

- **Sigma Catalog & Rules (`test_sigma_catalog_40_rules_families_determinism_experimental_default_and_benign_replay`):** `40/40` YAML rules load with `0` loader issues; all `4` Day 28 deterministic rules map cleanly (`det-auth`, `det-dns`, `det-net`); `Settings(_env_file=None).SIGMA_DETECTION_ENABLED` verified `False`; `DEFAULT_SIGMA_MAX_RULES == 64` ceiling enforced (65th synthetic rule rejected); multi-source benign replay produces `0` detections/alerts/incidents.
- **Day 27 & Day 43 Contract Backwards Compatibility:** **`105/105`** passed across `test_day43_week7_contracts.py`, `test_day27_query_semantics.py`, `test_phase2_event_retrieval_day27.py`, and `test_phase2_kafka_and_migration_day23.py`.
- **SQL Injection / XSS / Secret Scrubbing:** Parameterized SQLAlchemy + `escape_like_pattern` + `'simple'` `plainto_tsquery` handles SQLi/wildcard payloads safely; `raw_payload` rejected in evidence; internal server/rule paths stripped to basename in `rule_metadata.source_path`.

---

## 16. Infrastructure Health

| Dependency | Container (`docker compose ps`) | `backend/verify.py` Result | Observed Latency |
|---|---|---|---|
| PostgreSQL 15 (`autosoc_postgres`) | Up, healthy (`5432`) | `True` `[postgres] OK` | `282.96ms` |
| Redis 7 (`autosoc_redis`) | Up, healthy (`6379`) | `True` `[redis] OK` | `3.38ms` |
| Qdrant (`autosoc_qdrant`) | Up, healthy (`6333-6334`) | `True` `[qdrant] OK` | `26.2ms` |
| Kafka + ZooKeeper (`autosoc_kafka`, `autosoc_zookeeper`) | Up, healthy (`9092`, `2181`) | `True` `[kafka] OK` | `6.46ms` |

*(Developer DB `autosoc_db` contains the `12` Phase 2 + Week 7 tables cleanly; zero orphaned ephemeral test DBs exist.)*

---

## 17. Test Execution Summary (Post-Final-Edit Observed Runs)

| Check / Suite | Exact Command | Result | Passed | Failed | Skipped | Notes |
|---|---|---|---|---|---|---|
| **Infra Check** | `cd backend; .\.venv\Scripts\python.exe verify.py` | **Exit `0`** | `4/4` services | `0` | `0` | PG, Redis, Qdrant, Kafka healthy |
| **Python Compile** | `cd backend; .\.venv\Scripts\python.exe -m compileall -q app tests` | **Exit `0`** | — | `0` | `0` | Clean bytecode compilation |
| **Day 44–45 Focus + Central Integration** | `cd backend; .\.venv\Scripts\python.exe -m pytest tests/test_day44_45_alerts_incidents_api.py tests/test_day44_detection_to_alert_security.py tests/test_day45_incident_rule_family_and_security.py tests/test_day44_45_central_integration.py -q --tb=short -rs` | **PASS (`72.56s`)** | **`21`** | `0` | `0` | Includes isolated PG `001`–`012` fresh/upgrade & Scenarios A–F |
| **Day 23/27/43 Compatibility** | `cd backend; .\.venv\Scripts\python.exe -m pytest tests/test_day43_week7_contracts.py tests/test_day27_query_semantics.py tests/test_phase2_event_retrieval_day27.py tests/test_phase2_kafka_and_migration_day23.py -q --tb=short -rs` | **PASS (`15.33s`)** | **`105`** | `0` | `0` | Migration SQL, Day 27 explorer, Day 43 contracts |
| **Full Backend Regression** | `cd backend; .\.venv\Scripts\python.exe -m pytest -q -rs --tb=short` | **PASS (`985.91s`)** | **`986`** | `0` | `0` | Entire backend suite post-final edits |
| **Frontend TypeScript** | `cd frontend; npx tsc --noEmit` | **Exit `0`** | — | `0` | `0` | Strict TS typecheck |
| **Frontend ESLint** | `cd frontend; npm run lint` | **Exit `0`** | — | `0` | `0` | Clean lint |
| **Frontend Focus Jest (`day43`–`day45`)** | `cd frontend; npm test -- --runInBand --no-cache __tests__/day43-week7-contracts.test.ts __tests__/day44-alerts-ui.test.tsx __tests__/day45-incidents-events-auth.test.tsx __tests__/day45-realtime-a11y.test.tsx` | **PASS (`35.392s`)** | **`4` suites / `30` tests** | `0` | `0` | Contracts, Alerts UI, Incidents/Events/Auth, Polling/A11y |
| **Frontend Full Jest Suite** | `cd frontend; npm test -- --runInBand --no-cache` | **PASS (`156.718s`)** | **`42` suites / `462` tests** | `0` | `0` | All frontend suites post-final edits |
| **Frontend Production Build** | `cd frontend; npm run build` | **Exit `0`** | `17/17` static pages | `0` | `0` | Next.js `16.4.6` Turbopack build |
| **Google Chrome CDP (`browser` subagent)** | `mcp_chrome_devtools_list_pages` via `browser` subagent against `localhost:3000` | **`BLOCKED_BY_ENVIRONMENT`** | — | — | — | `ENOENT ... Chrome\User Data\DevToolsActivePort` (`SH-01`) |
| **Edge Chromium CDP Phase 1 (Default Backend)** | `node ...\scratch\edge_cdp_e2e.mjs --mode=phase1` against `localhost:3000` + unmodified `uvicorn main:app` | **PASS (`32s`)** | `5/5` routes | `0` | `0` | Real `401`/`404`/`200`, 6 Tab focus rings, `0px` overflow |
| **Edge Chromium CDP Phase 2 (Isolated E2E Harness)** | `python ...\scratch\run_phase2_live_server.py` (isolated PG + test auth harness + `msedge.exe 158.0.4370.61`) | **PASS (`33s`)** | `6/6` E2E flows | `0` | `0` | Real login, stats/poll, `PATCH /status`, incident read-only, hard-reload token clear (`0` console exceptions) |

---

## 18. Browser & Environment Verification

- **Google Chrome DevTools (`chrome_devtools` MCP):** Unavailable (`ENOENT` on `C:\Users\ASUS Vivobook\AppData\Local\Google\Chrome\User Data\DevToolsActivePort`). Reported strictly under `SH-01` (`BLOCKED_BY_ENVIRONMENT`); Chrome-only verification is not claimed.
- **Microsoft Edge Chromium (`158.0.4370.61`) CDP Verification:** Executed cleanly against built Next.js (`127.0.0.1:3000`) and live FastAPI (`127.0.0.1:8000`) in both Phase 1 (unmodified default backend) and Phase 2 (isolated ephemeral PG + test-only verifier/auth routes):
  - **Desktop (`1280x800`) & Mobile (`390x844`) Responsive:** `scrollWidth === clientWidth` (`0px` horizontal overflow) across `/dashboard`, `/login`, `/alerts`, `/incidents`, `/events`.
  - **Keyboard Accessibility:** Real CDP `Tab` traversal across `/alerts` focused Skip link -> Brand -> Sidebar links cleanly with visible computed focus rings (`hasFocusRing: true`).

---

## 19. Mandatory Limitation-to-Test Traceability Matrix

| ID | Developer / Source | Exact Limitation | Affected Component | Integration Action | Verification Method | Actual Result | Final Classification | Remaining Action / Dependency |
|---|---|---|---|---|---|---|---|---|
| **DJ-01** | DJ / `rbac.py` | `get_token_verifier()` returns `None` by default; protected endpoints fail closed with `401`. | `backend/app/auth/rbac.py`, `/alerts*`, `/incidents*`, `/stats/pipeline` | Preserved fail-closed `401` (never bypassed or hardcoded fake secret); verified RBAC via test `TokenVerifierProtocol`. | `test_day44_45_alerts_incidents_api.py`, `test_day45_incident_...`, `test_day44_45_central_integration.py`, Edge Phase 1 & 2 | Unauth/forged headers return `401`; valid test verifier returns `200`/`403` cleanly (`986/986`). | **`PENDING_USER_DECISION`** | Ratify Decision #6 (auth provider/JWT verification) & implement production `TokenVerifierProtocol`. |
| **DJ-02** | DJ / `auth/` & `router.py` | `/api/v1/auth/*` endpoints and `users` / `audit_logs` DDL not mounted. | `backend/app/auth/`, `api/v1/router.py`, migrations | Verified HTTP `404` on `/auth/*`, audit log structured JSON redaction, & FE `/login` unmounted message; tested minimal `/login`/`/me`/`/logout` contract in Phase 2 harness. | Edge Phase 1 (`404` check), Edge Phase 2 (`POST /auth/login` -> `/dashboard`), `test_day44_45_central_integration` audit test | `404` handled honestly without fake tokens; Phase 2 login + audit redaction passed cleanly. | **`PENDING_IMPLEMENTATION`** | Depends on Decision #6 approval; mount `/api/v1/auth/*` & `013` DDL in Day 46–47. |
| **DJ-03** | DJ / `incidents.py` | Incident status mutation REST endpoint (`PATCH /api/v1/incidents/{id}/status`) not exposed. | `backend/app/api/v1/endpoints/incidents.py`, `incidents/service.py` | Confirmed DB/FSM service works cleanly; confirmed zero `PATCH` route mounted; kept FE read-only (`SH-03`). | `test_day45_incident_rule_family_and_security.py`, `test_day44_45_alerts_incidents_api.py` (service FSM), Edge Phase 2 | Zero `PATCH` route mounted; service FSM & DB history pass cleanly. | **`PENDING_USER_DECISION`** | Approve Decision #8 (`PATCH /incidents/{id}/status` scope & RBAC) before mounting route. |
| **DJ-04** | DJ / `events.py` | Day 27 event endpoints (`/events/ingest`, `/ingested`, `/normalized*`, `/events*`) remain unauthenticated. | `backend/app/api/v1/endpoints/events.py` | Verified backward compatibility across Day 27 & Week 7 `/events` search routes; inventoried scope for Decision #7. | `test_day27_query_semantics.py`, `test_phase2_event_retrieval_day27.py`, `test_day44_45_central_integration.py` | `105/105` compat tests + live FTS/ingest pass cleanly (`200`/`201`). | **`PENDING_USER_DECISION`** | Approve Decision #7 migration path (staged vs Day 46 auth gate on `/events*`). |
| **PR-01** | Pranjal / `mapper.py` | Minimum alert severity floor (`DEFAULT_MIN_SEVERITY_TO_ALERT = 2` vs `1`). | `app/alerts/service.py`, `app/alerts/mapper.py` | Preserved configurable `min_severity_to_alert`; demonstrated `severity=1` suppression vs creation when floor=`1` while retaining `DetectionResult`. | `test_severity_semantics_ordering_and_eligibility_threshold_policy`, `test_day45_alert_dedup_...` | Severity `1..5` verified cleanly; `0` catalog rules dropped at `>=2`. | **`PENDING_USER_DECISION`** | Project owner ratifies Decision #1 (`>= 2` vs `>= 1`). |
| **PR-02** | Pranjal / `mapper.py` | Conflicting host values (`NormalizedEvent.host` vs `source_event_ref.host`) and sentinel host rejection. | `app/alerts/mapper.py`, `app/alerts/service.py` | Preserved Day 43 `NormalizedEvent.host` precedence; reconciled `AlertService` via `mapper.py` so `host_conflict_detected` + `host_mismatch` persist visibly in PG `alerts.metadata`. | `test_host_validation_precedence_sentinels_and_conflicts`, `test_central_mapper_and_alert_service_single_source_of_truth` | Conflicts flagged & persisted cleanly; sentinels rejected (`skipped_invalid_input`). | **`PENDING_USER_DECISION`** | Owner ratifies Decision #2 (flag-and-preserve Day 43 precedence vs strict reject / quarantine). |
| **PR-03** | Pranjal / `010_create_alerts.sql` | PostgreSQL uniqueness constraints required for replay (`uq_adl_detection_result_id`) and dedup (`uq_alerts_dedup_hash`). | `backend/app/db/migrations/010_create_alerts.sql`, `app/alerts/repository.py` | Verified both constraints in `010`, ORM parity, isolated fresh & Phase 2 upgrade DBs, and concurrent PG upsert without Redis. | `test_central_isolated_db_fresh_and_phase2_upgrade_migrations_001_to_012`, `test_day45_concurrent_dedup_and_redis_outage_fallback_live_pg` | Concurrent `4+1` burst with broken Redis creates `1` Alert, `detection_count=4`, `0` duplicates. | **`RESOLVED`** | Optional ratification of constraint retention under Decision #5. |
| **PR-04** | Pranjal / `grouping.py` | Fixed-first-seen vs sliding-last-seen 900s incident grouping anchor. | `app/incidents/grouping.py`, `app/incidents/repository.py` | Reconciled `repository.py` with `grouping.py`'s full-span `FIXED_FIRST_SEEN` check while keeping explicit `SLIDING_LAST_SEEN` enum option. | `test_incident_grouping_criteria_window_boundaries_and_anchors`, `test_day45_incident_grouping...`, Scenario E | `0s/600s/1000s` anchor divergence & `901s` OOO span split pass cleanly. | **`PENDING_USER_DECISION`** | Owner ratifies Decision #3 (`FIXED_FIRST_SEEN` vs `SLIDING_LAST_SEEN`). |
| **PR-05** | Pranjal / `grouping.py` | Severity aggregation semantics (`max` monotonic + terminal incident isolation). | `app/incidents/grouping.py`, `app/incidents/repository.py` | Reconciled `repository.py` to call canonical `aggregate_incident_severity()`; verified terminal `contained`/`closed`/`false_positive` non-merge. | `test_incident_severity_aggregation_out_of_order_and_concurrent_grouping`, `test_day45_incident_grouping...`, Scenario E | Out-of-order lower severity never downgrades higher incident severity; closed incidents stay frozen. | **`PENDING_USER_DECISION`** | Owner ratifies Decision #4 (`max` monotonic vs alternatives). |
| **PR-06** | Pranjal / `service.py` | Duplicate pure/in-memory mapping & grouping logic vs DB-backed services. | `app/alerts/service.py`, `app/alerts/mapper.py`, `app/incidents/repository.py` | Delegated `AlertService.build_candidate` -> `detection_result_to_alert_candidate` & `incidents/repository.py` -> `aggregate_incident_severity` + full-span check; removed duplicate helpers. | `test_central_mapper_and_alert_service_single_source_of_truth`, full pytest `986/986` | `AlertService` & `mapper.py` produce identical output including ML `model_id` & host conflict metadata. | **`RESOLVED`** | None — single authoritative runtime path established. |
| **PR-07** | Pranjal / Telemetry | Zeek `notice` unmapped in Sigma field map. | `app/detection/sigma_pipeline.py` | Verified normalizer handles safely (`0` false alerts) and Sigma loader rejects `service: notice` cleanly. | `test_retained_telemetry_gaps_and_40_rule_pagination_boundary` | Explicit `SigmaUnsupportedRuleError`; safe normalization confirmed. | **`VERIFIED_ACCEPTED_LIMITATION`** | Post-Week 7 telemetry backlog if `notice` prioritized. |
| **PR-08** | Pranjal / Telemetry | Stateful Zeek `conn` (`conn_state`, `history`, bytes, duration) unmapped. | `AUTOSOC_SIGMA_FIELD_MAP` | Verified intentional exclusion per Phase 2 boundary; flow 5-tuple & rule `5006` still operational. | `test_retained_telemetry_gaps_and_40_rule_pagination_boundary` | Confirmed missing stateful keys excluded cleanly. | **`VERIFIED_ACCEPTED_LIMITATION`** | Post-Phase 2 behavioral/volumetric scope. |
| **PR-09** | Pranjal / Telemetry | Linux `su` service mapping unsupported (`sshd`/`sudo` supported). | `app/detection/sigma_pipeline.py` | Verified `service: su` raises `SigmaUnsupportedRuleError` while `sshd`/`sudo` evaluate normally. | `test_retained_telemetry_gaps_and_40_rule_pagination_boundary` | Confirmed clean error without affecting `sshd`/`sudo`. | **`VERIFIED_ACCEPTED_LIMITATION`** | Future syslog rule-batch backlog. |
| **PR-10** | Pranjal / Telemetry | Sysmon Event ID 8 thread-address fields (`StartAddress`, `StartModule`, `StartFunction`) unmapped. | `AUTOSOC_SIGMA_FIELD_MAP` | Verified EventID 8 rule `4001` works on `SourceImage`/`TargetImage`; thread fields retained gap. | `test_retained_telemetry_gaps_and_40_rule_pagination_boundary` | Rule `4001` functional; deep thread-address fields excluded. | **`VERIFIED_ACCEPTED_LIMITATION`** | Future Sysmon parser extension if prioritized. |
| **PR-11** | Pranjal / Telemetry | DNS response-size metrics absent from `DnsFeatures`. | `app/events/schemas.py` (`DnsFeatures`) | Verified `DnsFeatures` models only lexical/entropy metrics; large-answer DNS exfil out of Phase 2 scope. | `test_retained_telemetry_gaps_and_40_rule_pagination_boundary` | Verified cleanly in test suite. | **`VERIFIED_ACCEPTED_LIMITATION`** | Future Phase 3 DNS payload telemetry batch. |
| **SH-01** | Shreyash / Browser | Google Chrome CDP unavailable; checks used Microsoft Edge Chromium `158`. | Browser E2E harness / `chrome_devtools` MCP | Invoked `browser` subagent (failed with missing Chrome `DevToolsActivePort`); executed live Edge Chromium `158.0.4370.61` Phase 1 & Phase 2 E2E instead. | `browser` subagent probe + `edge_cdp_e2e.mjs` (Phase 1 & Phase 2) | Chrome DevTools blocked by host setup; Edge `158` verified all UI/DOM/network/responsive/a11y flows. | **`BLOCKED_BY_ENVIRONMENT`** | Optional host Chrome `--remote-debugging-port` launch if Chrome-specific certification desired. |
| **SH-02** | Shreyash / Browser | Previous browser E2E used Fetch-intercepted fixtures instead of live backend. | Frontend + Live FastAPI + PG | Started real built Next.js (`:3000`) & live FastAPI (`:8000`) in Phase 1 (unmodified default) + Phase 2 (isolated PG + test auth harness). | `edge_cdp_e2e.mjs --mode=phase1` & `run_phase2_live_server.py` | `0` runtime exceptions; live `/login`, `/dashboard`, `/alerts` + PATCH, `/incidents`, `/events` verified without Fetch mocks. | **`RESOLVED`** | None — full live-stack verification completed. |
| **SH-03** | Shreyash / UI | Incident status mutation UI remains read-only until backend endpoint exists. | `incident-status-controls.tsx`, `incidents-dashboard.tsx` | Verified read-only UI notice renders accurately without faking mutations; reconciled with `DJ-03`. | `day45-incidents-events-auth.test.tsx`, Edge Phase 2 (`showsReadOnlyNotice: true`) | Zero false mutation calls/toasts; read-only notice clearly displayed. | **`VERIFIED_ACCEPTED_LIMITATION`** | Enable mutation UI only if Decision #8 (`DJ-03`) is approved. |
| **SH-04** | Shreyash / Auth FE | In-memory Bearer tokens lost on hard browser reload; session persistence/refresh unresolved. | `frontend/src/lib/api.ts`, `auth-context.tsx` | Verified `localStorage` contains `0` token keys, client `<Link>` preserves session, and hard `Page.reload` clears in-memory token cleanly -> `401`. | Edge Phase 2 `Page.reload` check (`localStorageTokenCount: 0`, `revertedToAuthRequired: true`) | Exact secure in-memory behavior confirmed (`SH-04`). | **`PENDING_USER_DECISION`** | Owner approves Decision #10 (HttpOnly refresh cookie vs re-login). |
| **X-01** *(New)* | Integration Delta | FE `AlertQueryParams` sent `source_ip`/`destination_ip` while BE `extra="forbid"` rejects them (`422`). | `frontend/src/types/index.ts`, `frontend/src/lib/api.ts` | Removed unsupported `source_ip`/`destination_ip` from FE `AlertQueryParams` & `buildAlertsQueryString`. | `npx tsc --noEmit`, `npm test` (`42/42`), `npm run build` | `462/462` Jest tests & Next.js build pass cleanly. | **`RESOLVED`** | If Alert IP filtering is wanted later, add validated fields to backend `AlertQueryParams` + UI first. |
| **X-02** *(New)* | Integration Delta | Pranjal pre-merge test `test_day45_incident_...#L554` asserted `/alerts`/`/incidents`/`/stats` unmounted. | `backend/tests/test_day45_incident_rule_family_and_security.py` | Updated to test mounted routes fail closed with `401` on forged headers while `/auth`, `/ws`, `PATCH /incidents` remain unmounted. | `test_day45_incident_rule_family_and_security.py` (`5/5` pass) & full `986/986` | Real fail-closed `401` enforced & verified. | **`RESOLVED`** | None. |

*(Informational note carried from Pranjal report #10: `test_day39_detection_results_sigma_api.py#L737-L739` assumes catalog `<= 40` rules while production `DEFAULT_SIGMA_MAX_RULES = 64` and API `limit=1..100` already support up to 64 rules cleanly; update that historical test assertion dynamically before adding Sigma rule #41+.)*

---

## 20. Pending Project-Owner Decisions Table (§17 — Recommendations Only; Not Silently Ratified)

| # | Decision Topic | Current Implementation | Available Choices | Security & Reliability Implications | Recommended Option | Tests Required After Approval | Independent Work Allowed? |
|---|---|---|---|---|---|---|---|
| **1** | **Min Alert Severity Threshold** (`PR-01`) | `DEFAULT_MIN_SEVERITY_TO_ALERT = 2` in `AlertService` & `mapper.py` (suppresses sev `1` Alerts; keeps `DetectionResult`). | **(A)** Floor `2` *(Low+)*; **(B)** Floor `1` *(Info+)*; **(C)** Configurable per-detector floor. | Floor `1` risks noisy informational alert floods / UI triage fatigue; floor `2` preserves threat-hunting telemetry in `detection_results` and currently drops `0` Sigma/det rules. | **Option (A): Floor `2`** via env/config override capability (`MIN_SEVERITY_TO_ALERT`). | Verify `severity=1` detection ingestion creates `DetectionResult` only; `severity=2..5` creates Alerts; `/stats/pipeline` count conservation. | Yes — service already parameterizes `min_severity_to_alert`. |
| **2** | **Host-Conflict & Sentinel Policy** (`PR-02`) | Uses Day 43 `NormalizedEvent.host` > `source_event_ref.host`; records `host_conflict_detected`/`host_mismatch` in PG `alerts.metadata`; rejects sentinel hosts (`unknown`, etc.). | **(A)** Preserve `NormalizedEvent.host` + audit/flag metadata; **(B)** Fail-closed `strict_host_conflict=True`; **(C)** Quarantine sentinel-host events into dedicated queue. | Silently falling back to `"unknown"` breaks per-host dedup isolation; Option (B) can drop real detections during sensor hostname drift; Option (A) stays observable & non-blind. | **Option (A)** (with structured warning metric + optional quarantine counter for unattributed sentinels). | E2E conflict & sentinel test checking audit event emission, metadata persistence, and metric increment. | Yes — both modes already tested cleanly in `mapper.py` & `AlertService`. |
| **3** | **Incident Window Anchor Mode** (`PR-04`) | `FIXED_FIRST_SEEN` (`abs(ts - first_seen) <= 900` & total span `<= 900s`) default in `grouping.py` & `repository.py`; `SLIDING_LAST_SEEN` selectable. | **(A)** `FIXED_FIRST_SEEN`; **(B)** `SLIDING_LAST_SEEN` (capped optionally at max lifetime). | Sliding windows allow slow-drip `14m`-interval campaigns to chain unboundedly into one mega-incident; fixed window caps cluster duration deterministically to 900s. | **Option (A): `FIXED_FIRST_SEEN`** (`900s` fixed window). | Concurrency + OOO slow-drip `t=0/600/1000s` PG regression lock verifying chosen default in config. | Yes — reversible enum toggle already isolated cleanly. |
| **4** | **Incident Severity Aggregation** (`PR-05`) | `aggregate_incident_severity` computes monotonic `max(existing, incoming)` across `1..5` & blocks merges into `contained`/`closed`/`false_positive`. | **(A)** Monotonic `max`; **(B)** Weighted escalation by alert count; **(C)** Latest alert severity. | Latest severity violates monotonicity (a subsequent Low alert would downgrade a Critical Incident); `max` is simple, explainable, and audit-safe. | **Option (A): Monotonic `max(existing, incoming)`**. | Mixed-severity + OOO + replay regression tests locked to final policy. | Yes — isolated in `aggregate_incident_severity`. |
| **5** | **PostgreSQL Uniqueness Guarantees** (`PR-03`) | `alerts.dedup_hash` UNIQUE (`uq_alerts_dedup_hash`) + `alert_detection_links.detection_result_id` UNIQUE (`uq_adl_detection_result_id`) + `incident_alerts.alert_id` UNIQUE. | **(A)** Retain all current UNIQUE + RESTRICT FKs in `010`–`011`; **(B)** Soft-delete / time-partitioned composite unique index on `(dedup_hash, dedup_bucket)`. | Single-column `dedup_hash` already embeds `sha256(detector + host + bucket)` so cross-bucket collisions are cryptographically avoided; `uq_adl_detection_result_id` is essential for replay idempotency. | **Option (A)** for Week 7 (add partition/retention strategy later in operations phase). | Partition/retention dry-run if Option (B) chosen; current `010`–`011` live PG concurrency tests pass. | Yes — `010`–`011` already verify cleanly on PG 15. |
| **6** | **Authentication / Token Verification Architecture** (`DJ-01`, `DJ-02`) | `get_token_verifier()` returns `None` (`401` fail-closed); `/api/v1/auth/*` and `users`/`audit_logs` DDL absent. | **(A)** Backend HS256/EdDSA JWT verifier + `users`/`audit_logs` DDL (Migration `013`) + `POST /api/v1/auth/{login,logout,refresh,me}`; **(B)** External OIDC/IdP JWKS verifier. | Option (B) minimizes credential storage but requires IdP provisioning; Option (A) unlocks self-contained local/CI E2E with standard `argon2`/`passlib` + `python-jose`/`PyJWT` if secret rotation configured. | **Option (A)** with pluggable `TokenVerifierProtocol` adapter ready for Phase 3/deployment OIDC swap. | Live `/login -> /me -> /alerts -> PATCH -> 403/401 -> /logout` E2E against real PG `users` table + brute-force rate-limit tests. | Yes — frontend/UI and fail-closed `401` backend behavior do not block other work. |
| **7** | **Day 27 `/events*` Auth Rollout** (`DJ-04`) | `/api/v1/events/ingest`, `/normalized*`, `/events*`, `/enrichments` remain unauthenticated for Day 27 compat. | **(A)** Protect `GET /events*` with `READ_ACCESS_ROLES` and `POST /ingest` with sensor API key / ingest role (updating Day 27 tests); **(B)** Keep `/events` behind `AUTH_ENFORCE_EVENT_ROUTES` feature flag first. | Unauthenticated read access to `command_line`/`domain`/user telemetry is an eventual confidentiality risk; breaking Day 27 tests unannounced disrupts CI. | **Option (B) staged toggle** turning `True` alongside Day 46–47 auth rollout after updating Day 27 test fixtures. | Day 27 test suite (`test_phase2_event_retrieval_day27.py`, `test_day27_query_semantics.py`) with authenticated & `401` checks + FE Explorer check. | Yes — separate dependency wiring on `events.py`. |
| **8** | **Incident Status Mutation Endpoint** (`DJ-03`, `SH-03`) | `PATCH /api/v1/incidents/{id}/status` unmounted; `IncidentService.update_status` ready; FE renders explicit read-only controls. | **(A)** Mount `PATCH /api/v1/incidents/{id}/status` (`ANALYST_OR_HIGHER_ROLES`, OCC `409`, audit logging) in Day 46–47 and flip FE `enableStatusMutation = true`; **(B)** Defer Incident status mutation to Phase 3. | Backend & frontend implementations already align cleanly on `IncidentStatusUpdateRequest`; mounting in Day 46–47 completes "Alert & Incident lifecycle" Week 7 goal without adding Phase 3 AI features. | **Option (A)**: Mount `PATCH /api/v1/incidents/{id}/status` in Day 46–47. | Live PG + Edge Chromium E2E verifying `new -> investigating -> contained -> closed`, `403`, `409`, and terminal incident non-reopen. | Yes — read-only FE & GET backend operate cleanly meanwhile. |
| **9** | **Realtime Cursor & Tie-Breaker** (`§10`, `use-realtime-alerts.ts`) | `GET /api/v1/alerts?since=<utc_iso>` filters `updated_at >= since`, sorts `(updated_at ASC, alert_id ASC)`, FE backs cursor `-2s` + drains up to 500 items. | **(A)** Retain current `updated_at >= since` + `-2s` overlap + `(updated_at, alert_id)` deterministic ordering; **(B)** Add optional composite keyset `since_alert_id` alongside `since`. | Option (A) guarantees zero skipped records for `<= 500` updates within 2s bursts; Option (B) eliminates `-2s` duplicate re-fetches and offset scan cost under high alert throughput. | **Option (A)** for Week 7 closeout *(no breaking FE/BE change)*; track **Option (B)** `since_alert_id` keyset enhancement if alert bursts exceed `500/2s`. | Same-timestamp 150+ alert burst pagination test checking zero missed/duplicated alerts across pages. | Yes — current tie-breaker already tested (`test_day45_fts_plan_polling_tiebreak...`). |
| **10** | **Frontend Token Persistence & Refresh** (`SH-04`) | Bearer token stored solely in JS module memory (`localStorage` untouched); hard refresh reverts session to unauthenticated. | **(A)** Re-login on hard refresh for Week 7 *(pure in-memory token)*; **(B)** `HttpOnly; SameSite=Lax; Secure` refresh cookie + `POST /api/v1/auth/refresh` + CSRF protection; **(C)** `localStorage` JWT. | Option (C) exposes Bearer tokens to any XSS script (`CWE-922`); Option (A) is XSS-safe today; Option (B) gives seamless refresh UX with strong XSS/CSRF resistance once `/auth/*` lands. | **Option (A)** immediately until `/auth/*` exists, then **Option (B)** HttpOnly cookie refresh when `/api/v1/auth/refresh` is built. | XSS storage check + CSRF origin/double-submit check + hard reload token refresh E2E test. | Yes — FE already clears in-memory tokens cleanly on `401`/`logout`/`reload`. |

---

## 21. Remaining Implementation Tasks

1. Mount `/api/v1/auth/{login,logout,refresh,me}`, implement production `TokenVerifierProtocol`, and create DB migration for `users` + `audit_logs` once **Decision #6 & #10** are approved (`DJ-01`, `DJ-02`).
2. Decide & optionally wire `PATCH /api/v1/incidents/{incident_id}/status` + switch `IncidentsDashboard` `enableStatusMutation` once **Decision #8** is approved (`DJ-03`, `SH-03`).
3. Decide & stage auth rollout onto `/api/v1/events*` (`DJ-04`, **Decision #7**) and update `NormalizedEventExplorer` to query `GET /api/v1/events?command_line=...` alongside `queryEventsV2Provisional`.
4. Wire automatic runtime `AlertService` + `IncidentService` post-detection orchestration inside the ingestion pipeline when `SIGMA_DETECTION_ENABLED` / Week 7 alert generation is activated (respecting **Decisions #1–#4**).
5. Dynamically update historical assertion in `test_day39_detection_results_sigma_api.py#L737-L739` before adding Sigma rule #41+.

---

## 22. Security & Compatibility Risks

- **Protected Week 7 Endpoints Fail Closed Today (Expected):** Users visiting `/alerts`, `/incidents`, or `/dashboard` Pipeline Stats against an unmodified default server receive HTTP `401` until `DJ-01`/`DJ-02` auth is mounted; frontend handles this cleanly with zero crash or leaked mock data.
- **Unauthenticated Event Telemetry (`DJ-04`):** `GET /api/v1/events` & `/normalized` expose sensitive host/process command lines without auth until **Decision #7** is implemented.
- **500-Item Polling Burst Cap:** Under extreme `>500 alerts / 2s` bursts, FE `MAX_DRAIN_PAGES = 5` with `updated_at >= since` would defer tail items until next poll (never corrupting state, tracked under **Decision #9**).
- **Zero Regressions Observed Today:** All Week 4–6 (`ingestion`, `normalization`, `enrichment`, `detections`, `detection_results`, `Sigma 40 rules`) and Day 43 contracts remain verified intact (`986/986` BE, `462/462` FE).

---

## 23. Final Integration Status: **`CONDITIONALLY_READY_FOR_ACCEPTANCE`**

- **Basis:** Every code-level, schema-level, persistence-level, contract-level, and UI/accessibility requirement deliverable within Day 44–45 has been verified cleanly (`986/986` backend, `462/462` frontend Jest, `next build`, isolated `001`–`012` PG migrations, real Sigma->Alert->Incident->REST Scenarios A–F, live Edge Chromium Phase 1 & 2 E2E), AND all `3` discovered cross-stack discrepancies (`PR-06`, FE `AlertQueryParams`, pre-merge `test_day45` route assertion) are resolved. Full end-to-end production-auth readiness remains gated strictly on **10 unratified project-owner decisions** and **`DJ-01`/`DJ-02` live authentication implementation**, making `CONDITIONALLY_READY_FOR_ACCEPTANCE` the accurate, non-inflated integration verdict under §16.

---

## 24. Day 46–47 Advisory Recommendation *(Advisory Only — Not Implemented)*

1. **Before Day 46 Coding Starts (Owner Decision Gate):** Lock **Decisions #1–#10** (`MIN_SEVERITY_TO_ALERT`, host-conflict handling, `FIXED_FIRST_SEEN` vs `SLIDING`, `max` severity, DB uniqueness, JWT/session auth provider `DJ-01`/`DJ-02`, Day 27 `/events*` auth staged rollout `DJ-04`, Incident PATCH scope `DJ-03`, cursor tie-breaker, FE HttpOnly refresh cookie `SH-04`).
2. **Backend Focus (Days 46–47 — Completing Week 7 End of Phase 2 at Day 49):**
   - Implement Migration `013` (`users` & `audit_logs` persistent DDL), `TokenVerifierProtocol` + `/api/v1/auth/{login,logout,refresh,me}` (`DJ-01`, `DJ-02`).
   - If Decision #8 approved, mount `PATCH /api/v1/incidents/{incident_id}/status` backed by existing `IncidentService.update_status` + `ANALYST_OR_HIGHER_ROLES` + audit logging.
   - Wire post-detection `AlertService` + `IncidentService` hook behind explicit config flag and complete authenticated `/api/v1/events*` staging (`DJ-04`).
3. **Security & QA Focus (Days 46–47):** Execute live adversarial auth/RBAC tests (`401`/`403`/expired tokens/CSRF/cookie checks, PostgreSQL `audit_logs` persistence & redaction, end-to-end ingestion-through-incident conservation laws across Kafka + FastAPI + PostgreSQL + Redis).
4. **Frontend Focus (Days 46–47):** Complete live-auth cookie/refresh flow (`SH-04`), enable Incident status controls (`SH-03`) once `DJ-03` mounts, switch `NormalizedEventExplorer` to `/api/v1/events?command_line=...` if `/events` auth aligns, and verify in headless browser against unmodified live server (without Fetch mocks or test-only auth harness), closing Week 7 & Phase 2 cleanly on Day 49 without starting Phase 3 (`Day 50+`) features.
