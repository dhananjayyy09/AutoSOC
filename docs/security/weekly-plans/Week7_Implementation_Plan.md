# AutoSOC â€” Week 7 Master Implementation Plan

**Document Status:** `DRAFT â€” BLOCKED_PENDING_WEEK6_ACCEPTANCE`
**Phase:** Phase 2 â€” Security Data Layer *(Weeks 4â€“7, Days 22â€“49)*
**Project Week:** Week 7 *(Days 43â€“49)*
**Theme:** Alert, Incident, Search and Realtime Integration
**Verified Repository Baseline:** `develop` / `origin/develop` at `a4edfb5` (`merge: integrate AutoSOC Day 42`, promoting `509ba25` `origin/integration/day42`)
**Planning Role:** Central Project Planner
**Phase 3 Boundary:** Begins strictly at **Day 50** â€” zero Phase 3 capabilities permitted in Week 7

---

## 1. Mandatory Day 42 Acceptance & Baseline Verification

### 1.1 Verified Git & Runtime Baseline
- **Current Branch / HEAD:** `develop` at `a4edfb5c467de5afa07ffa7e7b81828ce7768cee`, synced with `origin/develop`.
- **Day 42 Merge Ancestry:** `a4edfb5` merges `509ba25` (`origin/integration/day42`), integrating Pranjal Day 42 (`c221c45` -> `fefa483`) and Shreyash Day 42 (`feb0be4`) atop Day 41 baseline `96c3e0d`. Working tree is clean (`.git/MERGE_HEAD`, `rebase-merge`, `rebase-apply` absent).
- **Verified Week 6 Baseline State (per `docs/security/integration/day42_integration_report.md` and inspected source):**
  - Migrations `001`â€“`009` applied and aligned with SQLAlchemy `Base.metadata` (`raw_event_envelopes`, `normalized_events`, `event_enrichments`, `detections`, `detection_lifecycle_history`, `detection_results`).
  - Curated 40-rule Sigma catalog (`backend/app/detection/rules_sigma`, IDs `...1001` through `...5009`) validated with `issue_count=0`, `SIGMA_DETECTION_ENABLED=False` default preserved, sync/async detection parity verified, `DetectionResult` APIs live and read-only.
  - Last reported test evidence (`day42_integration_report.md`): `903/903` backend pytest tests, `432/432` frontend Jest tests (`38` suites), `tsc`, `eslint`, and `next build` (`17/17` routes).

### 1.2 Day 42 Acceptance Gate Finding (`BLOCKED_PENDING_WEEK6_ACCEPTANCE`)
Although `integration/day42` (`509ba25`) was committed and merged into `develop` (`a4edfb5`), **Week 6 does not yet have recorded formal maintainer acceptance**:
1. [day42_integration_report.md](file:///C:/Users/ACER/Downloads/AutoSOC/docs/security/integration/day42_integration_report.md) Â§15 explicitly records:
   - **`Ready for Formal Acceptance?`**: `Conditionally Ready (Pending Chrome E2E Unblock / Maintainer Browser Sign-Off + Merge Commit)`
   - **`Formally Accepted?`**: `No`
2. Google Chrome (`chrome.exe` / `DevToolsActivePort`) was unavailable on the integration host, leaving Chrome-specific DevTools verification recorded as `BLOCKED` (while Shreyash separately verified live interactive browser E2E using Microsoft Edge Chromium `158.0.4370.45` CDP).
3. Local developer branches `feature/dj/day42` (`96c3e0d`) and `feature/shreyash/day42` (`feb0be4`) remain at pre-`a4edfb5` commits.

### 1.3 Exact Prerequisites Before Week 7 Implementation Starts
No Week 7 code or SQL migration branch may begin implementation until the maintainer completes these three gate items on Day 43:
1. **Browser E2E Policy Sign-Off:** Maintainer formally accepts the Edge Chromium (`158.0.4370.45`) CDP E2E evidence in [day42_integration_report.md](file:///C:/Users/ACER/Downloads/AutoSOC/docs/security/integration/day42_integration_report.md) **or** runs interactive Chrome DevTools verification on a host with Google Chrome installed.
2. **Formal Week 6 Closeout Sign-Off:** Integration lead / maintainer records formal acceptance (`Formally Accepted? Yes`) for Week 6 against `develop` (`a4edfb5`).
3. **Clean Day 43 Branching:** All three developers branch newly from `develop` (`a4edfb5` / `origin/develop`) as `feature/dj/day43`, `feature/pranjal/day43`, and `feature/shreyash/day43` (do **not** build atop stale `feature/*/day42` commits).

---

## 2. Authoritative Week 7 Objectives & Scope (Days 43â€“49)

Grounded strictly in [phase2-implementation-plan.md](file:///C:/Users/ACER/Downloads/AutoSOC/docs/security/phase2-implementation-plan.md) *(Week 7)*, [detection-pipeline.md](file:///C:/Users/ACER/Downloads/AutoSOC/docs/security/detection-pipeline.md) *(Â§3.6â€“Â§3.7, Â§4, Â§6â€“Â§7)*, [security-data-contract.md](file:///C:/Users/ACER/Downloads/AutoSOC/docs/security/security-data-contract.md) *(Stage 7, Stage 8, Â§5.4, Â§7.3, Â§10)*, and [security-baseline.md](file:///C:/Users/ACER/Downloads/AutoSOC/docs/security/security-baseline.md):

| Track | Authoritative Requirement | Primary Owner(s) |
|---|---|---|
| **A. Alert Generation & Dedup** | Convert `DetectionResult` inputs into deduplicated, enriched `Alert` records (`alerts` table). Compute `sha256(detector_id + host + floor(timestamp / dedup_window_seconds))`; store `{dedup_hash -> alert_id}` in Redis (`dedup_window_seconds` TTL, default `300s`). Cache hit increments `alert.count` in PostgreSQL (and links new `event_id` / `detection_result_id`); cache miss creates new `Alert` and writes to Redis. | Pranjal (dedup & mapping logic) + DJ (Redis/PG persistence & concurrency) |
| **B. Incident Grouping & Lifecycle** | Group related Alerts into Incidents (`incidents` table) within a **15-minute (`900s`) time window** matching **same `host`** and **same rule family**. Enforce transition FSM: `new -> investigating -> contained -> closed` and `investigating -> false_positive`. | Pranjal (grouping semantics & test matrix) + DJ (service, FSM, DB constraints, API) |
| **C. REST API Exposure** | Expose bounded, validated, RBAC-protected REST endpoints for events (`/api/v1/events`, `/api/v1/events/{event_id}` alongside preserved `/api/v1/events/normalized*`), alerts (`/api/v1/alerts`, `/api/v1/alerts/{alert_id}`, `/api/v1/alerts/{alert_id}/status`), incidents (`/api/v1/incidents`, `/api/v1/incidents/{incident_id}`, `/api/v1/incidents/{incident_id}/status`), and `/api/v1/stats/pipeline`. | DJ (endpoints/contracts) + Shreyash (frontend integration) |
| **D. Search & Full-Text Indexing** | Ensure indexed PostgreSQL filtering across `timestamp`, `host`, `source`, `event_type`, `source_ip`, `destination_ip`, `severity`, plus full-text GIN indexing on `command_line` and `domain` (complementing existing `metadata` JSONB GIN from Migration `008`), strictly parameterized (`REQ-INPUT-011`) and boundedly paginated. | DJ (Migration + repository queries) + Pranjal (search test fixtures) + Shreyash (`/events` search UX) |
| **E. Real-Time Alert Delivery** | Confirm protocol on Day 43 (`WebSocket /ws/alerts` vs `REST polling /api/v1/alerts?since=<timestamp>`). Enforce pre-accept auth if WebSocket is selected, maintain incremental catch-up via `?since=`, and deliver new alerts to the dashboard UI within acceptable latency. | DJ + Shreyash (protocol lock & delivery) + Pranjal (latency & auth tests) |
| **F. Security & Frontend UX** | Enforce RBAC (`REQ-RBAC-001`, `REQ-RBAC-002`; `Analyst`+ for mutations), parameter validation (`REQ-INPUT-001`), pagination bounds (`limit >= 1`, bounded max), CSRF policy (`REQ-INPUT-012`), Redis rate limiting (`REQ-RATE-001..005`), auth/session & audit logging, and full Next.js UI across `/alerts`, `/incidents`, `/events`, `/dashboard`, and `/login` with responsive & accessible UX. | DJ (auth/RBAC/rate-limit/audit) + Shreyash (UI/auth session/XSS/a11y/E2E) + Pranjal (adversarial security QA) |

---

## 3. Existing Codebase Audit: Reusable Assets vs Missing Work & Contract Gaps

### 3.1 Verified Reusable Infrastructure (Do Not Recreate)
- **Database & Migrations (`001`â€“`009`):** `raw_event_envelopes`, `normalized_events` (including Migration `003` B-tree indexes on `event_timestamp`, `source_type`, `(event_category, event_type)`, `severity`, `domain`, `source_ip`, `destination_ip`, and Migration `008` `idx_normalized_events_host_lower` + `idx_normalized_events_metadata_gin` on JSONB `metadata`), `event_enrichments`, `detections` / `detection_lifecycle_history` (Day 28â€“30 template for atomic transition auditing), and `detection_results` (`DetectionResultRecord`, Migration `009`, `ON DELETE RESTRICT` FKs).
- **Detection Pipeline & Schemas:** `backend/app/detection/schemas.py` already defines `AlertStatusEnum` (`open | acknowledged | closed | false_positive`) and a draft `Alert` Pydantic model (`rule_id`, `model_id`, `event_ids`, `host`, `user`, `source_ip`, `destination_ip`, etc.). `DetectionResultPipelineService` (`backend/app/detection/result_service.py`) provides the isolated post-normalization evaluation & persistence seam invoked by HTTP (`events.py`) and Kafka (`kafka_bridge.py`).
- **Redis & Kafka Clients:** `backend/app/services/redis_client.py` (`RedisService`, `LoopAsyncLock`, `DependencyHealthTracker`, fail-open Level-1 `SET NX EX` helper patterns), `backend/app/services/kafka_client.py`, `backend/app/events/kafka_contract.py`.
- **Logging, Redaction & Validation:** `sanitize_log_text()` (`app/core/logging.py`), `reject_unknown_query_params()` & `RequestSizeLimitMiddleware` (`app/core/exceptions.py`), `query_contract.py` (`NormalizedEventQueryParams` with strict allowlists and pagination `limit 1..100`, `offset 0..10000`).
- **Frontend Building Blocks:** `frontend/src/lib/api.ts` (`ApiError`, `redactSensitiveText`, `sanitizeOperationalText`, `sanitizeBoundedDetectionJson`), `src/hooks/use-api-request.ts`, `error-classification.ts`, `src/features/events/` (`NormalizedEventExplorer`, `NormalizedEventView`), `src/features/detections/` (`DetectionLifecycleControls` / `DetectionLifecycleHistory` UX pattern), and `Sidebar` / `DashboardShell` routes already linking `/dashboard`, `/events`, `/detections`, `/alerts`, `/incidents`.

### 3.2 Verified Missing Pieces (To Build in Week 7)
- `backend/app/alerts/__init__.py`, `backend/app/incidents/__init__.py`, `backend/app/auth/__init__.py`, `backend/app/audit/__init__.py` are **empty** files.
- Zero SQL tables/migrations exist for `alerts`, `alert_lifecycle_history`, `incidents`, `incident_alerts` / `incident_lifecycle_history`, `users` / auth sessions, or `audit_logs`.
- Zero PostgreSQL GIN full-text or trigram index exists on `normalized_events.command_line` or `normalized_events.domain` (`events/repository.py` currently performs unindexed multi-column `ILIKE '%pattern%'`).
- Zero `/api/v1/alerts*`, `/api/v1/incidents*`, `/api/v1/stats/pipeline`, `/api/v1/auth*`, `/api/v1/events` (root alias), or `/ws/alerts` routes exist in `backend/app/api/v1/router.py`.
- `backend/requirements.txt` contains **no** auth/JWT/password-hashing packages (e.g., `PyJWT`, `bcrypt`/`passlib`) or rate-limiter utilities (custom async Redis Lua/sliding-window or dependency must be designed without fragile external middleware).
- Frontend `/alerts`, `/incidents`, `/dashboard`, and `/login` pages are currently static placeholders (`EmptyState` or `Authentication is not implemented yet`), and `frontend/src/types/index.ts` L722â€“752 contains conflicting Phase 1 draft `Alert` / `Incident` definitions.

### 3.3 Critical Pre-Implementation Contract Discrepancies (Must Lock on Day 43)

1. **`rule_family` Derivation vs Actual Week 6 `detector_id` UUIDs *(CRITICAL)***:
   - `phase2-implementation-plan.md` specifies grouping by *"Same rule family (first two segments of `detector_id` namespace)"*.
   - **Verified Reality:** In `backend/app/detection/sigma_engine.py` L950 and all 40 `.yml` files in `backend/app/detection/rules_sigma/`, `detector_id` stores `meta.rule_id` â€” a **36-character RFC 4122 UUID** (e.g. `6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d5009`), NOT a dotted namespace string (`sigma.win.process`).
   - **Resolution Plan (Day 43 ADR):** Add a deterministic helper `derive_rule_family(detector_type, detector_id, rule_metadata)` stored on `alerts.rule_family`:
     - For `rule_sigma` with UUID `detector_id`: derive canonically from `rule_metadata.logsource` (`product` / `category` / `service`, e.g., `sigma:windows.process_creation` or `sigma:<category>` when product is omitted â€” e.g., `authentication`, `network`), or fallback to normalized prefix segments of `rule_metadata.file_name` (`win_cred`, `net_dns`, `auth_cross`) if agreed by DJ & Pranjal on Day 43.
     - For dot/colon-namespaced non-UUID detector IDs (`det.auth.bruteforce` or `DET-AUTH-001`): extract first two namespace segments (`det.auth` / `DET-AUTH`).

2. **`AlertStatus` & `IncidentStatus` Schema Reconciliation *(CRITICAL)***:
   - `frontend/src/types/index.ts` L724 drafts `AlertStatus = "open" | "investigating" | "resolved" | "false_positive"`, conflicting with `backend/app/detection/schemas.py` (`AlertStatusEnum`) and `detection-pipeline.md` Â§3.6 (`open | acknowledged | closed | false_positive`).
   - `frontend/src/types/index.ts` L740 drafts `IncidentStatus = "open" | "triaged" | "contained" | "resolved" | "closed"`, conflicting with `phase2-implementation-plan.md` L335â€“340 (`new -> investigating -> contained -> closed` and `investigating -> false_positive`).
   - **Resolution Plan (Day 43):** Align backend **and** frontend strictly to:
     - `AlertStatus`: `"open" | "acknowledged" | "closed" | "false_positive"`
     - `IncidentStatus`: `"new" | "investigating" | "contained" | "closed" | "false_positive"`
     - `Alert` & `Incident` HTTP payloads use **`snake_case`** JSON matching existing Day 6â€“42 REST contracts (`alert_id`, `created_at`, `severity: 1..5`, etc.); update `frontend/src/types/index.ts` and `src/features/alerts` / `src/features/incidents`.

3. **Week 6 `detection_results` Fields for Dedup & Alert Enrichment *(Verified Day 42 Finding)***:
   - `detection_results` has **no** top-level `host`, `user`, `source_ip`, or `destination_ip` column, and `event_timestamp` (`String(64)`) is nullable.
   - **Dedup key extraction contract:** Read `detector_id` (required non-null `str`), read `host` from `source_event_ref["host"]` (falling back to joined `normalized_events.host`), and parse timestamp via fallback chain `event_timestamp` -> `source_event_ref["timestamp"]` -> `created_at` (always UTC epoch seconds) before `floor(epoch_seconds / dedup_window_seconds)` and `sha256(...)`.
   - **Alert enrichment join:** Hydrate `user`, `source_ip`, `destination_ip`, `source_type` from `NormalizedEvent` via `normalized_event_row_id` FK.
   - **Configurable threshold (`min_severity_to_alert`):** DJ & Pranjal must confirm Day 43 whether Week 7 defaults `MIN_SEVERITY_TO_ALERT` to `1` (emit alerts for all persisted findings including informational rules) or `2` (aligning with `detection-pipeline.md` L477 YAML draft).

4. **`GET /api/v1/events` vs `GET /api/v1/events/normalized` Route Parity**:
   - `phase2-implementation-plan.md` specifies `/api/v1/events` and `/api/v1/events/{event_id}`, while the implemented codebase uses `/api/v1/events/normalized` and `/api/v1/events/normalized/{event_id}`.
   - **Resolution Plan:** Keep `/api/v1/events/normalized*` unchanged for zero regression and mount `/api/v1/events` + `/api/v1/events/{event_id}` (registered **after** static `/ingest`, `/ingested`, `/normalized`, `/enrichments`, `/threat-intelligence/providers`) delegating to the identical service/repository query path!

5. **Security / Auth / RBAC Backward Compatibility With 903 Backend & 432 Frontend Tests *(CRITICAL)***:
   - Adding mandatory JWT + RBAC checks onto Day 6â€“42 endpoints (`/api/v1/events/*`, `/api/v1/detections/*`) without a clean test/migration plan will break existing automated tests (`401` responses).
   - **Resolution Plan (Day 43 Security ADR):**
     - Define core Week 7 Auth/RBAC module (`backend/app/auth/`) with roles (`admin`, `senior_analyst`, `analyst`, `read_only`, `service`) matching `security-baseline.md` Â§3.1, signed JWT access/refresh tokens (using stdlib `hmac`/SHA-256 or pinned `PyJWT` + `bcrypt`/`pwdlib` â€” confirm dependency addition in Day 43 ADR), `/api/v1/auth/login`, `/api/v1/auth/refresh`, `/api/v1/auth/logout`, `/api/v1/auth/me`.
     - **Week 7 Enforcement Policy:** Decide explicitly on Day 43 between (a) auth dependencies active everywhere with test harness helper / fixture injection for Week 4â€“6 regression suites (preferred long-term security posture, with explicit test helper update if opted) vs (b) new Week 7 routes + opt-in `AUTH_REQUIRED` flag (`false` only when running legacy unauthenticated local unit fixtures, `true` in production/Week 7 security suites). Document exact test-safety contract in `Week7_DJ_Daily_Plan.md` before coding!
     - **CSRF Protection (`REQ-INPUT-012`):** Prefer pure `Authorization: Bearer <token>` headers for browser API requests (documenting non-cookie CSRF exemption + explicit `CORS_ALLOW_ORIGINS` allowlist in threat model), **or** enforce `SameSite=Strict` + double-submit/synchronizer `X-CSRF-Token` validation if HttpOnly refresh/session cookies are introduced.

6. **Day 28 `detections` Table Isolation**:
   - Keep existing `detections` / `detection_lifecycle_history` (Day 28â€“30 burst table) and `/api/v1/detections*` routes completely separate from Week 7 `alerts` and `incidents` tables so Week 4â€“6 behavior remains intact.
   - Preserve the `<= 40` curated Sigma rule count during Week 7 unless DJ & Pranjal coordinate updates to `test_day39_detection_results_sigma_api.py` L733â€“739 pagination assertions.

---

## 4. Real-Time Alert Delivery Analysis & Day 43 Confirmation Protocol

`phase2-implementation-plan.md` requires **DJ and Shreyash** to confirm **WebSocket (`/ws/alerts`) vs REST Polling (`/api/v1/alerts?since=<timestamp>`)** at Week 7 start:

| Dimension | Option A: Authenticated Incremental REST Polling (`/api/v1/alerts?since=<timestamp>`) | Option B: Authenticated WebSocket Push (`/ws/alerts`) + `?since=` Catch-up |
|---|---|---|
| **Latency** | `2sâ€“5s` configurable poll interval (meets SOC Week 7 operational SLA; paused cleanly on hidden browser tab). | `< 250msâ€“500ms` push after alert commit. |
| **Security & Auth (`REQ-INPUT-012`, WS Pre-Accept)** | Uses existing `Authorization: Bearer` header on every GET; trivial RBAC + Redis rate limit (`REQ-RATE-002`); zero URL token leakage. | Browser `WebSocket` API cannot send custom `Authorization` headers; must implement pre-accept auth via **one-time Redis WS ticket** (`POST /api/v1/auth/ws-ticket` -> `?ticket=...` deleted atomically before `accept()`) + strict `Origin` header allowlist + close on expiry. |
| **Infrastructure & Failure Recovery** | Zero extra Redis pub/sub state; `since=<watermark>` watermark naturally recovers across FastAPI restarts, network drops, and Redis outages without missed alerts. | Requires Redis Pub/Sub (`autosoc:ws:alerts`) across workers/Kafka consumer processes + heartbeat/ping + **still requires** `GET /api/v1/alerts?since=<timestamp>` on initial load and reconnect because Pub/Sub drops messages while disconnected. |
| **Scope & Schedule Risk (Days 43â€“49)** | Low risk; fits comfortably alongside DB, RBAC, Rate Limiting, FTS, Alerts, and Incidents within 7 days. | Moderateâ€“high risk if combined with first-time Auth, RBAC, Rate Limiting, FTS, and two new domain lifecycles in 1 week. |

### Planner Recommendation (Pending Day 43 DJ + Shreyash Sign-Off)
1. **Build `GET /api/v1/alerts?since=<utc_iso>` regardless** â€” it is required both by Option A and as the reconnect backfill mechanism for Option B.
2. **Recommend Option B only if** Day 43 morning sign-off confirms pre-accept ticket auth + Redis Pub/Sub fit DJ's Days 45â€“47 budget without compromising RBAC/rate-limiting/alert dedup quality; **otherwise recommend Option A (Incremental REST Polling + ETag/cursor/live badge) as the frozen Week 7 primary transport**, while structuring Shreyash's frontend subscription hook (`useAlertStream` / `useRealtimeAlerts`) cleanly behind a transport interface so WebSocket drop-in in Day 47 (if approved) or Phase 3 requires zero UI refactor.

---

## 5. PostgreSQL + Redis Failure Recovery & Consistency Design

| Scenario | Required Week 7 Behavior |
|---|---|
| **Redis Unavailable on Alert Creation** | Do **NOT** fail open into duplicate Alerts! Compute `dedup_hash` in Python -> attempt Redis `GET`/`SET NX EX` -> on Redis timeout/error, log warning cleanly and fall back directly to PostgreSQL atomic `INSERT INTO alerts (...) ON CONFLICT (dedup_hash) DO UPDATE SET count = alerts.count + 1, ...` inside a safe transaction/savepoint so PostgreSQL `UNIQUE (dedup_hash)` enforces zero duplicate buckets! |
| **Redis Flushed / TTL Drift vs PostgreSQL** | `alerts.dedup_hash` remains canonical in PostgreSQL even after Redis flush; if Redis misses for a still-active window bucket, PostgreSQL conflict recovery locates the open/recent alert row (or computes next bucket cleanly) and re-warms Redis `{dedup_hash -> alert_id}` with remaining TTL. |
| **Out-of-Order / Late-Arriving Detections** | Bucket is derived deterministically from normalized event timestamp (`event_timestamp -> source_event_ref.timestamp -> created_at`), **not** DB insert clock (`now()`), ensuring delayed Kafka replay lands in its true historical bucket when within dedup lookup window. |
| **Multi-Detection Triggering Same Event / Bucket** | `detection_results` holds per-detector unique rows (`uq_detection_results_event_detector`); each distinct rule creates/updates its own `(detector_id, host, bucket)` Alert (`Alert` 1 : N `DetectionResult` inside that bucket). |
| **Alert Creation Fails Mid-Ingestion** | Preserve Week 6 isolation invariant (`detection_results`, `normalized_events`, `raw_event_envelopes` are NEVER rolled back if downstream Alert/Incident creation fails); log sanitized error and expose safe backfill/reprocess service method on `DetectionResult` rows lacking `alert_id` linkage. |
| **Concurrent Incident Grouping Race** | Use PostgreSQL `UNIQUE` active bucket key (e.g., `(host_lower, rule_family, window_bucket)`) or advisory lock / retry-on-`23505` savepoint when opening vs joining an active 15-minute Incident so concurrent alerts never spawn two overlapping active incidents for the same cluster. |
| **Rate-Limit Redis Outage** | Explicitly decide in Day 43 ADR (`fail-open` with sanitized alert log on read endpoints vs strict fallback in-memory short window for `/auth/login` brute-force protection). |

---

## 6. 7-Day Master Cross-Developer Schedule (Days 43â€“49)

| Day | DJ (Backend / DB / Infra / Security) | Pranjal (Security Pipeline Logic / Rules-to-Alerts / QA) | Shreyash (Frontend / Contracts / UX / Browser E2E) | Daily Integration Gate |
|---|---|---|---|---|
| **Day 43** *(Gate & Design)* | Confirm Day 42 sign-off; cut `feature/dj/day43`; author Week 7 DB schema draft (`010+`), Auth/RBAC/CSRF/Rate-Limit ADR, Real-Time ADR (`WS` vs polling), and freeze REST + Alert/Incident schemas with Pranjal & Shreyash. | Reconcile `rule_family` mapping from Sigma UUID `rule_metadata.logsource`, `min_severity_to_alert`, Dedup key edge cases (`source_event_ref.host` + timestamp fallback), and Incident grouping security spec; define Day 44+ test fixtures. | Confirm Day 43 real-time protocol with DJ; audit & reconcile `frontend/src/types/index.ts` (`Alert`, `Incident`, `AlertStatus`, `IncidentStatus`, `PipelineStats`, `AuthUser`); draft `/alerts`, `/incidents`, `/dashboard`, `/events` UI wireframes/contracts. | **Gate 43:** Day 42 formal acceptance recorded; ADRs (Auth/RBAC, Real-time, `rule_family`, Status enums, Test compat) signed off cleanly. Zero app code conflicts. |
| **Day 44** *(Foundations & Contracts)* | Implement Migrations `010+` (`alerts`, `alert_lifecycle_history`, `incidents`, `incident_alerts`, `incident_lifecycle_history`, `users`/`auth`, `audit_logs`, `command_line`/`domain` GIN FTS indexes), SQLAlchemy ORM models, and repository/session registration (`db/session.py`). | Implement pure domain Alert transformation (`detection_result_to_alert_candidate`), deterministic `compute_alert_dedup_hash()`, and `derive_rule_family()` in `app/alerts/` / `app/incidents/`; author multi-source dedup & grouping corpus fixtures. | Update `src/types/index.ts` contracts + pure normalizers/sanitizers (`Alert`, `Incident`, `AuthUser`, `PipelineStats`) in `src/lib/api.ts`; add RBAC role guards (`Read-Only` vs `Analyst` view helpers) + typed API client methods & Jest contract unit tests. | **Gate 44:** Postgres migrations `001â€“010+` pass idempotently on clean + existing DB; shared backend/frontend DTO contracts match 1:1. |
| **Day 45** *(Dedup, Grouping, Auth & Search)* | Implement Redis Level-3 alert dedup + PG conflict fallback, `IncidentGroupingService` (`15m` window, `host` + `rule_family`), `AlertLifecycle`/`IncidentLifecycle` FSMs, JWT/bcrypt Auth + RBAC + Audit logger + Redis Rate limiter (`REQ-RATE-001/002`), and FTS query optimization in `events/repository.py`. | Write unit & adversarial integration tests for Alert dedup (hit increments `count`, miss creates row, fallback timestamps, missing host), Incident grouping boundaries (`14m59s` join vs `15m01s` split, terminal closed/false_positive non-merge), and FTS search accuracy (`command_line`, `domain`). | Upgrade `/events` with server-backed full-text `command_line`/`domain` search & source/IP/severity/time filters (`/api/v1/events`); implement `/login` + authenticated session/token storage + role-aware `Sidebar`/`TopNav` + unauthorized/429 handling tests. | **Gate 45:** Dedup math, Incident grouping FSM, FTS indexes, and Auth/RBAC services pass unit + PG/Redis tests. |
| **Day 46** *(REST APIs & Triage Views)* | Expose & test `/api/v1/events`, `/api/v1/events/{event_id}`, `/api/v1/alerts`, `/api/v1/alerts/{alert_id}`, `/api/v1/alerts/{alert_id}/status`, `/api/v1/incidents`, `/api/v1/incidents/{incident_id}`, `/api/v1/incidents/{incident_id}/status`, and `/api/v1/stats/pipeline` with full Pydantic validation (`REQ-INPUT-001`), RBAC (`Analyst`+ mutations), audit entries & rate limits. | Validate REST API security enforcement: test `Read-Only` vs `Analyst` vs `Senior Analyst` permissions (`403`), invalid status transitions (`409`/`422`), SQLi/FTS injection payloads (`REQ-INPUT-011`), unbounded `limit=0`/`9999` rejections, and secret/path redaction across Alerts & Incidents. | Build `/alerts` real-time-ready triage queue, severity/status/host filters, linked-event inspector, status update actions (`acknowledged`/`closed`/`false_positive`) with RBAC button states & optimistic/conflict error recovery; add RTL/Jest coverage. | **Gate 46:** Every required Week 7 REST endpoint returns verified schemas & error codes; frontend `/events` and `/alerts` integrate cleanly against live backend. |
| **Day 47** *(Pipeline Wiring & Realtime)* | Wire `AlertGenerationService` + `IncidentGroupingService` cleanly into `DetectionResultPipelineService` hook chain (fault-isolated, HTTP + Kafka bridge parity) + optional `autosoc.alerts` Kafka publish; implement `?since=` incremental alert delivery + authenticated `/ws/alerts` (if Day 43 ADR chose WS) with Redis Pub/Sub & reconnect cleanup. | Execute detection -> alert -> incident accuracy tests across realistic attack & benign replay sequences (confirm benign 32-event corpus emits 0 alerts, Sysmon/Zeek/Suricata/Auth detections generate accurately enriched Alerts & clustered Incidents, no cross-host bleed). | Build `/incidents` case management UI (grouped alerts, affected hosts/users, MITRE tags, timeline, status FSM transitions); upgrade `/dashboard` with live `PipelineStats` cards & real-time alert stream (banner/reconnect/degraded recovery) driven by confirmed transport. | **Gate 47:** End-to-end automated flow (`raw event -> normalized -> Sigma detection -> Alert dedup -> Incident -> Realtime dashboard`) succeeds with latency within target. |
| **Day 48** *(Adversarial Security & Polish)* | Run live failure-injection & concurrency tests (Redis outage during dedup bursts, PG conflict races, rate-limit `429 + Retry-After`, CSRF check/header verification, WS pre-accept auth abuse tests, `EXPLAIN ANALYZE` on FTS `command_line`/`domain` queries) and fix all backend findings. | Conduct Week 7 security pipeline sign-off audit across prompt-injection/XSS string survival (malicious `command_line`/`domain`/`user`), RBAC privilege escalation checks, audit-log tamper/append completeness, and verify zero Week 4â€“6 regression. | Run frontend adversarial Jest tests (XSS payloads in alert titles/command lines, aborted polls/WS drops, `401`/`403`/`429`/`500` UX states), fix responsive issues at `1440Ã—900` / `768Ã—1024` / `390Ã—844`, and complete WCAG keyboard/aria audit. | **Gate 48:** Zero open critical/high security defects; responsive & accessible UI passes Jest, `tsc`, `eslint`, `next build`. |
| **Day 49** *(Week 7 E2E Closeout)* | Reconcile `integration/day49` across DJ/Pranjal/Shreyash branches, run full Docker Compose multi-container parity (`postgres`, `redis`, `kafka`, `qdrant`), full backend pytest suite + live PG/Redis/Kafka E2E, and document Week 7 closeout report. | Re-verify complete Week 4â€“7 security invariants, zero Phase 3 spillover, 40-rule + Alert/Incident E2E corpus replay, and co-sign Week 7 Security Closure Checklist in integration report. | Execute full interactive live Chromium/Chrome CDP E2E test suite across `/login`, `/dashboard`, `/events`, `/detections`, `/alerts`, `/incidents` (live ingestion -> realtime alert -> triage mutation -> incident progression -> refresh/RBAC persistence) and fix UI issues. | **Gate 49 (Week 7 / Phase 2 Closeout):** 100% backend + frontend suites pass; live Compose + Browser E2E passes; Phase 2 formally ready for maintainer sign-off prior to Day 50 Phase 3 start. |

---

## 7. Cross-Developer Dependency Map

```
Day 43 Acceptance & ADRs (All 3)
   â”œâ”€â”€â–¶ DJ Migration 010+ & Auth/RBAC (Days 44â€“45) â”€â”€â–¶ Pranjal Security/DB Corpus Tests (Days 45â€“48)
   â”œâ”€â”€â–¶ Pranjal Dedup & Rule-Family Domain Logic (Day 44) â”€â”€â–¶ DJ Alert/Incident Services & Hook Wiring (Days 45â€“47)
   â”œâ”€â”€â–¶ Frozen Backend Alert/Incident/Auth/Stats DTOs (Day 43â€“44) â”€â”€â–¶ Shreyash Types, API Client, /login, /alerts, /incidents, /dashboard (Days 44â€“47)
   â””â”€â”€â–¶ Confirmed Realtime Protocol + Endpoints (Days 43, 46â€“47) â”€â”€â–¶ Shreyash Live Feed & Day 49 Interactive Browser E2E (Days 47â€“49)
```

---

## 8. Key Risks & Mitigations

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| **Auth/RBAC breaks 903 existing Day 6â€“42 backend tests** | High | High | Lock exact Week 7 test/auth boundary in Day 43 Security ADR (e.g., standard authenticated test client fixtures or scoped config default explicitly reviewed by team). |
| **`detector_id` UUID breaks naive "2-segment namespace" grouping** | High (Confirmed) | High | Reconcile `derive_rule_family()` using `rule_metadata.logsource` (`product`/`category`) + non-UUID fallback on Day 43 before writing Incident schema. |
| **Frontend Phase 1 draft `AlertStatus` / `IncidentStatus` mismatch** | High (Confirmed) | Medium | Freeze snake_case DTOs & canonical enums (`open/acknowledged/closed/false_positive` and `new/investigating/contained/closed/false_positive`) on Day 43; update `src/types/index.ts` on Day 44. |
| **Redis failure causes duplicate Alerts or dropped Alert counts** | Medium | High | Enforce PostgreSQL `UNIQUE (dedup_hash)` transactional upsert fallback so Postgres guarantees correctness even when Redis is unreachable. |
| **Full-text search degrades performance or risks SQL injection** | Medium | High | Use PostgreSQL parameterized `websearch_to_tsquery` / `plainto_tsquery` + GIN indexes (`tsvector` + optional `pg_trgm`) â€” zero raw SQL string interpolation. |
| **WebSocket implementation overruns Week 7 budget** | Medium | High | Require `GET /api/v1/alerts?since=` baseline unconditionally; approve `/ws/alerts` on Day 43 only with scoped ticket-auth + Redis Pub/Sub commitment. |
| **Chrome DevTools still unavailable on integration host** | Medium | Medium | Resolve Chrome vs Edge Chromium CDP verification policy cleanly in Day 42 gate before Day 49 closeout. |

---

## 9. Explicit Week 7 Scope Exclusions (Deferred to Phase 3+, Starting Day 50)

Strictly **prohibited** in Week 7 (`Days 43â€“49`):
- ML-based anomaly/classification scoring models (`ml_classification`, `ml_anomaly` active runtime).
- External Threat Intelligence API enrichment feeds (VirusTotal, MISP, OpenCTI, Shodan live calls).
- LLM / LangGraph triage execution (`llm_triage_summary` and `llm_recommended_actions` schema fields on `Incident` remain nullable `null` / `[]` placeholders only).
- Qdrant RAG ingestion or playbook vector retrieval.
- Neo4j attack graph construction.
- Automated host containment / firewall blocking / SOAR playbooks (incident status `"contained"` represents analyst workflow tracking only, never automated enforcement).
- Additional production endpoint telemetry agents beyond existing dataset/lab ingestion contracts.
