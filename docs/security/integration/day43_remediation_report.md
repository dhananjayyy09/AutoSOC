# AutoSOC Day 43 — Integration Remediation & Limitation Resolution Report

**Role:** Central Integration Engineer & QA Lead  
**Project Position:** Phase 2 — Security Data Layer | Week 7, Day 1 (Project Day 43 Remediation)  
**Accepted Day 42 Baseline:** `a4edfb5` (`merge: integrate AutoSOC Day 42`, parent `509ba25` `integration/day42`)  
**Evaluated Integration Base (`HEAD`):** `develop` at `bdac221` (`merge: integrate Day 43 feature branches`)  
**Prior Integration Audit:** [day43_integration_report.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/integration/day43_integration_report.md)  
**Remediation Status:** `REMEDIATION_BLOCKED_PENDING_APPROVAL` *(All Priority A–D & Priority H code/contract/test/doc remediations implemented and passing full regression suites; Day 44 DB/runtime/route work remains blocked pending explicit sign-off on unresolved Section 9 Operational Policy Decisions, Section 10 Realtime Cursor ADR, and Section 11 Auth/RBAC Package Approval.)*

---

## 1. Executive Summary

This remediation pass resolved the technical inconsistencies discovered in `develop` (`bdac221`) during [day43_integration_report.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/integration/day43_integration_report.md) across `11` modified tracked files while strictly honoring Phase 2 boundaries (`0` Day 44 SQL migrations, `0` new mounted HTTP/WebSocket routes, `0` Phase 3 AI/ML/SOAR additions, and `SIGMA_DETECTION_ENABLED = False`).

Key technical remediations delivered and verified:
- **Priority A (Single Canonical Dedup Hash):** Eliminated the conflicting `build_alert_dedup_hash()` duplicate and removed the unapproved `|` separator in `compute_alert_dedup_hash()`, standardizing on exact delimiter-free concatenation `sha256(detector_id + host + floor(timestamp / dedup_window_seconds))` with strict TZ-aware UTC parsing, FQDN-normalized hosts, and negative test verification proving legacy `|`-delimited hashes diverge.
- **Priority B (Centralized Redis Key & Exact TTL Contract):** Standardized on `autosoc:dedup:alert:<hash>` (`ALERT_DEDUP_REDIS_PREFIX` / `ALERT_DEDUP_REDIS_KEY_PREFIX`, aligned with `DEDUP_RAW_HASH_PREFIX = "autosoc:dedup:raw_hash"` in [redis_client.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/services/redis_client.py)), added `resolve_alert_dedup_redis_ttl()`, and added `AlertDedupInput.build_redis_cache_entry()` guaranteeing Redis TTL equals `dedup_window_seconds` (`1..86400`, default `300`).
- **Priority C (Deterministic Rule-Family Derivation Across All 40 Sigma Rules):** Implemented `derive_rule_family()` in [dedup_contract.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/alerts/dedup_contract.py#L225) using `rule_metadata["logsource"]` (`(product, service, category)` -> `sigma:<joined>`) for Sigma/UUID rules—never colliding on the shared `6d4a8e21-8f2c` UUID prefix—with safe per-UUID fallback (`sigma:unmapped.<canonical_uuid>`) when metadata is absent and 2-segment lowercase extraction (`det-auth`, `det-dns`, `det-net`) for Day 28 `DET-*` rules.
- **Priority D (Single Canonical Backend/Frontend Wire DTOs & Normalizers):** Consolidated duplicate DTO sets (`AlertContractResponse`, `PipelineThroughputStatsResponse`, `AlertSortField`, `IncidentContractResponse`, `IncidentContractDetailResponse`, `IncidentSortField` removed cleanly) to ONE canonical `AlertResponse`/`AlertDetailResponse`/`IncidentResponse`/`IncidentDetailResponse`/`PipelineStatsResponse` contract across backend Pydantic models and [frontend/src/types/index.ts](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/frontend/src/types/index.ts), and updated `normalizeProvisionalAlert`, `normalizeProvisionalIncident`, `normalizePipelineStatsResponse`, and `buildAlertsQueryString` in [frontend/src/lib/api.ts](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/frontend/src/lib/api.ts).
- **Priority E–H (Policy Decision Table, Polling Cursor Spec, Auth Gap Assessment, Config Documentation):** Added all `7` optional `SIGMA_*` overrides to [.env.example](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/.env.example#L70-L77) with safe `false` defaults and documented all unresolved Day 44 gating decisions clearly below.

---

## 2. Git Baseline & Modified Working Tree Inventory

- **Evaluated Base Commit (`HEAD`):** `develop` at `bdac221` (atop formally accepted Day 42 baseline `a4edfb5`), with `integration/day43` (`2c252ec`) and `origin/develop` (`fb35941`) untouched.
- **Repository Hygiene:** `0` commits made, `0` branches reset or deleted, `0` stashes altered (`stash@{0}` and `stash@{1}` preserved intact).
- **Modified Files (`11` tracked files, all Day 43 contract/test/config remediation):**
  1. [backend/app/alerts/dedup_contract.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/alerts/dedup_contract.py)
  2. [backend/app/alerts/_contract_utils.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/alerts/_contract_utils.py)
  3. [backend/app/alerts/schemas.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/alerts/schemas.py)
  4. [backend/app/alerts/__init__.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/alerts/__init__.py)
  5. [backend/app/incidents/schemas.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/incidents/schemas.py)
  6. [backend/app/incidents/__init__.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/incidents/__init__.py)
  7. [backend/tests/test_day43_week7_contracts.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/tests/test_day43_week7_contracts.py)
  8. [frontend/src/types/index.ts](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/frontend/src/types/index.ts)
  9. [frontend/src/lib/api.ts](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/frontend/src/lib/api.ts)
  10. [frontend/src/__tests__/day43-week7-contracts.test.ts](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/frontend/src/__tests__/day43-week7-contracts.test.ts)
  11. [.env.example](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/.env.example#L70-L77)
- **Protected Artifacts Verified Untouched (`git diff --name-only bdac221` empty):** `ChangeLog.md`, `Decisions.md`, `Flow.md`, [backend/app/db/migrations](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/db/migrations) (`001`–`009` only), `backend/app/detection/rules_sigma/` (`40` YAML files), and [docs/security/weekly-plans](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/weekly-plans).

---

## 3. Priority A — Single Canonical Alert Deduplication Formula

- **Conflict Removed:** Deleted the competing `build_alert_dedup_hash()` function previously in `app/alerts/schemas.py` (`git grep` confirmed `0` external callers) and fixed `compute_alert_dedup_hash()` in [dedup_contract.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/alerts/dedup_contract.py).
- **Locked Formula:**
  ```python
  bucket = math.floor(utc_epoch_seconds / dedup_window_seconds)
  dedup_hash = sha256(f"{canonical_detector_id}{canonical_host}{bucket}".encode("utf-8")).hexdigest()
  ```
  *(Default `dedup_window_seconds = 300`; allowed bounded range `1..86400`.)*
- **Normalization & Boundary Guarantees Verified:**
  - `normalize_canonical_detector_id`: trims whitespace, preserves `DET-AUTH-001` casing, lowercases RFC 4122 UUIDs (`6D4A...` == `6d4a...`), rejects empty strings, control characters, whitespace, leading `-`, `|`, and lengths `> 128`.
  - `normalize_alert_host`: supports optional `fallback_ref_host`, lowercases, trims outer whitespace, strips trailing FQDN dot, rejects sentinels `{"-", "(empty)", "null", "none", "n/a", "na", "unknown", "unset"}` unless caller explicitly opts into `allow_unknown_sentinel=True`.
  - `parse_utc_epoch_seconds`: requires timezone-aware ISO 8601 (`Z` or `±HH:MM`) or tz-aware `datetime`; proves `2026-06-15T15:34:59+05:30` produces the exact same SHA-256 digest as `2026-06-15T10:00:01Z`, while `1970-01-01T00:04:59Z` (`bucket = 0`) and `1970-01-01T00:05:00Z` (`bucket = 1`) produce distinct hashes.
  - **Negative Regression Assertion:** [test_day43_week7_contracts.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/tests/test_day43_week7_contracts.py) explicitly verifies `compute_alert_dedup_hash(...) != sha256(f"{d}|{h}|{b}")`.

---

## 4. Priority B — Centralized Redis Key Contract, TTL Binding & Failure Boundaries

- **Canonical Constants & Helpers ([dedup_contract.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/alerts/dedup_contract.py)):**
  - `ALERT_DEDUP_REDIS_PREFIX = "autosoc:dedup:alert"`
  - `ALERT_DEDUP_REDIS_KEY_PREFIX = "autosoc:dedup:alert:"`
  - `build_alert_dedup_redis_key(dedup_hash)` emits `autosoc:dedup:alert:<64-char-lowercase-hex>`.
  - `resolve_alert_dedup_redis_ttl(dedup_window_seconds)` validates `1..86400` (rejecting booleans/strings) and returns the exact window TTL.
  - `AlertDedupInput.build_redis_cache_entry()` returns `(canonical_redis_key, exact_ttl_seconds)` ensuring cache TTL always equals `dedup_window_seconds` (`300` by default; `600` if configured for `600s` window).
- **Convention Proof:** Verified in [redis_client.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/services/redis_client.py) that existing ingestion dedup constants use `DEDUP_RAW_HASH_PREFIX = "autosoc:dedup:raw_hash"` and `DEDUP_SOURCE_EVENT_ID_PREFIX = "autosoc:dedup:source_event_id"`, confirming `autosoc:dedup:alert:<hash>` matches AutoSOC's platform-wide `<prefix>:dedup:<entity>` standard.
- **Documented Runtime Failure & DB Uniqueness Boundaries (For Day 44 `AlertGenerator` & `010_create_alerts.sql`):**
  1. Redis dedup cache is an **acceleration layer only** — on Redis unavailability/miss (fail-open diagnostics via `RedisService`), PostgreSQL `UNIQUE (dedup_hash)` in Migration `010` remains the authoritative concurrency-safe deduplication constraint via atomic `INSERT ... ON CONFLICT (dedup_hash) DO UPDATE`.
  2. No live Redis or Postgres alert persistence code was added in Day 43 (`0` alert tables exist yet).

---

## 5. Priority C — Deterministic `derive_rule_family()` Across All 40 Sigma YAML Rules

- **Implemented Helper:** `derive_rule_family(*, detector_type=None, detector_id, rule_metadata=None)` in [dedup_contract.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/alerts/dedup_contract.py#L225).
- **Derivation Behavior:**
  1. Explicit `rule_metadata["rule_family"]` override (validated via `validate_rule_family_token`) if provided cleanly.
  2. Sigma / RFC 4122 UUID detectors (`detector_type == "rule_sigma"` or UUID `detector_id`): reads `rule_metadata["logsource"]` in canonical order `(product, service, category)` and emits `sigma:<joined_tokens>` (e.g., `sigma:zeek.dns`, `sigma:zeek.conn`, `sigma:zeek.ssl`, `sigma:zeek.http`, `sigma:zeek.files`, `sigma:suricata.alert`, `sigma:linux.sudo`, `sigma:windows.security`, `sigma:windows.process_creation`, `sigma:windows.sysmon.process_access`, `sigma:windows.sysmon.registry_set`, `sigma:windows.sysmon.registry_add`, `sigma:windows.sysmon`, `sigma:authentication`, `sigma:dns`, `sigma:network_connection`). Never splits Sigma UUIDs by prefix (`6d4a8e21-8f2c`).
  3. Missing or empty `logsource`: falls back deterministically to `sigma:unmapped.<canonical_uuid>` so distinct unmapped rules never collapse together.
  4. Legacy Day 28 deterministic rules (`DET-AUTH-001`, `DET-AUTH-002`, `DET-DNS-001`, `DET-NET-001`): extracts up to the first two lowercase hyphen segments (`det-auth`, `det-dns`, `det-net`).
- **Empirical Verification:** Executed `SigmaDetectionEngine.from_directory()` loading **all `40/40` real Sigma YAML rules** (`report.issue_count == 0`, `len(engine.invalid_rule_errors) == 0`) plus `build_default_rule_registry()` across all `4` Day 28 deterministic rules inside `test_derive_rule_family_all_sigma_catalog_rules_and_legacy_rules`.

---

## 6. Priority D — Single Canonical Wire DTOs & Frontend Normalizer Consolidation

| Layer | Consolidated Canonical Symbols | Removed Duplicate / Conflicting Symbols | Verified Key Parity Additions |
|---|---|---|---|
| **Backend Alerts** ([alerts/schemas.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/alerts/schemas.py)) | `AlertResponse`, `AlertDetailResponse`, `AlertListResponse`, `AlertQueryParams`, `AlertSortFieldEnum`, `AlertStatusEnum`, `AlertStatusUpdateRequest`, `AlertStatusUpdateResponse`, `AlertDedupInput`, `PipelineStatsResponse` *(plus preserved `LegacyDetectionAlert` alias for `app.detection.schemas.Alert`)* | `AlertContractResponse`, `AlertSortField`, `PipelineThroughputStatsResponse`, `build_alert_dedup_hash` | Added `confidence` (`0.0..1.0`, bool & NaN/Inf rejected via `reject_boolean_or_nonfinite_float`), `detector_version`, `event_ids`, `detection_result_ids`, `evidence`, `matched_indicators`, `mitre_*`, `explanation`, `metadata`, canonical `rule_family` validation |
| **Backend Incidents** ([incidents/schemas.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/incidents/schemas.py)) | `IncidentResponse`, `IncidentDetailResponse`, `IncidentListResponse`, `IncidentQueryParams`, `IncidentSortFieldEnum`, `IncidentStatusEnum`, `IncidentStatusUpdateRequest`, `IncidentStatusUpdateResponse` | `IncidentContractResponse`, `IncidentContractDetailResponse`, `IncidentSortField` | Added `summary`, `alert_ids`, `event_ids`, `affected_users`, `mitre_*`, `timeline`, `closed_at`; `_enforce_phase2_invariants` rejects non-null `llm_triage_summary` or non-empty `llm_recommended_actions` |
| **Frontend Types** ([types/index.ts](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/frontend/src/types/index.ts)) | `AlertResponse` (`type Alert = AlertResponse`), `AlertDetailResponse`, `AlertQueryParams`, `AlertListResponse`, `IncidentResponse` (`type Incident = IncidentResponse`), `IncidentDetailResponse`, `IncidentQueryParams`, `PipelineStatsResponse` | Legacy divergent standalone `Alert`/`Incident` shapes | Exact `snake_case`, numeric `severity: 1..5`, finite `confidence`, `rule_family`, canonical `first_seen`/`last_seen`/`assigned_to`, inert Phase 3 placeholders |
| **Frontend Normalizers & Builders** ([lib/api.ts](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/frontend/src/lib/api.ts)) | `normalizeProvisionalAlert()`, `normalizeProvisionalIncident()`, `normalizePipelineStatsResponse()`, `buildAlertsQueryString()` | Legacy `Alert`/`Incident` normalizer mismatch | Rejects NaN/out-of-range `confidence`, invalid `dedup_hash`, non-null `llm_triage_summary`, non-empty `llm_recommended_actions`, prototype keys; validates `rule_id` (`DETECTOR_ID_PATTERN`) & `rule_family`; redacts credentials inside `evidence`, `explanation`, `title`, `summary`, `notes` |

*(Confirmed via `test_day43_extended_contract_dtos_and_query_bounds` that none of the removed duplicate symbols remain exported on `app.alerts` or `app.incidents`.)*

---

## 7. Alert & Incident FSM Alignment Summary

- **Alert Statuses (`open | acknowledged | closed | false_positive`):** Identical across backend `AlertStatusEnum` (`app.detection.schemas.AlertStatusEnum` re-export) and frontend `AlertStatus`. Valid forward transitions: `open -> acknowledged | closed | false_positive`, `acknowledged -> closed | false_positive`; terminal `closed` and `false_positive`.
- **Incident Statuses (`new | investigating | contained | closed | false_positive`):** Identical across backend `IncidentStatusEnum` and frontend `IncidentStatus`. Valid forward transitions: `new -> investigating`, `investigating -> contained | false_positive`, `contained -> closed`; terminal `closed` and `false_positive`.
- **Idempotency Consistency:** Both backend helpers (`is_valid_alert_transition`, `is_valid_incident_transition`) default `allow_idempotent=False` with explicit opt-in `allow_idempotent=True` (no silent duplicate `is_valid_alert_status_transition` divergence). Day 45–46 `PATCH .../status` endpoints must return explicit idempotency metadata (`status_updated_at` unchanged / `idempotent` semantics) when locked.

---

## 8. Host, Timestamp & Rule-Family Validation Coverage

- Verified across `62` backend unit/contract tests (`tests/test_day43_week7_contracts.py`):
  - **Host normalization:** whitespace trim, lowercase, trailing dot stripping, fallback host resolution when primary empty, rejection of `unknown`/`null`/`n/a`/`-`/`(empty)`/`unset` sentinels unless explicitly opted in.
  - **Timestamp strictness:** rejects naive ISO timestamps, booleans, ints/floats, pre-1970 values, control chars, and malformed higher-precedence candidates without masking corruption.
  - **Rule-family catalog coverage:** validates every one of the `40` real Sigma YAML rules via `SigmaDetectionEngine.from_directory()` and all `4` Day 28 deterministic rules via `build_default_rule_registry()`.

---

## 9. Operational Policy Decision Table *(Blocking Day 44 DB/Worker Start)*

These unresolved behavioral policies remain intentionally unimplemented until signed off by DJ, Pranjal, Shreyash, and the project maintainer:

| Policy ID | Decision Topic | Competing Options / Evidence | Proposed Default Recommendation | Impact If Unresolved | Approval Needed From |
|---|---|---|---|---|---|
| **POL-01** | `MIN_SEVERITY_TO_ALERT` threshold | Option A: `>= 1` (all detections including low-sev informational rules produce alerts)<br>Option B: `>= 2` (suppresses `severity=1` informational noise from operator alert queue) | Option B (`MIN_SEVERITY_TO_ALERT = 2` configurable in `Settings`, keeping `DetectionResult` persisted at `sev=1`) | Determines alert volume, Day 44 generator filter logic, and Day 42 benign-replay alert expectations | Pranjal + DJ + Maintainer |
| **POL-02** | Missing / Sentinel (`"unknown"`) host handling | Option A: Reject alert generation & record skip metric<br>Option B: Quarantine into ungrouped dead-letter/review queue<br>Option C: Opt into `allow_unknown_sentinel=True` inside bucket hash | Option A/B (Reject/quarantine unattributed detections from Incident grouping; never merge unrelated hosts under `"unknown"`) | Unattributed telemetry (`result_service.py` fallback `"unknown"`) could falsely suppress or merge unrelated hosts | Pranjal + DJ |
| **POL-03** | Alert severity aggregation on duplicate dedup hit | Option A: `GREATEST(alerts.severity, EXCLUDED.severity)` (`max`)<br>Option B: Keep initial severity immutable | Option A (`max(existing, incoming)` monotonically escalates severity without downgrading high-sev escalations) | Day 44 `010_create_alerts.sql` `ON CONFLICT` upsert clause cannot be finalized cleanly | DJ + Pranjal |
| **POL-04** | `DetectionResult` replay idempotency | Option A: Enforce unique `alert_detection_links(detection_result_id)` so replaying the same `detection_id` is a no-op (zero extra `detection_count` increment)<br>Option B: Pure Redis/PG hash increment per processing call | Option A (track `detection_result_id` uniqueness link so Kafka/worker retries do not inflate `detection_count`) | Duplicate delivery on Kafka consumer rebalance inflates alert counts & triggers false escalation | DJ + Pranjal |
| **POL-05** | Incident `15m` (`900s`) grouping anchor | Option A: Fixed window anchored to `first_seen` (`incident.first_seen + 900s`)<br>Option B: Sliding window anchored to `last_seen` (`alert.last_seen - incident.last_seen <= 900s`) | Option A (`first_seen + 900s` bounded window prevents indefinite incident chaining during slow-drip campaigns) | Directly governs Day 44 `011_create_incidents.sql` query & worker merge predicates | Pranjal + DJ + Shreyash |

---

## 10. Realtime Polling Contract & WebSocket Deferred ADR

### Canonical Week 7 Polling Baseline (`GET /api/v1/alerts?since=<utc_iso>`)
Aligned with `AlertQueryParams.since` ([alerts/schemas.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/alerts/schemas.py)) and `buildAlertsQueryString` ([lib/api.ts](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/frontend/src/lib/api.ts)):
- **Transport:** Authenticated HTTPS/HTTP `GET /api/v1/alerts` polling (visibility-aware interval backoff + `AbortController` cancellation already built in `use-api-request.ts`).
- **Cursor Semantics (For Day 46 Implementation Lock):**
  - Filter predicate compares strict UTC timestamp normalized to Z (`2026-12-05T14:00:00.000Z`) against `updated_at >= since` (or explicit tie-breaker ordering `(updated_at ASC, alert_id ASC)` / `last_seen`) rather than creation-only `created_at` so status transitions and dedup count bumps are observed on incremental polls.
  - Recommend `2s` conservative lookback overlap or monotonic `(updated_at, alert_id)` tie-breaker + bounded `limit <= 100` (`has_more` triggers immediate next-page drain before returning to idle poll interval).
  - Unauthenticated calls must fail cleanly (`401`/`404`, zero mock fallback) once Auth/RBAC lands.
- **Why `/ws/alerts` Remains Deferred:** Real-time WebSockets remain unapproved and unimplemented in Day 43. Introducing `/ws/alerts` requires a signed ADR specifying single-use pre-accept Redis WebSocket tickets (`POST /api/v1/auth/ws-ticket`), strict `Origin` header validation, zero URL query JWT tokens, Redis Pub/Sub multi-worker fanout, and `?since=` catch-up reconciliation on reconnect.

---

## 11. Auth, RBAC, Rate-Limit, Audit & CSRF Security Gap Assessment

- **Verified Current Repository Posture:**
  - [backend/app/auth/__init__.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/auth/__init__.py) and [backend/app/audit/__init__.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/audit/__init__.py) are empty placeholder packages (`0` bytes).
  - [backend/requirements.txt](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/requirements.txt) currently contains `fastapi==0.103.2`, `uvicorn==0.23.2`, `pydantic==2.4.2`, `pydantic-settings==2.0.3`, `pytest==7.4.2`, `httpx==0.25.0`, `sqlalchemy[asyncio]==2.0.21`, `asyncpg==0.28.0`, `redis==5.0.1`, `qdrant-client==1.6.2`, `confluent-kafka==2.3.0`, `tzdata==2026.5`, `pyyaml==6.0.4`, `pysigma==2.3.0` — **zero** JWT signing (`pyjwt` / `python-jose`) or password hashing (`argon2-cffi` / `passlib[bcrypt]`) libraries are installed.
  - [backend/main.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/main.py) mounts `RequestSizeLimitMiddleware`, `RequestLoggingMiddleware`, and `CORSMiddleware` (`allow_methods=["GET", "POST", "PATCH", "OPTIONS"]`, `allow_headers=["Content-Type", "Authorization", "X-Request-ID", "X-Correlation-ID"]`), and [api_v1_router](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/api/v1/router.py) mounts only `system`, `events`, `detections`, and `llm` with zero auth dependencies.
- **Dependency & Migration Requirements Before Day 45–46 Auth Implementation:**
  1. Approve Python auth dependencies (`pyjwt` + password hashing library `argon2-cffi` or `bcrypt`) in `requirements.txt`.
  2. Approve Migration `012` user/audit schema (`users`, `audit_logs`) matching frontend `AuthRole` (`admin | senior_analyst | analyst | read_only | service | agent`).
  3. **965-Test Baseline Compatibility Plan:** Adding mandatory JWT dependencies globally to existing Week 4–6 endpoints (`/events/*`, `/detections/*`) without an explicit test auth fixture or scoped opt-in/rollout strategy will break hundreds of existing unauthenticated `TestClient` calls in the Day 6–42 regression suite. Lock exact endpoint protection matrix (`Week 7 mutating/PII endpoints + opt-in auth fixture on Week 4–6 tests`) before editing existing routers.
  4. Backend HTTP `429` rate-limiting middleware and CSRF/cookie vs bearer-header enforcement remain Day 45 implementation tasks (frontend `Retry-After` `429` parsing and contextual `409` handling are already verified in `api.ts`).

---

## 12 & 13. Complete Limitation-to-Test Traceability Matrix (All 20 Day 43 Findings)

| # | Limitation (from Day 43 Report §15) | Status | Remediation / Resolution Summary | Verification Evidence |
|---|---|---|---|---|
| **1** | Kafka consumer contention during concurrent tests | `DEFERRED` | Sequential run passes cleanly; concurrent consumer-group isolation remains a Day 44+ test-harness task (`KAFKA_CONSUMER_GROUP_ID`). | Full backend pytest `965/965` passed sequentially |
| **2** | No Sigma individual detail endpoint | `OUT_OF_SCOPE` | Intentionally excluded from Week 6/Day 43 scope; `/rules/sigma` and `/rules/sigma/status` remain unchanged. | Route inspection (`26` routes) |
| **3** | Missing optional `SIGMA_*` overrides in `.env.example` | `FIXED` | Appended all `7` `SIGMA_*` settings matching `Settings.model_fields` with `SIGMA_DETECTION_ENABLED=false` and `SIGMA_FAIL_ON_INVALID_RULES=false`. | [.env.example](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/.env.example#L70-L77); `test_phase1_reliability_day18.py` (`5/5` passed) |
| **4** | Pagination assumption at `40` Sigma rules | `DEFERRED` | Documented assertion in `test_day39_detection_results_sigma_api.py#L737-L739`; passes cleanly at `40` YAML rules; update before adding rule #41. | `test_day39_detection_results_sigma_api.py` within `965/965` pass |
| **5** | Zeek `notice` fields unmapped | `DEFERRED` | Retained Phase 2 Week 6 Sigma field-map boundary (`SigmaUnsupportedRuleError` preserved intentionally). | `test_day42_week6_verification.py` within `965/965` pass |
| **6** | Stateful Zeek `conn` fields unmapped (`conn_state`, `history`, etc.) | `DEFERRED` | Stateful transport/behavioral fields intentionally excluded from Phase 2 feature extraction. | `test_day42_week6_verification.py` within `965/965` pass |
| **7** | Linux `su` unmapped | `DEFERRED` | Retained Week 6 logsource mapping boundary. | `test_day42_week6_verification.py` within `965/965` pass |
| **8** | Sysmon Event ID 8 thread-address fields unmapped | `DEFERRED` | Event ID 8 rule `4001` (`SourceImage`/`TargetImage`) works; thread-address fields remain unmapped. | `test_day42_week6_verification.py` within `965/965` pass |
| **9** | DNS response-size metrics unavailable | `DEFERRED` | Retained Week 6 `DnsFeatures` boundary. | `test_day42_week6_verification.py` within `965/965` pass |
| **10** | Chrome-specific browser verification unavailable | `DEFERRED` | No interactive UI pages wired in Day 43 remediation; Day 49 UI E2E carries browser CDP verification forward. | Day 43 UI scope boundary (`17/17` static pages built) |
| **11** | Tablet badge wrapping (`768x1024`) | `DEFERRED` | Inherited Week 6 UI layout behavior in [sigma-catalog-panel.tsx](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/frontend/src/features/detections/sigma-catalog-panel.tsx); outside Day 43 remediation. | Inherited Day 42 observation |
| **12** | Wide tables use internal horizontal scrolling | `OUT_OF_SCOPE` | Intentional responsive `overflow-x-auto` table containment design. | UI design decision preserved |
| **13** | Synthetic records remain in local DB | `OUT_OF_SCOPE` | Preserved local dev Postgres table state cleanly (`6` Week 4–6 tables, zero schema changes). | Live PG `pg_tables` query |
| **14** | Backend Week 7 endpoints and migrations not implemented | `BLOCKED` | Deliberately kept unimplemented in Day 43 (`001`–`009` only, zero `/alerts*` or `/incidents*` routes); unblocking requires Section 9 & Section 11 approvals. | `test_week6_contracts_and_runtime_surfaces_remain_untouched` + route check |
| **15** | RBAC / rate limiting / CSRF / audit incomplete | `BLOCKED` | Documented missing packages (`pyjwt`, password hashing), empty `app/auth` & `app/audit` packages, and `965`-test compatibility strategy in Section 11. | [requirements.txt](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/requirements.txt), `app/auth/__init__.py`, `app/audit/__init__.py` |
| **16** | Rule-family UUID collision (`6d4a8e21-8f2c-*`) | `FIXED` | Implemented `derive_rule_family()` using `rule_metadata["logsource"]` for Sigma/UUID rules, distinct `sigma:unmapped.<uuid>` fallback, and `det-*` 2-segment support. | `test_derive_rule_family_all_sigma_catalog_rules_and_legacy_rules` across all `40` real Sigma YAML rules + `4` Day 28 rules |
| **17** | Dedup hash separator mismatch (`+` vs `|`) | `FIXED` | Removed duplicate `build_alert_dedup_hash()` and removed `|` separator from `compute_alert_dedup_hash()`; added negative regression assertion that `|` digest differs. | `test_compute_alert_dedup_hash_matches_formula_and_window_boundaries`, `test_day43_dedup_hash_formula_boundaries_and_redis_key` |
| **18** | Redis key naming divergence | `FIXED` | Centralized `autosoc:dedup:alert:<hash>` constants/helpers and `AlertDedupInput.build_redis_cache_entry()` (`ttl == dedup_window_seconds`); documented fail-open + PG `UNIQUE` boundaries. | `test_compute_alert_dedup_hash_matches_formula_and_window_boundaries`, `test_compute_alert_dedup_bucket_and_redis_key_validation` |
| **19** | Dual DTO shapes & frontend normalizer lag | `FIXED` | Removed duplicate contract DTOs (`AlertContractResponse`, `IncidentContractResponse`, `PipelineThroughputStatsResponse`, etc.); aligned `AlertResponse`/`IncidentResponse`/`PipelineStatsResponse` and rewrote `normalizeProvisionalAlert` / `normalizeProvisionalIncident` / `buildAlertsQueryString`. | `test_day43_extended_contract_dtos_and_query_bounds` (`not hasattr` assertions), `day43-week7-contracts.test.ts` (`13/13`), `39/39` Jest suites |
| **20** | Branch tip mismatch (`develop` `bdac221` vs `integration/day43` `2c252ec`) & stale plan gate headers | `DEFERRED` | Preserved git commit/branch state and developer plan docs untouched per safety boundaries; ready for maintainer commit/sync upon review. | `git status --short`, protected-file diff check |

---

## 14. Verification Commands & Observed Results (After Final Code Edits)

Every command below ran **after** all final Python, TypeScript, config, and test edits completed:

1. **Backend Bytecode Compilation:**  
   `cd backend; .\.venv\Scripts\python.exe -m compileall -q app tests` -> **Exit `0`**
2. **Focused Day 43 Backend Contracts Suite:**  
   `cd backend; .\.venv\Scripts\python.exe -m pytest tests/test_day43_week7_contracts.py -v --tb=short -rs` -> **`62 passed in 12.46s`** (`0` failed, `0` skipped)
3. **Phase 1 Reliability & `.env.example` Validation:**  
   `cd backend; .\.venv\Scripts\python.exe -m pytest tests/test_phase1_reliability_day18.py -q --tb=short -rs` -> **`5 passed in 8.97s`** (`0` failed, `0` skipped)
4. **Full Backend Regression Suite:**  
   `cd backend; .\.venv\Scripts\python.exe -m pytest -q -rs --tb=short` -> **`965 passed in 663.43s (0:11:03)`** (`0` failed, `0` skipped)
5. **Frontend TypeScript Check:**  
   `cd frontend; npx tsc --noEmit` -> **Exit `0`** (`0` errors)
6. **Frontend ESLint Check:**  
   `cd frontend; npm run lint` -> **Exit `0`** (`0` errors, `0` warnings)
7. **Focused Day 43 Frontend Contract Jest Suite:**  
   `cd frontend; npx jest src/__tests__/day43-week7-contracts.test.ts --runInBand --no-cache` -> **`1 passed, 1 total` suite; `13 passed, 13 total` tests** in `9.679s` (`0` failed, `0` skipped)
8. **Full Frontend Jest Suite:**  
   `cd frontend; npm test -- --runInBand --no-cache` -> **`39 passed, 39 total` suites; `445 passed, 445 total` tests** in `113.628s` (`0` failed, `0` skipped)
9. **Frontend Next.js Production Build:**  
   `cd frontend; npm run build` -> Next.js `16.4.6` (Turbopack) compiled cleanly with **`17/17` static pages** prerendered
10. **Git Whitespace / Conflict Hygiene:**  
    `git diff --check bdac221` -> **Exit `0`** (no trailing whitespace or conflict markers)

---

## 15. Infrastructure, Database & Boundary Integrity Check

- **`docker compose ps`:** All `5` infrastructure containers healthy (`autosoc_kafka`, `autosoc_postgres`, `autosoc_qdrant`, `autosoc_redis`, `autosoc_zookeeper`).
- **`backend/verify.py` Live Health Checks:**
  - `Postgres: True (223.92ms)`
  - `Redis: True (1.4ms)`
  - `Qdrant: True (14.48ms)`
  - `Kafka: True (6.13ms)`
  - Standalone `docker compose exec -T redis redis-cli PING` -> `PONG`
- **Live PostgreSQL Public Schema Inspection:** Strictly the `6` Phase 2 Week 4–6 tables exist (`detection_lifecycle_history`, `detection_results`, `detections`, `event_enrichments`, `normalized_events`, `raw_event_envelopes`) across migrations `001`–`009`. Zero `alerts`, `incidents`, `users`, or `audit_logs` tables exist.
- **FastAPI Route & Config Guardrails:**
  - `Settings(_env_file=None).SIGMA_DETECTION_ENABLED` == `False`; runtime `settings.SIGMA_DETECTION_ENABLED` == `False`.
  - Exactly `26` routes mounted (`system`, `events`, `detections`, `llm`, `health`, `ready`, OpenAPI docs) — **zero** `/api/v1/alerts*`, `/api/v1/incidents*`, `/api/v1/stats/pipeline`, `/api/v1/auth*`, `/ws/*`, or root `/api/v1/events` routes.
  - Protected files (`ChangeLog.md`, `Decisions.md`, `Flow.md`, migrations `001`–`009`, `rules_sigma/*.yml`, `docs/security/weekly-plans/*.md`) verified completely untouched.

---

## 16. Remaining Blockers & Maintainer Sign-Off Recommendation

1. **What Is Unblocked & Verified:** Contract math (`sha256` delimiter-free dedup), centralized Redis key/TTL convention (`autosoc:dedup:alert:<hash>`), deterministic rule-family derivation (`derive_rule_family()` across all `40` Sigma rules + `4` Day 28 rules), single canonical `snake_case` backend/frontend DTOs + normalizers, and `.env.example` Sigma documentation are fully remediated and pass all `965` backend + `445` frontend tests plus Next.js build.
2. **What Still Blocks Day 44 Implementation (`REMEDIATION_BLOCKED_PENDING_APPROVAL`):**
   - Formal sign-off on **POL-01 through POL-05** (Section 9 Operational Policy Decision Table).
   - Written lock of **Section 10** (`GET /api/v1/alerts?since=` polling baseline vs deferred ticketed `/ws/alerts` ADR).
   - Written approval of **Section 11** (`requirements.txt` JWT/password-hashing additions, Migration `012` schema, and `965`-test auth rollout compatibility strategy).
   - Maintainer review/commit decision for these remediated edits on `develop` and branch fast-forward for `integration/day43`.
