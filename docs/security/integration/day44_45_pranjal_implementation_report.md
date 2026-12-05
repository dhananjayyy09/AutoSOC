# AutoSOC — Day 44 & Day 45 Implementation Report (Pranjal)
## Security Pipeline, Detection-to-Alert Integration, Rule Semantics & Security Validation

- **Developer Role:** Pranjal (Cybersecurity Telemetry, Event Normalization, Detection Engineering & Security Validation)
- **Project Position:** Phase 2 — Security Data Layer | Week 7, Days 44–45 *(Phase 2 closes Day 49; Phase 3 starts Day 50)*
- **Branch Name:** `feature/pranjal/day44-45`
- **Starting Commit:** `ae71479` (`merge: integrate Day 43 feature branches`, `develop` / `origin/develop`)
- **Ending Commit:** *None — uncommitted working tree per §9 Git rules (zero commits, pushes, merges, or resets executed)*
- **Master Reference:** [Week7_Implementation_Plan.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/weekly-plans/Week7_Implementation_Plan.md) | [Week7_Pranjal_Daily_Plan.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/weekly-plans/Week7_Pranjal_Daily_Plan.md)

---

## 1. Files Modified & Created

### Modified Files (`3`)
1. [backend/app/alerts/__init__.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/alerts/__init__.py) — Exported all Day 44 pure Detection-to-Alert mapping, eligibility, severity, host-conflict, and replay-idempotency coordinator symbols.
2. [backend/app/incidents/__init__.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/incidents/__init__.py) — Exported all Day 45 Incident grouping, window anchor, monotonic severity aggregation, and concurrency-safe reference store symbols.
3. [docs/security/weekly-plans/Week7_Pranjal_Daily_Plan.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/weekly-plans/Week7_Pranjal_Daily_Plan.md) — Added combined Day 44–45 implementation plan, dependencies, acceptance criteria, verification commands, and final execution log *(historical Day 42–43 audit records preserved intact; DJ's and Shreyash's plans untouched)*.

### New Files (`5`)
1. [backend/app/alerts/mapper.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/alerts/mapper.py) — Pure `DetectionResult` / `DetectionResultRecord` + `NormalizedEvent` mapping engine, verified severity validation & configurable `MIN_SEVERITY_TO_ALERT` eligibility, host precedence & conflict detector, strict UTC timestamp resolution, secret/path scrubbing, and protocol-driven `AlertDeduplicationCoordinator` (`AlertPersistenceStoreProtocol`, `AlertDedupCacheProtocol`, `InMemoryDurableAlertStore`, `InMemoryDedupRedisCache`).
2. [backend/app/incidents/grouping.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/incidents/grouping.py) — Deterministic Incident correlation engine (`same host + same rule_family + 900s window`), explicit `FIXED_FIRST_SEEN` vs `SLIDING_LAST_SEEN` window anchor modes, monotonic `max` severity aggregation (`aggregate_incident_severity`), terminal/frozen status guards (`closed`, `false_positive`, `contained`), chronological out-of-order merging, and `InMemoryDurableIncidentStore` / `IncidentGroupingCoordinator`.
3. [backend/tests/test_day44_detection_to_alert_security.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/tests/test_day44_detection_to_alert_security.py) — Day 44 security & replay test suite (`6` comprehensive test suites/functions covering DTO/ORM mapping, severity policy, host validation/conflicts, UTC offsets/boundaries, dedup math/Redis TTL, all `8` replay/failure-injection cases, and async/threaded concurrency).
4. [backend/tests/test_day45_incident_rule_family_and_security.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/tests/test_day45_incident_rule_family_and_security.py) — Day 45 security & rule-family test suite (`5` comprehensive test functions covering Incident grouping & anchors, out-of-order & concurrent severity aggregation, all `40` Sigma rules + `4` legacy rules + `64` cap + benign/malicious E2E chain, adversarial security/injection/pagination/leakage/RBAC posture checks, and all retained telemetry gap regressions).
5. [docs/security/integration/day44_45_pranjal_implementation_report.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/integration/day44_45_pranjal_implementation_report.md) — This Day 44–45 implementation report & traceability deliverable.

---

## 2. Verified `DetectionResult -> Alert` Field Mapping (§4.A)

Inspected directly in [detection/schemas.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/schemas.py#L100-L165), [detection/models.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/models.py#L150-L257), [detection/result_service.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/result_service.py#L73-L202), and [events/models.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/events/models.py#L58-L130):

| Target Alert Field | Authoritative Source | Missing in `DetectionResult` Alone? | Implemented Resolution & Sanitization (`app/alerts/mapper.py`) |
|---|---|---|---|
| `source_detection_id` / `latest_detection_result_id` | `DetectionResult.detection_id` | No | Lowercase canonical UUID v4 validated via `_UUID_V4_CANONICAL_RE`; appended uniquely to `detection_result_ids`. |
| `detector_id` | `DetectionResult.detector_id` | No | Validated via `normalize_canonical_detector_id()` (`1..128` chars, preserves `DET-*`, lowercases UUIDs, forbids control chars/`|`). |
| `rule_id` / `model_id` | Derived from `detector_id` + `detector_type` | No (`model_id` null for rules; `rule_id` null for ML) | `rule_id = detector_id[:64]` for `rule_sigma`/`correlation`, `None` for ML; `model_id = detector_id` for `ml_*`, `None` for rules. Zero invented IDs. |
| `rule_family` | `derive_rule_family(detector_type, detector_id, rule_metadata)` | Computed | Uses `rule_metadata["logsource"]` `(product, service, category)` -> `sigma:<joined>`, fallback `sigma:unmapped.<uuid>`, or 2-segment `det-*` for `DET-*` rules. |
| `source_event_ref` / `event_ids` | `DetectionResult.source_event_id` + `source_event_ref` | No | Validated UUID v4 consistency (`source_event_ref.event_id == source_event_id`); appended uniquely to `event_ids`. |
| `host` | `NormalizedEvent.host` -> `source_event_ref["host"]` | Partially (`DetectionResultRecord` has no top-level `host` column) | **Precedence:** `NormalizedEvent.host` (if optional joined row supplied) then `source_event_ref["host"]`. Rejects sentinels (`unknown`, `-`, `(empty)`, `null`, etc.) & flags conflicts (`host_conflict_detected`, strict reject option). |
| `event_timestamp` (`first_seen`/`last_seen`) | `DetectionResultRecord.event_timestamp` -> `source_event_ref["timestamp"]` -> `created_at` | `DetectionResult` DTO omits top-level `event_timestamp` (`source_event_ref.timestamp` present; ORM has nullable column) | Uses `resolve_alert_timestamp()` requiring explicit TZ offset (`Z` or `±HH:MM`); converts to UTC `YYYY-MM-DDTHH:MM:SS.sssZ` + float epoch seconds; never coerces naive timestamps. |
| `severity` | `DetectionResult.severity` | No | Integer `1..5` (`1=Informational .. 5=Critical`, bools rejected). Checked against configurable `min_severity_to_alert`. |
| `confidence` | `DetectionResult.confidence` | No | Finite float `0.0..1.0` (booleans, `NaN`, `Inf` rejected). |
| `rule_metadata` (`rule_name`/`title`) | `DetectionResult.rule_metadata` + `explanation_data["rule_title"]` | Optional (`{}` on non-Sigma/legacy rows) | Sanitized via `_sanitize_api_json_node(..., sanitize_source_path=True)` so `source_path` reduces strictly to basename and internal server/rule paths & secrets are scrubbed. |
| `evidence` | `DetectionResult.evidence` (`List[EvidenceItem]`) | No (may be `[]`) | Deep-copied, capped at `64` items, rejects embedded `raw_payload`/`raw_event`, redacts credentials/tokens/paths via `sanitize_detection_api_text()`. |
| `created_at` (`source_created_at`) | `DetectionResult.created_at` | No | Validated UTC ISO / TZ-aware datetime normalized to canonical Z timestamp; never fabricated. |
| `user`, `source_ip`, `destination_ip`, `destination_port`, `source_type` *(Context Enrichment)* | Linked `NormalizedEvent` (`normalized_event_row_id` FK) | **Yes — absent on `DetectionResult` alone** | Smallest compatible solution: optional `normalized_event` hydration in `detection_result_to_alert_candidate()` (or DJ's `normalized_events` FK join at persistence time) cleanly populates sanitized `user`, IPs, port, and `source_type` without inventing values (`None` when unjoined). |

---

## 3. Security Policy Verification & Open Approval Items (§4.B–E & §5.A–B)

### 3.1 Severity Scale & Alert Eligibility (`DEFAULT_MIN_SEVERITY_TO_ALERT = 2`)
- **Verified Meaning:** Across [detection/schemas.py#L127](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/schemas.py#L127), `SIGMA_LEVEL_TO_SEVERITY` ([sigma_pipeline.py#L66-L72](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/sigma_pipeline.py#L66-L72)), and [security-data-contract.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/security-data-contract.md), **larger integers always represent higher severity**: `1=Informational < 2=Low < 3=Medium < 4=High < 5=Critical`. *(Note: Raw pre-normalized Suricata EVE `alert.severity` `1..4` uses inverse priority, which AutoSOC's normalizer already converts to `2..5` before `DetectionResult`.)*
- **Catalog Distribution Empirically Verified (`40` Sigma rules + `4` Day 28 rules):** `critical: 5` (`3`), `high: 4` (`29`), `medium: 3` (`8`), `low: 2` (`DET-DNS-001` / `DET-NET-001`), `informational: 1` (`0` rules in current catalog).
- **Policy Evaluation:**
  - **Existing Behavior:** No Alert generator runs automatically yet (`Settings.SIGMA_DETECTION_ENABLED = False`, Day 43 schemas accept `1..5`).
  - **Proposed Behavior (`DEFAULT_MIN_SEVERITY_TO_ALERT = 2`):** Suppress `severity=1` informational noise from creating operator Alerts while **still persisting** the upstream `DetectionResult` in `detection_results` for threat hunting and audit visibility; allow `min_severity_to_alert=1` override via config if SOC policy changes.
  - **Security & Test Impact:** Prevents alert-fatigue DoS on info-level events without blinding telemetry forensics; `0` current Sigma/deterministic rules drop alerts under `>= 2`; requires joint sign-off under `POL-01` before DJ wires runtime ingestion hooks.

### 3.2 Host & Timestamp Handling (§4.C & §4.D)
- **Host Conflict Nuance Identified:** Day 43's `normalize_alert_host()` only consulted `fallback_ref_host` if primary was `None`/sentinel. Day 44's `resolve_alert_source_host()` explicitly detects when both `NormalizedEvent.host` and `source_event_ref.host` carry **different valid hostnames**, preserves `NormalizedEvent.host` as authoritative precedence (`metadata["host_conflict_detected"] = True` + `host_mismatch` audit object) without fabricating identities, and supports fail-closed `strict_conflict=True` (`AlertHostConflictError`). Unattributed sentinel hosts (`"unknown"`, `"-"`, `"(empty)"`, etc.) are rejected from alert deduplication while keeping source `DetectionResult` intact (`POL-02` sign-off needed on quarantine vs drop metric).
- **Timestamp Conversion:** Strict TZ-aware UTC parsing normalizes `+05:30` / `-04:00` to exact UTC epoch seconds prior to `math.floor(epoch / dedup_window_seconds)`, rejects naive timestamps loudly, and fails fast if a non-empty higher-precedence timestamp is malformed instead of masking corruption.

### 3.3 `DetectionResult` Replay Idempotency & Redis/PostgreSQL Coordination (§4.E)
- **Recommended & Verified Architecture:** **Redis alone cannot guarantee replay idempotency** (it can be unavailable, evicted by LRU/TTL, or stale across a DB rollback). `AlertDeduplicationCoordinator` + `InMemoryDurableAlertStore` proved all `8` scenarios by enforcing BOTH PostgreSQL constraints cleanly:
  1. `UNIQUE (detection_result_id)` on DJ's planned `alert_detection_links` (`010_create_alerts.sql`): identical `detection_id` replays/worker retries return `idempotent_replay=True` with **zero duplicate `detection_count` inflation**.
  2. `UNIQUE (dedup_hash)` on `alerts`: concurrent or Redis-down deliveries sharing `(detector_id, host, bucket)` coalesce into **1** row via atomic upsert while incrementing `detection_count` and merging `event_ids`/`detection_result_ids`.
  3. Redis `autosoc:dedup:alert:<hash>` (`ttl == dedup_window_seconds`) serves purely as an optional fast-path lookup warmed **after** DB commit and repaired automatically on stale-hit or cold-miss recovery.
  - *(Requires DJ sign-off under `POL-03` & `POL-04` to materialize `alert_detection_links` unique constraint & `GREATEST(alerts.severity, EXCLUDED.severity)` in Migration `010`.)*

### 3.4 Incident Window Anchor & Severity Aggregation (§5.A & §5.B)
- **Window Anchor Comparison & Recommendation (`POL-05`):**
  - `FIXED_FIRST_SEEN` *(Recommended default)* checks `abs(alert_ts - incident.first_seen) <= 900s` AND total span `(max(last_seen, alert_ts) - min(first_seen, alert_ts)) <= 900s`.
  - `SLIDING_LAST_SEEN` checks `abs(alert_ts - incident.last_seen) <= 900s`.
  - **Empirical Effect Demonstrated (`test_incident_grouping_criteria_window_boundaries_and_anchors`):** Given alerts at `t=0s`, `t=600s`, `t=1000s` for the same host and family, `FIXED_FIRST_SEEN` closes cluster expansion cleanly at `900s` (creating 2 bounded incidents instead of allowing a multi-hour 14-minute trickle attack to merge everything into one giant ticket), whereas `SLIDING_LAST_SEEN` merges `t=1000s` into the `t=0s` incident. Fixed anchoring also preserves deterministic out-of-order span invariants and avoids duplicate race ambiguity during concurrent batch grouping.
- **Severity Aggregation:** `aggregate_incident_severity(existing, incoming)` enforces monotonic `max(existing, incoming)` on the verified `1..5` scale across first, lower, higher, equal, out-of-order (`t+60s sev=5` arriving after `t+300s sev=3`), and duplicate replay arrivals. Terminal/frozen incidents (`closed`, `false_positive`, `contained`) never accept late merges.

---

## 4. Sigma Catalog & Rule-Family Verification (§5.C)

- **Catalog State Verified:** `SigmaDetectionEngine.from_directory()` & `load_sigma_rules_from_directory()` loaded **`40/40`** YAML rules (`issue_count = 0`, `40` unique RFC 4122 UUIDs `6d4a8e21-...1001` through `...5009`, all `40` marked `status: experimental`).
- **Default Runtime Safety Verified:** `Settings(_env_file=None).SIGMA_DETECTION_ENABLED` is `False` (experimental rules remain disabled at runtime unless explicitly enabled).
- **Maximum Loader Ceiling Verified:** `DEFAULT_SIGMA_MAX_RULES == 64` (verified on synthetic 65-file directory: rules `1..64` load cleanly and the `65`th triggers `rule_limit_exceeded`).
- **Deterministic `rule_family` Distribution Across All 40 Rules (`16` Semantic Families, `0` UUID Collisions):**
  - `sigma:windows.process_creation` (`22`), `sigma:windows.sysmon.process_access` (`2`), `sigma:windows.sysmon.registry_set` (`2`), `sigma:zeek.dns` (`2`), `sigma:windows.sysmon.registry_add` (`1`), `sigma:windows.sysmon` (`1`), `sigma:windows.security` (`1`), `sigma:authentication` (`1`), `sigma:suricata.alert` (`1`), `sigma:linux.sudo` (`1`), `sigma:network_connection` (`1`), `sigma:dns` (`1`), `sigma:zeek.conn` (`1`), `sigma:zeek.files` (`1`), `sigma:zeek.http` (`1`), `sigma:zeek.ssl` (`1`).
  - Repeated loads produce identical mapping dictionaries; missing or control-character `logsource` metadata falls back deterministically to `sigma:unmapped.<canonical_uuid>` without collisions; all `4` Day 28 deterministic rules (`DET-AUTH-001`, `DET-AUTH-002`, `DET-DNS-001`, `DET-NET-001`) map cleanly to `det-auth`, `det-dns`, `det-net`.
- **End-to-End Benign & Positive Replay:** Benign Sysmon/Zeek/Suricata/Auth events yield `0` Sigma detections, `0` alerts, `0` incidents; malicious PowerShell `-EncodedCommand` with embedded password yields `1` redacted Alert (`sigma:windows.process_creation`, secret absent) and `1` Incident (`severity=4`, `llm_triage_summary=None`).

---

## 5. Retained Telemetry Gaps & Pagination Check (§6)

1. **Zeek `notice` support:** Parsing works safely (`normalize_envelope` normalizes without error and matches `0` rules), while `logsource: {product: zeek, service: notice}` raises `SigmaUnsupportedRuleError`. **Impact:** Zero false alerts on `notice` telemetry; Zeek notices remain un-alerted until a normalized notice feature spec is prioritized post-Week 7.
2. **Stateful Zeek `conn` (`conn_state`, `history`, `orig_bytes`, `resp_bytes`, `duration`):** Absent from `AUTOSOC_SIGMA_FIELD_MAP`. **Impact:** Stateful volumetric exfil/conn-history detections are excluded (per Phase 2 boundary); flow 5-tuple & basic `conn` admin-port rule `5006` still operate normally.
3. **Linux `su` mapping:** `product: linux, service: su` raises `SigmaUnsupportedRuleError` (`sshd` & `sudo` are supported). **Impact:** `su`-specific privilege escalation logs do not trigger Sigma rules yet.
4. **Sysmon EventID 8 thread-address fields (`StartAddress`, `StartModule`, `StartFunction`):** Absent from `AUTOSOC_SIGMA_FIELD_MAP`. **Impact:** Rule `4001` continues detecting EventID 8 via `SourceImage`/`TargetImage`; call-address pattern matching waits for extended parser mapping.
5. **DNS response-size availability:** `DnsFeatures` models only `{domain_length, subdomain_count, tld, domain_entropy}`. **Impact:** Large-answer-byte DNS exfiltration rules remain deferred outside Phase 2 feature scope.
6. **Legacy `<= 40` Rule Pagination Assumption:** Verified that the actual Sigma catalog loader limit is **`DEFAULT_SIGMA_MAX_RULES = 64`** (`sigma_config.py`) and the API pagination contract (`/api/v1/detections/rules/sigma`) enforces `limit: 1..100, offset: 0..10000` (meaning production loader and Week 7 API contracts do NOT enforce `40`). Only the historical test assertion in [test_day39_detection_results_sigma_api.py#L737-L739](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/tests/test_day39_detection_results_sigma_api.py#L737-L739) (`count == max(0, expected_total - 20)` & `has_more is False` at `offset=20`) assumes `total <= 40`; Week 7 alert/incident functionality is unaffected.

---

## 6. Cross-Developer Compatibility Findings (§7)

| Interface Area | Verified Alignment | Discovered Mismatch / Delta | Proposed Correction & Impact |
|---|---|---|---|
| **DJ: Backend Schemas vs SQL Blueprint Prose** | Pydantic DTOs (`AlertResponse`, `IncidentResponse`, `AlertQueryParams`, `IncidentQueryParams`, FSMs, `dedup_contract`) match Day 43 contracts 100%. | Prose SQL draft in [Week7_DJ_Daily_Plan.md#L47-L49](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/weekly-plans/Week7_DJ_Daily_Plan.md#L47-L49) still references earlier draft column names (`count`, `user_name`, `first_seen_at`, `last_seen_at`, `assigned_analyst`) while `alerts/schemas.py` & `incidents/schemas.py` locked canonical wire names (`detection_count`, `user`, `first_seen`, `last_seen`, `assigned_to`). | Keep wire serialization strictly on canonical Pydantic names (`detection_count`, `user`, `first_seen`, `last_seen`, `assigned_to`) when DJ authors SQL `010`–`011` and repository row mappers; zero breaking wire change. |
| **DJ: `Alert` Missing Enrichment Source Fields** | `NormalizedEvent` FK row holds `user_name`, `source_ip`, `destination_ip`, `destination_port`, `source_type`. | `detection_results` table has no top-level `user`, IP, or port columns. | DJ's Day 45 alert generator must pass linked `NormalizedEvent` (via `normalized_event_row_id` FK already implemented) into `detection_result_to_alert_candidate(..., normalized_event=...)`. |
| **Shreyash: `AlertQueryParams` IP Filters** | Numeric `severity` (`1..5`), `AlertStatus`, `IncidentStatus`, `AlertResponse`, `IncidentResponse`, `PipelineStatsResponse`, FSMs, and `?since=` cursor match 1:1. | Frontend [types/index.ts#L828-L830](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/frontend/src/types/index.ts#L828-L830) & `buildAlertsQueryString()` allow `source_ip` and `destination_ip` filters on `GET /api/v1/alerts`, whereas backend [alerts/schemas.py#L340-L364](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/alerts/schemas.py#L340-L364) omits `source_ip` and `destination_ip` with `extra="forbid"`. | **Important for Day 46 Route Lock:** Add optional `source_ip` / `destination_ip` IP-validated fields to backend `AlertQueryParams` (using `_parse_canonical_ip`) OR remove from frontend `buildAlertsQueryString` before mounting `GET /api/v1/alerts`, otherwise backend `extra="forbid"` would return `422` when UI filters alerts by IP! (Kept Day 43 contracts untouched per §7.) |

---

## 7. Complete Verification Commands & Observed Results (`feature/pranjal/day44-45`)

Every command below ran **after** all final Day 44–45 edits completed:

1. **Git Hygiene & Protected Paths:**
   - `git branch --show-current` -> `feature/pranjal/day44-45` (atop `ae71479`)
   - `git diff --check ae71479` -> **Exit `0`** (zero whitespace/conflict markers)
   - Protected paths diff (`ChangeLog.md`, `Decisions.md`, `Flow.md`, `migrations/`, `rules_sigma/`, `Week7_DJ_Daily_Plan.md`, `Week7_Shreyash_Daily_Plan.md`, `Week7_Implementation_Plan.md`) -> **Empty**
2. **Backend Bytecode Compilation:**
   - `cd backend; .\.venv\Scripts\python.exe -m compileall -q app tests` -> **Exit `0`**
3. **Focused Day 43–45 Security Test Suites (`3` files):**
   - `cd backend; .\.venv\Scripts\python.exe -m pytest tests/test_day44_detection_to_alert_security.py tests/test_day45_incident_rule_family_and_security.py tests/test_day43_week7_contracts.py -v --tb=short -rs` -> **`73 passed in 23.53s`** (`0` failed, `0` skipped)
4. **Full Backend Regression Suite (`85` test files):**
   - `cd backend; .\.venv\Scripts\python.exe -m pytest -q -rs --tb=short` -> **`976 passed in 862.69s (0:14:22)`** (`0` failed, `0` skipped)
5. **Frontend TypeScript, ESLint & Full Jest Suite:**
   - `cd frontend; npx tsc --noEmit` -> **Exit `0`**
   - `cd frontend; npm run lint` -> **Exit `0`**
   - `cd frontend; npm test -- --runInBand --no-cache` -> **`39 passed, 39 total` suites; `445 passed, 445 total` tests in `107.963 s`** (`0` failed, `0` skipped)
6. **Live Infrastructure & Runtime Guardrails:**
   - `cd backend; .\.venv\Scripts\python.exe verify.py` -> **Exit `0`** (`Postgres: True (252.97ms)`, `Redis: True (2.61ms)`, `Qdrant: True (17.56ms)`, `Kafka: True (5.67ms)`)
   - `docker compose ps` -> All `5` containers healthy (`kafka`, `postgres`, `qdrant`, `redis`, `zookeeper`)
   - Live Postgres `pg_tables` -> Strictly `6` Week 4–6 tables (`raw_event_envelopes`, `normalized_events`, `event_enrichments`, `detections`, `detection_lifecycle_history`, `detection_results`)
   - Runtime check -> `SIGMA_DETECTION_ENABLED = False`, `26` FastAPI routes (`0` unapproved `/alerts`, `/incidents`, `/stats/pipeline`, `/auth`, or `/ws` routes mounted).

---

## 8. Limitation-to-Test Traceability Matrix

| # | Limitation | Affected Component | Security / Operational Impact | Regression Test | Test Result | Remaining Work |
|---|---|---|---|---|---|---|
| **1** | **Unresolved `POL-01..05` policy defaults** (`MIN_SEVERITY_TO_ALERT` `1` vs `2`, `"unknown"` host quarantine vs drop, `max` severity upsert, replay uniqueness, fixed vs sliding anchor) | Alert eligibility, `010`/`011` SQL, grouping | Risks alert noise vs blind spots or incident boundary drift if unratified | `test_severity_semantics_ordering_and_eligibility_threshold_policy`, `test_incident_grouping_criteria_window_boundaries_and_anchors` | **PASS** (`73/73` focused; `976/976` full) | Joint Day 46 sign-off across DJ, Pranjal, Shreyash, maintainer before `010`–`011` go live. |
| **2** | **No live PostgreSQL Alert/Incident tables (`010`–`011`) or REST endpoints yet** | `app/db/migrations`, `app/alerts/`, `app/incidents/` | Replay/grouping run against `InMemoryDurableAlertStore`/`IncidentStore` protocol doubles (not live SQL `010`/`011`) | `test_detection_replay_idempotency_redis_failure_rollback_and_cache_repair`, `test_concurrent_same_and_distinct_detection_processing` | **PASS** (`976/976`) | DJ executes Migrations `010`–`011` and repository integration tests cleanly against live PG/Redis. |
| **3** | **Auth/RBAC/CSRF/Rate-Limiting stubbed** (`app/auth/__init__.py` & `app/audit/__init__.py` empty) | `app/auth/`, `app/audit/`, `api/v1/` | Unauthenticated HTTP mutations would be unsafe if alert/incident routes were mounted without RBAC | `test_security_behavior_injection_pagination_leakage_and_rbac_posture` (confirms zero unauth routes mounted & strict schema checks) | **PASS** (`976/976`) | DJ implements JWT/RBAC (`requirements.txt` deps + `012`) & Pranjal tests `401`/`403`/`429` once endpoints mount. |
| **4** | **Shreyash/DJ `AlertQueryParams` IP filter mismatch** (`source_ip`/`destination_ip` in FE types only) | `frontend/src/types/index.ts` vs `backend/app/alerts/schemas.py` | Backend `extra="forbid"` will return `422` if FE queries by IP before backend parity sync | Inspected & reported in Section 6 above | **Verified Open Delta** | Add `source_ip`/`destination_ip` to backend `AlertQueryParams` before mounting `GET /api/v1/alerts`. |
| **5** | **Zeek `notice` unmapped** | `sigma_pipeline.py` (`service: notice`) | Normalizes cleanly; no Sigma alerts produced for Zeek notices | `test_retained_telemetry_gaps_and_40_rule_pagination_boundary` | **PASS** (`976/976`) | Prioritize Zeek notice field spec after Phase 2 if operationally required. |
| **6** | **Stateful Zeek `conn` (`conn_state`, `history`, bytes, duration) unmapped** | `AUTOSOC_SIGMA_FIELD_MAP` | Excludes stateful byte/duration rules; basic 5-tuple & rule `5006` unaffected | `test_retained_telemetry_gaps_and_40_rule_pagination_boundary` | **PASS** (`976/976`) | Out of Phase 2 scope per roadmap (`behavioral`/stateful exclusions). |
| **7** | **Linux `su` unmapped** | `sigma_pipeline.py` (`service: su`) | `su`-specific syslog alerts unsupported (`sshd`/`sudo` work) | `test_retained_telemetry_gaps_and_40_rule_pagination_boundary` | **PASS** (`976/976`) | Add `su` syslog parser & Sigma service scope in post-Week 7 rule batch. |
| **8** | **Sysmon EventID 8 thread-address fields (`StartAddress`, `StartModule`, `StartFunction`) unmapped** | `AUTOSOC_SIGMA_FIELD_MAP` | Rule `4001` works on `SourceImage`/`TargetImage`; thread address fields excluded | `test_retained_telemetry_gaps_and_40_rule_pagination_boundary` | **PASS** (`976/976`) | Extend Sysmon EventID 8 normalizer extraction if deep stack-address rules needed later. |
| **9** | **DNS response-size metrics unavailable** | `DnsFeatures` (`events/schemas.py`) | Large-DNS-answer byte rules unsupported in Week 6–7 | `test_retained_telemetry_gaps_and_40_rule_pagination_boundary` | **PASS** (`976/976`) | Extend Zeek DNS parser & `DnsFeatures` post-Phase 2 if prioritized. |
| **10** | **`test_day39` `<= 40` rule pagination test bound** | `test_day39_detection_results_sigma_api.py#L737-L739` | Loader actually caps at `64`; API paginates up to `100`, only that single test assumes `total - 20 <= 20` | `test_sigma_catalog_40_rules_families_determinism_experimental_default_and_benign_replay`, `test_retained_telemetry_gaps_and_40_rule_pagination_boundary` | **PASS** (`976/976`) | Update `test_day39` pagination check dynamically before adding Sigma rule #41+. |

---

## 9. Next Two-Day Recommendation: Day 46–47 *(Advisory Only — Not Implemented)*

Based on verified Day 44–45 outputs, DJ's backend readiness, Shreyash's Day 43 frontend contracts (`39/39` suites passing), and original Week 7 dependencies:
1. **Before Coding Starts on Day 46:** Ratify the 5 policy locks (`POL-01..05`) and sync the `AlertQueryParams` `source_ip`/`destination_ip` delta between [alerts/schemas.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/alerts/schemas.py) and [types/index.ts](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/frontend/src/types/index.ts).
2. **DJ (Day 46–47):** Implement Migrations `010` (`alerts` + `alert_detection_links` unique constraint on `detection_result_id` + `UNIQUE(dedup_hash)`), `011` (`incidents` + `incident_alerts` using `FIXED_FIRST_SEEN` span & `GREATEST(severity)`), `012` (`users`, `audit_logs`, `'simple'` GIN FTS indexes on `command_line`/`domain`), wire `app/alerts/mapper.py` + `app/incidents/grouping.py` into persistent repositories + `AlertGenerator` runtime, and mount RBAC-protected REST endpoints (`/api/v1/events`, `/api/v1/alerts*`, `/api/v1/incidents*`, `/api/v1/stats/pipeline`, `/api/v1/auth*`).
3. **Pranjal (Day 46–47):** Run live PostgreSQL/Redis integration & race tests (`INSERT ... ON CONFLICT`, PG savepoint retry, RBAC `401`/`403` enforcement, FTS SQLi/wildcard `command_line` & `domain` security fixtures, `/api/v1/stats/pipeline` count conservation `Event != DetectionResult != Alert != Incident`, and mixed malicious + 32-event benign E2E replay keeping `SIGMA_DETECTION_ENABLED = False` by default).
4. **Shreyash (Day 46–47):** Wire `/events`, `/login`, `/alerts`, `/incidents`, and `/dashboard` against mounted live backend endpoints using `?since=<utc_iso>` REST polling and RBAC read-only/analyst state controls, without adding Phase 3 AI/ML/SOAR features.
