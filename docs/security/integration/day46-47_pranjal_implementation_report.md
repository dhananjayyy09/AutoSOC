# AutoSOC — Day 46 & Day 47 Implementation Report (Pranjal)
## Integrated Alert Pipeline Audit, PostgreSQL Concurrency, Auth/RBAC, Search Security & End-to-End Conservation

- **Developer Role:** Pranjal (Cybersecurity Pipeline Engineer, Detection Engineer & Security Validation Lead)
- **Project Position:** Phase 2 — Security Data Layer | Week 7, Days 46–47 *(Phase 2 closes Day 49; Phase 3 starts Day 50)*
- **Report Deliverable:** [day46-47_pranjal_implementation_report.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/integration/day46-47_pranjal_implementation_report.md)
- **Daily Plan Updated:** [Week7_Pranjal_Daily_Plan.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/weekly-plans/Week7_Pranjal_Daily_Plan.md)
- **Work Distribution Note:** Shreyash's earlier execution of DJ's Day 44–45 backend tasks was an intentional project adjustment and was validated purely as part of the integrated backend baseline.

---

## 1. Actual Branch and HEAD

- **Current Branch:** `feature/pranjal/day46-47`
- **Checked-Out HEAD:** `3d6627a` (`merge: integrate AutoSOC Day 44-45`)
- **Uncommitted Working Tree State:** Cleanly holds strictly the `3` backend security/parity fixes, `2` new Day 46–47 security test suites, updated Pranjal daily plan, and this report (`0` commits, `0` pushes, `0` merges, `0` destructive git actions per §15).

---

## 2. Starting Baseline

- **Baseline Commit:** `develop` / `origin/develop` at `3d6627a` (`merge: integrate AutoSOC Day 44-45`)
- **Integrated Day 44–45 Lineage:** `9049b44` (`origin/integration/day44-45`, merging `6b71e3d` and `e308ca6` atop accepted Day 43 baseline `ae71479`)
- **Protected Artifacts Preserved Unchanged:** `ChangeLog.md`, `Decisions.md`, `Flow.md`, `backend/app/detection/rules_sigma/*.yml`, `docs/security/weekly-plans/Week7_DJ_Daily_Plan.md`, `docs/security/weekly-plans/Week7_Shreyash_Daily_Plan.md`, `docs/security/weekly-plans/Week7_Implementation_Plan.md`, `backend/app/db/migrations/*.sql`, and all `frontend/` files.
- **Database State:** Live PostgreSQL container `autosoc_postgres` (`autosoc_db` with Migrations `001`–`012` applied) remained untouched throughout testing; all DB-backed Day 46–47 suites created and dropped ephemeral isolated PostgreSQL databases (`autosoc_d46_*`, `autosoc_d47_*`).

---

## 3. Files Modified and Created

### Modified Backend Production Files (`3`)
1. [backend/app/alerts/service.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/alerts/service.py#L261-L273) — Hardened `AlertService.process_detection_result` to validate integer severity range (`1 <= severity <= 5`) before evaluating `_min_severity_to_alert`, ensuring invalid severities like `0` or `-1` return `skipped_invalid_input` cleanly rather than misclassifying as `skipped_below_severity`.
2. [backend/app/alerts/repository.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/alerts/repository.py#L243-L307) — Extracted `_warm_or_repair_redis_cache` and wired post-commit Redis dedup cache repair after concurrent `IntegrityError` replay recovery (`uq_adl_detection_result_id`) and non-PG dedup retry paths, keeping Redis writes strictly post-commit and secondary to PostgreSQL.
3. [backend/app/incidents/repository.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/incidents/repository.py#L354-L420) — Reconciled `group_alert_into_incident` with [grouping.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/incidents/grouping.py) so merging an alert checks naive-safe UTC `db_alert.first_seen` against `matched_first` (catching out-of-order multi-hit `first_seen` expansion) and creating a new `IncidentRecord` initializes `first_seen=min(alert_first_dt, alert_ts)` and `last_seen=max(alert_first_dt, alert_ts)`.

### Created Security Validation Suites (`2` files, `10` tests)
1. [backend/tests/test_day46_alert_pipeline_security_audit.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/tests/test_day46_alert_pipeline_security_audit.py) (`4` comprehensive test functions covering §§3–6).
2. [backend/tests/test_day47_incident_auth_search_conservation_security.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/tests/test_day47_incident_auth_search_conservation_security.py) (`6` comprehensive test functions covering §§7–12).

### Updated Documentation (`2`)
1. [docs/security/weekly-plans/Week7_Pranjal_Daily_Plan.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/weekly-plans/Week7_Pranjal_Daily_Plan.md) — Appended Day 46–47 summary, hardened changes, and post-edit verification counts *(historical Day 42–45 logs preserved intact)*.
2. [docs/security/integration/day46-47_pranjal_implementation_report.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/integration/day46-47_pranjal_implementation_report.md) — This report.

---

## 4. Mapping Validation

Audited the full integrated path ([alerts/mapper.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/alerts/mapper.py), [alerts/service.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/alerts/service.py), [alerts/repository.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/alerts/repository.py), [detection/result_service.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/result_service.py), [detection/sigma_pipeline.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/sigma_pipeline.py)) and verified via `test_day46_audit_integrated_mapping_and_service_parity`:

- **Single Authoritative Mapping Engine:** `AlertService.build_candidate` delegates exclusively to `detection_result_to_alert_candidate` with zero duplicate domain mapping engine.
- **Canonical Detector ID Validation:** Enforces canonical ID rules (`1..128` chars, preserves `DET-*`, lowercases UUIDs, rejects empty/whitespace/leading-dash/pipe/`\x00`).
- **Rule ID vs ML Model ID Separation:** `rule_sigma` / `correlation` populate `rule_id` with `model_id = None`; `ml_classification` populates `model_id` with `rule_id = None`.
- **Canonical Rule-Family Derivation:** `derive_rule_family` maps Sigma `rule_metadata.logsource` deterministically (e.g., `sigma:windows.process_creation`), deterministic rules to `det-auth`/`det-dns`/`det-net`, and unmapped UUIDs without UUID-prefix collisions.
- **Host Precedence, Conflict Metadata & Sentinel Rejection:** Preserves `NormalizedEvent.host -> source_event_ref.host`, records `host_conflict_detected` and `host_mismatch` metadata on divergent valid hosts, and rejects sentinel strings (`unknown`, `-`, `(empty)`, `null`, `n/a`, `unset`).
- **Timestamps, Severity & Confidence:** Converts timezone offsets accurately to UTC ISO, rejects naive/malformed values and booleans/`NaN`/`Inf`/`-Inf`.
- **Redaction & Basename Sanitization:** Strips directory prefixes from `rule_metadata["source_path"]` to basename only (`exec_ps.yml`), rejects raw payload smuggling in evidence, and scrubs secrets (`Bearer ...`, `--password=...`, `--api_key=...`, token strings) across `title`, `description`, `explanation`, `evidence`, `matched_indicators`, and `alert_metadata`.

---

## 5. Severity Policy Behavior & Decision Comparison

Verified in `test_day46_alert_eligibility_and_severity_policy_on_isolated_pg`:

- **Preserved Runtime Default:** `Settings(_env_file=None).ALERT_MIN_SEVERITY == DEFAULT_MIN_SEVERITY_TO_ALERT == 2` *(pending project-owner decision NOT silently altered)*.
- **Isolated PostgreSQL Behavior:**
  - `severity=1` detection returns `skipped_below_severity` under default `AlertService()` while keeping the upstream `DetectionResultRecord` persisted in `detection_results`.
  - Instantiating `AlertService(min_severity_to_alert=1)` promotes that same persisted `DetectionResultRecord` to a valid `severity=1` `AlertRecord` without mutating global settings.
  - `severity=2..5` create durable alerts cleanly.
  - Invalid severities (`True`, `False`, `0`, `6`, `"high"`) all return `skipped_invalid_input` (after fixing [service.py#L269-L273](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/alerts/service.py#L269-L273)), and invalid confidences (`True`, `False`, `NaN`, `Inf`, `-Inf`, `-0.1`, `1.1`) raise `AlertContractValidationError`.

### Owner Decision Comparison (`ALERT_MIN_SEVERITY`: `1` vs `2`)

| Evaluation Axis | Option `1` (`ALERT_MIN_SEVERITY = 1`, Informational Included) | Option `2` (`ALERT_MIN_SEVERITY = 2`, Current Default) |
|---|---|---|
| **Alert Fatigue** | Higher triage volume if future informational Sigma/heuristic rules fire on noisy benign activity (`level: informational`). | Shields operator alert queue and real-time feed from low-signal info noise. |
| **Informational Telemetry Visibility** | Surfaces info detections directly inside `alerts` / `incidents` UI workflows immediately. | Info signals remain queryable in `normalized_events` and `detection_results`, though absent from operator Alert queues. |
| **`DetectionResult` Retention** | Preserved in `detection_results` regardless (`1:1`). | Preserved identically in `detection_results` (`0` blind spot in forensic store). |
| **False-Negative / False-Positive Impact** | Minimizes false negatives on future `level: informational` rules at the cost of higher false-positive/noise alerts. | Zero false negatives across all `40` current Sigma rules (`3` critical, `29` high, `8` medium; `0` informational) and `4` deterministic rules (`DET-*` >= severity `2`); future info rules would not page alerts unless threshold lowered or rule elevated. |
| **Test Impact** | Existing tests overriding `min_severity_to_alert=1` stay green; default-threshold suppression tests verifying `severity=1` skip would need explicit opt-in config or updated threshold expectations. | Current repository tests (`test_day44`, `test_day44_45_alerts_incidents_api`, `test_day46`) assert default `2` and isolated override `1` cleanly. |

---

## 6. Host and Timestamp Validation

Verified in `test_day46_host_and_timestamp_security_validation`:

- **Host Validation:** Whitespace trimming, lowercase conversion, trailing dot stripping (`"  wkst-01.CORP.local. "` -> `"wkst-01.corp.local"`), strict precedence `NormalizedEvent.host -> source_event_ref.host`, missing-side fallbacks in both directions, `host_conflict_detected=True` + `host_mismatch` preservation on valid conflicts, sentinel rejection (`None`, `""`, `"   "`, `"unknown"`, `"UNKNOWN"`, `"-"`, `"(empty)"`, `"null"`, `"n/a"`, `"unset"`), and `255`-char pass / `256`-char rejection.
- **Timestamp Validation:** Canonical UTC equivalence across `Z`, `+05:30`, and `-04:00` yielding identical `dedup_bucket` and `dedup_hash`, exact `+300s` bucket boundary rollover (`08:04:59Z` -> `08:05:00Z`), and fail-fast rejection (`AlertContractValidationError`) on naive, corrupt (`"not-a-timestamp"`), or invalid calendar timestamps (`"2026-99-99T00:00:00Z"`) even when lower-precedence `source_event_ref.timestamp` is valid.

---

## 7. Replay and PostgreSQL Concurrency Results

Verified end-to-end against **isolated ephemeral PostgreSQL** (`010`–`012` applied) and **live Redis** in `test_day46_all_14_replay_dedup_redis_rollback_and_concurrency_isolated_pg`:

- **All `14` Required Cases Passed:**
  1. Same `DetectionResult` replayed twice -> second returns `"replayed"`, `detection_count` stays `1` (`uq_adl_detection_result_id`).
  2. Distinct `DetectionResult` sharing `dedup_hash` (including out-of-order earlier timestamp inside the same bucket) -> `"deduplicated"`, merges onto same Alert, increments `detection_count=2`, updates `severity=5`, expands `first_seen`.
  3. Different `detector_id` -> separate Alert.
  4. Different `host` -> separate Alert.
  5. Adjacent `300s` boundary (`08:04:59Z` vs `08:05:00Z`) -> separate Alerts (`sha256(detector_id + host + floor(ts/300))`).
  6. Redis unavailable -> falls back seamlessly to PostgreSQL `uq_alerts_dedup_hash`, coalesces into same Alert.
  7. Redis timeout -> falls back seamlessly to PostgreSQL without duplicate creation.
  8. Corrupt Redis value (`"not-a-valid-uuid-corrupt"`) -> ignored safely; PostgreSQL stays authoritative.
  9. Redis cache miss after DB commit -> finds authoritative PG Alert and warms cache **post-commit**.
  10. Concurrent burst (`6` async PG sessions across `4` distinct hits + `2` duplicate replays with Redis unavailable) -> converges cleanly to `1` Alert, exact `detection_count=4`, `severity=4`, `4` unique `detection_result_ids`.
  11. Simulated database commit failure -> raises `AlertPersistenceError`, writes `0` Alert rows and `0` Redis keys (`set_calls == 0`).
  12. Redis key deleted externally (`DEL`) -> replay returns `"replayed"` and repairs `autosoc:dedup:alert:<hash>` in live Redis.
  13. Duplicate `source_event_ref` firing two distinct rules -> creates `2` independent valid Alerts referencing the same `event_id`.
  14. Unpersisted `DetectionResult` FK failure -> raises `AlertPersistenceError`, writes `0` Alerts and `0` Redis keys.

---

## 8. Incident Grouping and Lifecycle Results

Verified on **isolated ephemeral PostgreSQL** alongside pure reference parity ([grouping.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/incidents/grouping.py)) in `test_day47_all_12_incident_grouping_and_lifecycle_scenarios_isolated_pg`:

- **All `12` Scenarios Passed with `1:1` Pure vs PostgreSQL Parity:**
  1. Same host + same `rule_family` within `900s` -> grouped into single Incident (`llm_triage_summary=None`, `llm_recommended_actions=[]`).
  2. Alert outside window (`+901s`) -> spawns new Incident.
  3. Different host -> separate Incident.
  4. Different `rule_family` (`sigma:zeek.dns` vs `sigma:windows.process_creation`) -> separate Incident.
  5. Same-timestamp concurrent detections -> single Incident.
  6. Out-of-order multi-hit alert (`[12:01:00Z..12:04:00Z]`) arriving after `[12:05:00Z..12:08:00Z]` -> merged accurately with exact `[12:01:00.000Z..12:08:00.000Z]` bounds matching `grouping.py`.
  7. Exact `900s` boundary (`10:00:00Z` + `10:15:00Z`) -> grouped under `fixed_first_seen`.
  8. `901s` total span protection -> rejects expansion (`11:52:59Z` against `[12:01:00Z..12:08:00Z]`, span `901s > 900s`) and opens separate Incident.
  9. Concurrent `asyncio.gather` across `4` PG sessions -> converges to `1` Incident (`uq_incident_alerts_alert_id` + single active cluster).
  10. Mixed severity aggregation (`3`, `2`, `5`, trailing `2`) -> monotonic `max` (`5`).
  11. Duplicate Alert replay -> `"replayed"`, `alert_count` unchanged.
  12. Terminal/frozen protection (`contained`, `closed`, `false_positive`) -> late alert within `60s` creates new Incident rather than reopening; illegal transitions raise `InvalidIncidentTransitionError`.

---

## 9. Authentication and RBAC Test Results

Verified against **isolated ephemeral PostgreSQL** and **live Redis** in `test_day47_auth_rbac_rate_limit_audit_and_occ_isolated_pg`:

- **Fail-Closed Default (`get_token_verifier() -> None`):** Missing token, invalid bearer token, and forged `X-Role: admin` + `Bearer forged.jwt.tok` headers all return **`401 Unauthorized`** across `/api/v1/alerts`, `/api/v1/alerts/{id}`, `/api/v1/alerts/{id}/status`, `/api/v1/incidents`, `/api/v1/incidents/{id}`, and `/api/v1/stats/pipeline`.
- **RBAC Enforcement:** Under a test-scoped verifier (`TestVerifier`), `forged-tok` returns `401`, `READ_ONLY` principal attempting `PATCH /api/v1/alerts/{id}/status` returns **`403 Forbidden`**, and `ANALYST` succeeds **`200 OK`** recording server-derived `status_updated_by="an_d47"`.
- **OCC Conflict & Unmounted Route Safety:** Stale `expected_previous_status` / invalid transition returns **`409 Conflict`**; `PATCH /api/v1/incidents/{id}/status` returns `404`/`405` (remains unmounted).
- **Live Redis Rate Limiting:** With `WEEK7_RATE_LIMIT_ENABLED=True` and temporary limit `2/min` against `RedisService.check_rate_limit`, 3rd call returns **`429 Too Many Requests`** with `Retry-After >= 1`.
- **Audit Redaction & Completeness:** `autosoc.audit` emitted sanitized `auth.verify_failed`, `authz.deny`, and `alert_status_transition` entries while stripping `Bearer SecretShouldNotLeak47`, `tok-an-47`, and `tok-ro-47`.
- **Note on Deferred Token-Issuer Checks:** Production JWT signature/exp/iss/aud/refresh/revocation/login checks are not implemented yet pending project-owner Auth ADR sign-off and are not claimed here.

---

## 10. Search Security Results

Verified against **isolated ephemeral PostgreSQL** in `test_day47_event_api_search_security_compat_and_auth_readiness_isolated_pg`:

- **Day 27 Unauthenticated Backward Compatibility:** `GET /api/v1/events/normalized`, `/events/normalized/{id}`, and `/events/{id}` stay functional and omit `raw_payload` and embedded tokens (`RawCmdTok47`).
- **Parameterized Search & Wildcard Escaping (`escape_like_pattern`):** Literal `command_line=100%_val\secret` matched exclusively the matching Sysmon event (`0` bleed onto `100XvalYsecret`); literal DNS `domain=sub_1%wild.evil.test` matched exclusively the matching Zeek DNS event (`0` bleed onto `subX1Ywild.evil.test`).
- **SQLi & Input Bounds:** Classic SQLi payloads (`' OR '1'='1`, `'; DROP TABLE normalized_events; --`, `test' UNION SELECT 1--`) return empty/safe `200` or strict `422` cleanly; whitespace `search` is treated as unfiltered (`total == 4`); invalid pagination (`limit=0`, `limit=101`, `offset=-1`, `offset=10001`), naive `start_time`, inverted ranges, and unknown params (`extra="forbid"`) reject with `422`.
- **Timezone Boundaries & Deterministic Ordering:** Positive offset `start_time=2026-12-06T14:35:00+05:30` with `sort_by=created_at&sort_order=asc` filters cleanly.
- **Auth-Ready Route Verification:** Cloned `FastAPI` instance mounting `events_router` with `Depends(require_roles(*READ_ACCESS_ROLES))` returned `401` on `/api/v1/events` and `/api/v1/events/normalized` without altering the default Day 27 unauthenticated app.

---

## 11. Benign and Malicious Synthetic Scenario Results

Verified against **isolated ephemeral PostgreSQL** in `test_day47_pipeline_conservation_32_benign_and_malicious_isolated_pg`:

- **Default Flag Safety:** Confirmed `Settings(_env_file=None).SIGMA_DETECTION_ENABLED is False`; enabled Sigma hook strictly via isolated test-scoped `Settings(..., SIGMA_DETECTION_ENABLED=True)`.
- **`32`-Event Benign Multi-Source Corpus (`8` Sysmon, `8` Zeek DNS, `8` Suricata HTTP, `8` Auth):** Executed `POST /api/v1/events/ingest` (`32/32` HTTP `201`), verified `/api/v1/stats/pipeline` reports `raw_events_total == 32`, `normalized_events_total == 32`, `failed_normalizations_total == 0`, `detection_results_total == 0`, `alerts_total == 0`, and `incidents_total == 0`.
- **Malformed + Malicious Synthetic Conservation Path:** Added `1` normalization-failing XML event (`201`, `normalization_status == "failed"`), `2` malicious synthetic encoded-PowerShell Sysmon events containing `SecretCons47` / `SecretCons47B`, and `1` `severity=1` detection row -> ran `AlertService` + `IncidentService` -> verified non-equal conservation (`raw=35`, `normalized=35`, `failed=1`, `detection_results >= 3`, `1 <= alerts < detection_results`, `incidents=1`), API redaction on `/api/v1/alerts` and `/api/v1/incidents`, and zero `SecretCons47` / `SecretCons47B` leakage in `caplog.text`.

---

## 12. Sigma Catalog Results

Verified across `test_day47_sigma_catalog_ceiling_and_retained_telemetry_gaps` and focused Day 39–45 Sigma regression tests:

- **`40/40` Sigma YAML Rules Loaded:** `SigmaDetectionEngine.from_directory()` loads all `40` `rules_sigma/*.yml` files with `issue_count == 0`, `len(invalid_rule_errors) == 0`, and `SIGMA_DETECTION_ENABLED = False` by default.
- **Deterministic Non-UUID Rule Families:** Repeated loads return identical semantic family dictionaries; zero families start with UUID prefix `6d4a8e21`; Day 28 deterministic rules (`DET-AUTH-001`, `DET-AUTH-002`, `DET-DNS-001`, `DET-NET-001`) resolve cleanly to `det-auth`, `det-dns`, `det-net`.
- **`64`-Rule Loader Ceiling (`DEFAULT_SIGMA_MAX_RULES == 64`):** Synthetic `65`-rule temporary directory loads `64` rules and rejects rule #`65` cleanly with `error_type == "rule_limit_exceeded"`.

---

## 13. Retained Telemetry Limitations

Verified explicitly unchanged in `test_day47_sigma_catalog_ceiling_and_retained_telemetry_gaps` and `test_day45_incident_rule_family_and_security.py`:

1. **Zeek `notice` support:** Normalizes cleanly in `DeterministicEventNormalizer` while `parse_sigma_rule_yaml` rejects `product: zeek, service: notice` with `SigmaUnsupportedRuleError`.
2. **Stateful Zeek `conn` fields (`conn_state`, `history`, `orig_bytes`, `resp_bytes`, `duration`):** Excluded from `AUTOSOC_SIGMA_FIELD_MAP`.
3. **Linux `su` mapping:** `product: linux, service: su` raises `SigmaUnsupportedRuleError`.
4. **Sysmon Event ID 8 thread-address fields (`StartAddress`, `StartModule`, `StartFunction`):** Excluded from `AUTOSOC_SIGMA_FIELD_MAP`.
5. **DNS response-size metrics:** Excluded from `DnsFeatures.model_fields` (`{domain_length, subdomain_count, tld, domain_entropy}`).
6. **Historical `<= 40` rule pagination test bound (`test_day39_detection_results_sigma_api.py`):** Production ceiling remains `DEFAULT_SIGMA_MAX_RULES == 64` and API `limit` caps at `100`.

---

## 14. Pending Project-Owner Decisions

All outstanding decisions remain explicitly unapproved and preserved cleanly without silent overrides:

1. **`ALERT_MIN_SEVERITY` (`1` vs `2`):** Preserved at default `2` (`Settings.ALERT_MIN_SEVERITY = 2`), testable at `1` per service instance.
2. **Sentinel Host Disposition (`POL-02`):** Preserved sentinel rejection at alert mapping while retaining `DetectionResult`; quarantine metric/disposition awaiting approval.
3. **Incident Anchor Policy (`fixed_first_seen` vs `sliding_last_seen`):** Preserved at `fixed_first_seen` (`Settings.INCIDENT_GROUPING_ANCHOR_POLICY`).
4. **Auth Token Verification Provider & Migrations `012+` (`users`, `audit_logs`, `/api/v1/auth/*`):** Preserved fail-closed `get_token_verifier() -> None`.
5. **Staged Day 27 `/api/v1/events*` Auth Rollout:** Day 27 endpoints retain unauthenticated compatibility until formal rollout approval.
6. **Incident Status Mutation Endpoint (`PATCH /api/v1/incidents/{incident_id}/status`):** Remains unmounted; FE UI keeps `enableStatusMutation = false`.
7. **Real-Time Alert Transport (`GET /api/v1/alerts?since=` vs `/ws/alerts`):** Authenticated `?since=` polling active; WS push awaits pre-accept ticket + Pub/Sub sign-off if scheduled.

---

## 15. Exact Test Commands and Counts

Every check below ran **after** all final code and test edits completed:

| Check / Scope | Exact Command | Observed Result | DB / Mock Clarification |
|---|---|---|---|
| **Python Compile** | `cd backend; .\.venv\Scripts\python.exe -m compileall -q app tests` | **Exit `0`** | Static bytecode compile |
| **Day 46–47 Security Suites (`2` files)** | `cd backend; .\.venv\Scripts\python.exe -m pytest tests/test_day46_alert_pipeline_security_audit.py tests/test_day47_incident_auth_search_conservation_security.py -v --tb=short -rs` | **`10 passed in 91.69s (0:01:31)`** (`0` failed, `0` skipped) | **`6` live isolated PG + live Redis tests**; **`4` pure/unit/catalog/static tests** |
| **Focused Day 27–45 & Sigma Regression (`13` files)** | `cd backend; .\.venv\Scripts\python.exe -m pytest tests/test_day44_detection_to_alert_security.py tests/test_day45_incident_rule_family_and_security.py tests/test_day44_45_alerts_incidents_api.py tests/test_day44_45_central_integration.py tests/test_day43_week7_contracts.py tests/test_day27_query_semantics.py tests/test_phase2_event_retrieval_day27.py tests/test_day39_sigma_exec_lolbin_rules.py tests/test_day39_detection_results_sigma_api.py tests/test_day40_sigma_batch2_rules.py tests/test_day40_sigma_runtime_activation.py tests/test_day41_sigma_network_dns_cross_fp.py tests/test_day42_week6_verification.py -q -rs --tb=short` | **`226 passed in 211.52s (0:03:31)`** (`0` failed, `0` skipped) | Mix of unit/protocol-double (`InMemoryDurable*Store`), SQLite, and live isolated PG tests |
| **Full Backend Suite (`88` files)** | `cd backend; .\.venv\Scripts\python.exe -m pytest -q -rs --tb=short` | **`996 passed in 827.38s (0:13:47)`** (`0` failed, `0` skipped) | Full backend suite (unit + SQLite + isolated PG/Redis) |
| **Frontend Checks** | `cd frontend; npx tsc --noEmit` / `npm run lint` / `npm test -- --runInBand --no-cache` | **`42 passed, 42 total` suites; `462 passed, 462 total` tests** (`128.14 s`); `tsc` & `eslint` Exit `0` | Jest + RTL mocked fetch suites (`frontend/` untouched) |
| **Live Infrastructure (`verify.py`)** | `cd backend; .\.venv\Scripts\python.exe verify.py` | **Exit `0`** (`Postgres: 96.79ms`, `Redis: 1.29ms`, `Qdrant: 7.62ms`, `Kafka: 5.13ms`) | Live Docker Compose services |
| **Git & DB Hygiene** | `git diff --check` / `SELECT datname FROM pg_database WHERE datname LIKE 'autosoc%'` | `git diff --check` **Exit `0`**; strictly **`autosoc_db`** present | `0` leftover ephemeral PG test DBs |

---

## 16. Remaining Limitations

1. **No Production Token Issuer Yet:** `get_token_verifier()` still returns `None` (fail-closed `401`) until `users`/`audit_logs` DDL and JWT/password issuer endpoints (`/api/v1/auth/*`) are approved.
2. **Alert / Incident Automatic Ingestion Hook Runtime:** `SIGMA_DETECTION_ENABLED` remains `False` by default, and live continuous Alert/Incident backfill from Kafka/HTTP `DetectionResultPipelineService` hooks still depends on Day 47–48 pipeline-wiring sign-off + policy locks (`ALERT_MIN_SEVERITY`, `INCIDENT_GROUPING_ANCHOR_POLICY`).
3. **Database-Backed `audit_logs` Table Deferred:** Security audit events are currently emitted deterministically as redacted JSON logs via `autosoc.audit` ([audit/logger.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/audit/logger.py)); durable PG `audit_logs` persistence awaits Auth ADR / Migration `012+`.
4. **Incident Status Mutations Unmounted (`404`/`405`):** UI and API keep incidents read-only (`enableStatusMutation = false`) pending approval of `PATCH /api/v1/incidents/{incident_id}/status`.
5. **Retained Telemetry Gaps (`6` items in Section 13):** Remain intentionally out of Phase 2 scope.

---

## 17. Day 48–49 Advisory Recommendation *(Advisory Only — Not Implemented)*

To close Phase 2 / Week 7 cleanly on Days 48–49 without introducing Phase 3 capabilities or violating the 36-week roadmap:

1. **Unresolved Project-Owner Sign-Offs Needed Before Day 48 Execution:**
   - Ratify `ALERT_MIN_SEVERITY` (`2` recommended default vs `1`), sentinel-host disposition (`POL-02`), and `INCIDENT_GROUPING_ANCHOR_POLICY` (`fixed_first_seen` recommended).
   - Approve the Day 48 Auth/RBAC provider design (JWT signing, `users` + `audit_logs` schema, `/api/v1/auth/*`, and staged auth timing for `/api/v1/events*`) plus whether Incident status mutations (`PATCH /api/v1/incidents/{id}/status`) or `/ws/alerts` are in scope before Day 49 closeout.
2. **Day 48 Security & Adversarial Verification Tasks:**
   - Test production JWT validation (`signature`, `exp`, `iss`/`aud`, brute-force `/auth/login` rate limit, logout/revocation) and database-backed `audit_logs` append/redaction once approved.
   - Verify end-to-end real-time delivery payloads (`?since=` polling or ticket-authenticated `/ws/alerts`) under burst replays for zero `raw_payload`/token leakage, monotonic ordering, and zero `behavioral.*` field spillover.
   - Run PostgreSQL `EXPLAIN ANALYZE` checks confirming `'simple'` GIN FTS index utilization on `command_line`/`domain` queries and execute frontend XSS/RBAC/responsive/accessibility adversarial checks across `/events`, `/alerts`, and `/incidents`.
3. **Day 49 Week 7 / Phase 2 Closeout Gate:**
   - Reconcile the `integration/day49` candidate across developers, run full multi-container Docker Compose E2E (`postgres`, `redis`, `kafka`, `qdrant` + browser CDP walkthrough), re-verify `40` Sigma rules + `SIGMA_DETECTION_ENABLED = False` + `100%` backend/frontend regression pass, and co-sign Phase 2 closure prior to Day 50 Phase 3 kickoff.
