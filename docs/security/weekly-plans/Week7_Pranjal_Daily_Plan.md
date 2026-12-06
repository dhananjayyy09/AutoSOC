# AutoSOC — Week 7 Daily Implementation Plan (Pranjal: Cybersecurity Pipeline & Detection Semantics)

**Status:** `IN_PROGRESS — DAYS_44_45_COMBINED_IMPLEMENTATION` *(Day 43 Baseline & Remediation Accepted at `develop` `ae71479`)*
**Owner:** Pranjal (Cybersecurity Telemetry, Alert/Incident Semantics & Adversarial/Security Validation)
**Roadmap Position:** Phase 2 — Security Data Layer | Week 7 (Days 43–49): Alert, Incident, Search and Realtime Integration
**Active Working Branch:** `feature/pranjal/day44-45` *(branched cleanly from `develop` `ae71479`; historical Week 6 reference: `a4edfb5`)*
**Master Reference:** [Week7_Implementation_Plan.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/weekly-plans/Week7_Implementation_Plan.md)

> *Note: Historical Day 43–44 gate-hold records below are preserved verbatim as audit history prior to Week 6/Day 43 acceptance.*

---

## Day 42 Acceptance Gate Dependency
No Week 7 code or new feature branches (`feature/pranjal/day43`) may be opened until maintainer formally accepts Week 6 / resolves [day42_integration_report.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/integration/day42_integration_report.md) acceptance Area 11 (`Browser E2E`) and aligns Section 16 to `509ba25` / `a4edfb5`.

---

## Existing Cybersecurity Pipeline Audit Summary
- **Verified Inputs ([models.py#L150-L256](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/models.py#L150-L256), [schemas.py#L100-L165](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/schemas.py#L100-L165)):**
  - `40` validated `experimental` Sigma YAML rules (`6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001..5009`), `SIGMA_DETECTION_ENABLED = False` by default.
  - `DetectionResultRecord` provides required `detector_id` (`String(128)`), `source_event_ref["host"]` (no standalone `host` column on `detection_results`), nullable `event_timestamp` (`String(64)` UTC ISO 8601), `created_at` (`DateTime(timezone=True)`), `severity` (`1..5`), `confidence`, `mitre_tactics`, `mitre_techniques`, redacted `evidence`, `matched_indicators`, `rule_metadata`, `explanation`, and FK `normalized_event_row_id -> normalized_events.id`.
- **Two Critical Semantic Gaps Identified for Day 43 Resolution:**
  1. **Rule Family Extraction:** All `40` Sigma rules share UUID prefix `6d4a8e21-8f2c-...`, whereas Day 28 legacy rules ([rules.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/rules.py)) use `DET-AUTH-001` (`DET-AUTH`). Naively splitting UUIDs on `"-"[:2]` collapses all `40` Sigma rules into one `6d4a8e21-8f2c` family! Pranjal must formalize exact deterministic `rule_family` extraction semantics with DJ on Day 43 (and document how the baseline `"first two segments of detector_id namespace"` spec applies cleanly without semantic collisions).
  2. **Status Enum Mismatch:** Backend [AlertStatusEnum](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/schemas.py#L92-L97) defines `open | acknowledged | closed | false_positive`, while [detection-pipeline.md#L385](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/detection-pipeline.md#L385) + [phase2-implementation-plan.md#L335-L340](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/phase2-implementation-plan.md#L335-L340) define Incident lifecycle `new -> investigating -> contained -> closed` and `investigating -> false_positive`.
  3. **Deferred Limitations Retained:** Note coordinate `test_day39_detection_results_sigma_api.py#L733-L739` (`<= 40` rule pagination) before any future Sigma rule addition; Zeek `notice`, stateful Zeek `conn`, Linux `su`, Sysmon EventID 8 `StartAddress`/`StartModule`/`StartFunction`, and DNS response-size metrics stay out of Week 7 scope unless explicitly prioritized.

---

## Daily Schedule (Days 43â€“49)

### Day 43 â€” `DetectionResult -> Alert` Contract, `rule_family` Semantics & Protocol Sign-Off
- **Objective:** Freeze security semantics for Alert deduplication, host/timestamp resolution, Incident grouping (`rule_family`), and search fixtures while keeping schemas/migrations with DJ.
- **Tasks:**
  1. Define the `DetectionResult -> Alert` input & enrichment contract with DJ:
     - Required fields & nullable fallbacks: `detector_id`, `host = source_event_ref["host"]` (normalized lowercase fallback `normalized_event.host`), and epoch-second timestamp conversion with strict UTC ISO parsing (`event_timestamp` -> `source_event_ref["timestamp"]` -> `created_at`).
     - Enriched `Alert` context (`user_name -> user`, `source_ip`, `destination_ip`, `destination_port`) sourced from linked `NormalizedEvent` via `normalized_event_row_id` (plus MITRE tactics/techniques & redacted evidence transfer).
  2. Resolve & document the `rule_family` interpretation for `"first two segments of the detector_id namespace"` (`DET-AUTH-001` vs Sigma UUIDs sharing `6d4a8e21-8f2c`), severity aggregation behavior when deduplicating, and incident lifecycle security rules (`new -> investigating -> contained -> closed`, `investigating -> false_positive`).
  3. Review DJ's real-time delivery ADR (payload redaction / zero secret leakage in `/ws/alerts` or `?since=` alert notifications) and audit zero `behavioral.*` / `time_since_last_event_from_host` introduction.
- **Dependencies:** Week 6 formal acceptance gate; DJ backend contract session.
- **Deliverables:** Signed-off `DetectionResult -> Alert` & `rule_family` semantic spec integrated into Day 43 contract docs (DJ owns any DDL/migrations).
- **Tests / Acceptance:** Documented deterministic truth table covering timestamp bucket boundaries, `event_timestamp=None`, UTC offset conversion, and `rule_family` test vectors.
- **Explicit Exclusions:** Creating SQL migrations, alert APIs, ML risk scoring, or adding new Sigma rule batches.

### Day 44 â€” Alert Mapper Logic Verification & Deduplication Test Vectors
- **Objective:** Deliver and test deterministic security semantic mappers and boundary deduplication fixtures alongside DJ's Migration `010`.
- **Tasks:**
  1. Implement/validate pure Python `DetectionResult -> AlertPayload` security mapping helpers (severity preservation, redacted title/description synthesis from `rule_metadata`, `evidence` bounded copy, `mitre_tactics`/`mitre_techniques` preservation, host canonicalization, UTC timestamp bucket math `floor(ts / dedup_window_seconds)`).
  2. Build adversarial & boundary deduplication test vectors (`test_day44_alert_semantics_dedup_vectors.py`): same rule + host across same window (`t=299s` vs `t=300s` boundary), different hosts same rule (`no dedup`), different rules same host (`no dedup`), nullable `event_timestamp` fallback, and DST/timezone-offset normalization (`+05:30` -> UTC).
  3. Confirm zero mutations to Week 6 `normalized_events` or `detection_results` rows and zero `behavioral.*` features.
- **Dependencies:** Day 43 frozen contract; DJ's `app/alerts/schemas.py` & `dedup.py` interfaces.
- **Deliverables:** Alert mapping helpers (or shared schema validation fixtures) + `test_day44_alert_semantics_dedup_vectors.py`.
- **Tests / Acceptance:** 100% deterministic SHA-256 hash vector agreement with DJ's `dedup.py`; redaction preserves zero plaintext credentials/tokens across test vectors.
- **Risks:** Clock/TZ offset drift causing split buckets -> strictly require UTC normalization before `floor()`.
- **Explicit Exclusions:** Writing DB migrations or UI components.

### Day 45 â€” Benign, Duplicate & Adversarial Alert Generation Validation
- **Objective:** Validate alert generation behavior against multi-source security telemetry (Sysmon, Zeek, Suricata, Auth), duplicate storms, and adversarial inputs.
- **Tasks:**
  1. Construct Day 45 validation suite (`test_day45_alert_security_validation.py`) exercising DJ's alert creation pipeline on `DetectionResult` outputs from all 5 Week 5â€“6 source types (keeping `SIGMA_DETECTION_ENABLED = False` outside explicitly scoped test contexts).
  2. Verify:
     - Repeated identical detections within 5-minute window increment `count` without creating duplicate alerts (`32` corporate benign events produce `0` alerts).
     - Malformed/unredacted tokens (`Bearer ...`, API keys, passwords in `command_line`/`url`) are stripped/redacted in persisted Alert descriptions/evidence/metadata.
     - Legacy Day 28 detections (`detections` table) vs Week 7 alerts (`alerts` table) do not cross-corrupt or duplicate semantically.
  3. Validate `PATCH /api/v1/alerts/{alert_id}/status` auditability/reason sanitization (prevent control-char / injection payloads).
- **Dependencies:** DJ's Day 45 alert service & endpoints.
- **Deliverables:** `test_day45_alert_security_validation.py`.
- **Tests / Acceptance:** Multi-source benign replay produces `0` false alerts; concurrent duplicate burst produces `1` alert with exact `count`; secret strings absent from alert JSONB/API responses.
- **Explicit Exclusions:** Multi-event cross-source incident correlation chains beyond Phase 2 grouping rule.

### Day 46 â€” Incident Grouping Semantics & PostgreSQL FTS Security Fixtures
- **Objective:** Verify Phase 2 incident grouping criteria (`same host + 15-min window + rule_family`), invalid transition rejection, and `command_line`/`domain` search fixtures.
- **Tasks:**
  1. Build incident grouping validation suite (`test_day46_incident_grouping_semantics.py`) testing:
     - Cluster separation across hosts (`host-a` vs `host-b`), outside 15-minute window (`+901s`), and distinct `rule_family` namespaces.
     - Valid transitions (`new -> investigating -> contained -> closed`, `investigating -> false_positive`) and illegal shortcuts (`new -> contained`, `closed -> investigating`, `false_positive -> contained`).
  2. Deliver security-focused FTS search test fixtures (`test_day46_fts_security_fixtures.py`) verifying GIN `tsvector` queries against realistic Windows PowerShell/LOLBIN `command_line` tokens (`-EncodedCommand`, `certutil`, `rundll32`, `sekurlsa`), Zeek/Suricata `domain` lookups (`.c2.tunnel`, Punycode/DGA domains), and SQL injection / LIKE wildcard (`%`, `_`, `\`) resistance under `REQ-INPUT-011`.
- **Dependencies:** DJ's Day 46 Migration `011` GIN FTS + incident service.
- **Deliverables:** `test_day46_incident_grouping_semantics.py`, `test_day46_fts_security_fixtures.py`.
- **Tests / Acceptance:** All grouping window/family boundary cases and SQL injection/special-character search inputs pass safely with bounded query results.
- **Explicit Exclusions:** Attack graph construction, causal parent-child correlation engine, behavioral baselines.

### Day 47 â€” Pipeline Statistics Semantic Integrity & Cross-Stage Audit
- **Objective:** Validate semantic consistency from raw telemetry -> normalized event -> feature snapshot -> detection result -> alert -> incident and verify `/api/v1/stats/pipeline` metrics.
- **Tasks:**
  1. Verify `/api/v1/stats/pipeline` distinguishes counts accurately without conflating `Event != DetectionResult != Alert != Incident` ([security-data-contract.md#L466-L476](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/security-data-contract.md#L466-L476)).
  2. Validate search & filter parity across `GET /api/v1/events`, `GET /api/v1/alerts`, and `GET /api/v1/incidents` (severity `1..5`, host case-insensitivity, UTC time windows, RBAC enforcement alignment).
  3. Confirm retained Week 6 catalog integrity (`40` rules, `0` issues, `SIGMA_DETECTION_ENABLED = False` by default).
- **Dependencies:** DJ's Day 47 incident & stats endpoints.
- **Deliverables:** Cross-stage verification test additions in `test_day47_incidents_stats_rbac.py` / `test_day47_security_pipeline_integrity.py`.
- **Tests / Acceptance:** Stage count reconciliation checks pass on multi-source mixed (malicious + benign + invalid) replay batches.
- **Explicit Exclusions:** Phase 3 ML metrics or agent accuracy benchmarks.

### Day 48 â€” Real-Time Payload Semantics, Ordering & Replay Stress Tests
- **Objective:** Validate security content, secret redaction, ordering, and deduplication of real-time alert events under sustained replay bursts.
- **Tasks:**
  1. Test real-time alert notification payloads under multi-source replay bursts (Sysmon + Zeek + Suricata + Auth): ensure no `raw_payload` / PII / token leakage in WS frames or incremental `/api/v1/alerts?since=` payloads.
  2. Verify monotonic ordering and duplicate alert burst suppression (`count` increments remain accurate without duplicate UI toast floods).
  3. Run explicit negative check confirming zero `behavioral.*` or `temporal.time_since_last_event_from_host` leakage anywhere in Alert/Incident/Realtime outputs.
- **Dependencies:** DJ's Day 48 real-time delivery + Shreyash subscription integration.
- **Deliverables:** `test_day48_realtime_security_audit.py`.
- **Tests / Acceptance:** Mixed replay passes with `0` unredacted secrets, deterministic ordering, and zero deferred behavioral fields.
- **Explicit Exclusions:** Week 8+ / Phase 3 capabilities.

### Day 49 â€” Full Week 7 Security Calibration Closeout & Phase 3 Handoff Assessment
- **Objective:** Complete security-data sign-off for Week 7 (Phase 2 closeout), run full security test matrices, and document Phase 3 interface readiness without starting Day 50 work.
- **Tasks:**
  1. Execute Pranjal's full security regression suite (Days 22â€“49 telemetry, normalization, feature extraction, 40-rule Sigma calibration, alert dedup, incident grouping, FTS security fixtures).
  2. Update `Week7_Pranjal_Daily_Plan.md` verification log and compile advisory Phase 3 readiness notes (confirming `Alert`, `Incident`, and `DetectionResult.explanation_data`/`feature_snapshot` readiness for Day 50+ LLM triage / ML / TI work).
- **Dependencies:** Integrated Day 49 candidate from DJ & Shreyash.
- **Deliverables:** `test_day49_week7_security_closeout.py`, updated daily plan closeout notes.
- **Acceptance:** Full security suite green, `0` false alerts on benign replay corpus, `SIGMA_DETECTION_ENABLED = False` preserved, zero Phase 3 code introduced.

---

## Day 43 â€” Read-Only Security Audit & Alert Semantics Report *(Hard Gate Triggered)*

> **Execution Posture:** Because Week 6 (`integration/day42` `509ba25` / `develop` `a4edfb5`) does **not** yet have a maintainer formal acceptance record resolving or accepting the Day 42 Chrome DevTools block, the Day 43 hard gate applies. Only read-only repository inspection and specification/report documentation occurred today; **zero** Python code, Sigma rules, schemas, migrations, or test code files were added or modified.

### 1. Git Preflight Summary
- **Repository Root:** `C:/Users/ASUS Vivobook/Desktop/AutoSoc`
- **Current Branch & `HEAD`:** `develop` at `a4edfb5c467de5afa07ffa7e7b81828ce7768cee` (`merge: integrate AutoSOC Day 42`, matching `origin/develop` and `origin/HEAD`)
- **Day 42 Integration State:** `integration/day42` / `origin/integration/day42` committed at `509ba25` (reconciled atop `fefa483` and `feb0be4`); no active `MERGE_HEAD`.
- **Working Tree Before Day 43 Edit:** Clean except the 4 untracked Week 7 planning drafts (`Week7_Implementation_Plan.md`, `Week7_DJ_Daily_Plan.md`, `Week7_Pranjal_Daily_Plan.md`, `Week7_Shreyash_Daily_Plan.md`).
- **Stashes & Branches Preserved:** `stash@{0}` and `stash@{1}` (`feature/pranjal/day32-parsing-normalization`), `feature/pranjal/day42` (`c221c45`), `origin/feature/shreyash/day42` (`feb0be4`).

### 2. Week 6 Formal Acceptance Status
- **Status:** **`NOT FORMALLY ACCEPTED` (`BLOCKED_PENDING_WEEK6_ACCEPTANCE`)**.
- Although `509ba25` and `a4edfb5` committed and promoted Day 42 onto `develop`, [day42_integration_report.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/integration/day42_integration_report.md#L202-L233) inside `a4edfb5` records `Formally Accepted? No` and Acceptance Area 11 (`Browser E2E & responsive verification`) = `BLOCKED`, with stale Section 16 pre-commit SHAs (`fefa483` / `feb0be4`) and no subsequent maintainer acceptance record.

### 3. Verified Existing `DetectionResult` Schema Summary
Inspected directly in [detection/models.py#L150-L256](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/models.py#L150-L256), [detection/schemas.py#L100-L165](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/schemas.py#L100-L165), [result_service.py#L115-L202](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/result_service.py#L115-L202), and [results_repository.py#L201-L265](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/results_repository.py#L201-L265):
- Table `detection_results` holds unique `detection_id` (`String(36)`), composite unique `(source_event_id, detector_type, detector_id, detector_version)`, `ON DELETE RESTRICT` FKs (`normalized_event_row_id -> normalized_events.id`, `source_event_id -> normalized_events.event_id`), `source_event_ref` (`JSONB` non-null `{event_id, timestamp, host, event_type}`), nullable `event_timestamp` (`String(64)`), `detector_type` (`rule_sigma`, `ml_classification`, `ml_anomaly`, `correlation`, `threat_intel`), `detector_id` (`String(128)`), `detector_version` (`String(64)`), `severity` (`CHECK 1..5`), `confidence` (`CHECK 0.0..1.0`), `matched_indicators`, `evidence`, `mitre_tactics`, `mitre_techniques`, `explanation`, `explanation_data`, `rule_metadata`, and non-null `created_at` (`DateTime(timezone=True)`).
- [normalized_event_to_pipeline_dict](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/result_service.py#L73-L112) & FK `normalized_event_row_id` provide `user_name`, `source_ip`, `destination_ip`, `destination_port`, `source_type`, and `host` on [NormalizedEvent](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/events/models.py#L58-L123).

### 4. `DetectionResult -> Alert` Security Input Contract Specification

| Alert Field | Authoritative Source | Required | Validation Rule | Null Behaviour | Malformed Behaviour | Transformation / Redaction |
|---|---|---|---|---|---|---|
| `source_detection_id` | `DetectionResultRecord.detection_id` | Yes | Canonical lowercase UUID v4 (`parse_detection_uuid`) | Reject (`ValidationError`) | Reject before DB/Redis touch | Lowercase strip; store in alert/link provenance |
| `detector_id` | `DetectionResultRecord.detector_id` | Yes | Matches `_DETECTOR_ID_PATTERN` (`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$`) | Reject | Reject (`422` / quarantined error log) | Preserve exact canonical ID for Sigma/legacy rules; trim outer spaces only if agreed |
| `detector_version` | `DetectionResultRecord.detector_version` | Yes | Non-empty string `1..64` chars, no control chars/NUL | Default rejected at source; raise validation error | Reject | Track latest version in metadata on dedup updates |
| `rule_family` | Derived from `detector_id` (+ `rule_metadata` coordination) | Yes | Non-empty lowercase token `1..64` chars | Fallback requires Day 43 ADR sign-off | Reject | See Section 5 semantics (`DET-AUTH` vs Sigma UUID ADR) |
| `severity` | `DetectionResultRecord.severity` | Yes | Integer (`not bool`), `1 <= severity <= 5` | Reject | Reject (`DetectionResultValidationError`) | Retain max severity on dedup increment (`max(existing, incoming)`) if agreed |
| `confidence` | `DetectionResultRecord.confidence` | Yes | Finite float (`not bool`), `0.0 <= confidence <= 1.0` | Reject | Reject (`NaN`/`Inf`/out-of-range) | Preserve deterministic `1.0` for Sigma |
| `host` | `NormalizedEvent.host` -> `source_event_ref["host"]` | Yes (for dedup) | Non-empty `<= 128` chars, no control chars, not sentinel (`unknown`/`-`/`(empty)`/`null`) | Do **not** collapse missing hosts onto shared `"unknown"` bucket | Reject or quarantine from shared dedup | Strip whitespace + lowercase canonical hostname |
| `event_timestamp` | `DetectionResultRecord.event_timestamp` -> `source_event_ref["timestamp"]` -> `created_at` | Yes (effective) | Explicit UTC timezone offset (`Z` or `Â±HH:MM`) | Ordered fallback to `source_event_ref["timestamp"]`, then `created_at` | Reject unparseable / naive strings unless fallback agreed; never emit epoch `0` silently | Normalize to UTC ISO 8601 + integer epoch seconds (`dt.timestamp()`) |
| `source_event_ref` / `event_ids` | `source_event_id` + `source_event_ref` + `NormalizedEvent` | Yes | Valid UUID v4 `event_id` | Fail validation (`ON DELETE RESTRICT` upstream) | Reject malformed UUID or non-dict ref | Bounded unique append to alert event list / join table without copying `raw_payload` |
| `evidence` & `matched_indicators` | `DetectionResultRecord.evidence` / `matched_indicators` | Optional (`[]`) | `evidence` list of dicts (`<= 256` items, `<= 65,536` UTF-8 bytes, depth `<= 16`), indicators `list[str]` | Coerce `None` to `[]` | Reject invalid types/oversize/NUL (`results_repository.py`) | Run `redact_sensitive_text()` again defensively; never expose raw payloads/secrets |
| `mitre_tactics` & `mitre_techniques` | `DetectionResultRecord.mitre_tactics` / `mitre_techniques` | Optional (`[]`) | List of bounded non-control strings (`TAxxxx` / `Txxxx[.xxx]`) | Default `[]` | Strip invalid/empty items or reject control chars | Deduplicate ordered union on dedup hit |
| `count` & `status` | Alert lifecycle state | Yes | `count >= 1` (`int`); `status` coordinated with DJ (`AlertStatusEnum` vs Week 7 contract) | Initialize `count = 1`, initial status per frozen ADR | Reject invalid transition with 409/422 & zero DB mutation | Increment `count += 1` + update `last_seen_at` on dedup cache/DB hit |

*Enrichment context sourced via FK `normalized_event_row_id -> normalized_events`: `user_name -> user`, `source_ip`, `destination_ip`, `destination_port`, `source_type`.*

### 5. `detector_id` Canonicalization & `rule_family` Interpretation
- **Contract Rule:** Phase 2 defines Incident `rule_family` as **"the first two segments of `detector_id` namespace."**
- **Verified Empirical Conflict on Existing Rules (`develop` `a4edfb5`):**
  - Day 28 legacy rules ([rules.py#L216-L592](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/rules.py#L216-L592)) use hyphenated semantic IDs: `DET-AUTH-001` (`DET-AUTH`), `DET-DNS-001` (`DET-DNS`), `DET-NET-001` (`DET-NET`).
  - All `40` Week 6 Sigma YAML rules share UUID namespace `6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001..5009`. Splitting on `-` and taking 2 segments yields **`6d4a8e21-8f2c`** for **every single Sigma rule** (PowerShell execution, LSASS credential dumping, Zeek DNS tunneling, Suricata exploit, Linux SSH brute force all collapse into the same family).
- **Recommended Day 43 Contract Choice (Pending DJ + Maintainer ADR Sign-Off):**
  - Keep strict 2-segment extraction normalized lowercase across delimiters `[-_.:]` for multi-segment semantic IDs (`det-auth-001 -> det-auth`), AND record an explicit joint decision on whether UUID-based Sigma `detector_id`s keep literal `6d4a8e21-8f2c` (strict spec reading) vs deriving deterministic sub-family tags when `detector_type == "rule_sigma"` (e.g., `sigma:<mitre_tactic_primary>` or `sigma:<product>.<service>`) without violating the Day 43 freeze.

### 6. Host & Timestamp Handling + Deduplication Edge Cases (`sha256(detector_id + host + floor(timestamp / dedup_window_seconds))`)
- **Hash Input Canonicalization:**
  - `dedup_hash = hashlib.sha256(f"{detector_id}{host_norm}{math.floor(ts_epoch / dedup_window_seconds)}".encode("utf-8")).hexdigest()`
  - Concatenate exact string order `detector_id`, normalized `host`, and stringified integer `time_bucket = math.floor(ts_epoch / dedup_window_seconds)`. Do **not** alter the formula without architecture sign-off.
- **Verified Nuances & Edge Cases:**
  1. **Missing / Sentinel Host (`"unknown"` Collision Hazard):** `_default_source_event_ref()` ([result_service.py#L120](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/result_service.py#L120)) sets `"host": str(norm_record.host or "unknown")`. Treating `"unknown"`, `""`, `"-"`, `"(empty)"` as valid hostnames would silently merge unrelated unattributed assets into one alert & incident. Security validation must treat sentinel hosts as missing (`NormalizedEvent.host` first; reject dedup collision by keying/quarantining `"unknown"` -> e.g., explicit error/quarantine or un-deduped alert flag per DJ ADR).
  2. **Nullable `event_timestamp` & Timezone Offsets:** Resolve `DetectionResultRecord.event_timestamp` -> `source_event_ref["timestamp"]` -> `created_at`. Parse with `datetime.fromisoformat(...)` enforcing timezone-aware UTC normalization (`astimezone(timezone.utc)`) so `2026-12-05T15:30:00+05:30` hashes identically to `2026-12-05T10:00:00Z`. Reject naive strings without TZ offset unless explicitly fallen back to `created_at` and audited as a warning.
  3. **Window Boundaries:** With `dedup_window_seconds = 300`, epoch `1796484899.999` -> bucket `5988282`; `1796484900.000` -> bucket `5988283` (distinct Alerts cleanly).
  4. **Redis Cache Hit vs Stale Cache vs Replay:** Cache `{autosoc:alert:dedup:<hash> -> alert_id}` (`TTL = 300s`). Replayed identical `detection_id` (retried consumer delivery of the *same* `DetectionResult`) must remain idempotent via `(alert_id, detection_id)` / `(source_event_id)` linkage rather than artificially inflating `count`; distinct `DetectionResult` rows in the same bucket increment `count += 1`. Redis cache hit whose PG row is missing falls back to PG upsert & repairs cache; Redis unavailable falls back to PostgreSQL `UNIQUE (dedup_hash)`.

### 7. Incident Grouping & Lifecycle Validation Specification
- **Grouping Criteria:** `(host_normalized, rule_family, window_15m)` where `within_15m` evaluates `|alert_ts - incident_window_anchor| <= 900` seconds (anchor = `first_seen_at` or `last_seen_at` frozen in DJ Day 43 ADR; note boundary `+900s` inclusive vs `+901s` separate Incident!). Missing `host` or unparseable `timestamp` must **never** silently join unrelated Incidents.
- **Permitted Lifecycle Transitions:**
  - `new -> investigating`
  - `investigating -> contained`
  - `contained -> closed`
  - `investigating -> false_positive`
- **Invalid Transitions (Must Reject with HTTP `409`/`422` & No Mutation):** `new -> contained`, `new -> closed`, `new -> false_positive`, `contained -> investigating`, `contained -> false_positive`, `closed -> *`, `false_positive -> *`.

### 8. Planned Security Test Scenarios (15 Deterministic Fixture Specifications â€” Not Written to `backend/tests/` Due to Hard Gate)
1. **Valid Single Alert Creation:** Sysmon EventID `1` PowerShell `-EncodedCommand` (`1001`) -> creates 1 Alert (`count=1`, redacted evidence, valid MITRE `TA0002`/`T1059.001`, host `wkst-01.corp.local`).
2. **Repeated Equivalent Detections:** Two distinct `detection_id` / `source_event_id` rows for rule `1001` on `wkst-01.corp.local` at `t` and `t+60s` inside same `300s` bucket -> 1 Alert (`count=2`, both `event_ids` linked).
3. **Different `detector_id`s Same Host/Time:** Rules `1001` and `1002` firing on same host & timestamp -> 2 separate Alerts (`count=1` each).
4. **Same `detector_id` Different Hosts:** Rule `5001` on `dns-sensor-01` vs `dns-sensor-02` at same timestamp -> 2 separate Alerts.
5. **Same Host Different Rule Families:** `DET-AUTH-001` (`det-auth`) vs `DET-NET-001` (`det-net`) on `gw-01` -> separate Incidents (`rule_family` isolation).
6. **Timestamp Window Boundary (`299.9s` vs `300.0s`):** Epochs aligned to `k*300 + 299` vs `k*300 + 300` -> bucket increment produces 2 separate Alerts.
7. **Missing `event_timestamp`:** `DetectionResultRecord(event_timestamp=None)` resolves cleanly from `source_event_ref["timestamp"]` or `created_at` without crashing.
8. **Malformed / Naive Timestamps:** `"not-a-timestamp"` and naive `"2026-12-05T10:00:00"` rejected explicitly rather than hashed to epoch `0`.
9. **Missing / Sentinel Host:** `host=None`, `""`, `"unknown"`, `"-"` never merges unrelated events into a shared `"unknown"` Alert or Incident.
10. **Invalid Severity (`0`, `6`, `True`, `"high"`):** Rejected cleanly by Pydantic/repository guards without poisoning SQLAlchemy sessions.
11. **Malformed / Unredacted Evidence:** Non-JSON objects, NUL bytes, depth `> 16`, or embedded `--token=SecretVal` / `Bearer abc` -> rejected for invalid JSON or redacted cleanly before Alert persistence.
12. **Duplicate `source_event_ref` Across Multi-Rule Match:** Single `mshta` Sysmon event firing both `1002` & `1003` preserves FK integrity to the single `normalized_events` row while emitting 2 Alerts (one per `detector_id`).
13. **Replayed / Retried Consumer Delivery (`Same detection_id`):** Re-delivering the exact same `detection_id` returns the existing Alert idempotently without inflating `alert.count`.
14. **Benign Multi-Source Replay (`32` corporate events):** Evaluates to `0` Sigma matches -> `0` Detection Results -> `0` Alerts -> `0` Incidents.
15. **Incident Grouping Edge Cases & Transitions:** `+900s` merges into same Incident while `+901s` creates new Incident; multi-alert host escalation preserves highest severity (`max`); `new -> investigating -> contained -> closed` and `investigating -> false_positive` succeed while `new -> closed` and `closed -> investigating` fail with `409`/`422`.

### 9. Search & Filter Validation Fixtures (Week 7 Contract Alignment)
Coordinate validation atop existing [NormalizedEventQueryParams](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/events/query_contract.py#L223-L374) & [DetectionResultQueryParams](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/contracts.py#L562-L680):
- **Host:** Case-insensitive normalized lookup (`wkst-01` == `WKST-01`); max `128` chars; reject control characters/NUL (`""` trimmed to `None`).
- **Source (`source` / `source_type`):** Case-insensitive enum validation against `SourceTypeEnum` (`sysmon`, `zeek`, `suricata`, `auth`, `windows_event_log`, `auditd`); invalid source returns structured `422`.
- **Event Type (`event_type`):** Lowercase alphanumeric dot-notation (`^[a-z0-9_]+(\.[a-z0-9_]+)*$`, max `64` chars).
- **Time Range (`start_time`, `end_time`):** Explicit UTC `Z`/offset required, rejects naive ISO strings and `start_time > end_time` (`422`), boundary inclusivity `start == end` permitted.
- **Severity:** Strict non-boolean int `1..5` (reject `0`, `6`, `True`, `"high"`).
- **Alert Status:** Strict enum validation once Week 7 `AlertStatusEnum` is frozen (no silent `"false-positive"` -> `"false_positive"` coercion).
- **Pagination & Parameterized Queries:** Enforce `1 <= limit <= 100`, `0 <= offset <= 10_000`, reject unknown parameters (`extra="forbid"`), and test SQL injection / wildcard (`%'; DROP TABLE`, `%_\\`) payloads across GIN `command_line` / `domain` search fixtures.

### 10. Files Changed Today
- Updated [Week7_Pranjal_Daily_Plan.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/weekly-plans/Week7_Pranjal_Daily_Plan.md) (added this Day 43 Read-Only Audit & Semantic Contract Report).
- **Zero** code, schema, migration, Sigma rule, or test files added or modified (`backend/` and `frontend/` untouched).

### 11. Read-Only Verification Results (`develop` `a4edfb5`)
- **Live Infrastructure (`cd backend; .\.venv\Scripts\python.exe verify.py`):**
  `Postgres: True (190.61ms)`, `Redis: True (4.59ms)`, `Qdrant: True (27.54ms)`, `Kafka: True (8.28ms)` (exit `0`).
- **Bytecode Check (`cd backend; .\.venv\Scripts\python.exe -m compileall -q app tests`):** Exit `0`.
- **Existing Day 42 Verification Suite (`cd backend; .\.venv\Scripts\python.exe -m pytest tests\test_day42_week6_verification.py -q --tb=short`):** **`49 passed in 143.93s (0:02:23)`** (`0` failed, `0` skipped).

### 12. Limitations & Unresolved Architecture Decisions
1. **Week 6 Gate Open:** Maintains hard block on Week 7 code/migrations until Chrome E2E / Edge acceptance and `day42_integration_report.md` refresh complete.
2. **Sigma UUID `rule_family` Collision:** All `40` Sigma rules share `6d4a8e21-8f2c`; DJ + Pranjal must freeze exact family derivation on Day 43 ADR.
3. **Auth / RBAC / Rate-Limit Missing Stub (`app/auth/__init__.py`):** `backend/app/auth/__init__.py` is empty; RBAC enforcement on alert status mutations remains blocked until DJ freezes the auth contract.
4. **`AlertStatusEnum` Naming Mismatch:** Reconcile `open/acknowledged/closed/false_positive` vs `investigating`/`resolved` with DJ and Shreyash before Day 44 schema freeze.
5. **Retained Week 6 Exclusions:** `<= 40` rule pagination test bound (`test_day39_detection_results_sigma_api.py#L733-L739`), Zeek `notice`/stateful `conn`, Linux `su`, Sysmon EventID 8 `StartAddress`/`StartModule`/`StartFunction`, DNS response-size metrics, `behavioral.*`, and `temporal.time_since_last_event_from_host`.

### 13. Advisory Day 44 Recommendation *(Do Not Implement Until Gate Clears)*
Once maintainer records formal Week 6 sign-off and DJ + Pranjal + Shreyash freeze (a) the `AlertStatusEnum` & `rule_family` UUID ADR and (b) the real-time delivery ADR:
- Cut `feature/pranjal/day44` from accepted `develop` alongside DJ's `Migration 010` (`alerts` & `incidents`).
- Implement pure-Python `DetectionResult -> AlertPayload` canonicalization helpers (with strict missing-host & UTC timestamp guards) and convert the 15 specification scenarios in Section 8 above into `backend/tests/test_day44_alert_semantics_dedup_vectors.py`, keeping DJ's migrations and Shreyash's UI completely isolated.

---

## Day 44 — Read-Only Gate Re-Audit & Hold Report *(Blocked — No Implementation Authorized)*

### 1. Acceptance Gate Verdict & Evidence
- **Gate Verdict:** **`BLOCKED_PENDING_WEEK6_ACCEPTANCE`** — Week 7 Day 44 implementation is **NOT authorized**; strictly read-only inspection was performed.
- **Verification Across All 6 Mandatory Gate Conditions:**
  1. **Week 6 explicitly formally accepted:** **MISSING.** Although `509ba25` (`origin/integration/day42`) and `a4edfb5` (`merge: integrate AutoSOC Day 42`) were promoted onto `develop`, [day42_integration_report.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/integration/day42_integration_report.md#L202-L214) still explicitly records `Formally Accepted? No` and Acceptance Area 11 (`Browser E2E & responsive verification`) = `BLOCKED`, and no maintainer acceptance record or updated Day 42 closure sign-off exists after Day 43 (`fb35941`).
  2. **Accepted baseline available:** **MISSING.** `develop` (`fb35941`) promotes Day 43 planning/audit docs atop Day 42, and every Week 7 plan ([Week7_Implementation_Plan.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/weekly-plans/Week7_Implementation_Plan.md#L3), [Week7_DJ_Daily_Plan.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/weekly-plans/Week7_DJ_Daily_Plan.md#L3), [Week7_Shreyash_Daily_Plan.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/weekly-plans/Week7_Shreyash_Daily_Plan.md#L3), [Week7_Pranjal_Daily_Plan.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/weekly-plans/Week7_Pranjal_Daily_Plan.md#L3)) remains marked `DRAFT — BLOCKED_PENDING_WEEK6_ACCEPTANCE`.
  3. **DJ and Pranjal agreed on `rule_family` derivation:** **MISSING.** [Week7_Implementation_Plan.md §3.3.1](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/weekly-plans/Week7_Implementation_Plan.md#L73-L79), DJ's Day 43 plan, and Pranjal's Day 43 audit leave `derive_rule_family()` (resolving Sigma UUID prefix `6d4a8e21-8f2c` vs `DET-*` rules) unresolved pending a joint Day 43 ADR.
  4. **Alert/Incident DTOs and status enums frozen:** **MISSING.** Reconciling frontend placeholder [types/index.ts#L724-L752](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/frontend/src/types/index.ts#L724-L752) with backend `AlertStatusEnum`, `IncidentStatus` (`new -> investigating -> contained -> closed`, `investigating -> false_positive`), `snake_case` payload schemas, and `MIN_SEVERITY_TO_ALERT` (`1` vs `2`) remains unfrozen ([Week7_Shreyash_Daily_Plan.md#L43-L48](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/weekly-plans/Week7_Shreyash_Daily_Plan.md#L43-L48)); `backend/app/alerts/__init__.py` and `backend/app/incidents/__init__.py` remain empty, and migrations stop at `009_create_detection_results.sql`.
  5. **Host and timestamp resolution rules approved:** **MISSING.** Sentinel-host collision prevention (`"unknown"` in `_default_source_event_ref`) and `event_timestamp -> source_event_ref["timestamp"] -> created_at` UTC epoch-second fallback remain documented proposals awaiting joint ADR sign-off.
  6. **Security and real-time contracts agreed:** **MISSING.** [backend/app/auth/__init__.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/auth/__init__.py) and `backend/app/audit/__init__.py` remain empty stubs; Auth/RBAC/CSRF/rate-limit policy is unfrozen; and [Week7_Shreyash_Daily_Plan.md#L49-L50](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/weekly-plans/Week7_Shreyash_Daily_Plan.md#L49-L50) states no real-time delivery protocol (`GET /api/v1/alerts?since=` vs `WS /ws/alerts`) is locked.

### 2. Repository Root, Branch, `HEAD` & Baseline Verified
- **Repository Root:** `C:/Users/ASUS Vivobook/Desktop/AutoSoc`
- **Current Branch & `HEAD`:** `develop` at `fb359416a336827366458468ea293168ec74b476` (`merge: integrate AutoSOC Day 43`)
- **Upstream:** `origin/develop` (`origin/HEAD`) matches `fb359416a336827366458468ea293168ec74b476`
- **Day 43 / Day 42 History Checked:** `4d421ab` (`origin/integration/day43`, merging `7d042ca` / `eeb0d77` `feature/pranjal/day43` + `fe52069` `origin/feature/shreyash/day43`) and `509ba25` (`integration/day42` -> `a4edfb5`).
- **Pre-Edit Working Tree & Stashes:** Clean (`## develop...origin/develop`), zero code diff in `a4edfb5..fb35941 -- backend/app backend/tests frontend/src`; `stash@{0}` and `stash@{1}` intact; no `feature/pranjal/day44` branch created due to gate block.

### 3. Approved Contracts Used
- **Week 7 Contracts:** None frozen/approved yet.
- **Verified Immutable Week 6 Baseline Contracts Inspected:** [detection/models.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/models.py), [detection/schemas.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/schemas.py), [result_service.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/result_service.py), [results_repository.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/results_repository.py), [contracts.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/detection/contracts.py), [events/query_contract.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/events/query_contract.py), and Migrations `001`–`009`.

### 4. Mapping & Validation Changes
- **None.** Per Section 2 Hard Gate, zero Python modules, Sigma YAML rules (`40` rules preserved), feature mappings, Pydantic schemas, SQL migrations, or pytest test files were added or modified. Only this Day 44 entry in [Week7_Pranjal_Daily_Plan.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/weekly-plans/Week7_Pranjal_Daily_Plan.md) was updated.

### 5. Verification Commands & Exact Results *(Executed Directly on `develop` `fb35941`)*
- `cd backend; .\.venv\Scripts\python.exe verify.py` -> Exit `0` (`Postgres: True (158.51ms)`, `Redis: True (2.07ms)`, `Qdrant: True (20.9ms)`, `Kafka: True (5.18ms)`).
- `cd backend; .\.venv\Scripts\python.exe -m compileall -q app tests` -> Exit `0`.
- `cd backend; .\.venv\Scripts\python.exe -m pytest tests\test_day42_week6_verification.py -q --tb=short` -> Exit `0` (**`49 passed in 65.57s (0:01:05)`**, `0` failed, `0` skipped).
- *(Historical reports distinguished: `day42_integration_report.md` recorded `903` backend pytest tests and `432` frontend Jest tests prior to Day 42 promotion; not re-run in full today since zero code/tests changed in `a4edfb5..fb35941` and Week 7 implementation remained blocked.)*

### 6. Limitations & Unresolved Security Decisions
- Formal Week 6 acceptance and Chrome-vs-Edge browser verification policy decision remain missing in [day42_integration_report.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/integration/day42_integration_report.md).
- Joint Day 43 architectural/security decisions remain unsigned: (1) `derive_rule_family()` for Sigma UUID `detector_id`s, (2) `AlertStatus` / `IncidentStatus` DTOs & `MIN_SEVERITY_TO_ALERT` (`1` vs `2`), (3) missing/sentinel `"unknown"` host quarantine vs rejection rule, (4) `event_timestamp` fallback vs naive timestamp handling, (5) Auth/RBAC/CSRF/rate-limit enforcement compatibility across existing Week 4–6 endpoints & tests, and (6) `?since=` polling vs `/ws/alerts` ticketed WebSocket protocol.
- Retained Week 6 exclusions unchanged (`<= 40` rules / `test_day39_detection_results_sigma_api.py#L733-L739`, Zeek `notice`/stateful `conn`, Linux `su`, Sysmon EventID 8 `StartAddress`/`StartModule`/`StartFunction`, DNS response-size metrics, `behavioral.*`, `temporal.time_since_last_event_from_host`).

### 7. Git Safety Confirmation
- Stayed on `develop` (`fb35941`), did not create `feature/pranjal/day44`, made zero changes outside `docs/security/weekly-plans/Week7_Pranjal_Daily_Plan.md`, preserved `stash@{0}` and `stash@{1}`, left `ChangeLog.md`, `Decisions.md`, `Flow.md`, original roadmap, DJ/Shreyash plans, and all code/test files untouched, and executed no commit, push, merge, or promotion.

### 8. Day 45 Advisory Recommendation *(Gate-Conditional; Preserves Phase 2 Week 7 Sequence)*
Day 45 implementation cannot safely jump ahead of uncompleted Week 6 sign-off, Day 43 ADRs, and Day 44 schema/mapping foundations:
1. **Prerequisite Gate & Contract Lock First:** Obtain explicit maintainer Week 6 acceptance (`Formally Accepted? Yes` + browser verification decision), then have DJ, Pranjal, and Shreyash formally freeze the Day 43 ADRs (`rule_family`, Alert/Incident DTOs/enums, host/timestamp resolution, Auth/RBAC policy, and realtime transport).
2. **Execute Deferred Day 44 Mapping Foundation Before Day 45 Alert Replay:** Branch cleanly from accepted `develop`, let DJ land Migration `010+` (`alerts`, `incidents`, `auth`) while Pranjal implements the pure-Python `DetectionResult -> AlertPayload` canonicalization/validation helpers and deterministic deduplication/incident-grouping/search-filter vector suite (`test_day44_alert_semantics_dedup_vectors.py`), before proceeding into Day 45 alert-generation pipeline replay (`32`-event benign replay -> `0` alerts, duplicate burst -> `count` increment, and secret redaction checks).

---

## Days 44 & 45 Combined Implementation Plan *(Active Execution on `feature/pranjal/day44-45` from `ae71479`)*

### Implementation Order
1. **Day 44 Foundation — Pure `DetectionResult -> Alert` Security Mapping, Eligibility, Host/Timestamp Validation & Replay Idempotency Coordinator (`backend/app/alerts/mapper.py` + `app/alerts/__init__.py`):**
   - Establish exact `DetectionResult` / `DetectionResultRecord` + `NormalizedEvent` provenance field extraction without inventing fields (`source_detection_id`, `detector_id`, `detector_version`, `rule_id`/`model_id`, `rule_family`, `source_event_ref`, `host`, `event_timestamp`/`created_at`, `severity`, `confidence`, `rule_metadata`, scrubbed `evidence`, MITRE context, and normalized event network/user enrichment).
   - Codify severity ordering verification (`1=Informational < 2=Low < 3=Medium < 4=High < 5=Critical`), configurable `MIN_SEVERITY_TO_ALERT` eligibility evaluation (recommending `2` per `detection-pipeline.md#L477` without altering `DetectionResult` persistence or silently mutating global detection behavior), strict host precedence (`NormalizedEvent.host` -> `source_event_ref.host`) with sentinel rejection and explicit mismatch detection, and strict UTC timestamp precedence (`event_timestamp` -> `source_event_ref.timestamp` -> `created_at`).
   - Implement protocol-driven `AlertDeduplicationCoordinator` (`AlertPersistenceStoreProtocol` + `AlertDedupCacheProtocol`) plus deterministic in-memory durable store & failure-injectable Redis cache (`autosoc:dedup:alert:<hash>`, `ttl == dedup_window_seconds`) validating all 8 replay/concurrency/failure-recovery cases without encroaching on DJ's DDL `010+` or Day 46 REST routes.
2. **Day 45 Foundation — Incident Grouping, Severity Aggregation & Rule-Family / Telemetry Gap Verification (`backend/app/incidents/grouping.py` + `app/incidents/__init__.py`):**
   - Implement deterministic Incident grouping evaluation (`same host` + `same rule_family` + `900s` window + non-terminal active status), supporting explicit window anchor modes (`fixed_first_seen` vs `sliding_last_seen`) and recommending fixed first-seen anchoring to prevent slow-drip unbounded chaining and duplicate cluster races.
   - Implement monotonic severity aggregation (`aggregate_incident_severity = max(existing, incoming)`) preserving highest relevant severity across out-of-order, lower, higher, same, and duplicate alerts, plus concurrent/terminal (`closed`, `false_positive`, `contained`) guardrails.
3. **Security Validation Suites (`backend/tests/test_day44_detection_to_alert_security.py`, `backend/tests/test_day45_incident_rule_family_and_security.py`):**
   - Full positive, boundary, malformed, adversarial, concurrency, Redis/PG failure-injection, 40-rule Sigma family determinism + `experimental` disabled-by-default checks, 32-event benign replay (`0` alerts), RBAC/injection/pagination/leakage checks, and historical telemetry gap regression checks (`zeek notice`, `zeek conn` stateful fields, Linux `su`, Sysmon EventID 8 thread fields, DNS response size, `<= 40` rule pagination test assumption vs `64` loader ceiling).

### Dependencies & Cross-Developer Boundaries
- Builds atop reconciled Day 43 contracts in `develop` (`ae71479`) without modifying DJ's or Shreyash's plans, protected governance docs (`ChangeLog.md`, `Decisions.md`, `Flow.md`), database migrations (`001`–`009`), Sigma YAML rules (`40` rules), or starting Day 46 REST endpoints / Day 47 runtime hooks / Phase 3 features.
- Coordinates SQL `010+` unique constraints (`UNIQUE (dedup_hash)` + `UNIQUE (detection_result_id)` + active Incident `(host, rule_family)` row locking) and `AlertQueryParams` (`source_ip`/`destination_ip` frontend filter delta) cleanly with DJ and Shreyash.

### Acceptance Criteria
- Verified 100% pass across all new Day 44 & Day 45 security suites (`test_day44_detection_to_alert_security.py`, `test_day45_incident_rule_family_and_security.py`), all Day 43 contract suites, and full backend + frontend regression suites.
- `0` skipped/relaxed assertions, `SIGMA_DETECTION_ENABLED = False` preserved, clean `git status` & `git diff --check`, and complete Day 44–45 implementation report & traceability matrix authored.

### Planned Verification Commands
```powershell
cd backend
.\.venv\Scripts\python.exe -m compileall -q app tests
.\.venv\Scripts\python.exe -m pytest tests/test_day44_detection_to_alert_security.py tests/test_day45_incident_rule_family_and_security.py tests/test_day43_week7_contracts.py -v --tb=short -rs
.\.venv\Scripts\python.exe -m pytest -q -rs --tb=short
cd ..\frontend
npx tsc --noEmit
npm run lint
npx jest --runInBand --no-cache
```

### Execution Log & Verification Results (`feature/pranjal/day44-45` from `ae71479`)
- **Detailed Implementation Report:** [day44_45_pranjal_implementation_report.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/integration/day44_45_pranjal_implementation_report.md)
- **Code & Test Deliverables:** [mapper.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/alerts/mapper.py), [alerts/__init__.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/alerts/__init__.py), [grouping.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/incidents/grouping.py), [incidents/__init__.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/incidents/__init__.py), [test_day44_detection_to_alert_security.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/tests/test_day44_detection_to_alert_security.py), [test_day45_incident_rule_family_and_security.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/tests/test_day45_incident_rule_family_and_security.py).
- **Verified Results (After Final Code Edits):**
  - `compileall -q app tests`: Exit `0`
  - Focused Day 43–45 security suites: **`73 passed in 23.53s`** (`0` failed, `0` skipped)
  - Full backend `pytest -q -rs --tb=short`: **`976 passed in 862.69s (0:14:22)`** (`0` failed, `0` skipped)
  - Frontend `tsc --noEmit` & `npm run lint`: Exit `0`; full Jest: **`39/39` suites, `445/445` tests passed in `107.963 s`**
  - Live `backend/verify.py`: Postgres `252.97ms`, Redis `2.61ms`, Qdrant `17.56ms`, Kafka `5.67ms`; `SIGMA_DETECTION_ENABLED = False`, `6` Week 4–6 Postgres tables intact, `26` FastAPI routes (`0` unapproved routes).

---

## Day 46 & Day 47 — Integrated Pipeline Security Audit, PostgreSQL Concurrency, Auth/RBAC & Conservation Execution *(Completed)*

- **Branch / Baseline / HEAD:** `feature/pranjal/day46-47` branched cleanly from accepted Day 44–45 baseline `develop` (`3d6627a`; integration lineage `9049b44` -> `6b71e3d` / `e308ca6` atop `ae71479`). Uncommitted working tree preserved per §15.
- **Detailed Implementation Report:** [day46-47_pranjal_implementation_report.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/integration/day46-47_pranjal_implementation_report.md)
- **Scope & Constraints Preserved:** Phase 2 Week 7 only (`SIGMA_DETECTION_ENABLED = False`, `ALERT_MIN_SEVERITY = 2`, `ALERT_DEDUP_WINDOW_SECONDS = 300`, `INCIDENT_GROUPING_WINDOW_SECONDS = 900`, `INCIDENT_GROUPING_ANCHOR_POLICY = "fixed_first_seen"`). Zero Phase 3 features, zero Sigma YAML changes, zero changes to `ChangeLog.md` / `Decisions.md` / `Flow.md`, and zero edits to DJ/Shreyash daily plans.

### Day 46 & Day 47 Security Hardening Applied (`3` backend fixes)
1. **Alert Eligibility Severity Range Guard ([service.py#L261-L273](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/alerts/service.py#L261-L273)):** Fixed `AlertService.process_detection_result` to validate `1 <= severity <= 5` before evaluating `_min_severity_to_alert`, preventing invalid out-of-range severities (e.g., `0`, `-1`) from being silently reported as `skipped_below_severity` instead of `skipped_invalid_input`.
2. **Post-Commit Redis Replay Cache Repair ([repository.py#L243-L307](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/alerts/repository.py#L243-L307)):** Extracted `_warm_or_repair_redis_cache` and wired post-commit cache repair on concurrent `IntegrityError` replay recovery (`uq_adl_detection_result_id`) and SQLite fallback conflict retries, keeping Redis strictly secondary and never written before DB commit.
3. **Incident `first_seen` / Naive-UTC Repository Parity ([repository.py#L354-L420](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/incidents/repository.py#L354-L420)):** Aligned `group_alert_into_incident` with `app/incidents/grouping.py` by comparing naive-safe UTC `db_alert.first_seen` against `matched_first` during alert merges and initializing new `IncidentRecord` bounds to `min(alert_first_dt, alert_ts)` / `max(alert_first_dt, alert_ts)`.

### Day 46 & Day 47 Test Suites Created (`2` files, `10` tests; `6` live isolated PG + `4` pure/static)
1. [test_day46_alert_pipeline_security_audit.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/tests/test_day46_alert_pipeline_security_audit.py) (`4` tests): Integrated `AlertService` -> `mapper.py` 13-point audit, severity policy (`min_severity=2` default + `1` override + bool/`NaN`/`Inf`/range checks), host precedence/conflicts/sentinels/`255`-char bounds + TZ offset/corrupt timestamp checks, and all `14` replay/dedup/Redis outage/timeout/corrupt/miss/rollback/FK-failure/cache-repair/PG-concurrency cases on isolated ephemeral PG + live Redis.
2. [test_day47_incident_auth_search_conservation_security.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/tests/test_day47_incident_auth_search_conservation_security.py) (`6` tests): All `12` Incident grouping/lifecycle/terminal-state scenarios on isolated PG (`1:1` parity with `grouping.py`), fail-closed `401`/forged-header/`403`/`200`/`409`/real-Redis `429 + Retry-After`/redacted `autosoc.audit` logging, `/events*` SQLi/wildcard escaping (`command_line` + `domain`) + Day 27 compat + auth-ready clone, `32`-event benign corpus (`0` alerts/incidents/leaks) + mixed conservation + malicious synthetic Sigma E2E, `40`-rule + `4` deterministic families + `64` ceiling (`65`th rejected) + `6` retained telemetry gaps, and OpenAPI vs `frontend/src/*` contract verification.

### Post-Edit Execution Log (`feature/pranjal/day46-47` at `3d6627a`)
- `cd backend; .\.venv\Scripts\python.exe -m compileall -q app tests`: **Exit `0`**
- `cd backend; .\.venv\Scripts\python.exe -m pytest tests/test_day46_alert_pipeline_security_audit.py tests/test_day47_incident_auth_search_conservation_security.py -v --tb=short -rs`: **`10 passed in 91.69s (0:01:31)`** (`0` failed, `0` skipped; `6` isolated PG tests + `4` unit/catalog/static contract tests)
- Focused Day 27–45 & Sigma Regression (`13` test files): **`226 passed in 211.52s (0:03:31)`** (`0` failed, `0` skipped)
- Full Backend Suite (`88` `test_*.py` files): **`996 passed in 827.38s (0:13:47)`** (`0` failed, `0` skipped)
- Frontend Verification (`npx tsc --noEmit`, `npm run lint`, `npm test -- --runInBand --no-cache`): **Exit `0`**, **`42 passed, 42 total` suites; `462 passed, 462 total` tests** (`0` failed, `0` skipped)
- Live Services (`verify.py`): `Postgres: True (96.79ms)`, `Redis: True (1.29ms)`, `Qdrant: True (7.62ms)`, `Kafka: True (5.13ms)`; all `5` containers healthy; `pg_database` contains strictly `autosoc_db` (`0` orphaned test DBs); `34` FastAPI routes (`SIGMA_DETECTION_ENABLED = False`, `ALERT_MIN_SEVERITY = 2`); `git diff --check` **Exit `0`**.

---

## Day 48 & Day 49 — Phase 2 Final Security Verification & Closure Readiness *(Completed)*

- **Branch / Baseline:** `feature/pranjal/day48-49` created cleanly from verified accepted Day 46–47 integration baseline `develop` (`4e2eec0`, tree-identical `e260abda279a4d38a1c6dd72e03e62f70d36e325` with `integration/day46-47` `3fa503a` atop `4d686ec`). Uncommitted working tree preserved (`0` commits, `0` pushes, `0` merges).
- **Detailed Implementation & Closure Report:** [day48-49_pranjal_implementation_report.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/integration/day48-49_pranjal_implementation_report.md)
- **Code Hardening Applied (`1` backend compatibility/integrity fix):**
  - [backend/app/incidents/repository.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/app/incidents/repository.py#L201-L405): Added `_sync_linked_active_incident` inside `group_alert_into_incident` so that when an already-linked Alert expands via out-of-order arrival or severity escalation in `deduplicated` mode, active (`new` / `investigating`) linked Incidents synchronize monotonic `severity`, `first_seen = min(...)`, `last_seen = max(...)` (bounded by `window_seconds = 900` under `fixed_first_seen`), `affected_hosts`, `affected_users`, `event_ids`, `mitre_tactics`, and `mitre_techniques` without incrementing `alert_count` and while keeping terminal/frozen Incidents (`contained`, `closed`, `false_positive`) immutable.
- **Security Closure Test Suite Added (`1` file, `4` tests on isolated PG + live Redis):**
  - [backend/tests/test_day48_49_phase2_security_closure.py](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/backend/tests/test_day48_49_phase2_security_closure.py): Live end-to-end orchestration (`Ingestion -> Normalization -> Detection -> DetectionResult Persistence -> Alert Eligibility -> AlertService -> IncidentService -> ?since= Polling`), `32`-event benign corpus (`0` detections/alerts/incidents), malformed XML & malicious synthetic inert fixtures, out-of-order + severity escalation Incident sync vs terminal `closed` freeze, stale valid-UUID Redis cache repair, failed Redis write PG durability, `event_timestamp=None` fallback chain, concurrent `5`-Alert / `6`-worker Incident convergence, `40` Sigma + `4` `DET-*` rule families + invalid YAML fault isolation + `64` ceiling (`65`th rejected) + `6` retained telemetry gaps, and cross-developer RBAC/Audit/OCC/`404` route checks.
- **Post-Edit Execution Log (`feature/pranjal/day48-49`):**
  - `compileall -q app tests`: **Exit `0`**
  - Day 46–49 Combined Security Suites (`4` files): **`22 passed in 89.98s (0:01:29)`** (`0` failed, `0` skipped)
  - Focused Phase 2 Security, Sigma, Normalization, Concurrency & Live Kafka Regression (`26` files): **`340 passed in 337.14s (0:05:37)`** (`0` failed, `0` skipped)
  - Full Backend Suite (`90` `test_*.py` files): **`1008 passed in 804.16s (0:13:24)`** (`0` failed, `0` skipped)
  - Live Infrastructure (`verify.py`): `Postgres: True (104.76ms)`, `Redis: True (0.95ms)`, `Qdrant: True (7.49ms)`, `Kafka: True (2.07ms)`; PG DB list strictly `autosoc_db` (`0` leftover test DBs, `12` Phase 1–2 tables); Redis `autosoc:dedup:alert:*` empty (`0` leaked keys); all `10` Project-Owner Decisions & `6` retained telemetry limitations preserved intact.
- **Phase 2 Readiness Status:** **`CONDITIONALLY_READY_FOR_PHASE2_CENTRAL_CLOSURE`** *(pending central Day 48–49 integration across DJ/Pranjal/Shreyash and explicit Project-Owner Decisions `#1–#10` sign-off before production auth/mutation rollout or Day 50 Phase 3 start).*
