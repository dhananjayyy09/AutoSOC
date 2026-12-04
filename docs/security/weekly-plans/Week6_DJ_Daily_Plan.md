# AutoSOC — Week 6 Daily Implementation Plan (DJ: Backend Infrastructure & Persistence)

**Owner:** DJ (Backend Infrastructure, Database, Orchestration, Reliability)  
**Phase:** Phase 2 — Security Data Layer  
**Week:** Week 6 — Feature Extraction and Rule-Based Detection (Sigma) (Days 36–42)  
**Starting Baseline:** `develop` (`56087d6`, verified ancestor `origin/integration/day35` `5d89dfc`)  
**Working Branch:** `feature/dj/day36`  
**Authoritative References:** [phase2-implementation-plan.md](file:///c:/Users/ALG/Documents/vs%20code/pro/autosoc/docs/security/phase2-implementation-plan.md), [security-data-contract.md](file:///c:/Users/ALG/Documents/vs%20code/pro/autosoc/docs/security/security-data-contract.md), [detection-pipeline.md](file:///c:/Users/ALG/Documents/vs%20code/pro/autosoc/docs/security/detection-pipeline.md)  
**Scope Notice:** Tracks DJ-owned infrastructure, PostgreSQL schema/migration, repository, API contract preservation, and pipeline integration tasks only. Pranjal owns deterministic feature extraction (`FeatureExtractorProtocol`) and Sigma rule curation/evaluation (`DetectionEngineProtocol`); Shreyash owns frontend UI integration (deferred until Week 7 / integration readiness). Week 6 is strictly deterministic rule-based detection (no ML models or rolling-window behavioral baselines).

---

## Day 36 (Project Week 6, Day 1) — `detection_results` Foundation & Pipeline Integration Hook (`VERIFIED`)

### Objective
Establish the PostgreSQL schema, SQLAlchemy ORM model, idempotent repository layer, and fault-isolated normalized-event pipeline extension seam for Week 6 per-event `DetectionResult` outputs without altering existing Day 28–30 detection endpoints or Week 5 ingestion/Kafka/normalization behavior.

### Specific DJ Workstream Tasks (Implemented Today)
- **`[ORIGINAL]` / `[PROPOSED]` Migration 009 & ORM Schema Parity:**
  - Created PostgreSQL DDL [009_create_detection_results.sql](file:///c:/Users/ALG/Documents/vs%20code/pro/autosoc/backend/app/db/migrations/009_create_detection_results.sql) defining `detection_results` with `ON DELETE RESTRICT` foreign keys to `normalized_events(id)` and `normalized_events(event_id)`, severity (`1..5`), confidence (`0.0..1.0`), `detector_type` enum `CHECK` constraints, `uq_detection_results_detection_id`, composite `uq_detection_results_event_detector` `(source_event_id, detector_type, detector_id, detector_version)`, `rule_metadata` JSONB, `feature_snapshot` JSONB, and query indexes.
  - Added `DetectionResultRecord` to [models.py](file:///c:/Users/ALG/Documents/vs%20code/pro/autosoc/backend/app/detection/models.py) using dialect-safe `_JSONB_VARIANT` and updated `_init_db_schema()` in [session.py](file:///c:/Users/ALG/Documents/vs%20code/pro/autosoc/backend/app/db/session.py).
- **`[ORIGINAL]` / `[PROPOSED]` Repository Persistence & Query Layer:**
  - Implemented [results_repository.py](file:///c:/Users/ALG/Documents/vs%20code/pro/autosoc/backend/app/detection/results_repository.py) (`persist_detection_result`, `persist_detection_results_batch`, `get_detection_result_by_id`, `list_detection_results_for_event`, `query_detection_results`) with rollback safety, UUID canonicalization, and idempotent conflict resolution.
- **`[PROPOSED]` Normalized-Event Pipeline Extension Seam:**
  - Added `NormalizedEventDetectionHookProtocol` in [protocols.py](file:///c:/Users/ALG/Documents/vs%20code/pro/autosoc/backend/app/events/protocols.py) and `DetectionResultPipelineService` in [result_service.py](file:///c:/Users/ALG/Documents/vs%20code/pro/autosoc/backend/app/detection/result_service.py) bridging `FeatureExtractorProtocol` + `DetectionEngineProtocol` to `DetectionResult` persistence.
  - Wired optional fault-isolated `detection_hook` support (`None` by default) into [ingestion_service.py](file:///c:/Users/ALG/Documents/vs%20code/pro/autosoc/backend/app/events/ingestion_service.py) and [kafka_bridge.py](file:///c:/Users/ALG/Documents/vs%20code/pro/autosoc/backend/app/events/kafka_bridge.py) preserving HTTP `/ingest` response contracts and manual Kafka offset commits.

### Dependencies & Coordination
- Coordinates cleanly with Pranjal's `FeatureExtractorProtocol`, `DetectionEngineProtocol`, and canonical `DetectionResult` contract (`app/detection/schemas.py`).
- Leaves Shreyash frontend untouched and keeps Day 28–30 `/api/v1/detections/*` contracts intact.

### Acceptance Criteria & Verification Approach
- `DetectionResultRecord` compiles cleanly on SQLite and matches live PostgreSQL `009_create_detection_results.sql` across repeated runs; multi-rule inserts and duplicate `(source_event_id, detector_type, detector_id, detector_version)` conflicts resolve cleanly; failing hooks isolate cleanly in HTTP `/ingest` and `KafkaIngestionBridge`.
- Verified via [test_day36_detection_results_foundation.py](file:///c:/Users/ALG/Documents/vs%20code/pro/autosoc/backend/tests/test_day36_detection_results_foundation.py), `compileall`, `verify.py`, and full backend regression test suite.

### Explicit Out-of-Scope Items
- Pranjal's deterministic feature extractor implementation, `pySigma` dependency/pipeline installation, Sigma YAML rule set curation, read/write HTTP API routes for `detection_results`, ML detectors, rolling-window behavioral baselines, and Week 7 alert deduplication.

---

## Day 37 (Project Week 6, Day 2) — Feature Extraction Storage Readiness & Coordination (`[PROPOSED] — Advisory`)

### Objective
Confirm schema/payload alignment with Pranjal's Week 6 feature extraction module and ensure `feature_snapshot` serialization, bounded sizing, and read-only configuration boundaries are ready before Sigma evaluation wiring.

### Specific DJ Workstream Tasks
- **`[PROPOSED]`** Validate `normalized_event_to_pipeline_dict()` field mapping (`event_type`, `process`, `command_line`, `metadata.parent_process`, `source_ip`, `destination_ip`, `domain`, `timestamp`) against Pranjal's implemented `Categorical`/`Network`/`Process`/`Dns`/`Temporal` feature outputs (`FeatureSetContract`).
- **`[PROPOSED]`** Add size/sanitization guards and JSON-serializability checks for `feature_snapshot` and `rule_metadata` before PostgreSQL `detection_results` inserts.
- **`[PROPOSED]`** Review PostgreSQL query plans on `detection_results` (`idx_detection_results_source_event_id`, `idx_detection_results_detector_id`, GIN index suitability if metadata queries are required later).

### Expected Files / Components
- `backend/app/detection/result_service.py`, `backend/app/detection/results_repository.py`, `backend/tests/test_day37_*.py`

### Dependencies & Coordination
- Pranjal's concrete `FeatureExtractorProtocol` output schema & `FeatureSetContract` fields; no frontend work by Shreyash.

### Acceptance Criteria & Verification Approach
- Feature snapshots produced from Sysmon, Zeek, Suricata, Auth, and Windows EventLog normalized events serialize deterministically into `detection_results.feature_snapshot` in live PostgreSQL without exceeding size/type invariants.

### Explicit Out-of-Scope Items
- Behavioral/historical `temporal.time_since_last_event_from_host` or `behavioral.*` features, ML feature scaling, and Sigma rule authoring.

---

## Day 38 (Project Week 6, Day 3) — Sigma Engine Runtime Config & Dependency Readiness (`[PROPOSED] — Advisory`)

### Objective
Support backend dependency packaging, read-only Sigma rule directory configuration, safe startup loading/diagnostics, and runtime wiring preparation for Pranjal's `pySigma` detection engine.

### Specific DJ Workstream Tasks
- **`[PROPOSED]`** Coordinate any approved `pySigma` / `PyYAML` dependency additions in `backend/requirements.txt` and Docker build verification (`REQ-INPUT-010`: safe YAML parsing only).
- **`[PROPOSED]`** Add typed `Settings` fields (`SIGMA_RULES_DIR`, `SIGMA_DETECTION_ENABLED`) in `backend/app/core/config.py` with path traversal guards and read-only mount documentation for Docker Compose.
- **`[PROPOSED]`** Wire configurable `DetectionResultPipelineService` construction cleanly for lifespan/API/Kafka runtime without blocking startup when rules directory is empty or detection is toggled off.

### Expected Files / Components
- `backend/requirements.txt`, `backend/app/core/config.py`, `docker-compose.yml`, `backend/app/detection/result_service.py`

### Dependencies & Coordination
- Pranjal's Sigma rule directory structure (`rules/sigma/...`) and `pySigma` pipeline adapter; coordinate container volume mounts.

### Acceptance Criteria & Verification Approach
- Backend image builds cleanly with pinned dependencies, startup loads rules read-only cleanly within timeout budgets, and toggling `SIGMA_DETECTION_ENABLED` isolates cleanly without impacting `/ingest` or `/ready`.

### Explicit Out-of-Scope Items
- Writing Sigma detection logic/rules (Pranjal), Elasticsearch DSL runtime deployment, or frontend rule management screens.

---

## Day 39 (Project Week 6, Day 4) — `detection_results` Read-Only API & Pipeline Observability (`[PROPOSED] — Advisory`)

### Objective
Coordinate with Shreyash and Pranjal on whether bounded, read-only API endpoints for querying `detection_results` (and/or health/diagnostics counters) should be exposed cleanly behind existing FastAPI v1 conventions.

### Specific DJ Workstream Tasks
- **`[PROPOSED]`** Define and review DTOs (`DetectionResultListResponse`, query allowlists, strict UUID validation) for `GET /api/v1/detections/results` and `GET /api/v1/detections/results/{detection_id}` without breaking Day 28–30 `/api/v1/detections/*` routes.
- **`[PROPOSED]`** Ensure sanitized structured logging and optional pipeline telemetry counters for evaluated/matched/error counts per `IngestionService` / `KafkaIngestionBridge`.
- **`[PROPOSED]`** Verify SQL query pagination stability and query-param allowlisting (`reject_unknown_query_params`).

### Expected Files / Components
- `backend/app/detection/contracts.py`, `backend/app/api/v1/endpoints/detections.py`, `backend/tests/test_day39_*.py`

### Dependencies & Coordination
- Alignment with Pranjal on response metadata and Shreyash on API contracts (keeping UI consumption deferred until agreed).

### Acceptance Criteria & Verification Approach
- Read-only endpoints enforce strict parameter allowlists, zero raw payload leakage, clean 404/422 handling, and zero regression on Day 28–30 detection endpoints.

### Explicit Out-of-Scope Items
- Frontend dashboard visualizations, alert deduplication mutations, or SOAR/incident write operations.

---

## Day 40 (Project Week 6, Day 5) — End-to-End Kafka -> Normalize -> Feature -> Sigma -> PG Integration (`[PROPOSED] — Advisory`)

### Objective
Integrate Pranjal's feature extractor + Sigma evaluator with DJ's `KafkaIngestionBridge` and `IngestionService` post-normalization hook under live multi-container execution.

### Specific DJ Workstream Tasks
- **`[PROPOSED]`** Wire active `DetectionResultPipelineService` into `KafkaIngestionBridge` and HTTP `/ingest` dependency providers cleanly behind explicit settings guards.
- **`[PROPOSED]`** Verify live Kafka ingestion of Sysmon/Zeek/Suricata/Auth/Windows EventLog fixtures -> PostgreSQL `normalized_events` -> `detection_results` end-to-end persistence and idempotent replay handling.
- **`[PROPOSED]`** Test transient database errors, malformed rule-match rejection isolation, duplicate event (`possible_duplicate=True`) policy compliance, and manual Kafka offset commit invariants under active Week 6 hooks.

### Expected Files / Components
- `backend/app/api/v1/endpoints/events.py`, `backend/app/events/kafka_bridge.py`, `backend/tests/test_day40_*.py`

### Dependencies & Coordination
- Requires Pranjal's Days 37–38 feature extractor and Sigma rule evaluator ready and unit-tested.

### Acceptance Criteria & Verification Approach
- Live broker messages matching curated Sigma rules persist deterministic `DetectionResultRecord` rows with accurate `mitre_techniques`, `severity`, `evidence`, and `feature_snapshot`; non-matching benign events yield zero findings; detection failures never lose raw/normalized events or break Kafka commits.

### Explicit Out-of-Scope Items
- Cross-event correlation, Redis alert deduplication (Week 7), and ML inference.

---

## Day 41 (Project Week 6, Day 6) — Concurrency, Failure Isolation & Security Hardening (`[PROPOSED] — Advisory`)

### Objective
Harden `detection_results` concurrency, PostgreSQL transaction boundaries, input/size protections, and index performance under burst ingestion.

### Specific DJ Workstream Tasks
- **`[PROPOSED]`** Run concurrent duplicate/burst evaluation tests against live PostgreSQL proving `uq_detection_results_event_detector` resolves cleanly without deadlocks or unhandled `IntegrityError` leaks.
- **`[PROPOSED]`** Verify strict `ON DELETE RESTRICT` integrity, redacted evidence/command-line handling (no secrets copied into `evidence` or `explanation_data`), and bounded memory/latency profiles under batch evaluation.
- **`[PROPOSED]`** Audit Docker Compose and `verify.py` / `/ready` diagnostics for any Week 6 config or read-only volume issues.

### Expected Files / Components
- `backend/app/detection/results_repository.py`, `backend/app/detection/result_service.py`, `backend/tests/test_day41_*.py`

### Dependencies & Coordination
- Coordinate with Pranjal on adversarial benign/malicious fixtures (`test_day41_*`).

### Acceptance Criteria & Verification Approach
- Concurrent ingestion bursts complete with zero unhandled SQLAlchemy errors, zero secret leaks in `detection_results` / logs, and stable PostgreSQL index usage.

### Explicit Out-of-Scope Items
- Week 7 alert lifecycle, Qdrant incident embeddings, and frontend alert triage views.

---

## Day 42 (Project Week 6, Day 7) — Week 6 Final Verification & Week 7 Alerting Handoff (`[PROPOSED] — Advisory`)

### Objective
Perform full Week 6 cross-service regression, live multi-container verification, migration consistency audit (`001`–`009`), and prepare Redis/PostgreSQL infrastructure readiness for Week 7 alert deduplication and incident creation.

### Specific DJ Workstream Tasks
- **`[PROPOSED]`** Execute full backend regression suite (`pytest backend/tests`), `compileall`, `verify.py`, and live Kafka + Redis + PostgreSQL Week 6 convergence tests.
- **`[PROPOSED]`** Verify clean PostgreSQL schema parity across Migrations `001`–`009` and zero regressions across Day 28–35 detection/lifecycle/ingestion behavior.
- **`[PROPOSED]`** Draft Week 7 interface readiness notes for `alerts` table, `sha256(detector_id + host + floor(timestamp / dedup_window_seconds))` Redis deduplication keys, and incident linkage.

### Expected Files / Components
- `backend/tests/test_day42_*.py`, `docs/security/weekly-plans/Week6_DJ_Daily_Plan.md`, Week 7 prep notes (advisory)

### Dependencies & Coordination
- Sign-off alignment with Pranjal (Sigma coverage + zero false-positive fixtures verified) and Shreyash (API readiness for Week 7 UI).

### Acceptance Criteria & Verification Approach
- Full backend test suite passes with zero failures/skips, live infrastructure probes pass, and `detection_results` provides clean inputs for Week 7 AlertGenerator.

### Explicit Out-of-Scope Items
- Implementing Week 7 `alerts` / `incidents` tables, alert deduplication workers, WebSocket/SSE push, or Phase 3 ML/LLM work.
