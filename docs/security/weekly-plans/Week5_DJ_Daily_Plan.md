# AutoSOC â€” Week 5 Daily Implementation Plan (DJ: Backend Infrastructure)

**Owner:** DJ (Backend Infrastructure, Storage, Orchestration, Reliability)
**Phase:** Phase 2 â€” Security Data Layer
**Week:** Week 5 â€” Parsing, Normalization, Validation & Storage Hardening
**Branch / Baseline:** `feature/dj/day34` branched from `develop` (`149818b`, integrating Day 33 commit `a644f30`)
**Scope Notice:** Tracks DJ-owned infrastructure tasks only. Pranjal's parsers/normalizers and Shreyash's frontend tasks appear strictly as interface dependencies.

---

## Continuity-Recovery Summary (Days 29â€“33 Verified from Git History)

No pre-existing `docs/security/weekly-plans/Week5_DJ_Daily_Plan.md` file existed at the Day 34 baseline. Completed prior days below are reconstructed strictly from verified commits on `develop`:

- **Day 29 (`f6d5221`, integrated `aa09ab7`) â€” `[CARRY-FORWARD]` Completed Baseline:** Detection lifecycle API endpoints (`detections.py`), repository persistence, schema synchronization (`db/session.py`), and detection contracts.
- **Day 30 (`cca1280`, integrated `32c4a36`) â€” `[CARRY-FORWARD]` Completed Baseline:** Detection lifecycle concurrency protection and PostgreSQL constraint hardening (`detections`, `detection_lifecycle_history`).
- **Day 31 (`f308563`, integrated `4e356d3`) â€” `[CARRY-FORWARD]` Completed Baseline:** Backend API/middleware security hardening (`RequestSizeLimitMiddleware`, `CORS_ALLOW_ORIGINS`, query allowlisting, UUID lookup sanitization, structured validation/redaction).
- **Day 32 (`17c8909`, integrated `a9d4304` / `599092e`) â€” `[CARRY-FORWARD]` Completed Baseline:** Backend security & parsing/normalization regression suite (`test_day32_security_regression.py`), ingestion and normalized-event storage baseline.
- **Day 33 (`34eb86a`, integrated `a644f30` / `149818b`) â€” `[CARRY-FORWARD]` Completed Baseline:** End-to-end `possible_duplicate` propagation into `NormalizedEvent.event_metadata`, always-on `SemanticEventValidator` wiring (`EVENT_CHECK_STALENESS`, `EVENT_STALE_DAYS`, `EVENT_FUTURE_SKEW_SECONDS`), Migration `008` + ORM index/constraint parity, concurrent `persist_normalized_event` conflict safety, UTF-8-safe 65,536-byte truncation + Day 22 HTTP 422 contract preservation, `tzdata==2026.5`, and live PostgreSQL integration verification.

---

## Day 34 â€” Redis Level-1 Deduplication & Kafka Runtime Ingestion Bridge (Active)

### Daily Objectives
1. **`[ORIGINAL]` / `[CARRY-FORWARD]` Redis Level-1 Deduplication Cache (`security-data-contract.md` Â§7.3, Â§10.2.2; `phase2-implementation-plan.md` Week 4â€“5):**
   - Implement atomic `raw_hash` check-and-mark (`SET ... NX EX <ttl>`) on `autosoc:dedup:raw_hash:<sha256>` using `redis_service.client` with configurable TTL.
   - Support semantically distinct optional `source_event_id` deduplication (`autosoc:dedup:source_event_id:<source>:<sha256_of_id>`) without conflating it with `raw_hash`.
   - Wire Redis Level-1 dedup into `IngestionService` / `persist_raw_envelope` so duplicates are marked `possible_duplicate=True` (propagated into `metadata.possible_duplicate`), never silently dropped, with PostgreSQL `raw_event_envelopes` preserved as durable source of truth and automatic fail-open degradation on Redis outages/timeouts.
2. **`[ORIGINAL]` / `[CARRY-FORWARD]` Kafka Runtime Ingestion & DLQ Bridge (`phase2-implementation-plan.md` Weeks 4â€“5; `security-data-contract.md` Â§10.2.3):**
   - Build lifecycle-safe Kafka producer and manual-offset-commit consumer workers inside `backend/app/services/kafka_client.py` and `backend/app/events/kafka_bridge.py` (using existing `kafka_contract.py` models/helpers).
   - Consume raw topics (`autosoc.raw.sysmon`, `autosoc.raw.zeek`, `autosoc.raw.suricata`, `autosoc.raw.auth`), dispatch into `IngestionService` / `NormalizationService`, commit offsets **only** after durable PostgreSQL persistence or successful dead-letter delivery (`autosoc.errors.ingestion`, `autosoc.errors.parse`, `autosoc.errors.validation`, `autosoc.unsupported`), bound retries against infinite loops, and prevent raw payload/secret logging.
   - Integrate worker lifecycle cleanly into `lifespan.py` without blocking HTTP startup, duplicating consumers, leaking background tasks, or degrading synchronous `POST /api/v1/events/ingest` when Kafka is unreachable.

### External Interface Dependencies
- **Pranjal:** Parser/normalizer behavior invoked strictly via `IngestionService`, `NormalizationService`, and `kafka_contract.resolve_failure_route` contracts (no parser/normalizer implementation edits).
- **Infrastructure:** Local Docker `redis` (`127.0.0.1:6379`) and `kafka` (`127.0.0.1:9092`, internal-only Docker listener config) plus `autosoc_postgres` (`127.0.0.1:5432`).

### Deliverables
- Updated Redis settings & Level-1 dedup cache helpers (`backend/app/core/config.py`, `backend/app/services/redis_client.py`, `backend/app/events/repository.py`, `backend/app/events/ingestion_service.py`).
- Kafka runtime producer/consumer + DLQ bridge and lifespan integration (`backend/app/services/kafka_client.py`, `backend/app/events/kafka_bridge.py`, `backend/app/core/lifespan.py`, `backend/app/core/config.py`).
- Dedicated Day 34 unit, mocked-failure, concurrency, and conditional live Redis/Kafka tests (`backend/tests/test_day34_redis_kafka_runtime.py`).

### Acceptance Criteria
- Atomic Redis Level-1 dedup detects repeated `raw_hash` and optional `source_event_id` within configured TTL without race conditions or payload leakage in keys/logs.
- Redis unavailability, timeouts, and recovery never drop events or corrupt PostgreSQL duplicate flags.
- Kafka runtime consumer/producer commits offsets only after durable PostgreSQL handling or terminal DLQ routing to the exact `KafkaTopic` matching `kafka_contract.py`, handles transient retry exhaustion safely, keeps HTTP `/ingest` operational during Kafka outages, and cleanly closes on shutdown/reload.
- All Day 34 unit/mocked tests, available live infrastructure tests, and existing backend regression tests pass without modifying Pranjal/Shreyash modules or Week 6+ scope.

---

## Day 35 â€” Week 5 Infrastructure Convergence & End-to-End Verification (Verified)

### Daily Objectives
- **`[PROPOSED]` Live Multi-Container Streaming & Storage Verification:** Execute end-to-end validation across live Kafka (`autosoc.raw.*` + `autosoc.errors.*` + `autosoc.unsupported`), live Redis Level-1 dedup TTL expiry/recovery, and live PostgreSQL `raw_event_envelopes` / `normalized_events` persistence under restart, outage/recovery, and concurrent load.
- **`[PROPOSED]` Week 5 Infrastructure Hardening & Observability Check:** Validate `verify.py` and FastAPI `/health` & `/ready` telemetry, confirm repeated lifespan start/stop cycles leave zero leaked background consumer tasks or unclosed infra clients, verify Migrations `001`â€“`008` parity on live PostgreSQL, and diagnose/fix the combined-run Day 28 `live_postgres_day28` asyncpg pooled-connection skip without weakening any assertions.

### Prerequisites
- Merged Day 34 Redis Level-1 dedup, Kafka runtime ingestion/DLQ bridge, Pranjal Day 34 parsers, and Shreyash Day 34 UI alignment on `develop` (`24fed4b` / `integration/day34` `38ae65f`).
- Healthy local Docker Compose services (`postgres`, `redis`, `kafka`, `zookeeper`, `qdrant`).

### Actual Deliverables
- Live multi-container convergence, outage/recovery, dedup, migration parity, and readiness verification suite (`backend/tests/test_day35_week5_verification.py`).
- Combined-run PostgreSQL test fixture pool-disposal fix resolving the cross-loop `'NoneType' object has no attribute 'send'` skip (`backend/tests/test_phase2_detection_concurrency_day30.py`, `backend/tests/test_phase2_detection_day28.py`).
- Updated DJ Week 5 Daily Plan (`docs/security/weekly-plans/Week5_DJ_Daily_Plan.md`).

### Acceptance Criteria & Day 35 Verification Status
- End-to-end Kafka-ingested telemetry (`sysmon`, `zeek`, `suricata`, `auth`, `windows_event_log`) flows deterministically into PostgreSQL and/or all 4 DLQ topics (`autosoc.errors.ingestion`, `autosoc.errors.parse`, `autosoc.errors.validation`, `autosoc.unsupported`) under live broker execution with strict manual offset commits, bounded retries, outage `/ingest` compatibility, and zero message loss on recovery.
- Live Redis atomic `SET NX EX` concurrency, real TTL expiration, PostgreSQL Level-2 fallback during Redis outage, and recovery preserve `possible_duplicate` metadata accurately across DB and API retrieval.
- Full backend test suite (`pytest backend/tests`), `compileall`, `verify.py`, and `git diff --check` execute cleanly with zero failures and zero skipped Day 28 live PostgreSQL tests for Week 5 closure and clean Week 6 handoff.


### Central Integration Reconciliation & Closure (`integration/day35`)
- **Cross-Team Fixes Applied & Verified:**
  - Updated `_is_parse_failure_message` in `backend/app/events/kafka_bridge.py` so Stage-2 Zeek typed TSV (`".log tsv payload"`) and Zeek JSON parser errors (`"zeek json payload"`, `"zeek payload must be"`) plus Suricata JSON parser errors route deterministically to `autosoc.errors.parse` while genuine validation errors continue routing to `autosoc.errors.validation`.
  - Added idempotent `uq_raw_event_envelopes_ingestion_id` unique-constraint reconciliation inside `_init_db_schema()` (`backend/app/db/session.py`) matching Migration `001` for databases initialized through SQLAlchemy metadata.
  - Resolved the `test_day35_week5_verification.py` filename collision by retaining all 5 DJ infrastructure tests alongside Pranjal's 9 parser/persistence tests plus 2 integration Zeek DLQ regression tests (`16/16` passed).
- **Unified Central Verification:** `verify.py` (Postgres, Redis, Qdrant, Kafka all OK), Day 28 standalone (`6 passed`), combined Day 28â€“35 (`248 passed, 0 failed, 0 skipped`), and full backend suite (`719 passed, 0 failed, 0 skipped`). Phase 2 Week 5 formally closed (`INTEGRATION ACCEPTED WITH NON-BLOCKING LIMITATIONS`).
