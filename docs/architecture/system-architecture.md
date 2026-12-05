# System Architecture

## Overview
AutoSOC is an Explainable Multi-Agent AI Platform for Autonomous Security Operations and Threat Hunting. The system uses a modular monolithic backend designed for future scalability and agent orchestration.

## Data Flow
1. **Frontend**: (Future) React/Vue-based dashboard interacting with the backend via REST/WebSockets.
2. **FastAPI**: The core API gateway and backend orchestration layer.
3. **Event Ingestion**: Security events and logs are ingested, potentially queued via **Kafka** for high-throughput scenarios, and processed by the detection pipeline.
4. **PostgreSQL**: Relational database for structured data (users, alerts, incident metadata, system configurations).
5. **Redis**: In-memory data store used for caching, rate limiting, and celery/background task queues.
6. **Qdrant**: Vector database for storing threat intelligence embeddings, historical alert embeddings, and enabling RAG (Retrieval-Augmented Generation) capabilities for the agents.
7. **LangGraph Agent Layer**: (Future) State-machine based multi-agent system handling automated investigations and threat hunting.
8. **Security Tools**: (Future) External integrations (SIEMs, EDRs, Threat Intel feeds) exposed as tools for the agents.
9. **LLM Provider Abstraction**: A standardized interface allowing agents to interact seamlessly with OpenAI, xAI, Gemini, or Anthropic.

---

## Implemented Security Data Layer â€” Ingestion & Normalization API Contracts (Day 22)

### 1. Layered Ingestion Architecture
- **API Route (`backend/app/api/v1/endpoints/events.py`):** Exposes `/api/v1/events/ingest` (`POST`, HTTP `201`), `/api/v1/events/ingested` (`GET`, HTTP `200`), `/api/v1/events/normalized` (`GET`), `/api/v1/events/normalized/{event_id}` (`GET`), `/api/v1/events/enrichments` (`GET`), and `/api/v1/events/normalized/{event_id}/enrich` (`POST`).
- **Application Service (`backend/app/events/ingestion_service.py`):** `IngestionService` validates incoming `IngestionEnvelope` payloads, enforces the 64 KiB boundary (`MAX_RAW_PAYLOAD_BYTES = 65536`), persists immutable `RawEventEnvelope` rows before any parsing/normalization, and runs post-persist `NormalizationService` and `EnrichmentService` stages in fault-isolated blocks so normalization/enrichment errors never roll back raw evidence.
- **Repository (`backend/app/events/repository.py`):** Commits `raw_event_envelopes`, `normalized_events`, and `event_enrichments` explicitly, rolls back on SQLAlchemy errors, enforces unique `ingestion_id` (`409 Conflict`), and flags duplicate `raw_hash` deliveries (`possible_duplicate=True`) without discarding payloads.

### 2. Ingestion Envelope & Normalized Event Contracts (`backend/app/events/schemas.py`, `api_schemas.py`, `validation.py`)
- **`IngestionEnvelope` (6 required fields):**
  - `ingestion_id` (UUID v4, unique per delivery attempt)
  - `source_type` (`sysmon`, `zeek`, `suricata`, `windows_event_log`, `auditd`, `osquery`; `custom` rejected as `unsupported`)
  - `sensor_id` (non-empty string, <= 255 chars, no control chars)
  - `ingest_time` (explicit UTC ISO 8601 ending in `Z`, `+00:00`, or `-00:00`; timestamps > 300s ahead generate non-blocking `timestamp_future` warnings)
  - `raw_hash` (`sha256:<64-lowercase-hex>`, verified against UTF-8 bytes of `raw_payload`)
  - `raw_payload` (non-empty raw telemetry string, preserved verbatim; > 65,536 bytes rejected at HTTP ingestion with `422` `payload_truncated` without echoing payload contents)
- **`NormalizedSecurityEvent` (10 required / 10 optional fields):**
  - Required: `event_id` (UUID v4 distinct from `ingestion_id`), `ingestion_id`, `timestamp` (UTC ISO 8601), `source`, `event_category`, `event_type`, `host`, `severity` (int `1`â€“`5`), `raw_event`, `metadata` (object containing `ingest_time`, `pipeline_version`, `raw_hash`, `sensor_id`, `source_fields`, and optional forensic/network keys).
  - Optional (`null` when absent): `user`, `source_ip`, `destination_ip`, `source_port`, `destination_port`, `protocol`, `process`, `file_hash`, `domain`, `command_line`.
- **Error & Correlation Guarantees:** Validation failures return HTTP `422` (`Validation error` with sanitized `field`/`message`/`type`), duplicate `ingestion_id` returns HTTP `409`, database errors return sanitized HTTP `500`, and all responses preserve `X-Request-ID`.

### 3. Schema Migration Strategy (Day 22â€“23 Assessment)
- Current Phase 1/Day 22 tables (`raw_event_envelopes`, `normalized_events`, `event_enrichments`) are backed by idempotent SQL scripts (`backend/app/db/migrations/001`â€“`004.sql`) matching ORM models in `backend/app/events/models.py` and verified at startup by `init_db()`.
- Live PostgreSQL schema comparison confirms identical column sets across `raw_event_envelopes`, `normalized_events`, and `event_enrichments`, alongside index/constraint naming differences between `001`â€“`004.sql` (`uq_raw_event_envelopes_ingestion_id`, `ix_normalized_events_status`) and `Base.metadata.create_all` (`ix_normalized_events_normalization_status`).
- **Alembic Blocker & Safe Baseline Sequence:** `alembic` is not yet listed in `backend/requirements.txt` or installed in `.venv`, so Alembic was not initialized speculatively. Before Week 5/6 schema evolution:
  1. Add pinned `alembic` to `backend/requirements.txt` and install into `.venv`.
  2. Run `alembic init backend/alembic` configured to read `app.db.base.Base.metadata` and `settings.async_database_uri`.
  3. Author a reviewed baseline revision `0001_phase1_day22_baseline` (do NOT run unreviewed `--autogenerate` against live DB) invoking idempotent DDL matching `001`â€“`004.sql`.
  4. On **existing databases**: run `alembic stamp head` (non-destructive; preserves live tables/data). On **fresh databases**: run `alembic upgrade head` (and guard `init_db()` schema sync once Alembic owns DDL).

### 4. Kafka Topic & Error-Routing Contracts (Day 23 â€” Contract Only)
- Implemented as pure Pydantic contracts & routing helpers in `backend/app/events/kafka_contract.py` (no live Kafka consumers, producers, or DLQ workers yet; live broker `autosoc_kafka` currently has `0` active topics provisioned):
  - **Raw Topics (Parser-Backed Sources Only):** `autosoc.raw.sysmon` (`sysmon`), `autosoc.raw.zeek` (`zeek`), `autosoc.raw.suricata` (`suricata`), `autosoc.raw.auth` (`auth` â€” Linux `sshd`/PAM syslog implemented in Day 23).
  - **Error / Dead-Letter / Unsupported Topics:** `autosoc.errors.ingestion` (transient infra outage -> `retryable=true`; malformed envelope -> `terminal`), `autosoc.errors.parse` (`terminal`, parser-backed sources only), `autosoc.errors.validation` (`terminal`), `autosoc.unsupported` (`windows_event_log`, `auditd`, `osquery`, `custom`, unknown -> `terminal`).
  - **Keys, Correlation & Provenance:** Partition keys derive deterministically via `build_kafka_message_key()` (`<source_type>:<sensor_id>`), preserving `KafkaCorrelationMetadata` (`correlation_id`, `ingestion_id`, `raw_hash`, `ingest_time`, `pipeline_stage`, `attempt`) and `raw_payload` / `payload_size_bytes` / `raw_truncated` with secret redaction via `sanitize_log_text()`.

### 5. Fourth Telemetry Source Contract Reconciliation (Day 23 â€” Authentication Telemetry)
- **Implemented Day 23 Source (`auth`):** `SourceTypeEnum.AUTH = "auth"` parses strict ISO 8601/timezone-offset Linux `sshd`/PAM authentication syslog lines (`linux_sshd_syslog`) in `parser.py` and maps `auth.logon`, `auth.logoff`, and `auth.failure` under `event_category="auth"` in `normalizer.py`.
- **Distinct Unimplemented Auth Sources (`windows_event_log`, `auditd`):** Kept separate from `auth` per `docs/security/security-data-contract.md` Â§6.5. Until dedicated parsers are added in Day 24+, `IngestionService` persists raw `windows_event_log` and `auditd` envelopes verbatim in `raw_event_envelopes` while `NormalizationService` deterministically marks `normalization_status="unsupported"` (and `kafka_contract.py` routes them to `autosoc.unsupported`).

### 6. Zeek `conn.log` TSV Telemetry Contract Coordination (Day 24)
- **Source & Topic:** `source_type="zeek"` (`SourceTypeEnum.ZEEK`), Kafka topic `autosoc.raw.zeek` (`KafkaTopic.RAW_ZEEK`), preserving backward compatibility with existing Zeek JSON payloads while extending support to Zeek `conn.log` TSV (`ZEEK_CONN_TSV_CONTRACT` in `backend/app/events/kafka_contract.py`).
- **TSV Format & Directives:** Accounts for `#separator` (default `\x09`), `#set_separator` (`,`), `#empty_field` (`(empty)` -> `""`), `#unset_field` (`-` -> `null`), `#path`, `#fields` (authoritative header-driven column ordering â€” never fixed column positions), and `#types` metadata alongside tab-delimited data records.
- **Timestamp & Mapping Rules:** Epoch `ts` normalizes to ISO 8601 UTC; `conn` records map to `event_category="network"`, `event_type="network.connection"`, `host=IngestionEnvelope.sensor_id`, `metadata.source_event_id=uid` (`-` or blank -> `null`), optional endpoints/protocol (`id.orig_h`, `id.orig_p`, `id.resp_h`, `id.resp_p`, `proto`, `service`), and remaining conn columns preserved in `metadata.source_fields`.
- **Ingestion, Provenance & Error Isolation:** `IngestionService` accepts multiline Zeek TSV envelopes (rejecting unsafe non-tab/CR/LF control bytes via `validation.py`), persists `RawEventEnvelope` verbatim with exact UTF-8 SHA-256 `raw_hash` and `possible_duplicate` flagging, and ensures parser failures never destroy raw evidence (`autosoc.errors.parse` in the Kafka DLQ contract). No schema changes or Alembic initialization are required.

### 7. Zeek `dns.log` TSV Telemetry Contract Coordination (Day 25)
- **Source & Topic:** `source_type="zeek"` (`SourceTypeEnum.ZEEK`), log path `dns` (`#path dns`), format `zeek_dns_tsv`, routing to `autosoc.raw.zeek` (`KafkaTopic.RAW_ZEEK`) alongside existing `zeek_json` and `zeek_conn_tsv` formats (`ZEEK_DNS_TSV_CONTRACT` in `backend/app/events/kafka_contract.py`).
- **TSV Format & Directives:** Header-driven field ordering driven by `#fields` and `#types`, honoring `#separator` (default `\x09`), `#set_separator` (`,`), `#empty_field` (`(empty)`), `#unset_field` (`-` -> `null`), `#path`, `#open`, and `#close`. Unsupported Zeek log paths (e.g. `http`, `ssl`, `files`, `weird`, `notice`) remain explicitly rejected as `unsupported`.
- **Normalized DNS Mapping (`_map_zeek`):** Maps `ts` -> `timestamp` (UTC ISO 8601), `event_category="network"`, `event_type="network.dns"`, `severity=1`, `host=IngestionEnvelope.sensor_id`, `uid` -> `metadata.source_event_id`, `query` -> `domain` (lowercased, trailing `.` removed), `id.orig_h`/`id.orig_p` -> `source_ip`/`source_port`, `id.resp_h`/`id.resp_p` -> `destination_ip`/`destination_port`, and `service` or `proto` -> `protocol`. All DNS query/response attributes (`trans_id`, `rtt`, `qclass`, `qclass_name`, `qtype`, `qtype_name`, `rcode`, `rcode_name`, `AA`, `TC`, `RD`, `RA`, `Z`, `answers`, `TTLs`, `rejected`) and provenance (`log_type="dns"`, `log_format="zeek_tsv"`) persist cleanly in `metadata.source_fields`.
- **API, Persistence & Enrichment Compatibility:** Uses existing `/api/v1/events/ingest`, `/api/v1/events/ingested`, `/api/v1/events/normalized`, and `/api/v1/events/normalized/{event_id}` endpoints plus `RawEventEnvelope` / `NormalizedEvent` / `EventEnrichment` tables with zero schema or endpoint additions; preserves raw payload verbatim even on malformed or unsupported normalization outcomes.

---

### 8. Day 39 Read-Only Detection Results & Sigma Rule Catalog APIs (Contract Freeze)

- **Scope & Runtime Safety:**
  - Read-only Phase 2 HTTP exposure built on persisted `detection_results` (`DetectionResultRecord`) and read-only Day 38 Sigma catalog loading (`SigmaCatalogService`).
  - **Runtime Safety Preserved:** `SIGMA_DETECTION_ENABLED` remains `false` by default, HTTP ingestion (`IngestionService`) and `KafkaIngestionBridge` `detection_hook` remain `None`, and no read-only endpoint initializes a detection engine or activates ingestion detection hooks as a side effect.
  - **`EventFeatures` Scope Decision:** No standalone HTTP `EventFeatures` endpoint (`/api/v1/events/features` or `/api/v1/detections/features`) is introduced; `EventFeatures` remains exposed exclusively through the bounded, sanitized `DetectionResult.feature_snapshot` embedded field.

- **Legacy Compatibility & Route Precedence (`backend/app/api/v1/endpoints/detections.py`):**
  - Existing Day 28/29 endpoints remain unchanged and backward compatible: `GET /api/v1/detections/rules`, `POST /api/v1/detections/evaluate`, `GET /api/v1/detections`, `GET /api/v1/detections/{detection_id}`, `PATCH /api/v1/detections/{detection_id}/status`, and `GET /api/v1/detections/{detection_id}/history`.
  - Day 39 static routes (`/rules/sigma`, `/rules/sigma/status`, `/results`, `/results/{detection_id}`) are registered before `/{detection_id}`. Sigma operational status is mounted at `GET /api/v1/detections/rules/sigma/status` to avoid `PATCH /{detection_id}/status` colliding with `/sigma/status` on non-GET methods (ensuring `405 Method Not Allowed`).

- **Endpoints, Query Contracts & Bounds:**
  - `GET /api/v1/detections/results`
    - Query parameters (strict allowlist; unknown params rejected via `reject_unknown_query_params` with HTTP `422` `extra_forbidden`):
      - `limit`: integer `1..100` (default `20`)
      - `offset`: integer `0..10000` (default `0`)
      - `source_event_id`: optional UUID v4 string (max length `64`)
      - `detector_id`: optional string, max length `128`, pattern `^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$` (strictly distinct from legacy Day 28 `rule_id`, max length `64`)
      - `detector_type`: optional enum `rule_sigma | ml_classification | ml_anomaly | correlation | threat_intel`
      - `severity`: optional integer `1..5`
      - `min_severity`: optional integer `1..5`
      - `start_time`, `end_time`: optional timezone-aware ISO 8601 timestamps (`start_time <= end_time`)
      - `sort_by`: allowlisted column `created_at | event_timestamp | severity | confidence | detector_id | detector_type` (default `created_at`)
      - `sort_order`: `asc | desc` (default `desc`, deterministic tie-breaker `detection_id`)
    - Response DTO (`DetectionResultListResponse`): `{ items: DetectionResult[], count, total, limit, offset, has_more }`.
  - `GET /api/v1/detections/results/{detection_id}`
    - Path parameter: strict UUID v4 (`parse_detection_uuid`); invalid format returns HTTP `422` (`uuid_parsing`). Missing record returns HTTP `404` `{"message": "Not found"}`. Unknown query parameters are rejected (`422`).
    - Response DTO (`DetectionResult`): preserves `rule_metadata` (provenance/catalog metadata with internal paths scrubbed to basenames) separately from `explanation_data` (event-specific match evidence), redacts secret tokens/credentials across nested fields and `matched_indicators`, and embeds bounded `feature_snapshot` with `raw_payload`/`raw_event` and `behavioral` metrics stripped.
  - `GET /api/v1/detections/rules/sigma`
    - Query parameters (strict allowlist): `level` (`informational | low | medium | high | critical`), `status`, `product`, `category`, `service` (validated filter tokens, max length `64`), `limit` (`1..100`, default `20`), `offset` (`0..10000`, default `0`).
    - Response DTO (`SigmaRuleCatalogListResponse`): `{ items: SigmaRuleCatalogItem[], count, total, limit, offset, has_more, runtime_enabled, engine_available, catalog_available }`. `SigmaRuleCatalogItem` contains `rule_id`, `title`, sanitized bounded `description` (max `512` chars), `author`, `status`, `level`, `severity`, `logsource`, `target_event_types`, `mitre_tactics`, `mitre_techniques`, `tags`, `rule_version`, `rule_hash` â€” excluding filesystem paths (`source_path`, `rules_dir`), raw YAML, and secrets.
  - `GET /api/v1/detections/rules/sigma/status`
    - Query parameters: none (unknown params rejected `422`).
    - Response DTO (`SigmaEngineStatusResponse`): `{ configured, engine_available, catalog_available, runtime_enabled, status: "disabled"|"ready"|"degraded"|"unavailable", loaded_rules_count, invalid_rules_count, http_ingestion_hook_active, kafka_ingestion_hook_active, diagnostics: SigmaDiagnosticIssueSummary[], diagnostic_message, checked_at }` (up to `64` diagnostic items; basename-only `source_name` max `128`, `error_type` max `64`, path/secret-scrubbed `message` max `256`).

- **Authentication, Middleware & Error Responses:**
  - Dedicated user authentication, RBAC, tenant isolation, and HTTP rate-limiting middleware are not yet implemented in AutoSOC (`backend/app/auth/` contains no active auth enforcement); existing `RequestSizeLimitMiddleware`, `RequestLoggingMiddleware`, and `CORSMiddleware` apply uniformly to all Day 39 endpoints.
  - `DetectionResultPersistenceError` is registered with `persistence_exception_handler` in `backend/main.py` so database failures return a sanitized HTTP `500` without leaking SQL details, file paths, or credentials.
  - Error envelopes: HTTP `404` `{"message": "Not found"}`, HTTP `405` `{"detail": "Method Not Allowed"}`, HTTP `422` `{"message": "Validation error", "errors": [{"field": ..., "message": ..., "type": ...}]}`.

- **Verified Examples (Captured Against `create_app()` & Serializer):**

  `GET /api/v1/detections/results?limit=20&offset=0` (`DetectionResultListResponse`):
  ```json
  {
    "items": [
      {
        "detection_id": "f7b4c2d1-3e8a-4b90-a123-456789abcdef",
        "created_at": "2026-03-21T14:30:00Z",
        "source_event_id": "22222222-2222-4222-8222-222222222222",
        "source_event_ref": {
          "event_id": "22222222-2222-4222-8222-222222222222",
          "timestamp": "2026-03-21T14:29:58Z",
          "host": "ws-finance-04",
          "event_type": "process.create"
        },
        "detector_type": "rule_sigma",
        "detector_id": "sigma:6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001",
        "detector_version": "2026-12-04",
        "severity": 4,
        "confidence": 1.0,
        "matched_indicators": [
          "command_line=powershell.exe -EncodedCommand"
        ],
        "evidence": [
          {
            "field": "command_line",
            "value": "powershell.exe -EncodedCommand SQBFAFgA",
            "indicator": "encoded_powershell"
          }
        ],
        "mitre_tactics": ["TA0002"],
        "mitre_techniques": ["T1059.001"],
        "explanation": "Sigma rule 'Encoded PowerShell Command Execution' matched process creation telemetry on ws-finance-04.",
        "explanation_data": {
          "selection_key": "selection",
          "matched_fields": {
            "command_line": "powershell.exe -EncodedCommand SQBFAFgA"
          }
        },
        "rule_metadata": {
          "rule_id": "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001",
          "title": "Encoded PowerShell Command Execution",
          "status": "experimental",
          "level": "high",
          "logsource": {
            "category": "process_creation",
            "product": "windows"
          },
          "tags": ["attack.execution", "attack.t1059.001"],
          "rule_hash": "sha256:fee33d3c278ff71cd859fcdf58b8aec66e7e219daa1a9fa857cf91e2b823d007",
          "source_path": "proc_creation_win_powershell_encoded.yml"
        },
        "raw_score": null,
        "feature_snapshot": {
          "schema_version": "1.0",
          "raw_event_id": "11111111-1111-4111-8111-111111111111",
          "normalized_event_id": "22222222-2222-4222-8222-222222222222",
          "event_timestamp": "2026-03-21T14:29:58Z",
          "source_type": "windows_sysmon",
          "source_host": "ws-finance-04",
          "event_type": "process.create",
          "process_name": "powershell.exe",
          "command_line": "powershell.exe -EncodedCommand SQBFAFgA"
        }
      }
    ],
    "count": 1,
    "total": 1,
    "limit": 20,
    "offset": 0,
    "has_more": false
  }
  ```

  `GET /api/v1/detections/rules/sigma/status` (`200 OK`, default runtime disabled â€” integrated Day 39 `21`-rule catalog):
  ```json
  {
    "configured": true,
    "engine_available": false,
    "catalog_available": true,
    "runtime_enabled": false,
    "status": "disabled",
    "loaded_rules_count": 21,
    "invalid_rules_count": 0,
    "http_ingestion_hook_active": false,
    "kafka_ingestion_hook_active": false,
    "diagnostics": [],
    "diagnostic_message": "Sigma runtime detection is disabled by default; read-only rule catalog is available.",
    "checked_at": "2026-12-05T07:51:41.638775Z"
  }
  ```

  Validation / Not-Found Error Responses (`422` & `404`):
  ```json
  // GET /api/v1/detections/results?foo=bar -> 422
  {
    "message": "Validation error",
    "errors": [
      {
        "field": "query -> foo",
        "message": "Unsupported query parameter 'foo'",
        "type": "extra_forbidden"
      }
    ]
  }

  // GET /api/v1/detections/results/00000000-0000-4000-8000-000000000000 -> 404
  {
    "message": "Not found"
  }
  ```

---

### 9. Day 40 Guarded Sigma Runtime Activation, Failure Isolation & Rollback

- **Activation Policy & Default Safety (`backend/app/detection/sigma_factory.py`):**
  - `Settings.SIGMA_DETECTION_ENABLED` remains `false` by default; `IngestionService.ingest_envelope(..., detection_hook=None)` and `KafkaIngestionBridge(..., detection_hook=None)` retain `None` signature defaults so direct calls without injection stay inert.
  - Explicit opt-in activation flows exclusively through `resolve_safe_runtime_detection_hook()` and `resolve_app_runtime_detection_hook()`, backed by the validated 31-rule curated Sigma catalog (`21` baseline/Day 39 rules + `10` Day 40 Batch 2 rules in `backend/app/detection/rules_sigma`).
  - **Fail-Safe Guarding:** Invalid `SigmaConfig`, strict invalid-rule policy failures (`SIGMA_FAIL_ON_INVALID_RULES=true` -> `SigmaStrictLoadError`), fatal directory/path containment issues, zero valid rules loaded alongside loader errors, or unexpected `SigmaDetectionEngine` initialization errors log sanitized diagnostics (`type(exc).__name__` / rule counts only, zero raw paths or secrets) and resolve to `None` so HTTP and Kafka ingestion remain operational.

- **Dependency-Injection & Lifecycle Wiring:**
  - **HTTP Ingestion (`backend/app/api/v1/endpoints/events.py`):** `POST /api/v1/events/ingest` injects `detection_hook` via `Depends(get_detection_hook)` backed by per-app `app.state` caching (`_sigma_runtime_cache_key` over validated `SigmaConfig` + lightweight rules-directory stat signature), avoiding per-request YAML parsing when enabled while preserving existing request validation and HTTP `201` `EventIngestionResponse` contracts.
  - **Kafka Ingestion (`backend/app/events/kafka_bridge.py` & `backend/app/core/lifespan.py`):** `lifespan` resolves the runtime hook on startup (if `kafka_ingestion_bridge._detection_hook` is `None`), attaches it via `KafkaIngestionBridge.set_detection_hook()`, pre-warms `app.state`, and restores the prior hook state + clears `app.state` cache on shutdown.
  - **Read-Only Telemetry (`backend/app/detection/sigma_catalog.py` & `detections.py`):** `GET /api/v1/detections/rules/sigma/status` reports live `http_ingestion_hook_active` and `kafka_ingestion_hook_active` flags read-only without initializing or mutating hooks.

- **Failure Isolation, Idempotency & Limitations:**
  - **HTTP Fault Isolation (`backend/app/events/ingestion_service.py`):** Stage 1 (`raw_event_envelopes`) and Stage 2 (`normalized_events`) commit prior to Stage 4 detection. Exceptions during Sigma evaluation or detection persistence trigger defensive session rollback (`detection_results` only) and sanitized error logging without turning accepted HTTP `201` responses into failures.
  - **Kafka Fault Isolation (`backend/app/events/kafka_bridge.py`):** After Stage 3 durable raw + normalized persistence succeeds, `_detection_hook.process_normalized_event()` executes inside a separate isolated `hook_session`. Exceptions roll back `hook_session`, emit a sanitized warning, keep raw/normalized rows intact, and commit the Kafka consumer offset cleanly (while existing Stage 3 retry/DLQ/commit rules and `failed_no_commit` on broker commit failure remain unchanged).
  - **Duplicate Idempotency:** HTTP duplicate `ingestion_id` (`409 Conflict`), Kafka duplicate `ingestion_id` (`duplicate_idempotent` offset commit before detection), duplicate `raw_hash` flagging (`possible_duplicate=True` skipped by `SigmaDetectionEngine.prepare_event`), and PostgreSQL savepoint conflict resolution (`uq_detection_results_event_detector`) prevent duplicate `detection_results` records for replayed events. Cross-event logical alert deduplication across distinct `raw_hash` payloads remains scoped to Week 7 alerting (`alerts` / Redis window dedup).

- **Configuration-Based Rollback Procedure:**
  1. Set `SIGMA_DETECTION_ENABLED=false` in configuration / environment (`.env` or deployment env).
  2. Restart or reload the backend service through the standard application lifecycle (`lifespan` restores `kafka_ingestion_bridge._detection_hook = None` and clears `app.state._sigma_runtime_hook`; `get_detection_hook` also immediately clears `app.state` and returns `None` when settings reflect `SIGMA_DETECTION_ENABLED=False`).
  3. Confirm `GET /api/v1/detections/rules/sigma/status` returns `"runtime_enabled": false`, `"status": "disabled"`, `"http_ingestion_hook_active": false`, and `"kafka_ingestion_hook_active": false`.

---

### 10. Day 41 Concurrency Hardening, FK Integrity & Compose Audit

- **Concurrent Detection Persistence (`backend/app/detection/results_repository.py` & `sigma_factory.py`):**
  - `_is_detection_result_unique_conflict()` explicitly restricts idempotent duplicate recovery to PostgreSQL SQLSTATE `23505` (or explicit unique-constraint markers), rejecting FK (`23503`), CHECK (`23514`), and NOT-NULL (`23502`) constraint errors so referential failures surface cleanly as `DetectionResultPersistenceError`.
  - `persist_detection_results_batch()` refreshes all persisted ORM records prior to return whenever multi-rule or deduplicated commits occurred, preventing SQLAlchemy `MissingGreenlet` errors on `expire_on_commit=True` sessions.
  - `resolve_app_runtime_detection_hook()` guards `app.state` cache initialization with `_APP_HOOK_RESOLVE_LOCK` (`threading.Lock`), ensuring concurrent cold-start requests build the reconciled 40-rule Sigma bundle (`31` baseline/Batch 2 + `9` Day 41 Batch 3 rules on `integration/day41`) once.
  - Concurrency boundary nuance observed under live testing: Redis Level-1 `SET NX EX` prevents concurrent identical-`raw_hash` requests from issuing redundant Sigma runs (`1` non-duplicate + `N-1` `possible_duplicate=True`), whereas when Redis is unavailable (`dedup_cache.client is None`), PostgreSQL `READ COMMITTED` raw-hash lookup permits overlapping in-flight transactions to proceed concurrently while `uq_raw_event_envelopes_ingestion_id` strictly enforces `1x 201` + `(N-1)x 409` per `ingestion_id` and `uq_detection_results_event_detector` strictly caps detection rows per `(source_event_id, detector_type, detector_id, detector_version)`.

- **Foreign-Key Integrity (`ON DELETE RESTRICT`):**
  - Verified live PostgreSQL constraints `fk_detection_results_norm_row` and `fk_detection_results_source_event` (`confdeltype='r'`) block parent `normalized_events` deletion whenever `detection_results` rows exist, preserve existing rows across rollback, allow unreferenced `normalized_events` deletion, and guarantee zero orphaned detection rows under concurrent write/delete races.

- **Log & Error Secret Redaction (`backend/app/core/logging.py`):**
  - `sanitize_log_text()` redacts URI credentials (including passwords containing `@`), `Bearer`/`Basic` tokens (quoted and unquoted), quoted and unquoted secret key-value fields (`password`, `passwd`, `pwd`, `db_password`, `database_password`, `api_key`, `token`, `secret`, `client_secret`, `aws_secret_access_key`, `aws_access_key_id`, `aws_session_token`, `access_token`, `refresh_token`, `auth_token`, `session_token`, `x-auth-token`), provider/JWT token prefixes (`sk-`, `ghp_`, `gho_`, `ghu_`, `ghs_`, `github_pat_`, `glpat-`, `AIza`, `AKIA`, `ASIA`, `eyJ...`), PEM private keys, and internal OS paths under concurrent log and API failure load while preserving benign SQL constraint/exception class diagnostics.

- **Docker Compose & Multi-Container Readiness:**
  - `docker-compose.yml` runs stateful infrastructure (`postgres`, `redis`, `qdrant`, `zookeeper`, `kafka`) with `restart: unless-stopped`, healthchecks, and `kafka.depends_on.zookeeper: service_healthy` matching `app/core/config.py`. Loss of a single dependency degrades `GET /ready` to HTTP `503` while preserving fail-open ingestion behavior (e.g., Redis unavailable falls back cleanly to PostgreSQL) and recovers cleanly once connectivity is restored. Note: `.env.example` omits optional `SIGMA_*` overrides because `Settings.SIGMA_DETECTION_ENABLED` defaults to `false`.

---

### 11. Day 42 Week 6 Backend Convergence & Week 7 Interface Readiness (Advisory)

- **Week 6 Pipeline Convergence (`backend/tests/test_day42_week6_verification.py`):**
  - End-to-end backend path verified from `RawEventEnvelope` -> `NormalizationService` -> `NormalizedEvent` -> six-namespace `DeterministicFeatureExtractor` (`categorical`, `network`, `process`, `file`, `dns`, `temporal`; `behavioral` and `temporal.time_since_last_event_from_host` remain intentionally excluded) -> curated 40-rule `SigmaDetectionEngine` (`issue_count=0` under strict validation, deterministic `sha256:` rule hashes, bounded rule count/byte limits) -> `DetectionResultPipelineService` -> PostgreSQL `detection_results` -> read-only HTTP APIs (`GET /api/v1/detections/results`, `GET /api/v1/detections/results/{detection_id}`, `GET /api/v1/detections/rules/sigma`, `GET /api/v1/detections/rules/sigma/status`).
  - Schema parity confirmed across SQL Migrations `001`â€“`009` and SQLAlchemy `Base.metadata` tables (`raw_event_envelopes`, `normalized_events`, `event_enrichments`, `detections`, `detection_lifecycle_history`, `detection_results`) with repeatable non-destructive `_init_db_schema()` execution, `ON DELETE RESTRICT` foreign keys, and live `CHECK`/`UNIQUE` constraint enforcement.
  - Controlled HTTP + `KafkaIngestionBridge` verification runs only under temporary process-scoped test overrides and preserves `SIGMA_DETECTION_ENABLED=false` by default (`http_ingestion_hook_active=false`, `kafka_ingestion_hook_active=false`).

- **Week 7 Readiness Boundary & Contract Notes (Not Implemented in Week 6):**
  - `DetectionResultRecord` / `DetectionResult` supplies `detector_id`, `detector_type`, `detector_version`, `severity`, `confidence`, `source_event_id`, `source_event_ref.host`, and UTC ISO 8601 `event_timestamp` / `source_event_ref.timestamp`, which are sufficient inputs for computing future alert deduplication keys of the form `sha256(detector_id + host + floor(timestamp / dedup_window_seconds))`.
  - **Explicit Remaining Week 7 Dependencies:** Dedicated `alerts` / `incidents` tables and migrations, Redis alert deduplication workflows/TTLs, alert lifecycle endpoints, and incident linkage remain unimplemented and excluded from Week 6.
  - **Advisory Field Note:** Because `event_timestamp` is nullable on `DetectionResultRecord` (`String(64)`), future Week 7 alert generation should fall back cleanly from `source_event_ref.timestamp` / `event_timestamp` to `created_at` when bucketing timestamps.
