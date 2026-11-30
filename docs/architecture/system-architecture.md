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

## Implemented Security Data Layer — Ingestion & Normalization API Contracts (Day 22)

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
  - Required: `event_id` (UUID v4 distinct from `ingestion_id`), `ingestion_id`, `timestamp` (UTC ISO 8601), `source`, `event_category`, `event_type`, `host`, `severity` (int `1`–`5`), `raw_event`, `metadata` (object containing `ingest_time`, `pipeline_version`, `raw_hash`, `sensor_id`, `source_fields`, and optional forensic/network keys).
  - Optional (`null` when absent): `user`, `source_ip`, `destination_ip`, `source_port`, `destination_port`, `protocol`, `process`, `file_hash`, `domain`, `command_line`.
- **Error & Correlation Guarantees:** Validation failures return HTTP `422` (`Validation error` with sanitized `field`/`message`/`type`), duplicate `ingestion_id` returns HTTP `409`, database errors return sanitized HTTP `500`, and all responses preserve `X-Request-ID`.

### 3. Schema Migration Strategy (Day 22–23 Assessment)
- Current Phase 1/Day 22 tables (`raw_event_envelopes`, `normalized_events`, `event_enrichments`) are backed by idempotent SQL scripts (`backend/app/db/migrations/001`–`004.sql`) matching ORM models in `backend/app/events/models.py` and verified at startup by `init_db()`.
- Live PostgreSQL schema comparison confirms identical column sets across `raw_event_envelopes`, `normalized_events`, and `event_enrichments`, alongside index/constraint naming differences between `001`–`004.sql` (`uq_raw_event_envelopes_ingestion_id`, `ix_normalized_events_status`) and `Base.metadata.create_all` (`ix_normalized_events_normalization_status`).
- **Alembic Blocker & Safe Baseline Sequence:** `alembic` is not yet listed in `backend/requirements.txt` or installed in `.venv`, so Alembic was not initialized speculatively. Before Week 5/6 schema evolution:
  1. Add pinned `alembic` to `backend/requirements.txt` and install into `.venv`.
  2. Run `alembic init backend/alembic` configured to read `app.db.base.Base.metadata` and `settings.async_database_uri`.
  3. Author a reviewed baseline revision `0001_phase1_day22_baseline` (do NOT run unreviewed `--autogenerate` against live DB) invoking idempotent DDL matching `001`–`004.sql`.
  4. On **existing databases**: run `alembic stamp head` (non-destructive; preserves live tables/data). On **fresh databases**: run `alembic upgrade head` (and guard `init_db()` schema sync once Alembic owns DDL).

### 4. Kafka Topic & Error-Routing Contracts (Day 23 — Contract Only)
- Implemented as pure Pydantic contracts & routing helpers in `backend/app/events/kafka_contract.py` (no live Kafka consumers, producers, or DLQ workers yet; live broker `autosoc_kafka` currently has `0` active topics provisioned):
  - **Raw Topics (Parser-Backed Sources Only):** `autosoc.raw.sysmon` (`sysmon`), `autosoc.raw.zeek` (`zeek`), `autosoc.raw.suricata` (`suricata`), `autosoc.raw.auth` (`auth` — Linux `sshd`/PAM syslog implemented in Day 23).
  - **Error / Dead-Letter / Unsupported Topics:** `autosoc.errors.ingestion` (transient infra outage -> `retryable=true`; malformed envelope -> `terminal`), `autosoc.errors.parse` (`terminal`, parser-backed sources only), `autosoc.errors.validation` (`terminal`), `autosoc.unsupported` (`windows_event_log`, `auditd`, `osquery`, `custom`, unknown -> `terminal`).
  - **Keys, Correlation & Provenance:** Partition keys derive deterministically via `build_kafka_message_key()` (`<source_type>:<sensor_id>`), preserving `KafkaCorrelationMetadata` (`correlation_id`, `ingestion_id`, `raw_hash`, `ingest_time`, `pipeline_stage`, `attempt`) and `raw_payload` / `payload_size_bytes` / `raw_truncated` with secret redaction via `sanitize_log_text()`.

### 5. Fourth Telemetry Source Contract Reconciliation (Day 23 — Authentication Telemetry)
- **Implemented Day 23 Source (`auth`):** `SourceTypeEnum.AUTH = "auth"` parses strict ISO 8601/timezone-offset Linux `sshd`/PAM authentication syslog lines (`linux_sshd_syslog`) in `parser.py` and maps `auth.logon`, `auth.logoff`, and `auth.failure` under `event_category="auth"` in `normalizer.py`.
- **Distinct Unimplemented Auth Sources (`windows_event_log`, `auditd`):** Kept separate from `auth` per `docs/security/security-data-contract.md` §6.5. Until dedicated parsers are added in Day 24+, `IngestionService` persists raw `windows_event_log` and `auditd` envelopes verbatim in `raw_event_envelopes` while `NormalizationService` deterministically marks `normalization_status="unsupported"` (and `kafka_contract.py` routes them to `autosoc.unsupported`).

### 6. Zeek `conn.log` TSV Telemetry Contract Coordination (Day 24)
- **Source & Topic:** `source_type="zeek"` (`SourceTypeEnum.ZEEK`), Kafka topic `autosoc.raw.zeek` (`KafkaTopic.RAW_ZEEK`), preserving backward compatibility with existing Zeek JSON payloads while extending support to Zeek `conn.log` TSV (`ZEEK_CONN_TSV_CONTRACT` in `backend/app/events/kafka_contract.py`).
- **TSV Format & Directives:** Accounts for `#separator` (default `\x09`), `#set_separator` (`,`), `#empty_field` (`(empty)` -> `""`), `#unset_field` (`-` -> `null`), `#path`, `#fields` (authoritative header-driven column ordering — never fixed column positions), and `#types` metadata alongside tab-delimited data records.
- **Timestamp & Mapping Rules:** Epoch `ts` normalizes to ISO 8601 UTC; `conn` records map to `event_category="network"`, `event_type="network.connection"`, `host=IngestionEnvelope.sensor_id`, `metadata.source_event_id=uid` (`-` or blank -> `null`), optional endpoints/protocol (`id.orig_h`, `id.orig_p`, `id.resp_h`, `id.resp_p`, `proto`, `service`), and remaining conn columns preserved in `metadata.source_fields`.
- **Ingestion, Provenance & Error Isolation:** `IngestionService` accepts multiline Zeek TSV envelopes (rejecting unsafe non-tab/CR/LF control bytes via `validation.py`), persists `RawEventEnvelope` verbatim with exact UTF-8 SHA-256 `raw_hash` and `possible_duplicate` flagging, and ensures parser failures never destroy raw evidence (`autosoc.errors.parse` in the Kafka DLQ contract). No schema changes or Alembic initialization are required.

### 7. Zeek `dns.log` TSV Telemetry Contract Coordination (Day 25)
- **Source & Topic:** `source_type="zeek"` (`SourceTypeEnum.ZEEK`), log path `dns` (`#path dns`), format `zeek_dns_tsv`, routing to `autosoc.raw.zeek` (`KafkaTopic.RAW_ZEEK`) alongside existing `zeek_json` and `zeek_conn_tsv` formats (`ZEEK_DNS_TSV_CONTRACT` in `backend/app/events/kafka_contract.py`).
- **TSV Format & Directives:** Header-driven field ordering driven by `#fields` and `#types`, honoring `#separator` (default `\x09`), `#set_separator` (`,`), `#empty_field` (`(empty)`), `#unset_field` (`-` -> `null`), `#path`, `#open`, and `#close`. Unsupported Zeek log paths (e.g. `http`, `ssl`, `files`, `weird`, `notice`) remain explicitly rejected as `unsupported`.
- **Normalized DNS Mapping (`_map_zeek`):** Maps `ts` -> `timestamp` (UTC ISO 8601), `event_category="network"`, `event_type="network.dns"`, `severity=1`, `host=IngestionEnvelope.sensor_id`, `uid` -> `metadata.source_event_id`, `query` -> `domain` (lowercased, trailing `.` removed), `id.orig_h`/`id.orig_p` -> `source_ip`/`source_port`, `id.resp_h`/`id.resp_p` -> `destination_ip`/`destination_port`, and `service` or `proto` -> `protocol`. All DNS query/response attributes (`trans_id`, `rtt`, `qclass`, `qclass_name`, `qtype`, `qtype_name`, `rcode`, `rcode_name`, `AA`, `TC`, `RD`, `RA`, `Z`, `answers`, `TTLs`, `rejected`) and provenance (`log_type="dns"`, `log_format="zeek_tsv"`) persist cleanly in `metadata.source_fields`.
- **API, Persistence & Enrichment Compatibility:** Uses existing `/api/v1/events/ingest`, `/api/v1/events/ingested`, `/api/v1/events/normalized`, and `/api/v1/events/normalized/{event_id}` endpoints plus `RawEventEnvelope` / `NormalizedEvent` / `EventEnrichment` tables with zero schema or endpoint additions; preserves raw payload verbatim even on malformed or unsupported normalization outcomes.
