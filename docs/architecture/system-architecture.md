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

### 3. Schema Migration Strategy (Day 22 Assessment)
- Current Phase 1/Day 22 tables (`raw_event_envelopes`, `normalized_events`, `event_enrichments`) are backed by idempotent SQL scripts (`backend/app/db/migrations/001`–`004.sql`) matching ORM models in `backend/app/events/models.py` and verified at startup by `init_db()`.
- `alembic` is not yet installed in `backend/requirements.txt` or `.venv`; initializing Alembic (`alembic init` + baseline revision stamped to existing tables with `alembic stamp head`) is recommended before incremental `ALTER TABLE` schema changes in Week 5/6.
