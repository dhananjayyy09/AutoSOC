# AutoSOC Phase 3: Complete Demonstration Preparation, Simulator and Execution Guide

> **Verification & Scope Basis:** Every endpoint, HTTP method, schema, environment variable, detection rule ID, Docker service name, and frontend route in this guide was verified directly against the current AutoSOC repository (`develop` branch). Commands listed for starting services, configuring accounts, and running the live demonstration are **instructions for the presenter to execute** and have not been executed against a live database during preparation of this guide.

---

## Section 1: Project and Demonstration Overview

### 1.1 What AutoSOC Is
AutoSOC is a security operations platform engineered in three layers:
- **Backend (`backend/`):** Python 3.11 + FastAPI (`backend/main.py`) with SQLAlchemy/asyncpg for PostgreSQL, `redis-py` for Redis, `qdrant-client` for Qdrant, and `confluent-kafka` for Apache Kafka.
- **Frontend (`frontend/`):** Next.js 16 (App Router) + React 19 + TypeScript dashboard (`http://localhost:3000`).
- **Backing Infrastructure (`docker-compose.yml`):** PostgreSQL 15, Redis 7, Qdrant, Zookeeper, and Apache Kafka.

### 1.2 Purpose and Phased Roadmap Boundaries
The repository follows an incremental roadmap across phases:
- **Phase 1 & Phase 2 (Implemented Foundation & Core SOC Pipeline):** Infrastructure readiness (`/health`, `/ready`), raw event envelope ingestion (`POST /api/v1/events/ingest`), deterministic parsing & normalization (`suricata`, `sysmon`, `zeek`, `auth`, `windows_event_log`), deterministic detection engine (`DET-AUTH-001`, `DET-AUTH-002`, `DET-DNS-001`, `DET-NET-001`), optional Sigma engine (disabled by default via `SIGMA_DETECTION_ENABLED=false`), detection lifecycle tracking, alerts, and incident grouping.
- **Phase 3 (Current Demonstration Focus — Threat Intelligence + Knowledge Layer + Authentication):**
  - **Implemented & Mounted:** Local JWT + `scrypt` authentication (`/api/v1/auth/*`), RBAC (`admin`, `senior_analyst`, `analyst`, `read_only`, `service`, `agent`), Redis-backed JTI token revocation and login attempt throttling, tenant-scoped knowledge retrieval (`tenant_id`), deterministic observable enrichment (`autosoc.deterministic_local`) + TI provider orchestration (`autosoc.mock_ti_fixture`, `virustotal`, `abuseipdb`, `generic_http`), offline MITRE ATT&CK catalog (`14` tactics, `64` techniques at `/api/v1/mitre/*`), read-only TI catalog endpoints (`/api/v1/threat-intelligence/*`), and Qdrant-backed knowledge chunk ingestion & semantic retrieval (`KnowledgeIngestionService`, `RAGRetrievalService`, `/api/v1/knowledge/*`).
  - **Frontend Phase 3 Routes:** `/login` plus `ProtectedRouteGuard` wrapping all 13 dashboard routes (`/dashboard`, `/events`, `/detections`, `/alerts`, `/incidents`, `/threat-intelligence`, `/mitre`, `/knowledge`, and 5 future-phase placeholder pages).
- **Incomplete / Configuration-Gated Within Phase 3:**
  - `KNOWLEDGE_RAG_ENABLED` defaults to `false` and `KNOWLEDGE_EMBEDDING_PROVIDER` defaults to `unconfigured` (and neither is enabled in the current `.env`). Knowledge retrieval requires enabling these flags and ingesting documents into Qdrant.
  - Knowledge document ingestion (`KnowledgeIngestionService`) is a backend Python pipeline; **there is no HTTP `POST /api/v1/knowledge/ingest` endpoint** (`knowledge.py` exposes read-only `GET /status`, `GET /documents`, `GET /documents/{document_id}`, and `POST /retrieve`).
  - Phase 3 PostgreSQL tables (`ti_sources`, `ti_ingestion_runs`, `ioc_records`, `mitre_knowledge_refs`, `knowledge_documents`, `knowledge_document_chunks` — proposed Migration `014+`) and operator `users`/`audit_logs` tables (proposed Migration `013`) are **approval-gated and not created**. Operator login uses `AUTH_BOOTSTRAP_USERS_JSON` in `.env`, and `/api/v1/threat-intelligence/iocs` and `/api/v1/knowledge/documents` return empty lists (`total: 0`) unless a repository/Migration `014+` is activated. (Enriched observables from ingested events are still persisted in Phase 2's `event_enrichments` table and displayed on `/threat-intelligence` and `/events`.)
  - `TI_OTX_API_KEY` exists in configuration (`config.py`), but no OTX provider adapter class is implemented in `backend/app/threat_intelligence/providers.py`.
  - `AUTH_ENFORCE_EVENT_ROUTES` defaults to `false`, meaning `/api/v1/events/*` and `/api/v1/detections/*` do not reject unauthenticated API calls unless `AUTH_ENFORCE_EVENT_ROUTES=true` is set (though the frontend UI protects all `/events` and `/detections` pages via `ProtectedRouteGuard` and sends Bearer tokens).
- **Later Phases (NOT Implemented):**
  - **Phase 4 (LLM-based investigation & reasoning):** Only a read-only readiness probe `GET /api/v1/llm/status` (`LLM_ENABLED=false` default) exists; **no LLM-generated alert investigation or RAG answer synthesis is implemented**.
  - **Phase 5 (Multi-agent orchestration):** `backend/app/agents/__init__.py` is empty; `/agents` shows an empty-state placeholder.
  - **Phase 6 (Advanced explainability & trust):** `backend/app/explainability/__init__.py` is empty.
  - **Phase 7 (Complete SOC dashboard):** `/investigations`, `/threat-hunting`, `/agents`, `/audit`, and `/settings` render static `EmptyState` placeholders.

### 1.3 What the Demonstration Will Prove
1. All 4 core infrastructure dependencies (PostgreSQL, Redis, Qdrant, Kafka) connect and report healthy via `/ready`.
2. Fail-closed `scrypt` + `HS256` JWT authentication, RBAC, protected frontend routes, Redis JTI revocation on logout, and tenant boundary enforcement (`tenant_id`).
3. End-to-end telemetry ingestion (`POST /api/v1/events/ingest`), SHA-256 integrity validation, deterministic Linux `sshd` syslog normalization, and deduplication flagging.
4. Deterministic rule evaluation (`DET-AUTH-001` and `DET-AUTH-002`) triggered via `POST /api/v1/detections/evaluate` against synthetic failed-login bursts, with traceable `evidence_event_ids` and `evidence_refs`.
5. Observable extraction and Threat Intelligence enrichment (`autosoc.deterministic_local` + `autosoc.mock_ti_fixture` or configured live providers) with honest `unknown` vs. `malicious` vs. `unavailable` semantics.
6. Knowledge document chunking, embedding generation, Qdrant vector storage, and attributed semantic chunk retrieval (`POST /api/v1/knowledge/retrieve`).

---

## Section 2: Actual System Architecture

### 2.1 Implemented Component Roles
| Component | Implemented Role in Repository |
|---|---|
| **Next.js Frontend (`frontend/`)** | App Router UI (`next@16.4.6`, `react@19.3.0`) storing JWT access tokens strictly in JS memory (`inMemoryAuthAccessToken` in `frontend/src/lib/api.ts`), gating 13 routes behind `ProtectedRouteGuard`, and calling FastAPI over `NEXT_PUBLIC_API_BASE_URL`. |
| **FastAPI Backend (`backend/main.py`)** | Exposes `/health`, `/ready`, and 11 versioned routers under `/api/v1`: `system`, `auth`, `events`, `detections`, `alerts`, `incidents`, `stats`, `llm`, `threat-intelligence`, `mitre`, `knowledge`. |
| **PostgreSQL (`autosoc_postgres:5432`)** | Stores Phase 2 tables (`raw_event_envelopes`, `normalized_events`, `event_enrichments`, `detections`, `detection_lifecycle_history`, `detection_results`, `alerts`, `alert_lifecycle_history`, `incidents`, `incident_lifecycle_history`) via SQLAlchemy async + `asyncpg`. |
| **Redis (`autosoc_redis:6379`)** | Stores JWT revocation keys (`auth:revoked:jti:<jti>`), failed-login lockout counters (`auth:fail:<sha256>`), API/IP rate-limit windows, Level-1 ingestion deduplication keys, and optional TI lookup TTL cache. |
| **Apache Kafka + Zookeeper (`9092` / `2181`)** | `KafkaIngestionBridge` (`backend/app/events/kafka_bridge.py`) runs as an asyncio background task started in FastAPI `lifespan`, consuming `autosoc.raw.{sysmon,zeek,suricata,auth}` and routing invalid/failed records to `autosoc.errors.{ingestion,parse,validation}` or `autosoc.unsupported`. HTTP `POST /api/v1/events/ingest` does **not** require Kafka to persist into PostgreSQL. |
| **Qdrant (`autosoc_qdrant:6333`)** | Vector store (`autosoc_knowledge_v1`, default `384d` Cosine) managed by `QdrantKnowledgeStore` for knowledge chunk vectors and metadata-filtered semantic search. |
| **Authentication (`backend/app/auth/`)** | `LocalJwtAuthService` validates credentials from `AUTH_BOOTSTRAP_USERS_JSON` using OpenSSL `hashlib.scrypt` (`N=16384, r=8, p=1`) and signs `HS256` JWTs with `AUTH_JWT_SECRET`, embedding `role` and optional `tenant_id`. |
| **Event Ingestion (`backend/app/events/ingestion_service.py`)** | Synchronous HTTP handler validates `IngestionEnvelope`, checks SHA-256 `raw_hash`, persists `RawEventEnvelope` first, then triggers fault-isolated normalization, enrichment, and optional Sigma hook. |
| **Normalization (`backend/app/events/normalizer.py`)** | `DeterministicSourceParser` + `DeterministicEventNormalizer` + `SemanticEventValidator` parse raw payloads (`auth`, `windows_event_log`, `suricata`, `zeek`, `sysmon`), redact secrets/command lines, and persist `NormalizedEvent`. |
| **Detection Engine (`backend/app/detection/`)** | `DeterministicDetectionEngine` evaluates stored eligible normalized events on demand via `POST /api/v1/detections/evaluate` against `DET-AUTH-001`, `DET-AUTH-002`, `DET-DNS-001`, `DET-NET-001` and upserts `detections`. (Optional per-event `SigmaDetectionEngine` is disabled by default.) |
| **Threat Intelligence (`backend/app/threat_intelligence/`)** | `DeterministicLocalEnrichmentProvider` classifies IP/domain/URL/hash locally; `ThreatIntelOrchestrator` queries configured providers (`autosoc.mock_ti_fixture`, `virustotal`, `abuseipdb`, `generic_http`) with retries, circuit breaker, and Redis/in-memory TTL cache, persisting to `event_enrichments`. |
| **Knowledge Ingestion & Retrieval (`backend/app/knowledge/`)** | `KnowledgeIngestionService` chunks documents (`chunk_knowledge_document`), generates embeddings (`fixture` or `local_ollama` via Ollama `/api/embed`), and upserts to Qdrant. `RAGRetrievalService` embeds queries and executes tenant-filtered Qdrant vector search via `POST /api/v1/knowledge/retrieve`. |

### 2.2 Architecture Diagram
```mermaid
flowchart LR
    User["Operator / Browser"] -->|"HTTP UI (:3000)"| FE["Next.js Frontend<br/>(In-Memory JWT, ProtectedRouteGuard)"]
    Sim["autosoc_failed_login_demo.py<br/>(Synthetic Simulator)"] -->|"Sync HTTP JSON + Bearer JWT"| API
    FE -->|"Sync REST API (:8000)"| API["FastAPI Backend<br/>(backend/main.py)"]

    subgraph SyncAPI["Synchronous Request Paths"]
        API --> Auth["Auth & RBAC<br/>(scrypt + HS256 JWT)"]
        API --> Ingest["IngestionService<br/>(/events/ingest)"]
        Ingest --> Norm["Normalizer + Validator"]
        Norm --> Enrich["EnrichmentService +<br/>TI Orchestrator"]
        API --> Detect["DeterministicDetectionEngine<br/>(/detections/evaluate)"]
        API --> KnowRead["ReadOnlyKnowledgeService<br/>(/knowledge/retrieve)"]
    end

    subgraph AsyncBG["Background / Programmatic Pipelines"]
        KBridge["KafkaIngestionBridge<br/>(asyncio consumer loop)"] -->|"Consumes autosoc.raw.*"| Ingest
        KBridge -.->|"DLQ on error"| KDLQ["Kafka DLQ Topics<br/>(autosoc.errors.* / unsupported)"]
        KIngest["KnowledgeIngestionService<br/>(Python pipeline)"] --> Embed["Embedding Adapter<br/>(fixture / local_ollama)"]
    end

    Auth -->|"JTI revocation & lockout"| Redis[("Redis :6379")]
    Enrich -->|"TTL cache"| Redis
    Ingest -->|"raw_event_envelopes"| PG[("PostgreSQL :5432")]
    Norm -->|"normalized_events"| PG
    Enrich -->|"event_enrichments"| PG
    Detect -->|"detections & history"| PG
    Enrich -.->|"Optional HTTP if live TI configured"| ExtTI["External TI APIs<br/>(VirusTotal / AbuseIPDB / Generic)"]
    Kafka[("Apache Kafka :9092<br/>+ Zookeeper :2181")] --> KBridge
    KIngest -->|"Upsert chunk vectors"| Qdrant[("Qdrant :6333")]
    KnowRead -->|"Embed query"| Embed
    KnowRead -->|"Similarity search (tenant_id filter)"| Qdrant
    Embed -.->|"HTTP /api/embed if local_ollama"| Ollama["Local Ollama (:11434)"]
```

---

## Section 3: Prerequisites and Environment Setup

### 3.1 Required Software
| Software | Verified Version on Workspace | Minimum / Notes | How to Check |
|---|---|---|---|
| **Python** | `3.11.7` | Python `3.11+` (`backend/.venv` or `.venv/` already present) | `.\.venv\Scripts\python.exe --version` |
| **Node.js & npm** | `Node v25.6.0`, `npm 11.5.2` | Node `20+` and npm | `node --version; npm --version` |
| **Docker & Compose** | `Docker 29.7.2` | Docker Desktop running with Compose v2 | `docker --version; docker compose version` |
| **Git** | Installed | Clean workspace verification | `git --version` |
| **Ollama (Optional)** | Not required if using `fixture` embeddings | Required **only** if `KNOWLEDGE_EMBEDDING_PROVIDER=local_ollama` (`all-minilm` 384d) | `ollama --version` |

### 3.2 Required Configuration Files & Environment Variables
1. **Root `.env`** (loaded by `backend/app/core/config.py` via `env_file=(".env", "../.env")`; template at `.env.example`):
   - **Core Infrastructure:**
     - `APP_ENV=development`
     - `DATABASE_URL=postgresql://autosoc:<POSTGRES_PASSWORD>@localhost:5432/autosoc_db`
     - `POSTGRES_SERVER=localhost`, `POSTGRES_PORT=5432`, `POSTGRES_USER=autosoc`, `POSTGRES_PASSWORD=<POSTGRES_PASSWORD>`, `POSTGRES_DB=autosoc_db`
     - `REDIS_URL=redis://localhost:6379/0`, `REDIS_HOST=localhost`, `REDIS_PORT=6379`
     - `QDRANT_URL=http://localhost:6333`, `QDRANT_HOST=localhost`, `QDRANT_PORT=6333`
     - `KAFKA_BOOTSTRAP_SERVERS=localhost:9092`, `KAFKA_BROKERS=localhost:9092`
   - **Authentication (Fail-Closed Until Configured):**
     - `AUTH_PROVIDER_MODE=local_jwt_password` (default)
     - `AUTH_JWT_SECRET=<MIN_32_CHAR_RANDOM_SECRET>` (required for login; missing -> HTTP `503`)
     - `AUTH_BOOTSTRAP_USERS_JSON=<JSON_ARRAY_OF_SCRYPT_HASHED_USERS>` (required; must use `password_hash` in `scrypt$16384$8$1$...` format, never plaintext `password`)
     - Optional: `AUTH_ENFORCE_EVENT_ROUTES=false` (default `false`; if `true`, `/events/ingest` requires role `admin`, `service`, or `agent`)
   - **Threat Intelligence:**
     - `TI_ENABLED=true` (present in `.env`; defaults `false` in `config.py`)
     - `TI_PROVIDERS=autosoc.mock_ti_fixture` (offline deterministic synthetic fixtures; add `virustotal`, `abuseipdb`, or `generic_http` only if external API keys are set)
     - Optional live keys: `TI_VIRUSTOTAL_API_KEY`, `TI_ABUSEIPDB_API_KEY`, `TI_GENERIC_BASE_URL`, `TI_GENERIC_API_KEY`
   - **Knowledge Layer & Qdrant (Disabled by Default — Enable for Section 8):**
     - `KNOWLEDGE_RAG_ENABLED=true` (defaults `false`)
     - `KNOWLEDGE_QDRANT_COLLECTION=autosoc_knowledge_v1`
     - `KNOWLEDGE_EMBEDDING_DIMENSION=384`
     - `KNOWLEDGE_EMBEDDING_PROVIDER=fixture` *(offline deterministic hash vectors)* OR `local_ollama` *(requires local Ollama + `KNOWLEDGE_EMBEDDING_MODEL=all-minilm` + `LLM_BASE_URL=http://localhost:11434`)*
2. **Frontend `frontend/.env.local`** (template at `frontend/.env.example`):
   - `NEXT_PUBLIC_API_BASE_URL=http://localhost:8000` (defaults to `http://localhost:8000` if omitted, must match backend CORS allowlist `http://localhost:3000` / `http://127.0.0.1:3000`).

### 3.3 Required Ports & Local Resources
| Port | Service | Used By |
|---|---|---|
| `5432` | PostgreSQL (`autosoc_postgres`) | Backend SQLAlchemy (`asyncpg`) |
| `6379` | Redis (`autosoc_redis`) | JTI revocation, rate-limiting, dedup, TI cache |
| `6333` / `6334` | Qdrant (`autosoc_qdrant`) | Knowledge vector HTTP/gRPC API |
| `2181` | Zookeeper (`autosoc_zookeeper`) | Kafka coordination |
| `9092` | Apache Kafka (`autosoc_kafka`) | `KafkaIngestionBridge` consumer/DLQ |
| `8000` | FastAPI Backend (`uvicorn`) | REST API & OpenAPI docs (`/docs`) |
| `3000` | Next.js Frontend (`next dev` / `next start`) | Browser SOC UI |
| `11434` | Ollama *(Optional)* | Local embedding inference (`local_ollama`) |

Check port availability on Windows PowerShell before starting:
```powershell
Get-NetTCPConnection -LocalPort 3000,8000,5432,6379,6333,9092,2181 -ErrorAction SilentlyContinue | Select-Object LocalPort, State, OwningProcess
```

---

## Section 4: Complete Project Startup Procedure

> **Note:** Use **separate terminals** for the Backend (Terminal 2) and Frontend (Terminal 3), because both processes remain running in the foreground. Terminal 1 is used for infrastructure checks and running the simulator.

### Step 1: Open the AutoSOC Project Directory (Terminal 1)
- **Working Directory:** `C:\Users\ALG\Documents\vs code\pro\autosoc`
- **Command (User Action):**
  ```powershell
  cd "C:\Users\ALG\Documents\vs code\pro\autosoc"
  ```
- **Expected Output:** Prompt shows the `autosoc` root directory containing `backend/`, `frontend/`, `docker-compose.yml`.

### Step 2: Verify Git Branch and Working-Tree Status (Terminal 1)
- **Working Directory:** `C:\Users\ALG\Documents\vs code\pro\autosoc`
- **Command (User Action):**
  ```powershell
  git branch --show-current; git status --short
  ```
- **Expected Output:** Branch `develop` (or your presentation branch) with only the expected untracked demonstration files (`AutoSOC_Phase3_Demonstration_Guide.md`, `autosoc_failed_login_demo.py`).
- **Failure / Troubleshooting:** If unexpected modified tracked files appear, inspect with `git diff` before proceeding.

### Step 3: Check Environment Files (Terminal 1)
- **Working Directory:** `C:\Users\ALG\Documents\vs code\pro\autosoc`
- **Command (User Action):**
  ```powershell
  Test-Path .env; Test-Path frontend\.env.local
  ```
- **Expected Output:** `True` for `.env`. If `frontend\.env.local` returns `False`, copy `frontend\.env.example`:
  ```powershell
  Copy-Item frontend\.env.example frontend\.env.local
  ```
- **Confirm Safe Variables Without Printing Secrets:**
  ```powershell
  Get-Content .env | ForEach-Object { if ($_ -match '^([A-Za-z0-9_]+)=(.*)$') { $k=$Matches[1]; if ($k -match 'SECRET|PASSWORD|KEY|USERS_JSON') { "$k=<SET len=$($Matches[2].Length)>" } else { $_ } } }
  ```
- **Failure / Troubleshooting:** Ensure `AUTH_JWT_SECRET` has length `>= 32` and `AUTH_BOOTSTRAP_USERS_JSON` is configured (`len > 0`). If missing, see Section 5.1 to configure a demonstration user safely.

### Step 4: Start Docker Desktop (If Not Running)
- **Action:** Launch **Docker Desktop** on Windows and wait until the Engine status reports **Running**.
- **Verification Command (Terminal 1):**
  ```powershell
  docker info --format "{{.ServerVersion}}"
  ```
- **Failure Recognition:** Errors such as `error during connect` or `open //./pipe/dockerDesktopLinuxEngine: The system cannot find the file specified`. Wait 30–60 seconds after launching Docker Desktop and retry.

### Step 5: Start Required Docker Compose Services (Terminal 1)
- **Working Directory:** `C:\Users\ALG\Documents\vs code\pro\autosoc`
- **Command (User Action):**
  ```powershell
  docker compose up -d
  docker compose ps
  ```
- **Expected Output:** All 5 containers (`autosoc_postgres`, `autosoc_redis`, `autosoc_qdrant`, `autosoc_zookeeper`, `autosoc_kafka`) reach `Up (healthy)`.
- **Failure / Troubleshooting:** Wait 15–30 seconds for Kafka/Zookeeper healthchecks, then re-run `docker compose ps`. If a container is `unhealthy`, inspect logs with `docker compose logs --tail=50 <service_name>`.

### Step 6: Verify PostgreSQL (Terminal 1)
- **Command (User Action):**
  ```powershell
  docker exec autosoc_postgres pg_isready -U autosoc -d autosoc_db
  ```
- **Expected Output:** `/var/run/postgresql:5432 - accepting connections`.

### Step 7: Verify Redis (Terminal 1)
- **Command (User Action):**
  ```powershell
  docker exec autosoc_redis redis-cli ping
  ```
- **Expected Output:** `PONG`.

### Step 8: Verify Kafka and Zookeeper (Terminal 1)
- **Command (User Action):**
  ```powershell
  docker exec autosoc_kafka kafka-topics --bootstrap-server localhost:9092 --list
  ```
- **Expected Output:** Command exits `0` (empty list initially, or `autosoc.raw.*` / `autosoc.errors.*` topics once the backend starts).
- **Failure Recognition:** Timeout or `Broker may not be available`. Check `docker compose logs kafka zookeeper`.

### Step 9: Verify Qdrant (Terminal 1)
- **Command (User Action):**
  ```powershell
  Invoke-RestMethod -Uri "http://127.0.0.1:6333/collections" -Method Get | ConvertTo-Json -Depth 4
  ```
- **Expected Output:** JSON response with `"status": "ok"` and `"result": {"collections": [...]}`.

### Step 10: Database Initialization and Migrations Explanation
- **How Schema Initialization Works:** AutoSOC does **not** use Alembic. On backend startup, `lifespan` (`backend/app/core/lifespan.py`) calls `init_db()` (`backend/app/db/session.py`), which executes `SELECT 1`, creates all 12 Phase 2 ORM tables via `Base.metadata.create_all`, and idempotently applies Migration `008` and `010–012` constraints and GIN FTS indexes.
- **Migration Files (`backend/app/db/migrations/`):** `001_create_raw_event_envelopes.sql` through `012_add_week7_search_and_fts_indexes.sql`.
- **Important Note:** Proposed Phase 3 migrations (`013` for `users`/`audit_logs` and `014+` for `ti_sources`/`ioc_records`/`knowledge_documents`) do **not** exist and are not run. Do **not** run manual destructive SQL scripts unless explicitly resetting data (see Section 12).

### Step 11: Start the FastAPI Backend (Terminal 2 — Keep Running)
- **Working Directory:** `C:\Users\ALG\Documents\vs code\pro\autosoc\backend`
- **Command (User Action):**
  ```powershell
  cd "C:\Users\ALG\Documents\vs code\pro\autosoc\backend"
  ..\.venv\Scripts\python.exe -m uvicorn main:app --host 127.0.0.1 --port 8000 --reload
  ```
- **Expected Output:**
  - `Connected to PostgreSQL and verified schema successfully.`
  - `Kafka runtime ingestion consumer started for topics=autosoc.raw.sysmon,autosoc.raw.zeek,autosoc.raw.suricata,autosoc.raw.auth`
  - `AutoSOC backend startup completed.`
  - `Uvicorn running on http://127.0.0.1:8000`
- **Failure / Troubleshooting:** If `ModuleNotFoundError` occurs, verify you are using `..\.venv\Scripts\python.exe` from `backend/`. If `ValidationError` in `Settings`, check `.env` syntax (especially valid JSON on a single line for `AUTH_BOOTSTRAP_USERS_JSON` and `len >= 32` for `AUTH_JWT_SECRET`).

### Step 12: Verify Backend Health and Readiness (Terminal 1)
- **Command (User Action):**
  ```powershell
  Invoke-RestMethod -Uri "http://127.0.0.1:8000/health" | ConvertTo-Json
  Invoke-RestMethod -Uri "http://127.0.0.1:8000/ready" | ConvertTo-Json
  Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/v1/system/info" | ConvertTo-Json
  ```
- **Expected Output:**
  - `/health` -> `{"status": "ok", "service": "autosoc-backend"}`
  - `/ready` -> HTTP `200` with `{"status": "ok", "postgres": true, "redis": true, "qdrant": true, "kafka": true}`
  - `/api/v1/system/info` -> `{"project_name": "AutoSOC API", "version": "0.1.0", "api_version": "v1", "environment": "development"}`
- **Failure Recognition:** `/ready` returns HTTP `503` with `detail.status = "degraded"` and `false` for whichever backing container is unreachable.

### Step 13: Start the Frontend Dashboard (Terminal 3 — Keep Running)
- **Working Directory:** `C:\Users\ALG\Documents\vs code\pro\autosoc\frontend`
- **Command (User Action):**
  *(Run `npm install` first only if `frontend/node_modules` is missing.)*
  ```powershell
  cd "C:\Users\ALG\Documents\vs code\pro\autosoc\frontend"
  npm run dev
  ```
- **Expected Output:** Next.js reports `- Local: http://localhost:3000` and `Ready`.

### Step 14: Verify Frontend Availability (Terminal 1 or Browser)
- **Command (User Action):**
  ```powershell
  (Invoke-WebRequest -Uri "http://localhost:3000/login" -UseBasicParsing).StatusCode
  ```
- **Expected Output:** HTTP `200`. Visiting `http://localhost:3000/` in a browser redirects `/ -> /dashboard -> /login?next=%2Fdashboard` via `ProtectedRouteGuard`.

### Step 15: Verify Authentication Connectivity (Terminal 1)
- **Command (User Action):**
  ```powershell
  try {
    Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/v1/auth/me" -Method Get
  } catch {
    $_.Exception.Response.StatusCode.value__
  }
  ```
- **Expected Output:** `401` (fail-closed authentication is active). If `POST /api/v1/auth/login` returns `503`, `AUTH_JWT_SECRET` or `AUTH_BOOTSTRAP_USERS_JSON` is not configured.

### Step 16: Verify Backing Service Connectivity via `backend/verify.py` (Terminal 1)
- **Working Directory:** `C:\Users\ALG\Documents\vs code\pro\autosoc\backend`
- **Command (User Action):**
  ```powershell
  cd "C:\Users\ALG\Documents\vs code\pro\autosoc\backend"
  ..\.venv\Scripts\python.exe verify.py
  ```
- **Expected Output:** `Postgres: True`, `Redis: True`, `Qdrant: True`, `Kafka: True` and exit code `0`.

---

## Section 5: Authentication Demonstration

### 5.1 Obtaining or Creating a Dedicated Demonstration Account
Operator accounts are loaded from `AUTH_BOOTSTRAP_USERS_JSON` in `.env` (`backend/app/auth/security.py::ConfiguredUserAccountStore`). Plaintext passwords are rejected; hashes must use `scrypt` (`N=16384, r=8, p=1`).

1. **Generate an `scrypt` hash safely without exposing the password in shell history** (User Action in `backend/`):
   ```powershell
   cd "C:\Users\ALG\Documents\vs code\pro\autosoc\backend"
   ..\.venv\Scripts\python.exe -m app.auth.security
   ```
   Enter your chosen demonstration password at the interactive prompt and copy the printed `scrypt$16384$8$1$...` string.
2. **Ensure `.env` contains `AUTH_JWT_SECRET` (32+ chars) and `AUTH_BOOTSTRAP_USERS_JSON`** (JSON array on one line, using your generated hash and placeholder values):
   ```env
   AUTH_JWT_SECRET=<REPLACE_WITH_32_PLUS_CHAR_RANDOM_SECRET>
   AUTH_BOOTSTRAP_USERS_JSON=[{"user_id":"demo-analyst-01","username":"demo_analyst","email":"demo_analyst@autosoc.local","role":"analyst","tenant_id":"tenant-alpha","password_hash":"<PASTE_SCRYPT_HASH>","is_active":true},{"user_id":"demo-readonly-01","username":"demo_viewer","email":"demo_viewer@autosoc.local","role":"read_only","tenant_id":"tenant-beta","password_hash":"<PASTE_SECOND_SCRYPT_HASH>","is_active":true}]
   ```
   *(Restart `uvicorn` in Terminal 2 if you modify `.env`.)*
   - Note on roles: `analyst` can read all routes, mutate alert/detection statuses, and call `POST /api/v1/knowledge/retrieve`. If `AUTH_ENFORCE_EVENT_ROUTES=true`, `POST /api/v1/events/ingest` requires `admin`, `service`, or `agent` (`INGESTION_ROLES`). Under the default `AUTH_ENFORCE_EVENT_ROUTES=false`, ingestion also accepts requests from the simulator or UI.

### 5.2 Browser Login and Protected Route Verification
1. Open `http://localhost:3000/dashboard` in an unauthenticated browser.
   - **Observe:** `ProtectedRouteGuard` blocks dashboard rendering and redirects to `http://localhost:3000/login?next=%2Fdashboard`.
2. On `/login`, enter your demonstration username (e.g., `demo_analyst`) and password, then click **Sign In**.
   - **Backend call:** `POST /api/v1/auth/login` -> HTTP `200`, returning `access_token`, `refresh_token`, and `user` (`role`, `tenant_id`).
   - **Observe:** Redirects to `/dashboard`; sidebar displays the username and role (`analyst`), and DevTools Application storage shows **0 tokens** in `localStorage`, `sessionStorage`, and `document.cookie` (Option A in-memory token storage in `frontend/src/lib/api.ts`).
3. Navigate to `/alerts` or `/knowledge` to confirm protected routes load with the in-memory Bearer token.
4. Refresh the browser page (`F5` / Reload) to demonstrate Option A memory clearing: the JS token is cleared and the UI returns cleanly to `/login`. Sign back in for the remaining steps.

### 5.3 API Protected Route, Logout, Token Revocation, Refresh Rotation, and Tenant Isolation
Execute in Terminal 1 (replace `<DEMO_PASSWORD>` at runtime via `Read-Host -AsSecureString` or interactive prompt):
```powershell
$demoUser = "demo_analyst"
$demoPass = Read-Host -Prompt "Enter demo_analyst password" -AsSecureString
$plainPass = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto(
  [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($demoPass)
)

# 1. Unauthenticated protected route check -> HTTP 401
try { Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/v1/auth/me" } catch { "Unauth /me status: $($_.Exception.Response.StatusCode.value__)" }

# 2. Login -> obtain access_token and refresh_token
$loginBody = @{ username = $demoUser; password = $plainPass } | ConvertTo-Json
$loginResp = Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/v1/auth/login" -Method Post -ContentType "application/json" -Body $loginBody
$token = $loginResp.access_token
$refreshTok = $loginResp.refresh_token
$headers = @{ Authorization = "Bearer $token" }

# 3. Verify identity via GET /api/v1/auth/me -> HTTP 200
Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/v1/auth/me" -Headers $headers | ConvertTo-Json

# 4. Verify single-use refresh rotation -> 200 then 401 on replay
$refBody = @{ refresh_token = $refreshTok } | ConvertTo-Json
$refResp = Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/v1/auth/refresh" -Method Post -ContentType "application/json" -Body $refBody
"Refresh 1 succeeded; new expires_in=$($refResp.expires_in)s"
try { Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/v1/auth/refresh" -Method Post -ContentType "application/json" -Body $refBody } catch { "Refresh replay status: $($_.Exception.Response.StatusCode.value__)" }

# 5. Verify tenant isolation (demo_analyst belongs to tenant-alpha; querying tenant-beta -> HTTP 422)
try { Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/v1/knowledge/documents?tenant_id=tenant-beta" -Headers $headers } catch { "Cross-tenant query status: $($_.Exception.Response.StatusCode.value__)" }

# 6. Verify logout + Redis JTI revocation -> 200 then 401 on token reuse
$logoutBody = @{ refresh_token = $refResp.refresh_token } | ConvertTo-Json
Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/v1/auth/logout" -Method Post -Headers $headers -ContentType "application/json" -Body $logoutBody | ConvertTo-Json
try { Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/v1/auth/me" -Headers $headers } catch { "Revoked token /me status: $($_.Exception.Response.StatusCode.value__)" }
```
- **What About Token Expiration?** Access tokens expire after `AUTH_ACCESS_TOKEN_EXPIRE_SECONDS` (default `900` seconds / 15 minutes). When expired, `decode_and_verify_jwt` rejects the token (`HTTP 401`), and the frontend `AuthProvider` redirects to `/login` with `"Your session has expired or was rejected (HTTP 401). Please sign in again."`

---

## Section 6: Failed-Login Threat Detection Demonstration

### 6.1 Scenario and Analytical Caveat
1. **What the Scenario Represents:** A rapid burst of `5` failed SSH authentication attempts (`Failed password`) targeting a dedicated synthetic user (`demo_target_user`) from a documentation-only IP (`198.51.100.42`, RFC 5737 TEST-NET-2), followed shortly by `1` successful SSH login (`Accepted password`) from the same source IP.
2. **Important Analytical Caveat:** In AutoSOC's current implementation, deterministic rules **`DET-AUTH-001`** (`>= 5` `auth.failure` events per `source_ip` within `300s`) and **`DET-AUTH-002`** (`>= 5` `auth.failure` events per `user` within `300s`) detect the brute-force / repeated-failure pattern, while the subsequent `auth.logon` event is normalized and preserved in `normalized_events` for analyst correlation. **A successful login following failed attempts does NOT independently prove account compromise** (for example, a legitimate user mistyping a password before succeeding exhibits the same sequence) and requires analyst triage with corroborating host/session context.

### 6.2 Simulator Execution (`autosoc_failed_login_demo.py`)
1. **Dry-Run Inspection (Safe — No Network Calls):**
   ```powershell
   cd "C:\Users\ALG\Documents\vs code\pro\autosoc"
   .\.venv\Scripts\python.exe autosoc_failed_login_demo.py --dry-run
   ```
   Inspects the 6 generated `IngestionEnvelope` JSON objects (`5` `auth_failure` + `1` `auth_success`), each with unique `ingestion_id`, `ingest_time`, SHA-256 `raw_hash`, and `[SYNTHETIC_DEMO_EVENT]` syslog marker.
2. **Live Execution Against Running Backend (Requires Running Infrastructure & Backend):**
   ```powershell
   cd "C:\Users\ALG\Documents\vs code\pro\autosoc"
   $env:AUTOSOC_BASE_URL = "http://127.0.0.1:8000"
   $env:AUTOSOC_DEMO_USERNAME = "demo_analyst"
   .\.venv\Scripts\python.exe autosoc_failed_login_demo.py
   ```
   *(Enter the demo account password when prompted interactively, or set `$env:AUTOSOC_DEMO_PASSWORD` temporarily in that shell session.)*

### 6.3 Step-by-Step Verification Through Pipeline & UI
1. **Event Submission (`POST /api/v1/events/ingest`):** Simulator submits each envelope and prints `ingestion_id`, `event_id`, `normalization_status=normalized`, `enrichment_status=enriched`, and `possible_duplicate=false`.
2. **Raw Envelope Persistence (`GET /api/v1/events/ingested?limit=10`):**
   ```powershell
   Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/v1/events/ingested?limit=10" | ConvertTo-Json -Depth 4
   ```
   Confirms `raw_event_envelopes` rows exist with bounded `raw_payload_preview` and SHA-256 `raw_hash`.
3. **Normalization Verification (`GET /api/v1/events/normalized?source_type=auth&limit=10`):**
   Confirms 5 records with `event_type="auth.failure"` (`severity=2`, `user="demo_target_user"`, `source_ip="198.51.100.42"`) and 1 record with `event_type="auth.logon"` (`severity=1`).
4. **Detection Evaluation (`POST /api/v1/detections/evaluate`):**
   Simulator discovers enabled auth rules via `GET /api/v1/detections/rules?enabled_only=true`, submits `POST /api/v1/detections/evaluate` with `rule_ids: ["DET-AUTH-001", "DET-AUTH-002"]`, and prints `evaluated_events=6`, `matches_found=2`, `created_count=2` (or `updated_count`/`deduplicated_count` on re-runs).
5. **Retrieve Detections & Inspect Evidence (`GET /api/v1/detections` and `GET /api/v1/detections/{detection_id}`):**
   Simulator retrieves both detections and displays `matched_event_count=5`, `matched_condition_summary`, `evidence_event_ids`, and `evidence_refs`.
6. **Frontend Inspection:**
   - Open `/events` -> see the 6 `auth` envelopes in **Recent Ingested Events**, click one or filter **Normalized Event Explorer** (`event_type=auth.failure` / `auth.logon`) to inspect normalized fields and enrichment context.
   - Open `/detections` -> view **`DET-AUTH-001`** and **`DET-AUTH-002`**, click a detection row to inspect **Evidence References** (`evidence_refs`), and optionally transition status (`open -> acknowledged`) via the lifecycle controls.

---

## Section 7: Threat Intelligence Demonstration

### 7.1 Implemented vs. Enabled Providers
| Provider ID | Implementation Class | Current `.env` Status | Credentials Required |
|---|---|---|---|
| `autosoc.deterministic_local` | `DeterministicLocalEnrichmentProvider` | Always active locally | None (network-free syntactic IP/domain/URL/hash classifier) |
| `autosoc.mock_ti_fixture` | `FixtureThreatIntelProvider` | **Enabled** (`TI_ENABLED=true`, `TI_PROVIDERS=autosoc.mock_ti_fixture`) | None (offline RFC 5737 / RFC 2606 fixtures; `is_mock=true`, `live_lookup_performed=false`) |
| `virustotal` | `VirusTotalProvider` (`providers.py`) | Disabled (`TI_VIRUSTOTAL_API_KEY` unset) | `TI_VIRUSTOTAL_API_KEY` + add `virustotal` to `TI_PROVIDERS` |
| `abuseipdb` | `AbuseIPDBProvider` (`providers.py`) | Disabled (`TI_ABUSEIPDB_API_KEY` unset) | `TI_ABUSEIPDB_API_KEY` + add `abuseipdb` to `TI_PROVIDERS` |
| `generic_http` | `GenericHTTPThreatIntelProvider` (`providers.py`) | Disabled | `TI_GENERIC_BASE_URL` (+ optional `TI_GENERIC_API_KEY`) + add `generic_http` to `TI_PROVIDERS` |
| *(OTX)* | **Not Implemented** | Config key `TI_OTX_API_KEY` only | N/A (no OTX provider adapter exists) |

### 7.2 Demonstrating Provider Status, Observable Enrichment, and Verdict Semantics
1. **Inspect Provider Operational Status (No Live Lookups Triggered):**
   ```powershell
   Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/v1/events/threat-intelligence/providers" | ConvertTo-Json -Depth 5
   ```
   Observe `ti_enabled: true`, `autosoc.mock_ti_fixture` (`enabled: true, configured: true, is_live: false`), while `virustotal`, `abuseipdb`, and `generic_http` report `enabled: false, configured: false`.
2. **How Verdict States Differ (`unknown` vs. `malicious` vs. `unavailable`):**
   - **`unknown` (e.g., `198.51.100.42` from the failed-login simulator):** `autosoc.deterministic_local` classifies `198.51.100.42` as `documentation_test`, and `autosoc.mock_ti_fixture` returns `no_data` (`verdict="unknown"`). **Unknown reputation must never be presented as malicious** — it simply means no threat intelligence record matched.
   - **`malicious` (Synthetic Fixture Hit via `203.0.113.99`):** Submitting an event with RFC 5737 IP `203.0.113.99` matches fixture `SYNTH-IP-001` (`verdict="malicious"`, `confidence=0.92`, `categories=["c2_simulation"]`, `is_mock=true`, `live_lookup_performed=false`). You can demonstrate this safely without altering code by running the simulator with `--source-ip 203.0.113.99`:
     ```powershell
     .\.venv\Scripts\python.exe autosoc_failed_login_demo.py --source-ip 203.0.113.99 --failures 1
     ```
     *(Clearly state to evaluators that `203.0.113.99` is a controlled synthetic fixture hit, not a live external lookup.)*
   - **`unavailable` (Simulated Provider Outage via `203.0.113.251`):** Fixture `203.0.113.251` simulates `lookup_status="unavailable"` with `verdict="unknown"`, demonstrating fail-safe degradation without crashing ingestion (`enrichment_status="enriched_partial"`).
3. **Retrieve Enrichment Results:**
   - Single event: `GET /api/v1/events/normalized/{event_id}/enrichment`
   - Paginated list: `GET /api/v1/events/enrichments?limit=20`
   - Manual retry: `POST /api/v1/events/normalized/{event_id}/enrich?force_retry=true`
4. **Inspect Phase 3 Read-Only TI Catalog Endpoints (Requires Bearer JWT):**
   - `GET /api/v1/threat-intelligence/sources` -> returns the static `APPROVED_TI_SOURCE_INVENTORY`.
   - `GET /api/v1/threat-intelligence/iocs` -> returns `total: 0` because Migration `014+` (`ioc_records`) is approval-gated (`TI_PERSISTENCE_ENABLED=false`). On the `/threat-intelligence` frontend page, enriched observables from `GET /api/v1/events/enrichments` still appear in the **Persisted Event Enrichments** section.

---

## Section 8: Knowledge Layer and Qdrant Demonstration

### 8.1 Current Implementation & Configuration Gate
- **Important Architectural Facts:**
  1. `KNOWLEDGE_RAG_ENABLED` defaults to `false` and `KNOWLEDGE_EMBEDDING_PROVIDER` defaults to `unconfigured` (and are unset in `.env`). While disabled, `GET /api/v1/knowledge/status` reports `state: "disabled"` and `POST /api/v1/knowledge/retrieve` returns **HTTP `503`** (`rag_disabled`).
  2. **Document ingestion is programmatic (`KnowledgeIngestionService`)** — there is no HTTP `POST /api/v1/knowledge/ingest` endpoint.
  3. **Semantic retrieval is NOT LLM-based RAG generation:** `POST /api/v1/knowledge/retrieve` returns attributed Qdrant chunks (`RAGRetrievedChunk` with scores and metadata) and **never** calls an LLM to generate narrative conclusions.

### 8.2 Step-by-Step Pipeline Demonstration
1. **Enable Knowledge RAG in `.env` (Presenter Setup Step):**
   Choose **Option A (Offline Deterministic Fixture Embeddings — Zero External Dependencies)** or **Option B (Local Ollama Neural Embeddings — Requires Ollama + `all-minilm` 384d)**:
   - *Option A (Deterministic Fixture):*
     ```env
     KNOWLEDGE_RAG_ENABLED=true
     KNOWLEDGE_QDRANT_COLLECTION=autosoc_knowledge_v1
     KNOWLEDGE_EMBEDDING_PROVIDER=fixture
     KNOWLEDGE_EMBEDDING_MODEL=deterministic-fixture-v1
     KNOWLEDGE_EMBEDDING_DIMENSION=384
     ```
   - *Option B (Local Ollama `all-minilm`):* First run `ollama pull all-minilm` (verified 384d), verify Ollama is listening on `http://localhost:11434`, and set:
     ```env
     KNOWLEDGE_RAG_ENABLED=true
     KNOWLEDGE_QDRANT_COLLECTION=autosoc_knowledge_v1
     KNOWLEDGE_EMBEDDING_PROVIDER=local_ollama
     KNOWLEDGE_EMBEDDING_MODEL=all-minilm
     KNOWLEDGE_EMBEDDING_DIMENSION=384
     LLM_BASE_URL=http://localhost:11434
     ```
   Restart `uvicorn` (Terminal 2) after updating `.env`.
2. **Prepare & Ingest a Curated Knowledge Document (`KnowledgeDocumentInput` -> `KnowledgeIngestionService`):**
   Run this read-safe Python ingestion command (Terminal 1, from `backend/`) to validate, chunk (`chunk_knowledge_document`), embed, and upsert a synthetic SSH brute-force triage playbook scoped to `tenant_id="tenant-alpha"` (matching `demo_analyst`'s tenant):
   ```powershell
   cd "C:\Users\ALG\Documents\vs code\pro\autosoc\backend"
   ..\.venv\Scripts\python.exe -c @"
   import asyncio
   from app.knowledge.contracts import KnowledgeDocumentInput, KnowledgeDocumentMetadata, KnowledgeDomainEnum
   from app.knowledge.ingestion import KnowledgeIngestionService
   from app.services.qdrant_client import qdrant_service

   async def main():
       await qdrant_service.connect()
       doc = KnowledgeDocumentInput(
           metadata=KnowledgeDocumentMetadata(
               source_id="verified_threat_reports_playbooks",
               external_id="DEMO-PB-SSH-001",
               title="SSH Repeated Authentication Failure Triage Playbook",
               domain=KnowledgeDomainEnum.THREAT_PLAYBOOK,
               source_uri="curated://playbooks/ssh-auth-failure-triage",
               tenant_id="tenant-alpha",
               mitre_tactics=["TA0006"],
               mitre_techniques=["T1110"],
               tags=["ssh", "auth.failure", "demo"],
               is_expired=False,
               revoked=False,
               is_untrusted_data=False,
           ),
           content=(
               "SOC Triage Playbook for DET-AUTH-001 and DET-AUTH-002 (SSH Brute Force).\n\n"
               "When 5 or more auth.failure events occur from the same source_ip or against the same "
               "user within 300 seconds, inspect source_ip reputation, verify whether a subsequent "
               "auth.logon event succeeded, and confirm with the account owner before containment. "
               "A single successful logon after failed attempts does not independently prove compromise."
           ),
       )
       svc = KnowledgeIngestionService()
       res = await svc.ingest_document(doc)
       print(res.model_dump_json(indent=2))
       await qdrant_service.close()

   asyncio.run(main())
   "@
   ```
   - **Expected Output:** `status: "ingested"`, `collection_name: "autosoc_knowledge_v1"`, `chunk_count >= 1`, `chunks_upserted >= 1`, `deduplicated: false`.
3. **Verify Qdrant Storage & Collection Status:**
   - Direct Qdrant check:
     ```powershell
     Invoke-RestMethod -Uri "http://127.0.0.1:6333/collections/autosoc_knowledge_v1" | ConvertTo-Json -Depth 5
     ```
   - Backend Diagnostics (`GET /api/v1/knowledge/status` with Bearer token from `demo_analyst`):
     ```powershell
     Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/v1/knowledge/status" -Headers $headers | ConvertTo-Json -Depth 5
     ```
4. **Execute a Semantic Retrieval Query (`POST /api/v1/knowledge/retrieve`):**
   *(Requires `ANALYST_OR_HIGHER_ROLES` and matching `tenant_id`)*
   ```powershell
   $ragQuery = @{
     query = "How should an analyst triage repeated SSH auth.failure detections DET-AUTH-001?"
     top_k = 3
     filters = @{
       domain = "threat_playbook"
       mitre_technique = "T1110"
       exclude_expired = $true
       exclude_revoked = $true
     }
   } | ConvertTo-Json -Depth 4
   Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/v1/knowledge/retrieve" -Method Post -Headers $headers -ContentType "application/json" -Body $ragQuery | ConvertTo-Json -Depth 6
   ```
   - **Observe:** `status: "success"`, `results` containing retrieved chunk `text`, similarity `score`, `document_id`, `chunk_id`, `source_id`, `title`, `mitre_techniques: ["T1110"]`, `tenant_id: "tenant-alpha"`, and `context_metadata` — strictly attributed evidence passages with **no LLM-generated answer**.
   - **Verify Tenant Isolation:** Logging in as `demo_viewer` (`tenant-beta`, `read_only`) returns `403` on `/retrieve`, and querying `tenant_id="tenant-beta"` as `demo_analyst` returns `422` (`Filter tenant_id conflicts with authenticated principal tenant boundary`).

---

## Section 9: Frontend Demonstration

All routes under `(dashboard)` are wrapped by `ProtectedRouteGuard`; sign in at `/login` first.

| Route | Status | What to Click / Do | Data Displayed & Backend Support |
|---|---|---|---|
| `/login` | **Live** | Enter demo credentials, click **Sign In**; test invalid password (`401`) and **Sign Out**. | `POST /api/v1/auth/login`, `POST /api/v1/auth/logout`, `GET /api/v1/auth/me` |
| `/dashboard` | **Live** | Observe **System Status** and **Pipeline Statistics** cards; click **Refresh** / **Retry**. | `GET /health`, `GET /ready`, `GET /api/v1/stats/pipeline` |
| `/events` | **Live** | View **Recent Ingested Events**, filter **Normalized Event Explorer** (`source_type=auth`), click an event row to inspect normalized fields, raw preview, and enrichment context; check **TI Provider Status** panel. | `POST /api/v1/events/ingest`, `GET /api/v1/events/ingested`, `GET /api/v1/events`, `GET /api/v1/events/normalized/{id}`, `GET /api/v1/events/threat-intelligence/providers` |
| `/detections` | **Live** | View **Registered Deterministic Rules** (`DET-AUTH-001`, `DET-AUTH-002`, `DET-DNS-001`, `DET-NET-001`); optionally run **Manual Deterministic Evaluation** (**Run Rule Evaluation** -> **Confirm Evaluation**); click a detection to inspect **Evidence References** and lifecycle status controls; switch tabs to **Sigma Catalog** (`GET /api/v1/detections/rules/sigma`). | `GET /api/v1/detections/rules`, `POST /api/v1/detections/evaluate`, `GET /api/v1/detections`, `GET /api/v1/detections/{id}`, `PATCH /api/v1/detections/{id}/status`, `GET /api/v1/detections/{id}/history`, `GET /api/v1/detections/results` |
| `/alerts` | **Live** | Inspect deduplicated alerts (populated only if `SIGMA_DETECTION_ENABLED=true` and `WEEK7_ALERT_ORCHESTRATION_ENABLED=true`; empty otherwise). | `GET /api/v1/alerts`, `GET /api/v1/alerts/{id}`, `PATCH /api/v1/alerts/{id}/status` |
| `/incidents` | **Live** | Inspect grouped incidents (empty unless alert orchestration is enabled). | `GET /api/v1/incidents`, `GET /api/v1/incidents/{id}` |
| `/threat-intelligence` | **Live** | View **TI Provider Status**, **Approved TI Sources**, and **Persisted Event Enrichments** (shows observables extracted from simulator events). | `GET /api/v1/events/threat-intelligence/providers`, `GET /api/v1/events/enrichments`, `GET /api/v1/threat-intelligence/sources`, `GET /api/v1/threat-intelligence/iocs` |
| `/mitre` | **Live** | Browse 14 Enterprise tactics and 64 curated techniques; search `T1110` (Brute Force) and click a technique row for detail. | `GET /api/v1/mitre/tactics`, `GET /api/v1/mitre/techniques`, `GET /api/v1/mitre/techniques/{id}` |
| `/knowledge` | **Live** | Inspect **Qdrant & Knowledge Collection Status** (`autosoc_knowledge_v1`) and **Embedding Provider Diagnostics**; submit a semantic query in **Semantic Knowledge Retrieval** panel (when `KNOWLEDGE_RAG_ENABLED=true`). | `GET /api/v1/knowledge/status`, `GET /api/v1/knowledge/documents`, `POST /api/v1/knowledge/retrieve` |
| `/investigations`, `/threat-hunting`, `/agents`, `/audit`, `/settings` | **Phase 4+ Placeholders** | Click to show transparent empty-state boundaries (`"No data available yet"`). | None (deferred to later phases) |

---

## Section 10: Complete College Presentation Script

| Step | Action & Exact Command | Expected Result | Presenter Narration | Evaluator Observation |
|---|---|---|---|---|
| **1. Introduce AutoSOC** | Show repository layout & `README.md` | Clear view of `backend/`, `frontend/`, `docker-compose.yml` | "AutoSOC is an explainable SOC platform. In Phase 1–2 we built ingestion, normalization, and deterministic detection; in Phase 3 we added JWT authentication, threat intelligence enrichment, MITRE ATT&CK catalog, and Qdrant knowledge retrieval." | Understands project scope and honest phase boundaries. |
| **2. Explain Architecture** | Show Section 2.2 Mermaid diagram | Sync REST vs. Kafka background vs. Qdrant paths visible | "HTTP ingestion persists raw envelopes to PostgreSQL first, then normalizes and enriches in isolated stages. Redis handles JWT revocation, rate limits, and dedup; Qdrant stores knowledge vectors." | Sees clean separation of concerns and fault isolation. |
| **3. Start & Verify Infrastructure** | `docker compose up -d; docker compose ps` and `..\.venv\Scripts\python.exe verify.py` | All 5 containers `healthy`; `verify.py` prints `True` x4 | "We start PostgreSQL, Redis, Qdrant, Zookeeper, and Kafka via Docker Compose and verify live connectivity before launching the API." | Confirms real backing infrastructure is running. |
| **4. Start Backend & Frontend** | Launch `uvicorn main:app --host 127.0.0.1 --port 8000 --reload` (Term 2) and `npm run dev` (Term 3); check `/ready` | `/ready` returns HTTP `200`; Next.js serves `:3000` | "The backend initializes PostgreSQL schema idempotently and connects the Kafka bridge without blocking HTTP routes." | Observes healthy startup logs and `/ready` `200 OK`. |
| **5. Log In** | Open `http://localhost:3000/dashboard` -> redirects to `/login`; sign in as `demo_analyst` | Redirects to `/dashboard`, shows `HealthCheck` & `PipelineStatsPanel` | "Unauthenticated access redirects to `/login`. Authentication uses `scrypt` password hashes and `HS256` JWTs kept strictly in JS memory, not `localStorage`." | Verifies protected-route redirect and successful sign-in. |
| **6. Generate Synthetic Events** | Run `.\.venv\Scripts\python.exe autosoc_failed_login_demo.py --dry-run` then live `autosoc_failed_login_demo.py` | Submits 5 `auth.failure` + 1 `auth.logon` syslog envelopes | "Using our standalone simulator with RFC 5737 IP `198.51.100.42` and `[SYNTHETIC_DEMO_EVENT]` markers, we authenticate and submit 5 SSH failures followed by 1 successful logon." | Sees real `HTTP 201` ingestion responses with unique UUIDs. |
| **7. Show Event Ingestion** | Open `/events` -> **Recent Ingested Events** | 6 `auth` envelopes appear with SHA-256 hashes | "Raw envelopes are preserved immutably in `raw_event_envelopes` with SHA-256 fingerprints before any parsing." | Confirms raw telemetry persistence. |
| **8. Show Normalized Events** | In `/events` -> **Normalized Event Explorer**, filter `source_type=auth` and click an event | Shows `auth.failure` (`severity=2`) and `auth.logon` (`severity=1`) | "Deterministic syslog parsing extracts `user`, `source_ip`, `source_port`, and `process=sshd` into the canonical v0.2.0 schema." | Sees normalized fields and enrichment status. |
| **9. Evaluate Detection Rules** | Show simulator step 6 output (or click **Run Rule Evaluation** -> **Confirm Evaluation** on `/detections`) | `evaluated_events=6`, `matches_found=2` (`DET-AUTH-001`, `DET-AUTH-002`) | "The deterministic engine evaluates eligible normalized events over a 300-second window and fires both IP-based and user-based brute-force rules." | Sees deterministic rule evaluation metrics. |
| **10. Display Generated Detections** | Open `/detections` -> view `DET-AUTH-001` and `DET-AUTH-002` | Both open detections listed with `matched_event_count=5` | "Here are the persisted detections with deduplication keys preventing duplicate alert spam." | Sees live detections in the UI. |
| **11. Inspect Evidence** | Click `DET-AUTH-001` on `/detections` (and note simulator Step 8 output) | Lists all 5 `evidence_event_ids` and `evidence_refs` | "Every detection links back to exact `event_id` evidence. Note that the 6th `auth.logon` event is available for correlation, and alone does not prove compromise without further triage." | Observes evidence traceability and sound SOC reasoning. |
| **12. Demonstrate Threat Intelligence** | Run simulator with `--source-ip 203.0.113.99 --failures 1`, then open `/threat-intelligence` & `/events` | `198.51.100.42` -> `unknown`; `203.0.113.99` -> `malicious` (`SYNTH-IP-001`, `is_mock=true`) | "Offline deterministic enrichment classifies IPs locally; `autosoc.mock_ti_fixture` demonstrates `malicious` vs `unknown` vs `unavailable` verdicts cleanly without inventing live reputation." | Sees honest distinction between `unknown` and fixture `malicious`. |
| **13. Demonstrate Knowledge Retrieval** | Ingest `DEMO-PB-SSH-001` (Section 8.2), open `/knowledge` (or call `POST /api/v1/knowledge/retrieve`) | Qdrant collection status `ready`; semantic query returns `DEMO-PB-SSH-001` chunk with score | "Playbooks are chunked, embedded, and stored in Qdrant with `tenant_id` isolation. Retrieval returns attributed evidence chunks without hallucinated LLM text." | Observes Qdrant diagnostics, chunk scores, and attribution. |
| **14. Show Remaining Frontend Pages** | Visit `/mitre` (search `T1110`) and briefly mention `/alerts`, `/incidents`, `/investigations` | `/mitre` shows 14 tactics / 64 techniques; Phase 4+ pages show empty states | "MITRE ATT&CK provides offline technique context; AI investigation and multi-agent pages are explicitly gated for Phases 4–7." | Sees complete UI navigation and honest scope boundaries. |
| **15. Summarize Demonstrated Scope** | Recap Steps 3–14 | End-to-end Phase 3 flow verified | "We demonstrated live infra, fail-closed auth, ingestion, normalization, deterministic detection, evidence linking, TI enrichment, and Qdrant retrieval." | Clear closure of Phase 3 objectives. |
| **16. Limitations & Future Phases** | Highlight Section 1.2 gaps | Transparent roadmap presentation | "Future work covers Migration 013/014+ PostgreSQL persistence for users/IOCs, live TI API keys, Phase 4 LLM reasoning, Phase 5 multi-agent orchestration, and Phase 6–7 explainability/dashboard." | Demonstrates engineering maturity and roadmap fidelity. |

---

## Section 11: Troubleshooting

| Issue | Likely Cause | Diagnostic Check | Safe Fix |
|---|---|---|---|
| **Docker not running** | Docker Desktop stopped | `docker info` fails to connect to daemon | Start Docker Desktop, wait for Engine ready, retry `docker compose up -d`. |
| **Unhealthy containers** | Port conflict or Kafka startup lag | `docker compose ps`; `docker compose logs <service>` | Wait 30s for Kafka; free conflicting ports (`5432`, `6379`, `6333`, `9092`, `2181`). |
| **PostgreSQL connection failure** | Container down or `.env` mismatch | `docker exec autosoc_postgres pg_isready -U autosoc -d autosoc_db` | Verify `POSTGRES_*` and `DATABASE_URL` in `.env` match `docker-compose.yml`. |
| **Redis connection failure** | `autosoc_redis` stopped | `docker exec autosoc_redis redis-cli ping` | `docker compose start redis`; check `REDIS_HOST`/`REDIS_PORT` in `.env`. |
| **Kafka connection failure** | `zookeeper` not ready or `9092` blocked | `docker exec autosoc_kafka kafka-topics --bootstrap-server localhost:9092 --list` | `docker compose restart zookeeper kafka` (HTTP `/ingest` still works if Kafka is down). |
| **Qdrant connection failure** | Container down or proxy interfering | `Invoke-RestMethod http://127.0.0.1:6333/collections` | Start `qdrant` container; bypass HTTP proxy for `127.0.0.1`/`localhost`. |
| **Backend startup failure** | Wrong Python env or invalid `.env` | Check Terminal 2 traceback | Run via `.venv\Scripts\python.exe`; verify `AUTH_JWT_SECRET` >= 32 chars and valid `AUTH_BOOTSTRAP_USERS_JSON`. |
| **Frontend startup failure** | Missing `node_modules` or port `3000` busy | Check Terminal 3 `npm run dev` output | Run `npm install` in `frontend/`; verify port `3000` is free. |
| **Authentication failure (`503`/`401`/`429`)** | `AUTH_*` unconfigured, bad password, or 5 failed attempts lockout | Check `.env` `AUTH_JWT_SECRET` & `AUTH_BOOTSTRAP_USERS_JSON` | Generate hash via `python -m app.auth.security`; wait `AUTH_LOCKOUT_SECONDS` (300s) or clear `auth:fail:*` in Redis if locked out. |
| **Invalid or expired tokens (`401`)** | 15-min TTL elapsed, page reloaded, or logged out | Check `/api/v1/auth/me` response | Sign in again via `/login` (frontend Option A clears tokens on reload/expiry). |
| **Event ingestion failure (`422`/`403`)** | Bad `raw_hash`, invalid UTC timestamp, duplicate `ingestion_id`, or `AUTH_ENFORCE_EVENT_ROUTES=true` with `analyst` role | Inspect `422` `errors` array | Use `autosoc_failed_login_demo.py`; if `AUTH_ENFORCE_EVENT_ROUTES=true`, use an `admin`/`service`/`agent` account. |
| **Normalization failure (`failed`)** | Malformed `auth` syslog header or naive timestamp | Inspect `GET /api/v1/events/normalized` (`normalization_errors`) | Ensure `<ISO8601_UTC> <host> sshd[<pid>]: <message>` format. |
| **Detection not generated** | `< 5` failures in `300s`, or identical `raw_payload` flagged `possible_duplicate=true` | Check `evaluated_events` / `skipped_ineligible_events` from `POST /api/v1/detections/evaluate` | Submit `>= 5` unique `auth.failure` events (distinct timestamps/ports) and trigger `POST /api/v1/detections/evaluate`. |
| **TI provider unavailable** | `TI_ENABLED=false`, missing API key, or circuit breaker open | `GET /api/v1/events/threat-intelligence/providers` | Use `TI_ENABLED=true` + `TI_PROVIDERS=autosoc.mock_ti_fixture` for offline demo; check key env vars for live providers. |
| **Embedding generation failure** | `KNOWLEDGE_EMBEDDING_PROVIDER=unconfigured`, Ollama down, or dimension != `384` | `GET /api/v1/knowledge/status` | Set `KNOWLEDGE_EMBEDDING_PROVIDER=fixture` or start Ollama (`all-minilm`, 384d). |
| **Qdrant retrieval returns no results / `503`** | `KNOWLEDGE_RAG_ENABLED=false`, empty collection, or `tenant_id` mismatch | Check `GET /api/v1/knowledge/status` (`points_count`) and user's `tenant_id` | Enable `KNOWLEDGE_RAG_ENABLED=true`, ingest doc for matching `tenant_id`, verify `points_count > 0`. |
| **CORS / frontend API errors** | Frontend origin not in `CORS_ALLOW_ORIGINS` or wrong `NEXT_PUBLIC_API_BASE_URL` | Browser DevTools Network/Console tab | Access UI via `http://localhost:3000` and set `NEXT_PUBLIC_API_BASE_URL=http://localhost:8000` in `frontend/.env.local`. |

---

## Section 12: Cleanup and Reset

1. **Stop Frontend and Backend Safely:** Press `Ctrl + C` in Terminal 3 (`next dev`) and Terminal 2 (`uvicorn`). FastAPI `lifespan` gracefully closes Kafka, Qdrant, Redis, and PostgreSQL pools.
2. **Stop Docker Services While Preserving Demonstration Evidence (Recommended):**
   ```powershell
   docker compose stop
   ```
   *Effect:* Stops containers cleanly while **preserving** all named Docker volumes (`postgres_data`, `redis_data`, `qdrant_data`, `kafka_data`).
3. **Reset Synthetic Demonstration Data Only (Without Deleting Volumes):**
   - **PostgreSQL synthetic demo rows (if explicitly desired):** Inspect counts first, then delete only records matching your synthetic `sensor_id="demo-ssh-sensor-01"` or truncate test tables via `docker exec autosoc_postgres psql -U autosoc -d autosoc_db`. *(Destructive: back up or preserve screenshots/JSON exports before deleting.)*
   - **Qdrant collection reset (optional):** `Invoke-RestMethod -Uri "http://127.0.0.1:6333/collections/autosoc_knowledge_v1" -Method Delete` *(Deletes all vectors in `autosoc_knowledge_v1`.)*
   - **Redis auth lockout / revocation flush (optional):** `docker exec autosoc_redis redis-cli FLUSHDB` *(Clears all cached tokens, rate limits, and dedup keys in Redis DB 0.)*
4. **Full Volume Reset (DESTRUCTIVE — Deletes All Local DB, Vector, Cache, and Kafka Data):**
   ```powershell
   docker compose down -v
   ```
   *Warning:* Permanently deletes all Docker volumes (`postgres_data`, `redis_data`, `qdrant_data`, `kafka_data`, `zookeeper_*`). Only use if you want a completely blank slate.
5. **Restart for Another Demonstration:** Run `docker compose up -d`, wait for healthy status, then start `uvicorn` and `npm run dev` as in Section 4.

---

## Section 13: Final Demonstration Checklist

*(Status reflects evidence observed in this repository inspection session only. Items requiring live Docker/server execution are marked honestly as requiring live verification.)*

| Component | Classification | Notes |
|---|---|---|
| **Infrastructure (`docker-compose.yml`)** | Implemented but requiring live verification | All 5 services defined with healthchecks; not started during this read-only prep. |
| **Backend (`backend/main.py`)** | Implemented but requiring live verification | 44 OpenAPI paths verified in source; requires running `uvicorn` for live demo. |
| **Frontend (`frontend/`)** | Implemented but requiring live verification | 8 live pages + `/login` + 5 placeholder pages verified in source. |
| **Authentication (`/api/v1/auth/*`, `/login`)** | Implemented but requiring live verification | `scrypt` + `HS256` JWT + Redis revocation implemented; `.env` has `AUTH_JWT_SECRET` & `AUTH_BOOTSTRAP_USERS_JSON`, needs live login test with known demo account. |
| **Tenant Isolation (`tenant_id`)** | Implemented but requiring live verification | Enforced on `/api/v1/knowledge/*` & JWT claims; PostgreSQL `users` table (`013`) deferred. |
| **Event Ingestion (`POST /api/v1/events/ingest`)** | Implemented and verified (schema/static) | Verified in-memory against `validate_ingestion_envelope`; requires live DB run. |
| **Normalization (`DeterministicEventNormalizer`)** | Implemented and verified (in-memory) | Simulator payloads verified in-memory to produce `auth.failure` & `auth.logon`. |
| **Detection (`DET-AUTH-001`, `DET-AUTH-002`)** | Implemented and verified (in-memory) | Verified in-memory against `DeterministicDetectionEngine` (`5` failures -> both rules fire). |
| **Evidence (`evidence_event_ids`, `evidence_refs`)** | Implemented but requiring live verification | Verified in `DetectionResponse` schema/service; requires live DB evaluation run. |
| **Threat Intelligence** | Partially implemented | `deterministic_local` & `mock_ti_fixture` enabled in `.env`; live VT/AbuseIPDB need API keys; OTX not implemented; `/iocs` catalog DB (`014+`) gated. |
| **Knowledge Ingestion (`KnowledgeIngestionService`)** | Blocked by configuration or external dependency | `KNOWLEDGE_RAG_ENABLED` & `KNOWLEDGE_EMBEDDING_PROVIDER` unset in `.env` (disabled by default); no HTTP upload endpoint. |
| **Embedding Generation** | Blocked by configuration or external dependency | Requires setting `KNOWLEDGE_EMBEDDING_PROVIDER=fixture` or `local_ollama` + Ollama `all-minilm`. |
| **Qdrant Retrieval (`POST /api/v1/knowledge/retrieve`)** | Blocked by configuration or external dependency | Requires `KNOWLEDGE_RAG_ENABLED=true` + ingested Qdrant chunks + `analyst+` Bearer JWT. |
| **End-to-End Integration** | Implemented but requiring live verification | Full live stack execution awaiting presenter authorization & startup. |
