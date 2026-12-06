# Initial Data Model Concepts

*Note: This is a conceptual schema and will be implemented iteratively via SQLAlchemy.*

## Core Entities

### User & Authentication
- `User`: id, email, hashed_password, role, created_at, updated_at
- `Role`: id, name, permissions

### Security Operations
- `Event`: id, timestamp, source, event_type, raw_data, parsed_data
- `Alert`: id, title, severity, status, source_event_ids, created_at, assigned_to
- `Incident`: id, title, status, severity, created_at, closed_at, resolution_summary

### Threat Intelligence & Context
- `IndicatorOfCompromise` (IoC): id, type (ip, hash, domain), value, confidence, tags
- `MitreTechnique`: id, technique_id, name, description, tactics

### Agent Operations
- `Investigation`: id, incident_id, agent_id, status, findings, created_at
- `AgentActionLog`: id, investigation_id, step, action_taken, reasoning (Explainability focus), result

---

## Phase 3 Threat Intelligence & Knowledge Layer — Frozen Relational Schema Specification (`Proposed Migration 014+`)

> **Governance & Status (`Day 53 Design Freeze / Day 54 Readiness Audit — NOT EXECUTED`):**
> - **Migrations `001`–`012` (`backend/app/db/migrations/`):** Immutable accepted Phase 2 schema (`12` `.sql` files, `12` ORM tables in `backend/app/db/session.py`).
> - **Migration `013`:** Reserved exclusively for unresolved Phase 2 Project-Owner **Decision `#6`** (`users` & `audit_logs`, specified in `backend/app/auth/contracts.py::MIGRATION_013_SPEC`). **Do NOT create or apply Migration `013` here.**
> - **Migration `014+`:** Explicit project-owner approval remains **ABSENT** as of Day 54 (`INT-11: BLOCKED_APPROVAL`). Zero `.sql` files or `Base.metadata` ORM tables have been created or executed. This section freezes the Day 54-audited relational design, lifecycle/trust nullability semantics, and PostgreSQL-vs-Qdrant boundary cleanly.

---

### 1. Relational vs Vector Store Ownership Boundary

| Store | Owned Data | Explicitly Prohibited Data |
|---|---|---|
| **PostgreSQL (`014+` proposed)** | Authoritative relational metadata, TI source registry, ingestion run audit history, deduplicated IOC lifecycle/TTL/verdict catalog, canonical MITRE ATT&CK metadata references, and SQL-to-Qdrant document/chunk reconciliation records (`ti_sources`, `ti_ingestion_runs`, `ioc_records`, `mitre_knowledge_refs`, `knowledge_documents`, `knowledge_document_chunks`). | Dense float embedding vectors (`vector_float[]`), unredacted API keys/tokens, `raw_payload` / `raw_event` telemetry blobs. |
| **Qdrant (`autosoc_knowledge_v1`)** | Dense embedding vectors + allowlisted chunk text & filter metadata (`chunk_id` = deterministic UUID v5, `document_id`, `domain`, `source_id`, `tenant_id`, `source_version`, `mitre_tactics`, `mitre_techniques`, `ioc_refs`, `tags`, `ioc_type`, `verdict`, `is_expired`, `revoked`, `is_untrusted_data`, `content_sha256`, `collection_version`). | Unapproved `raw_payload`/`raw_event`/secret keys, mutable relational workflow state, or unvalidated dimensions. |

---

### 2. Detailed Table Specifications (SQL Types, Constraints, Indexes & Reconciliation Keys)

#### 2.1 `ti_sources` — Threat Intelligence & Knowledge Source Registry
Aligned with [`feed_contracts.py::ThreatIntelSourceMetadata`](file:///c:/Users/ALG/Documents/vs%20code/pro/autosoc/backend/app/threat_intelligence/feed_contracts.py) and [`knowledge_contracts.py::ThreatIntelCatalogSourceSpec`](file:///c:/Users/ALG/Documents/vs%20code/pro/autosoc/backend/app/threat_intelligence/knowledge_contracts.py).

| Column | SQL Type | Constraints / Default | Purpose |
|---|---|---|---|
| `id` | `SERIAL` | `PRIMARY KEY` | Internal surrogate sequence |
| `source_id` | `VARCHAR(64)` | `NOT NULL`, `CONSTRAINT uq_ti_sources_source_id UNIQUE` | Canonical slug (`^[a-z0-9][a-z0-9._:-]{1,63}$`) |
| `name` | `VARCHAR(128)` | `NOT NULL` | Sanitized human-readable source name |
| `source_type` | `VARCHAR(32)` | `NOT NULL`, `CHECK IN ('feed_taxii','feed_json','csv_ioc','mitre_stix','local_curated','manual_analyst')` | Adapter/feed transport classification |
| `source_category` | `VARCHAR(32)` | `NOT NULL`, `CHECK IN ('mitre_attack','ioc_feed','observable_reputation','threat_report_playbook')` | Inventory taxonomy alignment |
| `trust_level` | `VARCHAR(16)` | `NOT NULL DEFAULT 'medium'`, `CHECK IN ('high','medium','low','untrusted')` | Confidence/trust policy tier |
| `base_url_sanitized` | `VARCHAR(512)` | `NULL` | Query/fragment/credential-stripped `http(s)` URI or `NULL` |
| `default_ttl_seconds` | `INTEGER` | `NOT NULL DEFAULT 86400`, `CHECK (default_ttl_seconds >= 60 AND default_ttl_seconds <= 2592000)` | Default indicator lifetime |
| `enabled` | `BOOLEAN` | `NOT NULL DEFAULT FALSE` | Per-source opt-in enablement (disabled by default) |
| `description` | `VARCHAR(512)` | `NULL` | Secret-scrubbed operational notes |
| `schema_version` | `VARCHAR(16)` | `NOT NULL DEFAULT '1.0.0'` | Frozen contract version |
| `collected_at` | `TIMESTAMPTZ` | `NULL` | Latest upstream manifest timestamp |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | Row creation UTC timestamp |
| `updated_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | Row update UTC timestamp |

#### 2.2 `ti_ingestion_runs` — Bounded Ingestion Run Audit History
Aligned with [`feed_contracts.py::ThreatIntelIngestionResult`](file:///c:/Users/ALG/Documents/vs%20code/pro/autosoc/backend/app/threat_intelligence/feed_contracts.py) and [`feed_adapter.py::FeedIngestionReport`](file:///c:/Users/ALG/Documents/vs%20code/pro/autosoc/backend/app/threat_intelligence/feed_adapter.py).

| Column | SQL Type | Constraints / Default | Purpose |
|---|---|---|---|
| `id` | `BIGSERIAL` | `PRIMARY KEY` | Internal surrogate sequence |
| `run_id` | `VARCHAR(64)` | `NOT NULL`, `CONSTRAINT uq_ti_runs_run_id UNIQUE` | Immutable run identifier |
| `source_id` | `VARCHAR(64)` | `NOT NULL`, `CONSTRAINT fk_ti_runs_source_id REFERENCES ti_sources(source_id) ON DELETE RESTRICT` | Source FK (prevents deleting sources with run history) |
| `batch_sha256` | `VARCHAR(71)` | `NOT NULL` | `sha256:<64hex>` or `<64hex>` deterministic batch digest |
| `feed_batch_id` | `VARCHAR(128)` | `NULL` | Upstream or derived batch reference |
| `status` | `VARCHAR(32)` | `NOT NULL`, `CHECK IN ('completed','partial','skipped_disabled','failed')` | Terminal run disposition |
| `failure_category` | `VARCHAR(48)` | `NULL` | Retryable vs terminal classification when failed/quarantined |
| `records_received` | `INTEGER` | `NOT NULL DEFAULT 0`, `CHECK (records_received >= 0)` | Total records read in slice |
| `records_accepted` | `INTEGER` | `NOT NULL DEFAULT 0`, `CHECK (records_accepted >= 0)` | Net new records accepted |
| `records_deduplicated` | `INTEGER` | `NOT NULL DEFAULT 0`, `CHECK (records_deduplicated >= 0)` | Duplicate/merged records |
| `records_rejected` | `INTEGER` | `NOT NULL DEFAULT 0`, `CHECK (records_rejected >= 0)` | Quarantined invalid records |
| `warnings` | `JSONB` | `NOT NULL DEFAULT '[]'::jsonb`, `CHECK (jsonb_typeof(warnings) = 'array')` | Bounded sanitized warnings (`<= 64` items) |
| `started_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | Run start UTC timestamp |
| `finished_at` | `TIMESTAMPTZ` | `NULL` | Run completion UTC timestamp |
| `collected_at` | `TIMESTAMPTZ` | `NOT NULL` | Canonical collection UTC timestamp |

**Indexes:** `idx_ti_runs_source_collected ON ti_ingestion_runs (source_id, collected_at DESC)`, `uq_ti_runs_source_batch_sha UNIQUE (source_id, batch_sha256)` *(optional deduplication guard when batch replay blocking is active)*.

#### 2.3 `ioc_records` — Normalized & Canonical Threat Indicator Catalog
Aligned with [`knowledge_contracts.py::CanonicalIOCRecord`](file:///c:/Users/ALG/Documents/vs%20code/pro/autosoc/backend/app/threat_intelligence/knowledge_contracts.py) and [`feed_contracts.py::IOCRecord`](file:///c:/Users/ALG/Documents/vs%20code/pro/autosoc/backend/app/threat_intelligence/feed_contracts.py).

| Column | SQL Type | Constraints / Default | Purpose |
|---|---|---|---|
| `id` | `BIGSERIAL` | `PRIMARY KEY` | Internal surrogate sequence |
| `ioc_id` | `VARCHAR(64)` | `NOT NULL`, `CONSTRAINT uq_ioc_records_ioc_id UNIQUE` | Deterministic canonical ID (`compute_canonical_ioc_id`) |
| `ioc_type` | `VARCHAR(16)` | `NOT NULL`, `CHECK IN ('ip','domain','url','file_hash','cve','email')` | Canonical normalized IOC type (`hash` mapped to `file_hash`) |
| `normalized_value` | `VARCHAR(2048)` | `NOT NULL` | Canonical validated observable string |
| `hash_algorithm` | `VARCHAR(16)` | `NULL` | `md5` / `sha1` / `sha256` / `cve` / `email` / `NULL` |
| `verdict` | `VARCHAR(16)` | `NOT NULL DEFAULT 'unknown'`, `CHECK IN ('malicious','suspicious','benign','unknown')` | Conservative merged verdict |
| `confidence` | `DOUBLE PRECISION` | `NULL`, `CHECK (confidence IS NULL OR (confidence >= 0.0 AND confidence <= 1.0))` | Must remain `NULL` when `verdict = 'unknown'` (`CHECK (verdict <> 'unknown' OR confidence IS NULL)`) |
| `severity` | `INTEGER` | `NULL`, `CHECK (severity IS NULL OR (severity >= 1 AND severity <= 5))` | Bounded severity `1..5` |
| `source_id` | `VARCHAR(64)` | `NOT NULL`, `CONSTRAINT fk_ioc_source_id REFERENCES ti_sources(source_id) ON DELETE RESTRICT` | Primary owning source FK |
| `ingestion_run_id` | `VARCHAR(64)` | `NULL`, `CONSTRAINT fk_ioc_run_id REFERENCES ti_ingestion_runs(run_id) ON DELETE SET NULL` | Audit link to creating/updating run |
| `feed_uri_sanitized` | `VARCHAR(512)` | `NULL` | Provenance sanitized reference/feed URI |
| `content_sha256` | `CHAR(64)` | `NULL`, `CHECK (content_sha256 IS NULL OR content_sha256 ~ '^[0-9a-f]{64}$')` | Canonical source evidence digest |
| `evidence_hash` | `VARCHAR(71)` | `NOT NULL` | Provenance SHA-256 verification stamp |
| `is_private_or_reserved` | `BOOLEAN` | `BOOLEAN NULL` | RFC 1918/loopback/link-local/reserved IP flag |
| `reserved_guard_applied` | `BOOLEAN` | `NOT NULL DEFAULT FALSE` | Records conservative non-malicious IP downgrade |
| `mitre_techniques` | `JSONB` | `NOT NULL DEFAULT '[]'::jsonb`, `CHECK (jsonb_typeof(mitre_techniques) = 'array')` | Bounded array (`<= 32`) of verified ATT&CK IDs |
| `mitre_tactics` | `JSONB` | `NOT NULL DEFAULT '[]'::jsonb`, `CHECK (jsonb_typeof(mitre_tactics) = 'array')` | Bounded array (`<= 16`) of verified `TA####` IDs |
| `tags` | `JSONB` | `NOT NULL DEFAULT '[]'::jsonb`, `CHECK (jsonb_typeof(tags) = 'array')` | Bounded sanitized tags (`<= 32`) |
| `source_ids` | `JSONB` | `NOT NULL DEFAULT '[]'::jsonb`, `CHECK (jsonb_typeof(source_ids) = 'array')` | Merged contributing `source_id` list |
| `provenance_refs` | `JSONB` | `NOT NULL DEFAULT '[]'::jsonb`, `CHECK (jsonb_typeof(provenance_refs) = 'array')` | Bounded source provenance history (secrets/raw telemetry prohibited) |
| `description` | `VARCHAR(2048)` | `NULL` | Sanitized untrusted description |
| `first_seen` | `TIMESTAMPTZ` | `NOT NULL` | Earliest observation UTC timestamp |
| `last_seen` | `TIMESTAMPTZ` | `NOT NULL`, `CHECK (last_seen >= first_seen)` | Latest observation UTC timestamp |
| `expires_at` | `TIMESTAMPTZ` | `NULL`, `CHECK (expires_at IS NULL OR expires_at >= first_seen)` | TTL expiration UTC timestamp |
| `is_expired` | `BOOLEAN` | `NULL` *(default `NULL`)* | Lifecycle expiry flag (`NULL` = unknown; operational eligibility requires `is_expired IS FALSE`) |
| `revoked` | `BOOLEAN` | `NULL` *(default `NULL`)* | Lifecycle revocation flag distinct from expiry (`NULL` = unknown; operational eligibility requires `revoked IS FALSE`) |
| `is_untrusted_data` | `BOOLEAN` | `NULL` *(default `NULL`)* | Trust classification (`TRUE` = untrusted external source; `NULL` = unknown; trusted operational eligibility requires `is_untrusted_data IS FALSE`) |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | DB insert UTC |
| `updated_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | DB update UTC |

**Constraints & Indexes:**
- `CONSTRAINT uq_ioc_source_type_value UNIQUE (source_id, ioc_type, normalized_value)`
- `idx_ioc_lookup_type_val_exp ON ioc_records (ioc_type, normalized_value, is_expired, revoked, is_untrusted_data, expires_at)`
- `idx_ioc_verdict_severity ON ioc_records (verdict, severity, last_seen DESC)`
- `idx_ioc_mitre_gin ON ioc_records USING GIN (mitre_techniques)`

#### 2.4 `mitre_knowledge_refs` — Canonical MITRE ATT&CK Tactics & Techniques
Aligned with [`mitre/contracts.py`](file:///c:/Users/ALG/Documents/vs%20code/pro/autosoc/backend/app/mitre/contracts.py) and [`feed_contracts.py`](file:///c:/Users/ALG/Documents/vs%20code/pro/autosoc/backend/app/threat_intelligence/feed_contracts.py).

| Column | SQL Type | Constraints / Default | Purpose |
|---|---|---|---|
| `id` | `SERIAL` | `PRIMARY KEY` | Internal surrogate sequence |
| `ref_id` | `VARCHAR(96)` | `NOT NULL`, `CONSTRAINT uq_mitre_refs_ref_id UNIQUE` | Canonical deterministic ref key |
| `ref_type` | `VARCHAR(16)` | `NOT NULL`, `CHECK IN ('tactic','technique')` | ATT&CK entity kind |
| `mitre_id` | `VARCHAR(16)` | `NOT NULL`, `CHECK (mitre_id ~ '^(TA\d{4}|T\d{4}(\.\d{3})?)$')` | Verified ATT&CK identifier (`REQ-OUTPUT-004`) |
| `parent_technique_id` | `VARCHAR(16)` | `NULL` | Parent `T####` for techniques/sub-techniques |
| `is_subtechnique` | `BOOLEAN` | `NOT NULL DEFAULT FALSE` | `T####.###` indicator |
| `name` | `VARCHAR(256)` | `NOT NULL` | Sanitized ATT&CK name |
| `shortname` | `VARCHAR(64)` | `NULL` | Tactic slug (`execution`, `persistence`, etc.) |
| `tactic_ids` | `JSONB` | `NOT NULL DEFAULT '[]'::jsonb`, `CHECK (jsonb_typeof(tactic_ids) = 'array')` | Bounded array (`<= 16`) of `TA####` IDs |
| `platforms` | `JSONB` | `NOT NULL DEFAULT '[]'::jsonb`, `CHECK (jsonb_typeof(platforms) = 'array')` | Bounded array (`<= 32`) of sanitized platforms |
| `data_sources` | `JSONB` | `NOT NULL DEFAULT '[]'::jsonb`, `CHECK (jsonb_typeof(data_sources) = 'array')` | Bounded array (`<= 32`) of data sources |
| `external_reference` | `VARCHAR(512)` | `NULL` | Validated `http(s)` ATT&CK URL |
| `source_id` | `VARCHAR(64)` | `NOT NULL`, `CONSTRAINT fk_mitre_source_id REFERENCES ti_sources(source_id) ON DELETE RESTRICT` | Source provenance FK |
| `ingestion_run_id` | `VARCHAR(64)` | `NULL`, `CONSTRAINT fk_mitre_run_id REFERENCES ti_ingestion_runs(run_id) ON DELETE SET NULL` | Audit link to creating/updating ingestion run |
| `source_version` | `VARCHAR(32)` | `NOT NULL DEFAULT '16.1'` | ATT&CK release version (`v16.1`, etc.) |
| `deprecated` | `BOOLEAN` | `NULL` *(default `NULL`)* | ATT&CK deprecation flag (`NULL` = unknown) |
| `revoked` | `BOOLEAN` | `NULL` *(default `NULL`)* | ATT&CK revocation lifecycle flag (`NULL` = unknown; operational use requires `IS FALSE`) |
| `is_untrusted_data` | `BOOLEAN` | `NULL` *(default `NULL`)* | Explicit trust classification (`NULL` = unknown; curated ATT&CK = `FALSE`, untrusted STIX import = `TRUE`; operational use requires `IS FALSE`) |
| `description` | `VARCHAR(4096)` | `NULL` | Sanitized untrusted description |
| `content_sha256` | `CHAR(64)` | `NOT NULL`, `CHECK (content_sha256 ~ '^[0-9a-f]{64}$')` | Canonical record digest |
| `ingested_at` | `TIMESTAMPTZ` | `NOT NULL` | Version ingestion UTC timestamp |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | DB insert UTC |
| `updated_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | DB update UTC |

**Constraints & Indexes:**
- `CONSTRAINT uq_mitre_type_id_version UNIQUE (ref_type, mitre_id, source_version)`
- `idx_mitre_active_lookup ON mitre_knowledge_refs (ref_type, mitre_id, revoked, deprecated)`
- `idx_mitre_tactics_gin ON mitre_knowledge_refs USING GIN (tactic_ids)`

#### 2.5 `knowledge_documents` — Knowledge Corpus & Qdrant Collection Parent Anchor
Aligned with [`knowledge/contracts.py::KnowledgeDocumentInput`](file:///c:/Users/ALG/Documents/vs%20code/pro/autosoc/backend/app/knowledge/contracts.py).

| Column | SQL Type | Constraints / Default | Purpose |
|---|---|---|---|
| `id` | `BIGSERIAL` | `PRIMARY KEY` | Internal surrogate sequence |
| `document_id` | `VARCHAR(36)` | `NOT NULL`, `CONSTRAINT uq_kdoc_document_id UNIQUE` | Deterministic UUID v5 (`compute_deterministic_document_id`) & **Qdrant payload `document_id` key** |
| `tenant_id` | `VARCHAR(64)` | `NOT NULL DEFAULT 'default'` | Multi-tenant isolation anchor |
| `source_id` | `VARCHAR(64)` | `NOT NULL`, `CONSTRAINT fk_kdoc_source_id REFERENCES ti_sources(source_id) ON DELETE RESTRICT` | Source registry FK |
| `ingestion_run_id` | `VARCHAR(64)` | `NULL`, `CONSTRAINT fk_kdoc_run_id REFERENCES ti_ingestion_runs(run_id) ON DELETE SET NULL` | Audit link to creating/updating ingestion run |
| `external_id` | `VARCHAR(128)` | `NULL` | Canonical external ID (e.g. `T1059.001` for MITRE docs) |
| `title` | `VARCHAR(256)` | `NOT NULL` | Sanitized document title |
| `domain` | `VARCHAR(32)` | `NOT NULL`, `CHECK IN ('threat_playbook','mitre_attack','ioc_context','incident_postmortem','detection_guidance','vendor_advisory')` | `KnowledgeDomainEnum` |
| `source_uri` | `VARCHAR(512)` | `NULL` | Validated `http(s)` or `curated://` URI |
| `source_version` | `VARCHAR(32)` | `NULL` | Upstream corpus/playbook version |
| `content_sha256` | `CHAR(64)` | `NOT NULL`, `CHECK (content_sha256 ~ '^[0-9a-f]{64}$')` | SHA-256 of normalized document body (dedup key) |
| `total_chunks` | `INTEGER` | `NOT NULL`, `CHECK (total_chunks >= 1 AND total_chunks <= 512)` | Exact chunk count matching child rows |
| `collection_name` | `VARCHAR(63)` | `NOT NULL`, `CHECK (collection_name ~ '^[a-z][a-z0-9_]{2,62}$')` | Target Qdrant collection (`autosoc_knowledge_v1`) |
| `collection_version` | `VARCHAR(32)` | `NOT NULL DEFAULT '1.0.0'` | Schema/collection version stamp |
| `is_expired` | `BOOLEAN` | `NULL` *(default `NULL`)* | Synchronized expiry lifecycle state (`NULL` = unknown; operational eligibility requires `is_expired IS FALSE`) |
| `revoked` | `BOOLEAN` | `NULL` *(default `NULL`)* | Synchronized revocation lifecycle state (`NULL` = unknown; operational eligibility requires `revoked IS FALSE`) |
| `is_untrusted_data` | `BOOLEAN` | `NULL` *(default `NULL`)* | Explicit trust classification (`NULL` = unknown; operational eligibility requires `is_untrusted_data IS FALSE`) |
| `collected_at` | `TIMESTAMPTZ` | `NOT NULL` | Provenance collection timestamp |
| `ingested_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | Ingestion completion UTC |

**Constraints & Indexes:**
- `CONSTRAINT uq_kdoc_tenant_source_sha UNIQUE (tenant_id, source_id, content_sha256)`
- `idx_kdoc_domain_active ON knowledge_documents (tenant_id, domain, is_expired, revoked, is_untrusted_data)`
- `idx_kdoc_external_id ON knowledge_documents (source_id, external_id)`

#### 2.6 `knowledge_document_chunks` — PostgreSQL-to-Qdrant Chunk Reconciliation Table
Aligned 1:1 with [`knowledge/contracts.py::KnowledgeChunk`](file:///c:/Users/ALG/Documents/vs%20code/pro/autosoc/backend/app/knowledge/contracts.py).

| Column | SQL Type | Constraints / Default | Purpose |
|---|---|---|---|
| `id` | `BIGSERIAL` | `PRIMARY KEY` | Internal surrogate sequence |
| `chunk_id` | `VARCHAR(36)` | `NOT NULL`, `CONSTRAINT uq_kchunk_chunk_id UNIQUE` | Deterministic UUID v5 (`compute_deterministic_chunk_id`) & **exact Qdrant point `id`** |
| `document_id` | `VARCHAR(36)` | `NOT NULL`, `CONSTRAINT fk_kchunk_document_id REFERENCES knowledge_documents(document_id) ON DELETE RESTRICT` | Parent document FK (prevents deleting doc with indexed chunks) |
| `chunk_index` | `INTEGER` | `NOT NULL`, `CHECK (chunk_index >= 0)` | 0-based position in parent document |
| `char_start` | `INTEGER` | `NOT NULL`, `CHECK (char_start >= 0)` | Exact normalized text start offset |
| `char_end` | `INTEGER` | `NOT NULL`, `CHECK (char_end > char_start)` | Exact normalized text end offset |
| `chunk_sha256` | `CHAR(64)` | `NOT NULL`, `CHECK (chunk_sha256 ~ '^[0-9a-f]{64}$')` | SHA-256 of chunk slice text |
| `qdrant_collection` | `VARCHAR(63)` | `NOT NULL` | Verified Qdrant collection holding this point |
| `collection_version` | `VARCHAR(32)` | `NOT NULL DEFAULT '1.0.0'` | Collection version parity tag |
| `embedding_provider` | `VARCHAR(32)` | `NOT NULL` | Verified adapter `provider_id` (`local_ollama` / `fixture`) |
| `embedding_model` | `VARCHAR(128)` | `NOT NULL` | Exact embedding model identifier |
| `vector_size` | `INTEGER` | `NOT NULL`, `CHECK (vector_size >= 1 AND vector_size <= 4096)` | Verified vector dimension stored in Qdrant |
| `qdrant_sync_status` | `VARCHAR(24)` | `NOT NULL DEFAULT 'pending'`, `CHECK (qdrant_sync_status IN ('pending','upserted','failed','deleted'))` | Cross-store reconciliation state |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | Chunk registration UTC |
| `updated_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | Last Qdrant sync UTC |

**Constraints & Indexes:**
- `CONSTRAINT uq_kchunk_doc_idx UNIQUE (document_id, chunk_index)`
- `idx_kchunk_collection_sync ON knowledge_document_chunks (qdrant_collection, qdrant_sync_status, vector_size)`

> **Chunk Reconciliation & Nullability Note:** `knowledge_document_chunks` intentionally does **not** store dense float embedding vectors (`vector_float[]`) or duplicate raw chunk text. Lifecycle (`is_expired`, `revoked`) and trust (`is_untrusted_data`) states remain nullable (`Optional[bool]`, `None` = unknown) in Qdrant payload metadata and are reconciled against parent `knowledge_documents` rows.

---

### 3. Upgrade Idempotency, Retention Constraints & Reverse-Order Rollback DDL (`Design Only`)

- **Idempotency & Upgrade Behavior (`012 -> [013 if approved] -> 014+`):**
  - Forward SQL uses `CREATE TABLE IF NOT EXISTS`, `CREATE INDEX IF NOT EXISTS`, and `DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_constraint ...) THEN ... END IF; END $$;` guards matching Migrations `008`–`012`.
  - Clean-start databases and upgraded Phase 2 databases produce identical table, constraint, and index schemas without modifying `001`–`012` (`raw_event_envelopes`, `normalized_events`, `event_enrichments`, `detections`, `detection_results`, `alerts`, `incidents`).
- **Retention & Deletion Safety (`ON DELETE RESTRICT`):**
  - `ti_ingestion_runs.source_id`, `ioc_records.source_id`, `mitre_knowledge_refs.source_id`, `knowledge_documents.source_id`, and `knowledge_document_chunks.document_id` enforce `ON DELETE RESTRICT` so provenance and indexed Qdrant chunks cannot be silently orphaned.
  - Expired IOCs transition (`expires_at <= NOW()` → `is_expired = TRUE`) via filtering/status updates rather than destructive row deletion, preserving incident/alert forensic traceability.
  - Knowledge removal workflows must mark/delete Qdrant points (`qdrant_sync_status = 'deleted'`) and purge `knowledge_document_chunks` *before* deleting parent `knowledge_documents`.
- **Reverse-Order Rollback DDL (`DROP` Sequence for Proposed `014+`):**
  ```sql
  -- Rollback for proposed Migration 014+ ONLY (leaves 001..012 and reserved 013 untouched)
  DROP TABLE IF EXISTS knowledge_document_chunks;
  DROP TABLE IF EXISTS knowledge_documents;
  DROP TABLE IF EXISTS mitre_knowledge_refs;
  DROP TABLE IF EXISTS ioc_records;
  DROP TABLE IF EXISTS ti_ingestion_runs;
  DROP TABLE IF EXISTS ti_sources;
  ```

---

### 4. Day 54 Migration-Readiness Assessment (Approval-Gated — 9-Point Review)

> **Approval Dependency:** `Migration 013` is reserved for Phase 2 Decision `#6` (`users`, `audit_logs`), and **explicit Project-Owner approval for Migration `014+` is ABSENT**. Consequently, `TI_PERSISTENCE_ENABLED` remains `false`, zero `.sql` DDL files exist for `013`/`014+`, and `backend/app/db/session.py::Base.metadata.tables` remains frozen at the `12` Phase 2 tables.

1. **Required Tables & Relationships:**
   - `ti_sources` (parent registry) → referenced by `ti_ingestion_runs`, `ioc_records`, `mitre_knowledge_refs`, and `knowledge_documents`.
   - `ti_ingestion_runs` (batch execution log) → referenced via nullable `ingestion_run_id` from `ioc_records`, `mitre_knowledge_refs`, and `knowledge_documents`.
   - `knowledge_documents` (corpus parent) → referenced by `knowledge_document_chunks` (SQL-to-Qdrant point reconciliation table).
2. **Primary & Foreign Keys:**
   - Surrogate `SERIAL` / `BIGSERIAL` `id` PKs paired with stable canonical `UNIQUE` business identifiers (`source_id`, `run_id`, `ioc_id`, `ref_id`, `document_id`, `chunk_id`).
   - Owning source FKs (`fk_ti_runs_source_id`, `fk_ioc_source_id`, `fk_mitre_source_id`, `fk_kdoc_source_id`) and parent document FK (`fk_kchunk_document_id`) enforce `ON DELETE RESTRICT`.
   - Audit run FKs (`fk_ioc_run_id`, `fk_mitre_run_id`, `fk_kdoc_run_id`) enforce `ON DELETE SET NULL` so run pruning never invalidates cataloged records, while provenance `source_id` stays intact.
3. **Unique Constraints (Duplicate Prevention):**
   - `uq_ti_sources_source_id (source_id)`, `uq_ti_runs_run_id (run_id)`, `uq_ti_runs_source_batch_sha (source_id, batch_sha256)`, `uq_ioc_records_ioc_id (ioc_id)`, `uq_ioc_source_type_value (source_id, ioc_type, normalized_value)`, `uq_mitre_refs_ref_id (ref_id)`, `uq_mitre_type_id_version (ref_type, mitre_id, source_version)`, `uq_kdoc_document_id (document_id)`, `uq_kdoc_tenant_source_sha (tenant_id, source_id, content_sha256)`, `uq_kchunk_chunk_id (chunk_id)`, `uq_kchunk_doc_idx (document_id, chunk_index)`.
4. **Indexes:**
   - Lookup/filter indexes cover `(source_id, collected_at DESC)`, `(ioc_type, normalized_value, is_expired, revoked, is_untrusted_data, expires_at)`, `(verdict, severity, last_seen DESC)`, `(ref_type, mitre_id, revoked, deprecated)`, `(tenant_id, domain, is_expired, revoked, is_untrusted_data)`, `(source_id, external_id)`, `(qdrant_collection, qdrant_sync_status, vector_size)`, plus GIN indexes on JSONB `mitre_techniques` and `tactic_ids`.
5. **Nullability & Conservative Tri-State Semantics:**
   - `is_expired` (lifecycle expiry), `revoked` (lifecycle revocation), and `is_untrusted_data` (trust classification) are `BOOLEAN NULL` with default `NULL` across `ioc_records`, `mitre_knowledge_refs`, and `knowledge_documents`.
   - Unknown/missing (`NULL`) metadata **never** coerces silently to `FALSE` (eligible/trusted). Operational queries and runtime eligibility checks require explicit `is_expired IS FALSE AND revoked IS FALSE AND is_untrusted_data IS FALSE`.
   - `ioc_records.confidence` must remain `NULL` whenever `verdict = 'unknown'`.
6. **Retention & Deletion Behavior:**
   - `ON DELETE RESTRICT` prevents cascading destruction of referenced sources or indexed knowledge documents; expired indicators transition via `is_expired = TRUE` for forensic traceability alongside Phase 2 incidents/alerts.
   - Knowledge deletion must mark/remove Qdrant vectors (`qdrant_sync_status = 'deleted'`) and purge `knowledge_document_chunks` prior to deleting parent `knowledge_documents`.
7. **Provenance, Lifecycle & Trust Fields:**
   - Preserves `source_id`, `ingestion_run_id`, sanitized `feed_uri_sanitized` / `source_uri` / `external_reference`, `content_sha256` / `evidence_hash` / `chunk_sha256`, UTC `collected_at` / `first_seen` / `last_seen` / `expires_at`, and strictly separated `is_expired`, `revoked`, `is_untrusted_data`.
8. **Compatibility with Existing Phase 2 Data:**
   - Strictly additive; zero FK coupling or alterations to Phase 2 tables (`raw_event_envelopes`, `normalized_events`, `event_enrichments`, `detections`, `detection_results`, `alerts`, `incidents`, etc.), leaving Migrations `001`–`012` immutable and slot `013` untouched.
9. **Rollback Considerations:**
   - Reverse-order `DROP TABLE IF EXISTS` script cleans up only the 6 Phase 3 tables cleanly, with Qdrant collection cleanup executed separately (`knowledge_documents` / `knowledge_document_chunks` deleted in coordination with Qdrant points so Phase 2 operational tables remain wholly unaffected).
