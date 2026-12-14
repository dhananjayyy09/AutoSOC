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

## Phase 3 Threat Intelligence & Knowledge Layer — Frozen Relational Schema Specification (`Proposed Migration 015+`)

> **Governance & Status (`Updated Post-Day 77 PO Sign-Off`):**
> - **Migrations `001`–`012` (`backend/app/db/migrations/`):** Immutable accepted Phase 2 schema (`12` `.sql` files, `12` ORM tables in `backend/app/db/session.py`).
> - **Migration `013`:** Reserved exclusively for unresolved Phase 2 Project-Owner **Decision `#6`** (`users` & `audit_logs`, specified in `backend/app/auth/contracts.py::MIGRATION_013_SPEC`). **Not created or executed.**
> - **Migration `014` (`014_add_sch71_01_native_tenant_id_columns.sql`):** Project-Owner **APPROVED & IMPLEMENTED** for `SCH-71-01` native `tenant_id` column enforcement across the `12` existing pipeline tables (keeping `Base.metadata.tables` count at `12`).
> - **Migration `015+` (`ti_sources`, `ti_ingestion_runs`, `ioc_records`, `mitre_knowledge_refs`, `knowledge_documents`, `knowledge_document_chunks`):** Remains blocked (`TI_PERSISTENCE_ENABLED=False`, `INT-11: BLOCKED_APPROVAL`) pending dedicated Project-Owner approval for relational TI/Knowledge storage.

---

### 1. Relational vs Vector Store Ownership Boundary

| Store | Owned Data | Explicitly Prohibited Data |
|---|---|---|
| **PostgreSQL (`015+` proposed)** | Authoritative relational metadata, TI source registry, ingestion run audit history, deduplicated IOC lifecycle/TTL/verdict catalog, canonical MITRE ATT&CK metadata references, and SQL-to-Qdrant document/chunk reconciliation records (`ti_sources`, `ti_ingestion_runs`, `ioc_records`, `mitre_knowledge_refs`, `knowledge_documents`, `knowledge_document_chunks`). | Dense float embedding vectors (`vector_float[]`), unredacted API keys/tokens, `raw_payload` / `raw_event` telemetry blobs. |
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

> **Approval Dependency:** `Migration 013` remains reserved for Phase 2 Decision `#6` (`users`, `audit_logs`), `Migration 014` (`014_add_sch71_01_native_tenant_id_columns.sql`) implements PO-approved `SCH-71-01` across the `12` pipeline tables, and **explicit Project-Owner approval for TI/Knowledge relational DDL (`Migration 015+`) remains ABSENT**. Consequently, `TI_PERSISTENCE_ENABLED` stays `false` and `backend/app/db/session.py::Base.metadata.tables` remains at the `12` pipeline tables.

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

---

## `SCH-71-01` — Native SQL `tenant_id` Column Enforcement (`Approved & Implemented in Migration 014`)

> **Governance & Approval Status (`Post-Day 77 Approved Execution`):**
> - **Status:** **APPROVED & IMPLEMENTED (`Migration 014`).** Implemented in [`014_add_sch71_01_native_tenant_id_columns.sql`](file:///c:/Users/ALG/Documents/vs%20code/pro/autosoc/backend/app/db/migrations/014_add_sch71_01_native_tenant_id_columns.sql), [`backend/app/db/session.py`](file:///c:/Users/ALG/Documents/vs%20code/pro/autosoc/backend/app/db/session.py), SQLAlchemy ORM models (`events`, `detection`, `alerts`, `incidents`), [`backend/app/core/tenant.py`](file:///c:/Users/ALG/Documents/vs%20code/pro/autosoc/backend/app/core/tenant.py), and repositories/stats endpoints.
> - **Migration Slot Ordering:** Migrations `001`–`012` remain immutable. Slot `013` remains reserved for Phase 2 Project-Owner **Decision `#6`** (`users` & `audit_logs`). Migration `014` executes `SCH-71-01` across all `12` pipeline tables, leaving `015+` for deferred Phase 3 TI/Knowledge DDL (`TI_PERSISTENCE_ENABLED=False`).
> - **Implemented Stages:** Stage 1 (nullable `tenant_id VARCHAR(64)` + syntax `CHECK` + composite B-tree/partial indexes + dual-write in services/repositories), Stage 2 (unanimous fail-closed bottom-up backfill + tenant-scoped dedup unique indexes `uq_alerts_tenant_dedup_hash` and `uq_detections_tenant_dedup_key`), and Stage 3 (indexed SQL `tenant_id` read cutover via `build_column_tenant_filter` across repositories and `/api/v1/stats/pipeline`). JSONB metadata dual-write parity remains intact for transitional audits. Stage 4 (`NOT NULL` tightening) stays deferred pending retention/backfill policy on historical unattributed rows.

### 1. Candidate Columns, SQL Types, Nullability & Syntax Constraints

Every table receives an idempotent nullable column aligned strictly with [`tenant.py::_TENANT_ID_RE`](file:///c:/Users/ALG/Documents/vs%20code/pro/autosoc/backend/app/core/tenant.py#L29) and runtime consecutive-dot rejection:

```sql
tenant_id VARCHAR(64) NULL
CHECK (
  tenant_id IS NULL
  OR (
    tenant_id ~ '^[a-z0-9][a-z0-9._:-]{1,63}$'
    AND tenant_id NOT LIKE '%..%'
  )
)
```

- **Why initially `NULL` rather than `NOT NULL`:** Historical Phase 2 telemetry ingested prior to Day 73 (as well as global/unattributed fixtures or unmapped sensors) carries no server-verified tenant claim. Making `tenant_id` `NOT NULL` at initial DDL time would either block migration on legacy rows or force fabrication of a synthetic tenant (violating fail-closed attribution invariants). Optional `NOT NULL` promotion is deferred to Stage 4 pending a separate retention/backfill decision.

| Target Table | Migration Origin | Column & Nullability | Primary Attribution Source (Server-Trusted Only) |
|---|---|---|---|
| `raw_event_envelopes` | `001` | `tenant_id VARCHAR(64) NULL` | Authenticated ingest principal `tenant_id`, or `KAFKA_SENSOR_TENANT_MAP_JSON[sensor_id]` for Kafka runtime ingestion (never HTTP `X-Tenant-Id` or body claims) |
| `normalized_events` | `002`/`008` | `tenant_id VARCHAR(64) NULL` | Inherited strictly from owning `raw_event_envelopes.tenant_id` (`metadata->>'tenant_id'` on transition) |
| `event_enrichments` | `004` | `tenant_id VARCHAR(64) NULL` | Inherited strictly from `normalized_events.tenant_id` (`provenance->>'tenant_id'` fallback during transition) |
| `detections` | `005`/`006`/`007` | `tenant_id VARCHAR(64) NULL` | Uniform validated `tenant_id` shared across all `evidence_event_ids` in `normalized_events` (`NULL` if all unattributed; mixed-tenant sets remain rejected) |
| `detection_lifecycle_history` | `006`/`007` | `tenant_id VARCHAR(64) NULL` | Denormalized from parent `detections.tenant_id` for direct tenant-scoped audit filtering |
| `detection_results` | `009` | `tenant_id VARCHAR(64) NULL` | Inherited strictly from linked `normalized_events.tenant_id` (`source_event_ref` / `explanation_data` / `rule_metadata` JSONB parity) |
| `alerts` | `010` | `tenant_id VARCHAR(64) NULL` | Inherited from `detection_results.tenant_id` (`alert_metadata->>'tenant_id'` parity) |
| `alert_detection_links` | `010` | `tenant_id VARCHAR(64) NULL` | Must match both parent `alerts.tenant_id` and `detection_results.tenant_id` |
| `alert_lifecycle_history` | `010` | `tenant_id VARCHAR(64) NULL` | Denormalized from parent `alerts.tenant_id` |
| `incidents` | `011` | `tenant_id VARCHAR(64) NULL` | Derived unanimously from constituent `incident_alerts -> alerts.tenant_id` (plus `grouping_key` tenant prefix validation) |
| `incident_alerts` | `011` | `tenant_id VARCHAR(64) NULL` | Must match both parent `incidents.tenant_id` and child `alerts.tenant_id` |
| `incident_lifecycle_history` | `011` | `tenant_id VARCHAR(64) NULL` | Denormalized from parent `incidents.tenant_id` |

### 2. Authoritative Backfill Strategy (Existing Records)

Backfill executes strictly bottom-up in dependency order inside bounded transactional batches without inventing synthetic tenants (`'default'` is NEVER injected automatically unless actually stored as an explicit server-stamped value):

1. **`normalized_events`:** `UPDATE normalized_events SET tenant_id = metadata->>'tenant_id' WHERE tenant_id IS NULL AND metadata ? 'tenant_id' AND metadata->>'tenant_id' ~ '^[a-z0-9][a-z0-9._:-]{1,63}$' AND metadata->>'tenant_id' NOT LIKE '%..%';`
2. **`raw_event_envelopes`:** Derive from `normalized_events.tenant_id` joined via `ingestion_id` (only when `COUNT(DISTINCT ne.tenant_id) = 1 AND COUNT(*) FILTER (WHERE ne.tenant_id IS NULL) = 0`); leave pre-Day-73 unattributed envelopes as `NULL`.
3. **`event_enrichments`:** `COALESCE(provenance->>'tenant_id', ne.tenant_id)` joined via `normalized_event_row_id = ne.id` (rejecting mismatched non-null values if provenance differs from `ne.tenant_id`).
4. **`detections`:** Inspect all `ne.tenant_id` values across JSONB `evidence_event_ids`: populate ONLY when `COUNT(DISTINCT ne.tenant_id) = 1 AND COUNT(*) FILTER (WHERE ne.tenant_id IS NULL) = 0`; log, halt, and quarantine any mixed-tenant or mixed null/non-null anomaly before read cutover; propagate `detections.tenant_id` into `detection_lifecycle_history`.
5. **`detection_results`:** Join `normalized_events ne ON dr.normalized_event_row_id = ne.id` (cross-checked against `source_event_ref->>'tenant_id'`, `explanation_data->>'tenant_id'`, and `rule_metadata->>'tenant_id'`).
6. **`alerts`, `alert_detection_links`, `alert_lifecycle_history`:** `COALESCE(alert_metadata->>'tenant_id', dr.tenant_id)` via `latest_detection_result_id` / `alert_detection_links`; verify zero distinct-tenant disagreement across linked detection results before stamping; propagate `alerts.tenant_id` to link/history tables.
7. **`incidents`, `incident_alerts`, `incident_lifecycle_history`:** Aggregate distinct `a.tenant_id` via `incident_alerts -> alerts`; stamp ONLY when 100% unanimous non-null tenant exists across all constituent alerts (`COUNT(DISTINCT a.tenant_id) = 1 AND COUNT(*) FILTER (WHERE a.tenant_id IS NULL) = 0`); halt and quarantine anomalies whenever `COUNT(DISTINCT a.tenant_id) > 1` or mixed null/non-null rows exist; propagate `incidents.tenant_id` to `incident_alerts` and `incident_lifecycle_history`.

### 3. Indexes, Query Patterns & Unique-Constraint Changes

Replaces full-table scans over JSONB extraction (`metadata->>'tenant_id'`) with selective composite B-tree and partial indexes matching existing descending `ORDER BY ..., id` pagination and window queries:

- **Lookup & Timeline Indexes (Candidate DDL Preview — Not Executed):**
  - `raw_event_envelopes`: `(tenant_id, raw_hash)`, `(tenant_id, received_at DESC, id DESC)`
  - `normalized_events`: `(tenant_id, created_at DESC, id DESC)`, `(tenant_id, event_timestamp DESC, id DESC)`, `(tenant_id, source_type, event_timestamp)`
  - `event_enrichments`: `(tenant_id, created_at DESC, id DESC)`
  - `detections`: `(tenant_id, created_at DESC, id DESC)`, `(tenant_id, rule_id, status)`
  - `detection_results`: `(tenant_id, created_at DESC, id DESC)`, `(tenant_id, detector_id, detector_type)`
  - `alerts`: `(tenant_id, status, severity, created_at DESC, id DESC)`, `(tenant_id, LOWER(host))`, `(tenant_id, last_seen DESC, id DESC)`
  - `incidents`: `(tenant_id, status, severity, last_seen DESC, id DESC)`, partial active-cluster replacement `idx_incidents_tenant_active_cluster ON incidents (tenant_id, LOWER(primary_host), rule_family, last_seen) WHERE status IN ('new', 'investigating')`
  - Relationship & history tables (`detection_lifecycle_history`, `alert_detection_links`, `alert_lifecycle_history`, `incident_alerts`, `incident_lifecycle_history`): composite `(tenant_id, <parent_uuid>, ...)` indexes
- **Unique Constraints & Tenant-Scoped Deduplication:**
  - `alerts`: Replace single-column `uq_alerts_dedup_hash UNIQUE (dedup_hash)` (Migration `010`) with canonical tenant-scoped unique index `uq_alerts_tenant_dedup_hash ON alerts (COALESCE(tenant_id, '__unattributed__'), dedup_hash)` so cross-tenant alerts never collide even if un-salted hashes occur, while still preventing duplicates within any tenant or unattributed scope.
  - `detections`: Replace `uq_detections_dedup_key UNIQUE (dedup_key)` (Migration `005`) with `uq_detections_tenant_dedup_key ON detections (COALESCE(tenant_id, '__unattributed__'), dedup_key)` while keeping runtime `tenant:<id>:` dedup key scoping intact.
  - `detection_results`: Retain `uq_detection_results_event_detector (source_event_id, detector_type, detector_id, detector_version)` because `source_event_id` uniquely belongs to one `NormalizedEvent` (and therefore at most one tenant).
  - `alert_detection_links` / `incident_alerts`: Retain `UNIQUE (detection_result_id)` and `UNIQUE (alert_id)` (1:1 cardinality preserved).

### 4. Foreign-Key & Cross-Table Tenant Integrity

- **Preserved Deletion Semantics:** All existing `ON DELETE RESTRICT` foreign keys across `001`–`011` remain unchanged.
- **Same-Tenant Edge Guard:** Upon full SQL cutover (Stage 3), service writes and optional PostgreSQL trigger/check guards validate `child.tenant_id IS NOT DISTINCT FROM parent.tenant_id` across:
  - `normalized_events -> raw_event_envelopes`
  - `event_enrichments -> normalized_events`
  - `detection_results -> normalized_events`
  - `alert_detection_links -> (alerts, detection_results, normalized_events)`
  - `incident_alerts -> (incidents, alerts)`
  - Lifecycle history tables -> parent entity (`detections`, `alerts`, `incidents`)

### 5. Phased Deployment, Verification & Rollback Plan

1. **Stage 1 — Additive Schema + Dual-Write (Zero Downtime):** Add nullable `tenant_id` columns, regex `CHECK` constraints, and composite indexes idempotently (`ADD COLUMN IF NOT EXISTS` / `CREATE INDEX CONCURRENTLY` or migration-window lock); update ORM models and repositories to dual-write SQL `tenant_id` *and* existing metadata keys.
2. **Stage 2 — Idempotent Backfill & Consistency Audit:** Execute bottom-up backfill SQL, verify `0` cross-tenant link mismatches via read-only `JOIN` audit, and switch `detections.dedup_key` / `alerts.dedup_hash` uniqueness to `(COALESCE(tenant_id, '__unattributed__'), ...)`.
3. **Stage 3 — Read Cutover:** Update [`backend/app/core/tenant.py`](file:///c:/Users/ALG/Documents/vs%20code/pro/autosoc/backend/app/core/tenant.py) and repositories (`events`, `detection`, `alerts`, `incidents`, `stats`) to filter indexed SQL `tenant_id` columns directly rather than JSONB `->>` operators; retain `test_day71_74_*` cross-tenant tests + add migration upgrade tests against live PostgreSQL.
4. **Stage 4 — Optional Legacy Retention Lock (Separate Decision):** Evaluate `NOT NULL` tightening only after Project Owner approves archival or synthetic assignment policy for `tenant_id IS NULL` Phase 2 rows **and** reviews runtime Kafka strict-sensor policy (`KAFKA_REQUIRE_TRUSTED_SENSOR_TENANT=True` alongside `KAFKA_SENSOR_TENANT_MAP_JSON`) so new unmapped Kafka telemetry cannot re-introduce `NULL` rows.
- **Rollback Procedure (`Stage 1/2` Reverse-Order DDL Preview — Not Executed):**
  - Drop added `(tenant_id, ...)` indexes and `ck_*_tenant_id_format` constraints, restore original unique indexes only if pre-check confirms zero conflicting cross-tenant rows exist on legacy un-prefixed `dedup_hash`/`dedup_key` (`SELECT COUNT(*) ... HAVING COUNT(*) > 1` safety gate!), and run `ALTER TABLE ... DROP COLUMN IF EXISTS tenant_id` in reverse dependency order (`incident_lifecycle_history`, `incident_alerts`, `incidents`, `alert_lifecycle_history`, `alert_detection_links`, `alerts`, `detection_results`, `detection_lifecycle_history`, `detections`, `event_enrichments`, `normalized_events`, `raw_event_envelopes`).

### 6. Unattributed Historical Record Risks

1. **Visibility Isolation Risk:** Pre-Day-73 records with `tenant_id IS NULL` are intentionally invisible to named-tenant `ANALYST`/`READ_ONLY` callers (`TenantScopeKind.TENANT`) and visible only to authorized `ADMIN`/`SERVICE` `GLOBAL` or `UNATTRIBUTED` audit scopes. Do not auto-assign unattributed rows to a specific tenant without verified audit provenance.
2. **Mixed-Tenant Historical Clusters:** Legacy detections or incidents seeded before Day 73 on shared hostnames (`localhost`, `shared-bastion`) could span events lacking tenant boundaries. Backfill scripts must **halt and flag** mixed-tenant joins rather than overwriting one tenant's records into another's ownership.
3. **Rollback Lock-In Once Active:** Once two tenants create alerts sharing the same `(detector_id, host, dedup_window)` with identical raw timestamps (before tenant-salting) or distinct `dedup_hash`, dropping the tenant-scoped unique constraint cannot blindly revert without archiving or preserving tenant-salted hashes.
