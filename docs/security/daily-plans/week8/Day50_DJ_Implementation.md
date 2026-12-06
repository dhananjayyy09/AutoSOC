# AutoSOC — Day 50 DJ Implementation Record (Phase 3 Architecture, Contract Freeze & Schema Proposal)

- **Owner:** DJ
- **Phase / Week:** Phase 3 — Threat Intelligence & Knowledge Layer | Week 8 (`feature/dj/day50-51`)
- **Baseline:** `develop` @ `3bb2ff8` *(syncing `origin/develop` `fe20e93` -> `origin/integration/day48-49` `71c17c6` -> `f47aeb3`)*
- **Status:** `COMPLETED — Verified cleanly alongside Day 51 foundation`

---

## 1. Completed Day 50 Deliverables

1. **Repository & Architecture Audit:**
   - Audited `docs/architecture/system-architecture.md`, `architecture-decisions.md`, `docs/research/research-plan.md`, `docs/database/initial-data-model.md`, `docs/security/detection-pipeline.md`, `backend/app/services/qdrant_client.py` (`qdrant-client==1.6.2`), `backend/app/llm/` (`service.py`, `schemas.py`, `provider_contract.py`), `backend/app/threat_intelligence/` (`schemas.py`, `enricher.py`, `provider_contract.py`, `orchestrator.py`), `backend/app/events/models.py`, and `frontend/src/types/index.ts`.
   - Verified no existing `backend/app/knowledge/` package existed and no OpenAI SDK dependencies are used.

2. **Frozen TI, IOC & MITRE ATT&CK Contracts (`backend/app/threat_intelligence/feed_contracts.py`):**
   - Defined `TI_FEED_CONTRACT_SCHEMA_VERSION = "1.0.0"`, `ThreatIntelSourceTypeEnum`, `ThreatIntelTrustLevelEnum`, `IOCTypeEnum`, and `ThreatIntelIngestionStatusEnum`.
   - Implemented `normalize_ioc_value(ioc_type, raw_value)` reusing canonical normalizers from `app.threat_intelligence.enricher` (`_normalize_ip_observable`, `_normalize_domain_observable`, `_normalize_url_observable`, `_normalize_hash_observable`), adding pre-normalization raw-URL `userinfo` credential rejection via `urlsplit`, `CVE` (`^CVE-\d{4}-\d{4,7}$`) and `EMAIL` validation, control-character rejection, and unsafe script/shell syntax rejection.
   - Implemented `SourceProvenance`, `ThreatIntelSourceMetadata` (`enabled=False` by default, query/fragment/credential stripping via `sanitize_base_url`), `IOCRecord` (enforcing `UNKNOWN` verdict cannot carry fabricated confidence, non-`UNKNOWN` verdicts require backing description/reference, forbidden raw payload keys rejected via `contains_forbidden_ti_keys`, integer-only severity excluding `bool`/`float`), `MITRETacticRef`, `MITRETechniqueRef`, and `ThreatIntelIngestionResult`.
   - Re-exported new contract symbols cleanly from `backend/app/threat_intelligence/__init__.py`.

3. **Frozen Knowledge, Chunking, Embedding & Qdrant RAG Contracts (`backend/app/knowledge/contracts.py`):**
   - Defined `KNOWLEDGE_CONTRACT_SCHEMA_VERSION = "1.0.0"`, `DEFAULT_COLLECTION_VERSION = "1.0.0"`, `DEFAULT_TENANT_ID = "default"`, explicit exception hierarchy (`KnowledgeError`, `KnowledgeValidationError`, `KnowledgeCollectionMismatchError`, `KnowledgeStorageUnavailableError`, `KnowledgeStorageTimeoutError`, `EmbeddingError`, `EmbeddingConfigurationError`, `EmbeddingDimensionMismatchError`, `EmbeddingTimeoutError`, `EmbeddingUnavailableError`).
   - Defined `KnowledgeDomainEnum`, `EmbeddingDistanceEnum`, `KnowledgeIngestStatusEnum`, `RAGRetrievalStatusEnum`, deterministic UUID v5 helpers (`compute_deterministic_document_id`, `compute_deterministic_chunk_id`), `KnowledgeDocumentMetadata`, `KnowledgeDocumentInput` (byte limits, binary control-byte rejection, line-by-line secret scrubbing, forbidden payload keys), `KnowledgeChunkMetadata`, `KnowledgeChunk`, `EmbeddingRequest`, `EmbeddingResponse`, `EmbeddingAdapterProtocol`, `QdrantCollectionConfig`, `KnowledgeCollectionStatus`, `KnowledgeIngestResult`, `RAGMetadataFilter`, `RAGQueryRequest`, `RAGRetrievedChunk`, and `RAGRetrievalResult`.

---

## 2. Phase 3 Data Boundary & PostgreSQL Schema Proposal *(Design Only — Zero Unapproved Migrations Added)*

- **Phase 2 Guardrail Preserved:** Migrations `001`–`012` and all 12 Phase 2 ORM models remain untouched. Migration `013` remains reserved for pending Project-Owner Decision `#6` (auth/audit persistence). Phase 3 SQL migrations should start at `014+` only after team sign-off with Pranjal and Shreyash.

### Relational Metadata vs Qdrant Storage Responsibility Split

| Store | Owned Data | Rationale |
|---|---|---|
| **PostgreSQL (`014+` proposed)** | `ti_sources`, `ti_ingestion_runs`, `ioc_records`, `mitre_knowledge_refs`, `knowledge_documents`, `knowledge_document_chunks` | Authoritative relational constraints, deduplicated IOC/source indexing, TTL/expiration filtering, ingestion run audit history, and SQL-to-Qdrant point reconciliation. |
| **Qdrant (`autosoc_knowledge_v1`)** | Dense embedding vectors + allowlisted chunk payload (`chunk_id`, `document_id`, `domain`, `source_id`, `tenant_id`, `mitre_tactics`, `mitre_techniques`, `ioc_refs`, `tags`, `content_sha256`, `collection_version`, `text`) | Low-latency ANN vector search with strict payload metadata filtering without storing float arrays or raw SIEM events in PostgreSQL. |

### Proposed Relational Table Sketch (`014+`, Additive & Reversible)
- `ti_sources`: `source_id` PK (`VARCHAR(64)`), `name`, `source_type`, `trust_level`, `base_url_sanitized`, `default_ttl_seconds`, `enabled`, `created_at`, `updated_at`.
- `ti_ingestion_runs`: `run_id` PK, `source_id` FK -> `ti_sources(source_id) ON DELETE RESTRICT`, `status`, `records_received`, `records_accepted`, `records_deduplicated`, `records_rejected`, `started_at`, `finished_at`, `error_summary`.
- `ioc_records`: `ioc_id` PK, `ioc_type`, `normalized_value`, `hash_algorithm`, `verdict`, `confidence`, `severity`, `source_id` FK -> `ti_sources(source_id) ON DELETE RESTRICT`, `ingestion_run_id` FK -> `ti_ingestion_runs(run_id) ON DELETE SET NULL`, `feed_uri_sanitized`, `content_sha256`, `mitre_techniques` JSONB, `tags` JSONB, `first_seen`, `last_seen`, `expires_at`, with `UNIQUE (source_id, ioc_type, normalized_value)` and lookup index on `(ioc_type, normalized_value, expires_at)`.
- `mitre_knowledge_refs`: `ref_id` PK, `ref_type`, `mitre_id`, `name`, `tactic_ids` JSONB, `platforms` JSONB, `data_sources` JSONB, `source_version`, `deprecated`, `revoked`, with `UNIQUE (ref_type, mitre_id, source_version)`.
- `knowledge_documents`: `document_id` PK (deterministic UUID v5), `tenant_id`, `source_id`, `external_id`, `title`, `domain`, `source_uri`, `content_sha256`, `total_chunks`, `collection_name`, `collection_version`, `collected_at`, `ingested_at`, with `UNIQUE (tenant_id, source_id, content_sha256)`.
- `knowledge_document_chunks`: `chunk_id` PK (1:1 Qdrant point UUID v5), `document_id` FK -> `knowledge_documents(document_id) ON DELETE RESTRICT`, `chunk_index`, `char_start`, `char_end`, `chunk_sha256`, `qdrant_collection`, `collection_version`, `embedding_provider`, `embedding_model`, `vector_size`, with `UNIQUE (document_id, chunk_index)`.
- **Rollback Strategy:** Reversible down-script drops child tables before parent tables (`knowledge_document_chunks`, `knowledge_documents`, `ioc_records`, `ti_ingestion_runs`, `mitre_knowledge_refs`, `ti_sources`) cleanly without impacting Phase 2 tables `001`–`012`.
