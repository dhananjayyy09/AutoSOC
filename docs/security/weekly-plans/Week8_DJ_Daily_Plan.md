# AutoSOC — Week 8 Daily Implementation Plan (DJ: Threat Intelligence & Knowledge Layer Foundation)

**Document Status:** `ACTIVE — Days 50–51 VERIFIED | Days 52–56 PLANNED`
**Owner:** DJ *(Backend Architecture, PostgreSQL Schema Design, Qdrant Vector Infrastructure, Embedding Adapters, AI Safety Boundaries & DevOps)*
**Phase / Roadmap Position:** Phase 3 — Threat Intelligence & Knowledge Layer *(Weeks 8–11, Days 50–77; Current Week: Week 8, Days 50–56)*
**Branch Baseline:** `feature/dj/day50-51` *(from `develop` @ `3bb2ff8`, syncing `origin/develop` `fe20e93` -> `origin/integration/day48-49` `71c17c6` -> `f47aeb3`)*
**Scope Constraint:** Preserves the original 36-week roadmap cleanly (`Weeks 8–11 = Phase 3`). Zero OpenAI integration, zero synchronous LLM invocation on ingestion hot paths, zero ML/SHAP runtime activation, zero LangGraph multi-agent orchestration, zero Neo4j/SOAR implementation in Week 8, and zero modifications to Phase 2 migrations `001`–`012` or `ChangeLog.md`/`Decisions.md`/`Flow.md`.

---

## 1. Week 8 Objectives (`Days 50–56`)

1. **Formal Phase 3 Transition:** Move cleanly from formally accepted Phase 2 (`001`–`012`, Event/Detection/Alert/Incident pipeline) into the Threat Intelligence & Knowledge Layer (`backend/app/threat_intelligence/` and `backend/app/knowledge/`).
2. **Contract-First Governance:** Freeze provider-neutral, versioned, secret-safe Pydantic contracts across TI feeds, normalized IOC records (`ip`, `domain`, `url`, `file_hash`, `cve`, `email`), MITRE ATT&CK references, knowledge documents, deterministic chunks, embedding adapters, Qdrant collections, and attributed-only RAG retrieval outputs.
3. **Database & Vector Boundary Architecture:** Separate PostgreSQL relational metadata (`ti_sources`, `ti_ingestion_runs`, `ioc_records`, `mitre_knowledge_refs`, `knowledge_documents`, `knowledge_document_chunks`) from Qdrant dense vectors & filterable search payloads, preserving Phase 2 `001`–`012` and pending Decision `#6` Migration `013` safely.
4. **Controlled Knowledge, TI Ingestion & Week 8 Integration Readiness:** Deliver disabled-by-default Qdrant/RAG ingestion & retrieval, bounded TI/MITRE ingestion services, approved `014+` persistence & reconciliation, read-only TI/MITRE/Knowledge API contracts, and full Week 8 security & integration verification.

---

## Day 50 (Project Week 8, Day 1) — Phase 3 Architecture, Contract Freeze & Schema Proposal (`VERIFIED`)

### Daily Tasks (Completed)
1. **Repository & Architecture Audit:** Audited `docs/architecture/system-architecture.md`, `architecture-decisions.md`, `docs/research/research-plan.md`, `docs/database/initial-data-model.md`, `docs/security/detection-pipeline.md`, `backend/app/services/qdrant_client.py` (`qdrant-client==1.6.2`), `backend/app/llm/`, `backend/app/threat_intelligence/`, `backend/app/events/models.py`, and `frontend/src/types/index.ts`.
2. **Freeze TI, IOC & MITRE Contracts (`backend/app/threat_intelligence/feed_contracts.py`):**
   - Implemented `TI_FEED_CONTRACT_SCHEMA_VERSION = "1.0.0"`, `ThreatIntelSourceTypeEnum`, `ThreatIntelTrustLevelEnum`, `IOCTypeEnum`, `ThreatIntelIngestionStatusEnum`, `SourceProvenance`, `ThreatIntelSourceMetadata` (`enabled=False`), `IOCRecord`, `MITRETacticRef`, `MITRETechniqueRef`, and `ThreatIntelIngestionResult`.
   - Reused existing `enricher.py` IP/domain/URL/hash normalizers, `schemas.py` (`ObservableVerdictEnum`, `contains_forbidden_ti_keys`), and `provider_contract.py` (`_scrub_secret_text`), plus raw-URL credential rejection, `CVE`/`EMAIL` validation, control-byte blocking, and script/shell rejection.
3. **Freeze Knowledge, Chunking, Embedding & Qdrant RAG Contracts (`backend/app/knowledge/contracts.py`):**
   - Defined `KNOWLEDGE_CONTRACT_SCHEMA_VERSION = "1.0.0"`, explicit error taxonomy (`KnowledgeError` / `EmbeddingError`), deterministic UUID v5 `document_id`/`chunk_id` derivation, `KnowledgeDocumentInput`, `KnowledgeChunk`, `EmbeddingAdapterProtocol`, `QdrantCollectionConfig`, `RAGMetadataFilter`, `RAGQueryRequest`, `RAGRetrievedChunk`, and `RAGRetrievalResult`.
4. **Phase 3 PostgreSQL vs Qdrant Schema Proposal:** Defined additive `014+` relational proposal separating SQL metadata (`ti_sources`, `ti_ingestion_runs`, `ioc_records`, `mitre_knowledge_refs`, `knowledge_documents`, `knowledge_document_chunks`) from Qdrant vectors without adding unapproved DDL migrations (`001`–`012` untouched).

### Acceptance Criteria & Verification
- Contract unit tests enforce byte/character limits, control-byte blocking, secret redaction, forbidden raw-payload rejection, finite numbers (no `bool`/`NaN`/`Inf`), and non-`UNKNOWN` verdict provenance backing cleanly.

---

## Day 51 (Project Week 8, Day 2) — Knowledge Storage, Embedding Adapters, Controlled Ingestion & RAG Slice (`VERIFIED`)

### Daily Tasks (Completed)
1. **Disabled-by-Default Feature Flags (`backend/app/core/config.py`):** Added `TI_FEED_INGESTION_ENABLED=False`, `KNOWLEDGE_RAG_ENABLED=False`, bounded collection/chunking/embedding/Qdrant settings (`KNOWLEDGE_EMBEDDING_PROVIDER="unconfigured"`, `KNOWLEDGE_EMBEDDING_DIMENSION=384`), and cross-field validators (`overlap < chunk_size`, `top_k_default <= top_k_max`, `"openai"` rejected).
2. **Embedding Adapters (`backend/app/knowledge/embeddings.py`):** Implemented `validate_embedding_vectors`, `DeterministicFixtureEmbeddingAdapter` (`provider_id="fixture"`, opt-in test-only), `LocalOllamaEmbeddingAdapter` (`provider_id="local_ollama"`, HTTP `/api/embeddings` via `httpx.AsyncClient` with strict timeout/dimension parity), and `build_embedding_adapter(...)`.
3. **Qdrant Knowledge Store (`backend/app/knowledge/storage.py`):** Built `QdrantKnowledgeStore` consuming `QdrantService` (`ensure_collection` with `KnowledgeCollectionMismatchError` guard and scoped `ResponseHandlingException` REST collection-info inspection against `qdrant/qdrant:latest`, `has_document_with_sha`, bounded `upsert_chunks`, filtered `search_chunks`).
4. **Deterministic Chunker & Ingestion Boundary (`backend/app/knowledge/chunker.py`, `ingestion.py`):** Implemented deterministic `(char_start, char_end)` chunking and `KnowledgeIngestionService` enforcing disabled-flag skipping (`SKIPPED_DISABLED`), document byte limits, dimension parity, duplicate SHA-256 deduplication, and zero LLM calls.
5. **Bounded Evidence-Only RAG Retrieval (`backend/app/knowledge/retrieval.py`):** Implemented `RAGRetrievalService` returning strictly source-attributed `RAGRetrievedChunk` evidence (`SUCCESS` / `EMPTY` / `DISABLED` / `UNCONFIGURED` / `INVALID_QUERY` / `TIMEOUT` / `UNAVAILABLE`) with zero synthetic LLM triage conclusions.

### Observed Verification Results
- `compileall`: exit `0`; `backend/verify.py`: `Postgres: True (71.75ms)`, `Redis: True (0.85ms)`, `Qdrant: True (8.37ms)`, `Kafka: True (3.0ms)`.
- `test_day50_51_knowledge_ti_contracts.py`: **`7 passed in 8.94s`** (unit/contract checks + live Qdrant collection creation, dimension mismatch check, batch upsert, duplicate scroll, filtered retrieval, and clean collection drop).
- Existing TI / LLM / Core / Phase 1 / Week 7 closure regressions (`20` files): **`225 passed in 117.16s`**; Phase 2 migration & closure verification (`2` files): **`8 passed in 29.01s`**; live Qdrant verified clean (`collections: []`).
- Full report recorded in [`day50-51_dj_implementation_report.md`](file:///c:/Users/ALG/Documents/vs%20code/pro/autosoc/docs/security/integration/day50-51_dj_implementation_report.md).

---

## Day 52 (Project Week 8, Day 3) — TI Feed Normalization, Staged Ingestion Skeleton & Cross-Team Alignment (`PLANNED`)

### Daily Objectives
1. **Disabled-by-Default TI Feed & MITRE Ingestion Service Skeleton (`backend/app/threat_intelligence/`):**
   - Implement a bounded, feature-flagged (`TI_FEED_INGESTION_ENABLED=False`) ingestion/normalization service skeleton accepting local curated JSON/CSV IOC bundles and MITRE ATT&CK STIX/JSON bundles cleanly against `ThreatIntelSourceMetadata`, `IOCRecord`, `MITRETacticRef`, `MITRETechniqueRef`, and `ThreatIntelIngestionResult`.
   - Enforce bounded batch sizes, per-record fault isolation (invalid records counted in `records_rejected` without aborting valid siblings or logging secrets), canonical deduplication within a feed batch, and zero live external HTTP calls by default.
2. **Deterministic MITRE ATT&CK Knowledge Adapter (Document-to-Knowledge Bridge):**
   - Map `MITRETechniqueRef` + `MITRETacticRef` records cleanly into `KnowledgeDocumentInput` (`domain=KnowledgeDomainEnum.MITRE_ATTACK`) with deterministic `external_id` (`T1059.001`) so MITRE knowledge can enter `KnowledgeIngestionService` consistently once enabled.
3. **Cross-Developer Alignment (Pranjal & Shreyash):**
   - Reconcile IOC multi-feed confidence/verdict aggregation and TTL expiration policy with Pranjal (`ObservableVerdictEnum`, `expires_at` precedence).
   - Reconcile `"hash"` vs `"file_hash"`, `"cve"`, `"email"`, MITRE technique metadata, and RAG evidence chunk shapes against Shreyash's frontend TypeScript contracts (`frontend/src/types/index.ts`).

### Dependencies & Acceptance Criteria
- Requires Pranjal agreement on multi-source IOC verdict precedence and MITRE bundle structure; unit tests verify disabled-by-default no-op behavior, malicious/malformed feed isolation, and MITRE-to-`KnowledgeDocumentInput` determinism.

---

## Day 53 (Project Week 8, Day 4) — Phase 3 Schema (`014+`) Review, Collection Diagnostics & Embedding Readiness (`PLANNED`)

### Daily Objectives
1. **Finalize Phase 3 PostgreSQL Schema Specification (`014+` Pre-Execution Design Freeze):**
   - Lock exact SQL column types, JSONB bounds, `UNIQUE` constraints, lookup indexes, `ON DELETE RESTRICT` integrity rules, and reverse-order rollback DDL for `ti_sources`, `ti_ingestion_runs`, `ioc_records`, `mitre_knowledge_refs`, `knowledge_documents`, and `knowledge_document_chunks`.
   - Confirm explicit migration ordering relative to Phase 2 (`001`–`012`) and pending Decision `#6` Migration `013` (`users`, `audit_logs`) so Phase 3 tables never conflict with auth decisions.
2. **Read-Only Knowledge Store Collection Diagnostics Helper (`backend/app/knowledge/storage.py`):**
   - Add sanitized `get_collection_status(...)` / `list_knowledge_collections(...)` diagnostics helpers respecting `KNOWLEDGE_RAG_ENABLED` and Qdrant timeouts without side-effect creating collections or returning vector/raw payload internals.
3. **Local Ollama Embedding Parity Documentation & Optional Verification (`backend/app/knowledge/embeddings.py`):**
   - Document verified dimension/model pairings (`all-minilm` `384`, `nomic-embed-text` `768`) matching `QdrantCollectionConfig.vector_size` parity checks, and run optional live `LocalOllamaEmbeddingAdapter` integration checks only if an Ollama runtime + embedding model is locally active.

### Dependencies & Acceptance Criteria
- Team/maintainer sign-off on `014+` schema DDL before SQL migration creation; read-only diagnostics helpers verified against both mocked Qdrant states (empty/unavailable/timeout/mismatch) and live Docker Qdrant without side-effect collection creation.

---

## Day 54 (Project Week 8, Day 5) — Approval-Gated Phase 3 Persistence Layer (`Migrations 014+`, ORM Models & Repositories) (`PLANNED`)

### Daily Objectives
1. **Approval-Gated SQL Migrations (`014+`) & SQLAlchemy ORM Registration:**
   - Upon explicit maintainer/team sign-off on Day 53 DDL & migration numbering (keeping `001`–`012` immutable and respecting Decision `#6` reservation for `013`), create idempotent PostgreSQL migration script(s) for TI sources/runs, IOC records, MITRE knowledge refs, and knowledge document/chunk reconciliation tables.
   - Implement dialect-safe SQLAlchemy ORM models under `backend/app/threat_intelligence/models.py` and `backend/app/knowledge/models.py`, registering them cleanly in `backend/app/db/session.py` (`_init_db_schema`) only after schema parity checks pass.
2. **Atomic Repositories & PostgreSQL-to-Qdrant Consistency Helpers:**
   - Implement upsert/dedup/TTL-aware IOC query methods (`ioc_records`), ingestion-run audit persistence (`ti_ingestion_runs`), and document/chunk reconciliation queries verifying PostgreSQL `knowledge_document_chunks.chunk_id` parity against Qdrant points without persisting dense vector arrays in PostgreSQL.
3. **Rollback & Clean-Environment Migration Verification:**
   - Test both clean database initialization and upgrade-from-Phase-2 (`012 -> 014+`) paths alongside rollback verification in isolated test databases (leaving `autosoc_db` unpolluted).

### Dependencies & Acceptance Criteria
- Blocked on Day 53 `014+` sign-off / `013` ordering confirmation; clean-start and upgrade migration parity tests pass with zero regression to Phase 2 12-table invariants when gated or verified in isolation.

---

## Day 55 (Project Week 8, Day 6) — Read-Only TI / MITRE / Knowledge API Readiness & Integration Wiring (`PLANNED`)

### Daily Objectives
1. **Bounded Read-Only TI & MITRE API Contracts (`backend/app/api/v1/endpoints/`):**
   - Define and implement (or stage behind agreed router policy cleanly alongside Decision `#6` / `#7` RBAC helpers) read-only endpoints such as `GET /api/v1/threat-intel/sources`, `GET /api/v1/threat-intel/iocs` (filtered by `ioc_type`, `verdict`, `source_id`, active TTL/non-expired, bounded pagination `limit`/`offset`), and `GET /api/v1/knowledge/mitre/techniques` (filtered by `tactic_id`, `platform`, search query).
   - Reuse existing Day 46–47 strict query validation (`422` unknown param / `bool`-int rejection), RBAC (`READ_ACCESS_ROLES` when enforced), Redis rate limiting (`429`), secret scrubbing, and raw-payload prohibition.
2. **Gated Knowledge Status & Evidence-Only Retrieval Endpoint:**
   - Expose read-only `GET /api/v1/knowledge/status` (reflecting `KNOWLEDGE_RAG_ENABLED`, collection health, configured provider/dimension parity without exposing secrets or paths) and feature-gated `POST /api/v1/knowledge/retrieve` returning attributed `RAGRetrievalResult` chunks only (`503`/`200 disabled` contract aligned with Shreyash).
3. **Enrichment Bridge Readiness (Optional/Gated):**
   - Expose internal read-only IOC lookup hook aligning Phase 1/2 `EventEnrichment` observables with local `ioc_records` cache/store without breaking `TI_ENABLED=False` default latency or HTTP `/ingest` response contracts.

### Dependencies & Acceptance Criteria
- Align response envelopes & error codes cleanly with Shreyash frontend consumption and Pranjal enrichment/detection filters; automated API contract tests cover validation (`422`), rate limiting (`429`), RBAC/auth gating (`401`/`403`), disabled-flag safe behavior, and zero LLM synthesis.

---

## Day 56 (Project Week 8, Day 7) — Week 8 Central Integration, Security Verification & Closeout (`PLANNED`)

### Daily Objectives
1. **Adversarial Security & Reliability Test Suite (Week 8 Verification):**
   - Test malicious/untrusted TI feed inputs (credential-embedded URLs, `<script>`/shell payloads, oversized documents/feeds, JSON depth bombs, control bytes, secret tokens), Qdrant unavailable/timeout graceful degradation, embedding dimension mismatches, PostgreSQL-Qdrant partial failure isolation, and duplicate replay bursts.
2. **Live Multi-Container Integration & Regression Run:**
   - Verify live Docker Compose infrastructure (`backend/verify.py`: Postgres, Redis, Qdrant, Kafka), clean ephemeral Qdrant collection lifecycle (zero orphaned collections after test completion), isolated PostgreSQL schema/repository tests, `compileall`, `git diff --check`, and full backend regression suite (confirming zero regressions across Phase 1, Phase 2, TI, LLM, Sigma, and Alert/Incident tests).
3. **Week 8 Central Integration Reconciliation & Report:**
   - Reconcile Week 8 backend deliverables with Pranjal (TI/MITRE ingestion & evaluation) and Shreyash (TI/MITRE/Knowledge frontend integration), record exact observed metrics and unresolved project-owner decisions, and publish the Week 8 integration summary ahead of Week 9.

### Acceptance Criteria & Verification
- Zero failing or skipped tests across Week 8 suites and full backend regression baseline, `compileall` and `git diff --check` clean, live infrastructure healthy, and honest status documented ahead of Week 9 *(Phase 3 continued)*.

---

## 2. Cross-Developer Dependencies, Risks & Pending Governance Gates

- **Dependencies on Pranjal:** Align IOC multi-source verdict/confidence/TTL precedence, MITRE ATT&CK curated dataset/STIX ingestion expectations, and Phase 3 TI security corpus edge cases cleanly across Days 52–56.
- **Dependencies on Shreyash:** Align `frontend/src/types/index.ts` TI (`file_hash` vs `hash`, `cve`, `email`), MITRE technique/tactic DTOs, and disabled/unconfigured Knowledge RAG states before exposing HTTP routes on Day 55.
- **Pending Project-Owner Decisions Retained (`#1–#10`):** Existing Phase 2 governance gates (`#6` Auth/Migration `013`, `#7` `AUTH_ENFORCE_EVENT_ROUTES=False`, `#8` Incident `PATCH`, `#9` `?since=` polling, `#10` Option A token, `#1–#5` detection/alert/retention defaults) remain untouched and require maintainer disposition before any Phase 2/Auth migration execution.
- **Technical Risks & Mitigations:**
  - *Fake embeddings risk:* `KNOWLEDGE_EMBEDDING_PROVIDER="unconfigured"` + `KNOWLEDGE_RAG_ENABLED=False` prevents test/fixture vectors from polluting live Qdrant collections silently.
  - *Dimension mismatch risk:* `QdrantKnowledgeStore.ensure_collection` and `KnowledgeIngestionService` raise explicit errors before ingesting incompatible model dimensions (`384` vs `768`).
  - *Qdrant SDK/Server skew (`qdrant-client==1.6.2` vs `qdrant/qdrant:latest`):* Handled cleanly by scoped HTTP REST fallback inside `_inspect_collection_info` without mutating pinned `backend/requirements.txt`.

---

## 3. Next Two-Day Recommendation *(Advisory Only — Day 52–53)*

1. Execute **Day 52**: implement the disabled-by-default (`TI_FEED_INGESTION_ENABLED=False`) TI feed & MITRE normalization/ingestion skeleton in `backend/app/threat_intelligence/` + MITRE-to-`KnowledgeDocumentInput` bridge, and lock IOC verdict/TTL merge semantics with Pranjal.
2. Execute **Day 53**: finalize the `014+` PostgreSQL schema specification (`ti_sources`, `ti_ingestion_runs`, `ioc_records`, `mitre_knowledge_refs`, `knowledge_documents`, `knowledge_document_chunks`) with Pranjal and Shreyash (keeping Migration `013` / Decision `#6` cleanly respected) and add read-only collection metadata diagnostics to `QdrantKnowledgeStore`.
3. For full Day 50–51 implementation details and observed test/infrastructure logs, refer to [`day50-51_dj_implementation_report.md`](file:///c:/Users/ALG/Documents/vs%20code/pro/autosoc/docs/security/integration/day50-51_dj_implementation_report.md).
