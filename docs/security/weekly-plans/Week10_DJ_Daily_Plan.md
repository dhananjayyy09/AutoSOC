# AutoSOC — Week 10 Daily Implementation Plan (DJ: Threat Intelligence & Knowledge Layer Reliability, Diagnostics & Approval-Gated Readiness)

**Document Status:** `ACTIVE — Days 64–66 COMPLETED (VERIFIED) | Days 67–70 PROPOSED — AWAITING PROJECT OWNER APPROVAL`
**Owner:** DJ *(Backend Architecture, PostgreSQL Schema Design, Qdrant Vector Infrastructure, Ollama Embedding Provider, AI Infrastructure Safety & Integration)*
**Phase / Roadmap Position:** Phase 3 — Threat Intelligence and Knowledge Layer *(Weeks 8–11, Days 50–77; Immutable 36-Week / 11-Phase Roadmap | Week 10 = Days 64–70)*
**Git Baselines:**
- `Day 64` *(Week 10 Kickoff)*: `feature/dj/day63-64` *(integrated via `integration/day63-64` @ `ee63bb7` into `develop` @ `3d711b1`)*
- `Days 65–66` *(PO-Authorized)*: `feature/dj/day65-66` *(branched cleanly off `develop` @ `3d711b1`)*
**Scope Constraint:** Preserves the immutable 36-week, 11-phase roadmap strictly (`Week 8 = Days 50–56`, `Week 9 = Days 57–63`, `Week 10 = Days 64–70`, `Week 11 = Days 71–77`). Through `Day 66`, all Phase 2 SQL migrations (`001`–`012`, `12` ORM tables), mounted OpenAPI routes (`40` paths), and safe defaults (`KNOWLEDGE_RAG_ENABLED=False`, `KNOWLEDGE_EMBEDDING_PROVIDER="unconfigured"`, `KNOWLEDGE_EMBEDDING_MODEL=""`, `KNOWLEDGE_EMBEDDING_DIMENSION=384`, `TI_ENABLED=False`, `TI_FEED_INGESTION_ENABLED=False`, `TI_PERSISTENCE_ENABLED=False`, `LLM_ENABLED=False`) remain unchanged, with zero Phase 4+ features (`LangGraph`, `ML/SHAP`, `Neo4j`, `SOAR`, `OpenAI`), zero unapproved `013` / `014+` DDL, and zero edits to `ChangeLog.md`, `Decisions.md`, `Flow.md`, `Week8_*`, `Week9_*`, `Week10_Pranjal_Daily_Plan.md`, or `Week10_Shreyash_Daily_Plan.md`.

---

## 1. Roadmap Boundary Confirmation & Week 10 Objectives (`Days 64–70`)

### Roadmap Context (`Weeks 8–11`)
- **Week 8 (`Days 50–56`):** Phase 3 foundation contracts, Qdrant vector store, STIX/MISP/CSV staged TI ingestion, MITRE adapter, `014+` readiness scaffolding, and unmounted Phase 3 routers (`COMPLETED`).
- **Week 9 (`Days 57–63`):** Ollama runtime calibration, SQL/Qdrant composition (`D56-25`), multi-domain retrieval, mounted Phase 3 read-only routers (`40` routes), tenant-isolated Redis `429` rate limiting, Qdrant startup/health/operational timeout separation, and Week 9 closeout (`COMPLETED`).
- **Week 10 (`Days 64–70`):** Deepens Qdrant concurrency reliability, diagnostic precision (`observed_dimension` + chunk context/truncation metadata), cross-developer contract alignment (`Pranjal` + `Shreyash`), PO-gated `013`/`014` review readiness, and consolidated Week 10 QA (`Day 64` & `Days 65–66` `COMPLETED`; `Days 67–70` `PROPOSED — AWAITING PROJECT OWNER APPROVAL`).
- **Week 11 (`Days 71–77`):** Final Phase 3 hardening, persistence/auth activation (if PO-approved), end-to-end validation, and Phase 3 acceptance handoff.

### High-Level Week 10 Goals (DJ)
1. **Qdrant Operational Reliability & Concurrency (`Days 64–66`, Verified):** Guarantee strict separation between readiness (`3.0s`), health (`2.0s`), and operational (`15.0s`, max `120.0s`) timeouts; classify wrapped HTTP/SDK timeouts cleanly without REST retry fallbacks; preserve `asyncio.CancelledError` propagation; and prove bounded multi-tenant concurrency with zero leakage or dangling collections.
2. **Embedding Compatibility & Diagnostic Precision (`Days 64–66`, Verified):** Verify live Ollama (`all-minilm` `384d` / `nomic-embed-text` `768d`), keep `/api/v1/knowledge/status` free of live inference probes (`probe_live=False`), and expose verified integer `observed_dimension` cleanly on dimension mismatches (synchronized with legacy `actual_dimension`) while rejecting corrupt/empty vectors (`None`).
3. **Chunk-Context & Model-Truncation Provenance Contract (`Days 65–66` Verified -> `Days 67–68` Integration):** Deliver backward-compatible `RetrievalChunkContextMetadata` on `RAGRetrievedChunk` distinguishing document chunking, verified model context-window overflow, retrieval-result truncation, and UI clipping without estimating tokens from characters.
4. **Cross-Team Integration, Approval Packets & Clean-Host QA (`Days 67–70`, Proposed):** Align HTTP serialization and `/api/show` caching cleanly with Pranjal and Shreyash, prepare formal Migration `013` / `014` PO review packets (zero unauthorized DDL), and verify full Week 10 integration on an uncontended host before Week 11 handoff.

### Week 10 Schedule Overview (`Days 64–70`)

| Day | Title & Focus | Status |
|---|---|---|
| **Day 64** *(Week 10, Day 1)* | Week 10 Kickoff: Roadmap Boundary Audit, Ollama `384d`/`768d` Verification, Non-Probing `/status`, Migration `013`/`014+` Freeze & Plan Establishment | `COMPLETED (VERIFIED)` |
| **Days 65–66** *(Week 10, Days 2–3)* | PO-Authorized Qdrant Concurrency/Timeout Hardening, Numeric `observed_dimension` Enrichment (`test_day57_58:474` Aligned) & `RetrievalChunkContextMetadata` Contract | `COMPLETED (VERIFIED)` |
| **Days 67–68** *(Week 10, Days 4–5)* | Cross-Team Contract Integration (`chunk_context` + `/api/show` Caching + `min_score` Security Audit), Migration `013`/`014` Approval Packet & Clean-Host Pre-Closeout Sync | `PROPOSED — AWAITING PROJECT OWNER APPROVAL` |
| **Day 69** *(Week 10, Day 6)* | Consolidated Week 10 Regression Sweep (`Phase 1–3`), Day 41 Concurrency Load Investigation (`L-50`) & Clean-Host Day 35 Kafka Confirmation | `PROPOSED — AWAITING PROJECT OWNER APPROVAL` |
| **Day 70** *(Week 10, Day 7)* | Week 10 Central Integration Support, Closeout Verification (`Days 64–70`) & Week 11 (`Days 71–77`) Readiness Handoff | `PROPOSED — AWAITING PROJECT OWNER APPROVAL` |

---

## 2. Detailed Day-Wise Plan (`Days 64–70`)

## Day 64 (Project Week 10, Day 1) — Week 10 Kickoff, Diagnostic Audit & Governance Freeze `[COMPLETED]`

### Goals
- Formally bridge Week 9 closeout (`Day 63`) to Week 10 kickoff (`Day 64`) without inventing unapproved Week 10–11 features or pulling Phase 4+ forward.
- Verify host Ollama runtime (`all-minilm:latest` `384d` + `nomic-embed-text:latest` `768d`), `/api/v1/knowledge/status` non-probing behavior (`probe_live=False`), `12` immutable SQL migrations (`001`–`012`), `12` ORM tables, `40` mounted OpenAPI paths, and deferred STIX/external TI boundaries.

### Key Deliverables & Observed Outcome
- Created `Week10_DJ_Daily_Plan.md`, `Day63_DJ_Implementation_Report.md`, `Day64_DJ_Implementation_Report.md`, and `test_day63_64_qdrant_timeouts_and_week10_readiness.py` (`6/6` passed).
- Integrated centrally via `integration/day63-64 @ ee63bb7` into `develop @ 3d711b1` (`ACCEPTED_WITH_DOCUMENTED_LIMITATIONS`; `192/192` Phase 3 tests passed on central integration host).

---

## Days 65–66 (Project Week 10, Days 2–3) — Qdrant Concurrency, `observed_dimension` Enrichment & Chunk-Context DTO `[COMPLETED]`

### Goals
1. **Qdrant Operational Timeout & Concurrency Verification:** Exercise concurrent retrieval, storage, health, and cleanup paths under controlled fake transport and isolated live Qdrant, confirming zero REST fallback retries, uncaught `asyncio.CancelledError` propagation, secret scrubbing, and `TIMEOUT` accuracy under mixed concurrent outcomes.
2. **Approved `observed_dimension` Enrichment:** Propagate verifiable integer `observed_dimension` & `expected_dimension` via `EmbeddingDimensionMismatchError`, `validate_embedding_vectors`, `verify_embedding_lifecycle`, and `EmbeddingCompatibilityDiagnosticsSummary` (synced with `actual_dimension`), updating `test_day57_58_embedding_rag_security.py:474` and rejecting bools/NaN/Inf/negatives/empty vectors.
3. **Retrieval Chunk-Context DTO (`RetrievalChunkContextMetadata`):** Define, wire end-to-end (`chunker` -> `ingestion` -> `storage` -> `retrieval` -> `correlation`), test, and document the backward-compatible `RAGRetrievedChunk.context_metadata` schema for Pranjal and Shreyash without guessing tokens from character length.

### Implemented Modules & Verification Evidence
- **Modified:** `backend/app/knowledge/{contracts.py,embeddings.py,persistence.py,chunker.py,ingestion.py,storage.py,retrieval.py,__init__.py}`, `backend/app/threat_intelligence/correlation.py`, `backend/tests/test_day57_58_embedding_rag_security.py`.
- **Added:** `backend/tests/test_day65_66_qdrant_concurrency_observed_dim_and_chunk_context.py`, `docs/security/integration/Day65-66_DJ_Implementation_Report.md`.
- **Observed Results (`feature/dj/day65-66`):**
  - `compileall -q app tests` -> `Exit 0`; `git diff --check` -> `Exit 0`.
  - `test_day65_66_qdrant_concurrency_observed_dim_and_chunk_context.py` + `test_day57_58_embedding_rag_security.py` -> **`11 passed, 0 failed`** (`29.91s`).
  - Combined Phase 3 (`22` files) -> **`195 passed, 0 failed, 0 skipped`** (`245.63s`).
  - Full backend (`tests/`, host contended by external `PID 26004` on `:8000`) -> **`1,190 passed, 3 failed`** (`1,263.65s`; ONLY the 3 `PID 26004`-contended live-Kafka tests in `test_day35_week5_verification.py`).
  - `verify.py` -> **`4/4 OK`**; Qdrant `/collections` -> `[]`; `OPENAPI_PATHS=40`; `12` immutable SQL migrations (`001`–`012`).

---

## Days 67–68 (Project Week 10, Days 4–5) — Cross-Team Contract Integration, PO Approval Packets & Pre-Closeout Hardening `[PROPOSED — AWAITING PROJECT OWNER APPROVAL]`

> **Gate Decision Required Prior to Execution:**
> - **Track A *(Default Recommended unless PO triggers otherwise)*:** Keep `/api/v1/auth/login` (`Decision #6`), Migration `013`, Migration `014+`, and signed STIX/external TI polling gated/disabled while completing end-to-end `RetrievalChunkContextMetadata` cross-team adoption, `/api/show` context caching, security fuzzing, and clean approval documentation.
> - **Track B *(Only upon Written PO Authorization)*:** Authorize Decision `#6` (`013` auth persistence + `/api/v1/auth/login` mount) and/or Migration `014` (`ti_*` / `knowledge_*` PostgreSQL persistence) explicitly at Day 67 kickoff.

### Day 67 Proposed Scope — Contract Finalization, `/api/show` Caching & Adversarial Security Prep `[PROPOSED — AWAITING PROJECT OWNER APPROVAL]`
- **Goals:**
  1. **Verify Mounted HTTP JSON Serialization & Optional `/api/show` Caching:** Ensure `POST /api/v1/knowledge/retrieve` JSON responses serialize `results[*].context_metadata` identically to Shreyash's frontend `normalizeRetrievalChunkContextMetadata` expectations and optionally cache verified `probe_ollama_model_context_window` (`context_length`) per `(base_url, model_name)` when live embedding probes run without breaking mocked transports or guessing from model names.
  2. **Coordinate Multi-Chunk Ingestion & `min_score` Audit with Pranjal:** Support Pranjal's adversarial `RetrievalChunkContextMetadata` tampering tests (injected non-int/bool/NaN payload fields, cross-chunk `document_id` spoofing, fake `model_context_truncated: true` claims) and multi-chunk calibration checks (`0.40`–`0.55` cosine bands on `all-minilm` `512`-token windows).
  3. **Author PO Approval Packets *(No Unauthorized SQL DDL)*:** Document exact Migration `013` (`users`, `audit_logs`, Decision `#6`) and Migration `014` (`ti_sources`, `ti_ingestion_runs`, `ioc_records`, `mitre_knowledge_refs`, `knowledge_documents`, `knowledge_document_chunks`) DDL plan, rollback steps, and tenant isolation proofs for Project Owner sign-off.
  4. **Investigate Day 41 Concurrency Timing Under Load (`L-50`):** Profile `test_day41_pg_concurrent_duplicates_and_rollback_isolation` under full-suite DB pool load cleanly without relaxing any assertions or altering accepted Phase 2 contracts unintentionally.
- **Proposed Relevant Modules:**
  - `backend/app/knowledge/{contracts.py,embeddings.py,persistence.py,retrieval.py}`
  - `backend/app/api/v1/endpoints/knowledge.py`
  - `backend/tests/test_day67_68_*.py` (planned) & `docs/security/integration/` (migration readiness packet)
- **Proposed Coordination:**
  - **With Pranjal:** Verify `RetrievalChunkContextMetadata` fail-closed payload poisoning behavior + offline STIX 2.1 manifest/signature schema review (`L-37`, zero network polling).
  - **With Shreyash:** Validate frontend normalizer against real `POST /api/v1/knowledge/retrieve` payloads (verified, partial, unavailable, and overflow-truncated cases).

### Day 68 Proposed Scope — Cross-Developer HTTP Parity, Clean-Host Regression & Gate Readiness `[PROPOSED — AWAITING PROJECT OWNER APPROVAL]`
- **Goals:**
  1. **Cross-Developer Mounted HTTP Verification:** Test real `uvicorn main:app` + live Qdrant + live Ollama (`all-minilm` & `nomic-embed-text`) + live Redis against Shreyash's updated knowledge UI DTO normalizers and Pranjal's security/calibration suite.
     - *(If Track B / Decision `#6` was explicitly authorized by PO: execute Migration `013`, verify `/api/v1/auth/login` fail-closed JWT/RBAC, and hand off live credentials for Shreyash's `LIVE_BROWSER_LIVE_API` E2E tests.)*
  2. **Clean-Host Pre-Closeout Dry Run:** Verify zero stray local `:8000` worker processes (`PID 19476`/`26004`), run full Phase 3 (`22+` files) + Day 35 live Kafka (`16/16`) + Phase 2 (`test_day4*.py` `197/197`) + Day 41 concurrency (`3x 7/7`), confirm `verify.py` `4/4 OK` and Qdrant `/collections: []`.
- **Proposed Deliverables:** `docs/security/integration/Day67-68_DJ_Implementation_Report.md` (planned) + PO Migration `013`/`014` sign-off summary.
- **Proposed Acceptance Criteria (`under backend\`):**
  - `..\.venv\Scripts\python.exe -m compileall -q app tests` -> exit `0`
  - Day 67–68 focused HTTP + context-metadata + concurrency tests -> `100%` pass
  - Combined Phase 3 (`22+` files) -> `100%` pass (`0` Qdrant WAL timeouts)
  - Clean-host `test_day35_week5_verification.py` -> `16/16` pass

---

## Day 69 (Project Week 10, Day 6) — Consolidated Week 10 Adversarial QA & Full Backend Audit `[PROPOSED — AWAITING PROJECT OWNER APPROVAL]`
- **Proposed Focus:** Final pre-closeout full backend regression (`1,193+` tests across clean infrastructure), repeated Day 41 concurrency stress verification (`L-50`), live Ollama `all-minilm` (`384d`) / `nomic-embed-text` (`768d`) lifecycle checks, OpenAPI & governance parity audit (`40` routes / `12` SQL migrations if Track A), and cross-check of Pranjal & Shreyash Day 67–68 changes before integration branch assembly.

## Day 70 (Project Week 10, Day 7) — Week 10 Closeout & Week 11 Final Phase 3 Handoff `[PROPOSED — AWAITING PROJECT OWNER APPROVAL]`
- **Proposed Focus:** Support central integration of `Days 64–70` across DJ, Pranjal, and Shreyash, resolve any reconciliation discrepancies cleanly, verify live Postgres/Redis/Qdrant/Kafka/Ollama cleanliness, and publish Week 10 closeout report + Week 11 (`Days 71–77`, final Phase 3 week) execution plan.

---

## 3. Dependencies, Cross-Developer Alignment & Approval Gates (As of End of Day 66)

### Active Cross-Team Handoffs (Ready Entering Day 67)
1. **DJ -> Shreyash (`Day 65–66` Delivered):**
   - `EmbeddingCompatibilityDiagnosticsSummary` now exposes aligned `observed_dimension` and `actual_dimension` integers (`None` when unprobed/unverified).
   - `RAGRetrievedChunk.context_metadata` (`RetrievalChunkContextMetadata`) exposes separated `document_chunked`, `model_context_truncated`, `tail_outside_embedding_context`, `retrieval_result_truncated`, `ui_display_truncated`, `token_count_status`, `context_window_status`, and `context_metadata_status` (`"verified" | "partial" | "unavailable"`); full schema table and 3 JSON fixtures reside in [`Day65-66_DJ_Implementation_Report.md §8`](file:///c:/Users/ALG/Documents/vs%20code/pro/autosoc/docs/security/integration/Day65-66_DJ_Implementation_Report.md#L81-L195).
2. **DJ -> Pranjal (`Day 65–66` Delivered):**
   - `QdrantKnowledgeStore` + `RAGRetrievalService` attach validated `RetrievalChunkContextMetadata` cleanly without guessing multi-chunk batch token sums; tampered/mismatched metadata fails closed in `RAGRetrievedChunk` & `QdrantKnowledgeStore.search_chunks`.

### Hard Governance Gates
1. **Migrations Frozen (`001`–`012`):** Zero `013` or `014+` `.sql` files created without explicit written PO authorization and separate schema/rollback review.
2. **Flags Safe by Default:** `TI_ENABLED=False`, `TI_FEED_INGESTION_ENABLED=False`, `TI_PERSISTENCE_ENABLED=False`, `KNOWLEDGE_RAG_ENABLED=False`, `KNOWLEDGE_EMBEDDING_PROVIDER="unconfigured"`, `KNOWLEDGE_EMBEDDING_MODEL=""`, `KNOWLEDGE_EMBEDDING_DIMENSION=384`, `LLM_ENABLED=False`.
3. **Auth Mount & External Feeds Deferred:** `/api/v1/auth/login` (`Decision #6`), signed Enterprise STIX (`L-37`), and live external TI feed polling stay disabled/deferred unless explicitly authorized by PO.
4. **Phase 4+ Strictly Prohibited:** Zero LangGraph orchestration, ML/SHAP scoring, Neo4j graph storage, automated SOAR containment/playbooks, or OpenAI integrations through Week 11 closeout (`Day 77`).
5. **External Host Processes Untouched:** Pre-existing external `PID 19476` / `PID 26004` (`uvicorn :8000`) and `PID 26200` (`next dev :3000`) must not be terminated without explicit authorization (`test_day35` clean-host run requires operator stop or isolated CI infra).

---

## 4. Recorded Verification Summary Through Day 66 (`develop @ 3d711b1` -> `feature/dj/day65-66`)

- **Day 64 (`feature/dj/day63-64`, Integrated at `develop @ 3d711b1` via `ee63bb7`):**
  - Central integration accepted (`ACCEPTED_WITH_DOCUMENTED_LIMITATIONS`): `192/192` Phase 3 (`21` files), `197/197` Phase 2 (`test_day4*.py`), `16/16` clean-host `test_day35`, `1,189/1,190` full backend (`1` inherited `L-50` Day 41 timing race passing `7/7` standalone), `538/538` Jest, `EDGE_EXIT=0`.
- **Days 65–66 (`feature/dj/day65-66`):**
  - `compileall -q app tests` & `git diff --check`: `Exit 0`.
  - Focused `Day 65–66` + `Day 57–58`: **`11 passed, 0 failed`** (`29.91s`); Focused `Day 65–66` + `57–58` + `63–64` + `61–62`: **`22 passed, 0 failed`** (`77.14s`).
  - Combined Phase 3 (`22` files): **`195 passed, 0 failed, 0 skipped`** (`245.63s`).
  - Full Backend Suite (host contended by external `PID 26004` on `:8000`): **`1,190 passed, 3 failed`** (`1,263.65s`; ONLY the 3 contended `test_day35` live-Kafka tests).
  - Live Infrastructure: Ollama `v0.40.21` (`all-minilm` `384d`/`512` ctx & `nomic-embed-text` `768d`/`2048` ctx); `verify.py` **`4/4 OK`**; Qdrant `/collections` = `{"result":{"collections":[]}}`; `OPENAPI_PATHS=40`; `12` SQL migrations (`001`–`012`).
