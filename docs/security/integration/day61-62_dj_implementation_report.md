# AutoSOC — Week 9 Days 61–62 DJ Implementation Report

**Date:** `2026-12-08`  
**Owner:** DJ *(Backend Architecture, Persistence, Qdrant Vector Infrastructure, Ollama Embedding Integration, API Governance & DevOps)*  
**Phase / Roadmap Position:** Phase 3 — Threat Intelligence and Knowledge Layer *(Weeks 8–11, Days 50–77)* | **Week 9, Days 61–62**  
**Related Weekly Plan:** [Week9_DJ_Daily_Plan.md](file:///C:/Users/ACER/Downloads/AutoSOC/docs/security/weekly-plans/Week9_DJ_Daily_Plan.md)

---

## 1. Git Branch, HEAD, Status & Resolved Scope Inputs

- **Active Branch & HEAD:** `feature/shreyash/day59-60...origin/feature/shreyash/day59-60` at **`dcf2da8ba3a74a366d244fbe93d6c4c4ce145c1e`** (`feat: implement Day 59-60 Shreyash tasks`).
- **Commit Ancestry Observed:** Central integration baseline `145c453` (`merge: integrate Day 59-60 feature branches`) and `origin/develop` (`ad3e6be`) sit ahead of `dcf2da8` in git history, while Day 59–60 backend changes in `backend/app/knowledge/{contracts,persistence,storage}.py`, `backend/app/threat_intelligence/correlation.py`, and `backend/app/api/v1/endpoints/knowledge.py` were already present on `dcf2da8`.
- **Explicit User Decisions Applied:**
  1. **Base Checkout (`A1`):** Stayed directly on `feature/shreyash/day59-60` (`dcf2da8`), preserving all pre-existing uncommitted `.md` doc edits and Shreyash's co-present work without running `git commit`, `git push`, `git merge`, `git rebase`, `git reset`, or `git checkout`.
  2. **Embedding Model (`A2`):** Pulled **`all-minilm`** (`384` dimensions) into local Ollama to preserve `KNOWLEDGE_EMBEDDING_DIMENSION=384` and Qdrant `autosoc_knowledge_v1` compatibility cleanly.
- **Co-Present Shared Worktree Files Left Untouched:** Shreyash's concurrent Days 59–62 frontend changes (`frontend/src/*`, `frontend/src/__tests__/day59-60-multi-domain-provenance.test.tsx`, `frontend/src/__tests__/day61-62-multidomain-ollama-diagnostics.test.tsx`, `frontend/src/features/knowledge/*`, `frontend/src/hooks/error-classification.ts`, `frontend/src/lib/api.ts`, `frontend/src/types/index.ts`, [day59-60_shreyash_implementation_report.md](file:///C:/Users/ACER/Downloads/AutoSOC/docs/security/integration/day59-60_shreyash_implementation_report.md), [day61-62_shreyash_implementation_report.md](file:///C:/Users/ACER/Downloads/AutoSOC/docs/security/integration/day61-62_shreyash_implementation_report.md), [Week9_Shreyash_Daily_Plan.md](file:///C:/Users/ACER/Downloads/AutoSOC/docs/security/weekly-plans/Week9_Shreyash_Daily_Plan.md)), plus `ChangeLog.md`, `Decisions.md`, `Flow.md`, and `001`–`012`.

---

## 2. Files Created & Modified

### Modified Backend Production Modules (`15`)
1. [config.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/app/core/config.py) — Added `KNOWLEDGE_EMBEDDING_BASE_URL: Optional[str] = None` and `KNOWLEDGE_OLLAMA_API_MODE: str = "embed"` with strict URL (`_validate_http_base_url`, empty string preserved fail-closed rather than silently falling back to `LLM_BASE_URL`) and mode (`{"embed", "embeddings"}`) validators. Safe defaults remain `KNOWLEDGE_RAG_ENABLED=False`, `KNOWLEDGE_EMBEDDING_PROVIDER="unconfigured"`, `KNOWLEDGE_EMBEDDING_MODEL=""`, `KNOWLEDGE_EMBEDDING_DIMENSION=384`, `TI_ENABLED=False`, `TI_FEED_INGESTION_ENABLED=False`, `TI_PERSISTENCE_ENABLED=False`.
2. [contracts.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/app/knowledge/contracts.py) — Added `EmbeddingModelUnavailableError(EmbeddingUnavailableError)`; extended `RAGMetadataFilter` with bounded multi-domain `domains: Optional[List[KnowledgeDomainEnum]]` (rejecting `[]`, non-lists, duplicates, `>6` entries, unsafe control chars, invalid domain names, and ambiguous simultaneous `domain` + `domains`, normalizing deterministically sorted enums + `effective_domains()`); added `RAGPerDomainDiagnostic`; extended `RAGRetrievalResult` with `diagnostic_code`, `requested_domains`, `domain_counts`, `per_domain_diagnostics`, `truncated`; extended `KnowledgeCollectionsOverview` with `embedding_model`, `embedding_status`, `embedding_diagnostic_code`, `embedding_dimension`.
3. [embeddings.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/app/knowledge/embeddings.py) — Added `DEFAULT_OLLAMA_EMBEDDING_MODEL = "all-minilm"`, `SUPPORTED_OLLAMA_API_MODES`, `EmbeddingCompatibilityStatusEnum.MODEL_UNAVAILABLE`, expanded `EmbeddingCompatibilityReport`, `_classify_ollama_http_error` (HTTP 404 / model-not-found -> `EmbeddingModelUnavailableError`), upgraded `LocalOllamaEmbeddingAdapter` to default batch `/api/embed` (`api_mode="embed"`) with explicit opt-in legacy `/api/embeddings` (`api_mode="embeddings"`) and zero silent response-key guessing, added `LocalOllamaEmbeddingAdapter.check_health()` and `verify_embedding_lifecycle(...)` checking `/api/tags`, Qdrant dimension compatibility, and optional inference without retrying outages or falling back to fixtures.
4. [__init__.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/app/knowledge/__init__.py) — Exported `DEFAULT_OLLAMA_EMBEDDING_MODEL`, `EmbeddingModelUnavailableError`, `RAGPerDomainDiagnostic`, `SUPPORTED_OLLAMA_API_MODES`, `verify_embedding_lifecycle`.
5. [retrieval.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/app/knowledge/retrieval.py) — Populated `requested_domains`, `domain_counts`, `per_domain_diagnostics`, chunk `chunk_id` deduplication, `EmbeddingConfigurationError` guard, and granular `diagnostic_code`s (`rag_disabled`, `embedding_unconfigured`, `embedding_configuration_error`, `embedding_model_unavailable`, `ollama_unavailable`, `ollama_timeout`, `qdrant_unavailable`, `qdrant_timeout`, `embedding_dimension_mismatch`, `empty_retrieval`, `ok`).
6. [storage.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/app/knowledge/storage.py) — Upgraded `_build_qdrant_filter` (`MatchValue` for 1 domain, `MatchAny` for >1 domains), `search_chunks` (multi-domain Python post-filter parity + deterministic `chunk_id` deduplication after `(-score, document_id, chunk_index, chunk_id)` sort), and `scroll_document_metadata_by_filters` (multi-domain payload parity).
7. [persistence.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/app/knowledge/persistence.py) — Added `_resolve_requested_domains`; supported `domains` in `KnowledgePersistenceRepositoryProtocol`, `PostgresKnowledgePersistenceRepository.list_documents` (`domain IN (:domain_0, ...)` parameterized SQL), `InMemoryKnowledgePersistenceRepository.list_documents`, and `ReadOnlyKnowledgeService.list_documents` (including composed Qdrant multi-domain metadata lookup, `requested_domains`, `domain_counts`, and embedding status propagation onto `KnowledgeCollectionsOverview`).
8. [correlation.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/app/threat_intelligence/correlation.py) — Added multi-domain `domains` support cleanly alongside `domain` on `correlate_detection_with_knowledge`, `correlate_alert_with_knowledge`, and `_correlate_subject_with_knowledge`, enforcing `domain`/`domains` non-conflict and preserving strict tenant/lineage/trust/lifecycle checks.
9. [rate_limit.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/app/core/rate_limit.py) — Implemented `build_rate_limit_scope(request, principal)` scoping Redis rate-limit keys by validated authenticated `principal.tenant_id` (`api:tenant:{tenant}:{user_id}:{path}`) so Tenant A cannot exhaust Tenant B's budget even under a shared `user_id`, while failing closed (`HTTP 403`) on malformed authenticated `tenant_id` and blocking query-parameter tenant spoofing bypasses.
10. [exceptions.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/app/core/exceptions.py) — Updated `not_found_handler` to attach machine-readable `"error_code": "rate_limit_exceeded"` (on HTTP `429`) and `"error_code": "authorization_failure"` (on HTTP `401`/`403`) on Phase 3 routes (`/api/v1/threat-intelligence`, `/api/v1/mitre`, `/api/v1/knowledge`) while preserving Phase 1/2 response envelopes cleanly.
11. [_phase3_common.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/app/api/v1/endpoints/_phase3_common.py) — Added distinct HTTP `503` `error_code` classification (`qdrant_unavailable`, `postgres_unavailable`, `feature_disabled`, `service_unavailable`) and credential-scrubbing sanitization for DB URIs (`PostgreSQL persistence dependency temporarily unavailable`).
12. [threat_intelligence.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/app/api/v1/endpoints/threat_intelligence.py) — Added `get_threat_intel_catalog_service()` dependency bound to `app.core.config.settings` and exported module `router`.
13. [mitre.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/app/api/v1/endpoints/mitre.py) — Added `get_mitre_catalog_service()` dependency bound to `app.core.config.settings` and exported module `router`.
14. [knowledge.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/app/api/v1/endpoints/knowledge.py) — Added `get_knowledge_service()` dependency, multi-domain `?domains=` query support (both CSV and repeated params) + precedence validation with `"error_code": "invalid_domain_filter"`, router-level cross-tenant rejection on `POST /retrieve` BEFORE service delegation, granular `result.diagnostic_code` error propagation, and exported module `router`.
15. [router.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/app/api/v1/router.py) — Mounted `/threat-intelligence`, `/mitre`, and `/knowledge` read-only routers (`30 -> 40` OpenAPI paths).

### Test Files Created (`1`) & Updated (`10`)
- **Created:** [test_day61_62_ollama_routers_multidomain.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/tests/test_day61_62_ollama_routers_multidomain.py) (`6` comprehensive unit, live Ollama+Qdrant integration, mounted API RBAC/rate-limit, multi-domain SQL/Qdrant/correlation, diagnostic, and migration governance tests).
- **Pre-Activation Assertions Updated (`10`, security/governance assertions preserved intact):**
  - Mounted router OpenAPI transition (`30` unmounted -> `40` with strict verify ONLY 10 approved Phase 3 routes added & zero mutation/Phase 4 routes): [test_day52_53_central_integration.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/tests/test_day52_53_central_integration.py), [test_day54_55_central_integration.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/tests/test_day54_55_central_integration.py), [test_day54_55_correlation_lifecycle_security.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/tests/test_day54_55_correlation_lifecycle_security.py), [test_day54_55_persistence_readiness_and_knowledge_api.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/tests/test_day54_55_persistence_readiness_and_knowledge_api.py), [test_day56_week8_security_calibration.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/tests/test_day56_week8_security_calibration.py), [test_day57_58_embedding_knowledge_reconciliation.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/tests/test_day57_58_embedding_knowledge_reconciliation.py), [test_day59_60_retrieval_isolation_correlation.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/tests/test_day59_60_retrieval_isolation_correlation.py).
  - Ollama default `/api/embed` (`{"embeddings": [[...]]}`) mocked transport updates + new multi-domain/diagnostic keys on `RAGRetrievalResult`: [test_day50_51_knowledge_ti_contracts.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/tests/test_day50_51_knowledge_ti_contracts.py), [test_day52_53_ti_mitre_knowledge_diagnostics.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/tests/test_day52_53_ti_mitre_knowledge_diagnostics.py), [test_day57_58_embedding_knowledge_reconciliation.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/tests/test_day57_58_embedding_knowledge_reconciliation.py), [test_day57_58_embedding_rag_security.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/tests/test_day57_58_embedding_rag_security.py), [test_day59_60_retrieval_isolation_correlation.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/tests/test_day59_60_retrieval_isolation_correlation.py).

---

## 3. Ollama Runtime Verification, Model Pull & Embedding Lifecycle Architecture

### Local Ollama Runtime State
- **Executable Path & Version:** `C:\Users\ACER\AppData\Local\Programs\Ollama\ollama.exe` (`0.40.21`), running headlessly via `ollama serve` on `127.0.0.1:11434`. *(Note: `ollama` is not on default PowerShell `PATH`, and running CLI when unstarted attempts GUI desktop init cleanly avoided by headless `ollama serve`.)*
- **Model Pulled & Inspected:** **`all-minilm:latest`** (`digest: 1b226e2802dbb772b5fc32a58f103ca1804ef7501331012de126ab22f67475ef`, `45,960,996` bytes).
  - `ollama show all-minilm` metadata: `architecture: bert`, `parameters: 23M`, `context length: 512`, `embedding length: 384`, `quantization: F16`, `capabilities: embedding`.
  - Live HTTP verification:
    - `GET http://127.0.0.1:11434/api/tags` -> `200`, `['all-minilm:latest']`
    - `POST http://127.0.0.1:11434/api/embed` (single & batch inputs) -> `200`, exact `384`-dimensional finite vectors matching `KNOWLEDGE_EMBEDDING_DIMENSION=384`
    - `POST http://127.0.0.1:11434/api/embeddings` (explicit `api_mode="embeddings"` opt-in compatibility) -> `200`, exact `384`-dimensional finite vectors

### Lifecycle & Safety Design
1. **Default Safe Configuration:** `Settings()` keeps `KNOWLEDGE_RAG_ENABLED=False`, `KNOWLEDGE_EMBEDDING_PROVIDER="unconfigured"`, `KNOWLEDGE_EMBEDDING_MODEL=""`, `KNOWLEDGE_EMBEDDING_DIMENSION=384`, `KNOWLEDGE_OLLAMA_API_MODE="embed"`. Zero automatic network calls happen when disabled or unconfigured.
2. **Explicit Contract Enforcement (No Silent Fallback):** `api_mode="embed"` targets `POST /api/embed` and requires `{"embeddings": [[...]]}` matching exact batch count; `api_mode="embeddings"` targets `POST /api/embeddings` requiring `{"embedding": [...]}`. Neither mode silently reinterprets the other's schema nor falls back to deterministic fixtures when live inference fails.
3. **Granular Failure Classification:** Connection errors/HTTP `>=500`/non-JSON -> `EmbeddingUnavailableError` (`ollama_unavailable`); timeouts -> `EmbeddingTimeoutError` (`ollama_timeout`); HTTP `404` or `"model ... not found"` or missing `/api/tags` entry -> `EmbeddingModelUnavailableError` (`embedding_model_unavailable`); empty/`[]`/`NaN`/`Inf`/`bool`/wrong dim (`768 vs 384`) -> `EmbeddingDimensionMismatchError` (`embedding_dimension_mismatch`).
4. **Live Qdrant `384d` End-to-End Verification:** Verified via `test_day61_62_live_ollama_all_minilm_and_qdrant_compatibility` against running Qdrant `127.0.0.1:6333` (`autosoc_day61_live_*`, `vector_size=384`, `Cosine`) ingesting multi-domain documents embedded via live Ollama `all-minilm`, retrieving both domains with multi-domain filter + `768d` mismatch guard (`KnowledgeCollectionMismatchError`), and deleting the temporary collection cleanly afterward (`QDRANT_COLLECTIONS= []`).

---

## 4. Approved Phase 3 Read-Only Router Activation (`40` OpenAPI Paths)

Mounted cleanly in [router.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/app/api/v1/router.py):
- **Threat Intelligence (`/api/v1/threat-intelligence/*`, `READ_ACCESS_ROLES`):**
  - `GET /api/v1/threat-intelligence/sources`
  - `GET /api/v1/threat-intelligence/iocs`
  - `GET /api/v1/threat-intelligence/iocs/{ioc_id}`
- **MITRE ATT&CK (`/api/v1/mitre/*`, `READ_ACCESS_ROLES`):**
  - `GET /api/v1/mitre/tactics`
  - `GET /api/v1/mitre/techniques`
  - `GET /api/v1/mitre/techniques/{technique_id}`
- **Knowledge (`/api/v1/knowledge/*`):**
  - `GET /api/v1/knowledge/status` (`READ_ACCESS_ROLES`)
  - `GET /api/v1/knowledge/documents` (`READ_ACCESS_ROLES`)
  - `GET /api/v1/knowledge/documents/{document_id}` (`READ_ACCESS_ROLES`)
  - `POST /api/v1/knowledge/retrieve` (`ANALYST_OR_HIGHER_ROLES` only; bounded read-only semantic query, zero generation/mutation)

Confirmed: **`40` total OpenAPI paths** (`30` Phase 1–2 + `10` Phase 3), zero `PUT`/`PATCH`/`DELETE`/admin/ingestion/Phase 4+ routes (`405` enforced cleanly), anonymous/forged Bearer -> `401`, `READ_ONLY` on `POST /retrieve` -> `403`, cross-tenant query/body filter -> `422`, cross-tenant doc UUID -> `404`.

---

## 5. Multi-Domain Retrieval Contract & Frontend Alignment

- **Filter Model (`RAGMetadataFilter`):** Accepts either singular `domain` or multi-domain `domains: List[KnowledgeDomainEnum]` (max `6`), case-insensitive input normalization + deterministic alphabetical `.value` sorting, rejecting `[]`, strings, unknown domains, duplicate entries, `>6` entries, unsafe control chars, and ambiguous simultaneous `domain` + `domains`.
- **Execution Stack:** `MatchAny` Qdrant filter pushdown + Python post-filter parity + `chunk_id` deduplication in [storage.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/app/knowledge/storage.py); parameterized SQL `domain IN (:domain_0, ...)` & InMemory/composed Qdrant parity in [persistence.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/app/knowledge/persistence.py); `per_domain_diagnostics`, `requested_domains`, `domain_counts` in [retrieval.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/app/knowledge/retrieval.py); multi-domain `GET /documents?domains=...` (CSV & repeated params) & `POST /retrieve` in [knowledge.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/app/api/v1/endpoints/knowledge.py); and multi-domain RAG correlation in [correlation.py](file:///C:/Users/ACER/Downloads/AutoSOC/backend/app/threat_intelligence/correlation.py).
- **Frontend Alignment Verified:** Inspected [day61-62_shreyash_implementation_report.md](file:///C:/Users/ACER/Downloads/AutoSOC/docs/security/integration/day61-62_shreyash_implementation_report.md), [embedding-provider-diagnostics-panel.tsx](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/features/knowledge/embedding-provider-diagnostics-panel.tsx), [types/index.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/types/index.ts), and [api.ts](file:///C:/Users/ACER/Downloads/AutoSOC/frontend/src/lib/api.ts): all backend response fields (`requested_domains`, `domain_counts`, `per_domain_diagnostics`, `truncated`, `diagnostic_code`, `embedding_model`, `embedding_status`, `embedding_diagnostic_code`, `embedding_dimension`) align 1-for-1 with Shreyash's frontend types and error classifiers. *(Note a slight schema difference documented: backend `RAGMetadataFilter` strictly rejects simultaneous `domain` + `domains` and explicit duplicate arrays in JSON payloads, whereas `validateRagQueryRequest` on frontend deduplicates repeated array items locally and never emits both fields together.)*

---

## 6. Tenant-Isolated Rate Limiting & Diagnostic Error Codes

- **Tenant Rate-Limit Isolation (`rate_limit.py`):** `build_rate_limit_scope` hashes authenticated principal tenant IDs as `api:tenant:{tenant_id}:{user_id}:{path}` when `principal.tenant_id` is set and falls back to `api:{user_id}:{path}` when unscoped (`None`), failing closed (`403`) on malformed tenant context. Verified by exhausting `(user_id="svc-shared", tenant_id="tenant-alpha")` to HTTP `429` (`Retry-After`, `error_code="rate_limit_exceeded"`) while `(user_id="svc-shared", tenant_id="tenant-beta")` succeeds (`200`), and proving query-param `?tenant_id=` spoofing cannot bypass `tenant-alpha`'s quota.
- **Machine-Readable Diagnostic Codes Surface:** Verified across endpoints without leaking raw tokens, Redis keys, or PostgreSQL DSNs/passwords:
  - `rag_disabled` / `feature_disabled` (`503` / `/status` `disabled`)
  - `ollama_unavailable` (`503`), `ollama_timeout` (`504`), `embedding_model_unavailable` (`503`), `embedding_dimension_mismatch` (`500`)
  - `qdrant_unavailable` (`503`), `qdrant_timeout` (`504`), `postgres_unavailable` (`503`, fixed sanitized message)
  - `invalid_domain_filter` (`422` on `/knowledge/documents`), `authorization_failure` (`401`/`403` on Phase 3 routes), `rate_limit_exceeded` (`429` on Phase 3 routes), `empty_retrieval` (`200` `status="empty"`), `qdrant_scroll_truncated_max_documents` (`truncated=True`).

---

## 7. Migration `013` / `014+` Evaluation Summary

- **Assessment Result:** **Neither Migration `013` nor Migration `014+` is required for Days 61–62 deliverables**, and **neither was created or executed**:
  - `MIGRATION_013_SPEC` (`users` + `audit_logs`, Decision `#6`) is unnecessary because `get_token_verifier()` remains a cleanly decoupled pluggable interface and no Days 61–62 runtime feature reads/writes `users` or SQL `audit_logs`.
  - `PHASE3_LOGICAL_TABLES` (`014+`) remain unnecessary for read-only `/threat-intelligence/*`, `/mitre/*`, and `/knowledge/*` execution under `TI_PERSISTENCE_ENABLED=False` and `TI_FEED_INGESTION_ENABLED=False`.
- **Verified Database State Post-Implementation:** Live PostgreSQL `current_schema()` contains the exact `12` Phase 2 tables (`alert_detection_links`, `alert_lifecycle_history`, `alerts`, `detection_lifecycle_history`, `detection_results`, `detections`, `event_enrichments`, `incident_alerts`, `incident_lifecycle_history`, `incidents`, `normalized_events`, `raw_event_envelopes`), `Base.metadata.tables` count = `12`, and `backend/app/db/migrations/` contains the exact `12` immutable `.sql` files (`001`–`012`).

---

## 8. Post-Final-Edit Verification Evidence

| Command / Check | Scope | Outcome | Timing / Notes |
|---|---|---|---|
| `.\.venv\Scripts\python.exe -m compileall -q app tests` | All backend modules & tests | **Passed (`Exit 0`)** | Run after final edit |
| `pytest tests/test_phase1_hardening_day14.py tests/test_day61_62_ollama_routers_multidomain.py -v --tb=short` | Phase 1 HTTP contract + Days 61–62 suite | **`12 passed, 0 failed`** | `21.81s`; includes live Ollama `all-minilm` `384d` + live Qdrant `384d` round-trip |
| `pytest tests -q -rs --tb=short` | Entire backend suite | **`1,158 passed, 1 failed`** | `739.33s (0:12:19)`; single failure is tracked stochastic Day 41 async race `test_day41_pg_concurrent_duplicates_and_rollback_isolation` (`D56-08`/`INT54-05`) |
| `pytest tests/test_day41_concurrency_hardening.py tests/test_day61_62_ollama_routers_multidomain.py -v --tb=short` | Standalone Day 41 + Days 61–62 | **`13 passed, 0 failed`** | `51.45s` (`7/7` Day 41 + `6/6` Days 61–62) |
| Combined Phase 3 Suites (`15` files: `test_day50_51..test_day61_62`) | All Phase 3 backend tests | **`161 passed, 0 failed`** | `89.45s` (`132` upstream `httpx` warnings) |
| `.\.venv\Scripts\python.exe verify.py` | Live Postgres, Redis, Qdrant, Kafka | **`4/4 OK` (`Exit 0`)** | PG `154.58ms`, Redis `1.38ms`, Qdrant `13.21ms`, Kafka `3.62ms` |
| `GET http://127.0.0.1:11434/api/tags` & `GET http://127.0.0.1:6333/collections` | Live Ollama & Qdrant cleanliness | **`['all-minilm:latest']` / `collections: []`** | Clean Qdrant teardown confirmed |
| OpenAPI, Defaults, Schema & Hygiene Check | `main.app`, `Settings()`, Postgres, `git diff --check` | **`40` OpenAPI paths, `12` PG tables, `12` SQLs, flags `False`, `Exit 0`** | Zero Phase 4 routes or credential leaks |

---

## 9. Remaining Limitations & Advisory Recommendations for Days 63–64 *(Advisory Only)*

### Known Limitations
1. **Default Configuration Remains Disabled Safely:** With `KNOWLEDGE_RAG_ENABLED=False`, `KNOWLEDGE_EMBEDDING_PROVIDER="unconfigured"`, and `KNOWLEDGE_EMBEDDING_MODEL=""`, `/knowledge/documents` and `/knowledge/retrieve` return `503` fail-closed until an environment explicitly sets `KNOWLEDGE_RAG_ENABLED=True`, `KNOWLEDGE_EMBEDDING_PROVIDER="local_ollama"`, and `KNOWLEDGE_EMBEDDING_MODEL="all-minilm"`.
2. **CORS `Retry-After` Header Visibility (Cross-Origin Browsers):** `backend/main.py` (`CORSMiddleware.expose_headers`) currently exposes `["X-Request-ID", "X-Correlation-ID"]`; browser clients calling `localhost:8000` directly from `localhost:3000` on `429` cannot read `Retry-After` via JavaScript unless `"Retry-After"` is added or same-origin proxying is used (matching Shreyash's Day 61–62 observation).
3. **Unscoped Token Rate-Limit Bucketing:** For tokens without `principal.tenant_id`, rate limiting cleanly keys by `(principal.user_id, path)` (`api:{user_id}:{path}`) so query-param `?tenant_id=` cannot bypass quotas; cross-tenant principals always require `principal.tenant_id` populated once Decision `#6` auth ships.
4. **Live Neural Retrieval Benchmark Scope:** `test_day61_62_live_ollama_all_minilm_and_qdrant_compatibility` verified real end-to-end `all-minilm` (`384d`) embedding generation and multi-domain Qdrant round-trip retrieval over controlled synthetic documents; larger curated ATT&CK / playbook / advisory ranking quality calibration awaits curated corpus population.
5. **Stochastic Day 41 Concurrency Race:** Pre-existing `test_day41_pg_concurrent_duplicates_and_rollback_isolation` (`assert 0 == 2`) flaked once during the 1,159-test sequential run and passed cleanly (`7/7`) standalone.

### Advisory Recommendations for Days 63–64 *(Not Implemented)*
1. **Expose `Retry-After` in CORS (`backend/main.py`) & Land Shared Branch Integration (Day 63):** During Week 9 central integration, merge `origin/develop` (`ad3e6be`), DJ's Days 61–62 backend changes, and Shreyash's Days 61–62 frontend changes, and add `"Retry-After"` to `CORSMiddleware.expose_headers` cleanly.
2. **Decision `#6` + Migration `013`/`014+` Scheduling (Days 63–64):** When project owner explicitly authorizes persistent TI/Knowledge SQL storage (`TI_PERSISTENCE_ENABLED`) or database-backed auth (`013` `users`/`audit_logs`), verify Migration `013` and `014+` DDL cleanly against `PostgresKnowledgePersistenceRepository` (`domain IN (...)` + composed Qdrant queries) before enabling live catalog endpoints in staging.
3. **Curated Multi-Domain Corpus & Live Retrieval Quality Calibration (Day 64):** Ingest an expanded non-sensitive reference dataset across all 6 `KnowledgeDomainEnum` domains using Ollama `all-minilm` (`384d`) into `autosoc_knowledge_v1` to benchmark `top_k`, `min_score`, and `per_domain_diagnostics` latency end-to-end.
