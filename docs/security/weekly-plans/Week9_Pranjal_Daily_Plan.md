# AutoSOC — Week 9 Daily Implementation Plan (Pranjal: Threat Intelligence, MITRE ATT&CK, Corpus Security & RAG Evaluation)

**Status:** `DAYS_57_58_COMPLETED | DAYS_59_63_PLANNED`
**Owner:** Pranjal *(Cybersecurity Pipeline, Threat Intelligence, IOC Processing, MITRE ATT&CK Validation, Curated Knowledge Security, Adversarial QA & Deterministic Security Evaluation)*
**Phase / Roadmap Position:** Phase 3 — Threat Intelligence and Knowledge Layer *(Weeks 8–11, Days 50–77)* | **Week 9 (Days 57–63)** *(Continuing immutable 36-week roadmap and 2+2+2+1 cadence)*
**Verified Integrated Baseline:** `develop` @ `aff1879` (`merge: integrate AutoSOC Day 56` over `d21bc97` / `878bc90`, integrating `feature/pranjal/day56` `ae37da8` and `origin/feature/shreyash/day56` `e531bf0` over `0b94258`)
**Prior Week Plans & Reports:** [Week8_Pranjal_Daily_Plan.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/weekly-plans/Week8_Pranjal_Daily_Plan.md) | [day56_pranjal_implementation_report.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/integration/day56_pranjal_implementation_report.md) | [day56_week8_integration_report.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/integration/day56_week8_integration_report.md)

> **Scope & Governance Discipline:** Work in Week 9 remains strictly within **Phase 3 (Threat Intelligence and Knowledge Layer, Days 50–77)**. Approved Phase 2 migrations (`001`–`012`), `12` ORM tables, `30` mounted OpenAPI routes, default disabled flags (`TI_ENABLED=False`, `TI_FEED_INGESTION_ENABLED=False`, `TI_PERSISTENCE_ENABLED=False`, `KNOWLEDGE_RAG_ENABLED=False`, `KNOWLEDGE_EMBEDDING_PROVIDER="unconfigured"`, `LLM_ENABLED=False`, `SIGMA_DETECTION_ENABLED=False`, `WEEK7_ALERT_ORCHESTRATION_ENABLED=False`), and protected governance files (`ChangeLog.md`, `Decisions.md`, `Flow.md`, `Week8_DJ_Daily_Plan.md`, `Week8_Shreyash_Daily_Plan.md`) remain untouched. Zero Phase 4+ features (LLM triage/summaries, LangGraph, multi-agent runtime, ML/SHAP scoring, Neo4j, SOAR, automated containment, OpenAI) or unapproved `013`/`014+` DDL migrations are permitted.

---

## 1. Phase 3 and Week 9 Objectives (Days 57–63)

Building on Week 8's accepted/conditionally-ready TI/IOC, MITRE ATT&CK (`REQ-OUTPUT-004`), curated playbook, Qdrant payload security, read-only correlation, and contract reconciliation foundation (`aff1879`), Pranjal's Week 9 objectives are:

1. **Embedding Compatibility & Corpus Trust Isolation (Day 57):** Verify local embedding readiness/failure semantics (`inspect_embedding_compatibility`, dimension parity, unavailable/timeout/malformed-payload fail-closed behavior) without fabricating live neural inference, and enforce independent `is_untrusted_data`, `is_expired`, `revoked`, provenance, conflict, 13-key forbidden payload blocking, JSON nesting limits (`32`/`64`), and retrieval filter invariants across MITRE ATT&CK, synthetic IOC, and curated playbook corpora.
2. **Query-Time RAG Retrieval Security & Provenance Grounding (Day 58):** Stress-test the read-only `POST /api/v1/knowledge/retrieve` and `RAGRetrievalService.retrieve` contract against adversarial queries, control/Bidi chars, secret strings, invalid `top_k` / ATT&CK (`REQ-OUTPUT-004`) / filter inputs, missing attribution, infrastructure failures, and no-write/zero-LLM invariants.
3. **Controlled Multi-Domain Corpus & Detection-to-RAG Grounding Audit (Days 59–60 — Planned):** Audit deduplicated multi-domain corpus ingestion parity and read-only detection/alert correlation grounding against retrieved chunks without LLM synthesis.
4. **Gated Live Route/SQL Security Verification & Week 9 Closeout (Days 61–63 — Planned):** Contingent on Project-Owner authorization (`013` Decision `#6`, `014+` DDL, Phase 3 router mounting) and local Ollama readiness, verify live SQL+Qdrant+HTTP security gates and prepare Week 9 security evaluation handoff into Week 10.

---

## 2. Week 9 Day-by-Day Schedule (Days 57–63)

### Day 57 — Embedding Compatibility, Corpus Security and Trust Isolation `[COMPLETED]`
- **Objective:** Validate security and dimensional compatibility of curated MITRE ATT&CK, synthetic IOC context, and playbook corpora under the configured/fixture local embedding layer (`app/knowledge/embeddings.py`, `storage.py`, `ingestion.py`, `contracts.py`).
- **Tasks:**
  1. Audit `inspect_embedding_compatibility`, `build_embedding_adapter`, `DeterministicFixtureEmbeddingAdapter`, and `LocalOllamaEmbeddingAdapter` for provider/model state, expected vs observed dimensions, model-unavailable/timeout handling, malformed JSON/NaN/dimension-mismatch rejection, and zero fabricated live results.
  2. Validate independent trust & lifecycle isolation (`is_untrusted_data`, `is_expired`, `revoked`, provenance, `source_version`, `is_operational_eligible`, cross-source conflict separation) across curated MITRE documents, synthetic IOC context documents, and curated playbooks from ingestion through chunking, embedding, Qdrant upsert/search, retrieval, and persistence DTO conversion.
  3. Confirm all `13` `FORBIDDEN_KNOWLEDGE_PAYLOAD_KEYS`, cycle-safe recursive depth-`64` key scanning, `MAX_PHASE3_JSON_DEPTH = 32`, Bidi/zero-width stripping, secret redaction, and safe diagnostics using existing shared modules without duplicating validators.
  4. Validate retrieval filters (`exclude_expired`, `exclude_revoked`, `exclude_untrusted`, `domain`, `mitre_technique`, `mitre_tactic`, `ioc_type`, `verdict`) and document any contract gaps with DJ/Shreyash (`domains`, `ioc_ref`, SQL chunk-tag composition).
  5. Add deterministic Day 57 evaluation & security tests.
- **Relevant Modules & Files:** `backend/app/knowledge/{contracts,embeddings,storage,ingestion,persistence}.py`, `backend/app/core/threat_sanitization.py`, `backend/app/mitre/{knowledge,knowledge_adapter}.py`, `backend/app/threat_intelligence/{knowledge_contracts,playbook_contracts,correlation,ioc_lifecycle}.py`, `backend/tests/test_day57_58_embedding_rag_security.py`.
- **Dependencies:** DJ's Day 51–56 embedding/storage/persistence modules; host Ollama status (`127.0.0.1:11434/api/tags`) and Project-Owner flags.
- **Deliverables:** Day 57 embedding compatibility & corpus security test suite, trust/lifecycle isolation evidence, retrieval filter validation results, and Day 57 evaluation summary inside [day57-58_pranjal_implementation_report.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/integration/day57-58_pranjal_implementation_report.md).
- **Acceptance Criteria:** Zero silent promotion of untrusted/unknown/expired/revoked records or multi-source conflicts; `13/13` forbidden keys blocked; `32`/`64` depth limits intact; no fabricated live embedding metrics.
- **Required Tests:** `test_day57_*` cases in `backend/tests/test_day57_58_embedding_rag_security.py` + combined Week 8 (`119`) & isolated live Qdrant round-trips.

### Day 58 — Query-Time RAG Retrieval Security and Provenance Grounding `[COMPLETED]`
- **Objective:** Stress-test the read-only `POST /api/v1/knowledge/retrieve` and `RAGRetrievalService.retrieve` query boundary and prove results remain source-grounded evidence without LLM synthesis or side-effect mutations.
- **Tasks:**
  1. Stress-test `RAGQueryRequest`, `RAGRetrievalService`, and unmounted `POST /api/v1/knowledge/retrieve` against empty/whitespace queries, >`1000`-char queries, Bidi/zero-width chars, C0/C1 control chars, embedded secrets/Bearer tokens, HTML/script fragments, prompt-injection payloads, unknown filter keys (`extra="forbid"`), malformed ATT&CK/source IDs, invalid `top_k` (`0`, `-1`, `bool`, `float`, `21 > 20`, `51 > 50`) and `min_score`, and oversized request payloads.
  2. Validate `REQ-OUTPUT-004` enforcement across `mitre_technique` / `mitre_tactic` filters and document cross-team `RAGMetadataFilter` contract gaps (`domains`, `ioc_ref`, unknown-syntax ATT&CK IDs like `T9999` vs `MitreAttackKnowledgeBase` catalog check).
  3. Audit full provenance grounding across Qdrant chunk payloads, SQL document metadata, `source_id`, `source_version`, `collection_name`, lifecycle/trust flags, and similarity `score` without invented provenance or scores.
  4. Prove strict read-only & zero-LLM invariants across retrieval and correlation (zero DB/Qdrant writes, zero Phase 2 alert/detection/incident mutations, zero playbook executions, zero LLM calls or generated narrative answers).
  5. Test controlled failure scenarios (disabled/unconfigured RAG, Ollama unavailable/timeout, Qdrant unavailable/timeout, SQL repo error, missing attribution, invalid filter, vector dimension mismatch, empty match, mixed trust, conflicting multi-source evidence).
- **Relevant Modules & Files:** `backend/app/knowledge/{contracts,retrieval,storage,persistence}.py`, `backend/app/api/v1/endpoints/knowledge.py`, `backend/app/threat_intelligence/correlation.py`, `backend/tests/test_day57_58_embedding_rag_security.py`.
- **Dependencies:** Coordination with DJ (unmounted `knowledge.py` & `RAGMetadataFilter` contract alignment) and Shreyash (frontend passive rendering & error states).
- **Deliverables:** Day 58 query-time security & failure-boundary test suite, evaluation matrix, and [day57-58_pranjal_implementation_report.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/integration/day57-58_pranjal_implementation_report.md).
- **Acceptance Criteria:** Fail-closed query validation, honest `503`/`504`/`422`/`500`/`401`/`403` failure classification (never `EMPTY`), source-grounded chunks, zero raw secret leaks, zero LLM synthesis.
- **Required Tests:** `test_day58_*` cases in `backend/tests/test_day57_58_embedding_rag_security.py`, `compileall`, Week 8 (`119`), Phase 2 regressions, and full backend suite where practical.

### Day 59 — Multi-Domain Corpus Consistency & Retrieval Poisoning Resistance `[PLANNED — NOT STARTED]`
- **Objective:** Audit deterministic cross-domain (`mitre_attack`, `ioc_context`, `threat_playbook`, `detection_guidance`) ingestion deduplication, chunk-to-SQL reconciliation parity, and resistance to indirect retrieval-context poisoning across mixed corpora.
- **Planned Tasks:** Run deterministic multi-domain indexing calibration fixtures (mocked + isolated live Qdrant), test indirect prompt-injection & secret-stuffing resilience across mixed ranked top-k results, verify conflicting IOC evidence never aggregates into elevated operational evidence during RAG correlation, and coordinate `domains` / `ioc_ref` / `REQ-OUTPUT-004` catalog validation updates with DJ.
- **Modules:** `app/knowledge/{ingestion,persistence,retrieval}.py`, `app/mitre/knowledge_adapter.py`, `app/threat_intelligence/{playbook_contracts,staged_ingestion,correlation}.py`.
- **Dependencies:** DJ's Week 9 corpus indexing & `RAGMetadataFilter` alignment; local Ollama availability if live embeddings are tested.
- **Deliverables:** Multi-domain poisoning resistance tests & deduplication/reconciliation security note.
- **Acceptance Criteria:** Zero duplicate chunk drift, zero secret/raw-telemetry escape across multi-domain queries, `100%` conservative conflict isolation.
- **Tests:** Focused Day 59 multi-domain security suite + Week 8 regression.

### Day 60 — Read-Only Detection & Alert Correlation RAG Grounding Evaluation `[PLANNED — NOT STARTED]`
- **Objective:** Verify end-to-end read-only correlation grounding between Phase 2 detections/alerts/Sigma rules and retrieved Phase 3 Qdrant evidence chunks without mutating Phase 2 contracts or invoking LLMs.
- **Planned Tasks:** Evaluate Sigma-to-ATT&CK-to-Playbook/IOC retrieval correlation precision on curated deterministic fixtures, ensure `EXACT_IOC_MATCH` vs `WEAK_CONTEXTUAL_ASSOCIATION` separation holds with live/mocked RAG chunks, and confirm unverified/expired/revoked retrieved chunks stay quarantined from actionable correlation lists.
- **Modules:** `app/threat_intelligence/correlation.py`, `app/mitre/knowledge.py`, `app/knowledge/retrieval.py`.
- **Dependencies:** Pranjal/DJ Day 59 corpus indexing alignment.
- **Deliverables:** Day 59–60 individual implementation report + deterministic correlation grounding matrix.
- **Acceptance Criteria:** Zero Phase 2 mutation, zero hallucinated ATT&CK IDs, zero LLM triage output.
- **Tests:** Day 59–60 evaluation suite, Phase 2 Sigma/detection/alert closure regression.

### Day 61 — Live-Vector Embedding & Retrieval Relevance Calibration `[PLANNED — NOT STARTED]`
- **Objective:** Contingent on host Ollama runtime readiness (`nomic-embed-text` / `all-minilm`), calibrate live vector retrieval quality, chunk size sensitivity, and live timeout/malformed fallback paths.
- **Planned Tasks:** Execute bounded live Ollama probe & Qdrant vector dimension verification against curated playbooks/ATT&CK fixtures, measure deterministic top-k hit-rate on labeled security queries (reporting `NOT_MEASURED` if Ollama remains blocked), and re-verify `FORBIDDEN_KNOWLEDGE_PAYLOAD_KEYS` on live indexed payloads.
- **Modules:** `app/knowledge/{embeddings,storage,retrieval}.py`.
- **Dependencies:** External host Ollama daemon running with approved local model.
- **Deliverables:** Live vs fixture retrieval benchmark note & adversarial payload verification.
- **Acceptance Criteria:** Exact dimension parity, zero fabricated metrics if offline, clean ephemeral Qdrant teardown.
- **Tests:** Live-gated Ollama/Qdrant calibration checks + mocked fault injection.

### Day 62 — Gated SQL/API End-to-End Security & RBAC Boundary Audit `[PLANNED — NOT STARTED]`
- **Objective:** Contingent on explicit Project-Owner approval of Decision `#6` (`013`), Migration `014+`, and Phase 3 router mounting, verify end-to-end HTTP RBAC, SQL-to-Qdrant reconciliation, and query-filter parity across mounted endpoints.
- **Planned Tasks:** Audit mounted `/api/v1/threat-intelligence/*`, `/api/v1/mitre/*`, `/api/v1/knowledge/*` (`401`/`403`/`422`/`429`/`503`/`504`), confirm `exclude_untrusted`/`REQ-OUTPUT-004` HTTP query enforcement, and verify live frontend passive rendering alongside Shreyash (if mounted; otherwise verify isolated FastAPI `TestClient` router contracts).
- **Modules:** `app/api/v1/endpoints/{threat_intelligence,mitre,knowledge}.py`, `app/threat_intelligence/persistence.py`, `app/knowledge/persistence.py`.
- **Dependencies:** Project-Owner authorizations (`013`/`014+`/mounts), DJ DB readiness, Shreyash live route alignment.
- **Deliverables:** Day 61–62 individual implementation & API security verification report.
- **Acceptance Criteria:** Fail-closed RBAC & allowlists, zero secret leaks in HTTP errors, zero unapproved DDL or Phase 4 features.
- **Tests:** API security/RBAC matrix + full Phase 2 & Week 8–9 regression checks.

### Day 63 — Week 9 Security Calibration Closeout & Week 10 Readiness Audit `[PLANNED — NOT STARTED]`
- **Objective:** Complete Week 9 end-to-end security calibration across embedding compatibility, multi-domain RAG retrieval, provenance grounding, and Phase 2 conservation for central Week 9 closeout.
- **Planned Tasks:** Re-run full Day 57–63, Week 8 (`Days 50–56`), Day 9–15, and Phase 2 / full backend suites; compile measured Week 9 deterministic evaluation telemetry; record unresolved blockers & Day 64–65 advisory handoff into Week 10.
- **Modules:** Full Phase 3 backend security & knowledge suites.
- **Dependencies:** DJ & Shreyash Day 57–62 outputs.
- **Deliverables:** Day 63 Week 9 Pranjal closeout report and Week 10 security readiness checklist.
- **Acceptance Criteria:** All executable Week 8–9 security checks green (`0` relaxed assertions), honest live-vs-mocked separation, immutable Phase 2 & 36-week roadmap intact.
- **Tests:** Full backend pytest suite + targeted Week 8–9 security matrix + `compileall` + `verify.py`.

---

## 3. Security Evaluation & Unresolved Dependency Baseline *(Pre-Day 57–58)*

1. **External Infrastructure Blockers Inherited from Week 8 Closeout (`aff1879`):**
   - Host Ollama daemon (`127.0.0.1:11434/api/tags`) timed out (`D56-06`/`D56-15`), and `KNOWLEDGE_EMBEDDING_PROVIDER="unconfigured"` by default. Live neural embedding inference and live neural retrieval P/R remain unverified (`DeterministicFixtureEmbeddingAdapter` + `httpx.MockTransport` used for offline/mock tests).
2. **Project-Owner Governance Approvals Pending (`D56-07`):**
   - Migration `013` (`Decision #6`), Migration `014+` (`TI_PERSISTENCE_ENABLED`), Phase 3 router mounting (`30` OpenAPI routes frozen), and live external TI feed activation remain disabled/unapproved.
3. **Coordinated Cross-Team Contract Items Identified During Day 57–58 Audit (Not Modified Locally):**
   - `RAGMetadataFilter` (`app/knowledge/contracts.py:586`) currently defines singular `domain` rather than plural `domains` and lacks `ioc_ref` (`extra="forbid"` rejects them cleanly); `mitre_technique`/`mitre_tactic` check regex syntax (`^T\d{4}(?:\.\d{3})?$` / `^TA\d{4}$`) rather than `MitreAttackKnowledgeBase` catalog membership (so unknown syntax-valid IDs like `T9999` pass schema and yield `EMPTY` unless validated in endpoints/service).
   - `RAGQueryRequest.query` (`contracts.py:177`) rejects control/Bidi/zero-width bytes and redacts inline secrets via `_scrub_secret_text`, while HTML tags (`<script>`) are left for passive inert handling rather than stripped on query ingress.
   - `PostgresKnowledgePersistenceRepository.list_documents` filters SQL-owned columns (`domain`, `source_id`, `search`, `exclude_*`) while omitting chunk-payload filters (`mitre_technique`, `mitre_tactic`, `ioc_ref`) queued for Week 9 Qdrant composition (`D56-25`).
   - Inherited Phase 2 Day 41 stochastic concurrency race (`D56-08`/`D56-23`) remains documented untouched in Phase 2.

---

## 4. Actual Completion Evidence & Deviations *(Days 57–58)*

- **Completed Test & Verification Runs (`develop @ aff1879`):**
  - `.\.venv\Scripts\python.exe -m compileall -q app tests`: Exit `0` (`0` errors).
  - Focused Day 57–58 suite (`tests/test_day57_58_embedding_rag_security.py`): **`7 passed, 17 warnings in 26.04s`** (`0` failed, `0` skipped, Exit `0`; includes `1` isolated live Qdrant test and `6` offline/mocked tests; warnings from pinned `qdrant-client`/`httpx`).
  - Combined Week 8 + Week 9 (`11` files, Days 50–58): **`126 passed, 77 warnings in 66.21s (0:01:06)`** (`0` failed, `0` skipped, Exit `0`).
  - Targeted Day 9–15 + Phase 2 closure (`22` DJ files): **`265 passed in 430.00s (0:07:10)`** (`0` failed, `0` skipped, Exit `0`).
  - Full backend suite (`pytest tests -q -rs --tb=short`): **`1,135 passed, 3 skipped, 77 warnings in 1637.72s (0:27:17)`** (`0` failed, Exit `0`; `3` skips were `tests/test_day42_week6_verification.py:946: Live PostgreSQL unavailable for Day 42 verification` under full-run load, whereas `dj22` passed `test_day42_week6_verification.py` cleanly inside `265 passed`).
  - Infrastructure (`verify.py` pre & post): Postgres (`130.3ms` / `124.55ms`), Redis (`1.73ms` / `1.82ms`), Qdrant (`11.91ms` / `8.48ms`), Kafka (`3.01ms` / `3.41ms`); Qdrant `collections: []` pre & post; single Ollama check (`127.0.0.1:11434/api/tags`) timed out (`The operation has timed out`).
  - Governance probe: `12` immutable SQL migrations (`001..012`), `12` ORM tables, `30` OpenAPI routes, all sensitive flags `False` (`KNOWLEDGE_EMBEDDING_PROVIDER='unconfigured'`, `KNOWLEDGE_EMBEDDING_DIMENSION=384`).
- **Observed Deviations / Cross-Team Findings Logged (Zero Edits to DJ/Shreyash Files):**
  - `build_knowledge_persistence_records` (`app/knowledge/persistence.py:393`) passes multiline `document.content[:512]` to `sanitize_and_validate_text` (`app/threat_intelligence/persistence.py:184`), which enforces single-line `has_unsafe_control_chars` and raises `ValueError: summary contains disallowed control characters` on real multiline MITRE/Playbook/IOC docs; characterized in tests and coordinated with DJ.
  - Coordinated `RAGMetadataFilter` contract gaps (`domains` plural & `ioc_ref` unsupported `extra="forbid"`, unknown syntax-valid ATT&CK IDs like `T9999` passing regex vs catalog check, HTML tags left as passive plaintext on `query`), documented in [day57-58_pranjal_implementation_report.md](file:///c:/Users/ASUS%20Vivobook/Desktop/AutoSoc/docs/security/integration/day57-58_pranjal_implementation_report.md).
