# AutoSOC — Week 10 Daily Implementation Plan (DJ: Threat Intelligence & Knowledge Layer Governance, Diagnostics & Reliability)

**Document Status:** `ACTIVE — Day 64 COMPLETED (VERIFIED) | Days 65–70 PROPOSED (AWAITING PROJECT OWNER APPROVAL)`
**Owner:** DJ *(Backend Architecture, PostgreSQL Design, Qdrant Vector Infrastructure, Ollama Embedding Integration, Reliability & DevOps)*
**Phase / Roadmap Position:** Phase 3 — Threat Intelligence and Knowledge Layer *(Weeks 8–11, Days 50–77; Current Week: Week 10, Days 64–70)*
**Starting Git Baseline:** `feature/dj/day63-64` *(branched from accepted `develop` @ `61489fe` integrating `origin/integration/day61-62` @ `7cebe66`)*
**Scope Constraint:** Preserves the immutable 36-week, 11-phase roadmap strictly (`Weeks 8–11 = Phase 3`: `Week 8 = Days 50–56`, `Week 9 = Days 57–63`, `Week 10 = Days 64–70`, `Week 11 = Days 71–77`). Day 64 begins Week 10 conservatively without inventing unapproved Week 10–11 features, without introducing Phase 4+ capabilities (`LLM_ENABLED=False`, no LangGraph, ML/SHAP, Neo4j, SOAR, or OpenAI), without creating unapproved `013` / `014+` DDL migrations (`001`–`012` immutable), without enabling external live TI feed polling or signed STIX ingestion (`TI_FEED_INGESTION_ENABLED=False`, `TI_PERSISTENCE_ENABLED=False`), and keeping `KNOWLEDGE_RAG_ENABLED=False`, `KNOWLEDGE_EMBEDDING_PROVIDER="unconfigured"`, and `KNOWLEDGE_EMBEDDING_MODEL=""` by default.

---

## 1. Roadmap Boundary Confirmation (`Weeks 8–11`)

1. **Approved 36-Week Roadmap Preservation:** `docs/research/research-plan.md`, `Week8_DJ_Daily_Plan.md`, `Week9_DJ_Daily_Plan.md`, and integrated reports (`day56_week8_integration_report.md`, `Day61-62_Central_Integration_Report.md`) establish `Phase 3` across `Weeks 8–11` (`Days 50–77`):
   - **Week 8 (`Days 50–56`):** Threat Intelligence & Knowledge Layer foundation (`COMPLETED`).
   - **Week 9 (`Days 57–63`):** Embedding calibration, retrieval composition, Ollama provider integration, mounted read-only Phase 3 API (`40` OpenAPI routes), and Week 9 closeout (`Day 63` completes Week 9).
   - **Week 10 (`Days 64–70`):** Kicks off on `Day 64` (continuation of approved Phase 3 hardening, diagnostic precision, and PO-gated readiness assessment; explicit `Days 65–70` scope requires Project Owner review/confirmation before implementation).
   - **Week 11 (`Days 71–77`):** Reserved for final Phase 3 consolidation & acceptance handoff.
2. **Pre-Week-10 Missing Plan Record:** Prior to `Day 64`, no `Week10_DJ_Daily_Plan.md` existed in `docs/security/weekly-plans/`. Therefore, only **Day 64** *(explicitly authorized under the combined Day 63–64 kickoff cycle)* is marked active below; **Days 65–70** are documented strictly as `[PROPOSED — AWAITING PROJECT OWNER APPROVAL]` proposals aligned to `Day61-62_Central_Integration_Report.md` §27.

---

## 2. Week 10 Schedule Overview (`Days 64–70`)

| Day | Title & Focus | Status |
|---|---|---|
| **Day 64** *(Week 10, Day 1)* | Week 10 Kickoff: Embedding Compatibility & `observed_dimension` Contract Audit, Migration `013`/`014+` Freeze Confirmation & Deferred STIX/TI Boundary Verification | `COMPLETED (VERIFIED)` |
| **Days 65–66** *(Week 10, Days 2–3)* | Optional PO-Gated `observed_dimension` Mismatch Enrichment, Migration `013`/`014` Execution Packet Review & Expanded Neural Calibration Preparation | `PROPOSED — AWAITING PROJECT OWNER APPROVAL` |
| **Days 67–68** *(Week 10, Days 4–5)* | Cross-Developer Sync (`Pranjal` Offline MITRE/STIX Validation + `Shreyash` Diagnostics/Auth UI Sync) & Retrieval Calibration Hardening | `PROPOSED — AWAITING PROJECT OWNER APPROVAL` |
| **Day 69** *(Week 10, Day 6)* | Full Backend, Infrastructure & Frontend Pre-Integration Audit (`Week 10`) | `PROPOSED — AWAITING PROJECT OWNER APPROVAL` |
| **Day 70** *(Week 10, Day 7)* | Week 10 Central Integration & Closeout Preparation (`Days 64–70`) | `PROPOSED — AWAITING PROJECT OWNER APPROVAL` |

---

## 3. Detailed Day-Wise Plan

## Day 64 (Project Week 10, Day 1) — Week 10 Kickoff, Diagnostic Precision & Governance Freeze `[COMPLETED]`

### Inherited Baseline Carrying Forward from Day 63 (Week 9 Closeout)
- `QdrantService.connect()` separates startup connection readiness (`INFRA_CONNECT_TIMEOUT_SECONDS = 3.0s`) and health probing (`INFRA_HEALTH_TIMEOUT_SECONDS = 2.0s`) from operational `AsyncQdrantClient` request timeout (`QDRANT_OPERATION_TIMEOUT_SECONDS = 15.0s`), with SDK-wrapped timeout chains (`ResponseHandlingException` -> `httpx.ReadTimeout` / `httpcore.ReadTimeout`) classified accurately as `ErrorCategory.DEPENDENCY_TIMEOUT` / `KnowledgeStorageTimeoutError` without silent retry fallbacks.
- Host external process state (`PID 19476` / `PID 26004` `uvicorn :8000` running `autosoc-ingestion-workers` against shared Docker Kafka/Postgres and `PID 26200` Node Next.js `:3000`) audited non-destructively without terminating external processes.

### Approved Day 64 Objectives & Tasks
1. **Task A — Week 10 Kickoff Governance & Daily Plan Establishment (`Week10_DJ_Daily_Plan.md`):**
   - Document exact Week 9 -> Week 10 boundary (`Day 63` closes Week 9; `Day 64` starts Week 10) without inflating unapproved Week 10 tasks or pulling Phase 4+ features forward.
2. **Task B — Embedding Compatibility & `observed_dimension` Audit (`backend/app/knowledge/embeddings.py`, `persistence.py`, `contracts.py`):**
   - Verify local Ollama `v0.40.21` (`all-minilm:latest` `384d` and `nomic-embed-text:latest` `768d`), `/api/embed` and `/api/embeddings` compatibility, and explicit dimension-mismatch handling:
     - When `verify_embedding_lifecycle` completes an adapter call matching configured dimension (`384d`) against a mismatched `qdrant_expected_dimension` (`768d`), `observed_dimension=384` is explicitly populated on `EmbeddingCompatibilityReport`.
     - When `adapter.embed_texts()` aborts fail-closed via `EmbeddingDimensionMismatchError` (e.g., `nomic-embed-text` `768d` against configured `384d`), the Day 57–58 security test `test_day57_58_embedding_rag_security.py:474` explicitly asserts `rep_dim.observed_dimension is None` while `"768"` and `documented_reference_dimension=768` appear in the report. Day 64 **preserves this accepted Day 57–58 / 61–62 behavior intact** (no test weakening) and formally flags explicit mismatch-exception `observed_dimension` extraction as a **PO-approval-gated Day 65–66 refinement**.
   - Verify `/api/v1/knowledge/status` continues calling `inspect_embedding_compatibility(..., probe_live=False)` so readiness polling never triggers unprompted live Ollama inference (`verified_via_live_probe=False`, `actual_dimension=None`).
3. **Task C — Migration `013` / `014+` Non-Creation & Deferred Boundary Confirmation:**
   - Verify exact `12` immutable SQL migrations (`001`–`012`), exact `12` `Base.metadata.tables`, `assess_phase3_migration_readiness().execution_enabled == False`, zero `013` or `014+` DDL created, `40` mounted OpenAPI paths unchanged, default disabled flags unchanged, and external TI feed polling / signed STIX bundle ingestion preserved as deferred/disabled (`L-36`, `L-37`).
4. **Task D — Verification & Reporting (`Day64_DJ_Implementation_Report.md`):**
   - Execute full staged verification across Python bytecode, Day 63–64 tests, Day 61–62 central integration, Phase 3 regression, Phase 2 regression (`test_day4*.py`), Day 35 live-Kafka diagnostic run, full backend regression, and Windows PowerShell `verify.py` / Ollama / Qdrant cleanliness checks.

### Acceptance Criteria & Verification Commands (`under backend\`)
- `..\.venv\Scripts\python.exe -m compileall -q app tests` -> exit `0`
- `..\.venv\Scripts\python.exe -m pytest tests/test_day63_64_qdrant_timeouts_and_week10_readiness.py -v --tb=short` -> `100%` pass
- `..\.venv\Scripts\python.exe -m pytest tests/test_day61_62_central_integration.py -v --tb=short` -> `100%` pass
- Combined Phase 3 suites (`test_day5*.py`, `test_day6*.py`) -> zero Qdrant timeout flakes
- Governance invariants: `12` SQL migrations (`001`–`012`), `12` ORM tables, `40` OpenAPI routes, clean Qdrant `/collections`, zero `013`/`014+` DDL or Phase 4+ imports.

---

## Days 65–66 (Project Week 10, Days 2–3) — `[PROPOSED — AWAITING PROJECT OWNER APPROVAL]`
- **Proposed Scope (Not Active Until Approved):**
  1. **PO-Gated `observed_dimension` Mismatch Contract Enhancement:** If approved by PO and coordinated with Pranjal (`test_day57_58_embedding_rag_security.py`), attach `actual_dimension` onto `EmbeddingDimensionMismatchError` and surface integer `observed_dimension` directly on `DIMENSION_MISMATCH` `EmbeddingCompatibilityReport` objects alongside the sanitized diagnostic message.
  2. **PO-Gated Migration `013` (`Decision #6` Auth Persistence) / Migration `014` (`TI + Knowledge`) Approval Packet Review:** Review readiness checklists with Pranjal/PO without executing schema DDL prior to written authorization.
  3. **Multi-Paragraph Neural Calibration Support (`all-minilm` `512`-token context vs `768d` opt-in profile):** Support Pranjal's planned expanded curated evaluation corpus (`Day61-62_Central_Integration_Report.md` §27.2) cleanly.

## Days 67–68 (Project Week 10, Days 4–5) — `[PROPOSED — AWAITING PROJECT OWNER APPROVAL]`
- **Proposed Scope (Not Active Until Approved):**
  1. Support Pranjal's offline Enterprise STIX signature/validation schema preparation (`L-37`, external polling still disabled).
  2. Support Shreyash's `/login` -> `LIVE_BROWSER_LIVE_API` wiring **only if** PO authorizes `app/auth/login` mounting under Decision `#6`.

## Days 69–70 (Project Week 10, Days 6–7) — `[PROPOSED — AWAITING PROJECT OWNER APPROVAL]`
- **Proposed Scope (Not Active Until Approved):**
  1. Consolidated Week 10 cross-team integration & regression verification (`Days 64–70`) against clean host infrastructure (`PID 26004` isolation confirmed), Qdrant cleanliness, and Week 11 (`Days 71–77`) Phase 3 completion handoff.

---

## 4. Explicit Governance & Non-Goal Boundaries (Week 10 Day 64)
- **Migrations Frozen:** `001`–`012` immutable; zero `013` or `014+` `.sql` files created.
- **Flags Safe by Default:** `TI_ENABLED=False`, `TI_FEED_INGESTION_ENABLED=False`, `TI_PERSISTENCE_ENABLED=False`, `KNOWLEDGE_RAG_ENABLED=False`, `KNOWLEDGE_EMBEDDING_PROVIDER="unconfigured"`, `KNOWLEDGE_EMBEDDING_MODEL=""`, `KNOWLEDGE_EMBEDDING_DIMENSION=384`, `LLM_ENABLED=False`.
- **Phase 4+ Strictly Excluded:** Zero LangGraph orchestration, ML/SHAP scoring, Neo4j graph storage, automated SOAR containment/playbooks, or OpenAI provider code.
- **External Processes Untouched:** Host external processes (`PID 19476`, `PID 26004`, `PID 26200`) must not be terminated without explicit authorization.
