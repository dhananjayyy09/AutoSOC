# AutoSOC — Day 71–74 Central Integration Plan

**Phase:** Phase 3 — Threat Intelligence and Knowledge Layer (Weeks 8–11, Days 50–77)  
**Integration Window:** Week 11, Days 71–74  
**Integration Owner:** DJ (Backend Architecture, Integration, Infrastructure)  
**Contributors:** DJ (Backend), Pranjal (Cybersecurity Validation & Retrieval Evaluation), Shreyash (Frontend & Browser QA)  
**Integration Target Branch:** `integration/day71-74` (verified HEAD at planning start: `d780c5b1b90e9771596adc849d4e6291f2482de4`)  
**Scope Boundary:** Days 71–74 only. Days 75–77 and Phase 4+ (starting Day 78) are strictly excluded.

---

## 1. Authoritative Scope & Immutable Guardrails

1. **Immutable Roadmap & Phase Boundaries**
   - Phase 3 spans Weeks 8–11 (Days 50–77); approved Login Authentication remains integrated alongside Threat Intelligence and Knowledge Layer deliverables.
   - Do not implement Days 75–77 work or any Phase 4+ functionality (LangGraph, autonomous LLM triage, ML alert scoring, SHAP explainability, Neo4j attack graphs, SOAR containment, OpenAI, or unapproved live external TI polling).
2. **Database & Documentation Governance**
   - Migrations `001`–`012` are immutable; Migration `013` and `014+` must not be created or executed without explicit approval.
   - `ChangeLog.md`, `Decisions.md`, `Flow.md`, historical developer reports, and individual developer weekly plans (`Week*_DJ/Pranjal/Shreyash_Daily_Plan.md`) must remain untouched.
3. **Default Feature Flags (Must Remain Preserved)**
   - `DETERMINISTIC_ALERT_BRIDGE_ENABLED=False`
   - `SIGMA_DETECTION_ENABLED=False`
   - `WEEK7_ALERT_ORCHESTRATION_ENABLED=False`
   - `AUTH_ENFORCE_EVENT_ROUTES=False`
   - `TI_FEED_INGESTION_ENABLED=False`
   - `KNOWLEDGE_RAG_ENABLED=False`
   - `LLM_ENABLED=False`
   - Any live E2E verification overriding `DETERMINISTIC_ALERT_BRIDGE_ENABLED=True` must use a temporary, process-scoped local verification profile without mutating defaults or `.env`.
4. **Evidence Honesty**
   - Strictly separate mocked/simulated verification from live database-backed and live HTTP-backed verification.
   - Never weaken assertions, conceal failures, or silently skip failing checks.

---

## 2. Reconciled Git Lineage & Deliverable Inventory (Preflight Verified)

All three developer feature branches are already merged into `integration/day71-74` with `0` file overlaps (`54` distinct files changed relative to `origin/develop @ c8dcb93`):

| Contributor | Source Branch & Commit | Original Baseline | Merge Commit on `integration/day71-74` | Scope & File Count |
|---|---|---|---|---|
| **DJ** (Backend) | `feature/dj/day71-74` (`e3d0433`) | `c8dcb93` | `41a2cc5` (also on `develop @ 249d132`) | 40 files (`+4575/-363`): `backend/app/detection/bridge.py`, `backend/app/core/tenant.py`, ingestion/detection/alert/incident tenant propagation, Redis tenant dedup, Kafka sensor-to-tenant mapping, backend report & tests |
| **Pranjal** (Security) | `origin/feature/pranjal/day71-74` (`ca4b169`) | `4107d746` | `c1ec566` | 2 files: `backend/tests/test_day71_74_detection_bridge_tenant_ti_security.py`, `docs/security/integration/Day71-74_Pranjal_Implementation_Report.md` |
| **Shreyash** (Frontend) | `origin/feature/shreyash/day71-74` (`91f96e4`) | `4107d746` | `d780c5b` (`HEAD`) | 12 files: 10 `frontend/src/*` files, `frontend/src/__tests__/day71-74-alerts-incidents-tenant-integration.test.tsx`, `docs/security/integration/Day71-74_Shreyash_Implementation_Report.md` |

---

## 3. Baseline Environment & Cross-Developer Contract Gaps

### 3.1 Environment Preflight Status
- **Docker Compose Services:** `autosoc_kafka`, `autosoc_postgres`, `autosoc_qdrant`, `autosoc_redis`, `autosoc_zookeeper` all UP and healthy; `backend/verify.py` exit `0` (`Postgres: True 220.34ms`, `Redis: True 1.58ms`, `Qdrant: True 37.59ms`, `Kafka: True 5.62ms`).
- **Ollama Runtime:** Ollama `0.40.21` active at `127.0.0.1:11434/api/tags` (`all-minilm:latest` `384d` / `context_length=512`, `nomic-embed-text:latest` `768d` / `context_length=2048`, `llama3.2:1b` `2048d` completion).
- **Qdrant & OpenAPI:** Qdrant collections `[]`; `main:app` registers `44` OpenAPI paths.
- **Root `.env` Posture (`ENV-71-01`):** `.env` sets `AUTH_JWT_SECRET`, `AUTH_BOOTSTRAP_USERS_JSON`, and `TI_ENABLED=True` (mock fixture provider) while keeping all bridge/Sigma/orchestration/event-auth/ingestion/RAG/LLM flags `False`. Both `.env`-present and `.env`-unset isolated auth verification runs are required.

### 3.2 Cross-Developer Dependencies & Contract Discrepancies to Reconcile

| ID | Affected Layer / Files | Root Cause of Discrepancy | Reconciliation Action |
|---|---|---|---|
| **REC-01** | `backend/tests/test_day71_74_detection_bridge_tenant_ti_security.py` vs DJ backend | Pranjal authored tests on older `4107d746` baseline *before* DJ's `e3d0433` landed: pre-DJ assertions expected `/detections*` to lack RBAC dependencies, query DTOs to omit `tenant_id`, cross-tenant `dedup_hash` collisions, and `confidence == 1.0` instead of DJ's bounded `[0.50, 0.95]` detector confidence | Run Pranjal's suite directly on `integration/day71-74`, inspect exact failures, update obsolete pre-DJ gap assertions to assert DJ's enforced tenant/RBAC contracts (retaining all strict security invariants and documenting confidence semantics transparently) |
| **REC-02** | `frontend/src/types/index.ts`, `frontend/src/lib/api.ts`, alert/incident panels vs DJ backend | Shreyash branched from `4107d746` before DJ added `tenant_id` (`DetectionResponse`, `AlertResponse`, `IncidentResponse`, `PipelineStatsResponse`, `DetectionEvaluationRequest`) and `alert_orchestration` (`DetectionEvaluationResponse`), plus query parameter parity (`buildAlertsQueryString`, `buildIncidentsQueryString`) | Add backward-compatible optional typed fields and safe normalizer mappings in `frontend/src/types/index.ts` and `frontend/src/lib/api.ts` (preserving untrusted tenant invariants and verifying `status_updated_at`/`status_updated_by` handling), and extend `day71-74-alerts-incidents-tenant-integration.test.tsx` |
| **REC-03** | Live E2E Verification (`Day 71–74`) vs Shreyash `Fetch.enable` simulation | Shreyash's host Docker stack was offline during his Day 71–74 run, so populated alert/incident browser tests used API route interception (`Fetch.enable`) | Execute full live DB-backed E2E against live PostgreSQL, Redis, Kafka, Qdrant, Ollama, unmocked `uvicorn` (`:8000` with temporary process-scoped bridge flag), and production Next.js (`:3000`), verifying DB tables directly via read-only SQL and inspecting the real UI via browser automation |

---

## 4. Day-by-Day Central Integration Execution Plan (Days 71–74)

### Day 71 — Git Forensics, Baseline Integrity & Contract Matrix
- **Objective:** Establish exact branch ancestry, service readiness, default flag safety, and cross-developer contract differences prior to any integration edits.
- **Tasks:**
  1. Verify Git state (`integration/day71-74`), commit ancestry (`e3d0433`, `ca4b169`, `91f96e4`), zero protected-file edits, and zero unmerged conflicts.
  2. Verify PostgreSQL, Redis, Qdrant, Kafka (`backend/verify.py`) and Ollama (`127.0.0.1:11434/api/tags`).
  3. Inspect `Settings(_env_file=None)` vs `.env` runtime settings and OpenAPI path inventory (`44` paths).
  4. Review DJ, Pranjal, and Shreyash implementation reports alongside `autosoc_failed_login_demo.py`, backend bridge/tenant contracts, and frontend DTO normalizers.
  5. Publish this Central Integration Plan before performing any reconciliation modifications.
- **Verification Target:** Clean preflight table, documented `REC-01..03`, written Central Integration Plan.

### Day 72 — Detection Bridge Verification & Cybersecurity Reconciliation
- **Objective:** Verify the deterministic detection-to-alert-to-incident pipeline, tenant isolation, MITRE/STIX/IOC/prompt-injection checks, and live retrieval benchmark centrally.
- **Tasks:**
  1. Run Python bytecode compilation check across `backend/app` and `backend/tests`.
  2. Execute DJ's `test_day71_74_bridge_and_tenant_isolation.py`, Pranjal's `test_day71_74_detection_bridge_tenant_ti_security.py`, and targeted detection/orchestration regressions (`test_day28_detection_rules.py`, `test_day44_detection_to_alert_security.py`, `test_day45_incident_rule_family_and_security.py`).
  3. Reconcile `REC-01` failures where Pranjal's pre-DJ baseline assertions conflict with DJ's integrated tenant/RBAC/confidence contracts without weakening validation (`DET-AUTH-001`, `DET-AUTH-002`, host check, FK integrity, replay idempotency, failure isolation).
  4. Re-run Pranjal's live 72-document retrieval benchmark (`test_day67_68_auth_sanitization_and_calibration.py` or equivalent benchmark module) and verify Ollama `/api/embed` (`all-minilm:latest`, `384d`) and Qdrant behavior directly, confirming no persistent scratch Qdrant collections remain.
- **Verification Target:** Reconciled backend Day 71–74 + Pranjal security suites passing with zero weakened security assertions; observed central live benchmark metrics recorded.

### Day 73 — Frontend Contract Reconciliation & Unmocked Live E2E Pipeline
- **Objective:** Align frontend TypeScript DTOs/normalizers with DJ's backend, run full frontend static/unit/build checks, and prove unmocked database-backed `Event -> Detection -> DetectionResult -> Alert -> Incident -> UI` execution end-to-end.
- **Tasks:**
  1. Inspect `frontend/src/types/index.ts`, `frontend/src/lib/api.ts`, alert/incident detail components, and `frontend/src/__tests__/day71-74-alerts-incidents-tenant-integration.test.tsx`.
  2. Apply `REC-02` reconciliations (`tenant_id`, `alert_orchestration`, query/detail normalizers) and extend unit tests.
  3. Run `npx tsc --noEmit`, `npm run lint`, `npx jest --runInBand --no-cache`, and `npm run build`.
  4. Start temporary unmocked `uvicorn` backend (`DETERMINISTIC_ALERT_BRIDGE_ENABLED=true` in process env only; multi-tenant dev auth config preserving `.env` defaults on disk) and production Next.js server (`npm run start`).
  5. Execute real E2E test flow (no route interception):
     - Authenticate Tenant A analyst via `POST /api/v1/auth/login`.
     - Ingest controlled synthetic failed/success auth burst triggering `DET-AUTH-001` & `DET-AUTH-002` and run `/api/v1/detections/evaluate`.
     - Re-evaluate the same window to verify replay idempotency and zero duplicate alerts/incidents.
     - Query PostgreSQL read-only (`raw_event_envelopes`, `normalized_events`, `event_enrichments`, `detections`, `detection_results`, `alerts`, `alert_detection_links`, `incidents`, `incident_alerts`) to prove row counts, FK integrity, confidence values, MITRE refs (`TA0006`/`T1110`), and `tenant_id`.
     - Repeat burst in Tenant B, verifying isolated Tenant B alert/incident and `404`/`422` cross-tenant access denial from Tenant A/B tokens.
     - Run live Chromium/Edge CDP browser verification against `http://localhost:3000`: login, `/incidents`, `/alerts`, alert/incident detail provenance, clickable `rule_id` rule detail, timeline, responsive `TopNav` tenant badge across desktop & mobile, and logout/identity-switch state clearing.
  6. Stop temporary dev servers cleanly and verify Qdrant/test-state hygiene.
- **Verification Target:** Clean frontend build + passing Jest/tsc/lint; reproducible unmocked database-backed + browser E2E evidence.

### Day 74 — Full Regression, Hygiene Audit & Central Verification Sign-Off
- **Objective:** Verify cross-phase non-regression, isolated environment parity, workspace cleanliness, and publish the central integration report.
- **Tasks:**
  1. Run full backend regression (`pytest backend/tests --tb=short -q`), plus isolated `.env`-unset auth verification and standalone Day 41 concurrency verification.
  2. Re-run frontend verification (`tsc`, `lint`, `jest`, `build`) after any final adjustments.
  3. Confirm protected docs (`ChangeLog.md`, `Decisions.md`, `Flow.md`), migrations (`001`–`012`), default feature flags, and developer plans remain unmodified; run `git diff --check`, `backend/verify.py`, Ollama `/api/tags`, and Qdrant collection check.
  4. Publish `docs/security/integration/Day71-74_Central_Integration_Verification_Report.md` with Detection-to-Incident Matrix, Negative Tests, Tenant Security Matrix, Limitation-to-Test Matrix, Failure Classifications, Integration Decision, and Days 75–77 Advisory Only.
- **Verification Target:** Complete central verification report grounded strictly in freshly observed command and SQL/browser outputs.
