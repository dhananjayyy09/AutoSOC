# Week 11 Central Integration Plan — Days 75–77 (Phase 3 Closeout)

**Phase:** Phase 3 — Threat Intelligence and Knowledge Layer (Weeks 8–11, Days 50–77)  
**Roadmap Baseline:** Immutable 36-week / 11-phase roadmap (Phase 4 starts Day 78 only after formal Project Owner approval)  
**Integration Branch:** `integration/day75-77` (`18019450902df1299699acefeea05530a921eeac`)  
**Develop Baseline:** `develop` / `origin/develop` (`21a5cc1665298d3023d6e0bc4a6de4faaca1d36d`)  
**Role:** Central Integration & Project Owner Verification

---

## 1. Integrated Developer Commit Matrix

Merged cleanly on `integration/day75-77` (`18` files, `+3177/-14`, zero merge conflicts, protected files `backend/app/db/migrations/`, `ChangeLog.md`, `Decisions.md`, `Flow.md` untouched):

| Developer | Source Branch & Commit | Integration Merge Commit | Files Summary |
|---|---|---|---|
| **DJ** (Backend / Infra) | `feature/dj/day75-77` (`daf4a06`) | `79cd520` | `5` files (`+727/-0`): `backend/tests/conftest.py`, `backend/tests/test_day75_77_env_isolation_and_bridge_closeout.py`, `docs/database/initial-data-model.md`, `docs/security/integration/Day75-77_DJ_Implementation_Report.md`, `docs/security/weekly-plans/Week11_DJ_Daily_Plan.md` |
| **Pranjal** (Cybersecurity / Eval) | `origin/feature/pranjal/day75-77` (`551d499`) | `261b662` | `3` files (`+1703/-0`): `backend/tests/test_day75_77_phase3_security_closeout.py`, `docs/security/integration/Day75-77_Pranjal_Implementation_Report.md`, `docs/security/weekly-plans/Week11_Pranjal_Daily_Plan.md` |
| **Shreyash** (Frontend / UX) | `origin/feature/shreyash/day75-77` (`f7ff15b`) | `1801945` (`HEAD`) | `10` files (`+747/-14`): `docs/security/integration/Day75-77_Shreyash_Implementation_Report.md`, `docs/security/weekly-plans/Week11_Shreyash_Daily_Plan.md`, `frontend/src/__tests__/day75-77-phase3-closeout-regression.test.tsx`, `sidebar.tsx`, `alert-detail-panel.tsx`, `detection-detail-panel.tsx`, `detection-evaluate-control.tsx`, `detection-result-detail-panel.tsx`, `incident-detail-panel.tsx`, `pipeline-stats-panel.tsx` |

Individual developer daily plans (`Week11_DJ_Daily_Plan.md`, `Week11_Pranjal_Daily_Plan.md`, `Week11_Shreyash_Daily_Plan.md`) remain read-only reference inputs and will not be modified centrally.

---

## 2. Day-by-Day Central Execution Scope (Days 75–77)

### Day 75 — Cross-Developer Preflight, Contract Audit & Reconciliation Setup
- Inspect Git ancestry, working-tree cleanliness, Docker Compose infrastructure (`postgres`, `redis`, `qdrant`, `kafka`, `zookeeper`), and host Ollama (`0.40.21`) + Qdrant runtime state.
- Reconcile Workstreams A–D findings across DJ and Pranjal deliverables before modifying shared contracts.

### Day 76 — Live Shared Infrastructure E2E & Frontend Security / Accessibility Audit
- Audit frontend stale-state cleanup (`prevIdentityRef` / identity-switch behavior) and accessibility posture across updated dashboards and detail panels (Workstream F).
- Execute isolated live database (`autosoc_day75_77_central_live_e2e`) + unmocked FastAPI + Next.js production UI end-to-end verification across the full pipeline (`Event -> Normalization -> Enrichment -> Detection -> DetectionResult -> Alert -> Incident -> Live UI`) and multi-tenant isolation boundaries (Workstream E), followed by clean teardown leaving `autosoc_db` untouched.

### Day 77 — Full Regression, Live Neural Retrieval Benchmark & Phase 3 Closeout Decision
- Re-run live Ollama/Qdrant retrieval calibration, security validation suites, full backend regression suite, and frontend checks (`tsc`, ESLint, Jest, Next.js build).
- Publish `docs/security/integration/Day75-77_Central_Integration_Verification_Report.md` with evidence labels (`LIVE`, `MOCKED`, `FIXTURE`, `STATIC`, `BLOCKED`, `ENV-SENSITIVE / ISOLATED`), open limitation matrix, advisory-only Day 78 preconditions, and formal Phase 3 closeout recommendation.

---

## 3. Critical Reconciliation Workstreams (A–F)

| Workstream | Scope & Conflict Summary | Central Verification Target | Status |
|---|---|---|---|
| **A — Auth Env Isolation** | Reconcile DJ's global `autouse` `backend/tests/conftest.py` reset against Pranjal's `.env` masking concern, `AUTH_BOOTSTRAP_USERS_JSON` whitespace normalization (`config.py`), and malformed host config detection. | Configured, unconfigured, and malformed profiles all pass cleanly without weakening security assertions. | `COMPLETED` |
| **B — Tenant ID Consistency** | Reconcile `_SAFE_TENANT_RE` (`auth/security.py`) vs `_TENANT_ID_RE` (`core/tenant.py`, `knowledge/contracts.py`) across trust boundaries. | Aligned validation behavior + edge-case regression tests (`1`-char, `2`-char, `".."`, uppercase, punctuation). | `COMPLETED` |
| **C — Kafka Trusted-Sensor Policy** | Audit `build_kafka_ingestion_bridge_from_settings()` default `require_trusted_sensor_tenant=False`, spoofed header/body rejection, and DLQ behavior. | Verified contract, default preservation/hardening decision, and targeted Kafka bridge tests. | `COMPLETED` |
| **D — Migration 013 & 014+ Spec Review** | Harden approval-gated `SCH-71-01` proposal in `docs/database/initial-data-model.md` (CHECK regex excluding `'..'`, strict `COUNT(DISTINCT tenant_id) = 1` unanimous backfill rejection, Kafka attribution note). Zero DDL/ORM edits. | Spec updated cleanly; migrations `001–012` strictly untouched; no Migration `013`/`014+` created. | `COMPLETED` |
| **E — Shared Live DB & Unmocked Browser E2E** | Run unmocked live pipeline + multi-tenant `DET-AUTH-001` / `DET-AUTH-002` + replay/error guards + headless browser E2E over production build (`autosoc_day75_77_central_live_e2e`). | Verified end-to-end persistence and live UI parity; clean teardown verified against `autosoc_db` and Qdrant `[]`. | `COMPLETED` |
| **F — Frontend Security & Accessibility** | Audit `detection-dashboard.tsx`, `normalized-event-explorer.tsx`, `knowledge-explorer-dashboard.tsx` (`prevIdentityRef` / state reset), detail panels, and `axe-core` absence. | Zero stale cross-identity/tenant leaks; `tsc`, `lint`, `jest`, and `next build` pass cleanly. | `COMPLETED` |
