# AutoSOC — Week 19 Daily Plan (Pranjal: Phase 5 Staging HTTP Security Boundary & Live Specialist Verification)

- **Owner:** Pranjal *(Specialist Security, Alert Triage, Threat Intelligence, IOC Investigation, Log Analysis, Threat Hunting, MITRE ATT&CK & Adversarial QA)*
- **Phase / Week / Window:** Phase 5 — Multi-Agent System | **Week 19** | **Days 124–126** *(Immutable 36-week / 11-phase roadmap preserved; **Days 127–130 and Phase 6 Explainability & Evidence Layer are strictly excluded and NOT started**)*
- **Verified Baseline:** `develop` / `origin/develop @ b61f4e39bc7dc023dfda9c5e77c5b5ba54110bd9` (`merge: integrate Day 120-123 into develop`, `0` diff vs `f00fb20`, containing `47b5c54` Days 120–123 central integration report and `79f20af` central reconciliation)
- **Feature Branch:** `feature/pranjal/day124-126` *(no commits/merges to `develop`, `main`, or integration branches; no force-push, reset, or history rewrite)*
- **Authorization Boundary:** Project Owner authorized **isolated staging-only** Phase 5 route mounting. Default application route mounting (`44` OpenAPI paths, `404` on Phase 5 routes), production route mounting, autonomous containment/SOAR, Migration `014`/`015+`, unapproved persistence changes, and Phase 6 remain strictly prohibited.
- **Ownership Boundary:** Zero edits to DJ-owned files (`backend/main.py`, `backend/app/api/v1/endpoints/agents.py`, `backend/app/agents/{http_contracts,integration}.py`, `backend/.env.staging.example`), Shreyash's `frontend/`, protected docs (`ChangeLog.md`, `Decisions.md`, `Flow.md`), or SQL migrations. Read-only peer inspection performed on `origin/feature/dj/day124-126 @ 1b476fb3f2e040d7ba801006367a1ff1c92170c1`.

---

## 1. Preflight Summary (`2026-12-29`, Pranjal Windows Host)

- **Git (`STATIC`):** Created `feature/pranjal/day124-126` cleanly at `b61f4e39bc7dc023dfda9c5e77c5b5ba54110bd9`. Read-only inspected `origin/feature/dj/day124-126 @ 1b476fb` (2 commits: `2d2a9b1`, `1b476fb` tightening staging-only route gate & shared router-scoped `IdempotencyLedger`). Zero overlapping files with DJ or Shreyash.
- **Host RAM (`LIVE`):** `16,004.8 MB` total, `2,511.6–2,828.7 MB` free (`< 3,072.0 MB` safe `3.2B` threshold -> `RAM-HOST-01` active; zero forced `llama3.2:latest` loads).
- **Ollama (`LIVE` / `BLOCKED`):** `0.40.26` UP (`HTTP 200` on `:11434/api/tags`), installed `all-minilm:latest` (`45 MB`, `384d`) & `llama3.2:latest` (`2.0 GB`); `llama3.2:1b` & `nomic-embed-text:latest` absent (`ENV-89-01`, zero unapproved downloads).
- **Docker Infra (`LIVE`):** `backend/verify.py` **`4/4 OK`** (`postgres`, `redis`, `qdrant`, `kafka`, `VERIFY_EXIT=0`); Qdrant `/collections == []` pre- and post-test (`autosoc_staging_demo_v1` untouched).

---

## 2. Week 19 Day-Wise Execution Schedule (Days 124–126 Only)

| Day | Scope & Security Objectives | Concrete Deliverables | Verification Gate | Status |
|---|---|---|---|---|
| **Day 124** | Audit the security boundary between HTTP validation (`endpoints/agents.py`, `http_contracts.py`) and the canonical specialist security layer (`specialists/{contracts,handoff_security}.py`, auth/RBAC); log concrete findings (`SEC-124-01`..`SEC-124-07`) without mutating DJ's files; create direct HTTP-level adversarial tests covering all **20** mandatory security scenarios plus default-app `44`-path governance lock. | `backend/tests/test_day124_staging_http_security_boundary.py` | `38 passed, 0 failed` (`24.14s`) across all 20 scenarios + default-app lock | `COMPLETED` |
| **Day 125** | Execute live specialist security verification over a real controlled local Uvicorn staging HTTP server (`127.0.0.1:<port>`, `CONTROLLED_LOCAL_SERVER`) + `httpx.Client` covering the real **6-specialist chain** (`AlertTriage` -> `IOC` -> `ThreatIntel` -> `LogAnalysis` -> `ThreatHunting` -> `MitreContext`), partial failure (`ti_enabled=False`), timeout (`HTTP 504`), error sanitization, and `asyncio.CancelledError` cancellation propagation; run resource-preflighted **live ephemeral Qdrant + Ollama `all-minilm:latest` (`384d`, `LIVE`)** wired into the staging HTTP router; execute honest `BLOCKED` probes (`RAM-HOST-01`, `ENV-89-01`) & static single-scheduler/MITRE/import locks. | `backend/tests/test_day125_live_staging_specialist_verification.py` | `4 passed, 2 skipped [BLOCKED: RAM-HOST-01 & ENV-89-01], 0 failed` (`32.28s`); Qdrant `/collections == []` pre/post | `COMPLETED` |
| **Day 126** | Run bytecode compileall, live `verify.py`, full **20-file Phase 5 regression suite (`test_day113`–`test_day125`)**, **16-file Phase 3–4 security regression**, Day 112 unfiltered live/RAM probes, and static governance audit (`11/11` flags `False`, `44` default OpenAPI paths, `6/6` `404` probes, `14`/`64` MITRE, `22/22` action keys, `13` migrations, zero prohibited/network imports, `Qdrant /collections == []`); produce full report with Limitation-to-Test Traceability Matrix & advisory-only Days 127–130 recommendations; push ONLY to `origin/feature/pranjal/day124-126`. | `docs/security/weekly-plans/Week19_Pranjal_Daily_Plan.md`, `docs/security/integration/day124-126_Pranjal_implementation_report.md`, clean commit pushed to `origin/feature/pranjal/day124-126` | `compileall` `0`, `verify.py` `4/4`, Phase 5 `169 passed / 2 skipped`, Phase 3–4 `173 passed / 30 deselected`, Day 112 `4 passed / 2 skipped`, governance `PASS` | `COMPLETED` *(Submitted for Central Integration)* |
| **Days 127–130** | **ADVISORY ONLY — NOT STARTED / NOT AUTHORIZED** | Advisory recommendations inside `day124-126_Pranjal_implementation_report.md` only | N/A | `NOT STARTED` |

---

## 3. Non-Negotiable Security & Governance Locks Preserved
- `advisory_only=True`, `action_authorization_granted=False`, `heuristic_only=True`, `can_guarantee_safety=False`, `treat_as_untrusted_data=True`.
- All `22` prohibited-action keys blocked; `MAX_SPECIALIST_OUTPUT_BYTES=131_072`; single canonical scheduler `communication.py:execute_chained_handoff`; offline MITRE catalog `14` tactics / `64` techniques.
- `11/11` default flags `False` (including `AGENTS_ROUTES_ENABLED`, `LLM_ENABLED`, `KNOWLEDGE_RAG_ENABLED`, `TI_ENABLED`, `EXPERIMENTAL_CITATION_ALIAS_ENABLED`); `DEFAULT_OPENAPI_PATHS=44` (`6/6` `404` on `main.app`); `13` untouched SQL migrations (`001`–`012` + `014`); zero `openai`/`langgraph`/`langchain`/`shap`/`neo4j` imports; zero outbound network imports in `backend/app/agents/specialists/`.
