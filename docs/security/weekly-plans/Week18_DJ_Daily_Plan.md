# AutoSOC — Week 18 DJ Daily Plan (`Phase 5 · Days 120–123`)

- **Owner:** DJ *(Backend Architecture, Multi-Agent Orchestration, API Architecture, Persistence Architecture & DevOps)*
- **Phase / Schedule:** Phase 5 — Multi-Agent System (`Weeks 17–22`) | **Week 18 · Days 120–123**
- **Branch:** `feature/dj/day120-123` *(branched cleanly from `develop @ 4cafedc035062f1f2c14790c6a5e1bd43da714de`, which cleanly contains accepted `integration/day117-119 @ 3806990a0c6e22ecb6e748799d9fc32e2192c866`)*
- **Governance Locks:**
  - Zero edits to `develop` or `main`; no merge/promotion; no force-push or history rewrite.
  - Zero SQL migrations (Migration `014` and `015+` untouched/uncreated).
  - Zero mounted Phase 5 routes on `main.app` (`DEFAULT_OPENAPI_PATHS=44`, all Phase 5 probes `HTTP 404`).
  - Any proposed `AGENTS_ROUTES_ENABLED` flag stays default `False` and blocked in `production`.
  - Zero edits to `ChangeLog.md`, `Decisions.md`, `Flow.md`, Pranjal's `backend/app/agents/specialists/*`, or Shreyash's `frontend/*`.
  - Zero OpenAI/LangGraph/LangChain/SHAP/Neo4j dependencies, zero model pulls, zero forced low-RAM Ollama loads, zero Phase 6 or Day 124+ work.

## Daily Execution Plan

| Day | Objective | Key Deliverables & Owned Modules | Dependencies & Coordination | Status |
|---|---|---|---|---|
| **Day 120** | Backend contract freeze proposal & persistence ADR | [Phase5_HTTP_API_Contract_Proposal.md](../contracts/Phase5_HTTP_API_Contract_Proposal.md), [Phase5_Persistence_ADR.md](../architecture/Phase5_Persistence_ADR.md), `Week18_DJ_Daily_Plan.md` | Read-only inspection of Pranjal `specialists/contracts.py` & Shreyash `frontend/src/types/index.ts` + `agents-api.ts`; unresolved choices marked `PROVISIONAL` pending tri-party & PO sign-off | `COMPLETED` (`d3668cd`) |
| **Day 121** | Isolated, unmounted Phase 5 backend routers & DTOs | `backend/app/core/config.py` (`AGENTS_ROUTES_ENABLED: bool = False` + prod rejection, NOT wired in `main.py`), `backend/app/agents/http_contracts.py`, `backend/app/api/v1/endpoints/agents.py` (`build_unmounted_phase5_agents_router()`), `backend/tests/test_day121_isolated_phase5_routers.py` | Follows Day 120 proposal verbatim; isolated `FastAPI()` test harness only; default `main.app` keeps `44` paths / `404` | `COMPLETED` (`0ece608`) |
| **Day 122** | Backend adversarial & regression hardening | `backend/tests/test_day122_backend_adversarial_hardening.py` (canonical scheduler ownership, tenant/role override, malformed/oversized payloads, invalid evidence refs, timeout boundaries/budget exhaustion, duplicate task/handoff IDs, retry/idempotency, `LEDGER-TRUTHY-118`, nested prohibited actions, NaN/Inf, nested secret leakage, partial/total failure); Redis evaluated as ADR option only | Coordinates contract parity with Pranjal's `handoff_security.py` without modifying Pranjal's files; runs Phase 5 + Phase 3–4 regressions | `COMPLETED` (`1af15f0`) |
| **Day 123** | Final backend verification, governance audit & handover | `compileall`, deterministic pytest suites, `verify.py`, RAM-safe Ollama/Qdrant check (`BLOCKED` if unsafe/timeout), governance lock audit (`44` paths, `404`s, flags, migrations, protected files, imports, invariants), [day120-123_implementation_report.md](../integration/day120-123_implementation_report.md) | Handover for central integration; does NOT merge into `develop`/`main` or declare the week formally accepted | `COMPLETED` *(report commit)* |

## Key Commands
- Preflight: `git status --short --branch; git log -8 --oneline --decorate; Get-CimInstance Win32_OperatingSystem`
- Compile: `Set-Location backend; ..\.venv\Scripts\python.exe -m compileall -q app main.py tests`
- Infra: `Set-Location backend; ..\.venv\Scripts\python.exe verify.py`
- Isolated/adversarial tests: `..\.venv\Scripts\python.exe -m pytest tests/test_day121_isolated_phase5_routers.py tests/test_day122_backend_adversarial_hardening.py -v -rs --tb=short`
- Phase 5 & Phase 3–4 regressions: explicit file lists recorded verbatim with exit codes & deselected counts in `day120-123_implementation_report.md`.

## Risks & Blockers Tracked
- **`RAM-HOST-01`:** Host RAM `~7,879.9 MB` total with `~482.1 MB` free at Day 120 preflight — **unsafe** for forced `3.2B` loading or heavy Ollama embedding inference; live Ollama embed probes must be classified `BLOCKED` if RAM remains unsafe or times out.
- **Unmounted routes:** `UNMOUNTED-PHASE5-ROUTES-01` remains intentionally active until Project Owner approves mounting + Day 120 contract freeze + persistence ADR.
- **Cross-developer sign-off:** Pranjal & Shreyash sign-off on `200`/`202`/`207`, `admin` explicit tenant rule, and `payload` schema remains pending (`PROVISIONAL`).

## Future Days (`Days 124–126` — Strictly Advisory Only / NOT Started)
- Not planned or authorized in this window; high-level advisory recommendations will be placed only in Section "Advisory Recommendations for Days 124–126" of `day120-123_implementation_report.md`.
