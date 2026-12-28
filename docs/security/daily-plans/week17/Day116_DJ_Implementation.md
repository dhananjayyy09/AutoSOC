# Day 116 — DJ Implementation Plan (`Phase 5 · Week 17`)

- **Objective:** Wire DJ's orchestrator cleanly to team specialist-agent interfaces (via dependency-injected adapter compatible with Pranjal's `SpecialistTaskRequest`/`SpecialistTaskResponse` protocol without copying or modifying Pranjal's files) and Phase 4's `LLMRuntimeService` provider boundary, execute full Day 113–116 verification + Phase 4 regression, and produce the consolidated report.
- **Dependencies:** Day 113–115 modules (`contracts`, `lifecycle`, `registry`, `supervisor`, `communication`); read-only Phase 4 `LLMRuntimeService` boundary.
- **Files to Inspect:** `backend/app/agents/*`, `backend/app/llm/service.py` (read-only), Phase 4 regression test list.
- **Implementation Steps:**
  1. Create `backend/app/agents/integration.py` providing `SpecialistAdapterBridge` (duck-typed adapter for team specialist callables) and `Phase4ProviderHealthBridge` (read-only check translating `LLMRuntimeService.get_status()` failures into `dependency_unavailable` / `timeout` fail-closed outcomes without touching `backend/app/llm/`).
  2. Populate `backend/app/agents/__init__.py` with clean public exports.
  3. Create `backend/tests/test_day116_orchestration_integration.py` covering end-to-end multi-agent runs, unknown-agent rejection, malformed output rejection, timeout & partial failure, duplicate request handling, provider unavailability, high-impact action denial, and cross-tenant isolation.
  4. Run `compileall`, `verify.py`, Days 113–116 suites, Phase 4 regression, and governance audit (zero `backend/app/llm/` edits, `44` OpenAPI paths, `10/10` flags `False`, `13` migrations untouched).
  5. Write `docs/security/integration/day113-116_dj_implementation_report.md` including advisory-only Days 117–118 recommendation.
- **Tests:** `test_day116_orchestration_integration.py`, combined Day 113–116 suites, targeted Phase 4 regression (`test_day106..112`).
- **Acceptance Criteria:** All Day 113–116 tests pass, Phase 4 remains intact, zero unauthorized changes, complete 10-section report committed locally.
- **Risks:** Unmerged sibling branches (`feature/pranjal/day113-116`, `feature/shreyash/day113-116`) — documented cleanly as integration dependencies for central Week 17 merge.
