# Day 115 — Agent Execution Status & Investigation Results UI (Shreyash)

- **Phase / Week:** Phase 5 — Multi-Agent System | Week 17 | Day 115
- **Branch:** `feature/shreyash/day113-116`
- **Status:** `PENDING` *(updated upon Day 115 completion)*

## Planned Scope
1. Implement `frontend/src/features/agents/` (`agents-registry-panel.tsx`, `agents-dashboard.tsx`, `index.ts`) and mount on `/agents`:
   - Render registered agents and execution states strictly from backend responses; show honest unmounted `HTTP 404` pending notice when backend routes are unavailable.
2. Implement `frontend/src/features/investigations/multi-agent-investigations-dashboard.tsx` and mount on `/investigations`:
   - Gate task submission strictly on verified backend availability (`supported === true`) and authorized operator role (`analyst`, `senior_analyst`, `admin`).
   - Display investigation progress (`pending`, `running`, `completed`, `partial_failure`, `failed`, `unavailable`, `timeout`, `cancelled`) and validated specialist results without fabricating missing fields.
   - Explicitly distinguish: No result, Empty investigation result, Unavailable agent, Failed execution, and Partially completed investigation.
   - Reset stale investigation state and abort in-flight requests on user, tenant, or session transitions.
   - Exclude all Phase 6 features (explanation panels, confidence charts, evidence provenance timelines, reasoning traces) and ensure zero high-impact response action controls exist.
3. Add UI state & workflow test suite `frontend/src/__tests__/day115-agent-status-and-investigation-results.test.tsx`.
