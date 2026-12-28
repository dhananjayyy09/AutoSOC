# Day 114 — Typed Agent API Client & Workflow Foundation (Shreyash)

- **Phase / Week:** Phase 5 — Multi-Agent System | Week 17 | Day 114
- **Branch:** `feature/shreyash/day113-116`
- **Status:** `PENDING` *(updated upon Day 114 completion)*

## Planned Scope
1. Implement `frontend/src/lib/agents-api.ts` and re-export from `frontend/src/lib/api.ts`:
   - Configurable `@provisional` endpoint constants (`GET /api/v1/agents`, `GET/POST /api/v1/investigations`, `GET /api/v1/investigations/{id}`) returning `{ supported: false, httpStatus: 404 | 501 }` when unmounted.
   - Strict client-side submission validator (`validateInvestigationTaskSubmission`) enforcing canonical agent IDs, 1:1 agent-to-task mapping, evidence reference syntax, forbidden payload keys, and containment/action-authorization rejection.
   - Fail-closed normalizers (`normalizeRegisteredAgentsResult`, `normalizeSpecialistTaskResult`, `normalizeMultiAgentInvestigationRecord`, `classifyInvestigationOutcome`) rejecting `action_authorization_granted=true`, `advisory_only=false`, forbidden keys, and malformed payloads while scrubbing secrets, stack traces, and internal URLs.
   - Distinct handling of `401`, `403`, `404`, `422`, `503`, and `504` responses.
2. Harden `frontend/src/features/auth/protected-route-guard.tsx` to strip `investigationid`, `investigation_id`, `agentid`, and `agent_id` query parameters on explicit Sign Out.
3. Add contract & normalization unit suite `frontend/src/__tests__/day113-114-agent-contracts-and-api.test.ts`.
